//! The probes in flight of one session and the matching of replies to them.
//! A reply for another session (another identifier or source port) is
//! dropped. Pure: the clock is a parameter.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use nos_proto::{ReplyKind, TraceMethod};

use crate::packet::{is_port_unreachable, Msg, Quoted};

/// First destination port of a UDP traceroute.
pub const BASE_PORT: u16 = 33434;

/// A reply matched to a probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The probe number.
    pub seq: u16,
    /// The TTL the probe left with.
    pub probe_ttl: u8,
    /// TTL of the reply packet.
    pub reply_ttl: Option<u8>,
    /// Who answered.
    pub from: IpAddr,
    /// Round trip, microseconds.
    pub rtt_us: u64,
    /// What it says.
    pub kind: ReplyKind,
}

/// One session's in-flight table.
pub struct Tracker {
    v6: bool,
    id: u16,
    sport: u16,
    method: TraceMethod,
    inflight: BTreeMap<u16, (u8, Instant)>,
}

impl Tracker {
    /// `id` is the ICMP identifier, `sport` the UDP source port.
    #[must_use]
    pub fn new(v6: bool, id: u16, sport: u16, method: TraceMethod) -> Self {
        Self {
            v6,
            id,
            sport,
            method,
            inflight: BTreeMap::new(),
        }
    }

    /// Records a probe sent at `now`.
    pub fn sent(&mut self, seq: u16, ttl: u8, now: Instant) {
        self.inflight.insert(seq, (ttl, now));
    }

    /// Probes in flight.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.inflight.len()
    }

    fn seq_of(&self, q: Quoted) -> Option<u16> {
        match q {
            Quoted::Echo { id, seq } => (id == self.id).then_some(seq),
            Quoted::Udp { sport, dport } => {
                (sport == self.sport).then(|| dport.checked_sub(BASE_PORT))?
            }
        }
    }

    /// Matches one reply; the probe leaves the table.
    pub fn on_msg(
        &mut self,
        now: Instant,
        from: IpAddr,
        reply_ttl: Option<u8>,
        msg: Msg,
    ) -> Option<Hit> {
        let (seq, kind) = match msg {
            Msg::EchoReply { id, seq } => (id == self.id)
                .then_some(seq)
                .map(|s| (s, ReplyKind::Echo))?,
            Msg::TimeExceeded(q) => (self.seq_of(q)?, ReplyKind::Hop),
            Msg::Unreachable { code, quoted } => {
                let kind = if self.method == TraceMethod::Udp
                    && matches!(quoted, Quoted::Udp { .. })
                    && is_port_unreachable(self.v6, code)
                {
                    ReplyKind::Destination
                } else {
                    ReplyKind::Unreachable(code)
                };
                (self.seq_of(quoted)?, kind)
            }
        };
        let (probe_ttl, at) = self.inflight.remove(&seq)?;
        Some(Hit {
            seq,
            probe_ttl,
            reply_ttl,
            from,
            rtt_us: u64::try_from(now.saturating_duration_since(at).as_micros())
                .unwrap_or(u64::MAX),
            kind,
        })
    }

    /// Removes and returns the probes older than `timeout` (`seq`, `ttl`).
    pub fn expire(&mut self, now: Instant, timeout: Duration) -> Vec<(u16, u8)> {
        let old: Vec<u16> = self
            .inflight
            .iter()
            .filter(|(_, (_, at))| now.saturating_duration_since(*at) >= timeout)
            .map(|(s, _)| *s)
            .collect();
        old.into_iter()
            .filter_map(|s| self.inflight.remove(&s).map(|(t, _)| (s, t)))
            .collect()
    }

    /// When the oldest probe times out.
    #[must_use]
    pub fn next_deadline(&self, timeout: Duration) -> Option<Instant> {
        self.inflight.values().map(|(_, at)| *at + timeout).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: &str = "10.0.0.2";

    fn tracker(m: TraceMethod) -> (Tracker, Instant) {
        (Tracker::new(false, 77, 4000, m), Instant::now())
    }

    #[test]
    fn echo_reply_matches_id_and_seq() {
        let (mut t, t0) = tracker(TraceMethod::Icmp);
        t.sent(1, 64, t0);
        let late = t0 + Duration::from_micros(310);
        assert!(t
            .on_msg(
                late,
                FROM.parse().unwrap(),
                Some(63),
                Msg::EchoReply { id: 78, seq: 1 }
            )
            .is_none());
        assert!(t
            .on_msg(
                late,
                FROM.parse().unwrap(),
                Some(63),
                Msg::EchoReply { id: 77, seq: 2 }
            )
            .is_none());
        let hit = t
            .on_msg(
                late,
                FROM.parse().unwrap(),
                Some(63),
                Msg::EchoReply { id: 77, seq: 1 },
            )
            .unwrap();
        assert_eq!((hit.seq, hit.rtt_us, hit.kind), (1, 310, ReplyKind::Echo));
        assert_eq!(hit.reply_ttl, Some(63));
        // A duplicate is dropped.
        assert!(t
            .on_msg(
                late,
                FROM.parse().unwrap(),
                None,
                Msg::EchoReply { id: 77, seq: 1 }
            )
            .is_none());
    }

    #[test]
    fn udp_hop_and_destination() {
        let (mut t, t0) = tracker(TraceMethod::Udp);
        t.sent(1, 1, t0);
        t.sent(2, 2, t0);
        let q = |seq: u16| Quoted::Udp {
            sport: 4000,
            dport: BASE_PORT + seq,
        };
        let hop = t
            .on_msg(t0, FROM.parse().unwrap(), None, Msg::TimeExceeded(q(1)))
            .unwrap();
        assert_eq!((hop.probe_ttl, hop.kind), (1, ReplyKind::Hop));
        // Another session's source port, and a port below the base.
        let other = Quoted::Udp {
            sport: 4001,
            dport: BASE_PORT + 2,
        };
        assert!(t
            .on_msg(t0, FROM.parse().unwrap(), None, Msg::TimeExceeded(other))
            .is_none());
        let low = Quoted::Udp {
            sport: 4000,
            dport: 1,
        };
        assert!(t
            .on_msg(t0, FROM.parse().unwrap(), None, Msg::TimeExceeded(low))
            .is_none());
        let done = t
            .on_msg(
                t0,
                FROM.parse().unwrap(),
                None,
                Msg::Unreachable {
                    code: 3,
                    quoted: q(2),
                },
            )
            .unwrap();
        assert_eq!(done.kind, ReplyKind::Destination);
        assert_eq!(t.pending(), 0);
    }

    #[test]
    fn other_unreachable_codes_end_the_path() {
        let (mut t, t0) = tracker(TraceMethod::Udp);
        t.sent(1, 3, t0);
        let q = Quoted::Udp {
            sport: 4000,
            dport: BASE_PORT + 1,
        };
        let hit = t
            .on_msg(
                t0,
                FROM.parse().unwrap(),
                None,
                Msg::Unreachable { code: 1, quoted: q },
            )
            .unwrap();
        assert_eq!(hit.kind, ReplyKind::Unreachable(1));
    }

    #[test]
    fn expiry_and_deadline() {
        let (mut t, t0) = tracker(TraceMethod::Icmp);
        let to = Duration::from_secs(1);
        t.sent(2, 5, t0);
        t.sent(1, 4, t0 + Duration::from_millis(500));
        assert_eq!(t.next_deadline(to), Some(t0 + to));
        assert_eq!(t.expire(t0 + Duration::from_millis(999), to).len(), 0);
        assert_eq!(t.expire(t0 + Duration::from_millis(1000), to), vec![(2, 5)]);
        assert_eq!(t.expire(t0 + Duration::from_secs(2), to), vec![(1, 4)]);
        assert_eq!(t.next_deadline(to), None);
    }
}
