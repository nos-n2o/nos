//! The per-port UDLD state machine (RFC 5171 sections 5 and 6, normal mode):
//! pure, no I/O and no clock. The host feeds it received PDUs and a 1 s tick
//! with the time in whole seconds, and sends what it returns.
//!
//! A port is judged *bidirectional* when a neighbour's Echo list names this
//! port, and *unidirectional* when a neighbour is heard but its Echo list
//! still does not name us after the detection window. No neighbour at all is
//! *unknown* (normal mode never acts on silence; aggressive mode is not built).

use std::collections::BTreeMap;

use crate::packet::{Opcode, Pdu};

/// Message interval while the link is not (yet) judged bidirectional, seconds
/// (RFC 5171 "Mfast").
pub const FAST_SECS: u8 = 7;
/// Message interval once bidirectional for [`FAST_BEFORE_SLOW`] messages
/// ("Mslow", the current implementations' default).
pub const SLOW_SECS: u8 = 15;
/// Fast messages sent after the link is judged bidirectional before slowing.
pub const FAST_BEFORE_SLOW: u32 = 4;
/// Holdtime = neighbour's message interval times this ("R").
pub const TTL_RATIO: u64 = 3;
/// Detection window: a heard neighbour that still does not echo us after this
/// many seconds is judged unidirectional ("T", the timeout interval).
pub const DETECT_SECS: u64 = 5;

/// What the port currently knows about the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// No neighbour heard, or detection still running.
    Unknown,
    /// A neighbour echoes this port.
    Bidirectional,
    /// A neighbour is heard but never echoes this port.
    Unidirectional,
}

/// What the host does after an input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Transmit this PDU.
    Send(Pdu),
    /// The verdict changed.
    State(LinkState),
}

#[derive(Debug, Clone)]
struct Neighbour {
    expires: u64,
    heard_us: bool,
    first_seen: u64,
}

/// One port's identity and state.
#[derive(Debug, Clone)]
pub struct Port {
    device_id: String,
    #[allow(clippy::struct_field_names, reason = "the wire name")]
    port_id: String,
    device_name: String,
    neighbours: BTreeMap<(String, String), Neighbour>,
    state: LinkState,
    next_tx: u64,
    bidi_tx: u32,
    sequence: u32,
    last_echo: Option<u64>,
}

impl Port {
    /// A fresh port: sends its first probe at once (call [`Port::tick`]).
    pub fn new(device_id: &str, port_id: &str, device_name: &str) -> Port {
        Port {
            device_id: device_id.into(),
            port_id: port_id.into(),
            device_name: device_name.into(),
            neighbours: BTreeMap::new(),
            state: LinkState::Unknown,
            next_tx: 0,
            bidi_tx: 0,
            sequence: 0,
            last_echo: None,
        }
    }

    /// The current verdict.
    pub fn state(&self) -> LinkState {
        self.state
    }

    /// Neighbours in the cache, `(device-id, port-id)`.
    pub fn neighbours(&self) -> Vec<(String, String)> {
        self.neighbours.keys().cloned().collect()
    }

    fn pdu(&mut self, opcode: Opcode, rsy: bool) -> Pdu {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        Pdu {
            opcode,
            rt: false,
            rsy,
            device_id: self.device_id.clone(),
            port_id: self.port_id.clone(),
            echo: self.neighbours.keys().cloned().collect(),
            message_interval: FAST_SECS,
            timeout_interval: Some(DETECT_SECS as u8),
            device_name: self.device_name.clone(),
            sequence: Some(self.sequence),
        }
    }

    fn set_state(&mut self, s: LinkState, out: &mut Vec<Action>) {
        if self.state != s {
            self.state = s;
            out.push(Action::State(s));
        }
    }

    /// Forgets every neighbour and restarts detection (link flap, `clear udld`):
    /// the next tick sends a probe with the `ReSynch` flag.
    pub fn reset(&mut self, now: u64) -> Vec<Action> {
        self.neighbours.clear();
        self.next_tx = now;
        self.bidi_tx = 0;
        self.sequence = 0;
        self.last_echo = None;
        let mut out = Vec::new();
        self.set_state(LinkState::Unknown, &mut out);
        out
    }

    /// The PDU that tells neighbours to drop this port (UDLD turned off).
    pub fn flush(&mut self) -> Pdu {
        let mut p = self.pdu(Opcode::Flush, false);
        p.echo.clear();
        p
    }

    /// Handles one received PDU at time `now`.
    pub fn on_pdu(&mut self, now: u64, p: &Pdu) -> Vec<Action> {
        let mut out = Vec::new();
        // Our own frame looped back, or a port that hears itself.
        if p.device_id == self.device_id && p.port_id == self.port_id {
            return out;
        }
        let key = (p.device_id.clone(), p.port_id.clone());
        if p.opcode == Opcode::Flush {
            self.neighbours.remove(&key);
            self.reevaluate(now, &mut out);
            return out;
        }
        let heard_us = p
            .echo
            .iter()
            .any(|(d, port)| *d == self.device_id && *port == self.port_id);
        let hold = u64::from(p.message_interval.max(1)) * TTL_RATIO;
        let is_new = !self.neighbours.contains_key(&key);
        let first_seen = self.neighbours.get(&key).map_or(now, |n| n.first_seen);
        self.neighbours.insert(
            key,
            Neighbour {
                expires: now + hold,
                heard_us,
                first_seen,
            },
        );
        // A new neighbour (heard in a Probe or in an Echo) or a resync request
        // restarts detection: answer at once with an echo (at most one per
        // second). An Echo answers a Probe, so the exchange ends after one round.
        if (is_new || p.rsy) && self.last_echo != Some(now) {
            self.last_echo = Some(now);
            let e = self.pdu(Opcode::Echo, false);
            out.push(Action::Send(e));
        }
        self.reevaluate(now, &mut out);
        out
    }

    /// Advances time to `now` (whole seconds, called every second).
    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        let mut out = Vec::new();
        self.neighbours.retain(|_, n| n.expires > now);
        self.reevaluate(now, &mut out);
        if now >= self.next_tx {
            let resync = self.sequence == 0;
            let p = self.pdu(Opcode::Probe, resync);
            out.push(Action::Send(p));
            if self.state == LinkState::Bidirectional {
                self.bidi_tx += 1;
            } else {
                self.bidi_tx = 0;
            }
            let secs = if self.state == LinkState::Bidirectional && self.bidi_tx > FAST_BEFORE_SLOW
            {
                SLOW_SECS
            } else {
                FAST_SECS
            };
            self.next_tx = now + u64::from(secs);
        }
        out
    }

    fn reevaluate(&mut self, now: u64, out: &mut Vec<Action>) {
        let next = if self.neighbours.is_empty() {
            LinkState::Unknown
        } else if self.neighbours.values().all(|n| n.heard_us) {
            LinkState::Bidirectional
        } else if self
            .neighbours
            .values()
            .any(|n| !n.heard_us && now >= n.first_seen + DETECT_SECS)
        {
            LinkState::Unidirectional
        } else {
            // Detection still running: keep a standing verdict until it ends.
            if self.state == LinkState::Bidirectional {
                LinkState::Unknown
            } else {
                self.state
            }
        };
        self.set_state(next, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(dev: &str, port: &str, echo: &[(&str, &str)], rsy: bool) -> Pdu {
        Pdu {
            opcode: Opcode::Probe,
            rt: false,
            rsy,
            device_id: dev.into(),
            port_id: port.into(),
            echo: echo
                .iter()
                .map(|(d, p)| ((*d).into(), (*p).into()))
                .collect(),
            message_interval: FAST_SECS,
            timeout_interval: None,
            device_name: "peer".into(),
            sequence: Some(1),
        }
    }

    fn sends(a: &[Action]) -> usize {
        a.iter().filter(|x| matches!(x, Action::Send(_))).count()
    }

    #[test]
    fn first_tick_probes_with_resync_then_waits_the_fast_interval() {
        let mut p = Port::new("A", "eth1", "ra");
        let a = p.tick(0);
        let Action::Send(pdu) = &a[0] else { panic!() };
        assert!(pdu.rsy && pdu.opcode == Opcode::Probe);
        assert_eq!(sends(&p.tick(6)), 0);
        assert_eq!(sends(&p.tick(7)), 1);
    }

    #[test]
    fn a_neighbour_that_echoes_us_makes_the_link_bidirectional() {
        let mut p = Port::new("A", "eth1", "ra");
        p.tick(0);
        let a = p.on_pdu(1, &probe("B", "eth2", &[], false));
        // New neighbour: an immediate echo reply, still unknown.
        assert_eq!(sends(&a), 1);
        assert_eq!(p.state(), LinkState::Unknown);
        let a = p.on_pdu(2, &probe("B", "eth2", &[("A", "eth1")], false));
        assert!(a.contains(&Action::State(LinkState::Bidirectional)));
        // The echo list of our next probe names the neighbour.
        let Action::Send(pdu) = p.tick(7).remove(0) else {
            panic!()
        };
        assert_eq!(pdu.echo, [("B".to_string(), "eth2".to_string())]);
    }

    #[test]
    fn an_echo_from_a_new_neighbour_is_answered_once() {
        let mut p = Port::new("A", "eth1", "ra");
        let mut e = probe("B", "eth2", &[("A", "eth1")], false);
        e.opcode = Opcode::Echo;
        // Learned from an Echo: the other end must hear us before its next
        // 7 s probe, or it would judge the link one-way within 5 s.
        assert_eq!(sends(&p.on_pdu(1, &e)), 1);
        assert_eq!(p.state(), LinkState::Bidirectional);
        assert_eq!(sends(&p.on_pdu(2, &e)), 0);
    }

    #[test]
    fn a_neighbour_that_never_echoes_us_is_unidirectional_after_the_window() {
        let mut p = Port::new("A", "eth1", "ra");
        p.on_pdu(10, &probe("B", "eth2", &[], false));
        assert_eq!(p.state(), LinkState::Unknown);
        p.on_pdu(12, &probe("B", "eth2", &[], false));
        assert_eq!(p.state(), LinkState::Unknown);
        let a = p.on_pdu(15, &probe("B", "eth2", &[], false));
        assert!(a.contains(&Action::State(LinkState::Unidirectional)));
        // It recovers when the neighbour starts echoing us.
        let a = p.on_pdu(16, &probe("B", "eth2", &[("A", "eth1")], false));
        assert!(a.contains(&Action::State(LinkState::Bidirectional)));
    }

    #[test]
    fn silence_is_unknown_and_never_unidirectional() {
        let mut p = Port::new("A", "eth1", "ra");
        for t in 0..60 {
            p.tick(t);
        }
        assert_eq!(p.state(), LinkState::Unknown);
    }

    #[test]
    fn neighbours_expire_after_three_intervals_and_flush_removes_at_once() {
        let mut p = Port::new("A", "eth1", "ra");
        p.on_pdu(0, &probe("B", "eth2", &[("A", "eth1")], false));
        assert_eq!(p.state(), LinkState::Bidirectional);
        let a = p.tick(21);
        assert!(a.contains(&Action::State(LinkState::Unknown)));
        assert_eq!(p.neighbours(), []);
        p.on_pdu(30, &probe("B", "eth2", &[("A", "eth1")], false));
        let mut f = probe("B", "eth2", &[], false);
        f.opcode = Opcode::Flush;
        let a = p.on_pdu(31, &f);
        assert!(a.contains(&Action::State(LinkState::Unknown)));
    }

    #[test]
    fn slows_down_only_after_five_bidirectional_probes_and_own_frames_are_ignored() {
        let mut p = Port::new("A", "eth1", "ra");
        assert_eq!(p.on_pdu(0, &probe("A", "eth1", &[], false)), []);
        p.on_pdu(0, &probe("B", "eth2", &[("A", "eth1")], false));
        let mut times = Vec::new();
        let mut t = 0;
        while times.len() < 7 {
            // Keep the neighbour alive.
            p.on_pdu(t, &probe("B", "eth2", &[("A", "eth1")], false));
            if sends(&p.tick(t)) > 0 {
                times.push(t);
            }
            t += 1;
        }
        let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(&gaps[..4], &[7, 7, 7, 7]);
        assert_eq!(gaps[4], 15);
    }

    #[test]
    fn reset_forgets_everything_and_resyncs() {
        let mut p = Port::new("A", "eth1", "ra");
        p.on_pdu(0, &probe("B", "eth2", &[("A", "eth1")], false));
        let a = p.reset(5);
        assert!(a.contains(&Action::State(LinkState::Unknown)));
        assert_eq!(p.neighbours(), []);
        assert_eq!(sends(&p.tick(5)), 1);
    }

    #[test]
    fn flush_pdu_has_no_echo_list() {
        let mut p = Port::new("A", "eth1", "ra");
        p.on_pdu(0, &probe("B", "eth2", &[], false));
        let f = p.flush();
        assert!(f.echo.is_empty() && f.opcode == Opcode::Flush);
    }
}
