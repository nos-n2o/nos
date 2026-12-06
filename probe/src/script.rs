//! Which probe goes out next: ping counts up, mtr walks the TTLs once per
//! cycle, traceroute walks them `queries` times each. Pure.

use nos_proto::ProbeKind;

use crate::limits::Plan;

/// One probe to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// Probe number, from 1.
    pub seq: u16,
    /// TTL / hop limit.
    pub ttl: u8,
    /// The first probe of an mtr cycle after the first.
    pub new_cycle: bool,
    /// The last probe of its ping or mtr cycle: wait the interval now.
    pub end_of_round: bool,
}

/// The send order of one session.
pub struct Script {
    kind: ProbeKind,
    count: u32,
    ping_ttl: u8,
    limit: u8,
    queries: u8,
    seq: u16,
    cycle: u32,
    hop: u8,
    query: u8,
    stopped: bool,
}

impl Script {
    /// The script of a validated plan.
    #[must_use]
    pub fn new(plan: &Plan) -> Self {
        Self {
            kind: plan.kind,
            count: plan.count,
            ping_ttl: plan.ttl,
            limit: plan.max_hops,
            queries: plan.queries,
            seq: 0,
            cycle: 0,
            hop: 0,
            query: 0,
            stopped: false,
        }
    }

    /// The path ends at hop `ttl`: send nothing beyond it.
    pub fn reached(&mut self, ttl: u8) {
        match self.kind {
            ProbeKind::Mtr => self.limit = self.limit.min(ttl),
            ProbeKind::Traceroute => self.stopped = true,
            ProbeKind::Ping => {}
        }
    }

    /// The next probe, `None` when the session has sent them all.
    pub fn next_probe(&mut self) -> Option<Probe> {
        if self.stopped {
            return None;
        }
        let mut new_cycle = false;
        let (ttl, end) = match self.kind {
            ProbeKind::Ping => {
                if u32::from(self.seq) >= self.count {
                    return None;
                }
                (self.ping_ttl, true)
            }
            ProbeKind::Mtr => {
                if self.hop >= self.limit {
                    self.cycle += 1;
                    self.hop = 0;
                }
                if self.cycle >= self.count {
                    return None;
                }
                new_cycle = self.hop == 0 && self.cycle > 0;
                self.hop += 1;
                (self.hop, self.hop >= self.limit)
            }
            ProbeKind::Traceroute => {
                if self.query == 0 {
                    self.hop += 1;
                    if self.hop > self.limit {
                        return None;
                    }
                }
                self.query = (self.query + 1) % self.queries;
                (self.hop, false)
            }
        };
        self.seq += 1;
        Some(Probe {
            seq: self.seq,
            ttl,
            new_cycle,
            end_of_round: end,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::plan;
    use nos_proto::schema::ProbePolicy;
    use nos_proto::ProbeSpec;

    fn script(kind: ProbeKind, f: impl Fn(&mut ProbeSpec)) -> Script {
        let mut s = ProbeSpec {
            kind,
            host: "192.0.2.1".parse().unwrap(),
            routing_table: None,
            source: None,
            count: None,
            size: None,
            interval_ms: None,
            timeout_ms: None,
            ttl: None,
            max_hops: None,
            queries: None,
            method: None,
            df_bit: false,
        };
        f(&mut s);
        Script::new(&plan(&s, &ProbePolicy::default()).unwrap())
    }

    fn all(s: &mut Script) -> Vec<(u16, u8)> {
        std::iter::from_fn(|| s.next_probe())
            .map(|p| (p.seq, p.ttl))
            .collect()
    }

    #[test]
    fn ping_counts() {
        let mut s = script(ProbeKind::Ping, |s| {
            s.count = Some(3);
            s.ttl = Some(9);
        });
        assert_eq!(all(&mut s), vec![(1, 9), (2, 9), (3, 9)]);
    }

    #[test]
    fn traceroute_sends_queries_per_hop_then_stops_at_the_end() {
        let mut s = script(ProbeKind::Traceroute, |s| {
            s.max_hops = Some(3);
            s.queries = Some(2);
        });
        assert_eq!(
            all(&mut s),
            vec![(1, 1), (2, 1), (3, 2), (4, 2), (5, 3), (6, 3)]
        );
        let mut s = script(ProbeKind::Traceroute, |s| s.queries = Some(2));
        s.next_probe();
        s.next_probe();
        s.next_probe();
        s.reached(2);
        assert!(s.next_probe().is_none());
    }

    #[test]
    fn mtr_cycles_and_shrinks_at_the_destination() {
        let mut s = script(ProbeKind::Mtr, |s| {
            s.count = Some(2);
            s.max_hops = Some(3);
        });
        let a = s.next_probe().unwrap();
        assert!(!a.new_cycle && !a.end_of_round);
        s.next_probe();
        s.reached(2);
        // The cycle ends at hop 2 now.
        let rest: Vec<_> = std::iter::from_fn(|| s.next_probe()).collect();
        let ttls: Vec<_> = rest.iter().map(|p| p.ttl).collect();
        assert_eq!(ttls, vec![1, 2]);
        assert!(rest[0].new_cycle && rest[1].end_of_round);
    }
}
