//! PIM neighbors of one link, DR election and the LAN Prune Delay values
//! (RFC 7761 4.3).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::codec::{Hello, LanPruneDelay};

/// The holdtime when a Hello has no Holdtime option (4.11: 3.5 x 30 s).
const DEFAULT_HOLDTIME: u16 = 105;
/// `Propagation_delay_default` (4.11).
const PROPAGATION_DELAY_DEFAULT: Duration = Duration::from_millis(500);
/// `t_override_default` (4.11).
const OVERRIDE_INTERVAL_DEFAULT: Duration = Duration::from_millis(2500);

/// One PIM neighbor, as its last Hello told us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    /// The source address of its Hellos.
    pub address: IpAddr,
    /// Option 24: its other addresses.
    pub secondary: Vec<IpAddr>,
    /// Option 19, if sent.
    pub dr_priority: Option<u32>,
    /// Option 20, if sent.
    pub generation_id: Option<u32>,
    /// Option 2, if sent.
    pub lan_prune_delay: Option<LanPruneDelay>,
    /// When its first Hello came.
    pub first_seen: Instant,
    /// When it expires. Holdtime 0xffff gives a time far in the future.
    pub expires: Instant,
}

/// A change in the neighbor set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborEvent {
    /// A new neighbor.
    Up(IpAddr),
    /// A neighbor expired or said goodbye (holdtime 0).
    Down(IpAddr),
    /// A neighbor sent a new generation ID: it restarted (4.3.1).
    Restarted(IpAddr),
}

/// The PIM neighbors of one link and our own DR values.
#[derive(Debug, Clone)]
pub struct Neighbors {
    own: IpAddr,
    own_dr_priority: u32,
    nbrs: BTreeMap<IpAddr, Neighbor>,
}

impl Neighbors {
    /// An empty neighbor set for a link where we use `own`.
    #[must_use]
    pub fn new(own: IpAddr, own_dr_priority: u32) -> Self {
        Self {
            own,
            own_dr_priority,
            nbrs: BTreeMap::new(),
        }
    }

    /// Changes our own address or DR priority.
    pub fn set_own(&mut self, own: IpAddr, dr_priority: u32) {
        self.own = own;
        self.own_dr_priority = dr_priority;
    }

    /// Processes a Hello from `from` (4.3.1). Holdtime 0 is a goodbye. No
    /// Holdtime option means 105 s. Holdtime 0xffff never expires.
    pub fn on_hello(&mut self, now: Instant, from: IpAddr, h: &Hello) -> Vec<NeighborEvent> {
        let holdtime = h.holdtime.unwrap_or(DEFAULT_HOLDTIME);
        if holdtime == 0 {
            return self
                .nbrs
                .remove(&from)
                .map(|_| NeighborEvent::Down(from))
                .into_iter()
                .collect();
        }
        let expires = if holdtime == u16::MAX {
            // ~136 years: "never" for a monotonic clock.
            now + Duration::from_secs(u64::from(u32::MAX))
        } else {
            now + Duration::from_secs(u64::from(holdtime))
        };
        let mut events = Vec::new();
        let first_seen = match self.nbrs.get(&from) {
            None => {
                events.push(NeighborEvent::Up(from));
                now
            }
            Some(old) => {
                if matches!((old.generation_id, h.generation_id), (Some(a), Some(b)) if a != b) {
                    events.push(NeighborEvent::Restarted(from));
                }
                old.first_seen
            }
        };
        let n = Neighbor {
            address: from,
            secondary: h.secondary.clone(),
            dr_priority: h.dr_priority,
            generation_id: h.generation_id,
            lan_prune_delay: h.lan_prune_delay,
            first_seen,
            expires,
        };
        self.nbrs.insert(from, n);
        events
    }

    /// Removes the neighbors whose holdtime has passed.
    pub fn poll(&mut self, now: Instant) -> Vec<NeighborEvent> {
        let gone: Vec<IpAddr> = self
            .nbrs
            .values()
            .filter(|n| n.expires <= now)
            .map(|n| n.address)
            .collect();
        for a in &gone {
            self.nbrs.remove(a);
        }
        gone.into_iter().map(NeighborEvent::Down).collect()
    }

    /// When the next neighbor expires.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.nbrs.values().map(|n| n.expires).min()
    }

    /// The DR (4.3.2). When every neighbor sent a DR priority, the highest
    /// priority wins, then the highest address. Else the highest address.
    #[must_use]
    pub fn dr(&self) -> IpAddr {
        let all_priority = self.nbrs.values().all(|n| n.dr_priority.is_some());
        let own = (
            if all_priority {
                self.own_dr_priority
            } else {
                0
            },
            self.own,
        );
        self.nbrs
            .values()
            .map(|n| {
                (
                    if all_priority {
                        n.dr_priority.unwrap_or(0)
                    } else {
                        0
                    },
                    n.address,
                )
            })
            .chain([own])
            .max()
            .map_or(self.own, |(_, a)| a)
    }

    /// True if we are the DR.
    #[must_use]
    pub fn is_dr(&self) -> bool {
        self.dr() == self.own
    }

    /// The neighbor with this primary or secondary address.
    #[must_use]
    pub fn get(&self, addr: IpAddr) -> Option<&Neighbor> {
        self.nbrs
            .get(&addr)
            .or_else(|| self.nbrs.values().find(|n| n.secondary.contains(&addr)))
    }

    /// Every neighbor, sorted by address.
    #[must_use]
    pub fn list(&self) -> Vec<&Neighbor> {
        self.nbrs.values().collect()
    }

    /// True if every neighbor sent the LAN Prune Delay option (4.3.3).
    #[must_use]
    pub fn lan_delay_enabled(&self) -> bool {
        self.nbrs.values().all(|n| n.lan_prune_delay.is_some())
    }

    fn delays(&self) -> impl Iterator<Item = LanPruneDelay> + '_ {
        self.nbrs.values().filter_map(|n| n.lan_prune_delay)
    }

    /// The largest propagation delay of the link, ours included (4.3.3).
    /// Without the option on every neighbor: the default, 500 ms.
    #[must_use]
    pub fn effective_propagation_delay(&self) -> Duration {
        if !self.lan_delay_enabled() {
            return PROPAGATION_DELAY_DEFAULT;
        }
        self.delays()
            .map(|d| Duration::from_millis(u64::from(d.propagation_delay_ms)))
            .fold(PROPAGATION_DELAY_DEFAULT, Duration::max)
    }

    /// The largest override interval of the link, ours included (4.3.3).
    /// Without the option on every neighbor: the default, 2500 ms.
    #[must_use]
    pub fn effective_override_interval(&self) -> Duration {
        if !self.lan_delay_enabled() {
            return OVERRIDE_INTERVAL_DEFAULT;
        }
        self.delays()
            .map(|d| Duration::from_millis(u64::from(d.override_interval_ms)))
            .fold(OVERRIDE_INTERVAL_DEFAULT, Duration::max)
    }

    /// Join suppression (4.3.3): it stops only when every neighbor sent the
    /// LAN Prune Delay option with the T bit set.
    #[must_use]
    pub fn suppression_enabled(&self) -> bool {
        !(self.lan_delay_enabled() && !self.nbrs.is_empty() && self.delays().all(|d| d.t_bit))
    }
}

/// The Hello holdtime for a Hello interval: 3.5 x the interval (4.11),
/// at most 0xfffe (0xffff means "never expires").
#[must_use]
pub fn hello_holdtime(hello_interval: Duration) -> u16 {
    let secs = hello_interval.as_millis().saturating_mul(7) / 2000;
    u16::try_from(secs).unwrap_or(u16::MAX).min(0xfffe)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hello(prio: Option<u32>, genid: Option<u32>) -> Hello {
        Hello {
            holdtime: Some(30),
            dr_priority: prio,
            generation_id: genid,
            ..Hello::default()
        }
    }

    fn delay(t_bit: bool, prop: u16, over: u16) -> LanPruneDelay {
        LanPruneDelay {
            t_bit,
            propagation_delay_ms: prop,
            override_interval_ms: over,
        }
    }

    #[test]
    fn up_restart_goodbye_expiry() {
        let t0 = Instant::now();
        let mut n = Neighbors::new(a("10.0.0.1"), 1);
        let peer = a("10.0.0.2");
        assert_eq!(
            n.on_hello(t0, peer, &hello(None, Some(1))),
            [NeighborEvent::Up(peer)]
        );
        assert_eq!(n.on_hello(t0, peer, &hello(None, Some(1))), []);
        let later = t0 + Duration::from_secs(5);
        assert_eq!(
            n.on_hello(later, peer, &hello(None, Some(2))),
            [NeighborEvent::Restarted(peer)]
        );
        assert_eq!(n.get(peer).unwrap().first_seen, t0);
        assert_eq!(n.next_deadline(), Some(later + Duration::from_secs(30)));
        assert_eq!(n.poll(later + Duration::from_secs(29)), []);
        assert_eq!(
            n.poll(later + Duration::from_secs(30)),
            [NeighborEvent::Down(peer)]
        );
        assert_eq!(n.next_deadline(), None);
        // A goodbye removes a known neighbor; for an unknown one it does nothing.
        n.on_hello(t0, peer, &hello(None, None));
        let bye = Hello {
            holdtime: Some(0),
            ..Hello::default()
        };
        assert_eq!(n.on_hello(t0, peer, &bye), [NeighborEvent::Down(peer)]);
        assert_eq!(n.on_hello(t0, peer, &bye), []);
    }

    #[test]
    fn holdtime_defaults_and_forever() {
        let t0 = Instant::now();
        let mut n = Neighbors::new(a("10.0.0.1"), 1);
        n.on_hello(t0, a("10.0.0.2"), &Hello::default());
        assert_eq!(
            n.get(a("10.0.0.2")).unwrap().expires,
            t0 + Duration::from_secs(105)
        );
        n.on_hello(
            t0,
            a("10.0.0.3"),
            &Hello {
                holdtime: Some(0xffff),
                ..Hello::default()
            },
        );
        assert!(
            n.get(a("10.0.0.3")).unwrap().expires
                > t0 + Duration::from_secs(u64::from(u32::MAX) - 1)
        );
    }

    #[test]
    fn dr_election() {
        let t0 = Instant::now();
        let mut n = Neighbors::new(a("10.0.0.5"), 1);
        assert!(n.is_dr());
        n.on_hello(t0, a("10.0.0.2"), &hello(Some(10), None));
        assert_eq!(n.dr(), a("10.0.0.2"), "highest priority");
        n.on_hello(t0, a("10.0.0.9"), &hello(Some(10), None));
        assert_eq!(n.dr(), a("10.0.0.9"), "same priority: highest address");
        n.on_hello(t0, a("10.0.0.3"), &hello(None, None));
        assert_eq!(n.dr(), a("10.0.0.9"), "one without priority: address only");
        n.set_own(a("10.0.0.10"), 0);
        assert!(n.is_dr());
    }

    #[test]
    fn get_by_secondary_and_list() {
        let t0 = Instant::now();
        let mut n = Neighbors::new(a("10.0.0.1"), 1);
        let h = Hello {
            secondary: vec![a("192.0.2.1")],
            ..hello(None, None)
        };
        n.on_hello(t0, a("10.0.0.3"), &h);
        n.on_hello(t0, a("10.0.0.2"), &hello(None, None));
        assert_eq!(n.get(a("192.0.2.1")).unwrap().address, a("10.0.0.3"));
        assert!(n.get(a("192.0.2.9")).is_none());
        let order: Vec<IpAddr> = n.list().iter().map(|x| x.address).collect();
        assert_eq!(order, [a("10.0.0.2"), a("10.0.0.3")]);
    }

    #[test]
    fn lan_prune_delay() {
        let t0 = Instant::now();
        let mut n = Neighbors::new(a("10.0.0.1"), 1);
        assert!(n.lan_delay_enabled());
        assert!(n.suppression_enabled(), "no neighbor: suppression stays on");
        let with = |d| Hello {
            lan_prune_delay: d,
            ..hello(None, None)
        };
        n.on_hello(t0, a("10.0.0.2"), &with(Some(delay(true, 800, 1000))));
        assert!(n.lan_delay_enabled());
        assert_eq!(n.effective_propagation_delay(), Duration::from_millis(800));
        assert_eq!(n.effective_override_interval(), Duration::from_millis(2500));
        assert!(!n.suppression_enabled(), "every neighbor has T");
        n.on_hello(t0, a("10.0.0.3"), &with(Some(delay(false, 100, 4000))));
        assert_eq!(n.effective_override_interval(), Duration::from_millis(4000));
        assert!(n.suppression_enabled(), "one neighbor without T");
        n.on_hello(t0, a("10.0.0.4"), &with(None));
        assert!(!n.lan_delay_enabled());
        assert_eq!(n.effective_propagation_delay(), Duration::from_millis(500));
        assert_eq!(n.effective_override_interval(), Duration::from_millis(2500));
        assert!(n.suppression_enabled());
    }

    #[test]
    fn holdtime_from_interval() {
        assert_eq!(hello_holdtime(Duration::from_secs(30)), 105);
        assert_eq!(hello_holdtime(Duration::from_secs(1)), 3);
        assert_eq!(hello_holdtime(Duration::from_secs(100_000)), 0xfffe);
    }
}
