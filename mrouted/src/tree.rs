//! PIM join state of one table and family (RFC 7761 4.1, 4.5), pure:
//! downstream `(S,G)`/`(*,G)` joins per link with their holdtimes, LAN
//! prune-pending, and `(S,G,rpt)` prunes. The upstream side is derived from
//! it on demand (`engine`), so it has no state machine of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::pim::codec::JoinPrune;

/// A downstream join state key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// `(S,G)`.
    Sg(IpAddr, IpAddr),
    /// `(*,G)`.
    StarG(IpAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Downstream {
    expires: Instant,
    /// A Prune was heard on a LAN: removed at this time unless a Join
    /// overrides it first (4.5.3, Prune-Pending).
    prune_at: Option<Instant>,
}

/// The downstream join state.
#[derive(Debug, Default)]
pub struct Tree {
    joins: BTreeMap<Key, BTreeMap<u32, Downstream>>,
    rpt_prunes: BTreeMap<(IpAddr, IpAddr), BTreeMap<u32, Instant>>,
}

impl Tree {
    /// A Join for `key` on `link`; true when the link is new for `key`.
    pub fn join(&mut self, now: Instant, key: Key, link: u32, holdtime: Duration) -> bool {
        let e = self.joins.entry(key).or_default();
        let new = !e.contains_key(&link);
        e.insert(
            link,
            Downstream {
                expires: now + holdtime,
                prune_at: None,
            },
        );
        new
    }

    /// A Prune for `key` on `link`: gone now (`delay` zero) or after the
    /// LAN's override interval. True when the state changed now.
    pub fn prune(&mut self, now: Instant, key: Key, link: u32, delay: Duration) -> bool {
        let Some(e) = self.joins.get_mut(&key) else {
            return false;
        };
        if delay.is_zero() {
            let gone = e.remove(&link).is_some();
            if e.is_empty() {
                self.joins.remove(&key);
            }
            return gone;
        }
        if let Some(d) = e.get_mut(&link) {
            d.prune_at.get_or_insert(now + delay);
        }
        false
    }

    /// An `(S,G,rpt)` Prune on `link` (4.5.4): `link` leaves the shared-tree
    /// olist of `(S,G)` for `holdtime`.
    pub fn rpt_prune(
        &mut self,
        now: Instant,
        s: IpAddr,
        g: IpAddr,
        link: u32,
        holdtime: Duration,
    ) -> bool {
        self.rpt_prunes
            .entry((s, g))
            .or_default()
            .insert(link, now + holdtime)
            .is_none()
    }

    /// An `(S,G,rpt)` Join on `link` cancels its prune.
    pub fn rpt_join(&mut self, s: IpAddr, g: IpAddr, link: u32) -> bool {
        let Some(e) = self.rpt_prunes.get_mut(&(s, g)) else {
            return false;
        };
        let gone = e.remove(&link).is_some();
        if e.is_empty() {
            self.rpt_prunes.remove(&(s, g));
        }
        gone
    }

    /// Applies one received Join/Prune message heard on `link`. `ours`: it
    /// is addressed to us (else it only matters for override, which the
    /// engine handles). `prune_delay`: zero on a link with one neighbor.
    pub fn apply(
        &mut self,
        now: Instant,
        link: u32,
        jp: &JoinPrune,
        prune_delay: Duration,
    ) -> bool {
        let hold = Duration::from_secs(u64::from(jp.holdtime));
        let mut changed = false;
        for grp in &jp.groups {
            let g = grp.group;
            for j in &grp.joins {
                changed |= match (j.wildcard, j.rpt) {
                    (true, _) => self.join(now, Key::StarG(g), link, hold),
                    (false, true) => self.rpt_join(j.addr, g, link),
                    (false, false) => self.join(now, Key::Sg(j.addr, g), link, hold),
                };
            }
            for p in &grp.prunes {
                changed |= match (p.wildcard, p.rpt) {
                    (true, _) => self.prune(now, Key::StarG(g), link, prune_delay),
                    (false, true) => self.rpt_prune(now, p.addr, g, link, hold),
                    (false, false) => self.prune(now, Key::Sg(p.addr, g), link, prune_delay),
                };
            }
        }
        changed
    }

    /// Expires joins, pending prunes and `(S,G,rpt)` prunes; true if any.
    pub fn poll(&mut self, now: Instant) -> bool {
        let mut changed = false;
        self.joins.retain(|_, links| {
            links.retain(|_, d| {
                let live = d.expires > now && d.prune_at.is_none_or(|t| t > now);
                changed |= !live;
                live
            });
            !links.is_empty()
        });
        self.rpt_prunes.retain(|_, links| {
            links.retain(|_, t| {
                changed |= *t <= now;
                *t > now
            });
            !links.is_empty()
        });
        changed
    }

    /// The earliest expiry.
    pub fn next_deadline(&self) -> Option<Instant> {
        let joins = self
            .joins
            .values()
            .flat_map(BTreeMap::values)
            .map(|d| d.prune_at.map_or(d.expires, |p| p.min(d.expires)));
        let prunes = self.rpt_prunes.values().flat_map(BTreeMap::values).copied();
        joins.chain(prunes).min()
    }

    /// The links joined for `key`.
    pub fn links(&self, key: Key) -> BTreeSet<u32> {
        self.joins
            .get(&key)
            .map(|l| l.keys().copied().collect())
            .unwrap_or_default()
    }

    /// The links that `(S,G,rpt)`-pruned `(s, g)`.
    pub fn rpt_pruned(&self, s: IpAddr, g: IpAddr) -> BTreeSet<u32> {
        self.rpt_prunes
            .get(&(s, g))
            .map(|l| l.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Every key with join state.
    pub fn keys(&self) -> Vec<Key> {
        self.joins.keys().copied().collect()
    }

    /// Drops every state on `link` (the link left PIM or lost its neighbor).
    pub fn remove_link(&mut self, link: u32) {
        for l in self.joins.values_mut() {
            l.remove(&link);
        }
        self.joins.retain(|_, l| !l.is_empty());
        for l in self.rpt_prunes.values_mut() {
            l.remove(&link);
        }
        self.rpt_prunes.retain(|_, l| !l.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pim::codec::{EncodedSource, JpGroup};

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn src(addr: &str, wildcard: bool, rpt: bool) -> EncodedSource {
        EncodedSource {
            addr: a(addr),
            mask_len: 32,
            sparse: true,
            wildcard,
            rpt,
        }
    }

    fn jp(joins: Vec<EncodedSource>, prunes: Vec<EncodedSource>) -> JoinPrune {
        JoinPrune {
            upstream: a("10.0.0.1"),
            holdtime: 210,
            groups: vec![JpGroup {
                group: a("239.1.1.1"),
                mask_len: 32,
                joins,
                prunes,
            }],
        }
    }

    #[test]
    fn joins_prunes_and_expiry() {
        let t0 = Instant::now();
        let g = a("239.1.1.1");
        let s = a("10.9.9.9");
        let mut t = Tree::default();
        assert!(t.apply(
            t0,
            3,
            &jp(
                vec![src("10.1.1.1", true, true), src("10.9.9.9", false, false)],
                vec![]
            ),
            Duration::ZERO
        ));
        assert_eq!(t.links(Key::StarG(g)), BTreeSet::from([3]));
        assert_eq!(t.links(Key::Sg(s, g)), BTreeSet::from([3]));
        assert_eq!(t.keys().len(), 2);
        // A refresh is not a change.
        assert!(!t.apply(
            t0,
            3,
            &jp(vec![src("10.9.9.9", false, false)], vec![]),
            Duration::ZERO
        ));
        // rpt prune then rpt join.
        assert!(t.apply(
            t0,
            3,
            &jp(vec![], vec![src("10.9.9.9", false, true)]),
            Duration::ZERO
        ));
        assert_eq!(t.rpt_pruned(s, g), BTreeSet::from([3]));
        assert!(t.apply(
            t0,
            3,
            &jp(vec![src("10.9.9.9", false, true)], vec![]),
            Duration::ZERO
        ));
        assert_eq!(t.rpt_pruned(s, g).len(), 0);
        assert!(!t.rpt_join(s, g, 3));
        // Immediate prune of (S,G).
        assert!(t.apply(
            t0,
            3,
            &jp(vec![], vec![src("10.9.9.9", false, false)]),
            Duration::ZERO
        ));
        assert_eq!(t.links(Key::Sg(s, g)).len(), 0);
        assert!(!t.prune(t0, Key::Sg(s, g), 3, Duration::ZERO));
        // LAN prune of (*,G): pending, overridden by a join, then pending again and expired.
        assert!(!t.apply(
            t0,
            3,
            &jp(vec![], vec![src("10.1.1.1", true, true)]),
            Duration::from_secs(3)
        ));
        assert_eq!(t.next_deadline(), Some(t0 + Duration::from_secs(3)));
        t.join(t0, Key::StarG(g), 3, Duration::from_secs(210));
        assert!(!t.poll(t0 + Duration::from_secs(4)));
        t.prune(t0, Key::StarG(g), 3, Duration::from_secs(3));
        assert!(t.poll(t0 + Duration::from_secs(4)));
        assert_eq!(t.keys().len(), 0);
        assert_eq!(t.next_deadline(), None);
    }

    #[test]
    fn holdtime_and_rpt_prune_expire_and_links_are_removed() {
        let t0 = Instant::now();
        let (s, g) = (a("10.9.9.9"), a("239.1.1.1"));
        let mut t = Tree::default();
        t.join(t0, Key::Sg(s, g), 1, Duration::from_secs(10));
        t.join(t0, Key::Sg(s, g), 2, Duration::from_secs(100));
        assert!(t.rpt_prune(t0, s, g, 1, Duration::from_secs(5)));
        assert_eq!(t.next_deadline(), Some(t0 + Duration::from_secs(5)));
        assert!(t.poll(t0 + Duration::from_secs(11)));
        assert_eq!(t.links(Key::Sg(s, g)), BTreeSet::from([2]));
        assert_eq!(t.rpt_pruned(s, g).len(), 0);
        t.rpt_prune(t0, s, g, 2, Duration::from_secs(50));
        t.remove_link(2);
        assert_eq!(t.keys().len(), 0);
        assert_eq!(t.rpt_pruned(s, g).len(), 0);
        assert!(!t.poll(t0));
    }
}
