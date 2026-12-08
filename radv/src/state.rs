//! What the query server shows: one `LinkStatus` per advertising link, written
//! by the link tasks and read by `server`. Pure (`now` is passed in).

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_proto::schema::{RaPreference, RaProfile};
use nos_proto::{RadvForeignRouter, RadvLinkAdvertisement, RadvLinkStats, RadvNeighbour};
use tokio::sync::watch;

use crate::packet::Ra;

/// Foreign routers remembered per link; a hostile segment cannot grow the table.
const MAX_FOREIGN: usize = 64;
/// A router not heard for the largest router lifetime is gone.
const FOREIGN_TTL: Duration = Duration::from_mins(150);

struct Foreign {
    ra: Ra,
    inconsistent: bool,
    seen: Instant,
}

pub struct LinkStatus {
    profile: RaProfile,
    stats: RadvLinkStats,
    last_ra: Option<Instant>,
    foreign: HashMap<Ipv6Addr, Foreign>,
    ifindex: u32,
}

impl LinkStatus {
    pub fn new(profile: RaProfile) -> Self {
        Self {
            profile,
            stats: RadvLinkStats::default(),
            last_ra: None,
            foreign: HashMap::new(),
            ifindex: 0,
        }
    }

    /// The kernel device's ifindex (the scope id of its link-local sources).
    pub fn set_ifindex(&mut self, ifindex: u32) {
        self.ifindex = ifindex;
    }

    #[cfg(test)]
    pub fn stats(&self) -> &RadvLinkStats {
        &self.stats
    }

    pub fn set_profile(&mut self, profile: RaProfile) {
        self.profile = profile;
    }

    pub fn ra_sent(&mut self, now: Instant, solicited: bool) {
        self.last_ra = Some(now);
        if solicited {
            self.stats.ras_solicited += 1;
        } else {
            self.stats.ras_unsolicited += 1;
        }
    }

    pub fn final_sent(&mut self) {
        self.stats.ras_final += 1;
    }

    pub fn rs(&mut self, valid: bool) {
        if valid {
            self.stats.rs_received += 1;
        } else {
            self.stats.rs_invalid += 1;
        }
    }

    pub fn ra_invalid(&mut self) {
        self.stats.ra_invalid += 1;
    }

    pub fn ra_received(&mut self, src: Ipv6Addr, ra: Ra, inconsistent: bool, now: Instant) {
        self.stats.ra_received += 1;
        if inconsistent {
            self.stats.inconsistencies += 1;
        }
        self.foreign
            .retain(|_, f| now.saturating_duration_since(f.seen) < FOREIGN_TTL);
        if self.foreign.len() < MAX_FOREIGN || self.foreign.contains_key(&src) {
            self.foreign.insert(
                src,
                Foreign {
                    ra,
                    inconsistent,
                    seen: now,
                },
            );
        }
    }

    fn advertisement(&self, interface: &str, now: Instant) -> RadvLinkAdvertisement {
        let p = &self.profile;
        let mut foreign_routers: Vec<RadvForeignRouter> = self
            .foreign
            .iter()
            .map(|(src, f)| RadvForeignRouter {
                source: *src,
                router_lifetime: f.ra.router_lifetime,
                managed: f.ra.managed,
                other_config: f.ra.other,
                preference: match f.ra.prf {
                    0b01 => RaPreference::High,
                    0b11 => RaPreference::Low,
                    _ => RaPreference::Medium,
                },
                inconsistent: f.inconsistent,
                age_secs: now.saturating_duration_since(f.seen).as_secs(),
            })
            .collect();
        foreign_routers.sort_by_key(|f| f.source);
        RadvLinkAdvertisement {
            interface: interface.to_string(),
            profile: p.name.clone(),
            max_interval: p.max_interval,
            min_interval: p.effective_min_interval(),
            router_lifetime: p.effective_router_lifetime(),
            hop_limit: p.hop_limit,
            managed: p.managed,
            other_config: p.other_config,
            preference: p.preference,
            reachable_time: p.reachable_time,
            retrans_timer: p.retrans_timer,
            prefixes: p.prefixes.clone(),
            rdnss: p.rdnss.clone(),
            dnssl: p.dnssl.clone(),
            last_ra_age_secs: self
                .last_ra
                .map(|t| now.saturating_duration_since(t).as_secs()),
            foreign_routers,
        }
    }
}

/// Shared between the link tasks (writers) and the server; the std mutex is
/// never held across an `.await`.
#[derive(Clone)]
pub struct Shared(Arc<Inner>);

struct Inner {
    links: Mutex<BTreeMap<String, LinkStatus>>,
    /// Bumped whenever the set of heard routers may have changed, so a
    /// `SubscribeNeighbours` push can re-send (#1742).
    changed: watch::Sender<u64>,
}

impl Default for Shared {
    fn default() -> Self {
        Self(Arc::new(Inner {
            links: Mutex::new(BTreeMap::new()),
            changed: watch::channel(0).0,
        }))
    }
}

impl Shared {
    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, LinkStatus>> {
        self.0.links.lock().unwrap()
    }

    fn bump(&self) {
        self.0.changed.send_modify(|g| *g += 1);
    }

    /// A receiver that wakes on every change of the neighbour set.
    pub fn watch_neighbours(&self) -> watch::Receiver<u64> {
        self.0.changed.subscribe()
    }

    pub fn start(&self, interface: &str, profile: RaProfile) {
        self.map()
            .insert(interface.to_string(), LinkStatus::new(profile));
        self.bump();
    }

    pub fn stop(&self, interface: &str) {
        self.map().remove(interface);
        self.bump();
    }

    /// Runs `f` on the link's status, if it is still registered. Every
    /// update wakes the neighbour watchers; they compare snapshots.
    pub fn update<R>(&self, interface: &str, f: impl FnOnce(&mut LinkStatus) -> R) -> Option<R> {
        let r = self.map().get_mut(interface).map(f);
        if r.is_some() {
            self.bump();
        }
        r
    }

    /// Every router heard on a link whose ifindex is known, ordered by
    /// (interface, source); ages are rounded to seconds so a snapshot only
    /// changes when the set does or a router is heard again.
    pub fn neighbours(&self, now: Instant) -> Vec<RadvNeighbour> {
        self.map()
            .iter()
            .filter(|(_, s)| s.ifindex != 0)
            .flat_map(|(i, s)| {
                let mut v: Vec<_> = s
                    .foreign
                    .iter()
                    .filter(|(_, f)| now.saturating_duration_since(f.seen) < FOREIGN_TTL)
                    .map(|(src, f)| RadvNeighbour {
                        interface: i.clone(),
                        ifindex: s.ifindex,
                        source: *src,
                        age_secs: now.saturating_duration_since(f.seen).as_secs(),
                    })
                    .collect();
                v.sort_by_key(|n| n.source);
                v
            })
            .collect()
    }

    /// Ordered by interface (the map's order).
    pub fn advertisements(&self, now: Instant) -> Vec<RadvLinkAdvertisement> {
        self.map()
            .iter()
            .map(|(i, s)| s.advertisement(i, now))
            .collect()
    }

    pub fn statistics(&self) -> Vec<RadvLinkStats> {
        self.map()
            .iter()
            .map(|(i, s)| RadvLinkStats {
                interface: i.clone(),
                ..s.stats.clone()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_snapshots() {
        let sh = Shared::default();
        let t = Instant::now();
        sh.start("eth1", RaProfile::default());
        sh.start("eth0", RaProfile::default());
        sh.update("eth1", |s| {
            s.ra_sent(t, false);
            s.ra_sent(t, true);
            s.final_sent();
            s.rs(true);
            s.rs(false);
            s.ra_invalid();
            let ra = Ra {
                prf: 0b11,
                router_lifetime: 30,
                ..Ra::default()
            };
            s.ra_received("fe80::2".parse().unwrap(), ra.clone(), true, t);
            s.ra_received("fe80::1".parse().unwrap(), ra, false, t);
        });
        assert!(sh.update("gone", |_| ()).is_none());
        let st = sh.statistics();
        assert_eq!(st[0].interface, "eth0");
        let e = &st[1];
        assert_eq!((e.ras_unsolicited, e.ras_solicited, e.ras_final), (1, 1, 1));
        assert_eq!((e.rs_received, e.rs_invalid, e.ra_invalid), (1, 1, 1));
        assert_eq!((e.ra_received, e.inconsistencies), (2, 1));
        let ad = sh.advertisements(t + Duration::from_secs(5));
        assert_eq!(ad[0].last_ra_age_secs, None);
        assert_eq!(ad[1].last_ra_age_secs, Some(5));
        let f = &ad[1].foreign_routers;
        assert_eq!(f[0].source.to_string(), "fe80::1");
        assert!(f[1].inconsistent && !f[0].inconsistent);
        assert_eq!(f[1].preference, RaPreference::Low);
        assert_eq!(f[1].age_secs, 5);
        // neighbours need an ifindex
        assert_eq!(sh.neighbours(t).len(), 0);
        sh.update("eth1", |s| s.set_ifindex(4));
        let rx = sh.watch_neighbours();
        let n = sh.neighbours(t + Duration::from_secs(3));
        assert_eq!(n.len(), 2);
        assert_eq!(
            (n[0].ifindex, n[0].age_secs, n[0].source.to_string()),
            (4, 3, "fe80::1".into())
        );
        assert!(!rx.has_changed().unwrap());
        sh.stop("eth1");
        assert!(rx.has_changed().unwrap());
        assert_eq!(sh.statistics().len(), 1);
    }

    #[test]
    fn foreign_table_is_bounded_and_ages_out() {
        let mut s = LinkStatus::new(RaProfile::default());
        let t = Instant::now();
        for i in 0..70u16 {
            s.ra_received(
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i),
                Ra::default(),
                false,
                t,
            );
        }
        assert_eq!(s.foreign.len(), MAX_FOREIGN);
        // An already-known router still refreshes when the table is full.
        s.ra_received(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3),
            Ra::default(),
            true,
            t,
        );
        assert!(s.foreign[&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3)].inconsistent);
        s.ra_received(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 99),
            Ra::default(),
            false,
            t + FOREIGN_TTL,
        );
        assert_eq!(s.foreign.len(), 1);
        s.set_profile(RaProfile {
            name: "p".into(),
            ..RaProfile::default()
        });
        assert_eq!(s.advertisement("x", t).profile, "p");
    }
}
