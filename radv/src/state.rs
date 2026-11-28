//! What the query server shows: one `LinkStatus` per advertising link, written
//! by the link tasks and read by `server`. Pure (`now` is passed in).

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_proto::schema::{RaPreference, RaProfile};
use nos_proto::{RadvForeignRouter, RadvLinkAdvertisement, RadvLinkStats};

use crate::packet::Ra;

/// Foreign routers remembered per link; a hostile segment cannot grow the table.
const MAX_FOREIGN: usize = 64;
/// A router not heard for the largest router lifetime is gone.
const FOREIGN_TTL: Duration = Duration::from_secs(9000);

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
}

impl LinkStatus {
    pub fn new(profile: RaProfile) -> Self {
        Self {
            profile,
            stats: RadvLinkStats::default(),
            last_ra: None,
            foreign: HashMap::new(),
        }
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
#[derive(Clone, Default)]
pub struct Shared(Arc<Mutex<BTreeMap<String, LinkStatus>>>);

impl Shared {
    pub fn start(&self, interface: &str, profile: RaProfile) {
        self.0
            .lock()
            .unwrap()
            .insert(interface.to_string(), LinkStatus::new(profile));
    }

    pub fn stop(&self, interface: &str) {
        self.0.lock().unwrap().remove(interface);
    }

    /// Runs `f` on the link's status, if it is still registered.
    pub fn update<R>(&self, interface: &str, f: impl FnOnce(&mut LinkStatus) -> R) -> Option<R> {
        self.0.lock().unwrap().get_mut(interface).map(f)
    }

    /// Ordered by interface (the map's order).
    pub fn advertisements(&self, now: Instant) -> Vec<RadvLinkAdvertisement> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(i, s)| s.advertisement(i, now))
            .collect()
    }

    pub fn statistics(&self) -> Vec<RadvLinkStats> {
        self.0
            .lock()
            .unwrap()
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
        sh.stop("eth1");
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
