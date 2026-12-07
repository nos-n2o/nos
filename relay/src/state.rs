//! Counters per link and family, shared by the relay tasks and the IPC server.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nos_proto::{RelayLinkStatus, RelayStatus};

/// One thing to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    Request,
    Reply,
    Malformed,
    HopLimit,
    GiaddrSpoof,
    Option82Present,
    NoAddress,
    RateLimited,
    Unmatched,
    ServerUnreachable,
    Option82Skipped,
}

/// `v4` or `v6`.
pub type Family = &'static str;

#[derive(Clone, Default)]
pub struct Shared(Arc<Mutex<BTreeMap<(String, Family), RelayLinkStatus>>>);

impl Shared {
    fn with<R>(&self, f: impl FnOnce(&mut BTreeMap<(String, Family), RelayLinkStatus>) -> R) -> R {
        f(&mut self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Starts (or keeps) the rows of a link.
    pub fn register(&self, interface: &str, profile: &str, family: Family) {
        self.with(|m| {
            let e = m.entry((interface.to_string(), family)).or_default();
            e.interface = interface.to_string();
            e.profile = profile.to_string();
            e.family = family.to_string();
        });
    }

    /// Drops every row of `interface`.
    pub fn remove(&self, interface: &str) {
        self.with(|m| m.retain(|(i, _), _| i != interface));
    }

    /// Adds one to a counter; a link not registered is ignored.
    pub fn bump(&self, interface: &str, family: Family, c: Counter) {
        self.with(|m| {
            if let Some(r) = m.get_mut(&(interface.to_string(), family)) {
                let f = match c {
                    Counter::Request => &mut r.requests_relayed,
                    Counter::Reply => &mut r.replies_relayed,
                    Counter::Malformed => &mut r.malformed,
                    Counter::HopLimit => &mut r.hop_limit,
                    Counter::GiaddrSpoof => &mut r.giaddr_spoof,
                    Counter::Option82Present => &mut r.option82_present,
                    Counter::NoAddress => &mut r.no_address,
                    Counter::RateLimited => &mut r.rate_limited,
                    Counter::Unmatched => &mut r.unmatched,
                    Counter::ServerUnreachable => &mut r.server_unreachable,
                    Counter::Option82Skipped => &mut r.option82_skipped,
                };
                *f += 1;
            }
        });
    }

    pub fn snapshot(&self) -> RelayStatus {
        self.with(|m| RelayStatus {
            links: m.values().cloned().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_per_link_and_family_and_forgets_removed_links() {
        let s = Shared::default();
        s.register("eth1", "p", "v4");
        s.register("eth1", "p", "v6");
        s.bump("eth1", "v4", Counter::Request);
        s.bump("eth1", "v4", Counter::Request);
        s.bump("eth1", "v6", Counter::HopLimit);
        s.bump("eth9", "v4", Counter::Reply); // not registered: ignored
        let snap = s.snapshot();
        assert_eq!(snap.links.len(), 2);
        assert_eq!(snap.links[0].requests_relayed, 2);
        assert_eq!(snap.links[1].hop_limit, 1);
        for c in [
            Counter::Reply,
            Counter::Malformed,
            Counter::GiaddrSpoof,
            Counter::Option82Present,
            Counter::NoAddress,
            Counter::RateLimited,
            Counter::Unmatched,
            Counter::ServerUnreachable,
            Counter::Option82Skipped,
        ] {
            s.bump("eth1", "v4", c);
        }
        let r = &s.snapshot().links[0];
        assert_eq!(
            [
                r.replies_relayed,
                r.malformed,
                r.giaddr_spoof,
                r.option82_present,
                r.no_address,
                r.rate_limited,
                r.unmatched,
                r.server_unreachable,
                r.option82_skipped
            ],
            [1; 9]
        );
        s.remove("eth1");
        assert_eq!(s.snapshot().links.len(), 0);
    }
}
