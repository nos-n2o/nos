//! What `show dhcp client` reads: the last state of every client.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use nos_proto::{DhcpClientLinkStatus, DhcpClientStatus};

use crate::lease::{secs_until, INFINITE};
use crate::machine::Core;

/// A subinterface and a family, as `show` names them.
pub type Key = (String, &'static str);

/// Written by the link tasks, read by the server.
#[derive(Debug, Clone, Default)]
pub struct Shared(Arc<Mutex<BTreeMap<Key, (String, Core)>>>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Key, (String, Core)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The client `key` of `profile` is at `core`.
    pub fn set(&self, key: Key, profile: &str, core: Core) {
        self.lock().insert(key, (profile.to_string(), core));
    }

    /// Forgets the clients of `interface`.
    pub fn remove(&self, interface: &str) {
        self.lock().retain(|(i, _), _| i != interface);
    }

    /// The answer to `Status`.
    pub fn snapshot(&self) -> DhcpClientStatus {
        let now = Instant::now();
        let all = self.lock();
        let clients = all.iter().map(|((i, f), (p, c))| row(i, f, p, c, now));
        DhcpClientStatus {
            clients: clients.collect(),
        }
    }
}

fn row(
    interface: &str,
    family: &str,
    profile: &str,
    core: &Core,
    now: Instant,
) -> DhcpClientLinkStatus {
    let lease = core.held.as_ref();
    let secs = |at| Some(secs_until(now, at)).filter(|s| *s != INFINITE);
    let server = lease.and_then(|l| l.server.as_ref());
    DhcpClientLinkStatus {
        interface: interface.to_string(),
        family: family.to_string(),
        profile: profile.to_string(),
        state: core.state,
        address: lease.map(|l| l.address),
        server: server.map(ToString::to_string),
        expires_in_secs: lease.and_then(|l| secs(l.valid_until)),
        renew_in_secs: lease.and_then(|l| secs(l.renew_at)),
        rebind_in_secs: lease.and_then(|l| secs(l.rebind_at)),
        routes: lease.map_or_default(|l| {
            let routes = l.routes.iter();
            routes.map(|(p, g)| format!("{p} via {g}")).collect()
        }),
        dns_servers: lease.map_or_default(|l| l.dns.clone()),
        ntp_servers: lease.map_or_default(|l| l.ntp.clone()),
        binds: core.binds,
        renewals: core.renewals,
        naks: core.naks,
        expiries: core.expiries,
        declines: core.declines,
        rejected: core.rejected,
        last_error: core.last_error.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::{Lease, ServerId};
    use std::time::Duration;

    #[test]
    fn a_row_has_the_lease_and_what_is_left_of_it() {
        let s = Shared::default();
        let now = Instant::now();
        let lease = Lease {
            address: "10.0.0.5/24".parse().unwrap(),
            server: Some(ServerId::V4("10.0.0.1".parse().unwrap())),
            valid_until: Some(now + Duration::from_secs(100)),
            preferred_until: None,
            renew_at: Some(now + Duration::from_secs(50)),
            rebind_at: None,
            routes: vec![("0.0.0.0/0".parse().unwrap(), "10.0.0.1".parse().unwrap())],
            routes_refused: 0,
            dns: vec!["10.0.0.3".parse().unwrap()],
            ntp: Vec::new(),
        };
        let core = Core {
            held: Some(lease),
            binds: 2,
            ..Core::default()
        };
        s.set(("eth1".into(), "v4"), "p", core);
        s.set(("eth1".into(), "v6"), "p", Core::default());
        s.set(("eth2".into(), "v4"), "p", Core::default());
        let all = s.snapshot().clients;
        assert_eq!(all.len(), 3);
        let r = &all[0];
        assert_eq!((r.family.as_str(), r.binds), ("v4", 2));
        assert_eq!(r.server.as_deref(), Some("10.0.0.1"));
        assert!((98..=100).contains(&r.expires_in_secs.unwrap()));
        assert!((48..=50).contains(&r.renew_in_secs.unwrap()));
        assert_eq!(r.rebind_in_secs, None);
        assert_eq!(r.routes, ["0.0.0.0/0 via 10.0.0.1"]);
        assert_eq!(r.dns_servers.len(), 1);
        assert_eq!(all[1].address, None);
        s.remove("eth1");
        assert_eq!(s.snapshot().clients.len(), 1);
    }
}
