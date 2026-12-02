//! The VPN Adj-RIB-In (#1892): every received VPN-IPv4/IPv6 copy per peer
//! and an index from customer prefix to its copies. Its methods are the only
//! mutators, so every change marks the prefix in `vpn_push_client`'s change
//! set (VRF import strips the RD: one prefix's copies under every RD compete).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::ops::Deref;

use ipnet::IpNet;

use super::changes::Changes;
use super::vpn_out::{insert_copy, remove_copy, VpnCopy, VpnTable};
use super::VpnRoute;

#[derive(Default)]
pub struct VpnIn {
    peers: HashMap<IpAddr, VpnTable>,
    by_prefix: HashMap<IpNet, HashSet<(IpAddr, VpnCopy)>>,
    /// The customer prefixes `vpn_push_client` must re-import.
    pub changes: Changes<IpNet>,
}

impl Deref for VpnIn {
    type Target = HashMap<IpAddr, VpnTable>;
    fn deref(&self) -> &Self::Target {
        &self.peers
    }
}

impl VpnIn {
    pub fn insert(&mut self, peer: IpAddr, c: VpnCopy, r: VpnRoute) -> Option<VpnRoute> {
        let prefix = c.0 .1;
        self.by_prefix.entry(prefix).or_default().insert((peer, c));
        self.changes.mark(prefix);
        insert_copy(self.peers.entry(peer).or_default(), c, r)
    }

    pub fn remove(&mut self, peer: IpAddr, c: &VpnCopy) -> Option<VpnRoute> {
        let old = remove_copy(self.peers.get_mut(&peer)?, c)?;
        let prefix = c.0 .1;
        if let Some(set) = self.by_prefix.get_mut(&prefix) {
            set.remove(&(peer, *c));
            if set.is_empty() {
                self.by_prefix.remove(&prefix);
            }
        }
        self.changes.mark(prefix);
        Some(old)
    }

    /// Every customer prefix with a copy.
    pub fn prefixes(&self) -> impl Iterator<Item = &IpNet> {
        self.by_prefix.keys()
    }

    /// The copies of `prefix`, under every RD: (peer, copy, route).
    pub fn copies_of(&self, prefix: IpNet) -> impl Iterator<Item = (IpAddr, &VpnCopy, &VpnRoute)> {
        self.by_prefix
            .get(&prefix)
            .into_iter()
            .flatten()
            .filter_map(|(peer, c)| {
                let r = self.peers.get(peer)?.get(&c.0)?.get(&c.1)?;
                Some((*peer, c, r))
            })
    }
}
