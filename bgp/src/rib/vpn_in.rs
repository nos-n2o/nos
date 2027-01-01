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
    /// How many copies name each next hop.
    hops: HashMap<IpAddr, u32>,
    /// The same for each `SRv6` service SID.
    sids: HashMap<IpAddr, u32>,
    /// The customer prefixes `vpn_push_client` must re-import.
    pub changes: Changes<IpNet>,
}

impl Deref for VpnIn {
    type Target = HashMap<IpAddr, VpnTable>;
    fn deref(&self) -> &Self::Target {
        &self.peers
    }
}

fn sid_of(r: &VpnRoute) -> Option<IpAddr> {
    let sid = crate::vpn::srv6::decode(&r.route.unknown, &r.labels);
    sid.ok().flatten().map(|s| IpAddr::V6(s.sid))
}

fn uncount(m: &mut HashMap<IpAddr, u32>, a: Option<IpAddr>) {
    if let Some(a) = a
        && let Some(n) = m.get_mut(&a)
    {
        *n -= 1;
        if *n == 0 {
            m.remove(&a);
        }
    }
}

fn any_in(m: &HashMap<IpAddr, u32>, net: IpNet) -> bool {
    if net.prefix_len() == net.max_prefix_len() {
        return m.contains_key(&net.addr());
    }
    m.keys().any(|h| net.contains(h))
}

impl VpnIn {
    fn forget_hops(&mut self, r: &VpnRoute) {
        uncount(&mut self.hops, r.route.next_hop);
        uncount(&mut self.sids, sid_of(r));
    }

    /// Whether the next hop of a held copy is in `net`.
    pub fn has_hop_in(&self, net: IpNet) -> bool {
        any_in(&self.hops, net) || any_in(&self.sids, net)
    }

    /// Whether the `SRv6` SID of a held copy is in `net`.
    pub fn has_sid_in(&self, net: IpNet) -> bool {
        any_in(&self.sids, net)
    }

    pub fn insert(&mut self, peer: IpAddr, c: VpnCopy, r: VpnRoute) -> Option<VpnRoute> {
        let prefix = c.0 .1;
        self.by_prefix.entry(prefix).or_default().insert((peer, c));
        self.changes.mark(prefix);
        if let Some(h) = r.route.next_hop {
            *self.hops.entry(h).or_default() += 1;
        }
        if let Some(h) = sid_of(&r) {
            *self.sids.entry(h).or_default() += 1;
        }
        let old = insert_copy(self.peers.entry(peer).or_default(), c, r);
        if let Some(old) = &old {
            self.forget_hops(old);
        }
        old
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
        self.forget_hops(&old);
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
