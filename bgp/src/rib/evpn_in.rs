//! The EVPN Adj-RIB-In (#1892): every received EVPN route per peer, keyed by
//! `EvpnNlri::route_key`, and an index from selection group to the copies in
//! it. Its methods are the only mutators, so every change marks its group in
//! both push feeds' `Changes` (`fdb_push_client`'s two tasks drain apart).
//!
//! A group holds every copy that can give one output key of
//! `BgpRib::evpn_select`: Type-2 by (tag, MAC) (mobility and the holder
//! choice span its VNIs and RDs), Type-5 by prefix (the best `LOCAL_PREF` per
//! (prefix, label)), every other type by its route key.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::ops::Deref;

use ipnet::IpNet;

use super::changes::Changes;
use super::EvpnRoute;
use crate::evpn::EvpnNlri;

/// A selection group (see the module doc).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EvpnGroup {
    Mac { tag: u32, mac: [u8; 6] },
    Prefix(IpNet),
    Key(EvpnNlri),
}

impl EvpnGroup {
    /// The group of the route stored under `key` (a route key).
    pub fn of(key: &EvpnNlri) -> Self {
        match key {
            EvpnNlri::MacIp { tag, mac, .. } => Self::Mac {
                tag: *tag,
                mac: *mac,
            },
            EvpnNlri::IpPrefix { prefix, .. } => Self::Prefix(*prefix),
            other => Self::Key(other.clone()),
        }
    }
}

type Table = HashMap<EvpnNlri, EvpnRoute>;

#[derive(Default)]
pub struct EvpnIn {
    peers: HashMap<IpAddr, Table>,
    groups: HashMap<EvpnGroup, HashSet<(IpAddr, EvpnNlri)>>,
    /// The `Feed::Domains` and `Feed::Tables` sets, in that order.
    changes: [Changes<EvpnGroup>; 2],
    /// `(VNI, tag, MAC)` of every Type-2 removed since `take_vanished`: the
    /// mobility entry of each must be re-elected (#1785).
    vanished: Vec<(u32, u32, [u8; 6])>,
    /// Route keys changed since `take_touched`: the keys the EVPN Loc-RIB
    /// must re-select (#2057), so a change costs its key, never the table.
    touched: HashSet<EvpnNlri>,
}

impl Deref for EvpnIn {
    type Target = HashMap<IpAddr, Table>;
    fn deref(&self) -> &Self::Target {
        &self.peers
    }
}

impl EvpnIn {
    /// Marks `group` in both feeds (a mobility change, #1892).
    pub fn mark(&mut self, group: EvpnGroup) {
        let [a, b] = &mut self.changes;
        a.mark(group.clone());
        b.mark(group);
    }

    /// The feed's change set: `to_tables` picks `Feed::Tables`.
    pub fn changes_mut(&mut self, to_tables: bool) -> &mut Changes<EvpnGroup> {
        &mut self.changes[usize::from(to_tables)]
    }

    /// Stores `route` under `key`; the group is marked even for an equal
    /// route (its mobility candidate may have moved).
    pub fn insert(&mut self, peer: IpAddr, key: EvpnNlri, route: EvpnRoute) -> Option<EvpnRoute> {
        let group = EvpnGroup::of(&key);
        self.touched.insert(key.clone());
        self.groups
            .entry(group.clone())
            .or_default()
            .insert((peer, key.clone()));
        self.mark(group);
        self.peers.entry(peer).or_default().insert(key, route)
    }

    pub fn remove(&mut self, peer: IpAddr, key: &EvpnNlri) -> Option<EvpnRoute> {
        let gone = self.peers.get_mut(&peer)?.remove(key)?;
        self.note(&gone);
        self.unindex(peer, key);
        Some(gone)
    }

    /// Every route of `peer`, all their groups marked.
    pub fn remove_peer(&mut self, peer: IpAddr) -> Option<Table> {
        let table = self.peers.remove(&peer)?;
        for (key, route) in &table {
            self.note(route);
            self.unindex(peer, key);
        }
        Some(table)
    }

    /// Keeps the routes of `peer` that `keep` accepts.
    pub fn retain(&mut self, peer: IpAddr, mut keep: impl FnMut(&EvpnNlri, &EvpnRoute) -> bool) {
        let Some(table) = self.peers.get_mut(&peer) else {
            return;
        };
        let mut gone = Vec::new();
        table.retain(|k, r| {
            let kept = keep(k, r);
            if !kept {
                gone.push((k.clone(), r.clone()));
            }
            kept
        });
        for (key, route) in gone {
            self.note(&route);
            self.unindex(peer, &key);
        }
    }

    fn note(&mut self, route: &EvpnRoute) {
        if let Some((vni, tag, mac, _)) = super::evpn_mac_key(&route.nlri) {
            self.vanished.push((vni, tag, mac));
        }
    }

    /// The Type-2 keys removed since the last call, each once.
    pub fn take_vanished(&mut self) -> Vec<(u32, u32, [u8; 6])> {
        let mut v = std::mem::take(&mut self.vanished);
        v.sort_unstable();
        v.dedup();
        v
    }

    /// The route keys changed since the last call.
    pub fn take_touched(&mut self) -> Vec<EvpnNlri> {
        std::mem::take(&mut self.touched).into_iter().collect()
    }

    /// Every peer's copy of route key `key`, unordered.
    pub fn copies(&self, key: &EvpnNlri) -> Vec<(IpAddr, &EvpnRoute)> {
        self.groups
            .get(&EvpnGroup::of(key))
            .into_iter()
            .flatten()
            .filter(|(_, k)| k == key)
            .filter_map(|(peer, k)| Some((*peer, self.peers.get(peer)?.get(k)?)))
            .collect()
    }

    fn unindex(&mut self, peer: IpAddr, key: &EvpnNlri) {
        self.touched.insert(key.clone());
        let group = EvpnGroup::of(key);
        if let Some(members) = self.groups.get_mut(&group) {
            members.remove(&(peer, key.clone()));
            if members.is_empty() {
                self.groups.remove(&group);
            }
        }
        self.mark(group);
    }

    /// Every group with a copy.
    pub fn groups(&self) -> impl Iterator<Item = &EvpnGroup> {
        self.groups.keys()
    }

    /// The copies of `group`, lowest peer first (then by route, so the order
    /// never depends on the index's hashing).
    pub fn members(&self, group: &EvpnGroup) -> Vec<(IpAddr, &EvpnRoute)> {
        let mut out: Vec<_> = self
            .groups
            .get(group)
            .into_iter()
            .flatten()
            .filter_map(|(peer, key)| Some((*peer, self.peers.get(peer)?.get(key)?)))
            .collect();
        if out.len() > 1 {
            out.sort_by_cached_key(|(peer, r)| (*peer, r.nlri.to_string()));
        }
        out
    }
}
