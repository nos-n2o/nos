//! The labels of our own that peers get, and who may use them (#2072).
//!
//! `vpn-next-hop-self` (RFC 4364 section 10 option b, or a reflector in the
//! data path): a received VPN route goes out with ourselves as the next hop
//! and one local label per (received next hop, received label stack), a
//! binding, however many routes share it; `nos-ribd` swaps our label for
//! the received stack toward that next hop. Labeled unicast (`labeled`) has
//! one label per prefix and shares the rest of this module.
//!
//! Order: a label is allocated, its entry installed, and only then
//! advertised (`OurLabels::installed`, from the answer of `PushBgpMpls`). A
//! route that cannot go out yet waits in `waiting_*`. An unused binding
//! keeps its entry for `LABEL_IDLE`: the neighbour may still send to it.
//!
//! Label guard (RFC 4364 section 10 b, section 13.1): a directly connected
//! eBGP peer may only use labels it was given. The label is in the peer's
//! guard before the peer hears of it (`Guard::acked`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use nos_proto::{IlmRoute, LabelGuard, LabelKey, NextHop};

use super::{info, warn, BgpRib, OutboundUpdate, RouteOrigin, VpnRoute};
use crate::labeled::IMPLICIT_NULL;
use crate::vpn::{format_rd, VpnKey};

/// How long the entry of a label no route uses stays.
pub const LABEL_IDLE: Duration = Duration::from_secs(60);

/// What a binding stands for: the received next hop and label stack.
type Bind = (IpAddr, Vec<u32>);
/// A (peer, route) pair.
type PeerKey = (IpAddr, VpnKey<IpNet>);

/// One (next hop, labels) with a label of ours.
#[derive(Debug, Default)]
struct Binding {
    label: Option<u32>,
    /// The (peer, route) pairs that use it, or would if they could.
    users: HashSet<PeerKey>,
    /// Since when nothing uses it.
    idle: Option<Instant>,
}

/// The bindings toward one next hop.
#[derive(Debug)]
struct Hop {
    /// Whether it resolved when its routes were last synced.
    feasible: bool,
    binds: HashMap<Vec<u32>, Binding>,
}

/// What one guarded peer may send.
#[derive(Debug, Default)]
struct Guard {
    /// The ifindex of a link-local peer.
    interface_id: Option<u32>,
    /// Every label it was given (or is about to be) that is still live.
    given: HashSet<u32>,
    /// The labels its guard in the kernel lets through.
    acked: HashSet<u32>,
}

/// See the module doc.
#[derive(Debug, Default)]
pub(super) struct OurLabels {
    /// The `vpn-next-hop-self` peers.
    pub(super) nhs: HashSet<IpAddr>,
    hops: HashMap<IpAddr, Hop>,
    /// The bindings each (peer, route) uses, to let go of them.
    uses: HashMap<IpAddr, HashMap<VpnKey<IpNet>, Vec<Bind>>>,
    /// Routes already reported as withheld for their `SRv6` SID.
    srv6_said: HashSet<VpnKey<IpNet>>,
    /// Keys waiting for a label from `nos-ribd`.
    pub(super) wanted: BTreeSet<LabelKey>,
    waiting_vpn: HashSet<PeerKey>,
    pub(super) waiting_unicast: HashSet<(IpAddr, IpNet)>,
    /// The labels whose ILM entry `nos-ribd` has.
    installed: HashSet<u32>,
    guards: HashMap<IpAddr, Guard>,
    /// (peer, route) pairs re-synced by a next hop that moved (the tests
    /// count it: the cost is that hop's routes, not the table).
    pub(super) moved_syncs: u64,
}

impl OurLabels {
    /// Whether `peer` may hear of `label`: its entry is there (`entry`: it
    /// has one of ours) and the peer's guard lets it through. Puts it into
    /// the guard's next push.
    pub(super) fn may_give(&mut self, peer: IpAddr, label: u32, entry: bool) -> bool {
        let there = !entry || self.installed.contains(&label);
        there
            & self.guards.get_mut(&peer).is_none_or(|g| {
                g.given.insert(label);
                g.acked.contains(&label)
            })
    }

    fn binding(&mut self, (nh, labels): &Bind) -> Option<&mut Binding> {
        self.hops.get_mut(nh)?.binds.get_mut(labels)
    }

    fn unuse(&mut self, bind: &Bind, user: &PeerKey) {
        if let Some(b) = self.binding(bind) {
            b.users.remove(user);
            if b.users.is_empty() {
                b.idle = Some(Instant::now());
            }
        }
    }

    /// `peer` uses exactly `now` for `k`.
    fn set_uses(&mut self, peer: IpAddr, k: &VpnKey<IpNet>, now: &[Bind]) {
        let table = self.uses.entry(peer).or_default();
        let old = if now.is_empty() {
            table.remove(k)
        } else {
            table.insert(*k, now.to_vec())
        };
        for b in old.into_iter().flatten().filter(|b| !now.contains(b)) {
            self.unuse(&b, &(peer, *k));
        }
    }

    /// The local label of a received VPN path, for `show bgp vpnv4`.
    pub(super) fn local_label(&self, r: &VpnRoute) -> Option<u32> {
        let hop = self.hops.get(&r.route.next_hop?)?;
        hop.binds.get(&r.labels)?.label
    }

    fn drop_idle(&mut self, now: Instant) {
        self.hops.retain(|_, h| {
            h.binds.retain(|_, b| {
                b.idle
                    .is_none_or(|since| now.duration_since(since) < LABEL_IDLE)
            });
            !h.binds.is_empty()
        });
    }
}

/// One `PushBgpMpls`: what is compared with the last one sent.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MplsPush {
    /// The ILM entries of labeled-unicast prefixes, by label.
    pub prefixes: Vec<IlmRoute>,
    /// The ILM entries of the VPN bindings, by label.
    pub next_hops: Vec<IlmRoute>,
    /// By peer.
    pub guards: Vec<LabelGuard>,
    /// Not the whole set yet (`IlmHold`): `nos-ribd` must remove nothing.
    pub partial: bool,
}

impl BgpRib {
    /// Whether `peer` gets VPN routes with ourselves as the next hop. Call
    /// before `peer_established`.
    pub fn set_peer_vpn_next_hop_self(&mut self, peer: IpAddr, on: bool) {
        if on {
            self.ours.nhs.insert(peer);
        } else {
            self.ours.nhs.remove(&peer);
        }
    }

    /// The configured eBGP peers that get labels from us, each with its
    /// ifindex when link-local: `nos-ribd` guards the directly connected ones,
    /// session up or not. One that left the configuration while its session
    /// ends stays until the next pass.
    pub fn set_guarded_peers(&mut self, peers: &HashMap<IpAddr, Option<u32>>) {
        let up = &self.peer_outboxes;
        self.ours
            .guards
            .retain(|p, _| peers.contains_key(p) || up.contains_key(p));
        for (peer, interface_id) in peers {
            self.set_peer_guard(*peer, Some(*interface_id));
        }
    }

    /// Guards `peer` (its ifindex when link-local) or not. Call before
    /// `peer_established`: a dynamic peer is in no configured set.
    pub fn set_peer_guard(&mut self, peer: IpAddr, guard: Option<Option<u32>>) {
        if let Some(interface_id) = guard {
            let g = self.ours.guards.entry(peer).or_default();
            if g.interface_id != interface_id {
                g.acked.clear();
                g.interface_id = interface_id;
            }
        } else {
            self.ours.guards.remove(&peer);
        }
    }

    /// Whether a VPN next hop resolves (option c, RFC 4364 section 10):
    /// through the IGP, or through a labeled route `nos-ribd` got whose own
    /// next hop does. The rule of `nos-ribd`'s `Rib::next_hop_cover`.
    pub(super) fn vpn_next_hop_feasible(&self, addr: IpAddr) -> bool {
        self.next_hop_feasible(Some(addr))
            || (!self.labeled.loc.is_empty()
                && Self::covered(addr, |net| {
                    self.labeled_push(net)
                        .filter(|p| p.label != IMPLICIT_NULL)
                        .is_some_and(|p| self.next_hop_feasible(p.route.next_hop))
                }))
    }

    /// Whether `nos-ribd` can reach `r`'s next hop, or its `SRv6` SID, which
    /// may also resolve through an ordinary BGP route.
    pub(super) fn vpn_path_feasible(&self, r: &VpnRoute) -> bool {
        r.route.next_hop.is_some_and(|nh| {
            self.vpn_next_hop_feasible(nh)
                || crate::vpn::srv6::decode(&r.route.unknown, &r.labels)
                    .ok()
                    .flatten()
                    .is_some_and(|s| {
                        Self::covered(IpAddr::V6(s.sid), |net| {
                            self.labeled_push(net).is_none()
                                && self.loc_rib.get(&net).is_some_and(|b| {
                                    b.next_hop.is_some() && self.next_hop_feasible(b.next_hop)
                                })
                        })
                    })
        })
    }

    fn covered(addr: IpAddr, hit: impl Fn(IpNet) -> bool) -> bool {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (0..=max).any(|len| IpNet::new(addr, len).is_ok_and(|n| hit(n.trunc())))
    }

    /// The BGP route of `prefix` changed: what resolves through it (option c,
    /// or an `SRv6` SID) is decided again.
    pub(super) fn vpn_cover_changed(&mut self, prefix: IpNet) {
        if self.vpn_adj_rib_in.has_hop_in(prefix) {
            // ponytail: every VPN prefix is imported again, as for an IGP
            // change; a next-hop index if labeled routes ever flap.
            self.vpn_adj_rib_in.changes.mark_all();
            self.revalidate_all_vpn_flows();
        }
        self.sync_moved_hops(Some(prefix));
    }

    /// Re-syncs the routes of every next hop (inside `within`) that became
    /// reachable or unreachable, and only those.
    pub(super) fn sync_moved_hops(&mut self, within: Option<IpNet>) {
        let moved: Vec<IpAddr> = self
            .ours
            .hops
            .iter()
            .filter(|(a, _)| within.is_none_or(|n| n.contains(*a)))
            .filter(|(a, h)| self.vpn_next_hop_feasible(**a) != h.feasible)
            .map(|(a, _)| *a)
            .collect();
        for nh in moved {
            let Some(h) = self.ours.hops.get_mut(&nh) else {
                continue;
            };
            h.feasible = !h.feasible;
            let users: HashSet<PeerKey> = h
                .binds
                .values()
                .flat_map(|b| b.users.iter().copied())
                .collect();
            self.ours.moved_syncs += users.len() as u64;
            self.sync_vpn_pairs(users);
        }
    }

    fn sync_vpn_pairs(&mut self, pairs: impl IntoIterator<Item = PeerKey>) {
        if self.deferring() {
            return; // the deferral's end sends the initial update
        }
        for (peer, k) in pairs {
            self.sync_vpn_to(peer, &k, false);
        }
    }

    /// Our label for the received path `r` of `k` toward a
    /// `vpn-next-hop-self` peer: `None` when the route cannot go out (yet).
    /// The binding tried is added to `uses`.
    pub(super) fn own_vpn_label(
        &mut self,
        peer: IpAddr,
        k: &VpnKey<IpNet>,
        r: &VpnRoute,
        uses: &mut Vec<Bind>,
    ) -> Option<u32> {
        let nh = r.route.next_hop?;
        // RFC 9252 section 2: the SID is the other PE's; there is none of
        // ours to give in its place.
        if !matches!(
            crate::vpn::srv6::decode(&r.route.unknown, &r.labels),
            Ok(None)
        ) {
            if self.ours.srv6_said.insert(*k) {
                info!(rd = %format_rd(&k.0), prefix = %k.1, next_hop = %nh, evt_key = "*", evt = "vpn-route-withheld-srv6-next-hop-self", "vpn route with an srv6 sid not sent with next-hop-self");
            }
            return None;
        }
        // Nothing would be left to deliver the packet with.
        if r.labels.contains(&IMPLICIT_NULL) || r.labels.is_empty() {
            return None;
        }
        let feasible = self.vpn_next_hop_feasible(nh);
        let bind: Bind = (nh, r.labels.clone());
        let ours = &mut self.ours;
        let hop = ours.hops.entry(nh).or_insert_with(|| Hop {
            feasible,
            binds: HashMap::new(),
        });
        let b = hop.binds.entry(r.labels.clone()).or_default();
        b.users.insert((peer, *k));
        b.idle = None;
        let label = b.label;
        uses.push(bind);
        if !feasible {
            return None; // `sync_moved_hops` comes back
        }
        if let Some(l) = label {
            if ours.may_give(peer, l, true) {
                return Some(l);
            }
        } else {
            ours.wanted.insert(LabelKey::NextHop(nh, r.labels.clone()));
        }
        ours.waiting_vpn.insert((peer, *k));
        None
    }

    /// Whether `peer` may get our VRF's `labels` (its guard, no ILM entry).
    pub(super) fn may_give_vrf_label(
        &mut self,
        peer: IpAddr,
        k: &VpnKey<IpNet>,
        labels: &[u32],
    ) -> bool {
        let mut ok = true;
        for l in labels.iter().filter(|l| **l != IMPLICIT_NULL) {
            ok &= self.ours.may_give(peer, *l, false);
        }
        if !ok {
            self.ours.waiting_vpn.insert((peer, *k));
        }
        ok
    }

    /// `sync_vpn_to` is done with (`peer`, `k`): it uses `uses` now.
    pub(super) fn settle_vpn_uses(&mut self, peer: IpAddr, k: &VpnKey<IpNet>, uses: &[Bind]) {
        if !uses.is_empty() || self.ours.uses.contains_key(&peer) {
            self.ours.set_uses(peer, k, uses);
        }
    }

    /// `peer`'s session ended: it uses nothing; its guard stays.
    pub(super) fn our_labels_peer_down(&mut self, peer: IpAddr) {
        for (k, binds) in self.ours.uses.remove(&peer).into_iter().flatten() {
            for b in binds {
                self.ours.unuse(&b, &(peer, k));
            }
        }
        self.ours.waiting_vpn.retain(|(p, _)| *p != peer);
        self.ours.waiting_unicast.retain(|(p, _)| *p != peer);
        self.labeled.hold.owed.retain(|(p, _)| *p != peer);
    }

    /// `k` has no copy left.
    pub(super) fn forget_srv6_withheld(&mut self, k: &VpnKey<IpNet>) {
        self.ours.srv6_said.remove(k);
    }

    /// The local label of a received VPN path, for `show bgp vpnv4`.
    pub fn vpn_local_label(&self, r: &VpnRoute) -> Option<u32> {
        self.ours.local_label(r)
    }

    /// The keys waiting for a label of ours, drained.
    pub fn take_label_requests(&mut self) -> Vec<LabelKey> {
        let wanted = std::mem::take(&mut self.ours.wanted);
        wanted
            .into_iter()
            .filter(|k| match k {
                LabelKey::Prefix(p) => !self.labeled.local_labels.contains_key(p),
                LabelKey::NextHop(nh, labels) => self
                    .ours
                    .hops
                    .get(nh)
                    .and_then(|h| h.binds.get(labels))
                    .is_some_and(|b| b.label.is_none()),
            })
            .collect()
    }

    /// Puts back requests that could not be sent.
    pub fn request_labels(&mut self, keys: Vec<LabelKey>) {
        self.ours.wanted.extend(keys);
    }

    /// Labels `nos-ribd` allocated: what waited for them now waits for
    /// their entries (and enters the guards).
    pub fn set_local_labels(&mut self, labels: Vec<(LabelKey, u32)>) {
        for (k, label) in labels {
            match k {
                LabelKey::Prefix(p) => {
                    self.labeled.local_labels.insert(p, label);
                }
                LabelKey::NextHop(nh, stack) => {
                    if let Some(b) = self.ours.binding(&(nh, stack)) {
                        b.label = Some(label);
                    }
                }
            }
        }
        self.sync_waiting();
    }

    /// Tries everything that waits for a label, an entry or a guard again.
    fn sync_waiting(&mut self) {
        if self.deferring() {
            return;
        }
        let vpn = std::mem::take(&mut self.ours.waiting_vpn);
        self.sync_vpn_pairs(vpn);
        for (peer, prefix) in std::mem::take(&mut self.ours.waiting_unicast) {
            self.sync_labeled_to(peer, prefix, false);
        }
    }

    /// Whether something waits for an entry or a guard: the set is worth
    /// pushing again unchanged.
    pub fn labels_waiting(&self) -> bool {
        !self.ours.waiting_vpn.is_empty() || !self.ours.waiting_unicast.is_empty()
    }

    /// The ILM set and the guards: `partial` after a restart until the set is
    /// whole (`IlmHold`), `None` during a selection deferral (nothing is
    /// selected yet). Bindings unused for `LABEL_IDLE` leave it, which
    /// releases their labels.
    // ponytail: the whole set at every change, after the client's hold-down:
    // fine for some 10,000 entries; send deltas beyond.
    pub fn mpls_push(&mut self, now: Instant) -> Option<MplsPush> {
        let partial = !self.ilm_ready(now);
        if self.deferring() {
            return None;
        }
        self.ours.drop_idle(now);
        let mut next_hops: Vec<IlmRoute> = self
            .ours
            .hops
            .iter()
            .flat_map(|(nh, h)| h.binds.iter().map(move |(labels, b)| (nh, labels, b)))
            .filter_map(|(nh, labels, b)| {
                Some(IlmRoute {
                    label: b.label?,
                    hops: vec![NextHop {
                        weight: None,
                        gateway: *nh,
                        interface_id: None,
                        labels: labels.clone(),
                    }],
                    sid: None,
                })
            })
            .collect();
        next_hops.sort_by_key(|r| r.label);
        let prefixes = self.labeled_ilm();
        let mut live: HashSet<u32> = prefixes.iter().chain(&next_hops).map(|r| r.label).collect();
        if !self.ours.guards.is_empty() {
            // ponytail: a scan of the exported VRF routes per push.
            live.extend(
                self.vpn_local
                    .values()
                    .flat_map(HashMap::values)
                    .flat_map(|r| r.labels.iter().copied()),
            );
        }
        let mut guards: Vec<LabelGuard> = self
            .ours
            .guards
            .iter_mut()
            .map(|(peer, g)| {
                g.given.retain(|l| live.contains(l));
                let mut labels: Vec<u32> = g.given.iter().copied().collect();
                labels.sort_unstable();
                LabelGuard {
                    peer: *peer,
                    interface_id: g.interface_id,
                    labels,
                }
            })
            .collect();
        guards.sort_by_key(|g| g.peer);
        Some(MplsPush {
            prefixes,
            next_hops,
            guards,
            partial,
        })
    }

    /// `nos-ribd`'s answer to `push`: what it has goes out, what it lost is
    /// withdrawn (or sent over the next path).
    pub fn mpls_pushed(&mut self, push: &MplsPush, failed: &[u32], unguarded: &[IpAddr]) {
        let failed: HashSet<u32> = failed.iter().copied().collect();
        if !failed.is_empty() || !unguarded.is_empty() {
            warn!(labels = ?failed, peers = ?unguarded, evt_key = "*", evt = "bgp-labels-not-installed", "labels or label guards not in place, their routes are not advertised");
        }
        let now: HashSet<u32> = push
            .prefixes
            .iter()
            .chain(&push.next_hops)
            .map(|r| r.label)
            .filter(|l| !failed.contains(l))
            .collect();
        let was = std::mem::replace(&mut self.ours.installed, now);
        let lost: HashSet<u32> = was.difference(&self.ours.installed).copied().collect();
        let mut vpn: HashSet<PeerKey> = HashSet::new();
        let mut unicast: HashSet<(IpAddr, IpNet)> = HashSet::new();
        for g in &push.guards {
            let Some(guard) = self.ours.guards.get_mut(&g.peer) else {
                continue;
            };
            if unguarded.contains(&g.peer) {
                if !guard.acked.is_empty() {
                    guard.acked.clear();
                    let sent = self.vpn_adj_rib_out.get(&g.peer).into_iter().flatten();
                    vpn.extend(sent.map(|(k, _)| (g.peer, *k)));
                    let sent = self.labeled.out.get(&g.peer).into_iter().flatten();
                    unicast.extend(sent.map(|(p, _)| (g.peer, *p)));
                }
            } else {
                guard.acked = g.labels.iter().copied().collect();
            }
        }
        if !lost.is_empty() {
            let binds = self.ours.hops.values().flat_map(|h| h.binds.values());
            vpn.extend(
                binds
                    .filter(|b| b.label.is_some_and(|l| lost.contains(&l)))
                    .flat_map(|b| b.users.iter().copied()),
            );
            for (p, l) in &self.labeled.local_labels {
                if lost.contains(l) {
                    unicast.extend(self.peer_outboxes.keys().map(|peer| (*peer, *p)));
                }
            }
        }
        self.ours.waiting_vpn.extend(vpn);
        self.ours.waiting_unicast.extend(unicast);
        self.sync_waiting();
        // A label still to be allocated: its route goes out after a later
        // answer, and the End-of-RIB after the route.
        if self.ours.wanted.is_empty() {
            self.send_owed_end_of_rib();
        }
    }

    /// The first answer after a restart: the End-of-RIBs held back until the
    /// labeled routes were out (a peer drops what we did not repeat by then).
    fn send_owed_end_of_rib(&mut self) {
        self.labeled.hold.unanswered = false;
        for (peer, family) in std::mem::take(&mut self.labeled.hold.owed) {
            if let Some(o) = self.peer_outboxes.get(&peer) {
                o.tx.send(OutboundUpdate::EndOfRib(family));
            }
        }
    }

    /// Whether `r` came from a peer and goes to `peer` with ourselves as the
    /// next hop.
    pub(super) fn vpn_next_hop_self(&self, peer: IpAddr, r: &VpnRoute) -> bool {
        matches!(r.route.origin, RouteOrigin::Peer(_)) && self.ours.nhs.contains(&peer)
    }
}
