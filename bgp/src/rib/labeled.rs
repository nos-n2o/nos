//! RFC 8277 labeled unicast (SAFI 4, #1819): its own Adj-RIB-In and Loc-RIB
//! per prefix (a SAFI 4 path never competes with a SAFI 1 one in selection),
//! picked with the unicast decision process. `push_entry` sends `nos-ribd`
//! the labeled winner (with its label) when it is not worse than the
//! unicast one: the labeled path is preferred on a tie.
//!
//! Send side: a locally originated route (the unicast Loc-RIB winner of
//! `Local` origin) goes out with implicit null (3); a received one keeps its
//! label while its next hop is passed unchanged, and gets a label allocated
//! by `nos-ribd` when the advertisement rewrites the next hop to ours (the
//! ILM entry then swaps it to the received label). Until that label is
//! known and its entry is installed the route is not advertised
//! (`vpn_label`, `mpls_client`).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use nos_proto::{AddressFamily, IlmRoute};
use nos_rpl::CompiledPolicy;

use super::{
    apply_policy, best_index, build_advertisement, info, message, warn, AdvertisedRoute, BgpRib,
    Candidate, OutboundUpdate, PolicyPeer, RibRoute, RouteOrigin,
};
use crate::labeled::IMPLICIT_NULL;

/// One held labeled path: the label as received (or implicit null for a
/// local one) and the post-policy route.
#[derive(Debug, Clone, PartialEq)]
pub struct LabeledPath {
    pub label: u32,
    pub route: RibRoute,
}

/// A labeled route rewritten for one peer.
#[derive(Debug, Clone, PartialEq)]
pub struct AdvertisedLabeled {
    pub label: u32,
    pub route: AdvertisedRoute,
}

/// Labeled-unicast state of a `BgpRib`.
#[derive(Debug, Default)]
pub(super) struct Labeled {
    /// Per peer, per prefix, the path it sent.
    pub(super) adj_in: HashMap<IpAddr, HashMap<IpNet, LabeledPath>>,
    /// The selected path per prefix.
    pub(super) loc: HashMap<IpNet, LabeledPath>,
    /// What each peer was last sent.
    pub(super) out: HashMap<IpAddr, HashMap<IpNet, AdvertisedLabeled>>,
    /// Our label per prefix re-advertised next-hop-self (from `nos-ribd`).
    pub(super) local_labels: HashMap<IpNet, u32>,
    /// The first full ILM push waits for this (#2071).
    pub(super) hold: IlmHold,
    /// Per peer, the prefixes kept across a graceful restart and not
    /// re-announced since (RFC 4724, RFC 9494): a new announcement or a
    /// withdrawal clears the mark.
    pub(super) stale: HashMap<IpAddr, HashSet<IpNet>>,
}

/// How long a (re)started instance keeps `nos-ribd`'s previous ILM set at
/// most before its first full push (#2071, owner Q7), like `nos-ribd`'s own
/// startup hold.
pub const ILM_HOLD: std::time::Duration = std::time::Duration::from_secs(120);

/// How long of it a configured peer without a session counts (#2072): one
/// that is down must not hold the push to the end.
pub const ILM_PEER_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// #2071: after a restart (`nos-ribd` still holds state of the previous
/// process, `reconcile::restart_check`) the first full ILM push waits for the
/// End-of-RIB of every labeled-unicast (and, with `vpn-next-hop-self`, VPN)
/// peer family, or `ILM_HOLD`: `nos-ribd` removes what it does not name. Until
/// then the pushes are `partial` and only add (#2072), so our own routes and
/// End-of-RIB do not wait. A first start holds nothing.
#[derive(Debug, Default)]
pub(super) struct IlmHold {
    /// The pushes are partial; ends once.
    on: bool,
    /// When the first readiness check ran (the process start, in effect).
    started: Option<std::time::Instant>,
    /// The configured, non-shut peers and their labeled families; `None`
    /// before the first config pass.
    peers: Option<HashSet<(IpAddr, AddressFamily)>>,
    eor: HashSet<(IpAddr, AddressFamily)>,
    /// Set with `on`, until `nos-ribd` answered the first push: no route with
    /// a label of ours went out yet.
    pub(super) unanswered: bool,
    /// The End-of-RIBs held back meanwhile: a restarting peer keeps our old
    /// labeled routes until then (RFC 4724).
    pub(super) owed: HashSet<(IpAddr, AddressFamily)>,
}

pub(crate) fn is_labeled(f: AddressFamily) -> bool {
    matches!(
        f,
        AddressFamily::Ipv4LabeledUnicast | AddressFamily::Ipv6LabeledUnicast
    )
}

impl LabeledPath {
    /// A local path with `label`, for tests outside the RIB.
    #[cfg(test)]
    pub(crate) fn local(label: u32) -> Self {
        Self {
            label,
            route: super::decision::redistributed_route(),
        }
    }
}

/// The labeled family of `prefix`.
pub(crate) fn labeled_family(prefix: IpNet) -> AddressFamily {
    match prefix {
        IpNet::V4(_) => AddressFamily::Ipv4LabeledUnicast,
        IpNet::V6(_) => AddressFamily::Ipv6LabeledUnicast,
    }
}

/// The labels to push toward a received path's next hop: none for implicit null.
pub(crate) fn push_labels(label: u32) -> Vec<u32> {
    if label == IMPLICIT_NULL {
        Vec::new()
    } else {
        vec![label]
    }
}

impl BgpRib {
    /// Whether any labeled state exists or any session negotiated a labeled
    /// family: unicast changes re-select labeled prefixes only then.
    fn labeled_active(&self) -> bool {
        !self.labeled.adj_in.is_empty()
            || !self.labeled.loc.is_empty()
            || self.peer_outboxes.values().any(|o| {
                o.negotiated_afs
                    .contains(&AddressFamily::Ipv4LabeledUnicast)
                    || o.negotiated_afs
                        .contains(&AddressFamily::Ipv6LabeledUnicast)
            })
    }

    /// Stores every SAFI 4 path of `update` through the import policy, then
    /// re-selects each prefix. A batch of a family the session did not
    /// negotiate is ignored.
    pub(super) fn learn_labeled(
        &mut self,
        update: &message::UpdateMessage,
        base: &RibRoute,
        peer: (IpAddr, u32),
        import_policy: &CompiledPolicy,
    ) {
        let from = peer.0;
        let mut touched = Vec::new();
        for mp in update.mp_reach.iter().filter(|m| !m.labeled.is_empty()) {
            let family = labeled_family(mp.labeled[0].prefix);
            if self
                .peer_outboxes
                .get(&from)
                .is_some_and(|o| !o.negotiated_afs.contains(&family))
            {
                warn!(peer = %from, family = %family, "labeled routes for a family not negotiated, ignored");
                continue;
            }
            for n in &mp.labeled {
                touched.push(n.prefix);
                let candidate = RibRoute {
                    next_hop: Some(mp.next_hop),
                    ..base.clone()
                };
                if let Some(t) = self.retained.labeled_slot(from) {
                    let raw = LabeledPath {
                        label: n.label,
                        route: candidate.clone(),
                    };
                    t.insert(n.prefix, raw);
                }
                let bmp = super::bmp_tap::tap(self.bmp.as_ref());
                let table = self.labeled.adj_in.entry(from).or_default();
                let Some(mut route) = apply_policy(
                    n.prefix,
                    candidate,
                    import_policy,
                    Some(PolicyPeer::new(peer.0, peer.1)),
                    None,
                ) else {
                    let held = table.remove(&n.prefix).is_some();
                    if let (true, Some(h)) = (held, bmp) {
                        h.labeled_post(from, n.prefix, None);
                    }
                    if held {
                        info!(peer = %from, family = %family, prefix = %n.prefix, "labeled route withdrawn");
                    }
                    if let Some(set) = self.labeled.stale.get_mut(&from) {
                        set.remove(&n.prefix);
                    }
                    warn!(peer = %from, family = %family, prefix = %n.prefix, "labeled route rejected by import policy");
                    continue;
                };
                let old = table.get(&n.prefix);
                if let Some(old) = old
                    && old.label == n.label
                    && (RibRoute {
                        received_at: old.route.received_at,
                        ..route.clone()
                    }) == old.route
                {
                    route.received_at = old.route.received_at;
                }
                let new = LabeledPath {
                    label: n.label,
                    route,
                };
                if let Some(set) = self.labeled.stale.get_mut(&from) {
                    set.remove(&n.prefix);
                }
                if table.get(&n.prefix) != Some(&new) {
                    if let Some(h) = bmp {
                        h.labeled_post(from, n.prefix, Some(&new));
                    }
                    table.insert(n.prefix, new);
                    info!(peer = %from, family = %family, prefix = %n.prefix, labels = ?[n.label], next_hop = %mp.next_hop, "labeled route learned");
                }
            }
        }
        for prefix in touched {
            self.select_labeled(prefix);
        }
    }

    /// Removes `prefix` from `peer`'s labeled Adj-RIB-In (logged) and
    /// re-selects it.
    pub(super) fn drop_labeled(&mut self, peer: IpAddr, prefix: IpNet) {
        if let Some(set) = self.labeled.stale.get_mut(&peer) {
            set.remove(&prefix);
        }
        if self.take_labeled(peer, prefix) {
            info!(peer = %peer, family = %labeled_family(prefix), prefix = %prefix, "labeled route withdrawn");
            self.select_labeled(prefix);
        }
    }

    /// Takes `prefix` out of `peer`'s labeled Adj-RIB-In, with its raw copy;
    /// whether it was held.
    fn take_labeled(&mut self, peer: IpAddr, prefix: IpNet) -> bool {
        self.retained.take_labeled(peer, prefix);
        let table = self.labeled.adj_in.get_mut(&peer);
        let gone = table.and_then(|t| t.remove(&prefix)).is_some();
        if gone && let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
            h.labeled_post(peer, prefix, None);
        }
        gone
    }

    /// Every withdrawal of `update` (explicit, or treat-as-withdraw of what
    /// it announced when `announced`).
    pub(super) fn drop_labeled_of(
        &mut self,
        peer: IpAddr,
        update: &message::UpdateMessage,
        announced: bool,
    ) {
        let prefixes: Vec<IpNet> = if announced {
            update
                .mp_reach
                .iter()
                .flat_map(|m| m.labeled.iter().map(|n| n.prefix))
                .collect()
        } else {
            update
                .mp_unreach
                .iter()
                .flat_map(|m| m.labeled.iter().map(|n| n.prefix))
                .collect()
        };
        for p in prefixes {
            self.drop_labeled(peer, p);
        }
    }

    /// A session ended: what it was sent goes, and so do its labeled paths
    /// except the ones of `retained` families, which stay as stale
    /// (graceful restart, RFC 4724 §4.2).
    pub(super) fn labeled_peer_down(&mut self, peer: IpAddr, retained: &[AddressFamily]) {
        self.labeled.out.remove(&peer);
        let Some(table) = self.labeled.adj_in.get(&peer) else {
            self.labeled.stale.remove(&peer);
            return;
        };
        let (keep, drop): (Vec<IpNet>, Vec<IpNet>) = table
            .keys()
            .copied()
            .partition(|p| retained.contains(&labeled_family(*p)));
        if keep.is_empty() {
            self.labeled.adj_in.remove(&peer);
            self.labeled.stale.remove(&peer);
        } else {
            self.labeled.stale.insert(peer, keep.into_iter().collect());
            if let Some(t) = self.labeled.adj_in.get_mut(&peer) {
                for p in &drop {
                    t.remove(p);
                }
            }
        }
        for prefix in drop {
            info!(peer = %peer, family = %labeled_family(prefix), prefix = %prefix, "labeled route withdrawn");
            self.select_labeled(prefix);
        }
    }

    /// RFC 7313 `BoRR`: every labeled route of `family` held from `peer`
    /// becomes stale until re-announced.
    pub(super) fn mark_labeled_stale(&mut self, peer: IpAddr, family: AddressFamily) {
        if let Some(t) = self.labeled.adj_in.get(&peer) {
            self.labeled
                .stale
                .entry(peer)
                .or_default()
                .extend(t.keys().filter(|p| labeled_family(**p) == family));
        }
    }

    /// Withdraws `peer`'s stale labeled routes of `family`; how many.
    pub(super) fn purge_stale_labeled(&mut self, peer: IpAddr, family: AddressFamily) -> usize {
        let Some(set) = self.labeled.stale.get_mut(&peer) else {
            return 0;
        };
        let purge: Vec<IpNet> = set
            .iter()
            .copied()
            .filter(|p| labeled_family(*p) == family)
            .collect();
        set.retain(|p| labeled_family(*p) != family);
        let mut count = 0;
        for prefix in purge {
            if self.take_labeled(peer, prefix) {
                count += 1;
                info!(peer = %peer, family = %family, %prefix, evt_key = "*", evt = "purged-stale-route", "bgp: purged stale route");
                self.select_labeled(prefix);
            }
        }
        count
    }

    /// RFC 9494 §4.3 for `peer`'s stale labeled routes of `family`: one
    /// carrying `NO_LLGR` is withdrawn, any other gets `LLGR_STALE`.
    pub(super) fn llgr_mark_labeled(&mut self, peer: IpAddr, family: AddressFamily) {
        use crate::message::{COMMUNITY_LLGR_STALE as LLGR_STALE, COMMUNITY_NO_LLGR as NO_LLGR};
        let keys: Vec<IpNet> = self
            .labeled
            .stale
            .get(&peer)
            .into_iter()
            .flatten()
            .filter(|p| labeled_family(**p) == family)
            .copied()
            .collect();
        for prefix in keys {
            let Some(path) = self
                .labeled
                .adj_in
                .get_mut(&peer)
                .and_then(|t| t.get_mut(&prefix))
            else {
                continue;
            };
            if path.route.communities.contains(&NO_LLGR) {
                if let Some(set) = self.labeled.stale.get_mut(&peer) {
                    set.remove(&prefix);
                }
                self.drop_labeled(peer, prefix);
            } else if !path.route.communities.contains(&LLGR_STALE) {
                path.route.communities.push(LLGR_STALE);
                if let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
                    h.labeled_post(peer, prefix, Some(path));
                }
                self.select_labeled(prefix);
            }
        }
    }

    /// How many labeled routes of `peer` are stale, of `family` or any.
    pub(super) fn stale_labeled(&self, peer: IpAddr, family: Option<AddressFamily>) -> usize {
        self.labeled.stale.get(&peer).map_or(0, |s| {
            s.iter()
                .filter(|p| family.is_none_or(|f| labeled_family(**p) == f))
                .count()
        })
    }

    /// Re-decides `prefix`'s labeled best path (every peer's path with a
    /// feasible next hop, plus the unicast winner when it is local) and
    /// syncs every peer. Called on any unicast change too (`recompute_prefix`).
    pub(super) fn select_labeled(&mut self, prefix: IpNet) {
        if !self.labeled_active() {
            return;
        }
        let mut paths: Vec<LabeledPath> = self
            .labeled
            .adj_in
            .values()
            .filter_map(|t| t.get(&prefix))
            .filter(|p| self.next_hop_feasible(p.route.next_hop))
            .cloned()
            .collect();
        if let Some(r) = self
            .loc_rib
            .get(&prefix)
            .filter(|r| r.origin == RouteOrigin::Local)
        {
            paths.push(LabeledPath {
                label: IMPLICIT_NULL,
                route: r.clone(),
            });
        }
        let mut covers = self.labeled.loc.contains_key(&prefix);
        let candidates: Vec<Candidate> = paths.iter().map(|p| (p.route.clone(), 0)).collect();
        let new = best_index(&candidates, &self.igp).map(|i| paths[i].clone());
        if self.labeled.loc.get(&prefix) != new.as_ref() {
            match new {
                Some(n) => self.labeled.loc.insert(prefix, n),
                None => self.labeled.loc.remove(&prefix),
            };
            // `push_entry` reads it.
            self.unicast_changes.mark(prefix);
            covers = true;
            self.loc_tap_labeled(prefix);
        }
        if covers {
            self.vpn_cover_changed(prefix);
        }
        if self.deferring() {
            return;
        }
        let peers: Vec<IpAddr> = self.peer_outboxes.keys().copied().collect();
        for peer in peers {
            self.sync_labeled_to(peer, prefix, false);
        }
    }

    /// `loc`'s path of `prefix` rewritten for `peer`: `None` when it must not
    /// have it. The label is `None` when it takes one of ours.
    fn advertise_labeled(
        &self,
        peer: IpAddr,
        prefix: IpNet,
        path: &LabeledPath,
    ) -> Option<(Option<u32>, AdvertisedRoute)> {
        let outbox = self.peer_outboxes.get(&peer)?;
        let family = labeled_family(prefix);
        let route = build_advertisement(
            prefix,
            &path.route,
            peer,
            outbox,
            self.local_asn,
            self.source_is_rr_client(&path.route),
            self.cluster_id,
            Some((family, outbox.export_policy.as_ref(), None)),
        )?;
        let label = match path.route.origin {
            RouteOrigin::Local => Some(IMPLICIT_NULL),
            // A reflected path keeps its next hop, so its label stays valid.
            RouteOrigin::Peer(_) if path.route.next_hop == Some(route.next_hop) => Some(path.label),
            RouteOrigin::Peer(_) => None,
        };
        Some((label, route))
    }

    /// Our label of `prefix` for `peer`, `None` (it waits) until `nos-ribd`
    /// gave it, has its entry and lets the peer use it.
    fn own_unicast_label(&mut self, peer: IpAddr, prefix: IpNet) -> Option<u32> {
        let label = self.labeled.local_labels.get(&prefix).copied();
        if let Some(l) = label {
            if self.ours.may_give(peer, l, true) {
                return Some(l);
            }
        } else {
            self.ours.wanted.insert(nos_proto::LabelKey::Prefix(prefix));
        }
        self.ours.waiting_unicast.insert((peer, prefix));
        None
    }

    /// Brings `peer` in line with `prefix`, diffed against what it was last
    /// sent (`force` re-sends an unchanged state, a withdrawal included: the
    /// outbox dropped the update, so `out` is ahead of the peer).
    pub(super) fn sync_labeled_to(&mut self, peer: IpAddr, prefix: IpNet, force: bool) {
        let family = labeled_family(prefix);
        let Some(outbox) = self.peer_outboxes.get(&peer) else {
            return;
        };
        if !outbox.negotiated_afs.contains(&family) {
            return;
        }
        let tx = outbox.tx.clone();
        let adv = self
            .labeled
            .loc
            .get(&prefix)
            .and_then(|p| self.advertise_labeled(peer, prefix, p));
        let adv = adv.and_then(|(label, route)| {
            let label = label.or_else(|| self.own_unicast_label(peer, prefix))?;
            Some(AdvertisedLabeled { label, route })
        });
        let sent = self.labeled.out.entry(peer).or_default();
        match adv {
            Some(a) => {
                if force || sent.get(&prefix) != Some(&a) {
                    info!(peer = %peer, family = %family, prefix = %prefix, labels = ?[a.label], next_hop = %a.route.next_hop, "labeled route advertised");
                    sent.insert(prefix, a.clone());
                    tx.send(OutboundUpdate::AnnounceLabeled(a));
                }
            }
            None => {
                if sent.remove(&prefix).is_some() || force {
                    info!(peer = %peer, family = %family, prefix = %prefix, "labeled route advertisement withdrawn");
                    tx.send(OutboundUpdate::WithdrawLabeled(prefix));
                }
            }
        }
    }

    /// Initial advertisement of every labeled path to a just-established peer.
    pub(super) fn announce_labeled_to(&mut self, peer: IpAddr) {
        self.labeled.out.remove(&peer);
        // Local routes became candidates only once a labeled session exists
        // (`labeled_active`): select them now, which syncs every peer.
        let locals: Vec<IpNet> = self
            .loc_rib
            .iter()
            .filter(|(p, r)| r.origin == RouteOrigin::Local && !self.labeled.loc.contains_key(p))
            .map(|(p, _)| *p)
            .collect();
        for prefix in locals {
            self.select_labeled(prefix);
        }
        let prefixes: Vec<IpNet> = self.labeled.loc.keys().copied().collect();
        for prefix in prefixes {
            self.sync_labeled_to(peer, prefix, false);
        }
    }

    /// Route refresh of a labeled family: re-sends what `peer` was last sent.
    pub(super) fn resend_labeled(&self, peer: IpAddr, family: AddressFamily) {
        let Some(outbox) = self.peer_outboxes.get(&peer) else {
            return;
        };
        for (_, a) in self
            .labeled
            .out
            .get(&peer)
            .into_iter()
            .flatten()
            .filter(|(p, _)| labeled_family(**p) == family)
        {
            outbox.tx.send(OutboundUpdate::AnnounceLabeled(a.clone()));
        }
    }

    /// The configured peer families the first full ILM push waits for
    /// (`IlmHold`).
    pub fn set_labeled_peers(&mut self, peers: HashSet<(IpAddr, AddressFamily)>) {
        self.labeled.hold.peers = Some(peers);
    }

    /// An End-of-RIB of `family` from `peer`, for `IlmHold`.
    pub(super) fn labeled_end_of_rib(&mut self, peer: IpAddr, family: AddressFamily) {
        if is_labeled(family) || crate::fsm::is_vpn(family) {
            self.labeled.hold.eor.insert((peer, family));
        }
    }

    /// `nos-ribd` kept a previous process's state: hold the first full ILM push.
    pub fn begin_ilm_hold(&mut self) {
        self.labeled.hold.on = true;
        self.labeled.hold.unanswered = true;
    }

    /// Whether the ILM set is whole (`IlmHold`).
    pub fn ilm_ready(&mut self, now: std::time::Instant) -> bool {
        // A selection deferral (graceful restart) picks nothing yet: the set
        // would be partial (the same gate as the `nos-ribd` push).
        if self.deferring() {
            return false;
        }
        let h = &mut self.labeled.hold;
        if !h.on {
            return true;
        }
        let started = *h.started.get_or_insert(now);
        let up = &self.peer_outboxes;
        let all_in = h.peers.as_ref().is_some_and(|peers| {
            peers.iter().all(|(peer, f)| {
                h.eor.contains(&(*peer, *f))
                    || up
                        .get(peer)
                        .map_or(now.duration_since(started) >= ILM_PEER_WAIT, |o| {
                            !o.negotiated_afs.contains(f)
                        })
            })
        });
        if all_in || now.duration_since(started) >= ILM_HOLD {
            h.on = false;
            let reason = if all_in { "end-of-rib" } else { "timer" };
            info!(
                reason = %reason,
                evt = "labeled-ilm-hold-ended",
                "labeled unicast: ilm hold ended"
            );
        }
        !h.on
    }

    /// The ILM set: each label of ours whose prefix's best path is a
    /// received one swaps to its label (pops for implicit null) toward its
    /// next hop. Sorted by label.
    pub fn labeled_ilm(&self) -> Vec<IlmRoute> {
        let mut out: Vec<IlmRoute> = self
            .labeled
            .local_labels
            .iter()
            .filter_map(|(prefix, &label)| {
                let path = self.labeled.loc.get(prefix)?;
                if path.route.origin == RouteOrigin::Local {
                    return None;
                }
                Some(IlmRoute {
                    label,
                    hops: vec![nos_proto::NextHop {
                        weight: None,
                        gateway: path.route.next_hop?,
                        interface_id: None,
                        labels: push_labels(path.label),
                    }],
                    sid: None,
                })
            })
            .collect();
        out.sort_by_key(|r| r.label);
        out
    }

    /// The labeled best path of `prefix` when `nos-ribd` should get it
    /// instead of the unicast one: received (a local one is no route to
    /// install) and not worse than the unicast winner.
    pub(super) fn labeled_push(&self, prefix: IpNet) -> Option<&LabeledPath> {
        let path = self.labeled.loc.get(&prefix)?;
        if path.route.origin == RouteOrigin::Local {
            return None;
        }
        match self.loc_rib.get(&prefix) {
            // A tie on decision steps 1-7 (age and identifiers aside).
            Some(u) if u.origin != RouteOrigin::Local => {
                super::decision::multipath_cmp(u, &path.route, &self.igp)
                    .is_le()
                    .then_some(path)
            }
            _ => Some(path),
        }
    }

    /// Labeled paths held from `peer` of `family`, for the RFC 4486 count.
    // ponytail: a scan of the peer's labeled table per check, like the VPN
    // families; counters at `learn_labeled`/`drop_labeled` if it shows up.
    pub(super) fn accepted_labeled(&self, peer: IpAddr, family: AddressFamily) -> u32 {
        let n = self.labeled.adj_in.get(&peer).map_or(0, |t| {
            t.keys().filter(|p| labeled_family(**p) == family).count()
        });
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Every labeled path held, for `show bgp ipv4|ipv6 labeled-unicast`,
    /// in (peer, prefix) order with the best flag.
    pub fn labeled_routes(&self, family: AddressFamily) -> Vec<(IpAddr, IpNet, LabeledPath, bool)> {
        let mut out: Vec<_> = self
            .labeled
            .adj_in
            .iter()
            .flat_map(|(peer, t)| {
                t.iter()
                    .filter(|(p, _)| labeled_family(**p) == family)
                    .map(|(p, path)| {
                        let best = self.labeled.loc.get(p) == Some(path);
                        (*peer, *p, path.clone(), best)
                    })
            })
            .collect();
        out.sort_by_key(|(peer, p, ..)| (*peer, *p));
        out
    }
}
