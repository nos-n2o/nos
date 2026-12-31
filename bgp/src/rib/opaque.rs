//! Families whose NLRI the RIB holds as opaque bytes: BGP-LS (RFC 9552) and
//! SR Policy (RFC 9830), #2061. One Adj-RIB-In copy per (peer, NLRI), the normal decision process,
//! the normal propagation rules; the BGP-LS and the Tunnel Encapsulation
//! attributes travel in `RibRoute::unknown`. Nothing of BGP-LS goes to
//! `nos-ribd`: no decision of this router reads it. The SR policies this
//! router may use do ([`BgpRib::sr_policies`]).
//!
//! The objects of our own IGP instances (`link_state_client`) are `Local`
//! candidates, one [`Feed`] per `link-state-source`.
//!
//! ponytail: import/export policy does not apply (RPL's `Input` is
//! prefix-shaped), like EVPN and RT-Constraint. No soft-reconfiguration copy
//! either: with no policy there is nothing to re-evaluate.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use ipnet::{IpNet, Ipv4Net};
use nos_proto::{AddressFamily, LinkStateCursor, LinkStateKind, LinkStateSourceStatus};

use super::{
    best_index, build_advertisement, debug, decision, info, message, warn, AdvertisedRoute, Arc,
    BgpRib, Candidate, Instant, OutboundUpdate, RibRoute, RouteOrigin,
};
use crate::link_state;
use crate::link_state_client::Source;

/// How long the objects of an IGP daemon that went away stay (owner
/// decision): its successor sends a partial database first.
pub const FEED_HOLD: Duration = Duration::from_secs(60);

/// The family and the whole NLRI in wire form.
pub type OpaqueKey = (AddressFamily, Bytes);

/// One route rewritten for one peer; `route.prefix` is unused.
#[derive(Debug, Clone, PartialEq)]
pub struct AdvertisedOpaque {
    pub key: OpaqueKey,
    pub route: AdvertisedRoute,
}

/// The objects of one `link-state-source`.
#[derive(Debug)]
struct Feed {
    source: Source,
    routes: HashMap<Bytes, RibRoute>,
    connected: bool,
    /// The first whole topology arrived (the selection deferral waits for it).
    ready: bool,
    /// Kept from a lost feed, and until when.
    stale: HashMap<Bytes, Instant>,
}

/// What `link_state_client` hands over, already in wire form: NLRI, attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedUpdate {
    /// The whole topology came, as `Set`s: an object not among them was held
    /// before, so it is stale since the loss of the feed.
    Full,
    Set(Vec<(Bytes, Bytes)>),
    Remove(Vec<Bytes>),
    /// The IGP daemon went away.
    Lost,
}

/// Opaque-family state of a `BgpRib`.
#[derive(Debug, Default)]
pub(super) struct Opaque {
    adj_in: HashMap<IpAddr, HashMap<OpaqueKey, RibRoute>>,
    feeds: BTreeMap<String, Feed>,
    pub(super) loc: HashMap<OpaqueKey, RibRoute>,
    /// What each peer was last sent.
    pub(super) out: HashMap<IpAddr, HashMap<OpaqueKey, AdvertisedRoute>>,
    /// Kept from a restarting peer (RFC 4724), or awaiting an `EoRR`.
    stale: HashMap<IpAddr, HashSet<OpaqueKey>>,
    /// Peers whose BGP-LS is stored (`link-state-receive`).
    receive: HashSet<IpAddr>,
    /// Counts the changes of [`BgpRib::sr_policies`].
    pub(super) sr_version: u64,
}

/// Whether `family` lives here.
pub(crate) fn is_opaque(family: AddressFamily) -> bool {
    matches!(
        family,
        AddressFamily::LinkState | AddressFamily::Ipv4SrPolicy | AddressFamily::Ipv6SrPolicy
    )
}

fn keys_of(afi: u16, safi: u8, nlris: &[Bytes]) -> impl Iterator<Item = OpaqueKey> + '_ {
    let family = crate::gr::family_of(afi, safi);
    nlris.iter().filter_map(move |n| Some((family?, n.clone())))
}

impl BgpRib {
    /// Whether BGP-LS received from `peer` is stored (`link-state-receive`).
    /// Call before `peer_established`.
    pub fn set_peer_link_state_receive(&mut self, peer: IpAddr, on: bool) {
        if on {
            self.opaque.receive.insert(peer);
        } else {
            self.opaque.receive.remove(&peer);
        }
    }

    /// Stores what `update` announces and re-selects it.
    pub(super) fn learn_opaque(
        &mut self,
        update: &message::UpdateMessage,
        base: &RibRoute,
        from: IpAddr,
    ) {
        for mp in &update.mp_reach {
            for key in keys_of(mp.afi, mp.safi, &mp.opaque) {
                if key.0 == AddressFamily::LinkState && !self.opaque.receive.contains(&from) {
                    debug!(peer = %from, "link-state route ignored: link-state-receive is off");
                    continue;
                }
                if let Some(s) = self.opaque.stale.get_mut(&from) {
                    s.remove(&key);
                }
                let mut route = RibRoute {
                    next_hop: Some(mp.next_hop),
                    ..base.clone()
                };
                let table = self.opaque.adj_in.entry(from).or_default();
                if let Some(old) = table.get(&key) {
                    // An identical re-announcement keeps its age.
                    let received_at = std::mem::replace(&mut route.received_at, old.received_at);
                    if route == *old {
                        continue;
                    }
                    route.received_at = received_at;
                }
                debug!(peer = %from, family = %key.0, nlri = ?key.1, "opaque route learned");
                table.insert(key.clone(), route);
                self.opaque_tap(from, &key);
                self.select_opaque(&key);
            }
        }
    }

    /// Every withdrawal of `update` (explicit, or treat-as-withdraw of what
    /// it announced when `announced`).
    pub(super) fn drop_opaque_of(
        &mut self,
        peer: IpAddr,
        update: &message::UpdateMessage,
        announced: bool,
    ) {
        let keys: Vec<OpaqueKey> = if announced {
            let m = update.mp_reach.iter();
            m.flat_map(|m| keys_of(m.afi, m.safi, &m.opaque)).collect()
        } else {
            let m = update.mp_unreach.iter();
            m.flat_map(|m| keys_of(m.afi, m.safi, &m.opaque)).collect()
        };
        for k in &keys {
            self.drop_opaque(peer, k);
        }
    }

    /// Removes `key` from `peer`'s table and re-selects it.
    fn drop_opaque(&mut self, peer: IpAddr, key: &OpaqueKey) -> bool {
        if let Some(s) = self.opaque.stale.get_mut(&peer) {
            s.remove(key);
        }
        let table = self.opaque.adj_in.get_mut(&peer);
        let removed = table.and_then(|t| t.remove(key)).is_some();
        if removed {
            debug!(peer = %peer, family = %key.0, nlri = ?key.1, "opaque route withdrawn");
            self.opaque_tap(peer, key);
            self.select_opaque(key);
        }
        removed
    }

    fn opaque_tap(&self, peer: IpAddr, key: &OpaqueKey) {
        if let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
            h.opaque_post(peer, key, self.opaque_in(peer, key));
        }
    }

    pub(super) fn opaque_in(&self, peer: IpAddr, key: &OpaqueKey) -> Option<&RibRoute> {
        self.opaque.adj_in.get(&peer)?.get(key)
    }

    /// `peer`'s NLRIs of `family`, or of all.
    pub(super) fn opaque_keys(
        &self,
        peer: IpAddr,
        family: Option<AddressFamily>,
    ) -> Vec<OpaqueKey> {
        let table = self.opaque.adj_in.get(&peer);
        let keys = table.into_iter().flat_map(HashMap::keys);
        keys.filter(|k| family.is_none_or(|f| k.0 == f))
            .cloned()
            .collect()
    }

    /// A session ended: what it was sent goes, and so do its routes except
    /// those of `retained` families, which stay as stale.
    pub(super) fn opaque_peer_down(&mut self, peer: IpAddr, retained: &[AddressFamily]) {
        self.opaque.out.remove(&peer);
        self.opaque.stale.remove(&peer);
        for family in retained {
            self.mark_opaque_stale(peer, *family);
        }
        for k in self.opaque_keys(peer, None) {
            if !retained.contains(&k.0) {
                self.drop_opaque(peer, &k);
            }
        }
        if retained.is_empty() {
            self.opaque.adj_in.remove(&peer);
        }
    }

    /// Every route of `family` held from `peer` is stale until re-announced.
    pub(super) fn mark_opaque_stale(&mut self, peer: IpAddr, family: AddressFamily) {
        let keys = self.opaque_keys(peer, Some(family));
        self.opaque.stale.entry(peer).or_default().extend(keys);
    }

    fn stale_opaque_keys(&self, peer: IpAddr, family: AddressFamily) -> Vec<OpaqueKey> {
        let stale = self.opaque.stale.get(&peer).into_iter().flatten();
        stale.filter(|k| k.0 == family).cloned().collect()
    }

    /// Withdraws `peer`'s stale routes of `family`; how many.
    pub(super) fn purge_stale_opaque(&mut self, peer: IpAddr, family: AddressFamily) -> usize {
        let keys = self.stale_opaque_keys(peer, family);
        keys.iter().filter(|k| self.drop_opaque(peer, k)).count()
    }

    /// RFC 9494 section 4.3, as `llgr_mark_labeled`.
    pub(super) fn llgr_mark_opaque(&mut self, peer: IpAddr, family: AddressFamily) {
        use message::{COMMUNITY_LLGR_STALE as LLGR_STALE, COMMUNITY_NO_LLGR as NO_LLGR};
        for k in self.stale_opaque_keys(peer, family) {
            let table = self.opaque.adj_in.get_mut(&peer);
            let Some(route) = table.and_then(|t| t.get_mut(&k)) else {
                continue;
            };
            if route.communities.contains(&NO_LLGR) {
                self.drop_opaque(peer, &k);
            } else if !route.communities.contains(&LLGR_STALE) {
                route.communities.push(LLGR_STALE);
                self.opaque_tap(peer, &k);
                self.select_opaque(&k);
            }
        }
    }

    /// How many routes of `peer` are stale, of `family` or of all.
    pub(super) fn stale_opaque(&self, peer: IpAddr, family: Option<AddressFamily>) -> usize {
        self.opaque.stale.get(&peer).map_or(0, |s| {
            s.iter().filter(|k| family.is_none_or(|f| k.0 == f)).count()
        })
    }

    /// Paths held from `peer` of `family`, for the RFC 4486 count.
    // ponytail: a scan per check, like the labeled families.
    pub(super) fn accepted_opaque(&self, peer: IpAddr, family: AddressFamily) -> u32 {
        let table = self.opaque.adj_in.get(&peer);
        let n = table.map_or(0, |t| t.keys().filter(|k| k.0 == family).count());
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// The object of our own sources, and whether it is stale.
    fn local_opaque(&self, key: &OpaqueKey) -> Option<(&RibRoute, bool)> {
        if key.0 != AddressFamily::LinkState {
            return None;
        }
        let mut feeds = self.opaque.feeds.values();
        feeds.find_map(|f| Some((f.routes.get(&key.1)?, f.stale.contains_key(&key.1))))
    }

    /// Re-decides `key` among every peer's copy with a usable next hop and
    /// our own, then syncs every peer.
    fn select_opaque(&mut self, key: &OpaqueKey) {
        let candidates: Vec<Candidate> = self
            .opaque
            .adj_in
            .values()
            .filter_map(|t| t.get(key))
            .filter(|r| self.next_hop_feasible(r.next_hop))
            .chain(self.local_opaque(key).map(|(r, _)| r))
            .map(|r| (r.clone(), 0))
            .collect();
        let new = best_index(&candidates, &self.igp).map(|i| candidates[i].0.clone());
        if self.opaque.loc.get(key) != new.as_ref() {
            match new {
                Some(n) => self.opaque.loc.insert(key.clone(), n),
                None => self.opaque.loc.remove(key),
            };
            if key.0 != AddressFamily::LinkState {
                self.opaque.sr_version += 1;
            }
            self.loc_tap_opaque(key);
        }
        if self.deferring() {
            return; // the deferral's end sends the initial update
        }
        let peers: Vec<IpAddr> = self.peer_outboxes.keys().copied().collect();
        for peer in peers {
            self.sync_opaque_to(peer, key, false);
        }
    }

    /// The IGP costs changed from `old` (`None`: the first table): re-decides
    /// the routes whose next hop moved.
    pub(super) fn opaque_igp_changed(&mut self, old: Option<&HashMap<IpNet, u32>>) {
        let cost = decision::igp_lookup;
        let moved = |nh: Option<IpAddr>| match (old, nh) {
            (Some(old), Some(a)) => cost(old, a) != cost(&self.igp, a),
            _ => true,
        };
        let tables = self.opaque.adj_in.values().flatten();
        let keys: HashSet<OpaqueKey> = tables
            .filter(|(_, r)| moved(r.next_hop))
            .map(|(k, _)| k.clone())
            .collect();
        for k in &keys {
            self.select_opaque(k);
        }
    }

    /// The best path of `key` rewritten for `peer`. The next hop is unchanged
    /// toward an iBGP peer and our session address for a route of our own
    /// (RFC 9552 section 5.5). SR policies stay inside the AS (RFC 9830
    /// section 4.2.3), a confederation being one.
    fn advertise_opaque(&self, peer: IpAddr, key: &OpaqueKey) -> Option<AdvertisedRoute> {
        let best = self.opaque.loc.get(key)?;
        let outbox = self.peer_outboxes.get(&peer)?;
        if key.0 != AddressFamily::LinkState && !outbox.is_ibgp && !outbox.is_confed {
            return None;
        }
        build_advertisement(
            IpNet::V4(Ipv4Net::default()),
            best,
            peer,
            outbox,
            self.local_asn,
            self.source_is_rr_client(best),
            self.cluster_id,
            Some((key.0, &nos_rpl::ACCEPT_ALL, None)),
        )
    }

    /// Brings `peer` in line with `key`, diffed against what it was last
    /// sent; `force` sends the current state whatever that is (an update was
    /// lost), a withdrawal of a route it never had included.
    pub(super) fn sync_opaque_to(&mut self, peer: IpAddr, key: &OpaqueKey, force: bool) {
        let outbox = self.peer_outboxes.get(&peer);
        let Some(outbox) = outbox.filter(|o| o.negotiated_afs.contains(&key.0)) else {
            return;
        };
        let tx = outbox.tx.clone();
        let adv = self.advertise_opaque(peer, key);
        let sent = self.opaque.out.entry(peer).or_default();
        match adv {
            Some(route) if force || sent.get(key) != Some(&route) => {
                sent.insert(key.clone(), route.clone());
                let key = key.clone();
                tx.send(OutboundUpdate::AnnounceOpaque(AdvertisedOpaque {
                    key,
                    route,
                }));
            }
            Some(_) => {}
            None => {
                if sent.remove(key).is_some() || force {
                    tx.send(OutboundUpdate::WithdrawOpaque(key.clone()));
                }
            }
        }
    }

    /// The candidate paths of the SR policies this router may use, unless
    /// `sent` is their version already. For `nos-ribd`.
    // ponytail: the whole set at each change; `nos-ribd` evaluates every
    // policy at each change anyway.
    #[must_use]
    pub fn sr_policies(&self, sent: Option<u64>) -> Option<(u64, Vec<nos_proto::BgpSrPath>)> {
        let version = self.opaque.sr_version;
        if sent == Some(version) {
            return None;
        }
        let mut routes: Vec<_> = self
            .opaque
            .loc
            .iter()
            .filter(|((f, _), _)| *f != AddressFamily::LinkState)
            .collect();
        routes.sort_by_key(|((_, n), _)| n);
        let paths = routes.into_iter().filter_map(|((f, n), r)| {
            let (afi, _) = crate::gr::afi_safi(*f);
            crate::sr_policy::candidate(afi, n, r, self.local_asn, self.local_router_id)
        });
        Some((version, paths.collect()))
    }

    /// Initial advertisement to a just-established peer.
    pub(super) fn announce_opaque_to(&mut self, peer: IpAddr) {
        self.opaque.out.remove(&peer);
        let keys: Vec<OpaqueKey> = self.opaque.loc.keys().cloned().collect();
        for k in &keys {
            self.sync_opaque_to(peer, k, false);
        }
    }

    /// Everything `peer` was last sent, for a route refresh of `family` or
    /// the BMP dump (`None`: all).
    pub(super) fn sent_opaque(
        &self,
        peer: IpAddr,
        family: Option<AddressFamily>,
    ) -> impl Iterator<Item = OutboundUpdate> + '_ {
        let sent = self.opaque.out.get(&peer).into_iter().flatten();
        sent.filter(move |(k, _)| family.is_none_or(|f| k.0 == f))
            .map(|(key, route)| {
                OutboundUpdate::AnnounceOpaque(AdvertisedOpaque {
                    key: key.clone(),
                    route: route.clone(),
                })
            })
    }

    /// The configured `link-state-source`s: the objects of a removed or
    /// changed one are withdrawn at once.
    pub fn set_link_state_sources(&mut self, sources: &[Source]) {
        let old = std::mem::take(&mut self.opaque.feeds);
        let mut gone = Vec::new();
        for (name, feed) in old {
            if sources.contains(&feed.source) {
                self.opaque.feeds.insert(name, feed);
            } else {
                info!(source = %name, objects = feed.routes.len(), evt = "link-state-source-removed", "link-state source removed, its objects are withdrawn");
                gone.extend(feed.routes.into_keys());
            }
        }
        for s in sources {
            let feed = Feed {
                source: s.clone(),
                routes: HashMap::new(),
                connected: false,
                ready: false,
                stale: HashMap::new(),
            };
            self.opaque.feeds.entry(s.name.clone()).or_insert(feed);
        }
        self.select_local_opaque(gone);
        self.maybe_end_deferral(Instant::now());
    }

    /// Whether every source sent its first whole topology.
    pub(super) fn link_state_ready(&self) -> bool {
        self.opaque.feeds.values().all(|f| f.ready)
    }

    /// Applies one message of `source`'s feed; ignored when `source` is no
    /// longer the configuration (its task is about to stop).
    pub fn link_state_feed(&mut self, source: &Source, update: FeedUpdate) {
        let feed = self.opaque.feeds.get_mut(&source.name);
        let Some(feed) = feed.filter(|f| f.source == *source) else {
            return;
        };
        let mut touched = Vec::new();
        match update {
            FeedUpdate::Full => {
                (feed.connected, feed.ready) = (true, true);
                // What the IGP did not send again stays until its hold ends:
                // the first topology of a restarted daemon is a partial one.
                info!(source = %source.name, objects = feed.routes.len(), stale = feed.stale.len(), evt = "link-state-topology-received", "link-state source: whole topology received");
            }
            FeedUpdate::Set(objects) => set_objects(feed, objects, &mut touched),
            FeedUpdate::Remove(nlris) => {
                for n in nlris {
                    feed.stale.remove(&n);
                    if feed.routes.remove(&n).is_some() {
                        touched.push(n);
                    }
                }
            }
            FeedUpdate::Lost => {
                feed.connected = false;
                warn!(source = %source.name, objects = feed.routes.len(), evt = "link-state-feed-lost", "link-state source: the igp daemon went away, keeping its objects for the hold time");
                let until = Instant::now() + FEED_HOLD;
                for n in feed.routes.keys() {
                    // A second loss does not prolong the hold of an object.
                    feed.stale.entry(n.clone()).or_insert(until);
                }
            }
        }
        self.select_local_opaque(touched);
        self.maybe_end_deferral(Instant::now());
    }

    /// Withdraws the stale objects of the sources whose hold ended.
    // ponytail: driven by the 5 s tick, so up to 5 s late.
    pub(super) fn link_state_tick(&mut self, now: Instant) {
        let mut gone = Vec::new();
        for (name, f) in &mut self.opaque.feeds {
            let over = f.stale.iter().filter(|(_, until)| **until <= now);
            let over: Vec<Bytes> = over.map(|(n, _)| n.clone()).collect();
            if over.is_empty() {
                continue;
            }
            info!(source = %name, removed = over.len(), evt = "link-state-hold-ended", "link-state source: hold time over, stale objects withdrawn");
            for n in over {
                f.stale.remove(&n);
                f.routes.remove(&n);
                gone.push(n);
            }
        }
        self.select_local_opaque(gone);
    }

    fn select_local_opaque(&mut self, nlris: Vec<Bytes>) {
        for n in nlris {
            self.select_opaque(&(AddressFamily::LinkState, n));
        }
    }

    /// `show bgp link-state`'s source list; what the RIB knows of it.
    pub fn link_state_sources(&self) -> Vec<LinkStateSourceStatus> {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        self.opaque
            .feeds
            .values()
            .map(|f| LinkStateSourceStatus {
                name: f.source.name.clone(),
                protocol: f.source.protocol.as_str().to_owned(),
                igp_instance: f.source.igp_instance.clone(),
                instance_id: f.source.domain.instance_id,
                connected: f.connected,
                stale: count(f.stale.len()),
                objects: count(f.routes.len()),
            })
            .collect()
    }

    /// Every BGP-LS path of `kind`, in cursor order.
    pub fn link_state_keys(&self, kind: Option<LinkStateKind>) -> Vec<LinkStateCursor> {
        let ours = self.opaque.feeds.values().flat_map(|f| f.routes.keys());
        let received = self.opaque.adj_in.iter().flat_map(|(p, t)| {
            let keys = t.keys().filter(|k| k.0 == AddressFamily::LinkState);
            keys.map(|k| (Some(*p), &k.1))
        });
        let mut out: Vec<LinkStateCursor> = ours
            .map(|n| (None, n))
            .chain(received)
            .filter(|(_, n)| kind.is_none_or(|k| link_state::kind_of(n) == k))
            .map(|(peer, n)| LinkStateCursor {
                nlri: n.to_vec(),
                peer,
            })
            .collect();
        out.sort();
        out.dedup(); // two sources with the same object
        out
    }

    /// One path of [`BgpRib::link_state_keys`]; `None` when it went since.
    pub fn link_state_at(&self, at: &LinkStateCursor) -> Option<nos_proto::LinkStateRouteSummary> {
        let key = (AddressFamily::LinkState, Bytes::copy_from_slice(&at.nlri));
        let (route, stale) = match at.peer {
            None => self.local_opaque(&key)?,
            Some(p) => {
                let stale = self.opaque.stale.get(&p).is_some_and(|s| s.contains(&key));
                (self.opaque_in(p, &key)?, stale)
            }
        };
        let origin = at.peer.map_or(RouteOrigin::Local, RouteOrigin::Peer);
        let attribute = route.unknown.iter();
        let attribute = attribute
            .filter(|a| a.attr_type == link_state::ATTR_LINK_STATE)
            .map(|a| &a.value[..]);
        Some(nos_proto::LinkStateRouteSummary {
            peer: at.peer,
            next_hop: route.next_hop,
            as_path: route.as_path.to_string(),
            local_pref: route.local_pref,
            best: self
                .opaque
                .loc
                .get(&key)
                .is_some_and(|b| b.origin == origin),
            stale,
            ..link_state::describe(&at.nlri, attribute.last())
        })
    }
}

/// Stores `objects` in `feed`; the changed ones go to `touched`.
fn set_objects(feed: &mut Feed, objects: Vec<(Bytes, Bytes)>, touched: &mut Vec<Bytes>) {
    for (nlri, attribute) in objects {
        feed.stale.remove(&nlri);
        let unknown: Arc<[message::RawAttribute]> = if attribute.is_empty() {
            Arc::default()
        } else {
            Arc::new([link_state::raw_attribute(attribute)])
        };
        if feed.routes.get(&nlri).is_some_and(|r| r.unknown == unknown) {
            continue;
        }
        let route = RibRoute {
            unknown,
            ..decision::redistributed_route()
        };
        feed.routes.insert(nlri.clone(), route);
        touched.push(nlri);
    }
}
