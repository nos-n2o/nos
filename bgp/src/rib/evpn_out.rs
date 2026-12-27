//! EVPN origination and the fdbd-facing views of `BgpRib`.
//!
//! `nos-fdbd` pushes fully formed routes (RD, Route Targets, VTEP next-hop,
//! VNI) per broadcast domain (`BgpRequest::RedistributeMacs`); this module
//! only carries them to every peer that negotiated AFI 25 / SAFI 70, and
//! hands the *received* EVPN routes back out as `nos_proto::EvpnRoute`s for
//! `fdb_push_client`. Deltas only: one changed MAC touches one NLRI per peer,
//! never the whole table (see `apply_evpn_local`).
//!
//! A Type-2's ESI rides in `WireRoute::esi`; Type-4 (Ethernet Segment) routes
//! are originated and received like any other key.
//!
//! ponytail: EVPN bypasses export policy (RPL's `Input` is prefix-shaped) and
//! the local routes are announced verbatim — no best-path between a local and
//! a received route for the same NLRI, other than RFC 7432 §15 MAC mobility
//! (`with_local_mobility`/`mac_mobility_recheck`, below).

use ipnet::IpNet;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use nos_proto::fdb::AD_TAG_ES;
use nos_proto::{EvpnKey, EvpnRoute as WireRoute, EvpnUpdate, McastAttrs};
use tracing::{debug, warn};

use super::{BgpRib, EvpnRoute, OutboundUpdate, PeerOutbox};
use crate::as_path::AsPath;
use crate::evpn::{EvpnNlri, McastGroup};
use crate::mac_mobility::format_mac;
use crate::message::Pmsi;

/// One EVPN route rewritten for one peer.
#[derive(Debug, Clone, PartialEq)]
pub struct AdvertisedEvpn {
    pub nlri: EvpnNlri,
    /// The VTEP, verbatim — never rewritten to next-hop-self.
    pub next_hop: IpAddr,
    /// Our ASN toward an eBGP peer, empty toward iBGP.
    pub as_path: AsPath,
    /// `Some` only toward iBGP peers.
    pub local_pref: Option<u32>,
    /// RFC 8326 `GRACEFUL_SHUTDOWN` toward an eBGP peer with the knob on.
    pub communities: Vec<u32>,
    pub extended_communities: Vec<u64>,
    /// Type-3 only.
    pub pmsi: Option<Pmsi>,
    /// The rest of a reflected route's attributes (#2057); `Default` for a
    /// local route, which carries none.
    pub extra: EvpnAttrs,
}

/// The attributes of an advertised EVPN route beyond `AdvertisedEvpn`'s own:
/// a reflector passes them on as received.
#[derive(Debug, Clone, PartialEq)]
pub struct EvpnAttrs {
    pub origin: crate::message::Origin,
    pub med: Option<u32>,
    /// RFC 4456, set only when reflecting.
    pub originator_id: Option<Ipv4Addr>,
    pub cluster_list: Vec<Ipv4Addr>,
    pub large_communities: Vec<(u32, u32, u32)>,
    pub ipv6_extended_communities: Vec<[u8; 20]>,
    /// The PMSI Tunnel attribute as received (any tunnel type), preferred
    /// over `AdvertisedEvpn::pmsi` on the wire.
    pub pmsi_raw: Option<bytes::Bytes>,
    pub atomic_aggregate: bool,
    pub aggregator: Option<crate::message::Aggregator>,
    pub otc: Option<u32>,
    pub unknown: std::sync::Arc<[crate::message::RawAttribute]>,
}

impl Default for EvpnAttrs {
    fn default() -> Self {
        Self {
            origin: crate::message::Origin::Igp,
            med: None,
            originator_id: None,
            cluster_list: Vec::new(),
            large_communities: Vec::new(),
            ipv6_extended_communities: Vec::new(),
            pmsi_raw: None,
            atomic_aggregate: false,
            aggregator: None,
            otc: None,
            unknown: std::sync::Arc::default(),
        }
    }
}

/// Send order of local EVPN routes: Type-4 first, then Type-1, then the rest.
/// FRR re-sends a modulo ESR to zebra only when its alg/pref change from 0/0,
/// so a per-EVI A-D ahead of the Type-4 leaves zebra without it (#1990).
#[must_use]
pub(super) fn evpn_send_rank(nlri: &EvpnNlri) -> (u8, u8) {
    let t = nlri.route_type();
    (
        match nlri {
            EvpnNlri::EthernetSegment { .. } => 0,
            EvpnNlri::EthernetAd { .. } => 1,
            _ => 2,
        },
        t,
    )
}

/// RFC 4271 §5.1.5's default, as `rib.rs`'s `DEFAULT_LOCAL_PREF`.
const LOCAL_PREF: u32 = 100;

/// Who pushed a set of local EVPN routes: one `nos-fdbd` (a broadcast domain's
/// MAC-VRF) or one `nos-ribd` (a routing table's IP-VRF). A domain and a table
/// may share a name, so they never share a slot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EvpnSource {
    Domain(String),
    Table(String),
}

/// Whether a received route feeds an IP-VRF's `nos-ribd` (`to_tables`) or a
/// MAC-VRF's `nos-fdbd`: a Type-5 goes to tables only, a symmetric IRB
/// MAC+IP (RFC 9135, Label2 set) to both, everything else to domains only.
#[must_use]
pub fn feeds(r: &WireRoute, to_tables: bool) -> bool {
    match r.key {
        EvpnKey::IpPrefix { .. } => to_tables,
        EvpnKey::MacIp { .. } if r.l3_vni.is_some() => true,
        _ => !to_tables,
    }
}

/// A MAC's rank among holders: highest `LOCAL_PREF`, then lowest VTEP.
type Best = (Reverse<u32>, IpAddr);

pub(super) fn nlri_of(r: &WireRoute) -> EvpnNlri {
    match &r.key {
        EvpnKey::Mac { rd, tag, mac } => EvpnNlri::MacIp {
            rd: *rd,
            esi: r.esi,
            tag: *tag,
            mac: *mac,
            ip: None,
            labels: vec![r.vni],
        },
        EvpnKey::MacIp { rd, tag, mac, ip } => EvpnNlri::MacIp {
            rd: *rd,
            esi: r.esi,
            tag: *tag,
            mac: *mac,
            ip: Some(*ip),
            // RFC 9135 §5.1: Label2 is the IP-VRF's L3 VNI (symmetric IRB).
            labels: std::iter::once(r.vni).chain(r.l3_vni).collect(),
        },
        EvpnKey::Imet { rd, tag, origin } => EvpnNlri::InclusiveMulticast {
            rd: *rd,
            tag: *tag,
            origin: *origin,
        },
        EvpnKey::EthernetSegment { rd, esi, origin } => EvpnNlri::EthernetSegment {
            rd: *rd,
            esi: *esi,
            origin: *origin,
        },
        // `origin` is not on the wire: the NLRI has no originator.
        EvpnKey::EthernetAd { rd, esi, tag, .. } => EvpnNlri::EthernetAd {
            rd: *rd,
            esi: *esi,
            tag: *tag,
            // RFC 8365 §5.1.3: a per-EVI route's label field carries the VNI.
            label: if *tag == AD_TAG_ES { 0 } else { r.vni },
        },
        // RFC 9136 §4.4.1 "interface-less": no ESI, no gateway IP (zero of
        // the prefix's family), the L3 VNI as the label.
        EvpnKey::IpPrefix { rd, prefix } => EvpnNlri::IpPrefix {
            rd: *rd,
            esi: [0; 10],
            tag: 0,
            prefix: *prefix,
            gateway: if prefix.addr().is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            },
            label: r.vni,
        },
        // RFC 9251: flags and Max Response Time are outside the key; the
        // route carries them in `mcast` (0 when absent).
        EvpnKey::SelectiveMulticast {
            rd,
            tag,
            source,
            group,
            origin,
        } => EvpnNlri::SelectiveMulticast {
            rd: *rd,
            tag: *tag,
            grp: McastGroup {
                source: *source,
                group: *group,
                origin: *origin,
            },
            flags: r.mcast.map_or(0, |m| m.flags),
        },
        EvpnKey::McastMembershipSync {
            rd,
            esi,
            tag,
            source,
            group,
            origin,
        } => EvpnNlri::McastMembershipSync {
            rd: *rd,
            esi: *esi,
            tag: *tag,
            grp: McastGroup {
                source: *source,
                group: *group,
                origin: *origin,
            },
            flags: r.mcast.map_or(0, |m| m.flags),
        },
        EvpnKey::McastLeaveSync {
            rd,
            esi,
            tag,
            source,
            group,
            origin,
        } => EvpnNlri::McastLeaveSync {
            rd: *rd,
            esi: *esi,
            tag: *tag,
            grp: McastGroup {
                source: *source,
                group: *group,
                origin: *origin,
            },
            reserved: 0,
            max_resp: r.mcast.map_or(0, |m| m.max_resp_time),
            flags: r.mcast.map_or(0, |m| m.flags),
        },
        EvpnKey::SPmsiAd {
            rd,
            tag,
            source,
            group,
            origin,
        } => EvpnNlri::SPmsiAd {
            rd: *rd,
            tag: *tag,
            source: *source,
            group: *group,
            origin: *origin,
        },
    }
}

/// A local route toward a peer without an `evpn-export-policy`: the bytes
/// of every release before reflection (#2057): the VTEP verbatim, our ASN on
/// eBGP, `LOCAL_PREF` 100 on iBGP.
pub(super) fn advertise_local(
    outbox: &PeerOutbox,
    local_asn: u32,
    r: &EvpnRoute,
) -> AdvertisedEvpn {
    AdvertisedEvpn {
        nlri: r.nlri.clone(),
        next_hop: r.vtep(),
        // RFC 5065 §4.1, as `rib::build_advertisement`.
        as_path: if outbox.is_ibgp {
            AsPath::default()
        } else if outbox.is_confed {
            let mut p = AsPath::default();
            p.prepend_confed_seq(local_asn);
            p
        } else {
            let mut p = AsPath::default();
            outbox.prepend_external(&mut p, local_asn);
            p
        },
        local_pref: (outbox.is_ibgp || outbox.is_confed).then_some(LOCAL_PREF),
        communities: if outbox.gs_send && !outbox.is_ibgp && !outbox.is_confed {
            vec![crate::message::COMMUNITY_GRACEFUL_SHUTDOWN]
        } else {
            Vec::new()
        },
        extended_communities: r.extended_communities.clone(),
        pmsi: r.pmsi,
        extra: EvpnAttrs::default(),
    }
}

/// The local route `r` as the Loc-RIB candidate it competes as.
pub(super) fn local_evpn(r: &WireRoute) -> EvpnRoute {
    let mut route = super::decision::redistributed_route();
    route.next_hop = Some(r.next_hop);
    route.extended_communities.clone_from(&r.ext_communities);
    EvpnRoute {
        nlri: nlri_of(r),
        route,
        pmsi: match &r.key {
            // RFC 9625 §5.2: the S-PMSI's IR label is the domain's second
            // VNI, its tunnel endpoint our VTEP (LIR clear).
            EvpnKey::Imet { origin, .. } | EvpnKey::SPmsiAd { origin, .. } => Some(Pmsi {
                vni: r.vni,
                tunnel_ip: *origin,
            }),
            _ => None,
        },
        pmsi_raw: None,
        ipv6_extended_communities: Vec::new(),
    }
}

/// The wire key, VNI (always 0) and ESI of a received Type 6/7/8 route.
fn mcast_key(nlri: &EvpnNlri) -> (EvpnKey, u32, [u8; 10]) {
    match nlri {
        EvpnNlri::SelectiveMulticast { rd, tag, grp, .. } => (
            EvpnKey::SelectiveMulticast {
                rd: *rd,
                tag: *tag,
                source: grp.source,
                group: grp.group,
                origin: grp.origin,
            },
            0,
            [0; 10],
        ),
        EvpnNlri::McastMembershipSync {
            rd, esi, tag, grp, ..
        } => (
            EvpnKey::McastMembershipSync {
                rd: *rd,
                esi: *esi,
                tag: *tag,
                source: grp.source,
                group: grp.group,
                origin: grp.origin,
            },
            0,
            *esi,
        ),
        EvpnNlri::McastLeaveSync {
            rd, esi, tag, grp, ..
        } => (
            EvpnKey::McastLeaveSync {
                rd: *rd,
                esi: *esi,
                tag: *tag,
                source: grp.source,
                group: grp.group,
                origin: grp.origin,
            },
            0,
            *esi,
        ),
        _ => unreachable!("not a Type 6/7/8 route"),
    }
}

/// The PMSI tunnel endpoint of a Type 3 or Type 10 (VNI 0: unusable).
fn flood_of(nlri: &EvpnNlri, pmsi: Option<Pmsi>) -> Option<IpAddr> {
    match (nlri, pmsi) {
        (EvpnNlri::InclusiveMulticast { .. } | EvpnNlri::SPmsiAd { .. }, Some(p)) if p.vni != 0 => {
            Some(p.tunnel_ip)
        }
        _ => None,
    }
}

/// The wire key of a received S-PMSI A-D route.
fn spmsi_key(nlri: &EvpnNlri) -> EvpnKey {
    let EvpnNlri::SPmsiAd {
        rd,
        tag,
        source,
        group,
        origin,
    } = nlri
    else {
        unreachable!("not a Type 10 route")
    };
    EvpnKey::SPmsiAd {
        rd: *rd,
        tag: *tag,
        source: *source,
        group: *group,
        origin: *origin,
    }
}

/// Flags and Max Response Time of a Type 6/7/8 route (`None` for the rest).
fn mcast_attrs(nlri: &EvpnNlri) -> Option<McastAttrs> {
    match nlri {
        EvpnNlri::SelectiveMulticast { flags, .. }
        | EvpnNlri::McastMembershipSync { flags, .. } => Some(McastAttrs {
            flags: *flags,
            max_resp_time: 0,
        }),
        EvpnNlri::McastLeaveSync {
            flags, max_resp, ..
        } => Some(McastAttrs {
            flags: *flags,
            max_resp_time: *max_resp,
        }),
        _ => None,
    }
}

impl BgpRib {
    /// Applies one `RedistributeMacs` push from `nos-fdbd`'s `domain`.
    pub fn apply_evpn_local(&mut self, domain: &str, update: EvpnUpdate) {
        self.apply_evpn_source(EvpnSource::Domain(domain.to_string()), update);
    }

    /// How many local EVPN routes are held, across every source.
    pub fn evpn_local_len(&self) -> usize {
        self.evpn_local.values().map(HashMap::len).sum()
    }

    /// Applies one push of local EVPN routes — `RedistributeMacs` from a
    /// domain's `nos-fdbd` or `RedistributeEvpnPrefixes` from a table's
    /// `nos-ribd` (MAC mobility is a no-op for its Type-5 routes).
    pub fn apply_evpn_source(&mut self, source: EvpnSource, update: EvpnUpdate) {
        let now = Instant::now();
        match update {
            EvpnUpdate::Full(routes) => {
                let mut prepared: Vec<(WireRoute, bool)> = routes
                    .into_iter()
                    .map(|r| self.with_local_mobility(r, now))
                    .collect();
                prepared.sort_by_key(|(r, _)| evpn_send_rank(&nlri_of(r)));
                let new: HashMap<EvpnKey, WireRoute> = prepared
                    .iter()
                    .map(|(r, _)| (r.key.clone(), r.clone()))
                    .collect();
                let old = self
                    .evpn_local
                    .insert(source, new.clone())
                    .unwrap_or_default();
                for (key, r) in &old {
                    // A changed ESI or label is one implicit replace (the
                    // route key is the same): only a vanished key withdraws.
                    if new.get(key).map(|n| nlri_of(n).route_key()) != Some(nlri_of(r).route_key())
                    {
                        self.withdraw_evpn(&nlri_of(r));
                    }
                }
                for (r, wins) in &prepared {
                    if *wins {
                        self.announce_evpn(r);
                    }
                }
            }
            EvpnUpdate::Add(r) => {
                let (r, wins) = self.with_local_mobility(r, now);
                let old = self
                    .evpn_local
                    .entry(source)
                    .or_default()
                    .insert(r.key.clone(), r.clone());
                if let Some(old) = old.filter(|o| nlri_of(o).route_key() != nlri_of(&r).route_key())
                {
                    self.withdraw_evpn(&nlri_of(&old));
                }
                if wins {
                    self.announce_evpn(&r);
                }
            }
            EvpnUpdate::Remove(key) => {
                let old = self
                    .evpn_local
                    .get_mut(&source)
                    .and_then(|t| t.remove(&key));
                if let Some(r) = old {
                    self.withdraw_evpn(&nlri_of(&r));
                }
            }
            // Staged per source by `server.rs`'s `EvpnStaging` (#724).
            EvpnUpdate::FullPart(_) => {}
        }
    }

    /// Attaches an RFC 7432 §7.7 MAC Mobility community to a Type-2 route
    /// pushed by `nos-fdbd`, with a sequence one past whatever `(VNI, MAC)`'s
    /// current winner (local or remote) holds if some other owner currently
    /// holds it — so a genuine local re-learn always outranks a stale remote
    /// copy — or `owner`'s own unchanged sequence when it already holds it
    /// (an ordinary re-push isn't a re-learn). Registers it as a mobility
    /// candidate either way. Returns the (possibly rewritten) route and
    /// whether it's the current winner and should actually be announced —
    /// `false` only when `(VNI, MAC)` is frozen as a duplicate (see
    /// `mac_mobility::MacMobility`). A route with no `(VNI, MAC)` identity
    /// (only Type-2 has one) passes through unchanged, always announced.
    fn with_local_mobility(&mut self, mut r: WireRoute, now: Instant) -> (WireRoute, bool) {
        let Some((vni, tag, mac, esi)) = super::mobility_key(&nlri_of(&r), &r.ext_communities)
        else {
            return (r, true);
        };
        // A local claim can change which received copy holds the MAC (#1892).
        self.evpn_adj_rib_in
            .mark(super::EvpnGroup::Mac { tag, mac });
        let seq = self.mac_mobility.local_seq(vni, tag, mac, r.next_hop, esi);
        r.ext_communities
            .retain(|c| nos_proto::evpn_id::parse_mac_mobility(*c).is_none());
        r.ext_communities
            .push(nos_proto::evpn_id::mac_mobility_ext(seq, false));
        let wins = self
            .mac_mobility
            .candidate(vni, tag, mac, r.next_hop, esi, seq, false, now);
        if !wins {
            warn!(vni, tag, mac = %format_mac(mac), "local mac not advertised: mobility frozen");
        }
        (r, wins)
    }

    /// After a remote MAC/IP route is learned (`rib.rs`'s `handle_update`,
    /// right after registering it as a mobility candidate), withdraws any
    /// local advertisement for the same `(VNI, MAC)` that no longer holds it —
    /// RFC 7432 §15.1: a PE that learns a remote route with a different ESI
    /// and a higher sequence number for a MAC it also advertises locally must
    /// withdraw its own claim. A local route on the holder's own non-zero ESI
    /// (the same multi-homed segment) is never withdrawn. The MAC stays known to `nos-fdbd`'s own local-MAC
    /// bookkeeping; a later fresh push (a real local re-learn) picks a new,
    /// higher sequence and reclaims it via `apply_evpn_local`.
    pub(super) fn mac_mobility_recheck(&mut self, vni: u32, tag: u32, mac: [u8; 6]) {
        let stale: Vec<WireRoute> = self
            .evpn_local
            .values()
            .flat_map(HashMap::values)
            .filter(|r| {
                super::mobility_key(&nlri_of(r), &r.ext_communities).is_some_and(
                    |(v, t, m, esi)| {
                        (v, t, m) == (vni, tag, mac)
                            && !self.mac_mobility.holds(vni, tag, mac, r.next_hop, esi)
                    },
                )
            })
            .cloned()
            .collect();
        for r in stale {
            self.withdraw_evpn(&nlri_of(&r));
            warn!(vni, tag, mac = %format_mac(mac), evt = "local-mac-mobility-lost", "local mac mobility lost: remote advertisement now wins");
        }
    }

    /// A Type-2 route of `(vni, tag, mac)` is gone (#1785): re-elects the
    /// mobility holder among the routes that remain (received, GR-stale
    /// included, and local), marks the group for the feeds (#1892), and
    /// re-announces a local route that holds the MAC again. Then
    /// `mac_mobility_recheck` withdraws any local route that lost.
    pub(super) fn reelect_mac(&mut self, vni: u32, tag: u32, mac: [u8; 6]) {
        let seq_of = |ecs: &[u64]| {
            ecs.iter()
                .find_map(|c| nos_proto::evpn_id::parse_mac_mobility(*c))
                .unwrap_or((0, false))
        };
        let mut cands: Vec<crate::mac_mobility::Candidate> = self
            .evpn_adj_rib_in
            .members(&super::EvpnGroup::Mac { tag, mac })
            .into_iter()
            .filter_map(|(_, r)| {
                let (v, _, _, esi) = super::mobility_key(&r.nlri, &r.extended_communities)?;
                let (seq, sticky) = seq_of(&r.extended_communities);
                (v == vni).then_some((r.vtep(), esi, seq, sticky))
            })
            .collect();
        let local: Vec<WireRoute> = self
            .evpn_local
            .values()
            .flat_map(HashMap::values)
            .filter(|r| {
                super::mobility_key(&nlri_of(r), &r.ext_communities)
                    .is_some_and(|(v, t, m, _)| (v, t, m) == (vni, tag, mac))
            })
            .cloned()
            .collect();
        for r in &local {
            if let Some((_, _, _, esi)) = super::evpn_mac_key(&nlri_of(r)) {
                let (seq, sticky) = seq_of(&r.ext_communities);
                cands.push((r.next_hop, esi, seq, sticky));
            }
        }
        if self
            .mac_mobility
            .reelect(vni, tag, mac, &cands, Instant::now())
        {
            self.evpn_adj_rib_in
                .mark(super::EvpnGroup::Mac { tag, mac });
        }
        self.mac_mobility_recheck(vni, tag, mac);
        // A local route that holds the MAC again (the remote winner is gone)
        // was withdrawn when it lost: announce it again (idempotent).
        for r in local {
            if let Some((_, _, _, esi)) = super::evpn_mac_key(&nlri_of(&r))
                && self.mac_mobility.holds(vni, tag, mac, r.next_hop, esi)
            {
                self.announce_evpn(&r);
            }
        }
    }

    /// Re-elects every Type-2 removed from the Adj-RIB-In since the last
    /// call, then re-selects every key that changed. Call it after any batch
    /// of changes.
    pub(super) fn settle_evpn(&mut self) {
        for (vni, tag, mac) in self.evpn_adj_rib_in.take_vanished() {
            self.reelect_mac(vni, tag, mac);
        }
        // Then the Loc-RIB, for the keys that changed only (#2057).
        for key in self.evpn_adj_rib_in.take_touched() {
            self.select_evpn(&key);
        }
    }

    /// A local route holds its MAC: it competes in the Loc-RIB.
    fn announce_evpn(&mut self, r: &WireRoute) {
        let route = local_evpn(r);
        let key = route.nlri.route_key();
        self.evpn_local_idx.insert(key.clone(), route);
        self.select_evpn(&key);
    }

    /// A local route is gone, or lost its MAC: another copy may take over.
    fn withdraw_evpn(&mut self, nlri: &EvpnNlri) {
        let key = nlri.route_key();
        self.evpn_local_idx.remove(&key);
        self.select_evpn(&key);
    }

    /// Initial advertisement of the EVPN Loc-RIB to a just-established peer
    /// (called by `peer_established`): Type 4, Type 1, then the rest.
    pub(super) fn announce_evpn_to(&mut self, peer: IpAddr) {
        self.evpn_adj_rib_out.entry(peer).or_default().clear();
        let mut keys: Vec<EvpnNlri> = self.evpn_loc.keys().cloned().collect();
        keys.sort_by_key(evpn_send_rank);
        for k in keys {
            self.sync_evpn_to(peer, &k, false);
        }
    }

    /// RT-Constraint membership of `peer` changed at `keys`: announce the
    /// routes they newly cover, withdraw those no longer wanted.
    pub(super) fn resync_evpn(&mut self, peer: IpAddr, keys: &[super::RtcKey]) {
        let mut covered: Vec<EvpnNlri> = self
            .evpn_loc
            .keys()
            .filter(|k| {
                self.evpn_best(k)
                    .is_some_and(|r| keys.iter().any(|c| c.covers_any(&r.extended_communities)))
            })
            .cloned()
            .collect();
        covered.sort_by_key(evpn_send_rank);
        for k in covered {
            self.sync_evpn_to(peer, &k, false);
        }
    }

    /// Route refresh (RFC 2918) of EVPN: re-sends what `peer` was last sent.
    pub(super) fn resend_evpn(&self, peer: IpAddr) {
        let Some(outbox) = self.peer_outboxes.get(&peer) else {
            return;
        };
        for adv in self
            .evpn_adj_rib_out
            .get(&peer)
            .into_iter()
            .flat_map(HashMap::values)
        {
            outbox.tx.send(OutboundUpdate::AnnounceEvpn(adv.clone()));
        }
    }

    /// Every received Type-2/3/4 route, across peers, as the wire shape
    /// `nos-fdbd` consumes. A Type-2 MAC (or MAC+IP) learned from several
    /// peers under different RDs still collapses to one PE's copies — among
    /// the PEs that hold its `(VNI, MAC)` under RFC 7432 §15 mobility (the
    /// winner, or every PE on the winner's multi-homed segment), the lowest
    /// VTEP — since `nos-fdbd`'s own `EvpnKey` keeps different RDs apart and
    /// expects one route per `(VNI, MAC)` (see `mac_mobility`). RFC 8326: among
    /// those, the highest `LOCAL_PREF` wins before the lowest VTEP, and a Type-5
    /// below its `(prefix, label)` group's best `LOCAL_PREF` is withheld.
    ///
    /// Type-5 (`EvpnKey::IpPrefix`) routes are in it too; `feeds` splits it
    /// per consumer. The test reference of `evpn_feed_drain`: it is
    /// `evpn_select` over every group.
    pub fn evpn_push_snapshot(&self) -> HashMap<EvpnKey, WireRoute> {
        self.evpn_adj_rib_in
            .groups()
            .flat_map(|g| self.evpn_select(g))
            .collect()
    }

    /// What `fdb_push_client`'s feed (`to_tables`: `Feed::Tables`) must
    /// resend: its targets and, per changed group, the routes it now gives
    /// (`Drained::all`: every group, so a mirrored group absent here is
    /// gone). `None` without a consumer (no target, or deferring): change
    /// tracking goes off and the caller clears its mirror. Run through
    /// `RibGuard::quiet`.
    pub fn evpn_feed_drain(&mut self, to_tables: bool) -> Option<(Vec<String>, EvpnDrained)> {
        let targets = if to_tables {
            &self.evpn_tables
        } else {
            &self.fdb_domains
        };
        let consumer = !self.deferring() && !targets.is_empty();
        let targets = targets.clone();
        let changes = self.evpn_adj_rib_in.changes_mut(to_tables);
        changes.set_on(consumer);
        let (all, groups): (bool, Vec<super::EvpnGroup>) = match changes.drain() {
            super::Changes::Off => return None,
            super::Changes::All => (true, self.evpn_adj_rib_in.groups().cloned().collect()),
            super::Changes::Keys(keys) => (false, keys.into_iter().collect()),
        };
        let entries = groups
            .into_iter()
            .map(|g| {
                let mut routes = self.evpn_select(&g);
                routes.retain(|_, r| feeds(r, to_tables));
                (g, routes)
            })
            .collect();
        Some((targets, super::changes::Drained { all, entries }))
    }

    /// The routes one selection group gives (`evpn_in`): RFC 7432 §15
    /// holders and RFC 8326 ranks as described on `evpn_push_snapshot`;
    /// where two copies give one output key, the lowest peer's wins.
    fn evpn_select(&self, group: &super::EvpnGroup) -> HashMap<EvpnKey, WireRoute> {
        let members = self.evpn_adj_rib_in.members(group);
        let held = |nlri: &EvpnNlri, next_hop: IpAddr, ecs: &[u64]| {
            super::mobility_key(nlri, ecs).map(|(vni, tag, mac, esi)| {
                (
                    (vni, tag, mac),
                    self.mac_mobility.holds(vni, tag, mac, next_hop, esi),
                )
            })
        };
        // RFC 7432 §15: only a PE holding a Type-2's (VNI, MAC) reaches
        // nos-fdbd — a losing PE's copy (a different RD, so it wouldn't
        // otherwise collide with the winner's own key below) is filtered out
        // here — and of a multi-homed segment's PEs, only the lowest VTEP.
        // RFC 8326: among holders, the highest LOCAL_PREF first (a drained
        // PE's copies carry 0), then the lowest VTEP. Mobility decides first.
        let mut chosen: HashMap<(u32, u32, [u8; 6]), Best> = HashMap::new();
        // Type-5 has no mobility: a copy below the best LOCAL_PREF for its
        // (prefix, label) is withheld, a lone copy stays.
        let mut best_t5: HashMap<(IpNet, u32), u32> = HashMap::new();
        for &(_, route) in &members {
            let nlri = &route.nlri;
            if let Some((key, true)) = held(nlri, route.vtep(), &route.extended_communities) {
                let rank = (Reverse(route.local_pref), route.vtep());
                let best = chosen.entry(key).or_insert(rank);
                *best = (*best).min(rank);
            }
            if let EvpnNlri::IpPrefix { prefix, label, .. } = nlri {
                let best = best_t5.entry((*prefix, *label)).or_insert(route.local_pref);
                *best = (*best).max(route.local_pref);
            }
        }
        let mut out = HashMap::new();
        for &(_, route) in &members {
            let nlri = &route.nlri;
            // RFC 9251 §9.5: a Type 7/8 without its one EVI-RT is not
            // imported; it stays held and reflected (#2057).
            if nlri.ext_malformed(&route.extended_communities).is_some() {
                continue;
            }
            if let Some((key, _)) = held(nlri, route.vtep(), &route.extended_communities)
                && chosen.get(&key).map(|c| c.1) != Some(route.vtep())
            {
                continue;
            }
            if let EvpnNlri::IpPrefix { prefix, label, .. } = nlri
                && best_t5.get(&(*prefix, *label)) > Some(&route.local_pref)
            {
                continue;
            }
            let (key, vni, esi) = match nlri {
                EvpnNlri::MacIp {
                    rd,
                    esi,
                    tag,
                    mac,
                    ip,
                    labels,
                    ..
                } => (
                    match ip {
                        Some(ip) => EvpnKey::MacIp {
                            rd: *rd,
                            mac: *mac,
                            ip: *ip,
                            tag: *tag,
                        },
                        None => EvpnKey::Mac {
                            rd: *rd,
                            mac: *mac,
                            tag: *tag,
                        },
                    },
                    labels.first().copied().unwrap_or(0),
                    *esi,
                ),
                EvpnNlri::InclusiveMulticast { rd, tag, origin } => (
                    EvpnKey::Imet {
                        rd: *rd,
                        origin: *origin,
                        tag: *tag,
                    },
                    route.pmsi.map_or(0, |p| p.vni),
                    [0; 10],
                ),
                EvpnNlri::EthernetSegment { rd, esi, origin } => (
                    EvpnKey::EthernetSegment {
                        rd: *rd,
                        esi: *esi,
                        origin: *origin,
                    },
                    0,
                    *esi,
                ),
                EvpnNlri::EthernetAd {
                    rd,
                    esi,
                    tag,
                    label,
                } => (
                    EvpnKey::EthernetAd {
                        rd: *rd,
                        esi: *esi,
                        tag: *tag,
                        origin: route.vtep(),
                    },
                    if *tag == AD_TAG_ES { 0 } else { *label },
                    *esi,
                ),
                // ponytail: only the RFC 9136 §4.4.1 interface-less form; the
                // gateway-IP and ESI overlay indexes (§4.3, §4.4.2) need a
                // recursive resolution nos-ribd doesn't do.
                EvpnNlri::IpPrefix {
                    rd,
                    esi,
                    prefix,
                    gateway,
                    label,
                    ..
                } => {
                    if !gateway.is_unspecified() || esi.iter().any(|b| *b != 0) {
                        debug!(route = %nlri, "evpn type-5 with an overlay index skipped");
                        continue;
                    }
                    (
                        EvpnKey::IpPrefix {
                            rd: *rd,
                            prefix: *prefix,
                        },
                        *label,
                        [0; 10],
                    )
                }
                EvpnNlri::SelectiveMulticast { .. }
                | EvpnNlri::McastMembershipSync { .. }
                | EvpnNlri::McastLeaveSync { .. } => mcast_key(nlri),
                EvpnNlri::SPmsiAd { .. } => {
                    (spmsi_key(nlri), route.pmsi.map_or(0, |p| p.vni), [0; 10])
                }
                EvpnNlri::Unknown { .. } => continue,
            };
            // RFC 9135 §5.2: a non-zero Label2 means symmetric IRB.
            let l3_vni = match nlri {
                EvpnNlri::MacIp {
                    ip: Some(_),
                    labels,
                    ..
                } => labels.get(1).copied().filter(|l| *l != 0),
                _ => None,
            };
            let mcast = mcast_attrs(nlri);
            // RFC 7432 §11.2: the flood destination is the PMSI's tunnel
            // endpoint, and a Type-3 with PMSI VNI 0 is unusable (#626).
            let flood_vtep = flood_of(nlri, route.pmsi);
            // `members` is lowest peer first: the first copy of a key wins.
            out.entry(key.clone()).or_insert(WireRoute {
                key,
                vni,
                next_hop: route.vtep(),
                ext_communities: route.extended_communities.clone(),
                esi,
                l3_vni,
                mcast,
                flood_vtep,
            });
        }
        out
    }
}

/// One EVPN feed's drain: per changed group, the routes it gives now.
pub type EvpnDrained = super::changes::Drained<super::EvpnGroup, HashMap<EvpnKey, WireRoute>>;

#[cfg(test)]
mod tests {
    use super::*;

    fn mac_ip(l3_vni: Option<u32>) -> WireRoute {
        WireRoute {
            key: EvpnKey::MacIp {
                rd: [0; 8],
                mac: [2, 0, 0, 0, 0, 9],
                ip: "10.72.0.20".parse().unwrap(),
                tag: 0,
            },
            vni: 10_300,
            next_hop: "10.50.0.3".parse().unwrap(),
            ext_communities: vec![],
            esi: [0; 10],
            l3_vni,
            mcast: None,
            flood_vtep: None,
        }
    }

    #[test]
    fn a_symmetric_mac_ip_carries_the_l3_vni_as_label2() {
        let labels = |r: &WireRoute| match nlri_of(r) {
            EvpnNlri::MacIp { labels, .. } => labels,
            _ => unreachable!(),
        };
        assert_eq!(labels(&mac_ip(Some(5000))), vec![10_300, 5000]);
        assert_eq!(labels(&mac_ip(None)), vec![10_300]);
    }

    #[test]
    fn a_symmetric_mac_ip_feeds_both_consumers() {
        let type5 = WireRoute {
            key: EvpnKey::IpPrefix {
                rd: [0; 8],
                prefix: "10.2.0.0/24".parse().unwrap(),
            },
            ..mac_ip(None)
        };
        let mac = WireRoute {
            key: EvpnKey::Mac {
                rd: [0; 8],
                mac: [2, 0, 0, 0, 0, 9],
                tag: 0,
            },
            ..mac_ip(None)
        };
        for (r, tables, domains) in [
            (mac_ip(Some(5000)), true, true),
            (mac_ip(None), false, true),
            (type5, true, false),
            (mac, false, true),
        ] {
            assert_eq!(
                (feeds(&r, true), feeds(&r, false)),
                (tables, domains),
                "{r:?}"
            );
        }
    }

    /// #1990: Type-4 before Type-1 before the rest, whatever the input order.
    #[test]
    fn send_rank_puts_the_ethernet_segment_first() {
        let rd = crate::vpn::Rd::default();
        let o: IpAddr = "192.0.2.1".parse().unwrap();
        let esi = crate::evpn::Esi::default();
        let mut v = [
            EvpnNlri::InclusiveMulticast {
                rd,
                tag: 0,
                origin: o,
            },
            EvpnNlri::EthernetAd {
                rd,
                esi,
                tag: 5,
                label: 5,
            },
            EvpnNlri::EthernetSegment { rd, esi, origin: o },
            EvpnNlri::EthernetAd {
                rd,
                esi,
                tag: 0,
                label: 0,
            },
        ];
        v.sort_by_key(evpn_send_rank);
        let types: Vec<u8> = v.iter().map(EvpnNlri::route_type).collect();
        assert_eq!(types, [4, 1, 1, 3]);
    }
}
