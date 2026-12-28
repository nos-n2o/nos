//! The EVPN Loc-RIB and its send side (#2057), on the pattern of
//! `vpn_out.rs`. Per route key (`EvpnNlri::route_key`) the decision process
//! picks one copy among every peer's and the local one (`select_evpn`), and
//! `sync_evpn_to` sends that copy to each peer through the RFC 4456
//! reflection rules (`build_advertisement`), the peer-group's
//! `evpn-export-policy` and RT-Constraint.
//!
//! Two selections exist and stay apart: this one decides what is *sent*; the
//! feed to `nos-fdbd`/`nos-ribd` (`evpn_out::evpn_select`) decides what is
//! *forwarded* from the whole Adj-RIB-In, because multihoming, aliasing and
//! DF election need every PE's route.
//!
//! A change costs O(peers): `EvpnIn` records the touched keys and
//! `settle_evpn` re-selects those only.

use std::net::IpAddr;

use ipnet::IpNet;
use nos_proto::AddressFamily;

use super::evpn_out::{evpn_send_rank, AdvertisedEvpn, EvpnAttrs};
use super::{
    apply_policy, best_index, build_advertisement, info, BgpRib, Candidate, EvpnRoute,
    OutboundUpdate, PolicyPeer, RouteOrigin,
};
use crate::evpn::EvpnNlri;

/// Types 4, 7 and 8 carry an ES-Import or EVI-RT community, not a Route
/// Target: RT-Constraint and the export policy let them through, or
/// multihoming breaks (RFC 7432 section 7.6, RFC 9251 section 9.5).
fn exempt(nlri: &EvpnNlri) -> bool {
    matches!(
        nlri,
        EvpnNlri::EthernetSegment { .. }
            | EvpnNlri::McastMembershipSync { .. }
            | EvpnNlri::McastLeaveSync { .. }
    )
}

/// Route types this speaker may pass on: the ones it knows, and 9 and 11
/// (RFC 9572), whose whole body is the key. Any other unknown type is shown
/// and logged only (RFC 7606 section 5.4).
pub(super) fn reflectable(nlri: &EvpnNlri) -> bool {
    !matches!(nlri, EvpnNlri::Unknown { route_type, .. } if !matches!(route_type, 9 | 11))
}

/// `(static, sequence)` of a route's MAC Mobility community (RFC 7432
/// section 7.7).
fn mobility_rank(r: &EvpnRoute) -> (bool, u32) {
    r.extended_communities
        .iter()
        .find_map(|c| nos_proto::evpn_id::parse_mac_mobility(*c))
        .map_or((false, 0), |(seq, sticky)| (sticky, seq))
}

impl BgpRib {
    /// The selected copy of `key`, read back from its owner.
    pub(super) fn evpn_best(&self, key: &EvpnNlri) -> Option<&EvpnRoute> {
        match self.evpn_loc.get(key)? {
            RouteOrigin::Peer(p) => self.evpn_adj_rib_in.get(p)?.get(key),
            RouteOrigin::Local => self.evpn_local_idx.get(key),
        }
    }

    /// How many keys the Loc-RIB holds.
    pub fn evpn_loc_len(&self) -> usize {
        self.evpn_loc.len()
    }

    /// How many keys `select_evpn` ran for since the start.
    pub fn evpn_selects(&self) -> u64 {
        self.evpn_selects
    }

    /// Whether `peer`'s copy of `key` is the selected one.
    pub fn evpn_is_best(&self, peer: IpAddr, key: &EvpnNlri) -> bool {
        self.evpn_loc.get(key) == Some(&RouteOrigin::Peer(peer))
    }

    /// Re-decides `key` among every peer's copy and the local one and, when
    /// anything changed, brings every peer in line with it.
    pub(super) fn select_evpn(&mut self, key: &EvpnNlri) {
        self.evpn_selects += 1;
        let new = {
            let mut who: Vec<(RouteOrigin, &EvpnRoute)> = self
                .evpn_adj_rib_in
                .copies(key)
                .into_iter()
                .map(|(p, r)| (RouteOrigin::Peer(p), r))
                .collect();
            if let Some(l) = self.evpn_local_idx.get(key) {
                who.push((RouteOrigin::Local, l));
            }
            // Two copies of one MAC under one RD: the static bit, then the
            // MAC Mobility sequence, before `LOCAL_PREF` (rfc7432bis section
            // 7.13.1). Different RDs are different keys and never compete.
            if matches!(key, EvpnNlri::MacIp { .. })
                && let Some(best) = who.iter().map(|(_, r)| mobility_rank(r)).max()
            {
                who.retain(|(_, r)| mobility_rank(r) == best);
            }
            let candidates: Vec<Candidate> =
                who.iter().map(|(_, r)| (r.route.clone(), 0)).collect();
            best_index(&candidates, &self.igp).map(|i| who[i].0)
        };
        if self.evpn_loc.get(key).copied() != new {
            match new {
                Some(o) => self.evpn_loc.insert(key.clone(), o),
                None => self.evpn_loc.remove(key),
            };
        }
        // Every re-selection: the best copy may have changed its attributes
        // with its owner unchanged.
        self.loc_tap_evpn(key);
        if self.deferring() {
            return; // the deferral's end sends the initial update
        }
        let peers: Vec<IpAddr> = self.peer_outboxes.keys().copied().collect();
        for peer in peers {
            self.sync_evpn_to(peer, key, false);
        }
    }

    /// `r` rewritten for `peer`, or `None` when `peer` must not have it.
    fn advertise_evpn(&self, peer: IpAddr, r: &EvpnRoute) -> Option<AdvertisedEvpn> {
        let outbox = self.peer_outboxes.get(&peer)?;
        if !outbox.negotiated_afs.contains(&AddressFamily::L2vpnEvpn) || !reflectable(&r.nlri) {
            return None;
        }
        let exempt = exempt(&r.nlri);
        // RFC 4684: Types 4, 7 and 8 are never held back.
        if !exempt
            && outbox
                .rtc_interest
                .as_ref()
                .is_some_and(|i| !i.permits(&r.extended_communities))
        {
            return None;
        }
        let policy = self.evpn_export.get(&peer);
        let local = r.route.origin == RouteOrigin::Local;
        if local && policy.is_none() {
            // The bytes of every release before reflection.
            return Some(super::evpn_out::advertise_local(outbox, self.local_asn, r));
        }
        // A received route crosses an eBGP session, either way, only under
        // an `evpn-export-policy` (the unicast default, RFC 8212).
        if !local && policy.is_none() && !(r.route.learned_via_ibgp && outbox.is_ibgp) {
            return None;
        }
        let rd = r.nlri.rd();
        let adv = build_advertisement(
            IpNet::V4(ipnet::Ipv4Net::default()),
            &r.route,
            peer,
            outbox,
            self.local_asn,
            self.source_is_rr_client(&r.route),
            self.cluster_id,
            Some((AddressFamily::L2vpnEvpn, &*nos_rpl::ACCEPT_ALL, rd)),
        )?;
        let (mut communities, mut large) = (adv.communities, adv.large_communities);
        if let (Some(policy), false) = (policy, exempt) {
            // Accept or reject, and standard and large communities: every
            // other rewrite is ignored (RFC 4456 section 10).
            let prefix = match &r.nlri {
                EvpnNlri::IpPrefix { prefix, .. } => *prefix,
                _ => IpNet::V4(ipnet::Ipv4Net::default()),
            };
            let out = apply_policy(
                prefix,
                super::RibRoute {
                    communities,
                    large_communities: large,
                    ..r.route.clone()
                },
                policy,
                Some(PolicyPeer::new(peer, outbox.remote_asn)),
                rd,
            )?;
            (communities, large) = (out.communities, out.large_communities);
        }
        Some(AdvertisedEvpn {
            nlri: r.nlri.clone(),
            // Never rewritten: the next hop is the VTEP (RFC 4456 section 10).
            next_hop: r.vtep(),
            as_path: adv.as_path,
            local_pref: adv.local_pref,
            communities,
            extended_communities: adv.extended_communities,
            pmsi: r.pmsi,
            extra: EvpnAttrs {
                origin: adv.origin,
                med: adv.med,
                originator_id: adv.originator_id,
                cluster_list: adv.cluster_list,
                large_communities: large,
                ipv6_extended_communities: r.ipv6_extended_communities.clone(),
                pmsi_raw: r.pmsi_raw.clone(),
                atomic_aggregate: adv.atomic_aggregate,
                aggregator: adv.aggregator,
                otc: adv.otc,
                unknown: adv.unknown,
            },
        })
    }

    /// Brings `peer` in line with the selected copy of `key`, diffed against
    /// what it was last sent; `force` re-sends even an unchanged state. A
    /// changed ESI or label is one implicit replace, never a withdrawal.
    pub(super) fn sync_evpn_to(&mut self, peer: IpAddr, key: &EvpnNlri, force: bool) {
        let Some(outbox) = self.peer_outboxes.get(&peer) else {
            return;
        };
        let (tx, negotiated) = (
            outbox.tx.clone(),
            outbox.negotiated_afs.contains(&AddressFamily::L2vpnEvpn),
        );
        let adv = self
            .evpn_best(key)
            .and_then(|r| self.advertise_evpn(peer, r));
        let sent = self.evpn_adj_rib_out.entry(peer).or_default();
        match adv {
            Some(adv) => {
                if !force && sent.get(key) == Some(&adv) {
                    return;
                }
                info!(peer = %peer, route_type = key.route_type(), route = %adv.nlri, next_hop = %adv.next_hop, evt_key = "*", evt = "evpn-route-advertised", "evpn route advertised");
                sent.insert(key.clone(), adv.clone());
                tx.send(OutboundUpdate::AnnounceEvpn(adv));
            }
            None => match sent.remove(key) {
                Some(old) => {
                    info!(peer = %peer, route_type = key.route_type(), route = %old.nlri, evt_key = "*", evt = "evpn-route-advertisement-withdrawn", "evpn route advertisement withdrawn");
                    tx.send(OutboundUpdate::WithdrawEvpn(old.nlri));
                }
                // Withdrawing an unknown route is legal, as in `resync_prefix`.
                None if force && negotiated => {
                    tx.send(OutboundUpdate::WithdrawEvpn(key.clone()));
                }
                None => {}
            },
        }
    }

    /// Re-syncs every key `peer` holds or the Loc-RIB has (a changed export
    /// policy): the diff sends what changed only.
    pub(super) fn reexport_evpn(&mut self, peer: IpAddr) {
        let mut keys: std::collections::HashSet<EvpnNlri> = self.evpn_loc.keys().cloned().collect();
        keys.extend(
            self.evpn_adj_rib_out
                .get(&peer)
                .into_iter()
                .flat_map(|t| t.keys().cloned()),
        );
        let mut keys: Vec<EvpnNlri> = keys.into_iter().collect();
        keys.sort_by_key(evpn_send_rank);
        for k in keys {
            self.sync_evpn_to(peer, &k, false);
        }
    }

    /// `peer`'s EVPN export policy (`None`: local and iBGP-reflected routes).
    /// Call before `peer_established`.
    pub fn set_peer_evpn_export_policy(
        &mut self,
        peer: IpAddr,
        policy: Option<std::sync::Arc<nos_rpl::CompiledPolicy>>,
    ) {
        match policy {
            Some(p) => self.evpn_export.insert(peer, p),
            None => self.evpn_export.remove(&peer),
        };
    }
}
