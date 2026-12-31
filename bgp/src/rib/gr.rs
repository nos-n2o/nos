//! Graceful restart, selection deferral, route refresh and the initial
//! advertisement to a freshly established peer. Moved verbatim out of
//! `rib.rs`.

use super::labeled::is_labeled;
use super::opaque::is_opaque;
use super::{
    build_advertisement, family_of, info, message, warn, AddressFamily, Arc, BgpRib,
    CompiledPolicy, Duration, EvpnRoute, HashSet, Instant, IpAddr, IpNet, NextHopMode,
    OutboundUpdate, OutboxTx, PeerGr, PeerOutbox,
};

/// Which timer of a family's graceful restart runs (RFC 4724, RFC 9494).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GrPhase {
    /// The Restart Time (or, once the peer is back, the stale time).
    Restart,
    /// The long-lived phase: routes carry `LLGR_STALE`.
    Llgr,
}

/// One family's graceful restart timer of one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct GrTimer {
    pub(super) phase: GrPhase,
    pub(super) until: Instant,
    /// How long the long-lived phase lasts once `until` passes in
    /// `Restart`; zero ends the graceful restart there.
    pub(super) llst: Duration,
}

/// A peer-group's RFC 8326 knobs, per peer (`BgpRib::set_graceful_shutdown`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GsKnobs {
    /// Sender: tag exports and demote what the peer sends.
    pub send: bool,
    /// Receiver side switched off.
    pub receive_off: bool,
}

impl GsKnobs {
    /// RFC 8326 for one eBGP-received route: the initiator (§4.2) tags it,
    /// the receiver (§4.1) demotes a tagged one. True: set `LOCAL_PREF` 0.
    pub(super) fn apply(self, communities: &mut Vec<u32>) -> bool {
        let tagged = communities.contains(&crate::message::COMMUNITY_GRACEFUL_SHUTDOWN);
        if self.send && !tagged {
            communities.push(crate::message::COMMUNITY_GRACEFUL_SHUTDOWN);
        }
        self.send || (tagged && !self.receive_off)
    }
}

impl BgpRib {
    /// Registers a newly-`Established` peer's outbound channel and does an
    /// initial full advertisement of the current Loc-RIB to it.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::fn_params_excessive_bools)] // each bool is an independent, unrelated flag
    #[allow(clippy::similar_names)] // is_rr_client (reflector) vs. is_rs_client (server)
    pub fn peer_established(
        &mut self,
        peer: IpAddr,
        is_ibgp: bool,
        local_addr: Option<IpAddr>,
        negotiated_afs: HashSet<AddressFamily>,
        mp_bgp_negotiated: bool,
        next_hop_mode: Option<NextHopMode>,
        is_rr_client: bool,
        is_rs_client: bool,
        add_path_tx: HashSet<AddressFamily>,
        export_policy: Arc<CompiledPolicy>,
        tx: OutboxTx,
    ) {
        self.gr_peer_returned(peer);
        self.peer_stats.insert(peer, super::PeerStats::default());
        let rtc_negotiated = negotiated_afs.contains(&AddressFamily::RtConstraint);
        let remote_asn = self.peer_asns.get(&peer).copied().unwrap_or(0);
        self.peer_outboxes.insert(
            peer,
            PeerOutbox {
                tx,
                is_ibgp,
                is_confed: self.confed_peers.contains(&peer),
                announce_rpki_state: self.rpki_state_peers.contains(&peer),
                site_of_origin: self.soo_peers.get(&peer).copied(),
                gs_send: self.gs_peers.get(&peer).is_some_and(|k| k.send),
                confed_id: self.confed_id,
                local_as: self.local_as_peers.get(&peer).copied(),
                as_knobs: self.as_knob_peers.get(&peer).copied().unwrap_or_default(),
                default_orig: self
                    .default_orig_peers
                    .get(&peer)
                    .cloned()
                    .unwrap_or_default(),
                local_addr,
                negotiated_afs,
                mp_bgp_negotiated,
                next_hop_mode,
                is_rr_client,
                is_rs_client,
                remote_asn,
                remote_role: self.role_peers.get(&peer).map(|r| r.counterpart()),
                policy_roles: self.policy_roles(peer),
                add_path_tx,
                add_path_send_count: self.add_path_counts.get(&peer).copied().unwrap_or(
                    nos_proto::BgpPeerGroup::default_add_path_send_count(is_rs_client),
                ),
                export_policy,
                rtc_interest: self.rtc_interest_for(peer, rtc_negotiated),
                llgr: self.llgr_local.is_some() && self.gr.get(&peer).is_some_and(|g| g.llgr),
                llgr_partial: self.llgr_partial,
                disabled: HashSet::new(),
                orf: super::orf::PeerOrf::new(
                    self.orf_recv.get(&peer).copied().unwrap_or_default(),
                    Instant::now(),
                ),
            },
        );
        if let Some(deferral) = self.deferral.as_mut() {
            let families = self.peer_outboxes[&peer].negotiated_afs.clone();
            deferral.established(peer, self.gr.get(&peer).copied(), &families);
            // Ending it sends this peer's initial update too.
            self.maybe_end_deferral(Instant::now());
            return;
        }
        self.initial_update(peer);
    }

    /// The initial full advertisement of the current Loc-RIB (and local
    /// EVPN routes) to a just-established peer, then — toward a graceful
    /// restart peer — one End-of-RIB per negotiated family (RFC 4724 §2),
    /// on the same channel so it follows the dump.
    pub(super) fn initial_update(&mut self, peer: IpAddr) {
        let Some(outbox) = self.peer_outboxes.get(&peer) else {
            return;
        };
        let add_path = !outbox.add_path_tx.is_empty();
        let mut advertised = HashSet::new();
        for (prefix, best) in &self.loc_rib {
            if outbox.add_path_tx.contains(&family_of(*prefix))
                || self.suppressed_by_aggregate(*prefix)
            {
                continue;
            }
            let source_is_rr_client = self.source_is_rr_client(best);
            if let Some(adv) = build_advertisement(
                *prefix,
                best,
                peer,
                outbox,
                self.local_asn,
                source_is_rr_client,
                self.cluster_id,
                None,
            ) {
                outbox.tx.send(OutboundUpdate::Announce(adv));
                advertised.insert(*prefix);
            }
        }
        self.adj_rib_out.insert(peer, advertised);
        self.default_originate_initial(peer);
        // Membership and its End-of-RIB first: the VPN/EVPN dump below is
        // filtered by what the peer's own membership asked for.
        self.announce_rtc_to(peer);
        self.announce_evpn_to(peer);
        self.announce_flowspec_to(peer);
        self.announce_vpn_to(peer);
        self.announce_labeled_to(peer);
        self.announce_opaque_to(peer);
        self.announce_vpn_flow_to(peer);
        if add_path {
            let prefixes: Vec<IpNet> = self.loc_rib.keys().copied().collect();
            for prefix in prefixes {
                self.propagate_add_path(prefix, Some(peer));
            }
        }
        // RFC 4724 section 2 recommends End-of-RIB outside graceful restart
        // too: labeled unicast and VPN always send it, a restarted peer's
        // first ILM push waits for it (#2071, #2072).
        let gr = self.gr.contains_key(&peer);
        let outbox = &self.peer_outboxes[&peer];
        for family in AddressFamily::ALL {
            let labeled = is_labeled(family) || crate::fsm::is_vpn(family);
            // RT-Constraint's went out right after its dump.
            // ORF: the family's own End-of-RIB follows its filtered dump.
            if (gr || labeled)
                && family != AddressFamily::RtConstraint
                && outbox.negotiated_afs.contains(&family)
                && !outbox.orf.is_waiting(family)
            {
                // Our labels are not out yet: `send_owed_end_of_rib`.
                if labeled && self.labeled.hold.unanswered {
                    self.labeled.hold.owed.insert((peer, family));
                } else {
                    outbox.tx.send(OutboundUpdate::EndOfRib(family));
                }
            }
        }
    }

    /// Starts RFC 4724 §4.1 selection deferral: `nos-ribd` still held
    /// `routes` BGP routes when this process started. Call before any
    /// session starts; `peers` are the configured, non-shut ones.
    pub fn begin_deferral(
        &mut self,
        routes: u32,
        restart_time: u16,
        selection_deferral_time: u16,
        peers: impl IntoIterator<Item = IpAddr>,
    ) {
        info!(
            bgp_routes = routes,
            evt = "graceful-restart-deferring-route-selection",
            "graceful restart: forwarding state preserved, deferring route selection"
        );
        self.forwarding_preserved = true;
        let now = Instant::now();
        let mut deferral =
            crate::gr::Deferral::new(now, restart_time, selection_deferral_time, peers);
        if self.redistribute_seen {
            deferral.local_routes_in();
        }
        self.deferral = Some(deferral);
        self.maybe_end_deferral(now);
    }

    /// Whether selection deferral is in progress — our R bit.
    pub fn deferring(&self) -> bool {
        self.deferral.is_some()
    }

    /// The peers the deferral still waits for (`reconcile::tests`).
    #[cfg(test)]
    pub(crate) fn deferral_waiting(&self) -> Option<Vec<IpAddr>> {
        self.deferral.as_ref().map(crate::gr::Deferral::waiting)
    }

    /// Ends the deferral if it is over: every established peer gets its
    /// initial update and End-of-RIB, and the next push to `nos-ribd` is a
    /// `Full` that replaces what it kept (§4.1: stale forwarding state goes).
    pub(super) fn maybe_end_deferral(&mut self, now: Instant) {
        let over = self.deferral.as_ref().and_then(|d| d.over(now));
        // The first topology of each `link-state-source` counts as our own
        // routes: an End-of-RIB without it would make the peers purge it.
        let Some(reason) = over.filter(|r| *r == "timer" || self.link_state_ready()) else {
            return;
        };
        self.deferral = None;
        info!(reason = %reason, evt = "route-selection-deferral-ended", "route selection deferral ended");
        self.loc_resync();
        let peers: Vec<IpAddr> = self.peer_outboxes.keys().copied().collect();
        for peer in peers {
            self.initial_update(peer);
        }
    }

    /// RFC 2918 `ROUTE_REFRESH` handling: re-sends the current Loc-RIB to
    /// `peer`, for prefixes of `family` only. Reuses `build_advertisement`'s
    /// full eligibility logic (split-horizon, negotiated-AF check,
    /// source-peer echo), so a family the peer never negotiated is silently
    /// a no-op. Does not touch `adj_rib_out`: a resend re-announces exactly
    /// the prefix set already recorded as sent, so the withdrawal-diffing
    /// bookkeeping `recompute_and_propagate` relies on is unaffected.
    pub fn resend_all(&mut self, peer: IpAddr, family: AddressFamily, enhanced: bool) {
        // Deferring: the initial update at its end sends everything anyway.
        let Some(outbox) = self.peer_outboxes.get(&peer).filter(|_| !self.deferring()) else {
            return;
        };
        let marker = |subtype| OutboundUpdate::RefreshMarker { family, subtype };
        if enhanced {
            outbox.tx.send(marker(message::REFRESH_BORR));
        }
        if family == AddressFamily::L2vpnEvpn {
            self.resend_evpn(peer);
        } else if matches!(
            family,
            AddressFamily::Ipv4Flowspec | AddressFamily::Ipv6Flowspec
        ) {
            self.resend_flowspec(peer, family);
        } else if matches!(
            family,
            AddressFamily::Vpnv4Flowspec | AddressFamily::Vpnv6Flowspec
        ) {
            self.resend_vpn_flow(peer, family);
        } else if crate::fsm::is_vpn(family) {
            self.resend_vpn(peer, family);
        } else if matches!(
            family,
            AddressFamily::Ipv4LabeledUnicast | AddressFamily::Ipv6LabeledUnicast
        ) {
            self.resend_labeled(peer, family);
        } else if is_opaque(family) {
            for update in self.sent_opaque(peer, Some(family)) {
                outbox.tx.send(update);
            }
        } else if family == AddressFamily::RtConstraint {
            self.resend_rtc(peer);
        } else if outbox.add_path_tx.contains(&family) {
            // The same top N again, under the same ids (a path the export
            // policy now refuses gives its id up), plus every prefix still
            // holding an id toward this peer.
            let mut prefixes: HashSet<IpNet> = self
                .loc_rib
                .keys()
                .copied()
                .filter(|p| family_of(*p) == family)
                .collect();
            prefixes.extend(
                self.add_path_sent
                    .keys()
                    .filter(|(p, n)| *p == peer && family_of(*n) == family)
                    .map(|(_, n)| *n),
            );
            for prefix in prefixes {
                self.propagate_add_path(prefix, Some(peer));
            }
        } else {
            for (prefix, best) in &self.loc_rib {
                if family_of(*prefix) != family || self.suppressed_by_aggregate(*prefix) {
                    continue;
                }
                let source_is_rr_client = self.source_is_rr_client(best);
                if let Some(adv) = build_advertisement(
                    *prefix,
                    best,
                    peer,
                    outbox,
                    self.local_asn,
                    source_is_rr_client,
                    self.cluster_id,
                    None,
                ) {
                    outbox.tx.send(OutboundUpdate::Announce(adv));
                }
            }
        }
        if enhanced {
            self.peer_outboxes[&peer]
                .tx
                .send(marker(message::REFRESH_EORR));
        }
    }

    /// Applies `change` to `peer`'s outbox and re-diffs its unicast
    /// advertisements around it (#629): what the old state sent and the new
    /// one does not is withdrawn, the new is announced, an identical one sends
    /// nothing. Shared by the export policy swap and the ORF filter (#2063).
    /// While deferring only `change` runs: the end-of-deferral initial update
    /// covers the rest.
    pub(super) fn reexport_unicast(&mut self, peer: IpAddr, change: impl FnOnce(&mut PeerOutbox)) {
        if !self.peer_outboxes.contains_key(&peer) {
            return;
        }
        let mut prefixes: HashSet<IpNet> = self.loc_rib.keys().copied().collect();
        prefixes.extend(self.adj_rib_out.get(&peer).into_iter().flatten().copied());
        prefixes.extend(
            self.add_path_sent
                .keys()
                .filter(|(p, _)| *p == peer)
                .map(|(_, n)| *n),
        );
        let advertise = |rib: &Self, prefix: IpNet| {
            let outbox = &rib.peer_outboxes[&peer];
            if outbox.add_path_tx.contains(&family_of(prefix)) {
                return None;
            }
            rib.loc_rib
                .get(&prefix)
                .filter(|_| !rib.suppressed_by_aggregate(prefix))
                .and_then(|route| {
                    build_advertisement(
                        prefix,
                        route,
                        peer,
                        outbox,
                        rib.local_asn,
                        rib.source_is_rr_client(route),
                        rib.cluster_id,
                        None,
                    )
                })
        };
        // `adj_rib_out` holds prefixes, not attributes: what was sent is
        // rebuilt under the old state before the change.
        let deferring = self.deferring();
        let before: Vec<_> = if deferring {
            Vec::new()
        } else {
            prefixes.iter().map(|p| (*p, advertise(self, *p))).collect()
        };
        change(self.peer_outboxes.get_mut(&peer).expect("checked"));
        if deferring {
            return;
        }
        for (prefix, was) in before {
            let outbox = &self.peer_outboxes[&peer];
            if outbox.add_path_tx.contains(&family_of(prefix)) {
                self.propagate_add_path(prefix, Some(peer));
                continue;
            }
            let adv = advertise(self, prefix);
            let sent = self.adj_rib_out.entry(peer).or_default();
            if let Some(adv) = adv {
                if was.as_ref() == Some(&adv) && sent.contains(&prefix) {
                    continue;
                }
                sent.insert(prefix);
                outbox.tx.send(OutboundUpdate::Announce(adv));
            } else if sent.remove(&prefix) {
                outbox.tx.send(OutboundUpdate::Withdraw(
                    prefix,
                    outbox.mp_bgp_negotiated,
                    None,
                ));
            }
        }
    }

    /// Installs `peer`'s new export policies (#629) and brings it in line:
    /// every prefix, VPN path and Flowspec rule is re-run through the
    /// per-peer advertise path and diffed against what was sent, so a route
    /// the policy now refuses is withdrawn and a newly accepted one
    /// announced; an identical one sends nothing. (`resend_all` re-announces
    /// only and never withdraws.) While deferring only the policies are
    /// swapped: the end-of-deferral initial update covers the rest.
    pub fn reexport_peer(
        &mut self,
        peer: IpAddr,
        unicast: Arc<CompiledPolicy>,
        flowspec: Option<Arc<CompiledPolicy>>,
        evpn: Option<Arc<CompiledPolicy>>,
    ) {
        if !self.peer_outboxes.contains_key(&peer) {
            return;
        }
        self.reexport_unicast(peer, |o| o.export_policy = unicast);
        match flowspec {
            Some(p) => self.flowspec_export.insert(peer, p),
            None => self.flowspec_export.remove(&peer),
        };
        self.set_peer_evpn_export_policy(peer, evpn);
        if self.deferring() {
            return;
        }
        let flow: Vec<_> = self
            .flowspec_loc
            .keys()
            .chain(
                self.flowspec_adj_rib_out
                    .get(&peer)
                    .into_iter()
                    .flat_map(std::collections::HashMap::keys),
            )
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for k in flow {
            self.sync_flow_to(peer, &k, false);
        }
        let vpn: HashSet<_> = self
            .vpn_loc
            .keys()
            .chain(
                self.vpn_adj_rib_out
                    .get(&peer)
                    .into_iter()
                    .flat_map(std::collections::HashMap::keys),
            )
            .copied()
            .collect();
        for k in vpn {
            self.sync_vpn_to(peer, &k, false);
        }
        self.reexport_evpn(peer);
        let mut vpn_flow = self.vpn_flow_keys_where(|_| true);
        vpn_flow.extend(
            self.vpn_flow_adj_rib_out
                .get(&peer)
                .into_iter()
                .flat_map(std::collections::HashMap::keys)
                .cloned(),
        );
        for k in vpn_flow {
            self.sync_vpn_flow_to(peer, &k, false);
        }
    }

    /// RFC 7313 `BoRR` received: every `family` route currently held from
    /// `peer` becomes stale until the peer re-announces it.
    pub fn begin_refresh_in(&mut self, peer: IpAddr, family: AddressFamily) {
        if crate::fsm::is_vpn(family) {
            return self.mark_vpn_stale(peer, family);
        }
        if family == AddressFamily::RtConstraint {
            return self.mark_rtc_stale(peer);
        }
        if is_labeled(family) {
            return self.mark_labeled_stale(peer, family);
        }
        if is_opaque(family) {
            return self.mark_opaque_stale(peer, family);
        }
        if family == AddressFamily::L2vpnEvpn {
            if let Some(t) = self.evpn_adj_rib_in.get(&peer) {
                self.evpn_stale
                    .entry(peer)
                    .or_default()
                    .extend(t.keys().cloned());
            }
            return;
        }
        if matches!(
            family,
            AddressFamily::Ipv4Flowspec | AddressFamily::Ipv6Flowspec
        ) {
            if let Some(t) = self.flowspec_adj_rib_in.get(&peer) {
                self.flowspec_stale
                    .entry(peer)
                    .or_default()
                    .extend(t.keys().filter(|k| k.0 == family).cloned());
            }
            return;
        }
        let Some(table) = self.adj_rib_in.get(&peer) else {
            return;
        };
        let set = self.stale.entry(peer).or_default();
        for (prefix, paths) in table {
            if family_of(*prefix) == family {
                set.extend(paths.iter().map(|(id, _)| (*prefix, *id)));
            }
        }
    }

    /// RFC 7313 `EoRR` received: withdraw every `family` route from `peer`
    /// that the refresh did not re-announce.
    /// Returns how many routes it purged.
    pub fn end_refresh_in(&mut self, peer: IpAddr, family: AddressFamily) -> usize {
        if crate::fsm::is_vpn(family) {
            return self.purge_stale_vpn(peer, family);
        }
        if family == AddressFamily::RtConstraint {
            return self.purge_stale_rtc(peer);
        }
        match family {
            AddressFamily::L2vpnEvpn => return self.purge_stale_evpn(peer),
            AddressFamily::Ipv4Flowspec | AddressFamily::Ipv6Flowspec => {
                return self.purge_stale_flowspec(peer, family)
            }
            AddressFamily::Ipv4LabeledUnicast | AddressFamily::Ipv6LabeledUnicast => {
                return self.purge_stale_labeled(peer, family)
            }
            f if is_opaque(f) => return self.purge_stale_opaque(peer, family),
            _ => {}
        }
        let Some(set) = self.stale.get_mut(&peer) else {
            return 0;
        };
        let purge: Vec<(IpNet, u32)> = set
            .iter()
            .copied()
            .filter(|(p, _)| family_of(*p) == family)
            .collect();
        set.retain(|(p, _)| family_of(*p) != family);
        let mut count = 0;
        for (prefix, id) in purge {
            if self.remove_path(peer, prefix, id).is_some() {
                count += 1;
                info!(peer = %peer, %prefix, path_id = id, evt_key = "*", evt = "purged-stale-route", "bgp: purged stale route");
                self.recompute_and_propagate(prefix);
            }
        }
        count
    }

    /// Purges `peer`'s stale EVPN routes (a graceful restart's); returns how
    /// many.
    pub(super) fn purge_stale_evpn(&mut self, peer: IpAddr) -> usize {
        let Some(set) = self.evpn_stale.remove(&peer) else {
            return 0;
        };
        let mut count = 0;
        for key in set {
            if let Some(EvpnRoute { nlri, .. }) = self.evpn_adj_rib_in.remove(peer, &key) {
                count += 1;
                info!(peer = %peer, route_type = nlri.route_type(), route = %nlri, evt_key = "*", evt = "evpn-route-withdrawn", "evpn route withdrawn");
                if let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
                    h.evpn_post(peer, &nlri, None);
                }
            }
        }
        self.settle_evpn();
        count
    }

    /// Purges `peer`'s stale Flowspec routes of `family`; returns how many.
    fn purge_stale_flowspec(&mut self, peer: IpAddr, family: AddressFamily) -> usize {
        let Some(set) = self.flowspec_stale.get_mut(&peer) else {
            return 0;
        };
        let keys: Vec<_> = set.iter().filter(|(f, _)| *f == family).cloned().collect();
        set.retain(|(f, _)| *f != family);
        keys.iter().filter(|k| self.drop_flow(peer, k)).count()
    }

    /// Purges `peer`'s stale routes of `family`; returns how many.
    pub(super) fn purge_stale(&mut self, peer: IpAddr, family: AddressFamily) -> usize {
        match family {
            AddressFamily::L2vpnEvpn => self.purge_stale_evpn(peer),
            AddressFamily::Ipv4Flowspec | AddressFamily::Ipv6Flowspec => {
                self.purge_stale_flowspec(peer, family)
            }
            AddressFamily::RtConstraint => self.purge_stale_rtc(peer),
            AddressFamily::Vpnv4Flowspec | AddressFamily::Vpnv6Flowspec => {
                self.purge_stale_vpn_flow(peer, family)
            }
            _ => self.end_refresh_in(peer, family),
        }
    }

    /// Whether `peer` still has a route marked stale, of `family` or (with
    /// `None`) of any family.
    pub(super) fn has_stale(&self, peer: IpAddr, family: Option<AddressFamily>) -> bool {
        self.stale_in(peer, family) > 0
    }

    /// How many routes of `peer` are marked stale, of `family` or (with
    /// `None`) of any family.
    pub(super) fn stale_in(&self, peer: IpAddr, family: Option<AddressFamily>) -> usize {
        let ip = self.stale.get(&peer).map_or(0, |s| {
            s.iter()
                .filter(|(p, _)| family.is_none_or(|f| family_of(*p) == f))
                .count()
        }) + self.stale_labeled(peer, family)
            + self.stale_opaque(peer, family);
        let evpn = if family.is_none_or(|f| f == AddressFamily::L2vpnEvpn) {
            self.evpn_stale.get(&peer).map_or(0, HashSet::len)
        } else {
            0
        };
        let flowspec = self.flowspec_stale.get(&peer).map_or(0, |s| {
            s.iter()
                .filter(|(f, _)| family.is_none_or(|x| x == *f))
                .count()
        });
        let vpn = self.vpn_stale.get(&peer).map_or(0, |s| {
            s.iter()
                .filter(|c| family.is_none_or(|f| super::vpn_out::vpn_family(c.0 .1) == f))
                .count()
        });
        let rtc = if family.is_none_or(|f| f == AddressFamily::RtConstraint) {
            self.rtc_stale.get(&peer).map_or(0, HashSet::len)
        } else {
            0
        };
        let vpn_flow = self.vpn_flow_stale.get(&peer).map_or(0, |s| {
            s.iter()
                .filter(|k| family.is_none_or(|x| x == (k.0).0))
                .count()
        });
        ip + evpn + flowspec + vpn + rtc + vpn_flow
    }

    /// `BgpGracefulRestart.stale_time`.
    pub fn set_gr_stale_time(&mut self, secs: u16) {
        self.gr_stale_time = Duration::from_secs(u64::from(secs));
    }

    /// Records the graceful restart capability `peer` sent (`None`: none, or
    /// graceful restart is off here). Call before `peer_established`.
    pub fn set_peer_gr(&mut self, peer: IpAddr, gr: Option<PeerGr>) {
        match gr {
            Some(gr) => self.gr.insert(peer, gr),
            None => self.gr.remove(&peer),
        };
    }

    pub fn peer_gr(&self, peer: IpAddr) -> Option<&PeerGr> {
        self.gr.get(&peer)
    }

    /// Our F bit toward `peer`: this process already had a session with it,
    /// so the kernel still holds what that session installed, or
    /// `nos-ribd` still held BGP routes when it started (`begin_deferral`).
    /// Otherwise a fresh process says 0 — its first push to `nos-ribd`
    /// replaced everything.
    pub fn gr_forwarding(&self, peer: IpAddr) -> bool {
        self.forwarding_preserved || self.gr.contains_key(&peer)
    }

    /// Routes from `peer` currently marked stale (`PeerSummary.stale_prefixes`).
    pub fn stale_count(&self, peer: IpAddr) -> u32 {
        u32::try_from(self.stale_in(peer, None)).unwrap_or(u32::MAX)
    }

    /// Of `stale_count`, the routes in the RFC 9494 long-lived phase.
    pub fn llgr_stale_count(&self, peer: IpAddr) -> u32 {
        let n: usize = self.gr_deadline.get(&peer).map_or(0, |timers| {
            timers
                .iter()
                .filter(|(_, t)| t.phase == GrPhase::Llgr)
                .map(|(f, _)| self.stale_in(peer, Some(*f)))
                .sum()
        });
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// `BgpGracefulRestart`'s RFC 9494 knobs: our LLST (`None` = off) and
    /// section 4.6 partial deployment. A change restarts the sessions (they
    /// are in `ResolvedPeer`), so no live peer needs re-advertising.
    pub fn set_llgr(&mut self, llst: Option<u32>, partial: bool) {
        self.llgr_local = llst;
        self.llgr_partial = partial && llst.is_some();
    }

    /// RFC 4724 §4.2, on a retained peer's new session: a family its new
    /// capability doesn't list, or lists with F = 0, is purged now; the
    /// rest waits for End-of-RIB, bounded by the stale timer. RFC 9494
    /// §4.2: a family in its long-lived phase also needs the new LLGR
    /// capability to list it with F = 1, and keeps its long-lived deadline.
    pub(super) fn gr_peer_returned(&mut self, peer: IpAddr) {
        let Some(timers) = self.gr_deadline.get(&peer).cloned() else {
            return;
        };
        let gr = self.gr.get(&peer).copied();
        let local = self.llgr_local.is_some();
        for family in AddressFamily::ALL {
            if !self.has_stale(peer, Some(family)) {
                continue;
            }
            let long = timers
                .get(&family)
                .is_some_and(|t| t.phase == GrPhase::Llgr);
            let reason = match gr {
                Some(g) if long && !(local && g.llgr_has(family) && g.llgr_forwarding(family)) => {
                    "llgr-forwarding-not-preserved"
                }
                Some(g) if g.has(family) && g.forwarding(family) => continue,
                Some(g) if g.has(family) => "forwarding-not-preserved",
                _ => "no-capability",
            };
            info!(peer = %peer, family = %family, reason = %reason, evt = "flushing-stale-routes", "bgp: flushing stale routes");
            self.purge_stale(peer, family);
        }
        let now = Instant::now();
        let mut left = std::collections::HashMap::new();
        for (family, t) in timers {
            if !self.has_stale(peer, Some(family)) {
                continue;
            }
            let t = match t.phase {
                GrPhase::Llgr => t,
                GrPhase::Restart => GrTimer {
                    phase: GrPhase::Restart,
                    until: now + self.gr_stale_time,
                    llst: Duration::ZERO,
                },
            };
            left.insert(family, t);
        }
        if left.is_empty() {
            self.gr_deadline.remove(&peer);
        } else {
            self.gr_deadline.insert(peer, left);
        }
    }

    /// Ends `family`'s graceful restart timer of `peer`, and the peer's entry
    /// once nothing of it is stale.
    fn gr_timer_done(&mut self, peer: IpAddr, family: AddressFamily) {
        if let Some(timers) = self.gr_deadline.get_mut(&peer) {
            timers.remove(&family);
        }
        if !self.has_stale(peer, None) {
            self.gr_deadline.remove(&peer);
        }
    }

    /// RFC 4724 §2 End-of-RIB from `peer`: whatever of `family` it hasn't
    /// re-announced since its restart is gone.
    pub fn end_of_rib(&mut self, peer: IpAddr, family: AddressFamily) {
        info!(peer = %peer, family = %family, evt = "received-end-of-rib", "received end-of-rib");
        self.labeled_end_of_rib(peer, family);
        if self.gr_deadline.contains_key(&peer) {
            let count = self.purge_stale(peer, family);
            info!(peer = %peer, family = %family, count, evt_key = "*", evt = "purged-stale-routes-after-end-of-rib", "bgp: purged stale routes after end-of-rib");
            self.gr_timer_done(peer, family);
        }
        // After the purge, so the deferral's initial updates don't carry
        // routes about to be withdrawn.
        if let Some(deferral) = self.deferral.as_mut() {
            deferral.end_of_rib(peer, family);
            self.maybe_end_deferral(Instant::now());
        }
    }

    /// Purges the stale routes of every peer family whose restart or
    /// long-lived timer expired, and moves the others whose restart time ran
    /// out into the long-lived phase. Driven by the 5s damping tick.
    // ponytail: 5s granularity on top of the restart/stale times, so a
    // long-lived phase may start up to 5s late (its end is anchored on the
    // restart deadline, not on the tick); a per-peer timer would make it
    // exact.
    pub fn gr_tick(&mut self) {
        self.gr_tick_at(Instant::now());
    }

    pub(super) fn gr_tick_at(&mut self, now: Instant) {
        // Twice: a restart phase may end and its long-lived phase too.
        for _ in 0..2 {
            let expired: Vec<(IpAddr, AddressFamily, GrTimer)> = self
                .gr_deadline
                .iter()
                .flat_map(|(p, ts)| ts.iter().map(move |(f, t)| (*p, *f, *t)))
                .filter(|(_, _, t)| t.until <= now)
                .collect();
            for (peer, family, t) in expired {
                if t.phase == GrPhase::Restart && !t.llst.is_zero() {
                    info!(peer = %peer, family = %family, llst = t.llst.as_secs(), "bgp: restart time over, keeping routes as long-lived stale");
                    let timer = GrTimer {
                        phase: GrPhase::Llgr,
                        until: t.until + t.llst,
                        llst: Duration::ZERO,
                    };
                    self.gr_deadline
                        .entry(peer)
                        .or_default()
                        .insert(family, timer);
                    self.llgr_mark(peer, family);
                } else {
                    warn!(peer = %peer, family = %family, "bgp: graceful restart timer expired, purging stale routes");
                    self.purge_stale(peer, family);
                    self.gr_timer_done(peer, family);
                }
            }
        }
        if let Some(deferral) = self.deferral.as_mut() {
            let established = &self.peer_outboxes;
            deferral.drop_dead(now, |p| established.contains_key(&p));
            self.maybe_end_deferral(now);
        }
        self.orf_tick_at(now);
        self.link_state_tick(now);
    }

    /// RFC 5882 §4.3.1: BFD declared `peer` down while its routes are stale
    /// from a graceful restart: act as if the restart timer expired. `false`
    /// if nothing was stale.
    pub fn gr_abort(&mut self, peer: IpAddr) -> bool {
        if !self.has_stale(peer, None) {
            return false;
        }
        warn!(peer = %peer, "bgp: bfd down, aborting graceful restart and purging stale routes");
        self.gr_deadline.remove(&peer);
        for family in AddressFamily::ALL {
            self.purge_stale(peer, family);
        }
        true
    }

    /// RFC 9494 §4.3 at the start of `family`'s long-lived phase (and again
    /// for routes learned since, idempotent): a stale route carrying
    /// `NO_LLGR` is withdrawn, any other gets `LLGR_STALE` and is
    /// re-decided, so a live path now wins. Flowspec and RT-Constraint
    /// entries have no community slot and are kept as they are. An EVPN route also drops to `LOCAL_PREF`
    /// 0, the rank `evpn_select` orders copies by.
    fn llgr_mark(&mut self, peer: IpAddr, family: AddressFamily) {
        match family {
            AddressFamily::L2vpnEvpn => self.llgr_mark_evpn(peer),
            AddressFamily::Vpnv4Unicast | AddressFamily::Vpnv6Unicast => {
                self.llgr_mark_vpn(peer, family);
            }
            AddressFamily::Ipv4Unicast | AddressFamily::Ipv6Unicast => {
                self.llgr_mark_unicast(peer, family);
            }
            AddressFamily::Ipv4LabeledUnicast | AddressFamily::Ipv6LabeledUnicast => {
                self.llgr_mark_labeled(peer, family);
            }
            f if is_opaque(f) => self.llgr_mark_opaque(peer, family),
            _ => {}
        }
    }

    /// The EVPN part of `llgr_mark`.
    fn llgr_mark_evpn(&mut self, peer: IpAddr) {
        use crate::message::{COMMUNITY_LLGR_STALE as LLGR_STALE, COMMUNITY_NO_LLGR as NO_LLGR};
        let keys: Vec<_> = self
            .evpn_stale
            .get(&peer)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        for key in keys {
            let Some(mut route) = self
                .evpn_adj_rib_in
                .get(&peer)
                .and_then(|t| t.get(&key))
                .cloned()
            else {
                continue;
            };
            if route.communities.contains(&NO_LLGR) {
                if let Some(set) = self.evpn_stale.get_mut(&peer) {
                    set.remove(&key);
                }
                if self.evpn_adj_rib_in.remove(peer, &key).is_some() {
                    info!(peer = %peer, route = %route.nlri, "evpn route withdrawn (NO_LLGR)");
                    if let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
                        h.evpn_post(peer, &route.nlri, None);
                    }
                }
            } else if !route.communities.contains(&LLGR_STALE) {
                route.communities.push(LLGR_STALE);
                route.local_pref = 0;
                if let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
                    h.evpn_post(peer, &route.nlri, Some(&route));
                }
                self.evpn_adj_rib_in.insert(peer, key, route);
            }
        }
        self.settle_evpn();
    }

    /// The VPN part of `llgr_mark`.
    fn llgr_mark_vpn(&mut self, peer: IpAddr, family: AddressFamily) {
        use crate::message::{COMMUNITY_LLGR_STALE as LLGR_STALE, COMMUNITY_NO_LLGR as NO_LLGR};
        let copies: Vec<_> = self
            .vpn_stale
            .get(&peer)
            .into_iter()
            .flatten()
            .filter(|c| super::vpn_out::vpn_family(c.0 .1) == family)
            .copied()
            .collect();
        for c in copies {
            let Some(mut r) = self
                .vpn_adj_rib_in
                .get(&peer)
                .and_then(|t| t.get(&c.0))
                .and_then(|ids| ids.get(&c.1))
                .cloned()
            else {
                continue;
            };
            if r.route.communities.contains(&NO_LLGR) {
                if let Some(set) = self.vpn_stale.get_mut(&peer) {
                    set.remove(&c);
                }
                self.drop_vpn(peer, &c);
            } else if !r.route.communities.contains(&LLGR_STALE) {
                r.route.communities.push(LLGR_STALE);
                if let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
                    h.vpn_post(peer, &c, Some(&r));
                }
                self.vpn_adj_rib_in.insert(peer, c, r);
                self.select_vpn(&c.0);
            }
        }
    }

    /// The unicast part of `llgr_mark`.
    fn llgr_mark_unicast(&mut self, peer: IpAddr, family: AddressFamily) {
        use crate::message::{COMMUNITY_LLGR_STALE as LLGR_STALE, COMMUNITY_NO_LLGR as NO_LLGR};
        let keys: Vec<(IpNet, u32)> = self
            .stale
            .get(&peer)
            .into_iter()
            .flatten()
            .filter(|(p, _)| family_of(*p) == family)
            .copied()
            .collect();
        for (prefix, id) in keys {
            let Some(route) = self
                .adj_rib_in
                .get_mut(&peer)
                .and_then(|t| t.get_mut(&prefix))
                .and_then(|paths| paths.iter_mut().find(|(i, _)| *i == id))
                .map(|(_, r)| r)
            else {
                continue;
            };
            if route.communities.contains(&NO_LLGR) {
                if let Some(set) = self.stale.get_mut(&peer) {
                    set.remove(&(prefix, id));
                }
                if self.remove_path(peer, prefix, id).is_some() {
                    info!(peer = %peer, %prefix, path_id = id, "bgp: withdrew stale route carrying NO_LLGR");
                    self.recompute_and_propagate(prefix);
                }
            } else if !route.communities.contains(&LLGR_STALE) {
                route.communities.push(LLGR_STALE);
                let route = route.clone();
                if let Some(h) = super::bmp_tap::tap(self.bmp.as_ref()) {
                    h.route_post(peer, prefix, id, Some(&route));
                }
                self.recompute_and_propagate(prefix);
            }
        }
    }

    /// The retaining half of `peer_disconnected`: `families` stay, marked
    /// stale; any other family is withdrawn.
    pub(super) fn retain_as_stale(&mut self, peer: IpAddr, gr: PeerGr, families: &[AddressFamily]) {
        // RFC 4724 §4.2: consecutive restarts without N drop what is still
        // stale from the previous one; RFC 8538 §4.1 keeps it with N.
        if !gr.notification {
            for family in AddressFamily::ALL {
                self.purge_stale(peer, family);
            }
        }
        let mut dropped = Vec::new();
        if let Some(table) = self.adj_rib_in.get(&peer) {
            let stale = self.stale.entry(peer).or_default();
            for (prefix, paths) in table {
                for (id, _) in paths {
                    if families.contains(&family_of(*prefix)) {
                        stale.insert((*prefix, *id));
                    } else {
                        dropped.push((*prefix, *id));
                    }
                }
            }
        }
        for (prefix, id) in dropped {
            if self.remove_path(peer, prefix, id).is_some() {
                self.recompute_and_propagate(prefix);
            }
        }
        self.labeled_peer_down(peer, families);
        self.opaque_peer_down(peer, families);
        if families.contains(&AddressFamily::L2vpnEvpn) {
            if let Some(table) = self.evpn_adj_rib_in.get(&peer) {
                self.evpn_stale
                    .entry(peer)
                    .or_default()
                    .extend(table.keys().cloned());
            }
        } else if let Some(routes) = self.evpn_adj_rib_in.remove_peer(peer) {
            for EvpnRoute { nlri, .. } in routes.values() {
                info!(peer = %peer, route_type = nlri.route_type(), route = %nlri, evt_key = "*", evt = "evpn-route-withdrawn", "evpn route withdrawn");
            }
            self.settle_evpn();
        }
        let (keep, drop): (Vec<_>, Vec<_>) = self
            .flowspec_adj_rib_in
            .get(&peer)
            .into_iter()
            .flat_map(|t| t.keys().cloned())
            .partition(|k| families.contains(&k.0));
        self.flowspec_stale.entry(peer).or_default().extend(keep);
        for k in drop {
            self.drop_flow(peer, &k);
        }
        let (keep, drop): (Vec<_>, Vec<_>) = self
            .vpn_adj_rib_in
            .get(&peer)
            .into_iter()
            .flat_map(super::vpn_out::copies)
            .map(|(c, _)| c)
            .partition(|c| families.contains(&super::vpn_out::vpn_family(c.0 .1)));
        self.vpn_stale.entry(peer).or_default().extend(keep);
        for c in drop {
            self.drop_vpn(peer, &c);
        }
        let (keep, drop): (Vec<_>, Vec<_>) = self
            .vpn_flow_adj_rib_in
            .get(&peer)
            .into_iter()
            .flat_map(|t| t.keys().cloned())
            .partition(|k| families.contains(&(k.0).0));
        self.vpn_flow_stale.entry(peer).or_default().extend(keep);
        for k in drop {
            self.drop_vpn_flow(peer, &k);
        }
        // Not listed: `peer_disconnected` already dropped it.
        if families.contains(&AddressFamily::RtConstraint) {
            self.mark_rtc_stale(peer);
        }
        let now = Instant::now();
        // RFC 9494 §4.2: a family still in its long-lived phase from the
        // previous session keeps that deadline (routes learned since get
        // marked below); the others start the restart phase.
        let local = self.llgr_local;
        let timers = self.gr_deadline.entry(peer).or_default();
        let mut long = Vec::new();
        for &f in families {
            if timers.get(&f).is_some_and(|t| t.phase == GrPhase::Llgr) {
                long.push(f);
                continue;
            }
            let restart = if gr.has(f) { gr.time } else { 0 };
            timers.insert(
                f,
                GrTimer {
                    phase: GrPhase::Restart,
                    until: now + Duration::from_secs(u64::from(restart)),
                    llst: Duration::from_secs(u64::from(gr.llgr_time(f, local))),
                },
            );
        }
        for f in long {
            self.llgr_mark(peer, f);
        }
        info!(
            peer = %peer, families = ?families, restart_time = gr.time,
            evt = "peer-down-retaining-routes-as-stale", "bgp: peer down, retaining routes as stale"
        );
        // A restart time of 0 keeps nothing (but its long-lived phase).
        self.gr_tick_at(now);
    }
}
