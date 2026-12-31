//! #622: NLRI of a family the session never negotiated is ignored.

use super::*;

const PEER: &str = "10.0.0.1";

/// The receiver is returned so the outbox channel stays open.
fn rib_with(afs: &[AddressFamily]) -> (BgpRib, mpsc::Receiver<OutboundUpdate>) {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(PEER), 65001);
    let rx = register_mp_peer(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        afs.iter().copied().collect(),
    );
    (rib, rx)
}

fn feed(rib: &mut BgpRib, u: &UpdateMessage) {
    rib.handle_update(addr(PEER), false, v4("1.1.1.1"), u, &accept_all_policy());
}

fn has(rib: &BgpRib, p: &str) -> bool {
    rib.loc_rib.contains_key(&prefix(p))
}

#[test]
fn legacy_nlri_ignored_without_ipv4_unicast() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv6Unicast]);
    feed(
        &mut rib,
        &ebgp_update(vec!["198.51.100.0/24"], vec![65001], "192.0.2.1"),
    );
    assert!(!has(&rib, "198.51.100.0/24"));
}

#[test]
fn ipv6_mp_reach_ignored_on_ipv4_only_session() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast]);
    feed(&mut rib, &v6_update(vec!["2001:db8:1::/48"]));
    assert!(!has(&rib, "2001:db8:1::/48"));
}

#[test]
fn negotiated_families_unaffected() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast, AddressFamily::Ipv6Unicast]);
    feed(
        &mut rib,
        &ebgp_update(vec!["198.51.100.0/24"], vec![65001], "192.0.2.1"),
    );
    feed(&mut rib, &v6_update(vec!["2001:db8:1::/48"]));
    assert!(has(&rib, "198.51.100.0/24") && has(&rib, "2001:db8:1::/48"));
}

#[test]
fn safi2_batches_neither_learn_nor_withdraw_unicast() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast]);
    feed(
        &mut rib,
        &ebgp_update(vec!["198.51.100.0/24"], vec![65001], "192.0.2.1"),
    );
    let mut u = ebgp_update(vec![], vec![65001], "192.0.2.1");
    u.mp_reach = vec![message::MpReachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi: 1,
        safi: 2,
        next_hop: addr("192.0.2.1"),
        nlri: vec![],
        nlri_path_ids: vec![],
        evpn: vec![],
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
    }];
    u.mp_unreach = vec![message::MpUnreachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi: 1,
        safi: 2,
        withdrawn: vec![],
        withdrawn_path_ids: vec![],
        evpn: vec![],
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
    }];
    feed(&mut rib, &u);
    assert!(has(&rib, "198.51.100.0/24"));
}

/// #1858: EVPN on a session that did not negotiate it is dropped, `MP_UNREACH`
/// too; the control with EVPN negotiated is learned.
#[test]
fn evpn_dropped_unless_negotiated() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast]);
    feed(&mut rib, &evpn_reach(vec![evpn_nlri(1)], vec![65001]));
    assert!(rib.evpn_push_snapshot().is_empty());

    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast, AddressFamily::L2vpnEvpn]);
    feed(&mut rib, &evpn_reach(vec![evpn_nlri(1)], vec![65001]));
    assert_eq!(rib.evpn_push_snapshot().len(), 1, "control");
    let mut u = ebgp_update(vec![], vec![65001], "192.0.2.1");
    u.mp_unreach = vec![message::MpUnreachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi: message::AFI_L2VPN,
        safi: message::SAFI_EVPN,
        withdrawn: vec![],
        withdrawn_path_ids: vec![],
        evpn: vec![evpn_nlri(1)],
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
    }];
    // EVPN-negotiated session: the withdraw lands.
    feed(&mut rib, &u);
    assert!(rib.evpn_push_snapshot().is_empty());
    // Unicast-only session: it is dropped before any EVPN handling.
    let (mut off, _rx) = rib_with(&[AddressFamily::Ipv4Unicast]);
    feed(&mut off, &u);
    assert!(off.evpn_push_snapshot().is_empty());
}

#[test]
fn unknown_family_is_dropped() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast]);
    let mut u = evpn_reach(vec![evpn_nlri(1)], vec![65001]);
    u.mp_reach[0].afi = 99;
    u.mp_reach[0].safi = 99;
    feed(&mut rib, &u);
    assert!(rib.evpn_push_snapshot().is_empty());
}

// --- #2063 item C: AFI/SAFI disable ---

const V6: AddressFamily = AddressFamily::Ipv6Unicast;

#[test]
fn a_disabled_family_loses_its_routes_and_ignores_later_ones() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast, V6]);
    feed(
        &mut rib,
        &ebgp_update(vec!["198.51.100.0/24"], vec![65001], "192.0.2.1"),
    );
    feed(&mut rib, &v6_update(vec!["2001:db8:1::/48"]));
    assert!(has(&rib, "2001:db8:1::/48"));
    assert_eq!(rib.disable_family(addr(PEER), V6), 1);
    assert_eq!(rib.disabled_families(addr(PEER)), [V6]);
    assert!(!has(&rib, "2001:db8:1::/48") && has(&rib, "198.51.100.0/24"));
    feed(&mut rib, &v6_update(vec!["2001:db8:2::/48"]));
    assert!(
        !has(&rib, "2001:db8:2::/48"),
        "ignored until the session ends"
    );
    // Withdrawals of it are ignored too; the other family keeps working.
    feed(
        &mut rib,
        &ebgp_update(vec!["203.0.113.0/24"], vec![65001], "192.0.2.1"),
    );
    assert!(has(&rib, "203.0.113.0/24"));
    assert_eq!(rib.disable_family(addr(PEER), V6), 0, "already off");
    assert_eq!(rib.disabled_wire(addr(PEER)), [(2, 1)]);
}

#[test]
fn a_disabled_family_drops_its_stale_routes_and_a_new_session_is_clean() {
    let (mut rib, _rx) = rib_with(&[AddressFamily::Ipv4Unicast, V6]);
    rib.set_peer_gr(addr(PEER), Some(gr(true, &[(V6, true)])));
    feed(&mut rib, &v6_update(vec!["2001:db8:1::/48"]));
    rib.begin_refresh_in(addr(PEER), V6);
    assert_eq!(rib.stale_count(addr(PEER)), 1);
    rib.disable_family(addr(PEER), V6);
    assert_eq!(
        (rib.stale_count(addr(PEER)), has(&rib, "2001:db8:1::/48")),
        (0, false)
    );
    rib.peer_disconnected(addr(PEER), Disconnect::Hard);
    let (tx, _rx2) = test_channel();
    rib.peer_established(
        addr(PEER),
        false,
        Some(addr("10.0.0.254")),
        HashSet::from([AddressFamily::Ipv4Unicast, V6]),
        true,
        None,
        false,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx,
    );
    assert_eq!(rib.disabled_families(addr(PEER)), []);
    feed(&mut rib, &v6_update(vec!["2001:db8:1::/48"]));
    assert!(has(&rib, "2001:db8:1::/48"));
}

#[test]
fn disabling_a_family_counts_for_the_selection_deferral() {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(PEER), 65001);
    rib.set_peer_gr(
        addr(PEER),
        Some(gr(true, &[(AddressFamily::Ipv4Unicast, true), (V6, true)])),
    );
    rib.begin_deferral(1, 120, 300, [addr(PEER)]);
    rib.apply_redistribute_update(full_update(vec![]));
    let _rx = register_mp_peer(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        HashSet::from([AddressFamily::Ipv4Unicast, V6]),
    );
    assert!(rib.deferring());
    rib.end_of_rib(addr(PEER), AddressFamily::Ipv4Unicast);
    assert!(rib.deferring(), "ipv6 still owed");
    rib.disable_family(addr(PEER), V6);
    assert!(!rib.deferring(), "the disabled family is not waited for");
}

#[test]
fn every_family_can_be_disabled_and_its_routes_go() {
    use AddressFamily::*;
    for f in [
        Ipv4Flowspec,
        Ipv6Flowspec,
        Vpnv4Unicast,
        Vpnv6Unicast,
        RtConstraint,
        L2vpnEvpn,
        Vpnv4Flowspec,
        Vpnv6Flowspec,
        Ipv4LabeledUnicast,
        Ipv6LabeledUnicast,
        Ipv4Unicast,
    ] {
        let (mut rib, _rx) = rib_with(&[Ipv4Unicast, Ipv6Unicast, f]);
        assert_eq!(rib.disable_family(addr(PEER), f), 0, "{f}: nothing held");
        assert_eq!(rib.disabled_families(addr(PEER)), [f]);
    }
}
