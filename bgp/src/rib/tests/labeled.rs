//! RFC 8277 labeled unicast (#1819): Adj-RIB-In, selection, push, send side.

use super::*;
use crate::labeled::LabeledNlri;
use crate::rib::AdvertisedLabeled;

const SRC: &str = "10.0.0.1"; // eBGP source, AS 65001
const OBS: &str = "10.0.0.3"; // eBGP observer, AS 65003
const IBGP: &str = "10.0.0.4"; // iBGP observer
const P: &str = "198.51.100.0/24";

fn afs() -> HashSet<AddressFamily> {
    HashSet::from([
        AddressFamily::Ipv4Unicast,
        AddressFamily::Ipv4LabeledUnicast,
        AddressFamily::Ipv6LabeledUnicast,
    ])
}

fn reg(rib: &mut BgpRib, peer: &str, ibgp: bool) -> mpsc::Receiver<OutboundUpdate> {
    let (tx, rx) = test_channel();
    rib.peer_established(
        addr(peer),
        ibgp,
        Some(addr("10.0.0.254")),
        afs(),
        true,
        None,
        false,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx,
    );
    rx
}

fn reach(next_hop: &str, label: u32, p: &str) -> UpdateMessage {
    let mut u = ebgp_update(vec![], vec![65001], "0.0.0.0");
    u.mp_reach = vec![message::MpReachNlri {
        afi: if p.contains(':') { 2 } else { 1 },
        safi: message::SAFI_LABELED,
        next_hop: addr(next_hop),
        nlri: vec![],
        nlri_path_ids: vec![],
        evpn: vec![],
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
        labeled: vec![LabeledNlri {
            label,
            prefix: prefix(p),
        }],
    }];
    u
}

fn unreach(p: &str) -> UpdateMessage {
    let mut u = empty_update();
    u.mp_unreach = vec![message::MpUnreachNlri {
        afi: 1,
        safi: message::SAFI_LABELED,
        withdrawn: vec![],
        withdrawn_path_ids: vec![],
        evpn: vec![],
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
        labeled: vec![LabeledNlri {
            label: 0,
            prefix: prefix(p),
        }],
    }];
    u
}

fn feed(rib: &mut BgpRib, peer: &str, u: &UpdateMessage) {
    rib.handle_update(addr(peer), false, v4("2.2.2.2"), u, &nos_rpl::ACCEPT_ALL);
}

fn labeled(rx: &mut mpsc::Receiver<OutboundUpdate>) -> Vec<OutboundUpdate> {
    recv_all(rx)
        .into_iter()
        .filter(|u| {
            matches!(
                u,
                OutboundUpdate::AnnounceLabeled(_) | OutboundUpdate::WithdrawLabeled(_)
            )
        })
        .collect()
}

fn setup() -> (BgpRib, Vec<mpsc::Receiver<OutboundUpdate>>) {
    let mut rib = new_rib(65000);
    rib.set_routing_table(Some("rt1".into()));
    rib.set_peer_asn(addr(SRC), 65001);
    rib.set_peer_asn(addr(OBS), 65003);
    let rx = vec![
        reg(&mut rib, SRC, false),
        reg(&mut rib, OBS, false),
        reg(&mut rib, IBGP, true),
    ];
    (rib, rx)
}

/// #2071: `maximum-prefix` counts the held labeled routes per family.
#[test]
fn maximum_prefix_counts_the_labeled_families() {
    let (mut rib, _rx) = setup();
    let limit = Some(nos_proto::BgpPrefixLimit {
        limit: 1,
        warning_only: false,
        restart_interval: 0,
    });
    rib.set_peer_max_prefix(
        addr(SRC),
        nos_proto::BgpMaximumPrefix {
            ipv4_labeled: limit,
            ..Default::default()
        },
    );
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    feed(&mut rib, SRC, &reach(SRC, 3002, "2001:db8::/32"));
    assert_eq!(rib.check_max_prefix(addr(SRC)), None, "one ipv4 route");
    feed(&mut rib, SRC, &reach(SRC, 3003, "203.0.113.0/24"));
    let (family, _, count) = rib.check_max_prefix(addr(SRC)).expect("over");
    assert_eq!((family, count), (AddressFamily::Ipv4LabeledUnicast, 2));
    rib.set_peer_max_prefix(
        addr(SRC),
        nos_proto::BgpMaximumPrefix {
            ipv6_labeled: limit,
            ..Default::default()
        },
    );
    assert_eq!(rib.check_max_prefix(addr(SRC)), None, "one ipv6 route");
}

#[test]
fn a_received_route_is_pushed_with_its_label_and_withdrawn() {
    let (mut rib, _rx) = setup();
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    let routes = rib.labeled_routes(AddressFamily::Ipv4LabeledUnicast);
    assert_eq!(routes.len(), 1);
    assert_eq!((routes[0].2.label, routes[0].3), (3001, true));
    let (_, push) = rib.push_snapshot();
    assert_eq!(push[&prefix(P)].0, vec![addr(SRC)]);
    assert_eq!(push[&prefix(P)].6, vec![3001]);

    // Implicit null pushes no label.
    feed(&mut rib, SRC, &reach(SRC, 3, P));
    assert_eq!(rib.push_snapshot().1[&prefix(P)].6, Vec::<u32>::new());

    feed(&mut rib, SRC, &unreach(P));
    assert_eq!(
        rib.labeled_routes(AddressFamily::Ipv4LabeledUnicast).len(),
        0
    );
    assert!(!rib.push_snapshot().1.contains_key(&prefix(P)));
}

#[test]
fn a_reflected_path_keeps_its_label_and_next_hop_self_needs_ours() {
    let (mut rib, mut rx) = setup();
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    // The iBGP observer gets it with the next hop unchanged: the label stays.
    let ibgp = labeled(&mut rx[2]);
    assert!(
        matches!(
            &ibgp[..],
            [OutboundUpdate::AnnounceLabeled(AdvertisedLabeled {
                label: 3001,
                ..
            })]
        ),
        "{ibgp:?}"
    );
    // The eBGP observer gets next-hop-self: nothing until a label is ours.
    assert_eq!(labeled(&mut rx[1]), []);
    assert_eq!(rib.take_label_requests(), vec![prefix(P)]);
    rib.set_local_labels(vec![(prefix(P), 100_000)]);
    let ebgp = labeled(&mut rx[1]);
    assert!(
        matches!(
            &ebgp[..],
            [OutboundUpdate::AnnounceLabeled(AdvertisedLabeled {
                label: 100_000,
                ..
            })]
        ),
        "{ebgp:?}"
    );
    // The ILM swaps ours to the received one toward the source.
    let ilm = rib.labeled_ilm();
    assert_eq!(ilm.len(), 1);
    assert_eq!(
        (ilm[0].label, ilm[0].hops[0].labels.clone()),
        (100_000, vec![3001])
    );
    assert_eq!(ilm[0].hops[0].gateway, addr(SRC));

    // The session goes: withdrawn everywhere, no ILM.
    rib.peer_disconnected(addr(SRC), Disconnect::Hard);
    assert!(matches!(
        &labeled(&mut rx[1])[..],
        [OutboundUpdate::WithdrawLabeled(_)]
    ));
    assert_eq!(rib.labeled_ilm(), vec![]);
}

#[test]
fn a_local_route_goes_out_with_implicit_null_and_a_new_peer_gets_the_dump() {
    // Redistributed before any labeled session: the first one still gets it.
    let mut early = new_rib(65000);
    early.apply_redistribute_update(full_update(vec![(P, "10.9.9.9")]));
    let mut first = reg(&mut early, OBS, false);
    assert_eq!(labeled(&mut first).len(), 1);

    let (mut rib, mut rx) = setup();
    rib.apply_redistribute_update(full_update(vec![(P, "10.9.9.9")]));
    let out = labeled(&mut rx[1]);
    assert!(
        matches!(
            &out[..],
            [OutboundUpdate::AnnounceLabeled(AdvertisedLabeled {
                label: 3,
                ..
            })]
        ),
        "{out:?}"
    );
    // Not installed: a local route has nothing to push.
    assert!(!rib.push_snapshot().1.contains_key(&prefix(P)));
    let mut late = reg(&mut rib, "10.0.0.8", false);
    assert_eq!(labeled(&mut late).len(), 1);
    rib.resend_labeled(addr(OBS), AddressFamily::Ipv4LabeledUnicast);
    assert_eq!(labeled(&mut rx[1]).len(), 1);
}

#[test]
fn the_labeled_path_wins_a_tie_with_the_unicast_one() {
    let (mut rib, _rx) = setup();
    learn(&mut rib, &ebgp_update(vec![P], vec![65001], SRC));
    assert_eq!(rib.push_snapshot().1[&prefix(P)].6, Vec::<u32>::new());
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    assert_eq!(rib.push_snapshot().1[&prefix(P)].6, vec![3001]);
}

#[test]
fn an_unnegotiated_family_is_ignored() {
    let mut rib = new_rib(65000);
    let (tx, _rx) = test_channel();
    rib.peer_established(
        addr(SRC),
        false,
        Some(addr("10.0.0.254")),
        HashSet::from([AddressFamily::Ipv4Unicast]),
        true,
        None,
        false,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx,
    );
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    assert_eq!(
        rib.labeled_routes(AddressFamily::Ipv4LabeledUnicast).len(),
        0
    );
}

#[test]
fn a_rejected_route_is_dropped_and_a_repeat_keeps_its_age() {
    let (mut rib, _rx) = setup();
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    let age = |rib: &BgpRib| {
        rib.labeled_routes(AddressFamily::Ipv4LabeledUnicast)[0]
            .2
            .route
            .received_at
    };
    let first = age(&rib);
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    assert_eq!(
        age(&rib),
        first,
        "an identical re-announcement keeps its age"
    );
    rib.handle_update(
        addr(SRC),
        false,
        v4("2.2.2.2"),
        &reach(SRC, 3001, P),
        &nos_rpl::DENY_ALL,
    );
    assert_eq!(
        rib.labeled_routes(AddressFamily::Ipv4LabeledUnicast).len(),
        0
    );
}

/// #2071 (owner Q7): after a restart the first ILM push waits for every
/// configured labeled peer family's End-of-RIB, or `ILM_HOLD`; then it stays
/// released. A first start waits for nothing.
#[test]
fn the_first_ilm_push_waits_for_the_labeled_end_of_rib_or_the_timer() {
    let t0 = std::time::Instant::now();
    let (mut rib, _rx) = setup();
    assert!(rib.ilm_ready(t0), "a first start");
    rib.begin_ilm_hold();
    assert!(!rib.ilm_ready(t0), "no config pass yet");
    rib.set_labeled_peers(HashSet::from([
        (addr(SRC), AddressFamily::Ipv4LabeledUnicast),
        (addr(SRC), AddressFamily::Ipv6LabeledUnicast),
    ]));
    rib.end_of_rib(addr(SRC), AddressFamily::Ipv4LabeledUnicast);
    rib.end_of_rib(addr(SRC), AddressFamily::Ipv4Unicast);
    assert!(!rib.ilm_ready(t0), "ipv6 still owed");
    rib.end_of_rib(addr(SRC), AddressFamily::Ipv6LabeledUnicast);
    assert!(rib.ilm_ready(t0));
    rib.set_labeled_peers(HashSet::from([(
        addr(OBS),
        AddressFamily::Ipv4LabeledUnicast,
    )]));
    assert!(rib.ilm_ready(t0), "latched");

    let (mut rib, _rx) = setup();
    rib.begin_ilm_hold();
    rib.set_labeled_peers(HashSet::from([(
        addr(SRC),
        AddressFamily::Ipv4LabeledUnicast,
    )]));
    assert!(!rib.ilm_ready(t0));
    assert!(
        rib.ilm_ready(t0 + crate::rib::labeled::ILM_HOLD),
        "the timer"
    );
}

/// #2071: a labeled family gets its End-of-RIB without graceful restart.
#[test]
fn a_labeled_session_gets_an_end_of_rib_without_graceful_restart() {
    let (mut rib, _rx) = setup();
    let mut rx = reg(&mut rib, "10.0.0.9", true);
    let eor: Vec<AddressFamily> = recv_all(&mut rx)
        .into_iter()
        .filter_map(|u| match u {
            OutboundUpdate::EndOfRib(f) => Some(f),
            _ => None,
        })
        .collect();
    assert!(eor.contains(&AddressFamily::Ipv4LabeledUnicast), "{eor:?}");
    assert!(!eor.contains(&AddressFamily::Ipv4Unicast), "{eor:?}");
}
