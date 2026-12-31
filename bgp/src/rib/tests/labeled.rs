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

fn key(p: &str) -> nos_proto::LabelKey {
    nos_proto::LabelKey::Prefix(prefix(p))
}

/// `nos-ribd` takes the whole set.
pub(super) fn settle(rib: &mut BgpRib) {
    let push = rib.mpls_push(std::time::Instant::now()).unwrap();
    rib.mpls_pushed(&push, &[], &[]);
}

pub(super) fn reach(next_hop: &str, label: u32, p: &str) -> UpdateMessage {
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
        opaque: vec![],
        labeled: vec![LabeledNlri {
            label,
            prefix: prefix(p),
        }],
    }];
    u
}

pub(super) fn unreach(p: &str) -> UpdateMessage {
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
        opaque: vec![],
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

/// #2072: a labeled withdrawal that did not fit in the outbox is sent once
/// there is room, like every other family's.
#[test]
fn a_labeled_withdrawal_lost_to_overflow_is_still_sent() {
    let mut rib = new_rib(65000);
    let (tx, mut rx) = outbox_channel(addr(IBGP), 2);
    let _src = reg(&mut rib, SRC, false);
    rib.peer_established(
        addr(IBGP),
        true,
        Some(addr("10.0.0.254")),
        afs(),
        true,
        None,
        false,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx.clone(),
    );
    recv_all(&mut rx);
    let prefixes: Vec<String> = (0..2).map(|i| format!("198.51.{i}.0/24")).collect();
    for p in &prefixes {
        feed(&mut rib, SRC, &reach(SRC, 3001, p));
    }
    // The queue is full (2) when both are withdrawn: both withdrawals are parked.
    for p in &prefixes {
        feed(&mut rib, SRC, &unreach(p));
    }
    assert!(tx.pending());
    assert_eq!(labeled(&mut rx).len(), 2, "the announcements");
    rib.drain_backlog(addr(IBGP));
    let gone: HashSet<IpNet> = labeled(&mut rx)
        .into_iter()
        .map(|u| match u {
            OutboundUpdate::WithdrawLabeled(p) => p,
            u => panic!("{u:?}"),
        })
        .collect();
    assert_eq!(gone, prefixes.iter().map(|p| prefix(p)).collect());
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
    assert_eq!(rib.take_label_requests(), vec![key(P)]);
    rib.set_local_labels(vec![(key(P), 100_000)]);
    // Allocated is not installed (#2072): nothing goes out before the answer.
    assert_eq!(labeled(&mut rx[1]), []);
    settle(&mut rib);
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

// --- #2063 item A: graceful restart of labeled unicast ---

const V4L: AddressFamily = AddressFamily::Ipv4LabeledUnicast;

fn in_secs(s: u64) -> Instant {
    Instant::now() + Duration::from_secs(s)
}

fn held(rib: &BgpRib) -> usize {
    rib.labeled_routes(V4L).len()
}

/// A labeled GR peer with two routes, then its session ends.
fn down() -> (BgpRib, Vec<mpsc::Receiver<OutboundUpdate>>) {
    let (mut rib, mut rx) = setup();
    rib.set_peer_gr(addr(SRC), Some(gr(true, &[(V4L, true)])));
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    feed(&mut rib, SRC, &reach(SRC, 3002, "203.0.113.0/24"));
    for r in &mut rx {
        recv_all(r);
    }
    rib.peer_disconnected(addr(SRC), Disconnect::Transport);
    (rib, rx)
}

#[test]
fn a_gr_peers_labeled_routes_stay_as_stale_and_keep_their_label() {
    let (rib, mut rx) = down();
    assert_eq!((held(&rib), rib.stale_count(addr(SRC))), (2, 2));
    // Still selected: pushed with the label, nothing withdrawn downstream.
    assert_eq!(rib.push_snapshot().1[&prefix(P)].6, vec![3001]);
    assert_eq!(labeled(&mut rx[1]), []);
}

#[test]
fn a_labeled_family_the_peer_did_not_list_goes_at_once() {
    let (mut rib, _rx) = setup();
    rib.set_peer_gr(
        addr(SRC),
        Some(gr(true, &[(AddressFamily::Ipv4Unicast, true)])),
    );
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    rib.peer_disconnected(addr(SRC), Disconnect::Transport);
    assert_eq!((held(&rib), rib.stale_count(addr(SRC))), (0, 0));
}

#[test]
fn a_reannouncement_or_a_withdrawal_clears_the_stale_mark() {
    let (mut rib, _rx) = down();
    let _rx2 = reg(&mut rib, SRC, false);
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    assert_eq!(rib.stale_count(addr(SRC)), 1, "one re-announced");
    feed(&mut rib, SRC, &unreach("203.0.113.0/24"));
    assert_eq!((rib.stale_count(addr(SRC)), held(&rib)), (0, 1));
}

#[test]
fn end_of_rib_purges_what_was_not_reannounced() {
    let (mut rib, mut rx) = down();
    let _rx2 = reg(&mut rib, SRC, false);
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    rib.end_of_rib(addr(SRC), V4L);
    assert_eq!((held(&rib), rib.stale_count(addr(SRC))), (1, 0));
    assert!(matches!(
        &labeled(&mut rx[2])[..],
        [OutboundUpdate::WithdrawLabeled(p)] if *p == prefix("203.0.113.0/24")
    ));
}

#[test]
fn the_restart_timer_purges_and_a_hard_reset_does_not_retain() {
    let (mut rib, _rx) = down();
    rib.gr_tick_at(in_secs(121));
    assert_eq!((held(&rib), rib.stale_count(addr(SRC))), (0, 0));

    let (mut rib, _rx) = setup();
    rib.set_peer_gr(addr(SRC), Some(gr(true, &[(V4L, true)])));
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    rib.peer_disconnected(addr(SRC), Disconnect::Hard);
    assert_eq!(held(&rib), 0);
}

#[test]
fn a_new_session_that_drops_forwarding_flushes_the_stale_routes() {
    let (mut rib, _rx) = down();
    rib.set_peer_gr(addr(SRC), Some(gr(true, &[(V4L, false)])));
    let _rx2 = reg(&mut rib, SRC, false);
    assert_eq!(held(&rib), 0, "F = 0 on the new session");
}

#[test]
fn route_refresh_marks_and_purges_labeled_routes() {
    let (mut rib, mut rx) = setup();
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    feed(&mut rib, SRC, &reach(SRC, 3002, "203.0.113.0/24"));
    recv_all(&mut rx[1]);
    rib.begin_refresh_in(addr(SRC), V4L);
    assert_eq!(rib.stale_count(addr(SRC)), 2);
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    assert_eq!(rib.end_refresh_in(addr(SRC), V4L), 1);
    assert_eq!(held(&rib), 1);
    // Without the end marker nothing is purged: the family is unmarked.
    assert_eq!(rib.end_refresh_in(addr(SRC), V4L), 0);
}

#[test]
fn long_lived_stale_labeled_routes_carry_llgr_stale_or_go_on_no_llgr() {
    use crate::message::{COMMUNITY_LLGR_STALE, COMMUNITY_NO_LLGR};
    let (mut rib, _rx) = setup();
    rib.set_llgr(Some(20), false);
    rib.set_peer_gr(
        addr(SRC),
        Some(
            gr(true, &[(V4L, true)]).with_llgr(Some(&[message::LlgrFamily {
                afi: 1,
                safi: message::SAFI_LABELED,
                forwarding: true,
                stale_time: 20,
            }])),
        ),
    );
    feed(&mut rib, SRC, &reach(SRC, 3001, P));
    let mut no = reach(SRC, 3002, "203.0.113.0/24");
    no.attributes.as_mut().unwrap().communities = vec![COMMUNITY_NO_LLGR];
    feed(&mut rib, SRC, &no);
    rib.peer_disconnected(addr(SRC), Disconnect::Transport);
    assert_eq!(rib.llgr_stale_count(addr(SRC)), 0);
    rib.gr_tick_at(in_secs(121));
    assert_eq!(held(&rib), 1, "NO_LLGR withdrawn");
    assert_eq!(
        rib.labeled_routes(V4L)[0].2.route.communities,
        [COMMUNITY_LLGR_STALE]
    );
    assert_eq!(rib.llgr_stale_count(addr(SRC)), 1);
    rib.gr_tick_at(in_secs(145));
    assert_eq!(held(&rib), 0, "the long-lived phase ended");
}

#[test]
fn no_ilm_is_pushed_while_the_selection_deferral_runs() {
    let (mut rib, _rx) = setup();
    let now = std::time::Instant::now();
    rib.begin_deferral(1, 120, 300, [addr(SRC)]);
    assert!(rib.deferring());
    assert!(
        !rib.ilm_ready(now),
        "a partial set would delete swap entries"
    );
    assert_eq!(rib.mpls_push(now), None, "nothing is selected yet");
    rib.peer_disconnected(addr(SRC), Disconnect::Hard);
    rib.gr_tick_at(in_secs(400));
    assert!(!rib.deferring());
    assert!(rib.ilm_ready(now), "then one full push, empty or not");
}

// --- #2063 item F: IPv6 labeled unicast over an IPv4 next hop (6PE) ---

const P6: &str = "2001:db8::/32";

#[test]
fn an_ipv6_labeled_route_over_an_ipv4_next_hop_is_learned_and_pushed_with_the_hop() {
    let (mut rib, _rx) = setup();
    feed(&mut rib, SRC, &reach(SRC, 3002, P6));
    let routes = rib.labeled_routes(AddressFamily::Ipv6LabeledUnicast);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].2.route.next_hop, Some(addr(SRC)));
    // The push toward `nos-ribd` carries the IPv4 hop for the IPv6 prefix
    // and its label, as the kernel route's `encap mpls` needs.
    let (_, push) = rib.push_snapshot();
    assert_eq!(push[&prefix(P6)].0, vec![addr(SRC)]);
    assert_eq!(push[&prefix(P6)].6, vec![3002]);
}

#[test]
fn a_mapped_next_hop_on_an_ipv6_session_stays_a_martian() {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr("2001:db8::1"), 65001);
    let (tx, _rx) = test_channel();
    rib.peer_established(
        addr("2001:db8::1"),
        false,
        Some(addr("2001:db8::fe")),
        afs(),
        true,
        None,
        false,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx,
    );
    // The codec unmaps ::ffff:a.b.c.d; an IPv6 session must not accept it.
    feed(&mut rib, "2001:db8::1", &reach("192.0.2.9", 3002, P6));
    assert_eq!(
        rib.labeled_routes(AddressFamily::Ipv6LabeledUnicast).len(),
        0
    );
}

#[test]
fn an_ipv6_labeled_route_is_readvertised_next_hop_self_with_our_ipv4_address() {
    let (mut rib, mut rx) = setup();
    feed(&mut rib, SRC, &reach(SRC, 3002, P6));
    // The iBGP observer keeps the hop, so the label stays valid.
    let ibgp = labeled(&mut rx[2]);
    assert!(
        matches!(
            &ibgp[..],
            [OutboundUpdate::AnnounceLabeled(a)]
                if a.label == 3002 && a.route.next_hop == addr(SRC)
        ),
        "{ibgp:?}"
    );
    // The eBGP one waits for our label, then gets our IPv4 session address.
    assert_eq!(labeled(&mut rx[1]), []);
    assert_eq!(rib.take_label_requests(), vec![key(P6)]);
    rib.set_local_labels(vec![(key(P6), 100_001)]);
    settle(&mut rib);
    let ebgp = labeled(&mut rx[1]);
    assert!(
        matches!(
            &ebgp[..],
            [OutboundUpdate::AnnounceLabeled(a)]
                if a.label == 100_001 && a.route.next_hop == addr("10.0.0.254")
        ),
        "{ebgp:?}"
    );
    // The ILM swaps ours to the received label toward the IPv4 hop.
    let ilm = rib.labeled_ilm();
    assert_eq!(
        (
            ilm[0].label,
            ilm[0].hops[0].gateway,
            ilm[0].hops[0].labels.clone()
        ),
        (100_001, addr(SRC), vec![3002])
    );
}

#[test]
fn the_next_hop_family_rule_lets_an_ipv4_hop_carry_an_ipv6_prefix_on_an_ipv4_session() {
    use crate::rib::next_hop_family_ok;
    let v4_session = Some(addr("10.0.0.254"));
    assert!(next_hop_family_ok(
        prefix(P6),
        addr("192.0.2.1"),
        v4_session
    ));
    assert!(!next_hop_family_ok(
        prefix(P6),
        addr("192.0.2.1"),
        Some(addr("2001:db8::fe"))
    ));
    assert!(next_hop_family_ok(
        prefix(P6),
        addr("2001:db8::1"),
        v4_session
    ));
}
