//! RFC 9494 long-lived graceful restart in the RIB.

use super::*;
use crate::message::{COMMUNITY_LLGR_STALE, COMMUNITY_NO_EXPORT, COMMUNITY_NO_LLGR};

const V4: AddressFamily = AddressFamily::Ipv4Unicast;

/// A peer's GR capability (restart time 120) plus its LLGR one.
fn llgr_cap(llst: u32) -> PeerGr {
    gr(true, &[(V4, true)]).with_llgr(Some(&[message::LlgrFamily {
        afi: 1,
        safi: 1,
        forwarding: true,
        stale_time: llst,
    }]))
}

fn announce(rib: &mut BgpRib, peer: &str, path: Vec<u32>, communities: Vec<u32>) {
    let mut u = ebgp_update(vec!["1.0.0.0/24"], path, peer);
    u.attributes.as_mut().unwrap().communities = communities;
    rib.handle_update(addr(peer), false, v4(peer), &u, &nos_rpl::ACCEPT_ALL);
}

/// `a` (GR + LLGR) announced 1.0.0.0/24 and is down; returns the RIB, an
/// LLGR-capable observer and one without LLGR (`plain_ibgp`: internal).
fn down_peer(
    llst: Option<u32>,
    partial: bool,
    plain_ibgp: bool,
    a_comms: Vec<u32>,
) -> (
    BgpRib,
    mpsc::Receiver<OutboundUpdate>,
    mpsc::Receiver<OutboundUpdate>,
) {
    let mut rib = new_rib(65000);
    rib.set_llgr(llst, partial);
    let (a, ll, plain) = (addr("10.0.0.1"), addr("10.0.0.2"), addr("10.0.0.3"));
    rib.set_peer_gr(a, Some(llgr_cap(20)));
    let _rx = register_gr_peer(&mut rib, a);
    rib.set_peer_gr(ll, Some(llgr_cap(20)));
    let mut ll_rx = register_peer(&mut rib, ll, false, addr("10.0.0.254"));
    let mut plain_rx = register_peer(&mut rib, plain, plain_ibgp, addr("10.0.0.254"));
    announce(&mut rib, "10.0.0.1", vec![65001], a_comms);
    let _ = (recv_all(&mut ll_rx), recv_all(&mut plain_rx));
    rib.peer_disconnected(a, Disconnect::Transport);
    (rib, ll_rx, plain_rx)
}

fn in_secs(s: u64) -> Instant {
    Instant::now() + Duration::from_secs(s)
}

fn best_communities(rib: &BgpRib) -> Vec<u32> {
    rib.loc_rib[&prefix("1.0.0.0/24")].communities.clone()
}

#[test]
fn restart_phase_keeps_the_route_untouched_then_llgr_marks_it() {
    let (mut rib, mut ll, mut plain) = down_peer(Some(20), false, false, vec![]);
    let a = addr("10.0.0.1");
    assert_eq!((rib.stale_count(a), rib.llgr_stale_count(a)), (1, 0));
    rib.gr_tick_at(in_secs(119));
    assert_eq!(rib.llgr_stale_count(a), 0);
    assert_eq!(best_communities(&rib), Vec::<u32>::new());
    assert!(recv_all(&mut ll).is_empty() && recv_all(&mut plain).is_empty());

    rib.gr_tick_at(in_secs(121));
    assert_eq!((rib.stale_count(a), rib.llgr_stale_count(a)), (1, 1));
    assert_eq!(best_communities(&rib), [COMMUNITY_LLGR_STALE]);
    // RFC 9494 §4.3: the LLGR peer gets it with the community kept; the one
    // without the capability gets a withdrawal.
    let to_ll = recv_all(&mut ll);
    assert!(
        matches!(&to_ll[..], [OutboundUpdate::Announce(adv)] if adv.communities == [COMMUNITY_LLGR_STALE]),
        "{to_ll:?}"
    );
    assert_eq!(withdrawn(&mut plain), ["1.0.0.0/24"]);

    // The long-lived phase ends LLST after the restart time.
    rib.gr_tick_at(in_secs(139));
    assert_eq!(rib.stale_count(a), 1);
    rib.gr_tick_at(in_secs(141));
    assert_eq!(rib.stale_count(a), 0);
    assert!(!rib.gr_deadline.contains_key(&a));
    assert_eq!(withdrawn(&mut ll), ["1.0.0.0/24"]);
}

#[test]
fn a_non_llgr_peer_that_had_the_route_gets_a_withdrawal() {
    let mut rib = new_rib(65000);
    rib.set_llgr(Some(20), false);
    let (a, plain) = (addr("10.0.0.1"), addr("10.0.0.3"));
    rib.set_peer_gr(a, Some(llgr_cap(20)));
    let _rx = register_gr_peer(&mut rib, a);
    let mut plain_rx = register_peer(&mut rib, plain, true, addr("10.0.0.254"));
    announce(&mut rib, "10.0.0.1", vec![65001], vec![]);
    assert_eq!(sent(&mut plain_rx).0, [prefix("1.0.0.0/24")]);
    rib.peer_disconnected(a, Disconnect::Transport);
    rib.gr_tick_at(in_secs(121));
    assert_eq!(withdrawn(&mut plain_rx), ["1.0.0.0/24"]);
}

#[test]
fn partial_deployment_sends_ibgp_a_demoted_copy_and_ebgp_a_withdrawal() {
    for ibgp in [true, false] {
        let mut rib = new_rib(65000);
        rib.set_llgr(Some(20), true);
        let (a, plain) = (addr("10.0.0.1"), addr("10.0.0.3"));
        rib.set_peer_gr(a, Some(llgr_cap(20)));
        let _rx = register_gr_peer(&mut rib, a);
        let mut plain_rx = register_peer(&mut rib, plain, ibgp, addr("10.0.0.254"));
        announce(&mut rib, "10.0.0.1", vec![65001], vec![]);
        let _ = recv_all(&mut plain_rx);
        rib.peer_disconnected(a, Disconnect::Transport);
        rib.gr_tick_at(in_secs(121));
        let got = recv_all(&mut plain_rx);
        if ibgp {
            let [OutboundUpdate::Announce(adv)] = &got[..] else {
                panic!("{got:?}");
            };
            assert_eq!(adv.local_pref, Some(0));
            assert!(adv.communities.contains(&COMMUNITY_NO_EXPORT));
            assert!(adv.communities.contains(&COMMUNITY_LLGR_STALE));
        } else {
            assert!(
                matches!(&got[..], [OutboundUpdate::Withdraw(..)]),
                "{got:?}"
            );
        }
    }
}

/// RFC 9494 §4.4: a live path from another peer beats the long-lived one,
/// whatever its attributes.
#[test]
fn a_live_path_wins_over_a_long_lived_stale_one() {
    let (mut rib, _ll, _plain) = down_peer(Some(20), false, false, vec![]);
    let c = addr("10.0.0.4");
    let _rx = register_peer(&mut rib, c, false, addr("10.0.0.254"));
    announce(&mut rib, "10.0.0.4", vec![65004, 65100, 65101], vec![]);
    let loc = &rib.loc_rib[&prefix("1.0.0.0/24")];
    assert_eq!(
        loc.origin,
        RouteOrigin::Peer(addr("10.0.0.1")),
        "shorter path"
    );
    rib.gr_tick_at(in_secs(121));
    let loc = &rib.loc_rib[&prefix("1.0.0.0/24")];
    assert_eq!(loc.origin, RouteOrigin::Peer(c));
    assert_eq!(loc.communities, Vec::<u32>::new());
}

#[test]
fn no_llgr_routes_go_at_the_end_of_the_restart_phase() {
    let (mut rib, mut ll, _plain) = down_peer(Some(20), false, false, vec![COMMUNITY_NO_LLGR]);
    let a = addr("10.0.0.1");
    rib.gr_tick_at(in_secs(121));
    assert_eq!((rib.stale_count(a), rib.llgr_stale_count(a)), (0, 0));
    assert!(!rib.loc_rib.contains_key(&prefix("1.0.0.0/24")));
    assert_eq!(withdrawn(&mut ll), ["1.0.0.0/24"]);
}

/// RFC 9494 §4.2: back with the capability and F = 1, the long-lived
/// deadline stays until End-of-RIB; without it, the routes go at once.
#[test]
fn a_returning_peer_keeps_or_loses_its_long_lived_routes() {
    for (back, kept) in [
        (Some(llgr_cap(20)), true),
        (Some(gr(true, &[(V4, true)])), false),
        (None, false),
    ] {
        let (mut rib, _ll, _plain) = down_peer(Some(20), false, false, vec![]);
        let a = addr("10.0.0.1");
        rib.gr_tick_at(in_secs(121));
        rib.set_peer_gr(a, back);
        let _rx = register_gr_peer(&mut rib, a);
        assert_eq!(rib.llgr_stale_count(a), u32::from(kept), "{back:?}");
        if kept {
            rib.end_of_rib(a, V4);
            assert_eq!(rib.stale_count(a), 0);
            assert!(!rib.gr_deadline.contains_key(&a));
        }
    }
}

#[test]
fn a_second_restart_keeps_the_long_lived_deadline() {
    let (mut rib, _ll, _plain) = down_peer(Some(20), false, false, vec![]);
    let a = addr("10.0.0.1");
    rib.gr_tick_at(in_secs(121));
    let until = rib.gr_deadline[&a][&V4].until;
    rib.set_peer_gr(a, Some(llgr_cap(20)));
    let _rx = register_gr_peer(&mut rib, a);
    announce(&mut rib, "10.0.0.1", vec![65001, 65009], vec![]);
    assert_eq!(rib.llgr_stale_count(a), 0, "re-announced: live again");
    rib.peer_disconnected(a, Disconnect::Transport);
    let t = rib.gr_deadline[&a][&V4];
    assert_eq!((t.phase, t.until), (super::super::gr::GrPhase::Llgr, until));
    assert_eq!(best_communities(&rib), [COMMUNITY_LLGR_STALE]);
}

/// Without our own LLST nothing long-lived happens, as before.
#[test]
fn llgr_off_here_purges_at_the_restart_time() {
    let (mut rib, _ll, _plain) = down_peer(None, false, false, vec![]);
    let a = addr("10.0.0.1");
    rib.gr_tick_at(in_secs(121));
    assert_eq!(rib.stale_count(a), 0);
}

/// VPN and EVPN routes get the community too; EVPN also drops to
/// `LOCAL_PREF` 0, the rank its copies are ordered by.
#[test]
fn vpn_and_evpn_routes_are_marked_at_the_edge() {
    use super::vpn::{feed, nlri, reach, reg, setup, SRC};
    let (mut rib, _rx) = setup();
    rib.set_llgr(Some(20), false);
    let src = addr(SRC);
    let vpn = AddressFamily::Vpnv4Unicast;
    let evpn = AddressFamily::L2vpnEvpn;
    let cap = gr(true, &[(vpn, true), (evpn, true)]).with_llgr(Some(&[
        message::LlgrFamily {
            afi: 1,
            safi: 128,
            forwarding: true,
            stale_time: 20,
        },
        message::LlgrFamily {
            afi: message::AFI_L2VPN,
            safi: message::SAFI_EVPN,
            forwarding: true,
            stale_time: 20,
        },
    ]));
    rib.set_peer_gr(src, Some(cap));
    let afs: HashSet<_> = [vpn, evpn].into_iter().collect();
    let _rx = reg(&mut rib, SRC, false, false, afs);
    let rd = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1];
    feed(
        &mut rib,
        SRC,
        false,
        &reach(SRC, vec![65001], vec![nlri(rd, "10.1.0.0/24", 1)]),
    );
    feed(
        &mut rib,
        SRC,
        false,
        &evpn_reach(vec![evpn_nlri(1)], vec![65001]),
    );
    rib.peer_disconnected(src, Disconnect::Transport);
    rib.gr_tick_at(in_secs(121));
    assert_eq!(rib.llgr_stale_count(src), 2);
    let held = rib.vpn_routes(vpn);
    assert_eq!(held[0].2.route.communities, [COMMUNITY_LLGR_STALE]);
    let e = rib.evpn_adj_rib_in[&src].values().next().unwrap();
    assert_eq!(
        (e.communities.clone(), e.local_pref),
        (vec![COMMUNITY_LLGR_STALE], 0)
    );
    rib.gr_tick_at(in_secs(141));
    assert_eq!(rib.stale_count(src), 0);
    assert!(
        rib.vpn_routes(vpn).is_empty()
            && rib.evpn_adj_rib_in.get(&src).is_none_or(HashMap::is_empty)
    );
}

/// RFC 9494 §4.4: live beats long-lived stale whatever the other
/// attributes; between two stale routes the usual order applies.
#[test]
fn decision_prefers_live_then_the_normal_order_between_stale_ones() {
    let mut live = redistributed_route();
    let mut stale = live.clone();
    stale.communities = vec![COMMUNITY_LLGR_STALE];
    live.local_pref = 50;
    stale.local_pref = 500;
    let igp = HashMap::new();
    assert!(super::super::decision::multipath_cmp(&live, &stale, &igp).is_gt());
    let mut worse = stale.clone();
    worse.local_pref = 100;
    assert!(super::super::decision::multipath_cmp(&stale, &worse, &igp).is_gt());
}
