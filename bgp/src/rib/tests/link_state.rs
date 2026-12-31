//! BGP-LS (#2061): learning, best path, propagation, the feed of our own IGP
//! and its hold time, graceful restart.

use super::*;
use crate::link_state::{raw_attribute, Domain};
use crate::link_state_client::Source;
use crate::rib::{AdvertisedOpaque, FeedUpdate, OpaqueKey, FEED_HOLD};
use bytes::Bytes;
use nos_proto::{LinkStateCursor, LinkStateKind, LinkStateProtocol};

const LS: AddressFamily = AddressFamily::LinkState;
const A: &str = "10.0.0.1";
const B: &str = "10.0.0.2";
const OBS: &str = "10.0.0.3";

/// A well-formed node NLRI, `n` its IS-IS system id.
pub(super) fn nlri(n: u8) -> Bytes {
    use nos_proto::topology::{LsKey, LsNode, LsProtocol};
    let node = LsNode {
        area: None,
        router: vec![0, 0, 0, 0, 0, n],
    };
    let domain = Domain {
        asn: 65000,
        instance_id: 0,
    };
    let protocol = LsProtocol::IsisL2;
    crate::link_state::encode_nlri(&LsKey::Node { protocol, node }, &domain)
}

fn attribute(name: &str) -> Bytes {
    crate::link_state::encode_attribute(&[nos_proto::topology::LsAttr::NodeName(name.into())])
}

/// Announces `nlris` from AS 65001 with the attribute "x".
pub(super) fn reach(nlris: &[Bytes]) -> UpdateMessage {
    let mut u = ebgp_update(vec![], vec![65001], "0.0.0.0");
    u.attributes.as_mut().unwrap().unknown = Arc::new([raw_attribute(attribute("x"))]);
    u.mp_reach = vec![message::MpReachNlri {
        afi: 16388,
        safi: 71,
        next_hop: addr("192.0.2.1"),
        nlri: vec![],
        nlri_path_ids: vec![],
        evpn: vec![],
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
        labeled: vec![],
        opaque: nlris.to_vec(),
    }];
    u
}

fn unreach(n: Bytes) -> UpdateMessage {
    unreach_of(&(LS, n))
}

pub(super) fn unreach_of(k: &OpaqueKey) -> UpdateMessage {
    crate::bmp::monitor::opaque_withdraw_to_update(k)
}

fn reg(rib: &mut BgpRib, peer: &str, ibgp: bool, client: bool) -> mpsc::Receiver<OutboundUpdate> {
    let (tx, rx) = test_channel();
    reg_on(rib, peer, ibgp, client, tx);
    rx
}

/// A route reflector client of one opaque `family`.
pub(super) fn reg_family(
    rib: &mut BgpRib,
    peer: &str,
    ibgp: bool,
    family: AddressFamily,
) -> mpsc::Receiver<OutboundUpdate> {
    let (tx, rx) = test_channel();
    establish(rib, peer, ibgp, ibgp, family, tx);
    rx
}

fn reg_on(rib: &mut BgpRib, peer: &str, ibgp: bool, client: bool, tx: OutboxTx) {
    rib.set_peer_link_state_receive(addr(peer), true);
    establish(rib, peer, ibgp, client, LS, tx);
}

fn establish(
    rib: &mut BgpRib,
    peer: &str,
    ibgp: bool,
    client: bool,
    family: AddressFamily,
    tx: OutboxTx,
) {
    rib.peer_established(
        addr(peer),
        ibgp,
        Some(addr("10.0.0.254")),
        HashSet::from([family]),
        true,
        None,
        client,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx,
    );
}

pub(super) fn feed(rib: &mut BgpRib, peer: &str, ibgp: bool, u: &UpdateMessage) {
    rib.handle_update(addr(peer), ibgp, v4(peer), u, &nos_rpl::DENY_ALL);
}

fn key(n: u8) -> OpaqueKey {
    (LS, nlri(n))
}

/// What came on `rx`: `(announced, withdrawn)`.
pub(super) fn got(
    rx: &mut mpsc::Receiver<OutboundUpdate>,
) -> (Vec<AdvertisedOpaque>, Vec<OpaqueKey>) {
    let (mut reach, mut gone) = (vec![], vec![]);
    for u in recv_all(rx) {
        match u {
            OutboundUpdate::AnnounceOpaque(a) => reach.push(a),
            OutboundUpdate::WithdrawOpaque(k) => gone.push(k),
            _ => {}
        }
    }
    (reach, gone)
}

fn source(name: &str, instance_id: u64) -> Source {
    Source {
        name: name.into(),
        protocol: LinkStateProtocol::Isis,
        igp_instance: "i1".into(),
        domain: Domain {
            asn: 65000,
            instance_id,
        },
    }
}

fn set(objects: &[(u8, &str)]) -> FeedUpdate {
    let objects = objects.iter();
    FeedUpdate::Set(objects.map(|(n, a)| (nlri(*n), attribute(a))).collect())
}

fn all(rib: &BgpRib) -> Vec<nos_proto::LinkStateRouteSummary> {
    let keys = rib.link_state_keys(None);
    keys.iter().map(|k| rib.link_state_at(k).unwrap()).collect()
}

/// RFC 9552 section 5.5: the next hop and both attributes reach an iBGP client
/// as they came; the import policy (deny all here) does not apply.
#[test]
fn a_reflected_route_is_unchanged_and_withdrawn() {
    let mut rib = new_rib_with_identity(65000, v4("1.1.1.1"), v4("1.1.1.1"));
    let _a = reg(&mut rib, A, true, true);
    let mut obs = reg(&mut rib, OBS, true, true);
    let mut other = reg(&mut rib, B, true, false);
    feed(&mut rib, A, true, &reach(&[nlri(1), nlri(2)]));
    let (reach1, _) = got(&mut obs);
    assert_eq!(reach1.len(), 2);
    assert_eq!(got(&mut other).0.len(), 2, "from a client to a non-client");
    let r = &reach1[0].route;
    assert_eq!(r.next_hop, addr("192.0.2.1"));
    assert_eq!(r.unknown[..], [raw_attribute(attribute("x"))]);
    assert_eq!(r.originator_id, Some(v4(A)));
    // The same again: nothing is sent.
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    assert_eq!(got(&mut obs), (vec![], vec![]));
    feed(&mut rib, A, true, &unreach(nlri(1)));
    assert_eq!(got(&mut obs), (vec![], vec![key(1)]));
    rib.peer_disconnected(addr(A), Disconnect::Hard);
    assert_eq!(got(&mut obs), (vec![], vec![key(2)]));
    assert_eq!(all(&rib), []);
}

#[test]
fn a_non_client_route_is_not_reflected_to_a_non_client() {
    let mut rib = new_rib(65000);
    let _a = reg(&mut rib, A, true, false);
    let mut b = reg(&mut rib, B, true, false);
    let mut ebgp = reg(&mut rib, OBS, false, false);
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    assert_eq!(got(&mut b), (vec![], vec![]));
    let (r, _) = got(&mut ebgp);
    assert_eq!(
        r[0].route.next_hop,
        addr("10.0.0.254"),
        "next-hop-self on ebgp"
    );
}

#[test]
fn a_peer_without_link_state_receive_stores_nothing() {
    let mut rib = new_rib(65000);
    let _a = reg(&mut rib, A, true, false);
    rib.set_peer_link_state_receive(addr(A), false);
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    assert_eq!(rib.accepted_opaque(addr(A), LS), 0);
    rib.set_peer_link_state_receive(addr(A), true);
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    assert_eq!(rib.accepted_opaque(addr(A), LS), 1);
    rib.set_peer_max_prefix(
        addr(A),
        nos_proto::BgpMaximumPrefix {
            link_state: Some(nos_proto::BgpPrefixLimit {
                limit: 1,
                warning_only: false,
                restart_interval: 0,
            }),
            ..Default::default()
        },
    );
    feed(&mut rib, A, true, &reach(&[nlri(2)]));
    let (family, _, n) = rib.check_max_prefix(addr(A)).expect("over the limit");
    assert_eq!((family, n), (LS, 2));
}

/// Two producers of one NLRI: one best path; the other takes over at a
/// withdrawal, and our own object wins over both.
#[test]
fn two_producers_and_our_own_give_one_best_path() {
    let mut rib = new_rib(65000);
    let _a = reg(&mut rib, A, true, true);
    let _b = reg(&mut rib, B, true, true);
    let mut obs = reg(&mut rib, OBS, true, false);
    feed(&mut rib, B, true, &reach(&[nlri(1)]));
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    let best = |rib: &BgpRib| {
        let all = all(rib);
        let best: Vec<_> = all.iter().filter(|r| r.best).map(|r| r.peer).collect();
        assert_eq!(best.len(), 1);
        best[0]
    };
    assert_eq!((all(&rib).len(), best(&rib)), (2, Some(addr(A))));
    rib.set_link_state_sources(&[source("s", 0)]);
    rib.link_state_feed(&source("s", 0), set(&[(1, "own")]));
    assert_eq!((all(&rib).len(), best(&rib)), (3, None));
    let last = got(&mut obs).0.pop().unwrap();
    assert_eq!(last.route.unknown[..], [raw_attribute(attribute("own"))]);
    rib.set_link_state_sources(&[]);
    feed(&mut rib, A, true, &unreach(nlri(1)));
    assert_eq!(best(&rib), Some(addr(B)));
    assert_eq!(got(&mut obs).1, [], "never withdrawn meanwhile");
}

#[test]
fn an_unreachable_next_hop_is_not_used() {
    let mut rib = new_rib(65000);
    let _a = reg(&mut rib, A, true, true);
    let mut obs = reg(&mut rib, OBS, true, true);
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    assert_eq!(got(&mut obs).0.len(), 1);
    rib.set_igp(HashMap::new());
    assert_eq!(got(&mut obs), (vec![], vec![key(1)]));
    assert!(!all(&rib)[0].best);
    rib.set_igp(HashMap::from([(prefix("192.0.2.0/24"), 5)]));
    assert_eq!(got(&mut obs).0.len(), 1);
    // An unrelated change touches nothing.
    rib.set_igp(HashMap::from([
        (prefix("192.0.2.0/24"), 5),
        (prefix("198.51.100.0/24"), 5),
    ]));
    assert_eq!(got(&mut obs), (vec![], vec![]));
}

#[test]
fn the_feed_sets_changes_and_removes() {
    let mut rib = new_rib(65000);
    let mut obs = reg(&mut rib, OBS, true, false);
    let s = source("s", 0);
    rib.link_state_feed(&s, set(&[(1, "a")]));
    assert_eq!(all(&rib), [], "a source that is not configured");
    rib.set_link_state_sources(std::slice::from_ref(&s));
    rib.link_state_feed(&s, set(&[(1, "a"), (2, "b")]));
    rib.link_state_feed(&s, FeedUpdate::Full);
    let (r, _) = got(&mut obs);
    assert_eq!(r.len(), 2);
    assert_eq!(
        r[0].route.next_hop,
        addr("10.0.0.254"),
        "our session address"
    );
    let status = rib.link_state_sources();
    assert_eq!(
        (status[0].connected, status[0].objects, status[0].stale),
        (true, 2, 0)
    );
    rib.link_state_feed(&s, set(&[(1, "a"), (2, "c")]));
    assert_eq!(got(&mut obs).0.len(), 1, "only the changed one");
    rib.link_state_feed(&s, FeedUpdate::Remove(vec![nlri(1), nlri(9)]));
    assert_eq!(got(&mut obs), (vec![], vec![key(1)]));
    // Another identifier is another object: the source changed.
    rib.set_link_state_sources(&[source("s", 5)]);
    assert_eq!(got(&mut obs), (vec![], vec![key(2)]));
}

/// The IGP daemon died: its objects stay, a partial first topology applies at
/// once, what is missing goes at the end of the hold.
#[test]
fn a_lost_feed_is_held() {
    let mut rib = new_rib(65000);
    let mut obs = reg(&mut rib, OBS, true, false);
    let s = source("s", 0);
    rib.set_link_state_sources(std::slice::from_ref(&s));
    rib.link_state_feed(&s, set(&[(1, "a"), (2, "b"), (3, "c")]));
    rib.link_state_feed(&s, FeedUpdate::Full);
    got(&mut obs);
    rib.link_state_feed(&s, FeedUpdate::Lost);
    let lost = Instant::now();
    assert!(all(&rib).iter().all(|r| r.stale && r.best));
    assert!(!rib.link_state_sources()[0].connected);
    // The successor knows itself only, then learns one more.
    rib.link_state_feed(&s, set(&[(1, "a"), (4, "d")]));
    rib.link_state_feed(&s, FeedUpdate::Full);
    assert_eq!(rib.link_state_sources()[0].stale, 2);
    rib.link_state_feed(&s, set(&[(2, "b")]));
    let (r, gone) = got(&mut obs);
    assert_eq!((r.len(), gone.len()), (1, 0));
    rib.gr_tick_at(lost);
    assert_eq!(got(&mut obs), (vec![], vec![]));
    rib.gr_tick_at(Instant::now() + FEED_HOLD);
    assert_eq!(got(&mut obs), (vec![], vec![key(3)]));
    // It never comes back: everything goes, once.
    rib.link_state_feed(&s, FeedUpdate::Lost);
    rib.gr_tick_at(Instant::now() + FEED_HOLD);
    assert_eq!(got(&mut obs).1.len(), 3);
    rib.gr_tick_at(Instant::now() + FEED_HOLD);
    assert_eq!(got(&mut obs), (vec![], vec![]));
}

#[test]
fn two_sources_with_one_object_count_once() {
    let mut rib = new_rib(65000);
    let mut obs = reg(&mut rib, OBS, true, false);
    let both = [source("a", 0), source("b", 0)];
    rib.set_link_state_sources(&both);
    for s in &both {
        rib.link_state_feed(s, set(&[(1, "x")]));
    }
    assert_eq!((all(&rib).len(), got(&mut obs).0.len()), (1, 1));
    rib.set_link_state_sources(&both[1..]);
    assert_eq!(got(&mut obs).1, []);
}

/// RFC 4724: a restarting peer's routes are stale until its End-of-RIB; a
/// session without graceful restart takes them.
#[test]
fn graceful_restart_keeps_then_purges() {
    let mut rib = new_rib(65000);
    let cap = gr(true, &[(LS, true)]);
    rib.set_peer_gr(addr(A), Some(cap));
    let _a = reg(&mut rib, A, true, true);
    let mut obs = reg(&mut rib, OBS, true, false);
    feed(&mut rib, A, true, &reach(&[nlri(1), nlri(2)]));
    got(&mut obs);
    rib.peer_disconnected(addr(A), Disconnect::Transport);
    assert_eq!(got(&mut obs), (vec![], vec![]));
    assert_eq!(rib.stale_count(addr(A)), 2);
    assert!(all(&rib).iter().all(|r| r.stale));
    let mut a = reg(&mut rib, A, true, true);
    assert!(recv_all(&mut a).contains(&OutboundUpdate::EndOfRib(LS)));
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    rib.end_of_rib(addr(A), LS);
    assert_eq!(got(&mut obs), (vec![], vec![key(2)]));
    assert_eq!(rib.stale_count(addr(A)), 0);
}

#[test]
fn llgr_marks_a_stale_route_or_drops_a_no_llgr_one() {
    use message::{COMMUNITY_LLGR_STALE, COMMUNITY_NO_LLGR};
    let mut rib = new_rib(65000);
    rib.set_llgr(Some(20), false);
    let cap = gr(true, &[(LS, true)]).with_llgr(Some(&[message::LlgrFamily {
        afi: 16388,
        safi: 71,
        forwarding: true,
        stale_time: 20,
    }]));
    rib.set_peer_gr(addr(A), Some(cap));
    let _a = reg(&mut rib, A, true, true);
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    let mut no = reach(&[nlri(2)]);
    no.attributes.as_mut().unwrap().communities = vec![COMMUNITY_NO_LLGR];
    feed(&mut rib, A, true, &no);
    rib.peer_disconnected(addr(A), Disconnect::Transport);
    rib.gr_tick_at(Instant::now() + Duration::from_secs(121));
    assert_eq!(rib.accepted_opaque(addr(A), LS), 1);
    let left = rib.opaque_in(addr(A), &key(1)).unwrap();
    assert_eq!(left.communities, [COMMUNITY_LLGR_STALE]);
}

#[test]
fn route_refresh_both_ways() {
    let mut rib = new_rib(65000);
    let _a = reg(&mut rib, A, true, true);
    let mut obs = reg(&mut rib, OBS, true, true);
    feed(&mut rib, A, true, &reach(&[nlri(1), nlri(2)]));
    got(&mut obs);
    rib.resend_all(addr(OBS), LS, true);
    let updates = recv_all(&mut obs);
    assert_eq!(updates.len(), 4, "BoRR, two routes, EoRR: {updates:?}");
    rib.begin_refresh_in(addr(A), LS);
    feed(&mut rib, A, true, &reach(&[nlri(2)]));
    assert_eq!(rib.end_refresh_in(addr(A), LS), 1);
    assert_eq!(got(&mut obs), (vec![], vec![key(1)]));
}

/// A withdrawal lost to a full queue is sent again.
#[test]
fn a_full_queue_converges() {
    let mut rib = new_rib(65000);
    let (tx, mut rx) = outbox_channel(addr(OBS), 4);
    reg_on(&mut rib, OBS, true, false, tx.clone());
    let s = source("s", 0);
    rib.set_link_state_sources(std::slice::from_ref(&s));
    let mut held = HashSet::new();
    let mut settle = |rib: &mut BgpRib| {
        for _ in 0..100 {
            for u in recv_all(&mut rx) {
                match u {
                    OutboundUpdate::AnnounceOpaque(a) => held.insert(a.key),
                    OutboundUpdate::WithdrawOpaque(k) => held.remove(&k),
                    _ => false,
                };
            }
            if !tx.pending() {
                return held.len();
            }
            rib.drain_backlog(addr(OBS));
        }
        panic!("backlog never drained");
    };
    let many: Vec<(u8, &str)> = (0..30).map(|n| (n, "a")).collect();
    rib.link_state_feed(&s, set(&many));
    assert_eq!(settle(&mut rib), 30);
    rib.link_state_feed(&s, FeedUpdate::Remove((0..20).map(nlri).collect()));
    assert_eq!(settle(&mut rib), 10);
}

/// After a restart the End-of-RIB waits for the first topology of each source.
#[test]
fn the_deferral_waits_for_the_first_topology() {
    let mut rib = new_rib(65000);
    let s = source("s", 0);
    rib.set_link_state_sources(std::slice::from_ref(&s));
    rib.set_peer_gr(addr(OBS), Some(gr(true, &[(LS, true)])));
    rib.begin_deferral(1, 120, 300, [addr(OBS)]);
    rib.apply_redistribute_update(full_update(vec![]));
    let mut obs = reg(&mut rib, OBS, true, false);
    rib.end_of_rib(addr(OBS), LS);
    rib.link_state_feed(&s, set(&[(1, "a")]));
    assert!(rib.deferring());
    assert_eq!(recv_all(&mut obs), []);
    rib.link_state_feed(&s, FeedUpdate::Full);
    assert!(!rib.deferring());
    let updates = recv_all(&mut obs);
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[1], OutboundUpdate::EndOfRib(LS));
}

#[test]
fn the_show_list_filters_and_pages() {
    let mut rib = new_rib(65000);
    let _a = reg(&mut rib, A, true, true);
    feed(&mut rib, A, true, &reach(&[nlri(1)]));
    assert_eq!(rib.link_state_keys(Some(LinkStateKind::Link)), []);
    let keys = rib.link_state_keys(Some(LinkStateKind::Node));
    assert_eq!(keys.len(), 1);
    let r = rib.link_state_at(&keys[0]).unwrap();
    assert_eq!(r.attributes, ["name x"]);
    assert_eq!(r.next_hop, Some(addr("192.0.2.1")));
    assert_eq!((r.as_path.as_str(), r.best), ("65001", true));
    let gone = LinkStateCursor {
        nlri: vec![0],
        peer: None,
    };
    assert_eq!(rib.link_state_at(&gone), None);
}
