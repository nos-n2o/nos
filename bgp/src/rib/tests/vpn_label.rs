//! Labels of our own (#2072): `vpn-next-hop-self`, the order allocate,
//! install, advertise, the label guards, and VPN next hops through labeled
//! unicast (option c).

use super::vpn::*;
use super::*;
use crate::rib::vpn_label::LABEL_IDLE;
use crate::rib::MplsPush;
use crate::vpn::VpnNlri;
use nos_proto::LabelKey;
use std::time::Instant;

const PE1: &str = "10.255.0.1";
const PE2: &str = "10.255.0.2";
const OWN: &str = "10.0.0.254";

/// `setup`, with `EBGP` a `vpn-next-hop-self` peer and both PEs reachable.
fn border() -> (BgpRib, Vec<mpsc::Receiver<OutboundUpdate>>) {
    let (mut rib, rx) = setup();
    rib.set_peer_vpn_next_hop_self(addr(EBGP), true);
    rib.set_igp(HashMap::from([(prefix("10.0.0.0/8"), 1)]));
    (rib, rx)
}

/// `nos-ribd` gives each wanted key a label (from `first`, in key order).
fn allocate(rib: &mut BgpRib, first: u32) -> usize {
    let wanted = rib.take_label_requests();
    let n = wanted.len();
    rib.set_local_labels(wanted.into_iter().zip(first..).collect());
    n
}
fn push(rib: &mut BgpRib) -> MplsPush {
    rib.mpls_push(Instant::now()).unwrap()
}
fn settle(rib: &mut BgpRib) -> MplsPush {
    let p = push(rib);
    rib.mpls_pushed(&p, &[], &[]);
    p
}
/// (prefix, labels, next hop) of what was announced.
fn sent(rx: &mut mpsc::Receiver<OutboundUpdate>) -> Vec<(String, Vec<u32>, String)> {
    let mut v: Vec<_> = advs(rx)
        .into_iter()
        .map(|a| (a.key.1.to_string(), a.labels, a.route.next_hop.to_string()))
        .collect();
    v.sort();
    v
}
fn own(p: &str, label: u32) -> (String, Vec<u32>, String) {
    (p.into(), vec![label], OWN.into())
}
fn from_pe(rib: &mut BgpRib, peer: &str, pe: &str, n: Vec<VpnNlri>) {
    feed(rib, peer, true, &reach(pe, vec![], n));
}

#[test]
fn a_binding_is_shared_and_advertised_only_once_it_is_installed() {
    let (mut rib, mut rx) = border();
    let n = vec![nlri(RD1, P, 1000), nlri(RD1, "10.20.0.0/24", 1000)];
    from_pe(&mut rib, I1, PE1, n);
    // Without the option: the next hop and the label stay.
    assert_eq!(
        sent(&mut rx[3]),
        [
            (P.into(), vec![1000], PE1.to_string()),
            ("10.20.0.0/24".into(), vec![1000], PE1.to_string())
        ]
    );
    assert_eq!(sent(&mut rx[1]), [], "no label yet");
    assert!(rib.labels_waiting());
    let want = LabelKey::NextHop(addr(PE1), vec![1000]);
    let asked = rib.take_label_requests();
    assert_eq!(asked, [want], "one for both routes");
    rib.request_labels(asked);
    assert_eq!(allocate(&mut rib, 100_000), 1);
    assert_eq!(sent(&mut rx[1]), [], "not installed yet");
    let p = settle(&mut rib);
    assert_eq!(p.next_hops.len(), 1);
    let hop = &p.next_hops[0].hops[0];
    assert_eq!(
        (p.next_hops[0].label, hop.gateway, hop.labels.as_slice()),
        (100_000, addr(PE1), &[1000][..])
    );
    assert_eq!(
        sent(&mut rx[1]),
        [own(P, 100_000), own("10.20.0.0/24", 100_000)]
    );
    assert!(!rib.labels_waiting());
    let routes = rib.vpn_routes(AddressFamily::Vpnv4Unicast);
    assert_eq!(rib.vpn_local_label(routes[0].2), Some(100_000));

    // Another label of the same PE is another binding, and a later route of a
    // known one goes out at once.
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, "10.30.0.0/24", 1000)]);
    assert_eq!(sent(&mut rx[1]), [own("10.30.0.0/24", 100_000)]);
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, "10.40.0.0/24", 1001)]);
    assert_eq!(sent(&mut rx[1]), []);
    assert_eq!(rib.take_label_requests().len(), 1);
    // A label for a binding that is gone is ignored.
    rib.set_local_labels(vec![(LabelKey::NextHop(addr(PE2), vec![9]), 7)]);
    assert_eq!(push(&mut rib).next_hops.len(), 1);
}

#[test]
fn a_moved_path_takes_another_label_and_the_old_one_stays_for_a_minute() {
    let (mut rib, mut rx) = border();
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 1000)]);
    allocate(&mut rib, 100_000);
    settle(&mut rib);
    assert_eq!(sent(&mut rx[1]), [own(P, 100_000)]);
    // The same peer announces it over another PE.
    from_pe(&mut rib, I1, PE2, vec![nlri(RD1, P, 1000)]);
    allocate(&mut rib, 100_001);
    settle(&mut rib);
    assert_eq!(sent(&mut rx[1]), [own(P, 100_001)]);
    let labels = |rib: &mut BgpRib, at| -> Vec<u32> {
        let p = rib.mpls_push(at).unwrap();
        p.next_hops.iter().map(|r| r.label).collect()
    };
    let now = Instant::now();
    assert_eq!(labels(&mut rib, now), [100_000, 100_001]);
    // Used again within the minute: the same label.
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 1000)]);
    assert_eq!(sent(&mut rx[1]), [own(P, 100_000)]);
    assert_eq!(labels(&mut rib, now + LABEL_IDLE * 2), [100_000]);
    // The last user goes with its session.
    rib.peer_disconnected(addr(EBGP), Disconnect::Hard);
    assert_eq!(labels(&mut rib, Instant::now()), [100_000]);
    assert_eq!(
        labels(&mut rib, Instant::now() + LABEL_IDLE),
        [] as [u32; 0]
    );
}

#[test]
fn an_unreachable_next_hop_withdraws_only_its_routes_or_takes_the_next_path() {
    let (mut rib, mut rx) = border();
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 1000)]);
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, "10.20.0.0/24", 1000)]);
    from_pe(&mut rib, CLIENT, PE2, vec![nlri(RD1, P, 2000)]);
    from_pe(&mut rib, I1, PE2, vec![nlri(RD1, "10.30.0.0/24", 2000)]);
    // The iBGP copies tie: I1's (10.0.0.7) loses to CLIENT's (10.0.0.5).
    allocate(&mut rib, 100_000);
    settle(&mut rib);
    allocate(&mut rib, 100_002);
    settle(&mut rib);
    recv_all(&mut rx[1]);

    let reach_only = |p: &str| HashMap::from([(prefix("10.0.0.0/24"), 1), (prefix(p), 1)]);
    let before = rib.ours.moved_syncs;
    rib.set_igp(reach_only("10.255.0.1/32"));
    // P falls back to PE1; the route only PE2 has is withdrawn.
    allocate(&mut rib, 100_004);
    settle(&mut rib);
    let got = vpns(&mut rx[1]);
    let gone = OutboundUpdate::WithdrawVpn(key(RD1, "10.30.0.0/24"), None);
    assert!(got.contains(&gone), "{got:?}");
    assert!(
        got.iter().any(
            |u| matches!(u, OutboundUpdate::AnnounceVpn(a) if a.key == key(RD1, P)
                && a.route.next_hop == addr(OWN))
        ),
        "{got:?}"
    );
    assert_eq!(rib.ours.moved_syncs - before, 2, "not the PE1 routes");
    // Back again.
    rib.set_igp(HashMap::from([(prefix("10.0.0.0/8"), 1)]));
    settle(&mut rib);
    let back: Vec<String> = sent(&mut rx[1]).into_iter().map(|s| s.0).collect();
    assert!(back.contains(&"10.30.0.0/24".to_string()), "{back:?}");
    // Nobody can reach anything.
    rib.set_igp(HashMap::from([(prefix("192.0.2.0/24"), 1)]));
    assert_eq!(advs(&mut rx[1]).len(), 0);
}

#[test]
fn a_refused_entry_is_not_advertised_and_is_asked_again() {
    let (mut rib, mut rx) = border();
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 1000)]);
    allocate(&mut rib, 100_000);
    let p = push(&mut rib);
    rib.mpls_pushed(&p, &[100_000], &[]);
    assert_eq!(sent(&mut rx[1]), []);
    assert!(rib.labels_waiting());
    settle(&mut rib);
    assert_eq!(sent(&mut rx[1]), [own(P, 100_000)]);
    // Lost later: withdrawn.
    rib.mpls_pushed(&p, &[100_000], &[]);
    assert_eq!(
        vpns(&mut rx[1]),
        [OutboundUpdate::WithdrawVpn(key(RD1, P), None)]
    );
}

#[test]
fn a_label_stack_is_replaced_whole_and_no_label_or_a_sid_is_withheld() {
    let (mut rib, mut rx) = border();
    let mut n = nlri(RD1, P, 0);
    n.labels = vec![2000, 1000];
    from_pe(&mut rib, I1, PE1, vec![n]);
    allocate(&mut rib, 100_000);
    let p = settle(&mut rib);
    assert_eq!(p.next_hops[0].hops[0].labels, [2000, 1000]);
    assert_eq!(sent(&mut rx[1]), [own(P, 100_000)]);
    // Implicit null: the packet would arrive without a VPN label.
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 3)]);
    assert_eq!(
        vpns(&mut rx[1]),
        [OutboundUpdate::WithdrawVpn(key(RD1, P), None)]
    );
    // An SRv6 SID is the other PE's (RFC 9252 section 2).
    let sid = nos_proto::Srv6Sid {
        sid: "fc00:0:b:e001::".parse().unwrap(),
        block_len: 32,
        node_len: 16,
        function_len: 16,
        argument_len: 0,
        behavior: 64,
    };
    let mut u = reach(PE1, vec![], vec![nlri(RD1, P, 3)]);
    u.attributes.as_mut().unwrap().unknown = vec![crate::vpn::srv6::encode(&sid)].into();
    recv_all(&mut rx[3]);
    feed(&mut rib, I1, true, &u);
    assert_eq!(vpns(&mut rx[1]), []);
    assert_eq!(advs(&mut rx[3]).len(), 1, "unchanged to the others");
    assert_eq!(rib.take_label_requests(), []);
    feed(&mut rib, I1, true, &unreach(vec![nlri(RD1, P, 3)]));
}

#[test]
fn add_path_with_next_hop_self_gives_each_path_its_label() {
    let (mut rib, _rx) = border();
    let peer = "10.0.0.30";
    rib.set_peer_vpn_next_hop_self(addr(peer), true);
    let (tx, mut rx) = test_channel();
    rib.peer_established(
        addr(peer),
        true,
        Some(addr(OWN)),
        afs(),
        true,
        None,
        true,
        false,
        HashSet::from([AddressFamily::Vpnv4Unicast]),
        accept_all_policy(),
        tx,
    );
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 1000)]);
    from_pe(&mut rib, CLIENT, PE2, vec![nlri(RD1, P, 2000)]);
    allocate(&mut rib, 100_000);
    settle(&mut rib);
    let mut got: Vec<_> = advs(&mut rx)
        .into_iter()
        .map(|a| (a.labels, a.route.path_id.is_some()))
        .collect();
    got.sort();
    assert_eq!(got, [(vec![100_000], true), (vec![100_001], true)]);
}

/// RFC 4364 section 10 b: the peer's guard holds a label before the peer
/// hears of it, and for as long as the label lives.
#[test]
fn a_guarded_peer_gets_a_label_only_behind_its_guard() {
    let (mut rib, mut rx) = border();
    rib.set_guarded_peers(&HashMap::from([
        (addr(EBGP), None),
        // Down and unnumbered: guarded all the same.
        (addr("fe80::9"), Some(4)),
    ]));
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 1000)]);
    // Our own VRF's label needs the guard too.
    rib.apply_vpn_prefixes("red", full(vec![export("10.50.0.0/24", 1005)]));
    assert_eq!(sent(&mut rx[1]), []);
    assert_eq!(sent(&mut rx[2]).len(), 1, "an iBGP peer has no guard");
    allocate(&mut rib, 100_000);
    let p = push(&mut rib);
    let guards: Vec<_> = p
        .guards
        .iter()
        .map(|g| (g.peer, g.interface_id, g.labels.clone()))
        .collect();
    assert_eq!(
        guards,
        [
            (addr(EBGP), None, vec![1005, 100_000]),
            (addr("fe80::9"), Some(4), vec![])
        ]
    );
    // The guard is not in place: nothing goes out.
    rib.mpls_pushed(&p, &[], &[addr(EBGP)]);
    assert_eq!(sent(&mut rx[1]), []);
    rib.mpls_pushed(&p, &[], &[]);
    assert_eq!(
        sent(&mut rx[1]),
        [own(P, 100_000), own("10.50.0.0/24", 1005)]
    );
    // Lost later: every label is taken back.
    rib.mpls_pushed(&p, &[], &[addr(EBGP)]);
    assert_eq!(vpns(&mut rx[1]).len(), 2);
    settle(&mut rib);
    assert_eq!(sent(&mut rx[1]).len(), 2);

    // The session ends: the neighbour may still send, the guard stays, until
    // the label itself goes.
    rib.peer_disconnected(addr(EBGP), Disconnect::Hard);
    let labels = |rib: &mut BgpRib, at| rib.mpls_push(at).unwrap().guards[0].labels.clone();
    assert_eq!(labels(&mut rib, Instant::now()), [1005, 100_000]);
    let later = Instant::now() + LABEL_IDLE;
    assert_eq!(labels(&mut rib, later), [1005]);
    // Out of the configuration.
    rib.set_guarded_peers(&HashMap::new());
    assert_eq!(push(&mut rib).guards, []);
    // A dynamic peer comes with its session, and an ifindex that changed
    // needs a new answer.
    rib.set_peer_guard(addr("fe80::9"), Some(Some(4)));
    rib.set_peer_guard(addr("fe80::9"), Some(Some(5)));
    assert_eq!(push(&mut rib).guards[0].interface_id, Some(5));
    rib.set_peer_guard(addr("fe80::9"), None);
    assert_eq!(push(&mut rib).guards, []);
}

/// A labeled route follows the same order, and its label goes into the guard.
#[test]
fn a_labeled_route_waits_for_its_entry_and_the_guard() {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(SRC), 65001);
    rib.set_peer_asn(addr(EBGP), 65003);
    let fams = HashSet::from([AddressFamily::Ipv4LabeledUnicast]);
    let _src = reg(&mut rib, SRC, false, false, fams.clone());
    let mut rx = reg(&mut rib, EBGP, false, false, fams);
    rib.set_guarded_peers(&HashMap::from([(addr(EBGP), None)]));
    feed(&mut rib, SRC, false, &super::labeled::reach(SRC, 3001, P));
    allocate(&mut rib, 100_000);
    let p = push(&mut rib);
    assert_eq!(p.prefixes.len(), 1);
    let n = |rx: &mut _| {
        recv_all(rx)
            .iter()
            .filter(|u| matches!(u, OutboundUpdate::AnnounceLabeled(_)))
            .count()
    };
    assert_eq!(n(&mut rx), 0);
    rib.mpls_pushed(&p, &[], &[addr(EBGP)]);
    assert_eq!(n(&mut rx), 0);
    rib.mpls_pushed(&p, &[], &[]);
    assert_eq!(n(&mut rx), 1);
    // The guard is lost, then the entry: withdrawn both times.
    let gone = |rx: &mut _| {
        recv_all(rx)
            .iter()
            .filter(|u| matches!(u, OutboundUpdate::WithdrawLabeled(_)))
            .count()
    };
    rib.mpls_pushed(&p, &[], &[addr(EBGP)]);
    assert_eq!(gone(&mut rx), 1);
    rib.mpls_pushed(&p, &[], &[]);
    assert_eq!(n(&mut rx), 1);
    rib.mpls_pushed(&p, &[100_000], &[]);
    assert_eq!(gone(&mut rx), 1);
}

/// After a restart the End-of-RIB follows the labeled routes: a neighbour in
/// graceful restart drops what we did not repeat before it.
#[test]
fn the_end_of_rib_waits_for_the_first_answer_after_a_restart() {
    let eors = |rx: &mut _| -> Vec<AddressFamily> {
        recv_all(rx)
            .into_iter()
            .filter_map(|u| match u {
                OutboundUpdate::EndOfRib(f) => Some(f),
                _ => None,
            })
            .collect()
    };
    let v4 = AddressFamily::Vpnv4Unicast;
    let mut rib = new_rib(65000);
    rib.begin_ilm_hold();
    rib.set_labeled_peers(HashSet::from([(addr(I1), v4), (addr("10.0.0.99"), v4)]));
    let mut rx = reg(&mut rib, I1, true, false, HashSet::from([v4]));
    let mut other = reg(&mut rib, IBGP, true, false, HashSet::from([v4]));
    rib.peer_disconnected(addr(IBGP), Disconnect::Hard);
    assert_eq!(eors(&mut rx), []);
    // The first answer, not the end of the hold: a peer never sends one.
    let t0 = Instant::now();
    let p = rib.mpls_push(t0).expect("partial, at once");
    assert!(p.partial);
    // A label still to come: its route goes first.
    rib.request_labels(vec![LabelKey::Prefix(prefix(P))]);
    rib.mpls_pushed(&p, &[], &[]);
    assert_eq!(eors(&mut rx), []);
    allocate(&mut rib, 100_000);
    rib.mpls_pushed(&p, &[], &[]);
    assert_eq!(eors(&mut rx), [v4]);
    assert_eq!(eors(&mut other), []);
    rib.end_of_rib(addr(I1), v4);
    // The configured peer that is down holds the full set for a while only;
    // it differs from the partial one though nothing changed.
    assert_eq!(rib.mpls_push(t0), Some(p.clone()));
    let full = rib
        .mpls_push(t0 + crate::rib::labeled::ILM_PEER_WAIT)
        .unwrap();
    assert!(!full.partial && full != p);
    // From then on at once.
    let mut late = reg(&mut rib, CLIENT, true, false, HashSet::from([v4]));
    assert_eq!(eors(&mut late), [v4]);
}

/// After a restart the routes go out over the partial set, with the labels
/// `nos-ribd` kept; the hold only decides when the set is full.
#[test]
fn a_restarted_instance_advertises_over_a_partial_set() {
    let (mut rib, mut rx) = border();
    rib.begin_ilm_hold();
    rib.set_labeled_peers(HashSet::from([(addr(I1), AddressFamily::Vpnv4Unicast)]));
    from_pe(&mut rib, I1, PE1, vec![nlri(RD1, P, 1000)]);
    allocate(&mut rib, 100_000);
    let p = settle(&mut rib);
    assert!(p.partial);
    assert_eq!(p.next_hops[0].label, 100_000);
    assert_eq!(sent(&mut rx[1]), [own(P, 100_000)]);
    rib.end_of_rib(addr(I1), AddressFamily::Vpnv4Unicast);
    assert!(!settle(&mut rib).partial);
    assert_eq!(sent(&mut rx[1]), [], "nothing is sent twice");
}

/// The cases `nos-ribd` runs too: both must give the same answer.
#[test]
fn vpn_next_hops_are_feasible_as_nos_ribd_resolves_them() {
    for c in nos_test_support::VPN_NEXT_HOPS {
        let mut rib = new_rib(65000);
        rib.set_peer_asn(addr(SRC), 65001);
        let fams = HashSet::from([
            AddressFamily::Ipv4Unicast,
            AddressFamily::Ipv6Unicast,
            AddressFamily::Ipv4LabeledUnicast,
            AddressFamily::Ipv6LabeledUnicast,
            AddressFamily::Vpnv4Unicast,
        ]);
        let _rx = reg(&mut rib, SRC, false, false, fams);
        let mut igp: HashMap<IpNet, u32> = c.igp.iter().map(|p| (prefix(p), 1)).collect();
        // The PE's own next hop of an SRv6 path is not in the IGP.
        igp.insert(prefix("192.0.2.0/24"), 1);
        rib.set_igp(igp);
        // The VPN route first: what makes its next hop resolve comes later.
        let nh = if c.sid { "198.18.0.1" } else { c.address };
        let mut u = reach(nh, vec![65001], vec![nlri(RD1, "10.99.0.0/24", 1000)]);
        if c.sid {
            let sid = nos_proto::Srv6Sid {
                sid: c.address.parse().unwrap(),
                block_len: 32,
                node_len: 16,
                function_len: 16,
                argument_len: 0,
                behavior: 64,
            };
            u.attributes.as_mut().unwrap().unknown = vec![crate::vpn::srv6::encode(&sid)].into();
        }
        feed(&mut rib, SRC, false, &u);
        rib.set_vpn_vrfs(vrfs());
        let _ = rib.vpn_import_drain();
        for (p, nh, label) in c.bgp {
            let u = if let Some(l) = label {
                super::labeled::reach(nh, *l, p)
            } else if p.contains(':') {
                let mut u = super::labeled::reach(nh, 0, p);
                u.mp_reach[0].safi = 1;
                u.mp_reach[0].labeled.clear();
                u.mp_reach[0].nlri = vec![prefix(p)];
                u
            } else {
                ebgp_update(vec![p], vec![65001], nh)
            };
            feed(&mut rib, SRC, false, &u);
        }
        let r = rib.vpn_routes(AddressFamily::Vpnv4Unicast)[0].2.clone();
        assert_eq!(rib.vpn_path_feasible(&r), c.resolves, "{}", c.name);
        // The import follows without another event of the VPN route.
        let (_, imports) = rib.vpn_import_snapshot();
        let n = imports.unwrap().values().filter(|i| !i.is_empty()).count();
        assert_eq!(n > 0, c.resolves, "{}", c.name);
        if c.resolves && !c.bgp.is_empty() {
            let d = rib.vpn_import_drain().unwrap().drained;
            assert_eq!(d.entries.len(), 1, "{}", c.name);
        }
    }
}

/// Option b behind option c: a binding's next hop known by labeled unicast.
#[test]
fn a_binding_follows_the_labeled_route_of_its_next_hop() {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(SRC), 65001);
    let fams = HashSet::from([
        AddressFamily::Ipv4LabeledUnicast,
        AddressFamily::Vpnv4Unicast,
    ]);
    let _src = reg(&mut rib, SRC, false, false, fams);
    rib.set_peer_vpn_next_hop_self(addr(I1), true);
    let mut rx = reg(&mut rib, I1, true, false, afs());
    rib.set_igp(HashMap::from([(prefix("10.0.0.0/24"), 1)]));
    let u = reach("10.254.0.1", vec![65001], vec![nlri(RD1, P, 1000)]);
    feed(&mut rib, SRC, false, &u);
    assert_eq!(rib.take_label_requests(), [], "unreachable: none asked");
    let lu = super::labeled::reach(SRC, 3001, "10.254.0.1/32");
    feed(&mut rib, SRC, false, &lu);
    allocate(&mut rib, 100_000);
    settle(&mut rib);
    assert_eq!(sent(&mut rx), [own(P, 100_000)]);
    let gone = super::labeled::unreach("10.254.0.1/32");
    feed(&mut rib, SRC, false, &gone);
    assert_eq!(
        vpns(&mut rx),
        [OutboundUpdate::WithdrawVpn(key(RD1, P), None)]
    );
}

/// #2072 timing: 500,000 VPN routes over 10,000 bindings, one next hop of 100
/// moves. Run with `--ignored --nocapture`, in release.
#[test]
#[ignore = "timing, not correctness"]
fn timing_one_next_hop_moves() {
    let (mut rib, _rx) = border();
    let (tx, mut rx) = outbox_channel(addr(EBGP), 1_000_000);
    rib.peer_established(
        addr(EBGP),
        false,
        Some(addr(OWN)),
        afs(),
        true,
        None,
        false,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx,
    );
    let mut n = 0u32;
    for pe in 0..100u32 {
        for vrf in 0..100u32 {
            let batch = (0..50)
                .map(|_| {
                    n += 1;
                    let p = std::net::Ipv4Addr::from(0x1400_0000 + n * 256);
                    nlri(RD1, &format!("{p}/24"), 1000 + vrf)
                })
                .collect();
            from_pe(&mut rib, I1, &format!("10.200.0.{pe}"), batch);
        }
    }
    allocate(&mut rib, 100_000);
    let t = Instant::now();
    settle(&mut rib);
    println!("first answer, {n} routes out: {:?}", t.elapsed());
    assert_eq!(advs(&mut rx).len(), n as usize);
    let mut igp: HashMap<IpNet, u32> = (1..100)
        .map(|pe| (prefix(&format!("10.200.0.{pe}/32")), 1))
        .collect();
    igp.insert(prefix("10.0.0.0/24"), 1);
    let t = Instant::now();
    rib.set_igp(igp);
    println!("one next hop of 100 lost: {:?}", t.elapsed());
    assert_eq!(vpns(&mut rx).len(), 5000);
    let t = Instant::now();
    let p = push(&mut rib);
    println!(
        "push of {} entries built: {:?}",
        p.next_hops.len(),
        t.elapsed()
    );
}
