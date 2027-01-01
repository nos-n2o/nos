//! #2072: the ILM entries and label guards of `nos-bgpd` over the routes
//! (`Rib::set_bgp_mpls`), and VPN next hops through labeled unicast.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use nos_proto::{IlmRoute, IpNet, LabelGuard, NextHop, NextHopQuery, VpnAttrs};

use super::{IgpOwner, Rib, RibEntry, RouteSource};
use crate::driver::GuardLink;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn hop(gw: &str, labels: &[u32]) -> NextHop {
    NextHop {
        gateway: ip(gw),
        interface_id: None,
        labels: labels.to_vec(),
        weight: None,
    }
}
fn entry(prefix: &str, hops: Vec<NextHop>, source: RouteSource) -> RibEntry {
    RibEntry {
        prefix: prefix.parse().unwrap(),
        next_hops: hops,
        source,
        backup: None,
        backup_interface_id: None,
        backup_tunnel: false,
        backup_labels: Vec::new(),
        via: Vec::new(),
        colors: BTreeMap::new(),
        distance: None,
        tag: None,
        interfaces: BTreeMap::new(),
        class: None,
    }
}
fn ilm(label: u32, gw: &str, labels: &[u32]) -> IlmRoute {
    IlmRoute {
        label,
        hops: vec![hop(gw, labels)],
        sid: None,
    }
}
fn igp(rib: &mut Rib, prefix: &str, hops: Vec<NextHop>) {
    let e = entry(prefix, hops, RouteSource::Ospf);
    rib.upsert_igp_and_diff(&IgpOwner::new(false, "o1"), e, 10);
    let _ = rib.reresolve();
}

/// `10.0.1.0/24` connected, the PE `10.255.0.1` over the SR label 16001, the
/// far border router `10.255.0.9` over 16009.
fn table() -> Rib {
    let mut rib = Rib::new();
    let c = entry(
        "10.0.1.0/24",
        vec![hop("10.0.1.1", &[])],
        RouteSource::Connected,
    );
    rib.replace_source(RouteSource::Connected, [c]);
    igp(&mut rib, "10.255.0.1/32", vec![hop("10.0.1.2", &[16001])]);
    igp(&mut rib, "10.255.0.9/32", vec![hop("10.0.1.2", &[16009])]);
    rib
}
fn push(rib: &mut Rib, prefixes: Vec<IlmRoute>, next_hops: Vec<IlmRoute>) {
    let _ = rib.set_bgp_mpls("r1".into(), prefixes, next_hops, vec![], false);
}

#[test]
fn an_entry_takes_the_transport_labels_above_its_own() {
    let mut rib = table();
    push(
        &mut rib,
        vec![
            ilm(100_000, "10.255.0.1", &[]),
            ilm(100_001, "10.0.1.9", &[77]),
        ],
        vec![
            ilm(100_002, "10.255.0.1", &[1000]),
            ilm(100_003, "192.0.2.1", &[1000]),
            // A label the kernel refuses costs only its own entry.
            ilm(100_004, "10.255.0.1", &[7]),
        ],
    );
    assert_eq!(
        rib.ilm_routes(),
        [
            ilm(100_000, "10.0.1.2", &[16001]),
            ilm(100_001, "10.0.1.9", &[77]),
            ilm(100_002, "10.0.1.2", &[16001, 1000]),
        ]
    );
    assert_eq!(rib.bgp_mpls_failed(), [100_003, 100_004]);
    assert!(rib.take_ilm_moved());
    assert!(!rib.take_ilm_moved());

    // Another prefix's route moves nothing here.
    igp(&mut rib, "10.77.0.0/24", vec![hop("10.0.1.2", &[])]);
    assert!(!rib.take_ilm_moved());
    // The path to the PE moves, then the route to the lost next hop comes.
    igp(&mut rib, "10.255.0.1/32", vec![hop("10.0.1.3", &[16001])]);
    assert!(rib.take_ilm_moved());
    assert_eq!(
        rib.ilm_routes()[2],
        ilm(100_002, "10.0.1.3", &[16001, 1000])
    );
    igp(&mut rib, "192.0.2.0/24", vec![hop("10.0.1.2", &[])]);
    assert_eq!(rib.bgp_mpls_failed(), [100_004]);
    assert_eq!(rib.ilm_routes()[3], ilm(100_003, "10.0.1.2", &[1000]));

    // Unresolved again: the entry goes.
    rib.remove_igp_and_diff(
        &IgpOwner::new(false, "o1"),
        &"192.0.2.0/24".parse().unwrap(),
    );
    let _ = rib.reresolve();
    assert_eq!(rib.ilm_routes().len(), 3);

    // The instance leaves the configuration.
    let keep = HashSet::from([IgpOwner::new(false, "o1")]);
    rib.retain_igp_owners(&keep);
    assert_eq!(rib.ilm_routes(), []);
    assert_eq!(rib.label_guards(), None);
}

/// A restarted `nos-bgpd` pushes a partial set: labels are added or updated,
/// none goes before the full one.
#[test]
fn a_partial_set_adds_and_updates_and_removes_nothing() {
    let mut rib = table();
    let guard = |peer: &str, labels: &[u32]| LabelGuard {
        peer: ip(peer),
        interface_id: None,
        labels: labels.to_vec(),
    };
    let labels = |rib: &Rib| -> Vec<u32> { rib.ilm_routes().iter().map(|r| r.label).collect() };
    let _ = rib.set_bgp_mpls(
        "r1".into(),
        vec![ilm(100_000, "10.0.1.9", &[70])],
        vec![ilm(100_001, "10.0.1.9", &[71])],
        vec![guard("10.0.1.9", &[100_000]), guard("10.0.1.8", &[100_001])],
        false,
    );
    assert!(!rib.guards_add_only());
    let _ = rib.set_bgp_mpls(
        "r1".into(),
        vec![ilm(100_000, "10.0.1.9", &[80])],
        vec![ilm(100_002, "10.0.1.9", &[72])],
        vec![guard("10.0.1.9", &[100_002])],
        true,
    );
    assert!(rib.guards_add_only());
    assert_eq!(labels(&rib), [100_000, 100_001, 100_002]);
    assert_eq!(rib.ilm_routes()[0], ilm(100_000, "10.0.1.9", &[80]));
    assert_eq!(
        rib.label_guards().unwrap(),
        BTreeMap::from([
            (GuardLink::Peer(ip("10.0.1.8")), BTreeSet::from([100_001])),
            (
                GuardLink::Peer(ip("10.0.1.9")),
                BTreeSet::from([100_000, 100_002])
            ),
        ])
    );
    let full = vec![ilm(100_002, "10.0.1.9", &[72])];
    let _ = rib.set_bgp_mpls("r1".into(), vec![], full, vec![], false);
    assert_eq!(labels(&rib), [100_002]);
    assert!(rib.label_guards().unwrap().is_empty());
}

fn query(rib: &Rib, address: &str, vpn: bool) -> Option<Vec<NextHop>> {
    rib.resolve(&NextHopQuery {
        address: ip(address),
        vpn,
        ..NextHopQuery::from(ip(address))
    })
    .map(|r| r.hops)
}

/// RFC 4364 section 10 c: the remote PE is only known by labeled unicast.
#[test]
fn a_vpn_next_hop_resolves_through_a_labeled_bgp_route() {
    let mut rib = table();
    let pe = "10.254.0.1";
    assert_eq!(query(&rib, pe, true), None);
    let lu = |label: &[u32]| {
        entry(
            "10.254.0.1/32",
            vec![hop("10.255.0.9", label)],
            RouteSource::Bgp,
        )
    };
    // A BGP route without a label is no way for a labelled packet.
    rib.upsert(lu(&[]));
    assert_eq!(query(&rib, pe, true), None);
    rib.upsert(lu(&[100_050]));
    assert_eq!(
        query(&rib, pe, true).unwrap(),
        [hop("10.0.1.2", &[16009, 100_050])]
    );
    assert_eq!(query(&rib, pe, false), None, "only for a vpn next hop");

    // A label binding of that next hop pushes all three; one of a labeled
    // prefix follows the normal rule.
    push(
        &mut rib,
        vec![ilm(100_000, pe, &[5000])],
        vec![ilm(100_001, pe, &[1000])],
    );
    assert_eq!(
        rib.ilm_routes(),
        [ilm(100_001, "10.0.1.2", &[16009, 100_050, 1000])]
    );
    assert_eq!(rib.bgp_mpls_failed(), [100_000]);

    // A default route is a shorter match than the labeled host route.
    igp(&mut rib, "0.0.0.0/0", vec![hop("10.0.1.7", &[])]);
    assert_eq!(
        query(&rib, pe, true).unwrap(),
        [hop("10.0.1.2", &[16009, 100_050])]
    );
    assert_eq!(query(&rib, pe, false).unwrap(), [hop("10.0.1.7", &[])]);
    // The border router is gone: the labeled route has no path itself.
    rib.remove_igp_and_diff(
        &IgpOwner::new(false, "o1"),
        &"10.255.0.9/32".parse().unwrap(),
    );
    rib.remove_igp_and_diff(&IgpOwner::new(false, "o1"), &"0.0.0.0/0".parse().unwrap());
    let _ = rib.reresolve();
    assert_eq!(query(&rib, pe, true), None);
    assert_eq!(rib.ilm_routes(), []);
    // An IGP route of the same length wins by its distance (iBGP is 200).
    igp(&mut rib, "10.254.0.1/32", vec![hop("10.0.1.4", &[16100])]);
    igp(&mut rib, "10.255.0.9/32", vec![hop("10.0.1.2", &[16009])]);
    let mut ibgp = lu(&[100_050]);
    ibgp.class = Some(super::RouteClass::Ibgp);
    rib.upsert(ibgp);
    assert_eq!(query(&rib, pe, true).unwrap(), [hop("10.0.1.4", &[16100])]);
}

/// An `SRv6` SID crosses the AS border unchanged (option C): the locator may
/// be an ordinary BGP IPv6 route.
#[test]
fn a_sid_resolves_through_an_unlabeled_bgp_route() {
    let mut rib = Rib::new();
    let c = entry(
        "2001:db8:1::/64",
        vec![hop("2001:db8:1::1", &[])],
        RouteSource::Connected,
    );
    rib.replace_source(RouteSource::Connected, [c]);
    let sid: std::net::Ipv6Addr = "fc00:0:9:e064::".parse().unwrap();
    let ask = |rib: &Rib, vpn| {
        rib.resolve(&NextHopQuery {
            srv6_sid: Some(sid),
            vpn,
            ..NextHopQuery::from(IpAddr::from(sid))
        })
        .map(|r| r.hops)
    };
    let route = |l: &[u32]| {
        let hops = vec![hop("2001:db8:1::2", l)];
        entry("fc00:0:9::/48", hops, RouteSource::Bgp)
    };
    rib.upsert(route(&[100_000]));
    assert_eq!(ask(&rib, true), None, "the label would be lost");
    rib.upsert(route(&[]));
    assert_eq!(
        ask(&rib, true).unwrap(),
        [NextHop::srv6(ip("2001:db8:1::2"), None, sid)]
    );
    assert_eq!(ask(&rib, false), None);
}

#[test]
fn guards_are_per_link_and_survive_a_link_down() {
    let mut rib = table();
    assert_eq!(rib.label_guards(), None, "nothing pushed yet");
    let guard = |peer: &str, interface_id, labels: &[u32]| LabelGuard {
        peer: ip(peer),
        interface_id,
        labels: labels.to_vec(),
    };
    let guards = vec![
        guard("10.0.1.9", None, &[100_000]),
        // Two link-local peers on one link: the union.
        guard("fe80::1", Some(7), &[100_001]),
        guard("fe80::2", Some(7), &[100_002]),
        // Multihop (behind an OSPF route), and one no route reaches.
        guard("10.255.0.9", None, &[100_003]),
        guard("192.0.2.1", None, &[100_004]),
    ];
    let _ = rib.set_bgp_mpls("r1".into(), vec![], vec![], guards.clone(), false);
    let want = BTreeMap::from([
        (GuardLink::Peer(ip("10.0.1.9")), BTreeSet::from([100_000])),
        (GuardLink::Ifindex(7), BTreeSet::from([100_001, 100_002])),
    ]);
    assert_eq!(rib.label_guards().as_ref(), Some(&want));
    assert_eq!(rib.unguarded(&[]), [ip("192.0.2.1")]);
    assert_eq!(
        rib.unguarded(&[GuardLink::Ifindex(7)]),
        [ip("fe80::1"), ip("fe80::2"), ip("192.0.2.1")]
    );
    // The link goes down, also over a new push: still guarded.
    rib.replace_source(RouteSource::Connected, []);
    assert_eq!(rib.label_guards().as_ref(), Some(&want));
    let _ = rib.set_bgp_mpls("r1".into(), vec![], vec![], guards, false);
    assert_eq!(rib.label_guards().as_ref(), Some(&want));
    // The peer is not one of ours any more.
    let _ = rib.set_bgp_mpls("r1".into(), vec![], vec![], vec![], false);
    assert_eq!(rib.label_guards(), Some(BTreeMap::new()));
}

/// A restarted `nos-ribd` has no memory of the link: the connected prefix that
/// is down names the peer, not the default route that covers it.
#[test]
fn a_peer_behind_a_down_link_is_guarded_after_a_restart() {
    let guard = LabelGuard {
        peer: ip("10.0.1.9"),
        interface_id: None,
        labels: vec![100_000],
    };
    let link = GuardLink::Peer(guard.peer);
    let mut rib = Rib::new();
    let _ = rib.set_bgp_mpls("r1".into(), vec![], vec![], vec![guard], false);
    igp(&mut rib, "0.0.0.0/0", vec![hop("10.0.2.2", &[])]);
    assert!(rib.guards_add_only(), "no connected prefix is known yet");
    assert_eq!(rib.unguarded(&[]), [ip("10.0.1.9")]);
    rib.replace_source(RouteSource::Connected, []);
    rib.connected_down.insert("10.0.1.0/24".parse().unwrap());
    assert!(!rib.guards_add_only());
    let guards = rib.label_guards().unwrap();
    assert_eq!(guards.keys().collect::<Vec<_>>(), [&link]);
    assert!(rib.guard_link_down(&link));
    assert!(!rib.guard_link_down(&GuardLink::Ifindex(7)));
    assert_eq!(rib.unguarded(&[link]), [ip("10.0.1.9")]);
}

/// Option C: only a labeled BGP route covers the multihop peer, and it has no
/// link to guard.
#[test]
fn a_multihop_peer_behind_a_bgp_route_needs_no_guard() {
    let mut rib = table();
    let guard = LabelGuard {
        peer: ip("198.51.100.9"),
        interface_id: None,
        labels: vec![3001],
    };
    let _ = rib.set_bgp_mpls("r1".into(), vec![], vec![], vec![guard], false);
    assert_eq!(rib.unguarded(&[]), [ip("198.51.100.9")], "no route at all");
    rib.upsert(entry(
        "198.51.100.9/32",
        vec![hop("10.255.0.9", &[77])],
        RouteSource::Bgp,
    ));
    assert_eq!(rib.unguarded(&[]), [] as [IpAddr; 0]);
    assert!(rib.label_guards().unwrap().is_empty());
}

/// `fe80::1` on another link is not the same neighbour.
#[test]
fn a_partial_push_keeps_link_local_guards_apart() {
    let mut rib = table();
    let mut push = |ifindex, label, partial| {
        let guard = LabelGuard {
            peer: ip("fe80::1"),
            interface_id: Some(ifindex),
            labels: vec![label],
        };
        let _ = rib.set_bgp_mpls("r1".into(), vec![], vec![], vec![guard], partial);
    };
    push(7, 100_000, false);
    push(8, 100_001, true);
    assert_eq!(
        rib.label_guards().unwrap(),
        BTreeMap::from([
            (GuardLink::Ifindex(7), BTreeSet::from([100_000])),
            (GuardLink::Ifindex(8), BTreeSet::from([100_001])),
        ])
    );
    assert_eq!(rib.unguarded(&[GuardLink::Ifindex(7)]), [] as [IpAddr; 0]);
    assert_eq!(rib.unguarded(&[GuardLink::Ifindex(8)]), [ip("fe80::1")]);
}

#[test]
fn every_vpn_candidate_is_offered_with_its_attributes() {
    let mut rib = Rib::new();
    let (a, b): (IpNet, IpNet) = (
        "10.1.0.0/24".parse().unwrap(),
        "10.2.0.0/24".parse().unwrap(),
    );
    let vpn = |p: &str| entry(p, vec![hop("10.0.1.2", &[1000])], RouteSource::Vpn);
    rib.upsert(vpn("10.1.0.0/24"));
    // The CE's own route wins in the kernel; the VPN one is offered still.
    rib.upsert(entry(
        "10.1.0.0/24",
        vec![hop("10.3.0.2", &[])],
        RouteSource::Bgp,
    ));
    rib.upsert(vpn("10.2.0.0/24"));
    rib.upsert(entry("10.4.0.0/24", vec![], RouteSource::Vpn));
    let attrs = Box::new(VpnAttrs {
        as_path: vec![(2, vec![65010])],
        ..VpnAttrs::default()
    });
    rib.vpn_attrs.insert(a, attrs.clone());
    assert!(rib.vpn_redistributable().is_empty(), "no rule");
    rib.vpn_redistribute = true;
    let mut got = rib.vpn_redistributable();
    got.sort_by_key(|r| r.prefix);
    let got: Vec<_> = got.into_iter().map(|r| (r.prefix, r.attrs)).collect();
    assert_eq!(got, [(a, Some(attrs)), (b, Some(Box::default()))]);
}

/// The cases `nos-bgpd` runs too: both must give the same answer.
#[test]
fn vpn_next_hops_resolve_as_nos_bgpd_decides() {
    for c in nos_test_support::VPN_NEXT_HOPS {
        let mut rib = Rib::new();
        for p in c.igp {
            igp(&mut rib, p, vec![hop("10.0.1.2", &[])]);
        }
        for (p, nh, label) in c.bgp {
            let labels: Vec<u32> = label.filter(|l| *l != 3).into_iter().collect();
            rib.upsert(entry(p, vec![hop(nh, &labels)], RouteSource::Bgp));
        }
        let q = NextHopQuery {
            vpn: true,
            srv6_sid: c.sid.then(|| c.address.parse().unwrap()),
            ..NextHopQuery::from(ip(c.address))
        };
        assert_eq!(rib.resolve(&q).is_some(), c.resolves, "{}", c.name);
    }
}
