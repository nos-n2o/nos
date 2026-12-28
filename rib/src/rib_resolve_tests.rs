//! #2071: BGP next-hop resolution through the covering route
//! (`Rib::kernel_entry`, `Rib::resolution_changes`).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use nos_proto::{IpNet, NextHop};

use super::{IgpOwner, Rib, RibEntry, RouteSource};

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn hop(gw: &str, ifindex: Option<u32>, labels: &[u32], weight: Option<u32>) -> NextHop {
    NextHop {
        gateway: ip(gw),
        interface_id: ifindex,
        labels: labels.to_vec(),
        weight,
    }
}
fn entry(prefix: &str, hops: Vec<NextHop>, source: RouteSource) -> RibEntry {
    RibEntry {
        prefix: net(prefix),
        next_hops: hops,
        source,
        backup: None,
        backup_interface_id: None,
        backup_tunnel: false,
        backup_labels: Vec::new(),
        via: Vec::new(),
        colors: std::collections::BTreeMap::new(),
        distance: None,
        tag: None,
        interfaces: BTreeMap::new(),
        class: None,
    }
}
fn bgp(prefix: &str, gws: &[&str]) -> RibEntry {
    entry(
        prefix,
        gws.iter().map(|g| hop(g, None, &[], None)).collect(),
        RouteSource::Bgp,
    )
}

/// router-a: a connected /24, an OSPF route to the remote loopback over two
/// neighbours (ECMP, the second with an SR label).
fn igp() -> Rib {
    let mut rib = Rib::new();
    rib.insert(entry(
        "10.50.0.0/24",
        vec![hop("10.50.0.2", None, &[], None)],
        RouteSource::Connected,
    ));
    let owner = IgpOwner::new(false, "o1");
    rib.upsert_igp_and_diff(
        &owner,
        entry(
            "203.0.113.80/32",
            vec![
                hop("10.50.0.3", Some(2), &[], None),
                hop("10.50.0.4", Some(3), &[16080], None),
            ],
            RouteSource::Ospf,
        ),
        10,
    );
    rib
}

#[test]
fn a_loopback_next_hop_resolves_through_its_ecmp_cover() {
    let rib = igp();
    let k = rib
        .kernel_entry(&bgp("198.51.100.0/24", &["203.0.113.80"]))
        .unwrap();
    assert_eq!(
        k.next_hops,
        vec![
            hop("10.50.0.3", Some(2), &[], None),
            hop("10.50.0.4", Some(3), &[16080], None)
        ]
    );
    assert_eq!(k.via, vec![(ip("203.0.113.80"), vec![])]);
    // The raw entry stays as it is (`show route`, redistribution).
    assert!(rib.best_route(&net("198.51.100.0/24")).is_none());
}

#[test]
fn on_link_hops_are_kept_as_they_are() {
    let rib = igp();
    // A connected cover, a pinned or link-local gateway, an own interface.
    let mut e = bgp("198.51.100.0/24", &["10.50.0.9", "fe80::1"]);
    e.next_hops.push(hop("192.0.2.1", Some(7), &[], None));
    e.next_hops.push(hop("192.0.2.2", None, &[], None));
    e.interfaces.insert(ip("192.0.2.2"), "eth1".into());
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(k.next_hops, e.next_hops);
    assert!(k.via.is_empty(), "nothing resolved: the old path");
}

#[test]
fn labels_stack_cover_first_and_weights_follow_the_bgp_hop() {
    let rib = igp();
    let mut e = bgp("198.51.100.0/24", &["203.0.113.80"]);
    e.next_hops[0].labels = vec![3001];
    e.next_hops[0].weight = Some(5);
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(
        k.next_hops,
        vec![
            hop("10.50.0.3", Some(2), &[3001], Some(5)),
            hop("10.50.0.4", Some(3), &[16080, 3001], Some(5))
        ]
    );
}

/// #2063 item F (6PE, RFC 4798): an IPv6 labeled route whose next hop is an
/// IPv4 loopback resolves through the IPv4 IGP like an IPv4 one: the IGP
/// gateways (IPv4) with the stack `[IGP labels, BGP label]`, which the driver
/// writes as an IPv4-mapped `RTA_GATEWAY` with `encap mpls`.
#[test]
fn an_ipv6_labeled_route_over_an_ipv4_next_hop_resolves_through_the_ipv4_igp() {
    let rib = igp();
    let mut e = bgp("2001:db8:100::/48", &["203.0.113.80"]);
    e.next_hops[0].labels = vec![3002];
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(
        k.next_hops,
        vec![
            hop("10.50.0.3", Some(2), &[3002], None),
            hop("10.50.0.4", Some(3), &[16080, 3002], None)
        ]
    );
    assert!(k.next_hops.iter().all(|h| h.gateway.is_ipv4()));
    assert_eq!(k.via, vec![(ip("203.0.113.80"), vec![])]);
    // Without a label the hops are the same IPv4 gateways: the driver, not the
    // resolution, keeps such a route out of the kernel (#623).
    let plain = rib
        .kernel_entry(&bgp("2001:db8:101::/48", &["203.0.113.80"]))
        .unwrap();
    assert!(plain
        .next_hops
        .iter()
        .all(|h| h.labels.is_empty() || h.labels == [16080]));
}

#[test]
fn multipath_hops_over_one_cover_merge_and_sum_their_weights() {
    let mut rib = igp();
    rib.insert(entry(
        "203.0.113.81/32",
        vec![hop("10.50.0.3", Some(2), &[], None)],
        RouteSource::Static,
    ));
    let mut e = bgp("198.51.100.0/24", &["203.0.113.80", "203.0.113.81"]);
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(k.next_hops.len(), 2, "{:?}", k.next_hops);
    assert_eq!(k.next_hops[0].weight, None, "equal cost stays unweighted");
    assert_eq!(
        k.via,
        vec![(ip("203.0.113.80"), vec![]), (ip("203.0.113.81"), vec![])]
    );
    e.next_hops[0].weight = Some(2);
    e.next_hops[1].weight = Some(3);
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(k.next_hops[0], hop("10.50.0.3", Some(2), &[], Some(5)));
}

#[test]
fn an_unresolved_winner_is_withheld_from_the_kernel_only() {
    let mut rib = igp();
    let p = net("198.51.100.0/24");
    rib.upsert_and_diff(bgp("198.51.100.0/24", &["192.0.2.99"]));
    assert!(rib.best_route(&p).is_some(), "still the winner");
    assert!(!rib.best_routes_for_kernel().contains_key(&p));
    let mut d = HashMap::from([(p, rib.best_route(&p).cloned())]);
    rib.filter_kernel_deltas(&mut d);
    assert_eq!(d[&p], None, "a delta becomes a removal");
    // A blackhole cover is no cover either (RFC 4271 section 9.1.2).
    rib.insert(entry("192.0.2.0/24", vec![], RouteSource::Static));
    assert!(rib
        .kernel_entry(&bgp("10.9.0.0/16", &["192.0.2.99"]))
        .is_none());
}

#[test]
fn bgp_never_resolves_through_bgp_but_does_through_a_default() {
    let mut rib = Rib::new();
    rib.insert(bgp("192.0.2.0/24", &["10.0.0.1"]));
    assert!(rib
        .kernel_entry(&bgp("10.9.0.0/16", &["192.0.2.9"]))
        .is_none());
    rib.insert(entry(
        "0.0.0.0/0",
        vec![hop("10.50.0.1", None, &[], None)],
        RouteSource::Static,
    ));
    let k = rib
        .kernel_entry(&bgp("10.9.0.0/16", &["192.0.2.9"]))
        .unwrap();
    assert_eq!(k.next_hops[0].gateway, ip("10.50.0.1"), "owner Q2");
}

#[test]
fn an_ipv4_route_over_an_ipv6_next_hop_resolves_in_the_ipv6_igp() {
    let mut rib = Rib::new();
    rib.upsert_igp_and_diff(
        &IgpOwner::new(true, "o3"),
        entry(
            "2001:db8::80/128",
            vec![hop("fe80::3", Some(4), &[], None)],
            RouteSource::Ospf,
        ),
        10,
    );
    let k = rib
        .kernel_entry(&bgp("198.51.100.0/24", &["2001:db8::80"]))
        .unwrap();
    assert_eq!(k.next_hops, vec![hop("fe80::3", Some(4), &[], None)]);
}

#[test]
fn a_backup_resolves_like_its_primary_and_goes_when_it_does_not() {
    let rib = igp();
    let mut e = bgp("198.51.100.0/24", &["10.50.0.9"]);
    e.backup = Some(ip("203.0.113.80"));
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(k.backup, Some(ip("10.50.0.3")));
    assert_eq!(k.backup_interface_id, Some(2));
    e.backup = Some(ip("192.0.2.99"));
    assert_eq!(rib.kernel_entry(&e).unwrap().backup, None);
}

#[test]
fn a_pinned_static_cover_keeps_its_pin() {
    let mut rib = Rib::new();
    let mut cover = entry(
        "192.0.2.0/24",
        vec![hop("10.50.0.3", None, &[], None)],
        RouteSource::Static,
    );
    cover.interfaces.insert(ip("10.50.0.3"), "eth0".into());
    rib.insert(cover);
    let k = rib
        .kernel_entry(&bgp("10.9.0.0/16", &["192.0.2.9"]))
        .unwrap();
    assert_eq!(
        k.interfaces.get(&ip("10.50.0.3")).map(String::as_str),
        Some("eth0")
    );
}

/// `nos-bgpd` judges feasibility by `igp_costs` (longest prefix), `nos-ribd`
/// installs by `kernel_entry`: both say "resolvable" for the same next hops.
#[test]
fn feasibility_and_resolution_agree() {
    let mut rib = igp();
    rib.insert(entry("192.0.2.0/24", vec![], RouteSource::Static));
    rib.insert(bgp("198.18.0.0/15", &["10.50.0.3"]));
    rib.insert(entry(
        "100.64.0.0/10",
        vec![hop("10.50.0.3", None, &[], None)],
        RouteSource::Static,
    ));
    let costs = rib.igp_costs();
    for gw in [
        "203.0.113.80",
        "203.0.113.81",
        "10.50.0.7",
        "192.0.2.5",
        "198.18.0.1",
        "100.64.1.1",
        "8.8.8.8",
    ] {
        let a = ip(gw);
        let covered = costs.iter().any(|(n, _)| n.contains(&a));
        let resolved = rib.kernel_entry(&bgp("10.9.0.0/16", &[gw])).is_some();
        assert_eq!(covered, resolved, "{gw}");
    }
}

/// The cost rule: one IGP change visits only the prefixes behind the
/// gateway it moved; an unrelated one visits none.
#[test]
fn an_igp_change_touches_only_the_prefixes_of_the_moved_gateway() {
    const N: u32 = 100_000;
    let mut rib = Rib::new();
    rib.insert(entry(
        "10.50.0.0/24",
        vec![hop("10.50.0.2", None, &[], None)],
        RouteSource::Connected,
    ));
    let owner = IgpOwner::new(false, "o1");
    for g in 1..=3 {
        rib.upsert_igp_and_diff(
            &owner,
            entry(
                &format!("203.0.113.{g}/32"),
                vec![hop("10.50.0.3", None, &[], None)],
                RouteSource::Ospf,
            ),
            10,
        );
    }
    for i in 0..N {
        let prefix = IpNet::new(IpAddr::from((0x0b00_0000 + i).to_be_bytes()), 32)
            .unwrap()
            .to_string();
        let g = format!("203.0.113.{}", 1 + i % 3);
        rib.upsert_and_diff(bgp(&prefix, &[&g]));
    }
    assert!(rib.reresolve().is_empty(), "nothing moved");
    // An IGP route covering no gateway.
    rib.upsert_igp_and_diff(
        &owner,
        entry(
            "198.51.100.0/24",
            vec![hop("10.50.0.3", None, &[], None)],
            RouteSource::Ospf,
        ),
        10,
    );
    assert!(rib.resolution_changes().is_empty());
    // Gateway 2 moves to another neighbour.
    rib.upsert_igp_and_diff(
        &owner,
        entry(
            "203.0.113.2/32",
            vec![hop("10.50.0.4", None, &[], None)],
            RouteSource::Ospf,
        ),
        10,
    );
    let changes = rib.resolution_changes();
    assert_eq!(changes.len(), (N / 3) as usize);
    for (p, e) in &changes {
        let e = e.as_ref().unwrap();
        assert_eq!(e.prefix, *p);
        assert_eq!(e.next_hops[0].gateway, ip("203.0.113.2"));
    }
    assert!(rib.resolution_changes().is_empty(), "the cache follows");
}

/// Q8: a labeled hop over a cover without labels is installed with the
/// BGP label alone (no refusal).
#[test]
fn a_labeled_hop_over_an_unlabelled_cover_keeps_its_label_alone() {
    let mut rib = Rib::new();
    rib.insert(entry(
        "10.22.0.9/32",
        vec![hop("10.50.0.3", None, &[], None)],
        RouteSource::Static,
    ));
    let mut e = bgp("10.23.0.0/24", &["10.22.0.9"]);
    e.next_hops[0].labels = vec![3003];
    rib.upsert_and_diff(e.clone());
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(k.next_hops, vec![hop("10.50.0.3", None, &[3003], None)]);
    // The gateway's index entries go with its last prefix.
    rib.remove(&net("10.23.0.0/24"), RouteSource::Bgp);
    assert!(rib.gw_index.is_empty() && rib.gw_cover.is_empty() && rib.gw_labeled.is_empty());
}

/// A `Full` rebuilds the index: the old gateways are forgotten.
#[test]
fn a_bgp_full_rebuilds_the_gateway_index() {
    let mut rib = igp();
    rib.upsert_and_diff(bgp("10.1.0.0/16", &["203.0.113.80"]));
    rib.replace_source(RouteSource::Bgp, [bgp("10.2.0.0/16", &["10.50.0.9"])]);
    assert_eq!(
        rib.gw_index.keys().collect::<Vec<_>>(),
        vec![&(ip("10.50.0.9"), vec![])]
    );
}

/// 1,000,000 prefixes over 8 gateways: one IGP path change, end to end in
/// `Rib` (the PR records the number). `cargo test -p nos-rib --release --
/// --ignored one_million`.
#[test]
#[ignore = "timing, run by hand"]
fn one_million_prefixes_one_path_change() {
    let mut rib = Rib::new();
    let owner = IgpOwner::new(false, "o1");
    for g in 1..=8u8 {
        rib.upsert_igp_and_diff(
            &owner,
            entry(
                &format!("203.0.113.{g}/32"),
                vec![hop("10.50.0.3", None, &[], None)],
                RouteSource::Ospf,
            ),
            10,
        );
    }
    let t = std::time::Instant::now();
    rib.replace_source(
        RouteSource::Bgp,
        (0..1_000_000u32).map(|i| {
            let p = IpNet::new(IpAddr::from(i.wrapping_add(0x0b00_0000).to_be_bytes()), 32)
                .unwrap()
                .to_string();
            bgp(&p, &[&format!("203.0.113.{}", 1 + i % 8)])
        }),
    );
    let load = t.elapsed();
    let t = std::time::Instant::now();
    let kernel = rib.best_routes_for_kernel();
    let full = t.elapsed();
    assert_eq!(
        kernel.len(),
        1_000_008,
        "the BGP routes and the 8 OSPF ones"
    );
    let t = std::time::Instant::now();
    rib.upsert_igp_and_diff(
        &owner,
        entry(
            "203.0.113.5/32",
            vec![hop("10.50.0.4", None, &[], None)],
            RouteSource::Ospf,
        ),
        10,
    );
    let mut d = rib.reresolve();
    rib.filter_kernel_deltas(&mut d);
    let moved = t.elapsed();
    assert_eq!(d.len(), 125_000);
    eprintln!(
        "1M prefixes: load {load:?}, full kernel view {full:?}, one path change {moved:?} ({} deltas)",
        d.len()
    );
}
