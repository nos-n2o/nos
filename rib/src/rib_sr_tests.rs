//! #2059: BGP next hops steered onto SR policies (`Rib::kernel_entry`,
//! `Rib::resolution_changes`, `Rib::set_ilm`, `Rib::resolve`).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use nos_proto::schema::{
    SrCandidatePath, SrOnDemand, SrPolicy, SrSegment, SrSegmentList, SrWeightedList,
    TableSegmentRouting,
};
use nos_proto::{IlmRoute, IlmSid, IpNet, NextHop, NextHopQuery, SrColor};
use proptest::prelude::*;

use super::{IgpOwner, Rib, RibEntry, RouteSource, SrChange};

const D: &str = "10.255.0.4";
const SRGB: (u32, u32) = (16000, 8000);

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn net(s: &str) -> IpNet {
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
fn color(color: u32) -> SrColor {
    SrColor { color, co: 0 }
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
        colors: BTreeMap::new(),
        distance: None,
        tag: None,
        interfaces: BTreeMap::new(),
        class: None,
    }
}
fn bgp(prefix: &str, gw: &str, colors: &[u32]) -> RibEntry {
    let mut e = entry(prefix, vec![hop(gw, &[])], RouteSource::Bgp);
    if !colors.is_empty() {
        e.colors
            .insert(ip(gw), colors.iter().map(|c| color(*c)).collect());
    }
    e
}
fn owner() -> IgpOwner {
    IgpOwner::new(false, "o1")
}
fn igp(rib: &mut Rib, prefix: &str, hops: Vec<NextHop>) {
    rib.upsert_igp_and_diff(&owner(), entry(prefix, hops, RouteSource::Ospf), 10);
}

/// d's algorithm-0 SID over b, its algorithm-128 SID over c, and c's SID.
fn ilm() -> Vec<IlmRoute> {
    let sid = |node: &str, algorithm, index, hops| IlmRoute {
        label: SRGB.0 + index,
        hops,
        sid: Some(IlmSid {
            prefix: IpNet::from(ip(node)),
            algorithm,
            index,
            srgb: SRGB,
        }),
    };
    vec![
        sid("10.255.0.3", 0, 3, vec![hop("10.0.2.3", &[])]),
        sid(D, 0, 4, vec![hop("10.0.1.2", &[16004])]),
        sid(D, 128, 104, vec![hop("10.0.2.3", &[16104])]),
    ]
}

/// GOLD (colour 100 to d): via c with binding SID 15100, else algorithm 0;
/// colour 200 on demand over algorithm 128.
fn config() -> TableSegmentRouting {
    let segment = |seq, p: &str| SrSegment {
        seq,
        prefix: Some(ip(p)),
        ..SrSegment::default()
    };
    TableSegmentRouting {
        segment_lists: vec![SrSegmentList {
            name: "VIA-C".into(),
            segments: vec![segment(10, "10.255.0.3"), segment(20, D)],
            usid_block_length: None,
        }],
        policies: vec![SrPolicy {
            name: "GOLD".into(),
            color: 100,
            endpoint: Some(ip(D)),
            binding_sid: Some(15100),
            drop_upon_invalid: false,
            candidate_paths: vec![
                SrCandidatePath {
                    preference: 200,
                    segment_lists: vec![SrWeightedList {
                        name: "VIA-C".into(),
                        weight: 1,
                    }],
                    algorithm: None,
                },
                SrCandidatePath {
                    preference: 100,
                    segment_lists: vec![],
                    algorithm: Some(128),
                },
            ],
        }],
        on_demand: vec![SrOnDemand {
            color: 200,
            algorithm: 128,
        }],
    }
}

fn diamond() -> Rib {
    let mut rib = Rib::new();
    rib.insert(entry(
        "10.0.1.0/24",
        vec![hop("10.0.1.1", &[])],
        RouteSource::Connected,
    ));
    igp(&mut rib, "10.255.0.4/32", vec![hop("10.0.1.2", &[16004])]);
    rib.set_sr_config(&config());
    rib.set_ilm(owner(), ilm());
    rib
}

#[test]
fn a_coloured_next_hop_takes_the_policy_and_falls_back() {
    let mut rib = diamond();
    let gold = bgp("10.100.0.0/24", D, &[100]);
    let plain = bgp("10.0.100.0/24", D, &[]);
    let silver = bgp("10.200.0.0/24", D, &[200]);
    for e in [&gold, &plain, &silver] {
        rib.upsert_and_diff(e.clone());
    }
    let k = rib.kernel_entry(&gold).unwrap();
    assert_eq!(k.next_hops, [hop("10.0.2.3", &[16004])]);
    // The next path is over the same link: the IGP path protects it.
    assert_eq!(k.backup, Some(ip("10.0.1.2")));
    assert_eq!(k.backup_labels, [16004]);
    assert_eq!(k.via, [(ip(D), vec![color(100)])]);
    assert_eq!(rib.sr_policies_of(&gold), ["GOLD"]);

    let k = rib.kernel_entry(&plain).unwrap();
    assert_eq!(k.next_hops, [hop("10.0.1.2", &[16004])]);
    assert_eq!(k.via, [(ip(D), vec![])]);
    assert_eq!(rib.sr_policies_of(&plain), [""; 0]);
    let k = rib.kernel_entry(&silver).unwrap();
    assert_eq!(k.next_hops, [hop("10.0.2.3", &[16104])]);
    assert_eq!(rib.sr_policies_of(&silver), ["on-demand 200"]);
    assert_eq!(rib.show_sr_policies().on_demand[0].next_hops, [ip(D)]);

    // c's SID goes: only GOLD's prefix moves, to algorithm 128.
    let mut d = rib.set_ilm(owner(), ilm()[1..].to_vec());
    assert_eq!(d.len(), 1);
    rib.filter_kernel_deltas(&mut d);
    let k = d[&net("10.100.0.0/24")].as_ref().unwrap();
    assert_eq!(k.next_hops, [hop("10.0.2.3", &[16104])]);
    assert_eq!(k.via, [(ip(D), vec![color(100)])], "the group stays");
    // Every SID goes: the IGP path, still under the same key.
    let mut d = rib.set_ilm(owner(), vec![]);
    assert_eq!(d.len(), 2);
    rib.filter_kernel_deltas(&mut d);
    let k = d[&net("10.100.0.0/24")].as_ref().unwrap();
    assert_eq!(k.next_hops, [hop("10.0.1.2", &[16004])]);
    assert_eq!((k.backup, k.via.len()), (None, 1));
    assert!(rib.ilm_routes().is_empty(), "no binding SID");
}

#[test]
fn a_labelled_or_ipv6_route_keeps_its_own_bottom_label() {
    let rib = diamond();
    let mut e = bgp("10.100.0.0/24", D, &[100]);
    e.next_hops[0].labels = vec![3003];
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(k.next_hops, [hop("10.0.2.3", &[16004, 3003])]);
    assert_eq!(k.backup_labels, [16004, 3003]);
    let k = rib.kernel_entry(&bgp("2001:db8::/32", D, &[100])).unwrap();
    assert_eq!(k.next_hops, [hop("10.0.2.3", &[16004, 2])]);
}

#[test]
fn weights_of_a_multipath_route_are_shared_by_the_policy_hops() {
    let mut rib = diamond();
    igp(&mut rib, "10.255.0.9/32", vec![hop("10.0.1.9", &[])]);
    let mut e = bgp("10.100.0.0/24", D, &[100]);
    e.next_hops[0].weight = Some(3);
    e.next_hops.push(NextHop {
        weight: Some(1),
        ..hop("10.255.0.9", &[])
    });
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(
        k.next_hops,
        [
            NextHop {
                weight: Some(3),
                ..hop("10.0.2.3", &[16004])
            },
            hop("10.0.1.9", &[])
        ]
    );
    assert_eq!(
        k.via,
        [(ip(D), vec![color(100)]), (ip("10.255.0.9"), vec![])]
    );
}

#[test]
fn drop_upon_invalid_is_a_blackhole_after_the_startup_hold() {
    let mut rib = diamond();
    let mut cfg = config();
    cfg.policies[0].drop_upon_invalid = true;
    rib.set_sr_config(&cfg);
    let e = bgp("10.100.0.0/24", D, &[100]);
    // Valid: the IGP path is not the backup, the next path is.
    let k = rib.kernel_entry(&e).unwrap();
    assert_eq!(k.backup_labels, [16104]);
    rib.sr_hold = true;
    rib.set_ilm(owner(), vec![]);
    assert_eq!(rib.kernel_entry(&e), None, "nothing during the hold");
    let q = NextHopQuery {
        colors: vec![color(100)],
        ..ip(D).into()
    };
    assert_eq!(rib.resolve(&q), None);
    rib.sr_hold = false;
    let k = rib.kernel_entry(&e).unwrap();
    assert!(k.is_discard() && k.backup.is_none());
    assert_eq!(rib.sr_policies_of(&e), ["GOLD"]);
    let r = rib.resolve(&q).unwrap();
    assert!(r.discard && r.hops.is_empty() && r.backup.is_none());
}

#[test]
fn a_vpn_next_hop_gets_the_transport_stack() {
    let rib = diamond();
    let r = rib.resolve(&ip(D).into()).unwrap();
    assert_eq!(r.hops, [hop("10.0.1.2", &[16004])]);
    assert_eq!((r.backup, r.sr_policy, r.discard), (None, None, false));
    let mut q = NextHopQuery {
        colors: vec![color(100)],
        ..ip(D).into()
    };
    let r = rib.resolve(&q).unwrap();
    assert_eq!(r.hops, [hop("10.0.2.3", &[16004])]);
    assert_eq!(r.backup, Some(hop("10.0.1.2", &[16004])));
    assert_eq!(r.sr_policy.as_deref(), Some("GOLD"));
    // An SRv6 service does not fit on an MPLS policy: the IGP path, with
    // the service SID as the only segment.
    let sid = "fc00:0:4:e064::".parse().unwrap();
    q.srv6_sid = Some(sid);
    let r = rib.resolve(&q).unwrap();
    assert_eq!(r.hops, [NextHop::srv6(ip("10.0.1.2"), None, sid)]);
    assert_eq!(r.sr_policy, None);
    // On a connected prefix the hop is the address itself.
    let r = rib.resolve(&ip("10.0.1.7").into()).unwrap();
    assert_eq!(r.hops, [hop("10.0.1.7", &[])]);
}

/// The VPN label is added by `nos-bgpd` after the answer, so an `SRv6` path
/// must not be one of its hops, nor the backup.
#[test]
fn an_mpls_service_never_takes_an_srv6_path() {
    let mut rib = diamond();
    igp(&mut rib, "fc00:0:3::/48", vec![hop("fe80::c", &[])]);
    let mut cfg = config();
    cfg.segment_lists[0].segments = vec![SrSegment {
        seq: 10,
        usid: Some("fc00:0:3::".parse().unwrap()),
        ..SrSegment::default()
    }];
    rib.set_sr_config(&cfg);
    let vpn = NextHopQuery {
        colors: vec![color(100)],
        ..ip(D).into()
    };
    let mut labelled = bgp("10.100.0.0/24", D, &[100]);
    labelled.next_hops[0].labels = vec![3003];
    // The active path is SRv6: the IGP path.
    let k = rib.kernel_entry(&bgp("10.100.0.0/24", D, &[100])).unwrap();
    assert!(
        k.next_hops[0].srv6_sid().is_some(),
        "plain traffic takes it"
    );
    let r = rib.resolve(&vpn).unwrap();
    assert_eq!(r.hops, [hop("10.0.1.2", &[16004])]);
    assert_eq!((r.backup, r.sr_policy, r.discard), (None, None, false));
    let k = rib.kernel_entry(&labelled).unwrap();
    assert_eq!(k.next_hops, [hop("10.0.1.2", &[16004, 3003])]);
    // MPLS is active and SRv6 is next: the IGP path is the backup, if any.
    cfg.policies[0].candidate_paths[1].preference = 300;
    for drop in [false, true] {
        cfg.policies[0].drop_upon_invalid = drop;
        rib.set_sr_config(&cfg);
        let r = rib.resolve(&vpn).unwrap();
        assert_eq!(r.hops, [hop("10.0.2.3", &[16104])]);
        let backup = (!drop).then(|| hop("10.0.1.2", &[16004]));
        assert_eq!(r.backup, backup);
        assert_eq!(r.sr_policy.as_deref(), Some("GOLD"));
        let k = rib.kernel_entry(&labelled).unwrap();
        assert_eq!(k.next_hops, [hop("10.0.2.3", &[16104, 3003])]);
        assert_eq!(k.backup, backup.map(|b| b.gateway));
    }
}

#[test]
fn an_srv6_service_is_steered_by_the_locator_of_its_sid() {
    let mut rib = Rib::new();
    igp(&mut rib, "2001:db8::4/128", vec![hop("fe80::b", &[])]);
    igp(&mut rib, "fc00:0:4::/48", vec![hop("fe80::b", &[])]);
    igp(&mut rib, "fc00:0:3::/48", vec![hop("fe80::c", &[])]);
    let usid = |seq, s: &str| SrSegment {
        seq,
        usid: Some(s.parse().unwrap()),
        ..SrSegment::default()
    };
    let mut cfg = config();
    cfg.segment_lists[0].segments = vec![usid(1, "fc00:0:3::"), usid(2, "fc00:0:4::")];
    cfg.policies[0].endpoint = Some(ip("fc00:0:4::"));
    cfg.policies[0].binding_sid = None;
    cfg.policies[0].candidate_paths.truncate(1);
    rib.set_sr_config(&cfg);
    let sid: std::net::Ipv6Addr = "fc00:0:4:e064::".parse().unwrap();
    let q = NextHopQuery {
        address: sid.into(),
        colors: vec![color(100)],
        srv6_sid: Some(sid),
        next_hop: Some(ip("192.0.2.4")),
        vpn: false,
    };
    let carrier = "fc00:0:3:4:4:e064::".parse().unwrap();
    let r = rib.resolve(&q).unwrap();
    assert_eq!(r.hops, [NextHop::srv6(ip("fe80::c"), None, carrier)]);
    assert_eq!(
        r.backup,
        Some(NextHop::srv6(ip("fe80::b"), None, sid)),
        "the IGP path to the service SID"
    );
    // The policy may name the BGP next hop instead of the locator.
    cfg.policies[0].endpoint = q.next_hop;
    rib.set_sr_config(&cfg);
    assert_eq!(rib.resolve(&q), Some(r));
    // The first SID loses its route.
    rib.remove_igp_and_diff(&owner(), &net("fc00:0:3::/48"));
    let _ = rib.reresolve();
    let r = rib.resolve(&q).unwrap();
    assert_eq!(r.hops, [NextHop::srv6(ip("fe80::b"), None, sid)]);
}

#[test]
fn a_change_is_said_once_with_its_clash() {
    let mut rib = diamond();
    let change = |active, clash| SrChange {
        policy: "GOLD".into(),
        active,
        clash,
    };
    assert_eq!(rib.take_sr_change(), Some(vec![change(Some(200), None)]));
    assert_eq!(rib.take_sr_change(), None);
    assert_eq!(
        rib.ilm_routes().iter().filter(|r| r.label == 15100).count(),
        1
    );
    // The binding SID appears in a pushed set: that one wins, and it is said.
    let mut i = ilm();
    i.push(IlmRoute {
        label: 15100,
        hops: vec![],
        sid: None,
    });
    rib.set_ilm(owner(), i);
    assert_eq!(
        rib.take_sr_change(),
        Some(vec![change(Some(200), Some(15100))])
    );
    let of: Vec<_> = rib
        .ilm_routes()
        .into_iter()
        .filter(|r| r.label == 15100)
        .collect();
    assert!(of.len() == 1 && of[0].hops.is_empty());
    rib.set_ilm(owner(), ilm()[2..].to_vec());
    assert_eq!(rib.take_sr_change(), Some(vec![change(Some(100), None)]));
    // The policies move, no active path does.
    rib.set_ilm(owner(), ilm()[1..].to_vec());
    assert_eq!(rib.take_sr_change(), None);
    rib.set_sr_config(&TableSegmentRouting::default());
    assert_eq!(rib.take_sr_change(), Some(vec![]));
    assert!(rib.ilm_routes().iter().all(|r| r.label != 15100));
}

/// One change of the table; the numbers pick from small sets, so changes
/// meet on the same prefixes, next hops and SIDs.
#[derive(Debug, Clone)]
enum Op {
    Bgp(u8, Vec<(u8, u8)>),
    NoBgp(u8),
    Igp(u8, u8),
    NoIgp(u8),
    Ilm(u8),
    Config(u8),
    SrBgp(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..6u8, proptest::collection::vec((0..3u8, 0..5u8), 1..3))
            .prop_map(|(p, h)| Op::Bgp(p, h)),
        1 => (0..6u8).prop_map(Op::NoBgp),
        2 => (0..3u8, 0..3u8).prop_map(|(g, h)| Op::Igp(g, h)),
        1 => (0..3u8).prop_map(Op::NoIgp),
        2 => (0..8u8).prop_map(Op::Ilm),
        1 => (0..4u8).prop_map(Op::Config),
        2 => (0..4u8).prop_map(Op::SrBgp),
    ]
}

const GWS: [&str; 3] = [D, "10.255.0.3", "10.0.1.77"];

fn bgp_of(p: u8, hops: &[(u8, u8)]) -> RibEntry {
    let mut e = entry(
        &format!("10.100.{p}.0/24"),
        hops.iter()
            .map(|(g, _)| hop(GWS[usize::from(*g)], &[]))
            .collect(),
        RouteSource::Bgp,
    );
    for (g, c) in hops {
        let colors: &[u32] = [&[][..], &[100], &[200], &[100, 200], &[7]][usize::from(*c)];
        if !colors.is_empty() {
            e.colors.insert(
                ip(GWS[usize::from(*g)]),
                colors.iter().map(|c| color(*c)).collect(),
            );
        }
    }
    e
}
fn igp_prefix(g: u8) -> String {
    ["10.255.0.4/32", "10.255.0.3/32", "10.255.0.0/24"][usize::from(g)].into()
}
fn igp_hops(h: u8) -> Vec<NextHop> {
    [
        vec![hop("10.0.1.2", &[16004])],
        vec![hop("10.0.2.3", &[])],
        vec![hop("10.0.1.2", &[]), hop("10.0.2.3", &[])],
    ][usize::from(h)]
    .clone()
}
fn ilm_of(mask: u8) -> Vec<IlmRoute> {
    ilm()
        .into_iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, r)| r)
        .collect()
}
fn config_of(n: u8) -> TableSegmentRouting {
    let mut c = config();
    match n {
        0 => return TableSegmentRouting::default(),
        1 => {}
        2 => c.policies[0].drop_upon_invalid = true,
        _ => c.policies.clear(),
    }
    c
}

/// The paths of BGP, `n` of them: colours 100, 7 and 200.
fn sr_bgp_of(n: u8) -> Vec<nos_proto::BgpSrPath> {
    let path = |(color, preference, labels, drop_upon_invalid): (u32, u32, &[u32], bool)| {
        nos_proto::BgpSrPath {
            color,
            endpoint: ip(D),
            discriminator: 1,
            originator: (65000, "10.255.0.9".parse().unwrap()),
            preference,
            binding_sid: Some(15000 + color),
            binding_sid_only: false,
            drop_upon_invalid,
            name: None,
            segment_lists: vec![nos_proto::BgpSrList {
                weight: 1,
                segments: labels
                    .iter()
                    .map(|l| nos_proto::BgpSrSegment {
                        sid: nos_proto::BgpSrSid::Label(*l),
                        verify: false,
                    })
                    .collect(),
            }],
        }
    };
    let all: [(u32, u32, &[u32], bool); 3] = [
        (100, 300, &[16004], false),
        (7, 1, &[16003, 16004], true),
        (200, 100, &[16003, 16004], false),
    ];
    all.into_iter().take(n.into()).map(path).collect()
}

fn base() -> Rib {
    let mut rib = Rib::new();
    rib.insert(entry(
        "10.0.1.0/24",
        vec![hop("10.0.1.1", &[])],
        RouteSource::Connected,
    ));
    rib
}

proptest! {
    /// Any sequence of changes, applied as deltas, ends where a rebuild
    /// from the final state does.
    #[test]
    fn deltas_end_equal_to_a_rebuild(ops in proptest::collection::vec(op(), 1..40)) {
        let mut rib = base();
        let mut kernel: HashMap<IpNet, RibEntry> = rib.best_routes_for_kernel();
        let mut last: BTreeMap<(u8, u8), Op> = BTreeMap::new();
        for op in ops {
            let mut deltas = HashMap::new();
            let put = |change: super::BestPathChange, p: IpNet, d: &mut HashMap<_, _>| {
                match change {
                    super::BestPathChange::Unchanged => {}
                    super::BestPathChange::Installed(e) => { d.insert(p, Some(e)); }
                    super::BestPathChange::Removed => { d.insert(p, None); }
                }
            };
            let key = match &op {
                Op::Bgp(p, hops) => {
                    let e = bgp_of(*p, hops);
                    put(rib.upsert_and_diff(e.clone()), e.prefix, &mut deltas);
                    (0, *p)
                }
                Op::NoBgp(p) => {
                    let prefix = bgp_of(*p, &[]).prefix;
                    put(rib.remove_and_diff(&prefix, RouteSource::Bgp), prefix, &mut deltas);
                    (0, *p)
                }
                Op::Igp(g, h) => {
                    let e = entry(&igp_prefix(*g), igp_hops(*h), RouteSource::Ospf);
                    let p = e.prefix;
                    put(rib.upsert_igp_and_diff(&owner(), e, 10), p, &mut deltas);
                    deltas.extend(rib.reresolve());
                    (1, *g)
                }
                Op::NoIgp(g) => {
                    let p = net(&igp_prefix(*g));
                    put(rib.remove_igp_and_diff(&owner(), &p), p, &mut deltas);
                    deltas.extend(rib.reresolve());
                    (1, *g)
                }
                Op::Ilm(m) => {
                    deltas = rib.set_ilm(owner(), ilm_of(*m));
                    (2, 0)
                }
                Op::Config(n) => {
                    rib.set_sr_config(&config_of(*n));
                    // A config change is a full apply.
                    kernel = rib.best_routes_for_kernel();
                    (3, 0)
                }
                Op::SrBgp(n) => {
                    deltas = rib.set_sr_bgp(sr_bgp_of(*n));
                    (4, 0)
                }
            };
            last.insert(key, op);
            rib.filter_kernel_deltas(&mut deltas);
            for (p, e) in deltas {
                match e {
                    Some(e) => kernel.insert(p, e),
                    None => kernel.remove(&p),
                };
            }
        }
        // From scratch, in another order: BGP first.
        let mut fresh = base();
        for op in last.values() {
            match op {
                Op::Bgp(p, hops) => { fresh.upsert_and_diff(bgp_of(*p, hops)); }
                Op::Igp(g, h) => {
                    igp(&mut fresh, &igp_prefix(*g), igp_hops(*h));
                    let _ = fresh.reresolve();
                }
                Op::Ilm(m) => { fresh.set_ilm(owner(), ilm_of(*m)); }
                Op::Config(n) => fresh.set_sr_config(&config_of(*n)),
                Op::SrBgp(n) => { fresh.set_sr_bgp(sr_bgp_of(*n)); }
                Op::NoBgp(_) | Op::NoIgp(_) => {}
            }
        }
        prop_assert_eq!(&kernel, &fresh.best_routes_for_kernel());
        prop_assert_eq!(rib.ilm_routes(), fresh.ilm_routes());
    }
}
