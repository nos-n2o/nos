use nos_proto::schema::{SrCandidatePath, SrOnDemand, SrWeightedList};
use nos_proto::{srv6_labels, IlmSid};
use proptest::prelude::*;

use super::*;

const OURS: (u32, u32) = (16000, 8000);
const C: &str = "10.255.0.3";
const D: &str = "10.255.0.4";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn v6(s: &str) -> Ipv6Addr {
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
fn weighted(gw: &str, labels: &[u32], weight: u32) -> NextHop {
    NextHop {
        weight: Some(weight),
        ..hop(gw, labels)
    }
}
fn raw(label: u32, hops: Vec<NextHop>) -> IlmRoute {
    IlmRoute {
        label,
        hops,
        sid: None,
    }
}
fn sid(node: &str, algorithm: u8, index: u32, srgb: (u32, u32), hops: Vec<NextHop>) -> IlmRoute {
    IlmRoute {
        sid: Some(IlmSid {
            prefix: IpAddr::from_str_net(node),
            algorithm,
            index,
            srgb,
        }),
        ..raw(OURS.0 + index, hops)
    }
}

trait HostNet {
    fn from_str_net(s: &str) -> nos_proto::IpNet;
}
impl HostNet for IpAddr {
    fn from_str_net(s: &str) -> nos_proto::IpNet {
        nos_proto::IpNet::from(ip(s))
    }
}

/// Router-a: b (PHP) and c (PHP) are neighbours, d is behind both; d's SRGB
/// starts at 20000, c's at 18000. Label 24001 is our Adj-SID toward c, 16001
/// our own SID.
fn ilm() -> Vec<IlmRoute> {
    vec![
        sid("10.255.0.1", 0, 1, OURS, vec![]),
        sid("10.255.0.2", 0, 2, OURS, vec![hop("10.0.1.2", &[])]),
        sid(C, 0, 3, (18000, 1000), vec![hop("10.0.2.3", &[])]),
        sid(
            D,
            0,
            4,
            (20000, 1000),
            vec![hop("10.0.1.2", &[16004]), hop("10.0.2.3", &[18004])],
        ),
        sid(D, 128, 104, (20000, 1000), vec![hop("10.0.2.3", &[18104])]),
        raw(24001, vec![hop("10.0.2.3", &[])]),
        raw(24002, vec![hop("10.0.2.3", &[])]),
    ]
}

fn prefix(p: &str) -> SrSegment {
    SrSegment {
        prefix: Some(ip(p)),
        ..SrSegment::default()
    }
}
fn label(l: u32) -> SrSegment {
    SrSegment {
        label: Some(l),
        ..SrSegment::default()
    }
}
fn usid(s: &str) -> SrSegment {
    SrSegment {
        usid: Some(v6(s)),
        ..SrSegment::default()
    }
}
fn full_sid(s: &str) -> SrSegment {
    SrSegment {
        sid: Some(v6(s)),
        ..SrSegment::default()
    }
}
fn list(name: &str, segments: Vec<SrSegment>) -> SrSegmentList {
    SrSegmentList {
        name: name.into(),
        segments: segments
            .into_iter()
            .zip(1..)
            .map(|(s, i)| SrSegment { seq: 10 * i, ..s })
            .collect(),
        usid_block_length: None,
    }
}
fn explicit(preference: u32, lists: &[(&str, u32)]) -> SrCandidatePath {
    SrCandidatePath {
        preference,
        segment_lists: lists
            .iter()
            .map(|(name, weight)| SrWeightedList {
                name: (*name).into(),
                weight: *weight,
            })
            .collect(),
        algorithm: None,
    }
}
fn algorithm(preference: u32, a: u8) -> SrCandidatePath {
    SrCandidatePath {
        preference,
        segment_lists: vec![],
        algorithm: Some(a),
    }
}
fn gold(paths: Vec<SrCandidatePath>) -> SrPolicy {
    SrPolicy {
        name: "GOLD".into(),
        color: 100,
        endpoint: Some(ip(D)),
        candidate_paths: paths,
        ..SrPolicy::default()
    }
}
fn table(lists: Vec<SrSegmentList>, policies: Vec<SrPolicy>) -> TableSegmentRouting {
    TableSegmentRouting {
        segment_lists: lists,
        policies,
        on_demand: vec![],
    }
}
fn color(color: u32) -> SrColor {
    SrColor { color, co: 0 }
}

fn eval(cfg: &TableSegmentRouting, ilm: &[IlmRoute]) -> Policies {
    Policies::evaluate(cfg, &[], ilm, &|_| None)
}

/// The hops of an unlabelled IPv4 route with `colors` toward `nh`.
fn steer(p: &Policies, nh: &str, colors: &[SrColor]) -> Option<Vec<NextHop>> {
    match p.steer(&[ip(nh)], colors)? {
        Steering::Policy { members, .. } => {
            members.iter().map(|m| m.hop(&Service::default())).collect()
        }
        Steering::Drop { .. } => Some(vec![]),
    }
}

/// The hops of one list, or its reason.
fn one(segments: Vec<SrSegment>) -> Result<Vec<NextHop>, String> {
    let p = eval(
        &table(
            vec![list("L", segments)],
            vec![gold(vec![explicit(1, &[("L", 1)])])],
        ),
        &ilm(),
    );
    steer(&p, D, &[color(100)]).ok_or_else(|| {
        let shown = p.show(|_| vec![]).policies.remove(0);
        assert!(!shown.up);
        let path = &shown.candidate_paths[0];
        assert_eq!(path.reason.as_deref(), Some("no valid segment list"));
        path.segment_lists[0].reason.clone().unwrap()
    })
}

#[test]
fn a_stack_is_the_first_hops_stack_then_the_next_routers_labels() {
    // PHP first segment: c reads d's SID in its own SRGB.
    assert_eq!(
        one(vec![prefix(C), prefix(D)]).unwrap(),
        [hop("10.0.2.3", &[18004])]
    );
    // Swap first segment (ECMP), then a segment read by d.
    assert_eq!(
        one(vec![prefix(D), prefix(C)]).unwrap(),
        [
            hop("10.0.1.2", &[16004, 20003]),
            hop("10.0.2.3", &[18004, 20003])
        ]
    );
    // An Adj-SID first segment pops here; a raw label hides the next
    // router's block: ours is used.
    assert_eq!(
        one(vec![label(24001), prefix(D)]).unwrap(),
        [hop("10.0.2.3", &[16004])]
    );
    assert_eq!(
        one(vec![prefix(C), label(24007), prefix(D)]).unwrap(),
        [hop("10.0.2.3", &[24007, 16004])]
    );
    // An algorithm-128 prefix segment.
    let mut s = prefix(D);
    s.algorithm = Some(128);
    assert_eq!(one(vec![s]).unwrap(), [hop("10.0.2.3", &[18104])]);
}

#[test]
fn every_invalid_list_has_its_reason() {
    for (segments, reason) in [
        (vec![], "no segment"),
        (
            vec![prefix("10.9.9.9")],
            "segment 10: no Prefix-SID for 10.9.9.9 algorithm 0",
        ),
        (
            vec![label(30000)],
            "segment 10: no mpls entry for label 30000",
        ),
        (
            vec![prefix("10.255.0.1"), prefix(D)],
            "segment 10: label 16001 is a SID of this router",
        ),
        (
            vec![prefix(C), prefix("10.9.9.9")],
            "segment 20: no Prefix-SID for 10.9.9.9 algorithm 0",
        ),
    ] {
        assert_eq!(one(segments).unwrap_err(), reason);
    }
    // The index is outside c's SRGB of 3 labels.
    let mut i = ilm();
    i[2].sid.as_mut().unwrap().srgb = (18000, 3);
    let index = Index::new(&i);
    let l = list("L", vec![prefix(C), prefix(D)]);
    assert_eq!(
        segment_list(&l, 1, &index, &|_| None).unwrap_err(),
        "segment 20: index 4 is outside the previous router's srgb"
    );
    assert_eq!(
        segment_list(&l, 0, &index, &|_| None).unwrap_err(),
        "weight 0"
    );
    // Commit refuses an unknown list; the module still says so.
    let p = eval(
        &table(vec![], vec![gold(vec![explicit(1, &[("X", 1)])])]),
        &i,
    );
    let shown = p.show(|_| vec![]);
    assert_eq!(
        shown.policies[0].candidate_paths[0].segment_lists[0]
            .reason
            .as_deref(),
        Some("the segment list does not exist")
    );
}

fn via_c() -> SrSegmentList {
    list("VIA-C", vec![prefix(C), prefix(D)])
}
fn via_b() -> SrSegmentList {
    list("VIA-B", vec![prefix("10.255.0.2"), prefix(D)])
}

#[test]
fn the_highest_valid_preference_is_active_and_the_next_is_the_backup() {
    let cfg = table(
        vec![via_c(), via_b(), list("BAD", vec![label(30000)])],
        vec![gold(vec![
            explicit(50, &[("VIA-B", 1)]),
            explicit(300, &[("BAD", 1)]),
            explicit(200, &[("VIA-C", 1)]),
            algorithm(100, 128),
        ])],
    );
    let p = eval(&cfg, &ilm());
    let Some(Steering::Policy {
        name,
        members,
        next,
        drop: false,
    }) = p.steer(&[ip(D)], &[color(100)])
    else {
        panic!("not steered");
    };
    assert_eq!(name, "GOLD");
    let hops = |m: &[Member]| -> Vec<NextHop> {
        m.iter()
            .filter_map(|m| m.hop(&Service::default()))
            .collect()
    };
    assert_eq!(hops(&members), [hop("10.0.2.3", &[18004])]);
    assert_eq!(
        hops(&next),
        [hop("10.0.2.3", &[18104]), hop("10.0.1.2", &[16004])]
    );
    let shown = p.show(|_| vec![]).policies.remove(0);
    assert_eq!((shown.up, shown.active_preference), (true, Some(200)));
    let path = |i: usize| {
        let c = &shown.candidate_paths[i];
        (c.preference, c.active, c.valid, c.reason.clone())
    };
    let lower = Some("a higher preference is active".to_string());
    assert_eq!(
        path(0),
        (300, false, false, Some("no valid segment list".into()))
    );
    assert_eq!(path(1), (200, true, true, None));
    assert_eq!(path(2), (100, false, true, lower.clone()));
    assert_eq!(path(3), (50, false, true, lower));
    assert_eq!(
        shown.candidate_paths[1].next_hops,
        ["10.0.2.3 18004 weight 1"]
    );
    assert_eq!(shown.candidate_paths[2].algorithm, Some(128));
}

#[test]
fn ties_follow_section_2_9() {
    let base = Path {
        preference: 100,
        origin: ORIGIN_CONFIG,
        originator: (0, ip("0.0.0.0")),
        discriminator: 0,
        name: None,
        binding_sid: None,
        algorithm: None,
        lists: vec![],
        members: Ok(vec![]),
    };
    let bgp = |node: &str, discriminator| Path {
        origin: 20,
        originator: (65001, ip(node)),
        discriminator,
        ..base.clone()
    };
    let want = [
        Path {
            preference: 101,
            ..bgp("10.0.0.9", 0)
        },
        base.clone(),
        bgp("10.0.0.1", 7),
        bgp("10.0.0.1", 3),
        bgp("10.0.0.2", 9),
    ];
    let mut got = want.to_vec();
    got.reverse();
    got.sort_by(better);
    assert_eq!(got, want);
}

#[test]
fn list_weights_are_shared_by_the_first_hops() {
    // Weight 3 over one hop, weight 1 over d's two: 6, 1, 1.
    let cfg = table(
        vec![via_c(), list("ECMP", vec![prefix(D)])],
        vec![gold(vec![explicit(1, &[("VIA-C", 3), ("ECMP", 1)])])],
    );
    let p = eval(&cfg, &ilm());
    // VIA-C and the second ECMP hop are the same hop: merged, 7 to 1.
    assert_eq!(
        steer(&p, D, &[color(100)]).unwrap(),
        [weighted("10.0.2.3", &[18004], 7), hop("10.0.1.2", &[16004])]
    );
    // An invalid list leaves its share to the others.
    let mut i = ilm();
    i.remove(2);
    assert_eq!(
        steer(&eval(&cfg, &i), D, &[color(100)]).unwrap(),
        [hop("10.0.1.2", &[16004]), hop("10.0.2.3", &[18004])]
    );
}

#[test]
fn an_unlabelled_ipv6_packet_gets_explicit_null_at_the_bottom() {
    let p = eval(
        &table(
            vec![via_c()],
            vec![gold(vec![explicit(1, &[("VIA-C", 1)])])],
        ),
        &ilm(),
    );
    let Some(Steering::Policy { members, .. }) = p.steer(&[ip(D)], &[color(100)]) else {
        panic!("not steered");
    };
    let labels = |s: Service<'_>| members[0].hop(&s).map(|h| h.labels);
    let v6_route = Service {
        ipv6: true,
        ..Service::default()
    };
    assert_eq!(labels(v6_route), Some(vec![18004, 2]));
    let vpn = Service {
        labels: &[1000],
        ..v6_route
    };
    assert_eq!(labels(vpn), Some(vec![18004, 1000]));
    // An SRv6 service cannot ride on an MPLS path.
    let srv6 = Service {
        sid: Some(v6("fc00::1")),
        ..Service::default()
    };
    assert_eq!(labels(srv6), None);
}

#[test]
fn the_highest_colour_with_a_policy_wins_then_on_demand() {
    let mut silver = gold(vec![algorithm(1, 128)]);
    silver.name = "SILVER".into();
    silver.color = 90;
    let mut cfg = table(
        vec![via_c()],
        vec![gold(vec![explicit(1, &[("VIA-C", 1)])]), silver],
    );
    cfg.on_demand = vec![
        SrOnDemand {
            color: 200,
            algorithm: 128,
        },
        SrOnDemand {
            color: 100,
            algorithm: 128,
        },
    ];
    let p = eval(&cfg, &ilm());
    let name = |nh: &str, c: &[u32]| {
        let colors: Vec<_> = c.iter().map(|c| color(*c)).collect();
        p.steer(&[ip(nh)], &colors).map(|s| s.name().to_string())
    };
    assert_eq!(name(D, &[90, 100]).as_deref(), Some("GOLD"));
    assert_eq!(name(D, &[100, 200]).as_deref(), Some("on-demand 200"));
    // 300 has nothing: the next colour. The configured policy beats the
    // on-demand rule of the same colour.
    assert_eq!(name(D, &[100, 300]).as_deref(), Some("GOLD"));
    assert_eq!(name(D, &[300]), None);
    assert_eq!(name(D, &[]), None);
    // c has no SID of algorithm 128.
    assert_eq!(name(C, &[200]), None);
    let shown = p.show(|c| if c == 200 { vec![ip(D)] } else { vec![] });
    assert_eq!(shown.on_demand.len(), 2);
    assert_eq!(
        (shown.on_demand[1].color, shown.on_demand[1].next_hops.len()),
        (200, 1)
    );
}

#[test]
fn color_only_types_widen_the_endpoint() {
    let at = |name: &str, endpoint: &str| {
        let mut p = gold(vec![explicit(1, &[("VIA-C", 1)])]);
        p.name = name.into();
        p.endpoint = Some(ip(endpoint));
        p
    };
    let name = |policies: Vec<SrPolicy>, nh: &str, co: u8| {
        eval(&table(vec![via_c()], policies), &ilm())
            .steer(&[ip(nh)], &[SrColor { color: 100, co }])
            .map(|s| s.name().to_string())
    };
    let all = || {
        vec![
            at("ANY", "10.255.0.77"),
            at("NULL6", "::"),
            at("NULL4", "0.0.0.0"),
            at("EXACT", D),
        ]
    };
    for co in 0..=3 {
        assert_eq!(name(all(), D, co).as_deref(), Some("EXACT"));
    }
    // Types 0 and 3: the exact endpoint only.
    assert_eq!(name(all(), "10.1.1.1", 0), None);
    assert_eq!(name(all(), "10.1.1.1", 3), None);
    // Type 1: a null endpoint, of the next hop's family first.
    assert_eq!(name(all(), "10.1.1.1", 1).as_deref(), Some("NULL4"));
    assert_eq!(name(all(), "2001:db8::1", 1).as_deref(), Some("NULL6"));
    let mut only6 = all();
    only6.remove(2);
    assert_eq!(name(only6, "10.1.1.1", 1).as_deref(), Some("NULL6"));
    // Type 2: then any endpoint.
    let any = || vec![at("ANY", "10.255.0.77")];
    assert_eq!(name(any(), "10.1.1.1", 1), None);
    assert_eq!(name(any(), "10.1.1.1", 2).as_deref(), Some("ANY"));
}

#[test]
fn drop_upon_invalid_stops_the_lookup() {
    let bad = |drop_upon_invalid| {
        let mut p = gold(vec![explicit(1, &[("X", 1)])]);
        p.drop_upon_invalid = drop_upon_invalid;
        p.binding_sid = Some(15100);
        let mut cfg = table(vec![list("X", vec![label(30000)])], vec![p]);
        cfg.on_demand = vec![SrOnDemand {
            color: 100,
            algorithm: 128,
        }];
        eval(&cfg, &ilm())
    };
    assert_eq!(
        bad(true).steer(&[ip(D)], &[color(100)]),
        Some(Steering::Drop {
            name: "GOLD".into()
        })
    );
    // Without the option an invalid policy is as if absent.
    assert_eq!(
        bad(false)
            .steer(&[ip(D)], &[color(100)])
            .map(|s| s.name().to_string())
            .as_deref(),
        Some("on-demand 100")
    );
    // Neither has a binding SID entry: the label is dropped.
    assert_eq!(bad(true).binding_sids(), []);
    assert_eq!(bad(false).binding_sids(), []);
}

#[test]
fn a_binding_sid_repeats_its_hops_by_weight() {
    let entries = |w: (u32, u32)| {
        let mut p = gold(vec![explicit(1, &[("VIA-C", w.0), ("VIA-B", w.1)])]);
        p.binding_sid = Some(15100);
        eval(&table(vec![via_c(), via_b()], vec![p]), &ilm())
    };
    let (c, b) = (hop("10.0.2.3", &[18004]), hop("10.0.1.2", &[16004]));
    let r = entries((3, 1)).binding_sids();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].label, 15100);
    assert_eq!(r[0].hops, [c.clone(), c.clone(), c.clone(), b.clone()]);
    // Over 32 hops: rounded, both stay, 32 at most.
    let r = entries((1000, 1)).binding_sids();
    let count = |h: &NextHop| r[0].hops.iter().filter(|x| *x == h).count();
    assert_eq!((count(&c), count(&b)), (31, 1));
    // Another source's label: not installed, and shown.
    let mut p = entries((1, 1));
    p.mark_clashes(|l| l == 15100);
    assert_eq!(p.list()[0].clash(), Some(15100));
    assert_eq!(p.binding_sids(), []);
    assert!(p.show(|_| vec![]).policies[0].binding_sid_conflict);
}

#[test]
fn an_empty_section_evaluates_to_nothing() {
    let p = eval(&table(vec![via_c()], vec![]), &ilm());
    assert_eq!(p, Policies::default());
}

/// Reaches `fc00::/16` through one neighbour.
fn reach(a: Ipv6Addr) -> Option<Vec<NextHop>> {
    (a.segments()[0] == 0xfc00).then(|| vec![hop("fe80::c", &[]), hop("fe80::b", &[])])
}

#[test]
fn an_srv6_list_is_packed_with_the_service_sid() {
    let eval6 = |segments: Vec<SrSegment>| {
        let mut p = gold(vec![explicit(1, &[("S", 1)])]);
        p.endpoint = Some(ip("fc00:0:4::"));
        Policies::evaluate(
            &table(vec![list("S", segments)], vec![p]),
            &[],
            &ilm(),
            &reach,
        )
    };
    let segments = |p: &Policies, sid: Option<&str>| {
        let Some(Steering::Policy { members, .. }) =
            p.steer(&[ip("2001:db8::4"), ip("fc00:0:4::")], &[color(100)])
        else {
            panic!("not steered");
        };
        assert_eq!(members.len(), 1, "no ECMP for the outer packet");
        let h = members[0]
            .hop(&Service {
                sid: sid.map(v6),
                ..Service::default()
            })
            .unwrap();
        assert_eq!(h.gateway, ip("fe80::c"));
        h.labels
    };
    let p = eval6(vec![usid("fc00:0:3::"), usid("fc00:0:4::")]);
    assert_eq!(segments(&p, None), srv6_labels(&[v6("fc00:0:3:4::")]));
    // The service SID (uDT46) joins the carrier of its block.
    assert_eq!(
        segments(&p, Some("fc00:0:4:e064::")),
        srv6_labels(&[v6("fc00:0:3:4:4:e064::")])
    );
    // Another block: a segment of its own.
    assert_eq!(
        segments(&p, Some("2001:db8:0:9::")),
        srv6_labels(&[v6("fc00:0:3:4::"), v6("2001:db8:0:9::")])
    );
    let full = eval6(vec![full_sid("fc00:0:3::1"), full_sid("fc00:0:4::1")]);
    assert_eq!(
        segments(&full, Some("fc00:0:4:e064::")),
        srv6_labels(&[v6("fc00:0:3::1"), v6("fc00:0:4::1"), v6("fc00:0:4:e064::")])
    );
    assert_eq!(
        full.show(|_| vec![]).policies[0].candidate_paths[0].next_hops,
        ["fe80::c fc00:0:3::1/fc00:0:4::1 weight 1"]
    );
    // A label cannot ride on it.
    let Some(Steering::Policy { members, .. }) = full.steer(&[ip("fc00:0:4::")], &[color(100)])
    else {
        panic!("not steered");
    };
    let labelled = Service {
        labels: &[1000],
        ..Service::default()
    };
    assert_eq!(members[0].hop(&labelled), None);
    // The first SID has no route.
    let p = eval6(vec![usid("fd00:0:3::")]);
    assert_eq!(
        p.show(|_| vec![]).policies[0].candidate_paths[0].segment_lists[0]
            .reason
            .as_deref(),
        Some("segment 10: no route to fd00:0:3::")
    );
    // No binding SID for an SRv6 path.
    let mut b = gold(vec![explicit(1, &[("S", 1)])]);
    b.binding_sid = Some(15100);
    let p = Policies::evaluate(
        &table(vec![list("S", vec![full_sid("fc00:0:3::1")])], vec![b]),
        &[],
        &ilm(),
        &reach,
    );
    assert_eq!(p.binding_sids(), []);
}

#[test]
fn a_carrier_is_full_after_its_units() {
    let u = |n: u32| Entry::Usid(v6(&format!("fc00:0:{n:x}::")));
    // Block 32: six uSIDs per carrier.
    let entries: Vec<Entry> = (1..=8).map(u).collect();
    assert_eq!(
        pack(&entries, 32),
        [v6("fc00:0:1:2:3:4:5:6"), v6("fc00:0:7:8::")]
    );
    // A uA (two units) is not split over two carriers.
    let mut e: Vec<Entry> = (1..=5).map(u).collect();
    e.push(Entry::Usid(v6("fc00:0:6:e001::")));
    assert_eq!(
        pack(&e, 32),
        [v6("fc00:0:1:2:3:4:5:0"), v6("fc00:0:6:e001::")]
    );
    // Block 48: five.
    let e: Vec<Entry> = (1..=6)
        .map(|n| Entry::Usid(v6(&format!("fc00:0:9:{n:x}::"))))
        .collect();
    assert_eq!(pack(&e, 48), [v6("fc00:0:9:1:2:3:4:5"), v6("fc00:0:9:6::")]);
}

/// What the routers do with `carriers`: the uSIDs of each, in order. A unit
/// from `e000` up is the function of the uSID before it (a uA).
fn unpack(carriers: &[Ipv6Addr], block: u8) -> Vec<Ipv6Addr> {
    let first = usize::from(block / 16);
    let mut out = Vec::new();
    for c in carriers {
        let s = c.segments();
        let mut i = first;
        while i < 8 && s[i] != 0 {
            let mut one = [0u16; 8];
            one[..first].copy_from_slice(&s[..first]);
            one[first] = s[i];
            i += 1;
            if i < 8 && s[i] >= 0xe000 {
                one[first + 1] = s[i];
                i += 1;
            }
            out.push(Ipv6Addr::from(one));
        }
    }
    out
}

proptest! {
    /// Unpacking the carriers gives the entries back, and no carrier could
    /// take the first uSID of the next one.
    #[test]
    fn unpack_is_the_inverse_of_pack(
        block in prop_oneof![Just(32u8), Just(48u8)],
        entries in proptest::collection::vec(
            (0u16..2, 1u16..0xe000, proptest::option::of(0xe000u16..=0xffff)), 1..24),
    ) {
        let units = usize::from(block / 16);
        let usids: Vec<Ipv6Addr> = entries
            .iter()
            .map(|(b, node, function)| {
                let mut s = [0u16; 8];
                s[0] = 0xfc00 + b;
                s[units] = *node;
                s[units + 1] = function.unwrap_or(0);
                Ipv6Addr::from(s)
            })
            .collect();
        let packed = pack(&usids.iter().map(|u| Entry::Usid(*u)).collect::<Vec<_>>(), block);
        prop_assert_eq!(&unpack(&packed, block), &usids);
        for w in packed.windows(2) {
            let used = w[0].segments()[units..].iter().filter(|s| **s != 0).count();
            let next = 1 + usize::from(w[1].segments()[units + 1] >= 0xe000);
            prop_assert!(
                block_of(w[0], block) != block_of(w[1], block) || used + next > 8 - units
            );
        }
    }
}

/// A path of colour 100 to d as BGP brings it, one list of `labels`.
fn received(preference: u32, labels: &[u32]) -> BgpSrPath {
    BgpSrPath {
        color: 100,
        endpoint: ip(D),
        discriminator: 1,
        originator: (65000, "10.255.0.9".parse().unwrap()),
        preference,
        binding_sid: None,
        binding_sid_only: false,
        drop_upon_invalid: false,
        name: None,
        segment_lists: vec![nos_proto::BgpSrList {
            weight: 1,
            segments: labels
                .iter()
                .map(|l| segment(BgpSrSid::Label(*l)))
                .collect(),
        }],
    }
}
fn segment(sid: BgpSrSid) -> nos_proto::BgpSrSegment {
    nos_proto::BgpSrSegment { sid, verify: false }
}
fn eval_bgp(cfg: &TableSegmentRouting, bgp: &[BgpSrPath]) -> Policies {
    let reach = |a: Ipv6Addr| {
        let known = v6("fc00:0:2::1") == a;
        known.then(|| vec![hop("fe80::2", &[])])
    };
    Policies::evaluate(cfg, bgp, &ilm(), &reach)
}
/// Why each path of the first policy is not active, in selection order.
fn reasons(p: &Policies) -> Vec<Option<String>> {
    let s = p.show(|_| vec![]);
    let paths = s.policies[0].candidate_paths.iter();
    paths.map(|c| c.reason.clone()).collect()
}

#[test]
fn a_bgp_path_competes_with_the_configured_ones() {
    let cfg = table(
        vec![list("C", vec![prefix(C), prefix(D)])],
        vec![gold(vec![explicit(100, &[("C", 1)])])],
    );
    // One policy: a higher preference from BGP wins, an equal one does not
    // (Protocol-Origin 30 against 20).
    let p = eval_bgp(&cfg, &[received(100, &[24002, 7777])]);
    assert_eq!(p.list().len(), 1);
    assert_eq!(p.list()[0].name(), "GOLD");
    assert_eq!(
        steer(&p, D, &[color(100)]).unwrap(),
        [hop("10.0.2.3", &[18004])]
    );
    let show = p.show(|_| vec![]);
    let active: Vec<(u8, bool)> = show.policies[0]
        .candidate_paths
        .iter()
        .map(|c| (c.protocol_origin, c.active))
        .collect();
    assert_eq!(active, [(30, true), (20, false)]);
    assert_eq!(
        reasons(&p),
        [
            None,
            Some("another path of this preference is active".into())
        ]
    );
    let mut b = received(200, &[24002, 7777]);
    b.name = Some("from-pce".into());
    let p = eval_bgp(&cfg, &[b]);
    assert_eq!(
        steer(&p, D, &[color(100)]).unwrap(),
        [hop("10.0.2.3", &[7777])]
    );
    let first = &p.show(|_| vec![]).policies[0].candidate_paths[0];
    assert_eq!(first.originator.as_deref(), Some("65000/10.255.0.9/1"));
    assert_eq!(first.name.as_deref(), Some("from-pce"));

    // Alone it makes its own policy; then the lower originator and the
    // higher discriminator decide.
    let none = TableSegmentRouting::default();
    let mut other = received(200, &[24002, 1111]);
    other.discriminator = 2;
    let mut far = received(200, &[24002, 2222]);
    far.originator.0 = 65001;
    let p = eval_bgp(&none, &[far, received(200, &[24002, 7777]), other]);
    assert_eq!(p.list()[0].name(), format!("bgp 100 {D}"));
    assert_eq!(
        steer(&p, D, &[color(100)]).unwrap(),
        [hop("10.0.2.3", &[1111])]
    );
    assert_eq!(eval_bgp(&none, &[]), Policies::default());
}

#[test]
fn an_unusable_bgp_path_says_why() {
    let none = TableSegmentRouting::default();
    let why = |b: BgpSrPath| {
        let p = eval_bgp(&none, &[b]);
        assert_eq!(steer(&p, D, &[color(100)]), None);
        let s = p.show(|_| vec![]);
        let c = &s.policies[0].candidate_paths[0];
        let list = c.segment_lists.first().and_then(|l| l.reason.clone());
        list.or(c.reason.clone()).unwrap()
    };
    let mut verify = received(1, &[24002, 7777]);
    verify.segment_lists[0].segments[1].verify = true;
    assert_eq!(why(verify), "segment 2: this router cannot verify the sid");
    assert_eq!(
        why(received(1, &[9999])),
        "segment 1: no mpls entry for label 9999"
    );
    assert_eq!(
        why(received(1, &[24002, 3])),
        "segment 2: label must be 16 to 1048574"
    );
    assert_eq!(why(received(1, &[24002; 17])), "more than 16 segments");
    assert_eq!(why(received(1, &[])), "no segment");
    let mut zero = received(1, &[24002]);
    zero.segment_lists[0].weight = 0;
    assert_eq!(why(zero), "weight 0");
    let mut mixed = received(1, &[24002]);
    mixed.segment_lists[0]
        .segments
        .push(segment(BgpSrSid::Srv6(v6("fc00:0:2::1"))));
    assert_eq!(why(mixed), "mixes SR-MPLS and SRv6 segments");
    let mut many = received(1, &[24002]);
    many.segment_lists = vec![many.segment_lists[0].clone(); 65];
    assert_eq!(
        eval_bgp(&none, &[many.clone()]).show(|_| vec![]).policies[0].candidate_paths[0].reason,
        Some("more than 64 segment lists".into())
    );
    many.segment_lists.clear();
    assert_eq!(why(many), "no valid segment list");
}

#[test]
fn a_bgp_path_brings_its_binding_sid_and_the_drop() {
    let none = TableSegmentRouting::default();
    let sids = |p: &Policies| p.binding_sids().iter().map(|r| r.label).collect::<Vec<_>>();
    let with = |label, only| {
        let mut b = received(1, &[24002, 7777]);
        b.binding_sid = Some(label);
        b.binding_sid_only = only;
        b
    };
    let p = eval_bgp(&none, &[with(15200, true)]);
    assert_eq!(sids(&p), [15200]);
    // A label that is in use: ignored, or the path is invalid (S-Flag).
    let p = eval_bgp(&none, &[with(24001, false)]);
    assert_eq!(sids(&p), [0; 0]);
    assert!(steer(&p, D, &[color(100)]).is_some());
    let p = eval_bgp(&none, &[with(24001, true)]);
    assert_eq!(
        reasons(&p),
        [Some("its binding sid is not available".into())]
    );
    // Two policies with one label: the first has it.
    let mut other = with(15200, false);
    other.color = 200;
    let mut p = eval_bgp(&none, &[with(15200, false), other]);
    p.mark_clashes(|_| false);
    assert_eq!(sids(&p), [15200]);
    // The I-Flag of any path of the policy.
    let mut bad = received(1, &[9999]);
    bad.drop_upon_invalid = true;
    let p = eval_bgp(&none, &[bad]);
    assert!(matches!(
        p.steer(&[ip(D)], &[color(100)]),
        Some(Steering::Drop { .. })
    ));
}

#[test]
fn a_bgp_srv6_list_keeps_its_segments_apart() {
    let mut b = received(1, &[]);
    b.endpoint = ip("2001:db8::4");
    b.binding_sid = Some(15200);
    b.segment_lists[0].segments = ["fc00:0:2::1", "fc00:0:4::1"]
        .map(|s| segment(BgpSrSid::Srv6(v6(s))))
        .into();
    let p = eval_bgp(&TableSegmentRouting::default(), &[b]);
    assert_eq!(
        steer(&p, "2001:db8::4", &[color(100)]).unwrap(),
        [hop(
            "fe80::2",
            &srv6_labels(&[v6("fc00:0:2::1"), v6("fc00:0:4::1")])
        )]
    );
    assert_eq!(p.binding_sids(), [], "an MPLS label cannot lead to SRv6");
}
