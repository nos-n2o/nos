//! `Engine` against hand-made inputs: links, IGMP/MLD reports, upcalls,
//! RPF answers, PIM messages, timers.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use nos_mroute::{Mfc, Upcall, UpcallKind};
use nos_proto::{MulticastInterface, MulticastRouting, StaticRp};

use super::*;
use crate::pim::codec::{self, Hello, JoinPrune, PimMessage, Register, RegisterStop};
use crate::rpf::Rpf;

fn a(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn cfg(igmp: bool, pim: bool) -> MulticastInterface {
    let mut m = MulticastInterface {
        igmp,
        mld: igmp,
        ..MulticastInterface::default()
    };
    m.pim.enabled = pim;
    m
}

fn link(dev: &str, ifindex: u32, addrs: &[&str], c: MulticastInterface) -> LinkInfo {
    LinkInfo {
        device: dev.into(),
        ifindex,
        addrs: addrs.iter().map(|x| net(x)).collect(),
        cfg: c,
        domain: None,
        sbd: false,
    }
}

/// An OISM link: the SVI of broadcast domain `domain`.
fn bd_link(dom: &str, ifindex: u32, addr: &str, sbd: bool) -> LinkInfo {
    LinkInfo {
        domain: Some(dom.into()),
        sbd,
        ..link(dom, ifindex, &[addr], cfg(true, false))
    }
}

fn interest(dom: &str, flows: &[(Option<&str>, &str)]) -> Input {
    Input::Interest {
        domain: dom.into(),
        interest: flows
            .iter()
            .map(|(s, g)| nos_proto::mroute::InterestEntry {
                source: s.map(a),
                group: a(g),
            })
            .collect(),
    }
}

/// RFC 9625 (#1834): remote SBD interest adds the SBD to the oifs; what
/// arrives on the SBD is routed to the local domains but never back into
/// the source's own domain; an empty push takes the interest away.
#[test]
fn oism_remote_interest_and_the_sbd_filter() {
    let (mut e, t0, _) = engine(
        vec![
            bd_link("bd-a", 2, "10.1.0.1/24", false),
            bd_link("bd-b", 3, "10.2.0.1/24", false),
            bd_link("sbd", 4, "10.9.0.1/24", true),
        ],
        MulticastRouting::default(),
    );
    // Ingress: a local source on bd-a, remote interest on the SBD only.
    e.handle(t0, upcall(UpcallKind::NoCache, 0, "10.1.0.9", "239.1.1.1"));
    let out = e.handle(t0, rpf("10.1.0.9", "bd-a", None));
    assert_eq!(mfcs(&out), [], "no member, no oif yet");
    let out = e.handle(t0, interest("sbd", &[(None, "239.1.1.1")]));
    assert_eq!(mfcs(&out)[0].oifs, vec![(2, 1)]);
    // Same push again: nothing; an (S,G) for another source: nothing.
    assert_eq!(e.handle(t0, interest("sbd", &[(None, "239.1.1.1")])), []);
    let out = e.handle(t0, interest("sbd", &[(Some("10.7.0.7"), "239.1.1.1")]));
    assert_eq!(mfcs(&out)[0].oifs, []);
    let out = e.handle(t0, interest("sbd", &[(Some("10.1.0.9"), "239.1.1.1")]));
    assert_eq!(mfcs(&out)[0].oifs, vec![(2, 1)]);
    // `(*,*)` matches every group of its family only.
    let out = e.handle(t0, interest("sbd", &[(None, "0.0.0.0")]));
    assert_eq!(mfcs(&out), [], "same oifs as the (S,G) before");
    assert_eq!(e.mroutes(t0)[0].oifs.len(), 1);
    let out = e.handle(t0, interest("sbd", &[(None, "::")]));
    assert_eq!(mfcs(&out)[0].oifs, []);
    assert_eq!(mfcs(&e.handle(t0, interest("sbd", &[]))).len(), 0);
    assert!(e.remote.is_empty());
    // Egress: a source of bd-b behind another PE arrives on the SBD; local
    // members on bd-a and bd-b, only bd-a gets a routed copy.
    report(&mut e, t0, 2, "10.1.0.5", &igmp3(2, "239.2.2.2", &[]));
    report(&mut e, t0, 3, "10.2.0.5", &igmp3(2, "239.2.2.2", &[]));
    e.handle(t0, upcall(UpcallKind::NoCache, 2, "10.2.0.77", "239.2.2.2"));
    let out = e.handle(t0, rpf("10.2.0.77", "sbd", None));
    assert_eq!(mfcs(&out)[0].iif, 2);
    assert_eq!(mfcs(&out)[0].oifs, vec![(0, 1)]);
    // PEG DR state is recorded and logged once.
    assert!(!e
        .handle(
            t0,
            Input::GatewayDr {
                domain: "bd-a".into(),
                dr: true
            }
        )
        .iter()
        .any(|o| matches!(o, Output::DelMfc { .. })));
    assert!(e.gateway_dr.contains("bd-a"));
    e.handle(
        t0,
        Input::GatewayDr {
            domain: "bd-a".into(),
            dr: false,
        },
    );
    assert!(e.gateway_dr.is_empty());
}

/// RFC 9625 section 5.2.1 (#1834): a source behind a non-OISM PE is never
/// routed into the SBD (the IPMG-DF relays it), its local copies stay.
#[test]
fn oism_relayed_sources_never_go_into_the_sbd() {
    let (mut e, t0, _) = engine(
        vec![
            bd_link("bd-s", 2, "10.1.0.1/24", false),
            bd_link("bd-b", 3, "10.2.0.1/24", false),
            bd_link("sbd", 4, "10.9.0.1/24", true),
        ],
        MulticastRouting::default(),
    );
    report(&mut e, t0, 3, "10.2.0.5", &igmp3(2, "239.1.1.1", &[]));
    e.handle(t0, interest("sbd", &[(None, "239.1.1.1")]));
    e.handle(t0, upcall(UpcallKind::NoCache, 0, "10.1.0.9", "239.1.1.1"));
    e.handle(t0, rpf("10.1.0.9", "bd-s", None));
    let oifs = |e: &Engine| e.mroutes(t0)[0].oifs.clone();
    assert_eq!(oifs(&e), ["bd-b", "sbd"]);
    let relay = |v: &[&str]| Input::RelaySources {
        domain: "bd-s".into(),
        sources: v.iter().map(|x| a(x)).collect(),
    };
    let out = e.handle(t0, relay(&["10.1.0.9"]));
    assert_eq!(mfcs(&out).len(), 1);
    assert_eq!(oifs(&e), ["bd-b"]);
    assert_eq!(e.handle(t0, relay(&["10.1.0.9"])), []);
    e.handle(t0, relay(&[]));
    assert_eq!(oifs(&e), ["bd-b", "sbd"]);
    assert!(e.relayed.is_empty());
}

/// RFC 9625 section 6.1.4 (#1834): a PEG reports the `(S,G)`s a PIM
/// neighbor joined for a source inside the EVPN domains; nothing without
/// `peg`, nothing for an outside source.
#[test]
fn peg_sg_interest_follows_pim_joins_for_internal_sources() {
    let mut routing = MulticastRouting::default();
    routing.oism.enabled = true;
    routing.oism.peg = true;
    let (mut e, t0, _) = engine(
        vec![
            bd_link("bd-a", 2, "10.1.0.1/24", false),
            link("eth9", 5, &["10.9.9.1/24"], cfg(false, true)),
        ],
        routing,
    );
    e.handle(t0, rpf("10.1.0.9", "bd-a", None));
    e.handle(t0, rpf("10.8.0.9", "eth9", Some("10.9.9.2")));
    let mut j = |s: &str| {
        e.fams[0].tree.join(
            t0,
            Key::Sg(a(s), a("232.1.1.1")),
            5,
            Duration::from_secs(210),
        );
    };
    j("10.1.0.9");
    j("10.8.0.9");
    let got = e.sg_interest();
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].source, got[0].table.as_str()),
        (Some(a("10.1.0.9")), "rt1")
    );
    // A (*,G) join counts for every running flow of G.
    e.fams[0]
        .tree
        .join(t0, Key::StarG(a("239.3.3.3")), 5, Duration::from_secs(210));
    e.handle(t0, upcall(UpcallKind::NoCache, 0, "10.1.0.9", "239.3.3.3"));
    assert_eq!(e.sg_interest().len(), 2);
    e.routing.oism.peg = false;
    assert_eq!(e.sg_interest(), []);
    // Section 7: a PIM domain link reports without `peg`.
    e.handle(
        t0,
        Input::Links(vec![
            LinkInfo {
                cfg: cfg(true, true),
                ..bd_link("bd-a", 2, "10.1.0.1/24", false)
            },
            link("eth9", 5, &["10.9.9.1/24"], cfg(false, true)),
        ]),
    );
    assert_eq!(e.sg_interest().len(), 2);
    e.routing.oism.enabled = false;
    assert_eq!(e.sg_interest(), []);
}

/// RFC 9625 section 7 (#2073): a `(*,G)` a PIM neighbor joined is announced
/// while its RP is this PE or inside the domains, never for an RP outside.
#[test]
fn peg_star_g_interest_needs_an_inside_rp() {
    let mut routing = MulticastRouting::default();
    routing.oism.enabled = true;
    routing.oism.peg = true;
    for (rp, g) in [
        ("10.9.9.1", "238.1.1.1"), // this PE
        ("10.1.0.7", "238.2.1.1"), // a host of bd-a
        ("10.8.0.7", "238.3.1.1"), // outside, through eth9
        ("2001:db8:9::1", "ff3e::1:1"),
    ] {
        routing.rp.push(StaticRp {
            address: a(rp),
            groups: vec![IpNet::new(a(g), if a(g).is_ipv4() { 16 } else { 128 }).unwrap()],
            r#override: false,
        });
    }
    routing.ssm_ranges = vec![net("232.0.0.0/8")];
    let (mut e, t0, _) = engine(
        vec![
            bd_link("bd-a", 2, "10.1.0.1/24", false),
            link(
                "eth9",
                5,
                &["10.9.9.1/24", "2001:db8:9::1/64", "fe80::9/64"],
                cfg(false, true),
            ),
        ],
        routing,
    );
    e.handle(t0, rpf("10.1.0.7", "bd-a", None));
    e.handle(t0, rpf("10.8.0.7", "eth9", Some("10.9.9.2")));
    for g in [
        "238.1.1.1",
        "238.2.1.1",
        "238.3.1.1",
        "232.1.1.1",
        "224.0.0.9",
        "ff3e::1:1",
    ] {
        let hold = Duration::from_secs(210);
        let f = &mut e.fams[usize::from(a(g).is_ipv6())];
        f.tree.join(t0, Key::StarG(a(g)), 5, hold);
    }
    let got: Vec<_> = e
        .sg_interest()
        .into_iter()
        .map(|x| (x.source, x.group))
        .collect();
    let want = ["238.1.1.1", "238.2.1.1", "ff3e::1:1"].map(|g| (None, a(g)));
    assert_eq!(got, want);
    // An RP shared with another PE (Anycast-RP, on the loopback) is ours too.
    e.handle(t0, Input::Locals([a("10.8.0.7")].into()));
    assert_eq!(e.sg_interest().len(), 4);
    e.handle(t0, Input::Locals(BTreeSet::new()));
    // The join expires: withdrawn. No `peg` and no PIM domain: nothing.
    e.routing.oism.peg = false;
    assert_eq!(e.sg_interest(), []);
    e.routing.oism.peg = true;
    assert_eq!(e.sg_interest().len(), 3);
    e.poll(t0 + Duration::from_secs(211));
    assert_eq!(e.sg_interest(), []);
}

/// An IPv4 packet around `payload`.
fn ip4(src: &str, dst: &str, proto: u8, payload: &[u8]) -> Vec<u8> {
    let (s, d) = (a(src), a(dst));
    let (IpAddr::V4(s), IpAddr::V4(d)) = (s, d) else {
        panic!("v4")
    };
    let total = u16::try_from(20 + payload.len()).unwrap();
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&total.to_be_bytes());
    h.extend_from_slice(&[0, 0, 0, 0, 1, proto, 0, 0]);
    h.extend_from_slice(&s.octets());
    h.extend_from_slice(&d.octets());
    let c = igmp::checksum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

/// `IGMPv3` report with one record (`rtype`) for `group` and `sources`.
fn igmp3(rtype: u8, group: &str, sources: &[&str]) -> Vec<u8> {
    let IpAddr::V4(g) = a(group) else {
        panic!("v4")
    };
    let mut m = vec![0x22, 0, 0, 0, 0, 0, 0, 1, rtype, 0];
    m.extend_from_slice(&u16::try_from(sources.len()).unwrap().to_be_bytes());
    m.extend_from_slice(&g.octets());
    for s in sources {
        let IpAddr::V4(s) = a(s) else { panic!("v4") };
        m.extend_from_slice(&s.octets());
    }
    let c = igmp::checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

fn report(e: &mut Engine, now: Instant, ifindex: u32, from: &str, msg: &[u8]) -> Vec<Output> {
    e.handle(
        now,
        Input::Membership {
            v6: false,
            ifindex,
            source: a(from),
            data: ip4(from, "224.0.0.22", 2, msg),
        },
    )
}

fn pim(
    e: &mut Engine,
    now: Instant,
    ifindex: u32,
    from: &str,
    to: &str,
    m: &PimMessage,
) -> Vec<Output> {
    e.handle(
        now,
        Input::Pim {
            v6: false,
            ifindex,
            source: a(from),
            destination: Some(a(to)),
            ttl: 62,
            data: ip4(from, to, 103, &codec::encode(m, false)),
        },
    )
}

fn upcall(kind: UpcallKind, vif: u16, s: &str, g: &str) -> Input {
    Input::Upcall(Upcall {
        kind,
        vif,
        source: a(s),
        group: a(g),
        packet: if kind == UpcallKind::WholePkt {
            ip4(s, g, 17, &[0; 8])
        } else {
            Vec::new()
        },
    })
}

fn rpf(addr: &str, link: &str, neighbor: Option<&str>) -> Input {
    Input::Rpf {
        addr: a(addr),
        rpf: Some(Rpf {
            link: link.into(),
            neighbor: neighbor.map(a),
        }),
    }
}

fn mfcs(out: &[Output]) -> Vec<Mfc> {
    out.iter()
        .filter_map(|o| match o {
            Output::AddMfc(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

fn sent_pim(out: &[Output]) -> Vec<(u32, IpAddr, PimMessage)> {
    out.iter()
        .filter_map(|o| match o {
            Output::SendPim { ifindex, dst, data } => {
                Some((*ifindex, *dst, codec::decode(data, false).ok()?))
            }
            Output::SendPimFrom { dst, data, .. } => {
                Some((0, *dst, codec::decode(data, false).ok()?))
            }
            _ => None,
        })
        .collect()
}

fn engine(links: Vec<LinkInfo>, routing: MulticastRouting) -> (Engine, Instant, Vec<Output>) {
    let t0 = Instant::now();
    let mut e = Engine::new("rt1".into(), t0, 7);
    let mut out = e.handle(
        t0,
        Input::Routing(MulticastRouting {
            enabled: true,
            ..routing
        }),
    );
    out.extend(e.handle(t0, Input::Links(links)));
    (e, t0, out)
}

#[test]
fn igmp_only_routing_installs_and_idles_out() {
    let (mut e, t0, out) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24", "fe80::1/64"], cfg(true, false)),
            link("eth2", 3, &["10.2.0.1/24"], cfg(true, false)),
        ],
        MulticastRouting::default(),
    );
    assert!(out.contains(&Output::AddVif {
        v6: false,
        vif: 0,
        ifindex: Some(2),
        threshold: 1
    }));
    assert!(out.contains(&Output::JoinGroup {
        ifindex: 2,
        group: a("224.0.0.22")
    }));
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::EnslaveRegister { .. })),
        "no register VIF without PIM"
    );
    // Startup queries go out of every link.
    let q = e.poll(t0);
    assert!(q
        .iter()
        .any(|o| matches!(o, Output::SendMembership { ifindex: 2, .. })));

    let out = report(
        &mut e,
        t0,
        2,
        "10.1.0.9",
        &igmp3(1, "232.1.1.1", &["10.2.0.9"]),
    );
    assert_eq!(mfcs(&out).len(), 0);
    assert_eq!(e.membership(t0).len(), 1);
    // Our own report is ignored.
    report(&mut e, t0, 2, "10.1.0.1", &igmp3(2, "239.5.5.5", &[]));
    assert_eq!(e.membership(t0).len(), 1);

    // Installed at once from the arrival VIF, while the RPF is looked up.
    let out = e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.2.0.9", "232.1.1.1"));
    assert!(out.contains(&Output::Lookup(a("10.2.0.9"))));
    assert_eq!(
        mfcs(&out),
        [Mfc {
            source: a("10.2.0.9"),
            group: a("232.1.1.1"),
            iif: 1,
            oifs: vec![(0, 1)]
        }]
    );
    // The answer agrees: nothing to write.
    assert_eq!(mfcs(&e.handle(t0, rpf("10.2.0.9", "eth2", None))).len(), 0);
    assert_eq!(e.mroutes(t0)[0].oifs, ["eth1"]);
    assert_eq!(e.interfaces(t0).iter().filter(|i| !i.ipv6).count(), 2);
    // Same RPF again: nothing changes.
    assert_eq!(e.handle(t0, rpf("10.2.0.9", "eth2", None)).len(), 0);
    // A route change asks again.
    assert!(e
        .handle(t0, Input::RoutesChanged)
        .contains(&Output::Lookup(a("10.2.0.9"))));

    // Counters move, then stall: removed after FLOW_IDLE.
    let c = |n| Input::Counters {
        source: a("10.2.0.9"),
        group: a("232.1.1.1"),
        counts: Some((n, n * 10, 0)),
    };
    assert_eq!(e.handle(t0 + COUNTER_PERIOD, c(5)).len(), 0);
    assert_eq!(e.mroutes(t0)[0].packets, 5);
    let out = e.handle(t0 + COUNTER_PERIOD + FLOW_IDLE, c(5));
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::DelMfc { iif: 1, .. })));
    assert_eq!(e.mroutes(t0).len(), 0);
    // Counters of an unknown flow are ignored; a poll reads every flow.
    assert_eq!(e.handle(t0, c(1)).len(), 0);
    e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.2.0.9", "232.1.1.1"));
    let out = e.poll(t0 + COUNTER_PERIOD);
    assert!(out.contains(&Output::ReadCounters {
        source: a("10.2.0.9"),
        group: a("232.1.1.1")
    }));
    // A vanished entry (no counters) is dropped at once.
    let out = e.handle(
        t0,
        Input::Counters {
            source: a("10.2.0.9"),
            group: a("232.1.1.1"),
            counts: None,
        },
    );
    assert!(out.iter().any(|o| matches!(o, Output::DelMfc { .. })));

    // Link-local groups never get an entry; removing a link deletes its VIF.
    assert_eq!(
        e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.2.0.9", "224.0.0.5"))
            .len(),
        0
    );
    let out = e.handle(
        t0,
        Input::Links(vec![link("eth2", 3, &["10.2.0.1/24"], cfg(true, false))]),
    );
    assert!(out.contains(&Output::DelVif {
        v6: false,
        vif: 0,
        ifindex: Some(2)
    }));
    assert!(e.next_deadline().is_some());
}

fn neighbor_hello(e: &mut Engine, now: Instant, ifindex: u32, from: &str) {
    let h = PimMessage::Hello(Hello {
        holdtime: Some(105),
        dr_priority: Some(1),
        generation_id: Some(9),
        ..Hello::default()
    });
    pim(e, now, ifindex, from, "224.0.0.13", &h);
}

/// RFC 9625 section 6.1.4 (#1834): an SBD-SMET `(S,G)` for a source behind
/// a PIM neighbor is joined upstream like a local member; `(*,*)` joins
/// nothing.
#[test]
fn oism_remote_interest_joins_an_external_source_upstream() {
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            bd_link("sbd", 4, "10.9.0.1/24", true),
        ],
        MulticastRouting::default(),
    );
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    e.poll(t0);
    let joins = |out: &[Output]| -> Vec<IpAddr> {
        sent_pim(out)
            .into_iter()
            .filter_map(|(_, _, m)| match m {
                PimMessage::JoinPrune(j) => Some(j),
                _ => None,
            })
            .flat_map(|j| j.groups)
            .flat_map(|g| g.joins)
            .map(|x| x.addr)
            .collect()
    };
    let mut out = e.handle(t0, interest("sbd", &[(None, "0.0.0.0")]));
    assert_eq!(joins(&out), Vec::<IpAddr>::new());
    out = e.handle(t0, interest("sbd", &[(Some("10.8.0.9"), "232.1.1.1")]));
    out.extend(e.handle(t0, rpf("10.8.0.9", "eth1", Some("10.1.0.2"))));
    assert_eq!(joins(&out), [a("10.8.0.9")]);
}

#[test]
fn pim_ssm_joins_upstream_and_forwards_downstream_joins() {
    let (mut e, t0, out) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            link("eth2", 3, &["10.3.0.1/24"], cfg(true, false)),
        ],
        MulticastRouting::default(),
    );
    assert!(out.contains(&Output::EnslaveRegister { v6: false }));
    assert!(out.contains(&Output::JoinPim {
        v6: false,
        ifindex: 2
    }));
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    assert_eq!(e.neighbors(t0).len(), 1);
    // Our Hello answers a new neighbor at once.
    let out = e.poll(t0);
    assert!(sent_pim(&out)
        .iter()
        .any(|(i, _, m)| *i == 2 && matches!(m, PimMessage::Hello(_))));

    // A receiver on eth2 wants (S,G): a Join to the RPF neighbor on eth1.
    let mut out = report(
        &mut e,
        t0,
        3,
        "10.3.0.9",
        &igmp3(1, "232.1.1.1", &["10.9.9.9"]),
    );
    out.extend(e.handle(t0, rpf("10.9.9.9", "eth1", Some("10.1.0.2"))));
    let jp: Vec<JoinPrune> = sent_pim(&out)
        .into_iter()
        .filter_map(|(_, _, m)| match m {
            PimMessage::JoinPrune(j) => Some(j),
            _ => None,
        })
        .collect();
    assert_eq!(jp[0].upstream, a("10.1.0.2"));
    assert_eq!(jp[0].groups[0].joins[0].addr, a("10.9.9.9"));
    // Periodic refresh at the J/P interval.
    let out = e.poll(t0 + Duration::from_secs(61));
    assert!(sent_pim(&out)
        .iter()
        .any(|(_, _, m)| matches!(m, PimMessage::JoinPrune(_))));

    // The member leaves: a Prune goes up.
    let out = report(
        &mut e,
        t0,
        3,
        "10.3.0.9",
        &igmp3(6, "232.1.1.1", &["10.9.9.9"]),
    );
    let mut later = out;
    later.extend(e.poll(t0 + Duration::from_secs(5)));
    let pruned = sent_pim(&later).iter().any(|(_, _, m)| {
        matches!(m, PimMessage::JoinPrune(j) if j.groups.iter().any(|g| !g.prunes.is_empty()))
    });
    assert!(pruned, "{later:?}");

    // A downstream Join on eth1 makes eth1 an oif of a flow from eth2.
    let jp = PimMessage::JoinPrune(JoinPrune {
        upstream: a("10.1.0.1"),
        holdtime: 210,
        groups: vec![codec::JpGroup {
            group: a("232.2.2.2"),
            mask_len: 32,
            joins: vec![codec::EncodedSource {
                addr: a("10.3.0.7"),
                mask_len: 32,
                sparse: true,
                wildcard: false,
                rpt: false,
            }],
            prunes: vec![],
        }],
    });
    pim(&mut e, t0, 2, "10.1.0.2", "224.0.0.13", &jp);
    let out = e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.3.0.7", "232.2.2.2"));
    assert_eq!(mfcs(&out)[0].oifs, [(0, 1)]);
    e.handle(t0, rpf("10.3.0.7", "eth2", None));
    // A J/P to another router on the LAN is not ours.
    let other = PimMessage::JoinPrune(JoinPrune {
        upstream: a("10.1.0.3"),
        holdtime: 210,
        groups: vec![],
    });
    assert_eq!(
        pim(&mut e, t0, 2, "10.1.0.2", "224.0.0.13", &other).len(),
        0
    );
    // Undecodable PIM and a Goodbye Hello.
    assert_eq!(
        e.handle(
            t0,
            Input::Pim {
                v6: false,
                ifindex: 2,
                source: a("10.1.0.2"),
                destination: None,
                ttl: 1,
                data: vec![1, 2]
            }
        )
        .len(),
        0
    );
    let bye = PimMessage::Hello(Hello {
        holdtime: Some(0),
        ..Hello::default()
    });
    pim(&mut e, t0, 2, "10.1.0.2", "224.0.0.13", &bye);
    assert_eq!(e.neighbors(t0).len(), 0);
}

fn sm_engine() -> (Engine, Instant) {
    let routing = MulticastRouting {
        rp: vec![StaticRp {
            address: a("10.9.9.9"),
            groups: vec![net("239.0.0.0/8")],
            r#override: false,
        }],
        register_suppression: Some(20),
        ..MulticastRouting::default()
    };
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            link("eth2", 3, &["10.2.0.1/24"], cfg(true, false)),
        ],
        routing,
    );
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    (e, t0)
}

/// RFC 9625 section 6.1.4 (#1834): with `oism peg`, a domain without PIM
/// registers its sources only on its PEG DR.
#[test]
fn only_the_peg_dr_registers_a_domain_source() {
    let routing = MulticastRouting {
        rp: vec![StaticRp {
            address: a("10.9.9.9"),
            groups: vec![net("239.0.0.0/8")],
            r#override: false,
        }],
        ..MulticastRouting::default()
    };
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            bd_link("bd-a", 3, "10.2.0.1/24", false),
        ],
        routing,
    );
    let mut r = e.routing.clone();
    r.oism.enabled = true;
    r.oism.peg = true;
    e.handle(t0, Input::Routing(r));
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    e.handle(t0, rpf("10.9.9.9", "eth1", Some("10.1.0.2")));
    e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.2.0.9", "239.1.1.1"));
    e.handle(t0, rpf("10.2.0.9", "bd-a", None));
    let reg_vif = e.fams[0].register_vif.unwrap();
    assert_eq!(e.mroutes(t0)[0].register, "none");
    let out = e.handle(
        t0,
        Input::GatewayDr {
            domain: "bd-a".into(),
            dr: true,
        },
    );
    assert!(mfcs(&out)[0].oifs.contains(&(reg_vif, 1)), "{out:?}");
}

#[test]
fn first_hop_dr_registers_until_register_stop_then_probes() {
    let (mut e, t0) = sm_engine();
    assert_eq!(e.rp_hash(a("239.1.1.1")).rp, Some(a("10.9.9.9")));
    assert!(e.rp_hash(a("232.1.1.1")).ssm);
    e.handle(t0, rpf("10.9.9.9", "eth1", Some("10.1.0.2")));
    e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.2.0.9", "239.1.1.1"));
    let out = e.handle(t0, rpf("10.2.0.9", "eth2", None));
    let reg_vif = e.fams[0].register_vif.unwrap();
    assert!(mfcs(&out)[0].oifs.contains(&(reg_vif, 1)), "{out:?}");
    assert_eq!(e.mroutes(t0)[0].register, "join");
    // WHOLEPKT becomes a unicast Register to the RP.
    let out = e.handle(
        t0,
        upcall(UpcallKind::WholePkt, reg_vif, "10.2.0.9", "239.1.1.1"),
    );
    assert!(
        matches!(&sent_pim(&out)[..], [(0, rp, PimMessage::Register(r))] if *rp == a("10.9.9.9") && !r.null)
    );
    // Register-Stop: the register VIF leaves the oifs.
    let stop = PimMessage::RegisterStop(RegisterStop {
        group: a("239.1.1.1"),
        source: a("10.2.0.9"),
    });
    let out = pim(&mut e, t0, 2, "10.9.9.9", "10.1.0.1", &stop);
    assert!(!mfcs(&out)[0].oifs.iter().any(|(v, _)| *v == reg_vif));
    assert_eq!(
        e.handle(
            t0,
            upcall(UpcallKind::WholePkt, reg_vif, "10.2.0.9", "239.1.1.1")
        )
        .len(),
        0
    );
    // Suppression minus the probe time: a Null-Register.
    let out = e.poll(t0 + Duration::from_secs(16));
    assert!(sent_pim(&out)
        .iter()
        .any(|(_, _, m)| matches!(m, PimMessage::Register(r) if r.null)));
    assert_eq!(e.mroutes(t0)[0].register, "join-pending");
    // No Register-Stop within the probe time: registering again.
    let out = e.poll(t0 + Duration::from_secs(22));
    assert!(mfcs(&out)[0].oifs.contains(&(reg_vif, 1)));
}

#[test]
fn rp_answers_registers_and_switches_to_the_source_tree() {
    // We are the RP (10.9.9.9 on eth1); the source is behind eth2's neighbor... here on eth1's.
    let routing = MulticastRouting {
        rp: vec![StaticRp {
            address: a("10.1.0.1"),
            groups: vec![],
            r#override: false,
        }],
        ..MulticastRouting::default()
    };
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            link("eth2", 3, &["10.2.0.1/24"], cfg(true, true)),
        ],
        routing,
    );
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    let register = PimMessage::Register(Register {
        border: false,
        null: false,
        inner: ip4("10.7.0.9", "239.1.1.1", 17, &[0; 8]),
    });
    // No receiver: Register-Stop to the DR.
    let out = pim(&mut e, t0, 2, "10.1.0.2", "10.1.0.1", &register);
    assert!(
        matches!(&sent_pim(&out)[..], [(0, dr, PimMessage::RegisterStop(_))] if *dr == a("10.1.0.2"))
    );
    // A receiver on eth2 (we are its DR: no other PIM router there).
    report(&mut e, t0, 3, "10.2.0.9", &igmp3(2, "239.1.1.1", &[]));
    let mut out = pim(&mut e, t0, 2, "10.1.0.2", "10.1.0.1", &register);
    out.extend(e.handle(t0, rpf("10.7.0.9", "eth1", Some("10.1.0.2"))));
    // The RP joins the source.
    assert!(sent_pim(&out).iter().any(|(_, _, m)| matches!(m, PimMessage::JoinPrune(j) if j.groups[0].joins[0].addr == a("10.7.0.9"))));
    // Decapsulated data: entry from the register VIF to eth2.
    let reg_vif = e.fams[0].register_vif.unwrap();
    // The entry exists before any data (the Register made the flow).
    e.handle(
        t0,
        upcall(UpcallKind::NoCache, reg_vif, "10.7.0.9", "239.1.1.1"),
    );
    let installed = |e: &Engine| {
        e.fams[0]
            .flows
            .values()
            .next()
            .and_then(|f| f.installed.clone())
            .unwrap()
    };
    assert_eq!(installed(&e).iif, reg_vif);
    // Native data on RPF(S): the SPT bit, the iif moves in place.
    let out = e.handle(t0, upcall(UpcallKind::WrongVif, 0, "10.7.0.9", "239.1.1.1"));
    assert_eq!(mfcs(&out)[0].iif, 0);
    assert!(e.mroutes(t0).iter().any(|m| m.spt));
    // Now Registers get a Register-Stop.
    let out = pim(&mut e, t0, 2, "10.1.0.2", "10.1.0.1", &register);
    assert!(sent_pim(&out)
        .iter()
        .any(|(_, _, m)| matches!(m, PimMessage::RegisterStop(_))));
    // A malformed inner packet is ignored.
    let bad = PimMessage::Register(Register {
        border: false,
        null: false,
        inner: vec![0x45],
    });
    assert_eq!(pim(&mut e, t0, 2, "10.1.0.2", "10.1.0.1", &bad).len(), 0);
    assert_eq!(e.rp_set(t0).len(), 1);
}

/// `(source, ttl, destination, message)` of every send from a given address.
fn sent_from(out: &[Output]) -> Vec<(IpAddr, Option<u8>, IpAddr, PimMessage)> {
    out.iter()
        .filter_map(|o| match o {
            Output::SendPimFrom {
                source,
                ttl,
                dst,
                data,
            } => Some((*source, *ttl, *dst, codec::decode(data, false).ok()?)),
            _ => None,
        })
        .collect()
}

/// An Anycast-RP (#2066): 10.9.9.9 shared and 10.9.0.1 our own, both on the
/// loopback; peers 10.9.0.2 and 10.9.0.3.
fn anycast_engine() -> (Engine, Instant) {
    let routing = MulticastRouting {
        rp: vec![StaticRp {
            address: a("10.9.9.9"),
            groups: vec![net("239.0.0.0/8")],
            r#override: false,
        }],
        anycast_rp: vec![nos_proto::AnycastRp {
            address: a("10.9.9.9"),
            self_address: a("10.9.0.1"),
            peers: vec![a("10.9.0.2"), a("10.9.0.3")],
        }],
        register_suppression: Some(20),
        ..MulticastRouting::default()
    };
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            link("eth2", 3, &["10.2.0.1/24"], cfg(true, true)),
        ],
        routing,
    );
    let out = e.handle(
        t0,
        Input::Locals([a("10.9.9.9"), a("10.9.0.1"), a("2001:db8::1")].into()),
    );
    assert_eq!(out, []);
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    (e, t0)
}

fn data_register(null: bool) -> PimMessage {
    PimMessage::Register(Register {
        border: false,
        null,
        inner: ip4("10.7.0.9", "239.1.1.1", 17, &[0; 8]),
    })
}

fn joins_to(out: &[Output], addr: &str) -> bool {
    sent_pim(out).iter().any(|(_, _, m)| {
        matches!(m, PimMessage::JoinPrune(j)
            if j.groups.iter().any(|g| g.joins.iter().any(|x| x.addr == a(addr))))
    })
}

/// RFC 4610 section 3: the RP that gets the DR's Register copies it, data and
/// Null, to each peer from its own address with the received TTL; the DR
/// gets its Register-Stop from the shared address.
#[test]
fn anycast_rp_copies_a_drs_register_to_its_peers() {
    for null in [false, true] {
        let (mut e, t0) = anycast_engine();
        let out = pim(&mut e, t0, 2, "10.5.0.1", "10.9.9.9", &data_register(null));
        let sent = sent_from(&out);
        assert_eq!(sent.len(), 3, "{sent:?}");
        for (got, peer) in sent.iter().zip(["10.9.0.2", "10.9.0.3"]) {
            assert_eq!((got.0, got.1, got.2), (a("10.9.0.1"), Some(62), a(peer)));
            assert_eq!(got.3, data_register(null));
        }
        assert_eq!((sent[2].0, sent[2].2), (a("10.9.9.9"), a("10.5.0.1")));
        assert!(matches!(sent[2].3, PimMessage::RegisterStop(_)));
        // The Register-Stop of a peer changes nothing here.
        let stop = PimMessage::RegisterStop(RegisterStop {
            group: a("239.1.1.1"),
            source: a("10.7.0.9"),
        });
        assert_eq!(pim(&mut e, t0, 2, "10.9.0.2", "10.9.0.1", &stop), []);
    }
}

/// RFC 4610 section 3: a peer's Register is never copied (no loop), makes
/// `(S,G)` state without a receiver, and a later receiver joins the source.
#[test]
fn anycast_rp_keeps_a_peers_source_for_a_later_receiver() {
    let (mut e, t0) = anycast_engine();
    let reg = data_register(false);
    let out = pim(&mut e, t0, 2, "10.9.0.2", "10.9.0.1", &reg);
    let sent = sent_from(&out);
    assert_eq!(sent.len(), 1, "a Register-Stop, no copy: {sent:?}");
    assert_eq!((sent[0].0, sent[0].2), (a("10.9.0.1"), a("10.9.0.2")));
    let out = e.handle(t0, rpf("10.7.0.9", "eth1", Some("10.1.0.2")));
    assert!(!joins_to(&out, "10.7.0.9"), "no receiver, no join: {out:?}");
    assert_eq!(e.mroutes(t0)[0].oifs, Vec::<String>::new());
    // No packet ever moves the counters: a Null-Register keeps it.
    let c = Input::Counters {
        source: a("10.7.0.9"),
        group: a("239.1.1.1"),
        counts: Some((0, 0, 0)),
    };
    let t1 = t0 + Duration::from_secs(60);
    e.handle(t1, c.clone());
    assert_eq!(e.mroutes(t1).len(), 1, "3 * 20 + 5 s, not FLOW_IDLE");
    pim(&mut e, t1, 2, "10.9.0.2", "10.9.0.1", &data_register(true));
    e.handle(t1 + Duration::from_secs(64), c.clone());
    assert_eq!(e.mroutes(t1).len(), 1);
    // The receiver: the join goes out at once, with no new Register.
    let out = report(&mut e, t1, 3, "10.2.0.9", &igmp3(2, "239.1.1.1", &[]));
    assert!(joins_to(&out, "10.7.0.9"), "{out:?}");
    e.handle(t1 + Duration::from_secs(65), c);
    assert_eq!(e.mroutes(t1).len(), 0, "the keepalive ended");
}

/// A Register that is neither for the shared address nor from a peer is not
/// copied and does not loop.
#[test]
fn anycast_rp_does_not_copy_a_stray_register() {
    let (mut e, t0) = anycast_engine();
    for t in [t0, t0 + Duration::from_secs(1)] {
        let out = pim(&mut e, t, 2, "10.5.0.1", "10.9.0.1", &data_register(false));
        assert_eq!(sent_from(&out).len(), 1, "the Register-Stop only");
    }
}

/// An Anycast-RP that is its source's DR registers it to the peers itself
/// (RFC 4610 section 5.1: "or the router itself").
#[test]
fn anycast_rp_registers_its_own_source_to_its_peers() {
    let (mut e, t0) = anycast_engine();
    e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.2.0.9", "239.1.1.1"));
    let out = e.handle(t0, rpf("10.2.0.9", "eth2", None));
    let reg_vif = e.fams[0].register_vif.unwrap();
    assert!(mfcs(&out)[0].oifs.contains(&(reg_vif, 1)), "{out:?}");
    let out = e.handle(
        t0,
        upcall(UpcallKind::WholePkt, reg_vif, "10.2.0.9", "239.1.1.1"),
    );
    let to: Vec<_> = sent_from(&out).iter().map(|s| (s.0, s.2)).collect();
    let me = a("10.9.0.1");
    assert_eq!(to, [(me, a("10.9.0.2")), (me, a("10.9.0.3"))]);
    // Without the set the RP never registers.
    let mut r = e.routing.clone();
    r.anycast_rp.clear();
    let out = e.handle(t0, Input::Routing(r));
    assert!(!mfcs(&out)[0].oifs.contains(&(reg_vif, 1)), "{out:?}");
}

/// `register-source` (#2066): data and Null Registers leave from it.
#[test]
fn registers_leave_from_register_source() {
    let (mut e, t0) = sm_engine();
    let mut r = e.routing.clone();
    r.register_source = Some(a("10.2.0.1"));
    e.handle(t0, Input::Routing(r.clone()));
    e.handle(t0, upcall(UpcallKind::NoCache, 1, "10.2.0.9", "239.1.1.1"));
    e.handle(t0, rpf("10.2.0.9", "eth2", None));
    let reg_vif = e.fams[0].register_vif.unwrap();
    let whole = || upcall(UpcallKind::WholePkt, reg_vif, "10.2.0.9", "239.1.1.1");
    let want = (a("10.2.0.1"), None, a("10.9.9.9"));
    let sent = sent_from(&e.handle(t0, whole()));
    assert_eq!((sent[0].0, sent[0].1, sent[0].2), want);
    let stop = PimMessage::RegisterStop(RegisterStop {
        group: a("239.1.1.1"),
        source: a("10.2.0.9"),
    });
    pim(&mut e, t0, 2, "10.9.9.9", "10.2.0.1", &stop);
    let sent = sent_from(&e.poll(t0 + Duration::from_secs(16)));
    assert_eq!((sent[0].0, sent[0].1, sent[0].2), want);
    assert!(matches!(&sent[0].3, PimMessage::Register(x) if x.null));
    // An address of the other family does not apply.
    r.register_source = Some(a("2001:db8::1"));
    e.handle(t0, Input::Routing(r));
    e.poll(t0 + Duration::from_secs(22));
    let out = e.handle(t0, whole());
    assert!(
        matches!(&out[..], [Output::SendPim { ifindex: 0, .. }]),
        "{out:?}"
    );
}

/// Static SSM mapping (RFC 4604, #2066): an `IGMPv2` report joins `(S,G)`
/// upstream like an `IGMPv3` one; `show` names the Anycast-RP set.
#[test]
fn a_mapped_igmpv2_report_joins_the_source() {
    let (mut e, t0) = sm_engine();
    let mut r = e.routing.clone();
    r.ssm_map = vec![nos_proto::SsmMap {
        prefix: net("232.1.0.0/16"),
        sources: vec![a("10.7.0.9")],
    }];
    e.handle(t0, Input::Routing(r));
    e.handle(t0, rpf("10.7.0.9", "eth1", Some("10.1.0.2")));
    let v2 = |g: [u8; 4]| {
        let mut m = vec![0x16, 0, 0, 0, g[0], g[1], g[2], g[3]];
        let c = igmp::checksum(&m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        m
    };
    let out = report(&mut e, t0, 3, "10.2.0.9", &v2([232, 2, 1, 1]));
    assert!(!joins_to(&out, "10.7.0.9"), "no mapping for it");
    let out = report(&mut e, t0, 3, "10.2.0.9", &v2([232, 1, 1, 1]));
    assert!(joins_to(&out, "10.7.0.9"), "{out:?}");
    let m = &e.membership(t0)[0];
    assert_eq!((m.version, m.sources.clone()), (2, vec![a("10.7.0.9")]));
    let (e, t0) = anycast_engine();
    let rp = &e.rp_set(t0)[0];
    assert_eq!(rp.anycast_self, Some(a("10.9.0.1")));
    assert_eq!(rp.anycast_peers.len(), 2);
}

#[test]
fn last_hop_switches_to_the_spt_and_prunes_the_shared_tree() {
    let routing = MulticastRouting {
        rp: vec![StaticRp {
            address: a("10.9.9.9"),
            groups: vec![],
            r#override: false,
        }],
        ..MulticastRouting::default()
    };
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            link("eth4", 4, &["10.4.0.1/24"], cfg(false, true)),
            link("eth2", 3, &["10.2.0.1/24"], cfg(true, false)),
        ],
        routing,
    );
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    neighbor_hello(&mut e, t0, 4, "10.4.0.2");
    e.handle(t0, rpf("10.9.9.9", "eth4", Some("10.4.0.2")));
    // (*,G) receiver: a (*,G) join to the RP over eth4.
    let out = report(&mut e, t0, 3, "10.2.0.9", &igmp3(2, "239.1.1.1", &[]));
    assert!(sent_pim(&out).iter().any(|(i, _, m)| *i == 4
        && matches!(m, PimMessage::JoinPrune(j) if j.groups[0].joins[0].wildcard)));
    assert!(
        e.mroutes(t0).iter().any(|m| m.source.is_none())
            || e.fams[0].upstream.contains_key(&Up::StarG(a("239.1.1.1")))
    );
    // First packet on the shared tree: iif eth4, and an (S,G) join toward S over eth1.
    let first = e.handle(t0, upcall(UpcallKind::NoCache, 2, "10.7.0.9", "239.1.1.1"));
    let out = e.handle(t0, rpf("10.7.0.9", "eth1", Some("10.1.0.2")));
    let vif = |dev: &str| {
        e.fams[0]
            .links
            .values()
            .find(|l| l.device == dev)
            .unwrap()
            .vif
    };
    let (v1, v4, v2) = (vif("eth1"), vif("eth4"), vif("eth2"));
    assert_eq!(mfcs(&first)[0].iif, v4);
    assert!(sent_pim(&out)
        .iter()
        .any(|(i, _, m)| *i == 2 && matches!(m, PimMessage::JoinPrune(_))));
    // Data on eth1 (WRONGVIF): SPT bit, iif eth1, (S,G,rpt) prune to the RP.
    let out = e.handle(
        t0,
        upcall(UpcallKind::WrongVif, v1, "10.7.0.9", "239.1.1.1"),
    );
    assert_eq!(
        mfcs(&out)[0],
        Mfc {
            source: a("10.7.0.9"),
            group: a("239.1.1.1"),
            iif: v1,
            oifs: vec![(v2, 1)]
        }
    );
    assert!(sent_pim(&out).iter().any(|(i, _, m)| *i == 4 && matches!(m, PimMessage::JoinPrune(j) if j.groups[0].prunes.iter().any(|p| p.rpt && !p.wildcard))));
    // A WRONGVIF from elsewhere changes nothing.
    assert_eq!(
        e.handle(
            t0,
            upcall(UpcallKind::WrongVif, v4, "10.7.0.9", "239.1.1.1")
        )
        .len(),
        0
    );
    assert_eq!(
        e.handle(
            t0,
            upcall(UpcallKind::Other(9), v4, "10.7.0.9", "239.1.1.1")
        )
        .len(),
        0
    );
}

#[test]
fn bsr_candidate_elects_itself_and_feeds_the_rp_set() {
    let routing = MulticastRouting {
        bsr_candidates: vec![nos_proto::BsrCandidate {
            address: a("10.1.0.1"),
            priority: Some(100),
            hash_mask_len: None,
        }],
        rp_candidates: vec![nos_proto::RpCandidate {
            address: a("10.1.0.1"),
            priority: Some(5),
            groups: vec![],
            adv_period: Some(10),
        }],
        ..MulticastRouting::default()
    };
    let (mut e, t0, _) = engine(
        vec![link("eth1", 2, &["10.1.0.1/24"], cfg(false, true))],
        routing,
    );
    let mut sent = Vec::new();
    for s in [1, 5, 10, 20, 40, 70] {
        sent.extend(sent_pim(&e.poll(t0 + Duration::from_secs(s))));
    }
    assert!(
        sent.iter()
            .any(|(_, _, m)| matches!(m, PimMessage::Bootstrap(_))),
        "{sent:?}"
    );
    let b = e.bsr(t0 + Duration::from_secs(70));
    assert!(b[0].elected && b[0].bsr == Some(a("10.1.0.1")));
    assert_eq!(e.rp_hash(a("239.1.1.1")).rp, Some(a("10.1.0.1")));
    // A C-RP-Adv from another router reaches our RP-Set.
    let adv = PimMessage::CandidateRpAdv(codec::CandidateRpAdv {
        priority: 1,
        holdtime: 150,
        rp: a("10.1.0.7"),
        groups: vec![net("239.0.0.0/8")],
    });
    pim(
        &mut e,
        t0 + Duration::from_secs(71),
        2,
        "10.1.0.7",
        "10.1.0.1",
        &adv,
    );
    assert!(e
        .rp_set(t0 + Duration::from_secs(71))
        .iter()
        .any(|r| r.rp == a("10.1.0.7")));
    // PIM off: no BSR, register VIF deleted.
    let out = e.handle(
        t0,
        Input::Links(vec![link("eth1", 2, &["10.1.0.1/24"], cfg(true, false))]),
    );
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::DelVif { ifindex: None, .. })));
    assert_eq!(e.bsr(t0).len(), 0);
}

#[test]
fn encode_jp_flips_rpt_entries() {
    let t = Target {
        ifindex: 2,
        neighbor: a("10.1.0.2"),
        rp: Some(a("10.9.9.9")),
    };
    let (s, g) = (a("10.7.0.9"), a("239.1.1.1"));
    let jp = encode_jp(
        a("10.1.0.2"),
        210,
        &[(Up::StarG(g), t), (Up::SgRpt(s, g), t)],
        &[(Up::Sg(s, g), t)],
    );
    let grp = &jp.groups[0];
    assert!(grp.joins[0].wildcard && grp.joins[0].addr == a("10.9.9.9"));
    assert!(grp.prunes.iter().any(|p| p.rpt && p.addr == s));
    assert!(grp
        .prunes
        .iter()
        .any(|p| !p.rpt && !p.wildcard && p.addr == s));
    let back = encode_jp(a("10.1.0.2"), 210, &[], &[(Up::SgRpt(s, g), t)]);
    assert!(back.groups[0].joins[0].rpt);
    let v6 = encode_jp(
        a("fe80::2"),
        210,
        &[(Up::Sg(a("fd00::9"), a("ff3e::1")), t)],
        &[],
    );
    assert_eq!(v6.groups[0].mask_len, 128);
}

#[test]
fn params_follow_the_link_settings() {
    let mut c = cfg(true, false);
    c.query_interval = Some(30);
    c.last_member_query = Some(200);
    let p = params(&c, true);
    assert_eq!(
        (p.version, p.query_interval, p.last_member_query),
        (2, Duration::from_secs(30), Duration::from_millis(200))
    );
    assert_eq!(params(&c, false).version, 3);
    assert!(
        is_link_local(a("ff02::d"))
            && is_link_local(a("224.0.0.13"))
            && !is_link_local(a("ff0e::1"))
    );
}

#[test]
fn bootstrap_waits_for_its_rpf_then_floods_and_feeds_the_rp_set() {
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(false, true)),
            link("eth4", 4, &["10.4.0.1/24"], cfg(false, true)),
        ],
        MulticastRouting::default(),
    );
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    neighbor_hello(&mut e, t0, 4, "10.4.0.2");
    let bsm = PimMessage::Bootstrap(codec::Bootstrap {
        fragment_tag: 1,
        hash_mask_len: 30,
        priority: 50,
        bsr: a("10.9.0.1"),
        groups: vec![codec::BsrGroup {
            range: net("239.0.0.0/8"),
            rp_count: 1,
            rps: vec![codec::BsrRp {
                rp: a("10.9.0.7"),
                holdtime: 150,
                priority: 3,
            }],
        }],
        no_forward: false,
    });
    // RPF of the BSR unknown: kept, a lookup goes out.
    let out = pim(&mut e, t0, 2, "10.1.0.2", "224.0.0.13", &bsm);
    assert!(out.contains(&Output::Lookup(a("10.9.0.1"))));
    assert!(e.fams[0].pending_bsm.is_some());
    // An unrelated answer leaves it pending; the BSR's answer replays it.
    e.handle(t0, rpf("10.7.7.7", "eth4", Some("10.4.0.2")));
    assert!(e.fams[0].pending_bsm.is_some());
    let out = e.handle(t0, rpf("10.9.0.1", "eth1", Some("10.1.0.2")));
    assert!(e.fams[0].pending_bsm.is_none());
    // Flooded out of eth4 only, and the RP-Set has the BSR's RP.
    assert!(sent_pim(&out)
        .iter()
        .any(|(i, _, m)| *i == 4 && matches!(m, PimMessage::Bootstrap(_))));
    assert!(!sent_pim(&out)
        .iter()
        .any(|(i, _, m)| *i == 2 && matches!(m, PimMessage::Bootstrap(_))));
    assert_eq!(e.rp_hash(a("239.1.1.1")).rp, Some(a("10.9.0.7")));
    assert!(e.rp_set(t0).iter().any(|r| r.expires_secs > 0));
    assert_eq!(e.bsr(t0)[0].bsr, Some(a("10.9.0.1")));
    // Now known: a BSM from the wrong neighbor is not taken (no flood).
    let out = pim(&mut e, t0, 4, "10.4.0.2", "224.0.0.13", &bsm);
    assert_eq!(sent_pim(&out).len(), 0);
    // A unicast BSM is taken whatever its RPF.
    pim(&mut e, t0, 4, "10.4.0.2", "10.4.0.1", &bsm);
    // A C-RP-Adv to a non-BSR changes nothing.
    let adv = PimMessage::CandidateRpAdv(codec::CandidateRpAdv {
        priority: 1,
        holdtime: 150,
        rp: a("10.1.0.7"),
        groups: vec![],
    });
    assert_eq!(
        mfcs(&pim(&mut e, t0, 2, "10.1.0.2", "10.1.0.1", &adv)).len(),
        0
    );
    // Assert is not acted on; an IPv4 packet too short has no PIM message.
    let assert_msg = PimMessage::Assert(codec::Assert {
        group: a("239.1.1.1"),
        source: a("10.7.0.9"),
        rpt: false,
        metric_preference: 1,
        metric: 1,
    });
    assert_eq!(
        pim(&mut e, t0, 2, "10.1.0.2", "224.0.0.13", &assert_msg).len(),
        0
    );
    let short = Input::Pim {
        v6: false,
        ifindex: 2,
        source: a("10.1.0.2"),
        destination: None,
        ttl: 1,
        data: vec![0x45],
    };
    assert_eq!(e.handle(t0, short).len(), 0);
    // Our own packets are ignored.
    assert_eq!(
        pim(&mut e, t0, 2, "10.1.0.1", "224.0.0.13", &assert_msg).len(),
        0
    );
}

#[test]
fn neighbors_expire_the_dr_moves_and_lan_prunes_are_overridden() {
    let (mut e, t0, _) = engine(
        vec![
            link("eth1", 2, &["10.1.0.1/24"], cfg(true, true)),
            link("eth9", 9, &["10.9.0.1/24"], cfg(true, false)),
        ],
        MulticastRouting::default(),
    );
    // A higher address with DR priority: it becomes the DR.
    neighbor_hello(&mut e, t0, 2, "10.1.0.9");
    neighbor_hello(&mut e, t0, 2, "10.1.0.8");
    assert_eq!(
        e.interfaces(t0)
            .iter()
            .find(|i| i.interface == "eth1" && !i.ipv6)
            .unwrap()
            .dr,
        Some(a("10.1.0.9"))
    );
    // Hello and J/P on a link without PIM or unknown: ignored.
    neighbor_hello(&mut e, t0, 9, "10.9.0.2");
    neighbor_hello(&mut e, t0, 77, "10.9.0.2");
    let jp = |up: &str, prune: bool| {
        let s = codec::EncodedSource {
            addr: a("10.7.0.9"),
            mask_len: 32,
            sparse: true,
            wildcard: false,
            rpt: false,
        };
        PimMessage::JoinPrune(JoinPrune {
            upstream: a(up),
            holdtime: 210,
            groups: vec![codec::JpGroup {
                group: a("232.1.1.1"),
                mask_len: 32,
                joins: if prune { vec![] } else { vec![s.clone()] },
                prunes: if prune { vec![s] } else { vec![] },
            }],
        })
    };
    assert_eq!(
        pim(
            &mut e,
            t0,
            9,
            "10.9.0.2",
            "224.0.0.13",
            &jp("10.9.0.1", false)
        )
        .len(),
        0
    );
    assert_eq!(
        pim(
            &mut e,
            t0,
            77,
            "10.9.0.2",
            "224.0.0.13",
            &jp("10.9.0.1", false)
        )
        .len(),
        0
    );
    // We join (S,G) toward 10.1.0.9; another router prunes it: we rejoin at once.
    report(
        &mut e,
        t0,
        9,
        "10.9.0.5",
        &igmp3(1, "232.1.1.1", &["10.7.0.9"]),
    );
    e.handle(t0, rpf("10.7.0.9", "eth1", Some("10.1.0.9")));
    pim(
        &mut e,
        t0,
        2,
        "10.1.0.8",
        "224.0.0.13",
        &jp("10.1.0.9", true),
    );
    let out = e.poll(t0 + Duration::from_millis(10));
    assert!(sent_pim(&out)
        .iter()
        .any(|(_, _, m)| matches!(m, PimMessage::JoinPrune(_))));
    // A LAN prune addressed to us waits for the override interval.
    pim(
        &mut e,
        t0,
        2,
        "10.1.0.8",
        "224.0.0.13",
        &jp("10.1.0.1", false),
    );
    pim(
        &mut e,
        t0,
        2,
        "10.1.0.8",
        "224.0.0.13",
        &jp("10.1.0.1", true),
    );
    assert!(e.fams[0].tree.next_deadline().is_some());
    // The neighbors expire: down, and we are DR again.
    e.poll(t0 + Duration::from_secs(200));
    assert_eq!(e.neighbors(t0 + Duration::from_secs(200)).len(), 0);
    assert!(e
        .interfaces(t0)
        .iter()
        .any(|i| i.interface == "eth1" && i.is_dr));
}

#[test]
fn star_g_view_mld_and_link_changes() {
    let routing = MulticastRouting {
        rp: vec![StaticRp {
            address: a("10.9.9.9"),
            groups: vec![],
            r#override: false,
        }],
        ..MulticastRouting::default()
    };
    let (mut e, t0, _) = engine(
        vec![link(
            "eth1",
            2,
            &["10.1.0.1/24", "fe80::1/64"],
            cfg(true, true),
        )],
        routing,
    );
    neighbor_hello(&mut e, t0, 2, "10.1.0.2");
    let star = PimMessage::JoinPrune(JoinPrune {
        upstream: a("10.1.0.1"),
        holdtime: 210,
        groups: vec![codec::JpGroup {
            group: a("239.1.1.1"),
            mask_len: 32,
            joins: vec![codec::EncodedSource {
                addr: a("10.9.9.9"),
                mask_len: 32,
                sparse: true,
                wildcard: true,
                rpt: true,
            }],
            prunes: vec![],
        }],
    });
    pim(&mut e, t0, 2, "10.1.0.2", "224.0.0.13", &star);
    e.handle(t0, rpf("10.9.9.9", "eth1", Some("10.1.0.2")));
    let v = e.mroutes(t0);
    let sg = v.iter().find(|m| m.source.is_none()).unwrap();
    assert_eq!(
        (sg.rp, sg.rpf_neighbor, sg.oifs.clone()),
        (
            Some(a("10.9.9.9")),
            Some(a("10.1.0.2")),
            vec!["eth1".to_string()]
        )
    );
    // An MLDv2 report on the IPv6 side (link-local own address).
    let mut mld = vec![143, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0];
    mld.extend_from_slice(&"ff0e::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    e.handle(
        t0,
        Input::Membership {
            v6: true,
            ifindex: 2,
            source: a("fe80::9"),
            data: mld,
        },
    );
    assert!(e.membership(t0).iter().any(|m| m.group == a("ff0e::1")));
    // Undecodable IGMP, unknown link, a query from another router.
    assert_eq!(
        e.handle(
            t0,
            Input::Membership {
                v6: false,
                ifindex: 2,
                source: a("10.1.0.9"),
                data: vec![0x45]
            }
        )
        .len(),
        0
    );
    assert_eq!(
        report(&mut e, t0, 77, "10.1.0.9", &igmp3(2, "239.5.5.5", &[])).len(),
        0
    );
    let mut q = vec![0x11, 100, 0, 0, 0, 0, 0, 0, 2, 125, 0, 0];
    let c = igmp::checksum(&q);
    q[2..4].copy_from_slice(&c.to_be_bytes());
    e.handle(
        t0,
        Input::Membership {
            v6: false,
            ifindex: 2,
            source: a("10.1.0.0"),
            data: ip4("10.1.0.0", "224.0.0.1", 2, &q),
        },
    );
    assert!(!e.interfaces(t0).iter().find(|i| !i.ipv6).unwrap().querier);
    // Settings change in place, then PIM and IGMP go off the link.
    let mut c2 = cfg(true, true);
    c2.pim.dr_priority = Some(9);
    e.handle(
        t0,
        Input::Links(vec![link("eth1", 2, &["10.1.0.1/24", "fe80::1/64"], c2)]),
    );
    e.handle(
        t0,
        Input::Links(vec![link(
            "eth1",
            2,
            &["10.1.0.1/24", "fe80::1/64"],
            cfg(false, false),
        )]),
    );
    assert!(e.interfaces(t0).iter().all(|i| !i.pim && !i.membership));
    assert!(e.next_deadline().is_some());
}
