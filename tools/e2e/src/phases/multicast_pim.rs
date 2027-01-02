//! The PIM phases of the `multicast` group (#1827, #1830): `pim-ssm`
//! (two routers), `pim-sm`, `pim-bsr` and `pim-anycast-rp` (three routers). Hosts are the far
//! ends of veths in another router's netns, driven by `mcast_host.py`.

use anyhow::bail;
use nos_proto::{
    AnycastRp, BsrCandidate, Interface, InterfaceAddress, MulticastRouting, RpCandidate, SsmMap,
    StaticRoute, StaticRoutingInstance, StaticRp,
};
use serde_json::Value;

use super::multicast::{enable, has_group, host, link, mcast, stream, GROUP, GROUP_V6, SOURCE};
use crate::events::{kv1 as kv, milestone_matches, pat};
use crate::router::{log, Router, C};
use crate::world::World;

/// Adds static routes `(prefix, gateway)` to `rt1`'s static instance
/// (`mc-static` when `rt1` has none).
async fn statics(r: &Router, routes: &[(&str, &str)]) -> anyhow::Result<()> {
    let routes: Vec<StaticRoute> = routes
        .iter()
        .map(|(p, g)| serde_json::from_value(serde_json::json!({"subnet": p, "gateway": g})))
        .collect::<Result<_, _>>()?;
    r.edit(|c| {
        let t = c
            .routing_tables
            .iter_mut()
            .find(|t| t.name == "rt1")
            .ok_or_else(|| anyhow::anyhow!("no rt1"))?;
        let name = t
            .static_routing_instance
            .get_or_insert_with(|| "mc-static".into())
            .clone();
        if !c.static_routing_instances.iter().any(|i| i.name == name) {
            c.static_routing_instances.push(StaticRoutingInstance {
                name: name.clone(),
                ..Default::default()
            });
        }
        let i = c
            .static_routing_instances
            .iter_mut()
            .find(|i| i.name == name)
            .ok_or_else(|| anyhow::anyhow!("no {name}"))?;
        for r in routes {
            i.routes.retain(|x| x.subnet != r.subnet);
            i.routes.push(r);
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// Sends the host's report and waits for router-b to list `group` on `eth2`.
/// The one-shot report can arrive before router-b's `eth2` listens for IGMP/MLD
/// (the intermittent `pim-ssm` failure, #2035: membership stays `[]`). A report
/// is idempotent, so it is sent again until the state shows the group.
async fn join(w: &World, b: &Router, report: &[&str], group: &str) -> anyhow::Result<()> {
    crate::poll::until(30, &format!("router-b lists {group} on eth2"), || async {
        host(w, "router-a", report).await?;
        let (_, body) = b
            .rest(reqwest::Method::GET, "/v1/multicast/membership", None)
            .await?;
        let v: Value = serde_json::from_str(&body)?;
        Ok(has_group(&v, "eth2", group).then_some(()))
    })
    .await
}

fn neighbor_up(v: &Value, iface: &str, addr: &str) -> bool {
    v.as_array().is_some_and(|a| {
        a.iter()
            .any(|e| e["interface"] == iface && e["address"] == addr)
    })
}

fn sg_on(v: &Value, group: &str, iif: &str, oif: &str) -> bool {
    v.as_array().is_some_and(|x| {
        x.iter().any(|e| {
            e["group"] == group
                && e["iif"] == iif
                && e["oifs"]
                    .as_array()
                    .is_some_and(|o| o.iter().any(|i| i == oif))
        })
    })
}

/// `pim-ssm` (#1827): source LAN router-a `eth2` (router-b's `eth3` is the
/// source host), receiver LAN router-b `eth2` (router-a's `eth3` is the
/// receiver host), PIM on `eth1` between them.
pub async fn pim_ssm(w: &mut World) -> anyhow::Result<()> {
    const MAPPED: &str = "232.3.3.3";
    w.ensure_veth("eth1").await?;
    w.ensure_veth_to("router-a", "eth2", "router-b", "eth3")
        .await?;
    w.ensure_veth_to("router-b", "eth2", "router-a", "eth3")
        .await?;
    w.set_link("router-b", "eth3", true).await?;
    w.set_link("router-a", "eth3", true).await?;
    let (a, b) = (w.a()?, w.b()?);
    enable(
        a,
        vec![
            link("eth1", &["10.88.1.5/24", "fd88:1::5/64"], mcast(true)),
            link("eth2", &["10.88.2.1/24", "fd88:2::1/64"], mcast(false)),
        ],
        MulticastRouting::default(),
    )
    .await?;
    enable(
        b,
        vec![
            link("eth1", &["10.88.1.6/24", "fd88:1::6/64"], mcast(true)),
            link("eth2", &["10.88.3.1/24", "fd88:3::1/64"], mcast(false)),
        ],
        MulticastRouting {
            ssm_map: vec![SsmMap {
                prefix: "232.3.0.0/16".parse()?,
                sources: vec![SOURCE.parse()?],
            }],
            ..MulticastRouting::default()
        },
    )
    .await?;
    statics(
        b,
        &[("10.88.2.0/24", "10.88.1.5"), ("fd88:2::/64", "fd88:1::5")],
    )
    .await?;
    statics(
        a,
        &[("10.88.3.0/24", "10.88.1.6"), ("fd88:3::/64", "fd88:1::6")],
    )
    .await?;
    a.wait_state("/v1/pim/neighbors", 60, |v| {
        neighbor_up(v, "eth1", "10.88.1.6")
    })
    .await?;
    b.wait_state("/v1/pim/neighbors", 60, |v| {
        neighbor_up(v, "eth1", "10.88.1.5")
    })
    .await?;
    log("pim-ssm: neighbors up both ways");

    // The receiver joins (S,G); router-b joins toward router-a.
    let base = a.events.cursor();
    join(w, b, &["igmp3", "eth3", "10.88.3.2", GROUP, SOURCE], GROUP).await?;
    a.wait_pat(
        base,
        pat(
            "pim-join-received",
            &[
                kv("table", "rt1"),
                kv("interface", "eth1"),
                kv("from", "10.88.1.6"),
            ],
        ),
        20,
    )
    .await?;
    let (got, ttl) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        SOURCE,
        GROUP,
        100,
    )
    .await?;
    a.wait_state("/v1/mroute", 20, |v| sg_on(v, GROUP, "eth2", "eth1"))
        .await?;
    b.wait_state("/v1/mroute", 20, |v| sg_on(v, GROUP, "eth1", "eth2"))
        .await?;
    if got < 98 || ttl != 6 {
        bail!("receiver got {got} of 100 with ttl {ttl} (want 100 with ttl 6)");
    }

    // An IGMPv2 report in the SSM range without a mapping is ignored and counted.
    host(w, "router-a", &["igmp2", "eth3", "10.88.3.2", "232.2.2.2"]).await?;
    b.wait_state("/v1/multicast/interfaces", 20, |v| {
        v.as_array().is_some_and(|x| {
            x.iter().any(|e| {
                e["interface"] == "eth2"
                    && e["ipv6"] == false
                    && e["ssm_ignored"].as_u64() >= Some(1)
            })
        })
    })
    .await?;
    let v = b
        .wait_state("/v1/multicast/membership", 5, |_| true)
        .await?;
    if has_group(&v, "eth2", "232.2.2.2") {
        bail!("router-b lists the SSM group an IGMPv2 report joined: {v}");
    }

    // With an `ssm-map` (#2066) the IGMPv2 report joins (S,G): the stream
    // arrives, and the IGMPv2 leave takes it away again.
    join(w, b, &["igmp2", "eth3", "10.88.3.2", MAPPED], MAPPED).await?;
    let (got, _) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        SOURCE,
        MAPPED,
        50,
    )
    .await?;
    a.wait_state("/v1/mroute", 20, |v| sg_on(v, MAPPED, "eth2", "eth1"))
        .await?;
    if got < 45 {
        bail!("ssm-map: the IGMPv2 receiver got {got} of 50");
    }
    host(w, "router-a", &["igmp2-leave", "eth3", "10.88.3.2", MAPPED]).await?;
    b.wait_state("/v1/multicast/membership", 20, |v| {
        !has_group(v, "eth2", MAPPED)
    })
    .await?;

    // nos-mrouted restart on router-b: the neighbor comes back and, after the
    // host's next report, so does the traffic.
    w.dock.kill_process("router-b", "nos-mrouted").await?;
    b.wait_state("/v1/pim/neighbors", 90, |v| {
        neighbor_up(v, "eth1", "10.88.1.5")
    })
    .await?;
    join(w, b, &["igmp3", "eth3", "10.88.3.2", GROUP, SOURCE], GROUP).await?;
    let (got, _) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        SOURCE,
        GROUP,
        50,
    )
    .await?;
    if got < 45 {
        bail!("after the nos-mrouted restart the receiver got {got} of 50");
    }

    // Prune: the receiver leaves; router-a stops forwarding onto eth1.
    host(
        w,
        "router-a",
        &["igmp3-leave", "eth3", "10.88.3.2", GROUP, SOURCE],
    )
    .await?;
    a.wait_state("/v1/mroute", 40, |v| !sg_on(v, GROUP, "eth2", "eth1"))
        .await?;
    log("pim-ssm: the prune removed eth1 from router-a's entry");

    // One IPv6 SSM group end to end.
    join(
        w,
        b,
        &["mld2", "eth3", "fe80::3:2", GROUP_V6, "fd88:2::9"],
        GROUP_V6,
    )
    .await?;
    let (got6, _) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        "fd88:2::9",
        GROUP_V6,
        50,
    )
    .await?;
    if got6 < 45 {
        bail!("IPv6 SSM: the receiver got {got6} of 50");
    }
    Ok(())
}

/// The RP addresses of the triangle.
const RP_ADDRS: &[&str] = &["10.88.9.9/32", "fd88:9::9/128"];

fn static_rp(v4: &str, v6: &str) -> Vec<StaticRp> {
    vec![
        StaticRp {
            address: v4.parse().expect("constant"),
            groups: vec!["239.0.0.0/8".parse().expect("constant")],
            r#override: false,
        },
        StaticRp {
            address: v6.parse().expect("constant"),
            groups: vec!["ff0e::/16".parse().expect("constant")],
            r#override: false,
        },
    ]
}

/// Three routers: PIM links a-b (`eth1`), b-c (router-b `eth4`, router-c
/// `eth1`), c-a (router-c `eth2`, router-a `eth4`); router-c owns the RP
/// addresses `rp` (10.88.9.9 / fd88:9::9) on its `eth1`; router-a's `eth2` is the source LAN,
/// router-b's `eth2` the receiver LAN. The shared tree (b-c) and the source
/// tree (b-a) differ.
async fn triangle(w: &mut World, routing: &MulticastRouting, rp: &[&str]) -> anyhow::Result<()> {
    w.start(C, None, &[]).await?;
    w.ensure_veth("eth1").await?;
    w.ensure_veth_to("router-a", "eth2", "router-b", "eth3")
        .await?;
    w.ensure_veth_to("router-b", "eth2", "router-a", "eth3")
        .await?;
    w.ensure_veth_to("router-b", "eth4", "router-c", "eth1")
        .await?;
    w.ensure_veth_to("router-c", "eth2", "router-a", "eth4")
        .await?;
    w.set_link("router-b", "eth3", true).await?;
    w.set_link("router-a", "eth3", true).await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    enable(
        a,
        vec![
            link("eth1", &["10.88.1.5/24", "fd88:1::5/64"], mcast(true)),
            link("eth2", &["10.88.2.1/24", "fd88:2::1/64"], mcast(false)),
            link("eth4", &["10.88.6.5/24", "fd88:6::5/64"], mcast(true)),
        ],
        routing.clone(),
    )
    .await?;
    enable(
        b,
        vec![
            link("eth1", &["10.88.1.6/24", "fd88:1::6/64"], mcast(true)),
            link("eth2", &["10.88.3.1/24", "fd88:3::1/64"], mcast(false)),
            link("eth4", &["10.88.4.6/24", "fd88:4::6/64"], mcast(true)),
        ],
        routing.clone(),
    )
    .await?;
    enable(
        c,
        vec![
            link(
                "eth1",
                &[&["10.88.4.7/24", "fd88:4::7/64"], rp].concat(),
                mcast(true),
            ),
            link("eth2", &["10.88.6.7/24", "fd88:6::7/64"], mcast(true)),
        ],
        routing.clone(),
    )
    .await?;
    statics(
        a,
        &[
            ("10.88.9.9/32", "10.88.6.7"),
            ("fd88:9::9/128", "fd88:6::7"),
            ("10.88.3.0/24", "10.88.1.6"),
            ("fd88:3::/64", "fd88:1::6"),
            ("10.88.4.0/24", "10.88.6.7"),
        ],
    )
    .await?;
    statics(
        b,
        &[
            ("10.88.9.9/32", "10.88.4.7"),
            ("fd88:9::9/128", "fd88:4::7"),
            ("10.88.2.0/24", "10.88.1.5"),
            ("fd88:2::/64", "fd88:1::5"),
            ("10.88.6.0/24", "10.88.4.7"),
        ],
    )
    .await?;
    statics(
        c,
        &[
            ("10.88.2.0/24", "10.88.6.5"),
            ("fd88:2::/64", "fd88:6::5"),
            ("10.88.3.0/24", "10.88.4.6"),
            ("fd88:3::/64", "fd88:4::6"),
            ("10.88.1.0/24", "10.88.4.6"),
        ],
    )
    .await?;
    b.wait_state("/v1/pim/neighbors", 60, |v| {
        neighbor_up(v, "eth4", "10.88.4.7")
    })
    .await?;
    a.wait_state("/v1/pim/neighbors", 60, |v| {
        neighbor_up(v, "eth4", "10.88.6.7")
    })
    .await?;
    a.wait_state("/v1/pim/neighbors", 60, |v| {
        neighbor_up(v, "eth1", "10.88.1.6")
    })
    .await?;
    Ok(())
}

/// `pim-sm` (#1830): static RP router-c; Register, Register-Stop, the
/// SPT switch at router-b, the Null-Register, an IPv6 `ff0e::/16` group.
#[allow(clippy::many_single_char_names, reason = "router a, b, c")]
pub async fn pim_sm(w: &mut World) -> anyhow::Result<()> {
    let routing = MulticastRouting {
        rp: static_rp("10.88.9.9", "fd88:9::9"),
        register_suppression: Some(15),
        ..MulticastRouting::default()
    };
    triangle(w, &routing, RP_ADDRS).await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let h = b
        .wait_state("/v1/pim/rp-hash?table=rt1&group=239.1.1.1", 20, |v| {
            v["rp"] == "10.88.9.9"
        })
        .await?;
    log(format!("pim-sm: rp-hash {h}"));

    // Receiver (*,G) at router-b: the (*,G) join reaches the RP.
    let base_c = c.events.cursor();
    host(w, "router-a", &["igmp3", "eth3", "10.88.3.2", "239.1.1.1"]).await?;
    c.wait_pat(
        base_c,
        pat(
            "pim-join-received",
            &[
                kv("table", "rt1"),
                kv("interface", "eth1"),
                kv("from", "10.88.4.6"),
            ],
        ),
        20,
    )
    .await?;
    c.wait_state("/v1/mroute", 20, |v| {
        v.as_array().is_some_and(|x| {
            x.iter()
                .any(|e| e["group"] == "239.1.1.1" && e["source"].is_null())
        })
    })
    .await?;

    // The source starts: Register, shared tree, SPT at router-b, Register-Stop.
    let (stop, spt) = (a.events.cursor(), b.events.cursor());
    let (got, _) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        "10.88.2.9",
        "239.1.1.1",
        300,
    )
    .await?;
    b.wait_pat(
        spt,
        pat(
            "mroute-spt-switch",
            &[
                kv("table", "rt1"),
                kv("source", "10.88.2.9"),
                kv("group", "239.1.1.1"),
            ],
        ),
        20,
    )
    .await?;
    a.wait_pat(
        stop,
        pat(
            "pim-register-stop-received",
            &[
                kv("table", "rt1"),
                kv("source", "10.88.2.9"),
                kv("group", "239.1.1.1"),
            ],
        ),
        30,
    )
    .await?;
    b.wait_state("/v1/mroute", 20, |v| {
        v.as_array().is_some_and(|x| {
            x.iter().any(|e| {
                e["group"] == "239.1.1.1"
                    && e["source"] == "10.88.2.9"
                    && e["iif"] == "eth1"
                    && e["spt"] == true
            })
        })
    })
    .await?;
    if got < 290 {
        bail!("pim-sm: the receiver got {got} of 300 across register, shared tree and SPT");
    }
    log(format!(
        "pim-sm: {got} of 300 delivered through the iif flip"
    ));

    // After the shortened suppression (15 s) router-a probes with a
    // Null-Register, which the RP answers with a Register-Stop.
    let probe = pat(
        "pim-register-stop-sent",
        &[
            kv("table", "rt1"),
            kv("source", "10.88.2.9"),
            kv("group", "239.1.1.1"),
            kv("to", "10.88.6.5"),
        ],
    );
    let base = c.events.cursor();
    let _ = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        "10.88.2.9",
        "239.1.1.1",
        1000,
    )
    .await?;
    c.wait_pat(base, &probe, 30).await?;

    // IPv6 ff0e::/16 through the RP.
    host(w, "router-a", &["mld2", "eth3", "fe80::3:2", "ff0e::1:1"]).await?;
    // The (*,G) join must have reached the RP before the source starts, as
    // for IPv4 above: MLD report, PIM join and the RP's entry take longer
    // than the stream's 2 s head start on a loaded host (#2051).
    c.wait_state("/v1/mroute", 20, |v| {
        v.as_array().is_some_and(|x| {
            x.iter()
                .any(|e| e["group"] == "ff0e::1:1" && e["source"].is_null())
        })
    })
    .await?;
    let (got6, _) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        "fd88:2::9",
        "ff0e::1:1",
        200,
    )
    .await?;
    if got6 < 190 {
        bail!("pim-sm IPv6: the receiver got {got6} of 200");
    }
    Ok(())
}

/// `pim-bsr` (#1830): no static RP; router-c is the candidate RP and a
/// candidate BSR (priority 10), router-a a candidate BSR (priority 200).
/// router-b learns router-a as BSR and router-c as RP (the hash agrees);
/// once router-a withdraws, router-b re-elects router-c after BS_Timeout.
pub async fn pim_bsr(w: &mut World) -> anyhow::Result<()> {
    triangle(w, &MulticastRouting::default(), RP_ADDRS).await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let bsr = |addr: &str, prio: u8| BsrCandidate {
        address: addr.parse().expect("constant"),
        priority: Some(prio),
        hash_mask_len: None,
    };
    enable(
        c,
        vec![],
        MulticastRouting {
            rp_candidates: vec![RpCandidate {
                address: "10.88.9.9".parse().expect("constant"),
                priority: Some(10),
                groups: vec!["239.0.0.0/8".parse().expect("constant")],
                adv_period: Some(10),
            }],
            bsr_candidates: vec![bsr("10.88.9.9", 10)],
            ..MulticastRouting::default()
        },
    )
    .await?;
    enable(
        a,
        vec![],
        MulticastRouting {
            bsr_candidates: vec![bsr("10.88.6.5", 200)],
            ..MulticastRouting::default()
        },
    )
    .await?;
    b.wait_state("/v1/pim/bsr", 120, |v| {
        v.as_array()
            .is_some_and(|x| x.iter().any(|e| e["bsr"] == "10.88.6.5"))
    })
    .await?;
    b.wait_state("/v1/pim/rp", 120, |v| {
        v.as_array().is_some_and(|x| {
            x.iter()
                .any(|e| e["rp"] == "10.88.9.9" && e["source"] == "bsr")
        })
    })
    .await?;
    b.wait_state("/v1/pim/rp-hash?table=rt1&group=239.1.1.1", 20, |v| {
        v["rp"] == "10.88.9.9" && v["source"] == "bsr"
    })
    .await?;
    log("pim-bsr: router-a elected, router-b learned the RP-Set");
    enable(a, vec![], MulticastRouting::default()).await?;
    // timer: BS_Timeout 130
    b.wait_state("/v1/pim/bsr", 200, |v| {
        v.as_array()
            .is_some_and(|x| x.iter().any(|e| e["bsr"] == "10.88.9.9"))
    })
    .await?;
    log("pim-bsr: router-c re-elected after BS_Timeout");
    Ok(())
}

/// One Anycast-RP of the set: the loopback with its own addresses (and the
/// shared ones), and its `multicast-routing`.
async fn anycast_rp(r: &Router, own: [&str; 2], peer: [&str; 2], rp: bool) -> anyhow::Result<()> {
    let shared = ["10.88.9.9", "fd88:9::9"];
    let mut addrs: Vec<&str> = own.to_vec();
    if rp {
        addrs.extend(shared);
    }
    let lo = Interface {
        name: "loopback-rt1".into(),
        routing_table: Some("rt1".into()),
        addresses: addrs
            .iter()
            .map(|a| {
                Ok(InterfaceAddress {
                    address: a.parse::<std::net::IpAddr>()?.into(),
                    label: None,
                })
            })
            .collect::<anyhow::Result<_>>()?,
        ..Interface::default()
    };
    let mut set = Vec::new();
    for i in 0..2 {
        set.push(AnycastRp {
            address: shared[i].parse()?,
            self_address: own[i].parse()?,
            peers: vec![peer[i].parse()?],
        });
    }
    enable(
        r,
        vec![lo],
        MulticastRouting {
            rp: static_rp(shared[0], shared[1]),
            anycast_rp: if rp { set } else { vec![] },
            register_suppression: Some(15),
            ..MulticastRouting::default()
        },
    )
    .await
}

/// `pim-anycast-rp` (#2066, RFC 4610): router-b and router-c share the RP
/// address 10.88.9.9 / fd88:9::9 on their loopbacks. router-a, the source's
/// DR, registers (from `register-source`) to router-c, the near one; the
/// receiver is behind router-b, so only the copied Register can tell it of
/// the source. Then the shared address goes from router-c.
pub async fn pim_anycast_rp(w: &mut World) -> anyhow::Result<()> {
    const S4: &str = "10.88.2.9";
    const S6: &str = "fd88:2::9";
    const DR: &str = "10.88.2.1";
    const OWN_B: [&str; 2] = ["10.88.8.6", "fd88:8::6"];
    const OWN_C: [&str; 2] = ["10.88.8.7", "fd88:8::7"];
    let routing = MulticastRouting {
        rp: static_rp("10.88.9.9", "fd88:9::9"),
        register_suppression: Some(15),
        ..MulticastRouting::default()
    };
    triangle(w, &routing, &[]).await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    enable(
        a,
        vec![],
        MulticastRouting {
            register_source: Some(DR.parse()?),
            ..routing
        },
    )
    .await?;
    statics(
        b,
        &[
            ("10.88.8.7/32", "10.88.4.7"),
            ("fd88:8::7/128", "fd88:4::7"),
        ],
    )
    .await?;
    statics(
        c,
        &[
            ("10.88.8.6/32", "10.88.4.6"),
            ("fd88:8::6/128", "fd88:4::6"),
        ],
    )
    .await?;
    anycast_rp(b, OWN_B, OWN_C, true).await?;
    anycast_rp(c, OWN_C, OWN_B, true).await?;
    for (r, own) in [(b, OWN_B), (c, OWN_C)] {
        r.wait_state("/v1/pim/rp", 20, |v| {
            v.as_array().is_some_and(|x| {
                x.iter()
                    .any(|e| e["rp"] == "10.88.9.9" && e["anycast_self"] == own[0])
            })
        })
        .await?;
    }

    // router-c copies the DR's Register, router-b takes the copy.
    let (start_b, start_c) = (b.events.cursor(), c.events.cursor());
    let copied = |group: &str, from: &str| {
        pat(
            "pim-anycast-register-copied",
            &[kv("table", "rt1"), kv("group", group), kv("from", from)],
        )
    };
    let from_peer = |group: &str, peer: &str| {
        pat(
            "pim-anycast-register-from-peer",
            &[kv("table", "rt1"), kv("group", group), kv("peer", peer)],
        )
    };
    join(
        w,
        b,
        &["igmp3", "eth3", "10.88.3.2", "239.1.1.1"],
        "239.1.1.1",
    )
    .await?;
    let (got, ttl) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        S4,
        "239.1.1.1",
        100,
    )
    .await?;
    c.wait_pat(start_c, copied("239.1.1.1", DR), 20).await?;
    b.wait_pat(start_b, from_peer("239.1.1.1", OWN_C[0]), 20)
        .await?;
    if got < 95 || ttl != 6 {
        bail!("pim-anycast-rp: router-b's receiver got {got} of 100 with ttl {ttl} (want >= 95, ttl 6)");
    }
    log("pim-anycast-rp: the far RP's receiver gets the source registered at the near RP");

    // Without a receiver the far RP still keeps (S,G), for a later join.
    stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        S4,
        "239.1.1.2",
        25,
    )
    .await?;
    b.wait_state("/v1/mroute", 20, |v| {
        v.as_array().is_some_and(|x| {
            x.iter().any(|e| {
                e["group"] == "239.1.1.2"
                    && e["source"] == S4
                    && e["oifs"].as_array().is_some_and(Vec::is_empty)
            })
        })
    })
    .await?;
    join(
        w,
        b,
        &["igmp3", "eth3", "10.88.3.2", "239.1.1.2"],
        "239.1.1.2",
    )
    .await?;
    let (got, _) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        S4,
        "239.1.1.2",
        50,
    )
    .await?;
    if got < 45 {
        bail!("pim-anycast-rp: a later receiver of a known source got {got} of 50");
    }

    // No loop: router-b never copies what it got from its peer, so router-c
    // never hears a Register from router-b. The marker is router-c's copy of
    // a Null-Register, which comes after the suppression time.
    let null = [kv("group", "239.1.1.2"), kv("null", "true")];
    c.events
        .none_before(
            start_c,
            "the copy of a Null-Register",
            60,
            |e| milestone_matches(e, "pim-anycast-register-from-peer", &[]),
            |e| milestone_matches(e, "pim-anycast-register-copied", &null),
        )
        .await?;
    let back = b.events.count_since(start_b, |e| {
        milestone_matches(e, "pim-anycast-register-copied", &[])
    });
    if back != 0 {
        bail!("pim-anycast-rp: router-b copied {back} Registers of its peer");
    }

    // IPv6 the same way.
    let cur_b = b.events.cursor();
    join(
        w,
        b,
        &["mld2", "eth3", "fe80::3:2", "ff0e::1:1"],
        "ff0e::1:1",
    )
    .await?;
    let (got6, hlim) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        S6,
        "ff0e::1:1",
        100,
    )
    .await?;
    b.wait_pat(cur_b, from_peer("ff0e::1:1", OWN_C[1]), 20)
        .await?;
    if got6 < 95 || hlim != 6 {
        bail!("pim-anycast-rp IPv6: the receiver got {got6} of 100 with hop limit {hlim}");
    }

    // The near RP loses the shared address: the unicast route moves to
    // router-b (here by hand, an IGP does it), which now gets the Registers.
    anycast_rp(c, OWN_C, OWN_B, false).await?;
    statics(a, &[("10.88.9.9/32", "10.88.1.6")]).await?;
    let cur_b = b.events.cursor();
    join(
        w,
        b,
        &["igmp3", "eth3", "10.88.3.2", "239.1.1.3"],
        "239.1.1.3",
    )
    .await?;
    let (got, _) = stream(
        w,
        ("router-b", "eth3"),
        ("router-a", "eth3"),
        S4,
        "239.1.1.3",
        100,
    )
    .await?;
    b.wait_pat(cur_b, copied("239.1.1.3", DR), 20).await?;
    if got < 95 {
        bail!("pim-anycast-rp: after the failover the receiver got {got} of 100");
    }
    log("pim-anycast-rp: router-b serves the shared address after router-c lost it");
    Ok(())
}
