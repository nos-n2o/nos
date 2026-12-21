//! `route-leak` (#1762): route leaking between routing tables on router-a.
//! `leak-src` (a loopback, a VLAN subinterface of `eth1` and two statics)
//! and `leak-dst` (`eth1` itself, facing router-b's `rt1`) import each
//! other; `leak-3` imports `leak-dst` only. The PBR steps of #1790 are added
//! here too (commit 3).

use anyhow::{bail, Context as _};
use nos_proto::schema::{Acl, AclAction, AclRule};
use nos_proto::{
    Config, InterfaceAddress, PolicyDefinition, RouteImport, RoutingTable, StaticRoute,
    StaticRoutingInstance, Subinterface,
};
use reqwest::Method;
use serde_json::Value;

use super::ping::eth1;
use crate::events::RoutePat;
use crate::events::{kv1 as kv, pat, Pat};
use crate::router::{log, Router, A, B};
use crate::world::World;

const SRC: &str = "leak-src";
const DST: &str = "leak-dst";
const THIRD: &str = "leak-3";
/// router-a's `eth1` (in `leak-dst`) and router-b's (in `rt1`).
const NET_A: &str = "10.79.0.1/29";
const NET_B: &str = "10.79.0.2/29";
const LINK: &str = "10.79.0.0/29";
const IP_A: &str = "10.79.0.1";
/// `leak-src`'s loopback, the forwarding target.
const LOOP: &str = "10.77.0.1/32";
const LOOP_IP: &str = "10.77.0.1";
/// `leak-src`'s VLAN subinterface of `eth1` (nothing on the far side).
const SRC_TAG: u16 = 3771;
const SRC_NET: &str = "10.77.5.1/29";
const SRC_GW: &str = "10.77.5.2";
/// Two statics of `leak-src`: the policy lets `P1` through, not `P2`.
const P1: &str = "10.77.1.0/24";
const P2: &str = "10.77.2.0/24";
const POLICY: &str = "leak-filter";

fn table(name: &str, imports: &[(&str, Option<&str>)]) -> RoutingTable {
    RoutingTable {
        name: name.into(),
        import_routes: imports
            .iter()
            .map(|(from, policy)| RouteImport {
                from: (*from).into(),
                policy: policy.map(String::from),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

fn static_route(subnet: &str) -> StaticRoute {
    StaticRoute {
        subnet: subnet.parse().unwrap(),
        gateway: SRC_GW.parse().unwrap(),
        ..Default::default()
    }
}

/// The leak tables, interfaces, statics and policy of router-a.
fn leak_config(c: &mut Config) -> anyhow::Result<()> {
    c.policy_definitions.push(PolicyDefinition {
        name: POLICY.into(),
        source: format!("if this.prefix in {P2}:\n    reject\naccept\n"),
    });
    c.static_routing_instances.push(StaticRoutingInstance {
        name: SRC.into(),
        routes: vec![static_route(P1), static_route(P2)],
    });
    let mut src = table(SRC, &[(DST, None)]);
    src.static_routing_instance = Some(SRC.into());
    c.routing_tables.push(src);
    c.routing_tables.push(table(DST, &[(SRC, Some(POLICY))]));
    c.routing_tables.push(table(THIRD, &[(DST, None)]));
    c.interfaces.push(nos_proto::Interface {
        name: format!("loopback-{SRC}"),
        addresses: vec![InterfaceAddress {
            address: LOOP.parse().unwrap(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let eth1 = c
        .interfaces
        .iter_mut()
        .find(|i| i.name == "eth1")
        .context("router-a has no eth1")?;
    for s in &mut eth1.subinterfaces {
        if s.tag == 0 {
            s.routing_table = Some(DST.into());
        }
    }
    eth1.subinterfaces.push(Subinterface {
        tag: SRC_TAG,
        addresses: vec![InterfaceAddress {
            address: SRC_NET.parse().unwrap(),
            ..Default::default()
        }],
        routing_table: Some(SRC.into()),
        ..Default::default()
    });
    Ok(())
}

/// The candidate of `source` for `prefix` in `table`'s REST view.
fn candidate<'a>(v: &'a Value, prefix: &str, source: &str) -> Option<&'a Value> {
    v["items"]
        .as_array()?
        .iter()
        .find(|p| p["prefix"] == prefix)?["candidates"]
        .as_array()?
        .iter()
        .find(|c| c["source"] == source)
}

fn leaked_from(v: &Value, prefix: &str, from: &str) -> bool {
    candidate(v, prefix, "Leak").is_some_and(|c| c["leaked_from"] == from)
}

/// `table`'s VRF device and kernel table id (`GET /v1/routes/{table}/summary`).
pub(super) async fn vrf_of(a: &Router, table: &str) -> anyhow::Result<(String, u64)> {
    let v = a
        .wait_state(&format!("/v1/routes/{table}/summary"), 60, |v| {
            v["vrf"].is_string() && v["kernel_table"].is_u64()
        })
        .await?;
    Ok((
        v["vrf"].as_str().unwrap_or_default().to_string(),
        v["kernel_table"].as_u64().unwrap_or_default(),
    ))
}

/// Three echo replies from router-b's `rt1` to `host` (`POST /v1/ping`).
async fn ping_from_b(b: &Router, host: &str) -> anyhow::Result<()> {
    let body = format!(
        r#"{{"host":"{host}","routing_table":"rt1","count":3,"interval_ms":200,"timeout_ms":1000}}"#
    );
    let mut last = String::new();
    for _ in 0..30 {
        let (s, out) = b.rest(Method::POST, "/v1/ping", Some(&body)).await?;
        if s == 200 && out.matches("event: reply").count() == 3 {
            return Ok(());
        }
        last = format!("{s}: {out}");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    bail!("router-b never got 3 replies from {host}: {last}")
}

/// PBR (#1790): one ACL on router-a's `eth1` (in `leak-dst`), permit
/// rules `routing-table leak-src` (slot 1) and `next-hop 10.77.5.2` (slot 2).
const ACL: &str = "pbr";
const NH: &str = "10.77.5.2";
const NH_NET: &str = "10.77.9.0/24";
const NH_HOST: &str = "10.77.9.1";
fn pbr_up() -> Pat {
    pat(
        "pbr-installed",
        &[kv("rules", "3"), kv("routes", "1"), kv("pending", "0")],
    )
}

fn pbr_rule(name: &str, dst: &str, nh: Option<&str>, table: Option<&str>) -> AclRule {
    AclRule {
        name: name.into(),
        action: AclAction::Permit,
        destination: Some(dst.parse().unwrap()),
        next_hop: nh.map(|n| n.parse().unwrap()),
        routing_table: table.map(String::from),
        ..Default::default()
    }
}

/// One `ip` command on router-a (iproute2 in the lab image).
async fn ip(w: &World, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = vec!["ip"];
    cmd.extend(args);
    let (code, out) = w.dock.exec("router-a", &cmd).await?;
    if code != 0 {
        bail!("{} failed ({code}): {out}", cmd.join(" "));
    }
    Ok(out)
}

/// `rule`'s packet counter in `GET /v1/acl/pbr` reaches at least 1.
async fn counted(a: &Router, rule: &str) -> anyhow::Result<()> {
    a.wait_state(&format!("/v1/acl/{ACL}"), 30, |v| {
        v["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|r| r["name"] == rule && r["packets"].as_u64() > Some(0))
    })
    .await
    .map(drop)
}

/// One echo request burst from router-b's `rt1`, answered or not.
async fn ping_once(b: &Router, host: &str) -> anyhow::Result<()> {
    let body = format!(
        r#"{{"host":"{host}","routing_table":"rt1","count":2,"interval_ms":200,"timeout_ms":500}}"#
    );
    b.rest(Method::POST, "/v1/ping", Some(&body))
        .await
        .map(drop)
}

/// Sets (`on`) or clears the address of `leak-src`'s VLAN subinterface,
/// the connected subnet of the PBR next hop.
fn src_net(on: bool) -> impl FnOnce(&mut Config) -> anyhow::Result<()> {
    move |c: &mut Config| {
        let s = c
            .interfaces
            .iter_mut()
            .find(|i| i.name == "eth1")
            .and_then(|i| i.subinterfaces.iter_mut().find(|s| s.tag == SRC_TAG))
            .context("eth1 vlan subinterface")?;
        s.addresses = if on {
            vec![InterfaceAddress {
                address: SRC_NET.parse().unwrap(),
                ..Default::default()
            }]
        } else {
            Vec::new()
        };
        Ok(())
    }
}

async fn pbr(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    log("pbr: an acl in on eth1 steers 10.77.0.1 to table leak-src and 10.77.9.0/24 to 10.77.5.2");
    let compiled = pat("compiled-acl", &[kv("acl", &format!("{ACL}"))]);
    let attached = pat(
        "acl-attached",
        &[
            kv("interface", "eth1"),
            kv("direction", "in"),
            kv("acl", &format!("{ACL}")),
        ],
    );
    let (base_c, base_a) = (a.events.cursor(), a.events.cursor());
    a.edit(|c| {
        c.acls.push(Acl {
            name: ACL.into(),
            default_action: AclAction::Permit,
            rules: vec![
                pbr_rule("via-table", LOOP, None, Some(SRC)),
                pbr_rule("via-nh", NH_NET, Some(NH), None),
            ],
        });
        let eth1 = c
            .interfaces
            .iter_mut()
            .find(|i| i.name == "eth1")
            .context("router-a has no eth1")?;
        eth1.acl_in = Some(ACL.into());
        Ok(())
    })
    .await?;
    a.wait_pat(base_c, &compiled, 30).await?;
    a.wait_pat(base_a, &attached, 30).await?;
    a.wait_pat(crate::events::Cursor::START, pbr_up(), 60)
        .await?;

    log("kernel: the fwmark rules in the pbr band, the private table's route");
    let rules = ip(w, &["rule", "show"]).await?;
    let id = vrf_of(a, SRC).await?.1.to_string();
    for (pref, mark, table) in [("501", "0x10000", id.as_str()), ("502", "0x20000", "20002")] {
        let ok = rules.lines().any(|l| {
            l.starts_with(&format!("{pref}:"))
                && l.contains(&format!("fwmark {mark}/0xff0000"))
                && l.trim_end().ends_with(&format!("lookup {table}"))
        });
        if !ok {
            bail!("ip rule show has no pref {pref} fwmark {mark} lookup {table}: {rules}");
        }
    }
    let route = ip(w, &["route", "show", "table", "20002"]).await?;
    if !route.contains(&format!("default via {NH} dev eth1.{SRC_TAG}")) {
        bail!("table 20002: {route}");
    }

    log("traffic: router-b's pings are counted on each pbr rule; the table one is answered");
    ping_from_b(b, LOOP_IP).await?;
    counted(a, "via-table").await?;
    ping_once(b, NH_HOST).await?;
    counted(a, "via-nh").await?;

    log("the next hop's subnet removed: pbr pending, no route; restored: back");
    let pending = pat(
        "pbr-pending",
        &[kv("acl", &format!("{ACL}")), kv("rule", "via-nh")],
    );
    let base_p = a.events.cursor();
    a.edit(src_net(false)).await?;
    a.wait_pat(base_p, &pending, 30).await?;
    let route = ip(w, &["route", "show", "table", "20002"]).await?;
    if !route.trim().is_empty() {
        bail!("table 20002 keeps a route to an unreachable next hop: {route}");
    }
    // Normal forwarding is untouched.
    ping_from_b(b, LOOP_IP).await?;
    let base_i = a.events.cursor();
    a.edit(src_net(true)).await?;
    a.wait_pat(base_i, pbr_up(), 30).await
}

pub async fn route_leak(w: &mut World) -> anyhow::Result<()> {
    w.link_veths().await?;
    let (a, b) = (w.a()?, w.b()?);
    let flaps = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    a.provision_flags(&eth1(A, NET_A)).await?;
    b.provision_flags(&eth1(B, NET_B)).await?;
    // router-b reaches leak-src's loopback through router-a's leak-dst.
    b.edit(|c| {
        let rt1 = c
            .routing_tables
            .iter_mut()
            .find(|t| t.name == "rt1")
            .context("router-b has no rt1")?;
        let sri = rt1
            .static_routing_instance
            .get_or_insert_with(|| "leak-back".into())
            .clone();
        if !c.static_routing_instances.iter().any(|s| s.name == sri) {
            c.static_routing_instances.push(StaticRoutingInstance {
                name: sri.clone(),
                routes: Vec::new(),
            });
        }
        let s = c
            .static_routing_instances
            .iter_mut()
            .find(|s| s.name == sri)
            .context("static routing instance")?;
        s.routes.push(StaticRoute {
            subnet: "10.77.0.0/16".parse().unwrap(),
            gateway: IP_A.parse().unwrap(),
            ..Default::default()
        });
        Ok(())
    })
    .await?;
    let added = RoutePat {
        prefix: P1,
        installed: true,
        source: Some("Leak"),
        next_hops: None,
        backup: None,
        discard: None,
    };
    let base_added = a.events.cursor();

    log("leak-src and leak-dst import each other, leak-3 imports leak-dst");
    a.edit(leak_config).await?;
    let dst_routes = format!("/v1/routes/{DST}");
    a.wait_state(&dst_routes, 90, |v| {
        leaked_from(v, P1, SRC) && leaked_from(v, LOOP, SRC) && candidate(v, P2, "Leak").is_none()
    })
    .await?;
    a.wait_route_pat(base_added, &added, 30).await?;
    let (src_vrf, _) = vrf_of(a, SRC).await?;
    let (_, dst_id) = vrf_of(a, DST).await?;
    let kernel = ip(w, &["route", "show", "table", &dst_id.to_string()]).await?;
    if !kernel
        .lines()
        .any(|l| l.starts_with(P1) && l.contains(&format!("dev {src_vrf}")))
    {
        bail!("leak-dst's kernel table has no {P1} dev {src_vrf}: {kernel}");
    }
    if kernel.lines().any(|l| l.starts_with(P2)) {
        bail!("the policy-rejected {P2} reached leak-dst's kernel table: {kernel}");
    }

    log("forwarding: router-b pings leak-src's loopback through leak-dst (mutual import, no loop)");
    a.wait_state(&format!("/v1/routes/{SRC}"), 60, |v| {
        leaked_from(v, LINK, DST)
    })
    .await?;
    ping_from_b(b, LOOP_IP).await?;

    log("no transitive leak: leak-3 gets leak-dst's own prefix, not what leak-dst imported");
    let third = a
        .wait_state(&format!("/v1/routes/{THIRD}"), 60, |v| {
            leaked_from(v, LINK, DST)
        })
        .await?;
    if candidate(&third, P1, "Leak").is_some() || candidate(&third, LOOP, "Leak").is_some() {
        bail!("leak-3 got a route leak-dst only imported: {third}");
    }

    pbr(w).await?;
    let (a, b) = (w.a()?, w.b()?);

    log("a nos-ribd of leak-src killed: leak-dst keeps the leaked routes");
    let removed_loop = RoutePat {
        prefix: LOOP,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let base_removed = a.events.cursor();
    let snapshot = pat(
        "leaked-routes-snapshot",
        &[
            kv("table", &format!("{DST}")),
            kv("from", &format!("{SRC}")),
        ],
    );
    let base_snapshot = a.events.cursor();
    w.dock
        .kill_process_matching("router-a", "nos-ribd", &format!("--table {SRC}"))
        .await?;
    a.wait_pat(base_snapshot, &snapshot, 90).await?;
    a.assert_no_route_pat(base_removed, &removed_loop)?;

    log("the source static removed: it leaves leak-dst");
    let removed = RoutePat {
        prefix: P1,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let base_removed = a.events.cursor();
    a.edit(|c| {
        for s in &mut c.static_routing_instances {
            if s.name == SRC {
                s.routes.retain(|r| r.subnet.to_string() != P1);
            }
        }
        Ok(())
    })
    .await?;
    a.wait_route_pat(base_removed, &removed, 60).await?;
    a.wait_state(&dst_routes, 30, |v| candidate(v, P1, "Leak").is_none())
        .await?;

    a.assert_no_flap(&flaps.0).await?;
    b.assert_no_flap(&flaps.1).await?;
    a.established().await
}
