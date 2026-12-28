//! `srv6-l3vpn` (#1862): BGP L3VPN over `SRv6` (RFC 9252) between router-a and
//! router-b, NOS to NOS, on the `vpn-dataplane` topology (a CE host behind
//! each PE's `eth1` in `VPN_TABLE`). Each PE has a locator, an End SID and an
//! End.DT46 SID for the VRF; IS-IS (RFC 9352) carries the locators over
//! `eth0`; the VPN session carries the SID in the Prefix-SID attribute.
//! Waits are on the typed `srv6-sid-installed` milestone and `RouteChanged`
//! events; the oracles are `GET /v1/routes`, `GET /v1/bgp/vpnv4`, the kernel
//! routes (`ip -6 route`) and `GET /v1/capture` (what is on the wire).

use anyhow::{bail, ensure, Context as _};
use nos_proto::{EventKind, TelemetryEvent};

use super::bgp::{dp_base, ping_until, vpn_dp_setup_with, vpn_dp_teardown};
use super::capture::{open, parse_pcapng};
use crate::consts::*;
use crate::events::{milestone_matches, Cursor};
use crate::router::{log, strings, Router, A, B};
use crate::world::World;

/// The locators: `fc00:0::/32` is the block, the node part 16 bits.
const LOC: [&str; 2] = ["fc00:0:a::/48", "fc00:0:b::/48"];

/// The routing protocol that carries the locators between the PEs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Underlay {
    Isis,
    Ospfv3,
}

/// Router `n`'s (0 a, 1 b) `SRv6` and underlay flags on top of `dp_pe`: a
/// locator with its End SID, the VRF exported over it, IS-IS level 2 or
/// `OSPFv3` area 0 on `eth0`.
pub(super) fn pe_flags(n: usize, underlay: Underlay) -> Vec<String> {
    let mut f = strings(&[
        "--srv6-locator",
        "loc1",
        "--srv6-prefix",
        LOC[n],
        "--srv6-end",
        "--vpn-srv6-locator",
        "loc1",
    ]);
    if underlay == Underlay::Ospfv3 {
        let (addr, rid) = if n == 0 {
            (OSPFV3_ADDRESS_A, OSPFV3_ROUTER_ID)
        } else {
            (OSPFV3_ADDRESS_B, OSPFV3_ROUTER_ID_B)
        };
        f.extend(super::ospf::ospfv3(addr, rid));
        return f;
    }
    f.extend(strings(&[
        "--isis-instance",
        "isis1",
        "--isis-net",
        &format!("49.0001.0000.0000.{:04}.00", n + 1),
        "--isis-type",
        "level-2",
        "--isis-profile",
        "p1",
        "--isis-circuit-type",
        "level-2",
        "--isis-network-type",
        "point-to-point",
        "--isis-hello-interval",
        "1",
        "--isis-hello-multiplier",
        "3",
        "--isis-metric",
        "10",
    ]));
    f
}

/// The operator's part of an `SRv6` PE (docker mounts `/proc/sys` read-only, so
/// `nos-ribd` only reads these): forwarding, `seg6_enabled` and the VRF strict
/// mode End.DT46 needs, and no reverse-path filter on the VRF devices created
/// later (the decapsulated packet enters through the VRF device, its source is
/// reached through the underlay).
pub(super) async fn srv6_ready(w: &World, routers: &[&str]) -> anyhow::Result<()> {
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    for (n, r) in routers.iter().enumerate() {
        // The outer source address of H.Encaps.Red: a link-local one cannot
        // source a packet to a global SID, so the underlay link gets one.
        let script = format!(
            "echo 1 > /proc/sys/net/ipv4/ip_forward; \
             echo 1 > /proc/sys/net/ipv6/conf/all/forwarding; \
             echo 1 > /proc/sys/net/ipv6/conf/all/seg6_enabled; \
             echo 1 > /proc/sys/net/vrf/strict_mode; \
             echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter; \
             echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; \
             ip -6 addr add fd00:5::{}/128 dev eth0 nodad",
            n + 1
        );
        w.dock
            .in_netns(NETNS_HELPER_IMAGE, r, &["sh", "-c", &script])
            .await?;
    }
    Ok(())
}

fn sid_installed(e: &TelemetryEvent) -> bool {
    milestone_matches(e, "srv6-sid-installed", &[])
}

fn route_event(prefix: &'static str, installed: bool) -> impl Fn(&TelemetryEvent) -> bool {
    move |e| {
        matches!(&e.kind, EventKind::RouteChanged { prefix: p, installed: i, .. }
            if p == prefix && *i == installed)
    }
}

/// Both PEs installed their SIDs, then each steers the other's CE subnet.
pub(super) async fn wait_up(
    a: &Router,
    b: &Router,
    (ca, cb): (Cursor, Cursor),
    (subnet_of_b, subnet_of_a): (&'static str, &'static str),
) -> anyhow::Result<()> {
    a.events
        .next(ca, "router-a installs a seg6local SID", 120, sid_installed)
        .await?;
    b.events
        .next(cb, "router-b installs a seg6local SID", 120, sid_installed)
        .await?;
    a.events
        .next(
            ca,
            "router-a steers router-b's CE subnet",
            180,
            route_event(subnet_of_b, true),
        )
        .await?;
    b.events
        .next(
            cb,
            "router-b steers router-a's CE subnet",
            180,
            route_event(subnet_of_a, true),
        )
        .await?;
    Ok(())
}

/// The `SRv6` SID of `prefix`'s `Vpn` candidate in `VPN_TABLE`.
pub(super) async fn steered_sid(r: &Router, prefix: &str) -> anyhow::Result<String> {
    let rows = r.routes_walk(VPN_TABLE, None).await?;
    let row = rows
        .iter()
        .find(|p| p["prefix"] == prefix)
        .with_context(|| format!("{VPN_TABLE} has no {prefix}"))?;
    let cand = row["candidates"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["source"] == "Vpn"))
        .with_context(|| format!("no Vpn candidate for {prefix}: {row}"))?;
    ensure!(
        cand["mpls_labels"] == serde_json::json!([[]]),
        "an SRv6 route carries no MPLS label: {cand}"
    );
    cand["vpn"][0]["srv6_sid"]
        .as_str()
        .map(str::to_string)
        .with_context(|| format!("{prefix} has no srv6_sid: {cand}"))
}

pub(super) async fn ip6_routes(w: &World, router: &str) -> anyhow::Result<String> {
    let (_, out) = w
        .dock
        .exec_root(
            router,
            &[
                "sh",
                "-c",
                "ip -6 route show table all; ip route show table all",
            ],
        )
        .await?;
    Ok(out)
}

/// `End.X` of a standard locator (#2058): function 2 to router-b's link-local
/// address over `eth0`, a /128 without the NEXT-C-SID flavor.
async fn end_x_standard(w: &World, a: &Router, b: &Router) -> anyhow::Result<()> {
    log("a standard End.X SID to router-b's link-local address over eth0");
    let status = b
        .wait_state("/v1/interfaces/eth0", 60, |v| {
            v["subinterfaces"][0]["link_local_address"].is_string()
        })
        .await?;
    let nh = status["subinterfaces"][0]["link_local_address"]
        .as_str()
        .context("link-local")?;
    let mut flags = dp_base(A);
    flags.extend(pe_flags(0, Underlay::Isis));
    flags.extend(strings(&["--srv6-end-x", &format!("eth0={nh}")]));
    let cursor = a.events.cursor();
    a.provision_flags(&flags).await?;
    a.events
        .next(cursor, "router-a installs the End.X SID", 60, |e| {
            milestone_matches(
                e,
                "srv6-sid-installed",
                &[("sid".to_string(), "fc00:0:a:2::".to_string())],
            )
        })
        .await?;
    let ka = ip6_routes(w, "router-a").await?;
    let line = ka
        .lines()
        .find(|l| l.starts_with("fc00:0:a:2::") && l.contains("seg6local"))
        .with_context(|| format!("no End.X route:\n{ka}"))?;
    ensure!(
        line.contains(&format!("action End.X nh6 {nh} oif eth0"))
            && !line.contains("next-csid")
            && !line.starts_with("fc00:0:a:2::/"),
        "not a /128 End.X: {line}"
    );
    Ok(())
}

pub async fn srv6_l3vpn(w: &mut World) -> anyhow::Result<()> {
    log("two PEs: locator, End, End.DT46 per VRF, IS-IS underlay, VPN routes with SIDs");
    vpn_dp_setup_with(w, false, Some(Underlay::Isis)).await?;
    let (a, b) = (w.a()?, w.b()?);

    log("the imported route is steered to the remote PE's SID (not an MPLS label)");
    let sid_b = steered_sid(a, L3_SUBNET_B.s()).await?;
    let sid_a = steered_sid(b, L3_SUBNET_A.s()).await?;
    ensure!(
        sid_b.starts_with("fc00:0:b:") && sid_a.starts_with("fc00:0:a:"),
        "SIDs outside the locators: {sid_a} {sid_b}"
    );
    let shown = a.rest(reqwest::Method::GET, "/v1/bgp/vpnv4", None).await?.1;
    ensure!(
        shown.contains(&sid_b),
        "GET /v1/bgp/vpnv4 lacks the SID {sid_b}: {shown}"
    );

    log("kernel: End.DT46 and End of the local locator, H.Encaps.Red toward the remote SID");
    let (ka, kb) = (
        ip6_routes(w, "router-a").await?,
        ip6_routes(w, "router-b").await?,
    );
    ensure!(
        kb.contains(&sid_b) && kb.contains("action End.DT46"),
        "router-b has no End.DT46 route for {sid_b}:\n{kb}"
    );
    ensure!(
        ka.contains("fc00:0:a:1::") && ka.contains("action End "),
        "router-a has no End SID:\n{ka}"
    );
    let encap = format!("encap seg6 mode encap.red segs 1 [ {sid_b} ]");
    ensure!(
        ka.lines()
            .any(|l| l.starts_with(L3_SUBNET_B.s()) && l.contains(&encap)),
        "router-a's route to {} is not an encap.red toward {sid_b}:\n{ka}",
        L3_SUBNET_B.s()
    );

    log("the CEs ping each other; the wire carries IPv4 inside IPv6 addressed to the SID");
    let client = a.rest.stream_client().await?;
    let filter = format!("proto 4 and dst host {sid_b}");
    let resp = open(
        a,
        &client,
        &[("interface", "eth0"), ("filter", &filter), ("count", "2")],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    ping_until(w, H_HOST, L3_HOST_IP_A.s(), 30).await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    let want = sid_b.parse::<std::net::Ipv6Addr>()?.octets();
    ensure!(
        !pkts.is_empty()
            && pkts.iter().all(|p| {
                p.data.get(12..14) == Some(&[0x86, 0xDD])
                    && p.data.get(20) == Some(&4)
                    && p.data.get(38..54) == Some(&want[..])
            }),
        "no IPv4-in-IPv6 frame to {sid_b} on eth0: {} frames",
        pkts.len()
    );

    end_x_standard(w, a, b).await?;

    log("router-b's vpn unset: the steering route and the ping go away");
    let ca = a.events.cursor();
    let mut clear = dp_base(B);
    clear.extend(strings(&["--vpn-table", VPN_TABLE, "--vpn-clear"]));
    b.provision_flags(&clear).await?;
    a.events
        .next(
            ca,
            "router-a drops the route to router-b's CE subnet",
            120,
            route_event(L3_SUBNET_B.s(), false),
        )
        .await?;
    let (code, _) = w
        .dock
        .exec(CE_HOST, &["ping", "-c", "2", "-W", "1", L3_HOST_IP_B.s()])
        .await?;
    if code == 0 {
        bail!("{CE_HOST} still reaches {L3_HOST_IP_B} after router-b's vpn was unset");
    }
    let ka = ip6_routes(w, "router-a").await?;
    ensure!(
        !ka.contains(&format!("encap seg6 mode encap.red segs 1 [ {sid_b} ]")),
        "router-a still holds the steering route to {sid_b}:\n{ka}"
    );
    vpn_dp_teardown(w).await;
    Ok(())
}

// ---------------------------------------------------------------- OSPFv3 (#2029)

/// The Locator LSA's LS type (RFC 9513: U bit, area scope, function code 42).
const LSA_SRV6_LOCATOR: u64 = 0xA02A;
/// The Router Information LSA's LS type (RFC 7770), which carries the SRv6
/// Capabilities TLV.
const LSA_ROUTER_INFO: u64 = 0xA00C;

fn received(router: &'static str, route_type: &'static str) -> impl Fn(&TelemetryEvent) -> bool {
    let want = vec![
        ("router_id".to_string(), router.to_string()),
        ("route_type".to_string(), route_type.to_string()),
    ];
    move |e| milestone_matches(e, "ospfv3-srv6-locator-received", &want)
}

fn originated(route_type: &'static str) -> impl Fn(&TelemetryEvent) -> bool {
    let want = vec![("route_type".to_string(), route_type.to_string())];
    move |e| milestone_matches(e, "ospfv3-srv6-locator-originated", &want)
}

fn metric_of(rx: &crate::events::Rx) -> anyhow::Result<u32> {
    let EventKind::Milestone { fields, .. } = &rx.ev.kind else {
        bail!("not a milestone");
    };
    fields
        .iter()
        .find(|(k, _)| k == "metric")
        .and_then(|(_, v)| v.parse().ok())
        .context("milestone without a metric")
}

/// The `GET /v1/ospfv3/routes` row of `prefix`.
async fn ospfv3_route(r: &Router, prefix: &str) -> anyhow::Result<serde_json::Value> {
    let body = r
        .rest_expect(reqwest::Method::GET, "/v1/ospfv3/routes", None, 200)
        .await?;
    let v: serde_json::Value = serde_json::from_str(&body)?;
    v[0]["result"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["prefix"] == prefix)
        .cloned()
        .with_context(|| format!("{} has no ospfv3 route {prefix}: {body}", r.name()))
}

/// The `(LS type, advertising router)` of every live LSA of `GET /v1/ospfv3/database`.
async fn ospfv3_lsas(r: &Router) -> anyhow::Result<Vec<(u64, String)>> {
    let body = r
        .rest_expect(reqwest::Method::GET, "/v1/ospfv3/database", None, 200)
        .await?;
    let v: serde_json::Value = serde_json::from_str(&body)?;
    Ok(v[0]["result"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| x["age"].as_u64().is_none_or(|a| a < 3600))
        .filter_map(|x| {
            Some((
                x["lsa_type"].as_u64()?,
                x["advertising_router"].as_str()?.to_string(),
            ))
        })
        .collect())
}

/// The `(LS type, advertising router)` of every LSA in the OSPFv3 Link State
/// Update frames of a capture (Ethernet, IPv6 next header 89, packet type 4).
fn lsu_lsas(frames: &[super::capture::Packet]) -> Vec<(u16, std::net::Ipv4Addr)> {
    let mut out = Vec::new();
    for p in frames {
        let d = &p.data;
        // 14 Ethernet + 40 IPv6, then the 16-byte OSPFv3 header.
        if d.get(12..14) != Some(&[0x86, 0xDD]) || d.get(20) != Some(&89) || d.get(55) != Some(&4) {
            continue;
        }
        let Some(n) = d
            .get(70..74)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        else {
            continue;
        };
        let mut at = 74;
        for _ in 0..n {
            let Some(h) = d.get(at..at + 20) else { break };
            out.push((
                u16::from_be_bytes([h[2], h[3]]),
                std::net::Ipv4Addr::new(h[8], h[9], h[10], h[11]),
            ));
            at += usize::from(u16::from_be_bytes([h[18], h[19]])).max(20);
        }
    }
    out
}

/// `srv6-ospfv3` (#2029, RFC 9513): `srv6-l3vpn`'s PEs with `OSPFv3` (area 0,
/// `eth0`) as the underlay instead of IS-IS. The Locator LSA, the SRv6
/// Capabilities TLV in the RI LSA and the locator route come from `OSPFv3`;
/// the data plane is the same as in `srv6-l3vpn`.
pub async fn srv6_ospfv3(w: &mut World) -> anyhow::Result<()> {
    log("two PEs: locators advertised over OSPFv3, VPN routes with SIDs");
    let (ca, cb) = vpn_dp_setup_with(w, false, Some(Underlay::Ospfv3)).await?;
    let (a, b) = (w.a()?, w.b()?);

    log("each PE received the peer's Locator TLV (route type 1) and routes the locator");
    a.events
        .next(
            ca,
            "router-a receives router-b's locator",
            120,
            received(OSPFV3_ROUTER_ID_B, "1"),
        )
        .await?;
    b.events
        .next(
            cb,
            "router-b receives router-a's locator",
            120,
            received(OSPFV3_ROUTER_ID, "1"),
        )
        .await?;
    a.events
        .next(
            ca,
            "router-a installs the route to router-b's locator",
            120,
            route_event(LOC[1], true),
        )
        .await?;

    log("REST: the locator route names router-b, the database holds the Locator and RI LSAs");
    let route = ospfv3_route(a, LOC[1]).await?;
    ensure!(
        route["advertising_router"] == OSPFV3_ROUTER_ID_B,
        "locator route not via router-b: {route}"
    );
    let lsas = ospfv3_lsas(a).await?;
    for ty in [LSA_SRV6_LOCATOR, LSA_ROUTER_INFO] {
        ensure!(
            lsas.contains(&(ty, OSPFV3_ROUTER_ID_B.to_string())),
            "router-a lacks LSA {ty:#x} of router-b: {lsas:?}"
        );
    }

    log("the imported route is steered to router-b's SID, over the OSPFv3 route");
    let sid_b = steered_sid(a, L3_SUBNET_B.s()).await?;
    ensure!(
        sid_b.starts_with("fc00:0:b:"),
        "SID outside the locator: {sid_b}"
    );
    let ka = ip6_routes(w, "router-a").await?;
    let encap = format!("encap seg6 mode encap.red segs 1 [ {sid_b} ]");
    ensure!(
        ka.lines()
            .any(|l| l.starts_with(L3_SUBNET_B.s()) && l.contains(&encap)),
        "router-a's route to {} is not an encap.red toward {sid_b}:\n{ka}",
        L3_SUBNET_B.s()
    );

    log("the CEs ping each other; the wire carries IPv4 inside IPv6 addressed to the SID");
    let client = a.rest.stream_client().await?;
    let filter = format!("proto 4 and dst host {sid_b}");
    let resp = open(
        a,
        &client,
        &[("interface", "eth0"), ("filter", &filter), ("count", "2")],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    ping_until(w, H_HOST, L3_HOST_IP_A.s(), 30).await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    ensure!(!pkts.is_empty(), "no IPv4-in-IPv6 frame to {sid_b} on eth0");

    log("router-b drops its vpn and locator: the flush crosses the wire, the routes go away");
    // The capture window only bounds the observation: the event below ends the wait.
    let resp = open(
        a,
        &client,
        &[
            ("interface", "eth0"),
            ("filter", "proto ospf"),
            ("duration", "10"),
        ],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    let ca = a.events.cursor();
    let mut clear = dp_base(B);
    clear.extend(strings(&[
        "--vpn-table",
        VPN_TABLE,
        "--vpn-clear",
        "--srv6-clear",
    ]));
    b.provision_flags(&clear).await?;
    a.events
        .next(
            ca,
            "router-a drops the route to router-b's locator",
            120,
            route_event(LOC[1], false),
        )
        .await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    let flushed = lsu_lsas(&pkts);
    ensure!(
        flushed.contains(&(0xA02A, OSPFV3_ROUTER_ID_B.parse()?)),
        "no Locator LSA of router-b in an LS Update on eth0: {flushed:?}"
    );
    let (code, _) = w
        .dock
        .exec(CE_HOST, &["ping", "-c", "2", "-W", "1", L3_HOST_IP_B.s()])
        .await?;
    ensure!(code != 0, "{CE_HOST} still reaches {L3_HOST_IP_B}");
    let ka = ip6_routes(w, "router-a").await?;
    ensure!(
        !ka.contains(&encap),
        "router-a still holds the steering route to {sid_b}:\n{ka}"
    );
    vpn_dp_teardown(w).await;
    Ok(())
}

/// `srv6-ospfv3-abr` (#2029): on the `ospfv3-abr-transit` topology router-c
/// (area 1) has a locator; router-b, the ABR, re-originates it into area 0 as
/// route type 2 with metric = its cost to the locator; router-a routes it
/// inter-area; removing it flushes both LSAs.
pub async fn srv6_ospfv3_abr(w: &mut World) -> anyhow::Result<()> {
    super::ospf::abr_transit_up(w).await?;
    let result = srv6_ospfv3_abr_run(w, "fc00:0:c::/48").await;
    super::ospf::abr_transit_down(w).await;
    result
}

async fn srv6_ospfv3_abr_run(w: &mut World, loc_c: &'static str) -> anyhow::Result<()> {
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    let client = a.rest.stream_client().await?;
    log("router-c gets a locator with an End SID");
    c.provision(&[
        "--srv6-locator",
        "loc1",
        "--srv6-prefix",
        loc_c,
        "--srv6-end",
    ])
    .await?;
    b.events
        .next(
            cb,
            "router-b receives router-c's locator (type 1)",
            120,
            received(OSPFV3_ROUTER_ID_C, "1"),
        )
        .await?;
    b.events
        .next(
            cb,
            "router-b originates it into area 0 as type 2",
            120,
            originated("2"),
        )
        .await?;
    let rx = a
        .events
        .next(
            ca,
            "router-a receives it from router-b (type 2)",
            120,
            received(OSPFV3_ROUTER_ID_B, "2"),
        )
        .await?;
    a.events
        .next(
            ca,
            "router-a installs the locator route",
            120,
            route_event(loc_c, true),
        )
        .await?;

    log("the route is inter-area via router-b; the TLV metric is router-b's cost to the locator");
    let route = ospfv3_route(a, loc_c).await?;
    ensure!(
        route["class"] == "inter-area" && route["advertising_router"] == OSPFV3_ROUTER_ID_B,
        "router-a's locator route: {route}"
    );
    let at_b = ospfv3_route(b, loc_c).await?;
    ensure!(
        at_b["advertising_router"] == OSPFV3_ROUTER_ID_C,
        "router-b's locator route: {at_b}"
    );
    let (metric, cost) = (metric_of(&rx)?, at_b["cost"].as_u64().unwrap_or(0));
    ensure!(
        u64::from(metric) == cost && metric > 10,
        "TLV metric {metric} is not router-b's cost {cost} to the locator"
    );
    let lsas = ospfv3_lsas(a).await?;
    ensure!(
        lsas.contains(&(LSA_SRV6_LOCATOR, OSPFV3_ROUTER_ID_B.to_string())),
        "router-a lacks router-b's Locator LSA: {lsas:?}"
    );

    log("router-c drops the locator: the LSA is flushed over the wire, the route goes");
    // The capture window only bounds the observation: the event ends the wait.
    let resp = open(
        a,
        &client,
        &[
            ("interface", "eth0"),
            ("filter", "proto ospf"),
            ("duration", "10"),
        ],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    let ca = a.events.cursor();
    c.provision(&["--srv6-clear"]).await?;
    a.events
        .next(
            ca,
            "router-a drops the locator route",
            120,
            route_event(loc_c, false),
        )
        .await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    let seen = lsu_lsas(&pkts);
    ensure!(
        seen.contains(&(0xA02A, OSPFV3_ROUTER_ID_B.parse()?)),
        "no Locator LSA of router-b in an LS Update on eth0: {seen:?}"
    );
    Ok(())
}
