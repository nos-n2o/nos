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
use crate::router::{log, strings, Router, B};
use crate::world::World;

/// The locators: `fc00:0::/32` is the block, the node part 16 bits.
const LOC: [&str; 2] = ["fc00:0:a::/48", "fc00:0:b::/48"];

/// Router `n`'s (0 a, 1 b) `SRv6` and IS-IS flags on top of `dp_pe`: a locator
/// with its End SID, the VRF exported over it, IS-IS level 2 on `eth0`.
pub(super) fn pe_flags(n: usize) -> Vec<String> {
    strings(&[
        "--srv6-locator",
        "loc1",
        "--srv6-prefix",
        LOC[n],
        "--srv6-end",
        "--vpn-srv6-locator",
        "loc1",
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
    ])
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
async fn steered_sid(r: &Router, prefix: &str) -> anyhow::Result<String> {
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

async fn ip6_routes(w: &World, router: &str) -> anyhow::Result<String> {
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

pub async fn srv6_l3vpn(w: &mut World) -> anyhow::Result<()> {
    log("two PEs: locator, End, End.DT46 per VRF, IS-IS underlay, VPN routes with SIDs");
    vpn_dp_setup_with(w, false, true).await?;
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
