//! OSPF TI-LFA (#1811, #2060, group `ospf-resilience`) and flexible algorithm (#1823,
//! group `ospf-area`) on veth topologies of real routers. State is read from
//! router-a's REST views first (`GET /v1/routes/rt1`, `GET /v1/ospf/segment-routing`),
//! then the kernel's ILM and MPLS counters, then `tcpdump`.

use anyhow::Context;
use nos_proto::schema::{
    AddressFamily, Config, Interface, InterfaceAddress, OspfPrefixSid, PolicyDefinition,
    Redistribute, RoutingTable, RoutingTableVpn, SourceAddress, SrCandidatePath, SrOnDemand,
    SrPolicy, SrSegment, SrSegmentList, SrWeightedList, StaticRoute, StaticRoutingInstance,
    Subinterface, TableSegmentRouting, Urpf,
};
use serde_json::Value;

use super::bgp::frozen;
use super::bgp_ls::{attr, hex4, ibgp_base, next_step, scripted, update};
use super::isis_lfa::{forwarding, ping_across_cut};
use super::ospf::{mpls_packets, ring_link, ring_loopback, RING};
use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, Id, Router, A, B, C, D, E};
use crate::world::World;

/// The OSPF router id of router `n` (1-based, a to e) in both topologies.
fn rid(n: usize) -> String {
    format!("9.9.10.{n}")
}

/// SRGB base of every router; router `n`'s loopback has Prefix-SID index `n`
/// and, in the flex phase, a flexible SID of index `100 + n`.
const SRGB: u32 = 16000;

/// Router `n`: `iface` at `address` in profile `profile`, its loopback in OSPF,
/// the Prefix-SID of the loopback; `extra` appended (cost, flex, TI-LFA).
pub(super) fn flags(
    id: Id,
    n: usize,
    (iface, address): (&str, &str),
    profile: &str,
    extra: &[String],
) -> Vec<String> {
    let mut f = strings(&[
        "--interface",
        iface,
        "--address",
        address,
        "--asn",
        &id.asn.to_string(),
        "--router-id",
        id.rid,
        "--remote-as",
        &id.remote_as.to_string(),
        "--peer",
        id.peer_ip.s(),
        "--ospf-instance",
        OSPF_INSTANCE,
        "--ospf-router-id",
        &rid(n),
        "--ospf-area",
        OSPF_AREA,
        "--ospf-profile",
        profile,
        "--ospf-interface-profile",
        profile,
        "--loopback-address",
        &format!("{}/32", ring_loopback(n)),
        "--ospf-loopback-profile",
        profile,
        "--ospf-prefix-sid",
        &format!("{}={n}", ring_loopback(n)),
    ]);
    f.extend_from_slice(extra);
    f
}

/// A veth pair `from_if` in `from` to `to_if` in `to`, made by the privileged helper.
pub(super) async fn pair_link(
    w: &World,
    (from, from_if): (&str, &str),
    (to, to_if): (&str, &str),
) -> anyhow::Result<()> {
    let (pid_from, pid_to) = (
        w.dock.pid(from).await?.to_string(),
        w.dock.pid(to).await?.to_string(),
    );
    log(format!("creating link {from} {from_if} <-> {to} {to_if}"));
    w.dock
        .ip(
            NETNS_HELPER_IMAGE,
            None,
            true,
            &[
                "link", "add", from_if, "netns", &pid_from, "type", "veth", "peer", "name", to_if,
                "netns", &pid_to,
            ],
        )
        .await
        .map(drop)
}

/// Polls router-a's `GET /v1/routes/rt1` until the first candidate of `prefix` satisfies `ok`.
pub(super) async fn wait_candidate(
    a: &Router,
    prefix: &str,
    secs: u64,
    ok: impl Fn(&Value) -> bool,
) -> anyhow::Result<Value> {
    crate::poll::until(
        secs,
        &format!("router-a: {prefix} matches in GET /v1/routes/rt1"),
        || async {
            let table = a.routes_walk("rt1", None).await.unwrap_or_default();
            Ok(table
                .iter()
                .find(|p| p["prefix"] == prefix)
                .map(|p| p["candidates"][0].clone())
                .filter(|c| ok(c)))
        },
    )
    .await
}

pub(super) fn labels_of(c: &Value) -> Vec<u64> {
    c["backup_labels"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .collect()
}

/// The `result` of the first instance of `GET /v1/ospf/segment-routing`.
pub(super) fn sr_of(v: &Value) -> &Value {
    &v[0]["result"]
}

/// The label router `router` advertises for the Adj-SID toward `link_id`.
fn adj_label(v: &Value, router: &str, link_id: &str) -> Option<u64> {
    sr_of(v)["adj_sids"]
        .as_array()?
        .iter()
        .find(|s| s["router"] == router && s["link_id"] == link_id)
        .and_then(|s| s["label"].as_u64())
}

/// `ip -f mpls route show` in `router`'s netns.
async fn ilm(w: &World, router: &str) -> anyhow::Result<String> {
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            router,
            &["ip", "-f", "mpls", "route", "show"],
        )
        .await
}

/// Polls `router`'s ILM until `ok` holds.
pub(super) async fn ilm_until(
    w: &World,
    router: &str,
    secs: u64,
    ok: impl Fn(&str) -> bool,
) -> anyhow::Result<String> {
    crate::poll::until(secs, &format!("{router}'s ILM matches"), || async {
        let out = ilm(w, router).await.unwrap_or_default();
        Ok(ok(&out).then_some(out))
    })
    .await
}

/// The ILM line of incoming `label`, if any.
pub(super) fn ilm_line(out: &str, label: u32) -> Option<&str> {
    out.lines()
        .find(|l| l.split_whitespace().next() == Some(&label.to_string()))
}

// --- ospf-ti-lfa ---

/// The ring's TI-LFA flags: `mode` is `link`, `node` or `off`.
fn ring_provision_flags(id: Id, n: usize, iface: &str, mode: &str) -> Vec<String> {
    let prev = if n == 1 { RING.len() } else { n - 1 };
    let address = if iface == "eth1" {
        format!("{RLFA_RING_PREFIX}.{n}.1/24")
    } else {
        format!("{RLFA_RING_PREFIX}.{prev}.2/24")
    };
    // Ring link 3 (router-c eth1 to router-d eth2) costs 10, the others 1.
    let heavy = (n == 3 && iface == "eth1") || (n == 4 && iface == "eth2");
    let extra = strings(&["--ospf-ti-lfa", mode]);
    if heavy {
        let mut e = extra;
        e.extend(strings(&["--ospf-profile-cost", "10"]));
        flags(id, n, (iface, &address), "heavy", &e)
    } else {
        flags(id, n, (iface, &address), OSPF_PROFILE, &extra)
    }
}

/// TI-LFA (#1811, self-contained): the five-router ring a-b-c-d-e-a of
/// `ospf-remote-lfa` with segment routing on all five and the c-d link at
/// cost 10. For router-a, router-b's loopback has no LFA and no PQ node
/// (router-e and router-d reach router-b only through router-a's link, or
/// over the heavy one): `ti-lfa link` gives a backup via router-e with the
/// stack [Node-SID of router-d in router-e's SRGB, router-d's Adj-SID toward
/// router-c]. `GET /v1/routes/rt1` shows it, `ti-lfa off` removes it, and
/// cutting router-a's link to router-b carries a ping labelled to router-e
/// and, with the Adj-SID, on to router-d until SPF moves the primary; the link
/// back restores primary and backup.
#[allow(clippy::too_many_lines)]
pub async fn ospf_ti_lfa(w: &mut World) -> anyhow::Result<()> {
    w.start_many(RING.map(|id| (id, None, &[][..])).to_vec())
        .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for n in 1..=RING.len() {
        ring_link(w, n).await?;
    }
    forwarding(w, &RING.map(|id| id.name)).await?;
    let c_ring = w.a()?.events.cursor();
    for (i, id) in RING.into_iter().enumerate() {
        let r = w.get(id)?;
        for iface in ["eth1", "eth2"] {
            r.provision_flags(&ring_provision_flags(id, i + 1, iface, "link"))
                .await?;
        }
    }
    let a = w.a()?;
    for (link, neighbor) in [("eth1.0", 2), ("eth2.0", 5)] {
        a.wait_pat(
            c_ring,
            pat(
                "ospf-neighbor-reached-full",
                &[kv("link", link), kv("neighbor", &rid(neighbor))],
            ),
            90,
        )
        .await?;
    }
    super::bgp::mpls_ready(w, &RING.map(|id| id.name)).await?;

    let (b_lo, b_prefix) = (ring_loopback(2), format!("{}/32", ring_loopback(2)));
    let e_addr = format!("{RLFA_RING_PREFIX}.5.1");
    // The Adj-SID of router-d toward router-c is dynamic: read it back.
    let sr = a
        .wait_state("/v1/ospf/segment-routing", 90, |v| {
            adj_label(v, &rid(4), &rid(3)).is_some()
        })
        .await?;
    let adj = adj_label(&sr, &rid(4), &rid(3)).context("adj-sid")?;
    let node_d = u64::from(SRGB) + 4;
    log(format!(
        "router-a's expected repair: via {e_addr}, labels [{node_d}, {adj}]"
    ));
    let want = vec![node_d, adj];
    let c = wait_candidate(a, &b_prefix, 90, |c| {
        c["backup"] == e_addr.as_str() && labels_of(c) == want
    })
    .await?;
    log(format!("router-a: {c}"));
    a.wait_n_pat(
        c_ring,
        pat(
            "installed-labelled-route",
            &[kv("prefix", &b_prefix.clone()), kv("backup", "true")],
        ),
        1,
        60,
    )
    .await?;
    // No remote LFA anywhere: the backup is the label stack, not a tunnel.
    anyhow::ensure!(c["backup_tunnel"] != true, "a tunnel backup: {c}");

    log("ti-lfa off on router-a: no backup is left (no LFA, no remote LFA)");
    for iface in ["eth1", "eth2"] {
        a.provision_flags(&ring_provision_flags(A, 1, iface, "off"))
            .await?;
    }
    wait_candidate(a, &b_prefix, 60, |c| c["backup"].is_null()).await?;
    log("ti-lfa link back on");
    for iface in ["eth1", "eth2"] {
        a.provision_flags(&ring_provision_flags(A, 1, iface, "link"))
            .await?;
    }
    wait_candidate(a, &b_prefix, 60, |c| labels_of(c) == want).await?;

    log("router-a's link to router-b cut: the ping crosses router-e labelled, then router-d");
    let d_rx0 = mpls_packets(w, "router-d").await?.0;
    ping_across_cut(w, "router-e", "eth1", &format!("mpls {node_d}"), &b_lo).await?;
    let d_rx1 = mpls_packets(w, "router-d").await?.0;
    anyhow::ensure!(
        d_rx1 > d_rx0,
        "router-d received no MPLS packet (the Adj-SID {adj}): rx {d_rx0} -> {d_rx1}"
    );
    // SPF moves the primary to router-e; the ring is a line now.
    wait_candidate(a, &b_prefix, 60, |c| {
        c["gateways"][0] == e_addr.as_str() && c["backup"].is_null()
    })
    .await?;
    log("ring link 1 back: the direct primary and the repair return");
    ring_link(w, 1).await?;
    let b_addr = format!("{RLFA_RING_PREFIX}.1.2");
    wait_candidate(a, &b_prefix, 90, |c| {
        c["gateways"][0] == b_addr.as_str() && c["backup"] == e_addr.as_str()
    })
    .await?;
    w.remove(D).await;
    w.remove(E).await;
    Ok(())
}

// --- ospfv3-ti-lfa ---

/// Router `n`'s flags for `iface` on the ring of [`ring_provision_flags`]
/// over `OSPFv3`: link-local next hops, a /64 per link, the loopback
/// `lo6(n)` with Prefix-SID index `n`.
fn v3_ring_flags(id: Id, n: usize, iface: &str, mode: &str) -> Vec<String> {
    let prev = if n == 1 { RING.len() } else { n - 1 };
    let (link, end) = if iface == "eth1" { (n, 1) } else { (prev, 2) };
    let (profile, cost) = if link == 3 {
        ("heavy", "10")
    } else {
        ("p", "1")
    };
    strings(&[
        "--interface",
        iface,
        "--address",
        &format!("{RLFA_RING_PREFIX}.{link}.{end}/24"),
        "--address6",
        &format!("2001:db8:61:{link}::{end}/64"),
        "--asn",
        &id.asn.to_string(),
        "--router-id",
        id.rid,
        "--remote-as",
        &id.remote_as.to_string(),
        "--peer",
        id.peer_ip.s(),
        "--ospfv3-instance",
        OSPFV3_INSTANCE,
        "--ospfv3-router-id",
        &rid(n),
        "--ospfv3-area",
        "0.0.0.0",
        "--ospfv3-profile",
        profile,
        "--ospfv3-interface-profile",
        profile,
        "--ospfv3-profile-cost",
        cost,
        "--ospfv3-extended-lsa",
        "--ospfv3-segment-routing",
        "on",
        "--ospfv3-prefix-sid",
        &format!("{}={n}", lo6(n)),
        "--ospfv3-ti-lfa",
        mode,
        "--ospfv3-loopback-address",
        &format!("{}/128", lo6(n)),
        "--ospfv3-loopback-profile",
        profile,
    ])
}

/// TI-LFA over `OSPFv3` (#2060, self-contained): the ring of `ospf-ti-lfa`,
/// IPv6. router-a's backup for router-b's loopback is router-e's link-local
/// address with the stack [Node-SID of router-d, router-d's Adj-SID toward
/// router-c]. With router-a's `nos-ospfv3d` frozen (no SPF can run), its link
/// to router-b is cut: the IPv6 ping crosses router-e labelled, then router-d.
/// Thawed, SPF moves the primary; the link back restores both; `ti-lfa off`
/// removes the backup.
pub async fn ospfv3_ti_lfa(w: &mut World) -> anyhow::Result<()> {
    w.start_many(RING.map(|id| (id, None, &[][..])).to_vec())
        .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for n in 1..=RING.len() {
        ring_link(w, n).await?;
    }
    let c_ring = w.a()?.events.cursor();
    for (i, id) in RING.into_iter().enumerate() {
        for iface in ["eth1", "eth2"] {
            w.get(id)?
                .provision_flags(&v3_ring_flags(id, i + 1, iface, "link"))
                .await?;
        }
    }
    let a = w.a()?;
    for (link, neighbor) in [("eth1.0", 2), ("eth2.0", 5)] {
        a.wait_pat(
            c_ring,
            pat(
                "ospfv3-neighbor-reached-full",
                &[kv("link", link), kv("neighbor", &rid(neighbor))],
            ),
            90,
        )
        .await?;
    }
    // MPLS input and IPv6 forwarding.
    super::bgp::mpls_ready(w, &RING.map(|id| id.name)).await?;

    let (b_lo, b_prefix) = (lo6(2), format!("{}/128", lo6(2)));
    let sr = a
        .wait_state("/v1/ospfv3/segment-routing", 90, |v| {
            adj_label(v, &rid(4), &rid(3)).is_some()
        })
        .await?;
    let node_d = u64::from(SRGB) + 4;
    let want = vec![node_d, adj_label(&sr, &rid(4), &rid(3)).context("adj-sid")?];
    let link_local = |x: &Value| x.as_str().is_some_and(|b| b.starts_with("fe80:"));
    let protected = |c: &Value| {
        link_local(&c["backup"]) && c["backup"] != c["gateways"][0] && labels_of(c) == want
    };
    log(format!(
        "router-a's expected repair: labels {want:?} toward router-e"
    ));
    let c = wait_candidate(a, &b_prefix, 90, protected).await?;
    log(format!("router-a: {c}"));
    let direct = c["gateways"][0].clone();
    let by_e = c["backup"].clone();
    // The far routers forward the repaired packets by their own ILM.
    ilm_until(w, "router-e", 60, |o| ilm_line(o, SRGB + 4).is_some()).await?;

    log("router-a's nos-ospfv3d frozen, its link to router-b cut: the IPv6 ping crosses router-e");
    let d_rx0 = mpls_packets(w, "router-d").await?.0;
    Box::pin(frozen(w, "router-a", "nos-ospfv3d", async {
        ping_across_cut(w, "router-e", "eth1", &format!("mpls {node_d}"), &b_lo).await
    }))
    .await?;
    let d_rx1 = mpls_packets(w, "router-d").await?.0;
    anyhow::ensure!(
        d_rx1 > d_rx0,
        "router-d received no MPLS packet: rx {d_rx0} -> {d_rx1}"
    );

    log("thawed: SPF moves the primary to router-e, no backup is left");
    wait_candidate(a, &b_prefix, 60, |c| {
        c["gateways"][0] == by_e && c["backup"].is_null()
    })
    .await?;
    log("ring link 1 back: the direct primary and the repair return");
    ring_link(w, 1).await?;
    wait_candidate(a, &b_prefix, 90, |c| {
        c["gateways"][0] != by_e && protected(c)
    })
    .await?;
    log(format!("the primary was {direct} before the cut"));

    log("ti-lfa off on router-a: no backup is left");
    for iface in ["eth1", "eth2"] {
        a.provision_flags(&v3_ring_flags(A, 1, iface, "off"))
            .await?;
    }
    wait_candidate(a, &b_prefix, 60, |c| !c.is_null() && c["backup"].is_null()).await?;
    for id in [E, D, C, B] {
        w.remove(id).await;
    }
    Ok(())
}

// --- ospf-flex-algo ---

/// The diamond a-b-d / a-c-d: link 1 a.eth1-b.eth1, 2 a.eth2-c.eth1, 3
/// b.eth2-d.eth1 (admin group 1, both ends), 4 c.eth2-d.eth2; every link but
/// 1 and 3 costs 10. `fad`: what router-d's flexible algorithm 128 says
/// (`None`: it takes part without a definition).
fn diamond_flags(id: Id, n: usize, iface: &str, fad: Option<&str>) -> Vec<String> {
    let (address, profile) = match (n, iface) {
        (1, "eth1") => ("10.63.1.1/24", "p"),
        (1, _) => ("10.63.2.1/24", "heavy"),
        (2, "eth1") => ("10.63.1.2/24", "p"),
        (2, _) => ("10.63.3.1/24", "ag"),
        (3, "eth1") => ("10.63.2.2/24", "heavy"),
        (3, _) => ("10.63.4.1/24", "heavy"),
        (_, "eth1") => ("10.63.3.2/24", "ag"),
        _ => ("10.63.4.2/24", "heavy"),
    };
    let lo = ring_loopback(n);
    let algo = if n == 4 { fad.unwrap_or("128") } else { "128" };
    let mut extra = strings(&[
        "--ospf-flex-algorithm",
        algo,
        "--ospf-flex-sid",
        &format!("{lo}=128:{}", 100 + n),
    ]);
    match profile {
        "heavy" => extra.extend(strings(&["--ospf-profile-cost", "10"])),
        "ag" => extra.extend(strings(&["--ospf-admin-groups", "1"])),
        _ => {}
    }
    flags(id, n, (iface, address), profile, &extra)
}

/// What router-d's flexible algorithm 128 says: it avoids admin group 1.
const FAD: &str = "128,advertise,priority=100,exclude=1";

/// The diamond up: links, `OSPFv2` with [`FAD`], router-a Full with b and c, MPLS input.
async fn diamond(w: &mut World) -> anyhow::Result<()> {
    let routers = [A, B, C, D];
    w.start_many(routers.map(|id| (id, None, &[][..])).to_vec())
        .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for (from, to) in [
        (("router-a", "eth1"), ("router-b", "eth1")),
        (("router-a", "eth2"), ("router-c", "eth1")),
        (("router-b", "eth2"), ("router-d", "eth1")),
        (("router-c", "eth2"), ("router-d", "eth2")),
    ] {
        pair_link(w, from, to).await?;
    }
    forwarding(w, &routers.map(|id| id.name)).await?;
    let c_dia = w.a()?.events.cursor();
    for (i, id) in routers.into_iter().enumerate() {
        let r = w.get(id)?;
        for iface in ["eth1", "eth2"] {
            r.provision_flags(&diamond_flags(id, i + 1, iface, Some(FAD)))
                .await?;
        }
    }
    let a = w.a()?;
    for (link, neighbor) in [("eth1.0", 2), ("eth2.0", 3)] {
        a.wait_pat(
            c_dia,
            pat(
                "ospf-neighbor-reached-full",
                &[kv("link", link), kv("neighbor", &rid(neighbor))],
            ),
            90,
        )
        .await?;
    }
    super::bgp::mpls_ready(w, &routers.map(|id| id.name)).await
}

/// The kernel pushes `label` toward `via` for packets to `dst`, outside table
/// 100 (nos-ribd owns it, #1512): table 200 and a rule at pref 900.
pub(super) async fn explicit_path(
    w: &World,
    from: &str,
    label: u32,
    (via, dev): (&str, &str),
    dst: &str,
    ping: bool,
) -> anyhow::Result<()> {
    let host = format!("{dst}/32");
    let run = |args: Vec<String>| async move {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        w.dock.in_netns(NETNS_HELPER_IMAGE, from, &args).await
    };
    let ip = |a: &[&str]| -> Vec<String> {
        std::iter::once("ip")
            .chain(a.iter().copied())
            .map(str::to_owned)
            .collect()
    };
    let l = label.to_string();
    let setup = [
        ip(&[
            "route", "replace", &host, "encap", "mpls", &l, "via", via, "dev", dev, "onlink",
            "table", "200",
        ]),
        ip(&["rule", "add", "to", &host, "lookup", "200", "pref", "900"]),
    ];
    let cleanup = [
        ip(&["rule", "del", "to", &host, "pref", "900"]),
        ip(&["route", "flush", "table", "200"]),
    ];
    let mut res = Ok(());
    for cmd in setup {
        if let Err(e) = run(cmd).await {
            res = Err(e);
            break;
        }
    }
    if res.is_ok() && ping {
        res = ping_from(w, from, &[RLFA_VRF], dst, 10).await;
    }
    for cmd in cleanup {
        let _ = run(cmd).await;
    }
    res.map(drop)
}

/// `ping -I vrf100` from router-a, requiring no loss.
async fn ping_a(w: &World, dst: &str, count: u32) -> anyhow::Result<()> {
    ping_from(w, "router-a", &[RLFA_VRF], dst, count).await
}

/// `ping` from `from`, bound to each of `bind` (a VRF, then a source address), requiring no loss.
async fn ping_from(
    w: &World,
    from: &str,
    bind: &[&str],
    dst: &str,
    count: u32,
) -> anyhow::Result<()> {
    let c = count.to_string();
    let mut cmd = vec!["ping", "-c", &c, "-i", "0.3", "-W", "2"];
    cmd.extend(bind.iter().flat_map(|b| ["-I", b]));
    cmd.push(dst);
    // The label path programs router by router: a ping that loses everything just after
    // router-a's own ILM is up is the state still converging, so it is retried (#2035).
    let last = std::cell::RefCell::new(String::new());
    Box::pin(crate::poll::until(
        60,
        &format!("{from}: lossless ping to {dst}"),
        || async {
            let out = w.dock.in_netns(HOST_IMAGE, from, &cmd).await;
            match out {
                Ok(o) if o.contains(" 0% packet loss") => Ok(Some(())),
                Ok(o) => {
                    *last.borrow_mut() = o;
                    Ok(None)
                }
                Err(e) => {
                    *last.borrow_mut() = format!("{e:#}");
                    Ok(None)
                }
            }
        },
    ))
    .await
    .map_err(|e| anyhow::anyhow!("{e:#}; last ping: {}", last.borrow()))
}

/// Algorithm 128 on the measured delay (#2065): every link of the diamond has a STAMP
/// session at both ends, router-d's definition says `metric-type delay`, and `netem` on
/// router-a's side moves the algorithm between router-b and router-c while algorithm 0 stays.
async fn measured_delay(w: &World) -> anyhow::Result<()> {
    use super::stamp::{netem, opaque_seqs, reflector, row, session, status};
    /// A result every 2 s, a comparison every 4 s.
    const MEASURE: u32 = 2;
    log("every link measures its delay; the definition now says metric-type delay");
    for (id, links) in [
        (A, [("eth1.0", "10.63.1.2"), ("eth2.0", "10.63.2.2")]),
        (B, [("eth1.0", "10.63.1.1"), ("eth2.0", "10.63.3.2")]),
        (C, [("eth1.0", "10.63.2.1"), ("eth2.0", "10.63.4.2")]),
        (D, [("eth1.0", "10.63.3.1"), ("eth2.0", "10.63.4.1")]),
    ] {
        w.get(id)?
            .edit(|c| {
                c.stamp_profiles = vec![nos_proto::schema::StampProfile {
                    name: "m".into(),
                    interval: 100,
                    measurement_interval: MEASURE,
                    advertise_interval: 2 * MEASURE,
                    hold_time: Some(60),
                    ..Default::default()
                }];
                c.stamp_sessions = links
                    .iter()
                    .map(|(l, to)| session(&l.replace('.', "-"), l, to))
                    .collect();
                c.stamp_reflectors = vec![reflector(&["10.63.0.0/16"])];
                for o in &mut c.ospf_instances {
                    for p in o.areas.iter_mut().flat_map(|a| &mut a.profiles) {
                        p.delay_measurement = true;
                    }
                    for f in &mut o.segment_routing.flex_algorithms {
                        f.metric_type = nos_proto::FlexMetricType::Delay;
                        f.exclude_admin_groups.clear();
                    }
                }
                Ok(())
            })
            .await?;
    }
    let a = w.a()?;
    let v = a
        .wait_state("/v1/ospf/segment-routing", 90, |v| {
            sr_of(v)["link_attributes"].as_array().is_some_and(|l| {
                l.iter()
                    .filter(|x| x["min_delay_us"].is_u64())
                    .fold(0, |n, _| n + 1)
                    == 8
            }) && sr_of(v)["flex_definitions"][0]["metric_type"] == 1
        })
        .await?;
    log(format!("links: {}", sr_of(&v)["link_attributes"]));

    let (l0, l128) = (SRGB + 4, SRGB + 104);
    let (b_addr, c_addr) = ("10.63.1.2", "10.63.2.2");
    // The settled path first (ILM), then the packets.
    let crosses = |via: &'static str, dev: &'static str, on_b: bool| async move {
        ilm_until(w, "router-a", 90, |o| {
            ilm_line(o, l128).is_some_and(|l| l.contains(via))
                && ilm_line(o, l0).is_some_and(|l| l.contains(b_addr))
        })
        .await?;
        let rx = || async {
            anyhow::Ok((
                mpls_packets(w, "router-b").await?.0,
                mpls_packets(w, "router-c").await?.0,
            ))
        };
        let (b0, c0) = rx().await?;
        explicit_path(w, "router-a", l128, (via, dev), &ring_loopback(4), true).await?;
        let (b1, c1) = rx().await?;
        log(format!("mpls rx: router-b {b0}->{b1}, router-c {c0}->{c1}"));
        let (used, idle) = if on_b {
            (b1 - b0, c1 - c0)
        } else {
            (c1 - c0, b1 - b0)
        };
        anyhow::ensure!(used >= 5 && idle == 0, "algorithm 128 is not on {via}");
        anyhow::Ok(())
    };
    log("5 ms on a-c: algorithm 128 goes by router-b");
    netem(w, "router-a", "eth2", Some("delay 5ms")).await?;
    crosses(b_addr, "eth1", true).await?;
    log("20 ms on a-b: algorithm 128 moves to router-c, algorithm 0 stays");
    let moved = a.events.cursor();
    netem(w, "router-a", "eth1", Some("delay 20ms")).await?;
    a.wait_pat(
        moved,
        pat("stamp-link-delay-advertised", &[kv("interface", "eth1.0")]),
        90,
    )
    .await?;
    crosses(c_addr, "eth2", false).await?;

    log("20.5 ms: under the threshold, so no LSA changes over five comparisons");
    let before = status(a, "eth1-0").await?;
    let seqs = opaque_seqs(a, &rid(1)).await?;
    netem(w, "router-a", "eth1", Some("delay 20500us")).await?;
    let v = a
        .wait_state("/v1/stamp/sessions", 90, |v| {
            row(v, "eth1-0").is_some_and(|s| s["last"]["min_delay_us"].as_u64() >= Some(10_200))
        })
        .await?;
    let from = row(&v, "eth1-0").context("the session")?["sent"]
        .as_u64()
        .context("sent")?;
    // 10 probes a second: 200 more are 20 s, five advertisement intervals.
    let v = a
        .wait_state("/v1/stamp/sessions", 90, |v| {
            row(v, "eth1-0").is_some_and(|s| s["sent"].as_u64() >= Some(from + 200))
        })
        .await?;
    let after = row(&v, "eth1-0").context("the session")?;
    anyhow::ensure!(
        after["advertisements"] == before["advertisements"]
            && after["advertised_min_us"] == before["advertised_min_us"],
        "the small change was advertised: {before} {after}"
    );
    let now = opaque_seqs(a, &rid(1)).await?;
    anyhow::ensure!(seqs == now, "an LSA was flooded: {seqs:?} {now:?}");
    log(format!(
        "measured {}, advertised {} us, {} advertisements in all",
        after["last"], after["advertised_min_us"], after["advertisements"]
    ));
    Ok(())
}

/// RFC 9350 flexible algorithm over RFC 8665 segment routing (#1823,
/// self-contained): on the diamond a-b-d / a-c-d, algorithm 0 reaches
/// router-d through router-b (cheap) and algorithm 128, whose definition on
/// router-d excludes admin group 1 (the b-d link, tagged at both ends), through
/// router-c. `GET /v1/ospf/segment-routing` shows the winning definition and
/// every router's flexible SID; router-a's ILM has both labels toward their
/// own next hop; a label pushed by hand follows the algorithm (MPLS counters
/// on b or c); dropping the definition ends the algorithm and its ILM entry.
#[allow(clippy::too_many_lines)]
// start-ok: fresh lab: flex-algo participation, labelled routes and Full are first events of this phase
pub async fn ospf_flex_algo(w: &mut World) -> anyhow::Result<()> {
    diamond(w).await?;
    let a = w.a()?;

    log("the winning definition and every router's flexible SID in router-a's view");
    let d_rid = rid(4);
    let v = a
        .wait_state("/v1/ospf/segment-routing", 90, |v| {
            let r = sr_of(v);
            let defs = r["flex_definitions"].as_array();
            let sids = r["flex_sids"].as_array();
            let algos = r["algorithms"].as_array();
            defs.is_some_and(|d| {
                d.iter().any(|f| {
                    f["router"] == d_rid.as_str()
                        && f["algorithm"] == 128
                        && f["winning"] == true
                        && f["exclude_admin_groups"] == serde_json::json!([1])
                })
            }) && sids.is_some_and(|s| {
                s.iter()
                    .filter(|x| x["algorithm"] == 128)
                    .fold(0, |n, _| n + 1)
                    == 4
            }) && algos.is_some_and(|a| {
                a.len() == 4
                    && a.iter()
                        .all(|x| x["algorithms"] == serde_json::json!([0, 128]))
            })
        })
        .await?;
    log(format!("router-a: {}", sr_of(&v)["flex_definitions"]));
    a.wait_ms(
        crate::events::Cursor::START,
        "ospf-flex-algo-participating",
        &[
            ("algorithm".to_string(), "128".to_string()),
            ("fad_router".to_string(), d_rid.clone()),
        ],
        90,
    )
    .await?;

    // Algorithm 0 (index 4) goes through router-b, algorithm 128 (index 104)
    // around the excluded link through router-c.
    let (l0, l128) = (SRGB + 4, SRGB + 104);
    let (b_addr, c_addr) = ("10.63.1.2", "10.63.2.2");
    let out = ilm_until(w, "router-a", 90, |o| {
        ilm_line(o, l0).is_some_and(|l| l.contains(b_addr))
            && ilm_line(o, l128).is_some_and(|l| l.contains(c_addr))
    })
    .await?;
    log(format!("router-a's ILM:\n{out}"));
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "installed-mpls-ilm-route",
            &[kv("table", "rt1"), kv("label", &l128.to_string())],
        ),
        60,
    )
    .await?;

    log("a label pushed by hand follows its algorithm: 128 crosses router-c, 0 router-b");
    let d_lo = ring_loopback(4);
    let (b_rx0, c_rx0) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    explicit_path(w, "router-a", l128, (c_addr, "eth2"), &d_lo, true).await?;
    let (b_rx1, c_rx1) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    log(format!(
        "mpls rx: router-b {b_rx0}->{b_rx1}, router-c {c_rx0}->{c_rx1}"
    ));
    anyhow::ensure!(
        c_rx1 >= c_rx0 + 5 && b_rx1 == b_rx0,
        "algorithm 128 did not cross router-c only"
    );
    explicit_path(w, "router-a", l0, (b_addr, "eth1"), &d_lo, true).await?;
    let (b_rx2, c_rx2) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    anyhow::ensure!(
        b_rx2 >= b_rx1 + 5 && c_rx2 == c_rx1,
        "algorithm 0 did not cross router-b only: b {b_rx1}->{b_rx2}, c {c_rx1}->{c_rx2}"
    );

    measured_delay(w).await?;

    log("router-d drops its definition: the algorithm stops and its ILM entry goes");
    let removed = pat(
        "removed-mpls-ilm-route",
        &[kv("table", "rt1"), kv("label", &l128.to_string())],
    );
    let (removed0, stopped0) = (a.events.cursor(), a.events.cursor());
    let d = w.get(D)?;
    for iface in ["eth1", "eth2"] {
        d.provision_flags(&diamond_flags(D, 4, iface, None)).await?;
    }
    a.wait_pat(removed0, &removed, 60).await?;
    a.wait_ms(
        stopped0,
        "ospf-flex-algo-stopped",
        &[("algorithm".to_string(), "128".to_string())],
        30,
    )
    .await?;
    ilm_until(w, "router-a", 30, |o| {
        ilm_line(o, l128).is_none() && ilm_line(o, l0).is_some()
    })
    .await?;
    // Algorithm 0 is untouched.
    ping_a(w, &d_lo, 3).await?;
    w.remove(D).await;
    w.remove(C).await;
    Ok(())
}

// --- sr-policy ---

/// Prefixes per colour class; class `k` is `100.k.0.0/16`.
const SRP_PREFIXES: usize = 200;
/// The classes: no colour, colour 100 (policy `GOLD`), colour 200 (on demand).
const SRP_PLAIN: u8 = 64;
const SRP_GOLD: u8 = 65;
const SRP_FLEX: u8 = 66;
const SRP_BINDING_SID: u32 = 15100;
/// Pings (one each 50 ms) a change may lose: a transit router drops a label
/// whose SID went before router-a moved. The first runs lost 0 to 1.
const SRP_MAX_LOSS: u32 = 20;

/// The /24 `i` of class `k`.
fn srp_prefix(k: u8, i: usize) -> String {
    format!("100.{k}.{i}.0/24")
}

/// The address of router-d a ping to class `k` answers from.
fn srp_host(k: u8) -> String {
    format!("100.{k}.0.1")
}

/// The loopback of router `n`'s VRF: `100.<k>.255.<n>`.
fn srp_vrf_host(k: u8, n: usize) -> String {
    format!("100.{k}.255.{n}")
}

fn host_address(ip: &str) -> anyhow::Result<InterfaceAddress> {
    Ok(InterfaceAddress {
        address: format!("{ip}/32").parse()?,
        label: None,
    })
}

/// iBGP between the loopbacks of router-a and router-d (`n` 1 and 4), VPNv4
/// included, and a VRF with a loopback on each. Router-d exports the classes:
/// static /24s through a veth of its own, and a loopback address in the first
/// /24 of each, for the pings.
fn srp_bgp(c: &mut Config, n: usize) -> anyhow::Result<()> {
    let bgp = c.bgp_instances.first_mut().context("no bgp instance")?;
    let name = bgp.name.clone();
    bgp.asn = 65000;
    bgp.router_id = rid(n).parse()?;
    bgp.peers.truncate(1);
    bgp.peers[0].remote_address = ring_loopback(5 - n).parse()?;
    let group = &mut bgp.peer_groups[0];
    group.remote_as = 65000;
    group.source_address = Some(SourceAddress::Loopback { label: None });
    group.address_families = vec![AddressFamily::Ipv4Unicast, AddressFamily::Vpnv4Unicast];
    group.connect_retry_time = Some(3);
    group.import_policy = Some("accept-all".into());
    group.export_policy = Some("accept-all".into());
    let mut red = vec![host_address(&srp_vrf_host(SRP_PLAIN, n))?];
    if n == 4 {
        group.export_policy = Some("COLOR".into());
        c.policy_definitions.push(PolicyDefinition {
            name: "COLOR".into(),
            source: format!(
                "if this.prefix in 100.{SRP_GOLD}.0.0/16:\n    \
                 this.bgp.extended_communities.add(color(100))\n\
                 if this.prefix in 100.{SRP_FLEX}.0.0/16:\n    \
                 this.bgp.extended_communities.add(color(200))\naccept\n"
            ),
        });
        red.push(host_address(&srp_vrf_host(SRP_GOLD, n))?);
        let lo = c
            .interfaces
            .iter_mut()
            .find(|i| i.name == "loopback-rt1")
            .context("no loopback")?;
        for k in [SRP_PLAIN, SRP_GOLD, SRP_FLEX] {
            lo.addresses.push(host_address(&srp_host(k))?);
        }
        for (name, address) in [("eth3", "10.63.9.1/24"), ("eth4", "")] {
            let mut sub = Subinterface::default();
            if !address.is_empty() {
                sub.routing_table = Some("rt1".into());
                sub.addresses = vec![InterfaceAddress {
                    address: address.parse()?,
                    label: None,
                }];
            }
            c.interfaces.push(Interface {
                name: name.into(),
                subinterfaces: vec![sub],
                ..Interface::default()
            });
        }
        let routes = [SRP_PLAIN, SRP_GOLD, SRP_FLEX]
            .into_iter()
            .flat_map(|k| (0..SRP_PREFIXES).map(move |i| srp_prefix(k, i)))
            .map(|p| {
                Ok(StaticRoute {
                    subnet: p.parse()?,
                    gateway: "10.63.9.2".parse()?,
                    ..StaticRoute::default()
                })
            })
            .collect::<anyhow::Result<_>>()?;
        c.static_routing_instances.push(StaticRoutingInstance {
            name: "classes".into(),
            routes,
        });
        let rt1 = srp_table(c)?;
        rt1.static_routing_instance = Some("classes".into());
        rt1.redistribute.push(Redistribute::default());
    }
    c.routing_tables.push(RoutingTable {
        name: VPN_TABLE.into(),
        vpn: RoutingTableVpn {
            rd: Some(format!("65000:{n}")),
            route_targets_import: vec![VPN_RT.into()],
            route_targets_export: vec![VPN_RT.into()],
            bgp_instance: Some(name),
            ..RoutingTableVpn::default()
        },
        ..RoutingTable::default()
    });
    c.interfaces.push(Interface {
        name: format!("loopback-{VPN_TABLE}"),
        addresses: red,
        routing_table: Some(VPN_TABLE.into()),
        ..Interface::default()
    });
    Ok(())
}

fn srp_table(c: &mut Config) -> anyhow::Result<&mut RoutingTable> {
    c.routing_tables
        .iter_mut()
        .find(|t| t.name == "rt1")
        .context("no rt1")
}

/// Router-a's policies. `GOLD`: preference 200 over router-c by two lists of
/// weights 3 and 1, preference 100 over router-b. `broken`: one list whose
/// label no router gave, and `drop-upon-invalid` as said.
fn srp_policies(broken: Option<bool>) -> TableSegmentRouting {
    let list = |name: &str, hops: &[(usize, u8)]| SrSegmentList {
        name: name.into(),
        segments: hops
            .iter()
            .zip(1..)
            .map(|((n, algorithm), seq)| SrSegment {
                seq: seq * 10,
                prefix: ring_loopback(*n).parse().ok(),
                algorithm: (*algorithm != 0).then_some(*algorithm),
                ..SrSegment::default()
            })
            .collect(),
        ..SrSegmentList::default()
    };
    let path = |preference, lists: &[(&str, u32)]| SrCandidatePath {
        preference,
        segment_lists: lists
            .iter()
            .map(|(name, weight)| SrWeightedList {
                name: (*name).into(),
                weight: *weight,
            })
            .collect(),
        algorithm: None,
    };
    let mut unknown = list("UNKNOWN", &[]);
    unknown.segments = vec![SrSegment {
        seq: 10,
        label: Some(900),
        ..SrSegment::default()
    }];
    TableSegmentRouting {
        segment_lists: vec![
            list("VIA-C", &[(3, 0), (4, 0)]),
            list("FLEX", &[(4, 128)]),
            list("VIA-B", &[(2, 0), (4, 0)]),
            unknown,
        ],
        policies: vec![SrPolicy {
            name: "GOLD".into(),
            color: 100,
            endpoint: ring_loopback(4).parse().ok(),
            binding_sid: Some(SRP_BINDING_SID),
            drop_upon_invalid: broken == Some(true),
            candidate_paths: if broken.is_some() {
                vec![path(200, &[("UNKNOWN", 1)])]
            } else {
                vec![
                    path(200, &[("VIA-C", 3), ("FLEX", 1)]),
                    path(100, &[("VIA-B", 1)]),
                ]
            },
        }],
        on_demand: vec![SrOnDemand {
            color: 200,
            algorithm: 128,
        }],
    }
}

/// Router-a's `GOLD` runs on the candidate path `preference` (`None`: down).
async fn srp_active(a: &Router, preference: Option<u32>) -> anyhow::Result<Value> {
    a.wait_state("/v1/segment-routing/policies?table=rt1", 90, |v| {
        let p = &v[0]["state"]["policies"][0];
        p["name"] == "GOLD"
            && p["up"] == preference.is_some()
            && p["active_preference"] == serde_json::json!(preference)
    })
    .await
}

/// The hops of `GOLD`'s first candidate path are `want`.
async fn srp_hops(a: &Router, want: &[&str]) -> anyhow::Result<()> {
    a.wait_state("/v1/segment-routing/policies?table=rt1", 90, |v| {
        v[0]["state"]["policies"][0]["candidate_paths"][0]["next_hops"] == serde_json::json!(want)
    })
    .await
    .map(drop)
}

/// Router `n` takes back its Prefix-SID of algorithm 0, or gives it again.
async fn srp_sid(w: &World, id: Id, n: u32, on: bool) -> anyhow::Result<()> {
    let sid = OspfPrefixSid {
        prefix: format!("{RLFA_LOOPBACK_PREFIX}.{n}/32").parse()?,
        index: n,
        ..OspfPrefixSid::default()
    };
    w.get(id)?
        .edit(|c| {
            let sids = &mut c.ospf_instances[0].segment_routing.prefix_sids;
            *sids = if on { vec![sid] } else { vec![] };
            Ok(())
        })
        .await
        .map(drop)
}

/// The MPLS packets routers b and c received while `traffic` ran.
async fn srp_rx(
    w: &World,
    traffic: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<(u64, u64)> {
    let rx = || async {
        anyhow::Ok((
            mpls_packets(w, "router-b").await?.0,
            mpls_packets(w, "router-c").await?.0,
        ))
    };
    let (b0, c0) = rx().await?;
    traffic.await?;
    let (b1, c1) = rx().await?;
    log(format!(
        "mpls rx: router-b +{}, router-c +{}",
        b1 - b0,
        c1 - c0
    ));
    Ok((b1 - b0, c1 - c0))
}

/// 30 pings cross router-c only (`over_c`), or router-b only. The other
/// router may see the BGP session and the replies' keepalives.
async fn srp_crosses(
    w: &World,
    over_c: bool,
    traffic: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let (b, c) = srp_rx(w, traffic).await?;
    let (over, not) = if over_c { (c, b) } else { (b, c) };
    anyhow::ensure!(
        over >= 30 && not < 15,
        "over_c={over_c}: router-b +{b}, router-c +{c} MPLS packets"
    );
    Ok(())
}

/// Shuts router-c's end of the a-c link, or opens it again: by the
/// configuration, `nos-interfaced` undoes a change made by hand.
async fn srp_shut(w: &World, shutdown: bool) -> anyhow::Result<()> {
    w.get(C)?
        .edit(|c| {
            let eth1 = c.interfaces.iter_mut().find(|i| i.name == "eth1");
            eth1.context("no eth1")?.shutdown = shutdown;
            Ok(())
        })
        .await
        .map(drop)
}

/// One change while a ping to the colour 100 class runs: router-a replaces the
/// `groups` nexthop groups of 200 routes each once, replaces no route of the
/// class by itself and removes none; the ping loses at most [`SRP_MAX_LOSS`] of its
/// packets (one each 50 ms). `groups` `None`: a local link went down, the
/// kernel itself flushed the groups over it and the backup slot carried the
/// traffic, so the routes are installed again one by one.
async fn srp_change(
    w: &World,
    what: &str,
    groups: Option<usize>,
    change: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    log(what);
    let a = w.a()?;
    // The key of this per-item event is its whole log line.
    let replaced =
        crate::events::RouteQ::keys("replaced-nexthop-group", [format!("slots={SRP_PREFIXES} ")]);
    let groups0 = a.count_route(&replaced);
    // The VRF's coloured route (table 101) is not in the class.
    let primary = [
        kv("prefix", &format!("~100.{SRP_GOLD}.")),
        kv("table_id", "100"),
        kv("backup", "false"),
    ];
    let cur = a.events.cursor();
    let dst = srp_host(SRP_GOLD);
    let ping = [
        "ping", "-I", RLFA_VRF, "-c", "300", "-i", "0.05", "-W", "1", &dst,
    ];
    // The change waits for three pings on the wire, not for time.
    let flowing = ["timeout", "30", "tcpdump", "-c", "3", "-ni", "any", "icmp"];
    let dock = &w.dock;
    let (pinged, changed) = tokio::join!(dock.in_netns(HOST_IMAGE, "router-a", &ping), async {
        dock.in_netns(HOST_IMAGE, "router-a", &flowing).await?;
        let t0 = std::time::Instant::now();
        change.await?;
        if groups.is_some_and(|g| g > 0) {
            a.wait_n_route(&replaced, groups0, 60).await?;
        }
        anyhow::Ok(t0.elapsed())
    });
    let elapsed = changed?;
    let pinged = pinged?;
    let summary = pinged
        .lines()
        .find(|l| l.contains("packet loss"))
        .context("no ping summary")?;
    let sent_received: Vec<u32> = summary
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok())
        .take(2)
        .collect();
    let lost = sent_received[0] - sent_received[1];
    let n = a.count_route(&replaced) - groups0;
    let routes = a.count_pat(cur, pat("installed-labelled-route", &primary));
    let removed = a.count_pat(cur, pat("removed-labelled-route", &primary));
    log(format!(
        "{what}: {n} group replace(s), done {} ms after the change, \
         {routes} routes of the class installed by themselves; ping lost {lost} of {}",
        elapsed.as_millis(),
        sent_received[0]
    ));
    if let Some(groups) = groups {
        anyhow::ensure!(
            n == groups,
            "{n} groups of 200 routes replaced, not {groups}"
        );
        anyhow::ensure!(routes == 0, "{routes} routes replaced by themselves");
    }
    anyhow::ensure!(removed == 0, "{removed} routes of the class removed");
    anyhow::ensure!(
        lost <= SRP_MAX_LOSS,
        "the ping lost {lost} packets: {summary}"
    );
    Ok(())
}

/// RFC 9256 SR policies over SR-MPLS (#2059, self-contained), on the diamond
/// of `ospf-flex-algo` with iBGP between the loopbacks of a and d.
pub async fn sr_policy(w: &mut World) -> anyhow::Result<()> {
    srp_setup(w).await?;
    let steps = srp_steps(w).await;
    srp_dump(w, steps).await
}

/// The diamond with the BGP of [`srp_bgp`].
async fn srp_setup(w: &mut World) -> anyhow::Result<()> {
    diamond(w).await?;
    pair_link(w, ("router-d", "eth3"), ("router-d", "eth4")).await?;
    for (id, n) in [(D, 4), (A, 1)] {
        w.get(id)?.edit(|c| srp_bgp(c, n)).await?;
    }
    // Routers b and c have no BGP: even loose uRPF would drop the replies.
    for id in [B, C] {
        w.get(id)?
            .edit(|c| {
                for i in c
                    .interfaces
                    .iter_mut()
                    .filter(|i| i.name.starts_with("eth"))
                {
                    i.l3.urpf = Some(Urpf::Off);
                }
                Ok(())
            })
            .await?;
    }
    Ok(())
}

/// The kernel state of each router when `steps` failed.
async fn srp_dump(w: &World, steps: anyhow::Result<()>) -> anyhow::Result<()> {
    if steps.is_err() {
        let dump = "ip route show vrf vrf100 | grep -v '^100.6[456].[1-9]'; ip nexthop; \
                    ip -f mpls route; ip rule";
        for r in ["router-a", "router-b", "router-c", "router-d"] {
            let out = w
                .dock
                .in_netns(NETNS_HELPER_IMAGE, r, &["sh", "-c", dump])
                .await;
            log(format!("{r}:\n{}", out.unwrap_or_default()));
        }
    }
    steps
}

// --- sr-policy-bgp ---

/// The NLRI of a colour 100 candidate path (RFC 9830 section 2.1).
fn srp_nlri(distinguisher: u32, endpoint: &str) -> anyhow::Result<String> {
    Ok(format!(
        "60{distinguisher:08x}{:08x}{}",
        100,
        hex4(endpoint)?
    ))
}

/// The UPDATE that announces it to the router whose id is `target`, with one
/// segment list of `labels`.
fn srp_announce(
    nlri: &str,
    preference: u32,
    labels: &[u32],
    target: &str,
) -> anyhow::Result<String> {
    let segments = labels.iter().map(|l| format!("01060000{:08x}", l << 12));
    let segments = segments.collect::<Vec<_>>().concat();
    let list = format!("80{:04x}00{segments}", 1 + segments.len() / 2);
    let subs = format!("0c060000{preference:08x}{list}");
    let tunnel = format!("000f{:04x}{subs}", subs.len() / 2);
    Ok(update(&[
        ibgp_base(),
        attr(0x80, 14, &format!("00014904{}00{nlri}", hex4(IP_G.s())?)),
        attr(0xC0, 16, &format!("0102{}0000", hex4(target)?)),
        attr(0xC0, 23, &tunnel),
    ]))
}

/// `sr-policy-bgp` (#2061, self-contained): the diamond of `sr-policy`, but the
/// policies of colour 100 come from a scripted BGP speaker (router-g, SAFI 73).
///
/// - A received segment list over router-c carries the class; a path for
///   another router, and a malformed one, change nothing.
/// - A path of a higher preference moves the class to router-b, its withdrawal
///   back to router-c.
/// - With the last path withdrawn the class is on the IGP path.
pub async fn sr_policy_bgp(w: &mut World) -> anyhow::Result<()> {
    srp_setup(w).await?;
    w.a()?
        .edit(|c| {
            let bgp = c.bgp_instances.first_mut().context("no bgp instance")?;
            let mut group = bgp.peer_groups[0].clone();
            group.name = "controller".into();
            group.source_address = None;
            group.address_families = vec![AddressFamily::Ipv4SrPolicy];
            let mut peer = bgp.peers[0].clone();
            peer.remote_address = IP_G.s().parse()?;
            peer.peer_group.clone_from(&group.name);
            bgp.peer_groups.push(group);
            bgp.peers.push(peer);
            Ok(())
        })
        .await?;
    let steps = srp_bgp_steps(w).await;
    w.dock.container_remove("router-g").await;
    srp_dump(w, steps).await
}

async fn srp_bgp_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let end = ring_loopback(4);
    let gold = srp_host(SRP_GOLD);
    let last = srp_prefix(SRP_GOLD, SRP_PREFIXES - 1);
    let [one, two, three, four] = [1, 2, 3, 4].map(|n| srp_nlri(n, &end));
    let (one, two) = (one?, two?);
    let withdraw = |nlri: &str| update(&[attr(0x80, 15, &format!("000149{nlri}"))]);
    let over = |n: u32| [SRGB + n, SRGB + 4];
    let mut malformed = srp_announce(&four?, 900, &over(2), &rid(1))?;
    // The tunnel type 15 becomes 14: no SR policy, treat-as-withdraw.
    let at = malformed.rfind("000f").context("no tunnel type")?;
    malformed.replace_range(at..at + 4, "000e");
    let steps = [
        vec![
            srp_announce(&three?, 900, &over(2), &rid(2))?,
            malformed,
            srp_announce(&one, 100, &over(3), &rid(1))?,
        ],
        vec![srp_announce(&two, 200, &over(2), &rid(1))?],
        vec![withdraw(&two)],
        vec![withdraw(&one)],
    ];

    log("no policy: colour 100 uses the IGP path over router-b");
    srp_settled(w).await?;
    wait_candidate(a, &last, 120, |c| {
        c["source"] == "Bgp" && c["installed"] == true
    })
    .await?;
    srp_crosses(w, false, ping_a(w, &gold, 30)).await?;

    // The paths of the one policy: origin, preference, active.
    let paths = |v: &Value| -> Vec<(u64, u64, bool)> {
        let p = &v[0]["state"]["policies"];
        let all = p.as_array().into_iter().flatten();
        all.filter_map(|p| p["candidate_paths"].as_array())
            .flatten()
            .map(|c| {
                let n = |k: &str| c[k].as_u64().unwrap_or_default();
                (n("protocol_origin"), n("preference"), c["active"] == true)
            })
            .collect()
    };
    let name = format!("bgp 100 {end}");
    let active = |want: Vec<(u64, u64, bool)>, steered: bool| {
        let (last, name) = (&last, &name);
        async move {
            a.wait_state("/v1/segment-routing/policies?table=rt1", 60, |v| {
                paths(v) == want
            })
            .await?;
            let policy = if steered {
                serde_json::json!([name])
            } else {
                serde_json::json!([])
            };
            wait_candidate(a, last, 60, |c| {
                c["sr_policy"] == policy && c["installed"] == true
            })
            .await
        }
    };
    log("router-g sends a list over router-c: the class follows it");
    scripted(w, ("router-g", IP_G, RID_G, 65000), &[(1, 73)], &steps).await?;
    active(vec![(20, 100, true)], true).await?;
    srp_crosses(w, true, ping_a(w, &gold, 30)).await?;

    log("a path of a higher preference over router-b takes over");
    next_step(w, "router-g").await?;
    active(vec![(20, 200, true), (20, 100, false)], true).await?;
    srp_crosses(w, false, ping_a(w, &gold, 30)).await?;

    log("it is withdrawn: back over router-c");
    next_step(w, "router-g").await?;
    active(vec![(20, 100, true)], true).await?;
    srp_crosses(w, true, ping_a(w, &gold, 30)).await?;

    log("the last path is withdrawn: the IGP path");
    next_step(w, "router-g").await?;
    active(vec![], false).await?;
    srp_crosses(w, false, ping_a(w, &gold, 30)).await
}

/// OSPF settled at both ends: until the last SPF the path may be router-c's.
async fn srp_settled(w: &World) -> anyhow::Result<()> {
    let ends = [(A, 4, "10.63.1.2"), (D, 1, "10.63.3.1")];
    for (id, n, over_b) in ends {
        wait_candidate(w.get(id)?, &format!("10.62.0.{n}/32"), 60, |c| {
            c["gateways"] == serde_json::json!([over_b])
                && c["mpls_labels"] == serde_json::json!([[SRGB + n]])
        })
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn srp_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let policy = |a: &Value| a["sr_policy"].clone();
    let host = |k| srp_host(k);
    // The last prefix of a class: the whole class is in the table.
    let last = |k| srp_prefix(k, SRP_PREFIXES - 1);

    log("no policy: the three classes use the IGP path of the BGP next hop");
    srp_settled(w).await?;
    for k in [SRP_PLAIN, SRP_GOLD, SRP_FLEX] {
        wait_candidate(a, &last(k), 120, |c| {
            c["source"] == "Bgp" && c["installed"] == true
        })
        .await?;
    }
    srp_crosses(w, false, ping_a(w, &host(SRP_GOLD), 30)).await?;

    log("the policies: colour 100 on GOLD, colour 200 on algorithm 128");
    a.edit(|c| {
        srp_table(c)?.segment_routing = srp_policies(None);
        Ok(())
    })
    .await?;
    let state = srp_active(a, Some(200)).await?;
    log(format!("router-a: {}", state[0]["state"]));
    for (k, name) in [(SRP_GOLD, "GOLD"), (SRP_FLEX, "on-demand 200")] {
        let c = wait_candidate(a, &last(k), 60, |c| {
            policy(c) == serde_json::json!([name]) && c["installed"] == true
        })
        .await?;
        log(format!("{}: {c}", last(k)));
    }
    let c = wait_candidate(a, &last(SRP_PLAIN), 30, |c| c["installed"] == true).await?;
    anyhow::ensure!(policy(&c) == serde_json::json!([]), "no colour, but {c}");
    let (d_sid, d_flex) = (SRGB + 4, SRGB + 104);
    let nh = w
        .dock
        .in_netns(NETNS_HELPER_IMAGE, "router-a", &["ip", "nexthop"])
        .await?
        .replace("  ", " ");
    log(format!("router-a's nexthops:\n{nh}"));
    // Router-c is the penultimate hop of its own SID: only router-d's is left.
    let id_of = |encap: String| {
        nh.lines()
            .find(|l| l.contains(&encap) && l.contains("via 10.63.2.2"))
            .and_then(|l| l.split_whitespace().nth(1))
            .with_context(|| format!("no nexthop with {encap}"))
    };
    let (via_c, flex) = (
        id_of(format!("encap mpls {d_sid} "))?,
        id_of(format!("encap mpls {d_flex} "))?,
    );
    anyhow::ensure!(
        [format!("{via_c},3/{flex}"), format!("{flex}/{via_c},3")]
            .iter()
            .any(|g| nh.contains(&format!("group {g} "))),
        "no group of weights 3 and 1"
    );
    srp_crosses(w, true, ping_a(w, &host(SRP_GOLD), 30)).await?;
    srp_crosses(w, true, ping_a(w, &host(SRP_FLEX), 30)).await?;
    srp_crosses(w, false, ping_a(w, &host(SRP_PLAIN), 30)).await?;

    log("binding SID: router-b pushes 15100 toward router-a, which sends it over router-c");
    ilm_until(w, "router-a", 30, |o| {
        ilm_line(o, SRP_BINDING_SID).is_some()
    })
    .await?;
    let (_, c_rx) = srp_rx(
        w,
        explicit_path(
            w,
            "router-b",
            SRP_BINDING_SID,
            ("10.63.1.1", "eth1"),
            &host(SRP_GOLD),
            true,
        ),
    )
    .await?;
    anyhow::ensure!(c_rx >= 10, "router-c saw {c_rx} packets of the binding SID");

    // Router-c stays in reach, around the ring: the path keeps its first list.
    srp_change(
        w,
        "link a-c down: GOLD reaches router-c over router-b",
        None,
        async {
            srp_shut(w, true).await?;
            srp_hops(a, &["10.63.1.2 16003/16004 weight 1"]).await
        },
    )
    .await?;
    srp_change(
        w,
        "router-c drops its SID: the second path",
        Some(1),
        async {
            srp_sid(w, C, 3, false).await?;
            srp_active(a, Some(100)).await.map(drop)
        },
    )
    .await?;
    srp_change(w, "router-b drops its SID: the IGP path", Some(0), async {
        srp_sid(w, B, 2, false).await?;
        srp_active(a, None).await.map(drop)
    })
    .await?;
    wait_candidate(a, &last(SRP_GOLD), 30, |c| {
        policy(c) == serde_json::json!([]) && c["installed"] == true
    })
    .await?;
    srp_change(w, "router-b's SID back", Some(0), async {
        srp_sid(w, B, 2, true).await?;
        srp_active(a, Some(100)).await.map(drop)
    })
    .await?;
    srp_change(w, "router-c's SID back", Some(1), async {
        srp_sid(w, C, 3, true).await?;
        srp_active(a, Some(200)).await.map(drop)
    })
    .await?;
    srp_change(
        w,
        "link a-c back: both lists over router-c",
        Some(2),
        async {
            srp_shut(w, false).await?;
            srp_hops(a, &["10.63.2.2 16004 weight 3", "10.63.2.2 16104 weight 1"]).await
        },
    )
    .await?;

    log("drop-upon-invalid: a policy with no valid path drops its traffic");
    let discarded = crate::events::RouteQ::new(&last(SRP_GOLD), true).discard(true);
    let cur = a.events.cursor();
    a.edit(|c| {
        srp_table(c)?.segment_routing = srp_policies(Some(true));
        Ok(())
    })
    .await?;
    srp_active(a, None).await?;
    a.wait_ev(cur, &discarded, 60).await?;
    let dst = host(SRP_GOLD);
    let gone = [
        "sh",
        "-c",
        &format!("! ping -I {RLFA_VRF} -c 3 -i 0.2 -W 1 {dst}"),
    ];
    w.dock.in_netns(HOST_IMAGE, "router-a", &gone).await?;
    log("without the option the traffic is back, on the IGP path");
    a.edit(|c| {
        srp_table(c)?.segment_routing = srp_policies(Some(false));
        Ok(())
    })
    .await?;
    srp_crosses(w, false, ping_a(w, &dst, 30)).await?;

    log("L3VPN between a and d, not adjacent: transport label under the policy stack");
    a.edit(|c| {
        srp_table(c)?.segment_routing = srp_policies(None);
        Ok(())
    })
    .await?;
    srp_active(a, Some(200)).await?;
    let (vrf, _) = super::leak::vrf_of(a, VPN_TABLE).await?;
    let src = srp_vrf_host(SRP_PLAIN, 1);
    for (k, over_c, name) in [(SRP_PLAIN, false, vec![]), (SRP_GOLD, true, vec!["GOLD"])] {
        let dst = srp_vrf_host(k, 4);
        let prefix = format!("{dst}/32");
        let row = crate::poll::until(
            90,
            &format!("router-a: {prefix} in {VPN_TABLE}"),
            || async {
                let rows = a.routes_walk(VPN_TABLE, None).await.unwrap_or_default();
                Ok(rows
                    .iter()
                    .find(|p| p["prefix"] == prefix.as_str())
                    .map(|p| p["candidates"][0].clone())
                    .filter(|c| c["sr_policy"] == serde_json::json!(name)))
            },
        )
        .await?;
        log(format!("{prefix}: {row}"));
        anyhow::ensure!(
            row["mpls_labels"][0]
                .as_array()
                .is_some_and(|l| l.len() == 2),
            "{prefix}: not a transport and a VPN label"
        );
        // The replies always come back over router-b, with labels of their own.
        let bind = [vrf.as_str(), src.as_str()];
        let ping = ping_from(w, "router-a", &bind, &dst, 30);
        let (b, c) = srp_rx(w, ping).await?;
        anyhow::ensure!(
            if over_c {
                c >= 30 && b < 50
            } else {
                b >= 60 && c < 15
            },
            "{prefix} over_c={over_c}: router-b +{b}, router-c +{c} MPLS packets"
        );
    }
    Ok(())
}

// --- ospfv3-sr ---

/// IPv6 loopback of router `n` in the `ospfv3-sr` lab.
fn lo6(n: usize) -> String {
    format!("2001:db8:ff63::{n}")
}

/// The static route router-c redistributes (an ASBR with a Prefix-SID of its own).
const V3_EXTERNAL: &str = "2001:db8:ffc::99";
/// Its Prefix-SID index: it keeps the label (NP) toward the ASBR.
const V3_EXTERNAL_INDEX: u32 = 50;

/// Router `n` on `iface`: `address` (link `link`'s /64, `end` 1 or 2) in
/// `profile` of `area`; extended LSAs, segment routing with the loopback's
/// SID (and flexible algorithm 128, `fad` = what it says), the loopback in the
/// first call only (`lo`); `extra` appended.
#[allow(clippy::too_many_arguments)]
fn v3_flags(
    id: Id,
    n: usize,
    (iface, link, end): (&str, usize, usize),
    (area, profile): (&str, &str),
    lo: bool,
    fad: &str,
    extra: &[String],
) -> Vec<String> {
    let mut f = strings(&[
        "--interface",
        iface,
        "--address",
        &format!("10.63.{link}.{end}/24"),
        "--address6",
        &format!("2001:db8:63:{link}::{end}/64"),
        "--asn",
        &id.asn.to_string(),
        "--router-id",
        id.rid,
        "--remote-as",
        &id.remote_as.to_string(),
        "--peer",
        id.peer_ip.s(),
        "--ospfv3-instance",
        OSPFV3_INSTANCE,
        "--ospfv3-router-id",
        &rid(n),
        "--ospfv3-area",
        area,
        "--ospfv3-profile",
        profile,
        "--ospfv3-interface-profile",
        profile,
        "--ospfv3-extended-lsa",
        "--ospfv3-segment-routing",
        "on",
        "--ospfv3-prefix-sid",
        &format!("{}={n}", lo6(n)),
        "--ospfv3-flex-algorithm",
        fad,
        "--ospfv3-flex-sid",
        &format!("{}=128:{}", lo6(n), 100 + n),
    ]);
    if lo {
        f.extend(strings(&[
            "--ospfv3-loopback-address",
            &format!("{}/128", lo6(n)),
            "--ospfv3-loopback-profile",
            profile,
        ]));
    }
    match profile {
        "heavy" => f.extend(strings(&["--ospfv3-profile-cost", "10"])),
        "ag" => f.extend(strings(&["--ospfv3-admin-groups", "1"])),
        _ => {}
    }
    f.extend_from_slice(extra);
    f
}

/// What router-d's flexible algorithm 128 says (excluding admin group 1).
const V3_FAD: &str = "128,advertise,priority=100,exclude=1";

/// The five routers' interfaces: `(router, iface, link, end, area, profile)`.
/// Links: 1 a-b (area 0), 2 a-c (heavy), 3 b-d (admin group 1), 4 c-d (heavy)
/// and 5 d-e in area 1, so router-d is an ABR; router-c redistributes a static
/// /128 (an ASBR with a Prefix-SID).
#[allow(clippy::type_complexity)]
const V3_IFACES: [(usize, &str, usize, usize, &str, &str); 9] = [
    (1, "eth1", 1, 1, "0.0.0.0", "p"),
    (1, "eth2", 2, 1, "0.0.0.0", "heavy"),
    (2, "eth1", 1, 2, "0.0.0.0", "p"),
    (2, "eth2", 3, 1, "0.0.0.0", "ag"),
    (3, "eth1", 2, 2, "0.0.0.0", "heavy"),
    (3, "eth2", 4, 1, "0.0.0.0", "heavy"),
    (4, "eth1", 3, 2, "0.0.0.0", "ag"),
    (4, "eth2", 4, 2, "0.0.0.0", "heavy"),
    (4, "eth3", 5, 1, "0.0.0.1", "p1"),
];

/// Provisions every router (`fad`: router-d's flexible algorithm definition).
async fn v3_provision(w: &World, fad: &str) -> anyhow::Result<()> {
    let ids = [A, B, C, D, E];
    let mut seen = [false; 6];
    let mut rows: Vec<(usize, &str, usize, usize, &str, &str)> = V3_IFACES.to_vec();
    rows.push((5, "eth1", 5, 2, "0.0.0.1", "p1"));
    for (n, iface, link, end, area, profile) in rows {
        let lo = !std::mem::replace(&mut seen[n], true);
        let mut extra = Vec::new();
        if n == 3 {
            extra.extend(strings(&[
                "--static-route",
                &format!("{V3_EXTERNAL}/128"),
                "--static-gateway",
                "2001:db8:63:2::1",
                "--redistribute-to-ospfv3",
                "--ospfv3-prefix-sid",
                &format!("{V3_EXTERNAL}={V3_EXTERNAL_INDEX},no-php"),
            ]));
        }
        let f = v3_flags(
            ids[n - 1],
            n,
            (iface, link, end),
            (area, profile),
            lo,
            if n == 4 { fad } else { "128" },
            &extra,
        );
        w.get(ids[n - 1])?.provision_flags(&f).await?;
    }
    Ok(())
}

/// `ip` argv in `router`'s netns.
async fn netns_ip(w: &World, router: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut v = vec!["ip"];
    v.extend_from_slice(args);
    w.dock.in_netns(NETNS_HELPER_IMAGE, router, &v).await
}

/// The next hop `via inet6 <addr>` of an ILM line.
fn ilm_gateway(line: &str) -> Option<&str> {
    let mut t = line.split_whitespace();
    t.find(|w| *w == "inet6")?;
    t.next()
}

/// A label pushed by hand from router-a toward `dst` through `via` on `dev`
/// (table 200 and a rule at pref 900, as `explicit_path`), pinging when asked.
async fn explicit_path6(
    w: &World,
    label: u32,
    (via, dev): (&str, &str),
    dst: &str,
) -> anyhow::Result<()> {
    let host = format!("{dst}/128");
    let l = label.to_string();
    netns_ip(
        w,
        "router-a",
        &[
            "-6", "route", "replace", &host, "encap", "mpls", &l, "via", "inet6", via, "dev", dev,
            "table", "200",
        ],
    )
    .await?;
    let rule = netns_ip(
        w,
        "router-a",
        &[
            "-6", "rule", "add", "to", &host, "lookup", "200", "pref", "900",
        ],
    )
    .await;
    let res = match rule {
        Ok(_) => ping_a(w, dst, 10).await,
        Err(e) => Err(e),
    };
    let _ = netns_ip(
        w,
        "router-a",
        &["-6", "rule", "del", "to", &host, "pref", "900"],
    )
    .await;
    let _ = netns_ip(w, "router-a", &["-6", "route", "flush", "table", "200"]).await;
    res
}

/// RFC 8666 segment routing and RFC 9350 flexible algorithms over OSPFv3
/// (#1815, self-contained): a diamond a-b-d / a-c-d in area 0 whose b-d link
/// carries admin group 1, router-d an ABR to area 1 (router-e) and router-c
/// an ASBR redistributing a static /128 with a Prefix-SID. REST first: the
/// SRGBs, the ABR's copy of router-e's SID, the ASBR's external SID, the Adj-SID
/// of b toward d and router-d's winning definition; then the labelled routes
/// and the ILM of router-a (algorithm 0 toward d through b, algorithm 128
/// around the excluded link through c); then forwarding, read from the kernel
/// MPLS counters (a ping to d's loopback, an Adj-SID packet crossing b, an
/// algorithm 128 label crossing c); finally router-d drops its definition and
/// the algorithm's ILM entry goes.
#[allow(clippy::too_many_lines)]
// start-ok: fresh lab: flex-algo participation, labelled routes and Full are first events of this phase
pub async fn ospfv3_sr(w: &mut World) -> anyhow::Result<()> {
    let routers = [A, B, C, D, E];
    w.start_many(routers.map(|id| (id, None, &[][..])).to_vec())
        .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for (from, to) in [
        (("router-a", "eth1"), ("router-b", "eth1")),
        (("router-a", "eth2"), ("router-c", "eth1")),
        (("router-b", "eth2"), ("router-d", "eth1")),
        (("router-c", "eth2"), ("router-d", "eth2")),
        (("router-d", "eth3"), ("router-e", "eth1")),
    ] {
        pair_link(w, from, to).await?;
    }
    for r in routers.map(|id| id.name) {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                r,
                &[
                    "sh",
                    "-c",
                    "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding",
                ],
            )
            .await?;
    }
    let c_v3 = w.a()?.events.cursor();
    v3_provision(w, V3_FAD).await?;
    let a = w.a()?;
    for (link, neighbor) in [("eth1.0", 2), ("eth2.0", 3)] {
        a.wait_pat(
            c_v3,
            pat(
                "ospfv3-neighbor-reached-full",
                &[kv("link", link), kv("neighbor", &rid(neighbor))],
            ),
            90,
        )
        .await?;
    }
    super::bgp::mpls_ready(w, &routers.map(|id| id.name)).await?;

    log("REST: SRGBs, the ABR's copy, the ASBR's SID, an Adj-SID and the winning definition");
    let (d_rid, c_rid, b_rid) = (rid(4), rid(3), rid(2));
    let (e_lo, d_lo) = (lo6(5), lo6(4));
    let v = a
        .wait_state("/v1/ospfv3/segment-routing", 120, |v| {
            let r = sr_of(v);
            let has = |key: &str, f: &dyn Fn(&Value) -> bool| {
                r[key].as_array().is_some_and(|l| l.iter().any(f))
            };
            // Four routers' SRGBs: router-e's RI LSA stays in area 1.
            r["srgb"].as_array().is_some_and(|s| s.len() == 4)
                && has("prefix_sids", &|p| {
                    p["router"] == d_rid.as_str()
                        && p["prefix"] == e_lo.as_str()
                        && p["value"] == 5
                        && p["label"] == SRGB + 5
                })
                && has("prefix_sids", &|p| {
                    p["router"] == c_rid.as_str()
                        && p["prefix"] == V3_EXTERNAL
                        && p["value"] == V3_EXTERNAL_INDEX
                })
                && has("adj_sids", &|s| {
                    s["router"] == b_rid.as_str() && s["link_id"] == d_rid.as_str()
                })
                && has("flex_definitions", &|f| {
                    f["router"] == d_rid.as_str()
                        && f["algorithm"] == 128
                        && f["winning"] == true
                        && f["exclude_admin_groups"] == serde_json::json!([1])
                })
        })
        .await?;
    log(format!("router-a: {}", sr_of(&v)["prefix_sids"]));
    a.wait_ms(
        crate::events::Cursor::START,
        "ospfv3-flex-algo-participating",
        &[
            ("algorithm".to_string(), "128".to_string()),
            ("fad_router".to_string(), d_rid.clone()),
        ],
        90,
    )
    .await?;

    log("labelled routes: inter-area through the ABR's copy, external through the ASBR's SID");
    let labelled = |lo: &str, l: u32| {
        pat(
            "installed-labelled-route",
            &[
                kv("prefix", &format!("{lo}/128")),
                kv("labels", &format!("[[{l}]]")),
            ],
        )
    };
    // Router-d's loopback: next hop b, b's SRGB base plus d's index.
    a.wait_pat(c_v3, labelled(&d_lo, SRGB + 4), 90).await?;
    a.wait_pat(c_v3, labelled(&e_lo, SRGB + 5), 90).await?;
    // The external /128's next hop is the ASBR itself; NP keeps the label.
    a.wait_pat(c_v3, labelled(V3_EXTERNAL, SRGB + V3_EXTERNAL_INDEX), 90)
        .await?;

    // Algorithm 0 (index 4) goes through router-b (a's eth1), algorithm 128
    // (index 104) around the excluded link through router-c (eth2).
    let (l0, l128) = (SRGB + 4, SRGB + 104);
    let out = ilm_until(w, "router-a", 90, |o| {
        ilm_line(o, l0).is_some_and(|l| l.contains("dev eth1"))
            && ilm_line(o, l128).is_some_and(|l| l.contains("dev eth2"))
    })
    .await?;
    log(format!("router-a's ILM:\n{out}"));
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "installed-mpls-ilm-route",
            &[kv("table", "rt1"), kv("label", &l128.to_string())],
        ),
        60,
    )
    .await?;

    // The ping needs every hop's ILM: router-b for the algorithm 0 label,
    // router-c for the algorithm 128 label (no retry: wait for the events, #2035).
    for (id, label) in [(B, l0), (C, l128)] {
        let rt = w.get(id)?;
        rt.events
            .next(crate::events::Cursor::START, "IlmChanged installed", 90, |e| {
                matches!(&e.kind, nos_proto::EventKind::IlmChanged { label: got, installed: true, .. }
                    if *got == label)
            })
            .await
            .with_context(|| format!("{}: ILM for label {label}", rt.name()))?;
    }
    // The reply comes back by router-d's route to router-a's loopback: wait for
    // that kernel route too, so the ping needs no retry (#2035).
    let (back_rt, a_lo) = (w.get(D)?, format!("{}/128", lo6(1)));
    back_rt
        .events
        .next(
            crate::events::Cursor::START,
            "route back to router-a",
            90,
            |e| {
                matches!(&e.kind, nos_proto::EventKind::RouteChanged { prefix, installed: true, .. }
                if *prefix == a_lo)
            },
        )
        .await
        .context("router-d: route to router-a's loopback")?;
    log("a ping to d's loopback crosses router-b as MPLS");
    let (b_rx0, c_rx0) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    ping_a(w, &d_lo, 5).await?;
    let (b_rx1, c_rx1) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    log(format!("mpls rx: b {b_rx0}->{b_rx1}, c {c_rx0}->{c_rx1}"));
    anyhow::ensure!(b_rx1 >= b_rx0 + 5, "no labelled packets across router-b");

    log("router-b's Adj-SID toward d as the only label");
    let adj = adj_label(&v, &b_rid, &d_rid).context("no Adj-SID of b toward d")?;
    let b_ll = ilm_line(&out, l0)
        .and_then(ilm_gateway)
        .context("router-a's ILM has no gateway toward b")?
        .to_string();
    let b_to_d = "2001:db8:63:3::2";
    explicit_path6(w, u32::try_from(adj)?, (&b_ll, "eth1"), b_to_d).await?;
    let b_rx2 = mpls_packets(w, "router-b").await?.0;
    anyhow::ensure!(b_rx2 >= b_rx1 + 5, "the Adj-SID packet did not cross b");

    log("an algorithm 128 label follows its algorithm: through router-c only");
    let c_ll = ilm_line(&out, l128)
        .and_then(ilm_gateway)
        .context("router-a's ILM has no gateway toward c")?
        .to_string();
    let (b_rx3, c_rx2) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    explicit_path6(w, l128, (&c_ll, "eth2"), &d_lo).await?;
    let (b_rx4, c_rx3) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    log(format!("mpls rx: b {b_rx3}->{b_rx4}, c {c_rx2}->{c_rx3}"));
    anyhow::ensure!(
        c_rx3 >= c_rx2 + 5 && b_rx4 == b_rx3,
        "algorithm 128 did not cross router-c only"
    );

    log("router-d drops its definition: the algorithm stops and its ILM entry goes");
    let removed = pat(
        "removed-mpls-ilm-route",
        &[kv("table", "rt1"), kv("label", &l128.to_string())],
    );
    let (removed0, stopped0) = (a.events.cursor(), a.events.cursor());
    // Same configuration, no `advertise` on router-d.
    v3_provision(w, "128").await?;
    let a = w.a()?;
    a.wait_pat(removed0, &removed, 60).await?;
    a.wait_ms(
        stopped0,
        "ospfv3-flex-algo-stopped",
        &[("algorithm".to_string(), "128".to_string())],
        30,
    )
    .await?;
    ilm_until(w, "router-a", 30, |o| {
        ilm_line(o, l128).is_none() && ilm_line(o, l0).is_some()
    })
    .await?;
    // Algorithm 0 is untouched.
    ping_a(w, &d_lo, 3).await?;
    for id in [E, D, C, B] {
        w.remove(id).await;
    }
    Ok(())
}
