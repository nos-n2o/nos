//! OSPF TI-LFA (#1811, #2060, group `ospf-resilience`) and flexible algorithm (#1823,
//! group `ospf-area`) on veth topologies of real routers. State is read from
//! router-a's REST views first (`GET /v1/routes/rt1`, `GET /v1/ospf/segment-routing`),
//! then the kernel's ILM and MPLS counters, then `tcpdump`.

use anyhow::Context;
use serde_json::Value;

use super::bgp::frozen;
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
fn flags(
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

/// The kernel pushes `label` toward `via` for packets to `dst`, outside table
/// 100 (nos-ribd owns it, #1512): table 200 and a rule at pref 900.
pub(super) async fn explicit_path(
    w: &World,
    label: u32,
    (via, dev): (&str, &str),
    dst: &str,
    ping: bool,
) -> anyhow::Result<()> {
    let host = format!("{dst}/32");
    let run = |args: Vec<String>| async move {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        w.dock.in_netns(NETNS_HELPER_IMAGE, "router-a", &args).await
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
        res = ping_a(w, dst, 10).await;
    }
    for cmd in cleanup {
        let _ = run(cmd).await;
    }
    res.map(drop)
}

/// `ping -I vrf100` from router-a, requiring no loss.
async fn ping_a(w: &World, dst: &str, count: u32) -> anyhow::Result<()> {
    let c = count.to_string();
    // The label path programs router by router: a ping that loses everything just after
    // router-a's own ILM is up is the state still converging, so it is retried (#2035).
    let last = std::cell::RefCell::new(String::new());
    crate::poll::until(60, &format!("router-a: lossless ping to {dst}"), || async {
        let out = w
            .dock
            .in_netns(
                HOST_IMAGE,
                "router-a",
                &[
                    "ping", "-I", RLFA_VRF, "-c", &c, "-i", "0.3", "-W", "2", dst,
                ],
            )
            .await;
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
    })
    .await
    .map_err(|e| anyhow::anyhow!("{e:#}; last ping: {}", last.borrow()))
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
    let fad = "128,advertise,priority=100,exclude=1";
    let c_dia = w.a()?.events.cursor();
    for (i, id) in routers.into_iter().enumerate() {
        let r = w.get(id)?;
        for iface in ["eth1", "eth2"] {
            r.provision_flags(&diamond_flags(id, i + 1, iface, Some(fad)))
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
    super::bgp::mpls_ready(w, &routers.map(|id| id.name)).await?;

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
    explicit_path(w, l128, (c_addr, "eth2"), &d_lo, true).await?;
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
    explicit_path(w, l0, (b_addr, "eth1"), &d_lo, true).await?;
    let (b_rx2, c_rx2) = (
        mpls_packets(w, "router-b").await?.0,
        mpls_packets(w, "router-c").await?.0,
    );
    anyhow::ensure!(
        b_rx2 >= b_rx1 + 5 && c_rx2 == c_rx1,
        "algorithm 0 did not cross router-b only: b {b_rx1}->{b_rx2}, c {c_rx1}->{c_rx2}"
    );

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
