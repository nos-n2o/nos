//! IS-IS loop-free alternates on veth rings, group `isis-ext` (#1968): RFC 5286
//! LFA on a three-member ring with FRR `isisd` as a member (`isis-lfa`), RFC
//! 7490 remote LFA on the five-router ring of `ospf-remote-lfa`, repaired by
//! IP-in-IP (`isis-remote-lfa`) or an SR tunnel (`isis-remote-lfa-sr`). State
//! is read from router-a's REST views first; the data plane from `tcpdump`.

use serde_json::Value;

use super::bgp::{frozen, mpls_ready};
use super::frr::{frr_dump_on_err, frr_start};
use super::isis_frr::{route_row, rows, FRR_LO4, FRR_NET, SHOW_NEIGHBORS, SHOW_ROUTES};
use super::ospf::{ring_link, ring_loopback, RING};
use crate::consts::*;
use crate::events::RoutePat;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, Id, Router, A, C, D, E};
use crate::world::World;

/// SRGB of every ring router; router `n`'s loopback has Prefix-SID index `n`.
const SRGB_BASE: u32 = 16000;

/// The NET of NOS router `n` (system id `0000.0000.000n`).
fn net(n: usize) -> String {
    format!("49.0001.0000.0000.{n:04}.00")
}

/// `iface` at `address` in IS-IS level 2, point-to-point, hello 1 s x 3,
/// profile `profile` at `metric`, LFA on; `extra` appended.
fn isis_flags(
    id: Id,
    n: usize,
    (iface, address): (&str, &str),
    (profile, metric): (&str, u32),
    extra: &[&str],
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
        "--isis-instance",
        "isis1",
        "--isis-net",
        &net(n),
        "--isis-type",
        "level-2",
        "--isis-profile",
        profile,
        "--isis-circuit-type",
        "level-2",
        "--isis-network-type",
        "point-to-point",
        "--isis-hello-interval",
        "1",
        "--isis-hello-multiplier",
        "3",
        "--isis-metric",
        &metric.to_string(),
        "--isis-lfa",
    ]);
    f.extend(strings(extra));
    f
}

/// How many adjacencies of `v` (`show isis neighbors`) are `Up`.
fn up_count(v: &Value) -> usize {
    rows(v)
        .iter()
        .filter(|r| r["state"] == "Up")
        .fold(0, |n, _| n + 1)
}

/// The `show isis route` row field `key` of `prefix` as text.
fn field<'a>(v: &'a Value, prefix: &str, key: &str) -> Option<&'a str> {
    route_row(v, prefix)?[key].as_str()
}

/// The first next hop of `prefix` in a `show isis route` reply.
fn first_hop<'a>(v: &'a Value, prefix: &str) -> Option<&'a str> {
    route_row(v, prefix)?["next_hops"].get(0)?.as_str()
}

/// `echo 1 > ip_forward` in each router's netns.
pub(super) async fn forwarding(w: &World, routers: &[&str]) -> anyhow::Result<()> {
    for r in routers {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                r,
                &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
            )
            .await?;
    }
    Ok(())
}

/// Runs `tcpdump -c 1 <filter>` on `at` (timeout 30 s) and a 100-packet ping
/// from router-a's VRF to `dst` together; after three pings on the wire, router-a's eth1 is deleted
/// (both veth ends go, the primary route with them). Returns the capture.
pub(super) async fn ping_across_cut(
    w: &World,
    at: &str,
    iface: &str,
    filter: &str,
    dst: &str,
) -> anyhow::Result<String> {
    let tcpdump = ["timeout", "30", "tcpdump", "-c", "1", "-ni", iface, filter];
    // The cut waits for three pings on the wire, not for time.
    let flowing = [
        "timeout",
        "30",
        "tcpdump",
        "-c",
        "3",
        "-ni",
        "eth1",
        "icmp or icmp6",
    ];
    // The ping runs across the cut: one started after it pays the container
    // start and can miss the window where the backup is the only route (#735).
    let ping = [
        "ping", "-I", RLFA_VRF, "-c", "100", "-i", "0.2", "-W", "1", dst,
    ];
    let dock = &w.dock;
    let (captured, pinged, cut) = tokio::join!(
        dock.in_netns(HOST_IMAGE, at, &tcpdump),
        dock.in_netns(HOST_IMAGE, "router-a", &ping),
        async {
            dock.in_netns(HOST_IMAGE, "router-a", &flowing).await?;
            log("cutting router-a's eth1");
            dock.ip(
                NETNS_HELPER_IMAGE,
                Some("router-a"),
                false,
                &["link", "del", "eth1"],
            )
            .await
        }
    );
    cut?;
    let pinged = pinged?;
    log(format!("router-a's ping to {dst}: {}", pinged.trim()));
    anyhow::ensure!(
        !pinged.contains(" 100% packet loss"),
        "router-a's ping to {dst} never got through: {pinged}"
    );
    let captured = captured.map_err(|e| anyhow::anyhow!("no `{filter}` on {at}: {e:#}"))?;
    log(format!("{at}: {}", captured.trim()));
    Ok(captured)
}

// --- isis-lfa: a, c (nos) and f (FRR) ---

/// FRR's `frr.conf` for the three-member ring: a passive loopback and two
/// point-to-point level-2 circuits, eth1 to router-a and eth2 to router-c.
fn frr_conf_ring() -> String {
    let circuit = |iface: &str, addr: &str| {
        format!(
            "interface {iface}\n no shutdown\n ip address {addr}\n ip router isis 1\n \
             isis network point-to-point\n isis hello-interval 1\n isis hello-multiplier 3\nexit\n!\n"
        )
    };
    format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         interface lo\n ip address {FRR_LO4}\n ip router isis 1\n isis passive\nexit\n!\n\
         {}{}router isis 1\n net {FRR_NET}\n is-type level-2-only\n metric-style wide\nexit\n",
        circuit("eth1", "10.78.0.2/24"),
        circuit("eth2", "10.78.2.2/24"),
    )
}

/// Sets router `r`'s `overload` bit.
async fn overload(r: &Router, on: bool) -> anyhow::Result<()> {
    r.edit(|c| {
        for i in &mut c.isis_instances {
            i.overload = on;
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// `isis-lfa` (self-contained, RFC 5286): ring a - f - c - a on veths, FRR
/// `isisd` as router-f, metric 10 except a - c at 20. For router-a, FRR's
/// loopback goes direct (10); router-c is a loop-free alternate (10 < 20 +
/// 10), so router-a installs a backup via router-c, read from FRR's LSPs.
/// With router-a's `nos-isisd` frozen (no SPF can run), router-a's link to FRR
/// is cut: the ping crosses router-c over the pre-installed backup; thawed,
/// SPF moves the primary to router-c. Before that, the overload bit on
/// router-c removes the backup (RFC 5286 section 3.5) and clearing it restores it.
#[allow(clippy::too_many_lines)]
pub async fn isis_lfa(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![(A, None, &[]), (C, None, &[])]).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    frr_start(
        w,
        "router-f",
        NET,
        IP_G.s(),
        &["isisd"],
        "",
        &frr_conf_ring(),
    )
    .await?;
    w.ensure_veth_to("router-a", "eth1", "router-f", "eth1")
        .await?;
    w.ensure_veth_to("router-a", "eth2", "router-c", "eth1")
        .await?;
    w.ensure_veth_to("router-c", "eth2", "router-f", "eth2")
        .await?;
    for iface in ["eth1", "eth2"] {
        w.set_link("router-f", iface, true).await?;
    }
    // router-c forwards the repaired traffic.
    forwarding(w, &["router-c"]).await?;
    let (a, c) = (w.a()?, w.c()?);
    a.provision_flags(&isis_flags(
        A,
        1,
        ("eth1", "10.78.0.1/24"),
        ("lfa10", 10),
        &[],
    ))
    .await?;
    a.provision_flags(&isis_flags(
        A,
        1,
        ("eth2", "10.78.1.1/24"),
        ("lfa20", 20),
        &[],
    ))
    .await?;
    c.provision_flags(&isis_flags(
        C,
        3,
        ("eth1", "10.78.1.2/24"),
        ("lfa20", 20),
        &[],
    ))
    .await?;
    c.provision_flags(&isis_flags(
        C,
        3,
        ("eth2", "10.78.2.1/24"),
        ("lfa10", 10),
        &[],
    ))
    .await?;

    let steps = async {
        a.wait_state(SHOW_NEIGHBORS, 90, |v| up_count(v) == 2)
            .await?;
        c.wait_state(SHOW_NEIGHBORS, 90, |v| up_count(v) == 2)
            .await?;
        let via_c = |b: Option<&str>| b.is_some_and(|b| b.starts_with("10.78.1.2 dev "));
        let backup = crate::events::RouteQ::new(FRR_LO4, true)
            .source("Isis")
            .backup(true);
        let removed = RoutePat {
            prefix: FRR_LO4,
            installed: false,
            source: None,
            next_hops: None,
            backup: Some(true),
            discard: None,
        };

        log("router-a: FRR's loopback direct, backup via router-c");
        let v = a
            .wait_state(SHOW_ROUTES, 90, |v| {
                first_hop(v, FRR_LO4).is_some_and(|h| h.starts_with("10.78.0.2 "))
                    && via_c(field(v, FRR_LO4, "backup"))
            })
            .await?;
        log(format!(
            "router-a: {}",
            route_row(&v, FRR_LO4).expect("row")
        ));
        a.wait_n_route(&backup, 0, 30).await?;

        log("router-c overloaded: not an alternate (RFC 5286 section 3.5)");
        let r0 = a.events.cursor();
        overload(c, true).await?;
        a.wait_state(SHOW_ROUTES, 60, |v| {
            first_hop(v, FRR_LO4).is_some() && field(v, FRR_LO4, "backup").is_none()
        })
        .await?;
        a.wait_route_pat(r0, &removed, 30).await?;
        log("router-c's overload bit cleared: the backup is back");
        let b0 = a.count_route(&backup);
        overload(c, false).await?;
        a.wait_state(SHOW_ROUTES, 60, |v| via_c(field(v, FRR_LO4, "backup")))
            .await?;
        a.wait_n_route(&backup, b0, 30).await?;

        log("router-a's nos-isisd frozen, its link to FRR cut: the ping crosses router-c");
        let filter = format!("icmp and dst host {}", FRR_LO4.trim_end_matches("/32"));
        Box::pin(frozen(w, "router-a", "nos-isisd", async {
            ping_across_cut(
                w,
                "router-c",
                "any",
                &filter,
                FRR_LO4.trim_end_matches("/32"),
            )
            .await
        }))
        .await?;

        log("thawed: SPF moves the primary to router-c, no backup is left");
        a.wait_state(SHOW_ROUTES, 60, |v| {
            first_hop(v, FRR_LO4).is_some_and(|h| h.starts_with("10.78.1.2 "))
                && field(v, FRR_LO4, "backup").is_none()
        })
        .await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        let routers = [(a, "isis\\|route"), (c, "isis")];
        return Err(frr_dump_on_err(
            w,
            e,
            &[
                "show isis neighbor",
                "show isis route",
                "show isis database",
            ],
            &routers,
        )
        .await);
    }
    w.dock.container_remove("router-f").await;
    w.remove(C).await;
    Ok(())
}

// --- isis-remote-lfa(-sr): the five-router ring of `ospf-remote-lfa` ---

/// Brings the ring up (a-b-c-d-e-a, metric 10, `lfa` and `remote-lfa` on
/// all five, each loopback in IS-IS) and waits for router-a's two adjacencies;
/// `sr`: SRGB `SRGB_BASE` and loopback `n` at index `n`, MPLS input everywhere.
async fn ring_up(w: &mut World, sr: bool) -> anyhow::Result<()> {
    w.start_many(RING.map(|id| (id, None, &[][..])).to_vec())
        .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for n in 1..=RING.len() {
        ring_link(w, n).await?;
    }
    forwarding(w, &RING.map(|id| id.name)).await?;
    for (i, id) in RING.into_iter().enumerate() {
        let n = i + 1;
        let prev = if n == 1 { RING.len() } else { n - 1 };
        let lo = format!("{}/32", ring_loopback(n));
        let sid = format!("{lo}={n}");
        let srgb = format!("{SRGB_BASE}:8000");
        let mut extra = vec![
            "--isis-remote-lfa",
            "--loopback-address",
            &lo,
            "--isis-loopback",
        ];
        if sr {
            extra.extend(["--isis-srgb", &srgb, "--isis-prefix-sid", &sid]);
        }
        let r = w.get(id)?;
        let eth1 = format!("{RLFA_RING_PREFIX}.{n}.1/24");
        let eth2 = format!("{RLFA_RING_PREFIX}.{prev}.2/24");
        r.provision_flags(&isis_flags(id, n, ("eth1", &eth1), ("ring", 10), &extra))
            .await?;
        r.provision_flags(&isis_flags(id, n, ("eth2", &eth2), ("ring", 10), &extra))
            .await?;
    }
    for id in RING {
        w.get(id)?
            .wait_state(SHOW_NEIGHBORS, 90, |v| up_count(v) == 2)
            .await?;
    }
    if sr {
        // The interfaces exist now: MPLS input on all of them.
        mpls_ready(w, &RING.map(|id| id.name)).await?;
    }
    Ok(())
}

/// Sets `remote-lfa` (`Some`) or `segment-routing enabled` (`None` for
/// remote LFA, `Some(sr)` for SR) on router `r`.
async fn set_isis(r: &Router, remote_lfa: Option<bool>, sr: Option<bool>) -> anyhow::Result<()> {
    r.edit(|c| {
        for i in &mut c.isis_instances {
            if let Some(on) = remote_lfa {
                i.remote_lfa = on;
            }
            if let Some(on) = sr {
                i.segment_routing.enabled = on;
            }
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// router-a's `GET /v1/routes/rt1` entry for `prefix` has backup `backup`
/// with `backup_tunnel` set to `tunnel`.
async fn rib_backup(a: &Router, prefix: &str, backup: &str, tunnel: bool) -> anyhow::Result<()> {
    let table = a.routes_walk("rt1", None).await?;
    let shown = table.iter().any(|p| {
        p["prefix"] == prefix
            && p["candidates"][0]["backup"] == backup
            && p["candidates"][0]["backup_tunnel"] == tunnel
    });
    anyhow::ensure!(
        shown,
        "router-a's GET /v1/routes/rt1 has no backup {backup} (tunnel={tunnel}) for {prefix}: {table:?}"
    );
    Ok(())
}

/// The IP-in-IP repair, waited for on router-a: `GET /v1/isis/routes` backup
/// `tunnel <d's loopback>`, ribd's tunnel route, the RIB view.
async fn tunnel_backup(a: &Router, b_prefix: &str, d_lo: &str, base: usize) -> anyhow::Result<()> {
    let tunnel = format!("tunnel {d_lo}");
    a.wait_state(SHOW_ROUTES, 90, |v| {
        field(v, b_prefix, "backup") == Some(&tunnel)
    })
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::new(b_prefix, true)
            .gateway(d_lo)
            .backup(true)
            .tunnel(true),
        base,
        60,
    )
    .await?;
    rib_backup(a, b_prefix, d_lo, true).await
}

/// After the cut: SPF moves router-a's primary to router-e, no backup is left
/// (the ring is a line); the link back restores the direct primary.
async fn reconverge(
    w: &World,
    b_prefix: &str,
    backup: impl Fn(Option<&str>) -> bool,
) -> anyhow::Result<()> {
    let a = w.a()?;
    let e_addr = format!("{RLFA_RING_PREFIX}.5.1 ");
    a.wait_state(SHOW_ROUTES, 60, |v| {
        first_hop(v, b_prefix).is_some_and(|h| h.starts_with(&e_addr))
            && field(v, b_prefix, "backup").is_none()
    })
    .await?;
    log("ring link 1 back: the direct primary and the backup return, no restart");
    ring_link(w, 1).await?;
    let b_addr = format!("{RLFA_RING_PREFIX}.1.2 ");
    a.wait_state(SHOW_ROUTES, 90, |v| {
        first_hop(v, b_prefix).is_some_and(|h| h.starts_with(&b_addr))
            && backup(field(v, b_prefix, "backup"))
    })
    .await
    .map(drop)
}

/// `isis-remote-lfa` (self-contained, RFC 7490): for router-a, router-b's
/// loopback has no plain LFA (router-e's path back runs through router-a) but
/// one PQ node, router-d: a backup IP-in-IP tunnel to router-d's loopback.
/// Cutting router-a's link to router-b carries the ping as IP-in-IP to
/// router-d (`tcpdump` there) until SPF moves the primary to router-e; the
/// link back restores both; `remote-lfa` off on router-d deletes `rlfa100`.
// start-ok: the ring is fresh: the tunnel device is created and deleted once in this phase
pub async fn isis_remote_lfa(w: &mut World) -> anyhow::Result<()> {
    ring_up(w, false).await?;
    let (a, d) = (w.a()?, w.get(D)?);
    // Every rLFA router builds the decapsulating device: any may be a PQ node.
    d.wait_pat(
        crate::events::Cursor::START,
        pat(
            "created-remote-lfa-tunnel-device",
            &[kv("device", RLFA_DEVICE)],
        ),
        60,
    )
    .await?;
    let (b_lo, d_lo) = (ring_loopback(2), ring_loopback(4));
    let b_prefix = format!("{b_lo}/32");
    tunnel_backup(a, &b_prefix, &d_lo, 0).await?;

    log("router-a's link to router-b cut: the ping reaches router-d as IP-in-IP");
    let filter = format!("ip proto 4 and dst host {d_lo}");
    ping_across_cut(w, "router-d", "any", &filter, &b_lo).await?;
    let tunnel = format!("tunnel {d_lo}");
    reconverge(w, &b_prefix, |b| b == Some(&tunnel)).await?;
    rib_backup(a, &b_prefix, &d_lo, true).await?;

    log("remote-lfa off on router-d: its rlfa100 goes");
    set_isis(d, Some(false), None).await?;
    d.wait_pat(
        crate::events::Cursor::START,
        pat(
            "deleted-remote-lfa-tunnel-device",
            &[kv("device", RLFA_DEVICE)],
        ),
        60,
    )
    .await?;
    w.remove(D).await;
    w.remove(E).await;
    Ok(())
}

/// `isis-remote-lfa-sr` (self-contained, RFC 7490 over RFC 8667): the ring of
/// `isis-remote-lfa` with segment routing on all five. router-a's backup for
/// router-b's loopback is router-d's Prefix-SID label (router-e's SRGB) via
/// router-e: no tunnel, no `rlfa100`. Cutting router-a's link to router-b
/// carries the ping labelled to router-e (PHP: router-e pops toward router-d),
/// `tcpdump` there. The link back restores it; `segment-routing` off on all
/// five switches the same ring to IP-in-IP to router-d.
pub async fn isis_remote_lfa_sr(w: &mut World) -> anyhow::Result<()> {
    ring_up(w, true).await?;
    let (a, e) = (w.a()?, w.get(E)?);
    let (b_lo, d_lo) = (ring_loopback(2), ring_loopback(4));
    let b_prefix = format!("{b_lo}/32");
    let label = SRGB_BASE + 4;
    let e_addr = format!("{RLFA_RING_PREFIX}.5.1");
    let sr_backup = |b: Option<&str>| {
        b.is_some_and(|b| {
            b.starts_with(&format!("{e_addr} dev ")) && b.ends_with(&format!(" labels {label}"))
        })
    };
    let v = a
        .wait_state(SHOW_ROUTES, 90, |v| {
            sr_backup(field(v, &b_prefix, "backup"))
        })
        .await?;
    log(format!(
        "router-a: {}",
        route_row(&v, &b_prefix).expect("row")
    ));
    // A labelled route is a milestone, not a `RouteChanged` (only plain and SRv6 routes are).
    a.wait_pat(
        crate::events::Cursor::START, // start-ok: the labelled backup is installed once in this phase
        pat(
            "installed-labelled-route",
            &[
                kv("prefix", &b_prefix),
                kv("gateway", &e_addr),
                kv("backup", "true"),
            ],
        ),
        60,
    )
    .await?;
    rib_backup(a, &b_prefix, &e_addr, false).await?;
    // router-e swaps (pops) router-d's label.
    e.wait_pat(
        crate::events::Cursor::START,
        pat(
            "installed-mpls-ilm-route",
            &[kv("table", "rt1"), kv("label", &label.to_string())],
        ),
        60,
    )
    .await?;
    for id in RING {
        w.get(id)?.assert_no_pat(
            crate::events::Cursor::START, // start-ok: never in this phase, whole run
            pat("created-remote-lfa-tunnel-device", &[]),
        )?;
    }

    log("router-a's link to router-b cut: the ping reaches router-e labelled for router-d");
    // The new primary via router-e (after SPF) carries router-b's label, not router-d's.
    ping_across_cut(w, "router-e", "eth1", &format!("mpls {label}"), &b_lo).await?;
    reconverge(w, &b_prefix, sr_backup).await?;

    log("segment-routing off on all five: the same ring repairs over IP-in-IP");
    let added = crate::events::RouteQ::new(&b_prefix.clone(), true)
        .gateway(&d_lo.clone())
        .backup(true)
        .tunnel(true);
    let base = a.count_route(&added);
    let c_sr_off = w.get(D)?.events.cursor();
    for id in RING {
        set_isis(w.get(id)?, None, Some(false)).await?;
    }
    w.get(D)?
        .wait_pat(
            c_sr_off,
            pat(
                "created-remote-lfa-tunnel-device",
                &[kv("device", RLFA_DEVICE)],
            ),
            60,
        )
        .await?;
    tunnel_backup(a, &b_prefix, &d_lo, base).await?;
    w.remove(D).await;
    w.remove(E).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn route_fields_read_the_rest_shape() {
        let v = json!([{"instance": "isis1", "result": [
            {"prefix": "10.62.0.2/32", "next_hops": ["10.61.1.2 dev eth1"], "backup": "tunnel 10.62.0.4"},
            {"prefix": "192.0.2.1/32", "next_hops": [], "backup": null},
        ]}]);
        assert_eq!(first_hop(&v, "10.62.0.2/32"), Some("10.61.1.2 dev eth1"));
        assert_eq!(
            field(&v, "10.62.0.2/32", "backup"),
            Some("tunnel 10.62.0.4")
        );
        assert_eq!(field(&v, "192.0.2.1/32", "backup"), None);
        assert_eq!(first_hop(&v, "192.0.2.1/32"), None);
        let n = json!([{"result": [{"state": "Up"}, {"state": "Initializing"}, {"state": "Up"}]}]);
        assert_eq!(up_count(&n), 2);
    }

    #[test]
    fn flags_and_conf() {
        assert_eq!(net(4), "49.0001.0000.0000.0004.00");
        let f = isis_flags(
            A,
            1,
            ("eth2", "10.0.0.1/24"),
            ("p", 20),
            &["--isis-remote-lfa"],
        );
        assert!(f
            .windows(2)
            .any(|w| w[0] == "--isis-metric" && w[1] == "20"));
        assert_eq!(f.last().map(String::as_str), Some("--isis-remote-lfa"));
        let c = frr_conf_ring();
        assert!(c.contains("ip address 10.78.2.2/24") && c.contains("is-type level-2-only"));
    }
}
