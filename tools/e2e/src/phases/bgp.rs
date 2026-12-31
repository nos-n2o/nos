//! BGP phases: sessions, redistribution, authentication, RPL policy, and the
//! reflector / route-server topologies.

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{bail, Context};
use reqwest::Method;

use nos_proto::{
    BgpPeerGroupOp, ConfigOp, InterfaceOp, RoutingTableOp, StaticRouteOp, StaticRoutingInstanceOp,
    SubinterfaceOp,
};

use crate::consts::*;
use crate::events::RoutePat;
use crate::events::{kv1 as kv, pat, Pat};
use crate::logs::bre;
use crate::router::{log, poll, strings, Id, Router, A, B, C};
use crate::world::World;

/// `--static-route` + `--redistribute` flags: router-a (or a client) redistributes
/// `REDISTRIBUTE_PREFIX` from static into bgp.
pub(super) fn redistribute() -> Vec<&'static str> {
    vec![
        "--static-route",
        REDISTRIBUTE_PREFIX,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ]
}

/// The ASN router-a's export policy prepends twice in the `communities` phase.
const PREPEND_ASN: u32 = 64999;

#[allow(
    dead_code,
    reason = "the second half of this file still calls it until its conversion lands (#2051)"
)]
fn loc_rib() -> String {
    format!("loc-rib best path for {REDISTRIBUTE_PREFIX} updated")
}

/// The typed twin of [`loc_rib`]: the best-path change of `REDISTRIBUTE_PREFIX`.
fn loc_rib_q() -> crate::events::RouteQ {
    loc_rib_of(REDISTRIBUTE_PREFIX)
}

/// The best-path change of `prefix` in the Loc-RIB.
fn loc_rib_of(prefix: &str) -> crate::events::RouteQ {
    crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{prefix} ")])
}

/// The withdrawal of `prefix` from the Loc-RIB.
fn loc_withdrawn_of(prefix: &str) -> crate::events::RouteQ {
    crate::events::RouteQ::keys("loc-rib-route-withdrawn", [prefix.to_string()])
}

/// The typed twin of [`learned`].
pub(super) fn learned_pat() -> crate::events::RouteQ {
    crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {REDISTRIBUTE_PREFIX} into adj-rib-in"
        )],
    )
}

/// Writes an RPL source file `nos-provision` reads on the host.
pub(super) fn policy_file(name: &str, source: &str) -> anyhow::Result<String> {
    let path = std::env::temp_dir().join(format!("nos-e2e-{}-{name}.rpl", std::process::id()));
    std::fs::write(&path, source).with_context(|| format!("writing {}", path.display()))?;
    Ok(path.to_string_lossy().into_owned())
}

/// A *new* session after `baseline` (a config change restarts sessions).
pub(super) async fn reestablished(r: &Router, baseline: usize) -> anyhow::Result<()> {
    r.wait_established_after(baseline, 60).await
}

/// `nos-restd`'s baked-in build revision, over `GET /v1/version`.
async fn revision(r: &Router) -> anyhow::Result<String> {
    let body = r.rest_expect(Method::GET, "/v1/version", None, 200).await?;
    let v: serde_json::Value = serde_json::from_str(&body)?;
    Ok(v["revision"].as_str().unwrap_or_default().to_string())
}

/// The typed twin of [`in_place`].
fn in_place_pat(peer: &str, kind: &str) -> Pat {
    pat(
        "policy-changed-in-place",
        &[kv("peer", peer), kv("kind", &format!("\"{kind}\""))],
    )
}

/// `nos-bgpd` sent a ROUTE-REFRESH request to its peer.
fn refresh_sent() -> Pat {
    pat("bgp-sent-route-refresh-request-to-peer", &[])
}

pub async fn established(w: &mut World) -> anyhow::Result<()> {
    // start-ok: boot facts of this lab (daemon spawn, negotiated capabilities): each happens once
    let waited = async {
        w.a()?.established().await?;
        w.b()?.established().await
    };
    if let Err(e) = waited.await {
        dump_bgp_state(w).await;
        return Err(e);
    }
    // #1210: every daemon was spawned under MDWE (the watchdog logs `spawned`
    // only after the pre_exec prctl succeeded) and none failed to spawn.
    for d in [
        "nos-configd",
        "nos-logd",
        "nos-interfaced",
        "nos-ribd",
        "nos-bgpd",
    ] {
        w.a()?
            .wait_pat(
                crate::events::Cursor::START,
                pat(
                    "process-spawned",
                    &[kv("process", &format!("~{d}")), kv("mdwe", "true")],
                ),
                60,
            )
            .await?;
    }
    if w.a()?
        .count_pat(crate::events::Cursor::START, pat("failed-to-spawn", &[]))
        > 0
    {
        bail!("router-a: a daemon failed to spawn (MDWE needs Linux >= 6.3)");
    }
    // RFC 8654: both nos-bgpd always advertise Extended Message, so each side
    // must have negotiated it with the other.
    for r in [w.a()?, w.b()?] {
        r.wait_pat(
            crate::events::Cursor::START,
            pat(
                "extended-message-negotiated",
                &[kv("extended_message", "true")],
            ),
            60,
        )
        .await?;
    }
    // RFC 4724 / RFC 8538 graceful restart is on by default, with N.
    for (r, peer) in [(w.a()?, IP_B), (w.b()?, IP_A)] {
        r.wait_pat(
            crate::events::Cursor::START,
            pat(
                "graceful-restart-negotiated",
                &[kv("peer", peer.s()), kv("notification", "true")],
            ),
            60,
        )
        .await?;
    }
    // #1443: `?instance=` and `?peer=` narrow the summary; unknown ones are 404.
    let a = w.a()?;
    let body = a
        .rest_expect(Method::GET, "/v1/bgp/summary?instance=r1", None, 200)
        .await?;
    expect_body(&body, "Established")?;
    let body = a
        .rest_expect(
            Method::GET,
            &format!("/v1/bgp/summary?instance=r1&peer={IP_B}"),
            None,
            200,
        )
        .await?;
    if body.matches("\"remote_address\"").collect::<Vec<_>>().len() != 1 {
        bail!("?peer={IP_B} should return exactly one peer: {body}");
    }
    for q in ["instance=nope", "peer=203.0.113.99"] {
        a.rest_expect(Method::GET, &format!("/v1/bgp/summary?{q}"), None, 404)
            .await?;
    }
    // #473: both images were built from one tree, so `nos-restd` reports the
    // same baked-in revision; `unknown` means `NOS_BUILD_REV` never arrived.
    let (ra, rb) = (revision(w.a()?).await?, revision(w.b()?).await?);
    if ra == "unknown" || ra.is_empty() || ra != rb {
        bail!("/v1/version revision: a={ra:?} b={rb:?} (want equal and not unknown)");
    }
    Ok(())
}

/// On an `established` timeout (#158): each router's port-179 sockets
/// (`/proc/net/tcp*` — the image has no `ss`; `00B3` is 179, `st` 02 is
/// SYN_SENT) and its recent BGP log lines, so a flake arrives with evidence.
async fn dump_bgp_state(w: &World) {
    for r in [w.a(), w.b()].into_iter().flatten() {
        let tcp = w
            .dock
            .exec(r.name(), &["cat", "/proc/net/tcp", "/proc/net/tcp6"])
            .await
            .map_or_else(|e| e.to_string(), |(_, out)| out);
        log(format!("{}: port 179 sockets:", r.name()));
        for l in tcp.lines().filter(|l| l.contains(":00B3")) {
            log(format!("  {l}"));
        }
        log(format!("{}: last bgp log lines:", r.name()));
        for l in r.logs.tail("bgp", 40) {
            log(format!("  {l}"));
        }
    }
}

pub async fn reconnect(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let (base_a, base_b) = (a.count_established(), b.count_established());
    log("killing router-b's nos-bgpd to force a hold-timer/reconnect cycle on router-a");
    let cur = a.events.cursor();
    w.dock.kill_process("router-b", "nos-bgpd").await?;
    a.wait_any_pat(
        cur,
        &[
            &pat("outbound-bgp-session-ended", &[]),
            &pat("inbound-bgp-session-ended", &[]),
        ],
        120,
    )
    .await?;
    log("waiting for the watchdog to respawn router-b's nos-bgpd and re-establish");
    reestablished(b, base_b).await?;
    reestablished(a, base_a).await
}

pub async fn collision(w: &mut World) -> anyhow::Result<()> {
    // Baselines first: the sessions killed below already logged "established",
    // so the next phase must wait for a *new* one on each side or it provisions
    // a router whose restarted nos-bgpd has no session yet.
    let (base_a, base_b) = (w.a()?.count_established(), w.b()?.count_established());
    log("restarting both nos-bgpd processes at once to try to trigger a real collision");
    w.dock.kill_process("router-a", "nos-bgpd").await?;
    w.dock.kill_process("router-b", "nos-bgpd").await?;
    reestablished(w.a()?, base_a).await?;
    reestablished(w.b()?, base_b).await
}

pub async fn redistribute_phase(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    // router-b has no static routes of its own here, so a new "added route" on
    // it can only be this BGP-learned route landing in its kernel table (rt1).
    let kernel_baseline = b.count_route(&crate::events::RouteQ::new("", true).starts());
    let loc = loc_rib_q();
    let (loc_a, learned_b, loc_b) = (
        a.count_route(&loc),
        b.count_route(&learned_pat()),
        b.count_route(&loc),
    );
    a.provision(&redistribute()).await?;
    a.wait_n_route(&loc, loc_a, 60).await?;
    b.wait_n_route(&learned_pat(), learned_b, 60).await?;
    b.wait_n_route(&loc, loc_b, 60).await?;
    b.wait_n_route(
        &crate::events::RouteQ::new("", true).starts(),
        kernel_baseline,
        60,
    )
    .await?;

    // #160: a soft-in makes router-a re-announce the prefix unchanged; that
    // must not count as a new best path on router-b.
    let base = b.count_ev(&loc);
    let eorr = pat("bgp-received-eorr", &[kv("peer", IP_A.s())]);
    let eorr_base = b.count_ev(&eorr);
    b.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_A}/soft-in"),
        None,
        200,
    )
    .await?;
    // The re-announcement precedes the EoRR on the session.
    b.assert_absent_after_q(&eorr, eorr_base, &loc, base)
        .await?;

    // #1529: `from connected` replaces the static rule of the same target;
    // the loopback prefix is advertised, the a-b link prefix (Connected on b
    // too) is never installed on b as Bgp.
    let lo_pat = RoutePat {
        prefix: CONNECTED_LOOPBACK,
        installed: true,
        source: Some("Bgp"),
        next_hops: None,
        backup: None,
        discard: None,
    };
    let link_pat = RoutePat {
        prefix: SUBNET.s(),
        installed: true,
        source: Some("Bgp"),
        next_hops: None,
        backup: None,
        discard: None,
    };
    let (lo_base, link_base) = (b.events.cursor(), b.events.cursor());
    a.provision(&[
        "--loopback-address",
        CONNECTED_LOOPBACK,
        "--redistribute-connected",
        "bgp",
    ])
    .await?;
    a.wait_connected(CONNECTED_LOOPBACK).await?;
    b.wait_route_pat(lo_base, &lo_pat, 60).await?;
    // nos-ribd holds the Bgp candidate for the link: its decision is made.
    b.wait_rt1_candidate(SUBNET.s(), "Bgp", 60).await?;
    b.assert_no_route_pat(link_base, &link_pat)?;
    // Back to the static rule: the static prefix returns, the loopback goes.
    let removed_pat = RoutePat {
        prefix: CONNECTED_LOOPBACK,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let static_pat = RoutePat {
        prefix: REDISTRIBUTE_PREFIX,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let (removed_base, static_base) = (b.events.cursor(), b.events.cursor());
    a.provision(&redistribute()).await?;
    b.wait_route_pat(removed_base, &removed_pat, 60).await?;
    b.wait_route_pat(static_base, &static_pat, 60).await?;
    a.provision(&["--loopback-remove-address", CONNECTED_LOOPBACK])
        .await
}

/// `bgp-routes-paging` (#722): `GET /v1/bgp/routes` is paged per instance. 25
/// extra statics redistributed into BGP on router-a (and learned by router-b)
/// against a page size of 10 force three pages; walking `pagination.next`
/// must return each exactly once, in ascending order, on both routers. The
/// 1000-route server default is covered by unit tests; 1M routes are too
/// heavy for CI.
pub async fn bgp_routes_paging(w: &mut World) -> anyhow::Result<()> {
    const N: usize = 25;
    let (a, b) = (w.a()?, w.b()?);
    let prefixes: Vec<String> = (0..N).map(|i| format!("10.89.{i}.0/24")).collect();
    let flags = |flag: &str| -> Vec<String> {
        prefixes
            .iter()
            .flat_map(|p| [flag.to_string(), p.clone()])
            .collect()
    };
    let mut add = flags("--static-route");
    add.extend(strings(&[
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ]));
    a.provision(&add).await?;

    let ours = |items: &[serde_json::Value]| -> Vec<String> {
        items
            .iter()
            .filter_map(|p| p["prefix"].as_str())
            .filter(|p| p.starts_with("10.89."))
            .map(String::from)
            .collect()
    };
    for r in [a, b] {
        let seen = crate::poll::until(60, &format!("{}: {N} paged routes", r.name()), || async {
            let seen = ours(&r.bgp_routes_walk("r1", Some(10)).await?);
            Ok((seen.len() == N).then_some(seen))
        })
        .await?;
        if seen != prefixes {
            bail!(
                "{}: paged walk returned {seen:?}, expected {prefixes:?}",
                r.name()
            );
        }
    }

    log("the first page is full and points at the next one");
    let body = a
        .rest_expect(
            Method::GET,
            "/v1/bgp/routes?instance=r1&limit=10",
            None,
            200,
        )
        .await?;
    let page: serde_json::Value = serde_json::from_str(&body)?;
    let result = &page[0]["result"];
    if result["items"].as_array().map(Vec::len) != Some(10)
        || result["pagination"]["limit"] != 10
        || !result["pagination"]["next"].is_string()
    {
        bail!("first page of GET /v1/bgp/routes?instance=r1&limit=10 is wrong: {body}");
    }
    a.rest_expect(Method::GET, "/v1/bgp/routes?limit=10", None, 400)
        .await?;
    a.rest_expect(
        Method::GET,
        "/v1/bgp/routes?instance=r1&after=nope",
        None,
        400,
    )
    .await?;
    a.rest_expect(Method::GET, "/v1/bgp/routes?instance=nope", None, 404)
        .await?;

    a.provision(&flags("--remove-static-route")).await?;
    Ok(())
}

/// #723: walking `path` (a paged BGP show endpoint, instance `r1`) one item
/// per page returns exactly the items of the single full page, in the same
/// order, and at least `min` of them: every route once, none lost or
/// repeated across the cursors.
async fn expect_paged_walk(r: &Router, path: &str, min: usize) -> anyhow::Result<()> {
    let full = r.bgp_walk(path, "r1", None).await?;
    let paged = r.bgp_walk(path, "r1", Some(1)).await?;
    if paged.len() < min || paged != full {
        bail!(
            "{}: {path} walked at limit=1 returned {} items, the full page {} (want >= {min} and equal): {paged:?} vs {full:?}",
            r.name(),
            paged.len(),
            full.len()
        );
    }
    Ok(())
}

/// RFC 4724 / RFC 8538 graceful restart, on by default (#12). Needs
/// `redistribute` (router-a's prefix on router-b). In order: the capability
/// and End-of-RIB between two nos routers with no config; router-a's
/// `nos-bgpd` killed while its `nos-ribd` holds router-b's route: it restarts
/// gracefully (selection deferral, R and F set), and neither kernel loses the
/// other's route — router-b keeps router-a's until its End-of-RIB; a Cease/Other Configuration Change kept
/// graceful by N (same process, F=1: kept until End-of-RIB, never removed); a
/// `clear` sent as a Hard Reset (flushed); and router-a with graceful restart
/// disabled (no capability: flushed on return, a kill is a hard flap, and
/// router-b sends it no End-of-RIB), then back to the default.
pub async fn bgp_graceful_restart(w: &mut World) -> anyhow::Result<()> {
    // start-ok: boot facts (capability and End-of-RIB are exchanged once, when the lab came up)
    let (a, b) = (w.a()?, w.b()?);
    let removed = crate::events::RouteQ::new(REDISTRIBUTE_PREFIX, false);
    let retaining = pat(
        "peer-down-retaining-routes-as-stale",
        &[kv("peer", IP_A.s())],
    );

    log("default-on: capability with N, and an End-of-RIB each way");
    b.wait_ms(
        crate::events::Cursor::START,
        "graceful-restart-negotiated",
        &[
            ("peer".to_string(), IP_A.to_string()),
            ("notification".to_string(), "true".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "graceful-restart-negotiated",
        &[
            ("peer".to_string(), IP_B.to_string()),
            ("notification".to_string(), "true".to_string()),
        ],
        90,
    )
    .await?;
    b.wait_ms(
        crate::events::Cursor::START,
        "received-end-of-rib",
        &[
            ("peer".to_string(), IP_A.to_string()),
            ("family".to_string(), "ipv4".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "received-end-of-rib",
        &[
            ("peer".to_string(), IP_B.to_string()),
            ("family".to_string(), "ipv4".to_string()),
        ],
        90,
    )
    .await?;

    log("router-b redistributes a prefix of its own, installed in router-a's kernel");
    let removed_gr_b = crate::events::RouteQ::new(GR_B_PREFIX, false);
    let added_gr_b = RoutePat {
        prefix: GR_B_PREFIX,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let added_a = a.events.cursor();
    b.provision(&[
        "--static-route",
        GR_B_PREFIX,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ])
    .await?;
    a.wait_route_pat(added_a, &added_gr_b, 60).await?;

    log("killing router-a's nos-bgpd: its nos-ribd kept router-b's route, so it restarts gracefully");
    let deferring = pat("graceful-restart-deferring-route-selection", &[]);
    let deferral_ended = pat(
        "route-selection-deferral-ended",
        &[kv("reason", "end-of-rib")],
    );
    let restarting = pat(
        "graceful-restart-negotiated",
        &[kv("peer", IP_A.s()), kv("restarting", "true")],
    );
    let purged = crate::events::RouteQ::keys(
        "purged-stale-routes-after-end-of-rib",
        [format!("peer={IP_A} family=ipv4 count=0")],
    );
    let push = pat(
        "applying-bgp-pushed-routes-to-kernel",
        &[kv("table", "rt1")],
    );
    let (est_a, est_b, purged_b, removed_a, removed_b) = (
        a.count_established(),
        b.count_established(),
        b.count_route(&purged),
        a.count_route(&removed_gr_b),
        b.count_route(&removed),
    );
    let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
    w.dock.kill_process("router-a", "nos-bgpd").await?;
    b.wait_pat(cur_b, &retaining, 30).await?;
    a.wait_pat(cur_a, &deferring, 60).await?;
    // The R bit, and F=1: router-b keeps router-a's route until its End-of-RIB.
    b.wait_pat(cur_b, &restarting, 60).await?;
    a.wait_pat(cur_a, &deferral_ended, 60).await?;
    b.wait_n_route(&purged, purged_b, 60).await?;
    reestablished(a, est_a).await?;
    reestablished(b, est_b).await?;
    // Neither kernel lost the other's route at any point. Deferral holds
    // every push, so router-a's first push is the Full after End-of-RIB.
    a.wait_pat(cur_a, &push, 60).await?;
    a.assert_count_route(&removed_gr_b, removed_a)?;
    b.assert_count_route(&removed, removed_b)?;

    log("a graceful Cease (other configuration change, N): kept until End-of-RIB, never removed");
    let config_change = pat(
        "received-notification",
        &[
            kv("peer", &IP_A.to_string()),
            kv("code", "6"),
            kv("subcode", "6"),
        ],
    );
    for mrai in ["1", "0"] {
        let (est_b, purged_b, removed_b, cur_b) = (
            b.count_established(),
            b.count_route(&purged),
            b.count_route(&removed),
            b.events.cursor(),
        );
        let mut flags = redistribute();
        flags.extend(["--mrai", mrai]);
        a.provision(&flags).await?;
        b.wait_pat(cur_b, &config_change, 30).await?;
        b.wait_pat(cur_b, &retaining, 30).await?;
        b.wait_n_route(&purged, purged_b, 60).await?;
        reestablished(b, est_b).await?;
        b.assert_count_route(&removed, removed_b)?;
    }

    log("clear: a Hard Reset wrapping Administrative Reset, the route flushed and re-learned");
    // Asserted on the Loc-RIB, not the kernel: the session is back within a
    // second, inside one `rib_push_client` poll, so the kernel may never see
    // the withdrawal.
    let withdrawn =
        crate::events::RouteQ::keys("loc-rib-route-withdrawn", [REDISTRIBUTE_PREFIX.to_string()]);
    let (withdrawn_b, loc_b, cur_b) = (
        b.count_route(&withdrawn),
        b.count_route(&loc_rib_q()),
        b.events.cursor(),
    );
    let clear_cur = a.events.cursor();
    a.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_B}/clear"),
        None,
        200,
    )
    .await?;
    b.wait_ms(
        cur_b,
        "received-notification",
        &[
            ("peer".to_string(), IP_A.to_string()),
            ("code".to_string(), "6".to_string()),
            ("subcode".to_string(), "9".to_string()),
            ("hard_reset_code".to_string(), "6".to_string()),
            ("hard_reset_subcode".to_string(), "4".to_string()),
        ],
        90,
    )
    .await?;
    b.wait_n_route(&withdrawn, withdrawn_b, 30).await?;
    b.wait_n_route(&loc_rib_q(), loc_b, 60).await?;

    // #1441: the Hard Reset (6/9) is in the counters and the history, on both
    // routers; asserted before the next provision, which may replace the slot.
    // The 6/9 itself is proved by the typed event; `last_notification_sent` may already be
    // the 6/7 a collision resolution sent when the session came back (#2035).
    a.wait_ms(
        clear_cur,
        // The Cease path (a Hard Reset wraps the inner Cease): its own milestone.
        "sent-cease-notification",
        &[
            ("peer".to_string(), IP_B.to_string()),
            ("hard_reset".to_string(), "true".to_string()),
        ],
        30,
    )
    .await?;
    wait_peer(a, IP_B.s(), "flap, 6/x sent, notification-sent", 30, |p| {
        p["flap_count"].as_u64() >= Some(1)
            && p["last_notification_sent"]["code"] == 6
            && matches!(p["last_notification_sent"]["subcode"].as_u64(), Some(7 | 9))
            && p["last_reset_reason"] == "notification-sent"
            && p["msg_sent"]["open"].as_u64() >= Some(1)
            && p["msg_sent"]["update"].as_u64() >= Some(1)
            && p["msg_received"]["keepalive"].as_u64() >= Some(1)
            && p["messages_sent"].as_u64() >= Some(3)
    })
    .await?;
    wait_peer(
        b,
        IP_A.s(),
        "flap, 6/9 received, notification-received",
        30,
        |p| {
            p["flap_count"].as_u64() >= Some(1)
                && p["last_notification_received"]["code"] == 6
                && p["last_notification_received"]["subcode"] == 9
                && p["last_reset_reason"] == "notification-received"
                && p["msg_received"]["update"].as_u64() >= Some(1)
        },
    )
    .await?;

    log("graceful restart off on router-a: flushed on return, a kill is a hard flap");
    let no_cap = pat(
        "flushing-stale-routes",
        &[kv("peer", IP_A.s()), kv("reason", "~no-capability")],
    );
    let (est_a, est_b, cur_b) = (
        a.count_established(),
        b.count_established(),
        b.events.cursor(),
    );
    let mut off = redistribute();
    off.push("--no-graceful-restart");
    a.provision(&off).await?;
    b.wait_pat(cur_b, &no_cap, 60).await?;
    reestablished(a, est_a).await?;
    reestablished(b, est_b).await?;
    let eor_from_b = pat("received-end-of-rib", &[kv("peer", IP_B.s())]);
    let (est_a, est_b, eor_a, ret_b, withdrawn_b) = (
        a.count_established(),
        b.count_established(),
        a.count_ev(&eor_from_b),
        b.count_ev(&retaining),
        b.count_route(&withdrawn),
    );
    w.dock.kill_process("router-a", "nos-bgpd").await?;
    b.wait_n_route(&withdrawn, withdrawn_b, 30).await?;
    reestablished(a, est_a).await?;
    reestablished(b, est_b).await?;
    anyhow::ensure!(
        b.count_ev(&retaining) == ret_b,
        "router-b kept routes of a peer without graceful restart"
    );
    // A marker router-b sends after its initial updates: an End-of-RIB
    // would come before it.
    let marker_learned = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {} into adj-rib-in",
            marker_prefix(1)
        )],
    );
    let marker_base = a.count_ev(&marker_learned);
    let marker = b.add_marker_static(1).await?;
    a.assert_absent_after_q(&marker_learned, marker_base, &eor_from_b, eor_a)
        .await?;
    b.provision(&["--remove-static-route", &marker]).await?;

    log("back to the default: graceful restart on again");
    let negotiated = pat("graceful-restart-negotiated", &[kv("peer", IP_B.s())]);
    let (est_b, cur_a) = (b.count_established(), a.events.cursor());
    let mut on = redistribute();
    on.push("--clear-graceful-restart");
    a.provision(&on).await?;
    reestablished(b, est_b).await?;
    a.wait_pat(cur_a, &negotiated, 60).await?;

    Box::pin(long_lived_graceful_restart(w)).await?;

    let (a, b) = (w.a()?, w.b()?);
    log("router-b stops redistributing its own prefix");
    // The typed removal is the barrier: the next phase must not see this removal as its own.
    let removed = crate::events::RouteQ::new(GR_B_PREFIX, false);
    let was = a.count_route(&removed);
    b.provision(&["--remove-static-route", GR_B_PREFIX]).await?;
    a.wait_n_route(&removed, was, 60).await
}

/// Polls router-a's `GET /v1/bgp/routes` until `GR_B_PREFIX` is (or is not)
/// held from router-b.
async fn gr_b_route(a: &Router, held: bool) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!(
            "router-a: {GR_B_PREFIX} from router-b never {}",
            if held { "held" } else { "gone" }
        ),
        || async {
            let routes = a.bgp_routes_walk("r1", None).await?;
            let has = routes
                .iter()
                .any(|r| r["prefix"] == GR_B_PREFIX && r["peer"] == IP_B.s());
            if has == held {
                return Ok(Some(()));
            }
            Ok(None::<()>)
        },
    )
    .await
}

/// RFC 9494 long-lived graceful restart between the two nos routers (#1786):
/// restart time 5 s and long-lived stale time 20 s on both, hold time 6 s.
/// Dropping TCP 179 at router-a's ingress ends its session on the hold timer
/// (a graceful end, N) and keeps router-b down: router-a first retains
/// `GR_B_PREFIX` as plain stale, then (after the restart time) as long-lived
/// stale, with the route in its table and kernel the whole time, and drops
/// it when the long-lived time is over. Lifting the drop re-establishes.
/// What the lab has no second speaker for (a live path beating the stale
/// one, `NO_LLGR`, partial deployment to an iBGP peer) is in the RIB unit
/// tests (`rib/tests/llgr.rs`).
async fn long_lived_graceful_restart(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let removed_gr_b = RoutePat {
        prefix: GR_B_PREFIX,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let retaining = pat(
        "peer-down-retaining-routes-as-stale",
        &[kv("peer", IP_B.s())],
    );
    let llgr_flags = [
        "--gr-restart-time",
        "5",
        "--gr-long-lived-stale-time",
        "20",
        "--hold-time",
        "6",
    ];

    log("RFC 9494: long-lived stale time 20 s and restart time 5 s on both routers");
    let (est_a, est_b) = (a.count_established(), b.count_established());
    let mut flags = redistribute();
    flags.extend(llgr_flags);
    a.provision(&flags).await?;
    b.provision(&llgr_flags).await?;
    reestablished(a, est_a).await?;
    reestablished(b, est_b).await?;
    wait_peer(a, IP_B.s(), "an LLGR capability", 30, |p| {
        p["graceful_restart"]["long_lived"]["families"]
            .as_array()
            .is_some_and(|f| f.iter().any(|f| f["stale_time"] == 20))
    })
    .await?;
    gr_b_route(a, true).await?;

    log("dropping TCP 179 at router-a: the hold timer ends the session, routes stay stale, then long-lived stale");
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let removed_a = a.events.cursor();
    super::bfd::tc(&w.dock, &["qdisc", "add", "dev", "eth0", "clsact"]).await?;
    let mut dropped = Ok(String::new());
    for side in ["dport", "sport"] {
        dropped = dropped.and(
            super::bfd::tc(
                &w.dock,
                &[
                    "filter", "add", "dev", "eth0", "ingress", "protocol", "ip", "u32", "match",
                    "ip", "protocol", "6", "0xff", "match", "ip", side, "179", "0xffff", "action",
                    "drop",
                ],
            )
            .await,
        );
    }
    let result = async {
        dropped?;
        a.wait_pat(removed_a, &retaining, 30).await?;
        wait_peer(a, IP_B.s(), "GrStale, no long-lived routes yet", 10, |p| {
            p["status"] == "GrStale"
                && p["stale_prefixes"].as_u64() >= Some(1)
                && p["llgr_stale_prefixes"] == 0
        })
        .await?;
        gr_b_route(a, true).await?;
        // Restart time 5 s, then up to 5 s until the next tick.
        wait_peer(a, IP_B.s(), "LlgrStale", 30, |p| {
            p["status"] == "LlgrStale"
                && p["llgr_stale_prefixes"].as_u64() >= Some(1)
                && p["llgr_stale_prefixes"] == p["stale_prefixes"]
        })
        .await?;
        gr_b_route(a, true).await?;
        // Still in the kernel while long-lived.
        a.assert_no_route_pat(removed_a, &removed_gr_b)?;
        wait_peer(a, IP_B.s(), "no stale routes left", 40, |p| {
            p["stale_prefixes"] == 0 && p["status"] != "LlgrStale"
        })
        .await?;
        gr_b_route(a, false).await?;
        a.wait_route_pat(removed_a, &removed_gr_b, 20).await
    }
    .await;
    let est_a = a.count_established();
    let lifted = super::bfd::tc(&w.dock, &["qdisc", "del", "dev", "eth0", "clsact"]).await;
    result?;
    lifted?;

    log("drop lifted: the session comes back and learns the route again");
    reestablished(a, est_a).await?;
    gr_b_route(a, true).await?;
    wait_peer(a, IP_B.s(), "no stale routes", 30, |p| {
        p["stale_prefixes"] == 0 && p["llgr_stale_prefixes"] == 0
    })
    .await?;

    log("back to the defaults");
    let (est_a, est_b) = (a.count_established(), b.count_established());
    let mut undo = redistribute();
    undo.extend(["--clear-graceful-restart", "--no-hold-time"]);
    a.provision(&undo).await?;
    b.provision(&["--clear-graceful-restart", "--no-hold-time"])
        .await?;
    reestablished(a, est_a).await?;
    reestablished(b, est_b).await
}

/// #654: a crash-restarted `nos-ribd` keeps the kernel routes its predecessor
/// left (the startup hold) until `nos-bgpd` re-pushes its `Full`. Needs
/// `redistribute`. router-b redistributes a static, so router-a's kernel holds
/// it as a BGP route; router-a's `nos-ribd` is SIGKILLed (no teardown): the
/// new process holds, and releases once `nos-bgpd`'s `Full` is applied — the
/// route is never removed from router-a's kernel meanwhile.
pub async fn ribd_crash_hold(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let removed_gr_b = RoutePat {
        prefix: GR_B_PREFIX,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let added_gr_b = RoutePat {
        prefix: GR_B_PREFIX,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let added_a = a.events.cursor();
    b.provision(&[
        "--static-route",
        GR_B_PREFIX,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ])
    .await?;
    a.wait_route_pat(added_a, &added_gr_b, 60).await?;

    log("SIGKILL router-a's nos-ribd: the kernel keeps router-b's route through the hold");
    let hold = pat("startup-hold-keeping-existing-kernel-routes", &[]);
    let released = pat("startup-hold-released", &[]);
    let removed_a = a.events.cursor();
    w.dock.kill_process("router-a", "nos-ribd").await?;
    a.wait_pat(removed_a, &hold, 60).await?;
    a.wait_pat(removed_a, &released, 90).await?;
    // The release applies the kernel table at once.
    a.assert_no_route_pat(removed_a, &removed_gr_b)?;
    a.established().await?;

    Box::pin(hold_removes_own_routes(w)).await?;
    Box::pin(hold_covers_an_early_push(w)).await?;
    Box::pin(no_hold_on_an_empty_table(w)).await?;

    let (a, b) = (w.a()?, w.b()?);
    log("router-b stops redistributing its own prefix");
    let removed_a = a.events.cursor();
    b.provision(&["--remove-static-route", GR_B_PREFIX]).await?;
    a.wait_route_pat(removed_a, &removed_gr_b, 60).await
}

fn hold_keeping() -> Pat {
    pat("startup-hold-keeping-existing-kernel-routes", &[])
}
fn hold_released() -> Pat {
    pat("startup-hold-released", &[])
}
/// The watchdog kills a frozen daemon after 15 to 25 s: no step may last that long.
fn hung(daemon: &str) -> Pat {
    pat(
        "heartbeat-missed-killing-the-hung-process",
        &[kv("process", &format!("~{daemon}"))],
    )
}

/// A `nos-ribd` kernel apply that held routes back (`held` > 0).
fn held_apply(e: &nos_proto::TelemetryEvent) -> bool {
    matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
        if name == "reconciling-kernel-routes"
            && fields.iter().any(|(k, v)| k == "held" && v.parse::<u64>().is_ok_and(|n| n > 0)))
}

/// The chunked BGP snapshot of table `rt1` that `nos-ribd` assembled from 3 parts and about 5000 routes.
fn assembled_snapshot(e: &nos_proto::TelemetryEvent) -> bool {
    matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
        if name == "assembled-chunked-bgp-route-snapshot"
            && fields.iter().any(|(k, v)| k == "table" && v == "rt1")
            && fields.iter().any(|(k, v)| k == "parts" && v == "3")
            && fields.iter().any(|(k, v)| k == "routes"
                && v.parse::<u64>().is_ok_and(|n| (5000..5100).contains(&n))))
}

/// `provision` until the REST API answers again (`nos-ribd` restarts under it).
async fn provision_retry(r: &Router, flags: &[&str]) -> anyhow::Result<()> {
    // A refused connect is "not yet": the REST API restarts with `nos-ribd`.
    crate::poll::until(30, "provision after the REST restart", || async {
        Ok(r.provision(flags).await.ok())
    })
    .await
}

/// `established` once the REST API answers again (it restarts with `nos-ribd`).
pub(super) async fn established_retry(r: &Router) -> anyhow::Result<()> {
    crate::poll::until(30, "established after the REST restart", || async {
        Ok(r.established().await.ok())
    })
    .await
}

/// Runs `body` with `router`'s `comm` frozen (SIGSTOP), then always thaws it.
pub(super) async fn frozen<F, T>(w: &World, router: &str, comm: &str, body: F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    w.dock.signal_process(router, comm, "-STOP").await?;
    let r = body.await;
    let thawed = w.dock.signal_process(router, comm, "-CONT").await;
    let r = r?;
    thawed?;
    Ok(r)
}

fn hold_static() -> Vec<&'static str> {
    vec![
        "--static-route",
        HOLD_STATIC,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
    ]
}

/// #1894 part A: under the hold a restarted `nos-ribd` still removes a route
/// it installed itself (`HOLD_STATIC`, withdrawn from config), and keeps only
/// its predecessor's (router-b's, `nos-bgpd` frozen so it cannot re-push).
async fn hold_removes_own_routes(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let added = RoutePat {
        prefix: HOLD_STATIC,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let removed = crate::events::RouteQ::new(HOLD_STATIC, false);
    let removed_gr_b = crate::events::RouteQ::new(GR_B_PREFIX, false);
    let base = a.events.cursor();
    a.provision(&hold_static()).await?;
    a.wait_route_pat(base, &added, 60).await?;

    log("#1894 A: freeze router-a's nos-bgpd, SIGKILL nos-ribd, then withdraw its own static");
    let cur = a.events.cursor();
    let hung_bgpd = hung("nos-bgpd");
    let (rm_a, rm_b, hung_a) = (
        a.count_route(&removed),
        a.count_route(&removed_gr_b),
        a.count_ev(&hung_bgpd),
    );
    Box::pin(frozen(w, "router-a", "nos-bgpd", async {
        w.dock.kill_process("router-a", "nos-ribd").await?;
        a.wait_pat(cur, hold_keeping(), 30).await?;
        provision_retry(a, &["--remove-static-route", HOLD_STATIC]).await?;
        a.wait_n_route(&removed, rm_a, 20).await?;
        a.events
            .next(cur, "a kernel apply that holds routes", 20, held_apply)
            .await?;
        a.assert_no_pat(cur, hold_released())?;
        a.assert_count_route(&removed_gr_b, rm_b)
    }))
    .await?;
    a.wait_pat(cur, hold_released(), 60).await?;
    anyhow::ensure!(
        a.count_ev(&hung_bgpd) == hung_a,
        "the watchdog killed the frozen nos-bgpd"
    );
    a.assert_count_route(&removed_gr_b, rm_b)?;
    established_retry(a).await
}

/// #1894 part D: a push that reaches a restarted `nos-ribd` before its first
/// resync (`nos-configd` frozen: no resync can finish) is applied under the
/// hold, so it does not delete the predecessor's statics.
async fn hold_covers_an_early_push(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let added = RoutePat {
        prefix: HOLD_STATIC,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let removed = crate::events::RouteQ::new(HOLD_STATIC, false);
    let push = pat(
        "applying-bgp-pushed-routes-to-kernel",
        &[kv("table", "rt1")],
    );
    let base = a.events.cursor();
    a.provision(&hold_static()).await?;
    a.wait_route_pat(base, &added, 60).await?;

    log("#1894 D: freeze router-a's nos-configd, SIGKILL nos-ribd: nos-bgpd pushes first");
    let cur = a.events.cursor();
    let hung_configd = hung("nos-configd");
    let (rm_a, hung_a) = (a.count_route(&removed), a.count_ev(&hung_configd));
    frozen(w, "router-a", "nos-configd", async {
        w.dock.kill_process("router-a", "nos-ribd").await?;
        // The push is applied while the resync cannot finish.
        a.wait_pat(cur, &push, 60).await
    })
    .await?;
    a.wait_pat(cur, hold_released(), 60).await?;
    let p = a
        .events
        .next(cur, "the first push", 30, |e| {
            crate::events::milestone_matches(
                e,
                "applying-bgp-pushed-routes-to-kernel",
                &[kv("table", "rt1")],
            )
        })
        .await?;
    let h = a
        .events
        .next(cur, "the first hold", 30, |e| {
            crate::events::milestone_matches(e, "startup-hold-keeping-existing-kernel-routes", &[])
        })
        .await?;
    log(format!(
        "router-a: first push at seq {}, first hold line at seq {}",
        p.ev.seq, h.ev.seq
    ));
    if p.ev.seq > h.ev.seq {
        bail!("router-a: the bgp push did not come before the first resync's hold line");
    }
    anyhow::ensure!(
        a.count_ev(&hung_configd) == hung_a,
        "the watchdog killed the frozen nos-configd"
    );
    a.assert_count_route(&removed, rm_a)?;
    established_retry(a).await
}

/// #1894 part B: with no NOS route in its kernel table (a fresh boot), a
/// restarted `nos-ribd` does not hold, so its first apply is a plain one.
async fn no_hold_on_an_empty_table(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let added = crate::events::RouteQ::new(HOLD_STATIC, true);
    let added_gr_b = RoutePat {
        prefix: GR_B_PREFIX,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let table = RT1_KERNEL_TABLE.to_string();
    let (add_a, add_b) = (a.count_route(&added), a.events.cursor());
    let hold_out = a.count_ev(&hold_keeping());
    log("#1894 B: flush router-a's NOS routes behind a frozen nos-ribd, then SIGKILL it");
    frozen(w, "router-a", "nos-ribd", async {
        for v in [&["-4"][..], &["-6"][..]] {
            let mut args = v.to_vec();
            args.extend(["route", "flush", "table", &table, "proto", "200"]);
            w.dock
                .ip(NETNS_HELPER_IMAGE, Some("router-a"), false, &args)
                .await?;
        }
        Ok(())
    })
    .await?;
    w.dock.kill_process("router-a", "nos-ribd").await?;
    a.wait_n_route(&added, add_a, 60).await?;
    a.wait_route_pat(add_b, &added_gr_b, 60).await?;
    // The first apply is the install above; a hold would have come before it.
    let held = a.count_ev(&hold_keeping()) - hold_out;
    if held > 0 {
        bail!("router-a: {held} new startup hold event(s) on an empty kernel table");
    }
    established_retry(a).await?;
    provision_retry(a, &["--remove-static-route", HOLD_STATIC]).await
}

/// `CHUNKED_ROUTES` /32s in 100.64.0.0/16, as repeated `<flag>` arguments.
fn chunked_routes(flag: &str) -> Vec<String> {
    (0..CHUNKED_ROUTES)
        .flat_map(|i| {
            [
                flag.to_string(),
                format!("100.64.{}.{}/32", i / 256, i % 256),
            ]
        })
        .collect()
}

/// Waits (up to `secs`) until router `r`'s `rt1` holds a BGP count `ok` accepts.
async fn wait_bgp_count(r: &Router, secs: u64, ok: impl Fn(usize) -> bool) -> anyhow::Result<()> {
    // `nos-restd` lives in rt1's VRF: a restarted `nos-ribd` recreates it, so a refused connect
    // is "not yet", not a failure (#2035).
    let n = crate::poll::until(
        secs,
        &format!("{}: rt1 bgp route count", r.name()),
        || async { Ok(r.rt1_count("Bgp").await.ok().filter(|n| ok(*n))) },
    )
    .await?;
    log(format!("{}: rt1 holds {n} bgp routes", r.name()));
    Ok(())
}

/// #380 follow-up: a BGP push to `nos-ribd` larger than one `PushBgpRoutes`
/// frame (`nos_proto::rib::BGP_PUSH_CHUNK` routes) is cut into frames. Needs
/// `redistribute`. router-a redistributes `CHUNKED_ROUTES` extra statics, so
/// router-b's `nos-bgpd` pushes them as multi-frame `Add`s; then its
/// `nos-bgpd` is killed: graceful restart keeps its `nos-ribd` (and kernel)
/// routes, and after End-of-RIB the new process pushes one `Full` in 3
/// frames (`FullPart`, `FullPart`, `Full`), which `nos-ribd` assembles before
/// publishing — no route is removed from the kernel meanwhile. Removing the
/// statics again is a multi-frame `Remove` push.
pub async fn bgp_push_chunked(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let mut flags: Vec<String> = redistribute().into_iter().map(String::from).collect();
    flags.extend(chunked_routes("--static-route"));
    a.provision(&flags).await?;
    wait_bgp_count(b, 120, |n| n > CHUNKED_ROUTES).await?;

    let (est_a, est_b, cur_b, removed_b) = (
        a.count_established(),
        b.count_established(),
        b.events.cursor(),
        b.count_route(&crate::events::RouteQ::new("", false).starts()),
    );
    w.dock.kill_process("router-b", "nos-bgpd").await?;
    reestablished(b, est_b).await?;
    reestablished(a, est_a).await?;
    b.events
        .next(cur_b, "assembled chunked snapshot", 120, assembled_snapshot)
        .await?;
    b.assert_count_route(&crate::events::RouteQ::new("", false).starts(), removed_b)?;
    wait_bgp_count(b, 30, |n| n > CHUNKED_ROUTES).await?;

    // #1900: a restarted `nos-ribd` gets the whole set again as one chunked
    // `Full`, built from `nos-bgpd`'s mirror. The startup hold (#1894) keeps
    // every route until all sources re-pushed, so only "released, then
    // nothing removed" proves the `Full` was complete.
    log("router-b's nos-ribd restarts: nos-bgpd resends the chunked Full");
    let released = pat(
        "startup-hold-released",
        &[
            kv("table", "rt1"),
            kv("reason", "\"all sources re-pushed\""),
        ],
    );
    let cur_b = b.events.cursor();
    w.dock
        .kill_process_matching("router-b", "nos-ribd", "--table rt1 ")
        .await?;
    b.events
        .next(cur_b, "assembled chunked snapshot", 120, assembled_snapshot)
        .await?;
    b.wait_pat(cur_b, &released, 120).await?;
    let removed_b = b.count_route(&crate::events::RouteQ::new("", false).starts());
    b.assert_count_route(&crate::events::RouteQ::new("", false).starts(), removed_b)?;
    wait_bgp_count(b, 30, |n| n > CHUNKED_ROUTES).await?;

    log("router-a stops redistributing the extra statics");
    a.provision(&chunked_routes("--remove-static-route"))
        .await?;
    wait_bgp_count(b, 120, |n| n < 10).await
}

/// `SEND_HOLD_ROUTES` /32s in 100.64.0.0/10, as repeated `<flag>` arguments.
fn send_hold_routes(flag: &str) -> Vec<String> {
    (0..SEND_HOLD_ROUTES)
        .flat_map(|i| {
            [
                flag.to_string(),
                format!("100.{}.{}.{}/32", 64 + i / 65536, i / 256 % 256, i % 256),
            ]
        })
        .collect()
}

/// Reads a `/proc/sys` file of `router` (writable there, #1536).
async fn proc_sys_get(w: &World, router: &str, path: &str) -> anyhow::Result<String> {
    match w
        .dock
        .exec_root(router, &["cat", &format!("/proc/sys/{path}")])
        .await?
    {
        (0, out) => Ok(out.trim().to_string()),
        (code, out) => bail!("{router}: cat /proc/sys/{path} exit {code}: {out}"),
    }
}

async fn proc_sys_put(w: &World, router: &str, path: &str, v: &str) -> anyhow::Result<()> {
    let cmd = format!("echo '{v}' > /proc/sys/{path}");
    match w.dock.exec_root(router, &["sh", "-c", &cmd]).await? {
        (0, _) => Ok(()),
        (code, out) => bail!("{router}: {cmd} exit {code}: {out}"),
    }
}

/// RFC 9687 (#624): router-b's `nos-bgpd` is frozen (SIGSTOP: it holds the TCP
/// connection open but never reads) while router-a, with hold-time 6 and
/// send-hold-time 12, redistributes `SEND_HOLD_ROUTES` statics. Router-a's
/// send blocks once the buffers are full; the send hold timer must end the
/// session (`code=8`), where the old behaviour froze the session loop and the
/// 6s hold timer never fired. Then the session comes back. Router-a's send and
/// router-b's receive buffers are cut to 4 KiB (per-namespace sysctls, read by
/// the sockets of the session that the hold-time change restarts), so a few
/// thousand routes fill them.
pub async fn send_hold_timer(w: &mut World) -> anyhow::Result<()> {
    const TINY: &str = "4096 4096 4096";
    let w = &*w;
    let (wmem_a, rmem_b) = (
        proc_sys_get(w, "router-a", "net/ipv4/tcp_wmem").await?,
        proc_sys_get(w, "router-b", "net/ipv4/tcp_rmem").await?,
    );
    proc_sys_put(w, "router-a", "net/ipv4/tcp_wmem", TINY).await?;
    proc_sys_put(w, "router-b", "net/ipv4/tcp_rmem", TINY).await?;
    // A socket takes its buffer sizes when it is created, and an accepted one inherits its
    // listener's: restart both bgpds so the listener and every session socket are born under
    // the tiny buffers, whichever router dials (a passive session kept the large defaults
    // and never blocked, so the hold timer fired first, #2035).
    for r in ["router-a", "router-b"] {
        w.dock.kill_process(r, "nos-bgpd").await?;
    }
    let res = send_hold_timer_body(w).await;
    proc_sys_put(w, "router-a", "net/ipv4/tcp_wmem", &wmem_a).await?;
    proc_sys_put(w, "router-b", "net/ipv4/tcp_rmem", &rmem_b).await?;
    res
}

async fn send_hold_timer_body(w: &World) -> anyhow::Result<()> {
    use nos_proto::{EventKind, TimerId};
    let (a, b) = (w.a()?, w.b()?);
    a.provision(&["--hold-time", "6", "--send-hold-time", "12"])
        .await?;
    established_retry(a).await?;
    established_retry(b).await?;

    let hold_notif = pat("sent-notification", &[kv("code", "4")]);
    // Cursor BEFORE the stimulus; the phase then waits on event order (#2035).
    let cur = a.events.cursor();
    let mut flags: Vec<String> = redistribute().into_iter().map(String::from).collect();
    flags.extend(send_hold_routes("--static-route"));
    let (started, fired) = frozen(
        w,
        "router-b",
        "nos-bgpd",
        Box::pin(async {
            a.provision(&flags).await?;
            let started = a
                .events
                .next(cur, "TimerStarted BgpSendHold", 90, |e| {
                    matches!(
                        e.kind,
                        EventKind::TimerStarted {
                            timer: TimerId::BgpSendHold,
                            ..
                        }
                    )
                })
                .await?;
            let fired = a
                .events
                .next(cur, "TimerFired BgpSendHold", 90, |e| {
                    matches!(
                        e.kind,
                        EventKind::TimerFired {
                            timer: TimerId::BgpSendHold,
                            ..
                        }
                    )
                })
                .await?;
            a.events
                .next(cur, "BgpNotification code 8", 10, |e| {
                    matches!(
                        e.kind,
                        EventKind::BgpNotification {
                            sent: true,
                            code: 8,
                            ..
                        }
                    )
                })
                .await?;
            Ok((started, fired))
        }),
    )
    .await?;
    // R3: the timer ran its configured 12 s (receive stamps, default band).
    // `TimerStarted` is emitted 250 ms into the blocked send: ponytail-level
    // slack, inside the band's lower tolerance.
    crate::events::gap(&started, &fired)
        .within(Duration::from_secs(12), crate::events::Band::NONE)?;
    let hold = a.count_pat(cur, &hold_notif);
    if hold > 0 {
        bail!("router-a: {hold} hold timer expiry instead of the send hold timer");
    }

    log("router-b thawed: clean up and re-establish");
    let mut undo = send_hold_routes("--remove-static-route");
    undo.extend(strings(&["--no-hold-time", "--no-send-hold-time"]));
    a.provision(&undo).await?;
    established_retry(a).await?;
    established_retry(b).await
}

/// RFC 4724 against FRR (`router-f`, self-contained), so a symmetric encoding
/// bug between two nos routers can't hide: FRR's default (helper only) keeps
/// nothing of its own; with `bgp graceful-restart` router-a decodes its
/// capability and End-of-RIB, FRR sees ours, and killing FRR's bgpd leaves
/// router-a retaining its route until FRR's restarted bgpd either flushes it
/// (F=0) or replaces it and sends End-of-RIB (F=1).
pub async fn bgp_gr_frr(w: &mut World) -> anyhow::Result<()> {
    let flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    w.start(A, Some(flags.clone()), &[]).await?;
    w.dock.container_remove("router-g").await;
    w.dock.ensure_pulled(FRR_IMAGE).await?;
    let conf = |gr: &str| {
        format!(
            "frr defaults traditional\nhostname router-f\n!\n\
             router bgp {ASN_G}\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
             no bgp network import-check\n{gr} neighbor {IP_A} remote-as {ASN_A}\n \
             address-family ipv4 unicast\n  network {FRR_BGP_PREFIX}\n exit-address-family\nexit\n"
        )
    };
    let dock = &w.dock;
    let start = move |gr: &'static str| {
        let conf = conf(gr);
        async move {
            dock
                .start_plain_caps(
                    "router-f",
                    FRR_IMAGE,
                    NET,
                    IP_G.s(),
                    &[
                        "sh",
                        "-c",
                        "sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons && exec /usr/lib/frr/docker-start",
                    ],
                    ("/etc/frr", "frr.conf", conf.as_bytes()),
                    &["NET_ADMIN", "NET_RAW", "SYS_ADMIN"],
                )
                .await
        }
    };
    let a = w.a()?;
    let learned =
        crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{FRR_BGP_PREFIX} ")]);
    let retaining = pat(
        "peer-down-retaining-routes-as-stale",
        &[kv("peer", IP_G.s())],
    );

    log("FRR with its default graceful restart (helper only): router-a keeps nothing of it");
    start("").await?;
    a.established().await?;
    a.wait_n_route(&learned, 0, 60).await?;
    let gone = crate::events::RouteQ::keys("loc-rib-route-withdrawn", [FRR_BGP_PREFIX.to_string()]);
    let (gone_a, cur) = (a.count_route(&gone), a.events.cursor());
    w.dock.kill_process("router-f", "bgpd").await?;
    a.wait_n_route(&gone, gone_a, 60).await?;
    anyhow::ensure!(
        a.count_pat(cur, &retaining) == 0,
        "router-a kept routes of a helper-only FRR"
    );

    log("FRR with `bgp graceful-restart`: capability and End-of-RIB both ways");
    let (est, cur) = (a.count_established(), a.events.cursor());
    start(" bgp graceful-restart\n").await?;
    a.wait_established_after(est, 90).await?;
    a.wait_pat(
        cur,
        pat(
            "graceful-restart-negotiated",
            &[kv("peer", IP_G.s()), kv("families", "[Ipv4Unicast]")],
        ),
        30,
    )
    .await?;
    a.wait_ms(
        cur,
        "received-end-of-rib",
        &[
            ("peer".to_string(), IP_G.to_string()),
            ("family".to_string(), "ipv4".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_n_route(&learned, 0, 60).await?;
    super::ospf::frr_until(w, &format!("show bgp neighbors {IP_A} json"), 60, |out| {
        out.contains("\"nBitReceived\":true")
            && out.contains("\"remoteGrMode\":\"Restart\"")
            && out.contains("\"endOfRibRecv\":true")
    })
    .await?;

    log("killing FRR's bgpd: router-a keeps its route, then flushes (F=0) or purges after End-of-RIB (F=1)");
    let (cur, est) = (a.events.cursor(), a.count_established());
    w.dock.kill_process("router-f", "bgpd").await?;
    a.wait_pat(cur, &retaining, 60).await?;
    a.wait_established_after(est, 120).await?;
    let purged = crate::events::RouteQ::keys(
        "purged-stale-routes-after-end-of-rib",
        [format!("peer={IP_G} family=ipv4")],
    );
    a.events
        .next(cur, "stale routes flushed or purged", 60, |e| {
            crate::events::milestone_matches(
                e,
                "flushing-stale-routes",
                &[
                    kv("peer", IP_G.s()),
                    kv("reason", "~forwarding-not-preserved"),
                ],
            ) || purged.weight(e) > 0
        })
        .await?;

    log("RFC 9494 against FRR (a helper): long-lived stale time, TCP 179 dropped at router-a");
    let mut llgr = flags;
    llgr.extend(strings(&redistribute()));
    llgr.extend(strings(&[
        "--gr-restart-time",
        "5",
        "--gr-long-lived-stale-time",
        "20",
        "--hold-time",
        "6",
    ]));
    a.provision_flags(&llgr).await?;
    w.dock.container_remove("router-f").await;
    let est = a.count_established();
    start(" bgp graceful-restart\n bgp long-lived-graceful-restart stale-time 20\n").await?;
    a.wait_established_after(est, 90).await?;
    super::ospf::frr_until(w, &format!("show bgp neighbors {IP_A} json"), 60, |out| {
        out.contains("\"longLivedGracefulRestart\":\"advertisedAndReceived\"")
    })
    .await?;
    wait_peer(a, IP_G.s(), "FRR's LLGR capability", 30, |p| {
        p["graceful_restart"]["long_lived"]["families"]
            .as_array()
            .is_some_and(|f| !f.is_empty())
    })
    .await?;
    let show = format!("show bgp ipv4 unicast {REDISTRIBUTE_PREFIX} json");
    super::ospf::frr_until(w, &show, 60, |out| out.contains(REDISTRIBUTE_PREFIX)).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    super::bfd::tc(&w.dock, &["qdisc", "add", "dev", "eth0", "clsact"]).await?;
    let mut dropped = Ok(String::new());
    for side in ["dport", "sport"] {
        dropped = dropped.and(
            super::bfd::tc(
                &w.dock,
                &[
                    "filter", "add", "dev", "eth0", "ingress", "protocol", "ip", "u32", "match",
                    "ip", "protocol", "6", "0xff", "match", "ip", side, "179", "0xffff", "action",
                    "drop",
                ],
            )
            .await,
        );
    }
    let result = async {
        dropped?;
        // FRR keeps router-a's route, as stale after the restart time (5 s)
        // and then with `LLGR_STALE` (RFC 9494).
        super::ospf::frr_until(w, &show, 60, |out| out.contains("\"llgr-stale\"")).await
    }
    .await;
    let est = a.count_established();
    let lifted = super::bfd::tc(&w.dock, &["qdisc", "del", "dev", "eth0", "clsact"]).await;
    result?;
    lifted?;
    a.wait_established_after(est, 60).await?;
    // Re-announced: the route is live again, without the community.
    super::ospf::frr_until(w, &show, 60, |out| {
        out.contains(REDISTRIBUTE_PREFIX) && !out.contains("llgr-stale")
    })
    .await
}

pub async fn auth(w: &mut World) -> anyhow::Result<()> {
    let res = auth_steps(w).await;
    if res.is_err() {
        // #1936: evidence for a session that never re-established.
        dump_bgp_state(w).await;
        for r in [w.a(), w.b()].into_iter().flatten() {
            let body = r.rest(Method::GET, "/v1/bgp/summary", None).await;
            log(format!("{}: /v1/bgp/summary: {body:?}", r.name()));
        }
    }
    res
}

async fn auth_steps(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    // #1936: both sessions Established (state, not a log line) before the
    // first provision, so a previous phase's flood or flap is over.
    a.established().await?;
    b.established().await?;
    let password = "correct-horse-battery-staple";
    // Baselines first: the matching-password change itself re-establishes the
    // session, and that (delayed) event must not count as a mismatched one.
    let (base_a, base_b) = (a.count_established(), b.count_established());
    a.provision(&["--md5-password", password]).await?;
    b.provision(&["--md5-password", password]).await?;
    let t = std::time::Instant::now();
    reestablished(a, base_a).await?;
    reestablished(b, base_b).await?;
    let took = t.elapsed();
    log(format!("md5 on both peers: Established after {took:?}"));
    // #1936: measured 0.3 s in 15 lab runs. A dial dropped while the peer
    // had no key costs connect-retry (3 s) plus the jittered sleep (~6 s):
    // that limbo must fail here, with the dump, not hide in the 60 s wait.
    if took > Duration::from_secs(4) {
        bail!("md5 on both peers: session took {took:?} to re-establish (expected < 4s)");
    }

    let (before_a, before_b) = (a.count_established(), b.count_established());
    let dial_a = a.events.cursor();
    log("reconfiguring router-a with a mismatched md5 password");
    a.provision(&["--md5-password", "wrong-password"]).await?;
    log("waiting 8s to confirm the session does NOT (re-)establish with mismatched md5 passwords");
    a.quiet_over_dials(dial_a, 3, 60).await?;
    if b.count_established() > before_b {
        bail!("session established despite mismatched md5 passwords");
    }

    log("restoring the matching md5 password on router-a");
    a.provision(&["--md5-password", password]).await?;
    reestablished(a, before_a).await?;

    log("the secret lives in the admin keystore only: not in the config view, not in any log (#508)");
    for r in [a, b] {
        no_leak(r, &[password, "wrong-password"]).await?;
    }

    log("rotating the secret under the same admin label re-establishes the session");
    let rotated = "rotated-horse-battery-staple";
    let (base_a, base_b) = (a.count_established(), b.count_established());
    for r in [a, b] {
        r.provision(&["--md5-password", rotated]).await?;
    }
    reestablished(a, base_a).await?;
    reestablished(b, base_b).await?;
    for r in [a, b] {
        no_leak(r, &[rotated]).await?;
    }
    Ok(())
}

/// Fails if any of `secrets` shows in the running config as `GET /v1/config`
/// serves it or in the log lines streamed from the daemons (#383, #508).
pub(super) async fn no_leak(r: &Router, secrets: &[&str]) -> anyhow::Result<()> {
    let config = r.rest_expect(Method::GET, "/v1/config", None, 200).await?;
    for secret in secrets {
        if config.contains(secret) {
            bail!("{}: secret '{secret}' appears in GET /v1/config", r.name());
        }
        // The assertion is about the log content itself: no event can prove it.
        if r.count_fresh(secret).await > 0 {
            bail!("{}: secret '{secret}' appears in the logs", r.name());
        }
    }
    Ok(())
}

fn expect_body(body: &str, needle: &str) -> anyhow::Result<()> {
    if body.contains(needle) {
        Ok(())
    } else {
        bail!("body lacks '{needle}': {body}")
    }
}

/// RFC 5925 TCP-AO: `exclude_options` must match on both sides to establish
/// (changing a kept key's material restarts the session), `TCP_AO_INFO`
/// readback surfaces sane current/rnext key ids, and a real key rollover
/// (add key 2 as rnext, promote it to current, remove key 1) is *hitless*
/// (#83): each step is applied to the live socket in place, the kernel
/// advances `current_key` on the peer's RNextKeyID (§7.5.2), and no session
/// ends or re-establishes throughout. Last, removing the key the peer still
/// signs with is refused by the kernel (`EBUSY`) and falls back to a reset.
pub async fn ao(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let secret = "correct-horse-battery-staple";

    let (base_a, base_b) = (a.count_established(), b.count_established());
    for r in [a, b] {
        r.provision(&[
            "--ao-send-id",
            "1",
            "--ao-key-secret",
            secret,
            "--ao-current",
        ])
        .await?;
    }
    reestablished(a, base_a).await?;
    reestablished(b, base_b).await?;

    let (before_a, before_b) = (a.count_established(), b.count_established());
    let dial_a = a.events.cursor();
    log("setting exclude-options on router-a only (mismatched with router-b)");
    a.provision(&[
        "--ao-send-id",
        "1",
        "--ao-key-secret",
        secret,
        "--ao-current",
        "--ao-exclude-options",
    ])
    .await?;
    log("waiting 8s to confirm the session does NOT (re-)establish with mismatched TCP-AO exclude-options");
    a.quiet_over_dials(dial_a, 3, 60).await?;
    if b.count_established() > before_b {
        bail!("session established despite mismatched TCP-AO exclude-options");
    }

    log("matching exclude-options on router-b too");
    b.provision(&[
        "--ao-send-id",
        "1",
        "--ao-key-secret",
        secret,
        "--ao-current",
        "--ao-exclude-options",
    ])
    .await?;
    reestablished(a, before_a).await?;
    reestablished(b, before_b).await?;

    log("checking TCP_AO_INFO readback surfaces key 1 as current on both sides");
    expect_body(
        &a.rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
            .await?,
        "\"ao_current_key\":1",
    )?;
    expect_body(
        &b.rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
            .await?,
        "\"ao_current_key\":1",
    )?;

    log("rolling over to a second TCP-AO key (RFC 5925 §7.5), expecting no session reset");
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    let updated = pat("bgp-tcp-ao-keys-updated-in-place", &[]);
    let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
    for r in [a, b] {
        r.provision(&[
            "--ao-send-id",
            "2",
            "--ao-key-secret",
            "second-secret",
            "--ao-rnext",
            "--ao-exclude-options",
        ])
        .await?;
    }
    a.wait_pat(cur_a, &updated, 30).await?;
    b.wait_pat(cur_b, &updated, 30).await?;
    log("waiting for the kernel's RNextKeyID auto-advance: both live sessions sign with key 2");
    for r in [a, b] {
        wait_summary(r, &["\"ao_current_key\":2", "\"ao_rnext_key\":2"], 60).await?;
    }

    for flags in [["--ao-promote-current", "2"], ["--ao-remove-key", "1"]] {
        let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
        for r in [a, b] {
            r.provision(&flags).await?;
        }
        a.wait_pat(cur_a, &updated, 30).await?;
        b.wait_pat(cur_b, &updated, 30).await?;
    }

    log("checking no session reset happened across the whole rollover");
    for (r, flaps) in [(a, &flaps_a), (b, &flaps_b)] {
        r.assert_no_flap(flaps).await?;
        let body = r
            .rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
            .await?;
        expect_body(&body, "\"ao_current_key\":2")?;
        expect_body(&body, "\"ao_packets_bad\":0")?;
    }

    log("re-adding key 1 everywhere, then removing key 2 on router-a only: the peer still signs with it");
    let key1 = [
        "--ao-send-id",
        "1",
        "--ao-key-secret",
        secret,
        "--ao-exclude-options",
    ];
    let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
    for r in [a, b] {
        r.provision(&key1).await?;
    }
    a.wait_pat(cur_a, &updated, 30).await?;
    b.wait_pat(cur_b, &updated, 30).await?;
    let (est_a, est_b, fail_a) = (
        a.count_established(),
        b.count_established(),
        a.events.cursor(),
    );
    a.provision(&["--ao-promote-current", "1"]).await?;
    a.provision(&["--ao-remove-key", "2"]).await?;
    a.wait_pat(
        fail_a,
        pat(
            "failed-to-update-tcp-ao-keys-in-place-resetting-session",
            &[],
        ),
        30,
    )
    .await?;
    reestablished(a, est_a).await?;
    // router-b logs its side of the same reset (#1076): wait for it, then baseline
    reestablished(b, est_b).await?;

    log("removing key 2 on router-b too: key 1 only, current on both");
    let flaps_b = b.bgp_flaps().await?;
    let cur_b = b.events.cursor();
    b.provision(&["--ao-promote-current", "1"]).await?;
    b.provision(&["--ao-remove-key", "2"]).await?;
    b.wait_pat(cur_b, &updated, 30).await?;
    b.assert_no_flap(&flaps_b).await?;
    for r in [a, b] {
        wait_summary(r, &["\"ao_current_key\":1"], 60).await?;
    }

    log("the secrets live in the admin keystore only: not in the config view, not in any log (#508)");
    for r in [a, b] {
        no_leak(r, &[secret, "second-secret"]).await?;
    }

    log("rotating key 1's secret under the same admin label: material changed, so a fresh session");
    let rotated = "rotated-ao-secret";
    let (est_a, est_b) = (a.count_established(), b.count_established());
    for r in [a, b] {
        r.provision(&[
            "--ao-send-id",
            "1",
            "--ao-key-secret",
            rotated,
            "--ao-current",
            "--ao-exclude-options",
        ])
        .await?;
    }
    reestablished(a, est_a).await?;
    reestablished(b, est_b).await?;
    for r in [a, b] {
        no_leak(r, &[rotated]).await?;
    }
    Ok(())
}

/// Polls router-g's (ExaBGP) container log until `ok` accepts it: an external collector read as
/// state, with a failure bound (#2051). `ok` may fail the phase at once.
async fn router_g_log_until(
    w: &World,
    what: &str,
    ok: impl Fn(&str) -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    let last = std::cell::RefCell::new(String::new());
    let seen = crate::poll::until(30, what, || async {
        let out = w.dock.logs("router-g").await?;
        let hit = ok(&out)?;
        *last.borrow_mut() = out;
        Ok(hit.then_some(()))
    })
    .await;
    seen.with_context(|| format!("{what}: {}", last.borrow()))
}

/// Polls `GET /v1/bgp/summary` until the body holds every needle (the next
/// KEEPALIVE carries the peer's new RNextKeyID, so up to a minute).
async fn wait_summary(r: &Router, needles: &[&str], secs: u64) -> anyhow::Result<()> {
    crate::poll::until(
        secs,
        &format!("{}: summary holding {needles:?}", r.name()),
        || async {
            let body = r
                .rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
                .await?;
            Ok(needles.iter().all(|n| body.contains(n)).then_some(()))
        },
    )
    .await
}

/// Polls `GET /v1/bgp/summary` until the peer's JSON entry satisfies `ok`
/// (a substring cannot assert "non-zero", #1441).
pub(super) async fn wait_peer(
    r: &Router,
    peer: &str,
    what: &str,
    secs: u64,
    ok: impl Fn(&serde_json::Value) -> bool,
) -> anyhow::Result<()> {
    crate::poll::until(
        secs,
        &format!("{}: peer {peer} summary showing {what}", r.name()),
        || async {
            let body = r
                .rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
                .await?;
            let v: serde_json::Value = serde_json::from_str(&body)?;
            let found = v
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|i| i["result"].as_array())
                .flatten()
                .find(|p| p["remote_address"] == peer);
            Ok(found.is_some_and(&ok).then_some(()))
        },
    )
    .await
}

/// RFC 4456 route reflector: router-a reflects between router-b and router-c,
/// which are not peered with each other.
pub async fn reflector(w: &mut World) -> anyhow::Result<()> {
    let hub = |peer: &str| {
        strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg1",
            "--remote-as",
            &ASN_A.to_string(),
            "--peer",
            peer,
            "--route-reflector-client",
            "--cluster-id",
            RID_A,
        ])
    };
    let client = |rid: &str, ip: &str| {
        strings(&[
            "--address",
            &format!("{ip}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            rid,
            "--remote-as",
            &ASN_A.to_string(),
            "--peer",
            IP_A.s(),
        ])
    };
    w.start_many(vec![
        (A, Some(hub(IP_B.s())), &[]),
        (B, Some(client(RID_B, IP_B.s())), &[]),
        (C, Some(client(RID_C, IP_C.s())), &[]),
    ])
    .await?;
    w.a()?.provision_flags(&hub(IP_C.s())).await?;

    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    for r in [a, b, c] {
        r.established().await?;
    }
    let mut flags = client(RID_B, IP_B.s());
    flags.extend(strings(&redistribute()));
    let (learned_c, loc_c) = (c.count_route(&learned_pat()), c.count_route(&loc_rib_q()));
    b.provision_flags(&flags).await?;
    log("waiting for router-c to learn the prefix purely via the reflector");
    c.wait_n_route(&learned_pat(), learned_c, 60).await?;
    c.wait_n_route(&loc_rib_q(), loc_c, 60).await?;
    reflector_rtc(w, &hub, &client).await
}

/// `reflector`'s RT-Constraint step (#2071, RFC 4684 section 3.2): router-b
/// and router-c get a VRF importing and exporting `VPN_RT`, and every session
/// RT-Constraint; router-a reflects with no VRF. Both clients must learn the
/// membership from the reflector (rule i: a client gets its own RT back with
/// the reflector's ORIGINATOR_ID), so each sends its VPN route and the other
/// imports it.
async fn reflector_rtc(
    w: &World,
    hub: &dyn Fn(&str) -> Vec<String>,
    client: &dyn Fn(&str, &str) -> Vec<String>,
) -> anyhow::Result<()> {
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let pe = |rid: &str, ip: &str, rd: &str, lo: &str| {
        let mut flags = client(rid, ip);
        flags.extend(strings(&[
            "--vpn",
            "--rtc",
            "--vpn-table",
            VPN_TABLE,
            "--vpn-rd",
            rd,
            "--vpn-rt-export",
            VPN_RT,
            "--vpn-rt-import",
            VPN_RT,
            "--vpn-loopback-address",
            lo,
        ]));
        flags
    };
    let learned = pat(
        "rtc-membership-learned",
        &[kv("peer", IP_A.s()), kv("rt", &format!("RT:{VPN_RT}"))],
    );
    let imported = |prefix: &str, rd: &str, pe: &str| {
        crate::events::RouteQ::keys(
            "vpn-route-imported",
            [format!(
                "vpn route imported table={VPN_TABLE} prefix={prefix} labels=[{VPN_LABEL}] rd={rd} next_hop={pe}"
            )],
        )
    };
    let (lb, lc) = (b.events.cursor(), c.events.cursor());
    let (ib, ic) = (
        b.count_route(&imported(VPN_EXPORT_C, VPN_RD_C, IP_C.s())),
        c.count_route(&imported(VPN_EXPORT_B, VPN_RD_B, IP_B.s())),
    );
    log("rt-constraint through the reflector: both clients import vpn-rt");
    for peer in [IP_B.s(), IP_C.s()] {
        let mut flags = hub(peer);
        flags.extend(strings(&["--vpn", "--rtc"]));
        a.provision_flags(&flags).await?;
    }
    b.provision_flags(&pe(RID_B, IP_B.s(), VPN_RD_B, VPN_EXPORT_B))
        .await?;
    c.provision_flags(&pe(RID_C, IP_C.s(), VPN_RD_C, VPN_EXPORT_C))
        .await?;
    for r in [a, b, c] {
        r.established().await?;
    }
    for (r, cur) in [(b, lb), (c, lc)] {
        r.wait_pat(cur, &learned, 60).await?;
    }
    log("each client's vpn route reaches the other through the reflector");
    c.wait_n_route(&imported(VPN_EXPORT_B, VPN_RD_B, IP_B.s()), ic, 60)
        .await?;
    b.wait_n_route(&imported(VPN_EXPORT_C, VPN_RD_C, IP_C.s()), ib, 60)
        .await
}

/// RFC 7947 route server: router-a relays between two eBGP clients in distinct
/// ASes, transparently (its own ASN is never prepended).
pub async fn route_server(w: &mut World) -> anyhow::Result<()> {
    let hub = |pg: &str, remote_as: u32, peer: &str| {
        strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            pg,
            "--remote-as",
            &remote_as.to_string(),
            "--peer",
            peer,
            "--route-server-client",
        ])
    };
    // router-b sets a MED on export, so the hub has a received MED to pass
    // through (RFC 7947 §2.2). Seeded rather than provisioned: a later policy
    // change would restart the session.
    let med_file = policy_file(
        "route-server-med",
        &format!("set this.bgp.med = {MED}\naccept\n"),
    )?;
    let mut b_flags = B.base_flags();
    b_flags.extend(strings(&[
        "--policy-name",
        "route-server-med",
        "--policy-source-file",
        &med_file,
        "--export-policy",
        "route-server-med",
    ]));
    // #839: a route server does not prepend its own AS (RFC 7947 §2.2.2), so
    // its client must not enforce first-AS (#392) or it treats every
    // reflected route as a withdraw and never learns the prefix.
    let mut c_flags = C.base_flags();
    c_flags.extend(strings(&["--no-enforce-first-as"]));
    w.start_many(vec![
        (A, Some(hub("pg-b", ASN_B, IP_B.s())), &[]),
        (B, Some(b_flags.clone()), &[]),
        (C, Some(c_flags), &[]),
    ])
    .await?;
    w.a()?
        .provision_flags(&hub("pg-c", ASN_C, IP_C.s()))
        .await?;

    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    for r in [a, b, c] {
        r.established().await?;
    }
    // The policy flags stay: provision_flags replaces the whole flag list.
    b_flags.extend(strings(&redistribute()));
    b.provision_flags(&b_flags).await?;
    log("waiting for router-c to learn the prefix via the route server");
    c.wait_n_route(&learned_pat(), 0, 60).await?;
    let loc_with = |needle: String| {
        crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{REDISTRIBUTE_PREFIX} "), needle],
        )
    };
    log("confirming router-c sees router-b's asn but not router-a's — rfc 7947 transparency");
    // The bracket is the whole path: no route-server asn is prepended.
    c.wait_n_route(&loc_with(format!("as_path=[{ASN_B}]")), 0, 60)
        .await?;
    // No `next-hop` is provisioned: the route-server default is `unchanged`
    // (RFC 7947 §2.2.1), so router-c sees router-b's address, not the hub's.
    c.wait_n_route(&loc_with(format!("next_hop=Some({IP_B})")), 0, 60)
        .await?;
    log("confirming router-c sees router-b's med — passed through by the route server");
    c.wait_n_route(&loc_with(format!("med=Some({MED})")), 0, 60)
        .await
}

/// BGP multipath (#70): router-b and router-c, both in `ASN_B`, redistribute
/// the same prefix to router-a (`maximum-paths 2`), whose nos-ribd installs
/// one kernel route over both; a sibling leaving shrinks it without moving
/// the best path, and `maximum-paths 1` turns the sibling into the backup.
pub async fn bgp_multipath(w: &mut World) -> anyhow::Result<()> {
    let hub = |pg: &str, peer: &str, max: &str| {
        strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            pg,
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            peer,
            "--maximum-paths",
            max,
        ])
    };
    // Same neighbouring AS on both: the strict (non-relaxed) multipath rule.
    let spoke = |ip: &str, rid: &str| {
        strings(&[
            "--address",
            &format!("{ip}/24"),
            "--asn",
            &ASN_B.to_string(),
            "--router-id",
            rid,
            "--remote-as",
            &ASN_A.to_string(),
            "--peer",
            IP_A.s(),
        ])
    };
    let advertising = |ip: &str, rid: &str| {
        let mut f = spoke(ip, rid);
        f.extend(strings(&redistribute()));
        f
    };
    w.start_many(vec![
        (A, Some(hub("pg-b", IP_B.s(), "2")), &[]),
        (B, Some(spoke(IP_B.s(), RID_B)), &[]),
        (C, Some(spoke(IP_C.s(), RID_C)), &[]),
    ])
    .await?;
    w.a()?.provision_flags(&hub("pg-c", IP_C.s(), "2")).await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    for r in [b, c] {
        r.established().await?;
    }
    // The first IGP poll can beat nos-ribd's connected-prefix resolve and
    // return {}: every next hop is then unresolvable until the next poll
    // (#1347). Settle it before the route exists.
    a.wait_n_route(
        &crate::events::RouteQ::keys("igp-costs-updated", [format!("{SUBNET}: 0")]),
        0,
        60,
    )
    .await?;

    // router-b first, so its path is the older one (decision step 8) and
    // stays best while router-c's comes and goes as the sibling.
    b.provision_flags(&advertising(IP_B.s(), RID_B)).await?;
    a.wait_n_route(&loc_rib_q(), 0, 60).await?;
    let best_moves = a.count_route(&loc_rib_q());
    c.provision_flags(&advertising(IP_C.s(), RID_C)).await?;
    let both = crate::events::RouteQ::new(REDISTRIBUTE_PREFIX, true)
        .gateway(&format!("{IP_B},{IP_C}"))
        .next_hops(2);
    log("waiting for router-a to install one kernel route over both next hops");
    a.wait_n_route(&both, 0, 60).await?;
    // #1587: the two hops are one kernel nexthop group.
    a.wait_n_route(&both.clone().grouped(true), 0, 60).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "installed-nexthop-group",
            ["installed nexthop group".to_string()],
        ),
        0,
        60,
    )
    .await?;
    let table = a.routes_walk("rt1", None).await?;
    let gateways = table
        .iter()
        .find(|p| p["prefix"] == REDISTRIBUTE_PREFIX)
        .map(|p| p["candidates"][0]["gateways"].clone());
    if gateways != Some(serde_json::json!([IP_B.s(), IP_C.s()])) {
        bail!("GET /v1/routes/rt1: expected gateways [{IP_B}, {IP_C}], got {gateways:?}");
    }

    log("router-c withdraws: the route shrinks to router-b alone");
    let reject = policy_file("multipath-reject", "reject\n")?;
    let mut withdrawn = advertising(IP_C.s(), RID_C);
    withdrawn.extend(strings(&[
        "--policy-name",
        "multipath-reject",
        "--policy-source-file",
        &reject,
        "--redistribute-policy",
        "multipath-reject",
    ]));
    let one = crate::events::RouteQ::new(REDISTRIBUTE_PREFIX, true)
        .gateway(&IP_B.to_string())
        .next_hops(1);
    let removed = crate::events::RouteQ::new(REDISTRIBUTE_PREFIX, false);
    let (base, base_removed) = (a.count_route(&one), a.count_route(&removed));
    c.provision_flags(&withdrawn).await?;
    a.wait_n_route(&one, base, 60).await?;
    // The shrink replaced the route in place: nothing was removed (#598).
    a.assert_count_route(&removed, base_removed)?;

    log("router-c advertises again: both next hops are back");
    let base = a.count_route(&both);
    c.provision_flags(&advertising(IP_C.s(), RID_C)).await?;
    a.wait_n_route(&both, base, 60).await?;
    if a.count_route(&loc_rib_q()) != best_moves {
        bail!("router-a's best path moved while only the multipath sibling changed");
    }

    bgp_multipath_weighted(w, &advertising, &withdrawn, &one, &removed).await?;
    let (a, c) = (w.a()?, w.c()?);
    c.provision_flags(&advertising(IP_C.s(), RID_C)).await?;

    log("maximum-paths 1: router-b's next hop alone, router-c's as the backup");
    let backup = crate::events::RouteQ::new(REDISTRIBUTE_PREFIX, true)
        .gateway(&IP_C.to_string())
        .next_hops(1)
        .backup(true);
    let (base_one, base_backup) = (a.count_route(&one), a.count_route(&backup));
    a.provision_flags(&hub("pg-c", IP_C.s(), "1")).await?;
    a.wait_n_route(&one, base_one, 60).await?;
    a.wait_n_route(&backup, base_backup, 60).await
}

/// `bgp_multipath`'s UCMP part (#1783): router-b and router-c redistribute
/// with link bandwidths 1:3, router-a has `maximum-paths 2 weighted`. The
/// weights show in REST, in the nexthop group log line and in the kernel
/// group; a bandwidth change replaces in place; a sibling leaving still
/// shrinks the route; unweighted gives equal cost again.
async fn bgp_multipath_weighted(
    w: &mut World,
    advertising: &impl Fn(&str, &str) -> Vec<String>,
    withdrawn: &[String],
    one: &crate::events::RouteQ,
    removed: &crate::events::RouteQ,
) -> anyhow::Result<()> {
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let lb = |ip: &str, rid: &str, bw: u32| -> anyhow::Result<Vec<String>> {
        let name = format!("lb-{bw}");
        let file = policy_file(
            &name,
            &format!("set this.bgp.link_bandwidth = {bw}\naccept\n"),
        )?;
        let mut flags = advertising(ip, rid);
        flags.extend(strings(&[
            "--policy-name",
            &name,
            "--policy-source-file",
            &file,
            "--redistribute-policy",
            &name,
        ]));
        Ok(flags)
    };
    let weighted = |on: bool| {
        move |config: &mut nos_proto::Config| {
            for i in &mut config.bgp_instances {
                i.maximum_paths_weighted = on;
            }
            Ok::<(), anyhow::Error>(())
        }
    };
    let weights_are = |want: serde_json::Value| {
        move |v: &serde_json::Value| {
            v["items"].as_array().into_iter().flatten().any(|p| {
                p["prefix"] == REDISTRIBUTE_PREFIX && p["candidates"][0]["weights"] == want
            })
        }
    };

    log("weighted: router-b 1 MB/s, router-c 3 MB/s, router-a maximum-paths 2 weighted");
    b.provision_flags(&lb(IP_B.s(), RID_B, 1_000_000)?).await?;
    c.provision_flags(&lb(IP_C.s(), RID_C, 3_000_000)?).await?;
    // An installed group, or the old one replaced in place when every
    // route moves (#1588): both log the weights.
    let cur = a.events.cursor();
    a.edit(weighted(true)).await?;
    a.wait_state("/v1/routes/rt1", 60, weights_are(serde_json::json!([1, 3])))
        .await?;
    let group = |name: &str| crate::events::RouteQ::keys(name, ["weights=[1, 3]".to_string()]);
    let (installed, replaced) = (
        group("installed-nexthop-group"),
        group("replaced-nexthop-group"),
    );
    a.events
        .next(cur, "a nexthop group weighted 1, 3", 30, |e| {
            installed.weight(e) > 0 || replaced.weight(e) > 0
        })
        .await?;
    let (code, out) = w.dock.exec("router-a", &["ip", "nexthop", "show"]).await?;
    if code != 0
        || !out
            .lines()
            .any(|l| l.contains(" group ") && l.contains(",3"))
    {
        bail!("router-a's kernel has no nexthop group weighted 3 ({code}): {out}");
    }

    log("router-c's bandwidth changes to 2 MB/s: the weights follow in place");
    let base_removed = a.count_route(removed);
    c.provision_flags(&lb(IP_C.s(), RID_C, 2_000_000)?).await?;
    a.wait_state("/v1/routes/rt1", 60, weights_are(serde_json::json!([1, 2])))
        .await?;
    a.assert_count_route(removed, base_removed)?;

    log("router-c withdraws: the weighted route shrinks to router-b alone");
    let base = a.count_route(one);
    c.provision_flags(withdrawn).await?;
    a.wait_n_route(one, base, 60).await?;
    a.assert_count_route(removed, base_removed)?;

    log("router-c back, then unweighted: equal cost");
    c.provision_flags(&lb(IP_C.s(), RID_C, 3_000_000)?).await?;
    a.wait_state("/v1/routes/rt1", 60, weights_are(serde_json::json!([1, 3])))
        .await?;
    a.edit(weighted(false)).await?;
    a.wait_state("/v1/routes/rt1", 60, weights_are(serde_json::json!([])))
        .await?;
    Ok(())
}

/// An import policy on router-b rejecting the redistributed prefix, then reverted.
pub async fn policy(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let before = b.count_ev(&learned_pat());
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    // Only the redistributed prefix is rejected: a marker route (below) still gets through.
    let file = policy_file(
        "reject-redistribute-prefix",
        // Neighbor context (`peer_as`) and an as-path regex, on a real
        // session: router-a's route arrives with the path [ASN_A] from ASN_A.
        &format!(
            "if this.bgp.peer_as == {ASN_A} and this.bgp.as_path.matches(\"^{ASN_A}$\") and this.bgp.med == 0 and this.bgp.first_as == {ASN_A} and this.bgp.neighbor_as == {ASN_A} and this.bgp.origin_as == {ASN_A} and this.bgp.as_path.path_length == 1 and this.bgp.next_hop in {SUBNET} and this.prefix in {REDISTRIBUTE_PREFIX}:\n    reject\nelse:\n    accept\n"
        ),
    )?;
    let applied = b.events.cursor();
    b.provision(&[
        "--policy-name",
        "reject-redistribute-prefix",
        "--policy-source-file",
        &file,
        "--import-policy",
        "reject-redistribute-prefix",
    ])
    .await?;
    // #629: an import-policy change is a route refresh, not a restart.
    b.wait_pat(applied, in_place_pat(IP_A.s(), "import"), 30)
        .await?;
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await?;

    let loc_a = a.count_route(&loc_rib_q());
    a.provision(&redistribute()).await?;
    a.wait_n_route(&loc_rib_q(), loc_a, 60).await?;
    log("a marker route behind router-a's prefix is learned, the prefix itself is rejected");
    let marker_q = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {} into adj-rib-in",
            marker_prefix(7)
        )],
    );
    let marker_base = b.count_ev(&marker_q);
    let marker = a.add_marker_static(7).await?;
    b.assert_absent_after_q(&marker_q, marker_base, &learned_pat(), before)
        .await?;
    a.provision(&["--remove-static-route", &marker]).await?;

    log("reverting router-b's import policy to the accept-all default");
    a.wait_refresh_burst(IP_B.s()).await?;
    let after = b.events.cursor();
    b.provision::<&str>(&[]).await?;
    b.wait_ev(after, &learned_pat(), 60).await?;
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await?;
    policy_in_place(w, &file).await?;
    soft_reconfig(w).await?;
    as_set_export_policy(w).await?;
    call_chain(w).await
}

/// #629: with `soft-reconfiguration-inbound` off, tightening then loosening a
/// live peer's import policy is a route refresh (the learned route leaves,
/// then returns), and router-a's export policy withdraws then re-announces the
/// prefix at router-b: no session on either side restarts.
async fn policy_in_place(w: &World, reject_file: &str) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    let gone =
        crate::events::RouteQ::keys("loc-rib-route-withdrawn", [REDISTRIBUTE_PREFIX.to_string()]);
    let import = [
        "--policy-name",
        "reject-redistribute-prefix",
        "--policy-source-file",
        reject_file,
        "--import-policy",
        "reject-redistribute-prefix",
    ];

    log("in place: tightening router-b's import policy withdraws the learned route");
    a.wait_refresh_burst(IP_B.s()).await?;
    let (applied, withdrawn) = (b.events.cursor(), b.count_route(&gone));
    b.provision(&import).await?;
    b.wait_pat(applied, in_place_pat(IP_A.s(), "import"), 30)
        .await?;
    b.wait_pat(applied, refresh_sent(), 30).await?;
    b.wait_n_route(&gone, withdrawn, 30).await?;

    log("in place: loosening it brings the route back from a new route refresh");
    a.wait_refresh_burst(IP_B.s()).await?;
    let cur = b.events.cursor();
    b.provision::<&str>(&[]).await?;
    b.wait_ev(cur, &learned_pat(), 30).await?;
    b.wait_pat(cur, refresh_sent(), 30).await?;
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await?;

    log("in place: router-a's export policy withdraws the prefix from router-b, accept-all re-announces it");
    let (applied, withdrawn) = (a.events.cursor(), b.count_route(&gone));
    let deny_file = policy_file("reject-export-all", "reject\n")?;
    let mut deny: Vec<&str> = redistribute();
    deny.extend([
        "--policy-name",
        "reject-export-all",
        "--policy-source-file",
        &deny_file,
        "--export-policy",
        "reject-export-all",
    ]);
    a.provision(&deny).await?;
    a.wait_pat(applied, in_place_pat(IP_B.s(), "export"), 30)
        .await?;
    b.wait_n_route(&gone, withdrawn, 30).await?;
    let (applied, learned_before) = (a.events.cursor(), b.count_route(&learned_pat()));
    a.provision(&redistribute()).await?;
    a.wait_pat(applied, in_place_pat(IP_B.s(), "export"), 30)
        .await?;
    b.wait_n_route(&learned_pat(), learned_before, 30).await?;
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await
}

/// #870: `call NAME` composes two stored policies. Router-b's import policy
/// calls a callee that rejects (route not learned), then one that accepts
/// (route learned); a call cycle is refused at commit.
async fn call_chain(w: &mut World) -> anyhow::Result<()> {
    let b = w.b()?;
    for (callee, verdict, entry) in [
        ("chain-filter-reject", "reject", "chain-entry-reject"),
        ("chain-filter-accept", "accept", "chain-entry-accept"),
    ] {
        log(format!("call chain: {entry} calls {callee} ({verdict})"));
        // Defined through a bare edit: it touches no peering config, so no
        // session restart lands after the baseline below.
        b.edit(|c| {
            c.policy_definitions.push(nos_proto::PolicyDefinition {
                name: callee.into(),
                source: format!("{verdict}\n"),
            });
            Ok(())
        })
        .await?;
        let entry_file = policy_file(
            entry,
            &format!("call {callee}\nset this.bgp.local_pref = 150\naccept\n"),
        )?;
        w.a()?.wait_refresh_burst(IP_B.s()).await?;
        let before = b.count_ev(&learned_pat());
        let applied = b.events.cursor();
        let eorr = pat("bgp-received-eorr", &[kv("peer", IP_A.s())]);
        let eorr_base = b.count_ev(&eorr);
        b.provision(&[
            "--policy-name",
            entry,
            "--policy-source-file",
            &entry_file,
            "--import-policy",
            entry,
        ])
        .await?;
        // #629: applied to the live session with a route refresh.
        b.wait_pat(applied, in_place_pat(IP_A.s(), "import"), 30)
            .await?;
        if verdict == "reject" {
            // The refresh re-sends the route before its EoRR.
            b.assert_absent_after_q(&eorr, eorr_base, &learned_pat(), before)
                .await?;
        } else {
            b.wait_ev(applied, &learned_pat(), 60).await?;
        }
    }

    log("call chain: a call cycle is refused at commit");
    let err = b
        .edit(|c| {
            for (name, other) in [("cycle-a", "cycle-b"), ("cycle-b", "cycle-a")] {
                c.policy_definitions.push(nos_proto::PolicyDefinition {
                    name: name.into(),
                    source: format!("call {other}\naccept\n"),
                });
            }
            Ok(())
        })
        .await
        .expect_err("a call cycle must be rejected");
    anyhow::ensure!(
        format!("{err:#}").contains("cycle"),
        "unexpected rejection: {err:#}"
    );

    log("call chain: restoring router-b's accept-all import policy");
    w.a()?.wait_refresh_burst(IP_B.s()).await?;
    let cur = b.events.cursor();
    b.provision::<&str>(&[]).await?;
    b.wait_ev(cur, &learned_pat(), 60).await
}

/// Turns router-b's `soft-reconfiguration-inbound` on or off through the
/// config tree (`nos-provision` only ever enables it).
async fn set_soft_reconfig(r: &Router, enabled: bool) -> anyhow::Result<()> {
    r.edit(|config| {
        BgpPeerGroupOp::SetSoftReconfigurationInbound {
            instance: "r1".into(),
            name: "pg1".into(),
            enabled,
        }
        .apply(config)
        .map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await
    .map(drop)
}

/// #859: soft reconfiguration inbound against a Route-Refresh-capable peer
/// (router-a). Enabling on the live session asks for a refresh instead of
/// restarting it; an import-policy change is then re-evaluated from the
/// retained routes (no new session, no new refresh); disabling frees them.
async fn soft_reconfig(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let flag = ["--soft-reconfiguration-inbound"];
    // #396: router-a drops ROUTE-REFRESH beyond a burst of 2 plus one per
    // 10 s, and `policy_in_place` just used the burst. Its quiet windows
    // used to space this refresh out; `assert_no_flap` does not (#1767).
    a.wait_refresh_burst(IP_B.s()).await?;
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    let enabled = b.events.cursor();
    log("soft reconfiguration: enabling on router-b's live session");
    b.provision(&flag).await?;
    b.wait_ms(
        enabled,
        "soft-reconfiguration-retention-enabled-route-refresh-requested",
        &[],
        30,
    )
    .await?;
    b.wait_pat(enabled, refresh_sent(), 30).await?;
    b.assert_no_flap(&flaps_b).await?;
    a.assert_no_flap(&flaps_a).await?;

    // #1442: the per-session detail of the summary, on both routers; the
    // pre-policy received count exists only where soft reconfiguration is on.
    log("summary detail: negotiated caps, local endpoint, advertised/received counts");
    wait_peer(b, IP_A.s(), "received >= 1 (soft-in)", 30, |p| {
        p["received_prefixes"]["ipv4"].as_u64() >= Some(1)
    })
    .await?;
    wait_peer(a, IP_B.s(), "advertised >= 1", 30, |p| {
        p["advertised_prefixes"]["ipv4"].as_u64() >= Some(1)
    })
    .await?;
    for (r, local, peer) in [(a, IP_A.s(), IP_B.s()), (b, IP_B.s(), IP_A.s())] {
        wait_peer(r, peer, "negotiated, local endpoint", 30, |p| {
            p["negotiated"]["four_octet_as"] == true
                && p["negotiated"]["route_refresh"] == true
                && p["local_address"] == local
                && p["local_port"].as_u64().is_some()
                && p["advertised_prefixes"]["ipv4"].is_u64()
        })
        .await?;
    }
    wait_peer(a, IP_B.s(), "no soft-reconfig: received unknown", 5, |p| {
        p["received_prefixes"].is_null()
    })
    .await?;

    log("tightening router-b's import policy: re-evaluated in place, route rejected");
    let file = policy_file(
        "reject-soft-reconfig",
        &format!(
            "if this.bgp.peer_as == {ASN_A} and this.bgp.as_path.matches(\"^{ASN_A}$\") and this.bgp.med == 0 and this.bgp.first_as == {ASN_A} and this.bgp.neighbor_as == {ASN_A} and this.bgp.origin_as == {ASN_A} and this.bgp.as_path.path_length == 1 and this.bgp.next_hop in {SUBNET}:\n    reject\nelse:\n    accept\n"
        ),
    )?;
    let reeval = |accepted: u32| {
        pat(
            "soft-reconfiguration-re-evaluated-import-policy",
            &[
                kv("peer", IP_A.s()),
                kv("family", "ipv4-unicast"),
                kv("accepted", &accepted.to_string()),
            ],
        )
    };
    let tightened = b.events.cursor();
    let mut tight = strings(&flag);
    tight.extend(strings(&[
        "--policy-name",
        "reject-soft-reconfig",
        "--policy-source-file",
        &file,
        "--import-policy",
        "reject-soft-reconfig",
    ]));
    b.provision(&tight).await?;
    b.wait_pat(tightened, reeval(0), 30).await?;
    b.assert_no_flap(&flaps_b).await?;

    log("loosening it again: the retained copy re-admits the route, no new refresh");
    let loosened = b.events.cursor();
    b.provision(&flag).await?;
    b.wait_ev(loosened, &learned_pat(), 30).await?;
    b.wait_pat(loosened, reeval(1), 30).await?;
    b.assert_no_flap(&flaps_b).await?;
    b.assert_no_pat(tightened, refresh_sent())?;

    log("`soft-in` re-evaluates locally and sends nothing");
    let body = b
        .rest_expect(
            Method::POST,
            &format!("/v1/bgp/r1/peer/{IP_A}/soft-in"),
            None,
            200,
        )
        .await?;
    anyhow::ensure!(
        body.contains("\"route_refresh\":\"none\"") && body.contains("ipv4-unicast"),
        "soft-in reply: {body}"
    );
    b.assert_no_pat(tightened, refresh_sent())?;

    log("disabling frees the retained routes without a restart");
    let disabled = b.events.cursor();
    set_soft_reconfig(b, false).await?;
    b.wait_ms(
        disabled,
        "soft-reconfiguration-retention-disabled-memory-freed",
        &[],
        30,
    )
    .await?;
    b.assert_no_flap(&flaps_b).await
}

/// #859 against FRR without Route Refresh (`router-f`, self-contained):
/// `dont-capability-negotiate` makes FRR send a capability-less OPEN, so
/// router-a cannot ask it to resend. With `soft-reconfiguration-inbound` the
/// route FRR announced is still retained when router-a's import policy
/// rejects it, and loosening the policy re-admits it locally, with no new
/// session and no refresh. Enabling the flag on a live no-refresh session is
/// the one case that must restart it, and so is an import-policy change
/// without the flag (#629: only a refresh could re-judge, and FRR has none).
pub async fn soft_reconfig_frr(w: &mut World) -> anyhow::Result<()> {
    let seed = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    let file = policy_file("reject-frr-prefix", "reject\n")?;
    let mut tight = seed.clone();
    tight.extend(strings(&[
        "--soft-reconfiguration-inbound",
        "--policy-name",
        "reject-frr-prefix",
        "--policy-source-file",
        &file,
        "--import-policy",
        "reject-frr-prefix",
    ]));
    w.start(A, Some(tight), &[]).await?;
    w.dock.container_remove("router-g").await;
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         router bgp {ASN_G}\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
         no bgp network import-check\n neighbor {IP_A} remote-as {ASN_A}\n \
         neighbor {IP_A} dont-capability-negotiate\n \
         address-family ipv4 unicast\n  network {FRR_BGP_PREFIX}\n exit-address-family\nexit\n"
    );
    let started = w.a()?.events.cursor();
    super::frr::frr_start(w, "router-f", NET, IP_G.s(), &["bgpd"], "", &conf).await?;
    let a = w.a()?;
    let learned_frr = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {FRR_BGP_PREFIX} into adj-rib-in"
        )],
    );
    let learned_base = w.a()?.count_route(&learned_frr);
    let reeval = |accepted: u32| {
        pat(
            "soft-reconfiguration-re-evaluated-import-policy",
            &[
                kv("peer", IP_G.s()),
                kv("family", "ipv4-unicast"),
                kv("accepted", &accepted.to_string()),
            ],
        )
    };

    a.established().await?;
    a.wait_ms(
        started,
        "route-refresh-capability",
        &[
            ("peer".to_string(), IP_G.to_string()),
            ("route_refresh".to_string(), "false".to_string()),
        ],
        90,
    )
    .await?;
    super::ospf::frr_until(w, &format!("show bgp neighbors {IP_A} json"), 60, |out| {
        // FRR's `routeRefresh` is "received" (ours reached it); it never
        // "advertised" one, which is what leaves router-a unable to ask.
        out.contains("\"bgpState\":\"Established\"")
            && out.contains("\"routeRefresh\":\"received\"")
            && !out.contains("\"routeRefresh\":\"advertised")
    })
    .await?;

    log("import policy rejects FRR's prefix: not learned, yet retained");
    // Retained before the policy runs: the UPDATE was processed.
    wait_peer(a, IP_G.s(), "received >= 1 (retained)", 60, |p| {
        p["received_prefixes"]["ipv4"].as_u64() >= Some(1)
    })
    .await?;
    a.assert_count_route(&learned_frr, learned_base)?;
    let body = a
        .rest_expect(
            Method::POST,
            &format!("/v1/bgp/r1/peer/{IP_G}/soft-in"),
            None,
            200,
        )
        .await?;
    anyhow::ensure!(
        body.contains("\"route_refresh\":\"none\"")
            && body.contains("\"retained\":1,\"accepted\":0"),
        "soft-in on a peer without route refresh: {body}"
    );

    log("loosening the policy re-admits it from the retained copy: same session, no refresh");
    let (flaps, loosened) = (a.bgp_flaps().await?, a.events.cursor());
    let mut loose = seed.clone();
    loose.push("--soft-reconfiguration-inbound".into());
    a.provision_flags(&loose).await?;
    a.wait_n_route(&learned_frr, learned_base, 30).await?;
    a.wait_pat(loosened, reeval(1), 30).await?;
    a.assert_no_flap(&flaps).await?;
    a.assert_no_pat(loosened, refresh_sent())?;

    log("disabling is in place; enabling on a peer without route refresh restarts the session");
    let disabled = a.events.cursor();
    set_soft_reconfig(a, false).await?;
    a.wait_ms(
        disabled,
        "soft-reconfiguration-retention-disabled-memory-freed",
        &[],
        30,
    )
    .await?;
    a.assert_no_flap(&flaps).await?;

    log("#629: without the flag an import-policy change needs a route refresh, which FRR cannot take: it restarts");
    let mut rejecting = seed.clone();
    rejecting.extend(strings(&[
        "--policy-name",
        "reject-frr-prefix",
        "--policy-source-file",
        &file,
        "--import-policy",
        "reject-frr-prefix",
    ]));
    let (in_place_from, est) = (a.events.cursor(), a.count_established());
    a.provision_flags(&rejecting).await?;
    a.wait_established_after(est, 90).await?;
    a.assert_no_pat(in_place_from, pat("policy-changed-in-place", &[]))?;
    let (est, seen) = (a.count_established(), a.count_route(&learned_frr));
    a.provision_flags(&seed).await?;
    a.wait_established_after(est, 90).await?;
    a.wait_n_route(&learned_frr, seen, 60).await?;
    let (est, seen) = (a.count_established(), a.count_route(&learned_frr));
    set_soft_reconfig(a, true).await?;
    a.wait_established_after(est, 90).await?;
    a.wait_n_route(&learned_frr, seen, 60).await
}

/// Router-a's aggregate flags with the named export policy.
fn flags<'a>(name: &'a str, file: &'a str) -> Vec<&'a str> {
    let mut f = redistribute();
    f.extend([
        "--aggregate-address",
        AGGREGATE_PREFIX,
        "--aggregate-as-set",
        "--policy-name",
        name,
        "--policy-source-file",
        file,
        "--export-policy",
        name,
    ]);
    f
}

/// #667: an export policy sees the AS_SET as `{ASN_B}`, not a flat `ASN_B`.
/// Router-a's `as-set` aggregate carries `AS_SET {ASN_B}`; router-b drops it
/// (own ASN in the path) only if router-a exported it, which is the signal.
async fn as_set_export_policy(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let looped = pat("dropping-update-as-path-contains-own-asn", &[]);
    log("as-set export policy: router-b gets a second /24, router-a aggregates with as-set");
    let learned_b = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {AGGREGATE_CONTRIBUTOR_B} into adj-rib-in"
        )],
    );
    let a_learned = a.count_route(&learned_b);
    b.provision(&[
        "--static-route",
        AGGREGATE_CONTRIBUTOR_B,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ])
    .await?;
    a.wait_n_route(&learned_b, a_learned, 30).await?;
    let (positive, negative) = (
        policy_file(
            "set-segment-match",
            &format!(
                "if this.bgp.as_path.matches(\"^\\{{{ASN_B}\\}}$\"):\n    accept\nelse:\n    reject\n"
            ),
        )?,
        policy_file(
            "set-flat-match",
            &format!("if this.prefix in {}:\n    accept\nif this.bgp.as_path.matches(\"^{ASN_B}$\"):\n    accept\nelse:\n    reject\n", marker_prefix(10)),
        )?,
    );

    log("export policy matching the segment form `{ASN_B}` lets the aggregate out");
    let cur = b.events.cursor();
    a.provision(&flags("set-segment-match", &positive)).await?;
    b.wait_pat(cur, &looped, 60).await?;

    log("export policy matching the flat form `ASN_B` must not match the set member");
    let applied = a.events.cursor();
    let loop_before = b.count_ev(&looped);
    // The marker static goes in the same commit: a provision of its own later would reset
    // the peer-group's export policy.
    let marker = marker_prefix(10);
    let marker_q = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!("learned route for {marker} into adj-rib-in")],
    );
    let marker_base = b.count_route(&marker_q);
    let mut with_marker = flags("set-flat-match", &negative);
    // One `--static-gateway` serves every `--static-route` (the flag is single).
    with_marker.extend(["--static-route", &marker]);
    a.provision(&with_marker).await?;
    // #629: the export policy is swapped in place and the aggregate withdrawn.
    a.wait_pat(applied, in_place_pat(IP_B.s(), "export"), 30)
        .await?;
    log("a marker route behind the swap reaches router-b, the aggregate does not");
    b.assert_absent_after_q(&marker_q, marker_base, &looped, loop_before)
        .await?;
    a.provision(&["--remove-static-route", &marker]).await?;

    log("restoring the baseline");
    a.provision(&redistribute()).await?;
    // #1063: no `redistribute()` for router-b, or it would keep originating
    // REDISTRIBUTE_PREFIX for the rest of the group.
    b.provision(&["--remove-static-route", AGGREGATE_CONTRIBUTOR_B])
        .await
}

/// A policy on router-a's own `redistribute` rule: filtering must happen at the
/// redistribution point, before router-a's own loc-rib.
pub async fn redistribute_policy(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let local_loc = |p: &str| {
        crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{p} "), "origin=Local".to_string()],
        )
    };
    let loc_local = local_loc(REDISTRIBUTE_PREFIX);
    let (before_a, before_b) = (a.count_route(&loc_local), b.count_route(&learned_pat()));
    let file = policy_file(
        "reject-at-redistribute",
        &format!("if this.prefix in {REDISTRIBUTE_PREFIX}:\n    reject\nelse:\n    accept\n"),
    )?;
    let mut flags = redistribute();
    flags.extend([
        "--policy-name",
        "reject-at-redistribute",
        "--policy-source-file",
        &file,
        "--redistribute-policy",
        "reject-at-redistribute",
    ]);
    a.provision(&flags).await?;
    log("a marker route passes the policy; the filtered prefix never comes before it");
    let marker = marker_prefix(8);
    let (marker_loc, marker_learned) = (
        local_loc(&marker),
        crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [format!("learned route for {marker} into adj-rib-in")],
        ),
    );
    let (loc_base, learned_base) = (a.count_route(&marker_loc), b.count_route(&marker_learned));
    a.add_marker_static(8).await?;
    a.assert_absent_after_q(&marker_loc, loc_base, &loc_local, before_a)
        .await?;
    b.assert_absent_after_q(&marker_learned, learned_base, &learned_pat(), before_b)
        .await?;
    a.provision(&["--remove-static-route", &marker]).await?;

    log("reverting router-a's redistribute rule to accept-all (no policy)");
    a.provision(&redistribute()).await?;
    a.wait_n_route(&loc_local, before_a, 60).await?;
    b.wait_n_route(&learned_pat(), before_b, 60).await
}

/// RFC 4271 §9.1.2 next-hop feasibility. Requires `ospf-spf` to have run:
/// router-b's loopback (`OSPF_SPF_LOOPBACK_ADDRESS`) exists but is out of OSPF
/// again, so router-a has no route to it. Router-b advertises `NHR_PREFIX` with
/// that loopback as NEXT_HOP (an export policy): router-a must see the
/// candidate and exclude it, then admit it once the loopback is back in OSPF
/// and its own SPF route makes the next hop resolvable — with no BGP event in
/// between, purely off the IGP poll. First checks that nos-ribd lists
/// router-a's own connected prefixes (its eth0 subnet and its ospf SVI's) as
/// `Connected` — what makes a directly-connected next hop resolvable at all.
/// Kernel side (#2071): `nos-ribd` resolves the loopback next hop through the
/// OSPF route (ECMP over eth0.0 and bd-ospf) and installs the prefix via
/// router-b's two on-link addresses as one nexthop group; a higher bd-ospf
/// cost moves it to eth0.0 by one group replace (no per-prefix replace); the
/// loopback leaving OSPF removes it from the kernel.
#[allow(clippy::too_many_lines, reason = "one feasibility story, step by step")]
pub async fn next_hop_reachability(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);

    for subnet in [SUBNET.s(), OSPF_BROADCAST_SUBNET] {
        a.wait_connected(subnet).await?;
    }

    let next_hop = OSPF_SPF_LOOPBACK_ADDRESS
        .split('/')
        .next()
        .unwrap_or_default();
    let file = policy_file(
        "next-hop-loopback",
        &format!("set this.bgp.next_hop = {next_hop}\naccept\n"),
    )?;
    // Two commits: the export policy alone first (applied in place),
    // then the prefix. In one commit, nos-ribd's redistribution push can
    // reach the old session before the restart and announce the prefix under
    // the previous policy, with router-b's own (resolvable) address (#159).
    let policy = vec![
        "--policy-name",
        "next-hop-loopback",
        "--policy-source-file",
        &file,
        "--export-policy",
        "next-hop-loopback",
    ];
    let mut advertise = policy.clone();
    advertise.extend([
        "--static-route",
        NHR_PREFIX,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ]);
    let mut with_ospf = advertise.clone();
    with_ospf.extend(["--ospf-loopback-profile", OSPF_PROFILE]);
    let mut withdraw = advertise.clone();
    withdraw.extend([
        "--redistribute-policy",
        "deny-all",
        "--clear-ospf-loopback-profile",
    ]);

    let excluded = pat(
        "candidate-excluded-next-hop-unresolvable",
        &[kv("prefix", NHR_PREFIX)],
    );
    let loc = crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{NHR_PREFIX} ")]);
    let via_loopback = crate::events::RouteQ::keys(
        "loc-rib-best-path-updated",
        [
            format!("{NHR_PREFIX} "),
            format!("next_hop=Some({next_hop})"),
        ],
    );
    let (loc0, via0, ex0) = (
        a.count_route(&loc),
        a.count_route(&via_loopback),
        a.events.cursor(),
    );
    let applied = b.events.cursor();
    b.provision(&policy).await?;
    // #629: a new export policy is applied in place; wait for it so the
    // prefix below is first advertised under it.
    b.wait_pat(applied, in_place_pat(IP_A.s(), "export"), 30)
        .await?;
    // Same policy: the first UPDATE already carries the loopback.
    b.provision(&advertise).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [format!("learned route for {NHR_PREFIX} into adj-rib-in")],
        ),
        0,
        60,
    )
    .await?;
    a.wait_pat(ex0, &excluded, 60).await?;
    log("router-a keeps the unfeasible route out of its loc-rib");
    a.assert_count_route(&loc, loc0)?;

    log("putting router-b's loopback back into ospf: the next hop becomes resolvable via spf");
    let route = crate::events::RouteQ::new(OSPF_SPF_LOOPBACK_ADDRESS, true).source("Ospf");
    let kernel = crate::events::RouteQ::new(NHR_PREFIX, true).source("Bgp");
    let (r0, k0) = (a.count_route(&route), a.count_route(&kernel));
    b.provision(&with_ospf).await?;
    a.wait_n_route(&route, r0, 60).await?;
    a.wait_n_route(&via_loopback, via0, 60).await?;

    // #2071: the loopback is no on-link gateway; the kernel route goes via
    // router-b's addresses on both OSPF links (the OSPF route's ECMP hops).
    let b_svi = OSPF_BROADCAST_ADDRESS_B
        .split('/')
        .next()
        .unwrap_or_default();
    log("router-a's kernel installs the prefix via router-b's on-link addresses");
    a.wait_n_route(&kernel, k0, 60).await?;
    nhr_kernel(w, &[IP_B.s(), b_svi, "nhid"], &[next_hop]).await?;
    // Traffic: a host of the prefix, behind a dummy in router-b's VRF.
    for cmd in [
        &["ip", "link", "add", NHR_PORT, "type", "dummy"][..],
        &["ip", "link", "set", NHR_PORT, "master", RLFA_VRF, "up"],
        &["ip", "addr", "add", NHR_HOST, "dev", NHR_PORT],
    ] {
        w.dock.in_netns(NETNS_HELPER_IMAGE, "router-b", cmd).await?;
    }
    super::ospf::ping_until_ok(w, NHR_HOST).await?;

    log("raising router-a's bd-ospf cost: one group replace moves the prefix to eth0.0");
    let per_prefix = crate::events::RouteQ::new(NHR_PREFIX, true).replaced(true);
    let replaced =
        crate::events::RouteQ::keys("replaced-nexthop-group", ["members=1 ".to_string()]);
    let (moved0, per0) = (a.count_route(&replaced), a.count_route(&per_prefix));
    a.provision(&nhr_bd_profile("ospf-nhr-cost", Some("10")))
        .await?;
    a.wait_n_route(&replaced, moved0, 60).await?;
    nhr_kernel(w, &[IP_B.s(), "nhid"], &[b_svi]).await?;
    super::ospf::ping_until_ok(w, NHR_HOST).await?;
    // An idle full reconcile (every 10 s) writes no group again.
    let (idle, settled) = (a.events.cursor(), a.count_route(&replaced));
    a.wait_pat(idle, pat("reconciling-kernel-routes", &[]), 30)
        .await?;
    a.assert_count_route(&replaced, settled)?;
    a.assert_count_route(&per_prefix, per0)?;
    log("restoring the bd-ospf profile: the prefix is back on both links");
    a.provision(&nhr_bd_profile(OSPF_PROFILE, None)).await?;
    nhr_kernel(w, &[IP_B.s(), b_svi, "nhid"], &[]).await?;

    log("taking router-b's loopback out of ospf: the kernel route goes, bgp excludes it");
    let (gone, ex1) = (
        crate::events::RouteQ::new(NHR_PREFIX, false),
        a.events.cursor(),
    );
    let gone0 = a.count_route(&gone);
    let mut unresolved = advertise.clone();
    unresolved.push("--clear-ospf-loopback-profile");
    b.provision(&unresolved).await?;
    a.wait_n_route(&gone, gone0, 60).await?;
    a.wait_pat(ex1, &excluded, 60).await?;
    nhr_kernel(w, &[], &[IP_B.s(), b_svi]).await?;
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-b",
            &["ip", "link", "del", NHR_PORT],
        )
        .await?;

    log("withdrawing the prefix");
    let withdrawn = crate::events::RouteQ::keys(
        "adj-rib-in-withdrew-path",
        [format!("withdrew path for {NHR_PREFIX} ")],
    );
    let w0 = a.count_route(&withdrawn);
    b.provision(&withdraw).await?;
    a.wait_n_route(&withdrawn, w0, 60).await?;

    log("#670: an unconditional IPv4 next-hop literal on an ipv6 group is rejected at commit");
    let err = a
        .edit(|c| {
            c.policy_definitions.push(nos_proto::PolicyDefinition {
                name: "v4-next-hop".into(),
                source: "set this.bgp.next_hop = 192.0.2.1\naccept\n".into(),
            });
            for g in c
                .bgp_instances
                .iter_mut()
                .flat_map(|i| i.peer_groups.iter_mut())
            {
                g.address_families
                    .push(nos_proto::AddressFamily::Ipv6Unicast);
                g.export_policy = Some("v4-next-hop".into());
            }
            Ok(())
        })
        .await
        .expect_err("commit must be rejected");
    anyhow::ensure!(
        format!("{err:#}").contains("IPv4"),
        "unexpected rejection: {err:#}"
    );

    // `ospf-lfa` puts the loopback back next and waits for a *new* install,
    // which never comes if the route is still up.
    a.wait_ospf_route_gone(OSPF_SPF_LOOPBACK_ADDRESS, 15).await
}

/// Router-a's bd-ospf SVI on OSPF profile `profile` (ensured, with `cost`).
fn nhr_bd_profile(profile: &str, cost: Option<&str>) -> Vec<String> {
    let mut f = strings(&[
        "--ospf-instance",
        OSPF_INSTANCE,
        "--ospf-router-id",
        OSPF_ROUTER_ID,
        "--ospf-area",
        OSPF_AREA,
        "--ospf-profile",
        profile,
    ]);
    if let Some(c) = cost {
        f.extend(strings(&["--ospf-profile-cost", c]));
    }
    f.extend(super::ospf::ospf_broadcast_profile(
        OSPF_BROADCAST_ADDRESS_A,
        profile,
    ));
    f
}

/// Polls router-a's kernel route to `NHR_PREFIX` until it holds every
/// `want` and none of `unwanted` (no `want`: the route may be absent).
async fn nhr_kernel(w: &World, want: &[&str], unwanted: &[&str]) -> anyhow::Result<()> {
    let table = RT1_KERNEL_TABLE.to_string();
    let last = std::cell::RefCell::new(String::new());
    crate::poll::until(
        60,
        &format!("router-a's kernel route to {NHR_PREFIX} with {want:?}, without {unwanted:?}"),
        || async {
            let out = w
                .dock
                .in_netns(
                    NETNS_HELPER_IMAGE,
                    "router-a",
                    &["ip", "route", "show", "table", &table, NHR_PREFIX],
                )
                .await?;
            let ok = want.iter().all(|x| out.contains(x))
                && !unwanted.iter().any(|x| out.contains(&format!("via {x} ")));
            *last.borrow_mut() = out;
            Ok(ok.then_some(()))
        },
    )
    .await
    .with_context(|| format!("last: {}", last.borrow()))
}

/// RFC 4271 §9.2.1.1 pacing: with `mrai 30` on router-a's peer-group, the first
/// advertisement of the prefix goes out at once, a withdrawal is never held,
/// and a re-advertisement seconds later is held until 30s after the first.
/// Flapped through router-a's redistribute policy, like `redistribute-policy`.
pub async fn mrai(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let withdrawn =
        crate::events::RouteQ::keys("loc-rib-route-withdrawn", [REDISTRIBUTE_PREFIX.to_string()]);
    let file = policy_file(
        "reject-for-mrai",
        &format!("if this.prefix in {REDISTRIBUTE_PREFIX}:\n    reject\nelse:\n    accept\n"),
    )?;
    let mut accept = redistribute();
    accept.extend(["--mrai", "30"]);
    let mut reject = accept.clone();
    reject.extend([
        "--policy-name",
        "reject-for-mrai",
        "--policy-source-file",
        &file,
        "--redistribute-policy",
        "reject-for-mrai",
    ]);

    // A new mrai restarts the session, so the first advertisement is a fresh one.
    let est = a.count_established();
    let learn = |e: &nos_proto::TelemetryEvent| {
        crate::events::milestone_matches(
            e,
            "bgp-adj-rib-in-learned",
            &[("prefix".to_string(), REDISTRIBUTE_PREFIX.to_string())],
        )
    };
    let first_cur = b.events.cursor();
    a.provision(&accept).await?;
    reestablished(a, est).await?;
    let first = b.events.next(first_cur, "first learn", 60, learn).await?;

    log("withdrawing the prefix: must reach router-b at once, not after the mrai");
    let withdrawn_before = b.count_route(&withdrawn);
    a.provision(&reject).await?;
    b.wait_n_route(&withdrawn, withdrawn_before, 10).await?;

    log("re-advertising the prefix: must be held back until the mrai elapses");
    let second_cur = b.events.cursor();
    a.provision(&accept).await?;
    let second = b.events.next(second_cur, "second learn", 90, learn).await?;
    // R3: held until the mrai after the first advertisement; RFC 4271 §10 jitters it
    // down to 0.75 x, and the first learn is seen a little after the advertisement.
    crate::events::gap(&first, &second).within(
        Duration::from_secs(30),
        crate::events::Band {
            jitter_lo: Duration::from_secs(8),
            jitter_hi: Duration::ZERO,
        },
    )
}

/// RFC 2439 flap damping: router-a damps what it receives from router-b
/// (half-life 20s, suppress 2000, reuse 750). Router-b flaps its redistributed
/// prefix three times (via its redistribute policy) -> router-a suppresses it,
/// so a fourth announcement reaches adj-rib-in but never loc-rib, until the
/// penalty decays below reuse and the route is released.
pub async fn damping(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let withdrawn =
        crate::events::RouteQ::keys("loc-rib-route-withdrawn", [REDISTRIBUTE_PREFIX.to_string()]);
    let file = policy_file(
        "reject-for-damping",
        &format!("if this.prefix in {REDISTRIBUTE_PREFIX}:\n    reject\nelse:\n    accept\n"),
    )?;
    let accept = redistribute();
    let mut reject = accept.clone();
    reject.extend([
        "--policy-name",
        "reject-for-damping",
        "--policy-source-file",
        &file,
        "--redistribute-policy",
        "reject-for-damping",
    ]);

    // Earlier phases leave router-a redistributing the same prefix, and its own
    // `Local` copy outranks router-b's in best-path: router-b's flaps would then
    // never reach router-a's Loc-RIB. Reject it at router-a's source for the phase.
    let mut a_damped = reject.clone();
    a_damped.extend([
        "--damping-half-life",
        "20",
        "--damping-reuse",
        "750",
        "--damping-suppress",
        "2000",
        "--damping-max-suppress",
        "40",
    ]);
    let (est, own_withdrawn) = (a.count_established(), a.count_route(&withdrawn));
    a.provision(&a_damped).await?;
    reestablished(a, est).await?;
    a.wait_n_route(&withdrawn, own_withdrawn, 30).await?;

    log("flapping router-b's prefix three times: router-a must suppress it");
    let suppressed = pat(
        "route-suppressed-by-flap-damping",
        &[kv("prefix", REDISTRIBUTE_PREFIX)],
    );
    let suppressed_cur = a.events.cursor();
    for _ in 0..3 {
        let learned_before = a.count_route(&learned_pat());
        b.provision(&accept).await?;
        a.wait_n_route(&learned_pat(), learned_before, 30).await?;
        let withdrawn_before = a.count_route(&withdrawn);
        b.provision(&reject).await?;
        a.wait_n_route(&withdrawn, withdrawn_before, 30).await?;
    }
    a.wait_pat(suppressed_cur, &suppressed, 30).await?;

    log("announcing it again: learned into adj-rib-in, but held out of loc-rib");
    let (learned_before, loc_before) = (a.count_route(&learned_pat()), a.count_route(&loc_rib_q()));
    b.provision(&accept).await?;
    a.wait_n_route(&learned_pat(), learned_before, 30).await?;
    // A marker route of router-b follows it on the same session: its loc-rib update would
    // come after the held prefix's, had the damping let it through.
    let marker = marker_prefix(9);
    let marker_loc =
        crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{marker} ")]);
    let marker_base = a.count_route(&marker_loc);
    b.add_marker_static(9).await?;
    a.assert_absent_after_q(&marker_loc, marker_base, &loc_rib_q(), loc_before)
        .await?;
    b.provision(&["--remove-static-route", &marker]).await?;

    log("waiting for the penalty to decay below reuse: the route must be released");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "route-released-from-flap-damping",
            [
                "route released from flap damping".to_string(),
                REDISTRIBUTE_PREFIX.to_string(),
            ],
        ),
        0,
        90,
    )
    .await?;
    a.wait_n_route(&loc_rib_q(), loc_before, 30).await?;

    log("removing damping from router-a's peer-group, redistributing its prefix again");
    let est = a.count_established();
    let mut a_restored = accept.clone();
    a_restored.push("--clear-damping");
    a.provision(&a_restored).await?;
    reestablished(a, est).await
}

/// RFC 4271 §9.2.2.2 aggregation on router-a over its own redistributed
/// `REDISTRIBUTE_PREFIX` and a static router-b redistributes for the phase
/// (router-b stops redistributing `REDISTRIBUTE_PREFIX` meanwhile, so the
/// only copy it has is router-a's): the aggregate with ATOMIC_AGGREGATE +
/// AGGREGATOR, then `as-set` (router-b sees its own ASN and drops the route
/// as a loop, which withdraws the earlier copy), then `summary-only` (router-b
/// loses router-a's /24), then removal. Restores router-b's state after.
pub async fn aggregate(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let learned_b = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {AGGREGATE_CONTRIBUTOR_B} into adj-rib-in"
        )],
    );
    let learned_agg = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {AGGREGATE_PREFIX} into adj-rib-in"
        )],
    );
    let a_flags = |extra: &[&'static str]| {
        let mut f = redistribute();
        f.extend(["--aggregate-address", AGGREGATE_PREFIX]);
        f.extend(extra);
        f
    };

    // `as-set-export-policy` and `communities` leave router-a's aggregate
    // configured (and, since #629 no longer resets sessions, possibly
    // active): start from none so the activation below is a new one.
    let mut clear = redistribute();
    clear.extend(["--remove-aggregate-address", AGGREGATE_PREFIX]);
    if let Err(e) = a.provision(&clear).await {
        log(format!("no leftover aggregate to clear: {e:#}"));
    }

    // #1763: router-b redistributes its own copy of the prefix (earlier phases
    // of the old fixed order left it so); a no-op when it already does.
    b.provision(&redistribute()).await?;

    log("router-b: redistribute a second /24, stop redistributing its own copy of router-a's");
    // Fresh: router-b's own copy may still be becoming its best path.
    let b_loc = b.count_route(&loc_rib_q());
    let a_learned = a.count_route(&learned_b);
    b.provision(&[
        "--static-route",
        AGGREGATE_CONTRIBUTOR_B,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
        "--remove-static-route",
        REDISTRIBUTE_PREFIX,
    ])
    .await?;
    a.wait_n_route(&learned_b, a_learned, 30).await?;
    b.wait_n_route(&loc_rib_q(), b_loc, 30).await?;

    log("router-a: aggregate-address, with ATOMIC_AGGREGATE and AGGREGATOR");
    // Both contributors are already in the Loc-RIB: the config change's seed
    // scan activates it with two at once.
    let activated = pat(
        "aggregate-changed",
        &[
            kv("aggregate", AGGREGATE_PREFIX),
            kv("contributors", "2"),
            kv("change", "activated"),
        ],
    );
    // Counted with the pattern waited on: other `learned` lines (an as-set
    // aggregate left from an earlier phase) must not inflate the baseline.
    let atomic = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [
            format!("learned route for {AGGREGATE_PREFIX} into adj-rib-in peer={IP_A} "),
            "atomic_aggregate=true".to_string(),
            format!("aggregator=Some(({ASN_A}, {RID_A}))"),
        ],
    );
    let (act, learned) = (a.events.cursor(), b.count_route(&atomic));
    a.provision(&a_flags(&[])).await?;
    a.wait_pat(act, &activated, 30).await?;
    // The re-announcement can wait out the MRAI (30 s, #629).
    b.wait_n_route(&atomic, learned, 60).await?;

    log("as-set: router-b sees its own ASN in the AS_SET and drops (withdraws) the aggregate");
    let a_set = crate::events::RouteQ::keys(
        "loc-rib-best-path-updated",
        [
            format!("{AGGREGATE_PREFIX} "),
            format!("origin=Local as_path=[{{{ASN_B}}}]"),
        ],
    );
    let looped = pat("dropping-update-as-path-contains-own-asn", &[]);
    let (set_before, loop_cur, wd_before) = (
        a.count_route(&a_set),
        b.events.cursor(),
        b.count_route(&loc_withdrawn_of(AGGREGATE_PREFIX)),
    );
    a.provision(&a_flags(&["--aggregate-as-set"])).await?;
    a.wait_n_route(&a_set, set_before, 30).await?;
    // #839: the re-announcement waits out the MRAI (30 s, #629) like above, so
    // 30 s here raced it: 60 (2x) with the same reason.
    b.wait_pat(loop_cur, &looped, 60).await?;
    b.wait_n_route(&loc_withdrawn_of(AGGREGATE_PREFIX), wd_before, 30)
        .await?;

    log("summary-only: router-b gets the aggregate back and loses the /24 under it");
    let (learned, wd_before) = (
        b.count_route(&learned_agg),
        b.count_route(&loc_withdrawn_of(REDISTRIBUTE_PREFIX)),
    );
    a.provision(&a_flags(&["--aggregate-summary-only"])).await?;
    b.wait_n_route(&learned_agg, learned, 30).await?;
    b.wait_n_route(&loc_withdrawn_of(REDISTRIBUTE_PREFIX), wd_before, 30)
        .await?;

    log("removing the aggregate: router-b loses it and learns the /24 again");
    let (wd_before, loc_before) = (
        b.count_route(&loc_withdrawn_of(AGGREGATE_PREFIX)),
        b.count_route(&loc_rib_q()),
    );
    let mut remove = redistribute();
    remove.extend(["--remove-aggregate-address", AGGREGATE_PREFIX]);
    a.provision(&remove).await?;
    b.wait_n_route(&loc_withdrawn_of(AGGREGATE_PREFIX), wd_before, 30)
        .await?;
    b.wait_n_route(&loc_rib_q(), loc_before, 30).await?;

    log("router-b: back to redistributing its own copy of the /24 alone");
    let gone = loc_withdrawn_of(AGGREGATE_CONTRIBUTOR_B);
    let gone_before = a.count_route(&gone);
    let mut restore = redistribute();
    restore.extend(["--remove-static-route", AGGREGATE_CONTRIBUTOR_B]);
    b.provision(&restore).await?;
    a.wait_n_route(&gone, gone_before, 30).await
}

/// RFC 4486 / RFC 9003 administrative shutdown: shutting router-a's peer-group,
/// then its one peer alone, must send router-b a Cease/Administrative Shutdown
/// carrying the operator's message, and keep the session down (router-b keeps
/// dialling, router-a refuses) until it is cleared; removing the peer from
/// router-a's config must send Cease/Peer De-configured.
pub async fn shutdown(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let sent = |subcode: u8| {
        pat(
            "sent-cease-notification",
            &[
                kv("peer", ""),
                kv("subcode", &subcode.to_string()),
                kv("hard_reset", "true"),
            ],
        )
    };
    // RFC 8538: graceful restart (on by default) exchanged N, so each Cease
    // goes out as a Hard Reset wrapping it (§5.1), logged with the inner one.
    let received = |subcode: u8, msg: &str| {
        pat(
            "received-notification",
            &[
                kv("code", "6"),
                kv("subcode", "9"),
                kv("hard_reset_code", "6"),
                kv("hard_reset_subcode", &subcode.to_string()),
                kv("shutdown_message", &format!("~{msg}")),
            ],
        )
    };
    let rejected = pat(
        "rejecting-inbound-tcp-connection-from-administratively-shut-peer",
        &[],
    );

    for (what, set, clear, msg) in [
        (
            "peer-group",
            "--shutdown-peer-group",
            "--unshutdown-peer-group",
            "group maintenance",
        ),
        (
            "peer",
            "--shutdown-peer",
            "--unshutdown-peer",
            "peer maintenance",
        ),
    ] {
        log(format!("shutting router-a's {what} with a message"));
        let (cur_a, dial_b) = (a.events.cursor(), b.events.cursor());
        a.provision(&[set, msg]).await?;
        a.wait_pat(cur_a, sent(2), 20).await?;
        b.wait_pat(dial_b, received(2, msg), 20).await?;
        // The session stays down: router-b keeps dialling, router-a refuses.
        a.wait_pat(cur_a, &rejected, 20).await?;
        b.quiet_over_dials(dial_b, 3, 60).await?;

        log(format!("clearing the {what} shutdown"));
        let (est_a, est_b) = (a.count_established(), b.count_established());
        a.provision(&[clear]).await?;
        reestablished(a, est_a).await?;
        reestablished(b, est_b).await?;
    }

    log("removing the peer from router-a's config: Cease / Peer De-configured");
    let recv_cur = b.events.cursor();
    let est_b = b.count_established();
    a.edit(|config| {
        for instance in &mut config.bgp_instances {
            instance.peers.clear();
        }
        Ok(())
    })
    .await?;
    b.wait_pat(recv_cur, received(3, ""), 20).await?;
    // The base flags upsert the peer again.
    a.provision::<&str>(&[]).await?;
    reestablished(b, est_b).await
}

/// RFC 7999 (#861): router-a tags two /32s with BLACKHOLE; router-b's
/// `blackhole` prefix-list covers only one, which `nos-ribd` installs as a
/// discard (`RTN_BLACKHOLE`) route. The other stays an ordinary route, and
/// dropping the config turns the discard back into a normal route.
/// (NO_EXPORT on the stored route is proven by the unit tests: the lab
/// has no third eBGP peer in this phase.)
pub async fn blackhole(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let discard = |p: &str| crate::events::RouteQ::new(p, true).discard(true);
    let (est_a, est_b) = (a.count_established(), b.count_established());
    let before = b.count_route(&discard(BLACKHOLE_COVERED));
    let before_other = b.count_route(&discard(BLACKHOLE_UNCOVERED));
    let ordinary_other = crate::events::RouteQ::new(BLACKHOLE_UNCOVERED, true).discard(false);
    let ordinary_other_base = b.count_route(&ordinary_other);
    let file = policy_file(
        "tag-blackhole",
        "this.bgp.communities.add(65535:666)\naccept\n",
    )?;
    a.provision(&[
        "--static-route",
        BLACKHOLE_COVERED,
        "--static-route",
        BLACKHOLE_UNCOVERED,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
        "--policy-name",
        "tag-blackhole",
        "--policy-source-file",
        &file,
        "--export-policy",
        "tag-blackhole",
    ])
    .await?;
    b.provision(&[
        "--blackhole-prefix-list",
        "bh",
        "--blackhole-prefix",
        BLACKHOLE_NET,
    ])
    .await?;
    reestablished(a, est_a).await?;
    reestablished(b, est_b).await?;

    log("router-b installs the covered /32 as a discard route");
    b.wait_n_route(&discard(BLACKHOLE_COVERED), before, 60)
        .await?;
    // The uncovered one is learned (as an ordinary route) but never a discard.
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [format!(
                "learned route for {BLACKHOLE_UNCOVERED} into adj-rib-in"
            )],
        ),
        0,
        60,
    )
    .await?;
    // nos-ribd installs it as an ordinary route: its decision is made.
    b.wait_n_route(&ordinary_other, ordinary_other_base, 60)
        .await?;
    b.assert_count_route(&discard(BLACKHOLE_UNCOVERED), before_other)?;
    // `show rib` over REST names it a BGP blackhole.
    let rib = b
        .rest_expect(Method::GET, "/v1/routes/rt1", None, 200)
        .await?;
    anyhow::ensure!(
        rib.contains("\"blackhole\":true"),
        "show rib does not report blackhole: {rib}"
    );

    log("router-b drops the blackhole config: the discard becomes an ordinary route");
    // The kernel slot flips from blackhole to the peer's gateway in place
    // (`replaced=true`), so the proof is the ordinary route, not a removal.
    let ordinary = crate::events::RouteQ::new(BLACKHOLE_COVERED, true)
        .gateway(&IP_A.to_string())
        .source("Bgp")
        .backup(false)
        .discard(false);
    let before_ordinary = b.count_route(&ordinary);
    b.provision(&["--clear-blackhole"]).await?;
    b.wait_n_route(&ordinary, before_ordinary, 60).await?;

    log("restoring the baseline");
    a.provision(&[
        "--remove-static-route",
        BLACKHOLE_COVERED,
        "--remove-static-route",
        BLACKHOLE_UNCOVERED,
    ])
    .await?;
    Ok(())
}

/// An export policy tagging the prefix with an RFC 1997 community that must
/// survive encoding, the real session, and decoding into router-b's loc-rib.
pub async fn communities(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let (est_a, est_b) = (a.count_established(), b.count_established());
    let (listener_a, listener_b) = (a.events.cursor(), b.events.cursor());
    // Taken before any restart: nos-ribd's restart-triggered resend can land
    // within ~100ms of nos-bgpd's listener coming back.
    let local_a = crate::events::RouteQ::keys(
        "loc-rib-best-path-updated",
        [
            format!("{REDISTRIBUTE_PREFIX} "),
            "origin=Local".to_string(),
        ],
    );
    let before_local_a = a.count_route(&local_a);

    let file = policy_file(
        "tag-redistribute-with-community",
        // The prepend lands behind router-a's own ASN (added on export).
        &format!(
            "this.bgp.communities.add({STRIP_AA}:7)\nthis.bgp.communities.add({COMMUNITY_AA}:{COMMUNITY_NN})\nthis.bgp.communities.remove_matching(\"^{STRIP_AA}:\")\nthis.bgp.communities.add(65535:65281)\nthis.bgp.as_path.prepend({PREPEND_ASN}, 2)\nset this.bgp.med = {MED}\naccept\n"
        ),
    )?;
    let mut flags = redistribute();
    flags.extend([
        "--policy-name",
        "tag-redistribute-with-community",
        "--policy-source-file",
        &file,
        "--export-policy",
        "tag-redistribute-with-community",
    ]);
    a.provision(&flags).await?;

    // Then restart both sides, so the policy is resolved from each fresh
    // process's own startup config fetch with no Established session left. A
    // policy change on its own restarts the session, and can lose RFC 4271
    // §6.8 collision resolution against an already-Established connection —
    // which leaves both sides Idle on a connect-retry timer. (Applying the
    // policy *after* the restart races the first session coming back up.)
    // nos-ribd is killed too: its push connection to nos-bgpd is write-only,
    // so it only notices a dead peer on its next write, and a fresh connection
    // is what triggers the full re-send.
    log("restarting both sides' nos-bgpd (and router-a's nos-ribd)");
    w.dock.kill_process("router-a", "nos-bgpd").await?;
    w.dock.kill_process("router-a", "nos-ribd").await?;
    w.dock.kill_process("router-b", "nos-bgpd").await?;
    a.wait_ms(listener_a, "bgp-listener-bound", &[], 60).await?;
    b.wait_ms(listener_b, "bgp-listener-bound", &[], 60).await?;

    a.wait_n_route(&local_a, before_local_a, 60).await?;
    reestablished(a, est_a).await?;
    // The ribd restart recreated the VRF: restd rebinds its listener within ~1 s (#1933).
    a.wait_rest(30).await?;
    reestablished(b, est_b).await?;
    // The tagged route can land a moment after the session is up.
    let loc_with = |needle: String| {
        crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{REDISTRIBUTE_PREFIX} "), needle],
        )
    };
    b.wait_n_route(
        &loc_with(format!(
            "communities=[{COMMUNITY_PACKED}, {NO_EXPORT_PACKED}]"
        )),
        0,
        60,
    )
    .await?;
    b.wait_n_route(
        &loc_with(format!("as_path=[{ASN_A}, {PREPEND_ASN}, {PREPEND_ASN}]")),
        0,
        60,
    )
    .await?;
    // An export-policy MED reaches an eBGP peer (RFC 4271 §5.1.4, #120).
    b.wait_n_route(&loc_with(format!("med=Some({MED})")), 0, 60)
        .await?;
    // `remove_matching("^<STRIP_AA>:")` stripped the other tag before encoding
    // (the wait above closes the bracket, so it is the only survivor).
    anyhow::ensure!(
        b.count_route(&loc_with(format!("re:communities=.*{STRIP_PACKED}"))) == 0,
        "router-b saw the community stripped by remove_matching"
    );

    // RFC 8326 (#860): `graceful-shutdown` on router-a tags what it advertises;
    // router-b demotes the tagged route to LOCAL_PREF 0, with no session
    // reset on either side; `graceful-shutdown-receive disable` on router-b
    // restores 100 once the Route Refresh re-sends the route.
    log("graceful-shutdown: router-a tags its export, router-b demotes it");
    let (gs_flaps_a, gs_flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    let tagged = |lp: u32| {
        crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [
                format!("learned route for {REDISTRIBUTE_PREFIX} into adj-rib-in"),
                format!("re:communities=\\[.*{GRACEFUL_SHUTDOWN_PACKED}.*\\] local_pref={lp}\\b"),
            ],
        )
    };
    let demoted_before = b.count_route(&tagged(0));
    let mut gs_flags = flags.clone();
    gs_flags.push("--graceful-shutdown");
    a.provision(&gs_flags).await?;
    b.wait_n_route(&tagged(0), demoted_before, 60).await?;
    let restored_before = b.count_route(&tagged(100));
    b.provision(&["--no-graceful-shutdown-receive"]).await?;
    b.wait_n_route(&tagged(100), restored_before, 60).await?;
    a.assert_no_flap(&gs_flaps_a).await?;
    b.assert_no_flap(&gs_flaps_b).await?;

    // RFC 1997 (#873): the route carries NO_EXPORT, so router-b (eBGP to
    // router-c) must not pass it on, while its own untagged prefix goes.
    log("router-c peers router-b: the NO_EXPORT route must not be re-advertised");
    let c_flags = strings(&[
        "--address",
        &format!("{IP_C}/24"),
        "--asn",
        &ASN_C.to_string(),
        "--router-id",
        RID_C,
        "--remote-as",
        &ASN_B.to_string(),
        "--peer",
        IP_B.s(),
    ]);
    w.start(C, Some(c_flags), &[]).await?;
    let b = w.b()?;
    let b_flags = strings(&[
        "--address",
        &format!("{IP_B}/24"),
        "--asn",
        &ASN_B.to_string(),
        "--router-id",
        RID_B,
        "--peer-group",
        "pg-c",
        "--remote-as",
        &ASN_C.to_string(),
        "--peer",
        IP_C.s(),
        "--static-route",
        CONTROL_PREFIX,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ]);
    let suppress_cur = b.events.cursor();
    b.provision_flags(&b_flags).await?;
    let c = w.c()?;
    c.established().await?;
    c.wait_n_route(
        &crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [format!(
                "learned route for {CONTROL_PREFIX} into adj-rib-in"
            )],
        ),
        0,
        60,
    )
    .await?;
    b.wait_pat(
        suppress_cur,
        pat(
            "advertisement-suppressed-by-well-known-community",
            &[kv("peer", ""), kv("prefix", REDISTRIBUTE_PREFIX)],
        ),
        60,
    )
    .await?;
    anyhow::ensure!(
        c.count_route(&learned_pat()) == 0,
        "router-c learned the NO_EXPORT route {REDISTRIBUTE_PREFIX}"
    );
    Ok(())
}

/// RFC 6793 against a real old speaker: ExaBGP with `asn4 disable` never sends
/// the four-octet AS capability, so router-a (ASN > 65535) must talk 2-byte
/// AS_PATH with AS_TRANS + AS4_PATH both ways.
///
/// Send: router-a redistributes a static route; its path is `[ASN_A4]`, which
/// ExaBGP must receive as AS_PATH `[23456]` plus AS4_PATH `[ASN_A4]`. Receive:
/// ExaBGP announces a route with AS_PATH `[65010 23456]` and an AS4_PATH
/// carrying `AS4_HIDDEN_ASN`; router-a's Loc-RIB must hold the merged path. The
/// same route carries ATOMIC_AGGREGATE and an AGGREGATOR/AS4_AGGREGATOR pair
/// (`AS4_AGGREGATOR_ASN`), which router-a must store merged (RFC 4271 §5.1.6,
/// RFC 6793 §4.2.3; re-advertisement is covered by unit tests).
pub async fn as4(w: &mut World) -> anyhow::Result<()> {
    let mut flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A4.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    flags.extend(redistribute().into_iter().map(str::to_string));
    w.start(A, Some(flags), &[]).await?;

    log("building/starting the 2-byte-AS ExaBGP speaker (router-g)");
    ensure_exabgp(w).await?;
    // AS4_PATH (type 17, optional transitive): one AS_SEQUENCE of one ASN.
    let as4_value = format!("0201{AS4_HIDDEN_ASN:08X}");
    // AGGREGATOR (type 7, 2-byte AS = AS_TRANS) + AS4_AGGREGATOR (type 18), and
    // ATOMIC_AGGREGATE (type 6, empty): router-a must merge the real ASN.
    let agg_value = format!("{AS_TRANS:04X}C0000209");
    let as4_agg_value = format!("{AS4_AGGREGATOR_ASN:08X}C0000209");
    let conf = format!(
        "process rx {{\n    run /bin/sh -c \"cat > /tmp/rx.json\";\n    encoder json;\n}}\n\
         neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {AS_TRANS};\n    capability {{ asn4 disable; }}\n    \
         family {{ ipv4 unicast; }}\n    \
         api {{ processes [ rx ]; receive {{ parsed; update; }} }}\n    \
         static {{\n        route {AS4_LEARNED_PREFIX} next-hop {IP_G} \
         as-path [ {ASN_G} {AS_TRANS} ] atomic-aggregate \
         attribute [ 0x11 0xc0 0x{as4_value} ] \
         attribute [ 0x07 0xc0 0x{agg_value} ] attribute [ 0x12 0xc0 0x{as4_agg_value} ];\n    }}\n}}\n"
    );
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;

    let a = w.a()?;
    a.established().await?;

    log("receive: ExaBGP's 2-byte AS_PATH + AS4_PATH must merge into the real path");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [
                format!("{AS4_LEARNED_PREFIX} "),
                format!("as_path=[{ASN_G}, {AS4_HIDDEN_ASN}]"),
            ],
        ),
        0,
        60,
    )
    .await?;

    log("receive: ATOMIC_AGGREGATE kept, AGGREGATOR merged with AS4_AGGREGATOR");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [
                format!("learned route for {AS4_LEARNED_PREFIX} into adj-rib-in"),
                "atomic_aggregate=true".to_string(),
                format!("aggregator=Some(({AS4_AGGREGATOR_ASN}, {AS4_AGGREGATOR_ID}))"),
            ],
        ),
        0,
        60,
    )
    .await?;

    // ExaBGP 5.0.13 parses both attributes (its debug log shows them) and then
    // crashes in its own AS4_PATH merge (`'ASPath' object has no attribute
    // 'as_seq'`), answering with a NOTIFICATION — so the session flaps and the
    // wire bytes, as decoded by an independent implementation's parser, are
    // what we assert on instead of an API dump.
    log("send: router-a's redistributed route must reach ExaBGP as AS_TRANS + AS4_PATH");
    let as_path_wire = format!("as-path .* payload 0201 {AS_TRANS:04X}");
    let as4_path_wire = format!(
        "as4-path .* payload 0201 {:04X} {:04X}",
        ASN_A4 >> 16,
        ASN_A4 & 0xFFFF
    );
    router_g_log_until(w, "ExaBGP parsing AS_TRANS + AS4_PATH", |out| {
        let seen = |pat: &str| out.lines().any(|l| bre(pat).is_match(l));
        Ok(seen(&as_path_wire) && seen(&as4_path_wire))
    })
    .await
}

/// RFC 7606: an UPDATE whose COMMUNITY has a 3-byte value (malformed) must be
/// treated as a withdraw, not reset the session. ExaBGP announces such a route
/// beside a good one; router-a (no redistribution, so nothing that crashes
/// ExaBGP's AS4 merge, see `as4`) must learn only the good one and stay up.
/// A third route with next hop 240.0.0.1 (RFC 4271 §6.3) must be withdrawn too.
/// A zero-length COMMUNITY is a withdraw (RFC 7606 §7.8); an AS4_PATH on a
/// four-octet session and an eBGP ORIGINATOR_ID are discarded and the route
/// stays (RFC 6793 §4.1, RFC 7606 §7.9). A truncated attribute (RFC 7606 §4)
/// is a unit test: ExaBGP always writes a consistent length.
pub async fn malformed_update(w: &mut World) -> anyhow::Result<()> {
    let flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    w.start(A, Some(flags), &[]).await?;
    ensure_exabgp(w).await?;
    let cur = w.a()?.events.cursor();
    let conf = format!(
        "neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {ASN_A};\n    family {{ ipv4 unicast; }}\n    \
         static {{\n        route {AS4_LEARNED_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ];\n        \
         route {AS4_BAD_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x08 0xc0 0x010203 ];\n        \
         route {BAD_NEXT_HOP_PREFIX} next-hop 240.0.0.1 as-path [ {ASN_G} ];\n        \
         route {AS4_FORGED_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x11 0xc0 0x02010000fde9 ];\n        \
         route {ORIGINATOR_EBGP_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x09 0x80 0x01010101 ];\n        \
         route {EMPTY_COMMUNITY_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x08 0xc0 0x ];\n    }}\n}}\n"
    );
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    a.established().await?;
    let established = a.count_established();
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{AS4_LEARNED_PREFIX} ")],
        ),
        0,
        60,
    )
    .await?;
    a.wait_pat(
        cur,
        pat("malformed-update-attributes-treated-as-withdraw", &[]),
        60,
    )
    .await?;
    a.wait_pat(
        cur,
        pat("treating-bgp-update-as-withdraw-invalid-next-hop", &[]),
        60,
    )
    .await?;
    anyhow::ensure!(
        a.count_route(&loc_rib_of(BAD_NEXT_HOP_PREFIX)) == 0,
        "router-a learned {BAD_NEXT_HOP_PREFIX} despite its class-E next hop"
    );
    anyhow::ensure!(
        a.count_route(&loc_rib_of(AS4_BAD_PREFIX)) == 0,
        "router-a learned {AS4_BAD_PREFIX} despite its malformed COMMUNITY"
    );
    log("RFC 6793 §4.1 / RFC 7606 §7.9: AS4_PATH and an eBGP ORIGINATOR_ID are discarded, the routes stay");
    // REST first: the route is listed, and no unknown attribute survives.
    for prefix in [AS4_FORGED_PREFIX, ORIGINATOR_EBGP_PREFIX] {
        let rt = crate::poll::until(30, &format!("router-a learning {prefix}"), || async {
            let json: serde_json::Value = serde_json::from_str(
                &a.rest_expect(Method::GET, "/v1/bgp/routes", None, 200)
                    .await?,
            )?;
            Ok(json
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|i| i["result"]["items"].as_array().into_iter().flatten())
                .find(|rt| rt["prefix"] == prefix)
                .cloned())
        })
        .await?;
        anyhow::ensure!(
            rt["unknown_attributes"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{prefix} kept an attribute it must discard: {rt}"
        );
    }
    anyhow::ensure!(
        a.count_ev(&pat("dropping-update-originator-id-is-own-router-id", &[])) == 0,
        "an eBGP ORIGINATOR_ID tripped the reflection loop check"
    );
    // ponytail: the withdraw log is not a per-route proof (one line can stand for
    // both bad routes), so the zero-length COMMUNITY is shown by its route's
    // absence only; the parser test is the positive proof.
    anyhow::ensure!(
        a.count_route(&loc_rib_of(EMPTY_COMMUNITY_PREFIX)) == 0,
        "router-a learned {EMPTY_COMMUNITY_PREFIX} despite its zero-length COMMUNITY"
    );
    anyhow::ensure!(
        a.count_established() == established,
        "the malformed UPDATE reset the session"
    );
    Ok(())
}

/// Every JSON object under `v` whose `route_type` is `ty`, rendered as text.
fn collect_route_type(v: &serde_json::Value, ty: u64, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(m) => {
            if m.get("route_type").and_then(serde_json::Value::as_u64) == Some(ty) {
                out.push(v.to_string());
            }
            m.values().for_each(|x| collect_route_type(x, ty, out));
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_route_type(x, ty, out)),
        _ => {}
    }
}

/// RFC 7313 §4 (#80): a scripted speaker (`borr.py`, router-g) sends a BoRR,
/// re-announces only one of its two prefixes and never sends the EoRR. With
/// `route-refresh-stale-time 5`, router-a purges the other one when the timer
/// expires, keeps the session, and a later complete BoRR/EoRR cancels it.
pub async fn route_refresh_stale(w: &mut World) -> anyhow::Result<()> {
    let flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--route-refresh-stale-time",
        "5",
        "--evpn",
    ]);
    w.start(A, Some(flags), &[]).await?;
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let script = include_str!("borr.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@IP_G@", IP_G.s())
        .replace("@ASN@", &ASN_G.to_string())
        .replace("@RID@", RID_G)
        .replace("@KEPT@", RR_STALE_KEPT)
        .replace("@PURGED@", RR_STALE_PURGED);
    let cur = w.a()?.events.cursor();
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/borr.py"],
            ("/etc", "borr.py", script.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    a.established().await?;
    let established = a.count_established();
    let expired = pat(
        "route-refresh-stale-timer-expired",
        &[kv("peer", IP_G.s()), kv("afi", "1")],
    );
    a.wait_n_route(
        &crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{RR_STALE_PURGED} ")]),
        0,
        60,
    )
    .await?;
    a.wait_pat(
        cur,
        pat("bgp-received-borr", &[kv("peer", &IP_G.to_string())]),
        60,
    )
    .await?;

    log("no EoRR: the stale timer purges the prefix the refresh left out");
    a.wait_pat(cur, &expired, 60).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "purged-stale-route",
            [format!(
                "bgp: purged stale route peer={IP_G} prefix={RR_STALE_PURGED}"
            )],
        ),
        0,
        60,
    )
    .await?;
    anyhow::ensure!(
        a.count_route(&crate::events::RouteQ::keys(
            "purged-stale-route",
            [
                "purged stale route".to_string(),
                format!("prefix={RR_STALE_KEPT}")
            ]
        )) == 0,
        "router-a purged {RR_STALE_KEPT}, which the refresh re-announced"
    );
    // The EVPN Type-3 with tag 2 was left out of the (25,70) refresh (#625).
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "evpn-route-withdrawn",
            [
                format!("evpn route withdrawn peer={IP_G} route_type=3 route="),
                ":[2]:".to_string(),
            ],
        ),
        0,
        60,
    )
    .await?;
    anyhow::ensure!(
        a.count_route(&crate::events::RouteQ::keys(
            "evpn-route-withdrawn",
            [
                format!("evpn route withdrawn peer={IP_G} route_type=3 route="),
                ":[1]:".to_string()
            ]
        )) == 0,
        "router-a purged the EVPN route the refresh re-announced"
    );
    anyhow::ensure!(
        a.count_established() == established,
        "the stale timer reset the session"
    );

    log("a complete refresh: EoRR cancels the timer");
    // The EoRR found the family's timer armed by its BoRR and cancelled it.
    a.wait_pat(
        cur,
        pat(
            "bgp-received-eorr",
            &[
                kv("peer", &IP_G.to_string()),
                kv("stale_timer_cancelled", "true"),
            ],
        ),
        60,
    )
    .await?;
    Ok(())
}

/// #622: a scripted speaker (`unneg.py`, router-g) negotiates IPv4 unicast
/// only, then announces SAFI 2 and AFI 2 NLRI and an IPv4 control prefix.
/// router-a ignores the first two with a warning, learns the control and keeps
/// the session.
pub async fn unnegotiated_family(w: &mut World) -> anyhow::Result<()> {
    let flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    w.start(A, Some(flags), &[]).await?;
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let script = include_str!("unneg.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@IP_G@", IP_G.s())
        .replace("@ASN@", &ASN_G.to_string())
        .replace("@RID@", RID_G)
        .replace("@MCAST@", UNNEG_MCAST)
        .replace("@V6@", UNNEG_V6)
        .replace("@CONTROL@", UNNEG_CONTROL)
        .replace("@MODE@", "classic")
        .replace("@V6_GOOD@", UNNEG_V6_GOOD)
        .replace("@V6_LATE@", UNNEG_V6_LATE)
        .replace("@CONTROL2@", UNNEG_CONTROL2);
    let cur = w.a()?.events.cursor();
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/unneg.py"],
            ("/etc", "unneg.py", script.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    a.established().await?;
    let established = a.count_established();
    // The control follows the ignored batches on the same session, so once it
    // is learned they have been processed.
    a.wait_n_route(
        &crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{UNNEG_CONTROL} ")]),
        0,
        60,
    )
    .await?;
    a.wait_pat(
        cur,
        pat(
            "update-family-not-negotiated-ignored",
            &[kv("peer", IP_G.s())],
        ),
        60,
    )
    .await?;
    for p in [UNNEG_MCAST, UNNEG_V6] {
        anyhow::ensure!(
            a.count_route(&loc_rib_of(p)) == 0,
            "router-a learned {p}, a family never negotiated"
        );
    }
    // #1858: the EVPN Type-2 (AFI 25) went in before the control, so it has
    // been processed too: nothing learned, nothing shown.
    anyhow::ensure!(
        a.count_route(&crate::events::RouteQ::keys(
            "evpn-route-learned",
            [format!("evpn route learned peer={IP_G}")]
        )) == 0,
        "router-a learned an EVPN route on a session without EVPN"
    );
    let body = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    anyhow::ensure!(
        !body.contains(IP_G.s()),
        "show bgp evpn lists a route from {IP_G}: {body}"
    );
    anyhow::ensure!(
        a.count_established() == established,
        "the ignored families reset the session"
    );
    unneg_disable(w).await
}

/// #2063 (RFC 7606 section 7.11, RFC 4760 section 7): the scripted speaker
/// negotiates IPv4 and IPv6, sends a good route of each, then one malformed
/// `MP_REACH_NLRI` (AFI 2): router-a switches IPv6 off for the session, the
/// IPv6 route goes, a later one is ignored, IPv4 keeps working and the
/// session stays up; the state is in REST; a `clear` starts the session
/// over with IPv6 on again.
async fn unneg_disable(w: &mut World) -> anyhow::Result<()> {
    log("a malformed MP_REACH of a negotiated family disables it, the session stays");
    w.dock.container_remove("router-g").await;
    w.a()?
        .edit(|c| {
            for g in c
                .bgp_instances
                .iter_mut()
                .flat_map(|i| i.peer_groups.iter_mut())
            {
                g.address_families
                    .push(nos_proto::AddressFamily::Ipv6Unicast);
            }
            Ok(())
        })
        .await?;
    let script = include_str!("unneg.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@IP_G@", IP_G.s())
        .replace("@ASN@", &ASN_G.to_string())
        .replace("@RID@", RID_G)
        .replace("@MCAST@", UNNEG_MCAST)
        .replace("@V6@", UNNEG_V6)
        .replace("@CONTROL@", UNNEG_CONTROL)
        .replace("@MODE@", "disable")
        .replace("@V6_GOOD@", UNNEG_V6_GOOD)
        .replace("@V6_LATE@", UNNEG_V6_LATE)
        .replace("@CONTROL2@", UNNEG_CONTROL2);
    let learned =
        |p: &str| crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{p} ")]);
    let a = w.a()?;
    let cur = a.events.cursor();
    // The first speaker already sent the control prefix once.
    let control_before = a.count_route(&learned(UNNEG_CONTROL));
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/unneg.py"],
            ("/etc", "unneg.py", script.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    a.established().await?;
    a.wait_n_route(&learned(UNNEG_V6_GOOD), 0, 60).await?;
    a.wait_n_route(&learned(UNNEG_CONTROL), control_before, 60)
        .await?;
    let est = a.count_established();
    a.wait_pat(
        cur,
        pat(
            "family-disabled-after-malformed-mp-attribute",
            &[kv("peer", IP_G.s()), kv("family", "ipv6")],
        ),
        60,
    )
    .await?;
    // Stays: IPv4 from the same UPDATE burst, and no reset.
    a.wait_n_route(&learned(UNNEG_CONTROL2), 0, 60).await?;
    let gone = crate::events::RouteQ::keys("loc-rib-route-withdrawn", [UNNEG_V6_GOOD.to_string()]);
    anyhow::ensure!(
        a.count_route(&gone) >= 1,
        "the IPv6 route of the disabled family stayed"
    );
    anyhow::ensure!(
        a.count_route(&learned(UNNEG_V6_LATE)) == 0,
        "a route of the disabled family was learned"
    );
    anyhow::ensure!(
        a.count_established() == est,
        "a malformed MP attribute reset the session"
    );
    wait_peer(a, IP_G.s(), "ipv6 disabled", 30, |p| {
        p["disabled_families"]
            .as_array()
            .is_some_and(|f| f.iter().any(|v| v == "ipv6"))
            && p["state"] == "Established"
    })
    .await?;

    log("a clear starts the session over: the speaker's IPv6 route is learned again");
    let (est, v6_before) = (
        a.count_established(),
        a.count_route(&learned(UNNEG_V6_GOOD)),
    );
    a.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_G}/clear"),
        None,
        200,
    )
    .await?;
    a.wait_established_after(est, 60).await?;
    a.wait_n_route(&learned(UNNEG_V6_GOOD), v6_before, 60)
        .await?;
    Ok(())
}

/// RFC 5065 confederation (#15): router-a (member AS `CONFED_ASN_A`) and
/// router-b (`CONFED_ASN_B`) form confederation `CONFED_ID` and peer as
/// confederation-external; ExaBGP (router-g) is outside it and peers router-a
/// with `peer-as CONFED_ID`, so the session coming up proves router-a's OPEN
/// carries the identifier. Then: ExaBGP's route reaches router-b behind an
/// AS_CONFED_SEQUENCE of router-a's member AS; router-b's redistributed route
/// reaches router-a the same way and ExaBGP with only the identifier
/// (asserted on ExaBGP's parser log, like `as4`); a path holding the
/// identifier is a loop; and a confed segment from ExaBGP is treat-as-withdraw
/// without resetting the session.
pub async fn confederation(w: &mut World) -> anyhow::Result<()> {
    let confed = |own: u32, peer: u32| {
        strings(&[
            "--confederation-id",
            &CONFED_ID.to_string(),
            "--confederation-peer",
            &peer.to_string(),
            "--asn",
            &own.to_string(),
        ])
    };
    let mut a_flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-b",
        "--remote-as",
        &CONFED_ASN_B.to_string(),
        "--peer",
        IP_B.s(),
    ]);
    a_flags.extend(confed(CONFED_ASN_A, CONFED_ASN_B));
    let mut b_flags = strings(&[
        "--address",
        &format!("{IP_B}/24"),
        "--router-id",
        RID_B,
        "--remote-as",
        &CONFED_ASN_A.to_string(),
        "--peer",
        IP_A.s(),
    ]);
    b_flags.extend(confed(CONFED_ASN_B, CONFED_ASN_A));
    b_flags.extend(strings(&redistribute()));
    w.start_many(vec![(A, Some(a_flags), &[]), (B, Some(b_flags), &[])])
        .await?;
    let mut g_flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-g",
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    g_flags.extend(confed(CONFED_ASN_A, CONFED_ASN_B));
    w.a()?.provision_flags(&g_flags).await?;

    ensure_exabgp(w).await?;
    // ExaBGP's config syntax has no way to write a confed segment (`{` opens
    // a block), so the bad route carries a raw AS_PATH: AS_CONFED_SEQUENCE
    // [65109] then AS_SEQUENCE [ASN_G].
    let bad_as_path = format!("0301{:08X}0201{ASN_G:08X}", 65109);
    let conf = format!(
        "neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {CONFED_ID};\n    family {{ ipv4 unicast; }}\n    \
         static {{\n        route {CONFED_LEARNED_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ];\n        \
         route {CONFED_LOOP_PREFIX} next-hop {IP_G} as-path [ {ASN_G} {CONFED_ID} ];\n        \
         route {CONFED_BAD_PREFIX} next-hop {IP_G} attribute [ 0x02 0x40 0x{bad_as_path} ];\n    }}\n}}\n"
    );
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;

    let (a, b) = (w.a()?, w.b()?);
    // start-ok: both routers were started by this phase: START is the phase start
    log("member ASes in OPEN between router-a and router-b, the identifier toward ExaBGP");
    b.wait_pat(
        crate::events::Cursor::START,
        pat(
            "bgp-session-established",
            &[
                kv("peer", &IP_A.to_string()),
                kv("remote_asn", &CONFED_ASN_A.to_string()),
            ],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "bgp-session-established",
            &[
                kv("peer", &IP_G.to_string()),
                kv("remote_asn", &ASN_G.to_string()),
            ],
        ),
        60,
    )
    .await?;
    let established = a.count_established();

    log("ExaBGP's route reaches router-b behind router-a's member AS, as a confed segment");
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [
                format!("{CONFED_LEARNED_PREFIX} "),
                format!("as_path=[({CONFED_ASN_A}), {ASN_G}]"),
                format!("next_hop=Some({IP_G})"),
            ],
        ),
        0,
        60,
    )
    .await?;
    log("router-b's route reaches router-a as a confed segment");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [
                format!("{REDISTRIBUTE_PREFIX} "),
                format!("as_path=[({CONFED_ASN_B})]"),
            ],
        ),
        0,
        60,
    )
    .await?;

    log("a path holding the confederation identifier is a loop");
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "dropping-update-as-path-contains-own-asn",
            &[
                kv("peer", IP_G.s()),
                kv("as_path", &format!("[{ASN_G}, {CONFED_ID}]")),
            ],
        ),
        60,
    )
    .await?;
    log("a confed segment from outside the confederation is treat-as-withdraw");
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "update-withdrawn-confederation-segments-outside",
            &[kv("peer", IP_G.s())],
        ),
        60,
    )
    .await?;
    for p in [CONFED_LOOP_PREFIX, CONFED_BAD_PREFIX] {
        anyhow::ensure!(a.count_route(&loc_rib_of(p)) == 0, "router-a installed {p}");
    }
    anyhow::ensure!(
        a.count_established() == established,
        "a confederation check reset a session"
    );

    log("ExaBGP sees router-b's route with only the identifier: AS_SEQUENCE [65100]");
    // `len 0x06`: one segment holding one ASN, nothing else.
    let identifier_only = format!(
        "as-path .* len 0x06 payload 0201 {:04X} {:04X}",
        CONFED_ID >> 16,
        CONFED_ID & 0xFFFF
    );
    router_g_log_until(w, "ExaBGP parsing AS_PATH [identifier]", |out| {
        let as_paths: Vec<&str> = out
            .lines()
            .filter(|l| bre("as-path .* payload").is_match(l))
            .collect();
        if !as_paths.iter().any(|l| bre(&identifier_only).is_match(l)) {
            return Ok(false);
        }
        // A member AS or a confed segment type would mean a leak.
        let leak = as_paths.iter().find(|l| {
            l.contains(&format!("{CONFED_ASN_A:04X}"))
                || l.contains(&format!("{CONFED_ASN_B:04X}"))
                || l.contains("payload 03")
                || l.contains("payload 04")
        });
        if let Some(l) = leak {
            bail!("router-a leaked the confederation to ExaBGP: {l}");
        }
        Ok(true)
    })
    .await
}

/// Vendor `local-as` (#166): router-a (`ASN_A`) presents `LOCAL_AS` to
/// ExaBGP (router-g), configured with `peer-as LOCAL_AS`, so the session
/// coming up proves the OPEN carries it. ExaBGP's route is stored as
/// `[LOCAL_AS, ASN_G]`, a path holding `LOCAL_AS` is a loop, and router-a's
/// redistributed route reaches ExaBGP as `[LOCAL_AS, ASN_A]` (ExaBGP's parser
/// log, like `as4`). Then `no-prepend` + `replace-as`: the route is stored as
/// `[ASN_G]` and ExaBGP sees `[LOCAL_AS]` alone, `ASN_A` nowhere.
pub async fn local_as(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a is started by this phase: START is the phase start
    let mut base = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--local-as",
        &LOCAL_AS.to_string(),
    ]);
    base.extend(strings(&redistribute()));
    let with = |extra: &[&str]| {
        let mut f = base.clone();
        f.extend(strings(extra));
        f
    };
    w.start(A, Some(base.clone()), &[]).await?;
    ensure_exabgp(w).await?;
    let conf = format!(
        "neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {LOCAL_AS};\n    family {{ ipv4 unicast; }}\n    \
         static {{\n        route {LOCAL_AS_LEARNED_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ];\n        \
         route {LOCAL_AS_LOOP_PREFIX} next-hop {IP_G} as-path [ {ASN_G} {LOCAL_AS} ];\n        \
         route {LOCAL_AS_FORGED_PREFIX} next-hop {IP_G} as-path [ {FORGED_FIRST_AS} ];\n    }}\n}}\n"
    );
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    let est = pat(
        "bgp-session-established",
        &[
            kv("peer", &IP_G.to_string()),
            kv("remote_asn", &ASN_G.to_string()),
        ],
    );
    log("ExaBGP expects peer-as LOCAL_AS: the session coming up proves the OPEN carries it");
    a.wait_pat(crate::events::Cursor::START, &est, 60).await?;

    log("inbound: LOCAL_AS is prepended to ExaBGP's path");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [
                format!("{LOCAL_AS_LEARNED_PREFIX} "),
                format!("as_path=[{LOCAL_AS}, {ASN_G}]"),
            ],
        ),
        0,
        60,
    )
    .await?;
    log("a path holding LOCAL_AS from this peer is a loop");
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "dropping-update-as-path-contains-own-asn",
            &[
                kv("peer", IP_G.s()),
                kv("as_path", &format!("[{ASN_G}, {LOCAL_AS}]")),
            ],
        ),
        60,
    )
    .await?;
    anyhow::ensure!(
        a.count_route(&loc_rib_of(LOCAL_AS_LOOP_PREFIX)) == 0,
        "router-a installed {LOCAL_AS_LOOP_PREFIX}"
    );

    log("first-AS check (#392): a path not starting with the peer's AS is treated as a withdraw");
    a.wait_pat(
        crate::events::Cursor::START,
        pat("update-withdrawn-first-as-forged", &[]),
        60,
    )
    .await?;
    anyhow::ensure!(
        a.count_route(&loc_rib_of(LOCAL_AS_FORGED_PREFIX)) == 0,
        "router-a installed {LOCAL_AS_FORGED_PREFIX}"
    );

    log("outbound: ExaBGP parses router-a's route as AS_SEQUENCE [LOCAL_AS, ASN_A]");
    let both = format!("as-path .* len 0x0a payload 0202 0000 {LOCAL_AS:04X} 0000 {ASN_A:04X}");
    exabgp_parsed(w, &both, 0, None).await?;

    log("no-prepend + replace-as: a new session, ExaBGP's path stored unchanged");
    let seen = w
        .dock
        .logs("router-g")
        .await?
        .lines()
        .collect::<Vec<_>>()
        .len();
    let est_cur = a.events.cursor();
    a.provision_flags(&with(&["--local-as-no-prepend", "--local-as-replace-as"]))
        .await?;
    a.wait_pat(est_cur, &est, 60).await?;
    let unchanged = crate::events::RouteQ::keys(
        "loc-rib-best-path-updated",
        [
            format!("{LOCAL_AS_LEARNED_PREFIX} "),
            format!("as_path=[{ASN_G}]"),
        ],
    );
    a.wait_n_route(&unchanged, 0, 30).await?;

    log("replace-as: ExaBGP parses [LOCAL_AS] alone, ASN_A nowhere");
    let only = format!("as-path .* len 0x06 payload 0201 0000 {LOCAL_AS:04X}");
    exabgp_parsed(w, &only, seen, Some(&format!("{ASN_A:04X}"))).await?;

    log("no-enforce-first-as: a new session accepts the forged route");
    let est_cur = a.events.cursor();
    a.provision_flags(&with(&[
        "--local-as-no-prepend",
        "--local-as-replace-as",
        "--no-enforce-first-as",
    ]))
    .await?;
    a.wait_pat(est_cur, &est, 60).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [
                format!("{LOCAL_AS_FORGED_PREFIX} "),
                format!("as_path=[{FORGED_FIRST_AS}]"),
            ],
        ),
        0,
        60,
    )
    .await
}

/// Waits for ExaBGP's parser log (router-g) to show a line matching `want`
/// among the lines after the first `skip`; with `leak`, fails if any
/// `as-path` line there contains it.
pub(crate) async fn exabgp_parsed(
    w: &World,
    want: &str,
    skip: usize,
    leak: Option<&str>,
) -> anyhow::Result<()> {
    router_g_log_until(w, &format!("ExaBGP parsing `{want}`"), |out| {
        let as_paths: Vec<&str> = out
            .lines()
            .skip(skip)
            .filter(|l| bre("as-path .* payload").is_match(l))
            .collect();
        if !as_paths.iter().any(|l| bre(want).is_match(l)) {
            return Ok(false);
        }
        if let Some(l) = leak.and_then(|x| as_paths.iter().find(|l| l.contains(x))) {
            bail!("router-a leaked an AS to ExaBGP: {l}");
        }
        Ok(true)
    })
    .await
}

/// RFC 7911 ADD-PATH (#13). Receive: router-a (`add-path receive`) peers
/// ExaBGP (router-g, `add-path send`), which announces `ADD_PATH_PREFIX` as
/// path 1 (MED 50) and path 2 (MED 10) through its API — a command file
/// `tail -F` feeds it, so a path can be withdrawn without restarting ExaBGP
/// (which would drop the session and every path with it). router-a keeps
/// both paths and picks path 2; withdrawing path 2 alone makes path 1 the
/// best path, and the prefix is never withdrawn. Send: `add_path_send`.
pub async fn add_path(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a is started by this phase: START is the phase start
    let flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--add-path",
        "receive",
    ]);
    w.start(A, Some(flags), &[]).await?;
    ensure_exabgp(w).await?;
    let conf = format!(
        "process cmd {{\n    run /bin/sh -c \"touch /tmp/exa.cmd; tail -F /tmp/exa.cmd\";\n    \
         encoder text;\n}}\n\
         neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {ASN_A};\n    family {{ ipv4 unicast; }}\n    \
         capability {{ add-path send; }}\n    api {{ processes [ cmd ]; }}\n}}\n"
    );
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;
    exabgp_api(w, &add_path_announce(1, ADD_PATH_MED_1)).await?;
    exabgp_api(w, &add_path_announce(2, ADD_PATH_MED_2)).await?;

    let a = w.a()?;
    a.established().await?;
    log("the capability is negotiated in router-a's receive direction");
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "add-path-negotiated",
            &[kv("peer", &IP_G.to_string()), kv("ipv4", "\"receive\"")],
        ),
        60,
    )
    .await?;
    log("both paths are kept, path 2 (lower MED) is the best path");
    for id in [1, 2] {
        a.wait_n_route(
            &crate::events::RouteQ::keys(
                "adj-rib-in-learned",
                [format!(
                    "learned route for {ADD_PATH_PREFIX} into adj-rib-in peer={IP_G} path_id={id}"
                )],
            ),
            0,
            60,
        )
        .await?;
    }
    let best = |med: u32| {
        crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{ADD_PATH_PREFIX} "), format!("med=Some({med})")],
        )
    };
    a.wait_n_route(&best(ADD_PATH_MED_2), 0, 60).await?;
    log("path 1's eBGP LOCAL_PREF 1000 is ignored (RFC 4271 §5.1.5, #601)");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{ADD_PATH_PREFIX} "), "local_pref=100".to_string()],
        ),
        0,
        60,
    )
    .await?;
    a.assert_count_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{ADD_PATH_PREFIX} "), "local_pref=1000".to_string()],
        ),
        0,
    )?;

    log("withdrawing path 2 alone: path 1 takes over, the prefix stays");
    let established = a.count_established();
    let withdrawn =
        crate::events::RouteQ::keys("loc-rib-route-withdrawn", [ADD_PATH_PREFIX.to_string()]);
    let back_to_1 = a.count_route(&best(ADD_PATH_MED_1));
    let withdrawn_base = a.count_route(&withdrawn);
    exabgp_api(
        w,
        &format!("withdraw route {ADD_PATH_PREFIX} next-hop {IP_G} path-information 2"),
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "adj-rib-in-withdrew-path",
            [format!(
                "withdrew path for {ADD_PATH_PREFIX} from adj-rib-in peer={IP_G} path_id=2"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(&best(ADD_PATH_MED_1), back_to_1, 30).await?;
    a.assert_count_route(&withdrawn, withdrawn_base)?;
    anyhow::ensure!(
        a.count_established() == established,
        "withdrawing one path reset the session"
    );
    add_path_send(w).await
}

/// ExaBGP's API line announcing `ADD_PATH_PREFIX` as path `id`.
fn add_path_announce(id: u32, med: u32) -> String {
    // Path 1 carries LOCAL_PREF 1000, which an eBGP peer must not get to use (#601).
    let lp = if id == 1 {
        "local-preference 1000 "
    } else {
        ""
    };
    format!(
        "announce route {ADD_PATH_PREFIX} next-hop {IP_G} med {med} {lp}community [ 65000:{id} ] \
         as-path [ {ASN_G} ] path-information {id}"
    )
}

/// RFC 7911 ADD-PATH send (#13), after `add_path`: ExaBGP's paths 2 and 3
/// join path 1, router-a ranks them 2, 3, 1 and sends router-b (`add-path
/// receive`) the best 2 (`add-path send`, `add-path-send-count 2`) — paths
/// told apart by community. Withdrawing path 2 makes path 1 take its id in
/// place (no withdrawal on router-b); withdrawing path 1 too leaves one path,
/// so router-b sees that id withdrawn and keeps the prefix.
async fn add_path_send(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-b is started by this phase: START is its phase start
    let a = w.a()?;
    let learned_3 = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {ADD_PATH_PREFIX} into adj-rib-in peer={IP_G} path_id=3"
        )],
    );
    exabgp_api(w, &add_path_announce(2, ADD_PATH_MED_2)).await?;
    exabgp_api(w, &add_path_announce(3, ADD_PATH_MED_3)).await?;
    a.wait_n_route(&learned_3, 0, 60).await?;

    let b_flags = strings(&[
        "--address",
        &format!("{IP_B}/24"),
        "--asn",
        &ASN_B.to_string(),
        "--router-id",
        RID_B,
        "--remote-as",
        &ASN_A.to_string(),
        "--peer",
        IP_A.s(),
        "--add-path",
        "receive",
    ]);
    w.start(B, Some(b_flags), &[]).await?;
    w.a()?
        .provision_flags(&strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-b",
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            IP_B.s(),
            "--add-path",
            "send",
            "--add-path-send-count",
            "2",
        ]))
        .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "add-path-negotiated",
            &[kv("peer", &IP_B.to_string()), kv("ipv4", "\"send\"")],
        ),
        60,
    )
    .await?;

    let learned = |id: u32, path: u32| {
        crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [
                format!(
                    "learned route for {ADD_PATH_PREFIX} into adj-rib-in peer={IP_A} path_id={id} "
                ),
                format!("communities=[{}]", add_path_community(path)),
            ],
        )
    };
    log("router-b gets router-a's best 2 of 3 paths: path 2 under id 1, path 3 under id 2");
    b.wait_n_route(&learned(1, 2), 0, 60).await?;
    b.wait_n_route(&learned(2, 3), 0, 60).await?;
    let any_learned = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!(
            "learned route for {ADD_PATH_PREFIX} into adj-rib-in peer={IP_A}"
        )],
    );
    let path_1 = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [
            format!("learned route for {ADD_PATH_PREFIX} "),
            format!("communities=[{}]", add_path_community(1)),
        ],
    );
    // #839: baselines taken here, not 0: earlier phases log the same prefix.
    let loc_gone =
        crate::events::RouteQ::keys("loc-rib-route-withdrawn", [ADD_PATH_PREFIX.to_string()]);
    let withdrew = |id: Option<u32>| {
        let mut needles = vec![format!(
            "withdrew path for {ADD_PATH_PREFIX} from adj-rib-in peer={IP_A}"
        )];
        needles.extend(id.map(|id| format!("path_id={id}")));
        crate::events::RouteQ::keys("adj-rib-in-withdrew-path", needles)
    };
    let (withdrew_any, withdrew_1, withdrew_2) =
        (withdrew(None), withdrew(Some(1)), withdrew(Some(2)));
    let (n_withdrew_1, n_withdrew_2, n_withdrew) = (
        b.count_route(&withdrew_1),
        b.count_route(&withdrew_2),
        b.count_route(&withdrew_any),
    );
    let (n_learned, n_path_1, n_loc_gone) = (
        b.count_route(&any_learned),
        b.count_route(&path_1),
        b.count_route(&loc_gone),
    );
    // The End-of-RIB follows router-a's initial updates.
    b.assert_absent_after_q(
        &pat(
            "received-end-of-rib",
            &[kv("peer", IP_A.s()), kv("family", "ipv4")],
        ),
        0,
        &any_learned,
        n_learned,
    )
    .await?;
    b.assert_count_route(&path_1, n_path_1)?;

    log("withdrawing path 2: path 1 takes id 1 in place, nothing withdrawn on router-b");
    let learned_1_1 = learned(1, 1);
    let base_1_1 = b.count_route(&learned_1_1);
    exabgp_api(
        w,
        &format!("withdraw route {ADD_PATH_PREFIX} next-hop {IP_G} path-information 2"),
    )
    .await?;
    b.wait_n_route(&learned_1_1, base_1_1, 60).await?;
    // A marker route of ExaBGP follows the withdrawal on the same sessions: a withdraw
    // that came with the in-place announce would be on router-b before it.
    let marker = marker_prefix(11);
    let marker_learned = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!("learned route for {marker} into adj-rib-in")],
    );
    let marker_base = b.count_route(&marker_learned);
    exabgp_api(
        w,
        &format!("announce route {marker} next-hop {IP_G} as-path [ {ASN_G} ]"),
    )
    .await?;
    b.assert_absent_after_q(&marker_learned, marker_base, &withdrew_any, n_withdrew)
        .await?;

    log("withdrawing path 1: one path left, router-b sees id 1 withdrawn and keeps the prefix");
    exabgp_api(
        w,
        &format!("withdraw route {ADD_PATH_PREFIX} next-hop {IP_G} path-information 1"),
    )
    .await?;
    b.wait_n_route(&withdrew_1, n_withdrew_1, 30).await?;
    b.assert_count_route(&loc_gone, n_loc_gone)?;
    b.assert_count_route(&withdrew_2, n_withdrew_2)?;
    Ok(())
}

/// Hands ExaBGP (router-g) one API command, through the command file its
/// `process cmd` follows.
async fn exabgp_api(w: &World, line: &str) -> anyhow::Result<()> {
    let (code, out) = w
        .dock
        .exec(
            "router-g",
            &["sh", "-c", &format!("echo '{line}' >> /tmp/exa.cmd")],
        )
        .await?;
    anyhow::ensure!(code == 0, "writing ExaBGP's command file: {out}");
    Ok(())
}

/// RFC 4486 §4 maximum-prefix (#79): ExaBGP (router-g) announces
/// `MAX_PREFIX_ROUTES` (3) IPv4 routes to router-a, whose peer-group allows
/// fewer. A trip closes the session with Cease subcode 1 and holds the peer
/// down until a REST clear or a shut/no-shut; raising the limit lets the
/// routes in; `warning-only` only logs; a restart interval retries by itself.
pub async fn maximum_prefix(w: &mut World) -> anyhow::Result<()> {
    let base = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    let with = |extra: &[&str]| {
        let mut f = base.clone();
        f.extend(strings(extra));
        f
    };
    w.start(A, Some(with(&["--maximum-prefix", "ipv4=2"])), &[])
        .await?;
    ensure_exabgp(w).await?;
    let routes = MAX_PREFIX_ROUTES
        .map(|p| format!("        route {p} next-hop {IP_G} as-path [ {ASN_G} ];\n"))
        .concat();
    let conf = format!(
        "neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {ASN_A};\n    family {{ ipv4 unicast; }}\n    \
         static {{\n{routes}    }}\n}}\n"
    );
    let cur = w.a()?.events.cursor();
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    let tripped = pat(
        "maximum-prefix-limit-exceeded",
        &[
            kv("family", "ipv4"),
            kv("count", "3"),
            kv("limit", "2"),
            kv("warning_only", "false"),
        ],
    );
    let cease1 = || pat("sent-cease-notification", &[kv("subcode", "1")]);
    let held_reject = pat(
        "rejecting-inbound-tcp-connection-from-peer-held-by-maximum-prefix-limit",
        &[],
    );
    let summary = || a.rest_expect(Method::GET, "/v1/bgp/summary", None, 200);

    log("limit 2: the third prefix trips it, and the peer stays down");
    a.wait_pat(cur, &tripped, 60).await?;
    a.wait_pat(cur, cease1(), 60).await?;
    // ExaBGP keeps dialling: the refused dial proves the hold, and no session came up before it.
    let held = a.events.cursor();
    a.events
        .none_before(
            held,
            "a dial refused by the maximum-prefix hold",
            60,
            |e| matches!(&e.kind, nos_proto::EventKind::BgpSession { to, .. } if to == "Established"),
            |e| crate::events::milestone_matches(e, &held_reject.0, &held_reject.1),
        )
        .await?;
    anyhow::ensure!(
        summary().await?.contains("\"max_prefix_held\":true")
            && summary().await?.contains("\"status\":\"MaxPrefix\""),
        "show bgp summary does not report the max-prefix hold"
    );

    log("a REST clear releases the hold; ExaBGP still sends 3, so it trips again");
    let (est_b, cleared) = (a.count_established(), a.events.cursor());
    a.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_G}/clear"),
        None,
        200,
    )
    .await?;
    a.wait_established_after(est_b, 30).await?;
    a.wait_pat(cleared, cease1(), 30).await?;

    log("a shutdown and un-shutdown releases it too");
    let (est_b, shut_cur) = (a.count_established(), a.events.cursor());
    let shut = pat(
        "rejecting-inbound-tcp-connection-from-administratively-shut-peer",
        &[],
    );
    a.provision_flags(&with(&["--shutdown-peer-group", ""]))
        .await?;
    // #839: back-to-back shut/no-shut can coalesce into "no change" in
    // nos-bgpd, leaving the maximum-prefix hold in place (a shut slot is a new
    // slot; an unchanged one keeps the hold). Wait until the shutdown took
    // effect (ExaBGP's retry is refused) before lifting it.
    a.wait_pat(shut_cur, &shut, 30).await?;
    a.provision_flags(&with(&["--unshutdown-peer-group"]))
        .await?;
    a.wait_established_after(est_b, 30).await?;
    a.wait_pat(shut_cur, cease1(), 30).await?;

    log("limit 5: all three routes are learned, no cease");
    let (est_b, limit5) = (a.count_established(), a.events.cursor());
    a.provision_flags(&with(&["--maximum-prefix", "ipv4=5"]))
        .await?;
    a.wait_established_after(est_b, 30).await?;
    crate::poll::until(
        30,
        "the 3 accepted prefixes in show bgp summary",
        || async {
            Ok(summary()
                .await?
                .contains("\"accepted_prefixes\":{\"ipv4\":3,\"ipv6\":0,\"evpn\":0}")
                .then_some(()))
        },
    )
    .await?;
    a.assert_no_pat(limit5, cease1())?;

    log("limit 2 warning-only: a warning, the session stays up");
    let (est_b, warn_cur) = (a.count_established(), a.events.cursor());
    let warned = pat(
        "maximum-prefix-limit-exceeded",
        &[
            kv("count", "3"),
            kv("limit", "2"),
            kv("warning_only", "true"),
        ],
    );
    a.provision_flags(&with(&[
        "--maximum-prefix",
        "ipv4=2",
        "--maximum-prefix-warning-only",
    ]))
    .await?;
    a.wait_established_after(est_b, 30).await?;
    a.wait_pat(warn_cur, &warned, 30).await?;
    let est_now = a.count_established();
    a.assert_no_pat(warn_cur, cease1())?;
    anyhow::ensure!(
        a.count_established() == est_now,
        "warning-only reset the session"
    );

    log("limit 2 restart-interval 5: it trips and retries by itself");
    let retry_cur = a.events.cursor();
    a.provision_flags(&with(&[
        "--maximum-prefix",
        "ipv4=2",
        "--maximum-prefix-restart-interval",
        "5",
    ]))
    .await?;
    a.wait_n_pat(retry_cur, cease1(), 2, 40).await?;

    log("#501: an eBGP group without a limit commits with a warning, with one it does not");
    let body = a
        .provision_flags_body(&with(&["--clear-maximum-prefix", "ipv4"]))
        .await?;
    let json: serde_json::Value = serde_json::from_str(&body)?;
    anyhow::ensure!(
        json["warnings"].as_array().is_some_and(|w| w.len() == 1
            && w[0]
                .as_str()
                .is_some_and(|m| m.contains("'r1'") && m.contains("no maximum-prefix for ipv4"))),
        "commit without a limit did not warn once: {body}"
    );
    let body = a
        .provision_flags_body(&with(&["--maximum-prefix", "ipv4=5"]))
        .await?;
    let json: serde_json::Value = serde_json::from_str(&body)?;
    anyhow::ensure!(
        json["warnings"].as_array().is_some_and(Vec::is_empty),
        "commit with a limit still warned: {body}"
    );

    log("#396: limit 0 is explicitly uncapped: no warning, all routes in, no cease");
    let (est_b, uncapped) = (a.count_established(), a.events.cursor());
    let learned: Vec<_> = MAX_PREFIX_ROUTES
        .iter()
        .map(|p| {
            let q = crate::events::RouteQ::keys(
                "adj-rib-in-learned",
                [format!("learned route for {p} into adj-rib-in")],
            );
            (a.count_route(&q), q)
        })
        .collect();
    let body = a
        .provision_flags_body(&with(&["--maximum-prefix", "ipv4=0"]))
        .await?;
    let json: serde_json::Value = serde_json::from_str(&body)?;
    anyhow::ensure!(
        json["warnings"].as_array().is_some_and(Vec::is_empty),
        "commit with limit 0 warned: {body}"
    );
    a.wait_established_after(est_b, 30).await?;
    // Uncapped: every route is learned, and a trip would have come with the third.
    for (base, q) in &learned {
        a.wait_n_route(q, *base, 30).await?;
    }
    a.assert_no_pat(uncapped, cease1())?;
    Ok(())
}

/// StayRTR's VRP file (`-cache`): one VRP for `REDISTRIBUTE_PREFIX`, and
/// one making ExaBGP's `RPKI_INVALID_PREFIX` invalid.
fn rpki_vrps(asn: u32) -> String {
    format!(
        "{{\"roas\":[{{\"prefix\":\"{REDISTRIBUTE_PREFIX}\",\"maxLength\":24,\"asn\":\"AS{asn}\"}},\
         {{\"prefix\":\"{RPKI_INVALID_PREFIX}\",\"maxLength\":24,\"asn\":\"AS{RPKI_WRONG_ASN}\"}}]}}\n"
    )
}

/// The ExaBGP image every ExaBGP phase runs as `router-g`, with its parser's
/// debug log on stdout.
pub(crate) async fn ensure_exabgp(w: &World) -> anyhow::Result<()> {
    w.dock
        .ensure_image(
            EXABGP_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENV exabgp_daemon_daemonize=false exabgp_log_destination=stdout \\\n    \
                 exabgp_log_level=DEBUG exabgp_log_all=true\n"
            ),
        )
        .await
}

/// #500: polls `GET /v1/bgp/routes` until `prefix` is listed with
/// `validation_state` `want` (`Valid`/`Invalid`/`NotFound`) and, with `best`,
/// the best-path flag.
async fn expect_route_state(
    r: &Router,
    prefix: &str,
    want: &str,
    best: bool,
) -> anyhow::Result<()> {
    let last = std::cell::RefCell::new(String::new());
    let what = format!(
        "{}: GET /v1/bgp/routes listing {prefix} as {want} (best={best})",
        r.name()
    );
    let seen = crate::poll::until(30, &what, || async {
        let body = r
            .rest_expect(Method::GET, "/v1/bgp/routes", None, 200)
            .await?;
        let json: serde_json::Value = serde_json::from_str(&body)?;
        let hit = json.as_array().into_iter().flatten().any(|inst| {
            inst["result"]["items"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|rt| {
                    rt["prefix"] == prefix
                        && rt["validation_state"] == want
                        && (!best || rt["best"] == true)
                })
        });
        *last.borrow_mut() = body;
        Ok(hit.then_some(()))
    })
    .await;
    seen.with_context(|| format!("{what}: {}", last.borrow()))
}

/// RFC 6811 origin validation fed over RFC 8210 by a real cache (StayRTR,
/// self-contained): router-a validates router-b's redistributed prefix and
/// its import policy rejects `rpki.invalid`.
///
/// - router-a's preferred cache doesn't answer; it fails over to StayRTR;
/// - the VRP set authorizes another AS: the prefix is invalid, not learned;
/// - the VRP file changes: StayRTR's Serial Notify brings the new set, router-a
///   asks router-b for a route refresh and learns it as valid — no session reset;
/// - RFC 8097 (#162): router-c, an iBGP peer of router-a with no cache, takes
///   each route's state from router-a's `announce-rpki-state` community
///   (valid, invalid, not-found); ExaBGP (eBGP, `router-g`) gets no
///   non-transitive extended community, and its own RFC 8097 tag is ignored;
/// - `GET /v1/bgp/routes` (#500) shows the state: valid on router-a after the
///   serial update, invalid on router-c (RFC 8097; router-a's reject-invalid
///   policy never stores the invalid route), not-found after the expiry;
/// - StayRTR goes away: after its 10s expire interval the VRPs are dropped and
///   the prefix is not-found (still accepted).
pub async fn rpki(w: &mut World) -> anyhow::Result<()> {
    // start-ok: every router of this phase is started by it: START is the phase start
    w.dock.ensure_pulled(STAYRTR_IMAGE).await?;
    w.ensure_network().await?;
    w.dock
        .start_plain(
            RPKI_CACHE,
            STAYRTR_IMAGE,
            NET,
            IP_RPKI.s(),
            &[
                "-cache",
                "/vrps.json",
                "-checktime=false",
                "-refresh",
                "2",
                // Refresh well inside the 10s expire, or a healthy session's
                // VRPs would expire between two serial queries.
                "-rtr.refresh",
                "4",
                "-rtr.retry",
                "2",
                "-rtr.expire",
                "10",
                "-bind",
                ":323",
            ],
            ("/", "vrps.json", rpki_vrps(RPKI_WRONG_ASN).as_bytes()),
        )
        .await?;
    let policy = policy_file(
        "rpki-reject-invalid",
        "if this.bgp.validation_state == rpki.invalid:\n    reject\naccept\n",
    )?;
    let mut a_flags = A.base_flags();
    a_flags.extend(strings(&[
        "--policy-name",
        "rpki-reject-invalid",
        "--policy-source-file",
        &policy,
        "--import-policy",
        "rpki-reject-invalid",
        "--rpki-cache",
        &format!("{IP_RPKI_DEAD}:323"),
        "--rpki-cache",
        &format!("{IP_RPKI}:323"),
    ]));
    let mut b_flags = B.base_flags();
    b_flags.extend(strings(&redistribute()));
    // RFC 8097: router-c is an iBGP peer with no cache of its own; ExaBGP is
    // an eBGP peer whose export policy carries one non-transitive (the RFC
    // 8097 type) and one transitive (a route target) extended community.
    let ibgp = |ip: &str, rid: &str, peer: &str| {
        strings(&[
            "--address",
            &format!("{ip}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            rid,
            "--remote-as",
            &ASN_A.to_string(),
            "--peer",
            peer,
            "--announce-rpki-state",
        ])
    };
    w.start_many(vec![
        (A, Some(a_flags), &[]),
        (B, Some(b_flags), &[]),
        (C, Some(ibgp(IP_C.s(), RID_C, IP_A.s())), &[]),
    ])
    .await?;
    let mut pg_c = ibgp(IP_A.s(), RID_A, IP_C.s());
    pg_c.extend(strings(&["--peer-group", "pg-c"]));
    w.a()?.provision_flags(&pg_c).await?;
    let tag_out = policy_file(
        "rpki-tag-out",
        "this.bgp.extended_communities.add(67:0:0)\n\
         this.bgp.extended_communities.add(0:2:279172874340)\naccept\n",
    )?;
    w.a()?
        .provision_flags(&strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-g",
            "--remote-as",
            &ASN_G.to_string(),
            "--peer",
            IP_G.s(),
            "--policy-name",
            "rpki-tag-out",
            "--policy-source-file",
            &tag_out,
            "--export-policy",
            "rpki-tag-out",
        ]))
        .await?;
    ensure_exabgp(w).await?;
    let conf = format!(
        "process rx {{\n    run /bin/sh -c \"cat > /tmp/rx.json\";\n    encoder json;\n}}\n\
         neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {ASN_A};\n    family {{ ipv4 unicast; }}\n    \
         api {{ processes [ rx ]; receive {{ parsed; update; }} }}\n    \
         static {{\n        route {RPKI_INVALID_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ];\n        \
         route {RPKI_TAGGED_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x10 0xc0 0x4300000000000002 ];\n    }}\n}}\n"
    );
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let cache = format!("cache={IP_RPKI}:323");

    log("the preferred cache never answers: router-a fails over to StayRTR");
    a.wait_ms(
        crate::events::Cursor::START,
        "rpki-cache-unreachable",
        &[("cache".to_string(), format!("{IP_RPKI_DEAD}:323"))],
        90,
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "rpki-cache-connected",
        &[
            crate::events::split_kv(&cache),
            ("version".to_string(), "1".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "rpki-end-of-data",
        &[
            crate::events::split_kv(&cache),
            ("vrps".to_string(), "2".to_string()),
        ],
        90,
    )
    .await?;
    a.established().await?;
    let summary = a
        .rest_expect(Method::GET, "/v1/bgp/rpki", None, 200)
        .await?;
    anyhow::ensure!(
        summary.contains(&format!(
            "\"address\":\"{IP_RPKI}\",\"port\":323,\"preference\":1,\"state\":\"Established\",\"active\":true,\"version\":1"
        )) && summary.contains("\"vrp_count\":2"),
        "GET /v1/bgp/rpki does not show the StayRTR session in use: {summary}"
    );

    log(format!(
        "VRPs authorize AS{RPKI_WRONG_ASN}: router-b's prefix is invalid and rejected"
    ));
    b.wait_n_route(&loc_rib_q(), 0, 60).await?;
    // It can reach router-a before the first End of Data (then it is
    // not-found, accepted, and only dropped by the route refresh that follows
    // the VRP change): wait until rt1 no longer holds it from BGP.
    crate::poll::until(30, "router-a dropping the invalid route", || async {
        Ok((!a.rt1_has(REDISTRIBUTE_PREFIX, "Bgp").await?).then_some(()))
    })
    .await?;
    // A marker route of router-b (not covered by a VRP, so accepted) follows on the same
    // session: a late re-learn of the invalid route would come before it.
    let marker = marker_prefix(12);
    let marker_q = crate::events::RouteQ::keys(
        "adj-rib-in-learned",
        [format!("learned route for {marker} into adj-rib-in")],
    );
    let (learned_before, marker_base) = (a.count_route(&learned_pat()), a.count_route(&marker_q));
    b.add_marker_static(12).await?;
    a.assert_absent_after_q(&marker_q, marker_base, &learned_pat(), learned_before)
        .await?;
    b.provision(&["--remove-static-route", &marker]).await?;

    log(format!(
        "the VRP file now authorizes AS{ASN_B}: serial update, route refresh, learned as valid"
    ));
    // From here on the session must never reset (the start-up one may have
    // flapped once already: that is router-b provisioning, not RPKI).
    c.established().await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat("bgp-session-established", &[kv("peer", &IP_G.to_string())]),
        60,
    )
    .await?;
    a.established().await?;
    let sessions = a.count_established();
    let learned_as = |prefix: &str, state: &str| {
        crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [
                format!("learned route for {prefix} into adj-rib-in"),
                format!("validation_state={state}"),
            ],
        )
    };
    let valid = learned_as(REDISTRIBUTE_PREFIX, "Valid");
    let (valid_before, upload_cur) = (a.count_route(&valid), a.events.cursor());
    w.dock
        .upload(RPKI_CACHE, "/", "vrps.json", rpki_vrps(ASN_B).as_bytes())
        .await?;
    a.wait_ms(
        upload_cur,
        "rpki-end-of-data",
        &[
            crate::events::split_kv(&cache),
            ("serial".to_string(), "1".to_string()),
            ("vrps".to_string(), "2".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_pat(
        upload_cur,
        pat(
            "rpki-change-requesting-route-refresh",
            &[kv("peer", &IP_B.to_string())],
        ),
        30,
    )
    .await?;
    a.wait_n_route(&valid, valid_before, 30).await?;
    log("GET /v1/bgp/routes (#500): router-a lists the route as valid and best");
    expect_route_state(a, REDISTRIBUTE_PREFIX, "Valid", true).await?;

    log("RFC 8097: router-c (no cache) takes each state from router-a's community");
    c.wait_n_route(&learned_as(REDISTRIBUTE_PREFIX, "Valid"), 0, 60)
        .await?;
    c.wait_n_route(&learned_as(RPKI_INVALID_PREFIX, "Invalid"), 0, 60)
        .await?;
    log("GET /v1/bgp/routes (#500): router-c lists the RFC 8097 route as invalid");
    expect_route_state(c, RPKI_INVALID_PREFIX, "Invalid", false).await?;
    log("RFC 8097: ExaBGP's own \"invalid\" tag is ignored over eBGP");
    a.wait_n_route(&learned_as(RPKI_TAGGED_PREFIX, "NotFound"), 0, 60)
        .await?;
    c.wait_n_route(&learned_as(RPKI_TAGGED_PREFIX, "NotFound"), 0, 60)
        .await?;
    anyhow::ensure!(
        c.count_route(&learned_as(RPKI_TAGGED_PREFIX, "Invalid")) == 0,
        "ExaBGP's RFC 8097 tag reached router-c"
    );
    log("RFC 4360: toward eBGP only the transitive extended community is left");
    // ExaBGP prints the payload in 4-hex-digit groups: target 65:100.
    let rt_wire = "extended-community .* payload 0002 0041 0000 0064";
    router_g_log_until(w, "ExaBGP parsing router-a's route target", |out| {
        anyhow::ensure!(
            !out.lines()
                .any(|l| bre("extended-community .* payload .*4300 0000 0000 000").is_match(l)),
            "a non-transitive extended community reached ExaBGP: {out}"
        );
        Ok(out.lines().any(|l| bre(rt_wire).is_match(l)))
    })
    .await?;

    log("StayRTR goes away: its VRPs expire after 10s and the prefix is not-found");
    let not_found = learned_as(REDISTRIBUTE_PREFIX, "NotFound");
    let (not_found_before, expire_cur) = (a.count_route(&not_found), a.events.cursor());
    w.dock.container_remove(RPKI_CACHE).await;
    a.wait_pat(expire_cur, pat("rpki-data-expired", &[]), 60)
        .await?;
    a.wait_pat(
        expire_cur,
        pat(
            "rpki-change-requesting-route-refresh",
            &[kv("peer", &IP_B.to_string())],
        ),
        30,
    )
    .await?;
    a.wait_n_route(&not_found, not_found_before, 30).await?;
    expect_route_state(a, REDISTRIBUTE_PREFIX, "NotFound", true).await?;
    anyhow::ensure!(
        a.count_established() == sessions,
        "a VRP change reset the BGP session"
    );

    rpki_cache_auth(w).await?;
    rpki_aspa(w).await
}

/// Routinator's local exceptions file (SLURM version 2): `ASPA_VALID_ORIGIN`
/// has ExaBGP as its provider, `ASPA_LEAKED_ORIGIN` has `leaked_providers`.
fn aspa_slurm(leaked_providers: &[u32]) -> String {
    serde_json::json!({
        "slurmVersion": 2,
        "validationOutputFilters": {
            "prefixFilters": [], "bgpsecFilters": [], "aspaFilters": []
        },
        "locallyAddedAssertions": {
            "prefixAssertions": [], "bgpsecAssertions": [],
            "aspaAssertions": [
                { "customerAsn": ASPA_VALID_ORIGIN, "providerAsns": [ASN_G] },
                { "customerAsn": ASPA_LEAKED_ORIGIN, "providerAsns": leaked_providers },
            ]
        }
    })
    .to_string()
}

/// Routinator reads it within its 10 s refresh.
async fn put_slurm(w: &World, leaked_providers: &[u32]) -> anyhow::Result<()> {
    let body = aspa_slurm(leaked_providers);
    w.dock
        .upload(ROUTINATOR, "/etc", "slurm.json", body.as_bytes())
        .await
}

/// Waits until `GET /v1/bgp/routes` lists `prefix` with this `aspa_state` and
/// best-path flag, or with `want` `None`, until it does not list it.
async fn expect_aspa(r: &Router, prefix: &str, want: Option<(&str, bool)>) -> anyhow::Result<()> {
    r.wait_state("/v1/bgp/routes", 60, |j| {
        let found = j
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|inst| inst["result"]["items"].as_array())
            .flatten()
            .find(|rt| rt["prefix"] == prefix);
        match (found, want) {
            (None, None) => true,
            (Some(rt), Some((state, best))) => rt["aspa_state"] == state && rt["best"] == best,
            _ => false,
        }
    })
    .await
    .map(drop)
}

/// #2062: ASPA records from Routinator over RTR version 2 and TLS. ExaBGP is
/// router-a's customer (it negotiates no role itself) and router-b hears what
/// router-a uses.
///
/// - a `server-name` the certificate does not carry: the cache is unreachable;
/// - the right one: version 2 over TLS, two ASPA records;
/// - valid, leaked, unknown and `AS_SET` paths get their state, and without
///   the option the leaked route is used;
/// - `aspa-reject-invalid`: it leaves router-a's table and router-b's, stays
///   listed, and no session resets;
/// - the origin's record now names ExaBGP: the one path is verified again and
///   the route returns without a route refresh;
/// - a policy rejecting `aspa.invalid` gets the change through a refresh;
/// - with ExaBGP as router-a's provider the same path is valid.
async fn rpki_aspa(w: &mut World) -> anyhow::Result<()> {
    w.dock.ensure_pulled(ROUTINATOR_IMAGE).await?;
    let certs = super::drivers::ServerCerts::generate(IP_ROUTINATOR.s())?;
    w.dock
        .start_third_party(
            ROUTINATOR,
            ROUTINATOR_IMAGE,
            NET,
            IP_ROUTINATOR.s(),
            &[
                "--no-rir-tals",
                "--exceptions",
                "/etc/slurm.json",
                "server",
                "--rtr-tls",
                "0.0.0.0:324",
                "--rtr-tls-cert",
                "/etc/rtr.crt",
                "--rtr-tls-key",
                "/etc/rtr.key",
                // Reads the SLURM file again this often.
                "--refresh",
                "10",
            ],
            &[
                (
                    "/etc",
                    "slurm.json",
                    aspa_slurm(&[ASPA_OTHER_PROVIDER]).as_bytes(),
                ),
                ("/etc", "rtr.crt", certs.ecdsa_crt.as_bytes()),
                ("/etc", "rtr.key", certs.ecdsa_key.as_bytes()),
            ],
            &[],
            None,
        )
        .await?;
    let (a, b) = (w.a()?, w.b()?);
    let cache = crate::events::split_kv(&format!("cache={IP_ROUTINATOR}:324"));

    log("RTR over TLS: a certificate without the configured server-name is refused");
    let cur = a.events.cursor();
    let anchor = std::fs::read_to_string(&certs.ca_file)?;
    a.edit(|c| {
        c.bgp_instances[0].rpki_caches = vec![nos_proto::RpkiCache {
            address: IP_ROUTINATOR.s().parse()?,
            port: None,
            preference: 0,
            auth: None,
            tls: Some(nos_proto::RpkiTls {
                trust_anchor: Some(anchor),
                fingerprint: None,
                server_name: Some("other.e2e".into()),
            }),
        }];
        Ok(())
    })
    .await?;
    a.wait_ms(
        cur,
        "rpki-cache-unreachable",
        std::slice::from_ref(&cache),
        90,
    )
    .await?;

    log("the right server-name: RTR version 2 over TLS, with ASPA records");
    let cur = a.events.cursor();
    let mut flags = A.base_flags();
    flags.extend(strings(&[
        "--rpki-cache",
        &format!("{IP_ROUTINATOR}:324"),
        "--rpki-cache-tls-anchor-file",
        certs.ca_file.to_str().context("ca path")?,
        "--rpki-cache-tls-server-name",
        super::drivers::SERVER_DNS_NAME,
    ]));
    a.provision_flags(&flags).await?;
    let aspas = |n: u32| crate::events::kv1("aspas", &n.to_string());
    a.wait_ms(cur, "rpki-end-of-data", &[cache.clone(), aspas(2)], 90)
        .await?;
    a.wait_state("/v1/bgp/rpki", 30, |j| {
        let c = &j[0]["result"][0];
        c["address"] == IP_ROUTINATOR.s()
            && c["active"] == true
            && c["version"] == 2
            && c["aspa_count"] == 2
            && c["transport"] == "tls X25519MLKEM768"
    })
    .await?;

    log("ExaBGP, a customer: valid, leaked, unknown and AS_SET paths");
    let role = |role: &str, extra: &[&str]| {
        let mut f = strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-g",
            "--remote-as",
            &ASN_G.to_string(),
            "--peer",
            IP_G.s(),
            "--role",
            role,
        ]);
        f.extend(strings(extra));
        f
    };
    a.provision_flags(&role("customer", &[])).await?;
    let conf = format!(
        "neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {ASN_A};\n    family {{ ipv4 unicast; }}\n    \
         capability {{ route-refresh; }}\n    static {{\n        \
         route {ASPA_VALID_PREFIX} next-hop {IP_G} as-path [ {ASN_G} {ASPA_VALID_ORIGIN} ];\n        \
         route {ASPA_LEAKED_PREFIX} next-hop {IP_G} as-path [ {ASN_G} {ASPA_LEAKED_ORIGIN} ];\n        \
         route {ASPA_UNKNOWN_PREFIX} next-hop {IP_G} as-path [ {ASN_G} {ASPA_UNKNOWN_ORIGIN} ];\n        \
         route {ASPA_SET_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] ( {ASPA_VALID_ORIGIN} );\n    }}\n}}\n"
    );
    w.dock.container_remove("router-g").await;
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;
    for (prefix, state) in [
        (ASPA_VALID_PREFIX, "Valid"),
        (ASPA_LEAKED_PREFIX, "Invalid"),
        (ASPA_UNKNOWN_PREFIX, "Unknown"),
        (ASPA_SET_PREFIX, "Invalid"),
    ] {
        expect_aspa(a, prefix, Some((state, true))).await?;
    }
    let held = |r: &'static str, has: bool| {
        let r = if r == "a" { a } else { b };
        async move {
            let what = format!("{}: {ASPA_LEAKED_PREFIX} from BGP: {has}", r.name());
            crate::poll::until(60, &what, || async {
                Ok((r.rt1_has(ASPA_LEAKED_PREFIX, "Bgp").await? == has).then_some(()))
            })
            .await
        }
    };
    held("a", true).await?;
    held("b", true).await?;

    log("aspa-reject-invalid: the leaked route is held, not used, not sent on");
    let sessions = a.count_established();
    let cur = a.events.cursor();
    a.provision_flags(&role("customer", &["--aspa-reject-invalid"]))
        .await?;
    held("a", false).await?;
    held("b", false).await?;
    expect_aspa(a, ASPA_LEAKED_PREFIX, Some(("Invalid", false))).await?;
    expect_aspa(a, ASPA_VALID_PREFIX, Some(("Valid", true))).await?;

    log("its origin authorizes ExaBGP: only that path is verified again, and it returns");
    put_slurm(w, &[ASN_G, ASPA_OTHER_PROVIDER]).await?;
    let one = [
        aspas(2),
        crate::events::kv1("verified", "1"),
        crate::events::kv1("revalidated", "1"),
    ];
    a.wait_ms(cur, "rpki-data-applied", &one, 90).await?;
    expect_aspa(a, ASPA_LEAKED_PREFIX, Some(("Valid", true))).await?;
    held("a", true).await?;
    held("b", true).await?;

    log("a policy rejecting aspa.invalid: the change arrives through a route refresh");
    let policy = policy_file(
        "aspa-reject",
        "if this.bgp.aspa_state == aspa.invalid:\n    reject\naccept\n",
    )?;
    a.provision_flags(&role(
        "customer",
        &[
            "--policy-name",
            "aspa-reject",
            "--policy-source-file",
            &policy,
            "--import-policy",
            "aspa-reject",
        ],
    ))
    .await?;
    // The AS_SET route was listed as held: rejected now, no longer.
    expect_aspa(a, ASPA_SET_PREFIX, None).await?;
    let refresh = pat(
        "rpki-change-requesting-route-refresh",
        &[kv("peer", IP_G.s())],
    );
    a.assert_no_pat(cur, refresh.clone())?;
    let cur = a.events.cursor();
    put_slurm(w, &[ASPA_OTHER_PROVIDER]).await?;
    a.wait_pat(cur, refresh, 90).await?;
    expect_aspa(a, ASPA_LEAKED_PREFIX, None).await?;
    held("a", false).await?;
    anyhow::ensure!(
        a.count_established() == sessions,
        "an ASPA change reset a BGP session"
    );

    log("from a provider the same path is valid: its record is on the way down");
    a.provision_flags(&role("provider", &[])).await?;
    expect_aspa(a, ASPA_LEAKED_PREFIX, Some(("Valid", true))).await
}

/// #498, RFC 8210 §9: the RTR session to a cache that requires TCP-MD5
/// (`nos-rtr-stub`, because StayRTR cannot sign its session).
///
/// - router-a is configured with the wrong key: the kernel drops the unsigned
///   SYN-ACK, the cache is unreachable and the stub accepts nothing;
/// - with the right key the session comes up (RTR v2, one VRP) and
///   `GET /v1/bgp/rpki` reports it active and `authenticated`.
async fn rpki_cache_auth(w: &mut World) -> anyhow::Result<()> {
    // start-ok: the cache events of this phase are the only ones for this stub address
    w.dock
        .start_nos_tool(
            RTR_STUB,
            NET,
            IP_RTR_STUB.s(),
            &[
                "nos-rtr-stub",
                "0.0.0.0:323",
                "192.0.2.0/24",
                "24",
                "64496",
                RTR_STUB_KEY,
                IP_A.s(),
            ],
            &["NET_ADMIN"],
        )
        .await?;
    let a = w.a()?;
    let cache = format!("cache={IP_RTR_STUB}:323");
    let with_key = |key: &str| {
        let mut flags = A.base_flags();
        flags.extend(strings(&[
            "--rpki-cache",
            &format!("{IP_RTR_STUB}:323"),
            "--rpki-cache-md5-password",
            key,
        ]));
        flags
    };

    log("a wrong key: the unsigned SYN-ACK is dropped and the stub accepts nothing");
    a.provision_flags(&with_key("not-the-key")).await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "rpki-cache-unreachable",
        &[crate::events::split_kv(&cache)],
        90,
    )
    .await?;
    anyhow::ensure!(
        !w.dock.logs(RTR_STUB).await?.contains("accepted"),
        "the stub accepted a session signed with the wrong key"
    );

    log("the right key: the session comes up and is reported authenticated");
    let a = w.a()?;
    a.provision_flags(&with_key(RTR_STUB_KEY)).await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "rpki-cache-connected",
        &[
            crate::events::split_kv(&cache),
            ("version".to_string(), "2".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "rpki-end-of-data",
        &[
            crate::events::split_kv(&cache),
            ("vrps".to_string(), "1".to_string()),
        ],
        90,
    )
    .await?;
    let summary = a
        .rest_expect(Method::GET, "/v1/bgp/rpki", None, 200)
        .await?;
    let entry = summary
        .split("\"address\":")
        .find(|e| e.starts_with(&format!("\"{IP_RTR_STUB}\"")))
        .unwrap_or_default();
    anyhow::ensure!(
        entry.contains("\"state\":\"Established\"")
            && entry.contains("\"active\":true")
            && entry.contains("\"authenticated\":true"),
        "GET /v1/bgp/rpki does not show the signed session in use: {summary}"
    );
    anyhow::ensure!(
        w.dock
            .logs(RTR_STUB)
            .await?
            .contains(&format!("accepted peer={IP_A}")),
        "the stub never accepted router-a"
    );
    Ok(())
}

/// GoBGP release image, built once — same recipe as `tools/bench-bgp.sh`.
fn gobgp_dockerfile() -> String {
    format!(
        "FROM debian:trixie-slim\n\
         RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \\\n \
         && curl -fsSL https://github.com/osrg/gobgp/releases/download/v{GOBGP_VERSION}/gobgp_{GOBGP_VERSION}_linux_amd64.tar.gz \\\n \
         | tar -xz -C /usr/local/bin gobgp gobgpd \\\n \
         && apt-get purge -y --auto-remove curl && rm -rf /var/lib/apt/lists/*\n"
    )
}

/// Runs one `gobgp` CLI command inside the GoBGP container; its output.
pub(crate) async fn gobgp(w: &World, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = vec!["gobgp"];
    cmd.extend_from_slice(args);
    let (code, out) = w.dock.exec("router-g", &cmd).await?;
    if code != 0 {
        bail!("gobgp {}: exit {code}: {}", args.join(" "), out.trim());
    }
    Ok(out)
}

/// router-a's flags for both EVPN phases: one eBGP peer-group toward GoBGP
/// with `address-family l2vpn-evpn`.
pub(super) fn evpn_flags() -> Vec<String> {
    strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-evpn",
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--evpn",
    ])
}

/// #866: soft reconfiguration inbound on an EVPN peer. Enabling asks GoBGP
/// for a refresh (it answers EVPN); a reject-all EVPN import policy then
/// takes the Type-3 route out of `show bgp evpn` in place, accept-all brings
/// it back from the retained copy, and neither restarts the session.
async fn evpn_soft_reconfig<F, Fut>(a: &Router, show: &F) -> anyhow::Result<()>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<String>>,
{
    let flag = "--soft-reconfiguration-inbound";
    let with = |extra: &[&str]| {
        let mut f = evpn_flags();
        f.extend(strings(extra));
        f
    };
    log("soft reconfiguration (#866): enabling on router-a's live EVPN session");
    let flaps = a.bgp_flaps().await?;
    let enabled = a.events.cursor();
    a.provision_flags(&with(&[flag])).await?;
    a.wait_ms(
        enabled,
        "soft-reconfiguration-retention-enabled-route-refresh-requested",
        &[],
        30,
    )
    .await?;
    a.wait_pat(enabled, refresh_sent(), 30).await?;
    a.assert_no_flap(&flaps).await?;
    // GoBGP's answer to the refresh: the Type-3 route is back in the table.
    crate::poll::until(60, "the EVPN Type-3 route after the refresh", || async {
        Ok(show().await?.contains("\"route_type\":3").then_some(()))
    })
    .await?;

    let reeval = |accepted: u32| {
        pat(
            "soft-reconfiguration-re-evaluated-import-policy",
            &[
                kv("peer", IP_G.s()),
                kv("family", "l2vpn-evpn"),
                kv("accepted", &accepted.to_string()),
            ],
        )
    };
    log("a reject-all EVPN import policy applies in place");
    let reject = policy_file("evpn-reject-soft", "reject\n")?;
    let dropped = a.events.cursor();
    a.provision_flags(&with(&[
        flag,
        "--policy-name",
        "evpn-reject-soft",
        "--policy-source-file",
        &reject,
        "--evpn-import-policy",
        "evpn-reject-soft",
    ]))
    .await?;
    a.wait_pat(dropped, reeval(0), 30).await?;
    a.wait_ms(dropped, "evpn-route-rejected-by-import-policy", &[], 30)
        .await?;
    a.assert_no_flap(&flaps).await?;
    if show().await?.contains("\"route_type\":3") {
        bail!("a rejected EVPN route is still in show bgp evpn");
    }

    log("accept-all brings it back from the retained copy, no new route refresh");
    let accepted = a.events.cursor();
    a.provision_flags(&with(&[flag, "--evpn-import-policy", "accept-all"]))
        .await?;
    a.wait_pat(accepted, reeval(1), 30).await?;
    a.assert_no_flap(&flaps).await?;
    a.assert_no_pat(dropped, refresh_sent())?;
    if !show().await?.contains("\"route_type\":3") {
        bail!("the retained EVPN route did not come back");
    }

    log("`soft-in` re-evaluates the EVPN routes locally");
    let body = a
        .rest_expect(
            Method::POST,
            &format!("/v1/bgp/r1/peer/{IP_G}/soft-in"),
            None,
            200,
        )
        .await?;
    anyhow::ensure!(
        body.contains("\"route_refresh\":\"none\"") && body.contains("l2vpn-evpn"),
        "soft-in reply: {body}"
    );
    Ok(())
}

/// Starts router-a with `evpn_flags` (and `watchdog_args`), builds/starts the GoBGP speaker
/// (router-g) peering it over l2vpn-evpn, and waits for the session and
/// gobgpd's gRPC API.
async fn evpn_speaker(w: &mut World, watchdog_args: &[&str]) -> anyhow::Result<()> {
    gobgp_speaker(w, evpn_flags(), &["l2vpn-evpn"], watchdog_args).await
}

/// `evpn_speaker` for any AFI-SAFI list (`afi_safis`: GoBGP's spelling, which
/// is also the neighbor's `afi-safi-name`).
async fn gobgp_speaker(
    w: &mut World,
    flags: Vec<String>,
    afi_safis: &[&str],
    watchdog_args: &[&str],
) -> anyhow::Result<()> {
    w.start(A, Some(flags), watchdog_args).await?;
    start_gobgp(w, afi_safis).await
}

/// Builds/starts the GoBGP speaker (router-g) peering router-a over
/// `afi_safis`, and waits for a router-a session and gobgpd's gRPC API.
pub(crate) async fn start_gobgp(w: &World, afi_safis: &[&str]) -> anyhow::Result<()> {
    start_gobgp_as(w, afi_safis, ASN_G).await
}

/// `start_gobgp` with GoBGP in AS `asn` (`ASN_A` makes it an iBGP peer).
pub(super) async fn start_gobgp_as(w: &World, afi_safis: &[&str], asn: u32) -> anyhow::Result<()> {
    start_gobgp_gr(w, afi_safis, asn, false).await
}

/// `start_gobgp_as`, with `gr`: RFC 4724 graceful restart (restart and helper
/// roles) enabled for every family in `afi_safis`.
async fn start_gobgp_gr(w: &World, afi_safis: &[&str], asn: u32, gr: bool) -> anyhow::Result<()> {
    start_gobgp_full(w, afi_safis, asn, gr, &[]).await
}

/// `start_gobgp_gr`, with RFC 7911 ADD-PATH (receive and send, up to 4
/// paths) enabled for the families of `afi_safis` named in `add_path`.
async fn start_gobgp_full(
    w: &World,
    afi_safis: &[&str],
    asn: u32,
    gr: bool,
    add_path: &[&str],
) -> anyhow::Result<()> {
    log("building/starting the GoBGP speaker (router-g)");
    w.dock
        .ensure_image(GOBGP_IMAGE, &gobgp_dockerfile())
        .await?;
    let mut conf = format!(
        "[global.config]\n  as = {asn}\n  router-id = \"{RID_G}\"\n\n\
         [[neighbors]]\n  [neighbors.config]\n    neighbor-address = \"{IP_A}\"\n    peer-as = {ASN_A}\n  \
         [neighbors.transport.config]\n    local-address = \"{IP_G}\"\n  \
         [neighbors.timers.config]\n    connect-retry = 5\n"
    );
    if gr {
        conf.push_str(
            "  [neighbors.graceful-restart.config]\n    enabled = true\n    restart-time = 120\n",
        );
    }
    for n in afi_safis {
        let _ = write!(
            conf,
            "  [[neighbors.afi-safis]]\n    [neighbors.afi-safis.config]\n      afi-safi-name = \"{n}\"\n"
        );
        if gr {
            conf.push_str(
                "    [neighbors.afi-safis.mp-graceful-restart.config]\n      enabled = true\n",
            );
        }
        if add_path.contains(n) {
            conf.push_str(
                "    [neighbors.afi-safis.add-paths.config]\n      receive = true\n      send-max = 4\n",
            );
        }
    }
    w.dock
        .start_plain(
            "router-g",
            GOBGP_IMAGE,
            NET,
            IP_G.s(),
            &["gobgpd", "-f", "/etc/gobgpd.toml"],
            ("/etc", "gobgpd.toml", conf.as_bytes()),
        )
        .await?;

    let a = w.a()?;
    a.established().await?;
    // gobgpd's gRPC API can lag its BGP listener by a moment.
    crate::poll::until(30, "gobgpd answering on its gRPC API", || async {
        Ok(gobgp(w, &["global"]).await.ok().map(drop))
    })
    .await
}

/// router-a's flags for the flowspec phase: `evpn_flags` with Flowspec
/// instead of EVPN.
fn flowspec_flags() -> Vec<String> {
    evpn_flags()
        .into_iter()
        .map(|f| match f.as_str() {
            "--evpn" => "--flowspec".to_string(),
            "pg-evpn" => "pg-flowspec".to_string(),
            _ => f,
        })
        .collect()
}

/// RFC 8955/8956 Flowspec, receive side (#558). GoBGP originates one IPv4 and
/// one IPv6 rule (destination, TCP, port 25, traffic-rate 0 = discard);
/// router-a, with `address-family ipv4-flowspec`/`ipv6-flowspec` on its
/// peer-group, must negotiate SAFI 133, decode both (the action community
/// from another implementation's encoding), serve them on `show bgp
/// flowspec` (`GET /v1/bgp/flowspec`) and drop them on an explicit
/// withdrawal. RFC 8955 section 6 validation (#559): with no covering unicast
/// route each rule is `invalid:no-covering-unicast-route`; GoBGP announcing a
/// covering prefix flips it to `valid` (revalidation, logged as `flowspec
/// validity changed`) and withdrawing that prefix flips it back.
/// RFC 9117 (#572): an iBGP GoBGP flow with an empty AS_PATH is valid
/// without a covering route; `rfc8955-strict` makes it invalid.
/// Propagation (#560): router-a re-advertises the valid IPv4 rule (never the
/// invalid IPv6 one) to router-b over eBGP; router-b's Flowspec import
/// policy (matching the destination prefix) and router-a's Flowspec export
/// policy each stop it, and the covering prefix's withdrawal withdraws it
/// from router-b. Nothing is enforced (no dataplane).
pub async fn flowspec(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a and router-b are started by this phase: START is the phase start
    gobgp_speaker(
        w,
        flowspec_flags(),
        &["ipv4-unicast", "ipv4-flowspec", "ipv6-flowspec"],
        &[],
    )
    .await?;
    // router-b peers router-a over eBGP, Flowspec on both ends.
    let a_to_b = |extra: &[&str]| {
        let mut f = strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-b",
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            IP_B.s(),
            "--flowspec",
        ]);
        f.extend(strings(extra));
        f
    };
    let b_flags = |extra: &[&str]| {
        let mut f = B.base_flags();
        f.push("--flowspec".into());
        f.extend(strings(extra));
        f
    };
    w.a()?.provision_flags(&a_to_b(&[])).await?;
    w.start(B, Some(b_flags(&[])), &[]).await?;
    let (a, b) = (w.a()?, w.b()?);
    b.established().await?;

    let rules: [(&str, &[&str], &str); 2] = [
        (
            "ipv4-flowspec",
            &["destination", "192.0.2.0/24"],
            "dest 192.0.2.0/24",
        ),
        (
            "ipv6-flowspec",
            &["destination", "2001:db8:f::/48"],
            "dest 2001:db8:f::/48",
        ),
    ];
    let rule = |family: &str, dest: &[&str], verb: &'static str| {
        let mut args = vec!["global", "rib", verb, "-a", family, "match"];
        args.extend_from_slice(dest);
        args.extend_from_slice(&["protocol", "tcp", "destination-port", "==25"]);
        if verb == "add" {
            args.extend_from_slice(&["then", "discard"]);
        }
        args.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    for (family, dest, _) in &rules {
        gobgp_owned(w, rule(family, dest, "add")).await?;
    }

    let learned = |family: &str| {
        crate::events::RouteQ::keys(
            "flowspec-route-learned",
            [format!(
                "flowspec route learned peer={IP_G} family={family}"
            )],
        )
    };
    let withdrawn = |family: &str| {
        crate::events::RouteQ::keys(
            "flowspec-route-withdrawn",
            [format!(
                "flowspec route withdrawn peer={IP_G} family={family}"
            )],
        )
    };
    for (family, ..) in &rules {
        a.wait_n_route(&learned(family), 0, 60).await?;
    }

    // `show bgp flowspec`, over REST: the components and the traffic-rate
    // community, decoded from another implementation's encoding.
    let show = || a.rest_expect(reqwest::Method::GET, "/v1/bgp/flowspec", None, 200);
    let body = show().await?;
    for want in [
        "dest 192.0.2.0/24",
        "dest 2001:db8:f::/48",
        "proto =6",
        "dst-port =25",
        "traffic-rate:0:0",
        IP_G.s(),
    ] {
        if !body.contains(want) {
            bail!("show bgp flowspec is missing {want}: {body}");
        }
    }
    log("flowspec rules walked one per page come back once each (#723)");
    expect_paged_walk(a, "/v1/bgp/flowspec", rules.len()).await?;

    // RFC 8955 section 6: no unicast route covers either destination yet.
    let changed = |family: &str, validity: &str| {
        pat(
            "flowspec-validity-changed",
            &[
                kv("peer", IP_G.s()),
                kv("family", family),
                kv("validity", validity),
            ],
        )
    };
    for (family, ..) in &rules {
        a.wait_pat(
            crate::events::Cursor::START,
            changed(family, "invalid:no-covering-unicast-route"),
            60,
        )
        .await?;
    }
    let body = show().await?;
    for want in ["invalid:no-covering-unicast-route", "discard"] {
        if !body.contains(want) {
            bail!("show bgp flowspec is missing {want}: {body}");
        }
    }

    // The sender also announces a covering unicast prefix: the IPv4 rule turns
    // valid. IPv4 only: the session is IPv4 and the lab network gives no
    // router an IPv6 address, so an IPv6 unicast next hop would stay
    // unresolvable and never reach the Loc-RIB (IPv6 is covered by unit
    // tests); the IPv6 rule stays invalid.
    let (family, prefix) = ("ipv4", "192.0.0.0/16");
    let cur = a.events.cursor();
    gobgp(w, &["global", "rib", "add", "-a", family, prefix]).await?;
    a.wait_pat(cur, changed("ipv4-flowspec", "valid"), 30)
        .await?;
    let body = show().await?;
    if !body.contains("\"validity\":\"valid\"") || !body.contains("invalid:") {
        bail!("expected the IPv4 rule valid and the IPv6 one invalid: {body}");
    }

    flowspec_propagation(w, &a_to_b, &b_flags).await?;
    let (a, b) = (w.a()?, w.b()?);

    // Withdrawing the covering prefix revalidates it again, and router-b
    // loses the rule.
    let invalid = changed("ipv4-flowspec", "invalid:no-covering-unicast-route");
    let invalid_cur = a.events.cursor();
    let b_withdrawn = crate::events::RouteQ::keys(
        "flowspec-route-withdrawn",
        [format!(
            "flowspec route withdrawn peer={IP_A} family=ipv4-flowspec"
        )],
    );
    let b_base = b.count_route(&b_withdrawn);
    gobgp(w, &["global", "rib", "del", "-a", family, prefix]).await?;
    a.wait_pat(invalid_cur, &invalid, 30).await?;
    b.wait_n_route(&b_withdrawn, b_base, 30).await?;

    log("withdrawing the IPv4 rule explicitly");
    let base = a.count_route(&withdrawn("ipv4-flowspec"));
    gobgp_owned(w, rule(rules[0].0, rules[0].1, "del")).await?;
    a.wait_n_route(&withdrawn("ipv4-flowspec"), base, 30)
        .await?;
    let body = show().await?;
    if body.contains("dest 192.0.2.0/24") || !body.contains("dest 2001:db8:f::/48") {
        bail!("expected only the IPv6 rule after the withdrawal: {body}");
    }
    flowspec_rfc9117(w).await
}

/// RFC 9117 (#572), the default procedure: GoBGP turns iBGP and announces a
/// flow with an empty AS_PATH and no covering unicast route. Rule (b.2)
/// makes it valid; `rfc8955-strict` makes it `no-covering-unicast-route`.
async fn flowspec_rfc9117(w: &World) -> anyhow::Result<()> {
    log("RFC 9117: GoBGP as an iBGP controller, empty AS_PATH, no covering route");
    w.dock.container_remove("router-g").await;
    let a = w.a()?;
    a.edit(|c| {
        for g in c
            .bgp_instances
            .iter_mut()
            .flat_map(|i| i.peer_groups.iter_mut())
        {
            if g.name == "pg-flowspec" {
                g.remote_as = ASN_A;
            }
        }
        Ok(())
    })
    .await?;
    start_gobgp_as(w, &["ipv4-unicast", "ipv4-flowspec"], ASN_A).await?;
    let a = w.a()?;
    let changed = |validity: &str| {
        pat(
            "flowspec-validity-changed",
            &[
                kv("peer", &IP_G.to_string()),
                kv("family", "ipv4-flowspec"),
                kv("validity", validity),
            ],
        )
    };
    let cur = a.events.cursor();
    gobgp(
        w,
        &[
            "global",
            "rib",
            "add",
            "-a",
            "ipv4-flowspec",
            "match",
            "destination",
            "198.51.100.0/24",
            "protocol",
            "tcp",
            "destination-port",
            "==25",
            "then",
            "discard",
        ],
    )
    .await?;
    a.wait_pat(cur, &changed("valid"), 60).await?;

    log("rfc8955-strict restores the no-covering-unicast-route result");
    let (sessions, cur) = (a.count_established(), a.events.cursor());
    a.edit(|c| {
        for g in c
            .bgp_instances
            .iter_mut()
            .flat_map(|i| i.peer_groups.iter_mut())
        {
            if g.name == "pg-flowspec" {
                g.flowspec_validation.rfc8955_strict = true;
            }
        }
        Ok(())
    })
    .await?;
    reestablished(a, sessions).await?;
    a.wait_pat(cur, &changed("invalid:no-covering-unicast-route"), 60)
        .await
}

/// The #560 half of `flowspec`, run while router-a holds GoBGP's IPv4 rule
/// as valid and its IPv6 one as invalid: router-b learns and validates the
/// IPv4 rule only; its import policy, then router-a's export policy, keep it
/// out (each change is applied in place, #629), and accept-all brings it back.
async fn flowspec_propagation(
    w: &World,
    a_to_b: &dyn Fn(&[&str]) -> Vec<String>,
    b_flags: &dyn Fn(&[&str]) -> Vec<String>,
) -> anyhow::Result<()> {
    // start-ok: router-b is started by the flowspec phase: START is its phase start
    let (a, b) = (w.a()?, w.b()?);
    let learned = crate::events::RouteQ::keys(
        "flowspec-route-learned",
        [format!(
            "flowspec route learned peer={IP_A} family=ipv4-flowspec"
        )],
    );
    let b_show = || b.rest_expect(Method::GET, "/v1/bgp/flowspec", None, 200);

    log("router-a re-advertises the valid IPv4 rule to router-b, not the invalid IPv6 one");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "flowspec-route-advertised",
            [format!(
                "flowspec route advertised peer={IP_B} family=ipv4-flowspec"
            )],
        ),
        0,
        60,
    )
    .await?;
    b.wait_n_route(&learned, 0, 60).await?;
    b.wait_ms(
        crate::events::Cursor::START,
        "flowspec-validity-changed",
        &[
            ("peer".to_string(), IP_A.to_string()),
            ("family".to_string(), "ipv4-flowspec".to_string()),
            ("validity".to_string(), "valid".to_string()),
        ],
        90,
    )
    .await?;
    let body = b_show().await?;
    for want in ["dest 192.0.2.0/24", "traffic-rate:0:0", "discard", IP_A.s()] {
        if !body.contains(want) {
            bail!("router-b's show bgp flowspec is missing {want}: {body}");
        }
    }
    if body.contains("2001:db8:f::/48") {
        bail!("an invalid rule was propagated to router-b: {body}");
    }

    log("router-b's flowspec import policy rejects the rule by its destination prefix");
    let reject = policy_file(
        "flowspec-reject-dest",
        "if this.prefix == 192.0.2.0/24:\n    reject\naccept\n",
    )?;
    let rejected = pat(
        "flowspec-route-rejected-by-import-policy",
        &[kv("peer", &IP_A.to_string()), kv("family", "ipv4-flowspec")],
    );
    a.wait_refresh_burst(IP_B.s()).await?;
    let applied = b.events.cursor();
    b.provision_flags(&b_flags(&[
        "--policy-name",
        "flowspec-reject-dest",
        "--policy-source-file",
        &reject,
        "--flowspec-import-policy",
        "flowspec-reject-dest",
    ]))
    .await?;
    // #629: a route refresh, not a restart; router-a re-sends the rule.
    b.wait_pat(applied, in_place_pat(IP_A.s(), "import"), 30)
        .await?;
    b.wait_pat(applied, &rejected, 60).await?;
    // The event precedes the Loc-RIB drop (`set_peer_flowspec_policies`): wait for the state.
    b.wait_state("/v1/bgp/flowspec", 30, |v| {
        !v.to_string().contains("dest 192.0.2.0/24")
    })
    .await
    .context("router-b still shows a rule its import policy rejects")?;
    a.wait_refresh_burst(IP_B.s()).await?;
    let (base, applied) = (b.count_route(&learned), b.events.cursor());
    b.provision_flags(&b_flags(&["--flowspec-import-policy", "accept-all"]))
        .await?;
    b.wait_pat(applied, in_place_pat(IP_A.s(), "import"), 30)
        .await?;
    b.wait_n_route(&learned, base, 60).await?;

    flowspec_soft_reconfig(w, b_flags).await?;

    log("router-a's flowspec export policy toward router-b keeps the rule from it");
    let deny = policy_file("flowspec-export-deny", "reject\n")?;
    let (base, applied) = (b.count_route(&learned), a.events.cursor());
    let b_withdrawn = crate::events::RouteQ::keys(
        "flowspec-route-withdrawn",
        [format!(
            "flowspec route withdrawn peer={IP_A} family=ipv4-flowspec"
        )],
    );
    let b_withdrawn_base = b.count_route(&b_withdrawn);
    a.provision_flags(&a_to_b(&[
        "--policy-name",
        "flowspec-export-deny",
        "--policy-source-file",
        &deny,
        "--flowspec-export-policy",
        "flowspec-export-deny",
    ]))
    .await?;
    // #629: swapped in place; the rule is withdrawn from router-b.
    a.wait_pat(applied, in_place_pat(IP_B.s(), "export"), 30)
        .await?;
    // Router-b processed the withdraw of the rule.
    b.wait_n_route(&b_withdrawn, b_withdrawn_base, 60).await?;
    b.assert_count_route(&learned, base)?;
    if b_show().await?.contains("dest 192.0.2.0/24") {
        bail!("router-a advertised a rule its export policy rejects");
    }
    let applied = a.events.cursor();
    a.provision_flags(&a_to_b(&["--flowspec-export-policy", "accept-all"]))
        .await?;
    a.wait_pat(applied, in_place_pat(IP_B.s(), "export"), 30)
        .await?;
    b.wait_n_route(&learned, base, 60).await
}

/// #866: router-b keeps the raw Flowspec rules router-a sends, so the import
/// policy flip that route-refreshes the session above is applied from the retained copy: the rule
/// leaves `show bgp flowspec` and comes back from the retained copy, with no
/// new session and no new route refresh.
async fn flowspec_soft_reconfig(
    w: &World,
    b_flags: &dyn Fn(&[&str]) -> Vec<String>,
) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let flag = "--soft-reconfiguration-inbound";
    let b_show = || b.rest_expect(Method::GET, "/v1/bgp/flowspec", None, 200);
    log("soft reconfiguration (#866): enabling on router-b's live session");
    let flaps = b.bgp_flaps().await?;
    let (enabled, resent) = (b.events.cursor(), a.events.cursor());
    b.provision_flags(&b_flags(&[flag, "--flowspec-import-policy", "accept-all"]))
        .await?;
    b.wait_ms(
        enabled,
        "soft-reconfiguration-retention-enabled-route-refresh-requested",
        &[],
        30,
    )
    .await?;
    a.wait_ms(
        resent,
        "bgp-received-route-refresh-resending-loc-rib",
        &[],
        30,
    )
    .await?;
    b.assert_no_flap(&flaps).await?;

    let reeval = |accepted: u32| {
        pat(
            "soft-reconfiguration-re-evaluated-import-policy",
            &[
                kv("peer", IP_A.s()),
                kv("family", "ipv4-flowspec"),
                kv("accepted", &accepted.to_string()),
            ],
        )
    };
    log("tightening the flowspec import policy in place: the rule leaves, the session stays");
    let reject = policy_file(
        "flowspec-reject-soft",
        "if this.prefix == 192.0.2.0/24:\n    reject\naccept\n",
    )?;
    let tightened = b.events.cursor();
    b.provision_flags(&b_flags(&[
        flag,
        "--policy-name",
        "flowspec-reject-soft",
        "--policy-source-file",
        &reject,
        "--flowspec-import-policy",
        "flowspec-reject-soft",
    ]))
    .await?;
    b.wait_pat(tightened, reeval(0), 30).await?;
    b.assert_no_flap(&flaps).await?;
    // The re-evaluation event can precede the Loc-RIB drop: wait for the state.
    b.wait_state("/v1/bgp/flowspec", 30, |v| {
        !v.to_string().contains("dest 192.0.2.0/24")
    })
    .await
    .context("router-b still shows a rule its import policy rejects")?;

    log("loosening it: the retained copy brings the rule back, no new route refresh");
    let learned = crate::events::RouteQ::keys(
        "flowspec-route-learned",
        [format!(
            "flowspec route learned peer={IP_A} family=ipv4-flowspec"
        )],
    );
    let (loosened, learned_before) = (b.events.cursor(), b.count_route(&learned));
    b.provision_flags(&b_flags(&[flag, "--flowspec-import-policy", "accept-all"]))
        .await?;
    b.wait_pat(loosened, reeval(1), 30).await?;
    b.wait_n_route(&learned, learned_before, 30).await?;
    b.assert_no_flap(&flaps).await?;
    b.assert_no_pat(tightened, refresh_sent())?;
    if !b_show().await?.contains("dest 192.0.2.0/24") {
        bail!("router-b lost the rule after the in-place re-evaluation");
    }
    Ok(())
}

/// VPN Flowspec (RFC 8955 section 8, SAFI 134), receive side (#1084). GoBGP
/// announces a VPNv4 route and SAFI 134 rules (`ipv4-l3vpn-flowspec`) to
/// router-a, whose peer-group has `vpnv4` and `vpnv4-flowspec`: router-a must
/// negotiate AFI 1 SAFI 134, learn the RD-prefixed rule, import it into
/// `VPN_TABLE` by Route Target and validate it there against the VPN route
/// (`valid`; `invalid:no-covering-unicast-route` once the route is withdrawn).
/// A rule under another Route Target is held but in no VRF view. The next-hop
/// length GoBGP sends is recorded: `nos-bgpd` logs `vpn flowspec next hop
/// stated` for anything but the RFC's length 0, and this phase asserts it
/// never does. Nothing is advertised or enforced (#1085, #1086).
pub async fn flowspec_vpn(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a is started by this phase: START is the phase start
    let mut flags = vpn_flags("65000:1");
    flags.push("--vpn-flowspec".into());
    // RFC 7911 on SAFI 134 only (#1125): the whole phase then runs with a
    // path id before every rule on the GoBGP session.
    flags.extend(strings(&["--add-path", "both"]));
    w.start(A, Some(flags), &[]).await?;
    start_gobgp_full(
        w,
        &["l3vpn-ipv4-unicast", "l3vpn-ipv4-flowspec"],
        ASN_G,
        false,
        &["l3vpn-ipv4-flowspec"],
    )
    .await?;
    let a = w.a()?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "address-families-negotiated",
            &[kv("peer", IP_G.s()), kv("families", "~\"vpnv4-flowspec\"")],
        ),
        60,
    )
    .await?;
    // Only the SAFI 134 tuple is common: SAFI 1 stays unframed.
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "add-path-negotiated",
            &[
                kv("peer", &IP_G.to_string()),
                kv("ipv4", "\"none\""),
                kv("ipv6", "\"none\""),
                kv("vpnv4", "\"none\""),
                kv("vpnv6", "\"none\""),
                kv("vpnv4_flowspec", "\"both\""),
                kv("vpnv6_flowspec", "\"none\""),
            ],
        ),
        60,
    )
    .await?;
    flowspec_vpn_propagation(w).await?;
    let a = w.a()?;

    let route = |verb: &'static str| {
        let mut v = vec![
            "global",
            "rib",
            verb,
            "-a",
            "vpnv4",
            "10.10.0.0/24",
            "label",
            "100",
            "rd",
            "65001:1",
        ];
        if verb == "add" {
            v.extend(["rt", "65000:1"]);
        }
        v.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let rule = |rd: &str, rt: &str, port: &str, verb: &'static str| {
        let mut v = vec![
            "global",
            "rib",
            verb,
            "-a",
            "ipv4-l3vpn-flowspec",
            "rd",
            rd,
            "rt",
            rt,
            "match",
            "destination",
            "10.10.0.0/24",
            "protocol",
            "tcp",
            "destination-port",
            port,
        ];
        if verb == "add" {
            v.extend(["then", "discard"]);
        }
        v.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let changed = |validity: &str| {
        pat(
            "flowspec-validity-changed",
            &[
                kv("peer", IP_G.s()),
                kv("family", "vpnv4-flowspec"),
                kv("rd", "65001:1"),
                kv("table", VPN_TABLE),
                kv("validity", validity),
            ],
        )
    };
    let stated = pat("vpn-flowspec-next-hop-stated-ignored", &[]);
    let stated_before = a.count_ev(&stated);

    log("a flowspec VLAN subinterface in the VRF: the acld set for (instance, VRF) lands on it (#1083)");
    let vrf_dev = format!("eth0.{VPN_FS_TAG}");
    let sub_cur = a.events.cursor();
    a.edit(|c| {
        for op in [
            SubinterfaceOp::Ensure {
                interface: "eth0".into(),
                tag: VPN_FS_TAG,
            },
            SubinterfaceOp::SetRoutingTable {
                interface: "eth0".into(),
                tag: VPN_FS_TAG,
                routing_table: VPN_TABLE.into(),
            },
        ] {
            ConfigOp::Subinterface(op)
                .apply(c)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        let sub = c
            .interfaces
            .iter_mut()
            .find(|i| i.name == "eth0")
            .and_then(|i| i.subinterfaces.iter_mut().find(|s| s.tag == VPN_FS_TAG))
            .context("eth0 subinterface")?;
        sub.flowspec = true;
        Ok(())
    })
    .await?;
    a.wait_ms(
        sub_cur,
        "created-vlan-sub-interface",
        &[
            ("interface".to_string(), "eth0".to_string()),
            ("sub_interface".to_string(), vrf_dev.clone()),
        ],
        90,
    )
    .await?;
    let own_table = a.events.cursor();
    let received = pat(
        "flowspec-rules-received",
        &[
            kv("instance", "r1"),
            kv("table", VPN_TABLE),
            kv("rules", "1"),
        ],
    );
    let applied = |n: usize| {
        pat(
            "flowspec-applied",
            &[
                kv("interface", &vrf_dev.clone()),
                kv("rules", &n.to_string()),
            ],
        )
    };

    log("a VPNv4 route and a rule under the VRF's import RT: learned, imported, valid");
    gobgp_owned(w, route("add")).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-learned",
            [format!(
                "vpn route learned peer={IP_G} family=vpnv4 rd=65001:1 prefix=10.10.0.0/24"
            )],
        ),
        0,
        60,
    )
    .await?;
    gobgp_owned(w, rule("65001:1", "65000:1", "==25", "add")).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "flowspec-route-learned",
            [format!(
                "flowspec route learned peer={IP_G} family=vpnv4-flowspec rd=65001:1"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_pat(crate::events::Cursor::START, changed("valid"), 60)
        .await?;
    a.wait_pat(crate::events::Cursor::START, &received, 60)
        .await?;
    a.wait_pat(crate::events::Cursor::START, &applied(1), 60)
        .await?;
    let body = a
        .rest_expect(Method::GET, "/v1/flowspec", None, 200)
        .await?;
    for want in [
        format!("\"table\":\"{VPN_TABLE}\""),
        "dest 10.10.0.0/24".to_string(),
        "\"unsupported\":null".to_string(),
    ] {
        if !body.contains(&want) {
            bail!("GET /v1/flowspec is missing {want}: {body}");
        }
    }
    a.assert_no_pat(
        own_table,
        pat("flowspec-applied", &[kv("interface", "eth0")]),
    )?;

    // #1902: a /32 rule sorts ahead of the /24 one (RFC 8955 section 5.1);
    // nos-bgpd sends the VRF set a change list naming the rule it goes
    // before, then the action change, then the removal.
    log("a VRF rule ahead of the first: inserted in order, changed, withdrawn");
    let ahead = |verb: &'static str, rate: &'static str| {
        let mut v = vec![
            "global",
            "rib",
            verb,
            "-a",
            "ipv4-l3vpn-flowspec",
            "rd",
            "65001:1",
            "rt",
            "65000:1",
            "match",
            "destination",
            "10.10.0.5/32",
            "protocol",
            "tcp",
            "destination-port",
            "==27",
        ];
        if verb == "add" {
            v.extend(["then", "rate-limit", rate]);
        }
        v.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    gobgp_owned(w, ahead("add", "2000")).await?;
    super::acl::fsd_order(a, "rate 2000 bytes/s", "rate 0 bytes/s").await?;
    gobgp_owned(w, ahead("add", "3000")).await?;
    super::acl::fsd_order(a, "rate 3000 bytes/s", "rate 0 bytes/s").await?;
    gobgp_owned(w, ahead("del", "")).await?;
    super::acl::fsd_rows_until(a, "the VRF rule withdrawn", |rows| {
        !rows
            .iter()
            .any(|r| super::acl::fsd_has(r, "rate 3000 bytes/s"))
            && rows
                .iter()
                .any(|r| super::acl::fsd_has(r, "rate 0 bytes/s"))
    })
    .await?;

    let show = |q: &str| {
        let path = format!("/v1/bgp/flowspec{q}");
        async move { a.rest_expect(Method::GET, &path, None, 200).await }
    };
    let body = show(&format!("?vrf={VPN_TABLE}")).await?;
    for want in [
        "dest 10.10.0.0/24",
        "dst-port =25",
        "\"rd\":\"65001:1\"",
        "\"validity\":\"valid\"",
        "vpnv4-flowspec",
    ] {
        if !body.contains(want) {
            bail!("show bgp flowspec vrf {VPN_TABLE} is missing {want}: {body}");
        }
    }
    let body = show("").await?;
    if body.contains("dest 10.10.0.0/24") {
        bail!("the global SAFI 133 listing shows a VPN rule: {body}");
    }
    let body = show("?family=vpnv4-flowspec").await?;
    if !body.contains("dest 10.10.0.0/24") || !body.contains(&format!("{VPN_TABLE}:valid")) {
        bail!("show bgp flowspec family vpnv4-flowspec: {body}");
    }

    log("a rule under a Route Target no VRF imports: held, in no VRF view");
    gobgp_owned(w, rule("65001:2", "65000:99", "==26", "add")).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "flowspec-route-learned",
            [format!(
                "flowspec route learned peer={IP_G} family=vpnv4-flowspec rd=65001:2"
            )],
        ),
        0,
        60,
    )
    .await?;
    let in_vrf = show(&format!("?vrf={VPN_TABLE}")).await?;
    let held = show("?family=vpnv4-flowspec").await?;
    if in_vrf.contains("dst-port =26") || !held.contains("dst-port =26") {
        bail!("the foreign-RT rule must be in the family view only: {in_vrf} / {held}");
    }

    log("withdrawing the covering VPN route invalidates the rule in the VRF");
    let invalid = changed("invalid:no-covering-unicast-route");
    // Before the trigger, or a fast `rules=0` is already behind the cursor.
    let cleared = a.events.cursor();
    gobgp_owned(w, route("del")).await?;
    a.wait_pat(cleared, &invalid, 30).await?;
    a.wait_pat(cleared, applied(0), 30).await?;
    let body = show(&format!("?vrf={VPN_TABLE}")).await?;
    if !body.contains("invalid:no-covering-unicast-route") {
        bail!("the VRF view must show the rule invalid: {body}");
    }

    log("withdrawing the rules");
    let gone = crate::events::RouteQ::keys(
        "flowspec-route-withdrawn",
        [format!(
            "flowspec route withdrawn peer={IP_G} family=vpnv4-flowspec rd=65001:1"
        )],
    );
    let base = a.count_route(&gone);
    gobgp_owned(w, rule("65001:1", "65000:1", "==25", "del")).await?;
    a.wait_n_route(&gone, base, 30).await?;
    if show(&format!("?vrf={VPN_TABLE}"))
        .await?
        .contains("dst-port =25")
    {
        bail!("the withdrawn rule is still in the VRF view");
    }

    flowspec_vpn_dataplane(w, &vrf_dev).await?;
    let a = w.a()?;
    log("the next hop GoBGP sends is RFC 8955's length 0");
    a.assert_count_pat(stated, stated_before)?;
    a.edit(|c| {
        ConfigOp::Subinterface(SubinterfaceOp::Delete {
            interface: "eth0".into(),
            tag: VPN_FS_TAG,
        })
        .apply(c)
        .map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await?;
    Ok(())
}

/// `vpn-add-path` (#1132): a scripted speaker (`vpn_add_path.py`, router-g)
/// negotiates RFC 7911 on AFI 1 / SAFI 128 only and sends router-a a plain
/// unicast route (no id), then path 1 (label 100) and path 2 (label 200) of
/// one VPNv4 key (RD `65001:1`, `10.10.0.0/24`; RT `65000:1` and `65000:2`),
/// then withdraws path 2 (#1133). router-a keeps both copies, `vrf-red`
/// (imports RT 1) and `vrf-blue` (RT 2) each import their own, `GET
/// /v1/bgp/vpnv4` lists one row per copy, and the withdrawal by id leaves
/// `vrf-red`'s copy in place.
pub async fn vpn_add_path(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a is started by this phase: START is the phase start
    let mut flags = vpn_flags("65000:1");
    flags.extend(strings(&["--add-path", "both"]));
    w.start(A, Some(flags), &[]).await?;
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let script = include_str!("vpn_add_path.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@IP_G@", IP_G.s())
        .replace("@ASN@", &ASN_G.to_string())
        .replace("@RID@", RID_G);
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/vpn_add_path.py"],
            ("/etc", "vpn_add_path.py", script.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    a.established().await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "add-path-negotiated",
            &[
                kv("peer", &IP_G.to_string()),
                kv("ipv4", "\"none\""),
                kv("ipv6", "\"none\""),
                kv("vpnv4", "\"both\""),
                kv("vpnv6", "\"none\""),
                kv("vpnv4_flowspec", "\"none\""),
                kv("vpnv6_flowspec", "\"none\""),
            ],
        ),
        60,
    )
    .await?;

    log("a second VRF imports RT 65000:2");
    let mut blue = vpn_flags("65000:1");
    blue.extend(strings(&["--add-path", "both"]));
    for (flag, value) in [
        ("--vpn-table", "vrf-blue"),
        ("--vpn-rd", "65000:101"),
        ("--vpn-rt-export", "65000:101"),
        ("--vpn-rt-import", "65000:2"),
    ] {
        let i = blue.iter().position(|f| f == flag).expect("vpn flag");
        blue[i + 1] = value.to_string();
    }
    a.provision_flags(&blue).await?;

    log("ipv4 unicast framing is untouched: the id-less NLRI is learned");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [format!(
                "learned route for 10.99.0.0/24 into adj-rib-in peer={IP_G}"
            )],
        ),
        0,
        60,
    )
    .await?;

    log("VPN paths carry ids before the length octet: both copies are held");
    a.wait_n_route(&crate::events::RouteQ::keys("vpn-route-learned", [format!("vpn route learned peer={IP_G} family=vpnv4 rd=65001:1 prefix=10.10.0.0/24 labels=[100]"), "path_id=1".to_string()]), 0, 60)
    .await?;
    a.wait_n_route(&crate::events::RouteQ::keys("vpn-route-learned", [format!("vpn route learned peer={IP_G} family=vpnv4 rd=65001:1 prefix=10.10.0.0/24 labels=[200]"), "path_id=2".to_string()]), 0, 60)
    .await?;

    log("each VRF imports the copy carrying its own Route Target");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-imported",
            [format!(
                "vpn route imported table={VPN_TABLE} prefix=10.10.0.0/24 labels=[100]"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-imported",
            ["vpn route imported table=vrf-blue prefix=10.10.0.0/24 labels=[200]".to_string()],
        ),
        0,
        60,
    )
    .await?;

    log("GET /v1/bgp/vpnv4 lists one row per copy");
    let body = a
        .rest_expect(Method::GET, "/v1/bgp/vpnv4?rd=65001:1", None, 200)
        .await?;
    anyhow::ensure!(
        body.contains("\"path_id\":1") && body.contains("\"path_id\":2"),
        "expected one row per path id, got {body}"
    );

    vpn_add_path_send(w).await?;
    let a = w.a()?;

    log("withdrawing path 2 drops its copy and its import only");
    let red_gone = crate::events::RouteQ::keys(
        "vpn-route-unimported",
        [format!("vpn route unimported table={VPN_TABLE}")],
    );
    let red_before = a.count_route(&red_gone);
    let blue_gone = crate::events::RouteQ::keys(
        "vpn-route-unimported",
        ["vpn route unimported table=vrf-blue".to_string()],
    );
    let blue_before = a.count_route(&blue_gone);
    let withdrawn = crate::events::RouteQ::keys(
        "vpn-route-withdrawn",
        [format!(
            "vpn route withdrawn peer={IP_G} family=vpnv4 rd=65001:1 prefix=10.10.0.0/24 path_id=2"
        )],
    );
    let withdrawn_before = a.count_route(&withdrawn);
    anyhow::ensure!(withdrawn_before == 0, "path 2 withdrawn before the release");
    release_withdraw(w).await?;
    a.wait_n_route(&withdrawn, withdrawn_before, 60).await?;
    a.wait_n_route(&blue_gone, blue_before, 10).await?;
    a.assert_count_route(&red_gone, red_before)?;
    Ok(())
}

/// `evpn-mcast-nlri` (#1578): a scripted speaker (`evpn_mcast.py`, router-g;
/// GoBGP 4.9.0 cannot craft RFC 9251 routes) sends router-a a Type 3 with the
/// Multicast Flags community, Type 6 (IPv4 `(S,G)`, IPv6 `(*,G)`), Type 7 and
/// Type 8 (one ES-Import RT, one EVI-RT), then a Type 7 without an EVI-RT, a
/// Type 8 with two, a Type 6 IPv6 with the v3 bit, and an `MP_UNREACH` of the
/// Type 6 `(S,G)` carrying other flags. router-a shows the good ones, treats
/// the bad ones as withdrawn without resetting the session, and the unreach
/// removes the held route.
pub async fn evpn_mcast_nlri(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a is started by this phase: START is the phase start
    w.start(A, Some(evpn_flags()), &[]).await?;
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let script = include_str!("evpn_mcast.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@IP_G@", IP_G.s())
        .replace("@ASN@", &ASN_G.to_string())
        .replace("@RID@", RID_G);
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/evpn_mcast.py"],
            ("/etc", "evpn_mcast.py", script.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    a.established().await?;
    let flaps = a.bgp_flaps().await?;
    let learned = |t: u8, parts: &[&str]| {
        let mut needles = vec![format!(
            "evpn route learned peer={IP_G} route_type={t} route=[{t}]:[65010:1]"
        )];
        needles.extend(parts.iter().map(|p| (*p).to_string()));
        crate::events::RouteQ::keys("evpn-route-learned", needles)
    };

    log("Types 6, 7 and 8 are decoded and held");
    a.wait_n_route(
        &learned(
            6,
            &[&format!(":[0]:[10.0.0.5]:[232.1.1.1]:[{IP_G}]:[v2,ie]")],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(&learned(6, &[":[0]:[*]:[ff0e::1]:", "[mldv2]"]), 0, 60)
        .await?;
    a.wait_n_route(&learned(7, &["[10.0.0.5]:[232.1.1.1]"]), 0, 60)
        .await?;
    a.wait_n_route(&learned(8, &["[ff0e::1]", "[max-resp=30]"]), 0, 60)
        .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "evpn-route-learned",
            [format!("evpn route learned peer={IP_G} route_type=3")],
        ),
        0,
        60,
    )
    .await?;

    log("show bgp evpn lists them with the Multicast Flags and EVI-RT communities");
    let show = || a.rest_expect(Method::GET, "/v1/bgp/evpn", None, 200);
    let body = show().await?;
    for want in [
        "\"route_type\":6",
        "\"route_type\":7",
        "\"route_type\":8",
        "mcast-flags:igmp-proxy,mld-proxy",
        "evi-rt:65010:10000",
        "232.1.1.1",
        "ff0e::1",
    ] {
        anyhow::ensure!(body.contains(want), "show bgp evpn lacks {want}: {body}");
    }

    log("a Type 6 with bad flags is treated as withdrawn; a Type 7/8 without its EVI-RT is held, shown and not imported (RFC 9251 section 9.5 binds an importing PE, #2057); the session stays up");
    let malformed = |t: u8, grp: &str| {
        crate::events::RouteQ::keys(
            "evpn-route-malformed-treated-as-withdrawn",
            [
                format!("peer={IP_G} route_type={t} route=[{t}]"),
                grp.to_string(),
            ],
        )
    };
    let unimported = |t: u8, grp: &str| {
        crate::events::RouteQ::keys(
            "evpn-route-not-imported",
            [
                format!("peer={IP_G} route_type={t} route=[{t}]"),
                grp.to_string(),
            ],
        )
    };
    a.wait_n_route(&unimported(7, "232.2.2.2"), 0, 60).await?;
    a.wait_n_route(&unimported(8, "232.3.3.3"), 0, 60).await?;
    a.wait_n_route(&malformed(6, "ff0e::9"), 0, 60).await?;
    let body = show().await?;
    for held in ["232.2.2.2", "232.3.3.3"] {
        anyhow::ensure!(body.contains(held), "{held} is not held: {body}");
    }
    anyhow::ensure!(
        !body.contains("ff0e::9"),
        "malformed ff0e::9 is shown: {body}"
    );

    log("an MP_UNREACH carrying other flags withdraws the held Type 6");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "evpn-route-withdrawn",
            [format!(
                "evpn route withdrawn peer={IP_G} route_type=6 route=[6]:[65010:1]:[0]:[10.0.0.5]"
            )],
        ),
        0,
        60,
    )
    .await?;
    let body = show().await?;
    anyhow::ensure!(
        !body.contains("[6]:[65010:1]:[0]:[10.0.0.5]")
            && body.contains("[7]:[65010:1]")
            && body.contains("ff0e::1")
            && body.contains("\"route_type\":8"),
        "expected only the (S,G) Type 6 gone: {body}"
    );

    log("a malformed NLRI inside one UPDATE is skipped, its valid neighbours are kept (#1789)");
    let skipped = |t: u8| {
        pat(
            "evpn-nlri-malformed-skipped",
            &[kv("route_type", &t.to_string())],
        )
    };
    a.wait_pat(crate::events::Cursor::START, &skipped(2), 60)
        .await?;
    a.wait_pat(crate::events::Cursor::START, &skipped(5), 60)
        .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "evpn-route-learned",
            [format!(
                "evpn route learned peer={IP_G} route_type=3 route=[3]:[65010:2]"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "evpn-route-learned",
            [format!(
                "evpn route learned peer={IP_G} route_type=2 route=[2]:[65010:2]"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.assert_no_flap(&flaps).await?;
    Ok(())
}

/// Releases an add-path speaker's withdraw: SIGUSR1 to `router-g`'s PID 1 (#1755).
async fn release_withdraw(w: &World) -> anyhow::Result<()> {
    let (code, out) = w
        .dock
        .exec_root("router-g", &["sh", "-c", "kill -USR1 1"])
        .await?;
    anyhow::ensure!(code == 0, "signalling router-g: exit {code}: {out}");
    Ok(())
}

/// `vpn-add-path`, send half (#1134): router-b (`vpn`, `rtc`, `add-path
/// receive`, `vrf-red` importing RT 65000:1 and `vrf-blue` RT 65000:2) peers
/// router-a, which holds the scripted speaker's two copies of one key. It
/// advertises both under two path ids, each VRF imports its own, narrowing
/// router-b's membership to RT 65000:2 withdraws only the RT 65000:1 copy.
async fn vpn_add_path_send(w: &mut World) -> anyhow::Result<()> {
    log("router-b peers router-a over vpnv4 + rt-constraint with Add-Path (#1134)");
    let b_flags = |red_rt: &str| {
        let mut f = B.base_flags();
        f.extend(strings(&[
            "--vpn",
            "--rtc",
            "--add-path",
            "receive",
            "--vpn-table",
            VPN_TABLE,
            "--vpn-rd",
            VPN_RD_B,
            "--vpn-rt-export",
            VPN_RD_B,
            "--vpn-rt-import",
            red_rt,
        ]));
        f
    };
    let a_to_b = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-b",
        "--remote-as",
        &ASN_B.to_string(),
        "--peer",
        IP_B.s(),
        "--vpn",
        "--rtc",
        "--add-path",
        "both",
    ]);
    w.start(B, Some(b_flags(VPN_RT)), &[]).await?;
    mpls_ready(w, &["router-b"]).await?;
    let (a, b) = (w.a()?, w.b()?);
    a.provision_flags(&a_to_b).await?;
    let mut blue = b_flags(VPN_RT);
    for (flag, value) in [
        ("--vpn-table", "vrf-blue"),
        ("--vpn-rd", "65000:102"),
        ("--vpn-rt-export", "65000:102"),
        ("--vpn-rt-import", "65000:2"),
    ] {
        let i = blue.iter().position(|f| f == flag).expect("vpn flag");
        blue[i + 1] = value.to_string();
    }
    b.provision_flags(&blue).await?;

    log("router-a advertises both copies under their own path ids");
    let adv = |label: u32| {
        crate::events::RouteQ::keys("vpn-route-advertised", [format!("vpn route advertised peer={IP_B} family=vpnv4 rd=65001:1 prefix=10.10.0.0/24 labels=[{label}]"), "path_id=".to_string()])
    };
    a.wait_n_route(&adv(100), 0, 60).await?;
    a.wait_n_route(&adv(200), 0, 60).await?;
    b.wait_n_route(&crate::events::RouteQ::keys("vpn-route-learned", [format!("vpn route learned peer={IP_A} family=vpnv4 rd=65001:1 prefix=10.10.0.0/24 labels=[100]"), "path_id=".to_string()]), 0, 60)
    .await?;
    b.wait_n_route(&crate::events::RouteQ::keys("vpn-route-learned", [format!("vpn route learned peer={IP_A} family=vpnv4 rd=65001:1 prefix=10.10.0.0/24 labels=[200]"), "path_id=".to_string()]), 0, 60)
    .await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-imported",
            [format!(
                "vpn route imported table={VPN_TABLE} prefix=10.10.0.0/24 labels=[100]"
            )],
        ),
        0,
        60,
    )
    .await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-imported",
            ["vpn route imported table=vrf-blue prefix=10.10.0.0/24 labels=[200]".to_string()],
        ),
        0,
        60,
    )
    .await?;

    log("narrowing router-b's membership to RT 65000:2 withdraws only the RT 65000:1 copy");
    let gone = crate::events::RouteQ::keys(
        "vpn-route-advertisement-withdrawn",
        [format!(
            "vpn route advertisement withdrawn peer={IP_B} family=vpnv4 rd=65001:1"
        )],
    );
    let gone_base = a.count_route(&gone);
    let blue_gone = b.count_route(&crate::events::RouteQ::keys(
        "vpn-route-unimported",
        ["vpn route unimported table=vrf-blue".to_string()],
    ));
    b.provision_flags(&b_flags("65000:7")).await?;
    a.wait_n_route(&gone, gone_base, 60).await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-unimported",
            [format!("vpn route unimported table={VPN_TABLE}")],
        ),
        0,
        60,
    )
    .await?;
    a.assert_count_route(&gone, gone_base + 1)?;
    b.assert_count_route(
        &crate::events::RouteQ::keys(
            "vpn-route-unimported",
            ["vpn route unimported table=vrf-blue".to_string()],
        ),
        blue_gone,
    )?;
    Ok(())
}

/// `flowspec-vpn-add-path` (#1126): a scripted speaker (`vpnflow_add_path.py`,
/// router-g) sends router-a two RFC 7911 paths of one VPN Flowspec rule (RD
/// `65001:5`): path 1 under RT `65000:1`, path 2 under RT `65000:2`, with one
/// VPNv4 route covering the destination under both. `vrf-red` imports the
/// first and `vrf-blue` the second, so each validates and shows its own copy
/// (with its path id); after the send half the phase signals the script, which
/// withdraws path 1, and the other copy stays.
pub async fn flowspec_vpn_add_path(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a is started by this phase: START is the phase start
    let mut flags = vpn_flags("65000:1");
    flags.extend(strings(&["--vpn-flowspec", "--add-path", "both"]));
    w.start(A, Some(flags), &[]).await?;
    // The second VRF, importing RT 65000:2.
    let mut blue = vpn_flags("65000:2");
    for i in 1..blue.len() {
        match blue[i - 1].as_str() {
            "--vpn-table" => blue[i] = "vrf-blue".into(),
            "--vpn-rd" | "--vpn-rt-export" => blue[i] = "65000:101".into(),
            _ => {}
        }
    }
    blue.extend(strings(&["--vpn-flowspec", "--add-path", "both"]));
    w.a()?.provision_flags(&blue).await?;
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let script = include_str!("vpnflow_add_path.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@IP_G@", IP_G.s())
        .replace("@ASN@", &ASN_G.to_string())
        .replace("@RID@", RID_G);
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/vpnflow_add_path.py"],
            ("/etc", "vpnflow_add_path.py", script.as_bytes()),
        )
        .await?;
    let a = w.a()?;
    a.established().await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "add-path-negotiated",
            &[
                kv("peer", &IP_G.to_string()),
                kv("ipv4", "\"none\""),
                kv("ipv6", "\"none\""),
                kv("vpnv4", "\"none\""),
                kv("vpnv6", "\"none\""),
                kv("vpnv4_flowspec", "\"both\""),
                kv("vpnv6_flowspec", "\"none\""),
            ],
        ),
        60,
    )
    .await?;

    log("two paths of one rule: each VRF validates its own copy, told apart by the path id");
    for id in [1, 2] {
        a.wait_n_route(
            &crate::events::RouteQ::keys(
                "flowspec-route-learned",
                [
                    format!("flowspec route learned peer={IP_G} family=vpnv4-flowspec rd=65001:5"),
                    format!("path_id={id}"),
                ],
            ),
            0,
            60,
        )
        .await?;
    }
    for (table, id) in [("vrf-red", 1), ("vrf-blue", 2)] {
        a.wait_ms(
            crate::events::Cursor::START,
            "flowspec-validity-changed",
            &[
                ("peer".to_string(), IP_G.to_string()),
                ("family".to_string(), "vpnv4-flowspec".to_string()),
                ("rd".to_string(), "65001:5".to_string()),
                ("table".to_string(), table.to_string()),
                ("validity".to_string(), "valid".to_string()),
                ("path_id".to_string(), id.to_string()),
            ],
            90,
        )
        .await?;
        let body = a
            .rest_expect(
                Method::GET,
                &format!("/v1/bgp/flowspec?vrf={table}"),
                None,
                200,
            )
            .await?;
        let other = 3 - id;
        if !body.contains(&format!("\"path_id\":{id}"))
            || body.contains(&format!("\"path_id\":{other}"))
        {
            bail!("show bgp flowspec vrf {table} must list only path {id}: {body}");
        }
    }

    flowspec_vpn_add_path_send(w).await?;
    let a = w.a()?;

    log("withdrawing path 1 leaves path 2");
    let withdrawn = crate::events::RouteQ::keys(
        "flowspec-route-withdrawn",
        [
            format!("flowspec route withdrawn peer={IP_G} family=vpnv4-flowspec rd=65001:5"),
            "path_id=1".to_string(),
        ],
    );
    let withdrawn_before = a.count_route(&withdrawn);
    anyhow::ensure!(withdrawn_before == 0, "path 1 withdrawn before the release");
    release_withdraw(w).await?;
    a.wait_n_route(&withdrawn, withdrawn_before, 60).await?;
    let body = a
        .rest_expect(
            Method::GET,
            "/v1/bgp/flowspec?family=vpnv4-flowspec",
            None,
            200,
        )
        .await?;
    if body.contains("\"path_id\":1") || !body.contains("\"path_id\":2") {
        bail!("withdrawing path 1 must leave path 2 only: {body}");
    }
    Ok(())
}

/// `flowspec-vpn-add-path`, send half (#1127): router-b (`vpn`,
/// `vpn-flowspec`, `rtc`, `add-path receive`, `vrf-red` importing RT
/// 65000:1 and `vrf-blue` RT 65000:2) peers router-a, which holds the scripted
/// speaker's two copies. Router-a advertises both under two path ids, each of
/// router-b's VRFs validates its own, and narrowing router-b's membership to
/// RT 65000:2 withdraws only the RT 65000:1 copy.
async fn flowspec_vpn_add_path_send(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-b is started by this phase: START is its phase start
    log("router-b peers router-a over vpnv4-flowspec + rt-constraint with Add-Path (#1127)");
    let b_flags = |red_rt: &str| {
        let mut f = B.base_flags();
        f.extend(strings(&[
            "--vpn",
            "--vpn-flowspec",
            "--rtc",
            "--add-path",
            "receive",
            "--vpn-table",
            VPN_TABLE,
            "--vpn-rd",
            VPN_RD_B,
            "--vpn-rt-export",
            VPN_RD_B,
            "--vpn-rt-import",
            red_rt,
        ]));
        f
    };
    let a_to_b = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-b",
        "--remote-as",
        &ASN_B.to_string(),
        "--peer",
        IP_B.s(),
        "--vpn",
        "--vpn-flowspec",
        "--rtc",
        "--add-path",
        "both",
    ]);
    w.start(B, Some(b_flags(VPN_RT)), &[]).await?;
    mpls_ready(w, &["router-b"]).await?;
    let (a, b) = (w.a()?, w.b()?);
    a.provision_flags(&a_to_b).await?;
    let mut blue = b_flags(VPN_RT);
    for (flag, value) in [
        ("--vpn-table", "vrf-blue"),
        ("--vpn-rd", "65000:102"),
        ("--vpn-rt-export", "65000:102"),
        ("--vpn-rt-import", "65000:2"),
    ] {
        let i = blue.iter().position(|f| f == flag).expect("vpn flag");
        blue[i + 1] = value.to_string();
    }
    b.provision_flags(&blue).await?;

    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "add-path-negotiated",
            &[
                kv("peer", &IP_B.to_string()),
                kv("vpnv4_flowspec", "\"send\""),
            ],
        ),
        60,
    )
    .await?;
    log("router-a advertises both copies under their own path ids");
    for id in [1, 2] {
        a.wait_n_route(
            &crate::events::RouteQ::keys(
                "flowspec-route-advertised",
                [
                    format!(
                        "flowspec route advertised peer={IP_B} family=vpnv4-flowspec rd=65001:5"
                    ),
                    format!("path_id={id}"),
                ],
            ),
            0,
            60,
        )
        .await?;
    }
    for id in [1, 2] {
        b.wait_n_route(
            &crate::events::RouteQ::keys(
                "flowspec-route-learned",
                [
                    format!("flowspec route learned peer={IP_A} family=vpnv4-flowspec rd=65001:5"),
                    format!("path_id={id}"),
                ],
            ),
            0,
            60,
        )
        .await?;
    }
    for table in [VPN_TABLE, "vrf-blue"] {
        b.wait_ms(
            crate::events::Cursor::START,
            "flowspec-validity-changed",
            &[
                ("peer".to_string(), IP_A.to_string()),
                ("family".to_string(), "vpnv4-flowspec".to_string()),
                ("rd".to_string(), "65001:5".to_string()),
                ("table".to_string(), table.to_string()),
                ("validity".to_string(), "valid".to_string()),
            ],
            90,
        )
        .await?;
    }

    log("narrowing router-b's membership to RT 65000:2 withdraws only the RT 65000:1 copy");
    let gone = crate::events::RouteQ::keys(
        "flowspec-route-advertisement-withdrawn",
        [format!(
            "flowspec route advertisement withdrawn peer={IP_B} family=vpnv4-flowspec rd=65001:5"
        )],
    );
    let gone_base = a.count_route(&gone);
    b.provision_flags(&b_flags("65000:7")).await?;
    a.wait_n_route(&gone, gone_base, 60).await?;
    a.assert_count_route(&gone, gone_base + 1)?;

    log("restoring the membership and resetting the session replays both copies");
    b.provision_flags(&b_flags(VPN_RT)).await?;
    let adv = |id: u32| {
        crate::events::RouteQ::keys(
            "flowspec-route-advertised",
            [
                format!("flowspec route advertised peer={IP_B} family=vpnv4-flowspec rd=65001:5"),
                format!("path_id={id}"),
            ],
        )
    };
    let (adv1, adv2) = (a.count_route(&adv(1)), a.count_route(&adv(2)));
    a.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_B}/clear"),
        None,
        200,
    )
    .await?;
    a.wait_n_route(&adv(1), adv1, 90).await?;
    a.wait_n_route(&adv(2), adv2, 90).await?;
    Ok(())
}

/// `flowspec-vpn`, dataplane half (#1086): router-b, on a VLAN subinterface
/// of its own, sends TCP probes to router-a's address on the `flowspec`
/// subinterface in `vrf-red`. GoBGP's SAFI 134 `then discard` rule (RT
/// imported by the VRF) is enforced there: the probes count on the
/// `GET /v1/flowspec` row of that table, `show bgp flowspec vrf` says
/// `installed`, the global-table `eth0` is never touched, and withdrawing
/// the rule clears the subinterface.
async fn flowspec_vpn_dataplane(w: &mut World, vrf_dev: &str) -> anyhow::Result<()> {
    const A_ADDR: &str = "10.200.0.1";
    const B_ADDR: &str = "10.200.0.2";
    const PORT: &str = "9999";
    log("probes into the VRF subinterface are dropped by the VPN rule and counted (#1086)");
    let addr_op = |addr: &str| -> anyhow::Result<ConfigOp> {
        let address = format!("{addr}/24").parse()?;
        Ok(ConfigOp::Subinterface(SubinterfaceOp::AddAddress {
            interface: "eth0".into(),
            tag: VPN_FS_TAG,
            address,
            label: None,
        }))
    };
    let a_op = addr_op(A_ADDR)?;
    let b_op = addr_op(B_ADDR)?;
    let (a, b) = (w.a()?, w.b()?);
    let sub_cur = b.events.cursor();
    a.edit(|c| a_op.apply(c).map_err(|e| anyhow::anyhow!("{e}")))
        .await?;
    b.edit(|c| {
        for op in [
            ConfigOp::Subinterface(SubinterfaceOp::Ensure {
                interface: "eth0".into(),
                tag: VPN_FS_TAG,
            }),
            b_op,
        ] {
            op.apply(c).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        Ok(())
    })
    .await?;
    b.wait_ms(
        sub_cur,
        "created-vlan-sub-interface",
        &[
            ("interface".to_string(), "eth0".to_string()),
            ("sub_interface".to_string(), vrf_dev.to_string()),
        ],
        90,
    )
    .await?;
    let gobgp = |verb: &str, rule: bool| -> Vec<String> {
        let mut v = vec!["global", "rib", verb, "-a"];
        if rule {
            v.extend([
                "ipv4-l3vpn-flowspec",
                "rd",
                "65001:5",
                "rt",
                "65000:1",
                "match",
                "destination",
                "10.200.0.1/32",
                "protocol",
                "tcp",
                "destination-port",
                "==9999",
            ]);
            if verb == "add" {
                v.extend(["then", "discard"]);
            }
        } else {
            v.extend(["vpnv4", "10.200.0.0/24", "label", "500", "rd", "65001:5"]);
            if verb == "add" {
                v.extend(["rt", "65000:1"]);
            }
        }
        v.into_iter().map(str::to_string).collect()
    };
    let applied = |n: usize| {
        pat(
            "flowspec-applied",
            &[kv("interface", vrf_dev), kv("rules", &n.to_string())],
        )
    };
    let own_table = a.events.cursor();
    gobgp_owned(w, gobgp("add", false)).await?;
    gobgp_owned(w, gobgp("add", true)).await?;
    let a = w.a()?;
    a.wait_pat(own_table, &applied(1), 60).await?;

    let probe = format!("echo > /dev/tcp/{A_ADDR}/{PORT}");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let row = loop {
        // A dropped SYN would retry for minutes: `timeout` bounds it.
        w.dock
            .exec("router-b", &["timeout", "2", "bash", "-c", &probe])
            .await?;
        let body = a
            .rest_expect(Method::GET, "/v1/flowspec", None, 200)
            .await?;
        let rows: serde_json::Value = serde_json::from_str(&body)?;
        let row = rows.as_array().and_then(|r| {
            r.iter().find(|r| {
                r["table"] == VPN_TABLE && r["flow"].as_str().is_some_and(|f| f.contains(A_ADDR))
            })
        });
        if let Some(row) = row.filter(|r| r["packets"].as_u64() > Some(0)) {
            break row.clone();
        }
        if std::time::Instant::now() > deadline {
            bail!("no probe counted on the {VPN_TABLE} rule: {body}");
        }
    };
    if row["instance"] != "r1" || !row["unsupported"].is_null() {
        bail!("VRF rule: {row}");
    }
    let body = a
        .rest_expect(
            Method::GET,
            &format!("/v1/bgp/flowspec?vrf={VPN_TABLE}"),
            None,
            200,
        )
        .await?;
    if !body.contains("\"dataplane\":\"installed\"") {
        bail!("show bgp flowspec vrf {VPN_TABLE} lacks dataplane installed: {body}");
    }
    a.assert_no_pat(
        own_table,
        pat("flowspec-applied", &[kv("interface", "eth0")]),
    )?;

    log("withdrawing the rule clears the VRF subinterface");
    let cleared = a.events.cursor();
    gobgp_owned(w, gobgp("del", true)).await?;
    gobgp_owned(w, gobgp("del", false)).await?;
    w.a()?.wait_pat(cleared, &applied(0), 60).await?;
    w.b()?
        .edit(|c| {
            ConfigOp::Subinterface(SubinterfaceOp::Delete {
                interface: "eth0".into(),
                tag: VPN_FS_TAG,
            })
            .apply(c)
            .map_err(|e| anyhow::anyhow!("{e}"))
        })
        .await?;
    Ok(())
}

/// `flowspec-vpn`, propagation half (#1085): router-b peers router-a over
/// `vpnv4` + `vpnv4-flowspec` + RT-Constraint. The valid rule router-a learned
/// from GoBGP is advertised to router-b (the invalid one, imported nowhere, is
/// not), router-b learns it and validates it against the VPN route it
/// received from router-a; a `flowspec-export-policy` reject and a membership
/// that excludes the rule's Route Target each take it away again.
async fn flowspec_vpn_propagation(w: &mut World) -> anyhow::Result<()> {
    log("router-b peers router-a with vpnv4-flowspec + rt-constraint (#1085)");
    // Its own route and rules (RDs 65001:3/4), withdrawn again at the end.
    let route = |verb: &'static str| {
        let mut v = vec![
            "global",
            "rib",
            verb,
            "-a",
            "vpnv4",
            "10.30.0.0/24",
            "label",
            "300",
            "rd",
            "65001:3",
        ];
        if verb == "add" {
            v.extend(["rt", "65000:1"]);
        }
        v.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let rule = |rd: &'static str, rt: &'static str, verb: &'static str| {
        let mut v = vec![
            "global",
            "rib",
            verb,
            "-a",
            "ipv4-l3vpn-flowspec",
            "rd",
            rd,
            "rt",
            rt,
            "match",
            "destination",
            "10.30.0.0/24",
            "protocol",
            "tcp",
            "destination-port",
            "==25",
        ];
        if verb == "add" {
            v.extend(["then", "discard"]);
        }
        v.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    gobgp_owned(w, route("add")).await?;
    gobgp_owned(w, rule("65001:3", "65000:1", "add")).await?;
    gobgp_owned(w, rule("65001:4", "65000:99", "add")).await?;
    let advertised = |rd: &str| {
        crate::events::RouteQ::keys(
            "flowspec-route-advertised",
            [format!(
                "flowspec route advertised peer={IP_B} family=vpnv4-flowspec{rd}"
            )],
        )
    };
    let (adv_any, adv3, adv4) = (
        advertised(""),
        advertised(" rd=65001:3"),
        advertised(" rd=65001:4"),
    );
    let withdrawn_to_b = crate::events::RouteQ::keys(
        "flowspec-route-advertisement-withdrawn",
        [format!(
            "flowspec route advertisement withdrawn peer={IP_B} family=vpnv4-flowspec"
        )],
    );
    let withdrawn_on_b = crate::events::RouteQ::keys(
        "flowspec-route-withdrawn",
        [format!(
            "flowspec route withdrawn peer={IP_A} family=vpnv4-flowspec"
        )],
    );
    let b_flags = |rt: &str| {
        let mut f = B.base_flags();
        f.extend(strings(&[
            "--vpn",
            "--vpn-flowspec",
            "--rtc",
            "--vpn-table",
            VPN_TABLE,
            "--vpn-rd",
            VPN_RD_B,
            "--vpn-rt-export",
            VPN_RD_B,
            "--vpn-rt-import",
            rt,
        ]));
        f
    };
    let a_to_b = |extra: &[&str]| {
        let mut f = strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-b",
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            IP_B.s(),
            "--vpn",
            "--vpn-flowspec",
            "--rtc",
        ]);
        f.extend(strings(extra));
        f
    };
    let a = w.a()?;
    let (adv_base, quiet_base) = (a.count_route(&adv3), a.count_route(&adv4));
    w.start(B, Some(b_flags(VPN_RT)), &[]).await?;
    mpls_ready(w, &["router-b"]).await?;
    let (a, b) = (w.a()?, w.b()?);
    let neg_cur = a.events.cursor();
    a.provision_flags(&a_to_b(&[])).await?;
    a.wait_pat(
        neg_cur,
        pat(
            "address-families-negotiated",
            &[kv("peer", IP_B.s()), kv("families", "~\"vpnv4-flowspec\"")],
        ),
        60,
    )
    .await?;
    a.wait_n_route(&adv3, adv_base, 60).await?;
    a.assert_count_route(&adv4, quiet_base)?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "flowspec-route-learned",
            [format!(
                "flowspec route learned peer={IP_A} family=vpnv4-flowspec rd=65001:3"
            )],
        ),
        0,
        60,
    )
    .await?;
    // start-ok: router-b is started by this phase: START is its phase start
    b.wait_ms(
        crate::events::Cursor::START,
        "flowspec-validity-changed",
        &[
            ("peer".to_string(), IP_A.to_string()),
            ("family".to_string(), "vpnv4-flowspec".to_string()),
            ("rd".to_string(), "65001:3".to_string()),
            ("table".to_string(), VPN_TABLE.to_string()),
            ("validity".to_string(), "valid".to_string()),
        ],
        90,
    )
    .await?;

    log("a flowspec-export-policy reject keeps the rule from router-b");
    let reject = policy_file("vpn-flow-reject", "reject\n")?;
    let accept = policy_file("vpn-flow-accept", "accept\n")?;
    let (gone, gone_b) = (
        a.count_route(&withdrawn_to_b),
        b.count_route(&withdrawn_on_b),
    );
    a.provision_flags(&a_to_b(&[
        "--policy-name",
        "vpn-flow-reject",
        "--policy-source-file",
        &reject,
        "--flowspec-export-policy",
        "vpn-flow-reject",
    ]))
    .await?;
    a.wait_n_route(&withdrawn_to_b, gone, 30).await?;
    b.wait_n_route(&withdrawn_on_b, gone_b, 30).await?;
    let (base, base3) = (a.count_route(&adv_any), a.count_route(&adv3));
    a.assert_count_route(&adv_any, base)?;

    log("loosening it brings the rule back, in place");
    a.provision_flags(&a_to_b(&[
        "--policy-name",
        "vpn-flow-accept",
        "--policy-source-file",
        &accept,
        "--flowspec-export-policy",
        "vpn-flow-accept",
    ]))
    .await?;
    a.wait_n_route(&adv3, base3, 30).await?;

    log("router-b's membership no longer covers the Route Target: the rule is withdrawn");
    let gone = a.count_route(&withdrawn_to_b);
    b.provision_flags(&b_flags("65000:7")).await?;
    a.wait_n_route(&withdrawn_to_b, gone, 60).await?;
    let (base, base3) = (a.count_route(&adv_any), a.count_route(&adv3));
    a.assert_count_route(&adv_any, base)?;
    b.provision_flags(&b_flags(VPN_RT)).await?;
    a.wait_n_route(&adv3, base3, 60).await?;

    log("withdrawing the rules and the route again");
    let gone = a.count_route(&withdrawn_to_b);
    gobgp_owned(w, rule("65001:3", "65000:1", "del")).await?;
    gobgp_owned(w, rule("65001:4", "65000:99", "del")).await?;
    gobgp_owned(w, route("del")).await?;
    w.a()?.wait_n_route(&withdrawn_to_b, gone, 30).await?;
    Ok(())
}

/// RFC 4364/4659 VPN-IPv4/VPN-IPv6 (SAFI 128), receive side (#578). GoBGP
/// announces labelled VPN routes to router-a, whose peer-group has
/// `address-family vpnv4`/`vpnv6`: router-a must negotiate AFI 1/2 SAFI 128,
/// decode the label, RD and Route Target from another implementation's
/// encoding, keep one prefix under two RDs as two routes, serve them on
/// `show bgp vpnv4|vpnv6` (`GET /v1/bgp/vpnv4|vpnv6`, `?rd=` filtered), and
/// drop them on an explicit withdrawal and when the session goes away.
///
/// VRF import (#579): router-a's `VPN_TABLE` imports RT 65000:1 from r1, so
/// GoBGP's routes land there as `Vpn` routes (label, PE next hop resolved in
/// rt1), a foreign-RT route does not, moving the import RT over REST swaps
/// them, and a withdrawal or the session's end unimports.
pub async fn vpn(w: &mut World) -> anyhow::Result<()> {
    // start-ok: router-a is started by this phase: START is the phase start
    gobgp_speaker(
        w,
        vpn_flags("65000:1"),
        &["l3vpn-ipv4-unicast", "l3vpn-ipv6-unicast"],
        &[],
    )
    .await?;
    mpls_ready(w, &["router-a"]).await?;
    let a = w.a()?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "address-families-negotiated",
            &[
                kv("peer", IP_G.s()),
                kv("families", "~\"vpnv4\", \"vpnv6\"]"),
            ],
        ),
        60,
    )
    .await?;

    // (family, prefix, label, rd); GoBGP sends an AFI 2 next hop IPv4-mapped.
    let routes = [
        ("vpnv4", "10.10.0.0/24", "100", "65001:1"),
        ("vpnv4", "10.10.0.0/24", "200", "65001:2"),
        ("vpnv6", "2001:db8:10::/48", "300", "65001:1"),
    ];
    let rib = |verb: &'static str, (family, prefix, label, rd): (&str, &str, &str, &str)| {
        let mut v = vec![
            "global", "rib", verb, "-a", family, prefix, "label", label, "rd", rd,
        ];
        if verb == "add" {
            v.extend(["rt", "65000:1"]);
        }
        v.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    for r in routes {
        gobgp_owned(w, rib("add", r)).await?;
    }
    for (family, prefix, label, rd) in routes {
        a.wait_n_route(&crate::events::RouteQ::keys("vpn-route-learned", [format!("vpn route learned peer={IP_G} family={family} rd={rd} prefix={prefix} labels=[{label}] next_hop={IP_G}")]), 0, 60)
        .await?;
    }
    // Before the later steps add more: GoBGP's two RDs of 10.10.0.0/24.
    log("vpn paths walked one per page come back once each, the RD filter kept (#723)");
    expect_paged_walk(a, "/v1/bgp/vpnv4", 2).await?;
    expect_paged_walk(a, "/v1/bgp/vpnv4?rd=65001:2", 1).await?;
    vrf_import(w, &vpn_flags).await?;
    vpn_soo_and_policy(w, &vpn_flags).await?;

    let show = |q: &str| {
        let path = format!("/v1/bgp/{q}");
        async move { a.rest_expect(Method::GET, &path, None, 200).await }
    };
    let body = show("vpnv4").await?;
    for want in [
        "\"rd\":\"65001:1\"",
        "\"rd\":\"65001:2\"",
        "\"labels\":[100]",
        "\"labels\":[200]",
        "RT:65000:1",
        "\"best\":true",
    ] {
        if !body.contains(want) {
            bail!("show bgp vpnv4 is missing {want}: {body}");
        }
    }
    if body.matches("10.10.0.0/24").collect::<Vec<_>>().len() != 2 {
        bail!("one prefix under two RDs must be two routes: {body}");
    }
    let body = show("vpnv4?rd=65001:2").await?;
    if !body.contains("\"labels\":[200]") || body.contains("\"labels\":[100]") {
        bail!("show bgp vpnv4 rd 65001:2 is not filtered: {body}");
    }
    let body = show("vpnv6").await?;
    if !body.contains("2001:db8:10::/48") || !body.contains("\"labels\":[300]") {
        bail!("show bgp vpnv6 is missing GoBGP's route: {body}");
    }

    vpn_soft_reconfig(w, &vpn_flags).await?;

    log("withdrawing the second RD's route explicitly");
    let withdrawn = |family: &str, rd: &str, prefix: &str| {
        crate::events::RouteQ::keys(
            "vpn-route-withdrawn",
            [format!(
                "vpn route withdrawn peer={IP_G} family={family} rd={rd} prefix={prefix}"
            )],
        )
    };
    let gone = withdrawn("vpnv4", "65001:2", "10.10.0.0/24");
    let base = a.count_route(&gone);
    gobgp_owned(w, rib("del", routes[1])).await?;
    a.wait_n_route(&gone, base, 30).await?;
    let body = show("vpnv4").await?;
    if body.contains("65001:2") || !body.contains("65001:1") {
        bail!("expected only RD 65001:1 after the withdrawal: {body}");
    }

    log("removing the speaker: its remaining VPN routes must go with the session");
    let (v4, v6) = (
        withdrawn("vpnv4", "65001:1", "10.10.0.0/24"),
        withdrawn("vpnv6", "65001:1", "2001:db8:10::/48"),
    );
    let (b4, b6) = (a.count_route(&v4), a.count_route(&v6));
    let unimported = |p: &str| {
        crate::events::RouteQ::keys(
            "vpn-route-unimported",
            [format!("vpn route unimported table={VPN_TABLE} prefix={p}")],
        )
    };
    let (u4, u6) = (unimported("10.10.0.0/24"), unimported("2001:db8:10::/48"));
    let (c4, c6) = (a.count_route(&u4), a.count_route(&u6));
    w.dock.container_remove("router-g").await;
    a.wait_n_route(&v4, b4, 60).await?;
    a.wait_n_route(&v6, b6, 60).await?;
    a.wait_n_route(&u4, c4, 30).await?;
    a.wait_n_route(&u6, c6, 30).await?;
    if vrf_routes(a).await?.contains("\"Vpn\"") {
        bail!("{VPN_TABLE} kept VPN routes after the session went away");
    }
    for q in ["vpnv4", "vpnv6"] {
        let body = show(q).await?;
        if body.contains("\"prefix\"") {
            bail!("VPN routes outlived their session: {body}");
        }
    }
    vpn_chunked(w).await
}

/// #866: soft reconfiguration inbound on a VPN peer. A reject policy for
/// 10.10.0.0/24 (both RDs) drops it from `show bgp vpnv4` and the VRF in
/// place; accepting again brings both RDs back from the raw retained copies,
/// with no new session and no new route refresh.
async fn vpn_soft_reconfig(
    w: &World,
    vpn_flags: &dyn Fn(&str) -> Vec<String>,
) -> anyhow::Result<()> {
    let a = w.a()?;
    let flag = ["--soft-reconfiguration-inbound"];
    let with = |extra: &[&str]| {
        let mut f = vpn_flags("65000:1");
        f.extend(strings(extra));
        f
    };
    let show = || a.rest_expect(Method::GET, "/v1/bgp/vpnv4", None, 200);
    log("soft reconfiguration (#866): enabling on router-a's live session");
    let flaps = a.bgp_flaps().await?;
    let enabled = a.events.cursor();
    a.provision_flags(&with(&flag)).await?;
    a.wait_ms(
        enabled,
        "soft-reconfiguration-retention-enabled-route-refresh-requested",
        &[],
        30,
    )
    .await?;
    a.wait_pat(enabled, refresh_sent(), 30).await?;
    a.assert_no_flap(&flaps).await?;
    // The refresh answer is asynchronous: wait until GoBGP's routes are back in the table.
    crate::poll::until(60, "both RDs of 10.10.0.0/24 after the refresh", || async {
        Ok((show()
            .await?
            .matches("10.10.0.0/24")
            .collect::<Vec<_>>()
            .len()
            == 2)
            .then_some(()))
    })
    .await?;

    // Both RDs of 10.10.0.0/24 flip each time (`changed=2`); other routes
    // GoBGP holds stay accepted, so the accepted count is not asserted (#629:
    // no session restart trimmed them before).
    let reeval = || {
        pat(
            "soft-reconfiguration-re-evaluated-import-policy",
            &[
                kv("peer", IP_G.s()),
                kv("family", "vpnv4"),
                kv("changed", "2"),
            ],
        )
    };
    log("rejecting 10.10.0.0/24 in place: both RDs leave the table and the VRF");
    let reject = policy_file(
        "vpn-reject-soft",
        "if this.prefix == 10.10.0.0/24:\n    reject\naccept\n",
    )?;
    let unimported = crate::events::RouteQ::keys(
        "vpn-route-unimported",
        [format!(
            "vpn route unimported table={VPN_TABLE} prefix=10.10.0.0/24"
        )],
    );
    let (tightened, gone) = (a.events.cursor(), a.count_route(&unimported));
    let mut tight = strings(&flag);
    tight.extend(strings(&[
        "--policy-name",
        "vpn-reject-soft",
        "--policy-source-file",
        &reject,
        "--import-policy",
        "vpn-reject-soft",
    ]));
    a.provision_flags(&with(&tight.iter().map(String::as_str).collect::<Vec<_>>()))
        .await?;
    a.wait_pat(tightened, reeval(), 30).await?;
    a.wait_n_route(&unimported, gone, 30).await?;
    a.assert_no_flap(&flaps).await?;
    if show().await?.contains("10.10.0.0/24") {
        bail!("a rejected VPN prefix is still in show bgp vpnv4");
    }

    log("accepting it again: both RDs return from the retained copies, no new refresh");
    let accepted = a.events.cursor();
    a.provision_flags(&with(&[
        "--soft-reconfiguration-inbound",
        "--import-policy",
        "accept-all",
    ]))
    .await?;
    a.wait_pat(accepted, reeval(), 30).await?;
    a.assert_no_flap(&flaps).await?;
    a.assert_no_pat(tightened, refresh_sent())?;
    let body = show().await?;
    if body.matches("10.10.0.0/24").collect::<Vec<_>>().len() != 2 {
        bail!("both RDs of 10.10.0.0/24 must be back: {body}");
    }
    Ok(())
}

/// `VPN_TABLE`'s routes from the `10.100.0.0/16` burst, over REST (20 000
/// `added route` lines overrun the harness's log follower).
async fn vpn_burst_in_table(a: &Router) -> anyhow::Result<usize> {
    Ok(a.routes_walk(VPN_TABLE, None)
        .await?
        .iter()
        .filter(|p| {
            p["prefix"]
                .as_str()
                .is_some_and(|s| s.starts_with("10.100."))
                && p["candidates"][0]["source"] == "Vpn"
        })
        .collect::<Vec<_>>()
        .len())
}

/// Polls until `vpn_burst_in_table` is `want`, for at most `secs`.
async fn wait_vpn_burst(a: &Router, want: usize, secs: u64) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    crate::poll::until(
        secs,
        &format!("{VPN_TABLE} holding {want} burst routes"),
        || async { Ok((vpn_burst_in_table(a).await? == want).then_some(())) },
    )
    .await?;
    log(format!(
        "{VPN_TABLE} holds {want} burst routes after {}s",
        started.elapsed().as_secs()
    ));
    Ok(())
}

/// `vpn`'s chunked stage (#715): GoBGP (restarted) announces
/// `VPN_CHUNKED_ROUTES` VPNv4 /32s, heavier than one `PushVpnRoutes` frame
/// (`VPN_PUSH_CHUNK`). Killing `VPN_TABLE`'s `nos-ribd` (only that one) makes
/// `nos-bgpd` resend the whole set as one `Full` on reconnect: two frames,
/// which the new `nos-ribd` must assemble and apply once. Killing `nos-bgpd`
/// instead would not do: without a graceful-restart deferral (the underlay
/// holds no BGP route here) a fresh `nos-bgpd` pushes an empty `Full` at once
/// and the routes come back as `Add`s. Removing the speaker then withdraws
/// them all.
async fn vpn_chunked(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    start_gobgp(w, &["l3vpn-ipv4-unicast"]).await?;
    let n = VPN_CHUNKED_ROUTES;
    log(format!("GoBGP announces {n} VPNv4 routes into {VPN_TABLE}"));
    let announce = format!(
        "seq 0 {} | xargs -P 16 -I{{}} sh -c 'i={{}}; gobgp global rib add -a vpnv4 \
         10.100.$((i/250)).$((i%250+1))/32 label 1000 rd 65001:9 rt 65000:1'",
        n - 1
    );
    let (code, out) = w.dock.exec("router-g", &["sh", "-c", &announce]).await?;
    if code != 0 {
        bail!("announcing the burst: exit {code}: {}", out.trim());
    }
    wait_vpn_burst(a, n, 600).await?;
    let _ = crate::logd_mem::sample(w, a, "vpn-burst").await;

    log(format!(
        "killing {VPN_TABLE}'s nos-ribd: the reconnect Full is chunked"
    ));
    let cur = a.events.cursor();
    w.dock
        .kill_process_matching("router-a", "nos-ribd", &format!("--table {VPN_TABLE} "))
        .await?;
    a.events
        .next(cur, "assembled chunked vpn snapshot", 120, |e| {
            matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
                if name == "assembled-chunked-vpn-route-snapshot"
                    && fields.iter().any(|(k, v)| k == "table" && v == VPN_TABLE)
                    && fields.iter().any(|(k, v)| k == "parts" && v == "2")
                    && fields.iter().any(|(k, v)| k == "routes"
                        && v.parse::<u64>().is_ok_and(|n| (20_000..21_000).contains(&n))))
        })
        .await?;
    wait_vpn_burst(a, n, 120).await?;
    let _ = crate::logd_mem::sample(w, a, "vpn-chunked").await;

    log("removing the speaker withdraws the whole burst");
    w.dock.container_remove("router-g").await;
    wait_vpn_burst(a, 0, 300).await
}

/// router-a's flags for the VPN phases: `evpn_flags` with VPNv4/VPNv6
/// toward GoBGP, and `VPN_TABLE` (RD `VPN_RD_A`, export RT `VPN_RD_A`)
/// importing `import_rt`.
pub(super) fn vpn_flags(import_rt: &str) -> Vec<String> {
    let mut f: Vec<String> = evpn_flags()
        .into_iter()
        .map(|f| match f.as_str() {
            "--evpn" => "--vpn".to_string(),
            "pg-evpn" => "pg-vpn".to_string(),
            _ => f,
        })
        .collect();
    f.extend(strings(&[
        "--vpn-table",
        VPN_TABLE,
        "--vpn-rd",
        VPN_RD_A,
        "--vpn-rt-export",
        VPN_RD_A,
        "--vpn-rt-import",
        import_rt,
    ]));
    f
}

/// VRF export (#580). GoBGP must see router-a's `VPN_TABLE` loopback
/// (`VPN_EXPORT_A`, a connected route) as a VPNv4 route with RD and RT
/// `VPN_RD_A`, label `VPN_LABEL` and next hop router-a's session address;
/// removing the route, then `vpn` itself, withdraws it, and setting `vpn`
/// again brings back the same label. Then two nos PEs (router-a, router-b,
/// VPNv4 between them) each export their own VRF route and import the
/// other's, PE next hop and label included.
pub async fn vpn_export(w: &mut World) -> anyhow::Result<()> {
    let with = |extra: &[&str]| {
        let mut f = vpn_flags("65000:1");
        f.extend(strings(extra));
        f
    };
    let add = ["--vpn-loopback-address", VPN_EXPORT_A];
    gobgp_speaker(
        w,
        with(&add),
        &["l3vpn-ipv4-unicast", "l3vpn-ipv6-unicast"],
        &[],
    )
    .await?;
    mpls_ready(w, &["router-a"]).await?;
    let a = w.a()?;
    let advertised = crate::events::RouteQ::keys(
        "vpn-route-advertised",
        [format!(
            "vpn route advertised peer={IP_G} family=vpnv4 rd={VPN_RD_A} prefix={VPN_EXPORT_A} labels=[{VPN_LABEL}] next_hop={IP_A}"
        )],
    );
    // start-ok: router-a is started by this phase: START is the phase start
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "sent-initial-snapshot-to-nos-bgpd",
            &[
                kv("table", VPN_TABLE),
                kv("bgp_instance", "r1"),
                kv("kind", "vpn"),
            ],
        ),
        60,
    )
    .await?;
    a.wait_n_route(&advertised, 0, 60).await?;
    let in_gobgp = format!("{VPN_RD_A}:{VPN_EXPORT_A}");
    let gobgp_until = |present: bool| gobgp_vpn_until(w, "vpnv4", &in_gobgp, present);
    let out = gobgp_until(true).await?;
    let line = out
        .lines()
        .find(|l| l.contains(&in_gobgp))
        .unwrap_or_default();
    for want in [
        &format!("[{VPN_LABEL}]"),
        IP_A.s(),
        &ASN_A.to_string(),
        VPN_RD_A,
    ] {
        if !line.contains(want) {
            bail!("GoBGP's route lacks {want}: {line}");
        }
    }
    if line.matches(VPN_RD_A).collect::<Vec<_>>().len() < 2 {
        bail!("GoBGP's route lacks the export RT {VPN_RD_A}: {line}");
    }

    log("removing the loopback address withdraws the VPN route");
    let withdrawn = crate::events::RouteQ::keys(
        "vpn-route-advertisement-withdrawn",
        [format!(
            "vpn route advertisement withdrawn peer={IP_G} family=vpnv4 rd={VPN_RD_A} prefix={VPN_EXPORT_A}"
        )],
    );
    let base = a.count_route(&withdrawn);
    a.provision_flags(&with(&["--vpn-loopback-remove-address", VPN_EXPORT_A]))
        .await?;
    a.wait_n_route(&withdrawn, base, 60).await?;
    gobgp_until(false).await?;

    log("unsetting vpn withdraws everything; setting it again keeps the label");
    let (b_adv, b_wd) = (a.count_route(&advertised), a.count_route(&withdrawn));
    a.provision_flags(&with(&add)).await?;
    a.wait_n_route(&advertised, b_adv, 60).await?;
    a.provision_flags(&with(&["--vpn-clear"])).await?;
    a.wait_n_route(&withdrawn, b_wd, 60).await?;
    gobgp_until(false).await?;
    let b_adv = a.count_route(&advertised);
    a.provision_flags(&with(&add)).await?;
    a.wait_n_route(&advertised, b_adv, 60).await?;
    gobgp_until(true).await?;

    // RFC 8326 (#860): `graceful-shutdown` re-advertises the VPN route with
    // 65535:0 (GoBGP prints it as `65535:0`, `graceful-shutdown` or `planned-shut`), live.
    log("graceful-shutdown tags the VPN export, session untouched");
    let flaps_a = a.bgp_flaps().await?;
    a.provision_flags(&with_gs(&with(&add))).await?;
    let last = std::cell::RefCell::new(String::new());
    let tagged = crate::poll::until(30, "GoBGP's VPN route carrying 65535:0", || async {
        let out = gobgp(w, &["global", "rib", "-a", "vpnv4"]).await?;
        let tagged = out.lines().any(|l| {
            l.contains(&in_gobgp)
                && (l.contains("65535:0")
                    || l.contains("graceful-shutdown")
                    || l.contains("planned-shut"))
        });
        *last.borrow_mut() = out;
        Ok(tagged.then_some(()))
    })
    .await;
    tagged.with_context(|| format!("GoBGP's rib: {}", last.borrow()))?;
    a.assert_no_flap(&flaps_a).await?;
    w.dock.container_remove("router-g").await;

    two_pes(w).await
}

fn with_gs(flags: &[String]) -> Vec<String> {
    let mut f = flags.to_vec();
    f.push("--graceful-shutdown".into());
    f
}

/// Polls GoBGP's `family` (`vpnv4`/`vpnv6`) table until it does (or no
/// longer does) hold `needle`; the last output.
async fn gobgp_vpn_until(
    w: &World,
    family: &str,
    needle: &str,
    present: bool,
) -> anyhow::Result<String> {
    let what = if present { "showed" } else { "dropped" };
    crate::poll::until(
        30,
        &format!("GoBGP's {family} rib {what} {needle}"),
        || async {
            let out = gobgp(w, &["global", "rib", "-a", family]).await?;
            Ok((out.contains(needle) == present).then_some(out))
        },
    )
    .await
}

/// `vpn_export`'s second half: router-a and router-b as two PEs over one
/// VPNv4/VPNv6 eBGP session, sharing RT `VPN_RT` with their own RDs.
async fn two_pes(w: &mut World) -> anyhow::Result<()> {
    log("two nos PEs export their VRF route and import each other's");
    let pe = |id: Id, rd: &str, address: &str| {
        let mut f = id.base_flags();
        f.extend(strings(&[
            "--vpn",
            "--vpn-table",
            VPN_TABLE,
            "--vpn-rd",
            rd,
            "--vpn-rt-export",
            VPN_RT,
            "--vpn-rt-import",
            VPN_RT,
            "--vpn-loopback-address",
            address,
        ]));
        f
    };
    w.start_many(vec![
        (A, Some(pe(A, VPN_RD_A, VPN_EXPORT_A)), &[]),
        (B, Some(pe(B, VPN_RD_B, VPN_EXPORT_B)), &[]),
    ])
    .await?;
    mpls_ready(w, &["router-a", "router-b"]).await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    let imported = |prefix: &str, rd: &str, pe: &str| {
        crate::events::RouteQ::keys("vpn-route-imported", [format!("vpn route imported table={VPN_TABLE} prefix={prefix} labels=[{VPN_LABEL}] rd={rd} next_hop={pe}")])
    };
    a.wait_n_route(&imported(VPN_EXPORT_B, VPN_RD_B, IP_B.s()), 0, 60)
        .await?;
    b.wait_n_route(&imported(VPN_EXPORT_A, VPN_RD_A, IP_A.s()), 0, 60)
        .await?;
    let body = vrf_routes(a).await?;
    if !body.contains(VPN_EXPORT_B.split('/').next().unwrap_or_default())
        || !body.contains("\"Vpn\"")
    {
        bail!("router-a's {VPN_TABLE} lacks router-b's VPN route: {body}");
    }
    if a.count_route(&imported(VPN_EXPORT_A, VPN_RD_A, IP_B.s())) > 0 {
        bail!("router-a imported its own export back");
    }
    Ok(())
}

/// `GET /v1/routes/<VPN_TABLE>` on router-a.
async fn vrf_routes(a: &Router) -> anyhow::Result<String> {
    // `GET /v1/routes/<table>` is paged (#713): walk it into the old array.
    Ok(serde_json::Value::Array(a.routes_walk(VPN_TABLE, None).await?).to_string())
}

/// `vpn-dataplane` (#581): RFC 4364 forwarding for real. router-a and
/// router-b are two PEs over one VPNv4 session on the shared network (the
/// MPLS core link, PEs adjacent, so the VPN label is the only one), each with
/// a CE host on its own network behind `eth1`, in `VPN_TABLE`. Each `nos-ribd`
/// installs its label's AF_MPLS pop route into the VRF and the other PE's
/// subnet as a labelled route (`encap mpls <label> via <PE> dev eth0
/// onlink`); the CEs ping each other across the MPLS link but not the core.
/// A label change re-programs both sides; unsetting `vpn` removes them.
pub async fn vpn_dataplane(w: &mut World) -> anyhow::Result<()> {
    vpn_dp_setup(w, false).await?;
    let (a, b) = (w.a()?, w.b()?);

    log("the CEs ping each other across the MPLS link");
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    ping_until(w, H_HOST, L3_HOST_IP_A.s(), 30).await?;

    log("the VRF does not reach the core: a CE cannot ping router-b's underlay address");
    host_sh(w, CE_HOST, &format!("ip route add {IP_B}/32 via {L3_GW_A}")).await?;
    let (code, out) = w
        .dock
        .exec(CE_HOST, &["ping", "-c", "2", "-W", "1", IP_B.s()])
        .await?;
    if code == 0 {
        bail!("{CE_HOST} reached {IP_B} through {VPN_TABLE}: {out}");
    }
    host_sh(w, CE_HOST, &format!("ip route del {IP_B}/32")).await?;

    // #1901: a restarted VRF `nos-ribd` gets the import again as a `Full`
    // built from `nos-bgpd`'s mirror; the startup hold (#1894) keeps every
    // route until all sources re-pushed, so "released, then nothing removed"
    // proves the `Full` was complete.
    log("router-a's VRF nos-ribd restarts: nos-bgpd resends the VPN import");
    let sent = pat(
        "sent-initial-vpn-snapshot-to-nos-ribd",
        &[kv("table", VPN_TABLE)],
    );
    let released = pat(
        "startup-hold-released",
        &[
            kv("table", VPN_TABLE),
            kv("reason", "\"all sources re-pushed\""),
        ],
    );
    let labelled_gone = dp_removed_labelled_pat(L3_SUBNET_B.s(), VPN_LABEL);
    let withdrawn = crate::events::RouteQ::keys(
        "vpn-route-withdrawn",
        [format!("vpn route withdrawn peer={IP_A}")],
    );
    let (cur_a, wd_b) = (a.events.cursor(), b.count_route(&withdrawn));
    w.dock
        .kill_process_matching("router-a", "nos-ribd", &format!("--table {VPN_TABLE} "))
        .await?;
    a.wait_pat(cur_a, &sent, 60).await?;
    a.wait_pat(cur_a, &released, 120).await?;
    // The release applies the table at once.
    a.assert_no_pat(cur_a, &labelled_gone)?;
    // The CE pings through again: router-b never saw a withdrawal on the way.
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    b.assert_count_route(&withdrawn, wd_b)?;

    log("router-b's label changes to 2000: both PEs re-program it");
    let new_label = 2000;
    let (cur_b, cur_a) = (b.events.cursor(), a.events.cursor());
    b.provision_flags(&dp_pe(
        B,
        VPN_RD_B,
        &format!("{L3_GW_B}/24"),
        &["--vpn-label", &new_label.to_string()],
    ))
    .await?;
    b.wait_pat(cur_b, dp_removed_pop_pat(VPN_LABEL), 60).await?;
    b.wait_pat(cur_b, dp_pop_pat(new_label), 60).await?;
    a.wait_pat(
        cur_a,
        dp_labelled_pat(L3_SUBNET_B.s(), new_label, IP_B.s()),
        60,
    )
    .await?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    ping_until(w, H_HOST, L3_HOST_IP_A.s(), 30).await?;

    log("router-b's vpn unset: its pop route and router-a's labelled route go");
    let gone = dp_removed_labelled_pat(L3_SUBNET_B.s(), new_label);
    let (cur_b, cur_a) = (b.events.cursor(), a.events.cursor());
    let clear = {
        let mut f = dp_base(B);
        f.extend(strings(&["--vpn-table", VPN_TABLE, "--vpn-clear"]));
        f
    };
    b.provision_flags(&clear).await?;
    b.wait_pat(cur_b, dp_removed_pop_pat(new_label), 60).await?;
    a.wait_pat(cur_a, &gone, 60).await?;
    let (code, _) = w
        .dock
        .exec(CE_HOST, &["ping", "-c", "2", "-W", "1", L3_HOST_IP_B.s()])
        .await?;
    if code == 0 {
        bail!("{CE_HOST} still reaches {L3_HOST_IP_B} after router-b's vpn was unset");
    }
    vpn_dp_teardown(w).await;
    Ok(())
}

/// `vpn-v6` (#582): VPN-IPv6 (RFC 4659) for real, the IPv6 twin of the VPN
/// phases, over an IPv4 session so the next hop is IPv4-mapped.
/// First against GoBGP (an `ipv6-l3vpn` route with a mapped next hop is
/// imported into `VPN_TABLE`, its PE resolved in the IPv4 underlay; router-a's
/// VRF loopback reaches GoBGP with RD, RT, label and next hop), then on two nos
/// PEs with IPv6 CE hosts: the labelled route is installed for an `AF_INET6`
/// destination and the hosts ping6 each other over the VPN label.
pub async fn vpn_v6(w: &mut World) -> anyhow::Result<()> {
    let mut flags = vpn_flags("65000:1");
    flags.extend(strings(&["--vpn-loopback-address", VPN6_EXPORT_A]));
    gobgp_speaker(w, flags, &["l3vpn-ipv4-unicast", "l3vpn-ipv6-unicast"], &[]).await?;
    mpls_ready(w, &["router-a"]).await?;
    let a = w.a()?;
    // start-ok: `gobgp_speaker` started router-a just now: one session, one such event.
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "address-families-negotiated",
            &[kv("peer", IP_G.s()), kv("families", "~\"vpnv6\"")],
        ),
        60,
    )
    .await?;

    log("GoBGP's VPNv6 route (IPv4-mapped next hop) is imported, its PE resolved over IPv4");
    let prefix = "2001:db8:10::/48";
    gobgp(
        w,
        &[
            "global", "rib", "add", "-a", "vpnv6", prefix, "label", "300", "rd", "65001:1", "rt",
            "65000:1",
        ],
    )
    .await?;
    a.wait_n_route(&crate::events::RouteQ::keys("vpn-route-learned", [format!("vpn route learned peer={IP_G} family=vpnv6 rd=65001:1 prefix={prefix} labels=[300] next_hop={IP_G}")]), 0, 60)
    .await?;
    a.wait_n_route(&crate::events::RouteQ::keys("vpn-route-imported", [format!("vpn route imported table={VPN_TABLE} prefix={prefix} labels=[300] rd=65001:1 next_hop={IP_G}")]), 0, 60)
    .await?;
    let body = vrf_routes_with(a, prefix).await?;
    let table: serde_json::Value = serde_json::from_str(&body)?;
    let route = table
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["prefix"] == prefix)
        .and_then(|p| p["candidates"].get(0))
        .with_context(|| format!("{VPN_TABLE} has no {prefix}: {body}"))?;
    if route["source"] != "Vpn"
        || route["vpn"][0]["pe_next_hop"] != IP_G.s()
        || route["gateways"][0] != IP_G.s()
        || route["mpls_labels"] != serde_json::json!([[300]])
    {
        bail!("{VPN_TABLE}'s {prefix} is not the imported VPNv6 route (IPv4 PE, IPv4 gateway): {route}");
    }

    log("router-a's VRF loopback is a VPNv6 route for GoBGP, next hop the session address");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-advertised",
            [format!(
                "vpn route advertised peer={IP_G} family=vpnv6 rd={VPN_RD_A} prefix={VPN6_EXPORT_A} labels=[{VPN_LABEL}] next_hop={IP_A}"
            )],
        ),
        0,
        60,
    )
    .await?;
    let in_gobgp = format!("{VPN_RD_A}:{VPN6_EXPORT_A}");
    let out = gobgp_vpn_until(w, "vpnv6", &in_gobgp, true).await?;
    let line = out
        .lines()
        .find(|l| l.contains(&in_gobgp))
        .unwrap_or_default();
    for want in [
        &format!("[{VPN_LABEL}]"),
        IP_A.s(),
        &ASN_A.to_string(),
        VPN_RD_A,
    ] {
        if !line.contains(want) {
            bail!("GoBGP's VPNv6 route lacks {want}: {line}");
        }
    }
    if line.matches(VPN_RD_A).map(|_| 1).sum::<usize>() < 2 {
        bail!("GoBGP's VPNv6 route lacks the export RT {VPN_RD_A}: {line}");
    }
    w.dock.container_remove("router-g").await;

    log("two nos PEs with IPv6 CE hosts: ping6 both ways over the VPN label");
    vpn_dp_setup(w, true).await?;
    let (a, b) = (w.a()?, w.b()?);
    ping_until(w, CE_HOST, L3V6_HOST_B.s(), 30).await?;
    ping_until(w, H_HOST, L3V6_HOST_A.s(), 30).await?;

    log("router-b's vpn unset: the IPv6 labelled route goes and the ping stops");
    let gone = dp_removed_labelled_pat(L3V6_SUBNET_B.s(), VPN_LABEL);
    let cur = a.events.cursor();
    let clear = {
        let mut f = dp_base(B);
        f.extend(strings(&["--vpn-table", VPN_TABLE, "--vpn-clear"]));
        f
    };
    b.provision_flags(&clear).await?;
    a.wait_pat(cur, &gone, 60).await?;
    let (code, _) = w
        .dock
        .exec(CE_HOST, &["ping", "-c", "2", "-W", "1", L3V6_HOST_B.s()])
        .await?;
    if code == 0 {
        bail!("{CE_HOST} still reaches {L3V6_HOST_B} after router-b's vpn was unset");
    }
    vpn_dp_teardown(w).await;
    Ok(())
}

/// router-c as `vpn-multipath` runs it: in router-b's AS, so a sees the same
/// neighbouring AS on both paths (the multipath eligibility rule).
const C_IN_AS_B: Id = Id { asn: ASN_B, ..C };

/// `vpn-multipath` (#595): VPN import multipath for real. router-a imports
/// `L3_SUBNET_B` into `VPN_TABLE` from router-b and router-c (one AS, one RT,
/// two RDs, labels 3001 and 3002) with `maximum-paths 2`: its `nos-ribd`
/// installs ONE labelled route with both next hops and both labels, and the
/// CE behind a pings the host behind b and c. router-c then unsets `vpn`: the
/// route is replaced in place by one with router-b's hop alone (#598: one
/// `NLM_F_REPLACE`, no `removed labelled route`), and re-provisioning it grows
/// the route back the same way. A continuous ping from the CE across both
/// changes loses nothing.
pub async fn vpn_multipath(w: &mut World) -> anyhow::Result<()> {
    const LABEL_B: &str = "3001";
    const LABEL_C: &str = "3002";
    const RD_C: &str = "65000:300";
    w.start_many(vec![
        (A, Some(dp_base(A)), &[]),
        (B, Some(dp_base(B)), &[]),
        (C_IN_AS_B, Some(dp_base(C_IN_AS_B)), &[]),
    ])
    .await?;
    mpls_ready(w, &["router-a", "router-b", "router-c"]).await?;

    log("a CE host behind router-a, a host behind both router-b and router-c");
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for net in [NET_L3_A, NET_L3_B] {
        if !w.dock.network_exists(net).await {
            let subnet = if net == NET_L3_A {
                L3_SUBNET_A.s()
            } else {
                L3_SUBNET_B.s()
            };
            w.dock.network_create(net, &[subnet], false).await?;
        }
    }
    let gw_c = crate::lab::Addr("198.18.2.3").s();
    w.dock
        .network_connect_ip(NET_L3_A, "router-a", L3_GW_A.s())
        .await?;
    w.dock
        .network_connect_ip(NET_L3_B, "router-b", L3_GW_B.s())
        .await?;
    w.dock
        .network_connect_ip(NET_L3_B, "router-c", gw_c)
        .await?;
    for (host, net, ip, other, gw) in [
        (
            CE_HOST,
            NET_L3_A,
            L3_HOST_IP_A.s(),
            L3_SUBNET_B.s(),
            L3_GW_A.s(),
        ),
        (
            H_HOST,
            NET_L3_B,
            L3_HOST_IP_B.s(),
            L3_SUBNET_A.s(),
            L3_GW_B.s(),
        ),
    ] {
        w.dock.start_host(host, HOST_IMAGE, net).await?;
        host_sh(
            w,
            host,
            &format!(
                "set -e; ip addr flush dev eth0; ip addr add {ip}/24 dev eth0; \
                 ip route add {other} via {gw}"
            ),
        )
        .await?;
    }

    log("router-a peers router-b and router-c (one AS) with maximum-paths 2; all three export their VRF");
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let cur = a.events.cursor();
    let pe_a = |group: &str, peer: &str| {
        let mut flags = dp_pe(
            A,
            VPN_RD_A,
            &format!("{L3_GW_A}/24"),
            &["--maximum-paths", "2"],
        );
        let at = flags
            .iter()
            .position(|x| x == "--peer")
            .expect("base flags");
        flags[at + 1] = peer.to_string();
        flags.extend(strings(&["--peer-group", group]));
        flags
    };
    a.provision_flags(&pe_a("pg1", IP_B.s())).await?;
    a.provision_flags(&pe_a("pg-c", IP_C.s())).await?;
    b.provision_flags(&dp_pe(
        B,
        VPN_RD_B,
        &format!("{L3_GW_B}/24"),
        &["--vpn-label", LABEL_B],
    ))
    .await?;
    c.provision_flags(&dp_pe(
        C_IN_AS_B,
        RD_C,
        &format!("{gw_c}/24"),
        &["--vpn-label", LABEL_C],
    ))
    .await?;

    log("router-a installs ONE labelled route with both next hops and both labels");
    let both = pat(
        "installed-labelled-route",
        &[
            kv("prefix", L3_SUBNET_B.s()),
            kv("labels", &format!("[[{LABEL_B}], [{LABEL_C}]]")),
            kv("gateway", &format!("{IP_B},{IP_C}")),
        ],
    );
    a.wait_pat(cur, &both, 60).await?;
    // #1587: labelled hops are one nexthop group, each member with its encap.
    a.wait_pat(
        cur,
        pat(
            "installed-labelled-route",
            &[
                kv("prefix", L3_SUBNET_B.s()),
                kv("gateway", &format!("{IP_B},{IP_C}")),
                kv("nexthop_group", ""),
            ],
        ),
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "installed-nexthop-group",
            ["installed nexthop group".to_string()],
        ),
        0,
        60,
    )
    .await?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    ping_until(w, H_HOST, L3_HOST_IP_A.s(), 30).await?;

    log("router-c unsets vpn: the route shrinks to router-b's hop");
    let single = pat(
        "installed-labelled-route",
        &[
            kv("prefix", L3_SUBNET_B.s()),
            kv("labels", &format!("[[{LABEL_B}]]")),
            kv("gateway", IP_B.s()),
            kv("replaced", "true"),
        ],
    );
    let removed = pat("removed-labelled-route", &[kv("prefix", L3_SUBNET_B.s())]);
    let both = pat(
        "installed-labelled-route",
        &[
            kv("prefix", L3_SUBNET_B.s()),
            kv("labels", &format!("[[{LABEL_B}], [{LABEL_C}]]")),
            kv("gateway", &format!("{IP_B},{IP_C}")),
            kv("replaced", "true"),
        ],
    );
    let cur = a.events.cursor();
    // Every change of the set below is a replace: a loss-free ping proves
    // the route never left the table.
    host_sh(
        w,
        CE_HOST,
        &format!(
            "nohup ping -i 0.2 -c 100000 {L3_HOST_IP_B} > /tmp/ping.out 2>&1 & echo $! > /tmp/ping.pid"
        ),
    )
    .await?;
    let (a, c) = (w.a()?, w.c()?);
    let mut clear = dp_base(C_IN_AS_B);
    clear.extend(strings(&["--vpn-table", VPN_TABLE, "--vpn-clear"]));
    c.provision_flags(&clear).await?;
    a.wait_pat(cur, &single, 60).await?;
    a.assert_no_pat(cur, &removed)?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    ping_until(w, H_HOST, L3_HOST_IP_A.s(), 30).await?;

    log("router-c sets vpn again: the route grows back to both hops, in place");
    let (a, c) = (w.a()?, w.c()?);
    c.provision_flags(&dp_pe(
        C_IN_AS_B,
        RD_C,
        &format!("{gw_c}/24"),
        &["--vpn-label", LABEL_C],
    ))
    .await?;
    a.wait_pat(cur, &both, 60).await?;
    a.assert_no_pat(cur, &removed)?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;

    let out = host_sh(w, CE_HOST, "kill -INT $(cat /tmp/ping.pid)").await?;
    drop(out);
    // ping prints its summary on the interrupt.
    let out = crate::poll::until(30, "ping prints its summary", || async {
        let out = host_sh(w, CE_HOST, "cat /tmp/ping.out").await?;
        Ok(out.contains("packet loss").then_some(out))
    })
    .await?;
    if !out.contains(" 0% packet loss") {
        bail!("the CE lost packets while the route was replaced:\n{out}");
    }

    w.dock.network_disconnect(NET_L3_B, "router-c").await;
    vpn_dp_teardown(w).await;
    w.remove(C).await;
    Ok(())
}

/// A label's AF_MPLS pop route install.
fn dp_pop_pat(label: u32) -> Pat {
    pat(
        "installed-mpls-pop-route",
        &[kv("table", VPN_TABLE), kv("label", &label.to_string())],
    )
}

/// A label's AF_MPLS pop route removal.
fn dp_removed_pop_pat(label: u32) -> Pat {
    pat(
        "removed-mpls-pop-route",
        &[kv("table", VPN_TABLE), kv("label", &label.to_string())],
    )
}

/// The labelled route to `prefix` via the PE `pe`.
fn dp_labelled_pat(prefix: &str, label: u32, pe: &str) -> Pat {
    pat(
        "installed-labelled-route",
        &[
            kv("prefix", prefix),
            kv("labels", &format!("[[{label}]]")),
            kv("gateway", pe),
        ],
    )
}

/// The typed removal of the labelled route to `prefix` pushing `label`.
fn dp_removed_labelled_pat(prefix: &str, label: u32) -> Pat {
    pat(
        "removed-labelled-route",
        &[kv("prefix", prefix), kv("labels", &format!("[[{label}]]"))],
    )
}

/// `vrf_routes` once it holds `needle` (the import event precedes `nos-ribd`'s install).
async fn vrf_routes_with(a: &Router, needle: &str) -> anyhow::Result<String> {
    crate::poll::until(
        crate::router::TICK_FLOOR_SECS,
        &format!("{VPN_TABLE} holds {needle}"),
        || async {
            let body = vrf_routes(a).await?;
            Ok(body.contains(needle).then_some(body))
        },
    )
    .await
}

/// A data-plane PE's base flags: the session to the other PE and `--vpn`.
pub(super) fn dp_base(id: Id) -> Vec<String> {
    let mut f = id.base_flags();
    f.push("--vpn".into());
    f
}

/// A data-plane PE's whole config: `dp_base` plus `VPN_TABLE` (its RD, the
/// shared RT both ways) with its CE-facing `eth1` in it at `l3_address`
/// (`--l3vni-interface` only puts eth1 in the table here: no L3 VNI).
pub(super) fn dp_pe(id: Id, rd: &str, l3_address: &str, extra: &[&str]) -> Vec<String> {
    let mut f = dp_base(id);
    f.extend(strings(&[
        "--vpn-table",
        VPN_TABLE,
        "--vpn-rd",
        rd,
        "--vpn-rt-export",
        VPN_RT,
        "--vpn-rt-import",
        VPN_RT,
        "--l3vni-table",
        VPN_TABLE,
        "--l3vni-interface",
        "eth1",
        "--l3vni-address",
        l3_address,
    ]));
    f.extend(strings(extra));
    f
}

/// The operator's part of an MPLS PE (docker mounts /proc/sys read-only, so
/// `nos-ribd` only reads these): label space (it withholds a VRF's export
/// without it), MPLS input on every interface that exists now, forwarding. Per container start.
pub(crate) async fn mpls_ready(w: &World, routers: &[&str]) -> anyhow::Result<()> {
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    for router in routers {
        netns(
            w,
            router,
            &[
                "sh",
                "-c",
                "echo 1048575 > /proc/sys/net/mpls/platform_labels; \
                 for f in /proc/sys/net/mpls/conf/*/input; do echo 1 > $f; done; \
                 echo 1 > /proc/sys/net/ipv4/ip_forward; \
                 echo 1 > /proc/sys/net/ipv6/conf/all/forwarding",
            ],
        )
        .await?;
    }
    Ok(())
}

/// `vpn-dataplane`/`vpn-v6`'s topology, up and converged: router-a and
/// router-b as VPN PEs, a CE host (`CE_HOST`, `H_HOST`) on its own docker
/// network behind each PE's `eth1` in `VPN_TABLE`, the MPLS sysctls set, and
/// each PE with the other's CE subnet installed as a labelled route.
/// `v6` gives the CEs IPv6 addresses (and the PEs IPv6 `eth1` addresses)
/// instead of IPv4: the VPN session itself stays IPv4.
async fn vpn_dp_setup(w: &mut World, v6: bool) -> anyhow::Result<()> {
    vpn_dp_setup_with(w, v6, None).await.map(|_| ())
}

/// `vpn_dp_setup`, with `srv6` the PEs export over `SRv6` (#1862,
/// `super::srv6`) instead of MPLS: no label waits, the `SRv6` sysctls instead
/// of the MPLS ones, a locator and the given underlay (IS-IS or `OSPFv3`,
/// #2029) in each PE's config. Returns each PE's event cursor from before the
/// PE config, so a caller can wait on what the setup caused.
pub(super) async fn vpn_dp_setup_with(
    w: &mut World,
    v6: bool,
    srv6: Option<super::srv6::Underlay>,
) -> anyhow::Result<(crate::events::Cursor, crate::events::Cursor)> {
    w.start_many(vec![(A, Some(dp_base(A)), &[]), (B, Some(dp_base(B)), &[])])
        .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;

    if srv6.is_some() {
        super::srv6::srv6_ready(w, &["router-a", "router-b"]).await?;
    } else {
        mpls_ready(w, &["router-a", "router-b"]).await?;
    }

    log("a CE host behind each PE, each on its own network and subnet");
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    // (network, docker subnets, router, docker address, host, host address,
    // the other site's subnet, the PE's eth1 address)
    let v4 = |net, subnet, router, gw: &str, host, ip, other| {
        (
            net,
            vec![subnet],
            router,
            gw.to_string(),
            host,
            ip,
            other,
            format!("{gw}/24"),
        )
    };
    let v6s = |net, subnet, subnet6, router, gw: &str, gw6: &str, host, ip, other| {
        (
            net,
            vec![subnet, subnet6],
            router,
            gw.to_string(),
            host,
            ip,
            other,
            format!("{gw6}/64"),
        )
    };
    let sites = if v6 {
        [
            v6s(
                NET_L3_A,
                L3_SUBNET_A.s(),
                L3V6_SUBNET_A.s(),
                "router-a",
                L3_GW_A.s(),
                L3V6_GW_A.s(),
                CE_HOST,
                L3V6_HOST_A.s(),
                L3V6_SUBNET_B.s(),
            ),
            v6s(
                NET_L3_B,
                L3_SUBNET_B.s(),
                L3V6_SUBNET_B.s(),
                "router-b",
                L3_GW_B.s(),
                L3V6_GW_B.s(),
                H_HOST,
                L3V6_HOST_B.s(),
                L3V6_SUBNET_A.s(),
            ),
        ]
    } else {
        [
            v4(
                NET_L3_A,
                L3_SUBNET_A.s(),
                "router-a",
                L3_GW_A.s(),
                CE_HOST,
                L3_HOST_IP_A.s(),
                L3_SUBNET_B.s(),
            ),
            v4(
                NET_L3_B,
                L3_SUBNET_B.s(),
                "router-b",
                L3_GW_B.s(),
                H_HOST,
                L3_HOST_IP_B.s(),
                L3_SUBNET_A.s(),
            ),
        ]
    };
    for (net, subnets, router, gw, host, ip, other, _) in &sites {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, subnets, v6).await?;
        }
        w.dock.network_connect_ip(net, router, gw).await?;
        w.dock.start_host(host, HOST_IMAGE, net).await?;
        let script = if v6 {
            let gw6 = if *router == "router-a" {
                L3V6_GW_A.s()
            } else {
                L3V6_GW_B.s()
            };
            format!(
                "set -e; ip addr flush dev eth0; ip -6 addr add {ip}/64 dev eth0 nodad; \
                 ip -6 route add {other} via {gw6}"
            )
        } else {
            format!(
                "set -e; ip addr flush dev eth0; ip addr add {ip}/24 dev eth0; \
                 ip route add {other} via {gw}"
            )
        };
        host_sh(w, host, &script).await?;
    }

    log("each PE's VRF gets vpn and its CE-facing eth1");
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    if let Some(underlay) = srv6 {
        let (fa, fb) = (
            super::srv6::pe_flags(0, underlay),
            super::srv6::pe_flags(1, underlay),
        );
        let (ra, rb): (Vec<&str>, Vec<&str>) = (
            fa.iter().map(String::as_str).collect(),
            fb.iter().map(String::as_str).collect(),
        );
        a.provision_flags(&dp_pe(A, VPN_RD_A, &sites[0].7, &ra))
            .await?;
        b.provision_flags(&dp_pe(B, VPN_RD_B, &sites[1].7, &rb))
            .await?;
        super::srv6::wait_up(a, b, (ca, cb), (sites[0].6, sites[1].6)).await?;
    } else {
        a.provision_flags(&dp_pe(A, VPN_RD_A, &sites[0].7, &[]))
            .await?;
        b.provision_flags(&dp_pe(B, VPN_RD_B, &sites[1].7, &[]))
            .await?;
        a.wait_pat(ca, dp_pop_pat(VPN_LABEL), 60).await?;
        b.wait_pat(cb, dp_pop_pat(VPN_LABEL), 60).await?;
        a.wait_pat(ca, dp_labelled_pat(sites[0].6, VPN_LABEL, IP_B.s()), 60)
            .await?;
        b.wait_pat(cb, dp_labelled_pat(sites[1].6, VPN_LABEL, IP_A.s()), 60)
            .await?;
    }
    if v6 {
        // #1969: the PE's eth1 address (`nos-interfaced`) can land after the CE's
        // first NS: the CE's neighbour entry for the PE then sits in FAILED, the
        // kernel skips that router for the `via` route and falls back to docker's
        // default gateway for 10-25 s. Ping the on-link PE address first.
        for (host, gw6) in [(CE_HOST, L3V6_GW_A), (H_HOST, L3V6_GW_B)] {
            ping_until(w, host, gw6.s(), 30).await?;
        }
    }
    Ok((ca, cb))
}

/// Removes `vpn_dp_setup`'s hosts and networks.
pub(super) async fn vpn_dp_teardown(w: &World) {
    for host in [CE_HOST, H_HOST] {
        w.dock.container_remove(host).await;
    }
    for (net, router) in [(NET_L3_A, "router-a"), (NET_L3_B, "router-b")] {
        w.dock.network_disconnect(net, router).await;
        w.dock.network_remove(net).await;
    }
}

/// `vpn`'s Site of Origin (RFC 4364 section 7, #582) and RPL steps, on top of
/// `vrf_import`'s state (`flags("65000:1")` provisioned, GoBGP peering). GoBGP
/// cannot put a Site of Origin on a VPN route from its CLI, so a global import
/// policy adds `soo:65001:77` to 10.30.0.0/24 and `soo:65001:99` to 10.31.0.0/24
/// as they are injected, and 10.40.0.0/24 carries a foreign RT.
///
/// Setting `vpn site-of-origin 65001:77` on `VPN_TABLE` must skip 10.30.0.0/24
/// (log, not in `show route`, the SoO shown by `show bgp vpnv4`) and still
/// import 10.31.0.0/24; the VRF loopback exported to GoBGP carries the SoO;
/// clearing it imports 10.30.0.0/24. A peer-group import policy adding
/// `rt(65000:1)` imports 10.40.0.0/24, removing it unimports it.
async fn vpn_soo_and_policy(w: &World, flags: &dyn Fn(&str) -> Vec<String>) -> anyhow::Result<()> {
    let a = w.a()?;
    let soo = "65001:77";
    let with = |extra: &[&str]| {
        let mut f = flags("65000:1");
        f.extend(strings(&["--vpn-loopback-address", VPN_EXPORT_A]));
        f.extend(strings(extra));
        f
    };
    let imported = |p: &str| {
        crate::events::RouteQ::keys(
            "vpn-route-imported",
            [format!("vpn route imported table={VPN_TABLE} prefix={p}")],
        )
    };

    log("GoBGP tags 10.30.0.0/24 with SoO 65001:77 and 10.31.0.0/24 with 65001:99");
    for (set, prefix, value) in [
        ("ps77", "10.30.0.0/24", "65001:77"),
        ("ps99", "10.31.0.0/24", "65001:99"),
    ] {
        let st = format!("st{}", &set[2..]);
        let community = format!("soo:{value}");
        for args in [
            vec!["policy", "prefix", "add", set, prefix],
            vec![
                "policy",
                "statement",
                &st,
                "add",
                "condition",
                "prefix",
                set,
            ],
            vec![
                "policy",
                "statement",
                &st,
                "add",
                "action",
                "ext-community",
                "add",
                &community,
            ],
            vec!["policy", "statement", &st, "add", "action", "accept"],
        ] {
            gobgp(w, &args).await?;
        }
    }
    gobgp(w, &["policy", "add", "psoo", "st77", "st99"]).await?;
    gobgp(
        w,
        &[
            "global", "policy", "import", "add", "psoo", "default", "accept",
        ],
    )
    .await?;

    log("vpn site-of-origin 65001:77 on the VRF");
    let advertised = crate::events::RouteQ::keys(
        "vpn-route-advertised",
        [format!(
            "vpn route advertised peer={IP_G} family=vpnv4 rd={VPN_RD_A} prefix={VPN_EXPORT_A}"
        )],
    );
    let adv_before = a.count_route(&advertised);
    a.provision_flags(&with(&["--vpn-site-of-origin", soo]))
        .await?;
    for (prefix, label) in [("10.30.0.0/24", "500"), ("10.31.0.0/24", "501")] {
        gobgp(
            w,
            &[
                "global", "rib", "add", "-a", "vpnv4", prefix, "label", label, "rd", "65001:4",
                "rt", "65000:1",
            ],
        )
        .await?;
    }
    a.wait_n_route(&crate::events::RouteQ::keys("vpn-route-skipped-by-site-of-origin", [format!("vpn route skipped by site of origin table={VPN_TABLE} rd=65001:4 prefix=10.30.0.0/24 soo={soo}")]), 0, 60)
    .await?;
    a.wait_n_route(&imported("10.31.0.0/24"), 0, 60).await?;
    // The import event precedes `nos-ribd` installing the route: poll.
    let table = vrf_routes_with(a, "10.31.0.0/24").await?;
    if table.contains("10.30.0.0/24") || !table.contains("10.31.0.0/24") {
        bail!("{VPN_TABLE} must lack the own-SoO route and hold the foreign-SoO one: {table}");
    }
    let shown = a
        .rest_expect(Method::GET, "/v1/bgp/vpnv4?rd=65001:4", None, 200)
        .await?;
    for want in [
        format!("\"site_of_origin\":\"{soo}\""),
        "\"site_of_origin\":\"65001:99\"".to_string(),
    ] {
        if !shown.contains(&want) {
            bail!("show bgp vpnv4 lacks {want}: {shown}");
        }
    }

    log("the exported VRF loopback carries the SoO to GoBGP");
    // Bisects a failure: bgpd never advertised it vs GoBGP dropped it (#746).
    a.wait_n_route(&advertised, adv_before, 30).await?;
    let in_gobgp = format!("{VPN_RD_A}:{VPN_EXPORT_A}");
    gobgp_vpn_until(w, "vpnv4", &in_gobgp, true).await?;
    let json: serde_json::Value =
        serde_json::from_str(&gobgp(w, &["global", "rib", "-a", "vpnv4", "-j"]).await?)?;
    let has_soo = json[&in_gobgp][0]["attrs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|attr| attr["type"] == 16)
        .flat_map(|attr| attr["value"].as_array().into_iter().flatten())
        .any(|ec| ec["subtype"] == 3 && ec["value"] == soo);
    if !has_soo {
        bail!("GoBGP's {in_gobgp} lacks SoO {soo}: {}", json[&in_gobgp]);
    }

    log("clearing the SoO imports the held route");
    let base = a.count_route(&imported("10.30.0.0/24"));
    a.provision_flags(&with(&[])).await?;
    a.wait_n_route(&imported("10.30.0.0/24"), base, 30).await?;

    log("a peer-group import policy adds the VRF's RT to a route with a foreign one");
    let steered = "10.40.0.0/24";
    gobgp(
        w,
        &[
            "global", "rib", "add", "-a", "vpnv4", steered, "label", "600", "rd", "65001:6", "rt",
            "65000:99",
        ],
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-learned",
            [format!(
                "vpn route learned peer={IP_G} family=vpnv4 rd=65001:6 prefix={steered}"
            )],
        ),
        0,
        60,
    )
    .await?;
    let base = a.count_route(&imported(steered));
    a.assert_count_route(&imported(steered), base)?;
    let file = policy_file(
        "vpn-rt-steer",
        "this.bgp.extended_communities.add(rt(65000:1))\naccept\n",
    )?;
    a.provision_flags(&with(&[
        "--policy-name",
        "vpn-rt-steer",
        "--policy-source-file",
        &file,
        "--import-policy",
        "vpn-rt-steer",
    ]))
    .await?;
    a.wait_n_route(&imported(steered), base, 60).await?;
    log("removing the policy unimports it again");
    let unimported = crate::events::RouteQ::keys(
        "vpn-route-unimported",
        [format!(
            "vpn route unimported table={VPN_TABLE} prefix={steered}"
        )],
    );
    let base = a.count_route(&unimported);
    // A policy change is a route refresh (#629), not a restart: GoBGP's other
    // routes never left, so there is nothing to wait for but the unimport.
    a.provision_flags(&with(&[])).await?;
    a.wait_n_route(&unimported, base, 60).await
}

/// `vpn`'s VRF import part (#579), with GoBGP holding 10.10.0.0/24 under
/// RDs 65001:1/65001:2 (labels 100/200) and 2001:db8:10::/48 (label 300),
/// all with RT 65000:1; `flags(rt)` is router-a's provisioning importing `rt`.
async fn vrf_import(w: &World, flags: &dyn Fn(&str) -> Vec<String>) -> anyhow::Result<()> {
    let a = w.a()?;
    let imported = |p: &str, labels: &str, rd: &str| {
        crate::events::RouteQ::keys(
            "vpn-route-imported",
            [format!(
                "re:vpn route imported table={VPN_TABLE} prefix={p} labels=\\[{labels}\\] rd={rd} next_hop={IP_G}"
            )],
        )
    };
    // The two RDs compete for one VRF prefix: either may win.
    let (v4, v6) = (
        imported("10.10.0.0/24", "[12]00", "65001:[12]"),
        imported("2001:db8:10::/48", "300", "65001:1"),
    );
    a.wait_n_route(&v4, 0, 60).await?;
    a.wait_n_route(&v6, 0, 60).await?;
    let body = vrf_routes(a).await?;
    let table: serde_json::Value = serde_json::from_str(&body)?;
    let vpn = table
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["prefix"] == "10.10.0.0/24")
        .and_then(|p| p["candidates"].get(0))
        .with_context(|| format!("{VPN_TABLE} has no 10.10.0.0/24: {body}"))?;
    let labels = vpn["mpls_labels"].to_string();
    if vpn["source"] != "Vpn"
        || !(labels == "[[100]]" || labels == "[[200]]")
        || vpn["vpn"][0]["pe_next_hop"] != IP_G.s()
        || vpn["gateways"][0] != IP_G.s()
    {
        bail!("{VPN_TABLE}'s 10.10.0.0/24 is not the imported VPN route: {vpn}");
    }

    log("a route with a foreign RT is not imported");
    let foreign = "10.20.0.0/24";
    let foreign_in = crate::events::RouteQ::keys(
        "vpn-route-imported",
        [format!(
            "vpn route imported table={VPN_TABLE} prefix={foreign}"
        )],
    );
    let base = a.count_route(&foreign_in);
    let add_foreign = [
        "global", "rib", "add", "-a", "vpnv4", foreign, "label", "400", "rd", "65001:3", "rt",
        "65000:99",
    ];
    gobgp(w, &add_foreign).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "vpn-route-learned",
            [format!(
                "vpn route learned peer={IP_G} family=vpnv4 rd=65001:3 prefix={foreign}"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.assert_count_route(&foreign_in, base)?;
    if vrf_routes(a).await?.contains(foreign) {
        bail!("{VPN_TABLE} imported {foreign} without a matching RT");
    }

    log("moving the import RT to 65000:99 over REST");
    let out = |p: &str| {
        crate::events::RouteQ::keys(
            "vpn-route-unimported",
            [format!("vpn route unimported table={VPN_TABLE} prefix={p}")],
        )
    };
    let (out4, b_out) = (out("10.10.0.0/24"), a.count_route(&out("10.10.0.0/24")));
    a.provision_flags(&flags("65000:99")).await?;
    a.wait_n_route(&foreign_in, base, 30).await?;
    a.wait_n_route(&out4, b_out, 30).await?;

    log("withdrawing the foreign-RT route unimports it");
    let (gone, b_gone) = (out(foreign), a.count_route(&out(foreign)));
    gobgp(
        w,
        &[
            "global", "rib", "del", "-a", "vpnv4", foreign, "label", "400", "rd", "65001:3",
        ],
    )
    .await?;
    a.wait_n_route(&gone, b_gone, 30).await?;

    log("restoring the import RT 65000:1");
    let (b4, b6) = (a.count_route(&v4), a.count_route(&v6));
    a.provision_flags(&flags("65000:1")).await?;
    a.wait_n_route(&v4, b4, 30).await?;
    a.wait_n_route(&v6, b6, 30).await
}

/// RFC 7432 EVPN, receive side. No NOS router originates EVPN yet, so an
/// independent implementation does: GoBGP announces one MAC/IP (Type 2) and
/// one Inclusive Multicast (Type 3) route, with a Route Target and the VXLAN
/// Encapsulation community, to router-a. Router-a must negotiate AFI 25 /
/// SAFI 70 (its peer-group's only family besides IPv4 unicast), decode both,
/// hold them per peer, serve them on `show bgp evpn`, and drop them on an
/// explicit withdrawal and, for what is left, when the session goes away.
pub async fn evpn(w: &mut World) -> anyhow::Result<()> {
    evpn_speaker(w, &[]).await?;
    let a = w.a()?;

    let (mac, ip, rd, rt) = ("aa:bb:cc:00:00:01", "192.0.2.10", "65010:1", "65010:10000");
    gobgp(
        w,
        &[
            "global", "rib", "add", "-a", "evpn", "macadv", mac, ip, "etag", "0", "label", "10000",
            "rd", rd, "rt", rt, "encap", "vxlan",
        ],
    )
    .await?;
    gobgp(
        w,
        &[
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "multicast",
            IP_G.s(),
            "etag",
            "0",
            "rd",
            rd,
            "rt",
            rt,
            "encap",
            "vxlan",
        ],
    )
    .await?;

    let learned = |t: u8| {
        crate::events::RouteQ::keys(
            "evpn-route-learned",
            [format!("evpn route learned peer={IP_G} route_type={t}")],
        )
    };
    let withdrawn = |t: u8| {
        crate::events::RouteQ::keys(
            "evpn-route-withdrawn",
            [format!("evpn route withdrawn peer={IP_G} route_type={t}")],
        )
    };
    a.wait_n_route(&learned(2), 0, 60).await?;
    a.wait_n_route(&learned(3), 0, 60).await?;

    // `show bgp evpn`, over REST: NLRI fields, Route Target and VXLAN encap
    // all decoded from another implementation's encoding.
    let show = || a.rest_expect(reqwest::Method::GET, "/v1/bgp/evpn", None, 200);
    let body = show().await?;
    for want in [
        "\"route_type\":2",
        "\"route_type\":3",
        mac,
        ip,
        rd,
        "RT:65010:10000",
        "encap:8",
    ] {
        if !body.contains(want) {
            bail!("show bgp evpn is missing {want}: {body}");
        }
    }
    log("evpn routes walked one per page come back once each (#723)");
    expect_paged_walk(a, "/v1/bgp/evpn", 2).await?;

    log("withdrawing the Type-2 route explicitly");
    let base = a.count_route(&withdrawn(2));
    gobgp(
        w,
        &[
            "global", "rib", "del", "-a", "evpn", "macadv", mac, ip, "etag", "0", "label", "10000",
            "rd", rd,
        ],
    )
    .await?;
    a.wait_n_route(&withdrawn(2), base, 30).await?;
    let body = show().await?;
    if body.contains("\"route_type\":2") || !body.contains("\"route_type\":3") {
        bail!("expected only the Type-3 route after the withdrawal: {body}");
    }

    // QinVNI (#1568): one MAC+IP and one Type-3 under two Ethernet tags are
    // four routes; withdrawing tag 100 leaves tag 200 untouched.
    log("tagged evpn: same MAC and VNI under etag 100 and 200 stay separate");
    let tagged = |t: u8, tag: u32| {
        crate::events::RouteQ::keys(
            "evpn-route-learned",
            [
                format!("evpn route learned peer={IP_G} route_type={t} route=[{t}]:"),
                format!("]:[{tag}]:"),
            ],
        )
    };
    for tag in ["100", "200"] {
        gobgp(
            w,
            &[
                "global", "rib", "add", "-a", "evpn", "macadv", mac, ip, "etag", tag, "label",
                "10000", "rd", rd, "rt", rt, "encap", "vxlan",
            ],
        )
        .await?;
        gobgp(
            w,
            &[
                "global",
                "rib",
                "add",
                "-a",
                "evpn",
                "multicast",
                IP_G.s(),
                "etag",
                tag,
                "rd",
                rd,
                "rt",
                rt,
                "encap",
                "vxlan",
            ],
        )
        .await?;
    }
    for tag in [100, 200] {
        a.wait_n_route(&tagged(2, tag), 0, 60).await?;
        a.wait_n_route(&tagged(3, tag), 0, 60).await?;
    }
    let body = show().await?;
    if body.matches(mac).map(|_| 1).sum::<usize>() < 2 {
        bail!("show bgp evpn lacks one route per tag: {body}");
    }
    let base = a.count_route(&withdrawn(2));
    gobgp(
        w,
        &[
            "global", "rib", "del", "-a", "evpn", "macadv", mac, ip, "etag", "100", "label",
            "10000", "rd", rd,
        ],
    )
    .await?;
    a.wait_n_route(&withdrawn(2), base, 30).await?;
    if show().await?.matches(mac).map(|_| 1).sum::<usize>() != 1 {
        bail!("withdrawing tag 100 must leave exactly the tag 200 route");
    }
    for (verb, tag) in [
        ("macadv", "200"),
        ("multicast", "100"),
        ("multicast", "200"),
    ] {
        let mut args = vec!["global", "rib", "del", "-a", "evpn", verb];
        if verb == "macadv" {
            args.extend([mac, ip]);
        } else {
            args.push(IP_G.s());
        }
        args.extend(["etag", tag]);
        if verb == "macadv" {
            args.extend(["label", "10000"]);
        }
        args.extend(["rd", rd]);
        gobgp(w, &args).await?;
    }

    evpn_soft_reconfig(a, &show).await?;

    // RFC 9136 Type-5 + RFC 9135 Router's MAC from an independent
    // implementation: router-a's IP-VRF imports GoBGP's Route Target, and its
    // nos-ribd installs the prefix through its L3 VNI (control plane and the
    // kernel route only; `evpn-l3` forwards).
    log("type-5 interop: GoBGP's IP prefix route lands in router-a's IP-VRF");
    let mut flags = evpn_flags();
    flags.extend(strings(&[
        "--l3vni-table",
        L3_TABLE,
        "--l3vni",
        &L3_VNI.to_string(),
        "--l3vni-rd",
        L3_RD_A,
        "--l3vni-rt",
        L3_GOBGP_RT,
        "--l3vni-vtep-source-interface",
        "eth0",
    ]));
    let cur = a.events.cursor();
    a.provision_flags(&flags).await?;
    a.wait_ms(
        cur,
        "created-l3-vni-vxlan-device",
        &[
            ("vxlan".to_string(), format!("vx{L3_VNI}")),
            ("vni".to_string(), L3_VNI.to_string()),
            ("vtep".to_string(), IP_A.to_string()),
        ],
        90,
    )
    .await?;
    gobgp(
        w,
        &[
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "prefix",
            L3_GOBGP_PREFIX,
            // GoBGP needs it spelled out; zero is RFC 9136's "no overlay index".
            "gw",
            "0.0.0.0",
            "etag",
            "0",
            "label",
            &L3_VNI.to_string(),
            "rd",
            "65010:5",
            "rt",
            L3_GOBGP_RT,
            "encap",
            "vxlan",
            "router-mac",
            L3_GOBGP_RMAC,
        ],
    )
    .await?;
    a.wait_n_route(&learned(5), 0, 60).await?;
    a.wait_pat(
        cur,
        pat(
            "evpn-remote-vtep-installed",
            &[
                kv("vni", &L3_VNI.to_string()),
                kv("vtep", &IP_G.to_string()),
                kv("rmac", L3_GOBGP_RMAC),
            ],
        ),
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::new(L3_GOBGP_PREFIX, true)
            .gateway(&IP_G.to_string())
            .next_hops(1)
            .source("Evpn"),
        0,
        60,
    )
    .await?;
    let body = show().await?;
    if !body.contains(&format!("rmac:{L3_GOBGP_RMAC}")) {
        bail!("show bgp evpn does not decode GoBGP's Router's MAC: {body}");
    }
    if !tenant_has_evpn(a, L3_GOBGP_PREFIX).await? {
        bail!("router-a's {L3_TABLE} does not list {L3_GOBGP_PREFIX} as an evpn route");
    }

    // RFC 9135 symmetric IRB from an independent implementation: a MAC+IP
    // whose Label2 is the L3 VNI becomes a host route in the IP-VRF.
    log("symmetric irb interop: GoBGP's MAC+IP with Label2 lands as a host route");
    gobgp(
        w,
        &[
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "macadv",
            "aa:bb:cc:00:00:09",
            L3_GOBGP_HOST,
            "etag",
            "0",
            "label",
            &format!("10100,{L3_VNI}"),
            "rd",
            "65010:6",
            "rt",
            L3_GOBGP_RT,
            "encap",
            "vxlan",
            "router-mac",
            L3_GOBGP_RMAC,
        ],
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::new(&format!("{L3_GOBGP_HOST}/32"), true)
            .gateway(&IP_G.to_string())
            .next_hops(1)
            .source("Evpn"),
        0,
        60,
    )
    .await?;
    if !tenant_has_evpn(a, &format!("{L3_GOBGP_HOST}/32")).await? {
        bail!("router-a's {L3_TABLE} does not list {L3_GOBGP_HOST}/32 as an evpn route");
    }

    // RFC 8326 on EVPN (#874): GoBGP announces one MAC+IP and one Type-5
    // prefix under two RDs, one plain and one with GRACEFUL_SHUTDOWN. A
    // single next hop means the Type-2 winner is not observable on the VTEP,
    // so this asserts the stored LOCAL_PREF/communities (log + show) and, for
    // Type-5, that a lone tagged route is still pushed.
    log("graceful shutdown on evpn: tagged copies are learned at local-pref 0");
    let (gmac, gip, gprefix) = ("aa:bb:cc:00:00:0a", "192.0.2.20", "198.18.10.0/24");
    let (plain_rd, tagged_rd) = ("65010:7", "65010:8");
    let (plain5, tagged5) = ("65010:57", "65010:58");
    let gs_learned = |t: u8, rd: &str, lp: u32, c: &str| {
        crate::events::RouteQ::keys(
            "evpn-route-learned",
            [
                format!("evpn route learned peer={IP_G} route_type={t} route="),
                rd.to_string(),
                format!("local_pref={lp} communities=[{c}]"),
            ],
        )
    };
    for (rd, tag) in [(plain_rd, false), (tagged_rd, true)] {
        let mut args = vec![
            "global", "rib", "add", "-a", "evpn", "macadv", gmac, gip, "etag", "0", "label",
            "10100", "rd", rd, "rt", rt, "encap", "vxlan",
        ];
        if tag {
            args.extend(["community", "65535:0"]);
        }
        gobgp(w, &args).await?;
    }
    a.wait_n_route(&gs_learned(2, plain_rd, 100, ""), 0, 60)
        .await?;
    a.wait_n_route(&gs_learned(2, tagged_rd, 0, EVPN_GS_NAME), 0, 60)
        .await?;
    let body = show().await?;
    // 4294901760 = 65535:0 packed; the REST wire carries the number.
    if !body.contains("\"local_pref\":0") || !body.contains("4294901760") {
        bail!("show bgp evpn does not carry the demoted local_pref and community: {body}");
    }
    let l3vni = L3_VNI.to_string();
    for (rd, tag) in [(tagged5, true), (plain5, false)] {
        let mut args = vec![
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "prefix",
            gprefix,
            "gw",
            "0.0.0.0",
            "etag",
            "0",
            "label",
            &l3vni,
            "rd",
            rd,
            "rt",
            L3_GOBGP_RT,
            "encap",
            "vxlan",
            "router-mac",
            L3_GOBGP_RMAC,
        ];
        if tag {
            args.extend(["community", "65535:0"]);
        }
        gobgp(w, &args).await?;
        if tag {
            // Alone, the demoted route is still the only path: it is pushed.
            a.wait_n_route(&gs_learned(5, rd, 0, EVPN_GS_NAME), 0, 60)
                .await?;
            a.wait_n_route(
                &crate::events::RouteQ::new(gprefix, true)
                    .gateway(&IP_G.to_string())
                    .next_hops(1)
                    .source("Evpn"),
                0,
                60,
            )
            .await?;
        }
    }
    a.wait_n_route(&gs_learned(5, plain5, 100, ""), 0, 60)
        .await?;

    log("removing the speaker: its remaining routes must go with the session");
    let base = a.count_route(&withdrawn(3));
    w.dock.container_remove("router-g").await;
    a.wait_n_route(&withdrawn(3), base, 60).await?;
    let body = show().await?;
    if body.contains("\"route_type\"") {
        bail!("EVPN routes outlived their session: {body}");
    }
    Ok(())
}

/// Reads the real bridge port `dev` back, in `container`'s netns, until its
/// flood flags read as a segment port's should: `df` floods everything; a
/// non-DF (`!df`) has unicast flood off but multicast and broadcast flood *on*
/// (EVPN local bias, #24: it delivers what its own hosts send, and the egress
/// filters drop what the other PEs of the segment sent).
pub(super) async fn bridge_port_flood(
    w: &World,
    container: &str,
    dev: &str,
    df: bool,
) -> anyhow::Result<()> {
    let (uni, bum) = if df { ("on", "on") } else { ("off", "on") };
    crate::poll::until(
        30,
        &format!("bridge port {dev} never read unicast flood {uni}, bum flood {bum}"),
        || async {
            let last = w
                .dock
                .in_netns(
                    NETNS_HELPER_IMAGE,
                    container,
                    &["bridge", "-d", "link", "show", "dev", dev],
                )
                .await?;
            Ok((last.contains(&format!(" flood {uni}"))
                && last.contains(&format!("mcast_flood {bum}"))
                && last.contains(&format!("bcast_flood {bum}")))
            .then_some(()))
        },
    )
    .await
}

/// Waits until `tc filter show dev <dev> <hook>` in `container`'s netns does
/// (`present`) or does not contain `needle`.
async fn tc_has(
    w: &World,
    container: &str,
    dev: &str,
    hook: &str,
    needle: &str,
    present: bool,
) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!(
            "{container}: `tc filter show dev {dev} {hook}` never {} {needle:?}",
            if present { "listed" } else { "stopped listing" }
        ),
        || async {
            let last = w
                .dock
                .in_netns(
                    NETNS_HELPER_IMAGE,
                    container,
                    &["tc", "filter", "show", "dev", dev, hook],
                )
                .await?;
            Ok((last.contains(needle) == present).then_some(()))
        },
    )
    .await
}

/// EVPN local bias, read back from the kernel (#24): the segment port `bond`
/// of `container` carries the local-bias drop (`fw` handle `0xe5000001`, the
/// segment's bit) and, only while it is a non-DF, the DF drop (`0xe5000000`);
/// `vxlan`'s ingress marks frames from `peer`, the other PE of the segment
/// (`enc_src_ip`, which tc prints for IPv6 too); and the flood flags read as
/// `bridge_port_flood` says.
async fn local_bias_readback(
    w: &World,
    container: &str,
    bond: &str,
    vxlan: &str,
    peer: &str,
    non_df: bool,
) -> anyhow::Result<()> {
    tc_has(w, container, bond, "egress", "handle 0xe5000001", true).await?;
    tc_has(w, container, bond, "egress", "handle 0xe5000000", non_df).await?;
    tc_has(
        w,
        container,
        vxlan,
        "ingress",
        &format!("enc_src_ip {peer}"),
        true,
    )
    .await?;
    bridge_port_flood(w, container, bond, !non_df).await
}

/// The local-bias tc state with hit counters on both segment PEs, for a failed
/// BUM count (#460): which of marking, port drop or another path let a frame by.
async fn bias_counters(w: &World, bonds: [&str; 2], vxlan: &str) -> String {
    let mut out = String::new();
    for (router, bond) in ["router-a", "router-b"].into_iter().zip(bonds) {
        for (dev, hook) in [(bond, "egress"), (vxlan, "ingress")] {
            let shown = w
                .dock
                .in_netns(
                    NETNS_HELPER_IMAGE,
                    router,
                    &["tc", "-s", "filter", "show", "dev", dev, hook],
                )
                .await
                .unwrap_or_else(|e| e.to_string());
            let _ = write!(out, "\n{router} {dev} {hook}:\n{shown}");
        }
    }
    out
}

/// Waits until every `tcpdump` writing to `files` on `host` has its capture open (it prints
/// "listening on" then), so a frame sent next is captured.
async fn wait_capture_open(w: &World, host: &str, files: &[&str]) -> anyhow::Result<()> {
    for file in files {
        crate::poll::until(
            30,
            &format!("tcpdump {file} on {host} listening"),
            || async {
                let out = host_sh(w, host, &format!("cat {file}")).await?;
                Ok(out.contains("listening on").then_some(()))
            },
        )
        .await?;
    }
    Ok(())
}

/// The target of `arp_broadcast`'s barrier request: an address of the CE/host subnet nobody
/// holds, so no PE answers it and it floods like the request it follows.
const ARP_SENTINEL: &str = "192.168.10.250";

/// One ARP broadcast, as `(CE eth0, CE eth1, host)` request counts: sent by the
/// CE out of its `link` (`Some`; `eth0` is its link to router-a, `eth1` to
/// router-b) or by the host (`None`). The CE's counts are what arrived *in* on
/// each of its links (so an echo of its own request shows), the host's what
/// reached the host.
async fn arp_broadcast(w: &World, ce_link: Option<&str>) -> anyhow::Result<(usize, usize, usize)> {
    let (target, sender) = if ce_link.is_some() {
        (H_IP, CE_IP)
    } else {
        (CE_IP, H_IP)
    };
    host_sh(
        w,
        CE_HOST,
        "rm -f /tmp/e0 /tmp/e1; \
         timeout 12 tcpdump -l -n -Q in -i eth0 arp and ether broadcast >/tmp/e0 2>&1 & \
         timeout 12 tcpdump -l -n -Q in -i eth1 arp and ether broadcast >/tmp/e1 2>&1 &",
    )
    .await?;
    host_sh(
        w,
        H_HOST,
        "rm -f /tmp/h; timeout 12 tcpdump -l -n -Q in -i eth0 arp and ether broadcast >/tmp/h 2>&1 &",
    )
    .await?;
    wait_capture_open(w, CE_HOST, &["/tmp/e0", "/tmp/e1"]).await?;
    wait_capture_open(w, H_HOST, &["/tmp/h"]).await?;
    // arping's exit code says whether a reply came back, which is none of this
    // check's business.
    // A second request, for an address nobody holds, follows the first on the same paths:
    // once it is captured where a request must arrive, the first one has been through every
    // path.
    let arping = |what: &'static str| {
        let (host, args): (&str, Vec<&str>) = match ce_link {
            Some(link) => (
                CE_HOST,
                vec![
                    "arping", "-c", "1", "-w", "3", "-I", link, "-s", sender, what,
                ],
            ),
            None => (
                H_HOST,
                vec![
                    "arping", "-c", "1", "-w", "3", "-I", "eth0", "-s", sender, what,
                ],
            ),
        };
        async move { w.dock.exec(host, &args).await }
    };
    let _ = arping(target).await?;
    let _ = arping(ARP_SENTINEL).await?;
    crate::poll::until(30, "the sentinel ARP request was captured", || async {
        let seen = if ce_link.is_some() {
            arp_requests(w, H_HOST, "/tmp/h", ARP_SENTINEL, sender).await?
        } else {
            arp_requests(w, CE_HOST, "/tmp/e0", ARP_SENTINEL, sender).await?
                + arp_requests(w, CE_HOST, "/tmp/e1", ARP_SENTINEL, sender).await?
        };
        Ok((seen > 0).then_some(()))
    })
    .await?;
    Ok((
        arp_requests(w, CE_HOST, "/tmp/e0", target, sender).await?,
        arp_requests(w, CE_HOST, "/tmp/e1", target, sender).await?,
        arp_requests(w, H_HOST, "/tmp/h", target, sender).await?,
    ))
}

pub(super) async fn gobgp_owned(w: &World, args: Vec<String>) -> anyhow::Result<String> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    gobgp(w, &refs).await
}

/// Runs an iproute2 command inside router-a's network namespace.
pub(super) async fn netns_a(w: &World, cmd: &[&str]) -> anyhow::Result<String> {
    w.dock.in_netns(NETNS_HELPER_IMAGE, "router-a", cmd).await
}

/// Takes `router` off `nets` from below: docker deletes its interfaces there,
/// so a bond whose only members they were loses carrier and `nos-interfaced`
/// has nothing to revert. `ip link set <bond> down` would not hold: the bond
/// is a link `nos-interfaced` owns, so its next reconcile tick (≤10s) brings
/// it back up (#169).
async fn link_lost(w: &World, router: &str, nets: &[&str]) {
    for net in nets {
        w.dock.network_disconnect(net, router).await;
    }
}

/// Undoes `link_lost`: reconnects `router` to each of `nets` and, should docker
/// pick another name, renames the new interface (found by its MAC) back to the
/// matching entry of `names`, so `nos-interfaced`'s next tick re-enslaves it.
async fn link_back(w: &World, router: &str, nets: &[&str], names: &[&str]) -> anyhow::Result<()> {
    for (net, name) in nets.iter().zip(names) {
        w.dock.network_connect(net, router).await;
        let mac = w.dock.mac(router, net).await?;
        // A bond may hold the new NIC already: its `address` is then the bond's MAC,
        // and its own one is `bonding_slave/perm_hwaddr` (#1753). Docker returns
        // before the NIC is moved into the netns: poll for it (#1959).
        let find = format!(
            "for i in /sys/class/net/eth*; do \
             a=$(cat $i/bonding_slave/perm_hwaddr 2>/dev/null || cat $i/address); \
             [ \"$a\" = {mac} ] && echo ${{i##*/}}; done; true"
        );
        let found = poll(Duration::from_secs(15), async || {
            let out = w
                .dock
                .in_netns(NETNS_HELPER_IMAGE, router, &["sh", "-c", &find])
                .await?;
            match out.trim() {
                "" => Err(anyhow::anyhow!("no NIC with MAC {mac} yet")),
                n => Ok(n.to_owned()),
            }
        })
        .await;
        let nic = match found {
            Ok(n) => n,
            Err(e) => {
                let seen = w
                    .dock
                    .in_netns(
                        NETNS_HELPER_IMAGE,
                        router,
                        &["sh", "-c", "ip -o link; head /sys/class/net/*/address"],
                    )
                    .await
                    .unwrap_or_default();
                bail!("{router}: {e} on network {net} within 15 s; saw:\n{seen}");
            }
        };
        if nic != *name {
            let script = format!("ip link set {nic} down && ip link set {nic} name {name}");
            w.dock
                .in_netns(NETNS_HELPER_IMAGE, router, &["sh", "-c", &script])
                .await?;
        }
    }
    Ok(())
}

/// Polls GoBGP's EVPN RIB until `want(rib)` holds.
async fn gobgp_evpn_rib(w: &World, what: &str, want: impl Fn(&str) -> bool) -> anyhow::Result<()> {
    crate::poll::until(30, &format!("GoBGP's EVPN RIB never {what}"), || async {
        let last = gobgp(w, &["global", "rib", "-a", "evpn"]).await?;
        Ok((want(&last)).then_some(()))
    })
    .await
}

/// `nos-fdbd`, both directions, against GoBGP as the remote VTEP. A broadcast
/// domain with a VNI, RD, import/export Route Targets, a VTEP source and
/// `redistribute from mac to bgp` gets a real VXLAN device on its bridge.
///
/// Remote -> kernel: GoBGP's Type-3 becomes a flood entry, its Type-2 (with a
/// matching Route Target) a remote MAC; a Type-2 with another Route Target is
/// ignored; a withdrawal removes the MAC. Local -> BGP: a MAC pinned on a
/// port of the domain's bridge (by a helper container in router-a's netns —
/// the runtime image has no iproute2) is originated as a Type-2, next to the
/// domain's Type-3, and GoBGP sees both; removing it withdraws it. Finally
/// unsetting the VNI must stop `nos-fdbd` and delete the VXLAN device.
///
/// Type-2 with an IP: GoBGP's `macadv <mac> <ip>` also becomes a kernel
/// neighbour on the bridge (`remote neighbour installed`); `redistribute from
/// connected` originates the domain's SVI address with the bridge's MAC, and
/// `redistribute from arp` an ARP binding pinned on the bridge (`ip neigh add
/// ... nud permanent`) for a MAC behind a local port — both seen by GoBGP.
pub async fn evpn_fdb(w: &mut World) -> anyhow::Result<()> {
    evpn_speaker(w, &[]).await?;
    let a = w.a()?;

    let mut flags = evpn_flags();
    flags.extend(strings(&[
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        EVPN_RD,
        "--evpn-rt-import",
        EVPN_RT_IMPORT,
        "--evpn-rt-export",
        EVPN_RT_EXPORT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
        "--evpn-redistribute-arp-bgp",
        "r1",
        "--evpn-redistribute-connected-bgp",
        "r1",
        "--broadcast-domain-svi-address",
        EVPN_SVI_ADDRESS,
    ]));
    let cur = a.events.cursor();
    a.provision_flags(&flags).await?;
    let vxlan = format!("vx{EVPN_VNI}");
    a.wait_ms(
        cur,
        "vxlan-device-ready",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("vni".to_string(), EVPN_VNI.to_string()),
            ("vxlan".to_string(), vxlan.clone()),
        ],
        90,
    )
    .await?;

    log("remote -> kernel: GoBGP originates a Type-3 and Type-2 routes");
    let (rd_g, rt_g) = ("65010:1", EVPN_RT_IMPORT);
    gobgp(
        w,
        &[
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "multicast",
            IP_G.s(),
            "etag",
            "0",
            "rd",
            rd_g,
            "rt",
            rt_g,
            "encap",
            "vxlan",
            "pmsi",
            "ingress-repl",
            &EVPN_VNI.to_string(),
            EVPN_PMSI_ENDPOINT,
        ],
    )
    .await?;
    log("the flood entry follows the PMSI tunnel endpoint, not the Originating Router IP (#626)");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "flood-entry-installed",
            [format!(
                "flood entry installed domain={EVPN_DOMAIN} vtep={EVPN_PMSI_ENDPOINT}"
            )],
        ),
        0,
        60,
    )
    .await?;
    if a.count_route(&crate::events::RouteQ::keys(
        "flood-entry-installed",
        [format!(
            "flood entry installed domain={EVPN_DOMAIN} vtep={IP_G}"
        )],
    )) != 0
    {
        bail!("a flood entry names the Originating Router IP instead of the PMSI endpoint");
    }
    let shown = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !shown.contains(EVPN_PMSI_ENDPOINT) {
        bail!("show bgp evpn lacks the tunnel endpoint {EVPN_PMSI_ENDPOINT}: {shown}");
    }
    // A Type-3 without a PMSI Tunnel attribute (another etag) is ignored.
    let ignored = pat("imet-ignored-no-ingress-replication-pmsi-endpoint", &[]);
    let ignored_cur = a.events.cursor();
    gobgp(
        w,
        &[
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "multicast",
            IP_G.s(),
            "etag",
            "1",
            "rd",
            rd_g,
            "rt",
            rt_g,
            "encap",
            "vxlan",
        ],
    )
    .await?;
    a.wait_pat(ignored_cur, &ignored, 30).await?;
    a.assert_count_route(
        &crate::events::RouteQ::keys(
            "flood-entry-installed",
            [format!(
                "flood entry installed domain={EVPN_DOMAIN} vtep={IP_G}"
            )],
        ),
        0,
    )?;
    let macadv = |verb: &'static str, mac: &'static str, rt: &'static str| {
        let vni = EVPN_VNI.to_string();
        let mut v = strings(&[
            "global",
            "rib",
            verb,
            "-a",
            "evpn",
            "macadv",
            mac,
            EVPN_REMOTE_IP,
            "etag",
            "0",
            "label",
            &vni,
            "rd",
            rd_g,
        ]);
        if verb == "add" {
            v.extend(strings(&["rt", rt, "encap", "vxlan"]));
        }
        v
    };
    let installed = |mac: &str| {
        crate::events::RouteQ::keys(
            "remote-mac-installed",
            [
                format!("domain={EVPN_DOMAIN}"),
                format!("mac={mac}"),
                format!("vtep={IP_G}"),
            ],
        )
    };
    let removed = |mac: &str| {
        crate::events::RouteQ::keys(
            "remote-mac-removed",
            [
                format!("domain={EVPN_DOMAIN}"),
                format!("mac={mac}"),
                format!("vtep={IP_G}"),
            ],
        )
    };

    let other_base = a.count_route(&installed(EVPN_OTHER_RT_MAC));
    gobgp_owned(w, macadv("add", EVPN_OTHER_RT_MAC, "65010:99")).await?;
    gobgp_owned(w, macadv("add", EVPN_REMOTE_MAC, rt_g)).await?;
    a.wait_n_route(&installed(EVPN_REMOTE_MAC), 0, 60).await?;
    // Its IP is a kernel neighbour on the bridge too.
    let neigh_installed = crate::events::RouteQ::keys("remote-neighbour-installed", [format!("remote neighbour installed domain={EVPN_DOMAIN} mac={EVPN_REMOTE_MAC} ip={EVPN_REMOTE_IP} vtep={IP_G}")]);
    a.wait_n_route(&neigh_installed, 0, 60).await?;
    // Sent before the accepted route, on the same session.
    a.assert_count_route(&installed(EVPN_OTHER_RT_MAC), other_base)?;

    log("`show fdb` over REST reflects the kernel-facing table");
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    for want in [EVPN_REMOTE_MAC, EVPN_REMOTE_IP, IP_G.s(), &vxlan] {
        if !body.contains(want) {
            bail!("show fdb is missing {want}: {body}");
        }
    }
    if body.contains(EVPN_OTHER_RT_MAC) {
        bail!("a route with a foreign Route Target reached the fdb: {body}");
    }
    let fdb: serde_json::Value = serde_json::from_str(&body)?;
    let bridge = fdb["bridge"]
        .as_str()
        .context("show fdb has no bridge name")?
        .to_string();
    let remote = fdb_mac(&fdb, EVPN_REMOTE_MAC)?;
    if !remote["interface"].is_null() || !remote["age_secs"].is_null() {
        bail!("a remote MAC carries a port or an age (#1463): {remote}");
    }

    log("EVPN import policy (#502): a reject-all policy keeps the MAC out, accept-all brings it back");
    let reject_file = policy_file("evpn-reject-all", "reject\n")?;
    let rejected_base = a.events.cursor();
    let mut with_policy = flags.clone();
    with_policy.extend(strings(&[
        "--policy-name",
        "evpn-reject-all",
        "--policy-source-file",
        &reject_file,
        "--evpn-import-policy",
        "evpn-reject-all",
    ]));
    a.provision_flags(&with_policy).await?;
    a.wait_ms(
        rejected_base,
        "evpn-route-rejected-by-import-policy",
        &[],
        60,
    )
    .await?;
    // The rejection milestone comes from bgpd; the withdrawal then reaches nos-fdbd
    // asynchronously, so the table is polled, not read once (#2035).
    a.wait_state(&format!("/v1/fdb/{EVPN_DOMAIN}"), 30, |v| {
        v["macs"]
            .as_array()
            .is_some_and(|m| !m.iter().any(|e| e["mac"] == EVPN_REMOTE_MAC))
    })
    .await
    .context("a route the EVPN import policy rejects reached the fdb")?;
    let installed_base = a.count_route(&installed(EVPN_REMOTE_MAC));
    let mut accept = flags.clone();
    accept.extend(strings(&["--evpn-import-policy", "accept-all"]));
    a.provision_flags(&accept).await?;
    a.wait_n_route(&installed(EVPN_REMOTE_MAC), installed_base, 60)
        .await?;

    log("remote MAC ceiling (#503): max-remote-macs 1 evicts the higher of two MACs, lifting it brings it back");
    gobgp_owned(
        w,
        macadv("add", EVPN_EXTRA_MAC, rt_g)
            .into_iter()
            // Its own IP: a second MAC on EVPN_REMOTE_IP would replace the first neighbour.
            .map(|x| {
                if x == EVPN_REMOTE_IP {
                    EVPN_EXTRA_IP.to_string()
                } else {
                    x
                }
            })
            .collect(),
    )
    .await?;
    a.wait_n_route(&installed(EVPN_EXTRA_MAC), 0, 60).await?;
    let ceiling = pat("remote-mac-ceiling-reached", &[]);
    let (ceiling_cur, evict_base) = (a.events.cursor(), a.count_route(&removed(EVPN_EXTRA_MAC)));
    let mut capped = flags.clone();
    capped.extend(strings(&["--evpn-max-remote-macs", "1"]));
    a.provision_flags(&capped).await?;
    a.wait_pat(ceiling_cur, &ceiling, 60).await?;
    a.wait_n_route(&removed(EVPN_EXTRA_MAC), evict_base, 30)
        .await?;
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    // Only MAC entries count: the evicted MAC's neighbour stays.
    let macs: Vec<String> = serde_json::from_str::<serde_json::Value>(&body)?["macs"]
        .as_array()
        .context("show fdb has no macs")?
        .iter()
        .filter_map(|m| m["mac"].as_str().map(String::from))
        .collect();
    if macs != [EVPN_REMOTE_MAC] {
        bail!("the ceiling did not keep exactly the lowest MAC: {body}");
    }
    let readmit_base = a.count_route(&installed(EVPN_EXTRA_MAC));
    let mut lifted = flags.clone();
    lifted.extend(strings(&["--evpn-max-remote-macs", "0"]));
    a.provision_flags(&lifted).await?;
    a.wait_n_route(&installed(EVPN_EXTRA_MAC), readmit_base, 60)
        .await?;
    let base = a.count_route(&removed(EVPN_EXTRA_MAC));
    gobgp_owned(
        w,
        macadv("del", EVPN_EXTRA_MAC, rt_g)
            .into_iter()
            .map(|x| {
                if x == EVPN_REMOTE_IP {
                    EVPN_EXTRA_IP.to_string()
                } else {
                    x
                }
            })
            .collect(),
    )
    .await?;
    a.wait_n_route(&removed(EVPN_EXTRA_MAC), base, 30).await?;

    log("a withdrawal removes the MAC again");
    let base = a.count_route(&removed(EVPN_REMOTE_MAC));
    gobgp_owned(w, macadv("del", EVPN_REMOTE_MAC, rt_g)).await?;
    a.wait_n_route(&removed(EVPN_REMOTE_MAC), base, 30).await?;
    a.wait_n_route(&crate::events::RouteQ::keys("remote-neighbour-removed", [format!("remote neighbour removed domain={EVPN_DOMAIN} mac={EVPN_REMOTE_MAC} ip={EVPN_REMOTE_IP} vtep={IP_G}")]), 0, 60)
    .await?;

    log("local -> BGP: pinning a MAC on a port of the domain's bridge");
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let learned_cur = a.events.cursor();
    netns_a(w, &["ip", "link", "add", EVPN_PORT, "type", "dummy"]).await?;
    netns_a(w, &["ip", "link", "set", EVPN_PORT, "master", &bridge]).await?;
    netns_a(w, &["ip", "link", "set", EVPN_PORT, "up"]).await?;
    netns_a(
        w,
        &[
            "bridge",
            "fdb",
            "add",
            EVPN_LOCAL_MAC,
            "dev",
            EVPN_PORT,
            "master",
            "static",
        ],
    )
    .await?;
    a.wait_pat(
        learned_cur,
        pat(
            "local-mac-learned",
            &[kv("domain", EVPN_DOMAIN), kv("mac", EVPN_LOCAL_MAC)],
        ),
        60,
    )
    .await?;
    log("`show fdb` gives the local MAC its port and age (#1463)");
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    let local = fdb_mac(&serde_json::from_str(&body)?, EVPN_LOCAL_MAC)?;
    // Pinned seconds ago; the kernel starts `used` at creation.
    if local["source"] != "Local"
        || local["interface"] != EVPN_PORT
        || local["age_secs"].as_u64().is_none_or(|n| n > 120)
    {
        bail!("local MAC without its port/age: {local}");
    }
    // GoBGP sees the Type-2 (with our RD) and the domain's own Type-3.
    gobgp_evpn_rib(w, "showed the local MAC", |rib| {
        rib.contains(EVPN_LOCAL_MAC) && rib.contains(&format!("rd:{EVPN_RD}"))
    })
    .await?;
    gobgp_evpn_rib(w, "showed router-a's Type-3", |rib| {
        rib.lines()
            .any(|l| l.contains("multicast") && l.contains(&format!("rd:{EVPN_RD}")))
    })
    .await?;

    // RFC 8326 (#860): EVPN bypasses export policy, so `graceful-shutdown`
    // tags the Type-3 unconditionally and re-announces it live.
    log("graceful-shutdown tags the Type-3, session untouched");
    let flaps_a = a.bgp_flaps().await?;
    let mut gs = flags.clone();
    gs.push("--graceful-shutdown".into());
    a.provision_flags(&gs).await?;
    gobgp_evpn_rib(w, "showed router-a's Type-3 with 65535:0", |rib| {
        rib.lines().any(|l| {
            l.contains("multicast")
                && l.contains(&format!("rd:{EVPN_RD}"))
                && (l.contains("65535:0")
                    || l.contains("graceful-shutdown")
                    || l.contains("planned-shut"))
        })
    })
    .await?;
    a.assert_no_flap(&flaps_a).await?;

    log("redistribute from connected: the SVI address is a Type-2 with the bridge's MAC");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "local-neighbour-learned",
            [
                format!("local neighbour learned domain={EVPN_DOMAIN} mac="),
                format!("ip={EVPN_SVI_IP}"),
            ],
        ),
        0,
        60,
    )
    .await?;
    gobgp_evpn_rib(w, "showed the SVI address", |rib| {
        rib.lines()
            .any(|l| l.contains("macadv") && l.contains(EVPN_SVI_IP))
    })
    .await?;
    // RFC 7432 §7.8: the SVI's own Type-2 carries the Default Gateway
    // extended community, so a remote PE knows it may proxy ARP/ND for it.
    gobgp_evpn_rib(w, "tagged the SVI address as the default gateway", |rib| {
        rib.lines()
            .any(|l| l.contains(EVPN_SVI_IP) && l.contains("[default-gateway]"))
    })
    .await?;

    log("redistribute from arp: a neighbour behind a local port is a Type-2 with the IP");
    netns_a(
        w,
        &[
            "ip",
            "neigh",
            "add",
            EVPN_HOST_IP,
            "lladdr",
            EVPN_LOCAL_MAC,
            "dev",
            &bridge,
            "nud",
            "permanent",
        ],
    )
    .await?;
    a.wait_n_route(&crate::events::RouteQ::keys("local-neighbour-learned", [format!("local neighbour learned domain={EVPN_DOMAIN} mac={EVPN_LOCAL_MAC} ip={EVPN_HOST_IP}")]), 0, 60)
    .await?;
    gobgp_evpn_rib(w, "showed the neighbour's MAC+IP", |rib| {
        rib.lines()
            .any(|l| l.contains(EVPN_LOCAL_MAC) && l.contains(EVPN_HOST_IP))
    })
    .await?;
    // The default-gateway community is scoped to the SVI's own route, never
    // a real ARP-learned host.
    gobgp_evpn_rib(w, "did not tag the ARP-learned host as a gateway", |rib| {
        rib.lines()
            .any(|l| l.contains(EVPN_HOST_IP) && !l.contains("[default-gateway]"))
    })
    .await?;
    let base = a.count_route(&crate::events::RouteQ::keys(
        "local-neighbour-removed",
        [format!(
            "local neighbour removed domain={EVPN_DOMAIN} mac={EVPN_LOCAL_MAC} ip={EVPN_HOST_IP}"
        )],
    ));
    netns_a(w, &["ip", "neigh", "del", EVPN_HOST_IP, "dev", &bridge]).await?;
    a.wait_n_route(&crate::events::RouteQ::keys("local-neighbour-removed", [format!("local neighbour removed domain={EVPN_DOMAIN} mac={EVPN_LOCAL_MAC} ip={EVPN_HOST_IP}")]), base, 30)
    .await?;
    gobgp_evpn_rib(w, "withdrew the neighbour's MAC+IP", |rib| {
        !rib.contains(EVPN_HOST_IP)
    })
    .await?;

    log("removing the MAC withdraws it");
    let base = a.count_route(&crate::events::RouteQ::keys(
        "local-mac-removed",
        [format!(
            "local mac removed domain={EVPN_DOMAIN} mac={EVPN_LOCAL_MAC}"
        )],
    ));
    netns_a(
        w,
        &[
            "bridge",
            "fdb",
            "del",
            EVPN_LOCAL_MAC,
            "dev",
            EVPN_PORT,
            "master",
        ],
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "local-mac-removed",
            [format!(
                "local mac removed domain={EVPN_DOMAIN} mac={EVPN_LOCAL_MAC}"
            )],
        ),
        base,
        30,
    )
    .await?;
    gobgp_evpn_rib(w, "dropped the local MAC", |rib| {
        !rib.contains(EVPN_LOCAL_MAC)
    })
    .await?;

    log("mac mobility (RFC 7432 §15): GoBGP announces a MAC, then the local helper pins the same one — the local claim must win");
    gobgp_owned(w, macadv("add", EVPN_MOBILE_MAC, rt_g)).await?;
    a.wait_n_route(&installed(EVPN_MOBILE_MAC), 0, 60).await?;
    let removed_base = a.count_route(&removed(EVPN_MOBILE_MAC));
    let mobile_cur = a.events.cursor();
    // A real frame's dynamic learning clears the kernel's own extern_learn
    // bridge entry as it moves to the new port; this manual pin (standing in
    // for that, like the earlier `EVPN_LOCAL_MAC` one) has to do the same
    // explicitly, or `bridge fdb add` refuses the still-conflicting entry
    // nos-fdbd installed for GoBGP's remote copy.
    netns_a(
        w,
        &[
            "bridge",
            "fdb",
            "del",
            EVPN_MOBILE_MAC,
            "dev",
            &vxlan,
            "master",
        ],
    )
    .await?;
    netns_a(
        w,
        &[
            "bridge",
            "fdb",
            "add",
            EVPN_MOBILE_MAC,
            "dev",
            EVPN_PORT,
            "master",
            "static",
        ],
    )
    .await?;
    a.wait_pat(
        mobile_cur,
        pat(
            "local-mac-learned",
            &[kv("domain", EVPN_DOMAIN), kv("mac", EVPN_MOBILE_MAC)],
        ),
        60,
    )
    .await?;
    // A genuine local re-learn always outranks GoBGP's stale (sequence-0)
    // remote copy (RFC 7432 §7.7), so nos-bgpd stops advertising it to
    // nos-fdbd and the earlier remote installation is torn down.
    a.wait_n_route(&removed(EVPN_MOBILE_MAC), removed_base, 30)
        .await?;

    evpn_mobility_leg(w).await?;

    log("unsetting the vni stops nos-fdbd and deletes the vxlan device");
    netns_a(w, &["ip", "link", "del", EVPN_PORT]).await?;
    let mut clear = evpn_flags();
    clear.extend(strings(&[
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-clear",
        "--evpn-rt-import",
        EVPN_RT_IMPORT,
        "--evpn-rt-export",
        EVPN_RT_EXPORT,
    ]));
    let stop_cur = a.events.cursor();
    a.provision_flags(&clear).await?;
    a.wait_pat(
        stop_cur,
        pat(
            "instance-stopping",
            &[kv("name", EVPN_DOMAIN), kv("daemon", "nos-fdbd")],
        ),
        60,
    )
    .await?;
    // `nos-fdbd` deletes the device on SIGINT, after its own log forwarding has
    // already shut down — so, like the `rest` phase's teardown checks, read the
    // container's stdout (which carries ANSI colour, hence two separate checks).
    crate::poll::until(
        30,
        &format!("nos-fdbd never logged deleting {vxlan}"),
        || async {
            let logs = w.dock.logs("router-a").await?;
            if logs.contains("deleted vxlan device") && logs.contains(&vxlan) {
                return Ok(Some(()));
            }
            Ok(None::<()>)
        },
    )
    .await
}

/// `evpn-fdb`, MAC mobility across a withdraw (#1785, #1784): the scripted
/// speaker `evpn_mobility.py` replaces GoBGP as router-g. PE1 announces a MAC
/// with sequence 3; it is withdrawn; PE2 announces it with no sequence and must
/// now hold it (before #1785 the old sequence outranked it for an hour); the
/// route stays installed across several mobility sweeps (#1784).
async fn evpn_mobility_leg(w: &World) -> anyhow::Result<()> {
    log("mac mobility across a withdraw: a lower sequence from a new PE holds once the old holder withdrew");
    let a = w.a()?;
    let est = a.count_established();
    w.dock.container_remove("router-g").await;
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let script = include_str!("evpn_mobility.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@ASN@", &ASN_G.to_string())
        .replace("@RID@", RID_G)
        .replace("@PE1@", EVPN_MOVE_PE1)
        .replace("@PE2@", EVPN_MOVE_PE2)
        .replace("@MAC@", EVPN_MOVE_MAC)
        .replace("@VNI@", &EVPN_VNI.to_string())
        .replace("@RT_AS@", "65010")
        .replace("@RT_NUM@", "10000");
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/evpn_mobility.py"],
            ("/etc", "evpn_mobility.py", script.as_bytes()),
        )
        .await?;
    a.wait_established_after(est, 90).await?;
    let installed = |pe: &str| {
        crate::events::RouteQ::keys(
            "remote-mac-installed",
            [format!(
                "domain={EVPN_DOMAIN} mac={EVPN_MOVE_MAC} vtep={pe}"
            )],
        )
    };
    let removed = |pe: &str| {
        crate::events::RouteQ::keys(
            "remote-mac-removed",
            [format!(
                "domain={EVPN_DOMAIN} mac={EVPN_MOVE_MAC} vtep={pe}"
            )],
        )
    };
    a.wait_n_route(&installed(EVPN_MOVE_PE1), 0, 60).await?;
    release_withdraw(w).await?;
    a.wait_n_route(&removed(EVPN_MOVE_PE1), 0, 60).await?;
    release_withdraw(w).await?;
    a.wait_n_route(&installed(EVPN_MOVE_PE2), 0, 60).await?;
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    anyhow::ensure!(
        body.contains(EVPN_MOVE_MAC) && body.contains(EVPN_MOVE_PE2),
        "show fdb lacks {EVPN_MOVE_MAC} behind {EVPN_MOVE_PE2}: {body}"
    );
    // The mobility sweep is a bgpd timer: three KEEPALIVEs of the session (protocol time,
    // longer than two sweeps) pass, and the route was never removed meanwhile.
    let base = a.count_route(&removed(EVPN_MOVE_PE2));
    a.assert_bgp_held(a.events.cursor()).await?;
    a.assert_count_route(&removed(EVPN_MOVE_PE2), base)?;
    Ok(())
}

/// The plain MAC `evpn_esi` sends after the held ones as a same-session barrier.
const ESI_BARRIER_MAC: &str = "aa:bb:cc:00:77:01";
const ESI_BARRIER_IP: &str = "192.0.2.77";

/// GoBGP's spelling of `ESI` (`arbitrary` + the nine value bytes).
/// The ES-Import RT of `consts::ESI` (its first six value bytes), as GoBGP prints it.
const ES_IMPORT_RT: &str = "11:22:33:44:55:66";
const GOBGP_ESI: [&str; 2] = ["arbitrary", "11:22:33:44:55:66:77:88:99"];
/// How GoBGP prints that ESI in its RIB.
const GOBGP_ESI_TEXT: &str = "ESI_ARBITRARY | 11:22:33:44:55:66:77:88:99";
/// What GoBGP (4.9.0) logs on router-a's Type-4: it has no decoder for the
/// RFC 8584 DF Election community (EVPN extended community subtype 6) and,
/// against RFC 4360/7606, treats the whole UPDATE as a withdraw rather than
/// ignoring the unknown community — so the Type-4 never reaches its RIB.
const GOBGP_DF_ELECTION_REJECT: &str = "unknown evpn subtype: 6";

/// Waits for GoBGP to log rejecting one more of router-a's Type-4 routes than
/// `base` (see `GOBGP_DF_ELECTION_REJECT`): the evidence a Type-4 was sent.
async fn wait_gobgp_type4(w: &World, base: usize) -> anyhow::Result<()> {
    crate::poll::until(30, "GoBGP never logged receiving (and rejecting) router-a's Type-4 with its DF Election community", || async {
        if gobgp_type4_count(w).await? > base {
            return Ok(Some(()));
        }
        Ok(None::<()>)
    })
    .await
}

async fn gobgp_type4_count(w: &World) -> anyhow::Result<usize> {
    Ok(w.dock
        .logs("router-g")
        .await?
        .matches(GOBGP_DF_ELECTION_REJECT)
        .map(|_| 1)
        .sum::<usize>())
}

/// EVPN multi-homing (RFC 7432 §8): a port aggregate with an `esi` that is an
/// untagged member of the EVPN broadcast domain.
///
/// A MAC pinned behind the bond is originated as a Type-2 carrying the ESI, a
/// MAC behind an ordinary port keeps ESI 0, and the domain originates a
/// Type-4 Ethernet Segment route — all seen by GoBGP. GoBGP then plays a
/// second PE on the segment with a lower address, which wins the DF election
/// for the (even) VNI: router-a must become the non-DF and turn flooding off on
/// the bond in the real kernel (read back with the helper's `bridge -d link`);
/// when that PE's Type-4 is withdrawn router-a is the DF again and floods.
/// Clearing the ESI while non-DF must restore flooding and withdraw the
/// Type-4 and the Type-2's ESI. Control plane and kernel port state only, not
/// forwarding.
pub async fn evpn_esi(w: &mut World) -> anyhow::Result<()> {
    evpn_speaker(w, &[DF_WAIT_ARG]).await?;
    w.connect_bond_networks().await?;
    let a = w.a()?;

    let mut flags = evpn_flags();
    flags.extend(strings(&[
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        EVPN_RD,
        "--evpn-rt-import",
        EVPN_RT_IMPORT,
        "--evpn-rt-export",
        EVPN_RT_EXPORT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
        "--port-aggregate",
        "bond1",
        "--port-aggregate-esi",
        ESI,
        "--port-aggregate-df-algorithm",
        "hrw",
        "--port-aggregate-untagged-domain",
        EVPN_DOMAIN,
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--enslave-interface-into-port-aggregate",
        "eth2",
    ]));
    let cur = a.events.cursor();
    a.provision_flags(&flags).await?;
    let vxlan = format!("vx{EVPN_VNI}");
    a.wait_ms(
        cur,
        "vxlan-device-ready",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("vni".to_string(), EVPN_VNI.to_string()),
            ("vxlan".to_string(), vxlan.clone()),
        ],
        90,
    )
    .await?;

    let bond = bond_name(a, "bond1").await?;
    let role_f = |r: &str, extra: &[(&str, &str)]| {
        let mut want = vec![
            kv("domain", EVPN_DOMAIN),
            kv("esi", ESI),
            kv("port", &bond),
            kv("role", r),
        ];
        want.extend(extra.iter().map(|(k, v)| kv(k, v)));
        pat("df-elected", &want)
    };
    let role = |r: &str| role_f(r, &[]);
    let flooding = |on: bool| {
        pat(
            "segment-port-flooding-set",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("port", &bond.clone()),
                kv("flood", &on.to_string()),
            ],
        )
    };

    // The DF wait timer, against the real kernel: the port is held blocked
    // (whatever the election would say) until it ends, and only then elected.
    // The wait is long enough (12s) for the helper container to read the port.
    log("DF wait timer: the bond is blocked before any election is applied");
    a.wait_ms(
        cur,
        "df-wait-started",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("esi".to_string(), ESI.to_string()),
            ("port".to_string(), bond.clone()),
            ("seconds".to_string(), DF_WAIT_SECS.to_string()),
        ],
        90,
    )
    .await?;
    if a.count_pat(cur, role("df")) != 0 {
        bail!("router-a elected before its DF wait timer ended");
    }
    a.wait_pat(cur, &flooding(false), 60).await?;
    bridge_port_flood(w, "router-a", &bond, false).await?;
    // Local bias (#24): a port in its DF wait drops core BUM through the DF
    // filter, and floods multicast/broadcast (read above) for its own hosts.
    tc_has(w, "router-a", &bond, "egress", "handle 0xe5000000", true).await?;
    let table = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    let table: serde_json::Value = serde_json::from_str(&table)?;
    if table["segments"][0]["designated_forwarder"] != false {
        bail!("show fdb lists router-a as the DF during its wait timer: {table}");
    }

    log("alone on the segment: once the timer ends router-a is the DF (hrw, nobody disagrees) and the bond floods");
    a.wait_pat(
        cur,
        role_f(
            "df",
            &[("algorithm", "hrw"), ("ac_df", "true"), ("pes", IP_A.s())],
        ),
        60,
    )
    .await?;
    a.wait_pat(cur, &flooding(true), 60).await?;

    log("pinning a MAC behind the bond and another behind an ordinary port");
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    let fdb: serde_json::Value = serde_json::from_str(&body)?;
    let bridge = fdb["bridge"]
        .as_str()
        .context("show fdb has no bridge name")?
        .to_string();
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let pin_cur = a.events.cursor();
    netns_a(w, &["ip", "link", "add", EVPN_PORT, "type", "dummy"]).await?;
    netns_a(w, &["ip", "link", "set", EVPN_PORT, "master", &bridge]).await?;
    netns_a(w, &["ip", "link", "set", EVPN_PORT, "up"]).await?;
    for (mac, dev) in [(ESI_MAC, bond.as_str()), (EVPN_LOCAL_MAC, EVPN_PORT)] {
        netns_a(
            w,
            &["bridge", "fdb", "add", mac, "dev", dev, "master", "static"],
        )
        .await?;
    }
    for (mac, port) in [(ESI_MAC, bond.as_str()), (EVPN_LOCAL_MAC, EVPN_PORT)] {
        a.wait_pat(
            pin_cur,
            pat(
                "local-mac-learned",
                &[kv("domain", EVPN_DOMAIN), kv("mac", mac), kv("port", port)],
            ),
            60,
        )
        .await?;
    }

    log("GoBGP sees the ESI on the Type-2 behind the bond, none on the other, and a Type-4");
    gobgp_evpn_rib(w, "showed the segment's Type-2", |rib| {
        rib.lines()
            .any(|l| l.contains(ESI_MAC) && l.contains(GOBGP_ESI_TEXT))
    })
    .await?;
    gobgp_evpn_rib(w, "showed the other MAC without an ESI", |rib| {
        rib.lines()
            .any(|l| l.contains(EVPN_LOCAL_MAC) && !l.contains(GOBGP_ESI_TEXT))
    })
    .await?;
    let es_route = |rib: &str| {
        rib.lines().any(|l| {
            l.contains("[type:esi]")
                && l.contains(&format!("rd:{EVPN_RD}"))
                && l.contains(GOBGP_ESI_TEXT)
                && l.contains(&format!("ip:{IP_A}"))
        })
    };
    // RFC 8584 §2.2: router-a's Type-4 carries the DF Election community.
    // GoBGP can't decode it and drops the Type-4 (`GOBGP_DF_ELECTION_REJECT`),
    // which is the evidence the community is on the wire; the rest of the
    // routes (separate UPDATEs, other attributes) are unaffected.
    log("router-a's Type-4 carries the DF Election community (GoBGP rejects it as unknown)");
    wait_gobgp_type4(w, 0).await?;

    // Type-1 (RFC 7432 §8.2/§8.4): per-ES is MAX-ET with an ESI Label community
    // (all-active here), per-EVI is tag 0 with the VNI in the label.
    log("Type-1: GoBGP sees router-a's per-ES A-D (MAX-ET, ESI Label) and per-EVI A-D (VNI)");
    // The per-ES A-D has a type 1 RD from the VTEP and the VNI (RFC 7432 §8.2.1);
    // the per-EVI one keeps the domain RD.
    let ad_route = |rib: &str, per_es: bool| {
        let rd = if per_es {
            format!("rd:{IP_A}:{}", EVPN_VNI & 0xffff)
        } else {
            format!("rd:{EVPN_RD}")
        };
        rib.lines().any(|l| {
            l.contains("[type:A-D]")
                && l.contains(&rd)
                && l.contains(GOBGP_ESI_TEXT)
                && l.contains(EVPN_RT_EXPORT)
                && if per_es {
                    l.contains("[etag:4294967295]") && l.contains("[esi-label: 0]")
                } else {
                    l.contains("[etag:0]")
                        && l.contains(&format!("[{EVPN_VNI}]"))
                        && !l.contains("esi-label")
                }
        })
    };
    gobgp_evpn_rib(w, "showed router-a's per-ES A-D", |rib| ad_route(rib, true)).await?;
    gobgp_evpn_rib(w, "showed router-a's per-EVI A-D", |rib| {
        ad_route(rib, false)
    })
    .await?;

    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    let table: serde_json::Value = serde_json::from_str(&body)?;
    if table["segments"][0]["designated_forwarder"] != true
        || table["segments"][0]["port"] != bond
        || table["segments"][0]["up"] != true
    {
        bail!("show fdb does not list the segment up with router-a as DF: {body}");
    }

    bridge_port_flood(w, "router-a", &bond, true).await?;

    // RFC 8584 §2.2.3, strictly: GoBGP's Type-4 carries no DF Election
    // community, so no AC-DF — the per-EVI filter is off and RFC 7432's
    // candidate list (every Type-4 origin) applies, and HRW falls back to
    // modulo. The bare-Type-4 PE is a candidate and, lower than router-a,
    // wins the even VNI (see `consts::ESI_PEER_NO_EVI_ORIGIN`).
    log("a peer with only a bare Type-4 and no AC-DF is a df candidate again (RFC 7432 list), and hrw falls back to modulo");
    let peer_es_no_evi = |verb: &'static str| {
        let mut v = strings(&[
            "global",
            "rib",
            verb,
            "-a",
            "evpn",
            "esi",
            ESI_PEER_NO_EVI_ORIGIN,
        ]);
        v.push("esi".to_string());
        v.extend(strings(&GOBGP_ESI));
        v.extend(strings(&["rd", "65010:2"]));
        if verb == "add" {
            v.extend(strings(&["rt", "65010:2", "encap", "vxlan"]));
        }
        v
    };
    let fallback = |r: &str, o: &str| {
        role_f(
            r,
            &[
                ("algorithm", "modulo"),
                ("ac_df", "false"),
                ("pes", &format!("{o},{IP_A}")),
            ],
        )
    };
    // RFC 7432 §7.6: GoBGP's CLI can't set the ES-Import RT, so its Type-4 is
    // not imported: it is no candidate and router-a stays the DF (#1521).
    let warn_base = a.events.cursor();
    gobgp_owned(w, peer_es_no_evi("add")).await?;
    a.wait_ms(
        warn_base,
        "evpn-type-4-ignored-es-import-rt-mismatch",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("esi".to_string(), ESI.to_string()),
            ("origin".to_string(), ESI_PEER_NO_EVI_ORIGIN.to_string()),
        ],
        30,
    )
    .await?;
    a.assert_no_pat(warn_base, fallback("non-df", ESI_PEER_NO_EVI_ORIGIN))?;
    bridge_port_flood(w, "router-a", &bond, true).await?;
    gobgp_owned(w, peer_es_no_evi("del")).await?;
    // The withdraw of an ignored Type-4 logs no marker: the election of the next step (same
    // daemon, so later in its queue) is the barrier, and `warn_base` still covers it.

    log("a second PE on the segment (FRR, with the ES-Import RT), also attached to this EVI (per-EVI A-D), with a lower address wins the election");
    let second = a.events.cursor();
    start_frr_segment(w, ESI_PEER_FRR.s(), ESI_PEER_ORIGIN.s(), ESI, ES_IMPORT_RT).await?;
    gobgp_owned(
        w,
        gobgp_ad("add", &GOBGP_ESI, false, (ESI_PEER_ORIGIN.s(), "65010:1")),
    )
    .await?;
    a.wait_pat(second, role("non-df"), 60).await?;
    a.assert_no_pat(warn_base, fallback("non-df", ESI_PEER_NO_EVI_ORIGIN))?;
    a.wait_pat(second, &flooding(false), 60).await?;
    bridge_port_flood(w, "router-a", &bond, false).await?;
    log("local bias: router-a marks what the second PE sends (enc_src_ip on vx ingress) and drops it on the bond");
    local_bias_readback(w, "router-a", &bond, &vxlan, ESI_PEER_ORIGIN.s(), true).await?;

    log("its Type-4 and per-EVI A-D withdrawn: router-a is the DF again and the bond floods");
    let df_again = a.events.cursor();
    stop_frr_segment(w, ESI_PEER_FRR.s()).await?;
    gobgp_owned(
        w,
        gobgp_ad("del", &GOBGP_ESI, false, (ESI_PEER_ORIGIN.s(), "65010:1")),
    )
    .await?;
    a.wait_pat(df_again, role("df"), 60).await?;
    bridge_port_flood(w, "router-a", &bond, true).await?;
    // No other PE on the segment: no marking, no DF filter, only the port's own.
    tc_has(
        w,
        "router-a",
        &vxlan,
        "ingress",
        &format!("enc_src_ip {ESI_PEER_ORIGIN}"),
        false,
    )
    .await?;
    tc_has(w, "router-a", &bond, "egress", "handle 0xe5000000", false).await?;

    log("mass withdrawal: MACs of a segment router-a is not on wait for their PE's per-ES A-D");
    let vni = EVPN_VNI.to_string();
    let macadv2 = |verb: &'static str, mac: &'static str, ip: &'static str| {
        let mut v = strings(&[
            "global", "rib", verb, "-a", "evpn", "macadv", mac, ip, "esi",
        ]);
        v.extend(strings(&ESI2));
        v.extend(strings(&["etag", "0", "label", &vni, "rd", ESI2_RD]));
        if verb == "add" {
            v.extend(strings(&["rt", EVPN_RT_IMPORT, "encap", "vxlan"]));
        }
        v
    };
    let ad2 = |verb: &'static str| {
        let mut v = strings(&["global", "rib", verb, "-a", "evpn", "a-d", "esi"]);
        v.extend(strings(&ESI2));
        v.extend(strings(&[
            "etag",
            "4294967295",
            "label",
            "0",
            "rd",
            ESI2_RD,
        ]));
        if verb == "add" {
            v.extend(strings(&[
                "rt",
                EVPN_RT_IMPORT,
                "encap",
                "vxlan",
                "esi-label",
                "0",
                "all-active",
            ]));
        }
        v
    };
    let installed = |mac: &str| {
        crate::events::RouteQ::keys(
            "remote-mac-installed",
            [format!("domain={EVPN_DOMAIN} mac={mac} vtep={IP_G}")],
        )
    };
    let removed = |mac: &str| {
        crate::events::RouteQ::keys(
            "remote-mac-removed",
            [format!("domain={EVPN_DOMAIN} mac={mac} vtep={IP_G}")],
        )
    };
    let installed_base: Vec<usize> = ESI2_MACS
        .iter()
        .map(|(m, _)| a.count_route(&installed(m)))
        .collect();
    for (m, ip) in ESI2_MACS {
        gobgp_owned(w, macadv2("add", m, ip)).await?;
    }
    // Their PE has not advertised the segment yet: the MACs are not usable. A held MAC logs
    // no marker, so a plain MAC sent after them on the same session is the barrier: `nos-fdbd`
    // takes the pushes in order, so its install comes after any install of a held MAC.
    let barrier = [
        "global",
        "rib",
        "add",
        "-a",
        "evpn",
        "macadv",
        ESI_BARRIER_MAC,
        ESI_BARRIER_IP,
        "etag",
        "0",
        "label",
        &vni,
        "rd",
        ESI2_RD,
        "rt",
        EVPN_RT_IMPORT,
        "encap",
        "vxlan",
    ];
    gobgp(w, &barrier).await?;
    a.wait_n_route(&installed(ESI_BARRIER_MAC), 0, 60).await?;
    for (i, (m, _)) in ESI2_MACS.iter().enumerate() {
        a.assert_count_route(&installed(m), installed_base[i])?;
    }
    gobgp(
        w,
        &[
            "global",
            "rib",
            "del",
            "-a",
            "evpn",
            "macadv",
            ESI_BARRIER_MAC,
            ESI_BARRIER_IP,
            "etag",
            "0",
            "label",
            &vni,
            "rd",
            ESI2_RD,
        ],
    )
    .await?;
    gobgp_owned(w, ad2("add")).await?;
    for (i, (m, _)) in ESI2_MACS.iter().enumerate() {
        a.wait_n_route(&installed(m), installed_base[i], 30).await?;
    }
    let body = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !body.contains("esi-label:all-active") {
        bail!("show bgp evpn does not decode the ESI Label community: {body}");
    }
    log("withdrawing that one route takes every MAC of the segment away at once");
    let removed_base: Vec<usize> = ESI2_MACS
        .iter()
        .map(|(m, _)| a.count_route(&removed(m)))
        .collect();
    gobgp_owned(w, ad2("del")).await?;
    for (i, (m, _)) in ESI2_MACS.iter().enumerate() {
        a.wait_n_route(&removed(m), removed_base[i], 30).await?;
    }
    log("advertising it again brings them back");
    let installed_base: Vec<usize> = ESI2_MACS
        .iter()
        .map(|(m, _)| a.count_route(&installed(m)))
        .collect();
    gobgp_owned(w, ad2("add")).await?;
    for (i, (m, _)) in ESI2_MACS.iter().enumerate() {
        a.wait_n_route(&installed(m), installed_base[i], 30).await?;
    }
    gobgp_owned(w, ad2("del")).await?;
    for (m, ip) in ESI2_MACS {
        gobgp_owned(w, macadv2("del", m, ip)).await?;
    }

    log("aliasing: a MAC on a segment two PEs serve is balanced over both, in the real kernel");
    let alias_mac = ESI3_MAC.0;
    let [pe1, pe2] = esi3_pes();
    let group_installed = crate::events::RouteQ::keys(
        "remote-mac-group-installed",
        [format!(
            "remote mac group installed domain={EVPN_DOMAIN} mac={alias_mac} vteps={},{}",
            pe1.0, pe2.0
        )],
    );
    let group_base = a.count_route(&group_installed);
    gobgp_owned(w, gobgp_macadv("add", &ESI3, ESI3_MAC, pe1)).await?;
    for pe in [pe1, pe2] {
        gobgp_owned(w, gobgp_ad("add", &ESI3, true, pe)).await?;
        gobgp_owned(w, gobgp_ad("add", &ESI3, false, pe)).await?;
    }
    a.wait_n_route(&group_installed, group_base, 30).await?;
    let (nexthops, entry) = kernel_aliasing(w, alias_mac).await?;
    if !entry.contains("nhid") {
        bail!("the aliased MAC's FDB entry does not use a nexthop group: {entry:?}");
    }
    let groups = nexthops
        .lines()
        .filter(|l| l.contains("group "))
        .map(|_| 1)
        .sum::<usize>();
    if groups != 1
        || !nexthops.contains(&format!("via {}", pe1.0))
        || !nexthops.contains(&format!("via {}", pe2.0))
    {
        bail!("expected one FDB group over both PEs: {nexthops}");
    }
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    let table: serde_json::Value = serde_json::from_str(&body)?;
    let aliased = table["macs"]
        .as_array()
        .and_then(|m| m.iter().find(|e| e["mac"] == alias_mac))
        .context("show fdb lacks the aliased MAC")?;
    if aliased["vteps"].as_array().map(Vec::len) != Some(2) {
        bail!("show fdb does not list both VTEPs of the aliased MAC: {aliased}");
    }

    log("the second PE stops serving the EVI: the MAC is back on the one PE that does");
    let removed = crate::events::RouteQ::keys(
        "remote-mac-group-removed",
        [format!(
            "remote mac group removed domain={EVPN_DOMAIN} mac={alias_mac} vteps={},{}",
            pe1.0, pe2.0
        )],
    );
    let alone = crate::events::RouteQ::keys(
        "remote-mac-installed",
        [format!(
            "domain={EVPN_DOMAIN} mac={alias_mac} vtep={}",
            pe1.0
        )],
    );
    let (removed_base, alone_base) = (a.count_route(&removed), a.count_route(&alone));
    gobgp_owned(w, gobgp_ad("del", &ESI3, false, pe2)).await?;
    a.wait_n_route(&removed, removed_base, 30).await?;
    a.wait_n_route(&alone, alone_base, 30).await?;
    let (_, entry) = kernel_aliasing(w, alias_mac).await?;
    if entry.contains("nhid") || !entry.contains(&format!("dst {}", pe1.0)) {
        bail!("the MAC did not fall back to its one PE: {entry:?}");
    }

    log("cleaning up the aliasing routes");
    gobgp_owned(w, gobgp_macadv("del", &ESI3, ESI3_MAC, pe1)).await?;
    for pe in [pe1, pe2] {
        gobgp_owned(w, gobgp_ad("del", &ESI3, true, pe)).await?;
    }
    gobgp_owned(w, gobgp_ad("del", &ESI3, false, pe1)).await?;

    single_active_backup(w).await?;

    log("ES down: the bond losing both members withdraws Type-4 and both Type-1, their return restores them");
    let carrier_up = pat(
        "segment-port-carrier-changed",
        &[
            kv("domain", EVPN_DOMAIN),
            kv("port", &bond.clone()),
            kv("up", "true"),
        ],
    );
    let carrier = a.events.cursor();
    // The bond has no link monitoring: it only loses carrier once every member is gone.
    link_lost(w, "router-a", &[NET_BOND1, NET_BOND2]).await;
    a.wait_ms(
        carrier,
        "segment-port-carrier-changed",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("port".to_string(), bond.clone()),
            ("up".to_string(), "false".to_string()),
        ],
        90,
    )
    .await?;
    gobgp_evpn_rib(w, "dropped router-a's segment routes", |rib| {
        !es_route(rib) && !ad_route(rib, true) && !ad_route(rib, false)
    })
    .await?;
    let type4_base = gobgp_type4_count(w).await?;
    link_back(w, "router-a", &[NET_BOND1, NET_BOND2], &["eth1", "eth2"]).await?;
    a.wait_pat(carrier, &carrier_up, 30).await?;
    gobgp_evpn_rib(w, "re-advertised router-a's segment routes", |rib| {
        ad_route(rib, true) && ad_route(rib, false)
    })
    .await?;
    // The Type-4 itself only shows as GoBGP rejecting it again.
    wait_gobgp_type4(w, type4_base).await?;

    log("back to non-DF, then clearing the ESI restores flooding and withdraws it");
    let back_nondf = a.events.cursor();
    start_frr_segment(w, ESI_PEER_FRR.s(), ESI_PEER_ORIGIN.s(), ESI, ES_IMPORT_RT).await?;
    gobgp_owned(
        w,
        gobgp_ad("add", &GOBGP_ESI, false, (ESI_PEER_ORIGIN.s(), "65010:1")),
    )
    .await?;
    a.wait_pat(back_nondf, role("non-df"), 60).await?;
    bridge_port_flood(w, "router-a", &bond, false).await?;
    let mut clear = flags.clone();
    let at = clear
        .iter()
        .position(|f| f == "--port-aggregate-esi")
        .context("the ESI flag is in the base flags")?;
    clear.drain(at..=at + 1);
    clear.push("--delete-port-aggregate-esi".to_string());
    // A df-algorithm needs an esi (commit-time check): back to the default.
    for f in &mut clear {
        if f == "hrw" {
            "modulo".clone_into(f);
        }
    }
    a.provision_flags(&clear).await?;
    bridge_port_flood(w, "router-a", &bond, true).await?;
    stop_frr_segment(w, ESI_PEER_FRR.s()).await?;
    gobgp_evpn_rib(
        w,
        "dropped router-a's Type-4, Type-1s and the Type-2's ESI",
        |rib| {
            !es_route(rib)
                && !ad_route(rib, true)
                && !ad_route(rib, false)
                && rib
                    .lines()
                    .any(|l| l.contains(ESI_MAC) && !l.contains(GOBGP_ESI_TEXT))
        },
    )
    .await
}

/// `evpn-esi`, RFC 7432 §8.4.1.2: on a single-active segment router-a is not
/// on, a MAC whose own PE loses its per-ES A-D moves to the PE the segment
/// elects as DF among the remaining ones (by their Type-4s), not to the
/// lowest address — and to the lowest address once no Type-4 is held. Read
/// back from the real kernel FDB (see `consts::esi4_pes()`). GoBGP can't send a
/// Type-4 with the ES-Import RT `nos-fdbd` requires, so the one Type-4 comes
/// from a real FRR (`router-f`, see `start_frr_segment`).
async fn single_active_backup(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("single-active backup: the MAC moves to the segment's elected DF, not the lowest address");
    let single = |v: Vec<String>| -> Vec<String> {
        v.into_iter()
            .map(|s| {
                if s == "all-active" {
                    "single-active".to_string()
                } else {
                    s
                }
            })
            .collect()
    };
    let mac = ESI4_MAC.0;
    let at = |pe: &str| {
        crate::events::RouteQ::keys(
            "remote-mac-installed",
            [
                format!("domain={EVPN_DOMAIN}"),
                format!("mac={mac}"),
                format!("vtep={pe}"),
            ],
        )
    };
    let in_kernel = |pe: &'static str| async move {
        let (_, entry) = kernel_aliasing(w, mac).await?;
        if entry.contains("nhid") || !entry.contains(&format!("dst {pe}")) {
            bail!("the MAC's FDB entry is not a plain one to {pe}: {entry:?}");
        }
        anyhow::Ok(())
    };
    let [p1, p2, _, p4] = esi4_pes();
    let base = a.count_route(&at(p1.0));
    for pe in esi4_pes() {
        gobgp_owned(w, single(gobgp_ad("add", &ESI4, true, pe))).await?;
        gobgp_owned(w, gobgp_ad("add", &ESI4, false, pe)).await?;
    }
    gobgp_owned(w, gobgp_macadv("add", &ESI4, ESI4_MAC, p1)).await?;
    a.wait_n_route(&at(p1.0), base, 30).await?;
    in_kernel(p1.0).await?;

    log("its PE loses its per-ES A-D: the backup is the PE whose Type-4 (with the ES-Import RT) is held (.24)");
    start_frr_segment(
        w,
        p4.0,
        p4.0,
        &format!("00:{}", ESI4[1]),
        "11:22:33:44:55:66",
    )
    .await?;
    let base = a.count_route(&at(p4.0));
    gobgp_owned(w, gobgp_ad("del", &ESI4, true, p1)).await?;
    a.wait_n_route(&at(p4.0), base, 30).await?;
    in_kernel(p4.0).await?;

    log("its Type-4 withdrawn: the lowest address (.22)");
    let base = a.count_route(&at(p2.0));
    stop_frr_segment(w, p4.0).await?;
    a.wait_n_route(&at(p2.0), base, 30).await?;
    in_kernel(p2.0).await?;

    gobgp_owned(w, gobgp_macadv("del", &ESI4, ESI4_MAC, p1)).await?;
    for pe in esi4_pes() {
        gobgp_owned(w, gobgp_ad("del", &ESI4, false, pe)).await?;
    }
    for pe in &esi4_pes()[1..] {
        gobgp_owned(w, gobgp_ad("del", &ESI4, true, *pe)).await?;
    }
    Ok(())
}

/// Starts FRR (`router-f`) at the fourth `ESI4` PE's address as a PE on the
/// segment: a bond with `evpn mh es-id` makes it originate the Type-4 with the
/// ES-Import RT. It peers GoBGP, which relays the route to router-a; a
/// route-map strips FRR's DF Election community, which GoBGP can't decode and
/// would treat the whole UPDATE as a withdraw. `vtep` is the Type-4's origin;
/// the container sits at `addr` and holds `vtep` on `lo` when they differ. Returns once GoBGP holds it.
async fn start_frr_segment(
    w: &World,
    addr: &'static str,
    vtep: &'static str,
    esi: &str,
    es_import: &str,
) -> anyhow::Result<()> {
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         bgp extcommunity-list expanded NODF permit DF\n\
         route-map NODF permit 10\n set extended-comm-list NODF delete\nexit\n\
         interface bond1\n evpn mh es-id {esi}\nexit\n\
         router bgp {ESI4_FRR_ASN}\n bgp router-id {vtep}\n no bgp ebgp-requires-policy\n \
         neighbor {IP_G} remote-as {ASN_G}\n address-family l2vpn evpn\n  \
         neighbor {IP_G} activate\n  neighbor {IP_G} route-map NODF out\n  \
         advertise-all-vni\n exit-address-family\nexit\n"
    );
    // A bond with an up member is the segment's port; the VXLAN device on its
    // bridge makes zebra's EVPN run.
    // A `vtep` of its own on `lo` is the gateway's address, i.e. the harness host's: it is
    // added only once router-f neither answers ARP for it nor sends ARP from it, or the
    // routers send their REST replies to router-f (#1753).
    let lo_add = if vtep == addr {
        String::new()
    } else {
        format!(
            "until grep -qx 1 /proc/sys/net/ipv4/conf/all/arp_ignore; do sleep 0.1; done && \
             ip addr add {vtep}/32 dev lo && "
        )
    };
    let setup = format!(
        "sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons && \
         {lo_add}\
         ip link add br0 type bridge && \
         ip link add vx{EVPN_VNI} type vxlan id {EVPN_VNI} local {vtep} dstport 4789 nolearning && \
         ip link set vx{EVPN_VNI} master br0 && ip link add d1 type dummy && \
         ip link add bond1 type bond mode 802.3ad && ip link set d1 master bond1 && \
         ip link set bond1 master br0 && \
         ip link set d1 up && ip link set bond1 up && ip link set br0 up && \
         ip link set vx{EVPN_VNI} up && exec /usr/lib/frr/docker-start"
    );
    w.dock.ensure_pulled(FRR_IMAGE).await?;
    w.dock
        .start_plain_caps(
            "router-f",
            FRR_IMAGE,
            NET,
            addr,
            &["sh", "-c", &setup],
            ("/etc/frr", "frr.conf", conf.as_bytes()),
            &["NET_ADMIN", "NET_RAW", "SYS_ADMIN"],
        )
        .await?;
    if vtep != addr {
        // The container's own /proc/sys is read-only: a helper in its netns writes it.
        // `arp_ignore` last: the setup script waits for it.
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                "router-f",
                &[
                    "sh",
                    "-c",
                    "cd /proc/sys/net/ipv4/conf/all && echo 2 >arp_announce && echo 1 >arp_ignore",
                ],
            )
            .await?;
    }
    gobgp_owned(
        w,
        strings(&[
            "neighbor",
            "add",
            addr,
            "as",
            &ESI4_FRR_ASN.to_string(),
            "family",
            "l2vpn-evpn",
        ]),
    )
    .await?;
    gobgp_evpn_rib(w, "learned FRR's Type-4", |rib| {
        rib.contains(&format!("es-import rt: {es_import}"))
    })
    .await
}

/// Removes the FRR PE `start_frr_segment` started and GoBGP's session to it.
async fn stop_frr_segment(w: &World, addr: &str) -> anyhow::Result<()> {
    w.dock.container_remove("router-f").await;
    gobgp_owned(w, strings(&["neighbor", "del", addr])).await?;
    Ok(())
}

/// GoBGP arguments to add/delete one PE's A-D route for `esi`: per-ES (MAX-ET,
/// all-active ESI Label) or per-EVI (tag 0, the VNI in the label), advertised
/// with `nexthop` as its VTEP.
fn gobgp_ad(
    verb: &'static str,
    esi: &[&str; 2],
    per_es: bool,
    (nexthop, rd): (&str, &str),
) -> Vec<String> {
    let (etag, label) = if per_es {
        ("4294967295".to_string(), "0".to_string())
    } else {
        ("0".to_string(), EVPN_VNI.to_string())
    };
    let mut v = strings(&["global", "rib", verb, "-a", "evpn", "a-d", "esi"]);
    v.extend(strings(esi));
    v.extend(strings(&["etag", &etag, "label", &label, "rd", rd]));
    if verb == "add" {
        v.extend(strings(&["rt", EVPN_RT_IMPORT, "encap", "vxlan"]));
        if per_es {
            v.extend(strings(&["esi-label", "0", "all-active"]));
        }
        v.extend(strings(&["nexthop", nexthop]));
    }
    v
}

/// GoBGP arguments to add/delete a MAC (with an IP, which GoBGP requires) on
/// `esi`, advertised by the PE `nexthop`.
fn gobgp_macadv(
    verb: &'static str,
    esi: &[&str; 2],
    (mac, ip): (&str, &str),
    (nexthop, rd): (&str, &str),
) -> Vec<String> {
    let mut v = strings(&[
        "global", "rib", verb, "-a", "evpn", "macadv", mac, ip, "esi",
    ]);
    v.extend(strings(esi));
    v.extend(strings(&[
        "etag",
        "0",
        "label",
        &EVPN_VNI.to_string(),
        "rd",
        rd,
    ]));
    if verb == "add" {
        v.extend(strings(&[
            "rt",
            EVPN_RT_IMPORT,
            "encap",
            "vxlan",
            "nexthop",
            nexthop,
        ]));
    }
    v
}

/// `evpn-esi`'s kernel read-back: router-a's FDB nexthop groups, and the
/// `vx<vni>` FDB entry for `mac` (empty when there is none).
async fn kernel_aliasing(w: &World, mac: &str) -> anyhow::Result<(String, String)> {
    let nexthops = netns_a(w, &["ip", "nexthop", "show"]).await?;
    let fdb = netns_a(
        w,
        &["bridge", "fdb", "show", "dev", &format!("vx{EVPN_VNI}")],
    )
    .await?;
    let entry = fdb
        .lines()
        .filter(|l| l.contains(mac) && l.contains(" self"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok((nexthops, entry))
}

/// The kernel name `router`'s `nos-interfaced` gave the port aggregate `name`.
pub(super) async fn bond_name(r: &Router, name: &str) -> anyhow::Result<String> {
    crate::poll::until(
        30,
        &format!(
            "{}: nos-interfaced never created a bond for {name}",
            r.name()
        ),
        || async {
            let body = r
                .rest_expect(Method::GET, "/v1/port-aggregates", None, 200)
                .await?;
            let aggregates: serde_json::Value = serde_json::from_str(&body)?;
            Ok(aggregates
                .as_array()
                .and_then(|v| v.iter().find(|s| s["name"] == name))
                .and_then(|s| s["bond_name"].as_str())
                .map(str::to_string))
        },
    )
    .await
}

/// `evpn-dataplane`: one PE's whole EVPN config — an eBGP session to the other
/// PE with `address-family l2vpn-evpn` and the domain, sharing one Route Target.
fn evpn_pe_flags(id: Id, rd: &str) -> Vec<String> {
    let mut flags = id.base_flags();
    flags.extend(strings(&[
        "--peer-group",
        "pg-evpn",
        "--evpn",
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        rd,
        "--evpn-rt-import",
        EVPN_DP_RT,
        "--evpn-rt-export",
        EVPN_DP_RT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
    ]));
    flags
}

/// A one-member static port aggregate, untagged in the EVPN domain, on the
/// docker-network `member` link; `esi` makes it an Ethernet Segment.
fn bond_flags(name: &str, esi: bool, member: &str) -> Vec<String> {
    let mut flags = strings(&["--port-aggregate", name]);
    if esi {
        flags.extend(strings(&["--port-aggregate-esi", ESI]));
    }
    flags.extend(strings(&[
        "--port-aggregate-untagged-domain",
        EVPN_DOMAIN,
        "--enslave-interface-into-port-aggregate",
        member,
    ]));
    flags
}

/// Runs a shell script in an end-host container; errors on a non-zero exit.
pub(super) async fn host_sh(w: &World, host: &str, script: &str) -> anyhow::Result<String> {
    let (code, out) = w.dock.exec(host, &["sh", "-c", script]).await?;
    if code != 0 {
        bail!("{host}: `{script}` exited {code}: {}", out.trim());
    }
    Ok(out)
}

/// How many ARP requests for `target` from `sender` a capture file on `host`
/// holds. `arping` prints the target MAC (`who-has X (ff:ff:..) tell Y`), the
/// kernel's own requests don't.
async fn arp_requests(
    w: &World,
    host: &str,
    file: &str,
    target: &str,
    sender: &str,
) -> anyhow::Result<usize> {
    let script = format!("grep -c -E 'who-has {target}( .*)? tell {sender}' {file} || true");
    let out = host_sh(w, host, &script).await?;
    out.trim()
        .parse()
        .with_context(|| format!("counting ARP requests in {file}: {out:?}"))
}

/// One PE of the data-plane topology: its segment bond, the docker network of
/// its CE link and the CE's interface on that link.
struct Pe {
    id: Id,
    rd: &'static str,
    bond: String,
    net_ce: &'static str,
    ce_eth: &'static str,
}

/// The data-plane topology: the PEs (router-a, router-b), which one is the
/// election's DF and which one the host sits behind.
struct Dp {
    pes: [Pe; 2],
    df: usize,
    host: usize,
}

impl Dp {
    fn df(&self) -> &Pe {
        &self.pes[self.df]
    }
    fn ndf(&self) -> &Pe {
        &self.pes[1 - self.df]
    }
    fn host(&self) -> &Pe {
        &self.pes[self.host]
    }
    /// The PE the host is not behind.
    fn other(&self) -> &Pe {
        &self.pes[1 - self.host]
    }
}

/// How many requests of `arp_broadcast`'s `(CE eth0, CE eth1, host)` came in on the CE's `eth`.
fn on_ce_eth(counts: (usize, usize, usize), eth: &str) -> usize {
    if eth == "eth0" {
        counts.0
    } else {
        counts.1
    }
}

/// `hrw` sets `df-algorithm hrw` on both PEs' bonds; the DF is then the
/// harness-computed HRW winner (`hrw::df_for_lab`, lab-dependent) and the host
/// sits behind it, so the checks cross the VXLAN whichever PE wins. Modulo's DF
/// is router-a, the host stays behind router-b.
async fn dataplane_setup(w: &mut World, single_active: bool, hrw: bool) -> anyhow::Result<Dp> {
    let df_id = if hrw { crate::hrw::df_for_lab() } else { A };
    let host_id = if hrw { df_id } else { B };
    w.start_many(vec![
        (A, Some(evpn_pe_flags(A, EVPN_DP_RD_A)), &[]),
        (B, Some(evpn_pe_flags(B, EVPN_DP_RD_B)), &[]),
    ])
    .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;
    let (ca, cb) = (a.events.cursor(), b.events.cursor());

    // The underlay is in a VRF (`rt1`): its VXLAN sockets only accept packets
    // that came in through a VRF slave with this set. Nothing in nos sets it
    // (the daemons are unprivileged and /proc/sys is read-only in the
    // container), so it is an operator prerequisite the harness applies.
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    for router in ["router-a", "router-b"] {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                router,
                &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/udp_l3mdev_accept"],
            )
            .await?;
    }

    log(format!(
        "wiring the CE (to both PEs) and the host (to {}) over docker networks",
        host_id.name
    ));
    for net in [NET_CE_A, NET_CE_B, NET_H] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[], false).await?;
        }
    }
    w.dock.network_connect(NET_CE_A, "router-a").await;
    w.dock.network_connect(NET_CE_B, "router-b").await;
    w.dock.network_connect(NET_H, host_id.name).await;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    w.dock.start_host(CE_HOST, HOST_IMAGE, NET_CE_A).await?;
    w.dock.network_connect(NET_CE_B, CE_HOST).await;
    w.dock.start_host(H_HOST, HOST_IMAGE, NET_H).await?;

    let segment_flags = |rd: &str, router: Id| {
        let mut f = evpn_pe_flags(router, rd);
        f.extend(bond_flags("bond1", true, "eth1"));
        if single_active {
            f.extend(strings(&[
                "--port-aggregate-redundancy-mode",
                "single-active",
            ]));
        }
        if hrw {
            f.extend(strings(&["--port-aggregate-df-algorithm", "hrw"]));
        }
        f
    };
    a.provision_flags(&segment_flags(EVPN_DP_RD_A, A)).await?;
    b.provision_flags(&segment_flags(EVPN_DP_RD_B, B)).await?;
    let (host_rd, host_router) = if host_id.name == A.name {
        (EVPN_DP_RD_A, a)
    } else {
        (EVPN_DP_RD_B, b)
    };
    let mut host_port = evpn_pe_flags(host_id, host_rd);
    host_port.extend(bond_flags("bond2", false, "eth2"));
    host_router.provision_flags(&host_port).await?;

    let vxlan = format!("vx{EVPN_VNI}");
    for (r, c) in [(a, ca), (b, cb)] {
        r.wait_ms(
            c,
            "vxlan-device-ready",
            &[
                ("domain".to_string(), EVPN_DOMAIN.to_string()),
                ("vni".to_string(), EVPN_VNI.to_string()),
                ("vxlan".to_string(), vxlan.clone()),
            ],
            90,
        )
        .await?;
    }
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "flood-entry-installed",
            [format!(
                "flood entry installed domain={EVPN_DOMAIN} vtep={IP_B}"
            )],
        ),
        0,
        60,
    )
    .await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "flood-entry-installed",
            [format!(
                "flood entry installed domain={EVPN_DOMAIN} vtep={IP_A}"
            )],
        ),
        0,
        60,
    )
    .await?;

    // Both PEs always advertise AC-DF (both nos), so `ac_df=true`; `pes=`
    // names both, so a PE's own lone election before the other's Type-4
    // arrives can't match.
    let alg = if hrw { "hrw" } else { "modulo" };
    log(format!(
        "election ({alg}): {} is the segment's DF, the other PE is not",
        df_id.name
    ));
    let (a_role, b_role) = if df_id.name == A.name {
        ("df", "non-df")
    } else {
        ("non-df", "df")
    };
    let (bond_a, bond_b) = (bond_name(a, "bond1").await?, bond_name(b, "bond1").await?);
    let role = |bond: &str, r: &str| {
        pat(
            "df-elected",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("esi", ESI),
                kv("port", bond),
                kv("role", r),
                kv("algorithm", alg),
                kv("ac_df", "true"),
                kv("pes", &format!("{IP_A},{IP_B}")),
            ],
        )
    };
    a.wait_pat(ca, role(&bond_a, a_role), 60).await?;
    b.wait_pat(cb, role(&bond_b, b_role), 60).await?;
    // Each decodes the other's DF Election community (RFC 8584 §2.2).
    let community = format!("df-election:{alg},ac-df");
    let evpn = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !evpn.contains(&community) {
        bail!("router-a's show bgp evpn does not show router-b's {community}: {evpn}");
    }
    Ok(Dp {
        pes: [
            Pe {
                id: A,
                rd: EVPN_DP_RD_A,
                bond: bond_a,
                net_ce: NET_CE_A,
                ce_eth: "eth0",
            },
            Pe {
                id: B,
                rd: EVPN_DP_RD_B,
                bond: bond_b,
                net_ce: NET_CE_B,
                ce_eth: "eth1",
            },
        ],
        df: usize::from(df_id.name != A.name),
        host: usize::from(host_id.name != A.name),
    })
}

/// The dual-homed CE's bond (`bond_opts` picks its mode) and the host's address.
async fn dataplane_ce(w: &World, bond_opts: &str) -> anyhow::Result<()> {
    host_sh(
        w,
        CE_HOST,
        &format!(
            "set -e; for i in eth0 eth1; do ip addr flush dev $i; ip link set $i down; done; \
             ip link add bond0 type bond {bond_opts}; \
             ip link set eth0 master bond0; ip link set eth1 master bond0; \
             ip link set bond0 up; ip addr add {CE_IP}/24 dev bond0"
        ),
    )
    .await?;
    host_sh(w, H_HOST, &format!("ip addr add {H_IP}/24 dev eth0")).await?;

    Ok(())
}

/// `evpn-mcast` (#1579): EVPN IGMP proxy (RFC 9251 Type 6) between two `nos`
/// PEs with snooping on, no Ethernet Segment (an ES-attached domain does not
/// claim the proxy until Types 7/8, #1580). A host behind router-b joins a
/// group (a hand-built IGMPv2 report); router-b originates a Type 6 and both
/// Type-3s carry the Multicast Flags community, so router-a installs a VXLAN
/// MDB entry toward router-b only (`bridge mdb show dev vx<vni>` read back)
/// and takes `vx<vni>` off the permanent router port. A sender behind
/// router-a reaches the listener. The leave withdraws everything; router-b
/// turning snooping off drops its community, so router-a goes back to
/// flooding (router port permanent, read back from the kernel).
/// Both PEs run a querier (#1753): the bridge takes a query it hears over the
/// VXLAN for another querier and then ignores the listener's leave, so each
/// PE drops its peer's IGMP and MLD queries on `vx<vni>`'s ingress (the drop
/// counters are read back), while selective, and holds the bridge's own entry
/// for `vx<vni>` as the port of every remote group. An MLD group takes the
/// same way (report, Type 6, entries, leave).
/// Needs Linux >= 6.5 (VXLAN MDB) on the host kernel.
pub async fn evpn_mcast(w: &mut World) -> anyhow::Result<()> {
    const GROUP: &str = "239.1.2.3";
    const GROUP6: &str = "ff3e::1234";
    let vxlan = format!("vx{EVPN_VNI}");
    w.start_many(vec![
        (A, Some(evpn_pe_flags(A, EVPN_DP_RD_A)), &[]),
        (B, Some(evpn_pe_flags(B, EVPN_DP_RD_B)), &[]),
    ])
    .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for router in ["router-a", "router-b"] {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                router,
                &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/udp_l3mdev_accept"],
            )
            .await?;
    }
    log("a sender behind router-a and a listener behind router-b, one docker network each");
    for (net, router, host) in [(NET_MS, "router-a", MS_HOST), (NET_ML, "router-b", ML_HOST)] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[], false).await?;
        }
        w.dock.network_connect(net, router).await;
        w.dock.start_host(host, HOST_IMAGE, net).await?;
    }
    let snooping_q = |id: Id, rd: &str, on: bool, querier: bool| {
        let mut f = evpn_pe_flags(id, rd);
        f.extend(bond_flags("bond2", false, "eth1"));
        let flag = |b: bool| if b { "true" } else { "false" };
        f.extend(strings(&[
            "--igmp-snooping",
            flag(on),
            "--mld-snooping",
            flag(on),
            "--multicast-querier",
            flag(querier),
        ]));
        f
    };
    let snooping = |id: Id, rd: &str, on: bool| snooping_q(id, rd, on, on);
    let query_drop = |igmp: bool, mld: bool| {
        pat(
            "vxlan-query-drop-set",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("vxlan", &vxlan.clone()),
                kv("igmp", &igmp.to_string()),
                kv("mld", &mld.to_string()),
            ],
        )
    };
    let router_port = |router: bool| {
        pat(
            "vxlan-multicast-router-port-set",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("vxlan", &vxlan.clone()),
                kv("router", &router.to_string()),
            ],
        )
    };
    let (closed_cur, cur_b) = (a.events.cursor(), b.events.cursor());
    let curs = [closed_cur, cur_b];
    // Snooping first, the queriers once both PEs drop their queries: a querier
    // that starts before its peer's drop is up gets heard (it queries at
    // once), and the bridge that heard it ignores leaves for 255 s. Both PEs
    // change at the same moment here, so nothing is in place to stop it.
    a.provision_flags(&snooping_q(A, EVPN_DP_RD_A, true, false))
        .await?;
    b.provision_flags(&snooping_q(B, EVPN_DP_RD_B, true, false))
        .await?;
    for (r, c) in [a, b].into_iter().zip(curs) {
        r.wait_pat(c, &query_drop(true, true), 60).await?;
    }
    a.provision_flags(&snooping(A, EVPN_DP_RD_A, true)).await?;
    b.provision_flags(&snooping(B, EVPN_DP_RD_B, true)).await?;
    for r in [a, b] {
        // start-ok: `start_many` seeded the domain: the device came up at boot, one event.
        r.wait_ms(
            crate::events::Cursor::START,
            "vxlan-device-ready",
            &[
                ("domain".to_string(), EVPN_DOMAIN.to_string()),
                ("vni".to_string(), EVPN_VNI.to_string()),
                ("vxlan".to_string(), vxlan.clone()),
            ],
            90,
        )
        .await?;
    }
    log("both Type-3s carry the Multicast Flags community: router-a stops treating vx as a router port");
    a.wait_pat(closed_cur, &router_port(false), 60).await?;
    let evpn = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !evpn.contains("mcast-flags:igmp-proxy") {
        bail!("router-a's show bgp evpn lacks router-b's mcast-flags:igmp-proxy: {evpn}");
    }
    let kernel = |router: &'static str, cmd: &'static [&'static str]| {
        let dock = &w.dock;
        async move { dock.in_netns(NETNS_HELPER_IMAGE, router, cmd).await }
    };
    let link = kernel(
        "router-a",
        &["bridge", "-d", "link", "show", "dev", "vx10100"],
    )
    .await?;
    if !link.contains("mcast_router 1") {
        bail!("router-a's {vxlan} is not an ordinary multicast port: {link}");
    }

    log(format!(
        "the listener joins {GROUP}: router-b originates a Type 6, router-a installs {IP_B} only"
    ));
    let report = |fam: &'static str, action: &'static str, group: &'static str| {
        let dock = &w.dock;
        async move {
            dock.in_netns(
                PYTHON_HELPER_IMAGE,
                ML_HOST,
                &[
                    "python3",
                    "-c",
                    include_str!("igmp_report.py"),
                    fam,
                    action,
                    group,
                    "eth0",
                ],
            )
            .await
        }
    };
    report("igmp", "join", GROUP).await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "local-mdb-group-originated",
            [format!(
                "local mdb group originated domain={EVPN_DOMAIN} group={GROUP}"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-installed",
            [format!(
                "remote mdb installed domain={EVPN_DOMAIN} group={GROUP} vtep={IP_B}"
            )],
        ),
        0,
        60,
    )
    .await?;
    let evpn = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !evpn.contains("\"route_type\":6") || !evpn.contains(GROUP) {
        bail!("router-a's show bgp evpn lacks the Type 6 for {GROUP}: {evpn}");
    }
    let mdb = kernel(
        "router-a",
        &["bridge", "-d", "mdb", "show", "dev", "vx10100"],
    )
    .await?;
    // The helper's iproute2 (6.1) does not print the entry's `dst`: the VTEP
    // is the `remote mdb installed` line above and `nos-mdb`'s pinned bytes.
    if !mdb.lines().any(|l| l.contains(&format!("grp {GROUP} "))) {
        bail!("router-a's VXLAN MDB has no {GROUP} entry: {mdb}");
    }
    // The bridge forwards the group into `vx10100` only with its own entry,
    // next to the VXLAN one, not from a report flooded over the VXLAN (#1753).
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-port-installed",
            [format!(
                "remote mdb port installed domain={EVPN_DOMAIN} group={GROUP} vxlan={vxlan}"
            )],
        ),
        0,
        60,
    )
    .await?;
    bridge_port_entry(w, "router-a", GROUP, true).await?;

    log("a stream from the sender reaches the listener across the VXLAN");
    host_sh(
        w,
        ML_HOST,
        "rm -f /tmp/m; timeout 15 tcpdump -l -n -Q in -i eth0 udp port 5000 >/tmp/m 2>&1 &",
    )
    .await?;
    wait_capture_open(w, ML_HOST, &["/tmp/m"]).await?;
    let send = "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);\
                [s.sendto(b'x'*20,('239.1.2.3',5000)) for _ in range(5)]";
    host_sh(w, MS_HOST, "ip route replace 224.0.0.0/4 dev eth0").await?;
    w.dock
        .in_netns(PYTHON_HELPER_IMAGE, MS_HOST, &["python3", "-c", send])
        .await?;
    // The capture has all 5 datagrams once its count reaches 5; a sixth would be a duplicate.
    let seen = crate::poll::until(30, "the listener's capture holds 5 datagrams", || async {
        let seen = host_sh(
            w,
            ML_HOST,
            "grep -c 'IP .* > 239.1.2.3.5000' /tmp/m || true",
        )
        .await?;
        Ok((seen.trim().parse::<usize>().unwrap_or(0) >= 5).then_some(seen))
    })
    .await?;
    if seen.trim() != "5" {
        bail!(
            "the listener saw {} of the 5 datagrams for {GROUP}; capture:\n{}",
            seen.trim(),
            host_sh(w, ML_HOST, "cat /tmp/m").await?
        );
    }

    // A querier behind router-a sends general queries, both families, and
    // router-a floods them over the VXLAN. Without a drop, router-b's bridge
    // takes one for the querier of the whole domain, sends no query of its own
    // and ignores the leave below (#1753). Router-a drops them on its VXLAN
    // egress; the second time that drop is removed by hand (a peer that does
    // not filter) and router-b drops them on its VXLAN ingress.
    let inject = |fam: &'static str| {
        let dock = &w.dock;
        async move {
            dock.in_netns(
                PYTHON_HELPER_IMAGE,
                MS_HOST,
                &[
                    "python3",
                    "-c",
                    include_str!("igmp_report.py"),
                    fam,
                    "query",
                    if fam == "igmp" { "0.0.0.0" } else { "::" },
                    "eth0",
                ],
            )
            .await
        }
    };
    log("a querier behind router-a sends general queries: router-a drops them on the VXLAN egress");
    let (before_a, before_b) = (
        query_counts(w, "router-a", "egress").await?,
        query_counts(w, "router-b", "ingress").await?,
    );
    for fam in ["igmp", "mld"] {
        inject(fam).await?;
    }
    wait_query_drops(w, "router-a", "egress", before_a).await?;
    if query_counts(w, "router-b", "ingress").await? != before_b {
        bail!("a query reached router-b's {vxlan} through router-a's egress drop");
    }
    log("a peer that does not filter: router-b drops the queries on the VXLAN ingress");
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-a",
            &[
                "sh",
                "-c",
                "tc filter del dev vx10100 egress prio 1 protocol ip && \
                 tc filter del dev vx10100 egress prio 2 protocol ipv6",
            ],
        )
        .await?;
    for fam in ["igmp", "mld"] {
        inject(fam).await?;
    }
    wait_query_drops(w, "router-b", "ingress", before_b).await?;

    log("the leave withdraws the Type 6 and the VXLAN MDB entry");
    report("igmp", "leave", GROUP).await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "local-mdb-group-withdrawn",
            [format!(
                "local mdb group withdrawn domain={EVPN_DOMAIN} group={GROUP}"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-removed",
            [format!(
                "remote mdb removed domain={EVPN_DOMAIN} group={GROUP} vtep={IP_B}"
            )],
        ),
        0,
        60,
    )
    .await?;
    let mdb = kernel(
        "router-a",
        &["bridge", "-d", "mdb", "show", "dev", "vx10100"],
    )
    .await?;
    if mdb.contains(GROUP) {
        bail!("router-a's VXLAN MDB still lists {GROUP}: {mdb}");
    }
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-port-removed",
            [format!(
                "remote mdb port removed domain={EVPN_DOMAIN} group={GROUP} vxlan={vxlan}"
            )],
        ),
        0,
        60,
    )
    .await?;
    bridge_port_entry(w, "router-a", GROUP, false).await?;

    log(format!(
        "the same for an MLD group: {GROUP6} joins, is proxied, and its leave withdraws it"
    ));
    report("mld", "join", GROUP6).await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "local-mdb-group-originated",
            [format!(
                "local mdb group originated domain={EVPN_DOMAIN} group={GROUP6}"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-installed",
            [format!(
                "remote mdb installed domain={EVPN_DOMAIN} group={GROUP6} vtep={IP_B}"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-port-installed",
            [format!(
                "remote mdb port installed domain={EVPN_DOMAIN} group={GROUP6} vxlan={vxlan}"
            )],
        ),
        0,
        60,
    )
    .await?;
    bridge_port_entry(w, "router-a", GROUP6, true).await?;
    report("mld", "leave", GROUP6).await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "local-mdb-group-withdrawn",
            [format!(
                "local mdb group withdrawn domain={EVPN_DOMAIN} group={GROUP6}"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-removed",
            [format!(
                "remote mdb removed domain={EVPN_DOMAIN} group={GROUP6} vtep={IP_B}"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mdb-port-removed",
            [format!(
                "remote mdb port removed domain={EVPN_DOMAIN} group={GROUP6} vxlan={vxlan}"
            )],
        ),
        0,
        60,
    )
    .await?;
    bridge_port_entry(w, "router-a", GROUP6, false).await?;

    log("router-b stops proxying: router-a floods again (vx is a permanent router port)");
    let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
    b.provision_flags(&snooping(B, EVPN_DP_RD_B, false)).await?;
    a.wait_pat(cur_a, &router_port(true), 60).await?;
    // Flooding again, a peer may elect: no drop left, on either PE.
    a.wait_pat(cur_a, &query_drop(false, false), 60).await?;
    b.wait_pat(cur_b, &query_drop(false, false), 60).await?;
    for router in ["router-a", "router-b"] {
        for hook in ["ingress", "egress"] {
            let shown = tc_show_vxlan(w, router, hook).await?;
            if shown.contains("ip_proto") {
                bail!("{router}'s {vxlan} still drops queries on {hook} while flooding: {shown}");
            }
        }
    }
    let link = kernel(
        "router-a",
        &["bridge", "-d", "link", "show", "dev", "vx10100"],
    )
    .await?;
    if !link.contains("mcast_router 2") {
        bail!("router-a's {vxlan} is not a permanent router port while flooding: {link}");
    }
    let cur_a = a.events.cursor();
    b.provision_flags(&snooping(B, EVPN_DP_RD_B, true)).await?;
    a.wait_pat(cur_a, &router_port(false), 60).await?;
    a.wait_pat(cur_a, &query_drop(true, true), 60).await?;
    for hook in ["ingress", "egress"] {
        let shown = tc_show_vxlan(w, "router-a", hook).await?;
        if !(shown.contains(QUERY_KEY_IGMP) && shown.contains(QUERY_KEY_MLD)) {
            bail!("router-a's {vxlan} lacks its query drops on {hook} when proxying came back: {shown}");
        }
    }

    for host in [MS_HOST, ML_HOST] {
        w.dock.container_remove(host).await;
    }
    for (net, router) in [(NET_MS, "router-a"), (NET_ML, "router-b")] {
        w.dock.network_disconnect(net, router).await;
        w.dock.network_remove(net).await;
    }
    Ok(())
}

/// The header line of each query drop in `tc -s filter show`: `VX_PRIO_IGMP`
/// (1) and `VX_PRIO_MLD` (2) in `fdb/src/driver/linux.rs`. Not the printed
/// match (`ip_proto 02` in iproute2 6.1, `ip_proto 0x02` in 6.15).
const QUERY_KEY_IGMP: &str = "pref 1 flower chain 0 handle";
const QUERY_KEY_MLD: &str = "pref 2 flower chain 0 handle";

/// `dropped N` of the filter whose listing contains `key`, in `tc -s filter
/// show` output.
fn query_drops(show: &str, key: &str) -> Option<u64> {
    let rest = &show[show.find(key)?..];
    let at = rest.find("(dropped ")? + "(dropped ".len();
    rest[at..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// `tc -s filter show dev vx<vni> <hook>` (`ingress` or `egress`) in
/// `router`'s netns.
async fn tc_show_vxlan(w: &World, router: &'static str, hook: &str) -> anyhow::Result<String> {
    let vxlan = format!("vx{EVPN_VNI}");
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            router,
            &["tc", "-s", "filter", "show", "dev", &vxlan, hook],
        )
        .await
}

/// The IGMP and the MLD drop counts of `router`'s `vx<vni>` `hook`.
async fn query_counts(w: &World, router: &'static str, hook: &str) -> anyhow::Result<(u64, u64)> {
    let shown = tc_show_vxlan(w, router, hook).await?;
    let count = |key: &str| {
        query_drops(&shown, key).ok_or_else(|| {
            anyhow::anyhow!(
                "{router}'s vx{EVPN_VNI} {hook} has no `{key}` count: {}",
                shown.replace('\n', " | ")
            )
        })
    };
    Ok((count(QUERY_KEY_IGMP)?, count(QUERY_KEY_MLD)?))
}

/// Waits until both drop filters of `router`'s `vx<vni>` `hook` have dropped
/// more than `above`: the queries arrived and the filters ate them.
async fn wait_query_drops(
    w: &World,
    router: &'static str,
    hook: &str,
    above: (u64, u64),
) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!(
            "{router}'s vx{EVPN_VNI} {hook} dropped no new IGMP and MLD query (was {above:?})"
        ),
        || async {
            let now = query_counts(w, router, hook).await?;
            Ok((now.0 > above.0 && now.1 > above.1).then_some(()))
        },
    )
    .await
}

/// Whether the bridge's own MDB of `router` holds `group` for the port
/// `vx<vni>` as a permanent entry, as `want` says (the VXLAN device's MDB
/// has the same words, but starts with `dev vx`).
async fn bridge_port_entry(
    w: &World,
    router: &'static str,
    group: &str,
    want: bool,
) -> anyhow::Result<()> {
    let mdb = w
        .dock
        .in_netns(NETNS_HELPER_IMAGE, router, &["bridge", "mdb", "show"])
        .await?;
    let port = format!("port vx{EVPN_VNI} grp {group} permanent");
    let held = mdb
        .lines()
        .any(|l| l.starts_with("dev br") && l.contains(&port));
    if held != want {
        bail!(
            "{router}'s bridge MDB {} `{port}`: {mdb}",
            if want { "lacks" } else { "still holds" }
        );
    }
    Ok(())
}

/// 5 datagrams from the host to `group`, counted on each CE link: how many
/// reached the CE through `(eth0, eth1)`.
async fn stream_to_ce(w: &World, group: &str) -> anyhow::Result<(usize, usize)> {
    host_sh(
        w,
        CE_HOST,
        "rm -f /tmp/m0 /tmp/m1; for i in 0 1; do \
         timeout 14 tcpdump -l -n -Q in -i eth$i udp port 5000 or udp port 5001 >/tmp/m$i 2>&1 & done",
    )
    .await?;
    wait_capture_open(w, CE_HOST, &["/tmp/m0", "/tmp/m1"]).await?;
    host_sh(w, H_HOST, "ip route replace 224.0.0.0/4 dev eth0").await?;
    // 5 datagrams to port 5000, then 5 to port 5001: they take the same paths, so once the
    // 5001 ones are captured the 5000 ones have been through every path.
    let send = format!(
        "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);\
         [s.sendto(b'x'*20,('{group}',p)) for p in (5000,5001) for _ in range(5)]"
    );
    w.dock
        .in_netns(PYTHON_HELPER_IMAGE, H_HOST, &["python3", "-c", &send])
        .await?;
    let count = |port: u16, i: usize| async move {
        let out = host_sh(
            w,
            CE_HOST,
            &format!("grep -c 'IP .* > {group}.{port}' /tmp/m{i} || true"),
        )
        .await?;
        anyhow::Ok(out.trim().parse::<usize>().unwrap_or(0))
    };
    crate::poll::until(30, "the barrier datagrams reached the CE", || async {
        Ok(((count(5001, 0).await? + count(5001, 1).await?) >= 5).then_some(()))
    })
    .await?;
    Ok((count(5000, 0).await?, count(5000, 1).await?))
}

/// Removes the CE, the host and their networks.
async fn dataplane_teardown(w: &World) -> anyhow::Result<()> {
    for host in [CE_HOST, H_HOST] {
        w.dock.container_remove(host).await;
    }
    for (net, router) in [
        (NET_CE_A, "router-a"),
        (NET_CE_B, "router-b"),
        (NET_H, "router-a"),
        (NET_H, "router-b"),
    ] {
        w.dock.network_disconnect(net, router).await;
        w.dock.network_remove(net).await;
    }
    Ok(())
}

/// The EVPN data plane, for real: two `nos` PEs over a VXLAN underlay in a
/// VRF, a CE dual-homed to both through one Ethernet Segment (a bond of one
/// docker-network link to each PE), and a host behind the DF. Unlike
/// `evpn-fdb`/`evpn-esi` (control plane and kernel state, against GoBGP) this
/// sends frames.
///
/// Both PEs run RFC 8584 HRW (`df-algorithm hrw`). The DF is the winner the
/// harness computes (`hrw::df_for_lab`: router-b on labs 0 and 1, router-a on
/// lab 2) and the host is wired behind it; on lab 0 modulo would elect the
/// other PE, so the DF read back from the kernel proves HRW ran. With the CE's
/// link to the DF gone (from below, so its bond loses carrier and its segment
/// is down), every frame the CE sends enters the non-DF and must cross the
/// VXLAN to reach the host, and back: the DF reaches the CE through the
/// non-DF (its remote Type-2 falls back to a VXLAN entry). With the link back,
/// the DF pins the CE's MAC to its own bond (#173, read back from the kernel,
/// as is learning off on the VXLAN port); one broadcast from the host reaches
/// the CE through the DF only — once — while the non-DF's link stays silent;
/// with the CE's link to the other PE down instead, the CE is bridged locally
/// on the host's PE.
pub async fn evpn_dataplane(w: &mut World) -> anyhow::Result<()> {
    const GROUP: &str = "239.1.2.3";
    let dp = dataplane_setup(w, false, true).await?;
    // Everything below says df/ndf/host, never a router: the HRW winner differs per lab.
    let (df, ndf, host_pe, other_pe) = (dp.df(), dp.ndf(), dp.host(), dp.other());
    let (a, b) = (w.a()?, w.b()?);
    let (bond_a, bond_b) = (&dp.pes[0].bond, &dp.pes[1].bond);
    let (dfr, ndfr) = (w.get(df.id)?, w.get(ndf.id)?);
    let (dfn, ndfn) = (df.id.name, ndf.id.name);
    bridge_port_flood(w, ndfn, &ndf.bond, false).await?;
    bridge_port_flood(w, dfn, &df.bond, true).await?;
    let vxlan = format!("vx{EVPN_VNI}");
    for router in ["router-a", "router-b"] {
        let link = w
            .dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                router,
                &["bridge", "-d", "link", "show", "dev", &vxlan],
            )
            .await?;
        if !link.contains("learning off") {
            bail!("{router}'s {vxlan} does not read learning off: {link}");
        }
    }
    log("local bias in the kernel: the non-DF drops core BUM too, the DF only the other PE's");
    local_bias_readback(w, ndfn, &ndf.bond, &vxlan, df.id.ip.s(), true).await?;
    local_bias_readback(w, dfn, &df.bond, &vxlan, ndf.id.ip.s(), false).await?;

    log("the CE bonds its two links; the host takes an address");
    dataplane_ce(w, "mode balance-xor miimon 100 xmit_hash_policy layer2").await?;
    let ce_mac = host_sh(w, CE_HOST, "cat /sys/class/net/bond0/address")
        .await?
        .trim()
        .to_string();

    log(format!(
        "unicast across the VXLAN: {dfn} (the DF, the host's PE) loses its CE link, so every frame enters {ndfn}"
    ));
    let carrier_df = |up: bool| {
        pat(
            "segment-port-carrier-changed",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("port", &df.bond),
                kv("up", &up.to_string()),
            ],
        )
    };
    // Before the DF's Type-4 arrived, the other PE may have elected itself alone.
    let df_ndf = pat(
        "df-elected",
        &[
            kv("domain", EVPN_DOMAIN),
            kv("esi", ESI),
            kv("port", &ndf.bond),
            kv("role", "df"),
        ],
    );
    let (cur_d, cur_n) = (dfr.events.cursor(), ndfr.events.cursor());
    host_sh(w, CE_HOST, &format!("ip link set {} down", df.ce_eth)).await?;
    link_lost(w, dfn, &[df.net_ce]).await;
    dfr.wait_pat(cur_d, carrier_df(false), 60).await?;
    ndfr.wait_pat(cur_n, &df_ndf, 60).await?;
    ping_until(w, CE_HOST, H_IP, 30).await?;
    host_sh(w, CE_HOST, &format!("ping -c 3 -W 2 {H_IP}")).await?;
    host_sh(w, H_HOST, &format!("ping -c 3 -W 2 {CE_IP}")).await?;
    // The DF's own segment is down: the CE's MAC goes to the other PE.
    dfr.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mac-installed",
            [format!(
                "domain={EVPN_DOMAIN} mac={ce_mac} vtep={}",
                ndf.id.ip
            )],
        ),
        0,
        60,
    )
    .await?;

    neigh_suppression(w, &dp).await?;

    log(format!(
        "{dfn}'s CE link back: it is the DF again and pins the CE's MAC to its bond"
    ));
    let df_df = pat(
        "df-elected",
        &[
            kv("domain", EVPN_DOMAIN),
            kv("esi", ESI),
            kv("port", &df.bond),
            kv("role", "df"),
        ],
    );
    let pinned = pat(
        "remote-mac-pinned",
        &[
            kv("domain", EVPN_DOMAIN),
            kv("mac", &ce_mac),
            kv("port", &df.bond),
        ],
    );
    let back = dfr.events.cursor();
    link_back(w, dfn, &[df.net_ce], &["eth1"]).await?;
    dfr.wait_pat(back, carrier_df(true), 60).await?;
    dfr.wait_pat(back, &pinned, 60).await?;
    dfr.wait_pat(back, &df_df, 60).await?;
    crate::poll::until(
        30,
        &format!("{dfn}'s {} holds no pin for the CE's MAC {ce_mac}", df.bond),
        || async {
            let fdb = w
                .dock
                .in_netns(
                    NETNS_HELPER_IMAGE,
                    dfn,
                    &["bridge", "fdb", "show", "dev", &df.bond],
                )
                .await?;
            Ok(fdb
                .lines()
                .any(|l| l.contains(&ce_mac) && l.contains("static"))
                .then_some(()))
        },
    )
    .await?;

    log("BUM: one broadcast from the host reaches the CE once, through the DF only");
    ce_link_up(w, df.ce_eth).await?;
    let counts = arp_broadcast(w, None).await?;
    let (via_df, via_non_df) = (on_ce_eth(counts, df.ce_eth), on_ce_eth(counts, ndf.ce_eth));
    if (via_df, via_non_df) != (1, 0) {
        bail!(
            "the host's broadcast reached the CE {via_df}x through {dfn} (the DF) and \
             {via_non_df}x through {ndfn} (the non-DF); expected exactly 1 and 0\n\
             captures: {}",
            host_sh(w, CE_HOST, "tail -n +1 /tmp/e0 /tmp/e1").await?
        );
    }

    // The echo local bias removes (RFC 8365 §8.3.1): the CE broadcasts on its
    // link to the non-DF, the non-DF floods it to the DF, and the DF used to
    // send it back out of the segment.
    log("local bias: the CE's broadcast out of its link to the non-DF is not echoed back through the DF, and the host gets it once");
    // The link flaps and DF re-elections above rewrote the filters: read them
    // back again, so a missing one fails here by name rather than as a count.
    local_bias_readback(w, ndfn, &ndf.bond, &vxlan, df.id.ip.s(), true).await?;
    local_bias_readback(w, dfn, &df.bond, &vxlan, ndf.id.ip.s(), false).await?;
    let (echo_0, echo_1, host) = arp_broadcast(w, Some(ndf.ce_eth)).await?;
    if (echo_0, echo_1, host) != (0, 0, 1) {
        bail!(
            "the CE's own broadcast came back {echo_0}x on its eth0 (router-a) and {echo_1}x on \
             its eth1 (router-b), and reached the host {host}x; expected 0, 0 and 1\n\
             captures: {}\ntc:{}",
            host_sh(w, CE_HOST, "tail -n +1 /tmp/e0 /tmp/e1").await?,
            bias_counters(w, [bond_a, bond_b], &vxlan).await
        );
    }

    // EVPN IGMP/MLD sync (RFC 9251 Types 7/8, #1580). A host behind the CE
    // reports on the DF's link only: the DF originates a Type 7, the non-DF
    // installs the group on its bond (so a failover DF already forwards).
    log(format!(
        "igmp sync: snooping on both PEs, the CE reports {GROUP} on its link to {dfn}"
    ));
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    let snoop = |id: Id, rd: &str| {
        let mut f = evpn_pe_flags(id, rd);
        f.extend(bond_flags("bond1", true, "eth1"));
        f.extend(strings(&[
            "--port-aggregate-df-algorithm",
            "hrw",
            "--igmp-snooping",
            "true",
            "--multicast-querier",
            // Only the host's PE queries: the CE joins both links, so a query from the other
            // PE would make this bridge defer to it as the querier and ignore the host's
            // leave (the bridge dump of a failed cell showed `mcast_querier 1` on both and
            // the member's timer never lowered, #2035).
            if id.name == df.id.name {
                "true"
            } else {
                "false"
            },
        ]));
        f
    };
    let applied = pat(
        "multicast-snooping-applied",
        &[kv("domain", EVPN_DOMAIN), kv("igmp", "true")],
    );
    let (snoop_a, snoop_b) = (a.events.cursor(), b.events.cursor());
    a.provision_flags(&snoop(A, EVPN_DP_RD_A)).await?;
    b.provision_flags(&snoop(B, EVPN_DP_RD_B)).await?;
    a.wait_pat(snoop_a, &applied, 60).await?;
    b.wait_pat(snoop_b, &applied, 60).await?;
    let report = |action: &'static str| {
        let dock = &w.dock;
        let eth = df.ce_eth;
        async move {
            dock.in_netns(
                PYTHON_HELPER_IMAGE,
                CE_HOST,
                &[
                    "python3",
                    "-c",
                    include_str!("igmp_report.py"),
                    "igmp",
                    action,
                    GROUP,
                    eth,
                ],
            )
            .await
        }
    };
    let (jcur_d, jcur_n) = (dfr.events.cursor(), ndfr.events.cursor());
    report("join").await?;
    let join = |op: nos_proto::IgmpSyncOp| {
        move |e: &nos_proto::TelemetryEvent| {
            matches!(&e.kind, nos_proto::EventKind::IgmpSync { op: o, domain, group }
                if *o == op && domain == EVPN_DOMAIN && group == GROUP)
        }
    };
    dfr.events
        .next(
            jcur_d,
            "igmp sync originated",
            30,
            join(nos_proto::IgmpSyncOp::JoinOriginated),
        )
        .await?;
    ndfr.events
        .next(
            jcur_n,
            "igmp sync installed",
            30,
            join(nos_proto::IgmpSyncOp::Installed),
        )
        .await?;
    // RFC 9251 §9.5 (#1788): the Type 7 on the peer carries the ES-Import RT and
    // the EVI-RT, no route target of the domain.
    let t7 = ndfr
        .wait_state("/v1/bgp/evpn", 30, |v| {
            let mut found = Vec::new();
            collect_route_type(v, 7, &mut found);
            !found.is_empty()
        })
        .await?;
    let mut found = Vec::new();
    collect_route_type(&t7, 7, &mut found);
    for r in &found {
        if !r.contains("ES-Import") || !r.contains("evi-rt:") || r.contains("RT:") {
            bail!("{ndfn}'s Type 7 must carry ES-Import and evi-rt only: {r}");
        }
    }
    let table = ndfr
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    if !table.contains("mcast_sync") || !table.contains(GROUP) {
        bail!("{ndfn}'s show fdb lists no synced membership for {GROUP}: {table}");
    }
    log(format!(
        "the host's stream reaches the CE once, through {dfn} (the DF) only"
    ));
    let seen = stream_to_ce(w, GROUP).await?;
    let (via_df, via_ndf) = if df.ce_eth == "eth0" {
        seen
    } else {
        (seen.1, seen.0)
    };
    if (via_df, via_ndf) != (5, 0) {
        bail!(
            "the stream reached the CE {via_df}x through {dfn} (the DF) and {via_ndf}x through \
             {ndfn}; expected 5 and 0\ncaptures: {}",
            host_sh(w, CE_HOST, "tail -n +1 /tmp/m0 /tmp/m1").await?
        );
    }

    // Local bias changes who delivers a non-DF's own hosts' BUM: with modulo
    // router-a is the DF. The host's broadcast must reach the CE once through
    // the host's PE (a non-DF delivers what it sourced locally, and a DF does
    // anyway) and never through the other PE.
    log(format!(
        "modulo instead of hrw: router-a becomes the DF; the host's broadcast still reaches the CE once, through its own PE {}",
        host_pe.id.name
    ));
    let df_alg = |id: Id, rd: &str| {
        let mut f = evpn_pe_flags(id, rd);
        f.extend(bond_flags("bond1", true, "eth1"));
        f.extend(strings(&["--port-aggregate-df-algorithm", "modulo"]));
        f
    };
    let role = |bond: &str, r: &str, alg: &str| {
        pat(
            "df-elected",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("esi", ESI),
                kv("port", bond),
                kv("role", r),
                kv("algorithm", alg),
                kv("ac_df", "true"),
                kv("pes", &format!("{IP_A},{IP_B}")),
            ],
        )
    };
    let (mod_a, mod_b) = (a.events.cursor(), b.events.cursor());
    a.provision_flags(&df_alg(A, EVPN_DP_RD_A)).await?;
    b.provision_flags(&df_alg(B, EVPN_DP_RD_B)).await?;
    a.wait_pat(mod_a, role(bond_a, "df", "modulo"), 60).await?;
    b.wait_pat(mod_b, role(bond_b, "non-df", "modulo"), 60)
        .await?;
    local_bias_readback(w, "router-a", bond_a, &vxlan, IP_B.s(), false).await?;
    local_bias_readback(w, "router-b", bond_b, &vxlan, IP_A.s(), true).await?;
    let counts = arp_broadcast(w, None).await?;
    let (via_host, via_other) = (
        on_ce_eth(counts, host_pe.ce_eth),
        on_ce_eth(counts, other_pe.ce_eth),
    );
    if (via_host, via_other) != (1, 0) {
        bail!(
            "the host's broadcast reached the CE {via_host}x through {} (its own PE) and \
             {via_other}x through {} (the other); expected exactly 1 and 0\n\
             captures: {}",
            host_pe.id.name,
            other_pe.id.name,
            host_sh(w, CE_HOST, "tail -n +1 /tmp/e0 /tmp/e1").await?
        );
    }

    // Election change: router-a is the DF now. Local bias lets the host's own
    // PE deliver its host's multicast to its own port, so the stream may come
    // through either link, but exactly once in all: no loss, no duplicate.
    log("igmp sync: after the election the stream still reaches the CE exactly once");
    let (via_a, via_b) = stream_to_ce(w, GROUP).await?;
    if via_a + via_b != 5 {
        bail!(
            "the stream reached the CE {via_a}x through router-a (the DF) and {via_b}x through \
             router-b; expected 5 in all\ncaptures: {}",
            host_sh(w, CE_HOST, "tail -n +1 /tmp/m0 /tmp/m1").await?
        );
    }
    log("igmp sync: the leave is originated as a Type 8; the other PE arms one Leave timer and drops the group");
    let sync = |op: nos_proto::IgmpSyncOp| {
        move |e: &nos_proto::TelemetryEvent| {
            matches!(&e.kind, nos_proto::EventKind::IgmpSync { op: o, domain, group }
                if *o == op && domain == EVPN_DOMAIN && group == GROUP)
        }
    };
    let (cur_d, cur_n) = (dfr.events.cursor(), ndfr.events.cursor());
    // A leave report can be missed by a bridge that is not (yet) the querier of the
    // segment: resend it (idempotent) until the DF originates the Type 8 (#2035),
    // like the join above.
    let mut originated = None;
    for attempt in 0..6 {
        if attempt > 0 {
            log(format!(
                "igmp sync: no Type 8 yet, resending the leave (attempt {attempt})"
            ));
        }
        report("leave").await?;
        originated = Some(
            dfr.events
                .next(
                    cur_d,
                    "igmp sync leave originated",
                    8,
                    sync(nos_proto::IgmpSyncOp::LeaveOriginated),
                )
                .await,
        );
        if originated.as_ref().is_some_and(Result::is_ok) {
            break;
        }
    }
    if originated.as_ref().is_none_or(Result::is_err) {
        // The state of the DF's bridge when no Type 8 came: the querier and the member's
        // timer decide whether the leave counts (a possible product bug, #2035).
        use std::fmt::Write as _;
        let mut dump = String::new();
        for r in [dfr, ndfr] {
            for cmd in [
                &["bridge", "-d", "mdb", "show"][..],
                &["bridge", "-d", "link", "show"][..],
                &["ip", "-d", "link", "show", "br1"][..],
                &["tc", "filter", "show", "dev", "vx10100", "ingress"][..],
                &["tc", "filter", "show", "dev", "vx10100", "egress"][..],
            ] {
                let out = w
                    .dock
                    .in_netns(NETNS_HELPER_IMAGE, r.name(), cmd)
                    .await
                    .unwrap_or_else(|e| format!("{e:#}"));
                let _ = write!(dump, "\n--- {} {cmd:?}\n{out}", r.name());
            }
        }
        bail!("no igmp sync leave originated after 6 leave reports{dump}");
    }
    originated.context("no leave attempt")??;
    let timer = ndfr
        .events
        .next(
            cur_n,
            "igmp sync leave timer started",
            30,
            sync(nos_proto::IgmpSyncOp::LeaveTimerStarted),
        )
        .await?;
    // A second leave does not restart the running timer: no second
    // `LeaveTimerStarted` before the group is removed (the same daemon's
    // queue, so `Removed` proves it would be there).
    report("leave").await?;
    let first = timer.ev.seq;
    let again = sync(nos_proto::IgmpSyncOp::LeaveTimerStarted);
    ndfr.events
        .none_before(
            cur_n,
            "igmp sync removed",
            30,
            move |e| e.seq > first && again(e),
            sync(nos_proto::IgmpSyncOp::Removed),
        )
        .await?;
    let table = ndfr
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    if table.contains(GROUP) {
        bail!("{ndfn}'s show fdb still lists {GROUP} after the leave: {table}");
    }

    // RFC 9785 Highest-Preference, nos against nos: router-b announces the
    // higher preference, so it is the DF on every lab, read back from the kernel.
    log("df-algorithm preference: router-b (60000 against 30000) becomes the DF");
    let pref = |id: Id, rd: &str, p: &str| {
        let mut f = evpn_pe_flags(id, rd);
        f.extend(bond_flags("bond1", true, "eth1"));
        f.extend(strings(&[
            "--port-aggregate-df-algorithm",
            "preference",
            "--port-aggregate-df-preference",
            p,
        ]));
        f
    };
    let (pref_a, pref_b) = (a.events.cursor(), b.events.cursor());
    a.provision_flags(&pref(A, EVPN_DP_RD_A, "30000")).await?;
    b.provision_flags(&pref(B, EVPN_DP_RD_B, "60000")).await?;
    a.wait_pat(pref_a, role(bond_a, "non-df", "preference"), 60)
        .await?;
    b.wait_pat(pref_b, role(bond_b, "df", "preference"), 60)
        .await?;
    local_bias_readback(w, "router-a", bond_a, &vxlan, IP_B.s(), true).await?;
    local_bias_readback(w, "router-b", bond_b, &vxlan, IP_A.s(), false).await?;

    log(format!(
        "the CE's link to {} goes down: it is bridged locally on {}",
        other_pe.id.name, host_pe.id.name
    ));
    host_sh(w, CE_HOST, &format!("ip link set {} down", other_pe.ce_eth)).await?;
    host_sh(w, CE_HOST, &format!("ping -c 3 -W 2 {H_IP}")).await?;
    // The CE now sends through the host PE's pin, so it advertises it too.
    same_segment_no_move(w, &ce_mac, [(A, IP_B.s()), (B, IP_A.s())]).await?;

    dataplane_teardown(w).await
}

/// #172: the CE's MAC behind the all-active segment, advertised by both PEs
/// (RFC 7432 §8.4), is not an RFC 7432 §15 MAC move. Each PE holds the
/// other's Type-2 for it on `ESI`, and through 10s of `nos-fdbd` re-push
/// ticks (when the flap used to start) neither withdraws its own nor freezes
/// the MAC — at any point in the phase, since the routers are fresh.
/// The log line continues after `next_hop` (`local_pref`, `communities`, #874), so the pattern ends on the space, not `$` (#1075).
async fn same_segment_no_move(w: &World, mac: &str, pes: [(Id, &str); 2]) -> anyhow::Result<()> {
    log("the CE's MAC on both PEs' segment is not a mac move (#172)");
    for (id, other) in pes {
        w.get(id)?
            .wait_n_route(
                &crate::events::RouteQ::keys(
                    "evpn-route-learned",
                    [format!(
                        "re:evpn route learned .*:\\[{ESI}\\]:\\[0\\]:\\[48\\]:\\[{mac}\\].* next_hop={other} "
                    )],
                ),
                0,
                60,
            )
            .await?;
    }
    for (id, _) in pes {
        let r = w.get(id)?;
        // From the end of the wait above: earlier phases may have logged both.
        let from = r.events.cursor();
        r.assert_no_ms(from, "local-mac-mobility-lost", &[])?;
        r.assert_no_ms(from, "duplicate-mac-detected-freezing", &[])?;
    }
    Ok(())
}

/// The CE ARPs for the host once (`arping` from its bond, entering router-a);
/// returns arping's exit code and how many of those requests reached the host
/// across the VXLAN.
async fn ce_arps_host(w: &World) -> anyhow::Result<(i64, usize)> {
    host_sh(
        w,
        H_HOST,
        "rm -f /tmp/h; timeout 8 tcpdump -l -n -Q in -i eth0 arp >/tmp/h 2>&1 &",
    )
    .await?;
    wait_capture_open(w, H_HOST, &["/tmp/h"]).await?;
    let (code, _) = w
        .dock
        .exec(
            CE_HOST,
            &[
                "arping", "-c", "1", "-w", "3", "-I", "bond0", "-s", CE_IP, H_IP,
            ],
        )
        .await?;
    // A request for an address nobody holds follows on the same path (the suppressed one
    // answers locally, so it cannot be its own barrier): once it is captured, the first has
    // been through.
    let _ = w
        .dock
        .exec(
            CE_HOST,
            &[
                "arping",
                "-c",
                "1",
                "-w",
                "3",
                "-I",
                "bond0",
                "-s",
                CE_IP,
                ARP_SENTINEL,
            ],
        )
        .await?;
    crate::poll::until(30, "the sentinel ARP request reached the host", || async {
        Ok((arp_requests(w, H_HOST, "/tmp/h", ARP_SENTINEL, CE_IP).await? > 0).then_some(()))
    })
    .await?;
    Ok((code, arp_requests(w, H_HOST, "/tmp/h", H_IP, CE_IP).await?))
}

/// ARP suppression (`neigh-suppress`, RFC 7432 §10): with the CE's link to
/// router-b down, the CE's ARP for the host enters router-a. Once router-b
/// originates the host's MAC+IP (`redistribute from arp`, its binding pinned
/// on router-b's bridge) and router-a holds it as a neighbour, router-a's
/// bridge answers the request itself and nothing crosses the VXLAN; with the
/// setting cleared the request floods to the host again.
async fn neigh_suppression(w: &World, dp: &Dp) -> anyhow::Result<()> {
    // The DF's CE link is down, so the CE's ARP enters the non-DF (`a`); the
    // host's PE is the DF (`b`).
    let (ndf, df) = (dp.ndf(), dp.df());
    let (a, b) = (w.get(ndf.id)?, w.get(df.id)?);
    let (an, bn) = (ndf.id.name, df.id.name);
    let vxlan = format!("vx{EVPN_VNI}");

    log("neigh-suppress: without it, the CE's ARP for the host crosses the VXLAN");
    let (code, seen) = ce_arps_host(w).await?;
    if code != 0 || seen != 1 {
        bail!("control: arping exited {code}, the host saw {seen} request(s); expected 0 and 1");
    }

    log(format!(
        "neigh-suppress on {an}; {bn} originates the host's MAC+IP"
    ));
    let mut on_a = evpn_pe_flags(ndf.id, ndf.rd);
    on_a.extend(strings(&["--evpn-neigh-suppress", "true"]));
    let sup_cur = a.events.cursor();
    a.provision_flags(&on_a).await?;
    let mut on_b = evpn_pe_flags(df.id, df.rd);
    on_b.extend(strings(&["--evpn-redistribute-arp-bgp", "r1"]));
    b.provision_flags(&on_b).await?;
    let fdb: serde_json::Value = serde_json::from_str(
        &b.rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
            .await?,
    )?;
    let bridge_b = fdb["bridge"]
        .as_str()
        .context("the host PE's show fdb has no bridge name")?
        .to_string();
    let h_mac = host_sh(w, H_HOST, "cat /sys/class/net/eth0/address")
        .await?
        .trim()
        .to_string();
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            bn,
            &[
                "ip",
                "neigh",
                "add",
                H_IP,
                "lladdr",
                &h_mac,
                "dev",
                &bridge_b,
                "nud",
                "permanent",
            ],
        )
        .await?;
    a.wait_ms(
        sup_cur,
        "vxlan-neigh-suppression-set",
        &[
            ("vxlan".to_string(), vxlan.clone()),
            ("suppress".to_string(), "true".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-neighbour-installed",
            [format!(
                "remote neighbour installed domain={EVPN_DOMAIN} mac={h_mac} ip={H_IP} vtep={}",
                df.id.ip
            )],
        ),
        0,
        60,
    )
    .await?;
    let link = w
        .dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            an,
            &["bridge", "-d", "link", "show", "dev", &vxlan],
        )
        .await?;
    if !link.contains("neigh_suppress on") {
        bail!("{an}'s {vxlan} does not read neigh_suppress on: {link}");
    }
    let fdb: serde_json::Value = serde_json::from_str(
        &a.rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
            .await?,
    )?;
    if fdb["neigh_suppress"] != true {
        bail!("{an}'s show fdb does not report neigh_suppress: {fdb}");
    }

    log(format!(
        "{an}'s bridge answers the CE's ARP itself: nothing reaches the host"
    ));
    let (code, seen) = ce_arps_host(w).await?;
    if code != 0 || seen != 0 {
        bail!("suppressed: arping exited {code}, the host saw {seen} request(s); expected 0 and 0");
    }

    log("neigh-suppress off again: the request floods to the host");
    let off_cur = a.events.cursor();
    let mut off_a = evpn_pe_flags(ndf.id, ndf.rd);
    off_a.extend(strings(&["--evpn-neigh-suppress", "false"]));
    a.provision_flags(&off_a).await?;
    a.wait_pat(
        off_cur,
        pat(
            "vxlan-neigh-suppression-set",
            &[kv("vxlan", &vxlan.clone()), kv("suppress", "false")],
        ),
        30,
    )
    .await?;
    let (code, seen) = ce_arps_host(w).await?;
    if code != 0 || seen != 1 {
        bail!(
            "unsuppressed: arping exited {code}, the host saw {seen} request(s); expected 0 and 1"
        );
    }

    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            bn,
            &["ip", "neigh", "del", H_IP, "dev", &bridge_b],
        )
        .await?;
    Ok(())
}

/// Reads the real bridge port `dev` back, in `container`'s netns, until its STP
/// state is `want` (`disabled` / `forwarding`).
async fn bridge_port_state(
    w: &World,
    container: &str,
    dev: &str,
    want: &str,
) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!("bridge port {dev} never read state {want}"),
        || async {
            let last = w
                .dock
                .in_netns(
                    NETNS_HELPER_IMAGE,
                    container,
                    &["bridge", "-d", "link", "show", "dev", dev],
                )
                .await?;
            Ok(last.contains(&format!(" state {want}")).then_some(()))
        },
    )
    .await
}

/// Brings the CE's `eth` up and waits for its carrier (the veth's peer is up).
async fn ce_link_up(w: &World, eth: &str) -> anyhow::Result<()> {
    host_sh(w, CE_HOST, &format!("ip link set {eth} up")).await?;
    crate::poll::until(30, &format!("the CE's {eth} never got carrier"), || async {
        let carrier = host_sh(w, CE_HOST, &format!("cat /sys/class/net/{eth}/carrier")).await?;
        Ok((carrier.trim() == "1").then_some(()))
    })
    .await
}

/// Pings `ip` from `host` until one reply comes back, for at most `secs`.
/// A ping that needs over `SLOW_PING` tries dumps the CE's and its PE's
/// addresses, neighbours and routes once (#1969), so a slow data plane names
/// its cause in the log instead of only failing.
pub(super) async fn ping_until(w: &World, host: &str, ip: &str, secs: u32) -> anyhow::Result<()> {
    const SLOW_PING: u32 = 4;
    let mut last = String::new();
    let mut dumped = false;
    for n in 0..secs {
        let (code, out) = w
            .dock
            .exec(host, &["ping", "-c", "1", "-W", "1", ip])
            .await?;
        if code == 0 {
            if dumped {
                log(format!("SLOW PING: {host} reached {ip} after {n} tries"));
                dp_dump(w, host).await;
            }
            return Ok(());
        }
        last = out;
        if n + 1 == SLOW_PING {
            log(format!(
                "SLOW PING: {host} has not reached {ip} after {SLOW_PING} tries"
            ));
            dp_dump(w, host).await;
            dumped = true;
        }
        tokio::time::sleep(Duration::from_secs(1)).await; // pace: one probe a second, `secs` counts tries
    }
    dp_dump(w, host).await;
    bail!("{host} never reached {ip} within {secs}s: {}", last.trim())
}

/// Logs `host`'s and its PE's L3 state (the PE through the helper image, which
/// has iproute2); best effort, never fails.
async fn dp_dump(w: &World, host: &str) {
    let script = "ip addr; ip -6 neigh; ip neigh; ip route; ip -6 route; \
                  ip route show table all | head -40; ip -6 route show table all | head -40; \
                  ip -f mpls route";
    let mut rows = vec![(
        host.to_string(),
        w.dock.exec(host, &["sh", "-c", script]).await,
    )];
    let pe = if host == CE_HOST {
        Some("router-a")
    } else if host == H_HOST {
        Some("router-b")
    } else {
        None
    };
    if let Some(pe) = pe {
        let r = w
            .dock
            .in_netns(NETNS_HELPER_IMAGE, pe, &["sh", "-c", script])
            .await
            .map(|o| (0, o));
        rows.push((pe.to_string(), r));
    }
    for (who, r) in rows {
        match r {
            Ok((_, out)) => log(format!("DUMP {who}:\n{out}")),
            Err(e) => log(format!("DUMP {who}: {e}")),
        }
    }
}

/// `evpn-single-active`: EVPN single-active multi-homing (RFC 7432 §8.5), for
/// real. The same topology as `evpn-dataplane` — two `nos` PEs, a CE dual-homed
/// to both through one Ethernet Segment, a host behind router-b — with
/// `redundancy-mode single-active` on both PEs' bonds and the CE running an
/// ARP-monitored active-backup bond instead of an all-active one.
///
/// Router-a (the lower address) is the DF, so its port forwards and router-b's
/// is *disabled* in the kernel (STP state, read back with `bridge -d link`) —
/// unicast included, not just BUM — while its flooding flags stay on. Router-a
/// sees router-b's per-ES A-D carrying the Single-Active ESI Label. The CE talks
/// to the host through the DF. Router-a then loses its CE link (docker
/// disconnects it, so the bond's only member is gone and it loses carrier): it
/// withdraws the segment, router-b becomes the DF and unblocks, and the CE (its
/// ARP probes unanswered on router-a's dead link) moves over; when the link
/// returns router-a is elected again and router-b is blocked again.
pub async fn evpn_single_active(w: &mut World) -> anyhow::Result<()> {
    let dp = dataplane_setup(w, true, false).await?;
    let (bond_a, bond_b) = (dp.pes[0].bond.clone(), dp.pes[1].bond.clone());
    let (a, b) = (w.a()?, w.b()?);
    let role = |bond: &str, r: &str| {
        pat(
            "df-elected",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("esi", ESI),
                kv("port", bond),
                kv("role", r),
            ],
        )
    };
    let carrier = |bond: &str, up: bool| {
        pat(
            "segment-port-carrier-changed",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("port", bond),
                kv("up", &up.to_string()),
            ],
        )
    };

    log("single-active: the non-DF's port is blocked outright, the DF's forwards");
    bridge_port_state(w, "router-b", &bond_b, "disabled").await?;
    bridge_port_state(w, "router-a", &bond_a, "forwarding").await?;
    // It is the state that blocks, not the flood flags.
    bridge_port_flood(w, "router-b", &bond_b, true).await?;
    // Local bias does not apply to a single-active segment (#24): its non-DF
    // drops everything already, so the DF delivers what its peer got locally.
    for (router, bond) in [("router-a", &bond_a), ("router-b", &bond_b)] {
        tc_has(w, router, bond, "egress", "handle 0xe5", false).await?;
    }
    for (r, want_df) in [(a, true), (b, false)] {
        let body = r
            .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
            .await?;
        let table: serde_json::Value = serde_json::from_str(&body)?;
        if table["segments"][0]["single_active"] != true
            || table["segments"][0]["designated_forwarder"] != want_df
        {
            bail!(
                "{}: show fdb does not list a single-active segment (DF={want_df}): {body}",
                r.name()
            );
        }
    }

    log("router-a decodes router-b's per-ES A-D and its Single-Active ESI Label");
    let body = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !body.contains("esi-label:single-active") {
        bail!("router-a does not show router-b's Single-Active ESI Label: {body}");
    }

    log("the CE: an ARP-monitored active-backup bond preferring router-a's link");
    dataplane_ce(
        w,
        &format!("mode active-backup arp_interval 200 arp_ip_target {H_IP} primary eth0"),
    )
    .await?;
    ping_until(w, CE_HOST, H_IP, 30).await?;
    ping_until(w, H_HOST, CE_IP, 30).await?;
    let active = host_sh(w, CE_HOST, "cat /sys/class/net/bond0/bonding/active_slave").await?;
    if active.trim() != "eth0" {
        bail!(
            "the CE is active on {:?}, expected eth0 (router-a, the DF)",
            active.trim()
        );
    }

    log("router-a loses its CE link: router-b takes over and unblocks, the CE follows");
    let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
    // The link itself (the bond's only member) goes away, so the bond loses
    // carrier and nothing can bring it back until the link returns.
    link_lost(w, "router-a", &[NET_CE_A]).await;
    a.wait_pat(cur_a, carrier(&bond_a, false), 60).await?;
    // Over two of nos-interfaced's reconcile ticks (10s), which re-upped a bond taken down
    // with `ip link set` (#169): the carrier does not come back.
    let bond_up = carrier(&bond_a, true);
    let down = a.events.cursor();
    a.quiet_over_marker("interface-reapply-done", down, 2, 90, |e| {
        crate::events::milestone_matches(e, &bond_up.0, &bond_up.1)
    })
    .await?;
    b.wait_pat(cur_b, role(&bond_b, "df"), 60).await?;
    bridge_port_state(w, "router-b", &bond_b, "forwarding").await?;
    ping_until(w, CE_HOST, H_IP, 30).await?;
    ping_until(w, H_HOST, CE_IP, 30).await?;

    log("CE link back: router-a is elected again and router-b is blocked again");
    let (back_a, back_b) = (a.events.cursor(), b.events.cursor());
    link_back(w, "router-a", &[NET_CE_A], &["eth1"]).await?;
    a.wait_pat(back_a, carrier(&bond_a, true), 60).await?;
    a.wait_pat(back_a, role(&bond_a, "df"), 60).await?;
    b.wait_pat(back_b, role(&bond_b, "non-df"), 60).await?;
    bridge_port_state(w, "router-b", &bond_b, "disabled").await?;
    bridge_port_state(w, "router-a", &bond_a, "forwarding").await?;
    ping_until(w, CE_HOST, H_IP, 30).await?;

    dataplane_teardown(w).await
}

/// `evpn-l3`: one PE's flags — the underlay session to the other PE with
/// `address-family l2vpn-evpn` in `rt1`, and its IP-VRF `L3_TABLE` with the
/// L3 VNI (VTEP on eth0) and its host's subnet on eth1.
fn l3_pe_flags(id: Id, rd: &str, gw: &str) -> Vec<String> {
    let mut f = id.base_flags();
    f.extend(strings(&["--peer-group", "pg-evpn", "--evpn"]));
    f.extend(strings(&[
        "--l3vni-table",
        L3_TABLE,
        "--l3vni",
        &L3_VNI.to_string(),
        "--l3vni-rd",
        rd,
        "--l3vni-rt",
        L3_RT,
        "--l3vni-vtep-source-interface",
        "eth0",
        "--l3vni-interface",
        "eth1",
        "--l3vni-address",
        &format!("{gw}/24"),
    ]));
    f
}

/// Whether `r`'s `L3_TABLE` lists `prefix` as an `Evpn` route, over REST.
async fn tenant_has_evpn(r: &Router, prefix: &str) -> anyhow::Result<bool> {
    table_has_evpn(r, L3_TABLE, L3_VNI, prefix).await
}

/// Whether `r`'s `table` lists `prefix` as an `Evpn` route of `vni`.
async fn table_has_evpn(r: &Router, table: &str, vni: u32, prefix: &str) -> anyhow::Result<bool> {
    let routes = r.routes_walk(table, Some(1000)).await?;
    Ok(routes.iter().any(|p| {
        p["prefix"] == prefix
            && p["candidates"].as_array().into_iter().flatten().any(|c| {
                c["source"] == "Evpn" && c["evpn"]["vni"] == vni && c["evpn"]["router_mac"] != ""
            })
    }))
}

/// `evpn-l3`'s symmetric IRB flags: `IRB_DOMAIN` with its SVI (`IRB_GW`, the
/// same anycast gateway on both PEs) in `L3_TABLE`, `redistribute from mac`
/// and `arp` into r1.
fn irb_flags(rd: &str) -> Vec<String> {
    strings(&[
        "--broadcast-domain",
        IRB_DOMAIN,
        "--evpn-vni",
        &IRB_VNI.to_string(),
        "--evpn-rd",
        rd,
        "--evpn-rt-import",
        IRB_RT,
        "--evpn-rt-export",
        IRB_RT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
        "--evpn-redistribute-arp-bgp",
        "r1",
        "--broadcast-domain-svi-address",
        &format!("{IRB_GW}/24"),
        "--broadcast-domain-svi-table",
        L3_TABLE,
    ])
}

/// `evpn-l3`'s RFC 9135 symmetric IRB stage. `IRB_DOMAIN` is stretched over
/// both PEs, its SVI in the IP-VRF; its only host sits behind router-b. So
/// router-a holds the subnet as connected and, without a host route, would
/// ARP and bridge over the L2 VNI (asymmetric): the host's MAC+IP carrying the
/// L3 VNI as Label2, router-a's /32 for it and the echo request arriving on
/// router-b's L3 VNI device (not the L2 one) are what prove symmetric.
async fn symmetric_irb(w: &World, flags_a: &[String], flags_b: &[String]) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    log("symmetric irb: a stretched domain whose SVI is in the IP-VRF, a host behind router-b");
    if !w.dock.network_exists(NET_IRB).await {
        w.dock.network_create(NET_IRB, &[], false).await?;
    }
    w.dock.network_connect(NET_IRB, "router-b").await;
    // Docker's own address on the new link would sit beside the bridge.
    netns(w, "router-b", &["ip", "addr", "flush", "dev", "eth2"]).await?;
    w.dock.start_host(IRB_HOST, HOST_IMAGE, NET_IRB).await?;
    host_sh(
        w,
        IRB_HOST,
        &format!(
            "set -e; ip addr flush dev eth0; ip addr add {IRB_HOST_IP}/24 dev eth0; \
             ip route add {L3_SUBNET_A} via {IRB_GW}"
        ),
    )
    .await?;
    host_sh(
        w,
        CE_HOST,
        &format!("ip route add {IRB_HOST_IP}/32 via {L3_GW_A}"),
    )
    .await?;

    let with = |base: &[String], extra: Vec<String>| {
        let mut f = base.to_vec();
        f.extend(extra);
        f
    };
    a.provision_flags(&with(flags_a, irb_flags(IRB_RD_A)))
        .await?;
    let mut b_flags = irb_flags(IRB_RD_B);
    b_flags.extend(strings(&[
        "--link-interface",
        "eth2",
        "--switching-profile",
        "sp-irb",
        "--switching-profile-member",
        &format!("{IRB_DOMAIN}:untagged"),
    ]));
    b.provision_flags(&with(flags_b, b_flags)).await?;

    log("the domain on another bgp instance than the IP-VRF's l3 vni is refused at commit");
    let refused = a
        .edit(|c| {
            let mut other = c.bgp_instances[0].clone();
            other.name = "r-irb".to_string();
            other.router_id = "192.0.2.99".parse()?;
            other.peer_groups.clear();
            other.peers.clear();
            other.routing_table = None;
            c.bgp_instances.push(other);
            let d = c
                .broadcast_domains
                .iter_mut()
                .find(|d| d.name == IRB_DOMAIN)
                .context("no irb domain")?;
            d.mac_redistribute = Some("r-irb".to_string());
            d.arp_redistribute = Some("r-irb".to_string());
            Ok(())
        })
        .await;
    match refused {
        Err(e) if format!("{e:#}").contains("symmetric irb") => {}
        other => bail!("expected the symmetric irb instance mismatch refused: {other:?}"),
    }

    log("the host's ARP binding on router-b becomes a MAC+IP with the L3 VNI as Label2");
    ping_until(w, IRB_HOST, IRB_GW, 30).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "evpn-route-learned",
            [
                format!("evpn route learned peer={IP_B} route_type=2"),
                format!("[{IRB_HOST_IP}]:[{IRB_VNI}]:[{L3_VNI}]"),
            ],
        ),
        0,
        60,
    )
    .await?;
    let evpn = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !evpn.contains(&format!("[{IRB_HOST_IP}]:[{IRB_VNI}]:[{L3_VNI}]")) {
        bail!("router-a's show bgp evpn lacks the host's two labels: {evpn}");
    }
    let host_route = format!("{IRB_HOST_IP}/32");
    a.wait_n_route(
        &crate::events::RouteQ::new(&host_route.clone(), true)
            .gateway(&IP_B.to_string())
            .next_hops(1)
            .source("Evpn"),
        0,
        60,
    )
    .await?;
    if !tenant_has_evpn(a, &host_route).await? {
        bail!("router-a's {L3_TABLE} does not list {host_route} as an evpn route");
    }

    log("routed traffic to the host crosses the L3 VNI, not the L2 one");
    let vx = format!("vx{L3_VNI}");
    let filter = format!("icmp and dst host {IRB_HOST_IP}");
    let tcpdump = ["timeout", "30", "tcpdump", "-c", "1", "-ni", &vx, &filter];
    // The CE pings once a second until the capture has its request (the capture opens in
    // its own time: no probe is lost to it).
    let pinger = async {
        loop {
            let _ = w
                .dock
                .exec(CE_HOST, &["ping", "-c", "1", "-W", "1", IRB_HOST_IP])
                .await;
            tokio::time::sleep(Duration::from_secs(1)).await; // pace: one probe a second
        }
    };
    let captured = tokio::select! {
        c = w.dock.in_netns(HOST_IMAGE, "router-b", &tcpdump) => c,
        () = pinger => unreachable!("the pinger never ends"),
    };
    ping_until(w, CE_HOST, IRB_HOST_IP, 25).await?;
    let captured =
        captured.with_context(|| format!("no echo request to {IRB_HOST_IP} on router-b's {vx}"))?;
    log(format!("router-b's {vx}: {}", captured.trim()));

    log("router-b stops redistributing arp: router-a removes the host route");
    let removed = RoutePat {
        prefix: &host_route,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let base = a.events.cursor();
    b.edit(|c| {
        if let Some(d) = c
            .broadcast_domains
            .iter_mut()
            .find(|d| d.name == IRB_DOMAIN)
        {
            d.arp_redistribute = None;
        }
        Ok(())
    })
    .await?;
    a.wait_route_pat(base, &removed, 30).await?;

    anycast_gateway(w).await?;

    for r in [a, b] {
        r.edit(|c| {
            c.broadcast_domains.retain(|d| d.name != IRB_DOMAIN);
            c.switching_profiles.retain(|p| p.name != "sp-irb");
            c.interfaces.retain(|i| i.name != "eth2");
            Ok(())
        })
        .await?;
    }
    host_sh(w, CE_HOST, &format!("ip route del {IRB_HOST_IP}/32")).await?;
    w.dock.container_remove(IRB_HOST).await;
    w.dock.network_disconnect(NET_IRB, "router-b").await;
    w.dock.network_remove(NET_IRB).await;
    Ok(())
}

/// `evpn-l3`'s anycast gateway stage (#1748), on `IRB_DOMAIN` (stretched, its
/// SVI on both PEs, `IRB_HOST` behind router-b): before it the SVI bridges
/// have their own random MACs; with `anycast-gateway-mac` both take
/// `ANYCAST_MAC` in place, the host ARPs the gateway to it, no PE installs
/// the other's Default Gateway route for it as a remote MAC nor freezes it as
/// a duplicate, the host keeps its gateway entry when it moves behind
/// router-a, and a PE overriding the MAC is warned about once.
async fn anycast_gateway(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    log("anycast gateway: before it, each PE's SVI bridge has its own MAC");
    let (ma, mb) = (svi_mac(w, a).await?, svi_mac(w, b).await?);
    if ma == mb {
        bail!("both SVI bridges already share {ma} before anycast-gateway-mac");
    }
    let dup = "duplicate-mac-detected-freezing";
    let dup_cur = (a.events.cursor(), b.events.cursor());
    for r in [a, b] {
        r.edit(|c| {
            c.anycast_gateway_mac = Some(ANYCAST_MAC.parse().map_err(anyhow::Error::msg)?);
            let d = c
                .broadcast_domains
                .iter_mut()
                .find(|d| d.name == IRB_DOMAIN)
                .context("no irb domain")?;
            // The SVI's MAC+IP goes out as a Default Gateway Type-2.
            d.connected_redistribute = Some("r1".to_string());
            Ok(())
        })
        .await?;
    }
    for r in [a, b] {
        crate::poll::until(
            30,
            &format!("{}: SVI bridge MAC is not {ANYCAST_MAC}", r.name()),
            || async { Ok((svi_mac(w, r).await? == ANYCAST_MAC).then_some(())) },
        )
        .await?;
    }

    log("the host resolves its gateway to the anycast MAC");
    host_sh(w, IRB_HOST, "ip neigh flush all").await?;
    ping_until(w, IRB_HOST, IRB_GW, 30).await?;
    let neigh = host_sh(w, IRB_HOST, &format!("ip neigh show {IRB_GW}")).await?;
    if !neigh.contains(ANYCAST_MAC) {
        bail!("{IRB_HOST}'s gateway entry is not the anycast MAC: {neigh}");
    }

    log("each PE gets the other's Default Gateway route and installs nothing for it");
    let dg = crate::events::RouteQ::keys(
        "evpn-route-learned",
        [
            "evpn route learned peer=".to_string(),
            "route_type=2".to_string(),
            format!("[{IRB_GW}]"),
        ],
    );
    a.wait_n_route(&dg, 0, 60).await?;
    b.wait_n_route(&dg, 0, 60).await?;
    for r in [a, b] {
        let fdb = r
            .rest_expect(Method::GET, &format!("/v1/fdb/{IRB_DOMAIN}"), None, 200)
            .await?;
        let t: serde_json::Value = serde_json::from_str(&fdb)?;
        let remote = t["macs"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|m| m["mac"] == ANYCAST_MAC && m["vtep"].is_string());
        if remote {
            bail!("{}: the anycast MAC is a remote FDB entry: {fdb}", r.name());
        }
    }
    a.assert_no_ms(dup_cur.0, dup, &[])?;
    b.assert_no_ms(dup_cur.1, dup, &[])?;

    log("the host moves behind router-a and keeps its gateway entry");
    w.dock.network_disconnect(NET_IRB, "router-b").await;
    w.dock.network_connect(NET_IRB, "router-a").await;
    netns(w, "router-a", &["ip", "addr", "flush", "dev", "eth2"]).await?;
    a.edit(|c| {
        c.interfaces.push(nos_proto::Interface {
            name: "eth2".to_string(),
            switching_profile: Some("sp-irb".to_string()),
            ..Default::default()
        });
        if !c.switching_profiles.iter().any(|p| p.name == "sp-irb") {
            c.switching_profiles.push(nos_proto::SwitchingProfile {
                name: "sp-irb".to_string(),
                members: vec![nos_proto::SwitchingProfileMember {
                    broadcast_domain: IRB_DOMAIN.to_string(),
                    tag: nos_proto::VlanTag::Untagged,
                    ..Default::default()
                }],
                ..Default::default()
            });
        }
        Ok(())
    })
    .await?;
    ping_until(w, IRB_HOST, IRB_GW, 30).await?;
    let neigh = host_sh(w, IRB_HOST, &format!("ip neigh show {IRB_GW}")).await?;
    if !neigh.contains(ANYCAST_MAC) {
        bail!("{IRB_HOST}'s gateway entry changed after the move: {neigh}");
    }
    a.assert_no_ms(dup_cur.0, dup, &[])?;

    log("router-b overrides the domain's MAC: router-a warns once");
    let warn = pat(
        "default-gateway-mac-differs",
        &[
            kv("domain", IRB_DOMAIN),
            kv("pe", IP_B.s()),
            kv("mac", ANYCAST_MAC_B),
        ],
    );
    let warn_cur = a.events.cursor();
    b.edit(|c| {
        let d = c
            .broadcast_domains
            .iter_mut()
            .find(|d| d.name == IRB_DOMAIN)
            .context("no irb domain")?;
        d.anycast_gateway_mac = Some(ANYCAST_MAC_B.parse().map_err(anyhow::Error::msg)?);
        Ok(())
    })
    .await?;
    a.wait_pat(warn_cur, &warn, 30).await?;
    // Once: over two of nos-interfaced's resync ticks (10s) no second warning comes.
    let once = a.events.cursor();
    a.quiet_over_marker("interface-reapply-done", once, 2, 90, |e| {
        crate::events::milestone_matches(e, &warn.0, &warn.1)
    })
    .await?;

    // Back as the stage found it: router-b's link, no anycast MAC.
    a.edit(|c| {
        c.interfaces.retain(|i| i.name != "eth2");
        Ok(())
    })
    .await?;
    w.dock.network_disconnect(NET_IRB, "router-a").await;
    w.dock.network_connect(NET_IRB, "router-b").await;
    netns(w, "router-b", &["ip", "addr", "flush", "dev", "eth2"]).await?;
    for r in [a, b] {
        r.edit(|c| {
            c.anycast_gateway_mac = None;
            if let Some(d) = c
                .broadcast_domains
                .iter_mut()
                .find(|d| d.name == IRB_DOMAIN)
            {
                d.anycast_gateway_mac = None;
                d.connected_redistribute = None;
            }
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// The MAC of `r`'s `IRB_DOMAIN` bridge, from `show fdb` (bridge name) and
/// the kernel.
async fn svi_mac(w: &World, r: &Router) -> anyhow::Result<String> {
    let fdb = r
        .rest_expect(Method::GET, &format!("/v1/fdb/{IRB_DOMAIN}"), None, 200)
        .await?;
    let t: serde_json::Value = serde_json::from_str(&fdb)?;
    let bridge = t["bridge"]
        .as_str()
        .context("show fdb has no bridge yet")?
        .to_string();
    let path = format!("/sys/class/net/{bridge}/address");
    let out = netns(w, r.name(), &["cat", &path]).await?;
    Ok(out.trim().to_string())
}

/// `evpn-l3-chunked`'s IP-VRFs: `(table, L3 VNI)`. The first is `L3_TABLE`
/// (VNI `L3_VNI`, its gateway on eth1); the others get a `loopback-<table>`
/// for their statics' gateway. A static routing instance is one list of at
/// most `CHUNKED_PER_TABLE` routes, and a table references one instance.
const CHUNKED_TABLES: [(&str, u32); 6] = [
    (L3_TABLE, L3_VNI),
    ("tenant2", 5001),
    ("tenant3", 5002),
    ("tenant4", 5003),
    ("tenant5", 5004),
    ("tenant6", 5005),
];
/// Extra export RTs on the table whose `Full` `evpn-l3-chunked` (router-b's
/// `L3_TABLE`) and `vpn-export-chunked` (router-a's `VPN_TABLE`) restart:
/// `65000:9000` + i, imported by nothing. Each adds ~8 encoded bytes to every
/// route originated, so `CHUNKED_PER_TABLE` routes weigh ~7 MB, past the 4 MiB
/// `EVPN_PUSH_BYTES`, and that `nos-ribd`'s `Full` is chunked (#725). A table
/// cannot simply hold more statics: one static routing instance is one list,
/// and a list must fit one 2 MiB REST `PUT`.
const CHUNKED_EXTRA_RTS: u32 = 64;
/// `evpn-l3-chunked`'s memory cap per router, instead of `ROUTER_MEMORY`: six
/// tables are six `nos-ribd`, each with the whole config and, on router-a, the
/// whole EVPN set (peaks about 2.8 GB on router-a, 2.2 GB on router-b).
const CHUNKED_MEMORY: i64 = 4 << 30;

/// The i-th chunked-phase prefix of table `t`:
/// `100.64.0.0 + t * CHUNKED_PER_TABLE + i`.
fn chunked_prefix(t: usize, i: u32) -> nos_proto::IpNet {
    let n = u32::try_from(t).unwrap_or(0) * CHUNKED_PER_TABLE + i;
    let addr = std::net::Ipv4Addr::from(u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) + n);
    nos_proto::IpNet::new(addr.into(), 32).expect("a /32")
}

/// Polls `GET /v1/bgp/summary` until some peer's accepted EVPN prefixes
/// (`accepted_prefixes.evpn`) reach `want`.
async fn wait_evpn_accepted(r: &Router, want: usize, secs: u64) -> anyhow::Result<()> {
    let start = tokio::time::Instant::now();
    // #1892: the accepted count every 30 s shows the rate of a slow burst.
    let next_log = std::cell::Cell::new(start + Duration::from_secs(30));
    crate::poll::until(
        secs,
        &format!("{}: fewer than {want} evpn prefixes accepted", r.name()),
        || async {
            let body = r
                .rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
                .await?;
            let v: serde_json::Value = serde_json::from_str(&body)?;
            let mut best = 0;
            let mut stack = vec![&v];
            while let Some(n) = stack.pop() {
                match n {
                    serde_json::Value::Object(m) => {
                        if let Some(c) = m.get("accepted_prefixes").and_then(|a| a.get("evpn")) {
                            best = best.max(c.as_u64().unwrap_or(0));
                        }
                        stack.extend(m.values());
                    }
                    serde_json::Value::Array(a) => stack.extend(a),
                    _ => {}
                }
            }
            if usize::try_from(best)? >= want {
                return Ok(Some(()));
            }
            let now = tokio::time::Instant::now();
            if now >= next_log.get() {
                log(format!(
                    "{}: {best} of {want} evpn prefixes accepted after {}s",
                    r.name(),
                    (now - start).as_secs()
                ));
                next_log.set(next_log.get() + Duration::from_secs(30));
            }
            Ok(None)
        },
    )
    .await
}

/// One PE's flags for IP-VRF `table`/`vni` with no host interface.
fn chunked_table_flags(id: Id, table: &str, vni: u32) -> Vec<String> {
    let asn = if id.name == A.name { 65001 } else { 65002 };
    let mut f = id.base_flags();
    f.extend(strings(&["--peer-group", "pg-evpn", "--evpn"]));
    f.extend(strings(&[
        "--l3vni-table",
        table,
        "--l3vni",
        &vni.to_string(),
        "--l3vni-rd",
        &format!("{asn}:{vni}"),
        "--l3vni-rt",
        &format!("65000:{vni}"),
        "--l3vni-vtep-source-interface",
        "eth0",
    ]));
    f
}

/// Waits until an event after `from` matches `pred`, reading the list twice a second: these
/// phases hold hundreds of thousands of route events, and a 20 ms scan under the store's lock
/// would starve the stream follower (`Lagged`).
async fn wait_assembled(
    r: &Router,
    from: crate::events::Cursor,
    what: &str,
    secs: u64,
    pred: impl Fn(&nos_proto::TelemetryEvent) -> bool,
) -> anyhow::Result<()> {
    crate::poll::until(secs, &format!("{}: {what}", r.name()), || async {
        r.events.check()?;
        Ok((r.events.count_since(from, &pred) > 0).then_some(()))
    })
    .await
}

/// A milestone `name` with the field `key` = `value`, `routes` at least `min_routes` and
/// `parts` at least 2: a chunked snapshot assembled from parts.
fn assembled_with(
    name: &'static str,
    key: (&'static str, String),
    min_routes: u64,
) -> impl Fn(&nos_proto::TelemetryEvent) -> bool {
    move |e| {
        let nos_proto::EventKind::Milestone { name: got, fields } = &e.kind else {
            return false;
        };
        let num = |k: &str| {
            fields
                .iter()
                .find(|(f, _)| f == k)
                .and_then(|(_, v)| v.parse::<u64>().ok())
        };
        got == name
            && fields.iter().any(|(k, v)| *k == key.0 && *v == key.1)
            && num("routes").is_some_and(|r| r >= min_routes)
            && num("parts").is_some_and(|p| p >= 2)
    }
}

/// `evpn-l3-chunked` (#721): a Type-5 `Full` larger
/// than `EVPN_PUSH_BYTES` (4 MiB) crosses `nos-bgpd` -> `nos-ribd` as
/// `FullPart`s and is applied once. Router-b originates 75 000 static /32s
/// (~60 B each as an `EvpnRoute`, a little over 4 MiB) spread over six
/// IP-VRFs, 12 500 per static routing instance, provisioned through
/// `Router::edit`'s batched subsection PUTs in one commit; a session clear
/// then overflows router-b's outbox for sure, which must coalesce, not
/// cease (#764). Router-a's bgpd learns them all
/// while router-a has no IP-VRF; then router-a's six tables are created and
/// each new `nos-ribd` gets one chunked `Full` from bgpd, which it must
/// assemble and apply once. There is no budget knob (the watchdog clears its
/// children's environment), so only real volume works. Last, the origination
/// direction (#725): router-b's tenant routes carry `CHUNKED_EXTRA_RTS` more
/// RTs, so a restart of its `nos-ribd` sends a chunked
/// `RedistributeEvpnPrefixes` `Full`, which router-b's bgpd assembles with
/// nothing withdrawn on router-a. Before that, a second burst (#1892):
/// router-b clears its session once more, so router-a removes the routes and
/// re-learns all 75 000 with its six tables as consumers (600 s, time
/// logged). Both routers run under `CHUNKED_MEMORY` and are removed at the
/// end.
///
/// Since #763 `nos-ribd` applies an EVPN `Add`/`Remove` per prefix, so the
/// second burst reaches the tables as individual changes.
pub async fn evpn_l3_chunked(w: &mut World) -> anyhow::Result<()> {
    let base = |id: Id| {
        let mut f = id.base_flags();
        f.extend(strings(&["--peer-group", "pg-evpn", "--evpn"]));
        f
    };
    w.start_many_capped(
        vec![(A, Some(base(A)), &[]), (B, Some(base(B)), &[])],
        CHUNKED_MEMORY,
    )
    .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;

    // The tenant subnet on eth1 makes the first table's gateway on-link.
    for (net, subnet, router, gw) in [
        (NET_L3_A, L3_SUBNET_A.s(), "router-a", L3_GW_A.s()),
        (NET_L3_B, L3_SUBNET_B.s(), "router-b", L3_GW_B.s()),
    ] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[subnet], false).await?;
        }
        w.dock.network_connect_ip(net, router, gw).await?;
    }

    let total = CHUNKED_PER_TABLE as usize * CHUNKED_TABLES.len();
    log(format!(
        "router-b originates {total} static /32s in {} IP-VRFs; router-a has none yet",
        CHUNKED_TABLES.len()
    ));
    b.provision_flags(&l3_pe_flags(B, L3_RD_B, L3_GW_B.s()))
        .await?;
    for (table, vni) in &CHUNKED_TABLES[1..] {
        b.provision_flags(&chunked_table_flags(B, table, *vni))
            .await?;
    }
    let started = std::time::Instant::now();
    let closed = b.events.cursor();
    // One commit, one burst (#764): 75 000 Type-5 updates, which may or may
    // not overflow router-b's 8 192-entry per-peer outbox (the FSM drains it
    // concurrently), and must never reset the session.
    let lasts: Vec<_> = (0..CHUNKED_TABLES.len())
        .map(|t| chunked_prefix(t, CHUNKED_PER_TABLE - 1))
        .collect();
    // `count_fresh`: no log wait has seen the sessions yet, only REST.
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    b.edit(|config| {
        let tenant = config
            .routing_tables
            .iter_mut()
            .find(|t| t.name == L3_TABLE)
            .context("router-b has no tenant table")?;
        tenant
            .evpn
            .route_targets_export
            .extend((0..CHUNKED_EXTRA_RTS).map(|i| format!("65000:{}", 9000 + i)));
        for (t, (table, _)) in CHUNKED_TABLES.iter().enumerate() {
            let instance = format!("sri-chunked{t}");
            let gateway: std::net::IpAddr = if t == 0 {
                L3_HOST_IP_B.s().parse()?
            } else {
                format!("198.19.{t}.2").parse()?
            };
            let mut ops = Vec::new();
            if t > 0 {
                // `loopback-<table>` is enslaved to the table's VRF by name.
                let lo = format!("loopback-{table}");
                ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
                    name: lo.clone(),
                }));
                ops.push(ConfigOp::Interface(InterfaceOp::AddAddress {
                    name: lo,
                    address: format!("198.19.{t}.1/24").parse()?,
                    label: None,
                }));
            }
            ops.push(ConfigOp::StaticRoutingInstance(
                StaticRoutingInstanceOp::Ensure {
                    name: instance.clone(),
                },
            ));
            ops.push(ConfigOp::RoutingTable(
                RoutingTableOp::SetStaticRoutingInstance {
                    name: (*table).to_string(),
                    static_routing_instance: instance.clone(),
                },
            ));
            ops.extend((0..CHUNKED_PER_TABLE).map(|i| {
                ConfigOp::StaticRoute(StaticRouteOp::Set {
                    instance: instance.clone(),
                    subnet: chunked_prefix(t, i),
                    gateway,
                })
            }));
            for op in ops {
                op.apply(config).map_err(|e| anyhow::anyhow!("{e}"))?;
            }
        }
        Ok(())
    })
    .await
    .context("committing the statics (did nos-configd die?)")?;
    // A configd that dies on a commit shows as every daemon's diff stream
    // closing: fail at once, not after an hour.
    b.assert_no_ms(closed, "bgp-diff-stream-closed", &[])
        .context("router-b: nos-configd died committing the statics")?;
    log(format!(
        "router-b: {total} statics committed in one burst after {}s",
        started.elapsed().as_secs()
    ));
    // Counted over REST: 75 000 `evpn route learned` lines overrun the
    // harness's log follower.
    wait_evpn_accepted(a, total, 600).await?;
    // Per-daemon RSS and the cgroup after the burst (`SAMPLE burst` lines).
    let _ = crate::logd_mem::sample(&*w, b, "burst").await;
    log(format!(
        "router-a's bgpd holds all {total} Type-5 routes after {}s",
        started.elapsed().as_secs()
    ));
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await?;

    // The deterministic overflow: on re-establishment `announce_evpn_to` sends
    // all 75 006 routes (the statics, 5 loopback subnets and eth1's) from the
    // FSM task itself, which cannot drain the queue
    // meanwhile, so the outbox must coalesce; before #764 it ceased the
    // session, and the next establishment overflowed again, forever.
    log("router-b clears its session: the initial EVPN dump overflows the outbox");
    let (coalescing, drained) = (
        pat("bgp-outbox-full-coalescing", &[kv("peer", IP_A.s())]),
        pat("bgp-outbox-backlog-drained", &[kv("peer", IP_A.s())]),
    );
    let established = pat("bgp-session-established", &[]);
    let clear_cur = b.events.cursor();
    b.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_A}/clear"),
        None,
        200,
    )
    .await?;
    b.wait_pat(clear_cur, &established, 60).await?;
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    b.wait_pat(clear_cur, &coalescing, 120).await?;
    b.wait_pat(clear_cur, &drained, 300).await?;
    wait_evpn_accepted(a, total, 600).await?;
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await?;

    log("router-a gets its six IP-VRFs: each nos-ribd must assemble one chunked Full");
    let asm_cur = a.events.cursor();
    let removed = a.count_route(&crate::events::RouteQ::new("", false).starts());
    let applied = std::time::Instant::now();
    a.provision_flags(&l3_pe_flags(A, L3_RD_A, L3_GW_A.s()))
        .await?;
    for (table, vni) in &CHUNKED_TABLES[1..] {
        a.provision_flags(&chunked_table_flags(A, table, *vni))
            .await?;
    }
    // The typed milestone of each table's `nos-ribd` (not a log line: the 75 000 `added route`
    // lines overrun the log follower, #838).
    for (t, _) in CHUNKED_TABLES {
        wait_assembled(
            a,
            asm_cur,
            &format!("router-a: assembled chunked snapshot for {t}"),
            900,
            assembled_with(
                "rib-chunked-evpn-snapshot-assembled",
                ("table", t.to_string()),
                7 * 10_000,
            ),
        )
        .await?;
        log(format!("router-a: assembled chunked snapshot for {t}"));
    }
    // The routes are in each table (REST, not the log: 75 000 `added route`
    // lines overrun the harness's log follower, which then drops lines).
    for ((table, vni), last) in CHUNKED_TABLES.iter().zip(&lasts) {
        crate::poll::until(
            300,
            &format!("router-a: {table} never listed {last} as an evpn route"),
            || async {
                Ok(table_has_evpn(a, table, *vni, &last.to_string())
                    .await?
                    .then_some(()))
            },
        )
        .await?;
    }
    log(format!(
        "router-a installed all tables {}s after creating them",
        applied.elapsed().as_secs()
    ));
    // Router-a is the heavy side: six `nos-ribd`s, each with the full set.
    let _ = crate::logd_mem::sample(&*w, a, "installed").await;
    a.assert_count_route(&crate::events::RouteQ::new("", false).starts(), removed)?;
    if !tenant_has_evpn(a, &lasts[0].to_string()).await? {
        bail!(
            "router-a: {L3_TABLE} lacks {} after the chunked Full",
            lasts[0]
        );
    }

    // The second burst (#1892): the same 75 000 routes again, now with six
    // consumers on router-a. Before #1892 each push task copied the whole
    // EVPN set per RIB change, so the receive path slowed to about one
    // UPDATE per copy.
    log("router-b clears its session again: router-a re-learns with six consumers");
    let removed_q = crate::events::RouteQ::new("", false).starts();
    let removed_out = a.count_route(&removed_q);
    let est_base = b.events.cursor();
    let second = std::time::Instant::now();
    b.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_A}/clear"),
        None,
        200,
    )
    .await?;
    b.wait_pat(est_base, &established, 60).await?;
    a.wait_n_route(&removed_q, removed_out, 300)
        .await
        .context("router-a: no route removed after the session clear")?;
    wait_evpn_accepted(a, total, 600).await?;
    log(format!(
        "router-a's bgpd holds all {total} Type-5 routes again after {}s (second burst)",
        second.elapsed().as_secs()
    ));
    for ((table, vni), last) in CHUNKED_TABLES.iter().zip(&lasts) {
        crate::poll::until(
            600,
            &format!("router-a: {table} never listed {last} again after the second burst"),
            || async {
                Ok(table_has_evpn(a, table, *vni, &last.to_string())
                    .await?
                    .then_some(()))
            },
        )
        .await?;
    }
    log(format!(
        "router-a's tables hold the second burst {}s after the clear",
        second.elapsed().as_secs()
    ));
    let _ = crate::logd_mem::sample(&*w, a, "second-burst").await;

    // The origination direction (#725): router-b's tenant `nos-ribd` pushed
    // its statics as `Add`s (it was connected before the commit); a restart
    // makes it send them as one `RedistributeEvpnPrefixes` `Full`, ~7.5 MiB
    // with the extra RTs, so chunked, and router-b's bgpd must assemble it
    // and apply it once: the same set, so router-a withdraws nothing.
    log("router-b restarts its tenant nos-ribd: its Type-5 Full reaches bgpd chunked");
    let orig_cur = b.events.cursor();
    // The six `nos-ribd`s may still be draining the second burst's removals;
    // `rib-kernel-applied` carries `routes`, but the milestone did not reach the harness
    // through the 450 000 `RouteChanged` events of this phase (tried, #2035). The baseline
    // is taken once their removal count stops growing: unchanged for more than one 10 s
    // re-apply tick of the ribds, on the wall clock (a tick-driven removal batch must have
    // shown by then, 49 stray removals, #2035). The poll counts typed removal events.
    let last = std::cell::Cell::new(usize::MAX);
    let since = std::cell::Cell::new(std::time::Instant::now());
    crate::poll::until(300, "router-a's removals settled", || async {
        let n = a.count_route(&removed_q);
        if last.replace(n) != n {
            since.set(std::time::Instant::now());
        }
        Ok((since.get().elapsed() >= Duration::from_secs(12)).then_some(()))
    })
    .await?;
    let removed_out = a.count_route(&removed_q);
    let withdrawn_q =
        crate::events::RouteQ::keys("evpn-route-withdrawn", ["evpn route withdrawn".to_string()]);
    let withdrawn = a.count_route(&withdrawn_q);
    w.dock
        .kill_process_matching("router-b", "nos-ribd", &format!("--table {L3_TABLE} "))
        .await?;
    wait_assembled(
        b,
        orig_cur,
        "router-b's bgpd assembled the chunked Full",
        300,
        assembled_with(
            "bgp-chunked-evpn-snapshot-assembled",
            ("source", format!("table:{L3_TABLE}")),
            12_500,
        ),
    )
    .await?;
    let _ = crate::logd_mem::sample(&*w, b, "origination").await;
    // Router-b's Full sends router-a nothing when unchanged. Its bgpd processed the Full, so
    // any withdrawal precedes its next KEEPALIVE on the session (one ordered TCP stream):
    // router-a counts one more, then nothing may have come.
    a.wait_keepalives(1).await?;
    a.assert_count_route(&withdrawn_q, withdrawn)?;
    let removed_now = a.count_route(&removed_q);
    anyhow::ensure!(
        removed_now == removed_out,
        "router-a: {} route(s) removed after router-b's unchanged Full",
        removed_now - removed_out
    );
    wait_evpn_accepted(a, total, 60).await?;
    // The table follows bgpd's accepted set asynchronously: the first listing is polled (100 s
    // is only its failure bound). From then on the route must never disappear: a route that
    // goes missing after it was listed is a flap of nos-ribd/nos-bgpd, not a lag (owner
    // decision, #2035). Each walk of the 75 000 routes spaces the samples.
    crate::poll::until(
        100,
        &format!(
            "{L3_TABLE} lists {} after router-b's chunked origination",
            lasts[0]
        ),
        || async {
            Ok(tenant_has_evpn(a, &lasts[0].to_string())
                .await?
                .then_some(()))
        },
    )
    .await?;
    for n in 1..=3 {
        if !tenant_has_evpn(a, &lasts[0].to_string()).await? {
            bail!(
                "router-a: {L3_TABLE} listed {} and then lost it (walk {n} after the first \
                 listing): a route flap after router-b's chunked origination",
                lasts[0]
            );
        }
    }
    // No router with the raised cap outlives the phase. A failed run keeps
    // them for their logs: the next start replaces them.
    w.remove(A).await;
    w.remove(B).await;
    Ok(())
}

/// GoBGP's VPNv4 destination count (`gobgp global rib summary -a vpnv4`).
async fn gobgp_vpnv4_count(w: &World) -> anyhow::Result<usize> {
    let out = gobgp(w, &["global", "rib", "summary", "-a", "vpnv4"]).await?;
    out.split("Destination:")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse().ok())
        .with_context(|| format!("no destination count in: {out}"))
}

/// `vpn-export-chunked` (#791): a VRF export `Full` heavier than
/// `EVPN_PUSH_BYTES` (4 MiB) crosses `nos-ribd` -> `nos-bgpd` as
/// `FullPart`s and is applied once. Router-a's `VPN_TABLE` gets
/// `CHUNKED_PER_TABLE` static /32s and `CHUNKED_EXTRA_RTS` more export RTs
/// (~540 encoded bytes per `VpnPrefix`, ~6.7 MB), and a second VRF
/// `vrf-red2` (export only, no extra RT) as many statics again, all exported
/// to GoBGP over VPNv4. Killing only `VPN_TABLE`'s `nos-ribd` makes the new
/// one send that table's set as one `Full`, which bgpd must assemble; the set
/// is unchanged, so GoBGP loses nothing of either VRF. No budget knob reaches
/// a supervised `nos-ribd` (the watchdog clears its children's environment):
/// only real volume works.
pub async fn vpn_export_chunked(w: &mut World) -> anyhow::Result<()> {
    gobgp_speaker(w, vpn_flags("65000:1"), &["l3vpn-ipv4-unicast"], &[]).await?;
    mpls_ready(w, &["router-a"]).await?;
    let a = w.a()?;
    // start-ok: `gobgp_speaker` started router-a just now: one initial snapshot.
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "sent-initial-snapshot-to-nos-bgpd",
            &[
                kv("table", VPN_TABLE),
                kv("bgp_instance", "r1"),
                kv("kind", "vpn"),
            ],
        ),
        60,
    )
    .await?;
    let n = CHUNKED_PER_TABLE as usize;
    let (table2, rd2) = ("vrf-red2", "65000:101");
    log(format!(
        "router-a exports {n} static /32s from {VPN_TABLE} with {} export RTs, {n} from {table2}",
        CHUNKED_EXTRA_RTS + 1
    ));
    // #1893: no VPN route may be withdrawn from the edit until GoBGP has
    // converged (a new table's loopback counted up before `lo<id>` existed,
    // then down: the whole export went and came back).
    let withdrawn = crate::events::RouteQ::keys(
        "vpn-route-advertisement-withdrawn",
        [format!(
            "re:vpn route advertisement withdrawn peer={IP_G} family=vpnv4 rd=.* prefix=100\\."
        )],
    );
    let edit_wd_base = a.count_route(&withdrawn);
    let started = std::time::Instant::now();
    a.edit(|config| {
        let red = config
            .routing_tables
            .iter_mut()
            .find(|t| t.name == VPN_TABLE)
            .context("router-a has no vpn table")?;
        // `vrf-red`'s `vpn` before the extra RTs, export only, with its own
        // RD and an allocated label.
        let vpn2 = nos_proto::RoutingTableVpn {
            rd: Some(rd2.to_string()),
            route_targets_import: Vec::new(),
            label: None,
            ..red.vpn.clone()
        };
        red.vpn
            .route_targets_export
            .extend((0..CHUNKED_EXTRA_RTS).map(|i| format!("65000:{}", 9000 + i)));
        let mut ops = vec![
            ConfigOp::RoutingTable(RoutingTableOp::Ensure {
                name: table2.to_string(),
            }),
            ConfigOp::RoutingTable(RoutingTableOp::SetVpn {
                name: table2.to_string(),
                vpn: vpn2,
            }),
        ];
        for (t, table) in [VPN_TABLE, table2].into_iter().enumerate() {
            let instance = format!("sri-vpn-chunked{t}");
            // `loopback-<table>` is enslaved to the table's VRF by name; its
            // subnet makes the statics' gateway on-link.
            let lo = format!("loopback-{table}");
            ops.extend([
                ConfigOp::Interface(InterfaceOp::Ensure { name: lo.clone() }),
                ConfigOp::Interface(InterfaceOp::AddAddress {
                    name: lo,
                    address: format!("198.19.{t}.1/24").parse()?,
                    label: None,
                }),
                ConfigOp::StaticRoutingInstance(StaticRoutingInstanceOp::Ensure {
                    name: instance.clone(),
                }),
                ConfigOp::RoutingTable(RoutingTableOp::SetStaticRoutingInstance {
                    name: table.to_string(),
                    static_routing_instance: instance.clone(),
                }),
            ]);
            let gateway: std::net::IpAddr = format!("198.19.{t}.2").parse()?;
            ops.extend((0..CHUNKED_PER_TABLE).map(|i| {
                ConfigOp::StaticRoute(StaticRouteOp::Set {
                    instance: instance.clone(),
                    subnet: chunked_prefix(t, i),
                    gateway,
                })
            }));
        }
        for op in ops {
            op.apply(config).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        Ok(())
    })
    .await?;
    // Counted on GoBGP: 25 000 `vpn route advertised` lines overrun the
    // harness's log follower.
    // Per VRF, n statics + the loopback's connected /24 (`rib::vpn::originated`
    // exports every non-Vpn/Evpn best route) (#1501).
    let want = 2 * n + 2;
    let held = crate::poll::until(
        600,
        &format!("GoBGP holds fewer than {want} VPNv4 routes"),
        || async {
            let held = gobgp_vpnv4_count(w).await?;
            Ok((held >= want).then_some(held))
        },
    )
    .await?;
    // `>=` must not hide a duplicate or extra route: the first count that reached `want` is
    // it, and the count after the chunked `Full` below must be the same.
    if held != want {
        bail!("GoBGP holds {held} VPNv4 routes, expected exactly {want}");
    }
    let edit_wd = a.count_route(&withdrawn) - edit_wd_base;
    if edit_wd > 0 {
        bail!("router-a withdrew {edit_wd} VPN routes between the edit and convergence");
    }
    log(format!(
        "GoBGP holds {held} VPNv4 routes after {}s",
        started.elapsed().as_secs()
    ));
    let _ = crate::logd_mem::sample(&*w, a, "vpn-export").await;

    log(format!(
        "killing {VPN_TABLE}'s nos-ribd: its export Full reaches bgpd chunked"
    ));
    // Any RD: neither VRF may lose a static.
    let (asm_cur, wd_base) = (a.events.cursor(), a.count_route(&withdrawn));
    w.dock
        .kill_process_matching("router-a", "nos-ribd", &format!("--table {VPN_TABLE} "))
        .await?;
    wait_assembled(
        a,
        asm_cur,
        "router-a's bgpd assembled the chunked vpn export Full",
        300,
        assembled_with(
            "bgp-chunked-vpn-export-snapshot-assembled",
            ("table", VPN_TABLE.to_string()),
            12_500,
        ),
    )
    .await?;
    let _ = crate::logd_mem::sample(&*w, a, "vpn-export-chunked").await;
    a.assert_count_route(&withdrawn, wd_base)?;
    let after = gobgp_vpnv4_count(w).await?;
    if after != held {
        bail!("GoBGP went from {held} to {after} VPNv4 routes across the chunked Full");
    }
    w.dock.container_remove("router-g").await;
    Ok(())
}

/// `evpn-l3`: RFC 9136 Type-5 routes over an RFC 9135 §4.4.1 L3 VNI, for real.
/// Two `nos` PEs peer `l2vpn-evpn` over the underlay (`rt1`); each has an
/// IP-VRF (`L3_TABLE`) with `l3-vni`, whose `nos-ribd` builds `vx<vni>` on a
/// bridge in the VRF, and a host on its own docker network behind it, in its
/// own subnet. Each originates its connected subnet as a Type-5 carrying its
/// Router's MAC; the other installs it `via <VTEP> dev brv<vni> onlink`, with
/// the neighbour and FDB entry behind it, and the hosts ping each other
/// across the VXLAN. Removing router-b's `evpn` withdraws its route and
/// deletes its devices.
pub async fn evpn_l3(w: &mut World) -> anyhow::Result<()> {
    let base = |id: Id| {
        let mut f = id.base_flags();
        f.extend(strings(&["--peer-group", "pg-evpn", "--evpn"]));
        f
    };
    w.start_many(vec![(A, Some(base(A)), &[]), (B, Some(base(B)), &[])])
        .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;

    // VXLAN in a VRF needs `udp_l3mdev_accept` (as `evpn-dataplane`); routing
    // between the host's interface and the L3 bridge needs forwarding. Both
    // operator prerequisites nothing in nos sets.
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    for router in ["router-a", "router-b"] {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                router,
                &[
                    "sh",
                    "-c",
                    "echo 1 > /proc/sys/net/ipv4/udp_l3mdev_accept; \
                     echo 1 > /proc/sys/net/ipv4/ip_forward",
                ],
            )
            .await?;
    }

    log("a host behind each PE, each on its own network and subnet");
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for (net, subnet, router, gw, host, ip, other) in [
        (
            NET_L3_A,
            L3_SUBNET_A.s(),
            "router-a",
            L3_GW_A.s(),
            CE_HOST,
            L3_HOST_IP_A.s(),
            L3_SUBNET_B.s(),
        ),
        (
            NET_L3_B,
            L3_SUBNET_B.s(),
            "router-b",
            L3_GW_B.s(),
            H_HOST,
            L3_HOST_IP_B.s(),
            L3_SUBNET_A.s(),
        ),
    ] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[subnet], false).await?;
        }
        w.dock.network_connect_ip(net, router, gw).await?;
        w.dock.start_host(host, HOST_IMAGE, net).await?;
        host_sh(
            w,
            host,
            &format!(
                "set -e; ip addr flush dev eth0; ip addr add {ip}/24 dev eth0; \
                 ip route add {other} via {gw}"
            ),
        )
        .await?;
    }

    log("each PE's IP-VRF gets the L3 VNI");
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    a.provision_flags(&l3_pe_flags(A, L3_RD_A, L3_GW_A.s()))
        .await?;
    b.provision_flags(&l3_pe_flags(B, L3_RD_B, L3_GW_B.s()))
        .await?;
    let vxlan = format!("vx{L3_VNI}");
    for (r, c, vtep) in [(a, ca, IP_A.s()), (b, cb, IP_B.s())] {
        r.wait_ms(
            c,
            "created-l3-vni-vxlan-device",
            &[
                ("vxlan".to_string(), vxlan.clone()),
                ("vni".to_string(), L3_VNI.to_string()),
                ("vtep".to_string(), vtep.to_string()),
                ("underlay".to_string(), "eth0".to_string()),
            ],
            90,
        )
        .await?;
    }

    log("each learns the other's subnet as a Type-5 with a Router's MAC, and installs it");
    for (r, c, peer, prefix) in [
        (a, ca, IP_B.s(), L3_SUBNET_B.s()),
        (b, cb, IP_A.s(), L3_SUBNET_A.s()),
    ] {
        r.wait_n_route(
            &crate::events::RouteQ::keys(
                "evpn-route-learned",
                [
                    format!("evpn route learned peer={peer} route_type=5"),
                    prefix.to_string(),
                ],
            ),
            0,
            60,
        )
        .await?;
        r.wait_pat(
            c,
            pat(
                "evpn-remote-vtep-installed",
                &[
                    kv("vni", &L3_VNI.to_string()),
                    kv("vtep", peer),
                    kv("rmac", ""),
                ],
            ),
            60,
        )
        .await?;
        r.wait_n_route(
            &crate::events::RouteQ::new(prefix, true)
                .gateway(peer)
                .next_hops(1)
                .source("Evpn"),
            0,
            60,
        )
        .await?;
        let evpn = r
            .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
            .await?;
        if !evpn.contains("rmac:") || !evpn.contains("\"route_type\":5") {
            bail!(
                "{}: show bgp evpn lacks the Type-5 / rmac: {evpn}",
                r.name()
            );
        }
        if !tenant_has_evpn(r, prefix).await? {
            bail!(
                "{}: {L3_TABLE} does not list {prefix} as an evpn route",
                r.name()
            );
        }
    }

    log("the hosts ping each other across the L3 VNI");
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    ping_until(w, H_HOST, L3_HOST_IP_A.s(), 30).await?;

    symmetric_irb(
        w,
        &l3_pe_flags(A, L3_RD_A, L3_GW_A.s()),
        &l3_pe_flags(B, L3_RD_B, L3_GW_B.s()),
    )
    .await?;

    l3_gobgp_burst(w).await?;

    log("router-b's evpn removed: its Type-5 is withdrawn and its devices deleted");
    let removed = crate::events::RouteQ::new(L3_SUBNET_B.s(), false).gateway(IP_B.s());
    let base_removed = a.count_route(&removed);
    let (del_b, del_a) = (b.events.cursor(), a.events.cursor());
    let clear: Vec<String> = {
        // Keep the table and its subnet; drop the L3 VNI.
        let mut out = base(B);
        out.extend(strings(&["--l3vni-table", L3_TABLE, "--l3vni-clear"]));
        out
    };
    b.provision_flags(&clear).await?;
    b.wait_ms(
        del_b,
        "deleted-l3-vni-devices",
        &[("vni".to_string(), L3_VNI.to_string())],
        90,
    )
    .await?;
    a.wait_n_route(&removed, base_removed, 30).await?;
    a.wait_pat(
        del_a,
        pat(
            "evpn-remote-vtep-removed",
            &[
                kv("vni", &L3_VNI.to_string()),
                kv("vtep", &IP_B.to_string()),
            ],
        ),
        60,
    )
    .await?;
    if tenant_has_evpn(a, L3_SUBNET_B.s()).await? {
        bail!("router-a still lists {L3_SUBNET_B} after router-b's withdrawal");
    }

    for host in [CE_HOST, H_HOST] {
        w.dock.container_remove(host).await;
    }
    for (net, router) in [(NET_L3_A, "router-a"), (NET_L3_B, "router-b")] {
        w.dock.network_disconnect(net, router).await;
        w.dock.network_remove(net).await;
    }
    Ok(())
}

/// `evpn-l3`'s ECMP stage (#1745): GoBGP announces router-b's own Type-5 too, with
/// its own VTEP and Router's MAC. By default the lowest VTEP wins alone
/// (one next hop); with `maximum-paths 2` on the IP-VRF's BGP instance the
/// route gets both VTEPs as one nexthop group. A withdrawn path shrinks the
/// group by replace: the route is never removed, and the hosts still ping.
async fn l3_ecmp(w: &World) -> anyhow::Result<()> {
    log("ecmp: GoBGP announces router-b's subnet as a second path");
    let a = w.a()?;
    let p = L3_SUBNET_B.s();
    let both = crate::events::RouteQ::new(p, true)
        .gateway(&format!("{IP_B},{IP_G}"))
        .next_hops(2)
        .grouped(true);
    let one = crate::events::RouteQ::new(p, true)
        .gateway(&IP_B.to_string())
        .next_hops(1);
    let removed = RoutePat {
        prefix: p,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let learned = crate::events::RouteQ::keys(
        "evpn-route-learned",
        [format!(
            "re:evpn route learned peer={IP_G} route_type=5 .*{p}"
        )],
    );
    let (learned_base, both_base) = (a.count_route(&learned), a.count_route(&both));
    gobgp(
        w,
        &[
            "global",
            "rib",
            "add",
            "-a",
            "evpn",
            "prefix",
            p,
            "gw",
            "0.0.0.0",
            "etag",
            "0",
            "label",
            &L3_VNI.to_string(),
            "rd",
            "65010:8",
            "rt",
            L3_RT,
            "encap",
            "vxlan",
            "router-mac",
            L3_GOBGP_RMAC,
        ],
    )
    .await?;
    a.wait_n_route(&learned, learned_base, 30).await?;
    // Default maximum-paths 1: the lowest VTEP alone, never a group.
    a.assert_count_route(&both, both_base)?;

    log("ecmp: maximum-paths 2 on the IP-VRF's bgp-instance, one group of both VTEPs");
    a.provision_flags(&strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-gobgp",
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--evpn",
        "--maximum-paths",
        "2",
    ]))
    .await?;
    a.wait_n_route(&both, both_base, 60).await?;

    log("ecmp: the second path withdrawn, the group shrinks without a route flap");
    let (one_base, removed_base) = (a.count_route(&one), a.events.cursor());
    gobgp(w, &["global", "rib", "del", "all", "-a", "evpn"]).await?;
    a.wait_n_route(&one, one_base, 60).await?;
    a.assert_no_route_pat(removed_base, &removed)?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    Ok(())
}

/// `evpn-l3`'s burst stage (#763): GoBGP announces `L3_BURST_ROUTES` Type-5
/// host routes (several `gobgp` CLI processes in parallel, so far faster than
/// the 12 routes/s `nos-ribd` used to manage) into router-a's IP-VRF. They must
/// all be installed in `L3_BURST_SECS`, with none of the kernel errors a stale
/// whole-table dump-diff racing the previous push used to give, and one
/// `del all` must remove them again.
async fn l3_gobgp_burst(w: &World) -> anyhow::Result<()> {
    log("burst: router-a also peers GoBGP, which announces many Type-5 routes at once");
    let a = w.a()?;
    a.provision_flags(&strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-gobgp",
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--evpn",
    ]))
    .await?;
    start_gobgp(w, &["l2vpn-evpn"]).await?;
    crate::poll::until(60, "GoBGP never established with router-a", || async {
        let last = gobgp(w, &["neighbor", IP_A.s()]).await.unwrap_or_default();
        Ok(last
            .contains("BGP state = SESSION_STATE_ESTABLISHED")
            .then_some(()))
    })
    .await?;

    let installed = crate::events::RouteQ::new("10.200.", true)
        .starts()
        .gateway(&IP_G.to_string())
        .next_hops(1)
        .source("Evpn");
    let removed = crate::events::RouteQ::new("10.200.", false)
        .starts()
        .gateway(&IP_G.to_string());
    // Every kernel apply failure of `nos-ribd` (`File exists` and `Device or resource busy`
    // come inside these).
    let error_cur = a.events.cursor();
    let (installed_base, removed_base) = (a.count_route(&installed), a.count_route(&removed));

    let n = L3_BURST_ROUTES;
    let announce = format!(
        "seq 0 {} | xargs -P 16 -I{{}} sh -c 'i={{}}; gobgp global rib add -a evpn prefix \
         10.200.$((i/250)).$((i%250+1))/32 gw 0.0.0.0 etag 0 label {L3_VNI} rd 65010:7 \
         rt {L3_RT} encap vxlan router-mac {L3_GOBGP_RMAC}'",
        n - 1
    );
    let started = std::time::Instant::now();
    let (code, out) = w.dock.exec("router-g", &["sh", "-c", &announce]).await?;
    if code != 0 {
        bail!("announcing the burst: exit {code}: {}", out.trim());
    }
    a.wait_n_route(&installed, installed_base + n - 1, L3_BURST_SECS)
        .await
        .context("not all burst routes installed")?;
    let seen = a.count_route(&installed) - installed_base;
    log(format!(
        "burst: {seen}/{n} routes installed in {}s",
        started.elapsed().as_secs()
    ));
    if seen < n {
        bail!("only {seen}/{n} burst routes installed within {L3_BURST_SECS}s");
    }
    let table = a.routes_walk(L3_TABLE, None).await?;
    let listed = table
        .iter()
        .filter(|p| {
            p["prefix"]
                .as_str()
                .is_some_and(|s| s.starts_with("10.200."))
        })
        .map(|_| 1)
        .sum::<usize>();
    if listed != n {
        bail!("{L3_TABLE} lists {listed} of the {n} burst routes over REST");
    }

    gobgp(w, &["global", "rib", "del", "all", "-a", "evpn"]).await?;
    a.wait_n_route(&removed, removed_base + n - 1, L3_BURST_SECS)
        .await
        .context("not all burst routes removed")?;
    a.assert_no_ms(error_cur, "rib-kernel-apply-failed", &[])?;
    l3_ecmp(w).await?;
    w.dock.container_remove("router-g").await;
    Ok(())
}

/// `evpn-v6`: one PE's flags toward one peer over the IPv6 underlay — eth0
/// keeps its IPv4 address (REST) plus `v6` (labelled, so it is the VTEP), one
/// `l2vpn-evpn` peer-group per peer (their ASes differ), and the domain.
fn v6_pe_flags(
    me: Id,
    me6: &str,
    rd: &str,
    (pg, peer_as, peer6): (&str, u32, &str),
) -> Vec<String> {
    strings(&[
        "--address",
        &format!("{}/24", me.ip),
        "--address6",
        &format!("{me6}/64"),
        "--address6-label",
        V6_LABEL,
        "--asn",
        &me.asn.to_string(),
        "--router-id",
        me.rid,
        "--peer-group",
        pg,
        "--remote-as",
        &peer_as.to_string(),
        "--peer",
        peer6,
        "--evpn",
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        rd,
        "--evpn-rt-import",
        EVPN_DP_RT,
        "--evpn-rt-export",
        EVPN_DP_RT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-vtep-source-label",
        V6_LABEL,
        "--evpn-redistribute-bgp",
        "r1",
    ])
}

/// Runs a command inside `router`'s network namespace.
async fn netns(w: &World, router: &str, cmd: &[&str]) -> anyhow::Result<String> {
    w.dock.in_netns(NETNS_HELPER_IMAGE, router, cmd).await
}

/// `evpn-v6`'s router-c: its FDB nexthops and the CE MAC's `vx<vni>` entry.
async fn kernel_c(w: &World, mac: &str) -> anyhow::Result<(String, String)> {
    let nexthops = netns(w, "router-c", &["ip", "nexthop", "show"]).await?;
    let fdb = netns(
        w,
        "router-c",
        &["bridge", "fdb", "show", "dev", &format!("vx{EVPN_VNI}")],
    )
    .await?;
    let entry = fdb
        .lines()
        .filter(|l| l.contains(mac) && l.contains(" self"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok((nexthops, entry))
}

/// `kernel_c` until `ok(nexthops, entry)` holds, 30 s at most: a log line
/// comes after the driver call, but the read can still lose a race with a
/// later resync. The bail keeps the nexthops and the MAC's entries (#1910).
async fn kernel_c_until(
    w: &World,
    mac: &str,
    why: &str,
    ok: impl Fn(&str, &str) -> bool,
) -> anyhow::Result<(String, String)> {
    crate::poll::until(30, &format!("{why} (fdb entries for {mac})"), || async {
        let last = kernel_c(w, mac).await?;
        Ok(ok(&last.0, &last.1).then_some(last))
    })
    .await
}

/// `evpn-v6`: no BUM from the CE once the host's address is resolved —
/// static neighbours both ways and no IPv6 on the CE (no ND/MLD). Not for
/// nos's sake: each CE link crosses a docker network, a *learning* bridge.
/// A broadcast the CE sends through one PE that comes back to it through the
/// other (a PE not set up yet, or local bias missing, see
/// docs/protocols/evpn-vxlan.md "Implementation notes") makes that docker bridge
/// learn the CE's MAC behind the PE's side and drop every unicast the PE sends it. A
/// direct link has no such switch in between. IPv6 goes before the CE's bond
/// is built (`dataplane_ce`), so the bond never sends any.
async fn quiet_ce(w: &World) -> anyhow::Result<()> {
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    netns(
        w,
        CE_HOST,
        &[
            "sh",
            "-c",
            "for c in all default eth0 eth1; do \
             echo 1 > /proc/sys/net/ipv6/conf/$c/disable_ipv6; done",
        ],
    )
    .await?;
    dataplane_ce(w, "mode balance-xor miimon 100 xmit_hash_policy layer2").await?;
    let h_mac = host_sh(w, H_HOST, "cat /sys/class/net/eth0/address").await?;
    let ce_mac = host_sh(w, CE_HOST, "cat /sys/class/net/bond0/address").await?;
    host_sh(
        w,
        CE_HOST,
        &format!(
            "ip neigh replace {H_IP} lladdr {} dev bond0 nud permanent",
            h_mac.trim()
        ),
    )
    .await?;
    host_sh(
        w,
        H_HOST,
        &format!(
            "ip neigh replace {CE_IP} lladdr {} dev eth0 nud permanent",
            ce_mac.trim()
        ),
    )
    .await?;
    Ok(())
}

/// `evpn-v6`: the CE sends through each PE alone, so each sees it locally
/// and advertises its MAC — what #172's check (`same_segment_no_move`) needs.
/// Forwarding doesn't: a PE that never saw the CE has it pinned to its bond
/// from the other's Type-2 (#173). A link downed on the CE side only is one
/// its PE can't see, so a reply hashed there is lost: `|| true`.
async fn ce_on_each_link(w: &World) -> anyhow::Result<()> {
    for link in ["eth1", "eth0"] {
        host_sh(
            w,
            CE_HOST,
            &format!("ip link set {link} down; ping -c 2 -W 1 {H_IP} || true"),
        )
        .await?;
        ce_link_up(w, link).await?;
    }
    Ok(())
}

/// EVPN over an IPv6-only underlay, with aliasing (RFC 7432 §8.4.1.1) and real
/// forwarding. Three `nos` PEs in a full mesh of IPv6 eBGP sessions, `l2vpn-evpn`
/// only, each VTEP the labelled IPv6 address on eth0 (in `rt1`'s VRF). A CE is
/// dual-homed to router-a and router-b through one all-active Ethernet
/// Segment, a host is behind router-c. Router-c balances the CE's MAC over an
/// IPv6 FDB nexthop group of both PEs (read back from the kernel), the CE and
/// the host ping across the IPv6 VXLAN both ways; router-c shutting its
/// session to router-a shrinks the group to router-b alone and un-shutting
/// restores it; unsetting the VNI removes the VXLAN device and its IPv6
/// nexthops.
pub async fn evpn_v6(w: &mut World) -> anyhow::Result<()> {
    const RD_C: &str = "65003:1";
    w.require_ipv6().await?;
    let a_b = ("pg-b", ASN_B, V6_B.s());
    let a_c = ("pg-c", ASN_C, V6_C.s());
    let b_a = ("pg-a", ASN_A, V6_A.s());
    let c_a = ("pg-a", ASN_A, V6_A.s());
    w.start_many(vec![
        (A, Some(v6_pe_flags(A, V6_A.s(), EVPN_DP_RD_A, a_b)), &[]),
        (B, Some(v6_pe_flags(B, V6_B.s(), EVPN_DP_RD_B, b_a)), &[]),
        (C, Some(v6_pe_flags(C, V6_C.s(), RD_C, c_a)), &[]),
    ])
    .await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    a.provision_flags(&v6_pe_flags(A, V6_A.s(), EVPN_DP_RD_A, a_c))
        .await?;
    b.provision_flags(&v6_pe_flags(
        B,
        V6_B.s(),
        EVPN_DP_RD_B,
        ("pg-c", ASN_C, V6_C.s()),
    ))
    .await?;
    c.provision_flags(&v6_pe_flags(C, V6_C.s(), RD_C, ("pg-b", ASN_B, V6_B.s())))
        .await?;

    log("the IPv6 sessions: each PE peers the other two over its v6 address");
    for (r, peers) in [
        (a, [V6_B.s(), V6_C.s()]),
        (b, [V6_A.s(), V6_C.s()]),
        (c, [V6_A.s(), V6_B.s()]),
    ] {
        for peer in peers {
            // start-ok: `start_many` seeded the sessions: they came up at boot, one each.
            r.wait_peer_established(crate::events::Cursor::START, peer, 90)
                .await?;
        }
        let summary = r
            .rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
            .await?;
        for peer in peers {
            if !summary.contains(peer) {
                bail!("{}: /v1/bgp/summary lacks {peer}: {summary}", r.name());
            }
        }
    }

    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    for router in ["router-a", "router-b", "router-c"] {
        // Also governs udp6 sockets (`udp_sk_bound_dev_eq`): there is no
        // IPv6 twin of this sysctl.
        netns(
            w,
            router,
            &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/udp_l3mdev_accept"],
        )
        .await?;
    }

    log("wiring the CE (to router-a and router-b) and the host (to router-c)");
    for net in [NET_CE_A, NET_CE_B, NET_H] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[], false).await?;
        }
    }
    w.dock.network_connect(NET_CE_A, "router-a").await;
    w.dock.network_connect(NET_CE_B, "router-b").await;
    w.dock.network_connect(NET_H, "router-c").await;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    w.dock.start_host(H_HOST, HOST_IMAGE, NET_H).await?;

    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let mut fa = v6_pe_flags(A, V6_A.s(), EVPN_DP_RD_A, a_b);
    fa.extend(bond_flags("bond1", true, "eth1"));
    a.provision_flags(&fa).await?;
    let mut fb = v6_pe_flags(B, V6_B.s(), EVPN_DP_RD_B, b_a);
    fb.extend(bond_flags("bond1", true, "eth1"));
    b.provision_flags(&fb).await?;
    let mut fc = v6_pe_flags(C, V6_C.s(), RD_C, c_a);
    fc.extend(bond_flags("bond2", false, "eth1"));
    c.provision_flags(&fc).await?;

    let vxlan = format!("vx{EVPN_VNI}");
    for (r, me) in [(a, V6_A.s()), (b, V6_B.s()), (c, V6_C.s())] {
        // start-ok: the seed config has the domain: the device came up at boot, one event.
        r.wait_ms(
            crate::events::Cursor::START,
            "vxlan-device-ready",
            &[
                ("domain".to_string(), EVPN_DOMAIN.to_string()),
                ("vni".to_string(), EVPN_VNI.to_string()),
                ("vxlan".to_string(), vxlan.clone()),
                ("vtep".to_string(), me.to_string()),
            ],
            90,
        )
        .await?;
    }
    for peer in [V6_A.s(), V6_B.s()] {
        c.wait_n_route(
            &crate::events::RouteQ::keys(
                "flood-entry-installed",
                [format!(
                    "flood entry installed domain={EVPN_DOMAIN} vtep={peer}"
                )],
            ),
            0,
            60,
        )
        .await?;
    }
    // Modulo over [::a, ::b] (HRW needs IPv4): 10100 % 2 == 0, router-a.
    let bond_a = bond_name(a, "bond1").await?;
    a.wait_ms(
        ca,
        "df-elected",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("esi".to_string(), ESI.to_string()),
            ("port".to_string(), bond_a.clone()),
            ("role".to_string(), "df".to_string()),
            ("algorithm".to_string(), "modulo".to_string()),
            ("ac_df".to_string(), "true".to_string()),
            ("pes".to_string(), format!("{V6_A},{V6_B}")),
        ],
        90,
    )
    .await?;
    let bond_b = bond_name(b, "bond1").await?;
    b.wait_ms(
        cb,
        "df-elected",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("esi".to_string(), ESI.to_string()),
            ("port".to_string(), bond_b.clone()),
            ("role".to_string(), "non-df".to_string()),
            ("algorithm".to_string(), "modulo".to_string()),
            ("ac_df".to_string(), "true".to_string()),
            ("pes".to_string(), format!("{V6_A},{V6_B}")),
        ],
        90,
    )
    .await?;
    // #460: the CE comes up only now. A fresh container's IPv6 RS/MLD burst
    // that a PE floods back before its segment port is set up teaches that
    // CE link's docker bridge the CE's MAC behind the PE, for 300s.
    local_bias_readback(w, "router-a", &bond_a, &vxlan, V6_B.s(), false).await?;
    local_bias_readback(w, "router-b", &bond_b, &vxlan, V6_A.s(), true).await?;
    let (pin_a, pin_b) = (a.events.cursor(), b.events.cursor());
    w.dock.start_host(CE_HOST, HOST_IMAGE, NET_CE_A).await?;
    w.dock.network_connect(NET_CE_B, CE_HOST).await;

    log("the CE bonds its two links; the host takes an address; they ping across the IPv6 VXLAN");
    quiet_ce(w).await?;
    let ce_mac = host_sh(w, CE_HOST, "cat /sys/class/net/bond0/address")
        .await?
        .trim()
        .to_string();
    ping_until(w, CE_HOST, H_IP, 30).await?;
    ping_until(w, H_HOST, CE_IP, 30).await?;

    // #173: the CE sends through whichever PE its hash picks; the other
    // learns nothing locally, yet must deliver what router-c balances onto
    // it — its pin does.
    log("the segment PE the CE doesn't send through pins its MAC to its own bond");
    let pin = |bond: &str| {
        pat(
            "remote-mac-pinned",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("mac", &ce_mac.clone()),
                kv("port", bond),
            ],
        )
    };
    crate::poll::until(
        60,
        &format!("neither segment PE pinned the CE's MAC {ce_mac} to its bond"),
        || async {
            Ok(
                (a.count_pat(pin_a, pin(&bond_a)) + b.count_pat(pin_b, pin(&bond_b)) > 0)
                    .then_some(()),
            )
        },
    )
    .await?;

    log("router-c aliases the CE's MAC over an IPv6 FDB nexthop group of both PEs");
    let group = crate::events::RouteQ::keys(
        "remote-mac-group-installed",
        [format!(
            "remote mac group installed domain={EVPN_DOMAIN} mac={ce_mac} vteps={V6_A},{V6_B}"
        )],
    );
    c.wait_n_route(&group, 0, 60).await?;
    let (nexthops, _) = kernel_c_until(
        w,
        &ce_mac,
        "the CE MAC's FDB entry on router-c does not use a nexthop group",
        |_, entry| entry.contains("nhid"),
    )
    .await?;
    if nexthops
        .lines()
        .filter(|l| l.contains("group "))
        .map(|_| 1)
        .sum::<usize>()
        != 1
        || !nexthops.contains(&format!("via {V6_A}"))
        || !nexthops.contains(&format!("via {V6_B}"))
    {
        bail!("expected one IPv6 FDB group over both PEs on router-c: {nexthops}");
    }
    let body = c
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    let table: serde_json::Value = serde_json::from_str(&body)?;
    let vteps = table["macs"]
        .as_array()
        .and_then(|m| m.iter().find(|e| e["mac"] == ce_mac.as_str()))
        .map(|e| e["vteps"].to_string())
        .context("router-c's show fdb lacks the CE's MAC")?;
    if !vteps.contains(V6_A.s()) || !vteps.contains(V6_B.s()) {
        bail!("router-c's show fdb does not list both VTEPs of the CE's MAC: {vteps}");
    }
    // Flows balanced over both PEs: whichever one router-c picks delivers.
    host_sh(w, H_HOST, &format!("ping -c 3 -W 2 {CE_IP}")).await?;
    host_sh(w, CE_HOST, &format!("ping -c 3 -W 2 {H_IP}")).await?;
    ce_on_each_link(w).await?;
    same_segment_no_move(w, &ce_mac, [(A, V6_B.s()), (B, V6_A.s())]).await?;

    // Local bias (#24) over an IPv6 underlay: `enc_src_ip` matches the outer
    // IPv6 source on the VXLAN device itself. Router-a is the DF, router-b the
    // non-DF.
    log("local bias: router-a and router-b mark each other's VTEP; core BUM from router-c reaches the CE once, through the DF router-a");
    local_bias_readback(w, "router-a", &bond_a, &vxlan, V6_B.s(), false).await?;
    local_bias_readback(w, "router-b", &bond_b, &vxlan, V6_A.s(), true).await?;
    let (via_a, via_b, _) = arp_broadcast(w, None).await?;
    if (via_a, via_b) != (1, 0) {
        bail!(
            "the host's broadcast reached the CE {via_a}x through router-a (the DF) and {via_b}x \
             through router-b (the non-DF); expected exactly 1 and 0\ncaptures: {}",
            host_sh(w, CE_HOST, "tail -n +1 /tmp/e0 /tmp/e1").await?
        );
    }
    log("local bias: the CE's broadcast out of its link to router-b (non-DF) is not echoed through router-a, and the host gets it once");
    let (echo_a, echo_b, host) = arp_broadcast(w, Some("eth1")).await?;
    if (echo_a, echo_b, host) != (0, 0, 1) {
        bail!(
            "the CE's own broadcast came back {echo_a}x on its link to router-a and {echo_b}x on \
             its link to router-b, and reached the host {host}x; expected 0, 0 and 1\ncaptures: {}\ntc:{}",
            host_sh(w, CE_HOST, "tail -n +1 /tmp/e0 /tmp/e1").await?,
            bias_counters(w, [&bond_a, &bond_b], &vxlan).await
        );
    }

    // A control-plane withdrawal, not router-a's bond going down: nos-interfaced
    // brings a downed bond back up within seconds (#169).
    log("router-c shuts its session to router-a: router-a's A-D routes go, the group with them, the CE still reaches the host");
    let removed = crate::events::RouteQ::keys(
        "remote-mac-group-removed",
        [format!(
            "remote mac group removed domain={EVPN_DOMAIN} mac={ce_mac} vteps={V6_A},{V6_B}"
        )],
    );
    let only_b = pat(
        "segment-per-es-ad-changed",
        &[
            kv("domain", EVPN_DOMAIN),
            kv("esi", ESI),
            kv("pes", V6_B.s()),
        ],
    );
    let (base, shut_cur) = (c.count_route(&removed), c.events.cursor());
    let mut shut = v6_pe_flags(C, V6_C.s(), RD_C, c_a);
    shut.extend(strings(&["--shutdown-peer", ""]));
    c.provision_flags(&shut).await?;
    c.wait_n_route(&removed, base, 60).await?;
    c.wait_pat(shut_cur, &only_b, 60).await?;
    kernel_c_until(
        w,
        &ce_mac,
        "router-c still sends the CE's MAC to router-a",
        |_, entry| {
            !entry.contains("nhid") && (entry.is_empty() || entry.contains(&format!("dst {V6_B}")))
        },
    )
    .await?;
    // Router-a has lost router-c's routes too: the CE's link to it would
    // black-hole whatever the CE hashes onto it.
    host_sh(w, CE_HOST, "ip link set eth0 down").await?;
    ping_until(w, CE_HOST, H_IP, 30).await?;
    ping_until(w, H_HOST, CE_IP, 30).await?;

    log("the session back: the group over both returns");
    let base = c.count_route(&group);
    let mut unshut = v6_pe_flags(C, V6_C.s(), RD_C, c_a);
    unshut.push("--unshutdown-peer".to_string());
    c.provision_flags(&unshut).await?;
    ce_link_up(w, "eth0").await?;
    c.wait_n_route(&group, base, 60).await?;
    kernel_c_until(
        w,
        &ce_mac,
        "router-c's CE MAC entry did not go back to a group",
        |_, entry| entry.contains("nhid"),
    )
    .await?;
    ping_until(w, H_HOST, CE_IP, 30).await?;
    ping_until(w, CE_HOST, H_IP, 30).await?;

    log("unsetting router-c's vni removes its VXLAN device and IPv6 nexthops");
    // `v6_pe_flags`' route targets are the ones `--evpn-clear` removes.
    let mut clear = v6_pe_flags(C, V6_C.s(), RD_C, c_a);
    clear.push("--evpn-clear".to_string());
    // `--evpn-clear` refuses the other `--evpn-*` setting flags.
    for flag in [
        "--evpn-vni",
        "--evpn-rd",
        "--evpn-vtep-source-interface",
        "--evpn-vtep-source-label",
        "--evpn-redistribute-bgp",
    ] {
        let at = clear
            .iter()
            .position(|f| f == flag)
            .context("a flag v6_pe_flags sets")?;
        clear.drain(at..=at + 1);
    }
    c.provision_flags(&clear).await?;
    crate::poll::until(
        30,
        &format!("router-c kept {vxlan} or its IPv6 nexthops"),
        || async {
            let left = netns(w, "router-c", &["ip", "nexthop", "show"]).await?;
            let gone = netns(w, "router-c", &["ip", "link", "show", &vxlan])
                .await
                .is_err();
            Ok((gone && left.trim().is_empty()).then_some(()))
        },
    )
    .await?;
    for host in [CE_HOST, H_HOST] {
        w.dock.container_remove(host).await;
    }
    for (net, router) in [
        (NET_CE_A, "router-a"),
        (NET_CE_B, "router-b"),
        (NET_H, "router-c"),
    ] {
        w.dock.network_disconnect(net, router).await;
        w.dock.network_remove(net).await;
    }
    w.remove(C).await;
    Ok(())
}

/// RFC 5082 GTSM: `max-hops 1` on both peer-groups (TTL 255 out, kernel drops
/// below 255 in) still establishes in both directions over the directly
/// connected network — proving the SYN-ACK and accepted sockets really carry
/// TTL 255. No negative check: a peer with max-hops only on one side still
/// gets a session, since the listener always sends 255 (see `bind_listener`),
/// so the packets that side would drop never exist in this topology.
pub async fn gtsm(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let (base_a, base_b) = (a.count_established(), b.count_established());
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    a.provision(&["--max-hops", "1"]).await?;
    b.provision(&["--max-hops", "1"]).await?;
    a.wait_pat(ca, pat("max-hops-applied", &[]), 60).await?;
    b.wait_pat(cb, pat("max-hops-applied", &[]), 60).await?;
    reestablished(a, base_a).await?;
    reestablished(b, base_b).await
}

/// RFC 9234 BGP roles (#220) between router-a and router-b: provider/customer
/// negotiates (`bgp role negotiated`); provider/provider is refused with a Role
/// Mismatch NOTIFICATION (OPEN Message Error subcode 11) and never
/// establishes; a strict-mode speaker refuses a peer with no role, while a
/// non-strict one just establishes with no role negotiated.
pub async fn bgp_role(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;
    let negotiated = |local: &str, remote: &str| {
        pat(
            "bgp-role-negotiated",
            &[
                kv("peer", ""),
                kv("local", &format!("\"{local}\"")),
                kv("remote", &format!("\"{remote}\"")),
            ],
        )
    };
    let sent = || {
        pat(
            "sent-notification",
            &[kv("peer", ""), kv("code", "2"), kv("subcode", "11")],
        )
    };
    let set_role = |r: Option<nos_proto::BgpRole>, strict: bool| {
        move |c: &mut nos_proto::Config| {
            let g = &mut c.bgp_instances[0].peer_groups[0];
            g.role = r;
            g.strict_mode = strict;
            Ok(())
        }
    };

    log("provider / customer: a legal pair negotiates");
    let (na, nb) = (a.events.cursor(), b.events.cursor());
    a.provision(&["--role", "customer"]).await?;
    b.provision(&["--role", "provider"]).await?;
    a.wait_pat(na, &negotiated("provider", "customer"), 60)
        .await?;
    b.wait_pat(nb, &negotiated("customer", "provider"), 60)
        .await?;

    log("provider / provider: Role Mismatch both ways, no session");
    // Each side rejects the other's OPEN on its own, so both send one.
    let (mm_a, mm_b) = (a.events.cursor(), b.events.cursor());
    let eb = b.count_established();
    b.provision(&["--role", "customer"]).await?;
    a.wait_pat(mm_a, sent(), 60).await?;
    b.wait_pat(mm_b, sent(), 60).await?;
    a.quiet_over_dials(mm_a, 3, 60).await?;
    anyhow::ensure!(
        b.count_established() == eb,
        "a session established for a mismatched pair"
    );
    a.assert_no_pat(mm_a, pat("bgp-role-negotiated", &[]))?;
    b.assert_no_pat(mm_b, pat("bgp-role-negotiated", &[]))?;

    log("a strict vs b with no role: refused");
    // #2002: a goes strict first (b is still provider, a mismatch), then b
    // loses its role: the pair is never legal. A baseline taken after both
    // edits cannot be met by a stale notification.
    a.provision(&["--role", "customer", "--strict-mode"])
        .await?;
    b.edit(set_role(None, false)).await?;
    let sa = a.events.cursor();
    a.wait_ms(
        sa,
        "sent-notification",
        &[
            ("peer".to_string(), String::new()),
            ("code".to_string(), "2".to_string()),
            ("subcode".to_string(), "11".to_string()),
        ],
        60,
    )
    .await?;
    a.quiet_over_dials(a.events.cursor(), 3, 60).await?;

    log("a non-strict vs b with no role: established, no role negotiated");
    let (ea, ns) = (a.count_established(), a.events.cursor());
    a.edit(set_role(Some(nos_proto::BgpRole::Customer), false))
        .await?;
    a.wait_established_after(ea, 60).await?;
    a.assert_no_pat(ns, pat("bgp-role-negotiated", &[]))?;
    otc(w).await?;
    frr_role(w).await
}

/// #2070 against a third party: the peer-group `role` is the PEERS' role.
/// FRR (`router-f`) announces `local-role customer`, so router-a is configured
/// `role customer` and announces provider. Without a Role from FRR: warned,
/// not negotiated. With the right value: negotiated, both ends and REST agree.
/// With the wrong value (`provider`): Role Mismatch, no session.
async fn frr_role(w: &mut World) -> anyhow::Result<()> {
    let group = |role: &str| {
        strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-f",
            "--remote-as",
            &ASN_G.to_string(),
            "--peer",
            IP_G.s(),
            "--role",
            role,
        ])
    };
    log("frr: a peer with no Role capability is warned about, not negotiated");
    w.a()?.provision_flags(&group("customer")).await?;
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         router bgp {ASN_G}\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
         neighbor {IP_A} remote-as {ASN_A}\n\
         address-family ipv4 unicast\n  network {FRR_BGP_PREFIX}\n exit-address-family\nexit\n"
    );
    let a = w.a()?;
    let not_negotiated = a.events.cursor();
    super::frr::frr_start(w, "router-f", NET, IP_G.s(), &["bgpd"], "", &conf).await?;
    let a = w.a()?;
    a.wait_pat(
        not_negotiated,
        &pat(
            "bgp-role-not-negotiated",
            &[
                kv("peer", IP_G.s()),
                kv("local", "\"provider\""),
                kv("remote", "\"customer\""),
            ],
        ),
        90,
    )
    .await?;
    wait_peer(
        a,
        IP_G.s(),
        "local_role Provider, no remote_role",
        60,
        |p| p["local_role"] == "Provider" && p["remote_role"].is_null(),
    )
    .await?;

    log("frr: local-role customer on both ends negotiates provider / customer");
    let cur = a.events.cursor();
    vtysh_config(
        w,
        &[
            &format!("router bgp {ASN_G}"),
            &format!("neighbor {IP_A} local-role customer"),
        ],
    )
    .await?;
    // FRR applies a role at the next session: reset it.
    let (code, out) = w
        .dock
        .exec("router-f", &["vtysh", "-c", &format!("clear bgp {IP_A}")])
        .await?;
    anyhow::ensure!(code == 0, "FRR clear failed: {out}");
    let a = w.a()?;
    a.wait_pat(
        cur,
        &pat(
            "bgp-role-negotiated",
            &[
                kv("peer", IP_G.s()),
                kv("local", "\"provider\""),
                kv("remote", "\"customer\""),
            ],
        ),
        90,
    )
    .await?;
    wait_peer(a, IP_G.s(), "local Provider, remote Customer", 60, |p| {
        p["local_role"] == "Provider" && p["remote_role"] == "Customer"
    })
    .await?;
    super::frr::frr_until(w, &format!("show bgp neighbors {IP_A} json"), 60, |out| {
        out.contains("\"bgpState\":\"Established\"")
    })
    .await?;
    super::frr::frr_until(w, &format!("show bgp neighbors {IP_A} json"), 60, |out| {
        out.contains("\"localRole\":\"customer\"") && out.contains("\"remoteRole\":\"provider\"")
    })
    .await?;

    log("frr: the swapped value (provider) is a Role Mismatch");
    let mm = w.a()?.events.cursor();
    let est = w.a()?.count_established();
    w.a()?.provision_flags(&group("provider")).await?;
    w.a()?
        .wait_pat(
            mm,
            &pat(
                "bgp-role-mismatch",
                &[
                    kv("peer", IP_G.s()),
                    kv("local", "\"customer\""),
                    kv("remote_expected", "\"provider\""),
                    kv("received", "\"customer\""),
                ],
            ),
            90,
        )
        .await?;
    w.a()?.quiet_over_dials(mm, 3, 60).await?;
    anyhow::ensure!(
        w.a()?.count_established() == est,
        "a session established with the swapped role"
    );
    w.dock.container_remove("router-f").await;
    Ok(())
}

/// One `vtysh` configuration block on router-f.
async fn vtysh_config(w: &World, lines: &[&str]) -> anyhow::Result<()> {
    let mut argv = vec!["vtysh", "-c", "configure terminal"];
    for l in lines {
        argv.extend(["-c", l]);
    }
    let (code, out) = w.dock.exec("router-f", &argv).await?;
    anyhow::ensure!(code == 0, "FRR config failed: {out}");
    Ok(())
}

/// RFC 9234 §5 Only-to-Customer (#221), router-b in the middle: a and c are
/// its providers (a provider-learned route is not re-advertised between them),
/// then c its customer (it receives a's route carrying OTC = a's ASN), and an
/// ExaBGP customer sending a raw OTC is a leak, dropped by the ingress rule
/// even though ExaBGP sent no Role capability (the configured role applies).
async fn otc(w: &mut World) -> anyhow::Result<()> {
    let est = pat("bgp-session-established", &[]);
    let otc_learned = |prefix: &str| {
        crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [
                format!("learned route for {prefix} into adj-rib-in"),
                format!("otc=Some({ASN_A})"),
            ],
        )
    };
    let b_group = |group: &str, asn: u32, peer: &str, role: &str| {
        strings(&[
            "--address",
            &format!("{IP_B}/24"),
            "--asn",
            &ASN_B.to_string(),
            "--router-id",
            RID_B,
            "--peer-group",
            group,
            "--remote-as",
            &asn.to_string(),
            "--peer",
            peer,
            "--role",
            role,
        ])
    };
    let c_flags = |role: &str| {
        strings(&[
            "--address",
            &format!("{IP_C}/24"),
            "--asn",
            &ASN_C.to_string(),
            "--router-id",
            RID_C,
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            IP_B.s(),
            "--role",
            role,
        ])
    };

    log("otc: a and c are both providers of b; a's route is not passed from one to the other");
    let mut flags = redistribute();
    flags.extend(["--role", "customer"]);
    w.a()?.provision(&flags).await?;
    w.b()?.provision(&["--role", "provider"]).await?;
    w.b()?
        .provision_flags(&b_group("pg-c", ASN_C, IP_C.s(), "provider"))
        .await?;
    w.start(C, Some(c_flags("customer")), &[]).await?;
    let (b, c) = (w.b()?, w.c()?);
    // start-ok: `w.start(C, ..)` just made router-c: one session, one such event.
    c.wait_pat(crate::events::Cursor::START, &est, 60).await?;
    b.wait_n_route(&otc_learned(REDISTRIBUTE_PREFIX), 0, 60)
        .await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{REDISTRIBUTE_PREFIX} origin")],
        ),
        0,
        60,
    )
    .await?;
    // Router-b sends router-c nothing: any update it sent precedes its next KEEPALIVE on the
    // session (one ordered stream), so router-c counts one more and then holds no route.
    c.wait_keepalives(1).await?;
    c.assert_count_route(&learned_pat(), 0)?;

    log("otc: c becomes b's customer; it now receives a's route carrying OTC = a's asn");
    let c_cur = c.events.cursor();
    c.provision_flags(&c_flags("provider")).await?;
    b.provision_flags(&b_group("pg-c", ASN_C, IP_C.s(), "customer"))
        .await?;
    c.wait_pat(c_cur, &est, 60).await?;
    c.wait_n_route(&otc_learned(REDISTRIBUTE_PREFIX), 0, 60)
        .await?;

    // #872: RPL role/OTC fields on b's session to a (b is a's customer, so
    // local_role customer, remote_role provider, post-ingress otc = a's ASN).
    log("otc: an import policy matching the roles and OTC rejects a's route");
    let matches = format!(
        "this.bgp.local_role == role.customer and this.bgp.remote_role == role.provider and this.bgp.otc == {ASN_A}"
    );
    let on_a = |name: &str, src: &str| -> anyhow::Result<Vec<String>> {
        let file = policy_file(name, src)?;
        Ok(strings(&[
            "--role",
            "provider",
            "--policy-name",
            name,
            "--policy-source-file",
            &file,
            "--import-policy",
            name,
        ]))
    };
    // Router-b's policy change asks router-a for a refresh: router-a's limiter must be full.
    w.a()?.wait_refresh_burst(IP_B.s()).await?;
    let in_place = pat(
        "policy-changed-in-place",
        &[kv("peer", IP_A.s()), kv("kind", "\"import\"")],
    );
    let eorr = pat("bgp-received-eorr", &[kv("peer", IP_A.s())]);
    let refresh_cur = w.b()?.events.cursor();
    w.b()?
        .provision(&on_a(
            "otc-reject",
            &format!("if {matches}:\n    reject\nelse:\n    accept\n"),
        )?)
        .await?;
    // #629: applied in place, the route refresh re-judges router-a's route.
    w.b()?.wait_pat(refresh_cur, &in_place, 30).await?;
    let learned_otc = otc_learned(REDISTRIBUTE_PREFIX);
    let base = w.b()?.count_route(&learned_otc);
    // The refresh re-sends the route before its EoRR (same daemon's queue): the EoRR is the
    // marker, and the route did not come again.
    w.b()?.wait_pat(refresh_cur, &eorr, 60).await?;
    w.b()?.assert_count_route(&learned_otc, base)?;

    log("otc: the same condition as an accept finds a's route again");
    w.a()?.wait_refresh_burst(IP_B.s()).await?;
    let base = w.b()?.count_route(&learned_otc);
    w.b()?
        .provision(&on_a(
            "otc-accept",
            &format!("if {matches}:\n    accept\nelse:\n    reject\n"),
        )?)
        .await?;
    w.b()?.wait_n_route(&learned_otc, base, 60).await?;

    log("otc: a customer's OTC is a route leak, dropped although it sent no Role capability");
    // The role-less customer's remote_role is unset: only `!=` matches it.
    let unset = policy_file(
        "otc-unset-role",
        "if this.bgp.remote_role != role.provider and this.bgp.remote_role != role.customer and this.bgp.local_role == role.provider:\n    accept\nelse:\n    reject\n",
    )?;
    let mut g_flags = b_group("pg-g", ASN_G, IP_G.s(), "customer");
    g_flags.extend(strings(&[
        "--policy-name",
        "otc-unset-role",
        "--policy-source-file",
        &unset,
        "--import-policy",
        "otc-unset-role",
    ]));
    w.b()?.provision_flags(&g_flags).await?;
    ensure_exabgp(w).await?;
    let conf = format!(
        "neighbor {IP_B} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_G};\n    peer-as {ASN_B};\n    family {{ ipv4 unicast; }}\n    \
         static {{\n        route {OTC_LEAK_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x23 0xc0 0x0000fde8 ];\n        \
         route {OTC_PLAIN_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ];\n    }}\n}}\n"
    );
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await?;
    let b = w.b()?;
    // start-ok: `start_plain` made router-g just now: one session, one leak.
    b.wait_pat(
        crate::events::Cursor::START,
        pat("route-leak-detected", &[]),
        60,
    )
    .await?;
    b.wait_n_route(
        &crate::events::RouteQ::keys(
            "adj-rib-in-learned",
            [format!(
                "learned route for {OTC_PLAIN_PREFIX} into adj-rib-in"
            )],
        ),
        0,
        60,
    )
    .await?;
    // The plain route (sent after the leaked one on the same session) is learned: the leaked
    // one would be too.
    anyhow::ensure!(
        b.count_route(&crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{OTC_LEAK_PREFIX} origin")]
        )) == 0
            && b.count_route(&crate::events::RouteQ::keys(
                "adj-rib-in-learned",
                [format!(
                    "learned route for {OTC_LEAK_PREFIX} into adj-rib-in"
                )]
            )) == 0,
        "router-b kept the leaked {OTC_LEAK_PREFIX}"
    );
    w.dock.container_remove("router-g").await;
    w.remove(C).await;
    Ok(())
}

/// router-a's flags for `rtc`: `vpn_flags` (VRF `VPN_TABLE` importing
/// `import_rt`) plus EVPN, `rt-constraint` and the `evpn-fdb` broadcast
/// domain, all toward GoBGP.
fn rtc_flags(import_rt: &str) -> Vec<String> {
    let mut f = vpn_flags(import_rt);
    f.extend(strings(&[
        "--evpn",
        "--rtc",
        "--vpn-loopback-address",
        VPN_EXPORT_A,
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        EVPN_RD,
        "--evpn-rt-import",
        EVPN_RT_IMPORT,
        "--evpn-rt-export",
        EVPN_RT_EXPORT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
    ]));
    f
}

/// Polls GoBGP's `family` RIB (`gobgp global rib -a <family>`) until
/// `want(rib)` holds.
async fn gobgp_rib_until(
    w: &World,
    family: &str,
    what: &str,
    want: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!("GoBGP's {family} RIB never {what}"),
        || async {
            let last = gobgp(w, &["global", "rib", "-a", family]).await?;
            Ok((want(&last)).then_some(()))
        },
    )
    .await
}

/// RFC 4684 Route Target Constraint against GoBGP (#875). router-a has a VRF
/// (import `RTC_IMPORT`, export `VPN_RD_A`), a VNI domain (import
/// `EVPN_RT_IMPORT`, export `EVPN_RT_EXPORT`) and `rt-constraint`.
///
/// - GoBGP sends no membership: router-a holds back its VPN route and
///   Type-3 (GoBGP's VPNv4 and EVPN RIBs stay empty);
/// - GoBGP's membership for the VRF's export RT releases the VPN route,
///   its withdrawal takes it back; the Type-3 follows its own RT;
/// - the default membership route releases everything, its withdrawal takes
///   everything back;
/// - reverse: router-a originates its import RTs (origin AS router-a's AS),
///   a commit changing the VRF import RT swaps them;
/// - graceful restart (GoBGP carries (1, 132) in its GR capability): killing
///   router-a's `nos-bgpd` keeps GoBGP's copy of the VPN route, and
///   router-a's selection deferral ends only after GoBGP's membership is back.
pub async fn rtc(w: &mut World) -> anyhow::Result<()> {
    w.start(A, Some(rtc_flags(RTC_IMPORT)), &[]).await?;
    start_gobgp_gr(w, &["l3vpn-ipv4-unicast", "l2vpn-evpn", "rtc"], ASN_G, true).await?;
    mpls_ready(w, &["router-a"]).await?;
    let a = w.a()?;
    // start-ok: `w.start(A, ..)` made router-a just now: one session, one such event.
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "address-families-negotiated",
            &[kv("peer", IP_G.s()), kv("families", "~\"rt-constraint\"")],
        ),
        60,
    )
    .await?;
    let advertised = crate::events::RouteQ::keys(
        "vpn-route-advertised",
        [format!(
            "vpn route advertised peer={IP_G} family=vpnv4 rd={VPN_RD_A} prefix={VPN_EXPORT_A} "
        )],
    );
    let withdrawn = crate::events::RouteQ::keys(
        "vpn-route-advertisement-withdrawn",
        [format!(
            "vpn route advertisement withdrawn peer={IP_G} family=vpnv4 rd={VPN_RD_A} prefix={VPN_EXPORT_A}"
        )],
    );
    let in_gobgp = format!("{VPN_RD_A}:{VPN_EXPORT_A}");
    let has_vpn = |present: bool| gobgp_vpn_until(w, "vpnv4", &in_gobgp, present);
    let type3 = |rib: &str| {
        rib.lines()
            .any(|l| l.contains("multicast") && l.contains(&format!("rd:{EVPN_RD}")))
    };
    let rtc = |verb: &'static str, spec: &[&str]| {
        let mut v = strings(&["global", "rib", "-a", "rtc", verb]);
        v.extend(strings(spec));
        gobgp_owned(w, v)
    };
    let g_asn = ASN_G.to_string();

    log("no membership from GoBGP: nothing is advertised");
    a.wait_ms(crate::events::Cursor::START, "vxlan-device-ready", &[], 90)
        .await?;
    // GoBGP sends no membership route, only its RTC End-of-RIB, and `nos-bgpd` processes the
    // session in order: once the End-of-RIB is in, nothing was advertised.
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "received-end-of-rib",
            &[kv("peer", IP_G.s()), kv("family", "rt-constraint")],
        ),
        60,
    )
    .await?;
    a.assert_count_route(&advertised, 0)?;
    let out = gobgp(w, &["global", "rib", "-a", "vpnv4"]).await?;
    anyhow::ensure!(!out.contains(&in_gobgp), "VPN route leaked: {out}");
    let out = gobgp(w, &["global", "rib", "-a", "evpn"]).await?;
    anyhow::ensure!(!type3(&out), "Type-3 leaked: {out}");

    log("membership for the VRF's export RT releases the VPN route, not the Type-3");
    let base = a.count_route(&advertised);
    rtc("add", &["asn", &g_asn, "rt", VPN_RD_A]).await?;
    a.wait_n_route(&advertised, base, 30).await?;
    has_vpn(true).await?;
    let out = gobgp(w, &["global", "rib", "-a", "evpn"]).await?;
    anyhow::ensure!(!type3(&out), "Type-3 sent without its RT: {out}");

    log("membership for the domain's export RT releases the Type-3");
    rtc("add", &["asn", &g_asn, "rt", EVPN_RT_EXPORT]).await?;
    gobgp_rib_until(w, "evpn", "showed router-a's Type-3", type3).await?;

    log("withdrawing the VRF membership withdraws the VPN route");
    let base = a.count_route(&withdrawn);
    rtc("del", &["asn", &g_asn, "rt", VPN_RD_A]).await?;
    a.wait_n_route(&withdrawn, base, 30).await?;
    has_vpn(false).await?;
    rtc("del", &["asn", &g_asn, "rt", EVPN_RT_EXPORT]).await?;
    gobgp_rib_until(w, "evpn", "dropped the Type-3", |r| !type3(r)).await?;

    log("the default membership route wants everything");
    let base = a.count_route(&advertised);
    rtc("add", &["default"]).await?;
    a.wait_n_route(&advertised, base, 30).await?;
    has_vpn(true).await?;
    gobgp_rib_until(w, "evpn", "showed router-a's Type-3", type3).await?;
    let base = a.count_route(&withdrawn);
    rtc("del", &["default"]).await?;
    a.wait_n_route(&withdrawn, base, 30).await?;
    has_vpn(false).await?;
    gobgp_rib_until(w, "evpn", "dropped the Type-3", |r| !type3(r)).await?;

    log("reverse: router-a originates its VRF and domain import RTs");
    let member = |asn: u32, rt: &str| format!("{asn}:{rt}/96");
    let held = |rt: &'static str| {
        let want = member(ASN_A, rt);
        move |r: &str| r.contains(&want)
    };
    gobgp_rib_until(w, "rtc", "showed the VRF import RT", held(RTC_IMPORT)).await?;
    gobgp_rib_until(
        w,
        "rtc",
        "showed the domain import RT",
        held(EVPN_RT_IMPORT),
    )
    .await?;
    log("changing the VRF import RT swaps the membership route");
    a.provision_flags(&rtc_flags(RTC_IMPORT_2)).await?;
    gobgp_rib_until(w, "rtc", "showed the new import RT", held(RTC_IMPORT_2)).await?;
    gobgp_rib_until(w, "rtc", "dropped the old import RT", |r| {
        !r.contains(&member(ASN_A, RTC_IMPORT))
    })
    .await?;
    a.provision_flags(&rtc_flags(RTC_IMPORT)).await?;
    gobgp_rib_until(w, "rtc", "showed the VRF import RT again", held(RTC_IMPORT)).await?;

    rtc_graceful_restart(w).await
}

/// `rtc`'s last step: GoBGP's graceful restart capability lists `rtc` and so
/// does router-a's; with GoBGP's membership `default`, router-a's `nos-bgpd`
/// is killed and must re-learn the membership, receive GoBGP's RTC
/// End-of-RIB and re-advertise the VPN route.
// ponytail: GoBGP does not send its unicast routes once RT-Constraint is
// negotiated, so `nos-ribd` holds no BGP route across the kill: router-a's
// restart is not deferred here, and "the deferral waits for the RTC
// End-of-RIB" is covered by a unit test only.
async fn rtc_graceful_restart(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let in_gobgp = format!("{VPN_RD_A}:{VPN_EXPORT_A}");
    let learned = pat("rtc-membership-learned", &[kv("peer", &IP_G.to_string())]);
    let eor = pat(
        "received-end-of-rib",
        &[kv("peer", &IP_G.to_string()), kv("family", "rt-constraint")],
    );
    let advertised = crate::events::RouteQ::keys(
        "vpn-route-advertised",
        [format!(
            "vpn route advertised peer={IP_G} family=vpnv4 rd={VPN_RD_A} prefix={VPN_EXPORT_A} "
        )],
    );
    let est = pat("bgp-session-established", &[]);
    gobgp_owned(
        w,
        strings(&["global", "rib", "-a", "rtc", "add", "default"]),
    )
    .await?;
    gobgp_vpn_until(w, "vpnv4", &in_gobgp, true).await?;
    // Both capabilities carry (1, 132): GoBGP lists `rtc` among router-a's
    // restartable families.
    let neighbor = gobgp(w, &["neighbor", IP_A.s()]).await?;
    let remote = neighbor
        .split("Remote:")
        .nth(1)
        .context("GoBGP shows no remote graceful restart capability")?;
    anyhow::ensure!(
        remote.contains("rtc"),
        "router-a's graceful restart capability lacks rtc: {neighbor}"
    );

    log("killing router-a's nos-bgpd: it re-learns the membership and GoBGP's End-of-RIB");
    let (kill, adv_n) = (a.events.cursor(), a.count_route(&advertised));
    w.dock.kill_process("router-a", "nos-bgpd").await?;
    a.wait_pat(kill, &est, 90).await?;
    a.wait_pat(kill, &learned, 60).await?;
    a.wait_pat(kill, &eor, 60).await?;
    a.wait_n_route(&advertised, adv_n, 60).await?;
    gobgp_vpn_until(w, "vpnv4", &in_gobgp, true).await?;
    Ok(())
}

/// RFC 4271 §5 / §6.3 (#1035): ExaBGP (router-g) -> router-a -> router-b.
/// An unrecognized optional transitive attribute is retained and re-advertised
/// with Partial set; the per-UPDATE 1024-byte cap drops the excess; an unknown
/// well-known attribute resets the session with 3/2.
pub async fn unknown_attribute(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![
        (A, Some(A.base_flags()), &[]),
        (B, Some(B.base_flags()), &[]),
    ])
    .await?;
    w.a()?
        .provision_flags(&strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-g",
            "--remote-as",
            &ASN_G.to_string(),
            "--peer",
            IP_G.s(),
        ]))
        .await?;
    ensure_exabgp(w).await?;
    let big = "00".repeat(600);
    let exabgp = |routes: &str| {
        format!(
            "neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
             local-as {ASN_G};\n    peer-as {ASN_A};\n    family {{ ipv4 unicast; }}\n    \
             static {{\n{routes}    }}\n}}\n"
        )
    };
    let good = exabgp(&format!(
        "        route {UNKNOWN_ATTR_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x99 0xc0 0x0102 ];\n        \
         route {UNKNOWN_CAP_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x9a 0xc0 0x{big} ] attribute [ 0x9b 0xc0 0x{big} ];\n"
    ));
    let (a, b) = (w.a()?, w.b()?);
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    let cap = crate::events::RouteQ::keys(
        "dropping-unrecognized-optional-transitive-attribute-over-the-per-route-cap",
        ["dropping unrecognized optional transitive attribute over the per-route cap attr_type=155 len=600 cap=1024".to_string()],
    );
    let cap_base = a.count_route(&cap);
    start_exabgp(w, &good).await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    let retained = |t: u8, flags: u8, len: usize| {
        pat(
            "retained-unrecognized-optional-transitive-attribute",
            &[
                kv("attr_type", &t.to_string()),
                kv("flags", &flags.to_string()),
                kv("len", &len.to_string()),
            ],
        )
    };

    log("router-a retains type 153 as received (0xc0), router-b sees Partial set (0xe0)");
    a.wait_pat(ca, &retained(153, 0xc0, 2), 60).await?;
    b.wait_pat(cb, &retained(153, 0xe0, 2), 60).await?;

    log("#1036: GET /v1/bgp/routes lists the attribute (router-a as received, router-b with Partial)");
    expect_unknown_attribute(a, UNKNOWN_ATTR_PREFIX, 0xc0).await?;
    expect_unknown_attribute(b, UNKNOWN_ATTR_PREFIX, 0xe0).await?;

    log("the 1024-byte cap: the second 600-byte attribute is dropped, the first kept");
    a.wait_n_route(&cap, cap_base, 30).await?;
    a.wait_pat(ca, &retained(154, 0xc0, 600), 60).await?;
    b.wait_pat(cb, &retained(154, 0xe0, 600), 60).await?;
    anyhow::ensure!(
        b.count_pat(cb, retained(155, 0xe0, 600)) + b.count_pat(cb, retained(155, 0xc0, 600)) == 0,
        "router-b received the over-cap attribute"
    );

    log("unknown well-known attribute: NOTIFICATION 3/2 carrying the attribute, then recovery");
    let sent = a.events.cursor();
    let bad = exabgp(&format!(
        "        route {UNKNOWN_WELL_KNOWN_PREFIX} next-hop {IP_G} as-path [ {ASN_G} ] \
         attribute [ 0x98 0x40 0x01 ];\n"
    ));
    start_exabgp(w, &bad).await?;
    let a = w.a()?;
    a.wait_ms(
        sent,
        "sent-notification",
        &[
            ("code".to_string(), "3".to_string()),
            ("subcode".to_string(), "2".to_string()),
            ("data_len".to_string(), "4".to_string()),
        ],
        60,
    )
    .await?;
    let recovered = w.a()?.events.cursor();
    start_exabgp(w, &good).await?;
    let a = w.a()?;
    a.wait_pat(
        recovered,
        pat("bgp-session-established", &[kv("peer", "")]),
        90,
    )
    .await?;
    Ok(())
}

/// The `tag` of `prefix`'s path from `peer` (`None`: the local path) in a
/// `GET /v1/bgp/routes` body; `None` when that path is not listed.
fn route_tag<'a>(
    routes: &'a serde_json::Value,
    prefix: &str,
    peer: Option<&str>,
) -> Option<&'a serde_json::Value> {
    let from = serde_json::json!(peer);
    routes
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|inst| inst["result"]["items"].as_array().into_iter().flatten())
        .find(|rt| rt["prefix"] == prefix && rt["peer"] == from)
        .map(|rt| &rt["tag"])
}

/// #1591: polls `GET /v1/bgp/routes` until `prefix`'s path from `peer` (`None`:
/// the local path) is listed with `tag` (`None` = JSON null: no tag).
pub(super) async fn expect_route_tag(
    r: &Router,
    prefix: &str,
    peer: Option<&str>,
    tag: Option<u32>,
) -> anyhow::Result<()> {
    let want = serde_json::json!(tag);
    crate::poll::until(
        30,
        &format!(
            "{}: GET /v1/bgp/routes never listed {prefix} from peer {peer:?} with tag {tag:?}",
            r.name()
        ),
        || async {
            let last = r
                .rest_expect(Method::GET, "/v1/bgp/routes", None, 200)
                .await?;
            let json: serde_json::Value = serde_json::from_str(&last)?;
            Ok((route_tag(&json, prefix, peer) == Some(&want)).then_some(()))
        },
    )
    .await
}

/// #1591: the policy route tag is local state. Both routers hold a tagged local
/// route (router-a 5, router-b 6) that the other one lists without any tag.
/// Router-b's import policy sets `this.bgp.tag`, `GET /v1/bgp/routes` shows it,
/// a changed tag follows in place without any session restart, and router-a's
/// own tag stays. Needs `established`; leaves what `redistribute` leaves.
pub async fn bgp_route_tag(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let in_place_pat = || {
        pat(
            "policy-changed-in-place",
            &[kv("peer", IP_A.s()), kv("kind", "\"import\"")],
        )
    };
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    let mut saved = None;
    b.edit(|config| {
        saved = Some(config.clone());
        Ok(())
    })
    .await?;
    let saved = saved.context("router-b's running config")?;

    let mut tagged = redistribute();
    tagged.extend(["--redistribute-tag", "5"]);
    let learned_base = b.count_route(&learned_pat());
    a.provision(&tagged).await?;
    b.wait_n_route(&learned_pat(), learned_base, 60).await?;
    b.provision(&[
        "--static-route",
        ROUTE_TAG_PREFIX_B,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
        "--redistribute-tag",
        "6",
    ])
    .await?;
    expect_route_tag(a, REDISTRIBUTE_PREFIX, None, Some(5)).await?;
    expect_route_tag(b, ROUTE_TAG_PREFIX_B, None, Some(6)).await?;
    // The route and its tag came in one commit, so every UPDATE for it left a
    // tagged route.
    log(format!(
        "router-a lists {ROUTE_TAG_PREFIX_B} from router-b without a tag"
    ));
    expect_route_tag(a, ROUTE_TAG_PREFIX_B, Some(IP_B.s()), None).await?;

    for tag in [7u32, 9] {
        // Router-b's policy change asks router-a for a refresh: router-a's limiter must be full.
        w.a()?.wait_refresh_burst(IP_B.s()).await?;
        let file = policy_file(
            "set-route-tag",
            &format!("set this.bgp.tag = {tag}\naccept\n"),
        )?;
        let applied = b.events.cursor();
        b.provision(&[
            "--policy-name",
            "set-route-tag",
            "--policy-source-file",
            &file,
            "--import-policy",
            "set-route-tag",
        ])
        .await?;
        b.wait_pat(applied, &in_place_pat(), 30).await?;
        log(format!(
            "router-b lists {REDISTRIBUTE_PREFIX} with tag {tag}"
        ));
        expect_route_tag(b, REDISTRIBUTE_PREFIX, Some(IP_A.s()), Some(tag)).await?;
        expect_route_tag(a, REDISTRIBUTE_PREFIX, None, Some(5)).await?;
    }
    // The tag 9 path only goes once router-a, which holds tag 5, sends the
    // route again (route refresh): a tag on the wire would show here.
    log("reverting router-b's import policy: no tag, and not router-a's 5");
    w.a()?.wait_refresh_burst(IP_B.s()).await?;
    let applied = b.events.cursor();
    b.provision::<&str>(&[]).await?;
    b.wait_pat(applied, &in_place_pat(), 30).await?;
    expect_route_tag(b, REDISTRIBUTE_PREFIX, Some(IP_A.s()), None).await?;

    log("restoring router-b's config and router-a's untagged redistribution");
    let withdrawn =
        crate::events::RouteQ::keys("loc-rib-route-withdrawn", [ROUTE_TAG_PREFIX_B.to_string()]);
    let removed = RoutePat {
        prefix: ROUTE_TAG_PREFIX_B,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let (withdrawn_n, removed_n) = (a.count_route(&withdrawn), a.events.cursor());
    b.edit(|config| {
        *config = saved;
        Ok(())
    })
    .await?;
    a.wait_n_route(&withdrawn, withdrawn_n, 60).await?;
    a.wait_route_pat(removed_n, &removed, 60).await?;
    // The tag change re-sends the route: waited for here, so that UPDATE does
    // not land in the next phase's quiet window.
    let learned_n = b.count_route(&learned_pat());
    a.provision(&redistribute()).await?;
    b.wait_n_route(&learned_pat(), learned_n, 60).await?;
    expect_route_tag(a, REDISTRIBUTE_PREFIX, None, None).await?;
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await
}

/// #1036: polls `GET /v1/bgp/routes` until `prefix` lists attribute type 153
/// with `flags` and the 2-byte value `0102` (hex `"0102"`).
async fn expect_unknown_attribute(r: &Router, prefix: &str, flags: u8) -> anyhow::Result<()> {
    let want = serde_json::json!([{"attr_type": 153, "flags": flags, "value": "0102"}]);
    crate::poll::until(
        30,
        &format!(
            "{}: GET /v1/bgp/routes never listed {prefix} with attribute 153 flags {flags:#x}",
            r.name()
        ),
        || async {
            let last = r
                .rest_expect(Method::GET, "/v1/bgp/routes", None, 200)
                .await?;
            let json: serde_json::Value = serde_json::from_str(&last)?;
            let hit = json.as_array().into_iter().flatten().any(|inst| {
                inst["result"]["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|rt| rt["prefix"] == prefix && rt["unknown_attributes"] == want)
            });
            Ok(hit.then_some(()))
        },
    )
    .await
}

/// Replaces router-g with an ExaBGP running `conf`.
async fn start_exabgp(w: &mut World, conf: &str) -> anyhow::Result<()> {
    w.dock.container_remove("router-g").await;
    w.dock
        .start_plain(
            "router-g",
            EXABGP_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/exabgp.conf"],
            ("/etc", "exabgp.conf", conf.as_bytes()),
        )
        .await
}

/// #623: IPv6 unicast over an IPv4 session needs no Extended Next Hop (RFC
/// 4798/8950 section 1): both ends negotiate it from MP (2,1) alone, GoBGP's
/// IPv6 route (IPv4-mapped next hop) is learned and not treated as a martian.
/// The kernel refuses `RTA_VIA` on an IPv6 route and an IPv4-mapped
/// `RTA_GATEWAY` is resolved by IPv6 neighbour discovery, which an Ethernet
/// peer never answers (a probe in this phase's history sniffed router-a's
/// unanswered NS for `::ffff:a.b.c.d`), so `nos-ribd` installs nothing and
/// warns once.
pub async fn bgp_v6_over_v4(w: &mut World) -> anyhow::Result<()> {
    let flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
    ]);
    w.start(A, Some(flags), &[]).await?;
    w.a()?
        .edit(|c| {
            for g in c
                .bgp_instances
                .iter_mut()
                .flat_map(|i| i.peer_groups.iter_mut())
            {
                g.address_families
                    .push(nos_proto::AddressFamily::Ipv6Unicast);
            }
            Ok(())
        })
        .await?;
    start_gobgp(w, &["ipv4-unicast", "ipv6-unicast"]).await?;
    let a = w.a()?;
    a.established().await?;
    // start-ok: `w.start(A, ..)` made router-a just now: one session, one such event.
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "address-families-negotiated",
            &[kv("peer", IP_G.s()), kv("families", "~\"ipv6\"")],
        ),
        60,
    )
    .await?;

    log("GoBGP announces an IPv6 prefix over the IPv4 session: learned, not installed (warn once)");
    gobgp(
        w,
        &["global", "rib", "add", "-a", "ipv6", V6_OVER_V4_PREFIX],
    )
    .await?;
    let v6_added = a.count_route(&crate::events::RouteQ::new(V6_OVER_V4_PREFIX, true));
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "loc-rib-best-path-updated",
            [format!("{V6_OVER_V4_PREFIX} ")],
        ),
        0,
        60,
    )
    .await?;
    // start-ok: one such prefix, announced above in this phase.
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "ipv6-route-over-ipv4-next-hop-not-installed",
            &[kv("prefix", V6_OVER_V4_PREFIX)],
        ),
        60,
    )
    .await?;
    a.assert_count_route(
        &crate::events::RouteQ::new(V6_OVER_V4_PREFIX, true),
        v6_added,
    )?;
    let (_, routes) = w
        .dock
        .exec("router-a", &["cat", "/proc/net/ipv6_route"])
        .await?;
    anyhow::ensure!(
        !routes.contains("20010db8021000000000000000000000"),
        "the kernel holds a route for {V6_OVER_V4_PREFIX}:\n{routes}"
    );

    log("withdrawing it needs no kernel removal");
    gobgp(
        w,
        &["global", "rib", "del", "-a", "ipv6", V6_OVER_V4_PREFIX],
    )
    .await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys("loc-rib-route-withdrawn", [V6_OVER_V4_PREFIX.to_string()]),
        0,
        60,
    )
    .await
}

/// The `macs[]` entry of a `show fdb` body for `mac`.
fn fdb_mac(fdb: &serde_json::Value, mac: &str) -> anyhow::Result<serde_json::Value> {
    fdb["macs"]
        .as_array()
        .and_then(|m| m.iter().find(|e| e["mac"] == mac))
        .cloned()
        .with_context(|| format!("show fdb has no {mac}: {fdb}"))
}

/// `evpn-qinvni` (#1569, RFC 7432 §6.3): one VNI carrying two inner VLANs, the
/// second under an Ethernet tag that differs from its VLAN id (`200:1200`).
/// Against GoBGP as the remote VTEP: a Type-2 per tag installs a bridge entry
/// in its own VLAN plus one shared VXLAN entry; a tag no inner VLAN maps to
/// is ignored; local MACs pinned per VLAN are originated with their tag.
/// Kernel read-back through the helper.
pub async fn evpn_qinvni(w: &mut World) -> anyhow::Result<()> {
    const OUTER: &str = "100";
    const TAG_100: &str = "100";
    const TAG_200: &str = "1200";
    const TAG_UNLINKED: &str = "300";
    evpn_speaker(w, &[]).await?;
    let a = w.a()?;
    let mut flags = evpn_flags();
    flags.extend(strings(&[
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        EVPN_RD,
        "--evpn-rt-import",
        EVPN_RT_IMPORT,
        "--evpn-rt-export",
        EVPN_RT_EXPORT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
        "--switching-profile",
        "sp-qinvni",
        "--switching-profile-member",
        &format!("{EVPN_DOMAIN}:{OUTER}"),
        "--inner-vlan",
        "100",
        "--inner-vlan",
        "200:1200",
    ]));
    let cur = a.events.cursor();
    a.provision_flags(&flags).await?;
    let vxlan = format!("vx{EVPN_VNI}");
    a.wait_ms(
        cur,
        "vxlan-device-ready",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("vni".to_string(), EVPN_VNI.to_string()),
            ("vxlan".to_string(), vxlan.clone()),
        ],
        90,
    )
    .await?;
    a.wait_pat(
        cur,
        pat(
            "vxlan-port-vlans-applied",
            &[kv("port", &vxlan), kv("vlans", "[100, 200]")],
        ),
        60,
    )
    .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let vlans = netns_a(w, &["bridge", "vlan", "show", "dev", &vxlan]).await?;
    if !(vlans.contains("100") && vlans.contains("200")) {
        bail!("{vxlan} is not a tagged member of both inner VLANs: {vlans}");
    }

    log("remote -> kernel: one Type-2 per tag, a Type-3 for the first");
    let rd_g = "65010:1";
    let vni = EVPN_VNI.to_string();
    let route = |verb: &'static str, kind: &'static str, mac: &'static str, tag: &'static str| {
        let mut v = strings(&["global", "rib", verb, "-a", "evpn", kind]);
        if kind == "macadv" {
            v.extend(strings(&[mac, EVPN_REMOTE_IP]));
        } else {
            v.push(IP_G.s().to_string());
        }
        v.extend(strings(&["etag", tag]));
        if kind == "macadv" {
            v.extend(strings(&["label", &vni]));
        }
        v.extend(strings(&["rd", rd_g]));
        if verb == "add" {
            v.extend(strings(&["rt", EVPN_RT_IMPORT, "encap", "vxlan"]));
            if kind == "multicast" {
                // The flood destination is the PMSI endpoint (#626).
                v.extend(strings(&["pmsi", "ingress-repl", &vni, IP_G.s()]));
            }
        }
        v
    };
    gobgp_owned(w, route("add", "multicast", "", TAG_100)).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "flood-entry-installed",
            [format!(
                "flood entry installed domain={EVPN_DOMAIN} vtep={IP_G}"
            )],
        ),
        0,
        60,
    )
    .await?;
    let on_vlan = |vlan: u16| {
        crate::events::RouteQ::keys(
            "remote-mac-installed",
            [format!(
                "domain={EVPN_DOMAIN} mac={EVPN_REMOTE_MAC} vtep={IP_G} vlan={vlan}"
            )],
        )
    };
    let vx_installed = crate::events::RouteQ::keys(
        "vxlan-mac-installed",
        [format!(
            "vxlan mac installed domain={EVPN_DOMAIN} mac={EVPN_REMOTE_MAC} vtep={IP_G}"
        )],
    );
    let vx_removed = crate::events::RouteQ::keys(
        "vxlan-mac-removed",
        [format!(
            "vxlan mac removed domain={EVPN_DOMAIN} mac={EVPN_REMOTE_MAC} vtep={IP_G}"
        )],
    );
    let unlinked = crate::events::RouteQ::keys(
        "remote-mac-installed",
        [format!("domain={EVPN_DOMAIN} mac={EVPN_EXTRA_MAC}")],
    );
    let unlinked_base = a.count_route(&unlinked);
    gobgp_owned(w, route("add", "macadv", EVPN_REMOTE_MAC, TAG_100)).await?;
    gobgp_owned(w, route("add", "macadv", EVPN_REMOTE_MAC, TAG_200)).await?;
    // A tag no inner VLAN is linked to names nothing here.
    gobgp_owned(w, route("add", "macadv", EVPN_EXTRA_MAC, TAG_UNLINKED)).await?;
    a.wait_n_route(&on_vlan(100), 0, 60).await?;
    a.wait_n_route(&on_vlan(200), 0, 60).await?;
    a.wait_n_route(&vx_installed, 0, 60).await?;
    // The unlinked MAC logs nothing: a MAC of a linked tag sent after it on the same session
    // is the barrier (`nos-fdbd` takes the pushes in order).
    gobgp_owned(w, route("add", "macadv", ESI_BARRIER_MAC, TAG_100)).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "remote-mac-installed",
            [format!(
                "domain={EVPN_DOMAIN} mac={ESI_BARRIER_MAC} vtep={IP_G} vlan=100"
            )],
        ),
        0,
        60,
    )
    .await?;
    a.assert_count_route(&unlinked, unlinked_base)?;

    log("kernel read-back: a bridge entry per VLAN, one VXLAN entry with the VTEP");
    let fdb = netns_a(w, &["bridge", "fdb", "show", "dev", &vxlan]).await?;
    let mine: Vec<&str> = fdb
        .lines()
        .filter(|l| l.starts_with(EVPN_REMOTE_MAC))
        .collect();
    for vlan in ["vlan 100", "vlan 200"] {
        if !mine.iter().any(|l| l.contains(vlan)) {
            bail!("no bridge entry for {EVPN_REMOTE_MAC} in {vlan}: {fdb}");
        }
    }
    if mine
        .iter()
        .filter(|l| l.contains(&format!("dst {IP_G}")))
        .map(|_| 1)
        .sum::<usize>()
        != 1
    {
        bail!("{EVPN_REMOTE_MAC} needs exactly one VXLAN entry via {IP_G}: {fdb}");
    }
    if fdb.contains(EVPN_EXTRA_MAC) {
        bail!("a MAC of an unlinked tag reached the kernel: {fdb}");
    }

    log("`show fdb` lists each VLAN's entry and the inner VLAN table");
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    let table: serde_json::Value = serde_json::from_str(&body)?;
    let mut shown: Vec<u64> = table["macs"]
        .as_array()
        .context("show fdb has no macs")?
        .iter()
        .filter(|m| m["mac"] == EVPN_REMOTE_MAC)
        .filter_map(|m| m["vlan"].as_u64())
        .collect();
    shown.sort_unstable();
    if shown != [100, 200] {
        bail!("show fdb lists {EVPN_REMOTE_MAC} in VLANs {shown:?}, not [100, 200]: {body}");
    }
    if table["inner_vlans"].as_array().map(Vec::len) != Some(2) {
        bail!("show fdb has no inner VLAN table: {body}");
    }

    log("a withdrawal removes the VLAN's entry; the VXLAN entry goes with the last one");
    let vx_removed_base = a.count_route(&vx_removed);
    let mac_removed = crate::events::RouteQ::keys(
        "remote-mac-removed",
        [format!(
            "domain={EVPN_DOMAIN} mac={EVPN_REMOTE_MAC} vtep={IP_G}"
        )],
    );
    let mac_removed_base = a.count_route(&mac_removed);
    gobgp_owned(w, route("del", "macadv", EVPN_REMOTE_MAC, TAG_200)).await?;
    a.assert_absent_after_q(&mac_removed, mac_removed_base, &vx_removed, vx_removed_base)
        .await?;
    gobgp_owned(w, route("del", "macadv", EVPN_REMOTE_MAC, TAG_100)).await?;
    a.wait_n_route(&vx_removed, vx_removed_base, 30).await?;

    log("local -> BGP: the same MAC pinned in each inner VLAN is one Type-2 per tag");
    let access = format!("eth0.{OUTER}");
    let pin_cur = a.events.cursor();
    for vlan in ["100", "200"] {
        netns_a(
            w,
            &[
                "bridge",
                "fdb",
                "add",
                EVPN_LOCAL_MAC,
                "dev",
                &access,
                "master",
                "static",
                "vlan",
                vlan,
            ],
        )
        .await?;
        a.wait_pat(
            pin_cur,
            pat(
                "local-mac-learned",
                &[
                    kv("domain", EVPN_DOMAIN),
                    kv("mac", EVPN_LOCAL_MAC),
                    kv("port", &access),
                    kv("vlan", vlan),
                ],
            ),
            60,
        )
        .await?;
    }
    for tag in [TAG_100, TAG_200] {
        gobgp_evpn_rib(
            w,
            &format!("showed {EVPN_LOCAL_MAC} with tag {tag}"),
            |rib| {
                rib.lines().any(|l| {
                    l.contains("macadv")
                        && l.contains(EVPN_LOCAL_MAC)
                        && l.contains(&format!("[etag:{tag}]"))
                })
            },
        )
        .await?;
        gobgp_evpn_rib(
            w,
            &format!("showed router-a's Type-3 for tag {tag}"),
            |rib| {
                rib.lines().any(|l| {
                    l.contains("multicast")
                        && l.contains(&format!("rd:{EVPN_RD}"))
                        && l.contains(&format!("[etag:{tag}]"))
                })
            },
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_tag_selects_exactly_one_path() {
        let routes = serde_json::json!([{"result": {"items": [
            {"prefix": "198.51.100.0/24", "peer": null, "tag": null},
            {"prefix": "198.51.100.0/24", "peer": "10.50.0.2", "tag": 7},
        ]}}]);
        let tag = |peer| route_tag(&routes, "198.51.100.0/24", peer);
        assert_eq!(tag(Some("10.50.0.2")), Some(&serde_json::json!(7)));
        assert_eq!(tag(None), Some(&serde_json::Value::Null));
        // A path that is not listed is not an untagged one.
        assert_eq!(tag(Some("10.50.0.3")), None);
    }

    /// `tc -s filter show` of the two query drops, as iproute2 6.1 and 6.15
    /// print them: the count follows its own filter, and a filter that is not
    /// there (or has no counter) is `None`.
    #[test]
    fn query_drops_reads_the_count_of_its_own_filter() {
        for proto in ["02", "0x02"] {
            let show = format!(
                "filter protocol ip pref 1 flower chain 0 handle 0x1 \n  eth_type ipv4\n  \
                 ip_proto {proto}\n\tnot_in_hw\n\taction order 1: gact action drop\n\t \
                 Sent 128 bytes 4 pkt (dropped 4, overlimits 0 requeues 0) \n\
                 filter protocol ipv6 pref 2 flower chain 0 handle 0x1 \n  eth_type ipv6\n  \
                 ip_proto icmpv6\n  icmp_type 130\n\tnot_in_hw\n\taction order 1: gact action drop\n\t \
                 Sent 64 bytes 2 pkt (dropped 2, overlimits 0 requeues 0) \n"
            );
            assert_eq!(query_drops(&show, QUERY_KEY_IGMP), Some(4), "{proto}");
            assert_eq!(query_drops(&show, QUERY_KEY_MLD), Some(2), "{proto}");
        }
        assert_eq!(query_drops("", QUERY_KEY_IGMP), None);
        assert_eq!(
            query_drops("pref 1 flower chain 0 handle 0x1\n", QUERY_KEY_IGMP),
            None
        );
        let mark = "filter protocol all pref 3 flower chain 0 handle 0x1\n  enc_src_ip 192.0.2.9\n";
        assert_eq!(query_drops(mark, QUERY_KEY_MLD), None);
    }
}
