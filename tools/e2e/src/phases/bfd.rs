//! BFD (RFC 5880/5881) phases.

use anyhow::Context as _;
use reqwest::Method;

use super::frr::frr_start;
use crate::consts::*;
use crate::events::RoutePat;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, A, B};
use crate::world::World;

/// `--static-route` flags: a BFD-guarded static route to `prefix` via `gateway`.
pub(super) fn bfd_route(prefix: &str, gateway: &str) -> Vec<String> {
    strings(&[
        "--static-route",
        prefix,
        "--static-gateway",
        gateway,
        "--bfd-static",
    ])
}

/// No `bfd-session-down` event while `r` receives `pkts` more Control packets from `peer`
/// (the session's own clock, #2035); `secs` is only the failure bound.
pub(super) async fn quiet_over_rx(
    r: &crate::router::Router,
    peer: &str,
    from: crate::events::Cursor,
    pkts: u64,
    secs: u64,
) -> anyhow::Result<()> {
    let base = session_json(r, peer).await?["rx_packets"]
        .as_u64()
        .unwrap_or(0);
    crate::poll::until(
        secs,
        &format!("{}: {pkts} bfd packets from {peer}", r.name()),
        || async {
            r.events.check()?;
            let now = session_json(r, peer).await?["rx_packets"]
                .as_u64()
                .unwrap_or(0);
            Ok((now >= base + pkts).then_some(()))
        },
    )
    .await?;
    let n = r.events.count_since(from, |e| {
        crate::events::milestone_matches(e, "bfd-session-down", &[])
    });
    anyhow::ensure!(
        n == 0,
        "{}: bfd session down during {pkts} packets",
        r.name()
    );
    Ok(())
}

/// `tc <args>` in router-a's network namespace (the runtime image has no iproute2).
pub(super) async fn tc(dock: &crate::docker::Dock, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = vec!["tc"];
    cmd.extend_from_slice(args);
    dock.in_netns(NETNS_HELPER_IMAGE, "router-a", &cmd).await
}

/// `tc <args>` in `router`'s network namespace.
async fn tc_in(dock: &crate::docker::Dock, router: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = vec!["tc"];
    cmd.extend_from_slice(args);
    dock.in_netns(NETNS_HELPER_IMAGE, router, &cmd).await
}

/// Polls the BGP summary on `r` until `peer`'s `bfd_state` is `state` (#1442).
async fn wait_peer_bfd(
    r: &crate::router::Router,
    peer: &str,
    state: &str,
    secs: u64,
) -> anyhow::Result<()> {
    super::bgp::wait_peer(r, peer, &format!("bfd_state {state}"), secs, |p| {
        p["bfd_state"] == state
    })
    .await
}

/// Polls `GET /v1/bfd/sessions?peer=<peer>` on `r` until its one session has
/// `state` (and `diag`, if given) — REST is a snapshot, not a log.
pub(super) async fn session_is(
    r: &crate::router::Router,
    peer: &str,
    state: &str,
    diag: Option<&str>,
    secs: u64,
) -> anyhow::Result<()> {
    r.wait_state(&format!("/v1/bfd/sessions?peer={peer}"), secs, |v| {
        v.as_array().and_then(|a| a.first()).is_some_and(|s| {
            s["state"] == state && diag.is_none_or(|d| s["diag"] == d) && s["key"]["peer"] == peer
        })
    })
    .await
    .map(drop)
}

/// Polls until the link-local session on `iface` (`key.interface`) has
/// `state`: two sessions can share one `fe80::` peer on different interfaces (#1603).
pub(super) async fn session_on_interface(
    r: &crate::router::Router,
    iface: &str,
    state: &str,
    secs: u64,
) -> anyhow::Result<()> {
    r.wait_state("/v1/bfd/sessions", secs, |v| {
        v.as_array().is_some_and(|a| {
            a.iter().any(|s| {
                s["key"]["interface"] == iface
                    && s["key"]["peer"]
                        .as_str()
                        .is_some_and(|p| p.starts_with("fe80::"))
                    && s["state"] == state
            })
        })
    })
    .await
    .map(drop)
}

/// The one session to `peer` as REST reports it (#1456).
pub(super) async fn session_json(
    r: &crate::router::Router,
    peer: &str,
) -> anyhow::Result<serde_json::Value> {
    let body = r
        .rest_expect(
            Method::GET,
            &format!("/v1/bfd/sessions?peer={peer}"),
            None,
            200,
        )
        .await?;
    let v: serde_json::Value = serde_json::from_str(&body)?;
    v.as_array()
        .and_then(|a| a.first())
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("{}: no bfd session to {peer}: {body}", r.name()))
}

/// Waits until `field` of the session to `peer` grew by `by` packets (the observation window of a
/// negative check: packets, not seconds).
pub(super) async fn wait_bfd_counter(
    r: &crate::router::Router,
    peer: &str,
    field: &str,
    by: u64,
) -> anyhow::Result<()> {
    let n0 = session_json(r, peer).await?[field].as_u64().unwrap_or(0);
    r.wait_state(&format!("/v1/bfd/sessions?peer={peer}"), 60, |v| {
        v.get(0).is_some_and(|s| s[field].as_u64() >= Some(n0 + by))
    })
    .await
    .map(drop)
}

/// The session to `peer` held through a whole detection time (#2035): waits until `field`
/// (`rx_packets` of the receiving router, `tx_packets` of a sender in Down state) grew by `by`
/// packets, then fails on a `bfd-session-down` for `peer` after `from`. Packet counts are the
/// observation window; nothing waits on a clock.
pub(super) async fn assert_bfd_held(
    r: &crate::router::Router,
    from: crate::events::Cursor,
    peer: &str,
    field: &str,
    by: u64,
) -> anyhow::Result<()> {
    wait_bfd_counter(r, peer, field, by).await?;
    r.assert_no_pat(from, pat("bfd-session-down", &[kv("peer", peer)]))
}

/// Puts every BFD profile of `r` in (or out of) `shutdown`: it sends AdminDown (#620).
pub async fn set_shutdown(r: &crate::router::Router, on: bool) -> anyhow::Result<()> {
    r.edit(|c| {
        c.bfd_profiles.iter_mut().for_each(|p| p.shutdown = on);
        Ok(())
    })
    .await?;
    Ok(())
}

/// #659: router-a retiring its session tells router-b AdminDown, so b logs
/// `neighbor-signaled-session-down` and never waits out its detection time.
async fn graceful_down(
    b: &crate::router::Router,
    trigger: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let signaled = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_A.to_string()),
            kv("diag", "neighbor-signaled-session-down"),
        ],
    );
    let expired = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_A.to_string()),
            kv("diag", "control-detection-time-expired"),
        ],
    );
    let (n_sig, n_exp) = (b.events.cursor(), b.events.cursor());
    trigger.await?;
    b.wait_pat(n_sig, &signaled, 5).await?;
    // Down already: an expiry needs an Up first.
    b.assert_no_pat(n_exp, &expired)
}

/// `bfd`, self-contained. Each router has a static route to a test prefix via
/// the other, guarded by `bfd-profile fast` (100 ms x 3): the route is
/// installed only once the session is Up. A `tc` filter in router-a's
/// namespace then drops UDP 3784 (the BFD port) on ingress: the session goes
/// Down by detection time and ribd withdraws the route; lifting it brings both
/// back. Finally a real FRR `bfdd` (`router-f`) reaches Up with router-a.
// start-ok: fresh lab: each session up, route add and socket event happens once per phase
pub async fn bfd(w: &mut World) -> anyhow::Result<()> {
    let mut fa = A.base_flags();
    fa.extend(bfd_route(BFD_PREFIX_B, IP_B.s()));
    let mut fb = B.base_flags();
    fb.extend(bfd_route(BFD_PREFIX_A, IP_A.s()));
    w.start_many(vec![(A, Some(fa), &[]), (B, Some(fb), &[])])
        .await?;
    let (a, b) = (w.a()?, w.b()?);

    let up_a = pat("bfd-session-up", &[kv("peer", &IP_B.to_string())]);
    let up_b = pat("bfd-session-up", &[kv("peer", &IP_A.to_string())]);
    let down_a = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_B.to_string()),
            kv("diag", "control-detection-time-expired"),
        ],
    );
    let added = RoutePat {
        prefix: BFD_PREFIX_B,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let removed = RoutePat {
        prefix: BFD_PREFIX_B,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };

    log("both ways: sessions Up, then the guarded routes are installed");
    a.wait_pat(crate::events::Cursor::START, &up_a, 60).await?;
    b.wait_pat(crate::events::Cursor::START, &up_b, 60).await?;
    a.wait_route_pat(crate::events::Cursor::START, &added, 60)
        .await?;

    log("GET /v1/bfd/sessions: Up; a bad ?peer= is 400");
    session_is(a, IP_B.s(), "Up", None, 5).await?;
    session_is(b, IP_A.s(), "Up", None, 5).await?;
    a.rest_expect(Method::GET, "/v1/bfd/sessions?peer=nope", None, 400)
        .await?;

    log("#1456: counters, uptime, remote timers and clients");
    let s1 = session_json(a, IP_B.s()).await?;
    anyhow::ensure!(s1["tx_packets"].as_u64() > Some(0), "tx_packets: {s1}");
    anyhow::ensure!(s1["rx_packets"].as_u64() > Some(0), "rx_packets: {s1}");
    anyhow::ensure!(s1["uptime_secs"].is_u64(), "uptime_secs: {s1}");
    anyhow::ensure!(
        s1["remote_detect_mult"] == 3,
        "profile fast has mult 3: {s1}"
    );
    anyhow::ensure!(
        s1["remote_min_rx_us"].is_u64() && s1["remote_desired_min_tx_us"].is_u64(),
        "remote timers: {s1}"
    );
    anyhow::ensure!(
        s1["clients"] == serde_json::json!(["static"]),
        "clients: {s1}"
    );
    anyhow::ensure!(s1["down_count"] == 0, "down_count: {s1}");
    wait_bfd_counter(a, IP_B.s(), "tx_packets", 1).await?;
    wait_bfd_counter(a, IP_B.s(), "rx_packets", 1).await?;
    let s2 = session_json(a, IP_B.s()).await?;
    anyhow::ensure!(
        s2["tx_packets"].as_u64() > s1["tx_packets"].as_u64()
            && s2["rx_packets"].as_u64() > s1["rx_packets"].as_u64(),
        "counters did not grow in 1 s: {s1} then {s2}"
    );

    log("reaching Up opens a Poll sequence (#694): it completes without a flap");
    let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
    quiet_over_rx(a, IP_B.s(), cur_a, 10, 60).await?;
    quiet_over_rx(b, IP_A.s(), cur_b, 10, 60).await?;

    log("dropping UDP 3784 on router-a: Down by detection time, route withdrawn");
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let (n_down, n_removed, n_up, n_added) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    tc(&w.dock, &["qdisc", "add", "dev", "eth0", "clsact"]).await?;
    let dropped = tc(
        &w.dock,
        &[
            "filter", "add", "dev", "eth0", "ingress", "protocol", "ip", "u32", "match", "ip",
            "protocol", "17", "0xff", "match", "ip", "dport", "3784", "0xffff", "action", "drop",
        ],
    )
    .await;
    let result = async {
        dropped?;
        a.wait_pat(n_down, &down_a, 10).await?;
        a.wait_route_pat(n_removed, &removed, 10).await?;
        session_is(a, IP_B.s(), "Down", Some("ControlDetectionTimeExpired"), 5).await?;
        let d = session_json(a, IP_B.s()).await?;
        anyhow::ensure!(d["uptime_secs"].is_null(), "uptime while Down: {d}");
        anyhow::ensure!(d["down_count"].as_u64() >= Some(1), "down_count: {d}");
        Ok(())
    }
    .await;
    // Lift it whatever happened, so a failure does not leave the lab broken.
    let lifted = tc(&w.dock, &["qdisc", "del", "dev", "eth0", "clsact"]).await;
    result?;
    lifted?;

    log("filter lifted: Up again and the route is re-added");
    a.wait_pat(n_up, &up_a, 30).await?;
    a.wait_route_pat(n_added, &added, 30).await?;
    // The diag is whatever last took the session down: it sticks while Up,
    // so Up is only asserted without one.
    session_is(a, IP_B.s(), "Up", None, 5).await?;
    let up_json = session_json(a, IP_B.s()).await?;
    anyhow::ensure!(
        up_json["uptime_secs"].is_u64(),
        "uptime after Up again: {up_json}"
    );

    // RFC 5882 §3.2: a static route has no liveness check of its own, so the
    // peer's AdminDown (#620) still takes it out, unlike BGP and OSPF.
    log(
        "#620: router-b's profile in shutdown: router-a logs the AdminDown and withdraws the route",
    );
    let (n_sig, n_removed, n_up, n_added) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    set_shutdown(b, true).await?;
    a.wait_pat(
        n_sig,
        pat(
            "bfd-session-down",
            &[
                kv("peer", &IP_B.to_string()),
                kv("diag", "neighbor-signaled-session-down"),
            ],
        ),
        10,
    )
    .await?;
    a.wait_route_pat(n_removed, &removed, 10).await?;
    let dj = session_json(a, IP_B.s()).await?;
    anyhow::ensure!(dj["remote_admin_down"] == true, "remote_admin_down: {dj}");
    set_shutdown(b, false).await?;
    a.wait_pat(n_up, &up_a, 30).await?;
    a.wait_route_pat(n_added, &added, 30).await?;
    let u = session_json(a, IP_B.s()).await?;
    anyhow::ensure!(u["remote_admin_down"] == false, "flag cleared: {u}");

    log("#659: router-a's last client leaves: router-b sees AdminDown, not a timeout");
    graceful_down(b, a.provision(&["--remove-static-route", BFD_PREFIX_B])).await?;
    let n_up_b = b.events.cursor();
    a.provision(&bfd_route(BFD_PREFIX_B, IP_B.s())).await?;
    b.wait_pat(n_up_b, &up_b, 30).await?;

    log("#659: nos-bfdd on router-a stops on SIGTERM: router-b sees AdminDown");
    let n_up_b2 = b.events.cursor();
    graceful_down(b, async {
        w.dock.signal_process("router-a", "nos-bfdd", "-TERM").await
    })
    .await?;
    // The watchdog restarts it and ribd registers the route's session again.
    b.wait_pat(n_up_b2, &up_b, 60).await?;

    // #660: the VRF device deleted and recreated (a new ifindex) leaves the
    // session's transmit and the table's receive sockets on the dead index.
    log("#660: router-a's VRF deleted and recreated: sockets rebuilt, the session returns");
    let (n_tx, n_rx, n_up_a) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    // `nos-ribd` and `nos-interfaced` put the VRF and the enslavement back.
    w.dock
        .ip(
            NETNS_HELPER_IMAGE,
            Some("router-a"),
            false,
            &["link", "del", BFD_VRF],
        )
        .await?;
    a.wait_ms(n_tx, "bfd-transmit-socket-recreated", &[], 30)
        .await?;
    a.wait_ms(
        n_rx,
        "bfd-receive-socket-recreated",
        &[("table".to_string(), String::new())],
        30,
    )
    .await?;
    a.wait_pat(n_up_a, &up_a, 30).await?;
    // RFC 5881 §4 (#1839): the rebuilt socket keeps the session's source port.
    let sport = |what: &str| -> anyhow::Result<String> {
        a.last_ms_field(
            &format!("bfd-transmit-socket-{what}"),
            &[kv("peer", &IP_B.to_string()), kv("dport", "3784")],
            "sport",
        )
        .ok_or_else(|| anyhow::anyhow!("no bfd-transmit-socket-{what} event for {IP_B}"))
    };
    for what in ["opened", "recreated"] {
        a.wait_ms(
            crate::events::Cursor::START,
            &format!("bfd-transmit-socket-{what}"),
            &[kv("peer", &IP_B.to_string())],
            30,
        )
        .await?;
    }
    let (before, after) = (sport("opened")?, sport("recreated")?);
    anyhow::ensure!(
        before == after,
        "source port changed across the rebuild: {before} -> {after}"
    );

    log("interop: FRR bfdd reaches Up with router-a");
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\nbfd\n peer {IP_A}\n  \
         detect-multiplier 3\n  receive-interval 100\n  transmit-interval 100\n  \
         no shutdown\n exit\nexit\n"
    );
    frr_start(w, "router-f", NET, IP_G.s(), &["bfdd"], "", &conf).await?;
    // FRR only answers sessions it has configured; router-a registers one
    // when a BFD static route points at FRR.
    w.a()?.provision(&bfd_route(BFD_PREFIX_F, IP_G.s())).await?;
    w.a()?
        .wait_pat(
            crate::events::Cursor::START,
            pat("bfd-session-up", &[kv("peer", &IP_G.to_string())]),
            60,
        )
        .await?;
    // FRR answers the Up-time Poll sequence (P=1) with F and stays Up.
    let n_down_g = w.a()?.events.cursor();
    // timer: bfd detect time 300ms (FRR answers the Poll sequence)
    assert_bfd_held(w.a()?, n_down_g, IP_G.s(), "rx_packets", 10).await?;
    super::frr::frr_until(w, "show bfd peers json", 60, |out| {
        out.contains("\"status\":\"up\"")
    })
    .await?;
    w.dock.container_remove("router-f").await;
    Ok(())
}

/// Drops UDP `port` on router-a's ingress and waits for both routers to close
/// their BGP session on the resulting BFD Down (Cease/10 wrapped in a Hard
/// Reset), then lifts the filter and waits for both to re-establish.
async fn drop_udp_and_recover(w: &World, port: &str) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let est = pat("bgp-session-established", &[]);
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let closing = pat(
        "bgp-bfd-session-down-closing",
        &[kv("peer", &IP_B.to_string())],
    );
    // Either side may lose the race: when the peer's Hard Reset arrives before
    // its own BFD Down reaches bgpd, the session is already closed and it logs
    // `received notification ... hard_reset_subcode=10` instead of sending (#1252).
    let sent = pat(
        "sent-cease-notification",
        &[
            kv("peer", &IP_B.to_string()),
            kv("subcode", "10"),
            kv("hard_reset", "true"),
        ],
    );
    let sent_alt = pat(
        "received-notification",
        &[
            kv("peer", &IP_B.to_string()),
            kv("hard_reset_subcode", "10"),
        ],
    );
    let closing_b = pat(
        "bgp-bfd-session-down-closing",
        &[kv("peer", &IP_A.to_string())],
    );
    let sent_b = pat(
        "sent-cease-notification",
        &[
            kv("peer", &IP_A.to_string()),
            kv("subcode", "10"),
            kv("hard_reset", "true"),
        ],
    );
    let sent_alt_b = pat(
        "received-notification",
        &[
            kv("peer", &IP_A.to_string()),
            kv("hard_reset_subcode", "10"),
        ],
    );
    let (n_closing, n_sent, n_closing_b, n_sent_b, est_a, est_b) = (
        a.events.cursor(),
        a.events.cursor(),
        b.events.cursor(),
        b.events.cursor(),
        a.events.cursor(),
        b.events.cursor(),
    );
    tc(&w.dock, &["qdisc", "add", "dev", "eth0", "clsact"]).await?;
    let dropped = tc(
        &w.dock,
        &[
            "filter", "add", "dev", "eth0", "ingress", "protocol", "ip", "u32", "match", "ip",
            "protocol", "17", "0xff", "match", "ip", "dport", port, "0xffff", "action", "drop",
        ],
    )
    .await;
    let result = async {
        dropped?;
        a.wait_pat(n_closing, &closing, 10).await?;
        a.wait_any_pat(n_sent, &[&sent, &sent_alt], 10).await?;
        b.wait_pat(n_closing_b, &closing_b, 10).await?;
        b.wait_any_pat(n_sent_b, &[&sent_b, &sent_alt_b], 10)
            .await?;
        wait_peer_bfd(a, IP_B.s(), "Down", 10).await?;
        wait_peer_bfd(b, IP_A.s(), "Down", 10).await
    }
    .await;
    let lifted = tc(&w.dock, &["qdisc", "del", "dev", "eth0", "clsact"]).await;
    result?;
    lifted?;

    a.wait_pat(est_a, &est, 60).await?;
    b.wait_pat(est_b, &est, 60).await?;
    Ok(())
}

/// `bgp-bfd`, on the base lab (run after `established`). Both peer-groups get
/// `bfd fast` (100 ms x 3) without resetting the session; dropping UDP 3784
/// on router-a's ingress takes the BFD session Down by detection time and
/// both routers close the BGP session at once (Cease/10 wrapped in a Hard
/// Reset, RFC 9384 + RFC 5882 §4.3.1: N is exchanged and both ends set the C
/// bit) while the 90 s hold time is nowhere near expiring; lifting the drop
/// re-establishes; `max-hops 2` turns both into multihop sessions (UDP 4784,
/// #287) with the same behaviour; removing `bfd` again resets nothing.
pub async fn bgp_bfd(w: &mut World) -> anyhow::Result<()> {
    // Fresh pair on the base config: an earlier BFD phase leaves `nos-ribd`
    // holding the single-hop session to the peer, so BGP's `max-hops 1`
    // would rejoin it silently and never log `bfd session registered` (#739).
    w.start_many(vec![(A, None, &[]), (B, None, &[])]).await?;
    let (a, b) = (w.a()?, w.b()?);
    let cease = pat("sent-cease-notification", &[]);

    a.established().await?;
    b.established().await?;
    for (r, peer) in [(a, IP_B), (b, IP_A)] {
        wait_peer_bfd(r, peer.s(), "None", 10).await?;
    }
    log("adding bfd to the peer-group must not reset the session");
    let (flaps_a, flaps_b) = (a.bgp_flaps().await?, b.bgp_flaps().await?);
    a.provision(&["--bfd-bgp"]).await?;
    b.provision(&["--bfd-bgp"]).await?;
    session_is(a, IP_B.s(), "Up", None, 30).await?;
    session_is(b, IP_A.s(), "Up", None, 30).await?;
    wait_peer_bfd(a, IP_B.s(), "Up", 30).await?;
    wait_peer_bfd(b, IP_A.s(), "Up", 30).await?;
    let sess = session_json(a, IP_B.s()).await?;
    anyhow::ensure!(
        sess["clients"]
            .as_array()
            .is_some_and(|l| l.iter().any(|x| x == "bgp")),
        "bgp is a client of the session: {sess}"
    );
    a.assert_no_flap(&flaps_a).await?;
    b.assert_no_flap(&flaps_b).await?;

    log("dropping UDP 3784 on router-a: BFD Down closes the BGP session within seconds");
    drop_udp_and_recover(w, "3784").await?;
    session_is(a, IP_B.s(), "Up", None, 30).await?;

    log("max-hops 2 makes both sessions multihop (RFC 5883, UDP 4784, TTL >= 254)");
    let registered = |peer: &str, hop: bool| {
        pat(
            "bfd-session-registered",
            &[kv("peer", peer), kv("multihop", &hop.to_string())],
        )
    };
    let (reg_a, reg_b) = (a.events.cursor(), b.events.cursor());
    a.provision(&["--max-hops", "2"]).await?;
    b.provision(&["--max-hops", "2"]).await?;
    a.wait_pat(reg_a, registered(IP_B.s(), true), 30).await?;
    b.wait_pat(reg_b, registered(IP_A.s(), true), 30).await?;
    a.established().await?;
    session_is(a, IP_B.s(), "Up", None, 30).await?;
    session_is(b, IP_A.s(), "Up", None, 30).await?;
    let path = format!("/v1/bfd/sessions?peer={IP_B}");
    let sessions = a.rest_expect(Method::GET, &path, None, 200).await?;
    let v: serde_json::Value = serde_json::from_str(&sessions)?;
    anyhow::ensure!(
        v[0]["key"]["multihop"] == true && v[0]["key"]["interface"].is_null(),
        "expected one multihop session without an interface: {sessions}"
    );
    log("dropping UDP 4784 on router-a: the multihop session closes BGP too");
    drop_udp_and_recover(w, "4784").await?;
    session_is(a, IP_B.s(), "Up", None, 30).await?;

    log("max-hops 1 again: back to single-hop sessions");
    let (reg_a, reg_b) = (a.events.cursor(), b.events.cursor());
    a.provision(&["--max-hops", "1"]).await?;
    b.provision(&["--max-hops", "1"]).await?;
    a.wait_pat(reg_a, registered(IP_B.s(), false), 30).await?;
    b.wait_pat(reg_b, registered(IP_A.s(), false), 30).await?;
    a.established().await?;
    session_is(a, IP_B.s(), "Up", None, 30).await?;

    // #620, RFC 5882 §3.2: the peer's AdminDown (a profile `shutdown`, or
    // `nos-bfdd` stopping) is not a path failure: keepalive/hold is BGP's own
    // liveness, so router-a's BGP session must stay up through both.
    log("#620: router-b's bfd profile in shutdown: router-a sees AdminDown, BGP stays up");
    let sig = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_B.to_string()),
            kv("diag", "neighbor-signaled-session-down"),
        ],
    );
    let (n_sig, cease_a, n_up, flaps) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.bgp_flaps().await?,
    );
    set_shutdown(b, true).await?;
    a.wait_pat(n_sig, &sig, 10).await?;
    let sess = session_json(a, IP_B.s()).await?;
    anyhow::ensure!(sess["remote_admin_down"] == true, "flag: {sess}");
    // nos-bgpd took the Down event: it closes, if at all, on that event.
    wait_peer_bfd(a, IP_B.s(), "Down", 10).await?;
    a.assert_no_pat(cease_a, &cease)?;
    a.assert_no_flap(&flaps).await?;
    set_shutdown(b, false).await?;
    a.wait_pat(
        n_up,
        pat("bfd-session-up", &[kv("peer", &IP_B.to_string())]),
        30,
    )
    .await?;
    wait_peer_bfd(a, IP_B.s(), "Up", 10).await?;
    a.assert_no_flap(&flaps).await?;

    log("#620: nos-bfdd stopping on router-b (AdminDown on SIGTERM): no BGP reset on router-a");
    let (n_sig, cease_a, n_up, flaps) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.bgp_flaps().await?,
    );
    w.dock
        .signal_process("router-b", "nos-bfdd", "-TERM")
        .await?;
    a.wait_pat(n_sig, &sig, 10).await?;
    a.wait_pat(
        n_up,
        pat("bfd-session-up", &[kv("peer", &IP_B.to_string())]),
        60,
    )
    .await?;
    // nos-bfdd sends the Down before the Up on one stream: Up in nos-bgpd
    // means it took the Down too.
    wait_peer_bfd(a, IP_B.s(), "Up", 10).await?;
    a.assert_no_pat(cease_a, &cease)?;
    a.assert_no_flap(&flaps).await?;

    // #659: router-a retires its session first and says AdminDown (router-b's
    // BGP ignores it since #620; its own hold timer stays the detector).
    log("removing bfd on router-a alone: router-b sees AdminDown, not a detection timeout");
    graceful_down(b, a.provision(&["--no-bfd-bgp"])).await?;
    b.provision(&["--no-bfd-bgp"]).await?;
    a.established().await?;
    b.established().await
}

/// `bfd-padded`, self-contained (RFC 9764, #293). Both routers run `bfd-profile
/// fast` (100 ms x 3) with `padded-pdu-size 1400`: Up, and REST shows
/// `tx_pdu_bytes` 1400. Lowering router-a's eth0 MTU to 1300 makes its padded
/// sends fail (`IP_PMTUDISC_DO` gives `EMSGSIZE`): it logs `bfd padded packet
/// exceeds the path mtu` once and router-b's session goes Down by detection
/// time; restoring the MTU brings it Up again. An FRR `bfdd` (`router-f`)
/// ignores the padding and reaches Up with router-a.
// start-ok: fresh lab: each session up, route add and socket event happens once per phase
pub async fn bfd_padded(w: &mut World) -> anyhow::Result<()> {
    let padded = strings(&["--bfd-padded-pdu-size", "1400"]);
    let mut fa = A.base_flags();
    fa.extend(bfd_route(BFD_PREFIX_B, IP_B.s()));
    fa.extend(padded.clone());
    let mut fb = B.base_flags();
    fb.extend(bfd_route(BFD_PREFIX_A, IP_A.s()));
    fb.extend(padded);
    w.start_many(vec![(A, Some(fa), &[]), (B, Some(fb), &[])])
        .await?;
    let (a, b) = (w.a()?, w.b()?);

    let up_a = pat("bfd-session-up", &[kv("peer", &IP_B.to_string())]);
    let up_b = pat("bfd-session-up", &[kv("peer", &IP_A.to_string())]);
    let down_b = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_A.to_string()),
            kv("diag", "control-detection-time-expired"),
        ],
    );
    let toobig = pat(
        "bfd-padded-packet-exceeds-the-path-mtu",
        &[kv("peer", &IP_B.to_string())],
    );

    log("both Up with 1400-byte packets; REST reports the padded size");
    a.wait_pat(crate::events::Cursor::START, &up_a, 60).await?;
    b.wait_pat(crate::events::Cursor::START, &up_b, 60).await?;
    let body = a
        .rest_expect(
            Method::GET,
            &format!("/v1/bfd/sessions?peer={IP_B}"),
            None,
            200,
        )
        .await?;
    anyhow::ensure!(
        body.contains("\"tx_pdu_bytes\":1400"),
        "expected tx_pdu_bytes 1400: {body}"
    );

    log("router-a eth0 mtu 1300: padded sends fail, router-b detects the loss");
    let (n_down, n_up, n_big) = (b.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&["--mtu", "1300"]).await?;
    let result = async {
        a.wait_pat(n_big, &toobig, 15).await?;
        b.wait_pat(n_down, &down_b, 15).await
    }
    .await;
    let restored = a.provision(&["--clear-mtu"]).await;
    result?;
    restored?;

    log("mtu restored: Up again");
    a.wait_pat(n_up, &up_a, 30).await?;
    session_is(a, IP_B.s(), "Up", None, 5).await?;

    log("interop: FRR bfdd ignores the padding and reaches Up with router-a");
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\nbfd\n peer {IP_A}\n  \
         detect-multiplier 3\n  receive-interval 100\n  transmit-interval 100\n  \
         no shutdown\n exit\nexit\n"
    );
    frr_start(w, "router-f", NET, IP_G.s(), &["bfdd"], "", &conf).await?;
    a.provision(&bfd_route(BFD_PREFIX_F, IP_G.s())).await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "bfd-session-up",
        &[("peer".to_string(), IP_G.to_string())],
        90,
    )
    .await?;
    session_is(a, IP_G.s(), "Up", None, 5).await?;
    w.dock.container_remove("router-f").await;
    Ok(())
}

/// Starts an FRR `bfdd` (`router-f`, `IP_G`) with a classical session to router-a.
async fn start_frr_bfd(w: &World) -> anyhow::Result<()> {
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\nbfd\n peer {IP_A}\n  \
         detect-multiplier 3\n  receive-interval 100\n  transmit-interval 100\n  \
         no shutdown\n exit\nexit\n"
    );
    frr_start(w, "router-f", NET, IP_G.s(), &["bfdd"], "", &conf).await
}

/// Polls `GET /v1/bfd/reflector` on `r` until `done` holds for it.
async fn reflector_is(
    r: &crate::router::Router,
    secs: u64,
    what: &str,
    done: impl Fn(&serde_json::Value) -> bool,
) -> anyhow::Result<serde_json::Value> {
    r.wait_state("/v1/bfd/reflector", secs, done)
        .await
        .with_context(|| format!("reflector never showed {what}"))
}

/// `bfd-sbfd`, self-contained (RFC 7880/7881, #294). Router-b runs an S-BFD
/// reflector for its own address as discriminator and nothing else;
/// router-a guards a static route via router-b with `bfd-profile sb` (mode
/// sbfd, 100 ms x 3, no remote discriminator: the peer's address). The
/// initiator comes Up from reflections alone (REST: kind `SbfdInitiator`,
/// remote discriminator `IP_B` as a number; router-b holds no session and its
/// `GET /v1/bfd/reflector` counts the replies) and the route is installed.
/// An FRR `bfdd` (`router-f`) keeps a classical session with router-a
/// throughout. Router-b then answers for 10.77.0.1 instead: router-a goes
/// Down by `control-detection-time-expired`, the route is withdrawn, the
/// reflector counts the probes as `unknown_discriminator` and the classical
/// session never blinks; naming 10.77.0.1 as `sbfd-remote-discriminator` on
/// router-a brings it Up and the route back. Last, authentication (RFC 7880
/// §11, #1534): router-a's `sb` profile gets a keyed-SHA1 key the reflector
/// lacks (A-bit probes counted `authenticated`, Down), the reflector gets it
/// (Up, REST shows `auth_method`, `replied` grows, no `auth_failed`), a
/// different secret on the reflector counts `auth_failed` and takes it Down
/// again, the matching one restores it.
// start-ok: fresh lab: each session up, route add and socket event happens once per phase
pub async fn bfd_sbfd(w: &mut World) -> anyhow::Result<()> {
    let mut fa = A.base_flags();
    fa.extend(strings(&[
        "--static-route",
        BFD_PREFIX_B,
        "--static-gateway",
        IP_B.s(),
        "--sbfd-static-route",
        BFD_PREFIX_B,
    ]));
    let mut fb = B.base_flags();
    fb.extend(strings(&["--sbfd-reflector", IP_B.s()]));
    w.start_many(vec![(A, Some(fa), &[]), (B, Some(fb), &[])])
        .await?;
    let (a, b) = (w.a()?, w.b()?);

    let up = pat("bfd-session-up", &[kv("peer", &IP_B.to_string())]);
    let down = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_B.to_string()),
            kv("diag", "control-detection-time-expired"),
        ],
    );
    let added = RoutePat {
        prefix: BFD_PREFIX_B,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let removed = RoutePat {
        prefix: BFD_PREFIX_B,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let frr_down = pat("bfd-session-down", &[kv("peer", &IP_G.to_string())]);

    log("the S-BFD initiator comes Up from reflections and guards the route");
    a.wait_pat(crate::events::Cursor::START, &up, 60).await?;
    a.wait_route_pat(crate::events::Cursor::START, &added, 60)
        .await?;
    let body = a
        .rest_expect(
            Method::GET,
            &format!("/v1/bfd/sessions?peer={IP_B}"),
            None,
            200,
        )
        .await?;
    // The initiator's discriminator is the reflector's IPv4 address, as a number.
    let disc = u32::from(IP_B.s().parse::<std::net::Ipv4Addr>()?);
    anyhow::ensure!(
        body.contains("\"kind\":\"SbfdInitiator\"")
            && body.contains(&format!("\"remote_discriminator\":{disc}")),
        "expected an S-BFD session probing {IP_B}: {body}"
    );
    session_is(a, IP_B.s(), "Up", None, 5).await?;

    log("the reflector keeps no session, only counters");
    let sessions = b
        .rest_expect(Method::GET, "/v1/bfd/sessions", None, 200)
        .await?;
    anyhow::ensure!(
        sessions.trim() == "[]",
        "reflector side holds no session: {sessions}"
    );
    let v = reflector_is(b, 10, "replies", |v| v["replied"].as_u64() > Some(0)).await?;
    anyhow::ensure!(
        v["discriminators"] == serde_json::json!([disc]),
        "reflector discriminators: {v}"
    );

    log("interop: a classical session with FRR bfdd on the same link");
    start_frr_bfd(w).await?;
    let (a, b) = (w.a()?, w.b()?);
    a.provision(&bfd_route(BFD_PREFIX_F, IP_G.s())).await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "bfd-session-up",
        &[("peer".to_string(), IP_G.to_string())],
        90,
    )
    .await?;

    log("router-b answers for another discriminator: Down, route withdrawn, counted");
    let (n_down, n_removed, n_up, n_added, n_frr) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    b.provision(&["--sbfd-reflector", "10.77.0.1"]).await?;
    a.wait_pat(n_down, &down, 10).await?;
    a.wait_route_pat(n_removed, &removed, 10).await?;
    session_is(a, IP_B.s(), "Down", Some("ControlDetectionTimeExpired"), 5).await?;
    reflector_is(b, 10, "unknown_discriminator drops", |v| {
        v["discarded"]["unknown_discriminator"].as_u64() > Some(0)
    })
    .await?;
    a.assert_no_pat(n_frr, &frr_down)?;

    log("naming that discriminator on router-a: Up again, route re-added");
    a.provision(&[
        "--sbfd-static-route",
        BFD_PREFIX_B,
        "--sbfd-remote-discriminator",
        "10.77.0.1",
    ])
    .await?;
    a.wait_pat(n_up, &up, 30).await?;
    a.wait_route_pat(n_added, &added, 30).await?;
    session_is(a, IP_B.s(), "Up", None, 5).await?;
    // timer: bfd detect time 300ms
    assert_bfd_held(a, n_frr, IP_G.s(), "rx_packets", 10).await?;

    log("S-BFD authentication (#1534): an initiator with a key and a reflector without");
    let (n_down, n_removed, n_up, n_added) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    let init = |secret: &str| {
        strings(&[
            "--sbfd-static-route",
            BFD_PREFIX_B,
            "--sbfd-remote-discriminator",
            "10.77.0.1",
            "--sbfd-auth",
            &format!("keyed-sha1:1:{secret}"),
        ])
    };
    a.provision(&init("secretA")).await?;
    a.wait_pat(n_down, &down, 10).await?;
    a.wait_route_pat(n_removed, &removed, 10).await?;
    reflector_is(b, 10, "A-bit probes without a key", |v| {
        v["discarded"]["authenticated"].as_u64() > Some(0)
    })
    .await?;

    log("the reflector gets the same key: Up again, signed in both directions");
    b.provision(&["--sbfd-reflector-auth", "keyed-sha1:1:secretA"])
        .await?;
    a.wait_pat(n_up, &up, 30).await?;
    a.wait_route_pat(n_added, &added, 30).await?;
    session_is(a, IP_B.s(), "Up", None, 5).await?;
    let sess_path = format!("/v1/bfd/sessions?peer={IP_B}");
    let body = a.rest_expect(Method::GET, &sess_path, None, 200).await?;
    let sess: serde_json::Value = serde_json::from_str(&body)?;
    // The first lines are cut at 200 chars: failing fields first, JSON last.
    anyhow::ensure!(
        sess[0]["auth_method"] == "KeyedSha1"
            && sess[0]["auth_key_id"] == 1
            && !body.contains("secretA"),
        "auth_method={} key_id={} -> expected keyed-sha1 key 1, no secret: {body}",
        sess[0]["auth_method"],
        sess[0]["auth_key_id"]
    );
    // `auth_failures` is cumulative: one unsigned reflection read right after
    // the key applied is counted (#1932). Require it to stop growing instead.
    let failures = sess[0]["auth_failures"].as_u64();
    let before = reflector_is(b, 10, "replies", |_| true).await?["replied"]
        .as_u64()
        .unwrap_or(0);
    let v = reflector_is(b, 10, "replies still growing", |v| {
        v["replied"].as_u64() > Some(before)
    })
    .await?;
    let body = a.rest_expect(Method::GET, &sess_path, None, 200).await?;
    let again = serde_json::from_str::<serde_json::Value>(&body)?[0]["auth_failures"].as_u64();
    anyhow::ensure!(
        failures.is_some() && failures == again,
        "auth_failures grew once keys matched: {failures:?} -> {again:?}: {body}"
    );
    anyhow::ensure!(
        v["discarded"]["auth_failed"] == 0,
        "no probe fails verification: {v}"
    );

    log("a different secret on the reflector: Down, route withdrawn, failures counted");
    let (n_down, n_removed, n_up, n_added) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    b.provision(&["--sbfd-reflector-auth", "keyed-sha1:1:secretB"])
        .await?;
    a.wait_pat(n_down, &down, 10).await?;
    a.wait_route_pat(n_removed, &removed, 10).await?;
    reflector_is(b, 10, "auth_failed drops", |v| {
        v["discarded"]["auth_failed"].as_u64() > Some(0)
    })
    .await?;

    log("restoring the matching key: Up again, route re-added");
    b.provision(&["--sbfd-reflector-auth", "keyed-sha1:1:secretA"])
        .await?;
    a.wait_pat(n_up, &up, 30).await?;
    a.wait_route_pat(n_added, &added, 30).await?;
    session_is(a, IP_B.s(), "Up", None, 5).await?;
    // timer: bfd detect time 300ms
    assert_bfd_held(a, n_frr, IP_G.s(), "rx_packets", 10).await?;
    w.dock.container_remove("router-f").await;
    Ok(())
}

/// `bfd-unsolicited`, self-contained (RFC 9468, #295). Router-a has no BFD
/// client at all, only `bfd-unsolicited fast` (100 ms x 3) on its eth0
/// subinterface; router-b guards a static route via router-a. Router-b's first
/// packet (Your Discriminator 0) makes router-a log `bfd unsolicited session
/// created`, both reach Up, the route is added and REST on router-a lists the
/// session as `Unsolicited`; a real FRR `bfdd` (`router-f`) as the active end
/// gets its own session. Dropping UDP 3784 on router-a (`tc`) takes it Down
/// and, after the aging time (`UNSOLICITED_AGE_SECS` here, 60 s in a release
/// build), `bfd unsolicited session aged out`; lifting
/// the filter lets router-b's next packet create a fresh one. Removing
/// `bfd-unsolicited` drops the session (`removed: no longer configured`) and
/// router-b's packets get no answer and create nothing.
// start-ok: fresh lab: each session up, route add and socket event happens once per phase
pub async fn bfd_unsolicited(w: &mut World) -> anyhow::Result<()> {
    /// Router-a's aging time, instead of the product's 60 s (#1755).
    const UNSOLICITED_AGE_SECS: u64 = 5;
    let age_arg = format!("--bfdd-arg=--unsolicited-age-secs={UNSOLICITED_AGE_SECS}");
    let mut fa = A.base_flags();
    fa.push("--bfd-unsolicited".to_string());
    let mut fb = B.base_flags();
    fb.extend(bfd_route(BFD_PREFIX_A, IP_A.s()));
    w.start_many(vec![(A, Some(fa), &[&age_arg]), (B, Some(fb), &[])])
        .await?;
    let (a, b) = (w.a()?, w.b()?);

    let created = |p: &str| pat("bfd-unsolicited-session-created", &[kv("peer", p)]);
    let up_a = |p: &str| pat("bfd-session-up", &[kv("peer", p)]);
    let up_b = pat("bfd-session-up", &[kv("peer", &IP_A.to_string())]);
    let added = RoutePat {
        prefix: BFD_PREFIX_A,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };

    log("router-b's packets create a passive session on router-a, route added on router-b");
    a.wait_pat(crate::events::Cursor::START, created(IP_B.s()), 60)
        .await?;
    a.wait_pat(crate::events::Cursor::START, up_a(IP_B.s()), 60)
        .await?;
    b.wait_pat(crate::events::Cursor::START, &up_b, 60).await?;
    b.wait_route_pat(crate::events::Cursor::START, &added, 60)
        .await?;
    session_is(a, IP_B.s(), "Up", None, 5).await?;
    let body = a
        .rest_expect(
            Method::GET,
            &format!("/v1/bfd/sessions?peer={IP_B}"),
            None,
            200,
        )
        .await?;
    anyhow::ensure!(
        body.contains("\"kind\":\"Unsolicited\""),
        "expected an unsolicited session: {body}"
    );

    log("interop: FRR bfdd as the active end");
    start_frr_bfd(w).await?;
    let (a, b) = (w.a()?, w.b()?);
    a.wait_pat(crate::events::Cursor::START, created(IP_G.s()), 60)
        .await?;
    a.wait_pat(crate::events::Cursor::START, up_a(IP_G.s()), 60)
        .await?;
    session_is(a, IP_G.s(), "Up", None, 5).await?;
    w.dock.container_remove("router-f").await;

    // RFC 9468 §2 (#1839): router-b stops hearing router-a and signals Down;
    // the passive router-a goes Down on the signal (not on its detection time)
    // and re-learns the peer from its next packet, so the session returns.
    log("UDP 3784 dropped on router-b: router-a is told Down, then recovers");
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let sig = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_B.to_string()),
            kv("diag", "neighbor-signaled-session-down"),
        ],
    );
    let (n_sig, n_up_a) = (a.events.cursor(), a.events.cursor());
    let in_b = |args: &'static [&'static str]| tc_in(&w.dock, "router-b", args);
    in_b(&["qdisc", "add", "dev", "eth0", "clsact"]).await?;
    let dropped_b = in_b(&[
        "filter", "add", "dev", "eth0", "ingress", "protocol", "ip", "u32", "match", "ip",
        "protocol", "17", "0xff", "match", "ip", "dport", "3784", "0xffff", "action", "drop",
    ])
    .await;
    let signalled = async {
        dropped_b?;
        a.wait_pat(n_sig, &sig, 30).await
    }
    .await;
    let lifted_b = in_b(&["qdisc", "del", "dev", "eth0", "clsact"]).await;
    signalled?;
    lifted_b?;
    a.wait_pat(n_up_a, up_a(IP_B.s()), 30).await?;
    session_is(a, IP_B.s(), "Up", None, 30).await?;

    log("UDP 3784 dropped on router-a: Down, then aged out after the aging time");
    let aged = pat(
        "bfd-unsolicited-session-aged-out",
        &[kv("peer", &IP_B.to_string())],
    );
    let (n_aged, n_created) = (a.events.cursor(), a.events.cursor());
    let n_up_b0 = b.events.cursor();
    tc(&w.dock, &["qdisc", "add", "dev", "eth0", "clsact"]).await?;
    let dropped = tc(
        &w.dock,
        &[
            "filter", "add", "dev", "eth0", "ingress", "protocol", "ip", "u32", "match", "ip",
            "protocol", "17", "0xff", "match", "ip", "dport", "3784", "0xffff", "action", "drop",
        ],
    )
    .await;
    let result = async {
        dropped?;
        // Below the release build's 60 s, so an ignored flag fails here.
        a.wait_pat(n_aged, &aged, 30).await
    }
    .await;
    let lifted = tc(&w.dock, &["qdisc", "del", "dev", "eth0", "clsact"]).await;
    result?;
    lifted?;

    log("filter lifted: router-b's next packet creates a fresh session");
    a.wait_pat(n_created, created(IP_B.s()), 30).await?;
    session_is(a, IP_B.s(), "Up", None, 30).await?;
    // router-b's re-Up is an expected transition: await it so the quiet
    // baseline below cannot precede it (#1255).
    b.wait_pat(n_up_b0, &up_b, 30).await?;

    log("bfd-unsolicited removed: session dropped, no answer, nothing created");
    let gone = pat(
        "bfd-unsolicited-session-removed-no-longer-configured",
        &[kv("peer", &IP_B.to_string())],
    );
    let (n_gone, n_created, n_up_b) = (a.events.cursor(), a.events.cursor(), b.events.cursor());
    a.provision(&["--no-bfd-unsolicited"]).await?;
    a.wait_pat(n_gone, &gone, 30).await?;
    // timer: bfd down-state tx interval 1s (router-b's next packet)
    wait_bfd_counter(b, IP_A.s(), "tx_packets", 3).await?;
    a.assert_no_ms(
        n_created,
        "bfd-unsolicited-session-created",
        &[kv("peer", IP_B.s())],
    )?;
    b.assert_no_pat(n_up_b, &up_b)?;
    let sessions = a
        .rest_expect(Method::GET, "/v1/bfd/sessions", None, 200)
        .await?;
    anyhow::ensure!(
        sessions.trim() == "[]",
        "router-a holds no session without bfd-unsolicited: {sessions}"
    );
    Ok(())
}

/// `tx_packets` of the one session of `r` to `peer`.
async fn tx_packets(r: &crate::router::Router, peer: &str) -> anyhow::Result<u64> {
    session_json(r, peer).await?["tx_packets"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("{}: no tx_packets", r.name()))
}

/// `bfd-demand`, self-contained (RFC 5880 §6.6, #1558). Both routers guard a
/// static route with `bfd-profile fast` (100 ms x 3); router-a also has
/// `demand`. Router-b honours the D bit, so it stops its periodic packets and
/// only answers router-a's Poll Sequences with Finals. Dropping UDP 3784 on
/// router-a (no Final reaches it) takes it Down by `control-detection-time-expired`.
// start-ok: fresh lab: each session up, route add and socket event happens once per phase
pub async fn bfd_demand(w: &mut World) -> anyhow::Result<()> {
    let mut fa = A.base_flags();
    fa.extend(bfd_route(BFD_PREFIX_B, IP_B.s()));
    fa.push("--bfd-demand".into());
    let mut fb = B.base_flags();
    fb.extend(bfd_route(BFD_PREFIX_A, IP_A.s()));
    w.start_many(vec![(A, Some(fa), &[]), (B, Some(fb), &[])])
        .await?;
    let (a, b) = (w.a()?, w.b()?);
    let active = pat("bfd-demand-active", &[kv("peer", &IP_B.to_string())]);
    let down = pat(
        "bfd-session-down",
        &[
            kv("peer", &IP_B.to_string()),
            kv("diag", "control-detection-time-expired"),
        ],
    );

    log("both Up; router-a asks for demand, router-b stops its periodic packets");
    a.wait_ms(
        crate::events::Cursor::START,
        "bfd-session-up",
        &[("peer".to_string(), IP_B.to_string())],
        90,
    )
    .await?;
    b.wait_ms(
        crate::events::Cursor::START,
        "bfd-session-up",
        &[("peer".to_string(), IP_A.to_string())],
        90,
    )
    .await?;
    a.wait_pat(crate::events::Cursor::START, &active, 60)
        .await?;
    b.wait_ms(
        crate::events::Cursor::START,
        "bfd-remote-demand",
        &[("peer".to_string(), IP_A.to_string())],
        90,
    )
    .await?;
    let sa = session_json(a, IP_B.s()).await?;
    let sb = session_json(b, IP_A.s()).await?;
    anyhow::ensure!(sa["demand"] == true, "a demand: {sa}");
    anyhow::ensure!(
        sb["remote_demand"] == true && sb["demand"] == false,
        "b: {sb}"
    );

    log("router-b only sends Finals: its counter is nearly flat (~35 async in 3 s)");
    let (cur_a, cur_b) = (a.events.cursor(), b.events.cursor());
    let before = tx_packets(b, IP_A.s()).await?;
    // The window is 30 packets of router-a (100 ms each), not a clock.
    wait_bfd_counter(a, IP_B.s(), "tx_packets", 30).await?;
    let grown = tx_packets(b, IP_A.s()).await? - before;
    anyhow::ensure!(grown <= 20, "router-b sent {grown} packets in 3 s");
    quiet_over_rx(a, IP_B.s(), cur_a, 3, 60).await?;
    anyhow::ensure!(
        b.events
            .count_since(cur_b, |e| crate::events::milestone_matches(
                e,
                "bfd-session-down",
                &[]
            ))
            == 0,
        "router-b: bfd session down"
    );

    log("dropping UDP 3784 on router-a: no Final, Down by the Poll Sequence alone");
    let (n_down, n_up, n_act) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    tc(&w.dock, &["qdisc", "add", "dev", "eth0", "clsact"]).await?;
    let dropped = tc(
        &w.dock,
        &[
            "filter", "add", "dev", "eth0", "ingress", "protocol", "ip", "u32", "match", "ip",
            "protocol", "17", "0xff", "match", "ip", "dport", "3784", "0xffff", "action", "drop",
        ],
    )
    .await;
    let result = async {
        dropped?;
        a.wait_pat(n_down, &down, 10).await
    }
    .await;
    let lifted = tc(&w.dock, &["qdisc", "del", "dev", "eth0", "clsact"]).await;
    result?;
    lifted?;
    log("filter lifted: Up again with demand");
    a.wait_ms(
        n_up,
        "bfd-session-up",
        &[("peer".to_string(), String::new())],
        30,
    )
    .await?;
    a.wait_pat(n_act, &active, 10).await?;

    log("demand removed: both resume, no flap");
    let n_end = a.events.cursor();
    let mut off = bfd_route(BFD_PREFIX_B, IP_B.s());
    off.push("--no-bfd-demand".into());
    a.provision(&off).await?;
    a.wait_ms(n_end, "bfd-demand-ended", &[], 10).await?;
    wait_bfd_counter(b, IP_A.s(), "tx_packets", 10)
        .await
        .context("router-b did not resume periodic packets")?;
    quiet_over_rx(a, IP_B.s(), n_end, 10, 60).await
}
