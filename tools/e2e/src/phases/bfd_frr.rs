//! BFD against FRR `bfdd` (`router-f`), group `interop` (#1846). FRR has no
//! RFC 5880 authentication, so `bfd-auth-frr` is a unit test in
//! `bfd/src/auth.rs` with fixed vectors, not a phase.

use reqwest::Method;
use serde_json::Value;

use super::bfd::{bfd_route, session_is};
use super::frr::{frr_start, frr_until, frr_vtysh_json};
use super::ospf_frr::eth1;
use crate::consts::*;
use crate::events::{kv1 as kv, pat, RoutePat};
use crate::router::{log, strings, Router, A};
use crate::world::World;

/// `bfdd`'s own config for one peer: 100 ms x 3.
fn bfd_peer_conf(peer: &str, extra_peer: &str) -> String {
    format!(
        "frr defaults traditional\nhostname router-f\n!\nbfd\n peer {peer}{extra_peer}\n  \
         detect-multiplier 3\n  receive-interval 100\n  transmit-interval 100\n  \
         no shutdown\n exit\nexit\n"
    )
}

/// The one session to `peer` from `GET /v1/bfd/sessions?peer=` once `pred` holds.
async fn wait_session(
    r: &Router,
    peer: &str,
    secs: u64,
    what: &str,
    pred: impl Fn(&Value) -> bool,
) -> anyhow::Result<Value> {
    let path = format!("/v1/bfd/sessions?peer={peer}");
    crate::poll::until(
        secs,
        &format!("{}: bfd session to {peer}: {what} never held", r.name()),
        || async {
            let v: Value =
                serde_json::from_str(&r.rest_expect(Method::GET, &path, None, 200).await?)?;
            Ok(v.as_array()
                .and_then(|a| a.first())
                .filter(|s| pred(s))
                .cloned())
        },
    )
    .await
}

/// FRR's `show bfd peers json`: the (first) peer entry.
async fn frr_peer(w: &World) -> anyhow::Result<Value> {
    let v = frr_vtysh_json(w, "show bfd peers json").await?;
    v.as_array()
        .and_then(|a| a.first())
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("FRR lists no BFD peer: {v}"))
}

async fn frr_set_intervals(w: &World, peer: &str, ms: u32) -> anyhow::Result<()> {
    let (code, out) = w
        .dock
        .exec(
            "router-f",
            &[
                "vtysh",
                "-c",
                "configure terminal",
                "-c",
                "bfd",
                "-c",
                &format!("peer {peer}"),
                "-c",
                &format!("transmit-interval {ms}"),
                "-c",
                &format!("receive-interval {ms}"),
            ],
        )
        .await?;
    anyhow::ensure!(code == 0, "FRR interval change failed: {out}");
    Ok(())
}

/// RFC 5880 6.8.3 Poll Sequences against FRR, both ways: the session stays Up
/// (no `down`, FRR keeps the same ids, `down_count` 0) while NOS raises and
/// lowers its intervals and while FRR does.
pub async fn bfd_timers_frr(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    frr_start(
        w,
        "router-f",
        NET,
        IP_G.s(),
        &["bfdd"],
        "",
        &bfd_peer_conf(IP_A.s(), ""),
    )
    .await?;
    let a = w.a()?;
    let route = |ms: &str| {
        let mut f = bfd_route(BFD_PREFIX_F, IP_G.s());
        f.extend(strings(&["--bfd-interval-ms", ms]));
        f
    };
    a.provision(&route("100")).await?;
    session_is(a, IP_G.s(), "Up", None, 60).await?;
    let p0 = frr_peer(w).await?;
    let d0 = a.events.cursor();

    log("router-a raises its intervals to 1s: a Poll Sequence, FRR answers Final");
    a.provision(&route("1000")).await?;
    wait_session(a, IP_G.s(), 30, "tx 1s", |s| {
        s["tx_interval_us"] == 1_000_000 && s["state"] == "Up"
    })
    .await?;
    log("and lowers them again (applied only after the Final)");
    a.provision(&route("100")).await?;
    wait_session(a, IP_G.s(), 30, "tx 100ms", |s| {
        s["tx_interval_us"] == 100_000 && s["state"] == "Up"
    })
    .await?;

    log("FRR raises its intervals to 1s: router-a follows the peer's values");
    frr_set_intervals(w, IP_A.s(), 1000).await?;
    wait_session(a, IP_G.s(), 30, "remote 1s", |s| {
        s["remote_desired_min_tx_us"] == 1_000_000
            && s["remote_min_rx_us"] == 1_000_000
            && s["detection_time_us"] == 3_000_000
            && s["state"] == "Up"
    })
    .await?;
    frr_set_intervals(w, IP_A.s(), 100).await?;
    wait_session(a, IP_G.s(), 30, "remote 100ms", |s| {
        s["remote_desired_min_tx_us"] == 100_000
            && s["remote_min_rx_us"] == 100_000
            && s["detection_time_us"] == 300_000
            && s["state"] == "Up"
    })
    .await?;

    // Marker: the last change landed. No Down on the way, same session on FRR.
    a.assert_no_pat(
        d0,
        pat("bfd-session-down", &[kv("peer", &IP_G.to_string())]),
    )?;
    let s = wait_session(a, IP_G.s(), 5, "down_count 0", |s| s["down_count"] == 0).await?;
    let p1 = frr_peer(w).await?;
    anyhow::ensure!(
        p1["status"] == "up" && p1["id"] == p0["id"] && p1["remote-id"] == p0["remote-id"],
        "FRR's session changed: {p0} -> {p1} (router-a: {s})"
    );
    w.dock.container_remove("router-f").await;
    Ok(())
}

/// RFC 5883 multihop against FRR over one router hop (`router-h`, the FRR
/// image as a plain forwarder): the packets arrive with TTL 254, the
/// documented default `minimum-ttl`; 255 makes router-a drop them.
pub async fn bfd_multihop_frr(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    for (net, subnet) in [(NET_BFD_X, BFD_X_SUBNET), (NET_BFD_Y, BFD_Y_SUBNET)] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[subnet.s()], false).await?;
        }
    }
    w.dock
        .network_connect_ip(NET_BFD_X, "router-a", BFD_X_IP_A.s())
        .await?;
    // The forwarder: no daemon, two NICs, kernel forwarding.
    frr_start(
        w,
        "router-h",
        NET_BFD_X,
        BFD_X_IP_H.s(),
        &[],
        "",
        "frr defaults traditional\nhostname router-h\n",
    )
    .await?;
    w.dock
        .network_connect_ip(NET_BFD_Y, "router-h", BFD_Y_IP_H.s())
        .await?;
    let conf = format!(
        "{}!\nip route {BFD_X_SUBNET} {BFD_Y_IP_H}\n",
        bfd_peer_conf(
            BFD_X_IP_A.s(),
            &format!(" multihop local-address {BFD_Y_IP_F}")
        )
    );
    frr_start(
        w,
        "router-f",
        NET_BFD_Y,
        BFD_Y_IP_F.s(),
        &["bfdd"],
        "",
        &conf,
    )
    .await?;
    let a = w.a()?;
    a.provision_flags(&eth1(&format!("{BFD_X_IP_A}/24"), None, vec![]))
        .await?;
    // Y is reached through the forwarder; the BFD route's gateway is off-link.
    a.provision(&strings(&[
        "--static-route",
        BFD_Y_SUBNET.s(),
        "--static-gateway",
        BFD_X_IP_H.s(),
    ]))
    .await?;
    a.provision(&bfd_route(BFD_PREFIX_F, BFD_Y_IP_F.s()))
        .await?;
    let f = BFD_Y_IP_F.s();
    let s = wait_session(a, f, 60, "Up multihop", |s| {
        s["state"] == "Up" && s["key"]["multihop"] == true && s["key"]["interface"].is_null()
    })
    .await?;
    log(format!("router-a: multihop session up: {s}"));
    frr_until(w, "show bfd peers json", 30, |o| {
        o.replace([' ', '\n'], "").contains("\"multihop\":true")
            && o.replace([' ', '\n'], "").contains("\"status\":\"up\"")
    })
    .await?;

    // The packets arrive at TTL 254 (one hop): unset accepted any TTL above.
    let set = |min: Option<u8>, hops: Option<u8>| {
        move |c: &mut nos_proto::Config| {
            c.bfd_profiles.iter_mut().for_each(|p| {
                p.minimum_ttl = min;
                p.max_hops = hops;
            });
            Ok(())
        }
    };
    log("max-hops 2 (floor 254): still Up");
    a.edit(set(None, Some(2))).await?;
    session_is(a, f, "Up", None, 30).await?;
    log("max-hops 1 (floor 255): the TTL-254 packets are dropped, detection expires");
    a.edit(set(None, Some(1))).await?;
    session_is(a, f, "Down", Some("ControlDetectionTimeExpired"), 30).await?;
    log("max-hops 2 with an explicit minimum-ttl 255: the explicit floor wins, still Down");
    let (applied, tx0) = (
        a.events.cursor(),
        wait_session(a, f, 5, "a session", |_| true).await?["tx_packets"]
            .as_u64()
            .unwrap_or(0),
    );
    a.edit(set(Some(255), Some(2))).await?;
    a.events
        .next(applied, "bfd-profile-applied", 30, |e| {
            crate::events::milestone_matches(e, "bfd-profile-applied", &[kv("peer", f)])
        })
        .await?;
    // Protocol clock: four more Control packets sent (1 s apart while Down) and still Down.
    wait_session(a, f, 30, "four more Control packets", |s| {
        s["tx_packets"].as_u64().unwrap_or(0) >= tx0 + 4
    })
    .await?;
    session_is(a, f, "Down", Some("ControlDetectionTimeExpired"), 10).await?;
    log("both unset: any TTL, Up again");
    a.edit(set(None, None)).await?;
    session_is(a, f, "Up", None, 60).await?;
    w.dock.container_remove("router-f").await;
    w.dock.container_remove("router-h").await;
    w.dock.network_disconnect(NET_BFD_X, "router-a").await;
    Ok(())
}

async fn frr_peer_cmd(w: &World, cmd: &str) -> anyhow::Result<(i64, String)> {
    let peer = format!("peer {IP_A}");
    w.dock
        .exec(
            "router-f",
            &[
                "vtysh",
                "-c",
                "configure terminal",
                "-c",
                "bfd",
                "-c",
                &peer,
                "-c",
                cmd,
            ],
        )
        .await
}

/// RFC 5880 6.8.16 / RFC 5882 3.2 against FRR: FRR's `shutdown` (AdminDown)
/// withdraws the BFD-guarded static route but leaves the BGP session to FRR
/// (BFD enabled on the peer) Established (#620); `no shutdown` restores it.
pub async fn bfd_admindown_frr(w: &mut World) -> anyhow::Result<()> {
    let mut seed = strings(&[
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
        "--bfd-bgp",
    ]);
    seed.extend(bfd_route(BFD_PREFIX_F, IP_G.s()));
    w.start(A, Some(seed), &[]).await?;
    let conf = format!(
        "{}!\nrouter bgp {ASN_G}\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
         neighbor {IP_A} remote-as {ASN_A}\n neighbor {IP_A} bfd\nexit\n",
        bfd_peer_conf(IP_A.s(), "")
    );
    frr_start(w, "router-f", NET, IP_G.s(), &["bfdd", "bgpd"], "", &conf).await?;
    let a = w.a()?;
    let added = RoutePat {
        prefix: BFD_PREFIX_F,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let removed = RoutePat {
        prefix: BFD_PREFIX_F,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    a.established().await?;
    session_is(a, IP_G.s(), "Up", None, 60).await?;
    // start-ok: the guarded route is added once in a fresh lab
    a.wait_route_pat(crate::events::Cursor::START, &added, 60)
        .await?;

    let (rm0, add0, cease0, est0) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.count_established(),
    );
    log("FRR: peer shutdown (AdminDown)");
    frr_peer_cmd(w, "shutdown").await?;
    let s = wait_session(a, IP_G.s(), 30, "Down by AdminDown", |s| {
        s["state"] == "Down" && s["remote_admin_down"] == true
    })
    .await?;
    log(format!("router-a: {s}"));
    a.wait_route_pat(rm0, &removed, 30).await?;
    a.assert_no_ms(cease0, "sent-cease-notification", &[])?;
    anyhow::ensure!(
        a.count_established() == est0,
        "a BGP session was re-established"
    );
    a.established().await?;

    log("FRR: no shutdown: Up again, the route is back");
    frr_peer_cmd(w, "no shutdown").await?;
    session_is(a, IP_G.s(), "Up", None, 60).await?;
    a.wait_route_pat(add0, &added, 30).await?;
    w.dock.container_remove("router-f").await;
    Ok(())
}
