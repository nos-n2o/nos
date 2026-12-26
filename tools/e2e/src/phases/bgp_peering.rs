//! Peering without a configured neighbour address and the eBGP AS-path knobs
//! (#1740, #1741, #1742): `peer-group-as-knobs`, `bgp-listen-range`,
//! `bgp-unnumbered`.

use anyhow::bail;
use reqwest::Method;
use serde_json::Value;

use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, Router, A, B};
use crate::world::World;

/// A `nos-provision` flag list for router-a with `peer` as its `--peer`.
fn a_flags(peer: &str, extra: &[&str]) -> Vec<String> {
    let mut f = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_B.to_string(),
        "--peer",
        peer,
    ]);
    f.extend(strings(extra));
    f
}

/// Every object in `v` (any depth) for which `pred` holds.
fn objects<'a>(v: &'a Value, pred: &dyn Fn(&Value) -> bool, out: &mut Vec<&'a Value>) {
    match v {
        Value::Object(m) => {
            if pred(v) {
                out.push(v);
            }
            m.values().for_each(|x| objects(x, pred, out));
        }
        Value::Array(a) => a.iter().for_each(|x| objects(x, pred, out)),
        _ => {}
    }
}

/// The `/v1/bgp/summary` peers for which `pred` holds.
fn peers<'a>(v: &'a Value, pred: &dyn Fn(&Value) -> bool) -> Vec<&'a Value> {
    let mut out = Vec::new();
    objects(
        v,
        &|o| o.get("remote_address").is_some() && pred(o),
        &mut out,
    );
    out
}

fn established(p: &Value) -> bool {
    p["state"] == "Established"
}

/// Waits until `r`'s summary has a peer matching `pred`.
async fn wait_peer(r: &Router, what: &str, pred: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
    log(format!("{}: waiting for a peer: {what}", r.name()));
    r.wait_state("/v1/bgp/summary", 60, |v| !peers(v, &pred).is_empty())
        .await
}

/// Waits until no peer of `r`'s summary matches `pred`.
async fn wait_no_peer(
    r: &Router,
    what: &str,
    secs: u64,
    pred: impl Fn(&Value) -> bool,
) -> anyhow::Result<()> {
    log(format!("{}: waiting for no peer: {what}", r.name()));
    r.wait_state("/v1/bgp/summary", secs, |v| peers(v, &pred).is_empty())
        .await
        .map(drop)
}

/// #1741 dynamic neighbours: router-a has no static peer for router-b, only a
/// `listen-range` holding its address (and an unreachable static peer, as
/// `nos-provision` always writes one). router-b dials in and becomes a
/// dynamic peer (REST `dynamic`, `listen_range`); `clear` deletes the slot and
/// the reconnect makes a new one; a range that no longer holds router-b
/// ends the session and refuses the reconnect; `listen-idle` deletes the slot
/// of a peer that stays down; an MD5 key on the range (a prefix key on the
/// listener) carries the next session.
pub async fn bgp_listen_range(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    let (a, b) = (w.a()?, w.b()?);
    let range = LISTEN_RANGE.s();
    let narrow = LISTEN_RANGE_NARROW.s();
    let ip_b = IP_B.s();
    let dynamic_b = move |p: &Value| {
        p["remote_address"] == ip_b && p["dynamic"] == true && p["listen_range"] == range
    };
    let created = pat(
        "bgp-dynamic-peer-created",
        &[kv("peer", ip_b), kv("range", range)],
    );
    let base = |extra: &[&str]| a_flags(DUMMY_PEER.s(), extra);

    log("router-a: the static peer for router-b goes, a listen-range covers it");
    let created_0 = a.events.cursor();
    a.provision_flags(&base(&[
        "--remove-peer",
        IP_B.s(),
        "--listen-range",
        range,
        "--listen-range-peer-group",
        "pg1",
        "--listen-limit",
        "10",
        "--listen-idle",
        "5",
    ]))
    .await?;
    wait_peer(a, "router-b dynamic and established", |p| {
        dynamic_b(p) && established(p)
    })
    .await?;
    a.wait_pat(created_0, &created, 30).await?;

    log("clear: Cease, slot deleted, router-b's reconnect makes a new one");
    let created_1 = a.events.cursor();
    a.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{IP_B}/clear"),
        None,
        200,
    )
    .await?;
    a.wait_ms(
        created_1,
        "bgp-dynamic-peer-stopped",
        &[
            ("peer".to_string(), IP_B.to_string()),
            ("subcode".to_string(), "AdministrativeReset".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_pat(created_1, &created, 60).await?;
    wait_peer(a, "router-b dynamic again", |p| {
        dynamic_b(p) && established(p)
    })
    .await?;

    log("a range that no longer holds router-b: Cease, then its reconnect is refused");
    let outside = pat("bgp-listen-range-connection-rejected", &[kv("peer", ip_b)]);
    let outside_0 = a.events.cursor();
    a.provision_flags(&base(&[
        "--remove-listen-range",
        range,
        "--listen-range",
        narrow,
        "--listen-range-peer-group",
        "pg1",
    ]))
    .await?;
    a.wait_ms(
        outside_0,
        "bgp-dynamic-peer-stopped",
        &[
            ("peer".to_string(), IP_B.to_string()),
            ("subcode".to_string(), "PeerDeconfigured".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_pat(outside_0, &outside, 60).await?;
    wait_no_peer(a, "router-b gone", 10, |p| p["remote_address"] == IP_B.s()).await?;

    log("the range back: router-b is a dynamic peer again");
    let created_2 = a.events.cursor();
    a.provision_flags(&base(&[
        "--remove-listen-range",
        narrow,
        "--listen-range",
        range,
        "--listen-range-peer-group",
        "pg1",
    ]))
    .await?;
    a.wait_pat(created_2, &created, 60).await?;
    wait_peer(a, "router-b dynamic again", |p| {
        dynamic_b(p) && established(p)
    })
    .await?;

    log("router-b shuts its peer: after listen-idle (5 s) router-a deletes the slot");
    let c_idle = a.events.cursor();
    b.provision(&["--shutdown-peer", ""]).await?;
    a.wait_ms(
        c_idle,
        "bgp-dynamic-peer-deleted-after-listen-idle",
        &[("peer".to_string(), IP_B.to_string())],
        90,
    )
    .await?;
    wait_no_peer(a, "router-b slot deleted", 10, |p| {
        p["remote_address"] == IP_B.s()
    })
    .await?;

    log("MD5 on the range (a prefix key on the listener) and on router-b");
    let created_3 = a.events.cursor();
    a.provision_flags(&base(&["--md5-password", "e2e-range-md5"]))
        .await?;
    b.provision(&["--unshutdown-peer", "--md5-password", "e2e-range-md5"])
        .await?;
    a.wait_pat(created_3, &created, 60).await?;
    wait_peer(a, "router-b dynamic over MD5", |p| {
        dynamic_b(p) && established(p)
    })
    .await
    .map(drop)
}

/// #1742 unnumbered peers on the `eth1` veth: each router has an `ra-profile`
/// on `eth1`, an `interface-peer eth1` in a `remote-as external` group and no
/// static peer. Each learns the other's link-local address from `nos-radvd`
/// and peers over it (REST: `interface` `eth1`, an RA age); router-b's IPv4
/// route reaches router-a's `nos-ribd` via router-b's link-local address
/// (RFC 8950). `eth1` carries a ULA /64 only because `nos-provision` puts an
/// address on every interface it joins to the table; BGP never uses it.
/// Admin-down of router-a's `eth1` removes the peer at once (no hold-timer
/// wait); admin-up brings it back.
pub async fn bgp_unnumbered(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    w.link_veths().await?;
    let (a, b) = (w.a()?, w.b()?);
    let unnumbered = |addr: &str, asn: u32, rid: &str, peer: &str, extra: &[&str]| {
        let mut f = strings(&[
            "--interface",
            "eth1",
            "--address",
            addr,
            "--asn",
            &asn.to_string(),
            "--router-id",
            rid,
            "--remote-as",
            "0",
            "--remote-as-kind",
            "external",
            "--peer",
            peer,
            "--remove-peer",
            peer,
            "--interface-peer",
            "eth1",
            "--ra-profile",
            "unnumbered",
            "--ra-interface",
            "eth1",
            "--ra-prefix",
            "fd00:1742::/64",
        ]);
        f.extend(strings(extra));
        f
    };
    let found = pat(
        "bgp-unnumbered-neighbour-discovered",
        &[kv("interface", "eth1")],
    );
    let found_a = a.events.cursor();
    a.provision_flags(&unnumbered("fd00:1742::a/64", ASN_A, RID_A, IP_B.s(), &[]))
        .await?;
    b.provision_flags(&unnumbered(
        "fd00:1742::b/64",
        ASN_B,
        RID_B,
        IP_A.s(),
        &[
            "--static-route",
            REDISTRIBUTE_PREFIX,
            "--static-gateway",
            REDISTRIBUTE_GATEWAY.s(),
            "--redistribute",
        ],
    ))
    .await?;
    a.wait_pat(found_a, &found, 60).await?;
    let on_eth1 = |p: &Value| p["interface"] == "eth1";
    let v = wait_peer(a, "unnumbered peer on eth1 established", |p| {
        on_eth1(p) && established(p) && p["ra_age_secs"].is_u64()
    })
    .await?;
    let peer = peers(&v, &on_eth1)[0]["remote_address"].clone();
    if !peer.as_str().is_some_and(|s| s.starts_with("fe80:")) {
        bail!("unnumbered peer is not link-local: {peer}");
    }
    wait_peer(b, "unnumbered peer on eth1 established", |p| {
        on_eth1(p) && established(p)
    })
    .await?;

    log("router-b's IPv4 route is in router-a's table via router-b's link-local address");
    let route = a.wait_rt1_candidate(REDISTRIBUTE_PREFIX, "Bgp", 60).await?;
    if !route.to_string().contains("fe80:") {
        bail!("{REDISTRIBUTE_PREFIX} not via a link-local next hop: {route}");
    }

    log("admin-down of eth1 on router-a: the peer goes at once");
    let a_flags = |extra: &[&str]| unnumbered("fd00:1742::a/64", ASN_A, RID_A, IP_B.s(), extra);
    a.provision_flags(&a_flags(&["--shutdown-interface", "eth1"]))
        .await?;
    // Well under the 90 s hold time: the link event, not the hold timer.
    wait_no_peer(a, "no peer on eth1", 15, on_eth1).await?;
    a.provision_flags(&a_flags(&["--no-shutdown-interface", "eth1"]))
        .await?;
    wait_peer(a, "unnumbered peer back", |p| on_eth1(p) && established(p)).await?;

    w.unlink_veths().await;
    Ok(())
}

/// #1740 against ExaBGP (`router-g`, local AS `ASN_B`, so it joins router-a's
/// `pg1` beside router-b): router-b's redistributed route reaches ExaBGP as
/// `[ASN_A, ASN_B]`; `as-override` rewrites `ASN_B` (the peer's AS) to
/// `[ASN_A, ASN_A]`; `remove-private-as` (every AS here is private) strips it
/// to `[ASN_A]`, `replace-as` keeps the length as `[ASN_A, ASN_A]`.
/// `allowas-in 2`: ExaBGP's route holding `ASN_A` twice is dropped by
/// default and stored with the knob; one holding it three times is dropped
/// either way. `default-originate ipv4`: router-b (same group) installs
/// `0.0.0.0/0` from router-a with no default in router-a's Loc-RIB.
// start-ok: fresh lab: the first own-ASN drop of this phase
pub async fn peer_group_as_knobs(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    let (a, b) = (w.a()?, w.b()?);
    b.provision(&[
        "--static-route",
        REDISTRIBUTE_PREFIX,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ])
    .await?;
    a.provision_flags(&a_flags(IP_G.s(), &[])).await?;
    crate::phases::bgp::ensure_exabgp(w).await?;
    let conf = format!(
        "neighbor {IP_A} {{\n    router-id {RID_G};\n    local-address {IP_G};\n    \
         local-as {ASN_B};\n    peer-as {ASN_A};\n    family {{ ipv4 unicast; }}\n    \
         static {{\n        route {ALLOWAS_TWICE_PREFIX} next-hop {IP_G} as-path [ {ASN_B} {ASN_A} {ASN_A} ];\n        \
         route {ALLOWAS_THRICE_PREFIX} next-hop {IP_G} as-path [ {ASN_B} {ASN_A} {ASN_A} {ASN_A} ];\n    }}\n}}\n"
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
            kv("remote_asn", &ASN_B.to_string()),
        ],
    );
    a.wait_pat(crate::events::Cursor::START, &est, 60).await?;
    let path = |asns: &[u32]| {
        let body = asns
            .iter()
            .map(|x| format!("0000 {x:04X}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "as-path .* len 0x{:02x} payload 02{:02X} {body}",
            2 + 4 * asns.len(),
            asns.len()
        )
    };
    let learned =
        |p: &str| crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{p} ")]);

    log("defaults: router-b's route reaches ExaBGP as [ASN_A, ASN_B]; both looped routes dropped");
    crate::phases::bgp::exabgp_parsed(w, &path(&[ASN_A, ASN_B]), 0, None).await?;
    a.wait_pat(
        crate::events::Cursor::START, // start-ok: first loop-drop of this phase
        pat(
            "dropping-update-as-path-contains-own-asn",
            &[kv("peer", IP_G.s())],
        ),
        60,
    )
    .await?;
    if a.count_route(&learned(ALLOWAS_TWICE_PREFIX)) != 0 {
        bail!("{ALLOWAS_TWICE_PREFIX} stored without allowas-in");
    }

    log("allowas-in 2 + as-override: a new session");
    let seen = w.dock.logs("router-g").await?.lines().fold(0, |n, _| n + 1);
    let before = a.events.cursor();
    a.provision_flags(&a_flags(IP_G.s(), &["--allowas-in", "2", "--as-override"]))
        .await?;
    a.wait_pat(before, &est, 60).await?;
    a.wait_n_route(&learned(ALLOWAS_TWICE_PREFIX), 0, 60)
        .await?;
    crate::phases::bgp::exabgp_parsed(w, &path(&[ASN_A, ASN_A]), seen, None).await?;
    if a.count_route(&learned(ALLOWAS_THRICE_PREFIX)) != 0 {
        bail!("{ALLOWAS_THRICE_PREFIX} stored with allowas-in 2");
    }

    log("remove-private-as (no as-override): ExaBGP sees [ASN_A] alone");
    let seen = w.dock.logs("router-g").await?.lines().fold(0, |n, _| n + 1);
    let before = a.events.cursor();
    a.provision_flags(&a_flags(IP_G.s(), &["--remove-private-as"]))
        .await?;
    a.wait_pat(before, &est, 60).await?;
    crate::phases::bgp::exabgp_parsed(w, &path(&[ASN_A]), seen, Some(&format!("{ASN_B:04X}")))
        .await?;

    log("default-originate ipv4: router-b installs 0.0.0.0/0 from router-a");
    a.provision_flags(&a_flags(IP_G.s(), &["--default-originate-ipv4"]))
        .await?;
    b.wait_rt1_candidate("0.0.0.0/0", "Bgp", 60).await?;
    if a.count_route(&learned("0.0.0.0/0")) != 0 {
        bail!("router-a has a default in its own Loc-RIB");
    }
    Ok(())
}

/// Polls `router`'s netns command `cmd` until its output contains `want`.
async fn netns_until(w: &World, router: &str, cmd: &[&str], want: &str) -> anyhow::Result<String> {
    crate::poll::until(
        60,
        &format!("{router}: `{}` shows {want}", cmd.join(" ")),
        || async {
            let out = w.dock.in_netns(NETNS_HELPER_IMAGE, router, cmd).await?;
            Ok(out.contains(want).then_some(out))
        },
    )
    .await
}

/// #1819 RFC 8277 labeled unicast. router-a peers GoBGP (`router-g`,
/// `ipv4-labelled-unicast`, `ipv6-labelled-unicast`) and router-b (eBGP,
/// both labeled families).
/// - Receive: GoBGP's IPv4 route with label 3001 is in REST with its label
///   and in router-a's kernel as `encap mpls 3001` toward GoBGP; its IPv6
///   route (label 3002) is in REST (an IPv6 route over an IPv4 next hop is
///   never installed, #623).
/// - Local: router-a's redistributed static route reaches GoBGP with label 3
///   (implicit null).
/// - Re-advertised next-hop-self toward router-b: `nos-ribd` allocates a
///   label (from 100000), router-b installs GoBGP's prefix `encap mpls
///   <label>` via router-a, and router-a's ILM swaps it to 3001 toward GoBGP.
/// - Withdrawal removes the route from REST and the kernel.
pub async fn bgp_lu(w: &mut World) -> anyhow::Result<()> {
    let a_flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-lu",
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--labeled-unicast",
        "--static-route",
        LU_LOCAL,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ]);
    let mut b_flags = B.base_flags();
    b_flags.push("--labeled-unicast".into());
    w.start_many(vec![(A, Some(a_flags), &[]), (B, Some(b_flags), &[])])
        .await?;
    // Graceful restart on: GoBGP then sends the End-of-RIB that router-a's
    // first ILM push waits for (#2071; without one it waits 120 s).
    crate::phases::bgp::start_gobgp_gr(
        w,
        &["ipv4-labelled-unicast", "ipv6-labelled-unicast"],
        ASN_G,
        true,
    )
    .await?;
    crate::phases::bgp::mpls_ready(w, &["router-a", "router-b"]).await?;
    let (a, b) = (w.a()?, w.b()?);
    log("router-a also peers router-b with both labeled families");
    a.provision(&["--labeled-unicast"]).await?;
    b.established().await?;

    log("GoBGP announces an IPv4 (label 3001) and an IPv6 (label 3002) route");
    crate::phases::bgp::gobgp(
        w,
        &["global", "rib", "-a", "ipv4-mpls", "add", LU_V4, "3001"],
    )
    .await?;
    crate::phases::bgp::gobgp(
        w,
        &["global", "rib", "-a", "ipv6-mpls", "add", LU_V6, "3002"],
    )
    .await?;
    let has = |path: &'static str, prefix: &'static str, label: u32| async move {
        a.wait_state(path, 60, |v| {
            let t = v.to_string();
            t.contains(&format!("\"prefix\":\"{prefix}\""))
                && t.contains(&format!("\"label\":{label}"))
        })
        .await
    };
    has("/v1/bgp/ipv4-labeled-unicast", LU_V4, 3001).await?;
    has("/v1/bgp/ipv6-labeled-unicast", LU_V6, 3002).await?;
    log("router-a's kernel pushes label 3001 toward GoBGP");
    let table = RT1_KERNEL_TABLE.to_string();
    let route = netns_until(
        w,
        "router-a",
        &["ip", "route", "show", "table", &table, LU_V4],
        "encap mpls",
    )
    .await?;
    if !route.contains("3001") {
        bail!("router-a's {LU_V4} does not push 3001: {route}");
    }

    log("router-a's local route reaches GoBGP with implicit null (label 3)");
    let out = crate::poll::until(60, "GoBGP holds the local route", || async {
        let out = crate::phases::bgp::gobgp(w, &["global", "rib", "-a", "ipv4-mpls"]).await?;
        Ok(out.contains(LU_LOCAL).then_some(out))
    })
    .await
    .unwrap_or_default();
    if !out.contains(LU_LOCAL) || !out.contains("[3]") {
        bail!("GoBGP does not hold {LU_LOCAL} with label 3: {out}");
    }

    log("router-b gets GoBGP's route next-hop-self with a label of router-a's");
    let b_route = netns_until(
        w,
        "router-b",
        &["ip", "route", "show", "table", &table, LU_V4],
        "encap mpls",
    )
    .await?;
    let label: String = b_route
        .split("encap mpls ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    if label.parse::<u32>().map_or(true, |l| l < 100_000) {
        bail!("router-b's {LU_V4} does not carry an allocated label: {b_route}");
    }
    let ilm = netns_until(
        w,
        "router-a",
        &["ip", "-f", "mpls", "route", "show"],
        &label,
    )
    .await?;
    if !ilm
        .lines()
        .any(|l| l.starts_with(&label) && l.contains("3001"))
    {
        bail!("router-a's ILM does not swap {label} to 3001: {ilm}");
    }
    b.wait_state("/v1/bgp/ipv4-labeled-unicast", 30, |v| {
        v.to_string().contains(&format!("\"label\":{label}"))
    })
    .await?;

    // Independent checks: both run, both errors are reported.
    let far = lu_far_next_hop(w).await;
    let restart = lu_restart_keeps_ilm(w, &label).await;
    match (far, restart) {
        (Err(e1), Err(e2)) => bail!("{e1:#}; and: {e2:#}"),
        (r1, r2) => r1.and(r2)?,
    }

    log("GoBGP withdraws: gone from REST and the kernel");
    crate::phases::bgp::gobgp(
        w,
        &["global", "rib", "-a", "ipv4-mpls", "del", LU_V4, "3001"],
    )
    .await?;
    a.wait_state("/v1/bgp/ipv4-labeled-unicast", 30, |v| {
        !v.to_string().contains(&format!("\"prefix\":\"{LU_V4}\""))
    })
    .await?;
    crate::poll::until(
        30,
        "router-a's kernel drops the withdrawn route",
        || async {
            let r = w
                .dock
                .in_netns(
                    NETNS_HELPER_IMAGE,
                    "router-a",
                    &["ip", "route", "show", "table", &table, LU_V4],
                )
                .await?;
            Ok(r.trim().is_empty().then_some(()))
        },
    )
    .await?;
    Ok(())
}

/// #2071 (RFC 8277): router-a's `nos-bgpd` is killed and comes back to a
/// GoBGP without graceful restart that has not sent its route yet: no
/// selection deferral waits for such a peer (with graceful restart one does),
/// so the new process must itself hold back an ILM set without `label`.
/// `nos-ribd` keeps the entry: no removal event, also once the route is back.
async fn lu_restart_keeps_ilm(w: &World, label: &str) -> anyhow::Result<()> {
    let a = w.a()?;
    let lbl: u32 = label.parse()?;
    log("router-a's nos-bgpd restarts, GoBGP too (no graceful restart, no route yet)");
    let kill = a.events.cursor();
    let kept = |when: &str| {
        let removed = a.events.count_since(kill, |e| {
            matches!(&e.kind, nos_proto::EventKind::IlmChanged { label, installed: false, .. } if *label == lbl)
        });
        anyhow::ensure!(
            removed == 0,
            "router-a removed its ILM entry {label} after the nos-bgpd restart ({when})"
        );
        Ok(())
    };
    // Frozen first: the old GoBGP must not hand its route to the new nos-bgpd.
    w.dock.pause("router-g").await?;
    w.dock.kill_process("router-a", "nos-bgpd").await?;
    crate::phases::bgp::start_gobgp(w, &["ipv4-labelled-unicast", "ipv6-labelled-unicast"]).await?;
    a.wait_pat(
        kill,
        pat("bgp-session-established", &[kv("peer", IP_G.s())]),
        90,
    )
    .await?;
    // Marker of the daemon that would remove the entry: its next pass.
    let up = a.events.cursor();
    a.wait_pat(up, pat("reconciling-kernel-routes", &[]), 30)
        .await?;
    kept("no route from GoBGP yet")?;
    crate::phases::bgp::gobgp(
        w,
        &["global", "rib", "-a", "ipv4-mpls", "add", LU_V4, "3001"],
    )
    .await?;
    a.wait_state("/v1/bgp/ipv4-labeled-unicast", 60, |v| {
        let t = v.to_string();
        t.contains(&format!("\"prefix\":\"{LU_V4}\"")) && t.contains("\"label\":3001")
    })
    .await?;
    netns_until(w, "router-a", &["ip", "-f", "mpls", "route", "show"], label).await?;
    kept("GoBGP's route is back")?;
    // Before the kill, with graceful restart: not the 120 s timer.
    anyhow::ensure!(
        a.count_pat(
            // start-ok: boot fact, the hold ends once per process.
            crate::events::Cursor::START,
            pat("labeled-ilm-hold-ended", &[kv("reason", "end-of-rib")]),
        ) == 1,
        "router-a's first ilm push did not follow the End-of-RIB"
    );
    Ok(())
}

/// #2071 (Q8): GoBGP announces `LU_FAR` with a next hop that is not on the
/// shared network (`LU_FAR_NEXT_HOP`), covered by router-a's unlabelled
/// static route via router-b. Router-a installs it with GoBGP's label alone
/// via router-b (the IGP neighbour), not `onlink` toward the far address,
/// and says once that the cover carries no transport label.
async fn lu_far_next_hop(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("a labeled route over a non-adjacent next hop resolves through router-a's static");
    let cover = format!("{LU_FAR_NEXT_HOP}/32");
    let cur = a.events.cursor();
    a.provision(&["--static-route", &cover, "--static-gateway", IP_B.s()])
        .await?;
    crate::phases::bgp::gobgp(
        w,
        &[
            "global",
            "rib",
            "-a",
            "ipv4-mpls",
            "add",
            LU_FAR,
            "3003",
            "nexthop",
            LU_FAR_NEXT_HOP,
        ],
    )
    .await?;
    let table = RT1_KERNEL_TABLE.to_string();
    let route = netns_until(
        w,
        "router-a",
        &["ip", "route", "show", "table", &table, LU_FAR],
        "encap mpls",
    )
    .await?;
    if !route.contains("3003")
        || !route.contains(&format!("via {IP_B} "))
        || route.contains(&format!("via {LU_FAR_NEXT_HOP} "))
    {
        bail!("router-a's {LU_FAR} is not `encap mpls 3003 via {IP_B}`: {route}");
    }
    a.wait_pat(
        cur,
        pat(
            "labeled-next-hop-unlabelled-cover",
            &[kv("gateway", LU_FAR_NEXT_HOP)],
        ),
        60,
    )
    .await?;
    crate::phases::bgp::gobgp(
        w,
        &[
            "global",
            "rib",
            "-a",
            "ipv4-mpls",
            "del",
            LU_FAR,
            "3003",
            "nexthop",
            LU_FAR_NEXT_HOP,
        ],
    )
    .await?;
    Ok(())
}
