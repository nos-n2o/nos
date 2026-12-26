//! `acl` (#541, #543): `nos-acld` compiles an ACL to tc on router-a's `eth0`
//! ingress; the BGP session from router-b is the signal, and `show acl`
//! (`GET /v1/acl/EDGE`) reads the matching counters. Step 6 (#561) feeds
//! flowspec rules through `nos-acld --flowspec-file`.

use std::time::{Duration, Instant};

use anyhow::Context as _;
use reqwest::Method;

use crate::consts::*;
use crate::docker::Dock;
use crate::events::{kv1 as kv, pat, Pat};
use crate::lab::Addr;
use crate::router::{log, Router};
use crate::world::World;

// Traffic helpers keep their sockets open for a while so the kernel can emit and sample the
// packets: the stimulus lasts that long, nothing waits on it.
const HOLD_1: &str = "sleep 1"; // pace: stimulus length
const HOLD_2: &str = "sleep 2"; // pace: stimulus length
const HOLD_3: &str = "sleep 3"; // pace: stimulus length
fn starting() -> Pat {
    pat("nos-acld-starting", &[])
}
/// `wait_new` counts its own pattern, so each compile has its full line.
/// The optimiser (#542) decides the numbers, all deterministic:
/// - step 1: `p-bgp` and `p-icmp` both permit, as the default does, so both
///   are trailing and dropped: no level, only the two default filters;
/// - step 2: `d-bgp` (deny tcp from router-b) precedes `p-bgp`, which it
///   hides (same match): shadowed=1, `p-icmp` trailing; one level with one
///   IPv4 filter, plus the defaults = 3 filters;
/// - step 3: `p-bgp` first now hides `d-bgp`, and `p-bgp`/`p-icmp` are
///   trailing: back to the defaults alone.
fn compiled_1() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE"),
            kv("rules", "2"),
            kv("filters", "2"),
            kv("levels", "0"),
            kv("shadowed", "0"),
        ],
    )
}
fn compiled_2() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE"),
            kv("rules", "3"),
            kv("filters", "3"),
            kv("levels", "1"),
            kv("shadowed", "1"),
        ],
    )
}
fn compiled_3() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE"),
            kv("rules", "3"),
            kv("filters", "2"),
            kv("levels", "0"),
            kv("shadowed", "1"),
        ],
    )
}
/// Step 5, `EDGE2`: 8 `deny udp` rules on distinct /25s (one filter each:
/// the prefix fixes IPv4), 2 `deny tcp` port ranges (no prefix: IPv4 and
/// IPv6 = 4 filters), `p-bgp` permit tcp 179, a `deny udp` /26 inside the
/// first /25 (shadowed) and a trailing `permit` any. Shadowing runs first,
/// then the trailing `permit` and `p-bgp` (permit = the default) are popped;
/// the 10 left: each of the 2 `deny tcp` ports also has an any-fragment twin per family (#1539, +4), and the twins overlap each other, so `t2` goes to a second level: levels=2, filters = 8 + 4 + 4 + 2 defaults.
fn compiled_5() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE2"),
            kv("rules", "13"),
            kv("filters", "18"),
            kv("levels", "2"),
            kv("shadowed", "1"),
        ],
    )
}
/// Step 5b (#1530), `EDGE6`: default deny, `p-bgp` (IPv4: 1 filter) and
/// `p-rest` (tcp 8080, the harness's REST API: IPv4 and IPv6 = 2 filters),
/// which overlap, so two levels; the 4 implicit ND filters (ICMPv6, disjoint
/// from both) join level 0; plus the 2 defaults: 1 + 2 + 4 + 2 = 9.
fn compiled_6() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE6"),
            kv("rules", "2"),
            kv("filters", "9"),
            kv("levels", "2"),
            kv("shadowed", "0"),
        ],
    )
}
fn attached_6() -> Pat {
    pat(
        "acl-attached",
        &[
            kv("interface", "eth0"),
            kv("direction", "in"),
            kv("acl", "EDGE6"),
        ],
    )
}
/// `d-nd` (deny icmpv6 type 135) shadows implicit 135: 1 + 1 + 2 + 3
/// implicit + 2 defaults = 9 again, still two levels.
fn compiled_6b() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE6"),
            kv("rules", "3"),
            kv("filters", "10"),
            kv("levels", "2"),
            kv("shadowed", "0"),
        ],
    )
}
/// Step 5c (#1539), `EDGE7`: default permit, `d-frag` (deny fragments from
/// router-b) before `d-port` (deny udp from router-b port 9), IPv4 denies,
/// neither trailing. `d-port` is two filters (the port match and its
/// any-fragment twin); they overlap `d-frag` in the optimiser's
/// over-approximation: 2 levels, 3 filters + 2 defaults = 5.
fn compiled_7() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE7"),
            kv("rules", "2"),
            kv("filters", "5"),
            kv("levels", "2"),
            kv("shadowed", "0"),
        ],
    )
}
fn attached_7() -> Pat {
    pat(
        "acl-attached",
        &[
            kv("interface", "eth0"),
            kv("direction", "in"),
            kv("acl", "EDGE7"),
        ],
    )
}
/// Step 5d (#1540), `EDGE8`: default permit, `d-dscp` and `d-ttl` (deny udp
/// from router-b); both IPv4, neither trailing, they overlap (different
/// keys): 2 levels, 2 filters + 2 defaults = 4. Numbers from the first run.
fn compiled_8() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE8"),
            kv("rules", "2"),
            kv("filters", "4"),
            kv("levels", "2"),
            kv("shadowed", "0"),
        ],
    )
}
fn attached_8() -> Pat {
    pat(
        "acl-attached",
        &[
            kv("interface", "eth0"),
            kv("direction", "in"),
            kv("acl", "EDGE8"),
        ],
    )
}
/// Step 5e (#1595), `EDGE9`: default permit. `d-mac` (deny `source-mac` of
/// router-b's `eth0`) is one `All` filter + 2 defaults = 3, one level. Then
/// `p-ip` (permit ethertype ipv4: one `Ip` filter) before `d-mac` with a MAC
/// that matches nobody: the two overlap (a MAC has no EtherType), 2 levels,
/// 2 + 2 defaults = 4. Numbers from the first run.
fn compiled_9a() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE9"),
            kv("rules", "1"),
            kv("filters", "3"),
            kv("levels", "1"),
            kv("shadowed", "0"),
        ],
    )
}
fn compiled_9b() -> Pat {
    pat(
        "compiled-acl",
        &[
            kv("acl", "EDGE9"),
            kv("rules", "2"),
            kv("filters", "4"),
            kv("levels", "2"),
            kv("shadowed", "0"),
        ],
    )
}
fn attached_9() -> Pat {
    pat(
        "acl-attached",
        &[
            kv("interface", "eth0"),
            kv("direction", "in"),
            kv("acl", "EDGE9"),
        ],
    )
}
fn attached_5() -> Pat {
    pat(
        "acl-attached",
        &[
            kv("interface", "eth0"),
            kv("direction", "in"),
            kv("acl", "EDGE2"),
        ],
    )
}
fn acl_attached() -> Pat {
    pat(
        "acl-attached",
        &[
            kv("interface", "eth0"),
            kv("direction", "in"),
            kv("acl", "EDGE"),
        ],
    )
}
/// Step 2b (#544): router-b's TCP from its address, denied and sampled on
/// router-a's `eth0` ingress (`sport`/`dport` depend on who connects).
fn logged_line() -> Pat {
    pat(
        "acl-log",
        &[
            kv("acl", "EDGE"),
            kv("rule", "d-bgp"),
            kv("interface", "eth0"),
            kv("direction", "in"),
            kv("src", IP_B.s()),
            kv("dst", IP_A.s()),
            kv("proto", "6"),
        ],
    )
}
fn acl_detached() -> Pat {
    pat(
        "acl-detached",
        &[kv("interface", "eth0"), kv("direction", "in")],
    )
}
/// Step 6: the snapshot `nos-acld` reads, and what it logs. Rule 0 drops
/// router-b's TCP (prio 10); rule 1 (packet length) has no flower key.
fn fs_received() -> Pat {
    pat(
        "flowspec-rules-received",
        &[
            kv("instance", "e2e"),
            kv("rules", "2"),
            kv("installable", "1"),
            kv("devices", "1"),
        ],
    )
}
fn fs_applied() -> Pat {
    pat(
        "flowspec-applied",
        &[kv("interface", "eth0"), kv("rules", "1")],
    )
}
fn fs_unsupported() -> Pat {
    pat(
        "flowspec-rule-unsupported",
        &[
            kv("instance", "e2e"),
            kv("flow", "len =64"),
            kv("reason", "packet length: no flower key"),
        ],
    )
}
fn fs_cleared() -> Pat {
    pat(
        "flowspec-applied",
        &[kv("interface", "eth0"), kv("rules", "0")],
    )
}
/// Short enough that a blocked session drops within a wait; negotiated
/// down on both sides (the lower hold time wins, RFC 4271 §4.2).
const HOLD_TIME: &str = "9";

/// `PUT`s rule `d-bgp` (deny every TCP segment from router-b, `log` as
/// given) at `place` (`before=p-bgp`, `after=p-bgp`) in one REST
/// transaction, then commits.
async fn put_d_bgp(a: &Router, place: &str, log: bool) -> anyhow::Result<()> {
    let tx = format!("/v1/transactions/{REST_TX}");
    let _ = a.rest(Method::DELETE, &tx, None).await;
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    let rule = serde_json::json!({
        "name": "d-bgp",
        "action": "Deny",
        "protocol": "tcp",
        "source": format!("{IP_B}/32"),
        "log": log,
    });
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/acl/EDGE/rule/d-bgp?{place}"),
        Some(&rule.to_string()),
        200,
    )
    .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await
        .map(drop)
}

/// One rule's entry in a `GET /v1/acl/<name>` body.
fn rule_of<'a>(acl: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    acl["rules"].as_array()?.iter().find(|r| r["name"] == name)
}

/// The `d-bgp` drop keeps holding (#2035): no session came up since `est` was taken. The
/// observation window is 3 more denied packets of router-b's retries, not a clock.
async fn assert_still_blocked(a: &Router, est: usize) -> anyhow::Result<()> {
    let packets =
        |acl: &serde_json::Value| rule_of(acl, "d-bgp").and_then(|r| r["packets"].as_u64());
    let p0 = packets(&a.wait_state("/v1/acl/EDGE", 30, |_| true).await?).unwrap_or(0);
    a.wait_state("/v1/acl/EDGE", 60, |acl| packets(acl) >= Some(p0 + 3))
        .await?;
    anyhow::ensure!(
        a.count_established() == est,
        "a BGP session came up through the d-bgp drop"
    );
    Ok(())
}

/// Polls `GET /v1/acl/EDGE` until `d-bgp` has counted a packet. Router-b
/// keeps retrying its session, and every segment of it is denied.
async fn wait_d_bgp_counted(a: &Router) -> anyhow::Result<serde_json::Value> {
    a.wait_state("/v1/acl/EDGE", 30, |acl| {
        rule_of(acl, "d-bgp").is_some_and(|r| r["packets"].as_u64() > Some(0))
    })
    .await
}

/// `show acl`: attachments, counters of the live rule, the dropped rules at
/// 0 and a 404 for an unknown name.
async fn check_counters(a: &Router) -> anyhow::Result<()> {
    let acl = wait_d_bgp_counted(a).await?;
    anyhow::ensure!(
        acl["attached"] == serde_json::json!([{"interface": "eth0", "direction": "In"}]),
        "attached: {acl}"
    );
    let d = rule_of(&acl, "d-bgp").ok_or_else(|| anyhow::anyhow!("no d-bgp: {acl}"))?;
    anyhow::ensure!(
        d["bytes"].as_u64() > Some(0) && d["dropped"].is_null(),
        "d-bgp: {d}"
    );
    // `p-bgp` is hidden by `d-bgp`, `p-icmp` equals the default: no filter.
    for (name, why) in [("p-bgp", "shadowed"), ("p-icmp", "trailing")] {
        let r = rule_of(&acl, name).ok_or_else(|| anyhow::anyhow!("no {name}: {acl}"))?;
        anyhow::ensure!(r["dropped"] == why && r["packets"] == 0, "{name}: {r}");
    }
    let (status, _) = a.rest(Method::GET, "/v1/acl/NOPE", None).await?;
    anyhow::ensure!(status == 404, "unknown acl: {status}");
    let all = a.rest_expect(Method::GET, "/v1/acl", None, 200).await?;
    anyhow::ensure!(all.contains("\"EDGE\""), "GET /v1/acl: {all}");
    Ok(())
}

/// `clear acl counters` (#1419): the counters restart, the drop never lapses.
async fn check_clear(a: &Router) -> anyhow::Result<()> {
    let bytes = |acl: &serde_json::Value| rule_of(acl, "d-bgp").and_then(|r| r["bytes"].as_u64());
    let acl = wait_d_bgp_counted(a).await?;
    let before = bytes(&acl).ok_or_else(|| anyhow::anyhow!("no d-bgp bytes: {acl}"))?;
    let (cleared, est) = (a.events.cursor(), a.count_established());
    let body = a
        .rest_expect(Method::POST, "/v1/acl/EDGE/counters/clear", None, 200)
        .await?;
    anyhow::ensure!(body.contains("\"cleared\":1"), "clear reply: {body}");
    a.wait_ms(
        cleared,
        "acl-counters-cleared",
        &[("acl".to_string(), "EDGE".to_string())],
        30,
    )
    .await?;
    let acl = a
        .rest_expect(Method::GET, "/v1/acl/EDGE", None, 200)
        .await?;
    let acl: serde_json::Value = serde_json::from_str(&acl)?;
    let after = bytes(&acl).ok_or_else(|| anyhow::anyhow!("no d-bgp bytes: {acl}"))?;
    anyhow::ensure!(after < before, "counters not reset: {before} -> {after}");
    assert_still_blocked(a, est).await?;
    let (status, _) = a
        .rest(Method::POST, "/v1/acl/NOPE/counters/clear", None)
        .await?;
    anyhow::ensure!(status == 404, "clear unknown acl: {status}");
    a.rest_expect(Method::POST, "/v1/acl/counters/clear", None, 200)
        .await?;
    Ok(())
}

/// Writes router-a's flowspec file: instance `e2e` on `eth0`, `rules`.
async fn write_flowspec(dock: &Dock, a: &Router, rules: serde_json::Value) -> anyhow::Result<()> {
    let set = serde_json::json!({ "instance": "e2e", "devices": ["eth0"], "rules": rules });
    dock.upload(
        a.name(),
        FLOWSPEC_DIR,
        FLOWSPEC_FILE,
        set.to_string().as_bytes(),
    )
    .await
}

/// Polls `GET /v1/flowspec` until rule 0 has counted a packet.
async fn wait_flowspec_counted(a: &Router) -> anyhow::Result<serde_json::Value> {
    a.wait_state("/v1/flowspec", 30, |rows| {
        rows[0]["packets"].as_u64() > Some(0)
    })
    .await
}

/// Step 6 (#561): a flowspec drop of router-b's TCP ends the session and
/// counts; a packet-length rule is unsupported, logged once; an empty
/// snapshot clears both and the session comes back.
async fn flowspec(dock: &Dock, a: &Router) -> anyhow::Result<()> {
    let num = |value: u64| serde_json::json!([{"and": false, "lt": false, "gt": false, "eq": true, "value": value}]);
    let rules = serde_json::json!([
        {
            "flow": format!("src {IP_B}/32 proto =6"),
            "ipv6": false,
            "components": [
                {"Source": {"prefix": format!("{IP_B}/32"), "offset": 0}},
                {"Protocol": num(6)},
            ],
            "actions": [{"RateBytes": 0.0}],
        },
        {
            "flow": "len =64",
            "ipv6": false,
            "components": [{"PacketLen": num(64)}],
            "actions": [{"RateBytes": 0.0}],
        },
    ]);
    let (received, applied, unsupported, ended) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    write_flowspec(dock, a, rules).await?;
    a.wait_pat(received, fs_received(), 30).await?;
    a.wait_pat(applied, fs_applied(), 30).await?;
    a.wait_pat(unsupported, fs_unsupported(), 30).await?;
    a.wait_ms_ended(ended, 60).await?;
    let rows = wait_flowspec_counted(a).await?;
    anyhow::ensure!(
        rows.as_array().map(Vec::len) == Some(2)
            && rows[0]["unsupported"].is_null()
            && rows[0]["bytes"].as_u64() > Some(0)
            && rows[0]["actions"] == serde_json::json!(["rate 0 bytes/s"])
            && rows[1]["unsupported"] == "packet length: no flower key"
            && rows[1]["packets"] == 0,
        "GET /v1/flowspec: {rows}"
    );
    anyhow::ensure!(
        a.count_pat(unsupported, fs_unsupported()) == 1,
        "the unsupported rule logged more than once"
    );

    log("step 6b: an empty flowspec snapshot clears the rules: the session comes back");
    let (est, cleared) = (a.count_established(), a.events.cursor());
    write_flowspec(dock, a, serde_json::json!([])).await?;
    a.wait_pat(cleared, fs_cleared(), 30).await?;
    a.wait_established_after(est, 60).await?;
    let body = a
        .rest_expect(Method::GET, "/v1/flowspec", None, 200)
        .await?;
    anyhow::ensure!(
        body.trim() == "[]",
        "GET /v1/flowspec after clearing: {body}"
    );
    Ok(())
}

/// Step 5b (#1530): a deny default permits IPv6 Neighbor Discovery after the
/// rules. Router-b's TCP connect to router-a's IPv6 address sends its SYN
/// only once router-b resolved router-a's MAC, which needs router-a to
/// receive the NS: `implicit nd permit` counts it and the default counts the
/// SYN. Without the implicit permit both stay 0.
async fn nd_permit(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    log("step 5b (#1530): EDGE6 default deny: ND passes via the implicit permit");
    b.provision(&["--address6", &format!("{ACL_ND_B}/64")])
        .await?;
    let (compiled, attached, ended) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&[
        "--address6",
        &format!("{ACL_ND_A}/64"),
        "--acl-default",
        "EDGE6=deny",
        "--acl-rule",
        &format!("EDGE6,p-bgp,permit,tcp,{IP_B}/32,any,any"),
        "--acl-rule",
        "EDGE6,p-rest,permit,tcp,any,any,8080",
        "--acl-in",
        "eth0=EDGE6",
    ])
    .await?;
    a.wait_pat(compiled, compiled_6(), 30).await?;
    a.wait_pat(attached, attached_6(), 30).await?;
    a.assert_bgp_held(ended).await?;
    let script = format!(
        "use Socket qw(:DEFAULT inet_pton pack_sockaddr_in6); use Fcntl; socket(my $f, AF_INET6, SOCK_STREAM, 0) or die \"socket: $!\"; \
         setsockopt($f, SOL_SOCKET, 25, \"{RLFA_VRF}\") or die \"bind: $!\"; \
         fcntl($f, F_SETFL, O_NONBLOCK); connect($f, pack_sockaddr_in6(9, inet_pton(AF_INET6, \"{ACL_ND_A}\"))); {HOLD_3}"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        w.dock
            .in_netns(NETNS_HELPER_IMAGE, "router-b", &["perl", "-e", &script])
            .await
            .context("router-b v6 connect failed")?;
        let body = a
            .rest_expect(Method::GET, "/v1/acl/EDGE6", None, 200)
            .await?;
        let acl: serde_json::Value = serde_json::from_str(&body)?;
        let nd = rule_of(&acl, "implicit nd permit");
        if nd.is_some_and(|r| r["packets"].as_u64() > Some(0))
            && acl["default_packets"].as_u64() > Some(0)
        {
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "implicit nd permit/default never counted: {body}"
        );
    }

    log("step 5c: d-nd (deny icmpv6 type 135) before p-bgp shadows implicit 135");
    let compiled = a.events.cursor();
    let tx = format!("/v1/transactions/{REST_TX}");
    let _ = a.rest(Method::DELETE, &tx, None).await;
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    let rule = serde_json::json!({
        "name": "d-nd", "action": "Deny", "protocol": "icmpv6", "icmp_type": 135,
    });
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/acl/EDGE6/rule/d-nd?before=p-bgp"),
        Some(&rule.to_string()),
        200,
    )
    .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    a.wait_pat(compiled, compiled_6b(), 30).await?;

    let detached = a.events.cursor();
    a.provision(&["--acl-in", "eth0="]).await?;
    a.wait_pat(detached, acl_detached(), 30).await?;
    a.provision(&["--remove-address6-extra", &format!("{ACL_ND_A}/64")])
        .await?;
    b.provision(&["--remove-address6-extra", &format!("{ACL_ND_B}/64")])
        .await
}

/// Step 5c (#1539): router-b sends 20 UDP datagrams of 4000 bytes to port 9
/// (3 fragments each at MTU 1500). `d-frag` (first) counts the 40 later
/// ones. flower never parses the UDP header of the 20 first fragments
/// (`acl/tests/kernel.rs`), so `d-port`'s any-fragment twin denies them and
/// counts into `d-port` (not the permit default). The BGP session (TCP)
/// matches neither.
async fn fragments(w: &World) -> anyhow::Result<()> {
    log("step 5c (#1539): EDGE7, d-port catches first fragments, d-frag the later ones");
    let a = w.a()?;
    let (compiled, attached, ended) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&[
        "--acl-default",
        "EDGE7=permit",
        "--acl-rule",
        &format!("EDGE7,d-port,deny,udp,{IP_B}/32,any,9"),
        "--acl-in",
        "eth0=EDGE7",
    ])
    .await?;
    let tx = format!("/v1/transactions/{REST_TX}");
    let _ = a.rest(Method::DELETE, &tx, None).await;
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    let rule = serde_json::json!({
        "name": "d-frag", "action": "Deny", "fragments": true,
        "source": format!("{IP_B}/32"),
    });
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/acl/EDGE7/rule/d-frag?before=d-port"),
        Some(&rule.to_string()),
        200,
    )
    .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    a.wait_pat(compiled, compiled_7(), 30).await?;
    a.wait_pat(attached, attached_7(), 30).await?;
    let script = format!(
        "use Socket; socket(my $s, AF_INET, SOCK_DGRAM, 0); \
         setsockopt($s, SOL_SOCKET, 25, \"{RLFA_VRF}\") or die \"bind: $!\"; \
         my $d = sockaddr_in(9, inet_aton(\"{IP_A}\")); \
         send($s, \"x\" x 4000, 0, $d) or die \"send: $!\" for 1..20; {HOLD_1}"
    );
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, "router-b", &["perl", "-e", &script])
        .await
        .context("router-b UDP burst failed")?;
    let acl = a
        .wait_state("/v1/acl/EDGE7", 30, |acl| {
            rule_of(acl, "d-frag").and_then(|r| r["packets"].as_u64()) >= Some(40)
        })
        .await?;
    let n = |name| rule_of(&acl, name).and_then(|r| r["packets"].as_u64());
    anyhow::ensure!(
        n("d-port") == Some(20) && n("d-frag") == Some(40),
        "fragment counters: {acl}"
    );
    a.assert_bgp_held(ended).await?;
    let detached = a.events.cursor();
    a.provision(&["--acl-in", "eth0="]).await?;
    a.wait_pat(detached, acl_detached(), 30).await
}

/// Step 5d (#1540): router-b sends 20 UDP datagrams to port 9 per (TOS, TTL)
/// variant from a VRF-bound socket; the routers share `eth0`'s link, so the
/// TTL router-a sees is the one sent. `d-dscp` (dscp 46) and `d-ttl` (ttl 7)
/// must each count exactly their own variant; the third matches neither.
async fn dscp_ttl(w: &World) -> anyhow::Result<()> {
    log("step 5d (#1540): EDGE8, d-dscp and d-ttl count only their own value");
    let a = w.a()?;
    let (compiled, attached, ended) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&[
        "--acl-default",
        "EDGE8=permit",
        "--acl-rule",
        &format!("EDGE8,d-ttl,deny,udp,{IP_B}/32,any,any"),
        "--acl-in",
        "eth0=EDGE8",
    ])
    .await?;
    let tx = format!("/v1/transactions/{REST_TX}");
    let _ = a.rest(Method::DELETE, &tx, None).await;
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    for (name, extra, before) in [
        ("d-dscp", r#""dscp":46"#, "?before=d-ttl"),
        ("d-ttl", r#""ttl":7"#, ""),
    ] {
        let rule = format!(
            r#"{{"name":"{name}","action":"Deny","protocol":"udp","source":"{IP_B}/32",{extra}}}"#
        );
        a.rest_expect(
            Method::PUT,
            &format!("{tx}/acl/EDGE8/rule/{name}{before}"),
            Some(&rule),
            200,
        )
        .await?;
    }
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    a.wait_pat(compiled, compiled_8(), 30).await?;
    a.wait_pat(attached, attached_8(), 30).await?;
    let send = |tos: u8, ttl: u8| {
        format!(
            "use Socket; socket(my $s, AF_INET, SOCK_DGRAM, 0); \
             setsockopt($s, SOL_SOCKET, 25, \"{RLFA_VRF}\") or die \"bind: $!\"; \
             setsockopt($s, 0, 1, pack(\"I\", {tos})) or die \"tos: $!\"; \
             setsockopt($s, 0, 2, pack(\"I\", {ttl})) or die \"ttl: $!\"; \
             my $d = sockaddr_in(9, inet_aton(\"{IP_A}\")); \
             send($s, \"x\" x 64, 0, $d) or die \"send: $!\" for 1..20; {HOLD_1}"
        )
    };
    let wait = |d: u64, t: u64| async move {
        let acl = a
            .wait_state("/v1/acl/EDGE8", 30, |acl| {
                let n = |name| rule_of(acl, name).and_then(|r| r["packets"].as_u64());
                n("d-dscp") >= Some(d) && n("d-ttl") >= Some(t)
            })
            .await?;
        let n = |name| rule_of(&acl, name).and_then(|r| r["packets"].as_u64());
        anyhow::ensure!(
            n("d-dscp") == Some(d) && n("d-ttl") == Some(t),
            "dscp/ttl counters: {acl}"
        );
        anyhow::Ok(())
    };
    // (DSCP 46, ttl 64), (DSCP 0, ttl 7), (DSCP 0, ttl 64), then DSCP 46 with ECN 1.
    for (tos, ttl, want) in [
        (0xB8, 64, (20, 0)),
        (0, 7, (20, 20)),
        (0, 64, (20, 20)),
        (0xB9, 64, (40, 20)),
    ] {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                "router-b",
                &["perl", "-e", &send(tos, ttl)],
            )
            .await
            .context("router-b UDP burst failed")?;
        wait(want.0, want.1).await?;
    }
    a.assert_bgp_held(ended).await?;
    let detached = a.events.cursor();
    a.provision(&["--acl-in", "eth0="]).await?;
    a.wait_pat(detached, acl_detached(), 30).await
}

/// `PUT`s `rule` (JSON) into `EDGE9` at `place` and commits.
async fn put_edge9(
    a: &Router,
    name: &str,
    place: &str,
    rule: &serde_json::Value,
) -> anyhow::Result<()> {
    let tx = format!("/v1/transactions/{REST_TX}");
    let _ = a.rest(Method::DELETE, &tx, None).await;
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/acl/EDGE9/rule/{name}{place}"),
        Some(&rule.to_string()),
        200,
    )
    .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await
        .map(drop)
}

/// Step 5e (#1595): a `source-mac` deny of router-b's own `eth0` MAC drops
/// every frame of it (the session ends, `d-mac` counts); a MAC that matches
/// nobody plus `permit ethertype ipv4` leaves IP (the session) and ARP alone.
async fn l2_keys(w: &World) -> anyhow::Result<()> {
    log("step 5e (#1595): EDGE9, source-mac deny drops router-b, ethertype ipv4 permit keeps IP");
    let a = w.a()?;
    let (code, out) = w
        .dock
        .exec_root("router-b", &["cat", "/sys/class/net/eth0/address"])
        .await?;
    anyhow::ensure!(code == 0, "router-b eth0 MAC unreadable ({code}): {out}");
    let mac = out.trim().to_string();
    let (compiled, attached, ended) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&["--acl-default", "EDGE9=permit", "--acl-in", "eth0=EDGE9"])
        .await?;
    a.wait_pat(attached, attached_9(), 30).await?;
    put_edge9(
        a,
        "d-mac",
        "",
        &serde_json::json!({"name": "d-mac", "action": "Deny", "source_mac": mac}),
    )
    .await?;
    a.wait_pat(compiled, compiled_9a(), 30).await?;
    a.wait_ms_ended(ended, 60).await?;
    a.wait_state("/v1/acl/EDGE9", 30, |acl| {
        rule_of(acl, "d-mac").is_some_and(|r| r["packets"].as_u64() > Some(0))
    })
    .await?;

    let (est, compiled) = (a.count_established(), a.events.cursor());
    put_edge9(
        a,
        "d-mac",
        "",
        &serde_json::json!({"name": "d-mac", "action": "Deny", "source_mac": "02:00:00:00:00:99"}),
    )
    .await?;
    put_edge9(
        a,
        "p-ip",
        "?before=d-mac",
        &serde_json::json!({"name": "p-ip", "action": "Permit", "ethertype": "ipv4"}),
    )
    .await?;
    a.wait_pat(compiled, compiled_9b(), 30).await?;
    a.wait_established_after(est, 60).await?;
    let ended = a.events.cursor();
    a.assert_bgp_held(ended).await?;
    let detached = a.events.cursor();
    a.provision(&["--acl-in", "eth0="]).await?;
    a.wait_pat(detached, acl_detached(), 30).await
}

/// Step 5f (#1596): `EDGE9` (from 5e: `d-mac` for a MAC nobody has, `p-ip`)
/// attached `acl in` on a switching-profile trunk. A switching port has no
/// address, so the probe is LLDP (0x88cc) from router-b: `d-lldp` (deny
/// ethertype lldp) must count on the real kernel. eth1 is the free veth
/// link (eth0 carries the BGP session), as in the `lldp` phase; `bd1`/`sp1`
/// are `switching`'s names (bridge ids are allocated once per name).
async fn trunk(w: &World) -> anyhow::Result<()> {
    log("step 5f (#1596): EDGE9 acl in on a switching-profile trunk, deny ethertype lldp counts");
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    let on_trunk = pat(
        "acl-attached",
        &[
            kv("interface", "eth1"),
            kv("direction", "in"),
            kv("acl", "EDGE9"),
        ],
    );
    let off_trunk = pat(
        "acl-detached",
        &[kv("interface", "eth1"), kv("direction", "in")],
    );
    let attached = a.events.cursor();
    a.provision(&[
        "--link-interface",
        "eth1",
        "--switching-profile",
        "sp1",
        "--switching-profile-member",
        "bd1:untagged",
        "--acl-in",
        "eth1=EDGE9",
    ])
    .await?;
    a.wait_pat(attached, &on_trunk, 30).await?;
    let rules3 = pat("compiled-acl", &[kv("acl", "EDGE9"), kv("rules", "3")]);
    let compiled = a.events.cursor();
    put_edge9(
        a,
        "d-lldp",
        "",
        &serde_json::json!({"name": "d-lldp", "action": "Deny", "ethertype": "lldp"}),
    )
    .await?;
    a.wait_pat(compiled, &rules3, 30).await?;
    b.provision(&["--lldp-transmit-interface", "eth1"]).await?;
    a.wait_state("/v1/acl/EDGE9", 60, |acl| {
        rule_of(acl, "d-lldp").is_some_and(|r| r["packets"].as_u64() > Some(0))
    })
    .await?;
    let detached = a.events.cursor();
    a.provision(&["--acl-in", "eth1="]).await?;
    a.wait_pat(detached, &off_trunk, 30).await?;
    b.provision(&["--no-lldp-transmit-interface", "eth1"])
        .await?;
    a.provision(&["--link-interface", "eth1", "--delete-switching-profile"])
        .await?;
    w.unlink_veths().await;
    Ok(())
}

/// Step 5g (#2064), `EDGE10`: default permit. `p-udp-rl` permits UDP from
/// router-b at 800000 bit/s (100 kB/s), burst 20000; `p-est-rl` does the same
/// for TCP `established` to port 5001 (two kernel filters, one police). Both
/// IPv4, disjoint: 1 level, 3 filters + 2 defaults = 5.
fn compiled_10() -> Pat {
    pat(
        "compiled-acl",
        &[kv("acl", "EDGE10"), kv("rules", "2"), kv("filters", "5")],
    )
}

/// Router-b's `n` UDP datagrams of `payload` bytes to router-a, back to back
/// (one perl process, bound to the VRF like step 5d).
async fn udp_flood(w: &World, n: u32, payload: u32, gap: &str) -> anyhow::Result<()> {
    let script = format!(
        "use Socket; socket(my $s, AF_INET, SOCK_DGRAM, 0); \
         setsockopt($s, SOL_SOCKET, 25, \"{RLFA_VRF}\") or die \"bind: $!\"; \
         my $d = sockaddr_in(9, inet_aton(\"{IP_A}\")); \
         for (1..{n}) {{ send($s, \"x\" x {payload}, 0, $d) or die \"send: $!\"; {gap} }}"
    );
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, "router-b", &["perl", "-e", &script])
        .await
        .context("router-b UDP flood failed")
        .map(drop)
}

/// `(conforming packets, conforming bytes, dropped packets)` of `rule` in `GET /v1/acl/EDGE10`.
fn limited(acl: &serde_json::Value, rule: &str) -> Option<(u64, u64, u64)> {
    let r = rule_of(acl, rule)?;
    Some((
        r["packets"].as_u64()?,
        r["bytes"].as_u64()?,
        r["rate_dropped_packets"].as_u64()?,
    ))
}

async fn rate_limit(w: &World) -> anyhow::Result<()> {
    log("step 5g (#2064): EDGE10, rate-limit on a UDP rule: conforming and dropped counters");
    let a = w.a()?;
    let (compiled, attached, ended) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&["--acl-default", "EDGE10=permit", "--acl-in", "eth0=EDGE10"])
        .await?;
    let tx = format!("/v1/transactions/{REST_TX}");
    let _ = a.rest(Method::DELETE, &tx, None).await;
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    for (name, extra) in [
        ("p-udp-rl", r#""protocol":"udp""#),
        (
            "p-est-rl",
            r#""protocol":"tcp","established":true,"destination_port":"5001""#,
        ),
    ] {
        let rule = format!(
            r#"{{"name":"{name}","action":"Permit",{extra},"source":"{IP_B}/32","rate_limit":800000,"rate_limit_burst":20000}}"#
        );
        a.rest_expect(
            Method::PUT,
            &format!("{tx}/acl/EDGE10/rule/{name}"),
            Some(&rule),
            200,
        )
        .await?;
    }
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    a.wait_pat(compiled, compiled_10(), 30).await?;
    a.wait_pat(
        attached,
        pat(
            "acl-attached",
            &[
                kv("interface", "eth0"),
                kv("direction", "in"),
                kv("acl", "EDGE10"),
            ],
        ),
        30,
    )
    .await?;

    // One police per rule: the TCP rule's two filters bind one action, so
    // three filters hold two distinct police indices.
    let shown = w
        .dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-a",
            &[
                "sh",
                "-c",
                "for c in 1000 1001; do tc filter show dev eth0 ingress chain $c 2>/dev/null; done; true",
            ],
        )
        .await?;
    let idx: Vec<&str> = shown
        .lines()
        .filter(|l| l.contains("police 0x"))
        .filter_map(|l| l.split_whitespace().nth(4))
        .collect();
    let distinct: std::collections::BTreeSet<_> = idx.iter().collect();
    anyhow::ensure!(
        idx.len() == 3 && distinct.len() == 2,
        "police indices {idx:?} in {shown}"
    );

    log("step 5g: below the rate every packet conforms and none is dropped");
    udp_flood(w, 5, 100, "select(undef,undef,undef,0.2);").await?; // pace: stimulus spacing
    let acl = a
        .wait_state("/v1/acl/EDGE10", 30, |acl| {
            limited(acl, "p-udp-rl").is_some_and(|l| l.0 >= 5)
        })
        .await?;
    anyhow::ensure!(
        limited(&acl, "p-udp-rl") == Some((5, 640, 0)),
        "below the rate: {acl}"
    );

    log("step 5g: a flood far above the rate drops the excess, conforming + dropped = sent");
    let start = Instant::now();
    udp_flood(w, 500, 1000, "").await?;
    let acl = a
        .wait_state("/v1/acl/EDGE10", 30, |acl| {
            limited(acl, "p-udp-rl").is_some_and(|l| l.0 + l.2 >= 505)
        })
        .await?;
    let elapsed = start.elapsed().as_secs();
    let (ok, bytes, dropped) = limited(&acl, "p-udp-rl").context("no p-udp-rl")?;
    anyhow::ensure!(ok + dropped == 505 && dropped > 0, "flood: {acl}");
    // The bucket holds the burst and refills at 100 kB/s: generous bound.
    let bound = 640 + 20_000 + 100_000 * (elapsed + 2) + 1028;
    anyhow::ensure!(bytes <= bound, "conforming {bytes} B over {bound} B: {acl}");
    let r = rule_of(&acl, "p-udp-rl").context("no p-udp-rl")?;
    anyhow::ensure!(
        r["rate_dropped_bytes"].as_u64() == Some(dropped * 1028),
        "dropped bytes: {r}"
    );
    anyhow::ensure!(
        limited(&acl, "p-est-rl") == Some((0, 0, 0)),
        "the TCP rule saw nothing: {acl}"
    );

    log("step 5g: clear acl counters resets both counters");
    a.rest_expect(Method::POST, "/v1/acl/EDGE10/counters/clear", None, 200)
        .await?;
    a.wait_state("/v1/acl/EDGE10", 30, |acl| {
        limited(acl, "p-udp-rl").is_some_and(|l| l.0 < ok)
    })
    .await?;
    a.assert_bgp_held(ended).await?;
    let detached = a.events.cursor();
    a.provision(&["--acl-in", "eth0="]).await?;
    a.wait_pat(detached, acl_detached(), 30).await
}

pub async fn acl(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    // A hold-time change restarts the session (`diff_peers`).
    let est = a.count_established();
    a.provision(&["--hold-time", HOLD_TIME]).await?;
    a.wait_established_after(est, 60).await?;

    // The rules match router-b's address, not port 179: who opened the
    // session (so which side owns port 179) is collision resolution's
    // choice, and router-a's REST API (from the harness host) must stay
    // reachable through every step.
    log("step 1: EDGE (default permit, p-bgp, p-icmp) on eth0 in: the session stays");
    let (compiled, attached, ended) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&[
        "--acl-default",
        "EDGE=permit",
        "--acl-rule",
        &format!("EDGE,p-bgp,permit,tcp,{IP_B}/32,any,any"),
        "--acl-rule",
        "EDGE,p-icmp,permit,icmp,any,any,any",
        "--acl-in",
        "eth0=EDGE",
    ])
    .await?;
    a.wait_pat(compiled, compiled_1(), 30).await?;
    a.wait_pat(attached, acl_attached(), 30).await?;
    a.assert_bgp_held(ended).await?;

    log("step 2: d-bgp inserted before p-bgp: the session drops, show acl counts it");
    let (compiled, ended) = (a.events.cursor(), a.events.cursor());
    put_d_bgp(a, "before=p-bgp", false).await?;
    a.wait_pat(compiled, compiled_2(), 30).await?;
    a.wait_ms_ended(ended, 60).await?;
    check_counters(a).await?;
    check_clear(a).await?;

    log("step 2a (#663): nos-acld stops and restarts: the drop keeps holding");
    let (started, detached, est, compiled) = (
        a.events.cursor(),
        a.events.cursor(),
        a.count_established(),
        a.events.cursor(),
    );
    w.dock
        .signal_process("router-a", "nos-acld", "-INT")
        .await?;
    a.wait_pat(started, starting(), 60).await?;
    a.wait_pat(compiled, compiled_2(), 30).await?;
    assert_still_blocked(a, est).await?;
    anyhow::ensure!(
        a.count_pat(detached, acl_detached()) == 0,
        "stopping nos-acld detached a filter"
    );

    log("step 2b: d-bgp logs: router-b's retries show as acl log lines");
    let (compiled, logged) = (a.events.cursor(), a.events.cursor());
    put_d_bgp(a, "before=p-bgp", true).await?;
    a.wait_pat(compiled, compiled_2(), 30).await?;
    // The kernel samples one packet in 100 (#699): the session's few retries
    // would rarely log, so router-b opens 800 TCP connections to router-a
    // (each a denied SYN; P(none sampled) = 0.99^800, under 0.04%). Router-b's
    // address sits in its VRF, so a plain `/dev/tcp` connect from the default
    // netns is "Network is unreachable" and sends nothing (#933): perl binds
    // each socket to the VRF device (SO_BINDTODEVICE = 25; root: `CAP_NET_RAW`). The new chain
    // lands a moment after `compiled`: repeat until a line shows.
    let script = format!(
        "use Socket; use Fcntl; my @s; for (1..800) {{ \
         socket(my $f, AF_INET, SOCK_STREAM, 0) or next; \
         setsockopt($f, SOL_SOCKET, 25, \"{RLFA_VRF}\") or die \"bind: $!\"; \
         fcntl($f, F_SETFL, O_NONBLOCK); \
         connect($f, sockaddr_in(179, inet_aton(\"{IP_A}\"))); push @s, $f }} {HOLD_2}"
    );
    for _ in 0..6 {
        w.dock
            .in_netns(NETNS_HELPER_IMAGE, "router-b", &["perl", "-e", &script])
            .await
            .context("router-b SYN burst failed")?;
        if a.count_pat(logged, logged_line()) > 0 {
            break;
        }
    }
    a.wait_pat(logged, logged_line(), 30).await?;

    log("step 3: d-bgp moved after p-bgp: the session comes back");
    let (est, compiled) = (a.count_established(), a.events.cursor());
    put_d_bgp(a, "after=p-bgp", false).await?;
    a.wait_pat(compiled, compiled_3(), 30).await?;
    a.wait_established_after(est, 60).await?;

    log("step 4: acl in removed: detached, the session stays");
    let (detached, ended) = (a.events.cursor(), a.events.cursor());
    a.provision(&["--acl-in", "eth0="]).await?;
    a.wait_pat(detached, acl_detached(), 30).await?;
    a.assert_bgp_held(ended).await?;

    log("step 5: EDGE2, disjoint rules packed into one level, a shadowed and a trailing rule");
    let mut flags = vec!["--acl-default".to_string(), "EDGE2=permit".to_string()];
    let mut rule = |spec: String| flags.extend(["--acl-rule".to_string(), format!("EDGE2,{spec}")]);
    for (i, net) in (0..4)
        .flat_map(|o| {
            [
                format!("198.51.{}.0/25", 100 + o),
                format!("198.51.{}.128/25", 100 + o),
            ]
        })
        .enumerate()
    {
        rule(format!("u{i},deny,udp,any,{net},any"));
    }
    rule("t1,deny,tcp,any,any,1000-2000".into());
    rule("t2,deny,tcp,any,any,3000-4000".into());
    rule("p-bgp,permit,tcp,any,any,179".into());
    rule("shadowed,deny,udp,any,198.51.100.0/26,any".into());
    rule("trailing,permit,any,any,any,any".into());
    flags.extend(["--acl-in".to_string(), "eth0=EDGE2".to_string()]);
    let (compiled, attached, ended) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    a.provision(&flags).await?;
    a.wait_pat(compiled, compiled_5(), 30).await?;
    a.wait_pat(attached, attached_5(), 30).await?;
    a.assert_bgp_held(ended).await?;
    let detached = a.events.cursor();
    a.provision(&["--acl-in", "eth0="]).await?;
    a.wait_pat(detached, acl_detached(), 30).await?;

    fragments(w).await?;

    dscp_ttl(w).await?;

    l2_keys(w).await?;

    trunk(w).await?;

    nd_permit(w).await?;

    rate_limit(w).await?;

    log("step 6: flowspec (#561): a drop rule ends the session, show counts it");
    // No cleanup: the runner resets the lab before the next unit (#1763).
    flowspec(&w.dock, a).await
}

/// `flowspec-dataplane` (#562): the destination of every rule, router-a's
/// own address, so router-g's probes arrive on its `eth0`. Not port 8080:
/// that is the REST API the harness drives router-a through.
const FSD_DEST: Addr = Addr("10.50.0.2/32");
const FSD_TCP_PORT: &str = "9999";
const FSD_UDP_PORT: &str = "9998";
/// nos-provision's default BGP instance, the `instance` of every push.
const FSD_INSTANCE: &str = "r1";

/// `flowspec applied` with `n` rules on router-a's `eth0`.
fn fsd_applied(n: usize) -> Pat {
    pat(
        "flowspec-applied",
        &[kv("interface", "eth0"), kv("rules", &n.to_string())],
    )
}

/// `gobgp global rib <verb> -a ipv4-flowspec match <m> [then <then>]`.
fn fsd_rule(verb: &str, m: &[&str], then: &[&str]) -> Vec<String> {
    let mut args = vec!["global", "rib", verb, "-a", "ipv4-flowspec", "match"];
    args.extend_from_slice(m);
    if verb == "add" {
        args.push("then");
        args.extend_from_slice(then);
    }
    args.into_iter().map(str::to_string).collect()
}

/// Sends `script` (a bash `/dev/tcp` or `/dev/udp` probe) from router-g
/// until `GET /v1/flowspec`'s row whose actions contain `action` counts a
/// packet; that row.
async fn fsd_counted(w: &World, script: &str, action: &str) -> anyhow::Result<serde_json::Value> {
    let a = w.a()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        // A dropped SYN would retry for minutes: `timeout` bounds it. The
        // exit code is the probe's, refused or timed out, and is ignored.
        w.dock
            .exec("router-g", &["timeout", "2", "bash", "-c", script])
            .await?;
        let body = a
            .rest_expect(Method::GET, "/v1/flowspec", None, 200)
            .await?;
        let rows: serde_json::Value = serde_json::from_str(&body)?;
        let row = rows.as_array().and_then(|r| {
            r.iter().find(|r| {
                r["actions"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == action))
            })
        });
        if let Some(row) = row.filter(|r| r["packets"].as_u64() > Some(0)) {
            return Ok(row.clone());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "no flowspec rule with '{action}' counted a packet: {body}"
        );
    }
}

/// Whether a `GET /v1/flowspec` row's actions contain `action`.
pub(crate) fn fsd_has(row: &serde_json::Value, action: &str) -> bool {
    row["actions"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x == action))
}

/// Polls `GET /v1/flowspec` (30 s) until `ok` holds for its rows.
pub(crate) async fn fsd_rows_until(
    a: &Router,
    what: &str,
    ok: impl Fn(&[serde_json::Value]) -> bool,
) -> anyhow::Result<Vec<serde_json::Value>> {
    let v = a
        .wait_state("/v1/flowspec", 30, |v| {
            v.as_array().is_some_and(|rows| ok(rows))
        })
        .await
        .with_context(|| what.to_string())?;
    Ok(v.as_array().cloned().unwrap_or_default())
}

/// `nos-acld` holds the rule with action `first` ahead of the one with
/// `then`, in its row order (the order it enforces, #1902).
pub(crate) async fn fsd_order(a: &Router, first: &str, then: &str) -> anyhow::Result<()> {
    fsd_rows_until(a, &format!("'{first}' ahead of '{then}'"), |rows| {
        let at = |x| rows.iter().position(|r| fsd_has(r, x));
        matches!((at(first), at(then)), (Some(i), Some(j)) if i < j)
    })
    .await
    .map(|_| ())
}

/// `show bgp flowspec` over REST must contain `want`.
async fn fsd_show_contains(a: &Router, want: &str) -> anyhow::Result<()> {
    let body = a
        .rest_expect(Method::GET, "/v1/bgp/flowspec", None, 200)
        .await?;
    anyhow::ensure!(
        body.contains(want),
        "show bgp flowspec lacks {want}: {body}"
    );
    Ok(())
}

/// `flowspec-dataplane` (#562): GoBGP (router-g) originates flowspec rules
/// to router-a, whose `nos-bgpd` validates them (a covering unicast route
/// from GoBGP too), pushes the valid best ones to `nos-acld`, which installs
/// them on `eth0` (`flowspec` set on it): a TCP drop counts router-g's
/// probes, a rate limit (police) counts its UDP, a packet-length rule is
/// unsupported, and withdrawing them clears `eth0`.
pub async fn flowspec_dataplane(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let base = a.events.cursor();
    log("router-a: a flowspec peer-group toward GoBGP, flowspec on eth0");
    let flags = |on: &str| {
        crate::router::strings(&[
            "--address",
            &format!("{IP_A}/24"),
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--peer-group",
            "pg-fs",
            "--remote-as",
            &ASN_G.to_string(),
            "--peer",
            IP_G.s(),
            "--flowspec",
            "--flowspec-interface",
            &format!("eth0={on}"),
            // Step 6 (#1984): a destination behind router-b, through router-a.
            "--static-route",
            &format!("{FSR_DEST}/32"),
            "--static-gateway",
            IP_B.s(),
        ])
    };
    a.provision_flags(&flags("on")).await?;
    super::bgp::start_gobgp(
        w,
        &[
            "ipv4-unicast",
            "ipv6-unicast",
            "ipv4-flowspec",
            "ipv6-flowspec",
        ],
    )
    .await?;
    let a = w.a()?;
    a.wait_peer_established(base, IP_G.s(), 60).await?;
    // RFC 8955 section 6: the rules' destination needs a unicast route from
    // the same originator. The connected route stays the one installed.
    super::bgp::gobgp(w, &["global", "rib", "add", "-a", "ipv4", SUBNET.s()]).await?;

    log("step 1: drop TCP from router-g: installed, counted, shown");
    let tcp = [
        "destination",
        FSD_DEST.s(),
        "source",
        &format!("{IP_G}/32"),
        "protocol",
        "tcp",
        "destination-port",
        &format!("=={FSD_TCP_PORT}"),
    ];
    let applied = a.events.cursor();
    super::bgp::gobgp_owned(w, fsd_rule("add", &tcp, &["discard"])).await?;
    a.wait_pat(applied, fsd_applied(1), 60).await?;
    let probe = format!("echo > /dev/tcp/{IP_A}/{FSD_TCP_PORT}");
    let row = fsd_counted(w, &probe, "rate 0 bytes/s").await?;
    anyhow::ensure!(
        row["instance"] == FSD_INSTANCE && row["unsupported"].is_null(),
        "drop rule: {row}"
    );
    fsd_show_contains(a, "\"dataplane\":\"installed\"").await?;

    log("step 2: rate-limit UDP: a police filter that counts");
    let udp = [
        "destination",
        FSD_DEST.s(),
        "protocol",
        "udp",
        "destination-port",
        &format!("=={FSD_UDP_PORT}"),
    ];
    let applied = a.events.cursor();
    super::bgp::gobgp_owned(w, fsd_rule("add", &udp, &["rate-limit", "1000"])).await?;
    a.wait_pat(applied, fsd_applied(2), 60).await?;
    let probe = format!("echo x > /dev/udp/{IP_A}/{FSD_UDP_PORT}");
    fsd_counted(w, &probe, "rate 1000 bytes/s").await?;

    log("step 3: a packet-length rule is unsupported, logged and shown");
    let len = ["destination", FSD_DEST.s(), "packet-length", "==64"];
    let unsupported = pat(
        "flowspec-rule-unsupported",
        &[
            kv("instance", FSD_INSTANCE),
            kv("flow", ""),
            kv("reason", "packet length: no flower key"),
        ],
    );
    let base = a.events.cursor();
    super::bgp::gobgp_owned(w, fsd_rule("add", &len, &["discard"])).await?;
    a.wait_pat(base, &unsupported, 60).await?;
    fsd_show_contains(a, "unsupported (packet length: no flower key)").await?;

    log("step 3b: a rule ahead of the UDP one: inserted in order, changed, withdrawn (#1902)");
    // A source makes it sort ahead of the UDP rule (RFC 8955 section 5.1):
    // nos-bgpd sends it as a change list that names the rule it goes before.
    let ahead = [
        "destination",
        FSD_DEST.s(),
        "source",
        &format!("{IP_G}/32"),
        "protocol",
        "udp",
    ];
    super::bgp::gobgp_owned(w, fsd_rule("add", &ahead, &["rate-limit", "2000"])).await?;
    fsd_order(a, "rate 2000 bytes/s", "rate 1000 bytes/s").await?;
    super::bgp::gobgp_owned(w, fsd_rule("add", &ahead, &["rate-limit", "3000"])).await?;
    fsd_order(a, "rate 3000 bytes/s", "rate 1000 bytes/s").await?;
    fsd_rows_until(a, "the old action gone", |rows| {
        !rows.iter().any(|r| fsd_has(r, "rate 2000 bytes/s"))
    })
    .await?;
    super::bgp::gobgp_owned(w, fsd_rule("del", &ahead, &[])).await?;
    fsd_rows_until(a, "the inserted rule withdrawn", |rows| {
        !rows.iter().any(|r| fsd_has(r, "rate 3000 bytes/s"))
            && rows.iter().any(|r| fsd_has(r, "rate 1000 bytes/s"))
    })
    .await?;

    log("step 4: nos-acld is killed: nos-bgpd reconnects and re-pushes, rules count again");
    let reconnect = pat("acl-push-connected", &[]);
    let (rebase, applied) = (a.events.cursor(), a.events.cursor());
    w.dock.kill_process("router-a", "nos-acld").await?;
    let a = w.a()?;
    a.wait_pat(rebase, &reconnect, 60).await?;
    a.wait_pat(applied, fsd_applied(2), 60).await?;
    let probe = format!("echo > /dev/tcp/{IP_A}/{FSD_TCP_PORT}");
    fsd_counted(w, &probe, "rate 0 bytes/s").await?;
    let a = w.a()?;
    fsd_show_contains(a, "\"dataplane\":\"installed\"").await?;

    log("step 5: GoBGP withdraws every rule: eth0 is cleared");
    let cleared = a.events.cursor();
    for m in [&tcp[..], &udp[..], &len[..]] {
        super::bgp::gobgp_owned(w, fsd_rule("del", m, &[])).await?;
    }
    a.wait_pat(cleared, fsd_applied(0), 60).await?;
    a.wait_state("/v1/flowspec", 30, |v| {
        v.as_array().is_some_and(Vec::is_empty)
    })
    .await
    .context("rules left after the withdrawal")?;

    fsr_redirect(w).await
}

/// Step 6 of `flowspec-dataplane` (#1984): a destination behind router-a
/// (a loopback of router-b, reached through a static route), the VRFs a
/// redirect names and their blackholes.
// Outside every lab subnet: 10.60.0.1 is lab 1's host gateway, the harness's REST address.
const FSR_DEST: &str = "10.99.0.1";
const FSR_PORT: &str = "9997";
const FSR_DEST6: &str = "2001:db8:60::1";
/// VRF slots follow the names (`pbr::slots`): `vrf-red` 192, `vrf-v6` 193;
/// `ip rule` pref = 500 + slot, mark = slot << 16.
const FSR_RED: (&str, &str, &str) = ("vrf-red", "692", "0xc00000/0xff0000");
const FSR_V6: (&str, &str, &str) = ("vrf-v6", "693", "0xc10000/0xff0000");
const FSR_V6_RT: &str = "[2001:db8::1]:7";

/// A VRF table importing `rt` (RFC 8955 section 7.4) whose one static is a
/// blackhole for `dest`.
fn fsr_vrf(
    c: &mut nos_proto::Config,
    (name, ..): (&str, &str, &str),
    rd: &str,
    rt: &str,
    dest: &str,
) {
    let gateway: std::net::IpAddr = if dest.contains(':') {
        "::".parse().unwrap()
    } else {
        "0.0.0.0".parse().unwrap()
    };
    c.static_routing_instances
        .push(nos_proto::StaticRoutingInstance {
            name: name.into(),
            routes: vec![nos_proto::StaticRoute {
                subnet: dest.parse().unwrap(),
                gateway,
                blackhole: true,
                ..Default::default()
            }],
        });
    c.routing_tables.push(nos_proto::RoutingTable {
        name: name.into(),
        static_routing_instance: Some(name.into()),
        vpn: nos_proto::schema::RoutingTableVpn {
            rd: Some(rd.into()),
            route_targets_import: vec![rt.into()],
            route_targets_export: vec!["65000:99".into()],
            bgp_instance: Some(FSD_INSTANCE.into()),
            ..Default::default()
        },
        ..Default::default()
    });
}

/// Router-g's TCP probe to `FSR_DEST`: the exit code (1: refused by
/// router-b, so the packet was forwarded; 124: dropped on the way).
async fn fsr_probe(w: &World) -> anyhow::Result<i64> {
    let script = format!("echo > /dev/tcp/{FSR_DEST}/{FSR_PORT}");
    let (code, _) = w
        .dock
        .exec("router-g", &["timeout", "3", "bash", "-c", &script])
        .await?;
    Ok(code)
}

/// Polls `fsr_probe` (30 s) until it exits with `want`.
async fn fsr_probe_until(w: &World, want: i64, what: &str) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let code = fsr_probe(w).await?;
        if code == want {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "{what}: probe exit {code}, want {want}"
        );
    }
}

/// Polls `ip [-6] rule show` on router-a (30 s) until a line has `pref:`,
/// the fwmark and `lookup <table>`; the table of `vrf` per REST.
async fn fsr_rule(
    w: &World,
    v6: bool,
    (vrf, pref, mark): (&str, &str, &str),
) -> anyhow::Result<()> {
    let table = super::leak::vrf_of(w.a()?, vrf).await?.1.to_string();
    let args: &[&str] = if v6 {
        &["ip", "-6", "rule", "show"]
    } else {
        &["ip", "rule", "show"]
    };
    crate::poll::until(
        30,
        &format!("'pref {pref} fwmark {mark} lookup {table}' in ip rule"),
        || async {
            let (_, rules) = w.dock.exec("router-a", args).await?;
            Ok(rules
                .lines()
                .any(|l| {
                    l.starts_with(&format!("{pref}:"))
                        && l.contains(&format!("fwmark {mark}"))
                        && l.trim_end().ends_with(&format!("lookup {table}"))
                })
                .then_some(()))
        },
    )
    .await
}

async fn fsr_redirect(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("step 6: redirect to a VRF (#1984): a destination behind router-a, two importing VRFs");
    // router-b owns the destination; router-g routes it through router-a and
    // router-a must not send an ICMP redirect that would bypass it.
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-b",
            &[
                "ip",
                "addr",
                "replace",
                &format!("{FSR_DEST}/32"),
                "dev",
                "lo",
            ],
        )
        .await?;
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-g",
            &[
                "ip",
                "route",
                "add",
                &format!("{FSR_DEST}/32"),
                "via",
                IP_A.s(),
            ],
        )
        .await?;
    w.dock
        .exec(
            "router-a",
            &[
                "sh",
                "-c",
                "for d in all default eth0; do echo 0 > /proc/sys/net/ipv4/conf/$d/send_redirects; done",
            ],
        )
        .await?;
    super::bgp::gobgp(w, &["global", "rib", "add", "-a", "ipv4", "10.99.0.0/24"]).await?;
    fsr_probe_until(w, 1, "router-b refuses: the packet is forwarded").await?;

    let pbr_up = pat("pbr-installed", &[]);
    let base = a.events.cursor();
    a.edit(|c| {
        fsr_vrf(c, FSR_RED, "65001:71", "65000:7", &format!("{FSR_DEST}/32"));
        fsr_vrf(
            c,
            FSR_V6,
            "65001:72",
            FSR_V6_RT,
            &format!("{FSR_DEST6}/128"),
        );
        Ok(())
    })
    .await?;
    a.wait_pat(base, &pbr_up, 60).await?;

    log("step 6a: redirect 65000:7 resolves to vrf-red: fwmark rule, probes die, counted");
    let rule = [
        "destination",
        &format!("{FSR_DEST}/32"),
        "source",
        &format!("{IP_G}/32"),
        "protocol",
        "tcp",
        "destination-port",
        &format!("=={FSR_PORT}"),
    ];
    super::bgp::gobgp_owned(w, fsd_rule("add", &rule, &["redirect", "65000:7"])).await?;
    let shown = "redirect rt 65000:7 (table vrf-red)";
    fsd_rows_until(w.a()?, shown, |rows| rows.iter().any(|r| fsd_has(r, shown))).await?;
    fsr_rule(w, false, FSR_RED).await?;
    fsr_probe_until(w, 124, "the redirect blackholes the destination").await?;
    let probe = format!("echo > /dev/tcp/{FSR_DEST}/{FSR_PORT}");
    fsd_counted(w, &probe, shown).await?;

    log("step 6b: the rule withdrawn: the probes are answered again");
    super::bgp::gobgp_owned(w, fsd_rule("del", &rule, &[])).await?;
    fsr_probe_until(w, 1, "forwarding resumes").await?;

    log("step 6c: a Route Target no VRF imports: shown, logged, not marked");
    let a = w.a()?;
    let unresolved = pat("flowspec-redirect-unresolved", &[kv("rt", "65000:9")]);
    let base = a.events.cursor();
    super::bgp::gobgp_owned(w, fsd_rule("add", &rule, &["redirect", "65000:9"])).await?;
    a.wait_pat(base, &unresolved, 60).await?;
    let shown = "redirect rt 65000:9: no vrf imports it";
    fsd_rows_until(a, shown, |rows| rows.iter().any(|r| fsd_has(r, shown))).await?;
    fsd_counted(w, &probe, shown).await?;
    anyhow::ensure!(
        fsr_probe(w).await? == 1,
        "an unresolved redirect must not blackhole"
    );
    super::bgp::gobgp_owned(w, fsd_rule("del", &rule, &[])).await?;

    log("step 6d: the IPv6-specific import [2001:db8::1]:7 is accepted and gets its own slot");
    // GoBGP encodes its IPv6 redirect with another sub-type than nos-bgpd
    // decodes (0x0b, not 0x0d), so the IPv6 rule itself is a unit test.
    fsr_rule(w, false, FSR_V6).await?;
    fsr_rule(w, true, FSR_V6).await
}
