//! IS-IS extensions against FRR (`router-f`), group `isis-ext` (#1967): the
//! point-to-point veth of `isis_frr.rs`, one phase per extension. State is
//! read from router-a's REST `show isis` views first, FRR's view second.

use reqwest::Method;
use serde_json::Value;

use super::frr::{frr_dump_on_err, frr_until};
use super::isis_frr::{
    frr_conf_t, isis_candidate, nos_flags_p, p2p_up, p2p_up_with, present_at, route_row, rows,
    up_at, FRR_LO4, FRR_LO6, FRR_NET, SHOW_INTERFACES, SHOW_NEIGHBORS, SHOW_RIB, SHOW_ROUTES,
};
use crate::router::{log, strings, Router};
use crate::world::World;

const SHOW_STATUS: &str = "/v1/isis/status";
/// The hello secret both sides start with, the one FRR moves to, and the
/// area/domain (LSP and SNP) secret.
const HELLO_OLD: &str = "e2e-isis-hello-one";
const HELLO_NEW: &str = "e2e-isis-hello-two";
const LSP_SECRET: &str = "e2e-isis-lsp-secret";
const AUTH_FAILED_IIH: &str = r#"isis authentication failed pdu="iih""#;
const ADJ_DOWN: &str = "isis adjacency down";

/// FRR's `frr.conf`: a passive loopback and a point-to-point circuit on eth1,
/// MD5 on hellos (`hello`) and on L1/L2 LSPs and SNPs (`LSP_SECRET`). FRR does
/// not sign SNPs unless told (`authenticate snp validate`); router-a drops
/// unsigned SNPs when a key is set.
fn frr_conf_auth(hello: &str) -> String {
    format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         interface lo\n ip address {FRR_LO4}\n ip router isis 1\n isis passive\nexit\n!\n\
         interface eth1\n no shutdown\n ip address 10.78.0.2/24\n ip router isis 1\n \
         isis circuit-type level-1-2\n isis network point-to-point\n \
         isis hello-interval 1\n isis hello-multiplier 3\n isis password md5 {hello}\nexit\n!\n\
         router isis 1\n net {FRR_NET}\n is-type level-1-2\n metric-style wide\n \
         area-password md5 {LSP_SECRET} authenticate snp validate\n \
         domain-password md5 {LSP_SECRET} authenticate snp validate\nexit\n"
    )
}

/// The `auth_failures` of circuit eth1 in a `show isis interfaces` reply.
fn iih_failures(v: &Value) -> Option<u64> {
    rows(v).into_iter().find(|r| r["interface"] == "eth1")?["auth_failures"].as_u64()
}

/// The two level counters of the first instance in a `show isis status` reply.
fn level_failures(v: &Value) -> (Option<u64>, Option<u64>) {
    let r = &v[0]["result"];
    (
        r["auth_failures_level_1"].as_u64(),
        r["auth_failures_level_2"].as_u64(),
    )
}

/// Both levels `Up`.
fn both_up(v: &Value) -> bool {
    up_at(v, "L1") && up_at(v, "L2")
}

/// Sets FRR's circuit password on eth1.
async fn frr_hello(w: &World, secret: &str) -> anyhow::Result<()> {
    frr_conf_t(
        w,
        &["interface eth1", &format!("isis password md5 {secret}")],
    )
    .await
}

/// `isis-auth-frr`, self-contained: RFC 5304 HMAC-MD5 on hellos (profile
/// key) and on L1/L2 LSPs and SNPs (area and domain keys) with FRR `isisd`:
/// the adjacency, the LSDB and the routes with matching keys and no failure;
/// a hello mismatch drops the adjacency and counts; a second key accepts
/// FRR's new secret before it is current (every key verifies), then the
/// switch holds without a flap; no secret in `GET /v1/config` nor the log.
/// FRR 10.7.1 `isisd` has only `clear` and `md5` passwords, so HMAC-SHA
/// (RFC 5310) is covered by the known-answer unit tests of `isis/src/auth.rs`.
pub async fn isis_auth_frr(w: &mut World) -> anyhow::Result<()> {
    let mut flags = nos_flags_p("e2e-isis", "level-1-2", "level-1-2", "point-to-point");
    flags.extend(strings(&[
        "--admin-key",
        &format!("isis-hello-1={HELLO_OLD}"),
        "--admin-key",
        &format!("isis-lsp={LSP_SECRET}"),
        "--isis-hello-key",
        "hmac-md5:isis-hello-1",
        "--isis-lsp-key",
        "hmac-md5:isis-lsp",
    ]));
    p2p_up(w, &frr_conf_auth(HELLO_OLD), flags).await?;
    let a = w.a()?;
    let steps = async {
        log("matching MD5 keys: Up on both levels, FRR's loopback routed, our LSP in FRR's LSDB");
        a.wait_state(SHOW_NEIGHBORS, 60, both_up).await?;
        a.wait_state(SHOW_ROUTES, 60, |v| route_row(v, FRR_LO4).is_some())
            .await?;
        frr_until(w, "show isis database", 60, |o| o.contains("nos-a.00-00")).await?;
        let v = a
            .wait_state(SHOW_INTERFACES, 10, |v| iih_failures(v).is_some())
            .await?;
        anyhow::ensure!(iih_failures(&v) == Some(0), "hello auth failures: {v}");
        let v = a
            .wait_state(SHOW_STATUS, 10, |v| level_failures(v).0.is_some())
            .await?;
        anyhow::ensure!(
            level_failures(&v) == (Some(0), Some(0)),
            "LSP/SNP auth failures: {v}"
        );

        log("FRR moves to another hello secret: the adjacency drops, the counter rises");
        let base = a.count_fresh(AUTH_FAILED_IIH).await;
        frr_hello(w, HELLO_NEW).await?;
        // hello 1 s x 3: down within the 3 s hold time.
        a.wait_state(SHOW_NEIGHBORS, 15, |v| !up_at(v, "L1") && !up_at(v, "L2"))
            .await?;
        a.wait_state(SHOW_INTERFACES, 10, |v| {
            iih_failures(v).is_some_and(|n| n > 0)
        })
        .await?;
        a.wait_new(AUTH_FAILED_IIH, base, 10).await?;

        log("rollover: key 2 holds FRR's new secret, key 1 stays current: FRR's hellos verify");
        a.provision(&["--admin-key", &format!("isis-hello-2={HELLO_NEW}")])
            .await?;
        a.edit(|c| {
            for p in c.isis_profiles.iter_mut().filter(|p| p.name == "e2e-isis") {
                let mut k2 = p.hello_authentication.keys[0].clone();
                k2.key_id = 2;
                k2.key = "isis-hello-2".into();
                k2.is_current = false;
                p.hello_authentication.keys.push(k2);
            }
            Ok(())
        })
        .await?;
        // FRR's hello is accepted: FRR is a neighbor again (not Up: it still
        // rejects ours, signed with key 1).
        a.wait_state(SHOW_NEIGHBORS, 30, |v| present_at(v, "L1"))
            .await?;
        let failures = |v: &Value| serde_json::json!(iih_failures(v));
        let before = a.snapshot(SHOW_INTERFACES, failures).await?;
        // timer: isis hello-interval 1s (five of FRR's hellos must all verify)
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        a.assert_unchanged(SHOW_INTERFACES, &before, failures)
            .await?;

        log("key 2 becomes current: Up, and no flap after");
        a.edit(|c| {
            for p in c.isis_profiles.iter_mut().filter(|p| p.name == "e2e-isis") {
                for k in &mut p.hello_authentication.keys {
                    k.is_current = k.key_id == 2;
                }
            }
            Ok(())
        })
        .await?;
        a.wait_state(SHOW_NEIGHBORS, 60, both_up).await?;
        let downs = a.count_fresh(ADJ_DOWN).await;
        // timer: isis hello-multiplier 3 x 1s (two hold times)
        a.assert_quiet(ADJ_DOWN, downs, 6).await?;
        a.assert_unchanged(SHOW_INTERFACES, &before, failures)
            .await?;

        log("no secret in GET /v1/config, nor in the log");
        let config = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
        anyhow::ensure!(config.contains("<hidden>"), "secrets not masked: {config}");
        for s in [HELLO_OLD, HELLO_NEW, LSP_SECRET] {
            anyhow::ensure!(!config.contains(s), "GET /v1/config holds a secret");
            anyhow::ensure!(a.count(s) == 0, "the log holds a secret");
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        let routers = [(w.a().expect("router-a"), "isis")];
        let cmds = [
            "show isis neighbor",
            "show isis interface detail",
            "show isis database",
        ];
        return Err(frr_dump_on_err(w, e, &cmds, &routers).await);
    }
    w.dock.container_remove("router-f").await;
    w.unlink_veth("eth1").await;
    Ok(())
}

// ---- RFC 6213 BFD and RFC 8706 graceful restart -------------------------

const BFD_WAIT: &str = "isis adjacency waiting for bfd";
const BFD_ADJ_DOWN: &str = "isis adjacency down: bfd session down";
const GR_ANNOUNCED: &str = "isis graceful restart: planned restart announced";
const GR_STARTED: &str = r#"isis graceful restart: started planned=true state="restarting""#;
const GR_DONE_SYNCED: &str = "isis graceful restart: done level=.* synced=true";
const GR_FINISHED: &str = "isis graceful restart: finished";
const GR_T3: &str = "isis graceful restart: t3 expired";
const GR_HELPING: &str = "isis graceful restart: helping neighbor";

/// FRR's `frr.conf` for the BFD and GR phases: a passive loopback (IPv4 and
/// IPv6) and a dual-stack point-to-point circuit on eth1 with hello
/// `hello` s x 3; `circuit` further eth1 lines.
fn frr_conf_p2p(hello: u16, circuit: &str) -> String {
    format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         interface lo\n ip address {FRR_LO4}\n ipv6 address {FRR_LO6}\n \
         ip router isis 1\n ipv6 router isis 1\n isis passive\nexit\n!\n\
         interface eth1\n no shutdown\n ip address 10.78.0.2/24\n ipv6 address fd00:78::2/64\n \
         ip router isis 1\n ipv6 router isis 1\n \
         isis circuit-type level-1-2\n isis network point-to-point\n \
         isis hello-interval {hello}\n isis hello-multiplier 3\n{circuit}exit\n!\n\
         router isis 1\n net {FRR_NET}\n is-type level-1-2\n metric-style wide\nexit\n"
    )
}

/// router-a's dual-stack point-to-point circuit, hello `hello` s x 3, plus `extra`.
fn nos_p2p(hello: u16, extra: &[&str]) -> Vec<String> {
    let mut f = nos_flags_p("e2e-isis", "level-1-2", "level-1-2", "point-to-point");
    if let Some(i) = f.iter().position(|x| x == "--isis-hello-interval") {
        f[i + 1] = hello.to_string();
    }
    f.extend(strings(&["--address6", "fd00:78::1/64"]));
    f.extend(strings(extra));
    f
}

/// The peers of the `Up` sessions in a `GET /v1/bfd/sessions` reply.
fn bfd_up_peers(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["state"] == "Up")
        .filter_map(|s| s["key"]["peer"].as_str().map(str::to_string))
        .collect()
}

/// Drops (or lifts) UDP 3784, IPv4 and IPv6, on router-a's eth1 ingress:
/// BFD dies, the IIHs (no IP) still pass.
async fn drop_bfd(w: &World, drop: bool) -> anyhow::Result<()> {
    use super::bfd::tc;
    if !drop {
        return tc(&w.dock, &["qdisc", "del", "dev", "eth1", "clsact"])
            .await
            .map(|_| ());
    }
    tc(&w.dock, &["qdisc", "add", "dev", "eth1", "clsact"]).await?;
    for (proto, sel) in [("ip", "ip"), ("ipv6", "ip6")] {
        tc(
            &w.dock,
            &[
                "filter", "add", "dev", "eth1", "ingress", "protocol", proto, "u32", "match", sel,
                "protocol", "17", "0xff", "match", sel, "dport", "3784", "0xffff", "action",
                "drop",
            ],
        )
        .await?;
    }
    Ok(())
}

async fn ext_dump(w: &World, e: anyhow::Error) -> anyhow::Error {
    let routers = [(w.a().expect("router-a"), "isis")];
    let cmds = [
        "show isis neighbor detail",
        "show bfd peers",
        "show isis database",
        "show isis route",
    ];
    frr_dump_on_err(w, e, &cmds, &routers).await
}

/// One BFD stage of `isis-bfd-frr`: both levels Up, a session to a peer
/// matching `peer` Up on both sides, then UDP 3784 dropped on router-a's
/// eth1 (IIHs still flow) takes the adjacency down by BFD within 10 s, far
/// below the 30 s hold; lifted, Up again with the session Up.
async fn bfd_stage(w: &World, family: &str, peer: impl Fn(&str) -> bool) -> anyhow::Result<()> {
    let a = w.a()?;
    let session_up = |v: &Value| bfd_up_peers(v).iter().any(|p| peer(p));
    a.wait_state(SHOW_NEIGHBORS, 90, both_up).await?;
    let s = a.wait_state("/v1/bfd/sessions", 60, session_up).await?;
    log(format!(
        "{family}: router-a's Up BFD sessions {:?}",
        bfd_up_peers(&s)
    ));
    frr_until(w, "show bfd peers", 30, |o| o.contains("Status: up")).await?;

    log(format!(
        "{family}: UDP 3784 dropped on router-a: BFD takes the adjacency down within 10 s"
    ));
    let down = a.count_fresh(BFD_ADJ_DOWN).await;
    drop_bfd(w, true).await?;
    let r = a.wait_new(BFD_ADJ_DOWN, down, 10).await;
    let lifted = drop_bfd(w, false).await;
    r?;
    lifted?;

    log(format!(
        "{family}: drop lifted: the session and both levels Up again"
    ));
    a.wait_state("/v1/bfd/sessions", 60, session_up).await?;
    a.wait_state(SHOW_NEIGHBORS, 90, both_up).await?;
    Ok(())
}

/// `isis-bfd-frr`, self-contained: BFD for IS-IS with FRR `isisd` + `bfdd`
/// (`isis bfd`), hello 10 s x 3 so the hold time (30 s) is far above BFD's
/// detection time. router-a sends TLV 148 for IPv4 and IPv6; FRR 10.7.1 sends
/// none, so RFC 6213 section 3 does not gate the adjacency (no `isis
/// adjacency waiting for bfd`, `bfd` null in REST) but a BFD Down still
/// takes it down (RFC 5882 section 4.1). The gate is unit-tested only. FRR
/// runs one session per adjacency, IPv6 (link-local) while the circuit has
/// `ipv6 router isis`, IPv4 once it is removed: each family's session gets
/// a drop/restore stage.
pub async fn isis_bfd_frr(w: &mut World) -> anyhow::Result<()> {
    let conf = frr_conf_p2p(10, " isis bfd\n");
    let flags = nos_p2p(
        10,
        &["--isis-bfd-profile", "fast", "--bfd-interval-ms", "300"],
    );
    p2p_up_with(w, &["isisd", "bfdd"], &conf, flags).await?;
    let a = w.a()?;
    let steps = async {
        log("IPv6 session (FRR's choice on a dual-stack circuit)");
        bfd_stage(w, "IPv6", |p| p.starts_with("fe80:")).await?;
        log("FRR without ipv6 router isis on eth1: an IPv4 session");
        frr_conf_t(w, &["interface eth1", "no ipv6 router isis 1"]).await?;
        // FRR picks the session's family when the adjacency comes up.
        let (code, out) = w
            .dock
            .exec("router-f", &["vtysh", "-c", "clear isis neighbor"])
            .await?;
        anyhow::ensure!(code == 0, "clear isis neighbor failed: {out}");
        bfd_stage(w, "IPv4", |p| p == "10.78.0.2").await?;
        // FRR lists no TLV 148: nothing gates the adjacency.
        a.assert_absent(BFD_WAIT, 0).await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        let _ = drop_bfd(w, false).await;
        return Err(ext_dump(w, e).await);
    }
    w.dock.container_remove("router-f").await;
    w.unlink_veth("eth1").await;
    Ok(())
}

/// Polls router-a's `rt1` page for FRR's loopback every 200 ms until `stop`;
/// `(polls, misses)`, a miss being a reply without the `Isis` candidate.
async fn watch_route(a: &Router, stop: &std::sync::atomic::AtomicBool) -> (u32, Vec<String>) {
    use std::sync::atomic::Ordering;
    let path = format!("{SHOW_RIB}?prefix={FRR_LO4}");
    let (mut polls, mut misses) = (0, Vec::new());
    while !stop.load(Ordering::Relaxed) {
        polls += 1;
        match a.rest_expect(Method::GET, &path, None, 200).await {
            Ok(body) => {
                let v: Value = serde_json::from_str(&body).unwrap_or_default();
                if isis_candidate(&v, FRR_LO4).is_none() {
                    misses.push(body);
                }
            }
            Err(e) => misses.push(e.to_string()),
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    (polls, misses)
}

/// The `restart_mode`/`restart_state` of a `show isis status` reply.
fn restart_of(v: &Value) -> (String, String) {
    let r = &v[0]["result"];
    let s = |k: &str| r[k].as_str().unwrap_or_default().to_string();
    (s("restart_mode"), s("restart_state"))
}

/// `isis-gr-frr`, self-contained: RFC 8706 against FRR `isisd`. FRR 10.7.1
/// has no IS-IS graceful restart (no `graceful-restart` command, TLV 211 not
/// handled): it neither helps nor restarts gracefully, so only our side is
/// proven. (1) router-a in mode `restarter`, `nos-isisd` gets SIGTERM: it
/// announces the planned restart, the watchdog respawns it, it starts in
/// state `restarting`, the adjacency comes back, both levels end `done
/// synced=true` and the restart finishes before T3; `rt1`'s `Isis` route to
/// FRR's loopback is there on every 200 ms poll. (2) Helper mode, FRR's
/// `isisd` killed: FRR sends no RR, so no `helping neighbor`, and router-a
/// recovers the adjacency and the route. Our hellos always carry TLV 211:
/// the adjacency proves FRR ignores it.
pub async fn isis_gr_frr(w: &mut World) -> anyhow::Result<()> {
    let conf = frr_conf_p2p(1, "");
    p2p_up(
        w,
        &conf,
        nos_p2p(1, &["--isis-graceful-restart", "restarter"]),
    )
    .await?;
    let a = w.a()?;
    let steps = async {
        a.wait_state(SHOW_NEIGHBORS, 60, both_up).await?;
        a.wait_rt1_candidate(FRR_LO4, "Isis", 60).await?;
        a.wait_state(SHOW_STATUS, 30, |v| {
            restart_of(v) == ("restarter".into(), "normal".into())
        })
        .await?;

        log("SIGTERM to nos-isisd (mode restarter): planned restart, the route never leaves rt1");
        let mut base = Vec::new();
        for p in [GR_ANNOUNCED, GR_STARTED, GR_DONE_SYNCED, GR_FINISHED, GR_T3] {
            base.push(a.count_fresh(p).await);
        }
        let stop = std::sync::atomic::AtomicBool::new(false);
        let restart = async {
            let r = async {
                w.dock
                    .signal_process("router-a", "nos-isisd", "-TERM")
                    .await?;
                a.wait_new(GR_ANNOUNCED, base[0], 10).await?;
                a.wait_new(GR_STARTED, base[1], 60).await?;
                a.wait_new(GR_FINISHED, base[3], 120).await?;
                a.wait_state(SHOW_NEIGHBORS, 60, both_up).await
            }
            .await;
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            r
        };
        let (r, (polls, misses)) = tokio::join!(restart, watch_route(a, &stop));
        r?;
        anyhow::ensure!(
            misses.is_empty(),
            "the Isis route left rt1 during the restart ({} of {polls} polls): {:?}",
            misses.len(),
            misses.first()
        );
        log(format!("route present on all {polls} polls"));
        anyhow::ensure!(
            a.count(GR_DONE_SYNCED) >= base[2] + 2,
            "both levels must end the restart synced"
        );
        a.assert_absent(GR_T3, base[4]).await?;
        a.wait_state(SHOW_STATUS, 30, |v| restart_of(v).1 == "normal")
            .await?;

        log("helper mode; FRR's isisd killed: no RR from FRR, router-a recovers");
        a.edit(|c| {
            for i in &mut c.isis_instances {
                i.graceful_restart.mode = nos_proto::schema::IsisRestartMode::Helper;
            }
            Ok(())
        })
        .await?;
        a.wait_state(SHOW_STATUS, 30, |v| restart_of(v).0 == "helper")
            .await?;
        let helping = a.count_fresh(GR_HELPING).await;
        w.dock.signal_process("router-f", "isisd", "-KILL").await?;
        a.wait_state(SHOW_NEIGHBORS, 15, |v| !both_up(v)).await?;
        a.wait_state(SHOW_NEIGHBORS, 90, both_up).await?;
        a.wait_rt1_candidate(FRR_LO4, "Isis", 60).await?;
        a.assert_absent(GR_HELPING, helping).await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        return Err(ext_dump(w, e).await);
    }
    w.dock.container_remove("router-f").await;
    w.unlink_veth("eth1").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn counters_are_read_from_the_rest_shape() {
        let i = json!([{"instance": "isis1", "result": [
            {"interface": "lo", "auth_failures": 9},
            {"interface": "eth1", "auth_failures": 2},
        ]}]);
        assert_eq!(iih_failures(&i), Some(2));
        let s = json!([{"instance": "isis1", "result":
            {"auth_failures_level_1": 0, "auth_failures_level_2": 4}}]);
        assert_eq!(level_failures(&s), (Some(0), Some(4)));
        assert_eq!(level_failures(&json!([])), (None, None));
    }

    #[test]
    fn bfd_and_restart_readers() {
        let s = json!([
            {"key": {"peer": "10.78.0.2"}, "state": "Up"},
            {"key": {"peer": "fe80::1"}, "state": "Down"},
        ]);
        assert_eq!(bfd_up_peers(&s), ["10.78.0.2"]);
        let st = json!([{"instance": "isis1", "result":
            {"restart_mode": "restarter", "restart_state": "normal"}}]);
        assert_eq!(restart_of(&st), ("restarter".into(), "normal".into()));
    }

    #[test]
    fn p2p_flags_and_conf() {
        let f = nos_p2p(10, &["--isis-bfd-profile", "fast"]);
        assert!(f
            .windows(2)
            .any(|w| w[0] == "--isis-hello-interval" && w[1] == "10"));
        assert!(f.iter().any(|x| x == "--isis-bfd-profile"));
        let c = frr_conf_p2p(10, " isis bfd\n");
        assert!(c.contains("isis hello-interval 10") && c.contains(" isis bfd\n"));
    }

    #[test]
    fn frr_conf_signs_hellos_lsps_and_snps() {
        let c = frr_conf_auth(HELLO_OLD);
        assert!(c.contains(&format!("isis password md5 {HELLO_OLD}")));
        assert_eq!(c.matches("authenticate snp validate").count(), 2);
    }
}
