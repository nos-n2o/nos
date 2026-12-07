//! IS-IS extensions against FRR (`router-f`), group `isis-ext` (#1967): the
//! point-to-point veth of `isis_frr.rs`, one phase per extension. State is
//! read from router-a's REST `show isis` views first, FRR's view second.

use reqwest::Method;
use serde_json::Value;

use super::frr::{frr_dump_on_err, frr_until};
use super::isis_frr::{
    frr_conf_t, nos_flags_p, p2p_up, present_at, route_row, rows, up_at, FRR_LO4, FRR_NET,
    SHOW_INTERFACES, SHOW_NEIGHBORS, SHOW_ROUTES,
};
use crate::router::{log, strings};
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
    fn frr_conf_signs_hellos_lsps_and_snps() {
        let c = frr_conf_auth(HELLO_OLD);
        assert!(c.contains(&format!("isis password md5 {HELLO_OLD}")));
        assert_eq!(c.matches("authenticate snp validate").count(), 2);
    }
}
