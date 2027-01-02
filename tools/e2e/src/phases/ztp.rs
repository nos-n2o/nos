//! `ztp` (#1841): a router with no config meets a DHCP server, a DNS server
//! and an HTTP/HTTPS file server (`nos-ztp-stub`), and applies what it fetches.
//! Self-contained: `router-z` starts with no seeded file, so no REST at first;
//! the first checks read `docker logs`, then REST once the applied config pins it.

use anyhow::{bail, Context as _};
use base64::Engine as _;
use reqwest::Method;

use super::thirdparty::tp_occurrences;
use crate::consts::*;
use crate::docker::ContainerSpec;
use crate::router::{log, seed_config, Router, Z};
use crate::world::World;

/// The hostname the applied config carries: what `GET /v1/config` must show.
const APPLIED_HOSTNAME: &str = "ztp-applied";
const WRONG_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One stub run: its flags, and what to wait for in router-z's log.
struct Case<'a> {
    name: &'a str,
    stub_args: Vec<String>,
}

fn config_b64(yaml: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(yaml)
}

fn stub_args(extra: &[&str], yaml: &str) -> Vec<String> {
    let mut a: Vec<String> = [
        "nos-ztp-stub",
        "--ip",
        IP_ZTP_STUB.s(),
        "--offer",
        IP_ZTP_OFFER.s(),
        "--config-b64",
    ]
    .map(String::from)
    .to_vec();
    a.push(config_b64(yaml));
    a.extend(extra.iter().map(|s| (*s).to_string()));
    a
}

/// A fresh stub and a fresh router with no config.
async fn start_case(w: &World, case: &Case<'_>) -> anyhow::Result<()> {
    log(format!("case {}", case.name));
    w.ensure_network().await?;
    w.dock.container_remove(Z.name).await;
    w.dock.container_remove(ZTP_STUB).await;
    start_stub(w, &case.stub_args).await?;
    start_router(w).await
}

async fn start_stub(w: &World, args: &[String]) -> anyhow::Result<()> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    w.dock
        .start_nos_tool(ZTP_STUB, NET, IP_ZTP_STUB.s(), &args, &[])
        .await?;
    wait_docker_log(w, ZTP_STUB, "ztp-stub up", 20)
        .await
        .map(drop)
}

async fn start_router(w: &World) -> anyhow::Result<()> {
    w.dock
        .start(&ContainerSpec {
            name: Z.name,
            network: NET,
            ip: Z.ip.s(),
            cmd: vec!["--logd-arg=--capacity=200000".to_string()],
            seed: None,
            memory: crate::docker::ROUTER_MEMORY,
        })
        .await
}

/// The state of a real router at first start: no address on the link, and a
/// strict reverse path filter. The kernel has no route to the DHCP server then,
/// and gives its answer to no UDP socket. Docker gives an address, so the
/// server starts only after that is gone.
async fn no_address(w: &World, args: &[String], url_saw: &str) -> anyhow::Result<()> {
    log("case no address on the link, rp_filter strict");
    w.dock.container_remove(Z.name).await;
    w.dock.container_remove(ZTP_STUB).await;
    start_router(w).await?;
    let script = "echo 1 > /proc/sys/net/ipv4/conf/all/rp_filter && \
                  echo 1 > /proc/sys/net/ipv4/conf/eth0/rp_filter && \
                  ip -4 addr flush dev eth0 && ip -4 addr show dev eth0 && ip -4 route";
    let left = w
        .dock
        .in_netns(NETNS_HELPER_IMAGE, Z.name, &["sh", "-c", script])
        .await?;
    if !left.trim().is_empty() {
        bail!("{}: an address or a route is left: {left}", Z.name);
    }
    start_stub(w, args).await?;
    // No REST: the applied config has no address for this link.
    let done = wait_docker_log(w, Z.name, "ztp: config applied", 90).await;
    let stub = w.dock.logs(ZTP_STUB).await?;
    done.with_context(|| format!("{ZTP_STUB}:\n{stub}"))?;
    if !stub.contains(url_saw) {
        bail!("{ZTP_STUB}: never saw '{url_saw}':\n{stub}");
    }
    Ok(())
}

async fn wait_docker_log(
    w: &World,
    container: &str,
    needle: &str,
    secs: u64,
) -> anyhow::Result<String> {
    // router-z has no REST yet in the refusal cases, so its own log is the only channel there.
    let logs = super::thirdparty::tp_wait_log(w, container, needle, secs).await?;
    log(format!("{container}: saw '{needle}'"));
    Ok(logs)
}

/// Router-z must log `needle` (the refusal), and no config was fetched or
/// applied the way `forbidden` says.
async fn refused(w: &World, needle: &str) -> anyhow::Result<String> {
    wait_docker_log(w, Z.name, needle, 90).await?;
    let logs = w.dock.logs(Z.name).await?;
    if logs.contains("ztp: config applied") {
        bail!("{}: applied a config it had to refuse", Z.name);
    }
    Ok(logs)
}

async fn json(z: &Router, path: &str) -> anyhow::Result<serde_json::Value> {
    let (status, body) = z.rest(Method::GET, path, None).await?;
    if status != 200 {
        bail!("{}: GET {path}: {status}: {body}", Z.name);
    }
    serde_json::from_str(&body).with_context(|| format!("GET {path}: {body}"))
}

/// The applied case: REST answers, the config is the file, the lease is gone.
async fn applied(w: &World, url: &str, stub_saw: &str) -> anyhow::Result<Router> {
    wait_docker_log(w, Z.name, "ztp: config applied", 90).await?;
    let z = Router::ready(&w.dock, Z).await?;
    let st = json(&z, "/v1/ztp").await?;
    if st["state"] != "applied"
        || st["url"] != url
        || !st["last_error"].is_null()
        || st["applied_at"].is_null()
    {
        bail!("{}: show ztp after applying: {st}", Z.name);
    }
    let cfg = json(&z, "/v1/config").await?;
    if cfg["hostname"] != APPLIED_HOSTNAME {
        bail!(
            "{}: running hostname {} is not the file's",
            Z.name,
            cfg["hostname"]
        );
    }
    let (code, saved) = w
        .dock
        .exec_root(Z.name, &["cat", "/var/lib/nos/configd/config.yaml"])
        .await?;
    if code != 0 || !saved.contains(&format!("hostname: {APPLIED_HOSTNAME}")) {
        bail!(
            "{}: the applied config is not saved: exit {code}: {saved}",
            Z.name
        );
    }
    // The lease and its default route are gone again (the kernel is the oracle).
    let (_, trie) = w
        .dock
        .exec_root(Z.name, &["cat", "/proc/net/fib_trie"])
        .await?;
    if trie.contains(IP_ZTP_OFFER.s()) {
        bail!(
            "{}: the leased address {} is still on a link",
            Z.name,
            IP_ZTP_OFFER.s()
        );
    }
    let (_, routes) = w
        .dock
        .exec_root(Z.name, &["cat", "/proc/net/route"])
        .await?;
    // Field 7 is the metric; the temporary default route had 4000 (0xFA0).
    if routes
        .lines()
        .skip(1)
        .any(|l| l.split_whitespace().nth(6) == Some("4000"))
    {
        bail!(
            "{}: the temporary default route is still there:\n{routes}",
            Z.name
        );
    }
    let stub = w.dock.logs(ZTP_STUB).await?;
    if !stub.contains(stub_saw) {
        bail!("{ZTP_STUB}: never saw '{stub_saw}':\n{stub}");
    }
    log(format!(
        "{}: applied, saved, lease and route removed",
        Z.name
    ));
    Ok(z)
}

pub async fn ztp(w: &mut World) -> anyhow::Result<()> {
    let mut cfg = seed_config(Z, None)?;
    cfg.hostname = APPLIED_HOSTNAME.into();
    let yaml = serde_norway::to_string(&cfg)?;
    let mut no_user = cfg.clone();
    no_user.users.clear();
    let no_user_yaml = serde_norway::to_string(&no_user)?;
    let name_url = format!("https://{ZTP_HOST}/ztp.yaml");
    let http_url = format!("http://{}/ztp.yaml", IP_ZTP_STUB.s());

    // https, a host name through the stub's DNS, the pin from option 224.
    start_case(
        w,
        &Case {
            name: "https",
            stub_args: stub_args(&["--scheme", "https", "--host-name", ZTP_HOST], &yaml),
        },
    )
    .await?;
    let z = applied(w, &name_url, "https GET /ztp.yaml").await?;
    let stub = w.dock.logs(ZTP_STUB).await?;
    if !stub.contains("dns A answered") {
        bail!("{ZTP_STUB}: the host name was not resolved through its DNS");
    }
    let offers = tp_occurrences(&stub, "dhcp offer");
    drop(z);

    // A second start: the file exists, so ZTP does not run.
    w.dock
        .exec_root(Z.name, &["rm", "-f", REST_CA_PATH])
        .await?;
    w.dock.restart(Z.name).await?;
    let z = Router::ready(&w.dock, Z).await?;
    let idle = crate::poll::until(20, "show ztp idle", || async {
        let st = json(&z, "/v1/ztp").await?;
        Ok((st["state"] == "idle").then(|| st["attempts"] == 0))
    })
    .await?;
    if !idle {
        bail!(
            "{}: show ztp after a second start is not idle with no attempt",
            Z.name
        );
    }
    if tp_occurrences(&w.dock.logs(ZTP_STUB).await?, "dhcp offer") != offers {
        bail!("{}: asked DHCP again after the config was saved", Z.name);
    }
    log("a second start does not run ZTP");

    // http, the file hash from option 225.
    start_case(
        w,
        &Case {
            name: "http",
            stub_args: stub_args(&["--scheme", "http", "--file-sha", "auto"], &yaml),
        },
    )
    .await?;
    applied(w, &http_url, "http GET /ztp.yaml").await?;

    let args = stub_args(&["--scheme", "http", "--file-sha", "auto"], &yaml);
    no_address(w, &args, "http GET /ztp.yaml").await?;

    // Refusals: the router stays unconfigured and says why.
    start_case(
        w,
        &Case {
            name: "wrong pin",
            stub_args: stub_args(&["--scheme", "https", "--spki", WRONG_HASH], &yaml),
        },
    )
    .await?;
    refused(w, "does not match the pinned key").await?;
    wait_docker_log(w, Z.name, "ztp: attempt failed", 5).await?;

    start_case(
        w,
        &Case {
            name: "http without a hash",
            stub_args: stub_args(&["--scheme", "http", "--file-sha", "none"], &yaml),
        },
    )
    .await?;
    refused(w, "http URL without a file hash").await?;
    // The refusal came before any fetch.
    if w.dock.logs(ZTP_STUB).await?.contains("http GET") {
        bail!("{ZTP_STUB}: the router fetched a URL it had to refuse");
    }

    start_case(
        w,
        &Case {
            name: "https without a pin",
            stub_args: stub_args(&["--scheme", "https", "--spki", "none"], &yaml),
        },
    )
    .await?;
    refused(w, "https URL without a certificate pin").await?;
    if w.dock.logs(ZTP_STUB).await?.contains("https GET") {
        bail!("{ZTP_STUB}: the router fetched a URL it had to refuse");
    }

    start_case(
        w,
        &Case {
            name: "hash mismatch",
            stub_args: stub_args(&["--scheme", "http", "--file-sha", WRONG_HASH], &yaml),
        },
    )
    .await?;
    refused(w, "does not match its SHA-256").await?;

    start_case(
        w,
        &Case {
            name: "no user in the file",
            stub_args: stub_args(&["--scheme", "https"], &no_user_yaml),
        },
    )
    .await?;
    refused(w, "config file defines no user").await?;

    // A router that already has a config (a seeded user) never asks.
    w.dock.container_remove(Z.name).await;
    w.dock.container_remove(ZTP_STUB).await;
    let args = stub_args(&["--scheme", "https"], &yaml);
    start_stub(w, &args).await?;
    w.start(Z, None, &[]).await?;
    let z = w.get(Z)?;
    crate::poll::until(20, "show ztp idle", || async {
        Ok((json(z, "/v1/ztp").await?["state"] == "idle").then_some(()))
    })
    .await?;
    if w.dock.logs(ZTP_STUB).await?.contains("dhcp offer") {
        bail!("{}: a configured router ran ZTP", Z.name);
    }
    log("a router with a user in its config never runs ZTP");

    w.remove(Z).await;
    w.dock.container_remove(ZTP_STUB).await;
    Ok(())
}
