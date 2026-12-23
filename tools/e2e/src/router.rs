//! One router container, provisioned and observed purely over its REST API.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context};
use clap::Parser;
use nos_proto::config_path::{field_segment, key_field};
use nos_proto::{BroadcastDomainOp, Config, ConfigOp, InterfaceOp, SubinterfaceOp, User, UserRole};
use nos_provision::{apply_bfd, build_ops, Args};
use reqwest::Method;
use serde_json::Value;

use crate::consts::*;
use crate::docker::{ContainerSpec, Dock};
use crate::events::Events;
use crate::lab::Addr;
use crate::logs::Logs;
use crate::rest::Rest;

/// While set, `--ospfv3-*-profile` keeps its additive meaning: `ospfv3-instance-id`
/// (#1280) runs two profiles on one attach point and re-sends the base flags.
// ponytail: process-wide (one phase runs at a time); a per-call flag if phases ever run in parallel.
static KEEP_OSPFV3_PROFILES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn keep_ospfv3_profiles(keep: bool) {
    KEEP_OSPFV3_PROFILES.store(keep, std::sync::atomic::Ordering::SeqCst);
}

/// An `--ospfv3-*-profile` flag used to replace the attach point's profile;
/// since #1278 the op only adds. Every phase before the second-instance one
/// (#1280) wants the old meaning, so empty the list before the add.
fn replace_ospfv3_profiles(config: &mut Config, op: &ConfigOp) {
    if KEEP_OSPFV3_PROFILES.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let list = match op {
        ConfigOp::Interface(InterfaceOp::AddOspfv3Profile { name, .. }) => config
            .interfaces
            .iter_mut()
            .find(|i| &i.name == name)
            .map(|i| &mut i.ospfv3_profiles),
        ConfigOp::Subinterface(SubinterfaceOp::AddOspfv3Profile { interface, tag, .. }) => config
            .interfaces
            .iter_mut()
            .find(|i| &i.name == interface)
            .and_then(|i| i.subinterfaces.iter_mut().find(|s| s.tag == *tag))
            .map(|s| &mut s.ospfv3_profiles),
        ConfigOp::BroadcastDomain(BroadcastDomainOp::AddOspfv3Profile { name, .. }) => config
            .broadcast_domains
            .iter_mut()
            .find(|d| &d.name == name)
            .map(|d| &mut d.ospfv3_profiles),
        _ => None,
    };
    if let Some(list) = list {
        list.clear();
    }
}

/// Daemon ticks a wait can sit behind (#2035): a state a daemon only learns on its own tick
/// (no config diff or event reaches it) shows up late by up to one tick. The failure bound of
/// every state or event wait is therefore never below `TICK_FLOOR_SECS`; a bound shorter than a
/// tick is a flake. `(daemon, source file, constant, seconds)`; a unit test reads each constant.
#[cfg(test)]
pub const DAEMON_TICKS: &[(&str, &str, &str, u64)] = &[
    ("nos-macsecd", "macsec/src/daemon.rs", "const TICK", 5),
    ("nos-fdbd", "fdb/src/fdb.rs", "pub const TICK", 60),
    (
        "nos-interfaced",
        "interface/src/reconcile.rs",
        "const REAPPLY_INTERVAL",
        10,
    ),
    (
        "nos-bgpd",
        "bgp/src/reconcile.rs",
        "const REAPPLY_INTERVAL",
        60,
    ),
    (
        "nos-lacpd",
        "lacp/src/reconcile.rs",
        "const REAPPLY_INTERVAL",
        60,
    ),
    (
        "nos-lldpd",
        "lldp/src/reconcile.rs",
        "const REAPPLY_INTERVAL",
        60,
    ),
    (
        "nos-acld",
        "acl/src/reconcile.rs",
        "const REAPPLY_INTERVAL",
        60,
    ),
    (
        "nos-ospfd",
        "ospf/src/reconcile.rs",
        "const REAPPLY_INTERVAL",
        60,
    ),
    (
        "nos-bfdd",
        "bfd/src/micro_sessions.rs",
        "const REAPPLY_INTERVAL",
        60,
    ),
    (
        "nos-radvd",
        "radv/src/reconcile.rs",
        "const REAPPLY_INTERVAL",
        10,
    ),
];

/// The smallest failure bound of a state or event wait: the longest daemon tick plus slack.
pub const TICK_FLOOR_SECS: u64 = 70;

pub fn log(msg: impl AsRef<str>) {
    eprintln!("[nos-e2e] {}", msg.as_ref());
}

/// Who a router is: its container name, address, and BGP identity toward its
/// (single) default peer. Phases with a different topology pass their own flags.
#[derive(Clone, Copy)]
pub struct Id {
    pub name: &'static str,
    pub ip: Addr,
    pub asn: u32,
    pub rid: &'static str,
    pub peer_ip: Addr,
    pub remote_as: u32,
}

pub const A: Id = Id {
    name: "router-a",
    ip: IP_A,
    asn: ASN_A,
    rid: RID_A,
    peer_ip: IP_B,
    remote_as: ASN_B,
};
pub const B: Id = Id {
    name: "router-b",
    ip: IP_B,
    asn: ASN_B,
    rid: RID_B,
    peer_ip: IP_A,
    remote_as: ASN_A,
};
/// router-c as `ospf-dr`/`route-server` provision it: its own AS, peering router-a.
pub const C: Id = Id {
    name: "router-c",
    ip: IP_C,
    asn: ASN_C,
    rid: RID_C,
    peer_ip: IP_A,
    remote_as: ASN_A,
};
/// `ospf-remote-lfa`'s fourth and fifth ring routers (BGP never used).
pub const D: Id = Id {
    name: "router-d",
    ip: IP_D,
    asn: ASN_C,
    rid: "4.4.4.4",
    peer_ip: IP_A,
    remote_as: ASN_A,
};
pub const E: Id = Id {
    name: "router-e",
    ip: IP_E,
    asn: ASN_C,
    rid: "5.5.5.5",
    peer_ip: IP_A,
    remote_as: ASN_A,
};
/// The `rest` phase's throwaway router.
pub const R: Id = Id {
    name: "router-r",
    ip: IP_R,
    asn: ASN_C,
    rid: RID_C,
    peer_ip: IP_A,
    remote_as: ASN_A,
};

/// The `ztp` phase's router: it boots with no config (#1841).
pub const Z: Id = Id {
    name: "router-z",
    ip: IP_Z,
    asn: ASN_C,
    rid: RID_C,
    peer_ip: IP_A,
    remote_as: ASN_A,
};

impl Id {
    /// The flags every provisioning starts from: one address on eth0 in `rt1`,
    /// one BGP instance/peer-group/peer.
    pub fn base_flags(&self) -> Vec<String> {
        strings(&[
            "--address",
            &format!("{}/24", self.ip),
            "--asn",
            &self.asn.to_string(),
            "--router-id",
            self.rid,
            "--remote-as",
            &self.remote_as.to_string(),
            "--peer",
            self.peer_ip.s(),
        ])
    }
}

/// Connect-retry for every peer-group the harness configures. The 120s default
/// leaves both sides Idle that long whenever a fresh start or a config change
/// loses RFC 4271 §6.8 collision resolution; a few seconds makes the retry —
/// and so every "session (re-)established" wait — fast.
const CONNECT_RETRY_SECS: &str = "1";

/// Hello and dead interval the harness gives every OSPF/OSPFv3 profile and
/// virtual link it creates without a timer (#1751): adjacencies form in a few
/// seconds instead of waiting out the product's 10/40 defaults.
fn fill_ospf_timers(config: &mut Config, known: &OspfKeys) {
    macro_rules! fill {
        ($t:expr) => {
            if $t.hello_interval.is_none() && $t.dead_interval.is_none() {
                $t.hello_interval = Some(OSPF_HELLO_SECS);
                $t.dead_interval = Some(OSPF_DEAD_SECS);
            }
        };
    }
    for i in &mut config.ospf_instances {
        for a in &mut i.areas {
            for p in &mut a.profiles {
                if !known
                    .v2
                    .contains(&(i.name.clone(), a.area_id.to_string(), p.name.clone()))
                {
                    fill!(p);
                }
            }
            for v in &mut a.virtual_links {
                fill!(v);
            }
        }
    }
    for i in &mut config.ospfv3_instances {
        for a in &mut i.areas {
            for p in &mut a.profiles {
                if !known
                    .v3
                    .contains(&(i.name.clone(), a.area_id.to_string(), p.name.clone()))
                {
                    fill!(p);
                }
            }
            for v in &mut a.virtual_links {
                fill!(v);
            }
        }
    }
}

/// `(instance, area, profile)` of every profile a config already has.
#[derive(Default)]
struct OspfKeys {
    v2: std::collections::HashSet<(String, String, String)>,
    v3: std::collections::HashSet<(String, String, String)>,
}

impl OspfKeys {
    fn of(config: &Config) -> Self {
        let mut k = Self::default();
        for i in &config.ospf_instances {
            for a in &i.areas {
                for p in &a.profiles {
                    k.v2.insert((i.name.clone(), a.area_id.to_string(), p.name.clone()));
                }
            }
        }
        for i in &config.ospfv3_instances {
            for a in &i.areas {
                for p in &a.profiles {
                    k.v3.insert((i.name.clone(), a.area_id.to_string(), p.name.clone()));
                }
            }
        }
        k
    }
}

fn with_fast_retry(flags: &mut Vec<String>) {
    flags.extend(strings(&["--connect-retry-time", CONNECT_RETRY_SECS]));
}

pub fn strings(s: &[&str]) -> Vec<String> {
    s.iter().map(|x| (*x).to_string()).collect()
}

fn parse(flags: &[String]) -> anyhow::Result<Args> {
    Args::try_parse_from(std::iter::once("nos-provision".to_string()).chain(flags.iter().cloned()))
        .context("parsing provisioning flags")
}

/// The config `id` boots with: `seed_flags` (`None`: the base ones) plus the
/// e2e user, the `rest-api` pin and fast connect-retry. `launch` seeds it and
/// the runner's reset (#1763) commits it back, so both share this one source.
pub fn seed_config(id: Id, seed_flags: Option<Vec<String>>) -> anyhow::Result<Config> {
    let mut flags = seed_flags.unwrap_or_else(|| id.base_flags());
    flags.extend(strings(&[
        "--user",
        &format!("{E2E_USER}={E2E_PASSWORD}"),
        "--rest-api-address",
        id.ip.s(),
        "--rest-api-port",
        &REST_PORT.to_string(),
    ]));
    with_fast_retry(&mut flags);
    let mut config = Config::default();
    let args = parse(&flags)?;
    for op in build_ops(&args)? {
        op.apply(&mut config)
            .map_err(|e| anyhow::anyhow!("seeding {}: {e}", id.name))?;
    }
    apply_bfd(&args, &mut config);
    fill_ospf_timers(&mut config, &OspfKeys::default());
    Ok(config)
}

/// Log-settle cap of a started or restarted router (#1757).
const BOOT_SETTLE: Duration = Duration::from_secs(10);

/// A REST API slower than this after launch is a failure (#1768): a boot that
/// waits on a 10 s tick shows at 9-12 s; a loaded runner stays under 3 s.
const REST_LIMIT: Duration = Duration::from_secs(6);

/// Fails a start whose REST API took longer than `REST_LIMIT`.
fn check_rest_limit(name: &str, rest: Duration) -> anyhow::Result<()> {
    anyhow::ensure!(
        rest <= REST_LIMIT,
        "{name}: REST ready after {:.1} s, over the {} s limit (a reconcile tick on the boot path? #1768)",
        rest.as_secs_f64(),
        REST_LIMIT.as_secs()
    );
    Ok(())
}

/// A log wait longer than this is reported (warn only, #1963).
const SLOW_WAIT: Duration = Duration::from_secs(30);

/// Runs `attempt` every 250ms until it succeeds; its last error once `limit`
/// is over.
pub(crate) async fn poll<T, E>(
    limit: Duration,
    mut attempt: impl AsyncFnMut() -> Result<T, E>,
) -> Result<T, E> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        match attempt().await {
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            done => return done,
        }
    }
}

/// The timing line of a router start; `rest` and `settled` both count from launch.
fn ready_line(name: &str, rest: Duration, settled: Duration) -> String {
    format!(
        "{name}: REST ready after {:.1} s, logs settled after {:.1} s",
        rest.as_secs_f64(),
        settled.saturating_sub(rest).as_secs_f64()
    )
}

pub struct Router {
    pub id: Id,
    pub logs: Logs,
    /// The typed event stream (`GET /v1/events`, #2035).
    pub events: Events,
    pub rest: Rest,
}

impl Router {
    pub fn name(&self) -> &'static str {
        self.id.name
    }

    /// Attaches to a router that is already running (its REST API is pinned).
    /// The REST CA is read out of the container — the one trusted channel to
    /// it — since a client verifies the API against exactly that.
    pub async fn attach(dock: &Dock, id: Id) -> anyhow::Result<Self> {
        let ca = Self::fetch_rest_ca(dock, id.name).await?;
        let rest = Rest::new(id.ip.s(), REST_PORT, ca);
        Ok(Self {
            id,
            logs: Logs::follow(rest.clone()),
            events: Events::follow(rest.clone()),
            rest,
        })
    }

    /// `nos-watchdogd` publishes `rest-ca.crt` as it starts; a container that
    /// was only just started may not have it yet.
    async fn fetch_rest_ca(dock: &Dock, container: &str) -> anyhow::Result<Vec<u8>> {
        poll(Duration::from_secs(60), async || {
            match dock.exec(container, &["cat", REST_CA_PATH]).await {
                Ok((0, pem)) if pem.contains("BEGIN CERTIFICATE") => Ok(pem.into_bytes()),
                _ => Err(()),
            }
        })
        .await
        .map_err(|()| anyhow::anyhow!("{container}: {REST_CA_PATH} never appeared"))
    }

    /// Starts `id`'s container from a *seeded* config — `seed_flags` plus the
    /// `rest-api` pin, written to `/var/lib/nos/configd/config.yaml` before boot,
    /// because REST only exists once the config pins it. It does not wait: see
    /// [`Router::ready`]. `watchdog_args` go straight to `nos-watchdogd`;
    /// `memory` is the container's cap.
    pub async fn launch(
        dock: &Dock,
        id: Id,
        seed_flags: Option<Vec<String>>,
        watchdog_args: &[&str],
        memory: i64,
    ) -> anyhow::Result<()> {
        let yaml = serde_norway::to_string(&seed_config(id, seed_flags)?)?;

        // A big log buffer, so the backlog re-read after a reconnect is complete.
        // `nos-acld` watches a flowspec file the `acl` phase writes (#561).
        let mut cmd = strings(&[
            "--logd-arg=--capacity=200000",
            // #1769: no time namespace, a real step would move the host clock.
            "--ntpd-arg=--clock=noop",
            "--ntpd-arg=--min-poll-exp=2",
            "--ntpd-arg=--burst-secs=1",
            &format!("--acld-arg=--flowspec-file={FLOWSPEC_DIR}/{FLOWSPEC_FILE}"),
        ]);
        cmd.extend(strings(watchdog_args));
        log(format!("starting {} at {}", id.name, id.ip.s()));
        dock.start(&ContainerSpec {
            name: id.name,
            network: NET,
            ip: id.ip.s(),
            cmd,
            seed: Some(("configd/config.yaml", yaml.into_bytes())),
            memory,
        })
        .await
    }

    /// Attaches to a router that was just launched or rebooted and waits until
    /// its REST API answers and its boot log is read.
    pub async fn ready(dock: &Dock, id: Id) -> anyhow::Result<Self> {
        let since = Instant::now();
        let router = Self::attach(dock, id).await?;
        router.wait_ready().await?;
        let rest = since.elapsed();
        router.logs.settle(BOOT_SETTLE).await;
        log(ready_line(id.name, rest, since.elapsed()));
        check_rest_limit(id.name, rest)?;
        Ok(router)
    }

    async fn wait_ready(&self) -> anyhow::Result<()> {
        log(format!("waiting for {}'s REST API", self.name()));
        poll(Duration::from_secs(120), async || {
            match self.rest(Method::GET, "/v1/config", None).await {
                Ok((200, _)) => Ok(()),
                Ok((status, body)) => Err(format!("status {status}: {body}")),
                Err(e) => Err(format!("{e:#}")),
            }
        })
        .await
        .map_err(|last| {
            anyhow::anyhow!(
                "{}: REST API never came up on {}: last error: {last}",
                self.name(),
                self.rest.base()
            )
        })
    }

    /// One HTTPS call presenting the harness's own client certificate;
    /// `(status, body)`. Only a transport failure is an `Err`.
    pub async fn rest(
        &self,
        method: Method,
        path: &str,
        body: Option<&str>,
    ) -> anyhow::Result<(u16, String)> {
        let client = self.rest.client().await?;
        self.rest_with(&client, method, path, body).await
    }

    /// Like `rest`, over `client` — one presenting another certificate, or none
    /// (`Rest::anonymous`).
    pub async fn rest_with(
        &self,
        client: &reqwest::Client,
        method: Method,
        path: &str,
        body: Option<&str>,
    ) -> anyhow::Result<(u16, String)> {
        let (status, _, text) = self.rest_full(client, method, path, body, None).await?;
        Ok((status, text))
    }

    /// `rest_with` plus one extra request header (`If-Match`/`If-None-Match`),
    /// also returning the reply's `ETag`: `(status, etag, body)`.
    pub async fn rest_full(
        &self,
        client: &reqwest::Client,
        method: Method,
        path: &str,
        body: Option<&str>,
        extra: Option<(&str, &str)>,
    ) -> anyhow::Result<(u16, Option<String>, String)> {
        let mut req = client.request(method.clone(), format!("{}{path}", self.rest.base()));
        if let Some(b) = body {
            // RFC 7396 merge-patch for PATCH (#1151), plain JSON otherwise.
            let ctype = if let Some(("content-type", t)) = extra {
                t
            } else if method == Method::PATCH {
                "application/merge-patch+json"
            } else {
                "application/json"
            };
            req = req.header("content-type", ctype).body(b.to_string());
        }
        if let Some((name, value)) = extra.filter(|(n, _)| *n != "content-type") {
            req = req.header(name, value);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        Ok((status, etag, resp.text().await?))
    }

    /// `rest_full` with the harness's own certificate and `want` as the only
    /// accepted status; returns `(etag, body)`.
    pub async fn rest_expect_full(
        &self,
        method: Method,
        path: &str,
        body: Option<&str>,
        extra: Option<(&str, &str)>,
        want: u16,
    ) -> anyhow::Result<(Option<String>, String)> {
        let client = self.rest.client().await?;
        let (status, etag, text) = match self
            .rest_full(&client, method.clone(), path, body, extra)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                // #1975: which request stalled, and on how old a connection.
                let age = self.rest.connection_age().await;
                return Err(e.context(format!(
                    "{}: {method} {path} failed (pooled connection age {age:?})",
                    self.name()
                )));
            }
        };
        if status != want {
            bail!(
                "{}: {method} {path} {extra:?} -> {status} (want {want}): {text}",
                self.name()
            );
        }
        Ok((etag, text))
    }

    /// Waits up to `secs` for REST to answer again (any status; only a transport
    /// error means "not yet"). `nos-restd` rebinds its VRF listener on a 1 s
    /// tick after `nos-ribd` recreated the device (#1933).
    pub async fn wait_rest(&self, secs: u64) -> anyhow::Result<()> {
        poll(Duration::from_secs(secs), async || {
            self.rest(Method::GET, "/v1/version", None).await.map(drop)
        })
        .await
        .with_context(|| format!("{}: REST not back after {secs} s", self.name()))
    }

    /// Like `rest`, but any status other than `want` is an error.
    pub async fn rest_expect(
        &self,
        method: Method,
        path: &str,
        body: Option<&str>,
        want: u16,
    ) -> anyhow::Result<String> {
        let (status, text) = self.rest(method.clone(), path, body).await?;
        if status != want {
            bail!(
                "{}: {method} {path} -> {status} (want {want}): {text}",
                self.name()
            );
        }
        Ok(text)
    }

    /// Every prefix of `table` over REST, walking `pagination.next` from
    /// `?after=` until it is null (`GET /v1/routes/<table>` is paginated, #713).
    /// `limit` is the page size to ask for (`None`: the server default).
    pub async fn routes_walk(
        &self,
        table: &str,
        limit: Option<u32>,
    ) -> anyhow::Result<Vec<serde_json::Value>> {
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut query = Vec::new();
            if let Some(l) = limit {
                query.push(format!("limit={l}"));
            }
            if let Some(a) = &after {
                query.push(format!("after={a}"));
            }
            let path = format!("/v1/routes/{table}?{}", query.join("&"));
            let body = self.rest_expect(Method::GET, &path, None, 200).await?;
            let page: serde_json::Value = serde_json::from_str(&body)?;
            out.extend(page["items"].as_array().cloned().unwrap_or_default());
            match page["pagination"]["next"].as_str() {
                Some(n) => after = Some(n.to_string()),
                None => return Ok(out),
            }
        }
    }

    /// Every route of BGP instance `instance` over REST, walking
    /// `pagination.next` from `?after=` until it is null (`GET /v1/bgp/routes`
    /// is paginated, #722). `limit` is the page size to ask for.
    pub async fn bgp_routes_walk(
        &self,
        instance: &str,
        limit: Option<u32>,
    ) -> anyhow::Result<Vec<serde_json::Value>> {
        self.bgp_walk("/v1/bgp/routes", instance, limit).await
    }

    /// Every item of a paged BGP show endpoint (`/v1/bgp/routes`, `evpn`,
    /// `flowspec`, `vpnv4`, `vpnv6`; #722/#723) for `instance`, walking
    /// `pagination.next` until it is null. `path` may carry a query already
    /// (`/v1/bgp/vpnv4?rd=65001:2`), the walk appends its own parameters.
    pub async fn bgp_walk(
        &self,
        path: &str,
        instance: &str,
        limit: Option<u32>,
    ) -> anyhow::Result<Vec<serde_json::Value>> {
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut query = vec![format!("instance={instance}")];
            if let Some(l) = limit {
                query.push(format!("limit={l}"));
            }
            if let Some(a) = &after {
                query.push(format!("after={a}"));
            }
            let sep = if path.contains('?') { '&' } else { '?' };
            let path = format!("{path}{sep}{}", query.join("&"));
            let body = self.rest_expect(Method::GET, &path, None, 200).await?;
            let report: serde_json::Value = serde_json::from_str(&body)?;
            let page = &report[0]["result"];
            out.extend(page["items"].as_array().cloned().unwrap_or_default());
            match page["pagination"]["next"].as_str() {
                Some(n) => after = Some(n.to_string()),
                None => return Ok(out),
            }
        }
    }

    /// `routes_walk` of `rt1`, as the JSON array the old endpoint returned.
    async fn rt1_table(&self) -> anyhow::Result<serde_json::Value> {
        Ok(serde_json::Value::Array(
            self.routes_walk("rt1", None).await?,
        ))
    }

    /// Whether nos-ribd's `rt1` lists a `source` candidate (`"Ospf"`,
    /// `"Connected"`, …) for `prefix`, read over REST.
    pub async fn rt1_has(&self, prefix: &str, source: &str) -> anyhow::Result<bool> {
        let table = self.rt1_table().await?;
        Ok(table.as_array().into_iter().flatten().any(|p| {
            p["prefix"] == prefix
                && p["candidates"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|c| c["source"] == source)
        }))
    }

    /// How many prefixes nos-ribd's `rt1` lists with a `source` candidate.
    pub async fn rt1_count(&self, source: &str) -> anyhow::Result<usize> {
        let table = self.rt1_table().await?;
        Ok(table
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| {
                p["candidates"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|c| c["source"] == source)
            })
            .count())
    }

    /// Polls `GET path` every 250 ms for up to `secs` until `pred` holds on the
    /// JSON body (#1765): assert on state, not on a log line. A transport
    /// error or a non-200 reply is "not yet" (a daemon restart, a REST rebind),
    /// so it survives what the phase does. Returns the matching body; the
    /// timeout error carries the last reply.
    pub async fn wait_state(
        &self,
        path: &str,
        secs: u64,
        pred: impl Fn(&Value) -> bool,
    ) -> anyhow::Result<Value> {
        let secs = secs.max(TICK_FLOOR_SECS);
        let mut last = String::new();
        poll(Duration::from_secs(secs), async || {
            let reply = self.rest(Method::GET, path, None).await;
            judge(reply, &pred).map_err(|e| last = e)
        })
        .await
        .map_err(|()| {
            anyhow::anyhow!(
                "{}: GET {path} did not reach the expected state within {secs}s; last reply: {}",
                self.name(),
                last.chars().take(2000).collect::<String>()
            )
        })
    }

    /// Waits (up to 30s: nos-ribd re-reads nos-interfaced every 10s) until
    /// `rt1` lists `prefix` as a connected route.
    pub async fn wait_connected(&self, prefix: &str) -> anyhow::Result<()> {
        self.wait_rt1_candidate(prefix, "Connected", 30).await?;
        log(format!("{}: rt1 lists {prefix} as connected", self.name()));
        Ok(())
    }

    /// Waits (up to `secs`) until `rt1` lists an OSPF candidate for `prefix`.
    /// State, not an event (#1751): a restarted daemon that pushes the route
    /// ribd still holds may log no new "added route" line (hello 1 re-forms
    /// the adjacency before the old route is dropped).
    pub async fn wait_ospf_route_present(&self, prefix: &str, secs: u64) -> anyhow::Result<()> {
        self.wait_rt1_candidate(prefix, "Ospf", secs)
            .await
            .map(drop)
    }

    /// `wait_state` on `rt1`'s entry for exactly `prefix` (`?prefix=` filter,
    /// one page) until it has a `source` candidate.
    pub async fn wait_rt1_candidate(
        &self,
        prefix: &str,
        source: &str,
        secs: u64,
    ) -> anyhow::Result<Value> {
        self.wait_state(&format!("/v1/routes/rt1?prefix={prefix}"), secs, |v| {
            has_candidate(v, prefix, source)
        })
        .await
    }

    /// Waits (up to 90s) until `rt1` has had no OSPF candidate for `prefix`
    /// for `stable` consecutive seconds, read from nos-ribd over REST. A
    /// "removed route" log line alone is not enough: an ECMP next-hop set
    /// change also logs one, and an LSA can briefly bring a withdrawn stub
    /// back, so a later phase that re-adds the prefix and waits for a *new*
    /// install needs it really gone first.
    pub async fn wait_ospf_route_gone(&self, prefix: &str, stable: u64) -> anyhow::Result<()> {
        let mut gone_for = 0;
        for _ in 0..90 {
            let present = self.rt1_has(prefix, "Ospf").await?;
            gone_for = if present { 0 } else { gone_for + 1 };
            if gone_for >= stable {
                log(format!(
                    "{}: no ospf route to {prefix} for {stable}s",
                    self.name()
                ));
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        bail!(
            "{}: ospf route to {prefix} never went away for {stable}s",
            self.name()
        )
    }

    /// Puts the running config back to what `up` seeded (#1763), in one commit.
    /// The users are carried over from the running config (their stored
    /// hashes; re-sending the clear-text password would re-hash it).
    pub async fn reset_config(&self) -> anyhow::Result<()> {
        let seed = seed_config(self.id, None)?;
        self.edit(|c| {
            let users = std::mem::take(&mut c.users);
            *c = seed;
            c.users = users;
            Ok(())
        })
        .await
        .map(drop)
        .with_context(|| format!("{}: resetting the config", self.name()))
    }

    /// Applies one provisioning to the running config: open a transaction from
    /// the current config, edit it locally, `PUT` it back whole, commit.
    pub async fn provision<S: AsRef<str>>(&self, extra: &[S]) -> anyhow::Result<()> {
        let mut flags = self.id.base_flags();
        flags.extend(extra.iter().map(|s| s.as_ref().to_string()));
        self.provision_flags(&flags).await
    }

    /// Like `provision`, but with the complete flag list (for a phase whose
    /// base differs, e.g. a routed subinterface's own `--address`).
    pub async fn provision_flags(&self, flags: &[String]) -> anyhow::Result<()> {
        self.provision_flags_body(flags).await.map(drop)
    }

    /// Like `provision_flags`, returning the commit reply's JSON body
    /// (`{"committed": …, "warnings": […]}`).
    pub async fn provision_flags_body(&self, flags: &[String]) -> anyhow::Result<String> {
        let mut flags = flags.to_vec();
        with_fast_retry(&mut flags);
        log(format!("provisioning {}: {}", self.name(), flags.join(" ")));
        let args = Box::new(parse(&flags)?);
        let ops = build_ops(&args)?;
        // A pooled connection keeps the MSS of the old MTU (#1975): open new ones.
        let mtu = flags.iter().any(|f| f == "--mtu" || f == "--clear-mtu");
        if mtu {
            self.rest.drop_connections().await;
        }
        let body = self
            .edit(|config| {
                for op in &ops {
                    replace_ospfv3_profiles(config, op);
                    op.apply(config).map_err(|e| anyhow::anyhow!("{e}"))?;
                }
                apply_bfd(&args, config);
                Ok(())
            })
            .await;
        if mtu {
            self.rest.drop_connections().await;
        }
        body
    }

    /// Creates a user with its role in one commit. A role set by a second commit
    /// revokes the user (#1881) shortly after the commit reply, and a login
    /// already running by then is refused with 503 `login unavailable` (#2017).
    pub async fn add_user(&self, name: &str, password: &str, role: UserRole) -> anyhow::Result<()> {
        self.edit(|config| {
            config.users.push(User {
                name: name.into(),
                password: password.into(),
                role,
            });
            Ok(())
        })
        .await
        .map(drop)
    }

    /// Runs `f` against the running config inside a REST transaction. Every
    /// write carries the `ETag` of the previous reply as `If-Match` (RFC 9110
    /// §13.1.1), so a concurrent editor of the same transaction is a 412, not
    /// a silent overwrite.
    pub async fn edit(
        &self,
        f: impl FnOnce(&mut Config) -> anyhow::Result<()>,
    ) -> anyhow::Result<String> {
        let tx = "/v1/transactions/e2e";
        // A leftover transaction (a failed commit keeps it) would be resumed.
        let _ = self.rest(Method::DELETE, tx, None).await;
        let (etag, opened) = self
            .rest_expect_full(Method::POST, &format!("{tx}?base=current"), None, None, 201)
            .await?;
        let etag = etag.context("no ETag on the opened transaction")?;
        let snapshot: serde_json::Value = serde_json::from_str(&opened)?;
        let mut config: Config = serde_json::from_value(snapshot["config"].clone())
            .context("decoding the transaction's config")?;
        let known = OspfKeys::of(&config);
        f(&mut config)?;
        fill_ospf_timers(&mut config, &known);
        // A config that fits goes back in one PUT; a huge one (tens of
        // thousands of static routes) as whole-subsection PUTs (#754).
        let mut puts = Vec::new();
        plan_puts(&[], serde_json::to_value(&config)?, PUT_LIMIT, &mut puts)?;
        let mut etag = etag;
        for (path, body) in puts {
            let url = std::iter::once(tx.to_string())
                .chain(path.iter().map(|s| s.replace('/', "%2F")))
                .collect::<Vec<_>>()
                .join("/");
            let (new, _) = self
                .rest_expect_full(
                    Method::PUT,
                    &url,
                    Some(&serde_json::to_string(&body)?),
                    Some(("if-match", &etag)),
                    200,
                )
                .await?;
            etag = new.context("no ETag on the PUT reply")?;
        }
        self.rest_expect_full(
            Method::POST,
            &format!("{tx}/commit"),
            None,
            Some(("if-match", &etag)),
            200,
        )
        .await
        .map(|(_, body)| body)
    }

    // start-ok: a state fact (Full) true since attach; callers wait once per router
    /// Waits for the typed event "`protocol` neighbor `neighbor` on `link` reached Full"
    /// (any time since attach: like the log wait it replaces, #2035).
    pub async fn wait_ospf_full(
        &self,
        protocol: &str,
        link: &str,
        neighbor: &str,
    ) -> anyhow::Result<()> {
        self.events
            .next(
                crate::events::Cursor::START,
                &format!("{protocol} neighbor {neighbor} Full on {link}"),
                90,
                |e| {
                    matches!(&e.kind, nos_proto::EventKind::OspfNeighborFull { protocol: p, link: l, neighbor: n }
                        if p == protocol && l == link && n == neighbor)
                },
            )
            .await
            .map(drop)
    }

    /// Like [`Self::wait_ospf_full`], taking the link as the old log pattern spelled it
    /// (`link=eth0.0` or `link=broadcast-domain:x`).
    pub async fn wait_full(
        &self,
        protocol: &str,
        link: impl AsRef<str>,
        neighbor: impl AsRef<str>,
    ) -> anyhow::Result<()> {
        let link = link.as_ref();
        self.wait_ospf_full(
            protocol,
            link.strip_prefix("link=").unwrap_or(link),
            neighbor.as_ref(),
        )
        .await
    }

    // start-ok: any time since attach: the route is a state fact
    /// Waits for the typed `RouteChanged` event of `prefix` (any time since attach, like
    /// the log wait it replaces). `source` is matched inside the source name, `None`
    /// fields are not checked.
    pub async fn wait_route(
        &self,
        prefix: impl AsRef<str>,
        installed: bool,
        source: Option<&str>,
        next_hops: Option<u32>,
        backup: Option<bool>,
        discard: Option<bool>,
    ) -> anyhow::Result<()> {
        let prefix = prefix.as_ref();
        self.events
            .next(
                crate::events::Cursor::START,
                &format!("route {prefix} installed={installed}"),
                90,
                |e| {
                    matches!(&e.kind, nos_proto::EventKind::RouteChanged {
                        prefix: got, installed: inst, source: src, backup: bk, discard: dc, next_hops: nh, ..
                    } if (got == prefix || (!prefix.contains('/') && got.starts_with(&format!("{prefix}/")))) && *inst == installed
                        && source.is_none_or(|x| src.contains(x))
                        && next_hops.is_none_or(|x| *nh == x)
                        && backup.is_none_or(|x| *bk == x)
                        && discard.is_none_or(|x| *dc == x))
                },
            )
            .await
            .map(drop)
    }

    // start-ok: an LSA stays once flooded
    /// Waits for a typed `OspfLsa` event (any time since attach, like the log wait it
    /// replaces); `None` fields are not checked.
    pub async fn wait_lsa(
        &self,
        protocol: &str,
        op: nos_proto::LsaOp,
        lsa_type: Option<u32>,
        link_state_id: Option<&str>,
        advertising_router: Option<&str>,
        neighbor: Option<&str>,
    ) -> anyhow::Result<()> {
        self.wait_lsa_since(
            crate::events::Cursor::START,
            protocol,
            op,
            lsa_type,
            link_state_id,
            advertising_router,
            neighbor,
            90,
        )
        .await
    }

    /// Like [`Self::wait_lsa`], for events after `from` (a cursor taken before the
    /// stimulus, the typed twin of a baseline count) within `secs`.
    #[allow(clippy::too_many_arguments, reason = "one argument per event field")]
    pub async fn wait_lsa_since(
        &self,
        from: crate::events::Cursor,
        protocol: &str,
        op: nos_proto::LsaOp,
        lsa_type: Option<u32>,
        link_state_id: Option<&str>,
        advertising_router: Option<&str>,
        neighbor: Option<&str>,
        secs: u64,
    ) -> anyhow::Result<()> {
        self.events
            .next(
                from,
                &format!("{protocol} lsa {op:?} type {lsa_type:?}"),
                secs,
                |e| {
                    matches!(&e.kind, nos_proto::EventKind::OspfLsa {
                        protocol: p, op: o, lsa_type: t, link_state_id: id, advertising_router: adv, neighbor: n, ..
                    } if p == protocol && *o == op
                        && lsa_type.is_none_or(|x| *t == x)
                        && link_state_id.is_none_or(|x| id == x)
                        && advertising_router.is_none_or(|x| adv == x)
                        && neighbor.is_none_or(|x| n.as_deref() == Some(x)))
                },
            )
            .await
            .map(drop)
    }

    // start-ok: a neighbor state reached, once per phase
    /// Waits for a typed `OspfNeighborState` event (`state`: `init`, `two-way`, `down`);
    /// the link is taken as the old log pattern spelled it.
    pub async fn wait_neighbor_state(
        &self,
        protocol: &str,
        link: impl AsRef<str>,
        neighbor: impl AsRef<str>,
        state: &str,
    ) -> anyhow::Result<()> {
        let link = link.as_ref();
        let link = link.strip_prefix("link=").unwrap_or(link);
        let neighbor = neighbor.as_ref();
        self.events
            .next(
                crate::events::Cursor::START,
                &format!("{protocol} neighbor {neighbor} {state} on {link}"),
                90,
                |e| {
                    matches!(&e.kind, nos_proto::EventKind::OspfNeighborState {
                        protocol: got_p, link: got_l, neighbor: got_n, state: got_st
                    } if got_p == protocol && got_l == link && got_n.as_deref() == Some(neighbor) && got_st == state)
                },
            )
            .await
            .map(drop)
    }

    // start-ok: a role reached, once per phase
    /// Waits for a typed `OspfInterfaceRole` event; `dr` and `bdr` are checked when given.
    pub async fn wait_role(
        &self,
        protocol: &str,
        link: impl AsRef<str>,
        role: &str,
        dr: Option<&str>,
        bdr: Option<&str>,
    ) -> anyhow::Result<()> {
        let link = link.as_ref();
        let link = link.strip_prefix("link=").unwrap_or(link);
        self.events
            .next(
                crate::events::Cursor::START,
                &format!("{protocol} interface {link} became {role}"),
                90,
                |e| {
                    matches!(&e.kind, nos_proto::EventKind::OspfInterfaceRole {
                        protocol: got_p, link: got_l, role: got_r, dr: got_dr, bdr: got_bdr
                    } if got_p == protocol && got_l == link && got_r == role
                        && dr.is_none_or(|x| got_dr == x)
                        && bdr.is_none_or(|x| got_bdr.as_deref() == Some(x)))
                },
            )
            .await
            .map(drop)
    }

    /// Like [`Self::wait_ospf_full`], but only for events after `from` (a cursor taken
    /// before the stimulus, the typed twin of a baseline count).
    pub async fn wait_full_since(
        &self,
        from: crate::events::Cursor,
        protocol: &str,
        link: &str,
        neighbor: &str,
        secs: u64,
    ) -> anyhow::Result<()> {
        self.events
            .next(
                from,
                &format!("{protocol} neighbor {neighbor} Full on {link}"),
                secs,
                |e| {
                    matches!(&e.kind, nos_proto::EventKind::OspfNeighborFull {
                    protocol: got_p, link: got_l, neighbor: got_n
                } if got_p == protocol && got_l == link && got_n == neighbor)
                },
            )
            .await
            .map(drop)
    }

    /// Fails when the neighbor reached Full after `from`.
    pub fn assert_no_full_since(
        &self,
        from: crate::events::Cursor,
        protocol: &str,
        link: &str,
        neighbor: &str,
    ) -> anyhow::Result<()> {
        let n = self.events.count_since(from, |e| {
            matches!(&e.kind, nos_proto::EventKind::OspfNeighborFull {
                protocol: got_p, link: got_l, neighbor: got_n
            } if got_p == protocol && got_l == link && got_n == neighbor)
        });
        anyhow::ensure!(
            n == 0,
            "{}: {neighbor} reached Full {n} time(s) on {link}",
            self.name()
        );
        Ok(())
    }

    /// Waits for the typed route event `pat` describes after `from`.
    pub async fn wait_route_pat(
        &self,
        from: crate::events::Cursor,
        pat: &crate::events::RoutePat<'_>,
        secs: u64,
    ) -> anyhow::Result<()> {
        let secs = secs.max(TICK_FLOOR_SECS);
        self.events
            .next(
                from,
                &format!("route {} installed={}", pat.prefix, pat.installed),
                secs,
                |e| pat.matches(e),
            )
            .await
            .map(drop)
    }

    /// Fails when a route event `pat` describes came after `from`.
    pub fn assert_no_route_pat(
        &self,
        from: crate::events::Cursor,
        pat: &crate::events::RoutePat<'_>,
    ) -> anyhow::Result<()> {
        let n = self.events.count_since(from, |e| pat.matches(e));
        anyhow::ensure!(
            n == 0,
            "{}: {n} unexpected route event(s) for {}",
            self.name(),
            pat.prefix
        );
        Ok(())
    }

    /// Waits for the typed milestone `name` after `from` whose fields include every
    /// `(key, value)` of `want` (see `nos_log_client`: a `tracing` event with `evt = ".."`).
    pub async fn wait_ms(
        &self,
        from: crate::events::Cursor,
        name: &str,
        want: &[(String, String)],
        secs: u64,
    ) -> anyhow::Result<()> {
        let secs = secs.max(TICK_FLOOR_SECS);
        self.events
            .next(from, &format!("milestone {name} {want:?}"), secs, |e| {
                crate::events::milestone_matches(e, name, want)
            })
            .await
            .map(drop)
    }

    /// Waits for an `identity-pushed` milestone (the watchdog wrote an identity frame to a
    /// child) whose `crl_bytes` lies in `lo..=hi`.
    pub async fn wait_identity_pushed(
        &self,
        from: crate::events::Cursor,
        lo: u64,
        hi: u64,
        secs: u64,
    ) -> anyhow::Result<()> {
        self.events
            .next(from, &format!("identity pushed {lo}..={hi}"), secs, |e| {
                matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
                    if name == "identity-pushed"
                        && fields.iter().any(|(k, v)| k == "crl_bytes"
                            && v.parse::<u64>().is_ok_and(|n| (lo..=hi).contains(&n))))
            })
            .await
            .map(drop)
    }

    /// The session of this router stayed up since `from`, proven over a whole hold time:
    /// waits until the peer's KEEPALIVE count grew by 3 (a negotiated hold time is 3
    /// keepalive intervals), then fails on a `BgpSession` event that left Established
    /// after `from` (#2035: replaces `assert_quiet` on "session ended").
    pub async fn assert_bgp_held(&self, from: crate::events::Cursor) -> anyhow::Result<()> {
        self.wait_keepalives(3).await?;
        let n = self.events.count_since(from, session_lost);
        anyhow::ensure!(n == 0, "{}: {n} BGP session(s) were lost", self.name());
        Ok(())
    }

    /// Waits for a real session loss after `from` (not a RFC 4271 §6.8 collision, #2020).
    pub async fn wait_ms_ended(
        &self,
        from: crate::events::Cursor,
        secs: u64,
    ) -> anyhow::Result<()> {
        self.events
            .next(
                from,
                "a BGP session was lost",
                secs.max(TICK_FLOOR_SECS),
                session_lost,
            )
            .await
            .map(drop)
    }

    /// Waits until the KEEPALIVE count of the peer grew by `n` since this call.
    pub async fn wait_keepalives(&self, n: u64) -> anyhow::Result<()> {
        let keepalives = |v: &Value| -> Option<u64> {
            v.as_array()?
                .iter()
                .filter_map(|i| i["result"].as_array())
                .flatten()
                .filter_map(|p| p["msg_received"]["keepalive"].as_u64())
                .max()
        };
        let body = self
            .rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
            .await?;
        let k0 = keepalives(&serde_json::from_str(&body)?).unwrap_or(0);
        self.wait_state("/v1/bgp/summary", 60, |v| {
            keepalives(v).is_some_and(|k| k >= k0 + n)
        })
        .await
        .map(drop)
    }

    /// Fails when this router's `nos-ribd` removed a kernel route after `from`.
    pub fn assert_no_removed_route(&self, from: crate::events::Cursor) -> anyhow::Result<()> {
        let n = self.events.count_since(from, |e| {
            matches!(
                &e.kind,
                nos_proto::EventKind::RouteChanged {
                    installed: false,
                    ..
                }
            )
        });
        anyhow::ensure!(n == 0, "{}: {n} route(s) removed", self.name());
        Ok(())
    }

    /// `field` of the latest milestone `name` whose fields include `want`.
    pub fn last_ms_field(
        &self,
        name: &str,
        want: &[(String, String)],
        field: &str,
    ) -> Option<String> {
        self.events.last_field(name, want, field)
    }

    // start-ok: count helper: callers diff two counts
    /// Route events matching `q` since attach.
    pub fn count_route(&self, q: &crate::events::RouteQ) -> usize {
        self.events.count_q(crate::events::Cursor::START, q)
    }

    /// Waits until more than `was` route events matched `q` (a [`Self::count_route`] taken before).
    pub async fn wait_n_route(
        &self,
        q: &crate::events::RouteQ,
        was: usize,
        secs: u64,
    ) -> anyhow::Result<()> {
        crate::poll::until(
            secs.max(TICK_FLOOR_SECS),
            &format!("{}: route event {q:?}", self.name()),
            || async {
                self.events.check()?;
                Ok((self.count_route(q) > was).then_some(()))
            },
        )
        .await
    }

    /// Fails unless exactly `was` route events matched `q` (`assert_absent` twin).
    pub fn assert_count_route(&self, q: &crate::events::RouteQ, was: usize) -> anyhow::Result<()> {
        let n = self.count_route(q);
        anyhow::ensure!(
            n == was,
            "{}: route events {q:?}: {was} before, {n} now",
            self.name()
        );
        Ok(())
    }

    /// Waits for one event worth a match of `q` (a `Pat` or a `RouteQ`) after `from`.
    pub async fn wait_ev(
        &self,
        from: crate::events::Cursor,
        q: &dyn crate::events::EvQ,
        secs: u64,
    ) -> anyhow::Result<()> {
        crate::poll::until(
            secs.max(TICK_FLOOR_SECS),
            &format!("{}: {q:?}", self.name()),
            || async {
                self.events.check()?;
                Ok((self.events.count_ev(from, q) > 0).then_some(()))
            },
        )
        .await
    }

    // start-ok: count helper: callers diff two counts
    /// The events matching `q` since attach (a `Pat` or a `RouteQ`).
    pub fn count_ev(&self, q: &dyn crate::events::EvQ) -> usize {
        self.events.count_ev(crate::events::Cursor::START, q)
    }

    /// `assert_absent_after` on typed queries: waits for one more `marker` event than
    /// `marker_base`, then fails unless `q` still has `base` events (R2: one daemon's events are
    /// in one queue, so the marker proves a bad event would already be there).
    pub async fn assert_absent_after_q(
        &self,
        marker: &dyn crate::events::EvQ,
        marker_base: usize,
        q: &dyn crate::events::EvQ,
        base: usize,
    ) -> anyhow::Result<()> {
        crate::poll::until(
            60_u64.max(TICK_FLOOR_SECS),
            &format!("{}: marker {marker:?}", self.name()),
            || async {
                self.events.check()?;
                Ok((self.count_ev(marker) > marker_base).then_some(()))
            },
        )
        .await?;
        let n = self.count_ev(q);
        anyhow::ensure!(
            n == base,
            "{}: {q:?}: {base} before, {n} after the marker",
            self.name()
        );
        Ok(())
    }

    /// Fails unless exactly `was` events of the [`crate::events::Pat`] came since attach: the
    /// typed twin of `assert_absent(pattern, baseline)` (call it after the positive marker).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "a call site passes a temporary `pat(..)`"
    )]
    // start-ok: count helper: callers diff two counts
    pub fn assert_count_pat(&self, p: impl crate::events::AsPat, was: usize) -> anyhow::Result<()> {
        let (name, want) = p.parts();
        let n = self.count_pat(crate::events::Cursor::START, (name, want));
        anyhow::ensure!(
            n == was,
            "{}: {name} events: {was} before, {n} now",
            self.name()
        );
        Ok(())
    }

    /// Waits until `n` events of the [`crate::events::Pat`] came after `from`.
    pub async fn wait_n_pat(
        &self,
        from: crate::events::Cursor,
        p: impl crate::events::AsPat,
        n: usize,
        secs: u64,
    ) -> anyhow::Result<()> {
        let (name, want) = p.parts();
        crate::poll::until(
            secs.max(TICK_FLOOR_SECS),
            &format!("{n} {name} events"),
            || async {
                self.events.check()?;
                Ok((self.count_pat(from, (name, want)) >= n).then_some(()))
            },
        )
        .await
    }

    /// Waits for the first event of any of the `pats` after `from` (the typed twin of a BRE `\\|`).
    pub async fn wait_any_pat(
        &self,
        from: crate::events::Cursor,
        pats: &[&crate::events::Pat],
        secs: u64,
    ) -> anyhow::Result<()> {
        self.events
            .next(
                from,
                &format!("any of {pats:?}"),
                secs.max(TICK_FLOOR_SECS),
                |e| {
                    pats.iter()
                        .any(|(n, w)| crate::events::milestone_matches(e, n, w))
                },
            )
            .await
            .map(drop)
    }

    /// Fails when an event of the [`crate::events::Pat`] came after `from`: the typed twin of
    /// `assert_absent` (call it after the positive marker of the stimulus).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "takes a &Pat or a (name, fields) literal"
    )]
    pub fn assert_no_pat(
        &self,
        from: crate::events::Cursor,
        p: impl crate::events::AsPat,
    ) -> anyhow::Result<()> {
        let (name, want) = p.parts();
        let n = self.count_pat(from, (name, want));
        anyhow::ensure!(
            n == 0,
            "{}: {n} unexpected {name} event(s) {want:?}",
            self.name()
        );
        Ok(())
    }

    /// Waits for the BGP session with `peer` to reach Established after `from`.
    pub async fn wait_peer_established(
        &self,
        from: crate::events::Cursor,
        peer: &str,
        secs: u64,
    ) -> anyhow::Result<()> {
        self.events
            .next(
                from,
                &format!("session {peer} Established"),
                secs.max(TICK_FLOOR_SECS),
                |e| {
                    matches!(&e.kind, nos_proto::EventKind::BgpSession { peer: p, to, .. }
                    if p == peer && to == "Established")
                },
            )
            .await
            .map(drop)
    }

    /// How many events of the [`crate::events::Pat`] came after `from`.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "takes a &Pat or a (name, fields) literal"
    )]
    pub fn count_pat(&self, from: crate::events::Cursor, p: impl crate::events::AsPat) -> usize {
        let (name, want) = p.parts();
        self.events
            .count_since(from, |e| crate::events::milestone_matches(e, name, want))
    }

    /// `wait_ms` on a [`crate::events::Pat`].
    pub async fn wait_pat(
        &self,
        from: crate::events::Cursor,
        p: impl crate::events::AsPat,
        secs: u64,
    ) -> anyhow::Result<()> {
        let (name, want) = p.parts();
        self.wait_ms(from, name, want, secs).await
    }

    /// After a routing daemon restarted: waits for its initial route snapshot
    /// (`name`), and when that snapshot is empty (it drops the stale routes) for the
    /// table's next kernel apply, so a later "route present" read is the re-learned
    /// route, not the old one (#2035).
    pub async fn wait_snapshot_applied(
        &self,
        from: crate::events::Cursor,
        name: &str,
        secs: u64,
    ) -> anyhow::Result<()> {
        let m = self
            .events
            .next(from, &format!("milestone {name}"), secs, |e| {
                crate::events::milestone_matches(e, name, &[])
            })
            .await?;
        let empty = matches!(&m.ev.kind, nos_proto::EventKind::Milestone { fields, .. }
            if fields.iter().any(|(k, v)| k == "routes" && v == "0"));
        if !empty {
            return Ok(());
        }
        // Both daemons run in one container: `emitted_ms` orders their events.
        self.events
            .next(
                from,
                "rib-kernel-applied after the empty snapshot",
                secs,
                |e| {
                    e.emitted_ms >= m.ev.emitted_ms
                        && crate::events::milestone_matches(e, "rib-kernel-applied", &[])
                },
            )
            .await
            .map(drop)
    }

    /// Fails when the milestone `name` (fields `want`) came after `from`: the typed twin of
    /// `assert_absent` on a log line (#2035).
    pub fn assert_no_ms(
        &self,
        from: crate::events::Cursor,
        name: &str,
        want: &[(String, String)],
    ) -> anyhow::Result<()> {
        let n = self
            .events
            .count_since(from, |e| crate::events::milestone_matches(e, name, want));
        anyhow::ensure!(
            n == 0,
            "{}: {n} unexpected {name} event(s) {want:?}",
            self.name()
        );
        Ok(())
    }

    // start-ok: count helper: callers diff two counts
    /// How many times a BGP session of this router reached Established (typed
    /// `BgpSession` events since attach): the typed twin of counting the log line.
    pub fn count_established(&self) -> usize {
        self.events.count_since(crate::events::Cursor::START, |e| {
            matches!(&e.kind, nos_proto::EventKind::BgpSession { to, .. } if to == "Established")
        })
    }

    /// Waits until more sessions reached Established than `baseline`
    /// (a [`Self::count_established`] taken before the stimulus).
    pub async fn wait_established_after(&self, baseline: usize, secs: u64) -> anyhow::Result<()> {
        crate::poll::until(
            secs,
            &format!("{}: a new BGP session Established", self.name()),
            || async {
                self.events.check()?;
                Ok((self.count_established() > baseline).then_some(()))
            },
        )
        .await
    }

    /// Steady-state check on protocol time, not wall time (#2035): after `from`,
    /// waits for `hellos` accepted Hellos of `proto` (`ospf` or `ospfv3`; the
    /// daemon's own clock of the protocol), then fails when an event `bad` accepts
    /// came in that span. `secs` is only the failure bound.
    pub async fn quiet_over_hellos(
        &self,
        proto: &str,
        from: crate::events::Cursor,
        hellos: usize,
        secs: u64,
        bad: impl Fn(&nos_proto::TelemetryEvent) -> bool,
    ) -> anyhow::Result<()> {
        self.quiet_over_marker(&format!("{proto}-hello-accepted"), from, hellos, secs, bad)
            .await
    }

    /// Like [`Self::quiet_over_hellos`] with any milestone as the clock (for example
    /// `rib-kernel-applied`: every apply of the table to the kernel).
    pub async fn quiet_over_marker(
        &self,
        marker: &str,
        from: crate::events::Cursor,
        count: usize,
        secs: u64,
        bad: impl Fn(&nos_proto::TelemetryEvent) -> bool,
    ) -> anyhow::Result<()> {
        crate::poll::until(
            secs,
            &format!("{}: {count} {marker} events", self.name()),
            || async {
                self.events.check()?;
                let n = self
                    .events
                    .count_since(from, |e| crate::events::milestone_matches(e, marker, &[]));
                Ok((n >= count).then_some(()))
            },
        )
        .await?;
        let n = self.events.count_since(from, bad);
        anyhow::ensure!(
            n == 0,
            "{}: {n} unexpected event(s) during {count} {marker}",
            self.name()
        );
        Ok(())
    }

    /// "The daemon applied the config, then nothing happened" (#2051): waits for the first
    /// `ConfigCommitted` after `from` (commit N), then for `daemon`'s (`nos-bgpd`, a prefix of
    /// the event source) `config-applied` with commit >= N, and fails when an event `bad`
    /// accepts sits between `from` and that marker. One daemon's events are in one queue,
    /// so the marker proves its `bad` would already be there. `secs` is the failure bound.
    #[allow(
        dead_code,
        reason = "first callers land with the bgp.rs conversion (#2051)"
    )]
    pub async fn quiet_after_commit(
        &self,
        from: crate::events::Cursor,
        daemon: &str,
        secs: u64,
        bad: impl Fn(&nos_proto::TelemetryEvent) -> bool,
    ) -> anyhow::Result<()> {
        let c = self
            .events
            .next(from, "ConfigCommitted", secs, |e| {
                matches!(e.kind, nos_proto::EventKind::ConfigCommitted { .. })
            })
            .await?;
        let nos_proto::EventKind::ConfigCommitted { commit: n } = c.ev.kind else {
            unreachable!("matched above")
        };
        self.events
            .none_before(
                from,
                &format!("{daemon} config-applied commit>={n}"),
                secs,
                bad,
                |e| {
                    e.source.starts_with(daemon)
                        && matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
                        if name == "config-applied"
                            && fields.iter().any(|(k, v)| {
                                k == "commit" && v.parse::<u64>().is_ok_and(|v| v >= n)
                            }))
                },
            )
            .await
    }

    /// Waits until the peer's ROUTE-REFRESH limiter is back at its burst (`refresh_tokens`
    /// of `/v1/bgp/summary`, #2051): the next request will not be dropped. State, not time.
    #[allow(
        dead_code,
        reason = "first callers land with the bgp.rs conversion (#2051)"
    )]
    pub async fn wait_refresh_burst(&self, peer: &str) -> anyhow::Result<()> {
        self.wait_state("/v1/bgp/summary", 60, |v| {
            // `[{"instance": .., "result": [peer, ..]}, ..]`
            v.as_array().into_iter().flatten().any(|i| {
                i["result"].as_array().into_iter().flatten().any(|p| {
                    p["remote_address"].as_str() == Some(peer)
                        && p["refresh_tokens"].as_u64() == Some(2)
                })
            })
        })
        .await
        .map(drop)
    }

    /// No BGP session reaches Established over `dials` connect attempts of this router
    /// (`bgp-connect-attempt`, one per connect-retry interval, #2035); `secs` bounds the wait.
    pub async fn quiet_over_dials(
        &self,
        from: crate::events::Cursor,
        dials: usize,
        secs: u64,
    ) -> anyhow::Result<()> {
        self.quiet_over_marker("bgp-connect-attempt", from, dials, secs, |e| {
            matches!(&e.kind, nos_proto::EventKind::BgpSession { to, .. } if to == "Established")
        })
        .await
    }

    /// The sum of `lsu_floods` over every `proto` interface of this router (the
    /// `show <proto> interface` counter, #2035).
    pub async fn lsu_floods(&self, proto: &str) -> anyhow::Result<u64> {
        let body = self
            .rest_expect(Method::GET, &format!("/v1/{proto}/interfaces"), None, 200)
            .await?;
        let report: Value = serde_json::from_str(&body)?;
        Ok(report
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|inst| inst["result"].as_array().into_iter().flatten())
            .filter_map(|i| i["lsu_floods"].as_u64())
            .sum())
    }

    /// "Nothing flooded in steady state": the `lsu_floods` counter is the same before
    /// and after `hellos` accepted Hellos (the marker), instead of a quiet window.
    pub async fn assert_no_flood_over_hellos(
        &self,
        proto: &str,
        hellos: usize,
        secs: u64,
    ) -> anyhow::Result<()> {
        let before = self.lsu_floods(proto).await?;
        self.quiet_over_hellos(proto, self.events.cursor(), hellos, secs, |_| false)
            .await?;
        let after = self.lsu_floods(proto).await?;
        anyhow::ensure!(
            after == before,
            "{}: {proto} flooded {} LSU group(s) in steady state ({before} -> {after})",
            self.name(),
            after - before
        );
        Ok(())
    }

    // --- logs ---

    pub fn count(&self, pattern: &str) -> usize {
        self.logs.count(pattern)
    }

    /// The last `n` lines matching `pattern`, oldest first.
    pub fn tail(&self, pattern: &str, n: usize) -> Vec<String> {
        self.logs.tail(pattern, n)
    }

    /// `count` after the log store has gone quiet (#884): use for baselines so
    /// lines still in flight from a previous step are not counted as new.
    pub async fn count_fresh(&self, pattern: &str) -> usize {
        self.logs.barrier().await;
        self.count(pattern)
    }

    /// Asserts (#190) that the first `after` line past `after_baseline` came
    /// under `max_ms` after the latest `before` line (both from this
    /// router's own logs, so no cross-host clock).
    pub fn assert_delay_under(
        &self,
        (before, before_baseline): (&str, usize),
        (after, after_baseline): (&str, usize),
        max_ms: u64,
    ) -> anyhow::Result<()> {
        let Some(d) = self
            .logs
            .delay_ms(before, before_baseline, after, after_baseline)
        else {
            bail!(
                "{}: no '{before}' (past {before_baseline}, have {}) then '{after}' (past {after_baseline}, have {}) pair to time",
                self.name(),
                self.count(before),
                self.count(after)
            );
        };
        log(format!(
            "{}: '{after}' came {d}ms after '{before}'",
            self.name()
        ));
        if d >= max_ms {
            bail!(
                "{}: '{after}' took {d}ms (>= {max_ms}ms) after '{before}'",
                self.name()
            );
        }
        Ok(())
    }

    /// Daemon timestamp of the newest stored log line (0 if none): a mark to
    /// pass to `timeline_since` later.
    pub fn log_mark(&self) -> u64 {
        self.logs.stamp_of(".", None).unwrap_or(0)
    }

    /// `(ms since mark, "<router> <line>")` of every `pattern` match stamped at
    /// or after `mark`, once the log store has gone quiet.
    pub async fn timeline_since(&self, pattern: &str, mark: u64) -> Vec<(i64, String)> {
        self.logs.barrier().await;
        self.logs
            .matches_from(pattern, mark)
            .into_iter()
            .map(|(t, l)| {
                (
                    i64::try_from(t).unwrap_or(i64::MAX) - i64::try_from(mark).unwrap_or(0),
                    format!("{} {l}", self.name()),
                )
            })
            .collect()
    }

    /// Every lacp/interface line stamped at or after `from` (`+<ms>ms` from
    /// it, capped at 120): the context a failed LACP wait needs, since a
    /// pattern's own matches never show the dip that caused them (#1337).
    pub async fn lacp_dump(&self, from: u64) -> String {
        self.logs.barrier().await;
        let all = self
            .logs
            .matches_from("nos_lacp::\\|nos_interface\\|lacp \\|bond", from);
        let mut s = format!("\n{}: lacp/interface lines from +0ms:", self.name());
        for (t, l) in all.iter().take(120) {
            let _ = write!(s, "\n  +{}ms {l}", t.saturating_sub(from));
        }
        if all.len() > 120 {
            let _ = write!(s, "\n  and {} more", all.len() - 120);
        }
        s
    }

    /// Waits (up to 60s) for the pattern to appear at all.
    pub async fn wait(&self, pattern: &str) -> anyhow::Result<()> {
        self.wait_new(pattern, 0, 60).await
    }

    /// Waits until `GET /v1/bgp/summary` shows an Established peer (any peer).
    /// State-based, not log-based: a log-flooding phase evicts the
    /// "bgp session established" line from the ring while the session is up
    /// (#790). Peer-groups retry every `CONNECT_RETRY_SECS`, so a collision
    /// costs seconds.
    pub async fn established(&self) -> anyhow::Result<()> {
        self.wait_state("/v1/bgp/summary", 60, |v| {
            v.to_string().contains("\"state\":\"Established\"")
        })
        .await
        .map(drop)
    }

    /// Waits for more than `baseline` matches of the BRE `pattern`.
    pub async fn wait_new(&self, pattern: &str, baseline: usize, secs: u64) -> anyhow::Result<()> {
        log(format!(
            "{}: waiting for '{pattern}' baseline={baseline}",
            self.name()
        ));
        let started = tokio::time::Instant::now();
        if self
            .logs
            .wait_over(pattern, baseline, Duration::from_secs(secs))
            .await
        {
            let took = started.elapsed();
            if took > SLOW_WAIT {
                log(format!(
                    "{}: SLOW WAIT {:.1} s for '{pattern}' (a reconcile tick? #1963)",
                    self.name(),
                    took.as_secs_f64()
                ));
            }
            log(format!("{}: saw '{pattern}'", self.name()));
            Ok(())
        } else {
            bail!(
                "{}: no new log line matching '{pattern}' within {secs}s (baseline {baseline}); last matches: {:?}",
                self.name(),
                self.logs.tail(pattern, 3)
            )
        }
    }

    /// #1767: "`pattern` did not happen" proven by a positive marker instead of
    /// a window. Waits (60 s) for a new `marker` line past `marker_base` (a
    /// line the daemon logs only once it has processed the stimulus, or a
    /// marker sent after the stimulus through the same ordered channel), lets
    /// the log store go quiet, then counts `pattern` once.
    pub async fn assert_absent_after(
        &self,
        marker: &str,
        marker_base: usize,
        pattern: &str,
        baseline: usize,
    ) -> anyhow::Result<()> {
        self.wait_new(marker, marker_base, 60).await?;
        self.assert_absent(pattern, baseline).await
    }

    /// Adds the static `marker_prefix(n)` via `REDISTRIBUTE_GATEWAY` to `rt1`
    /// (#1767), leaving every redistribute rule as it is: the marker leaves
    /// this router only where the phase's own rules and policies export a
    /// static. Returns the prefix.
    pub async fn add_marker_static(&self, n: u8) -> anyhow::Result<String> {
        let prefix = marker_prefix(n);
        self.provision(&[
            "--static-route",
            &prefix,
            "--static-gateway",
            REDISTRIBUTE_GATEWAY.s(),
        ])
        .await?;
        Ok(prefix)
    }

    /// `assert_absent_after` once the marker was already awaited: no new
    /// `pattern` match past `baseline`, after the log store went quiet.
    pub async fn assert_absent(&self, pattern: &str, baseline: usize) -> anyhow::Result<()> {
        self.logs.barrier().await;
        let new = self.logs.matches_since(pattern, baseline);
        if new.is_empty() {
            return Ok(());
        }
        let origin = self
            .logs
            .stamp_of(pattern, baseline.checked_sub(1))
            .unwrap_or(0);
        let mut before = self.logs.tail(pattern, new.len() + 3);
        before.truncate(before.len().saturating_sub(new.len()));
        bail!(
            "{}",
            quiet_failure(
                self.name(),
                pattern,
                "after the stimulus was processed",
                origin,
                &new,
                &before
            )
        )
    }

    /// One `GET path`, reduced by `extract`: the snapshot `assert_unchanged`
    /// compares against (#1767).
    pub async fn snapshot(
        &self,
        path: &str,
        extract: impl Fn(&Value) -> Value,
    ) -> anyhow::Result<Value> {
        let body = self.rest_expect(Method::GET, path, None, 200).await?;
        Ok(extract(&serde_json::from_str(&body)?))
    }

    /// The same `snapshot` again, after the log store went quiet, must equal
    /// `before` (#1767): a REST counter that did not move, checked once the
    /// positive marker of the stimulus was awaited.
    pub async fn assert_unchanged(
        &self,
        path: &str,
        before: &Value,
        extract: impl Fn(&Value) -> Value,
    ) -> anyhow::Result<()> {
        self.logs.barrier().await;
        let now = self.snapshot(path, extract).await?;
        ensure!(
            &now == before,
            "{}: GET {path} changed: {before} -> {now}",
            self.name()
        );
        Ok(())
    }

    /// Every BGP peer's `flap_count` (`{address: count}`): a session reset
    /// moves it at once, unlike the `bgp session established` line, which
    /// comes a connect-retry later.
    pub async fn bgp_flaps(&self) -> anyhow::Result<Value> {
        self.snapshot("/v1/bgp/summary", flaps_of).await
    }

    /// No BGP session of this router reset since `before` (`bgp_flaps`); a
    /// peer added since is not compared.
    pub async fn assert_no_flap(&self, before: &Value) -> anyhow::Result<()> {
        // State, not a window: a reset bumps the peer's flap counter before the session
        // re-forms, so the counter already shows every flap the stimulus caused (#2035).
        let now = self
            .snapshot("/v1/bgp/summary", |v| keep_keys(&flaps_of(v), before))
            .await?;
        ensure!(
            &now == before,
            "{}: GET /v1/bgp/summary flaps changed: {before} -> {now}",
            self.name()
        );
        Ok(())
    }

    /// Asserts no *new* match appears for `secs` seconds after `baseline`.
    pub async fn assert_quiet(
        &self,
        pattern: &str,
        baseline: usize,
        secs: u64,
    ) -> anyhow::Result<()> {
        log(format!(
            "{}: quiet check '{pattern}' baseline={baseline}",
            self.name()
        ));
        // Offsets are relative to the baseline-th match, or to the last line
        // stored now when the baseline is 0.
        let origin = self
            .logs
            .stamp_of(pattern, baseline.checked_sub(1))
            .unwrap_or(0);
        tokio::time::sleep(Duration::from_secs(secs)).await;
        crate::timing::add_quiet(Duration::from_secs(secs));
        let new = self.logs.matches_since(pattern, baseline);
        if new.is_empty() {
            return Ok(());
        }
        // The matches before the baseline show the transitions that preceded.
        let mut before = self.logs.tail(pattern, new.len() + 3);
        before.truncate(before.len().saturating_sub(new.len()));
        let from = if origin > 0 {
            origin
        } else {
            self.log_mark().saturating_sub(secs * 1000)
        };
        bail!(
            "{}{}",
            quiet_failure(
                self.name(),
                pattern,
                &format!("within a {secs}s window"),
                origin,
                &new,
                &before
            ),
            self.lacp_dump(from).await
        )
    }
}

/// `{remote_address: flap_count}` of every peer of a `GET /v1/bgp/summary`
/// (one report per instance).
pub fn flaps_of(summary: &Value) -> Value {
    summary
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i["result"].as_array())
        .flatten()
        .filter_map(|p| {
            Some((
                p["remote_address"].as_str()?.to_string(),
                p["flap_count"].clone(),
            ))
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// `now` (an object) cut to the keys of `like`; a missing key is `null`.
fn keep_keys(now: &Value, like: &Value) -> Value {
    like.as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| (k.clone(), now.get(k).cloned().unwrap_or(Value::Null)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// One `wait_state` attempt: the body when the reply is a 200 whose JSON
/// satisfies `pred`, else the text to report if it was the last.
fn judge(
    reply: anyhow::Result<(u16, String)>,
    pred: impl Fn(&Value) -> bool,
) -> Result<Value, String> {
    match reply {
        Ok((200, body)) => match serde_json::from_str::<Value>(&body) {
            Ok(v) if pred(&v) => Ok(v),
            Ok(_) => Err(body),
            Err(e) => Err(format!("not JSON ({e}): {body}")),
        },
        Ok((status, body)) => Err(format!("status {status}: {body}")),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// Whether a `GET /v1/routes/<table>` page lists `prefix` with a `source`
/// candidate.
pub fn has_candidate(page: &Value, prefix: &str, source: &str) -> bool {
    page["items"].as_array().into_iter().flatten().any(|p| {
        p["prefix"] == prefix
            && p["candidates"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["source"] == source)
    })
}

/// `GET /v1/ospf/neighbors` or `/v1/ospfv3/neighbors` (one report per
/// instance) lists `peer` on `link` in `state`.
pub fn neighbor_in(report: &Value, peer: &str, link: &str, state: &str) -> bool {
    report
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| r["result"].as_array().into_iter().flatten())
        .any(|n| n["neighbor_router_id"] == peer && n["link"] == link && n["state"] == state)
}

/// The `assert_quiet` failure text: each offending line as `+<ms>ms <line>`
/// (capped at 10), and the window.
fn quiet_failure(
    name: &str,
    pattern: &str,
    window: &str,
    origin: u64,
    new: &[(u64, String)],
    before: &[String],
) -> String {
    let mut s = format!(
        "{name}: {} unexpected new log line(s) matching '{pattern}' {window}:",
        new.len()
    );
    for (t, l) in new.iter().take(10) {
        let _ = write!(s, "\n  +{}ms {l}", t.saturating_sub(origin));
    }
    if new.len() > 10 {
        let _ = write!(s, "\n  and {} more", new.len() - 10);
    }
    if !before.is_empty() {
        s.push_str("\n  preceding matches:");
        for l in before {
            let _ = write!(s, "\n    {l}");
        }
    }
    s
}

/// Largest body one batched `PUT` sends: under `nos-restd`'s default body
/// limit of 2 MiB (#754), with slack.
const PUT_LIMIT: usize = 2_000_000;
/// A list bigger than this is PUT on its own, apart from its parent.
const SPLIT_ABOVE: usize = 64 * 1024;
/// Most elements a list over the limit may have to get one `PUT` each: every
/// request rebuilds the whole transaction (#1747).
const MAX_ELEMENT_PUTS: usize = 1000;

/// The `PUT`s (path, body) that set `value` at `path` with no body over
/// `limit`, in the order to send them. A list `PUT` replaces the list, so a
/// list is only split from its *parent* (one request per big list, or per
/// keyed element when a list of at most `MAX_ELEMENT_PUTS` is itself too big),
/// never into chunks of one list: a longer list that cannot fit in `limit`
/// must be spread over several lists by the caller (e.g. several static
/// routing instances). What cannot be split is an error that names its path.
fn plan_puts(
    path: &[String],
    value: Value,
    limit: usize,
    out: &mut Vec<(Vec<String>, Value)>,
) -> anyhow::Result<()> {
    let size = |v: &Value| serde_json::to_string(v).map_or(usize::MAX, |s| s.len());
    if size(&value) <= limit {
        out.push((path.to_vec(), value));
        return Ok(());
    }
    let at = format!("/{}", path.join("/"));
    match value {
        Value::Object(mut map) => {
            let big: Vec<String> = map
                .iter()
                .filter(|(_, v)| v.is_array() && size(v) > SPLIT_ABOVE)
                .map(|(k, _)| k.clone())
                .collect();
            // Without this the recursion below gets the same value again.
            ensure!(
                !big.is_empty(),
                "{at}: an object over the body limit with no list to split"
            );
            let stripped: Vec<_> = big
                .iter()
                .map(|k| (k.clone(), map.insert(k.clone(), Value::Array(vec![]))))
                .collect();
            plan_puts(path, Value::Object(map), limit, out)?;
            for (field, items) in stripped {
                let mut p = path.to_vec();
                p.push(field_segment(&field, true));
                plan_puts(&p, items.unwrap_or_default(), limit, out)?;
            }
            Ok(())
        }
        // A list too big for one request: one request per keyed element.
        Value::Array(items) => {
            ensure!(
                items.len() <= MAX_ELEMENT_PUTS,
                "{at}: a list of {} elements is over the body limit: split it over several lists",
                items.len()
            );
            for item in items {
                let key = element_key(&item).with_context(|| {
                    format!("{at}: a list over the body limit needs keyed elements")
                })?;
                let mut p = path.to_vec();
                p.push(key);
                plan_puts(&p, item, limit, out)?;
            }
            Ok(())
        }
        // The value itself is not printed: it is huge, and may be a secret.
        _ => bail!("{at}: a scalar over the body limit cannot be split"),
    }
}

/// The URL segment of a list element: the value of its schema key field.
fn element_key(item: &Value) -> Option<String> {
    let map = item.as_object()?;
    match &map[key_field(map.keys().map(String::as_str))?] {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A `bgp session ended` milestone whose outcome is not a collision loss.
fn session_lost(e: &nos_proto::TelemetryEvent) -> bool {
    matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
        if (name == "inbound-bgp-session-ended" || name == "outbound-bgp-session-ended")
            && fields.iter().any(|(k, v)| k == "outcome" && !v.starts_with('C')))
}

#[cfg(test)]
mod tests {
    /// Every daemon tick in `DAEMON_TICKS` is the value the daemon's source holds, and the wait
    /// floor clears the longest one: a new wait cannot be shorter than a tick (#2035).
    #[test]
    fn the_wait_floor_clears_every_daemon_tick() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (daemon, file, decl, secs) in DAEMON_TICKS {
            let src = std::fs::read_to_string(root.join(file)).unwrap();
            let line = src
                .lines()
                .find(|l| l.trim_start().starts_with(decl))
                .unwrap_or_else(|| panic!("{daemon}: no `{decl}` in {file}"));
            assert!(
                line.contains(&format!("from_secs({secs})")),
                "{daemon}: `{line}` is not {secs} s, update DAEMON_TICKS"
            );
            assert!(
                *secs < TICK_FLOOR_SECS,
                "{daemon}: tick {secs} s >= the wait floor"
            );
        }
    }

    use nos_proto::{StaticRoute, StaticRoutingInstance};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn poll_retries_every_250ms_until_success() {
        let t0 = tokio::time::Instant::now();
        let mut tries = 0;
        let got = poll(Duration::from_secs(60), async || {
            tries += 1;
            if tries < 4 {
                Err(tries)
            } else {
                Ok("up")
            }
        })
        .await;
        assert_eq!(got, Ok("up"));
        assert_eq!(t0.elapsed(), Duration::from_millis(750));
    }

    #[tokio::test(start_paused = true)]
    async fn poll_returns_the_last_error_at_the_deadline() {
        let t0 = tokio::time::Instant::now();
        let mut tries = 0u32;
        // A slow attempt counts against the limit: time, not a try count.
        let got: Result<(), u32> = poll(Duration::from_secs(5), async || {
            tries += 1;
            tokio::time::sleep(Duration::from_millis(750)).await;
            Err(tries)
        })
        .await;
        assert_eq!(got, Err(6));
        assert_eq!(t0.elapsed(), Duration::from_millis(5750));
    }

    #[test]
    fn judge_takes_only_a_200_whose_json_matches() {
        let ok = |b: &str| Ok((200, b.to_string()));
        let full = |v: &Value| v["state"] == "Full";
        assert_eq!(
            judge(ok(r#"{"state":"Full"}"#), full).unwrap()["state"],
            "Full"
        );
        // Not yet: the reply the timeout error will show.
        assert_eq!(
            judge(ok(r#"{"state":"Init"}"#), full).unwrap_err(),
            r#"{"state":"Init"}"#
        );
        assert_eq!(
            judge(Ok((503, "busy".into())), full).unwrap_err(),
            "status 503: busy"
        );
        assert!(judge(ok("<html>"), full)
            .unwrap_err()
            .starts_with("not JSON"));
        let e = judge(Err(anyhow::anyhow!("connection refused")), full);
        assert_eq!(e.unwrap_err(), "connection refused");
    }

    #[test]
    fn state_predicates() {
        let page = serde_json::json!({"items": [
            {"prefix": "10.0.0.0/24", "candidates": [{"source": "Connected"}]},
            {"prefix": "10.9.0.0/24", "candidates": [{"source": "Ospf"}]},
        ]});
        assert!(has_candidate(&page, "10.9.0.0/24", "Ospf"));
        assert!(!has_candidate(&page, "10.9.0.0/24", "Connected"));
        assert!(!has_candidate(&page, "10.8.0.0/24", "Ospf"));
        let report = serde_json::json!([{"result": [
            {"neighbor_router_id": "2.2.2.2", "link": "eth0.0", "state": "Full"},
            {"neighbor_router_id": "3.3.3.3", "link": "eth0.0", "state": "Init"},
        ]}]);
        assert!(neighbor_in(&report, "2.2.2.2", "eth0.0", "Full"));
        assert!(!neighbor_in(&report, "3.3.3.3", "eth0.0", "Full"));
        assert!(!neighbor_in(&report, "2.2.2.2", "eth1", "Full"));
    }

    #[test]
    fn ready_line_splits_the_two_waits() {
        let s = |ms| Duration::from_millis(ms);
        assert_eq!(
            ready_line("router-a", s(1500), s(11_600)),
            "router-a: REST ready after 1.5 s, logs settled after 10.1 s"
        );
    }

    #[test]
    fn rest_limit_is_six_seconds() {
        let s = |ms| Duration::from_millis(ms);
        assert!(check_rest_limit("router-a", s(6000)).is_ok());
        let e = check_rest_limit("router-a", s(9500))
            .unwrap_err()
            .to_string();
        assert!(e.contains("router-a") && e.contains("9.5 s"));
    }

    #[test]
    fn quiet_failure_lists_offsets_and_caps_at_ten() {
        let new: Vec<_> = (0..12u64).map(|i| (1000 + i, format!("l{i}"))).collect();
        let s = quiet_failure("a", "p", "within a 5s window", 990, &new, &["old1".into()]);
        assert!(s.contains("12 unexpected"));
        assert!(s.contains("5s window"));
        assert!(s.contains("+10ms l0"));
        assert!(s.contains("+19ms l9"));
        assert!(!s.contains("l10"));
        assert!(s.contains("and 2 more\n  preceding matches:\n    old1"));
    }

    #[test]
    fn flaps_compare_only_the_peers_seen_before() {
        let summary = |n: u64| {
            serde_json::json!([{"result": [
                {"remote_address": "10.50.0.3", "flap_count": n},
                {"remote_address": "10.50.0.4", "flap_count": 0},
            ]}])
        };
        let before = serde_json::json!({"10.50.0.3": 0});
        assert_eq!(flaps_of(&summary(0))["10.50.0.4"], 0);
        // A peer added since is not compared; a reset one moves.
        assert_eq!(keep_keys(&flaps_of(&summary(0)), &before), before);
        assert_ne!(keep_keys(&flaps_of(&summary(1)), &before), before);
        // A peer gone since reads as null, so it differs too.
        let gone = serde_json::json!([{"result": []}]);
        assert_ne!(keep_keys(&flaps_of(&gone), &before), before);
    }

    fn routes(n: usize) -> Vec<Value> {
        (0..n)
            .map(|i| serde_json::json!({"subnet": format!("10.{}.{}.0/24", i / 256, i % 256)}))
            .collect()
    }

    #[test]
    fn small_values_are_one_put_and_big_lists_split_from_their_parent() {
        let mut out = Vec::new();
        plan_puts(&[], serde_json::json!({"a": 1}), 1000, &mut out).unwrap();
        assert_eq!(out.len(), 1);

        // Two instances of 4000 routes (~160 KB each) under a 150 KB limit:
        // the root (lists emptied), then each instance whole (the list is too big).
        let cfg = serde_json::json!({"static_routing_instances": [
            {"name": "a", "routes": routes(4000)},
            {"name": "b", "routes": routes(4000)},
        ]});
        let mut out = Vec::new();
        plan_puts(&[], cfg, 150_000, &mut out).unwrap();
        let paths: Vec<_> = out.iter().map(|(p, _)| p.join("/")).collect();
        assert_eq!(
            paths,
            ["", "static-routing-instance/a", "static-routing-instance/b"]
        );
        assert!(out.iter().all(|(_, v)| v.to_string().len() <= 150_000));

        // One list over the limit cannot be chunked: it is an error, not a
        // silent truncation.
        let cfg = serde_json::json!({"routes": routes(4000)});
        let err = plan_err(&[], cfg, 100_000);
        assert!(err.starts_with("/route: a list of 4000 elements"), "{err}");
    }

    fn plan_err(path: &[&str], value: Value, limit: usize) -> String {
        let err = plan_puts(&strings(path), value, limit, &mut Vec::new()).unwrap_err();
        format!("{err:#}")
    }

    #[test]
    fn a_big_list_is_put_per_element_by_its_schema_key_up_to_the_cap() {
        let at = ["static-routing-instance", "a", "route"];
        let mut out = Vec::new();
        plan_puts(&strings(&at), routes(1000).into(), 100, &mut out).unwrap();
        assert_eq!(out.len(), 1000);
        assert_eq!(
            out[999].0,
            ["static-routing-instance", "a", "route", "10.3.231.0/24"]
        );

        let err = plan_err(&at, routes(1001).into(), 100);
        assert!(
            err.starts_with("/static-routing-instance/a/route: a list of 1001 elements"),
            "{err}"
        );

        // A numeric key.
        let list = serde_json::json!([{"tag": 7}, {"tag": 8}]);
        let mut out = Vec::new();
        plan_puts(&strings(&["member"]), list, 12, &mut out).unwrap();
        let paths: Vec<_> = out.iter().map(|(p, _)| p.join("/")).collect();
        assert_eq!(paths, ["member/7", "member/8"]);
    }

    #[test]
    fn what_cannot_be_split_is_an_error_that_names_the_path() {
        let long = "x".repeat(100);
        // No key field, a key that is no string or number, not an object.
        for list in [
            serde_json::json!([{"color": long}]),
            serde_json::json!([{"name": null, "color": long}]),
            serde_json::json!([long]),
        ] {
            let err = plan_err(&["a", "b"], list, 50);
            assert!(
                err.starts_with("/a/b: a list over the body limit needs keyed"),
                "{err}"
            );
        }

        let err = plan_err(&["a", "b"], Value::from(long.clone()), 50);
        assert_eq!(err, "/a/b: a scalar over the body limit cannot be split");

        // No list to split off: an error, not the same call without end.
        let err = plan_err(&["a"], serde_json::json!({"b": long, "c": [1]}), 50);
        assert!(err.starts_with("/a: an object over"), "{err}");
        // The same once the big lists are gone.
        let cfg = serde_json::json!({"b": "x".repeat(70_000), "c": routes(4000)});
        let err = plan_err(&[], cfg, 50_000);
        assert!(err.starts_with("/: an object over"), "{err}");
    }

    /// A chunked phase's static routing instance must fit one `PUT` with every
    /// member serialized, defaults included (#1747): a larger `StaticRoute`
    /// needs a smaller `CHUNKED_PER_TABLE`.
    #[test]
    fn a_chunked_static_routing_instance_fits_one_put() {
        let route = StaticRoute {
            subnet: "100.100.100.100/32".parse().unwrap(),
            gateway: "198.198.198.198".parse().unwrap(),
            ..Default::default()
        };
        let instance = StaticRoutingInstance {
            name: "sri-vpn-chunked1".to_string(),
            routes: vec![route; CHUNKED_PER_TABLE as usize],
        };
        let len = serde_json::to_string(&instance).unwrap().len();
        assert!(len <= PUT_LIMIT, "{len}");
    }

    /// `Config` is large: debug builds overflow the 2 MiB test stack.
    fn big_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    fn config_of(flags: &[&str]) -> Config {
        let mut all = A.base_flags();
        all.extend(strings(flags));
        let args = parse(&all).unwrap();
        let mut c = Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut c).unwrap();
        }
        c
    }

    const PROFILE: [&str; 8] = [
        "--ospf-instance",
        "i",
        "--ospf-router-id",
        "1.1.1.1",
        "--ospf-area",
        "0.0.0.0",
        "--ospf-profile",
        "p",
    ];

    /// #1751: a new profile gets 1/10, an explicit value is kept, an existing
    /// profile is never changed.
    #[test]
    fn a_new_ospf_profile_is_filled_once() {
        big_stack(|| {
            let mut c = config_of(&PROFILE);
            fill_ospf_timers(&mut c, &OspfKeys::default());
            let p = &c.ospf_instances[0].areas[0].profiles[0];
            assert_eq!((p.hello_interval, p.dead_interval), (Some(1), Some(10)));
            // Known profile, back to the defaults: left alone.
            c.ospf_instances[0].areas[0].profiles[0].hello_interval = None;
            c.ospf_instances[0].areas[0].profiles[0].dead_interval = None;
            let known = OspfKeys::of(&c);
            fill_ospf_timers(&mut c, &known);
            assert_eq!(
                c.ospf_instances[0].areas[0].profiles[0].hello_interval,
                None
            );
            // One explicit timer: kept, the other is not filled.
            let mut flags = PROFILE.to_vec();
            flags.extend(["--ospf-profile-hello-interval", "5"]);
            let mut c = config_of(&flags);
            fill_ospf_timers(&mut c, &OspfKeys::default());
            let p = &c.ospf_instances[0].areas[0].profiles[0];
            assert_eq!((p.hello_interval, p.dead_interval), (Some(5), None));
        });
    }

    #[test]
    fn a_virtual_link_is_filled_again_after_a_reset() {
        big_stack(|| {
            let mut c = config_of(&PROFILE);
            let link = nos_proto::OspfVirtualLink {
                router_id: "2.2.2.2".parse().unwrap(),
                hello_interval: None,
                dead_interval: None,
                auth: None,
            };
            c.ospf_instances[0].areas[0].virtual_links = vec![link.clone()];
            let known = OspfKeys::of(&c);
            fill_ospf_timers(&mut c, &known);
            let v = &c.ospf_instances[0].areas[0].virtual_links[0];
            assert_eq!((v.hello_interval, v.dead_interval), (Some(1), Some(10)));
            // A second `SetVirtualLink` resets the timers: filled again.
            c.ospf_instances[0].areas[0].virtual_links = vec![link];
            fill_ospf_timers(&mut c, &known);
            assert_eq!(
                c.ospf_instances[0].areas[0].virtual_links[0].dead_interval,
                Some(10)
            );
        });
    }

    #[test]
    fn a_new_ospfv3_profile_is_filled() {
        big_stack(|| {
            let mut c = config_of(&[
                "--ospfv3-instance",
                "i",
                "--ospfv3-router-id",
                "1.1.1.1",
                "--ospfv3-area",
                "0.0.0.0",
                "--ospfv3-profile",
                "p",
            ]);
            fill_ospf_timers(&mut c, &OspfKeys::default());
            let p = &c.ospfv3_instances[0].areas[0].profiles[0];
            assert_eq!((p.hello_interval, p.dead_interval), (Some(1), Some(10)));
        });
    }

    /// The seed a router boots from: parses, builds, applies, pins REST on
    /// `rt1`, and survives the YAML round trip `nos-configd` loads it through.
    #[test]
    fn seed_config_pins_rest_and_round_trips() {
        let mut flags = A.base_flags();
        flags.extend(strings(&[
            "--rest-api-address",
            A.ip.s(),
            "--rest-api-port",
            &REST_PORT.to_string(),
        ]));
        with_fast_retry(&mut flags);
        let mut config = Config::default();
        // `parse` + `build_ops` overflow the 2 MiB test-thread stack in debug
        // (a new flag tipped it, #993), so run them on a bigger one.
        let ops = std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || build_ops(&parse(&flags).unwrap()).unwrap())
            .unwrap()
            .join()
            .unwrap();
        for op in ops {
            op.apply(&mut config).unwrap();
        }
        assert_eq!(
            config.bgp_instances[0].peer_groups[0].connect_retry_time,
            CONNECT_RETRY_SECS.parse().ok()
        );
        let rest = config.routing_tables[0].rest_api.as_ref().unwrap();
        assert_eq!(rest.address.to_string(), IP_A.s());
        assert_eq!(rest.port, REST_PORT);

        let yaml = serde_norway::to_string(&config).unwrap();
        let back: Config = serde_norway::from_str(&yaml).unwrap();
        assert_eq!(back.routing_tables.len(), 1);
        assert_eq!(back.bgp_instances[0].asn, ASN_A);
    }
}
