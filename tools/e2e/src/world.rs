//! The set of running routers plus the docker plumbing phases share.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::Context;
use futures::future::join_all;
use reqwest::Method;

use crate::consts::*;
use crate::docker::{image, Dock, ROUTER_MEMORY};
use crate::router::{log, Id, Router, A, B, C, D, E};

/// One router of a `start_many`: who, its seed flags (`None`: the base ones)
/// and the extra `nos-watchdogd` arguments.
pub type Start<'a> = (Id, Option<Vec<String>>, &'a [&'a str]);

/// `ids`' names, space separated; an error if two ids name one container
/// (`C` and `C_IN_AS_B` are both `router-c`).
fn distinct_names(ids: &[Id]) -> anyhow::Result<String> {
    let mut names: Vec<&str> = Vec::new();
    for id in ids {
        anyhow::ensure!(!names.contains(&id.name), "{} started twice", id.name);
        names.push(id.name);
    }
    Ok(names.join(" "))
}

/// Hands every success to `keep`, then returns the first error, if any.
fn keep_all<T>(results: Vec<anyhow::Result<T>>, mut keep: impl FnMut(T)) -> anyhow::Result<()> {
    let mut first = Ok(());
    for result in results {
        match result {
            Ok(v) => keep(v),
            Err(e) => first = first.and(Err(e)),
        }
    }
    first
}

pub struct World {
    pub dock: Dock,
    routers: BTreeMap<&'static str, Router>,
}

impl World {
    /// Connects to docker and attaches to any router that is already running,
    /// so a single phase can be run against containers `up` left behind.
    pub async fn new() -> anyhow::Result<Self> {
        Self::with_dock(Dock::connect()?).await
    }

    /// `new` on a given `Dock` (a test passes its own). Reads the OOM counters
    /// once and drops the result: kills of an earlier run are not blamed (#1886).
    pub async fn with_dock(dock: Dock) -> anyhow::Result<Self> {
        let mut routers = BTreeMap::new();
        for id in [A, B, C, D, E] {
            if dock.running(id.name).await {
                let router = Router::attach(&dock, id).await?;
                // An old lab can hold a large backlog.
                router.logs.settle(Duration::from_secs(60)).await;
                routers.insert(id.name, router);
            }
        }
        dock.check_oom().await;
        Ok(Self { dock, routers })
    }

    /// OOM kills since the last check, plus every router the harness holds that
    /// the check did not read (#1886).
    pub async fn check_oom(&self) -> Vec<String> {
        let (mut found, read) = self.dock.check_oom().await;
        found.extend(crate::oom::unread(self.routers.keys().copied(), &read));
        found
    }

    pub fn get(&self, id: Id) -> anyhow::Result<&Router> {
        self.routers
            .get(id.name)
            .with_context(|| format!("{} is not running — run `nos-e2e up` first", id.name))
    }

    pub fn a(&self) -> anyhow::Result<&Router> {
        self.get(A)
    }

    pub fn b(&self) -> anyhow::Result<&Router> {
        self.get(B)
    }

    pub fn c(&self) -> anyhow::Result<&Router> {
        self.get(C)
    }

    /// Creates the primary network (dual-stack when the docker daemon allows).
    pub async fn ensure_network(&self) -> anyhow::Result<()> {
        self.dock.require_image(&image()).await?;
        if self.dock.network_exists(NET).await {
            return Ok(());
        }
        log(format!("creating network {NET} ({SUBNET}, {SUBNET6})"));
        // IPv6 is needed even for ospfv3's point-to-point link alone: docker
        // disables it on a container's veth unless the network is dual-stack.
        // It can fail when the daemon itself has no IPv6 support; every
        // non-ospfv3 phase works without it, so fall back to IPv4-only.
        if self
            .dock
            .network_create(NET, &[SUBNET.s(), SUBNET6.s()], true)
            .await
            .is_err()
        {
            log("warning: dual-stack network create failed (docker daemon may lack IPv6 support) — falling back to IPv4-only; ospfv3/ospfv3-dr will not work on this host");
            self.dock.network_create(NET, &[SUBNET.s()], false).await?;
        }
        Ok(())
    }

    /// Fails clearly unless `NET` is dual-stack: `ensure_network` falls back
    /// to IPv4-only when the docker daemon can't make an IPv6 network.
    pub async fn require_ipv6(&self) -> anyhow::Result<()> {
        self.ensure_network().await?;
        if !self.dock.network_ipv6(NET).await? {
            anyhow::bail!("docker daemon lacks IPv6: {NET} is IPv4-only");
        }
        Ok(())
    }

    /// (Re)starts `id`; see `start_many`.
    pub async fn start(
        &mut self,
        id: Id,
        seed_flags: Option<Vec<String>>,
        watchdog_args: &[&str],
    ) -> anyhow::Result<()> {
        self.start_many(vec![(id, seed_flags, watchdog_args)]).await
    }

    /// (Re)starts several routers: launched one after the other in the order
    /// given, then waited for all at once; see `Router::launch` and `ready`.
    pub async fn start_many(&mut self, routers: Vec<Start<'_>>) -> anyhow::Result<()> {
        self.start_many_capped(routers, ROUTER_MEMORY).await
    }

    /// `start_many` with a `memory`-byte cap instead of `ROUTER_MEMORY`, for
    /// the phase that needs it; it removes the routers when it ends.
    pub async fn start_many_capped(
        &mut self,
        routers: Vec<Start<'_>>,
        memory: i64,
    ) -> anyhow::Result<()> {
        let ids: Vec<Id> = routers.iter().map(|(id, ..)| *id).collect();
        let names = distinct_names(&ids)?;
        let since = Instant::now();
        // Once: two concurrent callers could both create it.
        self.ensure_network().await?;
        // Every old router goes before the first new one boots.
        for id in &ids {
            // Drop the old log follower before its container goes away.
            self.routers.remove(id.name);
        }
        join_all(ids.iter().map(|id| self.dock.container_remove(id.name))).await;
        // Both routers boot at once (#2035: the fresh lab's cost is its start).
        let dock = &self.dock;
        let launched = join_all(routers.into_iter().map(|(id, seed_flags, watchdog_args)| {
            Router::launch(dock, id, seed_flags, watchdog_args, memory)
        }))
        .await;
        keep_all(launched, drop)?;
        // Not `try_join_all`: one failure must not cancel the other waits.
        let ready = join_all(
            ids.iter()
                .map(|id| Router::ready_among(&self.dock, *id, ids.len())),
        )
        .await;
        keep_all(ready, |r| {
            self.routers.insert(r.name(), r);
        })?;
        log(format!(
            "started {names} in {:.1} s",
            since.elapsed().as_secs_f64()
        ));
        Ok(())
    }

    /// Reboots `id`'s container (volumes kept, tmpfs lost) and re-attaches to it: the REST CA
    /// is new, so the old client and log follower are dropped. Waits for the REST API.
    pub async fn restart(&mut self, id: Id) -> anyhow::Result<()> {
        self.routers.remove(id.name);
        // #839: /run/nos is a kept volume, so the old boot's rest-ca.crt would
        // still be there until the new watchdog republishes it; `attach` could
        // read it and fail the TLS handshake with BadSignature.
        self.dock
            .exec_root(id.name, &["rm", "-f", crate::consts::REST_CA_PATH])
            .await?;
        self.dock.restart(id.name).await?;
        let router = Router::ready(&self.dock, id).await?;
        self.routers.insert(id.name, router);
        Ok(())
    }

    /// Stops `id`'s container, runs `script` as root on its data volume (see
    /// `Dock::run_once`), boots it again and re-attaches like `restart`.
    pub async fn offline(&mut self, id: Id, script: &str) -> anyhow::Result<(i64, String)> {
        self.routers.remove(id.name);
        self.dock
            .exec_root(id.name, &["rm", "-f", crate::consts::REST_CA_PATH])
            .await?;
        self.dock.stop(id.name).await?;
        let out = self.dock.run_once(id.name, script).await?;
        self.dock.start_stopped(id.name).await?;
        let router = Router::ready(&self.dock, id).await?;
        self.routers.insert(id.name, router);
        Ok(out)
    }

    /// Stops following `id`'s logs and removes its container and volumes.
    pub async fn remove(&mut self, id: Id) {
        self.routers.remove(id.name);
        self.dock.container_remove(id.name).await;
        self.dock.volume_remove(&format!("{}-run", id.name)).await;
        self.dock.volume_remove(&format!("{}-data", id.name)).await;
    }

    /// The two-router BGP topology every scenario starts from.
    pub async fn up(&mut self, watchdog_args: &[&str]) -> anyhow::Result<()> {
        self.start_many(vec![(A, None, watchdog_args), (B, None, watchdog_args)])
            .await
    }

    /// Puts the lab back to what `up` and `established` leave (#1763), before
    /// a unit of a group. Tainted (a docker, root or helper call, or a failed
    /// phase): a fresh lab, every container, network and volume removed first.
    /// Otherwise one REST commit of the seed config per router; none before a
    /// `self_contained` unit, which starts its own routers. Returns what it
    /// did, for the log line.
    pub async fn reset(&mut self, self_contained: bool) -> anyhow::Result<&'static str> {
        crate::router::keep_ospfv3_profiles(false);
        // Owner rule R5 (#2035): a fresh lab per unit, so no phase depends on what an
        // earlier one left. Opt-in (`NOS_E2E_FRESH=1`) until the standby-lab
        // orchestrator hides its ~10 s cost: the default must not slow CI down.
        let fresh = fresh_lab();
        let t0 = std::time::Instant::now();
        let step = |what: &str, t: std::time::Instant| {
            eprintln!(
                "[nos-e2e] reset step {what}: {} ms",
                t.elapsed().as_millis()
            );
        };
        let how = if self.dock.take_taint() || fresh {
            let t = std::time::Instant::now();
            self.down().await;
            step("down", t);
            // Also before a self-contained unit: not every such phase starts
            // both router-a and router-b itself.
            let t = std::time::Instant::now();
            self.up(&[]).await?;
            step("up", t);
            "fresh lab"
        } else if self_contained {
            "none"
        } else {
            let (a, b) = (self.a()?, self.b()?);
            let r = join_all([a.reset_config(), b.reset_config()]).await;
            keep_all(r, drop)?;
            "config"
        };
        if !self_contained {
            let (a, b) = (self.a()?, self.b()?);
            let t = std::time::Instant::now();
            // A changed `rt1` makes nos-restd rebind (#1933).
            for r in [a, b] {
                r.wait_rest(30).await?;
            }
            step("rest", t);
            let t = std::time::Instant::now();
            let r = join_all([a.established(), b.established()]).await;
            keep_all(r, drop)?;
            step("established", t);
            // A fresh lab was just settled by `up` and nothing has run since.
            if how != "fresh lab" {
                let t = std::time::Instant::now();
                join_all([a.logs.barrier(), b.logs.barrier()]).await;
                step("barrier", t);
            }
        }
        step("total", t0);
        // The reset's own docker calls are not a phase's taint.
        self.dock.take_taint();
        Ok(how)
    }

    const CONTAINERS: [&'static str; 20] = [
        "router-a",
        "router-z",
        ZTP_STUB,
        "router-m",
        "router-b",
        "router-c",
        "router-d",
        "router-e",
        "router-r",
        "router-g",
        "router-f",
        CE_HOST,
        H_HOST,
        RPKI_CACHE,
        RTR_STUB,
        ROUTINATOR,
        RADIUS_STUB,
        TACACS_STUB,
        SYSLOG_COLLECTOR,
        BMP_COLLECTOR,
    ];

    /// The container `err` names (a failed assertion starts with its router's
    /// name), if any; with several, the one named first.
    pub fn failing_container(err: &str) -> Option<&'static str> {
        Self::CONTAINERS
            .into_iter()
            .filter_map(|c| err.find(c).map(|at| (at, c)))
            .min_by_key(|(at, _)| *at)
            .map(|(_, c)| c)
    }

    /// On a group failure: the last `n` `docker logs` lines of the container
    /// the error names, from the start of the failing phase (`since`, unix
    /// seconds) so the cause is not cut off; with no culprit, every container
    /// that exists (running or not, so a router whose REST API never came up
    /// still explains itself before `down` removes it).
    pub async fn dump_docker_logs(&self, n: usize, err: &str, since: i32) {
        let one = Self::failing_container(err);
        let (n, since) = if one.is_some() {
            (n * 10, since)
        } else {
            (n, 0)
        };
        for name in Self::CONTAINERS {
            if one.is_some_and(|o| o != name) {
                continue;
            }
            let Ok(out) = self.dock.logs_since(name, since).await else {
                continue;
            };
            println!("=== docker logs {name} ===");
            let lines: Vec<&str> = out.lines().collect();
            for line in &lines[lines.len().saturating_sub(n)..] {
                println!("{line}");
            }
        }
    }

    pub async fn down(&mut self) {
        self.routers.clear();
        // By the lab label, so this lab's containers, volumes and networks go
        // and another lab's stay (#1049).
        self.dock.teardown_lab().await;
    }

    /// `nos-e2e logs [n]`: the last `n` log lines of every running router, via REST.
    pub async fn print_logs(&self, n: usize) -> anyhow::Result<()> {
        for r in self.routers.values() {
            println!("===== {} =====", r.name());
            let body = r
                .rest_expect(Method::GET, &format!("/v1/logs?limit={n}"), None, 200)
                .await?;
            let entries: Vec<nos_proto::LogEntry> = serde_json::from_str(&body)?;
            for e in entries {
                println!("{} {}", e.source, crate::logs::render(&e));
            }
        }
        Ok(())
    }

    // --- extra links (port-aggregate / lacp / lldp) ---

    /// Connects router-a to the two bond networks (docker gives it eth1/eth2).
    pub async fn connect_bond_networks(&self) -> anyhow::Result<()> {
        for net in [NET_BOND1, NET_BOND2] {
            if !self.dock.network_exists(net).await {
                self.dock.network_create(net, &[], false).await?;
            }
            self.dock.network_connect(net, "router-a").await;
        }
        Ok(())
    }

    /// Two direct veth pairs between router-a and router-b (eth1/eth2). A
    /// docker network is a Linux bridge, which never forwards the
    /// slow-protocols/LLDP link-local multicast, so no LACPDU/LLDPDU could
    /// cross one; a veth pair is a plain L2 wire. Creating one across two
    /// containers needs iproute2 + CAP_NET_ADMIN, which the runtime image
    /// deliberately lacks, so a throwaway privileged helper does it.
    pub async fn link_veths(&self) -> anyhow::Result<()> {
        self.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
        // `port-aggregate` leaves both routers on the bond networks, whose
        // eth1/eth2 would otherwise be reused in place of a veth.
        for router in ["router-a", "router-b"] {
            for net in [NET_BOND1, NET_BOND2] {
                self.dock.network_disconnect(net, router).await;
            }
        }
        for iface in ["eth1", "eth2"] {
            self.ensure_veth(iface).await?;
        }
        Ok(())
    }

    /// One veth pair `iface` between router-a and router-b, unless it exists.
    pub async fn ensure_veth(&self, iface: &str) -> anyhow::Result<()> {
        self.ensure_veth_to("router-a", iface, "router-b", iface)
            .await
    }

    /// One veth pair `iface_a` in `a`'s netns and `iface_b` in `b`'s, unless
    /// `a` already has `iface_a`.
    pub async fn ensure_veth_to(
        &self,
        a: &str,
        iface_a: &str,
        b: &str,
        iface_b: &str,
    ) -> anyhow::Result<()> {
        let (pid_a, pid_b) = (
            self.dock.pid(a).await?.to_string(),
            self.dock.pid(b).await?.to_string(),
        );
        let exists = self
            .dock
            .ip(
                NETNS_HELPER_IMAGE,
                Some(a),
                false,
                &["link", "show", iface_a],
            )
            .await
            .is_ok();
        if exists {
            return Ok(());
        }
        log(format!(
            "creating veth pair {a}:{iface_a} <-> {b}:{iface_b}"
        ));
        self.dock
            .ip(
                NETNS_HELPER_IMAGE,
                None,
                true,
                &[
                    "link", "add", iface_a, "netns", &pid_a, "type", "veth", "peer", "name",
                    iface_b, "netns", &pid_b,
                ],
            )
            .await?;
        Ok(())
    }

    /// Delete the veth pair `iface` (best effort).
    pub async fn unlink_veth(&self, iface: &str) {
        let _ = self
            .dock
            .ip(
                NETNS_HELPER_IMAGE,
                Some("router-a"),
                false,
                &["link", "del", iface],
            )
            .await;
    }

    /// `ip link set <iface> up|down` inside `router`'s network namespace (the
    /// runtime image has no iproute2, the privileged helper does it).
    pub async fn set_link(&self, router: &str, iface: &str, up: bool) -> anyhow::Result<()> {
        let state = if up { "up" } else { "down" };
        self.dock
            .ip(
                NETNS_HELPER_IMAGE,
                Some(router),
                false,
                &["link", "set", iface, state],
            )
            .await
            .map(drop)
    }

    /// Deleting one end of a veth pair deletes both.
    pub async fn unlink_veths(&self) {
        for iface in ["eth1", "eth2", "eth3"] {
            let _ = self
                .dock
                .ip(
                    NETNS_HELPER_IMAGE,
                    Some("router-a"),
                    false,
                    &["link", "del", iface],
                )
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{distinct_names, keep_all, World};
    use crate::router::{Id, A, B, C};

    #[test]
    fn distinct_names_refuses_one_container_twice() {
        assert_eq!(distinct_names(&[A, B]).unwrap(), "router-a router-b");
        let c_in_as_b = Id { asn: B.asn, ..C };
        let err = distinct_names(&[C, A, c_in_as_b]).unwrap_err();
        assert_eq!(err.to_string(), "router-c started twice");
    }

    #[test]
    fn keep_all_keeps_every_success_and_the_first_error() {
        let mut kept = Vec::new();
        let results = vec![
            Err(anyhow::anyhow!("first")),
            Ok(1),
            Err(anyhow::anyhow!("second")),
            Ok(2),
        ];
        let err = keep_all(results, |v| kept.push(v)).unwrap_err();
        assert_eq!((kept, err.to_string()), (vec![1, 2], "first".to_string()));
        assert!(keep_all(vec![Ok(())], drop).is_ok());
    }

    #[test]
    fn failing_container_picks_the_named_router() {
        let e = "router-a: no new log line matching 'x' within 30s";
        assert_eq!(World::failing_container(e), Some("router-a"));
        assert_eq!(World::failing_container("boom"), None);
        // Two names: the first in the text, not the first in the list.
        let e = "router-b: OOM kill; router-a: x";
        assert_eq!(World::failing_container(e), Some("router-b"));
    }
}

/// Whether each unit starts on a fresh lab (default no; `NOS_E2E_FRESH=1` opts in).
fn fresh_lab() -> bool {
    std::env::var("NOS_E2E_FRESH").is_ok_and(|v| v == "1")
}

#[cfg(test)]
mod fresh_tests {
    #[test]
    fn fresh_lab_is_opt_in() {
        // Not set in the test environment (the harness's own tests never export it).
        if std::env::var_os("NOS_E2E_FRESH").is_none() {
            assert!(!super::fresh_lab());
        }
    }
}
