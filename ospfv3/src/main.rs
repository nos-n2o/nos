#[cfg(feature = "shared")]
use nos_dylib as _;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_ospfv3::boot;
use nos_ospfv3::link::LinkManager;
use nos_ospfv3::{reconcile, rib_push_client, server};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::info;

/// Test-only inputs (#1214): the flags exist only in a `dev-args` build.
#[cfg_attr(feature = "dev-args", derive(clap::Args))]
struct DevArgs {
    /// Multiplies the per-second LSA-age-clock increment (default 1 = real
    /// time). Test/debug only — mirrors `nos-ospfd`'s identical flag,
    /// reachable only via `nos-watchdogd`'s opaque `--ospfv3d-arg`
    /// pass-through. Do not wire this into `Ospfv3Profile`/`nos-cli`.
    #[cfg_attr(feature = "dev-args", arg(long, default_value_t = 1))]
    lsa_age_multiplier: u16,

    /// Drop or duplicate the Nth outgoing exchange DBD, e.g. `drop:2,dup:3`
    /// (#607). Test-only, via `--ospfv3d-arg`; never a config field.
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    dbd_fault: Option<String>,

    /// Weight budget per `PushOspfRoutes` frame (`OspfRouteUpdate::frames_with`).
    /// Unset: `nos_proto::rib::ospf_push_chunk()`. Test-only, via `--ospfv3d-arg`
    /// (the watchdog clears its children's environment, so `NOS_OSPF_PUSH_CHUNK`
    /// cannot reach a supervised daemon); never a config field.
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    push_chunk: Option<usize>,

    /// Originate every summary/external LSA at `LSInfinity` (`ospfv3-lsinfinity`
    /// e2e). Test-only, via `--ospfv3d-arg`; never a config field.
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    originate_lsinfinity: bool,

    /// Cap on links per Router-LSA fragment (`ospfv3-router-lsa-split` e2e).
    /// Test-only, via `--ospfv3d-arg`; never a config field.
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    router_lsa_max_links: Option<usize>,
}

impl Default for DevArgs {
    fn default() -> Self {
        Self {
            lsa_age_multiplier: 1,
            dbd_fault: None,
            push_chunk: None,
            originate_lsinfinity: false,
            router_lsa_max_links: None,
        }
    }
}

#[derive(Parser)]
#[command(name = "nos-ospfv3d", about = "NOS OSPFv3 (RFC 5340) daemon")]
struct Args {
    /// Name of the `OSPFv3` instance (from the running config's
    /// `ospfv3_instances`) this process is responsible for.
    #[arg(long)]
    instance: String,

    /// Path to nos-watchdogd's broker socket, used to resolve nos-configd's
    /// current address rather than assuming a hardcoded default.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket this instance's IPC query server (`Ospfv3Request::
    /// GetNeighbors`, backing `show ospfv3 neigh`) listens on. Assigned and
    /// passed by `nos-watchdogd` at spawn time, mirroring `nos-ospfd`'s own
    /// `--listen-socket`.
    #[arg(long)]
    listen_socket: Option<PathBuf>,

    /// Unix socket to forward this process's log events to. Passed directly
    /// by nos-watchdog to every process it spawns.
    #[arg(long, default_value = DEFAULT_LOG_SOCKET)]
    log_socket: PathBuf,

    /// RFC 2328 §10.8's per-DBD-packet LSA-header budget override
    /// (unchanged by RFC 5340), test/debug only — when unset each link
    /// derives it from its own MTU (`exchange::mtu_based_max_headers`).
    #[arg(long)]
    dbd_max_headers: Option<usize>,

    /// Directory for this daemon's persisted state: the RFC 7166 boot count
    /// (`<instance>.boot`), and the RFC 5187
    /// graceful-restart marker (`<instance>.gr`, consumed at start; it skips
    /// RFC 6987's on-startup period after a graceful restart).
    #[arg(long, default_value = "/var/lib/nos/ospfv3d")]
    state_dir: PathBuf,

    #[cfg_attr(feature = "dev-args", command(flatten))]
    #[cfg_attr(not(feature = "dev-args"), arg(skip))]
    dev: DevArgs,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let identity = bootstrap::identity()?;
    if let Some(spec) = &args.dev.dbd_fault {
        nos_ospf_common::dbd_fault::install(spec).map_err(anyhow::Error::msg)?;
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    bootstrap::init_tracing(
        format!("nos-ospfv3d[{}]", args.instance),
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(instance = %args.instance, "nos-ospfv3d starting");

    let Some(config_socket) = watchdog::resolve_with_retry(
        &args.watchdog_socket,
        ServiceRef::Config,
        &mut shutdown_rx.clone(),
    )
    .await
    else {
        info!(instance = %args.instance, "shutdown signal received while resolving nos-configd, exiting");
        return Ok(());
    };

    let listen_socket = args
        .listen_socket
        .unwrap_or_else(|| PathBuf::from(format!("/run/nos/ospfv3-{}.sock", args.instance)));

    let (routing_table_tx, routing_table_rx) = watch::channel(None::<String>);
    let links = LinkManager::new(
        args.dev.lsa_age_multiplier,
        args.dbd_max_headers,
        nos_ospf_common::boot::BootCounter::persistent(
            args.state_dir.join(format!("{}.boot", args.instance)),
        ),
    );
    let grace_marker = args.state_dir.join(format!("{}.gr", args.instance));
    let marker = boot::take_grace_marker(&grace_marker, unix_now());
    links.set_after_graceful_restart(marker.is_some());
    if let Some(m) = marker {
        // RFC 5187: planned (SIGTERM marker) or unplanned (the running marker
        // a crash left): hold origination and the first push until the old
        // neighbors are Full again.
        let remaining = m.deadline.saturating_sub(unix_now());
        links.begin_restart(
            m.neighbors,
            std::time::Duration::from_secs(remaining),
            m.unplanned,
        );
    }
    // While a grace period is configured, keep the running marker fresh so a
    // crash leaves one behind (#1163).
    let marker_task = tokio::spawn(keep_running_marker(links.clone(), grace_marker.clone()));
    links.set_originate_lsinfinity(args.dev.originate_lsinfinity);
    links.set_router_lsa_max_links(args.dev.router_lsa_max_links);
    let (link_tx, link_rx) = watch::channel(nos_ospfv3::link_client::LinkTable::default());
    let link_task = tokio::spawn(nos_ospfv3::link_client::run(
        args.watchdog_socket.clone(),
        link_tx,
        shutdown_rx.clone(),
    ));
    let reconcile_task = tokio::spawn(reconcile::run(
        config_socket,
        args.watchdog_socket.clone(),
        args.instance.clone(),
        links.clone(),
        routing_table_tx,
        link_rx,
        shutdown_rx.clone(),
    ));
    let delay_task = links.delays.spawn(args.watchdog_socket.clone());
    let bfd_task = nos_daemon::bfd_client::spawn(
        args.watchdog_socket.clone(),
        links.clone(),
        routing_table_rx.clone(),
        shutdown_rx.clone(),
    );
    let rib_push_task = rib_push_client::spawn(
        args.watchdog_socket.clone(),
        links.clone(),
        routing_table_rx,
        shutdown_rx,
        args.instance.clone(),
        args.dev
            .push_chunk
            .filter(|&n| n > 0)
            .unwrap_or_else(nos_proto::rib::ospf_push_chunk),
    );
    let server_task = server::start(
        &listen_socket,
        args.instance.clone(),
        links.clone(),
        &identity,
    )
    .inspect_err(|e| {
        tracing::error!(instance = %args.instance, error = %e, "failed to start OSPFv3 IPC server");
    })
    .context("starting OSPFv3 IPC server")?;

    let planned_restart = wait_for_shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!(instance = %args.instance, planned_restart, "shutdown signal received");
    // Before `shutdown_tx`: the log forwarder stops on it, and these lines
    // are what a neighbor's operator (and nos-e2e) looks for.
    let mut announced = false;
    // Stop the refresh before the final marker is written or deleted.
    marker_task.abort();
    let _ = marker_task.await;
    if planned_restart {
        let grace_period = links.grace_period();
        if grace_period != 0 {
            // Lets the respawned process skip RFC 6987's on-startup period.
            let full = links.full_neighbor_ids().await;
            match boot::write_grace_marker(
                &grace_marker,
                unix_now() + u64::from(grace_period),
                &full,
            ) {
                Ok(()) => {
                    info!(instance = %args.instance, evt = "ospfv3-graceful-restart-marker-written", "ospfv3 graceful restart marker written");
                }
                Err(e) => {
                    tracing::warn!(instance = %args.instance, error = %e, "cannot write ospfv3 graceful restart marker");
                }
            }
        }
        announced = links.announce_graceful_restart().await;
    }
    if !announced {
        // A clean exit that announces nothing: the respawn (if any) is cold.
        let _ = std::fs::remove_file(&grace_marker);
    }
    // RFC 6987 §3.2 (c): never under a grace period.
    if !announced {
        links.max_metric_on_shutdown().await;
    }

    let _ = shutdown_tx.send(true);
    if let Err(e) = reconcile_task.await {
        tracing::warn!(instance = %args.instance, error = %e, "reconcile task ended abnormally");
    }
    link_task.abort();
    rib_push_task.abort();
    bfd_task.abort();
    delay_task.abort();
    server_task.abort();

    info!(instance = %args.instance, "shutting down");
    Ok(())
}

/// Rewrites the running marker (deadline `now + grace`, current `Full`
/// neighbors) every grace/4 seconds, and at once when the `Full` set changed,
/// while a grace period is configured and restart mode is off: a crash right
/// after an adjacency formed must still find that neighbor (RFC 5187 §2.1).
/// ponytail: the set is polled once a second; a crash inside that second
/// loses its change, and a crash during restart mode leaves no marker (cold
/// start). One small atomic file write per change or per grace/4.
async fn keep_running_marker(links: std::sync::Arc<LinkManager>, path: PathBuf) {
    let mut announced = false;
    let mut last = None;
    let mut next_write = tokio::time::Instant::now();
    loop {
        let grace = links.grace_period();
        if grace != 0 && !links.restart_active() {
            let full = links.full_neighbor_ids().await;
            let now = tokio::time::Instant::now();
            if last.as_ref() != Some(&full) || now >= next_write {
                match boot::write_running_marker(&path, unix_now() + u64::from(grace), &full) {
                    Ok(()) if !announced => {
                        announced = true;
                        info!(
                            grace_period = grace,
                            evt = "ospfv3-running-marker-written",
                            "ospfv3 running marker written"
                        );
                    }
                    Ok(()) => {}
                    Err(e) => tracing::warn!(error = %e, "cannot write ospfv3 running marker"),
                }
                last = Some(full);
                next_write = now + std::time::Duration::from_secs(u64::from(grace / 4).max(1));
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Waits for SIGTERM or SIGINT — mirrors `nos-ospfd`'s own identical
/// handler. Returns `true` for SIGTERM — a planned restart, the only case
/// that announces an RFC 5187 grace period (the watchdog stops or removes an
/// instance with SIGINT, after which nothing comes back).
async fn wait_for_shutdown_signal() -> anyhow::Result<bool> {
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    Ok(tokio::select! {
        _ = sigterm.recv() => true,
        _ = sigint.recv() => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn args_parse() {
        Args::command().debug_assert();
        let args = Args::try_parse_from(["nos-ospfv3d", "--instance", "o1"]).unwrap();
        assert_eq!(
            (args.instance.as_str(), args.dev.lsa_age_multiplier),
            ("o1", 1)
        );
        assert!(!args.dev.originate_lsinfinity);
        #[cfg(feature = "dev-args")]
        {
            let on =
                Args::try_parse_from(["nos-ospfv3d", "--instance", "o1", "--originate-lsinfinity"])
                    .unwrap();
            assert!(on.dev.originate_lsinfinity);
            let cap = Args::try_parse_from([
                "nos-ospfv3d",
                "--instance",
                "o1",
                "--router-lsa-max-links",
                "2",
            ])
            .unwrap();
            assert_eq!(cap.dev.router_lsa_max_links, Some(2));
        }
    }
}
