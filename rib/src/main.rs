#[cfg(feature = "shared")]
use nos_dylib as _;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use nos_rib::{
    bfd_client, bgp_client, evpn_client, ospf_client, reconcile, server, vpn_client,
    LinuxRibDriver, NoopRibDriver, Rib, RibDriver,
};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{watch, RwLock};
use tracing::{info, warn};

/// Default location for `nos-ribd`'s own private table-id↔VRF-name
/// registry (see `nos_rib::driver::table_registry`) — never read by any
/// other process; `nos-interfaced` learns the VRF name over IPC instead
/// (`RibRequest::GetVrfName`).
const DEFAULT_TABLE_REGISTRY_PATH: &str = "/var/lib/nos/ribd/table-ids.yaml";

#[derive(Clone, Copy, clap::ValueEnum, Default)]
#[cfg_attr(not(feature = "dev-args"), allow(dead_code))]
enum DriverKind {
    Noop,
    #[default]
    Linux,
}

impl std::fmt::Display for DriverKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DriverKind::Noop => write!(f, "noop"),
            DriverKind::Linux => write!(f, "linux"),
        }
    }
}

/// Test-only inputs (#1214): the flags exist only in a `dev-args` build.
#[derive(Default)]
#[cfg_attr(feature = "dev-args", derive(clap::Args))]
struct DevArgs {
    /// Which backend actually applies routes to the OS: `linux` (real
    /// `rtnetlink` calls, the default on Linux) or `noop` (log-only, no OS
    /// effect — the default off-Linux, and useful for tests/dev).
    #[cfg_attr(feature = "dev-args", arg(long, value_enum, default_value_t = DriverKind::default()))]
    driver: DriverKind,

    /// Routes per `RedistributeRoutes` frame of the `Full` sent to
    /// `nos-bgpd`/`nos-ospfd`/`nos-ospfv3d` (`RedistributeUpdate::split_with`).
    /// Unset: `nos_proto::bgp::redistribute_chunk()`. Test-only, via
    /// `--ribd-arg` (the watchdog clears its children's environment, so
    /// `NOS_REDISTRIBUTE_CHUNK` cannot reach a supervised daemon); never a
    /// config field.
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    redistribute_chunk: Option<usize>,

    /// A fixed ILM entry, `LABEL[=GATEWAY[,OUT[/OUT..]]]` (repeatable; no
    /// gateway pops and looks up in the table's VRF, no out labels is PHP).
    /// Stands in for the OSPF segment routing daemon in `nos-e2e`'s
    /// `mpls-ilm` (#1165), via `--ribd-arg`; never a config field.
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    test_ilm: Vec<String>,

    /// Install multipath routes inline (`RTA_MULTIPATH`) instead of as nexthop
    /// groups (#1587): e2e `ecmp-nexthop-groups` creates inline routes with it
    /// to see them migrated by the next start. Via `--ribd-arg`; never a
    /// config field.
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    inline_multipath: bool,
}

#[derive(Parser)]
#[command(name = "nos-ribd", about = "NOS RIB (routing information base) daemon")]
struct Args {
    /// Name of the routing table (from the running config's
    /// `routing_tables`) this process computes best routes for.
    #[arg(long)]
    table: String,

    /// Path to nos-watchdogd's broker socket, used to resolve nos-configd's
    /// current address rather than assuming a hardcoded default.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for route queries (e.g. from `nos show
    /// route`). Defaults to a path derived from `--table` for standalone/dev
    /// runs; nos-watchdog always passes this explicitly for supervised
    /// instances.
    #[arg(long)]
    listen_socket: Option<PathBuf>,

    /// Where this instance persists its table-id↔VRF-name allocation
    /// (`--driver linux` only) and its VPN label, for restart survival.
    #[arg(long, default_value = DEFAULT_TABLE_REGISTRY_PATH)]
    table_registry_path: PathBuf,

    /// Unix socket to forward this process's log events to. Passed directly
    /// by nos-watchdog to every process it spawns (see `docs/architecture/supervision.md`), the same way `--config-socket` is.
    #[arg(long, default_value = DEFAULT_LOG_SOCKET)]
    log_socket: PathBuf,

    #[cfg_attr(feature = "dev-args", command(flatten))]
    #[cfg_attr(not(feature = "dev-args"), arg(skip))]
    dev: DevArgs,
}

/// Test-only: each SIGUSR1 turns the nexthop groups on.
#[cfg(feature = "dev-args")]
fn usr1_enables_groups(driver: Arc<LinuxRibDriver>) {
    tokio::spawn(async move {
        let Ok(mut usr1) = signal(SignalKind::user_defined1()) else {
            return;
        };
        while usr1.recv().await.is_some() {
            driver.enable_nexthop_groups();
            info!("nexthop groups on (SIGUSR1)");
        }
    });
}

#[tokio::main]
#[allow(
    clippy::too_many_lines,
    reason = "one spawn per collaborator, wired once"
)]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    // Handed over by nos-watchdogd on stdin; there is no plaintext fallback.
    let identity = bootstrap::identity()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    bootstrap::init_tracing(
        format!("nos-ribd[{}]", args.table),
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(table = %args.table, peer = ?identity.peer(), evt = "nos-ribd-starting", "nos-ribd starting");

    let sock = args
        .listen_socket
        .unwrap_or_else(|| PathBuf::from(format!("/run/nos/rib-{}.sock", args.table)));

    let Some(config_socket) = watchdog::resolve_with_retry(
        &args.watchdog_socket,
        ServiceRef::Config,
        &mut shutdown_rx.clone(),
    )
    .await
    else {
        info!(table = %args.table, "shutdown signal received while resolving nos-configd, exiting");
        return Ok(());
    };

    let driver: Arc<dyn RibDriver> = match args.dev.driver {
        DriverKind::Noop => Arc::new(NoopRibDriver::default()),
        DriverKind::Linux => {
            let driver = LinuxRibDriver::new(args.table_registry_path.clone())
                .inspect_err(|e| {
                    tracing::error!(table = %args.table, error = %e, "failed to initialize linux rib driver");
                })
                .context("initializing linux rib driver")?;
            if args.dev.inline_multipath {
                driver.disable_nexthop_groups();
            }
            let driver = Arc::new(driver);
            // e2e `ecmp-nexthop-groups`: SIGUSR1 turns groups on again.
            #[cfg(feature = "dev-args")]
            usr1_enables_groups(driver.clone());
            driver
        }
    };

    let chunk = args
        .dev
        .redistribute_chunk
        .filter(|&n| n > 0)
        .unwrap_or_else(nos_proto::bgp::redistribute_chunk);
    let redistribute_tx =
        bgp_client::spawn(args.watchdog_socket.clone(), shutdown_rx.clone(), chunk);
    let ospf_redistribute_tx = vec![
        (
            nos_proto::RedistributeTarget::Ospf,
            ospf_client::spawn_set(
                args.watchdog_socket.clone(),
                shutdown_rx.clone(),
                ospf_client::OSPFV2,
                chunk,
            ),
        ),
        (
            nos_proto::RedistributeTarget::Ospfv3,
            ospf_client::spawn_set(
                args.watchdog_socket.clone(),
                shutdown_rx.clone(),
                ospf_client::OSPFV3,
                chunk,
            ),
        ),
        (
            nos_proto::RedistributeTarget::Isis,
            ospf_client::spawn_set(
                args.watchdog_socket.clone(),
                shutdown_rx.clone(),
                ospf_client::ISIS,
                chunk,
            ),
        ),
    ];
    let evpn_tx = evpn_client::spawn(
        args.watchdog_socket.clone(),
        args.table.clone(),
        shutdown_rx.clone(),
    );

    let vpn_tx = vpn_client::spawn(
        args.watchdog_socket.clone(),
        args.table.clone(),
        shutdown_rx.clone(),
    );

    let (bfd_target_tx, bfd_up) = bfd_client::spawn(
        args.watchdog_socket.clone(),
        args.table.clone(),
        shutdown_rx.clone(),
    );

    let (link_up, link_task) =
        nos_rib::link_client::spawn(args.watchdog_socket.clone(), shutdown_rx.clone());

    let mut initial = Rib::new();
    initial.ilm_fixed = args
        .dev
        .test_ilm
        .iter()
        .map(|s| nos_rib::driver::mpls::parse_ilm(s))
        .collect::<Result<_, String>>()
        .map_err(anyhow::Error::msg)?;
    let rib = Arc::new(RwLock::new(initial));
    let gate = Arc::new(reconcile::KernelGate::new(reconcile::STARTUP_HOLD));
    // Before any push can arrive (#1894).
    gate.start_hold(&args.table, driver.as_ref()).await;
    // Before the first resync (#1893): `nos-interfaced` asks `GetTableId`
    // while that resync waits for it, so the socket must already be bound.
    let server_task = server::start(
        &sock,
        args.table.clone(),
        rib.clone(),
        gate.clone(),
        driver.clone(),
        &identity,
    )
    .inspect_err(|e| {
        tracing::error!(table = %args.table, error = %e, "failed to start RIB IPC server");
    })
    .context("starting RIB IPC server")?;
    // Route leaking (#1762): the imports `resync` publishes.
    let leak_tx = nos_rib::leak_client::spawn(
        args.watchdog_socket.clone(),
        Arc::new(server::Context::new(
            args.table.clone(),
            rib.clone(),
            gate.clone(),
            driver.clone(),
        )),
        shutdown_rx.clone(),
    );
    let reconcile_task = tokio::spawn(reconcile::run(
        config_socket,
        args.watchdog_socket.clone(),
        args.table.clone(),
        rib.clone(),
        gate.clone(),
        driver.clone(),
        redistribute_tx,
        ospf_redistribute_tx,
        evpn_tx,
        (vpn_tx, args.table_registry_path.clone()),
        leak_tx,
        bfd_target_tx,
        bfd_up,
        link_up,
        shutdown_rx,
    ));

    wait_for_shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!(table = %args.table, "shutdown signal received");

    let _ = shutdown_tx.send(true);
    if let Err(e) = reconcile_task.await {
        warn!(table = %args.table, error = %e, "reconcile task ended abnormally");
    }
    link_task.abort();
    server_task.abort();

    info!(table = %args.table, "shutting down");
    Ok(())
}

/// Waits for SIGTERM or SIGINT. SIGINT is what `nos-watchdog` sends
/// (`supervisor::shutdown_child`); SIGTERM is handled too so a directly-run
/// or container-stopped `nos-ribd` still shuts down its in-memory RIB
/// cleanly instead of relying on a forced kill.
async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn args_parse() {
        Args::command().debug_assert();
        let args = Args::try_parse_from(["nos-ribd", "--table", "rt1"]).unwrap();
        assert_eq!(args.table, "rt1");
    }
}
