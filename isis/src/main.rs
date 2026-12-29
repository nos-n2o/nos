#[cfg(feature = "shared")]
use nos_dylib as _;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_isis::{instance, link_client, lsdb::Timers, reconcile, restart, rib_push_client, server};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::info;

/// Test-only inputs (#1214): the flags exist only in a `dev-args` build, and
/// only reach the daemon through `nos-watchdogd`'s `--isisd-arg`.
#[cfg_attr(feature = "dev-args", derive(clap::Args))]
struct DevArgs {
    /// Divides `MaxAge`, `ZeroAgeLifetime` and the LSP refresh interval (default
    /// 1 = real time), so a lab sees a refresh or an expiry in seconds.
    #[cfg_attr(feature = "dev-args", arg(long, default_value_t = 1))]
    isis_age_multiplier: u16,

    /// The hold-down between an LSDB change and the SPF run, milliseconds.
    #[cfg_attr(feature = "dev-args", arg(long))]
    isis_spf_delay_ms: Option<u64>,
}

impl Default for DevArgs {
    fn default() -> Self {
        Self {
            isis_age_multiplier: 1,
            isis_spf_delay_ms: None,
        }
    }
}

impl DevArgs {
    fn timers(&self) -> Timers {
        let mut t = Timers::default().aged_by(self.isis_age_multiplier);
        if let Some(ms) = self.isis_spf_delay_ms {
            t.spf_delay = std::time::Duration::from_millis(ms);
        }
        t
    }
}

#[derive(Parser)]
#[command(name = "nos-isisd", about = "NOS IS-IS daemon")]
struct Args {
    /// Name of the IS-IS instance (from the running config's
    /// `isis_instances`) this process is responsible for.
    #[arg(long)]
    instance: String,

    /// Path to nos-watchdogd's broker socket, used to resolve nos-configd,
    /// nos-interfaced and nos-ribd.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket this instance's IPC query server listens on; assigned by
    /// nos-watchdogd at spawn time.
    #[arg(long)]
    listen_socket: Option<PathBuf>,

    /// Unix socket to forward this process's log events to.
    #[arg(long, default_value = DEFAULT_LOG_SOCKET)]
    log_socket: PathBuf,

    /// Directory for this daemon's persisted state: the RFC 8706
    /// graceful-restart marker `<instance>.gr` (read and deleted at start).
    #[arg(long, default_value = "/var/lib/nos/isisd")]
    state_dir: PathBuf,

    #[cfg_attr(feature = "dev-args", command(flatten))]
    #[cfg_attr(not(feature = "dev-args"), arg(skip))]
    dev: DevArgs,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let identity = bootstrap::identity()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    bootstrap::init_tracing(
        format!("nos-isisd[{}]", args.instance),
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(instance = %args.instance, "nos-isisd starting");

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
        .unwrap_or_else(|| PathBuf::from(format!("/run/nos/isis-{}.sock", args.instance)));

    let inst = instance::Instance::new(args.dev.timers());
    // RFC 8706: a marker means a graceful restart (planned: SIGTERM; else a
    // crash); none means a start without saved state. Either applies only in
    // mode `restarter`, once the configuration arrives.
    let marker_path = args.state_dir.join(format!("{}.gr", args.instance));
    inst.engine.lock().pending_restart = Some(
        match restart::take_marker(&marker_path, restart::unix_now()) {
            Some(m) => (restart::Phase::Restarting, m.planned),
            None => (restart::Phase::Starting, false),
        },
    );
    let marker_task = tokio::spawn(instance::keep_marker(
        inst.clone(),
        marker_path.clone(),
        MARKER_REFRESH,
        shutdown_rx.clone(),
    ));
    let (link_tx, link_rx) = watch::channel(link_client::LinkTable::default());
    let link_task = tokio::spawn(link_client::run(
        args.watchdog_socket.clone(),
        link_tx,
        shutdown_rx.clone(),
    ));
    let reconcile_task = tokio::spawn(reconcile::run(
        config_socket,
        args.watchdog_socket.clone(),
        args.instance.clone(),
        inst.clone(),
        link_rx,
        shutdown_rx.clone(),
    ));
    let engine_task = tokio::spawn(instance::run(inst.clone(), shutdown_rx.clone()));
    let delay_task = inst.delays.spawn(args.watchdog_socket.clone());
    let bfd_task = nos_daemon::bfd_client::spawn(
        args.watchdog_socket.clone(),
        std::sync::Arc::new(inst.clone()),
        inst.table.subscribe(),
        shutdown_rx.clone(),
    );
    let push_task = tokio::spawn(rib_push_client::run(
        args.watchdog_socket.clone(),
        inst.table.subscribe(),
        inst.routes.subscribe(),
        shutdown_rx,
        args.instance.clone(),
    ));
    let server_task = server::start(&listen_socket, inst.clone(), &identity)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start IS-IS IPC server"))
        .context("starting IS-IS IPC server")?;

    let planned = wait_for_shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!(instance = %args.instance, planned, "shutdown signal received");
    marker_task.abort();
    announce_restart(&inst, &marker_path, planned).await;
    let _ = shutdown_tx.send(true);
    if let Err(e) = reconcile_task.await {
        tracing::warn!(error = %e, "reconcile task ended abnormally");
    }
    link_task.abort();
    server_task.abort();
    engine_task.abort();
    push_task.abort();
    bfd_task.abort();
    delay_task.abort();
    info!(instance = %args.instance, "shutting down");
    Ok(())
}

/// How often the running marker is rewritten.
const MARKER_REFRESH: std::time::Duration = std::time::Duration::from_secs(5);
/// How long the circuits get to send the PR hellos before the exit.
const PR_GRACE: std::time::Duration = std::time::Duration::from_millis(300);

/// RFC 8706 planned restart (SIGTERM, mode `restarter`): the planned marker,
/// then PR in every circuit's hello. Any other stop removes the marker, so
/// the next start is not a graceful restart.
async fn announce_restart(inst: &instance::Instance, path: &std::path::Path, planned: bool) {
    let hold = instance::restarter_hold(&inst.engine.lock()).filter(|_| planned);
    let Some(hold) = hold else {
        let _ = std::fs::remove_file(path);
        return;
    };
    let m = restart::Marker {
        deadline: restart::unix_now() + u64::from(hold),
        planned: true,
    };
    if let Err(e) = restart::write_marker(path, m) {
        tracing::warn!(error = %e, "cannot write the isis graceful restart marker");
    }
    inst.engine.lock().planned_shutdown = Some(hold);
    inst.engine.kick();
    info!(
        hold,
        evt = "isis-gr-planned-restart-announced",
        "isis graceful restart: planned restart announced"
    );
    tokio::time::sleep(PR_GRACE).await;
}

/// Waits for SIGTERM or SIGINT (`nos-watchdog` sends SIGINT to stop an
/// instance). `true` for SIGTERM: a planned restart (RFC 8706 PR).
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
        let args = Args::try_parse_from(["nos-isisd", "--instance", "i1"]).unwrap();
        assert_eq!(args.instance, "i1");
        assert!(Args::try_parse_from(["nos-isisd"]).is_err());
    }

    #[tokio::test]
    async fn a_planned_stop_writes_the_marker_and_announces_pr_only_for_a_restarter() {
        use nos_proto::schema::IsisRestartMode;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.gr");
        let inst = instance::Instance::new(Timers::default());
        // No configuration: nothing to announce, a stale marker goes.
        std::fs::write(&path, "x").unwrap();
        announce_restart(&inst, &path, true).await;
        assert!(!path.exists());
        let cfg = nos_isis::engine::InstanceCfg {
            srv6_locators: Vec::new(),
            system_id: nos_isis::packet::SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: None,
            is_type: nos_proto::schema::IsisType::Level2,
            overload: false,
            leak_l2_into_l1: false,
            redistribute_metric: 0,
            auth: [None, None],
            restart_mode: IsisRestartMode::Restarter,
            restart_timers: (3, 60, 45),
            mt_ipv6: false,
            segment_routing: None,
            lfa: false,
            remote_lfa: false,
            ti_lfa: None,
            links: std::collections::BTreeMap::new(),
        };
        inst.engine
            .lock()
            .set_config(Some(cfg), std::time::Instant::now());
        // SIGINT: no marker.
        announce_restart(&inst, &path, false).await;
        assert!(!path.exists());
        assert_eq!(inst.engine.lock().planned_shutdown, None);
        // SIGTERM: planned marker and PR.
        announce_restart(&inst, &path, true).await;
        let m = restart::take_marker(&path, restart::unix_now()).unwrap();
        assert!(m.planned);
        assert_eq!(inst.engine.lock().planned_shutdown, Some(45));
    }

    #[test]
    fn dev_args_shape_the_timers() {
        let base = DevArgs::default().timers();
        let dev = DevArgs {
            isis_age_multiplier: 1,
            isis_spf_delay_ms: Some(7),
        };
        assert_eq!(dev.timers().spf_delay, std::time::Duration::from_millis(7));
        assert_eq!(base.max_age, Timers::default().max_age);
    }
}
