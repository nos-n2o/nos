use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_isis::{instance, link_client, lsdb::Timers, reconcile, rib_push_client, server};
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
    let server_task = server::start(&listen_socket, inst, &identity)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start IS-IS IPC server"))
        .context("starting IS-IS IPC server")?;

    wait_for_shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!(instance = %args.instance, "shutdown signal received");
    let _ = shutdown_tx.send(true);
    if let Err(e) = reconcile_task.await {
        tracing::warn!(error = %e, "reconcile task ended abnormally");
    }
    link_task.abort();
    server_task.abort();
    engine_task.abort();
    push_task.abort();
    bfd_task.abort();
    info!(instance = %args.instance, "shutting down");
    Ok(())
}

/// Waits for SIGTERM or SIGINT (`nos-watchdog` sends SIGINT).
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
        let args = Args::try_parse_from(["nos-isisd", "--instance", "i1"]).unwrap();
        assert_eq!(args.instance, "i1");
        assert!(Args::try_parse_from(["nos-isisd"]).is_err());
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
