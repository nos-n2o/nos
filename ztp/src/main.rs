use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use nos_ztp::daemon::{self, Params, Shared};
use nos_ztp::server;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::{info, warn};

/// One process for the whole router, like `nos-lldpd`.
const DEFAULT_LISTEN_SOCKET: &str = "/run/nos/ztp.sock";

#[derive(Parser)]
#[command(name = "nos-ztpd", about = "NOS zero-touch provisioning daemon")]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for `show ztp`.
    #[arg(long, default_value = DEFAULT_LISTEN_SOCKET)]
    listen_socket: PathBuf,

    /// Unix socket to forward this process's log events to.
    #[arg(long, default_value = DEFAULT_LOG_SOCKET)]
    log_socket: PathBuf,

    /// Seconds one interface may wait for a DHCP answer.
    #[arg(long, default_value_t = 10)]
    dhcp_timeout_secs: u64,

    /// Seconds before the first retry of a failed round (doubles to 900).
    #[arg(long, default_value_t = 30)]
    retry_min_secs: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let identity = bootstrap::identity()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    bootstrap::init_tracing(
        "nos-ztpd",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(listen_socket = %args.listen_socket.display(), "nos-ztpd starting");

    let Some(config_socket) = watchdog::resolve_with_retry(
        &args.watchdog_socket,
        ServiceRef::Config,
        &mut shutdown_rx.clone(),
    )
    .await
    else {
        info!("shutdown signal received while resolving nos-configd, exiting");
        return Ok(());
    };

    let status = Shared::new();
    let server_task = server::start(&args.listen_socket, status.clone(), &identity)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start ztp IPC server"))
        .context("starting ztp IPC server")?;
    let actor = tokio::spawn(daemon::run(
        Params {
            config_socket,
            dhcp_timeout: Duration::from_secs(args.dhcp_timeout_secs),
            retry_min: Duration::from_secs(args.retry_min_secs),
        },
        status,
        shutdown_rx.clone(),
    ));

    wait_for_shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
    if let Err(e) = actor.await {
        warn!(error = %e, "ztp actor ended abnormally");
    }
    server_task.abort();
    info!("shutting down");
    Ok(())
}

/// SIGINT is what `nos-watchdog` sends; SIGTERM is handled too.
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
        let args = Args::try_parse_from(["nos-ztpd"]).unwrap();
        assert_eq!(args.listen_socket, PathBuf::from(DEFAULT_LISTEN_SOCKET));
        assert_eq!(args.retry_min_secs, 30);
    }
}
