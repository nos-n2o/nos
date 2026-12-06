use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use nos_daemon::bootstrap;
use nos_probe::server;
use nos_proto::{DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::info;

const DEFAULT_LISTEN_SOCKET: &str = "/run/nos/probe.sock";

#[derive(Parser)]
#[command(name = "nos-probed", about = "NOS ping/traceroute/mtr daemon")]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for probe sessions.
    #[arg(long, default_value = DEFAULT_LISTEN_SOCKET)]
    listen_socket: PathBuf,

    /// Unix socket to forward this process's log events to.
    #[arg(long, default_value = DEFAULT_LOG_SOCKET)]
    log_socket: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let identity = bootstrap::identity()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    bootstrap::init_tracing(
        "nos-probed",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx,
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(listen_socket = %args.listen_socket.display(), "nos-probed starting");

    let server_task = server::start(&args.listen_socket, args.watchdog_socket.clone(), &identity)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start probe IPC server"))
        .context("starting probe IPC server")?;

    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }
    info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
    server_task.abort();
    info!("shutting down");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn args_parse() {
        Args::command().debug_assert();
        let args = Args::try_parse_from(["nos-probed"]).unwrap();
        assert_eq!(args.listen_socket, PathBuf::from(DEFAULT_LISTEN_SOCKET));
    }
}
