#[cfg(feature = "shared")]
use nos_dylib as _;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use nos_qos::daemon::{self, Params, Shared};
use nos_qos::kernel::Kernel;
use nos_qos::server;
use tokio::sync::watch;
use tracing::{info, warn};

/// One process for every `QoS` interface, like `nos-udldd`.
const DEFAULT_LISTEN_SOCKET: &str = "/run/nos/qos.sock";

#[derive(Parser)]
#[command(name = "nos-qosd", about = "NOS sFlow v5 agent")]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for `show qos`.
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
        "nos-qosd",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(listen_socket = %args.listen_socket.display(), "nos-qosd starting");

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
    let kernel: Arc<dyn Kernel> = Arc::new(nos_qos::kernel::Linux);
    let server_task = server::start(
        &args.listen_socket,
        status.clone(),
        kernel.clone(),
        &identity,
    )
    .inspect_err(|e| tracing::error!(error = %e, "failed to start qos IPC server"))
    .context("starting qos IPC server")?;
    let actor = tokio::spawn(daemon::run(
        Params {
            config_socket,
            watchdog_socket: args.watchdog_socket.clone(),
        },
        status,
        kernel,
        shutdown_rx.clone(),
    ));

    bootstrap::shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
    if let Err(e) = actor.await {
        warn!(error = %e, "qos actor ended abnormally");
    }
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
        let args = Args::try_parse_from(["nos-qosd"]).unwrap();
        assert_eq!(args.listen_socket, PathBuf::from(DEFAULT_LISTEN_SOCKET));
    }
}
