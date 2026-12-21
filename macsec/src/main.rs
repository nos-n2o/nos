#[cfg(feature = "shared")]
use nos_dylib as _;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_macsec::daemon::{self, Params};
use nos_macsec::link::Shared;
use nos_macsec::server;
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use tokio::sync::watch;
use tracing::{info, warn};

/// One process for every MACsec link, like `nos-udldd`.
const DEFAULT_LISTEN_SOCKET: &str = "/run/nos/macsec.sock";

/// Test-only inputs (#1214): the flags exist only in a `dev-args` build.
#[derive(Default)]
#[cfg_attr(feature = "dev-args", derive(clap::Args))]
struct DevArgs {
    /// A file whose content changing makes the key server issue a new SAK
    /// (e2e only, via `--macsecd-arg`).
    #[cfg_attr(feature = "dev-args", arg(long, hide = true))]
    rekey_file: Option<PathBuf>,
}

#[derive(Parser)]
#[command(name = "nos-macsecd", about = "NOS MACsec key agreement (MKA) daemon")]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for `show macsec`.
    #[arg(long, default_value = DEFAULT_LISTEN_SOCKET)]
    listen_socket: PathBuf,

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
        "nos-macsecd",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(listen_socket = %args.listen_socket.display(), "nos-macsecd starting");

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

    let shared = Shared::default();
    let server_task = server::start(
        &args.listen_socket,
        shared.clone(),
        args.watchdog_socket.clone(),
        &identity,
    )
    .inspect_err(|e| tracing::error!(error = %e, "failed to start macsec IPC server"))
    .context("starting macsec IPC server")?;
    let actor = tokio::spawn(daemon::run(
        Params {
            config_socket,
            watchdog_socket: args.watchdog_socket.clone(),
            rekey_file: args.dev.rekey_file.clone(),
        },
        shared,
        shutdown_rx.clone(),
    ));

    bootstrap::shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
    if let Err(e) = actor.await {
        warn!(error = %e, "macsec actor ended abnormally");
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
        let args = Args::try_parse_from(["nos-macsecd"]).unwrap();
        assert_eq!(args.listen_socket, PathBuf::from(DEFAULT_LISTEN_SOCKET));
    }
}
