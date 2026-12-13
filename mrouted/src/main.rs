#[cfg(feature = "shared")]
use nos_dylib as _;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_mrouted::{reconcile, server};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use tokio::sync::watch;
use tracing::info;

#[derive(Parser)]
#[command(
    name = "nos-mrouted",
    about = "NOS multicast routing daemon (IGMP/MLD, PIM-SM/SSM, BSR)"
)]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for `show ip mroute` and friends.
    #[arg(long, default_value = "/run/nos/mrouted.sock")]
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
        "nos-mrouted",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!("nos-mrouted starting");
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
    let tables: server::Tables = Arc::new(Mutex::new(BTreeMap::new()));
    let server_task = server::start(&args.listen_socket, tables.clone(), &identity)
        .context("starting mrouted IPC server")?;
    let task = tokio::spawn(reconcile::run(
        args.watchdog_socket.clone(),
        config_socket,
        tables,
        shutdown_rx,
    ));
    bootstrap::shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!("shutdown signal received");
    // The kernel drops every MFC entry and VIF with the sockets.
    let _ = shutdown_tx.send(true);
    let _ = task.await;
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
        let args = Args::try_parse_from(["nos-mrouted"]).unwrap();
        assert_eq!(args.listen_socket, PathBuf::from("/run/nos/mrouted.sock"));
    }
}
