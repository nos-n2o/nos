#[cfg(feature = "shared")]
use nos_dylib as _;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use nos_vrrp::active::Pusher;
use nos_vrrp::reconcile::Routers;
use nos_vrrp::router::Status;
use nos_vrrp::track::Tracker;
use nos_vrrp::{link_client, reconcile, server};
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Parser)]
#[command(name = "nos-vrrpd", about = "NOS VRRPv3 daemon (RFC 9568)")]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for `show vrrp` queries.
    #[arg(long, default_value = "/run/nos/vrrp.sock")]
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
        "nos-vrrpd",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!("nos-vrrpd starting");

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

    let status = Status::default();
    let server_task = server::start(&args.listen_socket, status.clone(), &identity)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start vrrp IPC server"))
        .context("starting vrrp IPC server")?;
    let (links_tx, links_rx) = watch::channel(link_client::LinkTable::default());
    let link_task = tokio::spawn(link_client::run(
        args.watchdog_socket.clone(),
        links_tx,
        shutdown_rx.clone(),
    ));
    let (bfd_tx, bfd_rx) = watch::channel(BTreeSet::new());
    let pusher = Arc::new(Pusher::new(args.watchdog_socket.clone()));
    // Start with nothing Active: a previous run's addresses come off.
    pusher.repush().await;
    let routers = Routers::new(
        args.watchdog_socket.clone(),
        links_rx,
        bfd_rx,
        pusher,
        status,
    );
    let tracker = Tracker::new(args.watchdog_socket.clone(), bfd_tx, shutdown_rx.clone());
    let reconcile_task = tokio::spawn(reconcile::run(
        config_socket,
        routers,
        tracker,
        shutdown_rx.clone(),
    ));

    bootstrap::shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!("shutdown signal received");
    // Every Active router sends priority 0 and gives its addresses back.
    let _ = shutdown_tx.send(true);
    let _ = link_task.await;
    if let Err(e) = reconcile_task.await {
        warn!(error = %e, "reconcile task ended abnormally");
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
        let args = Args::try_parse_from(["nos-vrrpd"]).unwrap();
        assert_eq!(args.listen_socket, PathBuf::from("/run/nos/vrrp.sock"));
    }
}
