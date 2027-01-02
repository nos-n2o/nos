#[cfg(feature = "shared")]
use nos_dylib as _;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_dhcp_client::reconcile::Clients;
use nos_dhcp_client::state::Shared;
use nos_dhcp_client::{link_client, reconcile, server};
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Parser)]
#[command(name = "nos-dhcpcd", about = "NOS DHCP client daemon")]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for `show dhcp client`.
    #[arg(long, default_value = "/run/nos/dhcp-client.sock")]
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
        "nos-dhcpcd",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!("nos-dhcpcd starting");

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

    let state = Shared::default();
    let server_task = server::start(&args.listen_socket, state.clone(), &identity)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start dhcp client IPC server"))
        .context("starting dhcp client IPC server")?;
    let (links_tx, links_rx) = watch::channel(link_client::Links::default());
    tokio::spawn(link_client::run(
        args.watchdog_socket.clone(),
        links_tx,
        shutdown_rx.clone(),
    ));
    let clients = Clients::new(state, links_rx, args.watchdog_socket.clone());
    let reconcile_task = tokio::spawn(reconcile::run(config_socket, clients, shutdown_rx.clone()));

    bootstrap::shutdown_signal()
        .await
        .context("waiting for shutdown signal")?;
    info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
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
        let args = Args::try_parse_from(["nos-dhcpcd"]).unwrap();
        assert_eq!(
            args.listen_socket,
            PathBuf::from("/run/nos/dhcp-client.sock")
        );
    }
}
