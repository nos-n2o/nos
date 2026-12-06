use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use nos_daemon::{bootstrap, watchdog};
use nos_ntp::clock::{Clock, Linux, Noop};
use nos_ntp::daemon::{self, Params, Shared};
use nos_ntp::server;
use nos_proto::{ServiceRef, DEFAULT_LOG_SOCKET, DEFAULT_WATCHDOG_SOCKET};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::{info, warn};

const DEFAULT_LISTEN_SOCKET: &str = "/run/nos/ntp.sock";

/// Which clock the daemon moves. `Noop` is the lab's: there is no time
/// namespace, a real step would change the host clock.
#[derive(Clone, Copy, clap::ValueEnum, Default)]
#[cfg_attr(not(feature = "dev-args"), allow(dead_code))]
enum ClockKind {
    Noop,
    #[default]
    Linux,
}

/// Test-only inputs (#1214): the flags exist only in a `dev-args` build.
#[cfg_attr(feature = "dev-args", derive(clap::Args))]
struct DevArgs {
    /// Which clock to set.
    #[cfg_attr(feature = "dev-args", arg(long, value_enum, default_value_t = ClockKind::default()))]
    clock: ClockKind,
    /// Smallest poll exponent (6 = 64 s).
    #[cfg_attr(feature = "dev-args", arg(long, default_value_t = 6))]
    min_poll_exp: i8,
    /// Seconds between the packets of the first burst.
    #[cfg_attr(feature = "dev-args", arg(long, default_value_t = 2))]
    burst_secs: u64,
}

impl Default for DevArgs {
    fn default() -> Self {
        Self {
            clock: ClockKind::default(),
            min_poll_exp: 6,
            burst_secs: 2,
        }
    }
}

#[derive(Parser)]
#[command(name = "nos-ntpd", about = "NOS NTP/NTS client daemon")]
#[allow(clippy::struct_field_names)]
struct Args {
    /// Path to nos-watchdogd's broker socket.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    watchdog_socket: PathBuf,

    /// Unix socket to listen on for `show ntp`.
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
        "nos-ntpd",
        args.log_socket.clone(),
        identity.clone(),
        shutdown_rx.clone(),
    );
    nos_daemon::liveness::start(args.watchdog_socket.clone());
    info!(listen_socket = %args.listen_socket.display(), "nos-ntpd starting");

    let clock: Arc<dyn Clock> = match args.dev.clock {
        ClockKind::Noop => Arc::new(Noop::default()),
        ClockKind::Linux => Arc::new(Linux),
    };
    // Read-only adjtimex(0): proves the FFI loads, sets nothing.
    match nos_ntp::clock::probe() {
        Ok(state) => info!(state, clock = clock.name(), "ntp clock probe ok"),
        Err(e) => warn!(error = %e, "ntp clock probe failed"),
    }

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

    let status = Shared::new(clock.name());
    let server_task = server::start(&args.listen_socket, status.clone(), &identity)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start ntp IPC server"))
        .context("starting ntp IPC server")?;
    let actor = tokio::spawn(daemon::run(
        Params {
            config_socket,
            watchdog_socket: args.watchdog_socket.clone(),
            clock,
            min_poll_exp: args.dev.min_poll_exp,
            burst_secs: args.dev.burst_secs,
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
        warn!(error = %e, "ntp actor ended abnormally");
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
        let args = Args::try_parse_from(["nos-ntpd"]).unwrap();
        assert_eq!(args.listen_socket, PathBuf::from(DEFAULT_LISTEN_SOCKET));
    }
}
