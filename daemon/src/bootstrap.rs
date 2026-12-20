//! The start of every daemon's `main()`: IPC identity and tracing.

use std::path::PathBuf;

use anyhow::Context;
use nos_log_client::ForwardingLayer;
use nos_pki::Identity;
use tokio::sync::watch;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Reads this daemon's IPC identity from stdin, where `nos-watchdogd` hands
/// it over; there is no plaintext fallback.
pub fn identity() -> anyhow::Result<Identity> {
    Identity::from_stdin().context("reading this daemon's ipc identity")
}

/// Waits for SIGINT (what `nos-watchdogd` sends) or SIGTERM (a directly-run
/// daemon).
pub async fn shutdown_signal() -> anyhow::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }
    Ok(())
}

/// Installs the global subscriber (`EnvFilter`, default `trace`; fmt;
/// forwarding to `nos-logd`) and the panic hook. Must run inside a tokio
/// runtime. `log_shutdown` stops the forwarding loop: the caller flips it
/// last, so shutdown-time log lines are still forwarded.
pub fn init_tracing(
    name: impl Into<String>,
    log_socket: PathBuf,
    identity: Identity,
    log_shutdown: watch::Receiver<bool>,
) {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("trace")),
        )
        .with(tracing_subscriber::fmt::layer())
        .with(ForwardingLayer::install(
            name,
            log_socket,
            identity,
            log_shutdown,
        ))
        .init();
    nos_log_client::install_panic_hook();
    nos_log_client::emit(nos_proto::EventKind::DaemonReady);
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn a_signal_ends_the_wait() {
        for sig in [libc::SIGTERM, libc::SIGINT] {
            let t = tokio::spawn(super::shutdown_signal());
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            // SAFETY: raise(3) with a handled signal; the handler is installed above.
            #[allow(unsafe_code, reason = "test-only raise of a handled signal")]
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage -- test-only raise
            unsafe {
                libc::raise(sig)
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), t)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
}
