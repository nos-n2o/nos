//! Boilerplate every NOS daemon shares: resolving endpoints through
//! `nos-watchdogd`, fetching/subscribing to `nos-configd`, one-shot IPC
//! queries and the `main()` tracing/identity bootstrap. Depends only on
//! `nos-proto`, `nos-pki` and `nos-log-client`, never on another component.

pub mod bfd_client;
pub mod bootstrap;
pub mod clock;
pub mod config;
pub mod dns;
pub mod ipc;
pub mod liveness;
pub mod pool;
pub mod ratelimit;
#[cfg(feature = "serve")]
pub mod serve;
pub mod stamp_client;
pub mod topology;
pub mod vrf;
pub mod watchdog;

/// Typed-event emitter (#2035), re-exported so a daemon needs no `nos-log-client` dependency of its own.
pub use nos_log_client::emit;
