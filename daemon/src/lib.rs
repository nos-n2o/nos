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
pub mod vrf;
pub mod watchdog;
