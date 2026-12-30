// nos-isis: a from-scratch IS-IS (ISO 10589, RFC 1195) implementation, see
// isis/CLAUDE.md. One `nos-isisd` process per `IsisInstance`, a raw
// `AF_PACKET` socket per circuit, never rtnetlink.

/// The daemon's name in log lines.
pub const DAEMON: &str = "nos-isisd";

pub mod adjacency;
pub mod auth;
pub mod bfd_client;
pub mod circuit;
pub mod engine;
pub mod fletcher;
pub mod instance;
pub mod interface_client;
pub mod link_client;
pub mod lsdb;
pub mod originate;
pub mod packet;
pub mod reconcile;
pub mod restart;
pub mod rib_push_client;
pub mod server;
pub mod spf;
pub mod sr;
pub mod topology;
