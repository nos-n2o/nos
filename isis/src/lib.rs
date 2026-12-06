// nos-isis: a from-scratch IS-IS (ISO 10589, RFC 1195) implementation, see
// isis/CLAUDE.md. One `nos-isisd` process per `IsisInstance`, a raw
// `AF_PACKET` socket per circuit, never rtnetlink.

/// The daemon's name in log lines.
pub const DAEMON: &str = "nos-isisd";

pub mod adjacency;
pub mod fletcher;
pub mod packet;

/// The generic SPF (`nos-spf`); not used until the LSDB part (#1966).
pub use nos_spf as spf;
