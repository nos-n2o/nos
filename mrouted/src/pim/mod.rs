//! PIM-SM/SSM (RFC 7761) and BSR (RFC 5059), IPv4 and IPv6. Pure state
//! machines with an injected clock; the table task drives them.

/// Assert metrics and the per-interface Assert state machine (4.6).
pub mod assert;
/// Bootstrap Router election and RP-Set distribution (RFC 5059).
pub mod bsr;
/// Every PIM message, encoded and decoded (4.9).
pub mod codec;
/// Neighbors, Hello options and DR election (4.3).
pub mod neighbor;
/// The RP-Set and group-to-RP mapping (4.7).
pub mod rp;
