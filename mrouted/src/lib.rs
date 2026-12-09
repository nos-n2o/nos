//! `nos-mrouted`: IGMP/MLD router side, PIM-SM/SSM and BSR for every routing
//! table with `multicast-routing enabled` (#1827, #1830). See `CLAUDE.md`.

/// What the running config asks for: tables and their multicast links.
pub mod config;
/// IGMPv1/v2/v3 codec (RFC 1112, 2236, 3376).
pub mod igmp;
/// Router side of IGMP and MLD for one link and family (RFC 3376, 3810).
pub mod membership;
/// MLDv1/v2 codec (RFC 2710, 3810).
pub mod mld;
/// PIM-SM/SSM (RFC 7761) and BSR (RFC 5059).
pub mod pim;
/// Reverse-path forwarding from a `nos-ribd` lookup.
pub mod rpf;
