//! `nos-vrrpd`: `VRRPv3` (RFC 9568), one fixed process for every virtual
//! router. See `vrrp/CLAUDE.md`.

pub mod active;
pub mod link_client;
pub mod packet;
pub mod reconcile;
pub mod router;
pub mod server;
pub mod socket;
pub mod state;
pub mod track;
