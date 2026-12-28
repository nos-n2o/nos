//! `nos-ribd`: `rib` (multi-source table), `reconcile` (resync + kernel gate), `server`, `driver/` (Linux or noop) and the `*_client` pushes.

pub mod bfd_client;
pub mod bgp_client;
pub mod driver;
pub mod evpn;
pub mod evpn_client;
pub mod interface_client;
pub mod leak_client;
pub mod link_client;
pub mod ospf_client;
pub mod push_client;
pub mod reconcile;
pub mod rib;
pub mod server;
pub mod sr_policy;
pub mod vpn;
pub mod vpn_client;

pub use driver::{DriverError, LinuxRibDriver, NoopRibDriver, RibDriver};
pub use rib::{Rib, RibEntry, RouteSource};
