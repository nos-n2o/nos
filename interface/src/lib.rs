//! `nos-interfaced`: `state` (built from config), `reconcile` (diff-triggered resync), `server`, `driver/` (Linux or noop).

pub mod dhcp;
pub mod driver;
pub mod mac_limit;
pub mod reconcile;
pub mod server;
pub mod state;

pub use state::{InterfaceState, Interfaces};
