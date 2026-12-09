//! `nos-fdbd`: `fdb` (MAC table), `df` (DF election), `reconcile`, `server`, `driver/`, `oism` (RFC 9625) and the BGP/interface/mrouted clients.

pub mod bgp_client;
pub mod df;
pub mod driver;
pub mod fdb;
pub mod interface_client;
pub mod mrouted_client;
pub mod oism;
pub mod reconcile;
pub mod server;

pub use driver::{DriverError, FdbDriver, LinuxFdbDriver, NoopFdbDriver};
pub use fdb::Fdb;
