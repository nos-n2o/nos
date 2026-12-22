//! gNMI (#1776): the generated protocol types (`pb`) and `nos-gnmid`'s service.

/// The vendored `gnmi.proto` / `gnmi_ext.proto`, compiled by `build.rs`.
#[allow(
    missing_docs,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    unreachable_pub,
    reason = "generated code"
)]
pub mod pb {
    /// `gnmi_ext.proto`.
    pub mod gnmi_ext {
        include!(concat!(env!("OUT_DIR"), "/gnmi_ext.rs"));
    }
    /// `gnmi.proto`.
    pub mod gnmi {
        include!(concat!(env!("OUT_DIR"), "/gnmi.rs"));
    }
    pub use gnmi::*;
}

pub mod model;
pub mod service;
