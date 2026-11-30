//! Hand-encoded Linux bridge MDB dump (`RTM_GETMDB`) over a plain
//! `NETLINK_ROUTE` socket: the multicast groups a snooping bridge learned,
//! per port, plus its multicast-router ports. `netlink-packet-route` has no
//! MDB messages, hence this crate. A leaf with no NOS dependencies, like
//! `nos-nexthop`. The dump is read-only; [`vxlan_add`]/[`vxlan_del`] write a
//! VXLAN device's MDB remotes (Linux >= 6.5), [`watch`] wakes on changes.
//!
//! [`dump`] blocks: call it from `spawn_blocking`.

#![allow(
    clippy::wildcard_imports,
    reason = "consts.rs is a flat list of uapi values the other modules use by name"
)]

mod consts;
mod decode;
mod encode;
mod socket;

pub use decode::{Dump, GroupMode, PortEntry, RouterPort, Source};
pub use socket::{dump, port_add, port_del, vxlan_add, vxlan_del, watch};
