//! `nos-sflowd`: sFlow v5 agent, #1800.

#![allow(
    clippy::cast_possible_truncation,
    reason = "XDR words are u32 by the sFlow v5 spec; every length is bounded by the datagram size"
)]

pub mod core;
pub mod daemon;
pub mod encode;
pub mod link_client;
pub mod server;
