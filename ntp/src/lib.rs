//! `nos-ntpd`: NTP client with NTS (RFC 8915), #1769.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    reason = "wire-format and fixed-point arithmetic; every width is bounded by the protocol"
)]

pub mod clock;
pub mod daemon;
pub mod discipline;
pub mod ke;
pub mod nts;
pub mod packet;
pub mod select;
pub mod server;
