//! `nos-qosd`'s IPC query protocol (#1804): backs `show qos interface <name>`
//! and the REST `GET /v1/qos`. A one-shot request/event pair framed by
//! `IpcCodec` over a Unix socket resolved through the watchdog broker
//! (`ServiceRef::Qos`).

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// The mark byte `nos-qosd` and `nos-acld` write the class into (byte 3,
/// `0xFF000000`). The byte holds `class + 1`, so 0 means "not classified".
/// PBR uses byte 2 (#1790).
pub const QOS_MARK_MASK: u32 = 0xFF00_0000;
/// The shift of the class in the mark.
pub const QOS_MARK_SHIFT: u32 = 24;

/// The mark `class` is written as.
pub const fn qos_mark(class: u8) -> u32 {
    (class as u32 + 1) << QOS_MARK_SHIFT
}

/// One class of an interface: the kernel's counters of its band.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct QosClassStatus {
    /// Class, 0 to 7.
    #[view(brief, unit = count, sort)]
    pub class: u8,
    /// `strict` or `dwrr`.
    #[view(brief, text)]
    pub scheduler: String,
    /// The shaper rate in kilobits per second, if any.
    #[view(brief, unit = count)]
    pub shaper_rate: Option<u64>,
    /// Packets sent.
    #[view(brief, unit = count)]
    pub packets: u64,
    /// Bytes sent.
    #[view(brief, unit = count)]
    pub bytes: u64,
    /// Packets dropped.
    #[view(brief, unit = count)]
    pub drops: u64,
    /// Packets that hit the shaper's limit.
    #[view(brief, unit = count)]
    pub overlimits: u64,
    /// Bytes queued now.
    #[view(brief, unit = count)]
    pub backlog: u64,
    /// `none` or `fq-codel`.
    #[view(brief, text)]
    pub aqm: String,
    /// The `aqm-limit` in packets, if any.
    #[view(unit = count)]
    pub aqm_limit: Option<u32>,
    /// Packets `CoDel` marked CE instead of dropping (`fq-codel`).
    #[view(brief, unit = count)]
    pub ecn_marked: u64,
    /// Packets marked CE by `ecn-threshold`; can overlap `ecn_marked`.
    #[view(brief, unit = count)]
    pub ce_marked: u64,
}

/// One interface with a `QoS` profile.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct QosInterfaceStatus {
    /// Interface (or port aggregate) name.
    #[view(brief, text, sort)]
    pub interface: String,
    /// The profile.
    #[view(brief, text)]
    pub profile: String,
    /// What the ingress classifier reads: `none`, `dscp` or `pcp`.
    #[view(brief, text)]
    pub trust: String,
    /// The whole-port shaper rate in kilobits per second, if any.
    #[view(brief, unit = count)]
    pub port_shaper_rate: Option<u64>,
    /// True once the qdiscs are installed on the kernel device.
    #[view(brief, text)]
    pub applied: bool,
    /// The classes, 7 down to 0.
    #[view(nested)]
    pub classes: Vec<QosClassStatus>,
}

/// What `show qos` prints.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, View)]
pub struct QosStatus {
    /// Every interface with a profile.
    #[view(nested)]
    pub interfaces: Vec<QosInterfaceStatus>,
}

/// Messages sent from a client to `nos-qosd`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum QosRequest {
    /// One-shot: the current status with fresh kernel counters.
    GetStatus,
}

/// Messages sent from `nos-qosd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum QosEvent {
    /// Reply to `GetStatus`.
    Status(QosStatus),
}
