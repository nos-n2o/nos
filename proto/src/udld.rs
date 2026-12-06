//! `nos-udldd`'s IPC query protocol (#1859): backs `show udld`, the REST
//! `GET /v1/udld` and `clear udld`. A one-shot request/event pair framed by
//! `IpcCodec` over a Unix socket resolved through the watchdog broker
//! (`ServiceRef::Udld`), like `lldp` and `radv`.

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

use crate::schema::UdldMode;

/// What a port currently knows about its link.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdldState {
    /// No neighbour heard, or detection still running.
    Unknown,
    /// A neighbour echoes this port.
    Bidirectional,
    /// A neighbour is heard but never echoes this port.
    Unidirectional,
}

/// One UDLD-enabled interface, for `show udld`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct UdldPortStatus {
    /// Interface name.
    #[view(brief)]
    pub interface: String,
    /// Configured mode.
    #[view(brief, text)]
    pub mode: UdldMode,
    /// The verdict.
    #[view(brief, text)]
    pub state: UdldState,
    /// Neighbours heard, as `<device-id> <port-id>`.
    #[view(brief, text)]
    pub neighbours: Vec<String>,
    /// UDLD holds the link down (mode `shutdown` fired).
    #[view(brief, unit = bool)]
    pub err_disabled: bool,
}

/// Messages sent from a client to `nos-udldd`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum UdldRequest {
    /// One-shot: every UDLD-enabled interface.
    GetPorts,
    /// One-shot: release an interface UDLD holds down and restart detection.
    Clear {
        /// Interface name.
        interface: String,
    },
}

/// Messages sent from `nos-udldd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum UdldEvent {
    /// Reply to `GetPorts`.
    Ports(Vec<UdldPortStatus>),
    /// Reply to `Clear`: `true` when the interface runs UDLD, else `false`.
    Cleared(bool),
}
