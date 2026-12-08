//! `nos-ztpd`'s IPC query protocol (#1841): backs `show ztp` and the REST
//! `GET /v1/ztp`. A one-shot request/event pair framed by `IpcCodec` over a
//! Unix socket resolved through the watchdog broker (`ServiceRef::Ztp`).

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// Where the ZTP run stands.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZtpState {
    /// Waiting for `nos-configd` to report factory default.
    Waiting,
    /// Asking DHCP for an offer.
    Discovering,
    /// Fetching the config file.
    Fetching,
    /// The config was applied.
    Applied,
    /// The last attempt failed; a retry follows.
    Failed,
    /// Not running: ZTP is off, or the router is no longer at factory default.
    Idle,
}

/// What `show ztp` prints.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct ZtpStatus {
    /// Where the run stands.
    #[view(brief, text)]
    pub state: ZtpState,
    /// Interface of the current or last attempt.
    #[view(brief, text)]
    pub interface: Option<String>,
    /// URL of the current or last attempt (DHCP option 67).
    #[view(brief, text)]
    pub url: Option<String>,
    /// Why the last attempt failed.
    #[view(brief, text)]
    pub last_error: Option<String>,
    /// Attempts made so far.
    #[view(brief, unit = count)]
    pub attempts: u32,
    /// Seconds since the Unix epoch when the config was applied.
    #[view(brief, text)]
    pub applied_at: Option<u64>,
}

/// Messages sent from a client to `nos-ztpd`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum ZtpRequest {
    /// One-shot: the current status.
    Status,
}

/// Messages sent from `nos-ztpd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum ZtpEvent {
    /// Reply to `Status`.
    Status(ZtpStatus),
}
