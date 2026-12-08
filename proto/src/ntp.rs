//! `nos-ntpd`'s IPC query protocol (#1769): backs `show ntp` and the REST
//! `GET /v1/ntp`. A one-shot request/event pair framed by `IpcCodec` over a
//! Unix socket resolved through the watchdog broker (`ServiceRef::Ntp`).

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// One configured time server, as `nos-ntpd` sees it.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct NtpServerStatus {
    /// The server name from the config.
    #[view(brief, text, sort)]
    pub name: String,
    /// The server answered one of the last eight polls.
    #[view(brief, unit = bool)]
    pub reachable: bool,
    /// Its time is the one the clock follows.
    #[view(brief, unit = bool)]
    pub selected: bool,
    /// Stratum of the last good reply.
    #[view(brief, unit = count)]
    pub stratum: Option<u8>,
    /// Clock offset of the best sample, microseconds (server minus us).
    #[view(brief, unit = count)]
    pub offset_us: Option<i64>,
    /// Round-trip delay of the best sample, microseconds.
    #[view(brief, unit = micros)]
    pub delay_us: Option<u64>,
    /// Spread of the filter samples, microseconds.
    #[view(brief, unit = micros)]
    pub jitter_us: Option<u64>,
    /// Seconds between two polls now.
    #[view(brief, unit = secs)]
    pub poll_secs: u32,
    /// Seconds since the Unix epoch of the last good reply.
    #[view(brief, text)]
    pub last_sync: Option<u64>,
    /// NTS cookies left (`None` without NTS).
    #[view(brief, unit = count)]
    pub nts_cookies: Option<u32>,
    /// The server asked us to stop (`DENY` or `RSTR`).
    #[view(brief, unit = bool)]
    pub stopped: bool,
    /// The last failure on this server.
    #[view(brief, text)]
    pub last_error: Option<String>,
}

/// What `show ntp` prints.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct NtpStatus {
    /// The clock follows a server.
    #[view(brief, unit = bool)]
    pub synchronized: bool,
    /// `linux` or `noop`.
    #[view(brief, text)]
    pub clock_driver: String,
    /// Seconds since the Unix epoch of the last step.
    #[view(brief, text)]
    pub last_step: Option<u64>,
    /// Seconds since the Unix epoch of the last slew.
    #[view(brief, text)]
    pub last_slew: Option<u64>,
    /// Set when an offset above the panic limit was refused.
    #[view(brief, text)]
    pub panic: Option<String>,
    /// Every server.
    #[view(nested)]
    pub servers: Vec<NtpServerStatus>,
}

/// Messages sent from a client to `nos-ntpd`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum NtpRequest {
    /// One-shot: the current status.
    Status,
}

/// Messages sent from `nos-ntpd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum NtpEvent {
    /// Reply to `Status`.
    Status(NtpStatus),
}
