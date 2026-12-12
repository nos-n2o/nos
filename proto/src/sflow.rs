//! `nos-sflowd`'s IPC query protocol (#1800): backs `show sflow` and the REST
//! `GET /v1/sflow`. A one-shot request/event pair framed by `IpcCodec` over a
//! Unix socket resolved through the watchdog broker (`ServiceRef::Sflow`).

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// The psample group of `nos-acld`'s sFlow sampling filters ("SFL"); `nos-sflowd`
/// reads only this group. Not `nos-acld`'s `log` group.
pub const SFLOW_PSAMPLE_GROUP: u32 = 0x53_464c;

/// One configured collector, as `nos-sflowd` sees it.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct SflowCollectorStatus {
    /// The collector name from the config.
    #[view(brief, text, sort)]
    pub name: String,
    /// `address:port`.
    #[view(brief, text)]
    pub target: String,
    /// Datagrams sent.
    #[view(brief, unit = count)]
    pub datagrams: u64,
    /// Datagrams the socket refused.
    #[view(brief, unit = count)]
    pub errors: u64,
    /// The last send failure.
    #[view(brief, text)]
    pub last_error: Option<String>,
}

/// One sampled interface.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct SflowInterfaceStatus {
    /// Interface name.
    #[view(brief, text, sort)]
    pub interface: String,
    /// Its ifindex (the sFlow source id), `None` while the link is unknown.
    #[view(brief, unit = count)]
    pub ifindex: Option<u32>,
    /// Flow samples sent.
    #[view(brief, unit = count)]
    pub flow_samples: u64,
    /// Counter samples sent.
    #[view(brief, unit = count)]
    pub counter_samples: u64,
    /// Estimate of the packets seen: the sum of the sampling rate over the
    /// samples received.
    #[view(brief, unit = count)]
    pub sample_pool: u64,
    /// Samples the kernel lost before `nos-sflowd` read them.
    #[view(brief, unit = count)]
    pub drops: u64,
}

/// What `show sflow` prints.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct SflowStatus {
    /// The configured sampling rate (one in N).
    #[view(brief, unit = count)]
    pub sampling_rate: u32,
    /// Seconds between counter samples.
    #[view(brief, unit = secs)]
    pub polling_interval: u32,
    /// Every collector.
    #[view(nested)]
    pub collectors: Vec<SflowCollectorStatus>,
    /// Every sampled interface.
    #[view(nested)]
    pub interfaces: Vec<SflowInterfaceStatus>,
}

/// Messages sent from a client to `nos-sflowd`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum SflowRequest {
    /// One-shot: the current status.
    GetStatus,
}

/// Messages sent from `nos-sflowd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum SflowEvent {
    /// Reply to `GetStatus`.
    Status(SflowStatus),
}
