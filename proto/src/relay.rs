//! `nos-relayd`'s IPC query protocol (#1743): backs `show dhcp-relay` and the
//! REST `GET /v1/dhcp-relay`. A one-shot request/event pair framed by
//! `IpcCodec` over a Unix socket resolved through the watchdog broker
//! (`ServiceRef::Relay`).

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// Counters of one relayed link and address family.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct RelayLinkStatus {
    /// Kernel device of the client link.
    #[view(brief, text, sort)]
    pub interface: String,
    /// The `dhcp-relay-profile` attached to it.
    #[view(brief, text)]
    pub profile: String,
    /// `v4` or `v6`.
    #[view(brief, text)]
    pub family: String,
    /// Client packets sent to the servers.
    #[view(brief, unit = count)]
    pub requests_relayed: u64,
    /// Server replies sent to clients.
    #[view(brief, unit = count)]
    pub replies_relayed: u64,
    /// Dropped: not a valid packet.
    #[view(brief, unit = count)]
    pub malformed: u64,
    /// Dropped: hop limit reached.
    #[view(brief, unit = count)]
    pub hop_limit: u64,
    /// Dropped: `giaddr` is an address of this router.
    #[view(brief, unit = count)]
    pub giaddr_spoof: u64,
    /// Dropped: option 82 from a client.
    #[view(brief, unit = count)]
    pub option82_present: u64,
    /// Dropped: the link has no usable address.
    #[view(brief, unit = count)]
    pub no_address: u64,
    /// Dropped: over the rate limit.
    #[view(brief, unit = count)]
    pub rate_limited: u64,
    /// Dropped: a reply that names no relayed link.
    #[view(brief, unit = count)]
    pub unmatched: u64,
    /// Dropped: a send to a server failed.
    #[view(brief, unit = count)]
    pub server_unreachable: u64,
    /// Relayed without option 82 because it did not fit.
    #[view(brief, unit = count)]
    pub option82_skipped: u64,
}

/// What `show dhcp-relay` prints.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct RelayStatus {
    /// One row per link and family.
    #[view(nested)]
    pub links: Vec<RelayLinkStatus>,
}

/// Messages sent from a client to `nos-relayd`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum RelayRequest {
    /// One-shot: the current counters.
    Status,
}

/// Messages sent from `nos-relayd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum RelayEvent {
    /// Reply to `Status`.
    Status(RelayStatus),
}
