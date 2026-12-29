//! `nos-stampd`'s wire types (#2065): the queries behind `show stamp` and
//! `GET /v1/stamp/...`, and the feed of measured link delays to the IGP daemons
//! (`ServiceRef::Stamp`).

use std::net::IpAddr;

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// What an IGP does with the measured delay of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkDelayState {
    /// No result yet: keep what is advertised.
    Pending,
    /// Advertise this delay, in microseconds (1 to 16777215).
    Valid {
        /// Smallest delay.
        min: u32,
        /// Largest delay.
        max: u32,
    },
    /// The measurement stopped and the hold time passed: advertise the
    /// configured constant, or no delay when there is none.
    Lost,
}

/// The measured delay of one link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDelay {
    /// The link as the config names it (`eth1.0`).
    pub interface: String,
    /// What to advertise.
    pub state: LinkDelayState,
    /// How long a subscriber keeps the value after it lost `nos-stampd`, seconds.
    pub hold_time_secs: u32,
}

/// The state of a session.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StampSessionState {
    /// No measurement interval had a result yet.
    #[default]
    Pending,
    /// The last measurement interval had a result.
    Up,
    /// The last measurement interval had no result.
    Down,
}

/// The results of one measurement interval.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, View)]
pub struct StampResult {
    /// Probes with an outcome (answered or lost) in the interval.
    #[view(unit = count)]
    pub probes: u32,
    /// Probes without an answer.
    #[view(unit = count)]
    pub lost: u32,
    /// Smallest delay; none when no probe was answered.
    #[view(brief, unit = micros)]
    pub min_delay_us: Option<u32>,
    /// Average delay.
    #[view(brief, unit = micros)]
    pub avg_delay_us: Option<u32>,
    /// Largest delay.
    #[view(brief, unit = micros)]
    pub max_delay_us: Option<u32>,
    /// Mean difference between consecutive delays.
    #[view(brief, unit = micros)]
    pub jitter_us: Option<u32>,
    /// Round-trip loss, percent.
    #[view(brief, unit = count)]
    pub loss_percent: u8,
}

/// One `stamp-session`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
#[allow(clippy::struct_excessive_bools)] // independent facts about a session
pub struct StampSessionStatus {
    /// The session.
    #[view(brief, text, sort)]
    pub name: String,
    /// The measured link, for a link session.
    #[view(brief, text)]
    pub interface: Option<String>,
    /// The routing table, for a session in a table.
    #[view(brief, text)]
    pub routing_table: Option<String>,
    /// The reflector's address.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(brief, text)]
    pub destination: IpAddr,
    /// The reflector's UDP port.
    #[view(text)]
    pub port: u16,
    /// The `stamp-profile`.
    #[view(brief, text)]
    pub profile: String,
    /// The session's state.
    #[view(brief, text)]
    pub state: StampSessionState,
    /// Probes are authenticated.
    #[view(unit = bool)]
    pub authenticated: bool,
    /// Why nothing is sent (`no-key`, `no-socket`), empty when probes go out.
    #[view(text)]
    pub blocked: String,
    /// Probes sent.
    #[view(unit = count)]
    pub sent: u64,
    /// Answers accepted.
    #[view(unit = count)]
    pub received: u64,
    /// Probes without an answer.
    #[view(unit = count)]
    pub lost: u64,
    /// Answers dropped because the authentication failed.
    #[view(unit = count)]
    pub auth_failures: u64,
    /// Answers dropped because they are malformed or match no waiting probe.
    #[view(unit = count)]
    pub invalid_replies: u64,
    /// Samples dropped because a clock stepped or the time stamps are not possible.
    #[view(unit = count)]
    pub discarded_samples: u64,
    /// The last complete measurement interval.
    #[view(nested)]
    pub last: Option<StampResult>,
    /// The average delay is above `delay-threshold`.
    #[view(unit = bool)]
    pub delay_threshold_exceeded: bool,
    /// The loss is above `loss-threshold`.
    #[view(unit = bool)]
    pub loss_threshold_exceeded: bool,
    /// The minimum delay handed to the IGPs (link sessions).
    #[view(unit = micros)]
    pub advertised_min_us: Option<u32>,
    /// The maximum delay handed to the IGPs (link sessions).
    #[view(unit = micros)]
    pub advertised_max_us: Option<u32>,
    /// How many times the value handed to the IGPs changed.
    #[view(unit = count)]
    pub advertisements: u64,
}

/// One reflector socket: a routing table and an address family.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct StampReflectorStatus {
    /// The routing table.
    #[view(brief, text, sort)]
    pub routing_table: String,
    /// `ipv4` or `ipv6`.
    #[view(brief, text)]
    pub family: String,
    /// The UDP port.
    #[view(brief, text)]
    pub port: u16,
    /// The socket is open.
    #[view(brief, unit = bool)]
    pub listening: bool,
    /// Only authenticated probes are answered.
    #[view(brief, unit = bool)]
    pub authenticated: bool,
    /// Probes received.
    #[view(brief, unit = count)]
    pub received: u64,
    /// Probes answered.
    #[view(brief, unit = count)]
    pub reflected: u64,
    /// Dropped: the source is outside `allow-from`.
    #[view(brief, unit = count)]
    pub dropped_source: u64,
    /// Dropped: the source port is the reflector port (a reflection loop).
    #[view(brief, unit = count)]
    pub dropped_loop: u64,
    /// Dropped: over the rate limit.
    #[view(brief, unit = count)]
    pub dropped_rate: u64,
    /// Dropped: wrong key, wrong mode, or the key label is unknown.
    #[view(brief, unit = count)]
    pub dropped_auth: u64,
    /// Dropped: too short, or without a time stamp.
    #[view(brief, unit = count)]
    pub dropped_malformed: u64,
}

/// Messages sent to `nos-stampd`. New variants are appended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StampRequest {
    /// One-shot: every session.
    GetSessions,
    /// One-shot: every reflector socket.
    GetReflector,
    /// Subscription of an IGP daemon: `LinkDelays` with every link session once
    /// the config is applied, then one `LinkDelay` per change.
    WatchLinkDelay,
}

/// Messages from `nos-stampd`. New variants are appended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StampEvent {
    /// Reply to `GetSessions`.
    Sessions(Vec<StampSessionStatus>),
    /// Reply to `GetReflector`.
    Reflector(Vec<StampReflectorStatus>),
    /// First reply to `WatchLinkDelay`: every link session. A link that is not
    /// in it has no session.
    LinkDelays(Vec<LinkDelay>),
    /// One link changed. A deleted session is `Lost`.
    LinkDelay(LinkDelay),
}
