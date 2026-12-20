//! `nos-probed`'s IPC protocol (#1735): `ping`, `traceroute` and `mtr`. One
//! request opens a session; the daemon streams `ProbeEvent`s until `Done` or
//! `Refused`. Closing the connection cancels the session. Framed by
//! `IpcCodec` over a Unix socket resolved through the watchdog broker
//! (`ServiceRef::Probe`).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::schema::Host;
use crate::Actor;

/// Which tool a session runs.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeKind {
    /// ICMP echo, one probe per interval.
    Ping,
    /// TTL walk to the destination.
    Traceroute,
    /// Per-hop statistics over many cycles (report mode).
    Mtr,
}

impl ProbeKind {
    /// The command word.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Traceroute => "traceroute",
            Self::Mtr => "mtr",
        }
    }
}

/// The probe packet of a traceroute.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TraceMethod {
    /// UDP to port 33434 and up (the default).
    Udp,
    /// ICMP echo.
    Icmp,
}

/// One probe session. Every `None` takes the daemon's default; the daemon
/// checks every value against `Config.probe_policy` and its fixed ranges.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpec {
    /// The tool.
    pub kind: ProbeKind,
    /// Destination: an IP or a name (resolved with `Config.dns`).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub host: Host,
    /// Routing table to send from (default: the default VRF).
    #[serde(default)]
    pub routing_table: Option<String>,
    /// Source: a local address or an interface name.
    #[serde(default)]
    pub source: Option<String>,
    /// Probes (ping) or cycles (mtr).
    #[serde(default)]
    pub count: Option<u32>,
    /// Payload bytes.
    #[serde(default)]
    pub size: Option<u32>,
    /// Milliseconds between probes.
    #[serde(default)]
    pub interval_ms: Option<u32>,
    /// Milliseconds to wait for one reply.
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    /// TTL / hop limit of a ping.
    #[serde(default)]
    pub ttl: Option<u8>,
    /// Last hop of a traceroute or mtr.
    #[serde(default)]
    pub max_hops: Option<u8>,
    /// Probes per hop of a traceroute.
    #[serde(default)]
    pub queries: Option<u8>,
    /// Traceroute packet type.
    #[serde(default)]
    pub method: Option<TraceMethod>,
    /// Set the don't-fragment bit.
    #[serde(default)]
    pub df_bit: bool,
}

/// Messages sent from a client to `nos-probed`.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum ProbeRequest {
    /// Start a session. A `User` connection is attributed to its certificate;
    /// `Restd` vouches for the REST user in `actor`.
    Run {
        /// What to run.
        spec: ProbeSpec,
        /// The REST user (`Restd` only).
        actor: Option<Actor>,
    },
    /// Start a packet capture (#1775). Admin only; the session streams
    /// `CaptureStarted`, `Packet`s and `CaptureDone`.
    Capture {
        /// What to capture.
        spec: crate::capture::CaptureSpec,
        /// The REST user (`Restd` only).
        actor: Option<Actor>,
    },
}

/// What one reply says.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplyKind {
    /// Echo reply.
    Echo,
    /// A router on the path (TTL / hop limit exceeded).
    Hop,
    /// The destination answered (port unreachable).
    Destination,
    /// The path ends: destination-unreachable with this ICMP code.
    Unreachable(u8),
}

/// The statistics of one mtr hop.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopStat {
    /// Hop number (TTL).
    pub ttl: u8,
    /// The latest responder.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub addr: Option<IpAddr>,
    /// Probes sent.
    pub sent: u32,
    /// Replies received.
    pub received: u32,
    /// Last round trip, microseconds.
    pub last_us: Option<u64>,
    /// Mean round trip, microseconds.
    pub avg_us: Option<u64>,
    /// Best round trip, microseconds.
    pub best_us: Option<u64>,
    /// Worst round trip, microseconds.
    pub worst_us: Option<u64>,
    /// Standard deviation, microseconds.
    pub stdev_us: Option<u64>,
}

/// The end of a session.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Probes sent.
    pub sent: u32,
    /// Replies received.
    pub received: u32,
    /// Loss in tenths of a percent.
    pub loss_permille: u32,
    /// Shortest round trip, microseconds.
    pub min_us: Option<u64>,
    /// Mean round trip, microseconds.
    pub avg_us: Option<u64>,
    /// Longest round trip, microseconds.
    pub max_us: Option<u64>,
    /// Standard deviation, microseconds.
    pub mdev_us: Option<u64>,
    /// Why the session ended early (`duration`), if it did.
    pub truncated: Option<String>,
    /// Traceroute: the destination answered.
    pub reached: bool,
}

/// Why a session did not start.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalKind {
    /// Bad input or over a limit.
    Invalid,
    /// The role may not probe.
    Forbidden,
    /// A session limit is full.
    Busy,
    /// A dependency (config, DNS, routing table) is not ready.
    Unavailable,
}

/// Messages sent from `nos-probed` to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeEvent {
    /// The session runs; `dst` is the resolved destination.
    Started {
        /// The address probed.
        dst: IpAddr,
    },
    /// A reply.
    Reply {
        /// Probe number, from 1.
        seq: u32,
        /// TTL the probe left with (traceroute, mtr) or the reply's TTL (ping).
        ttl: u8,
        /// Who answered.
        from: IpAddr,
        /// Round trip, microseconds.
        rtt_us: u64,
        /// What the reply is.
        kind: ReplyKind,
    },
    /// No reply in time.
    Timeout {
        /// Probe number.
        seq: u32,
        /// TTL the probe left with.
        ttl: u8,
    },
    /// The kernel refused a send (no route, ...).
    SendError {
        /// Probe number.
        seq: u32,
        /// The error text.
        error: String,
    },
    /// mtr: the table after one cycle.
    HopStats(Vec<HopStat>),
    /// The session ended.
    Done(Summary),
    /// The session did not start.
    Refused {
        /// The class of the refusal.
        kind: RefusalKind,
        /// The reason, for the operator.
        reason: String,
    },
    /// A capture runs: the socket is open and filtering.
    CaptureStarted {
        /// Bytes kept per packet.
        snaplen: u32,
    },
    /// One captured packet.
    Packet {
        /// Capture time, microseconds since the Unix epoch.
        ts_us: u64,
        /// Length on the wire.
        orig_len: u32,
        /// The first `snaplen` bytes, an Ethernet frame.
        data: Vec<u8>,
    },
    /// A capture ended.
    CaptureDone(CaptureSummary),
}

/// The end of a capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSummary {
    /// Packets sent to the client.
    pub captured: u32,
    /// Packets the kernel dropped for lack of buffer.
    pub drops: u32,
    /// Why the capture ended early (a limit), if it did.
    pub truncated: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_round_trips_postcard_and_json() {
        let spec = ProbeSpec {
            kind: ProbeKind::Ping,
            host: "192.0.2.1".parse().unwrap(),
            routing_table: Some("rt1".into()),
            source: None,
            count: Some(3),
            size: None,
            interval_ms: None,
            timeout_ms: None,
            ttl: None,
            max_hops: None,
            queries: None,
            method: Some(TraceMethod::Icmp),
            df_bit: true,
        };
        let bytes = postcard::to_allocvec(&spec).unwrap();
        assert_eq!(postcard::from_bytes::<ProbeSpec>(&bytes).unwrap(), spec);
        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<ProbeSpec>(&json).unwrap(), spec);
        let min: ProbeSpec =
            serde_json::from_str(r#"{"kind":"mtr","host":"example.net"}"#).unwrap();
        assert_eq!(min.kind, ProbeKind::Mtr);
        assert!(!min.df_bit);
    }

    #[test]
    fn event_round_trips() {
        let e = ProbeEvent::Reply {
            seq: 1,
            ttl: 64,
            from: "2001:db8::1".parse().unwrap(),
            rtt_us: 310,
            kind: ReplyKind::Unreachable(4),
        };
        let bytes = postcard::to_allocvec(&e).unwrap();
        assert_eq!(postcard::from_bytes::<ProbeEvent>(&bytes).unwrap(), e);
    }
}
