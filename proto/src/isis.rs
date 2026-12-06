//! `nos-isisd`'s IPC query protocol: backs `show isis neighbor` and `show isis
//! interface` (and, from the LSDB part on, `database`/`route`). Mirrors
//! `ospfv3`'s shape: one `*Request`/`*Event` pair and `View` summaries.
//!
//! System IDs, NETs and SNPAs cross the wire as text (`0000.0000.0001`,
//! `aa:bb:cc:dd:ee:ff`): every consumer only prints them.

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// An IS-IS level (ISO 10589 section 3.3): level 1 routes inside an area,
/// level 2 between areas.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IsisLevel {
    /// Level 1 (intra-area).
    L1,
    /// Level 2 (inter-area backbone).
    L2,
}

impl std::fmt::Display for IsisLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::L1 => "L1",
            Self::L2 => "L2",
        })
    }
}

/// An adjacency's state (ISO 10589 section 8.4.2 for a LAN, section 8.2.4 for
/// point-to-point).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsisAdjState {
    /// No adjacency.
    Down,
    /// The neighbor was heard but does not yet list us.
    Initializing,
    /// Bidirectional communication; the adjacency is usable.
    Up,
}

impl std::fmt::Display for IsisAdjState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Down => "Down",
            Self::Initializing => "Init",
            Self::Up => "Up",
        })
    }
}

/// The RFC 5303 point-to-point three-way state a neighbor reported (TLV 240).
/// Values are the wire values of section 3.1.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsisThreeWay {
    /// 0: the neighbor sees us (Up).
    Up,
    /// 1: the neighbor hears us (Initializing).
    Initializing,
    /// 2: the neighbor does not see us (Down).
    Down,
}

impl std::fmt::Display for IsisThreeWay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Up => "Up",
            Self::Initializing => "Init",
            Self::Down => "Down",
        })
    }
}

/// One adjacency, for `show isis neighbor`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct IsisNeighborSummary {
    /// The neighbor's system ID, `xxxx.xxxx.xxxx`.
    #[view(brief, sort, header = "system-id", text, order = 0)]
    pub system_id: String,
    /// The neighbor's dynamic hostname (RFC 5301), if it sent one.
    #[view(brief, header = "hostname", text, order = 1)]
    pub hostname: Option<String>,
    /// The interface the adjacency runs on (`<name>` or `<name>.<tag>`).
    #[view(brief, header = "interface", text, order = 2)]
    pub interface: String,
    /// The level this adjacency serves.
    #[view(brief, header = "level", text, order = 3)]
    pub level: IsisLevel,
    /// Adjacency state.
    #[view(brief, header = "state", text, order = 4)]
    pub state: IsisAdjState,
    /// The neighbor's SNPA (MAC address) on a LAN, or on the circuit.
    #[view(header = "snpa", text, order = 5)]
    pub snpa: String,
    /// Seconds left before the adjacency expires.
    #[view(brief, header = "hold-time", unit = secs, order = 6)]
    pub hold_time_secs: u32,
    /// The neighbor's area addresses, hex.
    #[view(header = "areas", text, order = 7)]
    pub area_addresses: Vec<String>,
    /// The neighbor's LAN priority (0 on point-to-point).
    #[view(header = "priority", order = 8)]
    pub priority: u8,
    /// The RFC 5303 three-way state the neighbor reported (point-to-point only).
    #[view(header = "three-way", text, order = 9)]
    pub three_way: Option<IsisThreeWay>,
    /// The neighbor's IPv4 interface address (TLV 132), if sent.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(header = "ipv4", text, order = 10)]
    pub ipv4_address: Option<std::net::Ipv4Addr>,
    /// The neighbor's IPv6 link-local address (TLV 232), if sent.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(header = "ipv6", text, order = 11)]
    pub ipv6_address: Option<std::net::Ipv6Addr>,
}

/// One circuit, for `show isis interface`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct IsisInterfaceSummary {
    /// The attach point (`<name>` or `<name>.<tag>`).
    #[view(brief, sort, header = "interface", text, order = 0)]
    pub interface: String,
    /// `level-1`, `level-2` or `level-1-2`.
    #[view(brief, header = "circuit-type", text, order = 1)]
    pub circuit_type: String,
    /// `broadcast` or `point-to-point`.
    #[view(brief, header = "type", text, order = 2)]
    pub network_type: String,
    /// `up` or `down` (carrier and admin state).
    #[view(brief, header = "state", text, order = 3)]
    pub state: String,
    /// The Designated IS for level 1 (`xxxx.xxxx.xxxx.yy`), if elected.
    #[view(header = "dis-l1", text, order = 4)]
    pub dis_level_1: Option<String>,
    /// The Designated IS for level 2, if elected.
    #[view(header = "dis-l2", text, order = 5)]
    pub dis_level_2: Option<String>,
    /// Metric toward level 1.
    #[view(header = "metric-l1", order = 6)]
    pub metric_level_1: u32,
    /// Metric toward level 2.
    #[view(header = "metric-l2", order = 7)]
    pub metric_level_2: u32,
    /// Adjacencies in state `Up` on this circuit, both levels.
    #[view(brief, header = "adjacencies", unit = count, order = 8)]
    pub adjacency_count: u32,
    /// IIH PDUs padded to the MTU and sent.
    #[serde(default)]
    #[view(header = "padded-hellos", unit = count, order = 9)]
    pub padded_hellos: u64,
    /// IIH PDUs dropped because they exceeded the MTU.
    #[serde(default)]
    #[view(header = "oversize-dropped", unit = count, order = 10)]
    pub oversize_dropped: u64,
}

/// One LSP header, for `show isis database` (filled by the LSDB part).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct IsisLspSummary {
    /// The LSP ID, `xxxx.xxxx.xxxx.yy-zz`.
    #[view(brief, sort, header = "lsp-id", text, order = 0)]
    pub lsp_id: String,
    /// The level of the database holding it.
    #[view(brief, header = "level", text, order = 1)]
    pub level: IsisLevel,
    /// Sequence number.
    #[view(brief, header = "seq", order = 2)]
    pub sequence: u32,
    /// Fletcher checksum (ISO 10589 Annex C).
    #[view(header = "checksum", order = 3)]
    pub checksum: u16,
    /// Remaining lifetime, seconds.
    #[view(brief, header = "lifetime", unit = secs, order = 4)]
    pub remaining_lifetime: u16,
}

/// One computed route, for `show isis route` (filled by the SPF part).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct IsisRouteSummary {
    /// The destination, `"<address>/<prefix-len>"`.
    #[view(brief, sort, header = "prefix", text, order = 0)]
    pub prefix: String,
    /// The level it was computed in.
    #[view(brief, header = "level", text, order = 1)]
    pub level: IsisLevel,
    /// Path cost.
    #[view(brief, header = "metric", order = 2)]
    pub metric: u32,
    /// Next hops, `"<address> dev <interface>"`.
    #[view(brief, header = "next-hops", text, order = 3)]
    pub next_hops: Vec<String>,
}

/// Messages a client (or `nos-ribd`) sends to one `nos-isisd` instance.
///
/// New variants must always be appended, never inserted (`postcard`
/// encodes variants by index).
#[derive(Debug, Serialize, Deserialize)]
pub enum IsisRequest {
    /// One-shot: every adjacency.
    GetNeighbors,
    /// One-shot: every circuit.
    GetInterfaces,
    /// One-shot: the LSP headers of both levels (empty until the LSDB part).
    GetDatabase,
    /// One-shot: the computed routes (empty until the SPF part).
    GetRoutes,
    /// Fire-and-forget, sent by `nos-ribd` over one long-lived connection:
    /// this instance's redistributed routes, as for `OspfRequest`.
    RedistributeRoutes(crate::bgp::RedistributeUpdate),
}

/// Messages `nos-isisd` sends back to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum IsisEvent {
    /// Reply with the adjacencies.
    Neighbors(Vec<IsisNeighborSummary>),
    /// Reply with the circuits.
    Interfaces(Vec<IsisInterfaceSummary>),
    /// Reply with the LSP headers.
    Database(Vec<IsisLspSummary>),
    /// Reply with the routes.
    Routes(Vec<IsisRouteSummary>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_forms_and_wire_round_trip() {
        assert_eq!(IsisLevel::L1.to_string(), "L1");
        assert_eq!(IsisLevel::L2.to_string(), "L2");
        for (s, text) in [
            (IsisAdjState::Down, "Down"),
            (IsisAdjState::Initializing, "Init"),
            (IsisAdjState::Up, "Up"),
        ] {
            assert_eq!(s.to_string(), text);
        }
        for (s, text) in [
            (IsisThreeWay::Up, "Up"),
            (IsisThreeWay::Initializing, "Init"),
            (IsisThreeWay::Down, "Down"),
        ] {
            assert_eq!(s.to_string(), text);
        }
        let ev = IsisEvent::Neighbors(vec![IsisNeighborSummary {
            system_id: "0000.0000.0001".into(),
            hostname: None,
            interface: "eth1".into(),
            level: IsisLevel::L2,
            state: IsisAdjState::Up,
            snpa: "02:00:00:00:00:01".into(),
            hold_time_secs: 9,
            area_addresses: vec!["490001".into()],
            priority: 64,
            three_way: Some(IsisThreeWay::Up),
            ipv4_address: None,
            ipv6_address: None,
        }]);
        let bytes = postcard::to_allocvec(&ev).unwrap();
        assert!(matches!(
            postcard::from_bytes::<IsisEvent>(&bytes).unwrap(),
            IsisEvent::Neighbors(n) if n.len() == 1
        ));
        for req in [IsisRequest::GetNeighbors, IsisRequest::GetDatabase] {
            let b = postcard::to_allocvec(&req).unwrap();
            postcard::from_bytes::<IsisRequest>(&b).unwrap();
        }
    }
}
