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
    /// The RFC 6213 BFD state gating this adjacency (`up`, `down`, `waiting`);
    /// `None` when BFD does not apply.
    #[serde(default)]
    #[view(header = "bfd", text, order = 12)]
    pub bfd: Option<String>,
    /// The RFC 5120 topologies the neighbor lists (MT IDs; 0 alone without TLV 229).
    #[serde(default)]
    #[view(header = "topologies", text, order = 13)]
    pub topologies: Vec<u16>,
    /// RFC 8706 helper state: seconds the restarting neighbor is still held.
    #[serde(default)]
    #[view(header = "restart-hold", unit = secs, order = 14)]
    pub restart_hold_secs: Option<u32>,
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
    /// IIH PDUs dropped by the hello authentication check (RFC 5304/5310).
    #[serde(default)]
    #[view(header = "auth-failures", unit = count, order = 11)]
    pub auth_failures: u64,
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
    /// The LFA backup: `"<address> dev <interface>"`, plus `" labels <a/b>"`
    /// for an SR repair tunnel, or `"tunnel <pq-node>"` for IP-in-IP.
    #[serde(default)]
    #[view(header = "backup", text, order = 4)]
    pub backup: Option<String>,
    /// The label stack pushed toward each next hop, `"a/b"`, in `next_hops` order.
    #[serde(default)]
    #[view(header = "labels", text, order = 5)]
    pub labels: Vec<String>,
}

/// The instance's own state, for `GET /v1/isis/status` (#1967).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct IsisStatus {
    /// The RFC 8706 mode: `helper`, `restarter` or `off`.
    #[view(brief, header = "restart-mode", text, order = 0)]
    pub restart_mode: String,
    /// `normal`, `restarting` (T3 running) or `starting` (SA set).
    #[view(brief, header = "restart-state", text, order = 1)]
    pub restart_state: String,
    /// Seconds left on T3, while restarting.
    #[view(header = "t3", unit = secs, order = 2)]
    pub t3_remaining_secs: Option<u32>,
    /// Seconds left on the level-1 T2, while it runs.
    #[view(header = "t2-l1", unit = secs, order = 3)]
    pub t2_level_1_remaining_secs: Option<u32>,
    /// Seconds left on the level-2 T2, while it runs.
    #[view(header = "t2-l2", unit = secs, order = 4)]
    pub t2_level_2_remaining_secs: Option<u32>,
    /// Level-1 LSPs and SNPs dropped by the area authentication check.
    #[view(brief, header = "auth-fail-l1", unit = count, order = 5)]
    pub auth_failures_level_1: u64,
    /// Level-2 LSPs and SNPs dropped by the domain authentication check.
    #[view(brief, header = "auth-fail-l2", unit = count, order = 6)]
    pub auth_failures_level_2: u64,
    /// The topologies this router runs (MT IDs).
    #[view(header = "topologies", text, order = 7)]
    pub topologies: Vec<u16>,
}

/// One router's SRGB (RFC 8667 SR-Capabilities sub-TLV), ours included.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisSrgb {
    /// The advertising router's system ID.
    pub system_id: String,
    /// The level of the LSP that carried it.
    pub level: IsisLevel,
    /// First label of the range.
    pub base: u32,
    /// Number of labels.
    pub size: u32,
}

/// One Prefix-SID (RFC 8667 section 2.1).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisPrefixSidSummary {
    /// The advertising router's system ID.
    pub system_id: String,
    /// The level of the LSP that carried it.
    pub level: IsisLevel,
    /// The prefix, `"<address>/<len>"`.
    pub prefix: String,
    /// The SRGB index (or the label, when `absolute`).
    pub value: u32,
    /// `value` is a label (V and L flags set).
    pub absolute: bool,
    /// The flags set, as letters (`R N P E V L`).
    pub flags: String,
    /// The label in the advertiser's SRGB, when known.
    pub label: Option<u32>,
}

/// One Adj-SID or LAN-Adj-SID (RFC 8667 sections 2.2.1 and 2.2.2).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisAdjSidSummary {
    /// The advertising router's system ID.
    pub system_id: String,
    /// The level of the LSP that carried it.
    pub level: IsisLevel,
    /// The neighbor (`xxxx.xxxx.xxxx.yy` of the TLV 22 entry).
    pub neighbor: String,
    /// The LAN neighbor's system ID, for a LAN-Adj-SID.
    pub lan_neighbor: Option<String>,
    /// The label.
    pub label: u32,
    /// The flags set, as letters (`F B V L S P`).
    pub flags: String,
}

/// The segment routing state, for `GET /v1/isis/segment-routing` (#1968).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisSrSummary {
    /// Every router's first SRGB range.
    pub srgb: Vec<IsisSrgb>,
    /// Every Prefix-SID.
    pub prefix_sids: Vec<IsisPrefixSidSummary>,
    /// Every Adj-SID.
    pub adj_sids: Vec<IsisAdjSidSummary>,
    /// The SR-Algorithms every router advertises, ours included. Appended.
    #[serde(default)]
    pub algorithms: Vec<IsisSrAlgorithms>,
    /// Every flexible algorithm definition seen (RFC 9350). Appended.
    #[serde(default)]
    pub flex_definitions: Vec<IsisFlexDefinition>,
    /// Every Prefix-SID of a flexible algorithm. Appended.
    #[serde(default)]
    pub flex_sids: Vec<IsisFlexSid>,
    /// The `SRv6` capabilities, locators and SIDs (RFC 9352). Appended.
    #[serde(default)]
    pub srv6: crate::Srv6Summary,
    /// The flexible-algorithm attributes of every advertised link. Appended.
    #[serde(default)]
    pub link_attributes: Vec<IsisLinkAttributes>,
}

/// The attributes a router advertises for one link (RFC 8919 ASLA of the
/// flexible-algorithm application).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisLinkAttributes {
    /// The advertising router's system ID.
    pub system_id: String,
    /// The level of the LSP that carried it.
    pub level: IsisLevel,
    /// The far end: a system ID, or the pseudonode of a LAN, with its number.
    pub neighbor: String,
    /// Administrative groups (bit numbers).
    pub admin_groups: Vec<u32>,
    /// TE metric.
    pub te_metric: Option<u32>,
    /// Minimum link delay, microseconds.
    pub min_delay_us: Option<u32>,
    /// Maximum link delay, microseconds.
    pub max_delay_us: Option<u32>,
}

/// The algorithms one router takes part in (RFC 8667 section 3.2).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisSrAlgorithms {
    /// The advertising router's system ID.
    pub system_id: String,
    /// The level of the LSP that carried it.
    pub level: IsisLevel,
    /// The algorithm numbers (0 and 128 to 255).
    pub algorithms: Vec<u8>,
}

/// One Flexible Algorithm Definition (RFC 9350 section 5.1).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisFlexDefinition {
    /// The advertising router's system ID.
    pub system_id: String,
    /// The level of the LSP that carried it.
    pub level: IsisLevel,
    /// The algorithm number.
    pub algorithm: u8,
    /// 0 IGP, 1 min unidirectional link delay, 2 TE metric.
    pub metric_type: u8,
    /// The definition's priority.
    pub priority: u8,
    /// Admin groups to exclude (bit numbers).
    pub exclude_admin_groups: Vec<u32>,
    /// At least one of these admin groups.
    pub include_any_admin_groups: Vec<u32>,
    /// All of these admin groups.
    pub include_all_admin_groups: Vec<u32>,
    /// This definition is the one in use for the algorithm in this level.
    pub winning: bool,
}

/// A flexible-algorithm Prefix-SID (RFC 8667 section 2.1).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisFlexSid {
    /// The advertising router's system ID.
    pub system_id: String,
    /// The level of the LSP that carried it.
    pub level: IsisLevel,
    /// The algorithm number.
    pub algorithm: u8,
    /// The prefix, `"<address>/<len>"`.
    pub prefix: String,
    /// The SRGB index (or the label, when `absolute`).
    pub value: u32,
    /// `value` is a label (V and L flags set).
    pub absolute: bool,
    /// The label in the advertiser's SRGB, when known.
    pub label: Option<u32>,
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
    /// One-shot: the instance's restart and authentication state (#1967).
    GetStatus,
    /// One-shot: the segment routing state (#1968).
    GetSegmentRouting,
    /// Streaming, `nos-bgpd` only (#2061): the topology as `Topology` events, a
    /// whole `Full` first and then the changes, until the client closes the
    /// connection. The client never writes again.
    SubscribeTopology,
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
    /// Reply with the instance status.
    Status(IsisStatus),
    /// Reply with the segment routing state.
    SegmentRouting(IsisSrSummary),
    /// Reply to `SubscribeTopology`.
    Topology(crate::topology::TopologyUpdate),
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
            bfd: None,
            topologies: vec![0],
            restart_hold_secs: None,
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
