//! Shared wire types, IPC codec and config schema for every NOS process.
#![warn(missing_docs)]

// `#[derive(Cli)]` emits `::nos_proto::…` paths, which must resolve here too.
extern crate self as nos_proto;

pub mod acl;
#[cfg(feature = "arbitrary")]
#[allow(missing_docs)]
pub mod arbitrary_support;
pub mod bfd;
pub mod bgp;
/// Watchdog endpoint broker: roles, service references and the watchdog wire types.
pub mod broker;
pub mod capture;
pub mod chunk;
pub mod cli;
/// IPC framing codec: 4-byte little-endian length prefix plus postcard payload.
pub mod codec;
pub mod config_path;
/// State derived from the config after an edit (routing-table cross references).
pub mod derive;
/// DHCP client query protocol and lease types (#2068).
pub mod dhcp_client;
/// Config diffs between two configs, scoped per supervised daemon.
pub mod diff;
/// Help-topic and command-documentation wire types served by `nos-configd`.
pub mod docs;
pub mod evpn_id;
pub mod fdb;
/// Wire types spoken to and by `nos-interfaced`: status, requests, events.
pub mod interface;
/// Request, response and event types spoken to `nos-configd`.
pub mod ipc;
/// `nos-isisd`'s query protocol: adjacencies, circuits, LSPs, routes.
pub mod isis;
pub mod lacp;
pub mod lldp;
/// Wire types of `nos-logd`: levels, entries, requests.
pub mod log;
/// MACsec wire types and query protocol (#1847).
pub mod macsec;
pub mod mroute;
pub mod ntp;
/// Config edit operations (`ConfigOp`) and their application to a `Config`.
pub mod ops;
pub mod ospf;
pub mod ospfv3;
/// Opaque keyset-pagination cursors shared by the paged queries (#714).
pub mod page;
pub mod paths;
pub mod probe;
/// sFlow agent query protocol (#1800).
pub mod qos;
pub mod radv;
pub mod relay;
/// Wire types spoken to and by `nos-ribd`: route sources, pushes, lookups.
pub mod rib;
/// The configuration schema: every object an operator can configure.
pub mod schema;
pub mod sflow;
pub mod sr_policy;
pub mod srv6;
/// STAMP measurement wire types and query protocol (#2065).
pub mod stamp;
pub mod stp;
pub mod topology;
pub mod udld;
/// Field validators shared by the config ops.
pub mod validators;
pub mod version;
pub mod view;
#[cfg(test)]
mod view_annot_tests;
pub mod vrrp;
pub mod yang;
pub mod ztp;
pub use version::VersionInfo;

pub use acl::{
    AclAttachment, AclDirection, AclEvent, AclRequest, AclRuleStatus, AclStatus, FlowBitOp,
    FlowChange, FlowComponent, FlowKey, FlowNumOp, FlowRule, FlowRuleAction, FlowspecChanges,
    FlowspecRuleStatus, FlowspecSet, MirrorStatus, StormStatus,
};
pub use bfd::{
    BfdDiag, BfdEvent, BfdRequest, BfdSessionKind, BfdSessionView, BfdState, ReflectorDiscards,
    ReflectorView, SessionKey,
};
pub use bgp::{
    AspaState, BgpBfdState, BgpEvent, BgpRequest, BgpRouteCursor, BgpRouteSummary, BgpSessionState,
    BmpFrameCounts, BmpStationState, BmpStationStatus, EvpnRouteCursor, EvpnRouteSummary,
    FamilyReeval, FlowspecRouteCursor, FlowspecRouteSummary, GrFamily, GrSummary,
    LabeledRouteCursor, LabeledRouteSummary, LinkStateCursor, LinkStateKind, LinkStateNode,
    LinkStateRouteSummary, LinkStateSourceStatus, LlgrFamily, LlgrSummary, MessageCounts,
    NegotiatedSummary, NotificationInfo, PeerIdleStatus, PeerSummary, PrefixCounts,
    RedistributeUpdate, RedistributedRoute, ReevalFamily, ResetReason, RpkiCacheStatus,
    RpkiSessionState, RpkiValidationState, UnknownAttributeSummary, VpnAttrs, VpnPrefix,
    VpnPrefixUpdate, VpnRouteCursor, VpnRouteSummary, BGP_PAGE_MAX,
};
pub use broker::{
    ticket_from_env, ticket_to_env, Role, ServiceRef, WatchdogEvent, WatchdogRequest, CERT_LIMIT,
    INVALID_CREDENTIALS, INVALID_TICKET, LOGIN_BUSY, LOGIN_TICKET_ENV, LOGIN_TICKET_LEN,
    LOGIN_TICKET_TTL, NOS_LOGIN_SHELL, NOS_UID_RANGE, SESSION_EXPIRED,
};
pub use capture::{CaptureProto, CaptureSpec, CaptureTerm, Dir};
pub use codec::IpcCodec;
pub use derive::sync_routing_table_refs;
pub use dhcp_client::{
    DhcpClientEvent, DhcpClientLinkStatus, DhcpClientRequest, DhcpClientState, DhcpClientStatus,
    DhcpLeaseAddress, DhcpRoute,
};
pub use diff::{
    diff_configs, diff_configs_for_role, merge_configs, ConfigDiff, DiffScope, DiffStatus,
    FieldDiff, MergeConflict, SectionDiff,
};
pub use docs::{CommandDoc, Topic};
pub use fdb::{
    EsEntry, EvpnKey, EvpnRoute, EvpnUpdate, FdbEvent, FdbRequest, FdbTable, InnerVlanEntry,
    MacEntry, MacKind, MacSource, McastAttrs, McastSyncEntry, NeighEntry,
};
pub use interface::{
    BfdAggregateMembers, BroadcastDomainStatus, ErrDisableSource, InterfaceEvent, InterfaceRequest,
    InterfaceStatus, LacpAggregateConversations, LacpAggregateEsi, LacpAggregateMembers,
    LacpLinkConversations, LacpLinkSteering, LinkCounters, LinkOper, LinkState, MdbGroup, MdbMode,
    MdbPort, MdbView, NeighbourEntry, NeighbourFamily, NeighbourOrigin, NeighbourState,
    NeighbourTable, PortAggregateStatus, StpPortAssignment, StpPortState, SubinterfaceStatus,
    DUMP_MAX_ROWS,
};
pub use ipc::{
    safe_name, Actor, Event, HistoryEntry, Request, TransactionBase, TransactionSnapshot,
};
pub use ipnet::IpNet;
pub use isis::{
    IsisAdjSidSummary, IsisAdjState, IsisEvent, IsisFlexDefinition, IsisFlexSid,
    IsisInterfaceSummary, IsisLevel, IsisLinkAttributes, IsisLspSummary, IsisNeighborSummary,
    IsisPrefixSidSummary, IsisRequest, IsisRouteSummary, IsisSrAlgorithms, IsisSrSummary, IsisSrgb,
    IsisStatus, IsisThreeWay,
};
pub use lacp::{
    LacpAgreement, LacpEvent, LacpFallback, LacpMuxState, LacpPortStatus, LacpReceiveState,
    LacpRequest, PortAggregateLacpSummary,
};
pub use lldp::{LldpEvent, LldpLinkStats, LldpNeighbor, LldpRequest};
pub use log::{
    EventKind, IgmpSyncOp, LogEntry, LogEvent, LogLevel, LogRequest, LsaOp, RouteChange,
    TelemetryEvent, TimerId,
};
pub use macsec::{
    MacsecEvent, MacsecKernel, MacsecLinkStatus, MacsecPeer, MacsecPeerStatus, MacsecRequest,
    MacsecSa, MacsecSaCounters, MacsecState, MacsecStatus,
};
pub use ntp::{NtpEvent, NtpRequest, NtpServerStatus, NtpStatus};
pub use ops::{
    AdminOp, AsPathListOp, BfdProfileOp, BgpInstanceOp, BgpPeerGroupOp, BgpPeerOp,
    BroadcastDomainOp, CommunityAliasOp, CommunityGroupOp, ConfigOp, InterfaceOp, IsisInstanceOp,
    IsisProfileOp, LldpMedProfileOp, LldpOp, LoggingOp, OpError, OspfAreaOp, OspfInstanceOp,
    OspfProfileOp, Ospfv3AreaOp, Ospfv3InstanceOp, Ospfv3ProfileOp, PolicyDefinitionOp,
    PortAggregateConversationOp, PortAggregateOp, PortAggregateSubinterfaceOp, PrefixListOp,
    RaProfileOp, RoutingTableOp, StaticRouteOp, StaticRoutingInstanceOp, StpPortProfileOp,
    SubinterfaceOp, SwitchingProfileOp, UserOp,
};
pub use ospf::{
    AreaSummary, AreaType, InstanceSummary, InterfaceSummary, LinkInterfaceState, LlsSummary,
    LsaSummary, NeighborRole, NeighborSummary, OspfEvent, OspfNeighborState, OspfRequest,
    RoutePathClass, RouteSummary, SrAdjSid, SrAlgorithms, SrFlexDefinition, SrFlexSid,
    SrLinkAttributes, SrPrefixSid, SrSrgb, SrSummary,
};
pub use ospfv3::{
    Ospfv3Event, Ospfv3InterfaceSummary, Ospfv3LsaSummary, Ospfv3NeighborSummary, Ospfv3Request,
    Ospfv3RouteSummary, Ospfv3SrFlexSid, Ospfv3SrPrefixSid, Ospfv3SrSummary,
};
pub use paths::{
    DEFAULT_CONFIG_SOCKET, DEFAULT_LOG_SOCKET, DEFAULT_PKI_CA, DEFAULT_PKI_DIR,
    DEFAULT_WATCHDOG_SOCKET,
};
pub use probe::{
    CaptureSummary, HopStat, ProbeEvent, ProbeKind, ProbeRequest, ProbeSpec, RefusalKind,
    ReplyKind, Summary, TraceMethod,
};
pub use qos::{
    qos_mark, QosClassStatus, QosEvent, QosInterfaceStatus, QosRequest, QosStatus, QOS_MARK_MASK,
    QOS_MARK_SHIFT,
};
pub use radv::{
    RadvEvent, RadvForeignRouter, RadvLinkAdvertisement, RadvLinkStats, RadvNeighbour, RadvRequest,
};
pub use relay::{RelayEvent, RelayLinkStatus, RelayRequest, RelayStatus};
pub use rib::{
    srv6_labels, srv6_segments_of, srv6_sid_of, BestRoute, BgpRoute, BgpRouteUpdate, EvpnRouteInfo,
    IlmRoute, IlmSid, IsisRoute, IsisRouteUpdate, LabelGuard, LabelKey, NextHop, NextHopQuery,
    OspfRoute, OspfRouteUpdate, PrefixRoutes, ResolvedNextHop, RibEvent, RibRequest, RibSummary,
    RouteEntry, RouteFilter, RouteSourceKind, SourceCount, VpnPath, VpnRoute, VpnRouteInfo,
    VpnRouteUpdate, ROUTES_PAGE_MAX, SRV6_LABEL_MARK,
};
pub use schema::{
    effective_tag, loopback_table_name, parse_fingerprint, redact_at, Aaa, AddressFamily, Admin,
    AdminKey, AsPathList, BfdAuth, BfdAuthMethod, BfdProfile, BgpAddPath, BgpAggregate,
    BgpAoAlgorithm, BgpAoKey, BgpAuth, BgpBlackhole, BgpConfederation, BgpDamping,
    BgpDefaultOriginate, BgpFlowspecValidation, BgpGracefulRestart, BgpInstance, BgpInterfacePeer,
    BgpLinkStateSource, BgpListenRange, BgpLocalAs, BgpMacMobility, BgpMaximumPrefix, BgpPeer,
    BgpPeerGroup, BgpPrefixLimit, BgpRemovePrivateAs, BgpRole, BgpShutdown, BmpMonitor,
    BmpMonitorOut, BmpStation, BroadcastDomain, CommunityAlias, CommunityGroup, Config,
    ConversationRange, DfAlgorithm, ErspanVersion, EsRedundancy, FlexAlgorithm, FlexMetricType,
    Forwarding, GnmiApi, InnerVlan, Interface, InterfaceAddress, IsisInstance, IsisMetricStyle,
    IsisNetworkType, IsisProfile, IsisType, L3Settings, LacpMode, LacpPortAlgorithm, LacpRate,
    LacpVersion, LinkStateProtocol, LldpDestination, LldpSettings, LoggingSettings, LoginBackend,
    LoginPolicy, MacLimitAction, MirrorDirection, MirrorSession, MirrorSource, NetworkType,
    NextHopMode, OspfArea, OspfAreaRange, OspfAreaType, OspfAuth, OspfCryptoAlgorithm,
    OspfCryptoKey, OspfFlexSid, OspfInstance, OspfPrefixSid, OspfProfile, OspfVirtualLink,
    Ospfv3AddressFamily, Ospfv3Area, Ospfv3AreaRange, Ospfv3Instance, Ospfv3PrefixSid,
    Ospfv3Profile, Ospfv3SegmentRouting, Ospfv3VirtualLink, PolicyDefinition, PortAggregate,
    PortAggregateMode, PrefixList, PrefixListEntry, RadiusServer, Redistribute, RedistributeSource,
    RedistributeTarget, RemoteAsKind, RestApi, RoleAttribute, RouteImport, RoutingTable,
    RoutingTableDistance, RoutingTableEvpn, RoutingTableVpn, RpkiCache, RpkiTls, SegmentRouting,
    SflowCollector, SflowSettings, SourceAddress, SpfThrottle, Srv6EndX, Srv6Locator,
    Srv6LocatorBehavior, SshServer, StaticNextHop, StaticRoute, StaticRoutingInstance, StormAction,
    StpMode, Subinterface, SwitchingProfile, SwitchingProfileMember, SyslogFacility, SyslogServer,
    SyslogTls, SyslogTransport, TacacsAuthentication, TacacsServer, TiLfaMode, UdldMode, Urpf,
    User, UserRole, VlanTag, CONNECT_RETRY_TIME_DEFAULT_SECS, DEAD_INTERVAL_DEFAULT,
    GNMI_API_PORT_DEFAULT, GR_RESTART_TIME_DEFAULT, GR_SELECTION_DEFERRAL_TIME_DEFAULT,
    GR_STALE_TIME_DEFAULT, HELLO_INTERVAL_DEFAULT, HOLD_TIME_DEFAULT, HOLD_TIME_FLOOR,
    LISTEN_IDLE_DEFAULT, LISTEN_LIMIT_DEFAULT, LOCKOUT_WINDOW_SECS_DEFAULT, LOOPBACK_PREFIX,
    MAX_FAILURES_DEFAULT, PASSWORD_HASH_PREFIX, PRIORITY_DEFAULT, RADIUS_ACCT_PORT_DEFAULT,
    RADIUS_PORT_DEFAULT, RADIUS_RETRIES_DEFAULT, RADIUS_TIMEOUT_DEFAULT_SECS,
    REDISTRIBUTE_TAG_DEFAULT, REST_API_PORT_DEFAULT, ROUTE_REFRESH_STALE_TIME_DEFAULT_SECS,
    RPKI_RTR_PORT_DEFAULT, RPKI_RTR_TLS_PORT_DEFAULT, SSH_HOST_KEY_LABEL, SSH_SERVER_PORT_DEFAULT,
    TACACS_PORT_DEFAULT, TACACS_TIMEOUT_DEFAULT_SECS,
};
pub use schema::{
    AnycastRp, BsrCandidate, MulticastInterface, MulticastRouting, PimInterface, RpCandidate,
    SptThreshold, SsmMap, StaticRp,
};
pub use sflow::{
    SflowCollectorStatus, SflowEvent, SflowInterfaceStatus, SflowRequest, SflowStatus,
    SFLOW_PSAMPLE_GROUP,
};
pub use sr_policy::{
    share_weights, BgpSrList, BgpSrPath, BgpSrSegment, BgpSrSid, SrColor, SrListState,
    SrOnDemandState, SrPathState, SrPolicies, SrPolicyState,
};
pub use srv6::{
    LocatorSid, Srv6LocatorSummary, Srv6RouterSummary, Srv6Sid, Srv6SidSummary, Srv6Summary,
};
pub use stamp::{
    LinkDelay, LinkDelayState, StampEvent, StampReflectorStatus, StampRequest, StampResult,
    StampSessionState, StampSessionStatus,
};
pub use stp::{
    StpEvent, StpInstance, StpInstancePort, StpMst, StpPortCounters, StpPortInfo, StpRequest,
    StpRole, StpState, StpSummary, StpTcCause, StpTopology,
};
pub use udld::{UdldEvent, UdldPortStatus, UdldRequest, UdldState};
pub use vrrp::{VrrpEvent, VrrpRequest, VrrpRouterStatus, VrrpState};
pub use ztp::{ZtpEvent, ZtpRequest, ZtpState, ZtpStatus};
