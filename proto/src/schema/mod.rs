/// Login backends (`Aaa`): RADIUS servers and their order.
pub mod aaa;
/// Access lists (`Acl`): ordered permit/deny rules attached to interfaces.
pub mod acl;
/// The admin keystore (`Admin`): labelled secrets other sections reference.
pub mod admin;
/// Named AS-path regex lists (`AsPathList`) that RPL scripts match against.
pub mod as_path_list;
/// BFD session parameter profiles (`BfdProfile`, RFC 5880).
pub mod bfd_profile;
/// A BGP speaker (`BgpInstance`): identity, peer-groups and peers.
pub mod bgp_instance;
/// A single BGP neighbor (`BgpPeer`), keyed by remote address.
pub mod bgp_peer;
/// Per-session BGP settings shared by their peers (`BgpPeerGroup`).
pub mod bgp_peer_group;
/// L2 segments (`BroadcastDomain`) with an optional SVI and VXLAN VNI.
pub mod broadcast_domain;
/// Named community values (`CommunityAlias`) for RPL scripts.
pub mod community_alias;
/// Named groups of community aliases (`CommunityGroup`) for RPL scripts.
pub mod community_group;
/// DHCP relay profiles (`DhcpRelayProfile`, #1743).
pub mod dhcp_client_profile;
pub mod dhcp_relay_profile;
/// DNS resolver settings (`DnsSettings`, #1773).
pub mod dns;
/// `Host`: an IP or a DNS name.
pub mod host;
/// Interfaces and subinterfaces (`Interface`) with their L3 attachment points.
pub mod interface;
/// An IS-IS speaker (`IsisInstance`), one `nos-isisd` process each.
pub mod isis_instance;
/// IS-IS circuit profiles (`IsisProfile`): level, link type, metrics, timers.
pub mod isis_profile;
pub mod lldp;
/// Named LLDP-MED settings (`LldpMedProfile`) that interfaces attach.
pub mod lldp_med_profile;
pub mod logging;
/// Login lockout settings (`LoginPolicy`).
pub mod login_policy;
/// MACsec profiles (`MacsecProfile`, #1847).
pub mod macsec_profile;
/// Port mirroring sessions (`MirrorSession`, #1777).
pub mod mirror_session;
/// Routed multicast: `MulticastRouting`, `MulticastInterface` (#1827).
pub mod multicast;
/// NTP / NTS client settings (`NtpSettings`, #1769).
pub mod ntp;
/// `OSPFv2` areas (`OspfArea`): type, ranges, virtual links and interface profiles.
pub mod ospf_area;
/// An `OSPFv2` speaker (`OspfInstance`), one `nos-ospfd` process each.
pub mod ospf_instance;
/// `OSPFv2` interface profiles (`OspfProfile`): network type, timers, authentication.
pub mod ospf_profile;
/// `OSPFv3` areas (`Ospfv3Area`) and their interface profiles.
pub mod ospfv3_area;
/// An `OSPFv3` speaker (`Ospfv3Instance`), one `nos-ospfv3d` process each.
pub mod ospfv3_instance;
/// `OSPFv3` interface profiles (`Ospfv3Profile`): timers and RFC 7166 authentication.
pub mod ospfv3_profile;
/// Named RPL policy scripts (`PolicyDefinition`).
pub mod policy_definition;
/// The single adapter from schema types to `nos_rpl::Symbols` (config validation and `nos-bgpd`).
pub mod policy_symbols;
/// Link aggregations (`PortAggregate`): static or LACP bonds, with an EVPN Ethernet Segment identity.
pub mod port_aggregate;
/// Named prefix match lists (`PrefixList`) for RPL scripts.
pub mod prefix_list;
/// Probe limits (`ProbePolicy`, #1735).
pub mod probe_policy;
/// Egress QoS profiles (`QosProfile`, #1804).
pub mod qos_profile;
/// Per-role visibility of secrets (`Config::for_role`, #384).
pub mod ra_profile;
pub mod redact;
/// Routing tables / VRFs (`RoutingTable`) and the protocol instances bound to each.
pub mod routing_table;
pub mod sbfd;
/// sFlow v5 agent settings (`SflowSettings`, #1800).
pub mod sflow;
pub mod spanning_tree;
/// SR policies of a routing table (`TableSegmentRouting`, #2059).
pub mod sr_policy;
/// STAMP profiles, sessions and reflectors (#2065).
pub mod stamp;
/// One static route (`StaticRoute`) of a static routing instance.
pub mod static_route;
/// A named set of static routes (`StaticRoutingInstance`) bound to a routing table.
pub mod static_routing_instance;
pub mod stp_port_profile;
pub mod sugar;
/// VLAN membership profiles (`SwitchingProfile`) that interfaces attach.
pub mod switching_profile;
/// Local login users (`User`) with argon2id password hashes.
pub mod user;
/// VRRPv3 groups (`VrrpGroup`, RFC 9568) and the EVPN anycast gateway MAC.
pub mod vrrp;
pub mod ztp;

pub use aaa::{
    Aaa, LoginBackend, RadiusServer, RoleAttribute, TacacsAuthentication, TacacsServer,
    RADIUS_ACCT_PORT_DEFAULT, RADIUS_PORT_DEFAULT, RADIUS_RETRIES_DEFAULT,
    RADIUS_TIMEOUT_DEFAULT_SECS, TACACS_PORT_DEFAULT, TACACS_TIMEOUT_DEFAULT_SECS,
};
pub use acl::{
    flowspec_points, Acl, AclAction, AclEthertype, AclProtocol, AclRule, FlowspecPoint, MacMatch,
    PortRange,
};
pub use admin::{redact_at, Admin, AdminKey, SECRET_MAX_LEN, SSH_HOST_KEY_LABEL};
pub use as_path_list::AsPathList;
pub use bfd_profile::{BfdAuth, BfdAuthMethod, BfdMode, BfdProfile, EchoMode};
pub use bgp_instance::{
    BgpAggregate, BgpConfederation, BgpGracefulRestart, BgpInstance, BgpInterfacePeer,
    BgpLinkStateSource, BgpListenRange, BgpMacMobility, BmpMonitor, BmpMonitorOut, BmpStation,
    LinkStateProtocol, RpkiCache, RpkiTls, GR_RESTART_TIME_DEFAULT,
    GR_SELECTION_DEFERRAL_TIME_DEFAULT, GR_STALE_TIME_DEFAULT, LISTEN_IDLE_DEFAULT,
    LISTEN_LIMIT_DEFAULT, RPKI_RTR_PORT_DEFAULT, RPKI_RTR_TLS_PORT_DEFAULT,
};
pub use bgp_peer::BgpPeer;
pub use bgp_peer_group::{
    AddressFamily, BgpAddPath, BgpAoAlgorithm, BgpAoKey, BgpAuth, BgpBlackhole, BgpDamping,
    BgpDefaultOriginate, BgpFlowspecValidation, BgpLocalAs, BgpMaximumPrefix, BgpPeerGroup,
    BgpPrefixLimit, BgpRemovePrivateAs, BgpRole, BgpShutdown, NextHopMode, RemoteAsKind,
    SourceAddress, CONNECT_RETRY_TIME_DEFAULT_SECS, HOLD_TIME_DEFAULT, HOLD_TIME_FLOOR,
    ROUTE_REFRESH_STALE_TIME_DEFAULT_SECS,
};
pub use broadcast_domain::BroadcastDomain;
pub use community_alias::CommunityAlias;
pub use community_group::CommunityGroup;
pub use dhcp_client_profile::DhcpClientProfile;
pub use dhcp_relay_profile::{DhcpRelayOption82, DhcpRelayProfile, DhcpRelayServer};
pub use dns::{DnsServer, DnsSettings};
pub use host::Host;
pub use interface::{
    loopback_table_name, Forwarding, Interface, InterfaceAddress, L3Settings, Subinterface, Urpf,
    LOOPBACK_PREFIX,
};
pub use isis_instance::{
    parse_net, IsisAuth, IsisAuthAlgorithm, IsisAuthKey, IsisGracefulRestart, IsisInstance,
    IsisMetricStyle, IsisPrefixSid, IsisRestartMode, IsisSegmentRouting, IsisType, Net,
};
pub use isis_profile::{
    IsisCircuitMt, IsisNetworkType, IsisPadding, IsisProfile, ISIS_HELLO_INTERVAL_DEFAULT,
    ISIS_HELLO_MULTIPLIER_DEFAULT, ISIS_METRIC_DEFAULT, ISIS_METRIC_MAX, ISIS_PRIORITY_DEFAULT,
};
pub use lldp::{
    LldpAltitudeUnit, LldpCivicAddress, LldpCivicElement, LldpCoordinate, LldpDatum,
    LldpDestination, LldpLocation, LldpSettings, UdldMode,
};
pub use lldp_med_profile::{
    LldpMedAppType, LldpMedNetworkPolicy, LldpMedPoe, LldpMedProfile, PoePriority, PoeSource,
};
pub use logging::{
    parse_fingerprint, LoggingSettings, SyslogFacility, SyslogServer, SyslogTls, SyslogTransport,
};
pub use login_policy::{LoginPolicy, LOCKOUT_WINDOW_SECS_DEFAULT, MAX_FAILURES_DEFAULT};
pub use macsec_profile::{
    unhex, weak_cak_profiles, MacsecAttach, MacsecCipher, MacsecProfile, MacsecValidate,
};
pub use mirror_session::{ErspanVersion, MirrorDirection, MirrorSession, MirrorSource};
pub use multicast::{
    AnycastRp, BsrCandidate, MulticastInterface, MulticastRouting, PimInterface, RpCandidate,
    SptThreshold, SsmMap, StaticRp,
};
pub use ntp::{NtpServer, NtpSettings, NtpTls};
pub use ospf_area::{OspfArea, OspfAreaRange, OspfAreaType, OspfVirtualLink};
pub use ospf_instance::{
    FlexAlgorithm, FlexMetricType, OspfFlexSid, OspfInstance, OspfPrefixSid, SegmentRouting,
    SpfThrottle, TiLfaMode,
};
pub use ospf_profile::{
    NetworkType, OspfAuth, OspfCryptoAlgorithm, OspfCryptoKey, OspfProfile, DEAD_INTERVAL_DEFAULT,
    HELLO_INTERVAL_DEFAULT, PRIORITY_DEFAULT,
};
pub use ospfv3_area::{Ospfv3Area, Ospfv3AreaRange, Ospfv3VirtualLink};
pub use ospfv3_instance::{
    Ospfv3AddressFamily, Ospfv3Instance, Ospfv3PrefixSid, Ospfv3SegmentRouting,
};
pub use ospfv3_profile::Ospfv3Profile;
pub use policy_definition::PolicyDefinition;
pub use policy_symbols::PolicySymbols;
pub use port_aggregate::{
    ConversationRange, DfAlgorithm, EsRedundancy, LacpMode, LacpPortAlgorithm, LacpRate,
    LacpVersion, PortAggregate, PortAggregateMode,
};
pub use prefix_list::{PrefixList, PrefixListEntry};
pub use probe_policy::ProbePolicy;
pub use qos_profile::{
    QosAqm, QosClass, QosDscpMap, QosInterface, QosPcpMap, QosProfile, QosRemark, QosScheduler,
    QosTrust, DSCP_MAX, PCP_MAX, QOS_CLASSES, QOS_WEIGHT_MAX,
};
pub use ra_profile::{RaDnssl, RaPreference, RaPrefix, RaProfile, RaRdnss};
pub use routing_table::{
    effective_tag, GnmiApi, Redistribute, RedistributeSource, RedistributeTarget, RestApi,
    RouteImport, RoutingTable, RoutingTableDistance, RoutingTableEvpn, RoutingTableVpn, Srv6EndX,
    Srv6Locator, Srv6LocatorBehavior, SshServer, GNMI_API_PORT_DEFAULT, REDISTRIBUTE_TAG_DEFAULT,
    REST_API_PORT_DEFAULT, SSH_SERVER_PORT_DEFAULT,
};
pub use sbfd::{SbfdReflector, SbfdReflectorKey};
pub use sflow::{
    SflowCollector, SflowSettings, MAX_SFLOW_COLLECTORS, SFLOW_POLLING_DEFAULT, SFLOW_PORT_DEFAULT,
    SFLOW_RATE_DEFAULT, SFLOW_RATE_MAX,
};
pub use spanning_tree::{MstInstance, SpanningTree, StpForceVersion, StpMode, StpRegion};
pub use sr_policy::{
    valid_segment, SrCandidatePath, SrOnDemand, SrPolicy, SrSegment, SrSegmentList, SrWeightedList,
    TableSegmentRouting, SR_LIST_MAX_SEGMENTS,
};
pub use stamp::{StampProfile, StampReflector, StampSession, STAMP_PORT};
pub use static_route::{StaticNextHop, StaticRoute};
pub use static_routing_instance::StaticRoutingInstance;
pub use stp_port_profile::{EdgePort, LinkType, StpPortMstInstance, StpPortProfile};
pub use switching_profile::{
    InnerVlan, MacLimitAction, StormAction, SwitchingProfile, SwitchingProfileMember, VlanTag,
};
pub use user::{User, UserRole, PASSWORD_HASH_PREFIX};
pub use vrrp::{
    VrrpAttach, VrrpGroup, VrrpPreempt, VrrpRouterId, VrrpTrackBfd, VrrpTrackInterface,
};
pub use ztp::ZtpSettings;

use garde::Validate;
use serde::{Deserialize, Serialize};

use crate::validators::{hostname_charset, timezone_charset};
use nos_proto_derive::Cli;

#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
/// The whole device configuration: each field is one top-level section, and `validate` checks the cross-references between them.
pub struct Config {
    #[garde(
        dive,
        custom(|instances, _ctx: &Config| bgp_instance::valid_route_reflection_and_server(instances))
    )]
    #[cli(topic = BgpInstance, words = "bgp instance")]
    /// BGP speakers; each gets its own `nos-bgpd` process.
    pub bgp_instances: Vec<BgpInstance>,

    #[garde(
        dive,
        custom(|tables, ctx: &Config| routing_table::valid_redistribute_rules(tables, ctx)),
        custom(|_tables, ctx: &Config| multicast::valid_multicast(ctx))
    )]
    #[cli(topic = RoutingTable)]
    /// VRFs; each binds BGP, static, OSPF and `OSPFv3` instances and may pin the REST API.
    pub routing_tables: Vec<RoutingTable>,

    #[garde(dive)]
    #[cli(topic = OspfInstance, words = "ospf instance")]
    /// `OSPFv2` speakers; each gets its own `nos-ospfd` process.
    pub ospf_instances: Vec<OspfInstance>,

    #[garde(
        dive,
        custom(|instances, _ctx: &Config| ospfv3_instance::valid_address_families(instances))
    )]
    #[cli(topic = Ospfv3Instance, words = "ospfv3 instance")]
    /// `OSPFv3` speakers; each gets its own `nos-ospfv3d` process.
    pub ospfv3_instances: Vec<Ospfv3Instance>,

    /// IS-IS speakers; each gets its own `nos-isisd` process. `serde(default)`
    /// so on-disk config saved before this field existed still loads.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = IsisInstance, words = "isis instance")]
    pub isis_instances: Vec<IsisInstance>,

    /// Named IS-IS circuit parameter sets, referenced by `isis-profile` from
    /// interfaces and subinterfaces.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = IsisProfile, words = "isis profile")]
    pub isis_profiles: Vec<IsisProfile>,

    #[garde(dive)]
    #[cli(topic = StaticRoutingInstance)]
    /// Static route sets, each attached to a routing table by name.
    pub static_routing_instances: Vec<StaticRoutingInstance>,

    #[garde(
        dive,
        custom(|interfaces, ctx: &Config| interface::valid_interfaces(interfaces, ctx)),
        custom(|_, ctx: &Config| vrrp::valid_vrrp(ctx))
    )]
    #[cli(topic = Interface, sugar = "{name}.{tag} => {name} subinterface {tag}")]
    /// Interfaces `nos-interfaced` configures; any interface not listed is left alone.
    pub interfaces: Vec<Interface>,

    #[garde(dive)]
    #[cli(topic = PolicyDefinition)]
    /// RPL scripts that peer-groups reference by name as import/export policy.
    pub policy_definitions: Vec<PolicyDefinition>,

    #[garde(dive)]
    #[cli(topic = CommunityAlias)]
    /// Named community literals that RPL scripts can use by name.
    pub community_aliases: Vec<CommunityAlias>,

    #[garde(dive)]
    #[cli(topic = CommunityGroup)]
    /// Named lists of community aliases that RPL scripts can use by name.
    pub community_groups: Vec<CommunityGroup>,

    #[garde(dive)]
    #[cli(topic = PrefixList)]
    /// Named prefix lists that RPL scripts match with `this.prefix in NAME`.
    pub prefix_lists: Vec<PrefixList>,

    #[garde(dive)]
    #[cli(topic = AsPathList)]
    /// Named AS-path regex lists that RPL scripts match with `this.bgp.as_path in NAME`.
    pub as_path_lists: Vec<AsPathList>,

    #[garde(
        dive,
        custom(|domains, ctx: &Config| broadcast_domain::valid_broadcast_domains(domains, ctx))
    )]
    #[cli(topic = BroadcastDomain, words = "broadcast domain")]
    /// L2 segments that switching profiles and EVPN VNIs refer to.
    pub broadcast_domains: Vec<BroadcastDomain>,

    #[garde(dive)]
    #[cli(topic = SwitchingProfile)]
    /// VLAN membership profiles an interface attaches with `switching-profile`.
    pub switching_profiles: Vec<SwitchingProfile>,

    #[garde(
        dive,
        custom(|aggregates, ctx: &Config| port_aggregate::valid_port_aggregates(aggregates, ctx))
    )]
    #[cli(topic = PortAggregate)]
    /// Link aggregations of physical ports (static or LACP).
    pub port_aggregates: Vec<PortAggregate>,

    #[serde(default = "default_hostname")]
    #[garde(length(min = 1, max = 253), custom(|h, _ctx: &Config| hostname_charset(h)))]
    #[cli(topic = Hostname)]
    /// System hostname: 1 to 253 characters, hostname charset only.
    pub hostname: String,

    /// System-wide LLDP timers and management address. `serde(default)` so
    /// on-disk config saved before this field existed still loads.
    #[serde(default)]
    #[garde(custom(|l: &LldpSettings, _ctx: &Config| l.check()))]
    #[cli(topic = Lldp)]
    pub lldp: LldpSettings,

    /// Log export (remote syslog). `serde(default)` so on-disk config saved
    /// before this field existed still loads.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = Logging)]
    pub logging: LoggingSettings,

    /// Login lockout (failures and window). `serde(default)` so on-disk
    /// config saved before this field existed still loads.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = LoginPolicy, words = "login-policy")]
    pub login_policy: LoginPolicy,

    /// Login backends (RADIUS) and their order. `serde(default)` so on-disk
    /// config saved before this field existed still loads.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = Aaa)]
    pub aaa: Aaa,

    /// Local users allowed to log in. `serde(default)` so on-disk config saved
    /// before this field existed still loads (`nos-configd` then seeds `admin`).
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = User)]
    pub users: Vec<User>,

    /// Named BFD parameter sets, referenced by `bfd <name>` from BGP
    /// peer-groups, OSPF/OSPFv3 profiles and static routes. `serde(default)`
    /// so on-disk config saved before this field existed still loads.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = BfdProfile)]
    pub bfd_profiles: Vec<BfdProfile>,

    /// RFC 7880 S-BFD reflector. `serde(default)` so on-disk config saved
    /// before this field existed still loads.
    #[serde(default)]
    #[garde(custom(|r: &SbfdReflector, ctx: &Config| r.check(ctx)))]
    #[cli(topic = SbfdReflector, words = "sbfd reflector")]
    pub sbfd_reflector: SbfdReflector,

    /// Bridge-wide spanning-tree parameters (read by `nos-stpd`).
    /// `serde(default)` so on-disk config saved before this field existed
    /// still loads.
    #[serde(default)]
    #[garde(custom(|s: &SpanningTree, ctx: &Config| spanning_tree::valid_spanning_tree(s, ctx)))]
    #[cli(topic = SpanningTree, words = "spanning-tree")]
    pub spanning_tree: SpanningTree,

    /// Named spanning-tree port settings, referenced by `stp-port-profile`
    /// from interfaces and port aggregates.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = StpPortProfile, words = "stp-port-profile")]
    pub stp_port_profiles: Vec<StpPortProfile>,

    /// Named IPv6 Router Advertisement settings, referenced by `ra-profile`
    /// from interfaces and subinterfaces.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = RaProfile, words = "ra-profile")]
    pub ra_profiles: Vec<RaProfile>,

    /// Port mirroring sessions (SPAN and ERSPAN), at most four (#1777).
    #[serde(default)]
    #[garde(
        dive,
        custom(|s: &Vec<MirrorSession>, ctx: &Config| mirror_session::valid_mirror_sessions(s, ctx))
    )]
    #[cli(topic = MirrorSession, words = "mirror-session")]
    pub mirror_sessions: Vec<MirrorSession>,

    /// Egress `QoS` profiles (#1804): classification, `ets` scheduler, shapers, DSCP remark.
    #[serde(default)]
    #[garde(
        dive,
        custom(|p: &Vec<QosProfile>, ctx: &Config| qos_profile::valid_qos_profiles(p, ctx))
    )]
    #[cli(topic = QosProfile, words = "qos-profile")]
    pub qos_profiles: Vec<QosProfile>,

    /// MACsec connectivity associations (#1847): CAK, CKN, cipher suite and policy.
    #[serde(default)]
    #[garde(
        dive,
        custom(|p: &Vec<MacsecProfile>, ctx: &Config| macsec_profile::valid_macsec_profiles(p, ctx))
    )]
    #[cli(topic = MacsecProfile, words = "macsec-profile")]
    pub macsec_profiles: Vec<MacsecProfile>,

    /// STAMP sender parameters (#2065): probe rate, intervals, damping.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = StampProfile, words = "stamp-profile")]
    pub stamp_profiles: Vec<StampProfile>,

    /// STAMP sessions (#2065): the links and destinations that are measured, at most 256.
    #[serde(default)]
    #[garde(length(max = stamp::STAMP_MAX_SESSIONS), dive)]
    #[cli(topic = StampSession, words = "stamp-session")]
    pub stamp_sessions: Vec<StampSession>,

    /// STAMP reflectors (#2065), one per routing table.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = StampReflector, words = "stamp-reflector")]
    pub stamp_reflectors: Vec<StampReflector>,

    /// Named, ordered access lists, attached to interfaces with `acl in` /
    /// `acl out`. `serde(default)` so on-disk config saved before this field
    /// existed still loads.
    #[serde(default)]
    #[garde(
        dive,
        custom(|a: &Vec<Acl>, ctx: &Config| acl::valid_acl_references(a, ctx)),
        custom(|a: &Vec<Acl>, ctx: &Config| acl::valid_flowspec_placements(a, ctx))
    )]
    #[cli(topic = Acl)]
    pub acls: Vec<Acl>,

    /// The keystore: secrets under a label, referenced by label from the
    /// sections that need a key. Not shown by `show config` unless asked
    /// (`show config admin`); values never leave the daemons in clear
    /// (logs, REST and `show` print `<hidden>`). `serde(default)` so on-disk
    /// config saved before this field existed still loads.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = Admin)]
    pub admin: Admin,

    /// Named LLDP-MED settings, referenced by `lldp-med-profile` from
    /// interfaces.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = LldpMedProfile, words = "lldp-med-profile")]
    pub lldp_med_profiles: Vec<LldpMedProfile>,

    /// Zero-touch provisioning (`nos-ztpd`). `serde(default)` so on-disk
    /// config saved before this field existed still loads.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = Ztp, words = "ztp")]
    pub ztp: ZtpSettings,

    /// DNS resolver (`nos-dns`): names in a `Host` field resolve through it.
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = Dns, words = "dns")]
    pub dns: DnsSettings,

    /// NTP / NTS time client (`nos-ntpd`).
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = Ntp, words = "ntp")]
    pub ntp: NtpSettings,

    /// Named DHCP relay settings, referenced by `dhcp-relay` from interfaces,
    /// subinterfaces and broadcast domains.
    #[serde(default)]
    #[garde(dive, custom(|v: &Vec<DhcpRelayProfile>, _ctx: &Config| v.iter().try_for_each(|p| p.check().map_err(garde::Error::new))))]
    #[cli(topic = DhcpRelayProfile, words = "dhcp-relay-profile")]
    pub dhcp_relay_profiles: Vec<DhcpRelayProfile>,

    /// Limits of `ping`, `traceroute` and `mtr` (`nos-probed`).
    #[serde(default)]
    #[garde(dive)]
    #[cli(topic = ProbePolicy, words = "probe-policy")]
    pub probe_policy: ProbePolicy,

    /// System-wide EVPN anycast gateway MAC (#1748): every broadcast domain's
    /// SVI bridge takes it unless the domain sets its own.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[garde(custom(|m: &Option<MacMatch>, _ctx: &Config| vrrp::valid_anycast_mac(m.as_ref())))]
    #[cli(topic = AnycastGatewayMac, words = "anycast-gateway-mac")]
    pub anycast_gateway_mac: Option<MacMatch>,

    /// System time zone (IANA name, e.g. `Europe/Paris`), used by `nos` to
    /// show times (#1774). Stored data, REST and forwarded logs stay UTC.
    /// `nos-configd` rejects a name it does not know at commit.
    #[serde(default = "default_timezone")]
    #[garde(length(min = 1, max = 64), custom(|t, _ctx: &Config| timezone_charset(t)))]
    #[cli(topic = Timezone, words = "timezone")]
    pub timezone: String,

    /// sFlow v5 agent (`nos-sflowd`, #1800).
    #[serde(default)]
    #[garde(dive, custom(|s: &SflowSettings, ctx: &Config| sflow::valid_sflow(s, ctx)))]
    #[cli(topic = Sflow, words = "sflow")]
    pub sflow: SflowSettings,

    /// Named DHCP client settings, referenced by `dhcp-client` from
    /// subinterfaces (`nos-dhcpcd`, #2068).
    #[serde(default)]
    #[garde(dive, custom(|v: &Vec<DhcpClientProfile>, _ctx: &Config| v.iter().try_for_each(|p| p.check().map_err(garde::Error::new))))]
    #[cli(topic = DhcpClientProfile, words = "dhcp-client-profile")]
    pub dhcp_client_profiles: Vec<DhcpClientProfile>,
}

impl Config {
    /// Whether `ip` lies on a subnet configured on an interface (or
    /// subinterface, or port-aggregate subinterface) in routing table
    /// `table`: the config-only "directly connected" test BFD clients use to
    /// choose single-hop (RFC 5881) over multihop (RFC 5883) sessions.
    /// ponytail: addresses learned outside the config (DHCP) are not seen.
    pub fn is_connected(&self, table: &str, ip: std::net::IpAddr) -> bool {
        let on = |rt: &Option<String>, addrs: &[interface::InterfaceAddress]| {
            rt.as_deref() == Some(table) && addrs.iter().any(|a| a.address.trunc().contains(&ip))
        };
        let subs = |subs: &[interface::Subinterface]| {
            subs.iter().any(|s| on(&s.routing_table, &s.addresses))
        };
        self.interfaces
            .iter()
            .any(|i| on(&i.routing_table, &i.addresses) || subs(&i.subinterfaces))
            || self.port_aggregates.iter().any(|a| subs(&a.subinterfaces))
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bgp_instances: Vec::new(),
            routing_tables: Vec::new(),
            ospf_instances: Vec::new(),
            ospfv3_instances: Vec::new(),
            isis_instances: Vec::new(),
            isis_profiles: Vec::new(),
            static_routing_instances: Vec::new(),
            interfaces: Vec::new(),
            policy_definitions: Vec::new(),
            community_aliases: Vec::new(),
            community_groups: Vec::new(),
            as_path_lists: Vec::new(),
            prefix_lists: Vec::new(),
            broadcast_domains: Vec::new(),
            switching_profiles: Vec::new(),
            port_aggregates: Vec::new(),
            hostname: default_hostname(),
            lldp: LldpSettings::default(),
            logging: LoggingSettings::default(),
            login_policy: LoginPolicy::default(),
            aaa: Aaa::default(),
            users: Vec::new(),
            bfd_profiles: Vec::new(),
            sbfd_reflector: SbfdReflector::default(),
            spanning_tree: SpanningTree::default(),
            stp_port_profiles: Vec::new(),
            ra_profiles: Vec::new(),
            mirror_sessions: Vec::new(),
            qos_profiles: Vec::new(),
            macsec_profiles: Vec::new(),
            stamp_profiles: Vec::new(),
            stamp_sessions: Vec::new(),
            stamp_reflectors: Vec::new(),
            lldp_med_profiles: Vec::new(),
            acls: Vec::new(),
            admin: Admin::default(),
            ztp: ZtpSettings::default(),
            dns: DnsSettings::default(),
            ntp: NtpSettings::default(),
            dhcp_relay_profiles: Vec::new(),
            probe_policy: ProbePolicy::default(),
            anycast_gateway_mac: None,
            timezone: default_timezone(),
            sflow: SflowSettings::default(),
            dhcp_client_profiles: Vec::new(),
        }
    }
}

fn default_timezone() -> String {
    "UTC".to_string()
}

fn default_hostname() -> String {
    "nos".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_means_inside_a_configured_subnet_of_the_table() {
        use interface::{Interface, InterfaceAddress, Subinterface};
        let addr = |a: &str| InterfaceAddress {
            address: a.parse().unwrap(),
            label: None,
        };
        let cfg = Config {
            interfaces: vec![
                Interface {
                    name: "eth1".into(),
                    subinterfaces: vec![Subinterface {
                        routing_table: Some("rt1".into()),
                        addresses: vec![addr("10.0.0.1/24")],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                Interface {
                    name: "loopback-rt1".into(),
                    routing_table: Some("rt1".into()),
                    addresses: vec![addr("1.1.1.1/32")],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let ip = |s: &str| s.parse().unwrap();
        assert!(cfg.is_connected("rt1", ip("10.0.0.2")));
        assert!(!cfg.is_connected("rt2", ip("10.0.0.2")), "other table");
        assert!(!cfg.is_connected("rt1", ip("10.0.1.2")));
        assert!(!cfg.is_connected("rt1", ip("1.1.1.2")), "loopback /32");
    }

    #[test]
    fn default_hostname_is_nos() {
        assert_eq!(Config::default().hostname, "nos");
    }

    #[test]
    fn timezone_defaults_to_utc_and_checks_charset() {
        let mut cfg = Config::default();
        assert_eq!(cfg.timezone, "UTC");
        cfg.timezone = "America/Port-au-Prince".into();
        cfg.validate_with(&cfg).unwrap();
        for bad in ["", "Europe/Par is", "..", "/etc", &"a".repeat(65)] {
            cfg.timezone = bad.into();
            assert!(cfg.validate_with(&cfg).is_err(), "{bad:?}");
        }
        let mut v = serde_json::to_value(Config::default()).unwrap();
        v.as_object_mut().unwrap().remove("timezone");
        v.as_object_mut().unwrap().remove("sflow");
        let old: Config = serde_json::from_value(v).unwrap();
        assert_eq!(old.timezone, "UTC");
    }

    #[test]
    fn valid_hostname_passes() {
        let cfg = Config {
            hostname: "router-1".to_string(),
            ..Default::default()
        };
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn lldp_settings_are_validated_at_config_level() {
        let mut cfg = Config::default();
        cfg.lldp.tx_interval_secs = Some(5);
        cfg.lldp.tx_hold = Some(3);
        cfg.validate_with(&cfg).unwrap();
        cfg.lldp.tx_interval_secs = Some(0);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn empty_hostname_fails_length() {
        let cfg = Config {
            hostname: String::new(),
            ..Default::default()
        };
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn hyphen_leading_hostname_fails_charset() {
        let cfg = Config {
            hostname: "-router".to_string(),
            ..Default::default()
        };
        assert!(cfg.validate_with(&cfg).is_err());
    }
}

#[cfg(test)]
mod inner_vlan_tests;
