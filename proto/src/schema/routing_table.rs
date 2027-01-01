use std::net::IpAddr;

use garde::Validate;
use serde::{Deserialize, Serialize};

use crate::validators::unique_key_in;

use super::{Config, SourceAddress};
use nos_proto_derive::Cli;

/// The source side of a `Redistribute` rule.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub enum RedistributeSource {
    #[default]
    /// Locally configured static routes.
    Static,
    /// Routes of every OSPF owner of the table (v2 and v3; the address family
    /// follows the target). Appended: postcard encodes variants by index.
    Ospf,
    /// Best paths of the table's BGP instance. Appended like `Ospf`.
    Bgp,
    /// Connected prefixes of the table's interfaces (loopbacks included, IPv6
    /// link-local excluded). Appended like `Bgp`.
    Connected,
    /// Routes imported from the VPN (`vpn`), with the path attributes they
    /// came with; into `Bgp` only (RFC 4364 section 8, #2072). Appended.
    Vpn,
}

impl RedistributeSource {
    /// The CLI spelling of the source.
    pub fn as_str(&self) -> &'static str {
        match self {
            RedistributeSource::Static => "static",
            RedistributeSource::Ospf => "ospf",
            RedistributeSource::Bgp => "bgp",
            RedistributeSource::Connected => "connected",
            RedistributeSource::Vpn => "vpn",
        }
    }
}

impl std::fmt::Display for RedistributeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The target side of a `Redistribute` rule — `Bgp`, `Ospf` or `Ospfv3`. See
/// `Redistribute`'s doc comment.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub enum RedistributeTarget {
    #[default]
    /// Redistribute into a BGP instance.
    Bgp,
    /// Redistribute into an `OSPFv2` instance.
    Ospf,
    /// Appended last: postcard encodes variants by index.
    Ospfv3,
    /// Redistribute into an IS-IS instance. Appended (postcard indexes variants).
    Isis,
}

impl RedistributeTarget {
    /// The CLI spelling of the target.
    pub fn as_str(&self) -> &'static str {
        match self {
            RedistributeTarget::Bgp => "bgp",
            RedistributeTarget::Ospf => "ospf",
            RedistributeTarget::Ospfv3 => "ospfv3",
            RedistributeTarget::Isis => "isis",
        }
    }
}

impl std::fmt::Display for RedistributeTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `redistribute bgp`). The table holds a list keyed by `to`
/// `redistribute from static to bgp`). The table holds a list keyed by `to`
/// (at most one rule per target), so static routes can feed BGP, OSPF and
/// `OSPFv3` at once; an `Option<Redistribute>` from before the list is still
/// read from disk (`deserialize_redistribute`).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct Redistribute {
    #[cli(topic = RoutingTableRedistribute)]
    /// Protocol the redistributed routes come from.
    pub from: RedistributeSource,
    #[cli(key)]
    /// Protocol receiving the routes; the key, so at most one rule per target.
    pub to: RedistributeTarget,
    /// Names a `PolicyDefinition` (or the built-in `accept-all`/`deny-all`)
    /// to filter redistributed routes through before they reach BGP.
    /// Unlike `BgpPeerGroup.import_policy`/`export_policy`, `None` here
    /// means **accept-all**, not `deny-all` — redistribution has no
    /// filtering today, and defaulting to deny-all would silently break
    /// every existing `redistribute from static to bgp` config.
    #[cli(topic = RoutingTableRedistribute)]
    pub policy: Option<String>,
    /// OSPF external metric (1..=16777215) for the AS-external-LSAs this
    /// rule originates; `None` = 20. Only valid with `to ospf`.
    #[serde(default)]
    #[cli(topic = RoutingTableRedistribute)]
    pub metric: Option<u32>,
    /// OSPF external metric type, 1 or 2 (RFC 2328 §16.4); `None` = 1. Only
    /// valid with `to ospf`.
    #[serde(default)]
    #[cli(topic = RoutingTableRedistribute)]
    pub metric_type: Option<u8>,
    /// `to ospfv3` only: the one claimed instance this rule feeds; `None`
    /// feeds every claimed instance without a rule naming it. At most one
    /// rule per `(to, instance)`.
    // ponytail: the CLI/REST address a rule by `to` alone (single `#[cli(key)]`),
    // so only ops can hold several ospfv3 rules; composite keys when needed.
    #[serde(default)]
    #[cli(topic = RoutingTableRedistribute)]
    pub instance: Option<String>,
    /// Route tag (1..=4294967295) stamped on the routes this rule
    /// originates and used to filter them again (loop prevention); `None` =
    /// `REDISTRIBUTE_TAG_DEFAULT` for ospf/bgp sources, no tag for
    /// static. Never sent to a BGP peer.
    #[serde(default)]
    #[cli(topic = RoutingTableRedistribute)]
    pub tag: Option<u32>,
}

/// `import routing-table <from>` (#1762): this table takes the best routes
/// of table `from` (every source, `Connected` included; never a route
/// `from` itself imported), filtered by `policy`, as `Leak` candidates
/// installed `dev <from's vrf>`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct RouteImport {
    /// The source routing table; the key.
    #[cli(key)]
    pub from: String,
    /// A `PolicyDefinition` (or `accept-all`/`deny-all`) the routes pass
    /// through; it sees `this.prefix` and `this.bgp.tag`. `None` accepts all.
    #[serde(default)]
    #[cli(topic = RoutingTableImportRoutes)]
    pub policy: Option<String>,
    /// Administrative distance of the leaked routes; `None` = 200.
    #[serde(default)]
    #[cli(topic = RoutingTableImportRoutes)]
    pub distance: Option<u8>,
    /// Tag stamped on the leaked routes (`show route`); `None` keeps the
    /// source route's own.
    #[serde(default)]
    #[cli(topic = RoutingTableImportRoutes)]
    pub tag: Option<u32>,
}

/// Default tag of a redistribution rule: ASCII "NOS" followed by a zero
/// byte (1313821440). Tags must be network-consistent: never change it.
pub const REDISTRIBUTE_TAG_DEFAULT: u32 = 0x4E4F_5300;

/// The tag a rule stamps: its own, else `REDISTRIBUTE_TAG_DEFAULT`.
pub fn effective_tag(rule: &Redistribute) -> u32 {
    rule.tag.unwrap_or(REDISTRIBUTE_TAG_DEFAULT)
}

/// Where `nos-restd` listens for a routing table: one specific address
/// inside the table's VRF. There is deliberately no wildcard — an
/// unauthenticated management API must be pinned to one reachable address.
/// Whether the address is actually configured on an interface in the VRF is
/// operational state, not validated at commit: `nos-restd` retries the bind.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct RestApi {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(topic = RoutingTableRestApi)]
    /// Address the REST listener binds inside the VRF; no wildcard.
    pub address: IpAddr,
    #[cli(topic = RoutingTableRestApi)]
    /// TCP port of the REST listener.
    pub port: u16,
}

/// The placeholder a new `RestApi` starts from (`edit` on a missing one).
impl Default for RestApi {
    fn default() -> Self {
        RestApi {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            port: REST_API_PORT_DEFAULT,
        }
    }
}

/// Default `RestApi.port` when `nos-cli` is given none.
pub const REST_API_PORT_DEFAULT: u16 = 8080;

fn rest_api_valid(rest_api: Option<&RestApi>) -> garde::Result {
    let Some(r) = rest_api else {
        return Ok(());
    };
    if r.address.is_unspecified() || r.address.is_multicast() {
        return Err(garde::Error::new(
            "rest api address must be a specific unicast address",
        ));
    }
    if r.port == 0 {
        return Err(garde::Error::new("rest api port must be 1-65535"));
    }
    Ok(())
}

/// Where `nos-gnmid` listens for a routing table (#1776): one specific
/// address inside the table's VRF, no wildcard, like `RestApi`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct GnmiApi {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(topic = RoutingTableGnmiApi)]
    /// Address the gNMI listener binds inside the VRF; no wildcard.
    pub address: IpAddr,
    #[cli(topic = RoutingTableGnmiApi)]
    /// TCP port of the gNMI listener.
    pub port: u16,
}

/// The placeholder a new `GnmiApi` starts from (`edit` on a missing one).
impl Default for GnmiApi {
    fn default() -> Self {
        GnmiApi {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            port: GNMI_API_PORT_DEFAULT,
        }
    }
}

/// Default `GnmiApi.port`: the IANA-registered gNMI port.
pub const GNMI_API_PORT_DEFAULT: u16 = 9339;

fn gnmi_api_valid(gnmi_api: Option<&GnmiApi>) -> garde::Result {
    let Some(g) = gnmi_api else {
        return Ok(());
    };
    if g.address.is_unspecified() || g.address.is_multicast() {
        return Err(garde::Error::new(
            "gnmi address must be a specific unicast address",
        ));
    }
    if g.port == 0 {
        return Err(garde::Error::new("gnmi port must be 1-65535"));
    }
    Ok(())
}

/// Where `nos-sshd` listens for a routing table: one specific address inside
/// the table's VRF. Same stance as `RestApi`: no wildcard, whether the address
/// exists is operational state, not validated at commit.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct SshServer {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(topic = RoutingTableSshServer)]
    /// Address the SSH listener binds inside the VRF; no wildcard.
    pub address: IpAddr,
    #[cli(topic = RoutingTableSshServer)]
    /// TCP port of the SSH listener.
    pub port: u16,
}

/// The placeholder a new `SshServer` starts from (`edit` on a missing one).
impl Default for SshServer {
    fn default() -> Self {
        SshServer {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            port: SSH_SERVER_PORT_DEFAULT,
        }
    }
}

/// Default `SshServer.port` when `nos-cli` is given none.
pub const SSH_SERVER_PORT_DEFAULT: u16 = 22;

fn ssh_server_valid(ssh_server: Option<&SshServer>) -> garde::Result {
    let Some(s) = ssh_server else {
        return Ok(());
    };
    if s.address.is_unspecified() || s.address.is_multicast() {
        return Err(garde::Error::new(
            "ssh server address must be a specific unicast address",
        ));
    }
    if s.port == 0 {
        return Err(garde::Error::new("ssh server port must be 1-65535"));
    }
    Ok(())
}

/// An IP-VRF's EVPN L3 VNI (RFC 9136 Type-5 routes, RFC 9135 symmetric
/// IRB in its "interface-less" form): `nos-ribd` creates `vx<l3_vni>` on a
/// bridge `brv<l3_vni>` in this table's VRF, originates every best route of
/// the table as a Type-5 into `bgp_instance` (the underlay instance, never
/// the table's own) and installs the Type-5 routes it receives back.
///
/// A plain struct with optional fields rather than an `Option<…>` (like
/// `Config.lldp`): the CLI then reaches every field on its own (`set
/// routing-table t evpn l3-vni 5000`, `… evpn route-target import <rt>`),
/// which an optional struct, set in one line, can't do for its lists.
/// Setting `l3_vni` turns it on; every other field requires it — see
/// `valid_table_evpn`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct RoutingTableEvpn {
    /// The L3 VNI (1-16777215), unique across every table and broadcast domain.
    #[cli(topic = RoutingTableEvpnL3Vni)]
    pub l3_vni: Option<u32>,
    /// Route Distinguisher of every Type-5 route this table originates.
    #[cli(topic = RoutingTableEvpnRd)]
    pub rd: Option<String>,
    /// A received Type-5 route must carry one of these to be installed.
    #[serde(default)]
    #[cli(topic = RoutingTableEvpnRouteTarget, words = "route-target import")]
    pub route_targets_import: Vec<String>,
    /// Attached to every Type-5 route this table originates.
    #[serde(default)]
    #[cli(topic = RoutingTableEvpnRouteTarget, words = "route-target export")]
    pub route_targets_export: Vec<String>,
    /// The VTEP address, resolved at runtime by `nos-ribd`. `Loopback` is the
    /// loopback of the routing table owning `bgp_instance`.
    #[cli(topic = RoutingTableEvpnVtepSource)]
    pub vtep_source: Option<SourceAddress>,
    /// The underlay BGP instance the Type-5 routes are exchanged over.
    #[cli(topic = RoutingTableEvpnBgpInstance)]
    pub bgp_instance: Option<String>,
}

/// A VRF's L3VPN identity (RFC 4364 VPNv4/VPNv6): the RD and route targets
/// of the routes this table exports into / imports from the VPN address
/// families of `bgp_instance` (the underlay instance, never the table's
/// own), plus an optional static MPLS label. Unset (all default) means the
/// table is not a VPN; any field requires the others, see `valid_table_vpn`.
/// `nos-ribd` resolves the export side, `nos-bgpd` the import side.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct RoutingTableVpn {
    /// Route Distinguisher prepended to every exported prefix.
    #[cli(topic = RoutingTableVpnRd)]
    pub rd: Option<String>,
    /// A received VPN route must carry one of these to be imported.
    #[serde(default)]
    #[cli(topic = RoutingTableVpnRouteTarget, words = "route-target import")]
    pub route_targets_import: Vec<String>,
    /// Attached to every VPN route this table exports.
    #[serde(default)]
    #[cli(topic = RoutingTableVpnRouteTarget, words = "route-target export")]
    pub route_targets_export: Vec<String>,
    /// The underlay BGP instance the VPN routes are exchanged over.
    #[cli(topic = RoutingTableVpnBgpInstance)]
    pub bgp_instance: Option<String>,
    /// Static MPLS label (16-1048575) for this VRF's exported routes.
    #[cli(topic = RoutingTableVpnLabel)]
    pub label: Option<u32>,
    /// Site of Origin (RFC 4364 section 7): attached to every route this
    /// table exports; a received route carrying it is not imported here.
    #[serde(default)]
    #[cli(topic = RoutingTableVpnSiteOfOrigin, words = "site-of-origin")]
    pub site_of_origin: Option<String>,
    /// Name of a `Srv6Locator` of the underlay table (the one of
    /// `bgp_instance`): the table's routes are exported with an End.DT46 SID
    /// of that locator instead of an MPLS label (RFC 9252, #1862).
    #[serde(default)]
    #[cli(topic = RoutingTableVpnSrv6Locator, words = "srv6 locator")]
    pub srv6_locator: Option<String>,
}

/// The placeholder a new `Srv6EndX` starts from.
impl Default for Srv6EndX {
    fn default() -> Self {
        Self {
            interface: String::new(),
            next_hop: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            function: None,
        }
    }
}

/// How the SIDs of an `SRv6` locator are built.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
#[serde(rename_all = "lowercase")]
pub enum Srv6LocatorBehavior {
    /// RFC 8986 SIDs: `End`, `End.X` and `End.DT46`, each a /128.
    #[default]
    Standard,
    /// Compressed SIDs (uSID, NEXT-C-SID of RFC 9800): uN, uA and uDT46.
    Usid,
}

/// An `SRv6` locator (RFC 8986 section 3.1) of a routing table: a /N IPv6
/// prefix the node owns, split into block, node, function and argument parts.
/// SIDs are the locator prefix plus a function number.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct Srv6Locator {
    /// Locator name; the key.
    #[cli(key)]
    pub name: String,
    /// The locator prefix (block + node bits), for example `fc00:0:1::/48`.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ipv6_net))]
    #[cli(topic = RoutingTableSrv6Locator)]
    pub prefix: ipnet::Ipv6Net,
    /// Bits of the SID block (RFC 8986 section 3.1): 1-64.
    #[cli(topic = RoutingTableSrv6Locator)]
    pub block_len: u8,
    /// Bits of the node part; `block-len + node-len` is the prefix length.
    #[cli(topic = RoutingTableSrv6Locator)]
    pub node_len: u8,
    /// Bits of the function part (default 16).
    #[serde(default)]
    #[cli(topic = RoutingTableSrv6Locator)]
    pub function_len: Option<u8>,
    /// Bits of the argument part (default 0).
    #[serde(default)]
    #[cli(topic = RoutingTableSrv6Locator)]
    pub argument_len: Option<u8>,
    /// Install the node SID `End` (function 1).
    #[serde(default)]
    #[cli(topic = RoutingTableSrv6Locator, words = "end")]
    pub end: bool,
    /// Static `End.X` SIDs, one per adjacency. Without a `function`, an entry
    /// takes its position (2 and up).
    #[serde(default)]
    #[cli(topic = RoutingTableSrv6EndX, words = "end-x")]
    pub end_x: Vec<Srv6EndX>,
    /// Standard SIDs, or uSID (NEXT-C-SID).
    #[serde(default)]
    #[cli(topic = RoutingTableSrv6LocatorBehavior)]
    pub behavior: Srv6LocatorBehavior,
    /// The algorithm the IGP routes the locator with: 0, or a flexible
    /// algorithm (128-255) of the table's IS-IS or `OSPFv3` instance.
    #[serde(default)]
    #[cli(topic = RoutingTableSrv6LocatorAlgorithm)]
    pub algorithm: u8,
}

impl Srv6Locator {
    /// `function_len`, default 16.
    #[must_use]
    pub fn function_bits(&self) -> u8 {
        self.function_len.unwrap_or(16)
    }

    /// `argument_len`, default 0.
    #[must_use]
    pub fn argument_bits(&self) -> u8 {
        self.argument_len.unwrap_or(0)
    }

    /// The SID of `function` in this locator (RFC 8986): the prefix with the
    /// function number written right after the node bits. `None` when the
    /// number does not fit `function_len`.
    #[must_use]
    pub fn sid(&self, function: u32) -> Option<std::net::Ipv6Addr> {
        let net = self.prefix;
        let f = u32::from(self.function_bits());
        if f == 0 || f > 32 || (f < 32 && function >> f != 0) {
            return None;
        }
        let at = u32::from(self.block_len) + u32::from(self.node_len);
        let shift = 128u32.checked_sub(at + f)?;
        Some(std::net::Ipv6Addr::from(
            u128::from(net.network()) | (u128::from(function) << shift),
        ))
    }
}

/// One static `End.X` SID of a locator: cross-connect to a neighbour over an
/// interface of the table.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct Srv6EndX {
    /// The interface the packet leaves over; the key.
    #[cli(key)]
    pub interface: String,
    /// The neighbour's IPv6 address on that interface.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(topic = RoutingTableSrv6EndX)]
    pub next_hop: IpAddr,
    /// The function number of the SID: 0xE100-0xFDFF and mandatory on a uSID
    /// locator, below 1000 on a standard one (default: the entry's position).
    #[serde(default)]
    #[cli(topic = RoutingTableSrv6EndXFunction)]
    pub function: Option<u32>,
}

/// Administrative distance per route source (lower wins between sources of
/// one prefix). `None` keeps the default: static 1, ebgp 20, ibgp 200,
/// ospf-intra/inter/external 110, evpn 200, vpn 200, dhcp 254. Connected routes are
/// always 0 and not configurable. Valid values are 1-255.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct RoutingTableDistance {
    /// Static routes (default 1).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "static")]
    pub r#static: Option<u8>,
    /// Routes from eBGP peers (default 20).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "ebgp")]
    pub ebgp: Option<u8>,
    /// Routes from iBGP peers (default 200).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "ibgp")]
    pub ibgp: Option<u8>,
    /// OSPF intra-area routes (default 110).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "ospf-intra")]
    pub ospf_intra: Option<u8>,
    /// OSPF inter-area routes (default 110).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "ospf-inter")]
    pub ospf_inter: Option<u8>,
    /// OSPF external (type 1 and 2) routes (default 110).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "ospf-external")]
    pub ospf_external: Option<u8>,
    /// EVPN Type-5 routes (default 200).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "evpn")]
    pub evpn: Option<u8>,
    /// L3VPN routes (default 200).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "vpn")]
    pub vpn: Option<u8>,
    /// IS-IS routes (default 115).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "isis")]
    pub isis: Option<u8>,
    /// Routes of a DHCP lease (default 254).
    #[serde(default)]
    #[cli(topic = RoutingTableDistanceValue, words = "dhcp")]
    pub dhcp: Option<u8>,
}

fn valid_table_distance(d: &RoutingTableDistance) -> garde::Result {
    let all = [
        d.r#static,
        d.ebgp,
        d.ibgp,
        d.ospf_intra,
        d.ospf_inter,
        d.ospf_external,
        d.evpn,
        d.vpn,
        d.isis,
        d.dhcp,
    ];
    if all.contains(&Some(0)) {
        return Err(garde::Error::new(
            "administrative distance must be 1-255 (0 is reserved for connected routes)",
        ));
    }
    Ok(())
}

/// A named routing table, optionally associated with one BGP instance and
/// one static routing instance. The reference lives only on the table —
/// `BgpInstance`/`StaticRoutingInstance` have no notion of which table(s)
/// reference them.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
pub struct RoutingTable {
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.routing_tables, |t| &t.name))
    )]
    #[cli(key)]
    /// Table name, 1 to 64 characters; also the VRF name.
    pub name: String,

    #[garde(custom(|bi: &Option<String>, ctx: &Config| bgp_instance_reference_valid(bi.as_ref(), ctx)))]
    #[cli(topic = RoutingTableBgpInstance)]
    /// BGP instance bound to this table, if any.
    pub bgp_instance: Option<String>,

    #[garde(custom(|sri: &Option<String>, ctx: &Config| static_routing_instance_reference_valid(sri.as_ref(), ctx)))]
    #[cli(topic = RoutingTableStaticRoutingInstance)]
    /// Static routing instance bound to this table, if any.
    pub static_routing_instance: Option<String>,

    #[garde(custom(|oi: &Option<String>, ctx: &Config| ospf_instance_reference_valid(oi.as_ref(), ctx)))]
    #[cli(topic = RoutingTableOspfInstance)]
    /// `OSPFv2` instance bound to this table, if any.
    pub ospf_instance: Option<String>,

    /// IS-IS instance bound to this table, if any (one instance per table,
    /// one table per instance).
    #[serde(default)]
    #[garde(custom(|ii: &Option<String>, ctx: &Config| isis_instance_reference_valid(ii.as_ref(), ctx)))]
    #[cli(topic = RoutingTableIsisInstance)]
    pub isis_instance: Option<String>,

    /// Associates this table with `Ospfv3Instance`s (RFC 5340): a separate
    /// field, not a widened `ospf_instance`, since `nos-ospfd`/`nos-ospfv3d`
    /// are independent daemons that can both claim the same table (dual-stack
    /// OSPF on one VRF). A list: several instances may share one table (RFC
    /// 5340 section 2.4), each instance belongs to at most one table.
    #[serde(default)]
    #[garde(custom(|oi: &Vec<String>, ctx: &Config| ospfv3_instances_reference_valid(oi, ctx)))]
    #[cli(topic = RoutingTableOspfv3Instance, words = "ospfv3-instance")]
    pub ospfv3_instances: Vec<String>,

    /// `#[garde(skip)]`: the cross-field constraint (the referenced
    /// `bgp_instance`/`static_routing_instance` must actually be set on this
    /// same table) can't live in a per-field closure — garde's per-field
    /// `custom` closures can't see a sibling field — so it's wired one level
    /// up, on `Config.routing_tables` (`valid_redistribute_rules`), the same
    /// reason `BgpPeerGroup`'s timer check is wired on `BgpInstance.peer_groups`.
    #[serde(default, deserialize_with = "deserialize_redistribute")]
    #[garde(skip)]
    #[cli(topic = RoutingTableRedistribute)]
    pub redistribute: Vec<Redistribute>,

    /// Pins a `nos-restd` to this table: it listens on `rest_api.address`
    /// inside this table's VRF. `serde(default)` so on-disk config saved
    /// before this field existed still loads.
    #[serde(default)]
    #[garde(custom(|r: &Option<RestApi>, _ctx: &Config| rest_api_valid(r.as_ref())))]
    #[cli(topic = RoutingTableRestApi)]
    pub rest_api: Option<RestApi>,

    /// Pins a `nos-sshd` to this table, listening on `ssh_server.address`
    /// inside its VRF. `serde(default)` so older on-disk config still loads.
    #[serde(default)]
    #[garde(custom(|r: &Option<SshServer>, _ctx: &Config| ssh_server_valid(r.as_ref())))]
    #[cli(topic = RoutingTableSshServer)]
    pub ssh_server: Option<SshServer>,

    /// EVPN IP-VRF: this table's L3 VNI. `serde(default)` like `rest_api`.
    /// `#[garde(skip)]`: checked by `valid_table_evpn` (it needs the other
    /// tables and the broadcast domains).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = RoutingTableEvpn)]
    pub evpn: RoutingTableEvpn,

    /// L3VPN identity (RD, route targets, underlay instance, label).
    /// `serde(default)` like `evpn`; `#[garde(skip)]`: checked by
    /// `valid_table_vpn` (it needs the other tables).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = RoutingTableVpn)]
    pub vpn: RoutingTableVpn,

    /// Administrative distance per route source; wire-only until `nos-ribd`
    /// reads it (#1553).
    #[serde(default)]
    #[garde(custom(|d: &RoutingTableDistance, _ctx: &Config| valid_table_distance(d)))]
    #[cli(topic = RoutingTableDistance)]
    pub distance: RoutingTableDistance,

    /// Free-text description, 1 to 255 printable ASCII characters (#1734).
    #[serde(default)]
    #[garde(inner(custom(|d: &String, _ctx: &Config| crate::validators::description(d))))]
    #[cli(topic = RoutingTableDescription, words = "description")]
    pub description: Option<String>,

    /// Route leaking (#1762): the other tables whose best routes this one
    /// imports. `#[garde(skip)]`: checked by `valid_route_imports` (it needs
    /// the other tables).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = RoutingTableImportRoutes, words = "import routing-table")]
    pub import_routes: Vec<RouteImport>,
    /// Routed multicast in this table (#1827): `nos-mrouted` opens one MRT
    /// socket pair for it. Checked by `multicast::valid_multicast`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = RoutingTableMulticastRouting, words = "multicast-routing")]
    pub multicast_routing: crate::schema::MulticastRouting,
    /// `SRv6` locators of this table (#1862); checked by `valid_srv6_locators`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = RoutingTableSrv6Locator, words = "srv6-locator")]
    pub srv6_locators: Vec<Srv6Locator>,
    /// Pins a `nos-gnmid` to this table (#1776), listening on `gnmi_api.address`
    /// inside its VRF. Appended: `serde(default)` keeps older config loading.
    #[serde(default)]
    #[garde(custom(|r: &Option<GnmiApi>, _ctx: &Config| gnmi_api_valid(r.as_ref())))]
    #[cli(topic = RoutingTableGnmiApi, words = "gnmi")]
    pub gnmi_api: Option<GnmiApi>,
    /// SR policies of this table (#2059); checked by
    /// `sr_policy::valid_table_segment_routing`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = RoutingTableSegmentRouting)]
    pub segment_routing: crate::schema::TableSegmentRouting,
}

/// If set, `bgp_instance` must name an existing `BgpInstance` (cf.
/// `bgp_peer::peer_group_exists`), and at most one routing table may claim a
/// given instance at a time. A second table naming the same instance makes
/// *both* references invalid — this mirrors `bgp_peer_group::unique_name`'s
/// approach of scoring every occurrence rather than privileging a "first"
/// owner, since garde's validation context is fixed to `&Config` for the
/// whole dive chain.
fn bgp_instance_reference_valid(bgp_instance: Option<&String>, ctx: &Config) -> garde::Result {
    let Some(name) = bgp_instance else {
        return Ok(());
    };
    if !ctx.bgp_instances.iter().any(|i| &i.name == name) {
        return Err(garde::Error::new("referenced bgp instance does not exist"));
    }
    let claims = ctx
        .routing_tables
        .iter()
        .filter(|t| t.bgp_instance.as_deref() == Some(name.as_str()))
        .count();
    if claims > 1 {
        return Err(garde::Error::new(
            "bgp instance is already associated with another routing table",
        ));
    }
    Ok(())
}

/// Same shape as `bgp_instance_reference_valid`, checked against
/// `ctx.ospf_instances` instead.
fn ospf_instance_reference_valid(ospf_instance: Option<&String>, ctx: &Config) -> garde::Result {
    let Some(name) = ospf_instance else {
        return Ok(());
    };
    if !ctx.ospf_instances.iter().any(|i| &i.name == name) {
        return Err(garde::Error::new("referenced ospf instance does not exist"));
    }
    let claims = ctx
        .routing_tables
        .iter()
        .filter(|t| t.ospf_instance.as_deref() == Some(name.as_str()))
        .count();
    if claims > 1 {
        return Err(garde::Error::new(
            "ospf instance is already associated with another routing table",
        ));
    }
    Ok(())
}

/// Same shape as `ospf_instance_reference_valid`, checked against `ctx.isis_instances`.
fn isis_instance_reference_valid(isis_instance: Option<&String>, ctx: &Config) -> garde::Result {
    let Some(name) = isis_instance else {
        return Ok(());
    };
    if !ctx.isis_instances.iter().any(|i| &i.name == name) {
        return Err(garde::Error::new("referenced isis instance does not exist"));
    }
    let claims = ctx
        .routing_tables
        .iter()
        .filter(|t| t.isis_instance.as_deref() == Some(name.as_str()))
        .count();
    if claims > 1 {
        return Err(garde::Error::new(
            "isis instance is already associated with another routing table",
        ));
    }
    Ok(())
}

/// Each name exists, appears once in the list and in no other table's list.
fn ospfv3_instances_reference_valid(names: &[String], ctx: &Config) -> garde::Result {
    for (i, name) in names.iter().enumerate() {
        if !ctx.ospfv3_instances.iter().any(|x| &x.name == name) {
            return Err(garde::Error::new(
                "referenced ospfv3 instance does not exist",
            ));
        }
        if names[..i].contains(name) {
            return Err(garde::Error::new("duplicate ospfv3 instance"));
        }
        let claims = ctx
            .routing_tables
            .iter()
            .filter(|t| t.ospfv3_instances.contains(name))
            .count();
        if claims > 1 {
            return Err(garde::Error::new(
                "ospfv3 instance is already associated with another routing table",
            ));
        }
    }
    Ok(())
}

/// Same shape as `bgp_instance_reference_valid`, checked against
/// `ctx.static_routing_instances` instead.
fn static_routing_instance_reference_valid(
    static_routing_instance: Option<&String>,
    ctx: &Config,
) -> garde::Result {
    let Some(name) = static_routing_instance else {
        return Ok(());
    };
    if !ctx.static_routing_instances.iter().any(|i| &i.name == name) {
        return Err(garde::Error::new(
            "referenced static routing instance does not exist",
        ));
    }
    let claims = ctx
        .routing_tables
        .iter()
        .filter(|t| t.static_routing_instance.as_deref() == Some(name.as_str()))
        .count();
    if claims > 1 {
        return Err(garde::Error::new(
            "static routing instance is already associated with another routing table",
        ));
    }
    Ok(())
}

/// Cross-field check for the whole `routing_tables` list — garde's per-field
/// `custom` closures only ever see `(field_value, &Config)`, never a sibling
/// field on the same struct, so `redistribute`'s constraint on
/// `bgp_instance`/`static_routing_instance` must be wired here instead of on
/// `RoutingTable.redistribute` itself (mirrors
/// `bgp_peer_group::valid_peer_group_timers`'s technique).
///
/// `from: Static` requires `static_routing_instance` to be set; `to: Bgp`
/// requires `bgp_instance` to be set. Checked only at commit time, never in
/// `RoutingTableOp::apply`.
pub(crate) fn valid_redistribute_rules(tables: &[RoutingTable], ctx: &Config) -> garde::Result {
    for table in tables {
        for (i, rule) in table.redistribute.iter().enumerate() {
            if table.redistribute[..i]
                .iter()
                .any(|r| r.to == rule.to && r.instance == rule.instance)
            {
                return Err(garde::Error::new("duplicate redistribute target"));
            }
            valid_redistribute_rule(table, rule, ctx)?;
        }
    }
    for table in tables {
        valid_table_evpn(table, ctx)?;
        valid_srv6_locators(table, ctx)?;
        valid_table_vpn(table, ctx)?;
        valid_route_imports(table, tables, ctx)?;
    }
    super::sr_policy::valid_table_segment_routing(ctx)
}

/// `import routing-table` (#1762): the source exists, is not the table
/// itself and appears once; the policy exists; distance 0 and tag 0 mean
/// nothing.
fn valid_route_imports(
    table: &RoutingTable,
    tables: &[RoutingTable],
    ctx: &Config,
) -> garde::Result {
    for (i, import) in table.import_routes.iter().enumerate() {
        if import.from == table.name {
            return Err(garde::Error::new(
                "import routing-table: a table cannot import itself",
            ));
        }
        if !tables.iter().any(|t| t.name == import.from) {
            return Err(garde::Error::new(
                "import routing-table: referenced routing table does not exist",
            ));
        }
        if table.import_routes[..i]
            .iter()
            .any(|o| o.from == import.from)
        {
            return Err(garde::Error::new(
                "import routing-table: duplicate source table",
            ));
        }
        redistribute_policy_reference_valid(import.policy.as_ref(), ctx)?;
        if import.distance == Some(0) {
            return Err(garde::Error::new(
                "import routing-table: distance must be 1 to 255",
            ));
        }
        if import.tag == Some(0) {
            return Err(garde::Error::new(
                "import routing-table: tag 0 means no tag",
            ));
        }
    }
    Ok(())
}

/// Accepts the list, a single object or null (the pre-list `Option` shape) in
/// YAML/JSON; postcard is not self-describing, so it reads the plain `Vec`.
fn deserialize_redistribute<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<Redistribute>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Shim {
        Many(Vec<Redistribute>),
        One(Redistribute),
        None(()),
    }
    if !d.is_human_readable() {
        return Vec::deserialize(d);
    }
    Ok(match Shim::deserialize(d)? {
        Shim::Many(v) => v,
        Shim::One(r) => vec![r],
        Shim::None(()) => Vec::new(),
    })
}

fn valid_redistribute_rule(
    table: &RoutingTable,
    redistribute: &Redistribute,
    ctx: &Config,
) -> garde::Result {
    {
        if redistribute.from == RedistributeSource::Static
            && table.static_routing_instance.is_none()
        {
            return Err(garde::Error::new(
                "redistribute from static requires static-routing-instance to be set",
            ));
        }
        if redistribute.to == RedistributeTarget::Bgp && table.bgp_instance.is_none() {
            return Err(garde::Error::new(
                "redistribute to bgp requires bgp-instance to be set",
            ));
        }
        if redistribute.to == RedistributeTarget::Isis && table.isis_instance.is_none() {
            return Err(garde::Error::new(
                "redistribute to isis requires isis-instance to be set",
            ));
        }
        if redistribute.to == RedistributeTarget::Ospf && table.ospf_instance.is_none() {
            return Err(garde::Error::new(
                "redistribute to ospf requires ospf-instance to be set",
            ));
        }
        // RFC 8770 §3: a host router is no ASBR.
        if redistribute.to == RedistributeTarget::Ospf
            && ctx
                .ospf_instances
                .iter()
                .any(|i| table.ospf_instance.as_ref() == Some(&i.name) && i.host_router)
        {
            return Err(garde::Error::new(
                "redistribute to ospf is not allowed on an ospf instance with host-router set",
            ));
        }
        if redistribute.to == RedistributeTarget::Ospfv3 && table.ospfv3_instances.is_empty() {
            return Err(garde::Error::new(
                "redistribute to ospfv3 requires ospfv3-instance to be set",
            ));
        }
        if let Some(instance) = &redistribute.instance {
            if redistribute.to != RedistributeTarget::Ospfv3 {
                return Err(garde::Error::new(
                    "redistribute instance applies to 'to ospfv3' only",
                ));
            }
            if !table.ospfv3_instances.contains(instance) {
                return Err(garde::Error::new(
                    "redistribute instance must be one of the table's ospfv3-instances",
                ));
            }
        }
        if redistribute.tag == Some(0) {
            return Err(garde::Error::new("redistribute tag 0 means no tag"));
        }
        match (redistribute.from, redistribute.to) {
            (RedistributeSource::Ospf, RedistributeTarget::Ospf) => {
                return Err(garde::Error::new(
                    "redistribute from ospf to ospf: same protocol",
                ));
            }
            (RedistributeSource::Ospf, RedistributeTarget::Ospfv3) => {
                return Err(garde::Error::new(
                    "redistribute from ospf to ospfv3 is not allowed (mixes v2 and v3)",
                ));
            }
            (RedistributeSource::Bgp, RedistributeTarget::Bgp) => {
                return Err(garde::Error::new(
                    "redistribute from bgp to bgp: same protocol",
                ));
            }
            // An IGP needs the loop protection of RFC 4577 (the DN bit).
            (RedistributeSource::Vpn, to) if to != RedistributeTarget::Bgp => {
                return Err(garde::Error::new(
                    "redistribute from vpn is supported to bgp only",
                ));
            }
            (RedistributeSource::Vpn, _) if table.vpn == RoutingTableVpn::default() => {
                return Err(garde::Error::new(
                    "redistribute from vpn requires vpn to be set",
                ));
            }
            _ => {}
        }
        if redistribute.from == RedistributeSource::Ospf
            && table.ospf_instance.is_none()
            && table.ospfv3_instances.is_empty()
        {
            return Err(garde::Error::new(
                "redistribute from ospf requires an ospf-instance or ospfv3-instance",
            ));
        }
        if redistribute.from == RedistributeSource::Bgp && table.bgp_instance.is_none() {
            return Err(garde::Error::new(
                "redistribute from bgp requires bgp-instance to be set",
            ));
        }
        redistribute_policy_reference_valid(redistribute.policy.as_ref(), ctx)?;
        if redistribute.metric_type.is_some() && redistribute.to != RedistributeTarget::Ospf {
            return Err(garde::Error::new(
                "redistribute metric-type applies to 'to ospf' only",
            ));
        }
        if redistribute.metric.is_some()
            && !matches!(
                redistribute.to,
                RedistributeTarget::Ospf | RedistributeTarget::Isis
            )
        {
            return Err(garde::Error::new(
                "redistribute metric applies to 'to ospf' and 'to isis' only",
            ));
        }
        if redistribute
            .metric
            .is_some_and(|m| !(1..=0x00ff_ffff).contains(&m))
        {
            return Err(garde::Error::new(
                "redistribute metric must be between 1 and 16777215",
            ));
        }
        if redistribute
            .metric_type
            .is_some_and(|t| !(1..=2).contains(&t))
        {
            return Err(garde::Error::new("redistribute metric-type must be 1 or 2"));
        }
    }
    Ok(())
}

/// A table's `vpn` (RFC 4364): unset when default; otherwise an RD, at least
/// one export RT, an existing underlay `bgp_instance` that isn't the table's
/// own, a label in the MPLS unicast range (16-1048575, RFC 3032) used by no
/// other table, and an RD (compared as 8 bytes) used by no other table's
/// `vpn.rd` or `evpn.rd` (an RD names one VRF, section 4.2; EVPN Type-5 shares
/// the namespace on the wire).
fn valid_table_vpn(table: &RoutingTable, ctx: &Config) -> garde::Result {
    let err = |m: &str| Err(garde::Error::new(m.to_string()));
    let v = &table.vpn;
    if *v == RoutingTableVpn::default() {
        return Ok(());
    }
    let Some(rd) = v.rd.as_deref().and_then(crate::evpn_id::parse_rd) else {
        return err("vpn needs an rd, asn:nn or a.b.c.d:nn");
    };
    // Imports also take the RFC 5701 IPv6 form (a flowspec redirect names it).
    if v.route_targets_import
        .iter()
        .any(|r| crate::evpn_id::parse_rt_any(r).is_none())
        || v.route_targets_export
            .iter()
            .any(|r| crate::evpn_id::parse_rt(r).is_none())
    {
        return err("vpn route-target must be asn:nn or a.b.c.d:nn (import also [ipv6]:nn)");
    }
    if v.route_targets_export.is_empty() {
        return err("vpn needs at least one export route-target");
    }
    if v.site_of_origin
        .as_deref()
        .is_some_and(|s| crate::evpn_id::parse_rt(s).is_none())
    {
        return err("vpn site-of-origin must be asn:nn or a.b.c.d:nn");
    }
    let Some(instance) = &v.bgp_instance else {
        return err("vpn needs a bgp-instance");
    };
    if !ctx.bgp_instances.iter().any(|i| &i.name == instance) {
        return err("vpn bgp-instance does not exist");
    }
    if table.bgp_instance.as_ref() == Some(instance) {
        return err("vpn bgp-instance must be the underlay's, not this table's own");
    }
    let others = || ctx.routing_tables.iter().filter(|t| t.name != table.name);
    if let Some(loc) = &v.srv6_locator {
        if v.label.is_some() {
            return err("vpn srv6 locator and label are exclusive");
        }
        let found = ctx
            .routing_tables
            .iter()
            .filter(|t| t.bgp_instance.as_ref() == Some(instance))
            .any(|t| t.srv6_locators.iter().any(|l| &l.name == loc));
        if !found {
            return err("vpn srv6 locator is not a locator of the underlay table");
        }
    }
    if let Some(label) = v.label {
        if !(16..=0x000f_ffff).contains(&label) {
            return err("vpn label must be between 16 and 1048575");
        }
        if others().any(|t| t.vpn.label == Some(label)) {
            return err("vpn label is already used by another routing table");
        }
    }
    let rd_of = |s: &Option<String>| s.as_deref().and_then(crate::evpn_id::parse_rd);
    if others().any(|t| rd_of(&t.vpn.rd) == Some(rd) || rd_of(&t.evpn.rd) == Some(rd)) {
        return err("vpn rd is already used by another routing table");
    }
    Ok(())
}

/// The table's `SRv6` locators (#1862): IPv6 prefix, the four lengths sum to
/// at most 128 and `block + node` is the prefix length, no two locators
/// overlap, every `End.X` names a distinct interface with an IPv6 next hop.
fn valid_srv6_locators(table: &RoutingTable, ctx: &Config) -> garde::Result {
    let err = |m: &str| Err(garde::Error::new(m.to_string()));
    for (i, l) in table.srv6_locators.iter().enumerate() {
        let net = l.prefix;
        if l.name.is_empty() || table.srv6_locators[..i].iter().any(|o| o.name == l.name) {
            return err("srv6 locator names must be unique and not empty");
        }
        let (b, n, f, a) = (
            u32::from(l.block_len),
            u32::from(l.node_len),
            u32::from(l.function_bits()),
            u32::from(l.argument_bits()),
        );
        if !(1..=64).contains(&b) || n == 0 || f == 0 || f > 32 || b + n + f + a > 128 {
            return err("srv6 locator needs block-len 1-64, node-len and function-len 1+, function-len at most 32, and block+node+function+argument at most 128");
        }
        if b + n != u32::from(net.prefix_len()) {
            return err("srv6 locator block-len + node-len must equal the prefix length");
        }
        if net.network() != net.addr() {
            return err("srv6 locator prefix has host bits set");
        }
        if table.srv6_locators[..i]
            .iter()
            .any(|o| o.prefix.contains(&net.network()) || net.contains(&o.prefix.network()))
        {
            return err("srv6 locators of one table must not overlap");
        }
        if l.end_x.iter().any(|x| !x.next_hop.is_ipv6())
            || l.end_x
                .iter()
                .enumerate()
                .any(|(j, x)| l.end_x[..j].iter().any(|y| y.interface == x.interface))
        {
            return err("srv6 end-x needs one next-hop per interface");
        }
        // function 1 is End, End.X take 2.., the rest is the VRFs' pool.
        if f < 32 && l.end_x.len() + 2 >= (1usize << f) {
            return err("srv6 end-x does not fit function-len");
        }
        valid_srv6_functions(l)?;
        if l.algorithm != 0 && !table_runs_flex(table, ctx, l.algorithm) {
            return err("srv6 locator algorithm must be 0 or a flex-algorithm (128-255) of the segment-routing section of the table's isis or ospfv3 instance");
        }
    }
    Ok(())
}

/// The shape of a uSID locator, and the function numbers of `end-x`.
fn valid_srv6_functions(l: &Srv6Locator) -> garde::Result {
    use crate::srv6::{STANDARD_VRF_BASE, USID_END_X};
    let err = |m: &str| Err(garde::Error::new(m.to_string()));
    let functions: Vec<u32> = (0..l.end_x.len())
        .filter_map(|i| l.end_x_function(i))
        .collect();
    if l.behavior == Srv6LocatorBehavior::Usid {
        if !matches!(l.block_len, 32 | 48)
            || (l.node_len, l.function_bits(), l.argument_bits()) != (16, 16, 0)
        {
            return err("a usid srv6 locator needs block-len 32 or 48, node-len 16, function-len 16 and argument-len 0");
        }
        if l.end_x
            .iter()
            .any(|x| !x.function.is_some_and(|f| USID_END_X.contains(&f)))
        {
            return err(
                "srv6 end-x on a usid locator needs a function of 57600-65023 (0xE100-0xFDFF)",
            );
        }
    } else if l
        .end_x
        .iter()
        .filter_map(|x| x.function)
        .any(|f| !(2..STANDARD_VRF_BASE).contains(&f) || l.sid(f).is_none())
    {
        return err("srv6 end-x function on a standard locator must be 2-999 and fit function-len");
    }
    if functions
        .iter()
        .enumerate()
        .any(|(i, f)| functions[..i].contains(f))
    {
        return err("srv6 end-x functions of one locator must be unique (an entry without one takes its position, from 2)");
    }
    Ok(())
}

/// Whether an IGP of `table` that can carry a locator (IS-IS, `OSPFv3`) has
/// the flexible algorithm `id` configured.
fn table_runs_flex(table: &RoutingTable, ctx: &Config, id: u8) -> bool {
    let has = |on: bool, flex: &[super::FlexAlgorithm]| on && flex.iter().any(|a| a.id == id);
    id >= 128
        && (ctx.isis_instances.iter().any(|i| {
            table.isis_instance.as_ref() == Some(&i.name)
                && has(
                    i.segment_routing.enabled,
                    &i.segment_routing.flex_algorithms,
                )
        }) || ctx.ospfv3_instances.iter().any(|i| {
            table.ospfv3_instances.contains(&i.name)
                && has(
                    i.segment_routing.enabled,
                    &i.segment_routing.flex_algorithms,
                )
        }))
}

/// A table's `evpn`: nothing but an L3 VNI turns it on, and with one it
/// needs well-formed RD/RTs (an RD and an export RT at least: every best route
/// is originated), a VTEP source, and an existing underlay `bgp_instance`
/// that isn't the table's own (the overlay's VRF must differ from the
/// underlay's); the L3 VNI is used by no other table or broadcast domain
/// (`vx<vni>` is one device per network namespace, shared with `nos-fdbd`).
fn valid_table_evpn(table: &RoutingTable, ctx: &Config) -> garde::Result {
    let err = |m: &str| Err(garde::Error::new(m.to_string()));
    let e = &table.evpn;
    let Some(vni) = e.l3_vni else {
        if *e != RoutingTableEvpn::default() {
            return err("evpn rd, route-targets, vtep-source and bgp-instance require an l3-vni");
        }
        return Ok(());
    };
    if !(1..=0x00ff_ffff).contains(&vni) {
        return err("evpn l3-vni must be between 1 and 16777215");
    }
    if e.rd.as_deref().and_then(crate::evpn_id::parse_rd).is_none() {
        return err("evpn needs an rd, asn:nn or a.b.c.d:nn");
    }
    let mut rts = e.route_targets_import.iter().chain(&e.route_targets_export);
    if rts.any(|r| crate::evpn_id::parse_rt(r).is_none()) {
        return err("evpn route-target must be asn:nn or a.b.c.d:nn");
    }
    if e.route_targets_export.is_empty() {
        return err("evpn needs at least one export route-target");
    }
    if e.vtep_source.is_none() {
        return err("evpn needs a vtep-source");
    }
    let Some(instance) = &e.bgp_instance else {
        return err("evpn needs a bgp-instance");
    };
    if !ctx.bgp_instances.iter().any(|i| &i.name == instance) {
        return err("evpn bgp-instance does not exist");
    }
    if table.bgp_instance.as_ref() == Some(instance) {
        return err("evpn bgp-instance must be the underlay's, not this table's own");
    }
    let tables = ctx
        .routing_tables
        .iter()
        .filter(|t| t.evpn.l3_vni == Some(vni))
        .count();
    let domains = ctx
        .broadcast_domains
        .iter()
        .filter(|d| d.vni == Some(vni))
        .count();
    if tables + domains > 1 {
        return err("evpn l3-vni is already used by another routing table or broadcast domain");
    }
    Ok(())
}

/// Same shape as `bgp_peer_group::policy_reference_valid`: `None` or the
/// built-in `accept-all`/`deny-all` names are always valid, anything else
/// must match a real `PolicyDefinition`.
fn redistribute_policy_reference_valid(name: Option<&String>, ctx: &Config) -> garde::Result {
    let Some(name) = name else {
        return Ok(());
    };
    if name == nos_rpl::ACCEPT_ALL_NAME || name == nos_rpl::DENY_ALL_NAME {
        return Ok(());
    }
    if ctx.policy_definitions.iter().any(|p| &p.name == name) {
        Ok(())
    } else {
        Err(garde::Error::new("referenced policy does not exist"))
    }
}

#[cfg(test)]
mod tests {
    use crate::schema::{BgpInstance, Config, OspfInstance, StaticRoutingInstance};

    use super::*;

    fn table(name: &str, bgp_instance: Option<&str>, sri: Option<&str>) -> RoutingTable {
        RoutingTable {
            segment_routing: crate::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: crate::schema::MulticastRouting::default(),
            description: None,
            distance: crate::schema::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: crate::schema::RoutingTableEvpn::default(),
            vpn: RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: name.to_string(),
            bgp_instance: bgp_instance.map(str::to_string),
            ospf_instance: None,
            isis_instance: None,
            static_routing_instance: sri.map(str::to_string),
            redistribute: Vec::new(),
        }
    }

    fn locator(name: &str, prefix: &str, f: u8) -> Srv6Locator {
        Srv6Locator {
            name: name.into(),
            prefix: prefix.parse().unwrap(),
            block_len: 32,
            node_len: 16,
            function_len: Some(f),
            argument_len: None,
            end: true,
            end_x: vec![],
            behavior: Srv6LocatorBehavior::Standard,
            algorithm: 0,
        }
    }

    #[test]
    fn a_sid_is_the_prefix_plus_the_function() {
        let l = locator("l", "fc00:0:1::/48", 16);
        assert_eq!(l.sid(1).unwrap().to_string(), "fc00:0:1:1::");
        assert_eq!(l.sid(1000).unwrap().to_string(), "fc00:0:1:3e8::");
        assert_eq!(l.sid(0x1_0000), None, "does not fit 16 bits");
        assert_eq!(locator("l", "fc00:0:1::/48", 0).sid(1), None);
    }

    #[test]
    fn srv6_locators_are_checked() {
        let cfg = Config::default();
        let bad = |ls: Vec<Srv6Locator>| {
            let mut t = table("u", None, None);
            t.srv6_locators = ls;
            valid_srv6_locators(&t, &cfg).is_err()
        };
        assert!(!bad(vec![locator("a", "fc00:0:1::/48", 16)]));
        assert!(
            bad(vec![locator("a", "fc00:0:1::/47", 16)]),
            "prefix length"
        );
        assert!(
            bad(vec![locator("a", "fc00:0:1::/48", 90)]),
            "lengths over 128"
        );
        assert!(bad(vec![locator("a", "fc00:0:1:1::/48", 16)]), "host bits");
        assert!(
            bad(vec![
                locator("a", "fc00:0:1::/48", 16),
                locator("a", "fc00:0:2::/48", 16)
            ]),
            "name twice"
        );
        let mut x = locator("a", "fc00:0:1::/48", 16);
        x.end_x = vec![Srv6EndX::default(), Srv6EndX::default()];
        assert!(bad(vec![x]), "same interface twice");
    }

    #[test]
    fn usid_locators_and_functions_are_checked() {
        let cfg = Config::default();
        let ok = |l: Srv6Locator| {
            let mut t = table("u", None, None);
            t.srv6_locators = vec![l];
            valid_srv6_locators(&t, &cfg).is_ok()
        };
        let x = |interface: &str, function| Srv6EndX {
            interface: interface.into(),
            next_hop: "fe80::2".parse().unwrap(),
            function,
        };
        let usid = |f: Option<u32>| Srv6Locator {
            behavior: Srv6LocatorBehavior::Usid,
            end_x: vec![x("eth0", f)],
            ..locator("a", "fc00:0:1::/48", 16)
        };
        assert!(ok(usid(Some(0xE100))) && ok(usid(Some(0xFDFF))));
        assert!(!ok(usid(None)), "mandatory");
        assert!(!ok(usid(Some(0xE0FF))) && !ok(usid(Some(0xFE00))), "range");
        let mut l = usid(Some(0xE100));
        l.end_x.push(x("eth1", Some(0xE100)));
        assert!(!ok(l), "unique");
        for l in [
            Srv6Locator {
                argument_len: Some(16),
                ..usid(Some(0xE100))
            },
            Srv6Locator {
                function_len: Some(32),
                ..usid(Some(0xE100))
            },
            Srv6Locator {
                block_len: 40,
                prefix: "fc00:0:1::/56".parse().unwrap(),
                ..usid(Some(0xE100))
            },
        ] {
            assert!(!ok(l));
        }

        let std = |fs: &[Option<u32>]| Srv6Locator {
            end_x: fs
                .iter()
                .enumerate()
                .map(|(i, f)| x(&format!("eth{i}"), *f))
                .collect(),
            ..locator("a", "fc00:0:1::/48", 16)
        };
        assert!(ok(std(&[Some(900), None])));
        assert!(!ok(std(&[Some(1)])), "End's own");
        assert!(!ok(std(&[Some(1000)])), "the VRF pool");
        assert!(!ok(std(&[Some(3), None])), "the second takes 3");
    }

    #[test]
    fn a_locator_algorithm_needs_a_flex_algorithm_of_the_table_igp() {
        let mut t = table("u", None, None);
        t.srv6_locators = vec![Srv6Locator {
            algorithm: 128,
            ..locator("a", "fc00:0:1::/48", 16)
        }];
        let flex = vec![crate::schema::FlexAlgorithm {
            id: 128,
            ..Default::default()
        }];
        let mut cfg = Config::default();
        assert!(valid_srv6_locators(&t, &cfg).is_err(), "no IGP");
        cfg.isis_instances = vec![crate::schema::IsisInstance {
            name: "i".into(),
            ..Default::default()
        }];
        t.isis_instance = Some("i".into());
        assert!(valid_srv6_locators(&t, &cfg).is_err(), "not configured");
        cfg.isis_instances[0].segment_routing.flex_algorithms = flex.clone();
        assert!(valid_srv6_locators(&t, &cfg).is_err(), "sr disabled");
        cfg.isis_instances[0].segment_routing.enabled = true;
        assert!(valid_srv6_locators(&t, &cfg).is_ok());
        t.srv6_locators[0].algorithm = 129;
        assert!(valid_srv6_locators(&t, &cfg).is_err(), "another one");
        t.srv6_locators[0].algorithm = 128;
        t.isis_instance = None;
        let mut o = crate::schema::Ospfv3Instance {
            name: "o".into(),
            ..Default::default()
        };
        o.segment_routing.enabled = true;
        o.segment_routing.flex_algorithms = flex;
        cfg.ospfv3_instances = vec![o];
        t.ospfv3_instances = vec!["o".into()];
        assert!(valid_srv6_locators(&t, &cfg).is_ok());
    }

    #[test]
    fn a_locator_saved_before_usid_still_loads() {
        let l: Srv6Locator = serde_json::from_str(
            r#"{"name":"a","prefix":"fc00:0:1::/48","block_len":32,"node_len":16,"end":true,
                "end_x":[{"interface":"eth0","next_hop":"fe80::2"}]}"#,
        )
        .unwrap();
        assert_eq!(l.behavior, Srv6LocatorBehavior::Standard);
        assert_eq!((l.algorithm, l.end_x[0].function), (0, None));
        assert_eq!(l.end_x_function(0), Some(2));
    }

    fn ospf_instance(name: &str) -> OspfInstance {
        OspfInstance {
            name: name.to_string(),
            router_id: std::net::Ipv4Addr::new(1, 1, 1, 1),
            areas: Vec::new(),
            routing_table: None,
            redistribute_policy: None,
            graceful_restart_grace_period: None,
            graceful_restart_helper_max_grace_period: None,
            prefix_suppression: false,
            max_metric_on_startup: None,
            max_metric_on_shutdown: None,
            max_metric_administrative: false,
            max_lsa: None,
            reference_bandwidth: None,
            host_router: false,
            traffic_engineering: false,
            segment_routing: crate::schema::SegmentRouting::default(),
            remote_lfa: false,
            redistribute_metric: None,
            redistribute_metric_type: None,
            spf_throttle: crate::schema::SpfThrottle::default(),
            ti_lfa: None,
        }
    }

    fn instance(name: &str) -> BgpInstance {
        BgpInstance {
            name: name.to_string(),
            router_id: std::net::Ipv4Addr::new(1, 1, 1, 1),
            asn: 65000,
            peer_groups: Vec::new(),
            peers: Vec::new(),
            cluster_id: None,
            maximum_paths: None,
            maximum_paths_weighted: false,
            confederation: crate::schema::BgpConfederation::default(),
            mac_mobility: crate::schema::BgpMacMobility::default(),
            rpki_caches: Vec::new(),
            bmp_stations: Vec::new(),
            aggregates: Vec::new(),
            graceful_restart: crate::schema::BgpGracefulRestart::default(),
            routing_table: None,
            redistribute_policy: None,
            listen_ranges: Vec::new(),
            listen_limit: None,
            listen_idle: None,
            interface_peers: Vec::new(),
            link_state_sources: Vec::new(),
            link_state_as: None,
        }
    }

    fn static_instance(name: &str) -> StaticRoutingInstance {
        StaticRoutingInstance {
            name: name.to_string(),
            routes: Vec::new(),
        }
    }

    fn config_with(
        tables: Vec<RoutingTable>,
        instances: Vec<BgpInstance>,
        static_instances: Vec<StaticRoutingInstance>,
    ) -> Config {
        Config {
            routing_tables: tables,
            bgp_instances: instances,
            static_routing_instances: static_instances,
            ..Default::default()
        }
    }

    #[test]
    fn distance_validation_and_serde() {
        let cfg = |d: RoutingTableDistance| {
            let mut t = table("rt1", None, None);
            t.distance = d;
            config_with(vec![t], vec![], vec![])
        };
        let one = |f: fn(&mut RoutingTableDistance, Option<u8>), v| {
            let mut d = RoutingTableDistance::default();
            f(&mut d, v);
            cfg(d).validate_with(&cfg(RoutingTableDistance::default()))
        };
        let setters: [fn(&mut RoutingTableDistance, Option<u8>); 8] = [
            |d, v| d.r#static = v,
            |d, v| d.ebgp = v,
            |d, v| d.ibgp = v,
            |d, v| d.ospf_intra = v,
            |d, v| d.ospf_inter = v,
            |d, v| d.ospf_external = v,
            |d, v| d.evpn = v,
            |d, v| d.vpn = v,
        ];
        for f in setters {
            assert!(one(f, Some(0)).is_err());
            assert!(one(f, Some(1)).is_ok());
            assert!(one(f, Some(255)).is_ok());
        }
        let t: RoutingTable = serde_json::from_str(r#"{"name":"rt1"}"#).unwrap();
        assert_eq!(t.distance, RoutingTableDistance::default());
        let d = RoutingTableDistance {
            r#static: Some(5),
            ospf_intra: Some(90),
            ..Default::default()
        };
        let j = serde_json::to_value(&d).unwrap();
        assert_eq!(j["static"], 5);
        assert_eq!(
            serde_json::from_value::<RoutingTableDistance>(j).unwrap(),
            d
        );
    }

    /// #1762: `import routing-table` names another existing table once, an
    /// existing policy, and no distance or tag 0.
    #[test]
    fn route_import_validation() {
        let check = |imports: Vec<RouteImport>| {
            let mut dst = table("dst", None, None);
            dst.import_routes = imports;
            let cfg = config_with(vec![dst, table("src", None, None)], vec![], vec![]);
            cfg.validate_with(&cfg)
        };
        let imp = |from: &str| RouteImport {
            from: from.into(),
            ..Default::default()
        };
        assert!(check(vec![imp("src")]).is_ok());
        assert!(check(vec![imp("dst")]).is_err(), "itself");
        assert!(check(vec![imp("nope")]).is_err(), "unknown table");
        assert!(check(vec![imp("src"), imp("src")]).is_err(), "duplicate");
        for bad in [
            RouteImport {
                policy: Some("nope".into()),
                ..imp("src")
            },
            RouteImport {
                distance: Some(0),
                ..imp("src")
            },
            RouteImport {
                tag: Some(0),
                ..imp("src")
            },
        ] {
            assert!(check(vec![bad.clone()]).is_err(), "{bad:?}");
        }
        assert!(check(vec![RouteImport {
            policy: Some("accept-all".into()),
            distance: Some(20),
            tag: Some(7),
            ..imp("src")
        }])
        .is_ok());
    }

    #[test]
    fn valid_table_with_no_associations_passes() {
        let cfg = config_with(vec![table("rt1", None, None)], vec![], vec![]);
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn valid_table_with_both_associations_passes() {
        let cfg = config_with(
            vec![table("rt1", Some("r1"), Some("sri1"))],
            vec![instance("r1")],
            vec![static_instance("sri1")],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn duplicate_table_name_fails() {
        let cfg = config_with(
            vec![table("rt1", None, None), table("rt1", None, None)],
            vec![],
            vec![],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn dangling_bgp_instance_reference_fails() {
        let cfg = config_with(
            vec![table("rt1", Some("does-not-exist"), None)],
            vec![],
            vec![],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn dangling_static_routing_instance_reference_fails() {
        let cfg = config_with(
            vec![table("rt1", None, Some("does-not-exist"))],
            vec![],
            vec![],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn two_tables_claiming_same_bgp_instance_fails() {
        let cfg = config_with(
            vec![
                table("rt1", Some("r1"), None),
                table("rt2", Some("r1"), None),
            ],
            vec![instance("r1")],
            vec![],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn two_tables_claiming_same_static_routing_instance_fails() {
        let cfg = config_with(
            vec![
                table("rt1", None, Some("sri1")),
                table("rt2", None, Some("sri1")),
            ],
            vec![],
            vec![static_instance("sri1")],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn distinct_tables_claiming_distinct_instances_pass() {
        let cfg = config_with(
            vec![
                table("rt1", Some("r1"), Some("sri1")),
                table("rt2", Some("r2"), Some("sri2")),
            ],
            vec![instance("r1"), instance("r2")],
            vec![static_instance("sri1"), static_instance("sri2")],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn valid_table_with_ospf_association_passes() {
        let mut cfg = config_with(vec![table("rt1", None, None)], vec![], vec![]);
        cfg.routing_tables[0].ospf_instance = Some("o1".to_string());
        cfg.ospf_instances = vec![ospf_instance("o1")];
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn dangling_ospf_instance_reference_fails() {
        let mut cfg = config_with(vec![table("rt1", None, None)], vec![], vec![]);
        cfg.routing_tables[0].ospf_instance = Some("does-not-exist".to_string());
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn two_tables_claiming_same_ospf_instance_fails() {
        let mut cfg = config_with(
            vec![table("rt1", None, None), table("rt2", None, None)],
            vec![],
            vec![],
        );
        cfg.routing_tables[0].ospf_instance = Some("o1".to_string());
        cfg.routing_tables[1].ospf_instance = Some("o1".to_string());
        cfg.ospf_instances = vec![ospf_instance("o1")];
        assert!(cfg.validate_with(&cfg).is_err());
    }

    fn redistribute() -> Redistribute {
        Redistribute {
            tag: None,
            instance: None,
            from: RedistributeSource::Static,
            to: RedistributeTarget::Bgp,
            policy: None,
            metric: None,
            metric_type: None,
        }
    }

    #[test]
    fn duplicate_redistribute_target_fails() {
        let mut rt = table("rt1", Some("r1"), Some("sri1"));
        rt.redistribute = vec![redistribute(), redistribute()];
        let cfg = config_with(
            vec![rt],
            vec![instance("r1")],
            vec![static_instance("sri1")],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn redistribute_reads_old_shapes_and_postcard_round_trips() {
        let rule = serde_json::json!({"from": "Static", "to": "Ospf", "policy": null});
        let parse = |v: serde_json::Value| {
            let mut j = serde_json::to_value(table("rt1", None, None)).unwrap();
            j["redistribute"] = v;
            serde_json::from_value::<RoutingTable>(j)
                .unwrap()
                .redistribute
        };
        assert_eq!(parse(rule.clone())[0].to, RedistributeTarget::Ospf);
        assert_eq!(parse(serde_json::Value::Null).len(), 0);
        assert_eq!(parse(serde_json::json!([rule.clone(), rule])).len(), 2);

        let mut rt = table("rt1", None, None);
        rt.redistribute = vec![redistribute()];
        let bytes = postcard::to_allocvec(&rt).unwrap();
        assert_eq!(postcard::from_bytes::<RoutingTable>(&bytes).unwrap(), rt);
    }

    #[test]
    fn redistribute_with_both_associations_passes() {
        let mut rt = table("rt1", Some("r1"), Some("sri1"));
        rt.redistribute = vec![redistribute()];
        let cfg = config_with(
            vec![rt],
            vec![instance("r1")],
            vec![static_instance("sri1")],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn redistribute_without_static_routing_instance_fails() {
        let mut rt = table("rt1", Some("r1"), None);
        rt.redistribute = vec![redistribute()];
        let cfg = config_with(vec![rt], vec![instance("r1")], vec![]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn redistribute_without_bgp_instance_fails() {
        let mut rt = table("rt1", None, Some("sri1"));
        rt.redistribute = vec![redistribute()];
        let cfg = config_with(vec![rt], vec![], vec![static_instance("sri1")]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn redistribute_without_ospf_instance_fails() {
        let mut rt = table("rt1", None, Some("sri1"));
        rt.redistribute = vec![Redistribute {
            to: RedistributeTarget::Ospf,
            ..redistribute()
        }];
        let cfg = config_with(vec![rt], vec![], vec![static_instance("sri1")]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn redistribute_to_ospf_with_ospf_instance_passes() {
        let mut rt = table("rt1", None, Some("sri1"));
        rt.ospf_instance = Some("o1".to_string());
        rt.redistribute = vec![Redistribute {
            to: RedistributeTarget::Ospf,
            ..redistribute()
        }];
        let mut cfg = config_with(vec![rt], vec![], vec![static_instance("sri1")]);
        cfg.ospf_instances = vec![ospf_instance("o1")];
        cfg.validate_with(&cfg).unwrap();
        // RFC 8770 §3: not with a host router.
        cfg.ospf_instances[0].host_router = true;
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn redistribute_protocol_sources_and_tag() {
        use RedistributeSource as S;
        use RedistributeTarget as T;
        // A table owning bgp r1 and ospf o1 (ospfv3 optional).
        let check = |from, to, tag, bgp: bool, ospf: bool, v3: bool| {
            let mut rt = table("rt1", bgp.then_some("r1"), None);
            rt.ospf_instance = ospf.then(|| "o1".to_string());
            if v3 {
                rt.ospfv3_instances = vec!["v3".to_string()];
            }
            rt.redistribute = vec![Redistribute {
                from,
                to,
                tag,
                ..Default::default()
            }];
            let mut cfg = config_with(
                vec![rt],
                if bgp { vec![instance("r1")] } else { vec![] },
                vec![],
            );
            if ospf {
                cfg.ospf_instances = vec![ospf_instance("o1")];
            }
            if v3 {
                cfg.ospfv3_instances = vec![crate::Ospfv3Instance {
                    name: "v3".to_string(),
                    ..Default::default()
                }];
            }
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(S::Ospf, T::Bgp, None, true, true, false));
        assert!(check(S::Ospf, T::Bgp, Some(7), true, false, true));
        assert!(check(S::Bgp, T::Ospf, None, true, true, false));
        assert!(check(S::Bgp, T::Ospfv3, None, true, false, true));
        assert!(!check(S::Ospf, T::Ospf, None, true, true, false));
        assert!(!check(S::Ospf, T::Ospfv3, None, true, true, true));
        assert!(!check(S::Bgp, T::Bgp, None, true, true, false));
        assert!(!check(S::Ospf, T::Bgp, None, true, false, false));
        assert!(!check(S::Bgp, T::Ospf, None, false, true, false));
        assert!(!check(S::Ospf, T::Bgp, Some(0), true, true, false));
        // Connected needs only the target (no static-routing-instance).
        assert!(check(S::Connected, T::Bgp, None, true, false, false));
        assert!(check(S::Connected, T::Ospf, None, false, true, false));
        assert!(check(S::Connected, T::Ospfv3, None, false, false, true));
        assert!(!check(S::Connected, T::Bgp, None, false, true, false));
        // From the VPN: a table with `vpn`, into BGP only.
        assert!(!check(S::Vpn, T::Bgp, None, true, false, false));
        assert!(!check(S::Vpn, T::Ospf, None, true, true, false));
    }

    #[test]
    fn redistribute_tag_wire_and_default() {
        assert_eq!(REDISTRIBUTE_TAG_DEFAULT, 1_313_821_440);
        assert_eq!(
            effective_tag(&Redistribute::default()),
            REDISTRIBUTE_TAG_DEFAULT
        );
        let r = Redistribute {
            tag: Some(7),
            from: RedistributeSource::Bgp,
            ..Default::default()
        };
        assert_eq!(effective_tag(&r), 7);
        let bytes = postcard::to_allocvec(&r).unwrap();
        assert_eq!(postcard::from_bytes::<Redistribute>(&bytes).unwrap(), r);
        // Positional postcard indexes: Static 0, Ospf 1, Bgp 2 (Connected, when it
        // lands, goes before them only if merged first; keep appending).
        assert_eq!(
            postcard::to_allocvec(&RedistributeSource::Ospf).unwrap(),
            [1]
        );
        assert_eq!(
            postcard::to_allocvec(&RedistributeSource::Bgp).unwrap(),
            [2]
        );
        assert_eq!(
            postcard::to_allocvec(&RedistributeSource::Connected).unwrap(),
            [3]
        );
        assert_eq!(
            postcard::to_allocvec(&RedistributeSource::Vpn).unwrap(),
            [4]
        );
        // Old config without `tag` still loads.
        let old = serde_json::json!({"from": "Static", "to": "Bgp", "policy": null});
        assert_eq!(
            serde_json::from_value::<Redistribute>(old).unwrap().tag,
            None
        );
    }

    #[test]
    fn redistribute_to_ospfv3_requires_ospfv3_instance() {
        let mut rt = table("rt1", None, Some("sri1"));
        rt.redistribute = vec![Redistribute {
            to: RedistributeTarget::Ospfv3,
            ..redistribute()
        }];
        let cfg = config_with(vec![rt.clone()], vec![], vec![static_instance("sri1")]);
        assert!(cfg.validate_with(&cfg).is_err());
        rt.ospfv3_instances = vec!["o1".to_string()];
        let mut cfg = config_with(vec![rt], vec![], vec![static_instance("sri1")]);
        cfg.ospfv3_instances = vec![crate::schema::Ospfv3Instance {
            name: "o1".to_string(),
            ..Default::default()
        }];
        cfg.validate_with(&cfg).unwrap();
    }

    fn v3_config(tables: Vec<RoutingTable>) -> Config {
        let mut cfg = config_with(tables, vec![], vec![static_instance("sri1")]);
        cfg.ospfv3_instances = ["o1", "o2"]
            .map(|n| crate::schema::Ospfv3Instance {
                name: n.to_string(),
                ..Default::default()
            })
            .to_vec();
        cfg
    }

    #[test]
    fn table_may_claim_several_ospfv3_instances() {
        let mut rt = table("rt1", None, None);
        rt.ospfv3_instances = vec!["o1".into(), "o2".into()];
        v3_config(vec![rt.clone()])
            .validate_with(&v3_config(vec![rt.clone()]))
            .unwrap();
        for bad in [
            vec!["o1".to_string(), "o1".to_string()],
            vec!["nope".to_string()],
        ] {
            let mut r = rt.clone();
            r.ospfv3_instances = bad;
            let cfg = v3_config(vec![r]);
            assert!(cfg.validate_with(&cfg).is_err());
        }
        // An instance claimed by two tables.
        let mut other = table("rt2", None, None);
        other.ospfv3_instances = vec!["o2".into()];
        let cfg = v3_config(vec![rt, other]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn redistribute_instance_rules() {
        let mut rt = table("rt1", None, Some("sri1"));
        rt.ospfv3_instances = vec!["o1".into(), "o2".into()];
        let rule = |to, instance: Option<&str>| Redistribute {
            to,
            instance: instance.map(str::to_string),
            ..redistribute()
        };
        let ok = |rules: Vec<Redistribute>| {
            let mut r = rt.clone();
            r.redistribute = rules;
            let cfg = v3_config(vec![r]);
            cfg.validate_with(&cfg).is_ok()
        };
        let v3 = RedistributeTarget::Ospfv3;
        assert!(ok(vec![
            rule(v3, None),
            rule(v3, Some("o1")),
            rule(v3, Some("o2"))
        ]));
        assert!(
            !ok(vec![rule(v3, Some("o1")), rule(v3, Some("o1"))]),
            "duplicate"
        );
        assert!(!ok(vec![rule(v3, Some("o3"))]), "not claimed");
        assert!(
            !ok(vec![rule(RedistributeTarget::Bgp, Some("o1"))]),
            "not ospfv3"
        );
    }

    /// Two `to ospfv3` rules share the CLI key `to`; the diff pairs by key
    /// (first wins, as for every keyed list), so it must stay panic-free and
    /// typed == value diff, never invent or mis-pair a section.
    #[test]
    fn duplicate_to_key_rules_diff_without_panic_and_typed_equals_value() {
        let rule = |instance: &str, policy: &str| Redistribute {
            to: RedistributeTarget::Ospfv3,
            instance: Some(instance.into()),
            policy: Some(policy.into()),
            ..redistribute()
        };
        let mut a = table("rt1", None, Some("sri1"));
        a.ospfv3_instances = vec!["o1".into(), "o2".into()];
        a.redistribute = vec![rule("o1", "p"), rule("o2", "p")];
        let mut b = a.clone();
        b.redistribute[1].policy = Some("q".into());
        let (base, cand) = (v3_config(vec![a]), v3_config(vec![b]));
        let typed = crate::diff::diff_configs(&base, &cand);
        let value = crate::diff::diff_values(
            &serde_json::to_value(&base).unwrap(),
            &serde_json::to_value(&cand).unwrap(),
        );
        assert_eq!(typed, value);
    }

    fn config_with_policy(
        rt: RoutingTable,
        policies: Vec<crate::schema::PolicyDefinition>,
    ) -> Config {
        let mut cfg = config_with(
            vec![rt],
            vec![instance("r1")],
            vec![static_instance("sri1")],
        );
        cfg.policy_definitions = policies;
        cfg
    }

    fn ospf_metric_config(
        metric: Option<u32>,
        metric_type: Option<u8>,
        to: RedistributeTarget,
    ) -> Config {
        let mut rt = table("rt1", Some("r1"), Some("sri1"));
        rt.ospf_instance = Some("o1".to_string());
        rt.redistribute = vec![Redistribute {
            to,
            metric,
            metric_type,
            ..redistribute()
        }];
        let mut cfg = config_with(
            vec![rt],
            vec![instance("r1")],
            vec![static_instance("sri1")],
        );
        cfg.ospf_instances = vec![ospf_instance("o1")];
        cfg
    }

    #[test]
    fn redistribute_metric_validation() {
        let ospf = RedistributeTarget::Ospf;
        let ok = |m, t, to| {
            let cfg = ospf_metric_config(m, t, to);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(ok(None, None, ospf));
        assert!(ok(Some(1), Some(1), ospf));
        assert!(ok(Some(0x00ff_ffff), Some(2), ospf));
        assert!(!ok(Some(0), None, ospf));
        assert!(!ok(Some(0x0100_0000), None, ospf));
        assert!(!ok(None, Some(0), ospf));
        assert!(!ok(None, Some(3), ospf));
        // `to bgp` has no such knob.
        assert!(!ok(Some(5), None, RedistributeTarget::Bgp));
        assert!(!ok(None, Some(2), RedistributeTarget::Bgp));
    }

    #[test]
    fn redistribute_without_metric_fields_still_deserializes() {
        let r: Redistribute =
            serde_json::from_str(r#"{"from":"Static","to":"Ospf","policy":null}"#).unwrap();
        assert_eq!((r.metric, r.metric_type), (None, None));
    }

    #[test]
    fn redistribute_with_no_policy_passes() {
        let mut rt = table("rt1", Some("r1"), Some("sri1"));
        rt.redistribute = vec![redistribute()];
        let cfg = config_with_policy(rt, vec![]);
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn redistribute_with_existing_policy_passes() {
        let mut rt = table("rt1", Some("r1"), Some("sri1"));
        rt.redistribute = vec![Redistribute {
            policy: Some("p1".to_string()),
            ..redistribute()
        }];
        let cfg = config_with_policy(
            rt,
            vec![crate::schema::PolicyDefinition {
                name: "p1".to_string(),
                source: "accept\n".to_string(),
            }],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn redistribute_with_dangling_policy_fails() {
        let mut rt = table("rt1", Some("r1"), Some("sri1"));
        rt.redistribute = vec![Redistribute {
            policy: Some("does-not-exist".to_string()),
            ..redistribute()
        }];
        let cfg = config_with_policy(rt, vec![]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    fn evpn() -> RoutingTableEvpn {
        RoutingTableEvpn {
            l3_vni: Some(5000),
            rd: Some("65000:5000".to_string()),
            route_targets_import: vec!["65000:5000".to_string()],
            route_targets_export: vec!["65000:5000".to_string()],
            vtep_source: Some(SourceAddress::Interface {
                interface: "eth0".to_string(),
                label: None,
            }),
            bgp_instance: Some("r1".to_string()),
        }
    }

    #[test]
    fn evpn_table_validation() {
        let tenant = |e: RoutingTableEvpn| {
            let mut t = table("tenant", None, None);
            t.evpn = e;
            t
        };
        let cfg = config_with(
            vec![table("rt1", Some("r1"), None), tenant(evpn())],
            vec![instance("r1")],
            vec![],
        );
        cfg.validate_with(&cfg).unwrap();

        for mutate in [
            (|e: &mut RoutingTableEvpn| e.l3_vni = Some(0)) as fn(&mut RoutingTableEvpn),
            |e| e.l3_vni = Some(1 << 24),
            |e| e.l3_vni = None,
            |e| e.rd = Some("junk".to_string()),
            |e| e.rd = None,
            |e| e.route_targets_import = vec!["65000".to_string()],
            |e| e.route_targets_export.clear(),
            |e| e.vtep_source = None,
            |e| e.bgp_instance = Some("nope".to_string()),
            |e| e.bgp_instance = None,
        ] {
            let mut e = evpn();
            mutate(&mut e);
            let mut bad = cfg.clone();
            bad.routing_tables[1] = tenant(e);
            assert!(bad.validate_with(&bad).is_err());
        }

        // The table's own instance can't be its underlay.
        let mut own = cfg.clone();
        own.routing_tables[0].evpn = evpn();
        own.routing_tables.pop();
        assert!(own.validate_with(&own).is_err());

        // An L3 VNI colliding with another table's or a domain's VNI.
        let mut twice = cfg.clone();
        let mut second = tenant(evpn());
        second.name = "tenant2".to_string();
        twice.routing_tables.push(second);
        assert!(twice.validate_with(&twice).is_err());
        let mut with_domain = cfg.clone();
        with_domain.broadcast_domains = vec![crate::schema::BroadcastDomain {
            name: "bd1".to_string(),
            vni: Some(5000),
            ..Default::default()
        }];
        assert!(with_domain.validate_with(&with_domain).is_err());
    }

    fn vpn() -> RoutingTableVpn {
        RoutingTableVpn {
            srv6_locator: None,
            rd: Some("65000:1".to_string()),
            route_targets_import: vec!["65000:1".to_string()],
            route_targets_export: vec!["65000:1".to_string()],
            bgp_instance: Some("r1".to_string()),
            label: Some(100),
            site_of_origin: None,
        }
    }

    #[test]
    fn vpn_table_validation() {
        let red = |v: RoutingTableVpn| {
            let mut t = table("red", None, None);
            t.vpn = v;
            t
        };
        let cfg = config_with(
            vec![table("rt1", Some("r1"), None), red(vpn())],
            vec![instance("r1")],
            vec![],
        );
        cfg.validate_with(&cfg).unwrap();

        // Unset passes; an export-only spoke (no import RT, no label) passes.
        let mut spoke = vpn();
        spoke.route_targets_import.clear();
        spoke.label = None;
        for v in [RoutingTableVpn::default(), spoke] {
            let mut ok = cfg.clone();
            ok.routing_tables[1] = red(v);
            ok.validate_with(&ok).unwrap();
        }

        for mutate in [
            (|v: &mut RoutingTableVpn| v.rd = Some("junk".to_string())) as fn(&mut RoutingTableVpn),
            |v| v.rd = None,
            |v| v.route_targets_import = vec!["65000".to_string()],
            |v| v.route_targets_export.clear(),
            |v| v.bgp_instance = None,
            |v| v.bgp_instance = Some("nope".to_string()),
            |v| v.label = Some(0),
            |v| v.label = Some(15),
            |v| v.label = Some(1_048_576),
            |v| v.site_of_origin = Some("junk".to_string()),
            |v| v.site_of_origin = Some("70000:70000".to_string()),
        ] {
            let mut v = vpn();
            mutate(&mut v);
            let mut bad = cfg.clone();
            bad.routing_tables[1] = red(v);
            assert!(bad.validate_with(&bad).is_err());
        }
        // A SoO may equal an RT; all three forms parse.
        for soo in ["65000:1", "10.0.0.1:7", "4200000000:9"] {
            let mut ok = cfg.clone();
            ok.routing_tables[1].vpn.site_of_origin = Some(soo.to_string());
            ok.validate_with(&ok).unwrap();
        }
        for l in [16, 1_048_575] {
            let mut ok = cfg.clone();
            ok.routing_tables[1].vpn.label = Some(l);
            ok.validate_with(&ok).unwrap();
        }

        // A VPN table with its own instance (the CE's) may take the VPN
        // routes into it (#2072).
        let mut ce = cfg.clone();
        ce.bgp_instances.push(instance("ce"));
        ce.routing_tables[1].bgp_instance = Some("ce".into());
        ce.routing_tables[1].redistribute = vec![Redistribute {
            from: RedistributeSource::Vpn,
            to: RedistributeTarget::Bgp,
            ..Default::default()
        }];
        ce.validate_with(&ce).unwrap();

        // The table's own instance can't be its underlay.
        let mut own = cfg.clone();
        own.routing_tables[0].vpn = vpn();
        own.routing_tables.pop();
        assert!(own.validate_with(&own).is_err());

        // Label / RD collisions with another table (RD compared as bytes).
        let other = |rd: &str, label: u32| {
            let mut t = red(RoutingTableVpn {
                rd: Some(rd.to_string()),
                label: Some(label),
                ..vpn()
            });
            t.name = "blue".to_string();
            t
        };
        for (rd, label) in [("65000:2", 100), ("65000:1", 101)] {
            let mut bad = cfg.clone();
            bad.routing_tables.push(other(rd, label));
            assert!(bad.validate_with(&bad).is_err(), "{rd} {label}");
        }
        let mut fine = cfg.clone();
        fine.routing_tables.push(other("65000:2", 101));
        fine.validate_with(&fine).unwrap();

        // Same RD as another table's evpn.rd collides; as its own does not.
        let mut with_evpn = fine.clone();
        with_evpn.routing_tables[0].evpn.rd = Some("65000:2".to_string());
        assert!(with_evpn.validate_with(&with_evpn).is_err());
        let mut same = cfg.clone();
        same.routing_tables[1].evpn = RoutingTableEvpn {
            rd: Some("65000:1".to_string()),
            ..evpn()
        };
        same.validate_with(&same).unwrap();
    }

    #[test]
    fn vpn_postcard_round_trip() {
        let v = vpn();
        let bytes = postcard::to_allocvec(&v).unwrap();
        assert_eq!(postcard::from_bytes::<RoutingTableVpn>(&bytes).unwrap(), v);
    }

    #[test]
    fn redistribute_with_builtin_policy_names_passes() {
        for name in [nos_rpl::ACCEPT_ALL_NAME, nos_rpl::DENY_ALL_NAME] {
            let mut rt = table("rt1", Some("r1"), Some("sri1"));
            rt.redistribute = vec![Redistribute {
                policy: Some(name.to_string()),
                ..redistribute()
            }];
            let cfg = config_with_policy(rt, vec![]);
            cfg.validate_with(&cfg).unwrap();
        }
    }
}

#[cfg(test)]
mod ssh_server_tests {
    use super::*;

    fn s(addr: &str, port: u16) -> SshServer {
        SshServer {
            address: addr.parse().unwrap(),
            port,
        }
    }

    #[test]
    fn ssh_server_validator() {
        assert!(ssh_server_valid(None).is_ok());
        assert!(ssh_server_valid(Some(&s("10.0.0.1", 22))).is_ok());
        assert!(ssh_server_valid(Some(&s("fd00::1", 2222))).is_ok());
        for bad in ["0.0.0.0", "::", "224.0.0.1", "ff02::1"] {
            assert!(ssh_server_valid(Some(&s(bad, 22))).is_err(), "{bad}");
        }
        assert!(ssh_server_valid(Some(&s("10.0.0.1", 0))).is_err());
    }

    #[test]
    fn ssh_server_defaults_to_none_when_absent() {
        let t: RoutingTable = serde_json::from_str(r#"{"name":"rt1"}"#).unwrap();
        assert_eq!(t.ssh_server, None);
    }
}

#[cfg(test)]
mod gnmi_api_tests {
    use super::*;

    #[test]
    fn gnmi_api_validator() {
        let g = |a: &str, port| GnmiApi {
            address: a.parse().unwrap(),
            port,
        };
        assert!(gnmi_api_valid(None).is_ok());
        assert!(gnmi_api_valid(Some(&g("10.0.0.1", 9339))).is_ok());
        for bad in ["0.0.0.0", "::", "224.0.0.1"] {
            assert!(gnmi_api_valid(Some(&g(bad, 9339))).is_err(), "{bad}");
        }
        assert!(gnmi_api_valid(Some(&g("10.0.0.1", 0))).is_err());
        assert_eq!(GnmiApi::default().port, GNMI_API_PORT_DEFAULT);
    }
}
