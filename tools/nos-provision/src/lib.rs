//! One-shot config provisioning tool for manually verifying the nos-bgpd
//! FSM feature end to end across two real containers. Not part of the nos
//! workspace — nos-cli's interactive shell (reedline) can't be driven over
//! a plain pipe, so this speaks nos-configd's IPC protocol directly,
//! reusing nos-proto's own types for wire compatibility.
//!
//! Sets up exactly one "router": one interface (one address) enslaved to
//! one routing table, one BGP instance (asn/router-id) owning that routing
//! table, one peer-group (remote-as + ipv4-unicast), one peer using that
//! peer-group. Opens a transaction, applies every op, commits, and (if
//! `--save` is passed) persists it.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

mod acl;
mod isis;
mod lldp_med;
pub use acl::{any as acl_flags, apply_acl};

use anyhow::{bail, Context};
use clap::Parser;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nos_proto::{
    AddressFamily, AdminOp, BfdProfileOp, BgpAoAlgorithm, BgpAoKey, BgpInstanceOp, BgpPeerGroupOp,
    BgpPeerOp, BroadcastDomainOp, ConfigOp, EsRedundancy, InterfaceOp, LacpRate, LldpDestination,
    LldpMedProfileOp, LldpOp, LogLevel, LoggingOp, NetworkType, OspfAreaOp, OspfAreaType,
    OspfCryptoAlgorithm, OspfCryptoKey, OspfInstanceOp, OspfProfileOp, Ospfv3AreaOp,
    Ospfv3InstanceOp, Ospfv3ProfileOp, PolicyDefinitionOp, PortAggregateMode, PortAggregateOp,
    PortAggregateSubinterfaceOp, RaProfileOp, Redistribute, RedistributeSource, RedistributeTarget,
    RoutingTableEvpn, RoutingTableOp, SourceAddress, StaticRouteOp, StaticRoutingInstanceOp,
    StpPortProfileOp, SubinterfaceOp, SwitchingProfileOp, SyslogFacility, SyslogTransport, UserOp,
    VlanTag,
};

/// Target of `--redistribute-connected`.
#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum ConnectedTarget {
    /// `to bgp`.
    Bgp,
    /// `to ospf`.
    Ospf,
    /// `to ospfv3`.
    Ospfv3,
}

/// Clap-facing mirror of the `spanning-tree mode` values the e2e lab uses.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum StpModeArg {
    Rstp,
    Mstp,
    RapidPvst,
    Disabled,
}

impl From<StpModeArg> for nos_proto::StpMode {
    fn from(mode: StpModeArg) -> Self {
        match mode {
            StpModeArg::Rstp => nos_proto::StpMode::Rstp,
            StpModeArg::Mstp => nos_proto::StpMode::Mstp,
            StpModeArg::RapidPvst => nos_proto::StpMode::RapidPvst,
            StpModeArg::Disabled => nos_proto::StpMode::Disabled,
        }
    }
}

/// Clap-facing mirror of `bmp-station ... monitor`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum BmpMonitorArg {
    PostPolicy,
    PrePolicy,
    Both,
}

impl From<BmpMonitorArg> for nos_proto::BmpMonitor {
    fn from(m: BmpMonitorArg) -> Self {
        match m {
            BmpMonitorArg::PostPolicy => nos_proto::BmpMonitor::PostPolicy,
            BmpMonitorArg::PrePolicy => nos_proto::BmpMonitor::PrePolicy,
            BmpMonitorArg::Both => nos_proto::BmpMonitor::Both,
        }
    }
}

/// Clap-facing mirror of `bmp-station ... monitor-out`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum BmpMonitorOutArg {
    None,
    PrePolicy,
    PostPolicy,
    Both,
}

impl From<BmpMonitorOutArg> for nos_proto::BmpMonitorOut {
    fn from(m: BmpMonitorOutArg) -> Self {
        match m {
            BmpMonitorOutArg::None => nos_proto::BmpMonitorOut::None,
            BmpMonitorOutArg::PrePolicy => nos_proto::BmpMonitorOut::PrePolicy,
            BmpMonitorOutArg::PostPolicy => nos_proto::BmpMonitorOut::PostPolicy,
            BmpMonitorOutArg::Both => nos_proto::BmpMonitorOut::Both,
        }
    }
}

/// Clap-facing mirror of `spanning-tree force-version`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum StpForceVersionArg {
    Stp,
    Rstp,
}

impl From<StpForceVersionArg> for nos_proto::schema::StpForceVersion {
    fn from(v: StpForceVersionArg) -> Self {
        match v {
            StpForceVersionArg::Stp => nos_proto::schema::StpForceVersion::Stp,
            StpForceVersionArg::Rstp => nos_proto::schema::StpForceVersion::Rstp,
        }
    }
}

/// Clap-facing mirror of `nos_proto::PortAggregateMode` — `clap::ValueEnum`
/// can't be derived on a `nos-proto` type directly (that crate stays
/// dependency-free of `clap`, per the star-dependency rule).
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum PortAggregateModeArg {
    Xor,
    Lacp,
}

impl From<PortAggregateModeArg> for PortAggregateMode {
    fn from(mode: PortAggregateModeArg) -> Self {
        match mode {
            PortAggregateModeArg::Xor => PortAggregateMode::Xor,
            PortAggregateModeArg::Lacp => PortAggregateMode::Lacp,
        }
    }
}

/// Clap-facing mirror of `nos_proto::LacpPortAlgorithm`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum LacpPortAlgorithmArg {
    Unspecified,
    #[value(name = "c-vlan")]
    CVlan,
    #[value(name = "s-vlan")]
    SVlan,
}

impl From<LacpPortAlgorithmArg> for nos_proto::LacpPortAlgorithm {
    fn from(a: LacpPortAlgorithmArg) -> Self {
        match a {
            LacpPortAlgorithmArg::Unspecified => Self::Unspecified,
            LacpPortAlgorithmArg::CVlan => Self::CVlan,
            LacpPortAlgorithmArg::SVlan => Self::SVlan,
        }
    }
}

/// A parsed `--lacp-conversation-map`: `(first, last, member)` ranges.
#[derive(Clone, Debug)]
pub struct ConversationMapArg(pub Vec<(u16, u16, String)>);

fn parse_conversation_map(s: &str) -> Result<ConversationMapArg, String> {
    let bad = |e: &str| format!("bad conversation range '{e}' (want FIRST-LAST:MEMBER)");
    let mut out = Vec::new();
    for entry in s.split(',').filter(|e| !e.is_empty()) {
        let (range, member) = entry.split_once(':').ok_or_else(|| bad(entry))?;
        let (first, last) = range.split_once('-').ok_or_else(|| bad(entry))?;
        let first = first.parse().map_err(|_| bad(entry))?;
        let last = last.parse().map_err(|_| bad(entry))?;
        out.push((first, last, member.to_string()));
    }
    Ok(ConversationMapArg(out))
}

/// A parsed `--urpf-interface`: `IF=off|loose|strict` (#1538).
#[derive(Clone, Debug)]
pub struct UrpfArg(pub String, pub nos_proto::Urpf);

fn parse_urpf(s: &str) -> Result<UrpfArg, String> {
    let (name, mode) = s.split_once('=').ok_or("want IF=off|loose|strict")?;
    let mode = match mode {
        "off" => nos_proto::Urpf::Off,
        "loose" => nos_proto::Urpf::Loose,
        "strict" => nos_proto::Urpf::Strict,
        _ => return Err("want IF=off|loose|strict".into()),
    };
    Ok(UrpfArg(name.to_string(), mode))
}

/// A parsed `--port-aggregate-vlan-address`: `TAG=ADDRESS`.
#[derive(Clone, Debug)]
pub struct VlanAddressArg(pub u16, pub IpNet);

fn parse_vlan_address(s: &str) -> Result<VlanAddressArg, String> {
    let (tag, address) = s.split_once('=').ok_or("want TAG=ADDRESS")?;
    Ok(VlanAddressArg(
        tag.parse().map_err(|_| "bad VLAN tag")?,
        address.parse().map_err(|_| "bad address")?,
    ))
}

/// Clap-facing mirror of `nos_proto::EsRedundancy` (`all-active` /
/// `single-active`), for the same reason as `PortAggregateModeArg`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum EsRedundancyArg {
    AllActive,
    SingleActive,
}

impl From<EsRedundancyArg> for EsRedundancy {
    fn from(mode: EsRedundancyArg) -> Self {
        match mode {
            EsRedundancyArg::AllActive => EsRedundancy::AllActive,
            EsRedundancyArg::SingleActive => EsRedundancy::SingleActive,
        }
    }
}

/// Clap-facing mirror of `nos_proto::DfAlgorithm` (`modulo` / `hrw` / `preference` / `lowest-preference`).
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum DfAlgorithmArg {
    Modulo,
    Hrw,
    Preference,
    LowestPreference,
}

impl From<DfAlgorithmArg> for nos_proto::DfAlgorithm {
    fn from(a: DfAlgorithmArg) -> Self {
        match a {
            DfAlgorithmArg::Modulo => nos_proto::DfAlgorithm::Modulo,
            DfAlgorithmArg::Hrw => nos_proto::DfAlgorithm::Hrw,
            DfAlgorithmArg::Preference => nos_proto::DfAlgorithm::Preference,
            DfAlgorithmArg::LowestPreference => nos_proto::DfAlgorithm::LowestPreference,
        }
    }
}

/// Clap-facing mirror of `nos_proto::LacpMode`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum LacpModeArg {
    Active,
    Passive,
}

impl From<LacpModeArg> for nos_proto::LacpMode {
    fn from(mode: LacpModeArg) -> Self {
        match mode {
            LacpModeArg::Active => nos_proto::LacpMode::Active,
            LacpModeArg::Passive => nos_proto::LacpMode::Passive,
        }
    }
}

/// Clap-facing mirror of `nos_proto::LacpRate`, for the same reason as
/// `PortAggregateModeArg`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum LacpRateArg {
    Slow,
    Fast,
}

impl From<LacpRateArg> for LacpRate {
    fn from(rate: LacpRateArg) -> Self {
        match rate {
            LacpRateArg::Slow => LacpRate::Slow,
            LacpRateArg::Fast => LacpRate::Fast,
        }
    }
}

/// Clap-facing mirror of `nos_proto::BgpAoAlgorithm`, for the same reason as
/// `PortAggregateModeArg`.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum BgpAoAlgorithmArg {
    HmacSha1,
    AesCmac,
}

impl From<BgpAoAlgorithmArg> for BgpAoAlgorithm {
    fn from(algorithm: BgpAoAlgorithmArg) -> Self {
        match algorithm {
            BgpAoAlgorithmArg::HmacSha1 => BgpAoAlgorithm::HmacSha1_96,
            BgpAoAlgorithmArg::AesCmac => BgpAoAlgorithm::AesCmac96,
        }
    }
}

/// LACP v2 flags, all requiring `--port-aggregate`.
#[derive(clap::Args)]
pub struct LacpV2Args {
    /// If set (requires `--port-aggregate`), sets the aggregate's LACP version
    /// (`PortAggregateOp::SetLacpVersion`).
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
    pub lacp_version: Option<u8>,

    /// If set (requires `--port-aggregate`), sets the aggregate's LACP port
    /// algorithm (`PortAggregateOp::SetLacpPortAlgorithm`).
    #[arg(long, value_enum)]
    pub lacp_port_algorithm: Option<LacpPortAlgorithmArg>,

    /// If set (requires `--port-aggregate`), replaces the aggregate's explicit
    /// conversation map: `FIRST-LAST:MEMBER,...` (`PortAggregateConversationOp`).
    #[arg(long, value_parser = parse_conversation_map)]
    pub lacp_conversation_map: Option<ConversationMapArg>,

    /// If set (requires `--port-aggregate`), sets the LACP `Link_Number` of the
    /// `--enslave-interface-into-port-aggregate` members, N for the first,
    /// N+1 for the next, and so on, since link numbers are unique per
    /// aggregate (`InterfaceOp::SetLacpLinkNumber`).
    #[arg(long)]
    pub lacp_link_number: Option<u16>,

    /// With `--lacp-link-number`: number the members in reverse order (the last
    /// gets N), so two ends can be given swapped numbering (#894).
    #[arg(long)]
    pub lacp_link_number_descending: bool,
}

#[derive(Parser)]
#[allow(clippy::struct_excessive_bools)] // one CLI flag per independent provisioning toggle
pub struct Args {
    #[arg(long)]
    pub config_socket: Option<PathBuf>,

    #[arg(long, default_value = "eth0")]
    pub interface: String,
    #[arg(long)]
    pub address: IpNet,

    /// Which of `--interface`'s subinterfaces `--address`/`--routing-table`
    /// target — `0` (default) for the untagged/native subinterface,
    /// matching a bare `set interface <name> address ...` in nos-cli.
    /// `1..=4094` targets a real 802.1q VLAN subinterface instead.
    #[arg(long, default_value_t = 0)]
    pub subinterface_tag: u16,

    /// If set, deletes `--interface`'s `--subinterface-tag` subinterface
    /// instead of setting its address/routing-table.
    #[arg(long)]
    pub delete_subinterface: bool,

    /// The interface `--mtu`/`--clear-mtu`/`--switching-profile`/
    /// `--delete-switching-profile` act on, if not `--interface` — so a
    /// phase can change another link without moving the base address.
    #[arg(long)]
    pub link_interface: Option<String>,

    /// If set, sets `--interface`'s own mtu (`InterfaceOp::SetMtu`) — for
    /// verifying `nos-interfaced`'s Linux driver actually applies it to the
    /// real kernel link.
    #[arg(long)]
    pub mtu: Option<u32>,

    /// If set, clears `--interface`'s mtu (`InterfaceOp::ClearMtu`), which
    /// `nos-interfaced` enforces as 1500.
    #[arg(long)]
    pub clear_mtu: bool,

    /// If set, overrides the MTU of `--interface`'s `--subinterface-tag`
    /// sub-link (`SubinterfaceOp::SetMtu`).
    #[arg(long)]
    pub subinterface_mtu: Option<u32>,

    /// Clears that override (`SubinterfaceOp::ClearMtu`).
    #[arg(long)]
    pub clear_subinterface_mtu: bool,

    #[arg(long, default_value = "rt1")]
    pub routing_table: String,

    /// If set, pins `nos-restd` to `--routing-table`, listening on this
    /// address inside its VRF (`RoutingTableOp::SetRestApi`). Mutually
    /// exclusive with `--clear-rest-api`.
    #[arg(long)]
    pub rest_api_address: Option<IpAddr>,

    /// TCP port for `--rest-api-address`.
    #[arg(long, default_value_t = nos_proto::REST_API_PORT_DEFAULT)]
    pub rest_api_port: u16,

    /// If set, unpins `nos-restd` from `--routing-table`
    /// (`RoutingTableOp::ClearRestApi`).
    #[arg(long)]
    pub clear_rest_api: bool,

    /// If set, pins `nos-gnmid` to `--routing-table`, listening on this
    /// address inside its VRF (`RoutingTableOp::SetGnmiApi`). Mutually
    /// exclusive with `--clear-gnmi-api`.
    #[arg(long)]
    pub gnmi_api_address: Option<IpAddr>,

    /// TCP port for `--gnmi-api-address`.
    #[arg(long, default_value_t = nos_proto::GNMI_API_PORT_DEFAULT)]
    pub gnmi_api_port: u16,

    /// If set, unpins `nos-gnmid` from `--routing-table`
    /// (`RoutingTableOp::ClearGnmiApi`).
    #[arg(long)]
    pub clear_gnmi_api: bool,

    /// If set, pins `nos-sshd` to `--routing-table`, listening on this
    /// address inside its VRF (`RoutingTableOp::SetSshServer`). Mutually
    /// exclusive with `--clear-ssh-server`.
    #[arg(long)]
    pub ssh_server_address: Option<IpAddr>,

    /// TCP port for `--ssh-server-address`.
    #[arg(long, default_value_t = nos_proto::SSH_SERVER_PORT_DEFAULT)]
    pub ssh_server_port: u16,

    /// If set, unpins `nos-sshd` from `--routing-table`
    /// (`RoutingTableOp::ClearSshServer`).
    #[arg(long)]
    pub clear_ssh_server: bool,

    #[arg(long, default_value = "r1")]
    pub bgp_instance: String,
    #[arg(long)]
    pub asn: u32,
    #[arg(long)]
    pub router_id: Ipv4Addr,

    #[arg(long, default_value = "pg1")]
    pub peer_group: String,
    #[arg(long)]
    pub remote_as: u32,

    #[arg(long)]
    pub peer: IpAddr,

    /// Adds a static route (`--static-gateway` required) to a
    /// static-routing-instance associated with `--routing-table`. Repeat it
    /// for more than one, all via the same gateway.
    #[arg(long)]
    pub static_route: Vec<IpNet>,
    #[arg(long)]
    pub static_gateway: Option<IpAddr>,
    #[arg(long, default_value = "sri1")]
    pub static_routing_instance: String,
    /// `distance` on every `--static-route`.
    #[arg(long)]
    pub static_distance: Option<u8>,
    /// `tag` on every `--static-route`.
    #[arg(long)]
    pub static_tag: Option<u32>,
    /// `interface` on every `--static-route`.
    #[arg(long)]
    pub static_interface: Option<String>,
    /// Makes every `--static-route` a blackhole (gateway `0.0.0.0`/`::`
    /// per family; `--static-gateway` not needed).
    #[arg(long)]
    pub static_blackhole: bool,
    /// `<subnet>=<gateway>[,<gateway>...]`: extra `next-hops` on a
    /// `--static-route` (repeatable; the route must be in the same run).
    #[arg(long, value_parser = parse_extra_gateway)]
    pub static_extra_gateway: Vec<(IpNet, Vec<IpAddr>)>,
    /// `<gateway>=<interface>`: pins that extra `next-hops` gateway to a link
    /// (repeatable; used with `--static-extra-gateway`).
    #[arg(long, value_parser = parse_extra_interface)]
    pub static_extra_interface: Vec<(IpAddr, String)>,
    /// `<subnet>=<gateway>[,<gateway>...]`: deletes those `next-hops`.
    #[arg(long, value_parser = parse_extra_gateway)]
    pub remove_static_extra_gateway: Vec<(IpNet, Vec<IpAddr>)>,

    /// If set, configures `redistribute from static to bgp` on
    /// `--routing-table` — requires `--static-route` to also be set (so the
    /// table has a `static_routing_instance` to redistribute from).
    #[arg(long)]
    pub redistribute: bool,

    /// Names an RPL policy (or `accept-all`/`deny-all`) to filter
    /// redistributed routes through — the redistribute rule's optional
    /// `policy <name>` clause. Only meaningful with `--redistribute`;
    /// omitted, redistribution stays unfiltered.
    #[arg(long)]
    pub redistribute_policy: Option<String>,

    /// If set, configures `redistribute from static to ospf` on
    /// `--routing-table` — makes this router a real RFC 2328 ASBR. Requires
    /// `--static-route` (so the table has a `static_routing_instance` to
    /// redistribute from) and `--ospf-instance` (so the table has an
    /// `ospf_instance` to redistribute into) to also be set. Not mutually
    /// exclusive with `--redistribute`/`--redistribute-to-ospfv3`: the table
    /// keeps one rule per target.
    #[arg(long)]
    pub redistribute_to_ospf: bool,

    /// `redistribute from static to isis` on `--routing-table` (#1966).
    /// Requires `--static-route` and `--isis-instance`.
    #[arg(long)]
    pub redistribute_to_isis: bool,

    /// Names an RPL policy (or `accept-all`/`deny-all`) to filter routes
    /// redistributed into OSPF through. Only meaningful with
    /// `--redistribute-to-ospf`; omitted, redistribution stays unfiltered.
    #[arg(long)]
    pub redistribute_to_ospf_policy: Option<String>,

    /// External metric of the AS-external-LSAs `--redistribute-to-ospf`
    /// sends (1..=16777215; unset = 20).
    #[arg(long)]
    pub redistribute_metric: Option<u32>,

    /// External metric type, 1 or 2, for `--redistribute-to-ospf` (unset = 1).
    #[arg(long)]
    pub redistribute_metric_type: Option<u8>,

    /// `redistribute from ospf to bgp` on `--routing-table` (replaces
    /// `--redistribute`'s rule: one rule per target). Needs `--bgp-instance`
    /// and an OSPF instance on the table; uses `--redistribute-policy`.
    #[arg(long)]
    pub redistribute_ospf_to_bgp: bool,

    /// `redistribute from bgp to ospf`; replaces `--redistribute-to-ospf`'s
    /// rule and honours its policy/metric flags.
    #[arg(long)]
    pub redistribute_bgp_to_ospf: bool,

    /// `redistribute from bgp to ospfv3`; replaces `--redistribute-to-ospfv3`'s
    /// rule and honours its policy/instance flags.
    #[arg(long)]
    pub redistribute_bgp_to_ospfv3: bool,

    /// `redistribute from connected to <target>` on `--routing-table`; replaces
    /// the static rule of that target (one rule per target). Needs no
    /// `--static-route`; honours the policy/metric flags of the target.
    #[arg(long, value_enum)]
    pub redistribute_connected: Option<ConnectedTarget>,

    /// Route tag (`Redistribute.tag`) of every redistribute rule this
    /// invocation sets, static ones included; unset = the rule default.
    #[arg(long)]
    pub redistribute_tag: Option<u32>,

    /// If set, removes `--routing-table`'s `to ospf` redistribute rule
    /// (`RoutingTableOp::ClearRedistribute`) — for verifying that a
    /// redistributed prefix's AS-external-LSA is actually withdrawn (RFC
    /// 2328 §14.1) rather than left to age out. Mutually exclusive with
    /// `--redistribute-to-ospf`.
    #[arg(long)]
    pub clear_redistribute_to_ospf: bool,

    /// `--redistribute-to-ospf`'s `OSPFv3` twin: `redistribute from static to
    /// ospfv3` on `--routing-table` (an RFC 5340 ASBR; IPv6 statics only).
    /// Requires `--static-route` and `--ospfv3-instance`.
    #[arg(long)]
    pub redistribute_to_ospfv3: bool,

    /// The RPL policy for `--redistribute-to-ospfv3`.
    #[arg(long)]
    pub redistribute_to_ospfv3_policy: Option<String>,

    /// With `--redistribute-to-ospfv3` or `--clear-redistribute-to-ospfv3`:
    /// the one claimed instance the rule feeds (`Redistribute.instance`);
    /// unset means every claimed instance without a rule of its own.
    #[arg(long)]
    pub redistribute_to_ospfv3_instance: Option<String>,

    /// `--clear-redistribute-to-ospf`'s twin: removes the table's redistribute
    /// rule, so the AS-External-LSAs are flushed.
    #[arg(long)]
    pub clear_redistribute_to_ospfv3: bool,

    /// If set, configures an RFC 2385 TCP MD5 password on `--peer-group`
    /// (`BgpPeerGroupOp::SetMd5Auth`) — for verifying session authentication
    /// end to end (matching passwords on both routers establish; a
    /// mismatched one on either side does not).
    #[arg(long)]
    pub md5_password: Option<String>,

    /// If set (with `--ao-key-secret`), upserts an RFC 5925 TCP-AO key on
    /// `--peer-group` by this `SendID` (`BgpPeerGroupOp::SetAoKey`).
    #[arg(long)]
    pub ao_send_id: Option<u8>,
    /// `RecvID` for the key set by `--ao-send-id`; defaults to the same value.
    #[arg(long)]
    pub ao_recv_id: Option<u8>,
    #[arg(long, value_enum, default_value_t = BgpAoAlgorithmArg::HmacSha1)]
    pub ao_algorithm: BgpAoAlgorithmArg,
    /// Secret for the key set by `--ao-send-id`.
    #[arg(long)]
    pub ao_key_secret: Option<String>,
    /// Marks the key set by `--ao-send-id` as the current key.
    #[arg(long)]
    pub ao_current: bool,
    /// Marks the key set by `--ao-send-id` as the rnext key.
    #[arg(long)]
    pub ao_rnext: bool,
    /// Sets `exclude_options` on the key set by `--ao-send-id`
    /// (`TCP_AO_KEYF_EXCLUDE_OPT`, RFC 5925 §5.2) — both peers must agree.
    #[arg(long)]
    pub ao_exclude_options: bool,
    /// Promotes an already-configured TCP-AO key to current, without
    /// resending its secret (`BgpPeerGroupOp::SetAoCurrentKey`) — for
    /// exercising RFC 5925 §7.5 rollover.
    #[arg(long)]
    pub ao_promote_current: Option<u8>,
    /// Removes a configured TCP-AO key by `SendID`
    /// (`BgpPeerGroupOp::RemoveAoKey`).
    #[arg(long)]
    pub ao_remove_key: Option<u8>,

    /// If set, marks `--peer-group` as an RFC 4456 route-reflector client
    /// (requires `--remote-as` to equal `--asn`, i.e. an iBGP peer-group).
    /// Calling this tool again with the same `--peer-group` but a different
    /// `--peer` adds a second client to the same peer-group, since
    /// `BgpPeerOp::Set` upserts by remote-address.
    #[arg(long)]
    pub route_reflector_client: bool,

    /// If set, marks `--peer-group` as an RFC 7947 route-server client
    /// (requires `--remote-as` to differ from `--asn`, i.e. an eBGP
    /// peer-group). Mutually exclusive with `--route-reflector-client`.
    #[arg(long)]
    pub route_server_client: bool,

    /// If set, turns the RFC 4271 §6.3 first-AS check off on `--peer-group`
    /// (`BgpPeerGroupOp::SetEnforceFirstAs`).
    #[arg(long)]
    pub no_enforce_first_as: bool,

    /// If set, `--peer-group` exchanges RFC 8097 RPKI validation states
    /// (requires an iBGP peer-group).
    #[arg(long)]
    pub announce_rpki_state: bool,

    /// If set, ASPA invalid routes of `--peer-group` are held but not used
    /// (requires a role): `BgpPeerGroupOp::SetAspaRejectInvalid`.
    #[arg(long)]
    pub aspa_reject_invalid: bool,

    /// If set, `--peer-group` drains traffic before maintenance (RFC 8326):
    /// `BgpPeerGroupOp::SetGracefulShutdown`.
    #[arg(long)]
    pub graceful_shutdown: bool,

    /// If set, `--peer-group` ignores a received 65535:0
    /// (`BgpPeerGroupOp::SetGracefulShutdownReceiveDisabled`).
    #[arg(long)]
    pub no_graceful_shutdown_receive: bool,

    /// If set, `--peer-group` keeps its received routes so import-policy
    /// changes apply without a reset (`BgpPeerGroupOp::SetSoftReconfigurationInbound`).
    #[arg(long)]
    pub soft_reconfiguration_inbound: bool,

    /// If set, adds `address-family l2vpn-evpn` (RFC 7432, AFI 25 / SAFI 70)
    /// to `--peer-group`, alongside the default IPv4 unicast.
    #[arg(long)]
    pub evpn: bool,

    /// If set, adds `address-family ipv4-flowspec` and `ipv6-flowspec`
    /// (RFC 8955/8956, SAFI 133) to `--peer-group`.
    #[arg(long)]
    pub flowspec: bool,

    /// If set, adds `address-family vpnv4` and `vpnv6` (RFC 4364/4659,
    /// SAFI 128) to `--peer-group`.
    #[arg(long)]
    pub vpn: bool,

    /// If set, adds `address-family ipv4-labeled-unicast` and
    /// `ipv6-labeled-unicast` (RFC 8277, SAFI 4) to `--peer-group` (#1819).
    #[arg(long)]
    pub labeled_unicast: bool,

    /// If set, adds `address-family link-state` (BGP-LS, RFC 9552) to
    /// `--peer-group` (#2061).
    #[arg(long)]
    pub link_state: bool,

    /// Sets `vpn-next-hop-self` on `--peer-group` (RFC 4364 section 10 b).
    #[arg(long)]
    pub vpn_next_hop_self: bool,

    /// Sets `site-of-origin` (`asn:nn` or `a.b.c.d:nn`) on `--peer-group`.
    #[arg(long)]
    pub site_of_origin: Option<String>,

    /// Sets `link-state-receive` on `--peer-group`.
    #[arg(long)]
    pub link_state_receive: bool,

    /// A `link-state-source` of `--bgp-instance`, repeatable:
    /// `<name>:<isis|ospf|ospfv3>:<igp instance>:<identifier>`.
    #[arg(long)]
    pub link_state_source: Vec<String>,

    /// Removes a `link-state-source` of `--bgp-instance` by name, repeatable.
    #[arg(long)]
    pub remove_link_state_source: Vec<String>,

    /// If set, adds `address-family vpnv4-flowspec` and `vpnv6-flowspec`
    /// (RFC 8955 section 8, SAFI 134) to `--peer-group`; needs `--vpn`.
    #[arg(long)]
    pub vpn_flowspec: bool,

    /// If set, adds `address-family rt-constraint` (RFC 4684, SAFI 132) to
    /// `--peer-group`; needs `--vpn` or `--evpn`.
    #[arg(long)]
    pub rtc: bool,

    /// If set, overrides `--peer-group`'s connect-retry time in seconds
    /// (`BgpPeerGroupOp::SetConnectRetryTime`). The default is RFC 4271's
    /// 120s, which leaves both sides Idle that long after a collision.
    #[arg(long)]
    pub connect_retry_time: Option<u16>,

    /// If set, sets `--peer-group`'s `MinRouteAdvertisementInterval` in seconds
    /// (`BgpPeerGroupOp::SetMrai`).
    #[arg(long)]
    pub mrai: Option<u16>,

    /// If set, sets `--peer-group`'s RFC 7313 route refresh stale time in
    /// seconds (`BgpPeerGroupOp::SetRouteRefreshStaleTime`).
    #[arg(long)]
    pub route_refresh_stale_time: Option<u16>,

    /// If set, sets `--peer-group`'s RFC 9687 send hold time in seconds
    /// (`BgpPeerGroupOp::SetSendHoldTime`); must exceed the hold time.
    #[arg(long)]
    pub send_hold_time: Option<u16>,

    /// Clears `--peer-group`'s send hold time back to the RFC 9687 default.
    #[arg(long, conflicts_with = "send_hold_time")]
    pub no_send_hold_time: bool,

    /// If any is set, enables `--peer-group`'s RFC 2439 flap damping
    /// (`BgpPeerGroupOp::SetDamping`); the ones left out keep RFC 7196's defaults.
    #[arg(long)]
    pub damping_half_life: Option<u32>,
    #[arg(long)]
    pub damping_reuse: Option<u32>,
    #[arg(long)]
    pub damping_suppress: Option<u32>,
    #[arg(long)]
    pub damping_max_suppress: Option<u32>,

    /// If set, enables `--peer-group`'s RFC 7999 blackhole handling
    /// (`BgpPeerGroupOp::SetBlackhole`) with this prefix-list; with
    /// `--blackhole-prefix` the list is (re)created covering host routes
    /// (`/32`) inside that prefix.
    #[arg(long)]
    pub blackhole_prefix_list: Option<String>,
    #[arg(long, requires = "blackhole_prefix_list")]
    pub blackhole_prefix: Option<nos_proto::IpNet>,

    /// Disables `--peer-group`'s blackhole handling (`BgpPeerGroupOp::ClearBlackhole`).
    #[arg(long)]
    pub clear_blackhole: bool,

    /// Disables `--peer-group`'s flap damping (`BgpPeerGroupOp::ClearDamping`).
    #[arg(long)]
    pub clear_damping: bool,

    /// If set, sets `--peer-group`'s vendor local-as
    /// (`BgpPeerGroupOp::SetLocalAs`), with the two flags below.
    #[arg(long)]
    pub local_as: Option<u32>,
    #[arg(long)]
    pub local_as_no_prepend: bool,
    #[arg(long)]
    pub local_as_replace_as: bool,

    /// `remote-as internal|external` on `--peer-group` (#1741; pass
    /// `--remote-as 0`, `BgpPeerGroupOp::SetRemoteAsKind`).
    #[arg(long, value_parser = parse_remote_as_kind)]
    pub remote_as_kind: Option<nos_proto::RemoteAsKind>,

    /// `allowas-in <1..=10>` on `--peer-group` (#1740).
    #[arg(long)]
    pub allowas_in: Option<u8>,
    /// `as-override` on `--peer-group` (#1740).
    #[arg(long)]
    pub as_override: bool,
    /// `remove-private-as` on `--peer-group` (#1740), with the two flags below.
    #[arg(long)]
    pub remove_private_as: bool,
    #[arg(long)]
    pub remove_private_as_all: bool,
    #[arg(long)]
    pub remove_private_as_replace_as: bool,
    /// `default-originate ipv4` on `--peer-group` (#1740).
    #[arg(long)]
    pub default_originate_ipv4: bool,
    /// `default-originate ipv6` on `--peer-group` (#1740).
    #[arg(long)]
    pub default_originate_ipv6: bool,
    /// The policy both `--default-originate-*` flags wait on.
    #[arg(long)]
    pub default_originate_policy: Option<String>,

    /// Adds a dynamic-neighbour range using `--listen-range-peer-group` (#1741).
    #[arg(long)]
    pub listen_range: Option<ipnet::IpNet>,
    #[arg(long)]
    pub listen_range_peer_group: Option<String>,
    /// Removes a dynamic-neighbour range (#1741).
    #[arg(long)]
    pub remove_listen_range: Option<ipnet::IpNet>,
    /// `listen-limit` of `--bgp-instance` (#1741); set with `--listen-idle`.
    #[arg(long)]
    pub listen_limit: Option<u32>,
    /// `listen-idle`, seconds (#1741).
    #[arg(long)]
    pub listen_idle: Option<u32>,
    /// Deletes this static peer of `--bgp-instance` (applied after `--peer`).
    #[arg(long)]
    pub remove_peer: Option<IpAddr>,
    /// Adds an unnumbered peer on this interface in `--peer-group` (#1742).
    #[arg(long)]
    pub interface_peer: Option<String>,
    /// Removes the unnumbered peer on this interface (#1742).
    #[arg(long)]
    pub remove_interface_peer: Option<String>,

    /// If set, sets `--peer-group`'s RFC 7911 ADD-PATH (`receive`, `send`
    /// or `both`; `BgpPeerGroupOp::SetAddPath`).
    #[arg(long, value_parser = parse_add_path)]
    pub add_path: Option<nos_proto::BgpAddPath>,

    /// If set, sets `--peer-group`'s RFC 7911 `add_path_send_count`
    /// (`BgpPeerGroupOp::SetAddPathSendCount`).
    #[arg(long)]
    pub add_path_send_count: Option<u8>,

    /// If set, sets `--peer-group`'s RFC 9234 role (`provider`, `route-server`,
    /// `route-server-client`, `customer` or `peer`; `BgpPeerGroupOp::SetRole`).
    #[arg(long, value_parser = parse_role)]
    pub role: Option<nos_proto::BgpRole>,

    /// RFC 9234 strict mode on `--peer-group` (`BgpPeerGroupOp::SetStrictMode`).
    #[arg(long)]
    pub strict_mode: bool,

    /// One `<family>=<limit>` per repetition (`ipv4`, `ipv6`, `l2vpn-evpn`):
    /// sets `--peer-group`'s RFC 4486 maximum-prefix for that family
    /// (`BgpPeerGroupOp::SetMaximumPrefix`), with the two flags below.
    #[arg(long = "maximum-prefix", value_parser = parse_maximum_prefix)]
    pub maximum_prefix: Vec<(AddressFamily, u32)>,
    /// Applied to every `--maximum-prefix` given: log only, never close.
    #[arg(long)]
    pub maximum_prefix_warning_only: bool,
    /// Applied to every `--maximum-prefix` given: retry after this many
    /// seconds (0, the default, stays down until cleared).
    #[arg(long, default_value_t = 0)]
    pub maximum_prefix_restart_interval: u16,
    /// Removes that family's maximum-prefix (`ClearMaximumPrefix`).
    #[arg(long = "clear-maximum-prefix", value_parser = parse_family)]
    pub clear_maximum_prefix: Vec<AddressFamily>,

    /// If set, sets `--peer-group`'s RFC 5082 `max-hops`
    /// (`BgpPeerGroupOp::SetMaxHops`).
    #[arg(long)]
    pub max_hops: Option<u8>,

    /// If set, administratively shuts `--peer-group` with this RFC 9003
    /// shutdown message (`BgpPeerGroupOp::SetShutdown`); an empty string
    /// shuts it without a message.
    #[arg(long)]
    pub shutdown_peer_group: Option<String>,

    /// If set, administratively shuts `--peer` alone, with this message
    /// (`BgpPeerOp::SetShutdown`); an empty string means no message.
    #[arg(long)]
    pub shutdown_peer: Option<String>,

    /// If set, clears `--peer-group`'s shutdown (`BgpPeerGroupOp::ClearShutdown`).
    #[arg(long)]
    pub unshutdown_peer_group: bool,

    /// If set, clears `--peer`'s own shutdown (`BgpPeerOp::ClearShutdown`).
    #[arg(long)]
    pub unshutdown_peer: bool,

    /// If set, configures `--bgp-instance`'s RFC 4456 cluster-id
    /// (`BgpInstanceOp::SetClusterId`) — only meaningful alongside
    /// `--route-reflector-client`.
    #[arg(long)]
    pub cluster_id: Option<Ipv4Addr>,

    /// BGP multipath: how many equal paths' next hops `--bgp-instance`
    /// installs (`BgpInstanceOp::SetMaximumPaths`).
    #[arg(long)]
    pub maximum_paths: Option<u8>,

    /// RFC 4724 graceful restart (on by default): turn it off on
    /// `--bgp-instance`. Any `--*graceful-restart`/`--gr-*` flag replaces
    /// the whole setting (`BgpInstanceOp::SetGracefulRestart`) with what the
    /// flags given say; with none, it's left alone.
    #[arg(long)]
    pub no_graceful_restart: bool,

    /// Graceful restart restart time, seconds (see `--no-graceful-restart`).
    #[arg(long)]
    pub gr_restart_time: Option<u16>,

    /// Graceful restart stale time, seconds (see `--no-graceful-restart`).
    #[arg(long)]
    pub gr_stale_time: Option<u16>,

    /// Graceful restart selection deferral time, seconds (see
    /// `--no-graceful-restart`).
    #[arg(long)]
    pub gr_selection_deferral_time: Option<u16>,

    /// RFC 9494 long-lived graceful restart: the Long-lived Stale Time,
    /// seconds (see `--no-graceful-restart`).
    #[arg(long)]
    pub gr_long_lived_stale_time: Option<u32>,

    /// RFC 9494 section 4.6 partial deployment (needs
    /// `--gr-long-lived-stale-time`; see `--no-graceful-restart`).
    #[arg(long)]
    pub llgr_partial_deployment: bool,

    /// Puts graceful restart back to its default: on, default timers.
    #[arg(long)]
    pub clear_graceful_restart: bool,

    /// RFC 5065: makes `--bgp-instance` a confederation member, with this
    /// identifier (`BgpInstanceOp::SetConfederationIdentifier`).
    #[arg(long)]
    pub confederation_id: Option<u32>,

    /// Another member AS of the confederation, repeatable
    /// (`BgpInstanceOp::AddConfederationPeer`).
    #[arg(long)]
    pub confederation_peer: Vec<u32>,

    /// An RFC 8210 RPKI cache for `--bgp-instance`, `<addr>:<port>`,
    /// repeatable; its preference is its position (`BgpInstanceOp::SetRpkiCache`).
    #[arg(long)]
    pub rpki_cache: Vec<std::net::SocketAddr>,

    /// An RFC 7854 BMP station for `--bgp-instance`, `<addr>:<port>`,
    /// repeatable, named `bmp-1`, `bmp-2`... (`BgpInstanceOp::SetBmpStation`).
    #[arg(long)]
    pub bmp_station: Vec<std::net::SocketAddr>,

    /// The policy view every `--bmp-station` monitors (default `both`).
    #[arg(long, value_enum)]
    pub bmp_monitor: Option<BmpMonitorArg>,

    /// The Adj-RIB-Out views (RFC 8671) every `--bmp-station` monitors
    /// (default `none`).
    #[arg(long, value_enum)]
    pub bmp_monitor_out: Option<BmpMonitorOutArg>,

    /// Also monitor the Loc-RIB (RFC 9069) on every `--bmp-station`.
    #[arg(long)]
    pub bmp_monitor_loc_rib: bool,

    /// Prefix ORF receive (RFC 5291) on `--peer-group`: accept the peers' filter.
    #[arg(long)]
    pub orf_receive: bool,

    /// Prefix ORF send (RFC 5291) on `--peer-group`: the prefix-list sent to
    /// the peers as their outbound route filter.
    #[arg(long)]
    pub orf_send: Option<String>,

    /// Adds an exact entry for this prefix to the `--orf-send` prefix-list
    /// (created when missing); repeatable.
    #[arg(long, requires = "orf_send")]
    pub orf_send_prefix: Vec<nos_proto::IpNet>,

    /// Removes the exact entry for this prefix from the `--orf-send` list.
    #[arg(long, requires = "orf_send")]
    pub orf_send_remove_prefix: Vec<nos_proto::IpNet>,

    /// Seconds between Statistics Reports on every `--bmp-station`.
    #[arg(long)]
    pub bmp_statistics_interval: Option<u32>,

    /// TCP-MD5 password for every `--rpki-cache` session (RFC 8210 §9).
    #[arg(long)]
    pub rpki_cache_md5_password: Option<String>,

    /// A PEM CA certificate file (read here, sent as text): every
    /// `--rpki-cache` session runs over TLS, and the cache's certificate must
    /// chain to it.
    #[arg(long, conflicts_with = "rpki_cache_md5_password")]
    pub rpki_cache_tls_anchor_file: Option<PathBuf>,

    /// The DNS name the TLS cache's certificate must carry.
    #[arg(long, requires = "rpki_cache_tls_anchor_file")]
    pub rpki_cache_tls_server_name: Option<String>,

    /// An RFC 4271 §9.2.2.2 aggregate on `--bgp-instance`, repeatable
    /// (`BgpInstanceOp::SetAggregate`, with the two flags below).
    #[arg(long)]
    pub aggregate_address: Vec<IpNet>,
    #[arg(long)]
    pub aggregate_as_set: bool,
    #[arg(long)]
    pub aggregate_summary_only: bool,
    /// Removes an aggregate, repeatable (`BgpInstanceOp::RemoveAggregate`).
    #[arg(long)]
    pub remove_aggregate_address: Vec<IpNet>,

    /// Removes a static route from `--static-routing-instance`, repeatable
    /// (`StaticRouteOp::Delete`).
    #[arg(long)]
    pub remove_static_route: Vec<IpNet>,

    /// Runs BFD on every `--static-route` (single-hop, `bfd-profile fast`
    /// with `--bfd-interval-ms` intervals, multiplier 3): the routes stay
    /// out of the RIB until the session to `--static-gateway` is Up.
    #[arg(long)]
    pub bfd_static: bool,
    #[arg(long, default_value_t = 100)]
    pub bfd_interval_ms: u32,
    /// RFC 9468: `bfd-unsolicited fast` (same profile, `--bfd-interval-ms`
    /// intervals) on the subinterface `--interface`/`--subinterface-tag`.
    #[arg(long)]
    pub bfd_unsolicited: bool,
    /// Removes that subinterface's `bfd-unsolicited` again (the profile stays).
    #[arg(long)]
    pub no_bfd_unsolicited: bool,
    /// Sets `bfd fast` (same profile, `--bfd-interval-ms` intervals) on
    /// `--peer-group` of `--bgp-instance`.
    #[arg(long)]
    pub bfd_bgp: bool,
    /// Removes the peer-group's `bfd` again (the profile stays).
    #[arg(long)]
    pub no_bfd_bgp: bool,
    /// Sets `bfd fast` (same profile) on `--ospf-profile` of `--ospf-area`.
    #[arg(long)]
    pub ospf_bfd: bool,
    /// Removes that profile's `bfd` again.
    #[arg(long)]
    pub no_ospf_bfd: bool,
    /// `--ospf-bfd` for `--ospfv3-profile` of `--ospfv3-area`.
    #[arg(long)]
    pub ospfv3_bfd: bool,
    #[arg(long)]
    pub no_ospfv3_bfd: bool,
    /// Authentication on `bfd-profile fast`, `<method>:<key-id>:<secret>`
    /// (method: simple-password, keyed-md5, meticulous-md5, keyed-sha1,
    /// meticulous-sha1).
    #[arg(long, value_parser = parse_bfd_auth)]
    pub bfd_auth: Option<nos_proto::schema::BfdAuth>,
    /// Removes the profile's authentication again.
    #[arg(long)]
    pub no_bfd_auth: bool,
    /// `echo-mode` of `bfd-profile fast` (`affiliated`, `unaffiliated` or `disabled`); needs
    /// one of the `--bfd-*`/`--*-bfd` flags that create the profile.
    #[arg(long, value_parser = parse_echo_mode)]
    pub bfd_echo_mode: Option<nos_proto::schema::EchoMode>,
    /// Sets `demand` on `bfd-profile fast` (RFC 5880 §6.6); needs one of the flags that create it.
    #[arg(long)]
    pub bfd_demand: bool,
    /// Sets `demand` back to false.
    #[arg(long)]
    pub no_bfd_demand: bool,
    /// `echo-interval` of `bfd-profile fast`, milliseconds.
    #[arg(long)]
    pub bfd_echo_interval: Option<u32>,
    /// `padded-pdu-size` of `bfd-profile fast` (RFC 9764), bytes.
    #[arg(long)]
    pub bfd_padded_pdu_size: Option<u16>,
    /// S-BFD (#294): profile `sb` (mode sbfd, `--bfd-interval-ms` intervals)
    /// guards these `--static-route`s; one per repetition.
    #[arg(long)]
    pub sbfd_static_route: Vec<IpNet>,
    /// `sbfd-remote-discriminator` of profile `sb`, an IPv4 address.
    #[arg(long)]
    pub sbfd_remote_discriminator: Option<std::net::Ipv4Addr>,
    /// The S-BFD reflector's discriminators, one per repetition (replaces
    /// the list).
    #[arg(long)]
    pub sbfd_reflector: Vec<std::net::Ipv4Addr>,
    /// Removes every S-BFD reflector discriminator.
    #[arg(long)]
    pub no_sbfd_reflector: bool,
    /// The S-BFD reflector's authentication key (#1534), `<method>:<key-id>:<secret>`
    /// as `--bfd-auth`; replaces the list.
    #[arg(long, value_parser = parse_bfd_auth)]
    pub sbfd_reflector_auth: Option<nos_proto::schema::BfdAuth>,
    /// Authentication on the S-BFD initiator profile `sb` (#1534), `<method>:<key-id>:<secret>`
    /// as `--bfd-auth` (which would also cover `fast`, the classical sessions).
    #[arg(long, value_parser = parse_bfd_auth)]
    pub sbfd_auth: Option<nos_proto::schema::BfdAuth>,
    /// Removes the `sb` profile's authentication.
    #[arg(long)]
    pub no_sbfd_auth: bool,
    /// Removes the S-BFD reflector's authentication keys.
    #[arg(long)]
    pub no_sbfd_reflector_auth: bool,

    #[arg(long)]
    pub save: bool,

    /// If set (with `--policy-source-file`), creates/updates a
    /// `PolicyDefinition` named `<policy-name>` from that file's content —
    /// for verifying RPL import/export/redistribute policy end to end.
    /// Independent of `--import-policy`/`--export-policy`/
    /// `--redistribute-policy`, which point a peer-group or redistribute
    /// rule *at* a policy by name; this just defines one.
    #[arg(long)]
    pub policy_name: Option<String>,
    #[arg(long)]
    pub policy_source_file: Option<PathBuf>,

    /// Overrides `--peer-group`'s import policy (defaults to `accept-all` —
    /// see root CLAUDE.md's "Default-deny rollout impact": every peer-group
    /// this tool provisions needs an explicit policy in each direction, or
    /// the two-router scenarios below would establish sessions but exchange
    /// zero routes).
    #[arg(long, default_value = "accept-all")]
    pub import_policy: String,
    #[arg(long, default_value = "accept-all")]
    pub export_policy: String,
    /// If set, points `--peer-group`'s EVPN import policy at this policy
    /// (define it with `--policy-name`); unset leaves it as is (accept all).
    #[arg(long)]
    pub evpn_import_policy: Option<String>,
    /// If set, points `--peer-group`'s EVPN export policy at this policy
    /// (#2057); unset leaves it as is (local and iBGP-reflected routes only).
    #[arg(long)]
    pub evpn_export_policy: Option<String>,
    /// If set, points `--peer-group`'s Flowspec import policy at this policy;
    /// unset leaves it as is (accept all).
    #[arg(long)]
    pub flowspec_import_policy: Option<String>,
    /// If set, points `--peer-group`'s Flowspec export policy at this policy;
    /// unset leaves it as is (advertise all).
    #[arg(long)]
    pub flowspec_export_policy: Option<String>,

    /// If set, ensures a loopback interface for `--routing-table` (named
    /// `loopback-<routing-table>`, per `nos_proto::LOOPBACK_PREFIX` — the
    /// naming convention alone marks it as a loopback, no separate flag)
    /// and adds this address to it. Mutually exclusive with
    /// `--delete-loopback`.
    #[arg(long)]
    pub loopback_address: Option<IpNet>,

    /// If set, deletes `--routing-table`'s loopback interface
    /// (`loopback-<routing-table>`) instead of creating/updating one.
    /// Mutually exclusive with `--loopback-address`.
    #[arg(long)]
    pub delete_loopback: bool,

    /// If set, removes this address from `--routing-table`'s loopback
    /// interface before applying `--loopback-address` (if also set) —
    /// `InterfaceOp::AddAddress` only ever adds, and `crate::reconcile`'s
    /// `resolve_loopback_prefix` reads `addresses[0]`, so reassigning a
    /// loopback from one address to another (e.g. the `abr` scenario
    /// repurposing the `ospf-spf` scenario's own loopback into a second
    /// area) needs the old one actually removed, not just superseded.
    #[arg(long)]
    pub loopback_remove_address: Option<IpNet>,

    /// If set, attaches this OSPF profile name to `--routing-table`'s
    /// loopback interface (`InterfaceOp::SetOspfProfile`) — for verifying
    /// `nos-ospfd` originates a real stub-network Router-LSA link for it
    /// (see `docs/internals/ospf.md`'s "SPF and route installation"). Mutually exclusive with
    /// `--clear-ospf-loopback-profile`.
    #[arg(long)]
    pub ospf_loopback_profile: Option<String>,

    /// If set, clears the loopback interface's OSPF profile attachment
    /// instead of setting one. Mutually exclusive with
    /// `--ospf-loopback-profile`.
    #[arg(long)]
    pub clear_ospf_loopback_profile: bool,

    /// Which broadcast domain `--broadcast-domain-svi-address`/
    /// `--delete-broadcast-domain-svi` target.
    #[arg(long, default_value = "bd-svi")]
    pub broadcast_domain: String,

    /// If set, ensures `--broadcast-domain` and adds this address to it,
    /// associating it with `--routing-table` (its VRF) — making the
    /// domain's own bridge device an SVI (switch virtual interface).
    /// Mutually exclusive with `--delete-broadcast-domain-svi`.
    #[arg(long)]
    pub broadcast_domain_svi_address: Option<IpNet>,

    /// Puts `--broadcast-domain-svi-address`'s SVI in this routing table
    /// instead of `--routing-table` (an EVPN IP-VRF from `--l3vni-table`,
    /// for symmetric IRB).
    #[arg(long)]
    pub broadcast_domain_svi_table: Option<String>,

    /// If set, deletes `--broadcast-domain` outright instead of
    /// creating/updating its SVI. Mutually exclusive with
    /// `--broadcast-domain-svi-address`.
    #[arg(long)]
    pub delete_broadcast_domain_svi: bool,

    /// EVPN on `--broadcast-domain` (ensured if missing): its VNI. The rest
    /// of the `--evpn-*` flags require it; see `BroadcastDomain::vni`.
    #[arg(long)]
    pub evpn_vni: Option<u32>,

    /// EVPN Route Distinguisher of `--broadcast-domain` (`asn:nn`).
    #[arg(long)]
    pub evpn_rd: Option<String>,

    /// Route Target added to `--broadcast-domain`'s import list (repeatable).
    #[arg(long)]
    pub evpn_rt_import: Vec<String>,

    /// Route Target added to `--broadcast-domain`'s export list (repeatable).
    #[arg(long)]
    pub evpn_rt_export: Vec<String>,

    /// `vtep-source interface <name>` on `--broadcast-domain`. Mutually
    /// exclusive with `--evpn-vtep-source-loopback`.
    #[arg(long)]
    pub evpn_vtep_source_interface: Option<String>,

    /// Label of the address to use, paired with either vtep-source flag.
    #[arg(long)]
    pub evpn_vtep_source_label: Option<String>,

    /// `vtep-source loopback` on `--broadcast-domain`.
    #[arg(long)]
    pub evpn_vtep_source_loopback: bool,

    /// `redistribute from mac to bgp <instance>` on `--broadcast-domain`.
    #[arg(long)]
    pub evpn_redistribute_bgp: Option<String>,

    /// `redistribute from arp to bgp <instance>` on `--broadcast-domain`
    /// (must be the same instance as `--evpn-redistribute-bgp`).
    #[arg(long)]
    pub evpn_redistribute_arp_bgp: Option<String>,

    /// `redistribute from connected to bgp <instance>` on `--broadcast-domain`
    /// (must be the same instance as `--evpn-redistribute-bgp`).
    #[arg(long)]
    pub evpn_redistribute_connected_bgp: Option<String>,

    /// `neigh-suppress` (ARP/ND suppression) on `--broadcast-domain`: `true`
    /// sets it, `false` clears it.
    #[arg(long)]
    pub evpn_neigh_suppress: Option<bool>,

    /// `igmp-snooping` on `--broadcast-domain`.
    #[arg(long)]
    pub igmp_snooping: Option<bool>,

    /// `mld-snooping` on `--broadcast-domain`.
    #[arg(long)]
    pub mld_snooping: Option<bool>,

    /// `multicast-querier` on `--broadcast-domain`.
    #[arg(long)]
    pub multicast_querier: Option<bool>,

    /// `igmp-version` on `--broadcast-domain`; `0` clears it.
    #[arg(long)]
    pub igmp_version: Option<u8>,

    /// `mld-version` on `--broadcast-domain`; `0` clears it.
    #[arg(long)]
    pub mld_version: Option<u8>,

    /// `leave-sync-delta` on `--broadcast-domain`; `0` clears it (default 1).
    #[arg(long)]
    pub leave_sync_delta: Option<u32>,

    /// `max-remote-macs` on `--broadcast-domain`: the ceiling, `0` clears it.
    #[arg(long)]
    pub evpn_max_remote_macs: Option<u32>,

    /// EVPN IP-VRF: the routing table (ensured) `--l3vni*` apply to, with
    /// `--bgp-instance` as its underlay instance.
    #[arg(long, default_value = "tenant")]
    pub l3vni_table: String,

    /// The L3 VNI of `--l3vni-table` (`RoutingTableOp::SetEvpn`); requires
    /// `--l3vni-rd`, `--l3vni-rt` and `--l3vni-vtep-source-interface`.
    #[arg(long)]
    pub l3vni: Option<u32>,

    #[arg(long)]
    pub l3vni_rd: Option<String>,

    /// Route Target both imported and exported by `--l3vni-table`.
    #[arg(long)]
    pub l3vni_rt: Option<String>,

    #[arg(long)]
    pub l3vni_vtep_source_interface: Option<String>,

    /// Puts this interface's untagged subinterface, with `--l3vni-address`,
    /// in `--l3vni-table` (the tenant's attached subnet).
    #[arg(long)]
    pub l3vni_interface: Option<String>,

    #[arg(long)]
    pub l3vni_address: Option<IpNet>,

    /// Clears `--l3vni-table`'s EVPN config (`RoutingTableOp::ClearEvpn`).
    #[arg(long)]
    pub l3vni_clear: bool,

    /// Administrative distance of `static` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-static")]
    pub distance_static: Option<u8>,

    /// Administrative distance of `ebgp` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-ebgp")]
    pub distance_ebgp: Option<u8>,

    /// Administrative distance of `ibgp` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-ibgp")]
    pub distance_ibgp: Option<u8>,

    /// Administrative distance of `ospf-intra` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-ospf-intra")]
    pub distance_ospf_intra: Option<u8>,

    /// Administrative distance of `ospf-inter` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-ospf-inter")]
    pub distance_ospf_inter: Option<u8>,

    /// Administrative distance of `ospf-external` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-ospf-external")]
    pub distance_ospf_external: Option<u8>,

    /// Administrative distance of `evpn` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-evpn")]
    pub distance_evpn: Option<u8>,

    /// Administrative distance of `vpn` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-vpn")]
    pub distance_vpn: Option<u8>,

    /// Administrative distance of `isis` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-isis")]
    pub distance_isis: Option<u8>,

    /// Administrative distance of `dhcp` routes in `--routing-table`
    /// (`RoutingTableOp::SetDistance`).
    #[arg(long = "distance-dhcp")]
    pub distance_dhcp: Option<u8>,

    /// L3VPN: the routing table (ensured) `--vpn-*` apply to.
    #[arg(long, default_value = "vrf-red")]
    pub vpn_table: String,

    /// Route Distinguisher of `--vpn-table` (`RoutingTableOp::SetVpn`); also
    /// needs `--vpn-rt-export`.
    #[arg(long)]
    pub vpn_rd: Option<String>,

    /// Import Route Target of `--vpn-table` (repeatable).
    #[arg(long)]
    pub vpn_rt_import: Vec<String>,

    /// Export Route Target of `--vpn-table` (repeatable).
    #[arg(long)]
    pub vpn_rt_export: Vec<String>,

    /// Underlay instance of `--vpn-table`; defaults to `--bgp-instance`.
    #[arg(long)]
    pub vpn_bgp_instance: Option<String>,

    /// Static MPLS label of `--vpn-table`.
    #[arg(long)]
    pub vpn_label: Option<u32>,

    /// Site of Origin of `--vpn-table` (`asn:nn`).
    #[arg(long)]
    pub vpn_site_of_origin: Option<String>,

    /// Clears `--vpn-table`'s VPN config (`RoutingTableOp::ClearVpn`).
    #[arg(long)]
    pub vpn_clear: bool,

    /// `SRv6` (#1862): a locator of `--routing-table` with this name; also
    /// needs `--srv6-prefix`.
    #[arg(long)]
    pub srv6_locator: Option<String>,

    /// The locator prefix (block + node bits).
    #[arg(long)]
    pub srv6_prefix: Option<ipnet::Ipv6Net>,

    /// Locator block length (default 32).
    #[arg(long, default_value_t = 32)]
    pub srv6_block_len: u8,

    /// Locator node length (default 16).
    #[arg(long, default_value_t = 16)]
    pub srv6_node_len: u8,

    /// Install the locator's `End` SID.
    #[arg(long)]
    pub srv6_end: bool,

    /// The locators are uSID ones (NEXT-C-SID, #2058).
    #[arg(long)]
    pub srv6_usid: bool,

    /// A second locator `<srv6-locator>-flex` of a flexible algorithm:
    /// `<algorithm>=<prefix>`, with its `End` SID (#2058).
    #[arg(long)]
    pub srv6_flex: Option<String>,

    /// A static `End.X` of the locator:
    /// `<interface>=<ipv6 neighbour>[=<function>]`.
    #[arg(long)]
    pub srv6_end_x: Vec<String>,

    /// `--vpn-table` exports with an End.DT46 SID of this locator, not a label.
    #[arg(long)]
    pub vpn_srv6_locator: Option<String>,

    /// Removes every locator of `--routing-table` (#2029).
    #[arg(long)]
    pub srv6_clear: bool,

    /// Segment routing (#2059): a segment list of `--routing-table`,
    /// `<name>[/<usid block length>]=<kind>:<value>[,..]`, the kinds being
    /// `prefix` (`<address>[@<algorithm>]`), `label`, `sid` and `usid`. The
    /// `--sr-*` options of one run are the whole `segment-routing` section.
    #[arg(long)]
    pub sr_segment_list: Vec<String>,

    /// An SR policy: `<name>,color=<n>,endpoint=<address>[,binding-sid=<n>]
    /// [,drop][,path=<preference>:<list>*<weight>[+..]]
    /// [,path=<preference>:@<algorithm>]`.
    #[arg(long)]
    pub sr_policy: Vec<String>,

    /// `<colour>=<algorithm>`: a colour steered onto a flexible algorithm.
    #[arg(long)]
    pub sr_on_demand: Vec<String>,

    /// Empties the `segment-routing` section of `--routing-table`.
    #[arg(long)]
    pub sr_clear: bool,

    /// Adds this address to `--vpn-table`'s loopback (`loopback-<vpn-table>`,
    /// ensured): a connected route in the VRF to export.
    #[arg(long)]
    pub vpn_loopback_address: Option<IpNet>,

    /// Removes this address from `--vpn-table`'s loopback.
    #[arg(long)]
    pub vpn_loopback_remove_address: Option<IpNet>,

    /// If set, undoes the EVPN config of `--broadcast-domain`: clears
    /// redistribute, vtep-source, rd and vni (in that order, so validation
    /// passes) and removes any route target named by `--evpn-rt-import`/
    /// `--evpn-rt-export`. Mutually exclusive with the setting flags.
    #[arg(long)]
    pub evpn_clear: bool,

    /// If set, points `--peer-group`'s source-address at this named
    /// interface (`BgpPeerGroupOp::SetSourceAddress` with
    /// `SourceAddress::Interface`). Mutually exclusive with
    /// `--source-address-loopback`/`--clear-source-address`.
    #[arg(long)]
    pub source_address_interface: Option<String>,

    /// If set, points `--peer-group`'s source-address at this instance's own
    /// loopback interface (`SourceAddress::Loopback`) — no interface name
    /// needed, derived from `--routing-table` by nos-bgpd itself at
    /// runtime. Mutually exclusive with
    /// `--source-address-interface`/`--clear-source-address`.
    #[arg(long)]
    pub source_address_loopback: bool,

    /// Paired with `--source-address-interface`/`--source-address-loopback`
    /// to disambiguate which of that interface's addresses to use.
    #[arg(long)]
    pub source_address_label: Option<String>,

    /// If set, clears `--peer-group`'s source-address
    /// (`BgpPeerGroupOp::ClearSourceAddress`). Mutually exclusive with
    /// `--source-address-interface`/`--source-address-loopback`.
    #[arg(long)]
    pub clear_source_address: bool,

    /// If set, creates this switching profile (if missing), populates it
    /// from `--switching-profile-member`, and assigns it to `--interface`
    /// (`InterfaceOp::SetSwitchingProfile`). Mutually exclusive with
    /// `--delete-switching-profile`.
    #[arg(long)]
    pub switching_profile: Option<String>,

    /// One `DOMAIN:TAG` pair per repetition (`TAG` is `untagged` or a
    /// dot1q id `1..=4094`), added as a member of `--switching-profile`
    /// (creating the named broadcast domain if missing). Only meaningful
    /// with `--switching-profile` also set.
    #[arg(long = "switching-profile-member")]
    pub switching_profile_members: Vec<String>,

    /// `VLAN[:ETHERNET_TAG]`: an inner VLAN (Q-in-VNI, #1567) set on every
    /// `--switching-profile-member` this run adds. Repeatable.
    #[arg(long = "inner-vlan")]
    pub inner_vlans: Vec<String>,

    /// An inner VLAN removed from every `--switching-profile-member` this
    /// run adds (`SwitchingProfileOp::RemoveInnerVlan`, #1589). Repeatable.
    #[arg(long = "remove-inner-vlan")]
    pub remove_inner_vlans: Vec<u16>,

    /// If set, clears `--interface`'s switching-profile assignment
    /// instead of setting one. Mutually exclusive with
    /// `--switching-profile`.
    #[arg(long)]
    pub delete_switching_profile: bool,

    /// If set, creates this port aggregate (a Linux bond) if missing, and
    /// enslaves every `--enslave-interface-into-port-aggregate` member into
    /// it (`PortAggregateOp::Ensure`, `InterfaceOp::SetPortAggregate`).
    #[arg(long)]
    pub port_aggregate: Option<String>,

    /// The aggregate's mode: `xor` (static, every member enslaved
    /// unconditionally) or `lacp` (real IEEE 802.1AX negotiation via
    /// `nos-lacpd` — see `lacp/CLAUDE.md`). Only meaningful with
    /// `--port-aggregate` also set.
    #[arg(long, value_enum, default_value_t = PortAggregateModeArg::Xor)]
    pub port_aggregate_mode: PortAggregateModeArg,

    /// If set (requires `--port-aggregate`), sets the aggregate's LACP
    /// timeout rate (`PortAggregateOp::SetLacpRate`).
    #[arg(long, value_enum)]
    pub lacp_rate: Option<LacpRateArg>,

    /// If set (requires `--port-aggregate`), sets the aggregate's own mtu
    /// (`PortAggregateOp::SetMtu`).
    #[arg(long)]
    pub port_aggregate_mtu: Option<u32>,

    /// If set (requires `--port-aggregate`), adds this address to the
    /// aggregate's tag-0 subinterface in `--routing-table`
    /// (`PortAggregateSubinterfaceOp::AddAddress` + `SetRoutingTable`).
    #[arg(long)]
    pub port_aggregate_address: Option<IpNet>,

    /// Repeatable `TAG=ADDRESS` (requires `--port-aggregate`): an address on
    /// the aggregate's `TAG` subinterface in `--routing-table`, like
    /// `--port-aggregate-address` for tag 0.
    #[arg(long, value_parser = parse_vlan_address)]
    pub port_aggregate_vlan_address: Vec<VlanAddressArg>,

    /// If set (requires `--port-aggregate`), sets the aggregate's EVPN
    /// Ethernet Segment Identifier (`PortAggregateOp::SetEsi`).
    #[arg(long)]
    pub port_aggregate_esi: Option<String>,

    /// If set (requires `--port-aggregate`), removes the aggregate's ESI
    /// (`PortAggregateOp::ClearEsi`).
    #[arg(long)]
    pub delete_port_aggregate_esi: bool,

    /// If set (requires `--port-aggregate`), turns on `esi-auto`: the ESI is
    /// derived from the LACP partner (`PortAggregateOp::SetEsiAuto`, #1545).
    #[arg(long)]
    pub port_aggregate_esi_auto: bool,

    /// If set (requires `--port-aggregate`), turns `esi-auto` off
    /// (`PortAggregateOp::ClearEsiAuto`).
    #[arg(long)]
    pub delete_port_aggregate_esi_auto: bool,

    /// If set (requires `--port-aggregate`), sets how the PEs sharing the
    /// aggregate's Ethernet Segment divide the traffic
    /// (`PortAggregateOp::SetRedundancyMode`); needs an ESI at commit time.
    #[arg(long, value_enum)]
    pub port_aggregate_redundancy_mode: Option<EsRedundancyArg>,

    /// The `spanning-tree mode`. Unset means `disabled`, not the schema's
    /// `rstp` default: since #326 an STP-on bridge port stays blocked until
    /// `nos-stpd` (#327) opens it, which would black-hole every phase that
    /// forwards through a bridge.
    #[arg(long, value_enum)]
    pub stp_mode: Option<StpModeArg>,

    /// `spanning-tree priority` (a multiple of 4096); unset keeps the default.
    #[arg(long)]
    pub stp_priority: Option<u16>,

    /// `spanning-tree force-version` (`stp` = 802.1D only); unset leaves it.
    #[arg(long, value_enum)]
    pub stp_force_version: Option<StpForceVersionArg>,

    /// Creates the `stp-port-profile` [`STP_PROT_PROFILE`] and attaches it to
    /// this interface (#320); the fields come from `--stp-profile-field`.
    #[arg(long)]
    pub stp_profile_interface: Option<String>,

    /// `field=json` edit of [`STP_PROT_PROFILE`] (`bpdu-guard=true`,
    /// `edge-port="Admin"`); an empty value (`bpdu-guard-recovery=`) deletes
    /// the field. Repeatable.
    #[arg(long)]
    pub stp_profile_field: Vec<String>,

    /// Detach [`STP_PROT_PROFILE`] from `--stp-profile-interface`.
    #[arg(long)]
    pub stp_profile_detach: bool,

    /// Creates the `ra-profile` of this name (from the `--ra-*` flags) and
    /// attaches it to `--interface`'s `--subinterface-tag` subinterface (#1583).
    #[arg(long)]
    pub ra_profile: Option<String>,

    /// Detaches the RA profile from `--interface`'s `--subinterface-tag` subinterface.
    #[arg(long, conflicts_with = "ra_profile")]
    pub clear_ra_profile: bool,

    /// A prefix of `--ra-profile`. Repeatable.
    #[arg(long, requires = "ra_profile")]
    pub ra_prefix: Vec<ipnet::Ipv6Net>,

    /// An RDNSS address of `--ra-profile`. Repeatable.
    #[arg(long, requires = "ra_profile")]
    pub ra_rdnss: Vec<std::net::IpAddr>,

    /// Sets the M flag of `--ra-profile`.
    #[arg(long, requires = "ra_profile")]
    pub ra_managed: bool,

    /// Router preference `high` of `--ra-profile`.
    #[arg(long, requires = "ra_profile")]
    pub ra_high_preference: bool,

    /// `router-lifetime` (seconds) of `--ra-profile`.
    #[arg(long, requires = "ra_profile")]
    pub ra_router_lifetime: Option<u32>,

    /// Sets the O flag of `--ra-profile`.
    #[arg(long, requires = "ra_profile")]
    pub ra_other_config: bool,

    /// `max-interval` (seconds) of `--ra-profile`.
    #[arg(long, requires = "ra_profile")]
    pub ra_max_interval: Option<u32>,

    /// `min-interval` (seconds) of `--ra-profile`.
    #[arg(long, requires = "ra_profile")]
    pub ra_min_interval: Option<u32>,

    /// Attach (or, with `--clear-ra-profile`, detach) the RA profile on this
    /// physical interface instead of `--interface`'s subinterface (#1584).
    #[arg(long)]
    pub ra_interface: Option<String>,
    /// Creates this `lldp-med-profile` and attaches it to `--interface` (#1570).
    /// Any other `--lldp-med-*` flag implies one (named `e2e-med` if unset).
    #[arg(long)]
    pub lldp_med_profile: Option<String>,

    /// Detach the LLDP-MED profile and the location from the interface.
    #[arg(long)]
    pub no_lldp_med_profile: bool,

    /// A network policy of the profile: `<app>:<vlan>:<priority>:<dscp>[:tagged]`,
    /// `app` in kebab case (`voice`), an empty `vlan` for none. Repeatable.
    #[arg(long)]
    pub lldp_med_policy: Vec<String>,

    /// The profile's `PoE` values: `<primary|backup>:<critical|high|low>:<tenth-watts>`.
    #[arg(long)]
    pub lldp_med_poe: Option<String>,

    /// Set `advertise-always` on the profile.
    #[arg(long)]
    pub lldp_med_advertise_always: bool,

    /// `--interface`'s location ELIN (10 to 25 digits).
    #[arg(long)]
    pub lldp_med_elin: Option<String>,

    /// `--interface`'s civic address: `<country>:<ca>=<value>,<ca>=<value>`.
    #[arg(long)]
    pub lldp_med_civic: Option<String>,

    /// `--interface`'s coordinates: `<lat>:<long>[:<altitude-meters>]`.
    #[arg(long)]
    pub lldp_med_coordinate: Option<String>,

    /// `--peer-group`'s hold time in seconds (`BgpPeerGroupOp::SetHoldTime`).
    #[arg(long)]
    pub hold_time: Option<u16>,

    /// Clears `--peer-group`'s hold time back to the default.
    #[arg(long, conflicts_with = "hold_time")]
    pub no_hold_time: bool,

    /// An ACL rule (#541), created or replaced:
    /// `ACL,RULE,permit|deny,PROTO,SRC,DST,DPORT[,before=RULE]`, `any` for an
    /// unset field. Repeatable, applied in order. `nos-e2e` only.
    #[arg(long)]
    pub acl_rule: Vec<String>,

    /// An ACL's default action, `ACL=permit|deny`. Repeatable.
    #[arg(long)]
    pub acl_default: Vec<String>,

    /// `IFACE=ACL` attaches `acl in` on an interface; `IFACE=` detaches it.
    /// Repeatable.
    #[arg(long)]
    pub acl_in: Vec<String>,

    /// `IFACE=on|off` sets `flowspec` on an interface (#562): the BGP
    /// instance owning its untagged subinterface's table filters it.
    /// Repeatable.
    #[arg(long)]
    pub flowspec_interface: Vec<String>,

    /// `spanning-tree region` as `NAME:REVISION` (MSTP, #321).
    #[arg(long)]
    pub stp_region: Option<String>,

    /// `spanning-tree mst-instance` as `ID:PRIORITY`. Repeatable.
    #[arg(long)]
    pub stp_mst_instance: Vec<String>,

    /// Deletes `spanning-tree mst-instance <ID>` (#1123). Repeatable.
    #[arg(long)]
    pub stp_delete_mst_instance: Vec<String>,

    /// `broadcast-domain <BD> stp-instance <ID>` as `BD:ID`. Repeatable.
    #[arg(long)]
    pub stp_domain_instance: Vec<String>,

    /// `broadcast-domain <BD> stp-priority <PRIO>` as `BD:PRIO` (Rapid-PVST+,
    /// #322). Repeatable.
    #[arg(long)]
    pub stp_domain_priority: Vec<String>,

    /// `switching-profile <SP> member <BD> stp-cost <COST>` as `SP:BD:COST`
    /// (Rapid-PVST+, #322). Repeatable.
    #[arg(long)]
    pub stp_member_cost: Vec<String>,

    /// `mst-instance <ID> cost <COST>` of [`STP_PROT_PROFILE`] as `ID:COST`
    /// (needs `--stp-profile-interface`). Repeatable.
    #[arg(long)]
    pub stp_profile_mst_cost: Vec<String>,

    /// If set (requires `--port-aggregate`), sets the aggregate's Ethernet
    /// Segment DF election algorithm (`PortAggregateOp::SetDfAlgorithm`);
    /// needs an ESI at commit time. `modulo` resets it.
    #[arg(long, value_enum)]
    pub port_aggregate_df_algorithm: Option<DfAlgorithmArg>,

    /// If set (requires `--port-aggregate`), the RFC 9785 DF Preference
    /// (`PortAggregateOp::SetDfPreference`); needs `preference` or
    /// `lowest-preference` as the algorithm at commit time.
    #[arg(long)]
    pub port_aggregate_df_preference: Option<u16>,

    /// If set (requires `--port-aggregate`), overrides the aggregate's LACP
    /// Actor System ID (`PortAggregateOp::SetLacpSystemId`).
    #[arg(long)]
    pub lacp_system_id: Option<String>,

    /// If set (requires `--port-aggregate`), sets the aggregate's LACP Actor
    /// System Priority (`PortAggregateOp::SetLacpSystemPriority`).
    #[arg(long)]
    pub lacp_system_priority: Option<u16>,

    /// If set (requires `--port-aggregate`), sets the aggregate's LACP
    /// `min-links` (`PortAggregateOp::SetMinLinks`).
    #[arg(long)]
    pub min_links: Option<u16>,

    /// If set (requires `--port-aggregate`), sets the aggregate's LACP
    /// `max-links` (`PortAggregateOp::SetMaxLinks`).
    #[arg(long)]
    pub max_links: Option<u16>,

    /// If set (requires `--port-aggregate`), runs micro-BFD with this
    /// `bfd-profile` on the aggregate's members (`PortAggregateOp::SetBfd`);
    /// needs `--port-aggregate-bfd-peer` and a bond address at commit time.
    /// `fast` also creates that profile (`--bfd-interval-ms` intervals).
    #[arg(long)]
    pub port_aggregate_bfd: Option<String>,

    /// If set (requires `--port-aggregate`), the peer address of the
    /// aggregate's micro-BFD sessions (`PortAggregateOp::SetBfdPeer`).
    #[arg(long)]
    pub port_aggregate_bfd_peer: Option<std::net::IpAddr>,

    /// If set (requires `--port-aggregate`), sets the LACP Actor Port Priority
    /// of every `--enslave-interface-into-port-aggregate` member
    /// (`InterfaceOp::SetLacpPortPriority`).
    #[arg(long)]
    pub lacp_port_priority: Option<u16>,

    /// If set (requires `--port-aggregate`), enables LACP fallback on every
    /// `--enslave-interface-into-port-aggregate` member
    /// (`InterfaceOp::SetLacpFallback`).
    #[arg(long)]
    pub lacp_fallback: bool,

    /// If set (requires `--port-aggregate`), disables LACP fallback on every
    /// member (`InterfaceOp::SetLacpFallback`, `enabled: false`).
    #[arg(long)]
    pub no_lacp_fallback: bool,

    /// If set (requires `--port-aggregate`), the LACP fallback timeout in
    /// seconds of every member (`InterfaceOp::SetLacpFallbackTimeout`).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=3600))]
    pub lacp_fallback_timeout: Option<u16>,

    /// The LACP v2 flags (#892), flattened to keep `Args`' derive frame small.
    #[command(flatten)]
    pub lacp_v2: LacpV2Args,

    /// The IS-IS flags (#1965), flattened like `lacp_v2`.
    #[command(flatten)]
    pub isis: isis::IsisArgs,

    /// If set (requires `--port-aggregate`), sets the LACP mode of every
    /// `--enslave-interface-into-port-aggregate` member
    /// (`InterfaceOp::SetLacpMode`).
    #[arg(long, value_enum)]
    pub lacp_mode: Option<LacpModeArg>,

    /// If set (requires `--port-aggregate`), makes the aggregate an untagged
    /// member of this broadcast domain: ensures the domain, a switching
    /// profile `<aggregate>-sp` holding it, and assigns that profile to the
    /// aggregate.
    #[arg(long)]
    pub port_aggregate_untagged_domain: Option<String>,

    /// One interface name per repetition, ensured and enslaved into
    /// `--port-aggregate` (`InterfaceOp::Ensure` + `InterfaceOp::SetPortAggregate`).
    /// Only meaningful with `--port-aggregate` also set.
    #[arg(long = "enslave-interface-into-port-aggregate")]
    pub port_aggregate_members: Vec<String>,

    /// One interface name per repetition: clears that interface's
    /// `port_aggregate` reference (`InterfaceOp::ClearPortAggregate`),
    /// withdrawing just that member while leaving the aggregate and its other
    /// members in place. Independent of `--port-aggregate`.
    #[arg(long = "clear-port-aggregate-member")]
    pub clear_port_aggregate_members: Vec<String>,

    /// One interface name per repetition: deletes that `Interface`
    /// (`InterfaceOp::Delete`), applied after the port-aggregate ops so a
    /// member's reference is cleared first. Hands the port to a helper:
    /// `nos-interfaced` stops re-applying its master (#1332).
    #[arg(long = "delete-interface")]
    pub delete_interfaces: Vec<String>,

    /// One `<name>=<clear password>` per repetition: creates the user or sets
    /// its password (`UserOp::SetPassword`). `nos-configd` hashes it on load /
    /// on apply. The first `=` separates the two, so a password may contain `=`.
    #[arg(long = "user", value_parser = parse_user)]
    pub users: Vec<(String, String)>,

    /// One `<label>=<secret>` per repetition: creates the admin keystore key
    /// or replaces its secret (`AdminOp::SetKey`). The first `=` separates
    /// the two, like `--user`.
    #[arg(long = "admin-key", value_parser = parse_user)]
    pub admin_keys: Vec<(String, String)>,

    /// If set, sets the top-level hostname (`ConfigOp::SetHostname`) — what
    /// `nos-lldpd` advertises as its System Name.
    #[arg(long)]
    pub hostname: Option<String>,

    /// One interface name per repetition: ensured, then `shutdown` set (#1734).
    #[arg(long = "shutdown-interface")]
    pub shutdown_interfaces: Vec<String>,

    /// Same as `--shutdown-interface`, clearing `shutdown`.
    #[arg(long = "no-shutdown-interface")]
    pub no_shutdown_interfaces: Vec<String>,

    /// `NAME=TEXT` per repetition: the interface is ensured, then its
    /// description set (#1734); `NAME=` clears it.
    #[arg(long = "interface-description")]
    pub interface_descriptions: Vec<String>,

    /// `NAME=MODE[:RECOVERY_SECS]` per repetition: UDLD mode `off|log|shutdown`
    /// on an ensured interface (#1859).
    #[arg(long = "udld")]
    pub udld_interfaces: Vec<String>,

    /// With `--switching-profile-member`: sets `isolated` on the members
    /// (`true` or `false`, #1855). Unset: untouched.
    #[arg(long = "member-isolated")]
    pub member_isolated: Option<bool>,

    /// One interface name per repetition: ensured, then `mpls input` enabled
    /// (`InterfaceOp::SetMplsInput`).
    #[arg(long = "mpls-input-interface")]
    pub mpls_input_interfaces: Vec<String>,

    /// Same as `--mpls-input-interface`, switching `mpls input` off again.
    #[arg(long = "no-mpls-input-interface")]
    pub no_mpls_input_interfaces: Vec<String>,

    /// One interface name per repetition: ensured, then `l3 proxy-arp` set
    /// (`InterfaceOp::SetL3`, #1536).
    #[arg(long = "proxy-arp-interface")]
    pub proxy_arp_interfaces: Vec<String>,

    /// `IF=off|loose|strict`: ensured, then `l3 urpf` set (#1538).
    #[arg(long = "urpf-interface", value_parser = parse_urpf)]
    pub urpf_interfaces: Vec<UrpfArg>,

    /// Same shape, `l3 send-redirects`.
    #[arg(long = "send-redirects-interface")]
    pub send_redirects_interfaces: Vec<String>,

    /// Same shape, `l3 ipv4-forwarding` switched off.
    #[arg(long = "no-ipv4-forwarding-interface")]
    pub no_ipv4_forwarding_interfaces: Vec<String>,

    /// Same shape, `l3 ipv6-forwarding` switched off.
    #[arg(long = "no-ipv6-forwarding-interface")]
    pub no_ipv6_forwarding_interfaces: Vec<String>,

    /// Same shape, `l3 accept-ra` set.
    #[arg(long = "accept-ra-interface")]
    pub accept_ra_interfaces: Vec<String>,

    /// One interface name per repetition: ensured, then `lldp transmit`
    /// enabled (`InterfaceOp::SetLldpTransmit`) — for verifying `nos-lldpd`
    /// really advertises on that link.
    #[arg(long = "lldp-transmit-interface")]
    pub lldp_transmit_interfaces: Vec<String>,

    /// Same as `--lldp-transmit-interface`, for `lldp receive`.
    #[arg(long = "lldp-receive-interface")]
    pub lldp_receive_interfaces: Vec<String>,

    /// One interface name per repetition: `lldp transmit` disabled again
    /// (`SetLldpTransmit { enabled: false }`), leaving `lldp receive` alone.
    #[arg(long = "no-lldp-transmit-interface")]
    pub no_lldp_transmit_interfaces: Vec<String>,

    /// Same as `--no-lldp-transmit-interface`, for `lldp receive`.
    #[arg(long = "no-lldp-receive-interface")]
    pub no_lldp_receive_interfaces: Vec<String>,

    /// If set, the system-wide LLDP `tx-interval` in seconds
    /// (`LldpOp::SetTxInterval`).
    #[arg(long)]
    pub lldp_tx_interval: Option<u16>,

    /// If set, the system-wide LLDP `tx-hold` (`LldpOp::SetTxHold`).
    #[arg(long)]
    pub lldp_tx_hold: Option<u8>,

    /// If set, the system-wide LLDP System Description
    /// (`LldpOp::SetSystemDescription`).
    #[arg(long)]
    pub lldp_system_description: Option<String>,

    /// One LLDP management address per repetition, each advertised in its
    /// own Management Address TLV (`LldpOp::AddManagementAddress`).
    #[arg(long = "lldp-management-address")]
    pub lldp_management_addresses: Vec<IpAddr>,

    /// One LLDP management address per repetition to stop advertising
    /// (`LldpOp::RemoveManagementAddress`).
    #[arg(long = "no-lldp-management-address")]
    pub no_lldp_management_addresses: Vec<IpAddr>,

    /// Ensures an NTP server, `name=address` (`--ntp-nts` turns NTS on); repeatable.
    #[arg(long = "ntp-server")]
    pub ntp_servers: Vec<String>,

    /// NTS for every `--ntp-server` of this run.
    #[arg(long)]
    pub ntp_nts: bool,

    /// Ensures a DNS server, `<address>[@<routing-table>]`; repeatable (#1773).
    #[arg(long = "dns-server")]
    pub dns_servers: Vec<String>,

    /// Ensures a DNS search domain; repeatable (#1773).
    #[arg(long = "dns-search")]
    pub dns_search: Vec<String>,

    /// Turns zero-touch provisioning off (`ztp disable`, #1841).
    #[arg(long)]
    pub ztp_disable: bool,

    /// Restricts zero-touch provisioning to this interface; repeatable (#1841).
    #[arg(long = "ztp-interface")]
    pub ztp_interfaces: Vec<String>,

    /// Ensures the DHCP relay profile of this name (#1743); the other
    /// `--dhcp-relay-*` flags of the run apply to it.
    #[arg(long)]
    pub dhcp_relay_profile: Option<String>,

    /// A DHCP relay server (v4 or v6) for `--dhcp-relay-profile`; repeatable.
    #[arg(long = "dhcp-relay-server")]
    pub dhcp_relay_servers: Vec<IpAddr>,

    /// Attaches `--dhcp-relay-profile` to this interface.
    #[arg(long)]
    pub dhcp_relay_interface: Option<String>,

    /// `source-interface` of `--dhcp-relay-profile`.
    #[arg(long)]
    pub dhcp_relay_source_interface: Option<String>,

    /// Turns option 82 on for `--dhcp-relay-profile`.
    #[arg(long)]
    pub dhcp_relay_option82: bool,

    /// Turns link selection (RFC 3527) on for `--dhcp-relay-profile`.
    #[arg(long)]
    pub dhcp_relay_link_selection: bool,

    /// Turns server identifier override (RFC 5107) on for `--dhcp-relay-profile`.
    #[arg(long)]
    pub dhcp_relay_server_id_override: bool,

    /// Detaches the DHCP relay profile from this interface.
    #[arg(long)]
    pub clear_dhcp_relay: Option<String>,

    /// Creates or replaces the DHCP client profile of this name (#2068) from
    /// the other `--dhcp-client-*` flags of the run.
    #[arg(long)]
    pub dhcp_client_profile: Option<String>,

    /// Turns the v4 client on for `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_ipv4: bool,

    /// Turns the v6 client on for `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_ipv6: bool,

    /// `distance` of `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_distance: Option<u8>,

    /// `hostname` of `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_hostname: Option<String>,

    /// `client-id` of `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_id: Option<String>,

    /// `release-on-shutdown` of `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_release_on_shutdown: bool,

    /// `request-dns` of `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_request_dns: bool,

    /// `request-ntp` of `--dhcp-client-profile`.
    #[arg(long)]
    pub dhcp_client_request_ntp: bool,

    /// Attaches `--dhcp-client-profile` to this subinterface
    /// (`<interface>[.<tag>]`, tag 0 without one).
    #[arg(long, requires = "dhcp_client_profile")]
    pub dhcp_client_interface: Option<String>,

    /// Detaches the DHCP client profile from this subinterface
    /// (`<interface>[.<tag>]`).
    #[arg(long)]
    pub clear_dhcp_client: Option<String>,

    /// Ensures this remote syslog collector (`LoggingOp::EnsureSyslog`); every
    /// other `--syslog-*` flag of the invocation applies to it. One per run.
    #[arg(long)]
    pub syslog_server: Option<String>,

    /// The collector's address (`LoggingOp::SetSyslogAddress`).
    #[arg(long)]
    pub syslog_address: Option<IpAddr>,

    /// The collector's port (`LoggingOp::SetSyslogPort`).
    #[arg(long)]
    pub syslog_port: Option<u16>,

    /// `udp`, `tcp` or `tls` (`LoggingOp::SetSyslogTransport`).
    #[arg(long)]
    pub syslog_transport: Option<String>,

    /// The routing table whose VRF the socket is scoped into.
    #[arg(long)]
    pub syslog_routing_table: Option<String>,

    /// Minimum severity: `error`, `warn`, `info`, `debug` or `trace`.
    #[arg(long)]
    pub syslog_level: Option<String>,

    /// `local0` to `local7`.
    #[arg(long)]
    pub syslog_facility: Option<String>,

    /// A PEM CA certificate file (read here, sent as text) the TLS collector's
    /// certificate must chain to (`LoggingOp::SetSyslogTlsTrustAnchor`).
    #[arg(long)]
    pub syslog_trust_anchor_file: Option<PathBuf>,

    /// `SHA-256:AB:CD:...` of the TLS collector's certificate
    /// (`LoggingOp::SetSyslogTlsFingerprint`).
    #[arg(long)]
    pub syslog_fingerprint: Option<String>,

    /// The DNS name the TLS collector's certificate must carry.
    #[arg(long)]
    pub syslog_server_name: Option<String>,

    /// Allows TLS 1.2 with classical key exchange (`SetSyslogTlsAllowTls12`).
    #[arg(long)]
    pub syslog_allow_tls12: bool,

    /// Turns `--syslog-allow-tls12` off again.
    #[arg(long)]
    pub no_syslog_allow_tls12: bool,

    /// One collector per repetition to remove (`LoggingOp::RemoveSyslog`).
    #[arg(long = "no-syslog-server")]
    pub no_syslog_servers: Vec<String>,

    /// One `<interface>=<group>` per repetition (group is `nearest-bridge`,
    /// `non-tpmr` or `customer-bridge`): sets that interface's LLDP
    /// destination group (`InterfaceOp::SetLldpDestination`).
    #[arg(long = "lldp-destination-interface")]
    pub lldp_destination_interfaces: Vec<String>,

    /// If set (requires `--port-aggregate`, naming which one), deletes the
    /// port aggregate outright instead of ensuring/enslaving into it
    /// (`PortAggregateOp::Delete`) — for verifying the real kernel bond
    /// device (and its members' enslavement) is torn down.
    #[arg(long)]
    pub delete_port_aggregate: bool,

    /// If set, ensures this OSPF instance, sets its router-id
    /// (`--ospf-router-id`, required alongside this), and associates it
    /// with `--routing-table` (`RoutingTableOp::SetOspfInstance`) — for
    /// verifying `nos-watchdogd` dynamically spawns `nos-ospfd` for it.
    #[arg(long)]
    pub ospf_instance: Option<String>,
    #[arg(long)]
    pub ospf_router_id: Option<Ipv4Addr>,
    /// RFC 3623 graceful-restart grace period (seconds) for that instance
    /// (requires `--ospf-instance`); `0` clears it.
    #[arg(long)]
    pub ospf_graceful_restart_grace_period: Option<u16>,
    /// Helper-side cap (seconds) on a neighbor's grace period for that
    /// instance; `0` clears it.
    #[arg(long)]
    pub ospf_graceful_restart_helper_max_grace_period: Option<u32>,
    /// LSDB overload limit `max-lsa` for that instance (#1146); `0` clears it.
    #[arg(long)]
    pub ospf_max_lsa: Option<u32>,
    /// Default-cost reference bandwidth (Mbit/s) for that instance (#1386);
    /// `0` clears it.
    #[arg(long)]
    pub ospf_reference_bandwidth: Option<u32>,
    /// RFC 6860 prefix suppression for that instance (requires
    /// `--ospf-instance`): `true` turns it on, `false` off.
    #[arg(long)]
    pub ospf_prefix_suppression: Option<bool>,
    /// RFC 6987 `max-metric router-lsa on-startup <secs>` for that instance
    /// (requires `--ospf-instance`); `0` clears it.
    #[arg(long)]
    pub ospf_max_metric_on_startup: Option<u32>,
    /// RFC 6987 `max-metric router-lsa on-shutdown <secs>` for that instance
    /// (requires `--ospf-instance`); `0` clears it.
    #[arg(long)]
    pub ospf_max_metric_on_shutdown: Option<u8>,
    /// RFC 6987 `max-metric router-lsa administrative` for that instance
    /// (requires `--ospf-instance`): `true` turns it on, `false` off.
    #[arg(long)]
    pub ospf_max_metric_administrative: Option<bool>,
    /// RFC 8770 `host-router` for that instance (requires `--ospf-instance`):
    /// `true` turns it on, `false` off.
    #[arg(long)]
    pub ospf_host_router: Option<bool>,
    /// RFC 3630 `traffic-engineering` for that instance (requires
    /// `--ospf-instance`): `true` turns it on, `false` off.
    #[arg(long)]
    pub ospf_traffic_engineering: Option<bool>,
    /// RFC 8665 `segment-routing` for that instance (requires
    /// `--ospf-instance`): `off`, `on` (default SRGB) or `START:RANGE`.
    #[arg(long)]
    pub ospf_segment_routing: Option<String>,
    /// RFC 8665 Prefix-SID `ADDRESS=INDEX[,no-php][,explicit-null]`; repeat
    /// for more (requires `--ospf-instance`; turns segment routing on).
    #[arg(long)]
    pub ospf_prefix_sid: Vec<String>,
    /// RFC 9350 flexible algorithm
    /// `ID[,igp|delay|te][,priority=N][,advertise][,exclude=G+G][,include-any=G+G][,include-all=G+G]`
    /// (requires `--ospf-instance`; turns segment routing on); repeat for more.
    #[arg(long)]
    pub ospf_flex_algorithm: Vec<String>,
    /// A flexible-algorithm Prefix-SID `ADDRESS=ALGORITHM:INDEX[,no-php][,explicit-null]` of an
    /// `--ospf-prefix-sid` address; repeat for more.
    #[arg(long)]
    pub ospf_flex_sid: Vec<String>,
    /// TI-LFA `link`, `node` or `off` for that instance (requires `--ospf-instance`).
    #[arg(long)]
    pub ospf_ti_lfa: Option<String>,
    /// Admin groups `G+G` (0 to 31) of the links of `--ospf-profile` (ASLA, RFC 8920).
    #[arg(long)]
    pub ospf_admin_groups: Option<String>,
    /// Static TE metric of the links of `--ospf-profile` (ASLA).
    #[arg(long)]
    pub ospf_te_metric: Option<u32>,
    /// Static link delay in microseconds of the links of `--ospf-profile` (ASLA).
    #[arg(long)]
    pub ospf_delay: Option<u32>,
    /// Shared risk link groups `N+N` of the links of `--ospf-profile` (TI-LFA, local).
    #[arg(long)]
    pub ospf_srlg: Option<String>,
    /// RFC 7490 `remote-lfa` for that instance (requires `--ospf-instance`):
    /// `true` turns it on, `false` off.
    #[arg(long)]
    pub ospf_remote_lfa: Option<bool>,
    /// SPF throttle initial delay, ms, for that instance (requires --ospf-instance).
    #[arg(long)]
    pub ospf_spf_initial_ms: Option<u32>,
    /// SPF throttle short delay, ms, for that instance.
    #[arg(long)]
    pub ospf_spf_short_ms: Option<u32>,
    /// SPF throttle long delay, ms, for that instance.
    #[arg(long)]
    pub ospf_spf_long_ms: Option<u32>,
    /// SPF throttle holddown, ms, for that instance.
    #[arg(long)]
    pub ospf_spf_holddown_ms: Option<u32>,
    /// SPF throttle time-to-learn, ms, for that instance.
    #[arg(long)]
    pub ospf_spf_time_to_learn_ms: Option<u32>,

    /// If set (requires `--ospf-instance`), ensures this OSPF area under it
    /// (`OspfAreaOp::Ensure`).
    #[arg(long)]
    pub ospf_area: Option<Ipv4Addr>,
    /// `normal`, `stub`, `totally-stubby`, `nssa` or `nssa-no-summary` for
    /// `--ospf-area`
    /// (`OspfAreaOp::SetAreaType`).
    #[arg(long, requires = "ospf_area", value_parser = parse_ospf_area_type)]
    pub ospf_area_type: Option<OspfAreaType>,
    /// The default summary's cost into a stub `--ospf-area`
    /// (`OspfAreaOp::SetStubDefaultCost`); `0` clears it.
    #[arg(long, requires = "ospf_area")]
    pub ospf_stub_default_cost: Option<u16>,
    /// Seconds of the NSSA translator hold-down on `--ospf-area`
    /// (`OspfAreaOp::SetNssaTranslatorHoldDown`); `0` translates at once.
    #[arg(long, requires = "ospf_area")]
    pub ospf_nssa_translator_hold_down: Option<u16>,
    /// The NSSA ABR originates a Type-7 default into `--ospf-area`
    /// (`OspfAreaOp::SetNssaDefaultOriginate`).
    #[arg(long, requires = "ospf_area")]
    pub ospf_nssa_default_originate: bool,
    /// `<cidr>[:not-advertise]`: an RFC 2328 §3.5 range on `--ospf-area`
    /// (`OspfAreaOp::SetRange`, upserted).
    #[arg(long, requires = "ospf_area")]
    pub ospf_area_range: Option<String>,
    /// Removes that range from `--ospf-area` (`OspfAreaOp::RemoveRange`).
    #[arg(long, requires = "ospf_area")]
    pub ospf_clear_area_range: Option<Ipv4Net>,
    /// `<transit-area>:<router-id>`, with `--ospf-instance`: an RFC 2328 §15
    /// virtual link through that area (`OspfAreaOp::SetVirtualLink`, upserted).
    #[arg(long, requires = "ospf_instance")]
    pub ospf_virtual_link: Option<String>,
    /// `<transit-area>:<router-id>`, with `--ospf-instance`: removes that
    /// virtual link (`OspfAreaOp::RemoveVirtualLink`).
    #[arg(long, requires = "ospf_instance")]
    pub ospf_clear_virtual_link: Option<String>,
    /// If set (requires `--ospf-area`), ensures this OSPF profile under it
    /// (`OspfProfileOp::Ensure`).
    #[arg(long)]
    pub ospf_profile: Option<String>,
    /// If set, attaches this profile name to `--interface`'s
    /// `--subinterface-tag` subinterface (`SubinterfaceOp::SetOspfProfile`)
    /// — for verifying `nos-ospfd` logs the attachment.
    #[arg(long)]
    pub ospf_interface_profile: Option<String>,
    /// If set, attaches this profile name to `--broadcast-domain`'s own SVI
    /// (`BroadcastDomainOp::SetOspfProfile`) — for verifying `nos-ospfd`'s
    /// broadcast-network-type Hello/DR-BDR-election path. Combine with
    /// `--broadcast-domain-svi-address`/`--switching-profile`/
    /// `--switching-profile-member` to build the whole attach point.
    #[arg(long)]
    pub ospf_broadcast_domain_profile: Option<String>,

    /// If set (requires `--ospf-profile`), configures an RFC 2328 Appendix
    /// D.2 simple password on it (`OspfProfileOp::SetSimpleAuth`).
    /// Mutually exclusive with `--ospf-crypto-key` (RFC 2328's Simple and
    /// Cryptographic auth types are themselves mutually exclusive).
    #[arg(long)]
    pub ospf_simple_password: Option<String>,

    /// If set (requires `--ospf-profile`), configures a single RFC 2328
    /// Appendix D.3 / RFC 5709 cryptographic auth key on it
    /// (`OspfProfileOp::SetCryptoKey`, marked current) — `<key-id>:
    /// <algorithm>:<key>`, algorithm one of `md5`/`hmac-sha1`/
    /// `hmac-sha256`/`hmac-sha384`/`hmac-sha512` — for verifying session
    /// authentication end to end (matching keys on both routers establish;
    /// a mismatched one on either side does not).
    #[arg(long)]
    pub ospf_crypto_key: Option<String>,

    /// If set (requires `--ospf-profile`), overrides the MTU OSPF believes
    /// this profile's links have (`OspfProfileOp::SetMtu`) — for verifying
    /// real-MTU-driven DBD pagination independent of the interface's own
    /// real kernel MTU.
    #[arg(long)]
    pub ospf_profile_mtu: Option<u16>,

    /// If set (requires `--ospf-profile`), sets this profile's interface cost
    /// (`OspfProfileOp::SetCost`).
    #[arg(long)]
    pub ospf_profile_cost: Option<u16>,

    /// If set (requires `--ospf-profile`), toggles `mtu-ignore` on it
    /// (`OspfProfileOp::SetMtuIgnore`), the RFC 2328 §10.6 DBD MTU check.
    #[arg(long)]
    pub ospf_mtu_ignore: Option<bool>,

    /// If set (requires `--ospf-profile`), toggles `lls` on it
    /// (`OspfProfileOp::SetLls`), RFC 5613 Link-Local Signaling.
    #[arg(long)]
    pub ospf_lls: Option<bool>,

    /// If set (requires `--ospf-profile`), toggles `oob-resync` on it
    /// (`OspfProfileOp::SetOobResync`): the change to true starts an RFC 4811 resync.
    #[arg(long)]
    pub ospf_oob_resync: Option<bool>,

    /// If set (requires `--ospf-profile`), toggles `restart-signal-only` on it
    /// (`OspfProfileOp::SetRestartSignalOnly`): RS Hello without a Grace-LSA.
    #[arg(long)]
    pub ospf_restart_signal_only: Option<bool>,

    /// If set (requires `--ospf-profile`), toggles `passive` on it
    /// (`OspfProfileOp::SetPassive`): the subnet is advertised as a stub, no Hello.
    #[arg(long)]
    pub ospf_passive: Option<bool>,

    /// If set (requires `--ospf-profile`), overrides this profile's
    /// hello-interval (`OspfProfileOp::SetHelloInterval`) — for verifying
    /// RFC 2328 §10.5's packet-validity check drops a Hello whose
    /// hello-interval doesn't match the receiving interface's own.
    #[arg(long)]
    pub ospf_profile_hello_interval: Option<u16>,

    /// If set (requires `--ospf-profile`), the profile's dead-interval
    /// (`OspfProfileOp::SetDeadInterval`); strictly above the hello-interval.
    #[arg(long)]
    pub ospf_profile_dead_interval: Option<u16>,

    /// If set (requires `--ospf-profile`), forces this profile's network type:
    /// `point-to-point`, `broadcast`, `point-to-multipoint`, or `clear` to go
    /// back to the per-attach-point default.
    #[arg(long)]
    pub ospf_profile_network_type: Option<String>,

    /// If set (requires `--ospf-profile`), enables/disables RFC 7474
    /// extended cryptographic sequence numbers on it
    /// (`OspfProfileOp::SetExtendedSequenceNumbers`) — needs a matching
    /// hmac-sha `--ospf-crypto-key` to commit.
    #[arg(long)]
    pub ospf_extended_seq: Option<bool>,

    /// If set, adds this IPv6 address to `--interface`'s
    /// `--subinterface-tag` subinterface alongside `--address` — `OSPFv3`
    /// (RFC 5340) needs a real IPv6 prefix on the link, distinct from
    /// `--address`'s own (typically IPv4, for BGP) subnet; an IPv6 EVPN
    /// underlay selects it by `--address6-label`.
    #[arg(long)]
    pub address6: Option<IpNet>,
    /// The label of `--address6` (requires it).
    #[arg(long, requires = "address6")]
    pub address6_label: Option<String>,
    /// A second IPv6 address on the same subinterface (requires
    /// `--address6`): an attach point with several addresses (#952).
    #[arg(long, requires = "address6")]
    pub address6_extra: Option<IpNet>,
    /// Removes `--address6-extra`'s address from the subinterface (#952).
    #[arg(long)]
    pub remove_address6_extra: Option<IpNet>,

    /// Same shape as `--ospf-instance`/`--ospf-router-id`, joining `OSPFv3`
    /// instead (`RoutingTableOp::SetOspfv3Instance`).
    #[arg(long)]
    pub ospfv3_instance: Option<String>,
    #[arg(long)]
    pub ospfv3_router_id: Option<Ipv4Addr>,
    /// RFC 8362 Full mode for that instance (requires `--ospfv3-instance`).
    #[arg(long)]
    pub ospfv3_extended_lsa: bool,
    /// RFC 8362 Sparse mode for that instance (requires `--ospfv3-instance`).
    #[arg(long)]
    pub ospfv3_extended_lsa_sparse: bool,
    /// RFC 5187 graceful-restart grace period (seconds) for that instance
    /// (requires `--ospfv3-instance`).
    #[arg(long)]
    pub ospfv3_graceful_restart_grace_period: Option<u16>,
    /// Helper-side cap (seconds) on a neighbor's grace period for that
    /// instance; `0` clears it.
    #[arg(long)]
    pub ospfv3_graceful_restart_helper_max_grace_period: Option<u32>,
    /// LSDB overload limit `max-lsa` for that instance (#1146); `0` clears it.
    #[arg(long)]
    pub ospfv3_max_lsa: Option<u32>,
    /// Default-cost reference bandwidth (Mbit/s) for that instance (#1387);
    /// `0` clears it.
    #[arg(long)]
    pub ospfv3_reference_bandwidth: Option<u32>,
    /// RFC 5838 address family of that instance, `ipv6-unicast` or
    /// `ipv4-unicast` (requires `--ospfv3-instance`; the profiles'
    /// `--ospfv3-instance-id` must then be 64-95).
    #[arg(long)]
    pub ospfv3_address_family: Option<String>,
    /// RFC 6987 `max-metric router-lsa on-startup <secs>` for that instance
    /// (requires `--ospfv3-instance`); `0` clears it.
    #[arg(long)]
    pub ospfv3_max_metric_on_startup: Option<u32>,
    /// RFC 6987 `max-metric router-lsa on-shutdown <secs>` for that instance
    /// (requires `--ospfv3-instance`); `0` clears it.
    #[arg(long)]
    pub ospfv3_max_metric_on_shutdown: Option<u8>,
    /// RFC 6987 `max-metric router-lsa administrative` for that instance
    /// (requires `--ospfv3-instance`): `true` turns it on, `false` off.
    #[arg(long)]
    pub ospfv3_max_metric_administrative: Option<bool>,
    /// RFC 8666 `segment-routing` for that instance (requires
    /// `--ospfv3-instance`): `off`, `on` (default SRGB) or `START:RANGE`.
    #[arg(long)]
    pub ospfv3_segment_routing: Option<String>,
    /// RFC 8666 Prefix-SID `ADDRESS=INDEX[,no-php][,explicit-null]` (a /128);
    /// repeat for more (requires `--ospfv3-instance`; turns segment routing on).
    #[arg(long)]
    pub ospfv3_prefix_sid: Vec<String>,
    /// RFC 9350 flexible algorithm, the `--ospf-flex-algorithm` syntax
    /// (requires `--ospfv3-instance`; turns segment routing on); repeat for more.
    #[arg(long)]
    pub ospfv3_flex_algorithm: Vec<String>,
    /// A flexible-algorithm Prefix-SID `ADDRESS=ALGORITHM:INDEX[,no-php][,explicit-null]`
    /// of an `--ospfv3-prefix-sid` address; repeat for more.
    #[arg(long)]
    pub ospfv3_flex_sid: Vec<String>,
    /// TI-LFA `link`, `node` or `off` for that instance (requires `--ospfv3-instance`).
    #[arg(long)]
    pub ospfv3_ti_lfa: Option<String>,
    /// Admin groups `G+G` (0 to 31) of the links of `--ospfv3-profile` (ASLA, RFC 8920).
    #[arg(long)]
    pub ospfv3_admin_groups: Option<String>,
    /// Static TE metric of the links of `--ospfv3-profile` (ASLA).
    #[arg(long)]
    pub ospfv3_te_metric: Option<u32>,
    /// Static link delay in microseconds of the links of `--ospfv3-profile` (ASLA).
    #[arg(long)]
    pub ospfv3_delay: Option<u32>,
    /// Shared risk link groups `N+N` of the links of `--ospfv3-profile` (TI-LFA, local).
    #[arg(long)]
    pub ospfv3_srlg: Option<String>,

    /// Same shape as `--ospf-area` (requires `--ospfv3-instance`).
    #[arg(long)]
    pub ospfv3_area: Option<Ipv4Addr>,
    /// `normal`, `stub` or `totally-stubby` for `--ospfv3-area`
    /// (`Ospfv3AreaOp::SetAreaType`).
    #[arg(long, requires = "ospfv3_area", value_parser = parse_ospf_area_type)]
    pub ospfv3_area_type: Option<OspfAreaType>,
    /// The default's metric into a stub `--ospfv3-area`
    /// (`Ospfv3AreaOp::SetStubDefaultCost`); `0` clears it.
    #[arg(long, requires = "ospfv3_area")]
    pub ospfv3_stub_default_cost: Option<u16>,
    /// Seconds of the NSSA translator hold-down on `--ospfv3-area`
    /// (`Ospfv3AreaOp::SetNssaTranslatorHoldDown`); `0` translates at once.
    #[arg(long, requires = "ospfv3_area")]
    pub ospfv3_nssa_translator_hold_down: Option<u16>,
    /// `<cidr>[:not-advertise]`: an RFC 5340 §4.4.3.3 range on `--ospfv3-area`
    /// (`Ospfv3AreaOp::SetRange`, upserted).
    #[arg(long, requires = "ospfv3_area")]
    pub ospfv3_area_range: Option<String>,
    /// Removes that range from `--ospfv3-area` (`Ospfv3AreaOp::RemoveRange`).
    #[arg(long, requires = "ospfv3_area")]
    pub ospfv3_clear_area_range: Option<Ipv6Net>,
    /// `<transit-area>:<router-id>`, with `--ospfv3-instance`: an RFC 5340
    /// §4.7 virtual link through that area (`Ospfv3AreaOp::SetVirtualLink`,
    /// upserted).
    #[arg(long, requires = "ospfv3_instance")]
    pub ospfv3_virtual_link: Option<String>,
    /// `<transit-area>:<router-id>`, with `--ospfv3-instance`: removes that
    /// virtual link (`Ospfv3AreaOp::RemoveVirtualLink`).
    #[arg(long, requires = "ospfv3_instance")]
    pub ospfv3_clear_virtual_link: Option<String>,
    /// Same shape as `--ospf-profile` (requires `--ospfv3-area`).
    #[arg(long)]
    pub ospfv3_profile: Option<String>,
    /// If set (requires `--ospfv3-profile`), overrides the MTU `OSPFv3`
    /// believes the profile's links have (`Ospfv3ProfileOp::SetMtu`).
    #[arg(long)]
    pub ospfv3_profile_mtu: Option<u16>,
    /// If set (requires `--ospfv3-profile`), overrides the profile's
    /// hello-interval (`Ospfv3ProfileOp::SetHelloInterval`) — for verifying
    /// a Hello with a differing interval is dropped (#650).
    #[arg(long)]
    pub ospfv3_profile_hello_interval: Option<u16>,
    /// If set (requires `--ospfv3-profile`), the profile's dead-interval
    /// (`Ospfv3ProfileOp::SetDeadInterval`).
    #[arg(long)]
    pub ospfv3_profile_dead_interval: Option<u16>,
    /// If set (requires `--ospfv3-profile`), the profile's interface output
    /// cost (`Ospfv3ProfileOp::SetCost`) — moves an SPF next hop between two
    /// links (#618).
    #[arg(long)]
    pub ospfv3_profile_cost: Option<u16>,
    /// If set (requires `--ospfv3-profile`), toggles `mtu-ignore` on it
    /// (`Ospfv3ProfileOp::SetMtuIgnore`).
    #[arg(long)]
    pub ospfv3_mtu_ignore: Option<bool>,
    /// If set (requires `--ospfv3-profile`), toggles `passive` on it
    /// (`Ospfv3ProfileOp::SetPassive`): the prefixes are advertised, no Hello.
    #[arg(long)]
    pub ospfv3_passive: Option<bool>,
    /// If set (requires `--ospfv3-profile`), the profile's RFC 5340 Instance
    /// ID (`Ospfv3ProfileOp::SetInstanceId`); `0` clears it.
    #[arg(long)]
    pub ospfv3_instance_id: Option<u8>,
    /// If set (requires `--ospfv3-profile`), the profile's network type:
    /// `point-to-point`, `broadcast`, `point-to-multipoint`, or `clear`.
    #[arg(long)]
    pub ospfv3_profile_network_type: Option<String>,
    /// If set (requires `--ospfv3-profile`), configures a single RFC 7166
    /// authentication-trailer key on it (`Ospfv3ProfileOp::SetCryptoKey`,
    /// marked current) — `<key-id>:<algorithm>:<key>`, key-id 0-65535 (the
    /// 16-bit Security Association ID), algorithm one of `hmac-sha1`/
    /// `hmac-sha256`/`hmac-sha384`/`hmac-sha512` (no md5 in RFC 7166).
    #[arg(long)]
    pub ospfv3_crypto_key: Option<String>,
    /// Same shape as `--ospf-interface-profile`, joining `OSPFv3` instead
    /// (`SubinterfaceOp::AddOspfv3Profile`).
    #[arg(long)]
    pub ospfv3_interface_profile: Option<String>,
    /// `<name>:<router-id>:<profile>:<instance-id>[:ipv4]`: a further `OSPFv3`
    /// instance on the same link (RFC 5838 §2.1; `:ipv4` = `ipv4-unicast`,
    /// instance-id 64-95, checked at commit). Creates the instance with
    /// `--ospfv3-area`, a profile with that Instance ID, the table's claim and
    /// the `--ospfv3-interface-profile` attach point's list entry. Default timers.
    #[arg(long, requires_all = ["ospfv3_area", "ospfv3_interface_profile"])]
    pub ospfv3_extra_instance: Option<String>,
    /// `<name>:<profile>`: undoes `--ospfv3-extra-instance`. Detaches the
    /// profile from the attach point, releases the table's claim, deletes the
    /// instance.
    #[arg(long)]
    pub ospfv3_remove_extra_instance: Option<String>,
    /// Same shape as `--ospf-broadcast-domain-profile`, joining `OSPFv3`
    /// instead (`BroadcastDomainOp::AddOspfv3Profile`).
    #[arg(long)]
    pub ospfv3_broadcast_domain_profile: Option<String>,
    /// Detaches the named `OSPFv3` profile from `--broadcast-domain`
    /// (`BroadcastDomainOp::RemoveOspfv3Profile`).
    #[arg(long, conflicts_with = "ospfv3_broadcast_domain_profile")]
    pub clear_ospfv3_broadcast_domain_profile: Option<String>,

    /// If set, adds this address to `--routing-table`'s loopback interface
    /// (`loopback-<routing-table>`) alongside `--loopback-address` — IPv6 for
    /// an `ipv6-unicast` instance, IPv4 for an `ipv4-unicast` one (RFC 5838).
    #[arg(long)]
    pub ospfv3_loopback_address: Option<IpNet>,

    /// Same shape as `--ospf-loopback-profile`, joining `OSPFv3` instead.
    /// Mutually exclusive with `--clear-ospfv3-loopback-profile`.
    #[arg(long)]
    pub ospfv3_loopback_profile: Option<String>,

    /// Detaches the named `OSPFv3` profile from the loopback
    /// (`InterfaceOp::RemoveOspfv3Profile`). Mutually exclusive with `--ospfv3-loopback-profile`.
    #[arg(long)]
    pub clear_ospfv3_loopback_profile: Option<String>,

    /// If set, adds this IPv6 address to `--broadcast-domain`'s SVI
    /// alongside `--broadcast-domain-svi-address`.
    #[arg(long)]
    pub ospfv3_broadcast_domain_svi_address: Option<IpNet>,
}

impl Args {
    /// Whether any flag needs `bfd-profile fast` (with `--bfd-interval-ms`).
    fn wants_bfd_profile(&self) -> bool {
        self.bfd_static
            || self.bfd_unsolicited
            || self.bfd_bgp
            || self.ospf_bfd
            || self.ospfv3_bfd
            || self.port_aggregate_bfd.as_deref() == Some(BFD_PROFILE)
            || self.isis.isis_bfd_profile.as_deref() == Some(BFD_PROFILE)
    }
}

/// Builds the ordered `ConfigOp` list for one provisioning invocation — pure,
/// so a caller can apply it over IPC (this crate's bin) or locally onto a
/// `Config` (`nos-e2e`, which then PUTs the result over the REST API).
fn parse_ospf_area_type(s: &str) -> Result<OspfAreaType, String> {
    match s {
        "normal" => Ok(OspfAreaType::Normal),
        "stub" => Ok(OspfAreaType::Stub),
        "totally-stubby" => Ok(OspfAreaType::TotallyStubby),
        "nssa" => Ok(OspfAreaType::Nssa),
        "nssa-no-summary" => Ok(OspfAreaType::NssaNoSummary),
        _ => Err(format!(
            "unknown area type {s:?} (normal, stub, totally-stubby, nssa, nssa-no-summary)"
        )),
    }
}

fn parse_family(s: &str) -> Result<AddressFamily, String> {
    AddressFamily::ALL
        .into_iter()
        .find(|af| af.as_str() == s)
        .ok_or_else(|| format!("unknown address family '{s}' (ipv4, ipv6, l2vpn-evpn, ipv4-flowspec, ipv6-flowspec, vpnv4, vpnv6, vpnv4-flowspec, vpnv6-flowspec)"))
}

fn parse_remote_as_kind(s: &str) -> Result<nos_proto::RemoteAsKind, String> {
    match s {
        "internal" => Ok(nos_proto::RemoteAsKind::Internal),
        "external" => Ok(nos_proto::RemoteAsKind::External),
        _ => Err(format!("unknown remote-as kind '{s}' (internal, external)")),
    }
}

fn parse_add_path(s: &str) -> Result<nos_proto::BgpAddPath, String> {
    use nos_proto::BgpAddPath::{Both, Receive, Send};
    [Receive, Send, Both]
        .into_iter()
        .find(|m| m.as_str() == s)
        .ok_or_else(|| format!("unknown add-path mode '{s}' (receive, send, both)"))
}

fn parse_role(s: &str) -> Result<nos_proto::BgpRole, String> {
    use nos_proto::BgpRole::{Customer, Peer, Provider, RouteServer, RouteServerClient};
    [Provider, RouteServer, RouteServerClient, Customer, Peer]
        .into_iter()
        .find(|r| r.as_str() == s)
        .ok_or_else(|| {
            format!(
                "unknown role '{s}' (provider, route-server, route-server-client, customer, peer)"
            )
        })
}

fn parse_maximum_prefix(s: &str) -> Result<(AddressFamily, u32), String> {
    let (af, n) = s
        .split_once('=')
        .ok_or_else(|| "expected <family>=<limit>".to_string())?;
    Ok((parse_family(af)?, n.parse().map_err(|e| format!("{e}"))?))
}

fn parse_user(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(n, p)| (n.to_string(), p.to_string()))
        .ok_or_else(|| "expected <name>=<password>".to_string())
}

/// The bridge multicast flags -> `BroadcastDomainOp`s on `--broadcast-domain`
/// (ensured when any is given). Order matters: a version needs its snooping
/// flag at commit, so versions are cleared first and set last.
fn mcast_ops(args: &Args) -> Vec<ConfigOp> {
    let name = || args.broadcast_domain.clone();
    let op = |o| ConfigOp::BroadcastDomain(o);
    let ver = |v: u8| (v > 0).then_some(v);
    let mut ops = Vec::new();
    if args.igmp_snooping.is_none()
        && args.mld_snooping.is_none()
        && args.multicast_querier.is_none()
        && args.igmp_version.is_none()
        && args.mld_version.is_none()
        && args.leave_sync_delta.is_none()
    {
        return ops;
    }
    ops.push(op(BroadcastDomainOp::Ensure { name: name() }));
    if args.leave_sync_delta == Some(0) {
        ops.push(op(BroadcastDomainOp::SetLeaveSyncDelta {
            name: name(),
            delta: None,
        }));
    }
    if args.igmp_version == Some(0) {
        ops.push(op(BroadcastDomainOp::SetIgmpVersion {
            name: name(),
            version: None,
        }));
    }
    if args.mld_version == Some(0) {
        ops.push(op(BroadcastDomainOp::SetMldVersion {
            name: name(),
            version: None,
        }));
    }
    if let Some(enabled) = args.multicast_querier.filter(|e| !e) {
        ops.push(op(BroadcastDomainOp::SetMulticastQuerier {
            name: name(),
            enabled,
        }));
    }
    if let Some(enabled) = args.igmp_snooping {
        ops.push(op(BroadcastDomainOp::SetIgmpSnooping {
            name: name(),
            enabled,
        }));
    }
    if let Some(enabled) = args.mld_snooping {
        ops.push(op(BroadcastDomainOp::SetMldSnooping {
            name: name(),
            enabled,
        }));
    }
    if let Some(enabled) = args.multicast_querier.filter(|e| *e) {
        ops.push(op(BroadcastDomainOp::SetMulticastQuerier {
            name: name(),
            enabled,
        }));
    }
    if let Some(version) = args.igmp_version.and_then(ver) {
        ops.push(op(BroadcastDomainOp::SetIgmpVersion {
            name: name(),
            version: Some(version),
        }));
    }
    if let Some(version) = args.mld_version.and_then(ver) {
        ops.push(op(BroadcastDomainOp::SetMldVersion {
            name: name(),
            version: Some(version),
        }));
    }
    if let Some(delta) = args.leave_sync_delta.filter(|d| *d > 0) {
        ops.push(op(BroadcastDomainOp::SetLeaveSyncDelta {
            name: name(),
            delta: Some(delta),
        }));
    }
    ops
}

/// The `--evpn-*` flags -> `BroadcastDomainOp`s on `--broadcast-domain`.
fn evpn_ops(args: &Args) -> anyhow::Result<Vec<ConfigOp>> {
    let name = || args.broadcast_domain.clone();
    let op = |o| ConfigOp::BroadcastDomain(o);
    let setting = args.evpn_vni.is_some()
        || args.evpn_rd.is_some()
        || args.evpn_vtep_source_interface.is_some()
        || args.evpn_vtep_source_loopback
        || args.evpn_redistribute_bgp.is_some()
        || args.evpn_redistribute_arp_bgp.is_some()
        || args.evpn_redistribute_connected_bgp.is_some()
        || args.evpn_neigh_suppress.is_some()
        || args.evpn_max_remote_macs.is_some();
    if args.evpn_clear && setting {
        bail!("--evpn-clear is mutually exclusive with the other --evpn-* setting flags");
    }
    if args.evpn_vtep_source_interface.is_some() && args.evpn_vtep_source_loopback {
        bail!(
            "--evpn-vtep-source-interface and --evpn-vtep-source-loopback are mutually exclusive"
        );
    }
    let mut ops = Vec::new();
    if args.evpn_clear {
        for (import, list) in [(true, &args.evpn_rt_import), (false, &args.evpn_rt_export)] {
            for rt in list {
                ops.push(op(BroadcastDomainOp::RemoveRouteTarget {
                    name: name(),
                    import,
                    route_target: rt.clone(),
                }));
            }
        }
        ops.push(op(BroadcastDomainOp::SetNeighSuppress {
            name: name(),
            enabled: false,
        }));
        ops.push(op(BroadcastDomainOp::SetMaxRemoteMacs {
            name: name(),
            max: None,
        }));
        ops.push(op(BroadcastDomainOp::ClearArpRedistribute { name: name() }));
        ops.push(op(BroadcastDomainOp::ClearConnectedRedistribute {
            name: name(),
        }));
        ops.push(op(BroadcastDomainOp::ClearMacRedistribute { name: name() }));
        ops.push(op(BroadcastDomainOp::ClearVtepSource { name: name() }));
        ops.push(op(BroadcastDomainOp::ClearRd { name: name() }));
        ops.push(op(BroadcastDomainOp::ClearVni { name: name() }));
        return Ok(ops);
    }
    if !setting && args.evpn_rt_import.is_empty() && args.evpn_rt_export.is_empty() {
        return Ok(ops);
    }
    ops.push(op(BroadcastDomainOp::Ensure { name: name() }));
    if let Some(vni) = args.evpn_vni {
        ops.push(op(BroadcastDomainOp::SetVni { name: name(), vni }));
    }
    if let Some(rd) = &args.evpn_rd {
        ops.push(op(BroadcastDomainOp::SetRd {
            name: name(),
            rd: rd.clone(),
        }));
    }
    for (import, list) in [(true, &args.evpn_rt_import), (false, &args.evpn_rt_export)] {
        for rt in list {
            ops.push(op(BroadcastDomainOp::AddRouteTarget {
                name: name(),
                import,
                route_target: rt.clone(),
            }));
        }
    }
    let label = args.evpn_vtep_source_label.clone();
    if let Some(interface) = &args.evpn_vtep_source_interface {
        ops.push(op(BroadcastDomainOp::SetVtepSource {
            name: name(),
            vtep_source: SourceAddress::Interface {
                interface: interface.clone(),
                label,
            },
        }));
    } else if args.evpn_vtep_source_loopback {
        ops.push(op(BroadcastDomainOp::SetVtepSource {
            name: name(),
            vtep_source: SourceAddress::Loopback { label },
        }));
    }
    if let Some(instance) = &args.evpn_redistribute_bgp {
        ops.push(op(BroadcastDomainOp::SetMacRedistribute {
            name: name(),
            bgp_instance: instance.clone(),
        }));
    }
    if let Some(instance) = &args.evpn_redistribute_arp_bgp {
        ops.push(op(BroadcastDomainOp::SetArpRedistribute {
            name: name(),
            bgp_instance: instance.clone(),
        }));
    }
    if let Some(instance) = &args.evpn_redistribute_connected_bgp {
        ops.push(op(BroadcastDomainOp::SetConnectedRedistribute {
            name: name(),
            bgp_instance: instance.clone(),
        }));
    }
    if let Some(enabled) = args.evpn_neigh_suppress {
        ops.push(op(BroadcastDomainOp::SetNeighSuppress {
            name: name(),
            enabled,
        }));
    }
    if let Some(n) = args.evpn_max_remote_macs {
        ops.push(op(BroadcastDomainOp::SetMaxRemoteMacs {
            name: name(),
            max: (n > 0).then_some(n),
        }));
    }
    Ok(ops)
}

/// The `--l3vni*` flags -> ops on `--l3vni-table` (and its attached subnet).
fn l3vni_ops(args: &Args) -> anyhow::Result<Vec<ConfigOp>> {
    let name = || args.l3vni_table.clone();
    let mut ops = Vec::new();
    if args.l3vni.is_some() || args.l3vni_clear || args.l3vni_interface.is_some() {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::Ensure {
            name: name(),
        }));
    }
    if let (Some(interface), Some(address)) = (&args.l3vni_interface, args.l3vni_address) {
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::AddAddress {
            interface: interface.clone(),
            tag: 0,
            address,
            label: None,
        }));
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::SetRoutingTable {
            interface: interface.clone(),
            tag: 0,
            routing_table: name(),
        }));
    }
    if args.l3vni_clear {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::ClearEvpn {
            name: name(),
        }));
    } else if let Some(vni) = args.l3vni {
        let (Some(rd), Some(rt), Some(interface)) = (
            &args.l3vni_rd,
            &args.l3vni_rt,
            &args.l3vni_vtep_source_interface,
        ) else {
            bail!("--l3vni needs --l3vni-rd, --l3vni-rt and --l3vni-vtep-source-interface");
        };
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetEvpn {
            name: name(),
            evpn: RoutingTableEvpn {
                l3_vni: Some(vni),
                rd: Some(rd.clone()),
                route_targets_import: vec![rt.clone()],
                route_targets_export: vec![rt.clone()],
                vtep_source: Some(SourceAddress::Interface {
                    interface: interface.clone(),
                    label: None,
                }),
                bgp_instance: Some(args.bgp_instance.clone()),
            },
        }));
    }
    Ok(ops)
}

/// The `--vpn-*` flags -> ops on `--vpn-table`.
fn vpn_ops(args: &Args) -> Vec<ConfigOp> {
    let mut ops = vpn_loopback_ops(args);
    ops.extend(vpn_table_ops(args));
    ops
}

/// `--vpn-loopback-address`/`--vpn-loopback-remove-address`.
fn vpn_loopback_ops(args: &Args) -> Vec<ConfigOp> {
    let name = format!("loopback-{}", args.vpn_table);
    let mut ops = Vec::new();
    if let Some(address) = args.vpn_loopback_remove_address {
        ops.push(ConfigOp::Interface(InterfaceOp::RemoveAddress {
            name: name.clone(),
            address,
        }));
    }
    if let Some(address) = args.vpn_loopback_address {
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: name.clone(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::AddAddress {
            name,
            address,
            label: None,
        }));
    }
    ops
}

/// `--distance-*`: one `SetDistance` on `--routing-table` when any is given.
fn distance_ops(args: &Args) -> Vec<ConfigOp> {
    let distance = nos_proto::RoutingTableDistance {
        r#static: args.distance_static,
        ebgp: args.distance_ebgp,
        ibgp: args.distance_ibgp,
        ospf_intra: args.distance_ospf_intra,
        ospf_inter: args.distance_ospf_inter,
        ospf_external: args.distance_ospf_external,
        evpn: args.distance_evpn,
        vpn: args.distance_vpn,
        isis: args.distance_isis,
        dhcp: args.distance_dhcp,
    };
    if distance == nos_proto::RoutingTableDistance::default() {
        return Vec::new();
    }
    vec![ConfigOp::RoutingTable(RoutingTableOp::SetDistance {
        name: args.routing_table.clone(),
        distance,
    })]
}

/// `--srv6-locator` and friends: the locator of `--routing-table`.
fn srv6_ops(args: &Args) -> anyhow::Result<Vec<ConfigOp>> {
    if args.srv6_clear {
        return Ok(vec![
            ConfigOp::RoutingTable(RoutingTableOp::Ensure {
                name: args.routing_table.clone(),
            }),
            ConfigOp::RoutingTable(RoutingTableOp::SetSrv6Locators {
                name: args.routing_table.clone(),
                locators: Vec::new(),
            }),
        ]);
    }
    let (Some(name), Some(prefix)) = (&args.srv6_locator, args.srv6_prefix) else {
        return Ok(Vec::new());
    };
    let end_x = args
        .srv6_end_x
        .iter()
        .map(|s| {
            let mut parts = s.split('=');
            let (Some(interface), Some(nh)) = (parts.next(), parts.next()) else {
                anyhow::bail!("--srv6-end-x {s:?}: expected <interface>=<address>");
            };
            let function = parts.next().map(str::parse).transpose();
            Ok(nos_proto::Srv6EndX {
                interface: interface.to_string(),
                next_hop: nh.parse().with_context(|| format!("--srv6-end-x {s:?}"))?,
                function: function.with_context(|| format!("--srv6-end-x {s:?}"))?,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let behavior = if args.srv6_usid {
        nos_proto::Srv6LocatorBehavior::Usid
    } else {
        nos_proto::Srv6LocatorBehavior::Standard
    };
    let mut locators = vec![nos_proto::Srv6Locator {
        name: name.clone(),
        prefix,
        block_len: args.srv6_block_len,
        node_len: args.srv6_node_len,
        function_len: None,
        argument_len: None,
        end: args.srv6_end,
        end_x,
        behavior,
        algorithm: 0,
    }];
    if let Some(s) = &args.srv6_flex {
        let bad = || format!("--srv6-flex {s:?}: expected <algorithm>=<prefix>");
        let (algorithm, prefix) = s.split_once('=').with_context(bad)?;
        locators.push(nos_proto::Srv6Locator {
            name: format!("{name}-flex"),
            prefix: prefix.parse().with_context(bad)?,
            algorithm: algorithm.parse().with_context(bad)?,
            end: true,
            end_x: Vec::new(),
            ..locators[0].clone()
        });
    }
    Ok(vec![
        ConfigOp::RoutingTable(RoutingTableOp::Ensure {
            name: args.routing_table.clone(),
        }),
        ConfigOp::RoutingTable(RoutingTableOp::SetSrv6Locators {
            name: args.routing_table.clone(),
            locators,
        }),
    ])
}

fn sr_list(spec: &str) -> anyhow::Result<nos_proto::schema::SrSegmentList> {
    let (name, list) = spec
        .split_once('=')
        .context("expected <name>=<kind>:<value>,..")?;
    let (name, block) = name
        .split_once('/')
        .map_or((name, None), |(n, b)| (n, Some(b)));
    let mut segments = Vec::new();
    for (seq, s) in (1u32..).map(|n| n * 10).zip(list.split(',')) {
        let mut segment = nos_proto::schema::SrSegment {
            seq,
            ..Default::default()
        };
        match s.split_once(':').context("expected <kind>:<value>")? {
            ("prefix", v) => {
                let (p, a) = v.split_once('@').map_or((v, None), |(p, a)| (p, Some(a)));
                segment.prefix = Some(p.parse()?);
                segment.algorithm = a.map(str::parse).transpose()?;
            }
            ("label", v) => segment.label = Some(v.parse()?),
            ("sid", v) => segment.sid = Some(v.parse()?),
            ("usid", v) => segment.usid = Some(v.parse()?),
            (kind, _) => anyhow::bail!("unknown segment kind {kind:?}"),
        }
        segments.push(segment);
    }
    Ok(nos_proto::schema::SrSegmentList {
        name: name.to_string(),
        segments,
        usid_block_length: block.map(str::parse).transpose()?,
    })
}

fn link_state_source(spec: &str) -> anyhow::Result<nos_proto::BgpLinkStateSource> {
    let parts: Vec<&str> = spec.split(':').collect();
    let [name, protocol, igp_instance, id] = parts[..] else {
        bail!("not <name>:<protocol>:<igp instance>:<identifier>");
    };
    Ok(nos_proto::BgpLinkStateSource {
        name: name.into(),
        protocol: match protocol {
            "isis" => nos_proto::LinkStateProtocol::Isis,
            "ospf" => nos_proto::LinkStateProtocol::Ospf,
            "ospfv3" => nos_proto::LinkStateProtocol::Ospfv3,
            other => bail!("unknown protocol {other:?}"),
        },
        igp_instance: igp_instance.into(),
        instance_id: id.parse()?,
    })
}

fn sr_policy(spec: &str) -> anyhow::Result<nos_proto::schema::SrPolicy> {
    let mut words = spec.split(',');
    let mut policy = nos_proto::schema::SrPolicy {
        name: words.next().unwrap_or_default().to_string(),
        ..Default::default()
    };
    for w in words {
        match w.split_once('=') {
            None if w == "drop" => policy.drop_upon_invalid = true,
            Some(("color", v)) => policy.color = v.parse()?,
            Some(("endpoint", v)) => policy.endpoint = Some(v.parse()?),
            Some(("binding-sid", v)) => policy.binding_sid = Some(v.parse()?),
            Some(("path", v)) => {
                let (preference, v) = v.split_once(':').context("expected <preference>:..")?;
                let mut path = nos_proto::schema::SrCandidatePath {
                    preference: preference.parse()?,
                    ..Default::default()
                };
                if let Some(a) = v.strip_prefix('@') {
                    path.algorithm = Some(a.parse()?);
                } else {
                    for l in v.split('+') {
                        let (name, weight) = l.split_once('*').unwrap_or((l, "1"));
                        path.segment_lists.push(nos_proto::schema::SrWeightedList {
                            name: name.to_string(),
                            weight: weight.parse()?,
                        });
                    }
                }
                policy.candidate_paths.push(path);
            }
            _ => anyhow::bail!("unknown word {w:?}"),
        }
    }
    Ok(policy)
}

/// `--sr-segment-list`, `--sr-policy`, `--sr-on-demand`: the whole
/// `segment-routing` section of `--routing-table` (#2059).
fn sr_ops(args: &Args) -> anyhow::Result<Vec<ConfigOp>> {
    let mut segment_routing = nos_proto::schema::TableSegmentRouting::default();
    for s in &args.sr_segment_list {
        let list = sr_list(s).with_context(|| format!("--sr-segment-list {s:?}"))?;
        segment_routing.segment_lists.push(list);
    }
    for s in &args.sr_policy {
        let policy = sr_policy(s).with_context(|| format!("--sr-policy {s:?}"))?;
        segment_routing.policies.push(policy);
    }
    for s in &args.sr_on_demand {
        let bad = || format!("--sr-on-demand {s:?}: expected <colour>=<algorithm>");
        let (color, algorithm) = s.split_once('=').with_context(bad)?;
        segment_routing
            .on_demand
            .push(nos_proto::schema::SrOnDemand {
                color: color.parse().with_context(bad)?,
                algorithm: algorithm.parse().with_context(bad)?,
            });
    }
    if segment_routing == nos_proto::schema::TableSegmentRouting::default() && !args.sr_clear {
        return Ok(Vec::new());
    }
    Ok(vec![
        ConfigOp::RoutingTable(RoutingTableOp::Ensure {
            name: args.routing_table.clone(),
        }),
        ConfigOp::RoutingTable(RoutingTableOp::SetSegmentRouting {
            name: args.routing_table.clone(),
            segment_routing,
        }),
    ])
}

fn vpn_table_ops(args: &Args) -> Vec<ConfigOp> {
    let name = || args.vpn_table.clone();
    let op = |o| ConfigOp::RoutingTable(o);
    if args.vpn_clear {
        return vec![
            op(RoutingTableOp::Ensure { name: name() }),
            op(RoutingTableOp::ClearVpn { name: name() }),
        ];
    }
    let Some(rd) = &args.vpn_rd else {
        return Vec::new();
    };
    vec![
        op(RoutingTableOp::Ensure { name: name() }),
        op(RoutingTableOp::SetVpn {
            name: name(),
            vpn: nos_proto::RoutingTableVpn {
                srv6_locator: args.vpn_srv6_locator.clone(),
                rd: Some(rd.clone()),
                route_targets_import: args.vpn_rt_import.clone(),
                route_targets_export: args.vpn_rt_export.clone(),
                bgp_instance: Some(
                    args.vpn_bgp_instance
                        .clone()
                        .unwrap_or_else(|| args.bgp_instance.clone()),
                ),
                label: args.vpn_label,
                site_of_origin: args.vpn_site_of_origin.clone(),
            },
        }),
    ]
}

/// `<transit-area>:<router-id>`, as `--ospf-virtual-link`/`--ospf-clear-virtual-link` take it.
fn virtual_link_spec(flag: &str, spec: &str) -> anyhow::Result<(Ipv4Addr, Ipv4Addr)> {
    let (area, router) = spec
        .split_once(':')
        .with_context(|| format!("{flag}: expected <transit-area>:<router-id>"))?;
    let area_id: Ipv4Addr = area
        .parse()
        .with_context(|| format!("{flag}: bad area {area:?}"))?;
    let router_id: Ipv4Addr = router
        .parse()
        .with_context(|| format!("{flag}: bad router id {router:?}"))?;
    Ok((area_id, router_id))
}

/// Label of the admin key holding `--bfd-auth`'s secret (#510): derived from
/// the profile, so re-provisioning a new secret rotates it in place.
/// Label of the admin key holding `--sbfd-reflector-auth`'s secret.
const SBFD_REFLECTOR_KEY_LABEL: &str = "sbfd-reflector";
/// Label of the admin key holding `--sbfd-auth`'s secret.
const SBFD_KEY_LABEL: &str = "sbfd-initiator";

/// `--sbfd-reflector-auth` as the reflector stores it (secret swapped for its label).
fn reflector_auth(a: &nos_proto::schema::BfdAuth) -> nos_proto::schema::SbfdReflectorKey {
    nos_proto::schema::SbfdReflectorKey {
        key_id: a.key_id,
        method: a.method,
        key: SBFD_REFLECTOR_KEY_LABEL.to_string(),
    }
}

/// `--sbfd-auth` as the `sb` profile stores it.
fn sbfd_auth(a: &nos_proto::schema::BfdAuth) -> nos_proto::schema::BfdAuth {
    nos_proto::schema::BfdAuth {
        key: SBFD_KEY_LABEL.to_string(),
        ..a.clone()
    }
}

fn bfd_key_label() -> String {
    format!("bfd-{BFD_PROFILE}")
}

/// `--bfd-auth` as the profile stores it: the flag's secret swapped for the
/// label of the key `build_ops` creates.
fn labelled_bfd_auth(a: &nos_proto::schema::BfdAuth) -> nos_proto::schema::BfdAuth {
    nos_proto::schema::BfdAuth {
        key: bfd_key_label(),
        ..a.clone()
    }
}

/// `--bfd-auth <method>:<key-id>:<secret>`.
fn parse_bfd_auth(s: &str) -> Result<nos_proto::schema::BfdAuth, String> {
    use nos_proto::schema::{BfdAuth, BfdAuthMethod as M};
    let mut it = s.splitn(3, ':');
    let (Some(m), Some(id), Some(key)) = (it.next(), it.next(), it.next()) else {
        return Err("expected <method>:<key-id>:<secret>".into());
    };
    let method = match m {
        "simple-password" => M::SimplePassword,
        "keyed-md5" => M::KeyedMd5,
        "meticulous-md5" => M::MeticulousMd5,
        "keyed-sha1" => M::KeyedSha1,
        "meticulous-sha1" => M::MeticulousSha1,
        _ => return Err(format!("unknown method {m:?}")),
    };
    Ok(BfdAuth {
        key_id: id.parse().map_err(|e| format!("key id: {e}"))?,
        method,
        key: key.into(),
    })
}

/// `--bfd-echo-mode <affiliated|unaffiliated|disabled>`.
fn parse_echo_mode(s: &str) -> Result<nos_proto::schema::EchoMode, String> {
    use nos_proto::schema::EchoMode;
    match s {
        "affiliated" => Ok(EchoMode::Affiliated),
        "unaffiliated" => Ok(EchoMode::Unaffiliated),
        "disabled" => Ok(EchoMode::Disabled),
        _ => Err(format!(
            "expected affiliated, unaffiliated or disabled, got {s:?}"
        )),
    }
}

/// The profile `--bfd-static` creates and references.
pub const BFD_PROFILE: &str = "fast";

/// The `stp-port-profile` `--port-aggregate-esi` creates (`edge-port admin`,
/// `bpdu-guard`) and attaches to the aggregate: a commit with an ESI
/// aggregate is refused without one (#317) unless spanning tree is disabled.
pub const STP_GUARD_PROFILE: &str = "esi-guard";

/// The `stp-port-profile` `--stp-profile-interface` creates and attaches (#320).
pub const STP_PROT_PROFILE: &str = "e2e-prot";

/// The S-BFD initiator profile `--sbfd-static-route` creates and references.
pub const SBFD_PROFILE: &str = "sb";

/// The spanning-tree half of `bfd_paths` (mode, priority, MST, the ESI guard
/// and the `--stp-profile-*` profile), split out for length (#425).
fn stp_paths(args: &Args) -> Vec<(Vec<String>, Option<String>)> {
    let mut v = vec![(
        vec!["spanning-tree".to_string(), "mode".to_string()],
        Some(format!("\"{:?}\"", stp_mode(args))),
    )];
    if let Some(p) = args.stp_priority {
        v.push((
            vec!["spanning-tree".to_string(), "priority".to_string()],
            Some(p.to_string()),
        ));
    }
    if let Some(f) = args.stp_force_version {
        let f: nos_proto::schema::StpForceVersion = f.into();
        v.push((
            vec!["spanning-tree".to_string(), "force-version".to_string()],
            Some(format!("\"{f:?}\"")),
        ));
    }
    v.extend(mst_paths(args));
    if let (Some(agg), true) = (
        &args.port_aggregate,
        args.port_aggregate_esi.is_some() || args.port_aggregate_esi_auto,
    ) {
        let guard = |field: &str| {
            vec![
                "stp-port-profile".to_string(),
                STP_GUARD_PROFILE.to_string(),
                field.to_string(),
            ]
        };
        v.extend([
            (guard("edge-port"), Some("\"Admin\"".to_string())),
            (guard("bpdu-guard"), Some("true".to_string())),
            (
                vec![
                    "port-aggregate".to_string(),
                    agg.clone(),
                    "stp-port-profile".to_string(),
                ],
                Some(format!("\"{STP_GUARD_PROFILE}\"")),
            ),
        ]);
    }
    if let Some(iface) = &args.stp_profile_interface {
        for f in &args.stp_profile_field {
            let (field, value) = f.split_once('=').unwrap_or((f, ""));
            v.push((
                vec![
                    "stp-port-profile".to_string(),
                    STP_PROT_PROFILE.to_string(),
                    field.to_string(),
                ],
                (!value.is_empty()).then(|| value.to_string()),
            ));
        }
        for (id, cost) in args
            .stp_profile_mst_cost
            .iter()
            .filter_map(|f| f.split_once(':'))
        {
            v.push((
                vec![
                    "stp-port-profile".to_string(),
                    STP_PROT_PROFILE.to_string(),
                    "mst-instance".to_string(),
                    id.to_string(),
                    "cost".to_string(),
                ],
                Some(cost.to_string()),
            ));
        }
        v.push((
            vec![
                "interface".to_string(),
                iface.clone(),
                "stp-port-profile".to_string(),
            ],
            (!args.stp_profile_detach).then(|| format!("\"{STP_PROT_PROFILE}\"")),
        ));
    }
    v
}

/// The `RaProfile` the `--ra-*` flags describe, `None` without `--ra-profile`.
fn ra_profile_from_args(args: &Args) -> Option<nos_proto::schema::RaProfile> {
    let name = args.ra_profile.clone()?;
    let mut p = nos_proto::schema::RaProfile {
        name,
        managed: args.ra_managed,
        other_config: args.ra_other_config,
        min_interval: args.ra_min_interval,
        ..Default::default()
    };
    if let Some(m) = args.ra_max_interval {
        p.max_interval = m;
    }
    if args.ra_high_preference {
        p.preference = nos_proto::schema::RaPreference::High;
    }
    p.router_lifetime = args.ra_router_lifetime;
    p.prefixes = args
        .ra_prefix
        .iter()
        .map(|&prefix| nos_proto::schema::RaPrefix {
            prefix,
            ..Default::default()
        })
        .collect();
    p.rdnss = args
        .ra_rdnss
        .iter()
        .map(|&address| nos_proto::schema::RaRdnss {
            address,
            lifetime: None,
        })
        .collect();
    Some(p)
}

/// The whole `--ra-profile` as one path edit (replaces it when it exists).
fn ra_paths(args: &Args) -> Vec<(Vec<String>, Option<String>)> {
    ra_profile_from_args(args)
        .map(|p| {
            let json = serde_json::to_string(&p).expect("profile serializes");
            (vec!["ra-profile".to_string(), p.name], Some(json))
        })
        .into_iter()
        .collect()
}

/// [`ra_paths`] applied straight to a local `Config`.
fn apply_ra(args: &Args, config: &mut nos_proto::Config) {
    if let Some(p) = ra_profile_from_args(args) {
        config.ra_profiles.retain(|o| o.name != p.name);
        config.ra_profiles.push(p);
    }
}

/// The S-BFD initiator profile and its static-route references, split out of
/// `bfd_paths` for length (#425).
fn sbfd_static_paths(args: &Args) -> Vec<(Vec<String>, Option<String>)> {
    if args.sbfd_static_route.is_empty() {
        return Vec::new();
    }
    let mut v = Vec::new();
    let sb = |field: &str| {
        vec![
            "bfd-profile".to_string(),
            SBFD_PROFILE.to_string(),
            field.to_string(),
        ]
    };
    let ms = args.bfd_interval_ms.to_string();
    v.extend([
        (
            sb("mode"),
            Some(
                serde_json::to_string(&nos_proto::schema::BfdMode::Sbfd)
                    .expect("BfdMode serializes"),
            ),
        ),
        (sb("min-tx-interval"), Some(ms.clone())),
        (sb("min-rx-interval"), Some(ms)),
    ]);
    if let Some(d) = args.sbfd_remote_discriminator {
        v.push((sb("sbfd-remote-discriminator"), Some(format!("\"{d}\""))));
    }
    if args.sbfd_auth.is_some() || args.no_sbfd_auth {
        v.push((
            sb("auth"),
            args.sbfd_auth
                .as_ref()
                .map(|a| serde_json::to_string(&sbfd_auth(a)).expect("BfdAuth serializes")),
        ));
    }
    for subnet in &args.sbfd_static_route {
        v.push((
            vec![
                "static-routing-instance".to_string(),
                args.static_routing_instance.clone(),
                "route".to_string(),
                subnet.to_string(),
                "bfd".to_string(),
            ],
            Some(format!("\"{SBFD_PROFILE}\"")),
        ));
    }
    v
}

fn parse_extra_gateway(s: &str) -> Result<(IpNet, Vec<IpAddr>), String> {
    let (subnet, gws) = s
        .split_once('=')
        .ok_or("expected <subnet>=<gateway>[,...]")?;
    let gws = gws
        .split(',')
        .map(|g| g.parse::<IpAddr>().map_err(|e| format!("{g}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((subnet.parse::<IpNet>().map_err(|e| e.to_string())?, gws))
}

fn parse_extra_interface(s: &str) -> Result<(IpAddr, String), String> {
    let (gw, iface) = s.split_once('=').ok_or("expected <gateway>=<interface>")?;
    Ok((
        gw.parse::<IpAddr>().map_err(|e| e.to_string())?,
        iface.to_string(),
    ))
}

/// The `--static-extra-interface` of `gateway`, as a JSON field.
fn extra_interface_json(args: &Args, gateway: IpAddr) -> String {
    args.static_extra_interface
        .iter()
        .find(|(g, _)| *g == gateway)
        .map_or_default(|(_, i)| format!(r#","interface":"{i}""#))
}

/// `--static-extra-gateway` as path edits creating `next-hops` elements.
fn static_extra_gateway_paths(args: &Args) -> Vec<(Vec<String>, Option<String>)> {
    let mut v = Vec::new();
    let add = args.static_extra_gateway.iter().map(|e| (e, true));
    let del = args.remove_static_extra_gateway.iter().map(|e| (e, false));
    for ((subnet, gws), add) in add.chain(del) {
        for g in gws {
            v.push((
                vec![
                    "static-routing-instance".to_string(),
                    args.static_routing_instance.clone(),
                    "route".to_string(),
                    subnet.to_string(),
                    "next-hops".to_string(),
                    g.to_string(),
                ],
                add.then(|| format!(r#"{{"gateway":"{g}"{}}}"#, extra_interface_json(args, *g))),
            ));
        }
    }
    v
}

/// `--static-distance`/`--static-tag`/`--static-interface`/`--static-blackhole`
/// as path edits on every `--static-route` (no `ConfigOp` carries them).
fn static_route_field_paths(args: &Args) -> Vec<(Vec<String>, Option<String>)> {
    let mut v = Vec::new();
    for subnet in &args.static_route {
        let mut field = |name: &str, value: String| {
            v.push((
                vec![
                    "static-routing-instance".to_string(),
                    args.static_routing_instance.clone(),
                    "route".to_string(),
                    subnet.to_string(),
                    name.to_string(),
                ],
                Some(value),
            ));
        };
        if let Some(d) = args.static_distance {
            field("distance", d.to_string());
        }
        if let Some(t) = args.static_tag {
            field("tag", t.to_string());
        }
        if let Some(i) = &args.static_interface {
            field("interface", format!("\"{i}\""));
        }
        if args.static_blackhole {
            field("blackhole", "true".to_string());
        }
    }
    v
}

/// `EditTransactionPath` edits for `--bfd-static`: `ConfigOp` has no variant
/// for a profile's intervals or a route's `bfd` reference, so these go in
/// through the generic path edit after the ops.
pub fn bfd_paths(args: &Args) -> Vec<(Vec<String>, Option<String>)> {
    let mut v = stp_paths(args);
    v.extend(ra_paths(args));
    v.extend(lldp_med::paths(args));
    if args.bfd_bgp || args.no_bfd_bgp {
        v.push((
            vec![
                "bgp-instance".to_string(),
                args.bgp_instance.clone(),
                "peer-group".to_string(),
                args.peer_group.clone(),
                "bfd".to_string(),
            ],
            args.bfd_bgp.then(|| format!("\"{BFD_PROFILE}\"")),
        ));
    }
    for (version, instance, area, profile, on, off) in [
        (
            "ospf",
            &args.ospf_instance,
            args.ospf_area,
            &args.ospf_profile,
            args.ospf_bfd,
            args.no_ospf_bfd,
        ),
        (
            "ospfv3",
            &args.ospfv3_instance,
            args.ospfv3_area,
            &args.ospfv3_profile,
            args.ospfv3_bfd,
            args.no_ospfv3_bfd,
        ),
    ] {
        if let (true, Some(instance), Some(area), Some(profile)) =
            (on || off, instance, area, profile)
        {
            v.push((
                vec![
                    format!("{version}-instance"),
                    instance.clone(),
                    "area".to_string(),
                    area.to_string(),
                    "profile".to_string(),
                    profile.clone(),
                    "bfd".to_string(),
                ],
                on.then(|| format!("\"{BFD_PROFILE}\"")),
            ));
        }
    }
    if args.bfd_auth.is_some() || args.no_bfd_auth {
        v.push((
            vec![
                "bfd-profile".to_string(),
                BFD_PROFILE.to_string(),
                "auth".to_string(),
            ],
            args.bfd_auth
                .as_ref()
                .map(|a| serde_json::to_string(&labelled_bfd_auth(a)).expect("BfdAuth serializes")),
        ));
    }
    v.extend(sbfd_static_paths(args));
    if args.sbfd_reflector_auth.is_some() || args.no_sbfd_reflector_auth {
        let keys: Vec<_> = args
            .sbfd_reflector_auth
            .iter()
            .map(reflector_auth)
            .collect();
        v.push((
            vec!["sbfd-reflector".to_string(), "auth".to_string()],
            Some(serde_json::to_string(&keys).expect("BfdAuth serializes")),
        ));
    }
    v.extend(static_route_field_paths(args));
    v.extend(static_extra_gateway_paths(args));
    if !args.sbfd_reflector.is_empty() || args.no_sbfd_reflector {
        v.push((
            vec!["sbfd-reflector".to_string(), "discriminator".to_string()],
            Some(serde_json::to_string(&args.sbfd_reflector).expect("addresses serialize")),
        ));
    }
    if !args.wants_bfd_profile() {
        return v;
    }
    let profile = |field: &str| {
        vec![
            "bfd-profile".to_string(),
            BFD_PROFILE.to_string(),
            field.to_string(),
        ]
    };
    let ms = args.bfd_interval_ms.to_string();
    v.extend([
        (profile("min-tx-interval"), Some(ms.clone())),
        (profile("min-rx-interval"), Some(ms)),
    ]);
    if let Some(m) = args.bfd_echo_mode {
        v.push((
            profile("echo-mode"),
            Some(serde_json::to_string(&m).expect("EchoMode serializes")),
        ));
    }
    if args.bfd_demand || args.no_bfd_demand {
        v.push((profile("demand"), Some(args.bfd_demand.to_string())));
    }
    if let Some(ms) = args.bfd_echo_interval {
        v.push((profile("echo-interval"), Some(ms.to_string())));
    }
    if let Some(n) = args.bfd_padded_pdu_size {
        v.push((profile("padded-pdu-size"), Some(n.to_string())));
    }
    for subnet in args.static_route.iter().filter(|_| args.bfd_static) {
        v.push((
            vec![
                "static-routing-instance".to_string(),
                args.static_routing_instance.clone(),
                "route".to_string(),
                subnet.to_string(),
                "bfd".to_string(),
            ],
            Some(format!("\"{BFD_PROFILE}\"")),
        ));
    }
    v
}

/// The path edits of `--stp-region`, `--stp-mst-instance` and
/// `--stp-domain-instance` (flags are `A:B`; a malformed one is skipped).
fn mst_paths(args: &Args) -> Vec<(Vec<String>, Option<String>)> {
    let st = |rest: &[&str]| -> Vec<String> {
        std::iter::once("spanning-tree")
            .chain(rest.iter().copied())
            .map(str::to_string)
            .collect()
    };
    let mut v = Vec::new();
    if let Some((name, rev)) = args.stp_region.as_deref().and_then(|r| r.rsplit_once(':')) {
        v.push((st(&["region", "name"]), Some(format!("\"{name}\""))));
        v.push((st(&["region", "revision"]), Some(rev.to_string())));
    }
    for (id, prio) in args
        .stp_mst_instance
        .iter()
        .filter_map(|f| f.split_once(':'))
    {
        v.push((
            st(&["mst-instance", id, "priority"]),
            Some(prio.to_string()),
        ));
    }
    for id in &args.stp_delete_mst_instance {
        v.push((st(&["mst-instance", id]), None));
    }
    for (bd, id) in args
        .stp_domain_instance
        .iter()
        .filter_map(|f| f.split_once(':'))
    {
        v.push((
            ["broadcast-domain", bd, "stp-instance"]
                .map(str::to_string)
                .to_vec(),
            Some(id.to_string()),
        ));
    }
    for (bd, prio) in args
        .stp_domain_priority
        .iter()
        .filter_map(|f| f.split_once(':'))
    {
        v.push((
            ["broadcast-domain", bd, "stp-priority"]
                .map(str::to_string)
                .to_vec(),
            Some(prio.to_string()),
        ));
    }
    for f in &args.stp_member_cost {
        let mut it = f.splitn(3, ':');
        if let (Some(sp), Some(bd), Some(cost)) = (it.next(), it.next(), it.next()) {
            v.push((
                ["switching-profile", sp, "member", bd, "stp-cost"]
                    .map(str::to_string)
                    .to_vec(),
                Some(cost.to_string()),
            ));
        }
    }
    v
}

/// `--stp-mode`, `disabled` when unset (see `Args::stp_mode`).
fn stp_mode(args: &Args) -> nos_proto::StpMode {
    args.stp_mode
        .map_or(nos_proto::StpMode::Disabled, Into::into)
}

/// One `--stp-profile-field name=json` on `p`: the kebab-case name is the
/// REST/CLI field, an empty value deletes it. Panics on a malformed flag (a
/// test fixture).
fn set_profile_field(p: &mut nos_proto::schema::StpPortProfile, flag: &str) {
    let (field, value) = flag.split_once('=').unwrap_or((flag, ""));
    let mut json = serde_json::to_value(&*p).expect("profile serializes");
    json[field.replace('-', "_")] = if value.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(value).expect("--stp-profile-field value is JSON")
    };
    *p = serde_json::from_value(json).expect("profile field has the right type");
}

/// [`mst_paths`] applied straight to a local `Config`.
fn apply_mst(args: &Args, config: &mut nos_proto::Config) {
    let st = &mut config.spanning_tree;
    if let Some((name, rev)) = args.stp_region.as_deref().and_then(|r| r.rsplit_once(':')) {
        st.region.name = name.to_string();
        st.region.revision = rev.parse().unwrap_or_default();
    }
    for (id, prio) in args
        .stp_mst_instance
        .iter()
        .filter_map(|f| f.split_once(':'))
    {
        let (Ok(id), Ok(priority)) = (id.parse(), prio.parse()) else {
            continue;
        };
        match st.mst_instances.iter_mut().find(|m| m.id == id) {
            Some(m) => m.priority = priority,
            None => st
                .mst_instances
                .push(nos_proto::schema::MstInstance { id, priority }),
        }
    }
    for id in args
        .stp_delete_mst_instance
        .iter()
        .filter_map(|i| i.parse::<u16>().ok())
    {
        st.mst_instances.retain(|m| m.id != id);
    }
    for (bd, id) in args
        .stp_domain_instance
        .iter()
        .filter_map(|f| f.split_once(':'))
    {
        for d in config.broadcast_domains.iter_mut().filter(|d| d.name == bd) {
            d.stp_instance = id.parse().ok();
        }
    }
    for (bd, prio) in args
        .stp_domain_priority
        .iter()
        .filter_map(|f| f.split_once(':'))
    {
        for d in config.broadcast_domains.iter_mut().filter(|d| d.name == bd) {
            d.stp_priority = prio.parse().ok();
        }
    }
    for f in &args.stp_member_cost {
        let mut it = f.splitn(3, ':');
        if let (Some(sp), Some(bd), Some(cost)) = (it.next(), it.next(), it.next()) {
            for p in config
                .switching_profiles
                .iter_mut()
                .filter(|p| p.name == sp)
            {
                for m in p.members.iter_mut().filter(|m| m.broadcast_domain == bd) {
                    m.stp_cost = cost.parse().ok();
                }
            }
        }
    }
}

/// The spanning-tree half of `apply_bfd`, split out for length (#425).
fn apply_stp(args: &Args, config: &mut nos_proto::Config) {
    config.spanning_tree.mode = stp_mode(args);
    if let Some(p) = args.stp_priority {
        config.spanning_tree.priority = p;
    }
    if let Some(f) = args.stp_force_version {
        config.spanning_tree.force_version = Some(f.into());
    }
    apply_mst(args, config);
    if let (Some(agg), true) = (
        &args.port_aggregate,
        args.port_aggregate_esi.is_some() || args.port_aggregate_esi_auto,
    ) {
        for p in config
            .stp_port_profiles
            .iter_mut()
            .filter(|p| p.name == STP_GUARD_PROFILE)
        {
            p.edge_port = nos_proto::schema::EdgePort::Admin;
            p.bpdu_guard = true;
        }
        for a in config.port_aggregates.iter_mut().filter(|a| &a.name == agg) {
            a.stp_port_profile = Some(STP_GUARD_PROFILE.to_string());
        }
    }
    if let Some(iface) = &args.stp_profile_interface {
        for p in config
            .stp_port_profiles
            .iter_mut()
            .filter(|p| p.name == STP_PROT_PROFILE)
        {
            for f in &args.stp_profile_field {
                set_profile_field(p, f);
            }
            for (id, cost) in args
                .stp_profile_mst_cost
                .iter()
                .filter_map(|f| f.split_once(':'))
            {
                let (Ok(id), Ok(cost)) = (id.parse(), cost.parse()) else {
                    continue;
                };
                match p.mst_instances.iter_mut().find(|m| m.id == id) {
                    Some(m) => m.cost = Some(cost),
                    None => p.mst_instances.push(nos_proto::schema::StpPortMstInstance {
                        id,
                        cost: Some(cost),
                        ..Default::default()
                    }),
                }
            }
        }
        for i in config.interfaces.iter_mut().filter(|i| &i.name == iface) {
            i.stp_port_profile = (!args.stp_profile_detach).then(|| STP_PROT_PROFILE.to_string());
        }
    }
}

/// The OSPF/OSPFv3 `bfd` attach of `apply_bfd`, split out for length (#425).
fn apply_igp_bfd(args: &Args, config: &mut nos_proto::Config) {
    for i in config
        .ospf_instances
        .iter_mut()
        .filter(|i| args.ospf_instance.as_ref() == Some(&i.name))
    {
        for a in i
            .areas
            .iter_mut()
            .filter(|a| args.ospf_area == Some(a.area_id))
        {
            for p in a
                .profiles
                .iter_mut()
                .filter(|p| args.ospf_profile.as_ref() == Some(&p.name))
            {
                if args.ospf_bfd {
                    p.bfd = Some(BFD_PROFILE.to_string());
                } else if args.no_ospf_bfd {
                    p.bfd = None;
                }
            }
        }
    }
    for i in config
        .ospfv3_instances
        .iter_mut()
        .filter(|i| args.ospfv3_instance.as_ref() == Some(&i.name))
    {
        for a in i
            .areas
            .iter_mut()
            .filter(|a| args.ospfv3_area == Some(a.area_id))
        {
            for p in a
                .profiles
                .iter_mut()
                .filter(|p| args.ospfv3_profile.as_ref() == Some(&p.name))
            {
                if args.ospfv3_bfd {
                    p.bfd = Some(BFD_PROFILE.to_string());
                } else if args.no_ospfv3_bfd {
                    p.bfd = None;
                }
            }
        }
    }
}

/// `static_route_field_paths` applied straight to a local `Config`.
fn apply_static_route_fields(args: &Args, config: &mut nos_proto::Config) {
    for i in config
        .static_routing_instances
        .iter_mut()
        .filter(|i| i.name == args.static_routing_instance)
    {
        for (subnet, gws) in &args.remove_static_extra_gateway {
            for r in i.routes.iter_mut().filter(|r| r.subnet == *subnet) {
                r.next_hops.retain(|h| !gws.contains(&h.gateway));
            }
        }
        for r in i
            .routes
            .iter_mut()
            .filter(|r| args.static_route.contains(&r.subnet))
        {
            if args.static_distance.is_some() {
                r.distance = args.static_distance;
            }
            if args.static_tag.is_some() {
                r.tag = args.static_tag;
            }
            if args.static_interface.is_some() {
                r.interface.clone_from(&args.static_interface);
            }
            if args.static_blackhole {
                r.blackhole = true;
            }
            for (_, gws) in args
                .static_extra_gateway
                .iter()
                .filter(|(s, _)| *s == r.subnet)
            {
                r.next_hops.extend(gws.iter().map(|&gateway| {
                    nos_proto::StaticNextHop {
                        gateway,
                        interface: args
                            .static_extra_interface
                            .iter()
                            .find(|(g, _)| *g == gateway)
                            .map(|(_, i)| i.clone()),
                        ..Default::default()
                    }
                }));
            }
        }
    }
}

/// `bfd_paths` applied straight to a local `Config` (the e2e harness edits
/// one in place instead of sending path edits).
pub fn apply_bfd(args: &Args, config: &mut nos_proto::Config) {
    apply_stp(args, config);
    apply_ra(args, config);
    lldp_med::apply(args, config);
    apply_acl(args, config);
    for i in config
        .bgp_instances
        .iter_mut()
        .filter(|i| i.name == args.bgp_instance)
    {
        for g in i
            .peer_groups
            .iter_mut()
            .filter(|g| g.name == args.peer_group)
        {
            if args.bfd_bgp {
                g.bfd = Some(BFD_PROFILE.to_string());
            } else if args.no_bfd_bgp {
                g.bfd = None;
            }
        }
    }
    apply_igp_bfd(args, config);
    if args.bfd_auth.is_some() || args.no_bfd_auth {
        for p in config
            .bfd_profiles
            .iter_mut()
            .filter(|p| p.name == BFD_PROFILE)
        {
            p.auth = args.bfd_auth.as_ref().map(labelled_bfd_auth);
        }
    }
    if !args.sbfd_static_route.is_empty() {
        for p in config
            .bfd_profiles
            .iter_mut()
            .filter(|p| p.name == SBFD_PROFILE)
        {
            p.mode = nos_proto::schema::BfdMode::Sbfd;
            p.min_tx_interval = args.bfd_interval_ms;
            p.min_rx_interval = args.bfd_interval_ms;
            if let Some(d) = args.sbfd_remote_discriminator {
                p.sbfd_remote_discriminator = Some(d);
            }
            if args.sbfd_auth.is_some() || args.no_sbfd_auth {
                p.auth = args.sbfd_auth.as_ref().map(sbfd_auth);
            }
        }
        for i in config
            .static_routing_instances
            .iter_mut()
            .filter(|i| i.name == args.static_routing_instance)
        {
            for r in i
                .routes
                .iter_mut()
                .filter(|r| args.sbfd_static_route.contains(&r.subnet))
            {
                r.bfd = Some(SBFD_PROFILE.to_string());
            }
        }
    }
    apply_static_route_fields(args, config);
    if !args.sbfd_reflector.is_empty() || args.no_sbfd_reflector {
        config
            .sbfd_reflector
            .discriminators
            .clone_from(&args.sbfd_reflector);
    }
    if args.sbfd_reflector_auth.is_some() || args.no_sbfd_reflector_auth {
        config.sbfd_reflector.auth = args
            .sbfd_reflector_auth
            .iter()
            .map(reflector_auth)
            .collect();
    }
    if !args.wants_bfd_profile() {
        return;
    }
    for p in config
        .bfd_profiles
        .iter_mut()
        .filter(|p| p.name == BFD_PROFILE)
    {
        p.min_tx_interval = args.bfd_interval_ms;
        p.min_rx_interval = args.bfd_interval_ms;
        if let Some(m) = args.bfd_echo_mode {
            p.echo_mode = m;
        }
        if args.bfd_demand || args.no_bfd_demand {
            p.demand = args.bfd_demand;
        }
        if let Some(ms) = args.bfd_echo_interval {
            p.echo_interval = ms;
        }
        if let Some(n) = args.bfd_padded_pdu_size {
            p.padded_pdu_size = Some(n);
        }
    }
    for i in config
        .static_routing_instances
        .iter_mut()
        .filter(|i| args.bfd_static && i.name == args.static_routing_instance)
    {
        for r in i
            .routes
            .iter_mut()
            .filter(|r| args.static_route.contains(&r.subnet))
        {
            r.bfd = Some(BFD_PROFILE.to_string());
        }
    }
}

/// The `SegmentRouting` section for `--ospf-segment-routing`/`--ospf-prefix-sid`.
fn segment_routing(
    mode: Option<&str>,
    sids: &[String],
    flex: &[String],
    flex_sids: &[String],
) -> anyhow::Result<nos_proto::SegmentRouting> {
    let mut sr = nos_proto::SegmentRouting {
        enabled: mode != Some("off"),
        ..Default::default()
    };
    if let Some((start, range)) = mode.and_then(|m| m.split_once(':')) {
        sr.srgb_start = Some(start.parse()?);
        sr.srgb_range = Some(range.parse()?);
    }
    for s in sids {
        let (addr, rest) = s
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--ospf-prefix-sid needs ADDRESS=INDEX"))?;
        let mut parts = rest.split(',');
        sr.prefix_sids.push(nos_proto::OspfPrefixSid {
            prefix: format!("{addr}/32").parse()?,
            index: parts.next().unwrap_or_default().parse()?,
            no_php: parts.clone().any(|p| p == "no-php"),
            explicit_null: parts.any(|p| p == "explicit-null"),
            flex_sids: Vec::new(),
        });
    }
    for f in flex {
        sr.flex_algorithms.push(flex_algorithm(f)?);
    }
    for f in flex_sids {
        let (addr, rest) = f
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--ospf-flex-sid needs ADDRESS=ALGORITHM:INDEX"))?;
        let prefix: ipnet::Ipv4Net = format!("{addr}/32").parse()?;
        let mut parts = rest.split(',');
        let (algorithm, index) = parts
            .next()
            .and_then(|a| a.split_once(':'))
            .ok_or_else(|| anyhow::anyhow!("--ospf-flex-sid needs ADDRESS=ALGORITHM:INDEX"))?;
        let sid = sr
            .prefix_sids
            .iter_mut()
            .find(|p| p.prefix == prefix)
            .ok_or_else(|| anyhow::anyhow!("--ospf-flex-sid {addr} has no --ospf-prefix-sid"))?;
        sid.flex_sids.push(nos_proto::OspfFlexSid {
            algorithm: algorithm.parse()?,
            index: index.parse()?,
            no_php: parts.clone().any(|p| p == "no-php"),
            explicit_null: parts.any(|p| p == "explicit-null"),
        });
    }
    Ok(sr)
}

/// The `Ospfv3SegmentRouting` section for `--ospfv3-segment-routing` and friends.
fn segment_routing_v3(
    mode: Option<&str>,
    sids: &[String],
    flex: &[String],
    flex_sids: &[String],
) -> anyhow::Result<nos_proto::Ospfv3SegmentRouting> {
    let mut sr = nos_proto::Ospfv3SegmentRouting {
        enabled: mode != Some("off"),
        ..Default::default()
    };
    if let Some((start, range)) = mode.and_then(|m| m.split_once(':')) {
        sr.srgb_start = Some(start.parse()?);
        sr.srgb_range = Some(range.parse()?);
    }
    let flags = |parts: &mut std::str::Split<'_, char>| {
        let rest: Vec<&str> = parts.collect();
        (rest.contains(&"no-php"), rest.contains(&"explicit-null"))
    };
    for s in sids {
        let (addr, rest) = s
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--ospfv3-prefix-sid needs ADDRESS=INDEX"))?;
        let mut parts = rest.split(',');
        let index = parts.next().unwrap_or_default().parse()?;
        let (no_php, explicit_null) = flags(&mut parts);
        sr.prefix_sids.push(nos_proto::Ospfv3PrefixSid {
            prefix: format!("{addr}/128").parse()?,
            index,
            no_php,
            explicit_null,
            flex_sids: Vec::new(),
        });
    }
    for f in flex {
        sr.flex_algorithms.push(flex_algorithm(f)?);
    }
    for f in flex_sids {
        let (addr, rest) = f
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--ospfv3-flex-sid needs ADDRESS=ALGORITHM:INDEX"))?;
        let prefix: ipnet::Ipv6Net = format!("{addr}/128").parse()?;
        let mut parts = rest.split(',');
        let (algorithm, index) = parts
            .next()
            .and_then(|a| a.split_once(':'))
            .ok_or_else(|| anyhow::anyhow!("--ospfv3-flex-sid needs ADDRESS=ALGORITHM:INDEX"))?;
        let (no_php, explicit_null) = flags(&mut parts);
        let sid = sr
            .prefix_sids
            .iter_mut()
            .find(|p| p.prefix == prefix)
            .ok_or_else(|| {
                anyhow::anyhow!("--ospfv3-flex-sid {addr} has no --ospfv3-prefix-sid")
            })?;
        sid.flex_sids.push(nos_proto::OspfFlexSid {
            algorithm: algorithm.parse()?,
            index: index.parse()?,
            no_php,
            explicit_null,
        });
    }
    Ok(sr)
}

/// `G+G` admin group bits.
fn admin_groups(s: &str) -> anyhow::Result<Vec<u32>> {
    s.split('+')
        .filter(|g| !g.is_empty())
        .map(|g| Ok(g.parse()?))
        .collect()
}

/// A `--*-ti-lfa` value.
fn ti_lfa_mode(s: &str) -> anyhow::Result<Option<nos_proto::TiLfaMode>> {
    Ok(match s {
        "link" => Some(nos_proto::TiLfaMode::Link),
        "node" => Some(nos_proto::TiLfaMode::Node),
        "off" => None,
        other => bail!("--*-ti-lfa wants link, node or off, not '{other}'"),
    })
}

/// One `--*-flex-algorithm` value.
fn flex_algorithm(s: &str) -> anyhow::Result<nos_proto::FlexAlgorithm> {
    let mut parts = s.split(',');
    let mut f = nos_proto::FlexAlgorithm {
        id: parts.next().unwrap_or_default().parse()?,
        ..Default::default()
    };
    for p in parts {
        match p.split_once('=') {
            None => match p {
                "igp" => f.metric_type = nos_proto::FlexMetricType::Igp,
                "delay" => f.metric_type = nos_proto::FlexMetricType::Delay,
                "te" => f.metric_type = nos_proto::FlexMetricType::Te,
                "advertise" => f.advertise_definition = true,
                other => anyhow::bail!("unknown --*-flex-algorithm word '{other}'"),
            },
            Some(("priority", v)) => f.priority = Some(v.parse()?),
            Some(("exclude", v)) => f.exclude_admin_groups = admin_groups(v)?,
            Some(("include-any", v)) => f.include_any_admin_groups = admin_groups(v)?,
            Some(("include-all", v)) => f.include_all_admin_groups = admin_groups(v)?,
            Some((k, _)) => anyhow::bail!("unknown --*-flex-algorithm key '{k}'"),
        }
    }
    Ok(f)
}

/// One `l3` flag's edit of an interface's settings.
type Edit = fn(&mut nos_proto::L3Settings);

#[allow(
    clippy::too_many_lines,
    reason = "thin linear list of ConfigOps, one block per independent flag; a test fixture, not logic"
)]
pub fn build_ops(args: &Args) -> anyhow::Result<Vec<ConfigOp>> {
    acl::check(args)?;
    lldp_med::check(args)?;
    let link = args.link_interface.as_ref().unwrap_or(&args.interface);
    let mut ops = vec![ConfigOp::Interface(InterfaceOp::Ensure {
        name: args.interface.clone(),
    })];
    if link != &args.interface {
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: link.clone(),
        }));
    }
    if let Some(profile) = args.ra_profile.clone() {
        ops.push(ConfigOp::RaProfile(RaProfileOp::Ensure {
            name: profile.clone(),
        }));
        if let Some(name) = args.ra_interface.clone() {
            ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
                name: name.clone(),
            }));
            ops.push(ConfigOp::Interface(InterfaceOp::SetRaProfile {
                name,
                ra_profile: profile,
            }));
        } else {
            ops.push(ConfigOp::Subinterface(SubinterfaceOp::SetRaProfile {
                interface: args.interface.clone(),
                tag: args.subinterface_tag,
                ra_profile: profile,
            }));
        }
    } else if args.clear_ra_profile {
        if let Some(name) = args.ra_interface.clone() {
            ops.push(ConfigOp::Interface(InterfaceOp::ClearRaProfile { name }));
        } else {
            ops.push(ConfigOp::Subinterface(SubinterfaceOp::ClearRaProfile {
                interface: args.interface.clone(),
                tag: args.subinterface_tag,
            }));
        }
    }
    if args.stp_profile_interface.is_some() {
        ops.push(ConfigOp::StpPortProfile(StpPortProfileOp::Ensure {
            name: STP_PROT_PROFILE.to_string(),
        }));
    }
    if let Some(f) = lldp_med::fixture(args)? {
        ops.push(ConfigOp::LldpMedProfile(LldpMedProfileOp::Ensure {
            name: f.profile.name,
        }));
    }
    if let Some(mtu) = args.mtu {
        ops.push(ConfigOp::Interface(InterfaceOp::SetMtu {
            name: link.clone(),
            mtu,
        }));
    }
    if args.clear_mtu {
        ops.push(ConfigOp::Interface(InterfaceOp::ClearMtu {
            name: link.clone(),
        }));
    }
    if let Some(mtu) = args.subinterface_mtu {
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::SetMtu {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            mtu,
        }));
    }
    if args.clear_subinterface_mtu {
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::ClearMtu {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
        }));
    }
    if args.delete_subinterface {
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::Delete {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
        }));
    } else {
        if let Some(address) = args.remove_address6_extra {
            ops.push(ConfigOp::Subinterface(SubinterfaceOp::RemoveAddress {
                interface: args.interface.clone(),
                tag: args.subinterface_tag,
                address,
            }));
        }
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::AddAddress {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            address: args.address,
            label: None,
        }));
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::SetRoutingTable {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            routing_table: args.routing_table.clone(),
        }));
        if let Some(address) = args.address6 {
            ops.push(ConfigOp::Subinterface(SubinterfaceOp::AddAddress {
                interface: args.interface.clone(),
                tag: args.subinterface_tag,
                address,
                label: args.address6_label.clone(),
            }));
        }
        if let Some(address) = args.address6_extra {
            ops.push(ConfigOp::Subinterface(SubinterfaceOp::AddAddress {
                interface: args.interface.clone(),
                tag: args.subinterface_tag,
                address,
                label: None,
            }));
        }
    }
    ops.extend([
        ConfigOp::RoutingTable(RoutingTableOp::Ensure {
            name: args.routing_table.clone(),
        }),
        ConfigOp::RoutingTable(RoutingTableOp::SetBgpInstance {
            name: args.routing_table.clone(),
            bgp_instance: args.bgp_instance.clone(),
        }),
        ConfigOp::BgpInstance(BgpInstanceOp::Ensure {
            name: args.bgp_instance.clone(),
        }),
        ConfigOp::BgpInstance(BgpInstanceOp::SetAsn {
            name: args.bgp_instance.clone(),
            asn: args.asn,
        }),
        ConfigOp::BgpInstance(BgpInstanceOp::SetRouterId {
            name: args.bgp_instance.clone(),
            router_id: args.router_id,
        }),
        ConfigOp::BgpPeerGroup(BgpPeerGroupOp::Ensure {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
        }),
        ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetRemoteAs {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            remote_as: args.remote_as,
        }),
        ConfigOp::BgpPeerGroup(BgpPeerGroupOp::AddAddressFamily {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            af: AddressFamily::Ipv4Unicast,
        }),
        // `import_policy`/`export_policy` default to `deny-all` (see root
        // CLAUDE.md's "Default-deny rollout impact") — every router this
        // tool provisions needs both set explicitly (`accept-all` unless
        // overridden via `--import-policy`/`--export-policy`), or
        // verify-bgp.sh's phases (which predate RPL and expect every route
        // to flow unconditionally) would establish sessions but exchange
        // zero routes.
        ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetImportPolicy {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            import_policy: args.import_policy.clone(),
        }),
        ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetExportPolicy {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            export_policy: args.export_policy.clone(),
        }),
        ConfigOp::BgpPeer(BgpPeerOp::Set {
            instance: args.bgp_instance.clone(),
            remote_address: args.peer,
            peer_group: args.peer_group.clone(),
        }),
    ]);

    if let Some(policy) = &args.evpn_import_policy {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetEvpnImportPolicy {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                evpn_import_policy: policy.clone(),
            },
        ));
    }
    if let Some(policy) = &args.evpn_export_policy {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetEvpnExportPolicy {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                evpn_export_policy: policy.clone(),
            },
        ));
    }
    for (export, policy) in [
        (false, &args.flowspec_import_policy),
        (true, &args.flowspec_export_policy),
    ] {
        if let Some(policy) = policy {
            ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetFlowspecPolicy {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                export,
                policy: Some(policy.clone()),
            }));
        }
    }

    if args.wants_bfd_profile() {
        ops.push(ConfigOp::BfdProfile(BfdProfileOp::Ensure {
            name: BFD_PROFILE.to_string(),
        }));
    }
    if !args.sbfd_static_route.is_empty() {
        ops.push(ConfigOp::BfdProfile(BfdProfileOp::Ensure {
            name: SBFD_PROFILE.to_string(),
        }));
    }

    if let Some((s, _)) = args
        .static_extra_gateway
        .iter()
        .find(|(s, _)| !args.static_route.contains(s))
    {
        bail!("--static-extra-gateway {s} needs the same subnet in --static-route");
    }
    if !args.static_route.is_empty() {
        let gateway = args.static_gateway;
        if gateway.is_none() && !args.static_blackhole {
            bail!("--static-gateway is required when --static-route is set");
        }
        ops.push(ConfigOp::StaticRoutingInstance(
            StaticRoutingInstanceOp::Ensure {
                name: args.static_routing_instance.clone(),
            },
        ));
        for &subnet in &args.static_route {
            ops.push(ConfigOp::StaticRoute(StaticRouteOp::Set {
                instance: args.static_routing_instance.clone(),
                subnet,
                gateway: match (gateway, subnet) {
                    (Some(g), _) => g,
                    (None, IpNet::V4(_)) => IpAddr::from([0u8; 4]),
                    (None, IpNet::V6(_)) => IpAddr::from([0u8; 16]),
                },
            }));
        }
        ops.push(ConfigOp::RoutingTable(
            RoutingTableOp::SetStaticRoutingInstance {
                name: args.routing_table.clone(),
                static_routing_instance: args.static_routing_instance.clone(),
            },
        ));
    } else if args.redistribute
        || args.redistribute_to_ospf
        || args.redistribute_to_ospfv3
        || args.redistribute_to_isis
    {
        bail!(
            "--redistribute/--redistribute-to-ospf/--redistribute-to-ospfv3 require \
             --static-route (and --static-gateway) to also be set"
        );
    }

    if args.redistribute {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Bgp,
                policy: args.redistribute_policy.clone(),
                metric: None,
                metric_type: None,
            },
        }));
    }
    for (new, old, what) in [
        (
            args.redistribute_ospf_to_bgp,
            args.redistribute,
            "--redistribute-ospf-to-bgp/--redistribute",
        ),
        (
            args.redistribute_bgp_to_ospf,
            args.redistribute_to_ospf,
            "--redistribute-bgp-to-ospf/--redistribute-to-ospf",
        ),
        (
            args.redistribute_bgp_to_ospfv3,
            args.redistribute_to_ospfv3,
            "--redistribute-bgp-to-ospfv3/--redistribute-to-ospfv3",
        ),
    ] {
        if new && old {
            bail!("{what} are mutually exclusive (one rule per target)");
        }
    }
    if let Some(c) = args.redistribute_connected {
        let (clash, to, policy) = match c {
            ConnectedTarget::Bgp => (
                args.redistribute || args.redistribute_ospf_to_bgp,
                RedistributeTarget::Bgp,
                args.redistribute_policy.clone(),
            ),
            ConnectedTarget::Ospf => (
                args.redistribute_to_ospf || args.redistribute_bgp_to_ospf,
                RedistributeTarget::Ospf,
                args.redistribute_to_ospf_policy.clone(),
            ),
            ConnectedTarget::Ospfv3 => (
                args.redistribute_to_ospfv3 || args.redistribute_bgp_to_ospfv3,
                RedistributeTarget::Ospfv3,
                args.redistribute_to_ospfv3_policy.clone(),
            ),
        };
        if clash {
            bail!(
                "--redistribute-connected and another rule flag for the same target are \
                 mutually exclusive (one rule per target; connected replaces static)"
            );
        }
        let ospf = c == ConnectedTarget::Ospf;
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: (c == ConnectedTarget::Ospfv3)
                    .then(|| args.redistribute_to_ospfv3_instance.clone())
                    .flatten(),
                from: RedistributeSource::Connected,
                to,
                policy,
                metric: if ospf { args.redistribute_metric } else { None },
                metric_type: if ospf {
                    args.redistribute_metric_type
                } else {
                    None
                },
            },
        }));
    }
    if args.redistribute_tag.is_some()
        && !(args.redistribute_connected.is_some()
            || args.redistribute
            || args.redistribute_to_ospf
            || args.redistribute_to_ospfv3
            || args.redistribute_ospf_to_bgp
            || args.redistribute_bgp_to_ospf
            || args.redistribute_bgp_to_ospfv3)
    {
        bail!("--redistribute-tag requires a --redistribute* rule flag");
    }
    if args.redistribute_ospf_to_bgp {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: None,
                from: RedistributeSource::Ospf,
                to: RedistributeTarget::Bgp,
                policy: args.redistribute_policy.clone(),
                metric: None,
                metric_type: None,
            },
        }));
    }
    if args.redistribute_bgp_to_ospf {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: None,
                from: RedistributeSource::Bgp,
                to: RedistributeTarget::Ospf,
                policy: args.redistribute_to_ospf_policy.clone(),
                metric: args.redistribute_metric,
                metric_type: args.redistribute_metric_type,
            },
        }));
    }
    if args.redistribute_bgp_to_ospfv3 {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: args.redistribute_to_ospfv3_instance.clone(),
                from: RedistributeSource::Bgp,
                to: RedistributeTarget::Ospfv3,
                policy: args.redistribute_to_ospfv3_policy.clone(),
                metric: None,
                metric_type: None,
            },
        }));
    }
    if (args.redistribute_metric.is_some() || args.redistribute_metric_type.is_some())
        && !args.redistribute_to_ospf
        && !args.redistribute_bgp_to_ospf
        && args.redistribute_connected != Some(ConnectedTarget::Ospf)
    {
        bail!(
            "--redistribute-metric/--redistribute-metric-type require --redistribute-to-ospf \
             or --redistribute-bgp-to-ospf"
        );
    }
    if args.redistribute_to_ospf {
        if args.ospf_instance.is_none() {
            bail!("--redistribute-to-ospf requires --ospf-instance to also be set");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Ospf,
                policy: args.redistribute_to_ospf_policy.clone(),
                metric: args.redistribute_metric,
                metric_type: args.redistribute_metric_type,
            },
        }));
    }
    if args.redistribute_to_isis {
        if args.isis.isis_instance.is_none() {
            bail!("--redistribute-to-isis requires --isis-instance to also be set");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Isis,
                policy: None,
                metric: args.redistribute_metric,
                metric_type: None,
            },
        }));
    }
    if args.redistribute_to_ospfv3_instance.is_some()
        && !args.redistribute_to_ospfv3
        && !args.clear_redistribute_to_ospfv3
    {
        bail!(
            "--redistribute-to-ospfv3-instance requires --redistribute-to-ospfv3 or --clear-redistribute-to-ospfv3"
        );
    }
    if args.redistribute_to_ospfv3 {
        if args.ospfv3_instance.is_none() {
            bail!("--redistribute-to-ospfv3 requires --ospfv3-instance to also be set");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
            name: args.routing_table.clone(),
            redistribute: Redistribute {
                tag: args.redistribute_tag,
                instance: args.redistribute_to_ospfv3_instance.clone(),
                from: RedistributeSource::Static,
                to: RedistributeTarget::Ospfv3,
                policy: args.redistribute_to_ospfv3_policy.clone(),
                metric: None,
                metric_type: None,
            },
        }));
    }
    if args.clear_redistribute_to_ospfv3 {
        if args.redistribute_to_ospfv3 {
            bail!("--clear-redistribute-to-ospfv3 is mutually exclusive with --redistribute-to-ospfv3");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::ClearRedistribute {
            instance: args.redistribute_to_ospfv3_instance.clone(),
            name: args.routing_table.clone(),
            to: RedistributeTarget::Ospfv3,
        }));
    }
    if args.clear_redistribute_to_ospf {
        if args.redistribute_to_ospf {
            bail!("--clear-redistribute-to-ospf is mutually exclusive with --redistribute-to-ospf");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::ClearRedistribute {
            instance: None,
            name: args.routing_table.clone(),
            to: RedistributeTarget::Ospf,
        }));
    }

    // BGP keys live in the admin keystore under labels derived from the
    // object, so re-provisioning with a new secret rotates it in place (#508).
    if let Some(secret) = args.md5_password.clone() {
        let label = format!("md5-{}", args.peer_group);
        ops.push(ConfigOp::Admin(AdminOp::SetKey {
            label: label.clone(),
            secret,
        }));
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetMd5Auth {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            key_ref: label,
        }));
    }

    if let (Some(send_id), Some(secret)) = (args.ao_send_id, args.ao_key_secret.clone()) {
        let label = format!("ao-{}-{send_id}", args.peer_group);
        ops.push(ConfigOp::Admin(AdminOp::SetKey {
            label: label.clone(),
            secret,
        }));
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetAoKey {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            key: BgpAoKey {
                send_id,
                recv_id: args.ao_recv_id.unwrap_or(send_id),
                algorithm: args.ao_algorithm.into(),
                key_ref: label,
                is_current: args.ao_current,
                is_rnext: args.ao_rnext,
                exclude_options: args.ao_exclude_options,
            },
        }));
    }
    if let Some(send_id) = args.ao_promote_current {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetAoCurrentKey {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            send_id,
        }));
    }
    if let Some(send_id) = args.ao_remove_key {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::RemoveAoKey {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            send_id,
        }));
    }

    if args.evpn {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::AddAddressFamily {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            af: AddressFamily::L2vpnEvpn,
        }));
    }
    let flowspec = [AddressFamily::Ipv4Flowspec, AddressFamily::Ipv6Flowspec];
    let vpn = [AddressFamily::Vpnv4Unicast, AddressFamily::Vpnv6Unicast];
    let vpn_flowspec = [AddressFamily::Vpnv4Flowspec, AddressFamily::Vpnv6Flowspec];
    let rtc = [AddressFamily::RtConstraint];
    let labeled = [
        AddressFamily::Ipv4LabeledUnicast,
        AddressFamily::Ipv6LabeledUnicast,
    ];
    for (on, families) in [
        (args.labeled_unicast, &labeled[..]),
        (args.flowspec, &flowspec[..]),
        (args.vpn, &vpn[..]),
        (args.vpn_flowspec, &vpn_flowspec[..]),
        (args.rtc, &rtc[..]),
        (args.link_state, &[AddressFamily::LinkState][..]),
    ] {
        if !on {
            continue;
        }
        for &af in families {
            ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::AddAddressFamily {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                af,
            }));
        }
    }
    if args.route_reflector_client {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetRouteReflectorClient {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
            },
        ));
    }
    if args.no_enforce_first_as {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetEnforceFirstAs {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            enabled: false,
        }));
    }
    if args.orf_receive {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetOrfReceive {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            enabled: true,
        }));
    }
    if let Some(list) = &args.orf_send {
        ops.push(ConfigOp::PrefixList(nos_proto::PrefixListOp::Ensure {
            name: list.clone(),
        }));
        for &cidr in &args.orf_send_prefix {
            ops.push(ConfigOp::PrefixList(nos_proto::PrefixListOp::AddEntry {
                name: list.clone(),
                entry: nos_proto::PrefixListEntry { cidr, range: None },
            }));
        }
        for &cidr in &args.orf_send_remove_prefix {
            ops.push(ConfigOp::PrefixList(nos_proto::PrefixListOp::RemoveEntry {
                name: list.clone(),
                entry: nos_proto::PrefixListEntry { cidr, range: None },
            }));
        }
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetOrfSend {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            prefix_list: Some(list.clone()),
        }));
    }
    if args.aspa_reject_invalid {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetAspaRejectInvalid {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                enabled: true,
            },
        ));
    }
    if args.announce_rpki_state {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetAnnounceRpkiState {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                enabled: true,
            },
        ));
    }
    if args.graceful_shutdown {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetGracefulShutdown {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                enabled: true,
            },
        ));
    }
    if args.no_graceful_shutdown_receive {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetGracefulShutdownReceiveDisabled {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                enabled: true,
            },
        ));
    }
    if args.soft_reconfiguration_inbound {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetSoftReconfigurationInbound {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                enabled: true,
            },
        ));
    }
    if args.route_server_client {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetRouteServerClient {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
            },
        ));
    }
    if let Some(cluster_id) = args.cluster_id {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetClusterId {
            name: args.bgp_instance.clone(),
            cluster_id,
        }));
    }
    if let Some(maximum_paths) = args.maximum_paths {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetMaximumPaths {
            name: args.bgp_instance.clone(),
            maximum_paths,
        }));
    }
    if args.no_graceful_restart
        || args.clear_graceful_restart
        || args.gr_restart_time.is_some()
        || args.gr_stale_time.is_some()
        || args.gr_selection_deferral_time.is_some()
        || args.gr_long_lived_stale_time.is_some()
        || args.llgr_partial_deployment
    {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetGracefulRestart {
            name: args.bgp_instance.clone(),
            graceful_restart: nos_proto::BgpGracefulRestart {
                disabled: args.no_graceful_restart,
                restart_time: args.gr_restart_time,
                stale_time: args.gr_stale_time,
                selection_deferral_time: args.gr_selection_deferral_time,
                long_lived_stale_time: args.gr_long_lived_stale_time,
                llgr_partial_deployment: args.llgr_partial_deployment,
            },
        }));
    }
    if let Some(identifier) = args.confederation_id {
        ops.push(ConfigOp::BgpInstance(
            BgpInstanceOp::SetConfederationIdentifier {
                name: args.bgp_instance.clone(),
                identifier,
            },
        ));
    }
    for &asn in &args.confederation_peer {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::AddConfederationPeer {
            name: args.bgp_instance.clone(),
            asn,
        }));
    }
    let rpki_tls = args
        .rpki_cache_tls_anchor_file
        .as_ref()
        .map(|file| {
            anyhow::Ok(nos_proto::RpkiTls {
                trust_anchor: Some(
                    std::fs::read_to_string(file)
                        .with_context(|| format!("reading {}", file.display()))?,
                ),
                fingerprint: None,
                server_name: args.rpki_cache_tls_server_name.clone(),
            })
        })
        .transpose()?;
    for (preference, cache) in args.rpki_cache.iter().enumerate() {
        // Labels allow letters, digits, `_` and `-` only.
        let label = format!("rpki-{}", cache.ip().to_string().replace(['.', ':'], "-"));
        if let Some(secret) = args.rpki_cache_md5_password.clone() {
            ops.push(ConfigOp::Admin(AdminOp::SetKey {
                label: label.clone(),
                secret,
            }));
        }
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetRpkiCache {
            name: args.bgp_instance.clone(),
            cache: nos_proto::RpkiCache {
                address: cache.ip(),
                port: Some(cache.port()),
                preference: u8::try_from(preference).unwrap_or(u8::MAX),
                auth: args
                    .rpki_cache_md5_password
                    .as_ref()
                    .map(|_| nos_proto::BgpAuth::Md5 { key_ref: label }),
                tls: rpki_tls.clone(),
            },
        }));
    }
    if args.vpn_next_hop_self {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetVpnNextHopSelf {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            enabled: true,
        }));
    }
    if args.site_of_origin.is_some() {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetSiteOfOrigin {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            site_of_origin: args.site_of_origin.clone(),
        }));
    }
    if args.link_state_receive {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetLinkStateReceive {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                enabled: true,
            },
        ));
    }
    for spec in &args.link_state_source {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetLinkStateSource {
            name: args.bgp_instance.clone(),
            source: link_state_source(spec)
                .with_context(|| format!("--link-state-source {spec:?}"))?,
        }));
    }
    for source in &args.remove_link_state_source {
        ops.push(ConfigOp::BgpInstance(
            BgpInstanceOp::RemoveLinkStateSource {
                name: args.bgp_instance.clone(),
                source_name: source.clone(),
            },
        ));
    }
    for (i, station) in args.bmp_station.iter().enumerate() {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetBmpStation {
            name: args.bgp_instance.clone(),
            station: nos_proto::BmpStation {
                name: format!("bmp-{}", i + 1),
                address: nos_proto::schema::Host::Ip(station.ip()),
                port: station.port(),
                monitor: args.bmp_monitor.map_or_else(Default::default, Into::into),
                statistics_interval: args.bmp_statistics_interval,
                monitor_out: args
                    .bmp_monitor_out
                    .map_or_else(Default::default, Into::into),
                monitor_loc_rib: args.bmp_monitor_loc_rib,
            },
        }));
    }
    for &prefix in &args.aggregate_address {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetAggregate {
            name: args.bgp_instance.clone(),
            aggregate: nos_proto::BgpAggregate {
                prefix,
                as_set: args.aggregate_as_set,
                summary_only: args.aggregate_summary_only,
            },
        }));
    }
    for &prefix in &args.remove_aggregate_address {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::RemoveAggregate {
            name: args.bgp_instance.clone(),
            prefix,
        }));
    }
    for &subnet in &args.remove_static_route {
        ops.push(ConfigOp::StaticRoute(StaticRouteOp::Delete {
            instance: args.static_routing_instance.clone(),
            subnet,
        }));
    }

    if let Some(hold_time) = args.hold_time {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetHoldTime {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            hold_time,
        }));
    } else if args.no_hold_time {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearHoldTime {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
        }));
    }

    if let Some(connect_retry_time) = args.connect_retry_time {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetConnectRetryTime {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                connect_retry_time,
            },
        ));
    }

    if let Some(mrai) = args.mrai {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetMrai {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            mrai,
        }));
    }

    if let Some(seconds) = args.route_refresh_stale_time {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetRouteRefreshStaleTime {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                seconds,
            },
        ));
    }

    if let Some(seconds) = args.send_hold_time {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetSendHoldTime {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            seconds,
        }));
    } else if args.no_send_hold_time {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearSendHoldTime {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
        }));
    }

    if let Some(max_hops) = args.max_hops {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetMaxHops {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            max_hops,
        }));
    }

    let message = |m: &String| (!m.is_empty()).then(|| m.clone());
    if let Some(m) = &args.shutdown_peer_group {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetShutdown {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            message: message(m),
        }));
    }
    if args.unshutdown_peer_group {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearShutdown {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
        }));
    }
    if let Some(m) = &args.shutdown_peer {
        ops.push(ConfigOp::BgpPeer(BgpPeerOp::SetShutdown {
            instance: args.bgp_instance.clone(),
            remote_address: args.peer,
            message: message(m),
        }));
    }
    if args.unshutdown_peer {
        ops.push(ConfigOp::BgpPeer(BgpPeerOp::ClearShutdown {
            instance: args.bgp_instance.clone(),
            remote_address: args.peer,
        }));
    }

    if [
        args.damping_half_life,
        args.damping_reuse,
        args.damping_suppress,
        args.damping_max_suppress,
    ]
    .iter()
    .any(Option::is_some)
    {
        let d = nos_proto::BgpDamping::default();
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetDamping {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            damping: nos_proto::BgpDamping {
                half_life: args.damping_half_life.unwrap_or(d.half_life),
                reuse: args.damping_reuse.unwrap_or(d.reuse),
                suppress: args.damping_suppress.unwrap_or(d.suppress),
                max_suppress: args.damping_max_suppress.unwrap_or(d.max_suppress),
            },
        }));
    }
    if let Some(list) = &args.blackhole_prefix_list {
        if let Some(cidr) = args.blackhole_prefix {
            ops.push(ConfigOp::PrefixList(nos_proto::PrefixListOp::Ensure {
                name: list.clone(),
            }));
            ops.push(ConfigOp::PrefixList(nos_proto::PrefixListOp::AddEntry {
                name: list.clone(),
                entry: nos_proto::PrefixListEntry {
                    cidr,
                    range: Some((32, 32)),
                },
            }));
        }
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetBlackhole {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            prefix_list: list.clone(),
        }));
    }
    if args.clear_blackhole {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearBlackhole {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
        }));
    }
    if let Some(asn) = args.local_as {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetLocalAs {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            local_as: nos_proto::BgpLocalAs {
                asn,
                no_prepend: args.local_as_no_prepend,
                replace_as: args.local_as_replace_as,
            },
        }));
    }
    if args.remote_as_kind.is_some() {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetRemoteAsKind {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            kind: args.remote_as_kind,
        }));
    }
    if args.allowas_in.is_some() || args.as_override || args.remove_private_as {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetAsPathKnobs {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            allowas_in: args.allowas_in,
            as_override: args.as_override,
            remove_private_as: args
                .remove_private_as
                .then_some(nos_proto::BgpRemovePrivateAs {
                    all: args.remove_private_as_all,
                    replace_as: args.remove_private_as_replace_as,
                }),
        }));
    }
    if args.default_originate_ipv4 || args.default_originate_ipv6 {
        let d = || nos_proto::BgpDefaultOriginate {
            policy: args.default_originate_policy.clone(),
        };
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetDefaultOriginate {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                ipv4: args.default_originate_ipv4.then(d),
                ipv6: args.default_originate_ipv6.then(d),
            },
        ));
    }
    if let (Some(prefix), Some(peer_group)) = (args.listen_range, &args.listen_range_peer_group) {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetListenRange {
            name: args.bgp_instance.clone(),
            range: nos_proto::BgpListenRange {
                prefix,
                peer_group: peer_group.clone(),
            },
        }));
    }
    if let Some(prefix) = args.remove_listen_range {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::RemoveListenRange {
            name: args.bgp_instance.clone(),
            prefix,
        }));
    }
    if let Some(remote_address) = args.remove_peer {
        ops.push(ConfigOp::BgpPeer(BgpPeerOp::Delete {
            instance: args.bgp_instance.clone(),
            remote_address,
        }));
    }
    if let Some(interface) = &args.interface_peer {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetInterfacePeer {
            name: args.bgp_instance.clone(),
            peer: nos_proto::BgpInterfacePeer {
                interface: interface.clone(),
                peer_group: args.peer_group.clone(),
            },
        }));
    }
    if let Some(interface) = &args.remove_interface_peer {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::RemoveInterfacePeer {
            name: args.bgp_instance.clone(),
            interface: interface.clone(),
        }));
    }
    if args.listen_limit.is_some() || args.listen_idle.is_some() {
        ops.push(ConfigOp::BgpInstance(BgpInstanceOp::SetListenLimits {
            name: args.bgp_instance.clone(),
            limit: args.listen_limit,
            idle: args.listen_idle,
        }));
    }
    if let Some(mode) = args.add_path {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetAddPath {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            mode,
        }));
    }
    if let Some(count) = args.add_path_send_count {
        ops.push(ConfigOp::BgpPeerGroup(
            BgpPeerGroupOp::SetAddPathSendCount {
                instance: args.bgp_instance.clone(),
                name: args.peer_group.clone(),
                count,
            },
        ));
    }
    if let Some(role) = args.role {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetRole {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            role,
        }));
    }
    if args.strict_mode {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetStrictMode {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            enabled: true,
        }));
    }
    if args.clear_damping {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearDamping {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
        }));
    }
    for &(family, limit) in &args.maximum_prefix {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetMaximumPrefix {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            family,
            limit: nos_proto::BgpPrefixLimit {
                limit,
                warning_only: args.maximum_prefix_warning_only,
                restart_interval: args.maximum_prefix_restart_interval,
            },
        }));
    }
    for &family in &args.clear_maximum_prefix {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearMaximumPrefix {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            family,
        }));
    }

    if let Some(name) = args.policy_name.clone() {
        let path = args
            .policy_source_file
            .clone()
            .context("--policy-source-file is required when --policy-name is set")?;
        let source = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        ops.push(ConfigOp::PolicyDefinition(PolicyDefinitionOp::Ensure {
            name: name.clone(),
        }));
        ops.push(ConfigOp::PolicyDefinition(PolicyDefinitionOp::SetSource {
            name,
            source,
        }));
    } else if args.policy_source_file.is_some() {
        bail!("--policy-source-file requires --policy-name to also be set");
    }

    if args.loopback_address.is_some() && args.delete_loopback {
        bail!("--loopback-address and --delete-loopback are mutually exclusive");
    }
    let loopback_name = format!("loopback-{}", args.routing_table);
    if let Some(address) = args.loopback_remove_address {
        ops.push(ConfigOp::Interface(InterfaceOp::RemoveAddress {
            name: loopback_name.clone(),
            address,
        }));
    }
    if let Some(address) = args.loopback_address {
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: loopback_name.clone(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::AddAddress {
            name: loopback_name.clone(),
            address,
            label: None,
        }));
    }
    if args.delete_loopback {
        ops.push(ConfigOp::Interface(InterfaceOp::Delete {
            name: loopback_name.clone(),
        }));
    }

    if args.ospf_loopback_profile.is_some() && args.clear_ospf_loopback_profile {
        bail!("--ospf-loopback-profile and --clear-ospf-loopback-profile are mutually exclusive");
    }
    if let Some(profile) = args.ospf_loopback_profile.clone() {
        // An ospf_profile on a loopback requires routing_table also set on
        // the same Interface (`valid_addressing_split`) -- VRF enslavement
        // itself is derived from the loopback's name, but the validator
        // still demands the field be explicit, mirroring the Subinterface/
        // BroadcastDomain OSPF requirement.
        ops.push(ConfigOp::Interface(InterfaceOp::SetRoutingTable {
            name: loopback_name.clone(),
            routing_table: args.routing_table.clone(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::SetOspfProfile {
            name: loopback_name.clone(),
            ospf_profile: profile,
        }));
    }
    if args.clear_ospf_loopback_profile {
        ops.push(ConfigOp::Interface(InterfaceOp::ClearOspfProfile {
            name: loopback_name.clone(),
        }));
    }
    // `--isis-loopback`: the `--isis-profile` also joins the loopback (#1966).
    if args.isis.isis_loopback {
        let Some(profile) = args.isis.isis_profile.clone() else {
            bail!("--isis-loopback requires --isis-profile");
        };
        ops.push(ConfigOp::Interface(InterfaceOp::SetRoutingTable {
            name: loopback_name.clone(),
            routing_table: args.routing_table.clone(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::SetIsisProfile {
            name: loopback_name.clone(),
            isis_profile: profile,
        }));
    }

    // Same shape as `--ospf-loopback-profile`, joining `OSPFv3` instead —
    // `--ospfv3-loopback-address` adds a second (IPv6) address to the same
    // loopback interface `--loopback-address` (typically IPv4) already
    // ensures, since `OSPFv3` only ever advertises IPv6 prefixes.
    if args.ospfv3_loopback_profile.is_some() && args.clear_ospfv3_loopback_profile.is_some() {
        bail!(
            "--ospfv3-loopback-profile and --clear-ospfv3-loopback-profile are mutually exclusive"
        );
    }
    if let Some(address) = args.ospfv3_loopback_address {
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: loopback_name.clone(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::AddAddress {
            name: loopback_name.clone(),
            address,
            label: None,
        }));
    }
    if let Some(profile) = args.ospfv3_loopback_profile.clone() {
        ops.push(ConfigOp::Interface(InterfaceOp::SetRoutingTable {
            name: loopback_name.clone(),
            routing_table: args.routing_table.clone(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::AddOspfv3Profile {
            name: loopback_name.clone(),
            ospfv3_profile: profile,
        }));
    }
    if let Some(profile) = args.clear_ospfv3_loopback_profile.clone() {
        ops.push(ConfigOp::Interface(InterfaceOp::RemoveOspfv3Profile {
            name: loopback_name,
            ospfv3_profile: profile,
        }));
    }

    if args.broadcast_domain_svi_address.is_some() && args.delete_broadcast_domain_svi {
        bail!(
            "--broadcast-domain-svi-address and --delete-broadcast-domain-svi are mutually \
             exclusive"
        );
    }
    if let Some(address) = args.broadcast_domain_svi_address {
        ops.push(ConfigOp::BroadcastDomain(BroadcastDomainOp::Ensure {
            name: args.broadcast_domain.clone(),
        }));
        ops.push(ConfigOp::BroadcastDomain(BroadcastDomainOp::AddAddress {
            name: args.broadcast_domain.clone(),
            address,
            label: None,
        }));
        if args.broadcast_domain_svi_table.is_none() {
            ops.push(ConfigOp::BroadcastDomain(
                BroadcastDomainOp::SetRoutingTable {
                    name: args.broadcast_domain.clone(),
                    routing_table: args.routing_table.clone(),
                },
            ));
        }
    }
    if args.delete_broadcast_domain_svi {
        ops.push(ConfigOp::BroadcastDomain(BroadcastDomainOp::Delete {
            name: args.broadcast_domain.clone(),
        }));
    }

    ops.extend(evpn_ops(args)?);
    ops.extend(mcast_ops(args));
    ops.extend(l3vni_ops(args)?);
    ops.extend(srv6_ops(args)?);
    ops.extend(sr_ops(args)?);
    ops.extend(vpn_ops(args));
    ops.extend(distance_ops(args));
    // After `--l3vni*`, which ensures the table.
    if let (Some(_), Some(table)) = (
        args.broadcast_domain_svi_address,
        &args.broadcast_domain_svi_table,
    ) {
        ops.push(ConfigOp::BroadcastDomain(
            BroadcastDomainOp::SetRoutingTable {
                name: args.broadcast_domain.clone(),
                routing_table: table.clone(),
            },
        ));
    }

    // Adds a second (IPv6) address to `--broadcast-domain`'s SVI alongside
    // `--broadcast-domain-svi-address` — same dual-stack rationale as
    // `--address6`/`--ospfv3-loopback-address`.
    if let Some(address) = args.ospfv3_broadcast_domain_svi_address {
        ops.push(ConfigOp::BroadcastDomain(BroadcastDomainOp::Ensure {
            name: args.broadcast_domain.clone(),
        }));
        ops.push(ConfigOp::BroadcastDomain(BroadcastDomainOp::AddAddress {
            name: args.broadcast_domain.clone(),
            address,
            label: None,
        }));
    }

    let source_address_flags = [
        args.source_address_interface.is_some(),
        args.source_address_loopback,
        args.clear_source_address,
    ];
    if source_address_flags.iter().filter(|set| **set).count() > 1 {
        bail!(
            "--source-address-interface, --source-address-loopback, and \
             --clear-source-address are mutually exclusive"
        );
    }
    if let Some(interface) = args.source_address_interface.clone() {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetSourceAddress {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            source: SourceAddress::Interface {
                interface,
                label: args.source_address_label.clone(),
            },
        }));
    } else if args.source_address_loopback {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetSourceAddress {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
            source: SourceAddress::Loopback {
                label: args.source_address_label.clone(),
            },
        }));
    } else if args.clear_source_address {
        ops.push(ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearSourceAddress {
            instance: args.bgp_instance.clone(),
            name: args.peer_group.clone(),
        }));
    }

    if args.switching_profile.is_some() && args.delete_switching_profile {
        bail!("--switching-profile and --delete-switching-profile are mutually exclusive");
    }
    if let Some(profile) = args.switching_profile.clone() {
        ops.push(ConfigOp::SwitchingProfile(SwitchingProfileOp::Ensure {
            name: profile.clone(),
        }));
        for member in &args.switching_profile_members {
            let (domain, tag) = member.split_once(':').with_context(|| {
                format!("--switching-profile-member {member} must be DOMAIN:TAG")
            })?;
            let tag = if tag.eq_ignore_ascii_case("untagged") {
                VlanTag::Untagged
            } else if let Some(id) = tag.strip_prefix("dot1ad:") {
                VlanTag::Dot1ad(id.parse().with_context(|| {
                    format!("invalid dot1ad tag '{id}' in --switching-profile-member {member}")
                })?)
            } else {
                VlanTag::Dot1q(tag.parse().with_context(|| {
                    format!("invalid vlan tag '{tag}' in --switching-profile-member {member}")
                })?)
            };
            ops.push(ConfigOp::BroadcastDomain(BroadcastDomainOp::Ensure {
                name: domain.to_string(),
            }));
            ops.push(ConfigOp::SwitchingProfile(SwitchingProfileOp::AddMember {
                name: profile.clone(),
                broadcast_domain: domain.to_string(),
                tag,
            }));
            if let Some(isolated) = args.member_isolated {
                ops.push(ConfigOp::SwitchingProfile(
                    SwitchingProfileOp::SetMemberIsolated {
                        name: profile.clone(),
                        broadcast_domain: domain.to_string(),
                        isolated,
                    },
                ));
            }
            for vlan in &args.remove_inner_vlans {
                ops.push(ConfigOp::SwitchingProfile(
                    SwitchingProfileOp::RemoveInnerVlan {
                        name: profile.clone(),
                        broadcast_domain: domain.to_string(),
                        vlan: *vlan,
                    },
                ));
            }
            for iv in &args.inner_vlans {
                let (vlan, ethernet_tag) = match iv.split_once(':') {
                    Some((v, t)) => (v, Some(t)),
                    None => (iv.as_str(), None),
                };
                let bad = || format!("--inner-vlan {iv} must be VLAN[:ETHERNET_TAG]");
                ops.push(ConfigOp::SwitchingProfile(
                    SwitchingProfileOp::SetInnerVlan {
                        name: profile.clone(),
                        broadcast_domain: domain.to_string(),
                        vlan: vlan.parse().with_context(bad)?,
                        ethernet_tag: ethernet_tag.map(str::parse).transpose().with_context(bad)?,
                    },
                ));
            }
        }
        ops.push(ConfigOp::Interface(InterfaceOp::SetSwitchingProfile {
            name: link.clone(),
            switching_profile: profile,
        }));
    } else if !args.switching_profile_members.is_empty() {
        bail!("--switching-profile-member requires --switching-profile to also be set");
    }
    if args.delete_switching_profile {
        ops.push(ConfigOp::Interface(InterfaceOp::ClearSwitchingProfile {
            name: link.clone(),
        }));
    }

    if args.delete_port_aggregate {
        let name = args
            .port_aggregate
            .clone()
            .context("--delete-port-aggregate requires --port-aggregate to also be set")?;
        // Clear each member's own reference first — committing the deletion
        // while a member interface still points at this now-gone aggregate
        // would fail commit-time validation (`port_aggregate_reference_valid`).
        for member in &args.port_aggregate_members {
            ops.push(ConfigOp::Interface(InterfaceOp::ClearPortAggregate {
                name: member.clone(),
            }));
        }
        ops.push(ConfigOp::PortAggregate(PortAggregateOp::Delete { name }));
    } else if let Some(name) = args.port_aggregate.clone() {
        ops.push(ConfigOp::PortAggregate(PortAggregateOp::Ensure {
            name: name.clone(),
            mode: args.port_aggregate_mode.into(),
        }));
        if let Some(rate) = args.lacp_rate {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetLacpRate {
                name: name.clone(),
                rate: rate.into(),
            }));
        }
        if let Some(mtu) = args.port_aggregate_mtu {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetMtu {
                name: name.clone(),
                mtu,
            }));
        }
        if let Some(address) = args.port_aggregate_address {
            ops.push(ConfigOp::PortAggregateSubinterface(
                PortAggregateSubinterfaceOp::AddAddress {
                    port_aggregate: name.clone(),
                    tag: 0,
                    address,
                    label: None,
                },
            ));
            ops.push(ConfigOp::PortAggregateSubinterface(
                PortAggregateSubinterfaceOp::SetRoutingTable {
                    port_aggregate: name.clone(),
                    tag: 0,
                    routing_table: args.routing_table.clone(),
                },
            ));
        }
        for VlanAddressArg(tag, address) in &args.port_aggregate_vlan_address {
            ops.push(ConfigOp::PortAggregateSubinterface(
                PortAggregateSubinterfaceOp::AddAddress {
                    port_aggregate: name.clone(),
                    tag: *tag,
                    address: *address,
                    label: None,
                },
            ));
            ops.push(ConfigOp::PortAggregateSubinterface(
                PortAggregateSubinterfaceOp::SetRoutingTable {
                    port_aggregate: name.clone(),
                    tag: *tag,
                    routing_table: args.routing_table.clone(),
                },
            ));
        }
        if args.port_aggregate_esi.is_some() || args.port_aggregate_esi_auto {
            ops.push(ConfigOp::StpPortProfile(StpPortProfileOp::Ensure {
                name: STP_GUARD_PROFILE.to_string(),
            }));
        }
        if let Some(esi) = args.port_aggregate_esi.clone() {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetEsi {
                name: name.clone(),
                esi,
            }));
        }
        if args.port_aggregate_esi_auto {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetEsiAuto {
                name: name.clone(),
            }));
        }
        if args.delete_port_aggregate_esi_auto {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::ClearEsiAuto {
                name: name.clone(),
            }));
        }
        if args.delete_port_aggregate_esi {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::ClearEsi {
                name: name.clone(),
            }));
        }
        if let Some(mode) = args.port_aggregate_redundancy_mode {
            ops.push(ConfigOp::PortAggregate(
                PortAggregateOp::SetRedundancyMode {
                    name: name.clone(),
                    mode: mode.into(),
                },
            ));
        }
        if let Some(algorithm) = args.port_aggregate_df_algorithm {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetDfAlgorithm {
                name: name.clone(),
                algorithm: algorithm.into(),
            }));
        }
        if let Some(preference) = args.port_aggregate_df_preference {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetDfPreference {
                name: name.clone(),
                preference,
            }));
        }
        if let Some(system_id) = args.lacp_system_id.clone() {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetLacpSystemId {
                name: name.clone(),
                system_id,
            }));
        }
        if let Some(priority) = args.lacp_system_priority {
            ops.push(ConfigOp::PortAggregate(
                PortAggregateOp::SetLacpSystemPriority {
                    name: name.clone(),
                    priority,
                },
            ));
        }
        if let Some(min_links) = args.min_links {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetMinLinks {
                name: name.clone(),
                min_links,
            }));
        }
        if let Some(max_links) = args.max_links {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetMaxLinks {
                name: name.clone(),
                max_links: Some(max_links),
            }));
        }
        if let Some(profile) = args.port_aggregate_bfd.clone() {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetBfd {
                name: name.clone(),
                profile,
            }));
        }
        if let Some(peer) = args.port_aggregate_bfd_peer {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetBfdPeer {
                name: name.clone(),
                peer,
            }));
        }
        if let Some(v) = args.lacp_v2.lacp_version {
            ops.push(ConfigOp::PortAggregate(PortAggregateOp::SetLacpVersion {
                name: name.clone(),
                version: if v == 1 {
                    nos_proto::LacpVersion::V1
                } else {
                    nos_proto::LacpVersion::V2
                },
            }));
        }
        if let Some(algorithm) = args.lacp_v2.lacp_port_algorithm {
            ops.push(ConfigOp::PortAggregate(
                PortAggregateOp::SetLacpPortAlgorithm {
                    name: name.clone(),
                    algorithm: algorithm.into(),
                },
            ));
        }
        if let Some(map) = &args.lacp_v2.lacp_conversation_map {
            ops.push(ConfigOp::PortAggregateConversation(
                nos_proto::PortAggregateConversationOp::Clear { name: name.clone() },
            ));
            for (first, last, member) in &map.0 {
                ops.push(ConfigOp::PortAggregateConversation(
                    nos_proto::PortAggregateConversationOp::Add {
                        name: name.clone(),
                        first: *first,
                        last: *last,
                        member: member.clone(),
                    },
                ));
            }
        }
        if let Some(domain) = args.port_aggregate_untagged_domain.clone() {
            let profile = format!("{name}-sp");
            ops.push(ConfigOp::BroadcastDomain(BroadcastDomainOp::Ensure {
                name: domain.clone(),
            }));
            ops.push(ConfigOp::SwitchingProfile(SwitchingProfileOp::Ensure {
                name: profile.clone(),
            }));
            ops.push(ConfigOp::SwitchingProfile(SwitchingProfileOp::AddMember {
                name: profile.clone(),
                broadcast_domain: domain,
                tag: VlanTag::Untagged,
            }));
            ops.push(ConfigOp::PortAggregate(
                PortAggregateOp::SetSwitchingProfile {
                    name: name.clone(),
                    switching_profile: profile,
                },
            ));
        }
        for (index, member) in args.port_aggregate_members.iter().enumerate() {
            ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
                name: member.clone(),
            }));
            ops.push(ConfigOp::Interface(InterfaceOp::SetPortAggregate {
                name: member.clone(),
                port_aggregate: name.clone(),
            }));
            if let Some(mode) = args.lacp_mode {
                ops.push(ConfigOp::Interface(InterfaceOp::SetLacpMode {
                    name: member.clone(),
                    mode: mode.into(),
                }));
            }
            if let Some(priority) = args.lacp_port_priority {
                ops.push(ConfigOp::Interface(InterfaceOp::SetLacpPortPriority {
                    name: member.clone(),
                    priority,
                }));
            }
            if args.lacp_fallback {
                ops.push(ConfigOp::Interface(InterfaceOp::SetLacpFallback {
                    name: member.clone(),
                    enabled: true,
                }));
            }
            if args.no_lacp_fallback {
                ops.push(ConfigOp::Interface(InterfaceOp::SetLacpFallback {
                    name: member.clone(),
                    enabled: false,
                }));
            }
            if let Some(seconds) = args.lacp_fallback_timeout {
                ops.push(ConfigOp::Interface(InterfaceOp::SetLacpFallbackTimeout {
                    name: member.clone(),
                    seconds,
                }));
            }
            if let Some(base) = args.lacp_v2.lacp_link_number {
                let index = if args.lacp_v2.lacp_link_number_descending {
                    args.port_aggregate_members.len() - 1 - index
                } else {
                    index
                };
                let offset = u16::try_from(index).context("too many members")?;
                ops.push(ConfigOp::Interface(InterfaceOp::SetLacpLinkNumber {
                    name: member.clone(),
                    link_number: base
                        .checked_add(offset)
                        .context("--lacp-link-number overflows")?,
                }));
            }
        }
    } else if args.port_aggregate_mtu.is_some()
        || args.port_aggregate_address.is_some()
        || !args.port_aggregate_vlan_address.is_empty()
        || args.port_aggregate_esi.is_some()
        || args.delete_port_aggregate_esi
        || args.port_aggregate_esi_auto
        || args.delete_port_aggregate_esi_auto
        || args.port_aggregate_redundancy_mode.is_some()
        || args.port_aggregate_df_algorithm.is_some()
        || args.port_aggregate_df_preference.is_some()
        || args.lacp_system_id.is_some()
        || args.lacp_system_priority.is_some()
        || args.min_links.is_some()
        || args.max_links.is_some()
        || args.port_aggregate_bfd.is_some()
        || args.port_aggregate_bfd_peer.is_some()
        || args.lacp_port_priority.is_some()
        || args.lacp_fallback
        || args.no_lacp_fallback
        || args.lacp_fallback_timeout.is_some()
        || args.lacp_v2.lacp_version.is_some()
        || args.lacp_v2.lacp_port_algorithm.is_some()
        || args.lacp_v2.lacp_conversation_map.is_some()
        || args.lacp_v2.lacp_link_number.is_some()
        || args.lacp_mode.is_some()
        || args.port_aggregate_untagged_domain.is_some()
        || args.lacp_rate.is_some()
        || !args.port_aggregate_members.is_empty()
    {
        bail!(
            "--port-aggregate-mtu/--port-aggregate-address/--port-aggregate-vlan-address/--port-aggregate-esi/--port-aggregate-esi-auto/--port-aggregate-redundancy-mode/--port-aggregate-df-algorithm/--port-aggregate-df-preference/--lacp-system-id/--lacp-system-priority/--min-links/--max-links/--port-aggregate-bfd/--port-aggregate-bfd-peer/--lacp-port-priority/--lacp-version/--lacp-port-algorithm/--lacp-conversation-map/--lacp-link-number/--lacp-mode/--port-aggregate-untagged-domain/--lacp-rate/--enslave-interface-into-port-aggregate require --port-aggregate to also be set"
        );
    }

    for member in &args.clear_port_aggregate_members {
        ops.push(ConfigOp::Interface(InterfaceOp::ClearPortAggregate {
            name: member.clone(),
        }));
    }

    for name in &args.delete_interfaces {
        ops.push(ConfigOp::Interface(InterfaceOp::Delete {
            name: name.clone(),
        }));
    }

    if let Some(profile) = &args.dhcp_relay_profile {
        ops.push(ConfigOp::EnsureDhcpRelay {
            profile: profile.clone(),
            servers: args.dhcp_relay_servers.clone(),
            interface: args.dhcp_relay_interface.clone(),
            source_interface: args.dhcp_relay_source_interface.clone(),
            option_82: args.dhcp_relay_option82,
            link_selection: args.dhcp_relay_link_selection,
            server_id_override: args.dhcp_relay_server_id_override,
        });
    }
    if let Some(interface) = &args.clear_dhcp_relay {
        ops.push(ConfigOp::ClearDhcpRelay {
            interface: interface.clone(),
        });
    }
    if let Some(name) = &args.dhcp_client_profile {
        ops.push(ConfigOp::SetDhcpClientProfile(
            nos_proto::schema::DhcpClientProfile {
                name: name.clone(),
                ipv4: args.dhcp_client_ipv4,
                ipv6: args.dhcp_client_ipv6,
                distance: args.dhcp_client_distance,
                hostname: args.dhcp_client_hostname.clone(),
                client_id: args.dhcp_client_id.clone(),
                release_on_shutdown: args.dhcp_client_release_on_shutdown,
                request_dns: args.dhcp_client_request_dns,
                request_ntp: args.dhcp_client_request_ntp,
            },
        ));
    }
    let attach = args.dhcp_client_interface.as_ref();
    for (at, profile) in [
        (attach, args.dhcp_client_profile.as_ref()),
        (args.clear_dhcp_client.as_ref(), None),
    ] {
        let Some(at) = at else { continue };
        let (interface, tag) = match at.rsplit_once('.') {
            Some((i, t)) => (
                i,
                t.parse()
                    .map_err(|e| anyhow::anyhow!("dhcp client subinterface '{at}': {e}"))?,
            ),
            None => (at.as_str(), 0),
        };
        ops.push(ConfigOp::SetDhcpClient {
            interface: interface.to_string(),
            tag,
            profile: profile.cloned(),
        });
    }
    for s in &args.dns_servers {
        let (addr, table) = match s.split_once('@') {
            Some((a, t)) => (a, Some(t.to_string())),
            None => (s.as_str(), None),
        };
        ops.push(ConfigOp::EnsureDnsServer {
            address: addr
                .parse()
                .map_err(|e| anyhow::anyhow!("--dns-server '{s}': {e}"))?,
            routing_table: table,
        });
    }
    for domain in &args.dns_search {
        ops.push(ConfigOp::EnsureDnsSearch {
            domain: domain.clone(),
        });
    }
    if args.ztp_disable || !args.ztp_interfaces.is_empty() {
        ops.push(ConfigOp::SetZtp {
            disable: args.ztp_disable,
            interfaces: args.ztp_interfaces.clone(),
        });
    }
    for s in &args.ntp_servers {
        let (name, addr) = s
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--ntp-server is name=address, not '{s}'"))?;
        ops.push(ConfigOp::EnsureNtpServer {
            name: name.to_string(),
            address: addr
                .parse()
                .map_err(|e| anyhow::anyhow!("--ntp-server '{s}': {e}"))?,
            nts: args.ntp_nts,
        });
    }
    if let Some(hostname) = args.hostname.clone() {
        ops.push(ConfigOp::SetHostname(hostname));
    }

    for (name, password) in &args.users {
        ops.push(ConfigOp::User(UserOp::SetPassword {
            name: name.clone(),
            password: password.clone(),
        }));
    }

    // ponytail: `--no-bfd-auth` leaves the key in the keystore (unreferenced).
    if let Some(a) = &args.bfd_auth {
        ops.push(ConfigOp::Admin(AdminOp::SetKey {
            label: bfd_key_label(),
            secret: a.key.clone(),
        }));
    }

    for (label, a) in [
        (SBFD_REFLECTOR_KEY_LABEL, &args.sbfd_reflector_auth),
        (SBFD_KEY_LABEL, &args.sbfd_auth),
    ] {
        if let Some(a) = a {
            ops.push(ConfigOp::Admin(AdminOp::SetKey {
                label: label.to_string(),
                secret: a.key.clone(),
            }));
        }
    }

    for (label, secret) in &args.admin_keys {
        ops.push(ConfigOp::Admin(AdminOp::SetKey {
            label: label.clone(),
            secret: secret.clone(),
        }));
    }

    for (names, enabled) in [
        (&args.shutdown_interfaces, true),
        (&args.no_shutdown_interfaces, false),
    ] {
        for name in names {
            ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
                name: name.clone(),
            }));
            ops.push(ConfigOp::Interface(InterfaceOp::SetShutdown {
                name: name.clone(),
                enabled,
            }));
        }
    }
    for d in &args.interface_descriptions {
        let (name, text) = d
            .split_once('=')
            .with_context(|| format!("--interface-description {d} must be NAME=TEXT"))?;
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: name.to_string(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::SetDescription {
            name: name.to_string(),
            description: Some(text.to_string()).filter(|t| !t.is_empty()),
        }));
    }
    for u in &args.udld_interfaces {
        let bad = || format!("--udld {u} must be NAME=off|log|shutdown[:RECOVERY_SECS]");
        let (name, rest) = u.split_once('=').with_context(bad)?;
        let (mode, recovery) = match rest.split_once(':') {
            Some((m, r)) => (m, Some(r.parse::<u32>().with_context(bad)?)),
            None => (rest, None),
        };
        let mode = match mode {
            "off" => nos_proto::UdldMode::Off,
            "log" => nos_proto::UdldMode::Log,
            "shutdown" => nos_proto::UdldMode::Shutdown,
            _ => bail!(bad()),
        };
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: name.to_string(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::SetUdld {
            name: name.to_string(),
            mode,
            recovery,
        }));
    }

    for (names, enabled) in [
        (&args.mpls_input_interfaces, true),
        (&args.no_mpls_input_interfaces, false),
    ] {
        for name in names {
            ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
                name: name.clone(),
            }));
            ops.push(ConfigOp::Interface(InterfaceOp::SetMplsInput {
                name: name.clone(),
                enabled,
            }));
        }
    }

    // One `SetL3` per interface named by any l3 flag, folding all its flags.
    let mut l3: Vec<(&String, nos_proto::L3Settings)> = Vec::new();
    let l3_flags: [(&Vec<String>, Edit); 5] = [
        (&args.proxy_arp_interfaces, |s| s.proxy_arp = true),
        (&args.send_redirects_interfaces, |s| s.send_redirects = true),
        (&args.no_ipv4_forwarding_interfaces, |s| {
            s.ipv4_forwarding = nos_proto::Forwarding::Disabled;
        }),
        (&args.no_ipv6_forwarding_interfaces, |s| {
            s.ipv6_forwarding = nos_proto::Forwarding::Disabled;
        }),
        (&args.accept_ra_interfaces, |s| s.accept_ra = true),
    ];
    for (names, edit) in l3_flags {
        for name in names {
            let at = l3.iter().position(|(n, _)| *n == name).unwrap_or_else(|| {
                l3.push((name, nos_proto::L3Settings::default()));
                l3.len() - 1
            });
            edit(&mut l3[at].1);
        }
    }
    for UrpfArg(name, mode) in &args.urpf_interfaces {
        let at = l3.iter().position(|(n, _)| *n == name).unwrap_or_else(|| {
            l3.push((name, nos_proto::L3Settings::default()));
            l3.len() - 1
        });
        l3[at].1.urpf = Some(*mode);
    }
    for (name, l3) in l3 {
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: name.clone(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::SetL3 {
            name: name.clone(),
            tag: None,
            l3,
        }));
    }

    // (interface, transmit-or-receive, enabled) — each interface is ensured
    // first, since the toggle ops require it to already exist.
    let lldp_toggles = args
        .lldp_transmit_interfaces
        .iter()
        .map(|i| (i, true, true))
        .chain(
            args.lldp_receive_interfaces
                .iter()
                .map(|i| (i, false, true)),
        )
        .chain(
            args.no_lldp_transmit_interfaces
                .iter()
                .map(|i| (i, true, false)),
        )
        .chain(
            args.no_lldp_receive_interfaces
                .iter()
                .map(|i| (i, false, false)),
        );
    for (name, transmit, enabled) in lldp_toggles {
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: name.clone(),
        }));
        ops.push(ConfigOp::Interface(if transmit {
            InterfaceOp::SetLldpTransmit {
                name: name.clone(),
                enabled,
            }
        } else {
            InterfaceOp::SetLldpReceive {
                name: name.clone(),
                enabled,
            }
        }));
    }

    if let Some(secs) = args.lldp_tx_interval {
        ops.push(ConfigOp::Lldp(LldpOp::SetTxInterval { secs }));
    }
    if let Some(hold) = args.lldp_tx_hold {
        ops.push(ConfigOp::Lldp(LldpOp::SetTxHold { hold }));
    }
    if let Some(text) = &args.lldp_system_description {
        ops.push(ConfigOp::Lldp(LldpOp::SetSystemDescription {
            text: text.clone(),
        }));
    }
    for &address in &args.lldp_management_addresses {
        ops.push(ConfigOp::Lldp(LldpOp::AddManagementAddress { address }));
    }
    for &address in &args.no_lldp_management_addresses {
        ops.push(ConfigOp::Lldp(LldpOp::RemoveManagementAddress { address }));
    }
    if let Some(name) = &args.syslog_server {
        let n = || name.clone();
        ops.push(ConfigOp::Logging(LoggingOp::EnsureSyslog { name: n() }));
        if let Some(address) = args.syslog_address {
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogAddress {
                name: n(),
                address,
            }));
        }
        if let Some(port) = args.syslog_port {
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogPort {
                name: n(),
                port: Some(port),
            }));
        }
        if let Some(t) = &args.syslog_transport {
            let transport = match t.as_str() {
                "udp" => SyslogTransport::Udp,
                "tcp" => SyslogTransport::Tcp,
                "tls" => SyslogTransport::Tls,
                _ => bail!("--syslog-transport is udp, tcp or tls, not '{t}'"),
            };
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogTransport {
                name: n(),
                transport,
            }));
        }
        if let Some(file) = &args.syslog_trust_anchor_file {
            let pem = std::fs::read_to_string(file)
                .with_context(|| format!("reading {}", file.display()))?;
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogTlsTrustAnchor {
                name: n(),
                pem: Some(pem),
            }));
        }
        if let Some(fingerprint) = &args.syslog_fingerprint {
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogTlsFingerprint {
                name: n(),
                fingerprint: Some(fingerprint.clone()),
            }));
        }
        if let Some(server_name) = &args.syslog_server_name {
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogTlsServerName {
                name: n(),
                server_name: Some(server_name.clone()),
            }));
        }
        if args.syslog_allow_tls12 || args.no_syslog_allow_tls12 {
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogTlsAllowTls12 {
                name: n(),
                allow: args.syslog_allow_tls12,
            }));
        }
        if let Some(rt) = &args.syslog_routing_table {
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogRoutingTable {
                name: n(),
                routing_table: Some(rt.clone()),
            }));
        }
        if let Some(l) = &args.syslog_level {
            let level = match l.as_str() {
                "error" => LogLevel::Error,
                "warn" => LogLevel::Warn,
                "info" => LogLevel::Info,
                "debug" => LogLevel::Debug,
                "trace" => LogLevel::Trace,
                _ => bail!("unknown --syslog-level '{l}'"),
            };
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogLevel {
                name: n(),
                level: Some(level),
            }));
        }
        if let Some(f) = &args.syslog_facility {
            const FACILITIES: [SyslogFacility; 8] = [
                SyslogFacility::Local0,
                SyslogFacility::Local1,
                SyslogFacility::Local2,
                SyslogFacility::Local3,
                SyslogFacility::Local4,
                SyslogFacility::Local5,
                SyslogFacility::Local6,
                SyslogFacility::Local7,
            ];
            let facility = f
                .strip_prefix("local")
                .and_then(|d| d.parse::<usize>().ok())
                .and_then(|i| FACILITIES.get(i).copied())
                .with_context(|| format!("unknown --syslog-facility '{f}'"))?;
            ops.push(ConfigOp::Logging(LoggingOp::SetSyslogFacility {
                name: n(),
                facility: Some(facility),
            }));
        }
    }
    for name in &args.no_syslog_servers {
        ops.push(ConfigOp::Logging(LoggingOp::RemoveSyslog {
            name: name.clone(),
        }));
    }
    for spec in &args.lldp_destination_interfaces {
        let (name, group) = spec
            .split_once('=')
            .context("--lldp-destination-interface takes <interface>=<group>")?;
        let destination = LldpDestination::from_name(group)
            .with_context(|| format!("unknown lldp destination group '{group}'"))?;
        ops.push(ConfigOp::Interface(InterfaceOp::Ensure {
            name: name.to_string(),
        }));
        ops.push(ConfigOp::Interface(InterfaceOp::SetLldpDestination {
            name: name.to_string(),
            destination,
        }));
    }

    if let Some(address) = args.rest_api_address {
        if args.clear_rest_api {
            bail!("--rest-api-address and --clear-rest-api are mutually exclusive");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetRestApi {
            name: args.routing_table.clone(),
            address,
            port: args.rest_api_port,
        }));
    } else if args.clear_rest_api {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::ClearRestApi {
            name: args.routing_table.clone(),
        }));
    }

    if let Some(address) = args.gnmi_api_address {
        if args.clear_gnmi_api {
            bail!("--gnmi-api-address and --clear-gnmi-api are mutually exclusive");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetGnmiApi {
            name: args.routing_table.clone(),
            address,
            port: args.gnmi_api_port,
        }));
    } else if args.clear_gnmi_api {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::ClearGnmiApi {
            name: args.routing_table.clone(),
        }));
    }

    if let Some(address) = args.ssh_server_address {
        if args.clear_ssh_server {
            bail!("--ssh-server-address and --clear-ssh-server are mutually exclusive");
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetSshServer {
            name: args.routing_table.clone(),
            address,
            port: args.ssh_server_port,
        }));
    } else if args.clear_ssh_server {
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::ClearSshServer {
            name: args.routing_table.clone(),
        }));
    }

    if let Some(name) = args.ospf_instance.clone() {
        let router_id = args
            .ospf_router_id
            .context("--ospf-router-id is required when --ospf-instance is set")?;
        ops.push(ConfigOp::OspfInstance(OspfInstanceOp::Ensure {
            name: name.clone(),
        }));
        ops.push(ConfigOp::OspfInstance(OspfInstanceOp::SetRouterId {
            name: name.clone(),
            router_id,
        }));
        if let Some(mbps) = args.ospf_reference_bandwidth {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetReferenceBandwidth {
                    name: name.clone(),
                    mbps: (mbps != 0).then_some(mbps),
                },
            ));
        }
        if let Some(max_lsa) = args.ospf_max_lsa {
            ops.push(ConfigOp::OspfInstance(OspfInstanceOp::SetMaxLsa {
                name: name.clone(),
                max_lsa: (max_lsa != 0).then_some(max_lsa),
            }));
        }
        if let Some(seconds) = args.ospf_graceful_restart_helper_max_grace_period {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetGracefulRestartHelperMaxGracePeriod {
                    name: name.clone(),
                    seconds: (seconds != 0).then_some(seconds),
                },
            ));
        }
        if let Some(grace_period) = args.ospf_graceful_restart_grace_period {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetGracefulRestartGracePeriod {
                    name: name.clone(),
                    grace_period: (grace_period != 0).then_some(grace_period),
                },
            ));
        }
        let throttle = nos_proto::SpfThrottle {
            initial_ms: args.ospf_spf_initial_ms,
            short_ms: args.ospf_spf_short_ms,
            long_ms: args.ospf_spf_long_ms,
            holddown_ms: args.ospf_spf_holddown_ms,
            time_to_learn_ms: args.ospf_spf_time_to_learn_ms,
        };
        if throttle != nos_proto::SpfThrottle::default() {
            ops.push(ConfigOp::OspfInstance(OspfInstanceOp::SetSpfThrottle {
                name: name.clone(),
                throttle,
            }));
        }
        if let Some(enabled) = args.ospf_remote_lfa {
            ops.push(ConfigOp::OspfInstance(OspfInstanceOp::SetRemoteLfa {
                name: name.clone(),
                enabled,
            }));
        }
        if let Some(enabled) = args.ospf_prefix_suppression {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetPrefixSuppression {
                    name: name.clone(),
                    enabled,
                },
            ));
        }
        if let Some(seconds) = args.ospf_max_metric_on_startup {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetMaxMetricOnStartup {
                    name: name.clone(),
                    seconds: (seconds != 0).then_some(seconds),
                },
            ));
        }
        if let Some(seconds) = args.ospf_max_metric_on_shutdown {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetMaxMetricOnShutdown {
                    name: name.clone(),
                    seconds: (seconds != 0).then_some(seconds),
                },
            ));
        }
        if let Some(enabled) = args.ospf_max_metric_administrative {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetMaxMetricAdministrative {
                    name: name.clone(),
                    enabled,
                },
            ));
        }
        if let Some(enabled) = args.ospf_host_router {
            ops.push(ConfigOp::OspfInstance(OspfInstanceOp::SetHostRouter {
                name: name.clone(),
                enabled,
            }));
        }
        if args.ospf_segment_routing.is_some()
            || !args.ospf_prefix_sid.is_empty()
            || !args.ospf_flex_algorithm.is_empty()
            || !args.ospf_flex_sid.is_empty()
        {
            ops.push(ConfigOp::OspfInstance(OspfInstanceOp::SetSegmentRouting {
                name: name.clone(),
                segment_routing: segment_routing(
                    args.ospf_segment_routing.as_deref(),
                    &args.ospf_prefix_sid,
                    &args.ospf_flex_algorithm,
                    &args.ospf_flex_sid,
                )?,
            }));
        }
        if let Some(mode) = args.ospf_ti_lfa.as_deref() {
            ops.push(ConfigOp::OspfInstance(OspfInstanceOp::SetTiLfa {
                name: name.clone(),
                mode: ti_lfa_mode(mode)?,
            }));
        }
        if let Some(enabled) = args.ospf_traffic_engineering {
            ops.push(ConfigOp::OspfInstance(
                OspfInstanceOp::SetTrafficEngineering {
                    name: name.clone(),
                    enabled,
                },
            ));
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::SetOspfInstance {
            name: args.routing_table.clone(),
            ospf_instance: name,
        }));
    } else if args.ospf_router_id.is_some() {
        bail!("--ospf-router-id requires --ospf-instance to also be set");
    }

    if let Some(spec) = &args.ospf_virtual_link {
        let instance = args.ospf_instance.clone().unwrap_or_default();
        let (area_id, router_id) = virtual_link_spec("--ospf-virtual-link", spec)?;
        ops.push(ConfigOp::OspfArea(OspfAreaOp::Ensure {
            instance: instance.clone(),
            area_id,
        }));
        ops.push(ConfigOp::OspfArea(OspfAreaOp::SetVirtualLink {
            instance,
            area_id,
            router_id,
        }));
    }
    if let Some(spec) = &args.ospf_clear_virtual_link {
        let (area_id, router_id) = virtual_link_spec("--ospf-clear-virtual-link", spec)?;
        ops.push(ConfigOp::OspfArea(OspfAreaOp::RemoveVirtualLink {
            instance: args.ospf_instance.clone().unwrap_or_default(),
            area_id,
            router_id,
        }));
    }

    if let Some(area_id) = args.ospf_area {
        let instance = args
            .ospf_instance
            .clone()
            .context("--ospf-area requires --ospf-instance to also be set")?;
        ops.push(ConfigOp::OspfArea(OspfAreaOp::Ensure {
            instance: instance.clone(),
            area_id,
        }));
        if let Some(area_type) = args.ospf_area_type {
            ops.push(ConfigOp::OspfArea(OspfAreaOp::SetAreaType {
                instance: instance.clone(),
                area_id,
                area_type,
            }));
        }
        if let Some(cost) = args.ospf_stub_default_cost {
            ops.push(ConfigOp::OspfArea(OspfAreaOp::SetStubDefaultCost {
                instance: instance.clone(),
                area_id,
                cost: (cost != 0).then_some(cost),
            }));
        }
        if args.ospf_nssa_default_originate {
            ops.push(ConfigOp::OspfArea(OspfAreaOp::SetNssaDefaultOriginate {
                instance: instance.clone(),
                area_id,
                enabled: true,
            }));
        }
        if let Some(seconds) = args.ospf_nssa_translator_hold_down {
            ops.push(ConfigOp::OspfArea(OspfAreaOp::SetNssaTranslatorHoldDown {
                instance: instance.clone(),
                area_id,
                seconds: Some(seconds),
            }));
        }
        if let Some(spec) = &args.ospf_area_range {
            let (cidr, not_advertise) = match spec.strip_suffix(":not-advertise") {
                Some(cidr) => (cidr, true),
                None => (spec.as_str(), false),
            };
            ops.push(ConfigOp::OspfArea(OspfAreaOp::SetRange {
                instance: instance.clone(),
                area_id,
                cidr: cidr
                    .parse()
                    .with_context(|| format!("--ospf-area-range: bad cidr {cidr:?}"))?,
                not_advertise,
            }));
        }
        if let Some(cidr) = args.ospf_clear_area_range {
            ops.push(ConfigOp::OspfArea(OspfAreaOp::RemoveRange {
                instance: instance.clone(),
                area_id,
                cidr,
            }));
        }
        if let Some(name) = args.ospf_profile.clone() {
            ops.push(ConfigOp::OspfProfile(OspfProfileOp::Ensure {
                instance: instance.clone(),
                area_id,
                name: name.clone(),
            }));
            if let Some(cost) = args.ospf_profile_cost {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetCost {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    cost,
                }));
            }
            if let Some(mtu) = args.ospf_profile_mtu {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetMtu {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    mtu,
                }));
            }
            if let Some(s) = args.ospf_srlg.as_deref() {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetSrlg {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    srlg: admin_groups(s)?,
                }));
            }
            if args.ospf_admin_groups.is_some()
                || args.ospf_te_metric.is_some()
                || args.ospf_delay.is_some()
            {
                ops.push(ConfigOp::OspfProfile(
                    OspfProfileOp::SetFlexLinkAttributes {
                        instance: instance.clone(),
                        area_id,
                        name: name.clone(),
                        admin_groups: args
                            .ospf_admin_groups
                            .as_deref()
                            .map(admin_groups)
                            .transpose()?
                            .unwrap_or_default(),
                        te_metric: args.ospf_te_metric,
                        delay: args.ospf_delay,
                    },
                ));
            }
            if let Some(enabled) = args.ospf_passive {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetPassive {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    enabled,
                }));
            }
            if let Some(enabled) = args.ospf_mtu_ignore {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetMtuIgnore {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    enabled,
                }));
            }
            if let Some(enabled) = args.ospf_lls {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetLls {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    enabled,
                }));
            }
            if let Some(enabled) = args.ospf_oob_resync {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetOobResync {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    enabled,
                }));
            }
            if let Some(enabled) = args.ospf_restart_signal_only {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetRestartSignalOnly {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    enabled,
                }));
            }
            if let Some(kind) = args.ospf_profile_network_type.as_deref() {
                let (instance, name) = (instance.clone(), name.clone());
                ops.push(ConfigOp::OspfProfile(match kind {
                    "clear" => OspfProfileOp::ClearNetworkType {
                        instance,
                        area_id,
                        name,
                    },
                    _ => OspfProfileOp::SetNetworkType {
                        instance,
                        area_id,
                        name,
                        network_type: match kind {
                            "point-to-point" => NetworkType::PointToPoint,
                            "broadcast" => NetworkType::Broadcast,
                            "point-to-multipoint" => NetworkType::PointToMultipoint,
                            other => bail!("--ospf-profile-network-type: unknown {other:?}"),
                        },
                    },
                }));
            }
            if let Some(hello_interval) = args.ospf_profile_hello_interval {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetHelloInterval {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    hello_interval,
                }));
            }
            if let Some(dead_interval) = args.ospf_profile_dead_interval {
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetDeadInterval {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    dead_interval,
                }));
            }
            // OSPF keys live in the admin keystore under labels derived from
            // the profile, so re-provisioning a new secret rotates in place (#509).
            if let Some(secret) = args.ospf_simple_password.clone() {
                let label = format!("ospf-{name}-simple");
                ops.push(ConfigOp::Admin(AdminOp::SetKey {
                    label: label.clone(),
                    secret,
                }));
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetSimpleAuth {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    key: label,
                }));
            }
            if let Some(enabled) = args.ospf_extended_seq {
                ops.push(ConfigOp::OspfProfile(
                    OspfProfileOp::SetExtendedSequenceNumbers {
                        instance: instance.clone(),
                        area_id,
                        name: name.clone(),
                        enabled,
                    },
                ));
            }
            if let Some(spec) = args.ospf_crypto_key.clone() {
                let (set_key, key) = labelled_crypto_key("ospf", &name, &spec)?;
                ops.push(set_key);
                ops.push(ConfigOp::OspfProfile(OspfProfileOp::SetCryptoKey {
                    instance,
                    area_id,
                    name,
                    key,
                }));
            }
        } else {
            if args.ospf_simple_password.is_some() {
                bail!("--ospf-simple-password requires --ospf-profile to also be set");
            }
            if args.ospf_crypto_key.is_some() {
                bail!("--ospf-crypto-key requires --ospf-profile to also be set");
            }
            if args.ospf_profile_cost.is_some() {
                bail!("--ospf-profile-cost requires --ospf-profile to also be set");
            }
            if args.ospf_profile_mtu.is_some() {
                bail!("--ospf-profile-mtu requires --ospf-profile to also be set");
            }
            if args.ospf_mtu_ignore.is_some() {
                bail!("--ospf-mtu-ignore requires --ospf-profile to also be set");
            }
            if args.ospf_lls.is_some() {
                bail!("--ospf-lls requires --ospf-profile to also be set");
            }
            if args.ospf_oob_resync.is_some() || args.ospf_restart_signal_only.is_some() {
                bail!("--ospf-oob-resync/--ospf-restart-signal-only require --ospf-profile to also be set");
            }
            if args.ospf_passive.is_some() {
                bail!("--ospf-passive requires --ospf-profile to also be set");
            }
            if args.ospf_admin_groups.is_some()
                || args.ospf_te_metric.is_some()
                || args.ospf_delay.is_some()
                || args.ospf_srlg.is_some()
            {
                bail!("--ospf-admin-groups/--ospf-te-metric/--ospf-delay/--ospf-srlg require --ospf-profile to also be set");
            }
            if args.ospf_profile_network_type.is_some() {
                bail!("--ospf-profile-network-type requires --ospf-profile to also be set");
            }
            if args.ospf_profile_hello_interval.is_some() {
                bail!("--ospf-profile-hello-interval requires --ospf-profile to also be set");
            }
            if args.ospf_profile_dead_interval.is_some() {
                bail!("--ospf-profile-dead-interval requires --ospf-profile to also be set");
            }
            if args.ospf_extended_seq.is_some() {
                bail!("--ospf-extended-seq requires --ospf-profile to also be set");
            }
        }
    } else if args.ospf_profile.is_some() {
        bail!("--ospf-profile requires --ospf-area to also be set");
    } else if args.ospf_simple_password.is_some() || args.ospf_crypto_key.is_some() {
        bail!("--ospf-simple-password/--ospf-crypto-key require --ospf-profile to also be set");
    } else if args.ospf_profile_mtu.is_some()
        || args.ospf_profile_cost.is_some()
        || args.ospf_mtu_ignore.is_some()
        || args.ospf_lls.is_some()
        || args.ospf_oob_resync.is_some()
        || args.ospf_restart_signal_only.is_some()
        || args.ospf_passive.is_some()
        || args.ospf_admin_groups.is_some()
        || args.ospf_te_metric.is_some()
        || args.ospf_delay.is_some()
        || args.ospf_srlg.is_some()
        || args.ospf_profile_network_type.is_some()
        || args.ospf_profile_hello_interval.is_some()
        || args.ospf_profile_dead_interval.is_some()
        || args.ospf_extended_seq.is_some()
    {
        bail!(
            "--ospf-profile-mtu/--ospf-profile-hello-interval/--ospf-profile-dead-interval/--ospf-extended-seq require \
             --ospf-profile to also be set"
        );
    }

    if let Some(profile) = args.ospf_interface_profile.clone() {
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::SetOspfProfile {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            ospf_profile: profile,
        }));
    }

    if let Some(profile) = args.ospf_broadcast_domain_profile.clone() {
        ops.push(ConfigOp::BroadcastDomain(
            BroadcastDomainOp::SetOspfProfile {
                name: args.broadcast_domain.clone(),
                ospf_profile: profile,
            },
        ));
    }

    if args.ospfv3_instance.is_none()
        && (args.ospfv3_extended_lsa || args.ospfv3_extended_lsa_sparse)
    {
        bail!("--ospfv3-extended-lsa and --ospfv3-extended-lsa-sparse require --ospfv3-instance");
    }
    if let Some(name) = args.ospfv3_instance.clone() {
        let router_id = args
            .ospfv3_router_id
            .context("--ospfv3-router-id is required when --ospfv3-instance is set")?;
        ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::Ensure {
            name: name.clone(),
        }));
        ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetRouterId {
            name: name.clone(),
            router_id,
        }));
        if args.ospfv3_extended_lsa && args.ospfv3_extended_lsa_sparse {
            bail!("--ospfv3-extended-lsa and --ospfv3-extended-lsa-sparse are mutually exclusive");
        }
        // Each mode flag switches the other off: provisioning is cumulative.
        if args.ospfv3_extended_lsa || args.ospfv3_extended_lsa_sparse {
            ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetExtendedLsa {
                name: name.clone(),
                enabled: args.ospfv3_extended_lsa,
            }));
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetExtendedLsaSparse {
                    name: name.clone(),
                    enabled: args.ospfv3_extended_lsa_sparse,
                },
            ));
        }
        if let Some(af) = &args.ospfv3_address_family {
            let address_family = match af.as_str() {
                "ipv6-unicast" => nos_proto::Ospfv3AddressFamily::Ipv6Unicast,
                "ipv4-unicast" => nos_proto::Ospfv3AddressFamily::Ipv4Unicast,
                other => anyhow::bail!("--ospfv3-address-family: unknown `{other}`"),
            };
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetAddressFamily {
                    name: name.clone(),
                    address_family,
                },
            ));
        }
        if let Some(mbps) = args.ospfv3_reference_bandwidth {
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetReferenceBandwidth {
                    name: name.clone(),
                    mbps: (mbps != 0).then_some(mbps),
                },
            ));
        }
        if let Some(max_lsa) = args.ospfv3_max_lsa {
            ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetMaxLsa {
                name: name.clone(),
                max_lsa: (max_lsa != 0).then_some(max_lsa),
            }));
        }
        if let Some(seconds) = args.ospfv3_graceful_restart_helper_max_grace_period {
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetGracefulRestartHelperMaxGracePeriod {
                    name: name.clone(),
                    seconds: (seconds != 0).then_some(seconds),
                },
            ));
        }
        if let Some(seconds) = args.ospfv3_max_metric_on_startup {
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetMaxMetricOnStartup {
                    name: name.clone(),
                    seconds: (seconds != 0).then_some(seconds),
                },
            ));
        }
        if let Some(seconds) = args.ospfv3_max_metric_on_shutdown {
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetMaxMetricOnShutdown {
                    name: name.clone(),
                    seconds: (seconds != 0).then_some(seconds),
                },
            ));
        }
        if let Some(enabled) = args.ospfv3_max_metric_administrative {
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetMaxMetricAdministrative {
                    name: name.clone(),
                    enabled,
                },
            ));
        }
        if args.ospfv3_segment_routing.is_some()
            || !args.ospfv3_prefix_sid.is_empty()
            || !args.ospfv3_flex_algorithm.is_empty()
            || !args.ospfv3_flex_sid.is_empty()
        {
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetSegmentRouting {
                    name: name.clone(),
                    segment_routing: segment_routing_v3(
                        args.ospfv3_segment_routing.as_deref(),
                        &args.ospfv3_prefix_sid,
                        &args.ospfv3_flex_algorithm,
                        &args.ospfv3_flex_sid,
                    )?,
                },
            ));
        }
        if let Some(mode) = args.ospfv3_ti_lfa.as_deref() {
            ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetTiLfa {
                name: name.clone(),
                mode: ti_lfa_mode(mode)?,
            }));
        }
        if let Some(grace_period) = args.ospfv3_graceful_restart_grace_period {
            ops.push(ConfigOp::Ospfv3Instance(
                Ospfv3InstanceOp::SetGracefulRestartGracePeriod {
                    name: name.clone(),
                    grace_period: Some(grace_period),
                },
            ));
        }
        ops.push(ConfigOp::RoutingTable(RoutingTableOp::AddOspfv3Instance {
            name: args.routing_table.clone(),
            ospfv3_instance: name,
        }));
    } else if args.ospfv3_router_id.is_some() {
        bail!("--ospfv3-router-id requires --ospfv3-instance to also be set");
    }

    if let Some(spec) = &args.ospfv3_virtual_link {
        let instance = args.ospfv3_instance.clone().unwrap_or_default();
        let (area_id, router_id) = virtual_link_spec("--ospfv3-virtual-link", spec)?;
        ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::Ensure {
            instance: instance.clone(),
            area_id,
        }));
        ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetVirtualLink {
            instance,
            area_id,
            router_id,
        }));
    }
    if let Some(spec) = &args.ospfv3_clear_virtual_link {
        let (area_id, router_id) = virtual_link_spec("--ospfv3-clear-virtual-link", spec)?;
        ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::RemoveVirtualLink {
            instance: args.ospfv3_instance.clone().unwrap_or_default(),
            area_id,
            router_id,
        }));
    }

    if let Some(area_id) = args.ospfv3_area {
        let instance = args
            .ospfv3_instance
            .clone()
            .context("--ospfv3-area requires --ospfv3-instance to also be set")?;
        ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::Ensure {
            instance: instance.clone(),
            area_id,
        }));
        if let Some(area_type) = args.ospfv3_area_type {
            ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetAreaType {
                instance: instance.clone(),
                area_id,
                area_type,
            }));
        }
        if let Some(cost) = args.ospfv3_stub_default_cost {
            ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetStubDefaultCost {
                instance: instance.clone(),
                area_id,
                cost: (cost != 0).then_some(cost),
            }));
        }
        if let Some(seconds) = args.ospfv3_nssa_translator_hold_down {
            ops.push(ConfigOp::Ospfv3Area(
                Ospfv3AreaOp::SetNssaTranslatorHoldDown {
                    instance: instance.clone(),
                    area_id,
                    seconds: Some(seconds),
                },
            ));
        }
        if let Some(spec) = &args.ospfv3_area_range {
            let (cidr, not_advertise) = match spec.strip_suffix(":not-advertise") {
                Some(cidr) => (cidr, true),
                None => (spec.as_str(), false),
            };
            ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetRange {
                instance: instance.clone(),
                area_id,
                cidr: cidr
                    .parse()
                    .with_context(|| format!("--ospfv3-area-range: bad cidr {cidr:?}"))?,
                not_advertise,
            }));
        }
        if let Some(cidr) = args.ospfv3_clear_area_range {
            ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::RemoveRange {
                instance: instance.clone(),
                area_id,
                cidr,
            }));
        }
        if let Some(name) = args.ospfv3_profile.clone() {
            ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::Ensure {
                instance: instance.clone(),
                area_id,
                name: name.clone(),
            }));
            if let Some(mtu) = args.ospfv3_profile_mtu {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetMtu {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    mtu,
                }));
            }
            if let Some(cost) = args.ospfv3_profile_cost {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetCost {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    cost,
                }));
            }
            if let Some(hello_interval) = args.ospfv3_profile_hello_interval {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetHelloInterval {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    hello_interval,
                }));
            }
            if let Some(dead_interval) = args.ospfv3_profile_dead_interval {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetDeadInterval {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    dead_interval,
                }));
            }
            if let Some(enabled) = args.ospfv3_passive {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetPassive {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    enabled,
                }));
            }
            if let Some(s) = args.ospfv3_srlg.as_deref() {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetSrlg {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    srlg: admin_groups(s)?,
                }));
            }
            if args.ospfv3_admin_groups.is_some()
                || args.ospfv3_te_metric.is_some()
                || args.ospfv3_delay.is_some()
            {
                ops.push(ConfigOp::Ospfv3Profile(
                    Ospfv3ProfileOp::SetFlexLinkAttributes {
                        instance: instance.clone(),
                        area_id,
                        name: name.clone(),
                        admin_groups: args
                            .ospfv3_admin_groups
                            .as_deref()
                            .map(admin_groups)
                            .transpose()?
                            .unwrap_or_default(),
                        te_metric: args.ospfv3_te_metric,
                        delay: args.ospfv3_delay,
                    },
                ));
            }
            if let Some(enabled) = args.ospfv3_mtu_ignore {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetMtuIgnore {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    enabled,
                }));
            }
            if let Some(kind) = args.ospfv3_profile_network_type.as_deref() {
                let (instance, name) = (instance.clone(), name.clone());
                ops.push(ConfigOp::Ospfv3Profile(match kind {
                    "clear" => Ospfv3ProfileOp::ClearNetworkType {
                        instance,
                        area_id,
                        name,
                    },
                    _ => Ospfv3ProfileOp::SetNetworkType {
                        instance,
                        area_id,
                        name,
                        network_type: match kind {
                            "point-to-point" => NetworkType::PointToPoint,
                            "broadcast" => NetworkType::Broadcast,
                            "point-to-multipoint" => NetworkType::PointToMultipoint,
                            "hybrid" => NetworkType::Hybrid,
                            other => bail!("--ospfv3-profile-network-type: unknown {other:?}"),
                        },
                    },
                }));
            }
            if let Some(id) = args.ospfv3_instance_id {
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetInstanceId {
                    instance: instance.clone(),
                    area_id,
                    name: name.clone(),
                    instance_id: (id != 0).then_some(id),
                }));
            }
            if let Some(spec) = args.ospfv3_crypto_key.clone() {
                let (set_key, key) = labelled_crypto_key("ospfv3", &name, &spec)?;
                if key.algorithm == OspfCryptoAlgorithm::Md5 {
                    bail!("--ospfv3-crypto-key: RFC 7166 has no md5, use an hmac-sha algorithm");
                }
                ops.push(set_key);
                ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetCryptoKey {
                    instance,
                    area_id,
                    name,
                    key,
                }));
            }
        } else if args.ospfv3_profile_mtu.is_some()
            || args.ospfv3_profile_hello_interval.is_some()
            || args.ospfv3_profile_dead_interval.is_some()
            || args.ospfv3_mtu_ignore.is_some()
            || args.ospfv3_passive.is_some()
            || args.ospfv3_admin_groups.is_some()
            || args.ospfv3_te_metric.is_some()
            || args.ospfv3_delay.is_some()
            || args.ospfv3_srlg.is_some()
            || args.ospfv3_crypto_key.is_some()
            || args.ospfv3_instance_id.is_some()
            || args.ospfv3_profile_network_type.is_some()
        {
            bail!(
                "--ospfv3-profile-mtu/--ospfv3-profile-hello-interval/--ospfv3-profile-dead-interval/--ospfv3-mtu-ignore/--ospfv3-passive/--ospfv3-crypto-key/--ospfv3-instance-id require --ospfv3-profile to also be set"
            );
        }
    } else if args.ospfv3_profile.is_some() {
        bail!("--ospfv3-profile requires --ospfv3-area to also be set");
    }

    if args.bfd_unsolicited {
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::SetBfdUnsolicited {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            bfd_unsolicited: BFD_PROFILE.to_string(),
        }));
    }
    if args.no_bfd_unsolicited {
        ops.push(ConfigOp::Subinterface(
            SubinterfaceOp::ClearBfdUnsolicited {
                interface: args.interface.clone(),
                tag: args.subinterface_tag,
            },
        ));
    }

    if let Some(profile) = args.ospfv3_interface_profile.clone() {
        ops.push(ConfigOp::Subinterface(SubinterfaceOp::AddOspfv3Profile {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            ospfv3_profile: profile,
        }));
    }

    if let Some(spec) = &args.ospfv3_extra_instance {
        push_extra_ospfv3_instance(args, spec, &mut ops)?;
    }
    if let Some(spec) = &args.ospfv3_remove_extra_instance {
        remove_extra_ospfv3_instance(args, spec, &mut ops)?;
    }

    if let Some(profile) = args.ospfv3_broadcast_domain_profile.clone() {
        ops.push(ConfigOp::BroadcastDomain(
            BroadcastDomainOp::AddOspfv3Profile {
                name: args.broadcast_domain.clone(),
                ospfv3_profile: profile,
            },
        ));
    }
    if let Some(profile) = args.clear_ospfv3_broadcast_domain_profile.clone() {
        ops.push(ConfigOp::BroadcastDomain(
            BroadcastDomainOp::RemoveOspfv3Profile {
                name: args.broadcast_domain.clone(),
                ospfv3_profile: profile,
            },
        ));
    }
    ops.extend(isis::ops(args)?);
    Ok(ops)
}

/// `--ospfv3-extra-instance`'s `<name>:<router-id>:<profile>:<instance-id>[:ipv4]`.
fn push_extra_ospfv3_instance(
    args: &Args,
    spec: &str,
    ops: &mut Vec<ConfigOp>,
) -> anyhow::Result<()> {
    let bad = || {
        format!(
            "--ospfv3-extra-instance: expected name:router-id:profile:instance-id[:ipv4], got {spec:?}"
        )
    };
    let parts: Vec<&str> = spec.split(':').collect();
    let (name, rid, profile, id, ipv4) = match parts[..] {
        [n, r, p, i] => (n, r, p, i, false),
        [n, r, p, i, "ipv4"] => (n, r, p, i, true),
        _ => bail!(bad()),
    };
    let router_id: Ipv4Addr = rid.parse().with_context(bad)?;
    let instance_id: u8 = id.parse().with_context(bad)?;
    let area_id = args
        .ospfv3_area
        .context("--ospfv3-extra-instance requires --ospfv3-area")?;
    let (name, profile) = (name.to_string(), profile.to_string());
    ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::Ensure {
        name: name.clone(),
    }));
    ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetRouterId {
        name: name.clone(),
        router_id,
    }));
    if ipv4 {
        ops.push(ConfigOp::Ospfv3Instance(
            Ospfv3InstanceOp::SetAddressFamily {
                name: name.clone(),
                address_family: nos_proto::Ospfv3AddressFamily::Ipv4Unicast,
            },
        ));
    }
    ops.push(ConfigOp::Ospfv3Area(Ospfv3AreaOp::Ensure {
        instance: name.clone(),
        area_id,
    }));
    ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::Ensure {
        instance: name.clone(),
        area_id,
        name: profile.clone(),
    }));
    ops.push(ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetInstanceId {
        instance: name.clone(),
        area_id,
        name: profile.clone(),
        instance_id: (instance_id != 0).then_some(instance_id),
    }));
    ops.push(ConfigOp::RoutingTable(RoutingTableOp::AddOspfv3Instance {
        name: args.routing_table.clone(),
        ospfv3_instance: name,
    }));
    ops.push(ConfigOp::Subinterface(SubinterfaceOp::AddOspfv3Profile {
        interface: args.interface.clone(),
        tag: args.subinterface_tag,
        ospfv3_profile: profile,
    }));
    Ok(())
}

/// `--ospfv3-remove-extra-instance <name>:<profile>`: references first (the
/// commit validator rejects a dangling one), the instance section last.
fn remove_extra_ospfv3_instance(
    args: &Args,
    spec: &str,
    ops: &mut Vec<ConfigOp>,
) -> anyhow::Result<()> {
    let (name, profile) = spec.split_once(':').with_context(|| {
        format!("--ospfv3-remove-extra-instance: expected name:profile, got {spec:?}")
    })?;
    ops.push(ConfigOp::Subinterface(
        SubinterfaceOp::RemoveOspfv3Profile {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            ospfv3_profile: profile.to_string(),
        },
    ));
    ops.push(ConfigOp::RoutingTable(
        RoutingTableOp::RemoveOspfv3Instance {
            name: args.routing_table.clone(),
            ospfv3_instance: name.to_string(),
        },
    ));
    ops.push(ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::Delete {
        name: name.to_string(),
    }));
    Ok(())
}

/// Parses `--ospf-crypto-key`/`--ospfv3-crypto-key`'s `<key-id>:<algorithm>:
/// <key>` shape into a single `OspfCryptoKey`, always marked current — this
/// tool only ever provisions one active key at a time (rotation isn't part
/// of the e2e scenario these flags exist for). `<key-id>` is 0-65535; a
/// classic `OSPFv2` key above 255 is refused at commit, not here.
fn parse_ospf_crypto_key(spec: &str) -> anyhow::Result<OspfCryptoKey> {
    let mut parts = spec.splitn(3, ':');
    let (Some(key_id), Some(algorithm), Some(key)) = (parts.next(), parts.next(), parts.next())
    else {
        bail!("--ospf-crypto-key must be <key-id>:<algorithm>:<key>, got '{spec}'");
    };
    let key_id = key_id
        .parse::<u16>()
        .with_context(|| format!("invalid --ospf-crypto-key key-id in '{spec}'"))?;
    let algorithm = match algorithm {
        "md5" => OspfCryptoAlgorithm::Md5,
        "hmac-sha1" => OspfCryptoAlgorithm::HmacSha1,
        "hmac-sha256" => OspfCryptoAlgorithm::HmacSha256,
        "hmac-sha384" => OspfCryptoAlgorithm::HmacSha384,
        "hmac-sha512" => OspfCryptoAlgorithm::HmacSha512,
        other => bail!("unknown --ospf-crypto-key algorithm '{other}' in '{spec}'"),
    };
    Ok(OspfCryptoKey {
        key_id,
        algorithm,
        key: key.to_string(),
        is_current: true,
    })
}

/// Splits a parsed `--ospf{,v3}-crypto-key` into the `AdminOp::SetKey` that
/// stores its secret (label `<proto>-<profile>-key<id>`) and the key
/// carrying that label.
fn labelled_crypto_key(
    proto: &str,
    profile: &str,
    spec: &str,
) -> anyhow::Result<(ConfigOp, OspfCryptoKey)> {
    let mut key = parse_ospf_crypto_key(spec)?;
    let label = format!("{proto}-{profile}-key{}", key.key_id);
    let secret = std::mem::replace(&mut key.key, label.clone());
    Ok((ConfigOp::Admin(AdminOp::SetKey { label, secret }), key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evpn_max_remote_macs_sets_and_zero_clears() {
        for (n, max) in [("7", Some(7)), ("0", None)] {
            let o = ops(&["--broadcast-domain", "bd1", "--evpn-max-remote-macs", n]).unwrap();
            assert!(o.contains(&ConfigOp::BroadcastDomain(
                BroadcastDomainOp::SetMaxRemoteMacs {
                    name: "bd1".into(),
                    max
                }
            )));
        }
    }

    /// `build_ops` over the required base flags plus `extra`.
    fn ops(extra: &[&str]) -> anyhow::Result<Vec<ConfigOp>> {
        let base = [
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "65001",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "65002",
            "--peer",
            "10.0.0.2",
        ];
        let argv: Vec<String> = base
            .iter()
            .chain(extra.iter())
            .map(ToString::to_string)
            .collect();
        // Same 2 MiB-stack workaround as `parse` below (a new flag tipped it).
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || build_ops(&Args::try_parse_from(argv)?))
            .unwrap()
            .join()
            .unwrap()
    }

    fn err(extra: &[&str]) -> String {
        format!("{:#}", ops(extra).unwrap_err())
    }

    fn has(ops: &[ConfigOp], op: &ConfigOp) {
        assert!(ops.contains(op), "{op:?} missing from {ops:#?}");
    }

    /// #2072.
    #[test]
    fn inter_as_and_site_of_origin_flags() {
        let o = ops(&["--vpn-next-hop-self", "--site-of-origin", "65000:77"]).unwrap();
        has(
            &o,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetVpnNextHopSelf {
                instance: "r1".into(),
                name: "pg1".into(),
                enabled: true,
            }),
        );
        has(
            &o,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetSiteOfOrigin {
                instance: "r1".into(),
                name: "pg1".into(),
                site_of_origin: Some("65000:77".into()),
            }),
        );
    }

    /// BGP-LS flags (#2061).
    #[test]
    fn link_state_flags() {
        let o = ops(&[
            "--link-state",
            "--link-state-receive",
            "--link-state-source",
            "ls1:isis:i1:7",
            "--remove-link-state-source",
            "ls2",
        ])
        .unwrap();
        has(
            &o,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::AddAddressFamily {
                instance: "r1".into(),
                name: "pg1".into(),
                af: AddressFamily::LinkState,
            }),
        );
        has(
            &o,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetLinkStateReceive {
                instance: "r1".into(),
                name: "pg1".into(),
                enabled: true,
            }),
        );
        has(
            &o,
            &ConfigOp::BgpInstance(BgpInstanceOp::SetLinkStateSource {
                name: "r1".into(),
                source: nos_proto::BgpLinkStateSource {
                    name: "ls1".into(),
                    protocol: nos_proto::LinkStateProtocol::Isis,
                    igp_instance: "i1".into(),
                    instance_id: 7,
                },
            }),
        );
        has(
            &o,
            &ConfigOp::BgpInstance(BgpInstanceOp::RemoveLinkStateSource {
                name: "r1".into(),
                source_name: "ls2".into(),
            }),
        );
        assert!(ops(&["--link-state-source", "a:b"]).is_err());
    }

    /// #1740/#1741 flags turn into their ops.
    #[test]
    fn bgp_bundle_flags() {
        let o = ops(&[
            "--remote-as-kind",
            "external",
            "--allowas-in",
            "2",
            "--as-override",
            "--remove-private-as",
            "--remove-private-as-all",
            "--default-originate-ipv4",
            "--default-originate-policy",
            "p",
            "--listen-range",
            "10.9.0.0/16",
            "--listen-range-peer-group",
            "pg1",
            "--listen-limit",
            "5",
            "--listen-idle",
            "7",
            "--remove-listen-range",
            "10.8.0.0/16",
            "--remove-peer",
            "10.0.0.9",
            "--interface-peer",
            "eth1",
            "--remove-interface-peer",
            "eth2",
            "--labeled-unicast",
        ])
        .unwrap();
        has(
            &o,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::AddAddressFamily {
                instance: "r1".into(),
                name: "pg1".into(),
                af: AddressFamily::Ipv4LabeledUnicast,
            }),
        );
        has(
            &o,
            &ConfigOp::BgpPeer(BgpPeerOp::Delete {
                instance: "r1".into(),
                remote_address: "10.0.0.9".parse().unwrap(),
            }),
        );
        has(
            &o,
            &ConfigOp::BgpInstance(BgpInstanceOp::SetInterfacePeer {
                name: "r1".into(),
                peer: nos_proto::BgpInterfacePeer {
                    interface: "eth1".into(),
                    peer_group: "pg1".into(),
                },
            }),
        );
        has(
            &o,
            &ConfigOp::BgpInstance(BgpInstanceOp::RemoveInterfacePeer {
                name: "r1".into(),
                interface: "eth2".into(),
            }),
        );
        let pg = |op| ConfigOp::BgpPeerGroup(op);
        has(
            &o,
            &pg(BgpPeerGroupOp::SetRemoteAsKind {
                instance: "r1".into(),
                name: "pg1".into(),
                kind: Some(nos_proto::RemoteAsKind::External),
            }),
        );
        has(
            &o,
            &pg(BgpPeerGroupOp::SetAsPathKnobs {
                instance: "r1".into(),
                name: "pg1".into(),
                allowas_in: Some(2),
                as_override: true,
                remove_private_as: Some(nos_proto::BgpRemovePrivateAs {
                    all: true,
                    replace_as: false,
                }),
            }),
        );
        has(
            &o,
            &pg(BgpPeerGroupOp::SetDefaultOriginate {
                instance: "r1".into(),
                name: "pg1".into(),
                ipv4: Some(nos_proto::BgpDefaultOriginate {
                    policy: Some("p".into()),
                }),
                ipv6: None,
            }),
        );
        has(
            &o,
            &ConfigOp::BgpInstance(BgpInstanceOp::SetListenLimits {
                name: "r1".into(),
                limit: Some(5),
                idle: Some(7),
            }),
        );
        has(
            &o,
            &ConfigOp::BgpInstance(BgpInstanceOp::RemoveListenRange {
                name: "r1".into(),
                prefix: "10.8.0.0/16".parse().unwrap(),
            }),
        );
        assert!(err(&["--remote-as-kind", "sideways"]).contains("unknown remote-as kind"));
    }

    #[test]
    fn address6_extra_flags() {
        let extra: IpNet = "2001:db8:3::2/64".parse().unwrap();
        let add = ops(&[
            "--address6",
            "2001:db8::1/64",
            "--address6-extra",
            "2001:db8:3::2/64",
        ])
        .unwrap();
        has(
            &add,
            &ConfigOp::Subinterface(SubinterfaceOp::AddAddress {
                interface: "eth0".into(),
                tag: 0,
                address: extra,
                label: None,
            }),
        );
        let rm = ops(&["--remove-address6-extra", "2001:db8:3::2/64"]).unwrap();
        has(
            &rm,
            &ConfigOp::Subinterface(SubinterfaceOp::RemoveAddress {
                interface: "eth0".into(),
                tag: 0,
                address: extra,
            }),
        );
        assert!(err(&["--address6-extra", "2001:db8:3::2/64"]).contains("address6"));
    }

    #[test]
    fn bgp_auth_flags_emit_the_key_before_the_label_reference() {
        let set = ops(&[
            "--md5-password",
            "pw",
            "--ao-send-id",
            "7",
            "--ao-key-secret",
            "aopw",
            "--rpki-cache",
            "192.0.2.5:3323",
            "--rpki-cache-md5-password",
            "cpw",
        ])
        .unwrap();
        let at = |op: &ConfigOp| {
            set.iter()
                .position(|o| o == op)
                .unwrap_or_else(|| panic!("{op:?}"))
        };
        let key = |label: &str, secret: &str| {
            ConfigOp::Admin(AdminOp::SetKey {
                label: label.into(),
                secret: secret.into(),
            })
        };
        let md5 = ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetMd5Auth {
            instance: set_instance(&set),
            name: "pg1".into(),
            key_ref: "md5-pg1".into(),
        });
        assert!(at(&key("md5-pg1", "pw")) < at(&md5));
        let ao_at = set
            .iter()
            .position(|o| matches!(o, ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetAoKey { key, .. }) if key.key_ref == "ao-pg1-7"))
            .expect("SetAoKey");
        assert!(at(&key("ao-pg1-7", "aopw")) < ao_at);
        let cache_at = set
            .iter()
            .position(|o| matches!(o, ConfigOp::BgpInstance(BgpInstanceOp::SetRpkiCache { .. })))
            .expect("SetRpkiCache");
        assert!(at(&key("rpki-192-0-2-5", "cpw")) < cache_at);
    }

    #[test]
    fn rpki_tls_and_aspa_flags() {
        let dir = tempfile::tempdir().unwrap();
        let pem = dir.path().join("ca.pem");
        std::fs::write(&pem, "PEM").unwrap();
        let file = pem.to_str().unwrap();
        let set = ops(&[
            "--rpki-cache",
            "192.0.2.5:324",
            "--rpki-cache-tls-anchor-file",
            file,
            "--rpki-cache-tls-server-name",
            "cache.example",
            "--aspa-reject-invalid",
        ])
        .unwrap();
        let tls = set.iter().find_map(|o| match o {
            ConfigOp::BgpInstance(BgpInstanceOp::SetRpkiCache { cache, .. }) => cache.tls.clone(),
            _ => None,
        });
        assert_eq!(
            tls,
            Some(nos_proto::RpkiTls {
                trust_anchor: Some("PEM".into()),
                fingerprint: None,
                server_name: Some("cache.example".into()),
            })
        );
        assert!(set.iter().any(|o| matches!(
            o,
            ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetAspaRejectInvalid { enabled: true, .. })
        )));
        assert!(ops(&[
            "--rpki-cache",
            "192.0.2.5:324",
            "--rpki-cache-tls-anchor-file",
            "/nonexistent",
        ])
        .is_err());
    }

    #[test]
    fn bmp_station_flags_emit_named_stations() {
        let set = ops(&[
            "--bmp-station",
            "192.0.2.5:5000",
            "--bmp-station",
            "[2001:db8::1]:1",
        ])
        .unwrap();
        let names: Vec<_> = set
            .iter()
            .filter_map(|o| match o {
                ConfigOp::BgpInstance(BgpInstanceOp::SetBmpStation { station, .. }) => {
                    Some((station.name.clone(), station.port))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            names,
            [("bmp-1".to_string(), 5000), ("bmp-2".to_string(), 1)]
        );
    }

    #[test]
    fn bmp_monitor_flag_sets_every_station_and_defaults_to_both() {
        let monitors = |extra: &[&str]| {
            let mut a = vec!["--bmp-station", "192.0.2.5:5000"];
            a.extend_from_slice(extra);
            ops(&a)
                .unwrap()
                .iter()
                .filter_map(|o| match o {
                    ConfigOp::BgpInstance(BgpInstanceOp::SetBmpStation { station, .. }) => {
                        Some(station.monitor)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(monitors(&[]), [nos_proto::BmpMonitor::Both]);
        assert_eq!(
            monitors(&["--bmp-monitor", "pre-policy"]),
            [nos_proto::BmpMonitor::PrePolicy]
        );
    }

    #[test]
    fn loc_rib_and_orf_flags_become_ops() {
        let all = ops(&[
            "--bmp-station",
            "192.0.2.5:5000",
            "--bmp-monitor-loc-rib",
            "--orf-receive",
            "--orf-send",
            "pl",
        ])
        .unwrap();
        assert!(all.iter().any(|o| matches!(
            o,
            ConfigOp::BgpInstance(BgpInstanceOp::SetBmpStation { station, .. })
                if station.monitor_loc_rib
        )));
        assert!(all.iter().any(|o| matches!(
            o,
            ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetOrfReceive { enabled: true, .. })
        )));
        assert!(all.iter().any(|o| matches!(
            o,
            ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetOrfSend { prefix_list: Some(l), .. })
                if l == "pl"
        )));
    }

    #[test]
    fn bmp_monitor_out_flag_sets_every_station_and_defaults_to_none() {
        let outs = |extra: &[&str]| {
            let mut a = vec!["--bmp-station", "192.0.2.5:5000"];
            a.extend_from_slice(extra);
            ops(&a)
                .unwrap()
                .iter()
                .filter_map(|o| match o {
                    ConfigOp::BgpInstance(BgpInstanceOp::SetBmpStation { station, .. }) => {
                        Some(station.monitor_out)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(outs(&[]), [nos_proto::BmpMonitorOut::None]);
        assert_eq!(
            outs(&["--bmp-monitor-out", "both"]),
            [nos_proto::BmpMonitorOut::Both]
        );
    }

    /// The BGP instance name the default flags provision.
    fn set_instance(set: &[ConfigOp]) -> String {
        set.iter()
            .find_map(|o| match o {
                ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetAoKey { instance, .. }) => {
                    Some(instance.clone())
                }
                _ => None,
            })
            .expect("SetAoKey")
    }

    #[test]
    fn ospf_auth_flags_emit_the_key_before_the_label_reference() {
        let set = ops(&[
            "--ospf-instance",
            "o1",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p1",
            "--ospf-simple-password",
            "pw",
        ])
        .unwrap();
        let key = ConfigOp::Admin(AdminOp::SetKey {
            label: "ospf-p1-simple".into(),
            secret: "pw".into(),
        });
        let at = set.iter().position(|o| *o == key).expect("SetKey");
        let auth = set
            .iter()
            .position(|o| matches!(o, ConfigOp::OspfProfile(OspfProfileOp::SetSimpleAuth { key, .. }) if key == "ospf-p1-simple"))
            .expect("SetSimpleAuth");
        assert!(at < auth);
        let set = ops(&[
            "--ospf-instance",
            "o1",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p1",
            "--ospf-crypto-key",
            "7:hmac-sha256:sek",
        ])
        .unwrap();
        let at = set
            .iter()
            .position(|o| matches!(o, ConfigOp::Admin(AdminOp::SetKey { label, secret }) if label == "ospf-p1-key7" && secret == "sek"))
            .expect("SetKey");
        let auth = set
            .iter()
            .position(|o| matches!(o, ConfigOp::OspfProfile(OspfProfileOp::SetCryptoKey { key, .. }) if key.key == "ospf-p1-key7"))
            .expect("SetCryptoKey");
        assert!(at < auth);
    }

    #[test]
    fn no_enforce_first_as_flag_turns_the_check_off() {
        let ops = ops(&["--no-enforce-first-as"]).unwrap();
        has(
            &ops,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetEnforceFirstAs {
                instance: "r1".into(),
                name: "pg1".into(),
                enabled: false,
            }),
        );
    }

    #[test]
    fn flowspec_policy_flags_set_the_peer_group_policies() {
        let ops = ops(&[
            "--flowspec-import-policy",
            "fs-in",
            "--flowspec-export-policy",
            "fs-out",
        ])
        .unwrap();
        for (export, policy) in [(false, "fs-in"), (true, "fs-out")] {
            has(
                &ops,
                &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetFlowspecPolicy {
                    instance: "r1".into(),
                    name: "pg1".into(),
                    export,
                    policy: Some(policy.into()),
                }),
            );
        }
    }

    #[test]
    fn evpn_export_policy_flag_sets_the_peer_group_policy() {
        let ops = ops(&["--evpn-export-policy", "rt-only"]).unwrap();
        assert!(ops.iter().any(|o| matches!(
            o,
            ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetEvpnExportPolicy { evpn_export_policy, .. })
                if evpn_export_policy == "rt-only"
        )));
    }

    #[test]
    fn sr_flags_build_the_whole_segment_routing_section() {
        let section = |flags: &[&str]| {
            let base = [
                "nos-provision",
                "--address=10.0.0.1/24",
                "--asn=65001",
                "--router-id=1.1.1.1",
                "--remote-as=65002",
                "--peer=10.0.0.2",
            ];
            let line: Vec<String> = [&base, flags]
                .concat()
                .into_iter()
                .map(str::to_string)
                .collect();
            // `Args` is too big for a test thread's stack.
            let args = std::thread::Builder::new()
                .stack_size(16 << 20)
                .spawn(move || Args::try_parse_from(line).unwrap())
                .unwrap()
                .join()
                .unwrap();
            sr_ops(&args).map(|ops| match ops.last() {
                Some(ConfigOp::RoutingTable(RoutingTableOp::SetSegmentRouting {
                    segment_routing,
                    ..
                })) => Some(segment_routing.clone()),
                _ => None,
            })
        };
        assert_eq!(section(&[]).unwrap(), None);
        assert_eq!(
            section(&["--sr-clear"]).unwrap(),
            Some(nos_proto::schema::TableSegmentRouting::default())
        );
        let sr = section(&[
            "--sr-segment-list",
            "VIA-C=prefix:10.255.0.3,prefix:10.255.0.4@128,label:24001",
            "--sr-segment-list",
            "V6/48=usid:fc00:0:3::,sid:fc00:0:4:e064::",
            "--sr-policy",
            "GOLD,color=100,endpoint=10.255.0.4,binding-sid=15100,drop,path=200:VIA-C*3+V6,path=100:@128",
            "--sr-on-demand",
            "200=128",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(sr.segment_lists[0].segments[1].algorithm, Some(128));
        assert_eq!(sr.segment_lists[0].segments[2].label, Some(24001));
        assert_eq!(sr.segment_lists[1].usid_block_length, Some(48));
        assert!(sr.segment_lists[1].segments[1].sid.is_some());
        let gold = &sr.policies[0];
        assert_eq!((gold.color, gold.binding_sid), (100, Some(15100)));
        assert!(gold.drop_upon_invalid);
        assert_eq!(gold.candidate_paths[0].segment_lists[0].weight, 3);
        assert_eq!(gold.candidate_paths[0].segment_lists[1].weight, 1);
        assert_eq!(gold.candidate_paths[1].algorithm, Some(128));
        assert_eq!(sr.on_demand[0].color, 200);
        for bad in [
            ["--sr-segment-list", "A"],
            ["--sr-segment-list", "A=mpls:1"],
            ["--sr-policy", "A,colour=1"],
            ["--sr-on-demand", "1"],
        ] {
            assert!(section(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn evpn_import_policy_flag_sets_the_peer_group_policy() {
        let ops = ops(&["--evpn-import-policy", "rt-only"]).unwrap();
        has(
            &ops,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetEvpnImportPolicy {
                instance: "r1".into(),
                name: "pg1".into(),
                evpn_import_policy: "rt-only".into(),
            }),
        );
    }

    #[test]
    fn base_router() {
        let ops = ops(&[]).unwrap();
        assert_eq!(ops.len(), 14);
        has(
            &ops,
            &ConfigOp::BgpPeer(BgpPeerOp::Set {
                instance: "r1".into(),
                remote_address: "10.0.0.2".parse().unwrap(),
                peer_group: "pg1".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::SetImportPolicy {
                instance: "r1".into(),
                name: "pg1".into(),
                import_policy: "accept-all".into(),
            }),
        );
    }

    #[test]
    fn ospf_area_stub_and_range_flags() {
        let ops = ops(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.1",
            "--ospf-area-type",
            "totally-stubby",
            "--ospf-stub-default-cost",
            "0",
            "--ospf-area-range",
            "10.1.0.0/16:not-advertise",
            "--ospf-clear-area-range",
            "10.2.0.0/16",
        ])
        .unwrap();
        let (instance, area_id) = (String::from("o"), "0.0.0.1".parse().unwrap());
        has(
            &ops,
            &ConfigOp::OspfArea(OspfAreaOp::SetAreaType {
                instance: instance.clone(),
                area_id,
                area_type: OspfAreaType::TotallyStubby,
            }),
        );
        has(
            &ops,
            &ConfigOp::OspfArea(OspfAreaOp::SetStubDefaultCost {
                instance: instance.clone(),
                area_id,
                cost: None,
            }),
        );
        has(
            &ops,
            &ConfigOp::OspfArea(OspfAreaOp::SetRange {
                instance: instance.clone(),
                area_id,
                cidr: "10.1.0.0/16".parse().unwrap(),
                not_advertise: true,
            }),
        );
        has(
            &ops,
            &ConfigOp::OspfArea(OspfAreaOp::RemoveRange {
                instance,
                area_id,
                cidr: "10.2.0.0/16".parse().unwrap(),
            }),
        );
        assert!(err(&["--ospf-area-type", "stub"]).contains("--ospf-area"));
    }

    #[test]
    fn nssa_translator_hold_down_flags() {
        let set = ops(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.1",
            "--ospf-nssa-translator-hold-down",
            "0",
            "--ospfv3-instance",
            "o",
            "--ospfv3-router-id",
            "1.1.1.1",
            "--ospfv3-area",
            "0.0.0.1",
            "--ospfv3-nssa-translator-hold-down",
            "7",
        ])
        .unwrap();
        let area_id: Ipv4Addr = "0.0.0.1".parse().unwrap();
        has(
            &set,
            &ConfigOp::OspfArea(OspfAreaOp::SetNssaTranslatorHoldDown {
                instance: "o".into(),
                area_id,
                seconds: Some(0),
            }),
        );
        has(
            &set,
            &ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetNssaTranslatorHoldDown {
                instance: "o".into(),
                area_id,
                seconds: Some(7),
            }),
        );
    }

    #[test]
    fn ospfv3_area_type_and_stub_default_cost_flags() {
        let set = ops(&[
            "--ospfv3-instance",
            "o",
            "--ospfv3-router-id",
            "1.1.1.1",
            "--ospfv3-area",
            "0.0.0.1",
            "--ospfv3-area-type",
            "totally-stubby",
            "--ospfv3-stub-default-cost",
            "5",
        ])
        .unwrap();
        let area_id: Ipv4Addr = "0.0.0.1".parse().unwrap();
        has(
            &set,
            &ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetAreaType {
                instance: "o".into(),
                area_id,
                area_type: OspfAreaType::TotallyStubby,
            }),
        );
        has(
            &set,
            &ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetStubDefaultCost {
                instance: "o".into(),
                area_id,
                cost: Some(5),
            }),
        );
        let cleared = ops(&[
            "--ospfv3-instance",
            "o",
            "--ospfv3-router-id",
            "1.1.1.1",
            "--ospfv3-area",
            "0.0.0.1",
            "--ospfv3-stub-default-cost",
            "0",
        ])
        .unwrap();
        has(
            &cleared,
            &ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetStubDefaultCost {
                instance: "o".into(),
                area_id,
                cost: None,
            }),
        );
        assert!(err(&["--ospfv3-area-type", "stub"]).contains("--ospfv3-area"));
    }

    #[test]
    fn ospfv3_virtual_link_flags() {
        let base = ["--ospfv3-instance", "o", "--ospfv3-router-id", "1.1.1.1"];
        let with = |flag: &str| {
            let mut v = base.to_vec();
            v.extend([flag, "0.0.0.1:2.2.2.2"]);
            ops(&v).unwrap()
        };
        let (area_id, router_id) = ("0.0.0.1".parse().unwrap(), "2.2.2.2".parse().unwrap());
        has(
            &with("--ospfv3-virtual-link"),
            &ConfigOp::Ospfv3Area(Ospfv3AreaOp::SetVirtualLink {
                instance: "o".into(),
                area_id,
                router_id,
            }),
        );
        has(
            &with("--ospfv3-clear-virtual-link"),
            &ConfigOp::Ospfv3Area(Ospfv3AreaOp::RemoveVirtualLink {
                instance: "o".into(),
                area_id,
                router_id,
            }),
        );
        assert!(err(&["--ospfv3-virtual-link", "0.0.0.1:2.2.2.2"]).contains("ospfv3-instance"));
    }

    #[test]
    fn ospf_virtual_link_flag() {
        let set = ops(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-virtual-link",
            "0.0.0.1:2.2.2.2",
        ])
        .unwrap();
        has(
            &set,
            &ConfigOp::OspfArea(OspfAreaOp::SetVirtualLink {
                instance: "o".into(),
                area_id: "0.0.0.1".parse().unwrap(),
                router_id: "2.2.2.2".parse().unwrap(),
            }),
        );
        assert!(err(&["--ospf-virtual-link", "0.0.0.1:2.2.2.2"]).contains("ospf-instance"));
        let cleared = ops(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-clear-virtual-link",
            "0.0.0.1:2.2.2.2",
        ])
        .unwrap();
        has(
            &cleared,
            &ConfigOp::OspfArea(OspfAreaOp::RemoveVirtualLink {
                instance: "o".into(),
                area_id: "0.0.0.1".parse().unwrap(),
                router_id: "2.2.2.2".parse().unwrap(),
            }),
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one assertion block per flag; a flat table of cases"
    )]
    fn every_bgp_flag() {
        let ops = ops(&[
            "--mtu",
            "9000",
            "--address6",
            "2001:db8::1/64",
            "--address6-label",
            "v6",
            "--static-route",
            "192.0.2.0/24",
            "--static-gateway",
            "10.0.0.254",
            "--redistribute",
            "--redistribute-policy",
            "p",
            "--md5-password",
            "s",
            "--ao-send-id",
            "1",
            "--ao-key-secret",
            "k",
            "--ao-algorithm",
            "aes-cmac",
            "--ao-current",
            "--ao-rnext",
            "--ao-exclude-options",
            "--ao-promote-current",
            "2",
            "--ao-remove-key",
            "3",
            "--evpn",
            "--route-reflector-client",
            "--route-server-client",
            "--cluster-id",
            "9.9.9.9",
            "--connect-retry-time",
            "3",
            "--mrai",
            "30",
            "--route-refresh-stale-time",
            "5",
            "--send-hold-time",
            "700",
            "--max-hops",
            "1",
            "--shutdown-peer-group",
            "",
            "--unshutdown-peer-group",
            "--shutdown-peer",
            "bye",
            "--unshutdown-peer",
            "--damping-half-life",
            "20",
            "--clear-damping",
            "--blackhole-prefix-list",
            "bh",
            "--blackhole-prefix",
            "203.0.113.64/28",
            "--clear-blackhole",
            "--local-as",
            "65009",
            "--local-as-replace-as",
            "--add-path",
            "receive",
            "--add-path-send-count",
            "3",
            "--maximum-prefix",
            "ipv4=2",
            "--maximum-prefix-warning-only",
            "--maximum-prefix-restart-interval",
            "5",
            "--clear-maximum-prefix",
            "l2vpn-evpn",
            "--source-address-interface",
            "eth1",
            "--source-address-label",
            "l",
            "--rest-api-address",
            "10.0.0.1",
            "--ssh-server-address",
            "10.0.0.2",
            "--hostname",
            "h",
            "--user",
            "e2e=a=b",
            "--admin-key",
            "k1=s=1",
        ])
        .unwrap();
        let pg = ConfigOp::BgpPeerGroup;
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetAoKey {
                instance: "r1".into(),
                name: "pg1".into(),
                key: BgpAoKey {
                    send_id: 1,
                    recv_id: 1,
                    algorithm: BgpAoAlgorithm::AesCmac96,
                    key_ref: "ao-pg1-1".into(),
                    is_current: true,
                    is_rnext: true,
                    exclude_options: true,
                },
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetShutdown {
                instance: "r1".into(),
                name: "pg1".into(),
                message: None,
            }),
        );
        has(
            &ops,
            &ConfigOp::BgpPeer(BgpPeerOp::SetShutdown {
                instance: "r1".into(),
                remote_address: "10.0.0.2".parse().unwrap(),
                message: Some("bye".into()),
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetBlackhole {
                instance: "r1".into(),
                name: "pg1".into(),
                prefix_list: "bh".into(),
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::ClearBlackhole {
                instance: "r1".into(),
                name: "pg1".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::PrefixList(nos_proto::PrefixListOp::AddEntry {
                name: "bh".into(),
                entry: nos_proto::PrefixListEntry {
                    cidr: "203.0.113.64/28".parse().unwrap(),
                    range: Some((32, 32)),
                },
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetDamping {
                instance: "r1".into(),
                name: "pg1".into(),
                damping: nos_proto::BgpDamping {
                    half_life: 20,
                    ..Default::default()
                },
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetLocalAs {
                instance: "r1".into(),
                name: "pg1".into(),
                local_as: nos_proto::BgpLocalAs {
                    asn: 65009,
                    no_prepend: false,
                    replace_as: true,
                },
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetAddPath {
                instance: "r1".into(),
                name: "pg1".into(),
                mode: nos_proto::BgpAddPath::Receive,
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetAddPathSendCount {
                instance: "r1".into(),
                name: "pg1".into(),
                count: 3,
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::SetMaximumPrefix {
                instance: "r1".into(),
                name: "pg1".into(),
                family: AddressFamily::Ipv4Unicast,
                limit: nos_proto::BgpPrefixLimit {
                    limit: 2,
                    warning_only: true,
                    restart_interval: 5,
                },
            }),
        );
        has(
            &ops,
            &pg(BgpPeerGroupOp::ClearMaximumPrefix {
                instance: "r1".into(),
                name: "pg1".into(),
                family: AddressFamily::L2vpnEvpn,
            }),
        );
        has(
            &ops,
            &ConfigOp::User(UserOp::SetPassword {
                name: "e2e".into(),
                password: "a=b".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::Admin(AdminOp::SetKey {
                label: "k1".into(),
                secret: "s=1".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::RoutingTable(RoutingTableOp::SetSshServer {
                name: "rt1".into(),
                address: "10.0.0.2".parse().unwrap(),
                port: nos_proto::SSH_SERVER_PORT_DEFAULT,
            }),
        );
        has(
            &ops,
            &ConfigOp::RoutingTable(RoutingTableOp::SetRestApi {
                name: "rt1".into(),
                address: "10.0.0.1".parse().unwrap(),
                port: nos_proto::REST_API_PORT_DEFAULT,
            }),
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one assertion block per flag; a flat table of cases"
    )]
    fn every_interface_and_l2_flag() {
        let ops = ops(&[
            "--loopback-address",
            "192.0.2.1/32",
            "--loopback-remove-address",
            "192.0.2.2/32",
            "--ospf-loopback-profile",
            "p",
            "--ospfv3-loopback-address",
            "2001:db8::1/128",
            "--ospfv3-loopback-profile",
            "p6",
            "--broadcast-domain-svi-address",
            "10.1.0.1/24",
            "--ospfv3-broadcast-domain-svi-address",
            "2001:db8:1::1/64",
            "--evpn-vni",
            "100",
            "--evpn-rd",
            "65001:1",
            "--evpn-rt-import",
            "65001:1",
            "--evpn-rt-export",
            "65001:2",
            "--evpn-vtep-source-interface",
            "lo",
            "--evpn-redistribute-bgp",
            "r1",
            "--evpn-redistribute-arp-bgp",
            "r1",
            "--evpn-redistribute-connected-bgp",
            "r1",
            "--evpn-neigh-suppress",
            "true",
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd1:untagged",
            "--switching-profile-member",
            "bd2:20",
            "--port-aggregate",
            "bond0",
            "--port-aggregate-mode",
            "lacp",
            "--lacp-rate",
            "fast",
            "--port-aggregate-mtu",
            "9000",
            "--port-aggregate-esi",
            "00:11:22:33:44:55:66:77:88:99",
            "--delete-port-aggregate-esi",
            "--port-aggregate-redundancy-mode",
            "single-active",
            "--lacp-system-id",
            "02:00:00:00:00:01",
            "--lacp-system-priority",
            "100",
            "--min-links",
            "2",
            "--max-links",
            "3",
            "--port-aggregate-bfd",
            "fast",
            "--port-aggregate-bfd-peer",
            "10.0.0.2",
            "--lacp-port-priority",
            "200",
            "--lacp-fallback",
            "--lacp-fallback-timeout",
            "45",
            "--lacp-mode",
            "passive",
            "--port-aggregate-untagged-domain",
            "bd1",
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--clear-port-aggregate-member",
            "eth3",
            "--lldp-transmit-interface",
            "eth1",
            "--lldp-receive-interface",
            "eth1",
            "--no-lldp-transmit-interface",
            "eth2",
            "--no-lldp-receive-interface",
            "eth2",
            "--lldp-tx-interval",
            "5",
            "--lldp-tx-hold",
            "3",
            "--lldp-system-description",
            "core",
            "--lldp-management-address",
            "10.0.0.1",
            "--lldp-management-address",
            "10.0.0.2",
            "--no-lldp-management-address",
            "10.0.0.3",
            "--lldp-destination-interface",
            "eth1=customer-bridge",
            "--syslog-server",
            "c1",
            "--syslog-address",
            "192.0.2.9",
            "--syslog-transport",
            "tcp",
            "--syslog-facility",
            "local3",
            "--syslog-level",
            "debug",
            "--no-syslog-server",
            "old",
        ])
        .unwrap();
        has(
            &ops,
            &ConfigOp::Logging(LoggingOp::SetSyslogFacility {
                name: "c1".into(),
                facility: Some(SyslogFacility::Local3),
            }),
        );
        has(
            &ops,
            &ConfigOp::Logging(LoggingOp::SetSyslogTransport {
                name: "c1".into(),
                transport: SyslogTransport::Tcp,
            }),
        );
        has(
            &ops,
            &ConfigOp::Logging(LoggingOp::RemoveSyslog { name: "old".into() }),
        );
        has(
            &ops,
            &ConfigOp::SwitchingProfile(SwitchingProfileOp::AddMember {
                name: "sp".into(),
                broadcast_domain: "bd2".into(),
                tag: VlanTag::Dot1q(20),
            }),
        );
        has(
            &ops,
            &ConfigOp::PortAggregate(PortAggregateOp::SetLacpSystemPriority {
                name: "bond0".into(),
                priority: 100,
            }),
        );
        has(
            &ops,
            &ConfigOp::PortAggregate(PortAggregateOp::SetMinLinks {
                name: "bond0".into(),
                min_links: 2,
            }),
        );
        has(
            &ops,
            &ConfigOp::PortAggregate(PortAggregateOp::SetMaxLinks {
                name: "bond0".into(),
                max_links: Some(3),
            }),
        );
        has(
            &ops,
            &ConfigOp::PortAggregate(PortAggregateOp::SetBfd {
                name: "bond0".into(),
                profile: "fast".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::PortAggregate(PortAggregateOp::SetBfdPeer {
                name: "bond0".into(),
                peer: "10.0.0.2".parse().unwrap(),
            }),
        );
        has(
            &ops,
            &ConfigOp::Interface(InterfaceOp::SetLacpPortPriority {
                name: "eth1".into(),
                priority: 200,
            }),
        );
        has(
            &ops,
            &ConfigOp::Interface(InterfaceOp::SetLacpFallback {
                name: "eth1".into(),
                enabled: true,
            }),
        );
        has(
            &ops,
            &ConfigOp::Interface(InterfaceOp::SetLacpFallbackTimeout {
                name: "eth1".into(),
                seconds: 45,
            }),
        );
        has(
            &ops,
            &ConfigOp::Interface(InterfaceOp::SetLacpMode {
                name: "eth1".into(),
                mode: nos_proto::LacpMode::Passive,
            }),
        );
        has(
            &ops,
            &ConfigOp::PortAggregate(PortAggregateOp::SetSwitchingProfile {
                name: "bond0".into(),
                switching_profile: "bond0-sp".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::Interface(InterfaceOp::SetLldpReceive {
                name: "eth2".into(),
                enabled: false,
            }),
        );
        has(
            &ops,
            &ConfigOp::Interface(InterfaceOp::SetLldpDestination {
                name: "eth1".into(),
                destination: LldpDestination::CustomerBridge,
            }),
        );
        has(
            &ops,
            &ConfigOp::Lldp(LldpOp::AddManagementAddress {
                address: "10.0.0.2".parse().unwrap(),
            }),
        );
        has(
            &ops,
            &ConfigOp::Lldp(LldpOp::RemoveManagementAddress {
                address: "10.0.0.3".parse().unwrap(),
            }),
        );
        has(
            &ops,
            &ConfigOp::BroadcastDomain(BroadcastDomainOp::AddRouteTarget {
                name: "bd-svi".into(),
                import: false,
                route_target: "65001:2".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::BroadcastDomain(BroadcastDomainOp::SetNeighSuppress {
                name: "bd-svi".into(),
                enabled: true,
            }),
        );
    }

    #[test]
    fn ospfv3_sparse_switches_full_mode_off() {
        let base = ["--ospfv3-instance", "o3", "--ospfv3-router-id", "1.1.1.1"];
        let ops = ops(&[&base[..], &["--ospfv3-extended-lsa-sparse"]].concat()).unwrap();
        let set = |full, enabled| {
            if full {
                ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetExtendedLsa {
                    name: "o3".into(),
                    enabled,
                })
            } else {
                ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetExtendedLsaSparse {
                    name: "o3".into(),
                    enabled,
                })
            }
        };
        assert!(ops.contains(&set(true, false)) && ops.contains(&set(false, true)));
        assert!(err(&[
            &base[..],
            &["--ospfv3-extended-lsa", "--ospfv3-extended-lsa-sparse"]
        ]
        .concat())
        .contains("mutually exclusive"));
        assert!(err(&["--ospfv3-extended-lsa"]).contains("require --ospfv3-instance"));
    }

    #[test]
    fn every_ospf_flag() {
        let ops = ops(&[
            "--static-route",
            "192.0.2.0/24",
            "--static-gateway",
            "10.0.0.254",
            "--redistribute-to-ospf",
            "--ospf-instance",
            "o1",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p",
            "--ospf-profile-mtu",
            "68",
            "--ospf-profile-hello-interval",
            "2",
            "--ospf-profile-dead-interval",
            "9",
            "--ospf-simple-password",
            "pw",
            "--ospf-extended-seq",
            "true",
            "--ospf-crypto-key",
            "1:hmac-sha256:k",
            "--ospf-interface-profile",
            "p",
            "--ospf-broadcast-domain-profile",
            "p",
            "--ospfv3-instance",
            "o3",
            "--ospfv3-router-id",
            "1.1.1.1",
            "--ospfv3-extended-lsa",
            "--ospfv3-graceful-restart-grace-period",
            "120",
            "--ospfv3-area",
            "0.0.0.0",
            "--ospfv3-profile",
            "p6",
            "--ospfv3-profile-mtu",
            "1280",
            "--ospfv3-profile-hello-interval",
            "3",
            "--ospfv3-profile-dead-interval",
            "12",
            "--ospfv3-profile-cost",
            "7",
            "--ospfv3-instance-id",
            "7",
            "--ospfv3-crypto-key",
            "300:hmac-sha512:k",
            "--ospfv3-interface-profile",
            "p6",
            "--ospfv3-broadcast-domain-profile",
            "p6",
        ])
        .unwrap();
        has(
            &ops,
            &ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetCryptoKey {
                instance: "o3".into(),
                area_id: Ipv4Addr::UNSPECIFIED,
                name: "p6".into(),
                key: OspfCryptoKey {
                    key_id: 300,
                    algorithm: OspfCryptoAlgorithm::HmacSha512,
                    key: "ospfv3-p6-key300".into(),
                    is_current: true,
                },
            }),
        );
        has(
            &ops,
            &ConfigOp::Admin(AdminOp::SetKey {
                label: "ospfv3-p6-key300".into(),
                secret: "k".into(),
            }),
        );
        has(
            &ops,
            &ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetCost {
                instance: "o3".into(),
                area_id: Ipv4Addr::UNSPECIFIED,
                name: "p6".into(),
                cost: 7,
            }),
        );
        has(
            &ops,
            &ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetHelloInterval {
                instance: "o3".into(),
                area_id: Ipv4Addr::UNSPECIFIED,
                name: "p6".into(),
                hello_interval: 3,
            }),
        );
        has(
            &ops,
            &ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetDeadInterval {
                instance: "o3".into(),
                area_id: Ipv4Addr::UNSPECIFIED,
                name: "p6".into(),
                dead_interval: 12,
            }),
        );
        has(
            &ops,
            &ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetInstanceId {
                instance: "o3".into(),
                area_id: Ipv4Addr::UNSPECIFIED,
                name: "p6".into(),
                instance_id: Some(7),
            }),
        );
        has(
            &ops,
            &ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
                name: "rt1".into(),
                redistribute: Redistribute {
                    tag: None,
                    instance: None,
                    from: RedistributeSource::Static,
                    to: RedistributeTarget::Ospf,
                    policy: None,
                    metric: None,
                    metric_type: None,
                },
            }),
        );
    }

    #[test]
    fn subinterface_mtu_flags() {
        let set = ops(&["--subinterface-tag", "100", "--subinterface-mtu", "1400"]).unwrap();
        has(
            &set,
            &ConfigOp::Subinterface(SubinterfaceOp::SetMtu {
                interface: "eth0".into(),
                tag: 100,
                mtu: 1400,
            }),
        );
        let clear = ops(&["--subinterface-tag", "100", "--clear-subinterface-mtu"]).unwrap();
        has(
            &clear,
            &ConfigOp::Subinterface(SubinterfaceOp::ClearMtu {
                interface: "eth0".into(),
                tag: 100,
            }),
        );
    }

    #[test]
    fn redistribute_tag_and_protocol_source_flags() {
        let rule = |from, to, tag| {
            ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
                name: "rt1".into(),
                redistribute: Redistribute {
                    tag,
                    instance: None,
                    from,
                    to,
                    policy: None,
                    metric: None,
                    metric_type: None,
                },
            })
        };
        let o = ops(&["--redistribute-ospf-to-bgp", "--redistribute-tag", "7"]).unwrap();
        has(
            &o,
            &rule(RedistributeSource::Ospf, RedistributeTarget::Bgp, Some(7)),
        );
        let o = ops(&["--redistribute-bgp-to-ospf"]).unwrap();
        has(
            &o,
            &rule(RedistributeSource::Bgp, RedistributeTarget::Ospf, None),
        );
        let o = ops(&["--redistribute-bgp-to-ospfv3"]).unwrap();
        has(
            &o,
            &rule(RedistributeSource::Bgp, RedistributeTarget::Ospfv3, None),
        );
        let o = ops(&["--redistribute-connected", "bgp"]).unwrap();
        has(
            &o,
            &rule(RedistributeSource::Connected, RedistributeTarget::Bgp, None),
        );
        let o = ops(&["--redistribute-connected", "ospfv3"]).unwrap();
        has(
            &o,
            &rule(
                RedistributeSource::Connected,
                RedistributeTarget::Ospfv3,
                None,
            ),
        );
        assert!(err(&[
            "--static-route",
            "198.51.100.0/24",
            "--static-gateway",
            "10.0.0.1",
            "--redistribute",
            "--redistribute-connected",
            "bgp"
        ])
        .contains("mutually exclusive"));
        assert!(err(&["--redistribute-tag", "7"]).contains("--redistribute*"));
        assert!(err(&[
            "--static-route",
            "198.51.100.0/24",
            "--static-gateway",
            "10.0.0.1",
            "--redistribute-ospf-to-bgp",
            "--redistribute"
        ])
        .contains("mutually exclusive"));
    }

    #[test]
    fn redistribute_to_ospfv3_flags() {
        let base = [
            "--static-route",
            "2001:db8:77::/48",
            "--static-gateway",
            "2001:db8::1",
            "--ospfv3-instance",
            "o3",
            "--ospfv3-router-id",
            "1.1.1.1",
        ];
        let set = ops(&[
            &base[..],
            &["--redistribute-to-ospfv3-policy", "p"],
            &["--redistribute-to-ospfv3"],
        ]
        .concat())
        .unwrap();
        has(
            &set,
            &ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute {
                name: "rt1".into(),
                redistribute: Redistribute {
                    tag: None,
                    instance: None,
                    from: RedistributeSource::Static,
                    to: RedistributeTarget::Ospfv3,
                    policy: Some("p".into()),
                    metric: None,
                    metric_type: None,
                },
            }),
        );
        has(
            &ops(&["--clear-redistribute-to-ospfv3"]).unwrap(),
            &ConfigOp::RoutingTable(RoutingTableOp::ClearRedistribute {
                instance: None,
                name: "rt1".into(),
                to: RedistributeTarget::Ospfv3,
            }),
        );
        assert!(err(&["--redistribute-to-ospfv3"]).contains("--static-route"));
        assert!(err(&[
            "--static-route",
            "2001:db8:77::/48",
            "--static-gateway",
            "2001:db8::1",
            "--redistribute-to-ospfv3"
        ])
        .contains("--ospfv3-instance"));
    }

    #[test]
    fn ospfv3_extra_instance_flags() {
        let base = [
            "--ospfv3-instance",
            "o1",
            "--ospfv3-router-id",
            "1.1.1.1",
            "--ospfv3-area",
            "0.0.0.0",
            "--ospfv3-profile",
            "p1",
            "--ospfv3-interface-profile",
            "p1",
        ];
        let add = ops(&[
            &base[..],
            &["--ospfv3-extra-instance", "o2:2.2.2.2:p2:64:ipv4"],
        ]
        .concat())
        .unwrap();
        let at = |op: &ConfigOp| add.iter().position(|o| o == op).unwrap();
        let attach = at(&ConfigOp::Subinterface(SubinterfaceOp::AddOspfv3Profile {
            interface: "eth0".into(),
            tag: 0,
            ospfv3_profile: "p2".into(),
        }));
        let claim = at(&ConfigOp::RoutingTable(RoutingTableOp::AddOspfv3Instance {
            name: "rt1".into(),
            ospfv3_instance: "o2".into(),
        }));
        let id = at(&ConfigOp::Ospfv3Profile(Ospfv3ProfileOp::SetInstanceId {
            instance: "o2".into(),
            area_id: "0.0.0.0".parse().unwrap(),
            name: "p2".into(),
            instance_id: Some(64),
        }));
        assert!(id < claim && id < attach);
        has(
            &add,
            &ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetAddressFamily {
                name: "o2".into(),
                address_family: nos_proto::Ospfv3AddressFamily::Ipv4Unicast,
            }),
        );

        let rm = ops(&[&base[..], &["--ospfv3-remove-extra-instance", "o2:p2"]].concat()).unwrap();
        assert!(matches!(
            &rm[rm.len() - 3..],
            [
                ConfigOp::Subinterface(SubinterfaceOp::RemoveOspfv3Profile { .. }),
                ConfigOp::RoutingTable(RoutingTableOp::RemoveOspfv3Instance { .. }),
                ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::Delete { .. }),
            ]
        ));

        let rule = ops(&[
            &base[..],
            &[
                "--static-route",
                "2001:db8:77::/48",
                "--static-gateway",
                "2001:db8::1",
                "--redistribute-to-ospfv3",
                "--redistribute-to-ospfv3-instance",
                "o2",
            ],
        ]
        .concat())
        .unwrap();
        assert!(rule.iter().any(|o| matches!(o,
            ConfigOp::RoutingTable(RoutingTableOp::SetRedistribute { redistribute, .. })
                if redistribute.instance.as_deref() == Some("o2"))));

        // Base, base + extra, base again (every phase re-sends the base): the
        // second profile stays attached.
        let mut cfg = nos_proto::Config::default();
        let with_extra = [&base[..], &["--ospfv3-extra-instance", "o2:2.2.2.2:p2:1"]].concat();
        for flags in [&base[..], &with_extra[..], &base[..]] {
            for op in ops(flags).unwrap() {
                op.apply(&mut cfg).unwrap();
            }
        }
        let sub = &cfg.interfaces[0].subinterfaces[0];
        assert_eq!(sub.ospfv3_profiles, ["p1", "p2"]);

        assert!(err(&["--redistribute-to-ospfv3-instance", "o2"]).contains("requires"));
        assert!(
            err(&[&base[..], &["--ospfv3-extra-instance", "o2:2.2.2.2:p2"]].concat())
                .contains("expected")
        );
    }

    #[test]
    fn delete_interface_is_repeatable_and_after_the_aggregate_ops() {
        let o = ops(&[
            "--port-aggregate",
            "bond0",
            "--delete-port-aggregate",
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--delete-interface",
            "eth1",
            "--delete-interface",
            "eth2",
        ])
        .unwrap();
        let pos = |f: &dyn Fn(&ConfigOp) -> bool| o.iter().position(f).unwrap();
        let clear = pos(
            &|op| matches!(op, ConfigOp::Interface(InterfaceOp::ClearPortAggregate { name }) if name == "eth1"),
        );
        let del = |n: &'static str| {
            pos(
                &move |op| matches!(op, ConfigOp::Interface(InterfaceOp::Delete { name }) if name == n),
            )
        };
        assert!(clear < del("eth1") && del("eth1") < del("eth2"));
    }

    #[test]
    fn clearing_and_deleting_flags() {
        let all = ops(&[
            "--delete-subinterface",
            "--clear-redistribute-to-ospf",
            "--delete-loopback",
            "--clear-ospf-loopback-profile",
            "--clear-ospfv3-loopback-profile",
            "p3",
            "--clear-ospfv3-broadcast-domain-profile",
            "p3",
            "--delete-broadcast-domain-svi",
            "--clear-ssh-server",
            "--evpn-clear",
            "--evpn-rt-import",
            "65001:1",
            "--source-address-loopback",
            "--delete-switching-profile",
            "--port-aggregate",
            "bond0",
            "--delete-port-aggregate",
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--clear-rest-api",
        ])
        .unwrap();
        has(
            &all,
            &ConfigOp::Interface(InterfaceOp::ClearPortAggregate {
                name: "eth1".into(),
            }),
        );
        has(
            &all,
            &ConfigOp::BroadcastDomain(BroadcastDomainOp::ClearVni {
                name: "bd-svi".into(),
            }),
        );
        has(
            &all,
            &ConfigOp::BroadcastDomain(BroadcastDomainOp::SetNeighSuppress {
                name: "bd-svi".into(),
                enabled: false,
            }),
        );
        has(
            &all,
            &ConfigOp::BroadcastDomain(BroadcastDomainOp::SetMaxRemoteMacs {
                name: "bd-svi".into(),
                max: None,
            }),
        );
        has(
            &all,
            &ConfigOp::BroadcastDomain(BroadcastDomainOp::RemoveOspfv3Profile {
                name: "bd-svi".into(),
                ospfv3_profile: "p3".into(),
            }),
        );
        assert!(!all
            .iter()
            .any(|o| matches!(o, ConfigOp::Subinterface(SubinterfaceOp::AddAddress { .. }))));
        let clear = ops(&["--clear-source-address", "--evpn-vtep-source-loopback"]).unwrap();
        has(
            &clear,
            &ConfigOp::BgpPeerGroup(BgpPeerGroupOp::ClearSourceAddress {
                instance: "r1".into(),
                name: "pg1".into(),
            }),
        );
    }

    #[test]
    fn policy_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "accept\n").unwrap();
        let result = ops(&[
            "--policy-name",
            "p",
            "--policy-source-file",
            file.path().to_str().unwrap(),
        ]);
        has(
            &result.unwrap(),
            &ConfigOp::PolicyDefinition(PolicyDefinitionOp::SetSource {
                name: "p".into(),
                source: "accept\n".into(),
            }),
        );
    }

    #[test]
    fn static_route_field_flags_become_path_edits() {
        let argv = [
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "65001",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "65002",
            "--peer",
            "10.0.0.2",
            "--static-route",
            "192.0.2.0/24",
            "--static-route",
            "2001:db8::/32",
            "--static-blackhole",
            "--static-distance",
            "5",
            "--static-tag",
            "7",
            "--static-interface",
            "eth1.10",
        ]
        .map(String::from);
        let parsed = std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || Args::try_parse_from(argv).unwrap())
            .unwrap()
            .join()
            .unwrap();
        let paths = bfd_paths(&parsed);
        let get = |subnet: &str, f: &str| {
            paths
                .iter()
                .find(|(p, _)| {
                    p.get(3).map(String::as_str) == Some(subnet)
                        && p.get(4).map(String::as_str) == Some(f)
                })
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(get("192.0.2.0/24", "distance").as_deref(), Some("5"));
        assert_eq!(get("2001:db8::/32", "tag").as_deref(), Some("7"));
        assert_eq!(
            get("2001:db8::/32", "interface").as_deref(),
            Some("\"eth1.10\"")
        );
        assert_eq!(get("192.0.2.0/24", "blackhole").as_deref(), Some("true"));
        let result = build_ops(&parsed).unwrap();
        for (subnet, gw) in [("192.0.2.0/24", "0.0.0.0"), ("2001:db8::/32", "::")] {
            has(
                &result,
                &ConfigOp::StaticRoute(StaticRouteOp::Set {
                    instance: "sri1".into(),
                    subnet: subnet.parse().unwrap(),
                    gateway: gw.parse().unwrap(),
                }),
            );
        }
    }

    #[test]
    fn static_route_can_be_repeated() {
        let result = ops(&[
            "--static-route",
            "192.0.2.128/25",
            "--static-route",
            "192.0.2.128/26",
            "--static-gateway",
            "10.0.0.9",
        ])
        .unwrap();
        for subnet in ["192.0.2.128/25", "192.0.2.128/26"] {
            has(
                &result,
                &ConfigOp::StaticRoute(StaticRouteOp::Set {
                    instance: "sri1".into(),
                    subnet: subnet.parse().unwrap(),
                    gateway: "10.0.0.9".parse().unwrap(),
                }),
            );
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one refusal case per flag combination; a flat table of cases"
    )]
    fn inconsistent_flags_are_refused() {
        let static_route = [
            "--static-route",
            "192.0.2.0/24",
            "--static-gateway",
            "10.0.0.9",
        ];
        for (flags, needle) in [
            (&["--static-route", "192.0.2.0/24"][..], "--static-gateway"),
            (&["--redistribute"], "require --static-route"),
            (
                &[&static_route[..], &["--redistribute-to-ospf"]].concat(),
                "requires --ospf-instance",
            ),
            (
                &[
                    &static_route[..],
                    &[
                        "--ospf-instance",
                        "o1",
                        "--redistribute-to-ospf",
                        "--clear-redistribute-to-ospf",
                    ],
                ]
                .concat(),
                "mutually exclusive",
            ),
            (&["--policy-name", "p"], "--policy-source-file is required"),
            (&["--policy-source-file", "/x"], "requires --policy-name"),
            (
                &[
                    "--policy-name",
                    "p",
                    "--policy-source-file",
                    "/nonexistent/x",
                ],
                "reading",
            ),
            (
                &["--loopback-address", "192.0.2.1/32", "--delete-loopback"],
                "mutually exclusive",
            ),
            (
                &[
                    "--ospf-loopback-profile",
                    "p",
                    "--clear-ospf-loopback-profile",
                ],
                "mutually exclusive",
            ),
            (
                &[
                    "--ospfv3-loopback-profile",
                    "p",
                    "--clear-ospfv3-loopback-profile",
                    "p",
                ],
                "mutually exclusive",
            ),
            (
                &[
                    "--broadcast-domain-svi-address",
                    "10.1.0.1/24",
                    "--delete-broadcast-domain-svi",
                    "--clear-ssh-server",
                ],
                "mutually exclusive",
            ),
            (&["--evpn-clear", "--evpn-vni", "1"], "mutually exclusive"),
            (
                &[
                    "--evpn-vtep-source-interface",
                    "lo",
                    "--evpn-vtep-source-loopback",
                ],
                "mutually exclusive",
            ),
            (
                &["--source-address-loopback", "--clear-source-address"],
                "mutually exclusive",
            ),
            (
                &["--switching-profile", "sp", "--delete-switching-profile"],
                "mutually exclusive",
            ),
            (
                &[
                    "--switching-profile",
                    "sp",
                    "--switching-profile-member",
                    "bd1",
                ],
                "DOMAIN:TAG",
            ),
            (
                &[
                    "--switching-profile",
                    "sp",
                    "--switching-profile-member",
                    "bd1:x",
                ],
                "invalid vlan tag",
            ),
            (
                &["--switching-profile-member", "bd1:1"],
                "requires --switching-profile",
            ),
            (&["--delete-port-aggregate"], "requires --port-aggregate"),
            (&["--lacp-rate", "slow"], "require --port-aggregate"),
            (&["--lacp-system-priority", "1"], "require --port-aggregate"),
            (&["--min-links", "2"], "require --port-aggregate"),
            (&["--max-links", "2"], "require --port-aggregate"),
            (&["--lacp-port-priority", "1"], "require --port-aggregate"),
            (&["--lacp-fallback"], "require --port-aggregate"),
            (&["--no-lacp-fallback"], "require --port-aggregate"),
            (
                &["--lacp-fallback-timeout", "5"],
                "require --port-aggregate",
            ),
            (&["--lacp-version", "1"], "require --port-aggregate"),
            (
                &["--lacp-port-algorithm", "c-vlan"],
                "require --port-aggregate",
            ),
            (
                &["--lacp-conversation-map", "1-2:eth1"],
                "require --port-aggregate",
            ),
            (&["--lacp-link-number", "1"], "require --port-aggregate"),
            (
                &["--port-aggregate", "b", "--lacp-version", "3"],
                "invalid value",
            ),
            (
                &["--port-aggregate", "b", "--lacp-conversation-map", "1-2"],
                "FIRST-LAST:MEMBER",
            ),
            (&["--lacp-mode", "passive"], "require --port-aggregate"),
            (
                &["--lldp-destination-interface", "eth1"],
                "<interface>=<group>",
            ),
            (
                &["--lldp-destination-interface", "eth1=nope"],
                "unknown lldp destination",
            ),
            (
                &["--rest-api-address", "10.0.0.1", "--clear-rest-api"],
                "mutually exclusive",
            ),
            (&["--ospf-instance", "o"], "--ospf-router-id is required"),
            (&["--ospf-router-id", "1.1.1.1"], "requires --ospf-instance"),
            (&["--ospf-area", "0.0.0.0"], "requires --ospf-instance"),
            (&["--ospf-profile", "p"], "requires --ospf-area"),
            (&["--ospf-simple-password", "x"], "require --ospf-profile"),
            (&["--ospf-profile-mtu", "68"], "require --ospf-profile"),
            (
                &["--ospfv3-instance", "o"],
                "--ospfv3-router-id is required",
            ),
            (
                &["--ospfv3-router-id", "1.1.1.1"],
                "requires --ospfv3-instance",
            ),
            (&["--ospfv3-area", "0.0.0.0"], "requires --ospfv3-instance"),
            (&["--ospfv3-profile", "p"], "requires --ospfv3-area"),
        ] {
            let e = err(flags);
            assert!(e.contains(needle), "{flags:?}: {e}");
        }
        let ospf = [
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
        ];
        for flag in [
            ["--ospf-simple-password", "x"],
            ["--ospf-crypto-key", "1:md5:k"],
            ["--ospf-profile-mtu", "68"],
            ["--ospf-profile-hello-interval", "2"],
            ["--ospf-profile-dead-interval", "9"],
            ["--ospf-extended-seq", "true"],
        ] {
            let e = err(&[&ospf[..], &flag].concat());
            assert!(e.contains("requires --ospf-profile"), "{flag:?}: {e}");
        }
        let ospfv3 = [
            "--ospfv3-instance",
            "o",
            "--ospfv3-router-id",
            "1.1.1.1",
            "--ospfv3-area",
            "0.0.0.0",
        ];
        let e = err(&[&ospfv3[..], &["--ospfv3-profile-mtu", "1280"]].concat());
        assert!(e.contains("require --ospfv3-profile"), "{e}");
        let e = err(&[
            &ospfv3[..],
            &["--ospfv3-profile", "p", "--ospfv3-crypto-key", "1:md5:k"],
        ]
        .concat());
        assert!(e.contains("no md5"), "{e}");
    }

    #[test]
    fn crypto_key_parsing() {
        for (alg, want) in [
            ("md5", OspfCryptoAlgorithm::Md5),
            ("hmac-sha1", OspfCryptoAlgorithm::HmacSha1),
            ("hmac-sha256", OspfCryptoAlgorithm::HmacSha256),
            ("hmac-sha384", OspfCryptoAlgorithm::HmacSha384),
            ("hmac-sha512", OspfCryptoAlgorithm::HmacSha512),
        ] {
            let key = parse_ospf_crypto_key(&format!("7:{alg}:a:b")).unwrap();
            assert_eq!(
                (key.key_id, key.algorithm, key.key.as_str()),
                (7, want, "a:b")
            );
        }
        for bad in ["1:md5", "x:md5:k", "1:sha3:k"] {
            assert!(parse_ospf_crypto_key(bad).is_err(), "{bad}");
        }
        assert!(parse_user("nopassword").is_err());
    }

    #[test]
    fn bfd_auth_flag_becomes_a_json_path_edit() {
        let a = parse_bfd_auth("meticulous-sha1:2:s3:cret").unwrap();
        assert_eq!((a.key_id, a.key.as_str()), (2, "s3:cret"));
        assert!(parse_bfd_auth("nope:1:k").is_err());
        assert!(parse_bfd_auth("keyed-md5:300:k").is_err());
        let args = try_parse_big([
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "1",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "2",
            "--peer",
            "10.0.0.2",
            "--bfd-auth",
            "keyed-md5:1:k",
        ])
        .unwrap();
        let (path, value) = bfd_paths(&args).pop().unwrap();
        assert_eq!(path, ["bfd-profile", "fast", "auth"]);
        assert_eq!(
            value.as_deref(),
            Some(r#"{"key_id":1,"method":"KeyedMd5","key":"bfd-fast"}"#)
        );
        // The secret itself goes to the keystore, under that label.
        let ops = build_ops(&args).unwrap();
        assert!(ops.contains(&ConfigOp::Admin(AdminOp::SetKey {
            label: "bfd-fast".into(),
            secret: "k".into(),
        })));
        let mut cfg = nos_proto::Config::default();
        for op in &ops {
            op.apply(&mut cfg).unwrap();
        }
        assert_eq!(cfg.key("bfd-fast"), Some("k"));
    }

    #[test]
    fn sbfd_flags_become_profile_route_and_reflector_edits() {
        let args = try_parse_big([
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "1",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "2",
            "--peer",
            "10.0.0.2",
            "--static-route",
            "198.51.100.0/24",
            "--static-gateway",
            "10.0.0.2",
            "--sbfd-static-route",
            "198.51.100.0/24",
            "--sbfd-remote-discriminator",
            "10.77.0.1",
            "--sbfd-reflector",
            "10.0.0.1",
            "--sbfd-reflector",
            "10.77.0.1",
        ])
        .unwrap();
        let edits = bfd_paths(&args);
        let get = |p: &[&str]| {
            edits
                .iter()
                .find(|(path, _)| path == p)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(
            get(&["bfd-profile", "sb", "mode"]).as_deref(),
            Some("\"Sbfd\"")
        );
        assert_eq!(
            get(&["bfd-profile", "sb", "sbfd-remote-discriminator"]).as_deref(),
            Some("\"10.77.0.1\"")
        );
        assert_eq!(
            get(&[
                "static-routing-instance",
                &args.static_routing_instance,
                "route",
                "198.51.100.0/24",
                "bfd"
            ])
            .as_deref(),
            Some("\"sb\"")
        );
        assert_eq!(
            get(&["sbfd-reflector", "discriminator"]).as_deref(),
            Some(r#"["10.0.0.1","10.77.0.1"]"#)
        );
        assert!(build_ops(&args)
            .unwrap()
            .contains(&ConfigOp::BfdProfile(BfdProfileOp::Ensure {
                name: "sb".into()
            })));

        // The same flags applied straight to a local Config (the e2e seed).
        let mut cfg = nos_proto::Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut cfg).unwrap();
        }
        apply_bfd(&args, &mut cfg);
        let sb = cfg.bfd_profiles.iter().find(|p| p.name == "sb").unwrap();
        assert_eq!(sb.mode, nos_proto::schema::BfdMode::Sbfd);
        assert_eq!(
            sb.sbfd_remote_discriminator,
            Some("10.77.0.1".parse().unwrap())
        );
        assert_eq!(cfg.sbfd_reflector.discriminators.len(), 2);
        assert_eq!(
            cfg.static_routing_instances[0].routes[0].bfd.as_deref(),
            Some("sb")
        );
    }

    #[test]
    fn static_extra_gateways_become_next_hops() {
        let a = [
            "--static-route",
            "10.9.0.0/24",
            "--static-gateway",
            "10.0.0.1",
            "--static-extra-gateway",
            "10.9.0.0/24=10.0.0.2,10.0.0.3",
        ];
        let args = parse(&a);
        assert_eq!(static_extra_gateway_paths(&args).len(), 2);
        let mut cfg = nos_proto::Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut cfg).unwrap();
        }
        apply_bfd(&args, &mut cfg);
        let hops = &cfg.static_routing_instances[0].routes[0].next_hops;
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[1].gateway, "10.0.0.3".parse::<IpAddr>().unwrap());
        assert_eq!(hops[1].interface, None);
        let pinned = parse(&[
            "--static-route",
            "10.9.0.0/24",
            "--static-gateway",
            "10.0.0.1",
            "--static-extra-gateway",
            "10.9.0.0/24=10.0.0.2",
            "--static-extra-interface",
            "10.0.0.2=eth1",
        ]);
        assert!(static_extra_gateway_paths(&pinned)[0]
            .1
            .as_deref()
            .unwrap()
            .contains(r#""interface":"eth1""#));
        let args = parse(&["--remove-static-extra-gateway", "10.9.0.0/24=10.0.0.2"]);
        assert_eq!(static_extra_gateway_paths(&args)[0].1, None);
        apply_static_route_fields(&args, &mut cfg);
        assert_eq!(cfg.static_routing_instances[0].routes[0].next_hops.len(), 1);
        // A route not in this run is a clear error.
        let args = parse(&["--static-extra-gateway", "10.9.0.0/24=10.0.0.2"]);
        assert!(build_ops(&args)
            .unwrap_err()
            .to_string()
            .contains("--static-route"));
    }

    #[test]
    fn static_route_variant_flags_reach_the_local_config() {
        let args = parse(&[
            "--static-route",
            "198.18.78.0/24",
            "--static-gateway",
            "0.0.0.0",
            "--static-distance",
            "250",
            "--static-tag",
            "77",
            "--static-blackhole",
        ]);
        let mut cfg = nos_proto::Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut cfg).unwrap();
        }
        apply_bfd(&args, &mut cfg);
        let r = &cfg.static_routing_instances[0].routes[0];
        assert_eq!(
            (r.distance, r.tag, r.blackhole),
            (Some(250), Some(77), true)
        );
    }

    #[test]
    fn esi_aggregate_gets_the_stp_guard_profile() {
        let args = try_parse_big([
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "1",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "2",
            "--peer",
            "10.0.0.2",
            "--port-aggregate",
            "bond1",
            "--port-aggregate-esi",
            "00:11:22:33:44:55:66:77:88:99",
        ])
        .unwrap();
        let edits = bfd_paths(&args);
        let get = |p: &[&str]| {
            edits
                .iter()
                .find(|(path, _)| path == p)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(
            get(&["stp-port-profile", "esi-guard", "edge-port"]).as_deref(),
            Some("\"Admin\"")
        );
        assert_eq!(
            get(&["stp-port-profile", "esi-guard", "bpdu-guard"]).as_deref(),
            Some("true")
        );
        assert_eq!(
            get(&["port-aggregate", "bond1", "stp-port-profile"]).as_deref(),
            Some("\"esi-guard\"")
        );
        // Applied to a local Config (the e2e seed):
        let mut cfg = nos_proto::Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut cfg).unwrap();
        }
        apply_bfd(&args, &mut cfg);
        assert!(
            cfg.stp_port_profiles[0].bpdu_guard
                && cfg.port_aggregates[0].stp_port_profile.is_some()
        );
        // ... and the same edits, replayed as path writes, give the same config.
        let mut via_paths = nos_proto::Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut via_paths).unwrap();
        }
        let mut doc = serde_json::to_value(&via_paths).unwrap();
        for (path, value) in &edits {
            let v = value.as_deref().map(|v| serde_json::from_str(v).unwrap());
            nos_proto::config_path::set(&mut doc, path, v.unwrap()).unwrap();
        }
        assert_eq!(
            serde_json::from_value::<nos_proto::Config>(doc).unwrap(),
            cfg
        );
    }

    #[test]
    fn lldp_med_flags_give_the_same_config_by_ops_paths_and_apply() {
        let args = try_parse_big([
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "1",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "2",
            "--peer",
            "10.0.0.2",
            "--lldp-med-profile",
            "ph",
            "--lldp-med-policy",
            "voice:100:5:46:tagged",
            "--lldp-med-policy",
            "guest-voice::0:0",
            "--lldp-med-poe",
            "primary:high:154",
            "--lldp-med-advertise-always",
            "--lldp-med-elin",
            "1234567890",
            "--lldp-med-civic",
            "FR:3=Paris,6=Rue X",
            "--lldp-med-coordinate",
            "48.85:2.35:35",
        ])
        .unwrap();
        let mut applied = nos_proto::Config::default();
        let mut replayed = nos_proto::Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut applied).unwrap();
            op.apply(&mut replayed).unwrap();
        }
        apply_bfd(&args, &mut applied);
        let mut doc = serde_json::to_value(&replayed).unwrap();
        for (path, value) in bfd_paths(&args) {
            let v = value.as_deref().map(|v| serde_json::from_str(v).unwrap());
            nos_proto::config_path::set(&mut doc, &path, v.unwrap()).unwrap();
        }
        let replayed: nos_proto::Config = serde_json::from_value(doc).unwrap();
        assert_eq!(replayed, applied);
        let p = &applied.lldp_med_profiles[0];
        assert_eq!(p.name, "ph");
        assert_eq!(p.network_policies.len(), 2);
        assert!(p.network_policies[0].tagged && p.network_policies[1].vlan.is_none());
        assert_eq!(p.poe.as_ref().unwrap().power, 154);
        assert!(p.advertise_always);
        let i = applied
            .interfaces
            .iter()
            .find(|i| i.lldp_med_profile.is_some())
            .unwrap();
        let l = &i.lldp_location;
        assert_eq!(l.civic.elements.len(), 2);
    }

    #[test]
    fn lldp_med_location_flag_alone_implies_the_default_profile() {
        let mut args = parse(&["--lldp-med-elin", "1234567890"]);
        let ops = build_ops(&args).unwrap();
        assert!(ops.iter().any(|o| matches!(
            o,
            ConfigOp::LldpMedProfile(LldpMedProfileOp::Ensure { name }) if name == lldp_med::DEFAULT_PROFILE
        )));
        args.lldp_med_policy = vec!["voice:1".into()];
        assert!(build_ops(&args).is_err());
    }

    #[test]
    fn no_lldp_med_profile_deletes_location_then_profile_reference() {
        let args = parse(&["--no-lldp-med-profile", "--link-interface", "eth1"]);
        let paths = bfd_paths(&args);
        let leaves: Vec<_> = paths
            .iter()
            .filter(|(p, v)| p.get(1).is_some_and(|n| n == "eth1") && v.is_none())
            .map(|(p, _)| p[2].as_str())
            .collect();
        assert_eq!(leaves, ["lldp-location", "lldp-med-profile"]);
        let mut cfg = nos_proto::Config::default();
        cfg.interfaces.push(nos_proto::Interface {
            name: "eth1".into(),
            lldp_med_profile: Some("p".into()),
            ..Default::default()
        });
        lldp_med::apply(&args, &mut cfg);
        assert_eq!(cfg.interfaces[0].lldp_med_profile, None);
    }

    #[test]
    fn bfd_echo_flags_become_profile_path_edits() {
        let args = try_parse_big([
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "1",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "2",
            "--peer",
            "10.0.0.2",
            "--bfd-bgp",
            "--bfd-echo-mode",
            "affiliated",
            "--bfd-echo-interval",
            "70",
            "--bfd-padded-pdu-size",
            "1500",
        ])
        .unwrap();
        let edits = bfd_paths(&args);
        let get = |f: &str| {
            edits
                .iter()
                .find(|(p, _)| p == &["bfd-profile", "fast", f])
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(get("echo-mode").as_deref(), Some("\"Affiliated\""));
        assert_eq!(get("echo-interval").as_deref(), Some("70"));
        assert_eq!(get("padded-pdu-size").as_deref(), Some("1500"));
        assert_eq!(
            parse_echo_mode("unaffiliated"),
            Ok(nos_proto::schema::EchoMode::Unaffiliated)
        );
        assert!(parse_echo_mode("bogus").is_err());
    }

    #[test]
    fn mstp_flags_become_path_edits_and_the_same_local_config() {
        let args = try_parse_big([
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "1",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "2",
            "--peer",
            "10.0.0.2",
            "--stp-mode",
            "mstp",
            "--stp-region",
            "lab:3",
            "--stp-mst-instance",
            "1:4096",
            "--stp-domain-instance",
            "bd1:1",
            "--stp-profile-interface",
            "eth1",
            "--stp-profile-mst-cost",
            "1:100000",
        ])
        .unwrap();
        let edits = bfd_paths(&args);
        let get = |p: &[&str]| {
            edits
                .iter()
                .find(|(path, _)| path == p)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(get(&["spanning-tree", "mode"]).as_deref(), Some("\"Mstp\""));
        assert_eq!(
            get(&["spanning-tree", "region", "name"]).as_deref(),
            Some("\"lab\"")
        );
        assert_eq!(
            get(&["spanning-tree", "region", "revision"]).as_deref(),
            Some("3")
        );
        assert_eq!(
            get(&["spanning-tree", "mst-instance", "1", "priority"]).as_deref(),
            Some("4096")
        );
        assert_eq!(
            get(&["broadcast-domain", "bd1", "stp-instance"]).as_deref(),
            Some("1")
        );
        assert_eq!(
            get(&[
                "stp-port-profile",
                STP_PROT_PROFILE,
                "mst-instance",
                "1",
                "cost"
            ])
            .as_deref(),
            Some("100000")
        );

        let mut cfg = nos_proto::Config::default();
        cfg.broadcast_domains.push(nos_proto::BroadcastDomain {
            name: "bd1".into(),
            ..Default::default()
        });
        cfg.stp_port_profiles
            .push(nos_proto::schema::StpPortProfile {
                name: STP_PROT_PROFILE.into(),
                ..Default::default()
            });
        apply_bfd(&args, &mut cfg);
        assert_eq!(cfg.spanning_tree.region.name, "lab");
        assert_eq!(cfg.spanning_tree.region.revision, 3);
        assert_eq!(cfg.spanning_tree.mst_instances[0].priority, 4096);
        assert_eq!(cfg.broadcast_domains[0].stp_instance, Some(1));
        assert_eq!(
            cfg.stp_port_profiles[0].mst_instances[0].cost,
            Some(100_000)
        );
    }

    #[test]
    fn rapid_pvst_flags_become_path_edits_and_the_same_local_config() {
        let args = try_parse_big([
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "1",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "2",
            "--peer",
            "10.0.0.2",
            "--stp-mode",
            "rapid-pvst",
            "--stp-domain-priority",
            "bd1:4096",
            "--stp-member-cost",
            "sp1:bd1:100000",
        ])
        .unwrap();
        let edits = bfd_paths(&args);
        let get = |p: &[&str]| {
            edits
                .iter()
                .find(|(path, _)| path == p)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(
            get(&["spanning-tree", "mode"]).as_deref(),
            Some("\"RapidPvst\"")
        );
        assert_eq!(
            get(&["broadcast-domain", "bd1", "stp-priority"]).as_deref(),
            Some("4096")
        );
        assert_eq!(
            get(&["switching-profile", "sp1", "member", "bd1", "stp-cost"]).as_deref(),
            Some("100000")
        );

        let mut cfg = nos_proto::Config::default();
        cfg.broadcast_domains.push(nos_proto::BroadcastDomain {
            name: "bd1".into(),
            ..Default::default()
        });
        cfg.switching_profiles.push(nos_proto::SwitchingProfile {
            name: "sp1".into(),
            members: vec![nos_proto::SwitchingProfileMember {
                broadcast_domain: "bd1".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        apply_bfd(&args, &mut cfg);
        assert_eq!(cfg.broadcast_domains[0].stp_priority, Some(4096));
        assert_eq!(cfg.switching_profiles[0].members[0].stp_cost, Some(100_000));
    }

    #[test]
    fn inner_vlan_flag_builds_set_ops() {
        let args = parse(&[
            "--interface",
            "eth1",
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd1:untagged",
            "--inner-vlan",
            "100",
            "--inner-vlan",
            "200:1200",
        ]);
        let ops = build_ops(&args).unwrap();
        let sets: Vec<_> = ops
            .iter()
            .filter_map(|o| match o {
                ConfigOp::SwitchingProfile(SwitchingProfileOp::SetInnerVlan {
                    vlan,
                    ethernet_tag,
                    ..
                }) => Some((*vlan, *ethernet_tag)),
                _ => None,
            })
            .collect();
        assert_eq!(sets, [(100, None), (200, Some(1200))]);
        let mut rm = parse(&[
            "--interface",
            "eth1",
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd1:untagged",
            "--remove-inner-vlan",
            "100",
        ]);
        rm.inner_vlans.clear();
        assert!(build_ops(&rm).unwrap().iter().any(|o| matches!(
            o,
            ConfigOp::SwitchingProfile(SwitchingProfileOp::RemoveInnerVlan { vlan: 100, .. })
        )));
        let bad = parse(&[
            "--interface",
            "eth1",
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd1:untagged",
            "--inner-vlan",
            "x",
        ]);
        assert!(build_ops(&bad).is_err());
    }

    // ---- coverage of the flag families the tests above never mention (#345) ----

    const REQUIRED: [&str; 11] = [
        "nos-provision",
        "--address",
        "10.0.0.1/24",
        "--asn",
        "65001",
        "--router-id",
        "1.1.1.1",
        "--remote-as",
        "65002",
        "--peer",
        "10.0.0.2",
    ];

    /// `Args::try_parse_from` on a 16 MiB stack (see `parse`).
    fn try_parse_big<const N: usize>(argv: [&str; N]) -> Result<Args, clap::Error> {
        let argv: Vec<String> = argv.iter().map(ToString::to_string).collect();
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || Args::try_parse_from(argv))
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn isis_bfd_profile_fast_creates_the_profile() {
        let a = parse(&["--isis-profile", "p", "--isis-bfd-profile", "fast"]);
        assert!(a.wants_bfd_profile());
        let a = parse(&["--isis-profile", "p", "--isis-bfd-profile", "other"]);
        assert!(!a.wants_bfd_profile());
    }

    fn parse(extra: &[&str]) -> Args {
        // clap's derive frames for `Args` (hundreds of flags) outgrow a test
        // thread's 2 MiB stack under the pinned toolchain's debug build.
        let argv: Vec<String> = REQUIRED
            .iter()
            .chain(extra.iter())
            .map(ToString::to_string)
            .collect();
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || Args::try_parse_from(argv).unwrap())
            .unwrap()
            .join()
            .unwrap()
    }

    /// Every op's `Debug` text, joined: `shows` asserts one op by its rendering.
    fn dump(ops: &[ConfigOp]) -> String {
        ops.iter()
            .map(|o| format!("{o:?}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn shows(ops: &[ConfigOp], text: &str) {
        let d = dump(ops);
        assert!(d.contains(text), "{text:?} missing from\n{d}");
    }

    /// `build_ops` applied to a default `Config`, then `apply_bfd` (the e2e seed).
    fn seeded(extra: &[&str]) -> nos_proto::Config {
        let args = parse(extra);
        let mut cfg = nos_proto::Config::default();
        for op in build_ops(&args).unwrap() {
            op.apply(&mut cfg).unwrap();
        }
        apply_bfd(&args, &mut cfg);
        cfg
    }

    #[test]
    fn shutdown_description_udld_and_isolated_flags_edit_the_config() {
        let cfg = seeded(&[
            "--shutdown-interface",
            "eth1",
            "--interface-description",
            "eth1=uplink to core",
            "--interface-description",
            "eth2=",
            "--udld",
            "eth1=shutdown:60",
            "--udld",
            "eth2=log",
            "--no-shutdown-interface",
            "eth2",
        ]);
        let eth = |n: &str| cfg.interfaces.iter().find(|i| i.name == n).unwrap();
        assert!(eth("eth1").shutdown && !eth("eth2").shutdown);
        assert_eq!(eth("eth1").description.as_deref(), Some("uplink to core"));
        assert_eq!(eth("eth2").description, None);
        assert_eq!(eth("eth1").udld, nos_proto::UdldMode::Shutdown);
        assert_eq!(eth("eth1").udld_recovery, Some(60));
        assert_eq!(eth("eth2").udld, nos_proto::UdldMode::Log);
        for bad in ["eth1", "eth1=maybe", "eth1=log:x"] {
            let args = parse(&["--udld", bad]);
            assert!(build_ops(&args).is_err(), "{bad}");
        }
        assert!(build_ops(&parse(&["--interface-description", "eth1"])).is_err());
    }

    #[test]
    fn isolated_and_dot1ad_members_are_set_on_the_profile() {
        let cfg = seeded(&[
            "--link-interface",
            "eth1",
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd-a:dot1ad:100",
            "--member-isolated",
            "true",
        ]);
        let m = &cfg.switching_profiles[0].members[0];
        assert!(m.isolated);
        assert_eq!(m.tag, nos_proto::VlanTag::Dot1ad(100));
        let bad = parse(&[
            "--link-interface",
            "eth1",
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd-a:dot1ad:x",
        ]);
        assert!(build_ops(&bad).is_err());
    }

    #[test]
    fn l3_flags_fold_per_interface() {
        let cfg = seeded(&[
            "--proxy-arp-interface",
            "eth1",
            "--accept-ra-interface",
            "eth1",
            "--no-ipv6-forwarding-interface",
            "eth1",
            "--send-redirects-interface",
            "eth2",
            "--no-ipv4-forwarding-interface",
            "eth2",
        ]);
        let l3 = |n: &str| cfg.interfaces.iter().find(|i| i.name == n).unwrap().l3;
        let e1 = l3("eth1");
        assert!(e1.proxy_arp && e1.accept_ra);
        assert_eq!(e1.ipv6_forwarding, nos_proto::Forwarding::Disabled);
        assert_eq!(e1.ipv4_forwarding, nos_proto::Forwarding::Enabled);
        let e2 = l3("eth2");
        assert!(e2.send_redirects && !e2.proxy_arp);
        assert_eq!(e2.ipv4_forwarding, nos_proto::Forwarding::Disabled);
    }

    #[test]
    fn urpf_flag_sets_the_mode() {
        let cfg = seeded(&["--urpf-interface", "eth1=strict"]);
        let i = cfg.interfaces.iter().find(|i| i.name == "eth1").unwrap();
        assert_eq!(i.l3.urpf, Some(nos_proto::Urpf::Strict));
        assert!(parse_urpf("eth1=bogus").is_err() && parse_urpf("eth1").is_err());
    }

    #[test]
    fn value_parsers_accept_and_refuse() {
        for (s, t) in [
            ("normal", OspfAreaType::Normal),
            ("stub", OspfAreaType::Stub),
            ("totally-stubby", OspfAreaType::TotallyStubby),
            ("nssa", OspfAreaType::Nssa),
            ("nssa-no-summary", OspfAreaType::NssaNoSummary),
        ] {
            assert_eq!(parse_ospf_area_type(s), Ok(t));
        }
        assert!(parse_ospf_area_type("bogus").unwrap_err().contains("bogus"));

        assert!(parse_family("ipv6").is_ok());
        assert!(parse_family("vpnv4").is_ok() && parse_family("vpnv6").is_ok());
        assert!(parse_family("ipx").is_err());
        for s in ["receive", "send", "both"] {
            assert_eq!(parse_add_path(s).unwrap().as_str(), s);
        }
        assert!(parse_add_path("nope").is_err());
        for s in [
            "provider",
            "route-server",
            "route-server-client",
            "customer",
            "peer",
        ] {
            assert_eq!(parse_role(s).unwrap().as_str(), s);
        }
        assert!(parse_role("boss").is_err());

        assert_eq!(parse_maximum_prefix("ipv4=10").unwrap().1, 10);
        assert!(parse_maximum_prefix("ipv4")
            .unwrap_err()
            .contains("expected"));
        assert!(parse_maximum_prefix("ipx=1").is_err());
        assert!(parse_maximum_prefix("ipv4=x").is_err());

        assert_eq!(parse_user("bob=pw=1"), Ok(("bob".into(), "pw=1".into())));
        assert!(parse_user("bob").is_err());

        for s in ["affiliated", "unaffiliated", "disabled"] {
            assert!(parse_echo_mode(s).is_ok());
        }
        assert!(parse_echo_mode("x").is_err());

        for m in [
            "simple-password",
            "keyed-md5",
            "meticulous-md5",
            "keyed-sha1",
            "meticulous-sha1",
        ] {
            assert!(parse_bfd_auth(&format!("{m}:1:k")).is_ok(), "{m}");
        }
        assert!(parse_bfd_auth("keyed-md5").is_err());
        assert!(parse_bfd_auth("keyed-md5:x:k").is_err());

        assert_eq!(
            virtual_link_spec("--f", "0.0.0.1:2.2.2.2").unwrap(),
            ("0.0.0.1".parse().unwrap(), "2.2.2.2".parse().unwrap())
        );
        for bad in ["0.0.0.1", "x:2.2.2.2", "0.0.0.1:y"] {
            assert!(virtual_link_spec("--f", bad).is_err(), "{bad}");
        }

        for (name, alg) in [
            ("md5", OspfCryptoAlgorithm::Md5),
            ("hmac-sha1", OspfCryptoAlgorithm::HmacSha1),
            ("hmac-sha256", OspfCryptoAlgorithm::HmacSha256),
            ("hmac-sha384", OspfCryptoAlgorithm::HmacSha384),
            ("hmac-sha512", OspfCryptoAlgorithm::HmacSha512),
        ] {
            let k = parse_ospf_crypto_key(&format!("7:{name}:secret")).unwrap();
            assert_eq!((k.key_id, k.algorithm, k.is_current), (7, alg, true));
        }
        for bad in ["7:md5", "x:md5:k", "7:rot13:k"] {
            assert!(parse_ospf_crypto_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn clap_mirrors_map_every_variant() {
        use nos_proto::schema::StpForceVersion;
        for (arg, want) in [
            (StpModeArg::Rstp, "Rstp"),
            (StpModeArg::Mstp, "Mstp"),
            (StpModeArg::RapidPvst, "RapidPvst"),
            (StpModeArg::Disabled, "Disabled"),
        ] {
            assert_eq!(format!("{:?}", nos_proto::StpMode::from(arg)), want);
        }
        for (arg, want) in [
            (StpForceVersionArg::Stp, "Stp"),
            (StpForceVersionArg::Rstp, "Rstp"),
        ] {
            assert_eq!(format!("{:?}", StpForceVersion::from(arg)), want);
        }
        for (arg, want) in [
            (PortAggregateModeArg::Xor, "Xor"),
            (PortAggregateModeArg::Lacp, "Lacp"),
        ] {
            assert_eq!(format!("{:?}", PortAggregateMode::from(arg)), want);
        }
        for (arg, want) in [
            (EsRedundancyArg::AllActive, "AllActive"),
            (EsRedundancyArg::SingleActive, "SingleActive"),
        ] {
            assert_eq!(format!("{:?}", EsRedundancy::from(arg)), want);
        }
        for (arg, want) in [
            (DfAlgorithmArg::Modulo, "Modulo"),
            (DfAlgorithmArg::Hrw, "Hrw"),
            (DfAlgorithmArg::Preference, "Preference"),
            (DfAlgorithmArg::LowestPreference, "LowestPreference"),
        ] {
            assert_eq!(format!("{:?}", nos_proto::DfAlgorithm::from(arg)), want);
        }
        for (arg, want) in [
            (LacpModeArg::Active, "Active"),
            (LacpModeArg::Passive, "Passive"),
        ] {
            assert_eq!(format!("{:?}", nos_proto::LacpMode::from(arg)), want);
        }
        for (arg, want) in [(LacpRateArg::Slow, "Slow"), (LacpRateArg::Fast, "Fast")] {
            assert_eq!(format!("{:?}", LacpRate::from(arg)), want);
        }
        for (arg, want) in [
            (BgpAoAlgorithmArg::HmacSha1, "HmacSha1_96"),
            (BgpAoAlgorithmArg::AesCmac, "AesCmac96"),
        ] {
            assert_eq!(format!("{:?}", BgpAoAlgorithm::from(arg)), want);
        }
    }

    #[test]
    fn remaining_bgp_flags() {
        let o = ops(&[
            "--role",
            "customer",
            "--strict-mode",
            "--maximum-paths",
            "4",
            "--cluster-id",
            "9.9.9.9",
            "--no-graceful-restart",
            "--gr-restart-time",
            "120",
            "--gr-stale-time",
            "300",
            "--gr-selection-deferral-time",
            "60",
            "--gr-long-lived-stale-time",
            "1800",
            "--llgr-partial-deployment",
            "--confederation-id",
            "65100",
            "--confederation-peer",
            "65101",
            "--confederation-peer",
            "65102",
            "--rpki-cache",
            "192.0.2.5:3323",
            "--rpki-cache-md5-password",
            "cache-secret",
            "--announce-rpki-state",
            "--graceful-shutdown",
            "--no-graceful-shutdown-receive",
            "--soft-reconfiguration-inbound",
            "--aggregate-address",
            "10.0.0.0/8",
            "--aggregate-as-set",
            "--aggregate-summary-only",
            "--remove-aggregate-address",
            "172.16.0.0/12",
            "--remove-static-route",
            "198.51.100.0/24",
            "--static-routing-instance",
            "sri9",
            "--damping-half-life",
            "900",
            "--damping-reuse",
            "750",
            "--damping-suppress",
            "2000",
            "--damping-max-suppress",
            "3600",
            "--local-as",
            "64999",
            "--local-as-no-prepend",
            "--bgp-instance",
            "r2",
            "--peer-group",
            "pgx",
            "--import-policy",
            "imp",
            "--export-policy",
            "exp",
            "--ao-send-id",
            "3",
            "--ao-recv-id",
            "4",
            "--ao-key-secret",
            "s",
            "--ao-algorithm",
            "aes-cmac",
            "--ao-current",
            "--ao-rnext",
            "--ao-exclude-options",
            "--ao-promote-current",
            "3",
            "--ao-remove-key",
            "9",
            "--evpn",
            "--flowspec",
            "--vpn",
            "--rtc",
            "--route-server-client",
            "--route-reflector-client",
            "--save",
        ])
        .unwrap();
        shows(
            &o,
            r#"SetRole { instance: "r2", name: "pgx", role: Customer }"#,
        );
        shows(&o, "SetStrictMode");
        shows(&o, r#"SetMaximumPaths { name: "r2", maximum_paths: 4 }"#);
        shows(&o, "SetClusterId");
        shows(&o, "SetGracefulRestart");
        shows(&o, "selection_deferral_time: Some(60)");
        shows(&o, "long_lived_stale_time: Some(1800)");
        shows(&o, "llgr_partial_deployment: true");
        shows(&o, "SetConfederationIdentifier");
        assert_eq!(dump(&o).matches("AddConfederationPeer").count(), 2);
        shows(&o, "SetRpkiCache");
        shows(&o, r#"auth: Some(Md5 { key_ref: "rpki-192-0-2-5" })"#);
        shows(&o, "SetAnnounceRpkiState");
        shows(&o, "SetGracefulShutdown {");
        shows(&o, "SetGracefulShutdownReceiveDisabled");
        shows(&o, "SetSoftReconfigurationInbound");
        shows(&o, "as_set: true");
        shows(&o, "summary_only: true");
        shows(&o, "RemoveAggregate");
        shows(&o, r#"Delete { instance: "sri9""#);
        for m in [
            "SetAoKey",
            "recv_id: 4",
            "SetAoCurrentKey",
            "RemoveAoKey",
            "SetRouteServerClient",
            "SetRouteReflectorClient",
            "L2vpnEvpn",
            "Ipv4Flowspec",
            "Ipv6Flowspec",
            "Vpnv4Unicast",
            "Vpnv6Unicast",
            "RtConstraint",
        ] {
            shows(&o, m);
        }
    }

    #[test]
    fn flags_without_their_partner_are_refused() {
        assert!(err(&["--redistribute-metric", "5"]).contains("--redistribute-to-ospf"));
        assert!(err(&["--redistribute-to-ospf"]).contains("--static-route"));
        let st = [
            "--static-route",
            "192.0.2.0/24",
            "--static-gateway",
            "10.0.0.2",
        ];
        assert!(err(&[&st[..], &["--redistribute-to-ospf"]].concat()).contains("--ospf-instance"));
        assert!(
            err(&[&st[..], &["--redistribute-to-ospfv3"]].concat()).contains("--ospfv3-instance")
        );
        assert!(err(&[
            "--static-route",
            "192.0.2.0/24",
            "--static-gateway",
            "10.0.0.2",
            "--redistribute-to-ospfv3",
            "--clear-redistribute-to-ospfv3",
            "--ospfv3-instance",
            "o3",
            "--ospfv3-router-id",
            "3.3.3.3"
        ])
        .contains("mutually exclusive"));
        assert!(err(&[
            "--static-route",
            "192.0.2.0/24",
            "--static-gateway",
            "10.0.0.2",
            "--redistribute-to-ospf",
            "--clear-redistribute-to-ospf",
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1"
        ])
        .contains("mutually exclusive"));
        assert!(err(&["--evpn-clear", "--evpn-vni", "10"]).contains("--evpn-clear"));
        assert!(err(&[
            "--evpn-vtep-source-interface",
            "lo",
            "--evpn-vtep-source-loopback"
        ])
        .contains("mutually exclusive"));
        assert!(err(&["--l3vni", "10"]).contains("--l3vni-rd"));
        assert!(
            err(&["--switching-profile", "sp", "--delete-switching-profile"])
                .contains("mutually exclusive")
        );
        assert!(err(&["--switching-profile-member", "bd:10"]).contains("--switching-profile"));
        assert!(err(&["--port-aggregate-mtu", "9000"]).contains("--port-aggregate"));
        assert!(err(&["--delete-port-aggregate"]).contains("--port-aggregate"));
        assert!(err(&["--syslog-server", "s", "--syslog-transport", "sctp"])
            .contains("--syslog-transport"));
        assert!(err(&["--syslog-server", "s", "--syslog-level", "loud"]).contains("--syslog-level"));
        assert!(err(&["--syslog-server", "s", "--syslog-facility", "kern"])
            .contains("--syslog-facility"));
        assert!(err(&[
            "--syslog-server",
            "s",
            "--syslog-trust-anchor-file",
            "/nonexistent/anchor.pem"
        ])
        .contains("/nonexistent/anchor.pem"));
        assert!(err(&["--lldp-destination-interface", "eth1"]).contains("<interface>=<group>"));
        assert!(err(&["--lldp-destination-interface", "eth1=nowhere"]).contains("nowhere"));
        assert!(err(&["--rest-api-address", "10.0.0.1", "--clear-rest-api"])
            .contains("mutually exclusive"));
        assert!(err(&["--gnmi-api-address", "10.0.0.1", "--clear-gnmi-api"])
            .contains("mutually exclusive"));
        assert!(err(&["--ospf-router-id", "1.1.1.1"]).contains("--ospf-instance"));
        assert!(err(&["--ospf-instance", "o"]).contains("--ospf-router-id"));
        assert!(err(&["--ospfv3-profile", "p"]).contains("--ospfv3-area"));
    }

    #[test]
    fn ospf_lls_flag_pushes_set_lls() {
        let args = parse(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p",
            "--ospf-lls",
            "true",
        ]);
        shows(&build_ops(&args).unwrap(), "SetLls");
        let orphan = parse(&["--ospf-lls", "true"]);
        assert!(build_ops(&orphan).is_err());
    }

    #[test]
    fn ospf_oob_resync_flags_push_their_ops() {
        let args = parse(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p",
            "--ospf-oob-resync",
            "true",
            "--ospf-restart-signal-only",
            "true",
        ]);
        let ops = build_ops(&args).unwrap();
        shows(&ops, "SetOobResync");
        shows(&ops, "SetRestartSignalOnly");
        assert!(build_ops(&parse(&["--ospf-oob-resync", "true"])).is_err());
    }

    #[test]
    fn reference_bandwidth_flag_sets_or_clears() {
        let dbg = |n: &str| {
            format!(
                "{:?}",
                ops(&[
                    "--ospf-instance",
                    "o",
                    "--ospf-router-id",
                    "1.1.1.1",
                    "--ospf-reference-bandwidth",
                    n
                ])
                .unwrap()
            )
        };
        assert!(dbg("100000").contains("SetReferenceBandwidth { name: \"o\", mbps: Some(100000) }"));
        assert!(dbg("0").contains("mbps: None"));
    }

    #[test]
    fn max_lsa_flags_set_or_clear() {
        for (flag, name, kind) in [
            ("--ospf-max-lsa", "--ospf-instance", "Ospf"),
            ("--ospfv3-max-lsa", "--ospfv3-instance", "Ospfv3"),
        ] {
            let router_id = flag.replace("max-lsa", "router-id");
            let dbg = |n: &str| {
                format!(
                    "{:?}",
                    ops(&[name, "o", &router_id, "1.1.1.1", flag, n]).unwrap()
                )
            };
            assert!(
                dbg("50").contains("SetMaxLsa { name: \"o\", max_lsa: Some(50) }"),
                "{kind}"
            );
            assert!(dbg("0").contains("max_lsa: None"), "{kind}");
        }
    }

    #[test]
    fn ospfv3_address_family_sets_the_address_family() {
        let dbg = format!(
            "{:?}",
            ops(&[
                "--ospfv3-instance",
                "o",
                "--ospfv3-router-id",
                "1.1.1.1",
                "--ospfv3-address-family",
                "ipv4-unicast"
            ])
            .unwrap()
        );
        assert!(dbg.contains("SetAddressFamily { name: \"o\", address_family: Ipv4Unicast }"));
    }

    #[test]
    fn ospfv3_segment_routing_flags() {
        let inst = ["--ospfv3-instance", "o", "--ospfv3-router-id", "1.1.1.1"];
        let o = ops(&[
            &inst[..],
            &[
                "--ospfv3-segment-routing",
                "17000:500",
                "--ospfv3-prefix-sid",
                "2001:db8::1=1,no-php",
                "--ospfv3-flex-algorithm",
                "128,te,advertise,exclude=1",
                "--ospfv3-flex-sid",
                "2001:db8::1=128:101,no-php,explicit-null",
            ],
        ]
        .concat())
        .unwrap();
        let sr = o
            .iter()
            .find_map(|op| match op {
                ConfigOp::Ospfv3Instance(Ospfv3InstanceOp::SetSegmentRouting {
                    segment_routing,
                    ..
                }) => Some(segment_routing),
                _ => None,
            })
            .unwrap();
        assert!(sr.enabled);
        assert_eq!((sr.srgb_start, sr.srgb_range), (Some(17000), Some(500)));
        assert_eq!(sr.prefix_sids[0].prefix.to_string(), "2001:db8::1/128");
        assert!(sr.prefix_sids[0].no_php && !sr.prefix_sids[0].explicit_null);
        let f = &sr.prefix_sids[0].flex_sids[0];
        assert_eq!(
            (f.algorithm, f.index, f.no_php, f.explicit_null),
            (128, 101, true, true)
        );
        assert_eq!(sr.flex_algorithms[0].exclude_admin_groups, vec![1]);
        let bad = |extra: &[&str]| err(&[&inst[..], extra].concat());
        assert!(bad(&["--ospfv3-prefix-sid", "2001:db8::1"]).contains("ADDRESS="));
        assert!(bad(&["--ospfv3-flex-sid", "2001:db8::1=128:1"]).contains("--ospfv3-prefix-sid"));
        assert!(
            bad(&["--ospfv3-area", "0.0.0.1", "--ospfv3-admin-groups", "1"])
                .contains("--ospfv3-profile")
        );
        let o = ops(&[
            &inst[..],
            &[
                "--ospfv3-area",
                "0.0.0.1",
                "--ospfv3-profile",
                "p",
                "--ospfv3-admin-groups",
                "1+2",
                "--ospfv3-te-metric",
                "9",
                "--ospfv3-delay",
                "100",
                "--ospfv3-srlg",
                "7+8",
                "--ospfv3-ti-lfa",
                "link",
            ],
        ]
        .concat())
        .unwrap();
        let d = format!("{o:?}");
        assert!(
            d.contains("srlg: [7, 8]") && d.contains("mode: Some(Link)"),
            "{d}"
        );
        assert!(d.contains("SetFlexLinkAttributes"), "{d}");
        assert!(d.contains("admin_groups: [1, 2]") && d.contains("te_metric: Some(9)"));
    }

    #[test]
    fn ospf_flex_algorithm_ti_lfa_and_link_attribute_flags() {
        let inst = ["--ospf-instance", "o", "--ospf-router-id", "1.1.1.1"];
        let o = ops(&[
            &inst[..],
            &[
                "--ospf-prefix-sid",
                "9.9.9.1=1",
                "--ospf-flex-algorithm",
                "128,delay,priority=7,advertise,exclude=1+2,include-any=3,include-all=4",
                "--ospf-flex-sid",
                "9.9.9.1=128:101,no-php",
                "--ospf-ti-lfa",
                "node",
            ],
        ]
        .concat())
        .unwrap();
        let sr = o
            .iter()
            .find_map(|op| match op {
                ConfigOp::OspfInstance(OspfInstanceOp::SetSegmentRouting {
                    segment_routing,
                    ..
                }) => Some(segment_routing),
                _ => None,
            })
            .unwrap();
        let f = &sr.flex_algorithms[0];
        assert_eq!(
            (f.id, f.metric_type, f.priority, f.advertise_definition),
            (128, nos_proto::FlexMetricType::Delay, Some(7), true)
        );
        assert_eq!(f.exclude_admin_groups, vec![1, 2]);
        assert_eq!(f.include_any_admin_groups, vec![3]);
        assert_eq!(f.include_all_admin_groups, vec![4]);
        assert_eq!(
            (
                sr.prefix_sids[0].flex_sids[0].algorithm,
                sr.prefix_sids[0].flex_sids[0].index
            ),
            (128, 101)
        );
        assert!(sr.prefix_sids[0].flex_sids[0].no_php);
        assert!(format!("{o:?}").contains("SetTiLfa { name: \"o\", mode: Some(Node) }"));
        let off = ops(&[&inst[..], &["--ospf-ti-lfa", "off"]].concat()).unwrap();
        assert!(format!("{off:?}").contains("mode: None"));
        let bad = |extra: &[&str]| err(&[&inst[..], extra].concat());
        assert!(bad(&["--ospf-ti-lfa", "x"]).contains("link, node or off"));
        assert!(bad(&["--ospf-flex-algorithm", "128,wat"]).contains("wat"));
        assert!(bad(&["--ospf-flex-algorithm", "128,x=1"]).contains("key"));
        assert!(bad(&["--ospf-flex-sid", "9.9.9.1=128:1"]).contains("--ospf-prefix-sid"));
        assert!(bad(&["--ospf-flex-sid", "9.9.9.1"]).contains("ADDRESS="));
        assert!(
            bad(&["--ospf-area", "0.0.0.1", "--ospf-admin-groups", "1"]).contains("--ospf-profile")
        );
        assert!(bad(&["--ospf-area", "0.0.0.1", "--ospf-delay", "5"]).contains("--ospf-profile"));
        let o = ops(&[
            &inst[..],
            &[
                "--ospf-area",
                "0.0.0.1",
                "--ospf-profile",
                "p",
                "--ospf-admin-groups",
                "1+2",
                "--ospf-te-metric",
                "9",
                "--ospf-delay",
                "100",
                "--ospf-srlg",
                "7",
                "--ospf-profile-cost",
                "10",
            ],
        ]
        .concat())
        .unwrap();
        let d = format!("{o:?}");
        assert!(d.contains("srlg: [7]"), "{d}");
        assert!(d.contains("SetCost"), "{d}");
        assert!(err(&[
            &inst[..],
            &["--ospf-area", "0.0.0.1", "--ospf-profile-cost", "3"]
        ]
        .concat())
        .contains("--ospf-profile"));
        assert!(d.contains("SetFlexLinkAttributes"), "{d}");
        assert!(d.contains("admin_groups: [1, 2], te_metric: Some(9), delay: Some(100)"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ospf_profile_guards_and_extras() {
        let inst = [
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.1",
        ];
        let with = |extra: &[&str]| err(&[&inst[..], extra].concat());
        assert!(with(&["--ospf-simple-password", "x"]).contains("--ospf-profile"));
        assert!(with(&["--ospf-crypto-key", "1:md5:k"]).contains("--ospf-profile"));
        assert!(with(&["--ospf-profile-mtu", "1500"]).contains("--ospf-profile"));
        assert!(with(&["--ospf-mtu-ignore", "true"]).contains("--ospf-profile"));
        assert!(with(&["--ospf-passive", "true"]).contains("--ospf-profile"));
        assert!(with(&["--ospf-profile-network-type", "broadcast"]).contains("--ospf-profile"));
        assert!(with(&["--ospf-profile-hello-interval", "5"]).contains("--ospf-profile"));
        assert!(with(&[
            "--ospf-profile",
            "p",
            "--ospf-profile-network-type",
            "weird"
        ])
        .contains("unknown"));
        assert!(with(&["--ospf-profile", "p", "--ospf-crypto-key", "bad"]).contains("crypto-key"));

        let o = ops(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-graceful-restart-grace-period",
            "0",
            "--ospf-graceful-restart-helper-max-grace-period",
            "60",
            "--ospf-remote-lfa",
            "true",
            "--ospf-prefix-suppression",
            "true",
            "--ospf-max-metric-on-startup",
            "30",
            "--ospf-max-metric-on-shutdown",
            "0",
            "--ospf-max-metric-administrative",
            "true",
            "--ospf-host-router",
            "false",
            "--ospf-traffic-engineering",
            "true",
            "--ospf-area",
            "0.0.0.1",
            "--ospf-area-range",
            "10.9.0.0/16",
            "--ospf-profile",
            "p",
            "--ospf-mtu-ignore",
            "true",
            "--ospf-passive",
            "true",
            "--ospf-profile-network-type",
            "point-to-multipoint",
            "--ospf-bfd",
            "--redistribute-to-ospf",
            "--redistribute-to-ospf-policy",
            "pol",
            "--redistribute-metric",
            "20",
            "--redistribute-metric-type",
            "2",
            "--bfd-unsolicited",
            "--static-route",
            "192.0.2.0/24",
            "--static-gateway",
            "10.0.0.2",
            "--ospfv3-instance",
            "o3",
            "--ospfv3-router-id",
            "3.3.3.3",
            "--ospfv3-area",
            "0.0.0.0",
            "--ospfv3-profile",
            "p3",
            "--ospfv3-mtu-ignore",
            "false",
            "--ospfv3-instance-id",
            "0",
            "--ospfv3-crypto-key",
            "1:hmac-sha256:k",
        ])
        .unwrap();
        for m in [
            "SetGracefulRestartGracePeriod { name: \"o\", grace_period: None }",
            "SetGracefulRestartHelperMaxGracePeriod { name: \"o\", seconds: Some(60) }",
            "SetRemoteLfa",
            "SetPrefixSuppression",
            "SetMaxMetricOnStartup { name: \"o\", seconds: Some(30) }",
            "SetMaxMetricOnShutdown { name: \"o\", seconds: None }",
            "SetMaxMetricAdministrative",
            "SetHostRouter",
            "SetTrafficEngineering",
            "not_advertise: false",
            "SetMtuIgnore",
            "SetPassive",
            "SetNetworkType",
            "PointToMultipoint",
            "metric: Some(20)",
            "metric_type: Some(2)",
            "SetBfdUnsolicited",
            "instance_id: None",
            "Ospfv3Profile(SetCryptoKey",
        ] {
            shows(&o, m);
        }
        let o2 = ops(&[
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.1",
            "--ospf-profile",
            "p",
            "--ospf-profile-network-type",
            "clear",
            "--no-bfd-unsolicited",
        ])
        .unwrap();
        shows(&o2, "ClearNetworkType");
        shows(&o2, "ClearBfdUnsolicited");
        let v3 = [
            "--ospfv3-instance",
            "o3",
            "--ospfv3-router-id",
            "3.3.3.3",
            "--ospfv3-area",
            "0.0.0.0",
        ];
        assert!(
            err(&[&v3[..], &["--ospfv3-mtu-ignore", "true"]].concat()).contains("--ospfv3-profile")
        );
        for extra in [
            ["--ospfv3-crypto-key", "1:hmac-sha1:k"],
            ["--ospfv3-instance-id", "1"],
            ["--ospfv3-profile-mtu", "1500"],
            ["--ospfv3-passive", "true"],
            ["--ospfv3-profile-hello-interval", "3"],
            ["--ospfv3-profile-dead-interval", "9"],
        ] {
            assert!(err(&[&v3[..], &extra].concat()).contains("--ospfv3-profile"));
        }
        assert!(err(&[
            &v3[..],
            &["--ospfv3-profile", "p", "--ospfv3-crypto-key", "1:md5:k"]
        ]
        .concat())
        .contains("md5"));
    }

    #[test]
    fn evpn_l3vni_and_svi_flags() {
        let o = ops(&[
            "--evpn-vni",
            "100",
            "--evpn-rd",
            "1:1",
            "--evpn-rt-import",
            "1:100",
            "--evpn-rt-export",
            "1:101",
            "--evpn-vtep-source-loopback",
            "--evpn-vtep-source-label",
            "vtep",
            "--evpn-redistribute-bgp",
            "r1",
            "--evpn-redistribute-arp-bgp",
            "r1",
            "--evpn-redistribute-connected-bgp",
            "r1",
            "--evpn-neigh-suppress",
            "true",
            "--l3vni",
            "5000",
            "--l3vni-table",
            "ten",
            "--l3vni-rd",
            "1:5",
            "--l3vni-rt",
            "1:5000",
            "--l3vni-vtep-source-interface",
            "lo",
            "--l3vni-interface",
            "eth5",
            "--l3vni-address",
            "10.5.0.1/24",
            "--broadcast-domain-svi-address",
            "10.6.0.1/24",
            "--broadcast-domain-svi-table",
            "ten",
        ])
        .unwrap();
        for m in [
            "SetVni",
            "SetRd",
            "AddRouteTarget",
            "SetVtepSource",
            "Loopback",
            "SetMacRedistribute",
            "SetArpRedistribute",
            "SetConnectedRedistribute",
            "SetNeighSuppress",
            "SetEvpn",
            "Ensure { name: \"ten\" }",
            "SetRoutingTable { interface: \"eth5\"",
        ] {
            shows(&o, m);
        }
        let m = ops(&[
            "--broadcast-domain",
            "bd1",
            "--igmp-snooping",
            "true",
            "--multicast-querier",
            "true",
            "--igmp-version",
            "3",
        ])
        .unwrap();
        for k in ["SetIgmpSnooping", "SetMulticastQuerier", "SetIgmpVersion"] {
            shows(&m, k);
        }
        let off = ops(&[
            "--broadcast-domain",
            "bd1",
            "--igmp-snooping",
            "false",
            "--multicast-querier",
            "false",
            "--igmp-version",
            "0",
        ])
        .unwrap();
        shows(&off, "SetIgmpVersion");
        let cleared = ops(&[
            "--evpn-clear",
            "--evpn-rt-import",
            "1:100",
            "--evpn-rt-export",
            "1:101",
            "--l3vni-clear",
        ])
        .unwrap();
        for m in [
            "RemoveRouteTarget",
            "ClearArpRedistribute",
            "ClearConnectedRedistribute",
            "ClearMacRedistribute",
            "ClearVtepSource",
            "ClearRd",
            "ClearVni",
            "ClearEvpn",
        ] {
            shows(&cleared, m);
        }
        let via_iface = ops(&["--evpn-rd", "1:1", "--evpn-vtep-source-interface", "lo1"]).unwrap();
        shows(&via_iface, "lo1");
    }

    #[test]
    fn distance_flags() {
        let o = ops(&[
            "--distance-static",
            "2",
            "--distance-ebgp",
            "150",
            "--distance-ibgp",
            "3",
            "--distance-ospf-intra",
            "4",
            "--distance-ospf-inter",
            "5",
            "--distance-ospf-external",
            "6",
            "--distance-evpn",
            "7",
            "--distance-vpn",
            "8",
        ])
        .unwrap();
        shows(&o, "SetDistance");
        shows(&o, "static: Some(2)");
        shows(&o, "ebgp: Some(150)");
        shows(&o, "vpn: Some(8)");
        assert!(!format!("{:?}", ops(&[]).unwrap()).contains("SetDistance"));
    }

    #[test]
    fn vpn_flags() {
        let o = ops(&[
            "--vpn-rd",
            "65000:1",
            "--vpn-rt-import",
            "65000:1",
            "--vpn-rt-export",
            "65000:1",
            "--vpn-rt-export",
            "65000:2",
            "--vpn-label",
            "100",
            "--vpn-site-of-origin",
            "65001:77",
        ])
        .unwrap();
        for m in [
            "Ensure { name: \"vrf-red\" }",
            "SetVpn",
            "65000:2",
            "label: Some(100)",
            "site_of_origin: Some(\"65001:77\")",
        ] {
            shows(&o, m);
        }
        shows(
            &ops(&["--vpn-clear", "--vpn-table", "blue"]).unwrap(),
            "ClearVpn { name: \"blue\" }",
        );
        let lo = ops(&[
            "--vpn-loopback-address",
            "192.0.2.10/32",
            "--vpn-loopback-remove-address",
            "192.0.2.9/32",
        ])
        .unwrap();
        for m in [
            "Ensure { name: \"loopback-vrf-red\" }",
            "AddAddress { name: \"loopback-vrf-red\", address: 192.0.2.10/32",
            "RemoveAddress { name: \"loopback-vrf-red\", address: 192.0.2.9/32",
        ] {
            shows(&lo, m);
        }
        assert!(!format!("{:?}", ops(&[]).unwrap()).contains("Vpn"));
    }

    #[test]
    fn descending_link_numbers_swap_the_members() {
        let o = ops(&[
            "--port-aggregate",
            "bond0",
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--enslave-interface-into-port-aggregate",
            "eth2",
            "--lacp-link-number",
            "1",
            "--lacp-link-number-descending",
        ]);
        let dbg = format!("{o:?}");
        assert!(
            dbg.contains("SetLacpLinkNumber { name: \"eth1\", link_number: 2 }"),
            "{dbg}"
        );
        assert!(
            dbg.contains("SetLacpLinkNumber { name: \"eth2\", link_number: 1 }"),
            "{dbg}"
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one assertion block per flag; a flat table of cases"
    )]
    fn interface_aggregate_lldp_syslog_rest_and_user_flags() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("anchor.pem");
        std::fs::write(&anchor, "PEM").unwrap();
        let anchor = anchor.to_str().unwrap().to_string();
        let o = ops(&[
            "--link-interface",
            "eth7-link",
            "--mtu",
            "9000",
            "--clear-mtu",
            "--hostname",
            "r9",
            "--user",
            "bob=pw",
            "--port-aggregate",
            "bond0",
            "--port-aggregate-mode",
            "lacp",
            "--lacp-rate",
            "fast",
            "--port-aggregate-mtu",
            "9000",
            "--port-aggregate-address",
            "10.8.0.1/24",
            "--port-aggregate-esi",
            "00:11:22:33:44:55:66:77:88:99",
            "--port-aggregate-esi-auto",
            "--delete-port-aggregate-esi-auto",
            "--port-aggregate-redundancy-mode",
            "single-active",
            "--port-aggregate-df-algorithm",
            "preference",
            "--port-aggregate-df-preference",
            "40000",
            "--lacp-system-id",
            "00:aa:bb:cc:dd:ee",
            "--lacp-system-priority",
            "100",
            "--min-links",
            "2",
            "--max-links",
            "3",
            "--port-aggregate-bfd",
            "fast",
            "--port-aggregate-bfd-peer",
            "10.8.0.2",
            "--port-aggregate-untagged-domain",
            "bd9",
            "--enslave-interface-into-port-aggregate",
            "eth8",
            "--lacp-version",
            "1",
            "--lacp-port-algorithm",
            "c-vlan",
            "--lacp-conversation-map",
            "0-10:eth8,20-30:eth8",
            "--lacp-link-number",
            "7",
            "--lacp-mode",
            "passive",
            "--lacp-port-priority",
            "5",
            "--clear-port-aggregate-member",
            "eth9",
            "--lldp-transmit-interface",
            "eth1",
            "--lldp-receive-interface",
            "eth2",
            "--no-lldp-transmit-interface",
            "eth3",
            "--no-lldp-receive-interface",
            "eth4",
            "--lldp-tx-interval",
            "10",
            "--lldp-tx-hold",
            "3",
            "--lldp-system-description",
            "core",
            "--lldp-management-address",
            "10.1.1.1",
            "--no-lldp-management-address",
            "10.1.1.2",
            "--lldp-destination-interface",
            "eth1=nearest-bridge",
            "--syslog-server",
            "s1",
            "--syslog-address",
            "10.0.0.9",
            "--syslog-port",
            "6514",
            "--syslog-transport",
            "tls",
            "--syslog-routing-table",
            "rt9",
            "--syslog-level",
            "debug",
            "--syslog-facility",
            "local3",
            "--syslog-trust-anchor-file",
            &anchor,
            "--syslog-fingerprint",
            "aa:bb",
            "--syslog-server-name",
            "syslog.example",
            "--syslog-allow-tls12",
            "--no-syslog-server",
            "old",
            "--rest-api-address",
            "10.0.0.1",
            "--rest-api-port",
            "8443",
            "--gnmi-api-address",
            "10.0.0.3",
            "--ssh-server-address",
            "10.0.0.2",
            "--switching-profile",
            "sp1",
            "--switching-profile-member",
            "bd1:untagged",
            "--switching-profile-member",
            "bd2:30",
        ])
        .unwrap();
        for m in [
            "SetMtu { name: \"eth7-link\", mtu: 9000 }",
            "SetGnmiApi",
            "ClearMtu",
            "SetHostname(\"r9\")",
            "SetPassword { name: \"bob\"",
            "SetLacpRate",
            "SetEsi",
            "SetEsiAuto",
            "ClearEsiAuto",
            "SetRedundancyMode",
            "SetDfAlgorithm",
            "SetDfPreference",
            "SetLacpSystemId",
            "SetLacpSystemPriority",
            "SetMinLinks",
            "SetMaxLinks",
            "SetBfdPeer",
            "SetPortAggregate { name: \"eth8\"",
            "SetLacpMode",
            "SetLacpPortPriority",
            "SetLacpVersion",
            "SetLacpPortAlgorithm",
            "Add { name: \"bond0\", first: 20, last: 30, member: \"eth8\" }",
            "SetLacpLinkNumber { name: \"eth8\", link_number: 7 }",
            "ClearPortAggregate { name: \"eth9\" }",
            "SetLldpTransmit { name: \"eth1\", enabled: true }",
            "SetLldpReceive { name: \"eth2\", enabled: true }",
            "SetLldpTransmit { name: \"eth3\", enabled: false }",
            "SetLldpReceive { name: \"eth4\", enabled: false }",
            "SetTxInterval",
            "SetTxHold",
            "SetSystemDescription",
            "AddManagementAddress",
            "RemoveManagementAddress",
            "SetLldpDestination",
            "EnsureSyslog",
            "SetSyslogAddress",
            "SetSyslogPort { name: \"s1\", port: Some(6514) }",
            "SetSyslogTransport",
            "SetSyslogTlsTrustAnchor",
            "pem: Some(\"PEM\")",
            "SetSyslogTlsFingerprint",
            "SetSyslogTlsServerName",
            "SetSyslogTlsAllowTls12 { name: \"s1\", allow: true }",
            "SetSyslogRoutingTable",
            "SetSyslogLevel",
            "SetSyslogFacility",
            "RemoveSyslog { name: \"old\" }",
            "SetRestApi",
            "SetSshServer",
            "8443",
            "Dot1q(30)",
            "Untagged",
        ] {
            shows(&o, m);
        }
        for (flag, want) in [("udp", "Udp"), ("tcp", "Tcp")] {
            let o = ops(&["--syslog-server", "s", "--syslog-transport", flag]).unwrap();
            shows(&o, want);
        }
        for l in ["error", "warn", "info", "trace"] {
            ops(&["--syslog-server", "s", "--syslog-level", l]).unwrap();
        }
        let o = ops(&["--syslog-server", "s", "--no-syslog-allow-tls12"]).unwrap();
        shows(&o, "allow: false");
        let o = ops(&[
            "--port-aggregate",
            "b",
            "--delete-port-aggregate",
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--clear-rest-api",
            "--clear-gnmi-api",
            "--delete-subinterface",
            "--delete-switching-profile",
            "--delete-broadcast-domain-svi",
            "--clear-ssh-server",
        ])
        .unwrap();
        for m in [
            "Delete {",
            "ClearRestApi",
            "ClearGnmiApi",
            "ClearSshServer",
            "ClearSwitchingProfile",
        ] {
            shows(&o, m);
        }
        assert!(err(&[
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd"
        ])
        .contains("DOMAIN:TAG"));
        assert!(err(&[
            "--switching-profile",
            "sp",
            "--switching-profile-member",
            "bd:x"
        ])
        .contains("invalid vlan tag"));
    }

    #[test]
    fn bfd_paths_and_local_config_agree_on_a_full_flag_set() {
        let flags = [
            "--bfd-bgp",
            "--bfd-static",
            "--static-route",
            "198.51.100.0/24",
            "--static-gateway",
            "10.0.0.2",
            "--bfd-interval-ms",
            "300",
            "--bfd-echo-mode",
            "unaffiliated",
            "--bfd-echo-interval",
            "50",
            "--bfd-padded-pdu-size",
            "64",
            "--bfd-auth",
            "keyed-sha1:2:k",
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p",
            "--ospf-bfd",
            "--ospfv3-instance",
            "o3",
            "--ospfv3-router-id",
            "3.3.3.3",
            "--ospfv3-area",
            "0.0.0.0",
            "--ospfv3-profile",
            "p3",
            "--ospfv3-bfd",
            "--stp-mode",
            "rstp",
            "--stp-priority",
            "8192",
            "--stp-force-version",
            "stp",
            "--interface",
            "eth1",
            "--stp-profile-interface",
            "eth1",
            "--stp-profile-field",
            "bpdu-guard=true",
            "--stp-profile-field",
            "cost=",
            "--sbfd-static-route",
            "198.51.100.0/24",
            "--sbfd-reflector",
            "10.0.0.1",
        ];
        let args = parse(&flags);
        let edits = bfd_paths(&args);
        let has_path = |p: &[&str]| edits.iter().any(|(path, _)| path == p);
        assert!(has_path(&["spanning-tree", "priority"]));
        assert!(has_path(&["spanning-tree", "force-version"]));
        assert!(has_path(&[
            "stp-port-profile",
            STP_PROT_PROFILE,
            "bpdu-guard"
        ]));
        assert!(has_path(&["interface", "eth1", "stp-port-profile"]));
        assert!(has_path(&[
            "bgp-instance",
            "r1",
            "peer-group",
            "pg1",
            "bfd"
        ]));
        assert!(has_path(&[
            "ospf-instance",
            "o",
            "area",
            "0.0.0.0",
            "profile",
            "p",
            "bfd"
        ]));
        assert!(has_path(&[
            "ospfv3-instance",
            "o3",
            "area",
            "0.0.0.0",
            "profile",
            "p3",
            "bfd"
        ]));
        assert!(has_path(&["bfd-profile", "fast", "echo-interval"]));
        assert!(has_path(&["bfd-profile", "fast", "padded-pdu-size"]));
        assert!(has_path(&[
            "static-routing-instance",
            "sri1",
            "route",
            "198.51.100.0/24",
            "bfd"
        ]));

        let cfg = seeded(&flags);
        assert_eq!(cfg.spanning_tree.priority, 8192);
        assert!(cfg.spanning_tree.force_version.is_some());
        let prot = cfg
            .stp_port_profiles
            .iter()
            .find(|p| p.name == STP_PROT_PROFILE)
            .unwrap();
        assert!(prot.bpdu_guard);
        assert_eq!(
            cfg.interfaces
                .iter()
                .find(|i| i.name == "eth1")
                .unwrap()
                .stp_port_profile
                .as_deref(),
            Some(STP_PROT_PROFILE)
        );
        let fast = cfg.bfd_profiles.iter().find(|p| p.name == "fast").unwrap();
        assert_eq!(fast.min_tx_interval, 300);
        assert_eq!(fast.echo_interval, 50);
        assert_eq!(fast.padded_pdu_size, Some(64));
        assert!(fast.auth.is_some());
        assert_eq!(
            cfg.bgp_instances[0].peer_groups[0].bfd.as_deref(),
            Some("fast")
        );
        assert_eq!(
            cfg.ospf_instances[0].areas[0].profiles[0].bfd.as_deref(),
            Some("fast")
        );
        assert_eq!(
            cfg.ospfv3_instances[0].areas[0].profiles[0].bfd.as_deref(),
            Some("fast")
        );
    }

    #[test]
    fn bfd_off_switches_clear_the_references() {
        let on = [
            "--bfd-bgp",
            "--ospf-instance",
            "o",
            "--ospf-router-id",
            "1.1.1.1",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p",
            "--ospf-bfd",
            "--ospfv3-instance",
            "o3",
            "--ospfv3-router-id",
            "3.3.3.3",
            "--ospfv3-area",
            "0.0.0.0",
            "--ospfv3-profile",
            "p3",
            "--ospfv3-bfd",
        ];
        let mut cfg = seeded(&on);
        let off = parse(&[
            "--no-bfd-bgp",
            "--ospf-instance",
            "o",
            "--ospf-area",
            "0.0.0.0",
            "--ospf-profile",
            "p",
            "--no-ospf-bfd",
            "--ospfv3-instance",
            "o3",
            "--ospfv3-area",
            "0.0.0.0",
            "--ospfv3-profile",
            "p3",
            "--no-ospfv3-bfd",
            "--no-bfd-auth",
            "--no-sbfd-reflector",
        ]);
        apply_bfd(&off, &mut cfg);
        assert_eq!(cfg.bgp_instances[0].peer_groups[0].bfd, None);
        assert_eq!(cfg.ospf_instances[0].areas[0].profiles[0].bfd, None);
        assert_eq!(cfg.ospfv3_instances[0].areas[0].profiles[0].bfd, None);
        assert_eq!(cfg.sbfd_reflector.discriminators.len(), 0);
        let edits = bfd_paths(&off);
        assert!(edits
            .iter()
            .any(|(p, v)| p.last().map(String::as_str) == Some("auth") && v.is_none()));
        assert!(edits
            .iter()
            .any(|(p, v)| p == &["sbfd-reflector", "discriminator"] && v.as_deref() == Some("[]")));
    }

    #[test]
    fn ra_flags_become_ops_and_the_same_profile_by_path_and_locally() {
        let args = parse(&[
            "--ra-profile",
            "lan",
            "--ra-prefix",
            "2001:db8:1::/64",
            "--ra-rdnss",
            "2001:db8::53",
            "--ra-managed",
            "--ra-max-interval",
            "30",
        ]);
        let ops = build_ops(&args).unwrap();
        let d = dump(&ops);
        assert!(d.contains("RaProfile(Ensure"), "{d}");
        assert!(d.contains("SetRaProfile"), "{d}");
        let mut local = nos_proto::Config::default();
        apply_bfd(&args, &mut local);
        let p = &local.ra_profiles[0];
        assert!(p.managed && p.max_interval == 30 && p.prefixes.len() == 1 && p.rdnss.len() == 1);
        // The path edit carries the same profile.
        let mut tree = serde_json::to_value(nos_proto::Config::default()).unwrap();
        for (path, value) in ra_paths(&args) {
            let v: serde_json::Value = serde_json::from_str(&value.unwrap()).unwrap();
            nos_proto::config_path::set(&mut tree, &path, v).unwrap();
        }
        let via_path: nos_proto::Config = serde_json::from_value(tree).unwrap();
        assert_eq!(via_path.ra_profiles, local.ra_profiles);
        let phys =
            dump(&build_ops(&parse(&["--ra-profile", "lan", "--ra-interface", "eth1"])).unwrap());
        assert!(phys.contains("Interface(SetRaProfile"), "{phys}");
        let clear =
            dump(&build_ops(&parse(&["--clear-ra-profile", "--ra-interface", "eth1"])).unwrap());
        assert!(clear.contains("Interface(ClearRaProfile"), "{clear}");
        assert!(build_ops(&parse(&["--clear-ra-profile"]))
            .map(|o| dump(&o).contains("ClearRaProfile"))
            .unwrap());
    }

    #[test]
    fn stp_profile_fields_set_and_clear_typed_values() {
        let mut p = nos_proto::schema::StpPortProfile::default();
        set_profile_field(&mut p, "bpdu-guard=true");
        assert!(p.bpdu_guard);
        set_profile_field(&mut p, "cost=1000");
        assert_eq!(p.cost, Some(1000));
        set_profile_field(&mut p, "cost=");
        assert_eq!(p.cost, None);
    }

    #[test]
    fn mst_flags_with_malformed_values_are_skipped() {
        let args = parse(&[
            "--stp-region",
            "no-colon",
            "--stp-mst-instance",
            "nocolon",
            "--stp-member-cost",
            "only:two",
        ]);
        assert!(mst_paths(&args)
            .iter()
            .all(|(p, _)| p[0] != "region" && p.get(1).map(String::as_str) != Some("region")));
        let mut cfg = nos_proto::Config::default();
        cfg.stp_port_profiles
            .push(nos_proto::schema::StpPortProfile {
                name: STP_PROT_PROFILE.into(),
                ..Default::default()
            });
        let bad = parse(&[
            "--stp-mst-instance",
            "x:y",
            "--stp-profile-interface",
            "eth1",
            "--stp-profile-mst-cost",
            "x:y",
            "--stp-profile-mst-cost",
            "1:5",
        ]);
        apply_bfd(&bad, &mut cfg);
        assert_eq!(cfg.spanning_tree.mst_instances.len(), 0);
        assert_eq!(cfg.stp_port_profiles[0].mst_instances.len(), 1);
        // The same id again updates in place rather than appending.
        let again = parse(&[
            "--stp-profile-interface",
            "eth1",
            "--stp-profile-mst-cost",
            "1:9",
        ]);
        apply_bfd(&again, &mut cfg);
        assert_eq!(cfg.stp_port_profiles[0].mst_instances.len(), 1);
        assert_eq!(cfg.stp_port_profiles[0].mst_instances[0].cost, Some(9));
        apply_bfd(&parse(&["--stp-mst-instance", "1:4096"]), &mut cfg);
        apply_bfd(&parse(&["--stp-mst-instance", "1:8192"]), &mut cfg);
        assert_eq!(cfg.spanning_tree.mst_instances.len(), 1);
        assert_eq!(cfg.spanning_tree.mst_instances[0].priority, 8192);
        assert_eq!(
            format!("{:?}", stp_mode(&parse(&["--stp-mode", "mstp"]))),
            "Mstp"
        );
    }

    #[test]
    fn port_aggregate_vlan_address_adds_per_tag_subinterfaces() {
        let o = ops(&[
            "--port-aggregate",
            "bond0",
            "--port-aggregate-vlan-address",
            "10=10.10.0.1/24",
            "--port-aggregate-vlan-address",
            "20=10.20.0.1/24",
        ])
        .unwrap();
        let tags: Vec<u16> =
            o.iter()
                .filter_map(|op| match op {
                    ConfigOp::PortAggregateSubinterface(
                        PortAggregateSubinterfaceOp::AddAddress { tag, .. },
                    ) => Some(*tag),
                    _ => None,
                })
                .collect();
        assert_eq!(tags, [10, 20]);
        assert!(
            err(&["--port-aggregate-vlan-address", "10=10.10.0.1/24"]).contains("--port-aggregate")
        );
        assert!(err(&[
            "--port-aggregate",
            "b",
            "--port-aggregate-vlan-address",
            "x"
        ])
        .contains("TAG"));
    }

    #[test]
    fn dhcp_client_flags_become_ops() {
        let args = parse(&[
            "--dhcp-client-profile",
            "p",
            "--dhcp-client-ipv4",
            "--dhcp-client-distance",
            "9",
            "--dhcp-client-interface",
            "eth1.100",
            "--clear-dhcp-client",
            "eth2",
            "--distance-dhcp",
            "200",
        ]);
        let mut cfg = nos_proto::Config::default();
        let sub = |tag| nos_proto::Subinterface {
            tag,
            dhcp_client: Some("old".into()),
            ..Default::default()
        };
        for (name, tag) in [("eth1", 100), ("eth2", 0)] {
            cfg.interfaces.push(nos_proto::Interface {
                name: name.into(),
                subinterfaces: vec![sub(tag)],
                ..Default::default()
            });
        }
        let ops = build_ops(&args).unwrap();
        for op in ops.iter().filter(|o| o.kind().contains("DhcpClient")) {
            op.apply(&mut cfg).unwrap();
            op.apply(&mut cfg).unwrap();
        }
        assert_eq!(cfg.dhcp_client_profiles.len(), 1);
        let p = &cfg.dhcp_client_profiles[0];
        assert!(p.ipv4 && !p.ipv6 && p.distance == Some(9));
        let at = |i: usize| cfg.interfaces[i].subinterfaces[0].dhcp_client.as_deref();
        assert_eq!((at(0), at(1)), (Some("p"), None));
        let gone = ConfigOp::SetDhcpClient {
            interface: "eth9".into(),
            tag: 0,
            profile: None,
        };
        assert!(gone.apply(&mut cfg).is_err());
        assert!(build_ops(&parse(&["--clear-dhcp-client", "eth1.x"])).is_err());
    }

    #[test]
    fn system_service_flags_become_ops() {
        let args = parse(&[
            "--dhcp-relay-profile",
            "p",
            "--dhcp-relay-server",
            "192.0.2.9",
            "--dhcp-relay-interface",
            "eth1",
            "--dhcp-relay-source-interface",
            "lo0",
            "--dhcp-relay-option82",
            "--dhcp-relay-link-selection",
            "--dhcp-relay-server-id-override",
            "--clear-dhcp-relay",
            "eth2",
            "--dns-server",
            "192.0.2.53@rt1",
            "--dns-server",
            "192.0.2.54",
            "--dns-search",
            "lab.example",
            "--ztp-disable",
            "--ztp-interface",
            "eth1",
            "--ntp-server",
            "s1=192.0.2.1",
            "--ntp-nts",
        ]);
        let ops = build_ops(&args).unwrap();
        let kinds: Vec<&str> = ops.iter().map(ConfigOp::kind).collect();
        for want in [
            "EnsureDhcpRelay",
            "ClearDhcpRelay",
            "EnsureDnsServer",
            "EnsureDnsSearch",
            "SetZtp",
            "EnsureNtpServer",
        ] {
            assert!(kinds.contains(&want), "{want} missing in {kinds:?}");
        }
        assert_eq!(kinds.iter().filter(|k| **k == "EnsureDnsServer").count(), 2);
        for bad in [
            ["--dns-server", "not-an-address"],
            ["--ntp-server", "no-equals-sign"],
        ] {
            assert!(build_ops(&parse(&bad)).is_err(), "{bad:?}");
        }
    }
}
