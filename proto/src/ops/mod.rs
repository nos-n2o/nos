/// Edits to the admin keystore (`AdminOp`).
pub mod admin;
/// Edits to AS-path lists (`AsPathListOp`).
pub mod as_path_list;
/// Edits to BFD profiles (`BfdProfileOp`).
pub mod bfd_profile;
/// Edits to BGP instances (`BgpInstanceOp`).
pub mod bgp_instance;
/// Edits to BGP peers (`BgpPeerOp`).
pub mod bgp_peer;
/// Edits to BGP peer groups (`BgpPeerGroupOp`).
pub mod bgp_peer_group;
/// Edits to broadcast domains (`BroadcastDomainOp`).
pub mod broadcast_domain;
/// Edits to community aliases (`CommunityAliasOp`).
pub mod community_alias;
/// Edits to community groups (`CommunityGroupOp`).
pub mod community_group;
/// Edits to interfaces (`InterfaceOp`).
pub mod interface;
/// Edits to IS-IS instances (`IsisInstanceOp`).
pub mod isis_instance;
/// Edits to IS-IS profiles (`IsisProfileOp`).
pub mod isis_profile;
/// Edits to global LLDP settings (`LldpOp`).
pub mod lldp;
/// Edits to LLDP-MED profiles (`LldpMedProfileOp`).
pub mod lldp_med_profile;
/// Edits to syslog servers (`LoggingOp`).
pub mod logging;
/// Edits to OSPF areas (`OspfAreaOp`).
pub mod ospf_area;
/// Edits to OSPF instances (`OspfInstanceOp`).
pub mod ospf_instance;
/// Edits to OSPF profiles (`OspfProfileOp`).
pub mod ospf_profile;
/// Edits to `OSPFv3` areas (`Ospfv3AreaOp`).
pub mod ospfv3_area;
/// Edits to `OSPFv3` instances (`Ospfv3InstanceOp`).
pub mod ospfv3_instance;
/// Edits to `OSPFv3` profiles (`Ospfv3ProfileOp`).
pub mod ospfv3_profile;
/// Edits to policy definitions (`PolicyDefinitionOp`).
pub mod policy_definition;
/// Edits to port aggregates (`PortAggregateOp`).
pub mod port_aggregate;
/// Edits to a port aggregate's LACP conversation map (`PortAggregateConversationOp`).
pub mod port_aggregate_conversation;
/// Edits to port-aggregate subinterfaces (`PortAggregateSubinterfaceOp`).
pub mod port_aggregate_subinterface;
/// Edits to prefix lists (`PrefixListOp`).
pub mod prefix_list;
/// Edits to RA profiles (`RaProfileOp`).
pub mod ra_profile;
/// Edits to routing tables (`RoutingTableOp`).
pub mod routing_table;
/// Edits to static routes (`StaticRouteOp`).
pub mod static_route;
/// Edits to static routing instances (`StaticRoutingInstanceOp`).
pub mod static_routing_instance;
/// Edits to STP port profiles (`StpPortProfileOp`).
pub mod stp_port_profile;
/// Edits to subinterfaces (`SubinterfaceOp`).
pub mod subinterface;
/// Edits to switching profiles (`SwitchingProfileOp`).
pub mod switching_profile;
/// Edits to local users (`UserOp`).
pub mod user;

pub use admin::AdminOp;
pub use as_path_list::AsPathListOp;
pub use bfd_profile::BfdProfileOp;
pub use bgp_instance::BgpInstanceOp;
pub use bgp_peer::BgpPeerOp;
pub use bgp_peer_group::BgpPeerGroupOp;
pub use broadcast_domain::BroadcastDomainOp;
pub use community_alias::CommunityAliasOp;
pub use community_group::CommunityGroupOp;
pub use interface::InterfaceOp;
pub use isis_instance::IsisInstanceOp;
pub use isis_profile::IsisProfileOp;
pub use lldp::LldpOp;
pub use lldp_med_profile::LldpMedProfileOp;
pub use logging::LoggingOp;
pub use ospf_area::OspfAreaOp;
pub use ospf_instance::OspfInstanceOp;
pub use ospf_profile::OspfProfileOp;
pub use ospfv3_area::Ospfv3AreaOp;
pub use ospfv3_instance::Ospfv3InstanceOp;
pub use ospfv3_profile::Ospfv3ProfileOp;
pub use policy_definition::PolicyDefinitionOp;
pub use port_aggregate::PortAggregateOp;
pub use port_aggregate_conversation::PortAggregateConversationOp;
pub use port_aggregate_subinterface::PortAggregateSubinterfaceOp;
pub use prefix_list::PrefixListOp;
pub use ra_profile::RaProfileOp;
pub use routing_table::RoutingTableOp;
pub use static_route::StaticRouteOp;
pub use static_routing_instance::StaticRoutingInstanceOp;
pub use stp_port_profile::StpPortProfileOp;
pub use subinterface::SubinterfaceOp;
pub use switching_profile::SwitchingProfileOp;
pub use user::UserOp;

use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::schema::{Config, PrefixListEntry};

/// A single edit applied to a transaction's in-progress config tree.
///
/// One variant per config section, plus one variant per top-level scalar
/// field. Adding a new named/keyed section follows the convention in
/// `proto/CLAUDE.md`'s "Adding a new config section": add a sibling
/// `<Section>Op` enum in `ops/<section>.rs`, then a new `ConfigOp` variant
/// wrapping it. A scalar field with a single possible edit (like
/// `hostname`) skips that — it gets one `ConfigOp` variant directly here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigOp {
    /// Delegates to a `BgpInstanceOp` edit.
    BgpInstance(BgpInstanceOp),
    /// Sets the router hostname.
    SetHostname(String),
    /// Delegates to a `BgpPeerGroupOp` edit.
    BgpPeerGroup(BgpPeerGroupOp),
    /// Delegates to a `BgpPeerOp` edit.
    BgpPeer(BgpPeerOp),
    /// Delegates to a `RoutingTableOp` edit.
    RoutingTable(RoutingTableOp),
    /// Delegates to a `StaticRoutingInstanceOp` edit.
    StaticRoutingInstance(StaticRoutingInstanceOp),
    /// Delegates to a `StaticRouteOp` edit.
    StaticRoute(StaticRouteOp),
    /// Delegates to a `InterfaceOp` edit.
    Interface(InterfaceOp),
    /// Delegates to a `PolicyDefinitionOp` edit.
    PolicyDefinition(PolicyDefinitionOp),
    /// Delegates to a `CommunityAliasOp` edit.
    CommunityAlias(CommunityAliasOp),
    /// Delegates to a `CommunityGroupOp` edit.
    CommunityGroup(CommunityGroupOp),
    /// Delegates to a `AsPathListOp` edit.
    AsPathList(AsPathListOp),
    /// Delegates to a `PrefixListOp` edit.
    PrefixList(PrefixListOp),
    /// Delegates to a `BroadcastDomainOp` edit.
    BroadcastDomain(BroadcastDomainOp),
    /// Delegates to a `SwitchingProfileOp` edit.
    SwitchingProfile(SwitchingProfileOp),
    /// Delegates to a `SubinterfaceOp` edit.
    Subinterface(SubinterfaceOp),
    /// Delegates to an `IsisInstanceOp` edit.
    IsisInstance(IsisInstanceOp),
    /// Delegates to an `IsisProfileOp` edit.
    IsisProfile(IsisProfileOp),
    /// Delegates to a `OspfInstanceOp` edit.
    OspfInstance(OspfInstanceOp),
    /// Delegates to a `OspfAreaOp` edit.
    OspfArea(OspfAreaOp),
    /// Delegates to a `OspfProfileOp` edit.
    OspfProfile(OspfProfileOp),
    /// Delegates to a `Ospfv3InstanceOp` edit.
    Ospfv3Instance(Ospfv3InstanceOp),
    /// Delegates to a `Ospfv3AreaOp` edit.
    Ospfv3Area(Ospfv3AreaOp),
    /// Delegates to a `Ospfv3ProfileOp` edit.
    Ospfv3Profile(Ospfv3ProfileOp),
    /// Delegates to a `PortAggregateOp` edit.
    PortAggregate(PortAggregateOp),
    /// Delegates to a `PortAggregateSubinterfaceOp` edit.
    PortAggregateSubinterface(PortAggregateSubinterfaceOp),
    /// Delegates to a `LldpOp` edit.
    Lldp(LldpOp),
    /// Delegates to a `UserOp` edit.
    User(UserOp),
    /// Delegates to a `LoggingOp` edit.
    Logging(LoggingOp),
    /// Delegates to a `BfdProfileOp` edit.
    BfdProfile(BfdProfileOp),
    /// Delegates to a `StpPortProfileOp` edit.
    StpPortProfile(StpPortProfileOp),
    /// Delegates to a `AdminOp` edit.
    Admin(AdminOp),
    /// Delegates to a `PortAggregateConversationOp` edit.
    PortAggregateConversation(PortAggregateConversationOp),
    /// Delegates to a `LldpMedProfileOp` edit.
    LldpMedProfile(LldpMedProfileOp),
    /// Delegates to a `RaProfileOp` edit.
    RaProfile(RaProfileOp),
    /// Creates the NTP server `name` if missing and sets its address and NTS flag (#1769).
    EnsureNtpServer {
        /// Server name.
        name: String,
        /// IP literal or DNS name.
        address: crate::schema::Host,
        /// Use NTS.
        nts: bool,
    },
    /// Creates or updates the DHCP relay profile `profile` and attaches it to `interface` (#1743).
    EnsureDhcpRelay {
        /// Profile name.
        profile: String,
        /// Server addresses to add (v4 and v6).
        servers: Vec<std::net::IpAddr>,
        /// Interface to attach the profile to.
        interface: Option<String>,
        /// `source-interface` of the profile.
        source_interface: Option<String>,
        /// Option 82 on.
        option_82: bool,
        /// Link selection on.
        link_selection: bool,
        /// Server identifier override on.
        server_id_override: bool,
    },
    /// Detaches the DHCP relay profile from `interface` (#1743).
    ClearDhcpRelay {
        /// Interface to detach.
        interface: String,
    },
    /// Creates the DNS server `address` if missing and sets its routing table (#1773).
    EnsureDnsServer {
        /// Server address (the key).
        address: std::net::IpAddr,
        /// Table the queries go through.
        routing_table: Option<String>,
    },
    /// Adds the DNS search domain `domain` if missing (#1773).
    EnsureDnsSearch {
        /// Domain suffix.
        domain: String,
    },
    /// Sets `ztp disable` and `ztp interfaces` (#1841).
    SetZtp {
        /// `ztp disable`.
        disable: bool,
        /// `ztp interfaces`; empty means every physical link.
        interfaces: Vec<String>,
    },
    /// Creates or replaces a DHCP client profile (#2068). Appended.
    SetDhcpClientProfile(crate::schema::DhcpClientProfile),
    /// Attaches a DHCP client profile to a subinterface, or with `None`
    /// detaches it (#2068). Appended.
    SetDhcpClient {
        /// The interface or port aggregate.
        interface: String,
        /// The subinterface.
        tag: u16,
        /// The profile.
        profile: Option<String>,
    },
}

impl ConfigOp {
    /// The variant's name, for logs: unlike `{:?}` it never carries the
    /// payload, so a secret in an op cannot reach `nos-logd` through it.
    pub fn kind(&self) -> &'static str {
        match self {
            ConfigOp::BgpInstance(..) => "BgpInstance",
            ConfigOp::SetHostname(..) => "SetHostname",
            ConfigOp::BgpPeerGroup(..) => "BgpPeerGroup",
            ConfigOp::BgpPeer(..) => "BgpPeer",
            ConfigOp::RoutingTable(..) => "RoutingTable",
            ConfigOp::StaticRoutingInstance(..) => "StaticRoutingInstance",
            ConfigOp::StaticRoute(..) => "StaticRoute",
            ConfigOp::Interface(..) => "Interface",
            ConfigOp::PolicyDefinition(..) => "PolicyDefinition",
            ConfigOp::CommunityAlias(..) => "CommunityAlias",
            ConfigOp::CommunityGroup(..) => "CommunityGroup",
            ConfigOp::AsPathList(..) => "AsPathList",
            ConfigOp::PrefixList(..) => "PrefixList",
            ConfigOp::BroadcastDomain(..) => "BroadcastDomain",
            ConfigOp::SwitchingProfile(..) => "SwitchingProfile",
            ConfigOp::Subinterface(..) => "Subinterface",
            ConfigOp::IsisInstance(..) => "IsisInstance",
            ConfigOp::IsisProfile(..) => "IsisProfile",
            ConfigOp::OspfInstance(..) => "OspfInstance",
            ConfigOp::OspfArea(..) => "OspfArea",
            ConfigOp::OspfProfile(..) => "OspfProfile",
            ConfigOp::Ospfv3Instance(..) => "Ospfv3Instance",
            ConfigOp::Ospfv3Area(..) => "Ospfv3Area",
            ConfigOp::Ospfv3Profile(..) => "Ospfv3Profile",
            ConfigOp::PortAggregate(..) => "PortAggregate",
            ConfigOp::PortAggregateSubinterface(..) => "PortAggregateSubinterface",
            ConfigOp::Lldp(..) => "Lldp",
            ConfigOp::User(..) => "User",
            ConfigOp::Logging(..) => "Logging",
            ConfigOp::BfdProfile(..) => "BfdProfile",
            ConfigOp::StpPortProfile(..) => "StpPortProfile",
            ConfigOp::Admin(..) => "Admin",
            ConfigOp::PortAggregateConversation(..) => "PortAggregateConversation",
            ConfigOp::LldpMedProfile(..) => "LldpMedProfile",
            ConfigOp::RaProfile(..) => "RaProfile",
            ConfigOp::EnsureNtpServer { .. } => "EnsureNtpServer",
            ConfigOp::EnsureDhcpRelay { .. } => "EnsureDhcpRelay",
            ConfigOp::ClearDhcpRelay { .. } => "ClearDhcpRelay",
            ConfigOp::EnsureDnsServer { .. } => "EnsureDnsServer",
            ConfigOp::EnsureDnsSearch { .. } => "EnsureDnsSearch",
            ConfigOp::SetZtp { .. } => "SetZtp",
            ConfigOp::SetDhcpClientProfile(..) => "SetDhcpClientProfile",
            ConfigOp::SetDhcpClient { .. } => "SetDhcpClient",
        }
    }

    /// Applies the op to `config` in place. Never runs `garde` validation —
    /// validation happens only at commit time. Only reports structural
    /// errors (e.g. setting a field on a name that doesn't exist).
    pub fn apply(&self, config: &mut Config) -> Result<(), OpError> {
        match self {
            ConfigOp::BgpInstance(op) => op.apply(config),
            ConfigOp::SetHostname(hostname) => {
                config.hostname.clone_from(hostname);
                Ok(())
            }
            ConfigOp::BgpPeerGroup(op) => op.apply(config),
            ConfigOp::BgpPeer(op) => op.apply(config),
            ConfigOp::RoutingTable(op) => op.apply(config),
            ConfigOp::StaticRoutingInstance(op) => op.apply(config),
            ConfigOp::StaticRoute(op) => op.apply(config),
            ConfigOp::Interface(op) => op.apply(config),
            ConfigOp::PolicyDefinition(op) => op.apply(config),
            ConfigOp::CommunityAlias(op) => op.apply(config),
            ConfigOp::CommunityGroup(op) => op.apply(config),
            ConfigOp::AsPathList(op) => op.apply(config),
            ConfigOp::PrefixList(op) => op.apply(config),
            ConfigOp::BroadcastDomain(op) => op.apply(config),
            ConfigOp::SwitchingProfile(op) => op.apply(config),
            ConfigOp::Subinterface(op) => op.apply(config),
            ConfigOp::IsisInstance(op) => op.apply(config),
            ConfigOp::IsisProfile(op) => op.apply(config),
            ConfigOp::OspfInstance(op) => op.apply(config),
            ConfigOp::OspfArea(op) => op.apply(config),
            ConfigOp::OspfProfile(op) => op.apply(config),
            ConfigOp::Ospfv3Instance(op) => op.apply(config),
            ConfigOp::Ospfv3Area(op) => op.apply(config),
            ConfigOp::Ospfv3Profile(op) => op.apply(config),
            ConfigOp::PortAggregate(op) => op.apply(config),
            ConfigOp::PortAggregateSubinterface(op) => op.apply(config),
            ConfigOp::Lldp(op) => op.apply(config),
            ConfigOp::User(op) => op.apply(config),
            ConfigOp::Logging(op) => op.apply(config),
            ConfigOp::BfdProfile(op) => op.apply(config),
            ConfigOp::StpPortProfile(op) => op.apply(config),
            ConfigOp::Admin(op) => op.apply(config),
            ConfigOp::PortAggregateConversation(op) => op.apply(config),
            ConfigOp::LldpMedProfile(op) => op.apply(config),
            ConfigOp::RaProfile(op) => op.apply(config),
            ConfigOp::EnsureDhcpRelay {
                profile,
                servers,
                interface,
                source_interface,
                option_82,
                link_selection,
                server_id_override,
            } => {
                let list = &mut config.dhcp_relay_profiles;
                let found = list.iter().position(|p| &p.name == profile);
                let i = found.unwrap_or_else(|| {
                    list.push(crate::schema::DhcpRelayProfile {
                        name: profile.clone(),
                        ..Default::default()
                    });
                    list.len() - 1
                });
                let p = &mut list[i];
                for a in servers {
                    if !p.servers.iter().any(|s| s.address == *a) {
                        p.servers.push(crate::schema::DhcpRelayServer {
                            address: *a,
                            routing_table: None,
                        });
                    }
                }
                p.source_interface.clone_from(source_interface);
                p.option_82.enable = *option_82;
                p.link_selection = *link_selection;
                p.server_id_override = *server_id_override;
                if let Some(name) = interface {
                    config
                        .interfaces
                        .iter_mut()
                        .find(|i| &i.name == name)
                        .ok_or_else(|| OpError::InterfaceNotFound(name.clone()))?
                        .dhcp_relay = Some(profile.clone());
                }
                Ok(())
            }
            ConfigOp::ClearDhcpRelay { interface } => {
                config
                    .interfaces
                    .iter_mut()
                    .find(|i| &i.name == interface)
                    .ok_or_else(|| OpError::InterfaceNotFound(interface.clone()))?
                    .dhcp_relay = None;
                Ok(())
            }
            ConfigOp::EnsureDnsServer {
                address,
                routing_table,
            } => {
                let list = &mut config.dns.servers;
                match list.iter_mut().find(|s| &s.address == address) {
                    Some(s) => s.routing_table.clone_from(routing_table),
                    None => list.push(crate::schema::DnsServer {
                        address: *address,
                        routing_table: routing_table.clone(),
                    }),
                }
                Ok(())
            }
            ConfigOp::EnsureDnsSearch { domain } => {
                if !config.dns.search.contains(domain) {
                    config.dns.search.push(domain.clone());
                }
                Ok(())
            }
            ConfigOp::SetZtp {
                disable,
                interfaces,
            } => {
                config.ztp.disable = *disable;
                config.ztp.interfaces.clone_from(interfaces);
                Ok(())
            }
            ConfigOp::EnsureNtpServer { name, address, nts } => {
                let list = &mut config.ntp.servers;
                match list.iter_mut().find(|s| &s.name == name) {
                    Some(s) => {
                        s.address = address.clone();
                        s.nts = *nts;
                    }
                    None => list.push(crate::schema::NtpServer {
                        name: name.clone(),
                        address: address.clone(),
                        nts: *nts,
                        ..Default::default()
                    }),
                }
                Ok(())
            }
            ConfigOp::SetDhcpClientProfile(profile) => {
                set_dhcp_client_profile(config, profile);
                Ok(())
            }
            ConfigOp::SetDhcpClient {
                interface,
                tag,
                profile,
            } => set_dhcp_client(config, interface, *tag, profile.as_deref()),
        }
    }
}

fn set_dhcp_client_profile(config: &mut Config, profile: &crate::schema::DhcpClientProfile) {
    let list = &mut config.dhcp_client_profiles;
    match list.iter_mut().find(|p| p.name == profile.name) {
        Some(p) => p.clone_from(profile),
        None => list.push(profile.clone()),
    }
}

/// On a subinterface of the interface or port aggregate `interface`.
fn set_dhcp_client(
    config: &mut Config,
    interface: &str,
    tag: u16,
    profile: Option<&str>,
) -> Result<(), OpError> {
    let of_link = config
        .interfaces
        .iter_mut()
        .filter(|i| i.name == interface)
        .map(|i| &mut i.subinterfaces);
    let of_bond = config
        .port_aggregates
        .iter_mut()
        .filter(|a| a.name == interface)
        .map(|a| &mut a.subinterfaces);
    of_link
        .chain(of_bond)
        .flatten()
        .find(|s| s.tag == tag)
        .ok_or_else(|| OpError::SubinterfaceNotFound {
            interface: interface.to_string(),
            tag,
        })?
        .dhcp_client = profile.map(Into::into);
    Ok(())
}

/// Why applying a `ConfigOp` failed; each variant names the object that was not found and the key looked up.
#[derive(Debug, Error)]
pub enum OpError {
    /// No BGP instance matches the given name.
    #[error("bgp instance '{0}' not found")]
    BgpInstanceNotFound(String),
    /// No BGP peer group matches the key (`instance`, `name`).
    #[error("peer-group '{name}' not found in bgp instance '{instance}'")]
    BgpPeerGroupNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
    },
    /// No BGP TCP-AO key matches the key (`instance`, `name`, `send_id`).
    #[error("ao key with send-id '{send_id}' not found in peer-group '{name}' of bgp instance '{instance}'")]
    BgpAoKeyNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// TCP-AO `SendID` that was looked up.
        send_id: u8,
    },
    /// No BGP peer matches the key (`instance`, `remote_address`).
    #[error("peer '{remote_address}' not found in bgp instance '{instance}'")]
    BgpPeerNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Peer address that was looked up.
        remote_address: IpAddr,
    },
    /// No routing table matches the given name.
    #[error("routing table '{0}' not found")]
    RoutingTableNotFound(String),
    /// No static routing instance matches the given name.
    #[error("static routing instance '{0}' not found")]
    StaticRoutingInstanceNotFound(String),
    /// No static route matches the key (`instance`, `subnet`).
    #[error("route to '{subnet}' not found in static routing instance '{instance}'")]
    StaticRouteNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Route destination that was looked up.
        subnet: IpNet,
    },
    /// No interface matches the given name.
    #[error("interface '{0}' not found")]
    InterfaceNotFound(String),
    /// No interface address matches the key (`name`, `address`).
    #[error("address '{address}' not found on interface '{name}'")]
    InterfaceAddressNotFound {
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Address that was looked up.
        address: IpNet,
    },
    /// No policy definition matches the given name.
    #[error("policy definition '{0}' not found")]
    PolicyDefinitionNotFound(String),
    /// No syslog server matches the given name.
    #[error("syslog server '{0}' not found")]
    SyslogServerNotFound(String),
    /// No admin key matches the given label.
    #[error("admin key '{0}' not found")]
    AdminKeyNotFound(String),
    /// No user matches the given name.
    #[error("user '{0}' not found")]
    UserNotFound(String),
    /// No BFD profile matches the given name.
    #[error("bfd profile '{0}' not found")]
    BfdProfileNotFound(String),
    /// No STP port profile matches the given name.
    #[error("stp port profile '{0}' not found")]
    StpPortProfileNotFound(String),
    /// No LLDP-MED profile matches the given name.
    #[error("lldp-med profile '{0}' not found")]
    LldpMedProfileNotFound(String),
    /// No RA profile matches the given name.
    #[error("ra profile '{0}' not found")]
    RaProfileNotFound(String),
    /// No LACP conversation range starts at `first` in the port aggregate.
    #[error("lacp conversation range starting at {first} not found in port aggregate '{name}'")]
    LacpConversationNotFound {
        /// Name of the port aggregate.
        name: String,
        /// First conversation id that was looked up.
        first: u16,
    },
    /// No community alias matches the given name.
    #[error("community alias '{0}' not found")]
    CommunityAliasNotFound(String),
    /// No community group matches the given name.
    #[error("community group '{0}' not found")]
    CommunityGroupNotFound(String),
    /// No community group member matches the key (`name`, `member`).
    #[error("member '{member}' not found in community group '{name}'")]
    CommunityGroupMemberNotFound {
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Member that was looked up.
        member: String,
    },
    /// No AS path list matches the given name.
    #[error("as-path list '{0}' not found")]
    AsPathListNotFound(String),
    /// No AS path list pattern matches the key (`name`, `pattern`).
    #[error("pattern '{pattern}' not found in as-path list '{name}'")]
    AsPathListPatternNotFound {
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// AS-path pattern that was looked up.
        pattern: String,
    },
    /// No prefix list matches the given name.
    #[error("prefix list '{0}' not found")]
    PrefixListNotFound(String),
    /// No prefix list entry matches the key (`name`, `entry`).
    #[error("entry '{entry:?}' not found in prefix list '{name}'")]
    PrefixListEntryNotFound {
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Prefix-list entry that was looked up.
        entry: PrefixListEntry,
    },
    /// `RemoveOspfv3Profile` named a profile the attach point does not list.
    #[error("ospfv3 profile '{0}' is not attached")]
    Ospfv3ProfileNotAttached(String),
    /// `RemoveOspfv3Instance` named an instance the table does not claim.
    #[error("ospfv3 instance '{0}' is not claimed by the table")]
    Ospfv3InstanceNotClaimed(String),
    /// No broadcast domain matches the given name.
    #[error("broadcast domain '{0}' not found")]
    BroadcastDomainNotFound(String),
    /// No broadcast domain address matches the key (`name`, `address`).
    #[error("address '{address}' not found on broadcast domain '{name}'")]
    BroadcastDomainAddressNotFound {
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Address that was looked up.
        address: IpNet,
    },
    /// No broadcast domain route target matches the key (`name`, `route_target`).
    #[error("route target '{route_target}' not found on broadcast domain '{name}'")]
    BroadcastDomainRouteTargetNotFound {
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Route target that was looked up.
        route_target: String,
    },
    /// No switching profile matches the given name.
    #[error("switching profile '{0}' not found")]
    SwitchingProfileNotFound(String),
    /// No switching profile member matches the key (`name`, `broadcast_domain`).
    #[error("broadcast domain '{broadcast_domain}' not found in switching profile '{name}'")]
    SwitchingProfileMemberNotFound {
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Broadcast-domain member that was looked up.
        broadcast_domain: String,
    },
    /// No inner VLAN of that id on the switching profile member.
    #[error("inner vlan {vlan} not found on '{broadcast_domain}' in switching profile '{name}'")]
    InnerVlanNotFound {
        /// Switching profile that was looked up.
        name: String,
        /// Broadcast-domain member that was looked up.
        broadcast_domain: String,
        /// Inner VLAN id that was looked up.
        vlan: u16,
    },
    /// No subinterface matches the key (`interface`, `tag`).
    #[error("subinterface with tag '{tag}' not found on interface '{interface}'")]
    SubinterfaceNotFound {
        /// Parent interface name that was looked up.
        interface: String,
        /// 802.1Q tag that was looked up.
        tag: u16,
    },
    /// No subinterface address matches the key (`interface`, `tag`, `address`).
    #[error("address '{address}' not found on subinterface '{interface}.{tag}'")]
    SubinterfaceAddressNotFound {
        /// Parent interface name that was looked up.
        interface: String,
        /// 802.1Q tag that was looked up.
        tag: u16,
        /// Address that was looked up.
        address: IpNet,
    },
    /// No IS-IS instance matches the given name.
    #[error("isis instance '{0}' not found")]
    IsisInstanceNotFound(String),
    /// No IS-IS profile matches the given name.
    #[error("isis profile '{0}' not found")]
    IsisProfileNotFound(String),
    /// No OSPF instance matches the given name.
    #[error("ospf instance '{0}' not found")]
    OspfInstanceNotFound(String),
    /// No OSPF area matches the key (`instance`, `area_id`).
    #[error("ospf area '{area_id}' not found in ospf instance '{instance}'")]
    OspfAreaNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
    },
    /// No OSPF profile matches the key (`instance`, `area_id`, `name`).
    #[error("ospf profile '{name}' not found in area '{area_id}' of ospf instance '{instance}'")]
    OspfProfileNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
    },
    /// No OSPF crypto key matches the key (`instance`, `area_id`, `name`, `key_id`).
    #[error("crypto key with key-id '{key_id}' not found in ospf profile '{name}' (area '{area_id}' of ospf instance '{instance}')")]
    OspfCryptoKeyNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Key ID that was looked up.
        key_id: u16,
    },
    /// No `OSPFv3` instance matches the given name.
    #[error("ospfv3 instance '{0}' not found")]
    Ospfv3InstanceNotFound(String),
    /// No `OSPFv3` area matches the key (`instance`, `area_id`).
    #[error("ospfv3 area '{area_id}' not found in ospfv3 instance '{instance}'")]
    Ospfv3AreaNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
    },
    #[error(
        "ospfv3 profile '{name}' not found in area '{area_id}' of ospfv3 instance '{instance}'"
    )]
    /// No `OSPFv3` profile matches the key (`instance`, `area_id`, `name`).
    Ospfv3ProfileNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
    },
    /// No `OSPFv3` crypto key matches the key (`instance`, `area_id`, `name`, `key_id`).
    #[error("crypto key with key-id '{key_id}' not found in ospfv3 profile '{name}' (area '{area_id}' of ospfv3 instance '{instance}')")]
    Ospfv3CryptoKeyNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
        /// Name that was looked up (or the parent object that lacks the missing child).
        name: String,
        /// Key ID that was looked up.
        key_id: u16,
    },
    /// No port aggregate matches the given name.
    #[error("port aggregate '{0}' not found")]
    PortAggregateNotFound(String),
    /// No port aggregate subinterface matches the key (`port_aggregate`, `tag`).
    #[error("subinterface with tag '{tag}' not found on port aggregate '{port_aggregate}'")]
    PortAggregateSubinterfaceNotFound {
        /// Parent port-aggregate name that was looked up.
        port_aggregate: String,
        /// 802.1Q tag that was looked up.
        tag: u16,
    },
    #[error(
        "address '{address}' not found on port aggregate subinterface '{port_aggregate}.{tag}'"
    )]
    /// No port aggregate subinterface address matches the key (`port_aggregate`, `tag`, `address`).
    PortAggregateSubinterfaceAddressNotFound {
        /// Parent port-aggregate name that was looked up.
        port_aggregate: String,
        /// 802.1Q tag that was looked up.
        tag: u16,
        /// Address that was looked up.
        address: IpNet,
    },
    /// No OSPF area range matches the key (`instance`, `area_id`, `cidr`).
    #[error("range '{cidr}' not found in area '{area_id}' of ospf instance '{instance}'")]
    OspfAreaRangeNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
        /// Range prefix that was looked up.
        cidr: ipnet::Ipv4Net,
    },
    /// No `OSPFv3` area range matches the key (`instance`, `area_id`, `cidr`).
    #[error("range '{cidr}' not found in area '{area_id}' of ospfv3 instance '{instance}'")]
    Ospfv3AreaRangeNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
        /// Range prefix that was looked up.
        cidr: ipnet::Ipv6Net,
    },
    /// No `OSPFv3` virtual link matches the key (`instance`, `area_id`, `router_id`).
    #[error(
        "virtual link to '{router_id}' not found in area '{area_id}' of ospfv3 instance '{instance}'"
    )]
    Ospfv3VirtualLinkNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Transit area ID that was looked up.
        area_id: Ipv4Addr,
        /// Endpoint router id that was looked up.
        router_id: Ipv4Addr,
    },
    #[error(
        "virtual link to '{router_id}' not found in area '{area_id}' of ospf instance '{instance}'"
    )]
    /// No OSPF virtual link matches the key (`instance`, `area_id`, `router_id`).
    OspfVirtualLinkNotFound {
        /// Name of the owning instance that was looked up.
        instance: String,
        /// Area ID that was looked up.
        area_id: Ipv4Addr,
        /// Remote router ID of the virtual link that was looked up.
        router_id: Ipv4Addr,
    },
}

/// Idempotent push of one `OSPFv3` profile onto an attach point's list.
fn add_ospfv3_profile(list: &mut Vec<String>, profile: &str) {
    if !list.iter().any(|p| p == profile) {
        list.push(profile.to_string());
    }
}

/// Removes one `OSPFv3` profile from an attach point's list; absent is an error.
fn remove_ospfv3_profile(list: &mut Vec<String>, profile: &str) -> Result<(), OpError> {
    let before = list.len();
    list.retain(|p| p != profile);
    if list.len() == before {
        return Err(OpError::Ospfv3ProfileNotAttached(profile.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_hostname_updates_config() {
        let mut cfg = Config::default();
        ConfigOp::SetHostname("router1".to_string())
            .apply(&mut cfg)
            .unwrap();
        assert_eq!(cfg.hostname, "router1");
    }

    #[test]
    fn kind_is_the_variant_name_without_payload() {
        assert_eq!(ConfigOp::SetHostname("h".into()).kind(), "SetHostname");
        let op = ConfigOp::Admin(AdminOp::SetKey {
            label: "l".into(),
            secret: "hunter2".into(),
        });
        assert_eq!(op.kind(), "Admin");
    }

    #[test]
    fn ensure_dhcp_relay_attaches_and_clears() {
        let mut c = Config::default();
        c.interfaces.push(crate::Interface {
            name: "eth1".into(),
            ..Default::default()
        });
        let op = ConfigOp::EnsureDhcpRelay {
            profile: "p".into(),
            servers: vec!["192.0.2.1".parse().unwrap()],
            interface: Some("eth1".into()),
            source_interface: None,
            option_82: true,
            link_selection: false,
            server_id_override: false,
        };
        op.apply(&mut c).unwrap();
        op.apply(&mut c).unwrap();
        assert_eq!(c.dhcp_relay_profiles.len(), 1);
        assert_eq!(c.dhcp_relay_profiles[0].servers.len(), 1);
        assert!(c.dhcp_relay_profiles[0].option_82.enable);
        assert_eq!(c.interfaces[0].dhcp_relay.as_deref(), Some("p"));
        let clear = ConfigOp::ClearDhcpRelay {
            interface: "eth1".into(),
        };
        clear.apply(&mut c).unwrap();
        assert_eq!(c.interfaces[0].dhcp_relay, None);
        assert_eq!(clear.kind(), "ClearDhcpRelay");
        assert_eq!(op.kind(), "EnsureDhcpRelay");
        let missing = ConfigOp::ClearDhcpRelay {
            interface: "nope".into(),
        };
        assert!(missing.apply(&mut c).is_err());
    }

    #[test]
    fn ensure_ntp_server_is_idempotent() {
        let mut c = Config::default();
        let op = ConfigOp::EnsureNtpServer {
            name: "t".into(),
            address: "192.0.2.1".parse().unwrap(),
            nts: true,
        };
        op.apply(&mut c).unwrap();
        op.apply(&mut c).unwrap();
        assert_eq!(c.ntp.servers.len(), 1);
        assert!(c.ntp.servers[0].nts);
    }

    #[test]
    fn dns_and_ztp_ops_are_idempotent() {
        let mut c = Config::default();
        let dns = ConfigOp::EnsureDnsServer {
            address: "192.0.2.53".parse().unwrap(),
            routing_table: Some("rt1".into()),
        };
        let search = ConfigOp::EnsureDnsSearch {
            domain: "lab.example".into(),
        };
        for op in [&dns, &dns, &search, &search] {
            op.apply(&mut c).unwrap();
        }
        assert_eq!(c.dns.servers.len(), 1);
        assert_eq!(c.dns.search, ["lab.example"]);
        let ztp = ConfigOp::SetZtp {
            disable: true,
            interfaces: vec!["eth1".into()],
        };
        ztp.apply(&mut c).unwrap();
        assert!(c.ztp.disable && c.ztp.interfaces == ["eth1"]);
        assert_eq!(ztp.kind(), "SetZtp");
    }
}
