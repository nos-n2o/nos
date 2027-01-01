mod generate;
mod merge;
mod walk;

pub use generate::diff_values;
pub use merge::{merge_configs, MergeConflict};

use serde::{Deserialize, Serialize};

use crate::broker::Role;
use crate::schema::Config;

/// Whether a diffed section is wholly new, wholly gone, or has some fields
/// changed within it.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffStatus {
    /// Present only in the new config.
    Added,
    /// Present only in the old config.
    Removed,
    /// Present in both with different content.
    Modified,
}

/// One changed (or added/removed) field — either a top-level scalar or one
/// field within a `SectionDiff`. Values are pre-formatted strings; the
/// client only needs to display them, never interpret them.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDiff {
    /// Human-readable name of the object.
    pub label: String,
    /// `None` only when the field's owning section is newly `Added`.
    pub old: Option<String>,
    /// `None` only when the field's owning section is being `Removed`.
    pub new: Option<String>,
}

/// A single named/keyed section (e.g. one BGP instance) that changed between
/// two configs, and the specific fields within it that did.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionDiff {
    /// Context line identifying the section, e.g. "bgp instance foo" —
    /// always included even when `status` is `Modified` and the header
    /// itself didn't change, so a reader can tell which section a changed
    /// field belongs to without being shown the whole config.
    pub header: String,
    /// The section's identifying key as a plain string (e.g. a BGP
    /// instance's `name`, a peer's `remote_address`, a route's `subnet`) —
    /// structured, unlike `header`, so a machine consumer never has to parse
    /// display text to find out which item changed.
    pub name: String,
    /// Whether the object was added, removed or modified.
    pub status: DiffStatus,
    /// Changed fields.
    pub fields: Vec<FieldDiff>,
    /// Nested sections one level deeper (e.g. a BGP instance's peer-groups
    /// and peers). Empty for a section with no nested collections.
    #[cfg_attr(feature = "openapi", schema(no_recursion))]
    pub subsections: Vec<SectionDiff>,
}

/// The structural difference between two `Config` values. Only what changed
/// is included — no unchanged section or field is ever present, so a client
/// can render this directly as a minimal, context-aware diff.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiff {
    /// Hostname change, if any.
    pub hostname: Option<FieldDiff>,
    /// BGP instance changes.
    pub bgp_instances: Vec<SectionDiff>,
    /// Routing table changes.
    pub routing_tables: Vec<SectionDiff>,
    /// OSPF instance changes.
    pub ospf_instances: Vec<SectionDiff>,
    /// `OSPFv3` instance changes.
    pub ospfv3_instances: Vec<SectionDiff>,
    /// Static routing instance changes.
    pub static_routing_instances: Vec<SectionDiff>,
    /// Interface changes.
    pub interfaces: Vec<SectionDiff>,
    /// Policy definition changes.
    pub policy_definitions: Vec<SectionDiff>,
    /// Community alias changes.
    pub community_aliases: Vec<SectionDiff>,
    /// Community group changes.
    pub community_groups: Vec<SectionDiff>,
    /// AS-path list changes.
    pub as_path_lists: Vec<SectionDiff>,
    /// Prefix list changes.
    pub prefix_lists: Vec<SectionDiff>,
    /// Broadcast domain changes.
    pub broadcast_domains: Vec<SectionDiff>,
    /// Switching profile changes.
    pub switching_profiles: Vec<SectionDiff>,
    /// Port aggregate changes.
    pub port_aggregates: Vec<SectionDiff>,
    /// Field-level: `Config.lldp` is one singleton section, not a keyed list.
    pub lldp: Vec<FieldDiff>,
    /// Local user changes.
    pub users: Vec<SectionDiff>,
    /// Field-level, like `lldp`: `Config.logging` is one singleton section.
    pub logging: Vec<FieldDiff>,
    /// Field-level, like `lldp`: `Config.login_policy` is one singleton section.
    pub login_policy: Vec<FieldDiff>,
    /// Field-level, like `lldp`: `Config.aaa` is one singleton section.
    pub aaa: Vec<FieldDiff>,
    /// BFD profile changes.
    pub bfd_profiles: Vec<SectionDiff>,
    /// Field-level, like `lldp`: `Config.sbfd_reflector` is one singleton section.
    pub sbfd_reflector: Vec<FieldDiff>,
    /// Field-level, like `lldp`: `Config.spanning_tree` is one singleton section.
    pub spanning_tree: Vec<FieldDiff>,
    /// Field-level, like `lldp`: `Config.ztp` is one singleton section.
    pub ztp: Vec<FieldDiff>,
    /// Field-level, like `ztp`: `Config.dns`.
    pub dns: Vec<FieldDiff>,
    /// Field-level, like `ztp`: `Config.ntp`.
    pub ntp: Vec<FieldDiff>,
    /// Field-level, like `ztp`: `Config.probe_policy`.
    pub probe_policy: Vec<FieldDiff>,
    /// DHCP relay profile changes.
    pub dhcp_relay_profiles: Vec<SectionDiff>,
    /// STP port profile changes.
    pub stp_port_profiles: Vec<SectionDiff>,
    /// LLDP-MED profile changes.
    pub lldp_med_profiles: Vec<SectionDiff>,
    /// Access list changes, including a rule reorder.
    pub acls: Vec<SectionDiff>,
    /// Field-level, like `lldp`: `Config.admin` is one singleton section (secret values are masked).
    pub admin: Vec<FieldDiff>,
    /// RA profile changes.
    pub ra_profiles: Vec<SectionDiff>,
    /// Mirror session changes.
    pub mirror_sessions: Vec<SectionDiff>,
    /// `QoS` profile changes.
    pub qos_profiles: Vec<SectionDiff>,
    /// MACsec profile changes.
    pub macsec_profiles: Vec<SectionDiff>,
    /// STAMP profile changes.
    pub stamp_profiles: Vec<SectionDiff>,
    /// STAMP session changes.
    pub stamp_sessions: Vec<SectionDiff>,
    /// STAMP reflector changes.
    pub stamp_reflectors: Vec<SectionDiff>,
    /// IS-IS instance changes.
    pub isis_instances: Vec<SectionDiff>,
    /// IS-IS profile changes.
    pub isis_profiles: Vec<SectionDiff>,
    /// System-wide anycast gateway MAC change, if any (#1748). Appended.
    pub anycast_gateway_mac: Option<FieldDiff>,
    /// System time zone change, if any (#1774). Appended.
    pub timezone: Option<FieldDiff>,
    /// Field-level, like `ntp`: `Config.sflow` (#1800). Appended.
    pub sflow: Vec<FieldDiff>,
    /// DHCP client profile changes (#2068). Appended.
    pub dhcp_client_profiles: Vec<SectionDiff>,
}

impl ConfigDiff {
    /// True when nothing changed.
    pub fn is_empty(&self) -> bool {
        self.hostname.is_none()
            && self.bgp_instances.is_empty()
            && self.routing_tables.is_empty()
            && self.ospf_instances.is_empty()
            && self.ospfv3_instances.is_empty()
            && self.static_routing_instances.is_empty()
            && self.interfaces.is_empty()
            && self.policy_definitions.is_empty()
            && self.community_aliases.is_empty()
            && self.community_groups.is_empty()
            && self.as_path_lists.is_empty()
            && self.prefix_lists.is_empty()
            && self.broadcast_domains.is_empty()
            && self.switching_profiles.is_empty()
            && self.port_aggregates.is_empty()
            && self.lldp.is_empty()
            && self.users.is_empty()
            && self.logging.is_empty()
            && self.login_policy.is_empty()
            && self.aaa.is_empty()
            && self.bfd_profiles.is_empty()
            && self.sbfd_reflector.is_empty()
            && self.spanning_tree.is_empty()
            && self.ztp.is_empty()
            && self.dns.is_empty()
            && self.ntp.is_empty()
            && self.probe_policy.is_empty()
            && self.dhcp_relay_profiles.is_empty()
            && self.stp_port_profiles.is_empty()
            && self.lldp_med_profiles.is_empty()
            && self.acls.is_empty()
            && self.admin.is_empty()
            && self.ra_profiles.is_empty()
            && self.mirror_sessions.is_empty()
            && self.qos_profiles.is_empty()
            && self.macsec_profiles.is_empty()
            && self.stamp_profiles.is_empty()
            && self.stamp_sessions.is_empty()
            && self.stamp_reflectors.is_empty()
            && self.isis_instances.is_empty()
            && self.isis_profiles.is_empty()
            && self.anycast_gateway_mac.is_none()
            && self.timezone.is_none()
            && self.sflow.is_empty()
            && self.dhcp_client_profiles.is_empty()
    }

    /// A copy of this diff keeping only the sections/fields covered by
    /// `scopes` — sections not requested are treated as unchanged (empty),
    /// even if they did change.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "one field-by-field arm per config section, like `is_empty`"
    )]
    pub fn scoped(&self, scopes: &[DiffScope]) -> ConfigDiff {
        ConfigDiff {
            hostname: if scopes.contains(&DiffScope::Hostname) {
                self.hostname.clone()
            } else {
                None
            },
            bgp_instances: if scopes.contains(&DiffScope::BgpInstances) {
                self.bgp_instances.clone()
            } else {
                Vec::new()
            },
            routing_tables: if scopes.contains(&DiffScope::RoutingTables) {
                self.routing_tables.clone()
            } else {
                Vec::new()
            },
            ospf_instances: if scopes.contains(&DiffScope::OspfInstances) {
                self.ospf_instances.clone()
            } else {
                Vec::new()
            },
            ospfv3_instances: if scopes.contains(&DiffScope::Ospfv3Instances) {
                self.ospfv3_instances.clone()
            } else {
                Vec::new()
            },
            static_routing_instances: if scopes.contains(&DiffScope::StaticRoutingInstances) {
                self.static_routing_instances.clone()
            } else {
                Vec::new()
            },
            interfaces: if scopes.contains(&DiffScope::Interfaces) {
                self.interfaces.clone()
            } else {
                Vec::new()
            },
            policy_definitions: if scopes.contains(&DiffScope::PolicyDefinitions) {
                self.policy_definitions.clone()
            } else {
                Vec::new()
            },
            community_aliases: if scopes.contains(&DiffScope::CommunityAliases) {
                self.community_aliases.clone()
            } else {
                Vec::new()
            },
            community_groups: if scopes.contains(&DiffScope::CommunityGroups) {
                self.community_groups.clone()
            } else {
                Vec::new()
            },
            as_path_lists: if scopes.contains(&DiffScope::AsPathLists) {
                self.as_path_lists.clone()
            } else {
                Vec::new()
            },
            prefix_lists: if scopes.contains(&DiffScope::PrefixLists) {
                self.prefix_lists.clone()
            } else {
                Vec::new()
            },
            broadcast_domains: if scopes.contains(&DiffScope::BroadcastDomains) {
                self.broadcast_domains.clone()
            } else {
                Vec::new()
            },
            switching_profiles: if scopes.contains(&DiffScope::SwitchingProfiles) {
                self.switching_profiles.clone()
            } else {
                Vec::new()
            },
            port_aggregates: if scopes.contains(&DiffScope::PortAggregates) {
                self.port_aggregates.clone()
            } else {
                Vec::new()
            },
            lldp: if scopes.contains(&DiffScope::Lldp) {
                self.lldp.clone()
            } else {
                Vec::new()
            },
            users: if scopes.contains(&DiffScope::Users) {
                self.users.clone()
            } else {
                Vec::new()
            },
            logging: if scopes.contains(&DiffScope::Logging) {
                self.logging.clone()
            } else {
                Vec::new()
            },
            login_policy: if scopes.contains(&DiffScope::LoginPolicy) {
                self.login_policy.clone()
            } else {
                Vec::new()
            },
            aaa: if scopes.contains(&DiffScope::Aaa) {
                self.aaa.clone()
            } else {
                Vec::new()
            },
            bfd_profiles: if scopes.contains(&DiffScope::BfdProfiles) {
                self.bfd_profiles.clone()
            } else {
                Vec::new()
            },
            sbfd_reflector: if scopes.contains(&DiffScope::SbfdReflector) {
                self.sbfd_reflector.clone()
            } else {
                Vec::new()
            },
            spanning_tree: if scopes.contains(&DiffScope::SpanningTree) {
                self.spanning_tree.clone()
            } else {
                Vec::new()
            },
            ztp: if scopes.contains(&DiffScope::Ztp) {
                self.ztp.clone()
            } else {
                Vec::new()
            },
            dns: if scopes.contains(&DiffScope::Dns) {
                self.dns.clone()
            } else {
                Vec::new()
            },
            ntp: if scopes.contains(&DiffScope::Ntp) {
                self.ntp.clone()
            } else {
                Vec::new()
            },
            probe_policy: if scopes.contains(&DiffScope::ProbePolicy) {
                self.probe_policy.clone()
            } else {
                Vec::new()
            },
            dhcp_relay_profiles: if scopes.contains(&DiffScope::DhcpRelayProfiles) {
                self.dhcp_relay_profiles.clone()
            } else {
                Vec::new()
            },
            stp_port_profiles: if scopes.contains(&DiffScope::StpPortProfiles) {
                self.stp_port_profiles.clone()
            } else {
                Vec::new()
            },
            lldp_med_profiles: if scopes.contains(&DiffScope::LldpMedProfiles) {
                self.lldp_med_profiles.clone()
            } else {
                Vec::new()
            },
            acls: if scopes.contains(&DiffScope::Acls) {
                self.acls.clone()
            } else {
                Vec::new()
            },
            admin: if scopes.contains(&DiffScope::Admin) {
                self.admin.clone()
            } else {
                Vec::new()
            },
            ra_profiles: if scopes.contains(&DiffScope::RaProfiles) {
                self.ra_profiles.clone()
            } else {
                Vec::new()
            },
            mirror_sessions: if scopes.contains(&DiffScope::MirrorSessions) {
                self.mirror_sessions.clone()
            } else {
                Vec::new()
            },
            qos_profiles: if scopes.contains(&DiffScope::QosProfiles) {
                self.qos_profiles.clone()
            } else {
                Vec::new()
            },
            macsec_profiles: if scopes.contains(&DiffScope::MacsecProfiles) {
                self.macsec_profiles.clone()
            } else {
                Vec::new()
            },
            stamp_profiles: if scopes.contains(&DiffScope::StampProfiles) {
                self.stamp_profiles.clone()
            } else {
                Vec::new()
            },
            stamp_sessions: if scopes.contains(&DiffScope::StampSessions) {
                self.stamp_sessions.clone()
            } else {
                Vec::new()
            },
            stamp_reflectors: if scopes.contains(&DiffScope::StampReflectors) {
                self.stamp_reflectors.clone()
            } else {
                Vec::new()
            },
            isis_instances: if scopes.contains(&DiffScope::IsisInstances) {
                self.isis_instances.clone()
            } else {
                Vec::new()
            },
            isis_profiles: if scopes.contains(&DiffScope::IsisProfiles) {
                self.isis_profiles.clone()
            } else {
                Vec::new()
            },
            anycast_gateway_mac: if scopes.contains(&DiffScope::AnycastGatewayMac) {
                self.anycast_gateway_mac.clone()
            } else {
                None
            },
            timezone: if scopes.contains(&DiffScope::Timezone) {
                self.timezone.clone()
            } else {
                None
            },
            sflow: if scopes.contains(&DiffScope::Sflow) {
                self.sflow.clone()
            } else {
                Vec::new()
            },
            dhcp_client_profiles: if scopes.contains(&DiffScope::DhcpClientProfiles) {
                self.dhcp_client_profiles.clone()
            } else {
                Vec::new()
            },
        }
    }
}

/// Which top-level `ConfigDiff` sections a diff subscriber cares about — see
/// `Request::SubscribeDiff`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffScope {
    /// The hostname.
    Hostname,
    /// BGP instances.
    BgpInstances,
    /// Routing tables.
    RoutingTables,
    /// Static routing instances.
    StaticRoutingInstances,
    /// Interfaces.
    Interfaces,
    /// Policy definitions.
    PolicyDefinitions,
    /// Community aliases.
    CommunityAliases,
    /// Community groups.
    CommunityGroups,
    /// AS-path lists.
    AsPathLists,
    /// Prefix lists.
    PrefixLists,
    /// Broadcast domains.
    BroadcastDomains,
    /// Switching profiles.
    SwitchingProfiles,
    /// OSPF instances.
    OspfInstances,
    /// `OSPFv3` instances.
    Ospfv3Instances,
    /// Port aggregates.
    PortAggregates,
    /// The LLDP section.
    Lldp,
    /// Local users.
    Users,
    /// The logging section.
    Logging,
    /// The login-policy section.
    LoginPolicy,
    /// The aaa section.
    Aaa,
    /// BFD profiles.
    BfdProfiles,
    /// The S-BFD reflector section.
    SbfdReflector,
    /// The spanning-tree section.
    SpanningTree,
    /// The ztp section.
    Ztp,
    /// The dns section.
    Dns,
    /// The ntp section.
    Ntp,
    /// The probe-policy section.
    ProbePolicy,
    /// DHCP relay profiles.
    DhcpRelayProfiles,
    /// STP port profiles.
    StpPortProfiles,
    /// LLDP-MED profiles.
    LldpMedProfiles,
    /// Access lists.
    Acls,
    /// The admin keystore section.
    Admin,
    /// RA profiles.
    RaProfiles,
    /// Mirror sessions.
    MirrorSessions,
    /// `QoS` profiles.
    QosProfiles,
    /// MACsec profiles.
    MacsecProfiles,
    /// IS-IS instances.
    IsisInstances,
    /// IS-IS profiles.
    IsisProfiles,
    /// The system-wide anycast gateway MAC (#1748). Appended.
    AnycastGatewayMac,
    /// The system time zone (#1774). Appended.
    Timezone,
    /// The sflow section (#1800). Appended.
    Sflow,
    /// STAMP profiles (#2065). Appended.
    StampProfiles,
    /// STAMP sessions. Appended.
    StampSessions,
    /// STAMP reflectors. Appended.
    StampReflectors,
    /// DHCP client profiles (#2068). Appended.
    DhcpClientProfiles,
}

/// The `FieldDiff` label `nos-watchdogd` keys on to decide whether a routing
/// table currently wants a `nos-restd` — a table's `Added`/`Modified`
/// section carries it with `new` = `"unset"` when the API is not pinned.
pub const REST_API_LABEL: &str = "rest-api";

/// Like `REST_API_LABEL`, for the table's `nos-gnmid` (#1776).
pub const GNMI_API_LABEL: &str = "gnmi";

/// Like `REST_API_LABEL`, for the table's `nos-sshd`.
pub const SSH_SERVER_LABEL: &str = "ssh-server";

/// The field label `nos-watchdogd` keys its `nos-fdbd` claim on (see
/// `Managed::claim_label`): a domain runs one while its vni is set.
pub const VNI_LABEL: &str = "vni";

/// Computes what changed between `base` (e.g. the running config) and
/// `candidate` (e.g. a transaction's in-progress config). Pure and
/// synchronous — no store state needed, the same category as `ConfigOp::apply`.
///
/// Generated from the CLI tree (`cli::root()`), like `show config` (#116):
/// every non-hidden field is compared, so a field can't exist without being
/// diffed, and labels/headers are the CLI's own words.
pub fn diff_configs(base: &Config, candidate: &Config) -> ConfigDiff {
    generate::diff_configs(base, candidate)
}

/// `diff_configs(&base.for_role(role), &candidate.for_role(role))` without
/// the two whole-config projections (#778): `for_role` only changes `users`
/// and `admin`, so those two slots are diffed from configs holding only
/// `Config::role_secrets`, the rest from the configs themselves.
pub fn diff_configs_for_role(base: &Config, candidate: &Config, role: Role) -> ConfigDiff {
    let secrets = |c: &Config| {
        let (users, admin) = c.role_secrets(role);
        Config {
            users,
            admin,
            ..Config::default()
        }
    };
    let masked = diff_configs(&secrets(base), &secrets(candidate));
    ConfigDiff {
        users: masked.users,
        admin: masked.admin,
        ..diff_configs(base, candidate)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use crate::schema::BgpInstance;

    use super::*;

    fn instance(name: &str, asn: u32) -> BgpInstance {
        BgpInstance {
            name: name.to_string(),
            router_id: Ipv4Addr::new(1, 1, 1, 1),
            asn,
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

    #[test]
    fn is_empty_is_false_when_any_single_section_changed() {
        type Set = fn(&mut ConfigDiff, FieldDiff, SectionDiff);
        let field = || FieldDiff {
            label: "l".to_string(),
            old: None,
            new: None,
        };
        let section = || SectionDiff {
            header: "h".to_string(),
            name: "n".to_string(),
            status: DiffStatus::Added,
            fields: Vec::new(),
            subsections: Vec::new(),
        };
        assert!(ConfigDiff::default().is_empty());
        let setters: [Set; 45] = [
            |d, f, _| d.hostname = Some(f),
            |d, _, s| d.bgp_instances.push(s),
            |d, _, s| d.routing_tables.push(s),
            |d, _, s| d.ospf_instances.push(s),
            |d, _, s| d.ospfv3_instances.push(s),
            |d, _, s| d.static_routing_instances.push(s),
            |d, _, s| d.interfaces.push(s),
            |d, _, s| d.policy_definitions.push(s),
            |d, _, s| d.community_aliases.push(s),
            |d, _, s| d.community_groups.push(s),
            |d, _, s| d.as_path_lists.push(s),
            |d, _, s| d.prefix_lists.push(s),
            |d, _, s| d.broadcast_domains.push(s),
            |d, _, s| d.switching_profiles.push(s),
            |d, _, s| d.port_aggregates.push(s),
            |d, f, _| d.lldp.push(f),
            |d, _, s| d.users.push(s),
            |d, f, _| d.logging.push(f),
            |d, f, _| d.login_policy.push(f),
            |d, f, _| d.aaa.push(f),
            |d, _, s| d.bfd_profiles.push(s),
            |d, f, _| d.sbfd_reflector.push(f),
            |d, f, _| d.spanning_tree.push(f),
            |d, f, _| d.ztp.push(f),
            |d, f, _| d.dns.push(f),
            |d, f, _| d.ntp.push(f),
            |d, f, _| d.probe_policy.push(f),
            |d, _, s| d.dhcp_relay_profiles.push(s),
            |d, _, s| d.stp_port_profiles.push(s),
            |d, _, s| d.lldp_med_profiles.push(s),
            |d, _, s| d.acls.push(s),
            |d, f, _| d.admin.push(f),
            |d, _, s| d.ra_profiles.push(s),
            |d, _, s| d.mirror_sessions.push(s),
            |d, _, s| d.qos_profiles.push(s),
            |d, _, s| d.macsec_profiles.push(s),
            |d, _, s| d.stamp_profiles.push(s),
            |d, _, s| d.stamp_sessions.push(s),
            |d, _, s| d.stamp_reflectors.push(s),
            |d, _, s| d.isis_instances.push(s),
            |d, _, s| d.isis_profiles.push(s),
            |d, f, _| d.anycast_gateway_mac = Some(f),
            |d, f, _| d.timezone = Some(f),
            |d, f, _| d.sflow.push(f),
            |d, _, s| d.dhcp_client_profiles.push(s),
        ];
        for (i, set) in setters.iter().enumerate() {
            let mut d = ConfigDiff::default();
            set(&mut d, field(), section());
            assert!(!d.is_empty(), "setter {i}");
        }
    }

    #[test]
    fn identical_configs_produce_empty_diff() {
        let cfg = Config {
            bgp_instances: vec![instance("r1", 65000)],
            ..Default::default()
        };
        assert!(diff_configs(&cfg, &cfg).is_empty());
    }

    #[test]
    fn hostname_change_is_reported() {
        let base = Config {
            hostname: "router-a".to_string(),
            ..Default::default()
        };
        let candidate = Config {
            hostname: "router-b".to_string(),
            ..Default::default()
        };
        let diff = diff_configs(&base, &candidate);
        let field = diff.hostname.expect("hostname diff expected");
        assert_eq!(field.old.as_deref(), Some("router-a"));
        assert_eq!(field.new.as_deref(), Some("router-b"));
        assert_eq!(diff.bgp_instances, []);
    }

    #[test]
    fn spanning_tree_and_port_profile_changes_have_their_own_scopes() {
        use crate::schema::{StpMode, StpPortProfile};
        let base = Config::default();
        let mut candidate = Config::default();
        candidate.spanning_tree.mode = StpMode::Mstp;
        candidate.stp_port_profiles = vec![StpPortProfile {
            name: "edge".into(),
            ..Default::default()
        }];
        let diff = diff_configs(&base, &candidate);
        assert_eq!(diff.spanning_tree.len(), 1);
        assert_eq!(diff.stp_port_profiles.len(), 1);
        let only_tree = diff.scoped(&[DiffScope::SpanningTree]);
        assert!(!only_tree.spanning_tree.is_empty() && only_tree.stp_port_profiles.is_empty());
        let only_profiles = diff.scoped(&[DiffScope::StpPortProfiles]);
        assert!(
            only_profiles.spanning_tree.is_empty() && !only_profiles.stp_port_profiles.is_empty()
        );
        assert!(diff.scoped(&[DiffScope::Hostname]).is_empty());
    }

    #[test]
    fn acl_changes_reach_only_the_acls_scope() {
        use crate::schema::{Acl, AclRule};
        let rule = |n: &str| AclRule {
            name: n.into(),
            ..Default::default()
        };
        let acl = |rules: Vec<AclRule>| Config {
            acls: vec![Acl {
                name: "EDGE".into(),
                rules,
                ..Default::default()
            }],
            ..Default::default()
        };
        let base = acl(vec![rule("a"), rule("b")]);
        let mut changed = acl(vec![rule("a"), rule("b")]);
        changed.acls[0].rules[1].log = true;
        let reordered = acl(vec![rule("b"), rule("a")]);
        for candidate in [Config::default(), changed, reordered] {
            let diff = diff_configs(&base, &candidate);
            assert_eq!(diff.acls.len(), 1);
            assert_eq!(diff.scoped(&[DiffScope::Acls]).acls.len(), 1);
            assert!(diff.scoped(&[DiffScope::Hostname]).is_empty());
        }
        let added = diff_configs(&Config::default(), &base);
        assert_eq!(added.acls.len(), 1);
        assert!(diff_configs(&base, &base).is_empty());
    }

    #[test]
    fn combined_hostname_and_instance_changes() {
        let base = Config {
            hostname: "router-a".to_string(),
            bgp_instances: vec![instance("r1", 65000)],
            ..Default::default()
        };
        let candidate = Config {
            hostname: "router-b".to_string(),
            bgp_instances: vec![instance("r1", 65001), instance("r2", 65002)],
            ..Default::default()
        };
        let diff = diff_configs(&base, &candidate);
        assert!(diff.hostname.is_some());
        assert_eq!(diff.bgp_instances.len(), 2);
    }
}
