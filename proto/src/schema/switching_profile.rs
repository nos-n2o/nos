use garde::Validate;
use serde::{Deserialize, Serialize};

use crate::validators::unique_key_in;

use super::spanning_tree::valid_port_priority;
use super::Config;
use nos_proto_derive::Cli;

/// A dot1q tag, or the absence of one. `Dot1q`'s value is restricted to
/// `1..=4094` — 802.1Q reserves 0 and 4095.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub enum VlanTag {
    #[default]
    /// Frames carry no VLAN tag.
    Untagged,
    /// Frames carry this 802.1Q tag, 1 to 4094.
    Dot1q(u16),
    /// Frames carry this 802.1ad S-tag (TPID `0x88a8`), 1 to 4094 (`QinQ`,
    /// #1851): the port-local provider tag; the customer tag stays untouched.
    Dot1ad(u16),
}

impl VlanTag {
    /// The kernel device that carries this member on `port`: the port itself,
    /// `<port>.<id>` (802.1Q) or `<port>.ad<id>` (802.1ad). One place for
    /// stp, fdb and interfaced.
    pub fn link_name(self, port: &str) -> String {
        match self {
            VlanTag::Untagged => port.to_string(),
            VlanTag::Dot1q(id) => format!("{port}.{id}"),
            VlanTag::Dot1ad(id) => format!("{port}.ad{id}"),
        }
    }
}

/// One broadcast domain's membership in a `SwitchingProfile`, tagged as
/// either a specific dot1q VLAN or untagged.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
pub struct SwitchingProfileMember {
    #[garde(custom(|bd: &String, ctx: &Config| broadcast_domain_reference_valid(bd, ctx)))]
    #[cli(key)]
    /// Name of the member `BroadcastDomain`; the key.
    pub broadcast_domain: String,

    #[garde(custom(|t: &VlanTag, _ctx: &Config| valid_vlan_tag(*t)))]
    #[cli(topic = SwitchingProfileMember)]
    /// How the member's frames are tagged on the port.
    pub tag: VlanTag,

    /// Spanning-tree port cost for the ports using this membership; `None`:
    /// the profile's or automatic.
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 200_000_000)))]
    #[cli(topic = SwitchingProfileMemberStpCost, words = "stp-cost")]
    pub stp_cost: Option<u32>,

    /// Spanning-tree port priority for this membership; a multiple of 16.
    #[serde(default)]
    #[garde(inner(custom(|p: &u8, _ctx: &Config| valid_port_priority(*p))))]
    #[cli(topic = SwitchingProfileMemberStpPriority, words = "stp-priority")]
    pub stp_priority: Option<u8>,

    /// Customer VLANs (Q-in-VNI, RFC 7432 section 6.3 VLAN-aware bundle) the
    /// member's domain carries inside its VNI. Inert until `nos-interfaced`.
    #[serde(default)]
    #[garde(dive, custom(|v, _ctx: &Config| unique_inner_vlans(v)))]
    #[cli(topic = SwitchingProfileMemberInnerVlan, words = "inner-vlan")]
    pub inner_vlans: Vec<InnerVlan>,

    /// Isolated port (#1855): isolated members of one bridge cannot exchange
    /// frames with each other, only with non-isolated ports.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = SwitchingProfileMemberIsolated, words = "isolated")]
    pub isolated: bool,
}

/// One inner (customer) VLAN of a VLAN-aware-bundle member and the EVPN
/// Ethernet Tag ID it maps to.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
pub struct InnerVlan {
    #[garde(range(min = 1, max = 4094))]
    #[cli(key)]
    /// Inner dot1q VLAN id, 1 to 4094; the key.
    pub vlan: u16,

    /// Ethernet Tag ID advertised for this VLAN, 1 to 4294967294; `None`: the VLAN id.
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 0xFFFF_FFFE)))]
    #[cli(topic = SwitchingProfileMemberInnerVlanEthernetTag, words = "ethernet-tag")]
    pub ethernet_tag: Option<u32>,
}

fn unique_inner_vlans(v: &[InnerVlan]) -> garde::Result {
    let mut seen: Vec<u16> = Vec::new();
    for i in v {
        if seen.contains(&i.vlan) {
            return Err(garde::Error::new("must not repeat an inner VLAN"));
        }
        seen.push(i.vlan);
    }
    Ok(())
}

fn broadcast_domain_reference_valid(broadcast_domain: &str, ctx: &Config) -> garde::Result {
    if ctx
        .broadcast_domains
        .iter()
        .any(|d| d.name == broadcast_domain)
    {
        Ok(())
    } else {
        Err(garde::Error::new(
            "referenced broadcast domain does not exist",
        ))
    }
}

fn valid_vlan_tag(tag: VlanTag) -> garde::Result {
    match tag {
        VlanTag::Untagged => Ok(()),
        VlanTag::Dot1q(id) if (1..=4094).contains(&id) => Ok(()),
        VlanTag::Dot1q(_) => Err(garde::Error::new("dot1q tag must be between 1 and 4094")),
        VlanTag::Dot1ad(id) if (1..=4094).contains(&id) => Ok(()),
        VlanTag::Dot1ad(_) => Err(garde::Error::new("dot1ad tag must be between 1 and 4094")),
    }
}

/// A named, trunk-style container mapping multiple broadcast domains to
/// their dot1q tagging. Will be assigned to a future "switched interface"
/// config object — not modeled yet.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
pub struct SwitchingProfile {
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.switching_profiles, |p| &p.name))
    )]
    #[cli(key)]
    /// Profile name, 1 to 64 characters (letters, digits, `_`, `-`), unique among switching profiles.
    pub name: String,

    #[garde(dive, custom(|members, _ctx: &Config| unique_broadcast_domains(members)))]
    #[cli(topic = SwitchingProfileMember, words = "broadcast-domain")]
    /// Broadcast domains a port using this profile carries.
    pub members: Vec<SwitchingProfileMember>,

    /// Learned-MAC limit per bridge port using this profile (#1779); `None`:
    /// unlimited.
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 65_535)))]
    #[cli(topic = SwitchingProfileMacLimit, words = "mac-limit")]
    pub mac_limit: Option<u32>,

    /// What happens at the MAC limit.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = SwitchingProfileMacLimitAction, words = "mac-limit-action")]
    pub mac_limit_action: MacLimitAction,

    /// Broadcast storm control, packets per second per physical port (#1778);
    /// `None`: off.
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 100_000_000)))]
    #[cli(topic = SwitchingProfileStormBroadcast, words = "storm-broadcast")]
    pub storm_broadcast: Option<u32>,

    /// Multicast storm control (IPv4 and IPv6 multicast MAC ranges), packets
    /// per second; `None`: off. Broadcast frames are never counted here.
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 100_000_000)))]
    #[cli(topic = SwitchingProfileStormMulticast, words = "storm-multicast")]
    pub storm_multicast: Option<u32>,

    /// Burst allowed above the storm rate, in packets; `None`: the rate
    /// (one second).
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 100_000_000)))]
    #[cli(topic = SwitchingProfileStormBurst, words = "storm-burst")]
    pub storm_burst: Option<u32>,

    /// What happens above a storm limit (the excess is always dropped).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = SwitchingProfileStormAction, words = "storm-action")]
    pub storm_action: StormAction,
}

/// What a port does at its MAC limit (#1779).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum MacLimitAction {
    /// Stop learning; frames from new sources are still flooded. Logged.
    #[default]
    Log,
    /// Stop learning and drop frames from unknown sources (`locked` port).
    Drop,
    /// Err-disable the port (source `mac`).
    Shutdown,
}

/// What a port does when a storm limit is hit (#1778).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum StormAction {
    /// Drop the excess and log it.
    #[default]
    Drop,
    /// Err-disable the port (source `storm`) on the first excess.
    Shutdown,
}

/// No two members of the same profile may reference the same broadcast
/// domain — a domain either participates in a profile once or not at all.
/// Scoped to `self.members` only, same as
/// `static_routing_instance::unique_subnets`.
fn unique_broadcast_domains(members: &[SwitchingProfileMember]) -> garde::Result {
    let mut seen: Vec<&str> = Vec::new();
    for m in members {
        if seen.contains(&m.broadcast_domain.as_str()) {
            return Err(garde::Error::new(
                "must not repeat a broadcast domain within the same switching profile",
            ));
        }
        seen.push(&m.broadcast_domain);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn link_names_and_dot1ad_range() {
        assert_eq!(VlanTag::Untagged.link_name("eth1"), "eth1");
        assert_eq!(VlanTag::Dot1q(10).link_name("eth1"), "eth1.10");
        assert_eq!(VlanTag::Dot1ad(100).link_name("bond3"), "bond3.ad100");
        assert!(valid_vlan_tag(VlanTag::Dot1ad(4094)).is_ok());
        assert!(valid_vlan_tag(VlanTag::Dot1ad(0)).is_err());
        assert!(valid_vlan_tag(VlanTag::Dot1ad(4095)).is_err());
    }

    use super::*;
    use crate::schema::BroadcastDomain;

    fn member(broadcast_domain: &str, tag: VlanTag) -> SwitchingProfileMember {
        SwitchingProfileMember {
            broadcast_domain: broadcast_domain.to_string(),
            tag,
            ..Default::default()
        }
    }

    fn config_with(profiles: Vec<SwitchingProfile>, domains: Vec<BroadcastDomain>) -> Config {
        Config {
            switching_profiles: profiles,
            broadcast_domains: domains,
            ..Default::default()
        }
    }

    fn domain(name: &str) -> BroadcastDomain {
        BroadcastDomain {
            oism_sbd: false,
            oism_pmsi_vni: None,
            multicast: crate::schema::MulticastInterface::default(),
            anycast_gateway_mac: None,
            vrrp_groups: Vec::new(),
            description: None,
            ospfv3_profiles: Vec::new(),
            vni: None,
            rd: None,
            route_targets_import: Vec::new(),
            route_targets_export: Vec::new(),
            vtep_source: None,
            mac_redistribute: None,
            arp_redistribute: None,
            connected_redistribute: None,
            neigh_suppress: false,
            max_remote_macs: None,
            dhcp_relay: None,
            stp_instance: None,
            stp_priority: None,
            stp_hello_time: None,
            stp_max_age: None,
            stp_forward_delay: None,
            igmp_snooping: false,
            mld_snooping: false,
            multicast_querier: false,
            igmp_version: None,
            mld_version: None,
            leave_sync_delta: None,
            name: name.to_string(),
            addresses: Vec::new(),
            routing_table: None,
            ospf_profile: None,
        }
    }

    #[test]
    fn valid_profile_with_no_members_passes() {
        let cfg = config_with(
            vec![SwitchingProfile {
                name: "sp1".to_string(),
                members: Vec::new(),
                ..Default::default()
            }],
            vec![],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn valid_profile_with_multiple_members_passes() {
        let cfg = config_with(
            vec![SwitchingProfile {
                name: "sp1".to_string(),
                members: vec![
                    member("bd1", VlanTag::Dot1q(100)),
                    member("bd2", VlanTag::Untagged),
                ],
                ..Default::default()
            }],
            vec![domain("bd1"), domain("bd2")],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn duplicate_profile_name_fails() {
        let cfg = config_with(
            vec![
                SwitchingProfile {
                    name: "sp1".to_string(),
                    members: Vec::new(),
                    ..Default::default()
                },
                SwitchingProfile {
                    name: "sp1".to_string(),
                    members: Vec::new(),
                    ..Default::default()
                },
            ],
            vec![],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn dangling_broadcast_domain_reference_fails() {
        let cfg = config_with(
            vec![SwitchingProfile {
                name: "sp1".to_string(),
                members: vec![member("does-not-exist", VlanTag::Untagged)],
                ..Default::default()
            }],
            vec![],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn duplicate_broadcast_domain_within_profile_fails() {
        let cfg = config_with(
            vec![SwitchingProfile {
                name: "sp1".to_string(),
                members: vec![
                    member("bd1", VlanTag::Dot1q(100)),
                    member("bd1", VlanTag::Dot1q(200)),
                ],
                ..Default::default()
            }],
            vec![domain("bd1")],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn same_broadcast_domain_across_different_profiles_passes() {
        let cfg = config_with(
            vec![
                SwitchingProfile {
                    name: "sp1".to_string(),
                    members: vec![member("bd1", VlanTag::Dot1q(100))],
                    ..Default::default()
                },
                SwitchingProfile {
                    name: "sp2".to_string(),
                    members: vec![member("bd1", VlanTag::Dot1q(100))],
                    ..Default::default()
                },
            ],
            vec![domain("bd1")],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn dot1q_tag_zero_fails() {
        let cfg = config_with(
            vec![SwitchingProfile {
                name: "sp1".to_string(),
                members: vec![member("bd1", VlanTag::Dot1q(0))],
                ..Default::default()
            }],
            vec![domain("bd1")],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn dot1q_tag_4095_fails() {
        let cfg = config_with(
            vec![SwitchingProfile {
                name: "sp1".to_string(),
                members: vec![member("bd1", VlanTag::Dot1q(4095))],
                ..Default::default()
            }],
            vec![domain("bd1")],
        );
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn dot1q_tag_boundary_values_pass() {
        let cfg = config_with(
            vec![SwitchingProfile {
                name: "sp1".to_string(),
                members: vec![
                    member("bd1", VlanTag::Dot1q(1)),
                    member("bd2", VlanTag::Dot1q(4094)),
                ],
                ..Default::default()
            }],
            vec![domain("bd1"), domain("bd2")],
        );
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn member_stp_port_settings_are_ranged() {
        let ok = |cost, prio| {
            let cfg = config_with(
                vec![SwitchingProfile {
                    name: "sp1".to_string(),
                    members: vec![SwitchingProfileMember {
                        broadcast_domain: "bd1".to_string(),
                        stp_cost: cost,
                        stp_priority: prio,
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                vec![domain("bd1")],
            );
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(ok(None, None));
        assert!(ok(Some(200_000_000), Some(240)));
        assert!(!ok(Some(0), None));
        assert!(!ok(Some(200_000_001), None));
        assert!(!ok(None, Some(100)));
    }

    #[test]
    fn mac_limit_and_storm_ranges() {
        let with = |f: &dyn Fn(&mut SwitchingProfile)| {
            let mut p = SwitchingProfile {
                name: "sp1".to_string(),
                ..Default::default()
            };
            f(&mut p);
            let cfg = config_with(vec![p], vec![]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(with(&|p| p.mac_limit = Some(8)));
        assert!(with(&|p| p.mac_limit = Some(65_535)));
        assert!(!with(&|p| p.mac_limit = Some(0)));
        assert!(!with(&|p| p.mac_limit = Some(65_536)));
        assert!(with(&|p| p.storm_broadcast = Some(100)));
        assert!(!with(&|p| p.storm_multicast = Some(0)));
        assert!(!with(&|p| p.storm_burst = Some(0)));
    }
}
