//! VRRPv3 groups (RFC 9568, `vrrp-group <vrid>`) on an `Interface`, a
//! `Subinterface` or a `BroadcastDomain` SVI, run by `nos-vrrpd`; and the
//! EVPN anycast gateway MAC (`anycast-gateway-mac`, #1748) the SVI bridges
//! take. The two exclude each other on one domain (owner decision A2).
//!
//! Validation is whole-config (`valid_vrrp`, wired on `Config.interfaces`):
//! a group needs its attach point's addresses, the device of its siblings
//! and the referenced interfaces and BFD profiles.

use std::net::IpAddr;

use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use super::{Config, InterfaceAddress, MacMatch};

/// Default `priority` of a backup router (RFC 9568 s5.2.4).
pub const PRIORITY_DEFAULT: u8 = 100;
/// Default `advertisement-interval`, centiseconds (1 s).
pub const ADVERTISEMENT_INTERVAL_DEFAULT: u16 = 100;
/// The 12-bit Max Advertise Interval field's ceiling, centiseconds.
pub const ADVERTISEMENT_INTERVAL_MAX: u16 = 4095;
/// Longest `preempt-delay`, seconds.
pub const PREEMPT_DELAY_MAX: u16 = 3600;

/// tc ingress priorities `nos-interfaced` uses on a virtual router's macvlan
/// for `accept-mode` off (`tc/CLAUDE.md`): IPv4 drop, IPv6 ND pass, IPv6 drop.
/// `nos-vrrpd` sums the drop priorities' counters into `accept_drops`.
pub const ACCEPT_PRIO_V4_DROP: u16 = 5;
/// See [`ACCEPT_PRIO_V4_DROP`].
pub const ACCEPT_PRIO_ND_PASS: u16 = 6;
/// See [`ACCEPT_PRIO_V4_DROP`].
pub const ACCEPT_PRIO_V6_DROP: u16 = 7;
/// The `IFLA_IFALIAS` of a virtual router macvlan.
pub const MACVLAN_ALIAS: &str = "nos:vrrp";

/// Whether a higher-priority Backup takes over from a lower-priority Active
/// (RFC 9568 `Preempt_Mode`). An enum, not a `bool`: the default is on.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum VrrpPreempt {
    /// Take over from a lower-priority Active router.
    #[default]
    Enabled,
    /// Never take over from an Active router.
    Disabled,
}

/// `track interface <name> decrement <n>`: while the interface is down, the
/// group's priority drops by `decrement`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct VrrpTrackInterface {
    #[cli(key)]
    /// Kernel device name (`eth2`, `eth2.100`); the key.
    pub interface: String,
    #[cli(topic = VrrpTrack, words = "decrement")]
    /// Priority subtracted while the device is down, 1 to 254.
    pub decrement: u8,
}

/// `track bfd <peer> profile <p> decrement <n>`: while the BFD session to
/// `remote_address` is not Up, the group's priority drops by `decrement`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct VrrpTrackBfd {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    /// The BFD peer (single-hop when on a connected subnet); the key.
    pub remote_address: IpAddr,
    #[cli(topic = VrrpTrack, words = "profile")]
    /// The `bfd-profile` the session uses.
    pub profile: String,
    #[cli(topic = VrrpTrack, words = "decrement")]
    /// Priority subtracted while the session is not Up, 1 to 254.
    pub decrement: u8,
}

impl Default for VrrpTrackBfd {
    fn default() -> Self {
        Self {
            remote_address: IpAddr::from([0, 0, 0, 0]),
            profile: String::new(),
            decrement: 0,
        }
    }
}

/// One VRRP virtual router id on one link. Its IPv4 and IPv6 virtual
/// addresses run as two independent virtual routers (RFC 9568 s1: one per
/// family), each with its own VMAC.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct VrrpGroup {
    #[cli(key)]
    /// Virtual Router Identifier, 1 to 255; the key.
    pub vrid: u8,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[cli(topic = VrrpVirtualAddress, words = "virtual-address")]
    /// Virtual addresses (IPv4 and/or IPv6), held by the Active router.
    pub virtual_addresses: Vec<IpAddr>,
    #[serde(default = "priority_default")]
    #[cli(topic = VrrpPriority, words = "priority")]
    /// Priority 1 to 254 (255, the address owner, is not supported).
    pub priority: u8,
    #[serde(default)]
    #[cli(topic = VrrpPreempt, words = "preempt")]
    /// Whether this router takes over from a lower-priority Active.
    pub preempt: VrrpPreempt,
    #[serde(default)]
    #[cli(topic = VrrpPreempt, words = "preempt-delay")]
    /// Seconds a Backup waits after start before it may preempt, 0 to 3600.
    pub preempt_delay: u16,
    #[serde(default = "interval_default")]
    #[cli(topic = VrrpAdvertisementInterval, words = "advertisement-interval")]
    /// Advertisement interval in centiseconds, 1 to 4095.
    pub advertisement_interval: u16,
    #[serde(default)]
    #[cli(topic = VrrpAcceptMode, words = "accept-mode")]
    /// Accept packets addressed to the virtual addresses while Active (off:
    /// `nos-interfaced` drops them, except Neighbor Discovery).
    pub accept_mode: bool,
    #[serde(default)]
    #[cli(topic = VrrpTrack, words = "track interface")]
    /// Interfaces whose loss lowers the priority.
    pub track_interfaces: Vec<VrrpTrackInterface>,
    #[serde(default)]
    #[cli(topic = VrrpTrack, words = "track bfd")]
    /// BFD sessions whose loss lowers the priority.
    pub track_bfd: Vec<VrrpTrackBfd>,
    #[serde(default)]
    #[cli(topic = VrrpShutdown, words = "shutdown")]
    /// Administratively stopped: never Active, no advertisements.
    pub shutdown: bool,
}

fn priority_default() -> u8 {
    PRIORITY_DEFAULT
}

fn interval_default() -> u16 {
    ADVERTISEMENT_INTERVAL_DEFAULT
}

impl Default for VrrpGroup {
    fn default() -> Self {
        Self {
            vrid: 0,
            virtual_addresses: Vec::new(),
            priority: PRIORITY_DEFAULT,
            preempt: VrrpPreempt::Enabled,
            preempt_delay: 0,
            advertisement_interval: ADVERTISEMENT_INTERVAL_DEFAULT,
            accept_mode: false,
            track_interfaces: Vec::new(),
            track_bfd: Vec::new(),
            shutdown: false,
        }
    }
}

impl VrrpGroup {
    /// Priority after the tripped tracks (`down_interfaces`, `down_bfd`),
    /// never below 1 (0 is reserved for "Active is leaving").
    #[must_use]
    pub fn effective_priority(
        &self,
        interface_down: impl Fn(&str) -> bool,
        bfd_down: impl Fn(IpAddr) -> bool,
    ) -> u8 {
        let dec: u32 = self
            .track_interfaces
            .iter()
            .filter(|t| interface_down(&t.interface))
            .map(|t| u32::from(t.decrement))
            .chain(
                self.track_bfd
                    .iter()
                    .filter(|t| bfd_down(t.remote_address))
                    .map(|t| u32::from(t.decrement)),
            )
            .sum();
        u8::try_from(u32::from(self.priority).saturating_sub(dec).max(1)).unwrap_or(1)
    }
}

/// Where a group is configured.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VrrpAttach {
    /// `interface <name> vrrp-group`: the device `<name>`.
    Interface(String),
    /// `interface <name> subinterface <tag> vrrp-group`: `<name>` (tag 0) or
    /// `<name>.<tag>`.
    Subinterface {
        /// Parent interface.
        interface: String,
        /// VLAN tag.
        tag: u16,
    },
    /// `broadcast-domain <name> vrrp-group`: the domain's bridge (SVI).
    BroadcastDomain(String),
}

impl VrrpAttach {
    /// The kernel device, when it follows from the config alone (a bridge's
    /// `br<id>` belongs to `nos-interfaced`'s registry: `None`).
    #[must_use]
    pub fn device(&self) -> Option<String> {
        match self {
            Self::Interface(n)
            | Self::Subinterface {
                interface: n,
                tag: 0,
            } => Some(n.clone()),
            Self::Subinterface { interface, tag } => Some(format!("{interface}.{tag}")),
            Self::BroadcastDomain(_) => None,
        }
    }
}

impl std::fmt::Display for VrrpAttach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Interface(n) => write!(f, "{n}"),
            Self::Subinterface { interface, tag } => write!(f, "{interface}.{tag}"),
            Self::BroadcastDomain(n) => write!(f, "broadcast-domain {n}"),
        }
    }
}

/// One virtual router: a group's addresses of one family on one link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualRouter {
    /// Where it is configured.
    pub attach: VrrpAttach,
    /// IPv6 (`VRRPv3` over IPv6) rather than IPv4.
    pub v6: bool,
    /// The group (both families' settings).
    pub group: VrrpGroup,
    /// This family's virtual addresses, in config order.
    pub addresses: Vec<IpAddr>,
    /// The attach point's routing table (VRF).
    pub routing_table: Option<String>,
    /// The attach point's own addresses.
    pub own: Vec<InterfaceAddress>,
}

impl VirtualRouter {
    /// RFC 9568 s7.3 virtual router MAC: `00:00:5e:00:01:<vrid>` (IPv4),
    /// `00:00:5e:00:02:<vrid>` (IPv6).
    #[must_use]
    pub fn vmac(&self) -> [u8; 6] {
        vmac(self.group.vrid, self.v6)
    }

    /// The identity `PushVrrpActive` carries.
    #[must_use]
    pub fn id(&self) -> VrrpRouterId {
        VrrpRouterId {
            attach: self.attach.clone(),
            vrid: self.group.vrid,
            v6: self.v6,
        }
    }
}

/// RFC 9568 s7.3 virtual router MAC.
#[must_use]
pub fn vmac(vrid: u8, v6: bool) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, if v6 { 0x02 } else { 0x01 }, vrid]
}

/// The macvlan `nos-interfaced` creates for one virtual router:
/// `vr<4|6><vrid hex>-<parent ifindex hex>`, at most 14 bytes (`IFNAMSIZ`).
#[must_use]
pub fn macvlan_name(parent_ifindex: u32, vrid: u8, v6: bool) -> String {
    format!("vr{}{vrid:02x}-{parent_ifindex:x}", if v6 { 6 } else { 4 })
}

/// One virtual router's identity on the wire (`PushVrrpActive`).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VrrpRouterId {
    /// Where the group is configured.
    pub attach: VrrpAttach,
    /// Virtual Router Identifier.
    pub vrid: u8,
    /// The IPv6 virtual router (else IPv4).
    pub v6: bool,
}

/// Every virtual router of the config, one per (group, family with at least
/// one address), skipping `shutdown` groups. Port-aggregate subinterfaces
/// carry none (refused at commit).
#[must_use]
pub fn virtual_routers(cfg: &Config) -> Vec<VirtualRouter> {
    let mut out = Vec::new();
    let mut push = |attach: VrrpAttach,
                    groups: &[VrrpGroup],
                    rt: &Option<String>,
                    own: &[InterfaceAddress]| {
        for g in groups.iter().filter(|g| !g.shutdown) {
            for v6 in [false, true] {
                let addresses: Vec<IpAddr> = g
                    .virtual_addresses
                    .iter()
                    .copied()
                    .filter(|a| a.is_ipv6() == v6)
                    .collect();
                if !addresses.is_empty() {
                    out.push(VirtualRouter {
                        attach: attach.clone(),
                        v6,
                        group: g.clone(),
                        addresses,
                        routing_table: rt.clone(),
                        own: own.to_vec(),
                    });
                }
            }
        }
    };
    for i in &cfg.interfaces {
        let tag0 = i.subinterfaces.iter().find(|s| s.tag == 0);
        let rt = i
            .routing_table
            .clone()
            .or_else(|| tag0.and_then(|s| s.routing_table.clone()));
        let own: Vec<InterfaceAddress> = i
            .addresses
            .iter()
            .chain(tag0.map(|s| s.addresses.as_slice()).unwrap_or_default())
            .cloned()
            .collect();
        push(
            VrrpAttach::Interface(i.name.clone()),
            &i.vrrp_groups,
            &rt,
            &own,
        );
        for s in &i.subinterfaces {
            push(
                VrrpAttach::Subinterface {
                    interface: i.name.clone(),
                    tag: s.tag,
                },
                &s.vrrp_groups,
                &s.routing_table,
                &s.addresses,
            );
        }
    }
    for d in &cfg.broadcast_domains {
        push(
            VrrpAttach::BroadcastDomain(d.name.clone()),
            &d.vrrp_groups,
            &d.routing_table,
            &d.addresses,
        );
    }
    out
}

/// The anycast gateway MAC a domain's SVI bridge takes: the domain's own,
/// else the system-wide one, else none (the bridge keeps its random MAC).
#[must_use]
pub fn effective_anycast_mac(cfg: &Config, domain: &str) -> Option<[u8; 6]> {
    let d = cfg.broadcast_domains.iter().find(|d| d.name == domain)?;
    d.anycast_gateway_mac
        .or(cfg.anycast_gateway_mac)
        .map(|m| m.bytes())
}

/// An anycast gateway MAC must be one full, unicast, non-zero address
/// outside the VRRP virtual router ranges.
pub(crate) fn valid_anycast_mac(m: Option<&MacMatch>) -> garde::Result {
    let Some(m) = m else { return Ok(()) };
    let b = m.bytes();
    if m.prefix_len() != 48 {
        return Err(garde::Error::new(
            "anycast-gateway-mac must be one address, not a prefix",
        ));
    }
    if b[0] & 1 == 1 {
        return Err(garde::Error::new(
            "anycast-gateway-mac must be a unicast address",
        ));
    }
    if b == [0; 6] {
        return Err(garde::Error::new(
            "anycast-gateway-mac must not be all zero",
        ));
    }
    if b[..4] == [0x00, 0x00, 0x5e, 0x00] && matches!(b[4], 1 | 2) {
        return Err(garde::Error::new(
            "anycast-gateway-mac must not be a VRRP virtual router MAC (00:00:5e:00:01:xx, 00:00:5e:00:02:xx)",
        ));
    }
    Ok(())
}

/// Every whole-config VRRP rule (see the module doc).
pub(crate) fn valid_vrrp(cfg: &Config) -> garde::Result {
    let err = |m: String| Err(garde::Error::new(m));
    for a in &cfg.port_aggregates {
        if a.subinterfaces.iter().any(|s| !s.vrrp_groups.is_empty()) {
            return err(format!(
                "port aggregate {}: vrrp-group is not supported on a port-aggregate subinterface",
                a.name
            ));
        }
    }
    for d in &cfg.broadcast_domains {
        if !d.vrrp_groups.is_empty() && effective_anycast_mac(cfg, &d.name).is_some() {
            return err(format!(
                "broadcast domain {}: anycast-gateway-mac and vrrp-group exclude each other on one domain",
                d.name
            ));
        }
    }
    // Groups by attach point, all of them (shutdown ones too).
    let mut all: Vec<(VrrpAttach, &[VrrpGroup], &[InterfaceAddress], bool)> = Vec::new();
    for i in &cfg.interfaces {
        let tag0 = i.subinterfaces.iter().find(|s| s.tag == 0);
        let own: &[InterfaceAddress] = if i.addresses.is_empty() {
            tag0.map(|s| s.addresses.as_slice()).unwrap_or_default()
        } else {
            &i.addresses
        };
        let l3 = i.routing_table.is_some() || tag0.is_some_and(|s| s.routing_table.is_some());
        all.push((
            VrrpAttach::Interface(i.name.clone()),
            &i.vrrp_groups,
            own,
            l3,
        ));
        for s in &i.subinterfaces {
            all.push((
                VrrpAttach::Subinterface {
                    interface: i.name.clone(),
                    tag: s.tag,
                },
                &s.vrrp_groups,
                &s.addresses,
                s.routing_table.is_some(),
            ));
        }
    }
    for d in &cfg.broadcast_domains {
        all.push((
            VrrpAttach::BroadcastDomain(d.name.clone()),
            &d.vrrp_groups,
            &d.addresses,
            d.routing_table.is_some(),
        ));
    }
    let mut seen: Vec<(String, u8)> = Vec::new();
    for (attach, groups, own, l3) in &all {
        for g in *groups {
            check_group(cfg, attach, g, own, *l3)?;
            // Interface-level and tag 0 share one device: one vrid each.
            if let Some(dev) = attach.device() {
                if seen.contains(&(dev.clone(), g.vrid)) {
                    return err(format!(
                        "{attach} vrrp-group {}: the vrid is already used on device {dev}",
                        g.vrid
                    ));
                }
                seen.push((dev, g.vrid));
            }
        }
    }
    Ok(())
}

fn check_group(
    cfg: &Config,
    attach: &VrrpAttach,
    g: &VrrpGroup,
    own: &[InterfaceAddress],
    l3: bool,
) -> garde::Result {
    let err = |m: &str| {
        Err(garde::Error::new(format!(
            "{attach} vrrp-group {}: {m}",
            g.vrid
        )))
    };
    if g.vrid == 0 {
        return err("vrid must be between 1 and 255");
    }
    if !l3 {
        return err("needs a routing-table on the same attach point");
    }
    if g.priority == 0 || g.priority == 255 {
        return err(
            "priority must be between 1 and 254 (255, the address owner, is not supported)",
        );
    }
    if g.advertisement_interval == 0 || g.advertisement_interval > ADVERTISEMENT_INTERVAL_MAX {
        return err("advertisement-interval must be between 1 and 4095 centiseconds");
    }
    if g.preempt_delay > PREEMPT_DELAY_MAX {
        return err("preempt-delay must be at most 3600 seconds");
    }
    if g.virtual_addresses.is_empty() {
        return err("needs at least one virtual-address");
    }
    for (i, a) in g.virtual_addresses.iter().enumerate() {
        if g.virtual_addresses[..i].contains(a) {
            return err(&format!("virtual-address {a} is repeated"));
        }
        if a.is_unspecified() || a.is_multicast() || a.is_loopback() {
            return err(&format!("virtual-address {a} must be a unicast address"));
        }
        if own.iter().any(|o| o.address.addr() == *a) {
            return err(&format!(
                "virtual-address {a} is an address of the device (the address owner, priority 255, is not supported)"
            ));
        }
    }
    if g.virtual_addresses.iter().any(IpAddr::is_ipv4)
        && !own.iter().any(|o| o.address.addr().is_ipv4())
    {
        return err("an IPv4 virtual-address needs an IPv4 address on the same attach point");
    }
    for t in &g.track_interfaces {
        if !(1..=254).contains(&t.decrement) {
            return err("track decrement must be between 1 and 254");
        }
        let (base, _) = t.interface.split_once('.').unwrap_or((&t.interface, ""));
        if !cfg.interfaces.iter().any(|i| i.name == base) {
            return err(&format!("tracked interface {} does not exist", t.interface));
        }
    }
    for t in &g.track_bfd {
        if !(1..=254).contains(&t.decrement) {
            return err("track decrement must be between 1 and 254");
        }
        if !cfg.bfd_profiles.iter().any(|p| p.name == t.profile) {
            return err(&format!("bfd profile '{}' does not exist", t.profile));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{BfdProfile, BroadcastDomain, Interface, RoutingTable, Subinterface};

    fn addr(s: &str) -> InterfaceAddress {
        InterfaceAddress {
            address: s.parse().unwrap(),
            label: None,
        }
    }

    fn group(vrid: u8, vips: &[&str]) -> VrrpGroup {
        VrrpGroup {
            vrid,
            virtual_addresses: vips.iter().map(|v| v.parse().unwrap()).collect(),
            ..Default::default()
        }
    }

    fn cfg_with(groups: Vec<VrrpGroup>) -> Config {
        Config {
            routing_tables: vec![RoutingTable {
                name: "rt".into(),
                ..Default::default()
            }],
            interfaces: vec![
                Interface {
                    name: "eth1".into(),
                    subinterfaces: vec![Subinterface {
                        tag: 10,
                        routing_table: Some("rt".into()),
                        addresses: vec![addr("10.0.0.2/24"), addr("2001:db8::2/64")],
                        vrrp_groups: groups,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                Interface {
                    name: "eth2".into(),
                    ..Default::default()
                },
            ],
            bfd_profiles: vec![BfdProfile {
                name: "fast".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn ok(c: &Config) -> Result<(), String> {
        valid_vrrp(c).map_err(|e| e.to_string())
    }

    #[test]
    fn defaults_and_serde_defaults_agree() {
        let g: VrrpGroup = serde_json::from_str(r#"{"vrid":7}"#).unwrap();
        assert_eq!(
            g,
            VrrpGroup {
                vrid: 7,
                ..Default::default()
            }
        );
        assert_eq!((g.priority, g.advertisement_interval), (100, 100));
        assert_eq!(g.preempt, VrrpPreempt::Enabled);
    }

    #[test]
    fn a_plain_group_validates() {
        ok(&cfg_with(vec![group(1, &["10.0.0.1", "2001:db8::1"])])).unwrap();
    }

    #[test]
    fn group_rules() {
        let bad = |f: &dyn Fn(&mut VrrpGroup), want: &str| {
            let mut g = group(1, &["10.0.0.1"]);
            f(&mut g);
            let e = ok(&cfg_with(vec![g])).unwrap_err();
            assert!(e.contains(want), "{e}");
        };
        bad(&|g| g.vrid = 0, "vrid");
        bad(&|g| g.priority = 255, "address owner");
        bad(&|g| g.priority = 0, "priority");
        bad(&|g| g.advertisement_interval = 0, "advertisement-interval");
        bad(
            &|g| g.advertisement_interval = 4096,
            "advertisement-interval",
        );
        bad(&|g| g.preempt_delay = 3601, "preempt-delay");
        bad(&|g| g.virtual_addresses.clear(), "at least one");
        bad(
            &|g| g.virtual_addresses.push("10.0.0.1".parse().unwrap()),
            "repeated",
        );
        bad(
            &|g| g.virtual_addresses = vec!["224.0.0.1".parse().unwrap()],
            "unicast",
        );
        bad(
            &|g| g.virtual_addresses = vec!["10.0.0.2".parse().unwrap()],
            "address owner",
        );
        bad(
            &|g| {
                g.track_interfaces.push(VrrpTrackInterface {
                    interface: "eth9".into(),
                    decrement: 10,
                });
            },
            "does not exist",
        );
        bad(
            &|g| {
                g.track_interfaces.push(VrrpTrackInterface {
                    interface: "eth2".into(),
                    decrement: 0,
                });
            },
            "decrement",
        );
        bad(
            &|g| {
                g.track_bfd.push(VrrpTrackBfd {
                    remote_address: "10.0.0.9".parse().unwrap(),
                    profile: "nope".into(),
                    decrement: 10,
                });
            },
            "bfd profile",
        );
        bad(
            &|g| {
                g.track_bfd.push(VrrpTrackBfd {
                    remote_address: "10.0.0.9".parse().unwrap(),
                    profile: "fast".into(),
                    decrement: 255,
                });
            },
            "decrement",
        );
        let mut g = group(1, &["10.0.0.1"]);
        g.track_interfaces.push(VrrpTrackInterface {
            interface: "eth2.5".into(),
            decrement: 10,
        });
        g.track_bfd.push(VrrpTrackBfd {
            remote_address: "10.0.0.9".parse().unwrap(),
            profile: "fast".into(),
            decrement: 10,
        });
        ok(&cfg_with(vec![g])).unwrap();
    }

    #[test]
    fn ipv4_needs_an_ipv4_address_and_l3_needs_a_table() {
        let mut c = cfg_with(vec![group(1, &["10.0.0.1"])]);
        c.interfaces[0].subinterfaces[0].addresses = vec![addr("2001:db8::2/64")];
        assert!(ok(&c).unwrap_err().contains("IPv4 address"));
        // IPv6 only uses the link-local: no address needed.
        c.interfaces[0].subinterfaces[0].vrrp_groups = vec![group(1, &["2001:db8::1"])];
        ok(&c).unwrap();
        c.interfaces[0].subinterfaces[0].routing_table = None;
        assert!(ok(&c).unwrap_err().contains("routing-table"));
    }

    #[test]
    fn interface_level_and_tag_zero_share_the_device() {
        let mut c = cfg_with(vec![]);
        c.interfaces[1].subinterfaces = vec![Subinterface {
            tag: 0,
            routing_table: Some("rt".into()),
            addresses: vec![addr("10.1.0.2/24")],
            vrrp_groups: vec![group(3, &["10.1.0.1"])],
            ..Default::default()
        }];
        c.interfaces[1].vrrp_groups = vec![group(3, &["10.1.0.3"])];
        assert!(ok(&c).unwrap_err().contains("already used on device eth2"));
        c.interfaces[1].vrrp_groups[0].vrid = 4;
        ok(&c).unwrap();
        let vrs = virtual_routers(&c);
        let v = vrs
            .iter()
            .find(|v| v.attach == VrrpAttach::Interface("eth2".into()))
            .unwrap();
        assert_eq!(v.routing_table.as_deref(), Some("rt"));
        assert_eq!(v.own, vec![addr("10.1.0.2/24")]);
    }

    #[test]
    fn port_aggregate_subinterfaces_refuse_groups() {
        let mut c = cfg_with(vec![]);
        c.port_aggregates.push(crate::schema::PortAggregate {
            name: "pa".into(),
            subinterfaces: vec![Subinterface {
                vrrp_groups: vec![group(1, &["10.0.0.1"])],
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(ok(&c).unwrap_err().contains("port-aggregate"));
    }

    fn domain_cfg(dmac: Option<&str>, sysmac: Option<&str>, groups: Vec<VrrpGroup>) -> Config {
        Config {
            routing_tables: vec![RoutingTable {
                name: "rt".into(),
                ..Default::default()
            }],
            broadcast_domains: vec![BroadcastDomain {
                name: "d".into(),
                routing_table: Some("rt".into()),
                addresses: vec![addr("10.2.0.2/24")],
                anycast_gateway_mac: dmac.map(|m| m.parse().unwrap()),
                vrrp_groups: groups,
                ..Default::default()
            }],
            anycast_gateway_mac: sysmac.map(|m| m.parse().unwrap()),
            ..Default::default()
        }
    }

    #[test]
    fn anycast_and_vrrp_exclude_each_other_on_one_domain() {
        let g = || vec![group(1, &["10.2.0.1"])];
        ok(&domain_cfg(None, None, g())).unwrap();
        for c in [
            domain_cfg(Some("02:00:00:00:00:01"), None, g()),
            domain_cfg(None, Some("02:00:00:00:00:01"), g()),
        ] {
            assert!(ok(&c).unwrap_err().contains("exclude each other"));
        }
        let c = domain_cfg(None, None, g());
        assert_eq!(virtual_routers(&c).len(), 1);
        assert_eq!(virtual_routers(&c)[0].attach.device(), None);
    }

    #[test]
    fn effective_anycast_mac_prefers_the_domain() {
        let c = domain_cfg(Some("02:00:00:00:00:01"), Some("02:00:00:00:00:02"), vec![]);
        assert_eq!(effective_anycast_mac(&c, "d"), Some([2, 0, 0, 0, 0, 1]));
        let c = domain_cfg(None, Some("02:00:00:00:00:02"), vec![]);
        assert_eq!(effective_anycast_mac(&c, "d"), Some([2, 0, 0, 0, 0, 2]));
        assert_eq!(effective_anycast_mac(&c, "nope"), None);
        let c = domain_cfg(None, None, vec![]);
        assert_eq!(effective_anycast_mac(&c, "d"), None);
    }

    #[test]
    fn anycast_mac_rules() {
        let v = |s: &str| valid_anycast_mac(Some(&s.parse().unwrap())).is_ok();
        assert!(v("02:00:00:00:00:01"));
        assert!(v("00:00:5e:00:03:01"));
        assert!(!v("02:00:00:00:00:00/24"));
        assert!(!v("01:00:5e:00:00:01"));
        assert!(!v("00:00:00:00:00:00"));
        assert!(!v("00:00:5e:00:01:07"));
        assert!(!v("00:00:5e:00:02:07"));
        assert!(valid_anycast_mac(None).is_ok());
    }

    #[test]
    fn virtual_routers_split_families_and_skip_shutdown() {
        let mut g2 = group(2, &["10.0.0.5"]);
        g2.shutdown = true;
        let c = cfg_with(vec![group(1, &["10.0.0.1", "2001:db8::1", "10.0.0.3"]), g2]);
        let vrs = virtual_routers(&c);
        assert_eq!(vrs.len(), 2);
        assert!(!vrs[0].v6 && vrs[1].v6);
        assert_eq!(vrs[0].addresses.len(), 2);
        assert_eq!(vrs[0].vmac(), [0, 0, 0x5e, 0, 1, 1]);
        assert_eq!(vrs[1].vmac(), [0, 0, 0x5e, 0, 2, 1]);
        assert_eq!(vrs[0].attach.device().as_deref(), Some("eth1.10"));
        assert!(vrs[1].id().v6);
        assert_eq!(vrs[0].attach.to_string(), "eth1.10");
    }

    #[test]
    fn device_and_display() {
        let s0 = VrrpAttach::Subinterface {
            interface: "eth1".into(),
            tag: 0,
        };
        assert_eq!(s0.device().as_deref(), Some("eth1"));
        assert_eq!(VrrpAttach::Interface("e".into()).to_string(), "e");
        assert_eq!(
            VrrpAttach::BroadcastDomain("d".into()).to_string(),
            "broadcast-domain d"
        );
    }

    #[test]
    fn macvlan_names_fit_ifnamsiz() {
        assert_eq!(macvlan_name(0x1234, 7, false), "vr407-1234");
        let long = macvlan_name(u32::MAX, 255, true);
        assert_eq!(long, "vr6ff-ffffffff");
        assert!(long.len() < 16);
    }

    #[test]
    fn effective_priority_floors_at_one() {
        let mut g = group(1, &["10.0.0.1"]);
        g.priority = 100;
        g.track_interfaces.push(VrrpTrackInterface {
            interface: "eth2".into(),
            decrement: 30,
        });
        g.track_bfd.push(VrrpTrackBfd {
            remote_address: "10.0.0.9".parse().unwrap(),
            profile: "fast".into(),
            decrement: 90,
        });
        assert_eq!(g.effective_priority(|_| false, |_| false), 100);
        assert_eq!(g.effective_priority(|i| i == "eth2", |_| false), 70);
        assert_eq!(g.effective_priority(|_| true, |_| true), 1);
        assert_eq!(VrrpTrackBfd::default().decrement, 0);
    }
}
