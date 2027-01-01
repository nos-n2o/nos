use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::Ipv6Addr;

use nos_proto::{
    loopback_table_name, Config, ErrDisableSource, InterfaceAddress, L3Settings,
    LacpAggregateConversations, LacpAggregateEsi, LacpPortAlgorithm, MacLimitAction,
    PortAggregateMode, StpMode, StpPortAssignment, StpPortState, VlanTag,
};
use tracing::{debug, trace, warn};

use crate::dhcp::DhcpLeases;
use crate::driver::steering::{conversations_of, SteeringState};
use crate::driver::vrrp::VrrpSpec;
use crate::driver::{BridgePortRef, InterfaceDriver};
use nos_proto::schema::VrrpRouterId;

/// The kernel L3 sysctls of every configured interface, once per resync (#1536).
async fn apply_l3(driver: &dyn InterfaceDriver, by_name: &HashMap<String, InterfaceState>) {
    let all: Vec<&InterfaceState> = by_name.values().collect();
    if let Err(e) = driver.apply_l3_settings(&all).await {
        warn!(error = %e, "failed to apply l3 settings");
    }
}

/// One subinterface's desired state, mirroring `nos_proto::Subinterface`.
/// `tag == 0` is the untagged/native case, applied directly to the physical
/// (or loopback) link; `1..=4094` is realized as its own
/// `<interface>.<tag>` kernel sub-interface.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SubinterfaceState {
    pub tag: u16,
    pub addresses: Vec<InterfaceAddress>,
    pub routing_table: Option<String>,
    /// Configured per-subinterface MTU override; `None` follows the parent.
    pub mtu: Option<u32>,
    /// This subinterface's own kernel device's observed IPv6 link-local
    /// address — see `nos_proto::SubinterfaceStatus.link_local_address`'s
    /// doc comment. Queried via `driver.link_local_address` after `apply`,
    /// against the same kernel device name `apply`/`reconcile_addresses`
    /// use (the physical interface itself for `tag == 0`, else
    /// `<interface>.<tag>`).
    pub link_local_address: Option<Ipv6Addr>,
    /// Kernel L3 sysctls of the `<interface>.<tag>` device (tag > 0).
    pub l3: L3Settings,
    /// Admin down (`shutdown`): the link is written down.
    pub shutdown: bool,
    /// Configured description (the kernel alias on a physical link).
    pub description: Option<String>,
    /// With a `dhcp-client`: its leases (#2068).
    pub dhcp: Option<DhcpLeases>,
}

/// A `BroadcastDomain`'s desired state, mirroring `nos_proto::BroadcastDomain`
/// — same flat L3 shape as a loopback `Interface`, since a domain's own
/// bridge has no VLAN/tag concept of its own.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)] // each bool is an independent config flag
pub struct BroadcastDomainState {
    pub name: String,
    /// Configured description, the bridge's kernel alias.
    pub description: Option<String>,
    pub addresses: Vec<InterfaceAddress>,
    pub routing_table: Option<String>,
    /// The real kernel bridge device name, filled in from
    /// `driver.ensure_broadcast_domain`'s return value after construction —
    /// `None` on the value passed *into* that call (the driver is what
    /// determines it), `Some` once known.
    pub bridge_name: Option<String>,
    /// This domain's own bridge device's observed IPv6 link-local address —
    /// see `SubinterfaceState.link_local_address`'s doc comment. `None`
    /// until `bridge_name` itself is known (queried against it once it is).
    pub link_local_address: Option<Ipv6Addr>,
    /// The bridge's observed kernel MTU (`driver.bridge_mtu`); `None` until known.
    pub mtu: Option<u32>,
    /// The domain declares inner VLANs (Q-in-VNI, #1589): its bridge is
    /// VLAN-aware (`vlan_filtering 1`, no default PVID).
    pub vlan_aware: bool,
    /// `igmp-snooping` (#1576); the kernel flag is `igmp_snooping || mld_snooping`.
    pub igmp_snooping: bool,
    /// `mld-snooping`.
    pub mld_snooping: bool,
    /// `multicast-querier`.
    pub multicast_querier: bool,
    /// Resolved IGMP version (unset is the kernel default 2).
    pub igmp_version: u8,
    /// Resolved MLD version (unset is the kernel default 1).
    pub mld_version: u8,
    /// The effective anycast gateway MAC (#1748): set on the bridge in place.
    /// `None` leaves the bridge's own MAC.
    pub anycast_mac: Option<[u8; 6]>,
    /// `multicast igmp|mld` (#1827): `nos-mrouted` is the router of the
    /// SVI, so the bridge device is a permanent multicast router port and
    /// receives every report (the #1827 spike: else MLD reports stop at the
    /// bridge once a querier exists).
    pub mcast_router: bool,
}

/// What spanning tree wants of one port (an interface or an aggregate): the
/// fail-safe applies exactly while `on`, and `states` is the last state
/// `nos-stpd` pushed per broadcast domain (absent = still blocking).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StpPorts {
    pub on: bool,
    /// BPDU guard shut the port (`SetErrDisabled`): the link stays down.
    pub err_disabled: bool,
    /// Names of the sources holding the port err-disabled (status).
    pub err_sources: Vec<String>,
    /// Config `shutdown` of the parent link (#1734): it stays down like an
    /// err-disabled port, and its sub-links are not raised.
    pub shutdown: bool,
    pub states: HashMap<String, StpPortState>,
}

/// One interface's desired state, as reconciled from the running config.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InterfaceState {
    pub name: String,
    /// Populated only for a loopback interface (flat L3 config, unchanged);
    /// empty for every other interface, whose L3 config lives in
    /// `subinterfaces` instead — schema validation already guarantees this
    /// split (`valid_addressing_split`).
    pub addresses: Vec<InterfaceAddress>,
    pub routing_table: Option<String>,
    /// The raw `Interface.switching_profile` name, same shape as
    /// `routing_table` — for status display.
    pub switching_profile: Option<String>,
    /// `switching_profile` resolved to its `SwitchingProfile`'s member
    /// list — pure local config, unlike `routing_table`'s VRF name, so no
    /// cross-daemon IPC is needed to resolve it here; the driver interprets
    /// each `(domain, tag)` pair directly. Empty if `switching_profile` is
    /// unset (or names a profile that doesn't exist, which commit-time
    /// validation already prevents).
    pub switching_profile_members: Vec<(String, VlanTag)>,
    /// `(domain, tag, inner VLANs)` of the members that declare inner VLANs
    /// (#1589); the bridge-port VLAN table the driver keeps on that port.
    pub member_inner_vlans: Vec<(String, VlanTag, Vec<u16>)>,
    /// `(domain, tag)` of the members that are `isolated` ports (#1855).
    pub isolated_members: Vec<(String, VlanTag)>,
    /// The raw `Interface.port_aggregate` name, same shape as
    /// `switching_profile` — resolved to a real bond device name by the
    /// driver itself (via its own port-aggregate-id registry), not here,
    /// mirroring `routing_table`'s VRF-name resolution.
    pub port_aggregate: Option<String>,
    /// Whether this interface should actually be enslaved into
    /// `port_aggregate`'s bond device right now. Always `true` when
    /// `port_aggregate` is set on a `Xor`-mode aggregate (unconditional,
    /// unchanged from before this field existed). For a `Lacp`-mode
    /// aggregate, `true` only once `nos-lacpd` has pushed this interface
    /// into `Interfaces.lacp_active_members` for it — see
    /// `Interfaces::set_lacp_active_members`. Meaningless when
    /// `port_aggregate` is `None`.
    pub port_aggregate_active: bool,
    /// The configured MTU; `None` means `driver::DEFAULT_MTU` (1500),
    /// enforced by the driver, except on a bond member, whose MTU its bond
    /// sets. A link-layer property of the physical (or loopback) interface
    /// itself, applying to every one of `subinterfaces` uniformly (a VLAN
    /// sub-link has no MTU of its own).
    pub mtu: Option<u32>,
    /// This (non-loopback) interface's per-tag L3 subinterfaces — see
    /// `SubinterfaceState`. Empty for a loopback interface.
    pub subinterfaces: Vec<SubinterfaceState>,
    /// Spanning-tree view of this interface's bridge ports.
    pub stp: StpPorts,
    /// Kernel L3 sysctls of the link itself (#1536).
    pub l3: L3Settings,
    /// Admin down (`shutdown`): the link is written down.
    pub shutdown: bool,
    /// A MACsec link (#1847): its MTU is the kernel's (parent minus the
    /// header) unless `mtu` is set, never 1500.
    pub macsec: bool,
    /// Configured description (the kernel alias on a physical link).
    pub description: Option<String>,
    /// The switching profile's per-port MAC limit (#1779).
    pub mac_limit: Option<(u32, MacLimitAction)>,
}

/// A `PortAggregate`'s desired state, mirroring `nos_proto::PortAggregate` —
/// the same config surface as a physical `InterfaceState` (no flat
/// `addresses`/`routing_table` — all L3 config lives under
/// `subinterfaces`), plus `mode`.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)] // each bool is an independent config flag
pub struct PortAggregateState {
    pub name: String,
    pub mode: PortAggregateMode,
    pub switching_profile: Option<String>,
    pub switching_profile_members: Vec<(String, VlanTag)>,
    /// `(domain, tag, inner VLANs)` of the members that declare inner VLANs
    /// (#1589); the bridge-port VLAN table the driver keeps on that port.
    pub member_inner_vlans: Vec<(String, VlanTag, Vec<u16>)>,
    /// `(domain, tag)` of the members that are `isolated` ports (#1855).
    pub isolated_members: Vec<(String, VlanTag)>,
    pub mtu: Option<u32>,
    pub subinterfaces: Vec<SubinterfaceState>,
    /// The real kernel bond device name, filled in from
    /// `driver.ensure_port_aggregate`'s return value after construction —
    /// mirrors `BroadcastDomainState.bridge_name`.
    pub bond_name: Option<String>,
    /// This bond's own kernel device's observed IPv6 link-local address —
    /// see `SubinterfaceState.link_local_address`'s doc comment. `None`
    /// until `bond_name` itself is known.
    pub link_local_address: Option<Ipv6Addr>,
    /// `PortAggregate.bfd` is set: a member is only enslaved while
    /// `nos-bfdd` reports its micro-BFD session Up (`bfd_up_members`).
    pub bfd: bool,
    /// `lacp-port-algorithm s-vlan`: conversations are S-VLAN ids (#895).
    pub s_vlan: bool,
    /// Spanning-tree view of this aggregate's bridge ports.
    pub stp: StpPorts,
    /// `PortAggregate.esi_auto` (#1545).
    pub esi_auto: bool,
    /// The ESI `nos-lacpd` last pushed; always `None` unless `esi_auto`.
    pub derived_esi: Option<String>,
    /// Admin down (`shutdown`): the link is written down.
    pub shutdown: bool,
    /// Configured description (the kernel alias on a physical link).
    pub description: Option<String>,
    /// The switching profile's per-port MAC limit (#1779).
    pub mac_limit: Option<(u32, MacLimitAction)>,
}

/// What `Interfaces::adopt_pushed` found changed under a resync.
#[derive(Debug, Default)]
pub struct Adopted {
    pub interfaces: Vec<InterfaceState>,
    pub aggregates: Vec<PortAggregateState>,
    pub stp_writes: Vec<(BridgePortRef, StpPortState)>,
}

/// Every configured interface's desired state, rebuilt wholesale on every
/// resync (see `crate::reconcile`) — mirrors `nos-rib`'s `Rib`.
#[derive(Debug, Clone, Default)]
pub struct Interfaces {
    by_name: HashMap<String, InterfaceState>,
    /// Every `BroadcastDomain`'s desired state as of the last resync —
    /// queryable over IPC (`InterfaceRequest::GetBroadcastDomain`), mirrors
    /// `by_name`'s role for interfaces.
    by_domain: HashMap<String, BroadcastDomainState>,
    /// Every `BroadcastDomain` name configured as of the last resync —
    /// tracked so the next resync can diff for domains removed from config
    /// and call `driver.remove_broadcast_domain`, the same "previous vs
    /// current, call remove for what's gone" shape `by_name` itself already
    /// uses for interfaces.
    domains: HashSet<String>,
    /// Every `PortAggregate`'s desired state as of the last resync —
    /// queryable over IPC, mirrors `by_domain`'s role for broadcast domains.
    by_port_aggregate: HashMap<String, PortAggregateState>,
    /// Every `PortAggregate` name configured as of the last resync — same
    /// removal-diffing role as `domains`.
    port_aggregates: HashSet<String>,
    /// The most recently pushed active-member set (`nos_proto::
    /// LacpAggregateMembers`) for each `Lacp`-mode `PortAggregate`, keyed by
    /// aggregate name — see `InterfaceState.port_aggregate_active`. Unlike
    /// every other field here, this is **not** rebuilt by
    /// `build_from_config` (it isn't derived from `Config` at all) —
    /// carried forward unchanged from `previous` on every ordinary resync,
    /// so an unrelated config change never reverts a negotiated bond back
    /// to "nothing enslaved". A fresh `Interfaces::new()` has an empty map,
    /// which is the deliberate fail-safe default: nothing is enslaved into
    /// a `Lacp`-mode bond until the first real push arrives.
    lacp_active_members: HashMap<String, Vec<String>>,
    /// The most recently pushed micro-BFD Up set (`InterfaceRequest::
    /// PushBfdMembers`) per aggregate with `bfd`; carried forward by
    /// `build_from_config` like `lacp_active_members`. No push = no member
    /// Up (fail closed).
    bfd_up_members: HashMap<String, Vec<String>>,
    /// The last `PushLacpConversations` per aggregate (#895); carried forward
    /// like `lacp_active_members`.
    lacp_conversations: HashMap<String, LacpAggregateConversations>,
    /// The last `PushLacpEsi` per `esi-auto` aggregate (#1545); a withdrawn
    /// ESI is absent. Dropped when the aggregate goes or `esi-auto` turns off.
    lacp_esi: HashMap<String, String>,
    /// `spanning-tree mode` is not `disabled` as of the last resync.
    stp_on: bool,
    /// The last state `nos-stpd` pushed per `(port, domain)`; carried forward
    /// by `build_from_config` like `lacp_active_members`, so a resync never
    /// resets a port the daemon has opened.
    stp_port_states: HashMap<(String, String), StpPortState>,
    /// Ports `nos-stpd` err-disabled (#320); carried forward like
    /// `stp_port_states`, so a resync never brings such a link back up.
    err_disabled: BTreeSet<(ErrDisableSource, String)>,
    /// The virtual routers of the config with their parent device (#1766).
    vrrp_specs: Vec<VrrpSpec>,
    /// The last `PushVrrpActive` (`nos-vrrpd`); carried forward like
    /// `lacp_active_members`. Empty = nothing Active (fail closed).
    vrrp_active: BTreeSet<VrrpRouterId>,
    /// The last `PushMacsec` per macsec interface (#1847); carried forward
    /// while the interface is configured, re-applied on every resync.
    macsec: BTreeMap<String, nos_proto::MacsecState>,
}

/// One bridge port under a MAC limit (#1779).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacTarget {
    pub port: BridgePortRef,
    pub domain: String,
    /// The kernel bridge of `domain`.
    pub bridge: String,
    pub limit: u32,
    pub action: MacLimitAction,
}

impl Interfaces {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<&InterfaceState> {
        self.by_name.get(name)
    }

    pub fn get_domain(&self, name: &str) -> Option<&BroadcastDomainState> {
        self.by_domain.get(name)
    }

    pub fn get_port_aggregate(&self, name: &str) -> Option<&PortAggregateState> {
        self.by_port_aggregate.get(name)
    }

    /// Every port aggregate, ordered by name — for serving an unfiltered
    /// `show port-aggregate` query.
    pub fn all_port_aggregates(&self) -> Vec<PortAggregateState> {
        let mut aggregates: Vec<PortAggregateState> =
            self.by_port_aggregate.values().cloned().collect();
        aggregates.sort_by(|a, b| a.name.cmp(&b.name));
        aggregates
    }

    /// Every interface, ordered by name — for serving an unfiltered
    /// `show interface` query.
    pub fn all(&self) -> Vec<InterfaceState> {
        let mut interfaces: Vec<InterfaceState> = self.by_name.values().cloned().collect();
        interfaces.sort_by(|a, b| a.name.cmp(&b.name));
        interfaces
    }

    /// Kernel interface name to routing table, for every interface with L3
    /// config in a table: physical links and their VLAN sub-links, bond
    /// devices and theirs, and domain bridges (SVIs).
    pub fn kernel_tables(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        let mut subs = |base: &str, subs: &[SubinterfaceState]| {
            for s in subs {
                if let Some(t) = &s.routing_table {
                    let name = if s.tag == 0 {
                        base.to_string()
                    } else {
                        format!("{base}.{}", s.tag)
                    };
                    out.insert(name, t.clone());
                }
            }
        };
        for i in self.by_name.values() {
            subs(&i.name, &i.subinterfaces);
        }
        for a in self.by_port_aggregate.values() {
            if let Some(b) = &a.bond_name {
                subs(b, &a.subinterfaces);
            }
        }
        for d in self.by_domain.values() {
            if let (Some(b), Some(t)) = (&d.bridge_name, &d.routing_table) {
                out.insert(b.clone(), t.clone());
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// Applies a fresh `nos-lacpd` push (`InterfaceRequest::PushLacpMembers`)
    /// — replaces `aggregate`'s active-member set and recomputes
    /// `port_aggregate_active` for every currently-known interface that
    /// references it, returning those interfaces' updated state so the
    /// caller can `driver.apply` them immediately rather than waiting for
    /// the next periodic resync (mirrors `nos-ribd`'s BGP-route-push
    /// immediate-apply precedent).
    pub fn set_lacp_active_members(
        &mut self,
        aggregate: &str,
        active_members: Vec<String>,
    ) -> Vec<InterfaceState> {
        self.lacp_active_members
            .insert(aggregate.to_string(), active_members);
        self.recompute_members(aggregate)
    }

    /// Remembers a `nos-lacpd` conversation push (#895).
    pub fn set_lacp_conversations(&mut self, push: LacpAggregateConversations) {
        self.lacp_conversations.insert(push.aggregate.clone(), push);
    }

    /// Remembers a `nos-lacpd` derived-ESI push (#1545). Ignored unless the
    /// aggregate has `esi-auto`, so a stale push never shows.
    pub fn set_lacp_esi(&mut self, push: LacpAggregateEsi) {
        let Some(agg) = self.by_port_aggregate.get_mut(&push.aggregate) else {
            return;
        };
        if !agg.esi_auto {
            return;
        }
        agg.derived_esi.clone_from(&push.esi);
        match push.esi {
            Some(esi) => self.lacp_esi.insert(push.aggregate, esi),
            None => self.lacp_esi.remove(&push.aggregate),
        };
    }

    /// The steering `aggregate` should have right now: the pushed masks of the
    /// links that are enslaved (a redirect to a member the bond does not hold
    /// would black-hole, 802.1AX 6.2.7), nothing unless it is an LACP
    /// aggregate with an algorithm.
    pub fn steering_state(&self, aggregate: &str) -> SteeringState {
        let mut out = SteeringState {
            aggregate: aggregate.to_string(),
            ..SteeringState::default()
        };
        let (Some(agg), Some(push)) = (
            self.by_port_aggregate.get(aggregate),
            self.lacp_conversations.get(aggregate),
        ) else {
            return out;
        };
        if agg.mode != PortAggregateMode::Lacp {
            return out;
        }
        out.s_vlan = agg.s_vlan;
        out.discard_wrong = push.discard_wrong;
        out.links = push
            .links
            .iter()
            .filter(|l| {
                self.by_name
                    .get(&l.member)
                    .is_some_and(|i| i.port_aggregate_active)
            })
            .map(|l| (l.member.clone(), conversations_of(&l.mask)))
            .collect();
        out
    }

    /// Names of every configured aggregate.
    pub fn aggregate_names(&self) -> Vec<String> {
        self.by_port_aggregate.keys().cloned().collect()
    }

    /// Applies a fresh `nos-bfdd` push (`InterfaceRequest::PushBfdMembers`):
    /// same shape as `set_lacp_active_members`, over the micro-BFD Up set.
    pub fn set_bfd_up_members(
        &mut self,
        aggregate: &str,
        up_members: Vec<String>,
    ) -> Vec<InterfaceState> {
        self.bfd_up_members
            .insert(aggregate.to_string(), up_members);
        self.recompute_members(aggregate)
    }

    /// Every bridge port with a MAC limit (#1779): the port, its domain's
    /// bridge, the limit and the action. Per membership, so a trunk with two
    /// tags has two limits.
    pub fn mac_limit_targets(&self) -> Vec<MacTarget> {
        let mut out = Vec::new();
        let mut add = |name: &str,
                       aggregate: bool,
                       members: &[(String, VlanTag)],
                       l: Option<(u32, MacLimitAction)>| {
            let Some((limit, action)) = l else { return };
            for (domain, tag) in members {
                let Some(bridge) = self
                    .by_domain
                    .get(domain)
                    .and_then(|d| d.bridge_name.clone())
                else {
                    continue;
                };
                out.push(MacTarget {
                    port: BridgePortRef {
                        name: name.to_string(),
                        aggregate,
                        tag: *tag,
                    },
                    domain: domain.clone(),
                    bridge,
                    limit,
                    action,
                });
            }
        };
        for i in self.by_name.values() {
            add(&i.name, false, &i.switching_profile_members, i.mac_limit);
        }
        for a in self.by_port_aggregate.values() {
            add(&a.name, true, &a.switching_profile_members, a.mac_limit);
        }
        out
    }

    /// The bridge port `port` (an interface or an aggregate) has in `domain`,
    /// if its switching profile makes it a member.
    pub fn bridge_port(&self, port: &str, domain: &str) -> Option<BridgePortRef> {
        let (aggregate, members) = match self.by_name.get(port) {
            Some(i) => (false, &i.switching_profile_members),
            None => (
                true,
                &self.by_port_aggregate.get(port)?.switching_profile_members,
            ),
        };
        let tag = members.iter().find(|(d, _)| d == domain)?.1;
        Some(BridgePortRef {
            name: port.to_string(),
            aggregate,
            tag,
        })
    }

    /// Applies a `nos-stpd` push (`InterfaceRequest::SetStpPortStates`):
    /// remembers every state, and returns the ports to write now. Nothing to
    /// write while spanning tree is off, or for a `(port, domain)` that is not
    /// a bridge port.
    pub fn set_stp_port_states(
        &mut self,
        assignments: Vec<StpPortAssignment>,
    ) -> Vec<(BridgePortRef, StpPortState)> {
        let mut writes = Vec::new();
        for a in assignments {
            let stp = match self.by_name.get_mut(&a.port) {
                Some(i) => Some(&mut i.stp),
                None => self.by_port_aggregate.get_mut(&a.port).map(|g| &mut g.stp),
            };
            if let Some(stp) = stp {
                stp.states.insert(a.domain.clone(), a.state);
            }
            let port = self.bridge_port(&a.port, &a.domain);
            self.stp_port_states.insert((a.port, a.domain), a.state);
            if let Some(p) = port.filter(|_| self.stp_on) {
                writes.push((p, a.state));
            }
        }
        writes
    }

    /// Applies a `nos-stpd` push (`InterfaceRequest::SetErrDisabled`) and
    /// returns the updated state of the port (an interface or an aggregate)
    /// for the caller to apply at once.
    /// The sources holding `port`, for status.
    pub fn err_disable_sources(&self, port: &str) -> Vec<String> {
        self.err_disabled
            .iter()
            .filter(|(_, p)| p == port)
            .map(|(s, _)| s.name().to_string())
            .collect()
    }

    pub fn set_err_disabled(
        &mut self,
        port: &str,
        disabled: bool,
        source: ErrDisableSource,
    ) -> (Option<InterfaceState>, Option<PortAggregateState>) {
        let key = (source, port.to_string());
        if disabled {
            self.err_disabled.insert(key);
        } else {
            self.err_disabled.remove(&key);
        }
        // The link is held down while any source holds the port.
        let held = self.err_disabled.iter().any(|(_, p)| p == port);
        let sources = self.err_disable_sources(port);
        if let Some(i) = self.by_name.get_mut(port) {
            i.stp.err_disabled = held;
            i.stp.err_sources = sources;
            return (Some(i.clone()), None);
        }
        if let Some(a) = self.by_port_aggregate.get_mut(port) {
            a.stp.err_disabled = held;
            a.stp.err_sources = sources;
            return (None, Some(a.clone()));
        }
        (None, None)
    }

    /// Takes over every pushed map of `live` (the newest truth: a push only
    /// lands through the write lock) that changed while a resync was building
    /// this value, and returns what to apply again (#617). Pushes for an
    /// aggregate or port no longer configured are not adopted.
    pub fn adopt_pushed(&mut self, live: &Interfaces) -> Adopted {
        let (mut interfaces, mut aggregates) = (Vec::new(), Vec::new());
        let changed: Vec<(ErrDisableSource, String)> = self
            .err_disabled
            .symmetric_difference(&live.err_disabled)
            .cloned()
            .collect();
        for (source, port) in changed {
            let on = live.err_disabled.contains(&(source, port.clone()));
            match self.set_err_disabled(&port, on, source) {
                (Some(i), _) => interfaces.push(i),
                (_, Some(a)) => aggregates.push(a),
                _ => {}
            }
        }
        let mut touched = Vec::new();
        for (agg, members) in &live.lacp_active_members {
            if self.by_port_aggregate.contains_key(agg)
                && self.lacp_active_members.get(agg) != Some(members)
            {
                self.lacp_active_members
                    .insert(agg.clone(), members.clone());
                touched.push(agg.clone());
            }
        }
        for (agg, members) in &live.bfd_up_members {
            if self.by_port_aggregate.contains_key(agg)
                && self.bfd_up_members.get(agg) != Some(members)
            {
                self.bfd_up_members.insert(agg.clone(), members.clone());
                touched.push(agg.clone());
            }
        }
        for (agg, push) in &live.lacp_conversations {
            if self.by_port_aggregate.contains_key(agg)
                && self.lacp_conversations.get(agg) != Some(push)
            {
                self.lacp_conversations.insert(agg.clone(), push.clone());
            }
        }
        for (agg, esi) in &live.lacp_esi {
            if let Some(state) = self.by_port_aggregate.get_mut(agg)
                && state.esi_auto
                && self.lacp_esi.get(agg) != Some(esi)
            {
                state.derived_esi = Some(esi.clone());
                self.lacp_esi.insert(agg.clone(), esi.clone());
            }
        }
        self.macsec.clone_from(&live.macsec);
        if live.vrrp_active != self.vrrp_active {
            self.set_vrrp_active(live.vrrp_active.iter().cloned().collect());
        }
        touched.sort();
        touched.dedup();
        for agg in touched {
            interfaces.extend(self.recompute_members(&agg));
        }
        let assignments: Vec<StpPortAssignment> = live
            .stp_port_states
            .iter()
            .filter(|(k, s)| {
                (self.by_name.contains_key(&k.0) || self.by_port_aggregate.contains_key(&k.0))
                    && self.stp_port_states.get(*k) != Some(*s)
            })
            .map(|((port, domain), state)| StpPortAssignment {
                port: port.clone(),
                domain: domain.clone(),
                state: *state,
            })
            .collect();
        Adopted {
            interfaces,
            aggregates,
            stp_writes: self.set_stp_port_states(assignments),
        }
    }

    /// The leases of a subinterface with a `dhcp-client` (#2068).
    pub fn dhcp(&self, interface: &str, tag: u16) -> Option<&DhcpLeases> {
        let subs = match self.by_name.get(interface) {
            Some(i) => &i.subinterfaces,
            None => &self.by_port_aggregate.get(interface)?.subinterfaces,
        };
        subs.iter().find(|s| s.tag == tag)?.dhcp.as_ref()
    }

    /// The virtual routers to apply (`driver.apply_vrrp`).
    pub fn vrrp_specs(&self) -> &[VrrpSpec] {
        &self.vrrp_specs
    }

    /// Stores one link's pushed associations (#1847).
    pub fn set_macsec(&mut self, state: nos_proto::MacsecState) {
        self.macsec.insert(state.interface.clone(), state);
    }

    /// The pushed associations to apply (`driver.apply_macsec`).
    pub fn macsec_states(&self) -> Vec<nos_proto::MacsecState> {
        self.macsec.values().cloned().collect()
    }

    /// Stores `nos-vrrpd`'s Active set and returns the specs to apply now.
    pub fn set_vrrp_active(&mut self, active: Vec<VrrpRouterId>) -> Vec<VrrpSpec> {
        self.vrrp_active = active.into_iter().collect();
        for s in &mut self.vrrp_specs {
            s.active = self.vrrp_active.contains(&s.id);
        }
        self.vrrp_specs.clone()
    }

    /// Whether spanning tree is on (`spanning-tree mode` not `disabled`).
    pub fn stp_on(&self) -> bool {
        self.stp_on
    }

    /// Recomputes `port_aggregate_active` of every member of `aggregate`
    /// from both pushed sets (never from one half alone).
    fn recompute_members(&mut self, aggregate: &str) -> Vec<InterfaceState> {
        let (mode, bfd) = self
            .by_port_aggregate
            .get(aggregate)
            .map_or((PortAggregateMode::Xor, false), |a| (a.mode, a.bfd));
        let mut updated = Vec::new();
        for state in self.by_name.values_mut() {
            if state.port_aggregate.as_deref() == Some(aggregate) {
                state.port_aggregate_active = member_active(
                    mode,
                    bfd,
                    &self.lacp_active_members,
                    &self.bfd_up_members,
                    aggregate,
                    &state.name,
                );
                updated.push(state.clone());
            }
        }
        updated
    }
}

/// Ensures every configured broadcast domain's bridge through `driver`, split
/// out of `build_from_config` for length (#425).
async fn ensure_broadcast_domains(
    cfg: &Config,
    driver: &dyn InterfaceDriver,
) -> HashMap<String, BroadcastDomainState> {
    let mut by_domain = HashMap::with_capacity(cfg.broadcast_domains.len());
    for domain in &cfg.broadcast_domains {
        let mut state = BroadcastDomainState {
            name: domain.name.clone(),
            description: domain.description.clone(),
            addresses: domain.addresses.clone(),
            routing_table: domain.routing_table.clone(),
            bridge_name: None,
            link_local_address: None,
            mtu: None,
            vlan_aware: !cfg.inner_vlans(&domain.name).is_empty(),
            igmp_snooping: domain.igmp_snooping,
            mld_snooping: domain.mld_snooping,
            multicast_querier: domain.multicast_querier,
            igmp_version: domain.igmp_version.unwrap_or(2),
            mld_version: domain.mld_version.unwrap_or(1),
            anycast_mac: nos_proto::schema::vrrp::effective_anycast_mac(cfg, &domain.name),
            mcast_router: domain.multicast.igmp || domain.multicast.mld,
        };
        match driver.ensure_broadcast_domain(&state).await {
            Ok(bridge_name) => {
                state.link_local_address = driver.link_local_address(&bridge_name).await;
                state.mtu = driver.bridge_mtu(&bridge_name).await;
                state.bridge_name = Some(bridge_name);
            }
            Err(e) => {
                warn!(domain = %state.name, error = %e, evt = "failed-to-ensure-broadcast-domain-bridge", "failed to ensure broadcast domain bridge");
            }
        }
        by_domain.insert(state.name.clone(), state);
    }
    by_domain
}

/// Builds a fresh `Interfaces` from a freshly fetched `Config`, applying
/// each interface's desired state via `driver` along the way, and calling
/// `driver.remove` for every interface present in `previous` but absent
/// from `cfg` (removed from config outright). Broadcast domain bridges are
/// reconciled first, in the same pass — an interface's switching-profile
/// enslavement below resolves each bridge by name, so it must already
/// exist (or the driver treats it as the ordinary transient
/// not-ready-yet case and retries on the next resync).
#[allow(
    clippy::too_many_lines,
    reason = "one pass over domains, bonds, interfaces"
)]
pub async fn build_from_config(
    cfg: &Config,
    driver: &dyn InterfaceDriver,
    previous: &Interfaces,
) -> Interfaces {
    let stp_on = cfg.spanning_tree.mode != StpMode::Disabled;
    let port_stp = |port: &str| StpPorts {
        shutdown: false,
        on: stp_on,
        err_disabled: previous.err_disabled.iter().any(|(_, p)| p == port),
        err_sources: previous.err_disable_sources(port),
        states: previous
            .stp_port_states
            .iter()
            .filter(|((p, _), _)| p == port)
            .map(|((_, d), s)| (d.clone(), *s))
            .collect(),
    };
    let by_domain = ensure_broadcast_domains(cfg, driver).await;
    let domains: HashSet<String> = cfg
        .broadcast_domains
        .iter()
        .map(|d| d.name.clone())
        .collect();
    for gone in previous
        .domains
        .iter()
        .filter(|name| !domains.contains(name.as_str()))
    {
        debug!(domain = %gone, "broadcast domain removed from config, cleaning up");
        if let Err(e) = driver.remove_broadcast_domain(gone).await {
            warn!(domain = %gone, error = %e, "failed to clean up removed broadcast domain");
        }
    }

    let mut by_port_aggregate = HashMap::with_capacity(cfg.port_aggregates.len());
    for agg in &cfg.port_aggregates {
        let switching_profile_members =
            resolve_switching_profile_members(cfg, agg.switching_profile.as_deref());
        let subinterfaces =
            build_subinterfaces(driver, &agg.name, &agg.subinterfaces, previous).await;
        let agg_shutdown =
            agg.shutdown || agg.subinterfaces.iter().any(|s| s.tag == 0 && s.shutdown);
        let mut state = PortAggregateState {
            name: agg.name.clone(),
            mode: agg.mode,
            switching_profile: agg.switching_profile.clone(),
            member_inner_vlans: resolve_member_inner_vlans(cfg, agg.switching_profile.as_deref()),
            isolated_members: resolve_isolated_members(cfg, agg.switching_profile.as_deref()),
            mac_limit: resolve_mac_limit(cfg, agg.switching_profile.as_deref()),
            switching_profile_members,
            mtu: agg.mtu,
            subinterfaces,
            bond_name: None,
            link_local_address: None,
            bfd: agg.bfd.is_some(),
            s_vlan: agg.lacp_port_algorithm == LacpPortAlgorithm::SVlan,
            shutdown: agg_shutdown,
            description: agg.description.clone(),
            stp: StpPorts {
                shutdown: agg_shutdown,
                ..port_stp(&agg.name)
            },
            esi_auto: agg.esi_auto,
            derived_esi: previous
                .lacp_esi
                .get(&agg.name)
                .filter(|_| agg.esi_auto)
                .cloned(),
        };
        match driver.ensure_port_aggregate(&state).await {
            Ok(bond_name) => {
                state.link_local_address = driver.link_local_address(&bond_name).await;
                state.bond_name = Some(bond_name);
            }
            Err(e) => {
                warn!(port_aggregate = %state.name, error = %e, "failed to ensure port aggregate bond");
            }
        }
        by_port_aggregate.insert(state.name.clone(), state);
    }
    let port_aggregates: HashSet<String> =
        cfg.port_aggregates.iter().map(|a| a.name.clone()).collect();
    for gone in previous
        .port_aggregates
        .iter()
        .filter(|name| !port_aggregates.contains(name.as_str()))
    {
        debug!(port_aggregate = %gone, "port aggregate removed from config, cleaning up");
        if let Err(e) = driver.remove_port_aggregate(gone).await {
            warn!(port_aggregate = %gone, error = %e, "failed to clean up removed port aggregate");
        }
    }

    let mut by_name = HashMap::with_capacity(cfg.interfaces.len());
    for iface in &cfg.interfaces {
        let switching_profile_members =
            resolve_switching_profile_members(cfg, iface.switching_profile.as_deref());
        let subinterfaces =
            build_subinterfaces(driver, &iface.name, &iface.subinterfaces, previous).await;
        let port_aggregate_active = resolve_port_aggregate_active(
            cfg,
            iface.port_aggregate.as_deref(),
            &iface.name,
            &previous.lacp_active_members,
            &previous.bfd_up_members,
        );
        let link_shutdown =
            iface.shutdown || iface.subinterfaces.iter().any(|s| s.tag == 0 && s.shutdown);
        let state = InterfaceState {
            name: iface.name.clone(),
            addresses: iface.addresses.clone(),
            // A loopback's table is its name (`loopback-<table>`): the VRF the
            // driver enslaves it into, whatever the field says, so status
            // consumers (ribd's connected routes, `show interface`) agree.
            routing_table: loopback_table_name(&iface.name)
                .map(str::to_string)
                .or_else(|| iface.routing_table.clone()),
            switching_profile: iface.switching_profile.clone(),
            member_inner_vlans: resolve_member_inner_vlans(cfg, iface.switching_profile.as_deref()),
            isolated_members: resolve_isolated_members(cfg, iface.switching_profile.as_deref()),
            mac_limit: resolve_mac_limit(cfg, iface.switching_profile.as_deref()),
            switching_profile_members,
            port_aggregate: iface.port_aggregate.clone(),
            port_aggregate_active,
            mtu: iface.mtu,
            subinterfaces,
            stp: StpPorts {
                shutdown: link_shutdown,
                ..port_stp(&iface.name)
            },
            l3: iface.l3,
            shutdown: link_shutdown,
            description: iface.description.clone(),
            macsec: iface.macsec.get().is_some(),
        };
        trace!(
            interface = %state.name,
            addresses = ?state.addresses,
            routing_table = ?state.routing_table,
            switching_profile_members = ?state.switching_profile_members,
            port_aggregate = ?state.port_aggregate,
            port_aggregate_active = state.port_aggregate_active,
            subinterfaces = ?state.subinterfaces,
            "applying interface state"
        );
        if let Err(e) = driver.apply(&state).await {
            warn!(interface = %state.name, error = %e, evt = "interface-apply-failed", "failed to apply interface configuration");
        }
        if let Err(e) = driver.set_mpls_input(&iface.name, iface.mpls_input).await {
            warn!(interface = %state.name, error = %e, "failed to set mpls input");
        }
        by_name.insert(state.name.clone(), state);
    }
    apply_l3(driver, &by_name).await;

    let current: HashSet<&str> = by_name.keys().map(String::as_str).collect();
    for gone in previous
        .all()
        .iter()
        .map(|i| i.name.clone())
        .filter(|name| !current.contains(name.as_str()))
    {
        debug!(interface = %gone, "interface removed from config, cleaning up");
        if let Err(e) = driver.remove(&gone).await {
            warn!(interface = %gone, error = %e, "failed to clean up removed interface");
        }
    }

    let lacp_esi: HashMap<String, String> = by_port_aggregate
        .values()
        .filter_map(|a| Some((a.name.clone(), a.derived_esi.clone()?)))
        .collect();
    let bridges: HashMap<String, String> = by_domain
        .values()
        .filter_map(|d| Some((d.name.clone(), d.bridge_name.clone()?)))
        .collect();
    let vrrp_specs = crate::driver::vrrp::specs(cfg, &bridges, &previous.vrrp_active);
    Interfaces {
        by_name,
        by_domain,
        domains,
        by_port_aggregate,
        port_aggregates,
        lacp_active_members: previous.lacp_active_members.clone(),
        bfd_up_members: previous.bfd_up_members.clone(),
        lacp_conversations: previous.lacp_conversations.clone(),
        lacp_esi,
        stp_on,
        stp_port_states: previous.stp_port_states.clone(),
        err_disabled: previous.err_disabled.clone(),
        vrrp_specs,
        vrrp_active: previous.vrrp_active.clone(),
        macsec: previous
            .macsec
            .iter()
            .filter(|(n, _)| {
                cfg.interfaces
                    .iter()
                    .any(|i| &i.name == *n && i.macsec.get().is_some())
            })
            .map(|(n, s)| (n.clone(), s.clone()))
            .collect(),
    }
}

/// Whether `iface_name` should actually be enslaved into `port_aggregate`
/// right now: `lacp_ok && bfd_ok`. Unconditional for a `Xor`-mode aggregate
/// (or one not found in `cfg`, which commit-time validation should already
/// prevent) without `bfd`. See `member_active` and
/// `InterfaceState.port_aggregate_active`.
fn resolve_port_aggregate_active(
    cfg: &Config,
    port_aggregate: Option<&str>,
    iface_name: &str,
    lacp_active_members: &HashMap<String, Vec<String>>,
    bfd_up_members: &HashMap<String, Vec<String>>,
) -> bool {
    let Some(name) = port_aggregate else {
        return false;
    };
    let agg = cfg.port_aggregates.iter().find(|a| a.name == name);
    member_active(
        agg.map_or(PortAggregateMode::Xor, |a| a.mode),
        agg.is_some_and(|a| a.bfd.is_some()),
        lacp_active_members,
        bfd_up_members,
        name,
        iface_name,
    )
}

/// `lacp_ok && bfd_ok`: `lacp_ok` is true for `Xor`, else the member is in
/// the last `nos-lacpd` set; `bfd_ok` is true without `bfd`, else the member
/// is in the last `nos-bfdd` Up set (no push yet = not Up).
fn member_active(
    mode: PortAggregateMode,
    bfd: bool,
    lacp_active_members: &HashMap<String, Vec<String>>,
    bfd_up_members: &HashMap<String, Vec<String>>,
    aggregate: &str,
    member: &str,
) -> bool {
    let listed = |m: &HashMap<String, Vec<String>>| {
        m.get(aggregate)
            .is_some_and(|members| members.iter().any(|x| x == member))
    };
    let lacp_ok = mode != PortAggregateMode::Lacp || listed(lacp_active_members);
    let bfd_ok = !bfd || listed(bfd_up_members);
    lacp_ok && bfd_ok
}

/// Resolves a `switching_profile` name (if set) to its `SwitchingProfile`'s
/// member list — shared by an `Interface`'s own resolution and a
/// `PortAggregate`'s own (a bond can be trunked into a broadcast domain the
/// same way a physical interface can).
fn resolve_switching_profile_members(
    cfg: &Config,
    switching_profile: Option<&str>,
) -> Vec<(String, VlanTag)> {
    switching_profile
        .and_then(|name| cfg.switching_profiles.iter().find(|p| p.name == name))
        .map_or_default(|p| {
            p.members
                .iter()
                .map(|m| (m.broadcast_domain.clone(), m.tag))
                .collect()
        })
}

/// The members of `switching_profile` that declare inner VLANs (#1589).
/// The MAC limit of `switching_profile` (#1779).
fn resolve_mac_limit(
    cfg: &Config,
    switching_profile: Option<&str>,
) -> Option<(u32, MacLimitAction)> {
    let p = switching_profile
        .and_then(|name| cfg.switching_profiles.iter().find(|p| p.name == name))?;
    p.mac_limit.map(|l| (l, p.mac_limit_action))
}

/// `(domain, tag)` of the `isolated` members of `switching_profile`.
fn resolve_isolated_members(
    cfg: &Config,
    switching_profile: Option<&str>,
) -> Vec<(String, VlanTag)> {
    switching_profile
        .and_then(|name| cfg.switching_profiles.iter().find(|p| p.name == name))
        .map_or_default(|p| {
            p.members
                .iter()
                .filter(|m| m.isolated)
                .map(|m| (m.broadcast_domain.clone(), m.tag))
                .collect()
        })
}

fn resolve_member_inner_vlans(
    cfg: &Config,
    switching_profile: Option<&str>,
) -> Vec<(String, VlanTag, Vec<u16>)> {
    switching_profile
        .and_then(|name| cfg.switching_profiles.iter().find(|p| p.name == name))
        .map_or_default(|p| {
            p.members
                .iter()
                .filter(|m| !m.inner_vlans.is_empty())
                .map(|m| {
                    let mut v: Vec<u16> = m.inner_vlans.iter().map(|i| i.vlan).collect();
                    v.sort_unstable();
                    (m.broadcast_domain.clone(), m.tag, v)
                })
                .collect()
        })
}

/// Builds `SubinterfaceState`s for `subs`, keyed off `base_name` (an
/// `Interface`'s or `PortAggregate`'s own name) for the tag>0
/// `<base_name>.<tag>` kernel device naming convention — shared by both,
/// since a bond's own VLAN sub-links are named identically to a physical
/// interface's.
async fn build_subinterfaces(
    driver: &dyn InterfaceDriver,
    base_name: &str,
    subs: &[nos_proto::Subinterface],
    previous: &Interfaces,
) -> Vec<SubinterfaceState> {
    let mut subinterfaces = Vec::with_capacity(subs.len());
    for s in subs {
        let kernel_interface = if s.tag == 0 {
            base_name.to_string()
        } else {
            format!("{base_name}.{}", s.tag)
        };
        subinterfaces.push(SubinterfaceState {
            tag: s.tag,
            addresses: s.addresses.clone(),
            routing_table: s.routing_table.clone(),
            mtu: s.mtu,
            link_local_address: driver.link_local_address(&kernel_interface).await,
            l3: s.l3,
            shutdown: s.shutdown,
            description: s.description.clone(),
            dhcp: s
                .dhcp_client
                .as_ref()
                .map(|_| previous.dhcp(base_name, s.tag).cloned().unwrap_or_default()),
        });
    }
    subinterfaces
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use nos_proto::Interface;

    use super::*;
    use crate::driver::{DriverError, NoopInterfaceDriver};

    pub(crate) fn cfg(interfaces: Vec<Interface>) -> Config {
        Config {
            interfaces,
            ..Default::default()
        }
    }

    pub(crate) fn interface(name: &str) -> Interface {
        Interface {
            name: name.to_string(),
            addresses: Vec::new(),
            routing_table: None,
            ospf_profile: None,
            isis_profile: None,
            ospfv3_profiles: Vec::new(),
            switching_profile: None,
            port_aggregate: None,
            lacp_port_priority: None,
            lacp_link_number: None,
            lacp_fallback: false,
            lacp_fallback_timeout: None,
            lacp_mode: nos_proto::LacpMode::default(),
            mtu: None,
            lldp_transmit: false,
            mpls_input: false,
            lldp_receive: false,
            lldp_destination: nos_proto::LldpDestination::default(),
            subinterfaces: Vec::new(),
            ..Default::default()
        }
    }

    /// Records every `apply`/`remove` call it receives, for asserting on
    /// what `build_from_config` did without needing to observe log output.
    #[derive(Debug, Clone, PartialEq)]
    enum Call {
        Apply(String),
        Remove(String),
        EnsureDomain(BroadcastDomainState),
        RemoveDomain(String),
        EnsurePortAggregate(PortAggregateState),
        RemovePortAggregate(String),
    }

    #[derive(Default)]
    pub(crate) struct RecordingDriver {
        calls: Mutex<Vec<Call>>,
        pub(crate) bridge_mtu: Option<u32>,
        /// `kernel_device` mapping: (config name, device); `None` device = unresolved.
        pub(crate) kernel: Option<(String, Option<String>)>,
        /// Every name `link_oper` was asked for.
        pub(crate) oper_asked: Mutex<Vec<String>>,
    }

    impl RecordingDriver {
        /// A driver whose `kernel_device(iface)` answers `device`.
        pub(crate) fn mapping(iface: &str, device: Option<&str>) -> Self {
            Self {
                kernel: Some((iface.into(), device.map(Into::into))),
                ..Default::default()
            }
        }
    }

    #[async_trait]
    impl InterfaceDriver for RecordingDriver {
        async fn apply(&self, desired: &InterfaceState) -> Result<(), DriverError> {
            self.calls
                .lock()
                .unwrap()
                .push(Call::Apply(desired.name.clone()));
            Ok(())
        }

        async fn remove(&self, name: &str) -> Result<(), DriverError> {
            self.calls
                .lock()
                .unwrap()
                .push(Call::Remove(name.to_string()));
            Ok(())
        }

        async fn ensure_broadcast_domain(
            &self,
            desired: &BroadcastDomainState,
        ) -> Result<String, DriverError> {
            self.calls
                .lock()
                .unwrap()
                .push(Call::EnsureDomain(desired.clone()));
            Ok(format!("recording-br-{}", desired.name))
        }

        async fn remove_broadcast_domain(&self, domain: &str) -> Result<(), DriverError> {
            self.calls
                .lock()
                .unwrap()
                .push(Call::RemoveDomain(domain.to_string()));
            Ok(())
        }

        async fn ensure_port_aggregate(
            &self,
            desired: &PortAggregateState,
        ) -> Result<String, DriverError> {
            self.calls
                .lock()
                .unwrap()
                .push(Call::EnsurePortAggregate(desired.clone()));
            Ok(format!("recording-bond-{}", desired.name))
        }

        async fn remove_port_aggregate(&self, name: &str) -> Result<(), DriverError> {
            self.calls
                .lock()
                .unwrap()
                .push(Call::RemovePortAggregate(name.to_string()));
            Ok(())
        }

        async fn set_mpls_input(&self, _name: &str, _enabled: bool) -> Result<(), DriverError> {
            Ok(())
        }

        async fn apply_l3_settings(&self, _desired: &[&InterfaceState]) -> Result<(), DriverError> {
            Ok(())
        }

        async fn link_local_address(&self, _kernel_interface: &str) -> Option<Ipv6Addr> {
            None
        }

        async fn bridge_mtu(&self, _kernel_interface: &str) -> Option<u32> {
            self.bridge_mtu
        }

        async fn kernel_device(&self, iface: &str) -> Option<String> {
            match &self.kernel {
                Some((n, dev)) if n == iface => dev.clone(),
                _ => Some(iface.to_string()),
            }
        }

        async fn link_oper(&self, kernel_interface: &str) -> Option<nos_proto::LinkOper> {
            self.oper_asked
                .lock()
                .unwrap()
                .push(kernel_interface.to_string());
            (kernel_interface == "lo100").then_some(nos_proto::LinkOper {
                admin_up: true,
                oper_up: true,
                down_reason: None,
                last_change_secs: None,
                counters: None,
            })
        }

        async fn link_counters(&self, _kernel_interface: &str) -> Option<nos_proto::LinkCounters> {
            None
        }

        async fn link_speed_mbps(&self, _kernel_interface: &str) -> Option<u32> {
            None
        }

        async fn set_bridge_port_state(
            &self,
            _port: &crate::driver::BridgePortRef,
            _state: StpPortState,
        ) -> Result<(), DriverError> {
            Ok(())
        }

        async fn flush_bridge_port(
            &self,
            _port: &crate::driver::BridgePortRef,
        ) -> Result<(), DriverError> {
            Ok(())
        }

        async fn apply_conversation_steering(
            &self,
            _desired: &SteeringState,
        ) -> Result<(), DriverError> {
            Ok(())
        }

        async fn steering_stats(&self, _aggregate: &str) -> Vec<nos_proto::LacpLinkSteering> {
            Vec::new()
        }

        fn watch_links(&self) -> crate::driver::LinkWatch {
            crate::driver::LinkWatch {
                observed: false,
                links: Vec::new(),
                rx: None,
            }
        }
    }

    #[tokio::test]
    async fn build_from_config_with_no_interfaces_is_empty() {
        let interfaces =
            build_from_config(&cfg(vec![]), &NoopInterfaceDriver, &Interfaces::new()).await;
        assert!(interfaces.is_empty());
    }

    /// #117: a loopback's routing table is the one its name implies, even
    /// with the field unset — that's the VRF the driver enslaves it into.
    #[tokio::test]
    async fn loopback_routing_table_comes_from_its_name() {
        let interfaces = build_from_config(
            &cfg(vec![interface("loopback-rt1"), interface("eth0")]),
            &NoopInterfaceDriver,
            &Interfaces::new(),
        )
        .await;
        assert_eq!(
            interfaces
                .get("loopback-rt1")
                .unwrap()
                .routing_table
                .as_deref(),
            Some("rt1")
        );
        assert_eq!(interfaces.get("eth0").unwrap().routing_table, None);
    }

    #[tokio::test]
    async fn build_from_config_maps_each_interface() {
        let iface_addr = InterfaceAddress {
            address: "10.0.0.1/24".parse().unwrap(),
            label: None,
        };
        let mut iface = interface("eth0");
        iface.subinterfaces = vec![nos_proto::Subinterface {
            dhcp_client: None,
            vrrp_groups: Vec::new(),
            multicast: nos_proto::MulticastInterface::default(),
            description: None,
            shutdown: false,
            l3: nos_proto::L3Settings::default(),
            ra_profile: None,
            dhcp_relay: None,
            mtu: None,
            acl_in: None,
            acl_out: None,
            flowspec: false,
            tag: 0,
            addresses: vec![iface_addr.clone()],
            routing_table: Some("rt1".to_string()),
            ospf_profile: None,
            isis_profile: None,
            ospfv3_profiles: Vec::new(),
            bfd_unsolicited: None,
        }];
        let interfaces =
            build_from_config(&cfg(vec![iface]), &NoopInterfaceDriver, &Interfaces::new()).await;
        let iface = interfaces.get("eth0").unwrap();
        assert_eq!(iface.subinterfaces.len(), 1);
        assert_eq!(iface.subinterfaces[0].tag, 0);
        assert_eq!(iface.subinterfaces[0].addresses, vec![iface_addr]);
        assert_eq!(iface.subinterfaces[0].routing_table.as_deref(), Some("rt1"));
    }

    #[tokio::test]
    async fn build_from_config_maps_tagged_subinterface_untouched() {
        let mut iface = interface("eth0");
        iface.subinterfaces = vec![nos_proto::Subinterface {
            dhcp_client: None,
            vrrp_groups: Vec::new(),
            multicast: nos_proto::MulticastInterface::default(),
            description: None,
            shutdown: false,
            l3: nos_proto::L3Settings::default(),
            ra_profile: None,
            dhcp_relay: None,
            mtu: None,
            acl_in: None,
            acl_out: None,
            flowspec: false,
            tag: 300,
            addresses: Vec::new(),
            routing_table: Some("rt1".to_string()),
            ospf_profile: None,
            isis_profile: None,
            ospfv3_profiles: Vec::new(),
            bfd_unsolicited: None,
        }];
        let interfaces =
            build_from_config(&cfg(vec![iface]), &NoopInterfaceDriver, &Interfaces::new()).await;
        let iface = interfaces.get("eth0").unwrap();
        assert_eq!(iface.subinterfaces.len(), 1);
        assert_eq!(iface.subinterfaces[0].tag, 300);
        assert_eq!(iface.subinterfaces[0].routing_table.as_deref(), Some("rt1"));
    }

    #[tokio::test]
    async fn get_missing_interface_is_none() {
        let interfaces =
            build_from_config(&cfg(vec![]), &NoopInterfaceDriver, &Interfaces::new()).await;
        assert!(interfaces.get("eth0").is_none());
    }

    #[tokio::test]
    async fn all_is_sorted_by_name() {
        let interfaces = build_from_config(
            &cfg(vec![interface("eth1"), interface("eth0")]),
            &NoopInterfaceDriver,
            &Interfaces::new(),
        )
        .await;
        let all = interfaces.all();
        let names: Vec<&str> = all.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["eth0", "eth1"]);
    }

    #[tokio::test]
    async fn apply_is_called_for_every_configured_interface() {
        let driver = RecordingDriver::default();
        build_from_config(
            &cfg(vec![interface("eth0"), interface("eth1")]),
            &driver,
            &Interfaces::new(),
        )
        .await;
        let calls = driver.calls.lock().unwrap().clone();
        assert!(calls.contains(&Call::Apply("eth0".to_string())));
        assert!(calls.contains(&Call::Apply("eth1".to_string())));
    }

    #[tokio::test]
    async fn remove_is_called_for_interface_dropped_from_config() {
        let driver = RecordingDriver::default();
        let previous = build_from_config(
            &cfg(vec![interface("eth0"), interface("eth1")]),
            &NoopInterfaceDriver,
            &Interfaces::new(),
        )
        .await;

        build_from_config(&cfg(vec![interface("eth0")]), &driver, &previous).await;

        let calls = driver.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                Call::Apply("eth0".to_string()),
                Call::Remove("eth1".to_string())
            ]
        );
    }

    #[tokio::test]
    async fn switching_profile_resolves_to_member_list() {
        let mut iface = interface("eth0");
        iface.switching_profile = Some("sp1".to_string());
        let mut config = cfg(vec![iface]);
        config.switching_profiles = vec![nos_proto::SwitchingProfile {
            name: "sp1".to_string(),
            members: vec![nos_proto::SwitchingProfileMember {
                broadcast_domain: "bd1".to_string(),
                tag: VlanTag::Dot1q(100),
                ..Default::default()
            }],
            ..Default::default()
        }];
        let interfaces = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let iface = interfaces.get("eth0").unwrap();
        assert_eq!(
            iface.switching_profile_members,
            vec![("bd1".to_string(), VlanTag::Dot1q(100))]
        );
    }

    #[tokio::test]
    async fn inner_vlans_make_domain_vlan_aware_and_reach_the_member() {
        let mut iface = interface("eth0");
        iface.switching_profile = Some("sp1".to_string());
        let mut config = cfg(vec![iface]);
        config.broadcast_domains = vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            ..Default::default()
        }];
        config.switching_profiles = vec![nos_proto::SwitchingProfile {
            name: "sp1".to_string(),
            members: vec![nos_proto::SwitchingProfileMember {
                broadcast_domain: "bd1".to_string(),
                tag: VlanTag::Dot1q(10),
                inner_vlans: [200, 100]
                    .map(|vlan| nos_proto::InnerVlan {
                        vlan,
                        ..Default::default()
                    })
                    .to_vec(),
                ..Default::default()
            }],
            ..Default::default()
        }];
        let i = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        assert!(i.get_domain("bd1").unwrap().vlan_aware);
        assert_eq!(
            i.get("eth0").unwrap().member_inner_vlans,
            vec![("bd1".to_string(), VlanTag::Dot1q(10), vec![100, 200])]
        );
    }

    #[tokio::test]
    async fn unset_switching_profile_resolves_to_empty_members() {
        let interfaces = build_from_config(
            &cfg(vec![interface("eth0")]),
            &NoopInterfaceDriver,
            &Interfaces::new(),
        )
        .await;
        assert_eq!(
            interfaces.get("eth0").unwrap().switching_profile_members,
            [] as [(std::string::String, nos_proto::VlanTag); 0]
        );
    }

    #[tokio::test]
    async fn ensure_broadcast_domain_is_called_for_every_configured_domain() {
        let driver = RecordingDriver::default();
        let mut config = cfg(vec![]);
        config.broadcast_domains = vec![
            nos_proto::BroadcastDomain {
                name: "bd1".to_string(),
                addresses: Vec::new(),
                routing_table: None,
                ospf_profile: None,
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
                ..Default::default()
            },
            nos_proto::BroadcastDomain {
                name: "bd2".to_string(),
                addresses: Vec::new(),
                routing_table: None,
                ospf_profile: None,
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
                ..Default::default()
            },
        ];
        build_from_config(&config, &driver, &Interfaces::new()).await;
        let calls = driver.calls.lock().unwrap().clone();
        assert!(calls
            .iter()
            .any(|c| matches!(c, Call::EnsureDomain(d) if d.name == "bd1")));
        assert!(calls
            .iter()
            .any(|c| matches!(c, Call::EnsureDomain(d) if d.name == "bd2")));
    }

    #[tokio::test]
    async fn broadcast_domain_addresses_and_routing_table_are_threaded_through() {
        let driver = RecordingDriver::default();
        let mut config = cfg(vec![]);
        let addr = InterfaceAddress {
            address: "10.0.0.1/24".parse().unwrap(),
            label: None,
        };
        config.broadcast_domains = vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            addresses: vec![addr.clone()],
            routing_table: Some("rt1".to_string()),
            ospf_profile: None,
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
            ..Default::default()
        }];
        build_from_config(&config, &driver, &Interfaces::new()).await;
        let calls = driver.calls.lock().unwrap().clone();
        assert!(calls.contains(&Call::EnsureDomain(BroadcastDomainState {
            anycast_mac: None,
            mcast_router: false,
            description: None,
            name: "bd1".to_string(),
            addresses: vec![addr],
            routing_table: Some("rt1".to_string()),
            bridge_name: None,
            link_local_address: None,
            mtu: None,
            vlan_aware: false,
            igmp_snooping: false,
            mld_snooping: false,
            multicast_querier: false,
            igmp_version: 2,
            mld_version: 1,
        })));
    }

    #[tokio::test]
    async fn domain_carries_multicast_knobs() {
        let mut config = cfg(vec![]);
        config.broadcast_domains = vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            igmp_snooping: true,
            multicast_querier: true,
            igmp_version: Some(3),
            ..Default::default()
        }];
        let driver = RecordingDriver::default();
        build_from_config(&config, &driver, &Interfaces::new()).await;
        let calls = driver.calls.lock().unwrap().clone();
        assert!(calls.iter().any(|c| matches!(c, Call::EnsureDomain(d)
            if d.igmp_snooping && !d.mld_snooping && d.multicast_querier
                && d.igmp_version == 3 && d.mld_version == 1)));
    }

    #[tokio::test]
    async fn domain_carries_observed_bridge_mtu() {
        let mut config = cfg(vec![]);
        config.broadcast_domains = vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            ..Default::default()
        }];
        let driver = RecordingDriver {
            bridge_mtu: Some(1400),
            ..Default::default()
        };
        let interfaces = build_from_config(&config, &driver, &Interfaces::new()).await;
        assert_eq!(interfaces.get_domain("bd1").unwrap().mtu, Some(1400));
        let noop = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        assert_eq!(noop.get_domain("bd1").unwrap().mtu, None);
    }

    #[tokio::test]
    async fn get_domain_returns_configured_domain() {
        let mut config = cfg(vec![]);
        let addr = InterfaceAddress {
            address: "10.0.0.1/24".parse().unwrap(),
            label: None,
        };
        config.broadcast_domains = vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            addresses: vec![addr.clone()],
            routing_table: Some("rt1".to_string()),
            ospf_profile: None,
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
            ..Default::default()
        }];
        let interfaces = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let domain = interfaces.get_domain("bd1").unwrap();
        assert_eq!(domain.addresses, vec![addr]);
        assert_eq!(domain.routing_table.as_deref(), Some("rt1"));
    }

    #[tokio::test]
    async fn get_domain_missing_domain_is_none() {
        let interfaces =
            build_from_config(&cfg(vec![]), &NoopInterfaceDriver, &Interfaces::new()).await;
        assert!(interfaces.get_domain("bd1").is_none());
    }

    #[tokio::test]
    async fn remove_broadcast_domain_is_called_for_domain_dropped_from_config() {
        let driver = RecordingDriver::default();
        let mut config_with_domain = cfg(vec![]);
        config_with_domain.broadcast_domains = vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            addresses: Vec::new(),
            routing_table: None,
            ospf_profile: None,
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
            ..Default::default()
        }];
        let previous = build_from_config(&config_with_domain, &driver, &Interfaces::new()).await;

        build_from_config(&cfg(vec![]), &driver, &previous).await;

        let calls = driver.calls.lock().unwrap().clone();
        assert!(calls.contains(&Call::RemoveDomain("bd1".to_string())));
    }

    fn aggregate(name: &str) -> nos_proto::PortAggregate {
        nos_proto::PortAggregate {
            name: name.to_string(),
            mode: nos_proto::PortAggregateMode::Xor,
            lacp_rate: nos_proto::LacpRate::default(),
            esi: None,
            redundancy_mode: nos_proto::EsRedundancy::default(),
            df_algorithm: nos_proto::DfAlgorithm::default(),
            df_preference: None,
            lacp_system_id: None,
            lacp_system_priority: None,
            lacp_version: nos_proto::LacpVersion::default(),
            lacp_port_algorithm: nos_proto::LacpPortAlgorithm::default(),
            lacp_conversation_map: Vec::new(),
            min_links: 1,
            bfd: None,
            bfd_peer: None,
            switching_profile: None,
            mtu: None,
            subinterfaces: Vec::new(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn ensure_port_aggregate_is_called_for_every_configured_aggregate() {
        let driver = RecordingDriver::default();
        let mut config = cfg(vec![]);
        config.port_aggregates = vec![aggregate("bond1")];
        build_from_config(&config, &driver, &Interfaces::new()).await;
        let calls = driver.calls.lock().unwrap().clone();
        assert!(calls
            .iter()
            .any(|c| matches!(c, Call::EnsurePortAggregate(a) if a.name == "bond1")));
    }

    #[tokio::test]
    async fn get_port_aggregate_returns_configured_aggregate() {
        let mut config = cfg(vec![]);
        config.port_aggregates = vec![aggregate("bond1")];
        let interfaces = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let agg = interfaces.get_port_aggregate("bond1").unwrap();
        assert_eq!(agg.mode, nos_proto::PortAggregateMode::Xor);
    }

    #[tokio::test]
    async fn remove_port_aggregate_is_called_for_aggregate_dropped_from_config() {
        let driver = RecordingDriver::default();
        let mut config_with_aggregate = cfg(vec![]);
        config_with_aggregate.port_aggregates = vec![aggregate("bond1")];
        let previous = build_from_config(&config_with_aggregate, &driver, &Interfaces::new()).await;

        build_from_config(&cfg(vec![]), &driver, &previous).await;

        let calls = driver.calls.lock().unwrap().clone();
        assert!(calls.contains(&Call::RemovePortAggregate("bond1".to_string())));
    }

    #[tokio::test]
    async fn interface_port_aggregate_is_threaded_through() {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let interfaces =
            build_from_config(&cfg(vec![iface]), &NoopInterfaceDriver, &Interfaces::new()).await;
        assert_eq!(
            interfaces.get("eth0").unwrap().port_aggregate.as_deref(),
            Some("bond1")
        );
    }

    fn cfg_with_aggregate(mode: PortAggregateMode, member: Interface) -> Config {
        let mut config = cfg(vec![member]);
        config.port_aggregates = vec![nos_proto::PortAggregate {
            name: "bond1".to_string(),
            mode,
            lacp_rate: nos_proto::LacpRate::default(),
            esi: None,
            redundancy_mode: nos_proto::EsRedundancy::default(),
            df_algorithm: nos_proto::DfAlgorithm::default(),
            df_preference: None,
            lacp_system_id: None,
            lacp_system_priority: None,
            lacp_version: nos_proto::LacpVersion::default(),
            lacp_port_algorithm: nos_proto::LacpPortAlgorithm::default(),
            lacp_conversation_map: Vec::new(),
            min_links: 1,
            bfd: None,
            bfd_peer: None,
            switching_profile: None,
            mtu: None,
            subinterfaces: Vec::new(),
            ..Default::default()
        }];
        config
    }

    #[tokio::test]
    async fn xor_mode_member_is_active_unconditionally() {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let interfaces = build_from_config(
            &cfg_with_aggregate(PortAggregateMode::Xor, iface),
            &NoopInterfaceDriver,
            &Interfaces::new(),
        )
        .await;
        assert!(interfaces.get("eth0").unwrap().port_aggregate_active);
    }

    #[tokio::test]
    async fn lacp_mode_member_is_inactive_until_pushed() {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let interfaces = build_from_config(
            &cfg_with_aggregate(PortAggregateMode::Lacp, iface),
            &NoopInterfaceDriver,
            &Interfaces::new(),
        )
        .await;
        assert!(!interfaces.get("eth0").unwrap().port_aggregate_active);
    }

    #[tokio::test]
    async fn set_lacp_active_members_activates_pushed_interface() {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let config = cfg_with_aggregate(PortAggregateMode::Lacp, iface);
        let mut interfaces =
            build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;

        let updated = interfaces.set_lacp_active_members("bond1", vec!["eth0".to_string()]);

        assert_eq!(updated.len(), 1);
        assert!(updated[0].port_aggregate_active);
        assert!(interfaces.get("eth0").unwrap().port_aggregate_active);
    }

    #[tokio::test]
    async fn lacp_active_members_survive_an_unrelated_resync() {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let config = cfg_with_aggregate(PortAggregateMode::Lacp, iface);
        let mut previous =
            build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        previous.set_lacp_active_members("bond1", vec!["eth0".to_string()]);

        let interfaces = build_from_config(&config, &NoopInterfaceDriver, &previous).await;

        assert!(interfaces.get("eth0").unwrap().port_aggregate_active);
    }

    fn conversations_push(discard_wrong: bool) -> LacpAggregateConversations {
        let mut mask = vec![0u8; nos_proto::interface::LACP_CONVERSATION_MASK_LEN];
        mask[1] = 0x20; // conversation 10
        LacpAggregateConversations {
            aggregate: "bond1".to_string(),
            links: vec![nos_proto::LacpLinkConversations {
                member: "eth0".to_string(),
                link_number: 1,
                mask,
            }],
            discard_wrong,
        }
    }

    #[tokio::test]
    async fn steering_follows_enslavement_algorithm_and_survives_a_resync() {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let mut config = cfg_with_aggregate(PortAggregateMode::Lacp, iface);
        config.port_aggregates[0].lacp_port_algorithm = LacpPortAlgorithm::SVlan;
        let mut interfaces =
            build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        interfaces.set_lacp_conversations(conversations_push(true));
        // Not enslaved yet: nothing to steer.
        assert!(
            interfaces.steering_state("bond1").links.is_empty(),
            "not enslaved"
        );
        interfaces.set_lacp_active_members("bond1", vec!["eth0".to_string()]);
        let s = interfaces.steering_state("bond1");
        assert_eq!(s.links, [("eth0".to_string(), vec![10])]);
        assert!(s.s_vlan && s.discard_wrong);

        let resynced = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert_eq!(resynced.steering_state("bond1"), s);

        // Static bonds and unknown aggregates are never steered.
        config.port_aggregates[0].mode = PortAggregateMode::Xor;
        let xor = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert!(xor.steering_state("bond1").links.is_empty(), "xor");
        assert!(xor.steering_state("nope").links.is_empty(), "unknown");
    }

    fn esi_push(esi: Option<&str>) -> LacpAggregateEsi {
        LacpAggregateEsi {
            aggregate: "bond1".into(),
            esi: esi.map(str::to_string),
        }
    }

    const ESI: &str = "01:02:00:00:00:00:01:00:07:00";

    async fn esi_auto_interfaces() -> (Config, Interfaces) {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let mut config = cfg_with_aggregate(PortAggregateMode::Lacp, iface);
        config.port_aggregates[0].esi_auto = true;
        let interfaces = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        (config, interfaces)
    }

    #[tokio::test]
    async fn lacp_esi_is_stored_withdrawn_and_survives_a_resync() {
        let (config, mut interfaces) = esi_auto_interfaces().await;
        interfaces.set_lacp_esi(esi_push(Some(ESI)));
        let derived = |i: &Interfaces| i.get_port_aggregate("bond1").unwrap().derived_esi.clone();
        assert_eq!(derived(&interfaces).as_deref(), Some(ESI));
        let resynced = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert_eq!(derived(&resynced).as_deref(), Some(ESI));
        let mut resynced = resynced;
        resynced.set_lacp_esi(esi_push(None));
        assert_eq!(derived(&resynced), None);
    }

    #[tokio::test]
    async fn lacp_esi_is_cleared_when_esi_auto_turns_off_and_ignored_while_off() {
        let (mut config, mut interfaces) = esi_auto_interfaces().await;
        interfaces.set_lacp_esi(esi_push(Some(ESI)));
        config.port_aggregates[0].esi_auto = false;
        let mut off = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert_eq!(off.get_port_aggregate("bond1").unwrap().derived_esi, None);
        off.set_lacp_esi(esi_push(Some(ESI)));
        assert_eq!(off.get_port_aggregate("bond1").unwrap().derived_esi, None);
        // Turning it back on must not resurrect the old value.
        config.port_aggregates[0].esi_auto = true;
        let on = build_from_config(&config, &NoopInterfaceDriver, &off).await;
        assert_eq!(on.get_port_aggregate("bond1").unwrap().derived_esi, None);
    }

    #[tokio::test]
    async fn adopt_pushed_takes_an_esi_push_made_during_a_resync() {
        let (_config, mut live) = esi_auto_interfaces().await;
        let mut fresh = live.clone();
        live.set_lacp_esi(esi_push(Some(ESI)));
        fresh.adopt_pushed(&live);
        assert_eq!(
            fresh
                .get_port_aggregate("bond1")
                .unwrap()
                .derived_esi
                .as_deref(),
            Some(ESI)
        );
    }

    #[tokio::test]
    async fn adopt_pushed_takes_a_conversation_push_made_during_a_resync() {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let config = cfg_with_aggregate(PortAggregateMode::Lacp, iface);
        let mut live = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let mut fresh = live.clone();
        live.set_lacp_conversations(conversations_push(false));
        fresh.adopt_pushed(&live);
        assert_eq!(fresh.aggregate_names(), ["bond1"]);
        fresh.set_lacp_active_members("bond1", vec!["eth0".to_string()]);
        assert_eq!(fresh.steering_state("bond1").links.len(), 1);
    }

    fn bfd_config(mode: PortAggregateMode) -> Config {
        let mut iface = interface("eth0");
        iface.port_aggregate = Some("bond1".to_string());
        let mut config = cfg_with_aggregate(mode, iface);
        config.port_aggregates[0].bfd = Some("fast".to_string());
        config
    }

    #[test]
    fn member_active_truth_table() {
        let set = |v: &[&str]| {
            HashMap::from([("b".to_string(), v.iter().map(ToString::to_string).collect())])
        };
        let none = HashMap::new();
        let (xor, lacp) = (PortAggregateMode::Xor, PortAggregateMode::Lacp);
        let m = |mode, bfd, l: &HashMap<_, _>, b: &HashMap<_, _>| {
            member_active(mode, bfd, l, b, "b", "e")
        };
        // no bfd: today's rule
        assert!(m(xor, false, &none, &none));
        assert!(!m(lacp, false, &none, &none));
        assert!(m(lacp, false, &set(&["e"]), &none));
        // bfd up / down / no push
        assert!(m(xor, true, &none, &set(&["e"])));
        assert!(!m(xor, true, &none, &set(&["x"])));
        assert!(!m(xor, true, &none, &none));
        // both must hold
        assert!(m(lacp, true, &set(&["e"]), &set(&["e"])));
        assert!(!m(lacp, true, &set(&["e"]), &none));
        assert!(!m(lacp, true, &none, &set(&["e"])));
    }

    #[tokio::test]
    async fn bfd_member_waits_for_push_and_survives_resync() {
        let config = bfd_config(PortAggregateMode::Xor);
        let mut interfaces =
            build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        assert!(!interfaces.get("eth0").unwrap().port_aggregate_active);

        let updated = interfaces.set_bfd_up_members("bond1", vec!["eth0".to_string()]);
        assert!(updated[0].port_aggregate_active);

        let interfaces = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert!(interfaces.get("eth0").unwrap().port_aggregate_active);
    }

    #[tokio::test]
    async fn setters_recompute_from_both_sets() {
        let config = bfd_config(PortAggregateMode::Lacp);
        let mut interfaces =
            build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        interfaces.set_bfd_up_members("bond1", vec!["eth0".to_string()]);
        assert!(!interfaces.get("eth0").unwrap().port_aggregate_active);
        interfaces.set_lacp_active_members("bond1", vec!["eth0".to_string()]);
        assert!(interfaces.get("eth0").unwrap().port_aggregate_active);
        interfaces.set_bfd_up_members("bond1", Vec::new());
        assert!(!interfaces.get("eth0").unwrap().port_aggregate_active);
    }
    /// `eth0` trunked untagged into `bd1`, plus `bond1` carrying `bd1` tagged.
    fn stp_config(mode: StpMode) -> Config {
        let mut eth0 = interface("eth0");
        eth0.switching_profile = Some("sp1".to_string());
        let mut config = cfg(vec![eth0]);
        config.spanning_tree.mode = mode;
        config.switching_profiles = vec![nos_proto::SwitchingProfile {
            name: "sp1".to_string(),
            members: vec![nos_proto::SwitchingProfileMember {
                broadcast_domain: "bd1".to_string(),
                tag: VlanTag::Untagged,
                ..Default::default()
            }],
            ..Default::default()
        }];
        config
    }

    fn assignment(port: &str, domain: &str, state: StpPortState) -> StpPortAssignment {
        StpPortAssignment {
            port: port.to_string(),
            domain: domain.to_string(),
            state,
        }
    }

    #[tokio::test]
    async fn the_failsafe_applies_exactly_when_the_mode_is_not_disabled() {
        for (mode, on) in [
            (StpMode::Rstp, true),
            (StpMode::Mstp, true),
            (StpMode::RapidPvst, true),
            (StpMode::Disabled, false),
        ] {
            let interfaces =
                build_from_config(&stp_config(mode), &NoopInterfaceDriver, &Interfaces::new())
                    .await;
            assert_eq!(interfaces.get("eth0").unwrap().stp.on, on, "{mode:?}");
            assert_eq!(interfaces.stp_on(), on, "{mode:?}");
        }
        // The #317 default is rstp: an untouched config blocks new ports.
        let default = Config::default();
        assert_eq!(default.spanning_tree.mode, StpMode::Rstp);
    }

    #[tokio::test]
    async fn kernel_tables_maps_sub_links_to_their_table() {
        let mut config = stp_config(StpMode::Rstp);
        config.interfaces[0].subinterfaces = vec![
            nos_proto::Subinterface {
                tag: 0,
                routing_table: Some("rt0".into()),
                ..Default::default()
            },
            nos_proto::Subinterface {
                tag: 7,
                routing_table: Some("rt7".into()),
                ..Default::default()
            },
        ];
        let i = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let t = i.kernel_tables();
        assert_eq!(t.get("eth0").map(String::as_str), Some("rt0"));
        assert_eq!(t.get("eth0.7").map(String::as_str), Some("rt7"));
    }

    #[test]
    fn isolated_members_come_from_the_profile() {
        let mut cfg = stp_config(StpMode::Rstp);
        cfg.switching_profiles = vec![nos_proto::SwitchingProfile {
            name: "sp".into(),
            members: vec![
                nos_proto::SwitchingProfileMember {
                    broadcast_domain: "a".into(),
                    tag: VlanTag::Untagged,
                    isolated: true,
                    ..Default::default()
                },
                nos_proto::SwitchingProfileMember {
                    broadcast_domain: "b".into(),
                    tag: VlanTag::Dot1ad(7),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        assert_eq!(
            resolve_isolated_members(&cfg, Some("sp")),
            vec![("a".to_string(), VlanTag::Untagged)]
        );
        assert_eq!(resolve_isolated_members(&cfg, None), []);
    }

    #[tokio::test]
    async fn mac_limit_targets_are_the_limited_ports_per_membership() {
        let mut config = stp_config(StpMode::Rstp);
        config.switching_profiles = vec![nos_proto::SwitchingProfile {
            name: "sp".into(),
            members: vec![
                nos_proto::SwitchingProfileMember {
                    broadcast_domain: "a".into(),
                    tag: VlanTag::Untagged,
                    ..Default::default()
                },
                nos_proto::SwitchingProfileMember {
                    broadcast_domain: "b".into(),
                    tag: VlanTag::Dot1ad(7),
                    ..Default::default()
                },
            ],
            mac_limit: Some(8),
            mac_limit_action: MacLimitAction::Drop,
            ..Default::default()
        }];
        config.interfaces[0].switching_profile = Some("sp".into());
        config.broadcast_domains = ["a", "b"]
            .map(|n| nos_proto::BroadcastDomain {
                name: n.into(),
                ..Default::default()
            })
            .to_vec();
        let built = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let targets = built.mac_limit_targets();
        // One limit per bridge-port membership (a trunk of two tags has two).
        let mut want: Vec<_> = targets
            .iter()
            .map(|t| (t.domain.clone(), t.port.tag, t.limit, t.action))
            .collect();
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            want,
            [
                ("a".to_string(), VlanTag::Untagged, 8, MacLimitAction::Drop),
                ("b".to_string(), VlanTag::Dot1ad(7), 8, MacLimitAction::Drop),
            ]
        );
        assert!(targets
            .iter()
            .all(|t| !t.port.aggregate && !t.bridge.is_empty()));
        // No limit, no target.
        config.switching_profiles[0].mac_limit = None;
        let built = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        assert_eq!(built.mac_limit_targets().len(), 0);
    }

    #[tokio::test]
    async fn shutdown_comes_from_config_on_every_build() {
        let mut config = stp_config(StpMode::Rstp);
        config.interfaces[0].shutdown = true;
        config.interfaces[0].description = Some("uplink".into());
        let i = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let st = i.get("eth0").unwrap();
        assert!(st.shutdown && st.stp.shutdown && !st.stp.err_disabled);
        assert_eq!(st.description.as_deref(), Some("uplink"));
        config.interfaces[0].shutdown = false;
        let i = build_from_config(&config, &NoopInterfaceDriver, &i).await;
        assert!(!i.get("eth0").unwrap().shutdown);
    }

    #[tokio::test]
    async fn each_err_disable_source_keeps_its_own_set() {
        let config = stp_config(StpMode::Rstp);
        let mut i = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        i.set_err_disabled("eth0", true, ErrDisableSource::Stp);
        let (st, _) = i.set_err_disabled("eth0", true, ErrDisableSource::Udld);
        assert_eq!(st.unwrap().stp.err_sources, ["stp", "udld"]);
        // Releasing one source keeps the link held by the other.
        let (st, _) = i.set_err_disabled("eth0", false, ErrDisableSource::Stp);
        let st = st.unwrap();
        assert!(st.stp.err_disabled);
        assert_eq!(st.stp.err_sources, ["udld"]);
        let (st, _) = i.set_err_disabled("eth0", false, ErrDisableSource::Udld);
        assert!(!st.unwrap().stp.err_disabled);
    }

    #[tokio::test]
    async fn err_disabled_survives_a_resync_until_lifted() {
        let config = stp_config(StpMode::Rstp);
        let mut interfaces =
            build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let (iface, agg) =
            interfaces.set_err_disabled("eth0", true, nos_proto::ErrDisableSource::Stp);
        assert!(iface.unwrap().stp.err_disabled && agg.is_none());
        assert_eq!(
            interfaces.set_err_disabled("nope", true, nos_proto::ErrDisableSource::Stp),
            (None, None)
        );
        let mut interfaces = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert!(interfaces.get("eth0").unwrap().stp.err_disabled);
        interfaces.set_err_disabled("eth0", false, nos_proto::ErrDisableSource::Stp);
        let mut interfaces = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert!(!interfaces.get("eth0").unwrap().stp.err_disabled);
        // A resync that raced a push adopts the live set and re-applies.
        let mut live = interfaces.clone();
        live.set_err_disabled("eth0", true, nos_proto::ErrDisableSource::Stp);
        let a = interfaces.adopt_pushed(&live);
        assert_eq!(a.interfaces.len(), 1);
        assert!(a.interfaces[0].stp.err_disabled && a.aggregates.is_empty());
        assert_eq!(interfaces.adopt_pushed(&live).interfaces.len(), 0);
    }

    #[tokio::test]
    async fn adopt_pushed_takes_lacp_bfd_and_stp_pushes_made_during_the_build() {
        let config = bfd_config(PortAggregateMode::Lacp);
        let mut live = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let mut new = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        live.set_lacp_active_members("bond1", vec!["eth0".to_string()]);
        live.set_bfd_up_members("bond1", vec!["eth0".to_string()]);
        let a = new.adopt_pushed(&live);
        assert!(a.interfaces.iter().all(|i| i.port_aggregate_active));
        assert_eq!(a.interfaces.len(), 1);
        assert!(new.get("eth0").unwrap().port_aggregate_active);
        // unchanged maps: nothing to re-apply
        assert_eq!(new.adopt_pushed(&live).interfaces, Vec::new());

        let config = stp_config(StpMode::Rstp);
        let mut live = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let mut new = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        live.set_stp_port_states(vec![assignment("eth0", "bd1", StpPortState::Blocking)]);
        let a = new.adopt_pushed(&live);
        assert_eq!(a.stp_writes.len(), 1);
        assert_eq!(a.stp_writes[0].1, StpPortState::Blocking);
        assert_eq!(
            new.get("eth0").unwrap().stp.states.get("bd1"),
            Some(&StpPortState::Blocking)
        );
        assert_eq!(new.adopt_pushed(&live).stp_writes, Vec::new());
    }

    #[tokio::test]
    async fn adopt_pushed_drops_a_push_for_an_aggregate_no_longer_configured() {
        let config = bfd_config(PortAggregateMode::Lacp);
        let mut live = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        live.set_lacp_active_members("gone", vec!["eth0".to_string()]);
        let mut new = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        let a = new.adopt_pushed(&live);
        assert_eq!(a.interfaces, Vec::new());
        assert!(!new.lacp_active_members.contains_key("gone"));
    }

    #[tokio::test]
    async fn a_pushed_port_state_survives_a_resync_and_is_written_only_while_on() {
        let config = stp_config(StpMode::Rstp);
        let mut interfaces =
            build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        assert!(interfaces.get("eth0").unwrap().stp.states.is_empty());

        let writes = interfaces.set_stp_port_states(vec![
            assignment("eth0", "bd1", StpPortState::Forwarding),
            // not a member of bd2, and unknown port: remembered, never written
            assignment("eth0", "bd2", StpPortState::Learning),
            assignment("nope", "bd1", StpPortState::Learning),
        ]);
        assert_eq!(
            writes,
            vec![(
                BridgePortRef {
                    name: "eth0".to_string(),
                    aggregate: false,
                    tag: VlanTag::Untagged
                },
                StpPortState::Forwarding
            )]
        );

        let interfaces = build_from_config(&config, &NoopInterfaceDriver, &interfaces).await;
        assert_eq!(
            interfaces.get("eth0").unwrap().stp.states.get("bd1"),
            Some(&StpPortState::Forwarding)
        );

        // Off: the push is remembered but nothing is written.
        let off = stp_config(StpMode::Disabled);
        let mut interfaces = build_from_config(&off, &NoopInterfaceDriver, &interfaces).await;
        let writes =
            interfaces.set_stp_port_states(vec![assignment("eth0", "bd1", StpPortState::Blocking)]);
        assert_eq!(writes, Vec::new());
    }
}

#[cfg(test)]
mod vrrp_tests {
    use super::*;
    use crate::driver::NoopInterfaceDriver;
    use nos_proto::schema::{BroadcastDomain, Interface, RoutingTable, Subinterface, VrrpGroup};

    fn cfg() -> Config {
        Config {
            routing_tables: vec![RoutingTable {
                name: "rt".into(),
                ..Default::default()
            }],
            interfaces: vec![Interface {
                name: "eth1".into(),
                subinterfaces: vec![Subinterface {
                    tag: 10,
                    routing_table: Some("rt".into()),
                    addresses: vec![InterfaceAddress {
                        address: "10.0.0.2/24".parse().unwrap(),
                        label: None,
                    }],
                    vrrp_groups: vec![VrrpGroup {
                        vrid: 1,
                        virtual_addresses: vec!["10.0.0.1".parse().unwrap()],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            broadcast_domains: vec![BroadcastDomain {
                name: "d".into(),
                anycast_gateway_mac: Some("02:00:00:00:00:01".parse().unwrap()),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn the_active_set_is_stored_carried_and_adopted() {
        let config = cfg();
        let mut live = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        assert_eq!(
            live.get_domain("d").unwrap().anycast_mac,
            Some([2, 0, 0, 0, 0, 1])
        );
        assert_eq!(live.vrrp_specs().len(), 1);
        assert!(!live.vrrp_specs()[0].active, "fail closed before a push");
        let id = live.vrrp_specs()[0].id.clone();
        let specs = live.set_vrrp_active(vec![id.clone()]);
        assert!(specs[0].active);
        // An ordinary resync keeps it.
        let resynced = build_from_config(&config, &NoopInterfaceDriver, &live).await;
        assert!(resynced.vrrp_specs()[0].active);
        // A push that landed during a resync built from the old value wins.
        let mut stale = build_from_config(&config, &NoopInterfaceDriver, &Interfaces::new()).await;
        stale.adopt_pushed(&live);
        assert!(stale.vrrp_specs()[0].active);
        live.set_vrrp_active(Vec::new());
        stale.adopt_pushed(&live);
        assert!(!stale.vrrp_specs()[0].active);
    }
}

#[cfg(test)]
mod macsec_tests {
    use super::*;
    use crate::driver::NoopInterfaceDriver;
    use nos_proto::schema::{Interface, MacsecAttach, MacsecCipher};

    fn cfg(macsec: bool) -> Config {
        Config {
            interfaces: vec![Interface {
                name: "macsec0".into(),
                macsec: if macsec {
                    MacsecAttach {
                        parent: Some("eth1".into()),
                        profile: Some("p".into()),
                    }
                } else {
                    MacsecAttach::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn push(name: &str) -> nos_proto::MacsecState {
        nos_proto::MacsecState {
            interface: name.into(),
            cipher: MacsecCipher::default(),
            peers: Vec::new(),
            sas: Vec::new(),
        }
    }

    /// A push is kept across resyncs while the link is configured, adopted from the live
    /// value, and forgotten once the interface stops being a macsec link.
    #[tokio::test]
    async fn the_pushed_associations_are_carried_adopted_and_pruned() {
        let on = cfg(true);
        let mut live = build_from_config(&on, &NoopInterfaceDriver, &Interfaces::new()).await;
        assert_eq!(live.macsec_states().len(), 0);
        live.set_macsec(push("macsec0"));
        assert_eq!(live.macsec_states().len(), 1);
        let again = build_from_config(&on, &NoopInterfaceDriver, &live).await;
        assert_eq!(again.macsec_states().len(), 1);
        let mut stale = build_from_config(&on, &NoopInterfaceDriver, &Interfaces::new()).await;
        stale.adopt_pushed(&live);
        assert_eq!(stale.macsec_states().len(), 1);
        let off = build_from_config(&cfg(false), &NoopInterfaceDriver, &live).await;
        assert_eq!(off.macsec_states().len(), 0);
    }
}
