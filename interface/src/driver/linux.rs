use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt};
use netlink_packet_core::{DefaultNla, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_REQUEST};
use nos_proto::{
    loopback_table_name, InterfaceAddress, IpNet, PortAggregateMode, ServiceRef, StpPortState,
    VlanTag,
};
use rtnetlink::packet_route::address::{
    AddressAttribute, AddressMessage, AddressProtocol, AddressScope, CacheInfo,
};
use rtnetlink::packet_route::link::{
    BondMode, InfoBridgePort, InfoKind, InfoPortData, InfoPortKind, LinkAttribute, LinkFlags,
    LinkInfo, LinkMessage, LinkProtoInfoBridge,
};
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{Handle, LinkBond, LinkBridge, LinkDummy, LinkUnspec, LinkVlan, MulticastGroup};
use tracing::{debug, info, trace, warn};

use nos_tc::{Action, ActionKind, Filter, FlowerKeys, Hook, Kind, Protocol, Request, Verdict};

use super::links::{self, Delta, LinkHub};
use super::ownership::{plan_addresses, settled, ADDR_PROTO, LINK_ALIAS};
use super::MdbSnapshot;
use super::{
    bridge_port, bridge_registry, bridge_vlan, port_aggregate_registry, rib_client,
    steering::{self, Op, SteeringState, Wanted, STEERING_PRIO},
    BridgePortRef, DriverError, InterfaceDriver, LinkWatch, Lookup, DEFAULT_MTU,
};
use crate::dhcp::{stale, DhcpLeases};
use crate::state::{
    BroadcastDomainState, InterfaceState, PortAggregateState, StpPorts, SubinterfaceState,
};
use nos_daemon::watchdog;

/// Both `Xor` and `Lacp` create the kernel bond in the same
/// `BalanceXor` mode — **never** `BondMode::Ieee8023Ad`. The kernel's own
/// 802.3ad bonding mode intercepts slow-protocol (ethertype `0x8809`)
/// frames on every slave via its own `rx_handler` before userspace ever
/// sees them, which would silently starve `nos-lacpd`'s raw `AF_PACKET`
/// sockets of every LACPDU it needs to run its own real negotiation. The
/// `PortAggregateMode` distinction only changes which control plane
/// decides which members are actually enslaved (unconditionally here vs.
/// gated on `nos-lacpd`'s push, see `InterfaceState.port_aggregate_active`)
/// — never the kernel driver's own bonding algorithm.
fn bond_mode_of(mode: PortAggregateMode) -> BondMode {
    match mode {
        PortAggregateMode::Xor | PortAggregateMode::Lacp => BondMode::BalanceXor,
    }
}

/// errno(3) `ENODEV` — the kernel's reply to a targeted `RTM_GETLINK`
/// lookup (`match_name`/`match_index`) for a link that doesn't exist.
const ENODEV: i32 = 19;
const ENOENT: i32 = 2;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
/// Writing a bridge port's state while its device is down.
const ENETDOWN: i32 = 100;
/// Deleting a filter that isn't there: `ENOENT`, or `EINVAL` when the device
/// has no filter chain at all yet.
const NO_FILTER: &[i32] = &[ENOENT, EINVAL, ENODEV];

/// The STP BPDU trap (`docs/internals/stp.md`): a `BR_NO_STP` bridge floods
/// the BPDU group MAC, so every bridge port gets an ingress `flower dst_mac
/// <group> action drop` at this one priority. The drop happens after the
/// `ETH_P_ALL` packet tap, so `nos-stpd` still sees every BPDU.
const TRAP_PRIO: u16 = 1;
/// Every trapped destination with its filter handle: the IEEE 802.1D/Q BPDU
/// group address (STP, RSTP, MSTP), then Cisco's SSTP (per-VLAN STP).
const TRAPPED: [(u32, [u8; 6]); 2] = [
    (1, [0x01, 0x80, 0xc2, 0, 0, 0]),
    (2, [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd]),
];
/// Protocol 802.2: every BPDU (IEEE or SSTP) is an 802.3 frame with an LLC
/// header, and a frame carrying a VLAN tag reads as `ETH_P_8021Q` to the
/// classifier, so the trap never drops the tagged SSTP of a trunk's
/// sub-links on their parent port (#322); the sub-link itself sees the tag
/// already removed.
const TRAP_PROTOCOL: Protocol = Protocol::Llc802_2;

/// `flower dst_mac <dst_mac> action drop` (exact, no mask) on `ifindex`'s
/// ingress.
fn bpdu_trap(ifindex: u32, handle: u32, dst_mac: [u8; 6]) -> Request {
    Request::AddFilter(Filter {
        ifindex,
        hook: Hook::Ingress,
        chain: 0,
        prio: TRAP_PRIO,
        protocol: TRAP_PROTOCOL,
        handle,
        kind: Kind::Flower(FlowerKeys {
            eth_dst: Some((dst_mac, None)),
            ..FlowerKeys::default()
        }),
        actions: vec![Action::new(ActionKind::Gact(Verdict::Shot))],
        replace: false,
    })
}

/// `IFLA_BRPORT_STATE` / `IFLA_BRPORT_FLUSH`, sent as raw attributes.
const IFLA_BRPORT_STATE: u16 = 1;
const IFLA_BRPORT_FLUSH: u16 = 24;
const BR_STATE_DISABLED: u8 = 0;
const BR_STATE_LEARNING: u8 = 2;
const BR_STATE_FORWARDING: u8 = 3;

/// The kernel state `state` is written as. **Blocking is written as DISABLED**:
/// on a `BR_NO_STP` bridge the kernel's `br_port_state_selection` turns a
/// BLOCKING port straight back into FORWARDING (every port is designated), but
/// leaves DISABLED ones alone — a disabled port neither learns nor forwards,
/// the same data plane as blocking, and `ETH_P_ALL` taps still see its frames
/// (`docs/internals/stp.md`).
fn kernel_state(state: StpPortState) -> u8 {
    match state {
        StpPortState::Blocking => BR_STATE_DISABLED,
        StpPortState::Learning => BR_STATE_LEARNING,
        StpPortState::Forwarding => BR_STATE_FORWARDING,
    }
}

/// The `IFLA_BRPORT_STATE` the link dump carries, if it is a bridge port.
fn observed_port_state(link: &LinkMessage) -> Option<u8> {
    link.attributes.iter().find_map(|a| match a {
        LinkAttribute::LinkInfo(infos) => infos.iter().find_map(|i| match i {
            LinkInfo::PortData(InfoPortData::BridgePort(ports)) => {
                ports.iter().find_map(|p| match p {
                    InfoBridgePort::State(s) => Some(u8::from(*s)),
                    _ => None,
                })
            }
            _ => None,
        }),
        _ => None,
    })
}

/// Whether `link` is a port spanning tree may touch: enslaved to a bridge, and
/// never a VXLAN device — the VTEP of a VNI domain belongs to `nos-fdbd`.
/// Whether the trap goes in before the link joins a bridge of `domain`:
/// only while spanning tree runs and the link is to be a bridge port.
fn early_trap(stp_on: bool, domain: Option<&str>) -> bool {
    stp_on && domain.is_some()
}

fn is_stp_port(link: &LinkMessage) -> bool {
    let infos = link.attributes.iter().find_map(|a| match a {
        LinkAttribute::LinkInfo(infos) => Some(infos),
        _ => None,
    });
    infos.is_some_and(|infos| {
        infos
            .iter()
            .any(|i| matches!(i, LinkInfo::PortKind(InfoPortKind::Bridge)))
            && !infos
                .iter()
                .any(|i| matches!(i, LinkInfo::Kind(InfoKind::Vxlan)))
    })
}

/// The `<link>` or `<link>.<tag>` name `port` has in the kernel, given its
/// parent link's name.
fn port_link_name(parent: &str, tag: VlanTag) -> String {
    tag.link_name(parent)
}

/// What this process has done to the kernel for spanning tree, by ifindex —
/// the only ports it may undo when spanning tree goes off (`nos-fdbd` also
/// disables ports, for single-active segments, and must not be fought).
#[derive(Default)]
struct StpMemory {
    /// Ports with the BPDU trap installed.
    trapped: HashSet<u32>,
    /// Ports this driver wrote a non-forwarding state to.
    held: HashSet<u32>,
    /// `(ifindex, kernel state)` pairs already logged as "bridge port state
    /// set", so a resync that finds the port already there logs once only.
    logged: HashSet<(u32, u8)>,
}

impl StpMemory {
    /// True the first time `(index, kernel)` is seen.
    fn first_log(&mut self, index: u32, kernel: u8) -> bool {
        self.logged.insert((index, kernel))
    }
}

impl<T> Lookup<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Lookup<U> {
        match self {
            Lookup::Found(v) => Lookup::Found(f(v)),
            Lookup::NotConfigured => Lookup::NotConfigured,
            Lookup::Unknown => Lookup::Unknown,
        }
    }
}

/// The one master a physical link gets, by precedence VRF > bond > bridge.
/// A higher-precedence `Unknown` is returned as is, never falling through to
/// a lower master: that would enslave the link to the wrong one or
/// un-enslave it (#615).
fn pick_master(
    vrf: Lookup<String>,
    bond: Lookup<String>,
    bridge: Lookup<String>,
) -> (Lookup<String>, MasterKind) {
    match (vrf, bond) {
        (Lookup::NotConfigured, Lookup::NotConfigured) => (bridge, MasterKind::Bridge),
        (Lookup::NotConfigured, bond) => (bond, MasterKind::Bond),
        (vrf, _) => (vrf, MasterKind::Vrf),
    }
}

/// Which kind of thing `reconcile_master` is enslaving a link into — picks
/// only the log wording, see its doc comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MasterKind {
    Vrf,
    Bridge,
    /// A `PortAggregate`'s bond device — enslavement is the same generic
    /// `IFLA_MASTER` operation as `Vrf`/`Bridge`, just a different kind of
    /// master link.
    Bond,
}

/// What a tag>0 `<interface>.<tag>` sub-link should be enslaved to — an L2
/// switching-profile `Dot1q` member (`Bridge`) or an L3 `Subinterface`
/// (`Vrf`). Commit-time validation
/// (`valid_subinterface_and_switching_profile_tags`) guarantees a given tag
/// is claimed by at most one of the two, so `reconcile_tagged_subinterfaces`
/// never has to choose between them for the same tag.
enum TaggedMaster {
    /// A domain name, resolved to its bridge the same way as an `Untagged`
    /// member on the physical link itself.
    /// plus the inner VLANs the port carries in it (Q-in-VNI, #1589).
    Bridge(String, Vec<u16>, bool),
    /// A routing table name (VRF assignment) and this subinterface's own
    /// addresses. `routing_table: None` still creates/addresses the
    /// sub-link, just with no master enslavement — mirrors the physical
    /// link's own "addresses with no VRF" case.
    Vrf {
        routing_table: Option<String>,
        addresses: Vec<InterfaceAddress>,
        /// The leases of its DHCP client (#2068).
        dhcp: Option<DhcpLeases>,
        /// Per-subinterface MTU override; `None` follows the parent.
        mtu: Option<u32>,
        /// `Subinterface.shutdown`: the sub-link is written down.
        shutdown: bool,
    },
}

/// A sub-link's wanted MTU: its override, else the parent's wanted MTU
/// (`None` for a bond member with no `mtu`, which is left alone).
fn sub_link_mtu(over: Option<u32>, parent: Option<u32>) -> Option<u32> {
    over.or(parent)
}

/// Kernel device name for a loopback interface's routing table, mirroring
/// `nos-ribd`'s `vrf<table_id>` VRF naming — the loopback's own config name
/// (`loopback-<table>`) is never used as the kernel name, same reasoning.
/// Whether the address carries NOS's `IFA_PROTO` marker.
fn is_nos_address(msg: &AddressMessage) -> bool {
    msg.attributes
        .iter()
        .any(|a| matches!(a, AddressAttribute::Protocol(p) if u8::from(*p) == ADDR_PROTO))
}

/// `(preferred, valid)` seconds left; the kernel sends them for every address.
fn lifetimes(msg: &AddressMessage) -> (u32, u32) {
    let info = msg.attributes.iter().find_map(|a| match a {
        AddressAttribute::CacheInfo(c) => Some((c.ifa_preferred, c.ifa_valid)),
        _ => None,
    });
    info.unwrap_or((u32::MAX, u32::MAX))
}

fn with_lifetimes(
    mut req: rtnetlink::AddressAddRequest,
    preferred: u32,
    valid: u32,
) -> rtnetlink::AddressAddRequest {
    let mut info = CacheInfo::default();
    info.ifa_preferred = preferred;
    info.ifa_valid = valid;
    let attributes = &mut req.message_mut().attributes;
    attributes.push(AddressAttribute::CacheInfo(info));
    req
}

/// Whether the link carries NOS's `IFLA_IFALIAS` marker.
fn is_nos_link(link: &LinkMessage) -> bool {
    link.attributes
        .iter()
        .any(|a| matches!(a, LinkAttribute::IfAlias(s) if s == LINK_ALIAS))
}

/// The `IFLA_IFALIAS` write that makes the kernel alias match `want`, if
/// any. Only for links NOS does not mark with its own alias (physical,
/// bond, bridge, loopback); a removed description leaves the alias as is.
/// ponytail: no clear on removal, the alias may be an operator's.
fn alias_change(link: &LinkMessage, want: Option<&str>) -> Option<String> {
    let want = want?;
    let cur = link.attributes.iter().find_map(|a| match a {
        LinkAttribute::IfAlias(s) => Some(s.as_str()),
        _ => None,
    });
    (cur != Some(want)).then(|| want.to_string())
}

/// Kernel `IFNAMSIZ` minus the NUL.
const IFNAMSIZ_MAX: usize = 15;

/// The tag a sub-link name suffix carries: `100` is 802.1Q, `ad100` 802.1ad.
fn sub_link_tag(suffix: &str) -> Option<VlanTag> {
    match suffix.strip_prefix("ad") {
        Some(id) => id.parse().ok().map(VlanTag::Dot1ad),
        None => suffix.parse().ok().map(VlanTag::Dot1q),
    }
}

/// Whether a tagged sub-link is configured `shutdown` (L3 subinterfaces only).
fn sub_link_down(master: &TaggedMaster) -> bool {
    matches!(master, TaggedMaster::Vrf { shutdown: true, .. })
}

fn loopback_ifname(table_id: u32) -> String {
    format!("lo{table_id}")
}

/// Extracts a link's kernel interface name, if it has one (every real link
/// does; this is just the `Option` `find_map` requires).
fn link_name(link: &LinkMessage) -> Option<&str> {
    link.attributes.iter().find_map(|a| match a {
        LinkAttribute::IfName(name) => Some(name.as_str()),
        _ => None,
    })
}

/// The link's MAC (`IFLA_ADDRESS`), when it is a 6-byte one.
fn link_mac(link: &LinkMessage) -> Option<[u8; 6]> {
    link.attributes.iter().find_map(|a| match a {
        LinkAttribute::Address(b) => b.as_slice().try_into().ok(),
        _ => None,
    })
}

fn fmt_mac(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Writes `value` to `/proc/sys/<path>` unless it already holds it; a
/// failure is a warning (read-only `/proc/sys`), the next resync retries.
fn sysctl_set(path: &str, value: &str) {
    let full = format!("/proc/sys/{path}");
    if std::fs::read_to_string(&full).is_ok_and(|v| v.trim() == value) {
        return;
    }
    if let Err(e) = std::fs::write(&full, value) {
        warn!(path = %full, error = %e, "failed to write sysctl");
    }
}

/// The MTU to set on `link` so it has `want`, or `None` if it already does
/// (so the set, and its log line, happen only on a real change).
fn mtu_change(link: &LinkMessage, want: u32) -> Option<u32> {
    let current = link.attributes.iter().find_map(|a| match a {
        LinkAttribute::Mtu(mtu) => Some(*mtu),
        _ => None,
    });
    (current != Some(want)).then_some(want)
}

/// Real `rtnetlink`-backed driver. `nos-interfaced` never creates ordinary
/// interfaces (see `CLAUDE.md`'s scope section) — every operation here
/// configures an interface that must already exist in the netns. The one
/// deliberate, narrow exception is a loopback interface (an `Interface`
/// named `loopback-<table>`, see `nos_proto::loopback_table_name`): its
/// kernel device (a `dummy` link named `lo<table_id>`, since Linux only
/// ever has one real `lo` per netns) is created and destroyed by this
/// driver.
pub struct LinuxInterfaceDriver {
    /// Kernel link table fed by `run_link_watcher`.
    links: Arc<LinkHub>,
    handle: Handle,
    watchdog_socket: PathBuf,
    /// This driver's own private persisted domain-name -> bridge-id map —
    /// see `bridge_registry` module docs. Never read by any other process.
    bridge_registry_path: PathBuf,
    /// This driver's own private persisted aggregate-name -> bond-id map —
    /// see `port_aggregate_registry` module docs. Never read by any other
    /// process.
    port_aggregate_registry_path: PathBuf,
    stp: Mutex<StpMemory>,
    /// What `apply_conversation_steering` last installed per aggregate. The
    /// kernel's filter handles are re-read on every call (self-healing); the
    /// redirect targets are not readable back, so they come from here.
    steering: Mutex<HashMap<String, Applied>>,
    mpls_input: super::mpls_input::MplsInput,
    l3: super::sysctl::L3Sysctl,
}

/// Steering last installed for one aggregate.
#[derive(Debug, Clone, Default)]
struct Applied {
    s_vlan: bool,
    wanted: Wanted,
}

impl LinuxInterfaceDriver {
    pub fn new(
        watchdog_socket: PathBuf,
        bridge_registry_path: PathBuf,
        port_aggregate_registry_path: PathBuf,
    ) -> Result<Self, DriverError> {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        nos_log_client::spawn_critical("rtnetlink-connection", connection);
        let links = Arc::new(LinkHub::new(links::HUB_CAPACITY));
        tokio::spawn(run_link_watcher(links.clone()));
        Ok(Self {
            links,
            handle,
            watchdog_socket,
            bridge_registry_path,
            port_aggregate_registry_path,
            stp: Mutex::new(StpMemory::default()),
            steering: Mutex::new(HashMap::new()),
            mpls_input: super::mpls_input::MplsInput::default(),
            l3: super::sysctl::L3Sysctl::default(),
        })
    }

    /// One `RTM_SETLINK` in the `AF_BRIDGE` family carrying `attr` under
    /// `IFLA_PROTINFO` (`bridge link set dev <port> state ..`). Not the
    /// `RTM_NEWLINK` slave-data path: that one accepts `IFLA_BRPORT_STATE` and
    /// silently ignores DISABLED (same finding as `nos-fdbd`'s
    /// `set_port_forwarding`).
    async fn set_port_attr(&self, index: u32, attr: DefaultNla) -> Result<(), DriverError> {
        let mut msg = LinkMessage::default();
        msg.header.interface_family = AddressFamily::Bridge;
        msg.header.index = index;
        msg.attributes.push(LinkAttribute::ProtoInfoBridge(vec![
            LinkProtoInfoBridge::Other(attr),
        ]));
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::SetLink(msg));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        let mut response = self.handle.clone().request(req)?;
        while let Some(m) = response.next().await {
            if let NetlinkPayload::Error(e) = m.payload
                && e.raw_code() != 0
            {
                return Err(rtnetlink::Error::NetlinkError(e).into());
            }
        }
        Ok(())
    }

    async fn tc(&self, req: Request, tolerate: &'static [i32]) -> Result<(), DriverError> {
        tokio::task::spawn_blocking(move || nos_tc::send(&req, tolerate))
            .await
            .map_err(|e| DriverError::Other(e.to_string()))?
            .map_err(|e| DriverError::Other(format!("tc request failed: {e}")))
    }

    /// Handles and counters of our steering filters (`STEERING_PRIO`, action
    /// `kind`) on `index`; empty when the device has no filters at all.
    async fn steering_rows(&self, index: u32, hook: Hook, kind: &'static str) -> Vec<(u16, u64)> {
        let rows = tokio::task::spawn_blocking(move || nos_tc::dump(index, hook, 0)).await;
        match rows {
            Ok(Ok(rows)) => rows
                .into_iter()
                .filter(|r| r.prio == STEERING_PRIO && r.action == kind)
                .filter_map(|r| Some((u16::try_from(r.handle).ok()?, r.packets)))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn steering_filter(
        index: u32,
        hook: Hook,
        protocol: Protocol,
        conversation: u16,
        action: ActionKind,
    ) -> Request {
        Request::AddFilter(Filter {
            ifindex: index,
            hook,
            chain: 0,
            prio: STEERING_PRIO,
            protocol,
            handle: u32::from(conversation),
            kind: Kind::Flower(FlowerKeys {
                vlan_id: Some(conversation),
                ..FlowerKeys::default()
            }),
            actions: vec![Action::new(action)],
            replace: true,
        })
    }

    fn steering_del(index: u32, hook: Hook, protocol: Protocol, c: u16) -> Request {
        Request::DelFilter {
            ifindex: index,
            hook,
            chain: 0,
            prio: STEERING_PRIO,
            protocol,
            handle: u32::from(c),
        }
    }

    /// The bond's kernel index, if it exists yet.
    async fn bond_index(&self, aggregate: &str) -> Option<u32> {
        let Lookup::Found(id) = port_aggregate_registry::lookup_port_aggregate_id(
            &self.port_aggregate_registry_path,
            aggregate,
        ) else {
            return None;
        };
        let link = self
            .find_link(&port_aggregate_registry::port_aggregate_ifname(id))
            .await
            .ok()??;
        Some(link.header.index)
    }

    /// Deletes the whole steering priority on the bond and on every member we
    /// had drops on.
    async fn steer_wipe(
        &self,
        bond: u32,
        known: &Wanted,
        protocol: Protocol,
    ) -> Result<(), DriverError> {
        let del = |index, hook| Request::DelFilter {
            ifindex: index,
            hook,
            chain: 0,
            prio: STEERING_PRIO,
            protocol,
            handle: 0,
        };
        self.tc(del(bond, Hook::Egress), NO_FILTER).await?;
        for m in known.drops.keys() {
            if let Some(l) = self.find_link(m).await? {
                self.tc(del(l.header.index, Hook::Ingress), NO_FILTER)
                    .await?;
            }
        }
        Ok(())
    }

    async fn steer(&self, desired: &SteeringState) -> Result<(), DriverError> {
        let want = Wanted::from_state(desired);
        let prev = self
            .steering
            .lock()
            .unwrap()
            .get(&desired.aggregate)
            .cloned()
            .unwrap_or_default();
        let Some(bond) = self.bond_index(&desired.aggregate).await else {
            return Ok(());
        };
        let protocol = if desired.s_vlan {
            Protocol::Dot1Ad
        } else {
            Protocol::Dot1Q
        };
        let mut known = prev.wanted.clone();
        if !known.is_empty() && prev.s_vlan != desired.s_vlan {
            // A priority holds one protocol: clear the old one first.
            let old = if prev.s_vlan {
                Protocol::Dot1Ad
            } else {
                Protocol::Dot1Q
            };
            self.steer_wipe(bond, &known, old).await?;
            known = Wanted::default();
        }
        let names: BTreeSet<&String> = want
            .redirects
            .values()
            .chain(want.drops.keys())
            .chain(known.redirects.values())
            .chain(known.drops.keys())
            .collect();
        let mut index = BTreeMap::new();
        for n in names {
            if let Some(l) = self.find_link(n).await? {
                index.insert(n.clone(), l.header.index);
            }
        }
        // What the kernel holds now: handles read back, targets from memory.
        let mut have = Wanted::default();
        for (c, _) in self.steering_rows(bond, Hook::Egress, "mirred").await {
            have.redirects
                .insert(c, known.redirects.get(&c).cloned().unwrap_or_default());
        }
        for (m, ix) in &index {
            let cs: BTreeSet<u16> = self
                .steering_rows(*ix, Hook::Ingress, "gact")
                .await
                .into_iter()
                .map(|r| r.0)
                .collect();
            if !cs.is_empty() {
                have.drops.insert(m.clone(), cs);
            }
        }
        let ops = steering::plan(&want, &have);
        if !want.redirects.is_empty() {
            self.tc(Request::Clsact { ifindex: bond }, &[EEXIST])
                .await?;
        }
        for m in want.drops.keys() {
            if let Some(ix) = index.get(m) {
                self.tc(Request::Clsact { ifindex: *ix }, &[EEXIST]).await?;
            }
        }
        for op in ops {
            let req = match op {
                Op::AddDrop(m, c) => index.get(&m).map(|ix| {
                    Self::steering_filter(
                        *ix,
                        Hook::Ingress,
                        protocol,
                        c,
                        ActionKind::Gact(Verdict::Shot),
                    )
                }),
                Op::Redirect(c, m) => index.get(&m).map(|ix| {
                    Self::steering_filter(
                        bond,
                        Hook::Egress,
                        protocol,
                        c,
                        ActionKind::Mirred { ifindex: *ix },
                    )
                }),
                Op::DelRedirect(c) => Some(Self::steering_del(bond, Hook::Egress, protocol, c)),
                Op::DelDrop(m, c) => index
                    .get(&m)
                    .map(|ix| Self::steering_del(*ix, Hook::Ingress, protocol, c)),
            };
            match req {
                Some(r) => self.tc(r, NO_FILTER).await?,
                None => {
                    warn!(aggregate = %desired.aggregate, "steering member link not present, skipped");
                }
            }
        }
        let changed = prev.wanted != want;
        {
            let mut mem = self.steering.lock().unwrap();
            if want.is_empty() {
                mem.remove(&desired.aggregate);
            } else {
                mem.insert(
                    desired.aggregate.clone(),
                    Applied {
                        s_vlan: desired.s_vlan,
                        wanted: want.clone(),
                    },
                );
            }
        }
        if changed {
            if want.is_empty() {
                info!(aggregate = %desired.aggregate, evt = "lacp-conversation-steering-removed", "lacp conversation steering removed");
            } else {
                info!(
                    aggregate = %desired.aggregate,
                    conversations = want.redirects.len(),
                    links = desired.links.len(),
                    discard_wrong = desired.discard_wrong,
                    evt = "lacp-conversation-steering-installed",
                    "lacp conversation steering installed"
                );
            }
        }
        Ok(())
    }

    /// The kernel link of `port`, if it exists.
    async fn find_port_link(
        &self,
        port: &BridgePortRef,
    ) -> Result<Option<LinkMessage>, DriverError> {
        let parent = if port.aggregate {
            let Lookup::Found(id) = port_aggregate_registry::lookup_port_aggregate_id(
                &self.port_aggregate_registry_path,
                &port.name,
            ) else {
                return Ok(None);
            };
            port_aggregate_registry::port_aggregate_ifname(id)
        } else {
            port.name.clone()
        };
        self.find_link(&port_link_name(&parent, port.tag)).await
    }

    /// Writes `want` to the bridge port `link` unless it already is in that
    /// state. A down device refuses (`ENETDOWN`) but is already DISABLED, and
    /// the next resync after it comes up catches it.
    async fn write_port_state(
        &self,
        name: &str,
        link: &LinkMessage,
        want: StpPortState,
        failsafe: bool,
    ) -> Result<(), DriverError> {
        let index = link.header.index;
        let kernel = kernel_state(want);
        if observed_port_state(link) == Some(kernel) {
            // The kernel already opened the port in that state (a sub-link born
            // forwarding on a parent with carrier): log it once so the state
            // stays observable (#1194, #932).
            if !failsafe && self.stp.lock().unwrap().first_log(index, kernel) {
                info!(interface = %name, state = ?want, evt = "bridge-port-state", "bridge port state set");
            }
            return Ok(());
        }
        match self
            .set_port_attr(index, DefaultNla::new(IFLA_BRPORT_STATE, vec![kernel]))
            .await
        {
            Err(DriverError::Netlink(e)) if is_enetdown(&e) => {
                debug!(interface = %name, "bridge port is down, state left for the next resync");
                return Ok(());
            }
            r => r?,
        }
        {
            let mut mem = self.stp.lock().unwrap();
            if want == StpPortState::Forwarding {
                mem.held.remove(&index);
            } else {
                mem.held.insert(index);
            }
            mem.first_log(index, kernel);
        }
        if failsafe {
            info!(interface = %name, state = %"Blocking", evt = "bridge-port-state", "bridge port enslaved blocking");
        } else {
            info!(interface = %name, state = ?want, evt = "bridge-port-state", "bridge port state set");
        }
        Ok(())
    }

    /// Spanning tree's view of the link `name`: `domain` is the domain it
    /// should be a bridge port of, if any. While `stp.on`, installs the BPDU
    /// trap and writes the pushed state — Blocking until `nos-stpd` pushes
    /// one. Off, or not a bridge port, undoes only what this process did.
    async fn reconcile_stp_port(
        &self,
        name: &str,
        domain: Option<&str>,
        stp: &StpPorts,
    ) -> Result<(), DriverError> {
        let Some(link) = self.find_link(name).await? else {
            return Ok(());
        };
        let index = link.header.index;
        let Some(domain) = domain.filter(|_| is_stp_port(&link)) else {
            return self.stp_release(name, index).await;
        };
        if !stp.on {
            self.remove_trap(name, index).await?;
            let held = self.stp.lock().unwrap().held.contains(&index);
            if held && observed_port_state(&link) != Some(BR_STATE_FORWARDING) {
                self.set_port_attr(
                    index,
                    DefaultNla::new(IFLA_BRPORT_STATE, vec![BR_STATE_FORWARDING]),
                )
                .await?;
                info!(interface = %name, evt = "bridge-port-forwarding-restored", "bridge port forwarding restored");
            }
            self.stp.lock().unwrap().held.remove(&index);
            return Ok(());
        }
        // The trap first: no BPDU is flooded by a port we are about to open.
        self.install_trap(name, index).await?;
        let pushed = stp.states.get(domain).copied();
        self.write_port_state(
            name,
            &link,
            pushed.unwrap_or(StpPortState::Blocking),
            pushed.is_none(),
        )
        .await
    }

    /// The BPDU trap before the link is enslaved to a bridge: an open port of
    /// a `BR_NO_STP` bridge floods the BPDUs of its tree back out of the
    /// others, so the trap must be there before the kernel opens the port
    /// (#1908). The trap is a tc filter on the netdev, not on the bridge.
    async fn trap_before_enslave(
        &self,
        name: &str,
        index: u32,
        domain: Option<&str>,
        stp: &StpPorts,
    ) -> Result<(), DriverError> {
        if early_trap(stp.on, domain) {
            self.install_trap(name, index).await?;
        }
        Ok(())
    }

    /// `name` is not (or no longer) a bridge port: drop what was installed.
    async fn stp_release(&self, name: &str, index: u32) -> Result<(), DriverError> {
        self.stp.lock().unwrap().held.remove(&index);
        self.remove_trap(name, index).await
    }

    async fn install_trap(&self, name: &str, index: u32) -> Result<(), DriverError> {
        self.tc(Request::Clsact { ifindex: index }, &[EEXIST])
            .await?;
        for (handle, dst_mac) in TRAPPED {
            self.tc(bpdu_trap(index, handle, dst_mac), &[]).await?;
        }
        if self.stp.lock().unwrap().trapped.insert(index) {
            info!(interface = %name, evt = "bpdu-trap-installed", "bpdu trap installed");
        }
        Ok(())
    }

    async fn remove_trap(&self, name: &str, index: u32) -> Result<(), DriverError> {
        if !self.stp.lock().unwrap().trapped.remove(&index) {
            return Ok(());
        }
        for (handle, _) in TRAPPED {
            let del = Request::DelFilter {
                ifindex: index,
                hook: Hook::Ingress,
                chain: 0,
                prio: TRAP_PRIO,
                protocol: TRAP_PROTOCOL,
                handle,
            };
            self.tc(del, NO_FILTER).await?;
        }
        info!(interface = %name, evt = "bpdu-trap-removed", "bpdu trap removed");
        Ok(())
    }

    /// `.match_name()` performs a targeted (non-dump) `RTM_GETLINK`
    /// lookup — for a name that doesn't exist, the kernel replies with an
    /// `ENODEV` netlink error rather than an empty result, so that specific
    /// error must be translated back to `Ok(None)` here; any other error is
    /// a real failure and propagates.
    async fn find_link(&self, name: &str) -> Result<Option<LinkMessage>, DriverError> {
        let mut links = self
            .handle
            .link()
            .get()
            .match_name(name.to_string())
            .execute();
        match links.try_next().await {
            Ok(link) => Ok(link),
            Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -ENODEV => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Resolves `table_name`'s Linux VRF interface name by asking the
    /// owning `nos-ribd` instance directly over IPC (see
    /// `super::rib_client`) — never derived locally, since allocation is
    /// entirely internal to that daemon's driver. `None` covers every
    /// "not answerable yet" case uniformly (broker doesn't know that
    /// table, connect failure, rib hasn't created a VRF yet): all
    /// expected, transient conditions, retried automatically by the
    /// caller's periodic re-apply tick.
    async fn resolve_vrf_name(&self, table_name: &str) -> Lookup<String> {
        let socket = watchdog::resolve_once(
            &self.watchdog_socket,
            &ServiceRef::RibTable(table_name.to_string()),
        )
        .await;
        let Some(socket) = socket else {
            debug!(table = %table_name, "routing table's nos-ribd instance not resolvable yet");
            return Lookup::Unknown;
        };
        if let Some(name) = rib_client::get_vrf_name(&socket).await {
            return Lookup::Found(name);
        }
        debug!(table = %table_name, "routing table's nos-ribd has no vrf allocated yet");
        Lookup::Unknown
    }

    /// `resolve_vrf_name` for an optional table: no table = `NotConfigured`.
    async fn vrf_lookup(&self, table_name: Option<&str>) -> Lookup<String> {
        match table_name {
            Some(t) => self.resolve_vrf_name(t).await,
            None => Lookup::NotConfigured,
        }
    }

    /// Resolves `table_name`'s allocated kernel table id, symmetric to
    /// `resolve_vrf_name` — same broker-resolve-then-query pattern, same
    /// "`None` is normal/transient" contract.
    async fn resolve_table_id(&self, table_name: &str) -> Option<u32> {
        let socket = watchdog::resolve_once(
            &self.watchdog_socket,
            &ServiceRef::RibTable(table_name.to_string()),
        )
        .await;
        let Some(socket) = socket else {
            debug!(table = %table_name, "routing table's nos-ribd instance not resolvable yet");
            return None;
        };
        let id = rib_client::get_table_id(&socket).await;
        if id.is_none() {
            debug!(table = %table_name, "routing table's nos-ribd has no table id allocated yet");
        }
        id
    }

    /// Ensures a `dummy` kernel device named `name` exists (creating it if
    /// missing) — the only place this driver ever creates a link, scoped
    /// strictly to loopback interfaces (see the struct doc comment).
    async fn ensure_loopback_link(&self, name: &str) -> Result<LinkMessage, DriverError> {
        if let Some(link) = self.find_link(name).await? {
            return Ok(link);
        }
        self.handle
            .link()
            .add(LinkDummy::new(name).build())
            .execute()
            .await?;
        info!(device = %name, evt = "created-loopback-device", "created loopback device");
        self.find_link(name)
            .await?
            .ok_or_else(|| DriverError::LoopbackNotFound(name.to_string()))
    }

    /// An address-add request stamped with the NOS `IFA_PROTO` marker.
    fn stamped_add(&self, index: u32, net: IpNet) -> rtnetlink::AddressAddRequest {
        let mut req = self
            .handle
            .address()
            .add(index, net.addr(), net.prefix_len());
        req.message_mut()
            .attributes
            .push(AddressAttribute::Protocol(AddressProtocol::Other(
                ADDR_PROTO,
            )));
        req
    }

    async fn reconcile_addresses(
        &self,
        interface: &str,
        index: u32,
        desired: &[InterfaceAddress],
        dhcp: Option<&DhcpLeases>,
        all_owned: bool,
    ) -> Result<(), DriverError> {
        // ponytail: label is stored in config but never applied to the
        // kernel (no `ip addr ... label` call) — upgrade when a consumer
        // needs it.
        let leases = dhcp.map_or_default(|d| d.kernel(desired));
        // A leased address of the process before, until `nos-dhcpcd` speaks.
        let keep_leased = dhcp.is_some_and(DhcpLeases::unknown);
        let configured: Vec<IpNet> = desired.iter().map(|a| a.address).collect();
        let desired: Vec<IpNet> = configured
            .iter()
            .copied()
            .chain(leases.iter().map(|l| l.0))
            .collect();
        let desired = &desired[..];
        let mut observed: Vec<(IpNet, AddressMessage)> = Vec::new();
        let mut addrs = self
            .handle
            .address()
            .get()
            .set_link_index_filter(index)
            .execute();
        while let Some(msg) = addrs.try_next().await? {
            // Never touch kernel-auto-assigned addresses (IPv6 link-local
            // and friends) — NOS only owns globally/host-scoped addresses
            // it put there itself.
            if msg.header.scope == AddressScope::Link {
                continue;
            }
            let Some(ip) = msg.attributes.iter().find_map(|a| match a {
                AddressAttribute::Address(ip) => Some(*ip),
                _ => None,
            }) else {
                continue;
            };
            let Ok(net) = IpNet::new(ip, msg.header.prefix_len) else {
                continue;
            };
            observed.push((net, msg));
        }

        // Only addresses carrying our `IFA_PROTO` marker (or every address on
        // a device NOS created itself) may be removed (#1515).
        let marked: Vec<(IpNet, bool)> = observed
            .iter()
            .map(|(net, msg)| {
                let ours = all_owned || is_nos_address(msg);
                let valid = lifetimes(msg).1;
                let configured = configured.contains(net);
                (*net, settled(ours, valid, configured, keep_leased))
            })
            .collect();
        let plan = plan_addresses(&marked, desired);
        let (to_add, to_remove, to_adopt) = (plan.to_add, plan.to_remove, plan.to_adopt);

        // Removes first: a prefix-length change on the same IPv6 address
        // ("add /48, remove /64") otherwise hits EEXIST on the add and the
        // remove never runs (#655). A failing op is logged and skipped, never
        // aborting the rest of the link's reconcile; the 10 s resync retries.
        for net in to_remove {
            if let Some((_, msg)) = observed.iter().find(|(o, _)| *o == net) {
                match self.handle.address().del(msg.clone()).execute().await {
                    Ok(()) => {
                        info!(interface = %interface, address = %net, evt = "removed-interface-address", "removed interface address");
                        self.links.applied();
                    }
                    Err(e) => {
                        warn!(interface = %interface, address = %net, error = %e, evt = "interface-address-failed", "failed to remove interface address");
                    }
                }
            }
        }
        let of_net = |net| leases.iter().find(|l| l.0 == net);
        for (net, preferred, valid) in &leases {
            let present = observed.iter().find(|(o, _)| o == net);
            if !present.is_some_and(|(_, m)| stale(lifetimes(m), (*preferred, *valid))) {
                continue;
            }
            let req = with_lifetimes(self.stamped_add(index, *net), *preferred, *valid);
            match req.replace().execute().await {
                Ok(()) => {
                    debug!(interface = %interface, address = %net, valid, "extended leased address");
                }
                Err(e) => {
                    warn!(interface = %interface, address = %net, error = %e, evt = "interface-address-failed", "failed to extend leased address");
                }
            }
        }
        for net in to_adopt.into_iter().filter(|n| of_net(*n).is_none()) {
            match self.stamped_add(index, net).replace().execute().await {
                Ok(()) => {
                    info!(interface = %interface, address = %net, "adopted interface address");
                    self.links.applied();
                }
                Err(e) => {
                    warn!(interface = %interface, address = %net, error = %e, evt = "interface-address-failed", "failed to adopt interface address");
                }
            }
        }
        for net in to_add {
            let mut req = self.stamped_add(index, net);
            if let Some((_, preferred, valid)) = of_net(net) {
                req = with_lifetimes(req, *preferred, *valid);
            }
            match req.execute().await {
                Ok(()) => {
                    info!(interface = %interface, address = %net, evt = "added-interface-address", "added interface address");
                    self.links.applied();
                }
                Err(e) => {
                    warn!(interface = %interface, address = %net, error = %e, evt = "interface-address-failed", "failed to add interface address");
                }
            }
        }
        Ok(())
    }

    /// `master_ifname` is looked up purely by name — never by any numeric id
    /// — matching the correction to this plan: nos-interfaced is only ever
    /// told a master interface (VRF or broadcast-domain bridge) *name* over
    /// IPC or local lookup, and links to it by finding a kernel link with
    /// that exact name. Shared by both VRF enslavement (`apply`) and
    /// broadcast-domain bridge enslavement (`apply`'s untagged case,
    /// `reconcile_vlan_members`'s tagged sub-interfaces) — the underlying
    /// Linux operation (`IFLA_MASTER`) is identical either way. `kind`
    /// picks the log wording only (`"vrf"` preserves
    /// `tools/verify-bgp.sh`'s existing "enslaved interface to vrf" grep
    /// exactly; `"bridge"` is the new broadcast-domain case).
    async fn reconcile_master_lookup(
        &self,
        interface: &str,
        link: &LinkMessage,
        master: Lookup<String>,
        kind: MasterKind,
    ) -> Result<(), DriverError> {
        match master {
            Lookup::Unknown => {
                debug!(interface = %interface, kind = ?kind, "master unknown, leaving enslavement unchanged");
                Ok(())
            }
            Lookup::Found(name) => {
                self.reconcile_master(interface, link, Some(&name), kind)
                    .await
            }
            Lookup::NotConfigured => self.reconcile_master(interface, link, None, kind).await,
        }
    }

    async fn reconcile_master(
        &self,
        interface: &str,
        link: &LinkMessage,
        master_ifname: Option<&str>,
        kind: MasterKind,
    ) -> Result<(), DriverError> {
        let index = link.header.index;
        let current_master = link.attributes.iter().find_map(|a| match a {
            LinkAttribute::Controller(idx) => Some(*idx),
            _ => None,
        });

        let desired_master = match master_ifname {
            Some(name) => {
                let Some(master_link) = self.find_link(name).await? else {
                    // Expected/transient: the target VRF/bridge hasn't been
                    // created yet (or it was just torn down). Leave
                    // enslavement untouched; the periodic re-apply tick
                    // retries.
                    debug!(master = %name, "master interface not present yet, leaving enslavement unchanged");
                    return Ok(());
                };
                Some(master_link.header.index)
            }
            None => None,
        };

        match (current_master, desired_master) {
            (Some(current), Some(want)) if current == want => {}
            (None, None) => {}
            (_, Some(want)) => {
                if kind == MasterKind::Bond {
                    // Unlike bridge/VRF enslavement, Linux bonding refuses to
                    // enslave a link that's administratively up ("Device can
                    // not be enslaved while up") — bring it down first; the
                    // caller's own trailing `up` (apply's final
                    // LinkUnspec::up()) brings it back.
                    self.handle
                        .link()
                        .set(LinkUnspec::new_with_index(index).down().build())
                        .execute()
                        .await?;
                }
                self.handle
                    .link()
                    .set(LinkUnspec::new_with_index(index).controller(want).build())
                    .execute()
                    .await?;
                match kind {
                    MasterKind::Vrf => info!(
                        interface = %interface,
                        vrf = %master_ifname.unwrap_or_default(),
                        evt = "enslaved-interface-to-vrf", "enslaved interface to vrf"
                    ),
                    MasterKind::Bridge => info!(
                        interface = %interface,
                        bridge = %master_ifname.unwrap_or_default(),
                        evt = "enslaved-interface-to-bridge", "enslaved interface to bridge"
                    ),
                    MasterKind::Bond => info!(
                        interface = %interface,
                        bond = %master_ifname.unwrap_or_default(),
                        evt = "enslaved-interface-to-bond", "enslaved interface to bond"
                    ),
                }
            }
            (Some(_), None) => {
                self.handle
                    .link()
                    .set(LinkUnspec::new_with_index(index).nocontroller().build())
                    .execute()
                    .await?;
                info!(interface = %interface, evt = "removed-interface-from-master-enslavement", "removed interface from master enslavement");
            }
        }
        Ok(())
    }

    /// Reconciles `interface`'s tag>0 sub-interfaces — one per `Dot1q`
    /// switching-profile member (`TaggedMaster::Bridge`) or per `tag > 0`
    /// `Subinterface` (`TaggedMaster::Vrf`) — against `desired`, keyed by
    /// tag. Creates missing ones, deletes stale ones (a tag no longer
    /// desired by either kind), and enslaves/addresses each per its
    /// `TaggedMaster`. Sub-interface naming: `<interface>.<tag>`, the
    /// standard Linux VLAN sub-interface convention — found on relist by
    /// matching that prefix rather than a targeted lookup, since there's no
    /// single kernel call for "every link whose name starts with X". A
    /// single scan over the *union* of both kinds' tags is required —
    /// scanning each kind separately would see the other kind's live
    /// sub-link as stale and delete it.
    #[allow(
        clippy::too_many_lines,
        reason = "one create/adopt/enslave/up sequence per sub-link"
    )]
    async fn reconcile_tagged_subinterfaces(
        &self,
        interface: &str,
        physical_index: u32,
        desired: &[(VlanTag, TaggedMaster)],
        parent_mtu: Option<u32>,
        stp: &StpPorts,
    ) -> Result<(), DriverError> {
        let prefix = format!("{interface}.");
        let desired_tags: Vec<VlanTag> = desired.iter().map(|(tag, _)| *tag).collect();

        if !desired.is_empty()
            && let Some(parent) = self.find_link(interface).await?
            && parent_needs_up(parent.header.flags, stp.err_disabled || stp.shutdown)
        {
            self.handle
                .link()
                .set(LinkUnspec::new_with_index(physical_index).up().build())
                .execute()
                .await?;
            info!(interface = %interface, "brought parent link up for vlan sub-interfaces");
        }

        // The kernel never lets a VLAN device exceed its lower device, so the
        // parent is raised before any sub-link is created or resized.
        if !desired.is_empty()
            && let Some(parent) = self.find_link(interface).await?
            && let Some(mtu) = parent_mtu.and_then(|want| mtu_change(&parent, want))
        {
            self.handle
                .link()
                .set(LinkUnspec::new_with_index(physical_index).mtu(mtu).build())
                .execute()
                .await?;
            info!(interface = %interface, mtu, "set parent mtu before vlan sub-interfaces");
            self.links.applied();
        }

        let mut links = self.handle.link().get().execute();
        while let Some(link) = links.try_next().await? {
            let Some(name) = link_name(&link) else {
                continue;
            };
            let Some(tag) = name.strip_prefix(&prefix).and_then(sub_link_tag) else {
                continue;
            };
            if !desired_tags.contains(&tag) {
                if is_nos_link(&link) {
                    self.handle.link().del(link.header.index).execute().await?;
                    info!(interface = %interface, sub_interface = %name, evt = "deleted-vlan-sub-interface", "deleted vlan sub-interface");
                } else {
                    debug!(interface = %interface, sub_interface = %name, "foreign vlan sub-interface left alone");
                }
            }
        }

        for (tag, master) in desired {
            let subname = tag.link_name(interface);
            if subname.len() > IFNAMSIZ_MAX {
                warn!(interface = %interface, sub_interface = %subname, "sub-link name is longer than 15 bytes, not created");
                continue;
            }
            let (vid, ad) = match tag {
                VlanTag::Dot1ad(id) => (*id, true),
                VlanTag::Dot1q(id) => (*id, false),
                VlanTag::Untagged => continue,
            };
            let sub_link = if let Some(link) = self.find_link(&subname).await? {
                link
            } else {
                let builder = LinkVlan::new(&subname, physical_index, vid);
                let mut msg = if ad {
                    builder
                        .protocol(rtnetlink::packet_route::link::VlanProtocol::Ieee8021Ad)
                        .build()
                } else {
                    builder.build()
                };
                msg.attributes
                    .push(LinkAttribute::IfAlias(LINK_ALIAS.to_string()));
                self.handle.link().add(msg).execute().await?;
                info!(interface = %interface, sub_interface = %subname, tag = vid, ad, evt = "created-vlan-sub-interface", "created vlan sub-interface");
                self.links.applied();
                self.find_link(&subname)
                    .await?
                    .ok_or_else(|| DriverError::LinkNotFoundAfterCreate(subname.clone()))?
            };

            if !is_nos_link(&sub_link) {
                self.handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(sub_link.header.index)
                            .append_extra_attribute(LinkAttribute::IfAlias(LINK_ALIAS.to_string()))
                            .build(),
                    )
                    .execute()
                    .await?;
                info!(interface = %interface, sub_interface = %subname, "adopted vlan sub-interface");
            }

            let over = match master {
                TaggedMaster::Vrf { mtu, .. } => *mtu,
                TaggedMaster::Bridge(..) => None,
            };
            if let Some(mtu) =
                sub_link_mtu(over, parent_mtu).and_then(|want| mtu_change(&sub_link, want))
            {
                self.handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(sub_link.header.index)
                            .mtu(mtu)
                            .build(),
                    )
                    .execute()
                    .await?;
                info!(interface = %interface, sub_interface = %subname, mtu, evt = "applied-sub-interface-mtu", "applied sub-interface mtu");
                self.links.applied();
            }

            match master {
                TaggedMaster::Bridge(domain, inner, isolated) => {
                    let index = sub_link.header.index;
                    self.trap_before_enslave(&subname, index, Some(domain), stp)
                        .await?;
                    let bridge_ifname =
                        bridge_registry::lookup_bridge_id(&self.bridge_registry_path, domain)
                            .map(bridge_registry::bridge_ifname);
                    self.reconcile_master_lookup(
                        &subname,
                        &sub_link,
                        bridge_ifname.clone(),
                        MasterKind::Bridge,
                    )
                    .await?;
                    if let Lookup::Found(bridge) = bridge_ifname {
                        bridge_vlan::reconcile_port_vlans(
                            &self.handle,
                            &bridge,
                            &subname,
                            sub_link.header.index,
                            inner,
                        )
                        .await?;
                        bridge_port::reconcile_flag(
                            self,
                            &subname,
                            index,
                            bridge_port::BridgePortFlag::Isolated,
                            *isolated,
                        )
                        .await?;
                    }
                }
                TaggedMaster::Vrf {
                    routing_table,
                    addresses,
                    dhcp,
                    ..
                } => {
                    let vrf_ifname = self.vrf_lookup(routing_table.as_deref()).await;
                    self.reconcile_master_lookup(&subname, &sub_link, vrf_ifname, MasterKind::Vrf)
                        .await?;
                    let dhcp = dhcp.as_ref();
                    self.reconcile_addresses(
                        &subname,
                        sub_link.header.index,
                        addresses,
                        dhcp,
                        false,
                    )
                    .await?;
                }
            }

            let sub_down = sub_link_down(master);
            let sub_set = LinkUnspec::new_with_index(sub_link.header.index);
            match self
                .handle
                .link()
                .set(
                    if sub_down {
                        sub_set.down()
                    } else {
                        sub_set.up()
                    }
                    .build(),
                )
                .execute()
                .await
            {
                // An err-disabled parent stays down: leave the sub-link for
                // the next resync instead of failing `apply` every tick.
                Err(e) if is_enetdown(&e) => {
                    debug!(interface = %interface, sub_interface = %subname, "parent link is down, sub-interface left for the next resync");
                }
                r => r?,
            }
            // Up means the kernel opened the port: close it again at once.
            let domain = match master {
                TaggedMaster::Bridge(domain, ..) => Some(domain.as_str()),
                TaggedMaster::Vrf { .. } => None,
            };
            self.reconcile_stp_port(&subname, domain, stp).await?;
        }
        Ok(())
    }

    /// Reconciles a link's addresses, master enslavement (VRF, bridge, or
    /// bond — at most one applies, by construction), and tag>0 VLAN
    /// sub-interfaces from its `subinterfaces`/`switching_profile_members` —
    /// the shared body of `apply`'s physical-interface case and
    /// `ensure_port_aggregate`'s own reconciliation, since a `PortAggregate`
    /// has the identical (non-loopback) config surface as a physical
    /// `Interface`. `name` is the real kernel link name (an interface's own
    /// config name, or a bond's registry-allocated ifname).
    /// `port_aggregate`, if set, names the `PortAggregate` `name` should be
    /// enslaved into — only ever passed by `apply` for a member interface;
    /// `ensure_port_aggregate` always passes `None`, since a bond never
    /// nests into another bond. `port_aggregate_active` gates whether that
    /// enslavement actually happens right now (see
    /// `InterfaceState.port_aggregate_active`); ignored when
    /// `port_aggregate` is `None`.
    #[allow(
        clippy::too_many_arguments,
        reason = "one reconciliation shared by interfaces and aggregates"
    )]
    async fn reconcile_physical_link(
        &self,
        name: &str,
        link: &LinkMessage,
        switching_profile_members: &[(String, VlanTag)],
        member_inner_vlans: &[(String, VlanTag, Vec<u16>)],
        isolated_members: &[(String, VlanTag)],
        port_aggregate: Option<&str>,
        port_aggregate_active: bool,
        subinterfaces: &[SubinterfaceState],
        parent_mtu: Option<u32>,
        stp: &StpPorts,
    ) -> Result<(), DriverError> {
        let index = link.header.index;

        // All (tag-0) L3 config lives in `subinterfaces` — see
        // `schema::valid_addressing_split`/`PortAggregate`'s own doc
        // comment.
        let tag0 = subinterfaces.iter().find(|s| s.tag == 0);
        let physical_addresses: &[InterfaceAddress] =
            tag0.map_or(&[][..], |s| s.addresses.as_slice());
        let dhcp = tag0.and_then(|s| s.dhcp.as_ref());
        self.reconcile_addresses(name, index, physical_addresses, dhcp, false)
            .await?;

        let vrf_ifname = self
            .vrf_lookup(tag0.and_then(|s| s.routing_table.as_deref()))
            .await;
        // At most one of a VRF/bond/`Untagged`-bridge master can apply to
        // the same link — commit-time validation
        // (`valid_subinterface_and_switching_profile_tags`,
        // `valid_port_aggregate_membership`) rejects any of the three
        // colliding, since the link has only one master.
        let bond_ifname = match port_aggregate.filter(|_| port_aggregate_active) {
            Some(name) => port_aggregate_registry::lookup_port_aggregate_id(
                &self.port_aggregate_registry_path,
                name,
            )
            .map(port_aggregate_registry::port_aggregate_ifname),
            None => Lookup::NotConfigured,
        };
        let untagged_bridge = match switching_profile_members
            .iter()
            .find(|(_, tag)| *tag == VlanTag::Untagged)
        {
            Some((domain, _)) => {
                bridge_registry::lookup_bridge_id(&self.bridge_registry_path, domain)
                    .map(bridge_registry::bridge_ifname)
            }
            None => Lookup::NotConfigured,
        };
        let (master, master_kind) = pick_master(vrf_ifname, bond_ifname, untagged_bridge);
        let bridge_master = match (&master, master_kind) {
            (Lookup::Found(b), MasterKind::Bridge) => Some(b.clone()),
            _ => None,
        };
        if bridge_master.is_some() {
            self.trap_before_enslave(name, index, untagged_domain(switching_profile_members), stp)
                .await?;
        }
        self.reconcile_master_lookup(name, link, master, master_kind)
            .await?;
        if let (Some(bridge), Some(domain)) =
            (bridge_master, untagged_domain(switching_profile_members))
        {
            bridge_vlan::reconcile_port_vlans(
                &self.handle,
                &bridge,
                name,
                index,
                &inner_for(member_inner_vlans, domain, VlanTag::Untagged),
            )
            .await?;
            bridge_port::reconcile_flag(
                self,
                name,
                index,
                bridge_port::BridgePortFlag::Isolated,
                isolated_members.contains(&(domain.to_string(), VlanTag::Untagged)),
            )
            .await?;
        }
        // Fail-safe, as soon as the enslaved port exists: before the caller's
        // trailing `up` where the link is still down (the kernel keeps it
        // DISABLED until then), else right after the enslavement.
        self.reconcile_stp_port(name, untagged_domain(switching_profile_members), stp)
            .await?;

        // Union of L2 dot1q switching-profile members and L3 subinterfaces
        // (tag>0) — commit-time validation guarantees the two sets of tags
        // are disjoint, so each tag appears in at most one of the two.
        let mut tagged: Vec<(VlanTag, TaggedMaster)> = switching_profile_members
            .iter()
            .filter_map(|(domain, tag)| match tag {
                VlanTag::Dot1q(_) | VlanTag::Dot1ad(_) => Some((
                    *tag,
                    TaggedMaster::Bridge(
                        domain.clone(),
                        inner_for(member_inner_vlans, domain, *tag),
                        isolated_members.contains(&(domain.clone(), *tag)),
                    ),
                )),
                VlanTag::Untagged => None,
            })
            .collect();
        tagged.extend(subinterfaces.iter().filter(|s| s.tag > 0).map(|s| {
            (
                VlanTag::Dot1q(s.tag),
                TaggedMaster::Vrf {
                    routing_table: s.routing_table.clone(),
                    addresses: s.addresses.clone(),
                    dhcp: s.dhcp.clone(),
                    mtu: s.mtu,
                    shutdown: s.shutdown,
                },
            )
        }));
        self.reconcile_tagged_subinterfaces(name, index, &tagged, parent_mtu, stp)
            .await?;
        Ok(())
    }
}

/// The kernel refuses to open a VLAN device over a down lower device, so an
/// admin-down parent must be raised before its sub-links, unless BPDU guard
/// is holding it down on purpose.
fn parent_needs_up(flags: LinkFlags, err_disabled: bool) -> bool {
    !flags.contains(LinkFlags::Up) && !err_disabled
}

fn is_enetdown(e: &rtnetlink::Error) -> bool {
    matches!(e, rtnetlink::Error::NetlinkError(m) if m.raw_code() == -ENETDOWN)
}

/// The inner VLANs `members` give the `(domain, tag)` member.
fn inner_for(members: &[(String, VlanTag, Vec<u16>)], domain: &str, tag: VlanTag) -> Vec<u16> {
    members
        .iter()
        .find(|(d, t, _)| d == domain && *t == tag)
        .map_or_default(|(_, _, v)| v.clone())
}

/// The domain a link is an `Untagged` member of, if any.
fn untagged_domain(members: &[(String, VlanTag)]) -> Option<&str> {
    members
        .iter()
        .find(|(_, tag)| *tag == VlanTag::Untagged)
        .map(|(domain, _)| domain.as_str())
}

#[async_trait]
impl bridge_port::PortKernel for LinuxInterfaceDriver {
    async fn link(&self, index: u32) -> Result<Option<LinkMessage>, DriverError> {
        let mut links = self.handle.link().get().match_index(index).execute();
        match links.try_next().await {
            Ok(l) => Ok(l),
            Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -ENODEV => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn set_attr(&self, index: u32, attr: DefaultNla) -> Result<(), DriverError> {
        self.set_port_attr(index, attr).await
    }
}

#[async_trait]
impl InterfaceDriver for LinuxInterfaceDriver {
    fn applied(&self) {
        self.links.applied();
    }

    async fn apply(&self, desired: &InterfaceState) -> Result<(), DriverError> {
        let loopback_table = loopback_table_name(&desired.name);

        // Unset means 1500, enforced — except on a bond member, whose MTU the
        // bonding driver sets from its bond's, and a MACsec link, whose kernel
        // default is the parent's minus the header (1500 is refused).
        let want = desired
            .mtu
            .or((desired.port_aggregate.is_none() && !desired.macsec).then_some(DEFAULT_MTU));
        let link = if let Some(table_name) = loopback_table {
            let Some(table_id) = self.resolve_table_id(table_name).await else {
                debug!(interface = %desired.name, table = %table_name, "table id not resolvable yet");
                return Ok(());
            };
            self.ensure_loopback_link(&loopback_ifname(table_id))
                .await?
        } else {
            let Some(link) = self.find_link(&desired.name).await? else {
                // nos-interfaced never creates ordinary interfaces — this
                // is a normal, expected condition for a not-yet-present
                // interface, not an error.
                debug!(interface = %desired.name, "interface not present in netns yet");
                return Ok(());
            };
            link
        };
        let index = link.header.index;

        if let Some(table_name) = loopback_table {
            // A loopback interface carries its flat L3 config directly
            // (`desired.addresses`/`routing_table`) — it never has
            // `subinterfaces`/`switching_profile`/`port_aggregate`, so
            // there's nothing for `reconcile_physical_link` to share here.
            self.reconcile_addresses(&desired.name, index, &desired.addresses, None, true)
                .await?;
            let vrf_ifname = self.resolve_vrf_name(table_name).await;
            self.reconcile_master_lookup(&desired.name, &link, vrf_ifname, MasterKind::Vrf)
                .await?;
        } else {
            self.reconcile_physical_link(
                &desired.name,
                &link,
                &desired.switching_profile_members,
                &desired.member_inner_vlans,
                &desired.isolated_members,
                desired.port_aggregate.as_deref(),
                desired.port_aggregate_active,
                &desired.subinterfaces,
                want,
                &desired.stp,
            )
            .await?;
        }

        let mut link_set = LinkUnspec::new_with_index(index);
        link_set = if desired.stp.err_disabled || desired.shutdown {
            link_set.down()
        } else {
            link_set.up()
        };
        let mtu_changed = if let Some(mtu) = want.and_then(|want| mtu_change(&link, want)) {
            link_set = link_set.mtu(mtu);
            info!(interface = %desired.name, mtu, evt = "applied-interface-mtu", "applied interface mtu");
            true
        } else {
            false
        };
        if let Some(alias) = alias_change(&link, desired.description.as_deref()) {
            link_set = link_set.append_extra_attribute(LinkAttribute::IfAlias(alias));
            info!(interface = %desired.name, "applied interface description");
        }
        self.handle.link().set(link_set.build()).execute().await?;
        if mtu_changed {
            // The kernel has the new MTU: wake ospfd and friends (#1963).
            self.links.applied();
        }
        trace!(interface = %desired.name, "ensuring interface administratively up");
        if loopback_table.is_none() {
            // Up means the kernel opened a freshly enslaved port: close it.
            self.reconcile_stp_port(
                &desired.name,
                untagged_domain(&desired.switching_profile_members),
                &desired.stp,
            )
            .await?;
        }
        Ok(())
    }

    async fn remove(&self, name: &str) -> Result<(), DriverError> {
        if let Some(table_name) = loopback_table_name(name) {
            let Some(table_id) = self.resolve_table_id(table_name).await else {
                debug!(interface = %name, table = %table_name, "table id not resolvable yet, nothing to remove");
                return Ok(());
            };
            let kernel_name = loopback_ifname(table_id);
            let Some(link) = self.find_link(&kernel_name).await? else {
                debug!(interface = %name, device = %kernel_name, "loopback device not present, nothing to remove");
                return Ok(());
            };
            self.reconcile_addresses(&kernel_name, link.header.index, &[], None, true)
                .await?;
            self.handle.link().del(link.header.index).execute().await?;
            info!(interface = %name, device = %kernel_name, evt = "deleted-loopback-device", "deleted loopback device");
            return Ok(());
        }

        let Some(link) = self.find_link(name).await? else {
            debug!(interface = %name, "interface not present in netns, nothing to remove");
            return Ok(());
        };
        self.reconcile_tagged_subinterfaces(
            name,
            link.header.index,
            &[],
            None,
            &StpPorts::default(),
        )
        .await?;
        self.reconcile_addresses(name, link.header.index, &[], None, false)
            .await?;
        self.reconcile_master(name, &link, None, MasterKind::Vrf)
            .await?;
        self.stp_release(name, link.header.index).await?;
        Ok(())
    }

    /// Ensures a bridge device named from `desired.name`'s persisted bridge
    /// id (see `bridge_registry`) exists — find-or-create, same shape as
    /// `ensure_loopback_link`/`nos-ribd`'s `ensure_vrf` — then reconciles
    /// `desired.addresses`/`routing_table` directly onto that bridge device,
    /// the same two calls `apply` makes for a physical/loopback link's own
    /// L3 config, making the bridge an SVI.
    async fn ensure_broadcast_domain(
        &self,
        desired: &BroadcastDomainState,
    ) -> Result<String, DriverError> {
        let bridge_id =
            bridge_registry::ensure_bridge_id(&self.bridge_registry_path, &desired.name)?;
        let ifname = bridge_registry::bridge_ifname(bridge_id);
        let link = if let Some(link) = self.find_link(&ifname).await? {
            link
        } else {
            self.handle
                .link()
                .add(
                    LinkBridge::new(&ifname)
                        .address(random_local_mac().to_vec())
                        .build(),
                )
                .execute()
                .await?;
            info!(domain = %desired.name, bridge = %ifname, evt = "created-broadcast-domain-bridge", "created broadcast domain bridge");
            self.links.applied();
            self.find_link(&ifname)
                .await?
                .ok_or_else(|| DriverError::LinkNotFoundAfterCreate(ifname.clone()))?
        };

        bridge_vlan::reconcile_filtering(
            &self.handle,
            &desired.name,
            &ifname,
            &link,
            desired.vlan_aware,
        )
        .await?;
        super::bridge_mcast::reconcile_mcast(&self.handle, desired, &ifname, link.header.index)
            .await;
        self.reconcile_addresses(&ifname, link.header.index, &desired.addresses, None, true)
            .await?;
        let vrf_ifname = self.vrf_lookup(desired.routing_table.as_deref()).await;
        self.reconcile_master_lookup(&ifname, &link, vrf_ifname, MasterKind::Vrf)
            .await?;

        let mut link_set = LinkUnspec::new_with_index(link.header.index).up();
        if let Some(alias) = alias_change(&link, desired.description.as_deref()) {
            link_set = link_set.append_extra_attribute(LinkAttribute::IfAlias(alias));
        }
        // #1748: the anycast gateway MAC, set in place (never a rebuild, #812).
        // ponytail: removing it keeps the MAC until the bridge is recreated; restore a random one if that matters.
        if let Some(mac) = desired.anycast_mac.filter(|m| link_mac(&link) != Some(*m)) {
            link_set = link_set.address(mac.to_vec());
            info!(domain = %desired.name, bridge = %ifname, mac = %fmt_mac(mac), "set anycast gateway mac");
        }
        self.handle.link().set(link_set.build()).execute().await?;
        Ok(ifname)
    }

    /// Deletes `domain`'s bridge device, if one was ever created for it.
    /// Never touches the bridge-id registry entry — same reasoning as
    /// `nos-ribd`'s VRF teardown: a later restart (or the domain being
    /// re-added) recreates the identically-named bridge.
    async fn remove_broadcast_domain(&self, domain: &str) -> Result<(), DriverError> {
        let Lookup::Found(bridge_id) =
            bridge_registry::lookup_bridge_id(&self.bridge_registry_path, domain)
        else {
            debug!(domain = %domain, "no bridge id allocated, nothing to tear down");
            return Ok(());
        };
        let ifname = bridge_registry::bridge_ifname(bridge_id);
        if let Some(link) = self.find_link(&ifname).await? {
            self.handle.link().del(link.header.index).execute().await?;
            info!(domain = %domain, bridge = %ifname, evt = "deleted-broadcast-domain-bridge", "deleted broadcast domain bridge");
        }
        Ok(())
    }

    /// Ensures a bond device named from `desired.name`'s persisted bond id
    /// (see `port_aggregate_registry`) exists — find-or-create, same shape
    /// as `ensure_broadcast_domain`'s bridge — then reconciles the bond's
    /// own `switching_profile`/`mtu`/`subinterfaces` via the same
    /// `reconcile_physical_link` helper `apply` uses for a physical
    /// interface, since the config surface is identical.
    async fn ensure_port_aggregate(
        &self,
        desired: &PortAggregateState,
    ) -> Result<String, DriverError> {
        let bond_id = port_aggregate_registry::ensure_port_aggregate_id(
            &self.port_aggregate_registry_path,
            &desired.name,
        )?;
        let ifname = port_aggregate_registry::port_aggregate_ifname(bond_id);
        // Before the bond exists, so its first link event already names it.
        self.links.set_port_aggregate(&ifname, Some(&desired.name));
        let link = if let Some(link) = self.find_link(&ifname).await? {
            link
        } else {
            self.handle
                .link()
                .add(
                    LinkBond::new(&ifname)
                        .mode(bond_mode_of(desired.mode))
                        .build(),
                )
                .execute()
                .await?;
            info!(port_aggregate = %desired.name, bond = %ifname, mode = ?desired.mode, evt = "created-port-aggregate-bond", "created port aggregate bond");
            self.links.applied();
            self.find_link(&ifname)
                .await?
                .ok_or_else(|| DriverError::LinkNotFoundAfterCreate(ifname.clone()))?
        };
        let index = link.header.index;

        self.reconcile_physical_link(
            &ifname,
            &link,
            &desired.switching_profile_members,
            &desired.member_inner_vlans,
            &desired.isolated_members,
            None,
            true,
            &desired.subinterfaces,
            Some(desired.mtu.unwrap_or(DEFAULT_MTU)),
            &desired.stp,
        )
        .await?;

        let mut link_set = LinkUnspec::new_with_index(index);
        link_set = if desired.stp.err_disabled || desired.shutdown {
            link_set.down()
        } else {
            link_set.up()
        };
        let mtu_changed = if let Some(mtu) = mtu_change(&link, desired.mtu.unwrap_or(DEFAULT_MTU)) {
            link_set = link_set.mtu(mtu);
            info!(port_aggregate = %desired.name, mtu, "applied port aggregate mtu");
            true
        } else {
            false
        };
        if let Some(alias) = alias_change(&link, desired.description.as_deref()) {
            link_set = link_set.append_extra_attribute(LinkAttribute::IfAlias(alias));
            info!(port_aggregate = %desired.name, "applied port aggregate description");
        }
        self.handle.link().set(link_set.build()).execute().await?;
        if mtu_changed {
            self.links.applied();
        }
        self.reconcile_stp_port(
            &ifname,
            untagged_domain(&desired.switching_profile_members),
            &desired.stp,
        )
        .await?;
        Ok(ifname)
    }

    /// Deletes `name`'s bond device, if one was ever created for it. Never
    /// touches the port-aggregate-id registry entry — same reasoning as
    /// `remove_broadcast_domain`.
    async fn remove_port_aggregate(&self, name: &str) -> Result<(), DriverError> {
        let Lookup::Found(bond_id) = port_aggregate_registry::lookup_port_aggregate_id(
            &self.port_aggregate_registry_path,
            name,
        ) else {
            debug!(port_aggregate = %name, "no port aggregate id allocated, nothing to tear down");
            return Ok(());
        };
        let ifname = port_aggregate_registry::port_aggregate_ifname(bond_id);
        // Members outlive the bond: take our ingress drops off them first.
        let gone = SteeringState {
            aggregate: name.to_string(),
            ..SteeringState::default()
        };
        if let Err(e) = self.steer(&gone).await {
            warn!(port_aggregate = %name, error = %e, "failed to remove conversation steering");
        }
        if let Some(link) = self.find_link(&ifname).await? {
            self.handle.link().del(link.header.index).execute().await?;
            info!(port_aggregate = %name, bond = %ifname, evt = "deleted-port-aggregate-bond", "deleted port aggregate bond");
        }
        self.links.set_port_aggregate(&ifname, None);
        Ok(())
    }

    async fn set_mpls_input(&self, name: &str, enabled: bool) -> Result<(), DriverError> {
        self.mpls_input.set(name, enabled)
    }

    async fn apply_l3_settings(&self, desired: &[&InterfaceState]) -> Result<(), DriverError> {
        let mut lo = HashMap::new();
        for i in desired {
            if let Some(table) = loopback_table_name(&i.name)
                && let Some(id) = self.resolve_table_id(table).await
            {
                lo.insert(table.to_string(), loopback_ifname(id));
            }
        }
        self.l3
            .apply(&super::sysctl::targets(desired, |t| lo.get(t).cloned()));
        Ok(())
    }

    async fn link_local_address(&self, kernel_interface: &str) -> Option<Ipv6Addr> {
        let link = self.find_link(kernel_interface).await.ok()??;
        let mut addrs = self
            .handle
            .address()
            .get()
            .set_link_index_filter(link.header.index)
            .execute();
        while let Ok(Some(msg)) = addrs.try_next().await {
            if msg.header.scope != AddressScope::Link {
                continue;
            }
            if let Some(IpAddr::V6(addr)) = msg.attributes.iter().find_map(|a| match a {
                AddressAttribute::Address(ip) => Some(*ip),
                _ => None,
            }) {
                return Some(addr);
            }
        }
        None
    }

    async fn bridge_mtu(&self, kernel_interface: &str) -> Option<u32> {
        let link = self.find_link(kernel_interface).await.ok()??;
        link.attributes.iter().find_map(|a| match a {
            LinkAttribute::Mtu(mtu) => Some(*mtu),
            _ => None,
        })
    }

    async fn neighbours(
        &self,
        family: nos_proto::NeighbourFamily,
    ) -> Result<Vec<super::neighbours::RawNeighbour>, DriverError> {
        use nos_proto::{NeighbourFamily, NeighbourState as S};
        let mut names: HashMap<u32, String> = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            if let Some(n) = l.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfName(n) => Some(n.clone()),
                _ => None,
            }) {
                names.insert(l.header.index, n);
            }
        }
        let af = match family {
            NeighbourFamily::V4 => AddressFamily::Inet,
            NeighbourFamily::V6 => AddressFamily::Inet6,
        };
        let mut dump = self
            .handle
            .neighbours()
            .get()
            .set_address_family(af)
            .execute();
        let mut out = Vec::new();
        while let Some(m) = dump.try_next().await? {
            let mut address = None;
            let mut mac = None;
            for a in &m.attributes {
                match a {
                    NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) => {
                        address = Some(IpAddr::V4(*a));
                    }
                    NeighbourAttribute::Destination(NeighbourAddress::Inet6(a)) => {
                        address = Some(IpAddr::V6(*a));
                    }
                    NeighbourAttribute::LinkLayerAddress(b) => {
                        mac = super::neighbours::mac_text(b);
                    }
                    _ => {}
                }
            }
            let (Some(address), Some(interface)) = (address, names.get(&m.header.ifindex)) else {
                continue;
            };
            let state = match m.header.state {
                NeighbourState::Reachable => S::Reachable,
                NeighbourState::Stale => S::Stale,
                NeighbourState::Delay => S::Delay,
                NeighbourState::Probe => S::Probe,
                NeighbourState::Failed => S::Failed,
                NeighbourState::Permanent => S::Permanent,
                NeighbourState::Noarp => S::Noarp,
                _ => S::Incomplete,
            };
            out.push(super::neighbours::RawNeighbour {
                address,
                mac,
                interface: interface.clone(),
                state,
                origin: super::neighbours::origin(
                    m.header.state == NeighbourState::Permanent,
                    m.header.flags.contains(NeighbourFlags::ExtLearned),
                ),
            });
        }
        Ok(out)
    }

    async fn bridge_fdb(
        &self,
        bridge: &str,
    ) -> Result<Vec<super::bridge_fdb::RawFdbEntry>, DriverError> {
        let bridge_index = self
            .find_link(bridge)
            .await?
            .map(|l| l.header.index)
            .ok_or_else(|| DriverError::Other(format!("bridge {bridge} does not exist")))?;
        let mut names: HashMap<u32, String> = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            if let Some(n) = l.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfName(n) => Some(n.clone()),
                _ => None,
            }) {
                names.insert(l.header.index, n);
            }
        }
        let mut dump = self
            .handle
            .neighbours()
            .get()
            .set_address_family(AddressFamily::Bridge)
            .execute();
        let mut out = Vec::new();
        while let Some(m) = dump.try_next().await? {
            let (mut mac, mut vlan, mut master, mut used) = (None, 0, None, None);
            for a in &m.attributes {
                match a {
                    NeighbourAttribute::LinkLayerAddress(b) => {
                        mac = super::neighbours::mac_text(b);
                    }
                    NeighbourAttribute::Vlan(v) => vlan = *v,
                    NeighbourAttribute::Controller(i) => master = Some(*i),
                    // `used` is in USER_HZ ticks (100 per second).
                    NeighbourAttribute::CacheInfo(c) => used = Some(c.used / 100),
                    _ => {}
                }
            }
            let ours = master == Some(bridge_index) || m.header.ifindex == bridge_index;
            let (Some(mac), Some(port), true) = (mac, names.get(&m.header.ifindex), ours) else {
                continue;
            };
            out.push(super::bridge_fdb::RawFdbEntry {
                mac,
                port: port.clone(),
                vlan,
                permanent: m.header.state == NeighbourState::Permanent,
                extern_learn: m.header.flags.contains(NeighbourFlags::ExtLearned),
                noarp: m.header.state == NeighbourState::Noarp,
                age_secs: used,
            });
        }
        Ok(out)
    }

    async fn ensure_mirror_devices(
        &self,
        specs: &[super::erspan::ErspanSpec],
    ) -> Result<(), DriverError> {
        use super::erspan::{info_data, ALIAS_PREFIX};
        use rtnetlink::packet_route::link::{InfoData, InfoKind, LinkInfo};

        // The devices we own: name -> (ifindex, alias).
        let mut ours: HashMap<String, (u32, String)> = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            let alias = l.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfAlias(s) if s.starts_with(ALIAS_PREFIX) => Some(s.clone()),
                _ => None,
            });
            if let (Some(alias), Some(name)) = (alias, link_name(&l)) {
                ours.insert(name.to_string(), (l.header.index, alias));
            }
        }
        let mut wanted = BTreeSet::new();
        for spec in specs {
            let dev = spec.device();
            wanted.insert(dev.clone());
            let link_index = match &spec.table {
                None => None,
                Some(t) => match self.vrf_lookup(Some(t)).await {
                    Lookup::Found(vrf) => self.find_link(&vrf).await?.map(|l| l.header.index),
                    _ => None,
                },
            };
            if spec.table.is_some() && link_index.is_none() {
                debug!(session = %spec.session, "erspan underlay vrf not resolvable yet");
                continue;
            }
            match ours.get(&dev) {
                Some((_, alias)) if *alias == spec.alias() => {
                    self.links.set_mirror_session(&dev, Some(&spec.session));
                    continue;
                }
                Some((index, _)) => {
                    self.handle.link().del(*index).execute().await?;
                }
                None => {}
            }
            // A device of that name without our marker (a half-made one): redo it.
            if let Some(stale) = self.find_link(&dev).await? {
                self.handle.link().del(stale.header.index).execute().await?;
            }
            let mut msg = LinkMessage::default();
            msg.attributes.push(LinkAttribute::IfName(dev.clone()));
            msg.attributes.push(LinkAttribute::IfAlias(spec.alias()));
            msg.attributes.push(LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Other(spec.kind().to_string())),
                LinkInfo::Data(InfoData::Other(info_data(spec, link_index))),
            ]));
            self.handle.link().add(msg).execute().await.map_err(|e| {
                DriverError::Other(format!(
                    "add {} {dev} (link {link_index:?}): {e}",
                    spec.kind()
                ))
            })?;
            let link = self
                .find_link(&dev)
                .await?
                .ok_or_else(|| DriverError::LinkNotFoundAfterCreate(dev.clone()))?;
            self.handle
                .link()
                .set(
                    LinkUnspec::new_with_index(link.header.index)
                        .up()
                        .append_extra_attribute(LinkAttribute::IfAlias(spec.alias()))
                        .build(),
                )
                .execute()
                .await?;
            info!(session = %spec.session, device = %dev, "created erspan device");
            self.links.set_mirror_session(&dev, Some(&spec.session));
            self.links.applied();
        }
        for (dev, (index, _)) in ours {
            if wanted.contains(&dev) {
                continue;
            }
            self.handle.link().del(index).execute().await?;
            self.links.set_mirror_session(&dev, None);
            info!(device = %dev, "removed erspan device");
        }
        Ok(())
    }

    async fn ensure_macsec_links(
        &self,
        specs: &[super::macsec::MacsecLinkSpec],
    ) -> Result<(), DriverError> {
        use super::macsec::{macsec_info, matches_spec, LINK_ALIAS};

        // Our macsec devices: name -> (ifindex, message).
        let mut ours: HashMap<String, (u32, LinkMessage)> = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            let mine = l
                .attributes
                .iter()
                .any(|a| matches!(a, LinkAttribute::IfAlias(s) if s == LINK_ALIAS));
            if let (true, Some(name)) = (mine, link_name(&l)) {
                ours.insert(name.to_string(), (l.header.index, l.clone()));
            }
        }
        let wanted: HashSet<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        for spec in specs {
            let Some(parent) = self.find_link(&spec.parent).await? else {
                debug!(parent = %spec.parent, "macsec parent device absent, skipped");
                continue;
            };
            match ours.get(&spec.name) {
                Some((_, l)) if matches_spec(l, spec, parent.header.index) => continue,
                Some((index, _)) => {
                    self.handle.link().del(*index).execute().await?;
                }
                None => {
                    if self.find_link(&spec.name).await?.is_some() {
                        warn!(device = %spec.name, "a device of this name exists and is not ours, macsec link not created");
                        continue;
                    }
                }
            }
            let mut msg = LinkMessage::default();
            msg.attributes
                .push(LinkAttribute::IfName(spec.name.clone()));
            msg.attributes
                .push(LinkAttribute::IfAlias(LINK_ALIAS.to_string()));
            msg.attributes
                .push(LinkAttribute::Link(parent.header.index));
            msg.attributes.push(LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::MacSec),
                LinkInfo::Data(rtnetlink::packet_route::link::InfoData::MacSec(
                    macsec_info(spec),
                )),
            ]));
            self.handle.link().add(msg).execute().await.map_err(|e| {
                DriverError::Other(format!("add macsec {} on {}: {e}", spec.name, spec.parent))
            })?;
            // The kernel ignores the alias on creation: mark it now (like the erspan devices).
            if let Some(l) = self.find_link(&spec.name).await? {
                self.handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(l.header.index)
                            .append_extra_attribute(LinkAttribute::IfAlias(LINK_ALIAS.to_string()))
                            .build(),
                    )
                    .execute()
                    .await?;
            }
            info!(parent = %spec.parent, device = %spec.name, "created macsec link");
            self.links.applied();
        }
        for (name, (index, _)) in ours {
            if !wanted.contains(name.as_str()) {
                self.handle.link().del(index).execute().await?;
                info!(device = %name, "removed macsec link");
            }
        }
        Ok(())
    }

    async fn apply_macsec(&self, desired: &nos_proto::MacsecState) -> Result<(), DriverError> {
        use super::macsec::{plan, Step};
        use nos_macsec_netlink::{Macsec, SaSpec};
        use rtnetlink::packet_route::link::{InfoData, InfoMacSec};

        let Some(link) = self.find_link(&desired.interface).await? else {
            debug!(device = %desired.interface, "macsec link absent, associations not programmed yet");
            return Ok(());
        };
        let ifindex = link.header.index;
        let blocking = |e: tokio::task::JoinError| DriverError::Other(format!("macsec task: {e}"));
        let io = |what: &str, e: std::io::Error| DriverError::Other(format!("macsec {what}: {e}"));
        let cur = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
            let m = Macsec::open()?;
            Ok((m, m.dump()?))
        })
        .await
        .map_err(blocking)?
        .map_err(|e| io("dump", e))?;
        let (m, dump) = cur;
        let secy = dump
            .into_iter()
            .find(|s| s.ifindex == ifindex)
            .unwrap_or_default();
        let xpn = desired.cipher.xpn();
        let sa_of = |an: u8, ssci: u32| -> Option<SaSpec> {
            let d = desired.sas.iter().find(|s| s.an == an)?;
            Some(SaSpec {
                an,
                key: d.key.clone(),
                key_id: d.key_id,
                pn: 1,
                xpn: xpn.then_some((ssci, d.salt)),
                active: true,
            })
        };
        for step in plan(desired, &secy) {
            match step {
                Step::SetEncoding(an) => {
                    let mut msg = LinkMessage::default();
                    msg.header.index = ifindex;
                    msg.attributes.push(LinkAttribute::LinkInfo(vec![
                        LinkInfo::Kind(InfoKind::MacSec),
                        LinkInfo::Data(InfoData::MacSec(vec![InfoMacSec::EncodingSa(an)])),
                    ]));
                    // RTM_NEWLINK on the existing device (what `ip link set .. type macsec`
                    // sends): RTM_SETLINK never reaches the link type's `changelink`.
                    let mut req = NetlinkMessage::from(RouteNetlinkMessage::NewLink(msg));
                    req.header.flags = NLM_F_REQUEST | NLM_F_ACK;
                    let mut response = self.handle.clone().request(req)?;
                    while let Some(m) = response.next().await {
                        if let NetlinkPayload::Error(e) = m.payload
                            && e.raw_code() != 0
                        {
                            return Err(rtnetlink::Error::NetlinkError(e).into());
                        }
                    }
                    info!(device = %desired.interface, an, "macsec encoding association switched");
                }
                step => {
                    let ssci_of = |sci: [u8; 8]| {
                        desired
                            .peers
                            .iter()
                            .find(|p| p.sci == sci)
                            .map_or(0, |p| p.ssci)
                    };
                    let own = desired.sas.iter().find(|s| s.tx).map_or(0, |s| s.tx_ssci);
                    let spec_tx = match &step {
                        Step::AddTxSa(an) => sa_of(*an, own),
                        _ => None,
                    };
                    let spec_rx = match &step {
                        Step::AddRxSa(sci, an) => sa_of(*an, ssci_of(*sci)),
                        _ => None,
                    };
                    let what = format!("{step:?}");
                    tokio::task::spawn_blocking(move || match step {
                        Step::DelRxSc(sci) => m.del_rx_sc(ifindex, sci),
                        Step::AddRxSc(sci) => m.add_rx_sc(ifindex, sci),
                        // The kernel refuses to delete an active association (EBUSY).
                        Step::DelRxSa(sci, an) => {
                            let _ = m.upd_rx_sa(ifindex, sci, an, false);
                            m.del_rx_sa(ifindex, sci, an)
                        }
                        Step::AddRxSa(sci, _) => {
                            m.add_rx_sa(ifindex, sci, &spec_rx.expect("a receive association"))
                        }
                        Step::DelTxSa(an) => {
                            let _ = m.upd_tx_sa(ifindex, an, false);
                            m.del_tx_sa(ifindex, an)
                        }
                        Step::AddTxSa(_) => {
                            m.add_tx_sa(ifindex, &spec_tx.expect("a transmit association"))
                        }
                        Step::SetEncoding(_) => Ok(()),
                    })
                    .await
                    .map_err(blocking)?
                    .map_err(|e| io(&what, e))?;
                }
            }
        }
        Ok(())
    }

    async fn macsec_kernel(&self, name: &str) -> nos_proto::MacsecKernel {
        use nos_macsec_netlink::Macsec;
        use nos_proto::MacsecSaCounters;

        let Ok(Some(link)) = self.find_link(name).await else {
            return nos_proto::MacsecKernel::default();
        };
        let ifindex = link.header.index;
        let dump = tokio::task::spawn_blocking(move || Macsec::open()?.dump()).await;
        let Ok(Ok(dump)) = dump else {
            return nos_proto::MacsecKernel::default();
        };
        let Some(secy) = dump.into_iter().find(|s| s.ifindex == ifindex) else {
            return nos_proto::MacsecKernel::default();
        };
        let mut sas: Vec<MacsecSaCounters> = secy
            .tx_sas
            .iter()
            .map(|s| MacsecSaCounters {
                direction: "tx".into(),
                sci: String::new(),
                an: s.an,
                active: s.active,
                next_pn: s.next_pn,
                packets: s.packets,
            })
            .collect();
        for sc in &secy.rx_scs {
            sas.extend(sc.sas.iter().map(|s| MacsecSaCounters {
                direction: "rx".into(),
                sci: super::macsec::hex(&sc.sci),
                an: s.an,
                active: s.active,
                next_pn: s.next_pn,
                packets: s.packets,
            }));
        }
        nos_proto::MacsecKernel {
            present: true,
            encoding_sa: secy.encoding_sa,
            sas,
        }
    }

    async fn apply_vrrp(&self, specs: &[super::vrrp::VrrpSpec]) -> Result<(), DriverError> {
        use nos_proto::schema::vrrp::{macvlan_name, MACVLAN_ALIAS};
        use rtnetlink::packet_route::link::MacVlanMode;
        use rtnetlink::LinkMacVlan;

        // Our macvlans: name -> (ifindex, parent ifindex, mac).
        let mut ours: HashMap<String, (u32, Option<u32>, Option<[u8; 6]>)> = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            let mine = l
                .attributes
                .iter()
                .any(|a| matches!(a, LinkAttribute::IfAlias(s) if s == MACVLAN_ALIAS));
            if let (true, Some(name)) = (mine, link_name(&l)) {
                let parent = l.attributes.iter().find_map(|a| match a {
                    LinkAttribute::Link(i) => Some(*i),
                    _ => None,
                });
                ours.insert(name.to_string(), (l.header.index, parent, link_mac(&l)));
            }
        }
        let mut wanted = BTreeSet::new();
        for spec in specs {
            let Some(parent) = self.find_link(&spec.parent).await? else {
                debug!(parent = %spec.parent, "vrrp parent device absent, skipped");
                continue;
            };
            let name = macvlan_name(parent.header.index, spec.id.vrid, spec.id.v6);
            wanted.insert(name.clone());
            let link = if let Some(l) = self.find_link(&name).await? {
                l
            } else {
                self.handle
                    .link()
                    .add(
                        LinkMacVlan::new(&name, parent.header.index, MacVlanMode::Bridge)
                            .address(spec.vmac.to_vec())
                            .append_extra_attribute(LinkAttribute::IfAlias(
                                MACVLAN_ALIAS.to_string(),
                            ))
                            .build(),
                    )
                    .execute()
                    .await
                    .map_err(|e| DriverError::Other(format!("add macvlan {name}: {e}")))?;
                info!(parent = %spec.parent, device = %name, vrid = spec.id.vrid, "created vrrp macvlan");
                self.links.applied();
                self.find_link(&name)
                    .await?
                    .ok_or_else(|| DriverError::LinkNotFoundAfterCreate(name.clone()))?
            };
            let index = link.header.index;
            // No link-local of its own (both routers would derive the same
            // one from the VMAC) and no DAD on a virtual address.
            sysctl_set(&format!("net/ipv6/conf/{name}/addr_gen_mode"), "1");
            sysctl_set(&format!("net/ipv6/conf/{name}/accept_dad"), "0");
            if !spec.id.v6 {
                // Only the macvlan answers ARP for a virtual address.
                sysctl_set(&format!("net/ipv4/conf/{}/arp_ignore", spec.parent), "1");
            }
            let vrf = self.vrf_lookup(spec.routing_table.as_deref()).await;
            self.reconcile_master_lookup(&name, &link, vrf, MasterKind::Vrf)
                .await?;
            let mut set = LinkUnspec::new_with_index(index).up();
            let parent_mtu = parent.attributes.iter().find_map(|a| match a {
                LinkAttribute::Mtu(m) => Some(*m),
                _ => None,
            });
            if let Some(m) = parent_mtu.and_then(|m| mtu_change(&link, m)) {
                set = set.mtu(m);
            }
            self.handle.link().set(set.build()).execute().await?;
            let desired: Vec<InterfaceAddress> = if spec.active {
                spec.addresses
                    .iter()
                    .map(|a| InterfaceAddress {
                        address: super::vrrp::host_net(*a),
                        label: None,
                    })
                    .collect()
            } else {
                Vec::new()
            };
            self.reconcile_addresses(&name, index, &desired, None, true)
                .await?;
            if spec.drops() {
                // Installed once: a re-add would reset the drop counters.
                let reqs = super::vrrp::accept_filters(index, spec);
                let rows =
                    tokio::task::spawn_blocking(move || nos_tc::dump(index, Hook::Ingress, 0))
                        .await
                        .map_err(|e| DriverError::Other(e.to_string()))?
                        .unwrap_or_default();
                if super::vrrp::installed(&rows) != super::vrrp::wanted(&reqs) {
                    self.tc(Request::Clsact { ifindex: index }, &[EEXIST])
                        .await?;
                    for r in super::vrrp::accept_filter_removal(index, spec.id.v6) {
                        self.tc(r, NO_FILTER).await?;
                    }
                    for r in reqs {
                        self.tc(r, &[]).await?;
                    }
                }
            } else {
                for r in super::vrrp::accept_filter_removal(index, spec.id.v6) {
                    self.tc(r, NO_FILTER).await?;
                }
            }
            if spec.bridge {
                // The VMAC is local to the bridge: delivered up, never flooded.
                self.handle
                    .neighbours()
                    .add_bridge(parent.header.index, &spec.vmac)
                    .flags(NeighbourFlags::Own)
                    .replace()
                    .execute()
                    .await?;
            }
        }
        for (dev, (index, parent, mac)) in ours {
            if wanted.contains(&dev) {
                continue;
            }
            if let (Some(p), Some(mac)) = (parent, mac) {
                // Its local FDB entry on a bridge parent, if any (ENOENT otherwise).
                let mut m = NeighbourMessage::default();
                m.header.family = AddressFamily::Bridge;
                m.header.ifindex = p;
                m.header.flags = NeighbourFlags::Own;
                m.attributes
                    .push(NeighbourAttribute::LinkLayerAddress(mac.to_vec()));
                let _ = self.handle.neighbours().del(m).execute().await;
            }
            self.handle.link().del(index).execute().await?;
            info!(device = %dev, "removed vrrp macvlan");
            self.links.applied();
        }
        Ok(())
    }

    async fn port_dynamic_macs(
        &self,
        port: &BridgePortRef,
        bridge: &str,
    ) -> Result<usize, DriverError> {
        let Some(link) = self.find_port_link(port).await? else {
            return Ok(0);
        };
        let name = link_name(&link).unwrap_or_default();
        Ok(self
            .bridge_fdb(bridge)
            .await?
            .iter()
            .filter(|e| e.port == name && e.dynamic())
            .count())
    }

    async fn trim_port_dynamic_macs(
        &self,
        port: &BridgePortRef,
        bridge: &str,
        keep: usize,
    ) -> Result<(), DriverError> {
        let Some(link) = self.find_port_link(port).await? else {
            return Ok(());
        };
        let name = link_name(&link).unwrap_or_default();
        let mut own: Vec<_> = self
            .bridge_fdb(bridge)
            .await?
            .into_iter()
            .filter(|e| e.port == name && e.dynamic())
            .collect();
        // The newest entries (smallest age) overshot the limit.
        // ponytail: ages have 1 s resolution, so a tie may drop an older entry.
        own.sort_by_key(|e| e.age_secs.unwrap_or(u32::MAX));
        let extra = own.len().saturating_sub(keep);
        for e in &own[..extra] {
            self.delete_bridge_fdb(bridge, e).await?;
        }
        Ok(())
    }

    async fn set_port_learning(
        &self,
        port: &BridgePortRef,
        learning: bool,
        locked: bool,
    ) -> Result<(), DriverError> {
        let Some(link) = self.find_port_link(port).await? else {
            return Ok(());
        };
        let (name, index) = (link_name(&link).unwrap_or_default(), link.header.index);
        // Learning off first when cutting, locked off first when restoring:
        // a locked port with learning on would drop what it just learned.
        let steps = if learning {
            [
                (bridge_port::BridgePortFlag::Locked, locked),
                (bridge_port::BridgePortFlag::Learning, true),
            ]
        } else {
            [
                (bridge_port::BridgePortFlag::Learning, false),
                (bridge_port::BridgePortFlag::Locked, locked),
            ]
        };
        for (flag, want) in steps {
            bridge_port::reconcile_flag(self, name, index, flag, want).await?;
        }
        Ok(())
    }

    async fn delete_bridge_fdb(
        &self,
        _bridge: &str,
        entry: &super::bridge_fdb::RawFdbEntry,
    ) -> Result<(), DriverError> {
        let Some(port) = self.find_link(&entry.port).await? else {
            return Ok(());
        };
        let bytes: Vec<u8> = entry
            .mac
            .split(':')
            .filter_map(|h| u8::from_str_radix(h, 16).ok())
            .collect();
        let mut m = NeighbourMessage::default();
        m.header.family = AddressFamily::Bridge;
        m.header.ifindex = port.header.index;
        m.header.flags = NeighbourFlags::Controller;
        m.attributes
            .push(NeighbourAttribute::LinkLayerAddress(bytes));
        if entry.vlan != 0 {
            m.attributes.push(NeighbourAttribute::Vlan(entry.vlan));
        }
        match self.handle.neighbours().del(m).execute().await {
            Ok(()) => Ok(()),
            Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -2 => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn delete_neighbour(&self, interface: &str, address: IpAddr) -> Result<(), DriverError> {
        let Some(link) = self.find_link(interface).await? else {
            return Ok(());
        };
        let mut m = NeighbourMessage::default();
        m.header.ifindex = link.header.index;
        m.header.family = match address {
            IpAddr::V4(_) => AddressFamily::Inet,
            IpAddr::V6(_) => AddressFamily::Inet6,
        };
        m.attributes
            .push(NeighbourAttribute::Destination(match address {
                IpAddr::V4(a) => NeighbourAddress::Inet(a),
                IpAddr::V6(a) => NeighbourAddress::Inet6(a),
            }));
        match self.handle.neighbours().del(m).execute().await {
            Ok(()) => Ok(()),
            // Gone meanwhile (ENOENT): the goal is reached.
            Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -2 => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn mdb(&self, bridge: &str) -> Result<MdbSnapshot, DriverError> {
        let index = self
            .find_link(bridge)
            .await?
            .map(|l| l.header.index)
            .ok_or_else(|| DriverError::Other(format!("bridge {bridge} does not exist")))?;
        let dump = tokio::task::spawn_blocking(move || nos_mdb::dump(index))
            .await
            .map_err(|e| DriverError::Other(e.to_string()))??;
        let mut names = HashMap::new();
        let mut links = self.handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            if let Some(n) = l.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfName(n) => Some(n.clone()),
                _ => None,
            }) {
                names.insert(l.header.index, n);
            }
        }
        Ok(MdbSnapshot {
            bridge_index: index,
            dump,
            names,
        })
    }

    async fn kernel_device(&self, iface: &str) -> Option<String> {
        match loopback_table_name(iface) {
            Some(table) => self.resolve_table_id(table).await.map(loopback_ifname),
            None => Some(iface.to_string()),
        }
    }

    async fn link_oper(&self, kernel_interface: &str) -> Option<nos_proto::LinkOper> {
        self.links.oper(kernel_interface)
    }

    async fn link_counters(&self, kernel_interface: &str) -> Option<nos_proto::LinkCounters> {
        let link = match self.find_link(kernel_interface).await {
            Ok(l) => l?,
            Err(e) => {
                debug!(interface = %kernel_interface, error = %e, "link counters read failed");
                return None;
            }
        };
        link.attributes.iter().find_map(|a| match a {
            LinkAttribute::Stats64(s) => Some(counters_from_stats64(s)),
            _ => None,
        })
    }

    async fn link_speed_mbps(&self, kernel_interface: &str) -> Option<u32> {
        let path = format!("/sys/class/net/{kernel_interface}/speed");
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        parse_speed_mbps(&raw)
    }

    async fn set_bridge_port_state(
        &self,
        port: &BridgePortRef,
        state: StpPortState,
    ) -> Result<(), DriverError> {
        let link = self
            .find_port_link(port)
            .await?
            .filter(is_stp_port)
            .ok_or_else(|| DriverError::Other(format!("{port:?} is not a bridge port")))?;
        let name = link_name(&link).unwrap_or_default().to_string();
        self.write_port_state(&name, &link, state, false).await
    }

    async fn flush_bridge_port(&self, port: &BridgePortRef) -> Result<(), DriverError> {
        let link = self
            .find_port_link(port)
            .await?
            .filter(is_stp_port)
            .ok_or_else(|| DriverError::Other(format!("{port:?} is not a bridge port")))?;
        // `IFLA_BRPORT_FLUSH` is a flag attribute: no payload.
        self.set_port_attr(
            link.header.index,
            DefaultNla::new(IFLA_BRPORT_FLUSH, vec![]),
        )
        .await?;
        debug!(interface = %link_name(&link).unwrap_or_default(), "bridge port fdb flushed");
        Ok(())
    }

    async fn apply_conversation_steering(
        &self,
        desired: &SteeringState,
    ) -> Result<(), DriverError> {
        self.steer(desired).await
    }

    async fn steering_stats(&self, aggregate: &str) -> Vec<nos_proto::LacpLinkSteering> {
        let Some(applied) = self.steering.lock().unwrap().get(aggregate).cloned() else {
            return Vec::new();
        };
        let Some(bond) = self.bond_index(aggregate).await else {
            return Vec::new();
        };
        let egress: HashMap<u16, u64> = self
            .steering_rows(bond, Hook::Egress, "mirred")
            .await
            .into_iter()
            .collect();
        let w = &applied.wanted;
        let members: BTreeSet<&String> = w.redirects.values().chain(w.drops.keys()).collect();
        let mut out = Vec::new();
        for m in members {
            let owned: Vec<u16> = w
                .redirects
                .iter()
                .filter(|(_, t)| *t == m)
                .map(|(c, _)| *c)
                .collect();
            let dropped = match self.find_link(m).await {
                Ok(Some(l)) => self
                    .steering_rows(l.header.index, Hook::Ingress, "gact")
                    .await
                    .iter()
                    .map(|r| r.1)
                    .sum(),
                _ => 0,
            };
            out.push(nos_proto::LacpLinkSteering {
                member: m.clone(),
                conversations: u32::try_from(owned.len()).unwrap_or(u32::MAX),
                redirected_packets: owned.iter().filter_map(|c| egress.get(c)).sum(),
                dropped_packets: dropped,
            });
        }
        out
    }

    fn watch_links(&self) -> LinkWatch {
        self.links.watch()
    }
}

/// Feeds `hub` from `RTMGRP_LINK` (subscribe first, dump second) and a 30 s
/// re-dump. Runs for the process lifetime; the table is warm before any
/// subscriber. ponytail: the re-dump is the only recovery from ENOBUFS and
/// from a dump overtaking a queued event; upgrade to a sequence-checked dump.
async fn run_link_watcher(hub: Arc<LinkHub>) {
    loop {
        match rtnetlink::new_multicast_connection(&[MulticastGroup::Link]) {
            Ok((connection, handle, mut messages)) => {
                tokio::spawn(connection);
                let mut tick = tokio::time::interval(Duration::from_secs(30));
                loop {
                    tokio::select! {
                        msg = messages.next() => match msg {
                            Some((m, _)) => match links::decode(m.payload) {
                                Some(Delta::Upsert(l)) => hub.upsert(l),
                                Some(Delta::Remove(n, i)) => hub.remove_if(&n, Some(i)),
                                None => {}
                            },
                            None => break,
                        },
                        // The first tick fires at once: the initial dump.
                        _ = tick.tick() => dump_links(&handle, &hub).await,
                    }
                }
                warn!("link watcher netlink stream ended, reconnecting");
            }
            Err(e) => warn!(error = %e, "link watcher could not open netlink, retrying"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A failed dump keeps the old table (no flap to empty).
async fn dump_links(handle: &Handle, hub: &LinkHub) {
    let mut stream = handle.link().get().execute();
    let mut all = Vec::new();
    loop {
        match stream.try_next().await {
            Ok(Some(m)) => all.extend(links::link_state(&m)),
            Ok(None) => break,
            Err(e) => {
                warn!(error = %e, "link dump failed, keeping previous table");
                return;
            }
        }
    }
    hub.replace_all(all);
}

/// Pure, netlink-free: `desired`/`observed` are both plain address lists —
/// no kernel involved, so this is directly unit-testable.
/// A random locally administered unicast MAC. Fixed on the bridge at creation
/// so it never auto-follows its lowest port: `nos-fdbd` enslaves `vx<vni>`
/// moments after the bridge exists, and the address change flushes the SVI's
/// neighbours and leaves hosts holding a stale gateway MAC (#812).
// ponytail: `RandomState` is per-process random, not cryptographic; only
// uniqueness between routers matters (46 random bits).
fn random_local_mac() -> [u8; 6] {
    use std::hash::{BuildHasher, Hasher};
    let r = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
        .to_be_bytes();
    [(r[0] & 0xfc) | 0x02, r[1], r[2], r[3], r[4], r[5]]
}

#[cfg(test)]
mod tests {
    #[test]
    fn bridge_mac_is_local_unicast_and_varies() {
        let a = super::random_local_mac();
        assert_eq!(a[0] & 0b11, 0b10, "locally administered, unicast");
        assert_ne!(a, super::random_local_mac());
    }

    use super::*;

    fn f(n: &str) -> Lookup<String> {
        Lookup::Found(n.into())
    }

    #[test]
    fn pick_master_precedence_and_unknown_never_falls_through() {
        use Lookup::{NotConfigured as N, Unknown as U};
        // Each kind alone: Found / NotConfigured / Unknown.
        assert_eq!(pick_master(f("v"), N, N), (f("v"), MasterKind::Vrf));
        assert_eq!(pick_master(N, f("b"), N), (f("b"), MasterKind::Bond));
        assert_eq!(pick_master(N, N, f("br")), (f("br"), MasterKind::Bridge));
        assert_eq!(pick_master(N, N, N), (N, MasterKind::Bridge));
        assert_eq!(pick_master(U, N, N), (U, MasterKind::Vrf));
        assert_eq!(pick_master(N, U, N), (U, MasterKind::Bond));
        assert_eq!(pick_master(N, N, U), (U, MasterKind::Bridge));
        // Higher precedence wins; Unknown above a Found is not skipped past.
        assert_eq!(pick_master(f("v"), f("b"), f("br")).1, MasterKind::Vrf);
        assert_eq!(pick_master(U, f("b"), f("br")), (U, MasterKind::Vrf));
        assert_eq!(pick_master(N, U, f("br")), (U, MasterKind::Bond));
        assert_eq!(pick_master(N, f("b"), U), (f("b"), MasterKind::Bond));
    }

    #[test]
    fn alias_is_written_only_when_it_differs() {
        let mut link = LinkMessage::default();
        assert_eq!(alias_change(&link, None), None);
        assert_eq!(alias_change(&link, Some("up")).as_deref(), Some("up"));
        link.attributes.push(LinkAttribute::IfAlias("up".into()));
        assert_eq!(alias_change(&link, Some("up")), None);
        assert_eq!(alias_change(&link, Some("down")).as_deref(), Some("down"));
        // A removed description leaves the alias alone.
        assert_eq!(alias_change(&link, None), None);
    }

    #[test]
    fn sub_link_names_round_trip_and_fit() {
        assert_eq!(sub_link_tag("100"), Some(VlanTag::Dot1q(100)));
        assert_eq!(sub_link_tag("ad100"), Some(VlanTag::Dot1ad(100)));
        assert_eq!(sub_link_tag("adx"), None);
        assert_eq!(sub_link_tag("x"), None);
        assert!(VlanTag::Dot1ad(4094).link_name("eth1").len() <= IFNAMSIZ_MAX);
        assert!(VlanTag::Dot1ad(4094).link_name("long-port").len() > IFNAMSIZ_MAX);
    }

    #[test]
    fn sub_link_shutdown_only_for_l3_subinterfaces() {
        let vrf = |shutdown| TaggedMaster::Vrf {
            dhcp: None,
            routing_table: None,
            addresses: Vec::new(),
            mtu: None,
            shutdown,
        };
        assert!(sub_link_down(&vrf(true)));
        assert!(!sub_link_down(&vrf(false)));
        assert!(!sub_link_down(&TaggedMaster::Bridge(
            "d".into(),
            Vec::new(),
            false
        )));
    }

    #[test]
    fn parent_is_raised_only_when_down_and_not_err_disabled() {
        assert!(parent_needs_up(LinkFlags::empty(), false));
        assert!(!parent_needs_up(LinkFlags::empty(), true));
        assert!(!parent_needs_up(LinkFlags::Up, false));
        assert!(!parent_needs_up(LinkFlags::Up, true));
    }

    #[test]
    fn enetdown_is_recognised_only_for_that_netlink_errno() {
        use netlink_packet_core::ErrorMessage;
        use std::num::NonZeroI32;
        let nl = |code: i32| {
            let mut m = ErrorMessage::default();
            m.code = NonZeroI32::new(code);
            rtnetlink::Error::NetlinkError(m)
        };
        assert!(is_enetdown(&nl(-ENETDOWN)));
        assert!(!is_enetdown(&nl(-ENODEV)));
        assert!(!is_enetdown(&rtnetlink::Error::RequestFailed));
    }

    #[test]
    fn mtu_change_only_when_the_link_differs() {
        let mut link = LinkMessage::default();
        link.attributes.push(LinkAttribute::Mtu(9000));
        assert_eq!(mtu_change(&link, 1500), Some(1500));
        assert_eq!(mtu_change(&link, 9000), None);
    }

    #[test]
    fn sub_link_mtu_prefers_the_override() {
        assert_eq!(sub_link_mtu(Some(1400), Some(9000)), Some(1400));
        assert_eq!(sub_link_mtu(None, Some(9000)), Some(9000));
        assert_eq!(sub_link_mtu(None, None), None);
    }

    fn link_with(infos: Vec<LinkInfo>) -> LinkMessage {
        let mut link = LinkMessage::default();
        link.attributes.push(LinkAttribute::LinkInfo(infos));
        link
    }

    #[test]
    fn blocking_is_written_as_disabled_the_only_state_that_sticks_without_stp() {
        assert_eq!(kernel_state(StpPortState::Blocking), BR_STATE_DISABLED);
        assert_eq!(kernel_state(StpPortState::Learning), BR_STATE_LEARNING);
        assert_eq!(kernel_state(StpPortState::Forwarding), BR_STATE_FORWARDING);
    }

    #[test]
    fn an_already_applied_state_is_logged_once_per_port_and_state() {
        let mut mem = StpMemory::default();
        assert!(mem.first_log(7, BR_STATE_FORWARDING));
        assert!(!mem.first_log(7, BR_STATE_FORWARDING));
        assert!(mem.first_log(7, BR_STATE_DISABLED));
        assert!(mem.first_log(8, BR_STATE_FORWARDING));
    }

    #[test]
    fn only_bridge_ports_other_than_vxlan_are_stp_ports() {
        let bridge_port = vec![LinkInfo::PortKind(InfoPortKind::Bridge)];
        assert!(is_stp_port(&link_with(bridge_port.clone())));
        assert!(!is_stp_port(&LinkMessage::default()));
        assert!(!is_stp_port(&link_with(vec![LinkInfo::PortKind(
            InfoPortKind::Bond
        )])));
        // The VTEP of a VNI domain is a bridge port too, and never ours.
        let mut vtep = bridge_port;
        vtep.push(LinkInfo::Kind(InfoKind::Vxlan));
        assert!(!is_stp_port(&link_with(vtep)));
    }

    #[test]
    fn the_observed_state_is_read_from_the_port_data() {
        assert_eq!(observed_port_state(&LinkMessage::default()), None);
        let link = link_with(vec![
            LinkInfo::PortKind(InfoPortKind::Bridge),
            LinkInfo::PortData(InfoPortData::BridgePort(vec![InfoBridgePort::State(
                rtnetlink::packet_route::link::BridgePortState::Forwarding,
            )])),
        ]);
        assert_eq!(observed_port_state(&link), Some(BR_STATE_FORWARDING));
    }

    #[test]
    fn a_tagged_member_is_its_sub_link() {
        assert_eq!(port_link_name("eth1", VlanTag::Untagged), "eth1");
        assert_eq!(port_link_name("bond3", VlanTag::Dot1q(100)), "bond3.100");
        assert_eq!(untagged_domain(&[("a".into(), VlanTag::Dot1q(5))]), None);
        assert_eq!(
            untagged_domain(&[
                ("a".into(), VlanTag::Dot1q(5)),
                ("b".into(), VlanTag::Untagged)
            ]),
            Some("b")
        );
    }

    #[test]
    fn the_trap_goes_in_before_enslavement_only_for_a_bridge_port_under_stp() {
        assert!(early_trap(true, Some("bd")));
        assert!(!early_trap(false, Some("bd")));
        assert!(!early_trap(true, None));
    }

    #[test]
    fn loopback_ifname_formats_from_id() {
        assert_eq!(loopback_ifname(100), "lo100");
    }

    /// Against the real kernel: needs `CAP_NET_ADMIN` in the current netns and
    /// `ip`/`bridge`/`tc` as the independent oracle, so run it in a throwaway
    /// one: `unshare -Urn cargo test -p nos-interface stp_kernel -- --ignored`.
    #[tokio::test]
    #[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
    #[allow(
        clippy::disallowed_types,
        reason = "test code: ip/bridge/tc are the independent oracle for the netlink writes (#228)"
    )]
    async fn stp_kernel_blocks_traps_and_restores_a_bridge_port() {
        let run = |cmd: &str| {
            let o = std::process::Command::new("sh")
                .args(["-c", cmd])
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "{cmd}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        run(
            "ip link add br0 type bridge stp_state 0; ip link add va type veth peer name vb; \
             ip link set va master br0; ip link set br0 up; ip link set va up; ip link set vb up",
        );
        let dir = tempfile::tempdir().unwrap();
        let driver = LinuxInterfaceDriver::new(
            dir.path().join("w.sock"),
            dir.path().join("bridges"),
            dir.path().join("aggregates"),
        )
        .unwrap();
        let mut stp = StpPorts {
            on: true,
            ..Default::default()
        };
        driver
            .reconcile_stp_port("va", Some("bd"), &stp)
            .await
            .unwrap();
        assert!(run("bridge link show dev va").contains("state disabled"));
        let filters = run("tc filter show dev va ingress");
        assert!(
            filters.contains("01:80:c2:00:00:00") && filters.contains("drop"),
            "{filters}"
        );
        assert!(filters.contains("01:00:0c:cc:cc:cd"), "{filters}");
        // A second pass changes nothing.
        driver
            .reconcile_stp_port("va", Some("bd"), &stp)
            .await
            .unwrap();

        let port = BridgePortRef {
            name: "va".into(),
            aggregate: false,
            tag: VlanTag::Untagged,
        };
        for (state, shown) in [
            (StpPortState::Learning, "state learning"),
            (StpPortState::Forwarding, "state forwarding"),
            (StpPortState::Blocking, "state disabled"),
        ] {
            driver.set_bridge_port_state(&port, state).await.unwrap();
            assert!(run("bridge link show dev va").contains(shown), "{shown}");
        }
        driver.flush_bridge_port(&port).await.unwrap();

        // The pushed state survives the next resync; off restores forwarding.
        stp.states.insert("bd".into(), StpPortState::Forwarding);
        driver
            .reconcile_stp_port("va", Some("bd"), &stp)
            .await
            .unwrap();
        assert!(run("bridge link show dev va").contains("state forwarding"));
        driver
            .set_bridge_port_state(&port, StpPortState::Blocking)
            .await
            .unwrap();
        stp.on = false;
        driver
            .reconcile_stp_port("va", Some("bd"), &stp)
            .await
            .unwrap();
        assert!(run("bridge link show dev va").contains("state forwarding"));
        assert!(!run("tc filter show dev va ingress").contains("drop"));
        // Not a bridge port: refused.
        run("ip link set va nomaster");
        assert!(driver
            .set_bridge_port_state(&port, StpPortState::Blocking)
            .await
            .is_err());
    }

    /// #338/#355: an admin-down parent is raised before its tagged sub-links
    /// (the e2e topology cannot control that precondition), unless BPDU guard
    /// holds it down. Run like the test above.
    #[tokio::test]
    #[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
    #[allow(
        clippy::disallowed_types,
        reason = "test code: ip is the independent oracle for the netlink writes (#228)"
    )]
    async fn tagged_subinterfaces_raise_an_admin_down_parent() {
        let run = |cmd: &str| {
            let o = std::process::Command::new("sh")
                .args(["-c", cmd])
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "{cmd}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        run("ip link add pa type veth peer name pb; ip link set pb up");
        let dir = tempfile::tempdir().unwrap();
        let driver = LinuxInterfaceDriver::new(
            dir.path().join("w.sock"),
            dir.path().join("bridges"),
            dir.path().join("aggregates"),
        )
        .unwrap();
        let desired = [(
            VlanTag::Dot1q(10),
            TaggedMaster::Vrf {
                dhcp: None,
                shutdown: false,
                routing_table: None,
                addresses: vec![],
                mtu: None,
            },
        )];
        let index = driver.find_link("pa").await.unwrap().unwrap().header.index;
        let is_up =
            |dev: &str| run(&format!("ip -o link show {dev}")).contains("<BROADCAST,MULTICAST,UP");
        let flags = |dev: &str| run(&format!("ip -o link show {dev}"));

        // BPDU guard holds the parent down: it stays down, the sub-link is made.
        let held = StpPorts {
            err_disabled: true,
            ..Default::default()
        };
        driver
            .reconcile_tagged_subinterfaces("pa", index, &desired, None, &held)
            .await
            .unwrap();
        assert!(!is_up("pa"), "{}", flags("pa"));
        assert!(!is_up("pa.10"), "{}", flags("pa.10"));

        // Otherwise the parent is raised, then the sub-link.
        driver
            .reconcile_tagged_subinterfaces("pa", index, &desired, None, &StpPorts::default())
            .await
            .unwrap();
        assert!(is_up("pa"), "{}", flags("pa"));
        assert!(is_up("pa.10"), "{}", flags("pa.10"));
    }
}

fn counters_from_stats64(s: &rtnetlink::packet_route::link::Stats64) -> nos_proto::LinkCounters {
    nos_proto::LinkCounters {
        rx_packets: s.rx_packets,
        rx_bytes: s.rx_bytes,
        rx_errors: s.rx_errors,
        rx_dropped: s.rx_dropped,
        tx_packets: s.tx_packets,
        tx_bytes: s.tx_bytes,
        tx_errors: s.tx_errors,
        tx_dropped: s.tx_dropped,
    }
}

/// sysfs `speed`: Mbit/s; `-1` (unknown) and `0` are `None`.
fn parse_speed_mbps(s: &str) -> Option<u32> {
    s.trim().parse::<u32>().ok().filter(|&v| v > 0)
}

#[cfg(test)]
mod speed_tests {
    use super::parse_speed_mbps;

    #[test]
    fn sysfs_speed_values() {
        assert_eq!(parse_speed_mbps("1000\n"), Some(1000));
        assert_eq!(parse_speed_mbps("-1\n"), None);
        assert_eq!(parse_speed_mbps("0"), None);
        assert_eq!(parse_speed_mbps("junk"), None);
        assert_eq!(parse_speed_mbps(""), None);
    }
}
