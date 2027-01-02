use std::net::{IpAddr, Ipv6Addr};

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

use crate::schema::InterfaceAddress;

/// Who holds a port err-disabled (#1859). Each source keeps its own set;
/// neither releases the other's.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ErrDisableSource {
    /// `nos-stpd`: BPDU guard, root guard or loop guard.
    Stp,
    /// `nos-udldd`: a unidirectional link.
    Udld,
    /// `nos-interfaced`: the port's MAC limit with `action shutdown` was hit
    /// (#1779).
    Mac,
    /// `nos-acld`: storm control with `action shutdown` hit its limit
    /// (#1778).
    Storm,
}

impl ErrDisableSource {
    /// The name shown in `err_disable_sources`.
    pub fn name(self) -> &'static str {
        match self {
            ErrDisableSource::Stp => "stp",
            ErrDisableSource::Udld => "udld",
            ErrDisableSource::Mac => "mac",
            ErrDisableSource::Storm => "storm",
        }
    }
}

/// One interface's current state, as reconciled by `nos-interfaced` from the
/// running config. Most fields reflect *desired* config; the observed kernel
/// state is in `link_local_address`, `speed_mbps` and `link`.
///
/// `addresses`/`routing_table` are populated only for a loopback interface
/// (flat L3 config, unchanged); every other interface's L3 config lives in
/// `subinterfaces` instead — see `schema::Subinterface`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, View)]
pub struct InterfaceStatus {
    /// Interface name.
    #[view(brief)]
    pub name: String,
    /// Configured addresses.
    #[view(text)]
    pub addresses: Vec<InterfaceAddress>,
    /// Routing table (VRF) the object is enslaved to, if any.
    #[view()]
    pub routing_table: Option<String>,
    /// Switching profile applied, if any.
    #[view()]
    pub switching_profile: Option<String>,
    /// If set, names the `PortAggregate` this interface is a static bonded
    /// member of — same shape/role as `switching_profile`.
    #[view()]
    pub port_aggregate: Option<String>,
    /// This interface's configured MTU, or `1500` (Linux's own default) if
    /// unset — reflects desired config like every other field here, is
    /// the default for every one of `subinterfaces`, each of which may
    /// override it (`SubinterfaceStatus.mtu`).
    #[view()]
    pub mtu: u32,
    /// Subinterfaces (VLAN-tagged).
    #[view(nested)]
    pub subinterfaces: Vec<SubinterfaceStatus>,
    /// This interface's kernel-assigned IPv6 link-local address (`fe80::/10`
    /// scope), if the Linux driver has observed one — `None` until the
    /// kernel auto-assigns it (or under the `noop` driver, always). Unlike
    /// every other field here, this reflects **observed kernel state**, not
    /// desired config: `nos-interfaced` never writes a link-local address
    /// itself (see `interface/CLAUDE.md`'s "never touch kernel-auto-assigned
    /// addresses" note) — it only surfaces what the kernel already assigned,
    /// purely so a consumer like `nos-ospfv3d` can source real RFC 5340
    /// Hello/Link-LSA traffic from it without its own kernel access.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view()]
    pub link_local_address: Option<Ipv6Addr>,
    /// Observed: held administratively down by `nos-stpd`'s BPDU guard
    /// (err-disabled). Read back by a restarting `nos-stpd`.
    #[view()]
    pub err_disabled: bool,
    /// Observed kernel link speed in Mbit/s (`/sys/class/net/<dev>/speed`),
    /// sampled when the status is served; `None` = unknown (no carrier,
    /// down, loopback, a kernel that does not say). The kernel's number is
    /// reported untouched for bond/bridge/veth.
    #[view(unit = mbps)]
    pub speed_mbps: Option<u32>,
    /// Observed link state; `None` = not observed (noop driver). Appended last.
    #[view(nested)]
    pub link: Option<LinkOper>,
    /// Configured `shutdown` (admin down); `link.admin_up` stays the observed value.
    #[serde(default)]
    #[view()]
    pub shutdown: bool,
    /// Configured description.
    #[serde(default)]
    #[view()]
    pub description: Option<String>,
    /// Sources holding the port err-disabled (`stp`, `udld`); empty when none.
    #[serde(default)]
    #[view()]
    pub err_disable_sources: Vec<String>,
}

/// The wire twin of `schema::Subinterface` — one VLAN-scoped L3 attachment
/// point on a physical interface, `tag == 0` for the untagged/native case.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, View)]
pub struct SubinterfaceStatus {
    /// 802.1Q VLAN ID.
    #[view(brief)]
    pub tag: u16,
    /// Configured addresses.
    #[view(brief, text)]
    pub addresses: Vec<InterfaceAddress>,
    /// Routing table (VRF) the object is enslaved to, if any.
    #[view(brief)]
    pub routing_table: Option<String>,
    /// Effective MTU of this sub-link: its own override if configured, else
    /// the parent's `mtu`. Desired config, like `InterfaceStatus.mtu`.
    #[view(brief)]
    pub mtu: u32,
    /// See `InterfaceStatus.link_local_address` — same observed-kernel-state
    /// semantics, scoped to this subinterface's own kernel device.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(brief)]
    pub link_local_address: Option<Ipv6Addr>,
    /// Observed link state of this sub-link's kernel device; `None` = not
    /// observed (noop driver). Appended last.
    #[view(nested)]
    pub link: Option<LinkOper>,
    /// Configured `shutdown` (admin down); `link.admin_up` stays the observed value.
    #[serde(default)]
    #[view(brief)]
    pub shutdown: bool,
    /// Configured description.
    #[serde(default)]
    #[view(brief)]
    pub description: Option<String>,
    /// The ones of `addresses` that come from DHCP (`dhcp-client`), with what
    /// is left of the lease: not config. Appended last.
    #[serde(default)]
    #[view(text)]
    pub dhcp_leases: Vec<crate::DhcpLeaseAddress>,
}

/// Observed admin/oper state of one kernel device, with the age of its last
/// transition.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct LinkOper {
    /// `IFF_UP`: administratively up.
    #[view(unit = bool)]
    pub admin_up: bool,
    /// Administratively up with carrier.
    #[view(unit = bool)]
    pub oper_up: bool,
    /// Why it is not operationally up: `admin-down`, `no-carrier` or
    /// `absent` (unknown kernel device); `None` when up.
    #[view()]
    pub down_reason: Option<String>,
    /// Age in seconds since `nos-interfaced` last saw an admin/carrier
    /// transition, else since it first saw the link (a lower bound after an
    /// interfaced restart; no flap count). `None` only when not known.
    #[view(unit = secs)]
    pub last_change_secs: Option<u64>,
    /// Kernel 64-bit counters (`IFLA_STATS64`) sampled when the status is
    /// served: cumulative since the device was created, never reset by an
    /// interfaced restart. `None` = unobserved (noop) or the read failed.
    /// Appended last.
    #[view(nested)]
    pub counters: Option<LinkCounters>,
}

/// Kernel `IFLA_STATS64` subset of one device (software counters: a bond or
/// VLAN device's own, not the sum of its members' hardware).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct LinkCounters {
    /// Packets received.
    #[view(unit = count)]
    pub rx_packets: u64,
    /// Bytes received.
    #[view(unit = bytes)]
    pub rx_bytes: u64,
    /// Receive errors.
    #[view(unit = count)]
    pub rx_errors: u64,
    /// Received packets dropped.
    #[view(unit = count)]
    pub rx_dropped: u64,
    /// Packets transmitted.
    #[view(unit = count)]
    pub tx_packets: u64,
    /// Bytes transmitted.
    #[view(unit = bytes)]
    pub tx_bytes: u64,
    /// Transmit errors.
    #[view(unit = count)]
    pub tx_errors: u64,
    /// Transmitted packets dropped.
    #[view(unit = count)]
    pub tx_dropped: u64,
}

/// The wire twin of `schema::BroadcastDomain` — a domain's own bridge
/// device's flat L3 config (same shape as a loopback interface's, see
/// `schema::BroadcastDomain`'s doc comment).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BroadcastDomainStatus {
    /// Name of the interface.
    pub name: String,
    /// Configured addresses.
    pub addresses: Vec<InterfaceAddress>,
    /// Routing table (VRF) the object is enslaved to, if any.
    pub routing_table: Option<String>,
    /// See `InterfaceStatus.link_local_address` — same observed-kernel-state
    /// semantics, scoped to this domain's own bridge device.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub link_local_address: Option<Ipv6Addr>,
    /// The real Linux bridge device name the `linux` driver allocated for
    /// this domain (e.g. `br1`) — `None` until the driver has actually
    /// created it (or under the `noop` driver, a synthesized placeholder).
    /// `nos-ospfd` needs this to bind its raw protocol-89 socket to the
    /// domain's own bridge device rather than the shared VRF device (see
    /// the OSPF internals page under `docs/`, section "LSA exchange and the LSDB", for why per-link binding,
    /// not VRF-wide binding, is required).
    pub bridge_name: Option<String>,
    /// The bridge's observed kernel `IFLA_MTU` (it follows its ports' minimum
    /// while nothing sets it explicitly). `None` until the bridge exists, or
    /// under the `noop` driver; consumers fall back to 1500 and retry.
    pub mtu: Option<u32>,
    /// Observed kernel link speed in Mbit/s (`/sys/class/net/<dev>/speed`),
    /// sampled when the status is served; `None` = unknown (no carrier,
    /// down, loopback, a kernel that does not say). The kernel's number is
    /// reported untouched for bond/bridge/veth.
    pub speed_mbps: Option<u32>,
}

/// The wire twin of `schema::PortAggregate` — a static Linux bonding
/// device's config, the same shape as `InterfaceStatus` minus the
/// loopback-only flat `addresses`/`routing_table` fields (a bond is never a
/// loopback — all its L3 config lives in `subinterfaces`).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortAggregateStatus {
    /// Name of the aggregate.
    pub name: String,
    /// Aggregation mode.
    pub mode: crate::schema::PortAggregateMode,
    /// Switching profile applied, if any.
    pub switching_profile: Option<String>,
    /// Configured MTU in bytes.
    pub mtu: u32,
    /// Subinterfaces (VLAN-tagged).
    pub subinterfaces: Vec<SubinterfaceStatus>,
    /// See `InterfaceStatus.link_local_address` — same observed-kernel-state
    /// semantics, scoped to this bond's own kernel device.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub link_local_address: Option<Ipv6Addr>,
    /// The real Linux bond device name the `linux` driver allocated for this
    /// aggregate (e.g. `bond1`) — `None` until the driver has actually
    /// created it (or under the `noop` driver, a synthesized placeholder).
    pub bond_name: Option<String>,
    /// Observed: held administratively down by `nos-stpd`'s BPDU guard
    /// (err-disabled). Read back by a restarting `nos-stpd`.
    pub err_disabled: bool,
    /// Observed: the conversation steering `nos-interfaced` has installed
    /// (#895), one row per member link; empty when none. Appended last.
    pub steering: Vec<LacpLinkSteering>,
    /// See `InterfaceStatus.speed_mbps`; the bond's own device (the kernel
    /// sums its up slaves).
    pub speed_mbps: Option<u32>,
    /// Observed link state of the bond device; `None` = not observed.
    /// Appended last.
    pub link: Option<LinkOper>,
    /// The Type-1 ESI `nos-lacpd` derived from the LACP partner (`esi-auto`,
    /// #1545); `None` when `esi-auto` is off or no partner is known.
    /// Appended last.
    #[serde(default)]
    pub derived_esi: Option<String>,
    /// Configured `shutdown` (admin down); `link.admin_up` stays the observed value.
    #[serde(default)]
    pub shutdown: bool,
    /// Configured description.
    #[serde(default)]
    pub description: Option<String>,
    /// Sources holding the port err-disabled (`stp`, `udld`); empty when none.
    #[serde(default)]
    pub err_disable_sources: Vec<String>,
}

/// One member link's installed conversation steering and its tc counters.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LacpLinkSteering {
    /// Member interface name.
    pub member: String,
    /// Conversations redirected to this link on the bond's egress.
    pub conversations: u32,
    /// Packets the bond-egress redirects sent to this link.
    pub redirected_packets: u64,
    /// Packets this link's ingress filters dropped (conversations mapped elsewhere).
    pub dropped_packets: u64,
}

/// One `PortAggregate`'s current 802.1AX-negotiated active-member set,
/// pushed by the owning (single, system-wide) `nos-lacpd` instance to
/// `nos-interfaced` over a persistent connection — the data-plane push
/// counterpart of `RibRequest::PushBgpRoutes` (see root `CLAUDE.md`'s
/// "Config plane vs data plane"). Unlike that route push, this is always a
/// **full resend of the whole set**, never incremental `Add`/`Remove`: a
/// `PortAggregate` realistically has a handful of members, so there is no
/// batching win, and a full resend collapses "on every negotiation change"
/// and "on reconnect" into the same one code path. Only meaningful for a
/// `PortAggregateMode::Lacp` aggregate — `nos-lacpd` never pushes for a
/// `Xor` one, whose members are enslaved unconditionally regardless.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LacpAggregateMembers {
    /// Name of the port aggregate.
    pub aggregate: String,
    /// Member ports negotiated active by LACP.
    pub active_members: Vec<String>,
}

/// Bytes of one link's conversation mask: 4096 conversation ids, one bit each
/// (conversation `c` is bit `0x80 >> (c % 8)` of byte `c / 8`; a NOS-internal
/// order, nothing on the wire depends on it).
pub const LACP_CONVERSATION_MASK_LEN: usize = 512;

/// One member link's share of an aggregate's conversations (#865).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LacpLinkConversations {
    /// Member interface name.
    pub member: String,
    /// The member's `Link_Number`.
    pub link_number: u16,
    /// Bitmask of the conversation ids this link carries: exactly
    /// `LACP_CONVERSATION_MASK_LEN` bytes, validated on receipt.
    pub mask: Vec<u8>,
}

/// What `nos-lacpd` pushes to `nos-interfaced` (`InterfaceRequest::
/// PushLacpEsi`): the Type-1 ESI derived from one aggregate's LACP partner
/// (`esi-auto`, #1545), `None` = withdrawn.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LacpAggregateEsi {
    /// Name of the port aggregate.
    pub aggregate: String,
    /// Ten colon-separated hex bytes, or `None` when withdrawn.
    pub esi: Option<String>,
}

/// What `nos-lacpd` pushes to `nos-interfaced` (`InterfaceRequest::
/// PushLacpConversations`): per-link conversation masks of one aggregate.
/// Always the whole set (full resend); an empty `links` means plain hashing.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LacpAggregateConversations {
    /// Name of the port aggregate.
    pub aggregate: String,
    /// One entry per `Distributing` link carrying mapped conversations.
    pub links: Vec<LacpLinkConversations>,
    /// `Discard_Wrong_Conversation` (802.1AX 6.6.3, p.99): `true` only when
    /// the partner agreed on algorithm, digest and `Link_Numbers`, so the
    /// collection filter may drop frames on the wrong link. Steering (`links`)
    /// applies either way. Appended last: postcard is positional.
    pub discard_wrong: bool,
}

/// What `nos-bfdd` pushes to `nos-interfaced` (`InterfaceRequest::
/// PushBfdMembers`): the member interfaces of `aggregate` whose micro-BFD
/// session (RFC 7130) is currently Up. Always the whole set (full resend,
/// like `LacpAggregateMembers`); a member absent from it is not enslaved.
/// Only meaningful for an aggregate with `bfd` set.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BfdAggregateMembers {
    /// Name of the port aggregate.
    pub aggregate: String,
    /// Member ports whose BFD session is up.
    pub up_members: Vec<String>,
}

/// One kernel link's observed state, streamed by `nos-interfaced`'s link
/// watcher (`InterfaceRequest::SubscribeLinks`). Keyed by kernel device name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkState {
    /// Interface name.
    pub name: String,
    /// Kernel interface index.
    pub ifindex: u32,
    /// `IFF_UP`: the link is administratively up.
    pub admin_up: bool,
    /// `IFF_LOWER_UP` and an operational state of up/unknown (a dummy or
    /// bridge device reports unknown).
    pub carrier: bool,
    /// The `PortAggregate` this device is the bond of (its config name; the
    /// kernel name is `nos-interfaced`'s own `bond<id>`), `None` otherwise.
    pub port_aggregate: Option<String>,
    /// The `MirrorSession` this device is the ERSPAN tunnel of (#1777), so
    /// `nos-acld` finds it without deriving the `erspan<n>` name.
    #[serde(default)]
    pub mirror_session: Option<String>,
}

impl LinkState {
    /// Usable for traffic: administratively up with carrier.
    pub fn is_up(&self) -> bool {
        self.admin_up && self.carrier
    }

    /// Why the link is down, `None` when it is up. Consumers add their own
    /// `"absent"` for a device that is not in the table at all.
    pub fn down_reason(&self) -> Option<&'static str> {
        if !self.admin_up {
            Some("admin-down")
        } else if !self.carrier {
            Some("no-carrier")
        } else {
            None
        }
    }
}

/// Messages sent from a client to `nos-interfaced`'s IPC socket.
///
/// New variants must always be appended, never inserted — `postcard` encodes
/// enum variants by index, so reordering breaks wire compatibility with
/// already-built binaries.
#[derive(Debug, Serialize, Deserialize)]
pub enum InterfaceRequest {
    /// One-shot: every interface currently configured.
    GetInterfaces,
    /// One-shot: a single named interface.
    GetInterface {
        /// Name of the object.
        name: String,
    },
    /// One-shot: a single named broadcast domain.
    GetBroadcastDomain {
        /// Name of the object.
        name: String,
    },
    /// One-shot: every port aggregate currently configured.
    GetPortAggregates,
    /// One-shot: a single named port aggregate.
    GetPortAggregate {
        /// Name of the object.
        name: String,
    },
    /// Fire-and-forget, sent by `nos-lacpd`: replaces the given aggregate's
    /// active-member set and applies it to the kernel bond immediately
    /// (not deferred to the periodic re-apply tick), gating which of its
    /// `Lacp`-mode members are currently enslaved. No reply.
    PushLacpMembers(LacpAggregateMembers),
    /// Streaming: replies `LinkSnapshot`, then `LinkAdded`/`LinkChanged`/`LinkRemoved`
    /// (and a fresh `LinkSnapshot` after any lag) until the client closes the
    /// connection. The client never writes again after this request.
    SubscribeLinks,
    /// Fire-and-forget, sent by `nos-bfdd`: replaces the given aggregate's
    /// micro-BFD Up set and applies it to the kernel bond immediately. No
    /// reply.
    PushBfdMembers(BfdAggregateMembers),
    /// Fire-and-forget, sent by `nos-stpd`: sets the kernel bridge-port state
    /// of each `(port, domain)`. Only honoured while `spanning-tree mode` is
    /// not `disabled`. No reply.
    SetStpPortStates(Vec<StpPortAssignment>),
    /// Fire-and-forget, sent by `nos-stpd`: flushes the dynamic FDB entries
    /// learned on one bridge port (topology change). No reply.
    FlushFdb {
        /// Port name.
        port: String,
        /// Broadcast domain name.
        domain: String,
    },
    /// Fire-and-forget, sent by `nos-stpd` (#320): `port` (an `Interface` or
    /// `PortAggregate` name) is err-disabled by BPDU guard. While set, the
    /// link is administratively down and no resync brings it back up.
    SetErrDisabled {
        /// Port name.
        port: String,
        /// `true` puts the port into err-disabled, `false` releases it.
        disabled: bool,
        /// Which daemon holds the port down (#1859): one set per source; the
        /// link stays down while any source or the config `shutdown` holds it.
        source: ErrDisableSource,
    },
    /// Fire-and-forget, sent by `nos-lacpd` (#865): the per-link conversation
    /// masks of an aggregate. Appended last. No reply.
    PushLacpConversations(LacpAggregateConversations),
    /// Fire-and-forget, sent by `nos-lacpd` (#1545): the ESI derived from an
    /// aggregate's LACP partner. Appended last. No reply.
    PushLacpEsi(LacpAggregateEsi),
    /// One-shot (#1577): the multicast groups the bridge of broadcast domain
    /// `domain` learned (kernel MDB). Appended last. Replies `Mdb` or
    /// `NotFound`.
    GetMdb {
        /// Broadcast domain name.
        domain: String,
    },
    /// One-shot (#1737): the kernel neighbour table (ARP or ND), filtered.
    /// Appended last. Replies `Neighbours`.
    GetNeighbours {
        /// Which table.
        family: NeighbourFamily,
        /// Only interfaces enslaved to this routing table.
        routing_table: Option<String>,
        /// Only this interface.
        interface: Option<String>,
    },
    /// One-shot (#1737): deletes the matching dynamic neighbour entries.
    /// Appended last. Replies `Cleared`.
    ClearNeighbours {
        /// Which table.
        family: NeighbourFamily,
        /// Only interfaces enslaved to this routing table.
        routing_table: Option<String>,
        /// Only this interface.
        interface: Option<String>,
        /// Only this address.
        address: Option<IpAddr>,
    },
    /// One-shot (#1738): the bridge FDB of a plain (no `vni`) broadcast
    /// domain. Appended last. Replies `Fdb` or `NotFound`.
    GetFdb {
        /// Broadcast domain name.
        domain: String,
        /// Only this MAC (`aa:bb:cc:dd:ee:ff`).
        mac: Option<String>,
    },
    /// One-shot (#1738): deletes the dynamic FDB entries of a domain's
    /// bridge that match. Appended last. Replies `Cleared` or `NotFound`.
    ClearFdb {
        /// Broadcast domain name.
        domain: String,
        /// Only this MAC.
        mac: Option<String>,
        /// Only entries behind this port.
        interface: Option<String>,
    },
    /// One-shot, sent by `nos-vrrpd` (#1766): the virtual routers that are
    /// Active now, replacing the previous set whole. `nos-interfaced` puts
    /// their virtual addresses (and the accept-mode drop filter) on each one's
    /// macvlan at once, then replies `Applied`. Appended last.
    PushVrrpActive(Vec<crate::schema::VrrpRouterId>),
    /// One-shot, sent by `nos-macsecd` (#1847): the wanted secure associations
    /// of one MACsec link, replacing the previous set of that link. Kept and
    /// re-applied on every resync. Replies `Applied`. Appended last.
    PushMacsec(crate::macsec::MacsecState),
    /// One-shot (#1847): the kernel's association counters of a MACsec link.
    /// Replies `Macsec`. Appended last.
    GetMacsec {
        /// The macsec `Interface` name.
        name: String,
    },
    /// `nos-dhcpcd` only (#2068): every address leased on one subinterface,
    /// replacing the ones before; an empty set removes them. They live in
    /// memory until their lifetime ends and are not config. Replies
    /// `Applied`. Appended.
    PushDhcpLease {
        /// The `Interface` or `PortAggregate` name.
        interface: String,
        /// The subinterface.
        tag: u16,
        /// The whole set.
        leases: Vec<crate::DhcpLeaseAddress>,
    },
}

/// The kernel state `nos-stpd` wants a bridge port in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StpPortState {
    /// Neither learns nor forwards (kernel `DISABLED`, see `docs/internals/stp.md`).
    Blocking,
    /// Learns, does not forward.
    Learning,
    /// The port forwards traffic.
    Forwarding,
}

/// One `SetStpPortStates` entry: the member `port` (an `Interface` or a
/// `PortAggregate` name) in the broadcast `domain` it is a member of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StpPortAssignment {
    /// Port name.
    pub port: String,
    /// Broadcast domain name.
    pub domain: String,
    /// STP port state.
    pub state: StpPortState,
}

/// Messages sent from `nos-interfaced` to a client.
#[derive(Debug, Serialize, Deserialize)]
pub enum InterfaceEvent {
    /// Reply to `GetInterfaces`.
    Interfaces(Vec<InterfaceStatus>),
    /// Reply to `GetInterface` when the named interface exists.
    Interface(InterfaceStatus),
    /// Reply to `GetInterface`/`GetBroadcastDomain`/`GetPortAggregate` when
    /// no such interface/domain/aggregate is configured.
    NotFound,
    /// Reply to `GetBroadcastDomain` when the named domain exists.
    BroadcastDomain(BroadcastDomainStatus),
    /// Reply to `GetPortAggregates`.
    PortAggregates(Vec<PortAggregateStatus>),
    /// Reply to `GetPortAggregate` when the named aggregate exists.
    PortAggregate(PortAggregateStatus),
    /// First reply to `SubscribeLinks`, and again after a lag: replaces the
    /// consumer's whole link table. `observed == false` means this driver
    /// does not watch the kernel (noop): consumers must not gate on it.
    LinkSnapshot {
        /// Whether the driver watches the kernel at all.
        observed: bool,
        /// Current link table.
        links: Vec<LinkState>,
    },
    /// One link's flags, carrier or aggregate changed (same device, same
    /// ifindex): consumers never reopen sockets on it.
    LinkChanged(LinkState),
    /// One link disappeared (`RTM_DELLINK`, a rename's old name, or a re-dump
    /// that no longer lists it): every socket bound to it is dead.
    LinkRemoved {
        /// Name of the object.
        name: String,
    },
    /// A netdev appeared under this name: first sight, or recreated with a new
    /// ifindex (then always preceded by `LinkRemoved`). Per name the lifecycle
    /// is `LinkAdded`, `LinkChanged*`, `LinkRemoved`, repeat.
    LinkAdded(LinkState),
    /// Reply to `GetMdb` when the domain exists. Appended last.
    Mdb(MdbView),
    /// On `SubscribeLinks`: an address, bridge, bond or sub-interface was
    /// applied (#1768). Appended last (wire index).
    Applied,
    /// Reply to `GetNeighbours`. Appended last.
    Neighbours(NeighbourTable),
    /// Reply to a `Clear*` request: how many entries were removed. Appended last.
    Cleared {
        /// Entries deleted.
        count: u32,
    },
    /// Reply to `GetFdb`: an `FdbTable` with `vni: 0`. Appended last.
    Fdb(crate::FdbTable),
    /// Reply to `GetMacsec` (#1847). Appended last.
    Macsec(crate::macsec::MacsecKernel),
}

/// Most rows a neighbour or bridge-FDB dump carries (`truncated` beyond).
pub const DUMP_MAX_ROWS: usize = 20_000;

/// Which kernel neighbour table.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NeighbourFamily {
    /// ARP (IPv4).
    V4,
    /// Neighbour discovery (IPv6).
    V6,
}

/// Kernel NUD state of a neighbour entry.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NeighbourState {
    /// Confirmed reachable.
    Reachable,
    /// Valid but not recently confirmed.
    Stale,
    /// Waiting for a confirmation before probing.
    Delay,
    /// Being probed.
    Probe,
    /// Resolution failed.
    Failed,
    /// Resolution in progress.
    Incomplete,
    /// Static entry.
    Permanent,
    /// No resolution needed.
    Noarp,
}

/// How a neighbour entry came to be.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NeighbourOrigin {
    /// Learned by ARP or ND.
    Dynamic,
    /// Configured (permanent).
    Static,
    /// Installed by `nos-fdbd` from an EVPN route (`NTF_EXT_LEARNED`).
    Evpn,
}

/// One kernel neighbour entry.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct NeighbourEntry {
    /// The IP address.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(brief, text)]
    pub address: IpAddr,
    /// Link-layer address; `None` while unresolved.
    #[view(brief, text)]
    pub mac: Option<String>,
    /// Kernel interface name.
    #[view(brief, text)]
    pub interface: String,
    /// Routing table the interface is enslaved to, if any.
    #[view(brief, text)]
    pub routing_table: Option<String>,
    /// NUD state.
    #[view(brief, text)]
    pub state: NeighbourState,
    /// Where the entry came from.
    #[view(brief, text)]
    pub origin: NeighbourOrigin,
}

/// A neighbour dump, capped at `DUMP_MAX_ROWS`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighbourTable {
    /// The entries, sorted by interface then address.
    pub rows: Vec<NeighbourEntry>,
    /// More than `DUMP_MAX_ROWS` entries matched.
    pub truncated: bool,
}

/// Most groups one `MdbView` carries (`truncated` beyond).
pub const MDB_MAX_GROUPS: usize = 4096;

/// Filter mode of a port's group (`IGMPv3` / `MLDv2` only).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MdbMode {
    /// Only the listed sources are wanted.
    Include,
    /// Everything but the listed sources is wanted.
    Exclude,
}

/// One port that listens to a group.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdbPort {
    /// Kernel device name; `<bridge> (host)` for a group the bridge itself joined.
    pub port: String,
    /// Static entry (never expires).
    pub permanent: bool,
    /// Filter mode, when the kernel reports one.
    pub mode: Option<MdbMode>,
    /// Source list of the filter.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub sources: Vec<IpAddr>,
    /// Seconds until the membership expires; `None` for a permanent entry.
    pub expires_secs: Option<u32>,
}

/// One multicast group of a bridge.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdbGroup {
    /// Group address.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub group: IpAddr,
    /// VLAN of the entry, `None` on a bridge without VLAN filtering.
    pub vid: Option<u16>,
    /// Listening ports.
    pub ports: Vec<MdbPort>,
}

/// What a broadcast domain's bridge learned from IGMP/MLD snooping.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdbView {
    /// Broadcast domain name.
    pub domain: String,
    /// Kernel bridge name; `None` before the driver created it.
    pub bridge: Option<String>,
    /// Snooping is configured on (`igmp-snooping` or `mld-snooping`); when
    /// off there are no groups.
    pub snooping: bool,
    /// Ports that receive all multicast (multicast-router ports).
    pub router_ports: Vec<String>,
    /// Groups, sorted by address then VLAN.
    pub groups: Vec<MdbGroup>,
    /// More than `MDB_MAX_GROUPS` groups existed.
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ls(admin_up: bool, carrier: bool) -> LinkState {
        LinkState {
            name: "eth0".into(),
            ifindex: 2,
            admin_up,
            carrier,
            port_aggregate: None,
            mirror_session: None,
        }
    }

    #[test]
    fn interface_status_wire_ends_with_speed_then_link() {
        let st = |speed_mbps, link| InterfaceStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: "e".into(),
            addresses: vec![],
            routing_table: None,
            switching_profile: None,
            port_aggregate: None,
            mtu: 1500,
            subinterfaces: vec![],
            link_local_address: None,
            err_disabled: false,
            speed_mbps,
            link,
        };
        let oper = LinkOper {
            admin_up: true,
            oper_up: false,
            down_reason: Some("no-carrier".into()),
            last_change_secs: Some(5),
            counters: None,
        };
        // ... speed_mbps (None = 0x00), then link (None = 0x00), then the
        // appended shutdown, description and err_disable_sources (0, 0, 0).
        let none = postcard::to_allocvec(&st(None, None)).unwrap();
        assert_eq!(&none[none.len() - 5..], &[0, 0, 0, 0, 0]);
        let some = postcard::to_allocvec(&st(Some(1000), Some(oper.clone()))).unwrap();
        let some = &some[..];
        let appended = &some[some.len() - 3..];
        assert_eq!(appended, &[0, 0, 0]);
        let some = &some[..some.len() - 3];
        // link: Some, admin_up, oper_up, Some("no-carrier"), Some(5).
        let mut tail = vec![1, 1, 0, 1, 10];
        tail.extend_from_slice(b"no-carrier");
        tail.extend_from_slice(&[1, 5, 0]);
        assert_eq!(&some[some.len() - tail.len()..], &tail[..]);
        assert_eq!(
            &some[some.len() - tail.len() - 3..some.len() - tail.len()],
            &[1, 0xE8, 0x07]
        );
        let full = postcard::to_allocvec(&st(Some(1000), Some(oper.clone()))).unwrap();
        assert_eq!(
            postcard::from_bytes::<InterfaceStatus>(&full).unwrap(),
            st(Some(1000), Some(oper))
        );
    }

    #[test]
    fn sub_and_aggregate_wire_end_with_link() {
        let sub = SubinterfaceStatus {
            dhcp_leases: Vec::new(),
            description: None,
            shutdown: false,
            tag: 10,
            addresses: vec![],
            routing_table: None,
            mtu: 1500,
            link_local_address: None,
            link: None,
        };
        assert_eq!(postcard::to_allocvec(&sub).unwrap().last(), Some(&0));
        let agg = PortAggregateStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: "a".into(),
            mode: crate::schema::PortAggregateMode::Xor,
            switching_profile: None,
            mtu: 1500,
            subinterfaces: vec![],
            link_local_address: None,
            bond_name: None,
            err_disabled: false,
            steering: vec![],
            speed_mbps: None,
            link: Some(LinkOper {
                admin_up: false,
                oper_up: false,
                down_reason: None,
                last_change_secs: None,
                counters: None,
            }),
            derived_esi: None,
        };
        let b = postcard::to_allocvec(&agg).unwrap();
        // ... link, derived_esi, then shutdown, description, err_disable_sources.
        assert_eq!(&b[b.len() - 11..], &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn link_oper_view_keys_match_json() {
        let oper = LinkOper {
            admin_up: true,
            oper_up: true,
            down_reason: None,
            last_change_secs: Some(1),
            counters: Some(LinkCounters {
                rx_packets: 1,
                rx_bytes: 2,
                rx_errors: 3,
                rx_dropped: 4,
                tx_packets: 5,
                tx_bytes: 6,
                tx_errors: 7,
                tx_dropped: 8,
            }),
        };
        let st = InterfaceStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: "e".into(),
            addresses: vec![],
            routing_table: None,
            switching_profile: None,
            port_aggregate: None,
            mtu: 1500,
            subinterfaces: vec![SubinterfaceStatus {
                dhcp_leases: Vec::new(),
                description: None,
                shutdown: false,
                tag: 1,
                addresses: vec![],
                routing_table: None,
                mtu: 1500,
                link_local_address: None,
                link: Some(oper.clone()),
            }],
            link_local_address: None,
            err_disabled: false,
            speed_mbps: None,
            link: Some(oper),
        };
        let node = crate::view::view_of::<InterfaceStatus>().unwrap();
        crate::view::assert_keys_match(node, &serde_json::to_value(&st).unwrap());
    }

    #[test]
    fn down_reason_table() {
        assert_eq!(ls(true, true).down_reason(), None);
        assert!(ls(true, true).is_up());
        assert_eq!(ls(false, true).down_reason(), Some("admin-down"));
        assert_eq!(ls(false, false).down_reason(), Some("admin-down"));
        assert_eq!(ls(true, false).down_reason(), Some("no-carrier"));
        assert!(!ls(true, false).is_up());
    }

    #[test]
    fn link_variants_round_trip_and_old_indexes_hold() {
        let ev = InterfaceEvent::LinkSnapshot {
            observed: true,
            links: vec![ls(true, true)],
        };
        let b = postcard::to_allocvec(&ev).unwrap();
        assert_eq!(b[0], 6);
        assert!(matches!(
            postcard::from_bytes::<InterfaceEvent>(&b).unwrap(),
            InterfaceEvent::LinkSnapshot { observed: true, links } if links == vec![ls(true, true)]
        ));
        let b = postcard::to_allocvec(&InterfaceEvent::LinkChanged(ls(false, false))).unwrap();
        assert_eq!(b[0], 7);
        let b = postcard::to_allocvec(&InterfaceEvent::LinkRemoved { name: "x".into() }).unwrap();
        assert_eq!(b[0], 8);
        let ev = InterfaceEvent::LinkAdded(ls(true, true));
        let b = postcard::to_allocvec(&ev).unwrap();
        assert_eq!(b[0], 9);
        assert!(matches!(
            postcard::from_bytes::<InterfaceEvent>(&b).unwrap(),
            InterfaceEvent::LinkAdded(l) if l == ls(true, true)
        ));
        let b = postcard::to_allocvec(&InterfaceEvent::Applied).unwrap();
        assert!(matches!(
            postcard::from_bytes::<InterfaceEvent>(&b).unwrap(),
            InterfaceEvent::Applied
        ));
        assert_eq!(
            postcard::to_allocvec(&InterfaceEvent::NotFound).unwrap()[0],
            2
        );
        assert_eq!(
            postcard::to_allocvec(&InterfaceRequest::SubscribeLinks).unwrap(),
            vec![6]
        );
        assert!(matches!(
            postcard::from_bytes::<InterfaceRequest>(&[6]).unwrap(),
            InterfaceRequest::SubscribeLinks
        ));
        assert_eq!(
            postcard::to_allocvec(&InterfaceRequest::GetPortAggregates).unwrap(),
            vec![3]
        );
    }

    #[test]
    fn push_lacp_conversations_roundtrips() {
        let req = InterfaceRequest::PushLacpConversations(LacpAggregateConversations {
            aggregate: "bond1".into(),
            links: vec![LacpLinkConversations {
                member: "eth1".into(),
                link_number: 1,
                mask: vec![0xff; LACP_CONVERSATION_MASK_LEN],
            }],
            discard_wrong: true,
        });
        let bytes = postcard::to_allocvec(&req).unwrap();
        let InterfaceRequest::PushLacpConversations(back) = postcard::from_bytes(&bytes).unwrap()
        else {
            panic!("wrong variant");
        };
        assert_eq!(back.links[0].mask.len(), 512);
        assert_eq!(back.aggregate, "bond1");
        assert!(back.discard_wrong);
    }
}
