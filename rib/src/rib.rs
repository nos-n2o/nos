use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

use nos_proto::schema::TableSegmentRouting;
use nos_proto::{
    share_weights, Config, IpNet, NextHop, NextHopQuery, ResolvedNextHop, RouteFilter,
    RouteSourceKind, SourceCount, SrColor,
};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::driver::GuardLink;
use crate::sr_policy::{Member, Policies, Service, Stack, Steering};

/// Where a route came from. New sources are appended as new variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteSource {
    /// From a `StaticRoutingInstance` in the running config. Populated
    /// wholesale by `build_from_config` on every resync.
    Static,
    /// Pushed by the owning `nos-bgpd` instance over `RibRequest::PushBgpRoutes`
    /// (see `crate::server::apply_bgp_route_update`) — its per-prefix best
    /// path, peer-learned routes only.
    Bgp,
    /// Pushed by the owning `nos-ospfd` instance over `RibRequest::PushOspfRoutes`
    /// (see `crate::server::apply_ospf_route_update`) — its own SPF-computed
    /// routes, never a directly-connected destination (see `ospf::spf`).
    Ospf,
    /// A directly-connected prefix: the network of an address
    /// `nos-interfaced` applied to an interface/subinterface or a broadcast
    /// domain's SVI in this table (`reconcile::connected_entries`, from
    /// `InterfaceRequest::GetInterfaces`/`GetBroadcastDomain`). Rebuilt
    /// wholesale on every resync like `Static`. Its one next hop is the local
    /// address itself, for display only: the kernel installs a connected
    /// route on its own the moment the address is applied, so this source is
    /// never installed (`Rib::best_routes_for_kernel`) — and, as it wins,
    /// neither is any other source's route for that prefix. It exists so
    /// `igp_costs` can tell "directly connected" (cost 0) from "unresolvable"
    /// (absent) — RFC 4271 §9.1.2's next-hop feasibility check in `nos-bgpd`.
    Connected,
    /// An EVPN Type-5 route received over this table's L3 VNI (pushed by
    /// the underlay `nos-bgpd` over `RibRequest::PushEvpnRoutes`, filtered by
    /// `crate::evpn::desired`). Its one next hop is the remote VTEP, installed
    /// `onlink` through the L3 VNI's bridge (`RibDriver::sync_l3vni`).
    Evpn,
    /// A VPN route imported by Route Target (RFC 4364), pushed by the
    /// underlay `nos-bgpd` over `RibRequest::PushVpnRoutes`
    /// (`crate::server::apply_vpn_route_update`). Its next hop is the PE as
    /// resolved in the underlay table, so the driver installs it `onlink`
    /// over the underlay interface, pushing each hop's labels (#581).
    Vpn,
    /// Pushed by the owning `nos-isisd` instance over `RibRequest::PushIsisRoutes`
    /// (see `crate::server::apply_isis_route_update`). Appended.
    Isis,
    /// Leaked from another table of this router (`import routing-table`,
    /// #1762, `crate::leak_client`): one hop with an unspecified gateway
    /// pinned (`interfaces`) to the source table's VRF device. Kept per
    /// source table as an `IgpOwner` of family `Leak`. Appended.
    Leak,
    /// The routes of a DHCP lease, pushed by `nos-dhcpcd` over
    /// `RibRequest::PushDhcpRoutes` (#2068), pinned to the device of the
    /// lease. Kept per link as an `IgpOwner` of family `Dhcp`. Appended.
    Dhcp,
}

/// A route's administrative-distance class: finer than `RouteSource` for
/// BGP (eBGP/iBGP) and OSPF (intra/inter/external). #1553
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteClass {
    Connected,
    Static,
    Ebgp,
    Ibgp,
    OspfIntra,
    OspfInter,
    OspfExternal,
    Evpn,
    Vpn,
    Isis,
    Leak,
    Dhcp,
}

impl RouteClass {
    /// The class a route of `source` has when its pusher did not say.
    pub fn of_source(source: RouteSource) -> Self {
        match source {
            RouteSource::Connected => Self::Connected,
            RouteSource::Static => Self::Static,
            RouteSource::Bgp => Self::Ebgp,
            RouteSource::Ospf => Self::OspfIntra,
            RouteSource::Evpn => Self::Evpn,
            RouteSource::Vpn => Self::Vpn,
            RouteSource::Isis => Self::Isis,
            RouteSource::Leak => Self::Leak,
            RouteSource::Dhcp => Self::Dhcp,
        }
    }
}

/// The table's administrative distance per class (`RoutingTable.distance`).
/// `Default` is the built-in table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distances {
    r#static: u8,
    ebgp: u8,
    ibgp: u8,
    ospf_intra: u8,
    ospf_inter: u8,
    ospf_external: u8,
    evpn: u8,
    vpn: u8,
    isis: u8,
    dhcp: u8,
}

impl Default for Distances {
    fn default() -> Self {
        Self::from_config(&nos_proto::RoutingTableDistance::default())
    }
}

impl Distances {
    pub fn from_config(d: &nos_proto::RoutingTableDistance) -> Self {
        Self {
            r#static: d.r#static.unwrap_or(1),
            ebgp: d.ebgp.unwrap_or(20),
            ibgp: d.ibgp.unwrap_or(200),
            ospf_intra: d.ospf_intra.unwrap_or(110),
            ospf_inter: d.ospf_inter.unwrap_or(110),
            ospf_external: d.ospf_external.unwrap_or(110),
            evpn: d.evpn.unwrap_or(200),
            vpn: d.vpn.unwrap_or(200),
            isis: d.isis.unwrap_or(115),
            dhcp: d.dhcp.unwrap_or(254),
        }
    }

    pub fn get(self, class: RouteClass) -> u8 {
        match class {
            RouteClass::Connected => 0,
            RouteClass::Static => self.r#static,
            RouteClass::Ebgp => self.ebgp,
            RouteClass::Ibgp => self.ibgp,
            RouteClass::OspfIntra => self.ospf_intra,
            RouteClass::OspfInter => self.ospf_inter,
            RouteClass::OspfExternal => self.ospf_external,
            RouteClass::Evpn => self.evpn,
            RouteClass::Vpn => self.vpn,
            RouteClass::Isis => self.isis,
            RouteClass::Dhcp => self.dhcp,
            // Each leaked entry carries its import's own distance.
            RouteClass::Leak => LEAK_DISTANCE,
        }
    }
}

impl RouteSource {
    /// Lower wins, like an administrative distance. Connected beats Static
    /// beats Bgp beats Ospf, matching conventional (Cisco-style) router
    /// defaults: a directly-connected prefix beats an explicit operator
    /// override beats eBGP beats an interior IGP route beats a route learned over the
    /// overlay (EVPN, at iBGP's conventional distance).
    pub(crate) fn preference(self) -> u8 {
        match self {
            RouteSource::Connected => 0,
            RouteSource::Static => 1,
            RouteSource::Bgp => 20,
            RouteSource::Ospf => 110,
            RouteSource::Isis => 115,
            RouteSource::Evpn | RouteSource::Vpn | RouteSource::Leak => 200,
            RouteSource::Dhcp => 254,
        }
    }
}

/// Default administrative distance of a leaked route (#1762).
pub const LEAK_DISTANCE: u8 = 200;

/// The IGP daemon family of an [`IgpOwner`]. The family is part of the key
/// because `ospf_instances`, `ospfv3_instances` and `isis_instances` are
/// separate sections that may reuse a name (#1277). Orders `OSPFv2`, `OSPFv3`,
/// IS-IS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IgpFamily {
    Ospf,
    Ospfv3,
    Isis,
    /// Only an ILM owner: a BGP instance's labeled-unicast swaps (#1819).
    Bgp,
    /// The routes leaked from one source table (#1762); `name` is the table.
    Leak,
    /// The routes of one link's DHCP lease (#2068); `name` is the link.
    Dhcp,
}

/// Who pushed an `Ospf` or `Isis` route: one IGP daemon instance. Orders by
/// family, then by name, the final best-path tie-break.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IgpOwner {
    pub family: IgpFamily,
    /// The instance name.
    pub name: String,
}

impl IgpOwner {
    /// The OSPF owner for `nos-ospfd` (`v3` false) or `nos-ospfv3d` pushing as `instance`.
    pub fn new(v3: bool, instance: impl Into<String>) -> Self {
        Self {
            family: if v3 {
                IgpFamily::Ospfv3
            } else {
                IgpFamily::Ospf
            },
            name: instance.into(),
        }
    }

    /// The ILM owner for `nos-bgpd` pushing as `instance` (#1819).
    pub fn bgp(instance: impl Into<String>) -> Self {
        Self {
            family: IgpFamily::Bgp,
            name: instance.into(),
        }
    }

    /// The owner for `nos-isisd` pushing as `instance`.
    pub fn isis(instance: impl Into<String>) -> Self {
        Self {
            family: IgpFamily::Isis,
            name: instance.into(),
        }
    }

    /// The owner of the routes leaked from table `from` (#1762).
    pub fn leak(from: impl Into<String>) -> Self {
        Self {
            family: IgpFamily::Leak,
            name: from.into(),
        }
    }

    /// The owner of the routes of the DHCP lease of `link` (#2068).
    pub fn dhcp(link: impl Into<String>) -> Self {
        Self {
            family: IgpFamily::Dhcp,
            name: link.into(),
        }
    }

    /// The `RouteSource` this owner's routes carry.
    pub fn source(&self) -> RouteSource {
        match self.family {
            IgpFamily::Leak => RouteSource::Leak,
            IgpFamily::Dhcp => RouteSource::Dhcp,
            IgpFamily::Isis => RouteSource::Isis,
            IgpFamily::Bgp => RouteSource::Bgp,
            _ => RouteSource::Ospf,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RibEntry {
    pub prefix: IpNet,
    /// Every equal-cost next hop (one for `Static`/`Bgp`/`Connected`; one
    /// or more for `Ospf`, or none for an OSPF discard route — see
    /// `is_discard`), each with the local kernel
    /// interface it is reachable over when known (mirrors
    /// `nos_proto::OspfRoute::next_hops`: always `Some` from `nos-ospfv3d`,
    /// `None` otherwise) — required for Linux's netlink route install when
    /// the gateway is an IPv6 link-local address. Two or more are installed
    /// as one `RTA_MULTIPATH` kernel route. A `Vpn` hop carries the MPLS
    /// label stack it pushes (empty otherwise). Part of equality, like
    /// `backup`, so a label-only change re-installs the winner.
    pub next_hops: Vec<NextHop>,
    pub source: RouteSource,
    /// Pre-computed backup gateway (OSPF LFA / BGP runner-up), installed by
    /// the driver as a second route at a higher metric. Part of equality, so
    /// a backup-only change counts as a change of the winner.
    pub backup: Option<IpAddr>,
    /// `interface_id` of `backup` — it can leave over a different link than
    /// the primary, and an IPv6 link-local backup needs one just the same.
    pub backup_interface_id: Option<u32>,
    /// `backup` is an RFC 7490 remote LFA: a PQ node reached through this
    /// table's IP-in-IP device (`rlfa<table-id>`), not a neighbor.
    pub backup_tunnel: bool,
    /// The MPLS label stack pushed toward `backup` (outermost first): an
    /// IS-IS SR repair tunnel to a PQ node (#1968); empty for plain LFA and
    /// IP-in-IP. Part of equality, so a label change re-installs.
    pub backup_labels: Vec<u32>,
    /// A `Static` route's own administrative distance (#1523); `None` keeps
    /// the source default. Part of equality.
    pub distance: Option<u8>,
    /// A `Static` route's tag, shown by `show route`. Part of equality.
    pub tag: Option<u32>,
    /// A `Static` route's pinned outgoing interface NAME per gateway, resolved
    /// to an ifindex by the Linux driver at install (#1616). Empty for other
    /// sources. Part of equality.
    pub interfaces: BTreeMap<IpAddr, String>,
    /// The administrative-distance class the pusher gave (#1553); `None`
    /// derives it from `source` (`RouteClass::of_source`). Part of equality.
    pub class: Option<RouteClass>,
    /// Only on a kernel view (`Rib::kernel_entry`, #2071): the BGP next hops
    /// (sorted) the hops were resolved from through a covering route. The
    /// driver keeps one nexthop group per such set, so an IGP path change is
    /// one group replace for every prefix behind it. Empty otherwise.
    pub via: Vec<Via>,
    /// The colours of each gateway of a `Bgp` route (#2059), sorted; a
    /// gateway without one is absent. Part of equality.
    pub colors: BTreeMap<IpAddr, Vec<SrColor>>,
}

/// What a BGP next hop is resolved by: its address and its colours (#2059).
pub type Via = (IpAddr, Vec<SrColor>);

/// The last resolution of a [`Via`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Resolution {
    /// The IGP path: the covering route.
    cover: Option<(IpNet, RibEntry)>,
    /// The SR policy its colours steer it onto.
    steering: Option<Steering>,
}

impl RibEntry {
    /// The colours of its hops toward `gw`.
    pub fn colors_of(&self, gw: IpAddr) -> &[SrColor] {
        self.colors.get(&gw).map_or(&[], Vec::as_slice)
    }

    /// Lower wins: the entry's own `distance`, else its class's distance
    /// from the table's `d` (#1553).
    pub(crate) fn preference(&self, d: Distances) -> u8 {
        self.distance
            .unwrap_or_else(|| d.get(self.class.unwrap_or(RouteClass::of_source(self.source))))
    }

    /// Best-path ordering key: preference, then the source default (a static
    /// with `distance 20` beats eBGP's 20: the tie rule, #1523).
    pub(crate) fn rank(&self, d: Distances) -> (u8, u8) {
        (self.preference(d), self.source.preference())
    }

    /// A discard (blackhole) route: no next hop at all — an OSPF ABR's route
    /// for an active advertised area range (`OspfRoute.discard`). Installed
    /// as `RTN_BLACKHOLE`, and never an IGP cost a BGP next hop resolves by.
    pub fn is_discard(&self) -> bool {
        self.next_hops.is_empty()
    }
}

/// Whether a mutation actually changed a prefix's *winning* candidate —
/// see `Rib::upsert_and_diff`/`remove_and_diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BestPathChange {
    /// The winner is the same as before this mutation (a losing candidate
    /// churned, or the value re-sent was identical) — nothing to do.
    Unchanged,
    /// The prefix now has no winner at all (its last candidate was removed).
    Removed,
    /// The prefix has a new (or first) winner.
    Installed(RibEntry),
}

/// The change between two winners (`RibEntry` equality, labels included).
fn diff_best(before: Option<&RibEntry>, after: Option<RibEntry>) -> BestPathChange {
    if before == after.as_ref() {
        BestPathChange::Unchanged
    } else {
        match after {
            Some(entry) => BestPathChange::Installed(entry),
            None => BestPathChange::Removed,
        }
    }
}

/// One routing table's candidate routes, keyed by prefix, potentially with
/// more than one source contending for a prefix. Three independent writers
/// mutate this: `crate::reconcile::resync` (config-driven, rebuilds the
/// whole `Static` side — and, from `nos-interfaced`'s applied addresses,
/// the whole `Connected` side — from scratch on every resync), and
/// `crate::server::apply_bgp_route_update`/`apply_ospf_route_update`
/// (push-driven, incremental). Each writer only ever touches its own
/// `RouteSource`'s candidates via `replace_source`/`upsert`/`remove`, so
/// none can clobber another's state.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools, reason = "independent flags")]
pub struct Rib {
    entries: HashMap<IpNet, Vec<RibEntry>>,
    /// SPF cost per `Ospf`-sourced prefix, kept beside `entries` (not in
    /// `RibEntry`) since the kernel diff must not see a metric-only change.
    ospf_metrics: HashMap<IpNet, u32>,
    /// SPF cost per `Isis`-sourced prefix, like `ospf_metrics`.
    isis_metrics: HashMap<IpNet, u32>,
    /// Always 0 per `Leak` prefix: only so `refresh_igp` has a map (#1762).
    leak_metrics: HashMap<IpNet, u32>,
    /// The same for `Dhcp` (#2068).
    dhcp_metrics: HashMap<IpNet, u32>,
    /// The source table of each `Leak` winner, for `show route` (#1762).
    pub leaked_from: HashMap<IpNet, String>,
    /// Bumped on every candidate change (`touch`): `SubscribeBest`
    /// recomputes the best set only when it moved (#1762).
    generation: u64,
    /// MED per `Bgp`-sourced prefix, kept beside `entries` like `ospf_metrics`.
    bgp_metrics: HashMap<IpNet, u32>,
    /// When each candidate appeared or last changed its next hops, with a
    /// fingerprint of them: `show route`'s age. Beside `entries`, so time
    /// never counts as a change of the winner.
    first_seen: HashMap<(IpNet, RouteSource), (u64, Instant)>,
    /// Interface name of each `Connected` prefix (physical and subinterface
    /// only), for `show route`; set by `reconcile::resync`.
    pub connected_iface: HashMap<IpNet, String>,
    /// Prefixes whose connected link is down (#1533): no `Connected`
    /// candidate, and nothing else reaches the kernel for them either (the
    /// kernel keeps its own `linkdown` on-link route; installing over it is
    /// the #139 EEXIST). Set by `reconcile::resync`.
    pub connected_down: HashSet<IpNet>,
    /// The `Connected` prefixes were read once: without them no guarded peer
    /// has a link yet (#2072).
    connected_known: bool,
    /// Each OSPF owner's own routes and SPF costs (#1277). `entries` holds one
    /// derived `Ospf` candidate per prefix, the best across owners
    /// (`refresh_ospf`), so the rest of the table never sees owners.
    igp: BTreeMap<IgpOwner, HashMap<IpNet, (RibEntry, u32)>>,
    /// The table's EVPN IP-VRF state, beside `entries` like `ospf_metrics`.
    pub evpn: crate::evpn::EvpnState,
    /// PE and RD of each next hop per `Vpn`-sourced prefix, for `show route` only (beside
    /// `entries` like `ospf_metrics`: the kernel never sees it).
    pub vpn_info: HashMap<IpNet, Vec<nos_proto::VpnRouteInfo>>,
    /// The SR policies of a `Vpn`-sourced prefix, by name (#2059); only the
    /// steered ones.
    pub vpn_sr: HashMap<IpNet, Vec<String>>,
    /// The path attributes `nos-bgpd` gave with a `Bgp` route of a VRF, for
    /// the export, and with a `Vpn` one, for `redistribute from vpn` (#2072):
    /// beside `entries`, the kernel never sees them.
    pub bgp_attrs: HashMap<IpNet, Box<nos_proto::VpnAttrs>>,
    pub vpn_attrs: HashMap<IpNet, Box<nos_proto::VpnAttrs>>,
    /// The table has a `redistribute from vpn` rule: a VPN push wakes it.
    pub vpn_redistribute: bool,
    /// This VRF's label (`vpn::VrfExport::label`), for `show route`.
    pub vpn_label: Option<u32>,
    /// What `nos-bgpd` pushed (`PushBgpMpls`); `ilm` holds it resolved.
    bgp_mpls: Option<BgpMpls>,
    ilm_moved: bool,
    /// Labels `AllocateBgpLabels` never gives (`vpn::reserved_labels`).
    pub bgp_reserved: HashSet<u32>,
    /// Each OSPF owner's ILM set (`PushMplsRoutes`, #1165), beside `ospf`.
    ilm: BTreeMap<IgpOwner, Vec<nos_proto::IlmRoute>>,
    /// ILM entries given on the command line (`--test-ilm`, e2e only).
    pub ilm_fixed: Vec<nos_proto::IlmRoute>,
    /// Every configured `Static` entry as `build_from_config` made it (#1527):
    /// the source `reresolve` derives the installed entry from.
    static_cfg: HashMap<IpNet, RibEntry>,
    /// Recursive statics no covering route resolves: still a `Static`
    /// candidate (`show route`), never a winner, never a cover.
    unresolved: HashSet<IpNet>,
    /// The hops each resolved recursive static was last derived with.
    resolved_hops: HashMap<IpNet, Vec<NextHop>>,
    /// The table's configured distances, read at compare time (#1553).
    distances: Distances,
    /// #2071: every `Bgp` candidate by the gateway (and its colours, #2059)
    /// of a hop or its backup, so an IGP change visits only the prefixes
    /// behind a moved gateway.
    gw_index: HashMap<Via, HashSet<IpNet>>,
    /// How each indexed gateway last resolved (`resolution_changes`).
    gw_cover: HashMap<Via, Resolution>,
    /// Gateways some `Bgp` candidate pushes labels toward (labeled
    /// unicast): the Q8 event is about them.
    gw_labeled: HashSet<Via>,
    /// The table's `segment-routing` section (#2059).
    sr_config: TableSegmentRouting,
    /// The candidate paths `nos-bgpd` received (#2061).
    sr_bgp: Vec<nos_proto::BgpSrPath>,
    /// `sr_config` and `sr_bgp` over the current ILM set and routes.
    sr: Policies,
    /// The startup hold runs: a `drop-upon-invalid` policy that is not valid
    /// yet installs nothing, so the predecessor's route stays.
    pub sr_hold: bool,
    /// `sr` moved since the last `take_sr_change`.
    sr_moved: bool,
    /// What `take_sr_change` last said, by policy.
    sr_said: HashMap<String, SrChange>,
}

/// The BGP instance's MPLS state (#2072), as pushed and as last resolved.
#[derive(Debug, Clone, Default)]
struct BgpMpls {
    owner: String,
    prefixes: Vec<nos_proto::IlmRoute>,
    next_hops: Vec<nos_proto::IlmRoute>,
    guards: Vec<nos_proto::LabelGuard>,
    /// The last push was `partial`: the set holds what came before too.
    partial: bool,
    /// The guarded peers that were on a connected prefix once: a link that
    /// goes down stays guarded.
    on_link: HashSet<IpAddr>,
    /// Per BGP next hop (and whether it is a VPN one), the hops toward it
    /// without its own labels; `None`: unresolved.
    transport: HashMap<(IpAddr, bool), Option<Vec<NextHop>>>,
    /// The labels without a kernel form.
    failed: Vec<u32>,
}

/// A new state of an SR policy, for the log and the `SrPolicyChanged` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrChange {
    pub policy: String,
    /// The preference of the active path; `None`: no valid path.
    pub active: Option<u32>,
    /// The binding SID another source has.
    pub clash: Option<u32>,
}

/// How one BGP next hop resolved.
struct Resolved<'a> {
    hops: Vec<NextHop>,
    /// The covering route of a hop that is not on-link.
    cover: Option<&'a RibEntry>,
    steering: Option<Steering>,
}

/// Recursion depth of a static next hop (#1527): rounds of `Rib::reresolve`.
const MAX_RECURSION: usize = 4;

impl Rib {
    /// Replaces `owner`'s ILM set (empty removes it) and returns the winners
    /// that the SR policies over it move (#2059), as `resolution_changes`.
    pub fn set_ilm(
        &mut self,
        owner: IgpOwner,
        routes: Vec<nos_proto::IlmRoute>,
    ) -> HashMap<IpNet, Option<RibEntry>> {
        if routes.is_empty() {
            self.ilm.remove(&owner);
        } else {
            self.ilm.insert(owner, routes);
        }
        if self.sr_in_use() {
            self.resolution_changes()
        } else {
            HashMap::new()
        }
    }

    /// Replaces what BGP instance `owner` pushed (`PushBgpMpls`, #2072), or
    /// with `partial` adds to it: a label not named keeps its entry, a peer
    /// the labels it had. The result is `set_ilm`'s.
    pub fn set_bgp_mpls(
        &mut self,
        owner: String,
        mut prefixes: Vec<nos_proto::IlmRoute>,
        mut next_hops: Vec<nos_proto::IlmRoute>,
        mut guards: Vec<nos_proto::LabelGuard>,
        partial: bool,
    ) -> HashMap<IpNet, Option<RibEntry>> {
        let old = self.bgp_mpls.take().unwrap_or_default();
        let mut on_link = old.on_link;
        if partial && old.owner == owner {
            let named: HashSet<u32> = prefixes.iter().chain(&next_hops).map(|r| r.label).collect();
            let kept = |r: &nos_proto::IlmRoute| !named.contains(&r.label);
            prefixes.extend(old.prefixes.into_iter().filter(kept));
            next_hops.extend(old.next_hops.into_iter().filter(kept));
            for o in old.guards {
                // On another link it is another neighbour, or a link that is gone.
                let same = |g: &&mut nos_proto::LabelGuard| {
                    (g.peer, g.interface_id) == (o.peer, o.interface_id)
                };
                match guards.iter_mut().find(same) {
                    Some(g) => g.labels.extend(o.labels),
                    None => guards.push(o),
                }
            }
        }
        on_link.retain(|p| guards.iter().any(|g| g.peer == *p));
        self.bgp_mpls = Some(BgpMpls {
            owner,
            prefixes,
            next_hops,
            guards,
            partial,
            on_link,
            ..BgpMpls::default()
        });
        self.refresh_bgp_mpls();
        if self.sr_in_use() {
            self.resolution_changes()
        } else {
            HashMap::new()
        }
    }

    /// Resolves the BGP ILM entries over the current routes.
    /// Whether one moved is for `take_ilm_moved`. A next hop is
    /// resolved once, whatever the number of labels toward it.
    pub fn refresh_bgp_mpls(&mut self) {
        let Some(mut m) = self.bgp_mpls.take() else {
            return;
        };
        let mut transport = HashMap::new();
        let entries = || {
            let vpn = m.next_hops.iter().map(|r| (r, true));
            m.prefixes.iter().map(|r| (r, false)).chain(vpn)
        };
        for (r, vpn) in entries() {
            for h in r.hops.iter().filter(|h| !pinned(h)) {
                transport
                    .entry((h.gateway, vpn))
                    .or_insert_with(|| self.transport(h.gateway, vpn));
            }
        }
        if transport == m.transport && self.ilm.contains_key(&IgpOwner::bgp(m.owner.clone())) {
            self.bgp_mpls = Some(m);
            return;
        }
        let mut routes = Vec::new();
        let mut failed = Vec::new();
        for (r, vpn) in entries() {
            let mut hops: Vec<NextHop> = Vec::new();
            for h in &r.hops {
                if pinned(h) {
                    hops.push(h.clone());
                    continue;
                }
                let via = transport[&(h.gateway, vpn)].iter().flatten();
                hops.extend(via.map(|t| NextHop {
                    labels: t.labels.iter().chain(&h.labels).copied().collect(),
                    ..t.clone()
                }));
            }
            let route = nos_proto::IlmRoute { hops, ..r.clone() };
            // One entry the kernel would refuse must not cost the others.
            if (route.hops.is_empty() && !r.hops.is_empty())
                || crate::driver::mpls::check_ilm(&route).is_err()
            {
                failed.push(r.label);
            } else {
                routes.push(route);
            }
        }
        self.ilm.insert(IgpOwner::bgp(m.owner.clone()), routes);
        m.transport = transport;
        m.failed = failed;
        self.bgp_mpls = Some(m);
        self.ilm_moved = true;
    }

    /// Whether `refresh_bgp_mpls` changed an ILM entry since the last call.
    pub fn take_ilm_moved(&mut self) -> bool {
        std::mem::take(&mut self.ilm_moved)
    }

    /// The hops toward a BGP next hop, the transport labels of each;
    /// `None` when no route covers it.
    fn transport(&self, gw: IpAddr, vpn: bool) -> Option<Vec<NextHop>> {
        let c = self.next_hop_cover(gw, vpn.then_some(false))?;
        Some(if c.source == RouteSource::Connected {
            vec![plain_hop(gw, None)]
        } else if c.next_hops.iter().any(|h| h.srv6_sid().is_some()) {
            // A labelled packet has no SRv6 path here.
            return None;
        } else {
            cover_hops(&c, &[], None)
        })
    }

    /// The labels of the last `set_bgp_mpls` that have no kernel entry.
    pub fn bgp_mpls_failed(&self) -> Vec<u32> {
        self.bgp_mpls
            .as_ref()
            .map_or_else(Vec::new, |m| m.failed.clone())
    }

    /// Whether the guards in the kernel may only be added to: the last
    /// `set_bgp_mpls` was partial, or the connected prefixes are not known.
    pub fn guards_add_only(&self) -> bool {
        !self.connected_known || self.bgp_mpls.as_ref().is_some_and(|m| m.partial)
    }

    /// Whether `peer` is on a connected prefix whose link is down.
    fn link_down(&self, peer: IpAddr) -> bool {
        self.connected_down.iter().any(|p| p.contains(&peer))
    }

    /// Whether `link` is down: a guard that cannot be placed now is no
    /// failure, the resync at link up places it.
    pub fn guard_link_down(&self, link: &GuardLink) -> bool {
        matches!(link, GuardLink::Peer(p) if self.link_down(*p))
    }

    /// The label guards per link (#2072); `None` before `nos-bgpd` pushed.
    /// Only a peer on a connected prefix has a link of its own, up or down;
    /// any other is multihop.
    pub fn label_guards(&mut self) -> Option<BTreeMap<GuardLink, BTreeSet<u32>>> {
        let mut m = self.bgp_mpls.take()?;
        let mut out: BTreeMap<GuardLink, BTreeSet<u32>> = BTreeMap::new();
        for g in &m.guards {
            let link = if let Some(i) = g.interface_id {
                GuardLink::Ifindex(i)
            } else {
                let connected = |(_, c): (_, &RibEntry)| c.source == RouteSource::Connected;
                if self.cover(g.peer).is_some_and(connected) || self.link_down(g.peer) {
                    m.on_link.insert(g.peer);
                }
                if !m.on_link.contains(&g.peer) {
                    continue;
                }
                GuardLink::Peer(g.peer)
            };
            out.entry(link).or_default().extend(&g.labels);
        }
        self.bgp_mpls = Some(m);
        Some(out)
    }

    /// The peers whose guard is one of `links`; also those no route reaches
    /// now, for which nothing can be said. An entry kept from before a partial
    /// push (after the pushed ones) says nothing about its peer now.
    pub fn unguarded(&self, links: &[GuardLink]) -> Vec<IpAddr> {
        let guards = self.bgp_mpls.iter().flat_map(|m| &m.guards);
        let mut seen = HashSet::new();
        guards
            .filter(|g| seen.insert(g.peer))
            .filter(|g| match g.interface_id {
                Some(i) => links.contains(&GuardLink::Ifindex(i)),
                None => {
                    !self.connected_known
                        || links.contains(&GuardLink::Peer(g.peer))
                        || !self.routed(g.peer)
                }
            })
            .map(|g| g.peer)
            .collect()
    }

    /// Whether a route of any source covers `addr`: also a BGP one, the way to
    /// a multihop peer in option C, which `cover` leaves out.
    fn routed(&self, addr: IpAddr) -> bool {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (0..=max).any(|len| {
            let net = IpNet::new(addr, len).map(|n| n.trunc());
            let found = net.ok().and_then(|n| self.entries.get(&n));
            found.is_some_and(|c| c.iter().any(|e| !e.is_discard()))
        })
    }

    /// Every ILM entry of the table by label: the fixed ones, then each owner
    /// in order; the first claim on a label wins, later ones are dropped
    /// (the clash is the caller's to log: see `ilm_clashes`). Last the
    /// binding SIDs (#2059), which `Policies::mark_clashes` checked.
    pub fn ilm_routes(&self) -> Vec<nos_proto::IlmRoute> {
        let mut out = self.pushed_ilm();
        out.extend(self.sr.binding_sids());
        out.sort_by_key(|r| r.label);
        out
    }

    /// `ilm_routes` without the binding SIDs.
    fn pushed_ilm(&self) -> Vec<nos_proto::IlmRoute> {
        let mut seen = HashSet::new();
        let mut out: Vec<_> = self
            .ilm_fixed
            .iter()
            .chain(self.ilm.values().flatten())
            .filter(|r| seen.insert(r.label))
            .cloned()
            .collect();
        out.sort_by_key(|r| r.label);
        out
    }

    /// Sets the table's `segment-routing` section and evaluates it; the
    /// caller re-applies the table to the kernel.
    pub fn set_sr_config(&mut self, cfg: &TableSegmentRouting) {
        if self.sr_config != *cfg || !cfg.is_empty() {
            self.sr_config = cfg.clone();
            let _ = self.resolution_changes();
        }
    }

    /// Replaces the candidate paths received in BGP (#2061) and returns the
    /// winners that move, as `resolution_changes`.
    pub fn set_sr_bgp(
        &mut self,
        paths: Vec<nos_proto::BgpSrPath>,
    ) -> HashMap<IpNet, Option<RibEntry>> {
        if self.sr_bgp == paths {
            return HashMap::new();
        }
        let was = self.sr_in_use();
        self.sr_bgp = paths;
        let mut out = self.resolution_changes();
        if was != self.sr_in_use() {
            // `to_kernel` installs a coloured hop differently in a table with
            // policies, moved or not.
            let coloured = self.gw_index.iter().filter(|((_, c), _)| !c.is_empty());
            for p in coloured.flat_map(|(_, prefixes)| prefixes) {
                if let Some(e) = self.best_route(p).filter(|e| e.source == RouteSource::Bgp) {
                    out.insert(*p, Some(e.clone()));
                }
            }
        }
        out
    }

    /// Whether the table has an SR policy, configured or from BGP.
    fn sr_in_use(&self) -> bool {
        !self.sr_config.is_empty() || !self.sr_bgp.is_empty()
    }

    /// `None` when no SR policy moved since the last call; otherwise the
    /// policies whose active path or binding SID clash changed.
    pub fn take_sr_change(&mut self) -> Option<Vec<SrChange>> {
        if !std::mem::take(&mut self.sr_moved) {
            return None;
        }
        let now: HashMap<String, SrChange> = self
            .sr
            .list()
            .iter()
            .map(|p| {
                let c = SrChange {
                    policy: p.name().to_string(),
                    active: p.active_preference(),
                    clash: p.clash(),
                };
                (c.policy.clone(), c)
            })
            .collect();
        let mut out: Vec<SrChange> = now
            .values()
            .filter(|c| self.sr_said.get(&c.policy) != Some(c))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.policy.cmp(&b.policy));
        self.sr_said = now;
        Some(out)
    }

    /// The table's SR policies as last evaluated.
    pub fn sr_policies(&self) -> &Policies {
        &self.sr
    }

    /// Re-evaluates the SR policies over the ILM set and the routes.
    fn refresh_sr(&mut self) {
        if !self.sr_in_use() {
            self.sr_moved |= self.sr != Policies::default();
            self.sr = Policies::default();
            return;
        }
        let ilm = self.pushed_ilm();
        let reach = |a: std::net::Ipv6Addr| {
            let (_, c) = self.cover(a.into())?;
            Some(if c.source == RouteSource::Connected {
                vec![plain_hop(a.into(), None)]
            } else {
                c.next_hops.clone()
            })
        };
        let mut sr = Policies::evaluate(&self.sr_config, &self.sr_bgp, &ilm, &reach);
        let taken: HashSet<u32> = ilm.iter().map(|r| r.label).chain(self.vpn_label).collect();
        sr.mark_clashes(|l| taken.contains(&l));
        self.sr_moved |= self.sr != sr;
        self.sr = sr;
    }

    /// `show segment-routing policy`.
    pub fn show_sr_policies(&self) -> nos_proto::SrPolicies {
        self.sr.show(|color| {
            let name = format!("on-demand {color}");
            let mut out: Vec<IpAddr> = self
                .gw_cover
                .iter()
                .filter(|(_, r)| r.steering.as_ref().is_some_and(|s| s.name() == name))
                .map(|((gw, _), _)| *gw)
                .collect();
            out.sort_unstable();
            out.dedup();
            out
        })
    }

    /// The SR policies that carry the hops of a `Bgp` route.
    pub fn sr_policies_of(&self, e: &RibEntry) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for h in &e.next_hops {
            if let Some(s) = self.steering(h.gateway, e.colors_of(h.gateway))
                && !out.iter().any(|n| n == s.name())
            {
                out.push(s.name().to_string());
            }
        }
        out
    }

    fn steering(&self, gw: IpAddr, colors: &[SrColor]) -> Option<Steering> {
        self.sr.steer(&[gw], colors)
    }

    /// Labels claimed by more than one pusher.
    pub fn ilm_clashes(&self) -> Vec<u32> {
        let mut seen = HashSet::new();
        let mut dup: Vec<u32> = self
            .ilm_fixed
            .iter()
            .chain(self.ilm.values().flatten())
            .filter(|r| !seen.insert(r.label))
            .map(|r| r.label)
            .collect();
        dup.sort_unstable();
        dup.dedup();
        dup
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the table's distances; the caller re-applies the table to the
    /// kernel when they changed (the winners may differ).
    pub fn set_distances(&mut self, d: Distances) {
        self.distances = d;
    }

    /// `e`'s preference under this table's distances.
    pub fn preference(&self, e: &RibEntry) -> u8 {
        e.preference(self.distances)
    }

    pub fn insert(&mut self, entry: RibEntry) {
        let prefix = entry.prefix;
        self.index_bgp(&entry, true);
        self.entries.entry(prefix).or_default().push(entry);
        self.touch(&prefix);
    }

    /// The gateways a `Bgp` candidate resolves: its hops' and its backup.
    fn bgp_gateways(e: &RibEntry) -> impl Iterator<Item = Via> + '_ {
        e.next_hops
            .iter()
            .map(|h| h.gateway)
            .chain(e.backup)
            .map(|gw| (gw, e.colors_of(gw).to_vec()))
    }

    /// Adds (or drops) a `Bgp` candidate to (from) `gw_index`; a gateway
    /// seen first gets its cover cached, one no prefix uses is forgotten.
    fn index_bgp(&mut self, e: &RibEntry, add: bool) {
        if e.source != RouteSource::Bgp {
            return;
        }
        for gw in Self::bgp_gateways(e).collect::<Vec<_>>() {
            if add {
                let new = !self.gw_index.contains_key(&gw);
                self.gw_index
                    .entry(gw.clone())
                    .or_default()
                    .insert(e.prefix);
                let labeled = e
                    .next_hops
                    .iter()
                    .any(|h| h.gateway == gw.0 && !h.labels.is_empty());
                let new_labeled = labeled && self.gw_labeled.insert(gw.clone());
                if new {
                    let r = self.resolution_of(&gw);
                    self.gw_cover.insert(gw.clone(), r);
                }
                if new || new_labeled {
                    self.note_labeled_cover(&gw);
                }
            } else if let Some(set) = self.gw_index.get_mut(&gw) {
                set.remove(&e.prefix);
                if set.is_empty() {
                    self.gw_index.remove(&gw);
                    self.gw_cover.remove(&gw);
                    self.gw_labeled.remove(&gw);
                }
            }
        }
    }

    /// How `gw` resolves now, for `gw_cover`.
    fn resolution_of(&self, gw: &Via) -> Resolution {
        Resolution {
            cover: self.cover(gw.0).map(|(n, e)| (*n, e.clone())),
            steering: self.steering(gw.0, &gw.1),
        }
    }

    /// Q8 (#2071): a labeled-unicast hop toward `gw` resolves through a
    /// cover without labels (a static, plain OSPF/IS-IS, or a PHP hop): it is
    /// installed with the BGP label alone, which only works when the next
    /// IGP hop is the egress. Said once per gateway and cover change.
    fn note_labeled_cover(&self, via: &Via) {
        let gw = via.0;
        if !self.gw_labeled.contains(via) || on_link_gateway(gw) {
            return;
        }
        let Some(Resolution {
            cover: Some((cover, e)),
            steering: None,
        }) = self.gw_cover.get(via)
        else {
            return;
        };
        if e.source != RouteSource::Connected && e.next_hops.iter().all(|h| h.labels.is_empty()) {
            info!(gateway = %gw, %cover, evt = "labeled-next-hop-unlabelled-cover", "labeled next hop resolved through a cover without labels: valid only if the next IGP hop is the egress");
        }
    }

    /// Stamps `prefix`'s candidates: a candidate whose next hops are unchanged
    /// keeps its stamp, a new or changed one starts now, a gone one is dropped.
    fn touch(&mut self, prefix: &IpNet) {
        self.generation = self.generation.wrapping_add(1);
        let now = Instant::now();
        let candidates = self.entries.get(prefix).map_or(&[][..], Vec::as_slice);
        for src in ALL_SOURCES {
            let key = (*prefix, src);
            match candidates.iter().find(|e| e.source == src) {
                Some(e) => {
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    e.next_hops.hash(&mut h);
                    let fp = h.finish();
                    match self.first_seen.get(&key) {
                        Some((old, _)) if *old == fp => {}
                        _ => {
                            self.first_seen.insert(key, (fp, now));
                        }
                    }
                }
                None => {
                    self.first_seen.remove(&key);
                }
            }
        }
    }

    /// Changes with every candidate change (#1762).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// What `RibRequest::SubscribeBest` offers (#1762): every winner but a
    /// `Leak` one (no transitive leak, so mutual imports cannot loop) and
    /// a discard route, sorted by prefix.
    pub fn best_for_leak(&self) -> Vec<nos_proto::BestRoute> {
        let mut out: Vec<nos_proto::BestRoute> = self
            .entries
            .keys()
            .filter_map(|p| {
                let e = self.best_route(p)?;
                (e.source != RouteSource::Leak && !e.is_discard()).then_some(nos_proto::BestRoute {
                    prefix: *p,
                    tag: e.tag,
                })
            })
            .collect();
        out.sort_by_key(|r| r.prefix);
        out
    }

    /// Seconds `source`'s candidate for `prefix` has been as it is now.
    pub fn age_secs(&self, prefix: &IpNet, source: RouteSource) -> u64 {
        self.first_seen
            .get(&(*prefix, source))
            .map_or(0, |(_, t)| t.elapsed().as_secs())
    }

    /// The metric of `source`'s candidate for `prefix` (`Ospf` SPF cost,
    /// `Bgp` MED), if it has one.
    pub fn metric(&self, prefix: &IpNet, source: RouteSource) -> Option<u32> {
        match source {
            RouteSource::Ospf => self.ospf_metrics.get(prefix).copied(),
            RouteSource::Isis => self.isis_metrics.get(prefix).copied(),
            RouteSource::Bgp => self.bgp_metrics.get(prefix).copied(),
            _ => None,
        }
    }

    /// Records (`Some`) or forgets (`None`) one prefix's BGP MED.
    pub fn set_bgp_metric(&mut self, prefix: IpNet, metric: Option<u32>) {
        match metric {
            Some(m) => self.bgp_metrics.insert(prefix, m),
            None => self.bgp_metrics.remove(&prefix),
        };
    }

    /// Replaces every prefix's BGP MED (a `Full` push).
    pub fn set_bgp_metrics(&mut self, metrics: HashMap<IpNet, u32>) {
        self.bgp_metrics = metrics;
    }

    /// The interface a next hop `addr` leaves over, by the longest
    /// `Connected` prefix covering it that has a name.
    pub fn iface_for_gateway(&self, addr: IpAddr) -> Option<&str> {
        self.connected_iface
            .iter()
            .filter(|(net, _)| net.contains(&addr))
            .max_by_key(|(net, _)| net.prefix_len())
            .map(|(_, n)| n.as_str())
    }

    /// Replaces every `source`-sourced candidate across the whole table with
    /// `entries`, leaving every other source's candidates untouched. Used
    /// for a config resync's wholesale `Static` rebuild and a BGP push's
    /// `Full` snapshot (on connect/reconnect) alike.
    pub fn replace_source(
        &mut self,
        source: RouteSource,
        entries: impl IntoIterator<Item = RibEntry>,
    ) {
        debug_assert_ne!(source, RouteSource::Ospf, "use replace_igp");
        debug_assert_ne!(source, RouteSource::Isis, "use replace_igp");
        self.connected_known |= source == RouteSource::Connected;
        // A removed prefix is not `touch`ed below: count the change here.
        self.generation = self.generation.wrapping_add(1);
        for candidates in self.entries.values_mut() {
            candidates.retain(|e| e.source != source);
        }
        let entries: Vec<RibEntry> = entries.into_iter().collect();
        if source == RouteSource::Bgp {
            self.gw_index.clear();
            self.gw_cover.clear();
            self.gw_labeled.clear();
            for e in &entries {
                self.index_bgp(e, true);
            }
        }
        let mut added = Vec::new();
        if source == RouteSource::Static {
            self.static_cfg.clear();
        }
        for entry in entries {
            debug_assert_eq!(entry.source, source);
            added.push(entry.prefix);
            if source == RouteSource::Static {
                self.static_cfg.insert(entry.prefix, entry.clone());
            }
            self.entries.entry(entry.prefix).or_default().push(entry);
        }
        self.entries.retain(|_, c| !c.is_empty());
        for prefix in &added {
            self.touch(prefix);
        }
        let entries = &self.entries;
        self.first_seen.retain(|(p, s), _| {
            *s != source
                || entries
                    .get(p)
                    .is_some_and(|c| c.iter().any(|e| e.source == *s))
        });
        if matches!(source, RouteSource::Static | RouteSource::Connected) {
            // The caller applies the whole table next.
            let _ = self.reresolve();
        }
    }

    /// Whether `e` is a recursive static with no resolution (#1527).
    pub(crate) fn is_unresolved(&self, prefix: &IpNet, e: &RibEntry) -> bool {
        e.source == RouteSource::Static && self.unresolved.contains(prefix)
    }

    /// `candidates` best (lowest preference value) first, an unresolved
    /// static after every other.
    fn sorted(&self, prefix: &IpNet, candidates: &[RibEntry]) -> Vec<RibEntry> {
        let mut sorted = candidates.to_vec();
        sorted.sort_by_key(|e| (self.is_unresolved(prefix, e), e.rank(self.distances)));
        sorted
    }

    /// The best candidate a next hop may resolve through: no overlay source
    /// (`Bgp`/`Evpn`/`Vpn`), no leaked route (its hop is a VRF device, #1762),
    /// no discard route (RFC 4271 section 9.1.2) and no unresolved static.
    fn resolving_best<'a>(
        &self,
        prefix: &IpNet,
        candidates: &'a [RibEntry],
    ) -> Option<&'a RibEntry> {
        candidates
            .iter()
            .filter(|e| {
                !matches!(
                    e.source,
                    RouteSource::Bgp | RouteSource::Evpn | RouteSource::Vpn | RouteSource::Leak
                ) && !e.is_discard()
                    && !self.is_unresolved(prefix, e)
            })
            .min_by_key(|e| e.rank(self.distances))
    }

    /// The longest prefix covering `addr` and its best resolving candidate:
    /// one hash probe per prefix length, longest first (like `nos-bgpd`'s
    /// `igp_lookup` over `igp_costs`, which is built from the same
    /// `resolving_best`: the two never disagree, #2071).
    fn cover(&self, addr: IpAddr) -> Option<(&IpNet, &RibEntry)> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (0..=max).rev().find_map(|len| {
            let (net, c) = self
                .entries
                .get_key_value(&IpNet::new(addr, len).ok()?.trunc())?;
            Some((net, self.resolving_best(net, c)?))
        })
    }

    /// `cover` for a next hop, as an owned kernel entry. With `overlay` (a VPN
    /// next hop, #2072) the longest match may also be a `Bgp` route, whose own
    /// next hop resolves by the normal rule, so the depth is 2 at most: one
    /// with labels on every hop, or for an `SRv6` SID (`Some(true)`) one
    /// without any.
    fn next_hop_cover(&self, addr: IpAddr, overlay: Option<bool>) -> Option<RibEntry> {
        let Some(sid) = overlay else {
            return self.cover(addr).map(|(_, e)| e.clone());
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (0..=max).rev().find_map(|len| {
            let (net, c) = self
                .entries
                .get_key_value(&IpNet::new(addr, len).ok()?.trunc())?;
            let bgp = c
                .iter()
                .find(|e| {
                    e.source == RouteSource::Bgp
                        && !e.is_discard()
                        && e.next_hops.iter().all(|h| h.labels.is_empty() == sid)
                })
                .and_then(|e| Some((e.rank(self.distances), self.kernel_entry(e)?)))
                .filter(|(_, e)| !e.is_discard());
            match (self.resolving_best(net, c), bgp) {
                (Some(igp), Some((rank, _))) if igp.rank(self.distances) <= rank => {
                    Some(igp.clone())
                }
                (_, Some((_, e))) => Some(e),
                (igp, None) => igp.cloned(),
            }
        })
    }

    /// Replaces a prefix's `Static` candidate by `entry`.
    fn put_static(&mut self, entry: RibEntry) {
        let prefix = entry.prefix;
        let c = self.entries.entry(prefix).or_default();
        match c.iter_mut().find(|e| e.source == RouteSource::Static) {
            Some(old) if *old == entry => return,
            Some(old) => *old = entry,
            None => c.push(entry),
        }
        self.touch(&prefix);
    }

    /// Recursive static next hops (#1527): a static hop that is not on-link
    /// (no pinned interface, no `Connected` prefix covering the gateway)
    /// takes the next hops of the longest route covering it. Rounds: round n
    /// resolves only through entries resolved in earlier rounds, so depth is
    /// at most `MAX_RECURSION` and a cycle never resolves. A static no hop of
    /// which resolves stays an `unresolved` candidate. Returns the delta
    /// (`None` = no winner left) of every prefix whose winner changed.
    // ponytail: linear cover scan per recursive hop per round; a prefix trie
    // if a table ever holds thousands of recursive statics.
    ///
    /// Then the SR policies and the BGP next hops (#2071): `resolution_changes`.
    pub fn reresolve(&mut self) -> HashMap<IpNet, Option<RibEntry>> {
        let mut deltas = self.reresolve_statics();
        deltas.extend(self.resolution_changes());
        deltas
    }

    /// #2071: re-resolves every indexed BGP gateway (G gateways x one probe
    /// per prefix length) and returns, for each gateway whose cover changed,
    /// the winner of every prefix behind it that is a `Bgp` one (the kernel
    /// view follows through `filter_kernel_deltas`). A prefix behind no
    /// changed gateway is never visited.
    ///
    /// The SR policies (#2059) are evaluated first: a gateway they steer
    /// elsewhere changed too.
    pub fn resolution_changes(&mut self) -> HashMap<IpNet, Option<RibEntry>> {
        self.refresh_bgp_mpls();
        self.refresh_sr();
        let gateways: Vec<Via> = self.gw_index.keys().cloned().collect();
        let mut out = HashMap::new();
        for gw in gateways {
            let new = self.resolution_of(&gw);
            if self.gw_cover.get(&gw) == Some(&new) {
                continue;
            }
            self.gw_cover.insert(gw.clone(), new);
            self.note_labeled_cover(&gw);
            for p in &self.gw_index[&gw] {
                if let Some(e) = self.best_route(p).filter(|e| e.source == RouteSource::Bgp) {
                    out.insert(*p, Some(e.clone()));
                }
            }
        }
        out
    }

    /// The recursive-static half of `reresolve`.
    fn reresolve_statics(&mut self) -> HashMap<IpNet, Option<RibEntry>> {
        if self.static_cfg.is_empty() && self.unresolved.is_empty() && self.resolved_hops.is_empty()
        {
            return HashMap::new();
        }
        let connected: Vec<IpNet> = self
            .entries
            .values()
            .flatten()
            .filter(|e| e.source == RouteSource::Connected)
            .map(|e| e.prefix)
            .collect();
        let on_link = |e: &RibEntry, gw: IpAddr| {
            e.interfaces.contains_key(&gw) || connected.iter().any(|n| n.contains(&gw))
        };
        let recursive: Vec<RibEntry> = self
            .static_cfg
            .values()
            .filter(|e| e.next_hops.iter().any(|h| !on_link(e, h.gateway)))
            .cloned()
            .collect();
        let old_unresolved = std::mem::take(&mut self.unresolved);
        let old_resolved = std::mem::take(&mut self.resolved_hops);
        let mut before: HashMap<IpNet, Option<RibEntry>> = HashMap::new();
        for p in old_unresolved
            .iter()
            .chain(old_resolved.keys())
            .chain(recursive.iter().map(|e| &e.prefix))
        {
            before.insert(*p, self.best_route_in(p, &old_unresolved).cloned());
        }
        // Back to the configured entries; the recursive ones are pending.
        for p in old_resolved.keys() {
            if let Some(orig) = self.static_cfg.get(p).cloned() {
                self.put_static(orig);
            }
        }
        for e in &recursive {
            self.put_static(e.clone());
            self.unresolved.insert(e.prefix);
        }
        let mut resolved: HashMap<IpNet, Vec<NextHop>> = HashMap::new();
        for _ in 0..MAX_RECURSION {
            let mut round = Vec::new();
            for e in recursive
                .iter()
                .filter(|e| self.unresolved.contains(&e.prefix))
            {
                let mut hops = Vec::new();
                for h in &e.next_hops {
                    if on_link(e, h.gateway) {
                        hops.push(h.clone());
                    } else if let Some((_, c)) = self.cover(h.gateway) {
                        hops.extend(c.next_hops.iter().cloned());
                    }
                }
                hops.sort();
                hops.dedup();
                if !hops.is_empty() {
                    round.push((e, hops));
                }
            }
            if round.is_empty() {
                break;
            }
            for (e, hops) in round {
                self.unresolved.remove(&e.prefix);
                let mut derived = e.clone();
                derived.next_hops.clone_from(&hops);
                self.put_static(derived);
                resolved.insert(e.prefix, hops);
            }
        }
        for e in &recursive {
            let p = e.prefix;
            let gateway = e.next_hops[0].gateway;
            if let Some(hops) = resolved.get(&p) {
                if old_resolved.get(&p) != Some(hops) {
                    let via = hops[0].gateway;
                    info!(prefix = %p, %gateway, %via, evt_key = "*", evt = "static-next-hop-resolved", "static next hop resolved");
                }
            } else if !old_unresolved.contains(&p) {
                warn!(prefix = %p, %gateway, evt_key = "*", evt = "static-next-hop-unresolved", "static next hop unresolved");
            }
        }
        self.resolved_hops = resolved;
        let mut deltas = HashMap::new();
        for (p, b) in before {
            let after = self.best_route(&p).cloned();
            if b != after {
                deltas.insert(p, after);
            }
        }
        deltas
    }

    /// What a previous `nos-bgpd` left here (`RibRequest::BgpRouteCount`):
    /// its routes and its MPLS swap entries (#2071). The entries can outlive
    /// the routes: without graceful restart a restarted `nos-bgpd` replaces
    /// the routes at once and holds its first ILM push.
    pub fn bgp_state_count(&self) -> u32 {
        let ilm: usize = self
            .ilm
            .iter()
            .filter(|(o, _)| o.family == IgpFamily::Bgp)
            .map(|(_, r)| r.len())
            .sum();
        self.count_source(RouteSource::Bgp)
            .saturating_add(u32::try_from(ilm).unwrap_or(u32::MAX))
    }

    /// How many `source`-sourced candidates the table holds.
    pub fn count_source(&self, source: RouteSource) -> u32 {
        let n = self
            .entries
            .values()
            .flatten()
            .filter(|e| e.source == source)
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Upserts one `source`-sourced candidate for `entry.prefix` — used for
    /// a BGP push's incremental `Add`.
    pub fn upsert(&mut self, entry: RibEntry) {
        debug_assert_ne!(entry.source, RouteSource::Ospf, "use upsert_igp_and_diff");
        debug_assert_ne!(entry.source, RouteSource::Isis, "use upsert_igp_and_diff");
        let old = self
            .entries
            .get(&entry.prefix)
            .and_then(|c| c.iter().find(|e| e.source == entry.source))
            .cloned();
        if let Some(old) = &old {
            self.index_bgp(old, false);
        }
        self.index_bgp(&entry, true);
        let candidates = self.entries.entry(entry.prefix).or_default();
        candidates.retain(|e| e.source != entry.source);
        let prefix = entry.prefix;
        candidates.push(entry);
        self.touch(&prefix);
    }

    /// Removes `source`'s candidate for `prefix`, if any — used for a BGP
    /// push's incremental `Remove`. Prunes the prefix entirely if that was
    /// its last remaining candidate.
    pub fn remove(&mut self, prefix: &IpNet, source: RouteSource) {
        debug_assert_ne!(source, RouteSource::Ospf, "use remove_igp_and_diff");
        debug_assert_ne!(source, RouteSource::Isis, "use remove_igp_and_diff");
        let old = self
            .entries
            .get(prefix)
            .and_then(|c| c.iter().find(|e| e.source == source))
            .cloned();
        if let Some(old) = &old {
            self.index_bgp(old, false);
        }
        if let Some(candidates) = self.entries.get_mut(prefix) {
            candidates.retain(|e| e.source != source);
            if candidates.is_empty() {
                self.entries.remove(prefix);
            }
            self.touch(prefix);
        }
    }

    /// Same as `upsert`, but reports whether the prefix's *winning*
    /// candidate changed as a result — a caller that only cares about
    /// kernel-visible state (e.g. `crate::server::apply_bgp_route_update`)
    /// can then skip pushing anything for a losing candidate's churn or a
    /// re-sent identical route, instead of recomputing/reinstalling the
    /// whole table on every single update.
    pub fn upsert_and_diff(&mut self, entry: RibEntry) -> BestPathChange {
        let prefix = entry.prefix;
        let before = self.best_route(&prefix).cloned();
        self.upsert(entry);
        diff_best(before.as_ref(), self.best_route(&prefix).cloned())
    }

    /// Same as `remove`, but reports whether the prefix's winning candidate
    /// changed — see `upsert_and_diff`.
    pub fn remove_and_diff(&mut self, prefix: &IpNet, source: RouteSource) -> BestPathChange {
        let before = self.best_route(prefix).cloned();
        self.remove(prefix, source);
        diff_best(before.as_ref(), self.best_route(prefix).cloned())
    }

    /// The winning candidate for one prefix, if any exist.
    pub fn best_route(&self, prefix: &IpNet) -> Option<&RibEntry> {
        self.best_route_in(prefix, &self.unresolved)
    }

    /// `best_route` with `unresolved` as the set of dormant statics.
    fn best_route_in(&self, prefix: &IpNet, unresolved: &HashSet<IpNet>) -> Option<&RibEntry> {
        let dormant = unresolved.contains(prefix);
        self.entries
            .get(prefix)?
            .iter()
            .filter(|e| !(dormant && e.source == RouteSource::Static))
            .min_by_key(|e| e.rank(self.distances))
    }

    /// The winning route for every known prefix.
    pub fn best_routes(&self) -> HashMap<IpNet, RibEntry> {
        self.entries
            .keys()
            .filter_map(|prefix| self.best_route(prefix).cloned().map(|e| (*prefix, e)))
            .collect()
    }

    /// `best_routes` for the driver: every winner except a `Connected` one.
    /// A prefix whose winner is `Connected` is left to the kernel's own
    /// on-link route (it exists the instant `nos-interfaced` applies the
    /// address, and `driver::linux::extract_route` ignores it as an
    /// unmanaged, gateway-less route), so a `Static`/`Bgp`/`Ospf` candidate
    /// for that same prefix is not installed either: adding it would only
    /// collide with the kernel's route (EEXIST for IPv4, #139). Matches the
    /// delta path, whose `best_route` already counts `Connected`.
    /// A prefix in `connected_down` is dropped too (#1533).
    ///
    /// A `Bgp` winner goes as its resolved view (`kernel_entry`, #2071); one
    /// whose next hop resolves through nothing is left out (owner Q3: held
    /// back from the kernel only), like a down link.
    pub fn best_routes_for_kernel(&self) -> HashMap<IpNet, RibEntry> {
        self.best_routes()
            .into_iter()
            .filter(|(p, e)| self.goes_to_kernel(p, e))
            .filter_map(|(p, e)| Some((p, self.to_kernel(e)?)))
            .collect()
    }

    /// The one kernel rule (#1891): a winner goes to the kernel unless it is
    /// `Connected` or its prefix's link is down (`connected_down`).
    pub fn goes_to_kernel(&self, prefix: &IpNet, winner: &RibEntry) -> bool {
        winner.source != RouteSource::Connected && !self.connected_down.contains(prefix)
    }

    /// `goes_to_kernel` for a delta map (#1891): a rejected install becomes a
    /// removal (it drops any NOS slot, installs nothing). Returns the prefixes
    /// held back because their link is down.
    pub fn filter_kernel_deltas(
        &self,
        deltas: &mut HashMap<IpNet, Option<RibEntry>>,
    ) -> Vec<IpNet> {
        let mut held = Vec::new();
        for (prefix, change) in deltas.iter_mut() {
            if change
                .as_ref()
                .is_some_and(|e| !self.goes_to_kernel(prefix, e))
            {
                if self.connected_down.contains(prefix) {
                    held.push(*prefix);
                }
                *change = None;
            }
            // #2071: what the kernel gets is the resolved view; an
            // unresolved `Bgp` winner becomes a removal.
            if let Some(e) = change.take() {
                *change = self.to_kernel(e);
            }
        }
        held.sort_unstable();
        held
    }

    /// The winners whose source is `Connected` (the ones
    /// `best_routes_for_kernel` drops), for `redistribute from connected`.
    pub fn connected_routes(&self) -> Vec<RibEntry> {
        self.best_routes()
            .into_values()
            .filter(|e| e.source == RouteSource::Connected)
            .collect()
    }

    /// Every `Ospf` candidate, winner or not (loser included), for
    /// `redistribute from ospf` (#1560).
    pub fn ospf_routes(&self) -> Vec<RibEntry> {
        self.entries
            .values()
            .flatten()
            .filter(|e| e.source == RouteSource::Ospf)
            .cloned()
            .collect()
    }

    /// Every `Bgp` candidate (peer-learned best routes `nos-bgpd` pushed, never
    /// a `Local`-origin one), for `redistribute from bgp` (#1561).
    pub fn bgp_routes(&self) -> Vec<RibEntry> {
        self.routes_of(RouteSource::Bgp)
    }

    /// Every candidate of `source`, winner or not.
    pub fn routes_of(&self, source: RouteSource) -> Vec<RibEntry> {
        self.entries
            .values()
            .flatten()
            .filter(|e| e.source == source)
            .cloned()
            .collect()
    }

    /// What `redistribute from vpn` offers (#2072): every `Vpn` candidate with
    /// a path, with the attributes it crossed the VPN with.
    pub fn vpn_redistributable(&self) -> Vec<nos_proto::RedistributedRoute> {
        if !self.vpn_redistribute {
            return Vec::new();
        }
        self.routes_of(RouteSource::Vpn)
            .into_iter()
            .filter_map(|e| {
                Some(nos_proto::RedistributedRoute {
                    prefix: e.prefix,
                    gateway: e.next_hops.first()?.gateway,
                    tag: None,
                    attrs: Some(self.vpn_attrs.get(&e.prefix).cloned().unwrap_or_default()),
                })
            })
            .collect()
    }

    /// Every prefix's full candidate list, each sorted best (winner) to
    /// worst by source preference, with prefixes themselves in ascending
    /// CIDR order — for serving an unfiltered `show route <table>` query.
    pub fn all_routes(&self) -> Vec<(IpNet, Vec<RibEntry>)> {
        let mut out: Vec<(IpNet, Vec<RibEntry>)> = self
            .entries
            .iter()
            .map(|(prefix, candidates)| (*prefix, self.sorted(prefix, candidates)))
            .collect();
        out.sort_by_key(|(prefix, _)| *prefix);
        out
    }

    /// The `limit` smallest prefixes strictly after `after` (all of them from
    /// the start when `None`), as `all_routes` would list them, and whether
    /// more follow. `entries` is a `HashMap`, so this is one O(n) pass with a
    /// bounded heap plus a sort of just the page, never a full sort.
    // ponytail: O(n) per page (~100 pages at 1M prefixes under the read
    // lock); a `BTreeMap` makes it a range scan if that is measured too slow.
    ///
    /// `filter` (#1445) selects prefixes (`prefix` exact, or covered-by with
    /// `longer`; `source`: has a candidate of it) and drops the other
    /// sources' candidates; `more` is over the filtered prefixes.
    pub fn routes_page(
        &self,
        after: Option<IpNet>,
        limit: usize,
        filter: &RouteFilter,
    ) -> (Vec<(IpNet, Vec<RibEntry>)>, bool) {
        let kind = |e: &RibEntry| crate::server::to_source_kind(e.source);
        let mut heap = std::collections::BinaryHeap::with_capacity(limit + 1);
        for prefix in self.entries.keys().filter(|p| {
            after.is_none_or(|a| **p > a)
                && filter.prefix.is_none_or(|f| {
                    if filter.longer {
                        f.contains(*p)
                    } else {
                        **p == f
                    }
                })
                && filter
                    .source
                    .is_none_or(|s| self.entries[*p].iter().any(|e| kind(e) == s))
        }) {
            heap.push(*prefix);
            if heap.len() > limit + 1 {
                heap.pop();
            }
        }
        let mut prefixes = heap.into_sorted_vec();
        let more = prefixes.len() > limit;
        prefixes.truncate(limit);
        let page = prefixes
            .into_iter()
            .map(|p| {
                let mut c = self.sorted(&p, &self.entries[&p]);
                if let Some(s) = filter.source {
                    c.retain(|e| kind(e) == s);
                }
                (p, c)
            })
            .collect();
        (page, more)
    }

    /// Distinct prefixes per family (v4, v6) and the candidates per source
    /// (only sources with one), in `RouteSourceKind` declaration order.
    pub fn summary_counts(&self) -> (u32, u32, Vec<SourceCount>) {
        let n = |x: usize| u32::try_from(x).unwrap_or(u32::MAX);
        let v4 = self
            .entries
            .keys()
            .filter(|p| matches!(p, IpNet::V4(_)))
            .count();
        let sources = RouteSourceKind::ALL
            .into_iter()
            .filter_map(|source| {
                let count = |v4: bool| {
                    self.entries
                        .iter()
                        .filter(|(p, _)| matches!(p, IpNet::V4(_)) == v4)
                        .flat_map(|(_, c)| c)
                        .filter(|e| crate::server::to_source_kind(e.source) == source)
                        .count()
                };
                let (ipv4, ipv6) = (n(count(true)), n(count(false)));
                (ipv4 + ipv6 > 0).then_some(SourceCount { source, ipv4, ipv6 })
            })
            .collect();
        (n(v4), n(self.entries.len() - v4), sources)
    }

    /// Longest-prefix-match lookup: the most specific configured prefix that
    /// covers `addr`, with its full candidate list sorted best to worst.
    /// `None` if no configured prefix covers `addr` (no default route).
    pub fn lookup(&self, addr: IpAddr) -> Option<(IpNet, Vec<RibEntry>)> {
        let (prefix, candidates) = self
            .entries
            .iter()
            .filter(|(net, _)| net.contains(&addr))
            .max_by_key(|(net, _)| net.prefix_len())?;
        Some((*prefix, self.sorted(prefix, candidates)))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records (`Some`) or forgets (`None`) one prefix's OSPF metric.
    pub fn set_ospf_metric(&mut self, prefix: IpNet, metric: Option<u32>) {
        match metric {
            Some(m) => self.ospf_metrics.insert(prefix, m),
            None => self.ospf_metrics.remove(&prefix),
        };
    }

    fn igp_metrics_mut(&mut self, source: RouteSource) -> &mut HashMap<IpNet, u32> {
        match source {
            RouteSource::Isis => &mut self.isis_metrics,
            RouteSource::Leak => &mut self.leak_metrics,
            RouteSource::Dhcp => &mut self.dhcp_metrics,
            _ => &mut self.ospf_metrics,
        }
    }

    /// Re-derives `prefix`'s single `source` (`Ospf` or `Isis`) candidate and
    /// metric from every owner of that source: a real route beats a discard, then the lowest SPF cost,
    /// then owner order. A discard of one owner never hides another's route.
    fn refresh_igp(&mut self, prefix: &IpNet, source: RouteSource) {
        let best = self
            .igp
            .iter()
            .filter(|(owner, _)| owner.source() == source)
            .filter_map(|(owner, routes)| Some((owner, routes.get(prefix)?)))
            .min_by_key(|(owner, (e, metric))| {
                (
                    e.is_discard(),
                    e.preference(self.distances),
                    *metric,
                    *owner,
                )
            })
            .map(|(owner, (e, metric))| (e.clone(), *metric, owner.name.clone()));
        if source == RouteSource::Leak {
            match &best {
                Some((_, _, from)) => self.leaked_from.insert(*prefix, from.clone()),
                None => self.leaked_from.remove(prefix),
            };
        }
        let best = best.map(|(e, m, _)| (e, m));
        if let Some(candidates) = self.entries.get_mut(prefix) {
            candidates.retain(|e| e.source != source);
        }
        if let Some((entry, metric)) = best {
            self.entries.entry(*prefix).or_default().push(entry);
            self.igp_metrics_mut(source).insert(*prefix, metric);
        } else {
            self.igp_metrics_mut(source).remove(prefix);
            if self.entries.get(prefix).is_some_and(Vec::is_empty) {
                self.entries.remove(prefix);
            }
        }
        self.touch(prefix);
    }

    /// The routes of `owner` are already exactly `routes` (a push repeated
    /// as insurance). False for an owner that never pushed.
    pub fn igp_is(&self, owner: &IgpOwner, routes: &[RibEntry]) -> bool {
        self.igp.get(owner).is_some_and(|have| {
            have.len() == routes.len()
                && routes
                    .iter()
                    .all(|r| have.get(&r.prefix).is_some_and(|(e, _)| e == r))
        })
    }

    /// Replaces every route of one OSPF owner (a `Full` push), leaving the
    /// other owners' untouched.
    pub fn replace_igp(
        &mut self,
        owner: &IgpOwner,
        routes: impl IntoIterator<Item = (RibEntry, u32)>,
    ) {
        let new: HashMap<IpNet, (RibEntry, u32)> = routes
            .into_iter()
            .map(|(e, m)| (e.prefix, (e, m)))
            .collect();
        let mut touched: Vec<IpNet> = new.keys().copied().collect();
        if let Some(old) = self.igp.insert(owner.clone(), new) {
            touched.extend(old.into_keys());
        }
        for prefix in touched {
            self.refresh_igp(&prefix, owner.source());
        }
        // The caller applies the whole table next.
        let _ = self.reresolve();
    }

    /// One owner's incremental `Add`; reports the prefix's winner change.
    pub fn upsert_igp_and_diff(
        &mut self,
        owner: &IgpOwner,
        entry: RibEntry,
        metric: u32,
    ) -> BestPathChange {
        let prefix = entry.prefix;
        let before = self.best_route(&prefix).cloned();
        self.igp
            .entry(owner.clone())
            .or_default()
            .insert(prefix, (entry, metric));
        self.refresh_igp(&prefix, owner.source());
        diff_best(before.as_ref(), self.best_route(&prefix).cloned())
    }

    /// One owner's incremental `Remove`; reports the prefix's winner change.
    pub fn remove_igp_and_diff(&mut self, owner: &IgpOwner, prefix: &IpNet) -> BestPathChange {
        let before = self.best_route(prefix).cloned();
        if let Some(routes) = self.igp.get_mut(owner) {
            routes.remove(prefix);
        }
        self.refresh_igp(prefix, owner.source());
        diff_best(before.as_ref(), self.best_route(prefix).cloned())
    }

    /// Drops every owner not in `keep` (its instance left the config) and
    /// returns them. The caller applies the table to the kernel afterwards.
    pub fn retain_igp_owners(&mut self, keep: &HashSet<IgpOwner>) -> Vec<IgpOwner> {
        let gone: Vec<IgpOwner> = self
            .igp
            .keys()
            .filter(|o| !keep.contains(*o))
            .cloned()
            .collect();
        self.ilm.retain(|o, _| keep.contains(o));
        self.bgp_mpls = self
            .bgp_mpls
            .take()
            .filter(|m| keep.contains(&IgpOwner::bgp(m.owner.clone())));
        for owner in &gone {
            if let Some(old) = self.igp.remove(owner) {
                for prefix in old.into_keys() {
                    self.refresh_igp(&prefix, owner.source());
                }
            }
        }
        if !gone.is_empty() {
            let _ = self.reresolve();
        }
        gone
    }

    /// Rebuilds the `Evpn` candidates from `evpn.received` and `evpn.local`
    /// (none without a local L3 VNI), and the remote VTEPs they need.
    pub fn refresh_evpn(&mut self) {
        let entries = self.evpn.rebuild();
        self.replace_source(RouteSource::Evpn, entries);
    }

    /// Incremental `EvpnUpdate::Add`/`Remove` (#763): recomputes only the
    /// touched prefix. Returns its `Evpn` winner change and whether the remote
    /// VTEP set (or a VTEP's Router's MAC) changed; `None` if nothing changed.
    pub fn apply_evpn_diff(
        &mut self,
        key: &nos_proto::EvpnKey,
        route: Option<nos_proto::EvpnRoute>,
    ) -> Option<(IpNet, BestPathChange, bool)> {
        let (prefix, vteps, remotes_changed) = self.evpn.apply(key, route)?;
        let change = if vteps.is_empty() {
            self.remove_and_diff(&prefix, RouteSource::Evpn)
        } else {
            self.upsert_and_diff(crate::evpn::entry_for(prefix, &vteps))
        };
        Some((prefix, change, remotes_changed))
    }

    /// The kernel view of a winner (#2071): a `Bgp` entry's hops resolved
    /// (`resolve_hop`): steered onto an SR policy (#2059) or through their
    /// covering routes, duplicates merged (the weights summed), with `via`
    /// set when any hop was not on-link; `None` when no hop resolves. A
    /// backup is resolved the same way (dropped when it does not); a steered
    /// route has the policy's (`steered_backup`). Hops that are only on a
    /// `drop-upon-invalid` policy make a discard route. Every other source is
    /// unchanged.
    pub fn kernel_entry(&self, e: &RibEntry) -> Option<RibEntry> {
        self.to_kernel(e.clone())
    }

    /// `kernel_entry` by value: a non-BGP entry passes without a copy.
    fn to_kernel(&self, e: RibEntry) -> Option<RibEntry> {
        if e.source != RouteSource::Bgp || e.is_discard() {
            return Some(e);
        }
        let mut out = e.clone();
        let mut groups: Vec<(u32, Vec<(u32, NextHop)>)> = Vec::new();
        // A coloured hop keeps its key while it is on-link, so steering it
        // is a replace of its group.
        let coloured = self.sr_in_use() && !e.colors.is_empty();
        let mut resolved = coloured;
        let mut steered: Vec<(&NextHop, Steering)> = Vec::new();
        let mut dropped = false;
        for h in &e.next_hops {
            let Some(r) = self.resolve_hop(h, &e) else {
                continue;
            };
            if let Some(c) = r.cover {
                resolved = true;
                // A pinned static cover keeps its pin (#1616).
                for d in &r.hops {
                    if let Some(i) = c.interfaces.get(&d.gateway) {
                        out.interfaces.insert(d.gateway, i.clone());
                    }
                }
            }
            if let Some(s) = r.steering {
                dropped |= matches!(s, Steering::Drop { .. });
                steered.push((h, s));
            }
            if !r.hops.is_empty() {
                let hops = r.hops.into_iter().map(|h| (h.weight.unwrap_or(1), h));
                groups.push((h.weight.unwrap_or(1), hops.collect()));
            }
        }
        let hops = if steered.is_empty() {
            merge_hops(groups)
        } else {
            unique_hops(groups)
        };
        if hops.is_empty() {
            // The startup hold keeps the route of the process before.
            if !dropped || self.sr_hold {
                return None;
            }
            out.next_hops = Vec::new();
            out.backup = None;
            out.backup_interface_id = None;
            return Some(out);
        }
        out.next_hops = hops;
        let backup = match steered.first() {
            Some((h, s)) => self.steered_backup(h, &e, s, &out.next_hops),
            None => e.backup.and_then(|b| {
                self.resolve_hop(&plain_hop(b, e.backup_interface_id), &e)
                    .and_then(|r| r.hops.into_iter().next())
            }),
        };
        out.backup = backup.as_ref().map(|d| d.gateway);
        out.backup_interface_id = backup.as_ref().and_then(|d| d.interface_id);
        if let Some(d) = backup {
            out.backup_labels = d.labels;
        }
        if resolved {
            let mut via: Vec<Via> = e
                .next_hops
                .iter()
                .map(|h| {
                    let colors = if coloured {
                        e.colors_of(h.gateway)
                    } else {
                        &[]
                    };
                    (h.gateway, colors.to_vec())
                })
                .collect();
            via.sort_unstable();
            via.dedup();
            out.via = via;
        }
        Some(out)
    }

    /// The one place a BGP hop is resolved (#2071). First the SR policy its
    /// colours name (#2059), if the hop's service fits on it. Then an on-link
    /// hop (an interface of its own or pinned, a link-local gateway, or a
    /// `Connected` cover) is itself, with no cover; otherwise one hop per hop
    /// of its cover (`cover_hops`). `None`: no route covers the gateway.
    fn resolve_hop(&self, hop: &NextHop, e: &RibEntry) -> Option<Resolved<'_>> {
        if let Some(s) = self.steering(hop.gateway, e.colors_of(hop.gateway)) {
            let service = Service {
                labels: &hop.labels,
                sid: None,
                ipv6: e.prefix.addr().is_ipv6(),
            };
            let hops = match &s {
                Steering::Drop { .. } => Some(Vec::new()),
                Steering::Policy { members, .. } => {
                    members.iter().map(|m| m.hop(&service)).collect()
                }
            };
            if let Some(hops) = hops {
                return Some(Resolved {
                    hops,
                    cover: None,
                    steering: Some(s),
                });
            }
        }
        let on_link = Resolved {
            hops: vec![hop.clone()],
            cover: None,
            steering: None,
        };
        if hop.interface_id.is_some()
            || e.interfaces.contains_key(&hop.gateway)
            || on_link_gateway(hop.gateway)
        {
            return Some(on_link);
        }
        let (_, c) = self.cover(hop.gateway)?;
        if c.source == RouteSource::Connected {
            return Some(on_link);
        }
        Some(Resolved {
            hops: cover_hops(c, &hop.labels, hop.weight),
            cover: Some(c),
            steering: None,
        })
    }

    /// The backup of a hop steered by `s` (RFC 9256 section 9.3): the next
    /// valid candidate path, else the IGP path (never with
    /// `drop-upon-invalid`), over another link than `primary` when there is
    /// one.
    fn steered_backup(
        &self,
        hop: &NextHop,
        e: &RibEntry,
        s: &Steering,
        primary: &[NextHop],
    ) -> Option<NextHop> {
        let Steering::Policy { next, drop, .. } = s else {
            return None;
        };
        let service = Service {
            labels: &hop.labels,
            sid: None,
            ipv6: e.prefix.addr().is_ipv6(),
        };
        let mut hops: Vec<NextHop> = next.iter().filter_map(|m| m.hop(&service)).collect();
        if !drop && let Some((_, c)) = self.cover(hop.gateway) {
            if c.source == RouteSource::Connected {
                hops.push(hop.clone());
            } else {
                hops.extend(cover_hops(c, &hop.labels, None));
            }
        }
        pick_backup(&hops, primary)
    }

    /// The transport of a VPN next hop (`RibRequest::ResolveNextHop`): the
    /// SR policy its colours name, or the hops of the route covering it, with
    /// the labels of each and, for an `SRv6` service, every segment, the
    /// service SID included.
    pub fn resolve(&self, q: &NextHopQuery) -> Option<ResolvedNextHop> {
        let c = self.next_hop_cover(q.address, q.vpn.then_some(q.srv6_sid.is_some()))?;
        let igp = || {
            let mut hops = if c.source == RouteSource::Connected {
                vec![plain_hop(q.address, None)]
            } else {
                cover_hops(&c, &[], None)
            };
            if let Some(sid) = q.srv6_sid {
                // The kernel routes the outer packet by the SID itself.
                for h in &mut hops {
                    h.labels = nos_proto::srv6_labels(&[sid]);
                }
            }
            hops
        };
        let mut endpoints = vec![q.address];
        // A policy may also name the locator of the service SID.
        endpoints.extend(
            q.srv6_sid
                .and_then(|s| self.cover(s.into()))
                .map(|(n, _)| n.addr()),
        );
        endpoints.extend(q.next_hop);
        let service = Service {
            labels: &[],
            sid: q.srv6_sid,
            ipv6: false,
        };
        // Without a service SID the caller puts its VPN label under the
        // answer: no SRv6 path, like a labelled hop in `Member::hop`.
        let fit = |m: &Member| {
            (q.srv6_sid.is_some() || matches!(m.stack, Stack::Mpls(_)))
                .then(|| m.hop(&service))
                .flatten()
        };
        let source = crate::server::to_source_kind(c.source);
        if let Some(s) = self.sr.steer(&endpoints, &q.colors) {
            let hops: Option<Vec<NextHop>> = match &s {
                Steering::Drop { .. } => Some(Vec::new()),
                Steering::Policy { members, .. } => members.iter().map(fit).collect(),
            };
            if hops.as_ref().is_some_and(Vec::is_empty) && self.sr_hold {
                return None;
            }
            if let Some(hops) = hops {
                let backup = match &s {
                    Steering::Drop { .. } => None,
                    Steering::Policy { next, drop, .. } => {
                        let mut b: Vec<NextHop> = next.iter().filter_map(fit).collect();
                        if !drop {
                            b.extend(igp());
                        }
                        pick_backup(&b, &hops)
                    }
                };
                return Some(ResolvedNextHop {
                    discard: hops.is_empty(),
                    hops,
                    backup,
                    sr_policy: Some(s.name().to_string()),
                    source,
                });
            }
        }
        Some(ResolvedNextHop {
            hops: igp(),
            backup: None,
            discard: false,
            sr_policy: None,
            source,
        })
    }

    /// IGP cost per prefix: its best non-BGP candidate's cost (`Connected`/
    /// `Static` 0, `Ospf` its SPF metric). `Bgp`/`Evpn`/`Vpn` candidates never
    /// count (a next hop never resolves through the overlay), nor
    /// a discard route: a next hop only reachable through an area range's
    /// blackhole is unresolvable (RFC 4271 §9.1.2), not selectable-then-dropped.
    pub fn igp_costs(&self) -> Vec<(IpNet, u32)> {
        self.entries
            .iter()
            .filter_map(|(prefix, candidates)| {
                let best = self.resolving_best(prefix, candidates)?;
                let cost = match best.source {
                    RouteSource::Ospf => self.ospf_metrics.get(prefix).copied().unwrap_or(0),
                    RouteSource::Isis => self.isis_metrics.get(prefix).copied().unwrap_or(0),
                    _ => 0,
                };
                Some((*prefix, cost))
            })
            .collect()
    }
}

/// A BGP hop that is on its link whatever the routes say.
fn pinned(h: &NextHop) -> bool {
    h.interface_id.is_some() || on_link_gateway(h.gateway)
}

/// A hop without label or weight.
fn plain_hop(gateway: IpAddr, interface_id: Option<u32>) -> NextHop {
    NextHop {
        gateway,
        interface_id,
        labels: Vec::new(),
        weight: None,
    }
}

/// One hop per hop of cover `c`: its gateway and interface, its labels then
/// `labels`, and `weight`.
fn cover_hops(c: &RibEntry, labels: &[u32], weight: Option<u32>) -> Vec<NextHop> {
    c.next_hops
        .iter()
        .map(|ch| NextHop {
            gateway: ch.gateway,
            interface_id: ch.interface_id,
            labels: if ch.srv6_sid().is_some() {
                ch.labels.clone()
            } else {
                ch.labels.iter().chain(labels).copied().collect()
            },
            weight,
        })
        .collect()
}

/// The first of `hops` over another link than every `primary` hop, else the
/// first that is not one of them.
fn pick_backup(hops: &[NextHop], primary: &[NextHop]) -> Option<NextHop> {
    let link = |h: &NextHop| (h.gateway, h.interface_id);
    let other = |h: &&NextHop| primary.iter().all(|p| link(p) != link(h));
    let new = |h: &&NextHop| {
        primary
            .iter()
            .all(|p| (link(p), &p.labels) != (link(h), &h.labels))
    };
    hops.iter()
        .find(other)
        .or_else(|| hops.iter().find(new))
        .map(|h| NextHop {
            weight: None,
            ..h.clone()
        })
}

/// The hops of `groups`, equal ones merged with their weights summed.
fn merge_hops(groups: Vec<(u32, Vec<(u32, NextHop)>)>) -> Vec<NextHop> {
    let mut hops: Vec<NextHop> = Vec::new();
    for (_, d) in groups.into_iter().flat_map(|(_, h)| h) {
        match hops.iter_mut().find(|x| {
            (x.gateway, x.interface_id, &x.labels) == (d.gateway, d.interface_id, &d.labels)
        }) {
            Some(x) => {
                x.weight = match (x.weight, d.weight) {
                    (None, None) => None,
                    (a, b) => Some(a.unwrap_or(1) + b.unwrap_or(1)),
                };
            }
            None => hops.push(d),
        }
    }
    hops
}

/// `merge_hops` for steered hops: a next hop's weight is shared between its
/// hops by the policy's weights (`share_weights`).
fn unique_hops(groups: Vec<(u32, Vec<(u32, NextHop)>)>) -> Vec<NextHop> {
    let groups = groups
        .into_iter()
        .map(|(w, hops)| {
            let plain = |h| NextHop { weight: None, ..h };
            (w, hops.into_iter().map(|(w, h)| (w, plain(h))).collect())
        })
        .collect();
    share_weights(groups)
        .into_iter()
        .map(|(w, h)| NextHop {
            weight: (w != 1).then_some(w),
            ..h
        })
        .collect()
}

/// A gateway that is on-link by its address alone: IPv6 link-local (an
/// unnumbered BGP peer, #1742), the same rule as `nos-bgpd`'s
/// `next_hop_feasible`.
fn on_link_gateway(gw: IpAddr) -> bool {
    matches!(gw, IpAddr::V6(a) if a.is_unicast_link_local())
}

const ALL_SOURCES: [RouteSource; 9] = [
    RouteSource::Static,
    RouteSource::Bgp,
    RouteSource::Ospf,
    RouteSource::Connected,
    RouteSource::Evpn,
    RouteSource::Vpn,
    RouteSource::Isis,
    RouteSource::Leak,
    RouteSource::Dhcp,
];

/// Builds a fresh `Rib` for `table_name` from a freshly fetched `Config`.
/// Returns `None` if no `RoutingTable` named `table_name` exists in `cfg` —
/// the caller (see `crate::reconcile::resync`) treats that as a
/// recoverable, possibly-transient condition, not fatal.
///
/// Only resolves `table.static_routing_instance` — `table.bgp_instance` is
/// intentionally not read here: `RouteSource::Bgp` entries never come from
/// config, only from the owning `nos-bgpd` instance's own IPC push (see
/// `crate::server::apply_bgp_route_update`).
///
/// A static route with a `bfd` reference is left out unless its gateway is in
/// `bfd_up` (`crate::bfd_client`): fail closed until `nos-bfdd` says `Up`.
#[allow(
    clippy::implicit_hasher,
    reason = "the one caller owns a default-hasher set"
)]
pub fn build_from_config(cfg: &Config, table_name: &str, bfd_up: &HashSet<IpAddr>) -> Option<Rib> {
    let table = cfg.routing_tables.iter().find(|t| t.name == table_name)?;
    let mut rib = Rib::new();
    rib.set_distances(Distances::from_config(&table.distance));

    if let Some(sri_name) = &table.static_routing_instance {
        if let Some(sri) = cfg
            .static_routing_instances
            .iter()
            .find(|i| &i.name == sri_name)
        {
            for route in &sri.routes {
                // One entry per prefix (the Rib holds one `Static` per
                // prefix): the primary gateway plus every extra one, each
                // BFD-gated on its own profile (fail closed until `Up`).
                let mut hops: Vec<IpAddr> = Vec::new();
                if !route.blackhole {
                    hops = std::iter::once((route.gateway, route.bfd.is_some()))
                        .chain(route.next_hops.iter().map(|h| (h.gateway, h.bfd.is_some())))
                        .filter(|(gw, bfd)| !bfd || bfd_up.contains(gw))
                        .map(|(gw, _)| gw)
                        .collect();
                    if hops.is_empty() {
                        continue; // every hop BFD-down: not a discard route
                    }
                }
                // Config order must not change the entry (equality, replace).
                hops.sort();
                // Each hop pins its own link; the primary takes the route's.
                let mut interfaces = BTreeMap::new();
                if !route.blackhole {
                    let extra = route
                        .next_hops
                        .iter()
                        .filter_map(|h| Some((h.gateway, h.interface.clone()?)));
                    let all = route
                        .interface
                        .clone()
                        .map(|i| (route.gateway, i))
                        .into_iter()
                        .chain(extra);
                    // A BFD-dropped hop's pin goes with it.
                    interfaces.extend(all.filter(|(gw, _)| hops.contains(gw)));
                }
                rib.insert(RibEntry {
                    prefix: route.subnet,
                    // A blackhole is a discard: no next hop (`is_discard`).
                    next_hops: hops.into_iter().map(|gw| (gw, None).into()).collect(),
                    source: RouteSource::Static,
                    backup: None,
                    backup_interface_id: None,
                    backup_tunnel: false,
                    backup_labels: Vec::new(),
                    via: Vec::new(),
                    colors: BTreeMap::new(),
                    distance: route.distance,
                    tag: route.tag,
                    interfaces,
                    class: None,
                });
            }
        } else {
            warn!(
                table = %table_name,
                static_routing_instance = %sri_name,
                "static_routing_instance referenced by routing table not found in config"
            );
        }
    }

    Some(rib)
}

/// The gateways of `table_name`'s static routes that name a `BfdProfile`,
/// with that profile (a reference to a missing profile is skipped: commit
/// validation rejects it). Two routes through one gateway share a session.
pub fn bfd_target(cfg: &Config, table_name: &str) -> crate::bfd_client::Target {
    let routes = cfg
        .routing_tables
        .iter()
        .find(|t| t.name == table_name)
        .and_then(|t| t.static_routing_instance.as_ref())
        .and_then(|n| cfg.static_routing_instances.iter().find(|i| &i.name == n))
        .map_or_default(|i| i.routes.as_slice());
    // Primary and extra hops alike; one session per gateway, so hops sharing
    // a gateway share a profile (the last one listed wins).
    routes
        .iter()
        .flat_map(|r| {
            std::iter::once((r.gateway, r.bfd.as_ref()))
                .chain(r.next_hops.iter().map(|h| (h.gateway, h.bfd.as_ref())))
        })
        .filter_map(|(gateway, bfd)| {
            let profile = cfg.bfd_profiles.iter().find(|p| Some(&p.name) == bfd)?;
            Some((
                gateway,
                crate::bfd_client::Want {
                    profile: profile.clone(),
                    multihop: !cfg.is_connected(table_name, gateway),
                },
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::BfdProfile;
    use nos_proto::{
        RouteSourceKind, RoutingTable, StaticNextHop, StaticRoute, StaticRoutingInstance,
    };

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cfg(tables: Vec<RoutingTable>, instances: Vec<StaticRoutingInstance>) -> Config {
        Config {
            routing_tables: tables,
            static_routing_instances: instances,
            ..Default::default()
        }
    }

    fn hop_entry(p: &str, gw: &str, source: RouteSource) -> RibEntry {
        RibEntry {
            prefix: p.parse().unwrap(),
            next_hops: vec![(gw.parse().unwrap(), None).into()],
            source,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn age_is_outside_equality_and_restarts_on_a_next_hop_change() {
        let mut rib = Rib::new();
        let p: IpNet = "10.1.0.0/16".parse().unwrap();
        let e = hop_entry("10.1.0.0/16", "10.0.0.1", RouteSource::Bgp);
        rib.upsert_and_diff(e.clone());
        tokio::time::advance(std::time::Duration::from_secs(90)).await;
        assert_eq!(rib.age_secs(&p, RouteSource::Bgp), 90);
        // Re-sent identical: no change, stamp kept.
        assert_eq!(rib.upsert_and_diff(e), BestPathChange::Unchanged);
        assert_eq!(rib.age_secs(&p, RouteSource::Bgp), 90);
        // New next hop: restamped.
        rib.upsert_and_diff(hop_entry("10.1.0.0/16", "10.0.0.2", RouteSource::Bgp));
        assert_eq!(rib.age_secs(&p, RouteSource::Bgp), 0);
        // A wholesale replace keeps an unchanged candidate's stamp too.
        tokio::time::advance(std::time::Duration::from_secs(5)).await;
        rib.replace_source(
            RouteSource::Bgp,
            [hop_entry("10.1.0.0/16", "10.0.0.2", RouteSource::Bgp)],
        );
        assert_eq!(rib.age_secs(&p, RouteSource::Bgp), 5);
        rib.remove(&p, RouteSource::Bgp);
        assert_eq!(rib.age_secs(&p, RouteSource::Bgp), 0);
        assert!(rib.first_seen.is_empty());
    }

    #[test]
    fn a_metric_only_change_is_unchanged_but_visible() {
        let mut rib = Rib::new();
        let p: IpNet = "10.1.0.0/16".parse().unwrap();
        let e = hop_entry("10.1.0.0/16", "10.0.0.1", RouteSource::Bgp);
        rib.set_bgp_metric(p, Some(10));
        rib.upsert_and_diff(e.clone());
        rib.set_bgp_metric(p, Some(20));
        assert_eq!(rib.upsert_and_diff(e), BestPathChange::Unchanged);
        assert_eq!(rib.metric(&p, RouteSource::Bgp), Some(20));
        assert_eq!(rib.metric(&p, RouteSource::Static), None);
        let o = hop_entry("10.2.0.0/16", "10.0.0.1", RouteSource::Ospf);
        let owner = IgpOwner::new(false, "a");
        rib.upsert_igp_and_diff(&owner, o.clone(), 5);
        assert_eq!(
            rib.upsert_igp_and_diff(&owner, o, 9),
            BestPathChange::Unchanged
        );
        assert_eq!(
            rib.metric(&"10.2.0.0/16".parse().unwrap(), RouteSource::Ospf),
            Some(9)
        );
    }

    #[test]
    fn iface_for_gateway_takes_the_longest_named_prefix() {
        let mut rib = Rib::new();
        rib.connected_iface
            .insert("10.0.0.0/8".parse().unwrap(), "eth0".into());
        rib.connected_iface
            .insert("10.1.0.0/16".parse().unwrap(), "eth1.5".into());
        assert_eq!(
            rib.iface_for_gateway("10.1.2.3".parse().unwrap()),
            Some("eth1.5")
        );
        assert_eq!(
            rib.iface_for_gateway("10.9.2.3".parse().unwrap()),
            Some("eth0")
        );
        assert_eq!(rib.iface_for_gateway("192.0.2.1".parse().unwrap()), None);
    }

    #[test]
    fn igp_costs_use_best_non_bgp_candidate() {
        let mut rib = Rib::new();
        let entry = |p: &str, source| RibEntry {
            prefix: p.parse().unwrap(),
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        };
        rib.insert(entry("10.1.0.0/16", RouteSource::Ospf));
        rib.insert(entry("10.2.0.0/16", RouteSource::Static));
        rib.insert(entry("10.3.0.0/16", RouteSource::Bgp));
        rib.insert(entry("10.5.0.0/16", RouteSource::Evpn));
        // An area range's discard route is no IGP cost.
        rib.insert(RibEntry {
            next_hops: Vec::new(),
            ..entry("10.4.0.0/16", RouteSource::Ospf)
        });
        rib.set_ospf_metric("10.1.0.0/16".parse().unwrap(), Some(25));
        let mut costs = rib.igp_costs();
        costs.sort();
        assert_eq!(
            costs,
            vec![
                ("10.1.0.0/16".parse().unwrap(), 25),
                ("10.2.0.0/16".parse().unwrap(), 0)
            ]
        );
    }

    #[test]
    fn evpn_ranks_last_and_refresh_follows_the_local_l3vni() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.2.0.0/24".parse().unwrap();
        let rt = 0x0002_fde8_0000_1388;
        let key = nos_proto::EvpnKey::IpPrefix { rd: [0; 8], prefix };
        rib.evpn.received.insert(
            key.clone(),
            nos_proto::EvpnRoute {
                key,
                vni: 5000,
                next_hop: "10.50.0.3".parse().unwrap(),
                ext_communities: vec![rt, nos_proto::evpn_id::router_mac_ext([2; 6])],
                esi: [0; 10],
                l3_vni: None,
                mcast: None,
                flood_vtep: None,
            },
        );
        // No local L3 VNI: nothing is installed.
        rib.refresh_evpn();
        assert!(rib.best_route(&prefix).is_none());
        rib.evpn.local = Some(crate::evpn::L3Vni {
            vni: 5000,
            rd: [0; 8],
            import: vec![rt],
            export: vec![rt],
            bgp_instance: "r1".into(),
            vtep: "10.50.0.2".parse().unwrap(),
            underlay: "eth0".into(),
            max_paths: 1,
        });
        rib.refresh_evpn();
        assert_eq!(rib.best_route(&prefix).unwrap().source, RouteSource::Evpn);
        assert_eq!(rib.evpn.remotes.len(), 1);
        // An OSPF route for the same prefix wins over the overlay's.
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Ospf,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        assert_eq!(rib.best_route(&prefix).unwrap().source, RouteSource::Ospf);
        rib.evpn.local = None;
        rib.refresh_evpn();
        assert_eq!(rib.all_routes()[0].1.len(), 1);
    }

    #[test]
    fn best_route_none_for_unknown_prefix() {
        let rib = Rib::new();
        assert!(rib.best_route(&"10.0.0.0/24".parse().unwrap()).is_none());
    }

    #[test]
    fn single_static_entry_is_its_own_best() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        assert_eq!(
            rib.best_route(&prefix).unwrap().next_hops[0].gateway,
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    /// Proves the tie-break logic actually discriminates by source, using a
    /// synthetic `RouteSource::Bgp` entry even though no real code
    /// constructs one today.
    #[test]
    fn static_beats_bgp_for_same_prefix() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        assert_eq!(rib.best_route(&prefix).unwrap().source, RouteSource::Static);
    }

    fn floating(prefix: &str, distance: u8) -> RibEntry {
        RibEntry {
            distance: Some(distance),
            ..entry(prefix, "10.0.0.1", RouteSource::Static)
        }
    }

    #[test]
    fn a_floating_static_loses_then_takes_over() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.9.0.0/24".parse().unwrap();
        rib.insert(floating("10.9.0.0/24", 250));
        let bgp = entry("10.9.0.0/24", "10.0.0.9", RouteSource::Bgp);
        assert!(matches!(
            rib.upsert_and_diff(bgp),
            BestPathChange::Installed(e) if e.source == RouteSource::Bgp
        ));
        assert!(matches!(
            rib.remove_and_diff(&prefix, RouteSource::Bgp),
            BestPathChange::Installed(e) if e.source == RouteSource::Static
        ));
    }

    #[test]
    fn a_lower_distance_static_beats_bgp_and_a_tie_goes_to_static() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.9.0.0/24".parse().unwrap();
        rib.insert(entry("10.9.0.0/24", "10.0.0.9", RouteSource::Ospf));
        rib.insert(floating("10.9.0.0/24", 100));
        assert_eq!(rib.best_route(&prefix).unwrap().source, RouteSource::Static);
        rib.insert(entry("10.9.0.0/24", "10.0.0.9", RouteSource::Bgp));
        // Static 100 vs eBGP 20: BGP wins; static 20 ties and wins.
        assert_eq!(rib.best_route(&prefix).unwrap().source, RouteSource::Bgp);
        rib.insert(floating("10.9.0.0/24", 20));
        assert_eq!(rib.best_route(&prefix).unwrap().source, RouteSource::Static);
    }

    #[test]
    fn build_from_config_copies_static_variants() {
        let tables = vec![RoutingTable {
            static_routing_instance: Some("sri1".into()),
            name: "rt1".into(),
            ..Default::default()
        }];
        let instances = vec![StaticRoutingInstance {
            name: "sri1".into(),
            routes: vec![
                StaticRoute {
                    subnet: "10.1.0.0/24".parse().unwrap(),
                    gateway: "10.0.0.1".parse().unwrap(),
                    distance: Some(200),
                    tag: Some(7),
                    interface: Some("eth1".into()),
                    ..Default::default()
                },
                StaticRoute {
                    subnet: "10.2.0.0/24".parse().unwrap(),
                    blackhole: true,
                    ..Default::default()
                },
            ],
        }];
        let rib = build_from_config(&cfg(tables, instances), "rt1", &HashSet::new()).unwrap();
        let a = rib.best_route(&"10.1.0.0/24".parse().unwrap()).unwrap();
        assert_eq!((a.distance, a.tag), (Some(200), Some(7)));
        assert_eq!(
            a.interfaces
                .get(&"10.0.0.1".parse().unwrap())
                .map(String::as_str),
            Some("eth1")
        );
        assert_eq!(rib.preference(a), 200);
        let b = rib.best_route(&"10.2.0.0/24".parse().unwrap()).unwrap();
        assert!(b.is_discard());
    }

    #[test]
    fn static_next_hops_merge_into_one_sorted_entry_with_per_hop_bfd() {
        let hop = |g: &str, bfd: Option<&str>| nos_proto::schema::static_route::StaticNextHop {
            gateway: g.parse().unwrap(),
            bfd: bfd.map(Into::into),
            ..Default::default()
        };
        let mk = |gw: &str, bfd: Option<&str>, extra: Vec<_>| {
            let mut c = cfg(
                vec![RoutingTable {
                    name: "rt1".into(),
                    static_routing_instance: Some("sri1".into()),
                    ..RoutingTable::default()
                }],
                vec![StaticRoutingInstance {
                    name: "sri1".into(),
                    routes: vec![StaticRoute {
                        subnet: "10.1.0.0/24".parse().unwrap(),
                        gateway: gw.parse().unwrap(),
                        bfd: bfd.map(Into::into),
                        distance: Some(5),
                        next_hops: extra,
                        ..Default::default()
                    }],
                }],
            );
            c.bfd_profiles = vec![BfdProfile {
                name: "fast".into(),
                ..BfdProfile::default()
            }];
            c
        };
        let p = "10.1.0.0/24".parse().unwrap();
        let gws = |c: &Config, up: &[&str]| {
            let up = up.iter().map(|g| g.parse().unwrap()).collect();
            build_from_config(c, "rt1", &up)
                .unwrap()
                .best_route(&p)
                .map(|e| {
                    (
                        e.next_hops
                            .iter()
                            .map(|h| h.gateway.to_string())
                            .collect::<Vec<_>>(),
                        e.distance,
                    )
                })
        };
        let fwd = mk("10.0.0.2", None, vec![hop("10.0.0.1", None)]);
        let rev = mk("10.0.0.1", None, vec![hop("10.0.0.2", None)]);
        // One entry, sorted: config order is irrelevant; distance carried.
        let want = Some((
            vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
            Some(5),
        ));
        assert_eq!(gws(&fwd, &[]), want);
        assert_eq!(gws(&rev, &[]), want);
        // Extra hop BFD-gated: dropped until up; primary BFD-gated likewise.
        let gated = mk("10.0.0.1", None, vec![hop("10.0.0.2", Some("fast"))]);
        assert_eq!(gws(&gated, &[]).unwrap().0, ["10.0.0.1"]);
        assert_eq!(gws(&gated, &["10.0.0.2"]).unwrap().0.len(), 2);
        let both = mk(
            "10.0.0.1",
            Some("fast"),
            vec![hop("10.0.0.2", Some("fast"))],
        );
        assert_eq!(
            gws(&both, &[]),
            None,
            "all hops down: no entry, not a discard"
        );
        assert_eq!(gws(&both, &["10.0.0.2"]).unwrap().0, ["10.0.0.2"]);
        // bfd_target lists the extra hop too.
        assert!(bfd_target(&gated, "rt1").contains_key(&"10.0.0.2".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn each_static_hop_keeps_its_own_interface() {
        let route = |hops: Vec<StaticNextHop>| StaticRoute {
            subnet: "2001:db8:1::/48".parse().unwrap(),
            gateway: "fe80::1".parse().unwrap(),
            interface: Some("eth0".into()),
            next_hops: hops,
            ..Default::default()
        };
        let hop = |gw: &str, i: &str| StaticNextHop {
            gateway: gw.parse().unwrap(),
            interface: Some(i.into()),
            ..Default::default()
        };
        let build = |r: StaticRoute| {
            let instances = vec![StaticRoutingInstance {
                name: "sri1".into(),
                routes: vec![r],
            }];
            let tables = vec![RoutingTable {
                static_routing_instance: Some("sri1".into()),
                name: "rt1".into(),
                ..Default::default()
            }];
            build_from_config(&cfg(tables, instances), "rt1", &HashSet::new())
                .unwrap()
                .best_route(&"2001:db8:1::/48".parse().unwrap())
                .unwrap()
                .clone()
        };
        let a = build(route(vec![hop("fe80::2", "eth1"), hop("fe80::3", "eth2")]));
        assert_eq!(a.interfaces.len(), 3);
        assert_eq!(a.interfaces[&"fe80::2".parse::<IpAddr>().unwrap()], "eth1");
        // Config order of the extra hops does not change the entry.
        let b = build(route(vec![hop("fe80::3", "eth2"), hop("fe80::2", "eth1")]));
        assert_eq!(a, b);
    }

    #[test]
    fn variant_fields_are_part_of_equality() {
        let base = entry("10.0.0.0/24", "10.0.0.1", RouteSource::Static);
        assert_ne!(base, floating("10.0.0.0/24", 5));
        assert_ne!(
            base,
            RibEntry {
                tag: Some(1),
                ..base.clone()
            }
        );
        assert_ne!(
            base,
            RibEntry {
                interfaces: [("10.0.0.1".parse().unwrap(), "e".to_string())].into(),
                ..base.clone()
            }
        );
    }

    fn entry(prefix: &str, gateway: &str, source: RouteSource) -> RibEntry {
        RibEntry {
            prefix: prefix.parse().unwrap(),
            next_hops: vec![(gateway.parse().unwrap(), None).into()],
            source,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        }
    }

    fn leaked(prefix: &str, distance: u8) -> RibEntry {
        RibEntry {
            distance: Some(distance),
            class: Some(RouteClass::Leak),
            ..entry(prefix, "0.0.0.0", RouteSource::Leak)
        }
    }

    /// #1762: a leaked route ranks by its import's distance (200 by default,
    /// so behind static and OSPF), two source tables are two owners (the
    /// lower distance, then the table name, wins), the winner's source table
    /// shows, and a leak winner is never offered for leaking again.
    #[test]
    fn leaked_routes_rank_by_distance_per_source_table_and_are_not_re_leaked() {
        let p: IpNet = "10.9.0.0/24".parse().unwrap();
        let mut rib = Rib::new();
        let g0 = rib.generation();
        let (a, b) = (IgpOwner::leak("a"), IgpOwner::leak("b"));
        rib.replace_igp(&b, [(leaked("10.9.0.0/24", 200), 0)]);
        assert_ne!(rib.generation(), g0);
        assert_eq!(rib.leaked_from[&p], "b");
        rib.replace_igp(&a, [(leaked("10.9.0.0/24", 150), 0)]);
        assert_eq!(rib.best_route(&p).unwrap().distance, Some(150));
        assert_eq!(rib.leaked_from[&p], "a");
        // Only the leak: nothing to offer onwards.
        assert_eq!(rib.best_for_leak(), Vec::new());
        // A static beats the default leak distance and is offered.
        rib.upsert(entry("10.9.0.0/24", "192.0.2.1", RouteSource::Static));
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Static);
        assert_eq!(rib.best_for_leak()[0].prefix, p);
        // A leak at distance 1 beats it (ties go to the static, #1523).
        rib.replace_igp(&a, [(leaked("10.9.0.0/24", 1), 0)]);
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Static);
        rib.remove(&p, RouteSource::Static);
        // The owner leaves with its import: the other one takes over.
        let gone = rib.retain_igp_owners(&HashSet::from([b.clone()]));
        assert_eq!(gone, vec![a]);
        assert_eq!(rib.leaked_from[&p], "b");
        rib.retain_igp_owners(&HashSet::new());
        assert!(!rib.leaked_from.contains_key(&p) && rib.best_route(&p).is_none());
        // A leaked route never resolves a next hop.
        rib.replace_igp(&b, [(leaked("10.9.0.0/24", 200), 0)]);
        assert!(rib.resolve(&ip("10.9.0.1").into()).is_none());
        // A discard winner is not offered either.
        rib.upsert(RibEntry {
            next_hops: Vec::new(),
            ..entry("10.8.0.0/24", "192.0.2.1", RouteSource::Static)
        });
        assert_eq!(rib.best_for_leak(), Vec::new());
    }

    fn vpn(prefix: &str, gateway: &str, label: u32) -> RibEntry {
        RibEntry {
            next_hops: vec![NextHop {
                weight: None,
                gateway: gateway.parse().unwrap(),
                interface_id: None,
                labels: vec![label],
            }],
            ..entry(prefix, gateway, RouteSource::Vpn)
        }
    }

    #[test]
    fn a_vpn_candidate_loses_to_every_ce_source_and_shows_its_labels() {
        let mut rib = Rib::new();
        rib.insert(vpn("10.1.0.0/24", "192.0.2.9", 100));
        for source in [RouteSource::Static, RouteSource::Bgp, RouteSource::Ospf] {
            let mut r = rib.clone();
            r.insert(entry("10.1.0.0/24", "10.0.0.1", source));
            assert_eq!(
                r.best_route(&"10.1.0.0/24".parse().unwrap())
                    .unwrap()
                    .source,
                source
            );
        }
        let all = rib.all_routes();
        assert_eq!(all[0].1[0].next_hops[0].labels, vec![100]);
    }

    /// The CE-facing instance's `Full` must not wipe the VPN routes, nor the
    /// reverse.
    #[test]
    fn replace_source_vpn_and_bgp_leave_each_other_alone() {
        let mut rib = Rib::new();
        rib.insert(entry("10.2.0.0/24", "10.0.0.1", RouteSource::Bgp));
        rib.replace_source(RouteSource::Vpn, [vpn("10.1.0.0/24", "192.0.2.9", 100)]);
        rib.replace_source(
            RouteSource::Bgp,
            [entry("10.3.0.0/24", "10.0.0.1", RouteSource::Bgp)],
        );
        assert_eq!(rib.count_source(RouteSource::Vpn), 1);
        rib.replace_source(RouteSource::Vpn, []);
        assert_eq!(rib.count_source(RouteSource::Bgp), 1);
        assert_eq!(rib.count_source(RouteSource::Vpn), 0);
    }

    #[test]
    fn a_vpn_winner_is_installed_and_a_label_change_is_a_new_winner() {
        let mut rib = Rib::new();
        rib.insert(vpn("10.1.0.0/24", "192.0.2.9", 100));
        let p: IpNet = "10.1.0.0/24".parse().unwrap();
        assert_eq!(
            rib.best_routes_for_kernel()[&p].next_hops[0].labels,
            vec![100]
        );
        // A Bgp winner falling back to the Vpn one re-installs the Vpn route.
        assert!(matches!(
            rib.upsert_and_diff(entry("10.1.0.0/24", "10.0.0.1", RouteSource::Bgp)),
            BestPathChange::Installed(_)
        ));
        assert!(matches!(
            rib.remove_and_diff(&p, RouteSource::Bgp),
            BestPathChange::Installed(e) if e.source == RouteSource::Vpn
        ));
        assert!(matches!(
            rib.upsert_and_diff(vpn("10.1.0.0/24", "192.0.2.9", 200)),
            BestPathChange::Installed(e) if e.next_hops[0].labels == [200]
        ));
        assert_eq!(
            rib.remove_and_diff(&p, RouteSource::Vpn),
            BestPathChange::Removed
        );
    }

    #[test]
    fn resolve_uses_only_underlay_sources() {
        let mut rib = Rib::new();
        rib.insert(entry("10.0.0.0/24", "10.0.0.2", RouteSource::Connected));
        rib.insert(entry("192.0.2.0/24", "10.0.0.7", RouteSource::Ospf));
        rib.insert(RibEntry {
            next_hops: vec![("10.0.0.8".parse().unwrap(), Some(4)).into()],
            ..entry("198.51.100.0/24", "10.0.0.8", RouteSource::Static)
        });
        // More specific, but overlay or discard: never resolves.
        for (p, s) in [
            ("192.0.2.9/32", RouteSource::Bgp),
            ("192.0.2.8/30", RouteSource::Evpn),
            ("192.0.2.0/25", RouteSource::Vpn),
        ] {
            rib.insert(entry(p, "10.9.9.9", s));
        }
        rib.insert(RibEntry {
            next_hops: vec![],
            ..entry("198.51.100.0/25", "10.0.0.1", RouteSource::Ospf)
        });
        let r = |a: &str| rib.resolve(&ip(a).into());
        let hop = |gw: &str, ifi, source| {
            Some(nos_proto::ResolvedNextHop {
                hops: vec![super::plain_hop(ip(gw), ifi)],
                backup: None,
                discard: false,
                sr_policy: None,
                source,
            })
        };
        assert_eq!(
            r("10.0.0.5"),
            hop("10.0.0.5", None, RouteSourceKind::Connected)
        );
        assert_eq!(r("192.0.2.9"), hop("10.0.0.7", None, RouteSourceKind::Ospf));
        assert_eq!(
            r("198.51.100.1"),
            hop("10.0.0.8", Some(4), RouteSourceKind::Static)
        );
        assert_eq!(r("203.0.113.1"), None);
    }

    /// #2071: swap entries alone are state of a previous `nos-bgpd` too; an
    /// IGP's are not.
    #[test]
    fn bgp_state_counts_routes_and_bgp_owned_ilm_entries() {
        let ilm = |label| nos_proto::IlmRoute {
            label,
            hops: vec![],
            sid: None,
        };
        let mut rib = Rib::new();
        rib.set_ilm(IgpOwner::new(false, "o1"), vec![ilm(16001)]);
        assert_eq!(rib.bgp_state_count(), 0);
        rib.set_ilm(IgpOwner::bgp("r1"), vec![ilm(100_000), ilm(100_001)]);
        assert_eq!(rib.bgp_state_count(), 2);
        rib.insert(entry("10.0.0.0/24", "10.0.0.1", RouteSource::Bgp));
        assert_eq!(rib.bgp_state_count(), 3);
    }

    #[test]
    fn count_source_counts_only_that_source() {
        let mut rib = Rib::new();
        rib.insert(entry("10.0.0.0/24", "10.0.0.1", RouteSource::Bgp));
        rib.insert(entry("10.0.0.0/24", "10.0.0.2", RouteSource::Static));
        rib.insert(entry("10.0.1.0/24", "10.0.0.1", RouteSource::Bgp));
        assert_eq!(rib.count_source(RouteSource::Bgp), 2);
        assert_eq!(rib.count_source(RouteSource::Ospf), 0);
    }

    #[test]
    fn connected_beats_static_for_same_prefix() {
        let mut rib = Rib::new();
        rib.insert(entry("10.0.0.0/24", "10.0.0.1", RouteSource::Static));
        rib.insert(entry("10.0.0.0/24", "10.0.0.2", RouteSource::Connected));
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        assert_eq!(
            rib.best_route(&prefix).unwrap().source,
            RouteSource::Connected
        );
        // and counts as an IGP destination at cost 0
        assert_eq!(rib.igp_costs(), vec![(prefix, 0)]);
    }

    #[test]
    fn best_routes_for_kernel_leaves_a_connected_prefix_to_the_kernel() {
        // #139: a static or OSPF route for a connected prefix would only
        // collide with the kernel's own on-link route.
        for other in [RouteSource::Static, RouteSource::Ospf] {
            let mut rib = Rib::new();
            rib.insert(entry("10.0.0.0/24", "10.0.0.2", RouteSource::Connected));
            rib.insert(entry("10.0.0.0/24", "10.0.0.1", other));
            let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
            assert!(rib.best_routes_for_kernel().is_empty());
            assert_eq!(rib.best_routes()[&prefix].source, RouteSource::Connected);
        }
    }

    #[test]
    fn best_routes_for_kernel_omits_a_prefix_whose_connected_link_is_down() {
        let mut rib = Rib::new();
        let p: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(entry("10.0.0.0/24", "10.0.0.9", RouteSource::Static));
        assert!(rib.best_routes_for_kernel().contains_key(&p));
        rib.connected_down.insert(p);
        assert!(rib.best_routes_for_kernel().is_empty());
    }

    /// #1891: a delta follows the same rule as a full apply.
    #[test]
    fn kernel_deltas_hold_a_down_prefix_and_drop_a_connected_winner() {
        let rib = {
            let mut r = Rib::new();
            r.connected_down.insert("10.0.0.0/24".parse().unwrap());
            // The BGP next hop is on-link (#2071).
            r.insert(entry("10.0.9.0/24", "10.0.9.2", RouteSource::Connected));
            r
        };
        let p = |s: &str| s.parse::<IpNet>().unwrap();
        let mut deltas = HashMap::from([
            (
                p("10.0.0.0/24"),
                Some(entry("10.0.0.0/24", "10.0.9.1", RouteSource::Bgp)),
            ),
            (
                p("10.0.1.0/24"),
                Some(entry("10.0.1.0/24", "10.0.9.1", RouteSource::Bgp)),
            ),
            (
                p("10.0.2.0/24"),
                Some(entry("10.0.2.0/24", "10.0.2.1", RouteSource::Connected)),
            ),
            (p("10.0.3.0/24"), None),
        ]);
        let held = rib.filter_kernel_deltas(&mut deltas);
        assert_eq!(held, [p("10.0.0.0/24")]);
        assert_eq!(
            deltas[&p("10.0.0.0/24")],
            None,
            "held: removed, never installed"
        );
        assert!(deltas[&p("10.0.1.0/24")].is_some(), "others unchanged");
        assert_eq!(
            deltas[&p("10.0.2.0/24")],
            None,
            "a connected winner is the kernel's"
        );
        assert_eq!(deltas[&p("10.0.3.0/24")], None, "a removal passes");
    }

    #[test]
    fn best_routes_for_kernel_omits_connected_only_prefix_entirely() {
        let mut rib = Rib::new();
        rib.insert(entry("10.0.0.0/24", "10.0.0.2", RouteSource::Connected));
        rib.insert(entry("10.0.1.0/24", "10.0.0.1", RouteSource::Static));
        let kernel = rib.best_routes_for_kernel();
        assert_eq!(kernel.len(), 1);
        assert!(kernel.contains_key(&"10.0.1.0/24".parse::<IpNet>().unwrap()));
        assert_eq!(rib.best_routes().len(), 2);
    }

    #[test]
    fn best_routes_has_one_entry_per_prefix() {
        let mut rib = Rib::new();
        let p1: IpNet = "10.0.0.0/24".parse().unwrap();
        let p2: IpNet = "10.0.1.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix: p1,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix: p2,
            next_hops: vec![("10.0.1.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        assert_eq!(rib.best_routes().len(), 2);
    }

    #[test]
    fn routes_page_concatenated_equals_all_routes() {
        let mut rib = Rib::new();
        for (i, p) in [
            "10.0.1.0/24",
            "10.0.0.0/8",
            "2001:db8::/32",
            "10.0.0.0/24",
            "192.168.0.0/16",
        ]
        .iter()
        .enumerate()
        {
            rib.insert(entry(p, "10.0.0.1", RouteSource::Static));
            if i % 2 == 0 {
                rib.insert(entry(p, "10.0.0.2", RouteSource::Bgp));
            }
        }
        let all = rib.all_routes();
        for limit in 1..=6 {
            let (mut got, mut after) = (Vec::new(), None);
            loop {
                let (page, more) = rib.routes_page(after, limit, &RouteFilter::default());
                assert!(page.len() <= limit);
                after = page.last().map(|(p, _)| *p);
                got.extend(page);
                if !more {
                    break;
                }
            }
            assert_eq!(got, all, "limit {limit}");
        }
        // Empty table, a cursor past the end, a cursor on a removed prefix.
        let nf = RouteFilter::default();
        assert_eq!(Rib::new().routes_page(None, 3, &nf), (vec![], false));
        let last = all.last().unwrap().0;
        assert_eq!(rib.routes_page(Some(last), 3, &nf), (vec![], false));
        let gone: IpNet = "10.0.0.128/25".parse().unwrap();
        let want = all.iter().map(|a| a.0).find(|p| *p > gone).unwrap();
        assert_eq!(rib.routes_page(Some(gone), 1, &nf).0[0].0, want);
    }

    #[test]
    fn routes_page_filters_and_summary_counts() {
        let mut rib = Rib::new();
        for p in ["10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "11.0.0.0/8"] {
            rib.insert(entry(p, "10.0.0.1", RouteSource::Static));
        }
        rib.insert(entry("10.1.0.0/16", "10.0.0.2", RouteSource::Bgp));
        rib.insert(entry("2001:db8::/32", "fe80::1", RouteSource::Bgp));
        let f = |source, prefix: Option<&str>, longer| RouteFilter {
            source,
            prefix: prefix.map(|p| p.parse().unwrap()),
            longer,
        };
        let names = |flt: &RouteFilter, limit| {
            let (p, more) = rib.routes_page(None, limit, flt);
            (
                p.iter().map(|(p, _)| p.to_string()).collect::<Vec<_>>(),
                more,
                p,
            )
        };
        // Source: only that source's prefixes and candidates.
        let (p, _, full) = names(&f(Some(RouteSourceKind::Bgp), None, false), 10);
        assert_eq!(p, ["10.1.0.0/16", "2001:db8::/32"]);
        assert!(full
            .iter()
            .all(|(_, c)| c.len() == 1 && c[0].source == RouteSource::Bgp));
        // Exact prefix, covered-by, longer without a match.
        assert_eq!(
            names(&f(None, Some("10.1.0.0/16"), false), 10).0,
            ["10.1.0.0/16"]
        );
        assert_eq!(
            names(&f(None, Some("10.0.0.0/8"), true), 10).0,
            ["10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24"]
        );
        // Filtered paging never repeats and ends with no `more`.
        let flt = f(None, Some("10.0.0.0/8"), true);
        let (mut got, mut after) = (vec![], None);
        loop {
            let (page, more) = rib.routes_page(after, 2, &flt);
            after = page.last().map(|(p, _)| *p);
            got.extend(page.into_iter().map(|(p, _)| p.to_string()));
            if !more {
                break;
            }
        }
        assert_eq!(got, ["10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24"]);
        let (v4, v6, sources) = rib.summary_counts();
        assert_eq!((v4, v6), (4, 1));
        assert_eq!(
            sources,
            [
                SourceCount {
                    source: RouteSourceKind::Static,
                    ipv4: 4,
                    ipv6: 0
                },
                SourceCount {
                    source: RouteSourceKind::Bgp,
                    ipv4: 1,
                    ipv6: 1
                },
            ]
        );
    }

    #[test]
    fn all_routes_sorts_prefixes_and_candidates() {
        let mut rib = Rib::new();
        let p1: IpNet = "10.0.1.0/24".parse().unwrap();
        let p2: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix: p1,
            next_hops: vec![("10.0.1.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix: p2,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix: p2,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });

        let all = rib.all_routes();
        assert_eq!(all.len(), 2);
        // p2 (10.0.0.0/24) sorts before p1 (10.0.1.0/24).
        assert_eq!(all[0].0, p2);
        assert_eq!(all[1].0, p1);
        // p2's candidates are ordered best (Static) to worst (Bgp).
        assert_eq!(all[0].1.len(), 2);
        assert_eq!(all[0].1[0].source, RouteSource::Static);
        assert_eq!(all[0].1[1].source, RouteSource::Bgp);
    }

    #[test]
    fn lookup_performs_longest_prefix_match() {
        let mut rib = Rib::new();
        let broad: IpNet = "10.0.0.0/16".parse().unwrap();
        let narrow: IpNet = "10.0.1.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix: broad,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix: narrow,
            next_hops: vec![("10.0.1.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });

        let (matched, candidates) = rib.lookup("10.0.1.5".parse().unwrap()).unwrap();
        assert_eq!(matched, narrow);
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].next_hops[0].gateway,
            "10.0.1.1".parse::<IpAddr>().unwrap()
        );

        let (matched, _) = rib.lookup("10.0.2.5".parse().unwrap()).unwrap();
        assert_eq!(matched, broad);

        assert!(rib.lookup("192.168.0.1".parse().unwrap()).is_none());
    }

    #[test]
    fn build_from_config_table_not_found_is_none() {
        assert!(build_from_config(&cfg(vec![], vec![]), "rt1", &HashSet::new()).is_none());
    }

    #[test]
    fn build_from_config_table_without_static_instance_is_empty() {
        let tables = vec![RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: None,
            ospf_instance: None,
            isis_instance: None,
            static_routing_instance: None,
            redistribute: Vec::new(),
        }];
        let rib = build_from_config(&cfg(tables, vec![]), "rt1", &HashSet::new()).unwrap();
        assert!(rib.is_empty());
    }

    #[test]
    fn replace_source_leaves_other_sources_untouched() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.replace_source(
            RouteSource::Static,
            vec![RibEntry {
                prefix,
                next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
                source: RouteSource::Static,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: BTreeMap::new(),
                class: None,
            }],
        );
        let candidates = rib
            .all_routes()
            .into_iter()
            .find(|(p, _)| *p == prefix)
            .unwrap()
            .1;
        assert_eq!(candidates.len(), 2);
        assert!(candidates.iter().any(|e| e.source == RouteSource::Bgp));
        assert!(candidates.iter().any(|e| e.source == RouteSource::Static));
    }

    #[test]
    fn replace_source_with_empty_clears_only_that_source_and_prunes() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.replace_source(RouteSource::Static, Vec::new());
        assert!(rib.is_empty());
    }

    #[test]
    fn upsert_replaces_prior_same_source_candidate_only() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.upsert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.upsert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.99".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        let candidates = rib
            .all_routes()
            .into_iter()
            .find(|(p, _)| *p == prefix)
            .unwrap()
            .1;
        assert_eq!(candidates.len(), 2);
        let bgp = candidates
            .iter()
            .find(|e| e.source == RouteSource::Bgp)
            .unwrap();
        assert_eq!(
            bgp.next_hops[0].gateway,
            "10.0.0.99".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn upsert_and_diff_reports_unchanged_for_an_identical_resend() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        let entry = RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        };
        assert_eq!(
            rib.upsert_and_diff(entry.clone()),
            BestPathChange::Installed(entry.clone())
        );
        assert_eq!(rib.upsert_and_diff(entry), BestPathChange::Unchanged);
    }

    #[test]
    fn upsert_and_diff_reports_unchanged_when_a_losing_candidate_churns() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        // Static already wins this prefix, so a new/changed Bgp candidate
        // never becomes the winner — no kernel-visible change.
        assert_eq!(
            rib.upsert_and_diff(RibEntry {
                prefix,
                next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
                source: RouteSource::Bgp,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: BTreeMap::new(),
                class: None,
            }),
            BestPathChange::Unchanged
        );
    }

    #[test]
    fn upsert_and_diff_reports_installed_when_a_better_candidate_arrives() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        let bgp_entry = RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        };
        assert_eq!(
            rib.upsert_and_diff(bgp_entry),
            BestPathChange::Installed(RibEntry {
                prefix,
                next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
                source: RouteSource::Bgp,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: BTreeMap::new(),
                class: None,
            })
        );
        let static_entry = RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        };
        assert_eq!(
            rib.upsert_and_diff(static_entry.clone()),
            BestPathChange::Installed(static_entry)
        );
    }

    #[test]
    fn remove_and_diff_reports_removed_when_the_last_candidate_goes() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        assert_eq!(
            rib.remove_and_diff(&prefix, RouteSource::Bgp),
            BestPathChange::Removed
        );
    }

    #[test]
    fn remove_and_diff_reports_unchanged_when_a_losing_candidate_is_removed() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        // Static still wins after Bgp's candidate is removed.
        assert_eq!(
            rib.remove_and_diff(&prefix, RouteSource::Bgp),
            BestPathChange::Unchanged
        );
    }

    #[test]
    fn remove_and_diff_reports_installed_when_the_winner_falls_back() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        assert_eq!(
            rib.remove_and_diff(&prefix, RouteSource::Static),
            BestPathChange::Installed(RibEntry {
                prefix,
                next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
                source: RouteSource::Bgp,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: BTreeMap::new(),
                class: None,
            })
        );
    }

    #[test]
    fn remove_drops_only_named_source_and_prunes_if_last() {
        let mut rib = Rib::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.insert(RibEntry {
            prefix,
            next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
            source: RouteSource::Bgp,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: BTreeMap::new(),
            class: None,
        });
        rib.remove(&prefix, RouteSource::Bgp);
        let candidates = rib
            .all_routes()
            .into_iter()
            .find(|(p, _)| *p == prefix)
            .unwrap()
            .1;
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].source, RouteSource::Static);

        rib.remove(&prefix, RouteSource::Static);
        assert!(rib.is_empty());
    }

    #[test]
    fn build_from_config_resolves_static_routes() {
        let tables = vec![RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: None,
            ospf_instance: None,
            isis_instance: None,
            static_routing_instance: Some("sri1".into()),
            redistribute: Vec::new(),
        }];
        let instances = vec![StaticRoutingInstance {
            name: "sri1".into(),
            routes: vec![StaticRoute {
                bfd: None,
                subnet: "10.0.0.0/24".parse().unwrap(),
                gateway: "10.0.0.1".parse().unwrap(),
                ..Default::default()
            }],
        }];
        let rib = build_from_config(&cfg(tables, instances), "rt1", &HashSet::new()).unwrap();
        let best = rib.best_route(&"10.0.0.0/24".parse().unwrap()).unwrap();
        assert_eq!(best.source, RouteSource::Static);
        assert_eq!(
            best.next_hops[0].gateway,
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn bfd_routes_wait_for_their_gateway_to_be_up() {
        let mut c = cfg(
            vec![RoutingTable {
                name: "rt1".into(),
                static_routing_instance: Some("sri1".into()),
                ..RoutingTable::default()
            }],
            vec![StaticRoutingInstance {
                name: "sri1".into(),
                routes: vec![
                    StaticRoute {
                        subnet: "10.1.0.0/24".parse().unwrap(),
                        gateway: "10.0.0.1".parse().unwrap(),
                        bfd: Some("fast".into()),
                        ..Default::default()
                    },
                    StaticRoute {
                        subnet: "10.2.0.0/24".parse().unwrap(),
                        gateway: "10.0.0.2".parse().unwrap(),
                        bfd: None,
                        ..Default::default()
                    },
                ],
            }],
        );
        c.bfd_profiles = vec![BfdProfile {
            name: "fast".into(),
            ..BfdProfile::default()
        }];
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let held = build_from_config(&c, "rt1", &HashSet::new()).unwrap();
        assert!(held.best_route(&"10.1.0.0/24".parse().unwrap()).is_none());
        assert!(held.best_route(&"10.2.0.0/24".parse().unwrap()).is_some());
        let up = build_from_config(&c, "rt1", &HashSet::from([gw])).unwrap();
        assert!(up.best_route(&"10.1.0.0/24".parse().unwrap()).is_some());

        let target = bfd_target(&c, "rt1");
        assert_eq!(target.len(), 1);
        assert_eq!(target[&gw].profile.name, "fast");
        assert!(target[&gw].multihop, "no connected subnet in the config");
        assert!(bfd_target(&c, "nope").is_empty());
        c.interfaces = vec![nos_proto::Interface {
            name: "loopback-rt1".into(),
            routing_table: Some("rt1".into()),
            addresses: vec![nos_proto::schema::interface::InterfaceAddress {
                address: "10.0.0.254/24".parse().unwrap(),
                label: None,
            }],
            ..Default::default()
        }];
        assert!(!bfd_target(&c, "rt1")[&gw].multihop);
    }

    // ------------------------------------------------ per-owner OSPF (#1277)

    fn owner(v3: bool, name: &str) -> IgpOwner {
        IgpOwner::new(v3, name)
    }

    fn ospf(prefix: &str, gateway: &str) -> RibEntry {
        entry(prefix, gateway, RouteSource::Ospf)
    }

    #[test]
    fn ospf_owners_replace_only_their_own_routes() {
        let mut rib = Rib::new();
        let (a, b) = (owner(false, "a"), owner(true, "a"));
        rib.replace_igp(&a, [(ospf("10.1.0.0/24", "10.0.0.1"), 5)]);
        rib.replace_igp(&b, [(ospf("10.2.0.0/24", "10.0.0.2"), 7)]);
        rib.replace_igp(&a, [(ospf("10.3.0.0/24", "10.0.0.1"), 9)]);
        assert!(rib.best_route(&"10.1.0.0/24".parse().unwrap()).is_none());
        assert!(rib.best_route(&"10.2.0.0/24".parse().unwrap()).is_some());
        assert!(rib.best_route(&"10.3.0.0/24".parse().unwrap()).is_some());
        let mut costs = rib.igp_costs();
        costs.sort();
        assert_eq!(
            costs,
            vec![
                ("10.2.0.0/24".parse().unwrap(), 7),
                ("10.3.0.0/24".parse().unwrap(), 9)
            ]
        );
        // Add/Remove touch only their owner.
        let p: IpNet = "10.2.0.0/24".parse().unwrap();
        assert_eq!(rib.remove_igp_and_diff(&a, &p), BestPathChange::Unchanged);
        assert_eq!(rib.remove_igp_and_diff(&b, &p), BestPathChange::Removed);
        assert!(rib.best_route(&"10.3.0.0/24".parse().unwrap()).is_some());
    }

    #[test]
    fn same_prefix_lowest_metric_then_owner_order_wins() {
        let mut rib = Rib::new();
        let p: IpNet = "10.1.0.0/24".parse().unwrap();
        let (a, b) = (owner(false, "a"), owner(false, "b"));
        rib.replace_igp(&b, [(ospf("10.1.0.0/24", "10.0.0.2"), 5)]);
        rib.replace_igp(&a, [(ospf("10.1.0.0/24", "10.0.0.1"), 5)]);
        // Tie: owner order, so "a".
        assert_eq!(
            rib.best_route(&p).unwrap().next_hops[0].gateway.to_string(),
            "10.0.0.1"
        );
        rib.upsert_igp_and_diff(&a, ospf("10.1.0.0/24", "10.0.0.1"), 50);
        assert_eq!(
            rib.best_route(&p).unwrap().next_hops[0].gateway.to_string(),
            "10.0.0.2"
        );
        assert_eq!(rib.igp_costs(), vec![(p, 5)]);
        // A winner flip with identical next hops is no kernel change.
        let mut rib = Rib::new();
        rib.replace_igp(&a, [(ospf("10.1.0.0/24", "10.0.0.1"), 5)]);
        rib.replace_igp(&b, [(ospf("10.1.0.0/24", "10.0.0.1"), 9)]);
        assert_eq!(
            rib.upsert_igp_and_diff(&a, ospf("10.1.0.0/24", "10.0.0.1"), 99),
            BestPathChange::Unchanged
        );
        assert_eq!(rib.igp_costs(), vec![(p, 9)]);
    }

    #[test]
    fn a_discard_of_one_owner_never_hides_anothers_route() {
        let mut rib = Rib::new();
        let p: IpNet = "10.1.0.0/24".parse().unwrap();
        let mut discard = ospf("10.1.0.0/24", "10.0.0.1");
        discard.next_hops.clear();
        rib.replace_igp(&owner(false, "a"), [(discard, 1)]);
        rib.replace_igp(&owner(true, "a"), [(ospf("10.1.0.0/24", "10.0.0.2"), 40)]);
        assert!(!rib.best_route(&p).unwrap().is_discard());
        assert_eq!(rib.igp_costs(), vec![(p, 40)]);
    }

    #[test]
    fn retain_igp_owners_drops_the_rest() {
        let mut rib = Rib::new();
        let (a, b) = (owner(false, "a"), owner(true, "a"));
        rib.replace_igp(&a, [(ospf("10.1.0.0/24", "10.0.0.1"), 5)]);
        rib.replace_igp(&b, [(ospf("10.2.0.0/24", "10.0.0.2"), 5)]);
        let gone = rib.retain_igp_owners(&HashSet::from([a]));
        assert_eq!(gone, vec![b]);
        assert_eq!(rib.count_source(RouteSource::Ospf), 1);
        assert_eq!(rib.igp_costs().len(), 1);
    }

    // ------------------------------------------ recursive statics (#1527)

    /// A table with `10.0.0.0/24` connected, `statics` configured.
    fn recursive_rib(statics: &[(&str, &str)]) -> Rib {
        let mut rib = Rib::new();
        rib.replace_source(
            RouteSource::Connected,
            [entry("10.0.0.0/24", "10.0.0.1", RouteSource::Connected)],
        );
        rib.replace_source(
            RouteSource::Static,
            statics
                .iter()
                .map(|(p, g)| entry(p, g, RouteSource::Static)),
        );
        rib
    }

    fn hops(rib: &Rib, prefix: &str) -> Option<Vec<IpAddr>> {
        let e = rib.best_route(&prefix.parse().unwrap())?;
        Some(e.next_hops.iter().map(|h| h.gateway).collect())
    }

    fn gw(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn static_resolves_through_ospf_and_follows_it() {
        let mut rib = recursive_rib(&[("10.9.0.0/16", "172.16.0.1")]);
        let p9: IpNet = "10.9.0.0/16".parse().unwrap();
        assert_eq!(hops(&rib, "10.9.0.0/16"), None);
        // Still a candidate, not installed.
        let (_, cands) = rib.lookup(gw("10.9.1.1")).unwrap();
        assert!(rib.is_unresolved(&p9, &cands[0]));
        assert!(!rib.best_routes_for_kernel().contains_key(&p9));

        let o = owner(false, "o");
        let change = rib.upsert_igp_and_diff(&o, ospf("172.16.0.0/24", "10.0.0.2"), 10);
        assert!(matches!(change, BestPathChange::Installed(_)));
        let d = rib.reresolve();
        assert!(matches!(&d[&p9], Some(e) if e.next_hops[0].gateway == gw("10.0.0.2")));
        assert_eq!(hops(&rib, "10.9.0.0/16"), Some(vec![gw("10.0.0.2")]));

        // The OSPF path moves: the static follows.
        rib.upsert_igp_and_diff(&o, ospf("172.16.0.0/24", "10.0.0.3"), 10);
        assert_eq!(rib.reresolve().len(), 1);
        assert_eq!(hops(&rib, "10.9.0.0/16"), Some(vec![gw("10.0.0.3")]));

        // And withdraws with it.
        rib.remove_igp_and_diff(&o, &"172.16.0.0/24".parse().unwrap());
        assert_eq!(rib.reresolve()[&p9], None);
        assert_eq!(hops(&rib, "10.9.0.0/16"), None);
    }

    #[test]
    fn on_link_static_is_untouched_and_ecmp_is_inherited() {
        let mut rib = recursive_rib(&[("10.9.0.0/16", "10.0.0.5"), ("10.8.0.0/16", "172.16.0.1")]);
        assert_eq!(hops(&rib, "10.9.0.0/16"), Some(vec![gw("10.0.0.5")]));
        let mut ecmp = ospf("172.16.0.0/24", "10.0.0.2");
        ecmp.next_hops.push((gw("10.0.0.3"), None).into());
        rib.replace_igp(&owner(false, "o"), [(ecmp, 5)]);
        assert_eq!(
            hops(&rib, "10.8.0.0/16"),
            Some(vec![gw("10.0.0.2"), gw("10.0.0.3")])
        );
    }

    #[test]
    fn recursion_depth_is_four() {
        for (n, resolved) in [(4, true), (5, false)] {
            let c: Vec<(String, String)> = (0..n)
                .map(|i| {
                    (
                        format!("10.{}.0.0/16", 20 + i),
                        format!("10.{}.0.1", 21 + i),
                    )
                })
                .collect();
            let statics: Vec<(&str, &str)> =
                c.iter().map(|(p, g)| (p.as_str(), g.as_str())).collect();
            let mut rib = recursive_rib(&statics);
            // The last link's gateway is reached through OSPF.
            let last = format!("10.{}.0.0/16", 20 + n);
            rib.replace_igp(&owner(false, "o"), [(ospf(&last, "10.0.0.2"), 1)]);
            assert_eq!(
                hops(&rib, "10.20.0.0/16").is_some(),
                resolved,
                "chain of {n}"
            );
        }
    }

    #[test]
    fn cycle_stays_unresolved_and_does_not_shadow() {
        let mut rib =
            recursive_rib(&[("10.20.0.0/16", "10.21.0.1"), ("10.21.0.0/16", "10.20.0.1")]);
        assert_eq!(hops(&rib, "10.20.0.0/16"), None);
        assert_eq!(hops(&rib, "10.21.0.0/16"), None);
        // A self-cover (gateway inside the route's own prefix) never resolves.
        rib.replace_source(
            RouteSource::Static,
            [entry("10.30.0.0/16", "10.30.0.1", RouteSource::Static)],
        );
        assert_eq!(hops(&rib, "10.30.0.0/16"), None);
    }

    #[test]
    fn unresolved_static_does_not_beat_a_lower_priority_route() {
        let mut rib = recursive_rib(&[("10.9.0.0/16", "172.16.0.1")]);
        rib.upsert(entry("10.9.0.0/16", "10.0.0.7", RouteSource::Bgp));
        assert_eq!(hops(&rib, "10.9.0.0/16"), Some(vec![gw("10.0.0.7")]));
    }

    #[test]
    fn bgp_only_cover_does_not_resolve() {
        let mut rib = recursive_rib(&[("10.9.0.0/16", "172.16.0.1")]);
        rib.upsert(entry("172.16.0.0/24", "10.0.0.7", RouteSource::Bgp));
        rib.reresolve();
        assert_eq!(hops(&rib, "10.9.0.0/16"), None);
    }

    fn classed(prefix: &str, source: RouteSource, class: RouteClass) -> RibEntry {
        RibEntry {
            class: Some(class),
            ..entry(prefix, "10.0.0.1", source)
        }
    }

    fn dist(f: impl FnOnce(&mut nos_proto::RoutingTableDistance)) -> Distances {
        let mut d = nos_proto::RoutingTableDistance::default();
        f(&mut d);
        Distances::from_config(&d)
    }

    #[test]
    fn default_distances_are_the_source_table() {
        let d = Distances::default();
        for (s, want) in [
            (RouteSource::Connected, 0),
            (RouteSource::Static, 1),
            (RouteSource::Bgp, 20),
            (RouteSource::Ospf, 110),
            (RouteSource::Evpn, 200),
            (RouteSource::Vpn, 200),
            (RouteSource::Dhcp, 254),
        ] {
            assert_eq!(entry("10.0.0.0/24", "10.0.0.1", s).preference(d), want);
            assert_eq!(d.get(RouteClass::of_source(s)), s.preference());
        }
        assert_eq!(d.get(RouteClass::Ibgp), 200);
        let cfg = nos_proto::RoutingTableDistance {
            dhcp: Some(9),
            ..Default::default()
        };
        assert_eq!(Distances::from_config(&cfg).get(RouteClass::Dhcp), 9);
    }

    #[test]
    fn a_configured_distance_flips_the_winner_without_a_push() {
        let mut rib = Rib::new();
        let p: IpNet = "10.5.0.0/24".parse().unwrap();
        rib.upsert(classed("10.5.0.0/24", RouteSource::Bgp, RouteClass::Ebgp));
        let ospf = classed("10.5.0.0/24", RouteSource::Ospf, RouteClass::OspfIntra);
        rib.replace_igp(&owner(false, "a"), [(ospf, 1)]);
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Bgp);
        rib.set_distances(dist(|d| d.ebgp = Some(150)));
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Ospf);
        assert_eq!(rib.preference(rib.best_route(&p).unwrap()), 110);
        let (_, all) = rib.lookup("10.5.0.1".parse().unwrap()).unwrap();
        assert_eq!(rib.preference(&all[1]), 150);
        // ibgp 200 loses to ospf 110; lowering it wins.
        rib.upsert(classed("10.5.0.0/24", RouteSource::Bgp, RouteClass::Ibgp));
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Ospf);
        rib.set_distances(dist(|d| d.ibgp = Some(100)));
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Bgp);
    }

    #[test]
    fn a_per_entry_static_distance_beats_the_table_static() {
        let mut rib = Rib::new();
        rib.set_distances(dist(|d| d.r#static = Some(250)));
        let p: IpNet = "10.6.0.0/24".parse().unwrap();
        rib.upsert(floating("10.6.0.0/24", 5));
        assert_eq!(rib.preference(rib.best_route(&p).unwrap()), 5);
        rib.upsert(entry("10.6.0.0/24", "10.0.0.2", RouteSource::Bgp));
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Static);
    }

    #[test]
    fn ospf_owners_with_different_classes_compare_by_distance() {
        let mut rib = Rib::new();
        rib.set_distances(dist(|d| d.ospf_external = Some(90)));
        let p: IpNet = "10.7.0.0/24".parse().unwrap();
        let intra = classed("10.7.0.0/24", RouteSource::Ospf, RouteClass::OspfIntra);
        let ext = classed("10.7.0.0/24", RouteSource::Ospf, RouteClass::OspfExternal);
        rib.replace_igp(&owner(false, "a"), [(intra, 1)]);
        rib.replace_igp(&owner(false, "b"), [(ext, 50)]);
        assert_eq!(
            rib.best_route(&p).unwrap().class,
            Some(RouteClass::OspfExternal)
        );
    }

    #[test]
    fn igp_costs_honour_a_configured_ospf_distance() {
        let mut rib = Rib::new();
        let p: IpNet = "10.8.0.0/24".parse().unwrap();
        rib.upsert(entry("10.8.0.0/24", "10.0.0.1", RouteSource::Static));
        rib.replace_igp(
            &owner(false, "a"),
            [(entry("10.8.0.0/24", "10.0.0.2", RouteSource::Ospf), 7)],
        );
        let cost = |rib: &Rib| {
            rib.igp_costs()
                .into_iter()
                .find(|(n, _)| *n == p)
                .unwrap()
                .1
        };
        assert_eq!(cost(&rib), 0);
        rib.set_distances(dist(|d| d.r#static = Some(255)));
        assert_eq!(cost(&rib), 7);
    }

    // ------------------------------------------------ IS-IS owners (#1966)

    #[test]
    fn isis_and_ospf_owners_keep_separate_candidates_and_isis_is_115() {
        let mut rib = Rib::new();
        let isis = IgpOwner::isis("i");
        let p: IpNet = "10.9.0.0/24".parse().unwrap();
        rib.replace_igp(
            &isis,
            [(entry("10.9.0.0/24", "10.0.0.5", RouteSource::Isis), 30)],
        );
        rib.replace_igp(
            &owner(false, "o"),
            [(entry("10.9.0.0/24", "10.0.0.6", RouteSource::Ospf), 5)],
        );
        // OSPF (110) beats IS-IS (115) whatever the metric; both stay candidates.
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Ospf);
        assert_eq!(rib.metric(&p, RouteSource::Isis), Some(30));
        assert_eq!(rib.metric(&p, RouteSource::Ospf), Some(5));
        rib.set_distances(dist(|d| d.ospf_intra = Some(200)));
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Isis);
        rib.set_distances(dist(|d| d.isis = Some(250)));
        assert_eq!(rib.best_route(&p).unwrap().source, RouteSource::Ospf);
    }

    #[test]
    fn isis_owner_lifecycle_and_igp_cost() {
        let mut rib = Rib::new();
        let isis = IgpOwner::isis("i");
        let p: IpNet = "10.9.0.0/24".parse().unwrap();
        let hop = entry("10.9.0.0/24", "10.0.0.5", RouteSource::Isis);
        assert!(matches!(
            rib.upsert_igp_and_diff(&isis, hop, 12),
            BestPathChange::Installed(_)
        ));
        assert_eq!(
            rib.igp_costs()
                .into_iter()
                .find(|(n, _)| *n == p)
                .unwrap()
                .1,
            12
        );
        assert_eq!(rib.remove_igp_and_diff(&isis, &p), BestPathChange::Removed);
        rib.replace_igp(
            &isis,
            [(entry("10.9.0.0/24", "10.0.0.5", RouteSource::Isis), 3)],
        );
        let ilm = |label| nos_proto::IlmRoute {
            label,
            hops: vec![],
            sid: None,
        };
        // OSPF and IS-IS each own a set; the first claim on a label wins.
        rib.set_ilm(IgpOwner::new(false, "i1"), vec![ilm(16001)]);
        rib.set_ilm(isis.clone(), vec![ilm(16001), ilm(16002)]);
        assert_eq!(rib.ilm_routes().len(), 2);
        assert_eq!(rib.ilm_clashes(), vec![16001]);
        let gone = rib.retain_igp_owners(&HashSet::from([IgpOwner::new(false, "i1")]));
        assert_eq!(gone, vec![isis]);
        assert_eq!(rib.count_source(RouteSource::Isis), 0);
        assert_eq!(
            rib.ilm_routes().iter().map(|r| r.label).collect::<Vec<_>>(),
            [16001],
            "the IS-IS ILM set leaves with its instance"
        );
    }
}

#[cfg(test)]
#[path = "rib_resolve_tests.rs"]
mod resolve_tests;

#[cfg(test)]
#[path = "rib_sr_tests.rs"]
mod sr_tests;

#[cfg(test)]
#[path = "rib_bgp_mpls_tests.rs"]
mod bgp_mpls_tests;
