use std::net::IpAddr;

use ipnet::IpNet;
use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// Wire twin of `nos-rib`'s internal `RouteSource` — kept separate so
/// `nos-rib`'s own domain type doesn't need to derive wire traits it has no
/// other use for.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteSourceKind {
    /// A statically configured route.
    Static,
    /// A route learned via BGP.
    Bgp,
    /// A route learned via OSPF.
    Ospf,
    /// A directly-connected prefix, derived by `nos-ribd` from the
    /// addresses `nos-interfaced` applied in this table.
    Connected,
    /// An EVPN Type-5 (RFC 9136) route received over the table's L3 VNI.
    Evpn,
    /// A VPN-IPv4/IPv6 (RFC 4364) route imported by Route Target from the
    /// underlay `nos-bgpd`'s VPN Adj-RIB-In. Appended (postcard indexes
    /// variants by position).
    Vpn,
    /// A route computed by `nos-isisd` (IS-IS, ISO 10589 / RFC 1195).
    /// Appended (postcard indexes variants by position).
    Isis,
    /// A route leaked from another routing table of this router
    /// (`import routing-table`, #1762), installed `dev <source vrf>`.
    /// Appended (postcard indexes variants by position).
    Leak,
    /// A route of a DHCP lease (`nos-dhcpcd`, #2068): option 3 or 121.
    /// Appended (postcard indexes variants by position).
    Dhcp,
}

impl RouteSourceKind {
    /// Every kind, in declaration order.
    pub const ALL: [Self; 9] = [
        Self::Static,
        Self::Bgp,
        Self::Ospf,
        Self::Connected,
        Self::Evpn,
        Self::Vpn,
        Self::Isis,
        Self::Leak,
        Self::Dhcp,
    ];

    /// The lowercase name the CLI and REST filters use.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Bgp => "bgp",
            Self::Ospf => "ospf",
            Self::Connected => "connected",
            Self::Evpn => "evpn",
            Self::Vpn => "vpn",
            Self::Isis => "isis",
            Self::Leak => "leak",
            Self::Dhcp => "dhcp",
        }
    }
}

impl std::fmt::Display for RouteSourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for RouteSourceKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|k| k.name() == s)
            .ok_or_else(|| {
                format!(
                    "unknown route source `{s}` (static, bgp, ospf, connected, evpn, vpn, isis, leak, dhcp)"
                )
            })
    }
}

/// Selection for `GetRoutesPage` (#1445). Empty (the default): every prefix.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteFilter {
    /// Only prefixes with a candidate of this source, and only those
    /// candidates.
    pub source: Option<RouteSourceKind>,
    /// Only this prefix (exact), or with `longer` it and everything under it.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::opt_ip_net))]
    pub prefix: Option<IpNet>,
    /// With `prefix`: match the prefix and every longer prefix it covers.
    /// Ignored without `prefix`.
    pub longer: bool,
}

/// Candidates of one source in a table, per address family.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct SourceCount {
    /// The source.
    #[view(brief, text)]
    pub source: RouteSourceKind,
    /// IPv4 candidates.
    #[view(brief, header = "ipv4", unit = count)]
    pub ipv4: u32,
    /// IPv6 candidates.
    #[view(brief, header = "ipv6", unit = count)]
    pub ipv6: u32,
}

/// One routing table's summary, for `show route summary` and the table list.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct RibSummary {
    /// The routing table's name.
    #[view(brief, sort)]
    pub table: String,
    /// The VRF device backing it; `None` until created (or with the noop
    /// driver).
    #[view(brief)]
    pub vrf: Option<String>,
    /// The kernel routing table id; `None` as for `vrf`.
    #[view(brief, header = "kernel-table", unit = count)]
    pub kernel_table: Option<u32>,
    /// Distinct IPv4 prefixes.
    #[view(brief, header = "ipv4", unit = count)]
    pub ipv4_prefixes: u32,
    /// Distinct IPv6 prefixes.
    #[view(brief, header = "ipv6", unit = count)]
    pub ipv6_prefixes: u32,
    /// Candidates per source (only sources with one), declaration order.
    #[view(nested)]
    pub sources: Vec<SourceCount>,
}

/// Where a `Vpn`-sourced candidate came from: the remote PE (the BGP next
/// hop, resolved in the underlay into the candidate's gateway) and the
/// Route Distinguisher it was received under.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnRouteInfo {
    /// The remote PE: the VPN route's BGP next hop.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub pe_next_hop: IpAddr,
    /// `asn:nn` or `a.b.c.d:nn`.
    pub rd: String,
    /// The `SRv6` service SID the route is steered to (RFC 9252, #1862).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub srv6_sid: Option<std::net::Ipv6Addr>,
}

/// One next hop of a route: a gateway, the local kernel interface it leaves
/// over when known, and the MPLS label stack pushed toward it (outermost
/// first; empty for a plain IP hop). `nos-ribd`'s `RibEntry` and its Linux
/// driver carry one per hop, so two hops to the same gateway with different
/// labels stay distinct (#594).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NextHop {
    /// The gateway.
    pub gateway: IpAddr,
    /// The ifindex it is reachable over, when the source knows it.
    pub interface_id: Option<u32>,
    /// The label stack pushed toward `gateway`.
    pub labels: Vec<u32>,
    /// The hop's share of an unequal-cost multipath (UCMP, #1783): a
    /// nexthop-group member weight; `None` is 1 (equal cost).
    #[serde(default)]
    pub weight: Option<u32>,
}

/// First entry of a `NextHop.labels` that carries an `SRv6` SID instead of an
/// MPLS stack: no 20-bit label can equal it. The four 32-bit words of each
/// segment follow, the outer destination address first.
// ponytail: the SID rides in `labels` so every hop key, group form and diff
// of nos-ribd carries it for free; a real field when a hop needs both.
pub const SRV6_LABEL_MARK: u32 = u32::MAX;

impl NextHop {
    /// A hop encapsulating toward the `SRv6` SID `sid` (H.Encaps.Red, one
    /// segment, no SRH) over `gateway`.
    #[must_use]
    pub fn srv6(gateway: IpAddr, interface_id: Option<u32>, sid: std::net::Ipv6Addr) -> Self {
        Self {
            gateway,
            interface_id,
            labels: srv6_labels(&[sid]),
            weight: None,
        }
    }

    /// The `SRv6` SID this hop encapsulates toward, if it is such a hop.
    #[must_use]
    pub fn srv6_sid(&self) -> Option<std::net::Ipv6Addr> {
        srv6_sid_of(&self.labels)
    }
}

/// The `NextHop.labels` carrying `segments`: the first is the IPv6
/// destination, the others are the SRH (H.Encaps.Red).
#[must_use]
pub fn srv6_labels(segments: &[std::net::Ipv6Addr]) -> Vec<u32> {
    let mut labels = vec![SRV6_LABEL_MARK];
    for sid in segments {
        labels.extend(
            sid.octets()
                .chunks(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])),
        );
    }
    labels
}

/// The first `SRv6` segment in `labels` (the outer destination address) when
/// they start with [`SRV6_LABEL_MARK`].
#[must_use]
pub fn srv6_sid_of(labels: &[u32]) -> Option<std::net::Ipv6Addr> {
    srv6_segments_of(labels)?.first().copied()
}

/// Every `SRv6` segment in `labels` when they start with
/// [`SRV6_LABEL_MARK`]; the inverse of [`srv6_labels`].
#[must_use]
pub fn srv6_segments_of(labels: &[u32]) -> Option<Vec<std::net::Ipv6Addr>> {
    let [SRV6_LABEL_MARK, words @ ..] = labels else {
        return None;
    };
    if words.is_empty() || words.len() % 4 != 0 {
        return None;
    }
    Some(
        words
            .chunks(4)
            .map(|w| {
                let v = w.iter().fold(0u128, |v, w| v << 32 | u128::from(*w));
                std::net::Ipv6Addr::from(v)
            })
            .collect(),
    )
}

impl From<(IpAddr, Option<u32>)> for NextHop {
    /// An unlabelled hop.
    fn from((gateway, interface_id): (IpAddr, Option<u32>)) -> Self {
        Self {
            gateway,
            interface_id,
            labels: Vec::new(),
            weight: None,
        }
    }
}

/// What an `Evpn`-sourced candidate is reached through: the remote VTEP (its
/// one gateway), the remote PE's Router's MAC and the L3 VNI.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvpnRouteInfo {
    /// Remote VTEP the route is tunnelled to.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub vtep: IpAddr,
    /// `aa:bb:cc:dd:ee:ff`.
    pub router_mac: String,
    /// VXLAN VNI of the tunnel.
    pub vni: u32,
}

/// One candidate route for a prefix.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "wire flags, one per independent fact"
)]
pub struct RouteEntry {
    /// Every next hop of this candidate — two or more is an equal-cost
    /// multipath (ECMP) route, installed as one kernel route.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub gateways: Vec<IpAddr>,
    /// Protocol that produced the route.
    pub source: RouteSourceKind,
    /// Pre-computed backup next hop, installed in the kernel at a higher
    /// metric so it takes over the instant the primary is withdrawn.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub backup: Option<IpAddr>,
    /// A discard (blackhole) route — no gateway; e.g. an OSPF ABR's route
    /// for one of its advertised area ranges (RFC 2328 §3.5).
    #[serde(default)]
    pub discard: bool,
    /// Set on an `Evpn` candidate.
    #[serde(default)]
    pub evpn: Option<EvpnRouteInfo>,
    /// `backup` is an RFC 7490 remote LFA: the PQ node the backup tunnels
    /// (IP-in-IP) to, not a neighbor.
    #[serde(default)]
    pub backup_tunnel: bool,
    /// The MPLS label stack pushed toward `backup` (outermost first): an SR
    /// repair path (TI-LFA, #1811); empty for a plain backup.
    #[serde(default)]
    pub backup_labels: Vec<u32>,
    /// The MPLS label stack each of `gateways` is forwarded with (RFC 4364
    /// section 4.3.4), outermost first, in `gateways` order; every stack is
    /// empty for a source other than `Vpn`.
    #[serde(default)]
    pub mpls_labels: Vec<Vec<u32>>,
    /// The PE and RD each of `gateways` came from, in `gateways` order, on a
    /// `Vpn` candidate; empty otherwise.
    #[serde(default)]
    pub vpn: Vec<VpnRouteInfo>,
    /// `discard` came from a BGP RFC 7999 blackhole or a static `blackhole`
    /// (an OSPF ABR discard stays `false`).
    #[serde(default)]
    pub blackhole: bool,
    /// The route's metric (an OSPF SPF cost, a BGP best path's MED); `None`
    /// for a source without one.
    #[serde(default)]
    pub metric: Option<u32>,
    /// The source's administrative preference (lower wins).
    #[serde(default)]
    pub preference: u8,
    /// Seconds since the candidate last appeared or its next hops changed
    /// (reset when `nos-ribd` restarts).
    #[serde(default)]
    pub age_secs: u64,
    /// The local interface each of `gateways` leaves over, in `gateways`
    /// order; `None` where unknown (loopback, bond and SVI are not named).
    #[serde(default)]
    pub interfaces: Vec<Option<String>>,
    /// The candidate's route is in the kernel: the winner, and the driver's
    /// record of what it installed holds it with these next hops (false for a
    /// `Connected` route, a loser, a down link's prefix, or a route the driver
    /// skipped, kept back or failed to install; during a full apply the
    /// previous pass shows). Not read back from the kernel.
    #[serde(default)]
    pub installed: bool,
    /// The route's tag (a static route's `tag`); `None` where the source has none.
    #[serde(default)]
    pub tag: Option<u32>,
    /// The UCMP weight of each of `gateways` (#1783), in `gateways` order;
    /// empty for an equal-cost route.
    #[serde(default)]
    pub weights: Vec<u32>,
    /// The routing table a `Leak` candidate was imported from (#1762).
    #[serde(default)]
    pub leaked_from: Option<String>,
    /// The SR policies the route is steered onto (#2059), by name, or
    /// `on-demand <colour>`; empty: the IGP path.
    #[serde(default)]
    pub sr_policy: Vec<String>,
}

/// One prefix's full candidate list, ordered best (winner) to worst by
/// source preference.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefixRoutes {
    /// The destination prefix.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    pub prefix: IpNet,
    /// All candidate routes for the prefix.
    pub candidates: Vec<RouteEntry>,
}

impl PrefixRoutes {
    /// Encoded size on the wire, for budgeting a `RoutesPage` reply.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        postcard::to_allocvec(self).map_or(0, |v| v.len())
    }
}

/// One BGP-learned best-path route, pushed by the owning `nos-bgpd`
/// instance for kernel installation. Always peer-learned — a `Local`-origin
/// (redistributed-from-static) loc-rib entry has no real next-hop and is
/// never pushed at all, to avoid a pointless static→bgp→rib→kernel round
/// trip on the same table it came from.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BgpRoute {
    /// The destination prefix.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    pub prefix: IpNet,
    /// The best path's next hop plus every multipath sibling's
    /// (`BgpInstance.maximum_paths`), sorted, never empty unless `discard`. Two or more
    /// become one `RTA_MULTIPATH` kernel route.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub next_hops: Vec<IpAddr>,
    /// Runner-up path's next hop (none of `next_hops`), if any.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub backup_next_hop: Option<IpAddr>,
    /// An RFC 7999 blackhole: install a discard route; `next_hops` is empty.
    #[serde(default)]
    pub discard: bool,
    /// The best path's `MULTI_EXIT_DISC`, for `show route`.
    #[serde(default)]
    pub metric: Option<u32>,
    /// The best path was learned from an iBGP peer (confed-external counts
    /// as eBGP); `nos-ribd` picks the administrative distance from it.
    #[serde(default)]
    pub ibgp: bool,
    /// The local tag of the best path (set by an import policy or by
    /// redistribution, never learned from a peer); `None` = untagged.
    #[serde(default)]
    pub tag: Option<u32>,
    /// Kernel device of each link-local gateway in `next_hops` (#1742).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = std::collections::BTreeMap<String, String>))]
    pub interfaces: std::collections::BTreeMap<IpAddr, String>,
    /// MPLS label stack to push toward each of `next_hops` (same order), for
    /// labeled-unicast best paths (#1819); empty or shorter: no labels.
    #[serde(default)]
    pub next_hop_labels: Vec<Vec<u32>>,
    /// Multipath weight of each of `next_hops` (same order) under
    /// `maximum-paths N weighted` (#1783, link bandwidth); empty: equal cost.
    #[serde(default)]
    pub next_hop_weights: Vec<u32>,
    /// The colours that may steer each of `next_hops` (same order) onto an SR
    /// policy (#2059); empty or shorter: none.
    #[serde(default)]
    pub next_hop_colors: Vec<Vec<crate::SrColor>>,
    /// The best path's attributes, for the VPN export (#2072): set only by
    /// the instance of a table with `vpn`.
    #[serde(default)]
    pub attrs: Option<Box<crate::VpnAttrs>>,
}

impl BgpRoute {
    /// Frame budget weight: 1, plus one for every 256 colours, plus the
    /// attributes'.
    fn weight(&self) -> usize {
        1 + self.next_hop_colors.iter().map(Vec::len).sum::<usize>() / 256
            + crate::bgp::attrs_weight(self.attrs.as_deref())
    }
}

/// Sent by the owning `nos-bgpd` instance to `nos-ribd` over a persistent,
/// long-lived connection (mirroring `RedistributeUpdate`'s pattern for the
/// opposite direction): a `Full` snapshot on connect, then incremental
/// `Add`/`Remove` for each subsequent change. A push is cut into frames by
/// [`BgpRouteUpdate::frames`] so none exceeds the codec's `MAX_FRAME`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BgpRouteUpdate {
    /// The complete route set, replacing any previous one — together with
    /// every `FullPart` received since the last `Full` on this connection.
    Full(Vec<BgpRoute>),
    /// One route added or changed.
    Add(BgpRoute),
    /// One route withdrawn.
    Remove(IpNet),
    /// The leading part of a `Full` snapshot too large for one frame: the
    /// receiver stages it and publishes nothing until the closing `Full`.
    /// Appended (postcard indexes variants by position).
    FullPart(Vec<BgpRoute>),
}

/// Most routes one `PushBgpRoutes` frame carries. A worst-case route (IPv6
/// prefix, 255 IPv6 multipath next hops, IPv6 backup) encodes to ~4.4 KB,
/// so 2048 of them stay under the 16 MiB `MAX_FRAME` (pinned by a test).
pub const BGP_PUSH_CHUNK: usize = 2048;

impl BgpRouteUpdate {
    /// Routes this update carries, for frame budgeting (at least 1).
    fn weight(&self) -> usize {
        match self {
            Self::Full(r) | Self::FullPart(r) => {
                r.iter().map(BgpRoute::weight).sum::<usize>().max(1)
            }
            Self::Add(r) => r.weight(),
            Self::Remove(_) => 1,
        }
    }

    /// Cuts one push into `PushBgpRoutes` frames of at most
    /// [`BGP_PUSH_CHUNK`] routes each, in order: a larger `Full` becomes
    /// `FullPart`s closed by a `Full` holding the last chunk, so the
    /// receiver still swaps the whole set at once.
    #[must_use]
    pub fn frames(updates: Vec<Self>) -> Vec<Vec<Self>> {
        let mut split = Vec::with_capacity(updates.len());
        for u in updates {
            match u {
                Self::Full(routes) => {
                    let (parts, last) =
                        crate::chunk::split_full(routes, BGP_PUSH_CHUNK, BgpRoute::weight);
                    split.extend(parts.into_iter().map(Self::FullPart));
                    split.push(Self::Full(last));
                }
                u => split.push(u),
            }
        }
        let (mut frames, mut cur, mut weight) = (Vec::new(), Vec::new(), 0);
        for u in split {
            let w = u.weight();
            if weight + w > BGP_PUSH_CHUNK && !cur.is_empty() {
                frames.push(std::mem::take(&mut cur));
                weight = 0;
            }
            cur.push(u);
            weight += w;
        }
        if !cur.is_empty() {
            frames.push(cur);
        }
        frames
    }
}

/// One SPF-computed OSPF route, pushed by the owning `nos-ospfd` instance
/// for kernel installation — the OSPF analogue of `BgpRoute`. Never a
/// directly-connected destination (root's own subnet) — see
/// `ospf::spf::compute`'s directly-connected filter.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OspfRoute {
    /// The destination prefix.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    pub prefix: IpNet,
    /// Every equal-cost next hop (RFC 2328 §16.1 2(d)), non-empty unless
    /// `discard` is set, each
    /// with the local kernel interface (ifindex) it is reachable over when
    /// the pushing daemon knows it — always `Some` from `nos-ospfv3d`
    /// (RFC 5340 next-hops are link-local IPv6 addresses, which Linux's
    /// netlink `RTM_NEWROUTE` rejects with EINVAL unless an outgoing
    /// interface is given alongside the gateway; `OSPFv3`'s own SPF already
    /// derives it, since a first-hop link-local address is only meaningful
    /// relative to the specific local link it was learned on — see
    /// `ospfv3::spf`'s module doc comment), always `None` from `nos-ospfd`
    /// (RFC 2328 next-hops are ordinary routable IPv4 addresses, which the
    /// kernel resolves via its own routing table without needing one).
    /// Two or more become one `RTA_MULTIPATH` kernel route.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
    pub next_hops: Vec<(IpAddr, Option<u32>)>,
    /// RFC 5286 loop-free alternate next hop, if one exists.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub backup_next_hop: Option<IpAddr>,
    /// The ifindex of `backup_next_hop` (which may leave over a
    /// different link than the primary).
    pub backup_interface_id: Option<u32>,
    /// SPF cost to `prefix` — what BGP's RFC 4271 §9.1.2.2(d) step compares
    /// (via `RibRequest::IgpCosts`) for paths whose `NEXT_HOP` falls in it.
    pub metric: u32,
    /// A discard route: an ABR's blackhole for one of its active advertised
    /// area ranges (RFC 2328 §3.5), so traffic to an unused part of the
    /// range is dropped rather than looping on a covering route.
    /// `next_hops` is empty and `backup_next_hop` `None` when set.
    #[serde(default)]
    pub discard: bool,
    /// RFC 7490 remote LFA: the PQ node (its loopback) to tunnel to when
    /// the primary fails — set only when `backup_next_hop` is `None`.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[serde(default)]
    pub backup_tunnel: Option<IpAddr>,
    /// The MPLS label stack pushed toward each of `next_hops` (outermost
    /// first), in `next_hops` order; empty, or an empty stack, is a plain IP
    /// hop (segment routing, #1165).
    #[serde(default)]
    pub next_hop_labels: Vec<Vec<u32>>,
    /// The SPF path class, for the per-class administrative distance;
    /// `None` is intra-area.
    #[serde(default)]
    pub class: Option<crate::ospf::RoutePathClass>,
    /// External route tag of the winning E1/E2 LSA; `None` for intra/inter-area.
    #[serde(default)]
    pub tag: Option<u32>,
    /// The MPLS label stack pushed toward `backup_next_hop` (outermost
    /// first): a TI-LFA repair path (#1811). Empty for a plain LFA and for
    /// IP-in-IP.
    #[serde(default)]
    pub backup_next_hop_labels: Vec<u32>,
}

/// One incoming-label-map (ILM) entry: what a labelled packet arriving with
/// `label` becomes (segment routing, #1165). Each hop is a next hop with
/// the stack it is sent with: a non-empty stack is a swap, an empty one a
/// pop (PHP, or a transit pop). No hop is a pop followed by an IP lookup in
/// this table. Pushed by the IGP daemons with `RibRequest::PushMplsRoutes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmRoute {
    /// The incoming label; must be 16..=1048574 (RFC 3032 reserved range).
    pub label: u32,
    /// Where it goes, several are one ECMP route. `interface_id` is the
    /// egress ifindex when the pusher knows it; else `nos-ribd` resolves it.
    pub hops: Vec<NextHop>,
    /// The Prefix-SID the label stands for, when it is one: SR policies
    /// resolve a prefix segment with it (#2059).
    pub sid: Option<IlmSid>,
}

/// The Prefix-SID behind an [`IlmRoute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IlmSid {
    /// The prefix.
    pub prefix: IpNet,
    /// The algorithm: 0, or 128-255.
    pub algorithm: u8,
    /// The SID index.
    pub index: u32,
    /// First label and size of the SRGB of the router that owns the prefix:
    /// how that router reads the segment after this one.
    pub srgb: (u32, u32),
}

/// Sent by the owning `nos-ospfd` instance to `nos-ribd` over a persistent,
/// long-lived connection — the OSPF analogue of `BgpRouteUpdate`, same
/// `Full`-on-connect-then-incremental shape. A push is cut into frames by
/// [`OspfRouteUpdate::frames`] so none exceeds the codec's `MAX_FRAME`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum OspfRouteUpdate {
    /// The complete route set, replacing any previous one — together with
    /// every `FullPart` received since the last `Full` on this connection.
    Full(Vec<OspfRoute>),
    /// One route added or changed.
    Add(OspfRoute),
    /// One route withdrawn.
    Remove(IpNet),
    /// The leading part of a `Full` snapshot too large for one frame: the
    /// receiver stages it and publishes nothing until the closing `Full`.
    /// Appended (postcard indexes variants by position).
    FullPart(Vec<OspfRoute>),
}

/// Most weight one `PushOspfRoutes` frame carries, a route weighing its next
/// hop count plus one. The densest worst case (IPv6 everything, no next hop,
/// every optional field set) is ~70 B per unit, so a frame stays near
/// 4.5 MiB, under the 16 MiB `MAX_FRAME` (pinned by a test).
pub const OSPF_PUSH_CHUNK: usize = 65536;

/// The budget [`OspfRouteUpdate::frames`] uses: [`OSPF_PUSH_CHUNK`], or
/// `NOS_OSPF_PUSH_CHUNK` when set (a test hook, so tests and dev runs need
/// few routes). Not usable under the watchdog, which clears its children's
/// environment.
#[must_use]
pub fn ospf_push_chunk() -> usize {
    parse_chunk(std::env::var("NOS_OSPF_PUSH_CHUNK").ok().as_deref())
}

fn parse_chunk(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(OSPF_PUSH_CHUNK)
}

impl OspfRoute {
    /// Frame budget weight: one per next hop and per pushed label, plus one
    /// for the route itself.
    fn weight(&self) -> usize {
        self.next_hops.len() + 1 + self.next_hop_labels.iter().map(Vec::len).sum::<usize>()
    }
}

impl OspfRouteUpdate {
    fn weight(&self) -> usize {
        match self {
            Self::Full(r) | Self::FullPart(r) => {
                r.iter().map(OspfRoute::weight).sum::<usize>().max(1)
            }
            Self::Add(r) => r.weight(),
            Self::Remove(_) => 1,
        }
    }

    /// [`Self::frames_with`] at [`ospf_push_chunk`].
    #[must_use]
    pub fn frames(updates: Vec<Self>) -> Vec<Vec<Self>> {
        Self::frames_with(updates, ospf_push_chunk())
    }

    /// Cuts one push into `PushOspfRoutes` frames of at most `chunk` weight
    /// each, in order: a heavier `Full` becomes `FullPart`s closed by a
    /// `Full` holding the last chunk, so the receiver still swaps the whole
    /// set at once (see [`VpnRouteUpdate::frames`]).
    #[must_use]
    pub fn frames_with(updates: Vec<Self>, chunk: usize) -> Vec<Vec<Self>> {
        let mut split = Vec::with_capacity(updates.len());
        for u in updates {
            match u {
                Self::Full(routes) => {
                    let (parts, last) = crate::chunk::split_full(routes, chunk, OspfRoute::weight);
                    split.extend(parts.into_iter().map(Self::FullPart));
                    split.push(Self::Full(last));
                }
                u => split.push(u),
            }
        }
        let (mut frames, last) = crate::chunk::split_full(split, chunk, Self::weight);
        if !last.is_empty() {
            frames.push(last);
        }
        frames
    }
}

/// One SPF-computed IS-IS route, pushed by the owning `nos-isisd` instance
/// for kernel installation: the IS-IS analogue of [`OspfRoute`].
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IsisRoute {
    /// The destination prefix.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    pub prefix: IpNet,
    /// Every equal-cost next hop with its outgoing ifindex, when known
    /// (IPv6 link-local hops need it). Two or more become one multipath route.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
    pub next_hops: Vec<(IpAddr, Option<u32>)>,
    /// SPF cost to `prefix`.
    pub metric: u32,
    /// The level the route was computed in.
    pub level: crate::isis::IsisLevel,
    /// The prefix came from an external (redistributed) reachability entry.
    #[serde(default)]
    pub external: bool,
    /// RFC 5305 / RFC 5302 up/down bit: the prefix was leaked down a level.
    #[serde(default)]
    pub up_down: bool,
    /// RFC 5130 route tag, if the advertisement carried one.
    #[serde(default)]
    pub tag: Option<u32>,
    /// The MPLS label stack pushed toward each of `next_hops` (outermost
    /// first), in `next_hops` order; empty until segment routing.
    #[serde(default)]
    pub next_hop_labels: Vec<Vec<u32>>,
    /// Loop-free alternate next hop, if one exists (empty until LFA).
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[serde(default)]
    pub backup_next_hop: Option<IpAddr>,
    /// The ifindex of `backup_next_hop`.
    #[serde(default)]
    pub backup_interface_id: Option<u32>,
    /// Remote LFA: the PQ node to tunnel to when the primary fails.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[serde(default)]
    pub backup_tunnel: Option<IpAddr>,
    /// The MPLS label stack pushed toward `backup_next_hop` (outermost first):
    /// an SR repair tunnel to a remote-LFA PQ node (#1968). Empty for a
    /// plain LFA and for IP-in-IP.
    #[serde(default)]
    pub backup_next_hop_labels: Vec<u32>,
}

/// Sent by `nos-isisd` to `nos-ribd` over a long-lived connection; same
/// shape and framing as [`OspfRouteUpdate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IsisRouteUpdate {
    /// The complete route set, replacing any previous one (with every
    /// `FullPart` received since the last `Full`).
    Full(Vec<IsisRoute>),
    /// One route added or changed.
    Add(IsisRoute),
    /// One route withdrawn.
    Remove(IpNet),
    /// The leading part of a `Full` snapshot too large for one frame.
    FullPart(Vec<IsisRoute>),
}

impl IsisRoute {
    fn weight(&self) -> usize {
        self.next_hops.len() + 1 + self.next_hop_labels.iter().map(Vec::len).sum::<usize>()
    }
}

impl IsisRouteUpdate {
    fn weight(&self) -> usize {
        match self {
            Self::Full(r) | Self::FullPart(r) => {
                r.iter().map(IsisRoute::weight).sum::<usize>().max(1)
            }
            Self::Add(r) => r.weight(),
            Self::Remove(_) => 1,
        }
    }

    /// Cuts one push into `PushIsisRoutes` frames of at most `chunk` weight,
    /// exactly as [`OspfRouteUpdate::frames_with`] does.
    #[must_use]
    pub fn frames_with(updates: Vec<Self>, chunk: usize) -> Vec<Vec<Self>> {
        let mut split = Vec::with_capacity(updates.len());
        for u in updates {
            match u {
                Self::Full(routes) => {
                    let (parts, last) = crate::chunk::split_full(routes, chunk, IsisRoute::weight);
                    split.extend(parts.into_iter().map(Self::FullPart));
                    split.push(Self::Full(last));
                }
                u => split.push(u),
            }
        }
        let (mut frames, last) = crate::chunk::split_full(split, chunk, Self::weight);
        if !last.is_empty() {
            frames.push(last);
        }
        frames
    }

    /// [`Self::frames_with`] at [`OSPF_PUSH_CHUNK`] (one budget for every IGP).
    #[must_use]
    pub fn frames(updates: Vec<Self>) -> Vec<Vec<Self>> {
        Self::frames_with(updates, OSPF_PUSH_CHUNK)
    }
}

/// One path of a `VpnRoute`: a received VPN route's PE, RD and label stack,
/// with the PE resolved in the underlay table (`ResolveNextHop`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPath {
    /// The remote PE: the VPN route's BGP next hop.
    pub pe_next_hop: IpAddr,
    /// `asn:nn` or `a.b.c.d:nn`.
    pub rd: String,
    /// One underlay hop toward the PE, with everything it pushes: the
    /// transport labels (IGP or SR policy) above the received ones, or the
    /// `SRv6` segments ending in the service SID.
    pub hop: NextHop,
    /// The received `SRv6` service SID (RFC 9252, #1862).
    pub srv6_sid: Option<std::net::Ipv6Addr>,
}

/// One VPN route imported into a customer table by the underlay `nos-bgpd`
/// (RFC 4364 section 4.3.2), RD stripped: every selected path among the
/// received VPN routes whose Route Targets match the table's import set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnRoute {
    /// The customer prefix.
    pub prefix: IpNet,
    /// One next hop each, sorted by PE then labels; empty only with
    /// `discard`.
    pub paths: Vec<VpnPath>,
    /// Takes over when `paths` are withdrawn: the next candidate path of the
    /// SR policy, or the IGP path (#2059).
    pub backup: Option<NextHop>,
    /// Every path's SR policy is down with `drop-upon-invalid`.
    pub discard: bool,
    /// The SR policies the paths are steered onto, by name.
    pub sr_policy: Vec<String>,
    /// The best path's attributes, for `redistribute from vpn` (#2072).
    pub attrs: Option<Box<crate::VpnAttrs>>,
}

/// `PushVpnRoutes`' payload: `Full` on connect, then `Add`/`Remove`, like
/// `BgpRouteUpdate`; cut into frames by [`VpnRouteUpdate::frames`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VpnRouteUpdate {
    /// The complete imported set, replacing any previous one — together with
    /// every `FullPart` received since the last `Full` on this connection.
    Full(Vec<VpnRoute>),
    /// One route added or changed.
    Add(VpnRoute),
    /// One route no longer imported.
    Remove(IpNet),
    /// The leading part of a `Full` snapshot too large for one frame: the
    /// receiver stages it and publishes nothing until the closing `Full`.
    /// Appended (postcard indexes variants by position).
    FullPart(Vec<VpnRoute>),
}

/// Most weight one `PushVpnRoutes` frame carries, a route weighing its path
/// count plus one. A worst-case path (IPv6 PE and gateway, the longest RD
/// text, 28 labels) encodes to ~200 B, so a frame stays near 7 MiB, under
/// the 16 MiB `MAX_FRAME` (pinned by a test).
pub const VPN_PUSH_CHUNK: usize = 32768;

impl VpnRoute {
    /// Frame budget weight: one per path and 32 labels, plus one for the
    /// route itself.
    fn weight(&self) -> usize {
        let path = |p: &VpnPath| 1 + p.hop.labels.len() / 32;
        1 + self.paths.iter().map(path).sum::<usize>()
            + crate::bgp::attrs_weight(self.attrs.as_deref())
    }
}

impl VpnRouteUpdate {
    fn weight(&self) -> usize {
        match self {
            Self::Full(r) | Self::FullPart(r) => {
                r.iter().map(VpnRoute::weight).sum::<usize>().max(1)
            }
            Self::Add(r) => r.weight(),
            Self::Remove(_) => 1,
        }
    }

    /// Cuts one push into `PushVpnRoutes` frames of at most
    /// [`VPN_PUSH_CHUNK`] weight each, in order: a heavier `Full` becomes
    /// `FullPart`s closed by a `Full` holding the last chunk, so the receiver
    /// still swaps the whole set at once (see [`BgpRouteUpdate::frames`]).
    #[must_use]
    pub fn frames(updates: Vec<Self>) -> Vec<Vec<Self>> {
        let mut split = Vec::with_capacity(updates.len());
        for u in updates {
            match u {
                Self::Full(routes) => {
                    let (parts, last) =
                        crate::chunk::split_full(routes, VPN_PUSH_CHUNK, VpnRoute::weight);
                    split.extend(parts.into_iter().map(Self::FullPart));
                    split.push(Self::Full(last));
                }
                u => split.push(u),
            }
        }
        // Greedy packing of whole updates is `split_full` again.
        let (mut frames, last) = crate::chunk::split_full(split, VPN_PUSH_CHUNK, Self::weight);
        if !last.is_empty() {
            frames.push(last);
        }
        frames
    }
}

/// One answer of `RibRequest::ResolveNextHop`: how the table reaches an
/// address through its non-BGP routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedNextHop {
    /// The hops of the SR policy, or of the covering route; the address
    /// itself when it is on a directly connected prefix (on-link). `labels`
    /// is the transport stack: MPLS labels to push above the service label,
    /// or, for a query with a `srv6_sid`, every `SRv6` segment, that SID
    /// included. `interface_id` is `None` when the table does not know it
    /// (always for a `Connected` route): the kernel MPLS install (#581) must
    /// then find the device with its own route lookup in the underlay table.
    /// Empty only with `discard`.
    pub hops: Vec<NextHop>,
    /// The hop that takes over: the next candidate path of the policy, else
    /// the covering route. `None` without a policy.
    pub backup: Option<NextHop>,
    /// The policy is down and has `drop-upon-invalid`.
    pub discard: bool,
    /// The SR policy the next hop is steered onto (#2059).
    pub sr_policy: Option<String>,
    /// The covering route's source.
    pub source: RouteSourceKind,
}

/// One question of `RibRequest::ResolveNextHop`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NextHopQuery {
    /// What to reach: the BGP next hop, or the `SRv6` service SID.
    pub address: IpAddr,
    /// The colours of the path, which steer it onto an SR policy (#2059).
    pub colors: Vec<crate::SrColor>,
    /// The `SRv6` service SID of the path: the hops then lead to it, and a
    /// policy may also name its locator as the endpoint.
    pub srv6_sid: Option<std::net::Ipv6Addr>,
    /// The BGP next hop when `address` is a SID and the path has a colour: a
    /// policy may name it as the endpoint too.
    pub next_hop: Option<IpAddr>,
    /// A VPN next hop (#2072, RFC 4364 section 10 option c): the covering
    /// route may also be a BGP one with a label (any BGP one for a SID),
    /// whose own next hop resolves by the normal rule.
    pub vpn: bool,
}

impl From<IpAddr> for NextHopQuery {
    /// Without a colour or a service SID.
    fn from(address: IpAddr) -> Self {
        Self {
            address,
            colors: Vec::new(),
            srv6_sid: None,
            next_hop: None,
            vpn: false,
        }
    }
}

/// Messages sent from a client to a `nos-ribd` instance's IPC socket.
///
/// New variants must always be appended, never inserted — `postcard` encodes
/// enum variants by index, so reordering breaks wire compatibility with
/// already-built binaries.
#[derive(Debug, Serialize, Deserialize)]
pub enum RibRequest {
    /// Deprecated (#713): answered with `RibEvent::Error`; use
    /// `GetRoutesPage`. The slot stays because postcard indexes by position.
    GetRoutes,
    /// One-shot: longest-prefix-match lookup for one destination address.
    Lookup {
        /// Address to look up.
        addr: IpAddr,
    },
    /// One-shot: this table's Linux VRF interface name, if its driver has
    /// allocated/created one. The only cross-daemon consumer today is
    /// `nos-interfaced`'s Linux driver, resolving which device to enslave
    /// an interface into — see `docs/architecture/endpoint-broker.md`
    /// section for how it finds this instance's socket
    /// (`ServiceRef::RibTable`). No table name is carried on the request:
    /// which table you're asking about is implicit in which per-table
    /// `nos-ribd` socket you connected to, exactly like `GetRoutes`/
    /// `Lookup` above.
    GetVrfName,
    /// One-shot: this table's allocated kernel table id, if any — backs
    /// loopback kernel device naming (`lo<table_id>`) in `nos-interfaced`'s
    /// Linux driver. Symmetric to `GetVrfName`; no table name carried, same
    /// reasoning.
    GetTableId,
    /// Fire-and-forget, no reply — sent continuously by the owning
    /// `nos-bgpd` instance over one long-lived connection, mirroring
    /// `BgpRequest::RedistributeRoutes`'s pattern for the opposite
    /// direction. One or more updates from a single poll tick, batched
    /// into one message rather than one `PushBgpRoutes` per update — the
    /// receiving `nos-ribd` applies the whole batch to its in-memory `Rib`
    /// first, then touches the kernel once for the prefixes whose winning
    /// route actually changed, never once per update.
    PushBgpRoutes(Vec<BgpRouteUpdate>),
    /// Fire-and-forget, no reply — sent continuously by the owning
    /// `nos-ospfd` instance over one long-lived connection, the OSPF
    /// analogue of `PushBgpRoutes` above (its own SPF computation, not BGP
    /// best-path selection, is what changes here). `instance` is the pushing
    /// daemon's instance name: `nos-ribd` keeps one route set per
    /// `(daemon family, instance)`, so a `Full` replaces only that instance's
    /// routes (#1277).
    PushOspfRoutes {
        /// The OSPF instance name (`ospf_instance`/`ospfv3_instance`).
        instance: String,
        /// The batch, applied in order.
        updates: Vec<OspfRouteUpdate>,
    },
    /// One-shot: the IGP cost of every prefix whose best non-BGP candidate
    /// is known (`Static` = 0, `Ospf` = its SPF metric). BGP resolves each
    /// path's `NEXT_HOP` against this for decision step (d); `Bgp`-sourced
    /// routes are excluded so a next hop never resolves recursively.
    IgpCosts,
    /// Fire-and-forget, no reply, `nos-bgpd` only: every EVPN Type-5 route
    /// the underlay instance named by this table's `evpn.bgp_instance`
    /// received (`Full` on connect, then `Add`/`Remove`). Route-Target and
    /// VNI filtering is `nos-ribd`'s.
    PushEvpnRoutes(crate::fdb::EvpnUpdate),
    /// One-shot, `nos-bgpd` only: how many `Bgp`-sourced candidates this
    /// table still holds. A restarted `nos-bgpd` asks it once at startup:
    /// more than zero means its forwarding state survived (RFC 4724 §4.1),
    /// so it restarts gracefully (F bit, selection deferral).
    BgpRouteCount,
    /// One-shot, `nos-fdbd` only: this table's EVPN IP-VRF, for RFC 9135
    /// symmetric IRB (Label2 + Router's MAC on a domain's MAC+IP routes).
    GetEvpnIrb,
    /// Fire-and-forget, no reply, `nos-bgpd` only: the VPN routes the
    /// underlay instance named by this table's `vpn.bgp_instance` imports
    /// into it (`Full` on connect, then `Add`/`Remove`), stored as the `Vpn`
    /// source. Route-Target matching and best path are `nos-bgpd`'s.
    PushVpnRoutes(Vec<VpnRouteUpdate>),
    /// One-shot: resolves each address by longest-prefix match over this
    /// table's non-BGP candidates (`Bgp`/`Evpn`/`Vpn` never count, like
    /// `IgpCosts`), answered by `RibEvent::NextHops` in the same order.
    /// `nos-bgpd` asks its own (underlay) table for its VPN PE next hops.
    ResolveNextHop {
        /// The next hops to resolve.
        queries: Vec<NextHopQuery>,
    },
    /// One-shot: this table's VPN label (`show route`'s header), the
    /// explicit `vpn.label` or the one allocated; `None` without `vpn`.
    GetVpnLabel,
    /// One-shot: up to `limit` prefixes strictly after `after` (`None`: from
    /// the start), each with its full candidate list, in ascending CIDR
    /// order; answered by `RibEvent::RoutesPage` (#713). Keyset paging, no
    /// snapshot: a table that changes mid-walk never loops or repeats a
    /// prefix, but may skip or include a concurrent change. `nos-ribd`
    /// clamps `limit` to [`ROUTES_PAGE_MAX`] (0 means the maximum).
    GetRoutesPage {
        /// Cursor: the last prefix of the previous page.
        after: Option<IpNet>,
        /// Most prefixes wanted.
        limit: u32,
        /// Which prefixes (and candidates) to return (#1445); the cursor
        /// walks the filtered set.
        filter: RouteFilter,
    },
    /// Fire-and-forget, `nos-ospfd`/`nos-ospfv3d` only (#1165): the complete
    /// ILM set of one OSPF instance (segment routing), replacing its previous
    /// one. `instance` must equal the pusher's identity name, as for
    /// `PushOspfRoutes`. An instance's labels are removed from the kernel
    /// when it pushes an empty set or leaves the config.
    PushMplsRoutes {
        /// The OSPF instance name.
        instance: String,
        /// The whole ILM set.
        routes: Vec<IlmRoute>,
    },
    /// One-shot: this table's [`RibSummary`], answered by
    /// `RibEvent::Summary` (#1445). Appended (postcard indexes by position).
    GetSummary,
    /// Fire-and-forget, `nos-isisd` only: the SPF routes of one IS-IS
    /// instance, the IS-IS analogue of `PushOspfRoutes` (same
    /// `Full`-on-connect-then-incremental shape). `instance` must equal the
    /// pusher's identity name. Appended (postcard indexes by position).
    PushIsisRoutes {
        /// The IS-IS instance name.
        instance: String,
        /// The batch, applied in order.
        updates: Vec<IsisRouteUpdate>,
    },
    /// `nos-bgpd` only (#1819): allocate (or look up) one MPLS label per
    /// labeled route or VPN next hop this instance re-advertises; answered by
    /// `RibEvent::BgpLabels`. Labels are persisted and never reused while
    /// the key exists: a prefix's stays, a next hop's goes with the first
    /// `PushBgpMpls` that does not hold it. `instance` must equal the pusher's identity name.
    /// Appended (postcard indexes by position).
    AllocateBgpLabels {
        /// The BGP instance name.
        instance: String,
        /// The routes needing a label.
        keys: Vec<LabelKey>,
    },
    /// `nos-ribd` only (#1762, route leaking): this table's best routes
    /// (no `Leak` winner, no discard route), as `RibEvent::BestSnapshot`
    /// frames then `RibEvent::BestDelta`s. The subscriber never writes
    /// again. Appended (postcard indexes by position).
    SubscribeBest,
    /// Push subscription (`nos-mrouted`, #1827, and `nos-bgpd`, #2059):
    /// `RibEvent::RoutesChanged` after every change of this table's winning
    /// routes or SR policies, so RPF lookups and VPN next hops are redone.
    /// The subscriber never writes again. Appended.
    SubscribeRouteChanges,
    /// One-shot: the state of this table's SR policies, answered by
    /// `RibEvent::SrPolicies` (#2059). Appended (postcard indexes by
    /// position).
    GetSrPolicies,
    /// Fire-and-forget, `nos-bgpd` only (#2061): every candidate path it
    /// received in the SR Policy families and may use, replacing the ones
    /// before. On connect and at each change; a large set is cut by
    /// [`crate::BgpSrPath::frames`]. Appended.
    PushSrPolicies {
        /// More frames of the same set follow.
        more: bool,
        /// The paths.
        paths: Vec<crate::BgpSrPath>,
    },
    /// One-shot, `nos-bgpd` only (#2072): the complete ILM set of one BGP
    /// instance (labeled unicast and VPN next-hop-self) and what each
    /// directly connected eBGP peer may send, replacing the previous ones
    /// (with `partial`, added to them); answered by `RibEvent::BgpMpls` once the kernel has them, or by
    /// `Error` while `nos-ribd` cannot tell yet (its startup hold): the
    /// pusher keeps what it had and sends the set again. The gateway of a hop
    /// is the BGP next hop: `nos-ribd` resolves it and pushes the transport
    /// labels above the hop's. `instance` must equal the pusher's identity
    /// name. Appended.
    PushBgpMpls {
        /// The BGP instance name.
        instance: String,
        /// The ILM entries of labeled-unicast prefixes.
        prefixes: Vec<IlmRoute>,
        /// The ILM entries of VPN next hops, which may resolve through a
        /// labeled BGP route (`NextHopQuery::vpn`). A `LabelKey::NextHop`
        /// label absent here is released.
        next_hops: Vec<IlmRoute>,
        /// The label guards (RFC 4364 section 10 b, section 13.1).
        guards: Vec<LabelGuard>,
        /// The pusher restarted and does not know its whole set yet: entries
        /// and guarded labels are added or updated, none is removed and no
        /// label released, until the first push without it.
        partial: bool,
    },
    /// Fire-and-forget, `nos-dhcpcd` only (#2068): every route of the v4
    /// lease of one link of this table, replacing the ones before; empty
    /// without a lease. On connect, and at each change. Appended.
    PushDhcpRoutes {
        /// The link as the config names it (`eth1`, `eth1.100`, `bond1.100`).
        interface: String,
        /// The kernel device of it: the routes leave over this one.
        device: String,
        /// The whole set.
        routes: Vec<crate::DhcpRoute>,
    },
}

/// The labels one directly connected eBGP peer was given: any other labeled
/// packet that enters on its link is dropped (#2072).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelGuard {
    /// The peer's address; only one on a connected prefix of the table (or
    /// with an `interface_id`) has a link to guard.
    pub peer: IpAddr,
    /// The ifindex of a link-local `peer`.
    pub interface_id: Option<u32>,
    /// The labels it may use, sorted.
    pub labels: Vec<u32>,
}

/// One best route a table offers for leaking (`RibRequest::SubscribeBest`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BestRoute {
    /// The prefix.
    pub prefix: IpNet,
    /// The winner's tag, if any.
    pub tag: Option<u32>,
}

/// Most routes one `BestSnapshot`/`BestDelta` frame carries: a route
/// encodes to at most ~25 bytes, far under the 16 MiB `MAX_FRAME`.
pub const BEST_CHUNK: usize = 100_000;

/// What a label of ours stands for in BGP: the key of its allocation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LabelKey {
    /// A labeled-unicast route we re-advertise.
    Prefix(IpNet),
    /// A received VPN (next hop, label stack) we re-advertise with ourselves
    /// as the next hop (#2072).
    NextHop(IpAddr, Vec<u32>),
}

/// Most prefixes `nos-ribd` returns in one `RoutesPage`, and the default
/// page size of `show route` and `GET /v1/routes/{table}`.
pub const ROUTES_PAGE_MAX: u32 = 1000;

/// Reply to `GetEvpnIrb`: what a MAC+IP route needs to be symmetric.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvpnIrb {
    /// L3 VNI of the IP-VRF (RFC 9135), if any.
    pub l3_vni: u32,
    /// The IP-VRF's Router's MAC (`brv<l3-vni>`'s address).
    pub router_mac: [u8; 6],
    /// The IP-VRF's export Route Targets, as extended communities.
    pub route_targets_export: Vec<u64>,
}

/// Messages sent from a `nos-ribd` instance to a client.
#[derive(Debug, Serialize, Deserialize)]
pub enum RibEvent {
    /// Unused since #713 (`GetRoutes` is gone); the slot stays for the
    /// wire indexes.
    Routes(Vec<PrefixRoutes>),
    /// Reply to `Lookup` when a covering prefix exists.
    Match(PrefixRoutes),
    /// Reply to `Lookup` when no configured prefix covers the address (no
    /// default route).
    NoMatch,
    /// A human-readable error message from the daemon.
    Error(String),
    /// Reply to `GetVrfName`. `None` if no VRF has been allocated/created
    /// yet (or the running driver never backs a table with a real VRF at
    /// all, e.g. a no-op driver) — a normal, expected transient state, not
    /// an error.
    VrfName(Option<String>),
    /// Reply to `GetTableId`. `None` under the same conditions as
    /// `VrfName(None)` — normal/transient, never an error.
    TableId(Option<u32>),
    /// Reply to `IgpCosts`.
    IgpCosts(Vec<(IpNet, u32)>),
    /// Reply to `BgpRouteCount`.
    BgpRouteCount(u32),
    /// Reply to `GetEvpnIrb`. `None` until the IP-VRF is up (an L3 VNI, its
    /// VTEP and the Router's MAC known; never with `--driver noop`).
    EvpnIrb(Option<EvpnIrb>),
    /// Reply to `ResolveNextHop`, one entry per address (`None`:
    /// unresolvable).
    NextHops(Vec<Option<ResolvedNextHop>>),
    /// Reply to `GetVpnLabel`.
    VpnLabel(Option<u32>),
    /// Reply to `GetRoutesPage`: up to `limit` prefixes (fewer when the
    /// reply hit its byte budget) in ascending CIDR order. `next` is the last
    /// prefix returned, to pass back as `after`; `None` on the last page.
    RoutesPage {
        /// The page, ascending CIDR order.
        routes: Vec<PrefixRoutes>,
        /// Cursor for the next page; `None` on the last.
        next: Option<IpNet>,
    },
    /// Reply to `GetSummary`.
    Summary(RibSummary),
    /// Reply to `AllocateBgpLabels`: one label per requested key.
    BgpLabels(Vec<(LabelKey, u32)>),
    /// `SubscribeBest`: part of the current best set; the set is whole
    /// once a frame has `last` (then it replaces what the subscriber had).
    BestSnapshot {
        /// Up to [`BEST_CHUNK`] routes.
        routes: Vec<BestRoute>,
        /// The closing frame of the snapshot.
        last: bool,
    },
    /// `SubscribeBest`: what changed since the previous frame.
    BestDelta {
        /// New or changed routes.
        upserts: Vec<BestRoute>,
        /// Prefixes no longer offered.
        removes: Vec<IpNet>,
    },
    /// Push to a `SubscribeRouteChanges` subscriber: the prefixes whose
    /// winning route changed; empty (at once after subscribing, after a full
    /// apply, or after a lag) means anything may have changed. Appended.
    RoutesChanged(Vec<IpNet>),
    /// Reply to `GetSrPolicies`. Appended.
    SrPolicies(crate::SrPolicies),
    /// Reply to `PushBgpMpls`: what the kernel does not have. Appended.
    BgpMpls {
        /// Labels whose next hop does not resolve, or that the kernel refused.
        failed: Vec<u32>,
        /// Peers whose guard is not in place: they must get no label.
        unguarded: Vec<IpAddr>,
    },
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use tokio_util::codec::Encoder;

    use super::*;
    use crate::codec::{IpcCodec, MAX_FRAME};

    #[test]
    fn tag_wire_fields_round_trip() {
        let mut b = route(1);
        b.tag = Some(7);
        let mut o = ospf_route(1, 1);
        o.tag = Some(9);
        let r = crate::RedistributedRoute {
            attrs: None,
            prefix: b.prefix,
            gateway: IpAddr::from([10, 0, 0, 1]),
            tag: Some(11),
        };
        assert_eq!(
            postcard::from_bytes::<BgpRoute>(&postcard::to_allocvec(&b).unwrap()).unwrap(),
            b
        );
        assert_eq!(
            postcard::from_bytes::<OspfRoute>(&postcard::to_allocvec(&o).unwrap()).unwrap(),
            o
        );
        assert_eq!(
            postcard::from_bytes::<crate::RedistributedRoute>(&postcard::to_allocvec(&r).unwrap())
                .unwrap(),
            r
        );
    }

    fn route(i: u32) -> BgpRoute {
        BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            next_hop_colors: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: IpNet::new(IpAddr::from(i.to_be_bytes()), 32).unwrap(),
            next_hops: vec![IpAddr::from([10, 0, 0, 1])],
            backup_next_hop: None,
            discard: false,
            metric: None,
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: Vec::new(),
        }
    }

    fn routes(n: u32) -> Vec<BgpRoute> {
        (0..n).map(route).collect()
    }

    fn shape(frames: &[Vec<BgpRouteUpdate>]) -> Vec<Vec<(char, usize)>> {
        frames
            .iter()
            .map(|f| {
                f.iter()
                    .map(|u| match u {
                        BgpRouteUpdate::Full(r) => ('F', r.len()),
                        BgpRouteUpdate::FullPart(r) => ('P', r.len()),
                        BgpRouteUpdate::Add(_) => ('A', 1),
                        BgpRouteUpdate::Remove(_) => ('R', 1),
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn srv6_segments_round_trip_through_the_labels() {
        let a: Ipv6Addr = "fcbb:bb00:2:3::".parse().unwrap();
        let b: Ipv6Addr = "fc00:0:4:e064::".parse().unwrap();
        for segments in [vec![a], vec![a, b]] {
            let labels = srv6_labels(&segments);
            assert_eq!(labels.len(), 1 + 4 * segments.len());
            assert_eq!(srv6_sid_of(&labels), Some(a));
            assert_eq!(srv6_segments_of(&labels), Some(segments));
        }
        for bad in [&[16001][..], &[SRV6_LABEL_MARK], &[SRV6_LABEL_MARK, 1, 2]] {
            assert_eq!(srv6_segments_of(bad), None);
        }
    }

    #[test]
    fn colours_weigh_in_a_push_frame() {
        let mut r = route(1);
        assert_eq!(r.weight(), 1);
        r.next_hop_colors = vec![vec![crate::SrColor { color: 1, co: 0 }; 512]];
        assert_eq!(r.weight(), 3);
        let f = BgpRouteUpdate::frames(vec![BgpRouteUpdate::Full(vec![r; 1000])]);
        assert_eq!(shape(&f), [vec![('P', 682)], vec![('F', 318)]]);
    }

    #[test]
    fn small_pushes_stay_one_frame() {
        let f = BgpRouteUpdate::frames(vec![BgpRouteUpdate::Full(vec![])]);
        assert_eq!(shape(&f), [vec![('F', 0)]]);
        let f = BgpRouteUpdate::frames(vec![BgpRouteUpdate::Full(routes(2048))]);
        assert_eq!(shape(&f), [vec![('F', 2048)]]);
        assert_eq!(BgpRouteUpdate::frames(vec![]).len(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "large chunked RIB full, ~25 s under the interpreter")]
    fn a_large_full_becomes_parts_closed_by_a_full_in_order() {
        let all = routes(5000);
        let f = BgpRouteUpdate::frames(vec![BgpRouteUpdate::Full(all.clone())]);
        assert_eq!(
            shape(&f),
            [vec![('P', 2048)], vec![('P', 2048)], vec![('F', 904)]]
        );
        let rejoined: Vec<BgpRoute> = f
            .into_iter()
            .flatten()
            .flat_map(|u| match u {
                BgpRouteUpdate::Full(r) | BgpRouteUpdate::FullPart(r) => r,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(rejoined, all);
        let f = BgpRouteUpdate::frames(vec![BgpRouteUpdate::Full(routes(4096))]);
        assert_eq!(shape(&f), [vec![('P', 2048)], vec![('F', 2048)]]);
    }

    #[test]
    fn incremental_updates_are_cut_by_route_count() {
        let mut u: Vec<_> = routes(4000).into_iter().map(BgpRouteUpdate::Add).collect();
        u.push(BgpRouteUpdate::Remove(route(9).prefix));
        let f = BgpRouteUpdate::frames(u);
        assert_eq!(f.iter().map(Vec::len).collect::<Vec<_>>(), [2048, 1953]);
        // A full chunk does not share its frame with a following update.
        let f = BgpRouteUpdate::frames(vec![
            BgpRouteUpdate::Full(routes(2048)),
            BgpRouteUpdate::Add(route(1)),
        ]);
        assert_eq!(shape(&f), [vec![('F', 2048)], vec![('A', 1)]]);
    }

    /// The worst case `BGP_PUSH_CHUNK` is sized for still fits one frame.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "serialises a full chunk, minutes under the interpreter"
    )]
    fn a_chunk_of_worst_case_routes_fits_max_frame() {
        let v6 = |i: u16| IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, i, i, i, i, i, i));
        let worst = BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: IpNet::new(v6(1), 128).unwrap(),
            next_hops: (0..255).map(v6).collect(),
            backup_next_hop: Some(v6(999)),
            discard: false,
            metric: Some(u32::MAX),
            interfaces: std::collections::BTreeMap::new(),
            next_hop_colors: vec![
                vec![crate::SrColor {
                    color: u32::MAX,
                    co: 3
                }];
                255
            ],
            next_hop_labels: Vec::new(),
        };
        let frame =
            RibRequest::PushBgpRoutes(vec![BgpRouteUpdate::Full(vec![worst; BGP_PUSH_CHUNK])]);
        let len = postcard::to_allocvec(&frame).unwrap().len();
        assert!(len < MAX_FRAME, "{len} bytes");
        let mut buf = bytes::BytesMut::new();
        IpcCodec::<RibRequest>::default()
            .encode(frame, &mut buf)
            .unwrap();
    }

    #[test]
    fn route_entry_attributes_round_trip_and_default_in_json() {
        let e = RouteEntry {
            leaked_from: None,
            sr_policy: Vec::new(),
            weights: Vec::new(),
            gateways: vec![IpAddr::from([10, 0, 0, 1])],
            source: RouteSourceKind::Ospf,
            backup: None,
            discard: false,
            evpn: None,
            backup_tunnel: false,
            mpls_labels: vec![vec![]],
            vpn: vec![],
            blackhole: false,
            metric: Some(20),
            preference: 110,
            age_secs: 7,
            interfaces: vec![Some("eth0.5".into())],
            installed: true,
            tag: None,
            backup_labels: Vec::new(),
        };
        let bytes = postcard::to_allocvec(&e).unwrap();
        assert_eq!(postcard::from_bytes::<RouteEntry>(&bytes).unwrap(), e);
        let mut j = serde_json::to_value(&e).unwrap();
        assert_eq!(serde_json::from_value::<RouteEntry>(j.clone()).unwrap(), e);
        for k in [
            "metric",
            "preference",
            "age_secs",
            "interfaces",
            "installed",
            "tag",
        ] {
            j.as_object_mut().unwrap().remove(k);
        }
        let old: RouteEntry = serde_json::from_value(j).unwrap();
        assert_eq!(
            (old.metric, old.preference, old.installed),
            (None, 0, false)
        );
    }

    fn vpn_route(i: u32, paths: usize) -> VpnRoute {
        let path = VpnPath {
            srv6_sid: None,
            pe_next_hop: IpAddr::from([192, 0, 2, 1]),
            rd: "65001:1".into(),
            hop: NextHop {
                gateway: IpAddr::from([10, 0, 0, 1]),
                interface_id: Some(3),
                labels: vec![100],
                weight: None,
            },
        };
        VpnRoute {
            attrs: None,
            prefix: IpNet::new(IpAddr::from(i.to_be_bytes()), 32).unwrap(),
            paths: vec![path; paths],
            backup: None,
            discard: false,
            sr_policy: Vec::new(),
        }
    }

    fn vpn_shape(frames: &[Vec<VpnRouteUpdate>]) -> Vec<Vec<(char, usize)>> {
        frames
            .iter()
            .map(|f| {
                f.iter()
                    .map(|u| match u {
                        VpnRouteUpdate::Full(r) => ('F', r.len()),
                        VpnRouteUpdate::FullPart(r) => ('P', r.len()),
                        VpnRouteUpdate::Add(_) => ('A', 1),
                        VpnRouteUpdate::Remove(_) => ('R', 1),
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "tens of thousands of routes, minutes under the interpreter"
    )]
    fn vpn_frames_weigh_paths_plus_one_per_route() {
        // Small pushes stay one frame; nothing is no frame.
        assert_eq!(VpnRouteUpdate::frames(vec![]).len(), 0);
        let f = VpnRouteUpdate::frames(vec![VpnRouteUpdate::Full(vec![])]);
        assert_eq!(vpn_shape(&f), [vec![('F', 0)]]);
        // 16384 single-path routes weigh exactly VPN_PUSH_CHUNK.
        let fits: Vec<_> = (0..16384).map(|i| vpn_route(i, 1)).collect();
        let f = VpnRouteUpdate::frames(vec![VpnRouteUpdate::Full(fits)]);
        assert_eq!(vpn_shape(&f), [vec![('F', 16384)]]);

        // A heavier Full: parts closed by a Full, in order, rejoined whole.
        let all: Vec<_> = (0..20000).map(|i| vpn_route(i, 3)).collect();
        let f = VpnRouteUpdate::frames(vec![VpnRouteUpdate::Full(all.clone())]);
        assert_eq!(
            vpn_shape(&f),
            [vec![('P', 8192)], vec![('P', 8192)], vec![('F', 3616)]]
        );
        let rejoined: Vec<VpnRoute> = f
            .into_iter()
            .flatten()
            .flat_map(|u| match u {
                VpnRouteUpdate::Full(r) | VpnRouteUpdate::FullPart(r) => r,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(rejoined, all);

        // Add (paths + 1) and Remove (1) are packed by weight.
        let mut u: Vec<_> = (0..11000)
            .map(|i| VpnRouteUpdate::Add(vpn_route(i, 2)))
            .collect();
        u.push(VpnRouteUpdate::Remove(vpn_route(1, 1).prefix));
        let f = VpnRouteUpdate::frames(u);
        assert_eq!(f.iter().map(Vec::len).collect::<Vec<_>>(), [10922, 79]);
    }

    /// The worst case `VPN_PUSH_CHUNK` is sized for still fits one frame.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "serialises a full chunk, minutes under the interpreter"
    )]
    fn a_chunk_of_worst_case_vpn_routes_fits_max_frame() {
        let v6 = |i: u16| IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, i, i, i, i, i, i));
        let path = VpnPath {
            srv6_sid: None,
            pe_next_hop: v6(1),
            rd: "4294967295:65535".into(),
            hop: NextHop {
                gateway: v6(2),
                interface_id: Some(u32::MAX),
                labels: vec![0x000F_FFFF; 31],
                weight: Some(u32::MAX),
            },
        };
        // One route of VPN_PUSH_CHUNK - 1 paths weighs exactly the budget.
        let worst = VpnRoute {
            attrs: None,
            prefix: IpNet::new(v6(3), 128).unwrap(),
            paths: vec![path; VPN_PUSH_CHUNK - 1],
            backup: None,
            discard: false,
            sr_policy: Vec::new(),
        };
        let f = VpnRouteUpdate::frames(vec![VpnRouteUpdate::Full(vec![worst])]);
        assert_eq!(f.len(), 1);
        let frame = RibRequest::PushVpnRoutes(f.into_iter().next().unwrap());
        let len = postcard::to_allocvec(&frame).unwrap().len();
        assert!(len < MAX_FRAME, "{len} bytes");
        let mut buf = bytes::BytesMut::new();
        IpcCodec::<RibRequest>::default()
            .encode(frame, &mut buf)
            .unwrap();
    }

    fn ospf_route(i: u32, hops: usize) -> OspfRoute {
        OspfRoute {
            tag: None,
            class: None,
            prefix: IpNet::new(IpAddr::from(i.to_be_bytes()), 32).unwrap(),
            next_hops: vec![(IpAddr::from([10, 0, 0, 1]), None); hops],
            backup_next_hop: None,
            backup_interface_id: None,
            metric: 10,
            discard: false,
            backup_tunnel: None,
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        }
    }

    fn ospf_shape(frames: &[Vec<OspfRouteUpdate>]) -> Vec<Vec<(char, usize)>> {
        frames
            .iter()
            .map(|f| {
                f.iter()
                    .map(|u| match u {
                        OspfRouteUpdate::Full(r) => ('F', r.len()),
                        OspfRouteUpdate::FullPart(r) => ('P', r.len()),
                        OspfRouteUpdate::Add(_) => ('A', 1),
                        OspfRouteUpdate::Remove(_) => ('R', 1),
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn ospf_frames_weigh_next_hops_plus_one_per_route() {
        let frames = |u, chunk| OspfRouteUpdate::frames_with(u, chunk);
        // Small pushes stay one frame; nothing is no frame.
        assert_eq!(frames(vec![], 10).len(), 0);
        let f = frames(vec![OspfRouteUpdate::Full(vec![])], 10);
        assert_eq!(ospf_shape(&f), [vec![('F', 0)]]);
        // 5 single-hop routes weigh exactly the chunk.
        let fits: Vec<_> = (0..5).map(|i| ospf_route(i, 1)).collect();
        let f = frames(vec![OspfRouteUpdate::Full(fits)], 10);
        assert_eq!(ospf_shape(&f), [vec![('F', 5)]]);

        // A heavier Full: parts closed by a Full, in order, rejoined whole.
        let all: Vec<_> = (0..12).map(|i| ospf_route(i, 2)).collect();
        let f = frames(vec![OspfRouteUpdate::Full(all.clone())], 10);
        assert_eq!(
            ospf_shape(&f),
            [
                vec![('P', 3)],
                vec![('P', 3)],
                vec![('P', 3)],
                vec![('F', 3)]
            ]
        );
        let rejoined: Vec<OspfRoute> = f
            .into_iter()
            .flatten()
            .flat_map(|u| match u {
                OspfRouteUpdate::Full(r) | OspfRouteUpdate::FullPart(r) => r,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(rejoined, all);

        // Add (hops + 1) and Remove (1) are packed by weight.
        let mut u: Vec<_> = (0..7)
            .map(|i| OspfRouteUpdate::Add(ospf_route(i, 2)))
            .collect();
        u.push(OspfRouteUpdate::Remove(ospf_route(1, 1).prefix));
        let f = frames(u, 10);
        assert_eq!(f.iter().map(Vec::len).collect::<Vec<_>>(), [3, 3, 2]);
    }

    #[test]
    fn ospf_push_chunk_reads_the_env_hook() {
        assert_eq!(parse_chunk(None), OSPF_PUSH_CHUNK);
        assert_eq!(parse_chunk(Some("junk")), OSPF_PUSH_CHUNK);
        assert_eq!(parse_chunk(Some("0")), OSPF_PUSH_CHUNK);
        assert_eq!(parse_chunk(Some(" 64 ")), 64);
    }

    /// The worst cases `OSPF_PUSH_CHUNK` is sized for still fit one frame:
    /// the densest bytes per weight unit (hop-less routes, every optional
    /// field IPv6/maxed) and one route of `OSPF_PUSH_CHUNK - 1` ECMP hops.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "serialises a full chunk, minutes under the interpreter"
    )]
    fn a_chunk_of_worst_case_ospf_routes_fits_max_frame() {
        let v6 = |i: u16| IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, i, i, i, i, i, i));
        let worst = |hops: usize| OspfRoute {
            tag: None,
            class: None,
            prefix: IpNet::new(v6(1), 128).unwrap(),
            next_hops: vec![(v6(2), Some(u32::MAX)); hops],
            backup_next_hop: Some(v6(3)),
            backup_interface_id: Some(u32::MAX),
            metric: u32::MAX,
            discard: true,
            backup_tunnel: Some(v6(4)),
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        };
        for routes in [
            vec![worst(0); OSPF_PUSH_CHUNK],
            vec![worst(OSPF_PUSH_CHUNK - 1)],
        ] {
            let f =
                OspfRouteUpdate::frames_with(vec![OspfRouteUpdate::Full(routes)], OSPF_PUSH_CHUNK);
            assert_eq!(f.len(), 1);
            let frame = RibRequest::PushOspfRoutes {
                instance: "i".into(),
                updates: f.into_iter().next().unwrap(),
            };
            let len = postcard::to_allocvec(&frame).unwrap().len();
            assert!(len < MAX_FRAME, "{len} bytes");
            let mut buf = bytes::BytesMut::new();
            IpcCodec::<RibRequest>::default()
                .encode(frame, &mut buf)
                .unwrap();
        }
    }

    /// Back-compat (#1165): `PushMplsRoutes` is appended after every older
    /// variant, and an `OspfRoute` round-trips its label stacks.
    #[test]
    fn mpls_push_and_labelled_ospf_route_round_trip() {
        let hop = |labels: Vec<u32>| NextHop {
            weight: None,
            gateway: "10.0.0.2".parse().unwrap(),
            interface_id: Some(3),
            labels,
        };
        let req = RibRequest::PushMplsRoutes {
            instance: "o1".into(),
            routes: vec![
                IlmRoute {
                    label: 16001,
                    hops: vec![hop(vec![16002])],
                    sid: None,
                },
                IlmRoute {
                    label: 16002,
                    hops: vec![],
                    sid: None,
                },
            ],
        };
        let bytes = postcard::to_allocvec(&req).unwrap();
        // GetRoutesPage was the last variant: the new one is the next index.
        let last = postcard::to_allocvec(&RibRequest::GetRoutesPage {
            after: None,
            limit: 0,
            filter: RouteFilter::default(),
        })
        .unwrap()[0];
        assert_eq!(bytes[0], last + 1);
        let RibRequest::PushMplsRoutes { routes, .. } = postcard::from_bytes(&bytes).unwrap()
        else {
            panic!()
        };
        assert_eq!(routes[0].hops[0].labels, vec![16002]);

        let mut r = ospf_route(1, 2);
        let plain = r.weight();
        r.next_hop_labels = vec![vec![16001, 16002], vec![]];
        assert_eq!(r.weight(), plain + 2);
        let back: OspfRoute = postcard::from_bytes(&postcard::to_allocvec(&r).unwrap()).unwrap();
        assert_eq!(back, r);
        r.class = Some(crate::ospf::RoutePathClass::External2);
        let back: OspfRoute = postcard::from_bytes(&postcard::to_allocvec(&r).unwrap()).unwrap();
        assert_eq!(back.class, Some(crate::ospf::RoutePathClass::External2));
        let mut b = route(1);
        b.ibgp = true;
        let back: BgpRoute = postcard::from_bytes(&postcard::to_allocvec(&b).unwrap()).unwrap();
        assert!(back.ibgp);
    }

    /// `GetSummary`/`Summary` are appended after the previous last variants
    /// (#1445), and `RouteSourceKind` parses what it prints.
    #[test]
    fn summary_variants_are_last_and_sources_parse() {
        let idx = |v: &RibRequest| postcard::to_allocvec(v).unwrap()[0];
        let mpls = RibRequest::PushMplsRoutes {
            instance: String::new(),
            routes: vec![],
        };
        assert_eq!(idx(&RibRequest::GetSummary), idx(&mpls) + 1);
        let sum = RibSummary {
            table: "rt1".into(),
            vrf: None,
            kernel_table: Some(100),
            ipv4_prefixes: 1,
            ipv6_prefixes: 0,
            sources: vec![],
        };
        let page = RibEvent::RoutesPage {
            routes: vec![],
            next: None,
        };
        let i = |e: &RibEvent| postcard::to_allocvec(e).unwrap()[0];
        assert_eq!(i(&RibEvent::Summary(sum)), i(&page) + 1);
        for k in RouteSourceKind::ALL {
            assert_eq!(k.to_string().parse::<RouteSourceKind>(), Ok(k));
        }
        assert!("nope"
            .parse::<RouteSourceKind>()
            .unwrap_err()
            .contains("bgp"));
    }

    #[test]
    fn isis_updates_chunk_and_round_trip() {
        let route = |i: u8| IsisRoute {
            prefix: format!("10.0.{i}.0/24").parse().unwrap(),
            next_hops: vec![("10.9.9.1".parse().unwrap(), Some(2))],
            metric: 20,
            level: crate::isis::IsisLevel::L2,
            external: false,
            up_down: false,
            tag: None,
            next_hop_labels: vec![],
            backup_next_hop: None,
            backup_interface_id: None,
            backup_tunnel: None,
            backup_next_hop_labels: vec![],
        };
        let all: Vec<_> = (0..10).map(route).collect();
        let frames = IsisRouteUpdate::frames_with(vec![IsisRouteUpdate::Full(all.clone())], 6);
        assert!(frames.len() > 1);
        let mut joined = Vec::new();
        for f in &frames {
            for u in f {
                if let IsisRouteUpdate::Full(r) | IsisRouteUpdate::FullPart(r) = u {
                    joined.extend(r.clone());
                }
            }
        }
        assert_eq!(joined, all);
        let req = RibRequest::PushIsisRoutes {
            instance: "i".into(),
            updates: vec![IsisRouteUpdate::Add(route(1))],
        };
        let bytes = postcard::to_allocvec(&req).unwrap();
        assert!(matches!(
            postcard::from_bytes::<RibRequest>(&bytes).unwrap(),
            RibRequest::PushIsisRoutes { .. }
        ));
    }
}
