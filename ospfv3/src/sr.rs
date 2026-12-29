//! Segment routing for `OSPFv3` (RFC 8666, #1815) and its flexible algorithms
//! (RFC 9350, RFC 8920 as an RFC 8362 sub-TLV): the received state (`SrDb`),
//! the per-next-hop labels of SPF routes, the flexible-algorithm routes the
//! ILM is built from, and what this router originates. The byte codec, the
//! stack rule and the FAD pruning are `nos_ospf_common::sr`, shared with
//! `nos-ospfd`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::Ipv6Net;
use nos_ospf_common::sr::{
    self, AdjSid, Fad, LinkAttrs, PrefixSid, RouterInfoSr, ADJ_SID_FLAG_B, EXPLICIT_NULL_V6,
    PREFIX_SID_FLAG_E, PREFIX_SID_FLAG_NP, SR_ALGO_SPF, V3,
};

use crate::link::{LinkConfig, LinkStatus};
use crate::lsa::{self, Lsa, LsaBody, RouterLsaLink};
use crate::spf::{PathClass, RouteEntry, Topology, Vertex};
use crate::srv6;

/// One Prefix-SID's flags and index as configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SidCfg {
    pub index: u32,
    pub no_php: bool,
    pub explicit_null: bool,
}

/// One configured host prefix with its SPF SID and its flexible-algorithm SIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixCfg {
    pub prefix: Ipv6Net,
    pub spf: SidCfg,
    pub flex: Vec<(u8, SidCfg)>,
}

/// What `Ospfv3Instance.segment_routing` resolves to (`set_sr`, every resync).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SrSettings {
    /// `None`: segment routing is off.
    pub srgb: Option<(u32, u32)>,
    pub prefix_sids: Vec<PrefixCfg>,
    pub flex: Vec<nos_proto::FlexAlgorithm>,
    /// The RFC 8920 content of each attach point's profile.
    pub link_attrs: HashMap<String, LinkAttrs>,
    /// TI-LFA (#2060) and each attach point's shared risk link groups for it.
    pub ti_lfa: Option<nos_proto::TiLfaMode>,
    pub srlg: HashMap<String, Vec<u32>>,
}

/// The FAD (RFC 9350 §5.1) of one configured flexible algorithm.
fn flex_fad(a: &nos_proto::FlexAlgorithm) -> Fad {
    Fad {
        algorithm: a.id,
        metric_type: match a.metric_type {
            nos_proto::FlexMetricType::Igp => sr::FAD_METRIC_IGP,
            nos_proto::FlexMetricType::Delay => sr::FAD_METRIC_DELAY,
            nos_proto::FlexMetricType::Te => sr::FAD_METRIC_TE,
        },
        calc_type: 0,
        priority: a.priority(),
        exclude: sr::groups_to_words(&a.exclude_admin_groups),
        include_any: sr::groups_to_words(&a.include_any_admin_groups),
        include_all: sr::groups_to_words(&a.include_all_admin_groups),
        flags: Vec::new(),
        unsupported: false,
    }
}

impl SrSettings {
    pub fn enabled(&self) -> bool {
        self.srgb.is_some()
    }

    /// The configured flexible-algorithm numbers.
    pub fn algorithms(&self) -> Vec<u8> {
        self.flex.iter().map(|a| a.id).collect()
    }

    /// The definitions this router advertises.
    fn fads(&self) -> Vec<Fad> {
        self.flex
            .iter()
            .filter(|a| a.advertise_definition)
            .map(flex_fad)
            .collect()
    }

    /// The configured flexible algorithms this router announces in the area
    /// of `lsas`: those whose winning definition it supports (RFC 9350 §5.3:
    /// without one it must not take part). Its own definitions count before
    /// they are in the LSDB.
    pub fn announced_algorithms(&self, root: Ipv4Addr, lsas: &[Arc<Lsa>]) -> Vec<u8> {
        if self.flex.is_empty() {
            return Vec::new();
        }
        let mut db = SrDb::from_lsas(lsas);
        db.fads.insert(root, self.fads());
        let mut near = crate::spf::reachable_routers(root, lsas);
        near.insert(root);
        let mut algos = self.algorithms();
        algos.retain(|&a| db.select_fad(&near, a).is_ok());
        algos
    }

    /// This router's RI LSA body: capabilities, then the SR TLVs with the
    /// flexible `algorithms` it announces. `None` while segment routing is off.
    pub fn ri_body(&self, capabilities: u32, algorithms: &[u8]) -> Option<Vec<u8>> {
        let srgb = self.srgb?;
        let mut buf = Vec::new();
        sr::put_tlv(&mut buf, 1, &capabilities.to_be_bytes());
        sr::encode_sr_tlvs(&mut buf, srgb, algorithms, &self.fads());
        Some(buf)
    }

    fn config_of(&self, prefix: &Ipv6Net) -> Option<&PrefixCfg> {
        self.srgb?;
        self.prefix_sids.iter().find(|p| p.prefix == prefix.trunc())
    }

    /// The Prefix-SID sub-TLVs of a prefix this router advertises: the SPF
    /// SID, then one per flexible algorithm. Empty without a configured SID.
    pub fn prefix_sid_tlvs(&self, prefix: &Ipv6Net) -> Vec<u8> {
        let Some(p) = self.config_of(prefix) else {
            return Vec::new();
        };
        let mut v = sr::encode_prefix_sid(
            V3,
            SR_ALGO_SPF,
            p.spf.index,
            p.spf.no_php,
            p.spf.explicit_null,
        );
        for (algo, f) in &p.flex {
            v.extend(sr::encode_prefix_sid(
                V3,
                *algo,
                f.index,
                f.no_php,
                f.explicit_null,
            ));
        }
        v
    }

    /// This router's own SIDs the ILM needs an egress entry for: the SPF SIDs
    /// and those of an algorithm it takes part in.
    pub fn own_sids(&self, participating: &[u8]) -> Vec<PrefixSid> {
        let mk = |algorithm, f: &SidCfg| PrefixSid {
            flags: sid_flags(*f),
            algorithm,
            value: f.index,
            absolute: false,
        };
        self.prefix_sids
            .iter()
            .flat_map(|p| {
                std::iter::once(mk(SR_ALGO_SPF, &p.spf)).chain(
                    p.flex
                        .iter()
                        .filter(|(a, _)| participating.contains(a))
                        .map(|(a, f)| mk(*a, f)),
                )
            })
            .collect()
    }
}

fn sid_flags(f: SidCfg) -> u8 {
    (if f.no_php { PREFIX_SID_FLAG_NP } else { 0 })
        | (if f.explicit_null {
            PREFIX_SID_FLAG_E
        } else {
            0
        })
}

/// One adjacency with its dynamic Adj-SID label (RFC 8666 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adjacency {
    pub interface_id: u32,
    pub neighbor: Ipv4Addr,
    /// A LAN Adj-SID (names the neighbour).
    pub lan: bool,
    /// The neighbour's link-local address: where the pop entry sends.
    pub gateway: Ipv6Addr,
    pub label: u32,
}

/// Labels per `(interface id, neighbour router id)`.
pub type AdjLabels = nos_ospf_common::sr::AdjLabels<(u32, Ipv4Addr)>;

/// Every fully adjacent neighbour of the links `router_links` (the
/// Router-LSA's own link entries, so the two always agree) with its label.
pub fn adjacencies(
    pairs: &[(LinkConfig, LinkStatus)],
    router_links: impl Fn(&(LinkConfig, LinkStatus)) -> Vec<RouterLsaLink>,
    labels: &mut AdjLabels,
) -> Vec<Adjacency> {
    let mut out = Vec::new();
    for pair in pairs {
        let (cfg, status) = pair;
        if cfg.virtual_link.is_some() {
            continue;
        }
        for l in router_links(pair) {
            let members: Vec<(Ipv4Addr, bool)> = match l.link_type {
                lsa::LINK_TYPE_POINT_TO_POINT => vec![(l.neighbor_router_id, false)],
                lsa::LINK_TYPE_TRANSIT_NETWORK => status
                    .neighbors
                    .iter()
                    .filter(|(_, n)| n.state == crate::neighbor::NeighborState::Full)
                    .map(|(id, _)| (*id, true))
                    .collect(),
                _ => continue,
            };
            for (neighbor, lan) in members {
                let (Some(n), Some(label)) = (
                    status.neighbors.get(&neighbor),
                    labels.label((cfg.interface_id, neighbor)),
                ) else {
                    continue;
                };
                out.push(Adjacency {
                    interface_id: cfg.interface_id,
                    neighbor,
                    lan,
                    gateway: n.address,
                    label,
                });
            }
        }
    }
    out.sort_by_key(|a| (a.interface_id, a.neighbor));
    out.dedup();
    out
}

/// The Router-Link TLV sub-TLVs of link entry `l`: its Adj-SIDs (plain on a
/// point-to-point entry, one LAN Adj-SID per neighbour on a transit one) and
/// the flexible-algorithm ASLA of its attach point.
pub fn link_sub_tlvs(
    l: &RouterLsaLink,
    attach_point: &str,
    adjs: &[Adjacency],
    settings: &SrSettings,
) -> Vec<u8> {
    let mut v = Vec::new();
    for a in adjs.iter().filter(|a| {
        a.interface_id == l.interface_id && (a.lan || a.neighbor == l.neighbor_router_id)
    }) {
        v.extend(sr::encode_adj_sid(
            V3,
            a.label,
            0,
            false,
            a.lan.then_some(a.neighbor),
        ));
    }
    if let Some(attrs) = settings
        .link_attrs
        .get(attach_point)
        .filter(|a| !a.is_empty())
    {
        v.extend(sr::encode_asla(V3, attrs));
    }
    v
}

/// The Adj-SID pops of the ILM, one per adjacency.
pub fn adj_ilm(adjs: &[Adjacency]) -> Vec<nos_proto::IlmRoute> {
    adjs.iter()
        .map(|a| nos_proto::IlmRoute {
            label: a.label,
            hops: vec![nos_proto::NextHop {
                weight: None,
                gateway: a.gateway.into(),
                interface_id: Some(a.interface_id),
                labels: Vec::new(),
            }],
            sid: None,
        })
        .collect()
}

/// One area's received segment routing state (RFC 8666), decoded from its
/// LSAs: the LSDB is the store, so it is always current.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SrDb {
    /// Router to its first SRGB range `(first label, size)`. `ponytail:` only
    /// the first range is used.
    pub srgb: HashMap<Ipv4Addr, (u32, u32)>,
    /// `(advertising router, prefix, algorithm)` to its Prefix-SID.
    pub prefix_sids: HashMap<(Ipv4Addr, Ipv6Net, u8), PrefixSid>,
    /// Router to the SR-Algorithms it advertises.
    pub algorithms: HashMap<Ipv4Addr, Vec<u8>>,
    /// Router to its flexible algorithm definitions.
    pub fads: HashMap<Ipv4Addr, Vec<Fad>>,
    /// `(router, interface id)` to its flexible-algorithm ASLA (RFC 8920).
    pub link_attrs: HashMap<(Ipv4Addr, u32), LinkAttrs>,
    /// The neighbour (on a transit link: the DR) of each link in `link_attrs`.
    pub link_neighbors: HashMap<(Ipv4Addr, u32), Ipv4Addr>,
    /// Router to the Adj-SIDs it advertises, each with its link's neighbour
    /// interface id and neighbour (on a transit link: the DR's).
    pub adj_sids: HashMap<Ipv4Addr, Vec<(u32, Ipv4Addr, AdjSid)>>,
    /// The routers with the `SRv6` Capabilities TLV (RFC 9513).
    pub srv6: Vec<Ipv4Addr>,
    /// Every Locator TLV with its router.
    pub locators: Vec<(Ipv4Addr, srv6::Locator)>,
    /// Every End.X and LAN End.X SID: router, the link's neighbour, SID.
    pub end_xs: Vec<(Ipv4Addr, Ipv4Addr, srv6::EndX)>,
}

impl SrDb {
    pub fn from_lsas(lsas: &[Arc<Lsa>]) -> Self {
        let mut db = SrDb {
            locators: srv6::parse_locators(lsas),
            ..Default::default()
        };
        for l in lsas.iter().filter(|l| l.header.age < lsa::MAX_AGE) {
            let router = l.header.advertising_router;
            let mut put = |prefix: &Ipv6Net, sub_tlvs: &[u8]| {
                for sid in sr::decode_prefix_sids(V3, sub_tlvs) {
                    db.prefix_sids
                        .entry((router, prefix.trunc(), sid.algorithm))
                        .or_insert(sid);
                }
            };
            match &l.body {
                LsaBody::Opaque(b) if l.header.lsa_type == lsa::LSA_TYPE_ROUTER_INFO => {
                    if srv6::has_capabilities(b) {
                        db.srv6.push(router);
                    }
                    if let Some(RouterInfoSr {
                        algorithms,
                        srgb,
                        fads,
                    }) = sr::decode_sr_tlvs(b)
                    {
                        if let Some(&r) = srgb.first() {
                            db.srgb.insert(router, r);
                        }
                        db.algorithms.insert(router, algorithms);
                        db.fads.insert(router, fads);
                    }
                }
                LsaBody::IntraAreaPrefix(p) => {
                    for e in &p.prefixes {
                        put(&e.prefix, &e.sub_tlvs);
                    }
                }
                LsaBody::InterAreaPrefix(p) => put(&p.prefix, &p.sub_tlvs),
                LsaBody::AsExternal(e) => put(&e.prefix, &e.sub_tlvs),
                LsaBody::Router(r) => {
                    for link in &r.links {
                        db.end_xs.extend(
                            srv6::end_xs(&link.sub_tlvs)
                                .into_iter()
                                .map(|x| (router, link.neighbor_router_id, x)),
                        );
                        let attrs = sr::decode_aslas(V3, &link.sub_tlvs);
                        if !attrs.is_empty() {
                            let key = (router, link.interface_id);
                            db.link_attrs.insert(key, attrs);
                            db.link_neighbors.insert(key, link.neighbor_router_id);
                        }
                        for sid in sr::decode_adj_sids(V3, &link.sub_tlvs) {
                            db.adj_sids.entry(router).or_default().push((
                                link.neighbor_interface_id,
                                link.neighbor_router_id,
                                sid,
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        db
    }

    pub fn prefix_sid(
        &self,
        router: Ipv4Addr,
        prefix: Ipv6Net,
        algorithm: u8,
    ) -> Option<PrefixSid> {
        self.prefix_sids
            .get(&(router, prefix.trunc(), algorithm))
            .copied()
    }

    /// The label a packet for `sid` carries toward `router`'s SRGB.
    pub fn label_in(&self, router: Ipv4Addr, sid: &PrefixSid) -> Option<u32> {
        sr::label_in(self.srgb.get(&router).copied(), sid)
    }

    /// The SID of `algorithm` for `prefix` some other router advertises (the
    /// lowest router id when several do), for an ABR's copy (RFC 8666 §8).
    pub fn any_sid(&self, prefix: Ipv6Net, algorithm: u8) -> Option<PrefixSid> {
        self.prefix_sids
            .iter()
            .filter(|((_, p, a), _)| *p == prefix.trunc() && *a == algorithm)
            .min_by_key(|((r, _, _), _)| *r)
            .map(|(_, s)| *s)
    }

    /// The algorithms present in the database for `prefix`.
    pub fn algorithms_of(&self, prefix: Ipv6Net) -> Vec<u8> {
        let mut a: Vec<u8> = self
            .prefix_sids
            .keys()
            .filter(|(_, p, _)| *p == prefix.trunc())
            .map(|(_, _, a)| *a)
            .collect();
        a.sort_unstable();
        a.dedup();
        a
    }

    /// The FAD the area uses for `algo` (`nos_spf::flex::select_fad`), among
    /// the originators in `reachable`. `Err`: why this router must not take part.
    pub fn select_fad<S: std::hash::BuildHasher>(
        &self,
        reachable: &HashSet<Ipv4Addr, S>,
        algo: u8,
    ) -> Result<(Ipv4Addr, Fad), &'static str> {
        nos_spf::flex::select_fad(self.all_fads(), |r| reachable.contains(&r), algo)
    }

    /// The router whose FAD wins for `algo`, supported or not.
    pub fn winning_fad<S: std::hash::BuildHasher>(
        &self,
        reachable: &HashSet<Ipv4Addr, S>,
        algo: u8,
    ) -> Option<Ipv4Addr> {
        nos_spf::flex::winning_fad(self.all_fads(), |r| reachable.contains(&r), algo)
            .map(|(r, _)| r)
    }

    fn all_fads(&self) -> impl Iterator<Item = (Ipv4Addr, &Fad)> {
        self.fads
            .iter()
            .flat_map(|(r, f)| f.iter().map(|f| (*r, f)))
    }

    /// Each router's Node-SID for a TI-LFA segment: the Prefix-SID of its
    /// lowest /128, plain (no NP or E flag, which would keep the label for
    /// the router itself). `ponytail:` one Node-SID per router.
    fn node_sids(&self) -> HashMap<Ipv4Addr, PrefixSid> {
        let mut lowest: BTreeMap<(Ipv4Addr, Ipv6Net), PrefixSid> = BTreeMap::new();
        for (&(r, p, a), &sid) in &self.prefix_sids {
            if p.prefix_len() == 128 && a == SR_ALGO_SPF {
                lowest.insert((r, p), sid);
            }
        }
        let mut out = HashMap::new();
        for ((r, _), sid) in lowest {
            out.entry(r).or_insert(sid);
        }
        out.retain(|_, sid| sid.flags & (PREFIX_SID_FLAG_NP | PREFIX_SID_FLAG_E) == 0);
        out
    }

    /// The absolute label of the Adj-SID (B clear, RFC 9855 §9) `from`
    /// advertises toward router `to`: over a point-to-point link, or over the
    /// transit network `lan`, `(DR, its interface id)`, where the plain
    /// Adj-SID is the one toward the DR (RFC 8666 §7.2).
    fn adj_label(&self, from: Ipv4Addr, to: Ipv4Addr, lan: Option<(Ipv4Addr, u32)>) -> Option<u32> {
        self.adj_sids
            .get(&from)?
            .iter()
            .filter(|(ifid, id, sid)| {
                let same = match lan {
                    None => *id == to && sid.neighbor.is_none(),
                    Some((dr, dr_if)) => {
                        (*id, *ifid) == (dr, dr_if)
                            && (sid.neighbor == Some(to) || (dr == to && sid.neighbor.is_none()))
                    }
                };
                same && sid.absolute && sid.flags & ADJ_SID_FLAG_B == 0
            })
            .map(|(_, _, sid)| sid.value)
            .min()
    }
}

/// TI-LFA (#2060, RFC 9855) for every intra-area route with one next hop and
/// a Prefix-SID, as `nos-ospfd`'s: `nos_spf::ti_lfa::Planner` finds the
/// post-convergence repair and its labels, which override a plain LFA; with
/// none found the route keeps it. The backup is the link-local address and
/// ifindex of the repair's first hop.
///
/// `ponytail:` ingress protection, algorithm 0 only, a Node-SID is a router's
/// lowest /128 SID without NP/E.
#[allow(clippy::implicit_hasher, reason = "plain std maps")]
pub(crate) fn ti_lfas(
    root: Ipv4Addr,
    topo: &Topology,
    sr: &SrDb,
    mode: nos_proto::TiLfaMode,
    ctx: &crate::spf::Context,
    out: &mut HashMap<(Ipv6Addr, u8), RouteEntry>,
) {
    use nos_spf::ti_lfa::{Budget, Labels, Planner, RootLink};
    let Some(&root_idx) = topo.index.get(&Vertex::Router(root)) else {
        return;
    };
    if sr.prefix_sids.is_empty() {
        return;
    }
    let node_sids = sr.node_sids();
    let node = |at: usize, v: usize| match (topo.ids[at], topo.ids[v]) {
        (Vertex::Router(at), Vertex::Router(v)) => sr.label_in(at, node_sids.get(&v)?),
        _ => None,
    };
    let adj = |from: usize, via: Option<usize>, to: usize| {
        let (Vertex::Router(f), Vertex::Router(t)) = (topo.ids[from], topo.ids[to]) else {
            return None;
        };
        let lan = match via.map(|v| topo.ids[v]) {
            None => None,
            Some(Vertex::Network((dr, key))) => Some((dr, lsa::key_to_interface_id(key))),
            Some(Vertex::Router(_)) => return None,
        };
        sr.adj_label(f, t, lan)
    };
    let sids = Labels {
        node: &node,
        adj: &adj,
    };
    let links = topo
        .root_edges
        .iter()
        .map(|e| RootLink {
            lan: e.lan,
            srlg: ctx
                .srlg
                .iter()
                .find(|(i, _)| *i == e.hop.1)
                .map_or_default(|(_, g)| g.clone()),
        })
        .collect();
    let own = Budget::default();
    let mut planner = Planner::new(
        &topo.graph,
        root_idx,
        links,
        mode == nos_proto::TiLfaMode::Node,
        ctx.budget.unwrap_or(&own),
    );
    // In a fixed order: when the budget ends, the same routes keep a repair at
    // every run.
    let mut routes: Vec<&mut RouteEntry> = out.values_mut().collect();
    routes.sort_unstable_by_key(|r| r.prefix);
    for route in routes {
        if route.class != PathClass::Intra || route.sid.is_none() {
            continue;
        }
        let ([hop], Some(&dest)) = (&route.next_hops[..], topo.index.get(&route.egress)) else {
            continue;
        };
        if planner.primary(dest).map(|e| topo.root_edges[e].hop) != Some(*hop) {
            continue;
        }
        let Some(plan) = planner.plan(dest, true, &sids) else {
            tracing::debug!(prefix = %route.prefix, "ti-lfa no repair");
            continue;
        };
        let (via, ifindex) = topo.root_edges[plan.edge].hop;
        tracing::debug!(prefix = %route.prefix, %via, ifindex, labels = ?plan.labels, protect = ?plan.protects, "ti-lfa backup");
        route.backup_next_hop = Some(via);
        route.backup_interface_id = Some(ifindex);
        route.backup_labels = plan.labels;
    }
}

/// The ABR/ASBR copy of a Prefix-SID (RFC 8666 §8): the same index, NP set,
/// E clear, one sub-TLV per algorithm found.
pub fn copied_sid_tlvs(db: &SrDb, prefix: Ipv6Net) -> Vec<u8> {
    let mut v = Vec::new();
    for algo in db.algorithms_of(prefix) {
        if let Some(sid) = db.any_sid(prefix, algo)
            && !sid.absolute
        {
            v.extend(sr::encode_prefix_sid_raw(
                V3,
                algo,
                (sid.flags | PREFIX_SID_FLAG_NP) & !PREFIX_SID_FLAG_E,
                sid.value,
            ));
        }
    }
    v
}

/// The router at the other end of a next hop, found through the link-local
/// address its Link-LSA advertises. `ponytail:` link-local addresses are
/// unique per link, not per router: two neighbours of ours sharing one
/// address on different links would confuse this; the kernel's EUI-64 ones do
/// not clash.
#[allow(clippy::implicit_hasher, reason = "plain std maps")]
pub fn neighbor_of(
    hop: Ipv6Addr,
    root: Ipv4Addr,
    links: &HashMap<(Ipv4Addr, Ipv4Addr), Ipv6Addr>,
) -> Option<Ipv4Addr> {
    links
        .iter()
        .filter(|((adv, _), a)| **a == hop && *adv != root)
        .map(|((adv, _), _)| *adv)
        .min()
}

/// RFC 8660 per-next-hop labels for every route whose destination router
/// advertised a SPF-algorithm Prefix-SID: toward next hop `N` the label is
/// `N`'s SRGB base plus the index. When `N` is the destination itself the
/// stack is empty (PHP), unless NP asks to keep the label or E for explicit
/// null. A hop whose neighbour has no usable SRGB stays plain IP. Covers
/// intra-area, inter-area (the ABR's copy) and external (the ASBR's) routes.
#[allow(clippy::implicit_hasher, reason = "plain std maps")]
pub fn attach_labels(
    root: Ipv4Addr,
    links: &HashMap<(Ipv4Addr, Ipv4Addr), Ipv6Addr>,
    sr: &SrDb,
    out: &mut HashMap<(Ipv6Addr, u8), RouteEntry>,
) {
    if sr.prefix_sids.is_empty() {
        return;
    }
    for route in out.values_mut() {
        let Vertex::Router(owner) = route.egress else {
            continue;
        };
        let Some(sid) = sr.prefix_sid(owner, route.prefix, SR_ALGO_SPF) else {
            continue;
        };
        for &hop in &route.next_hops.clone() {
            let Some(n) = neighbor_of(hop.0, root, links) else {
                continue;
            };
            if let Some(stack) = sr::hop_stack(
                n == owner,
                sid.flags,
                sr.label_in(n, &sid),
                EXPLICIT_NULL_V6,
            ) {
                route.labels.insert(hop, stack);
                route.sid = Some(sid);
                // An ABR's or ASBR's copy: the owner is not `owner`.
                route.sid_srgb = matches!(route.class, PathClass::Intra)
                    .then(|| sr.srgb.get(&owner).copied())
                    .flatten();
            }
        }
    }
}

/// RFC 9350 §13/§14 for one area: the paths of the flexible algorithm of `fad`
/// over the [`Topology`] pruned by it, and one pseudo route per Prefix-SID of
/// the algorithm whose router is reachable. These feed the ILM only, never an
/// IP route. The second list is the IP routes: one per `SRv6` locator of the
/// algorithm (RFC 9513 section 5), intra-area only.
///
/// `ponytail:` a Prefix-SID is trusted without checking that its router
/// advertises the prefix; no FAPM/FAAM, no SRLG, no backup per algorithm.
pub fn compute_flex(
    root: Ipv4Addr,
    lsas: &[Arc<Lsa>],
    db: &SrDb,
    fad: &Fad,
) -> (Vec<RouteEntry>, Vec<RouteEntry>) {
    let live: Vec<Arc<Lsa>> = lsas
        .iter()
        .filter(|l| l.header.age < lsa::MAX_AGE)
        .cloned()
        .collect();
    let (routers, networks, link_locals) = crate::spf::routers_networks_links(&live);
    let topo = Topology::new(root, &routers, &networks, &link_locals, Some((fad, db)));
    let Some(&root_idx) = topo.index.get(&Vertex::Router(root)) else {
        return (Vec::new(), Vec::new());
    };
    let spf = nos_spf::compute(&topo.graph, root_idx);
    let mut out = Vec::new();
    for (&(owner, prefix, a), &sid) in &db.prefix_sids {
        if a != fad.algorithm || owner == root {
            continue;
        }
        let Some(&oi) = topo.index.get(&Vertex::Router(owner)) else {
            continue;
        };
        let Some(dist) = spf.distance(oi) else {
            continue;
        };
        let mut labels = BTreeMap::new();
        for e in spf.first_hops(oi).iter().map(|&h| &topo.root_edges[h]) {
            let stack = sr::hop_stack(
                e.neighbour == owner,
                sid.flags,
                db.label_in(e.neighbour, &sid),
                EXPLICIT_NULL_V6,
            );
            if let Some(stack) = stack {
                labels.insert(e.hop, stack);
            }
        }
        if labels.is_empty() {
            continue;
        }
        let mut r = RouteEntry::new(
            prefix,
            labels.keys().copied().collect(),
            u32::try_from(dist).unwrap_or(u32::MAX),
            Vertex::Router(owner),
        );
        r.class = PathClass::Intra;
        r.labels = labels;
        r.sid = Some(sid);
        r.sid_srgb = db.srgb.get(&owner).copied();
        out.push(r);
    }
    out.sort_by_key(|r| r.prefix);
    let mut locators = HashMap::new();
    for (owner, l) in &db.locators {
        if l.algorithm != fad.algorithm
            || l.route_type != srv6::RT_INTRA
            || l.metric == srv6::METRIC_UNREACHABLE
            || *owner == root
        {
            continue;
        }
        let Some((oi, dist)) = topo
            .index
            .get(&Vertex::Router(*owner))
            .and_then(|&oi| Some((oi, spf.distance(oi)?)))
        else {
            continue;
        };
        let hops: Vec<_> = spf
            .first_hops(oi)
            .iter()
            .map(|&h| topo.root_edges[h].hop)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if hops.is_empty() {
            continue;
        }
        let metric = u32::try_from(dist + u64::from(l.metric)).unwrap_or(u32::MAX);
        let r = RouteEntry::new(l.prefix, hops, metric, Vertex::Router(*owner));
        crate::spf::insert_best(&mut locators, crate::spf::prefix_key(l.prefix), r);
    }
    let mut locators: Vec<RouteEntry> = locators.into_values().collect();
    locators.sort_by_key(|r| r.prefix);
    (out, locators)
}

/// The Prefix-SID behind each label of `routes` (#2059). An index alone names
/// one: an absolute SID has no meaning in another SRGB. The block is the
/// owner's, ours when the owner advertises none here.
fn ilm_sids(srgb: Option<(u32, u32)>, routes: &[RouteEntry]) -> HashMap<u32, nos_proto::IlmSid> {
    let mut out = HashMap::new();
    for r in routes {
        let (Some(sid), Some(ours)) = (r.sid.filter(|s| !s.absolute), srgb) else {
            continue;
        };
        if let Some(label) = sr::label_in(srgb, &sid) {
            out.entry(label).or_insert(nos_proto::IlmSid {
                prefix: r.prefix.into(),
                algorithm: sid.algorithm,
                index: sid.value,
                srgb: r.sid_srgb.unwrap_or(ours),
            });
        }
    }
    out
}

/// The local ILM for `routes` (SPF-algorithm routes and flexible-algorithm
/// ones): a swap or PHP pop per Prefix-SID route and an egress entry per own
/// SID, keyed by label. `srgb` is this router's own block.
pub fn ilm_routes(
    srgb: Option<(u32, u32)>,
    own: &[PrefixSid],
    routes: &[RouteEntry],
) -> Vec<nos_proto::IlmRoute> {
    let hops = routes.iter().filter_map(|r| {
        let sid = r.sid?;
        let hops: Vec<nos_proto::NextHop> = r
            .labels
            .iter()
            .map(|(&(gw, ifid), stack)| nos_proto::NextHop {
                weight: None,
                gateway: gw.into(),
                interface_id: Some(ifid),
                labels: stack.clone(),
            })
            .collect();
        Some((sid, hops))
    });
    let sids = ilm_sids(srgb, routes);
    sr::build_ilm(srgb, own, hops)
        .into_iter()
        .map(|(label, hops)| nos_proto::IlmRoute {
            label,
            hops,
            sid: sids.get(&label).copied(),
        })
        .collect()
}

/// `show ospfv3 segment-routing`: the SRGBs, Prefix-SIDs, Adj-SIDs, algorithms
/// and flexible algorithm definitions, one `SrDb` per area with the routers
/// reachable in it.
pub fn summary<S: std::hash::BuildHasher>(
    dbs: &[(SrDb, HashSet<Ipv4Addr, S>)],
) -> nos_proto::Ospfv3SrSummary {
    let mut out = nos_proto::Ospfv3SrSummary::default();
    for (db, near) in dbs {
        let six = &mut out.srv6;
        six.routers
            .extend(db.srv6.iter().map(|r| nos_proto::Srv6RouterSummary {
                router: r.to_string(),
                level: None,
            }));
        for (r, l) in &db.locators {
            six.locators.push(nos_proto::Srv6LocatorSummary {
                router: r.to_string(),
                level: None,
                prefix: l.prefix.to_string(),
                algorithm: l.algorithm,
                metric: l.metric,
            });
            six.sids
                .extend(l.end_sid.map(|sid| nos_proto::Srv6SidSummary {
                    router: r.to_string(),
                    level: None,
                    algorithm: l.algorithm,
                    neighbor: None,
                    sid,
                }));
        }
        six.sids
            .extend(db.end_xs.iter().map(|(r, n, x)| nos_proto::Srv6SidSummary {
                router: r.to_string(),
                level: None,
                algorithm: x.algorithm,
                neighbor: Some(x.neighbor.unwrap_or(*n).to_string()),
                sid: x.sid,
            }));
        out.srgb.extend(
            db.srgb
                .iter()
                .map(|(&router, &(base, size))| nos_proto::SrSrgb { router, base, size }),
        );
        for (&(router, net, algorithm), &sid) in &db.prefix_sids {
            let label = db.label_in(router, &sid);
            if algorithm == SR_ALGO_SPF {
                out.prefix_sids.push(nos_proto::Ospfv3SrPrefixSid {
                    router,
                    prefix: net.addr(),
                    prefix_len: net.prefix_len(),
                    value: sid.value,
                    absolute: sid.absolute,
                    label,
                });
            } else {
                out.flex_sids.push(nos_proto::Ospfv3SrFlexSid {
                    router,
                    algorithm,
                    prefix: net.addr(),
                    prefix_len: net.prefix_len(),
                    value: sid.value,
                    absolute: sid.absolute,
                    label,
                });
            }
        }
        out.algorithms.extend(
            db.algorithms
                .iter()
                .map(|(&router, a)| nos_proto::SrAlgorithms {
                    router,
                    algorithms: a.clone(),
                }),
        );
        let winners: BTreeMap<u8, Ipv4Addr> = (128..=255u8)
            .filter_map(|a| Some((a, db.winning_fad(near, a)?)))
            .collect();
        for (&router, fads) in &db.fads {
            out.flex_definitions
                .extend(fads.iter().map(|f| nos_proto::SrFlexDefinition {
                    router,
                    algorithm: f.algorithm,
                    metric_type: f.metric_type,
                    priority: f.priority,
                    exclude_admin_groups: sr::words_to_groups(&f.exclude),
                    include_any_admin_groups: sr::words_to_groups(&f.include_any),
                    include_all_admin_groups: sr::words_to_groups(&f.include_all),
                    winning: winners.get(&f.algorithm) == Some(&router),
                }));
        }
        out.link_attributes
            .extend(
                db.link_attrs
                    .iter()
                    .map(|(key, a)| nos_proto::SrLinkAttributes {
                        router: key.0,
                        link_id: db.link_neighbors.get(key).copied().unwrap_or(key.0),
                        local: key.1.to_string(),
                        admin_groups: sr::words_to_groups(&a.admin_groups),
                        te_metric: a.te_metric,
                        min_delay_us: a.delay.map(|d| d.0),
                        max_delay_us: a.delay.map(|d| d.1),
                    }),
            );
        for (&router, sids) in &db.adj_sids {
            out.adj_sids.extend(
                sids.iter()
                    .filter(|(_, _, s)| s.flags & ADJ_SID_FLAG_B == 0)
                    .map(|&(_, neighbor_id, s)| nos_proto::SrAdjSid {
                        router,
                        neighbor: s.neighbor,
                        link_id: neighbor_id,
                        label: s.value,
                    }),
            );
        }
    }
    out.srv6.routers.sort();
    out.srv6.routers.dedup();
    out.srv6.locators.sort();
    out.srv6.locators.dedup();
    out.srv6.sids.sort_by(|a, b| {
        (&a.router, a.sid.sid, &a.neighbor).cmp(&(&b.router, b.sid.sid, &b.neighbor))
    });
    out.srv6.sids.dedup();
    out.algorithms.sort_by_key(|s| s.router);
    out.algorithms.dedup();
    out.flex_definitions
        .sort_by_key(|s| (s.algorithm, s.router));
    out.flex_definitions.dedup();
    out.flex_sids
        .sort_by_key(|s| (s.router, s.algorithm, s.prefix));
    out.flex_sids.dedup();
    out.srgb.sort_by_key(|s| (s.router, s.base));
    out.srgb.dedup();
    out.prefix_sids
        .sort_by_key(|s| (s.router, s.prefix, s.prefix_len));
    out.prefix_sids.dedup();
    out.adj_sids.sort_by_key(|s| (s.router, s.link_id, s.label));
    out.link_attributes.sort();
    out.link_attributes.dedup();
    out.adj_sids.dedup();
    out
}
