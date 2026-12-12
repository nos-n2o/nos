//! Segment routing for `OSPFv3` (RFC 8666, #1815) and its flexible algorithms
//! (RFC 9350, RFC 8920 as an RFC 8362 sub-TLV): the received state (`SrDb`),
//! the per-next-hop labels of SPF routes, the flexible-algorithm routes the
//! ILM is built from, and what this router originates. The byte codec, the
//! stack rule and the FAD pruning are `nos_ospf_common::sr`, shared with
//! `nos-ospfd`.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::Ipv6Net;
use nos_ospf_common::sr::{
    self, AdjSid, Fad, LinkAttrs, PrefixSid, RouterInfoSr, ADJ_SID_FLAG_B, EXPLICIT_NULL_V6,
    PREFIX_SID_FLAG_E, PREFIX_SID_FLAG_NP, SR_ALGO_SPF, V3,
};

use crate::link::{LinkConfig, LinkStatus};
use crate::lsa::{self, Lsa, LsaBody, RouterLsaLink};
use crate::spf::{PathClass, RouteEntry, Vertex};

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
        srlg: false,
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

    /// This router's RI LSA body: capabilities, then the SR TLVs. `None`
    /// while segment routing is off.
    pub fn ri_body(&self, capabilities: u32) -> Option<Vec<u8>> {
        let srgb = self.srgb?;
        let mut buf = Vec::new();
        sr::put_tlv(&mut buf, 1, &capabilities.to_be_bytes());
        let fads: Vec<Fad> = self
            .flex
            .iter()
            .filter(|a| a.advertise_definition)
            .map(flex_fad)
            .collect();
        sr::encode_sr_tlvs(&mut buf, srgb, &self.algorithms(), &fads);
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
    /// Router to the Adj-SIDs it advertises: `(interface id, neighbour, sid)`.
    pub adj_sids: HashMap<Ipv4Addr, Vec<(u32, Ipv4Addr, AdjSid)>>,
}

impl SrDb {
    pub fn from_lsas(lsas: &[Arc<Lsa>]) -> Self {
        let mut db = SrDb::default();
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
                        let attrs = sr::decode_aslas(V3, &link.sub_tlvs);
                        if !attrs.is_empty() {
                            db.link_attrs.insert((router, link.interface_id), attrs);
                        }
                        for sid in sr::decode_adj_sids(V3, &link.sub_tlvs) {
                            db.adj_sids.entry(router).or_default().push((
                                link.interface_id,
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

    pub fn select_fad(&self, algo: u8) -> Result<(Ipv4Addr, Fad), &'static str> {
        sr::select_fad(&self.algorithms, &self.fads, algo)
    }

    pub fn select_fad_any(&self, algo: u8) -> Option<Ipv4Addr> {
        sr::select_fad_any(&self.algorithms, &self.fads, algo)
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
            }
        }
    }
}

/// RFC 9350 §13/§14 for one area: the flexible algorithm `algo` computed from
/// the pruned graph (admin groups, routers that do not advertise `algo`, a
/// metric the link has no value for), over point-to-point links only, and one
/// pseudo route per Prefix-SID of `algo` whose router is reachable. These
/// feed the ILM only, never an IP route.
///
/// `ponytail:` point-to-point links only; a link end's own ASLA decides for
/// that direction and both directions must pass; a Prefix-SID is trusted
/// without checking that its router advertises the prefix; no FAPM/FAAM, no
/// SRLG, no backup per algorithm.
pub fn compute_flex(
    root: Ipv4Addr,
    lsas: &[Arc<Lsa>],
    db: &SrDb,
    algo: u8,
    fad: &Fad,
) -> Vec<RouteEntry> {
    let live: Vec<Arc<Lsa>> = lsas
        .iter()
        .filter(|l| l.header.age < lsa::MAX_AGE)
        .cloned()
        .collect();
    let (routers, _networks, link_locals) = crate::spf::routers_networks_links(&live);
    let mut members: Vec<Ipv4Addr> = routers
        .keys()
        .filter(|r| db.algorithms.get(r).is_some_and(|a| a.contains(&algo)))
        .copied()
        .collect();
    members.sort_unstable();
    let Some(root_idx) = members.iter().position(|r| *r == root) else {
        return Vec::new();
    };
    let index: HashMap<Ipv4Addr, usize> =
        members.iter().enumerate().map(|(i, &r)| (r, i)).collect();
    let mut g = nos_spf::Graph::new();
    for _ in &members {
        g.add_vertex(nos_spf::Vertex {
            transit_allowed: true,
        });
    }
    // Root's edges in the order they were added: (neighbour, its link-local
    // address, root's ifindex).
    let mut root_heads: Vec<(Ipv4Addr, Ipv6Addr, u32)> = Vec::new();
    for (i, &r) in members.iter().enumerate() {
        for l in routers[&r]
            .links
            .iter()
            .filter(|l| l.link_type == lsa::LINK_TYPE_POINT_TO_POINT)
        {
            let Some(&j) = index.get(&l.neighbor_router_id) else {
                continue;
            };
            let Some(back) = routers[&l.neighbor_router_id].links.iter().find(|b| {
                b.link_type == lsa::LINK_TYPE_POINT_TO_POINT
                    && b.neighbor_router_id == r
                    && b.interface_id == l.neighbor_interface_id
            }) else {
                continue;
            };
            let end = |router: Ipv4Addr, interface_id: u32| {
                db.link_attrs
                    .get(&(router, interface_id))
                    .cloned()
                    .unwrap_or_default()
            };
            let here = end(r, l.interface_id);
            let there = end(l.neighbor_router_id, back.interface_id);
            let usable = sr::fad_admits(fad, &here)
                && sr::fad_admits(fad, &there)
                && l.metric != 0xFFFF
                && back.metric != 0xFFFF;
            let Some(metric) = sr::fad_metric(fad, u32::from(l.metric), &here) else {
                continue;
            };
            g.add_edge_with(
                i,
                nos_spf::Edge {
                    to: j,
                    metric,
                    usable,
                },
            );
            if i == root_idx {
                let Some(&gw) = link_locals.get(&(
                    l.neighbor_router_id,
                    lsa::interface_id_key(l.neighbor_interface_id),
                )) else {
                    // No Link-LSA yet: keep the edge, with no usable gateway.
                    root_heads.push((l.neighbor_router_id, Ipv6Addr::UNSPECIFIED, l.interface_id));
                    continue;
                };
                root_heads.push((l.neighbor_router_id, gw, l.interface_id));
            }
        }
    }
    let spf = nos_spf::compute(&g, root_idx);
    let mut out = Vec::new();
    for (&(owner, prefix, a), &sid) in &db.prefix_sids {
        let Some(&oi) = index.get(&owner) else {
            continue;
        };
        if a != algo || owner == root {
            continue;
        }
        let Some(dist) = spf.distance(oi) else {
            continue;
        };
        let mut hops: Vec<(Ipv6Addr, u32)> = Vec::new();
        let mut labels = BTreeMap::new();
        for &h in spf.first_hops(oi) {
            let Some(&(n, gw, ifid)) = root_heads.get(h) else {
                continue;
            };
            if gw.is_unspecified() {
                continue;
            }
            let Some(stack) = sr::hop_stack(
                n == owner,
                sid.flags,
                db.label_in(n, &sid),
                EXPLICIT_NULL_V6,
            ) else {
                continue;
            };
            hops.push((gw, ifid));
            labels.insert((gw, ifid), stack);
        }
        hops.sort_unstable();
        hops.dedup();
        if hops.is_empty() {
            continue;
        }
        let mut r = RouteEntry::new(
            prefix,
            hops,
            u32::try_from(dist).unwrap_or(u32::MAX),
            Vertex::Router(owner),
        );
        r.class = PathClass::Intra;
        r.labels = labels;
        r.sid = Some(sid);
        out.push(r);
    }
    out.sort_by_key(|r| r.prefix);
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
    sr::build_ilm(srgb, own, hops)
        .into_iter()
        .map(|(label, hops)| nos_proto::IlmRoute { label, hops })
        .collect()
}

/// `show ospfv3 segment-routing`: the SRGBs, Prefix-SIDs, Adj-SIDs, algorithms
/// and flexible algorithm definitions in `stores` (one `SrDb` per area).
pub fn summary(dbs: &[SrDb]) -> nos_proto::Ospfv3SrSummary {
    let mut out = nos_proto::Ospfv3SrSummary::default();
    for db in dbs {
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
            .filter_map(|a| Some((a, db.select_fad_any(a)?)))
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
    out.adj_sids.dedup();
    out
}
