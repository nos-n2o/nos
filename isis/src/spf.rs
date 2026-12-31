//! The IS-IS decision process (ISO 10589 section 7.2, RFC 1195, RFC 5305,
//! RFC 5308, RFC 5302) over one level's LSDB, using `nos-spf`.
//!
//! Without multi-topology, IPv4 and IPv6 prefixes share one graph. With
//! RFC 5120 MT 2 on ([`OwnInfo::mt_ipv6`]) each topology runs its own SPF
//! ([`run_mt`]): MT 0 for IPv4 (TLVs 22, 135), MT 2 for IPv6 (TLVs 222, 237,
//! the O and A bits of TLV 229). Pseudonode LSPs serve both. Our own edges
//! come from the adjacencies (`OwnInfo`), never from our own LSP. A neighbor
//! edge counts only when the other end lists the link back in the same
//! topology (two-way check, RFC 5120 section 6).
//!
//! With `lfa` on, every single-next-hop route gets an RFC 5286 backup from
//! `nos_spf::lfa` over a second view of the graph (edges into us, a root
//! edge unusable at a maximum metric either way); with `remote_lfa`, an
//! IPv4 route on a P2P primary without one gets an RFC 7490 PQ node: an
//! IP-in-IP tunnel to its lowest /32, or with segment routing its
//! Prefix-SID label toward the first hop.
//!
//! ponytail: a full SPF on every LSDB change after the hold-down; ceiling
//! is the route count times the change rate, upgrade is the partial route
//! calculation of ISO 10589 section 7.2.7. ponytail: the closest PQ node
//! only (with a /32 for IP-in-IP); with SR, one without a Prefix-SID gives
//! no backup rather than trying the next PQ node; link protection only.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};
use nos_proto::IsisLevel;
use nos_spf::flex::{link_metric, Fad, LinkAttrs, FAD_METRIC_IGP};
use nos_spf::lfa::Lfa;
use nos_spf::ti_lfa::{Budget, Labels, Planner, RootLink};
use nos_spf::{compute, Edge, Graph, Vertex};
use tracing::debug;

use crate::lsdb::Lsdb;
use crate::originate::{idx, OwnInfo, FLAGS_ATT_MASK, FLAG_OL, MAX_LINK_METRIC, MAX_PATH_METRIC};
use crate::packet::{
    link_attrs, prefix_sids, sr as psid, srv6, IsReach, LanId, PrefixSid, SidLabel, Srv6Loc,
    SystemId, Tlv, MT_IPV6,
};
use crate::sr::{Conflict, Sids, SrDb};

/// One SPF route of one level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The destination.
    pub prefix: IpNet,
    /// Cost.
    pub metric: u32,
    /// The level it was computed in.
    pub level: IsisLevel,
    /// From an external reachability entry (TLV 130, IPv6 X bit).
    pub external: bool,
    /// The up/down bit.
    pub up_down: bool,
    /// Equal-cost next hops: address and ifindex.
    pub next_hops: Vec<(IpAddr, u32)>,
    /// A default route made from the attached bit, never leaked.
    pub synthetic: bool,
    /// RFC 8667 label stack per next hop; a hop absent here is plain IP.
    pub labels: BTreeMap<(IpAddr, u32), Vec<u32>>,
    /// The prefix's winning Prefix-SID (the ILM's incoming label).
    pub sid: Option<PrefixSid>,
    /// The SRGB of the router that owns the prefix of `sid`; `None` when it
    /// is in the other level or advertises none.
    pub sid_srgb: Option<(u32, u32)>,
    /// The RFC 5286 / RFC 7490 backup, when computed.
    pub backup: Option<RouteBackup>,
}

/// A pre-computed repair path: a loop-free alternate next hop, a remote LFA
/// tunnel to a PQ node (IP-in-IP), or an SR tunnel (the PQ node's label on
/// the next hop toward it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteBackup {
    /// The backup next hop and its ifindex (plain LFA, SR tunnel).
    pub next_hop: Option<(IpAddr, u32)>,
    /// The PQ node's address (IP-in-IP remote LFA).
    pub tunnel: Option<IpAddr>,
    /// The label stack toward `next_hop` (SR tunnel).
    pub labels: Vec<u32>,
}

impl Route {
    /// The RFC 5302 preference class, lower wins: L1 up, L2 up, L2 down, L1 down.
    #[must_use]
    pub fn rank(&self) -> u8 {
        match (self.level, self.up_down) {
            (IsisLevel::L1, false) => 0,
            (IsisLevel::L2, false) => 1,
            (IsisLevel::L2, true) => 2,
            (IsisLevel::L1, true) => 3,
        }
    }
}

/// The result of one SPF run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpfResult {
    /// Every route, one per (prefix, preference class, metric, external).
    pub routes: Vec<Route>,
    /// Systems reached with their cost (not ourselves).
    pub reach: BTreeMap<SystemId, u32>,
    /// A reached system has no area address in common with ours.
    pub other_area: bool,
    /// Prefix-SID advertisements ignored by the conflict rule.
    pub conflicts: Vec<Conflict>,
    /// PQ nodes an SR remote LFA could not use: no Prefix-SID.
    pub pq_without_sid: Vec<SystemId>,
    /// The Prefix-SIDs that hold, every algorithm.
    pub sids: Sids,
    /// The IPv6 routes to the `SRv6` locators of a flexible algorithm
    /// ([`run_flex`] only).
    pub locators: Vec<Route>,
}

/// One prefix entry of an LSP.
#[derive(Debug, Clone)]
pub(crate) struct Pfx {
    pub(crate) prefix: IpNet,
    pub(crate) metric: u32,
    pub(crate) up_down: bool,
    external: bool,
    /// Its Prefix-SIDs, at most one per algorithm counts.
    sids: Vec<PrefixSid>,
}

impl Pfx {
    fn new(prefix: IpNet, metric: u32, up_down: bool, external: bool, sub: &[u8]) -> Self {
        Self {
            prefix,
            metric,
            up_down,
            external,
            sids: prefix_sids(sub),
        }
    }

    fn sid(&self, algorithm: u8) -> Option<PrefixSid> {
        self.sids.iter().find(|s| s.algorithm == algorithm).copied()
    }
}

/// One IS neighbor entry of an LSP.
#[derive(Debug, Clone)]
pub(crate) struct Nbr {
    pub(crate) to: LanId,
    pub(crate) metric: u32,
    /// What the flexible algorithms read of the link.
    attrs: LinkAttrs,
}

impl Nbr {
    fn all(r: &[IsReach]) -> impl Iterator<Item = Self> + '_ {
        r.iter().map(|x| Self {
            to: x.neighbor,
            metric: x.metric,
            attrs: link_attrs(&x.sub_tlvs),
        })
    }
}

#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the LSP bits of MT 0 and MT 2"
)]
pub struct Node {
    pub(crate) neighbors: Vec<Nbr>,
    pub(crate) prefixes: Vec<Pfx>,
    overload: bool,
    att: bool,
    areas: Vec<Vec<u8>>,
    /// MT 2: TLV 222 neighbors, TLV 237 prefixes, TLV 229 O and A bits.
    mt_neighbors: Vec<Nbr>,
    mt_prefixes: Vec<Pfx>,
    mt_overload: bool,
    mt_att: bool,
    /// TLV 27: topology and `SRv6` locator.
    locators: Vec<(u16, Srv6Loc)>,
}

impl Node {
    /// The usable `SRv6` locators of `algorithm` in topology `mt` as prefixes.
    fn locators(&self, algorithm: u8, mt: u16) -> impl Iterator<Item = Pfx> + '_ {
        self.locators
            .iter()
            .filter(move |(m, l)| *m == mt && l.algorithm == algorithm)
            .map(|(_, l)| {
                let down = l.flags & srv6::LOC_D != 0;
                Pfx::new(IpNet::V6(l.prefix), l.metric, down, false, &[])
            })
    }

    /// The IS neighbors of topology `mt` of the node `key`: a pseudonode
    /// LSP has no MT TLV and serves every topology (RFC 5120 section 3).
    fn edges(&self, key: LanId, mt: u16) -> &[Nbr] {
        if mt == 0 || key.pseudonode != 0 {
            &self.neighbors
        } else {
            &self.mt_neighbors
        }
    }
}

fn prefix_len_of_mask(mask: [u8; 4]) -> Option<u8> {
    let m = u32::from_be_bytes(mask);
    let ones = m.leading_ones();
    (ones + m.trailing_zeros() == 32 || m == 0).then(|| u8::try_from(ones).unwrap_or(32))
}

/// Reads the narrow TLVs the decoder keeps as `Unknown`: 2 (IS neighbors),
/// 128 and 130 (IP reachability), ISO 10589 table 6 and RFC 1195 section 5.1.
pub(crate) fn narrow(tlv_ty: u8, data: &[u8], node: &mut Node) {
    match tlv_ty {
        2 => {
            for e in data.get(1..).unwrap_or(&[]).as_chunks::<11>().0 {
                let mut sid = [0u8; 6];
                sid.copy_from_slice(&e[4..10]);
                node.neighbors.push(Nbr {
                    to: LanId {
                        system_id: SystemId(sid),
                        pseudonode: e[10],
                    },
                    metric: u32::from(e[0] & 0x3f),
                    attrs: LinkAttrs::default(),
                });
            }
        }
        128 | 130 => {
            for e in data.as_chunks::<12>().0 {
                let ip = Ipv4Addr::new(e[4], e[5], e[6], e[7]);
                let Some(len) = prefix_len_of_mask([e[8], e[9], e[10], e[11]]) else {
                    continue;
                };
                if let Ok(p) = Ipv4Net::new(ip, len) {
                    node.prefixes.push(Pfx::new(
                        IpNet::V4(p.trunc()),
                        u32::from(e[0] & 0x3f),
                        e[0] & 0x80 != 0,
                        tlv_ty == 130,
                        &[],
                    ));
                }
            }
        }
        _ => {}
    }
}

/// What the SPF reads of each system and pseudonode of one level.
pub type Nodes = BTreeMap<LanId, Node>;

/// Reads the database of one level, once for all its SPF runs.
#[must_use]
pub fn parse_nodes(db: &Lsdb) -> Nodes {
    let mut nodes = Nodes::new();
    for (id, e) in &db.map {
        if e.is_purged() {
            continue;
        }
        let key = LanId {
            system_id: id.system_id,
            pseudonode: id.pseudonode,
        };
        let node = nodes.entry(key).or_default();
        if id.fragment == 0 {
            node.overload = e.lsp.flags & FLAG_OL != 0;
            node.att = e.lsp.flags & FLAGS_ATT_MASK != 0;
        }
        for t in &e.lsp.tlvs {
            match t {
                Tlv::AreaAddresses(a) => node.areas.extend(a.iter().cloned()),
                Tlv::ExtendedIsReach(r) => node.neighbors.extend(Nbr::all(r)),
                Tlv::ExtendedIpReach(r) => node.prefixes.extend(r.iter().map(|x| {
                    Pfx::new(IpNet::V4(x.prefix), x.metric, x.up_down, false, &x.sub_tlvs)
                })),
                Tlv::Ipv6Reach(r) => node.prefixes.extend(r.iter().map(|x| {
                    Pfx::new(
                        IpNet::V6(x.prefix),
                        x.metric,
                        x.up_down,
                        x.external,
                        &x.sub_tlvs,
                    )
                })),
                // RFC 5120: an MT TLV of another topology is ignored (235
                // included: no IPv4 topology but MT 0 is routed).
                Tlv::MtIsReach(MT_IPV6, r) => node.mt_neighbors.extend(Nbr::all(r)),
                Tlv::MtIpv6Reach(MT_IPV6, r) => node.mt_prefixes.extend(r.iter().map(|x| {
                    Pfx::new(
                        IpNet::V6(x.prefix),
                        x.metric,
                        x.up_down,
                        x.external,
                        &x.sub_tlvs,
                    )
                })),
                // Section 7.1: the O and A bits count in fragment 0 only.
                Tlv::MultiTopology(m) if id.fragment == 0 => {
                    for e in m.iter().filter(|e| e.mt_id == MT_IPV6) {
                        node.mt_overload |= e.overload;
                        node.mt_att |= e.attached;
                    }
                }
                Tlv::Srv6Locator(m, r) => {
                    node.locators.extend(r.iter().map(|x| (*m, x.clone())));
                }
                Tlv::Unknown { ty, data } => narrow(*ty, data, node),
                _ => {}
            }
        }
    }
    nodes
}

/// Runs the SPF of `level` in MT 0. `info` supplies our adjacencies and identity.
#[must_use]
pub fn run(db: &Lsdb, info: &OwnInfo, level: IsisLevel) -> SpfResult {
    run_mt(db, info, level, 0)
}

/// Runs the SPF of `level` in topology `mt` (0 or [`MT_IPV6`]), without
/// segment routing.
#[must_use]
pub fn run_mt(db: &Lsdb, info: &OwnInfo, level: IsisLevel, mt: u16) -> SpfResult {
    let budget = Budget::default();
    run_with(&parse_nodes(db), info, level, mt, &SrDb::default(), &budget)
}

/// Runs the SPF of `level` in topology `mt` (0 or [`MT_IPV6`]). MT 0 yields
/// IPv4 routes, and IPv6 ones too while [`OwnInfo::mt_ipv6`] is off; MT 2
/// yields IPv6 routes over the adjacencies both ends have in MT 2. With
/// segment routing on ([`OwnInfo::sr`]) the routes carry the labels of
/// `sr`, this level's received SR state. `budget` bounds the TI-LFA searches
/// of the whole run: every level and topology.
#[must_use]
#[allow(clippy::too_many_lines, reason = "one linear pass: graph, SPF, routes")]
pub fn run_with(
    nodes: &Nodes,
    info: &OwnInfo,
    level: IsisLevel,
    mt: u16,
    sr: &SrDb,
    budget: &Budget,
) -> SpfResult {
    // The address families this topology routes.
    let (fam4, fam6) = if mt == 0 {
        (true, !info.mt_ipv6)
    } else {
        (false, true)
    };
    let me = LanId {
        system_id: info.system_id,
        pseudonode: 0,
    };

    let Built {
        graph,
        root,
        ids,
        keys,
        hops,
        ..
    } = build(nodes, info, level, mt, false, None);
    let spf = compute(&graph, root);
    // RFC 5286: the LFA view of the same graph (edges into the root, root
    // edges unusable at a maximum metric in either direction).
    let ti_mode = info.ti_lfa.filter(|_| info.sr.is_some());
    let lfa_view =
        (info.lfa || ti_mode.is_some()).then(|| build(nodes, info, level, mt, true, None));
    let mut lfa = lfa_view
        .as_ref()
        .filter(|_| info.lfa)
        .map(|b| Lfa::new(&b.graph, b.root, &spf, &b.lan));

    let hops_to = |v: usize, v4: bool| -> Vec<(IpAddr, u32)> {
        let mut out: Vec<(IpAddr, u32)> = spf
            .first_hops(v)
            .iter()
            .filter_map(|&i| {
                let (a4, a6, ifindex, _) = hops.get(i)?;
                if v4 {
                    a4.map(|a| (IpAddr::V4(a), *ifindex))
                } else {
                    a6.map(|a| (IpAddr::V6(a), *ifindex))
                }
            })
            .collect();
        out.sort();
        out.dedup();
        out
    };

    // RFC 8667: the Prefix-SIDs of reachable advertisers, conflicts resolved.
    let reachable = |s: SystemId| {
        s == info.system_id
            || ids
                .get(&LanId {
                    system_id: s,
                    pseudonode: 0,
                })
                .is_some_and(|&v| spf.distance(v).is_some())
    };
    let (sids, conflicts) = if info.sr.is_some() {
        sr.resolve(mt, (fam4, fam6), reachable)
    } else {
        Default::default()
    };
    // The label stack toward each first hop of `v` for the entry `x` of
    // `owner`, when `x` carries the winning SID.
    let labels_of = |v: usize, owner: SystemId, x: &Pfx| {
        let mut out = BTreeMap::new();
        let (Some(own), Some(&(_, win))) = (x.sid(0), sids.get(&(x.prefix, 0))) else {
            return (out, None);
        };
        if own.sid != win.sid {
            return (out, None);
        }
        let v6 = x.prefix.addr().is_ipv6();
        for &i in spf.first_hops(v) {
            let Some(&(a4, a6, ifindex, nbr)) = hops.get(i) else {
                continue;
            };
            let addr = if v6 {
                a6.map(IpAddr::V6)
            } else {
                a4.map(IpAddr::V4)
            };
            if let (Some(addr), Some(stack)) = (addr, sr.stack(nbr, owner, &own, v6)) {
                out.insert((addr, ifindex), stack);
            }
        }
        (out, Some(win))
    };

    // TI-LFA, RFC 9855: the planner on the LFA view, and the labels it needs.
    let reached = |v: usize| v == root || spf.distance(v).is_some();
    let ti = TiSids::new(
        nodes,
        &ids,
        &sids,
        sr,
        mt,
        ti_mode.map(|_| &reached as &dyn Fn(usize) -> bool),
    );
    let mut planner = ti_mode.and(lfa_view.as_ref()).map(|b| {
        let links = b
            .lan
            .iter()
            .zip(&b.srlg)
            .map(|(lan, srlg)| RootLink {
                lan: *lan,
                srlg: srlg.clone(),
            })
            .collect();
        let node = ti_mode == Some(nos_proto::TiLfaMode::Node);
        Planner::new(&b.graph, b.root, links, node, budget)
    });

    // The backup of a route toward `v` for `x` (one next hop only): TI-LFA,
    // else plain LFA, else (IPv4, `remote_lfa`) the first PQ node, IP-in-IP to its
    // lowest /32, or with segment routing its Prefix-SID label toward the
    // first hop. `pq_missing` collects a PQ node without a Prefix-SID.
    let mut pq_missing: Vec<SystemId> = Vec::new();
    let mut backup_of = |v: usize, x: &Pfx| -> Option<RouteBackup> {
        let v6 = x.prefix.addr().is_ipv6();
        let hop = |edge: usize| {
            let &(a4, a6, ifindex, nbr) = hops.get(edge)?;
            let a = if v6 {
                a6.map(IpAddr::V6)
            } else {
                a4.map(IpAddr::V4)
            };
            a.map(|a| (a, ifindex, nbr))
        };
        // The primary of the planner's view, or a maximum metric toward us
        // hides the link from it.
        if let Some(p) = &mut planner
            && !ti.several.contains(&x.prefix)
            && matches!(spf.first_hops(v), [e] if p.primary(v) == Some(*e))
            && let Some(plan) = p.plan(
                v,
                v6,
                &Labels {
                    node: &|at, v| ti.node(&keys, at, v, v6),
                    adj: &|from, via, to| ti.adj(&keys, from, via, to, v6),
                },
            )
            && let Some((a, i, _)) = hop(plan.edge)
        {
            debug!(prefix = %x.prefix, via = %a, ifindex = i, labels = ?plan.labels, protect = ?plan.protects, "isis ti-lfa backup");
            return Some(RouteBackup {
                next_hop: Some((a, i)),
                tunnel: None,
                labels: plan.labels,
            });
        }
        let lfa = lfa.as_mut()?;
        if let Some(b) = lfa.pick_backup(v) {
            return hop(b.edge).map(|(a, i, _)| RouteBackup {
                next_hop: Some((a, i)),
                tunnel: None,
                labels: Vec::new(),
            });
        }
        let [primary] = spf.first_hops(v) else {
            return None;
        };
        if !info.remote_lfa || v6 {
            return None;
        }
        let pq = lfa.pq_nodes(*primary).into_iter().find_map(|q| {
            let k = keys.get(q.vertex).filter(|k| k.pseudonode == 0)?;
            let host = nodes
                .get(k)?
                .prefixes
                .iter()
                .filter(|p| matches!(p.prefix, IpNet::V4(n) if n.prefix_len() == 32))
                .map(|p| p.prefix)
                .min()?;
            Some((q, k.system_id, host))
        })?;
        let (q, pq_id, host) = pq;
        if info.sr.is_none() {
            return Some(RouteBackup {
                next_hop: None,
                tunnel: Some(host.addr()),
                labels: Vec::new(),
            });
        }
        let node_sid = nodes
            .get(&LanId {
                system_id: pq_id,
                pseudonode: 0,
            })
            .and_then(|n| {
                n.prefixes.iter().find_map(|p| {
                    let (owner, win) = sids.get(&(p.prefix, 0))?;
                    (*owner == pq_id && p.prefix.addr().is_ipv4()).then_some(*win)
                })
            });
        let Some(sid) = node_sid else {
            pq_missing.push(pq_id);
            return None;
        };
        let (a, i, nbr) = hop(q.first_hop.edge)?;
        let labels = sr.stack(nbr, pq_id, &sid, false)?;
        Some(RouteBackup {
            next_hop: Some((a, i)),
            tunnel: None,
            labels,
        })
    };

    let mut result = SpfResult {
        conflicts,
        ..SpfResult::default()
    };
    let mut best: BTreeMap<IpNet, Vec<Route>> = BTreeMap::new();
    let mut nearest_att: Option<(u64, Vec<usize>)> = None;
    for (v, k) in keys.iter().enumerate() {
        if k.pseudonode != 0 || *k == me {
            continue;
        }
        let Some(dist) = spf.distance(v) else {
            continue;
        };
        let Some(node) = nodes.get(k) else { continue };
        result
            .reach
            .insert(k.system_id, u32::try_from(dist).unwrap_or(u32::MAX));
        if !node.areas.is_empty() && !node.areas.iter().any(|a| info.areas.contains(a)) {
            result.other_area = true;
        }
        let att = if mt == 0 { node.att } else { node.mt_att };
        if att && level == IsisLevel::L1 {
            match &mut nearest_att {
                Some((d, _)) if *d < dist => {}
                Some((d, vs)) if *d == dist => vs.push(v),
                _ => nearest_att = Some((dist, vec![v])),
            }
        }
        let prefixes = if mt == 0 {
            &node.prefixes
        } else {
            &node.mt_prefixes
        };
        // RFC 9352 section 5: a prefix reachability entry goes first, even
        // of another node (the locators are offered after all of those).
        for x in prefixes {
            if !(if x.prefix.addr().is_ipv4() {
                fam4
            } else {
                fam6
            }) {
                continue;
            }
            let total = dist + u64::from(x.metric);
            if x.metric > MAX_PATH_METRIC || total > u64::from(MAX_PATH_METRIC) {
                continue;
            }
            let next_hops = hops_to(v, matches!(x.prefix, IpNet::V4(_)));
            if next_hops.is_empty() {
                continue;
            }
            let (labels, sid) = labels_of(v, k.system_id, x);
            let backup = if next_hops.len() == 1 {
                backup_of(v, x)
            } else {
                None
            };
            offer(
                &mut best,
                Route {
                    prefix: x.prefix,
                    metric: u32::try_from(total).unwrap_or(u32::MAX),
                    level,
                    external: x.external,
                    up_down: x.up_down,
                    next_hops,
                    synthetic: false,
                    labels,
                    sid,
                    sid_srgb: owner_srgb(sr, k.system_id, sid),
                    backup,
                },
            );
        }
    }
    // The algorithm-0 locators nobody has a prefix reachability entry for.
    let mut only: BTreeMap<IpNet, Vec<Route>> = BTreeMap::new();
    for (v, k) in keys.iter().enumerate().filter(|_| fam6) {
        let (Some(dist), Some(node)) = (spf.distance(v), nodes.get(k)) else {
            continue;
        };
        if k.pseudonode != 0 || *k == me {
            continue;
        }
        for x in node
            .locators(0, mt)
            .filter(|x| !best.contains_key(&x.prefix))
        {
            if let Some(r) = locator_route(&x, dist, hops_to(v, false), level) {
                offer(&mut only, r);
            }
        }
    }
    best.append(&mut only);
    // An L1-only router defaults to the nearest system with the attached
    // bit (ISO 10589 section 7.2.9.2).
    if info.is_type == Some(nos_proto::schema::IsisType::Level1)
        && let Some((dist, vs)) = nearest_att
    {
        for (default, v4) in [("0.0.0.0/0", true), ("::/0", false)] {
            if !(if v4 { fam4 } else { fam6 }) {
                continue;
            }
            let mut next_hops: Vec<(IpAddr, u32)> =
                vs.iter().flat_map(|&v| hops_to(v, v4)).collect();
            next_hops.sort();
            next_hops.dedup();
            if next_hops.is_empty() {
                continue;
            }
            offer(
                &mut best,
                Route {
                    prefix: default.parse().expect("literal prefix"),
                    metric: u32::try_from(dist).unwrap_or(u32::MAX),
                    level,
                    external: false,
                    up_down: false,
                    next_hops,
                    synthetic: true,
                    labels: BTreeMap::new(),
                    sid: None,
                    sid_srgb: None,
                    backup: None,
                },
            );
        }
    }
    pq_missing.sort();
    pq_missing.dedup();
    result.pq_without_sid = pq_missing;
    result.routes = best.into_values().flatten().collect();
    result.sids = sids;
    result
}

/// What TI-LFA encodes a repair with, in one level and topology.
struct TiSids<'a> {
    sr: &'a SrDb,
    mt: u16,
    /// `(vertex, IPv6)` to its Node-SID: the lowest host prefix of its own
    /// with a plain Node-SID (N set, no P or E, which would keep the label for
    /// the router itself; no R: another router's).
    node: HashMap<(usize, bool), SidLabel>,
    /// The prefixes with several reachable advertisers: no TI-LFA, the end of
    /// the repair could prefer another one across the failure.
    several: HashSet<IpNet>,
}

impl<'a> TiSids<'a> {
    /// `reached`: vertices we reach; `None` with TI-LFA off.
    fn new(
        nodes: &Nodes,
        ids: &HashMap<LanId, usize>,
        sids: &Sids,
        sr: &'a SrDb,
        mt: u16,
        reached: Option<&dyn Fn(usize) -> bool>,
    ) -> Self {
        let mut out = Self {
            sr,
            mt,
            node: HashMap::new(),
            several: HashSet::new(),
        };
        let Some(reached) = reached else { return out };
        let mut lowest: HashMap<(usize, bool), IpNet> = HashMap::new();
        let mut owner: HashMap<IpNet, LanId> = HashMap::new();
        for (k, n) in nodes.iter().filter(|(k, _)| k.pseudonode == 0) {
            let Some(&v) = ids.get(k).filter(|v| reached(**v)) else {
                continue;
            };
            let prefixes = if mt == 0 { &n.prefixes } else { &n.mt_prefixes };
            for x in prefixes {
                if *owner.entry(x.prefix).or_insert(*k) != *k {
                    out.several.insert(x.prefix);
                }
                let host = x.prefix.prefix_len() == x.prefix.max_prefix_len();
                let Some((by, sid)) = sids.get(&(x.prefix, 0)).filter(|_| host && !x.up_down)
                else {
                    continue;
                };
                let keep = psid::PREFIX_N | psid::PREFIX_P | psid::PREFIX_E | psid::PREFIX_R;
                if *by != k.system_id || sid.flags & keep != psid::PREFIX_N {
                    continue;
                }
                let key = (v, x.prefix.addr().is_ipv6());
                if lowest.get(&key).is_none_or(|p| x.prefix < *p) {
                    lowest.insert(key, x.prefix);
                    out.node.insert(key, sid.sid);
                }
            }
        }
        out
    }

    /// The label for `v`'s Node-SID in the SRGB of `at`.
    fn node(&self, keys: &[LanId], at: usize, v: usize, v6: bool) -> Option<u32> {
        let at = keys.get(at).filter(|k| k.pseudonode == 0)?;
        self.sr.label_in(at.system_id, *self.node.get(&(v, v6))?)
    }

    /// The label of the Adj-SID (B clear, RFC 9855 section 9) `from`
    /// advertises toward `to`, over the LAN of pseudonode `via` or none.
    fn adj(
        &self,
        keys: &[LanId],
        from: usize,
        via: Option<usize>,
        to: usize,
        v6: bool,
    ) -> Option<u32> {
        let to = keys.get(to)?;
        let (neighbor, lan) = match via {
            Some(v) => (keys.get(v)?, Some(to.system_id)),
            None => (to, None),
        };
        self.sr
            .adj_sids
            .get(&keys.get(from)?.system_id)?
            .iter()
            .filter(|(mt, n, a)| {
                (*mt, n, a.neighbor) == (self.mt, neighbor, lan)
                    && (a.flags & psid::ADJ_F != 0) == v6
                    && a.flags & (psid::ADJ_B | psid::ADJ_S) == 0
            })
            .filter_map(|(_, _, a)| match a.sid {
                SidLabel::Label(l) => Some(l),
                SidLabel::Index(_) => None,
            })
            .min()
    }
}

/// The SRGB of the owner of a prefix `node` advertises with `sid`: `node`'s,
/// unless the SID is a copy from the other level (R flag).
fn owner_srgb(sr: &SrDb, node: SystemId, sid: Option<PrefixSid>) -> Option<(u32, u32)> {
    sid.filter(|s| s.flags & crate::packet::sr::PREFIX_R == 0)?;
    sr.srgb.get(&node).copied()
}

/// The route to the `SRv6` locator `x` of a node at `dist`.
fn locator_route(
    x: &Pfx,
    dist: u64,
    next_hops: Vec<(IpAddr, u32)>,
    level: IsisLevel,
) -> Option<Route> {
    let metric = u32::try_from(dist + u64::from(x.metric)).ok()?;
    if x.metric > MAX_PATH_METRIC || next_hops.is_empty() {
        return None;
    }
    Some(Route {
        prefix: x.prefix,
        metric,
        level,
        external: false,
        up_down: x.up_down,
        next_hops,
        synthetic: false,
        labels: BTreeMap::new(),
        sid: None,
        sid_srgb: None,
        // ponytail: no repair path; the upgrade is a TI-LFA repair in SIDs.
        backup: None,
    })
}

/// The routes of the flexible algorithm of `fad` in `level` and topology `mt`
/// (RFC 9350 section 13): one per prefix with a Prefix-SID of the algorithm
/// that holds in `base`, the algorithm-0 run, and whose router is reachable
/// over the links the definition admits. They feed the ILM only, never an IP
/// route; [`SpfResult::locators`] holds the IP routes, those to the `SRv6`
/// locators of the algorithm (RFC 9352 section 5). The caller has checked that
/// we take part.
#[must_use]
pub fn run_flex(
    nodes: &Nodes,
    info: &OwnInfo,
    level: IsisLevel,
    mt: u16,
    sr: &SrDb,
    fad: &Fad,
    base: &SpfResult,
) -> SpfResult {
    let b = build(nodes, info, level, mt, false, Some((fad, sr)));
    let spf = compute(&b.graph, b.root);
    let mut best: BTreeMap<IpNet, Vec<Route>> = BTreeMap::new();
    let mut locators: BTreeMap<IpNet, Vec<Route>> = BTreeMap::new();
    let routes_v6 = mt != 0 || !info.mt_ipv6;
    for (v, k) in b.keys.iter().enumerate() {
        let (Some(dist), Some(node)) = (spf.distance(v), nodes.get(k)) else {
            continue;
        };
        if k.pseudonode != 0 || v == b.root {
            continue;
        }
        for x in node.locators(fad.algorithm, mt).filter(|_| routes_v6) {
            let hops: BTreeSet<(IpAddr, u32)> = spf
                .first_hops(v)
                .iter()
                .filter_map(|&i| b.hops.get(i))
                .filter_map(|(_, a6, ifindex, _)| Some(((*a6)?.into(), *ifindex)))
                .collect();
            if let Some(r) = locator_route(&x, dist, hops.into_iter().collect(), level) {
                offer(&mut locators, r);
            }
        }
        let prefixes = if mt == 0 {
            &node.prefixes
        } else {
            &node.mt_prefixes
        };
        for x in prefixes {
            let total = dist + u64::from(x.metric);
            let (Some(own), Some(&(_, win))) = (
                x.sid(fad.algorithm),
                base.sids.get(&(x.prefix, fad.algorithm)),
            ) else {
                continue;
            };
            if own.sid != win.sid || x.metric > MAX_PATH_METRIC {
                continue;
            }
            let v6 = x.prefix.addr().is_ipv6();
            let mut labels = BTreeMap::new();
            for &(a4, a6, ifindex, nbr) in spf.first_hops(v).iter().filter_map(|&i| b.hops.get(i)) {
                let addr = if v6 {
                    a6.map(IpAddr::V6)
                } else {
                    a4.map(IpAddr::V4)
                };
                if let (Some(addr), Some(stack)) = (addr, sr.stack(nbr, k.system_id, &own, v6)) {
                    labels.insert((addr, ifindex), stack);
                }
            }
            if labels.is_empty() {
                continue;
            }
            offer(
                &mut best,
                Route {
                    prefix: x.prefix,
                    metric: u32::try_from(total).unwrap_or(u32::MAX),
                    level,
                    external: x.external,
                    up_down: x.up_down,
                    next_hops: labels.keys().copied().collect(),
                    synthetic: false,
                    labels,
                    sid: Some(win),
                    sid_srgb: owner_srgb(sr, k.system_id, Some(win)),
                    backup: None,
                },
            );
        }
    }
    SpfResult {
        routes: best.into_values().flatten().collect(),
        locators: locators.into_values().flatten().collect(),
        ..SpfResult::default()
    }
}

/// The graph of one SPF run.
struct Built {
    graph: Graph,
    root: usize,
    ids: HashMap<LanId, usize>,
    keys: Vec<LanId>,
    /// Per root edge: the neighbor's IPv4 and IPv6 addresses, the ifindex,
    /// the neighbor.
    hops: Vec<(Option<Ipv4Addr>, Option<std::net::Ipv6Addr>, u32, SystemId)>,
    /// Per root edge: the pseudonode vertex of its LAN (`None` on P2P).
    lan: Vec<Option<usize>>,
    /// Per root edge: the shared risk link groups of its circuit.
    srlg: Vec<Vec<u32>>,
}

/// Builds the graph of `level` in topology `mt`. Our edges come from the
/// adjacencies, everyone else's are two-way checked. With `lfa` (the RFC
/// 5286 view) the edges into us are added too (`D(N,S)`; the forward SPF
/// never takes them), and a root edge is usable only when the neighbor
/// lists it back, below the maximum metric (section 3.5).
///
/// With `flex`, the graph of that flexible algorithm (RFC 9350 section 13):
/// the systems that announce it (and us), and each link only where the
/// definition admits what the system at its tail advertises, at the metric
/// it asks for. A pseudonode's entries carry no attribute and always pass.
#[allow(clippy::too_many_lines, reason = "root edges, then everyone's")]
fn build(
    nodes: &Nodes,
    info: &OwnInfo,
    level: IsisLevel,
    mt: u16,
    lfa: bool,
    flex: Option<(&Fad, &SrDb)>,
) -> Built {
    let l = idx(level);
    let me = LanId {
        system_id: info.system_id,
        pseudonode: 0,
    };
    let mut graph = Graph::new();
    let mut ids: HashMap<LanId, usize> = HashMap::new();
    let mut keys: Vec<LanId> = Vec::new();
    let mut vertex = |graph: &mut Graph, k: LanId| -> usize {
        *ids.entry(k).or_insert_with(|| {
            keys.push(k);
            let overload = k.pseudonode == 0
                && nodes
                    .get(&k)
                    .is_some_and(|n| if mt == 0 { n.overload } else { n.mt_overload });
            graph.add_vertex(Vertex {
                transit_allowed: !overload,
            })
        })
    };
    let root = vertex(&mut graph, me);
    // The metric `from` lists toward `to`.
    let listed = |from: LanId, to: LanId| -> Option<u32> {
        nodes
            .get(&from)?
            .edges(from, mt)
            .iter()
            .filter(|n| n.to == to)
            .map(|n| n.metric)
            .min()
    };
    let member = |k: &LanId| {
        *k == me
            || k.pseudonode != 0
            || flex.is_none_or(|(fad, sr)| {
                sr.algorithms
                    .get(&k.system_id)
                    .is_some_and(|a| a.contains(&fad.algorithm))
            })
    };
    // RFC 5305 section 3: a link at the maximum metric is out of "the normal
    // SPF" only. A flexible algorithm on another metric uses it (RFC 9350
    // section 15.3 removes a link by withdrawing that metric).
    let own_metric = flex.is_some_and(|(fad, _)| fad.metric_type != FAD_METRIC_IGP);
    let in_spf = |igp: u32| own_metric || igp < MAX_LINK_METRIC;
    // The metric of a link in the path direction; `None`: pruned.
    let cost = |igp: u32, attrs: &LinkAttrs| match flex {
        Some((fad, _)) => link_metric(fad, igp, attrs),
        None => Some(igp),
    };

    let mut hops = Vec::new();
    let mut lan = Vec::new();
    let mut srlg = Vec::new();
    // The systems and pseudonodes we are attached to (the two-way check of
    // the edges into us).
    let mut ours: Vec<LanId> = Vec::new();
    for c in info.circuits.iter().filter(|c| c.levels[l]) {
        let dis = c.dis[l].filter(|_| c.network == nos_proto::schema::IsisNetworkType::Broadcast);
        for a in c
            .adjacencies
            .iter()
            .filter(|a| a.level == level && (mt == 0 || a.mt_ipv6))
        {
            let n = LanId {
                system_id: a.system_id,
                pseudonode: 0,
            };
            let igp = c.metric[l].min(MAX_LINK_METRIC);
            let Some(metric) = cost(igp, &c.attrs).filter(|_| member(&n)) else {
                continue;
            };
            let to = vertex(&mut graph, n);
            let back = listed(n, dis.unwrap_or(me));
            let usable = in_spf(c.metric[l]) && (!lfa || back.is_some_and(|m| m < MAX_LINK_METRIC));
            graph.add_edge_with(root, Edge { to, metric, usable });
            hops.push((a.nh4, a.nh6, c.ifindex, a.system_id));
            lan.push(dis.map(|d| vertex(&mut graph, d)));
            srlg.push(c.srlg.clone());
            ours.push(n);
            ours.extend(dis);
        }
    }
    for (k, n) in nodes {
        if *k == me || !member(k) {
            continue;
        }
        let from = vertex(&mut graph, *k);
        for Nbr {
            to: nbr,
            metric: igp,
            attrs,
        } in n.edges(*k, mt)
        {
            let back = if *nbr == me {
                lfa && ours.contains(k)
            } else {
                nodes
                    .get(nbr)
                    .is_some_and(|m| m.edges(*nbr, mt).iter().any(|b| b.to == *k))
            };
            if !back || !member(nbr) {
                continue;
            }
            let igp = (*igp).min(MAX_LINK_METRIC);
            let metric = if k.pseudonode == 0 {
                cost(igp, attrs)
            } else {
                Some(igp)
            };
            let Some(metric) = metric else { continue };
            let to = vertex(&mut graph, *nbr);
            graph.add_edge_with(
                from,
                Edge {
                    to,
                    metric,
                    usable: in_spf(igp),
                },
            );
        }
    }
    Built {
        graph,
        root,
        ids,
        keys,
        hops,
        lan,
        srlg,
    }
}

/// Keeps, per prefix, the candidates of the best (rank, metric, external) key;
/// equal keys merge their next hops (ECMP).
fn offer(best: &mut BTreeMap<IpNet, Vec<Route>>, r: Route) {
    let slot = best.entry(r.prefix).or_default();
    let key = |x: &Route| (x.rank(), x.metric, x.external);
    match slot.first() {
        None => slot.push(r),
        Some(cur) if key(&r) < key(cur) => *slot = vec![r],
        Some(cur) if key(&r) == key(cur) => {
            let cur = &mut slot[0];
            cur.next_hops.extend(r.next_hops);
            cur.next_hops.sort();
            cur.next_hops.dedup();
            cur.labels.extend(r.labels);
            // ECMP is its own protection; a tie of two originators over one
            // next hop keeps the first one's backup.
            if cur.next_hops.len() > 1 {
                cur.backup = None;
            }
        }
        Some(_) => {}
    }
}

/// Merges the routes of both levels: per prefix the best (rank, metric,
/// external), equal ones joined.
#[must_use]
pub fn merge(results: &[&SpfResult]) -> Vec<Route> {
    merge_routes(results.iter().flat_map(|r| &r.routes))
}

/// [`merge`] of any routes.
pub fn merge_routes<'a>(routes: impl Iterator<Item = &'a Route>) -> Vec<Route> {
    let mut best: BTreeMap<IpNet, Vec<Route>> = BTreeMap::new();
    for r in routes {
        offer(&mut best, r.clone());
    }
    best.into_values().flatten().collect()
}

/// The prefixes and metrics a level-1/2 router leaks (RFC 5302 section 3.2):
/// `up` false: the L1 routes into level 2 (never one learned with the up/down
/// bit); `up` true: the L2 routes into level 1, marked up/down. A Prefix-SID
/// goes along with R and P set, E clear (RFC 8667 section 2.1.1.3).
#[must_use]
pub fn leaked(merged: &[Route], into: IsisLevel) -> Vec<(IpNet, u32, bool, Option<PrefixSid>)> {
    let from = match into {
        IsisLevel::L2 => IsisLevel::L1,
        IsisLevel::L1 => IsisLevel::L2,
    };
    merged
        .iter()
        .filter(|r| r.level == from && !r.up_down && !r.synthetic)
        .map(|r| {
            (
                r.prefix,
                r.metric,
                into == IsisLevel::L1,
                r.sid.map(crate::sr::leaked_prefix_sid),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use nos_proto::schema::{IsisNetworkType, IsisType};

    use super::*;
    use crate::originate::{AdjInfo, CircuitInfo};
    use crate::packet::{IpReach4, IsReach, Lsp, LspId};

    /// One run of its own: the database read and the budget not shared.
    fn run_with(db: &Lsdb, info: &OwnInfo, level: IsisLevel, mt: u16, sr: &SrDb) -> SpfResult {
        super::run_with(&parse_nodes(db), info, level, mt, sr, &Budget::default())
    }

    fn sid(n: u8) -> SystemId {
        SystemId([0, 0, 0, 0, 0, n])
    }

    fn lan(n: u8, pn: u8) -> LanId {
        LanId {
            system_id: sid(n),
            pseudonode: pn,
        }
    }

    fn lsp(level: IsisLevel, n: u8, pn: u8, flags: u8, tlvs: Vec<Tlv>) -> Lsp {
        Lsp {
            level,
            remaining_lifetime: 1000,
            lsp_id: LspId {
                system_id: sid(n),
                pseudonode: pn,
                fragment: 0,
            },
            sequence: 1,
            checksum: 0,
            flags,
            tlvs,
        }
    }

    fn reach(n: &[(LanId, u32)]) -> Tlv {
        Tlv::ExtendedIsReach(
            n.iter()
                .map(|(l, m)| IsReach {
                    neighbor: *l,
                    metric: *m,
                    sub_tlvs: vec![],
                })
                .collect(),
        )
    }

    fn pfx(p: &str, m: u32, up: bool) -> Tlv {
        Tlv::ExtendedIpReach(vec![IpReach4 {
            metric: m,
            up_down: up,
            prefix: p.parse().unwrap(),
            sub_tlvs: vec![],
        }])
    }

    fn db(level: IsisLevel, lsps: Vec<Lsp>) -> Lsdb {
        let mut d = Lsdb::new(level);
        for l in lsps {
            d.install(l, None, Instant::now(), false, &[]);
        }
        d
    }

    fn circuit(ifindex: u32, metric: u32, nbrs: &[(u8, u8)]) -> CircuitInfo {
        CircuitInfo {
            name: format!("eth{ifindex}"),
            ifindex,
            network: IsisNetworkType::PointToPoint,
            levels: [true, true],
            metric: [metric, metric],
            circuit_id: 1,
            prefixes: vec![],
            adjacencies: nbrs
                .iter()
                .flat_map(|(n, host)| {
                    [IsisLevel::L1, IsisLevel::L2].map(|level| AdjInfo {
                        level,
                        system_id: sid(*n),
                        nh4: Some(Ipv4Addr::new(10, 0, u8::try_from(ifindex).unwrap(), *host)),
                        nh6: Some(format!("fe80::{host}").parse().unwrap()),
                        global6: None,
                        remote_id: None,
                        mt_ipv6: true,
                        adj_sid: [None, None],
                    })
                })
                .collect(),
            dis: [None, None],
            is_dis: [false, false],
            attrs: LinkAttrs::default(),
            srlg: vec![],
        }
    }

    fn info(circuits: Vec<CircuitInfo>) -> OwnInfo {
        OwnInfo {
            system_id: sid(1),
            areas: vec![vec![0x49, 0, 1]],
            is_type: Some(IsisType::Level1And2),
            circuits,
            ..Default::default()
        }
    }

    fn l2(lsps: Vec<Lsp>) -> Lsdb {
        db(IsisLevel::L2, lsps)
    }

    fn two_way(a: u8, b: u8, m: u32, pfx_b: Option<Tlv>) -> Vec<Lsp> {
        // b's LSP, listing a back.
        let mut tlvs = vec![reach(&[(lan(a, 0), m)])];
        tlvs.extend(pfx_b);
        vec![lsp(IsisLevel::L2, b, 0, 3, tlvs)]
    }

    fn loc(mt: u16, metric: u32, flags: u8, algorithm: u8, p: &str) -> Tlv {
        Tlv::Srv6Locator(
            mt,
            vec![Srv6Loc {
                metric,
                flags,
                algorithm,
                prefix: p.parse().unwrap(),
                sub_tlvs: vec![],
            }],
        )
    }

    fn shown(r: &[Route]) -> Vec<(String, u32, bool, String)> {
        r.iter()
            .map(|r| {
                let hops: Vec<_> = r
                    .next_hops
                    .iter()
                    .map(|(a, i)| format!("{a}%{i}"))
                    .collect();
                (r.prefix.to_string(), r.metric, r.up_down, hops.join(","))
            })
            .collect()
    }

    /// RFC 9352 section 5: a locator without a prefix reachability entry is
    /// routed from TLV 27, one with an entry at the metric of that entry, a
    /// locator of another topology or algorithm not at all.
    #[test]
    fn an_algorithm_0_locator_is_routed_and_a_prefix_entry_wins() {
        let mut n2 = lsp(
            IsisLevel::L2,
            2,
            0,
            3,
            vec![
                reach(&[(lan(1, 0), 10)]),
                loc(0, 7, srv6::LOC_D, 0, "fc00:0:2::/48"),
                loc(0, 1, 0, 0, "fc00:0:3::/48"),
                loc(0, 0xfe00_0001, 0, 0, "fc00:0:4::/48"),
                loc(0, 1, 0, 128, "fc00:0:5::/48"),
                loc(MT_IPV6, 1, 0, 0, "fc00:0:6::/48"),
            ],
        );
        n2.tlvs.push(Tlv::Ipv6Reach(vec![crate::packet::IpReach6 {
            metric: 50,
            up_down: false,
            external: false,
            prefix: "fc00:0:3::/48".parse().unwrap(),
            sub_tlvs: vec![],
        }]));
        let mut i = info(vec![circuit(2, 10, &[(2, 2)])]);
        let got = run(&l2(vec![n2.clone()]), &i, IsisLevel::L2);
        let hop = "fe80::2%2".to_string();
        assert_eq!(
            shown(&got.routes),
            [
                ("fc00:0:2::/48".into(), 17, true, hop.clone()),
                ("fc00:0:3::/48".into(), 60, false, hop.clone()),
            ]
        );
        // With RFC 5120 on, only the locators of MT 2.
        i.mt_ipv6 = true;
        n2.tlvs.push(Tlv::MtIsReach(
            MT_IPV6,
            vec![IsReach {
                neighbor: lan(1, 0),
                metric: 10,
                sub_tlvs: vec![],
            }],
        ));
        let d = l2(vec![n2]);
        assert_eq!(run(&d, &i, IsisLevel::L2).routes, []);
        let got = run_mt(&d, &i, IsisLevel::L2, MT_IPV6);
        assert_eq!(
            shown(&got.routes),
            [("fc00:0:6::/48".into(), 11, false, hop)]
        );
    }

    /// 1-2 at metric 10 directly, 1-3-2 at 20: the definition excludes the
    /// group of the direct link, so the locator goes over 3.
    #[test]
    fn a_flexible_locator_follows_the_links_of_its_definition() {
        use crate::packet::{encode_link_attrs, RouterCap, SrCapabilities};
        let red = LinkAttrs {
            admin_groups: vec![1],
            ..LinkAttrs::default()
        };
        let is = |to: u8, attrs: Option<&LinkAttrs>| IsReach {
            neighbor: lan(to, 0),
            metric: 10,
            sub_tlvs: attrs.map_or_default(encode_link_attrs),
        };
        let cap = || {
            let caps = SrCapabilities {
                flags: 0,
                srgb: vec![],
            };
            Tlv::RouterCapability(RouterCap::sr(Ipv4Addr::UNSPECIFIED, 0, &caps, &[0, 128]))
        };
        let d = l2(vec![
            lsp(
                IsisLevel::L2,
                2,
                0,
                3,
                vec![
                    cap(),
                    Tlv::ExtendedIsReach(vec![is(1, Some(&red)), is(3, None)]),
                    loc(0, 1, 0, 128, "fc00:0:128::/48"),
                    loc(0, 1, 0, 0, "fc00:0:2::/48"),
                ],
            ),
            lsp(
                IsisLevel::L2,
                3,
                0,
                3,
                vec![cap(), Tlv::ExtendedIsReach(vec![is(1, None), is(2, None)])],
            ),
        ]);
        let mut i = info(vec![circuit(2, 10, &[(2, 2)]), circuit(3, 10, &[(3, 3)])]);
        i.circuits[0].attrs = red;
        let fad = Fad {
            algorithm: 128,
            metric_type: FAD_METRIC_IGP,
            calc_type: 0,
            priority: 128,
            exclude: vec![1],
            include_any: vec![],
            include_all: vec![],
            flags: vec![],
            unsupported: false,
        };
        let (nodes, sr) = (parse_nodes(&d), SrDb::from_lsdb(&d));
        let base = run(&d, &i, IsisLevel::L2);
        assert_eq!(
            shown(&base.routes),
            [("fc00:0:2::/48".into(), 11, false, "fe80::2%2".into())]
        );
        let flex = run_flex(&nodes, &i, IsisLevel::L2, 0, &sr, &fad, &base);
        assert_eq!(flex.routes, [], "no prefix-sid, nothing for the ilm");
        assert_eq!(
            shown(&flex.locators),
            [("fc00:0:128::/48".into(), 21, false, "fe80::3%3".into())]
        );
        // MT 0 has no IPv6 with RFC 5120 on.
        i.mt_ipv6 = true;
        let flex = run_flex(&nodes, &i, IsisLevel::L2, 0, &sr, &fad, &base);
        assert_eq!(flex.locators, []);
    }

    #[test]
    fn a_neighbor_prefix_is_reached_through_the_adjacency() {
        let lsps = two_way(1, 2, 10, Some(pfx("192.0.2.0/24", 5, false)));
        let r = run(
            &l2(lsps),
            &info(vec![circuit(2, 10, &[(2, 2)])]),
            IsisLevel::L2,
        );
        assert_eq!(r.routes.len(), 1);
        let route = &r.routes[0];
        assert_eq!(route.prefix.to_string(), "192.0.2.0/24");
        assert_eq!(route.metric, 15);
        assert_eq!(
            route.next_hops,
            vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)), 2)]
        );
        assert_eq!(r.reach[&sid(2)], 10);
    }

    #[test]
    fn a_link_the_far_end_does_not_list_back_is_ignored() {
        // 2 lists 3, 3 does not list 2.
        let mut lsps = two_way(1, 2, 10, None);
        lsps[0].tlvs.push(reach(&[(lan(3, 0), 10)]));
        lsps.push(lsp(
            IsisLevel::L2,
            3,
            0,
            3,
            vec![pfx("198.51.100.0/24", 1, false)],
        ));
        let r = run(
            &l2(lsps),
            &info(vec![circuit(2, 10, &[(2, 2)])]),
            IsisLevel::L2,
        );
        assert_eq!(r.routes, []);
        assert!(!r.reach.contains_key(&sid(3)));
    }

    #[test]
    fn a_pseudonode_joins_systems_on_a_lan() {
        // 1 - LAN(2,pn5) - 3. We hear 2 as the DIS' neighbor via the LAN.
        let lsps = vec![
            lsp(
                IsisLevel::L2,
                2,
                5,
                3,
                vec![reach(&[(lan(2, 0), 0), (lan(1, 0), 0), (lan(3, 0), 0)])],
            ),
            lsp(IsisLevel::L2, 2, 0, 3, vec![reach(&[(lan(2, 5), 10)])]),
            lsp(
                IsisLevel::L2,
                3,
                0,
                3,
                vec![reach(&[(lan(2, 5), 10)]), pfx("203.0.113.0/24", 1, false)],
            ),
        ];
        // We are adjacent to both 2 and 3 on the LAN.
        let c = circuit(2, 10, &[(2, 2), (3, 3)]);
        let r = run(&l2(lsps), &info(vec![c]), IsisLevel::L2);
        let route = r
            .routes
            .iter()
            .find(|x| x.prefix.to_string() == "203.0.113.0/24")
            .unwrap();
        assert_eq!(route.metric, 11);
        assert_eq!(
            route.next_hops,
            vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 3)), 2)]
        );
    }

    #[test]
    fn equal_cost_paths_become_one_route_with_two_next_hops() {
        let mut lsps = Vec::new();
        for n in [2u8, 3] {
            lsps.push(lsp(
                IsisLevel::L2,
                n,
                0,
                3,
                vec![reach(&[(lan(1, 0), 10), (lan(4, 0), 10)])],
            ));
        }
        lsps.push(lsp(
            IsisLevel::L2,
            4,
            0,
            3,
            vec![
                reach(&[(lan(2, 0), 10), (lan(3, 0), 10)]),
                pfx("192.0.2.0/24", 0, false),
            ],
        ));
        let i = info(vec![circuit(2, 10, &[(2, 2)]), circuit(3, 10, &[(3, 3)])]);
        let r = run(&l2(lsps), &i, IsisLevel::L2);
        let route = r
            .routes
            .iter()
            .find(|x| x.prefix.to_string() == "192.0.2.0/24")
            .unwrap();
        assert_eq!(route.metric, 20);
        assert_eq!(route.next_hops.len(), 2);
    }

    #[test]
    fn an_overloaded_system_is_not_transited_but_its_prefixes_count() {
        // 1 - 2(OL) - 3
        let lsps = vec![
            lsp(
                IsisLevel::L2,
                2,
                0,
                3 | 0x04,
                vec![
                    reach(&[(lan(1, 0), 10), (lan(3, 0), 10)]),
                    pfx("192.0.2.0/24", 1, false),
                ],
            ),
            lsp(
                IsisLevel::L2,
                3,
                0,
                3,
                vec![reach(&[(lan(2, 0), 10)]), pfx("198.51.100.0/24", 1, false)],
            ),
        ];
        let r = run(
            &l2(lsps),
            &info(vec![circuit(2, 10, &[(2, 2)])]),
            IsisLevel::L2,
        );
        assert!(r
            .routes
            .iter()
            .any(|x| x.prefix.to_string() == "192.0.2.0/24"));
        assert!(!r
            .routes
            .iter()
            .any(|x| x.prefix.to_string() == "198.51.100.0/24"));
    }

    #[test]
    fn maximum_metrics_are_unusable() {
        let lsps = vec![lsp(
            IsisLevel::L2,
            2,
            0,
            3,
            vec![
                reach(&[(lan(1, 0), MAX_LINK_METRIC)]),
                pfx("192.0.2.0/24", 1, false),
                pfx("198.51.100.0/24", MAX_PATH_METRIC + 1, false),
            ],
        )];
        // The edge back to us has the maximum metric but we use our own edge.
        let r = run(
            &l2(lsps),
            &info(vec![circuit(2, 10, &[(2, 2)])]),
            IsisLevel::L2,
        );
        let got: Vec<String> = r.routes.iter().map(|x| x.prefix.to_string()).collect();
        assert_eq!(got, vec!["192.0.2.0/24"]);
        // Our own maximum metric link carries nothing.
        let lsps = two_way(1, 2, 10, Some(pfx("192.0.2.0/24", 1, false)));
        let r = run(
            &l2(lsps),
            &info(vec![circuit(2, MAX_LINK_METRIC, &[(2, 2)])]),
            IsisLevel::L2,
        );
        assert_eq!(r.routes, []);
    }

    #[test]
    fn the_narrow_tlvs_are_read() {
        // TLV 2: flag byte, then def/delay/expense/error + 7-byte neighbor.
        let mut n2 = vec![0u8, 7, 0x80, 0x80, 0x80];
        n2.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0]);
        let n2: Vec<u8> = {
            let mut v = vec![0u8];
            v.extend_from_slice(&[7, 0x80, 0x80, 0x80, 0, 0, 0, 0, 0, 1, 0]);
            v
        };
        // TLV 128: def 9, 192.0.2.0 255.255.255.0.
        let n128 = vec![9u8, 0x80, 0x80, 0x80, 192, 0, 2, 0, 255, 255, 255, 0];
        let lsps = vec![lsp(
            IsisLevel::L2,
            2,
            0,
            3,
            vec![
                Tlv::Unknown { ty: 2, data: n2 },
                Tlv::Unknown {
                    ty: 128,
                    data: n128,
                },
            ],
        )];
        let r = run(
            &l2(lsps),
            &info(vec![circuit(2, 10, &[(2, 2)])]),
            IsisLevel::L2,
        );
        let route = r
            .routes
            .iter()
            .find(|x| x.prefix.to_string() == "192.0.2.0/24")
            .unwrap();
        assert_eq!(route.metric, 19);
        assert!(!route.up_down);
    }

    #[test]
    fn the_preference_is_l1_before_l2_before_down_then_metric() {
        let p = |level, up_down, metric| Route {
            prefix: "10.0.0.0/8".parse().unwrap(),
            metric,
            level,
            external: false,
            up_down,
            next_hops: vec![],
            synthetic: false,
            labels: BTreeMap::new(),
            sid: None,
            sid_srgb: None,
            backup: None,
        };
        let l1 = SpfResult {
            routes: vec![p(IsisLevel::L1, true, 1), p(IsisLevel::L1, false, 50)],
            ..Default::default()
        };
        let l2r = SpfResult {
            routes: vec![p(IsisLevel::L2, false, 5)],
            ..Default::default()
        };
        // L1 up wins at metric 50 over L2 at 5.
        let m = merge(&[&l1, &l2r]);
        assert_eq!((m[0].level, m[0].metric), (IsisLevel::L1, 50));
        // Without it, L2 beats the L1 down route.
        let l1d = SpfResult {
            routes: vec![p(IsisLevel::L1, true, 1)],
            ..Default::default()
        };
        let m = merge(&[&l1d, &l2r]);
        assert_eq!((m[0].level, m[0].metric), (IsisLevel::L2, 5));
        // Same class: the lower metric, internal before external.
        let mut ext = p(IsisLevel::L2, false, 5);
        ext.external = true;
        let a = SpfResult {
            routes: vec![ext],
            ..Default::default()
        };
        let m = merge(&[&a, &l2r]);
        assert!(!m[0].external);
    }

    #[test]
    fn an_l1_router_defaults_to_the_nearest_attached_system() {
        let lsps = vec![
            lsp(
                IsisLevel::L1,
                2,
                0,
                1 | 0x08,
                vec![reach(&[(lan(1, 0), 10)])],
            ),
            lsp(
                IsisLevel::L1,
                3,
                0,
                1 | 0x08,
                vec![reach(&[(lan(1, 0), 30)])],
            ),
        ];
        let mut i = info(vec![circuit(2, 10, &[(2, 2)]), circuit(3, 30, &[(3, 3)])]);
        i.is_type = Some(IsisType::Level1);
        let r = run(&db(IsisLevel::L1, lsps.clone()), &i, IsisLevel::L1);
        let d4 = r
            .routes
            .iter()
            .find(|x| x.prefix.to_string() == "0.0.0.0/0")
            .unwrap();
        assert_eq!(d4.next_hops.len(), 1);
        assert_eq!(d4.metric, 10);
        assert!(r.routes.iter().any(|x| x.prefix.to_string() == "::/0"));
        // A level-1/2 router does not use the attached bit.
        i.is_type = Some(IsisType::Level1And2);
        let r = run(&db(IsisLevel::L1, lsps), &i, IsisLevel::L1);
        assert_eq!(r.routes, []);
    }

    #[test]
    fn other_area_and_leaking() {
        let mut far = lsp(IsisLevel::L2, 2, 0, 3, vec![reach(&[(lan(1, 0), 10)])]);
        far.tlvs.push(Tlv::AreaAddresses(vec![vec![0x49, 0, 2]]));
        let r = run(
            &l2(vec![far]),
            &info(vec![circuit(2, 10, &[(2, 2)])]),
            IsisLevel::L2,
        );
        assert!(r.other_area);

        let route = |level, up_down, synthetic| Route {
            prefix: "192.0.2.0/24".parse().unwrap(),
            metric: 7,
            level,
            external: false,
            up_down,
            next_hops: vec![],
            synthetic,
            labels: BTreeMap::new(),
            sid: None,
            sid_srgb: None,
            backup: None,
        };
        let merged = vec![
            route(IsisLevel::L1, false, false),
            Route {
                prefix: "198.51.100.0/24".parse().unwrap(),
                ..route(IsisLevel::L1, true, false)
            },
            Route {
                prefix: "0.0.0.0/0".parse().unwrap(),
                ..route(IsisLevel::L1, false, true)
            },
            Route {
                prefix: "203.0.113.0/24".parse().unwrap(),
                ..route(IsisLevel::L2, false, false)
            },
        ];
        let up = leaked(&merged, IsisLevel::L2);
        assert_eq!(up.len(), 1, "an up/down or default route is never leaked");
        assert!(!up[0].2);
        let down = leaked(&merged, IsisLevel::L1);
        assert_eq!(down.len(), 1);
        assert!(down[0].2, "L2 into L1 carries the up/down bit");
    }

    fn mt_reach(n: &[(LanId, u32)]) -> Tlv {
        let Tlv::ExtendedIsReach(r) = reach(n) else {
            unreachable!()
        };
        Tlv::MtIsReach(MT_IPV6, r)
    }

    fn v6(p: &str, mt: bool) -> Tlv {
        let r = vec![crate::packet::IpReach6 {
            metric: 1,
            up_down: false,
            external: false,
            prefix: p.parse().unwrap(),
            sub_tlvs: vec![],
        }];
        if mt {
            Tlv::MtIpv6Reach(MT_IPV6, r)
        } else {
            Tlv::Ipv6Reach(r)
        }
    }

    fn mt_entry(mt_id: u16, overload: bool, attached: bool) -> crate::packet::MtEntry {
        crate::packet::MtEntry {
            mt_id,
            overload,
            attached,
        }
    }

    /// 1 - 2 - 3 in both topologies, plus a direct 1 - 3 link in MT 0 only.
    /// `three_lists_two` sets whether 3 lists 2 back in MT 2; `o2` sets the
    /// MT-2 overload bit of 2 (TLV 229).
    fn mt_net(three_lists_two: bool, o2: bool) -> (Lsdb, OwnInfo) {
        let two = lsp(
            IsisLevel::L2,
            2,
            0,
            3,
            vec![
                Tlv::MultiTopology(vec![
                    mt_entry(0, false, false),
                    mt_entry(MT_IPV6, o2, false),
                ]),
                reach(&[(lan(1, 0), 10), (lan(3, 0), 10)]),
                mt_reach(&[(lan(1, 0), 10), (lan(3, 0), 10)]),
            ],
        );
        let mut three_mt = vec![];
        if three_lists_two {
            three_mt.push((lan(2, 0), 10));
        }
        let three = lsp(
            IsisLevel::L2,
            3,
            0,
            3,
            vec![
                reach(&[(lan(1, 0), 10), (lan(2, 0), 10)]),
                mt_reach(&three_mt),
                pfx("192.0.2.0/24", 1, false),
                v6("2001:db8::/64", true),
                v6("2001:db8:9::/64", false),
                // Another topology's TLVs are ignored.
                Tlv::MtIpv6Reach(4, vec![]),
                Tlv::MtIpReach(MT_IPV6, vec![]),
            ],
        );
        let mut c3 = circuit(3, 10, &[(3, 3)]);
        for a in &mut c3.adjacencies {
            a.mt_ipv6 = false;
        }
        let mut i = info(vec![circuit(2, 10, &[(2, 2)]), c3]);
        i.mt_ipv6 = true;
        (l2(vec![two, three]), i)
    }

    type Got = Vec<(String, u32, Vec<(IpAddr, u32)>)>;

    fn got(r: &SpfResult) -> Got {
        r.routes
            .iter()
            .map(|x| (x.prefix.to_string(), x.metric, x.next_hops.clone()))
            .collect()
    }

    #[test]
    fn each_topology_runs_its_own_spf_on_a_non_congruent_network() {
        let (d, i) = mt_net(true, false);
        // MT 0: IPv4 only, over the direct link; TLV 236 is not MT 0's now.
        assert_eq!(
            got(&run(&d, &i, IsisLevel::L2)),
            vec![(
                "192.0.2.0/24".into(),
                11,
                vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 3)), 3)]
            )]
        );
        // MT 2: IPv6 from TLV 237, through 2 (the direct link is MT 0 only).
        assert_eq!(
            got(&run_mt(&d, &i, IsisLevel::L2, MT_IPV6)),
            vec![(
                "2001:db8::/64".into(),
                21,
                vec![("fe80::2".parse().unwrap(), 2)]
            )]
        );
        // The 2 - 3 link in MT 0 only: no IPv6 route through it.
        let (d, i) = mt_net(false, false);
        assert_eq!(got(&run_mt(&d, &i, IsisLevel::L2, MT_IPV6)), vec![]);
        assert_eq!(got(&run(&d, &i, IsisLevel::L2)).len(), 1, "IPv4 unchanged");
        // MT off: one graph, IPv6 from TLV 236.
        let (d, mut i) = mt_net(true, false);
        i.mt_ipv6 = false;
        let all: Vec<String> = got(&run(&d, &i, IsisLevel::L2))
            .into_iter()
            .map(|r| r.0)
            .collect();
        assert_eq!(all, vec!["192.0.2.0/24", "2001:db8:9::/64"]);
    }

    #[test]
    fn the_mt_2_overload_bit_comes_from_tlv_229() {
        let (d, i) = mt_net(true, true);
        assert_eq!(got(&run_mt(&d, &i, IsisLevel::L2, MT_IPV6)), vec![]);
        assert_eq!(got(&run(&d, &i, IsisLevel::L2)).len(), 1, "MT 0 ignores it");
    }

    #[test]
    fn an_mt_l1_router_defaults_through_the_mt_2_attached_bit() {
        let two = lsp(
            IsisLevel::L1,
            2,
            0,
            1,
            vec![
                Tlv::MultiTopology(vec![
                    mt_entry(0, false, false),
                    mt_entry(MT_IPV6, false, true),
                ]),
                reach(&[(lan(1, 0), 10)]),
                mt_reach(&[(lan(1, 0), 10)]),
            ],
        );
        let mut i = info(vec![circuit(2, 10, &[(2, 2)])]);
        i.is_type = Some(IsisType::Level1);
        i.mt_ipv6 = true;
        let d = db(IsisLevel::L1, vec![two]);
        let p: Vec<String> = got(&run_mt(&d, &i, IsisLevel::L1, MT_IPV6))
            .into_iter()
            .map(|r| r.0)
            .collect();
        assert_eq!(p, vec!["::/0"]);
        assert_eq!(
            got(&run(&d, &i, IsisLevel::L1)),
            vec![],
            "no MT-0 attached bit"
        );
    }

    fn sr_pfx(p: &str, flags: u8, index: u32) -> crate::packet::IpReach4 {
        IpReach4 {
            metric: 0,
            up_down: false,
            prefix: p.parse().unwrap(),
            sub_tlvs: PrefixSid {
                flags,
                algorithm: 0,
                sid: crate::packet::SidLabel::Index(index),
            }
            .encode(),
        }
    }

    fn sr_cap(base: u32) -> Tlv {
        Tlv::RouterCapability(crate::packet::RouterCap::sr(
            Ipv4Addr::UNSPECIFIED,
            0,
            &crate::packet::SrCapabilities {
                flags: 0,
                srgb: vec![(base, 1000)],
            },
            &[0],
        ))
    }

    /// 1 - 2 - 4 and 1 - 3 - 4 at equal cost; 2 advertises a PHP SID, 3 a
    /// no-PHP one, 4 explicit null for IPv4 and IPv6; 3 also claims 2's
    /// index for another prefix (it loses).
    fn sr_net() -> (Lsdb, OwnInfo) {
        use crate::packet::sr::{PREFIX_E, PREFIX_N, PREFIX_P};
        let v6 = Tlv::Ipv6Reach(vec![crate::packet::IpReach6 {
            metric: 0,
            up_down: false,
            external: false,
            prefix: "2001:db8::4/128".parse().unwrap(),
            sub_tlvs: PrefixSid {
                flags: PREFIX_N | PREFIX_P | PREFIX_E,
                algorithm: 0,
                sid: crate::packet::SidLabel::Index(14),
            }
            .encode(),
        }]);
        let lsps = vec![
            lsp(
                IsisLevel::L2,
                2,
                0,
                3,
                vec![
                    sr_cap(16000),
                    reach(&[(lan(1, 0), 10), (lan(4, 0), 10)]),
                    Tlv::ExtendedIpReach(vec![sr_pfx("10.0.0.2/32", PREFIX_N, 2)]),
                ],
            ),
            lsp(
                IsisLevel::L2,
                3,
                0,
                3,
                vec![
                    sr_cap(17000),
                    reach(&[(lan(1, 0), 10), (lan(4, 0), 10)]),
                    Tlv::ExtendedIpReach(vec![
                        sr_pfx("10.0.0.3/32", PREFIX_N | PREFIX_P, 3),
                        sr_pfx("10.0.0.9/32", PREFIX_N, 2),
                    ]),
                ],
            ),
            lsp(
                IsisLevel::L2,
                4,
                0,
                3,
                vec![
                    sr_cap(18000),
                    reach(&[(lan(2, 0), 10), (lan(3, 0), 10)]),
                    Tlv::ExtendedIpReach(vec![sr_pfx(
                        "10.0.0.4/32",
                        PREFIX_N | PREFIX_P | PREFIX_E,
                        4,
                    )]),
                    v6,
                ],
            ),
        ];
        let mut i = info(vec![circuit(2, 10, &[(2, 2)]), circuit(3, 10, &[(3, 3)])]);
        i.sr = Some(nos_proto::schema::IsisSegmentRouting {
            enabled: true,
            ..Default::default()
        });
        (l2(lsps), i)
    }

    #[test]
    fn routes_carry_the_labels_of_each_next_hop() {
        let (d, i) = sr_net();
        let sr = SrDb::from_lsdb(&d);
        let r = run_with(&d, &i, IsisLevel::L2, 0, &sr);
        let labels = |p: &str| -> Vec<(String, Vec<u32>)> {
            r.routes
                .iter()
                .find(|x| x.prefix.to_string() == p)
                .unwrap()
                .labels
                .iter()
                .map(|((a, _), s)| (a.to_string(), s.clone()))
                .collect()
        };
        // PHP toward the destination, the label kept with P.
        assert_eq!(labels("10.0.0.2/32"), vec![("10.0.2.2".into(), vec![])]);
        assert_eq!(
            labels("10.0.0.3/32"),
            vec![("10.0.3.3".into(), vec![17003])]
        );
        // ECMP: each neighbor's own SRGB.
        assert_eq!(
            labels("10.0.0.4/32"),
            vec![
                ("10.0.2.2".into(), vec![16004]),
                ("10.0.3.3".into(), vec![17004])
            ]
        );
        assert_eq!(
            labels("2001:db8::4/128"),
            vec![
                ("fe80::2".into(), vec![16014]),
                ("fe80::3".into(), vec![17014])
            ]
        );
        // The loser of the index conflict is plain IP.
        assert_eq!(labels("10.0.0.9/32"), vec![]);
        assert_eq!(r.conflicts.len(), 1);
        assert_eq!(r.conflicts[0].loser, sid(3));
        let leaked = leaked(&r.routes, IsisLevel::L1);
        let l4 = leaked.iter().find(|x| x.0.to_string() == "10.0.0.4/32");
        assert_eq!(
            l4.and_then(|x| x.3).map(|s| s.flags),
            Some(
                crate::packet::sr::PREFIX_R
                    | crate::packet::sr::PREFIX_N
                    | crate::packet::sr::PREFIX_P
            )
        );
        // Explicit null when 4 is the neighbor itself.
        let mut one = i.clone();
        one.circuits = vec![circuit(4, 10, &[(4, 4)])];
        let mut lsps: Vec<Lsp> = d.map.values().map(|e| e.lsp.clone()).collect();
        for l in &mut lsps {
            if l.lsp_id.system_id == sid(4) {
                l.tlvs.push(reach(&[(lan(1, 0), 10)]));
            }
        }
        let d = l2(lsps);
        let r = run_with(&d, &one, IsisLevel::L2, 0, &SrDb::from_lsdb(&d));
        let stacks: Vec<Vec<u32>> = r
            .routes
            .iter()
            .filter(|x| {
                x.prefix.to_string().contains(":4/") || x.prefix.to_string() == "10.0.0.4/32"
            })
            .flat_map(|x| x.labels.values().cloned())
            .collect();
        assert_eq!(stacks, vec![vec![0], vec![2]]);
        // Segment routing off: plain IP.
        let mut off = i;
        off.sr = None;
        assert!(run_with(&d, &off, IsisLevel::L2, 0, &sr)
            .routes
            .iter()
            .all(|x| x.labels.is_empty() && x.sid.is_none()));
    }

    /// A ring 1 - 2 - ... - n - 1 at metric 10; router `i` advertises
    /// `10.255.0.i/32` (with an SRGB of base `16000 + 1000 i` and SID index
    /// `i` when `sr`, but for `no_sid`) and `2001:db8::i/128`. `overload`
    /// sets that router's overload bit; `back` is router 3's metric toward
    /// us.
    fn ring(n: u8, sr: bool, no_sid: Option<u8>, overload: Option<u8>, back: u32) -> Lsdb {
        use crate::packet::sr::PREFIX_N;
        let lsps = (2..=n)
            .map(|i| {
                let prev = if i == 2 { 1 } else { i - 1 };
                let next = if i == n { 1 } else { i + 1 };
                let cost = |to: u8| if i == 3 && to == 1 { back } else { 10 };
                let mut tlvs = vec![
                    reach(&[(lan(prev, 0), cost(prev)), (lan(next, 0), cost(next))]),
                    v6(&format!("2001:db8::{i}/128"), false),
                ];
                let p = format!("10.255.0.{i}/32");
                if sr && no_sid != Some(i) {
                    tlvs.push(sr_cap(16000 + 1000 * u32::from(i)));
                    tlvs.push(Tlv::ExtendedIpReach(vec![sr_pfx(
                        &p,
                        PREFIX_N,
                        u32::from(i),
                    )]));
                } else {
                    tlvs.push(pfx(&p, 0, false));
                }
                let flags = if overload == Some(i) { 3 | FLAG_OL } else { 3 };
                lsp(IsisLevel::L2, i, 0, flags, tlvs)
            })
            .collect();
        l2(lsps)
    }

    fn ring_info(n: u8, remote: bool, sr: bool) -> OwnInfo {
        let mut i = info(vec![
            circuit(2, 10, &[(2, 2)]),
            circuit(u32::from(n), 10, &[(n, n)]),
        ]);
        i.lfa = true;
        i.remote_lfa = remote;
        if sr {
            i.sr = Some(nos_proto::schema::IsisSegmentRouting {
                enabled: true,
                ..Default::default()
            });
        }
        i
    }

    fn backup_of(r: &SpfResult, p: &str) -> Option<RouteBackup> {
        r.routes
            .iter()
            .find(|x| x.prefix.to_string() == p)
            .unwrap()
            .backup
            .clone()
    }

    fn lfa_hop(a: &str, i: u32) -> RouteBackup {
        RouteBackup {
            next_hop: Some((a.parse().unwrap(), i)),
            tunnel: None,
            labels: vec![],
        }
    }

    #[test]
    fn a_ring_of_three_has_a_loop_free_alternate() {
        let d = ring(3, false, None, None, 10);
        let r = run_with(
            &d,
            &ring_info(3, false, false),
            IsisLevel::L2,
            0,
            &SrDb::default(),
        );
        assert_eq!(backup_of(&r, "10.255.0.2/32"), Some(lfa_hop("10.0.3.3", 3)));
        assert_eq!(backup_of(&r, "10.255.0.3/32"), Some(lfa_hop("10.0.2.2", 2)));
        // IPv6 too, over the link-local next hop.
        assert_eq!(
            backup_of(&r, "2001:db8::2/128"),
            Some(lfa_hop("fe80::3", 3))
        );
        // LFA off: nothing.
        let mut off = ring_info(3, false, false);
        off.lfa = false;
        let r = run_with(&d, &off, IsisLevel::L2, 0, &SrDb::default());
        assert!(r.routes.iter().all(|x| x.backup.is_none()));
        // RFC 5286 section 3.5: an overloaded neighbor carries no transit,
        // a maximum metric on either side of the link takes it out.
        let i = ring_info(3, false, false);
        let r = run(&ring(3, false, None, Some(3), 10), &i, IsisLevel::L2);
        assert_eq!(backup_of(&r, "10.255.0.2/32"), None);
        let r = run(
            &ring(3, false, None, None, MAX_LINK_METRIC),
            &i,
            IsisLevel::L2,
        );
        assert_eq!(backup_of(&r, "10.255.0.2/32"), None);
    }

    #[test]
    fn ecmp_routes_get_no_backup() {
        // Ring of four: 3 is reached over 2 and 4.
        let r = run(
            &ring(4, false, None, None, 10),
            &ring_info(4, true, false),
            IsisLevel::L2,
        );
        let three = r
            .routes
            .iter()
            .find(|x| x.prefix.to_string() == "10.255.0.3/32")
            .unwrap();
        assert_eq!(three.next_hops.len(), 2);
        assert_eq!(three.backup, None);
    }

    #[test]
    fn a_ring_of_five_gets_a_remote_lfa_ip_in_ip_or_sr() {
        // No plain LFA toward 2; the PQ node is 4, reached over 5.
        let d = ring(5, false, None, None, 10);
        let r = run(&d, &ring_info(5, true, false), IsisLevel::L2);
        assert_eq!(
            backup_of(&r, "10.255.0.2/32"),
            Some(RouteBackup {
                next_hop: None,
                tunnel: Some("10.255.0.4".parse().unwrap()),
                labels: vec![],
            })
        );
        // Not for IPv6, and not without `remote-lfa`.
        assert_eq!(backup_of(&r, "2001:db8::2/128"), None);
        let r = run(&d, &ring_info(5, false, false), IsisLevel::L2);
        assert_eq!(backup_of(&r, "10.255.0.2/32"), None);
        // SR: 4's label in 5's SRGB, toward 5.
        let d = ring(5, true, None, None, 10);
        let r = run_with(
            &d,
            &ring_info(5, true, true),
            IsisLevel::L2,
            0,
            &SrDb::from_lsdb(&d),
        );
        assert_eq!(
            backup_of(&r, "10.255.0.2/32"),
            Some(RouteBackup {
                next_hop: Some(("10.0.5.5".parse().unwrap(), 5)),
                tunnel: None,
                labels: vec![21004],
            })
        );
        assert_eq!(r.pq_without_sid, vec![]);
        // A PQ node without a Prefix-SID: no backup, noted.
        let d = ring(5, true, Some(4), None, 10);
        let r = run_with(
            &d,
            &ring_info(5, true, true),
            IsisLevel::L2,
            0,
            &SrDb::from_lsdb(&d),
        );
        assert_eq!(backup_of(&r, "10.255.0.2/32"), None);
        assert_eq!(r.pq_without_sid, vec![sid(4)]);
    }

    /// RFC 5286 section 3.3: we are on a LAN (DIS 2, pseudonode 7) with 2
    /// and 3, and P2P to 4 at metric 10; 5 sits behind 2; 4 links to 3 and,
    /// with `cd`, to 5. A LAN neighbor never protects the LAN; 4 does only
    /// when its way to 5 avoids the pseudonode.
    fn lan_net(cd: bool) -> Lsdb {
        let pn = lsp(
            IsisLevel::L2,
            2,
            7,
            3,
            vec![reach(&[(lan(1, 0), 0), (lan(2, 0), 0), (lan(3, 0), 0)])],
        );
        let mut four = vec![(lan(1, 0), 10), (lan(3, 0), 1)];
        let mut five = vec![(lan(2, 0), 1)];
        if cd {
            four.push((lan(5, 0), 2));
            five.push((lan(4, 0), 2));
        }
        l2(vec![
            pn,
            lsp(
                IsisLevel::L2,
                2,
                0,
                3,
                vec![reach(&[(lan(2, 7), 1), (lan(5, 0), 1)])],
            ),
            lsp(
                IsisLevel::L2,
                3,
                0,
                3,
                vec![reach(&[(lan(2, 7), 1), (lan(4, 0), 1)])],
            ),
            lsp(IsisLevel::L2, 4, 0, 3, vec![reach(&four)]),
            lsp(
                IsisLevel::L2,
                5,
                0,
                3,
                vec![reach(&five), pfx("10.255.0.5/32", 0, false)],
            ),
        ])
    }

    #[test]
    fn a_lan_primary_needs_the_pseudonode_inequality() {
        let mut c = circuit(2, 1, &[(2, 2), (3, 3)]);
        c.network = nos_proto::schema::IsisNetworkType::Broadcast;
        c.dis = [Some(lan(2, 7)), Some(lan(2, 7))];
        let mut i = info(vec![c, circuit(4, 10, &[(4, 4)])]);
        i.lfa = true;
        let r = run(&lan_net(true), &i, IsisLevel::L2);
        let five = r
            .routes
            .iter()
            .find(|x| x.prefix.to_string() == "10.255.0.5/32")
            .unwrap();
        assert_eq!(five.next_hops, vec![("10.0.2.2".parse().unwrap(), 2)]);
        assert_eq!(five.backup, Some(lfa_hop("10.0.4.4", 4)));
        // Without the 4 - 5 link only 3 (same LAN) could: no backup.
        let r = run(&lan_net(false), &i, IsisLevel::L2);
        assert_eq!(backup_of(&r, "10.255.0.5/32"), None);
    }

    fn at(level: IsisLevel, d: &Lsdb) -> Lsdb {
        db(
            level,
            d.map
                .values()
                .map(|e| Lsp {
                    level,
                    ..e.lsp.clone()
                })
                .collect(),
        )
    }

    /// The Adj-SIDs `24000 + 10 i + j` (IPv4) and `25000 + 10 i + j` (IPv6) of
    /// `i` toward `j`, with `lan` as LAN-Adj-SIDs.
    fn adj_subs(i: u8, j: u8, lan: bool) -> Vec<u8> {
        [(24000, 0), (25000, crate::packet::sr::ADJ_F)]
            .into_iter()
            .flat_map(|(base, flags)| {
                crate::packet::AdjSid {
                    flags,
                    weight: 0,
                    neighbor: lan.then_some(sid(j)),
                    sid: SidLabel::Label(base + 10 * u32::from(i) + u32::from(j)),
                }
                .encode()
            })
            .collect()
    }

    /// The ring of five, 3 - 4 at metric 100, with SIDs of index `i` (IPv4)
    /// and `50 + i` (IPv6) and Adj-SIDs, in MT 0, and with `mt` its IPv6 half
    /// in MT 2. The links 1 - 2 and 3 - 4 are LANs with `lan`.
    fn ti_net(level: IsisLevel, lan_links: bool, mt: bool) -> (Lsdb, OwnInfo) {
        use crate::packet::sr::PREFIX_N;
        let mut lsps = Vec::new();
        for i in 2..=5u8 {
            let mut is = Vec::new();
            for j in [i - 1, i % 5 + 1] {
                let pair = (i.min(j), i.max(j));
                let on_lan = lan_links && (pair == (1, 2) || pair == (3, 4));
                is.push(IsReach {
                    neighbor: if on_lan { lan(pair.1, 7) } else { lan(j, 0) },
                    metric: if pair == (3, 4) { 100 } else { 10 },
                    sub_tlvs: adj_subs(i, j, on_lan),
                });
            }
            let v6 = vec![crate::packet::IpReach6 {
                metric: 0,
                up_down: false,
                external: false,
                prefix: format!("2001:db8::{i}/128").parse().unwrap(),
                sub_tlvs: PrefixSid {
                    flags: PREFIX_N,
                    algorithm: 0,
                    sid: SidLabel::Index(50 + u32::from(i)),
                }
                .encode(),
            }];
            let mut tlvs = vec![
                sr_cap(16000 + 1000 * u32::from(i)),
                Tlv::ExtendedIsReach(is.clone()),
                Tlv::ExtendedIpReach(vec![sr_pfx(
                    &format!("10.255.0.{i}/32"),
                    PREFIX_N,
                    u32::from(i),
                )]),
            ];
            if mt {
                tlvs.push(Tlv::MtIsReach(MT_IPV6, is));
                tlvs.push(Tlv::MtIpv6Reach(MT_IPV6, v6));
            } else {
                tlvs.push(Tlv::Ipv6Reach(v6));
            }
            lsps.push(lsp(level, i, 0, 3, tlvs));
        }
        if lan_links {
            for (a, b) in [(1, 2), (3, 4)] {
                let both = vec![reach(&[(lan(a, 0), 0), (lan(b, 0), 0)])];
                lsps.push(lsp(level, b, 7, 3, both));
            }
        }
        let mut two = circuit(2, 10, &[(2, 2)]);
        if lan_links {
            two.network = IsisNetworkType::Broadcast;
            two.dis = [Some(lan(2, 7)), Some(lan(2, 7))];
        }
        let mut i = info(vec![two, circuit(5, 10, &[(5, 5)])]);
        i.mt_ipv6 = mt;
        i.ti_lfa = Some(nos_proto::TiLfaMode::Link);
        i.sr = Some(nos_proto::schema::IsisSegmentRouting {
            enabled: true,
            ..Default::default()
        });
        (db(level, lsps), i)
    }

    /// #2060: the post-convergence path 1 - 5 - 4 - 3 - 2 is `Node(4)` in 5's
    /// SRGB, then 4's Adj-SID toward 3, in the family of the route, for both
    /// levels, in MT 0 and MT 2, over point-to-point links and LANs.
    #[test]
    fn ti_lfa_gives_the_same_stacks_in_every_level_topology_and_network_type() {
        let backup = |a: &str, labels: &[u32]| {
            Some(RouteBackup {
                next_hop: Some((a.parse().unwrap(), 5)),
                tunnel: None,
                labels: labels.to_vec(),
            })
        };
        for level in [IsisLevel::L1, IsisLevel::L2] {
            for (lans, mt) in [(false, false), (true, false), (false, true), (true, true)] {
                let (d, mut i) = ti_net(level, lans, mt);
                let sr = SrDb::from_lsdb(&d);
                for mode in [nos_proto::TiLfaMode::Link, nos_proto::TiLfaMode::Node] {
                    i.ti_lfa = Some(mode);
                    let v4 = run_with(&d, &i, level, 0, &sr);
                    let v6 = run_with(&d, &i, level, if mt { MT_IPV6 } else { 0 }, &sr);
                    let case = format!("{level:?} lans {lans} mt {mt}");
                    assert_eq!(
                        backup_of(&v4, "10.255.0.2/32"),
                        backup("10.0.5.5", &[21004, 24043]),
                        "{case}"
                    );
                    assert_eq!(
                        backup_of(&v6, "2001:db8::2/128"),
                        backup("fe80::5", &[21054, 25043]),
                        "{case}"
                    );
                }
                // Off, and off without segment routing.
                i.ti_lfa = None;
                assert_eq!(
                    backup_of(&run_with(&d, &i, level, 0, &sr), "10.255.0.2/32"),
                    None
                );
                i.ti_lfa = Some(nos_proto::TiLfaMode::Link);
                i.sr = None;
                assert_eq!(
                    backup_of(&run_with(&d, &i, level, 0, &sr), "10.255.0.2/32"),
                    None
                );
            }
        }
    }

    /// #2060: a route without a SID is protected too; a prefix of two
    /// routers keeps the plain LFA; TI-LFA wins over it, then the LFA is the
    /// fallback.
    #[test]
    fn ti_lfa_protects_plain_routes_but_not_a_prefix_of_two_routers() {
        let (d, mut i) = ti_net(IsisLevel::L2, false, false);
        let with = |extra: &[(u8, &str)]| {
            let mut lsps: Vec<Lsp> = d.map.values().map(|e| e.lsp.clone()).collect();
            for l in &mut lsps {
                for (n, p) in extra {
                    if l.lsp_id.system_id == sid(*n) {
                        l.tlvs.push(pfx(p, 0, false));
                    }
                }
            }
            l2(lsps)
        };
        let one = with(&[(2, "192.0.2.0/24")]);
        let sr = SrDb::from_lsdb(&one);
        let r = run_with(&one, &i, IsisLevel::L2, 0, &sr);
        assert_eq!(
            backup_of(&r, "192.0.2.0/24").map(|b| b.labels),
            Some(vec![21004, 24043])
        );
        let two = with(&[(2, "192.0.2.0/24"), (4, "192.0.2.0/24")]);
        let r = run_with(&two, &i, IsisLevel::L2, 0, &sr);
        assert_eq!(backup_of(&r, "192.0.2.0/24"), None);
        // Remote LFA (4 is the PQ node of nothing here) stays the fallback
        // of a prefix TI-LFA skips: with an LFA it has one.
        i.lfa = true;
        let ring3 = ring(3, true, None, None, 10);
        let mut j = ring_info(3, false, true);
        j.ti_lfa = Some(nos_proto::TiLfaMode::Link);
        let r = run_with(&ring3, &j, IsisLevel::L2, 0, &SrDb::from_lsdb(&ring3));
        assert_eq!(backup_of(&r, "10.255.0.2/32"), Some(lfa_hop("10.0.3.3", 3)));
    }

    /// #2060: the local risk groups steer the repair, and are given up when
    /// no exit is left.
    #[test]
    fn ti_lfa_avoids_the_circuits_of_the_same_risk_group() {
        // 5 sits behind 2, 3 and 4, our neighbors at 10, 20 and 30.
        let net = |exits: &[u8]| {
            let mut lsps = vec![lsp(
                IsisLevel::L2,
                5,
                0,
                3,
                vec![
                    sr_cap(21000),
                    reach(&exits.iter().map(|n| (lan(*n, 0), 10)).collect::<Vec<_>>()),
                    pfx("10.255.0.5/32", 0, false),
                ],
            )];
            let mut circuits = Vec::new();
            for &n in exits {
                let m = 10 * (u32::from(n) - 1);
                lsps.push(lsp(
                    IsisLevel::L2,
                    n,
                    0,
                    3,
                    vec![
                        sr_cap(16000 + 1000 * u32::from(n)),
                        reach(&[(lan(1, 0), m), (lan(5, 0), 10)]),
                        Tlv::ExtendedIpReach(vec![sr_pfx(
                            &format!("10.255.0.{n}/32"),
                            crate::packet::sr::PREFIX_N,
                            u32::from(n),
                        )]),
                    ],
                ));
                circuits.push(circuit(u32::from(n), m, &[(n, n)]));
            }
            let mut i = info(circuits);
            i.ti_lfa = Some(nos_proto::TiLfaMode::Link);
            i.sr = Some(nos_proto::schema::IsisSegmentRouting {
                enabled: true,
                ..Default::default()
            });
            (l2(lsps), i)
        };
        let via = |(d, i): &(Lsdb, OwnInfo)| {
            let r = run_with(d, i, IsisLevel::L2, 0, &SrDb::from_lsdb(d));
            backup_of(&r, "10.255.0.5/32").and_then(|b| b.next_hop)
        };
        let mut all = net(&[2, 3, 4]);
        assert_eq!(via(&all), lfa_hop("10.0.3.3", 3).next_hop);
        all.1.circuits[0].srlg = vec![7];
        all.1.circuits[1].srlg = vec![7, 8];
        assert_eq!(via(&all), lfa_hop("10.0.4.4", 4).next_hop);
        let mut few = net(&[2, 3]);
        few.1.circuits[0].srlg = vec![7];
        few.1.circuits[1].srlg = vec![7];
        assert_eq!(via(&few), lfa_hop("10.0.3.3", 3).next_hop);
    }

    /// 1 - 2 - 4 costs 20 and 1 - 3 - 4 costs 100; every router takes part in
    /// 128 but those in `out`; 4 has the flexible SID 104 (and 154 for IPv6).
    /// `red` puts group 1 on the `(from, to)` directions. With `lans` the 1 -
    /// 2 and 2 - 4 links are LANs of DIS 2, with `mt` all is in MT 2 too.
    fn flex_net(red: &[(u8, u8)], out: &[u8], lans: bool, mt: bool) -> (Lsdb, OwnInfo) {
        let group = |a: u8, b: u8| LinkAttrs {
            admin_groups: if red.contains(&(a, b)) {
                vec![0b10]
            } else {
                vec![]
            },
            ..Default::default()
        };
        let flex_sid = |index| {
            PrefixSid {
                flags: crate::packet::sr::PREFIX_N,
                algorithm: 128,
                sid: SidLabel::Index(index),
            }
            .encode()
        };
        let mut lsps = Vec::new();
        for n in 2..=4u8 {
            let is: Vec<IsReach> = [(1, 2, 10), (2, 4, 10), (1, 3, 50), (3, 4, 50)]
                .into_iter()
                .filter_map(|(a, b, m)| match n {
                    _ if n == a => Some((b, m)),
                    _ if n == b => Some((a, m)),
                    _ => None,
                })
                .map(|(to, metric)| IsReach {
                    neighbor: match (n.min(to), n.max(to)) {
                        (1, 2) if lans => lan(2, 7),
                        (2, 4) if lans => lan(2, 8),
                        _ => lan(to, 0),
                    },
                    metric,
                    sub_tlvs: crate::packet::encode_link_attrs(&group(n, to)),
                })
                .collect();
            let algorithms: &[u8] = if out.contains(&n) { &[0] } else { &[0, 128] };
            let mut tlvs = vec![
                Tlv::RouterCapability(crate::packet::RouterCap::sr(
                    Ipv4Addr::UNSPECIFIED,
                    0,
                    &crate::packet::SrCapabilities {
                        flags: 0,
                        srgb: vec![(16000 + 1000 * u32::from(n), 1000)],
                    },
                    algorithms,
                )),
                Tlv::ExtendedIsReach(is.clone()),
            ];
            if n == 4 {
                tlvs.push(Tlv::ExtendedIpReach(vec![IpReach4 {
                    sub_tlvs: flex_sid(104),
                    ..sr_pfx("10.255.0.4/32", 0, 4)
                }]));
                let v6 = crate::packet::IpReach6 {
                    metric: 0,
                    up_down: false,
                    external: false,
                    prefix: "2001:db8::4/128".parse().unwrap(),
                    sub_tlvs: flex_sid(154),
                };
                tlvs.push(if mt {
                    Tlv::MtIpv6Reach(MT_IPV6, vec![v6])
                } else {
                    Tlv::Ipv6Reach(vec![v6])
                });
            }
            if mt {
                tlvs.push(Tlv::MtIsReach(MT_IPV6, is));
            }
            lsps.push(lsp(IsisLevel::L2, n, 0, 3, tlvs));
        }
        if lans {
            for (pn, other) in [(7, 1), (8, 4)] {
                let both = vec![reach(&[(lan(2, 0), 0), (lan(other, 0), 0)])];
                lsps.push(lsp(IsisLevel::L2, 2, pn, 3, both));
            }
        }
        let mut two = circuit(2, 10, &[(2, 2)]);
        two.attrs = group(1, 2);
        if lans {
            two.network = IsisNetworkType::Broadcast;
            two.dis = [Some(lan(2, 7)), Some(lan(2, 7))];
        }
        let mut three = circuit(3, 50, &[(3, 3)]);
        three.attrs = group(1, 3);
        let mut i = info(vec![two, three]);
        i.mt_ipv6 = mt;
        i.sr = Some(nos_proto::schema::IsisSegmentRouting {
            enabled: true,
            ..Default::default()
        });
        (l2(lsps), i)
    }

    /// Prefix, next hop, stack and metric of the routes of algorithm 128.
    fn flex(
        net: &(Lsdb, OwnInfo),
        level: IsisLevel,
        mt: u16,
        fad: &Fad,
    ) -> Vec<(String, String, Vec<u32>, u32)> {
        let (d, i) = net;
        let sr = SrDb::from_lsdb(d);
        let base = run_with(d, i, level, mt, &sr);
        run_flex(&parse_nodes(d), i, level, mt, &sr, fad, &base)
            .routes
            .iter()
            .flat_map(|r| {
                r.labels
                    .iter()
                    .map(|((a, _), l)| (r.prefix.to_string(), a.to_string(), l.clone(), r.metric))
            })
            .collect()
    }

    fn no_red() -> Fad {
        Fad {
            algorithm: 128,
            exclude: vec![0b10],
            ..Fad::default()
        }
    }

    #[test]
    fn a_flexible_algorithm_prunes_in_the_path_direction_and_by_membership() {
        let l2 = IsisLevel::L2;
        let v4 = |red: &[(u8, u8)], out: &[u8], lans| -> Vec<(String, Vec<u32>, u32)> {
            flex(&flex_net(red, out, lans, false), l2, 0, &no_red())
                .into_iter()
                .filter(|r| r.0 == "10.255.0.4/32")
                .map(|r| (r.1, r.2, r.3))
                .collect()
        };
        let by_2 = vec![("10.0.2.2".to_string(), vec![18104], 20)];
        let by_3 = vec![("10.0.3.3".to_string(), vec![19104], 100)];
        for lans in [false, true] {
            assert_eq!(v4(&[], &[], lans), by_2);
            // The group on our link, or on 2 toward 4: around it.
            assert_eq!(v4(&[(1, 2)], &[], lans), by_3);
            assert_eq!(v4(&[(2, 4)], &[], lans), by_3);
            // Only on the ways back: it does not count (RFC 9917 section 3).
            assert_eq!(v4(&[(2, 1), (4, 2)], &[], lans), by_2);
            // 2 does not take part.
            assert_eq!(v4(&[], &[2], lans), by_3);
            // The destination does not, or no path is left.
            assert_eq!(v4(&[], &[4], lans), vec![]);
            assert_eq!(v4(&[(1, 2), (3, 4)], &[], lans), vec![]);
        }
    }

    /// RFC 5305 section 3: a link at 2^24-1 is out of the normal SPF, and of an
    /// algorithm on the IGP metric; one on the delay or TE metric reads its own
    /// value, and only a missing one prunes the link (RFC 9350 section 15.3).
    #[test]
    fn a_flexible_algorithm_on_its_own_metric_ignores_the_maximum_igp_metric() {
        // `maxed` and `bare` are directions `(from, to)`.
        let run = |metric_type: u8, maxed: &[(u8, u8)], bare: &[(u8, u8)]| {
            let (mut d, mut i) = flex_net(&[], &[], false, false);
            let change = |dir: (u8, u8), metric: &mut u32, attrs: &mut LinkAttrs| {
                if maxed.contains(&dir) {
                    *metric = MAX_LINK_METRIC;
                }
                if !bare.contains(&dir) {
                    let slow = dir.0 == 3 || dir.1 == 3;
                    attrs.delay = Some(if slow { (5000, 5000) } else { (500, 500) });
                    attrs.te_metric = Some(if slow { 50 } else { 7 });
                }
            };
            for (id, e) in &mut d.map {
                for t in &mut e.lsp.tlvs {
                    let Tlv::ExtendedIsReach(r) = t else { continue };
                    for x in r {
                        let mut attrs = LinkAttrs::default();
                        let dir = (id.system_id.0[5], x.neighbor.system_id.0[5]);
                        change(dir, &mut x.metric, &mut attrs);
                        x.sub_tlvs = crate::packet::encode_link_attrs(&attrs);
                    }
                }
            }
            for c in &mut i.circuits {
                let to = c.adjacencies[0].system_id.0[5];
                change((1, to), &mut c.metric[1], &mut c.attrs);
            }
            let fad = Fad {
                metric_type,
                ..no_red()
            };
            flex(&(d, i), IsisLevel::L2, 0, &fad)
                .into_iter()
                .filter(|r| r.0 == "10.255.0.4/32")
                .map(|r| (r.1, r.3))
                .collect::<Vec<_>>()
        };
        let by = |a: &str, m: u32| vec![(a.to_string(), m)];
        // Our own link, then a remote one: around it, or no path.
        for one in [(1, 2), (2, 4)] {
            assert_eq!(run(0, &[one], &[]), by("10.0.3.3", 100));
        }
        for all in [[(1, 2), (1, 3)], [(2, 4), (3, 4)]] {
            assert_eq!(run(0, &all, &[]), vec![]);
        }
        for (metric_type, near, far) in [(1, 1000, 10000), (2, 14, 100)] {
            for maxed in [&[][..], &[(1, 2)], &[(2, 4)]] {
                assert_eq!(run(metric_type, maxed, &[]), by("10.0.2.2", near));
            }
            // Not reachable in algorithm 0: its Prefix-SIDs do not count.
            assert_eq!(run(metric_type, &[(1, 2), (1, 3)], &[]), vec![]);
            for one in [(1, 2), (2, 4)] {
                assert_eq!(run(metric_type, &[], &[one]), by("10.0.3.3", far));
            }
        }
    }

    #[test]
    fn a_flexible_algorithm_runs_in_mt_2_with_its_own_metric() {
        let l2 = IsisLevel::L2;
        let net = flex_net(&[(2, 4)], &[], false, true);
        let six = vec![(
            "2001:db8::4/128".to_string(),
            "fe80::3".to_string(),
            vec![19154],
            100,
        )];
        assert_eq!(flex(&net, l2, MT_IPV6, &no_red()), six);
        // MT 0 then carries IPv4 only.
        let four = flex(&net, l2, 0, &no_red());
        assert_eq!((four.len(), four[0].0.as_str()), (1, "10.255.0.4/32"));
        // A delay metric prunes the links without a delay: all of them.
        let delay = Fad {
            metric_type: 1,
            ..no_red()
        };
        assert_eq!(flex(&net, l2, 0, &delay), vec![]);
        // Level 1 runs over its own database.
        let one = (at(IsisLevel::L1, &net.0), net.1.clone());
        assert_eq!(flex(&one, IsisLevel::L1, MT_IPV6, &no_red()), six);
    }

    /// Cost of one level (`--ignored`, `--release`): a grid of `n` routers, all
    /// with an SRGB, Adj-SIDs, a Node-SID and the SIDs of 8 algorithms.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn cost_of_a_large_level() {
        let id = |v: usize| {
            if v == 0 {
                return lan(1, 0);
            }
            let [_, a, b, c] = u32::try_from(v).unwrap().to_be_bytes();
            LanId {
                system_id: SystemId([1, 0, 0, a, b, c]),
                pseudonode: 0,
            }
        };
        let label = |v: usize| u32::try_from(v).unwrap();
        for n in [1000usize, 2000, 5000] {
            let near = |v: usize| -> Vec<usize> {
                let x = v % 20;
                let mut o = Vec::new();
                o.extend((x > 0).then(|| v - 1));
                o.extend((x < 19).then_some(v + 1));
                o.extend((v >= 20).then(|| v - 20));
                o.extend(Some(v + 20).filter(|w| *w < n));
                o
            };
            let mut lsps = Vec::new();
            for v in 1..n {
                let is = |to: usize| IsReach {
                    neighbor: id(to),
                    metric: 10 + label((v.min(to) * 7919 + v.max(to)) % 23),
                    sub_tlvs: crate::packet::AdjSid {
                        flags: psid::ADJ_V | psid::ADJ_L,
                        weight: 0,
                        neighbor: None,
                        sid: SidLabel::Label(24000 + label(to)),
                    }
                    .encode(),
                };
                let sids = (0..=8u8).flat_map(|a| {
                    let algorithm = if a == 0 { 0 } else { 127 + a };
                    PrefixSid {
                        flags: psid::PREFIX_N,
                        algorithm,
                        sid: SidLabel::Index(label(v + n * usize::from(a))),
                    }
                    .encode()
                });
                let algorithms: Vec<u8> = std::iter::once(0).chain(128..136).collect();
                let mut l = lsp(
                    IsisLevel::L2,
                    9,
                    0,
                    3,
                    vec![
                        Tlv::RouterCapability(crate::packet::RouterCap::sr(
                            Ipv4Addr::UNSPECIFIED,
                            0,
                            &crate::packet::SrCapabilities {
                                flags: 0,
                                srgb: vec![(16000, 60000)],
                            },
                            &algorithms,
                        )),
                        Tlv::ExtendedIsReach(near(v).into_iter().map(is).collect()),
                        Tlv::ExtendedIpReach(vec![IpReach4 {
                            sub_tlvs: sids.collect(),
                            ..sr_pfx(&format!("10.{}.{}.1/32", v / 256, v % 256), 0, 0)
                        }]),
                    ],
                );
                l.lsp_id.system_id = id(v).system_id;
                lsps.push(l);
            }
            let mut circuits = Vec::new();
            for (ifindex, v) in [(2u32, 1usize), (3, 20)] {
                let mut c = circuit(ifindex, 10, &[(2, 2)]);
                for a in &mut c.adjacencies {
                    a.system_id = id(v).system_id;
                }
                circuits.push(c);
            }
            let mut i = info(circuits);
            i.sr = Some(nos_proto::schema::IsisSegmentRouting {
                enabled: true,
                ..Default::default()
            });
            let d = l2(lsps);
            let sr = SrDb::from_lsdb(&d);
            let t = std::time::Instant::now();
            let nodes = parse_nodes(&d);
            println!("{n} routers: read {:?}", t.elapsed());
            let mut base = SpfResult::default();
            for mode in [None, Some(nos_proto::TiLfaMode::Node)] {
                i.ti_lfa = mode;
                let budget = Budget::default();
                let t = std::time::Instant::now();
                base = super::run_with(&nodes, &i, IsisLevel::L2, 0, &sr, &budget);
                println!(
                    "  TI-LFA {mode:?}: {:?}, {} routes, {} backups, used up {}",
                    t.elapsed(),
                    base.routes.len(),
                    base.routes.iter().filter(|r| r.backup.is_some()).count(),
                    budget.exhausted()
                );
            }
            for algorithms in [1u8, 8] {
                let t = std::time::Instant::now();
                let routes: usize = (0..algorithms)
                    .map(|a| {
                        let fad = Fad {
                            algorithm: 128 + a,
                            ..Fad::default()
                        };
                        run_flex(&nodes, &i, IsisLevel::L2, 0, &sr, &fad, &base)
                            .routes
                            .len()
                    })
                    .sum();
                println!(
                    "  {algorithms} algorithms: {:?}, {routes} routes",
                    t.elapsed()
                );
            }
        }
    }
}
