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

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};
use nos_proto::IsisLevel;
use nos_spf::lfa::Lfa;
use nos_spf::{compute, Edge, Graph, Vertex};

use crate::lsdb::Lsdb;
use crate::originate::{idx, OwnInfo, FLAGS_ATT_MASK, FLAG_OL, MAX_LINK_METRIC, MAX_PATH_METRIC};
use crate::packet::{prefix_sids, LanId, PrefixSid, SystemId, Tlv, MT_IPV6};
use crate::sr::{Conflict, SrDb};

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
}

/// One prefix entry of an LSP.
#[derive(Debug, Clone)]
struct Pfx {
    prefix: IpNet,
    metric: u32,
    up_down: bool,
    external: bool,
    /// Its algorithm-0 Prefix-SID, if any.
    sid: Option<PrefixSid>,
}

impl Pfx {
    fn new(prefix: IpNet, metric: u32, up_down: bool, external: bool, sub: &[u8]) -> Self {
        Self {
            prefix,
            metric,
            up_down,
            external,
            sid: prefix_sids(sub).into_iter().find(|s| s.algorithm == 0),
        }
    }
}

#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the LSP bits of MT 0 and MT 2"
)]
struct Node {
    neighbors: Vec<(LanId, u32)>,
    prefixes: Vec<Pfx>,
    overload: bool,
    att: bool,
    areas: Vec<Vec<u8>>,
    /// MT 2: TLV 222 neighbors, TLV 237 prefixes, TLV 229 O and A bits.
    mt_neighbors: Vec<(LanId, u32)>,
    mt_prefixes: Vec<Pfx>,
    mt_overload: bool,
    mt_att: bool,
}

impl Node {
    /// The IS neighbors of topology `mt` of the node `key`: a pseudonode
    /// LSP has no MT TLV and serves every topology (RFC 5120 section 3).
    fn edges(&self, key: LanId, mt: u16) -> &[(LanId, u32)] {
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
fn narrow(tlv_ty: u8, data: &[u8], node: &mut Node) {
    match tlv_ty {
        2 => {
            for e in data.get(1..).unwrap_or(&[]).as_chunks::<11>().0 {
                let mut sid = [0u8; 6];
                sid.copy_from_slice(&e[4..10]);
                node.neighbors.push((
                    LanId {
                        system_id: SystemId(sid),
                        pseudonode: e[10],
                    },
                    u32::from(e[0] & 0x3f),
                ));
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

fn parse_nodes(db: &Lsdb) -> BTreeMap<LanId, Node> {
    let mut nodes: BTreeMap<LanId, Node> = BTreeMap::new();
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
                Tlv::ExtendedIsReach(r) => {
                    node.neighbors
                        .extend(r.iter().map(|x| (x.neighbor, x.metric)));
                }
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
                Tlv::MtIsReach(MT_IPV6, r) => node
                    .mt_neighbors
                    .extend(r.iter().map(|x| (x.neighbor, x.metric))),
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
    run_with(db, info, level, mt, &SrDb::default())
}

/// Runs the SPF of `level` in topology `mt` (0 or [`MT_IPV6`]). MT 0 yields
/// IPv4 routes, and IPv6 ones too while [`OwnInfo::mt_ipv6`] is off; MT 2
/// yields IPv6 routes over the adjacencies both ends have in MT 2. With
/// segment routing on ([`OwnInfo::sr`]) the routes carry the labels of
/// `sr`, this level's received SR state.
#[must_use]
#[allow(clippy::too_many_lines, reason = "one linear pass: graph, SPF, routes")]
pub fn run_with(db: &Lsdb, info: &OwnInfo, level: IsisLevel, mt: u16, sr: &SrDb) -> SpfResult {
    // The address families this topology routes.
    let (fam4, fam6) = if mt == 0 {
        (true, !info.mt_ipv6)
    } else {
        (false, true)
    };
    let nodes = parse_nodes(db);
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
    } = build(&nodes, info, level, mt, false);
    let spf = compute(&graph, root);
    // RFC 5286: the LFA view of the same graph (edges into the root, root
    // edges unusable at a maximum metric in either direction).
    let lfa_view = info.lfa.then(|| build(&nodes, info, level, mt, true));
    let mut lfa = lfa_view
        .as_ref()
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
        let (Some(own), Some(&(_, win))) = (x.sid, sids.get(&x.prefix)) else {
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

    // The backup of a route toward `v` for `x` (one next hop only): plain
    // LFA, else (IPv4, `remote_lfa`) the first PQ node, IP-in-IP to its
    // lowest /32, or with segment routing its Prefix-SID label toward the
    // first hop. `pq_missing` collects a PQ node without a Prefix-SID.
    let mut pq_missing: Vec<SystemId> = Vec::new();
    let mut backup_of = |v: usize, x: &Pfx| -> Option<RouteBackup> {
        let lfa = lfa.as_mut()?;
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
                    let (owner, win) = sids.get(&p.prefix)?;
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
                    backup,
                },
            );
        }
    }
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
                    backup: None,
                },
            );
        }
    }
    pq_missing.sort();
    pq_missing.dedup();
    result.pq_without_sid = pq_missing;
    result.routes = best.into_values().flatten().collect();
    result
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
}

/// Builds the graph of `level` in topology `mt`. Our edges come from the
/// adjacencies, everyone else's are two-way checked. With `lfa` (the RFC
/// 5286 view) the edges into us are added too (`D(N,S)`; the forward SPF
/// never takes them), and a root edge is usable only when the neighbor
/// lists it back, below the maximum metric (section 3.5).
fn build(
    nodes: &BTreeMap<LanId, Node>,
    info: &OwnInfo,
    level: IsisLevel,
    mt: u16,
    lfa: bool,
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
            .filter(|(n, _)| *n == to)
            .map(|(_, m)| *m)
            .min()
    };

    let mut hops = Vec::new();
    let mut lan = Vec::new();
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
            let to = vertex(&mut graph, n);
            let back = listed(n, dis.unwrap_or(me));
            let usable = c.metric[l] < MAX_LINK_METRIC
                && (!lfa || back.is_some_and(|m| m < MAX_LINK_METRIC));
            graph.add_edge_with(
                root,
                Edge {
                    to,
                    metric: c.metric[l].min(MAX_LINK_METRIC),
                    usable,
                },
            );
            hops.push((a.nh4, a.nh6, c.ifindex, a.system_id));
            lan.push(dis.map(|d| vertex(&mut graph, d)));
            ours.push(n);
            ours.extend(dis);
        }
    }
    for (k, n) in nodes {
        if *k == me {
            continue;
        }
        let from = vertex(&mut graph, *k);
        for (nbr, metric) in n.edges(*k, mt) {
            let back = if *nbr == me {
                lfa && ours.contains(k)
            } else {
                nodes
                    .get(nbr)
                    .is_some_and(|m| m.edges(*nbr, mt).iter().any(|(b, _)| b == k))
            };
            if !back {
                continue;
            }
            let to = vertex(&mut graph, *nbr);
            graph.add_edge_with(
                from,
                Edge {
                    to,
                    metric: (*metric).min(MAX_LINK_METRIC),
                    usable: *metric < MAX_LINK_METRIC,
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
    let mut best: BTreeMap<IpNet, Vec<Route>> = BTreeMap::new();
    for r in results.iter().flat_map(|r| r.routes.iter()) {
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
                        mt_ipv6: true,
                        adj_sid: [None, None],
                    })
                })
                .collect(),
            dis: [None, None],
            is_dis: [false, false],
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
}
