//! The topology `nos-bgpd` exports as BGP-LS (RFC 9552, #2061): both levels'
//! LSDBs as neutral objects. Pure, and run after an SPF run only while a
//! subscriber listens.
//!
//! - A level 1-2 router gives one node per level, a LAN one per pseudonode.
//! - Only what the SPF reaches; a link counts when the far end lists it back.
//! - Topologies 0 and 2, the ones we route.
//!
//! ponytail: a whole walk of the LSDB per SPF run, like the SPF itself.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use nos_proto::topology::{
    LsAttr, LsAttrs, LsKey, LsLinkId, LsNode, LsNodeFlags, LsPrefixFlags, LsProtocol, LsSid,
    TopologyMap,
};
use nos_spf::flex::{self, Fad};

use crate::lsdb::Lsdb;
use crate::originate::{FLAGS_ATT_MASK, FLAG_OL};
use crate::packet::{
    adj_sids, cap_flag, link_id, merge_fad, prefix_sids, sr, sub_tlvs, LanId, SidLabel, SystemId,
    Tlv, MT_IPV6,
};
use crate::spf;

/// Sub-TLVs of a TLV 22 entry with no other reader here (RFC 5305 section 3).
const SUB_MAX_BANDWIDTH: u8 = 9;
const SUB_MAX_RESERVABLE: u8 = 10;
const SUB_UNRESERVED: u8 = 11;
/// Sub-TLVs of a prefix entry: administrative tag (RFC 5130 section 3.1),
/// attribute flags (RFC 7794 section 2.1), flexible algorithm metric (RFC 9350
/// section 8).
const SUB_TAG: u8 = 1;
const SUB_PREFIX_FLAGS: u8 = 4;
const SUB_FLEX_METRIC: u8 = 6;
/// IPv6 TE Router ID TLV (RFC 6119 section 4.4).
const TLV_IPV6_TE_ROUTER_ID: u8 = 140;
/// The RSVP-TE bit of the standard application bit mask (RFC 8919 section 4.1).
const SABM_R: u8 = 0x80;
/// The topology of a link with a pseudonode end: its LSP names none and
/// serves all (RFC 5120 section 3).
const ANY_MT: u16 = u16::MAX;

struct Link<'a> {
    mt: u16,
    to: LanId,
    metric: u32,
    /// 1 byte for a narrow metric (TLV 2), 3 for a wide one.
    width: u8,
    sub: &'a [u8],
}

struct Prefix<'a> {
    mt: u16,
    net: IpNet,
    metric: u32,
    down: bool,
    sub: &'a [u8],
}

#[derive(Default)]
struct Node<'a> {
    attrs: LsAttrs,
    algorithms: Option<Vec<u8>>,
    fads: Vec<Fad>,
    links: Vec<Link<'a>>,
    prefixes: Vec<Prefix<'a>>,
}

/// Both levels: their LSDB and the systems the SPF reached, ourselves included.
#[must_use]
pub fn build(levels: [(&Lsdb, &BTreeSet<SystemId>); 2]) -> TopologyMap {
    let mut out = TopologyMap::new();
    for ((db, reach), protocol) in levels
        .into_iter()
        .zip([LsProtocol::IsisL1, LsProtocol::IsisL2])
    {
        level(db, reach, protocol, &mut out);
    }
    out
}

fn level(db: &Lsdb, reach: &BTreeSet<SystemId>, protocol: LsProtocol, out: &mut TopologyMap) {
    let nodes = parse(db);
    // A link with a pseudonode end counts in every topology.
    let mt_of = |a: LanId, l: &Link| {
        if a.pseudonode != 0 || l.to.pseudonode != 0 {
            ANY_MT
        } else {
            l.mt
        }
    };
    let listed: HashSet<(LanId, LanId, u16)> = nodes
        .iter()
        .flat_map(|(k, n)| n.links.iter().map(|l| (*k, l.to, mt_of(*k, l))))
        .collect();
    let two_way = |a: LanId, l: &Link| listed.contains(&(l.to, a, mt_of(a, l)));
    let reached: HashSet<LanId> = nodes
        .iter()
        .filter(|(k, n)| {
            if k.pseudonode == 0 {
                return reach.contains(&k.system_id);
            }
            let mut members = n.links.iter().filter(|l| two_way(**k, l));
            members.any(|l| reach.contains(&l.to.system_id))
        })
        .map(|(k, _)| *k)
        .collect();
    for (k, mut n) in nodes.into_iter().filter(|(k, _)| reached.contains(k)) {
        n.attrs.extend(n.algorithms.map(LsAttr::SrAlgorithms));
        // ponytail: a definition with a sub-TLV we do not read (exclude SRLG,
        // or an unknown one) is left out; RFC 9351 section 3.6 has a TLV that
        // names the types instead.
        n.attrs
            .extend(n.fads.into_iter().filter(|f| !f.unsupported).map(|f| {
                LsAttr::FlexAlgoDefinition {
                    algorithm: f.algorithm,
                    metric_type: f.metric_type,
                    calc_type: f.calc_type,
                    priority: f.priority,
                    exclude: f.exclude,
                    include_any: f.include_any,
                    include_all: f.include_all,
                    flags: f.flags,
                }
            }));
        let node = ls_node(k);
        // The wide entries, then the lowest metric: the first of equal keys
        // stays (parallel links nothing tells apart, as in the SPF).
        n.links.sort_by_key(|l| (l.width == 1, l.metric));
        let wide: HashSet<LanId> = n
            .links
            .iter()
            .filter(|l| l.width > 1)
            .map(|l| l.to)
            .collect();
        for l in &n.links {
            if !reached.contains(&l.to) || !two_way(k, l) || (l.width == 1 && wide.contains(&l.to))
            {
                continue;
            }
            let key = LsKey::Link {
                protocol,
                local: node.clone(),
                remote: ls_node(l.to),
                id: descriptors(l),
            };
            out.entry(key).or_insert_with(|| link_attrs(l));
        }
        for p in &n.prefixes {
            let key = LsKey::Prefix {
                protocol,
                node: node.clone(),
                mt_id: (p.mt != 0).then_some(p.mt),
                route_type: None,
                prefix: p.net,
            };
            out.entry(key).or_insert_with(|| prefix_attrs(p));
        }
        out.insert(LsKey::Node { protocol, node }, n.attrs);
    }
}

fn ls_node(k: LanId) -> LsNode {
    let mut router = k.system_id.0.to_vec();
    if k.pseudonode != 0 {
        router.push(k.pseudonode);
    }
    LsNode { area: None, router }
}

fn parse(db: &Lsdb) -> BTreeMap<LanId, Node<'_>> {
    let mut nodes: BTreeMap<LanId, Node> = BTreeMap::new();
    for (id, e) in db.map.iter().filter(|(_, e)| !e.is_purged()) {
        let n = nodes
            .entry(LanId {
                system_id: id.system_id,
                pseudonode: id.pseudonode,
            })
            .or_default();
        let flags = LsNodeFlags {
            overload: e.lsp.flags & FLAG_OL != 0,
            attached: e.lsp.flags & FLAGS_ATT_MASK != 0,
            ..LsNodeFlags::default()
        };
        if id.fragment == 0 && flags != LsNodeFlags::default() {
            n.attrs.push(LsAttr::NodeFlags(flags));
        }
        let mut narrow = spf::Node::default();
        for t in &e.lsp.tlvs {
            tlv(t, n, &mut narrow);
        }
        n.links.extend(narrow.neighbors.iter().map(|x| Link {
            mt: 0,
            to: x.to,
            metric: x.metric,
            width: 1,
            sub: &[],
        }));
        n.prefixes.extend(narrow.prefixes.iter().map(|x| Prefix {
            mt: 0,
            net: x.prefix,
            metric: x.metric,
            down: x.up_down,
            sub: &[],
        }));
    }
    nodes
}

fn tlv<'a>(t: &'a Tlv, n: &mut Node<'a>, narrow: &mut spf::Node) {
    let mt = if matches!(t, Tlv::MtIsReach(..) | Tlv::MtIpv6Reach(..)) {
        MT_IPV6
    } else {
        0
    };
    match t {
        Tlv::AreaAddresses(a) => n.attrs.extend(a.iter().cloned().map(LsAttr::IsisArea)),
        Tlv::Hostname(h) => n.attrs.push(LsAttr::NodeName(h.clone())),
        Tlv::TeRouterId(a) => n.attrs.push(LsAttr::LocalRouterId(IpAddr::V4(*a))),
        Tlv::MultiTopology(m) => {
            let ids = m.iter().map(|e| e.mt_id).collect();
            n.attrs.push(LsAttr::Topologies(ids));
        }
        // A capability with the D flag is a copy of another level's.
        Tlv::RouterCapability(c) if c.flags & cap_flag::D == 0 => {
            if let Some(s) = c.sr_capabilities() {
                let block = |&(base, range): &(u32, u32)| (range, LsSid::Label(base));
                n.attrs.push(LsAttr::SrCapabilities {
                    flags: s.flags,
                    ranges: s.srgb.iter().map(block).collect(),
                });
            }
            n.algorithms = n.algorithms.take().or_else(|| c.sr_algorithms());
            for f in c.fads() {
                match n.fads.iter_mut().find(|o| o.algorithm == f.algorithm) {
                    Some(o) => merge_fad(o, f),
                    None => n.fads.push(f),
                }
            }
        }
        Tlv::ExtendedIsReach(r) | Tlv::MtIsReach(MT_IPV6, r) => {
            n.links.extend(r.iter().map(|x| Link {
                mt,
                to: x.neighbor,
                metric: x.metric,
                width: 3,
                sub: &x.sub_tlvs,
            }));
        }
        Tlv::ExtendedIpReach(r) => n.prefixes.extend(r.iter().map(|x| Prefix {
            mt,
            net: IpNet::V4(x.prefix),
            metric: x.metric,
            down: x.up_down,
            sub: &x.sub_tlvs,
        })),
        Tlv::Ipv6Reach(r) | Tlv::MtIpv6Reach(MT_IPV6, r) => {
            n.prefixes.extend(r.iter().map(|x| Prefix {
                mt,
                net: IpNet::V6(x.prefix),
                metric: x.metric,
                down: x.up_down,
                sub: &x.sub_tlvs,
            }));
        }
        Tlv::Unknown { ty, data } if *ty == TLV_IPV6_TE_ROUTER_ID => {
            if let Some(a) = v6(data) {
                n.attrs.push(LsAttr::LocalRouterId(IpAddr::V6(a)));
            }
        }
        Tlv::Unknown { ty, data } => spf::narrow(*ty, data, narrow),
        _ => {}
    }
}

fn v4(v: &[u8]) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::from(<[u8; 4]>::try_from(v).ok()?))
}

fn v6(v: &[u8]) -> Option<Ipv6Addr> {
    let a = Ipv6Addr::from(<[u8; 16]>::try_from(v).ok()?);
    (!a.is_unicast_link_local()).then_some(a)
}

fn word(v: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(v.try_into().ok()?))
}

/// The link descriptors: the addresses of the link, or its identifiers when it
/// has none (RFC 9552 section 5.2.2).
fn descriptors(l: &Link) -> LsLinkId {
    let mut id = LsLinkId::default();
    let mut ids = None;
    for (t, v) in sub_tlvs(l.sub) {
        match t {
            link_id::LOCAL_V4 => id.local_v4 = id.local_v4.or(v4(v)),
            link_id::REMOTE_V4 => id.remote_v4 = id.remote_v4.or(v4(v)),
            link_id::LOCAL_V6 => id.local_v6 = id.local_v6.or(v6(v)),
            link_id::REMOTE_V6 => id.remote_v6 = id.remote_v6.or(v6(v)),
            link_id::IDS if v.len() == 8 => ids = ids.or(word(&v[..4]).zip(word(&v[4..]))),
            _ => {}
        }
    }
    if id == LsLinkId::default() {
        id.ids = ids;
    }
    id.mt_id = (l.mt != 0).then_some(l.mt);
    id
}

fn sid(s: SidLabel) -> LsSid {
    match s {
        SidLabel::Index(i) => LsSid::Index(i),
        SidLabel::Label(l) => LsSid::Label(l),
    }
}

/// One attribute of a link, from a legacy sub-TLV or one inside an ASLA; the
/// flag says that it may be application-specific (RFC 9294 table 1).
fn link_attr(t: u8, v: &[u8]) -> Option<(LsAttr, bool)> {
    Some(match (t, v) {
        (sr::ATTR_ADMIN_GROUP, _) => (LsAttr::AdminGroup(word(v)?), true),
        (sr::ATTR_EXT_ADMIN_GROUP, _) => (LsAttr::ExtAdminGroup(flex::bytes_words(v)?), true),
        (sr::ATTR_TE_METRIC, &[hi, mid, lo]) => {
            (LsAttr::TeMetric(u32::from_be_bytes([0, hi, mid, lo])), true)
        }
        (sr::ATTR_MIN_MAX_DELAY, _) => {
            let (min, max) = flex::delays(v)?;
            (LsAttr::MinMaxDelay(min, max), true)
        }
        (SUB_MAX_BANDWIDTH, _) => (LsAttr::MaxBandwidth(word(v)?), false),
        (SUB_MAX_RESERVABLE, _) => (LsAttr::MaxReservableBandwidth(word(v)?), false),
        (SUB_UNRESERVED, _) => {
            let words: [u32; 8] = flex::bytes_words(v)?.try_into().ok()?;
            (LsAttr::UnreservedBandwidth(words), false)
        }
        _ => return None,
    })
}

/// A bit mask in the 0, 4 or 8 bytes of RFC 9294 section 2; IS-IS packs it.
fn mask(m: &[u8]) -> Vec<u8> {
    let mut m = m.to_vec();
    m.resize(m.len().next_multiple_of(4), 0);
    m
}

/// The attributes of a link by the rules of RFC 9294 section 4: legacy ones at
/// the top; those of an ASLA inside one, with its L flag the legacy ones; the
/// bandwidths and everything for RSVP-TE at the top.
fn link_attrs(l: &Link) -> LsAttrs {
    let mut out = vec![LsAttr::IgpMetric {
        metric: l.metric,
        width: l.width,
    }];
    let legacy: Vec<(LsAttr, bool)> = sub_tlvs(l.sub)
        .filter_map(|(t, v)| link_attr(t, v))
        .collect();
    out.extend(legacy.iter().map(|(a, _)| a.clone()));
    for (_, v) in sub_tlvs(l.sub).filter(|(t, _)| *t == sr::SUB_ASLA) {
        let [s, u, rest @ ..] = v else { continue };
        let (len_s, len_u) = (usize::from(s & 0x7f), usize::from(u & 0x7f));
        if len_s > 8 || len_u > 8 || rest.len() < len_s + len_u {
            continue;
        }
        let (sabm, rest) = rest.split_at(len_s);
        let (udabm, rest) = rest.split_at(len_u);
        let own: Vec<(LsAttr, bool)> = if s & sr::ASLA_L != 0 {
            legacy.clone()
        } else {
            sub_tlvs(rest)
                .filter_map(|(t, v)| link_attr(t, v))
                .collect()
        };
        let (mut sabm, udabm) = (mask(sabm), mask(udabm));
        let all = sabm.is_empty() && udabm.is_empty();
        let rsvp = sabm.first().is_some_and(|b| b & SABM_R != 0);
        if let Some(b) = sabm.first_mut() {
            *b &= !SABM_R;
        }
        for (a, specific) in &own {
            if (rsvp || !specific) && !out.contains(a) {
                out.push(a.clone());
            }
        }
        let attrs: LsAttrs = own.into_iter().filter(|a| a.1).map(|a| a.0).collect();
        let named = sabm.iter().chain(&udabm).any(|b| *b != 0);
        if !attrs.is_empty() && (all || named) {
            out.push(LsAttr::AppSpecific { sabm, udabm, attrs });
        }
    }
    for s in adj_sids(l.sub) {
        let (flags, weight, sid) = (s.flags, s.weight, sid(s.sid));
        out.push(match s.neighbor {
            None => LsAttr::AdjSid { flags, weight, sid },
            Some(n) => LsAttr::LanAdjSid {
                flags,
                weight,
                neighbor: n.0.to_vec(),
                sid,
            },
        });
    }
    out
}

fn prefix_attrs(p: &Prefix) -> LsAttrs {
    let mut out = vec![LsAttr::PrefixMetric(p.metric)];
    if p.down {
        out.push(LsAttr::PrefixFlags(LsPrefixFlags {
            down: true,
            ..LsPrefixFlags::default()
        }));
    }
    for (t, v) in sub_tlvs(p.sub) {
        match (t, v) {
            (SUB_TAG, _) => out.extend(flex::bytes_words(v).map(LsAttr::RouteTag)),
            (SUB_PREFIX_FLAGS, [_, ..]) => out.push(LsAttr::PrefixAttrFlags(v.to_vec())),
            (SUB_FLEX_METRIC, [algorithm, metric @ ..]) => {
                out.extend(word(metric).map(|metric| LsAttr::FlexAlgoPrefixMetric {
                    algorithm: *algorithm,
                    flags: 0,
                    metric,
                }));
            }
            _ => {}
        }
    }
    out.extend(prefix_sids(p.sub).into_iter().map(|s| LsAttr::PrefixSid {
        flags: s.flags,
        algorithm: s.algorithm,
        sid: sid(s.sid),
    }));
    out
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use nos_proto::topology::diff_frames;
    use nos_proto::IsisLevel;

    use super::*;
    use crate::packet::{
        encode_link_attrs, put_link_address, put_link_ids, AdjSid, IpReach4, IpReach6, IsReach,
        Lsp, LspId, MtEntry, PrefixSid, RouterCap, SrCapabilities,
    };

    fn sys(n: u8) -> SystemId {
        SystemId([0, 0, 0, 0, 0, n])
    }

    fn lan(n: u8, pseudonode: u8) -> LanId {
        LanId {
            system_id: sys(n),
            pseudonode,
        }
    }

    fn to(neighbor: LanId, metric: u32, sub_tlvs: Vec<u8>) -> IsReach {
        IsReach {
            neighbor,
            metric,
            sub_tlvs,
        }
    }

    fn put(db: &mut Lsdb, from: LanId, flags: u8, tlvs: Vec<Tlv>) {
        let lsp = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1200,
            lsp_id: LspId {
                system_id: from.system_id,
                pseudonode: from.pseudonode,
                fragment: 0,
            },
            sequence: 1,
            checksum: 0,
            flags,
            tlvs,
        };
        assert!(db.install(lsp, None, Instant::now(), true, &[]));
    }

    fn l2(db: &Lsdb, reach: &[u8]) -> TopologyMap {
        let none = Lsdb::new(IsisLevel::L2);
        let set = reach.iter().map(|n| sys(*n)).collect();
        build([(&none, &BTreeSet::new()), (db, &set)])
    }

    fn links(m: &TopologyMap) -> Vec<(Vec<u8>, Vec<u8>, LsLinkId, LsAttrs)> {
        let of = |(k, a): (&LsKey, &LsAttrs)| match k {
            LsKey::Link {
                local, remote, id, ..
            } => Some((
                local.router.clone(),
                remote.router.clone(),
                id.clone(),
                a.clone(),
            )),
            _ => None,
        };
        m.iter().filter_map(of).collect()
    }

    fn nodes(m: &TopologyMap) -> Vec<Vec<u8>> {
        let of = |k: &LsKey| match k {
            LsKey::Node { node, .. } => Some(node.router.clone()),
            _ => None,
        };
        m.keys().filter_map(of).collect()
    }

    fn metric(metric: u32) -> LsAttr {
        LsAttr::IgpMetric { metric, width: 3 }
    }

    #[test]
    fn parallel_links_differ_and_a_one_way_link_is_not_exported() {
        let ends = |a: u8, b: u8, sw: bool| {
            let at = |h: u8| IpAddr::from([10, 0, a, h]);
            let mut s = Vec::new();
            put_link_address(&mut s, false, at(if sw { b } else { 1 }));
            put_link_address(&mut s, true, at(if sw { 1 } else { b }));
            s
        };
        let mut ids = Vec::new();
        put_link_ids(&mut ids, 7, 9);
        let mut db = Lsdb::new(IsisLevel::L2);
        let a = vec![
            to(lan(2, 0), 10, ends(1, 2, false)),
            to(lan(2, 0), 20, ends(2, 2, false)),
            to(lan(2, 0), 30, ids),
            to(lan(3, 0), 10, vec![]), // 3 does not list us
            to(lan(4, 0), 10, vec![]), // 4 is not reached
        ];
        put(&mut db, lan(1, 0), 0, vec![Tlv::ExtendedIsReach(a)]);
        let b = to(lan(1, 0), 10, ends(1, 2, true));
        put(&mut db, lan(2, 0), 0, vec![Tlv::ExtendedIsReach(vec![b])]);
        put(&mut db, lan(3, 0), 0, vec![]);
        let four = Tlv::ExtendedIsReach(vec![to(lan(1, 0), 10, vec![])]);
        put(&mut db, lan(4, 0), 0, vec![four]);
        let m = l2(&db, &[1, 2, 3]);
        assert_eq!(nodes(&m).len(), 3);
        let one = sys(1).0.to_vec();
        let l = links(&m);
        assert_eq!(l.len(), 4);
        let from_1: Vec<_> = l.iter().filter(|l| l.0 == one).collect();
        assert_eq!(from_1.len(), 3);
        assert_eq!(from_1[0].2.remote_v4, Some([10, 0, 1, 2].into()));
        assert_eq!((from_1[0].2.ids, &from_1[0].3), (None, &vec![metric(10)]));
        assert_eq!(from_1[1].3, [metric(20)]);
        assert_eq!(from_1[2].2.local_v4, None);
        assert_eq!(from_1[2].2.ids, Some((7, 9)));

        // A refresh (a new sequence number) changes nothing.
        let mut fresh = Lsdb::new(IsisLevel::L2);
        for e in db.map.values() {
            let mut lsp = e.lsp.clone();
            lsp.sequence += 1;
            assert!(fresh.install(lsp, None, Instant::now(), true, &[]));
        }
        assert_eq!(diff_frames(&m, &l2(&fresh, &[1, 2, 3])), vec![]);
    }

    #[test]
    fn a_lan_is_a_pseudonode_and_both_topologies_use_it() {
        let mut db = Lsdb::new(IsisLevel::L2);
        let pn = lan(2, 5);
        for n in [1, 2] {
            let mt = |mt_id| MtEntry {
                mt_id,
                overload: false,
                attached: false,
            };
            let tlvs = vec![
                Tlv::ExtendedIsReach(vec![to(pn, 10, vec![])]),
                Tlv::MtIsReach(MT_IPV6, vec![to(pn, 11, vec![])]),
                Tlv::MultiTopology(vec![mt(0), mt(2)]),
            ];
            put(&mut db, lan(n, 0), 0, tlvs);
        }
        let members = vec![to(lan(1, 0), 0, vec![]), to(lan(2, 0), 0, vec![])];
        put(&mut db, pn, 0, vec![Tlv::ExtendedIsReach(members)]);
        // A pseudonode nobody reachable lists.
        let lone = Tlv::ExtendedIsReach(vec![to(lan(1, 0), 0, vec![])]);
        put(&mut db, lan(3, 1), 0, vec![lone]);
        let m = l2(&db, &[1, 2]);
        assert_eq!(
            nodes(&m),
            [
                sys(1).0.to_vec(),
                sys(2).0.to_vec(),
                vec![0, 0, 0, 0, 0, 2, 5]
            ]
        );
        let l = links(&m);
        // Two per member (one per topology), and two from the pseudonode.
        assert_eq!(l.len(), 6);
        let mts = |mt| l.iter().filter(|l| l.2.mt_id == mt).count();
        assert_eq!((mts(None), mts(Some(2))), (4, 2));
        let key = LsKey::Node {
            protocol: LsProtocol::IsisL2,
            node: ls_node(lan(1, 0)),
        };
        assert_eq!(m[&key], [LsAttr::Topologies(vec![0, 2])]);
    }

    #[test]
    fn node_and_prefix_attributes() {
        let mut db = Lsdb::new(IsisLevel::L2);
        let caps = SrCapabilities {
            flags: sr::CAP_I,
            srgb: vec![(16000, 8000)],
        };
        let id = Ipv4Addr::new(1, 1, 1, 1);
        let fad = |algorithm, unsupported| {
            let f = Fad {
                algorithm,
                priority: 9,
                exclude: vec![2],
                ..Fad::default()
            };
            let mut c = RouterCap::fad(id, &f);
            if unsupported {
                // Exclude SRLG (5), empty, inside the definition.
                c.sub_tlvs.extend([5, 0]);
                c.sub_tlvs[1] += 2;
            }
            Tlv::RouterCapability(c)
        };
        let mut leaked = RouterCap::sr(id, cap_flag::D, &caps, &[7]);
        leaked.flags = cap_flag::D;
        let psid = PrefixSid {
            flags: sr::PREFIX_N,
            algorithm: 0,
            sid: SidLabel::Index(5),
        };
        let mut sub = psid.encode();
        sub.extend([SUB_TAG, 4, 0, 0, 0, 77, SUB_PREFIX_FLAGS, 1, 0x20]);
        sub.extend([SUB_FLEX_METRIC, 5, 128, 0, 0, 0, 3]);
        let v6 = |mt: bool| {
            let r = vec![IpReach6 {
                metric: 1,
                up_down: false,
                external: false,
                prefix: "2001:db8::1/128".parse().unwrap(),
                sub_tlvs: vec![],
            }];
            if mt {
                Tlv::MtIpv6Reach(MT_IPV6, r)
            } else {
                Tlv::Ipv6Reach(r)
            }
        };
        let tlvs = vec![
            Tlv::RouterCapability(leaked),
            Tlv::AreaAddresses(vec![vec![0x49, 0, 1]]),
            Tlv::Hostname("r1".into()),
            Tlv::TeRouterId(id),
            Tlv::Unknown {
                ty: TLV_IPV6_TE_ROUTER_ID,
                data: Ipv6Addr::LOCALHOST.octets().to_vec(),
            },
            Tlv::RouterCapability(RouterCap::sr(id, 0, &caps, &[0, 128])),
            fad(128, false),
            fad(129, true),
            Tlv::ExtendedIpReach(vec![IpReach4 {
                metric: 5,
                up_down: true,
                prefix: "1.1.1.1/32".parse().unwrap(),
                sub_tlvs: sub,
            }]),
            v6(false),
            v6(true),
            // The narrow copy of the same prefix does not replace it, another
            // prefix is exported.
            Tlv::Unknown {
                ty: 128,
                data: [
                    [9, 0, 0, 0, 1, 1, 1, 1, 255, 255, 255, 255],
                    [9, 0, 0, 0, 10, 9, 0, 0, 255, 255, 0, 0],
                ]
                .concat(),
            },
        ];
        put(&mut db, lan(1, 0), FLAG_OL | 0x08, tlvs);
        let m = l2(&db, &[1]);
        let node = ls_node(lan(1, 0));
        let protocol = LsProtocol::IsisL2;
        let key = LsKey::Node {
            protocol,
            node: node.clone(),
        };
        assert_eq!(
            m[&key],
            [
                LsAttr::NodeFlags(LsNodeFlags {
                    overload: true,
                    attached: true,
                    ..LsNodeFlags::default()
                }),
                LsAttr::IsisArea(vec![0x49, 0, 1]),
                LsAttr::NodeName("r1".into()),
                LsAttr::LocalRouterId(id.into()),
                LsAttr::LocalRouterId(Ipv6Addr::LOCALHOST.into()),
                LsAttr::SrCapabilities {
                    flags: sr::CAP_I,
                    ranges: vec![(8000, LsSid::Label(16000))],
                },
                LsAttr::SrAlgorithms(vec![0, 128]),
                LsAttr::FlexAlgoDefinition {
                    algorithm: 128,
                    metric_type: 0,
                    calc_type: 0,
                    priority: 9,
                    exclude: vec![2],
                    include_any: vec![],
                    include_all: vec![],
                    flags: vec![],
                },
            ]
        );
        let at = |mt_id, prefix: &str| {
            m[&LsKey::Prefix {
                protocol,
                node: node.clone(),
                mt_id,
                route_type: None,
                prefix: prefix.parse().unwrap(),
            }]
                .clone()
        };
        assert_eq!(
            at(None, "1.1.1.1/32"),
            [
                LsAttr::PrefixMetric(5),
                LsAttr::PrefixFlags(LsPrefixFlags {
                    down: true,
                    ..LsPrefixFlags::default()
                }),
                LsAttr::RouteTag(vec![77]),
                LsAttr::PrefixAttrFlags(vec![0x20]),
                LsAttr::FlexAlgoPrefixMetric {
                    algorithm: 128,
                    flags: 0,
                    metric: 3,
                },
                LsAttr::PrefixSid {
                    flags: sr::PREFIX_N,
                    algorithm: 0,
                    sid: LsSid::Index(5),
                },
            ]
        );
        assert_eq!(at(None, "10.9.0.0/16"), [LsAttr::PrefixMetric(9)]);
        for mt in [None, Some(2)] {
            assert_eq!(at(mt, "2001:db8::1/128"), [LsAttr::PrefixMetric(1)]);
        }
        assert_eq!(m.len(), 5);
    }

    /// RFC 9294 section 4: where each attribute of a link goes.
    #[test]
    fn application_specific_link_attributes() {
        let attrs = |sub: &[u8]| {
            let l = Link {
                mt: 0,
                to: lan(2, 0),
                metric: 10,
                width: 3,
                sub,
            };
            link_attrs(&l)[1..].to_vec()
        };
        let te = [sr::ATTR_TE_METRIC, 3, 0, 0, 9];
        let bw = [SUB_MAX_BANDWIDTH, 4, 1, 2, 3, 4];
        let app = |bits: Vec<u8>, attrs| LsAttr::AppSpecific {
            sabm: bits,
            udabm: vec![],
            attrs,
        };
        let asla = |head: &[u8], inner: &[u8]| {
            let len = u8::try_from(head.len() + inner.len()).unwrap();
            [&[sr::SUB_ASLA, len], head, inner].concat()
        };
        // Our own form: flexible algorithm only.
        let ours = encode_link_attrs(&flex::LinkAttrs {
            admin_groups: vec![1],
            te_metric: Some(9),
            delay: Some((5, 6)),
        });
        assert_eq!(
            attrs(&ours),
            [app(
                vec![sr::SABM_X, 0, 0, 0],
                vec![
                    LsAttr::ExtAdminGroup(vec![1]),
                    LsAttr::TeMetric(9),
                    LsAttr::MinMaxDelay(5, 6)
                ]
            )]
        );
        // The L flag takes the legacy values; a bandwidth stays at the top.
        let legacy = [&te[..], &bw, &asla(&[0x81, 0, sr::SABM_X], &[])].concat();
        let bandwidth = LsAttr::MaxBandwidth(0x0102_0304);
        assert_eq!(
            attrs(&legacy),
            [
                LsAttr::TeMetric(9),
                bandwidth.clone(),
                app(vec![sr::SABM_X, 0, 0, 0], vec![LsAttr::TeMetric(9)])
            ]
        );
        // RSVP-TE alone: the top only; with another application both.
        let r = asla(&[1, 0, SABM_R], &te);
        assert_eq!(attrs(&r), [LsAttr::TeMetric(9)]);
        let both = asla(&[1, 0, SABM_R | sr::SABM_X], &[&te[..], &bw].concat());
        assert_eq!(
            attrs(&both),
            [
                LsAttr::TeMetric(9),
                bandwidth,
                app(vec![sr::SABM_X, 0, 0, 0], vec![LsAttr::TeMetric(9)])
            ]
        );
        // No mask: any application. A truncated one is ignored.
        let any = asla(&[0, 0], &te);
        assert_eq!(attrs(&any), [app(vec![], vec![LsAttr::TeMetric(9)])]);
        assert_eq!(attrs(&asla(&[4, 4, 0], &[])), []);

        // The legacy ones of RSVP-TE, and both kinds of Adj-SID.
        let mut sub = vec![sr::ATTR_ADMIN_GROUP, 4, 0, 0, 0, 3];
        sub.extend([SUB_MAX_RESERVABLE, 4, 0, 0, 0, 1, SUB_UNRESERVED, 32]);
        sub.extend([0; 32]);
        for neighbor in [None, Some(sys(3))] {
            let s = AdjSid {
                flags: sr::ADJ_V | sr::ADJ_L,
                weight: 1,
                neighbor,
                sid: SidLabel::Label(24000),
            };
            sub.extend(s.encode());
        }
        let (flags, sid) = (sr::ADJ_V | sr::ADJ_L, LsSid::Label(24000));
        assert_eq!(
            attrs(&sub),
            [
                LsAttr::AdminGroup(3),
                LsAttr::MaxReservableBandwidth(1),
                LsAttr::UnreservedBandwidth([0; 8]),
                LsAttr::AdjSid {
                    flags,
                    weight: 1,
                    sid
                },
                LsAttr::LanAdjSid {
                    flags,
                    weight: 1,
                    neighbor: sys(3).0.to_vec(),
                    sid
                },
            ]
        );
    }

    /// The record the plan asks for: `cargo test --release -p nos-isis
    /// topology_benchmark -- --ignored --nocapture`.
    #[test]
    #[ignore = "benchmark"]
    fn topology_benchmark() {
        let mut db = Lsdb::new(IsisLevel::L2);
        let of = |n: u32| {
            let [.., hi, lo] = n.to_be_bytes();
            SystemId([0, 0, 0, 0, hi, lo])
        };
        let all = 2000u32;
        for n in 0..all {
            let near = [n + all - 1, n + 1, n + all - 40, n + 40].map(|m| {
                let neighbor = LanId {
                    system_id: of(m % all),
                    pseudonode: 0,
                };
                to(neighbor, 10, vec![])
            });
            let prefix = |i: u32| IpReach4 {
                metric: 10,
                up_down: false,
                prefix: ipnet::Ipv4Net::new(Ipv4Addr::from(0x0a00_0000 + n * 8 + i), 32).unwrap(),
                sub_tlvs: vec![],
            };
            let from = LanId {
                system_id: of(n),
                pseudonode: 0,
            };
            let tlvs = vec![
                Tlv::ExtendedIsReach(near.to_vec()),
                Tlv::ExtendedIpReach((0..5).map(prefix).collect()),
            ];
            put(&mut db, from, 0, tlvs);
        }
        let reach = (0..all).map(of).collect();
        let none = Lsdb::new(IsisLevel::L2);
        let t = Instant::now();
        let m = build([(&none, &BTreeSet::new()), (&db, &reach)]);
        let built = t.elapsed();
        let t = Instant::now();
        let d = diff_frames(&m, &m.clone());
        println!(
            "{} objects of {all} routers: build {built:?}, diff {:?} ({} frames)",
            m.len(),
            t.elapsed(),
            d.len()
        );
    }
}
