//! RFC 8667 segment routing over IS-IS. Pure: the received SR state of one
//! level ([`SrDb`], read from the LSDB, so always current), the Prefix-SID
//! conflict rule, the per-hop label rule of section 2.1.1.3, the dynamic
//! Adj-SID labels and the ILM `nos-ribd` installs.
//!
//! The flexible algorithms (RFC 9350) add their Prefix-SIDs and definitions.
//!
//! `ponytail:` first SRGB range only (ceiling: an index
//! past the first range has no label); no explicit-null egress entries
//! (labels 0/2 in the ILM; ceiling: a neighbour that pushes explicit null
//! toward our SID); no SR Local Block, SRMS or TLV 149/150.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;
use nos_proto::schema::{FlexAlgorithm, FlexMetricType, IsisPrefixSid};
use nos_proto::{
    IlmRoute, IlmSid, IsisAdjSidSummary, IsisFlexDefinition, IsisFlexSid, IsisLevel,
    IsisLinkAttributes, IsisPrefixSidSummary, IsisSrAlgorithms, IsisSrSummary, IsisSrgb, NextHop,
    Srv6LocatorSummary, Srv6RouterSummary, Srv6SidSummary,
};
use nos_spf::flex::{self, Fad};
use tracing::debug;

use crate::lsdb::Lsdb;
use crate::packet::{
    self, cap_flag, sr, AdjSid, EndX, LanId, PrefixSid, SidLabel, Srv6Loc, SystemId, Tlv, MT_IPV6,
};

/// IPv4 explicit null (RFC 3032).
pub const EXPLICIT_NULL_V4: u32 = 0;
/// IPv6 explicit null (RFC 3032).
pub const EXPLICIT_NULL_V6: u32 = 2;
/// First dynamic Adj-SID label, as `nos-ospfd`: above the default SRGB
/// (16000-23999) and the VPN labels.
pub const ADJ_SID_BASE: u32 = 24000;
/// The highest label `nos-ribd` accepts (RFC 3032).
const MAX_LABEL: u32 = 1_048_574;

/// One level's received segment routing state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SrDb {
    /// Each router's first SRGB range `(first label, size)`.
    pub srgb: BTreeMap<SystemId, (u32, u32)>,
    /// Every Prefix-SID: `(topology, prefix, algorithm)` to its advertisers.
    /// Topology 0 is TLVs 135 and 236, [`MT_IPV6`] is TLV 237.
    pub prefix_sids: BTreeMap<(u16, IpNet, u8), Vec<(SystemId, PrefixSid)>>,
    /// Each router's Adj-SIDs and LAN-Adj-SIDs: topology (TLV 22 or 222),
    /// neighbour, SID.
    pub adj_sids: BTreeMap<SystemId, Vec<(u16, LanId, AdjSid)>>,
    /// The SR-Algorithms each router announces.
    pub algorithms: BTreeMap<SystemId, Vec<u8>>,
    /// The flexible algorithm definitions each router advertises, one per
    /// algorithm.
    pub fads: BTreeMap<SystemId, Vec<Fad>>,
    /// The routers with the `SRv6` capability.
    pub srv6: BTreeSet<SystemId>,
    /// Every `SRv6` locator.
    pub locators: Vec<(SystemId, Srv6Loc)>,
    /// Every End.X and LAN End.X SID: router, neighbour, SID.
    pub end_xs: Vec<(SystemId, LanId, EndX)>,
    /// Every link with flexible-algorithm attributes: router, neighbour; one
    /// entry when TLVs 22 and 222 say the same.
    pub link_attrs: Vec<(SystemId, LanId, flex::LinkAttrs)>,
}

/// The Prefix-SIDs that hold: `(prefix, algorithm)` to the winning
/// advertiser and its SID.
pub type Sids = BTreeMap<(IpNet, u8), (SystemId, PrefixSid)>;

/// Two advertisements that cannot both hold (RFC 8667 section 2.1: the
/// lowest system ID wins, the other is ignored).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Conflict {
    /// The prefix of the ignored advertisement.
    pub prefix: IpNet,
    /// Its SID value (index or label).
    pub value: u32,
    /// Its advertiser.
    pub loser: SystemId,
    /// The advertiser that wins.
    pub winner: SystemId,
    /// The prefix the winner holds the SID for.
    pub winner_prefix: IpNet,
}

/// The value and kind of a SID, as an ordered key.
fn sid_key(s: SidLabel) -> (bool, u32) {
    match s {
        SidLabel::Label(l) => (true, l),
        SidLabel::Index(i) => (false, i),
    }
}

impl SrDb {
    /// Reads every live LSP of `db`. A TLV 242 with the D flag is a copy
    /// leaked from level 2 (RFC 7981 section 4): not the router's own SRGB.
    #[must_use]
    pub fn from_lsdb(db: &Lsdb) -> Self {
        let mut out = Self::default();
        for (id, e) in &db.map {
            if e.is_purged() {
                continue;
            }
            let from = id.system_id;
            for t in &e.lsp.tlvs {
                match t {
                    Tlv::RouterCapability(c)
                        if id.pseudonode == 0 && c.flags & cap_flag::D == 0 =>
                    {
                        if let Some(range) =
                            c.sr_capabilities().and_then(|s| s.srgb.first().copied())
                        {
                            out.srgb.entry(from).or_insert(range);
                        }
                        if c.srv6() {
                            out.srv6.insert(from);
                        }
                        if let Some(a) = c.sr_algorithms() {
                            out.algorithms.entry(from).or_insert(a);
                        }
                        let own = out.fads.entry(from).or_default();
                        for f in c.fads() {
                            match own.iter_mut().find(|o| o.algorithm == f.algorithm) {
                                Some(o) => packet::merge_fad(o, f),
                                None => own.push(f),
                            }
                        }
                    }
                    Tlv::ExtendedIpReach(r) => {
                        for x in r {
                            out.add(0, IpNet::V4(x.prefix), from, &x.sub_tlvs);
                        }
                    }
                    Tlv::Ipv6Reach(r) => {
                        for x in r {
                            out.add(0, IpNet::V6(x.prefix), from, &x.sub_tlvs);
                        }
                    }
                    Tlv::MtIpv6Reach(MT_IPV6, r) => {
                        for x in r {
                            out.add(MT_IPV6, IpNet::V6(x.prefix), from, &x.sub_tlvs);
                        }
                    }
                    Tlv::Srv6Locator(_, l) => {
                        out.locators.extend(l.iter().map(|l| (from, l.clone())));
                    }
                    Tlv::ExtendedIsReach(r) => out.add_adj(0, from, r),
                    Tlv::MtIsReach(MT_IPV6, r) => out.add_adj(MT_IPV6, from, r),
                    _ => {}
                }
            }
        }
        out.fads.retain(|_, f| !f.is_empty());
        out
    }

    fn add_adj(&mut self, mt: u16, from: SystemId, reach: &[packet::IsReach]) {
        for x in reach {
            let end_xs = packet::end_xs(&x.sub_tlvs);
            self.end_xs
                .extend(end_xs.into_iter().map(|e| (from, x.neighbor, e)));
            let link = (from, x.neighbor, packet::link_attrs(&x.sub_tlvs));
            if !link.2.is_empty() && !self.link_attrs.contains(&link) {
                self.link_attrs.push(link);
            }
            let sids = packet::adj_sids(&x.sub_tlvs);
            if !sids.is_empty() {
                let own = self.adj_sids.entry(from).or_default();
                own.extend(sids.into_iter().map(|s| (mt, x.neighbor, s)));
            }
        }
    }

    fn add(&mut self, mt: u16, prefix: IpNet, from: SystemId, sub: &[u8]) {
        let sids = packet::prefix_sids(sub);
        let raw = packet::sub_tlvs(sub)
            .filter(|(t, _)| *t == sr::SUB_PREFIX_SID)
            .count();
        if raw > sids.len() {
            debug!(%prefix, advertiser = %from, "isis prefix-sid ignored: bad V/L flags or length");
        }
        for s in sids {
            if (1..128).contains(&s.algorithm) {
                debug!(%prefix, advertiser = %from, algorithm = s.algorithm, "isis prefix-sid ignored: unknown algorithm");
                continue;
            }
            self.prefix_sids
                .entry((mt, prefix, s.algorithm))
                .or_default()
                .push((from, s));
        }
    }

    /// The label for `sid` in `router`'s SRGB; `None` without an SRGB or
    /// with an index outside it.
    #[must_use]
    pub fn label_in(&self, router: SystemId, sid: SidLabel) -> Option<u32> {
        match sid {
            SidLabel::Label(l) => Some(l),
            SidLabel::Index(i) => {
                let &(base, size) = self.srgb.get(&router)?;
                (i < size).then(|| base + i)
            }
        }
    }

    /// The stack pushed toward neighbour `n` for `sid`, advertised by
    /// `dest` (RFC 8667 section 2.1.1.3): `n` is `dest` and P clear: empty
    /// (PHP); P and E set: explicit null; else the label in `n`'s SRGB.
    #[must_use]
    pub fn stack(
        &self,
        n: SystemId,
        dest: SystemId,
        sid: &PrefixSid,
        v6: bool,
    ) -> Option<Vec<u32>> {
        if n == dest {
            if sid.flags & sr::PREFIX_P == 0 {
                return Some(Vec::new());
            }
            if sid.flags & sr::PREFIX_E != 0 {
                return Some(vec![if v6 {
                    EXPLICIT_NULL_V6
                } else {
                    EXPLICIT_NULL_V4
                }]);
            }
        }
        self.label_in(n, sid.sid).map(|l| vec![l])
    }

    /// The Prefix-SIDs of topology `mt` for the families `(v4, v6)` that
    /// hold, from `reachable` advertisers only. Same prefix, different SIDs:
    /// the lowest system ID wins; same SID, different prefixes: the lowest
    /// system ID (then the lowest prefix, then the lowest algorithm) wins:
    /// all algorithms share one SRGB. The losers are returned.
    #[must_use]
    pub fn resolve(
        &self,
        mt: u16,
        families: (bool, bool),
        reachable: impl Fn(SystemId) -> bool,
    ) -> (Sids, Vec<Conflict>) {
        let mut conflicts = Vec::new();
        let mut by_prefix = Sids::new();
        for ((m, p, algorithm), ads) in &self.prefix_sids {
            let fam = if p.addr().is_ipv4() {
                families.0
            } else {
                families.1
            };
            if *m != mt || !fam {
                continue;
            }
            let mut ads: Vec<(SystemId, PrefixSid)> =
                ads.iter().filter(|(s, _)| reachable(*s)).copied().collect();
            ads.sort_by_key(|(s, _)| *s);
            let Some(&(w, ws)) = ads.first() else {
                continue;
            };
            for &(l, ls) in &ads[1..] {
                if ls.sid != ws.sid {
                    conflicts.push(Conflict {
                        prefix: *p,
                        value: sid_key(ls.sid).1,
                        loser: l,
                        winner: w,
                        winner_prefix: *p,
                    });
                }
            }
            by_prefix.insert((*p, *algorithm), (w, ws));
        }
        let mut order: Vec<(SystemId, (IpNet, u8))> =
            by_prefix.iter().map(|(p, (s, _))| (*s, *p)).collect();
        order.sort();
        let mut owner: BTreeMap<(bool, u32), (SystemId, IpNet)> = BTreeMap::new();
        for (s, p) in order {
            let key = sid_key(by_prefix[&p].1.sid);
            match owner.get(&key) {
                Some(&(ws, wp)) => {
                    by_prefix.remove(&p);
                    conflicts.push(Conflict {
                        prefix: p.0,
                        value: key.1,
                        loser: s,
                        winner: ws,
                        winner_prefix: wp,
                    });
                }
                None => {
                    owner.insert(key, (s, p.0));
                }
            }
        }
        (by_prefix, conflicts)
    }
}

/// The Prefix-SIDs we originate for one configured prefix: algorithm 0, then
/// each flexible algorithm.
#[must_use]
pub fn own_prefix_sids(c: &IsisPrefixSid) -> Vec<PrefixSid> {
    let mk = |algorithm, index, no_php, explicit_null| {
        let mut flags = sr::PREFIX_N;
        if no_php {
            flags |= sr::PREFIX_P;
        }
        if explicit_null {
            flags |= sr::PREFIX_E;
        }
        PrefixSid {
            flags,
            algorithm,
            sid: SidLabel::Index(index),
        }
    };
    std::iter::once(mk(0, c.index, c.no_php, c.explicit_null))
        .chain(
            c.flex_sids
                .iter()
                .map(|f| mk(f.algorithm, f.index, f.no_php, f.explicit_null)),
        )
        .collect()
}

/// The FAD (RFC 9350 section 5.1) of one configured flexible algorithm.
#[must_use]
pub fn own_fad(a: &FlexAlgorithm) -> Fad {
    Fad {
        algorithm: a.id,
        metric_type: match a.metric_type {
            FlexMetricType::Igp => flex::FAD_METRIC_IGP,
            FlexMetricType::Delay => flex::FAD_METRIC_DELAY,
            FlexMetricType::Te => flex::FAD_METRIC_TE,
        },
        calc_type: 0,
        priority: a.priority(),
        exclude: flex::groups_to_words(&a.exclude_admin_groups),
        include_any: flex::groups_to_words(&a.include_any_admin_groups),
        include_all: flex::groups_to_words(&a.include_all_admin_groups),
        flags: Vec::new(),
        unsupported: false,
    }
}

/// A Prefix-SID re-advertised into the other level (section 2.1.1.3): R
/// and P set, E clear.
#[must_use]
pub fn leaked_prefix_sid(s: PrefixSid) -> PrefixSid {
    PrefixSid {
        flags: (s.flags | sr::PREFIX_R | sr::PREFIX_P) & !sr::PREFIX_E,
        ..s
    }
}

/// Dynamic Adj-SID labels per `(circuit, neighbour, IPv6)`, so a flapping
/// adjacency keeps its label. `ponytail:` never freed (as `nos-ospfd`);
/// ceiling: one label per adjacency ever seen, about 1M.
#[derive(Debug, Default)]
pub struct AdjLabels(RefCell<BTreeMap<(String, SystemId, bool), u32>>);

impl AdjLabels {
    /// The label of one adjacency and family; `None` once exhausted.
    #[must_use]
    pub fn label(&self, circuit: &str, neighbor: SystemId, v6: bool) -> Option<u32> {
        let mut m = self.0.borrow_mut();
        let key = (circuit.to_string(), neighbor, v6);
        if let Some(&l) = m.get(&key) {
            return Some(l);
        }
        let next = ADJ_SID_BASE + u32::try_from(m.len()).ok()?;
        (next <= MAX_LABEL).then(|| *m.entry(key).or_insert(next))
    }
}

/// One Adj-SID pop entry: label, the neighbour's address and ifindex.
pub type AdjPop = (u32, IpAddr, u32);

/// The ILM (RFC 8660): an egress entry (pop, then IP) per own SID of
/// algorithm 0 and of the flexible algorithms in `active`, a swap
/// or PHP pop per labelled route (`incoming = our SRGB base + index`, the
/// route's per-hop stacks out, the first route of a label wins) and a pop
/// toward the neighbour per Adj-SID.
#[must_use]
pub fn ilm(
    srgb: (u32, u32),
    own: &[IsisPrefixSid],
    active: &[u8],
    routes: &[crate::spf::Route],
    adjs: &[AdjPop],
) -> Vec<IlmRoute> {
    let (base, size) = srgb;
    let in_label = |s: SidLabel| match s {
        SidLabel::Label(l) => Some(l),
        SidLabel::Index(i) => (i < size).then(|| base + i),
    };
    let mut out: BTreeMap<u32, Vec<NextHop>> = BTreeMap::new();
    let mut sids: BTreeMap<u32, IlmSid> = BTreeMap::new();
    for s in own.iter().flat_map(own_prefix_sids) {
        if s.algorithm != 0 && !active.contains(&s.algorithm) {
            continue;
        }
        if let Some(l) = in_label(s.sid) {
            out.insert(l, Vec::new());
        }
    }
    for r in routes {
        let (Some(sid), false) = (r.sid, r.labels.is_empty()) else {
            continue;
        };
        let Some(l) = in_label(sid.sid) else { continue };
        if let SidLabel::Index(index) = sid.sid {
            // Ours when the owner's block is unknown here (#2059).
            sids.entry(l).or_insert(IlmSid {
                prefix: r.prefix,
                algorithm: sid.algorithm,
                index,
                srgb: r.sid_srgb.unwrap_or(srgb),
            });
        }
        out.entry(l).or_insert_with(|| {
            r.labels
                .iter()
                .map(|(&(gw, ifindex), stack)| NextHop {
                    weight: None,
                    gateway: gw,
                    interface_id: Some(ifindex),
                    labels: stack.clone(),
                })
                .collect()
        });
    }
    for &(label, gw, ifindex) in adjs {
        out.entry(label).or_insert_with(|| {
            vec![NextHop {
                weight: None,
                gateway: gw,
                interface_id: Some(ifindex),
                labels: Vec::new(),
            }]
        });
    }
    out.into_iter()
        .map(|(label, hops)| IlmRoute {
            label,
            hops,
            sid: sids.get(&label).copied(),
        })
        .collect()
}

fn letters(flags: u8, names: &[(u8, char)]) -> String {
    names
        .iter()
        .filter(|(f, _)| flags & f != 0)
        .map(|(_, c)| *c)
        .collect()
}

/// `GET /v1/isis/segment-routing`: every router's SRGB, Prefix-SID and
/// Adj-SID of both levels (ours included: our LSPs are in the LSDB), the
/// algorithms each announces and the flexible algorithm definitions;
/// `winners` is the originator of the winning one per algorithm and level.
#[must_use]
#[allow(clippy::too_many_lines, reason = "one linear pass over the state")]
pub fn summary(dbs: &[SrDb; 2], winners: &[BTreeMap<u8, SystemId>; 2]) -> IsisSrSummary {
    let mut out = IsisSrSummary::default();
    for ((db, level), winners) in dbs.iter().zip([IsisLevel::L1, IsisLevel::L2]).zip(winners) {
        for (s, a) in &db.algorithms {
            out.algorithms.push(IsisSrAlgorithms {
                system_id: s.to_string(),
                level,
                algorithms: a.clone(),
            });
        }
        for (s, f) in db
            .fads
            .iter()
            .flat_map(|(s, f)| f.iter().map(move |f| (s, f)))
        {
            out.flex_definitions.push(IsisFlexDefinition {
                system_id: s.to_string(),
                level,
                algorithm: f.algorithm,
                metric_type: f.metric_type,
                priority: f.priority,
                exclude_admin_groups: flex::words_to_groups(&f.exclude),
                include_any_admin_groups: flex::words_to_groups(&f.include_any),
                include_all_admin_groups: flex::words_to_groups(&f.include_all),
                winning: winners.get(&f.algorithm) == Some(s),
            });
        }
        for (s, &(base, size)) in &db.srgb {
            out.srgb.push(IsisSrgb {
                system_id: s.to_string(),
                level,
                base,
                size,
            });
        }
        let srv6 = &mut out.srv6;
        srv6.routers
            .extend(db.srv6.iter().map(|s| Srv6RouterSummary {
                router: s.to_string(),
                level: Some(level),
            }));
        for (s, l) in &db.locators {
            srv6.locators.push(Srv6LocatorSummary {
                router: s.to_string(),
                level: Some(level),
                prefix: l.prefix.to_string(),
                algorithm: l.algorithm,
                metric: l.metric,
            });
            for sid in packet::end_sids(l) {
                srv6.sids.push(Srv6SidSummary {
                    router: s.to_string(),
                    level: Some(level),
                    algorithm: l.algorithm,
                    neighbor: None,
                    sid,
                });
            }
        }
        for (s, n, x) in &db.end_xs {
            srv6.sids.push(Srv6SidSummary {
                router: s.to_string(),
                level: Some(level),
                algorithm: x.algorithm,
                neighbor: Some(x.neighbor.map_or_else(|| n.to_string(), |n| n.to_string())),
                sid: x.sid,
            });
        }
        out.link_attributes
            .extend(db.link_attrs.iter().map(|(s, n, a)| IsisLinkAttributes {
                system_id: s.to_string(),
                level,
                neighbor: n.to_string(),
                admin_groups: flex::words_to_groups(&a.admin_groups),
                te_metric: a.te_metric,
                min_delay_us: a.delay.map(|d| d.0),
                max_delay_us: a.delay.map(|d| d.1),
            }));
        let mut seen = BTreeSet::new();
        for ((_, p, algorithm), ads) in &db.prefix_sids {
            for (s, sid) in ads {
                if !seen.insert((*p, *algorithm, *s, sid_key(sid.sid))) {
                    continue;
                }
                let (absolute, value) = sid_key(sid.sid);
                if *algorithm != 0 {
                    out.flex_sids.push(IsisFlexSid {
                        system_id: s.to_string(),
                        level,
                        algorithm: *algorithm,
                        prefix: p.to_string(),
                        value,
                        absolute,
                        label: db.label_in(*s, sid.sid),
                    });
                    continue;
                }
                out.prefix_sids.push(IsisPrefixSidSummary {
                    system_id: s.to_string(),
                    level,
                    prefix: p.to_string(),
                    value,
                    absolute,
                    flags: letters(
                        sid.flags,
                        &[
                            (sr::PREFIX_R, 'R'),
                            (sr::PREFIX_N, 'N'),
                            (sr::PREFIX_P, 'P'),
                            (sr::PREFIX_E, 'E'),
                            (sr::PREFIX_V, 'V'),
                            (sr::PREFIX_L, 'L'),
                        ],
                    ),
                    label: db.label_in(*s, sid.sid),
                });
            }
        }
        for (s, (_, n, a)) in db
            .adj_sids
            .iter()
            .flat_map(|(s, v)| v.iter().map(move |x| (s, x)))
        {
            out.adj_sids.push(IsisAdjSidSummary {
                system_id: s.to_string(),
                level,
                neighbor: n.to_string(),
                lan_neighbor: a.neighbor.map(|x| x.to_string()),
                label: sid_key(a.sid).1,
                flags: letters(
                    a.flags,
                    &[
                        (sr::ADJ_F, 'F'),
                        (sr::ADJ_B, 'B'),
                        (sr::ADJ_V, 'V'),
                        (sr::ADJ_L, 'L'),
                        (sr::ADJ_S, 'S'),
                        (sr::ADJ_P, 'P'),
                    ],
                ),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::packet::{IpReach4, IpReach6, IsReach, Lsp, LspId, RouterCap, SrCapabilities};

    fn sid(n: u8) -> SystemId {
        SystemId([0, 0, 0, 0, 0, n])
    }

    fn psid(flags: u8, index: u32) -> PrefixSid {
        PrefixSid {
            flags,
            algorithm: 0,
            sid: SidLabel::Index(index),
        }
    }

    fn v4(p: &str, s: Option<PrefixSid>) -> IpReach4 {
        IpReach4 {
            metric: 1,
            up_down: false,
            prefix: p.parse().unwrap(),
            sub_tlvs: s.map_or_default(|s| s.encode()),
        }
    }

    fn cap(flags: u8, base: u32, size: u32) -> Tlv {
        Tlv::RouterCapability(RouterCap::sr(
            "192.0.2.1".parse().unwrap(),
            flags,
            &SrCapabilities {
                flags: sr::CAP_I,
                srgb: vec![(base, size), (90000, 10)],
            },
            &[0],
        ))
    }

    fn lsdb(lsps: Vec<(u8, Vec<Tlv>)>) -> Lsdb {
        let mut d = Lsdb::new(IsisLevel::L2);
        for (n, tlvs) in lsps {
            d.install(
                Lsp {
                    level: IsisLevel::L2,
                    remaining_lifetime: 1000,
                    lsp_id: LspId {
                        system_id: sid(n),
                        pseudonode: 0,
                        fragment: 0,
                    },
                    sequence: 1,
                    checksum: 0,
                    flags: 3,
                    tlvs,
                },
                None,
                Instant::now(),
                false,
                &[],
            );
        }
        d
    }

    #[test]
    fn the_lsdb_gives_srgbs_prefix_sids_and_adj_sids() {
        let unknown_algo = PrefixSid {
            algorithm: 1,
            ..psid(sr::PREFIX_N, 9)
        };
        let mut bad_vl = psid(sr::PREFIX_N, 9).encode();
        bad_vl[2] |= sr::PREFIX_V; // V without L, 4-byte value
        let adj = AdjSid {
            flags: 0,
            weight: 0,
            neighbor: None,
            sid: SidLabel::Label(24000),
        };
        let attrs = packet::encode_link_attrs(&flex::LinkAttrs {
            admin_groups: vec![0b10],
            te_metric: Some(3),
            delay: Some((7, 9)),
        });
        let db = lsdb(vec![
            (
                2,
                vec![
                    cap(0, 16000, 8000),
                    // A copy leaked from level 2 (D set) is not 2's SRGB.
                    cap(cap_flag::D, 30000, 10),
                    Tlv::ExtendedIpReach(vec![
                        v4("10.0.0.2/32", Some(psid(sr::PREFIX_N, 2))),
                        v4("10.0.0.9/32", Some(unknown_algo)),
                        IpReach4 {
                            sub_tlvs: bad_vl,
                            ..v4("10.0.0.8/32", None)
                        },
                    ]),
                    Tlv::Ipv6Reach(vec![IpReach6 {
                        metric: 1,
                        up_down: false,
                        external: false,
                        prefix: "2001:db8::2/128".parse().unwrap(),
                        sub_tlvs: psid(sr::PREFIX_N, 12).encode(),
                    }]),
                    Tlv::MtIpv6Reach(
                        MT_IPV6,
                        vec![IpReach6 {
                            metric: 1,
                            up_down: false,
                            external: false,
                            prefix: "2001:db8::22/128".parse().unwrap(),
                            sub_tlvs: psid(0, 13).encode(),
                        }],
                    ),
                    Tlv::ExtendedIsReach(vec![IsReach {
                        neighbor: LanId {
                            system_id: sid(1),
                            pseudonode: 0,
                        },
                        metric: 10,
                        sub_tlvs: [adj.encode(), attrs.clone()].concat(),
                    }]),
                    // The same link in the other topology is one entry.
                    Tlv::MtIsReach(
                        MT_IPV6,
                        vec![IsReach {
                            neighbor: LanId {
                                system_id: sid(1),
                                pseudonode: 0,
                            },
                            metric: 10,
                            sub_tlvs: attrs,
                        }],
                    ),
                ],
            ),
            (3, vec![cap(cap_flag::D, 30000, 10)]),
        ]);
        let sr = SrDb::from_lsdb(&db);
        assert_eq!(sr.srgb, BTreeMap::from([(sid(2), (16000, 8000))]));
        let keys: Vec<(u16, String, u8)> = sr
            .prefix_sids
            .keys()
            .map(|(m, p, a)| (*m, p.to_string(), *a))
            .collect();
        assert_eq!(
            keys,
            vec![
                (0, "10.0.0.2/32".into(), 0),
                (0, "2001:db8::2/128".into(), 0),
                (MT_IPV6, "2001:db8::22/128".into(), 0),
            ]
        );
        // The IPv6 SID decodes as an index.
        let v6 = &sr.prefix_sids[&(0, "2001:db8::2/128".parse().unwrap(), 0)];
        assert_eq!(v6, &vec![(sid(2), psid(sr::PREFIX_N, 12))]);
        assert_eq!(sr.adj_sids.len(), 1);
        assert_eq!(sr.adj_sids[&sid(2)][0].2.sid, SidLabel::Label(24000));
        assert_eq!(sr.label_in(sid(2), SidLabel::Index(5)), Some(16005));
        assert_eq!(sr.label_in(sid(2), SidLabel::Index(8000)), None);
        assert_eq!(sr.label_in(sid(3), SidLabel::Index(5)), None);
        assert_eq!(sr.label_in(sid(3), SidLabel::Label(77)), Some(77));
        let s = summary(&[sr, SrDb::default()], &Default::default());
        assert_eq!(
            s.link_attributes,
            [IsisLinkAttributes {
                system_id: sid(2).to_string(),
                level: IsisLevel::L1,
                neighbor: LanId {
                    system_id: sid(1),
                    pseudonode: 0
                }
                .to_string(),
                admin_groups: vec![1],
                te_metric: Some(3),
                min_delay_us: Some(7),
                max_delay_us: Some(9),
            }]
        );
    }

    fn with(ads: &[(&str, u8, PrefixSid)]) -> SrDb {
        let mut db = SrDb::default();
        for (p, s, x) in ads {
            db.prefix_sids
                .entry((0, p.parse().unwrap(), x.algorithm))
                .or_default()
                .push((sid(*s), *x));
        }
        db
    }

    #[test]
    fn the_lowest_system_id_wins_a_conflict() {
        let n = sr::PREFIX_N;
        // Same prefix, two SIDs: 2 wins over 5. Same SID 7 for two
        // prefixes: 3 wins over 4. Anycast (same prefix, same SID): no
        // conflict. 9 is unreachable: ignored, so no conflict either.
        let db = with(&[
            ("10.0.0.1/32", 5, psid(n, 1)),
            ("10.0.0.1/32", 2, psid(n, 2)),
            ("10.0.0.3/32", 3, psid(n, 7)),
            ("10.0.0.4/32", 4, psid(n, 7)),
            ("10.0.0.6/32", 6, psid(n, 6)),
            ("10.0.0.6/32", 8, psid(n, 6)),
            ("10.0.0.6/32", 9, psid(n, 60)),
            ("2001:db8::1/128", 2, psid(n, 50)),
        ]);
        let (sids, conflicts) = db.resolve(0, (true, false), |s| s != sid(9));
        let got: Vec<(String, u8, SidLabel)> = sids
            .iter()
            .map(|((p, _), (s, x))| (p.to_string(), s.0[5], x.sid))
            .collect();
        assert_eq!(
            got,
            vec![
                ("10.0.0.1/32".into(), 2, SidLabel::Index(2)),
                ("10.0.0.3/32".into(), 3, SidLabel::Index(7)),
                ("10.0.0.6/32".into(), 6, SidLabel::Index(6)),
            ]
        );
        assert_eq!(
            conflicts,
            vec![
                Conflict {
                    prefix: "10.0.0.1/32".parse().unwrap(),
                    value: 1,
                    loser: sid(5),
                    winner: sid(2),
                    winner_prefix: "10.0.0.1/32".parse().unwrap(),
                },
                Conflict {
                    prefix: "10.0.0.4/32".parse().unwrap(),
                    value: 7,
                    loser: sid(4),
                    winner: sid(3),
                    winner_prefix: "10.0.0.3/32".parse().unwrap(),
                },
            ]
        );
        // Another topology or family sees nothing.
        assert!(db.resolve(MT_IPV6, (true, true), |_| true).0.is_empty());
        assert_eq!(db.resolve(0, (false, true), |_| true).0.len(), 1);
    }

    /// One SRGB for every algorithm: a flexible SID with the index of an SPF
    /// SID is a conflict too, but two algorithms of one prefix are not.
    #[test]
    fn a_conflict_crosses_the_algorithms() {
        let n = sr::PREFIX_N;
        let flex = |index| PrefixSid {
            algorithm: 128,
            ..psid(n, index)
        };
        let db = with(&[
            ("10.0.0.1/32", 1, psid(n, 1)),
            ("10.0.0.1/32", 1, flex(101)),
            ("10.0.0.2/32", 2, psid(n, 2)),
            ("10.0.0.2/32", 2, flex(1)),
        ]);
        let (sids, conflicts) = db.resolve(0, (true, false), |_| true);
        let got: Vec<_> = sids.keys().map(|(p, a)| (p.to_string(), *a)).collect();
        assert_eq!(
            got,
            [
                ("10.0.0.1/32".to_string(), 0),
                ("10.0.0.1/32".into(), 128),
                ("10.0.0.2/32".into(), 0)
            ]
        );
        assert_eq!((conflicts.len(), conflicts[0].value), (1, 1));
        assert_eq!((conflicts[0].loser, conflicts[0].winner), (sid(2), sid(1)));
    }

    #[test]
    fn the_stack_follows_the_php_rules() {
        let mut db = SrDb::default();
        db.srgb.insert(sid(2), (16000, 100));
        let (n, p, e) = (sr::PREFIX_N, sr::PREFIX_P, sr::PREFIX_E);
        // Toward a transit neighbour: its label.
        assert_eq!(
            db.stack(sid(2), sid(3), &psid(n, 5), false),
            Some(vec![16005])
        );
        // The neighbour is the destination: PHP, keep, explicit null.
        assert_eq!(db.stack(sid(2), sid(2), &psid(n, 5), false), Some(vec![]));
        assert_eq!(
            db.stack(sid(2), sid(2), &psid(n | p, 5), false),
            Some(vec![16005])
        );
        assert_eq!(
            db.stack(sid(2), sid(2), &psid(n | p | e, 5), false),
            Some(vec![0])
        );
        assert_eq!(
            db.stack(sid(2), sid(2), &psid(n | p | e, 5), true),
            Some(vec![2])
        );
        // E without P is ignored (PHP).
        assert_eq!(
            db.stack(sid(2), sid(2), &psid(n | e, 5), false),
            Some(vec![])
        );
        // No SRGB: plain IP.
        assert_eq!(db.stack(sid(4), sid(3), &psid(n, 5), false), None);
    }

    #[test]
    fn own_and_leaked_flags() {
        let c = IsisPrefixSid {
            prefix: "10.0.0.1/32".parse().unwrap(),
            index: 4,
            no_php: true,
            explicit_null: true,
            flex_sids: vec![],
        };
        let own = own_prefix_sids(&c)[0];
        assert_eq!(own.flags, sr::PREFIX_N | sr::PREFIX_P | sr::PREFIX_E);
        assert_eq!(own.sid, SidLabel::Index(4));
        let plain = own_prefix_sids(&IsisPrefixSid {
            no_php: false,
            explicit_null: false,
            ..c
        })[0];
        assert_eq!(plain.flags, sr::PREFIX_N);
        let all = sr::PREFIX_R | sr::PREFIX_N | sr::PREFIX_P;
        assert_eq!(leaked_prefix_sid(own).flags, all);
        assert_eq!(leaked_prefix_sid(plain).flags, all);
    }

    #[test]
    fn adj_labels_are_stable_and_per_family() {
        let l = AdjLabels::default();
        assert_eq!(l.label("eth1", sid(2), false), Some(24000));
        assert_eq!(l.label("eth1", sid(2), true), Some(24001));
        assert_eq!(l.label("eth2", sid(2), false), Some(24002));
        assert_eq!(l.label("eth1", sid(2), false), Some(24000));
    }

    fn route(
        prefix: &str,
        sid: Option<PrefixSid>,
        labels: &[(&str, u32, Vec<u32>)],
    ) -> crate::spf::Route {
        crate::spf::Route {
            prefix: prefix.parse().unwrap(),
            metric: 10,
            level: IsisLevel::L2,
            external: false,
            up_down: false,
            next_hops: labels
                .iter()
                .map(|(a, i, _)| (a.parse().unwrap(), *i))
                .collect(),
            synthetic: false,
            labels: labels
                .iter()
                .map(|(a, i, s)| ((a.parse().unwrap(), *i), s.clone()))
                .collect(),
            sid,
            sid_srgb: None,
            backup: None,
        }
    }

    #[test]
    fn the_ilm_has_egress_swap_php_and_adj_pop_entries() {
        let n = sr::PREFIX_N;
        let own = [IsisPrefixSid {
            prefix: "10.0.0.1/32".parse().unwrap(),
            index: 1,
            no_php: false,
            explicit_null: false,
            flex_sids: vec![],
        }];
        let mut routes = [
            // ECMP swap.
            route(
                "10.0.0.3/32",
                Some(psid(n, 3)),
                &[("10.1.0.2", 2, vec![17003]), ("10.2.0.2", 3, vec![16003])],
            ),
            // PHP: pop toward the destination.
            route("10.0.0.2/32", Some(psid(n, 2)), &[("10.1.0.2", 2, vec![])]),
            // The same SID as ours (anycast): our egress entry stays.
            route(
                "10.0.0.1/32",
                Some(psid(n, 1)),
                &[("10.1.0.2", 2, vec![16001])],
            ),
            // No labels, an index past our SRGB, no SID: nothing.
            route("10.0.0.4/32", Some(psid(n, 4)), &[]),
            route(
                "10.0.0.5/32",
                Some(psid(n, 900)),
                &[("10.1.0.2", 2, vec![1])],
            ),
            route("10.0.0.6/32", None, &[("10.1.0.2", 2, vec![1])]),
        ];
        routes[0].sid_srgb = Some((17000, 100));
        let sid = |p: &str, index, srgb| {
            Some(IlmSid {
                prefix: p.parse().unwrap(),
                algorithm: 0,
                index,
                srgb,
            })
        };
        let adjs = [
            (24000, "10.1.0.2".parse().unwrap(), 2),
            (24001, "fe80::2".parse().unwrap(), 2),
        ];
        let hop = |gw: &str, i: u32, labels: Vec<u32>| NextHop {
            weight: None,
            gateway: gw.parse().unwrap(),
            interface_id: Some(i),
            labels,
        };
        assert_eq!(
            ilm((16000, 100), &own, &[], &routes, &adjs),
            vec![
                IlmRoute {
                    label: 16001,
                    hops: vec![],
                    sid: sid("10.0.0.1/32", 1, (16000, 100))
                },
                IlmRoute {
                    label: 16002,
                    hops: vec![hop("10.1.0.2", 2, vec![])],
                    sid: sid("10.0.0.2/32", 2, (16000, 100))
                },
                IlmRoute {
                    label: 16003,
                    hops: vec![
                        hop("10.1.0.2", 2, vec![17003]),
                        hop("10.2.0.2", 3, vec![16003])
                    ],
                    sid: sid("10.0.0.3/32", 3, (17000, 100))
                },
                IlmRoute {
                    label: 24000,
                    hops: vec![hop("10.1.0.2", 2, vec![])],
                    sid: None
                },
                IlmRoute {
                    label: 24001,
                    hops: vec![hop("fe80::2", 2, vec![])],
                    sid: None
                },
            ]
        );
    }

    #[test]
    fn the_summary_lists_both_levels() {
        let mut db = with(&[("10.0.0.2/32", 2, psid(sr::PREFIX_N | sr::PREFIX_P, 2))]);
        db.srgb.insert(sid(2), (16000, 8000));
        db.adj_sids.insert(
            sid(2),
            vec![(
                0,
                LanId {
                    system_id: sid(1),
                    pseudonode: 7,
                },
                AdjSid {
                    flags: sr::ADJ_F | sr::ADJ_V | sr::ADJ_L,
                    weight: 0,
                    neighbor: Some(sid(3)),
                    sid: SidLabel::Label(24001),
                },
            )],
        );
        // As a second router with SRv6 advertises it.
        let sid6 = |sid: &str, behavior| nos_proto::Srv6Sid {
            sid: sid.parse().unwrap(),
            block_len: 32,
            node_len: 16,
            function_len: 0,
            argument_len: 0,
            behavior,
        };
        let un = sid6("fc00:0:a::", 43);
        let ua = sid6("fc00:0:a:e100::", 52);
        let mut cap = packet::RouterCap::algorithm_0("1.1.1.1".parse().unwrap());
        cap.add_srv6();
        let mut d = Lsdb::new(IsisLevel::L2);
        let end_x = |neighbor| EndX {
            neighbor,
            algorithm: 0,
            sid: ua,
        };
        let lsp = packet::Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1000,
            lsp_id: packet::LspId {
                system_id: sid(4),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs: vec![
                Tlv::RouterCapability(cap),
                Tlv::Srv6Locator(
                    0,
                    vec![Srv6Loc {
                        metric: 10,
                        flags: 0,
                        algorithm: 0,
                        prefix: "fc00:0:a::/48".parse().unwrap(),
                        sub_tlvs: packet::encode_end_sid(&un),
                    }],
                ),
                Tlv::ExtendedIsReach(vec![packet::IsReach {
                    neighbor: LanId {
                        system_id: sid(5),
                        pseudonode: 9,
                    },
                    metric: 10,
                    sub_tlvs: [end_x(None).encode(), end_x(Some(sid(6))).encode()].concat(),
                }]),
            ],
        };
        d.install(lsp, None, std::time::Instant::now(), false, &[]);
        let srv6 = SrDb::from_lsdb(&d);
        db.srv6 = srv6.srv6;
        db.locators = srv6.locators;
        db.end_xs = srv6.end_xs;
        let s = summary(&[SrDb::default(), db], &Default::default());
        assert_eq!(s.srv6.routers[0].router, "0000.0000.0004");
        let l = &s.srv6.locators[0];
        assert_eq!((l.prefix.as_str(), l.metric), ("fc00:0:a::/48", 10));
        let listed: Vec<_> = s
            .srv6
            .sids
            .iter()
            .map(|x| (x.neighbor.as_deref(), x.sid))
            .collect();
        assert_eq!(
            listed,
            [
                (None, un),
                (Some("0000.0000.0005.09"), ua),
                (Some("0000.0000.0006"), ua)
            ]
        );
        assert_eq!(
            s.srgb,
            vec![IsisSrgb {
                system_id: "0000.0000.0002".into(),
                level: IsisLevel::L2,
                base: 16000,
                size: 8000
            }]
        );
        assert_eq!(
            s.prefix_sids,
            vec![IsisPrefixSidSummary {
                system_id: "0000.0000.0002".into(),
                level: IsisLevel::L2,
                prefix: "10.0.0.2/32".into(),
                value: 2,
                absolute: false,
                flags: "NP".into(),
                label: Some(16002),
            }]
        );
        assert_eq!(
            s.adj_sids,
            vec![IsisAdjSidSummary {
                system_id: "0000.0000.0002".into(),
                level: IsisLevel::L2,
                neighbor: "0000.0000.0001.07".into(),
                lan_neighbor: Some("0000.0000.0003".into()),
                label: 24001,
                flags: "FVL".into(),
            }]
        );
    }
}
