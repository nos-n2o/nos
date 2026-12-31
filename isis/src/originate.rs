//! Builds the LSPs this system originates (ISO 10589 section 7.3.7 to 7.3.11)
//! from a snapshot of its configuration and circuits. Pure: no clock, no I/O.
//!
//! One LSP per fragment: fragment 0 carries the identity TLVs (areas,
//! protocols, hostname, interface addresses) and the rest overflows into
//! fragments 1 to 255. A DIS also originates one pseudonode LSP per LAN and
//! level (neighbors at metric 0), unchanged by RFC 5120 multi-topology.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use nos_proto::schema::{IsisNetworkType, IsisType};
use nos_proto::{IsisLevel, Srv6Locator};
use nos_spf::flex::LinkAttrs;

use crate::packet::{
    self, encode_link_attrs, sr, AdjSid, EndX, IpReach4, IpReach6, IsReach, LanId, Lsp, LspId,
    MtEntry, PrefixSid, RouterCap, SidLabel, SrCapabilities, Srv6Loc, SystemId, Tlv, MT_IPV6,
    NLPID_IPV4, NLPID_IPV6,
};

/// LSP flags (ISO 10589 section 9.8): overload.
pub const FLAG_OL: u8 = 0x04;
/// LSP flags: the default-metric attached bit.
pub const FLAG_ATT: u8 = 0x08;
/// Mask of the four ATT bits (default, delay, expense, error).
pub const FLAGS_ATT_MASK: u8 = 0x78;
/// The IS type bits of an L1 LSP.
pub const IS_TYPE_L1: u8 = 1;
/// The IS type bits of an L2 LSP.
pub const IS_TYPE_L2: u8 = 3;
/// Most fragments one system may originate.
pub const MAX_FRAGMENTS: usize = 256;
/// The default LSP size: Ethernet MTU 1500 minus the 3-byte LLC.
pub const DEFAULT_LSP_SIZE: usize = 1497;
/// A prefix metric above this is unusable (RFC 5305 section 4: `MAX_PATH_METRIC`).
pub const MAX_PATH_METRIC: u32 = 0xFE00_0000;
/// A link metric of this value is unusable (RFC 5305 section 3).
pub const MAX_LINK_METRIC: u32 = 0x00FF_FFFF;

/// One adjacency that is `Up`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdjInfo {
    /// The level it serves.
    pub level: IsisLevel,
    /// The neighbor.
    pub system_id: SystemId,
    /// Its IPv4 interface address (TLV 132).
    pub nh4: Option<Ipv4Addr>,
    /// Its IPv6 link-local address (TLV 232).
    pub nh6: Option<Ipv6Addr>,
    /// Its global IPv6 interface address (TLV 233).
    pub global6: Option<Ipv6Addr>,
    /// Its circuit ID (TLV 240, point-to-point).
    pub remote_id: Option<u32>,
    /// RFC 5120: the circuit is in MT 2 and so is the neighbor (TLV 229).
    pub mt_ipv6: bool,
    /// RFC 8667 Adj-SID labels, IPv4 then IPv6 (segment routing on).
    pub adj_sid: [Option<u32>; 2],
}

/// One circuit as origination and SPF see it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CircuitInfo {
    /// The circuit name.
    pub name: String,
    /// The kernel interface index.
    pub ifindex: u32,
    /// Broadcast or point-to-point.
    pub network: IsisNetworkType,
    /// The levels it runs.
    pub levels: [bool; 2],
    /// Metric per level.
    pub metric: [u32; 2],
    /// The circuit ID (the pseudonode number when we are the DIS).
    pub circuit_id: u8,
    /// Connected prefixes it advertises (IPv4, and IPv6 global).
    pub prefixes: Vec<IpNet>,
    /// Adjacencies `Up`.
    pub adjacencies: Vec<AdjInfo>,
    /// The DIS per level (broadcast).
    pub dis: [Option<LanId>; 2],
    /// We are the DIS per level.
    pub is_dis: [bool; 2],
    /// The flexible-algorithm attributes of the link (RFC 8919 ASLA).
    pub attrs: LinkAttrs,
    /// Its shared risk link groups, for TI-LFA; never advertised.
    pub srlg: Vec<u32>,
}

/// A prefix leaked between levels (RFC 5302).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaked {
    /// The prefix.
    pub prefix: IpNet,
    /// Its metric.
    pub metric: u32,
    /// Advertised with the up/down bit.
    pub up_down: bool,
    /// The Prefix-SID it carries (flags already set for leaking).
    pub sid: Option<PrefixSid>,
}

/// A redistributed prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redist {
    /// The prefix.
    pub prefix: IpNet,
    /// Its metric.
    pub metric: u32,
}

/// Everything an LSP depends on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools, reason = "independent LSP inputs")]
pub struct OwnInfo {
    /// Our system ID.
    pub system_id: SystemId,
    /// Our area addresses.
    pub areas: Vec<Vec<u8>>,
    /// Our hostname.
    pub hostname: Option<String>,
    /// The levels we run.
    pub is_type: Option<IsisType>,
    /// The overload bit.
    pub overload: bool,
    /// Leak level 2 into level 1.
    pub leak_l2_into_l1: bool,
    /// Largest LSP, bytes (smallest circuit MTU less the LLC header).
    pub lsp_size: usize,
    /// The circuits that are up.
    pub circuits: Vec<CircuitInfo>,
    /// Redistributed prefixes.
    pub redistributed: Vec<Redist>,
    /// Prefixes leaked into each level.
    pub leaked: [Vec<Leaked>; 2],
    /// Set the attached bit in the L1 LSP.
    pub attached: bool,
    /// RFC 5120 IPv6 topology (MT 2): TLV 229 in fragment 0, IS neighbors
    /// in MT 2 also in TLV 222, IPv6 prefixes in TLV 237 instead of 236.
    pub mt_ipv6: bool,
    /// RFC 8667 segment routing, when enabled: TLV 242, the Prefix-SIDs and
    /// the Adj-SIDs.
    pub sr: Option<nos_proto::schema::IsisSegmentRouting>,
    /// RFC 5286 loop-free alternates.
    pub lfa: bool,
    /// RFC 7490 remote LFA.
    pub remote_lfa: bool,
    /// TI-LFA (RFC 9855); needs `sr`.
    pub ti_lfa: Option<nos_proto::TiLfaMode>,
    /// The flexible algorithms we take part in, per level: configured, with a
    /// winning definition we support (RFC 9350 section 5.3).
    pub algorithms: [Vec<u8>; 2],
    /// `SRv6` locators (RFC 9352), with their static End.X SIDs.
    pub srv6_locators: Vec<Srv6Locator>,
}

impl OwnInfo {
    /// Whether we run `level`.
    #[must_use]
    pub fn runs(&self, level: IsisLevel) -> bool {
        match (self.is_type, level) {
            (Some(t), IsisLevel::L1) => t.has_l1(),
            (Some(t), IsisLevel::L2) => t.has_l2(),
            (None, _) => false,
        }
    }

    /// The highest level we run (where redistribution goes).
    #[must_use]
    pub fn top_level(&self) -> Option<IsisLevel> {
        if self.runs(IsisLevel::L2) {
            Some(IsisLevel::L2)
        } else if self.runs(IsisLevel::L1) {
            Some(IsisLevel::L1)
        } else {
            None
        }
    }
}

/// The index of `level` in the two-element arrays.
#[must_use]
pub fn idx(level: IsisLevel) -> usize {
    match level {
        IsisLevel::L1 => 0,
        IsisLevel::L2 => 1,
    }
}

/// The metric of an `SRv6` locator.
/// `ponytail:` one fixed metric; per-locator metric when asked for.
const SRV6_LOCATOR_METRIC: u32 = 10;

/// The TLV 27 entry of `l` (RFC 9352 section 7.1), with its End SID.
fn srv6_loc(l: &Srv6Locator) -> Srv6Loc {
    Srv6Loc {
        metric: SRV6_LOCATOR_METRIC,
        flags: 0,
        algorithm: l.algorithm,
        prefix: l.prefix,
        sub_tlvs: l
            .end_sid()
            .map_or_default(|s| packet::encode_end_sid(&s.sid)),
    }
}

/// Adjacencies are up on the interface of an `end-x` entry and its next hop is
/// none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoAdjacency;

/// The adjacency of `c` at `level` that `next_hop` of an `end-x` entry leads
/// to: the one with that link-local address, or the only one of the circuit
/// for a global address. With RFC 5120 on (`mt`), only one in MT 2 counts.
/// `Err`: adjacencies are up and none of them is identified.
///
/// # Errors
/// See above; the SID is then not advertised.
pub fn end_x_neighbor(
    c: &CircuitInfo,
    level: IsisLevel,
    mt: bool,
    next_hop: IpAddr,
) -> Result<Option<&AdjInfo>, NoAdjacency> {
    let IpAddr::V6(hop) = next_hop else {
        return Ok(None);
    };
    let ups: Vec<&AdjInfo> = c
        .adjacencies
        .iter()
        .filter(|a| a.level == level && (!mt || a.mt_ipv6))
        .collect();
    if ups.is_empty() {
        return Ok(None);
    }
    if hop.is_unicast_link_local() {
        return ups
            .into_iter()
            .find(|a| a.nh6 == Some(hop))
            .map(Some)
            .ok_or(NoAdjacency);
    }
    match ups[..] {
        [one] => Ok(Some(one)),
        _ => Err(NoAdjacency),
    }
}

impl OwnInfo {
    /// The locators our LSP of `level` carries: at the highest level we run,
    /// one of a flexible algorithm only while we take part in it.
    fn locators(&self, level: IsisLevel) -> impl Iterator<Item = &Srv6Locator> {
        let top = self.top_level() == Some(level);
        self.srv6_locators.iter().filter(move |l| {
            top && (l.algorithm == 0 || self.algorithms[idx(level)].contains(&l.algorithm))
        })
    }

    /// The End.X SIDs of circuit `c` at `level` with their neighbor.
    fn end_xs(&self, c: &CircuitInfo, level: IsisLevel) -> Vec<(SystemId, EndX)> {
        let lan = c.network == IsisNetworkType::Broadcast;
        let mut out = Vec::new();
        for l in self.locators(level) {
            for (i, x) in l.end_x.iter().enumerate() {
                if x.interface != c.name {
                    continue;
                }
                let Ok(Some(a)) = end_x_neighbor(c, level, self.mt_ipv6, x.next_hop) else {
                    continue;
                };
                out.extend(l.end_x_sid(i).map(|s| {
                    let end_x = EndX {
                        neighbor: lan.then_some(a.system_id),
                        algorithm: l.algorithm,
                        sid: s.sid,
                    };
                    (a.system_id, end_x)
                }));
            }
        }
        out
    }

    /// The `(locator, interface)` of every `end-x` entry left out because its
    /// next hop identifies no adjacency.
    #[must_use]
    pub fn end_x_unidentified(&self) -> BTreeSet<(String, String)> {
        let mut out = BTreeSet::new();
        let Some(level) = self.top_level() else {
            return out;
        };
        for l in self.locators(level) {
            for x in &l.end_x {
                if self.circuits.iter().any(|c| {
                    c.name == x.interface
                        && end_x_neighbor(c, level, self.mt_ipv6, x.next_hop).is_err()
                }) {
                    out.insert((l.name.clone(), x.interface.clone()));
                }
            }
        }
        out
    }
}

/// The desired content of one LSP: flags and TLVs.
pub type Content = (u8, Vec<Tlv>);

enum Item {
    Is(IsReach),
    Ip4(IpReach4),
    Ip6(IpReach6),
    MtIs(IsReach),
    MtIp6(IpReach6),
    Cap(RouterCap),
    Loc(u16, Srv6Loc),
}

fn encoded_len(level: IsisLevel, tlvs: &[Tlv]) -> usize {
    Lsp {
        level,
        remaining_lifetime: 0,
        lsp_id: LspId::default(),
        sequence: 0,
        checksum: 0,
        flags: 0,
        tlvs: tlvs.to_vec(),
    }
    .encode()
    .len()
}

fn push_item(tlvs: &mut Vec<Tlv>, item: Item) {
    match item {
        Item::Is(x) => match tlvs.iter_mut().find_map(|t| match t {
            Tlv::ExtendedIsReach(v) => Some(v),
            _ => None,
        }) {
            Some(v) => v.push(x),
            None => tlvs.push(Tlv::ExtendedIsReach(vec![x])),
        },
        // One TLV 242 each: RFC 7981 lets it repeat, in any fragment.
        Item::Cap(x) => tlvs.push(Tlv::RouterCapability(x)),
        Item::Ip4(x) => match tlvs.iter_mut().find_map(|t| match t {
            Tlv::ExtendedIpReach(v) => Some(v),
            _ => None,
        }) {
            Some(v) => v.push(x),
            None => tlvs.push(Tlv::ExtendedIpReach(vec![x])),
        },
        Item::Ip6(x) => match tlvs.iter_mut().find_map(|t| match t {
            Tlv::Ipv6Reach(v) => Some(v),
            _ => None,
        }) {
            Some(v) => v.push(x),
            None => tlvs.push(Tlv::Ipv6Reach(vec![x])),
        },
        Item::MtIs(x) => match tlvs.iter_mut().find_map(|t| match t {
            Tlv::MtIsReach(MT_IPV6, v) => Some(v),
            _ => None,
        }) {
            Some(v) => v.push(x),
            None => tlvs.push(Tlv::MtIsReach(MT_IPV6, vec![x])),
        },
        Item::Loc(mt, x) => match tlvs.iter_mut().find_map(|t| match t {
            Tlv::Srv6Locator(m, v) if *m == mt => Some(v),
            _ => None,
        }) {
            Some(v) => v.push(x),
            None => tlvs.push(Tlv::Srv6Locator(mt, vec![x])),
        },
        Item::MtIp6(x) => match tlvs.iter_mut().find_map(|t| match t {
            Tlv::MtIpv6Reach(MT_IPV6, v) => Some(v),
            _ => None,
        }) {
            Some(v) => v.push(x),
            None => tlvs.push(Tlv::MtIpv6Reach(MT_IPV6, vec![x])),
        },
    }
}

fn ip_item(
    prefix: IpNet,
    metric: u32,
    up_down: bool,
    external: bool,
    sids: &[PrefixSid],
) -> Option<Item> {
    if metric > MAX_PATH_METRIC {
        return None;
    }
    // `ponytail:` the SIDs past the room of one entry (29 of them) are left
    // out; upgrade: repeat the entry.
    let mut sub_tlvs = Vec::new();
    for s in sids.iter().map(PrefixSid::encode) {
        if sub_tlvs.len() + s.len() <= MAX_IP_SUB {
            sub_tlvs.extend(s);
        }
    }
    Some(match prefix {
        IpNet::V4(p) => Item::Ip4(IpReach4 {
            metric,
            up_down,
            prefix: p.trunc(),
            sub_tlvs,
        }),
        IpNet::V6(p) => Item::Ip6(IpReach6 {
            metric,
            up_down,
            external,
            prefix: p.trunc(),
            sub_tlvs,
        }),
    })
}

/// One prefix to advertise: metric, up/down, external, Prefix-SID.
type Entry = (u32, bool, bool, Option<PrefixSid>);

/// Most sub-TLV bytes one TLV 22 or 222 entry holds (255 less the topology and
/// the 11-byte entry).
const MAX_IS_SUB: usize = 242;
/// Most sub-TLV bytes one TLV 236/237 entry holds (255 less the topology, the
/// 6-byte head, a whole prefix and the sub-TLV length); TLV 135 has more.
const MAX_IP_SUB: usize = 230;

/// The RFC 8667 Adj-SID sub-TLVs of one adjacency: IPv4 when `v4`, IPv6 (F
/// set) when `v6`; `lan` names the neighbor (LAN-Adj-SID).
fn adj_sid_subs(a: &AdjInfo, v4: bool, v6: bool, lan: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (label, f, on) in [
        (a.adj_sid[0], 0, v4 && a.nh4.is_some()),
        (a.adj_sid[1], sr::ADJ_F, v6 && a.nh6.is_some()),
    ] {
        if let (Some(label), true) = (label, on) {
            out.extend(
                AdjSid {
                    flags: f,
                    weight: 0,
                    neighbor: lan.then_some(a.system_id),
                    sid: SidLabel::Label(label),
                }
                .encode(),
            );
        }
    }
    out
}

/// The sub-TLVs that tell this link from another one between the same routers
/// (RFC 5305 sections 3.2 and 3.3, RFC 6119 sections 4.2 and 4.3, RFC 5307
/// section 1.1): the addresses of both ends, or the link identifiers of a
/// point-to-point link without them. On a LAN (`a` is `None`) the far end is
/// the pseudonode, so only our address. BGP-LS needs them (#2061).
fn link_id_subs(c: &CircuitInfo, a: Option<&AdjInfo>, v4: bool, v6: bool) -> Vec<u8> {
    // Our address in the subnet of the neighbor, else the first.
    let ours = |v6: bool, near: Option<IpAddr>| {
        let mut own = c.prefixes.iter().filter(|p| p.addr().is_ipv6() == v6);
        let first = own.clone().next();
        let same = own.find(|p| near.is_some_and(|n| p.contains(&n)));
        same.or(first).map(IpNet::addr)
    };
    let mut out = Vec::new();
    for (on, is6, far) in [
        (v4, false, a.and_then(|a| a.nh4).map(IpAddr::V4)),
        (v6, true, a.and_then(|a| a.global6).map(IpAddr::V6)),
    ] {
        let Some(own) = ours(is6, far).filter(|_| on && (far.is_some() || a.is_none())) else {
            continue;
        };
        packet::put_link_address(&mut out, false, own);
        if let Some(far) = far {
            packet::put_link_address(&mut out, true, far);
        }
    }
    if let Some(a) = a.filter(|_| out.is_empty()) {
        packet::put_link_ids(&mut out, c.ifindex, a.remote_id.unwrap_or(0));
    }
    out
}

/// Appends `sub` unless the entry would overflow. `ponytail:` a LAN with
/// more neighbors than fit (about 9 with both families) leaves the rest
/// without a LAN-Adj-SID; RFC 5305 lets the entry repeat, the upgrade.
fn push_sub(entry: &mut IsReach, sub: &[u8]) {
    if entry.sub_tlvs.len() + sub.len() <= MAX_IS_SUB {
        entry.sub_tlvs.extend_from_slice(sub);
    }
}

/// The router ID of our TLV 242s: our lowest IPv4 host address.
fn router_id(info: &OwnInfo) -> Ipv4Addr {
    info.circuits
        .iter()
        .flat_map(|c| &c.prefixes)
        .filter_map(|p| match p {
            IpNet::V4(n) if n.prefix_len() == 32 => Some(n.addr()),
            _ => None,
        })
        .min()
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

/// TLV 242 for segment routing (RFC 8667 sections 3.1 and 3.2): S and D
/// clear (both sub-TLVs say S MUST be unset), MPLS for IPv4 and IPv6, our
/// SRGB, algorithm 0 and the flexible `algorithms` we take part in.
///
/// With `SRv6` locators, the `SRv6` Capabilities too (RFC 9352 section 2), also
/// without segment routing over MPLS. `None` with neither.
fn router_cap(info: &OwnInfo, algorithms: &[u8]) -> Option<Tlv> {
    let id = router_id(info);
    let srv6 = !info.srv6_locators.is_empty();
    let mut cap = match &info.sr {
        Some(s) => {
            let mut all = vec![0];
            all.extend_from_slice(algorithms);
            RouterCap::sr(
                id,
                0,
                &SrCapabilities {
                    flags: sr::CAP_I | sr::CAP_V,
                    srgb: vec![s.srgb()],
                },
                &all,
            )
        }
        None if srv6 => RouterCap::algorithm_0(id),
        None => return None,
    };
    if srv6 {
        cap.add_srv6();
        let v6 = info.circuits.iter().flat_map(|c| &c.prefixes);
        let v6 = v6.filter_map(|p| match p {
            IpNet::V6(n) => Some((128 - n.prefix_len(), n.addr())),
            IpNet::V4(_) => None,
        });
        if id.is_unspecified()
            && let Some((_, a)) = v6.min()
        {
            cap.add_ipv6_router_id(a);
        }
    }
    Some(Tlv::RouterCapability(cap))
}

/// Packs `base` plus `items` into fragments of at most `limit` bytes.
fn pack(level: IsisLevel, base: Vec<Tlv>, items: Vec<Item>, limit: usize) -> Vec<Vec<Tlv>> {
    let mut frags: Vec<Vec<Tlv>> = vec![base];
    for item in items {
        let cur = frags.last_mut().expect("one fragment");
        let before = cur.clone();
        push_item(cur, item_clone(&item));
        if encoded_len(level, cur) > limit && frags.len() < MAX_FRAGMENTS {
            let last = frags.len() - 1;
            frags[last] = before;
            let mut next = Vec::new();
            push_item(&mut next, item);
            frags.push(next);
        }
    }
    frags
}

fn item_clone(i: &Item) -> Item {
    match i {
        Item::Is(x) => Item::Is(x.clone()),
        Item::Ip4(x) => Item::Ip4(x.clone()),
        Item::Ip6(x) => Item::Ip6(x.clone()),
        Item::MtIs(x) => Item::MtIs(x.clone()),
        Item::MtIp6(x) => Item::MtIp6(x.clone()),
        Item::Cap(x) => Item::Cap(x.clone()),
        Item::Loc(mt, x) => Item::Loc(*mt, x.clone()),
    }
}

#[allow(clippy::too_many_lines, reason = "one linear pass over the circuits")]
/// The LSPs we want in the database for `level`: ours, and the pseudonode
/// LSPs of the LANs where we are the DIS.
#[must_use]
pub fn build(info: &OwnInfo, level: IsisLevel) -> BTreeMap<LspId, Content> {
    let mut out = BTreeMap::new();
    if !info.runs(level) {
        return out;
    }
    let l = idx(level);
    let sid = info.system_id;
    let size = if info.lsp_size == 0 {
        DEFAULT_LSP_SIZE
    } else {
        info.lsp_size
    };
    let limit = size.max(91);
    let mut flags = if level == IsisLevel::L1 {
        IS_TYPE_L1
    } else {
        IS_TYPE_L2
    };
    if info.overload {
        flags |= FLAG_OL;
    }
    if level == IsisLevel::L1 && info.attached {
        flags |= FLAG_ATT;
    }

    let mut base = vec![
        Tlv::AreaAddresses(info.areas.clone()),
        Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
    ];
    if let Some(h) = &info.hostname {
        base.push(Tlv::Hostname(h.clone()));
    }
    if info.mt_ipv6 {
        // RFC 5120 section 4: the header bits are MT 0's; MT 2 carries its
        // own overload and attached bits here, in fragment 0.
        base.push(Tlv::MultiTopology(vec![
            MtEntry {
                mt_id: 0,
                overload: false,
                attached: false,
            },
            MtEntry {
                mt_id: MT_IPV6,
                overload: info.overload,
                attached: level == IsisLevel::L1 && info.attached,
            },
        ]));
    }
    base.extend(router_cap(info, &info.algorithms[l]));
    let mut v4: Vec<Ipv4Addr> = Vec::new();
    let mut v6: Vec<Ipv6Addr> = Vec::new();
    for c in info.circuits.iter().filter(|c| c.levels[l]) {
        for p in &c.prefixes {
            match p {
                IpNet::V4(n) => v4.push(n.addr()),
                IpNet::V6(n) => v6.push(n.addr()),
            }
        }
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    if !v4.is_empty() {
        base.push(Tlv::Ipv4Addresses(v4));
    }
    if !v6.is_empty() {
        base.push(Tlv::Ipv6Addresses(v6));
    }

    let mut items: Vec<Item> = Vec::new();
    // Our flexible algorithm definitions, whether we take part or not.
    for a in info.sr.iter().flat_map(|s| &s.flex_algorithms) {
        if a.advertise_definition {
            let fad = crate::sr::own_fad(a);
            items.push(Item::Cap(RouterCap::fad(router_id(info), &fad)));
        }
    }
    // Neighbors.
    for c in info.circuits.iter().filter(|c| c.levels[l]) {
        // First in the entry: the Adj-SIDs that do not fit are left out, and
        // a link without its attributes would change the graph.
        let asla = if info.sr.is_some() {
            encode_link_attrs(&c.attrs)
        } else {
            Vec::new()
        };
        // RFC 9352 section 8: they go with the IPv6 topology too.
        let end_xs = info.end_xs(c, level);
        match c.network {
            IsisNetworkType::PointToPoint => {
                for a in c.adjacencies.iter().filter(|a| a.level == level) {
                    let mut reach = IsReach {
                        neighbor: LanId {
                            system_id: a.system_id,
                            pseudonode: 0,
                        },
                        metric: c.metric[l].min(MAX_LINK_METRIC),
                        sub_tlvs: asla.clone(),
                    };
                    // RFC 8667 section 2.2.1: the IPv6 Adj-SID goes with
                    // the IPv6 topology when MT is on.
                    let mt = info.mt_ipv6 && a.mt_ipv6;
                    let srv6 = end_xs.iter().filter(|(n, _)| *n == a.system_id);
                    let srv6: Vec<Vec<u8>> = srv6.map(|(_, x)| x.encode()).collect();
                    if mt {
                        let mut r6 = reach.clone();
                        push_sub(&mut r6, &link_id_subs(c, Some(a), false, true));
                        push_sub(&mut r6, &adj_sid_subs(a, false, true, false));
                        for x in &srv6 {
                            push_sub(&mut r6, x);
                        }
                        items.push(Item::MtIs(r6));
                    }
                    push_sub(&mut reach, &link_id_subs(c, Some(a), true, !mt));
                    push_sub(&mut reach, &adj_sid_subs(a, true, !mt, false));
                    if !info.mt_ipv6 {
                        for x in &srv6 {
                            push_sub(&mut reach, x);
                        }
                    }
                    items.push(Item::Is(reach));
                }
            }
            IsisNetworkType::Broadcast => {
                if let Some(dis) = c.dis[l]
                    && c.adjacencies.iter().any(|a| a.level == level)
                {
                    let mut reach = IsReach {
                        neighbor: dis,
                        metric: c.metric[l].min(MAX_LINK_METRIC),
                        sub_tlvs: asla.clone(),
                    };
                    let ups = c.adjacencies.iter().filter(|a| a.level == level);
                    // RFC 5120 section 2.2: only with an adjacency in MT 2.
                    if info.mt_ipv6 && c.adjacencies.iter().any(|a| a.level == level && a.mt_ipv6) {
                        let mut r6 = reach.clone();
                        for a in ups.clone().filter(|a| a.mt_ipv6) {
                            push_sub(&mut r6, &adj_sid_subs(a, false, true, true));
                        }
                        for (_, x) in &end_xs {
                            push_sub(&mut r6, &x.encode());
                        }
                        // Last: two LANs differ by their pseudonode, so the
                        // SIDs of a large LAN go first.
                        push_sub(&mut r6, &link_id_subs(c, None, false, true));
                        items.push(Item::MtIs(r6));
                    }
                    // RFC 8667 section 2.2.2: one LAN-Adj-SID per neighbor.
                    for a in ups {
                        push_sub(
                            &mut reach,
                            &adj_sid_subs(a, true, !(info.mt_ipv6 && a.mt_ipv6), true),
                        );
                    }
                    if !info.mt_ipv6 {
                        for (_, x) in &end_xs {
                            push_sub(&mut reach, &x.encode());
                        }
                    }
                    push_sub(&mut reach, &link_id_subs(c, None, true, !info.mt_ipv6));
                    items.push(Item::Is(reach));
                }
            }
        }
    }
    // Prefixes: connected, redistributed, leaked. One entry per prefix, the
    // lowest metric.
    let mut prefixes: BTreeMap<IpNet, Entry> = BTreeMap::new();
    let mut add = |p: IpNet, m: u32, up: bool, ext: bool, sid: Option<PrefixSid>| {
        let e = prefixes.entry(p.trunc()).or_insert((m, up, ext, sid));
        if m < e.0 {
            *e = (m, up, ext, sid);
        }
    };
    for c in info.circuits.iter().filter(|c| c.levels[l]) {
        for p in &c.prefixes {
            add(*p, c.metric[l], false, false, None);
        }
    }
    if info.top_level() == Some(level) {
        for r in &info.redistributed {
            add(r.prefix, r.metric, false, true, None);
        }
        // RFC 9352 section 5: a locator of algorithm 0 is also an ordinary
        // prefix, for the routers without SRv6; one of a flexible algorithm
        // never is.
        for l in info.locators(level).filter(|l| l.algorithm == 0) {
            add(IpNet::V6(l.prefix), SRV6_LOCATOR_METRIC, false, false, None);
        }
    }
    let mt = if info.mt_ipv6 { MT_IPV6 } else { 0 };
    items.extend(info.locators(level).map(|l| Item::Loc(mt, srv6_loc(l))));
    for lk in &info.leaked[l] {
        add(lk.prefix, lk.metric, lk.up_down, false, lk.sid);
    }
    for (p, (m, up, ext, leaked_sid)) in prefixes {
        // RFC 8667: our configured SID, else the one a leaked prefix carries.
        let sids = info.sr.as_ref().map_or_default(|s| {
            s.prefix_sids
                .iter()
                .find(|x| x.prefix.trunc() == p)
                .map_or_else(
                    || leaked_sid.into_iter().collect(),
                    crate::sr::own_prefix_sids,
                )
        });
        match ip_item(p, m, up, ext, &sids) {
            Some(Item::Ip6(x)) if info.mt_ipv6 => items.push(Item::MtIp6(x)),
            Some(i) => items.push(i),
            None => {}
        }
    }
    for (n, tlvs) in pack(level, base, items, limit).into_iter().enumerate() {
        let id = LspId {
            system_id: sid,
            pseudonode: 0,
            fragment: u8::try_from(n).unwrap_or(u8::MAX),
        };
        out.insert(id, (flags, tlvs));
    }

    // Pseudonode LSPs.
    for c in info.circuits.iter().filter(|c| c.levels[l]) {
        if c.network != IsisNetworkType::Broadcast || !c.is_dis[l] {
            continue;
        }
        let ups: Vec<&AdjInfo> = c.adjacencies.iter().filter(|a| a.level == level).collect();
        if ups.is_empty() {
            continue;
        }
        let mut reach = vec![IsReach {
            neighbor: LanId {
                system_id: sid,
                pseudonode: 0,
            },
            metric: 0,
            sub_tlvs: Vec::new(),
        }];
        reach.extend(ups.iter().map(|a| IsReach {
            neighbor: LanId {
                system_id: a.system_id,
                pseudonode: 0,
            },
            metric: 0,
            sub_tlvs: Vec::new(),
        }));
        let base = Vec::new();
        let items = reach.into_iter().map(Item::Is).collect();
        let pn_flags = if level == IsisLevel::L1 {
            IS_TYPE_L1
        } else {
            IS_TYPE_L2
        };
        for (n, tlvs) in pack(level, base, items, limit).into_iter().enumerate() {
            let id = LspId {
                system_id: sid,
                pseudonode: c.circuit_id,
                fragment: u8::try_from(n).unwrap_or(u8::MAX),
            };
            out.insert(id, (pn_flags, tlvs));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> SystemId {
        SystemId([0, 0, 0, 0, 0, 1])
    }

    fn circuit(network: IsisNetworkType, dis: bool) -> CircuitInfo {
        CircuitInfo {
            name: "eth1".into(),
            ifindex: 2,
            network,
            levels: [true, true],
            metric: [10, 20],
            circuit_id: 7,
            prefixes: vec![
                "10.0.0.1/24".parse().unwrap(),
                "2001:db8::1/64".parse().unwrap(),
            ],
            adjacencies: vec![
                AdjInfo {
                    level: IsisLevel::L1,
                    system_id: SystemId([0, 0, 0, 0, 0, 2]),
                    nh4: None,
                    nh6: None,
                    global6: None,
                    remote_id: None,
                    mt_ipv6: true,
                    adj_sid: [None, None],
                },
                AdjInfo {
                    level: IsisLevel::L2,
                    system_id: SystemId([0, 0, 0, 0, 0, 2]),
                    nh4: None,
                    nh6: None,
                    global6: None,
                    remote_id: None,
                    mt_ipv6: true,
                    adj_sid: [None, None],
                },
            ],
            dis: [
                Some(LanId {
                    system_id: me(),
                    pseudonode: 7,
                }),
                Some(LanId {
                    system_id: me(),
                    pseudonode: 7,
                }),
            ],
            is_dis: [dis, dis],
            attrs: LinkAttrs::default(),
            srlg: vec![],
        }
    }

    fn info(c: CircuitInfo) -> OwnInfo {
        OwnInfo {
            system_id: me(),
            areas: vec![vec![0x49, 0, 1]],
            hostname: Some("r1".into()),
            is_type: Some(IsisType::Level1And2),
            lsp_size: 1497,
            circuits: vec![c],
            ..Default::default()
        }
    }

    #[test]
    fn a_p2p_lsp_lists_the_neighbor_and_the_prefixes() {
        let lsps = build(
            &info(circuit(IsisNetworkType::PointToPoint, false)),
            IsisLevel::L2,
        );
        assert_eq!(lsps.len(), 1);
        let (flags, tlvs) = &lsps[&LspId {
            system_id: me(),
            pseudonode: 0,
            fragment: 0,
        }];
        assert_eq!(*flags, IS_TYPE_L2);
        assert!(tlvs.iter().any(
            |t| matches!(t, Tlv::ExtendedIsReach(r) if r.len() == 1 && r[0].metric == 20 && r[0].neighbor.pseudonode == 0)
        ));
        assert!(tlvs.iter().any(
            |t| matches!(t, Tlv::ExtendedIpReach(r) if r[0].prefix.to_string() == "10.0.0.0/24")
        ));
        assert!(tlvs
            .iter()
            .any(|t| matches!(t, Tlv::Ipv6Reach(r) if r[0].prefix.to_string() == "2001:db8::/64")));
        assert!(tlvs
            .iter()
            .any(|t| matches!(t, Tlv::Hostname(h) if h == "r1")));
    }

    /// #2061: two links between the same routers must differ in the LSP.
    #[test]
    fn a_link_carries_its_addresses_or_its_identifiers() {
        let subs = |i: &OwnInfo, mt: bool| -> Vec<Vec<(u8, Vec<u8>)>> {
            let lsps = build(i, IsisLevel::L2);
            let reach = lsps.values().flat_map(|(_, t)| t).find_map(|t| match t {
                Tlv::ExtendedIsReach(r) if !mt => Some(r),
                Tlv::MtIsReach(MT_IPV6, r) if mt => Some(r),
                _ => None,
            });
            let all = reach.unwrap().iter();
            all.map(|r| {
                packet::sub_tlvs(&r.sub_tlvs)
                    .map(|(t, v)| (t, v.to_vec()))
                    .collect()
            })
            .collect()
        };
        let v6 = |s: &str| s.parse::<Ipv6Addr>().unwrap().octets().to_vec();
        let mut i = info(circuit(IsisNetworkType::PointToPoint, false));
        // No neighbor address known: the identifiers, 0 for an unknown one.
        assert_eq!(subs(&i, false), [[(4, vec![0, 0, 0, 2, 0, 0, 0, 0])]]);
        let a = &mut i.circuits[0].adjacencies[1];
        a.remote_id = Some(9);
        assert_eq!(subs(&i, false), [[(4, vec![0, 0, 0, 2, 0, 0, 0, 9])]]);
        // Addresses: the one of ours in the neighbor's subnet.
        let c = &mut i.circuits[0];
        c.prefixes.insert(0, "192.0.2.1/32".parse().unwrap());
        c.adjacencies[1].nh4 = Some("10.0.0.2".parse().unwrap());
        c.adjacencies[1].global6 = Some("2001:db8::2".parse().unwrap());
        let v4s = [(6, vec![10, 0, 0, 1]), (8, vec![10, 0, 0, 2])];
        let v6s = [(12, v6("2001:db8::1")), (13, v6("2001:db8::2"))];
        assert_eq!(subs(&i, false), [[&v4s[..], &v6s[..]].concat()]);
        // With MT 2 each topology carries its own family.
        i.mt_ipv6 = true;
        assert_eq!(subs(&i, false), [v4s]);
        assert_eq!(subs(&i, true), [v6s]);
        // A LAN: only our side.
        i.mt_ipv6 = false;
        i.circuits[0].network = IsisNetworkType::Broadcast;
        i.circuits[0].prefixes.remove(0);
        let lan = [(6, vec![10, 0, 0, 1]), (12, v6("2001:db8::1"))];
        assert_eq!(subs(&i, false), [lan]);
    }

    #[test]
    fn a_dis_originates_the_pseudonode_lsp_and_lists_it() {
        let lsps = build(
            &info(circuit(IsisNetworkType::Broadcast, true)),
            IsisLevel::L1,
        );
        assert_eq!(lsps.len(), 2);
        let pn = &lsps[&LspId {
            system_id: me(),
            pseudonode: 7,
            fragment: 0,
        }];
        assert!(
            matches!(&pn.1[0], Tlv::ExtendedIsReach(r) if r.len() == 2 && r.iter().all(|x| x.metric == 0))
        );
        let own = &lsps[&LspId {
            system_id: me(),
            pseudonode: 0,
            fragment: 0,
        }];
        assert!(own.1.iter().any(
            |t| matches!(t, Tlv::ExtendedIsReach(r) if r[0].neighbor.pseudonode == 7 && r[0].metric == 10)
        ));
        // Not the DIS: no pseudonode LSP.
        let lsps = build(
            &info(circuit(IsisNetworkType::Broadcast, false)),
            IsisLevel::L1,
        );
        assert_eq!(lsps.len(), 1);
    }

    #[test]
    fn overload_and_attached_set_the_flags_and_attached_is_level_1_only() {
        let mut i = info(circuit(IsisNetworkType::PointToPoint, false));
        i.overload = true;
        i.attached = true;
        let l1 = build(&i, IsisLevel::L1);
        let l2 = build(&i, IsisLevel::L2);
        assert_eq!(
            l1.values().next().unwrap().0,
            IS_TYPE_L1 | FLAG_OL | FLAG_ATT
        );
        assert_eq!(l2.values().next().unwrap().0, IS_TYPE_L2 | FLAG_OL);
    }

    #[test]
    fn a_level_we_do_not_run_has_no_lsp() {
        let mut i = info(circuit(IsisNetworkType::PointToPoint, false));
        i.is_type = Some(IsisType::Level2);
        assert!(build(&i, IsisLevel::L1).is_empty());
        assert!(!build(&i, IsisLevel::L2).is_empty());
    }

    #[test]
    fn redistributed_and_leaked_prefixes_are_advertised_with_their_bits() {
        let mut i = info(circuit(IsisNetworkType::PointToPoint, false));
        i.redistributed = vec![Redist {
            prefix: "192.0.2.0/24".parse().unwrap(),
            metric: 5,
        }];
        i.leaked[0] = vec![Leaked {
            prefix: "198.51.100.0/24".parse().unwrap(),
            metric: 30,
            up_down: true,
            sid: None,
        }];
        let l2 = build(&i, IsisLevel::L2);
        let l1 = build(&i, IsisLevel::L1);
        let reach = |m: &BTreeMap<LspId, Content>| -> Vec<IpReach4> {
            m.values()
                .flat_map(|(_, t)| t.iter())
                .filter_map(|t| match t {
                    Tlv::ExtendedIpReach(r) => Some(r.clone()),
                    _ => None,
                })
                .flatten()
                .collect()
        };
        assert!(reach(&l2)
            .iter()
            .any(|r| r.prefix.to_string() == "192.0.2.0/24" && r.metric == 5));
        assert!(!reach(&l1)
            .iter()
            .any(|r| r.prefix.to_string() == "192.0.2.0/24"));
        assert!(reach(&l1)
            .iter()
            .any(|r| r.prefix.to_string() == "198.51.100.0/24" && r.up_down));
    }

    #[test]
    fn an_srv6_locator_is_tlv_27_and_a_reachability_entry() {
        let mut i = info(circuit(IsisNetworkType::PointToPoint, false));
        i.srv6_locators = vec![locator("fc00:0:1::/48", 0)];
        i.srv6_locators[0].end = false;
        let all: Vec<Tlv> = build(&i, IsisLevel::L2)
            .into_values()
            .flat_map(|(_, t)| t)
            .collect();
        let want = Srv6Loc {
            metric: 10,
            flags: 0,
            algorithm: 0,
            prefix: "fc00:0:1::/48".parse().unwrap(),
            sub_tlvs: vec![],
        };
        assert!(all.contains(&Tlv::Srv6Locator(0, vec![want])));
        assert!(all
            .iter()
            .any(|t| matches!(t, Tlv::Ipv6Reach(r) if r.iter().any(|x| x.prefix.to_string() == "fc00:0:1::/48"))));
        assert!(!build(&i, IsisLevel::L1)
            .values()
            .flat_map(|(_, t)| t)
            .any(|t| matches!(t, Tlv::Srv6Locator(..))));
    }

    fn locator(prefix: &str, algorithm: u8) -> Srv6Locator {
        use nos_proto::{Srv6EndX, Srv6LocatorBehavior};
        let end_x = |interface: &str, next_hop: &str, function| Srv6EndX {
            interface: interface.into(),
            next_hop: next_hop.parse().unwrap(),
            function: Some(function),
        };
        Srv6Locator {
            name: format!("l{algorithm}"),
            prefix: prefix.parse().unwrap(),
            block_len: 32,
            node_len: 16,
            function_len: Some(16),
            argument_len: None,
            behavior: Srv6LocatorBehavior::Usid,
            algorithm,
            end: true,
            end_x: vec![
                end_x("eth1", "fe80::2", 0xE100),
                end_x("eth9", "fe80::9", 0xE101),
            ],
        }
    }

    fn tlvs_of(i: &OwnInfo) -> Vec<Tlv> {
        build(i, IsisLevel::L2)
            .into_values()
            .flat_map(|(_, t)| t)
            .collect()
    }

    fn end_xs_of(all: &[Tlv]) -> (Vec<EndX>, Vec<EndX>) {
        let mut out = (vec![], vec![]);
        for t in all {
            let (to, r) = match t {
                Tlv::ExtendedIsReach(r) => (&mut out.0, r),
                Tlv::MtIsReach(MT_IPV6, r) => (&mut out.1, r),
                _ => continue,
            };
            to.extend(r.iter().flat_map(|x| packet::end_xs(&x.sub_tlvs)));
        }
        out
    }

    /// The capability without SR-MPLS, uN in TLV 27, uA on the adjacency;
    /// with RFC 5120 on, both in MT 2.
    #[test]
    fn a_usid_locator_is_advertised_with_its_un_and_ua() {
        for network in [IsisNetworkType::PointToPoint, IsisNetworkType::Broadcast] {
            let mut i = info(circuit(network, false));
            for a in &mut i.circuits[0].adjacencies {
                a.nh6 = Some("fe80::2".parse().unwrap());
                a.mt_ipv6 = true;
            }
            i.srv6_locators = vec![locator("fc00:0:a::/48", 0), locator("fc00:0:c::/48", 128)];
            let all = tlvs_of(&i);
            let cap = all.iter().find_map(|t| match t {
                Tlv::RouterCapability(c) => Some(c),
                _ => None,
            });
            assert!(cap.unwrap().srv6());
            assert_eq!(cap.unwrap().sr_algorithms(), Some(vec![0]));
            assert_eq!(cap.unwrap().sr_capabilities(), None);
            let locs: Vec<_> = all
                .iter()
                .filter_map(|t| match t {
                    Tlv::Srv6Locator(mt, l) => Some((*mt, l.clone())),
                    _ => None,
                })
                .collect();
            let [(0, l)] = &locs[..] else {
                panic!("algorithm 128 is not ours: {locs:?}");
            };
            let sids = packet::end_sids(&l[0]);
            assert_eq!(sids[0].sid.to_string(), "fc00:0:a::");
            assert_eq!(
                (sids[0].behavior, sids[0].structure()),
                (43, [32, 16, 0, 80])
            );
            let (plain, mt) = end_xs_of(&all);
            let ua = plain[0];
            assert_eq!((plain.len(), mt.len()), (1, 0));
            assert_eq!(ua.sid.sid.to_string(), "fc00:0:a:e100::");
            assert_eq!(
                (ua.sid.behavior, ua.sid.structure()),
                (52, [32, 16, 16, 64])
            );
            let lan = network == IsisNetworkType::Broadcast;
            assert_eq!(ua.neighbor.is_some(), lan);
            assert_eq!(i.end_x_unidentified(), BTreeSet::new());

            // Taking part in 128: its locator and uA too, no reachability entry.
            i.algorithms = [vec![128], vec![128]];
            let all = tlvs_of(&i);
            assert!(all.iter().any(
                |t| matches!(t, Tlv::Srv6Locator(0, l) if l.len() == 2 && l[1].algorithm == 128)
            ));
            assert!(!all.iter().any(
                |t| matches!(t, Tlv::Ipv6Reach(r) if r.iter().any(|x| x.prefix.to_string() == "fc00:0:c::/48"))
            ));
            assert_eq!(end_xs_of(&all).0.len(), 2);

            i.mt_ipv6 = true;
            let all = tlvs_of(&i);
            assert!(all
                .iter()
                .any(|t| matches!(t, Tlv::Srv6Locator(MT_IPV6, _))));
            let (plain, mt) = end_xs_of(&all);
            assert_eq!((plain.len(), mt.len()), (0, 2));
        }
    }

    #[test]
    fn an_end_x_next_hop_must_identify_an_adjacency() {
        let mut c = circuit(IsisNetworkType::PointToPoint, false);
        let hop = |s: &str| s.parse::<IpAddr>().unwrap();
        let l2 = IsisLevel::L2;
        c.adjacencies.retain(|a| a.level == l2);
        c.adjacencies.truncate(1);
        c.adjacencies[0].nh6 = Some("fe80::2".parse().unwrap());
        c.adjacencies[0].mt_ipv6 = false;
        assert!(end_x_neighbor(&c, l2, false, hop("fe80::2"))
            .unwrap()
            .is_some());
        assert!(end_x_neighbor(&c, l2, false, hop("2001:db8::2"))
            .unwrap()
            .is_some());
        assert_eq!(
            end_x_neighbor(&c, l2, false, hop("fe80::3")),
            Err(NoAdjacency)
        );
        assert_eq!(end_x_neighbor(&c, l2, false, hop("192.0.2.1")), Ok(None));
        assert_eq!(end_x_neighbor(&c, l2, true, hop("fe80::2")), Ok(None));
        assert_eq!(
            end_x_neighbor(&c, IsisLevel::L1, false, hop("fe80::2")),
            Ok(None)
        );
        let mut other = c.adjacencies[0].clone();
        other.nh6 = Some("fe80::3".parse().unwrap());
        c.adjacencies.push(other);
        assert_eq!(
            end_x_neighbor(&c, l2, false, hop("2001:db8::2")),
            Err(NoAdjacency)
        );
        let mut i = info(c);
        i.srv6_locators = vec![locator("fc00:0:a::/48", 0)];
        i.srv6_locators[0].end_x[0].next_hop = hop("fe80::7");
        let want = BTreeSet::from([("l0".to_string(), "eth1".to_string())]);
        assert_eq!(i.end_x_unidentified(), want);
        assert_eq!(end_xs_of(&tlvs_of(&i)).0, []);
    }

    #[test]
    fn a_router_capability_without_an_ipv4_id_has_an_ipv6_one() {
        let mut i = info(circuit(IsisNetworkType::PointToPoint, false));
        i.circuits[0].prefixes = vec![
            "2001:db8:1::1/64".parse().unwrap(),
            "2001:db8::1/128".parse().unwrap(),
        ];
        assert_eq!(router_cap(&i, &[]), None, "neither sr nor srv6");
        i.srv6_locators = vec![locator("fc00:0:a::/48", 0)];
        let Some(Tlv::RouterCapability(c)) = router_cap(&i, &[]) else {
            panic!("no capability");
        };
        assert!(c.router_id.is_unspecified());
        let id = packet::sub_tlvs(&c.sub_tlvs).find(|(t, _)| *t == 12);
        let want: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(id.unwrap().1, want.octets());
    }

    #[test]
    fn many_prefixes_spill_into_fragments_within_the_size_limit() {
        let mut i = info(circuit(IsisNetworkType::PointToPoint, false));
        i.redistributed = (0..400u32)
            .map(|n| Redist {
                prefix: format!("10.{}.{}.0/24", n / 256, n % 256).parse().unwrap(),
                metric: 1,
            })
            .collect();
        i.lsp_size = 600;
        let lsps = build(&i, IsisLevel::L2);
        assert!(lsps.len() > 3);
        for (id, (flags, tlvs)) in &lsps {
            let len = encoded_len(IsisLevel::L2, tlvs);
            assert!(
                len <= 600 || tlvs.len() == 1,
                "fragment {id} is {len} bytes"
            );
            let _ = flags;
        }
        let total: usize = lsps
            .values()
            .flat_map(|(_, t)| t.iter())
            .map(|t| match t {
                Tlv::ExtendedIpReach(r) => r.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(
            total, 400,
            "the redistributed 10.0.0.0/24 is also the connected one"
        );
    }

    fn sr_info(network: IsisNetworkType) -> OwnInfo {
        let mut c = circuit(network, true);
        c.prefixes.push("192.0.2.1/32".parse().unwrap());
        for a in &mut c.adjacencies {
            a.nh4 = Some("10.0.0.2".parse().unwrap());
            a.nh6 = Some("fe80::2".parse().unwrap());
            a.adj_sid = [Some(24000), Some(24001)];
        }
        let mut i = info(c);
        i.sr = Some(nos_proto::schema::IsisSegmentRouting {
            enabled: true,
            srgb_start: None,
            srgb_range: None,
            prefix_sids: vec![nos_proto::schema::IsisPrefixSid {
                prefix: "192.0.2.1/32".parse().unwrap(),
                index: 5,
                no_php: true,
                explicit_null: false,
                flex_sids: vec![],
            }],
            flex_algorithms: vec![],
        });
        i.leaked[1] = vec![Leaked {
            prefix: "198.51.100.1/32".parse().unwrap(),
            metric: 30,
            up_down: false,
            sid: Some(crate::sr::leaked_prefix_sid(PrefixSid {
                flags: sr::PREFIX_N | sr::PREFIX_E | sr::PREFIX_P,
                algorithm: 0,
                sid: SidLabel::Index(9),
            })),
        }];
        i
    }

    fn wire(lsps: &BTreeMap<LspId, Content>) -> Vec<u8> {
        let (_, tlvs) = &lsps[&LspId {
            system_id: me(),
            pseudonode: 0,
            fragment: 0,
        }];
        encoded(tlvs)
    }

    fn encoded(tlvs: &[Tlv]) -> Vec<u8> {
        Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 0,
            lsp_id: LspId::default(),
            sequence: 0,
            checksum: 0,
            flags: 0,
            tlvs: tlvs.to_vec(),
        }
        .encode()
    }

    fn has(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn segment_routing_originates_tlv_242_and_the_sids() {
        let i = sr_info(IsisNetworkType::PointToPoint);
        let b = wire(&build(&i, IsisLevel::L2));
        // RFC 8667 section 3: router ID, S and D clear, SR-Capabilities (I
        // and V, range 8000, SID/Label 16000), SR-Algorithm {0}.
        assert!(has(
            &b,
            &[
                242, 19, 192, 0, 2, 1, 0, 2, 9, 0xc0, 0x00, 0x1f, 0x40, 1, 3, 0x00, 0x3e, 0x80, 19,
                1, 0
            ]
        ));
        // Prefix-SID on 192.0.2.1/32: N and P, algorithm 0, index 5.
        assert!(has(&b, &[3, 6, 0x60, 0, 0, 0, 0, 5]));
        // The leaked prefix: R, N, P, E cleared, index 9.
        assert!(has(&b, &[3, 6, 0xe0, 0, 0, 0, 0, 9]));
        // Adj-SIDs: IPv4 (V L), IPv6 (F V L), labels 24000 and 24001.
        assert!(has(&b, &[31, 5, 0x30, 0, 0x00, 0x5d, 0xc0]));
        assert!(has(&b, &[31, 5, 0xb0, 0, 0x00, 0x5d, 0xc1]));
        // With MT on, the IPv6 Adj-SID moves to TLV 222 and the prefix SIDs
        // stay on their entries.
        let mut mt = i.clone();
        mt.mt_ipv6 = true;
        let lsps = build(&mt, IsisLevel::L2);
        let tlvs = &lsps.values().next().unwrap().1;
        let sub = |t: &Tlv| match t {
            Tlv::ExtendedIsReach(r) | Tlv::MtIsReach(_, r) => {
                crate::packet::adj_sids(&r[0].sub_tlvs)
            }
            _ => vec![],
        };
        let is22: Vec<_> = tlvs
            .iter()
            .filter(|t| matches!(t, Tlv::ExtendedIsReach(_)))
            .flat_map(sub)
            .collect();
        let is222: Vec<_> = tlvs
            .iter()
            .filter(|t| matches!(t, Tlv::MtIsReach(..)))
            .flat_map(sub)
            .collect();
        assert_eq!(is22.len(), 1);
        assert_eq!(is22[0].flags & sr::ADJ_F, 0);
        assert_eq!(is222.len(), 1);
        assert_ne!(is222[0].flags & sr::ADJ_F, 0);
        // Segment routing off: none of it.
        let mut off = i;
        off.sr = None;
        assert!(!has(
            &wire(&build(&off, IsisLevel::L2)),
            &[3, 6, 0x60, 0, 0, 0, 0, 5]
        ));
        assert!(!build(&off, IsisLevel::L2)
            .values()
            .flat_map(|(_, t)| t.iter())
            .any(|t| matches!(t, Tlv::RouterCapability(_))));
    }

    #[test]
    fn a_lan_gets_one_lan_adj_sid_per_neighbor() {
        let mut i = sr_info(IsisNetworkType::Broadcast);
        i.circuits[0].adjacencies[1].system_id = SystemId([0, 0, 0, 0, 0, 3]);
        i.circuits[0].adjacencies[1].level = IsisLevel::L2;
        i.circuits[0].adjacencies[0].level = IsisLevel::L2;
        let lsps = build(&i, IsisLevel::L2);
        let own = &lsps[&LspId {
            system_id: me(),
            pseudonode: 0,
            fragment: 0,
        }];
        let lan: Vec<_> = own
            .1
            .iter()
            .filter_map(|t| match t {
                Tlv::ExtendedIsReach(r) => Some(crate::packet::adj_sids(&r[0].sub_tlvs)),
                _ => None,
            })
            .flatten()
            .collect();
        let who: Vec<Option<SystemId>> = lan.iter().map(|a| a.neighbor).collect();
        assert_eq!(
            who,
            vec![
                Some(SystemId([0, 0, 0, 0, 0, 2])),
                Some(SystemId([0, 0, 0, 0, 0, 2])),
                Some(SystemId([0, 0, 0, 0, 0, 3])),
                Some(SystemId([0, 0, 0, 0, 0, 3])),
            ]
        );
        // The entry never outgrows its 255 bytes.
        let mut e = IsReach {
            neighbor: LanId::default(),
            metric: 1,
            sub_tlvs: vec![0; MAX_IS_SUB - 3],
        };
        push_sub(&mut e, &[1, 2, 3, 4]);
        assert_eq!(e.sub_tlvs.len(), MAX_IS_SUB - 3);
        push_sub(&mut e, &[1, 2, 3]);
        assert_eq!(e.sub_tlvs.len(), MAX_IS_SUB);
    }

    /// RFC 9350, RFC 8919: the definitions, the algorithms we take part in,
    /// the flexible SIDs and the ASLA before the Adj-SIDs.
    #[test]
    fn flexible_algorithms_are_originated() {
        let mut i = sr_info(IsisNetworkType::Broadcast);
        i.mt_ipv6 = true;
        i.circuits[0].attrs = LinkAttrs {
            admin_groups: vec![2],
            ..Default::default()
        };
        for a in &mut i.circuits[0].adjacencies {
            a.level = IsisLevel::L2;
        }
        // A LAN whose LAN-Adj-SIDs do not all fit.
        let a = i.circuits[0].adjacencies[0].clone();
        i.circuits[0].adjacencies = (2..40)
            .map(|n| AdjInfo {
                system_id: SystemId([0, 0, 0, 0, 0, n]),
                mt_ipv6: true,
                ..a.clone()
            })
            .collect();
        let sr = i.sr.as_mut().unwrap();
        sr.flex_algorithms = (128..=255)
            .map(|id| nos_proto::FlexAlgorithm {
                id,
                advertise_definition: id != 200,
                exclude_admin_groups: vec![1],
                include_any_admin_groups: vec![2],
                include_all_admin_groups: vec![3],
                ..Default::default()
            })
            .collect();
        sr.prefix_sids[0].flex_sids = (128..=255)
            .map(|algorithm| nos_proto::OspfFlexSid {
                algorithm,
                index: 100 + u32::from(algorithm),
                no_php: algorithm == 128,
                explicit_null: false,
            })
            .collect();
        i.algorithms = [vec![], vec![128, 129]];
        i.lsp_size = DEFAULT_LSP_SIZE;
        let lsps = build(&i, IsisLevel::L2);
        let mut tlvs = Vec::new();
        for (id, (_, t)) in &lsps {
            let e = encoded(t);
            assert!(e.len() <= DEFAULT_LSP_SIZE, "{id}: {}", e.len());
            let crate::packet::Pdu::Lsp(back) = crate::packet::decode(&e).unwrap() else {
                panic!("no lsp")
            };
            tlvs.extend(back.tlvs);
        }
        let caps: Vec<&RouterCap> = tlvs
            .iter()
            .filter_map(|t| match t {
                Tlv::RouterCapability(c) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(caps[0].sr_algorithms(), Some(vec![0, 128, 129]));
        let fads: Vec<u8> = caps
            .iter()
            .flat_map(|c| c.fads())
            .map(|f| f.algorithm)
            .collect();
        assert_eq!(fads.len(), 127);
        assert!(!fads.contains(&200));
        let mut links = 0;
        for t in &tlvs {
            if let Tlv::ExtendedIsReach(n) | Tlv::MtIsReach(_, n) = t {
                for x in n.iter().filter(|x| x.neighbor.pseudonode != 0) {
                    links += 1;
                    assert_eq!(crate::packet::link_attrs(&x.sub_tlvs).admin_groups, [2]);
                    assert_eq!(crate::packet::adj_sids(&x.sub_tlvs).len(), 17);
                }
            }
        }
        assert_eq!(links, 2, "TLV 22 and TLV 222");
        // The Prefix-SIDs that fit, algorithm 0 first.
        let own = tlvs
            .iter()
            .find_map(|t| match t {
                Tlv::ExtendedIpReach(p) => p.iter().find(|p| p.prefix.prefix_len() == 32),
                _ => None,
            })
            .unwrap();
        let sids = crate::packet::prefix_sids(&own.sub_tlvs);
        assert_eq!(sids.len(), 28);
        assert_eq!((sids[0].algorithm, sids[1].algorithm), (0, 128));
        assert_eq!(sids[1].sid, SidLabel::Index(228));
        assert_ne!(sids[1].flags & sr::PREFIX_P, 0);
        // Level 1: no algorithm but 0.
        let l1 = build(&i, IsisLevel::L1);
        let cap = l1.values().flat_map(|(_, t)| t).find_map(|t| match t {
            Tlv::RouterCapability(c) => c.sr_algorithms(),
            _ => None,
        });
        assert_eq!(cap, Some(vec![0]));
    }

    #[test]
    fn a_metric_above_the_maximum_path_metric_is_not_advertised() {
        assert!(ip_item(
            "10.0.0.0/8".parse().unwrap(),
            MAX_PATH_METRIC + 1,
            false,
            false,
            &[]
        )
        .is_none());
        assert!(ip_item(
            "10.0.0.0/8".parse().unwrap(),
            MAX_PATH_METRIC,
            false,
            false,
            &[]
        )
        .is_some());
    }

    #[test]
    fn mt_puts_tlv_229_in_fragment_0_and_ipv6_in_mt_2() {
        let mut c = circuit(IsisNetworkType::PointToPoint, false);
        c.adjacencies[1].mt_ipv6 = false; // L2: the neighbor is in MT 0 only
        let mut i = info(c);
        i.mt_ipv6 = true;
        i.overload = true;
        i.attached = true;
        let frag0 = |m: &BTreeMap<LspId, Content>| m.values().next().unwrap().1.clone();
        let l1 = frag0(&build(&i, IsisLevel::L1));
        let mts = l1.iter().find_map(|t| match t {
            Tlv::MultiTopology(m) => Some(m.clone()),
            _ => None,
        });
        assert_eq!(
            mts,
            Some(vec![
                MtEntry {
                    mt_id: 0,
                    overload: false,
                    attached: false
                },
                MtEntry {
                    mt_id: MT_IPV6,
                    overload: true,
                    attached: true
                },
            ])
        );
        assert!(l1
            .iter()
            .any(|t| matches!(t, Tlv::MtIsReach(MT_IPV6, r) if r.len() == 1)));
        assert!(l1
            .iter()
            .any(|t| matches!(t, Tlv::ExtendedIsReach(r) if r.len() == 1)));
        assert!(l1.iter().any(
            |t| matches!(t, Tlv::MtIpv6Reach(MT_IPV6, r) if r[0].prefix.to_string() == "2001:db8::/64")
        ));
        assert!(!l1.iter().any(|t| matches!(t, Tlv::Ipv6Reach(_))));
        assert!(l1.iter().any(|t| matches!(t, Tlv::ExtendedIpReach(_))));
        // Level 2: the MT-0-only neighbor is in TLV 22, not in 222; no A bit.
        let l2 = frag0(&build(&i, IsisLevel::L2));
        assert!(!l2.iter().any(|t| matches!(t, Tlv::MtIsReach(..))));
        assert!(l2.iter().any(|t| matches!(t, Tlv::ExtendedIsReach(_))));
        assert!(l2
            .iter()
            .any(|t| matches!(t, Tlv::MultiTopology(m) if !m[1].attached)));
        // A LAN lists its DIS in 222 when an adjacency is in MT 2.
        let mut lan = info(circuit(IsisNetworkType::Broadcast, true));
        lan.mt_ipv6 = true;
        let lsps = build(&lan, IsisLevel::L1);
        let own = &lsps[&LspId {
            system_id: me(),
            pseudonode: 0,
            fragment: 0,
        }];
        assert!(own
            .1
            .iter()
            .any(|t| matches!(t, Tlv::MtIsReach(MT_IPV6, r) if r[0].neighbor.pseudonode == 7)));
        // The pseudonode LSP has no MT TLV.
        let pn = &lsps[&LspId {
            system_id: me(),
            pseudonode: 7,
            fragment: 0,
        }];
        assert!(pn.1.iter().all(|t| matches!(t, Tlv::ExtendedIsReach(_))));
        // MT off: no TLV 229, IPv6 in 236.
        let off = frag0(&build(
            &info(circuit(IsisNetworkType::PointToPoint, false)),
            IsisLevel::L1,
        ));
        assert!(!off.iter().any(|t| matches!(
            t,
            Tlv::MultiTopology(_) | Tlv::MtIsReach(..) | Tlv::MtIpv6Reach(..)
        )));
    }
}
