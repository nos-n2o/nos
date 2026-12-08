//! Builds the LSPs this system originates (ISO 10589 section 7.3.7 to 7.3.11)
//! from a snapshot of its configuration and circuits. Pure: no clock, no I/O.
//!
//! One LSP per fragment: fragment 0 carries the identity TLVs (areas,
//! protocols, hostname, interface addresses) and the rest overflows into
//! fragments 1 to 255. A DIS also originates one pseudonode LSP per LAN and
//! level (neighbors at metric 0), unchanged by RFC 5120 multi-topology.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use nos_proto::schema::{IsisNetworkType, IsisType};
use nos_proto::IsisLevel;

use crate::packet::{
    IpReach4, IpReach6, IsReach, LanId, Lsp, LspId, MtEntry, SystemId, Tlv, MT_IPV6, NLPID_IPV4,
    NLPID_IPV6,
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
    /// RFC 5120: the circuit is in MT 2 and so is the neighbor (TLV 229).
    pub mt_ipv6: bool,
}

/// One circuit as origination and SPF see it.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// The desired content of one LSP: flags and TLVs.
pub type Content = (u8, Vec<Tlv>);

enum Item {
    Is(IsReach),
    Ip4(IpReach4),
    Ip6(IpReach6),
    MtIs(IsReach),
    MtIp6(IpReach6),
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
        Item::MtIp6(x) => match tlvs.iter_mut().find_map(|t| match t {
            Tlv::MtIpv6Reach(MT_IPV6, v) => Some(v),
            _ => None,
        }) {
            Some(v) => v.push(x),
            None => tlvs.push(Tlv::MtIpv6Reach(MT_IPV6, vec![x])),
        },
    }
}

fn ip_item(prefix: IpNet, metric: u32, up_down: bool, external: bool) -> Option<Item> {
    if metric > MAX_PATH_METRIC {
        return None;
    }
    Some(match prefix {
        IpNet::V4(p) => Item::Ip4(IpReach4 {
            metric,
            up_down,
            prefix: p.trunc(),
            sub_tlvs: Vec::new(),
        }),
        IpNet::V6(p) => Item::Ip6(IpReach6 {
            metric,
            up_down,
            external,
            prefix: p.trunc(),
            sub_tlvs: Vec::new(),
        }),
    })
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
    // Neighbors.
    for c in info.circuits.iter().filter(|c| c.levels[l]) {
        match c.network {
            IsisNetworkType::PointToPoint => {
                for a in c.adjacencies.iter().filter(|a| a.level == level) {
                    let reach = IsReach {
                        neighbor: LanId {
                            system_id: a.system_id,
                            pseudonode: 0,
                        },
                        metric: c.metric[l].min(MAX_LINK_METRIC),
                        sub_tlvs: Vec::new(),
                    };
                    if info.mt_ipv6 && a.mt_ipv6 {
                        items.push(Item::MtIs(reach.clone()));
                    }
                    items.push(Item::Is(reach));
                }
            }
            IsisNetworkType::Broadcast => {
                if let Some(dis) = c.dis[l]
                    && c.adjacencies.iter().any(|a| a.level == level)
                {
                    let reach = IsReach {
                        neighbor: dis,
                        metric: c.metric[l].min(MAX_LINK_METRIC),
                        sub_tlvs: Vec::new(),
                    };
                    // RFC 5120 section 2.2: only with an adjacency in MT 2.
                    if info.mt_ipv6 && c.adjacencies.iter().any(|a| a.level == level && a.mt_ipv6) {
                        items.push(Item::MtIs(reach.clone()));
                    }
                    items.push(Item::Is(reach));
                }
            }
        }
    }
    // Prefixes: connected, redistributed, leaked. One entry per prefix, the
    // lowest metric.
    let mut prefixes: BTreeMap<IpNet, (u32, bool, bool)> = BTreeMap::new();
    let mut add = |p: IpNet, m: u32, up: bool, ext: bool| {
        let e = prefixes.entry(p.trunc()).or_insert((m, up, ext));
        if m < e.0 {
            *e = (m, up, ext);
        }
    };
    for c in info.circuits.iter().filter(|c| c.levels[l]) {
        for p in &c.prefixes {
            add(*p, c.metric[l], false, false);
        }
    }
    if info.top_level() == Some(level) {
        for r in &info.redistributed {
            add(r.prefix, r.metric, false, true);
        }
    }
    for lk in &info.leaked[l] {
        add(lk.prefix, lk.metric, lk.up_down, false);
    }
    for (p, (m, up, ext)) in prefixes {
        match ip_item(p, m, up, ext) {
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
                    mt_ipv6: true,
                },
                AdjInfo {
                    level: IsisLevel::L2,
                    system_id: SystemId([0, 0, 0, 0, 0, 2]),
                    nh4: None,
                    nh6: None,
                    mt_ipv6: true,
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

    #[test]
    fn a_metric_above_the_maximum_path_metric_is_not_advertised() {
        assert!(ip_item(
            "10.0.0.0/8".parse().unwrap(),
            MAX_PATH_METRIC + 1,
            false,
            false
        )
        .is_none());
        assert!(ip_item("10.0.0.0/8".parse().unwrap(), MAX_PATH_METRIC, false, false).is_some());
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
