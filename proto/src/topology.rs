//! The IGP topology feed (`SubscribeTopology`): what `nos-isisd`, `nos-ospfd`
//! and `nos-ospfv3d` send to `nos-bgpd`, which exports it as BGP-LS (RFC 9552,
//! #2061). The types are neutral to the protocol: an IGP parses its own LSPs or
//! LSAs, only `nos-bgpd` knows the BGP-LS TLVs.
//!
//! An object holds no sequence number and no age, so a periodic refresh of the
//! link-state database is not a change.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// The protocol an object comes from: the BGP-LS Protocol-ID (RFC 9552
/// section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LsProtocol {
    /// IS-IS level 1.
    IsisL1,
    /// IS-IS level 2.
    IsisL2,
    /// `OSPFv2`.
    Ospfv2,
    /// `OSPFv3`.
    Ospfv3,
}

/// A router or a LAN pseudonode.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LsNode {
    /// The OSPF area; `None` for IS-IS and for an AS-external prefix.
    pub area: Option<Ipv4Addr>,
    /// The IGP Router-ID (RFC 9552 section 5.2.1.4): IS-IS 6 bytes, or 7 for a
    /// pseudonode; OSPF 4 bytes, or 8 for a pseudonode.
    pub router: Vec<u8>,
}

/// What tells a link from the others between the same two nodes. Either
/// addresses or identifiers, never both (RFC 9552 section 5.2.2).
#[derive(
    Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct LsLinkId {
    /// Link local and remote identifiers.
    pub ids: Option<(u32, u32)>,
    /// IPv4 interface address.
    pub local_v4: Option<Ipv4Addr>,
    /// IPv4 neighbor address.
    pub remote_v4: Option<Ipv4Addr>,
    /// IPv6 interface address, never link-local.
    pub local_v6: Option<Ipv6Addr>,
    /// IPv6 neighbor address, never link-local.
    pub remote_v6: Option<Ipv6Addr>,
    /// The topology, when it is not the default one.
    pub mt_id: Option<u16>,
}

/// The OSPF route type of a prefix; the values are those of RFC 9552 section
/// 5.2.3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LsRouteType {
    /// 1: intra-area.
    IntraArea,
    /// 2: inter-area.
    InterArea,
    /// 3: external type 1.
    External1,
    /// 4: external type 2.
    External2,
    /// 5: NSSA type 1.
    Nssa1,
    /// 6: NSSA type 2.
    Nssa2,
}

/// The identity of one object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LsKey {
    /// A node.
    Node {
        /// Where it comes from.
        protocol: LsProtocol,
        /// The node.
        node: LsNode,
    },
    /// One direction of a link.
    Link {
        /// Where it comes from.
        protocol: LsProtocol,
        /// The near end, which advertises it.
        local: LsNode,
        /// The far end.
        remote: LsNode,
        /// The link descriptors.
        id: LsLinkId,
    },
    /// A prefix.
    Prefix {
        /// Where it comes from.
        protocol: LsProtocol,
        /// The node that advertises it.
        node: LsNode,
        /// The topology, when it is not the default one.
        mt_id: Option<u16>,
        /// The OSPF route type.
        route_type: Option<LsRouteType>,
        /// The prefix, host bits cleared.
        prefix: IpNet,
    },
}

/// A segment identifier: an index into the SRGB, or a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LsSid {
    /// 32-bit index.
    Index(u32),
    /// 20-bit label.
    Label(u32),
}

/// The flags of a node (RFC 9552 section 5.3.1.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools, reason = "independent protocol bits")]
pub struct LsNodeFlags {
    /// IS-IS overload.
    pub overload: bool,
    /// IS-IS attached.
    pub attached: bool,
    /// OSPF AS boundary router.
    pub external: bool,
    /// OSPF area border router.
    pub abr: bool,
    /// `OSPFv3` R bit.
    pub router: bool,
    /// `OSPFv3` V6 bit.
    pub v6: bool,
}

/// The IGP flags of a prefix (RFC 9552 section 5.3.3.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools, reason = "independent protocol bits")]
pub struct LsPrefixFlags {
    /// IS-IS up/down.
    pub down: bool,
    /// OSPF no-unicast.
    pub no_unicast: bool,
    /// OSPF local address.
    pub local: bool,
    /// OSPF propagate NSSA.
    pub propagate: bool,
}

/// One attribute of an object. Flags with a protocol-specific layout are the
/// raw protocol bits. Variants are appended, never inserted (`postcard`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LsAttr {
    /// Node: flags.
    NodeFlags(LsNodeFlags),
    /// Node: the name.
    NodeName(String),
    /// Node: one IS-IS area address.
    IsisArea(Vec<u8>),
    /// Node: a router-id.
    LocalRouterId(IpAddr),
    /// Node: the topologies it is in.
    Topologies(Vec<u16>),
    /// Node: SR capabilities, the raw flags and `(range, first SID)` blocks.
    SrCapabilities {
        /// Raw protocol flags (0 for OSPF).
        flags: u8,
        /// The SRGB ranges.
        ranges: Vec<(u32, LsSid)>,
    },
    /// Node: SR algorithms.
    SrAlgorithms(Vec<u8>),
    /// Node: a flexible algorithm definition (RFC 9351 section 3).
    FlexAlgoDefinition {
        /// The algorithm, 128 to 255.
        algorithm: u8,
        /// The metric type.
        metric_type: u8,
        /// The calculation type.
        calc_type: u8,
        /// The priority.
        priority: u8,
        /// Exclude admin group words.
        exclude: Vec<u32>,
        /// Include-any admin group words.
        include_any: Vec<u32>,
        /// Include-all admin group words.
        include_all: Vec<u32>,
        /// The definition flags, raw.
        flags: Vec<u8>,
    },
    /// Link: administrative group.
    AdminGroup(u32),
    /// Link: extended administrative group words.
    ExtAdminGroup(Vec<u32>),
    /// Link: maximum bandwidth, bytes per second as IEEE 754 bits.
    MaxBandwidth(u32),
    /// Link: maximum reservable bandwidth, IEEE 754 bits.
    MaxReservableBandwidth(u32),
    /// Link: unreserved bandwidth per priority, IEEE 754 bits.
    UnreservedBandwidth([u32; 8]),
    /// Link: TE default metric.
    TeMetric(u32),
    /// Link: IGP metric in its protocol width, 1, 2 or 3 bytes.
    IgpMetric {
        /// The metric.
        metric: u32,
        /// The width in bytes.
        width: u8,
    },
    /// Link: minimum and maximum delay, microseconds.
    MinMaxDelay(u32, u32),
    /// Link: application-specific attributes (RFC 9294).
    AppSpecific {
        /// The standard application bit mask: 0, 4 or 8 bytes.
        sabm: Vec<u8>,
        /// The user-defined application bit mask: 0, 4 or 8 bytes.
        udabm: Vec<u8>,
        /// The attributes.
        attrs: Vec<LsAttr>,
    },
    /// Link: an Adj-SID.
    AdjSid {
        /// Raw protocol flags.
        flags: u8,
        /// The weight.
        weight: u8,
        /// The SID.
        sid: LsSid,
    },
    /// Link to a pseudonode: a LAN Adj-SID.
    LanAdjSid {
        /// Raw protocol flags.
        flags: u8,
        /// The weight.
        weight: u8,
        /// The neighbor: 6 bytes (IS-IS) or 4 (OSPF).
        neighbor: Vec<u8>,
        /// The SID.
        sid: LsSid,
    },
    /// Prefix: IGP flags.
    PrefixFlags(LsPrefixFlags),
    /// Prefix: route tags.
    RouteTag(Vec<u32>),
    /// Prefix: metric.
    PrefixMetric(u32),
    /// Prefix: OSPF forwarding address.
    ForwardingAddress(IpAddr),
    /// Prefix: a Prefix-SID.
    PrefixSid {
        /// Raw protocol flags.
        flags: u8,
        /// The algorithm.
        algorithm: u8,
        /// The SID.
        sid: LsSid,
    },
    /// Prefix: attribute flags, raw (RFC 9085 section 2.3.2).
    PrefixAttrFlags(Vec<u8>),
    /// Prefix: its metric in a flexible algorithm (RFC 9351 section 4).
    FlexAlgoPrefixMetric {
        /// The algorithm.
        algorithm: u8,
        /// Raw protocol flags (0 for IS-IS).
        flags: u8,
        /// The metric.
        metric: u32,
    },
}

/// The attributes of one object.
pub type LsAttrs = Vec<LsAttr>;

/// The objects of one IGP instance.
pub type TopologyMap = BTreeMap<LsKey, LsAttrs>;

/// One message of the feed. The first on a connection is a `Full`, which is
/// authoritative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopologyUpdate {
    /// Every object, or the last part of them after `FullPart`s.
    Full(Vec<(LsKey, LsAttrs)>),
    /// A part of a `Full` too large for one frame.
    FullPart(Vec<(LsKey, LsAttrs)>),
    /// New and changed objects.
    Set(Vec<(LsKey, LsAttrs)>),
    /// Objects that are gone.
    Remove(Vec<LsKey>),
}

/// Most objects in one frame: far below the 16 MiB frame limit, an object is a
/// few hundred bytes at most.
pub const TOPOLOGY_CHUNK: usize = 4096;

/// The frames of a whole map.
#[must_use]
pub fn full_frames(map: &TopologyMap) -> Vec<TopologyUpdate> {
    let items = map.iter().map(|(k, a)| (k.clone(), a.clone())).collect();
    let (parts, last) = crate::chunk::split_full(items, TOPOLOGY_CHUNK, |_| 1);
    let parts = parts.into_iter().map(TopologyUpdate::FullPart);
    parts.chain([TopologyUpdate::Full(last)]).collect()
}

/// The frames that turn `old` into `new`; none when they are equal. The
/// removals come first: an object whose descriptor changed is withdrawn under
/// its old key before the new one appears.
#[must_use]
pub fn diff_frames(old: &TopologyMap, new: &TopologyMap) -> Vec<TopologyUpdate> {
    let gone: Vec<LsKey> = old
        .keys()
        .filter(|k| !new.contains_key(*k))
        .cloned()
        .collect();
    let set: Vec<(LsKey, LsAttrs)> = new
        .iter()
        .filter(|(k, a)| old.get(*k) != Some(*a))
        .map(|(k, a)| (k.clone(), a.clone()))
        .collect();
    let gone = gone.chunks(TOPOLOGY_CHUNK);
    let set = set.chunks(TOPOLOGY_CHUNK);
    gone.map(|c| TopologyUpdate::Remove(c.to_vec()))
        .chain(set.map(|c| TopologyUpdate::Set(c.to_vec())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(n: u8) -> LsKey {
        LsKey::Node {
            protocol: LsProtocol::IsisL2,
            node: LsNode {
                area: None,
                router: vec![0, 0, 0, 0, 0, n],
            },
        }
    }

    #[test]
    fn diff_frames_say_what_changed_and_nothing_else() {
        let old: TopologyMap = [
            (node(1), vec![]),
            (node(2), vec![LsAttr::TeMetric(1)]),
            (node(3), vec![]),
        ]
        .into();
        let new: TopologyMap = [
            (node(1), vec![]),
            (node(2), vec![LsAttr::TeMetric(2)]),
            (node(4), vec![]),
        ]
        .into();
        assert_eq!(diff_frames(&old, &old), vec![]);
        assert_eq!(
            diff_frames(&old, &new),
            vec![
                TopologyUpdate::Remove(vec![node(3)]),
                TopologyUpdate::Set(vec![
                    (node(2), vec![LsAttr::TeMetric(2)]),
                    (node(4), vec![])
                ]),
            ]
        );
    }

    #[test]
    fn a_large_map_is_sent_in_parts() {
        let map: TopologyMap = (0..=TOPOLOGY_CHUNK)
            .map(|i| {
                let router = u32::try_from(i).unwrap().to_be_bytes().to_vec();
                let node = LsNode { area: None, router };
                let protocol = LsProtocol::Ospfv2;
                (LsKey::Node { protocol, node }, vec![])
            })
            .collect();
        let frames = full_frames(&map);
        assert!(matches!(
            &frames[..],
            [TopologyUpdate::FullPart(a), TopologyUpdate::Full(b)]
                if a.len() == TOPOLOGY_CHUNK && b.len() == 1
        ));
        assert_eq!(
            full_frames(&TopologyMap::new()),
            [TopologyUpdate::Full(vec![])]
        );
        assert_eq!(diff_frames(&TopologyMap::new(), &map).len(), 2);
    }
}
