//! BGP-LS (AFI 16388 / SAFI 71, RFC 9552, #2061), the pure codec: the IGP
//! topology feed (`nos_proto::topology`) to NLRI and BGP-LS attribute, the
//! syntax check of what a peer sends, and the text of `show bgp link-state`.
//! Segment routing per RFC 9085, flexible algorithms per RFC 9351, application
//! specific attributes per RFC 9294.
//!
//! The RIB holds an NLRI and its attribute as bytes (`rib/opaque.rs`): a TLV or
//! an NLRI type this file does not know is reflected as it came.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use ipnet::IpNet;
use nos_proto::topology::{
    LsAttr, LsKey, LsLinkId, LsNode, LsNodeFlags, LsPrefixFlags, LsProtocol, LsRouteType, LsSid,
};
use nos_proto::{LinkStateKind, LinkStateNode, LinkStateRouteSummary};
use tracing::warn;

use crate::message::{RawAttribute, WireError};

pub(crate) const AFI_LINK_STATE: u16 = 16388;
pub(crate) const SAFI_LINK_STATE: u8 = 71;
/// The BGP-LS attribute, optional non-transitive.
pub(crate) const ATTR_LINK_STATE: u8 = 29;

const NLRI_NODE: u16 = 1;
const NLRI_LINK: u16 = 2;
const NLRI_PREFIX_V4: u16 = 3;
const NLRI_PREFIX_V6: u16 = 4;
/// Protocol-ID and Identifier, before the descriptors.
const NLRI_FIXED: usize = 9;

/// The TLV code points used here (IANA "BGP-LS NLRI and Attribute TLVs").
mod code {
    pub const LOCAL_NODE: u16 = 256;
    pub const REMOTE_NODE: u16 = 257;
    pub const LINK_IDS: u16 = 258;
    pub const LOCAL_V4: u16 = 259;
    pub const REMOTE_V4: u16 = 260;
    pub const LOCAL_V6: u16 = 261;
    pub const REMOTE_V6: u16 = 262;
    pub const MT_ID: u16 = 263;
    pub const ROUTE_TYPE: u16 = 264;
    pub const REACHABILITY: u16 = 265;
    pub const ASN: u16 = 512;
    #[cfg(test)]
    pub const LS_ID: u16 = 513;
    pub const AREA: u16 = 514;
    pub const ROUTER_ID: u16 = 515;
    pub const NODE_FLAGS: u16 = 1024;
    pub const NODE_NAME: u16 = 1026;
    pub const ISIS_AREA: u16 = 1027;
    pub const LOCAL_ROUTER_V4: u16 = 1028;
    pub const LOCAL_ROUTER_V6: u16 = 1029;
    pub const REMOTE_ROUTER_V4: u16 = 1030;
    pub const REMOTE_ROUTER_V6: u16 = 1031;
    pub const SR_CAPABILITIES: u16 = 1034;
    pub const SR_ALGORITHMS: u16 = 1035;
    pub const FAD: u16 = 1039;
    pub const FAD_EXCLUDE: u16 = 1040;
    pub const FAD_INCLUDE_ANY: u16 = 1041;
    pub const FAD_INCLUDE_ALL: u16 = 1042;
    pub const FAD_FLAGS: u16 = 1043;
    pub const FAPM: u16 = 1044;
    pub const ADMIN_GROUP: u16 = 1088;
    pub const MAX_BANDWIDTH: u16 = 1089;
    pub const MAX_RESERVABLE: u16 = 1090;
    pub const UNRESERVED: u16 = 1091;
    pub const TE_METRIC: u16 = 1092;
    pub const IGP_METRIC: u16 = 1095;
    pub const ADJ_SID: u16 = 1099;
    pub const LAN_ADJ_SID: u16 = 1100;
    pub const MIN_MAX_DELAY: u16 = 1115;
    pub const ASLA: u16 = 1122;
    pub const PREFIX_FLAGS: u16 = 1152;
    pub const ROUTE_TAG: u16 = 1153;
    pub const PREFIX_METRIC: u16 = 1155;
    pub const FORWARDING: u16 = 1156;
    pub const PREFIX_SID: u16 = 1158;
    pub const SID_LABEL: u16 = 1161;
    pub const PREFIX_ATTR_FLAGS: u16 = 1170;
    pub const EXT_ADMIN_GROUP: u16 = 1173;
}

/// `(flag bit, name)` of the Node Flag Bits TLV.
const NODE_FLAGS: [(u8, &str); 6] = [
    (0x80, "overload"),
    (0x40, "attached"),
    (0x20, "external"),
    (0x10, "abr"),
    (0x08, "router"),
    (0x04, "v6"),
];
/// `(flag bit, name)` of the IGP Flags TLV of a prefix.
const PREFIX_FLAGS: [(u8, &str); 4] = [
    (0x80, "down"),
    (0x40, "no-unicast"),
    (0x20, "local"),
    (0x10, "propagate"),
];

type Tlv = (u16, Vec<u8>);

/// TLVs in the order of RFC 9552 section 5.1: by type, length, value.
fn write_tlvs(mut tlvs: Vec<Tlv>) -> Vec<u8> {
    tlvs.sort_by(|a, b| (a.0, a.1.len(), &a.1).cmp(&(b.0, b.1.len(), &b.1)));
    let mut out = Vec::new();
    for (t, v) in tlvs {
        // Every value here is built from bounded fields.
        let Ok(len) = u16::try_from(v.len()) else {
            continue;
        };
        out.extend(t.to_be_bytes());
        out.extend(len.to_be_bytes());
        out.extend(v);
    }
    out
}

/// The TLVs of `data`; `None` when a length runs over the end.
fn read_tlvs(mut data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (head, rest) = data.split_at_checked(4)?;
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let (value, rest) = rest.split_at_checked(len)?;
        out.push((u16::from_be_bytes([head[0], head[1]]), value));
        data = rest;
    }
    Some(out)
}

/// What tells the objects of one IGP domain from the others; the same on
/// every router that exports the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    /// The AS number of the node descriptors.
    pub asn: u32,
    /// The BGP-LS identifier.
    pub instance_id: u64,
}

fn protocol_id(p: LsProtocol) -> u8 {
    match p {
        LsProtocol::IsisL1 => 1,
        LsProtocol::IsisL2 => 2,
        LsProtocol::Ospfv2 => 3,
        LsProtocol::Ospfv3 => 6,
    }
}

fn node_descriptor(n: &LsNode, d: &Domain) -> Vec<u8> {
    let mut tlvs = vec![
        (code::ASN, d.asn.to_be_bytes().to_vec()),
        (code::ROUTER_ID, n.router.clone()),
    ];
    if let Some(a) = n.area {
        tlvs.push((code::AREA, a.octets().to_vec()));
    }
    write_tlvs(tlvs)
}

fn link_descriptors(id: &LsLinkId, tlvs: &mut Vec<Tlv>) {
    if let Some((local, remote)) = id.ids {
        let v = [local.to_be_bytes(), remote.to_be_bytes()].concat();
        tlvs.push((code::LINK_IDS, v));
    }
    let v4 = [
        (code::LOCAL_V4, id.local_v4),
        (code::REMOTE_V4, id.remote_v4),
    ];
    let v6 = [
        (code::LOCAL_V6, id.local_v6),
        (code::REMOTE_V6, id.remote_v6),
    ];
    let v4 = v4.map(|(t, a)| a.map(|a| (t, a.octets().to_vec())));
    let v6 = v6.map(|(t, a)| a.map(|a| (t, a.octets().to_vec())));
    tlvs.extend(v4.into_iter().chain(v6).flatten());
    tlvs.extend(mt_id(id.mt_id));
}

fn mt_id(id: Option<u16>) -> Option<Tlv> {
    Some((code::MT_ID, (id? & 0x0FFF).to_be_bytes().to_vec()))
}

/// The whole NLRI (type, length, value) of an object.
#[must_use]
pub fn encode_nlri(key: &LsKey, d: &Domain) -> Bytes {
    let (nlri_type, protocol, tlvs) = match key {
        LsKey::Node { protocol, node } => {
            let tlvs = vec![(code::LOCAL_NODE, node_descriptor(node, d))];
            (NLRI_NODE, protocol, tlvs)
        }
        LsKey::Link {
            protocol,
            local,
            remote,
            id,
        } => {
            let mut tlvs = vec![
                (code::LOCAL_NODE, node_descriptor(local, d)),
                (code::REMOTE_NODE, node_descriptor(remote, d)),
            ];
            link_descriptors(id, &mut tlvs);
            (NLRI_LINK, protocol, tlvs)
        }
        LsKey::Prefix {
            protocol,
            node,
            mt_id: mt,
            route_type,
            prefix,
        } => {
            let mut tlvs = vec![(code::LOCAL_NODE, node_descriptor(node, d))];
            tlvs.extend(mt_id(*mt));
            tlvs.extend(route_type.map(|t| (code::ROUTE_TYPE, vec![route_type_id(t)])));
            let len = prefix.prefix_len();
            let addr = match prefix.addr() {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            };
            let bytes = usize::from(len.div_ceil(8));
            let v = [&[len], &addr[..bytes]].concat();
            tlvs.push((code::REACHABILITY, v));
            let t = if prefix.addr().is_ipv4() {
                NLRI_PREFIX_V4
            } else {
                NLRI_PREFIX_V6
            };
            (t, protocol, tlvs)
        }
    };
    let mut value = vec![protocol_id(*protocol)];
    value.extend(d.instance_id.to_be_bytes());
    value.extend(write_tlvs(tlvs));
    write_tlvs(vec![(nlri_type, value)]).into()
}

fn route_type_id(t: LsRouteType) -> u8 {
    match t {
        LsRouteType::IntraArea => 1,
        LsRouteType::InterArea => 2,
        LsRouteType::External1 => 3,
        LsRouteType::External2 => 4,
        LsRouteType::Nssa1 => 5,
        LsRouteType::Nssa2 => 6,
    }
}

/// The value of the BGP-LS attribute.
#[must_use]
pub fn encode_attribute(attrs: &[LsAttr]) -> Bytes {
    write_tlvs(attrs.iter().map(encode_attr).collect()).into()
}

/// The BGP-LS attribute as the RIB and the wire carry it.
pub(crate) fn raw_attribute(value: Bytes) -> RawAttribute {
    RawAttribute {
        flags: 0x80,
        attr_type: ATTR_LINK_STATE,
        value,
    }
}

fn sid(s: LsSid) -> Vec<u8> {
    match s {
        LsSid::Index(i) => i.to_be_bytes().to_vec(),
        LsSid::Label(l) => l.to_be_bytes()[1..].to_vec(),
    }
}

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_be_bytes()).collect()
}

fn bits(all: &[(bool, u8)]) -> Vec<u8> {
    let set = all.iter().filter(|(on, _)| *on);
    vec![set.fold(0, |v, (_, bit)| v | bit)]
}

fn addr(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

#[allow(clippy::too_many_lines, reason = "one arm per attribute")]
fn encode_attr(a: &LsAttr) -> Tlv {
    match a {
        LsAttr::NodeFlags(LsNodeFlags {
            overload,
            attached,
            external,
            abr,
            router,
            v6,
        }) => {
            let on = [*overload, *attached, *external, *abr, *router, *v6];
            let all = std::array::from_fn::<_, 6, _>(|i| (on[i], NODE_FLAGS[i].0));
            (code::NODE_FLAGS, bits(&all))
        }
        LsAttr::NodeName(n) => (code::NODE_NAME, n.bytes().take(255).collect()),
        LsAttr::IsisArea(v) => (code::ISIS_AREA, v.clone()),
        LsAttr::LocalRouterId(a) if a.is_ipv4() => (code::LOCAL_ROUTER_V4, addr(*a)),
        LsAttr::LocalRouterId(a) => (code::LOCAL_ROUTER_V6, addr(*a)),
        LsAttr::Topologies(ids) => {
            let v = ids.iter().flat_map(|i| (i & 0x0FFF).to_be_bytes());
            (code::MT_ID, v.collect())
        }
        LsAttr::SrCapabilities { flags, ranges } => {
            let mut v = vec![*flags, 0];
            for (size, first) in ranges {
                v.extend(&size.to_be_bytes()[1..]);
                v.extend(write_tlvs(vec![(code::SID_LABEL, sid(*first))]));
            }
            (code::SR_CAPABILITIES, v)
        }
        LsAttr::SrAlgorithms(v) => (code::SR_ALGORITHMS, v.clone()),
        LsAttr::FlexAlgoDefinition {
            algorithm,
            metric_type,
            calc_type,
            priority,
            exclude,
            include_any,
            include_all,
            flags,
        } => {
            let mut v = vec![*algorithm, *metric_type, *calc_type, *priority];
            let subs = [
                (code::FAD_EXCLUDE, words(exclude)),
                (code::FAD_INCLUDE_ANY, words(include_any)),
                (code::FAD_INCLUDE_ALL, words(include_all)),
                (code::FAD_FLAGS, flags.clone()),
            ];
            let subs = subs.into_iter().filter(|(_, v)| !v.is_empty());
            v.extend(write_tlvs(subs.collect()));
            (code::FAD, v)
        }
        LsAttr::AdminGroup(g) => (code::ADMIN_GROUP, g.to_be_bytes().to_vec()),
        LsAttr::ExtAdminGroup(w) => (code::EXT_ADMIN_GROUP, words(w)),
        LsAttr::MaxBandwidth(b) => (code::MAX_BANDWIDTH, b.to_be_bytes().to_vec()),
        LsAttr::MaxReservableBandwidth(b) => (code::MAX_RESERVABLE, b.to_be_bytes().to_vec()),
        LsAttr::UnreservedBandwidth(b) => (code::UNRESERVED, words(b)),
        LsAttr::TeMetric(m) => (code::TE_METRIC, m.to_be_bytes().to_vec()),
        LsAttr::IgpMetric { metric, width } => {
            let skip = 4 - usize::from((*width).clamp(1, 4));
            (code::IGP_METRIC, metric.to_be_bytes()[skip..].to_vec())
        }
        LsAttr::MinMaxDelay(min, max) => (code::MIN_MAX_DELAY, words(&[*min, *max])),
        LsAttr::AppSpecific { sabm, udabm, attrs } => {
            let len = |m: &[u8]| u8::try_from(m.len()).unwrap_or(0);
            let mut v = vec![len(sabm), len(udabm), 0, 0];
            v.extend(sabm);
            v.extend(udabm);
            v.extend(&encode_attribute(attrs)[..]);
            (code::ASLA, v)
        }
        LsAttr::AdjSid {
            flags,
            weight,
            sid: s,
        } => {
            let v = [vec![*flags, *weight, 0, 0], sid(*s)].concat();
            (code::ADJ_SID, v)
        }
        LsAttr::LanAdjSid {
            flags,
            weight,
            neighbor,
            sid: s,
        } => {
            let v = [vec![*flags, *weight, 0, 0], neighbor.clone(), sid(*s)].concat();
            (code::LAN_ADJ_SID, v)
        }
        LsAttr::PrefixFlags(LsPrefixFlags {
            down,
            no_unicast,
            local,
            propagate,
        }) => {
            let on = [*down, *no_unicast, *local, *propagate];
            let all = std::array::from_fn::<_, 4, _>(|i| (on[i], PREFIX_FLAGS[i].0));
            (code::PREFIX_FLAGS, bits(&all))
        }
        LsAttr::RouteTag(t) => (code::ROUTE_TAG, words(t)),
        LsAttr::PrefixMetric(m) => (code::PREFIX_METRIC, m.to_be_bytes().to_vec()),
        LsAttr::ForwardingAddress(a) => (code::FORWARDING, addr(*a)),
        LsAttr::PrefixSid {
            flags,
            algorithm,
            sid: s,
        } => {
            let v = [vec![*flags, *algorithm, 0, 0], sid(*s)].concat();
            (code::PREFIX_SID, v)
        }
        LsAttr::PrefixAttrFlags(v) => (code::PREFIX_ATTR_FLAGS, v.clone()),
        LsAttr::FlexAlgoPrefixMetric {
            algorithm,
            flags,
            metric,
        } => {
            let mut v = vec![*algorithm, *flags, 0, 0];
            v.extend(metric.to_be_bytes());
            (code::FAPM, v)
        }
    }
}

/// Cuts an MP attribute's NLRI field into whole NLRIs. A length that runs over
/// the end is an error (the family is disabled); an NLRI that is malformed
/// inside is left out (RFC 9552 section 8.2.2, "NLRI discard").
pub(crate) fn split_nlris(data: &[u8]) -> Result<Vec<Bytes>, WireError> {
    let mut out = Vec::new();
    let mut left = data;
    while !left.is_empty() {
        let len = left
            .get(2..4)
            .map(|l| 4 + usize::from(u16::from_be_bytes([l[0], l[1]])))
            .ok_or(WireError::MalformedMpAttribute)?;
        let (one, rest) = left
            .split_at_checked(len)
            .ok_or(WireError::MalformedMpAttribute)?;
        match check_nlri(one) {
            Ok(()) => out.push(Bytes::copy_from_slice(one)),
            Err(reason) => warn!(
                reason,
                nlri = %hex(&one[..one.len().min(64)]),
                evt = "malformed-link-state-nlri-discarded",
                "malformed link-state nlri discarded"
            ),
        }
        left = rest;
    }
    Ok(out)
}

/// The syntax of one NLRI (RFC 9552 section 8.2.2). A type we do not know has
/// only its length.
fn check_nlri(nlri: &[u8]) -> Result<(), &'static str> {
    let (head, value) = nlri.split_at(4);
    if !(NLRI_NODE..=NLRI_PREFIX_V6).contains(&u16::from_be_bytes([head[0], head[1]])) {
        return Ok(());
    }
    let tlvs = value.get(NLRI_FIXED..).ok_or("too short")?;
    let tlvs = read_tlvs(tlvs).ok_or("a tlv length is wrong")?;
    let ordered = |t: &[(u16, &[u8])]| t.is_sorted_by_key(|(t, v)| (*t, v.len(), *v));
    if !ordered(&tlvs) {
        return Err("tlvs not in order");
    }
    for (_, v) in tlvs
        .iter()
        .filter(|(t, _)| matches!(*t, code::LOCAL_NODE | code::REMOTE_NODE))
    {
        let subs = read_tlvs(v).ok_or("a sub-tlv length is wrong")?;
        if !ordered(&subs) {
            return Err("sub-tlvs not in order");
        }
        if subs.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err("a node sub-tlv twice");
        }
    }
    Ok(())
}

/// Whether every length in a BGP-LS attribute is right, the sub-TLVs of the
/// TLVs we know included; else the attribute is discarded, the NLRI kept.
pub(crate) fn attribute_well_formed(value: &[u8]) -> bool {
    // One level only: a peer chooses how deep it nests.
    let inside = |v: &[u8], skip: usize| v.get(skip..).is_some_and(|v| read_tlvs(v).is_some());
    read_tlvs(value).is_some_and(|tlvs| {
        tlvs.iter().all(|(t, v)| match *t {
            code::FAD => inside(v, 4),
            code::ASLA => match v {
                [s, u, ..] => inside(v, 4 + usize::from(*s) + usize::from(*u)),
                _ => false,
            },
            code::SR_CAPABILITIES => v.len() >= 2 && (v.len() == 2 || sr_ranges(&v[2..]).is_some()),
            _ => true,
        })
    })
}

/// `(size, first SID)` blocks of an SR Capabilities TLV.
fn sr_ranges(mut v: &[u8]) -> Option<Vec<(u32, &[u8])>> {
    let mut out = Vec::new();
    while !v.is_empty() {
        let (size, rest) = v.split_at_checked(3)?;
        let len = usize::from(u16::from_be_bytes([*rest.get(2)?, *rest.get(3)?]));
        let (tlv, rest) = rest.split_at_checked(4 + len)?;
        out.push((number(size), &tlv[4..]));
        v = rest;
    }
    Some(out)
}

/// Up to 4 bytes, big endian.
fn number(v: &[u8]) -> u32 {
    v.iter().fold(0, |n, b| (n << 8) | u32::from(*b))
}

fn hex(v: &[u8]) -> String {
    v.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The display form of one NLRI and its attribute. The fields of the path
/// (`peer`, `next_hop`, ...) are the caller's.
#[must_use]
pub fn describe(nlri: &[u8], attribute: Option<&[u8]>) -> LinkStateRouteSummary {
    let mut out = LinkStateRouteSummary {
        peer: None,
        kind: LinkStateKind::Unknown,
        protocol: String::new(),
        instance_id: 0,
        node: LinkStateNode::default(),
        remote_node: None,
        descriptors: Vec::new(),
        prefix: None,
        route_type: None,
        attributes: attribute
            .and_then(read_tlvs)
            .unwrap_or_default()
            .into_iter()
            .map(|(t, v)| attr_text(t, v))
            .collect(),
        next_hop: None,
        as_path: String::new(),
        local_pref: 0,
        best: false,
        stale: false,
        nlri: hex(nlri),
    };
    let nlri_type = kind_number(nlri);
    out.kind = kind_of(nlri);
    let Some((fixed, tlvs)) = nlri.get(4..).and_then(|v| v.split_at_checked(NLRI_FIXED)) else {
        return out;
    };
    let protocol = fixed[0];
    out.protocol = match protocol {
        1 => "isis-l1".into(),
        2 => "isis-l2".into(),
        3 => "ospf".into(),
        4 => "direct".into(),
        5 => "static".into(),
        6 => "ospfv3".into(),
        n => n.to_string(),
    };
    let id: [u8; 8] = fixed[1..].try_into().expect("8 bytes");
    out.instance_id = u64::from_be_bytes(id);
    for (t, v) in read_tlvs(tlvs).unwrap_or_default() {
        match t {
            code::LOCAL_NODE => out.node = node_text(protocol, v),
            code::REMOTE_NODE => out.remote_node = Some(node_text(protocol, v)),
            code::ROUTE_TYPE if v.len() == 1 => {
                out.route_type = Some(route_type_text(v[0]));
            }
            code::REACHABILITY => match prefix(nlri_type, v) {
                Some(p) => out.prefix = Some(p.to_string()),
                None => out.descriptors.push(raw(t, v)),
            },
            _ => out.descriptors.push(descriptor_text(t, v)),
        }
    }
    out
}

/// The kind of a whole NLRI, for a filtered `show`.
#[must_use]
pub fn kind_of(nlri: &[u8]) -> LinkStateKind {
    match kind_number(nlri) {
        NLRI_NODE => LinkStateKind::Node,
        NLRI_LINK => LinkStateKind::Link,
        NLRI_PREFIX_V4 | NLRI_PREFIX_V6 => LinkStateKind::Prefix,
        _ => LinkStateKind::Unknown,
    }
}

fn kind_number(nlri: &[u8]) -> u16 {
    nlri.get(..2)
        .map_or(0, |t| u16::from_be_bytes([t[0], t[1]]))
}

fn route_type_text(t: u8) -> String {
    match t {
        1 => "intra-area".into(),
        2 => "inter-area".into(),
        3 => "external-1".into(),
        4 => "external-2".into(),
        5 => "nssa-1".into(),
        6 => "nssa-2".into(),
        n => n.to_string(),
    }
}

fn prefix(nlri_type: u16, v: &[u8]) -> Option<IpNet> {
    let (&len, bytes) = v.split_first()?;
    let mut octets = [0; 16];
    octets.get_mut(..bytes.len())?.copy_from_slice(bytes);
    let addr = if nlri_type == NLRI_PREFIX_V4 {
        IpAddr::from(<[u8; 4]>::try_from(&octets[..4]).ok()?)
    } else {
        IpAddr::from(octets)
    };
    (bytes.len() == usize::from(len.div_ceil(8)))
        .then(|| IpNet::new(addr, len).ok())
        .flatten()
}

fn raw(t: u16, v: &[u8]) -> String {
    format!("tlv-{t} {}", hex(v)).trim_end().to_owned()
}

/// An address of the length `v` has.
fn address(v: &[u8]) -> Option<IpAddr> {
    if let Ok(a) = <[u8; 4]>::try_from(v) {
        return Some(Ipv4Addr::from(a).into());
    }
    let a = <[u8; 16]>::try_from(v).ok()?;
    Some(Ipv6Addr::from(a).into())
}

/// `0000.0000.0001`, `0000.0000.0001.02`.
fn system_id(v: &[u8]) -> String {
    let parts: Vec<String> = v.chunks(2).map(hex).collect();
    parts.join(".")
}

fn router_text(protocol: u8, v: &[u8]) -> String {
    match (protocol, v.len()) {
        (1 | 2, 6 | 7) => system_id(v),
        (3 | 6, 4) => address(v).map_or_else(String::new, |a| a.to_string()),
        (3 | 6, 8) => {
            // OSPFv2: the DR's address; OSPFv3: its interface identifier.
            let dr = router_text(protocol, &v[..4]);
            if protocol == 3 {
                format!("{dr}:{}", router_text(protocol, &v[4..]))
            } else {
                format!("{dr}:{}", number(&v[4..]))
            }
        }
        _ => hex(v),
    }
}

fn node_text(protocol: u8, v: &[u8]) -> LinkStateNode {
    let mut out = LinkStateNode::default();
    for (t, v) in read_tlvs(v).unwrap_or_default() {
        match (t, v.len()) {
            (code::ASN, 4) => out.asn = Some(number(v)),
            (code::AREA, 4) => out.area = address(v).map(|a| a.to_string()),
            (code::ROUTER_ID, _) => out.router_id = router_text(protocol, v),
            // BGP-LS ID included: deprecated, a peer may still send it.
            _ => {}
        }
    }
    out
}

fn descriptor_text(t: u16, v: &[u8]) -> String {
    let name = match t {
        code::LINK_IDS if v.len() == 8 => {
            return format!("local-id {} remote-id {}", number(&v[..4]), number(&v[4..]));
        }
        code::MT_ID if v.len() == 2 => return format!("mt-id {}", number(v) & 0x0FFF),
        code::LOCAL_V4 | code::LOCAL_V6 => "local",
        code::REMOTE_V4 | code::REMOTE_V6 => "remote",
        _ => return raw(t, v),
    };
    address(v).map_or_else(|| raw(t, v), |a| format!("{name} {a}"))
}

fn sid_text(v: &[u8]) -> Option<String> {
    match v.len() {
        3 => Some(format!("label {}", number(v) & 0x000F_FFFF)),
        4 => Some(format!("index {}", number(v))),
        _ => None,
    }
}

fn flag_names(v: u8, names: &[(u8, &str)]) -> String {
    let mut out: Vec<String> = names
        .iter()
        .filter(|(bit, _)| v & bit != 0)
        .map(|(_, n)| (*n).to_owned())
        .collect();
    let rest = names.iter().fold(v, |v, (bit, _)| v & !bit);
    if rest != 0 {
        out.push(format!("0x{rest:02x}"));
    }
    out.join(" ")
}

/// One attribute TLV as text; one we do not read, or whose length is not the
/// one we know, in hex.
fn attr_text(t: u16, v: &[u8]) -> String {
    known_attr_text(t, v).map_or_else(|| raw(t, v), |s| s.trim_end().to_owned())
}

#[allow(clippy::too_many_lines, reason = "one arm per attribute")]
fn known_attr_text(t: u16, v: &[u8]) -> Option<String> {
    let one = |len: usize| (v.len() == len).then(|| number(v));
    let words = |v: &[u8]| {
        let (w, rest) = v.as_chunks::<4>();
        rest.is_empty()
            .then(|| w.iter().map(|w| u32::from_be_bytes(*w)).collect::<Vec<_>>())
    };
    let groups = |v: &[u8]| {
        let all = words(v)?;
        Some(
            all.iter()
                .map(|g| format!("0x{g:08x}"))
                .collect::<Vec<_>>()
                .join(" "),
        )
    };
    let bandwidth = |w: u32| f32::from_bits(w).to_string();
    let list = |v: &[u8]| v.iter().map(u8::to_string).collect::<Vec<_>>().join(" ");
    Some(match t {
        code::MT_ID if v.len().is_multiple_of(2) => {
            let ids = v.chunks(2).map(|c| (number(c) & 0x0FFF).to_string());
            format!("topologies {}", ids.collect::<Vec<_>>().join(" "))
        }
        code::NODE_FLAGS => {
            format!(
                "flags {}",
                flag_names(u8::try_from(one(1)?).ok()?, &NODE_FLAGS)
            )
        }
        // The name comes from another router: no control characters.
        code::NODE_NAME => {
            let name = String::from_utf8_lossy(v);
            format!("name {}", name.escape_debug())
        }
        code::ISIS_AREA if !v.is_empty() => {
            let rest = system_id(&v[1..]);
            if rest.is_empty() {
                format!("isis-area {:02x}", v[0])
            } else {
                format!("isis-area {:02x}.{rest}", v[0])
            }
        }
        code::LOCAL_ROUTER_V4 | code::LOCAL_ROUTER_V6 => format!("router-id {}", address(v)?),
        code::REMOTE_ROUTER_V4 | code::REMOTE_ROUTER_V6 => {
            format!("remote-router-id {}", address(v)?)
        }
        code::SR_CAPABILITIES if v.len() > 2 => {
            let blocks = sr_ranges(&v[2..])?;
            let text = blocks.iter().map(|(size, first)| {
                sid_text(first).map(|first| format!("srgb {first} size {size}"))
            });
            format!(
                "{} flags 0x{:02x}",
                text.collect::<Option<Vec<_>>>()?.join(" "),
                v[0]
            )
        }
        code::SR_ALGORITHMS => format!("algorithms {}", list(v)),
        code::FAD => {
            let [algorithm, metric, calc, priority, subs @ ..] = v else {
                return None;
            };
            let mut s = format!(
                "flex-algorithm {algorithm} metric-type {metric} calc-type {calc} priority {priority}"
            );
            for (t, v) in read_tlvs(subs)? {
                let sub = match t {
                    code::FAD_EXCLUDE => format!("exclude {}", groups(v)?),
                    code::FAD_INCLUDE_ANY => format!("include-any {}", groups(v)?),
                    code::FAD_INCLUDE_ALL => format!("include-all {}", groups(v)?),
                    code::FAD_FLAGS => format!("flags 0x{}", hex(v)),
                    _ => raw(t, v),
                };
                let _ = write!(s, " {sub}");
            }
            s
        }
        code::FAPM if v.len() == 8 => format!(
            "flex-algorithm {} metric {} flags 0x{:02x}",
            v[0],
            number(&v[4..]),
            v[1]
        ),
        code::ADMIN_GROUP => format!("admin-group 0x{:08x}", one(4)?),
        code::EXT_ADMIN_GROUP => format!("extended-admin-group {}", groups(v)?),
        code::MAX_BANDWIDTH => format!("max-bandwidth {}", bandwidth(one(4)?)),
        code::MAX_RESERVABLE => format!("max-reservable-bandwidth {}", bandwidth(one(4)?)),
        code::UNRESERVED if v.len() == 32 => {
            let all = words(v)?.into_iter().map(bandwidth);
            format!("unreserved-bandwidth {}", all.collect::<Vec<_>>().join(" "))
        }
        code::TE_METRIC => format!("te-metric {}", one(4)?),
        code::IGP_METRIC if (1..=3).contains(&v.len()) => format!("igp-metric {}", number(v)),
        code::MIN_MAX_DELAY if v.len() == 8 => {
            format!("delay min {} max {}", number(&v[1..4]), number(&v[5..]))
        }
        code::ADJ_SID => {
            let [flags, weight, _, _, s @ ..] = v else {
                return None;
            };
            format!(
                "adj-sid {} flags 0x{flags:02x} weight {weight}",
                sid_text(s)?
            )
        }
        code::LAN_ADJ_SID if v.len() > 8 => {
            // A SID of 3 or 4 bytes after a neighbour of 6 (IS-IS) or 4 (OSPF).
            let (neighbor, s) = v[4..].split_at(if v.len() >= 13 { 6 } else { 4 });
            let neighbor = if neighbor.len() == 6 {
                system_id(neighbor)
            } else {
                address(neighbor)?.to_string()
            };
            format!(
                "lan-adj-sid {} neighbor {neighbor} flags 0x{:02x} weight {}",
                sid_text(s)?,
                v[0],
                v[1]
            )
        }
        code::ASLA => {
            let [s, u, _, _, rest @ ..] = v else {
                return None;
            };
            let (sabm, rest) = rest.split_at_checked(usize::from(*s))?;
            let (udabm, rest) = rest.split_at_checked(usize::from(*u))?;
            let inner: Vec<String> = read_tlvs(rest)?
                .into_iter()
                // Never nested in itself: a peer chooses the depth.
                .map(|(t, v)| {
                    if t == code::ASLA {
                        raw(t, v)
                    } else {
                        attr_text(t, v)
                    }
                })
                .collect();
            format!(
                "application 0x{} user 0x{} [{}]",
                hex(sabm),
                hex(udabm),
                inner.join(", ")
            )
        }
        code::PREFIX_FLAGS => {
            let names = flag_names(u8::try_from(one(1)?).ok()?, &PREFIX_FLAGS);
            format!("flags {names}")
        }
        code::ROUTE_TAG => {
            let tags = words(v)?.into_iter().map(|t| t.to_string());
            format!("tag {}", tags.collect::<Vec<_>>().join(" "))
        }
        code::PREFIX_METRIC => format!("metric {}", one(4)?),
        code::FORWARDING => format!("forwarding-address {}", address(v)?),
        code::PREFIX_SID => {
            let [flags, algorithm, _, _, s @ ..] = v else {
                return None;
            };
            format!(
                "prefix-sid {} algorithm {algorithm} flags 0x{flags:02x}",
                sid_text(s)?
            )
        }
        code::PREFIX_ATTR_FLAGS => format!("attribute-flags 0x{}", hex(v)),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: Domain = Domain {
        asn: 65000,
        instance_id: 7,
    };

    fn isis(n: u8, pseudonode: Option<u8>) -> LsNode {
        LsNode {
            area: None,
            router: [0, 0, 0, 0, 0, n].into_iter().chain(pseudonode).collect(),
        }
    }

    fn ospf(area: u8, router: &[u8]) -> LsNode {
        LsNode {
            area: Some(Ipv4Addr::new(0, 0, 0, area)),
            router: router.to_vec(),
        }
    }

    fn encode(key: &LsKey) -> String {
        let nlri = encode_nlri(key, &DOMAIN);
        assert_eq!(split_nlris(&nlri).unwrap(), std::slice::from_ref(&nlri));
        hex(&nlri)
    }

    #[test]
    fn node_nlri_golden() {
        let key = LsKey::Node {
            protocol: LsProtocol::IsisL2,
            node: isis(1, Some(2)),
        };
        let fixed = "0001002002".to_owned() + "0000000000000007";
        // Local node (256, 19 bytes): AS (512), IGP router-id (515, 7 bytes).
        let node = "0100".to_owned() + "0013" + "02000004" + "0000fde8" + "02030007";
        assert_eq!(encode(&key), fixed + &node + "00000000000102");
        let d = describe(&encode_nlri(&key, &DOMAIN), None);
        assert_eq!(
            (d.kind, d.protocol.as_str()),
            (LinkStateKind::Node, "isis-l2")
        );
        assert_eq!((d.instance_id, d.node.asn), (7, Some(65000)));
        assert_eq!(d.node.router_id, "0000.0000.0001.02");
    }

    #[test]
    fn link_nlri_golden() {
        let key = LsKey::Link {
            protocol: LsProtocol::Ospfv2,
            local: ospf(0, &[1, 1, 1, 1]),
            remote: ospf(0, &[2, 2, 2, 2, 10, 0, 0, 2]),
            id: LsLinkId {
                local_v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
                remote_v4: Some(Ipv4Addr::new(10, 0, 0, 2)),
                ..Default::default()
            },
        };
        let expect = [
            "00020055",
            "03",
            "0000000000000007",
            "01000018",
            "020000040000fde8",
            "0202000400000000",
            "0203000401010101",
            "0101001c",
            "020000040000fde8",
            "0202000400000000",
            "02030008020202020a000002",
            "010300040a000001",
            "010400040a000002",
        ];
        assert_eq!(encode(&key), expect.concat());
        let d = describe(&encode_nlri(&key, &DOMAIN), None);
        assert_eq!(d.node.area.as_deref(), Some("0.0.0.0"));
        assert_eq!(d.remote_node.unwrap().router_id, "2.2.2.2:10.0.0.2");
        assert_eq!(d.descriptors, ["local 10.0.0.1", "remote 10.0.0.2"]);
    }

    #[test]
    fn link_by_identifiers_and_ospfv3_pseudonode() {
        let key = LsKey::Link {
            protocol: LsProtocol::Ospfv3,
            local: ospf(1, &[1, 1, 1, 1]),
            remote: ospf(1, &[2, 2, 2, 2, 0, 0, 0, 9]),
            id: LsLinkId {
                ids: Some((3, 4)),
                local_v6: Some("2001:db8::1".parse().unwrap()),
                remote_v6: Some("2001:db8::2".parse().unwrap()),
                mt_id: Some(2),
                ..Default::default()
            },
        };
        let d = describe(&encode_nlri(&key, &DOMAIN), None);
        assert_eq!(d.protocol, "ospfv3");
        assert_eq!(d.remote_node.unwrap().router_id, "2.2.2.2:9");
        assert_eq!(
            d.descriptors,
            [
                "local-id 3 remote-id 4",
                "local 2001:db8::1",
                "remote 2001:db8::2",
                "mt-id 2"
            ]
        );
    }

    #[test]
    fn prefix_nlri_golden() {
        let key = |p: &str, protocol, route_type| LsKey::Prefix {
            protocol,
            node: isis(1, None),
            mt_id: None,
            route_type,
            prefix: p.parse().unwrap(),
        };
        let v4 = key("192.0.2.0/25", LsProtocol::IsisL1, None);
        assert_eq!(
            encode(&v4),
            [
                "00030028",
                "010000000000000007",
                "01000012",
                "020000040000fde8",
                "02030006000000000001",
                "0109000519c0000200",
            ]
            .concat()
        );
        let v6 = encode_nlri(
            &key(
                "2001:db8::/33",
                LsProtocol::Ospfv3,
                Some(LsRouteType::Nssa2),
            ),
            &DOMAIN,
        );
        assert_eq!(v6[..2], [0, 4]);
        assert!(hex(&v6).ends_with("0108000106010900062120010db800"));
        let d = describe(&v6, None);
        assert_eq!(d.prefix.as_deref(), Some("2001:db8::/33"));
        assert_eq!(d.route_type.as_deref(), Some("nssa-2"));
        // The default route has no address byte.
        let zero = describe(
            &encode_nlri(&key("0.0.0.0/0", LsProtocol::IsisL1, None), &DOMAIN),
            None,
        );
        assert_eq!(zero.prefix.as_deref(), Some("0.0.0.0/0"));
    }

    #[test]
    fn every_route_type_has_a_name() {
        use LsRouteType::*;
        let all = [IntraArea, InterArea, External1, External2, Nssa1, Nssa2];
        let names = all.map(|t| route_type_text(route_type_id(t)));
        assert_eq!(
            names,
            [
                "intra-area",
                "inter-area",
                "external-1",
                "external-2",
                "nssa-1",
                "nssa-2"
            ]
        );
        assert_eq!(route_type_text(9), "9");
    }

    /// Every attribute, encoded, well formed, and the text of it.
    #[test]
    #[allow(clippy::too_many_lines, reason = "one case per attribute")]
    fn attributes_encode_and_read_back() {
        let one = 1.5f32.to_bits();
        let cases: Vec<(LsAttr, &str)> = vec![
            (
                LsAttr::NodeFlags(LsNodeFlags {
                    overload: true,
                    abr: true,
                    ..Default::default()
                }),
                "flags overload abr",
            ),
            (LsAttr::NodeName("r1\n".into()), "name r1\\n"),
            (LsAttr::IsisArea(vec![0x49, 0, 1]), "isis-area 49.0001"),
            (LsAttr::IsisArea(vec![0x49]), "isis-area 49"),
            (
                LsAttr::LocalRouterId("1.1.1.1".parse().unwrap()),
                "router-id 1.1.1.1",
            ),
            (
                LsAttr::LocalRouterId("::1".parse().unwrap()),
                "router-id ::1",
            ),
            (LsAttr::Topologies(vec![0, 2]), "topologies 0 2"),
            (
                LsAttr::SrCapabilities {
                    flags: 0x80,
                    ranges: vec![(8000, LsSid::Label(16000))],
                },
                "srgb label 16000 size 8000 flags 0x80",
            ),
            (LsAttr::SrAlgorithms(vec![0, 128]), "algorithms 0 128"),
            (
                LsAttr::FlexAlgoDefinition {
                    algorithm: 128,
                    metric_type: 1,
                    calc_type: 0,
                    priority: 100,
                    exclude: vec![1],
                    include_any: vec![2],
                    include_all: vec![4],
                    flags: vec![0x80],
                },
                "flex-algorithm 128 metric-type 1 calc-type 0 priority 100 exclude 0x00000001 \
                 include-any 0x00000002 include-all 0x00000004 flags 0x80",
            ),
            (LsAttr::AdminGroup(5), "admin-group 0x00000005"),
            (
                LsAttr::ExtAdminGroup(vec![1, 2]),
                "extended-admin-group 0x00000001 0x00000002",
            ),
            (LsAttr::MaxBandwidth(one), "max-bandwidth 1.5"),
            (
                LsAttr::MaxReservableBandwidth(one),
                "max-reservable-bandwidth 1.5",
            ),
            (
                LsAttr::UnreservedBandwidth([0; 8]),
                "unreserved-bandwidth 0 0 0 0 0 0 0 0",
            ),
            (LsAttr::TeMetric(9), "te-metric 9"),
            (
                LsAttr::IgpMetric {
                    metric: 0x01_0203,
                    width: 3,
                },
                "igp-metric 66051",
            ),
            (
                LsAttr::IgpMetric {
                    metric: 10,
                    width: 1,
                },
                "igp-metric 10",
            ),
            (LsAttr::MinMaxDelay(100, 200), "delay min 100 max 200"),
            (
                LsAttr::AppSpecific {
                    sabm: vec![0x10, 0, 0, 0],
                    udabm: vec![],
                    attrs: vec![LsAttr::TeMetric(3)],
                },
                "application 0x10000000 user 0x [te-metric 3]",
            ),
            (
                LsAttr::AdjSid {
                    flags: 0x30,
                    weight: 1,
                    sid: LsSid::Label(15000),
                },
                "adj-sid label 15000 flags 0x30 weight 1",
            ),
            (
                LsAttr::LanAdjSid {
                    flags: 0x30,
                    weight: 0,
                    neighbor: vec![0, 0, 0, 0, 0, 2],
                    sid: LsSid::Label(15001),
                },
                "lan-adj-sid label 15001 neighbor 0000.0000.0002 flags 0x30 weight 0",
            ),
            (
                LsAttr::LanAdjSid {
                    flags: 0x40,
                    weight: 0,
                    neighbor: vec![2, 2, 2, 2],
                    sid: LsSid::Index(5),
                },
                "lan-adj-sid index 5 neighbor 2.2.2.2 flags 0x40 weight 0",
            ),
            (
                LsAttr::PrefixFlags(LsPrefixFlags {
                    down: true,
                    local: true,
                    ..Default::default()
                }),
                "flags down local",
            ),
            (LsAttr::RouteTag(vec![7, 8]), "tag 7 8"),
            (LsAttr::PrefixMetric(20), "metric 20"),
            (
                LsAttr::ForwardingAddress("10.0.0.9".parse().unwrap()),
                "forwarding-address 10.0.0.9",
            ),
            (
                LsAttr::PrefixSid {
                    flags: 0x40,
                    algorithm: 128,
                    sid: LsSid::Index(11),
                },
                "prefix-sid index 11 algorithm 128 flags 0x40",
            ),
            (LsAttr::PrefixAttrFlags(vec![0x20]), "attribute-flags 0x20"),
            (
                LsAttr::FlexAlgoPrefixMetric {
                    algorithm: 128,
                    flags: 0,
                    metric: 30,
                },
                "flex-algorithm 128 metric 30 flags 0x00",
            ),
        ];
        for (attr, text) in cases {
            let bytes = encode_attribute(std::slice::from_ref(&attr));
            assert!(attribute_well_formed(&bytes), "{attr:?}");
            assert_eq!(describe(&[], Some(&bytes)).attributes, [text], "{attr:?}");
            // One byte less at the end is a wrong length, never a panic.
            assert!(
                !attribute_well_formed(&bytes[..bytes.len() - 1]),
                "{attr:?}"
            );
            for n in 0..bytes.len() {
                // The same TLV with a shorter value.
                let (t, v) = (u16::from_be_bytes([bytes[0], bytes[1]]), &bytes[4..]);
                let _ = attr_text(t, &v[..v.len().min(n)]);
            }
        }
    }

    #[test]
    fn attribute_tlvs_are_sorted() {
        let bytes = encode_attribute(&[LsAttr::PrefixMetric(1), LsAttr::NodeName("a".into())]);
        assert_eq!(hex(&bytes), "04020001610483000400000001");
        assert_eq!(raw_attribute(bytes).flags, 0x80);
    }

    #[test]
    fn unknown_types_are_kept_and_shown_in_hex() {
        let nlri = [&[0x12, 0x34, 0, 2][..], &[0xAB, 0xCD]].concat();
        assert_eq!(split_nlris(&nlri).unwrap(), [Bytes::from(nlri.clone())]);
        let d = describe(&nlri, Some(&[0xFF, 0xFE, 0, 1, 7]));
        assert_eq!(d.kind, LinkStateKind::Unknown);
        assert_eq!(d.nlri, "12340002abcd");
        assert_eq!(d.attributes, ["tlv-65534 07"]);
        // An unknown descriptor of a known type.
        let mut v = vec![9, 0, 0, 0, 0, 0, 0, 0, 1];
        v.extend([0xFF, 0, 0, 1, 5]);
        let nlri = write_tlvs(vec![(NLRI_LINK, v)]);
        assert_eq!(split_nlris(&nlri).unwrap().len(), 1);
        let d = describe(&nlri, None);
        assert_eq!(
            (d.protocol.as_str(), d.descriptors),
            ("9", vec!["tlv-65280 05".to_owned()])
        );
    }

    /// The malformed NLRI is left out, its neighbours stay.
    #[test]
    fn malformed_nlris_are_discarded_alone() {
        let good = encode_nlri(
            &LsKey::Node {
                protocol: LsProtocol::IsisL1,
                node: isis(1, None),
            },
            &DOMAIN,
        );
        let nlri = |body: Vec<u8>| {
            let mut v = vec![1, 0, 0, 0, 0, 0, 0, 0, 0];
            v.extend(body);
            write_tlvs(vec![(NLRI_NODE, v)])
        };
        let tlv = |t: u16, v: &[u8]| {
            let len = u16::try_from(v.len()).unwrap();
            [&t.to_be_bytes()[..], &len.to_be_bytes(), v].concat()
        };
        let (asn, id) = (tlv(code::ASN, &[0, 0, 0, 1]), tlv(code::ROUTER_ID, &[1; 6]));
        let bad = [
            // Too short for the protocol and the identifier.
            write_tlvs(vec![(NLRI_NODE, vec![1, 0])]),
            // Descriptors out of order.
            nlri([tlv(code::REMOTE_NODE, &[]), tlv(code::LOCAL_NODE, &[])].concat()),
            // A descriptor length over the end.
            nlri(vec![1, 0, 0, 9, 1]),
            // Sub-TLVs: out of order, twice, a wrong length.
            nlri(tlv(code::LOCAL_NODE, &[id.clone(), asn.clone()].concat())),
            nlri(tlv(code::LOCAL_NODE, &[asn.clone(), asn].concat())),
            nlri(tlv(code::LOCAL_NODE, &id[..5])),
        ];
        for b in bad {
            let all = [&good[..], &b, &good].concat();
            assert_eq!(split_nlris(&all).unwrap(), [good.clone(), good.clone()]);
        }
        // The length of the NLRI itself: the rest cannot be read.
        assert!(split_nlris(&good[..good.len() - 1]).is_err());
        assert!(split_nlris(&[0, 1, 0]).is_err());
    }

    #[test]
    fn attribute_lengths_are_checked_inside_known_tlvs() {
        let tlv = |t: u16, v: &[u8]| write_tlvs(vec![(t, v.to_vec())]);
        for bad in [
            tlv(code::FAD, &[128, 0, 0]),
            tlv(code::FAD, &[128, 0, 0, 0, 4, 16, 0, 9]),
            tlv(code::ASLA, &[4]),
            tlv(code::ASLA, &[4, 0, 0, 0, 1]),
            tlv(code::SR_CAPABILITIES, &[0]),
            tlv(code::SR_CAPABILITIES, &[0, 0, 0, 0, 1, 4]),
            vec![4, 0],
        ] {
            assert!(!attribute_well_formed(&bad), "{bad:?}");
        }
        // An unknown TLV has only its length.
        assert!(attribute_well_formed(&tlv(60000, &[1, 2, 3])));
        // Nesting chosen by the peer costs no stack.
        let mut deep = Vec::new();
        for _ in 0..8000 {
            deep = [&[4, 98, 0, 0, 0, 0, 0, 0][..], &deep].concat();
            let len = u16::try_from(deep.len() - 4).unwrap();
            deep[2..4].copy_from_slice(&len.to_be_bytes());
        }
        assert!(attribute_well_formed(&deep));
        let _ = describe(&[], Some(&deep));
    }

    #[test]
    fn odd_node_descriptors_do_not_hide_the_node() {
        let v = write_tlvs(vec![
            (code::LS_ID, vec![0; 4]),
            (code::ROUTER_ID, vec![1; 5]),
        ]);
        assert_eq!(node_text(1, &v).router_id, "0101010101");
        assert_eq!(prefix(NLRI_PREFIX_V4, &[33, 1, 2, 3, 4, 5]), None);
        assert_eq!(prefix(NLRI_PREFIX_V4, &[24, 1]), None);
        assert_eq!(prefix(NLRI_PREFIX_V6, &[0; 18]), None);
        assert_eq!(flag_names(0x81, &NODE_FLAGS), "overload 0x01");
    }
}
