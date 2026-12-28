//! `SRv6` locators over `OSPFv3` (RFC 9513, #2029): the `SRv6` Locator LSA body
//! (function code 42), its TLV codec, the `SRv6` Capabilities TLV of the
//! Router Information LSA and the End.X sub-TLVs of a link (#2058). Pure;
//! origination is `link.rs`, routes `spf.rs`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::Ipv6Net;
use nos_ospf_common::sr::{put_tlv, tlvs};
use nos_proto::{Srv6Locator, Srv6Sid};

use crate::lsa::{self, Lsa, LsaBody, RouterLsaLink};
use crate::sr::Adjacency;

/// RFC 9513 section 5: the metric of a locator this router advertises.
/// `ponytail:` fixed, like IS-IS; per-locator metric when asked for.
pub const LOCATOR_METRIC: u32 = 10;
/// RFC 9513: a metric of this value means unreachable.
pub const METRIC_UNREACHABLE: u32 = 0xFFFF_FFFF;

const TLV_LOCATOR: u16 = 1;
const SUB_END_SID: u16 = 1;
const SUBSUB_SID_STRUCTURE: u16 = 30;
const TLV_CAPABILITIES: u16 = 20;
/// Section 9.1, 9.2: on a Router-Link TLV of the E-Router-LSA (RFC 8362).
const SUB_END_X: u16 = 31;
const SUB_LAN_END_X: u16 = 32;

/// Route types of RFC 9513 section 6.
pub const RT_INTRA: u8 = 1;
pub const RT_INTER: u8 = 2;
pub const RT_EXT1: u8 = 3;
pub const RT_EXT2: u8 = 4;
pub const RT_NSSA1: u8 = 5;
pub const RT_NSSA2: u8 = 6;

/// One Locator TLV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locator {
    pub route_type: u8,
    pub algorithm: u8,
    pub options: u8,
    pub metric: u32,
    pub prefix: Ipv6Net,
    /// The End SID sub-TLV (structure zeros: none advertised).
    pub end_sid: Option<Srv6Sid>,
}

/// The `SRv6` Capabilities TLV (type 20, flags and reserved zero), appended to
/// a Router Information LSA body.
pub fn put_capabilities(buf: &mut Vec<u8>) {
    put_tlv(buf, TLV_CAPABILITIES, &[0; 4]);
}

/// Whether a Router Information LSA body has the `SRv6` Capabilities TLV.
#[must_use]
pub fn has_capabilities(body: &[u8]) -> bool {
    let all = tlvs(body).unwrap_or_default();
    all.iter()
        .any(|(t, v)| *t == TLV_CAPABILITIES && v.len() >= 4)
}

/// An End.X SID or, with `neighbor`, a LAN End.X SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndX {
    /// The LAN neighbor.
    pub neighbor: Option<Ipv4Addr>,
    /// The algorithm of its locator.
    pub algorithm: u8,
    pub sid: Srv6Sid,
}

fn put_structure(buf: &mut Vec<u8>, sid: &Srv6Sid) {
    if sid.structure() != [0; 4] {
        put_tlv(buf, SUBSUB_SID_STRUCTURE, &sid.structure());
    }
}

impl EndX {
    /// The sub-TLV (31, or 32 with a neighbor): flags and weight 0.
    pub fn put(&self, buf: &mut Vec<u8>) {
        let mut v = self.sid.behavior.to_be_bytes().to_vec();
        v.extend_from_slice(&[0, 0, self.algorithm, 0, 0, 0]);
        if let Some(n) = self.neighbor {
            v.extend_from_slice(&n.octets());
        }
        v.extend_from_slice(&self.sid.sid.octets());
        put_structure(&mut v, &self.sid);
        let t = self.neighbor.map_or(SUB_END_X, |_| SUB_LAN_END_X);
        put_tlv(buf, t, &v);
    }
}

/// The End.X and LAN End.X SIDs among the sub-TLVs of a Router-Link TLV.
#[must_use]
pub fn end_xs(sub: &[u8]) -> Vec<EndX> {
    let one = |t: u16, v: &[u8]| {
        let at = match t {
            SUB_END_X => 8,
            SUB_LAN_END_X => 12,
            _ => return None,
        };
        let neighbor = match v.get(8..at)? {
            &[a, b, c, d] => Some(Ipv4Addr::new(a, b, c, d)),
            _ => None,
        };
        let behavior = u16::from_be_bytes(v.get(..2)?.try_into().ok()?);
        Some(EndX {
            neighbor,
            algorithm: *v.get(4)?,
            sid: parse_sid(behavior, v.get(at..)?)?,
        })
    };
    tlvs(sub)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(t, v)| one(t, v))
        .collect()
}

/// Adjacencies are up on the interface of an `end-x` entry and its next hop is
/// none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoAdjacency;

/// The adjacency among `adjs` (those of one interface) that `next_hop` of an
/// `end-x` entry leads to: the one with that link-local address, or the only
/// one for a global address.
///
/// # Errors
/// There are adjacencies and none of them is identified; the SID is then not
/// advertised.
pub fn end_x_neighbor<'a>(
    adjs: &[&'a Adjacency],
    next_hop: std::net::IpAddr,
) -> Result<Option<&'a Adjacency>, NoAdjacency> {
    let std::net::IpAddr::V6(hop) = next_hop else {
        return Ok(None);
    };
    match *adjs {
        [] => Ok(None),
        [one] if !hop.is_unicast_link_local() => Ok(Some(one)),
        _ => adjs
            .iter()
            .find(|a| a.gateway == hop)
            .map(|a| Some(*a))
            .ok_or(NoAdjacency),
    }
}

/// The End.X sub-TLVs of link entry `l` of `interface`, for the static
/// `end-x` entries of `locators`. An entry whose next hop is no adjacency goes
/// to `unidentified` as (locator, interface).
pub fn link_end_xs<'a>(
    l: &RouterLsaLink,
    interface: &str,
    adjs: &[Adjacency],
    locators: impl Iterator<Item = &'a Srv6Locator>,
    unidentified: &mut std::collections::BTreeSet<(String, String)>,
) -> Vec<u8> {
    let here: Vec<&Adjacency> = adjs
        .iter()
        .filter(|a| a.interface_id == l.interface_id)
        .collect();
    let mut out = Vec::new();
    for loc in locators {
        for (i, x) in loc.end_x.iter().enumerate() {
            if x.interface != interface {
                continue;
            }
            match end_x_neighbor(&here, x.next_hop) {
                Err(NoAdjacency) => {
                    unidentified.insert((loc.name.clone(), interface.to_string()));
                }
                Ok(Some(a)) if a.lan || a.neighbor == l.neighbor_router_id => {
                    if let Some(s) = loc.end_x_sid(i) {
                        EndX {
                            neighbor: a.lan.then_some(a.neighbor),
                            algorithm: loc.algorithm,
                            sid: s.sid,
                        }
                        .put(&mut out);
                    }
                }
                Ok(_) => {}
            }
        }
    }
    out
}

/// The body of a Locator LSA: one Locator TLV.
#[must_use]
pub fn locator_lsa_body(l: &Locator) -> Vec<u8> {
    let mut v = vec![l.route_type, l.algorithm, l.prefix.prefix_len(), l.options];
    v.extend_from_slice(&l.metric.to_be_bytes());
    let bytes = usize::from(l.prefix.prefix_len()).div_ceil(8);
    v.extend_from_slice(&l.prefix.network().octets()[..bytes]);
    v.resize(v.len().next_multiple_of(4), 0);
    if let Some(sid) = &l.end_sid {
        let mut s = vec![0, 0];
        s.extend_from_slice(&sid.behavior.to_be_bytes());
        s.extend_from_slice(&sid.sid.octets());
        put_structure(&mut s, sid);
        put_tlv(&mut v, SUB_END_SID, &s);
    }
    let mut out = Vec::new();
    put_tlv(&mut out, TLV_LOCATOR, &v);
    out
}

/// A SID followed by its sub-sub-TLVs. A SID Structure over 128 bits, or
/// given twice, is dropped; the SID stays.
fn parse_sid(behavior: u16, v: &[u8]) -> Option<Srv6Sid> {
    let (sid, rest) = v.split_first_chunk::<16>()?;
    let mut structures = tlvs(rest)?
        .into_iter()
        .filter(|(t, _)| *t == SUBSUB_SID_STRUCTURE)
        .map(|(_, v)| v);
    let first = structures.next();
    let [block_len, node_len, function_len, argument_len] = first
        .filter(|_| structures.next().is_none())
        .and_then(|s| <[u8; 4]>::try_from(s.get(..4)?).ok())
        .filter(|s| s.iter().map(|&b| u16::from(b)).sum::<u16>() <= 128)
        .unwrap_or_default();
    Some(Srv6Sid {
        sid: Ipv6Addr::from(*sid),
        block_len,
        node_len,
        function_len,
        argument_len,
        behavior,
    })
}

fn parse_locator(v: &[u8]) -> Option<Locator> {
    let (&[route_type, algorithm, len, options], rest) = v.split_first_chunk::<4>()?;
    if !(RT_INTRA..=RT_NSSA2).contains(&route_type) || len == 0 || len > 128 {
        return None;
    }
    let metric = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?);
    let nbytes = usize::from(len).div_ceil(8);
    let padded = nbytes.next_multiple_of(4);
    let raw = rest.get(4..4 + nbytes)?;
    let mut octets = [0u8; 16];
    octets[..nbytes].copy_from_slice(raw);
    let prefix = Ipv6Net::new(Ipv6Addr::from(octets), len).ok()?.trunc();
    let mut end_sid = None;
    for (t, val) in tlvs(rest.get(4 + padded..)?)? {
        if t == SUB_END_SID && end_sid.is_none() {
            end_sid = val
                .get(2..4)
                .and_then(|b| b.try_into().ok())
                .and_then(|b| parse_sid(u16::from_be_bytes(b), val.get(4..)?))
                .filter(|s| prefix.contains(&s.sid));
        }
    }
    Some(Locator {
        route_type,
        algorithm,
        options,
        metric,
        prefix,
        end_sid,
    })
}

/// The Locator TLVs of one LSA body; a malformed or unknown-route-type TLV
/// is skipped, a truncated TLV run ends the walk.
#[must_use]
pub fn parse_body(body: &[u8]) -> Vec<Locator> {
    tlvs(body)
        .unwrap_or_default()
        .into_iter()
        .filter(|(t, _)| *t == TLV_LOCATOR)
        .filter_map(|(_, v)| parse_locator(v))
        .collect()
}

/// Every live Locator LSA's TLVs with the advertising router.
#[must_use]
pub fn parse_locators(lsas: &[Arc<Lsa>]) -> Vec<(Ipv4Addr, Locator)> {
    lsas.iter()
        .filter(|l| l.header.lsa_type == lsa::LSA_TYPE_SRV6_LOCATOR && l.header.age < lsa::MAX_AGE)
        .flat_map(|l| match &l.body {
            LsaBody::Opaque(b) => parse_body(b)
                .into_iter()
                .map(|t| (l.header.advertising_router, t))
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(sid: &str, st: [u8; 4]) -> Srv6Sid {
        Srv6Sid {
            sid: sid.parse().unwrap(),
            block_len: st[0],
            node_len: st[1],
            function_len: st[2],
            argument_len: st[3],
            behavior: 43,
        }
    }

    /// The bytes of RFC 9513 sections 9.1, 9.2 and 10.
    #[test]
    fn end_x_sub_tlvs_have_the_bytes_of_rfc_9513() {
        let ua = Srv6Sid {
            behavior: 52,
            ..sid("fc00:0:a:e100::", [32, 16, 16, 64])
        };
        let x = EndX {
            neighbor: None,
            algorithm: 128,
            sid: ua,
        };
        let head = [0, 52, 0, 0, 128, 0, 0, 0];
        let structure = [0, 30, 0, 4, 32, 16, 16, 64];
        let mut b = Vec::new();
        x.put(&mut b);
        let o = ua.sid.octets();
        assert_eq!(b, [&[0, 31, 0, 32][..], &head, &o, &structure].concat());
        let lan = EndX {
            neighbor: Some(Ipv4Addr::new(10, 0, 0, 2)),
            ..x
        };
        let mut c = Vec::new();
        lan.put(&mut c);
        let id = [10, 0, 0, 2];
        assert_eq!(
            c,
            [&[0, 32, 0, 36][..], &head, &id, &o, &structure].concat()
        );
        b.extend(c);
        assert_eq!(end_xs(&b), [x, lan]);
        assert_eq!(end_xs(&b[..20]), [], "truncated");
        assert_eq!(end_xs(&[0, 32, 0, 4, 0, 52, 0, 0]), [], "short");
        assert_eq!(end_xs(&[0, 1, 0, 4, 0, 0, 0, 0]), [], "another sub-tlv");
    }

    #[test]
    fn an_end_x_entry_goes_on_the_link_of_its_neighbor() {
        let adj = |n: u8, interface_id, lan| Adjacency {
            interface_id,
            neighbor: Ipv4Addr::new(10, 0, 0, n),
            lan,
            gateway: format!("fe80::{n}").parse().unwrap(),
            label: 24000,
        };
        let link = |n: u8| RouterLsaLink {
            link_type: lsa::LINK_TYPE_POINT_TO_POINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 4,
            neighbor_router_id: Ipv4Addr::new(10, 0, 0, n),
            sub_tlvs: vec![],
        };
        let mut l = Srv6Locator {
            name: "l".into(),
            prefix: "fc00:0:a::/48".parse().unwrap(),
            block_len: 32,
            node_len: 16,
            behavior: nos_proto::Srv6LocatorBehavior::Usid,
            end_x: vec![nos_proto::Srv6EndX {
                interface: "eth0".into(),
                next_hop: "fe80::2".parse().unwrap(),
                function: Some(0xE100),
            }],
            ..Default::default()
        };
        let run = |l: &Srv6Locator, to: u8, dev: &str, adjs: &[Adjacency]| {
            let mut bad = std::collections::BTreeSet::new();
            let b = link_end_xs(&link(to), dev, adjs, std::iter::once(l), &mut bad);
            let n: Vec<_> = end_xs(&b).into_iter().map(|x| x.neighbor).collect();
            (n, bad.len())
        };
        let p2p = [adj(2, 3, false), adj(3, 3, false), adj(9, 7, false)];
        assert_eq!(run(&l, 2, "eth0", &p2p), (vec![None], 0));
        assert_eq!(run(&l, 3, "eth0", &p2p), (vec![], 0), "another neighbor");
        assert_eq!(run(&l, 2, "eth1", &p2p), (vec![], 0));
        assert_eq!(run(&l, 2, "eth0", &p2p[2..]), (vec![], 0), "no adjacency");
        assert_eq!(run(&l, 2, "eth0", &p2p[1..2]), (vec![], 1), "not that one");
        // On a LAN the entry names the DR, the SID its neighbor.
        let lan = [adj(2, 3, true)];
        let two = Some(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(run(&l, 7, "eth0", &lan), (vec![two], 0));
        // A global next hop: only while the neighbor is not ambiguous.
        l.end_x[0].next_hop = "2001:db8::2".parse().unwrap();
        assert_eq!(run(&l, 2, "eth0", &p2p[..1]), (vec![None], 0));
        assert_eq!(run(&l, 2, "eth0", &p2p), (vec![], 1));
        l.end_x[0].next_hop = "192.0.2.1".parse().unwrap();
        assert_eq!(run(&l, 2, "eth0", &p2p), (vec![], 0));
    }

    fn loc(rt: u8, end: bool) -> Locator {
        Locator {
            route_type: rt,
            algorithm: 0,
            options: 0,
            metric: 10,
            prefix: "fc00:0:1::/48".parse().unwrap(),
            end_sid: end.then(|| sid("fc00:0:1::1", [32, 16, 16, 0])),
        }
    }

    #[test]
    fn round_trip_every_route_type() {
        for rt in RT_INTRA..=RT_NSSA2 {
            for end in [false, true] {
                let l = loc(rt, end);
                let body = locator_lsa_body(&l);
                assert_eq!(body.len() % 4, 0);
                assert_eq!(parse_body(&body), vec![l]);
            }
        }
    }

    #[test]
    fn odd_prefix_length_pads() {
        let mut l = loc(1, true);
        l.prefix = "fc00:0:1:8000::/65".parse().unwrap();
        l.end_sid = Some(sid("fc00:0:1:8000::1", [0; 4]));
        assert_eq!(parse_body(&locator_lsa_body(&l)), vec![l]);
    }

    #[test]
    fn rejections() {
        // Route type outside 1..=6, locator length 0 or over 128.
        for (rt, len) in [(0u8, 48u8), (7, 48), (1, 0), (1, 129)] {
            let mut b = locator_lsa_body(&loc(1, false));
            b[4] = rt;
            b[6] = len;
            assert!(parse_body(&b).is_empty(), "{rt} {len}");
        }
        // Truncated.
        let b = locator_lsa_body(&loc(1, true));
        assert_eq!(parse_body(&b[..b.len() - 4]), []);
        assert_eq!(parse_body(&b[..10]), []);
    }

    #[test]
    fn end_sid_outside_locator_is_ignored() {
        let mut l = loc(1, true);
        l.end_sid = Some(sid("fc01::1", [0; 4]));
        let parsed = parse_body(&locator_lsa_body(&l));
        assert_eq!(parsed[0].end_sid, None);
    }

    #[test]
    fn bad_sid_structure_is_dropped_not_the_sid() {
        let mut l = loc(1, true);
        l.end_sid = Some(sid("fc00:0:1::1", [100, 20, 10, 0]));
        let parsed = parse_body(&locator_lsa_body(&l));
        assert_eq!(parsed[0].end_sid.unwrap().structure(), [0; 4]);
    }

    #[test]
    fn capabilities_tlv_is_type_20() {
        let mut b = Vec::new();
        put_capabilities(&mut b);
        assert_eq!(b, [0, 20, 0, 4, 0, 0, 0, 0]);
        assert!(has_capabilities(&b));
        assert!(!has_capabilities(&[0, 1, 0, 4, 0, 0, 0, 0]));
    }
}
