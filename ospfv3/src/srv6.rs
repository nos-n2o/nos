//! `SRv6` locators over `OSPFv3` (RFC 9513, #2029): the `SRv6` Locator LSA body
//! (function code 42), its TLV codec and the `SRv6` Capabilities TLV of the
//! Router Information LSA. Pure; origination is `link.rs`, routes `spf.rs`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::Ipv6Net;
use nos_ospf_common::sr::{put_tlv, tlvs};

use crate::lsa::{self, Lsa, LsaBody};

/// RFC 9513 section 5: the metric of a locator this router advertises.
/// `ponytail:` fixed, like IS-IS; per-locator metric when asked for.
pub const LOCATOR_METRIC: u32 = 10;
/// RFC 9513: a metric of this value means unreachable.
pub const METRIC_UNREACHABLE: u32 = 0xFFFF_FFFF;

const TLV_LOCATOR: u16 = 1;
const SUB_END_SID: u16 = 1;
const SUBSUB_SID_STRUCTURE: u16 = 30;
const TLV_CAPABILITIES: u16 = 20;
const BEHAVIOR_END: u16 = 1;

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
    /// The End SID sub-TLV, with the SID Structure (block, node, function,
    /// argument bits) when present.
    pub end_sid: Option<(Ipv6Addr, Option<[u8; 4]>)>,
}

/// The `SRv6` Capabilities TLV (type 20, flags and reserved zero), appended to
/// a Router Information LSA body.
pub fn put_capabilities(buf: &mut Vec<u8>) {
    put_tlv(buf, TLV_CAPABILITIES, &[0; 4]);
}

/// The body of a Locator LSA: one Locator TLV.
#[must_use]
pub fn locator_lsa_body(l: &Locator) -> Vec<u8> {
    let mut v = vec![l.route_type, l.algorithm, l.prefix.prefix_len(), l.options];
    v.extend_from_slice(&l.metric.to_be_bytes());
    let bytes = usize::from(l.prefix.prefix_len()).div_ceil(8);
    v.extend_from_slice(&l.prefix.network().octets()[..bytes]);
    v.resize(v.len().next_multiple_of(4), 0);
    if let Some((sid, structure)) = &l.end_sid {
        let mut s = vec![0, 0];
        s.extend_from_slice(&BEHAVIOR_END.to_be_bytes());
        s.extend_from_slice(&sid.octets());
        if let Some(st) = structure {
            put_tlv(&mut s, SUBSUB_SID_STRUCTURE, st);
        }
        put_tlv(&mut v, SUB_END_SID, &s);
    }
    let mut out = Vec::new();
    put_tlv(&mut out, TLV_LOCATOR, &v);
    out
}

fn parse_end_sid(v: &[u8], prefix: Ipv6Net) -> Option<(Ipv6Addr, Option<[u8; 4]>)> {
    let sid: [u8; 16] = v.get(4..20)?.try_into().ok()?;
    let sid = Ipv6Addr::from(sid);
    if !prefix.contains(&sid) {
        return None;
    }
    let mut structure = None;
    for (t, val) in tlvs(v.get(20..)?)? {
        if t == SUBSUB_SID_STRUCTURE {
            let s: [u8; 4] = val.get(..4)?.try_into().ok()?;
            let sum: u16 = s.iter().map(|&b| u16::from(b)).sum();
            // Twice, or over 128 bits: the structure is dropped, the SID stays.
            if structure.is_some() || sum > 128 {
                return Some((sid, None));
            }
            structure = Some(s);
        }
    }
    Some((sid, structure))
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
            end_sid = parse_end_sid(val, prefix);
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

    fn loc(rt: u8, end: bool) -> Locator {
        Locator {
            route_type: rt,
            algorithm: 0,
            options: 0,
            metric: 10,
            prefix: "fc00:0:1::/48".parse().unwrap(),
            end_sid: end.then(|| ("fc00:0:1::1".parse().unwrap(), Some([32, 16, 16, 0]))),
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
        l.end_sid = Some(("fc00:0:1:8000::1".parse().unwrap(), None));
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
        l.end_sid = Some(("fc01::1".parse().unwrap(), None));
        let parsed = parse_body(&locator_lsa_body(&l));
        assert_eq!(parsed[0].end_sid, None);
    }

    #[test]
    fn bad_sid_structure_is_dropped_not_the_sid() {
        let mut l = loc(1, true);
        l.end_sid = Some(("fc00:0:1::1".parse().unwrap(), Some([100, 20, 10, 0])));
        let parsed = parse_body(&locator_lsa_body(&l));
        assert_eq!(parsed[0].end_sid.unwrap().1, None);
    }

    #[test]
    fn capabilities_tlv_is_type_20() {
        let mut b = Vec::new();
        put_capabilities(&mut b);
        assert_eq!(b, [0, 20, 0, 4, 0, 0, 0, 0]);
    }
}
