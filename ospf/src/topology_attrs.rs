//! The BGP-LS attributes (#2061) of the segment routing and flexible algorithm
//! TLVs, which `OSPFv2` and `OSPFv3` share but for a [`Dialect`]. Compiled into
//! `nos-ospfv3` too (`#[path]`), like `link_client.rs`: `nos-ospf-common` does
//! not know `nos-proto`.

use nos_ospf_common::sr::{self, tlvs, u32_at, Dialect};
use nos_proto::topology::{LsAttr, LsAttrs, LsSid};
use nos_spf::flex::{bytes_words, delays};

/// Dynamic Hostname TLV of the Router Information LSA (RFC 5642 section 3).
const TLV_RI_HOSTNAME: u16 = 7;
/// Flexible Algorithm Prefix Metric sub-TLV (RFC 9350 section 9), `OSPFv2` and
/// `OSPFv3`.
const SUB_FAPM_V2: u16 = 3;
const SUB_FAPM_V3: u16 = 26;

fn sid(value: u32, absolute: bool) -> LsSid {
    if absolute {
        LsSid::Label(value)
    } else {
        LsSid::Index(value)
    }
}

/// A node's attributes from the body of its Router Information LSA.
#[must_use]
pub fn router_info(body: &[u8]) -> LsAttrs {
    let mut out = LsAttrs::new();
    for (t, v) in tlvs(body).unwrap_or_default() {
        if t == TLV_RI_HOSTNAME && !v.is_empty() && v.len() <= 255 {
            out.push(LsAttr::NodeName(String::from_utf8_lossy(v).into_owned()));
        }
    }
    let Some(sr) = sr::decode_sr_tlvs(body) else {
        return out;
    };
    if !sr.srgb.is_empty() {
        let block = |(base, size)| (size, LsSid::Label(base));
        out.push(LsAttr::SrCapabilities {
            flags: 0,
            ranges: sr.srgb.into_iter().map(block).collect(),
        });
    }
    out.push(LsAttr::SrAlgorithms(sr.algorithms));
    // ponytail: a definition with a sub-TLV we do not read is left out; RFC
    // 9351 section 3.6 has a TLV that names the types instead.
    let fads = sr.fads.into_iter().filter(|f| !f.unsupported);
    out.extend(fads.map(|f| LsAttr::FlexAlgoDefinition {
        algorithm: f.algorithm,
        metric_type: f.metric_type,
        calc_type: f.calc_type,
        priority: f.priority,
        exclude: f.exclude,
        include_any: f.include_any,
        include_all: f.include_all,
        flags: f.flags,
    }));
    out
}

/// A link's ASLAs, one for one (RFC 9294 section 4 rule 1), and its Adj-SIDs.
#[must_use]
pub fn link(d: Dialect, sub_tlvs: &[u8]) -> LsAttrs {
    let mut out = LsAttrs::new();
    for (t, v) in tlvs(sub_tlvs).unwrap_or_default() {
        let [s, u, _, _, rest @ ..] = v else { continue };
        let (s, u) = (usize::from(*s), usize::from(*u));
        let masks = [s, u].iter().all(|n| [0, 4, 8].contains(n));
        if t != d.asla || !masks || rest.len() < s + u {
            continue;
        }
        let (sabm, rest) = rest.split_at(s);
        let (udabm, rest) = rest.split_at(u);
        let attrs: LsAttrs = tlvs(rest)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(t, v)| match t {
                sr::SUBSUB_MIN_MAX_DELAY => {
                    delays(v).map(|(min, max)| LsAttr::MinMaxDelay(min, max))
                }
                sr::SUBSUB_ADMIN_GROUP => u32_at(v).map(LsAttr::AdminGroup),
                sr::SUBSUB_EXT_ADMIN_GROUP => bytes_words(v).map(LsAttr::ExtAdminGroup),
                sr::SUBSUB_TE_METRIC => u32_at(v).map(LsAttr::TeMetric),
                _ => None,
            })
            .collect();
        if !attrs.is_empty() {
            out.push(LsAttr::AppSpecific {
                sabm: sabm.to_vec(),
                udabm: udabm.to_vec(),
                attrs,
            });
        }
    }
    for a in sr::decode_adj_sids(d, sub_tlvs) {
        let (flags, weight, sid) = (a.flags, a.weight, sid(a.value, a.absolute));
        out.push(match a.neighbor {
            None => LsAttr::AdjSid { flags, weight, sid },
            Some(n) => LsAttr::LanAdjSid {
                flags,
                weight,
                neighbor: n.octets().to_vec(),
                sid,
            },
        });
    }
    out
}

/// A prefix's Prefix-SIDs and its metrics in flexible algorithms.
#[must_use]
pub fn prefix(d: Dialect, sub_tlvs: &[u8]) -> LsAttrs {
    let fapm = if d == sr::V2 {
        SUB_FAPM_V2
    } else {
        SUB_FAPM_V3
    };
    let sids = sr::decode_prefix_sids(d, sub_tlvs);
    let sids = sids.into_iter().map(|s| LsAttr::PrefixSid {
        flags: s.flags,
        algorithm: s.algorithm,
        sid: sid(s.value, s.absolute),
    });
    let metrics = tlvs(sub_tlvs).unwrap_or_default();
    let metrics = metrics.into_iter().filter_map(|(t, v)| match *v {
        [algorithm, flags, _, _, a, b, c, d] if t == fapm => Some(LsAttr::FlexAlgoPrefixMetric {
            algorithm,
            flags,
            metric: u32::from_be_bytes([a, b, c, d]),
        }),
        _ => None,
    });
    sids.chain(metrics).collect()
}

#[cfg(test)]
mod tests {
    use nos_spf::flex::{Fad, LinkAttrs};

    use super::*;

    #[test]
    fn router_information_becomes_node_attributes() {
        let fad = |algorithm, unsupported| {
            let f = Fad {
                algorithm,
                priority: 7,
                include_any: vec![4],
                ..Fad::default()
            };
            let mut v = sr::encode_fad(&f);
            if unsupported {
                sr::put_tlv(&mut v, 5, &[0; 4]); // exclude SRLG
            }
            v
        };
        let mut body = Vec::new();
        sr::put_tlv(&mut body, TLV_RI_HOSTNAME, b"r1");
        assert_eq!(router_info(&body), [LsAttr::NodeName("r1".into())]);
        sr::encode_sr_tlvs(&mut body, (16000, 8000), &[128], &[]);
        sr::put_tlv(&mut body, sr::TLV_RI_FAD, &fad(128, false));
        sr::put_tlv(&mut body, sr::TLV_RI_FAD, &fad(129, true));
        assert_eq!(
            router_info(&body)[1..],
            [
                LsAttr::SrCapabilities {
                    flags: 0,
                    ranges: vec![(8000, LsSid::Label(16000))],
                },
                LsAttr::SrAlgorithms(vec![0, 128]),
                LsAttr::FlexAlgoDefinition {
                    algorithm: 128,
                    metric_type: 0,
                    calc_type: 0,
                    priority: 7,
                    exclude: vec![],
                    include_any: vec![4],
                    include_all: vec![],
                    flags: vec![],
                },
            ]
        );
    }

    #[test]
    fn link_and_prefix_sub_tlvs_in_both_dialects() {
        for d in [sr::V2, sr::V3] {
            let mut sub = sr::encode_asla(
                d,
                &LinkAttrs {
                    admin_groups: vec![2],
                    te_metric: Some(8),
                    delay: Some((1, 2)),
                },
            );
            // A mask length outside 0, 4 and 8, and masks past the end.
            sr::put_tlv(&mut sub, d.asla, &[3, 0, 0, 0, 1, 1, 1, 1]);
            sr::put_tlv(&mut sub, d.asla, &[4, 4, 0, 0, 1, 1, 1, 1]);
            sub.extend(sr::encode_adj_sid(d, 24001, 3, false, None));
            let n = std::net::Ipv4Addr::new(2, 2, 2, 2);
            sub.extend(sr::encode_adj_sid(d, 24002, 0, true, Some(n)));
            let got = link(d, &sub);
            assert_eq!(
                got[0],
                LsAttr::AppSpecific {
                    sabm: vec![0x10, 0, 0, 0],
                    udabm: vec![],
                    attrs: vec![
                        LsAttr::ExtAdminGroup(vec![2]),
                        LsAttr::TeMetric(8),
                        LsAttr::MinMaxDelay(1, 2)
                    ],
                }
            );
            assert!(matches!(
                &got[1..],
                [
                    LsAttr::AdjSid { weight: 3, sid: LsSid::Label(24001), .. },
                    LsAttr::LanAdjSid { neighbor, sid: LsSid::Label(24002), .. }
                ] if *neighbor == [2, 2, 2, 2]
            ));

            let mut sub = sr::encode_prefix_sid(d, 128, 5, true, false);
            let t = if d == sr::V2 {
                SUB_FAPM_V2
            } else {
                SUB_FAPM_V3
            };
            sr::put_tlv(&mut sub, t, &[128, 0x80, 0, 0, 0, 0, 0, 9]);
            assert_eq!(
                prefix(d, &sub),
                [
                    LsAttr::PrefixSid {
                        flags: 0x40,
                        algorithm: 128,
                        sid: LsSid::Index(5),
                    },
                    LsAttr::FlexAlgoPrefixMetric {
                        algorithm: 128,
                        flags: 0x80,
                        metric: 9,
                    },
                ]
            );
        }
    }
}
