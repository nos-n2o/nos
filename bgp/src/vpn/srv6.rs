//! The BGP Prefix-SID attribute (type 40) carrying an `SRv6` L3 Service TLV
//! (RFC 9252 section 2, #1862). It is optional transitive, so it travels in
//! `PathAttributes.unknown` like any attribute this daemon does not act on in
//! transit; this module builds it for an export and reads it from an import.

use std::net::Ipv6Addr;

use bytes::Bytes;
use nos_proto::Srv6Sid;

use crate::message::RawAttribute;

/// `BGP Prefix-SID` attribute type (RFC 8669).
pub const ATTR_PREFIX_SID: u8 = 40;
/// Optional + transitive.
const FLAGS: u8 = 0xC0;
const TLV_SRV6_L3_SERVICE: u8 = 5;
const SUB_SID_INFORMATION: u8 = 1;
const SUBSUB_SID_STRUCTURE: u8 = 1;
/// `End.DT46` (IANA `SRv6` Endpoint Behaviors).
const BEHAVIOR_END_DT46: u16 = 20;

fn tlv(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(value);
}

/// The attribute announcing `sid` as an End.DT46 service SID, not transposed.
#[must_use]
pub fn encode(sid: &Srv6Sid) -> RawAttribute {
    let mut structure = Vec::new();
    structure.extend_from_slice(&[
        sid.block_len,
        sid.node_len,
        sid.function_len,
        sid.argument_len,
    ]);
    structure.extend_from_slice(&[0, 0]); // transposition length and offset
    let mut info = vec![0]; // reserved
    info.extend_from_slice(&sid.sid.octets());
    info.push(0); // service SID flags
    info.extend_from_slice(&BEHAVIOR_END_DT46.to_be_bytes());
    info.push(0); // reserved
    tlv(&mut info, SUBSUB_SID_STRUCTURE, &structure);
    let mut service = vec![0]; // reserved
    tlv(&mut service, SUB_SID_INFORMATION, &info);
    let mut value = Vec::new();
    tlv(&mut value, TLV_SRV6_L3_SERVICE, &service);
    RawAttribute {
        flags: FLAGS,
        attr_type: ATTR_PREFIX_SID,
        value: Bytes::from(value),
    }
}

/// Walks `buf` as `type(1) length(2) value` TLVs.
fn tlvs(mut buf: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 3 {
        let len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
        let Some(v) = buf.get(3..3 + len) else { break };
        out.push((buf[0], v));
        buf = &buf[3 + len..];
    }
    out
}

/// The first `SRv6` SID of a Prefix-SID attribute among `attrs`, with its
/// structure (zeros when the sender gave none).
#[must_use]
pub fn decode(attrs: &[RawAttribute]) -> Option<Srv6Sid> {
    let a = attrs.iter().find(|a| a.attr_type == ATTR_PREFIX_SID)?;
    for (kind, service) in tlvs(&a.value) {
        if kind != TLV_SRV6_L3_SERVICE || service.is_empty() {
            continue;
        }
        for (sub, info) in tlvs(&service[1..]) {
            // reserved, SID (16), flags, behavior (2), reserved
            if sub != SUB_SID_INFORMATION || info.len() < 21 {
                continue;
            }
            let o: [u8; 16] = info[1..17].try_into().ok()?;
            let mut s = Srv6Sid {
                sid: Ipv6Addr::from(o),
                block_len: 0,
                node_len: 0,
                function_len: 0,
                argument_len: 0,
            };
            if let Some((_, st)) = tlvs(&info[21..])
                .into_iter()
                .find(|(k, v)| *k == SUBSUB_SID_STRUCTURE && v.len() >= 4)
            {
                (s.block_len, s.node_len, s.function_len, s.argument_len) =
                    (st[0], st[1], st[2], st[3]);
            }
            return Some(s);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid() -> Srv6Sid {
        Srv6Sid {
            sid: "fc00:0:1:3e8::".parse().unwrap(),
            block_len: 32,
            node_len: 16,
            function_len: 16,
            argument_len: 0,
        }
    }

    #[test]
    fn round_trips() {
        let a = encode(&sid());
        assert_eq!((a.flags, a.attr_type), (0xC0, 40));
        assert_eq!(decode(&[a]), Some(sid()));
    }

    #[test]
    fn layout_matches_rfc_9252() {
        let v = encode(&sid()).value;
        // TLV 5, length 1+3+30+... : service reserved, sub-TLV 1 of length 30
        assert_eq!(v[0], 5);
        assert_eq!(v[3], 0, "reserved");
        assert_eq!(v[4], 1, "SID information");
        assert_eq!(u16::from_be_bytes([v[5], v[6]]), 30);
        assert_eq!(&v[8..24], &sid().sid.octets());
        assert_eq!(u16::from_be_bytes([v[25], v[26]]), 20, "End.DT46");
        assert_eq!(v[28], 1, "SID structure");
        assert_eq!(&v[31..35], &[32, 16, 16, 0]);
    }

    #[test]
    fn junk_decodes_to_nothing() {
        let junk = |value: &[u8]| RawAttribute {
            flags: 0xC0,
            attr_type: 40,
            value: Bytes::copy_from_slice(value),
        };
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[junk(&[5, 0, 9, 0])]), None);
        assert_eq!(decode(&[junk(&[7, 0, 1, 0])]), None);
        assert_eq!(decode(&[junk(&[5, 0, 4, 0, 1, 0, 0])]), None);
    }
}
