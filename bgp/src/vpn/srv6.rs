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
/// Bits of the label field of a VPN NLRI, the most a transposition moves.
const LABEL_BITS: u8 = 20;

/// A path with an `SRv6` L3 Service TLV that gives no usable SID (RFC 9252
/// sections 4 and 7): not eligible, and not an MPLS path either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

fn tlv(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(value);
}

/// The attribute announcing `sid` whole, not transposed (section 4 allows it).
#[must_use]
pub fn encode(sid: &Srv6Sid) -> RawAttribute {
    let mut structure = sid.structure().to_vec();
    structure.extend_from_slice(&[0, 0]); // transposition length and offset
    let mut info = vec![0]; // reserved
    info.extend_from_slice(&sid.sid.octets());
    info.push(0); // service SID flags
    info.extend_from_slice(&sid.behavior.to_be_bytes());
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

/// Walks `buf` as `type(1) length(2) value` TLVs; `None` when it does not end
/// with a whole one.
fn tlvs(mut buf: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (head, rest) = buf.split_first_chunk::<3>()?;
        let len = usize::from(u16::from_be_bytes([head[1], head[2]]));
        out.push((head[0], rest.get(..len)?));
        buf = &rest[len..];
    }
    Some(out)
}

/// Puts the function back in `sid` (section 4): the sender moved `len` bits
/// of it, at bit `offset`, to the most significant bits of the NLRI's label.
fn untranspose(sid: Ipv6Addr, len: u8, offset: u8, label: u32) -> Ipv6Addr {
    let bits = u128::from(label >> (LABEL_BITS - len));
    let mask = (1u128 << len) - 1;
    let shift = 128 - u32::from(offset) - u32::from(len);
    Ipv6Addr::from((u128::from(sid) & !(mask << shift)) | (bits << shift))
}

/// The first SID of one `SRv6` L3 Service TLV.
fn service_sid(service: &[u8], labels: &[u32]) -> Option<Srv6Sid> {
    let subs = tlvs(service.get(1..)?)?;
    let (_, info) = subs.into_iter().find(|(t, _)| *t == SUB_SID_INFORMATION)?;
    // reserved, SID (16), flags, behavior (2), reserved
    let octets: [u8; 16] = info.get(1..17)?.try_into().ok()?;
    let mut s = Srv6Sid {
        sid: Ipv6Addr::from(octets),
        block_len: 0,
        node_len: 0,
        function_len: 0,
        argument_len: 0,
        behavior: u16::from_be_bytes(info.get(18..20)?.try_into().ok()?),
    };
    let Some((_, st)) = tlvs(info.get(21..)?)?
        .into_iter()
        .find(|(t, _)| *t == SUBSUB_SID_STRUCTURE)
    else {
        return Some(s);
    };
    let &[block, node, function, argument, len, offset, ..] = st else {
        return None;
    };
    let total: u16 = st[..4].iter().map(|&b| u16::from(b)).sum();
    if total > 128 {
        return None;
    }
    (s.block_len, s.node_len, s.function_len, s.argument_len) = (block, node, function, argument);
    if len > 0 {
        if len > LABEL_BITS || u16::from(len) + u16::from(offset) > total {
            return None;
        }
        s.sid = untranspose(s.sid, len, offset, *labels.first()?);
    }
    Some(s)
}

/// The first `SRv6` SID of a Prefix-SID attribute among `attrs`, with its
/// structure (zeros when the sender gave none). `labels` are the NLRI's: a
/// sender can put the function there and only the locator in the attribute.
/// Any behavior counts: the ingress sends to the SID and does not read it.
///
/// # Errors
/// [`Malformed`] when the path is an `SRv6` one without a usable SID.
pub fn decode(attrs: &[RawAttribute], labels: &[u32]) -> Result<Option<Srv6Sid>, Malformed> {
    let Some(a) = attrs.iter().find(|a| a.attr_type == ATTR_PREFIX_SID) else {
        return Ok(None);
    };
    match tlvs(&a.value)
        .ok_or(Malformed)?
        .into_iter()
        .find(|(t, _)| *t == TLV_SRV6_L3_SERVICE)
    {
        // Another use of the attribute (RFC 8669 label index).
        None => Ok(None),
        Some((_, service)) => service_sid(service, labels).map(Some).ok_or(Malformed),
    }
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
            behavior: 20,
        }
    }

    #[test]
    fn round_trips() {
        let a = encode(&sid());
        assert_eq!((a.flags, a.attr_type), (0xC0, 40));
        assert_eq!(decode(&[a], &[3]), Ok(Some(sid())));
        let usid = Srv6Sid {
            behavior: 64,
            ..sid()
        };
        assert_eq!(decode(&[encode(&usid)], &[3]), Ok(Some(usid)));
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

    fn raw(value: &[u8]) -> RawAttribute {
        RawAttribute {
            flags: 0xC0,
            attr_type: 40,
            value: Bytes::copy_from_slice(value),
        }
    }

    /// What FRR 10 sends for a uDT46 of the locator `fc00:0:b::/48`: the
    /// locator as the SID, 16 function bits at bit 48 in the label.
    fn frr(structure: [u8; 6]) -> RawAttribute {
        let mut v = vec![5, 0, 34, 0, 1, 0, 30, 0];
        v.extend_from_slice(&"fc00:0:b::".parse::<Ipv6Addr>().unwrap().octets());
        v.extend_from_slice(&[0, 0, 64, 0, 1, 0, 6]);
        v.extend_from_slice(&structure);
        raw(&v)
    }

    #[test]
    fn a_transposed_function_comes_back_from_the_label() {
        let a = frr([32, 16, 16, 0, 16, 48]);
        let got = decode(std::slice::from_ref(&a), &[0xE001 << 4])
            .unwrap()
            .unwrap();
        assert_eq!(got.sid.to_string(), "fc00:0:b:e001::");
        assert_eq!((got.behavior, got.structure()), (64, [32, 16, 16, 0]));
        assert_eq!(decode(&[a], &[]), Err(Malformed), "no label to read");
        // Nothing transposed: the SID stands as it is, whatever the label.
        let whole = decode(&[frr([32, 16, 16, 0, 0, 0])], &[0xE0010]);
        assert_eq!(whole.unwrap().unwrap().sid.to_string(), "fc00:0:b::");
        // The whole label field, at the end of the address.
        let sid = untranspose("::ffff:ffff".parse().unwrap(), 20, 108, 0x12345);
        assert_eq!(sid.to_string(), "::fff1:2345");
    }

    #[test]
    fn lengths_rfc_9252_forbids_make_the_path_malformed() {
        for structure in [
            [32, 16, 16, 0, 21, 43], // more bits than the label has
            [32, 16, 16, 0, 16, 49], // past the structure
            [64, 64, 16, 0, 0, 0],   // more than 128 bits
        ] {
            assert_eq!(decode(&[frr(structure)], &[16]), Err(Malformed));
        }
    }

    #[test]
    fn junk_is_malformed_and_another_tlv_is_not_srv6() {
        assert_eq!(decode(&[], &[]), Ok(None));
        assert_eq!(decode(&[raw(&[7, 0, 1, 0])], &[]), Ok(None));
        for junk in [
            &[5, 0, 9, 0][..],         // truncated service TLV
            &[5, 0, 1],                // truncated header
            &[5, 0, 0],                // no reserved byte
            &[5, 0, 1, 0],             // no SID information
            &[5, 0, 5, 0, 1, 0, 1, 0], // short SID information
            &[5, 0, 4, 0, 1, 0, 9],    // truncated SID information
        ] {
            assert_eq!(decode(&[raw(junk)], &[]), Err(Malformed), "{junk:?}");
        }
        // No structure: zeros. A short one: malformed.
        let mut v = vec![5, 0, 25, 0, 1, 0, 21, 0];
        v.extend_from_slice(&[0xfc; 16]);
        v.extend_from_slice(&[0, 0, 19, 0]);
        let got = decode(&[raw(&v)], &[]).unwrap().unwrap();
        assert_eq!((got.behavior, got.structure()), (19, [0; 4]));
        v[2] += 5;
        v[6] += 5;
        v.extend_from_slice(&[1, 0, 2, 32, 16]);
        assert_eq!(decode(&[raw(&v)], &[]), Err(Malformed));
    }
}
