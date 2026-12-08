//! RFC 8277 labeled unicast (SAFI 4) NLRI, one label only (#1819).
//!
//! NLRI: `length(1, bits) | label(3 octets: label<<4 | S) | prefix`. A label
//! without S=1 (a stack) is malformed: the Multiple Labels capability is not
//! advertised. A withdrawal carries the Compatibility field 0x800000 when
//! sent; any value is accepted. ADD-PATH is refused for SAFI 4 at commit, so
//! no Path Identifier ever precedes an NLRI here. Any parse failure is
//! `MalformedUpdate` (a session reset).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use crate::message::{WireError, AFI_IPV4, AFI_IPV6};

/// RFC 8277 section 2.4: the Compatibility field of a withdrawal.
const WITHDRAW_LABEL: u32 = 0x80_0000;
const LABEL_BITS: usize = 24;
/// RFC 3032 implicit null: what a locally originated route is sent with.
pub const IMPLICIT_NULL: u32 = 3;

/// One labeled-unicast route: `label` is 0 in a withdrawal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LabeledNlri {
    pub label: u32,
    pub prefix: IpNet,
}

fn decode_one(afi: u16, data: &[u8], withdrawal: bool) -> Result<(LabeledNlri, usize), WireError> {
    let max_bits = match afi {
        AFI_IPV4 => 32,
        AFI_IPV6 => 128,
        _ => return Err(WireError::MalformedUpdate),
    };
    let bits = usize::from(*data.first().ok_or(WireError::MalformedUpdate)?);
    let total = 1 + bits.div_ceil(8);
    let body = data.get(1..total).ok_or(WireError::MalformedUpdate)?;
    let prefix_bits = bits
        .checked_sub(LABEL_BITS)
        .ok_or(WireError::MalformedUpdate)?;
    if prefix_bits > max_bits {
        return Err(WireError::MalformedUpdate);
    }
    let raw = u32::from_be_bytes([0, body[0], body[1], body[2]]);
    if !withdrawal && raw & 1 == 0 {
        return Err(WireError::MalformedUpdate);
    }
    let mut octets = [0u8; 16];
    let n = prefix_bits.div_ceil(8);
    octets[..n].copy_from_slice(&body[3..3 + n]);
    let addr: IpAddr = if afi == AFI_IPV4 {
        Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]).into()
    } else {
        Ipv6Addr::from(octets).into()
    };
    let prefix = IpNet::new(addr, u8::try_from(prefix_bits).unwrap())
        .map_err(|_| WireError::MalformedUpdate)?
        .trunc();
    let label = if withdrawal { 0 } else { raw >> 4 };
    Ok((LabeledNlri { label, prefix }, total))
}

fn decode_all(afi: u16, mut data: &[u8], withdrawal: bool) -> Result<Vec<LabeledNlri>, WireError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (n, used) = decode_one(afi, data, withdrawal)?;
        out.push(n);
        data = &data[used..];
    }
    Ok(out)
}

/// A run of announced SAFI 4 NLRIs.
///
/// # Errors
/// `MalformedUpdate` for an AFI other than 1/2, a length that does not cover
/// the label, a missing S=1, a prefix longer than the AFI allows, or
/// truncated octets.
pub fn decode_reach(afi: u16, data: &[u8]) -> Result<Vec<LabeledNlri>, WireError> {
    decode_all(afi, data, false)
}

/// A run of withdrawn SAFI 4 NLRIs (the label field is ignored).
///
/// # Errors
/// As [`decode_reach`], without the S=1 rule.
pub fn decode_unreach(afi: u16, data: &[u8]) -> Result<Vec<LabeledNlri>, WireError> {
    decode_all(afi, data, true)
}

fn encode_one(n: &LabeledNlri, field: u32, out: &mut Vec<u8>) {
    let prefix_bits = usize::from(n.prefix.prefix_len());
    out.push(u8::try_from(LABEL_BITS + prefix_bits).unwrap());
    out.extend_from_slice(&field.to_be_bytes()[1..]);
    let take = prefix_bits.div_ceil(8);
    match n.prefix.trunc().addr() {
        IpAddr::V4(a) => out.extend_from_slice(&a.octets()[..take]),
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()[..take]),
    }
}

/// Appends announced NLRIs, each with its label and S=1.
pub fn encode_reach(nlris: &[LabeledNlri], out: &mut Vec<u8>) {
    for n in nlris {
        encode_one(n, ((n.label & 0xf_ffff) << 4) | 1, out);
    }
}

/// Appends withdrawn NLRIs with the 0x800000 Compatibility field.
pub fn encode_unreach(nlris: &[LabeledNlri], out: &mut Vec<u8>) {
    for n in nlris {
        encode_one(n, WITHDRAW_LABEL, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(label: u32, p: &str) -> LabeledNlri {
        LabeledNlri {
            label,
            prefix: p.parse().unwrap(),
        }
    }

    #[test]
    fn reach_and_unreach_round_trip() {
        let v4 = [
            n(3, "10.0.0.0/8"),
            n(1_048_575, "192.0.2.1/32"),
            n(16, "0.0.0.0/0"),
        ];
        let mut out = Vec::new();
        encode_reach(&v4, &mut out);
        assert_eq!(out[..5], [32, 0, 0, 0x31, 10]);
        assert_eq!(decode_reach(AFI_IPV4, &out).unwrap(), v4);
        let v6 = [n(1000, "2001:db8::/32")];
        let mut out = Vec::new();
        encode_reach(&v6, &mut out);
        assert_eq!(decode_reach(AFI_IPV6, &out).unwrap(), v6);
        let mut out = Vec::new();
        encode_unreach(&v6, &mut out);
        assert_eq!(out[1..4], [0x80, 0, 0]);
        assert_eq!(
            decode_unreach(AFI_IPV6, &out).unwrap(),
            [n(0, "2001:db8::/32")]
        );
    }

    #[test]
    fn malformed_nlris_are_refused() {
        let bad = |afi, b: &[u8]| decode_reach(afi, b).is_err();
        assert!(bad(AFI_IPV4, &[8, 0, 0, 0x31]), "length below the label");
        assert!(bad(AFI_IPV4, &[32, 0, 0, 0x30, 10]), "no S bit: a stack");
        assert!(
            bad(AFI_IPV4, &[24 + 33, 0, 0, 0x31, 1, 2, 3, 4, 5]),
            "too long"
        );
        assert!(bad(AFI_IPV4, &[40, 0, 0, 0x31, 10]), "truncated");
        assert!(bad(25, &[32, 0, 0, 0x31, 10]), "afi");
        assert_eq!(decode_reach(AFI_IPV4, &[]).unwrap(), [] as [LabeledNlri; 0]);
        // A withdrawal ignores S.
        assert!(decode_unreach(AFI_IPV4, &[32, 0, 0, 0, 10]).is_ok());
    }
}
