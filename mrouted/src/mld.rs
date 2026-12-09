//! MLD v1/v2 codec (RFC 2710, RFC 3810 section 5). Pure: no socket here.
//! The router state is in `membership`.

use std::net::IpAddr;
use std::time::Duration;

use crate::membership::{
    addr, decode_code8, decode_records, decode_sources, encode_code8, opt_group, DecodeError,
    Message, Query, Report,
};

/// Decode one MLD message. `msg` starts at the `ICMPv6` header. The kernel
/// checks the `ICMPv6` checksum, so this does not. Types: 130 (query: 24 bytes
/// is MLD v1, 28 or more is MLD v2), 131 (report), 132 (done), 143 (MLD v2 report).
pub fn decode(msg: &[u8]) -> Result<Message, DecodeError> {
    let Some(&kind) = msg.first() else {
        return Err(DecodeError::Truncated);
    };
    let group = || msg.get(8..24).map(addr).ok_or(DecodeError::Truncated);
    let report = match kind {
        130 => return decode_query(msg, group()?).map(Message::Query),
        131 => Report::Join {
            group: group()?,
            version: 1,
        },
        132 => Report::Leave { group: group()? },
        143 => {
            let n = msg.get(6..8).ok_or(DecodeError::Truncated)?;
            let n = usize::from(u16::from_be_bytes([n[0], n[1]]));
            Report::V3(decode_records(msg, 8, n, 16)?)
        }
        t => return Err(DecodeError::Unknown(t)),
    };
    Ok(Message::Report(report))
}

fn decode_query(msg: &[u8], group: IpAddr) -> Result<Query, DecodeError> {
    let code = u16::from_be_bytes([msg[4], msg[5]]);
    let mut q = Query {
        version: 1,
        group: opt_group(group),
        sources: Vec::new(),
        max_resp: Duration::from_millis(u64::from(code)),
        s_flag: false,
        qrv: 0,
        qqi: Duration::ZERO,
    };
    match msg.len() {
        24 => Ok(q),
        // RFC 3810 8.1: a query of 25 to 27 bytes is ignored.
        25..=27 => Err(DecodeError::Invalid("query length")),
        _ => {
            let n = usize::from(u16::from_be_bytes([msg[26], msg[27]]));
            q.version = 2;
            q.sources = decode_sources(msg, 28, n, 16)?;
            q.max_resp = Duration::from_millis(u64::from(decode_code16(code)));
            q.s_flag = msg[24] & 0x08 != 0;
            q.qrv = msg[24] & 0x07;
            q.qqi = Duration::from_secs(u64::from(decode_code8(msg[25])));
            Ok(q)
        }
    }
}

/// The value of a Maximum Response Code in ms (RFC 3810 5.1.3).
fn decode_code16(code: u16) -> u32 {
    if code < 0x8000 {
        return u32::from(code);
    }
    (u32::from(code & 0x0fff) | 0x1000) << (((code >> 12) & 7) + 3)
}

/// The Maximum Response Code of `ms`: exact below 32768, else the
/// floating-point format (rounded down, at most 8387584).
fn encode_code16(ms: u32) -> u16 {
    if let Ok(c @ 0..0x8000) = u16::try_from(ms) {
        return c;
    }
    for exp in 0..8u16 {
        let mant = ms >> (exp + 3);
        if mant < 0x2000 {
            // `mant` is 0x1000..=0x1fff here: the low 12 bits only.
            return 0x8000 | (exp << 12) | u16::try_from(mant & 0x0fff).unwrap_or(0);
        }
    }
    0xffff
}

/// Encode a query. Version 2: MLD v2 (28 + 16n bytes), else MLD v1 (24 bytes).
/// The checksum is 0: the kernel sets it on a raw `ICMPv6` socket.
// ponytail: no split of a source list that does not fit the MTU (RFC 3810 5.1.10).
pub fn encode_query(q: &Query) -> Vec<u8> {
    let ms = u32::try_from(q.max_resp.as_millis()).unwrap_or(u32::MAX);
    let group = match q.group {
        Some(IpAddr::V6(g)) => g.octets(),
        _ => [0; 16],
    };
    let code = if q.version >= 2 {
        encode_code16(ms)
    } else {
        u16::try_from(ms).unwrap_or(u16::MAX)
    };
    let mut m = vec![130, 0, 0, 0];
    m.extend_from_slice(&code.to_be_bytes());
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&group);
    if q.version >= 2 {
        let sources: Vec<[u8; 16]> = q
            .sources
            .iter()
            .filter_map(|s| match s {
                IpAddr::V6(a) => Some(a.octets()),
                IpAddr::V4(_) => None,
            })
            .collect();
        let qqi = u32::try_from(q.qqi.as_secs()).unwrap_or(u32::MAX);
        m.push(u8::from(q.s_flag) << 3 | (q.qrv & 0x07));
        m.push(encode_code8(qqi));
        m.extend_from_slice(
            &u16::try_from(sources.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        m.extend(sources.iter().flatten());
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{GroupRecord, RecordKind};

    fn v6(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn query(version: u8, group: Option<&str>, sources: &[&str]) -> Query {
        Query {
            version,
            group: group.map(v6),
            sources: sources.iter().map(|s| v6(s)).collect(),
            max_resp: Duration::from_secs(10),
            s_flag: false,
            qrv: 0,
            qqi: Duration::ZERO,
        }
    }

    #[test]
    fn v1_queries_round_trip() {
        for q in [query(1, None, &[]), query(1, Some("ff05::1"), &[])] {
            let m = encode_query(&q);
            assert_eq!(m.len(), 24);
            assert_eq!(decode(&m), Ok(Message::Query(q)));
        }
        let mut long = query(1, None, &[]);
        long.max_resp = Duration::from_secs(100);
        assert_eq!(encode_query(&long)[4..6], [0xff, 0xff]);
    }

    #[test]
    fn v2_query_round_trips() {
        let mut q = query(2, Some("ff05::1"), &["2001:db8::1", "2001:db8::2"]);
        q.max_resp = Duration::from_millis(32_768);
        q.s_flag = true;
        q.qrv = 3;
        q.qqi = Duration::from_secs(60);
        let mut with_v4 = q.clone();
        with_v4.sources.push(v6("10.0.0.1"));
        let m = encode_query(&with_v4);
        assert_eq!(m.len(), 28 + 32);
        assert_eq!(decode(&m), Ok(Message::Query(q)));
    }

    #[test]
    fn code16_boundaries() {
        assert_eq!(encode_code16(32_767), 32_767);
        assert_eq!(decode_code16(32_767), 32_767);
        assert_eq!(encode_code16(32_768), 0x8000);
        assert_eq!(decode_code16(0x8000), 32_768);
        assert_eq!(decode_code16(0xffff), 8_387_584);
        assert_eq!(encode_code16(8_387_584), 0xffff);
        assert_eq!(encode_code16(u32::MAX), 0xffff);
    }

    fn with_group(kind: u8) -> Vec<u8> {
        let mut m = vec![kind, 0, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&v6_octets("ff05::1"));
        m
    }

    fn v6_octets(s: &str) -> [u8; 16] {
        s.parse::<std::net::Ipv6Addr>().unwrap().octets()
    }

    #[test]
    fn v1_report_and_done() {
        let group = v6("ff05::1");
        assert_eq!(
            decode(&with_group(131)),
            Ok(Message::Report(Report::Join { group, version: 1 }))
        );
        assert_eq!(
            decode(&with_group(132)),
            Ok(Message::Report(Report::Leave { group }))
        );
    }

    #[test]
    fn v2_report() {
        let mut m = vec![143, 0, 0, 0, 0, 0, 0, 2];
        m.extend_from_slice(&[4, 0, 0, 1]);
        m.extend_from_slice(&v6_octets("ff05::1"));
        m.extend_from_slice(&v6_octets("2001:db8::1"));
        m.extend_from_slice(&[7, 0, 0, 0]);
        m.extend_from_slice(&v6_octets("ff05::2"));
        let want = vec![GroupRecord {
            kind: RecordKind::ToExclude,
            group: v6("ff05::1"),
            sources: vec![v6("2001:db8::1")],
        }];
        assert_eq!(decode(&m), Ok(Message::Report(Report::V3(want))));
    }

    #[test]
    fn errors() {
        assert_eq!(decode(&[]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[130; 23]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[131; 23]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[132; 23]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[143; 7]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[1; 24]), Err(DecodeError::Unknown(1)));
        let mut short = with_group(130);
        short.extend_from_slice(&[0, 0]);
        assert_eq!(decode(&short), Err(DecodeError::Invalid("query length")));
        let mut srcs = encode_query(&query(2, None, &["2001:db8::1"]));
        srcs[27] = 2;
        assert_eq!(decode(&srcs), Err(DecodeError::Truncated));
        assert_eq!(
            decode(&[143, 0, 0, 0, 0, 0, 0, 1, 1, 0]),
            Err(DecodeError::Truncated)
        );
    }
}
