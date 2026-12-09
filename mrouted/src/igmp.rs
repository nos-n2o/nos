//! IGMP v1/v2/v3 codec (RFC 1112, RFC 2236, RFC 3376 section 4). Pure: no
//! socket here. The router state is in `membership`.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::membership::{
    decode_code8, decode_records, decode_sources, encode_code8, opt_group, DecodeError, Message,
    Query, Report,
};

/// Decode one IGMP message. `msg` starts at the IGMP header (the caller
/// removes the IP header). The checksum is verified. A query of 8 bytes is
/// IGMP v1 (Max Resp Code 0) or IGMP v2; a query of 12 bytes or more is
/// IGMP v3 (RFC 3376 7.1).
pub fn decode(msg: &[u8]) -> Result<Message, DecodeError> {
    if msg.len() < 8 {
        return Err(DecodeError::Truncated);
    }
    if checksum(msg) != 0 {
        return Err(DecodeError::BadChecksum);
    }
    let group = IpAddr::from([msg[4], msg[5], msg[6], msg[7]]);
    let report = match msg[0] {
        0x11 => return decode_query(msg, group).map(Message::Query),
        0x12 => Report::Join { group, version: 1 },
        0x16 => Report::Join { group, version: 2 },
        0x17 => Report::Leave { group },
        0x22 => {
            let n = usize::from(u16::from_be_bytes([msg[6], msg[7]]));
            Report::V3(decode_records(msg, 8, n, 4)?)
        }
        t => return Err(DecodeError::Unknown(t)),
    };
    Ok(Message::Report(report))
}

fn decode_query(msg: &[u8], group: IpAddr) -> Result<Query, DecodeError> {
    let mut q = Query {
        version: if msg[1] == 0 { 1 } else { 2 },
        group: opt_group(group),
        sources: Vec::new(),
        max_resp: Duration::from_millis(u64::from(msg[1]) * 100),
        s_flag: false,
        qrv: 0,
        qqi: Duration::ZERO,
    };
    match msg.len() {
        8 => Ok(q),
        // RFC 3376 7.1: a query of 9 to 11 bytes is ignored.
        9..=11 => Err(DecodeError::Invalid("query length")),
        _ => {
            let n = usize::from(u16::from_be_bytes([msg[10], msg[11]]));
            q.version = 3;
            q.sources = decode_sources(msg, 12, n, 4)?;
            q.max_resp = Duration::from_millis(u64::from(decode_code8(msg[1])) * 100);
            q.s_flag = msg[8] & 0x08 != 0;
            q.qrv = msg[8] & 0x07;
            q.qqi = Duration::from_secs(u64::from(decode_code8(msg[9])));
            Ok(q)
        }
    }
}

/// Encode a query. Version 3: IGMP v3 (12 + 4n bytes), else IGMP v2 (8 bytes;
/// version 1 sends Max Resp Code 0). The checksum is set. Max Resp Code and
/// QQIC use the floating-point format at 128 and above (RFC 3376 4.1.1, 4.1.7).
// ponytail: no split of a source list that does not fit the MTU (RFC 3376 4.1.8).
pub fn encode_query(q: &Query) -> Vec<u8> {
    let tenths = u32::try_from(q.max_resp.as_millis() / 100).unwrap_or(u32::MAX);
    let group = match q.group {
        Some(IpAddr::V4(g)) => g.octets(),
        _ => [0; 4],
    };
    let mut m = vec![0x11, 0, 0, 0];
    m.extend_from_slice(&group);
    if q.version >= 3 {
        m[1] = encode_code8(tenths);
        let sources: Vec<[u8; 4]> = q
            .sources
            .iter()
            .filter_map(|s| match s {
                IpAddr::V4(a) => Some(a.octets()),
                IpAddr::V6(_) => None,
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
    } else if q.version == 2 {
        m[1] = u8::try_from(tenths).unwrap_or(u8::MAX);
    }
    let c = checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

/// The Internet checksum (RFC 1071). Over a message that carries a correct
/// checksum, the result is 0.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // `sum` is at most 0xffff here.
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Split an IPv4 packet: the payload, the source, the destination and the
/// TTL. `None` when it is not IPv4 or the header or total length is wrong.
pub fn strip_ip_header(packet: &[u8]) -> Option<(&[u8], Ipv4Addr, Ipv4Addr, u8)> {
    let first = *packet.first()?;
    let ihl = usize::from(first & 0x0f) * 4;
    let len = packet.get(2..4)?;
    let total = usize::from(u16::from_be_bytes([len[0], len[1]]));
    if first >> 4 != 4 || ihl < 20 || total < ihl || total > packet.len() {
        return None;
    }
    let ip = |o: usize| Ipv4Addr::new(packet[o], packet[o + 1], packet[o + 2], packet[o + 3]);
    Some((&packet[ihl..total], ip(12), ip(16), packet[8]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{GroupRecord, RecordKind};

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn with_checksum(mut m: Vec<u8>) -> Vec<u8> {
        m[2] = 0;
        m[3] = 0;
        let c = checksum(&m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        m
    }

    fn query(version: u8, group: Option<&str>, sources: &[&str]) -> Query {
        Query {
            version,
            group: group.map(v4),
            sources: sources.iter().map(|s| v4(s)).collect(),
            max_resp: Duration::from_secs(10),
            s_flag: false,
            qrv: 0,
            qqi: Duration::ZERO,
        }
    }

    #[test]
    fn v2_queries_round_trip() {
        for q in [query(2, None, &[]), query(2, Some("239.1.1.1"), &[])] {
            let m = encode_query(&q);
            assert_eq!(m.len(), 8);
            assert_eq!(decode(&m), Ok(Message::Query(q)));
        }
    }

    #[test]
    fn v1_query_has_code_zero() {
        let m = encode_query(&query(1, None, &[]));
        let mut q = query(1, None, &[]);
        q.max_resp = Duration::ZERO;
        assert_eq!(decode(&m), Ok(Message::Query(q)));
    }

    #[test]
    fn v3_query_round_trips() {
        let mut q = query(3, Some("239.1.1.1"), &["10.0.0.1", "10.0.0.2"]);
        q.max_resp = Duration::from_millis(25_600);
        q.s_flag = true;
        q.qrv = 2;
        q.qqi = Duration::from_secs(125);
        let mut with_v6 = q.clone();
        with_v6.sources.push(v4("::1"));
        let m = encode_query(&with_v6);
        assert_eq!(m.len(), 20);
        assert_eq!(decode(&m), Ok(Message::Query(q)));
    }

    #[test]
    fn code8_boundaries() {
        assert_eq!(encode_code8(127), 127);
        assert_eq!(decode_code8(127), 127);
        assert_eq!(encode_code8(128), 0x80);
        assert_eq!(decode_code8(0x80), 128);
        assert_eq!(decode_code8(0xff), 31_744);
        assert_eq!(encode_code8(31_744), 0xff);
        assert_eq!(encode_code8(1_000_000), 0xff);
        assert_eq!(decode_code8(encode_code8(1000)), 992);
    }

    #[test]
    fn v1_v2_reports_and_leave() {
        let g = [239, 1, 1, 1];
        let msg = |t: u8| with_checksum([vec![t, 0, 0, 0], g.to_vec()].concat());
        let group = v4("239.1.1.1");
        assert_eq!(
            decode(&msg(0x12)),
            Ok(Message::Report(Report::Join { group, version: 1 }))
        );
        assert_eq!(
            decode(&msg(0x16)),
            Ok(Message::Report(Report::Join { group, version: 2 }))
        );
        assert_eq!(
            decode(&msg(0x17)),
            Ok(Message::Report(Report::Leave { group }))
        );
        assert_eq!(decode(&msg(0x99)), Err(DecodeError::Unknown(0x99)));
    }

    fn v3_report(records: &[u8], n: u8) -> Vec<u8> {
        with_checksum([vec![0x22, 0, 0, 0, 0, 0, 0, n], records.to_vec()].concat())
    }

    #[test]
    fn v3_report_skips_unknown_records_and_aux_data() {
        let records = [
            vec![1, 1, 0, 1, 239, 1, 1, 1, 10, 0, 0, 1, 9, 9, 9, 9], // IS_IN, 1 aux word
            vec![9, 0, 0, 0, 239, 1, 1, 2],                          // unknown type
            vec![6, 0, 0, 0, 239, 1, 1, 3],                          // BLOCK
        ]
        .concat();
        let want = vec![
            GroupRecord {
                kind: RecordKind::IsInclude,
                group: v4("239.1.1.1"),
                sources: vec![v4("10.0.0.1")],
            },
            GroupRecord {
                kind: RecordKind::BlockOld,
                group: v4("239.1.1.3"),
                sources: vec![],
            },
        ];
        assert_eq!(
            decode(&v3_report(&records, 3)),
            Ok(Message::Report(Report::V3(want)))
        );
        for code in 2..=5 {
            let r = decode(&v3_report(&[code, 0, 0, 0, 239, 1, 1, 1], 1));
            let one = |m: Message| matches!(m, Message::Report(Report::V3(v)) if v.len() == 1);
            assert_eq!(r.map(one), Ok(true));
        }
    }

    #[test]
    fn errors() {
        assert_eq!(decode(&[0x11; 7]), Err(DecodeError::Truncated));
        let mut bad = encode_query(&query(2, None, &[]));
        bad[2] ^= 1;
        assert_eq!(decode(&bad), Err(DecodeError::BadChecksum));
        let short = with_checksum(vec![0x11, 100, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(decode(&short), Err(DecodeError::Invalid("query length")));
        let mut srcs = encode_query(&query(3, None, &["10.0.0.1"]));
        srcs[11] = 2;
        assert_eq!(decode(&with_checksum(srcs)), Err(DecodeError::Truncated));
        // Record header, source list and aux data past the end.
        assert_eq!(
            decode(&v3_report(&[1, 0, 0, 0], 1)),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            decode(&v3_report(&[1, 0, 0, 1, 239, 1, 1, 1], 1)),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            decode(&v3_report(&[1, 1, 0, 0, 239, 1, 1, 1], 1)),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn checksum_of_odd_length() {
        assert_eq!(checksum(&[0xff, 0xff, 0x01]), !0x0100);
        assert_eq!(checksum(&[]), 0xffff);
    }

    fn ip_packet(ihl: u8, total: u16, extra: usize) -> Vec<u8> {
        let mut p = vec![0x40 | ihl, 0];
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 1, 2, 0, 0, 10, 0, 0, 1, 224, 0, 0, 1]);
        p.resize(usize::from(ihl) * 4 + extra, 0xab);
        p
    }

    #[test]
    fn strip_ip_header_cases() {
        let p = ip_packet(6, 32, 8);
        let (body, src, dst, ttl) = strip_ip_header(&p).unwrap();
        assert_eq!(
            (body, src, dst, ttl),
            (
                &[0xab; 8][..],
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(224, 0, 0, 1),
                1
            )
        );
        // Trailing bytes after the total length are not payload.
        assert_eq!(strip_ip_header(&ip_packet(5, 24, 8)).unwrap().0.len(), 4);
        let mut v6 = ip_packet(5, 28, 8);
        v6[0] = 0x65;
        for bad in [
            vec![],
            vec![0x45, 0, 0],
            v6,
            ip_packet(4, 28, 12),
            ip_packet(5, 19, 8),
            ip_packet(5, 29, 8),
        ] {
            assert_eq!(strip_ip_header(&bad), None);
        }
    }
}
