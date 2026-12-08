//! DNS wire codec (RFC 1035, RFC 6891 OPT): pure, bounded, never panics.
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "wire offsets and lengths are bounded by the packet and by valid_name"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
/// EDNS0 payload size we advertise (RFC 6891, DNS flag day 2020).
pub const EDNS_PAYLOAD: u16 = 1232;
const MAX_NAME: usize = 253;
const MAX_JUMPS: usize = 16;
const MAX_CNAME: usize = 8;

/// Why a lookup failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    #[error("NXDOMAIN")]
    NxDomain,
    #[error("SERVFAIL")]
    ServFail,
    #[error("REFUSED")]
    Refused,
    #[error("rcode {0}")]
    Rcode(u8),
    #[error("malformed answer")]
    Malformed,
    #[error("no address")]
    NoData,
    #[error("timeout")]
    Timeout,
    #[error("invalid name")]
    BadName,
    #[error("no dns server configured")]
    NoServer,
    #[error("cname chain too long")]
    CnameChain,
}

/// A parsed response: what the resolver needs.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Answer {
    pub truncated: bool,
    /// Addresses with their TTL in seconds.
    pub addrs: Vec<(IpAddr, u32)>,
}

/// A valid query name: labels 1..=63, total at most 253 (trailing dot dropped).
pub fn valid_name(name: &str) -> bool {
    let n = name.strip_suffix('.').unwrap_or(name);
    !n.is_empty()
        && n.len() <= MAX_NAME
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The query for `name` and `qtype`, with an EDNS0 OPT record.
pub fn query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    if !valid_name(name) {
        return Err(DnsError::BadName);
    }
    let mut p = Vec::with_capacity(48 + name.len());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    p.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // QD=1, AR=1
    for label in name.strip_suffix('.').unwrap_or(name).split('.') {
        p.push(label.len() as u8); // <= 63, checked by valid_name
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT: root name, type 41, class = payload size, ttl 0, rdlen 0.
    p.push(0);
    p.extend_from_slice(&TYPE_OPT.to_be_bytes());
    p.extend_from_slice(&EDNS_PAYLOAD.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Ok(p)
}

/// Reads a (compressed) name at `start`; returns it lowercased and the offset
/// after it in the original position. Pointer loops and bad labels are `None`.
fn read_name(p: &[u8], start: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let (mut i, mut end, mut jumps) = (start, None, 0);
    loop {
        let len = *p.get(i)?;
        match len & 0xC0 {
            0 if len == 0 => return Some((out, end.unwrap_or(i + 1))),
            0 => {
                let l = usize::from(len);
                let label = p.get(i + 1..i + 1 + l)?;
                if !out.is_empty() {
                    out.push('.');
                }
                out.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
                if out.len() > MAX_NAME {
                    return None;
                }
                i += 1 + l;
            }
            0xC0 => {
                let lo = *p.get(i + 1)?;
                end.get_or_insert(i + 2);
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return None;
                }
                i = usize::from(u16::from_be_bytes([len & 0x3F, lo]));
            }
            _ => return None,
        }
    }
}

/// Parses a response to our query (`id`, `name`, `qtype`): checks id, QR and the
/// question, maps the RCODE, follows a CNAME chain inside the answer section.
pub fn parse(id: u16, name: &str, qtype: u16, p: &[u8]) -> Result<Answer, DnsError> {
    let bad = || DnsError::Malformed;
    if p.len() < 12 || u16::from_be_bytes([p[0], p[1]]) != id {
        return Err(bad());
    }
    let flags = u16::from_be_bytes([p[2], p[3]]);
    if flags & 0x8000 == 0 {
        return Err(bad());
    }
    let n = |o: usize| usize::from(u16::from_be_bytes([p[o], p[o + 1]]));
    let (qd, an) = (n(4), n(6));
    if qd != 1 {
        return Err(bad());
    }
    let want = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let (q, next) = read_name(p, 12).ok_or_else(bad)?;
    let t = p.get(next..next + 4).ok_or_else(bad)?;
    if q != want || u16::from_be_bytes([t[0], t[1]]) != qtype {
        return Err(bad());
    }
    let mut i = next + 4;
    match flags & 0xF {
        0 => {}
        2 => return Err(DnsError::ServFail),
        3 => return Err(DnsError::NxDomain),
        5 => return Err(DnsError::Refused),
        c => return Err(DnsError::Rcode(c as u8)),
    }
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut found: Vec<(String, IpAddr, u32)> = Vec::new();
    for _ in 0..an {
        let (owner, next) = read_name(p, i).ok_or_else(bad)?;
        let h = p.get(next..next + 10).ok_or_else(bad)?;
        let class = u16::from_be_bytes([h[2], h[3]]);
        let ty = u16::from_be_bytes([h[0], h[1]]);
        let ttl = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let rdlen = usize::from(u16::from_be_bytes([h[8], h[9]]));
        let rd = next + 10;
        let data = p.get(rd..rd + rdlen).ok_or_else(bad)?;
        i = rd + rdlen;
        if class != CLASS_IN {
            continue;
        }
        match ty {
            TYPE_A if qtype == TYPE_A && rdlen == 4 => found.push((
                owner,
                IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
                ttl,
            )),
            TYPE_AAAA if qtype == TYPE_AAAA && rdlen == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(data);
                found.push((owner, IpAddr::V6(Ipv6Addr::from(o)), ttl));
            }
            TYPE_CNAME => {
                let (target, _) = read_name(p, rd).ok_or_else(bad)?;
                cnames.push((owner, target));
            }
            _ => {}
        }
    }
    let mut cur = want;
    let mut hops = 0;
    while let Some((_, t)) = cnames.iter().find(|(o, _)| *o == cur) {
        hops += 1;
        if hops > MAX_CNAME {
            return Err(DnsError::CnameChain);
        }
        cur.clone_from(t);
    }
    Ok(Answer {
        truncated: flags & 0x0200 != 0,
        addrs: found
            .into_iter()
            .filter(|(o, _, _)| *o == cur)
            .map(|(_, a, t)| (a, t))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response to `query(id, name, qtype)` with the raw records `rrs`.
    fn response(id: u16, name: &str, qtype: u16, rcode: u16, rrs: &[Vec<u8>]) -> Vec<u8> {
        let mut q = query(id, name, qtype).unwrap();
        q.truncate(q.len() - 11); // drop OPT
        q[2..4].copy_from_slice(&(0x8180 | rcode).to_be_bytes());
        q[6..8].copy_from_slice(&(rrs.len() as u16).to_be_bytes());
        q[10..12].copy_from_slice(&0u16.to_be_bytes());
        for r in rrs {
            q.extend_from_slice(r);
        }
        q
    }

    fn rr(owner: &[u8], ty: u16, data: &[u8]) -> Vec<u8> {
        let mut v = owner.to_vec();
        v.extend_from_slice(&ty.to_be_bytes());
        v.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        v.extend_from_slice(&(data.len() as u16).to_be_bytes());
        v.extend_from_slice(data);
        v
    }

    const PTR: &[u8] = &[0xC0, 12];

    #[test]
    fn query_encoding_and_limits() {
        let q = query(7, "ztp.example.", TYPE_A).unwrap();
        assert_eq!(&q[..2], &[0, 7]);
        assert_eq!(&q[12..29], b"\x03ztp\x07example\x00\x00\x01\x00\x01");
        assert_eq!(query(1, "a..b", TYPE_A), Err(DnsError::BadName));
        assert_eq!(query(1, &"a".repeat(64), TYPE_A), Err(DnsError::BadName));
        assert_eq!(
            query(1, &vec!["a".repeat(60); 5].join("."), TYPE_A),
            Err(DnsError::BadName)
        );
        assert!(valid_name("a-b_c.example.org."));
        assert!(!valid_name(""));
    }

    #[test]
    fn a_and_aaaa_answers() {
        let r = response(
            9,
            "h.example",
            TYPE_A,
            0,
            &[rr(PTR, TYPE_A, &[10, 0, 0, 7])],
        );
        let a = parse(9, "h.example", TYPE_A, &r).unwrap();
        assert_eq!(a.addrs, vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)), 60)]);
        let v6 = Ipv6Addr::LOCALHOST;
        let r = response(
            9,
            "h.example",
            TYPE_AAAA,
            0,
            &[rr(PTR, TYPE_AAAA, &v6.octets())],
        );
        assert_eq!(
            parse(9, "h.example", TYPE_AAAA, &r).unwrap().addrs[0].0,
            IpAddr::V6(v6)
        );
    }

    #[test]
    fn rcodes_id_and_question_mismatch() {
        let ok = response(9, "h.example", TYPE_A, 0, &[rr(PTR, TYPE_A, &[1, 2, 3, 4])]);
        assert_eq!(parse(8, "h.example", TYPE_A, &ok), Err(DnsError::Malformed));
        assert_eq!(parse(9, "x.example", TYPE_A, &ok), Err(DnsError::Malformed));
        assert_eq!(
            parse(9, "h.example", TYPE_AAAA, &ok),
            Err(DnsError::Malformed)
        );
        for (c, e) in [
            (3, DnsError::NxDomain),
            (2, DnsError::ServFail),
            (5, DnsError::Refused),
            (4, DnsError::Rcode(4)),
        ] {
            let r = response(9, "h.example", TYPE_A, c, &[]);
            assert_eq!(parse(9, "h.example", TYPE_A, &r), Err(e));
        }
        let mut tc = ok.clone();
        tc[2] |= 0x02;
        assert!(parse(9, "h.example", TYPE_A, &tc).unwrap().truncated);
        let mut qr = ok;
        qr[2] &= 0x7f;
        assert_eq!(parse(9, "h.example", TYPE_A, &qr), Err(DnsError::Malformed));
    }

    #[test]
    fn cname_chain_is_followed_and_bounded() {
        let target = b"\x01t\x07example\x00";
        let r = response(
            3,
            "h.example",
            TYPE_A,
            0,
            &[
                rr(PTR, TYPE_CNAME, target),
                rr(target, TYPE_A, &[1, 2, 3, 4]),
            ],
        );
        assert_eq!(parse(3, "h.example", TYPE_A, &r).unwrap().addrs.len(), 1);
        // An A record of an unrelated owner is not an answer.
        let r = response(
            3,
            "h.example",
            TYPE_A,
            0,
            &[rr(target, TYPE_A, &[1, 2, 3, 4])],
        );
        assert_eq!(parse(3, "h.example", TYPE_A, &r).unwrap().addrs, vec![]);
        // A CNAME loop is an error, not a hang.
        let r = response(3, "h.example", TYPE_A, 0, &[rr(PTR, TYPE_CNAME, PTR)]);
        assert_eq!(parse(3, "h.example", TYPE_A, &r), Err(DnsError::CnameChain));
    }

    #[test]
    fn malformed_never_panics() {
        let good = response(5, "h.example", TYPE_A, 0, &[rr(PTR, TYPE_A, &[1, 2, 3, 4])]);
        for n in 0..good.len() {
            let _ = parse(5, "h.example", TYPE_A, &good[..n]);
        }
        let mut p = good.clone();
        p[12] = 0xC0;
        p[13] = 12;
        assert_eq!(parse(5, "h.example", TYPE_A, &p), Err(DnsError::Malformed));
        let mut p = good;
        p[12] = 0x80;
        assert_eq!(parse(5, "h.example", TYPE_A, &p), Err(DnsError::Malformed));
    }
}
