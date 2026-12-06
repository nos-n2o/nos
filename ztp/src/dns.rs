//! A stub DNS resolver (RFC 1035): one `A` query per attempt over UDP to the
//! servers of DHCP option 6, no cache, no recursion of its own.
//! ponytail: A records only; the lease is IPv4, so an AAAA answer would have no
//! route. Add AAAA when ZTP learns IPv6 (`DHCPv6`).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// Query and answer id plus flags: `RD` set.
const FLAGS_RD: u16 = 0x0100;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// Builds the query for `name`; `None` if the name cannot be encoded.
pub fn query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut p = Vec::with_capacity(32 + name.len());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&FLAGS_RD.to_be_bytes());
    p.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        p.push(u8::try_from(label.len()).ok()?);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&TYPE_A.to_be_bytes());
    p.extend_from_slice(&CLASS_IN.to_be_bytes());
    (p.len() <= 512).then_some(p)
}

/// Skips one (possibly compressed) name; returns the offset after it.
fn skip_name(p: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *p.get(i)?;
        match len {
            0 => return Some(i + 1),
            l if l & 0xC0 == 0xC0 => {
                p.get(i + 1)?;
                return Some(i + 2);
            }
            l if l & 0xC0 == 0 => i += 1 + usize::from(l),
            _ => return None,
        }
    }
}

/// The first `A` record of a response to our query `id`, or `None`.
/// A response with the wrong id, `QR` clear, truncation or an error code is
/// `None`.
pub fn parse_answer(id: u16, p: &[u8]) -> Option<Ipv4Addr> {
    if p.len() < 12 || u16::from_be_bytes([p[0], p[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([p[2], p[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 || flags & 0x000F != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]);
    let an = u16::from_be_bytes([p[6], p[7]]);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(p, i)? + 4;
    }
    for _ in 0..an {
        i = skip_name(p, i)?;
        let hdr = p.get(i..i + 10)?;
        let (ty, class) = (
            u16::from_be_bytes([hdr[0], hdr[1]]),
            u16::from_be_bytes([hdr[2], hdr[3]]),
        );
        let rdlen = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
        let rdata = p.get(i + 10..i + 10 + rdlen)?;
        if ty == TYPE_A && class == CLASS_IN && rdlen == 4 {
            return Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
        }
        i += 10 + rdlen;
    }
    None
}

/// Resolves `name` through `servers`, in order, two tries each.
pub async fn resolve(name: &str, servers: &[Ipv4Addr]) -> Option<IpAddr> {
    use tokio::net::UdpSocket;
    let id = rand_id();
    let q = query(id, name)?;
    for server in servers {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            return None;
        };
        if sock.connect((*server, 53)).await.is_err() {
            continue;
        }
        for _ in 0..2 {
            if sock.send(&q).await.is_err() {
                break;
            }
            let mut buf = [0u8; 512];
            let got = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await;
            if let Ok(Ok(n)) = got
                && let Some(a) = parse_answer(id, &buf[..n])
            {
                return Some(IpAddr::V4(a));
            }
        }
    }
    None
}

fn rand_id() -> u16 {
    let mut b = [0u8; 2];
    // ponytail: a failed getrandom leaves id 0; the answer still must match the
    // query name's socket (connected UDP), which is the real check.
    let _ = getrandom::getrandom(&mut b);
    u16::from_be_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(id: u16, rcode: u16, ip: [u8; 4]) -> Vec<u8> {
        let mut q = query(id, "ztp.example").unwrap();
        q[2..4].copy_from_slice(&(0x8180 | rcode).to_be_bytes());
        q[6..8].copy_from_slice(&1u16.to_be_bytes());
        // compressed name pointing at the question, type A, IN, ttl, len 4
        q.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        q.extend_from_slice(&ip);
        q
    }

    #[test]
    fn query_encoding() {
        let q = query(7, "ztp.example.").unwrap();
        assert_eq!(&q[..2], &[0, 7]);
        assert_eq!(&q[12..], b"\x03ztp\x07example\x00\x00\x01\x00\x01");
        assert!(query(1, "a..b").is_none());
        assert!(query(1, &"a".repeat(64)).is_none());
        assert!(query(1, &vec!["a".repeat(60); 9].join(".")).is_none());
    }

    #[test]
    fn answers() {
        assert_eq!(
            parse_answer(9, &answer(9, 0, [10, 0, 0, 7])),
            Some(Ipv4Addr::new(10, 0, 0, 7))
        );
        assert_eq!(parse_answer(8, &answer(9, 0, [10, 0, 0, 7])), None);
        assert_eq!(parse_answer(9, &answer(9, 3, [10, 0, 0, 7])), None);
        let mut tc = answer(9, 0, [1, 2, 3, 4]);
        tc[2] |= 0x02;
        assert_eq!(parse_answer(9, &tc), None);
        let mut query_only = answer(9, 0, [1, 2, 3, 4]);
        query_only[2] &= 0x7f;
        assert_eq!(parse_answer(9, &query_only), None);
    }

    #[test]
    fn malformed_never_panics() {
        let good = answer(5, 0, [1, 2, 3, 4]);
        for n in 0..good.len() {
            let _ = parse_answer(5, &good[..n]);
        }
        // A compression loop cannot recurse: pointers end the name.
        let mut p = good.clone();
        p[12] = 0xC0;
        p[13] = 12;
        let _ = parse_answer(5, &p);
        // A reserved label type.
        let mut p = good;
        p[12] = 0x80;
        assert_eq!(parse_answer(5, &p), None);
    }

    #[tokio::test]
    async fn resolves_through_a_local_server() {
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        // `resolve` always uses port 53, so exercise the wire pieces directly.
        let id = 77;
        let q = query(id, "ztp.example").unwrap();
        let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.send_to(&q, ("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, from) = srv.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &q[..]);
        srv.send_to(&answer(id, 0, [10, 1, 1, 1]), from)
            .await
            .unwrap();
        let (n, _) = cli.recv_from(&mut buf).await.unwrap();
        assert_eq!(
            parse_answer(id, &buf[..n]),
            Some(Ipv4Addr::new(10, 1, 1, 1))
        );
    }
}
