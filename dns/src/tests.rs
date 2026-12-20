#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "test server"
)]
use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A local DNS server: answers every A query of `known` with `ip`, others with
/// NXDOMAIN; `tc` makes the UDP side truncate so the resolver must use TCP.
async fn serve(known: &'static str, ip: [u8; 4], tc: bool) -> (Server, Arc<AtomicUsize>) {
    // The kernel picks the UDP port; the TCP listener needs the same number, which
    // another process may hold (#2035). Take a fresh UDP port and try again: no sleep.
    let (udp, tcp) = loop {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(tcp) => break (udp, tcp),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("tcp bind on the udp port {port}: {e}"),
        }
    };
    let port = udp.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let answer = move |q: &[u8]| -> Vec<u8> {
        // Question name ends at the first zero label after offset 12.
        let end = 12 + q[12..].iter().position(|b| *b == 0).unwrap() + 1 + 4;
        let qname = {
            let mut i = 12;
            let mut s = String::new();
            while q[i] != 0 {
                let l = q[i] as usize;
                if !s.is_empty() {
                    s.push('.');
                }
                s.push_str(std::str::from_utf8(&q[i + 1..=i + l]).unwrap());
                i += l + 1;
            }
            s
        };
        let qtype = u16::from_be_bytes([q[end - 4], q[end - 3]]);
        let mut r = q[..end].to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[10] = 0;
        r[11] = 0;
        if qname != known {
            r[3] |= 3;
        } else if qtype == codec::TYPE_A {
            r[7] = 1;
            r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&ip);
        }
        r
    };
    let a2 = answer;
    let h2 = h.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 600];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            h2.fetch_add(1, Ordering::SeqCst);
            let mut r = a2(&buf[..n]);
            if tc {
                r[2] |= 0x02;
                r.truncate(n - 11); // the question only, OPT dropped
                r[7] = 0;
            }
            udp.send_to(&r, from).await.unwrap();
        }
    });
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let (mut st, _) = tcp.accept().await.unwrap();
            let mut l = [0u8; 2];
            st.read_exact(&mut l).await.unwrap();
            let mut q = vec![0u8; usize::from(u16::from_be_bytes(l))];
            st.read_exact(&mut q).await.unwrap();
            let r = answer(&q);
            let mut m = (r.len() as u16).to_be_bytes().to_vec();
            m.extend_from_slice(&r);
            st.write_all(&m).await.unwrap();
        }
    });
    let mut s = Server::new(Ipv4Addr::LOCALHOST.into(), None);
    s.port = port;
    (s, hits)
}

#[tokio::test]
async fn resolves_caches_and_reports_nxdomain() {
    let (s, hits) = serve("h.example", [10, 1, 1, 1], false).await;
    let r = Resolver::new(vec![s], vec![]);
    let want = vec![IpAddr::from([10, 1, 1, 1])];
    assert_eq!(r.resolve("h.example", Family::V4).await.unwrap(), want);
    let n = hits.load(Ordering::SeqCst);
    assert_eq!(r.resolve("h.example", Family::V4).await.unwrap(), want);
    assert_eq!(hits.load(Ordering::SeqCst), n, "second lookup is cached");
    assert_eq!(
        r.resolve("nope.example", Family::V4).await,
        Err(DnsError::NxDomain)
    );
}

#[tokio::test]
async fn any_family_with_only_a_records_and_the_search_list() {
    let (s, _) = serve("h.corp.example", [10, 2, 2, 2], false).await;
    let r = Resolver::new(vec![s], vec!["corp.example".into()]);
    let got = r.resolve("h", Family::Any).await.unwrap();
    assert_eq!(got, vec![IpAddr::from([10, 2, 2, 2])]);
}

#[tokio::test]
async fn truncation_retries_over_tcp() {
    let (s, _) = serve("h.example", [10, 3, 3, 3], true).await;
    let r = Resolver::new(vec![s], vec![]);
    assert_eq!(
        r.resolve("h.example", Family::V4).await.unwrap(),
        vec![IpAddr::from([10, 3, 3, 3])]
    );
}

#[tokio::test]
async fn literals_need_no_server_and_no_server_is_an_error() {
    let r = Resolver::new(vec![], vec![]);
    assert_eq!(
        r.resolve("192.0.2.1", Family::Any).await.unwrap(),
        vec![IpAddr::from([192, 0, 2, 1])]
    );
    assert_eq!(
        r.resolve("h.example", Family::Any).await,
        Err(DnsError::NoServer)
    );
}

#[test]
fn search_candidates_and_ttl_window() {
    let s = vec!["a.example".to_string(), "b.example".to_string()];
    assert_eq!(candidates("h", &s), ["h.a.example", "h.b.example", "h"]);
    assert_eq!(
        candidates("h.x", &s),
        ["h.x", "h.x.a.example", "h.x.b.example"]
    );
    assert_eq!(candidates("h.", &s), ["h."]);
    assert_eq!(
        (clamp_ttl(0), clamp_ttl(60), clamp_ttl(86400)),
        (5, 60, 300)
    );
}

#[test]
fn a_full_cache_is_emptied_before_the_next_entry() {
    let r = Resolver::new(vec![], vec![]);
    for i in 0..=CACHE_MAX {
        r.store(
            &format!("h{i}.example"),
            Family::V4,
            &[IpAddr::from([10, 0, 0, 1])],
            300,
        );
    }
    assert!(r.cache.lock().unwrap().len() <= CACHE_MAX);
}

#[tokio::test]
async fn aaaa_only_family_and_an_unbindable_vrf() {
    let (s, _) = serve("h.example", [10, 1, 1, 1], false).await;
    let r = Resolver::new(vec![s], vec![]);
    // The test server only has A records: no AAAA answer, an error, no panic.
    assert!(r.resolve("h.example", Family::V6).await.is_err());
    // A server in a VRF this host does not have: refused at once.
    let mut s = Server::new(Ipv4Addr::LOCALHOST.into(), Some("no-such-vrf0".into()));
    s.port = 9;
    let r = Resolver::new(vec![s], vec![]);
    assert!(r.resolve("x.example", Family::V4).await.is_err());
    // An IPv6 server on loopback that nobody serves ends in an error as well.
    let mut s6 = Server::new("::1".parse().unwrap(), Some("no-such-vrf0".into()));
    s6.port = 9;
    let r = Resolver::new(vec![s6], vec![]);
    assert!(r.resolve("x.example", Family::V6).await.is_err());
}
