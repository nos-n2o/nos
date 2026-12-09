//! `VRRPv3` (RFC 9568 s5) advertisements and the frames `nos-vrrpd` sends, all
//! pure. `decode` is the only place untrusted bytes are parsed: it never
//! panics (fuzz target `vrrp_packet`). Every frame is built whole (Ethernet,
//! IP, payload) and sent on an `AF_PACKET` socket of the parent device, so
//! the source MAC is the virtual router MAC (s7.3) and the source address is
//! the parent's own (s5.1.1.1, s5.1.2.1) without any IP-layer socket.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IP protocol number of VRRP.
pub const PROTO: u8 = 112;
/// IPv4 destination of every advertisement.
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
/// IPv6 destination of every advertisement.
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);
/// Ethernet group of `GROUP_V4`.
pub const MAC_V4: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x12];
/// Ethernet group of `GROUP_V6`.
pub const MAC_V6: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x12];
/// IPv4 ethertype.
pub const ETH_IPV4: u16 = 0x0800;
/// IPv6 ethertype.
pub const ETH_IPV6: u16 = 0x86dd;
const ETH_ARP: u16 = 0x0806;
const HEADER: usize = 8;
/// More addresses than this are not looked at (an Ethernet frame holds 89 IPv6).
const MAX_ADDRESSES: usize = 255;

/// One `VRRPv3` advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advert {
    pub vrid: u8,
    pub priority: u8,
    /// Max Advertise Interval, centiseconds (12 bits).
    pub interval: u16,
    pub addresses: Vec<IpAddr>,
}

/// A received advertisement with the IP header facts the receiver checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub source: IpAddr,
    pub advert: Advert,
}

/// Why a received packet was discarded (RFC 9568 s7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discard {
    Truncated,
    NotVrrp,
    /// TTL / hop limit other than 255.
    Ttl,
    Version,
    Checksum,
    /// The address count does not match the length or the family.
    Length,
    /// IPv6 source not link-local, or not sent to the VRRP group.
    Address,
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        acc += u32::from(word);
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    // The fold above leaves 16 bits.
    !u16::try_from(acc).unwrap_or(0)
}

/// The pseudo-header sum of `src`/`dst` for upper-layer protocol `proto` of
/// `len` bytes (RFC 768 for IPv4, RFC 8200 s8.1 for IPv6).
fn pseudo(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) {
        sum16(&s.octets(), 0) + sum16(&d.octets(), 0) + u32::from(proto) + (len & 0xffff)
    } else {
        let o = |a: IpAddr| match a {
            IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
            IpAddr::V6(v) => v.octets(),
        };
        sum16(&o(src), 0) + sum16(&o(dst), 0) + (len >> 16) + (len & 0xffff) + u32::from(proto)
    }
}

/// The VRRP message of `a`, checksummed against `src` (the group is the
/// destination). RFC 9568 s5.2.8: the pseudo-header is included for both
/// families.
#[must_use]
pub fn encode(a: &Advert, src: IpAddr) -> Vec<u8> {
    let mut out = vec![
        0x31,
        a.vrid,
        a.priority,
        u8::try_from(a.addresses.len().min(MAX_ADDRESSES)).unwrap_or(u8::MAX),
    ];
    out.extend_from_slice(&(a.interval & 0x0fff).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    for addr in a.addresses.iter().take(MAX_ADDRESSES) {
        match addr {
            IpAddr::V4(v) => out.extend_from_slice(&v.octets()),
            IpAddr::V6(v) => out.extend_from_slice(&v.octets()),
        }
    }
    let dst = group(src.is_ipv6());
    let c = fold(sum16(&out, pseudo(src, dst, PROTO, out.len())));
    out[6..8].copy_from_slice(&c.to_be_bytes());
    out
}

/// The VRRP group of a family.
#[must_use]
pub fn group(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(GROUP_V6)
    } else {
        IpAddr::V4(GROUP_V4)
    }
}

/// One IP packet: `src` to `dst`, TTL / hop limit 255, carrying `proto`.
#[must_use]
pub fn ip_packet(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + payload.len());
    if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) {
        let total = u16::try_from(20 + payload.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&[0x45, 0xc0]);
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 255, proto, 0, 0]);
        out.extend_from_slice(&s.octets());
        out.extend_from_slice(&d.octets());
        let c = fold(sum16(&out, 0));
        out[10..12].copy_from_slice(&c.to_be_bytes());
    } else {
        let o = |a: IpAddr| match a {
            IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
            IpAddr::V6(v) => v.octets(),
        };
        let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&[0x6c, 0, 0, 0]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&[proto, 255]);
        out.extend_from_slice(&o(src));
        out.extend_from_slice(&o(dst));
    }
    out.extend_from_slice(payload);
    out
}

/// One Ethernet frame.
#[must_use]
pub fn frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The advertisement frame: VMAC to the family's group (s7.3).
#[must_use]
pub fn advert_frame(a: &Advert, vmac: [u8; 6], src: IpAddr) -> Vec<u8> {
    let v6 = src.is_ipv6();
    let ip = ip_packet(src, group(v6), PROTO, &encode(a, src));
    if v6 {
        frame(MAC_V6, vmac, ETH_IPV6, &ip)
    } else {
        frame(MAC_V4, vmac, ETH_IPV4, &ip)
    }
}

/// A gratuitous ARP request for `ip` with the VMAC (s6.4.2: on becoming
/// Active, for each IPv4 address).
#[must_use]
pub fn garp(vmac: [u8; 6], ip: Ipv4Addr) -> Vec<u8> {
    let mut arp = vec![0, 1, 0x08, 0, 6, 4, 0, 1];
    arp.extend_from_slice(&vmac);
    arp.extend_from_slice(&ip.octets());
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&ip.octets());
    frame([0xff; 6], vmac, ETH_ARP, &arp)
}

/// An unsolicited Neighbor Advertisement for `target` with the VMAC, Router
/// and Override set, Solicited clear, to all-nodes (s6.4.2, RFC 4861 s7.2.6).
#[must_use]
pub fn unsolicited_na(vmac: [u8; 6], source: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
    let all_nodes = IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1));
    let mut icmp = vec![136, 0, 0, 0, 0xa0, 0, 0, 0];
    icmp.extend_from_slice(&target.octets());
    icmp.extend_from_slice(&[2, 1]);
    icmp.extend_from_slice(&vmac);
    let c = fold(sum16(
        &icmp,
        pseudo(IpAddr::V6(source), all_nodes, 58, icmp.len()),
    ));
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let ip = ip_packet(IpAddr::V6(source), all_nodes, 58, &icmp);
    frame([0x33, 0x33, 0, 0, 0, 1], vmac, ETH_IPV6, &ip)
}

/// Parses and checks one received IP packet (the Ethernet header already
/// removed) of family `v6` (RFC 9568 s7.1). Never panics.
pub fn decode(ip: &[u8], v6: bool) -> Result<Received, Discard> {
    let (src, dst, ttl, proto, payload) = if v6 {
        if ip.len() < 40 {
            return Err(Discard::Truncated);
        }
        if ip[0] >> 4 != 6 {
            return Err(Discard::NotVrrp);
        }
        let len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let body = ip.get(40..40 + len).ok_or(Discard::Truncated)?;
        let a = |at: usize| {
            let mut b = [0u8; 16];
            b.copy_from_slice(&ip[at..at + 16]);
            IpAddr::V6(Ipv6Addr::from(b))
        };
        (a(8), a(24), ip[7], ip[6], body)
    } else {
        if ip.len() < 20 {
            return Err(Discard::Truncated);
        }
        if ip[0] >> 4 != 4 {
            return Err(Discard::NotVrrp);
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if ihl < 20 || total < ihl {
            return Err(Discard::Truncated);
        }
        let body = ip.get(ihl..total).ok_or(Discard::Truncated)?;
        let a = |at: usize| IpAddr::V4(Ipv4Addr::new(ip[at], ip[at + 1], ip[at + 2], ip[at + 3]));
        (a(12), a(16), ip[8], ip[9], body)
    };
    if proto != PROTO {
        return Err(Discard::NotVrrp);
    }
    if ttl != 255 {
        return Err(Discard::Ttl);
    }
    if dst != group(v6) {
        return Err(Discard::Address);
    }
    if let IpAddr::V6(s) = src
        && !s.is_unicast_link_local()
    {
        return Err(Discard::Address);
    }
    if payload.len() < HEADER {
        return Err(Discard::Truncated);
    }
    if payload[0] != 0x31 {
        return Err(Discard::Version);
    }
    if fold(sum16(payload, pseudo(src, dst, PROTO, payload.len()))) != 0 {
        return Err(Discard::Checksum);
    }
    let count = usize::from(payload[3]);
    let width = if v6 { 16 } else { 4 };
    if payload.len() < HEADER + count * width {
        return Err(Discard::Length);
    }
    let addresses = payload[HEADER..HEADER + count * width]
        .chunks_exact(width)
        .map(|c| {
            if v6 {
                let mut b = [0u8; 16];
                b.copy_from_slice(c);
                IpAddr::V6(Ipv6Addr::from(b))
            } else {
                IpAddr::V4(Ipv4Addr::new(c[0], c[1], c[2], c[3]))
            }
        })
        .collect();
    Ok(Received {
        source: src,
        advert: Advert {
            vrid: payload[1],
            priority: payload[2],
            interval: u16::from_be_bytes([payload[4], payload[5]]) & 0x0fff,
            addresses,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a4() -> Advert {
        Advert {
            vrid: 7,
            priority: 200,
            interval: 100,
            addresses: vec!["10.0.0.1".parse().unwrap(), "10.0.0.3".parse().unwrap()],
        }
    }

    fn a6() -> Advert {
        Advert {
            vrid: 7,
            priority: 100,
            interval: 4095,
            addresses: vec!["2001:db8::1".parse().unwrap()],
        }
    }

    const SRC4: &str = "10.0.0.2";
    const SRC6: &str = "fe80::2";

    fn ip_of(frame: &[u8]) -> &[u8] {
        &frame[14..]
    }

    #[test]
    fn round_trip_both_families() {
        for (a, src) in [(a4(), SRC4), (a6(), SRC6)] {
            let src: IpAddr = src.parse().unwrap();
            let f = advert_frame(&a, [0, 0, 0x5e, 0, 1, 7], src);
            let got = decode(ip_of(&f), src.is_ipv6()).unwrap();
            assert_eq!(got.advert, a);
            assert_eq!(got.source, src);
            let mac = if src.is_ipv6() { MAC_V6 } else { MAC_V4 };
            assert_eq!(f[..6], mac);
            assert_eq!(f[6..12], [0, 0, 0x5e, 0, 1, 7]);
        }
    }

    /// Byte-exact vector: header, interval, IPv4 checksum with the RFC 768
    /// pseudo-header (computed independently below).
    #[test]
    fn ipv4_vector() {
        let a = Advert {
            vrid: 1,
            priority: 100,
            interval: 100,
            addresses: vec!["192.0.2.1".parse().unwrap()],
        };
        let m = encode(&a, "192.0.2.2".parse().unwrap());
        assert_eq!(m[..6], [0x31, 1, 100, 1, 0, 100]);
        assert_eq!(m[8..], [192, 0, 2, 1]);
        // Sum of the pseudo-header and message words, checksum field zero.
        let words: [u32; 12] = [
            0xc000, 0x0202, 0xe000, 0x0012, 112, 12, 0x3101, 0x6401, 0x0064, 0, 0xc000, 0x0201,
        ];
        let mut s: u32 = words.iter().sum();
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        assert_eq!(u16::from_be_bytes([m[6], m[7]]), !u16::try_from(s).unwrap());
        let ip = ip_packet("192.0.2.2".parse().unwrap(), group(false), PROTO, &m);
        assert_eq!(fold(sum16(&ip[..20], 0)), 0, "valid IPv4 header checksum");
        assert_eq!((ip[8], ip[9]), (255, 112));
    }

    #[test]
    fn discards() {
        let src: IpAddr = SRC4.parse().unwrap();
        let good = advert_frame(&a4(), [0; 6], src)[14..].to_vec();
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = good.clone();
            f(&mut p);
            decode(&p, false)
        };
        assert_eq!(with(&|p| p[8] = 64), Err(Discard::Ttl));
        assert_eq!(with(&|p| p[9] = 17), Err(Discard::NotVrrp));
        assert_eq!(with(&|p| p[20] = 0x21), Err(Discard::Version));
        assert_eq!(with(&|p| p[28] ^= 1), Err(Discard::Checksum));
        assert_eq!(with(&|p| p[19] = 19), Err(Discard::Address));
        assert_eq!(with(&|p| p.truncate(25)), Err(Discard::Truncated));
        assert_eq!(with(&|p| p[0] = 0x65), Err(Discard::NotVrrp));
        assert_eq!(decode(&good[..10], false), Err(Discard::Truncated));
        // A count larger than the message (checksum fixed up afterwards).
        let mut a = a4();
        a.addresses.truncate(1);
        let mut m = encode(&a, src);
        m[3] = 3;
        m[6] = 0;
        m[7] = 0;
        let c = fold(sum16(&m, pseudo(src, group(false), PROTO, m.len())));
        m[6..8].copy_from_slice(&c.to_be_bytes());
        let p = ip_packet(src, group(false), PROTO, &m);
        assert_eq!(decode(&p, false), Err(Discard::Length));
        // IPv6: hop limit, source not link-local, short.
        let s6: IpAddr = SRC6.parse().unwrap();
        let good6 = advert_frame(&a6(), [0; 6], s6)[14..].to_vec();
        let mut p = good6.clone();
        p[7] = 1;
        assert_eq!(decode(&p, true), Err(Discard::Ttl));
        let p = ip_packet(
            "2001:db8::9".parse().unwrap(),
            group(true),
            PROTO,
            &encode(&a6(), "2001:db8::9".parse().unwrap()),
        );
        assert_eq!(decode(&p, true), Err(Discard::Address));
        assert_eq!(decode(&good6[..30], true), Err(Discard::Truncated));
        let mut p = good6.clone();
        p[0] = 0x45;
        assert_eq!(decode(&p, true), Err(Discard::NotVrrp));
        let mut p = good6;
        p[4] = 0xff;
        assert_eq!(decode(&p, true), Err(Discard::Truncated));
        // A message shorter than the VRRP header.
        let p = ip_packet(src, group(false), PROTO, &[0x31, 1]);
        assert_eq!(decode(&p, false), Err(Discard::Truncated));
    }

    #[test]
    fn garp_and_na_frames() {
        let vmac = [0, 0, 0x5e, 0, 1, 7];
        let g = garp(vmac, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(g[..6], [0xff; 6]);
        assert_eq!(g[12..14], [0x08, 0x06]);
        assert_eq!(g[14..22], [0, 1, 8, 0, 6, 4, 0, 1]);
        assert_eq!(g[22..28], vmac);
        assert_eq!(g[28..32], [10, 0, 0, 1]);
        assert_eq!(g[38..42], [10, 0, 0, 1]);

        let src: Ipv6Addr = "fe80::2".parse().unwrap();
        let na = unsolicited_na(vmac, src, "2001:db8::1".parse().unwrap());
        assert_eq!(na[..6], [0x33, 0x33, 0, 0, 0, 1]);
        let ip = &na[14..];
        assert_eq!((ip[6], ip[7]), (58, 255));
        let icmp = &ip[40..];
        assert_eq!((icmp[0], icmp[4]), (136, 0xa0));
        assert_eq!(icmp[24..26], [2, 1]);
        assert_eq!(icmp[26..32], vmac);
        let all: IpAddr = "ff02::1".parse().unwrap();
        assert_eq!(
            fold(sum16(icmp, pseudo(IpAddr::V6(src), all, 58, icmp.len()))),
            0,
            "valid ICMPv6 checksum"
        );
    }

    #[test]
    fn odd_lengths_and_large_counts_are_safe() {
        assert_eq!(fold(sum16(&[0xff], 0)), 0x00ff);
        let a = Advert {
            vrid: 1,
            priority: 1,
            interval: 0xffff,
            addresses: vec!["10.0.0.1".parse().unwrap(); 300],
        };
        let m = encode(&a, "10.0.0.2".parse().unwrap());
        assert_eq!(m[3], 255);
        assert_eq!(u16::from_be_bytes([m[4], m[5]]), 0x0fff);
    }
}
