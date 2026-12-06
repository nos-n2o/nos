//! ICMP/ICMPv6 echo build and reply parse (RFC 792, RFC 4443). Pure: the
//! reply bytes come from the network, so every read is bounds-checked and a
//! bad packet is `None`, never a panic.

/// RFC 1071 internet checksum.
#[must_use]
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in data.chunks(2) {
        let w = if let [a, b] = c {
            u16::from_be_bytes([*a, *b])
        } else {
            u16::from_be_bytes([c[0], 0])
        };
        sum += u32::from(w);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

/// An echo request with `size` payload bytes (a fixed pattern). `ICMPv6`'s
/// checksum stays 0: the kernel fills it (it owns the pseudo-header).
#[must_use]
pub fn echo_request(v6: bool, id: u16, seq: u16, size: usize) -> Vec<u8> {
    let mut p = vec![0u8; 8 + size];
    p[0] = if v6 { 128 } else { 8 };
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    for (i, b) in p[8..].iter_mut().enumerate() {
        *b = u8::try_from(i % 256).unwrap_or(0);
    }
    if !v6 {
        let c = checksum(&p);
        p[2..4].copy_from_slice(&c.to_be_bytes());
    }
    p
}

/// Which of our probes a quoted packet is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quoted {
    /// Our echo request.
    Echo {
        /// Identifier.
        id: u16,
        /// Sequence.
        seq: u16,
    },
    /// Our UDP probe.
    Udp {
        /// Source port.
        sport: u16,
        /// Destination port.
        dport: u16,
    },
}

/// A reply the daemon cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Msg {
    /// Echo reply.
    EchoReply {
        /// Identifier.
        id: u16,
        /// Sequence.
        seq: u16,
    },
    /// Time / hop limit exceeded in transit.
    TimeExceeded(Quoted),
    /// Destination unreachable with this code.
    Unreachable {
        /// ICMP code.
        code: u8,
        /// The probe it answers.
        quoted: Quoted,
    },
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

/// The probe inside the original packet an ICMP error quotes.
fn quoted(v6: bool, inner: &[u8]) -> Option<Quoted> {
    let (proto, off) = if v6 {
        if inner.first()? >> 4 != 6 {
            return None;
        }
        (*inner.get(6)?, 40)
    } else {
        if inner.first()? >> 4 != 4 {
            return None;
        }
        (*inner.get(9)?, usize::from(inner[0] & 0x0f) * 4)
    };
    match (proto, v6) {
        (17, _) => Some(Quoted::Udp {
            sport: be16(inner, off)?,
            dport: be16(inner, off + 2)?,
        }),
        (1, false) | (58, true) => {
            let want = if v6 { 128 } else { 8 };
            (*inner.get(off)? == want).then_some(Quoted::Echo {
                id: be16(inner, off + 4)?,
                seq: be16(inner, off + 6)?,
            })
        }
        _ => None,
    }
}

/// Parses one ICMP message (no IP header). `None`: not ours to read.
#[must_use]
pub fn parse(v6: bool, d: &[u8]) -> Option<Msg> {
    let (ty, code) = (*d.first()?, *d.get(1)?);
    let (reply, unreach, exceeded) = if v6 { (129, 1, 3) } else { (0, 3, 11) };
    if ty == reply {
        return Some(Msg::EchoReply {
            id: be16(d, 4)?,
            seq: be16(d, 6)?,
        });
    }
    if ty == exceeded && code == 0 {
        return Some(Msg::TimeExceeded(quoted(v6, d.get(8..)?)?));
    }
    if ty == unreach {
        return Some(Msg::Unreachable {
            code,
            quoted: quoted(v6, d.get(8..)?)?,
        });
    }
    None
}

/// Whether an unreachable `code` means "the destination answered" for a UDP
/// probe: port unreachable (v4 code 3, v6 code 4).
#[must_use]
pub fn is_port_unreachable(v6: bool, code: u8) -> bool {
    code == if v6 { 4 } else { 3 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_rfc1071_vector() {
        // RFC 1071 section 3 example.
        let d = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&d), !0xddf2u16);
        assert_eq!(checksum(&[0xff]), !0xff00u16);
    }

    #[test]
    fn echo_v4_golden_bytes() {
        let p = echo_request(false, 0x1234, 1, 4);
        assert_eq!(p, [8, 0, 0xe3, 0xc6, 0x12, 0x34, 0, 1, 0, 1, 2, 3]);
        // A packet with its own checksum folds to zero.
        assert_eq!(checksum(&p), 0);
    }

    #[test]
    fn echo_v6_leaves_the_checksum_to_the_kernel() {
        let p = echo_request(true, 7, 9, 0);
        assert_eq!(p, [128, 0, 0, 0, 0, 7, 0, 9]);
    }

    #[test]
    fn echo_reply_parses() {
        assert_eq!(
            parse(false, &[0, 0, 0, 0, 0x12, 0x34, 0, 5]),
            Some(Msg::EchoReply { id: 0x1234, seq: 5 })
        );
        assert_eq!(
            parse(true, &[129, 0, 0, 0, 0, 1, 0, 2]),
            Some(Msg::EchoReply { id: 1, seq: 2 })
        );
        // v4 type 0 is not a v6 reply and vice versa.
        assert_eq!(parse(true, &[0, 0, 0, 0, 0, 1, 0, 2]), None);
    }

    fn v4_quoting_udp() -> Vec<u8> {
        let mut m = vec![11, 0, 0, 0, 0, 0, 0, 0];
        // IP header (20 bytes, proto 17) + UDP ports 40000 -> 33436.
        let mut ip = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 1, 17, 0, 0];
        ip.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        ip.extend([0x9c, 0x40, 0x82, 0x9c, 0, 8, 0, 0]);
        m.extend(ip);
        m
    }

    #[test]
    fn v4_time_exceeded_quoting_udp() {
        assert_eq!(
            parse(false, &v4_quoting_udp()),
            Some(Msg::TimeExceeded(Quoted::Udp {
                sport: 40000,
                dport: 33436
            }))
        );
        let mut port_unreach = v4_quoting_udp();
        port_unreach[0] = 3;
        port_unreach[1] = 3;
        let Some(Msg::Unreachable { code, .. }) = parse(false, &port_unreach) else {
            panic!("not unreachable")
        };
        assert!(is_port_unreachable(false, code));
        assert!(!is_port_unreachable(true, code));
    }

    #[test]
    fn v6_time_exceeded_quoting_echo() {
        let mut m = vec![3, 0, 0, 0, 0, 0, 0, 0];
        let mut ip = vec![0x60, 0, 0, 0, 0, 8, 58, 1];
        ip.extend([0u8; 32]);
        ip.extend([128, 0, 0, 0, 0xab, 0xcd, 0, 3]);
        m.extend(ip);
        assert_eq!(
            parse(true, &m),
            Some(Msg::TimeExceeded(Quoted::Echo { id: 0xabcd, seq: 3 }))
        );
    }

    #[test]
    fn hostile_packets_are_dropped() {
        assert_eq!(parse(false, &[]), None);
        assert_eq!(parse(false, &[11]), None);
        assert_eq!(parse(false, &[11, 0, 0, 0, 0, 0, 0, 0]), None);
        // Quoted header cut after the IP header.
        let full = v4_quoting_udp();
        assert_eq!(parse(false, &full[..full.len() - 6]), None);
        // Wrong IP version in the quote, a quoted echo reply, a code 1 exceed.
        let mut bad = full.clone();
        bad[8] = 0x65;
        assert_eq!(parse(false, &bad), None);
        let mut frag = full;
        frag[1] = 1;
        assert_eq!(parse(false, &frag), None);
        // Short echo reply.
        assert_eq!(parse(false, &[0, 0, 0, 0, 1]), None);
        // Quote with an IHL pointing past the end.
        let mut m = vec![11, 0, 0, 0, 0, 0, 0, 0, 0x4f, 0, 0, 0, 0, 0, 0, 0, 0, 17];
        m.extend([0; 4]);
        assert_eq!(parse(false, &m), None);
    }
}
