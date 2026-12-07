//! The relay agent's `DHCPv6` messages (RFC 8415 s9, s19). Pure; the relayed
//! message itself is never edited.

use std::net::Ipv6Addr;

/// Relay-forward message type.
pub const RELAY_FORW: u8 = 12;
/// Relay-reply message type.
pub const RELAY_REPL: u8 = 13;
/// Relay Message option.
pub const OPT_RELAY_MSG: u8 = 9;
/// Interface-Id option.
pub const OPT_INTERFACE_ID: u8 = 18;
/// Server and relay port.
pub const SERVER_PORT: u16 = 547;
/// Client port.
pub const CLIENT_PORT: u16 = 546;
/// `All_DHCP_Relay_Agents_and_Servers`.
pub const ALL_AGENTS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

const HEADER: usize = 34;

/// Why a message is not relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drop {
    /// Too short, an option runs past the end, or no Relay Message.
    Malformed,
    /// The hop count reached the limit (RFC 8415 s19.1.2).
    HopLimit,
    /// A message type a relay must not forward from a client side.
    BadType,
}

/// Client-originated types a relay forwards (RFC 8415 s7.3).
const CLIENT_TYPES: [u8; 9] = [1, 3, 4, 5, 6, 8, 9, 11, 10];

/// A global or unique-local address: not link-local, loopback, multicast or `::`.
pub fn is_global(a: &Ipv6Addr) -> bool {
    let s = a.segments()[0];
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || s & 0xffc0 == 0xfe80)
}

fn opt(out: &mut Vec<u8>, code: u8, v: &[u8]) {
    out.extend_from_slice(&u16::from(code).to_be_bytes());
    // a relayed packet is at most 64 KiB (one UDP datagram)
    out.extend_from_slice(&u16::try_from(v.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(v);
}

fn forward(
    hop: u8,
    link: Ipv6Addr,
    peer: Ipv6Addr,
    interface_id: Option<&[u8]>,
    inner: &[u8],
) -> Vec<u8> {
    let mut out = vec![RELAY_FORW, hop];
    out.extend_from_slice(&link.octets());
    out.extend_from_slice(&peer.octets());
    if let Some(i) = interface_id {
        opt(&mut out, OPT_INTERFACE_ID, i);
    }
    opt(&mut out, OPT_RELAY_MSG, inner);
    out
}

/// Wraps `msg` received from `peer` on the link whose global address is
/// `link`. `msg` is a client message (hop count 0) or a downstream
/// Relay-forward (hop count + 1, dropped at `max_hops`).
pub fn relay_forward(
    msg: &[u8],
    peer: Ipv6Addr,
    link: Ipv6Addr,
    interface_id: Option<&[u8]>,
    max_hops: u8,
) -> Result<Vec<u8>, Drop> {
    let t = *msg.first().ok_or(Drop::Malformed)?;
    if t == RELAY_FORW {
        let hop = *msg.get(1).ok_or(Drop::Malformed)?;
        if msg.len() < HEADER {
            return Err(Drop::Malformed);
        }
        if hop >= max_hops {
            return Err(Drop::HopLimit);
        }
        let link = if is_global(&peer) {
            Ipv6Addr::UNSPECIFIED
        } else {
            link
        };
        return Ok(forward(hop + 1, link, peer, interface_id, msg));
    }
    if !CLIENT_TYPES.contains(&t) || msg.len() < 4 {
        return Err(Drop::BadType);
    }
    Ok(forward(0, link, peer, interface_id, msg))
}

/// A Relay-reply, taken apart.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    /// `link-address`.
    pub link: Ipv6Addr,
    /// `peer-address`: where the inner message goes.
    pub peer: Ipv6Addr,
    /// The Interface-Id option, if any.
    pub interface_id: Option<Vec<u8>>,
    /// The Relay Message option's content.
    pub inner: Vec<u8>,
}

impl Reply {
    /// The port of `peer`: 547 when the inner message is itself a relay
    /// message for a downstream relay, else 546.
    pub fn peer_port(&self) -> u16 {
        match self.inner.first() {
            Some(&RELAY_FORW | &RELAY_REPL) => SERVER_PORT,
            _ => CLIENT_PORT,
        }
    }
}

/// Parses a Relay-reply.
pub fn parse_reply(pkt: &[u8]) -> Result<Reply, Drop> {
    if pkt.len() < HEADER || pkt[0] != RELAY_REPL {
        return Err(Drop::Malformed);
    }
    let addr = |i: usize| {
        let mut o = [0u8; 16];
        o.copy_from_slice(&pkt[i..i + 16]);
        Ipv6Addr::from(o)
    };
    let (mut interface_id, mut inner) = (None, None);
    let mut rest = &pkt[HEADER..];
    while let [c0, c1, l0, l1, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let v = tail.get(..len).ok_or(Drop::Malformed)?;
        match u16::from_be_bytes([*c0, *c1]) {
            9 if inner.is_none() => inner = Some(v.to_vec()),
            18 if interface_id.is_none() => interface_id = Some(v.to_vec()),
            _ => {}
        }
        rest = &tail[len..];
    }
    if !rest.is_empty() {
        return Err(Drop::Malformed);
    }
    let inner = inner.filter(|i| !i.is_empty()).ok_or(Drop::Malformed)?;
    Ok(Reply {
        link: addr(2),
        peer: addr(18),
        interface_id,
        inner,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn solicit_becomes_relay_forward_golden() {
        let solicit = [1u8, 0xaa, 0xbb, 0xcc];
        let f = relay_forward(&solicit, a("fe80::1"), a("2001:db8::1"), Some(b"eth1"), 8).unwrap();
        let mut want = vec![12, 0];
        want.extend_from_slice(&a("2001:db8::1").octets());
        want.extend_from_slice(&a("fe80::1").octets());
        want.extend_from_slice(&[0, 18, 0, 4, b'e', b't', b'h', b'1']);
        want.extend_from_slice(&[0, 9, 0, 4, 1, 0xaa, 0xbb, 0xcc]);
        assert_eq!(f, want);
    }

    #[test]
    fn downstream_relay_forward_counts_hops_and_stops_at_the_limit() {
        let inner = relay_forward(&[1, 0, 0, 1], a("fe80::5"), a("2001:db8::9"), None, 8).unwrap();
        let f = relay_forward(&inner, a("2001:db8::9"), a("2001:db8::1"), None, 8).unwrap();
        assert_eq!(f[1], 1);
        assert_eq!(&f[2..18], &[0u8; 16]); // source is global: link-address 0
        let mut deep = inner.clone();
        deep[1] = 8;
        assert_eq!(
            relay_forward(&deep, a("fe80::5"), a("2001:db8::1"), None, 8),
            Err(Drop::HopLimit)
        );
        let f = relay_forward(&inner, a("fe80::5"), a("2001:db8::1"), None, 8).unwrap();
        assert_eq!(&f[2..18], &a("2001:db8::1").octets());
    }

    #[test]
    fn hostile_messages_are_dropped() {
        for t in [2u8, 7, 13, 0, 99] {
            assert_eq!(
                relay_forward(&[t, 0, 0, 0], a("fe80::1"), a("2001:db8::1"), None, 8),
                Err(Drop::BadType)
            );
        }
        assert_eq!(
            relay_forward(&[], a("fe80::1"), a("2001:db8::1"), None, 8),
            Err(Drop::Malformed)
        );
        assert_eq!(
            relay_forward(&[12, 0, 1], a("fe80::1"), a("2001:db8::1"), None, 8),
            Err(Drop::Malformed)
        );
    }

    #[test]
    fn relay_reply_parses_and_never_panics() {
        let mut p = vec![13, 0];
        p.extend_from_slice(&a("2001:db8::1").octets());
        p.extend_from_slice(&a("fe80::1").octets());
        p.extend_from_slice(&[0, 18, 0, 4, b'e', b't', b'h', b'1']);
        p.extend_from_slice(&[0, 9, 0, 3, 2, 0, 1]);
        let r = parse_reply(&p).unwrap();
        assert_eq!(r.interface_id.as_deref(), Some(&b"eth1"[..]));
        assert_eq!(r.inner, [2, 0, 1]);
        assert_eq!(r.peer, a("fe80::1"));
        assert_eq!(r.peer_port(), CLIENT_PORT);
        for n in 0..p.len() {
            let _ = parse_reply(&p[..n]);
        }
        assert!(parse_reply(&p[..p.len() - 1]).is_err());
        let mut nested = p.clone();
        let l = nested.len();
        nested[l - 3] = 13;
        assert_eq!(parse_reply(&nested).unwrap().peer_port(), SERVER_PORT);
        let mut no_msg = p[..HEADER].to_vec();
        assert_eq!(parse_reply(&no_msg), Err(Drop::Malformed));
        no_msg[0] = 12;
        assert_eq!(parse_reply(&no_msg), Err(Drop::Malformed));
        assert!(is_global(&a("2001:db8::1")) && is_global(&a("fd00::1")));
        assert!(!is_global(&a("fe80::1")) && !is_global(&a("::")) && !is_global(&a("ff02::1")));
    }
}
