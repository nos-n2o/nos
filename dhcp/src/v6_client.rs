//! The messages a `DHCPv6` client and its server exchange (RFC 8415 s8, s21),
//! both ways: the lab stub is a server. Only what an address client (`IA_NA`)
//! needs is decoded. Pure; a malformed message is `None`, never a panic.

use std::net::Ipv6Addr;

/// Message types (RFC 8415 s7.3).
pub const SOLICIT: u8 = 1;
pub const ADVERTISE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const RENEW: u8 = 5;
pub const REBIND: u8 = 6;
pub const REPLY: u8 = 7;
pub const RELEASE: u8 = 8;
pub const DECLINE: u8 = 9;

/// Status codes (RFC 8415 s21.13).
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_NO_BINDING: u16 = 3;
pub const STATUS_NOT_ON_LINK: u16 = 4;

const OPT_CLIENTID: u16 = 1;
const OPT_SERVERID: u16 = 2;
const OPT_IA_NA: u16 = 3;
const OPT_IAADDR: u16 = 5;
const OPT_ORO: u16 = 6;
const OPT_PREFERENCE: u16 = 7;
const OPT_ELAPSED_TIME: u16 = 8;
const OPT_STATUS_CODE: u16 = 13;
/// DNS servers (RFC 3646), for `Message::oro`.
pub const OPT_DNS: u16 = 23;
/// NTP servers (RFC 5908), for `Message::oro`.
pub const OPT_NTP: u16 = 56;
/// The server address suboption of `OPT_NTP`.
const NTP_SUBOPTION_SRV_ADDR: u16 = 1;

/// Longest DUID (RFC 8415 s11.1: 128 octets without the type code).
pub const MAX_DUID: usize = 130;

/// An `IA_NA`: the addresses of one interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ia {
    /// The client's name of the association.
    pub iaid: u32,
    /// Seconds; 0 leaves it to the client.
    pub t1: u32,
    /// Seconds; 0 leaves it to the client.
    pub t2: u32,
    /// The status inside the association.
    pub status: Option<u16>,
    /// The addresses.
    pub addresses: Vec<IaAddr>,
}

/// One address of an `IA_NA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IaAddr {
    /// The address.
    pub address: Ipv6Addr,
    /// Preferred lifetime, seconds.
    pub preferred: u32,
    /// Valid lifetime, seconds.
    pub valid: u32,
}

/// A client or server message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// Message type.
    pub kind: u8,
    /// Transaction id, 24 bits.
    pub xid: u32,
    /// The client's DUID.
    pub client_id: Option<Vec<u8>>,
    /// The server's DUID.
    pub server_id: Option<Vec<u8>>,
    /// Hundredths of a second since the client started the exchange.
    pub elapsed: Option<u16>,
    /// The options the client asks for.
    pub oro: Vec<u16>,
    /// The server's preference.
    pub preference: Option<u8>,
    /// The status of the whole message.
    pub status: Option<u16>,
    /// The associations.
    pub ias: Vec<Ia>,
    /// DNS servers.
    pub dns: Vec<Ipv6Addr>,
    /// NTP servers.
    pub ntp: Vec<Ipv6Addr>,
}

/// The options of `v`; `None` when one runs past the end or a header is cut.
fn options(mut v: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while !v.is_empty() {
        let (head, rest) = v.split_first_chunk::<4>()?;
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let (value, rest) = rest.split_at_checked(len)?;
        out.push((u16::from_be_bytes([head[0], head[1]]), value));
        v = rest;
    }
    Some(out)
}

fn put(out: &mut Vec<u8>, code: u16, v: &[u8]) {
    let n = v.len().min(usize::from(u16::MAX)); // one UDP datagram
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&v[..n]);
}

fn u32_at(v: &[u8], i: usize) -> Option<u32> {
    v.get(i..i + 4)?.try_into().ok().map(u32::from_be_bytes)
}

fn status(v: &[u8]) -> Option<u16> {
    v.first_chunk::<2>().map(|b| u16::from_be_bytes(*b))
}

fn addresses(v: &[u8]) -> impl Iterator<Item = Ipv6Addr> + '_ {
    v.as_chunks::<16>().0.iter().map(|c| Ipv6Addr::from(*c))
}

fn parse_ia(v: &[u8]) -> Option<Ia> {
    let mut ia = Ia {
        iaid: u32_at(v, 0)?,
        t1: u32_at(v, 4)?,
        t2: u32_at(v, 8)?,
        ..Ia::default()
    };
    for (code, v) in options(&v[12..])? {
        match code {
            OPT_IAADDR => ia.addresses.push(IaAddr {
                address: (*v.first_chunk::<16>()?).into(),
                preferred: u32_at(v, 16)?,
                valid: u32_at(v, 20)?,
            }),
            OPT_STATUS_CODE => ia.status = Some(status(v)?),
            _ => {}
        }
    }
    Some(ia)
}

/// Decodes a message that is not a relay message.
pub fn parse(pkt: &[u8]) -> Option<Message> {
    let (head, rest) = pkt.split_first_chunk::<4>()?;
    let mut m = Message {
        kind: head[0],
        xid: u32::from_be_bytes([0, head[1], head[2], head[3]]),
        ..Message::default()
    };
    for (code, v) in options(rest)? {
        match code {
            OPT_CLIENTID if v.len() <= MAX_DUID => m.client_id = Some(v.to_vec()),
            OPT_SERVERID if v.len() <= MAX_DUID => m.server_id = Some(v.to_vec()),
            OPT_IA_NA => m.ias.push(parse_ia(v)?),
            OPT_ORO => {
                m.oro = v
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .collect();
            }
            OPT_PREFERENCE => m.preference = v.first().copied(),
            OPT_ELAPSED_TIME => m.elapsed = status(v),
            OPT_STATUS_CODE => m.status = Some(status(v)?),
            OPT_DNS => m.dns = addresses(v).collect(),
            OPT_NTP => {
                m.ntp = options(v)?
                    .into_iter()
                    .filter(|(c, _)| *c == NTP_SUBOPTION_SRV_ADDR)
                    .flat_map(|(_, v)| addresses(v))
                    .collect();
            }
            _ => {}
        }
    }
    Some(m)
}

impl Ia {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for n in [self.iaid, self.t1, self.t2] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        for a in &self.addresses {
            let mut v = a.address.octets().to_vec();
            v.extend_from_slice(&a.preferred.to_be_bytes());
            v.extend_from_slice(&a.valid.to_be_bytes());
            put(&mut out, OPT_IAADDR, &v);
        }
        if let Some(s) = self.status {
            put(&mut out, OPT_STATUS_CODE, &s.to_be_bytes());
        }
        out
    }
}

impl Message {
    /// The bytes on the wire.
    pub fn encode(&self) -> Vec<u8> {
        let octets = |v: &[Ipv6Addr]| v.iter().flat_map(Ipv6Addr::octets).collect::<Vec<_>>();
        let mut out = self.xid.to_be_bytes().to_vec();
        out[0] = self.kind;
        if let Some(v) = &self.client_id {
            put(&mut out, OPT_CLIENTID, v);
        }
        if let Some(v) = &self.server_id {
            put(&mut out, OPT_SERVERID, v);
        }
        if let Some(v) = self.elapsed {
            put(&mut out, OPT_ELAPSED_TIME, &v.to_be_bytes());
        }
        if !self.oro.is_empty() {
            let v: Vec<u8> = self.oro.iter().flat_map(|o| o.to_be_bytes()).collect();
            put(&mut out, OPT_ORO, &v);
        }
        if let Some(v) = self.preference {
            put(&mut out, OPT_PREFERENCE, &[v]);
        }
        if let Some(v) = self.status {
            put(&mut out, OPT_STATUS_CODE, &v.to_be_bytes());
        }
        for ia in &self.ias {
            put(&mut out, OPT_IA_NA, &ia.encode());
        }
        if !self.dns.is_empty() {
            put(&mut out, OPT_DNS, &octets(&self.dns));
        }
        for a in &self.ntp {
            let mut v = Vec::new();
            put(&mut v, NTP_SUBOPTION_SRV_ADDR, &a.octets());
            put(&mut out, OPT_NTP, &v);
        }
        out
    }
}

/// A DUID based on the link-layer address (RFC 8415 s11.4), Ethernet.
pub fn duid_ll(mac: [u8; 6]) -> Vec<u8> {
    let mut d = vec![0, 3, 0, 1];
    d.extend_from_slice(&mac);
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> Message {
        Message {
            kind: REPLY,
            xid: 0x00ab_cdef,
            client_id: Some(duid_ll([2, 0, 0, 0, 0, 1])),
            server_id: Some(vec![0, 1, 9]),
            elapsed: Some(300),
            oro: vec![OPT_DNS, OPT_NTP],
            preference: Some(255),
            status: Some(STATUS_SUCCESS),
            ias: vec![Ia {
                iaid: 7,
                t1: 10,
                t2: 20,
                status: Some(STATUS_NO_BINDING),
                addresses: vec![IaAddr {
                    address: "2001:db8::5".parse().unwrap(),
                    preferred: 30,
                    valid: 40,
                }],
            }],
            dns: vec!["2001:db8::53".parse().unwrap()],
            ntp: vec!["2001:db8::123".parse().unwrap()],
        }
    }

    #[test]
    fn a_message_round_trips_and_keeps_24_bits_of_xid() {
        let p = message().encode();
        assert_eq!(&p[..4], &[7, 0xab, 0xcd, 0xef]);
        assert_eq!(parse(&p), Some(message()));
        assert_eq!(
            parse(&Message::default().encode()),
            Some(Message::default())
        );
    }

    #[test]
    fn a_cut_or_overrunning_message_is_refused_without_a_panic() {
        let p = message().encode();
        for n in 0..p.len() {
            let _ = parse(&p[..n]);
        }
        assert_eq!(parse(&p[..3]), None);
        assert_eq!(parse(&[1, 0, 0, 0, 0, 1, 0]), None, "a cut option header");
        assert_eq!(parse(&[1, 0, 0, 0, 0, 1, 0, 9, 1]), None, "past the end");
        // An `IA_NA` with less than its fixed part, and a cut address in one.
        for body in [
            &[0u8; 11][..],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 1, 1],
        ] {
            let mut m = vec![7, 0, 0, 0];
            put(&mut m, OPT_IA_NA, body);
            assert_eq!(parse(&m), None);
        }
        // A DUID over the limit is as absent.
        let mut m = vec![7, 0, 0, 0];
        put(&mut m, OPT_CLIENTID, &[1; MAX_DUID + 1]);
        assert_eq!(parse(&m).unwrap().client_id, None);
    }
}
