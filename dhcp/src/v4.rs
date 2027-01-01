//! The client side of `DHCPv4` (RFC 2131, options RFC 2132 and RFC 3442):
//! server replies and client messages, for `nos-ztpd` and `nos-dhcpcd`; and
//! the server side of both, for the lab stub. Pure: no sockets, no clock.

use std::net::Ipv4Addr;

use crate::{
    Builder, MsgType, HEADER_LEN, OPT_BOOTFILE, OPT_CLASSLESS_ROUTES, OPT_CLIENT_ID, OPT_DNS,
    OPT_HOSTNAME, OPT_LEASE_TIME, OPT_MSG_TYPE, OPT_NTP, OPT_PARAM_LIST, OPT_REBIND_TIME,
    OPT_RENEW_TIME, OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK,
};

/// Private option (RFC 3942 range): SHA-256 of the server's SPKI, 32 raw bytes
/// (`nos-ztpd`).
pub const OPT_SPKI_SHA256: u8 = 224;
/// Private option (RFC 3942 range): SHA-256 of the config file, 32 raw bytes
/// (`nos-ztpd`).
pub const OPT_FILE_SHA256: u8 = 225;

/// What a server sent, reduced to the fields a NOS client uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Transaction id.
    pub xid: u32,
    /// Client hardware address of the reply (`chaddr`, first 6 bytes).
    pub chaddr: [u8; 6],
    /// Message type.
    pub kind: Option<MsgType>,
    /// Offered address (`yiaddr`).
    pub yiaddr: Ipv4Addr,
    /// Option 54.
    pub server_id: Option<Ipv4Addr>,
    /// Option 1.
    pub subnet_mask: Option<Ipv4Addr>,
    /// Option 3 (every address; the first is used).
    pub routers: Vec<Ipv4Addr>,
    /// Option 6.
    pub dns: Vec<Ipv4Addr>,
    /// Option 51, seconds.
    pub lease_secs: Option<u32>,
    /// Option 58 (T1), seconds.
    pub renew_secs: Option<u32>,
    /// Option 59 (T2), seconds.
    pub rebind_secs: Option<u32>,
    /// Option 42.
    pub ntp: Vec<Ipv4Addr>,
    /// Option 121 as sent, its parts joined (RFC 3396): see `classless_routes`.
    pub classless: Option<Vec<u8>>,
    /// Option 67, raw bytes.
    pub bootfile: Option<Vec<u8>>,
    /// Option 224, as sent (the check wants exactly 32 bytes).
    pub spki_sha256: Option<Vec<u8>>,
    /// Option 225, as sent.
    pub file_sha256: Option<Vec<u8>>,
}

impl Default for Reply {
    fn default() -> Self {
        Self {
            xid: 0,
            chaddr: [0; 6],
            kind: None,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            server_id: None,
            subnet_mask: None,
            routers: Vec::new(),
            dns: Vec::new(),
            lease_secs: None,
            renew_secs: None,
            rebind_secs: None,
            ntp: Vec::new(),
            classless: None,
            bootfile: None,
            spki_sha256: None,
            file_sha256: None,
        }
    }
}

fn addrs(v: &[u8]) -> Vec<Ipv4Addr> {
    v.as_chunks::<4>()
        .0
        .iter()
        .map(|c| Ipv4Addr::from(*c))
        .collect()
}

fn secs(v: &[u8]) -> Option<u32> {
    v.try_into().ok().map(u32::from_be_bytes)
}

/// Decodes a server-to-client packet. `None` for anything that is not a
/// well-formed BOOTREPLY with the DHCP cookie.
pub fn parse(pkt: &[u8]) -> Option<Reply> {
    if pkt.len() < HEADER_LEN + 4 || pkt[0] != 2 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    let opts = crate::options(pkt)?;
    let mut r = Reply {
        xid: u32::from_be_bytes(pkt[4..8].try_into().ok()?),
        yiaddr: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        ..Reply::default()
    };
    r.chaddr.copy_from_slice(&pkt[28..34]);
    for (code, val) in opts {
        let len = val.len();
        match code {
            OPT_MSG_TYPE if len == 1 => r.kind = MsgType::from_code(val[0]),
            OPT_SERVER_ID if len == 4 => r.server_id = addrs(val).first().copied(),
            OPT_SUBNET_MASK if len == 4 => r.subnet_mask = addrs(val).first().copied(),
            OPT_ROUTER => r.routers = addrs(val),
            OPT_DNS => r.dns = addrs(val),
            OPT_NTP => r.ntp = addrs(val),
            OPT_LEASE_TIME if len == 4 => r.lease_secs = secs(val),
            OPT_RENEW_TIME if len == 4 => r.renew_secs = secs(val),
            OPT_REBIND_TIME if len == 4 => r.rebind_secs = secs(val),
            OPT_CLASSLESS_ROUTES => r.classless.get_or_insert_default().extend_from_slice(val),
            OPT_BOOTFILE => r.bootfile = Some(val.to_vec()),
            OPT_SPKI_SHA256 => r.spki_sha256 = Some(val.to_vec()),
            OPT_FILE_SHA256 => r.file_sha256 = Some(val.to_vec()),
            _ => {}
        }
    }
    Some(r)
}

/// One route of option 121: `(destination, prefix length, router)`.
pub type ClasslessRoute = (Ipv4Addr, u8, Ipv4Addr);

/// The routes of option 121 (RFC 3442): a prefix length, its significant
/// octets, a router. `None` when the data is malformed or a length is over 32.
/// Host bits of a destination are cleared (RFC 3442).
pub fn classless_routes(mut v: &[u8]) -> Option<Vec<ClasslessRoute>> {
    let mut out = Vec::new();
    while let Some((&len, rest)) = v.split_first() {
        if len > 32 {
            return None;
        }
        let n = usize::from(len.div_ceil(8));
        let (dst, rest) = rest.split_at_checked(n)?;
        let (router, rest) = rest.split_first_chunk::<4>()?;
        let mut o = [0u8; 4];
        o[..n].copy_from_slice(dst);
        let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
        let dst = Ipv4Addr::from(u32::from_be_bytes(o) & mask);
        out.push((dst, len, Ipv4Addr::from(*router)));
        v = rest;
    }
    Some(out)
}

/// The inverse of `classless_routes`, for a server.
pub fn encode_classless(routes: &[ClasslessRoute]) -> Vec<u8> {
    let mut out = Vec::new();
    for (dst, len, router) in routes {
        out.push(*len);
        out.extend_from_slice(&dst.octets()[..usize::from(len.div_ceil(8)).min(4)]);
        out.extend_from_slice(&router.octets());
    }
    out
}

/// A client message. An empty or `None` field sends no option.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    /// Message type.
    pub kind: MsgType,
    /// Transaction id.
    pub xid: u32,
    /// Client hardware address.
    pub mac: [u8; 6],
    /// The client's own address (RENEWING, REBINDING, RELEASE), else
    /// unspecified. Without one the broadcast flag is set: the client has no
    /// address yet and its socket only receives broadcasts.
    pub ciaddr: Ipv4Addr,
    /// Option 50.
    pub requested: Option<Ipv4Addr>,
    /// Option 54.
    pub server_id: Option<Ipv4Addr>,
    /// Option 61, with its type octet.
    pub client_id: &'a [u8],
    /// Option 12.
    pub hostname: &'a str,
    /// Option 55.
    pub params: &'a [u8],
}

impl Message<'_> {
    /// A message with only its type.
    pub fn new(kind: MsgType, xid: u32, mac: [u8; 6]) -> Self {
        Self {
            kind,
            xid,
            mac,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested: None,
            server_id: None,
            client_id: &[],
            hostname: "",
            params: &[],
        }
    }
}

/// Encodes a client message.
pub fn encode(m: &Message) -> Vec<u8> {
    let mut b = Builder::new(1, m.xid, m.mac).ciaddr(m.ciaddr);
    if m.ciaddr.is_unspecified() {
        b = b.broadcast();
    }
    b = b.option(OPT_MSG_TYPE, &[m.kind.code()]);
    if let Some(a) = m.requested {
        b = b.option(OPT_REQUESTED_IP, &a.octets());
    }
    if let Some(a) = m.server_id {
        b = b.option(OPT_SERVER_ID, &a.octets());
    }
    for (code, v) in [
        (OPT_CLIENT_ID, m.client_id),
        (OPT_HOSTNAME, m.hostname.as_bytes()),
        (OPT_PARAM_LIST, m.params),
    ] {
        if !v.is_empty() {
            b = b.option(code, v);
        }
    }
    b.finish()
}

/// A server reply as the lab stub (and the tests) build it.
pub fn encode_reply(kind: MsgType, xid: u32, mac: [u8; 6], r: &Reply) -> Vec<u8> {
    let oct = |v: &[Ipv4Addr]| v.iter().flat_map(Ipv4Addr::octets).collect::<Vec<_>>();
    let mut b = Builder::new(2, xid, mac)
        .broadcast()
        .yiaddr(r.yiaddr)
        .option(OPT_MSG_TYPE, &[kind.code()]);
    if let Some(s) = r.server_id {
        b = b.option(OPT_SERVER_ID, &s.octets());
    }
    if let Some(m) = r.subnet_mask {
        b = b.option(OPT_SUBNET_MASK, &m.octets());
    }
    if !r.routers.is_empty() {
        b = b.option(OPT_ROUTER, &oct(&r.routers));
    }
    if !r.dns.is_empty() {
        b = b.option(OPT_DNS, &oct(&r.dns));
    }
    if let Some(l) = r.lease_secs {
        b = b.option(OPT_LEASE_TIME, &l.to_be_bytes());
    }
    for (code, v) in [
        (OPT_RENEW_TIME, r.renew_secs),
        (OPT_REBIND_TIME, r.rebind_secs),
    ] {
        if let Some(s) = v {
            b = b.option(code, &s.to_be_bytes());
        }
    }
    if !r.ntp.is_empty() {
        b = b.option(OPT_NTP, &oct(&r.ntp));
    }
    if let Some(v) = &r.classless {
        b = b.option(OPT_CLASSLESS_ROUTES, v);
    }
    if let Some(v) = &r.bootfile {
        b = b.option(OPT_BOOTFILE, v);
    }
    if let Some(v) = &r.spki_sha256 {
        b = b.option(OPT_SPKI_SHA256, v);
    }
    if let Some(v) = &r.file_sha256 {
        b = b.option(OPT_FILE_SHA256, v);
    }
    b.finish()
}

/// The client packet's `(xid, mac, type)`, for a server (the lab stub).
pub fn parse_request(pkt: &[u8]) -> Option<(u32, [u8; 6], MsgType)> {
    if pkt.len() < HEADER_LEN + 4 || pkt[0] != 1 {
        return None;
    }
    let xid = u32::from_be_bytes(pkt[4..8].try_into().ok()?);
    let mac: [u8; 6] = pkt[28..34].try_into().ok()?;
    let (_, v) = crate::options(pkt)?
        .into_iter()
        .find(|(c, v)| *c == OPT_MSG_TYPE && v.len() == 1)?;
    Some((xid, mac, MsgType::from_code(v[0])?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OPT_END, OPT_PAD};

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const IP: fn(u8) -> Ipv4Addr = |n| Ipv4Addr::new(10, 0, 0, n);

    fn ack() -> Reply {
        Reply {
            yiaddr: IP(50),
            server_id: Some(IP(1)),
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            routers: vec![IP(1)],
            dns: vec![IP(1)],
            lease_secs: Some(60),
            renew_secs: Some(20),
            rebind_secs: Some(40),
            ntp: vec![IP(3)],
            classless: Some(encode_classless(&[
                (Ipv4Addr::UNSPECIFIED, 0, IP(1)),
                (Ipv4Addr::new(192, 0, 2, 128), 25, IP(2)),
            ])),
            bootfile: Some(b"https://10.0.0.1/ztp.yaml".to_vec()),
            spki_sha256: Some(vec![7; 32]),
            file_sha256: Some(vec![8; 32]),
            ..Reply::default()
        }
    }

    #[test]
    fn a_reply_round_trips() {
        let want = Reply {
            xid: 9,
            chaddr: MAC,
            kind: Some(MsgType::Ack),
            ..ack()
        };
        assert_eq!(
            parse(&encode_reply(MsgType::Ack, 9, MAC, &ack())),
            Some(want)
        );
    }

    #[test]
    fn client_messages_carry_what_their_state_needs() {
        let discover = encode(&Message {
            client_id: &[1, 2],
            hostname: "r1",
            params: &[1, 3],
            ..Message::new(MsgType::Discover, 7, MAC)
        });
        assert_eq!(parse_request(&discover), Some((7, MAC, MsgType::Discover)));
        assert_eq!(discover[10], 0x80, "broadcast flag without an address");
        let opts = crate::options(&discover).unwrap();
        assert_eq!(
            opts,
            vec![(53, &[1u8][..]), (61, &[1, 2]), (12, b"r1"), (55, &[1, 3])]
        );
        let renew = encode(&Message {
            ciaddr: IP(50),
            ..Message::new(MsgType::Request, 7, MAC)
        });
        assert_eq!(&renew[12..16], &[10, 0, 0, 50]);
        assert_eq!(renew[10], 0);
        let decline = encode(&Message {
            requested: Some(IP(50)),
            server_id: Some(IP(1)),
            ..Message::new(MsgType::Decline, 7, MAC)
        });
        let opts = crate::options(&decline).unwrap();
        assert_eq!(opts[1], (50, &[10, 0, 0, 50][..]));
        assert_eq!(opts[2], (54, &[10, 0, 0, 1][..]));
        assert_eq!(parse_request(&discover[..200]), None);
    }

    #[test]
    fn option_121_follows_rfc_3442() {
        // The examples of RFC 3442: 10.0.0.0/8 and 10.27.129.0/24.
        let v = [8, 10, 10, 0, 0, 1, 24, 10, 27, 129, 10, 0, 0, 2];
        assert_eq!(
            classless_routes(&v),
            Some(vec![
                (Ipv4Addr::new(10, 0, 0, 0), 8, IP(1)),
                (Ipv4Addr::new(10, 27, 129, 0), 24, IP(2)),
            ])
        );
        assert_eq!(classless_routes(&[]), Some(vec![]));
        // Host bits are cleared, 32 is the longest prefix.
        assert_eq!(
            classless_routes(&[25, 10, 0, 0, 255, 10, 0, 0, 1]).unwrap()[0].0,
            IP(128)
        );
        assert!(classless_routes(&[32, 1, 2, 3, 4, 10, 0, 0, 1]).is_some());
        assert!(classless_routes(&[33, 1, 2, 3, 4, 5, 10, 0, 0, 1]).is_none());
        for n in 1..v.len() {
            assert_eq!(classless_routes(&v[..n]).is_some(), n == 6, "{n}");
        }
        // Cut in two options (RFC 3396): joined.
        let p = Builder::new(2, 1, MAC)
            .option(121, &v[..4])
            .option(121, &v[4..])
            .finish();
        assert_eq!(parse(&p).unwrap().classless.as_deref(), Some(&v[..]));
    }

    #[test]
    fn malformed_packets_are_dropped() {
        let good = encode_reply(MsgType::Offer, 1, MAC, &ack());
        assert!(parse(&good).is_some());
        for n in 0..good.len() - 1 {
            // Every truncation parses to None or to a reply, never panics.
            let _ = parse(&good[..n]);
        }
        let mut bad = good.clone();
        bad[0] = 1;
        assert!(parse(&bad).is_none());
        let mut bad = good.clone();
        bad[HEADER_LEN] = 0;
        assert!(parse(&bad).is_none());
        // An option whose length runs past the packet.
        let mut long = good[..HEADER_LEN + 4].to_vec();
        long.extend_from_slice(&[OPT_BOOTFILE, 200, b'x']);
        assert!(parse(&long).is_none());
        // Wrong-sized fixed options are ignored.
        let mut odd = good[..HEADER_LEN + 4].to_vec();
        odd.extend_from_slice(&[OPT_SERVER_ID, 3, 1, 2, 3, OPT_END]);
        assert_eq!(parse(&odd).unwrap().server_id, None);
        let mut pad = good[..HEADER_LEN + 4].to_vec();
        pad.extend_from_slice(&[OPT_PAD, OPT_PAD, OPT_MSG_TYPE, 1, 2, OPT_END]);
        assert_eq!(parse(&pad).unwrap().kind, Some(MsgType::Offer));
    }
}
