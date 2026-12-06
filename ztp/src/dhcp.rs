//! `DHCPv4` (RFC 2131, options RFC 2132) codec and client state machine.
//! Pure: no sockets, no clock. `Client` is fed packets and says what to send.
//! Only what ZTP reads is decoded; every option is bounds-checked and a
//! malformed packet is dropped, never a panic.

use std::net::Ipv4Addr;

/// Server port.
pub const SERVER_PORT: u16 = 67;
/// Client port.
pub const CLIENT_PORT: u16 = 68;
/// Private option (RFC 3942 range): SHA-256 of the server's SPKI, 32 raw bytes.
pub const OPT_SPKI_SHA256: u8 = 224;
/// Private option (RFC 3942 range): SHA-256 of the config file, 32 raw bytes.
pub const OPT_FILE_SHA256: u8 = 225;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_LIST: u8 = 55;
const OPT_BOOTFILE: u8 = 67;
const OPT_END: u8 = 255;
const OPT_PAD: u8 = 0;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const HEADER_LEN: usize = 236;
/// Largest packet read (a DHCP message is at most 576 bytes by default; 1500 is MTU).
pub const MAX_PACKET: usize = 1500;

/// DHCP message types (option 53) this client uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgType {
    /// DHCPDISCOVER.
    Discover,
    /// DHCPOFFER.
    Offer,
    /// DHCPREQUEST.
    Request,
    /// DHCPACK.
    Ack,
    /// DHCPNAK.
    Nak,
}

impl MsgType {
    fn code(self) -> u8 {
        match self {
            MsgType::Discover => 1,
            MsgType::Offer => 2,
            MsgType::Request => 3,
            MsgType::Ack => 5,
            MsgType::Nak => 6,
        }
    }
    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => MsgType::Discover,
            2 => MsgType::Offer,
            3 => MsgType::Request,
            5 => MsgType::Ack,
            6 => MsgType::Nak,
            _ => return None,
        })
    }
}

/// What a server sent, reduced to the fields ZTP uses.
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

/// Decodes a server-to-client packet. `None` for anything that is not a
/// well-formed BOOTREPLY with the DHCP cookie.
pub fn parse(pkt: &[u8]) -> Option<Reply> {
    if pkt.len() < HEADER_LEN + 4 || pkt[0] != 2 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    if pkt[HEADER_LEN..HEADER_LEN + 4] != COOKIE {
        return None;
    }
    let mut r = Reply {
        xid: u32::from_be_bytes(pkt[4..8].try_into().ok()?),
        yiaddr: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        ..Reply::default()
    };
    r.chaddr.copy_from_slice(&pkt[28..34]);
    let mut i = HEADER_LEN + 4;
    while i < pkt.len() {
        let code = pkt[i];
        if code == OPT_END {
            break;
        }
        if code == OPT_PAD {
            i += 1;
            continue;
        }
        let len = usize::from(*pkt.get(i + 1)?);
        let val = pkt.get(i + 2..i + 2 + len)?;
        match code {
            OPT_MSG_TYPE if len == 1 => r.kind = MsgType::from_code(val[0]),
            OPT_SERVER_ID if len == 4 => r.server_id = addrs(val).first().copied(),
            OPT_SUBNET_MASK if len == 4 => r.subnet_mask = addrs(val).first().copied(),
            OPT_ROUTER => r.routers = addrs(val),
            OPT_DNS => r.dns = addrs(val),
            OPT_LEASE_TIME if len == 4 => {
                r.lease_secs = Some(u32::from_be_bytes(val.try_into().ok()?));
            }
            OPT_BOOTFILE => r.bootfile = Some(val.to_vec()),
            OPT_SPKI_SHA256 => r.spki_sha256 = Some(val.to_vec()),
            OPT_FILE_SHA256 => r.file_sha256 = Some(val.to_vec()),
            _ => {}
        }
        i += 2 + len;
    }
    Some(r)
}

/// Encodes a client message. The broadcast flag is set: the client has no
/// address yet and its socket only receives broadcasts.
fn encode(
    kind: MsgType,
    xid: u32,
    mac: [u8; 6],
    requested: Option<(Ipv4Addr, Ipv4Addr)>,
) -> Vec<u8> {
    let mut p = vec![0u8; HEADER_LEN];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // broadcast flag
    p[28..34].copy_from_slice(&mac);
    p.extend_from_slice(&COOKIE);
    p.extend_from_slice(&[OPT_MSG_TYPE, 1, kind.code()]);
    if let Some((ip, server)) = requested {
        p.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
        p.extend_from_slice(&ip.octets());
        p.extend_from_slice(&[OPT_SERVER_ID, 4]);
        p.extend_from_slice(&server.octets());
    }
    p.extend_from_slice(&[
        OPT_PARAM_LIST,
        7,
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_DNS,
        OPT_LEASE_TIME,
        OPT_BOOTFILE,
        OPT_SPKI_SHA256,
        OPT_FILE_SHA256,
    ]);
    p.push(OPT_END);
    p
}

/// What `Client::on_packet` wants done.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Broadcast this packet.
    Send(Vec<u8>),
    /// The ACK: this is the lease.
    Bound(Reply),
    /// The server refused (NAK).
    Refused,
    /// Not for us, or not expected now.
    Ignore,
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Selecting,
    Requesting { yiaddr: Ipv4Addr, server: Ipv4Addr },
    Done,
}

/// DISCOVER -> first usable OFFER -> REQUEST -> ACK.
#[derive(Debug)]
pub struct Client {
    xid: u32,
    mac: [u8; 6],
    state: State,
}

impl Client {
    /// A client for one interface; `xid` must be random.
    pub fn new(xid: u32, mac: [u8; 6]) -> Self {
        Self {
            xid,
            mac,
            state: State::Selecting,
        }
    }

    /// The packet to (re)send in the current state.
    pub fn outgoing(&self) -> Option<Vec<u8>> {
        match &self.state {
            State::Selecting => Some(encode(MsgType::Discover, self.xid, self.mac, None)),
            State::Requesting { yiaddr, server } => Some(encode(
                MsgType::Request,
                self.xid,
                self.mac,
                Some((*yiaddr, *server)),
            )),
            State::Done => None,
        }
    }

    /// Feeds one received packet.
    pub fn on_packet(&mut self, pkt: &[u8]) -> Step {
        let Some(r) = parse(pkt) else {
            return Step::Ignore;
        };
        if r.xid != self.xid || r.chaddr != self.mac {
            return Step::Ignore;
        }
        match (&self.state, r.kind) {
            (State::Selecting, Some(MsgType::Offer)) => {
                let (Some(server), false) = (r.server_id, r.yiaddr.is_unspecified()) else {
                    return Step::Ignore;
                };
                self.state = State::Requesting {
                    yiaddr: r.yiaddr,
                    server,
                };
                self.outgoing().map_or(Step::Ignore, Step::Send)
            }
            (State::Requesting { yiaddr, server }, Some(MsgType::Ack))
                if r.yiaddr == *yiaddr && r.server_id == Some(*server) =>
            {
                self.state = State::Done;
                Step::Bound(r)
            }
            (State::Requesting { .. }, Some(MsgType::Nak)) => {
                self.state = State::Done;
                Step::Refused
            }
            _ => Step::Ignore,
        }
    }
}

/// A server reply as the lab stub (and the tests) build it.
pub fn encode_reply(kind: MsgType, xid: u32, mac: [u8; 6], r: &Reply) -> Vec<u8> {
    let mut p = vec![0u8; HEADER_LEN];
    p[0] = 2;
    p[1] = 1;
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80;
    p[16..20].copy_from_slice(&r.yiaddr.octets());
    p[28..34].copy_from_slice(&mac);
    p.extend_from_slice(&COOKIE);
    p.extend_from_slice(&[OPT_MSG_TYPE, 1, kind.code()]);
    let mut opt = |code: u8, v: &[u8]| {
        p.push(code);
        p.push(u8::try_from(v.len()).unwrap_or(255));
        p.extend_from_slice(&v[..v.len().min(255)]);
    };
    if let Some(s) = r.server_id {
        opt(OPT_SERVER_ID, &s.octets());
    }
    if let Some(m) = r.subnet_mask {
        opt(OPT_SUBNET_MASK, &m.octets());
    }
    if !r.routers.is_empty() {
        opt(
            OPT_ROUTER,
            &r.routers
                .iter()
                .flat_map(Ipv4Addr::octets)
                .collect::<Vec<_>>(),
        );
    }
    if !r.dns.is_empty() {
        opt(
            OPT_DNS,
            &r.dns.iter().flat_map(Ipv4Addr::octets).collect::<Vec<_>>(),
        );
    }
    if let Some(l) = r.lease_secs {
        opt(OPT_LEASE_TIME, &l.to_be_bytes());
    }
    if let Some(b) = &r.bootfile {
        opt(OPT_BOOTFILE, b);
    }
    if let Some(b) = &r.spki_sha256 {
        opt(OPT_SPKI_SHA256, b);
    }
    if let Some(b) = &r.file_sha256 {
        opt(OPT_FILE_SHA256, b);
    }
    p.push(OPT_END);
    p
}

/// The client packet's `(xid, mac, type)`, for a server (the lab stub).
pub fn parse_request(pkt: &[u8]) -> Option<(u32, [u8; 6], MsgType)> {
    if pkt.len() < HEADER_LEN + 4 || pkt[0] != 1 || pkt[HEADER_LEN..HEADER_LEN + 4] != COOKIE {
        return None;
    }
    let xid = u32::from_be_bytes(pkt[4..8].try_into().ok()?);
    let mac: [u8; 6] = pkt[28..34].try_into().ok()?;
    let mut i = HEADER_LEN + 4;
    while i + 1 < pkt.len() {
        match pkt[i] {
            OPT_END => break,
            OPT_PAD => i += 1,
            code => {
                let len = usize::from(pkt[i + 1]);
                let v = pkt.get(i + 2..i + 2 + len)?;
                if code == OPT_MSG_TYPE && len == 1 {
                    return Some((xid, mac, MsgType::from_code(v[0])?));
                }
                i += 2 + len;
            }
        }
    }
    None
}

/// Why an offer is not used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Option 67 is missing.
    #[error("the DHCP reply has no bootfile name (option 67)")]
    NoUrl,
    /// The lease is unusable (address, mask or router).
    #[error("unusable lease: {0}")]
    BadLease(&'static str),
    /// The URL is not acceptable.
    #[error("unusable URL: {0}")]
    BadUrl(&'static str),
    /// `https://` needs option 224.
    #[error("https URL without a certificate pin (option 224, 32 bytes)")]
    NoPin,
    /// `http://` needs option 225.
    #[error("http URL without a file hash (option 225, 32 bytes)")]
    NoHash,
}

/// A usable offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The address to configure.
    pub address: Ipv4Addr,
    /// Its prefix length.
    pub prefix_len: u8,
    /// The default gateway, if any.
    pub router: Option<Ipv4Addr>,
    /// Resolvers.
    pub dns: Vec<Ipv4Addr>,
    /// The parsed URL.
    pub url: crate::http::Url,
    /// Pin for `https://`.
    pub spki: Option<[u8; 32]>,
    /// Hash for the file (`http://` always has one).
    pub file_hash: Option<[u8; 32]>,
}

fn unicast(a: Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_loopback())
}

fn pin32(v: Option<&Vec<u8>>) -> Result<Option<[u8; 32]>, ()> {
    match v {
        None => Ok(None),
        Some(b) => <[u8; 32]>::try_from(b.as_slice()).map(Some).map_err(|_| ()),
    }
}

/// Decides whether the ACK is usable for ZTP and what to do with it.
pub fn check(r: &Reply) -> Result<Plan, Refusal> {
    if !unicast(r.yiaddr) {
        return Err(Refusal::BadLease("address"));
    }
    let mask = r.subnet_mask.ok_or(Refusal::BadLease("no subnet mask"))?;
    let bits = u32::from(mask);
    // Contiguous ones, at most /30 (a /31 or /32 has no room for a gateway).
    if bits.leading_ones() + bits.trailing_zeros() != 32 || bits.leading_ones() > 30 {
        return Err(Refusal::BadLease("subnet mask"));
    }
    let prefix_len = u8::try_from(bits.leading_ones()).unwrap_or(30);
    let router = r.routers.first().copied();
    if let Some(g) = router {
        let net = |a: Ipv4Addr| u32::from(a) & bits;
        if !unicast(g) || net(g) != net(r.yiaddr) || g == r.yiaddr {
            return Err(Refusal::BadLease("router"));
        }
    }
    if r.dns.iter().any(|d| !unicast(*d)) {
        return Err(Refusal::BadLease("dns server"));
    }
    let raw = r.bootfile.as_deref().ok_or(Refusal::NoUrl)?;
    let text = std::str::from_utf8(raw).map_err(|_| Refusal::BadUrl("not UTF-8"))?;
    let url = crate::http::Url::parse(text).map_err(Refusal::BadUrl)?;
    let spki = pin32(r.spki_sha256.as_ref()).map_err(|()| Refusal::NoPin)?;
    let file_hash = pin32(r.file_sha256.as_ref()).map_err(|()| Refusal::NoHash)?;
    if url.https && spki.is_none() {
        return Err(Refusal::NoPin);
    }
    if !url.https && file_hash.is_none() {
        return Err(Refusal::NoHash);
    }
    if !url.host_is_ip() && r.dns.is_empty() {
        return Err(Refusal::BadUrl("host name but no DNS server (option 6)"));
    }
    Ok(Plan {
        address: r.yiaddr,
        prefix_len,
        router,
        dns: r.dns.clone(),
        url,
        spki,
        file_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

    fn ack() -> Reply {
        Reply {
            yiaddr: Ipv4Addr::new(10, 0, 0, 50),
            server_id: Some(Ipv4Addr::new(10, 0, 0, 1)),
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            routers: vec![Ipv4Addr::new(10, 0, 0, 1)],
            dns: vec![Ipv4Addr::new(10, 0, 0, 1)],
            lease_secs: Some(60),
            bootfile: Some(b"https://10.0.0.1/ztp.yaml".to_vec()),
            spki_sha256: Some(vec![7; 32]),
            ..Reply::default()
        }
    }

    #[test]
    fn full_exchange() {
        let mut c = Client::new(0xabcd, MAC);
        let d = c.outgoing().unwrap();
        assert_eq!(parse_request(&d), Some((0xabcd, MAC, MsgType::Discover)));
        let offer = encode_reply(MsgType::Offer, 0xabcd, MAC, &ack());
        let Step::Send(req) = c.on_packet(&offer) else {
            panic!("no request")
        };
        assert_eq!(parse_request(&req), Some((0xabcd, MAC, MsgType::Request)));
        let reply = encode_reply(MsgType::Ack, 0xabcd, MAC, &ack());
        let Step::Bound(r) = c.on_packet(&reply) else {
            panic!("not bound")
        };
        assert_eq!(
            r.bootfile.as_deref(),
            Some(&b"https://10.0.0.1/ztp.yaml"[..])
        );
        assert_eq!(r.spki_sha256, Some(vec![7; 32]));
        assert_eq!(c.on_packet(&reply), Step::Ignore);
    }

    #[test]
    fn other_xid_mac_and_nak() {
        let mut c = Client::new(1, MAC);
        let offer = |x, m| encode_reply(MsgType::Offer, x, m, &ack());
        assert_eq!(c.on_packet(&offer(2, MAC)), Step::Ignore);
        assert_eq!(c.on_packet(&offer(1, [9; 6])), Step::Ignore);
        assert!(matches!(c.on_packet(&offer(1, MAC)), Step::Send(_)));
        // An ACK for another address is not ours.
        let mut other = ack();
        other.yiaddr = Ipv4Addr::new(10, 0, 0, 99);
        assert_eq!(
            c.on_packet(&encode_reply(MsgType::Ack, 1, MAC, &other)),
            Step::Ignore
        );
        assert_eq!(
            c.on_packet(&encode_reply(MsgType::Nak, 1, MAC, &ack())),
            Step::Refused
        );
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

    #[test]
    fn a_good_offer_is_a_plan() {
        let p = check(&ack()).unwrap();
        assert_eq!(p.prefix_len, 24);
        assert_eq!(p.router, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(p.spki, Some([7; 32]));
        assert!(p.url.https);
    }

    #[test]
    fn https_needs_a_pin_and_http_a_hash() {
        let mut r = ack();
        r.spki_sha256 = None;
        assert_eq!(check(&r), Err(Refusal::NoPin));
        r.spki_sha256 = Some(vec![1; 31]);
        assert_eq!(check(&r), Err(Refusal::NoPin));
        r.spki_sha256 = Some(vec![1; 32]);
        r.bootfile = Some(b"http://10.0.0.1/c.yaml".to_vec());
        assert_eq!(check(&r), Err(Refusal::NoHash));
        r.file_sha256 = Some(vec![2; 32]);
        assert!(check(&r).is_ok());
        r.file_sha256 = Some(vec![2; 5]);
        assert_eq!(check(&r), Err(Refusal::NoHash));
    }

    #[test]
    fn refusals() {
        let bad = |f: &dyn Fn(&mut Reply)| {
            let mut r = ack();
            f(&mut r);
            check(&r).unwrap_err()
        };
        assert!(matches!(
            bad(&|r| r.yiaddr = Ipv4Addr::UNSPECIFIED),
            Refusal::BadLease(_)
        ));
        assert!(matches!(
            bad(&|r| r.yiaddr = Ipv4Addr::new(224, 0, 0, 1)),
            Refusal::BadLease(_)
        ));
        assert!(matches!(
            bad(&|r| r.subnet_mask = None),
            Refusal::BadLease(_)
        ));
        assert!(matches!(
            bad(&|r| r.subnet_mask = Some(Ipv4Addr::new(255, 0, 255, 0))),
            Refusal::BadLease(_)
        ));
        assert!(matches!(
            bad(&|r| r.subnet_mask = Some(Ipv4Addr::BROADCAST)),
            Refusal::BadLease(_)
        ));
        assert!(matches!(
            bad(&|r| r.routers = vec![Ipv4Addr::new(192, 168, 0, 1)]),
            Refusal::BadLease(_)
        ));
        assert!(matches!(
            bad(&|r| r.dns = vec![Ipv4Addr::BROADCAST]),
            Refusal::BadLease(_)
        ));
        assert_eq!(bad(&|r| r.bootfile = None), Refusal::NoUrl);
        assert!(matches!(
            bad(&|r| r.bootfile = Some(vec![0xff, 0xfe])),
            Refusal::BadUrl(_)
        ));
        assert!(matches!(
            bad(&|r| r.bootfile = Some(b"ftp://10.0.0.1/x".to_vec())),
            Refusal::BadUrl(_)
        ));
        // A host name needs a resolver.
        assert!(matches!(
            bad(&|r| {
                r.bootfile = Some(b"https://ztp.example/c.yaml".to_vec());
                r.dns.clear();
            }),
            Refusal::BadUrl(_)
        ));
    }
}
