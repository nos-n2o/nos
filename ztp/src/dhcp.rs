//! `DHCPv4` (RFC 2131, options RFC 2132) codec and client state machine.
//! Pure: no sockets, no clock. `Client` is fed packets and says what to send.
//! Only what ZTP reads is decoded; every option is bounds-checked and a
//! malformed packet is dropped, never a panic.

use std::net::Ipv4Addr;

use nos_dhcp::{
    Builder, OPT_BOOTFILE, OPT_DNS, OPT_LEASE_TIME, OPT_MSG_TYPE, OPT_PARAM_LIST, OPT_REQUESTED_IP,
    OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK,
};
pub use nos_dhcp::{MsgType, CLIENT_PORT, MAX_PACKET, SERVER_PORT};

/// Private option (RFC 3942 range): SHA-256 of the server's SPKI, 32 raw bytes.
pub const OPT_SPKI_SHA256: u8 = 224;
/// Private option (RFC 3942 range): SHA-256 of the config file, 32 raw bytes.
pub const OPT_FILE_SHA256: u8 = 225;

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
    if pkt.len() < 236 + 4 || pkt[0] != 2 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    let opts = nos_dhcp::options(pkt)?;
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
            OPT_LEASE_TIME if len == 4 => {
                r.lease_secs = Some(u32::from_be_bytes(val.try_into().ok()?));
            }
            OPT_BOOTFILE => r.bootfile = Some(val.to_vec()),
            OPT_SPKI_SHA256 => r.spki_sha256 = Some(val.to_vec()),
            OPT_FILE_SHA256 => r.file_sha256 = Some(val.to_vec()),
            _ => {}
        }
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
    let mut b = Builder::new(1, xid, mac)
        .broadcast()
        .option(OPT_MSG_TYPE, &[kind.code()]);
    if let Some((ip, server)) = requested {
        b = b
            .option(OPT_REQUESTED_IP, &ip.octets())
            .option(OPT_SERVER_ID, &server.octets());
    }
    b.option(
        OPT_PARAM_LIST,
        &[
            OPT_SUBNET_MASK,
            OPT_ROUTER,
            OPT_DNS,
            OPT_LEASE_TIME,
            OPT_BOOTFILE,
            OPT_SPKI_SHA256,
            OPT_FILE_SHA256,
        ],
    )
    .finish()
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
    if pkt.len() < 236 + 4 || pkt[0] != 1 {
        return None;
    }
    let xid = u32::from_be_bytes(pkt[4..8].try_into().ok()?);
    let mac: [u8; 6] = pkt[28..34].try_into().ok()?;
    let (_, v) = nos_dhcp::options(pkt)?
        .into_iter()
        .find(|(c, v)| *c == OPT_MSG_TYPE && v.len() == 1)?;
    Some((xid, mac, MsgType::from_code(v[0])?))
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
    use nos_dhcp::{HEADER_LEN, OPT_END, OPT_PAD};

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
