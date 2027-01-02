//! ZTP's `DHCPv4` exchange and the rules for an offer. The packets are
//! `nos_dhcp::v4`. Pure: no sockets, no clock. `Client` is fed packets and says
//! what to send; a malformed packet is dropped, never a panic.

use std::net::Ipv4Addr;

use nos_dhcp::v4::{self, parse, Message, Reply, OPT_FILE_SHA256, OPT_SPKI_SHA256};
use nos_dhcp::{MsgType, OPT_BOOTFILE, OPT_DNS, OPT_LEASE_TIME, OPT_ROUTER, OPT_SUBNET_MASK};

/// A client message: the broadcast flag is set.
fn encode(
    kind: MsgType,
    xid: u32,
    mac: [u8; 6],
    requested: Option<(Ipv4Addr, Ipv4Addr)>,
) -> Vec<u8> {
    v4::encode(&Message {
        requested: requested.map(|(ip, _)| ip),
        server_id: requested.map(|(_, server)| server),
        params: &[
            OPT_SUBNET_MASK,
            OPT_ROUTER,
            OPT_DNS,
            OPT_LEASE_TIME,
            OPT_BOOTFILE,
            OPT_SPKI_SHA256,
            OPT_FILE_SHA256,
        ],
        ..Message::new(kind, xid, mac)
    })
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
    use nos_dhcp::v4::{encode_reply, parse_request};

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
