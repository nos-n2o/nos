//! The relay agent's `DHCPv4` packet edits (RFC 1542, 2131, 3046, 3527, 5107).
//! Pure: bytes in, bytes or a drop reason out. Never panics on hostile input.

use std::net::Ipv4Addr;

use crate::{options, COOKIE, HEADER_LEN, OPT_END, OPT_PAD};

/// Relay agent information option (RFC 3046).
pub const OPT_AGENT_INFO: u8 = 82;
/// Circuit ID sub-option.
pub const SUB_CIRCUIT_ID: u8 = 1;
/// Remote ID sub-option.
pub const SUB_REMOTE_ID: u8 = 2;
/// Link selection sub-option (RFC 3527).
pub const SUB_LINK_SELECTION: u8 = 5;
/// Server identifier override sub-option (RFC 5107).
pub const SUB_SERVER_ID_OVERRIDE: u8 = 11;

/// Why a packet is not relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drop {
    /// Short, no cookie, a bad option, wrong `op` or `hlen`.
    Malformed,
    /// `hops` reached the limit.
    HopLimit,
    /// `giaddr` is an address of this relay.
    GiaddrSpoof,
    /// Option 82 from a client while `giaddr` is 0 (RFC 3046 s2.1).
    Option82Present,
}

/// What to add as option 82.
#[derive(Debug, Clone, Default)]
pub struct AgentInfo {
    /// Sub-option 1.
    pub circuit_id: Vec<u8>,
    /// Sub-option 2.
    pub remote_id: Option<Vec<u8>>,
    /// Sub-option 5.
    pub link_selection: Option<Ipv4Addr>,
    /// Sub-option 11.
    pub server_id_override: Option<Ipv4Addr>,
}

impl AgentInfo {
    /// The option body (the sub-options), `None` when it exceeds 255 bytes.
    fn body(&self) -> Option<Vec<u8>> {
        let mut b = Vec::new();
        let mut sub = |code: u8, v: &[u8]| -> Option<()> {
            b.push(code);
            b.push(u8::try_from(v.len()).ok()?);
            b.extend_from_slice(v);
            Some(())
        };
        if !self.circuit_id.is_empty() {
            sub(SUB_CIRCUIT_ID, &self.circuit_id)?;
        }
        if let Some(r) = &self.remote_id {
            sub(SUB_REMOTE_ID, r)?;
        }
        if let Some(a) = self.link_selection {
            sub(SUB_LINK_SELECTION, &a.octets())?;
        }
        if let Some(a) = self.server_id_override {
            sub(SUB_SERVER_ID_OVERRIDE, &a.octets())?;
        }
        (b.len() <= 255).then_some(b)
    }
}

/// How to relay one client packet.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// Written to `giaddr` when it is 0.
    pub giaddr: Ipv4Addr,
    /// Addresses of this relay: a `giaddr` among them is a spoof.
    pub own: &'a [Ipv4Addr],
    /// Drop at this many hops.
    pub max_hops: u8,
    /// Option 82 to add, if any.
    pub agent: Option<&'a AgentInfo>,
    /// Largest packet to send (IP payload), the MTU minus 28.
    pub max_len: usize,
}

/// A relayed request.
#[derive(Debug, PartialEq, Eq)]
pub struct Relayed {
    /// The packet for the servers.
    pub pkt: Vec<u8>,
    /// Option 82 did not fit: sent without it.
    pub option82_skipped: bool,
}

fn ip_at(p: &[u8], i: usize) -> Ipv4Addr {
    Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3])
}

/// Offset of the End option (or the packet end).
fn end_offset(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < HEADER_LEN + 4 || pkt[HEADER_LEN..HEADER_LEN + 4] != COOKIE {
        return None;
    }
    let mut i = HEADER_LEN + 4;
    while i < pkt.len() {
        match pkt[i] {
            OPT_END => return Some(i),
            OPT_PAD => i += 1,
            _ => {
                let len = usize::from(*pkt.get(i + 1)?);
                if i + 2 + len > pkt.len() {
                    return None;
                }
                i += 2 + len;
            }
        }
    }
    Some(pkt.len())
}

/// Checks a request and rewrites it for the servers (RFC 1542 s4.1.1, RFC 3046).
pub fn relay_request(pkt: &[u8], r: &Request<'_>) -> Result<Relayed, Drop> {
    let end = end_offset(pkt).ok_or(Drop::Malformed)?;
    if pkt[0] != 1 || pkt[2] > 16 {
        return Err(Drop::Malformed);
    }
    if pkt[3] >= r.max_hops {
        return Err(Drop::HopLimit);
    }
    let giaddr = ip_at(pkt, 24);
    let has82 = options(pkt)
        .ok_or(Drop::Malformed)?
        .iter()
        .any(|(c, _)| *c == OPT_AGENT_INFO);
    let mut out = pkt[..end].to_vec();
    out[3] += 1; // < max_hops <= 255
    let mut skipped = false;
    if giaddr.is_unspecified() {
        if has82 {
            return Err(Drop::Option82Present);
        }
        out[24..28].copy_from_slice(&r.giaddr.octets());
        if let Some(body) = r.agent.and_then(AgentInfo::body) {
            if out.len() + 2 + body.len() < r.max_len {
                out.push(OPT_AGENT_INFO);
                // body.len() <= 255, checked in `body`
                out.push(u8::try_from(body.len()).unwrap_or(255));
                out.extend_from_slice(&body);
            } else {
                skipped = true;
            }
        } else if r.agent.is_some() {
            skipped = true;
        }
    } else if r.own.contains(&giaddr) {
        return Err(Drop::GiaddrSpoof);
    }
    out.push(OPT_END);
    Ok(Relayed {
        pkt: out,
        option82_skipped: skipped,
    })
}

/// A server reply, ready for the client.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    /// The packet without option 82.
    pub pkt: Vec<u8>,
    /// `giaddr` as the server echoed it.
    pub giaddr: Ipv4Addr,
    /// Sub-option 1 of the echoed option 82.
    pub circuit_id: Option<Vec<u8>>,
    /// `ciaddr`.
    pub ciaddr: Ipv4Addr,
    /// `yiaddr`.
    pub yiaddr: Ipv4Addr,
    /// The broadcast flag.
    pub broadcast: bool,
    /// `chaddr` when `htype` is 1 and `hlen` is 6.
    pub mac: Option<[u8; 6]>,
}

/// Parses a server reply (`op` 2) and strips option 82 (RFC 3046 s2.2).
pub fn parse_reply(pkt: &[u8]) -> Result<Reply, Drop> {
    end_offset(pkt).ok_or(Drop::Malformed)?;
    if pkt[0] != 2 || pkt[2] > 16 {
        return Err(Drop::Malformed);
    }
    let opts = options(pkt).ok_or(Drop::Malformed)?;
    let mut circuit_id = None;
    let mut out = pkt[..HEADER_LEN + 4].to_vec();
    for (code, v) in &opts {
        if *code == OPT_AGENT_INFO {
            circuit_id = sub_option(v, SUB_CIRCUIT_ID);
        } else {
            out.push(*code);
            // `options` returned it, so it fits one length byte
            out.push(u8::try_from(v.len()).unwrap_or(255));
            out.extend_from_slice(v);
        }
    }
    out.push(OPT_END);
    let mac = (pkt[1] == 1 && pkt[2] == 6).then(|| {
        let mut m = [0u8; 6];
        m.copy_from_slice(&pkt[28..34]);
        m
    });
    Ok(Reply {
        pkt: out,
        giaddr: ip_at(pkt, 24),
        circuit_id,
        ciaddr: ip_at(pkt, 12),
        yiaddr: ip_at(pkt, 16),
        broadcast: pkt[10] & 0x80 != 0,
        mac,
    })
}

/// The first sub-option `code` of an option 82 body.
pub fn sub_option(mut body: &[u8], code: u8) -> Option<Vec<u8>> {
    while let [c, l, rest @ ..] = body {
        let l = usize::from(*l);
        let v = rest.get(..l)?;
        if *c == code {
            return Some(v.to_vec());
        }
        body = &rest[l..];
    }
    None
}

/// How the relay hands a reply to the client (RFC 2131 s4.1).
#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    /// UDP unicast to `ciaddr`.
    Unicast(Ipv4Addr),
    /// UDP broadcast on the client link.
    Broadcast,
    /// Frame to the client MAC, IP destination `yiaddr`.
    L2(Ipv4Addr, [u8; 6]),
}

/// Picks the delivery of `r`.
pub fn delivery(r: &Reply) -> Delivery {
    if !r.ciaddr.is_unspecified() {
        return Delivery::Unicast(r.ciaddr);
    }
    match r.mac {
        Some(m) if !r.broadcast && !r.yiaddr.is_unspecified() => Delivery::L2(r.yiaddr, m),
        _ => Delivery::Broadcast,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Builder, MsgType, OPT_MSG_TYPE};

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

    fn discover() -> Vec<u8> {
        Builder::new(1, 7, MAC)
            .option(OPT_MSG_TYPE, &[MsgType::Discover.code()])
            .finish()
    }

    fn agent() -> AgentInfo {
        AgentInfo {
            circuit_id: b"eth1".to_vec(),
            remote_id: Some(b"r1".to_vec()),
            link_selection: Some(Ipv4Addr::new(10, 0, 0, 0)),
            server_id_override: Some(Ipv4Addr::new(10, 0, 0, 1)),
        }
    }

    fn req<'a>(agent: Option<&'a AgentInfo>, own: &'a [Ipv4Addr]) -> Request<'a> {
        Request {
            giaddr: Ipv4Addr::new(10, 0, 0, 1),
            own,
            max_hops: 8,
            agent,
            max_len: 1472,
        }
    }

    #[test]
    fn fills_giaddr_hops_and_option_82_last() {
        let a = agent();
        let r = relay_request(&discover(), &req(Some(&a), &[])).unwrap();
        assert!(!r.option82_skipped);
        assert_eq!(&r.pkt[24..28], &[10, 0, 0, 1]);
        assert_eq!(r.pkt[3], 1);
        let o = options(&r.pkt).unwrap();
        assert_eq!(o.last().unwrap().0, OPT_AGENT_INFO);
        assert_eq!(
            o.last().unwrap().1,
            &[
                1, 4, b'e', b't', b'h', b'1', 2, 2, b'r', b'1', 5, 4, 10, 0, 0, 0, 11, 4, 10, 0, 0,
                1
            ]
        );
        assert_eq!(*r.pkt.last().unwrap(), OPT_END);
    }

    #[test]
    fn no_agent_info_without_config_and_when_too_big() {
        let r = relay_request(&discover(), &req(None, &[])).unwrap();
        assert!(options(&r.pkt)
            .unwrap()
            .iter()
            .all(|(c, _)| *c != OPT_AGENT_INFO));
        let a = agent();
        let mut q = req(Some(&a), &[]);
        q.max_len = discover().len() + 5;
        let r = relay_request(&discover(), &q).unwrap();
        assert!(r.option82_skipped);
        assert!(options(&r.pkt)
            .unwrap()
            .iter()
            .all(|(c, _)| *c != OPT_AGENT_INFO));
        let big = AgentInfo {
            circuit_id: vec![1; 200],
            remote_id: Some(vec![2; 100]),
            ..Default::default()
        };
        assert!(
            relay_request(&discover(), &req(Some(&big), &[]))
                .unwrap()
                .option82_skipped
        );
    }

    #[test]
    fn hostile_requests_are_dropped() {
        let own = [Ipv4Addr::new(10, 0, 0, 1)];
        let mut p = discover();
        p[3] = 8;
        assert_eq!(relay_request(&p, &req(None, &own)), Err(Drop::HopLimit));
        let mut p = discover();
        p[24..28].copy_from_slice(&[10, 0, 0, 1]);
        assert_eq!(relay_request(&p, &req(None, &own)), Err(Drop::GiaddrSpoof));
        // Another relay's giaddr passes untouched, hops + 1, no option 82.
        p[24..28].copy_from_slice(&[10, 9, 9, 9]);
        let a = agent();
        let r = relay_request(&p, &req(Some(&a), &own)).unwrap();
        assert_eq!(&r.pkt[24..28], &[10, 9, 9, 9]);
        assert_eq!(r.pkt[3], 1);
        assert!(options(&r.pkt)
            .unwrap()
            .iter()
            .all(|(c, _)| *c != OPT_AGENT_INFO));
        let with82 = Builder::new(1, 1, MAC).option(82, &[1, 1, 1]).finish();
        assert_eq!(
            relay_request(&with82, &req(None, &own)),
            Err(Drop::Option82Present)
        );
        let mut p = discover();
        p[0] = 2;
        assert_eq!(relay_request(&p, &req(None, &[])), Err(Drop::Malformed));
        let mut p = discover();
        p[2] = 17;
        assert_eq!(relay_request(&p, &req(None, &[])), Err(Drop::Malformed));
        let p = discover();
        for n in 0..HEADER_LEN + 4 {
            assert!(relay_request(&p[..n], &req(None, &[])).is_err());
        }
        let mut over = discover();
        over.pop();
        over.extend_from_slice(&[60, 200]);
        assert_eq!(relay_request(&over, &req(None, &[])), Err(Drop::Malformed));
    }

    #[test]
    fn reply_loses_option_82_and_is_delivered_by_the_rules() {
        let p = Builder::new(2, 7, MAC)
            .yiaddr(Ipv4Addr::new(10, 0, 0, 50))
            .option(OPT_MSG_TYPE, &[MsgType::Offer.code()])
            .option(OPT_AGENT_INFO, &[1, 4, b'e', b't', b'h', b'1', 2, 1, 9])
            .finish();
        let r = parse_reply(&p).unwrap();
        assert_eq!(r.circuit_id.as_deref(), Some(&b"eth1"[..]));
        let o = options(&r.pkt).unwrap();
        assert_eq!(o, vec![(OPT_MSG_TYPE, &[2u8][..])]);
        assert_eq!(delivery(&r), Delivery::L2(Ipv4Addr::new(10, 0, 0, 50), MAC));
        let b = Builder::new(2, 7, MAC)
            .broadcast()
            .yiaddr(Ipv4Addr::new(10, 0, 0, 50))
            .finish();
        assert_eq!(delivery(&parse_reply(&b).unwrap()), Delivery::Broadcast);
        let nak = Builder::new(2, 7, MAC).finish();
        assert_eq!(delivery(&parse_reply(&nak).unwrap()), Delivery::Broadcast);
        let mut uni = Builder::new(2, 7, MAC).finish();
        uni[12..16].copy_from_slice(&[10, 0, 0, 7]);
        assert_eq!(
            delivery(&parse_reply(&uni).unwrap()),
            Delivery::Unicast(Ipv4Addr::new(10, 0, 0, 7))
        );
        // A request is not a reply.
        assert_eq!(parse_reply(&discover()), Err(Drop::Malformed));
        assert_eq!(sub_option(&[1, 9, 1], 1), None);
        assert_eq!(sub_option(&[], 1), None);
    }
}
