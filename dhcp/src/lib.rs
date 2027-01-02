//! `nos-dhcp`: the DHCP packet pieces `nos-ztpd`, `nos-relayd` and
//! `nos-dhcpcd` share, with no NOS dependencies (#1743, #1841, #2068): the
//! fixed header, the cookie, a bounded option walker and builder, and an
//! IPv4/UDP frame builder. `agent` (v4 relay edits, option 82) and `v6` (relay
//! messages) serve `nos-relayd`; `v4` and `v6_client` are the client messages.
//! State machines are not here.
//!
//! Every reader is bounds-checked: a malformed packet is `None`, never a panic.

use std::net::Ipv4Addr;

pub mod agent;
pub mod v4;
pub mod v6;
pub mod v6_client;

/// Server port.
pub const SERVER_PORT: u16 = 67;
/// Client port.
pub const CLIENT_PORT: u16 = 68;
/// Bytes before the cookie (RFC 2131 figure 1: up to and including `file`).
pub const HEADER_LEN: usize = 236;
/// The magic cookie that starts the options (RFC 2131 s3).
pub const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Largest packet read (a DHCP message is at most 576 bytes by default; 1500 is MTU).
pub const MAX_PACKET: usize = 1500;

pub const OPT_PAD: u8 = 0;
pub const OPT_SUBNET_MASK: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS: u8 = 6;
pub const OPT_HOSTNAME: u8 = 12;
pub const OPT_NTP: u8 = 42;
pub const OPT_REQUESTED_IP: u8 = 50;
pub const OPT_LEASE_TIME: u8 = 51;
pub const OPT_MSG_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub const OPT_PARAM_LIST: u8 = 55;
pub const OPT_RENEW_TIME: u8 = 58;
pub const OPT_REBIND_TIME: u8 = 59;
pub const OPT_CLIENT_ID: u8 = 61;
pub const OPT_BOOTFILE: u8 = 67;
/// Classless static routes (RFC 3442).
pub const OPT_CLASSLESS_ROUTES: u8 = 121;
pub const OPT_END: u8 = 255;

/// DHCP message types (option 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgType {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl MsgType {
    pub fn code(self) -> u8 {
        match self {
            MsgType::Discover => 1,
            MsgType::Offer => 2,
            MsgType::Request => 3,
            MsgType::Decline => 4,
            MsgType::Ack => 5,
            MsgType::Nak => 6,
            MsgType::Release => 7,
            MsgType::Inform => 8,
        }
    }

    pub fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => MsgType::Discover,
            2 => MsgType::Offer,
            3 => MsgType::Request,
            4 => MsgType::Decline,
            5 => MsgType::Ack,
            6 => MsgType::Nak,
            7 => MsgType::Release,
            8 => MsgType::Inform,
            _ => return None,
        })
    }
}

/// The options of `pkt`, in order, as `(code, value)`. `None` when the packet is
/// shorter than the header, lacks the cookie, or an option runs past the end.
/// Pad (0) is skipped; End (255) stops the walk.
pub fn options(pkt: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    if pkt.len() < HEADER_LEN + 4 || pkt[HEADER_LEN..HEADER_LEN + 4] != COOKIE {
        return None;
    }
    let mut out = Vec::new();
    let mut i = HEADER_LEN + 4;
    while i < pkt.len() {
        match pkt[i] {
            OPT_END => break,
            OPT_PAD => i += 1,
            code => {
                let len = usize::from(*pkt.get(i + 1)?);
                out.push((code, pkt.get(i + 2..i + 2 + len)?));
                i += 2 + len;
            }
        }
    }
    Some(out)
}

/// Builds a packet: a zeroed header, the cookie, then options; `finish` adds End.
#[derive(Debug, Clone)]
pub struct Builder(Vec<u8>);

impl Builder {
    /// `op` 1 = BOOTREQUEST, 2 = BOOTREPLY; Ethernet `htype`, `hlen` 6.
    pub fn new(op: u8, xid: u32, mac: [u8; 6]) -> Self {
        let mut p = vec![0u8; HEADER_LEN];
        p[0] = op;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[28..34].copy_from_slice(&mac);
        p.extend_from_slice(&COOKIE);
        Self(p)
    }

    /// Sets the broadcast flag (`flags` bit 15).
    #[must_use]
    pub fn broadcast(mut self) -> Self {
        self.0[10] = 0x80;
        self
    }

    /// Sets `ciaddr`.
    #[must_use]
    pub fn ciaddr(mut self, a: Ipv4Addr) -> Self {
        self.0[12..16].copy_from_slice(&a.octets());
        self
    }

    /// Sets `yiaddr`.
    #[must_use]
    pub fn yiaddr(mut self, a: Ipv4Addr) -> Self {
        self.0[16..20].copy_from_slice(&a.octets());
        self
    }

    /// Appends an option; a value over 255 bytes is cut (RFC 2132 has no more).
    #[must_use]
    pub fn option(mut self, code: u8, value: &[u8]) -> Self {
        let v = &value[..value.len().min(255)];
        self.0.push(code);
        self.0.push(u8::try_from(v.len()).unwrap_or(255)); // cut above
        self.0.extend_from_slice(v);
        self
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.0.push(OPT_END);
        self.0
    }
}

/// The Internet checksum (RFC 1071) over `data`.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let [b] = rest {
        sum += u32::from(*b) << 8;
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0xFFFF) // folded above: fits
}

/// An IPv4 + UDP packet (no link header): TTL 64, DF clear, UDP checksum set.
/// `None` when the payload does not fit one IP packet.
pub fn ipv4_udp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(8 + payload.len()).ok()?;
    let total = udp_len.checked_add(20)?;
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.0.octets());
    p[16..20].copy_from_slice(&dst.0.octets());
    let ck = checksum(&p);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend_from_slice(&src.1.to_be_bytes());
    udp.extend_from_slice(&dst.1.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&src.0.octets());
    pseudo.extend_from_slice(&dst.0.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&udp);
    // RFC 768: a computed zero is sent as all ones.
    let uck = match checksum(&pseudo) {
        0 => 0xFFFF,
        c => c,
    };
    udp[6..8].copy_from_slice(&uck.to_be_bytes());
    p.extend_from_slice(&udp);
    Some(p)
}

/// The data of an IPv4 packet that holds a whole UDP datagram, the inverse of
/// `ipv4_udp`. Checksums are not checked: a packet socket on a virtual link
/// sees them before the sender's offload has filled them in.
pub fn udp_payload(ip: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_be_bytes(*ip.get(2..)?.first_chunk()?));
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let fragment = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]) & 0x3fff;
    if ip[0] >> 4 != 4 || ihl < 20 || fragment != 0 || *ip.get(9)? != 17 {
        return None;
    }
    // Bytes past the length are the padding of the frame.
    let udp = ip.get(ihl..len)?;
    let len = usize::from(u16::from_be_bytes(*udp.get(4..)?.first_chunk()?));
    udp.get(8..len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_and_walker_round_trip() {
        let p = Builder::new(1, 0xAABB_CCDD, [1, 2, 3, 4, 5, 6])
            .broadcast()
            .option(OPT_MSG_TYPE, &[MsgType::Discover.code()])
            .option(OPT_PAD + 82, &[1, 2, 3])
            .finish();
        assert_eq!(&p[4..8], &0xAABB_CCDDu32.to_be_bytes());
        assert_eq!(p[10], 0x80);
        let o = options(&p).unwrap();
        assert_eq!(o, vec![(53, &[1u8][..]), (82, &[1, 2, 3][..])]);
        assert_eq!(MsgType::from_code(1), Some(MsgType::Discover));
        for t in 1..=8 {
            assert_eq!(MsgType::from_code(t).unwrap().code(), t);
        }
        assert_eq!(MsgType::from_code(0), None);
    }

    #[test]
    fn walker_rejects_short_cookieless_and_overrunning_packets() {
        let p = Builder::new(1, 1, [0; 6]).option(53, &[1]).finish();
        for n in 0..p.len() {
            let _ = options(&p[..n]); // never panics
        }
        assert!(options(&p[..HEADER_LEN]).is_none());
        let mut bad = p.clone();
        bad[HEADER_LEN] = 0;
        assert!(options(&bad).is_none());
        // An option whose length runs past the end.
        let mut over = p;
        let n = over.len();
        over.truncate(n - 1);
        over.extend_from_slice(&[60, 200]);
        assert!(options(&over).is_none());
    }

    #[test]
    fn checksum_vector_and_ip_udp_frame() {
        // RFC 1071 section 3 example data.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            !0xddf2u16
        );
        let f = ipv4_udp(
            (Ipv4Addr::new(10, 0, 0, 1), 67),
            (Ipv4Addr::new(10, 0, 0, 9), 68),
            b"hello",
        )
        .unwrap();
        assert_eq!(f.len(), 20 + 8 + 5);
        // A valid IP header sums to zero, and so does UDP with its pseudo header.
        assert_eq!(checksum(&f[..20]), 0);
        let mut ps = Vec::new();
        ps.extend_from_slice(&f[12..20]);
        ps.extend_from_slice(&[0, 17]);
        ps.extend_from_slice(&f[24..26]);
        ps.extend_from_slice(&f[20..]);
        assert_eq!(checksum(&ps), 0);
        assert!(ipv4_udp(
            (Ipv4Addr::LOCALHOST, 1),
            (Ipv4Addr::LOCALHOST, 2),
            &vec![0; 70_000]
        )
        .is_none());
    }

    #[test]
    fn udp_payload_undoes_ipv4_udp_and_refuses_the_rest() {
        let at = (Ipv4Addr::LOCALHOST, 67);
        let good = ipv4_udp(at, at, b"data").unwrap();
        assert_eq!(udp_payload(&good), Some(&b"data"[..]));
        // The padding of a short Ethernet frame.
        let padded = [good.clone(), vec![0; 20]].concat();
        assert_eq!(udp_payload(&padded), Some(&b"data"[..]));
        for n in 0..good.len() {
            assert_eq!(udp_payload(&good[..n]), None, "{n}");
        }
        // Version, header length, total length, more fragments, offset,
        // protocol, UDP length over the end, UDP length under its header.
        for (at, v) in [
            (0, 0x65),
            (0, 0x44),
            (3, 10),
            (6, 0x20),
            (7, 1),
            (9, 6),
            (25, 200),
            (25, 7),
        ] {
            let mut bad = good.clone();
            bad[at] = v;
            assert_eq!(udp_payload(&bad), None, "{at}");
        }
        let empty = ipv4_udp(at, at, b"").unwrap();
        assert_eq!(udp_payload(&empty), Some(&b""[..]));
    }
}
