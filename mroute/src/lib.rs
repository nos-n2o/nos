//! Linux multicast routing for `nos-mrouted` (#1827): the `MRT_*`/`MRT6_*`
//! API (VIFs, MFC entries, upcalls, counters) and the raw IGMP, MLD and PIM
//! sockets. No NOS dependencies. The kernel structs are packed here (pure,
//! unit-tested); every syscall is in `sys.rs` (excluded from coverage, its
//! real test is `nos-e2e mroute`).
//!
//! Kernel facts (#1827 spike, kernel 6.x/7.x):
//! - 32 VIFs (and, separately, 32 MIFs) per table; the register VIF takes one.
//! - One MRT socket per table and family: `MRT_TABLE` must come before `MRT_INIT`.
//! - Changing an entry's iif is an `ADD_MFC` overwrite in place (never DEL+ADD).
//! - `WRONGVIF` is rate limited by the kernel to about one per 3 s per entry.
//! - `pimreg<table>` must be enslaved to the VRF, or a decapsulated Register
//!   is looked up in the wrong table (`set_master`).
//! - `CAP_NET_ADMIN` (MRT) and `CAP_NET_RAW` (raw sockets, `SO_BINDTODEVICE`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

mod sys;

pub use sys::{addresses, ifindex, set_master, MrtSocket, Packet, PimSocket, Received};

/// A kernel virtual interface index (VIF for IPv4, MIF for IPv6).
pub type VifId = u16;

/// VIFs (or MIFs) per table.
pub const MAX_VIFS: usize = 32;

/// `224.0.0.13` / `ff02::d`, all PIM routers.
pub const ALL_PIM_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 13);
/// See [`ALL_PIM_ROUTERS_V4`].
pub const ALL_PIM_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xd);
/// `224.0.0.22`, where `IGMPv3` reports go (joined on every VIF, or the kernel
/// drops them before the MRT socket sees them: #1827 spike).
pub const IGMPV3_REPORTS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 22);
/// `ff02::16`, where `MLDv2` reports go.
pub const MLDV2_REPORTS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);

const VIFF_REGISTER: u8 = 0x4;
const VIFF_USE_IFINDEX: u8 = 0x8;
const MIFF_REGISTER: u8 = 0x1;

/// What a kernel upcall reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpcallKind {
    /// No MFC entry for the packet's `(S,G)`.
    NoCache,
    /// The packet arrived on a VIF that is not the entry's iif.
    WrongVif,
    /// A packet sent to the register VIF (the whole packet follows).
    WholePkt,
    /// Any other message type.
    Other(u8),
}

impl UpcallKind {
    fn from_code(c: u8) -> Self {
        match c {
            1 => Self::NoCache,
            2 => Self::WrongVif,
            3 => Self::WholePkt,
            c => Self::Other(c),
        }
    }
}

/// One kernel upcall on an MRT socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upcall {
    /// What happened.
    pub kind: UpcallKind,
    /// The VIF the packet arrived on (the register VIF for `WholePkt`).
    pub vif: VifId,
    /// The packet's source.
    pub source: IpAddr,
    /// The packet's group.
    pub group: IpAddr,
    /// For `WholePkt`: the original multicast packet (IP header included);
    /// empty otherwise.
    pub packet: Vec<u8>,
}

/// One kernel MFC entry: `(source, group)` from `iif` to `oifs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mfc {
    /// The source.
    pub source: IpAddr,
    /// The group.
    pub group: IpAddr,
    /// The incoming VIF.
    pub iif: VifId,
    /// The outgoing VIFs, each with its TTL threshold (1 forwards everything).
    pub oifs: Vec<(VifId, u8)>,
}

/// `struct vifctl` (IPv4, 16 bytes) for `MRT_ADD_VIF`/`MRT_DEL_VIF`:
/// `ifindex` `None` is the register VIF.
#[must_use]
pub fn vifctl(vif: VifId, ifindex: Option<u32>, threshold: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&vif.to_ne_bytes());
    b[2] = if ifindex.is_some() {
        VIFF_USE_IFINDEX
    } else {
        VIFF_REGISTER
    };
    b[3] = threshold;
    b[8..12].copy_from_slice(&ifindex.unwrap_or(0).to_ne_bytes());
    b
}

/// `struct mif6ctl` (IPv6, 12 bytes) for `MRT6_ADD_MIF`.
#[must_use]
pub fn mif6ctl(mif: VifId, ifindex: Option<u32>, threshold: u8) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0..2].copy_from_slice(&mif.to_ne_bytes());
    b[2] = if ifindex.is_some() { 0 } else { MIFF_REGISTER };
    b[3] = threshold;
    // `mif6c_pifi` is a u16 ifindex.
    let pifi = u16::try_from(ifindex.unwrap_or(0)).unwrap_or(0);
    b[4..6].copy_from_slice(&pifi.to_ne_bytes());
    b
}

/// `struct mfcctl` (IPv4, 60 bytes) for `MRT_ADD_MFC`/`MRT_DEL_MFC`.
#[must_use]
pub fn mfcctl(source: Ipv4Addr, group: Ipv4Addr, iif: VifId, oifs: &[(VifId, u8)]) -> [u8; 60] {
    let mut b = [0u8; 60];
    b[0..4].copy_from_slice(&source.octets());
    b[4..8].copy_from_slice(&group.octets());
    b[8..10].copy_from_slice(&iif.to_ne_bytes());
    b[10..42].fill(255);
    for &(v, ttl) in oifs {
        if usize::from(v) < MAX_VIFS && v != iif {
            b[10 + usize::from(v)] = ttl.max(1);
        }
    }
    b
}

fn sockaddr_in6(a: Ipv6Addr) -> [u8; 28] {
    let mut b = [0u8; 28];
    let family = u16::try_from(libc::AF_INET6).unwrap_or(10);
    b[0..2].copy_from_slice(&family.to_ne_bytes());
    b[8..24].copy_from_slice(&a.octets());
    b
}

/// `struct mf6cctl` (IPv6, 92 bytes) for `MRT6_ADD_MFC`/`MRT6_DEL_MFC`. The
/// kernel has no per-MIF TTL for IPv6: the threshold is the MIF's.
#[must_use]
pub fn mf6cctl(source: Ipv6Addr, group: Ipv6Addr, iif: VifId, oifs: &[(VifId, u8)]) -> [u8; 92] {
    let mut b = [0u8; 92];
    b[0..28].copy_from_slice(&sockaddr_in6(source));
    b[28..56].copy_from_slice(&sockaddr_in6(group));
    b[56..58].copy_from_slice(&iif.to_ne_bytes());
    for &(v, _) in oifs {
        if usize::from(v) < 256 && v != iif {
            b[60 + usize::from(v) / 8] |= 1 << (v % 8);
        }
    }
    b
}

/// The `struct sioc_sg_req` (IPv4, 32 bytes) of `SIOCGETSGCNT`.
#[must_use]
pub fn sg_req_v4(source: Ipv4Addr, group: Ipv4Addr) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&source.octets());
    b[4..8].copy_from_slice(&group.octets());
    b
}

/// The `struct sioc_sg_req6` (IPv6, 80 bytes) of `SIOCGETSGCNT_IN6`.
#[must_use]
pub fn sg_req_v6(source: Ipv6Addr, group: Ipv6Addr) -> [u8; 80] {
    let mut b = [0u8; 80];
    b[0..28].copy_from_slice(&sockaddr_in6(source));
    b[28..56].copy_from_slice(&sockaddr_in6(group));
    b
}

/// Packets, bytes and wrong-interface packets of a filled `sg_req_*`.
#[must_use]
pub fn sg_counts(req: &[u8]) -> (u64, u64, u64) {
    let at = req.len() - 24;
    let w = |i: usize| {
        let mut a = [0u8; 8];
        a.copy_from_slice(&req[at + i * 8..at + i * 8 + 8]);
        u64::from_ne_bytes(a)
    };
    (w(0), w(1), w(2))
}

/// Parses what an IPv4 MRT socket read: `Some` for a kernel upcall
/// (`struct igmpmsg` overlays the IP header: message type at byte 8, a zero
/// at byte 9, the protocol byte of a real packet), `None` for an IGMP packet.
#[must_use]
pub fn parse_upcall_v4(d: &[u8]) -> Option<Upcall> {
    if d.len() < 20 || d[9] != 0 {
        return None;
    }
    let kind = UpcallKind::from_code(d[8]);
    let ip = |o: usize| IpAddr::V4(Ipv4Addr::new(d[o], d[o + 1], d[o + 2], d[o + 3]));
    Some(Upcall {
        kind,
        vif: u16::from(d[10]) | (u16::from(d[11]) << 8),
        source: ip(12),
        group: ip(16),
        packet: if kind == UpcallKind::WholePkt {
            d[20..].to_vec()
        } else {
            Vec::new()
        },
    })
}

/// Parses what an IPv6 MRT socket read: `Some` for a kernel upcall
/// (`struct mrt6msg`: a zero byte, the type, the MIF in host order, 4 pad
/// bytes, source, group), `None` for an `ICMPv6` message (its type is never 0).
#[must_use]
pub fn parse_upcall_v6(d: &[u8]) -> Option<Upcall> {
    if d.len() < 40 || d[0] != 0 {
        return None;
    }
    let kind = UpcallKind::from_code(d[1]);
    let ip = |o: usize| {
        let mut a = [0u8; 16];
        a.copy_from_slice(&d[o..o + 16]);
        IpAddr::V6(Ipv6Addr::from(a))
    };
    Some(Upcall {
        kind,
        vif: u16::from_ne_bytes([d[2], d[3]]),
        source: ip(8),
        group: ip(24),
        packet: if kind == UpcallKind::WholePkt {
            d[40..].to_vec()
        } else {
            Vec::new()
        },
    })
}

/// The `ICMP6_FILTER` words passing only MLD (130, 131, 132, 143).
#[must_use]
pub fn mld_filter() -> [u32; 8] {
    let mut f = [u32::MAX; 8];
    for t in [130u8, 131, 132, 143] {
        f[usize::from(t >> 5)] &= !(1u32 << (t & 31));
    }
    f
}

/// A netlink `RTM_NEWLINK` setting `IFLA_MASTER` of `ifindex` to `master`.
#[must_use]
pub fn setlink_master_msg(ifindex: u32, master: u32, seq: u32) -> Vec<u8> {
    const RTM_NEWLINK: u16 = 16;
    const NLM_F_REQUEST_ACK: u16 = 0x1 | 0x4;
    const IFLA_MASTER: u16 = 10;
    let mut m = Vec::with_capacity(40);
    m.extend_from_slice(&40u32.to_ne_bytes());
    m.extend_from_slice(&RTM_NEWLINK.to_ne_bytes());
    m.extend_from_slice(&NLM_F_REQUEST_ACK.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    // ifinfomsg: family, pad, type, index, flags, change
    m.extend_from_slice(&[0, 0, 0, 0]);
    m.extend_from_slice(&ifindex.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&8u16.to_ne_bytes());
    m.extend_from_slice(&IFLA_MASTER.to_ne_bytes());
    m.extend_from_slice(&master.to_ne_bytes());
    m
}

/// The error of a netlink ack (`NLMSG_ERROR`), `Ok` for a zero error.
///
/// # Errors
/// The kernel's errno, or `InvalidData` for a short or foreign reply.
pub fn parse_ack(d: &[u8]) -> std::io::Result<()> {
    if d.len() < 20 || u16::from_ne_bytes([d[4], d[5]]) != 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no netlink ack",
        ));
    }
    match i32::from_ne_bytes([d[16], d[17], d[18], d[19]]) {
        0 => Ok(()),
        e => Err(std::io::Error::from_raw_os_error(-e)),
    }
}

/// One control message in the kernel's layout: a `cmsghdr` then `data`, padded.
fn cmsg(level: libc::c_int, kind: libc::c_int, data: &[u8]) -> Vec<u8> {
    let word = size_of::<usize>();
    let len = word + 8 + data.len();
    let mut b = len.to_ne_bytes().to_vec();
    b.extend_from_slice(&level.to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(data);
    b.resize(len.next_multiple_of(word), 0);
    b
}

/// The control data of a unicast send from `source` (a local address) with
/// `ttl` as TTL or hop limit (`None`: the socket's).
#[must_use]
pub fn source_cmsgs(source: IpAddr, ttl: Option<u8>) -> Vec<u8> {
    let (level, ttl_kind, mut b) = match source {
        IpAddr::V4(a) => {
            // in_pktinfo: ifindex 0 (routed), ipi_spec_dst (the source), ipi_addr.
            let mut info = [0u8; 12];
            info[4..8].copy_from_slice(&a.octets());
            let level = libc::IPPROTO_IP;
            (level, libc::IP_TTL, cmsg(level, libc::IP_PKTINFO, &info))
        }
        IpAddr::V6(a) => {
            // in6_pktinfo: the source, ifindex 0.
            let mut info = [0u8; 20];
            info[..16].copy_from_slice(&a.octets());
            let level = libc::IPPROTO_IPV6;
            (
                level,
                libc::IPV6_HOPLIMIT,
                cmsg(level, libc::IPV6_PKTINFO, &info),
            )
        }
    };
    if let Some(t) = ttl {
        b.extend(cmsg(level, ttl_kind, &i32::from(t).to_ne_bytes()));
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vifctl_layout() {
        let b = vifctl(3, Some(7), 1);
        assert_eq!(&b[0..4], &[3, 0, VIFF_USE_IFINDEX, 1]);
        assert_eq!(&b[8..12], &7u32.to_ne_bytes());
        assert_eq!(vifctl(31, None, 1)[2], VIFF_REGISTER);
        let m = mif6ctl(2, Some(9), 1);
        assert_eq!((m[0], m[2], m[3], m[4]), (2, 0, 1, 9));
        assert_eq!(mif6ctl(2, None, 1)[2], MIFF_REGISTER);
    }

    #[test]
    fn mfcctl_layout_skips_iif_and_out_of_range() {
        let b = mfcctl(
            Ipv4Addr::new(10, 1, 0, 2),
            Ipv4Addr::new(232, 1, 1, 1),
            0,
            &[(1, 1), (0, 1), (40, 1), (2, 0)],
        );
        assert_eq!(&b[0..8], &[10, 1, 0, 2, 232, 1, 1, 1]);
        assert_eq!(b[10], 255, "iif never an oif");
        assert_eq!(b[11], 1);
        assert_eq!(b[12], 1, "ttl 0 means 1");
        assert!(b[13..42].iter().all(|&t| t == 255));
        assert!(b[42..].iter().all(|&t| t == 0));
        let s: Ipv6Addr = "fd01::2".parse().unwrap();
        let g: Ipv6Addr = "ff3e::1:1".parse().unwrap();
        let b = mf6cctl(s, g, 1, &[(0, 1), (1, 1), (9, 1)]);
        assert_eq!(&b[8..24], &s.octets());
        assert_eq!(&b[36..52], &g.octets());
        assert_eq!(b[56], 1);
        assert_eq!(b[60], 1, "mif 0");
        assert_eq!(b[61], 2, "mif 9, iif 1 skipped");
    }

    #[test]
    fn sg_counts_reads_the_tail() {
        let mut r = sg_req_v4(Ipv4Addr::LOCALHOST, Ipv4Addr::new(239, 1, 1, 1)).to_vec();
        r[8..16].copy_from_slice(&5u64.to_ne_bytes());
        r[16..24].copy_from_slice(&500u64.to_ne_bytes());
        r[24..32].copy_from_slice(&2u64.to_ne_bytes());
        assert_eq!(sg_counts(&r), (5, 500, 2));
        let r6 = sg_req_v6(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
        assert_eq!(sg_counts(&r6), (0, 0, 0));
    }

    #[test]
    fn upcalls_parse_and_packets_do_not() {
        let mut d = vec![0u8; 24];
        d[8] = 3;
        d[10] = 2;
        d[12..16].copy_from_slice(&[10, 1, 0, 2]);
        d[16..20].copy_from_slice(&[232, 1, 1, 1]);
        let u = parse_upcall_v4(&d).unwrap();
        assert_eq!(u.kind, UpcallKind::WholePkt);
        assert_eq!((u.vif, u.packet.len()), (2, 4));
        assert_eq!(u.group, "232.1.1.1".parse::<IpAddr>().unwrap());
        d[9] = 2;
        assert!(parse_upcall_v4(&d).is_none());
        assert!(parse_upcall_v4(&d[..10]).is_none());
        let mut d = vec![0u8; 40];
        d[1] = 2;
        d[2..4].copy_from_slice(&5u16.to_ne_bytes());
        d[24] = 0xff;
        let u = parse_upcall_v6(&d).unwrap();
        assert_eq!((u.kind, u.vif), (UpcallKind::WrongVif, 5));
        assert_eq!(u.packet, Vec::<u8>::new());
        d[0] = 143;
        assert!(parse_upcall_v6(&d).is_none());
        d[0] = 0;
        d[1] = 9;
        assert_eq!(parse_upcall_v6(&d).unwrap().kind, UpcallKind::Other(9));
        assert_eq!(
            parse_upcall_v6(&d).map(|u| u.kind == UpcallKind::NoCache),
            Some(false)
        );
        d[1] = 1;
        assert_eq!(parse_upcall_v6(&d).unwrap().kind, UpcallKind::NoCache);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn source_cmsgs_layout() {
        let word = |b: &[u8], o: usize| i32::from_ne_bytes(b[o..o + 4].try_into().unwrap());
        let b = source_cmsgs("10.0.0.1".parse().unwrap(), Some(63));
        // 16 + 12 padded to 32, then 16 + 4 padded to 24.
        assert_eq!(b.len(), 56);
        assert_eq!((b[0], word(&b, 8)), (28, libc::IPPROTO_IP));
        assert_eq!(word(&b, 12), libc::IP_PKTINFO);
        assert_eq!(&b[16..28], &[0, 0, 0, 0, 10, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!((b[32], word(&b, 44)), (20, libc::IP_TTL));
        assert_eq!(word(&b, 48), 63);
        let s: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let b = source_cmsgs(s.into(), None);
        assert_eq!((b.len(), b[0], word(&b, 8)), (40, 36, libc::IPPROTO_IPV6));
        assert_eq!(word(&b, 12), libc::IPV6_PKTINFO);
        assert_eq!(&b[16..32], &s.octets());
        assert_eq!(source_cmsgs(s.into(), Some(5)).len(), 64);
    }

    #[test]
    fn mld_filter_passes_only_mld() {
        let f = mld_filter();
        let blocked = |t: u8| f[usize::from(t >> 5)] & (1 << (t & 31)) != 0;
        assert!(!blocked(130) && !blocked(131) && !blocked(132) && !blocked(143));
        assert!(blocked(128) && blocked(133) && blocked(0));
    }

    #[test]
    fn netlink_setlink_and_ack() {
        let m = setlink_master_msg(5, 9, 1);
        assert_eq!(m.len(), 40);
        assert_eq!(&m[20..24], &5u32.to_ne_bytes());
        assert_eq!(&m[36..40], &9u32.to_ne_bytes());
        let mut ack = vec![0u8; 36];
        ack[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert!(parse_ack(&ack).is_ok());
        ack[16..20].copy_from_slice(&(-17i32).to_ne_bytes());
        assert_eq!(parse_ack(&ack).unwrap_err().raw_os_error(), Some(17));
        assert!(parse_ack(&[0; 4]).is_err());
    }
}
