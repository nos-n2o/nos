//! Every syscall of `nos-mroute`: the MRT/MRT6 sockets, the raw PIM socket,
//! `SIOCGETSGCNT` and the netlink `IFLA_MASTER` write. Excluded from
//! coverage (only a real kernel exercises it: `nos-e2e mroute`, `pim-*`).

#![allow(
    unsafe_code,
    reason = "MRT setsockopt structs, recvmsg cmsg, SIOCGETSGCNT and AsyncFd: socket2 exposes none"
)]

use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};

use socket2::{Domain, MsgHdr, Protocol, SockAddr, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::{
    mf6cctl, mfcctl, mif6ctl, mld_filter, parse_ack, parse_upcall_v4, parse_upcall_v6,
    setlink_master_msg, sg_counts, sg_req_v4, sg_req_v6, source_cmsgs, vifctl, Mfc, Upcall, VifId,
};

const MRT_INIT: libc::c_int = 200;
const MRT_ADD_VIF: libc::c_int = 202;
const MRT_DEL_VIF: libc::c_int = 203;
const MRT_ADD_MFC: libc::c_int = 204;
const MRT_DEL_MFC: libc::c_int = 205;
const MRT_ASSERT: libc::c_int = 207;
const MRT_PIM: libc::c_int = 208;
const MRT_TABLE: libc::c_int = 209;
const SIOCGETSGCNT: libc::c_ulong = 0x89E1;
const ICMP6_FILTER: libc::c_int = 1;
const IPV6_CHECKSUM: libc::c_int = 7;

/// The interface index of `name`, 0 if unknown.
#[must_use]
pub fn ifindex(name: &str) -> u32 {
    CString::new(name)
        .ok()
        // SAFETY: a valid NUL-terminated string.
        .map_or(0, |c| unsafe { libc::if_nametoindex(c.as_ptr()) })
}

/// The addresses of device `name` with their prefix length (`getifaddrs`).
#[must_use]
pub fn addresses(name: &str) -> Vec<(IpAddr, u8)> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list freed below; every node and
    // its sockaddrs stay valid until freeifaddrs.
    unsafe {
        if libc::getifaddrs(&raw mut head) != 0 {
            return out;
        }
        let mut p = head;
        while !p.is_null() {
            let ifa = &*p;
            p = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }
            if std::ffi::CStr::from_ptr(ifa.ifa_name).to_bytes() != name.as_bytes() {
                continue;
            }
            let fam = i32::from((*ifa.ifa_addr).sa_family);
            let (addr, mask) = if fam == libc::AF_INET {
                let a = &*ifa.ifa_addr.cast::<libc::sockaddr_in>();
                let m = ifa.ifa_netmask.cast::<libc::sockaddr_in>();
                let bits = if m.is_null() {
                    32
                } else {
                    u32::from_be((*m).sin_addr.s_addr).count_ones()
                };
                (
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))),
                    bits,
                )
            } else if fam == libc::AF_INET6 {
                let a = &*ifa.ifa_addr.cast::<libc::sockaddr_in6>();
                let m = ifa.ifa_netmask.cast::<libc::sockaddr_in6>();
                let bits = if m.is_null() {
                    128
                } else {
                    (*m).sin6_addr.s6_addr.iter().map(|b| b.count_ones()).sum()
                };
                (IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)), bits)
            } else {
                continue;
            };
            out.push((addr, u8::try_from(mask).unwrap_or(0)));
        }
        libc::freeifaddrs(head);
    }
    out
}

fn set_raw(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: &[u8]) -> io::Result<()> {
    // SAFETY: `v` outlives the call and the length is its length.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            v.as_ptr().cast(),
            libc::socklen_t::try_from(v.len()).unwrap_or(0),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_int(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: i32) -> io::Result<()> {
    set_raw(fd, level, opt, &v.to_ne_bytes())
}

/// Makes `master` (a VRF device) the master of `ifindex` (`pimreg<table>`).
///
/// # Errors
/// The socket or the kernel's refusal.
pub fn set_master(ifindex: u32, master: u32) -> io::Result<()> {
    let s = Socket::new(
        Domain::from(libc::AF_NETLINK),
        Type::RAW,
        Some(Protocol::from(libc::NETLINK_ROUTE)),
    )?;
    s.send(&setlink_master_msg(ifindex, master, 1))?;
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 512];
    let n = s.recv(&mut buf)?;
    // SAFETY: `recv` initialised the first `n` bytes.
    let d: Vec<u8> = buf[..n]
        .iter()
        .map(|b| unsafe { b.assume_init() })
        .collect();
    parse_ack(&d)
}

fn register(s: Socket) -> io::Result<AsyncFd<Socket>> {
    s.set_nonblocking(true)?;
    // SAFETY: `s` is an owning socket2::Socket: its fd stays open and
    // unchanged until it drops with the AsyncFd.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage -- AsyncFd::register contract above
    unsafe { AsyncFd::register(s) }.map_err(io::Error::from)
}

/// A packet read from a raw socket, with its arrival interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// IP source.
    pub source: IpAddr,
    /// IP destination (from the packet info).
    pub destination: Option<IpAddr>,
    /// Arrival interface index.
    pub ifindex: u32,
    /// TTL or hop limit it arrived with (0: unknown).
    pub ttl: u8,
    /// IPv4: the whole IP packet (header included); IPv6: the payload.
    pub data: Vec<u8>,
}

/// What an MRT socket read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// A kernel upcall.
    Upcall(Upcall),
    /// An IGMP (v4) or MLD (v6) packet.
    Packet(Packet),
}

fn recv_one(fd: RawFd, buf: &mut [u8]) -> io::Result<Packet> {
    // SAFETY: every pointer handed to recvmsg points into locals that live to
    // the end of the function; the cmsg walk stays inside `msg_controllen`.
    unsafe {
        let mut name: socket2::SockAddrStorage = std::mem::zeroed();
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut ctrl = [0u64; 32];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = (&raw mut name).cast();
        msg.msg_namelen =
            libc::socklen_t::try_from(size_of::<socket2::SockAddrStorage>()).unwrap_or(128);
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&ctrl) as _;
        let n = libc::recvmsg(fd, &raw mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let source = SockAddr::new(name, msg.msg_namelen)
            .as_socket()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |s| s.ip());
        let mut ifindex = 0u32;
        let mut destination = None;
        // IPv4 raw sockets read the IP header: its TTL is byte 8.
        let mut ttl = if source.is_ipv4() {
            buf.get(8).copied().unwrap_or(0)
        } else {
            0
        };
        let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
        while !c.is_null() {
            let h = &*c;
            if h.cmsg_level == libc::IPPROTO_IP && h.cmsg_type == libc::IP_PKTINFO {
                let p = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::in_pktinfo>());
                ifindex = u32::try_from(p.ipi_ifindex).unwrap_or(0);
                destination = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(p.ipi_addr.s_addr))));
            } else if h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_PKTINFO {
                let p = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::in6_pktinfo>());
                ifindex = p.ipi6_ifindex;
                destination = Some(IpAddr::V6(Ipv6Addr::from(p.ipi6_addr.s6_addr)));
            } else if h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_HOPLIMIT {
                let v = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>());
                ttl = u8::try_from(v).unwrap_or(0);
            }
            c = libc::CMSG_NXTHDR(&raw const msg, c);
        }
        let len = usize::try_from(n).unwrap_or(0).min(buf.len());
        Ok(Packet {
            source,
            destination,
            ifindex,
            ttl,
            data: buf[..len].to_vec(),
        })
    }
}

fn mreqn(group: Ipv4Addr, ifindex: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0..4].copy_from_slice(&group.octets());
    b[8..12].copy_from_slice(&ifindex.to_ne_bytes());
    b
}

fn join(fd: RawFd, group: IpAddr, ifindex: u32, leave: bool) -> io::Result<()> {
    match group {
        IpAddr::V4(g) => {
            let opt = if leave {
                libc::IP_DROP_MEMBERSHIP
            } else {
                libc::IP_ADD_MEMBERSHIP
            };
            set_raw(fd, libc::IPPROTO_IP, opt, &mreqn(g, ifindex))
        }
        IpAddr::V6(g) => {
            let opt = if leave {
                libc::IPV6_DROP_MEMBERSHIP
            } else {
                libc::IPV6_ADD_MEMBERSHIP
            };
            let mut b = [0u8; 20];
            b[0..16].copy_from_slice(&g.octets());
            b[16..20].copy_from_slice(&ifindex.to_ne_bytes());
            set_raw(fd, libc::IPPROTO_IPV6, opt, &b)
        }
    }
}

fn set_multicast_if(fd: RawFd, v6: bool, ifindex: u32) -> io::Result<()> {
    if v6 {
        set_int(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            i32::try_from(ifindex).unwrap_or(0),
        )
    } else {
        set_raw(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            &mreqn(Ipv4Addr::UNSPECIFIED, ifindex),
        )
    }
}

fn dest(dst: IpAddr, ifindex: u32) -> SockAddr {
    match dst {
        IpAddr::V4(a) => SockAddr::from(SocketAddrV4::new(a, 0)),
        IpAddr::V6(a) => {
            let scope = if a.segments()[0] & 0xff0f == 0xff02 || a.segments()[0] == 0xfe80 {
                ifindex
            } else {
                0
            };
            SockAddr::from(SocketAddr::V6(SocketAddrV6::new(a, 0, 0, scope)))
        }
    }
}

/// One table's multicast routing socket for one family (`IPPROTO_IGMP` or
/// `IPPROTO_ICMPV6`): VIFs, MFC entries, upcalls, and the IGMP/MLD packets
/// of the router side.
pub struct MrtSocket {
    inner: AsyncFd<Socket>,
    v6: bool,
}

impl MrtSocket {
    /// Opens the socket of `table` (`MRT_TABLE` then `MRT_INIT`), with PIM
    /// (register VIF, `WHOLEPKT`) and `WRONGVIF` upcalls on. `vrf`: the VRF
    /// device to bind to (so only its links' IGMP/MLD is read).
    ///
    /// # Errors
    /// `EADDRINUSE` when another process holds the table's socket, `EPERM`
    /// without `CAP_NET_ADMIN`, `ENOPROTOOPT` without multiple-table support.
    pub fn open(v6: bool, table: u32, vrf: Option<&str>) -> io::Result<Self> {
        let (domain, proto, level) = if v6 {
            (Domain::IPV6, Protocol::ICMPV6, libc::IPPROTO_IPV6)
        } else {
            (
                Domain::IPV4,
                Protocol::from(libc::IPPROTO_IGMP),
                libc::IPPROTO_IP,
            )
        };
        let s = Socket::new(domain, Type::RAW, Some(proto))?;
        if let Some(v) = vrf {
            s.bind_device(Some(v.as_bytes()))?;
        }
        let fd = s.as_raw_fd();
        set_int(fd, level, MRT_TABLE, i32::try_from(table).unwrap_or(0))?;
        set_int(fd, level, MRT_INIT, 1)?;
        set_int(fd, level, MRT_PIM, 1)?;
        set_int(fd, level, MRT_ASSERT, 1)?;
        if v6 {
            let f: Vec<u8> = mld_filter().iter().flat_map(|w| w.to_ne_bytes()).collect();
            set_raw(fd, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &f)?;
            set_int(fd, level, libc::IPV6_RECVPKTINFO, 1)?;
            set_int(fd, level, libc::IPV6_MULTICAST_HOPS, 1)?;
            set_int(fd, level, libc::IPV6_MULTICAST_LOOP, 0)?;
            // Hop-by-hop Router Alert (MLD, RFC 2711): next header (filled by
            // the kernel), length 0, RA option 0x05 len 2 value 0, PadN.
            set_raw(fd, level, libc::IPV6_HOPOPTS, &[0, 0, 5, 2, 0, 0, 1, 0])?;
        } else {
            set_int(fd, level, libc::IP_PKTINFO, 1)?;
            set_int(fd, level, libc::IP_MULTICAST_TTL, 1)?;
            set_int(fd, level, libc::IP_MULTICAST_LOOP, 0)?;
            // Router Alert (RFC 2113) on every IGMP message we send.
            set_raw(fd, level, libc::IP_OPTIONS, &[0x94, 0x04, 0, 0])?;
        }
        Ok(Self {
            inner: register(s)?,
            v6,
        })
    }

    fn level(&self) -> libc::c_int {
        if self.v6 {
            libc::IPPROTO_IPV6
        } else {
            libc::IPPROTO_IP
        }
    }

    fn fd(&self) -> RawFd {
        self.inner.get_ref().as_raw_fd()
    }

    /// Adds VIF `vif` on `ifindex` (`None`: the register VIF, which creates
    /// `pimreg<table>`/`pim6reg<table>`).
    ///
    /// # Errors
    /// The kernel's refusal (`EADDRINUSE`: VIF taken; `ENFILE`: over 32).
    pub fn add_vif(&self, vif: VifId, ifindex: Option<u32>, threshold: u8) -> io::Result<()> {
        if self.v6 {
            set_raw(
                self.fd(),
                self.level(),
                MRT_ADD_VIF,
                &mif6ctl(vif, ifindex, threshold),
            )
        } else {
            set_raw(
                self.fd(),
                self.level(),
                MRT_ADD_VIF,
                &vifctl(vif, ifindex, threshold),
            )
        }
    }

    /// Removes VIF `vif` (IPv6 deletes by MIF index alone).
    ///
    /// # Errors
    /// The kernel's refusal.
    pub fn del_vif(&self, vif: VifId, ifindex: Option<u32>) -> io::Result<()> {
        if self.v6 {
            set_raw(self.fd(), self.level(), MRT_DEL_VIF, &vif.to_ne_bytes())
        } else {
            set_raw(
                self.fd(),
                self.level(),
                MRT_DEL_VIF,
                &vifctl(vif, ifindex, 1),
            )
        }
    }

    /// Adds or overwrites (same source and group) an MFC entry.
    ///
    /// # Errors
    /// The kernel's refusal, or a family mismatch (`InvalidInput`).
    pub fn add_mfc(&self, m: &Mfc) -> io::Result<()> {
        self.mfc(MRT_ADD_MFC, m)
    }

    /// Deletes the `(source, group)` MFC entry.
    ///
    /// # Errors
    /// The kernel's refusal (`ENOENT`: no such entry).
    pub fn del_mfc(&self, source: IpAddr, group: IpAddr, iif: VifId) -> io::Result<()> {
        self.mfc(
            MRT_DEL_MFC,
            &Mfc {
                source,
                group,
                iif,
                oifs: Vec::new(),
            },
        )
    }

    fn mfc(&self, op: libc::c_int, m: &Mfc) -> io::Result<()> {
        match (m.source, m.group) {
            (IpAddr::V4(s), IpAddr::V4(g)) if !self.v6 => {
                set_raw(self.fd(), self.level(), op, &mfcctl(s, g, m.iif, &m.oifs))
            }
            (IpAddr::V6(s), IpAddr::V6(g)) if self.v6 => {
                set_raw(self.fd(), self.level(), op, &mf6cctl(s, g, m.iif, &m.oifs))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "address family mismatch",
            )),
        }
    }

    /// Packets, bytes and wrong-interface packets of an `(S,G)` entry.
    ///
    /// # Errors
    /// `EADDRNOTAVAIL` when the entry is gone.
    pub fn sg_count(&self, source: IpAddr, group: IpAddr) -> io::Result<(u64, u64, u64)> {
        let (mut buf, req): (Vec<u8>, libc::c_ulong) = match (source, group) {
            (IpAddr::V4(s), IpAddr::V4(g)) => (sg_req_v4(s, g).to_vec(), SIOCGETSGCNT),
            // SIOCGETSGCNT_IN6 = SIOCPROTOPRIVATE + 1, same number.
            (IpAddr::V6(s), IpAddr::V6(g)) => (sg_req_v6(s, g).to_vec(), SIOCGETSGCNT),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "address family mismatch",
                ))
            }
        };
        // SAFETY: `buf` is the kernel's struct size and outlives the call.
        let r = unsafe { libc::ioctl(self.fd(), req as _, buf.as_mut_ptr()) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sg_counts(&buf))
    }

    /// Joins `group` on `ifindex` (`224.0.0.22` / `ff02::16` for v3/v2 reports,
    /// `224.0.0.2` / `ff02::2` for leaves/dones).
    ///
    /// # Errors
    /// The kernel's refusal.
    pub fn join(&self, group: IpAddr, ifindex: u32) -> io::Result<()> {
        join(self.fd(), group, ifindex, false)
    }

    /// Leaves `group` on `ifindex`.
    ///
    /// # Errors
    /// The kernel's refusal.
    pub fn leave(&self, group: IpAddr, ifindex: u32) -> io::Result<()> {
        join(self.fd(), group, ifindex, true)
    }

    /// Sends an IGMP/MLD message out of `ifindex` to `dst` (TTL/hop limit 1,
    /// router alert); the kernel builds the IP header.
    ///
    /// # Errors
    /// The kernel's refusal (`ENETDOWN` while the link is down).
    pub fn send(&self, ifindex: u32, dst: IpAddr, msg: &[u8]) -> io::Result<()> {
        set_multicast_if(self.fd(), self.v6, ifindex)?;
        self.inner
            .get_ref()
            .send_to(msg, &dest(dst, ifindex))
            .map(|_| ())
    }

    /// The next upcall or IGMP/MLD packet.
    ///
    /// # Errors
    /// The socket's error.
    pub async fn recv(&self) -> io::Result<Received> {
        let mut buf = vec![0u8; 65536];
        loop {
            let mut guard = self.inner.readable().await?;
            if let Ok(r) = guard.try_io(|fd| recv_one(fd.get_ref().as_raw_fd(), &mut buf)) {
                let p = r?;
                let up = if self.v6 {
                    parse_upcall_v6(&p.data)
                } else {
                    parse_upcall_v4(&p.data)
                };
                return Ok(up.map_or(Received::Packet(p), Received::Upcall));
            }
        }
    }
}

/// One table's raw PIM socket (protocol 103) for one family, bound to the
/// table's VRF.
pub struct PimSocket {
    inner: AsyncFd<Socket>,
    v6: bool,
}

impl PimSocket {
    /// Opens it; `vrf`: the VRF device.
    ///
    /// # Errors
    /// `EPERM` without `CAP_NET_RAW`.
    pub fn open(v6: bool, vrf: Option<&str>) -> io::Result<Self> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let s = Socket::new(domain, Type::RAW, Some(Protocol::from(103)))?;
        if let Some(v) = vrf {
            s.bind_device(Some(v.as_bytes()))?;
        }
        let fd = s.as_raw_fd();
        if v6 {
            set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
            set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1)?;
            set_int(fd, libc::IPPROTO_IPV6, IPV6_CHECKSUM, 2)?;
            set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 1)?;
            set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)?;
        } else {
            set_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
            set_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, 1)?;
            set_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, 0)?;
        }
        Ok(Self {
            inner: register(s)?,
            v6,
        })
    }

    /// Joins All-PIM-Routers on `ifindex`.
    ///
    /// # Errors
    /// The kernel's refusal.
    pub fn join(&self, ifindex: u32) -> io::Result<()> {
        let g = if self.v6 {
            IpAddr::V6(crate::ALL_PIM_ROUTERS_V6)
        } else {
            IpAddr::V4(crate::ALL_PIM_ROUTERS_V4)
        };
        join(self.inner.get_ref().as_raw_fd(), g, ifindex, false)
    }

    /// Sends a PIM message: multicast out of `ifindex`, or unicast (`ifindex`
    /// 0) routed in the VRF. IPv4 messages carry their checksum; the kernel
    /// fills IPv6's (`IPV6_CHECKSUM`).
    ///
    /// # Errors
    /// The kernel's refusal.
    pub fn send(&self, ifindex: u32, dst: IpAddr, msg: &[u8]) -> io::Result<()> {
        if ifindex != 0 {
            set_multicast_if(self.inner.get_ref().as_raw_fd(), self.v6, ifindex)?;
        }
        self.inner
            .get_ref()
            .send_to(msg, &dest(dst, ifindex))
            .map(|_| ())
    }

    /// Sends a unicast PIM message from `source` (one of our addresses in the
    /// VRF), with `ttl` as TTL or hop limit (`None`: the system default).
    ///
    /// # Errors
    /// The kernel's refusal (`EINVAL`: `source` is not local, or `ttl` is 0).
    pub fn send_from(
        &self,
        source: IpAddr,
        ttl: Option<u8>,
        dst: IpAddr,
        msg: &[u8],
    ) -> io::Result<()> {
        let (to, ctrl, buf) = (
            dest(dst, 0),
            source_cmsgs(source, ttl),
            [io::IoSlice::new(msg)],
        );
        let hdr = MsgHdr::new()
            .with_addr(&to)
            .with_buffers(&buf)
            .with_control(&ctrl);
        self.inner.get_ref().sendmsg(&hdr, 0).map(|_| ())
    }

    /// The next PIM packet (IPv4: IP header included; IPv6: PIM message).
    ///
    /// # Errors
    /// The socket's error.
    pub async fn recv(&self) -> io::Result<Packet> {
        let mut buf = vec![0u8; 65536];
        loop {
            let mut guard = self.inner.readable().await?;
            if let Ok(r) = guard.try_io(|fd| recv_one(fd.get_ref().as_raw_fd(), &mut buf)) {
                return r;
            }
        }
    }
}
