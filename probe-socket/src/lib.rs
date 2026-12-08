//! Raw ICMP/ICMPv6 and UDP sockets for `nos-probed` (#1735): bound to a VRF or
//! interface (`SO_BINDTODEVICE`) and a local source address, the TTL set per
//! send, ICMP filtered to echo reply, destination unreachable and time
//! exceeded. Never `IP_HDRINCL`, never `SO_BROADCAST`. A leaf crate with no
//! NOS dependencies: every `unsafe` block lives here. Excluded from coverage:
//! only a real kernel exercises it (`nos-e2e ping`).

#![allow(
    unsafe_code,
    reason = "recvmsg cmsg handling, ICMP filters and AsyncFd registration: socket2 exposes none"
)]

use std::ffi::CString;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::unix::AsyncFd;

/// `ICMP_FILTER` (`linux/icmp.h`), level `SOL_RAW`.
const ICMP_FILTER: libc::c_int = 1;
const ICMP6_FILTER: libc::c_int = 1;

/// The interface index of `name`, 0 if unknown.
pub fn ifindex(name: &str) -> u32 {
    CString::new(name)
        .ok()
        // SAFETY: a valid NUL-terminated string.
        .map_or(0, |c| unsafe { libc::if_nametoindex(c.as_ptr()) })
}

/// The v4 filter word: a set bit blocks the type. Passes echo reply (0),
/// destination unreachable (3) and time exceeded (11).
#[must_use]
pub fn filter_v4() -> u32 {
    !((1u32 << 0) | (1 << 3) | (1 << 11))
}

/// The v6 filter words (RFC 3542 s3.2): passes destination unreachable (1),
/// time exceeded (3) and echo reply (129).
#[must_use]
pub fn filter_v6() -> [u32; 8] {
    let mut f = [u32::MAX; 8];
    for t in [1u8, 3, 129] {
        f[usize::from(t >> 5)] &= !(1u32 << (t & 31));
    }
    f
}

fn set_opt<T>(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: &T) -> io::Result<()> {
    // SAFETY: `v` outlives the call and the length is its size.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            std::ptr::from_ref(v).cast(),
            libc::socklen_t::try_from(size_of::<T>()).unwrap_or(0),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Where a socket sends from.
#[derive(Debug, Clone, Default)]
pub struct Bind {
    /// VRF or interface device (`SO_BINDTODEVICE`).
    pub device: Option<String>,
    /// A local source address (the kernel refuses a foreign one).
    pub source: Option<IpAddr>,
    /// Set the don't-fragment bit.
    pub df: bool,
}

/// One received ICMP message.
pub struct Received {
    /// Who sent it.
    pub src: IpAddr,
    /// TTL (v4: the IP header's) or hop limit (v6: the cmsg).
    pub ttl: Option<u8>,
    /// The ICMP message, without the IP header.
    pub data: Vec<u8>,
}

/// A raw ICMP socket or a UDP probe socket.
pub struct ProbeSocket {
    inner: AsyncFd<Socket>,
    v6: bool,
    scope: u32,
}

impl ProbeSocket {
    /// The raw ICMP (`udp` false) or UDP socket for one address family.
    pub fn open(v6: bool, udp: bool, bind: &Bind) -> io::Result<Self> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let s = if udp {
            Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?
        } else {
            let proto = if v6 {
                Protocol::ICMPV6
            } else {
                Protocol::ICMPV4
            };
            Socket::new(domain, Type::RAW, Some(proto))?
        };
        let fd = s.as_raw_fd();
        let mut scope = 0;
        if let Some(dev) = &bind.device {
            s.bind_device(Some(dev.as_bytes()))?;
            scope = ifindex(dev);
        }
        let local = match bind.source {
            Some(a) => SocketAddr::new(a, 0),
            None if v6 => SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0),
            None => SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0),
        };
        if bind.source.is_some() || udp {
            s.bind(&SockAddr::from(local))?;
        }
        if !udp {
            if v6 {
                set_opt(fd, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &filter_v6())?;
            } else {
                set_opt(fd, libc::SOL_RAW, ICMP_FILTER, &filter_v4())?;
            }
        }
        if v6 {
            set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, &1i32)?;
            if bind.df {
                set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, &1i32)?;
            }
        } else if bind.df {
            set_opt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                &libc::IP_PMTUDISC_DO,
            )?;
        }
        s.set_nonblocking(true)?;
        // SAFETY: `s` is an owning socket2::Socket: its fd stays open and
        // unchanged until it drops with the AsyncFd.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage -- AsyncFd::register contract above
        let inner = unsafe { AsyncFd::register(s) }.map_err(io::Error::from)?;
        Ok(Self { inner, v6, scope })
    }

    /// The local port (the UDP source port the replies quote).
    pub fn local_port(&self) -> io::Result<u16> {
        self.inner
            .get_ref()
            .local_addr()?
            .as_socket()
            .map(|a| a.port())
            .ok_or_else(|| io::Error::other("no local port"))
    }

    /// Sends `pkt` to `dst:port` with this TTL / hop limit (`port` is ignored
    /// by a raw socket).
    pub async fn send_to(&self, dst: IpAddr, port: u16, ttl: u8, pkt: &[u8]) -> io::Result<()> {
        let s = self.inner.get_ref();
        let addr = match dst {
            IpAddr::V4(a) => SockAddr::from(SocketAddr::new(a.into(), port)),
            IpAddr::V6(a) => {
                let scope = if a.segments()[0] & 0xffc0 == 0xfe80 {
                    self.scope
                } else {
                    0
                };
                SockAddr::from(SocketAddrV6::new(a, port, 0, scope))
            }
        };
        if self.v6 {
            s.set_unicast_hops_v6(u32::from(ttl))?;
        } else {
            s.set_ttl_v4(u32::from(ttl))?;
        }
        loop {
            let mut guard = self.inner.writable().await?;
            if let Ok(r) = guard.try_io(|fd| fd.get_ref().send_to(pkt, &addr)) {
                return r.map(|_| ());
            }
        }
    }

    /// Waits for the next ICMP message that passes the filter.
    pub async fn recv(&self) -> io::Result<Received> {
        let mut buf = [0u8; 2048];
        loop {
            let mut guard = self.inner.readable().await?;
            if let Ok(r) = guard.try_io(|fd| recv_one(fd.get_ref().as_raw_fd(), &mut buf, self.v6))
            {
                return r;
            }
        }
    }
}

fn recv_one(fd: RawFd, buf: &mut [u8], v6: bool) -> io::Result<Received> {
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
        let src = SockAddr::new(name, msg.msg_namelen)
            .as_socket()
            .map(|s| s.ip())
            .ok_or_else(|| io::Error::other("datagram without an IP source"))?;
        let len = usize::try_from(n).unwrap_or(0).min(buf.len());
        let mut ttl = None;
        let mut start = 0;
        if v6 {
            let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
            while !c.is_null() {
                let h = &*c;
                if h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_HOPLIMIT {
                    let v = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>());
                    ttl = u8::try_from(v).ok();
                }
                c = libc::CMSG_NXTHDR(&raw const msg, c);
            }
        } else if len >= 20 {
            // A raw IPv4 socket delivers the IP header.
            start = usize::from(buf[0] & 0x0f) * 4;
            ttl = Some(buf[8]);
        }
        Ok(Received {
            src,
            ttl,
            data: buf.get(start..len).unwrap_or_default().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_pass_only_the_wanted_types() {
        let f4 = filter_v4();
        let b4 = |t: u32| f4 & (1 << t) != 0;
        assert!(!b4(0) && !b4(3) && !b4(11));
        assert!(b4(8) && b4(5) && b4(31));
        let f6 = filter_v6();
        let b6 = |t: u8| f6[usize::from(t >> 5)] & (1 << (t & 31)) != 0;
        assert!(!b6(1) && !b6(3) && !b6(129));
        assert!(b6(128) && b6(2) && b6(255));
    }

    #[test]
    fn unknown_interface_is_zero() {
        assert_eq!(ifindex("nos-no-such0"), 0);
    }
}
