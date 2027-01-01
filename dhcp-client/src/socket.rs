//! The UDP sockets of one link, bound to its device. Excluded from coverage:
//! it needs `CAP_NET_RAW` and a kernel, the `dhcp-client` e2e phase is its test.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::link_client::Device;
use crate::machine::Packet;

/// Longest packet read.
const RX_BUF: usize = 2048;
/// RFC 8415 s7.1: every relay agent and server of the link.
const ALL_DHCP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// The socket of one family.
pub struct Link {
    sock: UdpSocket,
    /// Where a packet without an address goes.
    all: SocketAddr,
}

impl Link {
    /// Opens the client port on `dev`.
    pub fn open(dev: &Device, v6: bool) -> io::Result<Self> {
        let (domain, local, all): (_, SocketAddr, SocketAddr) = if v6 {
            let all = SocketAddrV6::new(ALL_DHCP, 547, 0, dev.ifindex);
            (
                Domain::IPV6,
                (Ipv6Addr::UNSPECIFIED, 546).into(),
                all.into(),
            )
        } else {
            let local = (Ipv4Addr::UNSPECIFIED, nos_dhcp::CLIENT_PORT).into();
            let all = (Ipv4Addr::BROADCAST, nos_dhcp::SERVER_PORT).into();
            (Domain::IPV4, local, all)
        };
        let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_reuse_address(true)?;
        if v6 {
            s.set_only_v6(true)?;
        } else {
            s.set_broadcast(true)?;
        }
        s.bind_device(Some(dev.name.as_bytes()))?;
        s.bind(&local.into())?;
        s.set_nonblocking(true)?;
        Ok(Self {
            sock: UdpSocket::from_std(s.into())?,
            all,
        })
    }

    /// Sends `p`. Without a route to its server it goes to every server.
    // ponytail: the kernel picks the source address: 0.0.0.0 on a link without
    // one, else an address of the link, which a server takes as well.
    pub async fn send(&self, p: &Packet) -> io::Result<()> {
        if let Some(to) = p.to {
            let to = (to, nos_dhcp::SERVER_PORT);
            if self.sock.send_to(&p.bytes, to).await.is_ok() {
                return Ok(());
            }
        }
        self.sock.send_to(&p.bytes, self.all).await.map(drop)
    }

    /// The next packet.
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        let mut buf = vec![0; RX_BUF];
        let (n, _) = self.sock.recv_from(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }
}

/// The MAC address of `dev`.
pub fn mac(dev: &str) -> io::Result<[u8; 6]> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{dev}/address"))?;
    let octets: Option<Vec<u8>> = text
        .trim()
        .split(':')
        .map(|o| u8::from_str_radix(o, 16).ok())
        .collect();
    octets
        .and_then(|o| o.try_into().ok())
        .ok_or_else(|| io::Error::other("not an Ethernet address"))
}
