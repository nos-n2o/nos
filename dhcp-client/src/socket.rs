//! The sockets of one link, bound to its device. `DHCPv4` is sent over UDP and
//! received from a packet socket: with `rp_filter` on (the default of systemd
//! hosts) the kernel drops the answer to a link that has no address yet, as it
//! has no route back to the server.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use nos_l2_socket::L2Unicast;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::link_client::Device;
use crate::machine::Packet;

/// Longest packet read.
const RX_BUF: usize = 2048;
const ETH_P_IP: u16 = 0x0800;
/// RFC 8415 s7.1: every relay agent and server of the link.
const ALL_DHCP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// Where the packets go. The default is the real wire; a test has another.
#[derive(Debug, Clone, Copy)]
pub struct Wire {
    /// The client ports, v4 and v6.
    pub local: [u16; 2],
    /// Every v4 server of the link.
    pub all_v4: SocketAddr,
    /// Every v6 server of the link; the scope is the device's.
    pub all_v6: SocketAddrV6,
    /// Receive v4 from a packet socket; a test has no right to open one.
    pub raw: bool,
}

impl Default for Wire {
    fn default() -> Self {
        Self {
            local: [nos_dhcp::CLIENT_PORT, 546],
            all_v4: (Ipv4Addr::BROADCAST, nos_dhcp::SERVER_PORT).into(),
            all_v6: SocketAddrV6::new(ALL_DHCP, 547, 0, 0),
            raw: true,
        }
    }
}

/// The socket of one family.
pub struct Link {
    sock: UdpSocket,
    /// Where v4 is received; `sock` then only sends and holds the port, so
    /// that the kernel answers no server with an ICMP error.
    raw: Option<L2Unicast>,
    /// Where a packet without an address goes.
    all: SocketAddr,
}

impl Link {
    /// Opens the client port on `dev`.
    pub fn open(dev: &Device, v6: bool, wire: &Wire) -> io::Result<Self> {
        let (domain, local, all): (_, SocketAddr, SocketAddr) = if v6 {
            let mut all = wire.all_v6;
            all.set_scope_id(dev.ifindex);
            let local = (Ipv6Addr::UNSPECIFIED, wire.local[1]).into();
            (Domain::IPV6, local, all.into())
        } else {
            let local = (Ipv4Addr::UNSPECIFIED, wire.local[0]).into();
            (Domain::IPV4, local, wire.all_v4)
        };
        let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_reuse_address(true)?;
        if v6 {
            s.set_only_v6(true)?;
        } else {
            s.set_broadcast(true)?;
        }
        let raw = if wire.raw && !v6 {
            // Nobody reads `s`: the kernel drops what it gets when it is full.
            s.set_recv_buffer_size(0)?;
            Some(L2Unicast::open(&dev.name, ETH_P_IP, wire.local[0])?)
        } else {
            None
        };
        s.bind_device(Some(dev.name.as_bytes()))?;
        s.bind(&local.into())?;
        s.set_nonblocking(true)?;
        Ok(Self {
            sock: UdpSocket::from_std(s.into())?,
            raw,
            all,
        })
    }

    /// Sends `p`. Without a route to its server it goes to every server.
    // ponytail: the kernel picks the source address: 0.0.0.0 on a link without
    // one, else an address of the link, which a server takes as well.
    pub async fn send(&self, p: &Packet) -> io::Result<()> {
        if let Some(to) = p.to {
            let to = (to, self.all.port());
            if self.sock.send_to(&p.bytes, to).await.is_ok() {
                return Ok(());
            }
        }
        self.sock.send_to(&p.bytes, self.all).await.map(drop)
    }

    /// The next packet.
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        if let Some(raw) = &self.raw {
            loop {
                if let Some(p) = nos_dhcp::udp_payload(&raw.recv().await?) {
                    return Ok(p.to_vec());
                }
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mac_of_a_device() {
        assert_eq!(mac("lo").unwrap(), [0; 6]);
        assert!(mac("no-such-dev").is_err());
    }

    #[tokio::test]
    async fn both_families_send_and_receive_on_their_device() {
        let lo = Device {
            name: "lo".into(),
            ifindex: 1,
            up: true,
        };
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut peers = vec![(v4, false)];
        // A build container can be without IPv6.
        if let Ok(v6) = UdpSocket::bind("[::1]:0").await {
            peers.push((v6, true));
        }
        for (server, is_v6) in peers {
            let at = server.local_addr().unwrap();
            let mut wire = Wire {
                local: [0, 0],
                raw: false,
                ..Wire::default()
            };
            match at {
                SocketAddr::V4(_) => wire.all_v4 = at,
                SocketAddr::V6(a) => wire.all_v6 = a,
            }
            let link = Link::open(&lo, is_v6, &wire).unwrap();
            // A server without a route, then the address for all.
            for to in [None, Some(Ipv4Addr::LOCALHOST)] {
                let bytes = vec![1, 2, 3];
                link.send(&Packet { bytes, to }).await.unwrap();
                let mut buf = [0; 9];
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                assert_eq!(n, 3);
                server.send_to(&buf[..2], from).await.unwrap();
                assert_eq!(link.recv().await.unwrap(), [1, 2]);
            }
        }
    }
}
