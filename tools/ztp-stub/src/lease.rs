//! `nos-ztp-stub lease`: a `DHCPv4` and `DHCPv6` server on one link for the
//! `dhcp-client` phase (#2068). It gives one address per family and keeps no
//! state: a REQUEST for another address is refused (NAK), so the phase starts
//! it again with another `--offer` to take a lease away, and stops it for a
//! silent server. One stdout line per message, with the way it came.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use nos_dhcp::v4::{self, ClasslessRoute, Reply};
use nos_dhcp::{v6, v6_client as c6, MsgType, CLIENT_PORT, MAX_PACKET, SERVER_PORT};
use tokio::net::UdpSocket;

/// The flags of `lease`.
#[derive(clap::Args)]
pub struct Args {
    /// The link of the clients.
    #[arg(long)]
    iface: String,
    /// This server's address on the link.
    #[arg(long)]
    ip: Ipv4Addr,
    /// The address of the client, in a /24.
    #[arg(long)]
    offer: Ipv4Addr,
    /// Lifetime, seconds.
    #[arg(long, default_value_t = 600)]
    lease: u32,
    /// T1, seconds; the client's own rule when absent.
    #[arg(long)]
    t1: Option<u32>,
    /// T2, seconds.
    #[arg(long)]
    t2: Option<u32>,
    /// Option 3.
    #[arg(long)]
    router: Option<Ipv4Addr>,
    /// A route of option 121, `10.9.0.0/16,10.0.0.1`. Repeatable.
    #[arg(long, value_parser = classless)]
    classless: Vec<ClasslessRoute>,
    /// The `DHCPv6` address of the client; no `DHCPv6` server when absent.
    #[arg(long)]
    offer6: Option<Ipv6Addr>,
}

fn classless(s: &str) -> Result<ClasslessRoute, String> {
    let parse = || {
        let (net, router) = s.split_once(',')?;
        let (dst, len) = net.split_once('/')?;
        let len = len.parse().ok().filter(|l| *l <= 32)?;
        Some((dst.parse().ok()?, len, router.parse().ok()?))
    };
    parse().ok_or_else(|| "want <net>/<len>,<router>".into())
}

/// The log line, the answer and its destination for one client message.
fn answer_v4(a: &Args, pkt: &[u8]) -> Option<(String, Option<Vec<u8>>, Ipv4Addr)> {
    let (xid, mac, kind) = v4::parse_request(pkt)?;
    let ciaddr = Ipv4Addr::from(*pkt[12..].first_chunk::<4>()?);
    let requested = nos_dhcp::options(pkt)?
        .into_iter()
        .find(|(c, _)| *c == nos_dhcp::OPT_REQUESTED_IP)
        .and_then(|(_, v)| <[u8; 4]>::try_from(v).ok())
        .map_or(ciaddr, Ipv4Addr::from);
    let to = match kind {
        MsgType::Discover => Some(MsgType::Offer),
        MsgType::Request if requested == a.offer => Some(MsgType::Ack),
        MsgType::Request => Some(MsgType::Nak),
        _ => None,
    };
    let base = Reply {
        server_id: Some(a.ip),
        ..Reply::default()
    };
    let full = Reply {
        yiaddr: a.offer,
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        routers: a.router.into_iter().collect(),
        dns: vec![a.ip],
        lease_secs: Some(a.lease),
        renew_secs: a.t1,
        rebind_secs: a.t2,
        classless: (!a.classless.is_empty()).then(|| v4::encode_classless(&a.classless)),
        ..base.clone()
    };
    let name = |k: Option<MsgType>| k.map_or("none".into(), |k| format!("{k:?}").to_lowercase());
    let line = format!(
        "{} ciaddr={ciaddr} requested={requested} answer={}",
        name(Some(kind)),
        name(to)
    );
    let nak = to == Some(MsgType::Nak);
    let out = to.map(|k| v4::encode_reply(k, xid, mac, if nak { &base } else { &full }));
    // RFC 2131 s4.1: a client with an address gets unicast, except a NAK.
    let unicast = !nak && !ciaddr.is_unspecified();
    let dst = if unicast { ciaddr } else { Ipv4Addr::BROADCAST };
    Some((line, out, dst))
}

/// The log line and the answer for one `DHCPv6` client message.
fn answer_v6(a: &Args, offer: Ipv6Addr, pkt: &[u8]) -> Option<(String, Vec<u8>)> {
    let m = c6::parse(pkt)?;
    let (name, kind) = match m.kind {
        c6::SOLICIT => ("solicit", c6::ADVERTISE),
        c6::REQUEST => ("request", c6::REPLY),
        c6::RENEW => ("renew", c6::REPLY),
        c6::REBIND => ("rebind", c6::REPLY),
        c6::RELEASE => ("release", c6::REPLY),
        c6::DECLINE => ("decline", c6::REPLY),
        _ => return None,
    };
    let gives = !matches!(m.kind, c6::RELEASE | c6::DECLINE);
    let ias = m.ias.iter().filter(|_| gives).map(|ia| c6::Ia {
        iaid: ia.iaid,
        t1: a.t1.unwrap_or(0),
        t2: a.t2.unwrap_or(0),
        status: None,
        addresses: vec![c6::IaAddr {
            address: offer,
            preferred: a.lease,
            valid: a.lease,
        }],
    });
    let out = c6::Message {
        kind,
        xid: m.xid,
        ias: ias.collect(),
        client_id: m.client_id,
        server_id: Some(c6::duid_ll([2, 0, 0, 0, 0, 1])),
        status: (!gives).then_some(c6::STATUS_SUCCESS),
        ..c6::Message::default()
    };
    Some((name.into(), out.encode()))
}

/// A UDP socket of the link; a test has no right to bind to a device.
fn bind(iface: Option<&str>, at: SocketAddr) -> anyhow::Result<UdpSocket> {
    let domain = socket2::Domain::for_address(at);
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
    if at.is_ipv6() {
        s.set_only_v6(true)?;
    } else {
        s.set_broadcast(true)?;
    }
    s.set_reuse_address(true)?;
    s.bind_device(iface.map(str::as_bytes))?;
    s.bind(&at.into())?;
    s.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(s.into())?)
}

async fn serve_v4(a: &Args, sock: &UdpSocket, way: &str, port: u16) -> anyhow::Result<()> {
    let mut buf = [0; MAX_PACKET];
    loop {
        let (n, _) = sock.recv_from(&mut buf).await?;
        let Some((line, out, dst)) = answer_v4(a, &buf[..n]) else {
            continue;
        };
        println!("lease v4 {way} {line}");
        if let Some(out) = out {
            sock.send_to(&out, (dst, port)).await?;
        }
    }
}

/// `scope` is the index of the device, 0 for none.
async fn serve_v6(a: &Args, sock: &UdpSocket, offer: Ipv6Addr, scope: u32) -> anyhow::Result<()> {
    let mut buf = [0; MAX_PACKET];
    loop {
        let (n, mut from) = sock.recv_from(&mut buf).await?;
        let Some((line, out)) = answer_v6(a, offer, &buf[..n]) else {
            continue;
        };
        println!("lease v6 {line}");
        // On a link of a VRF the kernel gives the index of the VRF, and a
        // link-local address is not reachable there.
        if let SocketAddr::V6(from) = &mut from {
            from.set_scope_id(scope);
        }
        sock.send_to(&out, from).await?;
    }
}

/// Runs the server until it fails.
pub async fn run(a: &Args) -> anyhow::Result<()> {
    let dev = Some(a.iface.as_str());
    let index = std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", a.iface))?;
    // The address a message was sent to is the socket it arrives on.
    let uni = bind(dev, (a.ip, SERVER_PORT).into())?;
    let all = bind(dev, (Ipv4Addr::BROADCAST, SERVER_PORT).into())?;
    let six = bind(dev, (Ipv6Addr::UNSPECIFIED, v6::SERVER_PORT).into())?;
    let index = index.trim().parse()?;
    six.join_multicast_v6(&v6::ALL_AGENTS, index)?;
    println!("lease up offer={}", a.offer);
    let v6 = async {
        match a.offer6 {
            Some(offer) => serve_v6(a, &six, offer, index).await,
            None => std::future::pending().await,
        }
    };
    tokio::try_join!(
        serve_v4(a, &uni, "unicast", CLIENT_PORT),
        serve_v4(a, &all, "broadcast", CLIENT_PORT),
        v6
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];
    const OFFER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 50);
    const OFFER6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x50);

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: Args,
    }

    fn args(extra: &[&str]) -> Args {
        let base = "x --iface lo --ip 127.0.0.1 --offer 10.0.0.50 --t1 6 --t2 12";
        Cli::parse_from(base.split(' ').chain(extra.iter().copied())).args
    }

    fn message(kind: MsgType, ciaddr: Ipv4Addr, requested: Option<Ipv4Addr>) -> Vec<u8> {
        v4::encode(&v4::Message {
            ciaddr,
            requested,
            ..v4::Message::new(kind, 7, MAC)
        })
    }

    #[test]
    fn a_route_is_a_net_and_a_router() {
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let net = Ipv4Addr::new(10, 9, 0, 0);
        assert_eq!(classless("10.9.0.0/16,10.0.0.1"), Ok((net, 16, gw)));
        for bad in ["10.9.0.0/16", "10.9.0.0,10.0.0.1", "10.9.0.0/33,10.0.0.1"] {
            assert!(classless(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn v4_gives_one_address_and_refuses_another() {
        let a = args(&["--router", "10.0.0.1", "--classless", "0.0.0.0/0,10.0.0.1"]);
        let none = Ipv4Addr::UNSPECIFIED;
        let (line, out, dst) = answer_v4(&a, &message(MsgType::Discover, none, None)).unwrap();
        assert!(line.starts_with("discover") && line.ends_with("answer=offer"));
        let r = v4::parse(&out.unwrap()).unwrap();
        assert_eq!(
            (r.yiaddr, r.renew_secs, dst),
            (OFFER, Some(6), Ipv4Addr::BROADCAST)
        );
        assert!(r.classless.is_some() && r.lease_secs == Some(600));
        // A renewal is answered by unicast.
        let (line, out, dst) = answer_v4(&a, &message(MsgType::Request, OFFER, None)).unwrap();
        assert!(line.contains("ciaddr=10.0.0.50") && line.ends_with("answer=ack"));
        assert_eq!(
            (v4::parse(&out.unwrap()).unwrap().kind, dst),
            (Some(MsgType::Ack), OFFER)
        );
        let other = Ipv4Addr::new(10, 0, 0, 51);
        for (ciaddr, requested) in [(none, Some(other)), (other, None)] {
            let pkt = message(MsgType::Request, ciaddr, requested);
            let (_, out, dst) = answer_v4(&a, &pkt).unwrap();
            let r = v4::parse(&out.unwrap()).unwrap();
            assert_eq!((r.kind, dst), (Some(MsgType::Nak), Ipv4Addr::BROADCAST));
        }
        let (line, out, _) = answer_v4(&a, &message(MsgType::Release, OFFER, None)).unwrap();
        assert!(line.starts_with("release") && out.is_none());
        assert!(answer_v4(&a, &[1, 2, 3]).is_none());
    }

    fn message6(kind: u8) -> Vec<u8> {
        let ia = c6::Ia {
            iaid: 5,
            ..c6::Ia::default()
        };
        c6::Message {
            kind,
            xid: 7,
            client_id: Some(c6::duid_ll(MAC)),
            ias: vec![ia],
            ..c6::Message::default()
        }
        .encode()
    }

    #[test]
    fn v6_gives_one_address() {
        let a = args(&[]);
        for (kind, line, answer) in [
            (c6::SOLICIT, "solicit", c6::ADVERTISE),
            (c6::REQUEST, "request", c6::REPLY),
            (c6::RENEW, "renew", c6::REPLY),
            (c6::REBIND, "rebind", c6::REPLY),
            (c6::RELEASE, "release", c6::REPLY),
            (c6::DECLINE, "decline", c6::REPLY),
        ] {
            let (l, out) = answer_v6(&a, OFFER6, &message6(kind)).unwrap();
            let m = c6::parse(&out).unwrap();
            assert_eq!((l.as_str(), m.kind, m.xid), (line, answer, 7));
            assert_eq!(m.client_id, Some(c6::duid_ll(MAC)));
            let gives = m.ias.iter().any(|ia| ia.addresses[0].address == OFFER6);
            assert_eq!(gives, m.status.is_none(), "{line}");
        }
        assert!(answer_v6(&a, OFFER6, &message6(c6::REPLY)).is_none());
        assert!(answer_v6(&a, OFFER6, &[1]).is_none());
    }

    #[tokio::test]
    async fn both_servers_answer_on_their_sockets() {
        let a = args(&[]);
        let sock = bind(None, "127.0.0.1:0".parse().unwrap()).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (to, port) = (
            sock.local_addr().unwrap(),
            client.local_addr().unwrap().port(),
        );
        // `ciaddr` is where the answer goes: the loopback here.
        let renew = message(MsgType::Request, Ipv4Addr::LOCALHOST, Some(OFFER));
        let talk = async {
            client.send_to(&[1], to).await.unwrap();
            client.send_to(&renew, to).await.unwrap();
            let mut buf = [0; MAX_PACKET];
            let n = client.recv(&mut buf).await.unwrap();
            v4::parse(&buf[..n]).unwrap().yiaddr
        };
        tokio::select! {
            r = serve_v4(&a, &sock, "unicast", port) => panic!("{r:?}"),
            got = talk => assert_eq!(got, OFFER),
        }
        // A build container can be without IPv6.
        let Ok(sock) = bind(None, "[::1]:0".parse().unwrap()) else {
            return;
        };
        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let to = sock.local_addr().unwrap();
        let talk = async {
            client.send_to(&[1], to).await.unwrap();
            client.send_to(&message6(c6::SOLICIT), to).await.unwrap();
            let mut buf = [0; MAX_PACKET];
            let n = client.recv(&mut buf).await.unwrap();
            c6::parse(&buf[..n]).unwrap().kind
        };
        tokio::select! {
            r = serve_v6(&a, &sock, OFFER6, 0) => panic!("{r:?}"),
            got = talk => assert_eq!(got, c6::ADVERTISE),
        }
    }
}
