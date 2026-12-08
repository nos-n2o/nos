//! The sockets and tasks of every relayed link (excluded from coverage: it only
//! runs against a real kernel, the `dhcp-relay` e2e phase is its test).
//!
//! - Per link: a client UDP socket per family bound to the link device itself
//!   (v4 `0.0.0.0:67` with broadcast, v6 `[::]:547` joined to `ff02::1:2`) and,
//!   for v4, an `AF_PACKET` socket (`L2Unicast`) to answer a client with no
//!   address (RFC 2131 s4.1).
//! - Per (family, VRF device, source address): one server socket bound to the
//!   source address and the VRF, shared by every link that uses it. Replies
//!   come back to it; a reply finds its link by `core::pick_v4`/`pick_v6`.
//!   All sockets set `SO_REUSEADDR`: a port-67 wildcard socket on the link
//!   and a specific-address one on the VRF do not otherwise coexist.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use nos_dhcp::{agent, v6, MsgType, CLIENT_PORT, SERVER_PORT};
use nos_l2_socket::L2Unicast;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::core::{self, LinkConfig};
use crate::ratelimit::Bucket;
use crate::state::{Counter, Shared};

const ETH_P_IP: u16 = 0x0800;
const RX_BUF: usize = 9000;

/// A link with its servers' VRF devices resolved.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub cfg: LinkConfig,
    pub srv4: Vec<(Ipv4Addr, Option<String>)>,
    pub srv6: Vec<(Ipv6Addr, Option<String>)>,
}

/// (v6, VRF device, source address).
type SrvKey = (bool, Option<String>, IpAddr);

/// The server sockets a link needs.
fn server_keys(r: &Resolved) -> Vec<SrvKey> {
    let mut out: Vec<SrvKey> = Vec::new();
    if let Some(src) = r.cfg.src_v4() {
        out.extend(
            r.srv4
                .iter()
                .map(|(_, v)| (false, v.clone(), IpAddr::V4(src))),
        );
    }
    if let Some(src) = r.cfg.src_v6() {
        out.extend(
            r.srv6
                .iter()
                .map(|(_, v)| (true, v.clone(), IpAddr::V6(src))),
        );
    }
    out.sort();
    out.dedup();
    out
}

fn udp(v6: bool, device: Option<&str>, bind: SocketAddr, broadcast: bool) -> io::Result<UdpSocket> {
    let s = Socket::new(
        if v6 { Domain::IPV6 } else { Domain::IPV4 },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    s.set_reuse_address(true)?;
    if v6 {
        s.set_only_v6(true)?;
    }
    if broadcast {
        s.set_broadcast(true)?;
    }
    if let Some(d) = device {
        s.bind_device(Some(d.as_bytes()))?;
    }
    s.bind(&bind.into())?;
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s.into())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone)]
struct Link {
    r: Arc<Resolved>,
    c4: Option<Arc<UdpSocket>>,
    c6: Option<Arc<UdpSocket>>,
    l2: Option<Arc<L2Unicast>>,
    bucket: Arc<Mutex<Bucket>>,
    ifindex: u32,
}

impl Link {
    fn device(&self) -> &str {
        &self.r.cfg.device
    }
}

struct Rt {
    link: Link,
    tasks: Vec<JoinHandle<()>>,
}

struct Srv {
    sock: Arc<UdpSocket>,
    task: JoinHandle<()>,
}

struct Inner {
    state: Shared,
    links: Mutex<HashMap<String, Rt>>,
    servers: Mutex<HashMap<SrvKey, Srv>>,
}

#[derive(Clone)]
pub struct Hub(Arc<Inner>);

fn drop_counter(d: agent::Drop) -> Counter {
    match d {
        agent::Drop::Malformed => Counter::Malformed,
        agent::Drop::HopLimit => Counter::HopLimit,
        agent::Drop::GiaddrSpoof => Counter::GiaddrSpoof,
        agent::Drop::Option82Present => Counter::Option82Present,
    }
}

/// `discover`, `offer`, ... for the log.
fn v4_kind(pkt: &[u8]) -> &'static str {
    let t = nos_dhcp::options(pkt)
        .and_then(|o| o.into_iter().find(|(c, _)| *c == nos_dhcp::OPT_MSG_TYPE))
        .and_then(|(_, v)| v.first().copied())
        .and_then(MsgType::from_code);
    match t {
        Some(MsgType::Discover) => "discover",
        Some(MsgType::Offer) => "offer",
        Some(MsgType::Request) => "request",
        Some(MsgType::Decline) => "decline",
        Some(MsgType::Ack) => "ack",
        Some(MsgType::Nak) => "nak",
        Some(MsgType::Release) => "release",
        Some(MsgType::Inform) => "inform",
        None => "message",
    }
}

impl Hub {
    pub fn new(state: Shared) -> Self {
        Hub(Arc::new(Inner {
            state,
            links: Mutex::new(HashMap::new()),
            servers: Mutex::new(HashMap::new()),
        }))
    }

    /// Makes the running links equal `desired`: a changed link restarts, a
    /// link that fails to open is retried by the next call.
    pub fn apply(&self, desired: Vec<Resolved>) {
        let inner = &self.0;
        {
            let mut links = lock(&inner.links);
            let stale: Vec<String> = links
                .iter()
                .filter(|(d, rt)| {
                    rt.tasks.iter().any(JoinHandle::is_finished)
                        || !desired
                            .iter()
                            .any(|r| &r.cfg.device == *d && *r == *rt.link.r)
                })
                .map(|(d, _)| d.clone())
                .collect();
            for d in stale {
                if let Some(rt) = links.remove(&d) {
                    rt.tasks.iter().for_each(JoinHandle::abort);
                    inner.state.remove(&d);
                    info!(interface = %d, "dhcp relay link stopped");
                }
            }
            for r in desired {
                if links.contains_key(&r.cfg.device) {
                    continue;
                }
                let device = r.cfg.device.clone();
                match self.open(r) {
                    Ok(rt) => {
                        info!(interface = %device, "dhcp relay link started");
                        links.insert(device, rt);
                    }
                    Err(e) => {
                        inner.state.remove(&device);
                        warn!(interface = %device, error = %e, "dhcp relay link not opened, retrying");
                    }
                }
            }
        }
        self.sync_servers();
    }

    fn open(&self, r: Resolved) -> io::Result<Rt> {
        let dev = r.cfg.device.clone();
        let ifindex = u32::try_from(nos_l2_socket::if_index(&dev)?).unwrap_or(0);
        let v4 = !r.srv4.is_empty();
        let v6s = !r.srv6.is_empty();
        let c4 = if v4 {
            Some(Arc::new(udp(
                false,
                Some(&dev),
                (Ipv4Addr::UNSPECIFIED, SERVER_PORT).into(),
                true,
            )?))
        } else {
            None
        };
        let c6 = if v6s {
            let s = udp(
                true,
                Some(&dev),
                (Ipv6Addr::UNSPECIFIED, v6::SERVER_PORT).into(),
                false,
            )?;
            socket2::SockRef::from(&s).join_multicast_v6(&v6::ALL_AGENTS, ifindex)?;
            Some(Arc::new(s))
        } else {
            None
        };
        let l2 = if v4 {
            Some(Arc::new(L2Unicast::open(&dev, ETH_P_IP, CLIENT_PORT)?))
        } else {
            None
        };
        let state = &self.0.state;
        if v4 {
            state.register(&dev, &r.cfg.profile.name, "v4");
        }
        if v6s {
            state.register(&dev, &r.cfg.profile.name, "v6");
        }
        let link = Link {
            bucket: Arc::new(Mutex::new(Bucket::new(
                r.cfg.profile.rate_limit,
                Instant::now(),
            ))),
            r: Arc::new(r),
            c4,
            c6,
            l2,
            ifindex,
        };
        let mut tasks = Vec::new();
        if let Some(s) = link.c4.clone() {
            let (hub, l) = (self.clone(), link.clone());
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; RX_BUF];
                loop {
                    match s.recv_from(&mut buf).await {
                        Ok((n, _)) => hub.client_v4(&l, &buf[..n]).await,
                        Err(e) => recv_failed(l.device(), &e).await,
                    }
                }
            }));
        }
        if let Some(s) = link.c6.clone() {
            let (hub, l) = (self.clone(), link.clone());
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; RX_BUF];
                loop {
                    match s.recv_from(&mut buf).await {
                        Ok((n, SocketAddr::V6(from))) => {
                            hub.client_v6(&l, &buf[..n], *from.ip()).await;
                        }
                        Ok(_) => {}
                        Err(e) => recv_failed(l.device(), &e).await,
                    }
                }
            }));
        }
        Ok(Rt { link, tasks })
    }

    /// Opens the server sockets some link needs and closes the others.
    fn sync_servers(&self) {
        let needed: HashSet<SrvKey> = lock(&self.0.links)
            .values()
            .flat_map(|rt| server_keys(&rt.link.r))
            .collect();
        let mut servers = lock(&self.0.servers);
        servers.retain(|k, s| {
            let keep = needed.contains(k) && !s.task.is_finished();
            if !keep {
                s.task.abort();
            }
            keep
        });
        for key in needed {
            if servers.contains_key(&key) {
                continue;
            }
            let (is_v6, vrf, src) = key.clone();
            let port = if is_v6 { v6::SERVER_PORT } else { SERVER_PORT };
            let sock = match udp(is_v6, vrf.as_deref(), SocketAddr::new(src, port), false) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    warn!(source = %src, error = %e, "dhcp relay server socket not opened, retrying");
                    continue;
                }
            };
            let (hub, s, k) = (self.clone(), sock.clone(), key.clone());
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; RX_BUF];
                loop {
                    match s.recv_from(&mut buf).await {
                        Ok((n, from)) => hub.server_rx(&k, from, &buf[..n]).await,
                        Err(e) => recv_failed("server", &e).await,
                    }
                }
            });
            servers.insert(key, Srv { sock, task });
        }
    }

    pub fn shutdown(&self) {
        for (_, rt) in lock(&self.0.links).drain() {
            rt.tasks.iter().for_each(JoinHandle::abort);
        }
        for (_, s) in lock(&self.0.servers).drain() {
            s.task.abort();
        }
    }

    fn server_sock(&self, key: &SrvKey) -> Option<Arc<UdpSocket>> {
        lock(&self.0.servers).get(key).map(|s| s.sock.clone())
    }

    fn links_for(&self, key: &SrvKey) -> Vec<Link> {
        lock(&self.0.links)
            .values()
            .filter(|rt| server_keys(&rt.link.r).contains(key))
            .map(|rt| rt.link.clone())
            .collect()
    }

    fn bump(&self, l: &Link, fam: &'static str, c: Counter) {
        self.0.state.bump(l.device(), fam, c);
    }

    async fn client_v4(&self, l: &Link, pkt: &[u8]) {
        if !lock(&l.bucket).allow(Instant::now()) {
            self.bump(l, "v4", Counter::RateLimited);
            return;
        }
        let relayed = match l.r.cfg.request_v4(pkt) {
            None => return self.bump(l, "v4", Counter::NoAddress),
            Some(Err(d)) => return self.bump(l, "v4", drop_counter(d)),
            Some(Ok(r)) => r,
        };
        if relayed.option82_skipped {
            self.bump(l, "v4", Counter::Option82Skipped);
        }
        let Some(src) = l.r.cfg.src_v4() else { return };
        let mut sent = false;
        for (addr, vrf) in &l.r.srv4 {
            let key = (false, vrf.clone(), IpAddr::V4(src));
            let ok = match self.server_sock(&key) {
                Some(s) => s
                    .send_to(&relayed.pkt, SocketAddr::new((*addr).into(), SERVER_PORT))
                    .await
                    .is_ok(),
                None => false,
            };
            sent |= ok;
            if !ok {
                self.bump(l, "v4", Counter::ServerUnreachable);
            }
        }
        if sent {
            self.bump(l, "v4", Counter::Request);
            info!(interface = %l.device(), giaddr = %src, "relayed {}", v4_kind(pkt));
        }
    }

    async fn client_v6(&self, l: &Link, msg: &[u8], peer: Ipv6Addr) {
        if !lock(&l.bucket).allow(Instant::now()) {
            self.bump(l, "v6", Counter::RateLimited);
            return;
        }
        let fwd = match l.r.cfg.forward_v6(msg, peer) {
            None => return self.bump(l, "v6", Counter::NoAddress),
            Some(Err(v6::Drop::HopLimit)) => return self.bump(l, "v6", Counter::HopLimit),
            Some(Err(_)) => return self.bump(l, "v6", Counter::Malformed),
            Some(Ok(f)) => f,
        };
        let Some(src) = l.r.cfg.src_v6() else { return };
        let mut sent = false;
        for (addr, vrf) in &l.r.srv6 {
            let key = (true, vrf.clone(), IpAddr::V6(src));
            let ok = match self.server_sock(&key) {
                Some(s) => s
                    .send_to(&fwd, SocketAddr::new((*addr).into(), v6::SERVER_PORT))
                    .await
                    .is_ok(),
                None => false,
            };
            sent |= ok;
            if !ok {
                self.bump(l, "v6", Counter::ServerUnreachable);
            }
        }
        if sent {
            self.bump(l, "v6", Counter::Request);
            info!(interface = %l.device(), peer = %peer, "relayed v6 message type={}", msg.first().copied().unwrap_or(0));
        }
    }

    async fn server_rx(&self, key: &SrvKey, from: SocketAddr, pkt: &[u8]) {
        let links = self.links_for(key);
        if key.0 {
            self.server_v6(&links, from, pkt).await;
        } else {
            self.server_v4(key, &links, from, pkt).await;
        }
    }

    async fn server_v4(&self, key: &SrvKey, links: &[Link], from: SocketAddr, pkt: &[u8]) {
        let bump_all = |c: Counter| links.iter().for_each(|l| self.bump(l, "v4", c));
        if pkt.first() == Some(&1) {
            // A client renewing to the relay address (RFC 5107): the link is
            // the one that owns the address this socket is bound to.
            if let Some(l) = links
                .iter()
                .find(|l| l.r.cfg.link_v4().map(|n| IpAddr::V4(n.addr())) == Some(key.2))
            {
                self.client_v4(l, pkt).await;
            }
            return;
        }
        let Ok(reply) = agent::parse_reply(pkt) else {
            return bump_all(Counter::Malformed);
        };
        let cfgs: Vec<&LinkConfig> = links.iter().map(|l| &l.r.cfg).collect();
        let Some(dev) = core::pick_v4(&cfgs, &reply).map(|c| c.device.as_str()) else {
            return bump_all(Counter::Unmatched);
        };
        let Some(l) = links.iter().find(|l| l.device() == dev) else {
            return;
        };
        // Only a configured server may answer.
        if !l.r.srv4.iter().any(|(a, _)| IpAddr::V4(*a) == from.ip()) {
            return self.bump(l, "v4", Counter::Unmatched);
        }
        let sent = match agent::delivery(&reply) {
            agent::Delivery::Unicast(a) => match &l.c4 {
                Some(s) => s
                    .send_to(&reply.pkt, SocketAddr::new(a.into(), CLIENT_PORT))
                    .await
                    .is_ok(),
                None => false,
            },
            agent::Delivery::Broadcast => match &l.c4 {
                Some(s) => s
                    .send_to(
                        &reply.pkt,
                        SocketAddr::from((Ipv4Addr::BROADCAST, CLIENT_PORT)),
                    )
                    .await
                    .is_ok(),
                None => false,
            },
            agent::Delivery::L2(yiaddr, mac) => {
                let me =
                    l.r.cfg
                        .link_v4()
                        .map_or(Ipv4Addr::UNSPECIFIED, |n| n.addr());
                match (
                    &l.l2,
                    nos_dhcp::ipv4_udp((me, SERVER_PORT), (yiaddr, CLIENT_PORT), &reply.pkt),
                ) {
                    (Some(s), Some(frame)) => s.send(mac, &frame).is_ok(),
                    _ => false,
                }
            }
        };
        if sent {
            self.bump(l, "v4", Counter::Reply);
            info!(interface = %dev, "relayed {}", v4_kind(&reply.pkt));
        } else {
            self.bump(l, "v4", Counter::ServerUnreachable);
        }
    }

    async fn server_v6(&self, links: &[Link], from: SocketAddr, pkt: &[u8]) {
        let bump_all = |c: Counter| links.iter().for_each(|l| self.bump(l, "v6", c));
        let Ok(reply) = v6::parse_reply(pkt) else {
            return bump_all(Counter::Malformed);
        };
        let cfgs: Vec<&LinkConfig> = links.iter().map(|l| &l.r.cfg).collect();
        let Some(dev) = core::pick_v6(&cfgs, &reply).map(|c| c.device.as_str()) else {
            return bump_all(Counter::Unmatched);
        };
        let Some(l) = links.iter().find(|l| l.device() == dev) else {
            return;
        };
        if !l.r.srv6.iter().any(|(a, _)| IpAddr::V6(*a) == from.ip()) {
            return self.bump(l, "v6", Counter::Unmatched);
        }
        let scope = if v6::is_global(&reply.peer) {
            0
        } else {
            l.ifindex
        };
        let to = SocketAddrV6::new(reply.peer, reply.peer_port(), 0, scope);
        let ok = match &l.c6 {
            Some(s) => s.send_to(&reply.inner, to).await.is_ok(),
            None => false,
        };
        if ok {
            self.bump(l, "v6", Counter::Reply);
            info!(interface = %dev, peer = %reply.peer, "relayed v6 reply");
        } else {
            self.bump(l, "v6", Counter::ServerUnreachable);
        }
    }
}

/// A receive error: log at debug and pause, so a dead socket cannot spin.
async fn recv_failed(what: &str, e: &io::Error) {
    debug!(socket = what, error = %e, "dhcp relay receive failed");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_server_keys() {
        let p = nos_dhcp::Builder::new(1, 1, [0; 6])
            .option(nos_dhcp::OPT_MSG_TYPE, &[2])
            .finish();
        assert_eq!(v4_kind(&p), "offer");
        assert_eq!(v4_kind(&[0; 10]), "message");
        let cfg = LinkConfig {
            device: "eth1".into(),
            table: None,
            addrs: vec!["10.0.0.1/24".parse().unwrap()],
            source_v4: None,
            source_v6: None,
            profile: nos_proto::schema::DhcpRelayProfile::default(),
            mtu: 1500,
        };
        let a: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let r = Resolved {
            cfg,
            srv4: vec![
                (a, None),
                (Ipv4Addr::new(192, 0, 2, 2), None),
                (a, Some("vrf".into())),
            ],
            srv6: vec![("2001:db8::9".parse().unwrap(), None)],
        };
        // Two servers in one table share a socket; v6 has no source: no key.
        assert_eq!(
            server_keys(&r),
            vec![
                (false, None, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                (
                    false,
                    Some("vrf".into()),
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
                ),
            ]
        );
        assert_eq!(drop_counter(agent::Drop::HopLimit), Counter::HopLimit);
        assert_eq!(drop_counter(agent::Drop::GiaddrSpoof), Counter::GiaddrSpoof);
        assert_eq!(drop_counter(agent::Drop::Malformed), Counter::Malformed);
        assert_eq!(
            drop_counter(agent::Drop::Option82Present),
            Counter::Option82Present
        );
    }
}
