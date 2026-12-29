//! The UDP sockets (excluded from coverage: they need a kernel; the e2e phase
//! `stamp` tests them, and `daemon.rs` runs them on the loopback).
//!
//! - A session has one connected socket with a random source port, bound to its
//!   link or to the VRF of its routing table, with an explicit source address.
//! - A reflector has one socket per routing table and address family, bound to
//!   the VRF; it answers from the address that was probed.
//! - Both ask the kernel for the receive time (`SO_TIMESTAMPNS`).
//! - A socket on a device that was deleted and created again is silent for ever,
//!   so the interface index is checked, and the socket is opened again.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_bfd_socket::{ifindex, recv_probe, send_from, set_int, Probe};
use nos_daemon::vrf::vrf_device;
use nos_proto::{LinkDelayState, StampSessionState};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use crate::reflector::Reflector;
use crate::session::{source_ok, Clock, Note, Place, Session, Spec};
use crate::shared::Shared;

/// Between two attempts to open a socket, and between two checks of its device.
const RETRY: Duration = Duration::from_secs(1);
/// The whole of the largest datagram, so an answer has the size of its probe.
const RX_PROBE: usize = 65_535;
/// An answer to our own probe is a base packet.
const RX_REPLY: usize = 2048;
/// The reflector's answers go out as CS6, like the default of the probes.
const REPLY_DSCP: u8 = nos_proto::schema::stamp::STAMP_DSCP_DEFAULT;
const TTL: u32 = 255;

fn open(device: &str, v6: bool, dscp: u8) -> io::Result<Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    s.bind_device(Some(device.as_bytes()))?;
    let (fd, tos) = (s.as_raw_fd(), libc::c_int::from(dscp) << 2);
    set_int(fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1)?;
    if v6 {
        s.set_only_v6(true)?;
        s.set_unicast_hops_v6(TTL)?;
        set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, tos)?;
    } else {
        s.set_ttl_v4(TTL)?;
        set_int(fd, libc::IPPROTO_IP, libc::IP_TOS, tos)?;
    }
    Ok(s)
}

fn finish(s: Socket) -> io::Result<UdpSocket> {
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s.into())
}

async fn receive(s: &UdpSocket, buf: &mut [u8]) -> io::Result<Probe> {
    s.async_io(Interest::READABLE, || recv_probe(s.as_raw_fd(), buf))
        .await
}

fn local(s: &Socket) -> io::Result<SocketAddr> {
    s.local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("no IP socket address"))
}

/// A connected sender socket on `device`. The source address is the one the
/// kernel picks for the destination: from a wildcard socket in a VRF a packet
/// could leave with the source 0.0.0.0, so it is bound explicitly. An address
/// that the far end drops ([`source_ok`]) is an error: the caller tries again.
fn sender(device: &str, spec: &Spec) -> io::Result<UdpSocket> {
    let port = spec.profile.port;
    let to: SocketAddr = match spec.destination {
        IpAddr::V4(a) => (a, port).into(),
        IpAddr::V6(a) => {
            let scope = if a.is_unicast_link_local() {
                ifindex(device)
            } else {
                0
            };
            SocketAddrV6::new(a, port, 0, scope).into()
        }
    };
    let probe = open(device, to.is_ipv6(), spec.profile.dscp)?;
    probe.connect(&to.into())?;
    let mut from = local(&probe)?;
    if !source_ok(from.ip(), spec.destination) {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    from.set_port(0); // the kernel picks a random one
    let s = open(device, to.is_ipv6(), spec.profile.dscp)?;
    s.bind(&from.into())?;
    s.connect(&to.into())?;
    finish(s)
}

/// The device of a session or a reflector and its index.
async fn device(watchdog: &Path, link: Option<&str>, table: &str) -> io::Result<(String, u32)> {
    let name = match link {
        Some(l) => l.to_string(),
        None => vrf_device(watchdog, table)
            .await
            .ok_or_else(|| io::Error::other("the routing table has no VRF yet"))?,
    };
    match ifindex(&name) {
        0 => Err(io::Error::other(format!("no device {name}"))),
        i => Ok((name, i)),
    }
}

/// An ICMP error of an earlier probe: the reflector is away, the socket is good.
fn is_icmp(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENETUNREACH)
    )
}

struct Open {
    sock: UdpSocket,
    device: String,
    index: u32,
}

async fn open_session(watchdog: &Path, spec: &Spec) -> io::Result<Open> {
    let table = match &spec.place {
        Place::Table(t) => t.as_str(),
        Place::Link(_) => "",
    };
    let (device, index) = device(watchdog, spec.device(), table).await?;
    Ok(Open {
        sock: sender(&device, spec)?,
        device,
        index,
    })
}

/// Waits for an answer, for ever without a socket.
async fn answer(open: Option<&Open>, buf: &mut [u8]) -> io::Result<Probe> {
    match open {
        Some(o) => receive(&o.sock, buf).await,
        None => std::future::pending().await,
    }
}

fn log_notes(session: &Session, notes: Vec<Note>) {
    let name = &session.spec().name;
    let interface = session.status().interface.as_deref().unwrap_or("-");
    for n in notes {
        match n {
            Note::Alarm {
                kind,
                exceeded: true,
                value,
                threshold,
            } => {
                warn!(session = %name, kind = %kind, value, threshold, evt = "stamp-threshold-exceeded", "stamp threshold exceeded");
            }
            Note::Alarm {
                kind,
                value,
                threshold,
                ..
            } => {
                info!(session = %name, kind = %kind, value, threshold, evt = "stamp-threshold-cleared", "stamp threshold cleared");
            }
            Note::Advertise(LinkDelayState::Valid { min, max }) => {
                info!(session = %name, interface = %interface, min_us = min, max_us = max, evt = "stamp-link-delay-advertised", "stamp link delay advertised");
            }
            Note::Advertise(_) => {
                warn!(session = %name, interface = %interface, evt = "stamp-link-delay-lost", "stamp link delay lost");
            }
        }
    }
}

/// Runs one session for ever.
pub async fn run_session(mut session: Session, watchdog: PathBuf, shared: Shared) {
    let spec = session.spec().clone();
    let millis = Duration::from_millis(spec.profile.interval.into());
    let mut probe = tokio::time::interval(millis);
    probe.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let measure = Duration::from_secs(spec.profile.measurement_interval.into());
    let mut close = tokio::time::interval_at(tokio::time::Instant::now() + measure, measure);
    let mut buf = [0u8; RX_REPLY];
    let mut open: Option<Open> = None;
    let mut tried: Option<Instant> = None;
    loop {
        tokio::select! {
            r = answer(open.as_ref(), &mut buf) => match r {
                Ok(p) => {
                    let now = Clock::now();
                    let data = &buf[..p.len.min(RX_REPLY)];
                    session.reply(data, p.received.unwrap_or(now.wall), now);
                }
                Err(e) if is_icmp(&e) => continue,
                Err(e) => {
                    debug!(session = %spec.name, error = %e, "stamp receive failed");
                    open = None;
                }
            },
            // The scheduled instant: the moment of the handling has jitter, and the
            // damping would skip an interval that looks a little too short.
            end = close.tick() => {
                let notes = session.close_interval(end.into_std());
                log_notes(&session, notes);
                // The address of the interface can be another one now: the next
                // socket gets a new source.
                if session.status().state == StampSessionState::Down {
                    open = None;
                }
            }
            _ = probe.tick() => {
                if open.as_ref().is_some_and(|o| ifindex(&o.device) != o.index) {
                    open = None;
                }
                if open.is_none() && tried.is_none_or(|t| t.elapsed() >= RETRY) {
                    tried = Some(Instant::now());
                    match open_session(&watchdog, &spec).await {
                        Ok(o) => {
                            debug!(session = %spec.name, destination = %spec.destination, device = %o.device, "stamp session socket opened");
                            open = Some(o);
                        }
                        Err(e) => debug!(session = %spec.name, error = %e, "stamp session socket not opened"),
                    }
                }
                if let Some(o) = &open {
                    let _ = o.sock.writable().await;
                    // T1 is the clock now: nothing slow between here and the send.
                    if let Some(p) = session.probe(Clock::now()) {
                        // The first error can be the ICMP answer to an earlier probe.
                        let sent = o.sock.try_send(&p).or_else(|e| {
                            if is_icmp(&e) { o.sock.try_send(&p) } else { Err(e) }
                        });
                        if let Err(e) = sent {
                            debug!(session = %spec.name, error = %e, "stamp send failed");
                            session.unsent();
                            if !is_icmp(&e) && e.kind() != io::ErrorKind::WouldBlock {
                                open = None;
                            }
                        }
                    }
                } else {
                    session.no_socket();
                }
            }
        }
        shared.update(&session);
    }
}

fn reflector_socket(device: &str, r: &Reflector) -> io::Result<UdpSocket> {
    let s = open(device, r.v6, REPLY_DSCP)?;
    let fd = s.as_raw_fd();
    let any: IpAddr = if r.v6 {
        set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
        set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1)?;
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        set_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
        set_int(fd, libc::IPPROTO_IP, libc::IP_RECVTTL, 1)?;
        Ipv4Addr::UNSPECIFIED.into()
    };
    s.bind(&SocketAddr::new(any, r.spec.port).into())?;
    finish(s)
}

/// Runs one reflector socket for ever. `device` is the VRF of its table, or a
/// fixed device in tests.
pub async fn run_reflector(r: Arc<Reflector>, watchdog: PathBuf, fixed: Option<String>) {
    let mut buf = vec![0u8; RX_PROBE];
    let table = &r.spec.table;
    loop {
        let opened = match device(&watchdog, fixed.as_deref(), table).await {
            Ok((dev, index)) => reflector_socket(&dev, &r).map(|s| (s, dev, index)),
            Err(e) => Err(e),
        };
        let (sock, dev, index) = match opened {
            Ok(o) => o,
            Err(e) => {
                debug!(table = %table, v6 = r.v6, error = %e, "stamp reflector socket not opened");
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        r.listening.store(true, Relaxed);
        info!(table = %table, v6 = r.v6, port = r.spec.port, evt = "stamp-reflector-listening", "stamp reflector listening");
        let mut checked = Instant::now();
        loop {
            let got = tokio::time::timeout(RETRY, receive(&sock, &mut buf)).await;
            if checked.elapsed() >= RETRY {
                checked = Instant::now();
                if ifindex(&dev) != index {
                    break;
                }
            }
            let p = match got {
                Err(_) => continue,
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    debug!(table = %table, v6 = r.v6, error = %e, "stamp reflector receive failed");
                    tokio::time::sleep(RETRY).await;
                    break;
                }
            };
            let t2 = p.received.unwrap_or_else(|| Clock::now().wall);
            let data = &buf[..p.len.min(RX_PROBE)];
            let wall = || Clock::now().wall;
            let ttl = p.ttl.unwrap_or(0);
            let reply = r.handle(Instant::now(), p.src, data, ttl, t2, wall);
            if let Some(reply) = reply
                && let Err(e) = send_from(sock.as_raw_fd(), &p.name, source(p.dst), &reply)
            {
                debug!(peer = %p.src, error = %e, "stamp answer not sent");
            }
        }
        r.listening.store(false, Relaxed);
    }
}

/// The address to answer from: the one that was probed, if it is a unicast one.
fn source(dst: IpAddr) -> Option<IpAddr> {
    let broadcast = matches!(dst, IpAddr::V4(v) if v.is_broadcast());
    (!dst.is_unspecified() && !dst.is_multicast() && !broadcast).then_some(dst)
}
