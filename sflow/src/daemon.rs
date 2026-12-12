//! The one actor: reads psample on a thread, the link table from
//! `nos-interfaced`, the config from `nos-configd` (polled every 5 s, like
//! `nos-udldd`), and sends the datagrams of [`Core`] to each collector.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_daemon::ipc::one_shot;
use nos_proto::schema::SFLOW_PORT_DEFAULT;
use nos_proto::{
    InterfaceEvent, InterfaceRequest, InterfaceStatus, PortAggregateStatus, Role, ServiceRef,
    SflowCollector, SflowStatus, SFLOW_PSAMPLE_GROUP,
};
use nos_tc::Sample;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::core::{counters_of, Core};
use crate::encode::IfCounters;
use crate::link_client::{self, LinkTable};

/// How often the config is fetched.
const CONFIG_EVERY: Duration = Duration::from_secs(5);
/// Flush (at most one second of batching), socket retries, status refresh.
const TICK: Duration = Duration::from_secs(1);
/// `ENOBUFS`: the psample socket lost messages.
const ENOBUFS: i32 = 105;

/// What the daemon needs to find its peers.
pub struct Params {
    pub config_socket: PathBuf,
    pub watchdog_socket: PathBuf,
}

/// The status `show sflow` reads.
#[derive(Clone)]
pub struct Shared(Arc<Mutex<SflowStatus>>);

impl Shared {
    /// Nothing configured.
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Core::new().status())))
    }
    /// A copy.
    pub fn get(&self) -> SflowStatus {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn put(&self, s: SflowStatus) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = s;
    }
}

impl Default for Shared {
    fn default() -> Self {
        Self::new()
    }
}

enum Msg {
    Samples(Vec<Sample>),
    Drops,
}

/// One collector with its socket (`None` until it could be opened).
struct Out {
    cfg: SflowCollector,
    sock: Option<UdpSocket>,
}

/// A UDP socket connected to `peer`, out of the VRF device `device`.
fn udp_socket(peer: SocketAddr, device: Option<&str>) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(d) = device {
        sock.bind_device(Some(d.as_bytes()))?;
    }
    let local = if peer.is_ipv4() {
        IpAddr::from([0, 0, 0, 0])
    } else {
        IpAddr::from([0u16; 8])
    };
    sock.bind(&SocketAddr::new(local, 0).into())?;
    sock.connect(&peer.into())?;
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

async fn open(c: &SflowCollector, watchdog: &Path) -> Option<UdpSocket> {
    let peer = SocketAddr::new(c.address?, c.port.unwrap_or(SFLOW_PORT_DEFAULT));
    let device = match &c.routing_table {
        // A VRF that has no device yet is retried on the next tick.
        Some(t) => Some(nos_daemon::vrf::vrf_device(watchdog, t).await?),
        None => None,
    };
    match udp_socket(peer, device.as_deref()) {
        Ok(s) => Some(s),
        Err(e) => {
            warn!(collector = %c.name, error = %e, "sflow collector socket not opened");
            None
        }
    }
}

/// Keeps one socket per configured collector, reopening what is missing.
async fn sync_collectors(out: &mut Vec<Out>, want: &[SflowCollector], watchdog: &Path) {
    let mut next = Vec::with_capacity(want.len());
    for w in want {
        let kept = out
            .iter()
            .position(|o| o.cfg == *w && o.sock.is_some())
            .map(|i| out.swap_remove(i));
        let sock = match kept {
            Some(o) => o.sock,
            None => open(w, watchdog).await,
        };
        next.push(Out {
            cfg: w.clone(),
            sock,
        });
    }
    *out = next;
}

async fn send_all(core: &mut Core, out: &[Out], now_ms: u32) {
    for dg in core.drain(now_ms) {
        for o in out {
            let r = match &o.sock {
                Some(s) => s.send(&dg).await.map(|_| ()).map_err(|e| e.to_string()),
                None => Err("collector socket not ready".to_string()),
            };
            core.record_send(&o.cfg.name, r);
        }
    }
}

/// The counters of `name` among the interfaces and aggregates `nos-interfaced` reported.
pub fn counters_for(
    name: &str,
    interfaces: &[InterfaceStatus],
    aggregates: &[PortAggregateStatus],
) -> Option<IfCounters> {
    let (speed, link) = if let Some(i) = interfaces.iter().find(|i| i.name == name) {
        (i.speed_mbps, i.link.as_ref())
    } else {
        let a = aggregates.iter().find(|a| a.name == name)?;
        (a.speed_mbps, a.link.as_ref())
    };
    counters_of(speed, link?)
}

async fn poll_counters(core: &mut Core, watchdog: &Path, now_ms: u32) {
    let Some(socket) = nos_daemon::watchdog::resolve_once(watchdog, &ServiceRef::Interfaces).await
    else {
        return;
    };
    let interfaces =
        match one_shot(&socket, Role::Interfaced, InterfaceRequest::GetInterfaces).await {
            Some(InterfaceEvent::Interfaces(v)) => v,
            _ => Vec::new(),
        };
    let aggregates = match one_shot(
        &socket,
        Role::Interfaced,
        InterfaceRequest::GetPortAggregates,
    )
    .await
    {
        Some(InterfaceEvent::PortAggregates(v)) => v,
        _ => Vec::new(),
    };
    for name in core.interface_names() {
        if let Some(c) = counters_for(&name, &interfaces, &aggregates) {
            core.on_counters(&name, &c, now_ms);
        }
    }
}

/// Reads one psample socket until it fails; `false` when the daemon is gone.
fn read_samples(sock: &mut nos_tc::SampleSocket, tx: &mpsc::Sender<Msg>) -> bool {
    loop {
        let msg = match sock.recv() {
            Ok(v) => Msg::Samples(
                v.into_iter()
                    .filter(|s| s.group == SFLOW_PSAMPLE_GROUP)
                    .collect(),
            ),
            // ponytail: ENOBUFS says nothing of how many were lost: counts 1 per event
            Err(e) if e.raw_os_error() == Some(ENOBUFS) => Msg::Drops,
            Err(e) => {
                warn!(error = %e, "sflow psample read failed");
                return true;
            }
        };
        if matches!(&msg, Msg::Samples(v) if v.is_empty()) {
            continue;
        }
        if tx.blocking_send(msg).is_err() {
            return false;
        }
    }
}

/// Reads psample on a detached thread (its `recv` blocks): our group's
/// samples go to `tx`. A missing psample module is retried every 5 s.
fn spawn_sampler(tx: mpsc::Sender<Msg>) {
    let spawned = std::thread::Builder::new()
        .name("sflow-psample".into())
        .spawn(move || loop {
            match nos_tc::psample().and_then(|p| nos_tc::SampleSocket::open(&p)) {
                Ok(mut sock) => {
                    info!("sflow psample socket open");
                    if !read_samples(&mut sock, &tx) {
                        return;
                    }
                }
                Err(e) => debug!(error = %e, "sflow psample not available yet"),
            }
            std::thread::sleep(Duration::from_secs(5));
        });
    if let Err(e) = spawned {
        warn!(error = %e, "sflow psample thread not started");
    }
}

fn uptime_ms(start: Instant) -> u32 {
    start.elapsed().as_millis() as u32
}

/// Runs until shutdown.
pub async fn run(p: Params, shared: Shared, mut shutdown: watch::Receiver<bool>) {
    let start = Instant::now();
    let mut core = Core::new();
    let mut out: Vec<Out> = Vec::new();
    let mut want: Vec<SflowCollector> = Vec::new();
    let (link_tx, mut link_rx) = watch::channel(LinkTable::default());
    tokio::spawn(link_client::run(
        p.watchdog_socket.clone(),
        link_tx,
        shutdown.clone(),
    ));
    let (tx, mut rx) = mpsc::channel(1024);
    spawn_sampler(tx);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut loaded: Option<Instant> = None;
    let mut polled = Instant::now();
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            Some(m) = rx.recv() => match m {
                Msg::Samples(v) => {
                    let now = uptime_ms(start);
                    for s in &v {
                        core.on_sample(s, now);
                    }
                }
                Msg::Drops => core.on_drops(1),
            },
            Ok(()) = link_rx.changed() => {
                core.set_links(&link_rx.borrow_and_update());
            }
            _ = tick.tick() => {
                if loaded.is_none_or(|t| t.elapsed() >= CONFIG_EVERY) {
                    match nos_daemon::config::fetch_config(&p.config_socket).await {
                        Ok(c) => {
                            core.configure(&c.sflow);
                            core.set_links(&link_rx.borrow());
                            want = c.sflow.collectors;
                            loaded = Some(Instant::now());
                        }
                        Err(e) => debug!(error = %e, "sflow: config fetch failed"),
                    }
                }
                if core.active() {
                    sync_collectors(&mut out, &want, &p.watchdog_socket).await;
                    if polled.elapsed() >= Duration::from_secs(core.polling_secs()) {
                        polled = Instant::now();
                        poll_counters(&mut core, &p.watchdog_socket, uptime_ms(start)).await;
                    }
                } else {
                    out.clear();
                }
                send_all(&mut core, &out, uptime_ms(start)).await;
                shared.put(core.status());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::SflowSettings;

    fn collector(port: u16) -> SflowCollector {
        SflowCollector {
            name: "c".into(),
            address: Some("127.0.0.1".parse().unwrap()),
            port: Some(port),
            routing_table: None,
        }
    }

    #[tokio::test]
    async fn datagrams_reach_the_collector_and_are_counted() {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = rx.local_addr().unwrap().port();
        let mut out = Vec::new();
        sync_collectors(&mut out, &[collector(port)], Path::new("/nonexistent")).await;
        assert!(out[0].sock.is_some());
        let mut core = Core::new();
        core.configure(&SflowSettings {
            collectors: vec![collector(port)],
            agent_address: Some("192.0.2.1".parse().unwrap()),
            interfaces: vec!["eth1".into()],
            ..SflowSettings::default()
        });
        let mut links = LinkTable::default();
        links.links.insert(
            "eth1".into(),
            nos_proto::LinkState {
                name: "eth1".into(),
                ifindex: 3,
                admin_up: true,
                carrier: true,
                port_aggregate: None,
                mirror_session: None,
            },
        );
        core.set_links(&links);
        core.on_sample(
            &Sample {
                in_ifindex: 3,
                data: vec![1; 60],
                rate: 1,
                ..Sample::default()
            },
            0,
        );
        send_all(&mut core, &out, 1).await;
        let mut buf = [0u8; 2000];
        let n = tokio::time::timeout(Duration::from_secs(5), rx.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u32::from_be_bytes(buf[..4].try_into().unwrap()),
            5,
            "sFlow v5"
        );
        assert!(n > 100);
        assert_eq!(core.status().collectors[0].datagrams, 1);
        // The socket is kept while the config is the same.
        sync_collectors(&mut out, &[collector(port)], Path::new("/nonexistent")).await;
        assert!(out[0].sock.is_some());
        // A collector without a socket counts the failure.
        let none = [Out {
            cfg: collector(port),
            sock: None,
        }];
        core.on_sample(
            &Sample {
                in_ifindex: 3,
                ..Sample::default()
            },
            0,
        );
        send_all(&mut core, &none, 2).await;
        assert_eq!(core.status().collectors[0].errors, 1);
    }

    #[tokio::test]
    async fn a_vrf_without_a_device_is_retried_not_fatal() {
        let mut c = collector(9);
        c.routing_table = Some("mgmt".into());
        let mut out = Vec::new();
        sync_collectors(&mut out, &[c], Path::new("/nonexistent")).await;
        assert!(out[0].sock.is_none());
        let mut v6 = collector(9);
        v6.address = None;
        sync_collectors(&mut out, &[v6], Path::new("/nonexistent")).await;
        assert!(out[0].sock.is_none(), "no address, no socket");
    }

    #[test]
    fn counters_of_an_unknown_name_is_none() {
        assert!(counters_for("eth9", &[], &[]).is_none());
    }
}
