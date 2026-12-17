//! The `nos-udldd` actor: one task owning every port's state machine, raw
//! socket and err-disable state. Inputs are a 1 s tick, received frames
//! (one reader task per socket), IPC commands and a config poll. Outputs are
//! frames, log lines and `SetErrDisabled { source: Udld }` pushes to
//! `nos-interfaced`.
//!
//! ponytail: the config is polled every `CONFIG_POLL` seconds instead of
//! subscribed, and a dead socket (link removed or recreated) is reopened on
//! the next tick instead of following `SubscribeLinks`: both cost a few
//! seconds of latency, never correctness.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::SinkExt;
use nos_l2_socket::L2Socket;
use nos_proto::{
    Config, ErrDisableSource, InterfaceRequest, IpcCodec, Role, ServiceRef, UdldMode,
    UdldPortStatus, UdldState,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::codec::FramedWrite;
use tracing::{debug, info, warn};

use crate::machine::{Action, LinkState, Port};
use crate::packet::Pdu;
use crate::server::Answer;

/// Seconds between config polls.
const CONFIG_POLL: u64 = 5;
/// Seconds between unconditional err-disable pushes (`nos-interfaced` may have restarted).
const PUSH_REFRESH: u64 = 30;

/// An IPC command for the actor.
pub enum Cmd {
    /// `show udld`.
    Get(oneshot::Sender<Answer>),
    /// `clear udld <interface>`.
    Clear(String, oneshot::Sender<Answer>),
}

/// What a reader task reports.
enum Rx {
    Frame(String, Vec<u8>),
    /// The socket failed: reopen it.
    Dead(String),
}

/// One interface's runtime.
struct PortRt {
    machine: Port,
    mode: UdldMode,
    recovery: Option<u32>,
    socket: Option<Arc<L2Socket>>,
    reader: Option<JoinHandle<()>>,
    /// Second at which UDLD err-disabled the link.
    held_since: Option<u64>,
}

/// The interfaces that run UDLD: `(mode, recovery seconds)` by name.
pub fn desired_ports(cfg: &Config) -> BTreeMap<String, (UdldMode, Option<u32>)> {
    cfg.interfaces
        .iter()
        .filter(|i| i.udld != UdldMode::Off)
        .map(|i| (i.name.clone(), (i.udld, i.udld_recovery)))
        .collect()
}

/// A printable-ASCII device name from the hostname, never empty.
pub fn device_name(hostname: &str) -> String {
    let s: String = hostname
        .chars()
        .filter(|c| (' '..='~').contains(c))
        .take(64)
        .collect();
    if s.is_empty() {
        "nos".to_string()
    } else {
        s
    }
}

/// The Device-ID: a locally administered MAC from the hostname and machine
/// id (FNV-1a), as hex. `ponytail:` two clones sharing both collide and
/// ignore each other as "our own frame"; a persisted random id is the fix.
pub fn device_id(hostname: &str, machine_id: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in hostname.bytes().chain([0]).chain(machine_id.bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let b = hash.to_be_bytes();
    format!(
        "02{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[4], b[5], b[6], b[7]
    )
}

struct Actor {
    config_socket: PathBuf,
    watchdog_socket: PathBuf,
    device_id: String,
    device_name: String,
    start: Instant,
    ports: BTreeMap<String, PortRt>,
    rx_tx: mpsc::Sender<Rx>,
    pushed: BTreeSet<String>,
    push_due: bool,
}

pub async fn run(
    config_socket: PathBuf,
    watchdog_socket: PathBuf,
    mut cmds: mpsc::Receiver<Cmd>,
    mut shutdown: watch::Receiver<bool>,
) {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let hostname = read("/proc/sys/kernel/hostname");
    let (rx_tx, mut rx) = mpsc::channel(256);
    let mut a = Actor {
        config_socket,
        watchdog_socket,
        device_id: device_id(hostname.trim(), read("/etc/machine-id").trim()),
        device_name: device_name(hostname.trim()),
        start: Instant::now(),
        ports: BTreeMap::new(),
        rx_tx,
        pushed: BTreeSet::new(),
        push_due: false,
    };
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => a.on_tick().await,
            Some(m) = rx.recv() => a.on_rx(m),
            Some(c) = cmds.recv() => a.on_cmd(c),
            _ = shutdown.changed() => if *shutdown.borrow() { break },
        }
    }
    // Neighbours drop us at once instead of waiting out their holdtime.
    for (name, p) in &mut a.ports {
        let f = p.machine.flush();
        send(name, p, &f);
    }
    a.push_all().await;
    info!("udld actor stopped");
}

/// Forwards one socket's frames to the actor until the socket fails.
async fn read_loop(s: Arc<L2Socket>, name: String, tx: mpsc::Sender<Rx>) {
    loop {
        let msg = match s.recv_frame().await {
            Ok(f) => Rx::Frame(name.clone(), f),
            Err(_) => Rx::Dead(name.clone()),
        };
        let dead = matches!(msg, Rx::Dead(_));
        if tx.send(msg).await.is_err() || dead {
            return;
        }
    }
}

fn send(name: &str, p: &PortRt, pdu: &Pdu) {
    if let Some(sock) = &p.socket
        && let Err(e) = sock.send_frame(&pdu.frame(sock.own_hw_addr()))
    {
        debug!(interface = %name, error = %e, "udld send failed");
    }
}

impl Actor {
    fn now(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    async fn on_tick(&mut self) {
        let now = self.now();
        if now.is_multiple_of(CONFIG_POLL) {
            self.resync().await;
        }
        let names: Vec<String> = self.ports.keys().cloned().collect();
        for name in names {
            self.open_if_needed(&name);
            let (actions, release) = {
                let p = self.ports.get_mut(&name).expect("listed above");
                let release = p
                    .held_since
                    .zip(p.recovery)
                    .is_some_and(|(since, r)| now >= since + u64::from(r));
                (p.machine.tick(now), release)
            };
            self.apply(&name, actions, now);
            if release {
                info!(interface = %name, "udld recovery timer expired, releasing the link");
                self.release(&name, now);
            }
        }
        if self.push_due || now.is_multiple_of(PUSH_REFRESH) {
            self.push_all().await;
        }
    }

    async fn resync(&mut self) {
        let cfg = match nos_daemon::config::fetch_config(&self.config_socket).await {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "failed to fetch running config, keeping previous state");
                return;
            }
        };
        let want = desired_ports(&cfg);
        let gone: Vec<String> = self
            .ports
            .keys()
            .filter(|n| !want.contains_key(*n))
            .cloned()
            .collect();
        for name in gone {
            if let Some(mut p) = self.ports.remove(&name) {
                let f = p.machine.flush();
                send(&name, &p, &f);
                if let Some(r) = p.reader.take() {
                    r.abort();
                }
                if p.held_since.is_some() {
                    self.push_due = true;
                }
                info!(interface = %name, "udld stopped on interface");
            }
        }
        for (name, (mode, recovery)) in want {
            let device_id = self.device_id.clone();
            let device_name = self.device_name.clone();
            let p = self.ports.entry(name.clone()).or_insert_with(|| {
                info!(interface = %name, ?mode, "udld started on interface");
                PortRt {
                    machine: Port::new(&device_id, &name, &device_name),
                    mode,
                    recovery,
                    socket: None,
                    reader: None,
                    held_since: None,
                }
            });
            p.mode = mode;
            p.recovery = recovery;
        }
    }

    fn open_if_needed(&mut self, name: &str) {
        let tx = self.rx_tx.clone();
        let Some(p) = self.ports.get_mut(name) else {
            return;
        };
        if p.socket.is_some() {
            return;
        }
        match L2Socket::open_udld(name) {
            Ok(sock) => {
                let sock = Arc::new(sock);
                let (s, n) = (sock.clone(), name.to_string());
                p.reader = Some(tokio::spawn(read_loop(s, n, tx)));
                p.socket = Some(sock);
                debug!(interface = %name, "udld socket opened");
            }
            Err(e) => debug!(interface = %name, error = %e, "udld socket not available yet"),
        }
    }

    fn on_rx(&mut self, m: Rx) {
        let now = self.now();
        match m {
            Rx::Dead(name) => {
                if let Some(p) = self.ports.get_mut(&name) {
                    p.socket = None;
                    p.reader = None;
                }
            }
            Rx::Frame(name, frame) => {
                let Ok(pdu) = Pdu::decode_frame(&frame) else {
                    return;
                };
                let Some(p) = self.ports.get_mut(&name) else {
                    return;
                };
                let actions = p.machine.on_pdu(now, &pdu);
                self.apply(&name, actions, now);
            }
        }
    }

    fn on_cmd(&mut self, c: Cmd) {
        let now = self.now();
        match c {
            Cmd::Get(tx) => {
                let ports = self
                    .ports
                    .iter()
                    .map(|(name, p)| UdldPortStatus {
                        interface: name.clone(),
                        mode: p.mode,
                        state: match p.machine.state() {
                            LinkState::Unknown => UdldState::Unknown,
                            LinkState::Bidirectional => UdldState::Bidirectional,
                            LinkState::Unidirectional => UdldState::Unidirectional,
                        },
                        neighbours: p
                            .machine
                            .neighbours()
                            .into_iter()
                            .map(|(d, port)| format!("{d} {port}"))
                            .collect(),
                        err_disabled: p.held_since.is_some(),
                    })
                    .collect();
                let _ = tx.send(Answer::Ports(ports));
            }
            Cmd::Clear(name, tx) => {
                let known = self.ports.contains_key(&name);
                if known {
                    info!(interface = %name, "udld cleared by operator");
                    self.release(&name, now);
                }
                let _ = tx.send(Answer::Cleared(known));
            }
        }
    }

    /// Releases an interface UDLD holds down and restarts detection.
    fn release(&mut self, name: &str, now: u64) {
        if let Some(p) = self.ports.get_mut(name) {
            p.held_since = None;
            // Always push the release: after a restart this daemon no longer
            // knows what `nos-interfaced` still holds for it.
            self.pushed.insert(name.to_string());
            self.push_due = true;
            let _ = p.machine.reset(now);
        }
    }

    fn apply(&mut self, name: &str, actions: Vec<Action>, now: u64) {
        for a in actions {
            let Some(p) = self.ports.get_mut(name) else {
                return;
            };
            match a {
                Action::Send(pdu) => send(name, p, &pdu),
                Action::State(LinkState::Unidirectional) => {
                    warn!(interface = %name, "udld unidirectional link detected");
                    if p.mode == UdldMode::Shutdown && p.held_since.is_none() {
                        p.held_since = Some(now);
                        self.push_due = true;
                        warn!(evt = "udld-err-disabled-the-link", interface = %name, "udld err-disabled the link");
                    }
                }
                Action::State(LinkState::Bidirectional) => {
                    info!(interface = %name, "udld bidirectional link");
                }
                Action::State(LinkState::Unknown) => {
                    debug!(interface = %name, "udld link state unknown");
                }
            }
        }
    }

    /// Pushes every UDLD port's err-disabled state to `nos-interfaced`
    /// (idempotent: a restarted interfaced learns it again within `PUSH_REFRESH`).
    async fn push_all(&mut self) {
        let held: BTreeSet<String> = self
            .ports
            .iter()
            .filter(|(_, p)| p.held_since.is_some())
            .map(|(n, _)| n.clone())
            .collect();
        // Held ports, plus the ones we released since the last push. A
        // restarted daemon never pushes a release it did not cause.
        let all: BTreeSet<String> = held.union(&self.pushed).cloned().collect();
        let Some(socket) =
            nos_daemon::watchdog::resolve_once(&self.watchdog_socket, &ServiceRef::Interfaces)
                .await
        else {
            return;
        };
        let send_all = async {
            let stream = nos_pki::connect(&socket, Role::Interfaced, "").await.ok()?;
            let (_r, w) = tokio::io::split(stream);
            let mut w = FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default());
            for port in &all {
                let disabled = held.contains(port);
                w.send(InterfaceRequest::SetErrDisabled {
                    port: port.clone(),
                    disabled,
                    source: ErrDisableSource::Udld,
                })
                .await
                .ok()?;
            }
            Some(())
        };
        if tokio::time::timeout(Duration::from_secs(3), send_all)
            .await
            .ok()
            .flatten()
            .is_some()
        {
            self.push_due = false;
            self.pushed = held;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Port;
    use crate::packet::{Opcode, Pdu};

    fn actor() -> (Actor, mpsc::Receiver<Rx>) {
        let (rx_tx, rx) = mpsc::channel(8);
        let dir = std::path::PathBuf::from("/nonexistent/nos-udld-test");
        (
            Actor {
                config_socket: dir.join("config.sock"),
                watchdog_socket: dir.join("watchdog.sock"),
                device_id: "0200000000a1".into(),
                device_name: "ra".into(),
                start: Instant::now(),
                ports: BTreeMap::new(),
                rx_tx,
                pushed: BTreeSet::new(),
                push_due: false,
            },
            rx,
        )
    }

    fn rt(mode: UdldMode, recovery: Option<u32>) -> PortRt {
        PortRt {
            machine: Port::new("0200000000a1", "eth1", "ra"),
            mode,
            recovery,
            socket: None,
            reader: None,
            held_since: None,
        }
    }

    fn probe_frame(echo: &[(&str, &str)]) -> Vec<u8> {
        Pdu {
            opcode: Opcode::Probe,
            rt: false,
            rsy: false,
            device_id: "0200000000b2".into(),
            port_id: "eth2".into(),
            echo: echo
                .iter()
                .map(|(d, p)| ((*d).into(), (*p).into()))
                .collect(),
            message_interval: 7,
            timeout_interval: None,
            device_name: "rb".into(),
            sequence: None,
        }
        .frame([2, 0, 0, 0, 0, 0xb2])
    }

    async fn ports_of(a: &mut Actor) -> Vec<UdldPortStatus> {
        let (tx, rx) = oneshot::channel();
        a.on_cmd(Cmd::Get(tx));
        match rx.await.unwrap() {
            Answer::Ports(p) => p,
            Answer::Cleared(_) => panic!("wrong answer"),
        }
    }

    #[tokio::test]
    async fn get_reports_the_machine_state_and_neighbours() {
        let (mut a, _rx) = actor();
        a.ports.insert("eth1".into(), rt(UdldMode::Log, None));
        assert_eq!(ports_of(&mut a).await[0].state, UdldState::Unknown);
        // A neighbour that echoes us: bidirectional, listed.
        a.on_rx(Rx::Frame(
            "eth1".into(),
            probe_frame(&[("0200000000a1", "eth1")]),
        ));
        let p = &ports_of(&mut a).await[0];
        assert_eq!(p.state, UdldState::Bidirectional);
        assert_eq!(p.neighbours, ["0200000000b2 eth2"]);
        assert!(!p.err_disabled);
        // Garbage and frames for unknown ports are ignored.
        a.on_rx(Rx::Frame("eth1".into(), vec![1, 2, 3]));
        a.on_rx(Rx::Frame("nope".into(), probe_frame(&[])));
    }

    #[tokio::test]
    async fn a_one_way_verdict_holds_the_link_only_in_shutdown_mode() {
        let (mut a, _rx) = actor();
        a.ports.insert("eth1".into(), rt(UdldMode::Shutdown, None));
        a.ports.insert("eth2".into(), rt(UdldMode::Log, None));
        for name in ["eth1", "eth2"] {
            a.apply(name, vec![Action::State(LinkState::Unidirectional)], 9);
        }
        assert_eq!(a.ports["eth1"].held_since, Some(9));
        assert_eq!(a.ports["eth2"].held_since, None);
        assert!(a.push_due);
        let p = ports_of(&mut a).await;
        assert!(p[0].err_disabled && !p[1].err_disabled);
        // The other verdicts only log; a vanished port is skipped.
        a.apply("eth1", vec![Action::State(LinkState::Bidirectional)], 10);
        a.apply("eth1", vec![Action::State(LinkState::Unknown)], 11);
        a.apply("gone", vec![Action::State(LinkState::Unidirectional)], 12);
        assert_eq!(a.ports["eth1"].held_since, Some(9));
    }

    #[tokio::test]
    async fn clear_releases_resets_and_always_pushes() {
        let (mut a, _rx) = actor();
        let mut p = rt(UdldMode::Shutdown, Some(60));
        p.held_since = Some(3);
        a.ports.insert("eth1".into(), p);
        let (tx, rx) = oneshot::channel();
        a.on_cmd(Cmd::Clear("eth1".into(), tx));
        assert!(matches!(rx.await.unwrap(), Answer::Cleared(true)));
        assert_eq!(a.ports["eth1"].held_since, None);
        assert!(a.push_due && a.pushed.contains("eth1"));
        let (tx, rx) = oneshot::channel();
        a.on_cmd(Cmd::Clear("eth9".into(), tx));
        assert!(matches!(rx.await.unwrap(), Answer::Cleared(false)));
    }

    #[tokio::test]
    async fn a_dead_socket_is_forgotten_and_a_tick_probes_without_one() {
        let (mut a, _rx) = actor();
        a.ports.insert("eth1".into(), rt(UdldMode::Log, None));
        a.on_rx(Rx::Dead("eth1".into()));
        assert!(a.ports["eth1"].socket.is_none());
        // No socket (no CAP_NET_RAW or no such interface in the test): the tick
        // must neither panic nor block, and the config fetch failure is logged.
        a.on_tick().await;
        a.open_if_needed("nope");
        assert!(!a.push_due || a.pushed.is_empty());
    }

    #[tokio::test]
    async fn an_unreachable_interfaced_leaves_the_push_pending() {
        let (mut a, _rx) = actor();
        let mut p = rt(UdldMode::Shutdown, None);
        p.held_since = Some(1);
        a.ports.insert("eth1".into(), p);
        a.push_due = true;
        a.push_all().await;
        assert!(a.push_due, "nothing was delivered, so it stays due");
        assert!(a.pushed.is_empty());
    }

    /// Serves every connection on `path`: reads requests of type `Req` and
    /// answers each with `reply(&request)`; `Some(event)` only.
    #[allow(clippy::excessive_nesting, reason = "a test fixture accept loop")]
    fn serve_fake<Req, Ev>(
        path: &std::path::Path,
        role: &'static str,
        reply: impl Fn(Req) -> Option<Ev> + Send + Sync + 'static,
    ) where
        Req: serde::de::DeserializeOwned + Send + 'static,
        Ev: serde::Serialize + Send + 'static,
    {
        use futures::StreamExt as _;
        use tokio_util::codec::FramedRead;
        let listener = nos_pki::testing::shared()
            .identity(role, "")
            .listen(path)
            .unwrap();
        let reply = Arc::new(reply);
        tokio::spawn(async move {
            loop {
                let Ok(incoming) = listener.accept().await else {
                    return;
                };
                let Ok((stream, _)) = incoming.handshake().await else {
                    continue;
                };
                let reply = reply.clone();
                tokio::spawn(async move {
                    let (r, w) = tokio::io::split(stream);
                    let mut reader = FramedRead::new(r, IpcCodec::<Req>::default());
                    let mut writer = FramedWrite::new(w, IpcCodec::<Ev>::default());
                    while let Some(Ok(req)) = reader.next().await {
                        let Some(ev) = reply(req) else { continue };
                        if writer.send(ev).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
    }

    #[tokio::test]
    async fn resync_follows_the_config_and_pushes_the_holds() {
        use nos_proto::{Event, Request, WatchdogEvent, WatchdogRequest};
        let dir = tempfile::tempdir().unwrap();
        let (cfg_sock, wd_sock, if_sock) = (
            dir.path().join("config.sock"),
            dir.path().join("wd.sock"),
            dir.path().join("if.sock"),
        );
        let cfg = Arc::new(std::sync::Mutex::new(Config::default()));
        let served = cfg.clone();
        serve_fake(&cfg_sock, "configd", move |r: Request| {
            matches!(r, Request::Get).then(|| Event::Config((*served.lock().unwrap()).clone()))
        });
        let interfaced = if_sock.clone();
        serve_fake(&wd_sock, "watchdog", move |r: WatchdogRequest| match r {
            WatchdogRequest::ResolveEndpoint { .. } => {
                Some(WatchdogEvent::Endpoint(interfaced.clone()))
            }
            _ => None,
        });
        let (pushes_tx, mut pushes) = mpsc::unbounded_channel();
        serve_fake(&if_sock, "interfaced", move |r: InterfaceRequest| {
            if let InterfaceRequest::SetErrDisabled {
                port,
                disabled,
                source,
            } = r
            {
                assert_eq!(source, ErrDisableSource::Udld);
                let _ = pushes_tx.send((port, disabled));
            }
            None::<nos_proto::InterfaceEvent>
        });

        let (mut a, _rx) = actor();
        a.config_socket = cfg_sock;
        a.watchdog_socket = wd_sock;
        cfg.lock().unwrap().interfaces = vec![
            nos_proto::Interface {
                name: "eth1".into(),
                udld: UdldMode::Shutdown,
                ..Default::default()
            },
            nos_proto::Interface {
                name: "eth2".into(),
                udld: UdldMode::Log,
                udld_recovery: Some(45),
                ..Default::default()
            },
        ];
        a.resync().await;
        assert_eq!(a.ports.len(), 2);
        assert_eq!(a.ports["eth2"].recovery, Some(45));
        // eth1 is held: the push sends the hold, and only the hold.
        a.ports.get_mut("eth1").unwrap().held_since = Some(5);
        a.push_all().await;
        assert_eq!(pushes.recv().await.unwrap(), ("eth1".to_string(), true));
        assert!(!a.push_due && a.pushed.contains("eth1"));
        // eth1 leaves the config while held: it is flushed, forgotten and released.
        cfg.lock().unwrap().interfaces.remove(0);
        a.resync().await;
        assert_eq!(a.ports.keys().collect::<Vec<_>>(), ["eth2"]);
        assert!(a.push_due);
        a.push_all().await;
        assert_eq!(pushes.recv().await.unwrap(), ("eth1".to_string(), false));
        assert!(a.pushed.is_empty());
        // The recovery timer releases a hold once it has run for `recovery` seconds.
        let p = a.ports.get_mut("eth2").unwrap();
        p.mode = UdldMode::Shutdown;
        p.held_since = Some(0);
        a.start -= Duration::from_secs(50);
        a.on_tick().await;
        assert_eq!(a.ports["eth2"].held_since, None);
    }

    #[tokio::test]
    async fn run_stops_on_shutdown_and_flushes() {
        let (cmd_tx, cmd_rx) = mpsc::channel(1);
        let (sd_tx, sd_rx) = watch::channel(false);
        let dir = std::path::PathBuf::from("/nonexistent/nos-udld-test");
        let task = tokio::spawn(run(
            dir.join("config.sock"),
            dir.join("watchdog.sock"),
            cmd_rx,
            sd_rx,
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (tx, rx) = oneshot::channel();
        cmd_tx.send(Cmd::Get(tx)).await.unwrap();
        assert!(matches!(rx.await.unwrap(), Answer::Ports(p) if p.is_empty()));
        sd_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn only_non_off_interfaces_run_udld() {
        let mut cfg = Config::default();
        let mut i = nos_proto::Interface {
            name: "eth1".into(),
            ..Default::default()
        };
        cfg.interfaces.push(i.clone());
        assert!(desired_ports(&cfg).is_empty());
        i.udld = UdldMode::Shutdown;
        i.udld_recovery = Some(60);
        i.name = "eth2".into();
        cfg.interfaces.push(i);
        let want = desired_ports(&cfg);
        assert_eq!(want.len(), 1);
        assert_eq!(want["eth2"], (UdldMode::Shutdown, Some(60)));
    }

    #[test]
    fn identity_is_stable_printable_and_distinct() {
        let a = device_id("router-a", "m1");
        assert_eq!(a, device_id("router-a", "m1"));
        assert_ne!(a, device_id("router-b", "m1"));
        assert_eq!(a.len(), 12);
        assert!(a.starts_with("02") && a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(device_name("r\u{1}\u{e9}ou-a"), "rou-a");
        assert_eq!(device_name(""), "nos");
    }
}
