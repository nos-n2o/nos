//! One virtual router's task over its `AF_PACKET` socket (the parent device,
//! the family's VRRP group). The socket is behind `Port`, so the loop runs
//! in unit tests over a channel; `nos-e2e vrrp` is the real-socket test.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_l2_socket::L2Socket;
use nos_proto::schema::vrrp::{macvlan_name, ACCEPT_PRIO_V4_DROP, ACCEPT_PRIO_V6_DROP};
use tokio::sync::watch;
use tokio::time::{sleep, sleep_until};
use tracing::{debug, info, warn};

use crate::active::Pusher;
use crate::link_client::{gate, Gate, LinkTable};
use crate::packet::{self, MAC_V4, MAC_V6};
use crate::router::{Status, VrCfg};
use crate::state::{Action, Machine};

const RETRY: Duration = Duration::from_secs(1);
const COUNTERS: Duration = Duration::from_secs(5);
const RECV_BUF: usize = 1600;

pub struct Inputs {
    pub cfg: watch::Receiver<VrCfg>,
    pub links: watch::Receiver<LinkTable>,
    pub bfd_up: watch::Receiver<BTreeSet<IpAddr>>,
    pub stop: watch::Receiver<bool>,
    pub pusher: Arc<Pusher>,
    pub status: Status,
}

/// What the loop needs of a socket.
pub trait Port: Send + Sync {
    fn send_frame(&self, frame: &[u8]) -> std::io::Result<()>;
    fn recv(&self) -> impl std::future::Future<Output = std::io::Result<Vec<u8>>> + Send;
}

impl Port for L2Socket {
    fn send_frame(&self, frame: &[u8]) -> std::io::Result<()> {
        L2Socket::send_frame(self, frame)
    }
    fn recv(&self) -> impl std::future::Future<Output = std::io::Result<Vec<u8>>> + Send {
        L2Socket::recv(self)
    }
}

/// The real socket of `cfg`.
pub fn open(cfg: &VrCfg) -> std::io::Result<L2Socket> {
    let (ethertype, group) = if cfg.vr.v6 {
        (packet::ETH_IPV6, MAC_V6)
    } else {
        (packet::ETH_IPV4, MAC_V4)
    };
    L2Socket::open(&cfg.device, ethertype, group, RECV_BUF)
}

/// Runs the virtual router until `stop`; a stopping Active router sends its
/// priority-0 advertisement and gives the addresses back first.
pub async fn run(inp: Inputs) {
    run_with(inp, open).await;
}

/// `run` with the socket opener given (tests pass a channel-backed one).
pub async fn run_with<P: Port>(mut inp: Inputs, open: impl Fn(&VrCfg) -> std::io::Result<P>) {
    let id = inp.cfg.borrow().id();
    loop {
        if *inp.stop.borrow() {
            break;
        }
        let cfg = inp.cfg.borrow().clone();
        let up = !matches!(gate(&inp.links.borrow(), &cfg.device), Gate::Down(_));
        let sock = if up { open(&cfg).ok() } else { None };
        let Some(sock) = sock else {
            debug!(device = %cfg.device, vrid = cfg.vr.group.vrid, "vrrp device not usable yet");
            tokio::select! {
                () = sleep(RETRY) => {}
                _ = inp.stop.changed() => {}
                _ = inp.links.changed() => {}
            }
            continue;
        };
        session(&mut inp, &sock).await;
    }
    inp.status.remove(&id);
    let _ = inp.pusher.set(&id, false).await;
}

/// The typed twin of the `vrrp state changed` line (#2035).
fn emit_state(cfg: &VrCfg, state: &str) {
    nos_daemon::emit(nos_proto::EventKind::VrrpStateChanged {
        interface: cfg.vr.attach.to_string(),
        vrid: cfg.vr.group.vrid,
        family: cfg.family().to_string(),
        state: state.to_string(),
    });
}

async fn act<P: Port>(inp: &Inputs, m: &Machine, cfg: &VrCfg, sock: &P, actions: Vec<Action>) {
    for a in actions {
        match a {
            Action::BecomeActive => {
                info!(interface = %cfg.vr.attach, vrid = cfg.vr.group.vrid, family = %cfg.family(), state = %nos_proto::VrrpState::Active, "vrrp state changed");
                emit_state(cfg, &nos_proto::VrrpState::Active.to_string());
                if !inp.pusher.set(&cfg.id(), true).await {
                    warn!(
                        vrid = cfg.vr.group.vrid,
                        "virtual addresses not applied yet"
                    );
                }
            }
            Action::BecomeBackup => {
                if m.transitions > 0 {
                    info!(interface = %cfg.vr.attach, vrid = cfg.vr.group.vrid, family = %cfg.family(), state = %m.state, "vrrp state changed");
                    emit_state(cfg, &m.state.to_string());
                }
                let _ = inp.pusher.set(&cfg.id(), false).await;
            }
            Action::Advertise(p) => match sock.send_frame(&cfg.advert_frame(p)) {
                Ok(()) => inp.status.update(cfg, |r| r.adverts_sent += 1),
                Err(e) => debug!(device = %cfg.device, error = %e, "vrrp advertisement not sent"),
            },
            Action::Announce => {
                for f in cfg.announce_frames() {
                    if let Err(e) = sock.send_frame(&f) {
                        debug!(device = %cfg.device, error = %e, "vrrp announcement not sent");
                    }
                }
            }
        }
    }
    inp.status.update(cfg, |r| {
        r.state = m.state;
        r.effective_priority = m.params.priority;
        r.active_address = m.active_address;
        r.advertisement_interval = m.active_interval;
        r.transitions = m.transitions;
    });
}

/// The accept-mode drop counters of the macvlan, if it exists.
async fn accept_drops(links: &LinkTable, cfg: &VrCfg) -> Option<u64> {
    let parent = links.links.get(&cfg.device)?.ifindex;
    let mv = links
        .links
        .get(&macvlan_name(parent, cfg.vr.group.vrid, cfg.vr.v6))?
        .ifindex;
    let rows = tokio::task::spawn_blocking(move || nos_tc::dump(mv, nos_tc::Hook::Ingress, 0))
        .await
        .ok()?
        .ok()?;
    Some(
        rows.iter()
            .filter(|r| r.prio == ACCEPT_PRIO_V4_DROP || r.prio == ACCEPT_PRIO_V6_DROP)
            .map(|r| r.packets)
            .sum(),
    )
}

/// One socket's lifetime: ends on stop (after the leaving actions), on a
/// device change or loss, or a socket error.
async fn session<P: Port>(inp: &mut Inputs, sock: &P) {
    let mut cfg = inp.cfg.borrow().clone();
    let start = Instant::now();
    let params = |cfg: &VrCfg, inp: &Inputs| {
        cfg.params(
            &inp.links.borrow(),
            &inp.bfd_up.borrow(),
            cfg.preempt_after(start),
        )
    };
    let mut m = Machine::new(params(&cfg, inp));
    let actions = m.start(start);
    act(inp, &m, &cfg, sock, actions).await;
    let mut counters = tokio::time::interval(COUNTERS);
    loop {
        let deadline = m.deadline.map(tokio::time::Instant::from_std);
        tokio::select! {
            frame = sock.recv() => match frame {
                Ok(ip) => match packet::decode(&ip, cfg.vr.v6) {
                    Ok(r) if r.advert.vrid == cfg.vr.group.vrid && r.source != cfg.primary => {
                        inp.status.update(&cfg, |s| s.adverts_received += 1);
                        let a = m.on_advert(Instant::now(), r.source, r.advert.priority, r.advert.interval);
                        act(inp, &m, &cfg, sock, a).await;
                    }
                    Ok(_) => {}
                    Err(why) => {
                        debug!(device = %cfg.device, ?why, "vrrp packet discarded");
                        inp.status.update(&cfg, |s| s.adverts_invalid += 1);
                    }
                },
                Err(e) => {
                    warn!(device = %cfg.device, error = %e, "vrrp socket failed, reopening");
                    let a = m.stop();
                    act(inp, &m, &cfg, sock, a).await;
                    return;
                }
            },
            () = async { match deadline { Some(d) => sleep_until(d).await, None => std::future::pending().await } } => {
                let a = m.on_timer(Instant::now());
                act(inp, &m, &cfg, sock, a).await;
            }
            _ = counters.tick() => {
                let links = inp.links.borrow().clone();
                if let Some(n) = accept_drops(&links, &cfg).await {
                    inp.status.update(&cfg, |s| s.accept_drops = n);
                }
            }
            r = inp.cfg.changed() => {
                let new = inp.cfg.borrow().clone();
                if r.is_err() || new.device != cfg.device || new.primary != cfg.primary {
                    let a = m.stop();
                    act(inp, &m, &cfg, sock, a).await;
                    return;
                }
                cfg = new;
                inp.status.update(&cfg, |s| *s = cfg.status());
                let a = m.set_params(Instant::now(), params(&cfg, inp));
                act(inp, &m, &cfg, sock, a).await;
            }
            _ = inp.links.changed() => {
                if matches!(gate(&inp.links.borrow(), &cfg.device), Gate::Down(_)) {
                    info!(device = %cfg.device, vrid = cfg.vr.group.vrid, "vrrp device down");
                    let a = m.stop();
                    act(inp, &m, &cfg, sock, a).await;
                    return;
                }
                let a = m.set_params(Instant::now(), params(&cfg, inp));
                act(inp, &m, &cfg, sock, a).await;
            }
            _ = inp.bfd_up.changed() => {
                let a = m.set_params(Instant::now(), params(&cfg, inp));
                act(inp, &m, &cfg, sock, a).await;
            }
            _ = inp.stop.changed() => {
                let a = m.stop();
                act(inp, &m, &cfg, sock, a).await;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::tests::cfg;
    use nos_proto::{ServiceRef, VrrpState};
    use nos_test_support::{FakeInterfaced, FakeWatchdog};
    use std::sync::Mutex;
    use tokio::sync::mpsc;

    /// A socket made of a channel in and a list out.
    struct Fake {
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Port for Fake {
        fn send_frame(&self, frame: &[u8]) -> std::io::Result<()> {
            self.sent.lock().unwrap().push(frame.to_vec());
            Ok(())
        }
        async fn recv(&self) -> std::io::Result<Vec<u8>> {
            match self.rx.lock().await.recv().await {
                Some(f) => Ok(f),
                None => Err(std::io::Error::other("closed")),
            }
        }
    }

    async fn until(f: impl Fn() -> bool) {
        for _ in 0..300 {
            if f() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached");
    }

    #[tokio::test]
    async fn takes_over_yields_and_leaves() {
        let tmp = tempfile::tempdir().unwrap();
        let wd = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let ifd = FakeInterfaced::new(&tmp.path().join("if.sock"));
        wd.set(ServiceRef::Interfaces, ifd.path().to_path_buf());
        let mut c = cfg(&["10.0.0.1"]).remove(0);
        c.vr.group.advertisement_interval = 2;
        c.vr.group.preempt_delay = 0;
        let (cfg_tx, cfg_rx) = watch::channel(c.clone());
        let (_l, links) = watch::channel(LinkTable::default());
        let (bfd_tx, bfd_up) = watch::channel(BTreeSet::new());
        let (stop_tx, stop) = watch::channel(false);
        let status = Status::default();
        let pusher = Arc::new(Pusher::new(wd.path().to_path_buf()));
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let fake = Mutex::new(Some(Fake {
            rx: tokio::sync::Mutex::new(in_rx),
            sent: sent.clone(),
        }));
        let inp = Inputs {
            cfg: cfg_rx,
            links,
            bfd_up,
            stop,
            pusher: pusher.clone(),
            status: status.clone(),
        };
        let task = tokio::spawn(run_with(inp, move |_: &VrCfg| {
            fake.lock()
                .unwrap()
                .take()
                .ok_or_else(|| std::io::Error::other("once"))
        }));
        let state = |s: &Status| s.rows().first().map(|r| r.state);
        until(|| state(&status) == Some(VrrpState::Active)).await;
        assert_eq!(pusher.active().await.len(), 1);
        until(|| sent.lock().unwrap().len() >= 2).await;
        // Advertisement then gratuitous ARP.
        assert_eq!(sent.lock().unwrap()[0][..6], packet::MAC_V4);
        assert_eq!(sent.lock().unwrap()[1][..6], [0xff; 6]);

        // Garbage is counted, our own vrid from a higher router wins.
        in_tx.send(vec![0x45; 10]).unwrap();
        until(|| status.rows()[0].adverts_invalid == 1).await;
        let higher = packet::Advert {
            vrid: 9,
            priority: 250,
            interval: 100,
            addresses: vec!["10.0.0.1".parse().unwrap()],
        };
        let peer: IpAddr = "10.0.0.3".parse().unwrap();
        let f = packet::advert_frame(&higher, [0; 6], peer);
        in_tx.send(f[14..].to_vec()).unwrap();
        until(|| state(&status) == Some(VrrpState::Backup)).await;
        assert_eq!(status.rows()[0].active_address, Some(peer));
        assert!(pusher.active().await.is_empty());

        // Tracking and config edits reach the machine.
        bfd_tx
            .send(BTreeSet::from(["10.0.0.9".parse().unwrap()]))
            .unwrap();
        let mut edited = c.clone();
        edited.vr.group.priority = 100;
        cfg_tx.send(edited).unwrap();
        until(|| status.rows().first().is_some_and(|r| r.priority == 100)).await;

        stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.rows().len(), 0);
    }
}
