//! One MACsec link's task: the EAPOL socket of its parent, the `Kay`, and the
//! two outputs, MKPDUs on the wire and the association set pushed to
//! `nos-interfaced`. It ends (and the daemon restarts it) when the parent
//! device is recreated.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_l2_socket::L2Socket;
use nos_proto::schema::MacsecCipher;
use nos_proto::{EventKind, MacsecLinkStatus, MacsecState};
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::interface_client;
use crate::kay::{hex, Event, Kay, Params, HELLO, LIFE};
use crate::link_client::LinkTable;
use crate::mkpdu::{ETH_P_EAPOL, PAE_GROUP};

/// A link as the config describes it; a change restarts the task.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkSpec {
    /// The macsec interface.
    pub interface: String,
    /// The physical parent.
    pub parent: String,
    /// The profile name.
    pub profile: String,
    /// The CAK.
    pub cak: Vec<u8>,
    /// The CKN.
    pub ckn: Vec<u8>,
    /// The cipher suite.
    pub cipher: MacsecCipher,
    /// Key server priority.
    pub priority: u8,
    /// May be the key server.
    pub key_server: bool,
}

/// The status of every link, for `show macsec`.
#[derive(Clone, Default)]
pub struct Shared(Arc<Mutex<BTreeMap<String, MacsecLinkStatus>>>);

impl Shared {
    /// A copy.
    #[must_use]
    pub fn get(&self) -> Vec<MacsecLinkStatus> {
        self.lock().values().cloned().collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, MacsecLinkStatus>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn put(&self, s: MacsecLinkStatus) {
        self.lock().insert(s.interface.clone(), s);
    }

    pub(crate) fn remove(&self, interface: &str) {
        self.lock().remove(interface);
    }
}

/// What the task needs besides the spec.
#[derive(Clone)]
pub struct Env {
    /// The watchdog broker.
    pub watchdog: PathBuf,
    /// Status for `show macsec`.
    pub shared: Shared,
    /// The kernel link table.
    pub links: watch::Receiver<LinkTable>,
    /// Test-only (`dev-args`): a file whose content changing makes the key
    /// server issue a new SAK (e2e: an on-demand rekey, never a timer).
    pub rekey_file: Option<PathBuf>,
}

fn rng(b: &mut [u8]) {
    getrandom::fill(b).expect("the system has a random source");
}

/// Packet number past which a non-XPN key must be replaced (3/4 of 2^32).
const PN_LIMIT: u64 = 0xC000_0000;
/// Minimum spacing of two immediate (change-triggered) MKPDUs.
const MIN_GAP: Duration = Duration::from_millis(100);
/// How often the pushed state is repeated (an `nos-interfaced` restart loses it).
const REFRESH: Duration = Duration::from_secs(10);

fn milestone(interface: &str, e: &Event) {
    let (name, extra): (&str, Vec<(String, String)>) = match e {
        Event::PeerLive(mi) => ("macsec-peer-live", vec![("peer".into(), hex(mi))]),
        Event::PeerLost(mi) => ("macsec-peer-lost", vec![("peer".into(), hex(mi))]),
        Event::KeyServer(mi, me) => (
            "macsec-key-server",
            vec![
                ("key_server".into(), hex(mi)),
                ("self".into(), me.to_string()),
            ],
        ),
        Event::SakInstalled(ki) => (
            "macsec-sak-installed",
            vec![("sak_id".into(), hex(&ki.bytes()))],
        ),
        Event::TxEnabled(ki) => (
            "macsec-tx-enabled",
            vec![("sak_id".into(), hex(&ki.bytes()))],
        ),
        Event::SakRetired => ("macsec-sak-retired", vec![]),
    };
    info!(interface, event = name, "macsec event");
    let mut fields = vec![("interface".to_string(), interface.to_string())];
    fields.extend(extra);
    nos_daemon::emit(EventKind::Milestone {
        name: name.into(),
        fields,
    });
}

/// Runs until `shutdown` or until the parent is recreated.
pub async fn run(spec: LinkSpec, env: Env, mut shutdown: watch::Receiver<bool>) {
    loop {
        let socket = match L2Socket::open(&spec.parent, ETH_P_EAPOL, PAE_GROUP, 1536) {
            Ok(s) => s,
            Err(e) => {
                debug!(parent = %spec.parent, error = %e, "macsec: the parent is not ready");
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(2)) => continue,
                    _ = shutdown.changed() => return,
                }
            }
        };
        let mac = socket.own_hw_addr();
        let mut sci = [0u8; 8];
        sci[..6].copy_from_slice(&mac);
        sci[7] = 1;
        let Ok(mut kay) = Kay::new(
            Params {
                cak: spec.cak.clone(),
                ckn: spec.ckn.clone(),
                cipher: spec.cipher,
                priority: spec.priority,
                can_be_key_server: spec.key_server,
                sci,
                life: LIFE,
            },
            &mut rng,
        ) else {
            warn!(interface = %spec.interface, "macsec: the CAK length does not fit the cipher");
            return;
        };
        info!(interface = %spec.interface, parent = %spec.parent, mi = %hex(&kay.mi()), "macsec link started");
        if session(&spec, &env, &socket, &mut kay, &mut shutdown).await {
            env.shared.remove(&spec.interface);
            return;
        }
        env.shared.remove(&spec.interface);
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = shutdown.changed() => return,
        }
    }
}

fn status(spec: &LinkSpec, kay: &Kay, sci: [u8; 8], now: Instant) -> MacsecLinkStatus {
    MacsecLinkStatus {
        interface: spec.interface.clone(),
        parent: spec.parent.clone(),
        profile: spec.profile.clone(),
        sci: hex(&sci),
        mi: hex(&kay.mi()),
        key_server: kay.key_server().map_or_default(|m| hex(&m)),
        is_key_server: kay.key_server() == Some(kay.mi()),
        sak_id: kay.latest().map_or_default(|k| hex(&k.bytes())),
        sak_age: kay.sak_age(now.into_std()),
        rekeys: kay.rekeys,
        rx_mkpdu: kay.rx_ok,
        rx_dropped: kay.rx_dropped,
        peers: kay.peer_status(),
        sas: Vec::new(),
    }
}

/// One socket's life; true when `shutdown` fired.
async fn session(
    spec: &LinkSpec,
    env: &Env,
    socket: &L2Socket,
    kay: &mut Kay,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let ifindex = socket.ifindex();
    let mut sci = [0u8; 8];
    sci[..6].copy_from_slice(&socket.own_hw_addr());
    sci[7] = 1;
    let mut links = env.links.clone();
    let mut hello = tokio::time::interval(HELLO);
    hello.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_pushed: Option<MacsecState> = None;
    let mut last_push_at = Instant::now();
    let mut last_send = Instant::now() - MIN_GAP;
    let mut rekey_seen = env
        .rekey_file
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok());
    let mut last_pn_check = Instant::now();
    let mut links_rx = env.links.clone();
    let mut pending: Vec<Event> = Vec::new();
    loop {
        let mut send = false;
        tokio::select! {
            _ = shutdown.changed() => return true,
            r = socket.recv_frame() => match r {
                Ok(f) => { let _ = kay.on_frame(Instant::now().into_std(), &f); }
                Err(e) => { warn!(interface = %spec.interface, error = %e, "macsec: the EAPOL socket failed"); return false; }
            },
            _ = hello.tick() => send = true,
            Ok(()) = links.changed() => {
                let t = links_rx.borrow_and_update().clone();
                if t.known && t.links.get(&spec.parent).is_some_and(|l| i32::try_from(l.ifindex) != Ok(ifindex)) {
                    info!(interface = %spec.interface, "macsec: the parent was recreated");
                    return false;
                }
            }
        }
        let now = Instant::now();
        if let Some(p) = &env.rekey_file {
            let now_content = std::fs::read_to_string(p).ok();
            if now_content != rekey_seen {
                rekey_seen = now_content;
                kay.request_rekey();
            }
        }
        if !spec.cipher.xpn() && now.duration_since(last_pn_check) >= Duration::from_secs(5) {
            last_pn_check = now;
            let k = interface_client::kernel(&env.watchdog, &spec.interface).await;
            if k.sas
                .iter()
                .any(|s| s.direction == "tx" && s.next_pn >= PN_LIMIT)
            {
                kay.request_rekey();
            }
        }
        kay.poll(now.into_std(), &mut rng);
        pending.extend(kay.drain_events());
        let wanted = kay.wanted(&spec.interface);
        if last_pushed.as_ref() != Some(&wanted) || now.duration_since(last_push_at) >= REFRESH {
            if interface_client::push(&env.watchdog, wanted.clone()).await {
                last_pushed = Some(wanted);
                last_push_at = Instant::now();
            } else {
                debug!(interface = %spec.interface, "macsec: nos-interfaced did not take the associations, retrying");
            }
        }
        // An event is announced once the kernel holds what it says (the e2e reads the kernel after it).
        if last_pushed.as_ref() == Some(&kay.wanted(&spec.interface)) {
            for e in pending.drain(..) {
                milestone(&spec.interface, &e);
            }
        }
        // A change is answered at once, but never faster than `MIN_GAP`: the dirty
        // flag stays until the gap allows (the next frame or tick re-checks).
        let gap_ok = Instant::now().duration_since(last_send) >= MIN_GAP;
        if gap_ok && (send || kay.take_dirty()) {
            match kay.build().map(|f| socket.send_frame(&f)) {
                Ok(Ok(())) => last_send = Instant::now(),
                Ok(Err(e)) => {
                    debug!(interface = %spec.interface, error = %e, "macsec: MKPDU not sent");
                }
                Err(_) => {}
            }
        }
        env.shared.put(status(spec, kay, sci, Instant::now()));
    }
}
