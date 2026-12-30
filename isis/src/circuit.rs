//! One circuit task: owns the raw socket and the timers of one attach point,
//! feeds received hellos to [`Adjacencies`] and sends ours. LSPs and SNPs go
//! to the instance's `Engine` (flooding, #1966), which also hands back what
//! this circuit has to send.
//!
//! The task follows `nos-interfaced`'s link table (`link_client`): carrier or
//! admin loss flushes every adjacency and closes the socket, a returning link
//! reopens it. Never leave an elapsed deadline armed: the expiry branch is
//! disabled by its guard when no adjacency exists, and `expire` removes the
//! entry the deadline belonged to.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use nos_l2_socket::{L2Socket, ISIS_ALL_ISS, ISIS_ALL_L1, ISIS_ALL_L2};
use nos_proto::schema::{IsisNetworkType, IsisType};
use nos_proto::{IsisLevel, ServiceRef};
use tokio::sync::watch;
use tokio::time::sleep_until;
use tracing::{debug, info, warn};

use crate::adjacency::{p2p_hello_level, Adjacencies, CircuitConfig, Event, Outcome, BFD_DOWN};
use crate::auth::{KeySet, LogLimit};
use crate::engine::CircuitView;
use crate::instance::EngineHandle;
use crate::interface_client::{get_attach_info, AttachInfo};
use crate::link_client::{gate, Gate, LinkTable};
use crate::packet::{self, Pdu, SystemId};
use crate::restart::Own;
use nos_proto::schema::BfdProfile;

/// Retry delay of a socket that could not be opened.
const OPEN_RETRY: Duration = Duration::from_secs(1);
/// How often the addresses and MTU are re-read from `nos-interfaced`.
const INFO_REFRESH: Duration = Duration::from_secs(5);
/// How often the engine is asked for PDUs to send (retransmissions, PSNP delay).
const TX_POLL: Duration = Duration::from_millis(250);

/// Everything that makes a circuit what it is; a change restarts the task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitSpec {
    /// The attach point's display name, `<interface>` or `<interface>.<tag>`.
    pub name: String,
    /// The kernel device.
    pub device: String,
    /// The parent interface (the `nos-interfaced` key).
    pub interface: String,
    /// The subinterface tag (0 for the untagged link).
    pub tag: u16,
    /// Broadcast or point-to-point.
    pub network: IsisNetworkType,
    /// The levels this circuit runs (profile and instance intersected).
    pub circuit_type: IsisType,
    /// Our system ID.
    pub system_id: SystemId,
    /// Our area addresses.
    pub areas: Vec<Vec<u8>>,
    /// Our dynamic hostname.
    pub hostname: Option<String>,
    /// Hello interval per level, seconds.
    pub hello_interval: [u16; 2],
    /// Hello multiplier.
    pub hello_multiplier: u8,
    /// DIS priority per level.
    pub priority: [u8; 2],
    /// Metric per level.
    pub metric: [u32; 2],
    /// Passive: no hellos either way.
    pub passive: bool,
    /// Pad hellos to the MTU.
    pub padding: bool,
    /// The hello keys (`hello-authentication`, RFC 5304/5310 link level).
    pub hello_auth: Option<KeySet>,
    /// RFC 5120: the circuit is in MT 2 (instance `multi-topology-ipv6` and
    /// the profile's switch both on).
    pub mt_ipv6: bool,
}

/// Counters of one circuit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Hellos sent.
    pub hellos_sent: u64,
    /// Hellos padded to the MTU.
    pub padded_hellos: u64,
    /// Hellos dropped because they exceeded the MTU.
    pub oversize_dropped: u64,
    /// Hellos received and discarded (see `adjacency::Reject`).
    pub hellos_rejected: u64,
    /// Frames that were not a decodable IS-IS PDU.
    pub decode_errors: u64,
    /// LSPs and SNPs handed to the engine.
    pub lsdb_pdus: u64,
    /// Hellos dropped by authentication.
    pub auth_failures: u64,
}

/// One circuit as the IPC server sees it.
#[derive(Debug)]
pub struct CircuitShared {
    /// The configuration the task runs.
    pub spec: CircuitSpec,
    /// The adjacency tables; `None` until the socket first opened (the SNPA
    /// is not known before).
    pub adj: Option<Adjacencies>,
    /// Counters.
    pub stats: Stats,
    /// The link is up and the socket open.
    pub up: bool,
    /// The kernel interface index (0 until the socket first opened).
    pub ifindex: u32,
    /// The interface MTU.
    pub mtu: u32,
    /// The connected prefixes this attach point advertises.
    pub prefixes: Vec<IpNet>,
}

/// The circuits of this instance, by name.
pub type Shared = Arc<Mutex<BTreeMap<String, CircuitShared>>>;

fn level_index(level: IsisLevel) -> usize {
    match level {
        IsisLevel::L1 => 0,
        IsisLevel::L2 => 1,
    }
}

fn dst_for(level: IsisLevel) -> [u8; 6] {
    match level {
        IsisLevel::L1 => ISIS_ALL_L1,
        IsisLevel::L2 => ISIS_ALL_L2,
    }
}

/// The `bfd-profile` of each circuit that has one, by circuit name; set by
/// the resync, read by the circuit tasks and the BFD client (never part of
/// [`CircuitSpec`], so adding BFD does not restart a circuit: RFC 6213
/// section 4).
pub type BfdWants = Arc<Mutex<std::collections::HashMap<String, BfdProfile>>>;

pub(crate) fn log_events(name: &str, events: &[Event]) {
    for e in events {
        match e {
            Event::Up {
                level, system_id, ..
            } => {
                info!(interface = %name, level = %level, neighbor = %system_id, "isis adjacency up");
                nos_daemon::emit(nos_proto::EventKind::IsisAdjacencyUp {
                    interface: name.to_string(),
                    neighbor: system_id.to_string(),
                });
            }
            Event::Down {
                level,
                system_id,
                reason,
            } if *reason == BFD_DOWN => {
                info!(interface = %name, level = %level, neighbor = %system_id, evt = "isis-adjacency-down-by-bfd", "isis adjacency down: bfd session down");
            }
            Event::Down {
                level,
                system_id,
                reason,
            } => {
                info!(interface = %name, level = %level, neighbor = %system_id, reason, evt = "isis-adjacency-down", "isis adjacency down");
            }
            Event::Restart {
                level,
                system_id,
                remaining,
                planned,
                first: true,
            } => {
                info!(interface = %name, level = %level, neighbor = %system_id, remaining, planned, evt = "isis-gr-helping-neighbor", "isis graceful restart: helping neighbor");
            }
            Event::Restart { .. } => {}
            Event::BfdWait { level, system_id } => {
                info!(interface = %name, level = %level, neighbor = %system_id, evt = "isis-adjacency-waiting-for-bfd", "isis adjacency waiting for bfd");
            }
            Event::NoCommonTopology { system_id } => {
                warn!(interface = %name, neighbor = %system_id, "isis mt: no common topology");
            }
            Event::Dis { level, dis } => {
                let dis = dis.map_or_else(String::new, |d| d.to_string());
                info!(interface = %name, level = %level, dis = %dis, "isis dis elected");
            }
        }
    }
}

/// Wiring of one running task.
struct Task {
    spec: CircuitSpec,
    shared: Shared,
    watchdog_socket: PathBuf,
    engine: Arc<EngineHandle>,
    socket: Option<(L2Socket, u32)>,
    mtu: u32,
    next_hello: [Instant; 2],
    next_info: Instant,
    open_after: Instant,
    generation: u64,
    auth_log: LogLimit,
    bfd: BfdWants,
    /// RFC 8706: what our hellos announce (cached from the engine).
    gr_own: Own,
    /// RFC 8706: an RA acknowledged our restart on this circuit (RR stops).
    ra_seen: bool,
    /// RFC 8706 T1: the RR resend interval.
    t1: Duration,
}

impl Task {
    fn with_adj<R>(&self, f: impl FnOnce(&mut CircuitShared) -> R) -> Option<R> {
        self.shared.lock().unwrap().get_mut(&self.spec.name).map(f)
    }

    fn levels(&self) -> Vec<IsisLevel> {
        let mut v = Vec::new();
        if self.spec.circuit_type.has_l1() {
            v.push(IsisLevel::L1);
        }
        if self.spec.circuit_type.has_l2() {
            v.push(IsisLevel::L2);
        }
        v
    }

    /// Opens the socket if it is closed and the link allows it.
    fn ensure_open(&mut self, table: &LinkTable) {
        if self.spec.passive {
            // No socket, no hellos: the attach point (a loopback has no link
            // state at all) only advertises its prefixes.
            // ponytail: a passive attach point whose link is down still advertises.
            self.with_adj(|c| c.up = true);
            return;
        }
        let want = match gate(table, &self.spec.device) {
            Gate::Down(reason) => {
                if self.socket.take().is_some() {
                    info!(interface = %self.spec.name, reason, "isis circuit link down");
                }
                let events = self
                    .with_adj(|c| {
                        c.up = false;
                        c.adj.as_mut().map(|a| a.flush("link down"))
                    })
                    .flatten()
                    .unwrap_or_default();
                log_events(&self.spec.name, &events);
                return;
            }
            Gate::Up(ifindex) => Some(ifindex),
            Gate::Ungated => None,
        };

        let stale = match (&self.socket, want) {
            (Some((_, open)), Some(i)) => *open != i,
            _ => false,
        };
        if stale {
            self.socket = None;
        }
        if self.socket.is_some() || Instant::now() < self.open_after || self.spec.passive {
            return;
        }
        let groups: Vec<[u8; 6]> = match self.spec.network {
            IsisNetworkType::PointToPoint => vec![ISIS_ALL_ISS],
            IsisNetworkType::Broadcast => self.levels().into_iter().map(dst_for).collect(),
        };
        match L2Socket::open_isis(&self.spec.device, &groups) {
            Ok(s) => {
                let ifindex = u32::try_from(s.ifindex()).unwrap_or(0);
                info!(interface = %self.spec.name, device = %self.spec.device, ifindex, "isis socket open");
                self.install(&s, ifindex);
                self.socket = Some((s, ifindex));
                self.next_hello = [Instant::now(); 2];
                self.next_info = Instant::now();
            }
            Err(e) => {
                debug!(interface = %self.spec.name, error = %e, "isis socket not open yet");
                self.open_after = Instant::now() + OPEN_RETRY;
            }
        }
    }

    /// Follows the circuit's `bfd-profile` (RFC 6213: TLV 148 and the gate).
    fn sync_bfd(&self) {
        let on = self.bfd.lock().unwrap().contains_key(&self.spec.name);
        self.with_adj(|c| {
            if let Some(a) = c.adj.as_mut() {
                a.set_bfd(on);
            }
        });
    }

    /// Follows the engine's RFC 8706 state: RR until an RA came on this
    /// circuit, SA, or PR (a planned shutdown, announced at once).
    fn sync_restart(&mut self, now: Instant) {
        let (mut gr, t1) = {
            let e = self.engine.lock();
            (e.hello_gr(), e.restart_t1())
        };
        if gr.own == Own::Restarting && self.ra_seen {
            gr.own = Own::Normal;
        }
        if matches!(gr.own, Own::Planned(_)) && !matches!(self.gr_own, Own::Planned(_)) {
            self.next_hello = [now; 2];
        }
        self.gr_own = gr.own;
        self.t1 = t1;
        self.with_adj(|c| {
            if let Some(a) = c.adj.as_mut() {
                a.set_restart(gr);
            }
        });
    }

    /// The next hello after `every`: at most T1 while our RR is unanswered.
    fn pace(&self, now: Instant, every: Duration) -> Instant {
        if self.gr_own == Own::Restarting {
            now + every.min(self.t1)
        } else {
            now + every
        }
    }

    /// RFC 8706 parts of a hello's outcome: an RA naming us (T3, RR stops),
    /// a neighbor's RR or PR (our RA/PA at once; CSNPs and SRM for an RR).
    fn on_restart(&mut self, out: &Outcome, now: Instant) {
        if let Some(t) = out.ra
            && self.gr_own == Own::Restarting
            && !self.ra_seen
        {
            self.ra_seen = true;
            self.engine.lock().restart_on_ra(t, now);
            info!(interface = %self.spec.name, remaining = t, "isis graceful restart: acknowledged");
        }
        for e in &out.events {
            if let Event::Restart {
                level,
                planned,
                first,
                ..
            } = e
            {
                self.next_hello = [now; 2];
                if *first && !planned {
                    self.engine.lock().help_restart(&self.spec.name, *level);
                    self.engine.kick();
                }
            }
        }
    }

    /// Creates the adjacency tables once the SNPA is known.
    fn install(&self, s: &L2Socket, ifindex: u32) {
        let snpa = s.own_hw_addr();
        let spec = &self.spec;
        let cfg = CircuitConfig {
            network: spec.network,
            circuit_type: spec.circuit_type,
            system_id: spec.system_id,
            areas: spec.areas.clone(),
            hello_interval: spec.hello_interval,
            hello_multiplier: spec.hello_multiplier,
            priority: spec.priority,
            snpa,
            circuit_id: u8::try_from(ifindex % 255 + 1).unwrap_or(1),
            ext_circuit_id: ifindex,
            hostname: spec.hostname.clone(),
            mt_ipv6: spec.mt_ipv6,
        };
        self.with_adj(|c| {
            c.up = true;
            c.ifindex = ifindex;
            if c.adj.as_ref().is_none_or(|a| a.config().snpa != snpa) {
                c.adj = Some(Adjacencies::new(cfg));
            }
        });
    }

    async fn refresh_info(&mut self) {
        self.next_info = Instant::now() + INFO_REFRESH;
        let Some(sock) =
            nos_daemon::watchdog::resolve_once(&self.watchdog_socket, &ServiceRef::Interfaces)
                .await
        else {
            return;
        };
        let Some(info) = get_attach_info(&sock, &self.spec.interface, self.spec.tag).await else {
            return;
        };
        self.apply_info(info);
    }

    fn apply_info(&mut self, info: AttachInfo) {
        self.mtu = info.mtu;
        let prefixes = info.prefixes.clone();
        self.with_adj(|c| {
            c.mtu = info.mtu;
            c.prefixes = prefixes;
            if let Some(a) = c.adj.as_mut() {
                a.set_addresses(info.ipv4, info.ipv6_link_local);
                let v6 = info.prefixes.iter().filter_map(|p| match p {
                    IpNet::V6(n) => Some(n.addr()),
                    IpNet::V4(_) => None,
                });
                a.set_global_ipv6(v6.collect());
            }
        });
    }

    fn send_hello(&mut self, level: Option<IsisLevel>) {
        // A hello key without its secret: no hello at all (fails closed).
        if self
            .spec
            .hello_auth
            .as_ref()
            .and_then(KeySet::missing_key)
            .is_some()
        {
            return;
        }
        let Some((socket, _)) = &self.socket else {
            return;
        };
        let src = socket.own_hw_addr();
        let mtu = usize::try_from(self.mtu.max(576)).unwrap_or(1500);
        let pdus: Vec<(Vec<u8>, [u8; 6])> = {
            let guard = self.shared.lock().unwrap();
            let Some(adj) = guard.get(&self.spec.name).and_then(|c| c.adj.as_ref()) else {
                return;
            };
            let auth = self.spec.hello_auth.as_ref();
            let place = |tlvs: &mut Vec<packet::Tlv>| {
                if let Some(k) = auth {
                    k.add_placeholder(tlvs);
                }
            };
            match self.spec.network {
                IsisNetworkType::PointToPoint => adj
                    .build_p2p_iih()
                    .map(|mut i| {
                        place(&mut i.tlvs);
                        (i.encode(), ISIS_ALL_ISS)
                    })
                    .into_iter()
                    .collect(),
                IsisNetworkType::Broadcast => level
                    .and_then(|l| adj.build_lan_iih(l))
                    .map(|mut i| {
                        place(&mut i.tlvs);
                        (i.encode(), dst_for(i.level))
                    })
                    .into_iter()
                    .collect(),
            }
        };
        for (mut pdu, dst) in pdus {
            // PDU plus LLC must fit the MTU (ISO 10589 section 8.4.2.1).
            let target = mtu.saturating_sub(packet::LLC_LEN);
            let mut padded = false;
            if self.spec.padding && pdu.len() < target {
                packet::pad_iih(&mut pdu, target);
                padded = true;
            }
            if pdu.len() > target {
                warn!(interface = %self.spec.name, len = pdu.len(), mtu, "isis hello over the MTU dropped");
                self.with_adj(|c| c.stats.oversize_dropped += 1);
                continue;
            }
            // Signed after the padding (RFC 5304 section 2, RFC 5310 section 3.2).
            if let Some(k) = &self.spec.hello_auth {
                k.sign(&mut pdu);
            }
            let frame = packet::frame(dst, src, &pdu);
            match socket.send_frame(&frame) {
                Ok(()) => {
                    self.with_adj(|c| {
                        c.stats.hellos_sent += 1;
                        if padded {
                            c.stats.padded_hellos += 1;
                        }
                    });
                }
                Err(e) => debug!(interface = %self.spec.name, error = %e, "isis hello not sent"),
            }
        }
    }

    fn hello_due(&mut self, now: Instant) {
        match self.spec.network {
            IsisNetworkType::PointToPoint => {
                if now >= self.next_hello[0] {
                    self.send_hello(None);
                    let level = p2p_hello_level(self.spec.circuit_type);
                    let secs = u64::from(self.spec.hello_interval[level_index(level)]);
                    self.next_hello[0] = self.pace(now, Duration::from_secs(secs));
                }
            }
            IsisNetworkType::Broadcast => {
                for level in self.levels() {
                    let i = level_index(level);
                    if now >= self.next_hello[i] {
                        self.send_hello(Some(level));
                        let every = self
                            .with_adj(|c| c.adj.as_ref().map(|a| a.hello_interval(level)))
                            .flatten()
                            .unwrap_or(Duration::from_secs(u64::from(self.spec.hello_interval[i])));
                        self.next_hello[i] = self.pace(now, every);
                    }
                }
            }
        }
    }

    fn handle_frame(&mut self, frame: &[u8], now: Instant) {
        let Some((src, body)) = packet::unframe(frame) else {
            return;
        };
        let pdu = match packet::decode(body) {
            Ok(p) => p,
            Err(e) => {
                debug!(interface = %self.spec.name, error = %e, "isis pdu dropped");
                self.with_adj(|c| c.stats.decode_errors += 1);
                return;
            }
        };
        let name = self.spec.name.clone();
        let level = match &pdu {
            Pdu::IihLan(i) => Some(i.level.to_string()),
            Pdu::IihP2p(_) => Some("p2p".to_string()),
            _ => None,
        };
        if let (Some(level), Some(k)) = (level, &self.spec.hello_auth)
            && let Err(e) = k.verify(body)
        {
            self.with_adj(|c| c.stats.auth_failures += 1);
            if self.auth_log.allow(0, e, now) {
                warn!(pdu = "iih", level = %level, interface = %name, reason = %e, evt = "isis-authentication-failed", "isis authentication failed");
            }
            return;
        }
        let out: Option<Outcome> = self
            .with_adj(|c| {
                let adj = c.adj.as_mut()?;
                match &pdu {
                    Pdu::IihLan(i) => Some(adj.on_lan_iih(now, src, i)),
                    Pdu::IihP2p(i) => Some(adj.on_p2p_iih(now, src, i)),
                    _ => None,
                }
            })
            .flatten();
        if matches!(pdu, Pdu::Lsp(_) | Pdu::Csnp(_) | Pdu::Psnp(_)) {
            self.with_adj(|c| c.stats.lsdb_pdus += 1);
            self.engine.lock().on_pdu(&name, pdu, body, now);
            self.engine.kick();
            return;
        }
        let Some(out) = out else { return };
        if let Some(r) = out.rejected {
            debug!(interface = %name, reason = ?r, "isis hello discarded");
            self.with_adj(|c| c.stats.hellos_rejected += 1);
        }
        log_events(&name, &out.events);
        self.on_restart(&out, now);
        // An election can change the hello pace: send ours now when it did.
        if out.events.iter().any(|e| matches!(e, Event::Dis { .. })) {
            self.next_hello = [now; 2];
        }
    }

    /// Tells the engine what this circuit looks like now (adjacency `Up` per
    /// level, DIS role, MTU), so it floods over it and answers on it.
    fn publish_view(&self, now: Instant) {
        let view = self
            .with_adj(|c| {
                let adj = c.adj.as_ref()?;
                let mut up = [false; 2];
                for (level, n) in adj.neighbors() {
                    if n.state == nos_proto::IsisAdjState::Up {
                        up[level_index(level)] = true;
                    }
                }
                Some(CircuitView {
                    network: self.spec.network,
                    levels: [
                        self.spec.circuit_type.has_l1(),
                        self.spec.circuit_type.has_l2(),
                    ],
                    up,
                    is_dis: [adj.is_dis(IsisLevel::L1), adj.is_dis(IsisLevel::L2)],
                    source: crate::packet::LanId {
                        system_id: self.spec.system_id,
                        pseudonode: adj.config().circuit_id,
                    },
                    mtu: usize::try_from(self.mtu.max(576)).unwrap_or(1500),
                })
            })
            .flatten();
        if let Some(v) = view {
            self.engine.lock().update_circuit(&self.spec.name, &v, now);
        }
    }

    /// Sends what the engine has for this circuit.
    fn send_pending(&self, now: Instant) {
        let Some((socket, _)) = &self.socket else {
            return;
        };
        let txs = self.engine.lock().poll_tx(&self.spec.name, now);
        let src = socket.own_hw_addr();
        for tx in txs {
            let frame = packet::frame(tx.dst, src, &tx.pdu);
            if let Err(e) = socket.send_frame(&frame) {
                debug!(interface = %self.spec.name, error = %e, "isis pdu not sent");
            }
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.with_adj(|c| c.adj.as_ref().and_then(Adjacencies::next_deadline))
            .flatten()
    }

    fn expire(&mut self, now: Instant) {
        let events = self
            .with_adj(|c| c.adj.as_mut().map(|a| a.expire(now)))
            .flatten()
            .unwrap_or_default();
        log_events(&self.spec.name, &events);
    }

    /// The next moment this task has something to do besides receive.
    fn wake_at(&self) -> Instant {
        let mut at = self.next_info;
        if self.socket.is_some() {
            let mut hellos: Vec<Instant> = match self.spec.network {
                IsisNetworkType::PointToPoint => vec![self.next_hello[0]],
                IsisNetworkType::Broadcast => self
                    .levels()
                    .into_iter()
                    .map(|l| self.next_hello[level_index(l)])
                    .collect(),
            };
            hellos.push(at);
            at = hellos.into_iter().min().unwrap_or(at);
        } else if self.open_after > Instant::now() {
            at = at.min(self.open_after);
        }
        if let Some(d) = self.deadline() {
            at = at.min(d);
        }
        at
    }
}

/// Runs one circuit until `stop` fires.
pub async fn run(
    spec: CircuitSpec,
    shared: Shared,
    watchdog_socket: PathBuf,
    engine: Arc<EngineHandle>,
    mut stop: watch::Receiver<bool>,
    mut links: watch::Receiver<LinkTable>,
    bfd: BfdWants,
) {
    let name = spec.name.clone();
    shared.lock().unwrap().insert(
        name.clone(),
        CircuitShared {
            spec: spec.clone(),
            adj: None,
            stats: Stats::default(),
            up: false,
            ifindex: 0,
            mtu: 0,
            prefixes: Vec::new(),
        },
    );
    info!(interface = %name, device = %spec.device, network = spec.network.as_str(), "isis circuit started");
    if let Some(key_id) = spec.hello_auth.as_ref().and_then(KeySet::missing_key) {
        warn!(scope = "hello", interface = %name, key_id, "isis authentication key unavailable");
    }
    let now = Instant::now();
    let mut t = Task {
        spec,
        shared: shared.clone(),
        watchdog_socket,
        engine: engine.clone(),
        socket: None,
        mtu: 1500,
        next_hello: [now; 2],
        next_info: now,
        open_after: now,
        generation: 0,
        auth_log: LogLimit::default(),
        bfd,
        gr_own: Own::Normal,
        ra_seen: false,
        t1: Duration::from_secs(3),
    };
    let mut wake_rx = engine.subscribe();
    let mut poll = tokio::time::interval(TX_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let table = links.borrow().clone();
        if table.generation != t.generation {
            t.generation = table.generation;
            t.next_info = Instant::now();
        }
        t.ensure_open(&table);
        t.sync_bfd();
        t.sync_restart(Instant::now());
        let wake = t.wake_at();
        tokio::select! {
            _ = stop.changed() => break,
            Ok(()) = links.changed() => {
                links.borrow_and_update();
            }
            Ok(()) = wake_rx.changed() => {
                wake_rx.borrow_and_update();
                t.send_pending(Instant::now());
            }
            _ = poll.tick() => t.send_pending(Instant::now()),
            () = sleep_until(tokio::time::Instant::from_std(wake)) => {
                let now = Instant::now();
                t.expire(now);
                if now >= t.next_info {
                    t.refresh_info().await;
                }
                if t.socket.is_some() {
                    t.hello_due(now);
                }
            }
            frame = async {
                match &t.socket {
                    Some((s, _)) => s.recv_frame().await,
                    None => std::future::pending().await,
                }
            } => match frame {
                Ok(f) => {
                    t.handle_frame(&f, Instant::now());
                    t.send_pending(Instant::now());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotConnected => t.socket = None,
                Err(e) => {
                    warn!(interface = %name, error = %e, "isis receive failed");
                    t.socket = None;
                    t.open_after = Instant::now() + OPEN_RETRY;
                }
            },
        }
        t.publish_view(Instant::now());
    }
    engine.lock().remove_circuit(&name, Instant::now());
    let events = t
        .with_adj(|c| {
            c.up = false;
            c.adj.as_mut().map(|a| a.flush("shutdown"))
        })
        .flatten()
        .unwrap_or_default();
    log_events(&name, &events);
    info!(interface = %name, "isis circuit stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(network: IsisNetworkType) -> CircuitSpec {
        CircuitSpec {
            name: "eth1".into(),
            device: "eth1".into(),
            interface: "eth1".into(),
            tag: 0,
            network,
            circuit_type: IsisType::Level1And2,
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: None,
            hello_interval: [10, 10],
            hello_multiplier: 3,
            priority: [64, 64],
            metric: [10, 10],
            passive: false,
            padding: true,
            hello_auth: None,
            mt_ipv6: false,
        }
    }

    #[test]
    fn wake_is_the_earliest_of_hello_info_and_expiry() {
        let shared: Shared = Arc::default();
        let now = Instant::now();
        shared.lock().unwrap().insert(
            "eth1".into(),
            CircuitShared {
                spec: spec(IsisNetworkType::PointToPoint),
                adj: None,
                stats: Stats::default(),
                up: false,
                ifindex: 0,
                mtu: 0,
                prefixes: Vec::new(),
            },
        );
        let mut t = Task {
            spec: spec(IsisNetworkType::PointToPoint),
            shared,
            watchdog_socket: PathBuf::new(),
            engine: EngineHandle::new(crate::lsdb::Timers::default()),
            socket: None,
            mtu: 1500,
            next_hello: [now + Duration::from_secs(5); 2],
            next_info: now + Duration::from_secs(9),
            open_after: now + Duration::from_secs(30),
            generation: 0,
            auth_log: LogLimit::default(),
            bfd: BfdWants::default(),
            gr_own: Own::Normal,
            ra_seen: false,
            t1: Duration::from_secs(3),
        };
        // no socket: only the info refresh and the open retry count
        assert!(t.wake_at() <= now + Duration::from_secs(9));
        assert_eq!(t.levels(), vec![IsisLevel::L1, IsisLevel::L2]);
        t.spec.circuit_type = IsisType::Level2;
        assert_eq!(t.levels(), vec![IsisLevel::L2]);
    }

    #[test]
    fn destination_groups() {
        assert_eq!(dst_for(IsisLevel::L1), ISIS_ALL_L1);
        assert_eq!(dst_for(IsisLevel::L2), ISIS_ALL_L2);
        assert_eq!(level_index(IsisLevel::L2), 1);
    }

    fn lan_task(spec: CircuitSpec) -> Task {
        let cfg = CircuitConfig {
            network: spec.network,
            circuit_type: spec.circuit_type,
            system_id: spec.system_id,
            areas: spec.areas.clone(),
            hello_interval: spec.hello_interval,
            hello_multiplier: spec.hello_multiplier,
            priority: spec.priority,
            snpa: [2, 0, 0, 0, 0, 1],
            circuit_id: 1,
            ext_circuit_id: 7,
            hostname: None,
            mt_ipv6: false,
        };
        let shared: Shared = Arc::default();
        shared.lock().unwrap().insert(
            spec.name.clone(),
            CircuitShared {
                spec: spec.clone(),
                adj: Some(Adjacencies::new(cfg)),
                stats: Stats::default(),
                up: true,
                ifindex: 2,
                mtu: 1500,
                prefixes: Vec::new(),
            },
        );
        let now = Instant::now();
        Task {
            spec,
            shared,
            watchdog_socket: PathBuf::new(),
            engine: EngineHandle::new(crate::lsdb::Timers::default()),
            socket: None,
            mtu: 1500,
            next_hello: [now; 2],
            next_info: now + Duration::from_secs(60),
            open_after: now,
            generation: 0,
            auth_log: LogLimit::default(),
            bfd: BfdWants::default(),
            gr_own: Own::Normal,
            ra_seen: false,
            t1: Duration::from_secs(3),
        }
    }

    /// A point-to-point circuit sends at the interval its holding time is
    /// computed from: level 2's on a level-2-only circuit.
    #[test]
    fn p2p_hellos_go_out_at_the_interval_the_holding_time_announces() {
        for (circuit_type, secs) in [
            (IsisType::Level2, 1),
            (IsisType::Level1, 10),
            (IsisType::Level1And2, 10),
        ] {
            let mut sp = spec(IsisNetworkType::PointToPoint);
            sp.circuit_type = circuit_type;
            sp.hello_interval = [10, 1];
            let mut t = lan_task(sp);
            let now = t.next_hello[0];
            t.hello_due(now);
            assert_eq!(t.next_hello[0], now + Duration::from_secs(secs));
            let hold = t
                .with_adj(|c| c.adj.as_ref()?.build_p2p_iih())
                .flatten()
                .unwrap()
                .holding_time;
            assert_eq!(u64::from(hold), 3 * secs);
        }
    }

    fn hello_from(sid: u8, lists_us: bool) -> Vec<u8> {
        use crate::packet::{IihLan, LanId, Tlv};
        let mut tlvs = vec![Tlv::AreaAddresses(vec![vec![0x49, 0, 1]])];
        if lists_us {
            tlvs.push(Tlv::IsNeighbors(vec![[2, 0, 0, 0, 0, 1]]));
        }
        let pdu = IihLan {
            level: IsisLevel::L1,
            circuit_type: 3,
            source: SystemId([0, 0, 0, 0, 0, sid]),
            holding_time: 30,
            priority: 64,
            lan_id: LanId::default(),
            tlvs,
        }
        .encode();
        packet::frame(ISIS_ALL_L1, [2, 0, 0, 0, 0, sid], &pdu)
    }

    #[test]
    fn received_pdus_feed_the_adjacency_and_the_counters() {
        let mut t = lan_task(spec(IsisNetworkType::Broadcast));
        let now = Instant::now();
        t.handle_frame(&hello_from(2, true), now);
        // our own system id, a corrupt PDU, a not-IS-IS frame, an LSP
        t.handle_frame(&hello_from(1, true), now);
        let mut bad = hello_from(3, true);
        bad[packet::ETH_LEN + packet::LLC_LEN] = 0x84;
        t.handle_frame(&bad, now);
        t.handle_frame(&[0u8; 8], now);
        let lsp = crate::packet::Lsp {
            level: IsisLevel::L1,
            remaining_lifetime: 1200,
            lsp_id: crate::packet::LspId::default(),
            sequence: 1,
            checksum: 0,
            flags: 0,
            tlvs: vec![],
        }
        .encode();
        t.handle_frame(&packet::frame(ISIS_ALL_L1, [2, 0, 0, 0, 0, 9], &lsp), now);
        let g = t.shared.lock().unwrap();
        let c = &g["eth1"];
        assert_eq!(c.adj.as_ref().unwrap().up_count(), 1);
        assert_eq!(c.stats.hellos_rejected, 1);
        assert_eq!(c.stats.decode_errors, 1);
        assert_eq!(c.stats.lsdb_pdus, 1);
    }

    #[test]
    fn hello_authentication_drops_and_counts_bad_hellos() {
        use crate::auth::{Key, KeySet};
        use nos_proto::schema::IsisAuthAlgorithm;
        let k = KeySet::new(
            vec![Key::new(1, IsisAuthAlgorithm::HmacMd5, b"hello")],
            1,
            false,
        )
        .unwrap();
        let mut sp = spec(IsisNetworkType::Broadcast);
        sp.hello_auth = Some(k.clone());
        let mut t = lan_task(sp);
        let now = Instant::now();
        // Unsigned, twice: dropped and counted each time.
        t.handle_frame(&hello_from(2, true), now);
        t.handle_frame(&hello_from(2, true), now);
        {
            let g = t.shared.lock().unwrap();
            assert_eq!(g["eth1"].stats.auth_failures, 2);
            assert_eq!(g["eth1"].adj.as_ref().unwrap().up_count(), 0);
        }
        // Signed (after padding, as `send_hello` does): accepted.
        let f = hello_from(2, true);
        let Ok(Pdu::IihLan(mut iih)) = packet::decode(&f[packet::ETH_LEN + packet::LLC_LEN..])
        else {
            panic!()
        };
        k.add_placeholder(&mut iih.tlvs);
        let mut pdu = iih.encode();
        packet::pad_iih(&mut pdu, 1497);
        assert!(k.sign(&mut pdu));
        t.handle_frame(&packet::frame(ISIS_ALL_L1, [2, 0, 0, 0, 0, 2], &pdu), now);
        let g = t.shared.lock().unwrap();
        assert_eq!(g["eth1"].stats.auth_failures, 2);
        assert_eq!(g["eth1"].adj.as_ref().unwrap().up_count(), 1);
    }

    #[test]
    fn a_hello_key_without_its_secret_drops_every_hello_and_sends_none() {
        let mut sp = spec(IsisNetworkType::Broadcast);
        sp.hello_auth = Some(KeySet::unavailable(7));
        let mut t = lan_task(sp);
        let now = Instant::now();
        t.handle_frame(&hello_from(2, true), now);
        t.send_hello(Some(IsisLevel::L1));
        let g = t.shared.lock().unwrap();
        assert_eq!(g["eth1"].stats.auth_failures, 1);
        assert_eq!(g["eth1"].adj.as_ref().unwrap().up_count(), 0);
        assert_eq!(g["eth1"].stats.hellos_sent, 0);
    }

    #[test]
    fn expiry_removes_the_adjacency_and_the_deadline_follows_it() {
        let mut t = lan_task(spec(IsisNetworkType::Broadcast));
        let now = Instant::now();
        assert_eq!(t.deadline(), None);
        t.handle_frame(&hello_from(2, true), now);
        assert_eq!(t.deadline(), Some(now + Duration::from_secs(30)));
        t.expire(now + Duration::from_secs(31));
        assert_eq!(t.deadline(), None);
        let g = t.shared.lock().unwrap();
        assert_eq!(g["eth1"].adj.as_ref().unwrap().up_count(), 0);
    }

    #[test]
    fn a_down_link_flushes_the_adjacencies() {
        use crate::link_client::apply;
        use nos_proto::{InterfaceEvent, LinkState};
        let mut t = lan_task(spec(IsisNetworkType::Broadcast));
        t.handle_frame(&hello_from(2, true), Instant::now());
        let mut table = LinkTable::default();
        apply(
            &mut table,
            InterfaceEvent::LinkSnapshot {
                observed: true,
                links: vec![LinkState {
                    name: "eth1".into(),
                    ifindex: 3,
                    admin_up: false,
                    carrier: false,
                    port_aggregate: None,
                    mirror_session: None,
                }],
            },
        );
        t.ensure_open(&table);
        let g = t.shared.lock().unwrap();
        assert!(!g["eth1"].up);
        assert_eq!(g["eth1"].adj.as_ref().unwrap().up_count(), 0);
    }

    #[test]
    fn interface_info_reaches_the_hellos_and_without_a_socket_nothing_is_sent() {
        let mut t = lan_task(spec(IsisNetworkType::Broadcast));
        t.apply_info(AttachInfo {
            mtu: 1400,
            ipv4: vec!["10.0.0.1".parse().unwrap()],
            ipv6_link_local: None,
            prefixes: vec![],
        });
        assert_eq!(t.mtu, 1400);
        t.hello_due(Instant::now());
        t.send_hello(Some(IsisLevel::L1));
        let g = t.shared.lock().unwrap();
        let iih = g["eth1"].adj.as_ref().unwrap().build_lan_iih(IsisLevel::L1);
        assert!(iih.is_some_and(|i| i
            .tlvs
            .iter()
            .any(|x| matches!(x, crate::packet::Tlv::Ipv4Addresses(a) if a.len() == 1))));
        assert_eq!(g["eth1"].stats.hellos_sent, 0);
    }

    #[test]
    fn log_events_covers_every_event() {
        log_events(
            "eth1",
            &[
                Event::Up {
                    level: IsisLevel::L1,
                    system_id: SystemId([0; 6]),
                    snpa: [0; 6],
                },
                Event::Down {
                    level: IsisLevel::L2,
                    system_id: SystemId([0; 6]),
                    reason: "test",
                },
                Event::Dis {
                    level: IsisLevel::L1,
                    dis: None,
                },
                Event::Down {
                    level: IsisLevel::L1,
                    system_id: SystemId([0; 6]),
                    reason: BFD_DOWN,
                },
                Event::BfdWait {
                    level: IsisLevel::L1,
                    system_id: SystemId([0; 6]),
                },
                Event::NoCommonTopology {
                    system_id: SystemId([0; 6]),
                },
            ],
        );
    }

    #[test]
    fn the_bfd_profile_turns_tlv_148_on_and_off() {
        let t = lan_task(spec(IsisNetworkType::Broadcast));
        t.with_adj(|c| {
            c.adj
                .as_mut()
                .unwrap()
                .set_addresses(vec!["10.0.0.1".parse().unwrap()], None);
        });
        let has_148 = |t: &Task| {
            let g = t.shared.lock().unwrap();
            let iih = g["eth1"].adj.as_ref().unwrap().build_lan_iih(IsisLevel::L1);
            iih.unwrap()
                .tlvs
                .iter()
                .any(|x| matches!(x, crate::packet::Tlv::BfdEnabled(_)))
        };
        t.sync_bfd();
        assert!(!has_148(&t));
        t.bfd
            .lock()
            .unwrap()
            .insert("eth1".into(), BfdProfile::default());
        t.sync_bfd();
        assert!(has_148(&t));
        t.bfd.lock().unwrap().clear();
        t.sync_bfd();
        assert!(!has_148(&t));
    }

    #[tokio::test]
    async fn a_passive_circuit_runs_and_stops() {
        let mut sp = spec(IsisNetworkType::Broadcast);
        sp.passive = true;
        let shared: Shared = Arc::default();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (_links_tx, links_rx) = watch::channel(LinkTable::default());
        let task = tokio::spawn(run(
            sp,
            shared.clone(),
            PathBuf::from("/nonexistent/watchdog.sock"),
            EngineHandle::new(crate::lsdb::Timers::default()),
            stop_rx,
            links_rx,
            BfdWants::default(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(shared.lock().unwrap().contains_key("eth1"));
        stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn an_unopenable_device_backs_off_and_a_passive_circuit_never_opens() {
        let mut sp = spec(IsisNetworkType::PointToPoint);
        sp.device = "nosnodev0".into();
        let mut t = lan_task(sp);
        t.ensure_open(&LinkTable::default());
        assert!(t.socket.is_none());
        assert!(t.open_after > Instant::now());
        assert!(t.wake_at() <= t.open_after.max(t.next_info));
        let mut passive = spec(IsisNetworkType::Broadcast);
        passive.passive = true;
        let mut p = lan_task(passive);
        p.ensure_open(&LinkTable::default());
        assert!(p.socket.is_none());
        // no daemon to ask: the refresh only moves the next attempt out
        p.refresh_info().await;
        assert!(p.next_info > Instant::now());
    }

    #[test]
    fn restart_rr_until_ra_then_pr_at_a_planned_stop() {
        use crate::engine::InstanceCfg;
        use crate::packet::{restart_flag as rf, IihLan, LanId, RestartTlv, Tlv};
        use crate::restart::Phase;
        use nos_proto::schema::IsisRestartMode;
        let mut t = lan_task(spec(IsisNetworkType::Broadcast));
        let now = Instant::now();
        {
            let mut e = t.engine.lock();
            e.pending_restart = Some((Phase::Restarting, true));
            e.set_config(
                Some(InstanceCfg {
                    srv6_locators: Vec::new(),
                    system_id: SystemId([0, 0, 0, 0, 0, 1]),
                    areas: vec![vec![0x49, 0, 1]],
                    hostname: None,
                    is_type: IsisType::Level1And2,
                    overload: false,
                    leak_l2_into_l1: false,
                    redistribute_metric: 0,
                    auth: [None, None],
                    restart_mode: IsisRestartMode::Restarter,
                    restart_timers: (2, 60, 60),
                    mt_ipv6: false,
                    segment_routing: None,
                    lfa: false,
                    remote_lfa: false,
                    ti_lfa: None,
                    links: std::collections::BTreeMap::new(),
                }),
                now,
            );
        }
        t.sync_restart(now);
        assert_eq!(t.gr_own, Own::Restarting);
        // T1 paces the hellos while RR is unanswered.
        assert_eq!(
            t.pace(now, Duration::from_secs(10)),
            now + Duration::from_secs(2)
        );
        let flags = |t: &Task| {
            let g = t.shared.lock().unwrap();
            g["eth1"]
                .adj
                .as_ref()
                .unwrap()
                .build_lan_iih(IsisLevel::L1)
                .unwrap()
                .tlvs
                .into_iter()
                .find_map(|x| match x {
                    Tlv::Restart(r) => Some(r.flags),
                    _ => None,
                })
        };
        assert_eq!(flags(&t), Some(rf::RR));
        // The helper's RA names us: T3 starts, RR stops.
        let pdu = IihLan {
            level: IsisLevel::L1,
            circuit_type: 3,
            source: SystemId([0, 0, 0, 0, 0, 2]),
            holding_time: 30,
            priority: 64,
            lan_id: LanId::default(),
            tlvs: vec![
                Tlv::AreaAddresses(vec![vec![0x49, 0, 1]]),
                Tlv::IsNeighbors(vec![[2, 0, 0, 0, 0, 1]]),
                Tlv::Restart(RestartTlv {
                    flags: rf::RA,
                    remaining_time: Some(25),
                    neighbor: Some(SystemId([0, 0, 0, 0, 0, 1])),
                }),
            ],
        }
        .encode();
        t.handle_frame(&packet::frame(ISIS_ALL_L1, [2, 0, 0, 0, 0, 2], &pdu), now);
        assert!(t.ra_seen);
        assert_eq!(t.engine.lock().restart.t3_remaining(now), Some(25));
        t.sync_restart(now);
        assert_eq!(t.gr_own, Own::Normal);
        assert_eq!(flags(&t), Some(0));
        assert_eq!(
            t.pace(now, Duration::from_secs(10)),
            now + Duration::from_secs(10)
        );
        // A planned stop: PR at once.
        t.next_hello = [now + Duration::from_secs(9); 2];
        t.engine.lock().planned_shutdown = Some(60);
        t.sync_restart(now);
        assert_eq!(t.next_hello, [now; 2]);
        assert_eq!(flags(&t), Some(rf::PR));
    }

    #[test]
    fn helping_a_restarting_neighbor_sends_our_hello_now() {
        use crate::packet::{restart_flag as rf, IihLan, LanId, RestartTlv, Tlv};
        let mut t = lan_task(spec(IsisNetworkType::Broadcast));
        let now = Instant::now();
        t.sync_restart(now);
        t.with_adj(|c| {
            c.adj
                .as_mut()
                .unwrap()
                .set_restart(crate::restart::HelloGr {
                    enabled: true,
                    own: Own::Normal,
                });
        });
        t.handle_frame(&hello_from(2, true), now);
        t.next_hello = [now + Duration::from_secs(9); 2];
        let pdu = IihLan {
            level: IsisLevel::L1,
            circuit_type: 3,
            source: SystemId([0, 0, 0, 0, 0, 2]),
            holding_time: 30,
            priority: 64,
            lan_id: LanId::default(),
            tlvs: vec![
                Tlv::AreaAddresses(vec![vec![0x49, 0, 1]]),
                Tlv::Restart(RestartTlv {
                    flags: rf::RR,
                    remaining_time: None,
                    neighbor: None,
                }),
            ],
        }
        .encode();
        t.handle_frame(&packet::frame(ISIS_ALL_L1, [2, 0, 0, 0, 0, 2], &pdu), now);
        assert_eq!(t.next_hello, [now; 2]);
        let g = t.shared.lock().unwrap();
        assert_eq!(g["eth1"].adj.as_ref().unwrap().up_count(), 1);
    }
}
