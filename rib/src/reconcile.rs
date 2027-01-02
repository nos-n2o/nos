use crate::driver::srv6;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use nos_proto::{
    BroadcastDomainStatus, Config, DiffScope, Event, InterfaceStatus, IpNet, PortAggregateStatus,
    RedistributeSource, RedistributeTarget, RedistributedRoute, ServiceRef,
};
use tokio::sync::{watch, Mutex, MutexGuard, Notify, RwLock};
use tokio::time::sleep;
use tracing::{debug, error, info, trace, warn};

use crate::bfd_client;
use crate::bgp_client;
use crate::driver::{GuardLink, Mpls, RibDriver};
use crate::evpn::{self, L3Vni};
use crate::evpn_client::EvpnTarget;
use crate::interface_client;
use crate::ospf_client;
use crate::rib::{build_from_config, Distances, IgpOwner, Rib, RibEntry, RouteSource};
use crate::vpn;
use crate::vpn_client::VpnTarget;
use nos_daemon::config;
use nos_daemon::watchdog;

/// Fixed reconnect delay for the config subscription, matching
/// `nos-watchdog`'s `bgp_instances::RECONNECT_DELAY` for consistency across
/// the codebase's config-subscribing consumers.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// How often to re-apply the current `Rib` to the driver even without a new
/// config diff. Needed for two reasons: a driver's kernel state can drift
/// out of band (an operator or another process editing routes/the VRF
/// directly), and — the motivating case — the VRF device this table's
/// routes are installed into may not exist yet if `nos-interfaced` races
/// this daemon's own VRF creation on startup; nothing about *our* config
/// changes when that happens, so nothing else would ever retry it.
const REAPPLY_INTERVAL: Duration = Duration::from_secs(60);

/// Bursts of OSPF pushes (one SPF) fold into one resync.
const OSPF_PUSH_DEBOUNCE: Duration = Duration::from_millis(200);

/// Serialises every kernel write of this `nos-ribd` (#653). A producer
/// (`server.rs`) or a resync holds the gate across "mutate the `Rib`, take
/// the snapshot, call the driver", so a full `apply` built from an older
/// snapshot can never land after a newer delta (nor two deltas interleave).
/// Lock order, everywhere: the gate first, then the `Rib` lock. Queries never
/// take it.
///
/// It also carries the dirty flag: a failed kernel write calls `mark_dirty`
/// and `run` answers with a full `apply` at once, rather than waiting for the
/// next `REAPPLY_INTERVAL` tick.
pub struct KernelGate {
    lock: Mutex<()>,
    dirty: AtomicBool,
    notify: Notify,
    /// An OSPF push landed: `run` forwards it to redistribution (#1768).
    igp_pushed: Notify,
    hold: std::sync::Mutex<HoldState>,
    hold_timeout: Duration,
    /// Route-change push to `SubscribeRouteChanges` (`nos-mrouted`'s RPF,
    /// #1827): the changed prefixes of a delta, empty after a full apply.
    changes: tokio::sync::broadcast::Sender<Vec<IpNet>>,
}

impl Default for KernelGate {
    fn default() -> Self {
        Self::new(STARTUP_HOLD)
    }
}

/// How long a restarted `nos-ribd` keeps the kernel routes a crashed
/// predecessor left behind while it waits for its producers to re-push (#654).
pub const STARTUP_HOLD: Duration = Duration::from_secs(120);

/// Startup hold (#654): after a crash restart the kernel still has the old
/// `Bgp`/`Ospf`/`Evpn`/`Vpn` routes, but the fresh `Rib` does not, so the
/// first full `apply` would delete them until the producers reconnect and send
/// their `Full`. Until every source this table is configured to have has sent
/// one (or `deadline` passes), full applies only add.
#[derive(Debug)]
struct StartupHold {
    pending: HashSet<Pending>,
    deadline: Instant,
}

#[derive(Debug, Default)]
enum HoldState {
    /// `start_hold` has not run yet.
    #[default]
    Unarmed,
    /// The kernel had NOS routes at start (#1894): `keep_stale` is on, and
    /// the first successful resync decides the sources to wait for. `done`
    /// are the sources whose `Full` came before it.
    Undecided {
        done: HashSet<Pending>,
    },
    Holding(StartupHold),
    /// Armed once, then over (or never needed).
    Done,
}

/// One producer the startup hold waits for: a route source, or one OSPF
/// instance (each pushes its own `Full`, #1277).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Pending {
    /// A non-OSPF source.
    Source(RouteSource),
    /// One OSPF daemon instance.
    Igp(IgpOwner),
    /// The labels of the BGP instance (`PushBgpMpls`, #2072).
    BgpMpls,
}

/// The OSPF and IS-IS instances the running config assigns to `table`.
fn configured_igp_owners(cfg: &Config, table: &str) -> HashSet<IgpOwner> {
    let mut s = HashSet::new();
    if let Some(t) = cfg.routing_tables.iter().find(|t| t.name == table) {
        if let Some(i) = &t.ospf_instance {
            s.insert(IgpOwner::new(false, i.clone()));
        }
        for i in &t.ospfv3_instances {
            s.insert(IgpOwner::new(true, i.clone()));
        }
        if let Some(i) = &t.isis_instance {
            s.insert(IgpOwner::isis(i.clone()));
        }
        // Route leaking (#1762): each source table is an owner.
        for i in &t.import_routes {
            s.insert(IgpOwner::leak(i.from.clone()));
        }
    }
    s.extend(dhcp_links(cfg, table).map(IgpOwner::dhcp));
    s
}

/// The links of `table` with a v4 DHCP client (#2068), as the config names them.
fn dhcp_links<'a>(cfg: &'a Config, table: &'a str) -> impl Iterator<Item = String> + 'a {
    let v4 = |p: &String| {
        cfg.dhcp_client_profiles
            .iter()
            .any(|d| d.name == *p && d.ipv4)
    };
    let on_interfaces = cfg.interfaces.iter().map(|i| (&i.name, &i.subinterfaces));
    let on_bonds = cfg
        .port_aggregates
        .iter()
        .map(|a| (&a.name, &a.subinterfaces));
    on_interfaces
        .chain(on_bonds)
        .flat_map(|(name, subs)| subs.iter().map(move |s| (name, s)))
        .filter(move |(_, s)| {
            s.routing_table.as_deref() == Some(table) && s.dhcp_client.as_ref().is_some_and(v4)
        })
        .map(|(name, s)| nos_proto::dhcp_client::link_name(name, s.tag))
}

/// Whether the BGP instance of `t` gives labels of its own to a peer, so it
/// pushes them (`PushBgpMpls`) after every start.
fn gives_labels(cfg: &Config, t: &nos_proto::RoutingTable) -> bool {
    cfg.bgp_instances
        .iter()
        .any(|i| t.bgp_instance.as_ref() == Some(&i.name) && i.gives_labels())
}

/// The producers the running config says feed `table`.
fn configured_sources(cfg: &Config, table: &str) -> HashSet<Pending> {
    let mut s: HashSet<Pending> = configured_igp_owners(cfg, table)
        .into_iter()
        .map(Pending::Igp)
        .collect();
    if let Some(t) = cfg.routing_tables.iter().find(|t| t.name == table) {
        let mut set = |on: bool, src| {
            if on {
                s.insert(Pending::Source(src));
            }
        };
        set(t.bgp_instance.is_some(), RouteSource::Bgp);
        set(t.evpn.bgp_instance.is_some(), RouteSource::Evpn);
        set(t.vpn.bgp_instance.is_some(), RouteSource::Vpn);
        if gives_labels(cfg, t) {
            s.insert(Pending::BgpMpls);
        }
    }
    s
}

/// Proof that the gate is held.
pub type GateGuard<'a> = MutexGuard<'a, ()>;

impl KernelGate {
    pub fn new(hold_timeout: Duration) -> Self {
        Self {
            lock: Mutex::default(),
            dirty: AtomicBool::default(),
            notify: Notify::default(),
            igp_pushed: Notify::default(),
            hold: std::sync::Mutex::default(),
            hold_timeout,
            changes: tokio::sync::broadcast::channel(64).0,
        }
    }

    /// A receiver of every later route change (see `changes`).
    pub fn subscribe_changes(&self) -> tokio::sync::broadcast::Receiver<Vec<IpNet>> {
        self.changes.subscribe()
    }

    /// Tells the route-change subscribers; empty means "anything may have
    /// changed". No subscriber is not an error.
    pub fn changed(&self, prefixes: Vec<IpNet>) {
        let _ = self.changes.send(prefixes);
    }

    pub async fn lock(&self) -> GateGuard<'_> {
        self.lock.lock().await
    }

    /// Wakes `run` after an OSPF push (redistribution reads the OSPF routes).
    pub fn mark_igp_pushed(&self) {
        self.igp_pushed.notify_one();
    }

    /// A kernel write failed: the kernel may differ from the `Rib`.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    /// Reads and clears the flag, for tests.
    #[cfg(test)]
    pub(crate) fn take_dirty_for_test(&self) -> bool {
        self.dirty.swap(false, Ordering::SeqCst)
    }

    /// At process start, before the IPC server and the first resync (#1894):
    /// a kernel table with NOS routes (a crashed predecessor's) turns
    /// `keep_stale` on, so a push before the first resync removes only its
    /// own routes. An empty one (a fresh boot) never holds.
    pub async fn start_hold(&self, table: &str, driver: &dyn RibDriver) {
        let found = driver.has_nos_routes(table).await;
        let mut h = self.hold.lock().unwrap();
        if !matches!(*h, HoldState::Unarmed) {
            return;
        }
        if found {
            driver.keep_stale(true);
            *h = HoldState::Undecided {
                done: HashSet::new(),
            };
        } else {
            debug!(table = %table, "no nos routes in the kernel, no startup hold");
            *h = HoldState::Done;
        }
    }

    /// First successful resync only, after `start_hold` found routes: waits
    /// for the `configured` producers that have not pushed yet. Without any,
    /// the hold ends here (the apply that follows removes the stale). `true`
    /// when every producer already pushed, so the caller releases at once.
    pub(crate) fn arm_hold(
        &self,
        _held: &GateGuard<'_>,
        configured: &HashSet<Pending>,
        driver: &dyn RibDriver,
        table: &str,
    ) -> bool {
        let mut h = self.hold.lock().unwrap();
        let HoldState::Undecided { done } = &*h else {
            return false;
        };
        if configured.is_empty() {
            *h = HoldState::Done;
            driver.keep_stale(false);
            return false;
        }
        info!(table = %table, sources = ?configured, timeout = ?self.hold_timeout, evt = "startup-hold-keeping-existing-kernel-routes", "startup hold: keeping existing kernel routes");
        let pending: HashSet<Pending> = configured.difference(done).cloned().collect();
        let all_done = pending.is_empty();
        *h = HoldState::Holding(StartupHold {
            pending,
            deadline: Instant::now() + self.hold_timeout,
        });
        all_done
    }

    /// `source` sent its closing `Full`. `true` when that ends the hold;
    /// before the first resync it is only recorded.
    pub(crate) fn source_done(&self, _held: &GateGuard<'_>, source: &Pending) -> bool {
        match &mut *self.hold.lock().unwrap() {
            HoldState::Holding(h) => {
                h.pending.remove(source);
                h.pending.is_empty()
            }
            HoldState::Undecided { done } => {
                done.insert(source.clone());
                false
            }
            _ => false,
        }
    }

    /// A startup hold runs, or may still be armed.
    pub(crate) fn holding(&self) -> bool {
        matches!(
            &*self.hold.lock().unwrap(),
            HoldState::Undecided { .. } | HoldState::Holding(_)
        )
    }

    /// Whether the startup hold still waits for a producer that `wanted`
    /// picks (any, before the first resync names them): the table lacks its
    /// routes, so an answer from it would call live next hops lost.
    pub(crate) fn awaits(&self, wanted: impl Fn(&Pending) -> bool) -> bool {
        match &*self.hold.lock().unwrap() {
            HoldState::Undecided { .. } => true,
            HoldState::Holding(h) => h.pending.iter().any(wanted),
            HoldState::Unarmed | HoldState::Done => false,
        }
    }

    /// When the running startup hold ends, if one runs.
    fn hold_deadline(&self) -> Option<Instant> {
        match &*self.hold.lock().unwrap() {
            HoldState::Holding(h) => Some(h.deadline),
            _ => None,
        }
    }

    /// The deadline passed.
    #[cfg(test)]
    fn hold_expired(&self, now: Instant) -> bool {
        matches!(&*self.hold.lock().unwrap(), HoldState::Holding(h) if now >= h.deadline)
    }

    /// Ends the hold (when one is running) and re-applies the whole table,
    /// which now removes what is still stale. The caller holds the gate.
    pub(crate) async fn release_hold(
        &self,
        table: &str,
        rib: &RwLock<Rib>,
        gate: &GateGuard<'_>,
        driver: &dyn RibDriver,
        reason: &str,
    ) {
        {
            let mut h = self.hold.lock().unwrap();
            if !matches!(*h, HoldState::Holding(_)) {
                return;
            }
            *h = HoldState::Done;
        }
        driver.keep_stale(false);
        rib.write().await.sr_hold = false;
        info!(table = %table, reason, evt = "startup-hold-released", "startup hold released");
        apply_to_kernel(table, rib, self, gate, driver).await;
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }

    fn take_dirty(&self, _held: &GateGuard<'_>) -> bool {
        self.dirty.swap(false, Ordering::SeqCst)
    }
}

/// Minimum spacing of dirty-triggered full applies when the kernel keeps
/// refusing; the `REAPPLY_INTERVAL` tick stays the floor.
const DIRTY_RETRY: Duration = Duration::from_secs(1);

/// Runs until `shutdown` fires. Subscribes to `RoutingTables` and
/// `StaticRoutingInstances` diffs purely as an edge trigger: every
/// `Event::Diff` received (including the first, synthesized one) causes a
/// full `resync` — a fresh `Request::Get` plus a from-scratch rebuild of
/// this table's `Static` candidates (via `Rib::replace_source`, leaving any
/// `Bgp`-sourced candidates pushed by `crate::server::apply_bgp_route_update`
/// untouched) — rather than incremental diff application, since
/// `SectionDiff`/`FieldDiff` only carry pre-formatted display strings, not
/// structured route data (see `nos_proto::diff::routing_table`/`static_routing_instance`).
/// The `Connected` candidates are rebuilt the same way, from what
/// `nos-interfaced` (resolved through `watchdog_socket`) reports it applied
/// — so a new address is visible to `show route` and to `nos-bgpd`'s
/// next-hop check at once (`InterfaceEvent::Applied`, #1768; `REAPPLY_INTERVAL` is the net).
///
/// On exit, tears down this table's kernel VRF/routes via `driver` (see
/// `RibDriver::teardown`) — the same SIGINT `nos-watchdog` sends both for
/// "shutting down" and "this table was removed from config" (root
/// `CLAUDE.md`), so this runs on every ordinary restart too, not only a
/// real removal. That's an accepted tradeoff: the driver's persisted
/// table-id registry (see `driver::table_registry`) is untouched by
/// `teardown`, so the next `apply` recreates the exact same VRF name.
#[allow(clippy::too_many_arguments)] // one socket/channel per collaborator, wired once by main.rs
pub async fn run(
    config_socket: PathBuf,
    watchdog_socket: PathBuf,
    table: String,
    rib: Arc<RwLock<Rib>>,
    kernel: Arc<KernelGate>,
    driver: Arc<dyn RibDriver>,
    redistribute_tx: watch::Sender<bgp_client::RedistributeTarget>,
    ospf_redistribute_tx: Vec<OspfFeed>,
    evpn_tx: watch::Sender<EvpnTarget>,
    vpn: VpnFeed,
    leak_tx: watch::Sender<crate::leak_client::Target>,
    bfd_target_tx: watch::Sender<bfd_client::Target>,
    bfd_up: watch::Receiver<bfd_client::UpSet>,
    link_up: watch::Receiver<crate::link_client::LinkUp>,
    mut shutdown: watch::Receiver<bool>,
) {
    // A change of which BFD gateways are up is a reason to resync: the
    // routes through them come or go.
    let mut bfd_changed = bfd_up.clone();
    // An oper-state change of any link: connected prefixes follow at once (#1700).
    let mut link_changed = link_up;
    while !*shutdown.borrow() {
        match config::subscribe_diff(
            &config_socket,
            // `OspfInstances`: an instance's `remote-lfa` adds or removes this
            // table's IP-in-IP device.
            vec![
                DiffScope::RoutingTables,
                DiffScope::StaticRoutingInstances,
                DiffScope::OspfInstances,
                // A BFD profile's timers reach the session target (#1768).
                DiffScope::BfdProfiles,
                // An import policy's text reaches the leak client (#1762).
                DiffScope::PolicyDefinitions,
            ],
        )
        .await
        {
            Ok(mut reader) => {
                info!(table = %table, "connected to nos-configd diff stream");
                let mut reapply = tokio::time::interval(REAPPLY_INTERVAL);
                reapply.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                reapply.tick().await; // consume the immediate first tick — the
                                      // diff stream's own synthesized first
                                      // Event::Diff already resyncs
                loop {
                    tokio::select! {
                        event = reader.next() => match event {
                            Some(Ok(Event::Diff(_))) => {
                                resync(&config_socket, &watchdog_socket, &table, &rib, &kernel, driver.as_ref(), &redistribute_tx, &ospf_redistribute_tx, &evpn_tx, &vpn, &leak_tx, &bfd_target_tx, &bfd_up).await;
                            }
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                warn!(table = %table, error = %e, "error reading diff stream, reconnecting");
                                break;
                            }
                            None => {
                                warn!(table = %table, "diff stream closed, reconnecting");
                                break;
                            }
                        },
                        r = bfd_changed.changed() => {
                            if r.is_ok() {
                                resync(&config_socket, &watchdog_socket, &table, &rib, &kernel, driver.as_ref(), &redistribute_tx, &ospf_redistribute_tx, &evpn_tx, &vpn, &leak_tx, &bfd_target_tx, &bfd_up).await;
                            }
                        }
                        r = link_changed.changed() => {
                            if r.is_ok() {
                                resync(&config_socket, &watchdog_socket, &table, &rib, &kernel, driver.as_ref(), &redistribute_tx, &ospf_redistribute_tx, &evpn_tx, &vpn, &leak_tx, &bfd_target_tx, &bfd_up).await;
                            }
                        }
                        () = kernel.igp_pushed.notified() => {
                            tokio::time::sleep(OSPF_PUSH_DEBOUNCE).await;
                            resync(&config_socket, &watchdog_socket, &table, &rib, &kernel, driver.as_ref(), &redistribute_tx, &ospf_redistribute_tx, &evpn_tx, &vpn, &leak_tx, &bfd_target_tx, &bfd_up).await;
                        }
                        () = async {
                            match kernel.hold_deadline() {
                                Some(d) => tokio::time::sleep_until(d.into()).await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let gate = kernel.lock().await;
                            kernel.release_hold(&table, &rib, &gate, driver.as_ref(), "timeout").await;
                        }
                        _ = reapply.tick() => {
                            resync(&config_socket, &watchdog_socket, &table, &rib, &kernel, driver.as_ref(), &redistribute_tx, &ospf_redistribute_tx, &evpn_tx, &vpn, &leak_tx, &bfd_target_tx, &bfd_up).await;
                        }
                        () = kernel.notified() => {
                            if dirty_apply(&table, &rib, &kernel, driver.as_ref()).await
                                && wait_or_shutdown(DIRTY_RETRY, &mut shutdown).await
                            {
                                break;
                            }
                        }
                        _ = shutdown.changed() => break,
                    }
                }
            }
            Err(e) => warn!(
                table = %table,
                error = %e,
                socket = %config_socket.display(),
                "failed to connect to nos-configd"
            ),
        }

        if *shutdown.borrow() {
            break;
        }
        if wait_or_shutdown(RECONNECT_DELAY, &mut shutdown).await {
            break;
        }
    }

    let gate = kernel.lock().await;
    let torn = driver.teardown(&table).await;
    drop(gate);
    match torn {
        Ok(()) => debug!(table = %table, "tore down VRF/table on shutdown"),
        Err(e) => warn!(table = %table, error = %e, "failed to tear down VRF on shutdown"),
    }
    info!(table = %table, "reconciliation loop stopped");
}

#[allow(clippy::too_many_arguments)] // one channel per push target
async fn resync(
    config_socket: &Path,
    watchdog_socket: &Path,
    table: &str,
    rib: &Arc<RwLock<Rib>>,
    kernel: &KernelGate,
    driver: &dyn RibDriver,
    redistribute_tx: &watch::Sender<bgp_client::RedistributeTarget>,
    ospf_redistribute_tx: &[OspfFeed],
    evpn_tx: &watch::Sender<EvpnTarget>,
    vpn: &VpnFeed,
    leak_tx: &watch::Sender<crate::leak_client::Target>,
    bfd_target_tx: &watch::Sender<bfd_client::Target>,
    bfd_up: &watch::Receiver<bfd_client::UpSet>,
) {
    match config::fetch_config_versioned(config_socket).await {
        Ok((version, cfg)) => {
            let _ = bfd_target_tx.send_if_modified(|t| {
                let want = crate::rib::bfd_target(&cfg, table);
                let changed = *t != want;
                if changed {
                    *t = want;
                }
                changed
            });
            let up = bfd_up.borrow().clone();
            let static_entries = if let Some(new_rib) = build_from_config(&cfg, table, &up) {
                new_rib
                    .all_routes()
                    .into_iter()
                    .flat_map(|(_, candidates)| candidates)
                    .collect::<Vec<_>>()
            } else {
                warn!(
                    table = %table,
                    "routing table not found in running config; static routes cleared until it reappears"
                );
                Vec::new()
            };
            // The table id and VRF first (#1893): `nos-interfaced` reports a
            // new table's loopback `link: None` (counted up) until the id
            // resolves, then absent (down) until `lo<id>` exists: an
            // up-down-up flap of everything that resolves through it.
            {
                let _gate = kernel.lock().await;
                if let Err(e) = driver.ensure_table(table).await {
                    warn!(table = %table, error = %e, "failed to create the kernel table and vrf");
                }
            }
            let connected = fetch_connected(watchdog_socket, &cfg, table).await;
            let l3 = resolve_l3vni(watchdog_socket, &cfg, table).await;

            // Held until the kernel apply below: the static/connected rebuild
            // and its snapshot must not be overtaken by a producer's delta.
            let gate = kernel.lock().await;
            let mut guard = rib.write().await;
            guard.set_distances(
                cfg.routing_tables
                    .iter()
                    .find(|t| t.name == table)
                    .map_or_else(Default::default, |t| Distances::from_config(&t.distance)),
            );
            guard.replace_source(RouteSource::Static, static_entries);
            match connected {
                Some((entries, ifaces, down)) => {
                    debug!(table = %table, connected = entries.len(), "resolved connected prefixes");
                    log_connected_changes(table, &guard.connected_down, &down, &ifaces);
                    guard.connected_down = down;
                    guard.replace_source(RouteSource::Connected, entries);
                    guard.connected_iface = ifaces;
                }
                // Same "keep the last good set on a transient failure" rule
                // as nos-bgpd's `igp_client`.
                None => {
                    debug!(table = %table, "nos-interfaced unreachable, keeping previous connected prefixes");
                }
            }
            if let Some(l3) = l3 {
                guard.evpn.local = l3;
            }
            guard.refresh_evpn();
            // An OSPF instance that left the config takes its routes along; a
            // closed push connection never does (#1145 restart mode).
            let mut keep = configured_igp_owners(&cfg, table);
            // The BGP instance's ILM set (#1819) goes with the instance.
            keep.extend(
                cfg.routing_tables
                    .iter()
                    .find(|t| t.name == table)
                    .and_then(|t| t.bgp_instance.clone())
                    .map(IgpOwner::bgp),
            );
            for owner in guard.retain_igp_owners(&keep) {
                info!(table = %table, instance = %owner.name, family = ?owner.family, "igp owner withdrawn");
            }
            // So do the SR policies it received (#2061).
            if !configured_sources(&cfg, table).contains(&Pending::Source(RouteSource::Bgp)) {
                let _ = guard.set_sr_bgp(Vec::new());
            }
            guard.sr_hold = kernel.holding();
            guard.bgp_reserved = vpn::reserved_labels(&cfg);
            guard.vpn_redistribute =
                bgp_rule(&cfg, table).is_some_and(|r| r.from == RedistributeSource::Vpn);
            guard.set_sr_config(
                &cfg.routing_tables
                    .iter()
                    .find(|t| t.name == table)
                    .map_or_default(|t| t.segment_routing.clone()),
            );
            let routes = guard.best_routes_for_kernel();
            // Redistribution sees the connected winners too (#1529).
            let mut redistributable = routes.clone();
            redistributable.extend(guard.connected_routes().into_iter().map(|e| (e.prefix, e)));
            let ospf = guard.ospf_routes();
            let bgp = guard.bgp_routes();
            let vpn_routes = guard.vpn_redistributable();
            drop(guard);

            if let Err(e) = driver.sync_tunnel(table, remote_lfa(&cfg, table)).await {
                warn!(table = %table, error = %e, "failed to sync the remote lfa tunnel device");
            }

            debug!(table = %table, prefixes = routes.len(), "recomputed RIB");
            for (prefix, entry) in &routes {
                trace!(
                    table = %table,
                    %prefix,
                    next_hops = ?entry.next_hops,
                    source = ?entry.source,
                    "best route"
                );
            }
            // Before the routes: the pop route gates the export, and a
            // labelled route needs the underlay `sync_mpls` records.
            vpn_export(&cfg, table, rib, driver, vpn).await;
            if kernel.arm_hold(&gate, &configured_sources(&cfg, table), driver, table) {
                // Every producer pushed before this first resync.
                kernel
                    .release_hold(table, rib, &gate, driver, "all sources re-pushed")
                    .await;
            } else {
                apply_to_kernel(table, rib, kernel, &gate, driver).await;
            }
            drop(gate);
            // OSPF pushes wake `run` through `KernelGate::mark_igp_pushed` (#1768).
            let mut target =
                compute_redistribute_target(&cfg, table, &redistributable, &ospf, vpn_routes);
            target.version = version;
            if bgp_rule(&cfg, table).is_some_and(|r| r.from == RedistributeSource::Ospf) {
                let old = redistribute_tx.borrow();
                for r in target.routes.iter().filter(|r| !old.routes.contains(r)) {
                    info!(table = %table, prefix = %r.prefix, tag = ?r.tag, evt = "redistributing-ospf-route-into-bgp", "redistributing ospf route into bgp");
                }
            }
            let _ = redistribute_tx.send(target);
            log_skipped(table, skipped_candidates(&cfg, table, &ospf, &bgp));
            for (to, tx) in ospf_redistribute_tx {
                let _ = tx.send(compute_redistribute_targets_ospf(
                    &cfg,
                    table,
                    &redistributable,
                    &bgp,
                    *to,
                ));
            }
            let _ = evpn_tx.send(evpn_target(&*rib.read().await));
            leak_tx.send_if_modified(|t| {
                let want = crate::leak_client::target(&cfg, table);
                let changed = *t != want;
                if changed {
                    *t = want;
                }
                changed
            });
            config::applied(version);
        }
        Err(e) => {
            warn!(table = %table, error = %e, "failed to fetch running config, keeping previous RIB");
        }
    }
}

/// Whether this table's OSPF or IS-IS instance runs RFC 7490 remote LFA over
/// IP-in-IP (so the table needs its IP-in-IP device, to tunnel to and to be
/// tunnelled to). An IS-IS instance with segment routing on repairs over an
/// SR label stack instead and needs no device (#1968).
fn remote_lfa(cfg: &Config, table: &str) -> bool {
    let Some(t) = cfg.routing_tables.iter().find(|t| t.name == table) else {
        return false;
    };
    let ospf = t
        .ospf_instance
        .as_ref()
        .and_then(|name| cfg.ospf_instances.iter().find(|i| &i.name == name))
        .is_some_and(|i| i.remote_lfa);
    let isis = t
        .isis_instance
        .as_ref()
        .and_then(|name| cfg.isis_instances.iter().find(|i| &i.name == name))
        .is_some_and(|i| i.remote_lfa && !i.segment_routing.enabled);
    ospf || isis
}

/// Brings the kernel in line with `rib`: the L3 VNI devices and remote VTEPs
/// first (`Evpn` routes leave through that bridge, and it gives our Router's
/// MAC), then every best route. Shared with `server.rs`'s Type-5 push; the
/// caller holds the gate. A failed apply marks the gate dirty.
pub(crate) async fn apply_to_kernel(
    table: &str,
    rib: &RwLock<Rib>,
    kernel: &KernelGate,
    gate: &GateGuard<'_>,
    driver: &dyn RibDriver,
) {
    sync_l3vni(table, rib, gate, driver).await;
    let routes = rib.read().await.best_routes_for_kernel();
    if let Err(e) = driver.apply(table, &routes).await {
        error!(table = %table, error = %e, evt = "rib-kernel-apply-failed", "failed to apply routes to kernel");
        kernel.mark_dirty();
    }
    // A typed marker for the e2e steady-state checks (#2035): every apply, even one
    // that changed nothing, so "no route event across two applies" has a clock.
    // How many routes the kernel table holds after this apply: the e2e drain signal. Batched: a
    // 12,500-route table applies once per route delta, and no event may be shed.
    nos_log_client::emit_keyed(
        "rib-kernel-applied",
        format!("table={table} routes={}", routes.len()),
    );
    kernel.changed(Vec::new());
    sr_changed(table, rib, kernel, gate, driver, true).await;
}

/// Reports the SR policies that changed (#2059) and converges the ILM
/// entries when one did (its binding SID may have moved) or with `ilm`.
/// Called after the routes went to the kernel, so a binding SID is never
/// removed before them. The caller holds the gate.
pub(crate) async fn sr_changed(
    table: &str,
    rib: &RwLock<Rib>,
    kernel: &KernelGate,
    gate: &GateGuard<'_>,
    driver: &dyn RibDriver,
    ilm: bool,
) {
    let (changed, ilm) = {
        let mut g = rib.write().await;
        (g.take_sr_change(), g.take_ilm_moved() || ilm)
    };
    let moved = changed.is_some();
    for c in changed.unwrap_or_default() {
        if let Some(label) = c.clash {
            warn!(table = %table, policy = %c.policy, label, evt = "sr-binding-sid-conflict", "binding sid is another source's label, not installed");
        }
        info!(table = %table, policy = %c.policy, active_preference = ?c.active, "sr policy changed");
        nos_log_client::emit(nos_proto::EventKind::SrPolicyChanged {
            table: table.to_string(),
            policy: c.policy,
            active_preference: c.active,
        });
    }
    if moved || ilm {
        let _ = sync_ilm(table, rib, kernel, gate, driver).await;
    }
    if moved {
        // `nos-bgpd` resolves its VPN next hops again.
        kernel.changed(Vec::new());
    }
}

/// Converges the kernel's ILM entries to the table's merged set (#1165). The
/// caller holds the gate; a failure marks the gate dirty, so the whole table
/// (ILM included) is re-applied. The label guards (#2072) come first: a label
/// is never usable before its guard is there. Returns the labels without a
/// kernel entry and the guards not in place.
pub(crate) async fn sync_ilm(
    table: &str,
    rib: &RwLock<Rib>,
    kernel: &KernelGate,
    _gate: &GateGuard<'_>,
    driver: &dyn RibDriver,
) -> (Vec<u32>, Vec<GuardLink>) {
    let (routes, clashes, guards, add_only, down) = {
        let mut g = rib.write().await;
        // Under the startup hold a predecessor's guards stay until the push.
        let guards = g
            .label_guards()
            .or_else(|| (!kernel.holding()).then(BTreeMap::new));
        let links = guards.iter().flat_map(BTreeMap::keys).copied();
        let down: HashSet<GuardLink> = links.filter(|l| g.guard_link_down(l)).collect();
        let add_only = g.guards_add_only();
        (g.ilm_routes(), g.ilm_clashes(), guards, add_only, down)
    };
    let mut open = Vec::new();
    if let Some(guards) = guards
        && let Err((links, e)) = driver.sync_guards(table, &guards, add_only).await
    {
        if links.iter().all(|l| down.contains(l)) {
            debug!(table = %table, error = %e, "mpls label guards wait for their link");
        } else {
            error!(table = %table, error = %e, "failed to apply mpls label guards");
            kernel.mark_dirty();
        }
        open = links;
    }
    for label in clashes {
        warn!(table = %table, label, "mpls label claimed by more than one source, first wins");
    }
    let mut failed = Vec::new();
    if let Err(e) = driver.sync_ilm(table, &routes, &mut failed).await {
        error!(table = %table, error = %e, "failed to apply mpls ilm routes");
        kernel.mark_dirty();
        if failed.is_empty() {
            failed = routes.iter().map(|r| r.label).collect();
        }
    }
    (failed, open)
}

/// A dirty-triggered full apply (from a fresh snapshot). `true` when it
/// failed again, so the caller backs off.
async fn dirty_apply(
    table: &str,
    rib: &RwLock<Rib>,
    kernel: &KernelGate,
    driver: &dyn RibDriver,
) -> bool {
    let gate = kernel.lock().await;
    // Cleared before the snapshot: a failure of this very apply re-marks it.
    if !kernel.take_dirty(&gate) {
        return false;
    }
    info!(table = %table, "kernel write failed earlier, re-applying the whole table");
    apply_to_kernel(table, rib, kernel, &gate, driver).await;
    kernel.dirty.load(Ordering::SeqCst)
}

/// The L3 VNI half of `apply_to_kernel`: devices, remote VTEPs, our Router's
/// MAC. The caller holds the gate.
pub(crate) async fn sync_l3vni(
    table: &str,
    rib: &RwLock<Rib>,
    _gate: &GateGuard<'_>,
    driver: &dyn RibDriver,
) {
    let (l3, remotes) = {
        let guard = rib.read().await;
        (guard.evpn.local.clone(), guard.evpn.remotes.clone())
    };
    match driver.sync_l3vni(table, l3.as_ref(), &remotes).await {
        Ok(rmac) => rib.write().await.evpn.rmac = rmac,
        Err(e) => warn!(table = %table, error = %e, "failed to build the l3 vni devices"),
    }
}

/// This table's `evpn`, resolved: `Some(None)` without one, `None` while its
/// VTEP isn't resolvable (the caller keeps what it had, so a transient
/// `nos-interfaced` failure doesn't tear the devices down).
async fn resolve_l3vni(watchdog_socket: &Path, cfg: &Config, table: &str) -> Option<Option<L3Vni>> {
    let Some(e) = cfg
        .routing_tables
        .iter()
        .find(|t| t.name == table)
        .map(|t| &t.evpn)
    else {
        return Some(None);
    };
    // Commit-time validation guarantees the rest once there is an L3 VNI.
    let (Some(vni), Some(bgp_instance), Some(source)) =
        (e.l3_vni, e.bgp_instance.as_ref(), e.vtep_source.as_ref())
    else {
        return Some(None);
    };
    let instance = cfg.bgp_instances.iter().find(|i| &i.name == bgp_instance);
    let underlay_table = instance.and_then(|i| i.routing_table.as_deref());
    let max_paths = instance
        .and_then(|i| i.maximum_paths)
        .map_or(1, usize::from);
    let Some((vtep, underlay)) =
        interface_client::resolve_vtep(watchdog_socket, underlay_table, source).await
    else {
        debug!(table = %table, "evpn vtep-source not resolvable yet");
        return None;
    };
    let rts = |list: &[String]| {
        list.iter()
            .filter_map(|r| nos_proto::evpn_id::parse_rt(r))
            .collect()
    };
    Some(Some(L3Vni {
        vni,
        rd: e
            .rd
            .as_deref()
            .and_then(nos_proto::evpn_id::parse_rd)
            .unwrap_or_default(),
        import: rts(&e.route_targets_import),
        export: rts(&e.route_targets_export),
        bgp_instance: bgp_instance.clone(),
        vtep,
        underlay,
        max_paths,
    }))
}

/// What `evpn_client` originates: every best route but the `Evpn` ones, once
/// the table has an L3 VNI and the driver gave its Router's MAC.
fn evpn_target(rib: &Rib) -> EvpnTarget {
    match (&rib.evpn.local, rib.evpn.rmac) {
        (Some(l3), Some(rmac)) => EvpnTarget {
            bgp_instance: Some(l3.bgp_instance.clone()),
            routes: evpn::originated(&rib.best_routes(), l3, rmac),
        },
        _ => EvpnTarget::default(),
    }
}

/// `s` of a locator of the table that asks, with `action`.
fn local_sid(
    s: nos_proto::LocatorSid,
    action: srv6::SidAction,
    in_table: Option<String>,
) -> srv6::LocalSid {
    srv6::LocalSid {
        sid: s.sid.sid,
        prefix_len: s.prefix_len,
        csid: s
            .next_csid
            .map(|(block, node_fn)| nos_nexthop::NextCsid { block, node_fn }),
        action,
        in_table,
    }
}

/// The local SIDs of `table` (#1862): `End` and `End.X` of its locators, and
/// the End.DT46 SID of its own VPN, looked up in the underlay.
fn srv6_sids(cfg: &Config, table: &str, vpn: Option<&vpn::VrfExport>) -> Vec<srv6::LocalSid> {
    let mut out = Vec::new();
    for l in cfg
        .routing_tables
        .iter()
        .filter(|t| t.name == table)
        .flat_map(|t| &t.srv6_locators)
    {
        out.extend(
            l.end_sid()
                .map(|sid| local_sid(sid, srv6::SidAction::End, None)),
        );
        for (i, x) in l.end_x.iter().enumerate() {
            let (std::net::IpAddr::V6(next_hop), Some(sid)) = (x.next_hop, l.end_x_sid(i)) else {
                continue;
            };
            let action = srv6::SidAction::EndX {
                next_hop,
                interface: x.interface.clone(),
            };
            out.push(local_sid(sid, action, None));
        }
    }
    // A VRF SID is a /128 without a flavor on any locator.
    if let Some((v, sid)) = vpn.and_then(|v| Some((v, v.srv6?.sid))) {
        out.push(srv6::LocalSid {
            sid,
            prefix_len: 128,
            csid: None,
            action: srv6::SidAction::Dt46,
            in_table: v.underlay.clone(),
        });
    }
    out
}

/// What `vpn_client` exports (`vpn::originated`), once `vpn` resolves, its
/// label is known and the driver programmed it (`RibDriver::sync_mpls`: a
/// label the kernel cannot pop would black-hole the traffic, so nothing is
/// exported then); the label is kept in the `Rib` for `show route`. A failed
/// label allocation keeps the previous target.
async fn vpn_export(
    cfg: &Config,
    table: &str,
    rib: &Arc<RwLock<Rib>>,
    driver: &dyn RibDriver,
    (tx, registry): &VpnFeed,
) {
    let resolved = vpn::resolve(
        cfg,
        table,
        |reserved| crate::driver::table_registry::ensure_label(registry, table, reserved),
        || crate::driver::table_registry::ensure_table_id(registry, table),
    );
    let sids = srv6_sids(cfg, table, resolved.as_ref().ok().and_then(Option::as_ref));
    let srv6_ok = match driver.sync_srv6(table, &sids).await {
        Ok(()) => true,
        Err(e) => {
            error!(table = %table, error = %e, "srv6 sids not programmed, vpn export withheld");
            false
        }
    };
    let mpls = match &resolved {
        Ok(v) => v.as_ref().filter(|v| v.srv6.is_none()).map(|v| Mpls {
            label: v.label,
            underlay: v.underlay.clone(),
        }),
        Err(_) => None,
    };
    let programmed = if matches!(&resolved, Ok(Some(v)) if v.srv6.is_some()) {
        srv6_ok
    } else if resolved.is_ok() {
        match driver.sync_mpls(table, mpls.as_ref()).await {
            Ok(()) => true,
            Err(e) => {
                error!(table = %table, label = ?mpls.map(|m| m.label), error = %e, "mpls label not programmed, vpn export withheld");
                false
            }
        }
    } else {
        false
    };
    let mut guard = rib.write().await;
    let target = match resolved {
        Ok(Some(v)) => {
            guard.vpn_label = Some(v.label);
            if programmed {
                VpnTarget {
                    bgp_instance: Some(v.bgp_instance.clone()),
                    routes: vpn::originated(&guard.best_routes(), &guard.bgp_attrs, &v),
                }
            } else {
                VpnTarget::default()
            }
        }
        Ok(None) => {
            guard.vpn_label = None;
            VpnTarget::default()
        }
        Err(e) => {
            warn!(table = %table, error = %e, "failed to allocate the vpn label, keeping the previous export");
            return;
        }
    };
    drop(guard);
    let _ = tx.send(target);
}

/// Asks `nos-interfaced` (resolved via the broker, `ServiceRef::Interfaces`)
/// for every interface, plus each `cfg.broadcast_domains` entry in `table`
/// with an SVI address (one `GetBroadcastDomain` each — there is no "list
/// every domain" request, the same per-name lookup `nos-fdbd` does), and
/// derives this table's `Connected` candidates. `None` if any call failed.
async fn fetch_connected(
    watchdog_socket: &Path,
    cfg: &Config,
    table: &str,
) -> Option<(Vec<RibEntry>, HashMap<IpNet, String>, HashSet<IpNet>)> {
    let socket = watchdog::resolve_once(watchdog_socket, &ServiceRef::Interfaces).await?;
    let interfaces = interface_client::get_interfaces(&socket).await?;
    let aggregates = if cfg.port_aggregates.iter().any(|a| {
        a.subinterfaces
            .iter()
            .any(|s| s.routing_table.as_deref() == Some(table))
    }) {
        interface_client::get_port_aggregates(&socket).await?
    } else {
        Vec::new()
    };
    let mut domains = Vec::new();
    for d in &cfg.broadcast_domains {
        if d.routing_table.as_deref() == Some(table) && !d.addresses.is_empty() {
            domains.push(interface_client::get_broadcast_domain(&socket, &d.name).await?);
        }
    }
    let (entries, down) = connected_entries(table, &interfaces, &aggregates, &domains);
    Some((entries, connected_ifaces(table, &interfaces), down))
}

/// One line per prefix whose connected link went down or came back between
/// two resyncs (#1533); nothing in steady state.
fn log_connected_changes(
    table: &str,
    old: &HashSet<IpNet>,
    new: &HashSet<IpNet>,
    ifaces: &HashMap<IpNet, String>,
) {
    let name = |p: &IpNet| ifaces.get(p).map_or("-", String::as_str).to_string();
    for p in new.difference(old) {
        info!(table = %table, prefix = %p, interface = %name(p), evt = "connected-prefix-withdrawn-link-down", "connected prefix withdrawn: link down");
    }
    for p in old.difference(new) {
        info!(table = %table, prefix = %p, interface = %name(p), evt = "connected-prefix-restored-link-up", "connected prefix restored: link up");
    }
}

/// The `Connected` candidates of `table`: the network of every address on an
/// interface (a loopback's flat `addresses`, or any `Subinterface`'s per
/// tag), port aggregate subinterface or broadcast-domain SVI whose
/// `routing_table` is `table`. The entry's
/// `gateway` is the local address itself — display only, never installed
/// (see `RouteSource::Connected`). A prefix addressed twice keeps the first
/// address seen. An address whose carrying link reports `!oper_up` (#1533;
/// `link: None` counts as up; SVIs have no link field) yields no entry; its
/// prefix goes in the second result unless an up address also covers it.
/// Pure, so it's unit-tested without IPC.
fn connected_entries(
    table: &str,
    interfaces: &[InterfaceStatus],
    aggregates: &[PortAggregateStatus],
    domains: &[BroadcastDomainStatus],
) -> (Vec<RibEntry>, HashSet<IpNet>) {
    type Group<'a> = (
        &'a Option<String>,
        &'a Vec<nos_proto::InterfaceAddress>,
        &'a Option<nos_proto::LinkOper>,
    );
    let in_table = |rt: &Option<String>| rt.as_deref() == Some(table);
    let mut entries: Vec<RibEntry> = Vec::new();
    let addressed = interfaces
        .iter()
        .flat_map(|i| {
            std::iter::once::<Group>((&i.routing_table, &i.addresses, &i.link)).chain(
                i.subinterfaces
                    .iter()
                    .map(|s| (&s.routing_table, &s.addresses, &s.link)),
            )
        })
        .chain(
            aggregates
                .iter()
                .flat_map(|a| &a.subinterfaces)
                .map(|s| (&s.routing_table, &s.addresses, &s.link)),
        )
        .chain(
            domains
                .iter()
                .map(|d| (&d.routing_table, &d.addresses, &NO_LINK)),
        )
        .filter(|(rt, _, _)| in_table(rt))
        .flat_map(|(_, addresses, link)| {
            let up = link.as_ref().is_none_or(|l| l.oper_up);
            addresses.iter().map(move |a| (a.address, up))
        });
    let mut down = HashSet::new();
    for (address, up) in addressed {
        let prefix = address.trunc();
        if !up {
            down.insert(prefix);
            continue;
        }
        if entries.iter().any(|e| e.prefix == prefix) {
            continue;
        }
        entries.push(RibEntry {
            prefix,
            next_hops: vec![(address.addr(), None).into()],
            source: RouteSource::Connected,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        });
    }
    down.retain(|p| !entries.iter().any(|e| e.prefix == *p));
    (entries, down)
}

static NO_LINK: Option<nos_proto::LinkOper> = None;

/// The interface name of each connected prefix of `table` for `show route`:
/// a physical interface's `name` (tag 0) or `name.<tag>`. Loopback, bond and
/// SVI prefixes have none. A prefix addressed twice keeps the first.
fn connected_ifaces(table: &str, interfaces: &[InterfaceStatus]) -> HashMap<IpNet, String> {
    let mut out = HashMap::new();
    for i in interfaces
        .iter()
        .filter(|i| !i.name.starts_with(nos_proto::LOOPBACK_PREFIX))
    {
        for s in i
            .subinterfaces
            .iter()
            .filter(|s| s.routing_table.as_deref() == Some(table))
        {
            let name = if s.tag == 0 {
                i.name.clone()
            } else {
                format!("{}.{}", i.name, s.tag)
            };
            for a in &s.addresses {
                out.entry(a.address.trunc()).or_insert_with(|| name.clone());
            }
        }
    }
    out
}

/// The route source a rule's `from` forwards; `None` for sources not
/// implemented yet (`Ospf`, `Bgp`).
fn redistributable_source(from: RedistributeSource) -> Option<RouteSource> {
    match from {
        RedistributeSource::Static => Some(RouteSource::Static),
        RedistributeSource::Connected => Some(RouteSource::Connected),
        RedistributeSource::Ospf | RedistributeSource::Bgp | RedistributeSource::Vpn => None,
    }
}

/// Whether `entry` is forwarded by a rule of source `from`: IPv6 link-local
/// prefixes are never redistributed.
fn redistributes(entry: &RibEntry, from: RouteSource) -> bool {
    entry.source == from
        && !entry.is_discard()
        && !matches!(entry.prefix, IpNet::V6(p) if p.network().is_unicast_link_local())
}

/// The table's `to bgp` rule with an implemented source.
fn bgp_rule<'a>(cfg: &'a Config, table: &str) -> Option<&'a nos_proto::Redistribute> {
    cfg.routing_tables
        .iter()
        .find(|t| t.name == table)?
        .redistribute
        .iter()
        .find(|r| r.to == RedistributeTarget::Bgp)
        .filter(|r| r.from != RedistributeSource::Bgp)
}

/// Every tag a rule of `table` stamps, plus the default: a candidate carrying
/// one was already redistributed here or on a router sharing the config, and
/// is never redistributed again (#1561). Recomputed from the live config.
fn stamp_set(table: &nos_proto::RoutingTable) -> BTreeSet<u32> {
    table
        .redistribute
        .iter()
        .map(nos_proto::effective_tag)
        .chain([nos_proto::REDISTRIBUTE_TAG_DEFAULT])
        .collect()
}

/// `(prefix, tag, source)` of every `Ospf`/`Bgp` candidate a `from ospf` or
/// `from bgp` rule of the table skips for its stamp (#1561).
type Skipped = BTreeSet<(IpNet, u32, &'static str)>;

fn skipped_candidates(
    cfg: &Config,
    table_name: &str,
    ospf: &[RibEntry],
    bgp: &[RibEntry],
) -> Skipped {
    let Some(table) = cfg.routing_tables.iter().find(|t| t.name == table_name) else {
        return Skipped::new();
    };
    let stamps = stamp_set(table);
    let mut out = Skipped::new();
    for rule in &table.redistribute {
        let (entries, name) = match rule.from {
            RedistributeSource::Ospf => (ospf, "Ospf"),
            RedistributeSource::Bgp => (bgp, "Bgp"),
            _ => continue,
        };
        out.extend(entries.iter().filter_map(|e| {
            e.tag
                .filter(|t| stamps.contains(t))
                .map(|t| (e.prefix, t, name))
        }));
    }
    out
}

/// What the previous resync logged as skipped: a line per new entry, none
/// while it persists, and a gone candidate is forgotten (so it logs again).
// ponytail: one ribd process per table, so a process-wide set is per table.
static LOGGED_SKIPS: std::sync::Mutex<Skipped> = std::sync::Mutex::new(Skipped::new());

fn log_skipped(table: &str, now: Skipped) {
    let mut logged = LOGGED_SKIPS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (prefix, tag, source) in now.difference(&logged) {
        info!(table = %table, %prefix, tag, source = %source, evt_key = format!("table={table} prefix={prefix} tag={tag} source={source}"), evt = "skipped-already-redistributed-route", "skipped already-redistributed route");
    }
    *logged = now;
}

/// Computes the `bgp_client::RedistributeTarget` to publish for `table`,
/// given the just-fetched `cfg` and this resync's freshly recomputed best
/// routes (`new_rib.best_routes()`). Pure and unit-tested directly.
///
/// Redistribution forwards every `RouteSource::Static` entry, v4 and v6
/// alike (nos-bgp negotiates MP-BGP per peer independently), only when
/// `table.redistribute` holds a `from Static to Bgp` rule (other rules, for
/// OSPF/OSPFv3, feed their own targets independently).
fn compute_redistribute_target(
    cfg: &Config,
    table_name: &str,
    routes: &HashMap<IpNet, RibEntry>,
    ospf: &[RibEntry],
    vpn: Vec<RedistributedRoute>,
) -> bgp_client::RedistributeTarget {
    let Some(table) = cfg.routing_tables.iter().find(|t| t.name == table_name) else {
        return bgp_client::RedistributeTarget::default();
    };

    let redistributed = match bgp_rule(cfg, table_name) {
        // Every OSPF candidate, stamped with the rule's tag (local to
        // nos-bgpd, never on the wire). One route per prefix.
        Some(rule) if rule.from == RedistributeSource::Ospf => {
            let tag = Some(nos_proto::effective_tag(rule));
            let stamps = stamp_set(table);
            let mut by_prefix = HashMap::new();
            for entry in ospf
                .iter()
                .filter(|e| redistributes(e, RouteSource::Ospf))
                .filter(|e| !e.tag.is_some_and(|t| stamps.contains(&t)))
            {
                if let Some(hop) = entry.next_hops.first() {
                    by_prefix.entry(entry.prefix).or_insert(RedistributedRoute {
                        attrs: None,
                        tag,
                        prefix: entry.prefix,
                        gateway: hop.gateway,
                    });
                }
            }
            by_prefix.into_values().collect()
        }
        // Every VPN candidate with the CE's attributes (#2072), winner or
        // not: `nos-bgpd` compares it with its own routes, so the outcome
        // does not hang on which one came first.
        Some(rule) if rule.from == RedistributeSource::Vpn => vpn
            .into_iter()
            .map(|r| RedistributedRoute { tag: rule.tag, ..r })
            .collect(),
        Some(rule) => {
            let from = redistributable_source(rule.from).expect("bgp_rule filtered");
            routes
                .values()
                .filter(|entry| redistributes(entry, from))
                .map(|entry| RedistributedRoute {
                    attrs: None,
                    tag: rule.tag,
                    prefix: entry.prefix,
                    gateway: entry.next_hops[0].gateway,
                })
                .collect()
        }
        None => Vec::new(),
    };

    bgp_client::RedistributeTarget {
        bgp_instance: table.bgp_instance.clone(),
        routes: redistributed,
        version: 0,
    }
}

/// One IGP redistribution feed: the rule target it serves (`Ospf`, `Ospfv3` or
/// `Isis`) and its `ospf_client` task.
/// The VPN export channel and the label registry (`--table-registry-path`).
pub type VpnFeed = (watch::Sender<VpnTarget>, PathBuf);

pub type OspfFeed = (
    RedistributeTarget,
    watch::Sender<Vec<ospf_client::RedistributeTarget>>,
);

/// The OSPF-redistribution analogue of `compute_redistribute_target` — same
/// shape, matching `to` (`Ospf` or `Ospfv3`) instead of `to: Bgp` and
/// populating `ospf_client::RedistributeTarget` with the table's
/// `ospf_instance` or `ospfv3_instance`. `OSPFv3` gets the IPv6 routes only.
///
/// One target per claimed instance: `OSPFv3` may claim several, each fed by
/// the rule naming it, else by the unset (`instance: None`) rule; an instance
/// with no matching rule gets no routes (so it withdraws).
fn compute_redistribute_targets_ospf(
    cfg: &Config,
    table_name: &str,
    routes: &HashMap<IpNet, RibEntry>,
    bgp: &[RibEntry],
    to: RedistributeTarget,
) -> Vec<ospf_client::RedistributeTarget> {
    let Some(table) = cfg.routing_tables.iter().find(|t| t.name == table_name) else {
        return Vec::new();
    };
    let v3 = to == RedistributeTarget::Ospfv3;
    let instances: Vec<String> = match to {
        RedistributeTarget::Ospfv3 => table.ospfv3_instances.clone(),
        RedistributeTarget::Isis => table.isis_instance.iter().cloned().collect(),
        _ => table.ospf_instance.iter().cloned().collect(),
    };
    let rule = |r: &&nos_proto::Redistribute| {
        r.to == to
            && (r.from == RedistributeSource::Bgp || redistributable_source(r.from).is_some())
    };
    let stamps = stamp_set(table);
    instances
        .into_iter()
        .map(|name| {
            let rule = table
                .redistribute
                .iter()
                .filter(rule)
                .find(|r| r.instance.is_none() || r.instance.as_ref() == Some(&name));
            let redistributed = match rule {
                // Peer-learned BGP best routes, stamped (it becomes the LSA
                // tag), unless already stamped themselves. One per prefix.
                Some(r) if r.from == RedistributeSource::Bgp => {
                    let tag = Some(nos_proto::effective_tag(r));
                    let mut by_prefix = HashMap::new();
                    for e in bgp
                        .iter()
                        .filter(|e| redistributes(e, RouteSource::Bgp))
                        .filter(|e| !v3 || matches!(e.prefix, IpNet::V6(_)))
                        .filter(|e| !e.tag.is_some_and(|t| stamps.contains(&t)))
                    {
                        if let Some(hop) = e.next_hops.first() {
                            by_prefix.entry(e.prefix).or_insert(RedistributedRoute {
                                attrs: None,
                                tag,
                                prefix: e.prefix,
                                gateway: hop.gateway,
                            });
                        }
                    }
                    by_prefix.into_values().collect()
                }
                Some(r) => {
                    let from = redistributable_source(r.from).expect("rule filtered");
                    routes
                        .values()
                        .filter(|entry| redistributes(entry, from))
                        .filter(|entry| !v3 || matches!(entry.prefix, IpNet::V6(_)))
                        .map(|entry| RedistributedRoute {
                            attrs: None,
                            tag: r.tag,
                            prefix: entry.prefix,
                            gateway: entry.next_hops[0].gateway,
                        })
                        .collect()
                }
                None => Vec::new(),
            };
            ospf_client::RedistributeTarget {
                instance: Some(name),
                routes: redistributed,
            }
        })
        .collect()
}

/// Test convenience: the first target, or the idle default.
#[cfg(test)]
fn compute_redistribute_target_ospf(
    cfg: &Config,
    table_name: &str,
    routes: &HashMap<IpNet, RibEntry>,
    to: RedistributeTarget,
) -> ospf_client::RedistributeTarget {
    compute_redistribute_targets_ospf(cfg, table_name, routes, &[], to)
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Local copy of `nos-watchdog::supervisor::wait_or_shutdown` — not
/// imported, per the star-dependency rule.
async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = sleep(delay) => false,
        _ = shutdown.changed() => *shutdown.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use nos_proto::Redistribute;
    use nos_proto::RoutingTable;

    fn cfg_with_table(table: RoutingTable) -> Config {
        Config {
            routing_tables: vec![table],
            ..Default::default()
        }
    }

    fn static_entry(prefix: &str, gateway: &str) -> RibEntry {
        RibEntry {
            prefix: prefix.parse().unwrap(),
            next_hops: vec![(gateway.parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        }
    }

    fn addrs(list: &[&str]) -> Vec<nos_proto::InterfaceAddress> {
        list.iter()
            .map(|a| nos_proto::InterfaceAddress {
                address: a.parse().unwrap(),
                label: None,
            })
            .collect()
    }

    fn iface(
        name: &str,
        flat: (&[&str], Option<&str>),
        subs: &[(u16, &[&str], Option<&str>)],
    ) -> InterfaceStatus {
        InterfaceStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: name.into(),
            addresses: addrs(flat.0),
            routing_table: flat.1.map(String::from),
            switching_profile: None,
            port_aggregate: None,
            mtu: 1500,
            subinterfaces: subs
                .iter()
                .map(|(tag, a, rt)| nos_proto::SubinterfaceStatus {
                    dhcp_leases: Vec::new(),
                    description: None,
                    shutdown: false,
                    mtu: 1500,
                    tag: *tag,
                    addresses: addrs(a),
                    routing_table: rt.map(String::from),
                    link_local_address: None,
                    link: None,
                })
                .collect(),
            link_local_address: None,
            err_disabled: false,
            speed_mbps: None,
            link: None,
        }
    }

    fn domain(name: &str, a: &[&str], rt: Option<&str>) -> BroadcastDomainStatus {
        BroadcastDomainStatus {
            name: name.into(),
            addresses: addrs(a),
            routing_table: rt.map(String::from),
            link_local_address: None,
            bridge_name: None,
            mtu: None,
            speed_mbps: None,
        }
    }

    /// #2072: `from vpn` offers the VPN candidates as given, with the tag.
    #[test]
    fn from_vpn_takes_the_offered_routes() {
        let cfg = cfg_with_table(RoutingTable {
            name: "rt1".into(),
            bgp_instance: Some("ce".into()),
            redistribute: vec![Redistribute {
                from: RedistributeSource::Vpn,
                to: RedistributeTarget::Bgp,
                tag: Some(9),
                ..Default::default()
            }],
            ..Default::default()
        });
        let r = RedistributedRoute {
            prefix: "10.1.0.0/24".parse().unwrap(),
            gateway: "10.0.0.2".parse().unwrap(),
            tag: None,
            attrs: Some(Box::default()),
        };
        let t = compute_redistribute_target(&cfg, "rt1", &HashMap::new(), &[], vec![r.clone()]);
        assert_eq!(t.routes, [RedistributedRoute { tag: Some(9), ..r }]);
    }

    #[test]
    fn connected_entries_cover_loopback_subinterface_bond_and_svi_addresses_of_this_table() {
        let interfaces = vec![
            iface("loopback-rt1", (&["203.0.113.1/32"], Some("rt1")), &[]),
            iface(
                "eth0",
                (&[], None),
                &[
                    (0, &["10.50.0.2/24"], Some("rt1")),
                    (300, &["192.0.2.1/24", "2001:db8::1/64"], Some("rt1")),
                    (301, &["10.99.0.1/24"], Some("rt2")),
                ],
            ),
            iface("loopback-rt2", (&["203.0.113.2/32"], Some("rt2")), &[]),
        ];
        let domains = vec![
            domain("bd-svi", &["203.0.113.65/28"], Some("rt1")),
            domain("bd-other", &["203.0.113.81/28"], Some("rt2")),
        ];
        let aggregates = vec![nos_proto::PortAggregateStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: "bond1".into(),
            mode: nos_proto::PortAggregateMode::Xor,
            switching_profile: None,
            mtu: 1500,
            subinterfaces: iface(
                "bond1",
                (&[], None),
                &[
                    (0, &["198.51.100.1/29"], Some("rt1")),
                    (10, &["198.51.100.9/29"], Some("rt2")),
                ],
            )
            .subinterfaces,
            link_local_address: None,
            bond_name: None,
            err_disabled: false,
            steering: Vec::new(),
            speed_mbps: None,
            link: None,
            derived_esi: None,
        }];
        let mut got: Vec<(String, String)> =
            connected_entries("rt1", &interfaces, &aggregates, &domains)
                .0
                .into_iter()
                .map(|e| {
                    assert_eq!(e.source, RouteSource::Connected);
                    (e.prefix.to_string(), e.next_hops[0].gateway.to_string())
                })
                .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("10.50.0.0/24".into(), "10.50.0.2".into()),
                ("192.0.2.0/24".into(), "192.0.2.1".into()),
                ("198.51.100.0/29".into(), "198.51.100.1".into()),
                ("2001:db8::/64".into(), "2001:db8::1".into()),
                ("203.0.113.1/32".into(), "203.0.113.1".into()),
                ("203.0.113.64/28".into(), "203.0.113.65".into()),
            ]
        );
    }

    fn down() -> nos_proto::LinkOper {
        nos_proto::LinkOper {
            admin_up: true,
            oper_up: false,
            down_reason: Some("no-carrier".into()),
            last_change_secs: None,
            counters: None,
        }
    }

    fn up() -> nos_proto::LinkOper {
        nos_proto::LinkOper {
            oper_up: true,
            down_reason: None,
            ..down()
        }
    }

    #[test]
    fn connected_entries_drop_a_down_link_and_report_its_prefix() {
        let mut lo = iface("loopback-rt1", (&["203.0.113.1/32"], Some("rt1")), &[]);
        lo.link = Some(down());
        let mut eth = iface(
            "eth0",
            (&[], None),
            &[
                (0, &["10.50.0.2/24"], Some("rt1")),
                (300, &["192.0.2.1/24"], Some("rt1")),
            ],
        );
        eth.subinterfaces[1].link = Some(down()); // only tag 300 is down
        let mut bond = iface(
            "bond1",
            (&[], None),
            &[(0, &["198.51.100.1/29"], Some("rt1"))],
        );
        bond.subinterfaces[0].link = Some(down());
        let aggregates = vec![nos_proto::PortAggregateStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: "bond1".into(),
            mode: nos_proto::PortAggregateMode::Xor,
            switching_profile: None,
            mtu: 1500,
            subinterfaces: bond.subinterfaces,
            link_local_address: None,
            bond_name: None,
            err_disabled: false,
            steering: Vec::new(),
            speed_mbps: None,
            link: None,
            derived_esi: None,
        }];
        let (entries, down) = connected_entries("rt1", &[lo, eth], &aggregates, &[]);
        let kept: Vec<String> = entries.iter().map(|e| e.prefix.to_string()).collect();
        assert_eq!(kept, ["10.50.0.0/24"]);
        let mut d: Vec<String> = down.iter().map(ToString::to_string).collect();
        d.sort();
        assert_eq!(d, ["192.0.2.0/24", "198.51.100.0/29", "203.0.113.1/32"]);
    }

    #[test]
    fn connected_entries_keep_an_up_loopback_prefix() {
        let mut lo = iface("loopback-rt1", (&["203.0.113.1/32"], Some("rt1")), &[]);
        lo.link = Some(up());
        let (entries, down) = connected_entries("rt1", &[lo], &[], &[]);
        assert_eq!(entries.len(), 1);
        assert!(down.is_empty());
    }

    #[test]
    fn connected_entries_keep_a_prefix_an_up_address_still_covers() {
        let mut a = iface("eth0", (&[], None), &[(0, &["10.0.0.1/24"], Some("rt1"))]);
        a.subinterfaces[0].link = Some(down());
        let b = iface("eth1", (&[], None), &[(0, &["10.0.0.2/24"], Some("rt1"))]);
        let (entries, down) = connected_entries("rt1", &[a, b], &[], &[]);
        assert_eq!(entries.len(), 1);
        assert!(down.is_empty());
    }

    #[test]
    fn log_connected_changes_runs_for_both_directions() {
        let p: IpNet = "10.0.0.0/24".parse().unwrap();
        let some: HashSet<IpNet> = [p].into();
        let ifaces = HashMap::from([(p, "eth1".to_string())]);
        log_connected_changes("rt1", &HashSet::new(), &some, &ifaces);
        log_connected_changes("rt1", &some, &HashSet::new(), &HashMap::new());
    }

    #[test]
    fn connected_entries_keep_first_address_for_a_prefix_seen_twice() {
        let interfaces = vec![iface(
            "eth0",
            (&[], None),
            &[(0, &["10.0.0.1/24", "10.0.0.2/24"], Some("rt1"))],
        )];
        let got = connected_entries("rt1", &interfaces, &[], &[]).0;
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0].next_hops[0].gateway,
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn remote_lfa_follows_the_tables_ospf_instance() {
        let mut cfg = cfg_with_table(RoutingTable {
            name: "rt1".into(),
            ospf_instance: Some("o1".into()),
            ..Default::default()
        });
        cfg.ospf_instances.push(nos_proto::OspfInstance {
            name: "o1".into(),
            ..Default::default()
        });
        assert!(!remote_lfa(&cfg, "rt1"));
        cfg.ospf_instances[0].remote_lfa = true;
        assert!(remote_lfa(&cfg, "rt1"));
        assert!(!remote_lfa(&cfg, "rt2"));
    }

    #[test]
    fn remote_lfa_follows_the_tables_isis_instance_without_sr() {
        let mut cfg = cfg_with_table(RoutingTable {
            name: "rt1".into(),
            isis_instance: Some("i1".into()),
            ..Default::default()
        });
        cfg.isis_instances.push(nos_proto::IsisInstance {
            name: "i1".into(),
            ..Default::default()
        });
        assert!(!remote_lfa(&cfg, "rt1"));
        cfg.isis_instances[0].remote_lfa = true;
        assert!(remote_lfa(&cfg, "rt1"), "IP-in-IP repair path");
        cfg.isis_instances[0].segment_routing.enabled = true;
        assert!(!remote_lfa(&cfg, "rt1"), "SR repair path needs no device");
    }

    #[test]
    fn table_not_found_publishes_idle_target() {
        let cfg = Config::default();
        let target = compute_redistribute_target(&cfg, "rt1", &HashMap::new(), &[], vec![]);
        assert_eq!(target, bgp_client::RedistributeTarget::default());
    }

    #[test]
    fn no_redistribute_rule_publishes_bgp_instance_with_empty_routes() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: None,
            isis_instance: None,
            static_routing_instance: None,
            redistribute: Vec::new(),
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let entry = static_entry("10.0.0.0/24", "10.0.0.1");
        routes.insert(entry.prefix, entry);

        let target = compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![]);
        assert_eq!(target.bgp_instance.as_deref(), Some("bgp1"));
        assert_eq!(target.routes, [] as [nos_proto::RedistributedRoute; 0]);
    }

    #[test]
    fn active_rule_redistributes_static_ipv4_routes() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: None,
            isis_instance: None,
            static_routing_instance: None,
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Bgp,
                policy: None,
                metric: None,
                metric_type: None,
            }],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let entry = static_entry("10.0.0.0/24", "10.0.0.1");
        routes.insert(entry.prefix, entry);

        let target = compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![]);
        assert_eq!(target.bgp_instance.as_deref(), Some("bgp1"));
        assert_eq!(target.routes.len(), 1);
        assert_eq!(target.routes[0].prefix, "10.0.0.0/24".parse().unwrap());
        assert_eq!(
            target.routes[0].gateway,
            "10.0.0.1".parse::<std::net::Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn active_rule_skips_bgp_sourced_routes() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: None,
            isis_instance: None,
            static_routing_instance: None,
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Bgp,
                policy: None,
                metric: None,
                metric_type: None,
            }],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        routes.insert(
            prefix,
            RibEntry {
                prefix,
                next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
                source: RouteSource::Bgp,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: std::collections::BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: std::collections::BTreeMap::new(),
                class: None,
            },
        );

        let target = compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![]);
        assert_eq!(target.routes, [] as [nos_proto::RedistributedRoute; 0]);
    }

    #[test]
    fn active_rule_redistributes_static_ipv6_routes_too() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: None,
            isis_instance: None,
            static_routing_instance: None,
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Bgp,
                policy: None,
                metric: None,
                metric_type: None,
            }],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let entry = RibEntry {
            prefix: "2001:db8::/32".parse().unwrap(),
            next_hops: vec![("2001:db8::1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        };
        routes.insert(entry.prefix, entry);

        let target = compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![]);
        assert_eq!(
            target.routes,
            vec![nos_proto::RedistributedRoute {
                attrs: None,
                tag: None,
                prefix: "2001:db8::/32".parse().unwrap(),
                gateway: "2001:db8::1".parse().unwrap(),
            }]
        );
    }

    #[test]
    fn a_blackhole_static_is_not_redistributed() {
        let table = RoutingTable {
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Bgp,
                policy: None,
                metric: None,
                metric_type: None,
            }],
            ..Default::default()
        };
        let cfg = cfg_with_table(table);
        let mut hole = static_entry("10.7.0.0/24", "10.0.0.1");
        hole.next_hops.clear();
        let live = static_entry("10.8.0.0/24", "10.0.0.1");
        let routes = HashMap::from([(hole.prefix, hole), (live.prefix, live)]);
        let target = compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![]);
        assert_eq!(target.routes.len(), 1);
        assert_eq!(target.routes[0].prefix.to_string(), "10.8.0.0/24");
    }

    #[test]
    fn ospf_table_not_found_publishes_idle_target() {
        let cfg = Config::default();
        let target = compute_redistribute_target_ospf(
            &cfg,
            "rt1",
            &HashMap::new(),
            RedistributeTarget::Ospf,
        );
        assert_eq!(target, ospf_client::RedistributeTarget::default());
    }

    #[test]
    fn ospf_no_redistribute_rule_publishes_ospf_instance_with_empty_routes() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            isis_instance: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: None,
            ospf_instance: Some("ospf1".into()),
            static_routing_instance: None,
            redistribute: Vec::new(),
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let entry = static_entry("10.0.0.0/24", "10.0.0.1");
        routes.insert(entry.prefix, entry);

        let target =
            compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospf);
        assert_eq!(target.instance.as_deref(), Some("ospf1"));
        assert_eq!(target.routes, [] as [nos_proto::RedistributedRoute; 0]);
    }

    #[test]
    fn ospf_active_rule_redistributes_static_ipv4_routes() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            isis_instance: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: None,
            ospf_instance: Some("ospf1".into()),
            static_routing_instance: None,
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Ospf,
                policy: None,
                metric: None,
                metric_type: None,
            }],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let entry = static_entry("10.0.0.0/24", "10.0.0.1");
        routes.insert(entry.prefix, entry);

        let target =
            compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospf);
        assert_eq!(target.instance.as_deref(), Some("ospf1"));
        assert_eq!(target.routes.len(), 1);
        assert_eq!(target.routes[0].prefix, "10.0.0.0/24".parse().unwrap());
    }

    #[test]
    fn rules_for_every_target_feed_independently() {
        let rule = |to| Redistribute {
            tag: None,
            instance: None,
            from: RedistributeSource::Static,
            to,
            policy: None,
            metric: None,
            metric_type: None,
        };
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            isis_instance: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: vec!["o3".into()],
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: Some("ospf1".into()),
            static_routing_instance: None,
            redistribute: vec![
                rule(RedistributeTarget::Bgp),
                rule(RedistributeTarget::Ospf),
                rule(RedistributeTarget::Ospfv3),
            ],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        for (p, gw) in [
            ("10.0.0.0/24", "10.0.0.1"),
            ("2001:db8::/48", "2001:db8::1"),
        ] {
            let e = static_entry(p, gw);
            routes.insert(e.prefix, e);
        }
        assert_eq!(
            compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![])
                .routes
                .len(),
            2
        );
        let ospf = compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospf);
        assert_eq!(ospf.routes.len(), 2);
        let v3 = compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospfv3);
        assert_eq!(v3.routes.len(), 1);
    }

    #[test]
    fn ospf_active_rule_skips_bgp_sourced_routes() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            isis_instance: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: None,
            ospf_instance: Some("ospf1".into()),
            static_routing_instance: None,
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Ospf,
                policy: None,
                metric: None,
                metric_type: None,
            }],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
        routes.insert(
            prefix,
            RibEntry {
                prefix,
                next_hops: vec![("10.0.0.9".parse().unwrap(), None).into()],
                source: RouteSource::Bgp,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: std::collections::BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: std::collections::BTreeMap::new(),
                class: None,
            },
        );

        let target =
            compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospf);
        assert_eq!(target.routes, [] as [nos_proto::RedistributedRoute; 0]);
    }

    #[test]
    fn connected_rule_forwards_connected_only_without_link_local() {
        let mut table = RoutingTable {
            ospfv3_instances: vec!["v3".into()],
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: Some("ospf1".into()),
            ..Default::default()
        };
        let rule = |to| Redistribute {
            from: RedistributeSource::Connected,
            to,
            ..Default::default()
        };
        table.redistribute = vec![
            rule(RedistributeTarget::Bgp),
            rule(RedistributeTarget::Ospf),
            rule(RedistributeTarget::Ospfv3),
        ];
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        for p in ["10.0.0.0/24", "1.1.1.1/32", "2001:db8::1/128", "fe80::/64"] {
            let mut e = static_entry(p, "10.0.0.1");
            e.source = RouteSource::Connected;
            routes.insert(e.prefix, e);
        }
        let st = static_entry("192.0.2.0/24", "10.0.0.1");
        routes.insert(st.prefix, st);
        let prefixes = |mut r: Vec<RedistributedRoute>| {
            r.sort_by_key(|x| x.prefix);
            r.into_iter()
                .map(|x| x.prefix.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            prefixes(compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![]).routes),
            ["1.1.1.1/32", "10.0.0.0/24", "2001:db8::1/128"]
        );
        let ospf = compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospf);
        assert_eq!(ospf.routes.len(), 3);
        let v3 = compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospfv3);
        assert_eq!(prefixes(v3.routes), ["2001:db8::1/128"]);
    }

    #[test]
    fn ospf_rule_stamps_every_ospf_candidate_only() {
        let rt = |tag| RoutingTable {
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: Some("ospf1".into()),
            redistribute: vec![Redistribute {
                from: RedistributeSource::Ospf,
                to: RedistributeTarget::Bgp,
                tag,
                ..Default::default()
            }],
            ..Default::default()
        };
        let cfg = cfg_with_table(rt(None));
        let ospf_entry = |p: &str| {
            let mut e = static_entry(p, "10.0.0.1");
            e.source = RouteSource::Ospf;
            e
        };
        // A Static winner for the prefix does not hide the OSPF loser.
        let mut routes = HashMap::new();
        let st = static_entry("10.1.0.0/24", "10.0.0.1");
        routes.insert(st.prefix, st);
        let ospf = [ospf_entry("10.1.0.0/24"), ospf_entry("2001:db8::/64")];
        let t = compute_redistribute_target(&cfg, "rt1", &routes, &ospf, vec![]);
        assert_eq!(t.routes.len(), 2);
        assert!(t.routes.iter().all(|r| r.tag == Some(0x4E4F_5300)));
        let t = compute_redistribute_target(
            &cfg_with_table(rt(Some(7))),
            "rt1",
            &routes,
            &ospf,
            vec![],
        );
        assert!(t.routes.iter().all(|r| r.tag == Some(7)));
        // No OSPF routes: nothing; the static is not forwarded by an ospf rule.
        let none = compute_redistribute_target(&cfg, "rt1", &routes, &[], vec![]);
        assert_eq!(none.routes, [] as [RedistributedRoute; 0]);
    }

    fn rule(from: RedistributeSource, to: RedistributeTarget, tag: Option<u32>) -> Redistribute {
        Redistribute {
            from,
            to,
            tag,
            ..Default::default()
        }
    }

    fn table_with(rules: Vec<Redistribute>) -> RoutingTable {
        RoutingTable {
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: Some("ospf1".into()),
            ospfv3_instances: vec!["v3".into()],
            redistribute: rules,
            ..Default::default()
        }
    }

    fn entry_from(prefix: &str, source: RouteSource, tag: Option<u32>) -> RibEntry {
        let mut e = static_entry(prefix, "10.0.0.1");
        e.source = source;
        e.tag = tag;
        e
    }

    const DEF: u32 = nos_proto::REDISTRIBUTE_TAG_DEFAULT;

    #[test]
    fn stamp_set_is_every_rule_tag_plus_default() {
        use RedistributeSource as S;
        use RedistributeTarget as T;
        let t = table_with(vec![rule(S::Static, T::Bgp, None)]);
        // A `static` rule without a tag stamps the default; no rule: default.
        assert_eq!(stamp_set(&t), BTreeSet::from([DEF]));
        assert_eq!(stamp_set(&table_with(vec![])), BTreeSet::from([DEF]));
        let t = table_with(vec![
            rule(S::Bgp, T::Ospf, Some(7)),
            rule(S::Ospf, T::Bgp, Some(9)),
        ]);
        assert_eq!(stamp_set(&t), BTreeSet::from([7, 9, DEF]));
    }

    #[test]
    fn bgp_to_ospf_stamps_and_skips_stamped_candidates() {
        use RedistributeSource as S;
        use RedistributeTarget as T;
        let bgp = [
            entry_from("10.1.0.0/24", RouteSource::Bgp, None),
            entry_from("10.2.0.0/24", RouteSource::Bgp, Some(DEF)),
            entry_from("10.3.0.0/24", RouteSource::Bgp, Some(5)),
            entry_from("2001:db8::/64", RouteSource::Bgp, None),
            // A static candidate is not a BGP one.
            entry_from("10.4.0.0/24", RouteSource::Static, None),
        ];
        let cfg = cfg_with_table(table_with(vec![rule(S::Bgp, T::Ospf, None)]));
        let t = compute_redistribute_targets_ospf(&cfg, "rt1", &HashMap::new(), &bgp, T::Ospf);
        let mut got: Vec<_> = t[0]
            .routes
            .iter()
            .map(|r| (r.prefix.to_string(), r.tag))
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                ("10.1.0.0/24".to_string(), Some(DEF)),
                ("10.3.0.0/24".to_string(), Some(DEF)),
                ("2001:db8::/64".to_string(), Some(DEF)),
            ]
        );
        // A custom tag joins the set (and replaces the default stamp).
        let cfg = cfg_with_table(table_with(vec![rule(S::Bgp, T::Ospf, Some(5))]));
        let t = compute_redistribute_targets_ospf(&cfg, "rt1", &HashMap::new(), &bgp, T::Ospf);
        let mut got: Vec<_> = t[0].routes.iter().map(|r| r.prefix.to_string()).collect();
        got.sort();
        assert_eq!(got, ["10.1.0.0/24", "2001:db8::/64"]);
        assert!(t[0].routes.iter().all(|r| r.tag == Some(5)));
        // `to ospfv3` keeps IPv6 only.
        let cfg = cfg_with_table(table_with(vec![rule(S::Bgp, T::Ospfv3, None)]));
        let t = compute_redistribute_targets_ospf(&cfg, "rt1", &HashMap::new(), &bgp, T::Ospfv3);
        assert_eq!(t[0].routes.len(), 1);
        assert_eq!(t[0].routes[0].prefix.to_string(), "2001:db8::/64");
    }

    #[test]
    fn ospf_to_bgp_skips_stamped_candidates() {
        use RedistributeSource as S;
        use RedistributeTarget as T;
        let ospf = [
            entry_from("10.1.0.0/24", RouteSource::Ospf, None),
            entry_from("10.2.0.0/24", RouteSource::Ospf, Some(DEF)),
            entry_from("10.3.0.0/24", RouteSource::Ospf, Some(5)),
        ];
        let cfg = cfg_with_table(table_with(vec![rule(S::Ospf, T::Bgp, Some(5))]));
        let t = compute_redistribute_target(&cfg, "rt1", &HashMap::new(), &ospf, vec![]);
        let got: Vec<_> = t.routes.iter().map(|r| r.prefix.to_string()).collect();
        assert_eq!(got, ["10.1.0.0/24"]);
        let skipped = skipped_candidates(&cfg, "rt1", &ospf, &[]);
        assert_eq!(
            skipped,
            BTreeSet::from([
                ("10.2.0.0/24".parse().unwrap(), DEF, "Ospf"),
                ("10.3.0.0/24".parse().unwrap(), 5, "Ospf"),
            ])
        );
        // No Ospf/Bgp-source rule: nothing skipped, nothing filtered.
        let cfg = cfg_with_table(table_with(vec![rule(S::Static, T::Bgp, None)]));
        assert!(skipped_candidates(&cfg, "rt1", &ospf, &ospf).is_empty());
    }

    #[test]
    fn explicit_static_tag_stamps_the_redistributed_route() {
        use RedistributeSource as S;
        use RedistributeTarget as T;
        let routes = HashMap::from([(
            "10.9.0.0/24".parse().unwrap(),
            static_entry("10.9.0.0/24", "10.0.0.1"),
        )]);
        for (tag, want) in [(None, None), (Some(DEF), Some(DEF))] {
            let cfg = cfg_with_table(table_with(vec![rule(S::Static, T::Ospf, tag)]));
            let t = compute_redistribute_targets_ospf(&cfg, "rt1", &routes, &[], T::Ospf);
            assert_eq!(t[0].routes[0].tag, want);
        }
    }

    #[test]
    fn ospfv3_rule_redistributes_static_ipv6_routes_only() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            isis_instance: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: vec!["v3".into()],
            name: "rt1".into(),
            bgp_instance: None,
            ospf_instance: Some("ospf1".into()),
            static_routing_instance: None,
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Ospfv3,
                policy: None,
                metric: None,
                metric_type: None,
            }],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        for entry in [
            static_entry("10.0.0.0/24", "10.0.0.1"),
            static_entry("2001:db8:e::/48", "2001:db8::1"),
        ] {
            routes.insert(entry.prefix, entry);
        }

        let v3 = compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospfv3);
        assert_eq!(v3.instance.as_deref(), Some("v3"));
        assert_eq!(v3.routes.len(), 1);
        assert_eq!(v3.routes[0].prefix, "2001:db8:e::/48".parse().unwrap());
        // The OSPFv2 feed of the same table carries nothing.
        let v2 = compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospf);
        assert_eq!(v2.instance.as_deref(), Some("ospf1"));
        assert_eq!(v2.routes, [] as [nos_proto::RedistributedRoute; 0]);
    }

    #[test]
    fn ospf_rule_does_not_redistribute_when_target_is_bgp() {
        let table = RoutingTable {
            segment_routing: nos_proto::schema::TableSegmentRouting::default(),
            srv6_locators: Vec::new(),
            import_routes: Vec::new(),
            multicast_routing: nos_proto::MulticastRouting::default(),
            description: None,
            isis_instance: None,
            distance: nos_proto::RoutingTableDistance::default(),
            rest_api: None,
            ssh_server: None,
            gnmi_api: None,
            evpn: nos_proto::RoutingTableEvpn::default(),
            vpn: nos_proto::RoutingTableVpn::default(),
            ospfv3_instances: Vec::new(),
            name: "rt1".into(),
            bgp_instance: Some("bgp1".into()),
            ospf_instance: Some("ospf1".into()),
            static_routing_instance: None,
            redistribute: vec![Redistribute {
                tag: None,
                instance: None,
                from: RedistributeSource::Static,
                to: RedistributeTarget::Bgp,
                policy: None,
                metric: None,
                metric_type: None,
            }],
        };
        let cfg = cfg_with_table(table);
        let mut routes = HashMap::new();
        let entry = static_entry("10.0.0.0/24", "10.0.0.1");
        routes.insert(entry.prefix, entry);

        let target =
            compute_redistribute_target_ospf(&cfg, "rt1", &routes, RedistributeTarget::Ospf);
        assert_eq!(target.routes, [] as [nos_proto::RedistributedRoute; 0]);
    }

    #[test]
    fn ospfv3_feed_is_per_claimed_instance_with_named_rule_override() {
        let rule = |instance: Option<&str>| Redistribute {
            tag: None,
            instance: instance.map(str::to_string),
            from: RedistributeSource::Static,
            to: RedistributeTarget::Ospfv3,
            policy: None,
            metric: None,
            metric_type: None,
        };
        let mut table = RoutingTable {
            name: "rt1".into(),
            ospfv3_instances: vec!["a".into(), "b".into(), "c".into()],
            ..Default::default()
        };
        let mut routes = HashMap::new();
        let e = static_entry("2001:db8:e::/48", "2001:db8::1");
        routes.insert(e.prefix, e);
        let feed = |table: &RoutingTable| {
            compute_redistribute_targets_ospf(
                &cfg_with_table(table.clone()),
                "rt1",
                &routes,
                &[],
                RedistributeTarget::Ospfv3,
            )
            .into_iter()
            .map(|t| (t.instance.unwrap(), t.routes.len()))
            .collect::<Vec<_>>()
        };
        // No rule: every instance is told to withdraw (empty routes).
        assert_eq!(
            feed(&table),
            [("a".into(), 0), ("b".into(), 0), ("c".into(), 0)]
        );
        // The unset rule feeds all of them.
        table.redistribute = vec![rule(None)];
        assert_eq!(
            feed(&table),
            [("a".into(), 1), ("b".into(), 1), ("c".into(), 1)]
        );
        // Only a named rule: just that instance is fed.
        table.redistribute = vec![rule(Some("b"))];
        assert_eq!(
            feed(&table),
            [("a".into(), 0), ("b".into(), 1), ("c".into(), 0)]
        );
        // An instance dropped from the table leaves the feed set.
        table.ospfv3_instances.retain(|i| i != "b");
        assert_eq!(feed(&table), [("a".into(), 0), ("c".into(), 0)]);
    }
}

#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod resync_tests;
