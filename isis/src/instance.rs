//! The instance-level task: every tick it ages the LSDBs, regenerates our
//! LSPs when what they depend on changed, runs the SPF after its hold-down and
//! publishes the routes for `rib_push_client`. Circuit tasks feed the engine
//! through `EngineHandle`; this task reads the circuits' state from `Shared`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nos_daemon::stamp_client::LinkDelays;
use nos_daemon::topology::TopologyFeed;
use nos_proto::schema::IsisRestartMode;
use nos_proto::IsisLevel;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::restart::{unix_now, write_marker, Marker, Step};
use crate::rib_push_client::RibState;

use crate::circuit::{BfdWants, Shared};
use crate::engine::Engine;
use crate::lsdb::Timers;
use crate::originate::{idx, AdjInfo, CircuitInfo, OwnInfo, DEFAULT_LSP_SIZE};
use nos_proto::IsisAdjState;

/// How often the task wakes.
const TICK: Duration = Duration::from_millis(100);
/// How often it re-checks the refresh timer.
const REFRESH_CHECK: Duration = Duration::from_secs(1);

/// The engine and the way to wake the circuit tasks.
#[derive(Debug)]
pub struct EngineHandle {
    engine: Mutex<Engine>,
    wake: watch::Sender<u64>,
}

impl EngineHandle {
    /// A handle around a fresh engine.
    #[must_use]
    pub fn new(timers: Timers) -> Arc<Self> {
        Arc::new(Self {
            engine: Mutex::new(Engine::new(timers)),
            wake: watch::channel(0).0,
        })
    }

    /// Locks the engine.
    ///
    /// # Panics
    /// When a thread panicked while holding the lock.
    pub fn lock(&self) -> MutexGuard<'_, Engine> {
        self.engine.lock().unwrap()
    }

    /// Wakes every circuit task: there may be something to send.
    pub fn kick(&self) {
        self.wake.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// A receiver that changes on every `kick`.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.wake.subscribe()
    }
}

/// Everything the daemon's tasks share.
#[derive(Debug, Clone)]
pub struct Instance {
    /// The circuits.
    pub shared: Shared,
    /// The link-state engine.
    pub engine: Arc<EngineHandle>,
    /// The SPF routes and the ILM, for the RIB push; `None` until the first
    /// SPF that may be pushed (an RFC 8706 restart holds both, so `nos-ribd`
    /// keeps those of the previous process).
    pub routes: watch::Sender<Option<RibState>>,
    /// The routing table that claims this instance.
    pub table: watch::Sender<Option<String>>,
    /// The `bfd-profile` per circuit (RFC 6213).
    pub bfd: BfdWants,
    /// The measured link delays (`<interface>.<tag>`).
    pub delays: LinkDelays,
    /// The topology for the BGP-LS subscribers.
    pub topology: TopologyFeed,
}

impl Instance {
    /// A new instance with the given timers.
    #[must_use]
    pub fn new(timers: Timers) -> Self {
        Self {
            shared: Shared::default(),
            engine: EngineHandle::new(timers),
            routes: watch::channel(None).0,
            table: watch::channel(None).0,
            bfd: BfdWants::default(),
            delays: LinkDelays::default(),
            topology: TopologyFeed::default(),
        }
    }
}

/// What our LSPs and the SPF depend on, read from the circuits.
#[must_use]
pub fn build_info(shared: &Shared, engine: &Engine, delays: &LinkDelays) -> Option<OwnInfo> {
    let cfg = engine.cfg.clone()?;
    // By circuit name: tag 0 is the bare interface.
    let measured: BTreeMap<String, (u32, u32)> = delays
        .valid()
        .into_iter()
        .map(|(l, d)| (l.strip_suffix(".0").unwrap_or(&l).to_string(), d))
        .collect();
    let mut circuits = Vec::new();
    let mut lsp_size = usize::MAX;
    for c in shared.lock().unwrap().values() {
        if !c.up {
            continue;
        }
        let spec = &c.spec;
        let levels = [spec.circuit_type.has_l1(), spec.circuit_type.has_l2()];
        let mut adjacencies = Vec::new();
        let (mut dis, mut is_dis) = ([None, None], [false, false]);
        if let Some(adj) = &c.adj {
            for (level, n) in adj.neighbors() {
                // RFC 8706 SA: a starting neighbor's adjacency is not advertised.
                if n.state == IsisAdjState::Up && !n.suppress {
                    // RFC 8667 Adj-SIDs, one label per family.
                    let label = |v6| {
                        cfg.segment_routing
                            .as_ref()
                            .and_then(|_| engine.adj_labels.label(&spec.name, n.system_id, v6))
                    };
                    adjacencies.push(AdjInfo {
                        level,
                        system_id: n.system_id,
                        nh4: n.ipv4.first().copied(),
                        nh6: n.ipv6.first().copied(),
                        global6: n.ipv6_global.first().copied(),
                        remote_id: n.ext_circuit_id,
                        mt_ipv6: adj.in_mt_ipv6(n),
                        adj_sid: [label(false), label(true)],
                    });
                }
            }
            for level in [IsisLevel::L1, IsisLevel::L2] {
                dis[idx(level)] = adj.dis(level);
                is_dis[idx(level)] = adj.is_dis(level);
            }
        }
        if !spec.passive && c.mtu > 0 {
            lsp_size = lsp_size.min(usize::try_from(c.mtu).unwrap_or(1500).saturating_sub(3));
        }
        adjacencies.sort_by_key(|a| (a.level, a.system_id));
        let (mut attrs, srlg) = cfg.links.get(&spec.name).cloned().unwrap_or_default();
        attrs.delay = measured.get(&spec.name).copied().or(attrs.delay);
        circuits.push(CircuitInfo {
            name: spec.name.clone(),
            ifindex: c.ifindex,
            network: spec.network,
            levels,
            metric: spec.metric,
            circuit_id: c.adj.as_ref().map_or(1, |a| a.config().circuit_id),
            prefixes: c.prefixes.clone(),
            adjacencies,
            dis,
            is_dis,
            attrs,
            srlg,
        });
    }
    circuits.sort_by(|a, b| a.name.cmp(&b.name));
    Some(OwnInfo {
        system_id: cfg.system_id,
        areas: cfg.areas.clone(),
        hostname: cfg.hostname.clone(),
        is_type: Some(cfg.is_type),
        // RFC 8706: set while starting or after T3 expired.
        overload: cfg.overload || engine.restart.overload(),
        leak_l2_into_l1: cfg.leak_l2_into_l1,
        // Room for the authentication TLV (RFC 5304/5310).
        lsp_size: if lsp_size == usize::MAX {
            DEFAULT_LSP_SIZE
        } else {
            lsp_size
        }
        .saturating_sub(engine.auth_overhead()),
        circuits,
        redistributed: engine.redistributed(cfg.redistribute_metric),
        leaked: engine.leaked.clone(),
        attached: engine.attached,
        mt_ipv6: cfg.mt_ipv6,
        sr: cfg.segment_routing.clone(),
        lfa: cfg.lfa,
        remote_lfa: cfg.remote_lfa,
        ti_lfa: cfg.ti_lfa,
        algorithms: engine.algorithms.clone(),
        srv6_locators: cfg.srv6_locators.clone(),
    })
}

fn log_steps(steps: &[Step]) {
    for s in steps {
        match s {
            Step::T3Expired => {
                info!(
                    evt = "isis-gr-t3-expired",
                    "isis graceful restart: t3 expired, own lsps flooded with overload"
                );
            }
            Step::LevelDone { level, synced } => {
                info!(level = %level, synced, evt = "isis-gr-level-done", "isis graceful restart: done");
            }
            Step::Finished => info!(evt = "isis-gr-finished", "isis graceful restart: finished"),
        }
    }
}

/// The planned-restart hold when this router restarts gracefully (mode
/// `restarter`), else `None`.
#[must_use]
pub fn restarter_hold(engine: &Engine) -> Option<u16> {
    engine
        .cfg
        .as_ref()
        .filter(|c| c.restart_mode == IsisRestartMode::Restarter)
        .map(|c| c.restart_timers.2)
}

/// RFC 8706 restarter: keeps `<instance>.gr` fresh while running (an
/// unplanned marker, deadline now + hold), so a crash respawns into a
/// graceful restart; removes it in any other mode. Stops at `shutdown`
/// (the caller then writes the planned marker or removes it).
pub async fn keep_marker(
    inst: Instance,
    path: PathBuf,
    every: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let hold = restarter_hold(&inst.engine.lock());
        match hold {
            Some(h) => {
                let m = Marker {
                    deadline: unix_now() + u64::from(h),
                    planned: false,
                };
                if let Err(e) = write_marker(&path, m) {
                    warn!(error = %e, "cannot write the isis graceful restart marker");
                }
            }
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            _ = shutdown.changed() => break,
        }
    }
}

/// Runs until `shutdown`.
pub async fn run(inst: Instance, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last: Option<OwnInfo> = None;
    let mut last_check = Instant::now();
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => break,
        }
        let now = Instant::now();
        let info = {
            let e = inst.engine.lock();
            build_info(&inst.shared, &e, &inst.delays)
        };
        let Some(info) = info else {
            last = None;
            continue;
        };
        let mut kick = false;
        {
            let mut e = inst.engine.lock();
            e.age(now);
            log_steps(&e.restart_tick(now));
            let changed = last.as_ref() != Some(&info);
            let refresh_check = now.saturating_duration_since(last_check) >= REFRESH_CHECK;
            // RFC 8706: no own LSP while restarting (until T3 expires).
            if !e.restart.holds_origination()
                && ((changed && e.regen_due(now)) || e.force_regen || refresh_check)
            {
                e.regenerate(&info, now);
                if changed {
                    last = Some(info.clone());
                }
                if refresh_check {
                    last_check = now;
                }
                kick = true;
            }
            // RFC 8706: no route push until the LSDB is synchronized.
            if e.spf_ready(now) && !e.restart.holds_routes() {
                let leak_changed = e.run_spf(&info);
                let routes = RibState {
                    routes: e.rib_routes(),
                    ilm: e.ilm(),
                };
                if leak_changed {
                    info!(attached = e.attached, "isis leak or attached state changed");
                }
                inst.routes.send_if_modified(|cur| {
                    if cur.as_ref() == Some(&routes) {
                        false
                    } else {
                        *cur = Some(routes);
                        true
                    }
                });
                if inst.topology.wanted() {
                    inst.topology.publish(e.topology(&info));
                }
                kick = true;
            } else if inst.routes.borrow().is_some() && inst.topology.starved() {
                // A subscriber came after the last SPF run.
                inst.topology.publish(e.topology(&info));
            }
        }
        if kick {
            inst.engine.kick();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{CircuitShared, CircuitSpec, Stats};
    use crate::engine::InstanceCfg;
    use crate::packet::SystemId;
    use nos_proto::{IsisNetworkType, IsisType};

    fn cfg() -> InstanceCfg {
        InstanceCfg {
            srv6_locators: Vec::new(),
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: Some("r1".into()),
            is_type: IsisType::Level1And2,
            overload: true,
            leak_l2_into_l1: false,
            redistribute_metric: 0,
            auth: [None, None],
            restart_mode: nos_proto::schema::IsisRestartMode::Helper,
            restart_timers: (3, 60, 60),
            mt_ipv6: false,
            segment_routing: None,
            lfa: false,
            remote_lfa: false,
            ti_lfa: None,
            links: std::collections::BTreeMap::new(),
        }
    }

    fn circuit(name: &str, up: bool, passive: bool, mtu: u32) -> CircuitShared {
        CircuitShared {
            spec: CircuitSpec {
                name: name.into(),
                device: name.into(),
                interface: name.into(),
                tag: 0,
                network: IsisNetworkType::PointToPoint,
                circuit_type: IsisType::Level1And2,
                system_id: SystemId([0, 0, 0, 0, 0, 1]),
                areas: vec![vec![0x49, 0, 1]],
                hostname: None,
                hello_interval: [10, 10],
                hello_multiplier: 3,
                priority: [64, 64],
                metric: [10, 10],
                passive,
                padding: false,
                hello_auth: None,
                mt_ipv6: false,
            },
            adj: None,
            stats: Stats::default(),
            up,
            ifindex: 2,
            mtu,
            prefixes: vec!["10.0.0.1/24".parse().unwrap()],
        }
    }

    #[test]
    fn build_info_needs_a_config_and_skips_down_circuits() {
        let inst = Instance::new(Timers::default());
        assert!(build_info(&inst.shared, &inst.engine.lock(), &inst.delays).is_none());
        inst.engine.lock().set_config(Some(cfg()), Instant::now());
        {
            let mut s = inst.shared.lock().unwrap();
            s.insert("eth2".into(), circuit("eth2", true, false, 1500));
            s.insert("eth1".into(), circuit("eth1", true, true, 9000));
            s.insert("eth3".into(), circuit("eth3", false, false, 1500));
        }
        let info = build_info(&inst.shared, &inst.engine.lock(), &inst.delays).unwrap();
        let names: Vec<_> = info.circuits.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["eth1", "eth2"]);
        assert_eq!(info.lsp_size, 1497);
        assert!(info.overload);
        assert_eq!(info.circuits[0].circuit_id, 1);
        // Passive links do not bound the LSP size: with only one, the default.
        inst.shared.lock().unwrap().remove("eth2");
        let info = build_info(&inst.shared, &inst.engine.lock(), &inst.delays).unwrap();
        assert_eq!(info.lsp_size, DEFAULT_LSP_SIZE);
    }

    #[tokio::test]
    async fn run_originates_kicks_and_stops_on_shutdown() {
        let inst = Instance::new(Timers::default());
        let mut wake = inst.engine.subscribe();
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(run(inst.clone(), shutdown));
        // No config yet: nothing happens.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!wake.has_changed().unwrap());
        inst.engine.lock().set_config(Some(cfg()), Instant::now());
        inst.shared
            .lock()
            .unwrap()
            .insert("eth1".into(), circuit("eth1", true, false, 1500));
        tokio::time::timeout(Duration::from_secs(5), wake.changed())
            .await
            .unwrap()
            .unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    fn restarter() -> InstanceCfg {
        InstanceCfg {
            restart_mode: IsisRestartMode::Restarter,
            restart_timers: (3, 60, 40),
            overload: false,
            ..cfg()
        }
    }

    #[tokio::test]
    async fn a_restart_holds_origination_and_routes_until_it_finishes() {
        let inst = Instance::new(Timers::default());
        let now = Instant::now();
        {
            let mut e = inst.engine.lock();
            e.pending_restart = Some((crate::restart::Phase::Restarting, true));
            e.set_config(Some(restarter()), now);
        }
        inst.shared
            .lock()
            .unwrap()
            .insert("eth1".into(), circuit("eth1", true, false, 1500));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(run(inst.clone(), shutdown));
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(*inst.routes.borrow(), None, "no push while restarting");
        assert!(inst.engine.lock().db[1].map.is_empty(), "no own lsp");
        // T2 runs out (no adjacency to sync from): normal operation.
        inst.engine.lock().restart.begin(
            crate::restart::Phase::Restarting,
            [false, false],
            Duration::ZERO,
            now,
        );
        let mut routes = inst.routes.subscribe();
        tokio::time::timeout(Duration::from_secs(5), routes.wait_for(Option::is_some))
            .await
            .unwrap()
            .unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn build_info_hides_suppressed_adjacencies_and_adds_the_restart_overload() {
        use crate::adjacency::{Adjacencies, CircuitConfig};
        use crate::packet::{IihP2p, Tlv};
        let inst = Instance::new(Timers::default());
        let now = Instant::now();
        {
            let mut e = inst.engine.lock();
            e.pending_restart = Some((crate::restart::Phase::Starting, false));
            e.set_config(Some(restarter()), now);
        }
        let mut c = circuit("eth1", true, false, 1500);
        let mut adj = Adjacencies::new(CircuitConfig {
            network: IsisNetworkType::PointToPoint,
            circuit_type: IsisType::Level2,
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hello_interval: [10, 10],
            hello_multiplier: 3,
            priority: [64, 64],
            snpa: [2, 0, 0, 0, 0, 1],
            circuit_id: 1,
            ext_circuit_id: 2,
            hostname: None,
            mt_ipv6: false,
        });
        adj.set_restart(crate::restart::HelloGr {
            enabled: true,
            own: crate::restart::Own::Normal,
        });
        let hello = |sa: bool| IihP2p {
            circuit_type: 2,
            source: SystemId([0, 0, 0, 0, 0, 2]),
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![
                Tlv::AreaAddresses(vec![vec![0x49, 0, 1]]),
                Tlv::Restart(crate::packet::RestartTlv {
                    flags: if sa {
                        crate::packet::restart_flag::SA
                    } else {
                        0
                    },
                    remaining_time: None,
                    neighbor: None,
                }),
            ],
        };
        adj.on_p2p_iih(now, [2, 0, 0, 0, 0, 2], &hello(true));
        c.adj = Some(adj);
        inst.shared.lock().unwrap().insert("eth1".into(), c);
        let info = build_info(&inst.shared, &inst.engine.lock(), &inst.delays).unwrap();
        assert!(info.overload, "starting");
        assert!(info.circuits[0].adjacencies.is_empty(), "SA");
        inst.shared
            .lock()
            .unwrap()
            .get_mut("eth1")
            .unwrap()
            .adj
            .as_mut()
            .unwrap()
            .on_p2p_iih(now, [2, 0, 0, 0, 0, 2], &hello(false));
        let info = build_info(&inst.shared, &inst.engine.lock(), &inst.delays).unwrap();
        assert_eq!(info.circuits[0].adjacencies.len(), 1);
        assert_eq!(info.circuits[0].adjacencies[0].adj_sid, [None, None]);
        assert!(info.sr.is_none());
        // Segment routing on: Adj-SID labels per family, stable.
        let mut sr = restarter();
        sr.segment_routing = Some(nos_proto::schema::IsisSegmentRouting {
            enabled: true,
            ..Default::default()
        });
        sr.lfa = true;
        inst.engine.lock().set_config(Some(sr), now);
        for _ in 0..2 {
            let info = build_info(&inst.shared, &inst.engine.lock(), &inst.delays).unwrap();
            assert_eq!(
                info.circuits[0].adjacencies[0].adj_sid,
                [Some(24000), Some(24001)]
            );
            assert!(info.sr.is_some() && info.lfa && !info.remote_lfa);
            assert_eq!(info.circuits[0].attrs.delay, None);
        }
        // The config says `eth1.0`, the circuit is `eth1` (#2065).
        inst.delays
            .measure(std::collections::HashSet::from(["eth1.0".into()]));
        inst.delays.snapshot(vec![nos_proto::LinkDelay {
            interface: "eth1.0".into(),
            state: nos_proto::LinkDelayState::Valid { min: 7, max: 9 },
            hold_time_secs: 120,
        }]);
        let info = build_info(&inst.shared, &inst.engine.lock(), &inst.delays).unwrap();
        assert_eq!(info.circuits[0].attrs.delay, Some((7, 9)));
    }

    #[tokio::test]
    async fn the_running_marker_follows_the_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.gr");
        let inst = Instance::new(Timers::default());
        std::fs::write(&path, "stale").unwrap();
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(keep_marker(
            inst.clone(),
            path.clone(),
            Duration::from_millis(20),
            shutdown,
        ));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!path.exists(), "not a restarter: removed");
        inst.engine
            .lock()
            .set_config(Some(restarter()), Instant::now());
        tokio::time::sleep(Duration::from_millis(60)).await;
        let m = crate::restart::take_marker(&path, unix_now()).unwrap();
        assert!(!m.planned);
        assert!(m.deadline <= unix_now() + 40);
        stop.send(true).unwrap();
        task.await.unwrap();
        // An unwritable path only warns.
        let (_stop, shutdown) = watch::channel(false);
        let t = tokio::spawn(keep_marker(
            inst,
            dir.path().join("no/such/i.gr"),
            Duration::from_secs(60),
            shutdown,
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        t.abort();
    }

    #[test]
    fn restart_steps_are_logged() {
        log_steps(&[
            Step::T3Expired,
            Step::LevelDone {
                level: IsisLevel::L2,
                synced: true,
            },
            Step::Finished,
        ]);
    }
}
