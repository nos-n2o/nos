//! The instance-level task: every tick it ages the LSDBs, regenerates our
//! LSPs when what they depend on changed, runs the SPF after its hold-down and
//! publishes the routes for `rib_push_client`. Circuit tasks feed the engine
//! through `EngineHandle`; this task reads the circuits' state from `Shared`.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nos_proto::{IsisLevel, IsisRoute};
use tokio::sync::watch;
use tracing::info;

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
    /// The SPF routes, for the RIB push.
    pub routes: watch::Sender<Vec<IsisRoute>>,
    /// The routing table that claims this instance.
    pub table: watch::Sender<Option<String>>,
    /// The `bfd-profile` per circuit (RFC 6213).
    pub bfd: BfdWants,
}

impl Instance {
    /// A new instance with the given timers.
    #[must_use]
    pub fn new(timers: Timers) -> Self {
        Self {
            shared: Shared::default(),
            engine: EngineHandle::new(timers),
            routes: watch::channel(Vec::new()).0,
            table: watch::channel(None).0,
            bfd: BfdWants::default(),
        }
    }
}

/// What our LSPs and the SPF depend on, read from the circuits.
#[must_use]
pub fn build_info(shared: &Shared, engine: &Engine) -> Option<OwnInfo> {
    let cfg = engine.cfg.clone()?;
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
                if n.state == IsisAdjState::Up {
                    adjacencies.push(AdjInfo {
                        level,
                        system_id: n.system_id,
                        nh4: n.ipv4.first().copied(),
                        nh6: n.ipv6.first().copied(),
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
        });
    }
    circuits.sort_by(|a, b| a.name.cmp(&b.name));
    Some(OwnInfo {
        system_id: cfg.system_id,
        areas: cfg.areas.clone(),
        hostname: cfg.hostname.clone(),
        is_type: Some(cfg.is_type),
        overload: cfg.overload,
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
    })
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
            build_info(&inst.shared, &e)
        };
        let Some(info) = info else {
            last = None;
            continue;
        };
        let mut kick = false;
        {
            let mut e = inst.engine.lock();
            e.age(now);
            let changed = last.as_ref() != Some(&info);
            let refresh_check = now.saturating_duration_since(last_check) >= REFRESH_CHECK;
            if (changed && e.regen_due(now)) || e.force_regen || refresh_check {
                e.regenerate(&info, now);
                if changed {
                    last = Some(info.clone());
                }
                if refresh_check {
                    last_check = now;
                }
                kick = true;
            }
            if e.spf_ready(now) {
                let leak_changed = e.run_spf(&info);
                let routes = e.rib_routes();
                if leak_changed {
                    info!(attached = e.attached, "isis leak or attached state changed");
                }
                inst.routes.send_if_modified(|cur| {
                    if *cur == routes {
                        false
                    } else {
                        *cur = routes;
                        true
                    }
                });
                kick = true;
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
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: Some("r1".into()),
            is_type: IsisType::Level1And2,
            overload: true,
            leak_l2_into_l1: false,
            redistribute_metric: 0,
            auth: [None, None],
            restart_mode: nos_proto::schema::IsisRestartMode::Helper,
            mt_ipv6: false,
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
        assert!(build_info(&inst.shared, &inst.engine.lock()).is_none());
        inst.engine.lock().set_config(Some(cfg()), Instant::now());
        {
            let mut s = inst.shared.lock().unwrap();
            s.insert("eth2".into(), circuit("eth2", true, false, 1500));
            s.insert("eth1".into(), circuit("eth1", true, true, 9000));
            s.insert("eth3".into(), circuit("eth3", false, false, 1500));
        }
        let info = build_info(&inst.shared, &inst.engine.lock()).unwrap();
        let names: Vec<_> = info.circuits.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["eth1", "eth2"]);
        assert_eq!(info.lsp_size, 1497);
        assert!(info.overload);
        assert_eq!(info.circuits[0].circuit_id, 1);
        // Passive links do not bound the LSP size: with only one, the default.
        inst.shared.lock().unwrap().remove("eth2");
        let info = build_info(&inst.shared, &inst.engine.lock()).unwrap();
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
}
