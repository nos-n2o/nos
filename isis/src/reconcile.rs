//! Steady-state loop: subscribes to `IsisInstances`/`IsisProfiles`/
//! `RoutingTables`/`Interfaces` diffs purely as a resync trigger and always
//! re-fetches the whole config (same shape as `nos-lldp`'s `reconcile::run`).
//! One [`circuit::run`] task per attach point that joins this instance;
//! a circuit whose spec changed is restarted, one that ended on its own is
//! respawned.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::StreamExt;
use nos_proto::schema::{parse_net, BfdProfile, IsisType};
use nos_proto::{Config, DiffScope, Event};
use nos_spf::flex::{groups_to_words, LinkAttrs};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::auth::KeySet;
use crate::circuit::{self, CircuitSpec};
use crate::engine::InstanceCfg;
use crate::instance::Instance;
use crate::link_client::LinkTable;
use crate::packet::SystemId;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// Cheap insurance against a missed diff, and the retry for a circuit whose
/// interface did not exist yet.
const REAPPLY_INTERVAL: Duration = Duration::from_secs(60);
/// How long a stopping circuit gets before it is aborted.
const STOP_GRACE: Duration = Duration::from_secs(2);

/// The intersection of two level sets; `None` when empty.
fn intersect(a: IsisType, b: IsisType) -> Option<IsisType> {
    match (a.has_l1() && b.has_l1(), a.has_l2() && b.has_l2()) {
        (true, true) => Some(IsisType::Level1And2),
        (true, false) => Some(IsisType::Level1),
        (false, true) => Some(IsisType::Level2),
        (false, false) => None,
    }
}

/// The instance configuration the engine runs on; `None` without a valid NET.
#[must_use]
pub fn desired_instance(cfg: &Config, instance: &str) -> Option<InstanceCfg> {
    let inst = cfg.isis_instances.iter().find(|i| i.name == instance)?;
    let net = parse_net(&inst.net).ok()?;
    Some(InstanceCfg {
        system_id: SystemId(net.system_id),
        areas: vec![net.area],
        hostname: inst.hostname.clone(),
        is_type: inst.is_type,
        overload: inst.overload,
        leak_l2_into_l1: inst.leak_level_2_into_level_1,
        redistribute_metric: inst.redistribute_metric.unwrap_or(0),
        auth: [
            KeySet::from_config(&inst.area_authentication, cfg),
            KeySet::from_config(&inst.domain_authentication, cfg),
        ],
        restart_mode: inst.graceful_restart.mode,
        restart_timers: inst.graceful_restart.timers(),
        mt_ipv6: inst.multi_topology_ipv6,
        segment_routing: inst
            .segment_routing
            .enabled
            .then(|| inst.segment_routing.clone()),
        lfa: inst.lfa,
        remote_lfa: inst.remote_lfa,
        ti_lfa: inst.ti_lfa,
        links: desired_links(cfg, instance),
        srv6_locators: cfg
            .routing_tables
            .iter()
            .filter(|t| t.isis_instance.as_deref() == Some(instance))
            .flat_map(|t| t.srv6_locators.iter().cloned())
            .collect(),
    })
}

/// The routing table that claims `instance`.
#[must_use]
pub fn desired_table(cfg: &Config, instance: &str) -> Option<String> {
    cfg.routing_tables
        .iter()
        .find(|t| t.isis_instance.as_deref() == Some(instance))
        .map(|t| t.name.clone())
}

/// Every circuit that should run for `instance`: the attach points of the
/// routing table that claims it. A loopback becomes a passive circuit: no
/// socket, it only advertises its addresses.
#[must_use]
pub fn desired_circuits(cfg: &Config, instance: &str) -> Vec<CircuitSpec> {
    let Some(inst) = cfg.isis_instances.iter().find(|i| i.name == instance) else {
        return Vec::new();
    };
    let Ok(net) = parse_net(&inst.net) else {
        warn!(instance, net = %inst.net, "isis instance has no valid NET, no circuits");
        return Vec::new();
    };
    let Some(table) = cfg
        .routing_tables
        .iter()
        .find(|t| t.isis_instance.as_deref() == Some(instance))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in &cfg.interfaces {
        if iface.port_aggregate.is_some() {
            continue;
        }
        for sub in &iface.subinterfaces {
            if sub.routing_table.as_deref() != Some(table.name.as_str()) {
                continue;
            }
            let Some(p) = sub
                .isis_profile
                .as_ref()
                .and_then(|n| cfg.isis_profiles.iter().find(|p| &p.name == n))
            else {
                continue;
            };
            let Some(circuit_type) = intersect(p.circuit_type, inst.is_type) else {
                continue;
            };
            let (name, device) = if sub.tag == 0 {
                (iface.name.clone(), iface.name.clone())
            } else {
                let n = format!("{}.{}", iface.name, sub.tag);
                (n.clone(), n)
            };
            out.push(CircuitSpec {
                name,
                device,
                interface: iface.name.clone(),
                tag: sub.tag,
                network: p.network_type,
                circuit_type,
                system_id: SystemId(net.system_id),
                areas: vec![net.area.clone()],
                hostname: inst.hostname.clone(),
                hello_interval: [p.hello_interval_level_1, p.hello_interval_level_2],
                hello_multiplier: p.hello_multiplier,
                priority: [p.priority_level_1, p.priority_level_2],
                metric: [p.metric_level_1, p.metric_level_2],
                passive: p.passive,
                padding: p.padding == nos_proto::schema::IsisPadding::Enabled,
                hello_auth: KeySet::from_config(&p.hello_authentication, cfg),
                mt_ipv6: inst.multi_topology_ipv6
                    && p.multi_topology_ipv6 == nos_proto::schema::IsisCircuitMt::Enabled,
            });
        }
    }
    for iface in &cfg.interfaces {
        if iface.routing_table.as_deref() != Some(table.name.as_str())
            || iface.port_aggregate.is_some()
        {
            continue;
        }
        let Some(p) = iface
            .isis_profile
            .as_ref()
            .and_then(|n| cfg.isis_profiles.iter().find(|p| &p.name == n))
        else {
            continue;
        };
        let Some(circuit_type) = intersect(p.circuit_type, inst.is_type) else {
            continue;
        };
        out.push(CircuitSpec {
            name: iface.name.clone(),
            device: iface.name.clone(),
            interface: iface.name.clone(),
            tag: 0,
            network: p.network_type,
            circuit_type,
            system_id: SystemId(net.system_id),
            areas: vec![net.area.clone()],
            hostname: inst.hostname.clone(),
            hello_interval: [p.hello_interval_level_1, p.hello_interval_level_2],
            hello_multiplier: p.hello_multiplier,
            priority: [p.priority_level_1, p.priority_level_2],
            metric: [p.metric_level_1, p.metric_level_2],
            passive: true,
            padding: false,
            hello_auth: None,
            mt_ipv6: inst.multi_topology_ipv6
                && p.multi_topology_ipv6 == nos_proto::schema::IsisCircuitMt::Enabled,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The flexible-algorithm link attributes and the shared risk link groups of
/// every circuit whose profile has some, by circuit name.
fn desired_links(cfg: &Config, instance: &str) -> BTreeMap<String, (LinkAttrs, Vec<u32>)> {
    let table = desired_table(cfg, instance);
    cfg.interfaces
        .iter()
        .flat_map(|i| i.subinterfaces.iter().map(move |s| (i, s)))
        .filter(|(_, s)| table.is_some() && s.routing_table == table)
        .filter_map(|(i, s)| {
            let profile = s.isis_profile.as_ref()?;
            let p = cfg.isis_profiles.iter().find(|p| &p.name == profile)?;
            let attrs = LinkAttrs {
                admin_groups: groups_to_words(&p.admin_groups),
                te_metric: p.te_metric,
                delay: p.delay.map(|d| (d, d)),
            };
            let name = if s.tag == 0 {
                i.name.clone()
            } else {
                format!("{}.{}", i.name, s.tag)
            };
            (!attrs.is_empty() || !p.srlg.is_empty()).then(|| (name, (attrs, p.srlg.clone())))
        })
        .collect()
}

/// The links (`<interface>.<tag>`) whose profile has `delay-measurement`.
fn desired_measured(cfg: &Config, instance: &str) -> HashSet<String> {
    let table = desired_table(cfg, instance);
    cfg.interfaces
        .iter()
        .flat_map(|i| i.subinterfaces.iter().map(move |s| (i, s)))
        .filter(|(_, s)| table.is_some() && s.routing_table == table)
        .filter(|(_, s)| {
            cfg.isis_profiles
                .iter()
                .any(|p| p.delay_measurement && s.isis_profile.as_ref() == Some(&p.name))
        })
        .map(|(i, s)| format!("{}.{}", i.name, s.tag))
        .collect()
}

/// The `bfd-profile` of every non-passive circuit that names one (RFC 6213),
/// by circuit name. Kept out of [`CircuitSpec`]: adding BFD must not restart
/// a circuit (section 4).
#[must_use]
pub fn desired_bfd(cfg: &Config, instance: &str) -> HashMap<String, BfdProfile> {
    let Some(table) = desired_table(cfg, instance) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for iface in cfg.interfaces.iter().filter(|i| i.port_aggregate.is_none()) {
        for sub in &iface.subinterfaces {
            if sub.routing_table.as_deref() != Some(table.as_str()) {
                continue;
            }
            let Some(p) = sub
                .isis_profile
                .as_ref()
                .and_then(|n| cfg.isis_profiles.iter().find(|p| &p.name == n))
            else {
                continue;
            };
            let Some(bfd) = p
                .bfd
                .as_ref()
                .and_then(|b| cfg.bfd_profiles.iter().find(|x| &x.name == b))
            else {
                continue;
            };
            if p.passive {
                continue;
            }
            let name = if sub.tag == 0 {
                iface.name.clone()
            } else {
                format!("{}.{}", iface.name, sub.tag)
            };
            out.insert(name, bfd.clone());
        }
    }
    out
}

struct Handle {
    spec: CircuitSpec,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Handle {
    async fn stop(mut self) {
        let _ = self.stop.send(true);
        if tokio::time::timeout(STOP_GRACE, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
    }
}

struct Circuits {
    inst: Instance,
    watchdog_socket: PathBuf,
    link_table: watch::Receiver<LinkTable>,
    handles: HashMap<String, Handle>,
}

impl Circuits {
    async fn reconcile(&mut self, desired: Vec<CircuitSpec>) {
        let stale: Vec<String> = self
            .handles
            .iter()
            .filter(|(name, h)| {
                h.task.is_finished() || desired.iter().find(|d| &d.name == *name) != Some(&h.spec)
            })
            .map(|(n, _)| n.clone())
            .collect();
        for name in stale {
            if let Some(h) = self.handles.remove(&name) {
                h.stop().await;
            }
            self.inst.shared.lock().unwrap().remove(&name);
        }
        self.inst
            .shared
            .lock()
            .unwrap()
            .retain(|name, _| desired.iter().any(|d| &d.name == name));
        for spec in desired {
            if !self.handles.contains_key(&spec.name) {
                let h = self.spawn(spec);
                self.handles.insert(h.spec.name.clone(), h);
            }
        }
    }

    fn spawn(&self, spec: CircuitSpec) -> Handle {
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(circuit::run(
            spec.clone(),
            self.inst.shared.clone(),
            self.watchdog_socket.clone(),
            self.inst.engine.clone(),
            stop_rx,
            self.link_table.clone(),
            self.inst.bfd.clone(),
        ));
        Handle { spec, stop, task }
    }

    async fn shutdown(&mut self) {
        for (_, h) in self.handles.drain() {
            h.stop().await;
        }
    }
}

/// Runs until `shutdown` fires.
pub async fn run(
    config_socket: PathBuf,
    watchdog_socket: PathBuf,
    instance: String,
    inst: Instance,
    links: watch::Receiver<LinkTable>,
    mut shutdown: watch::Receiver<bool>,
) {
    let scopes = vec![
        DiffScope::IsisInstances,
        DiffScope::IsisProfiles,
        DiffScope::RoutingTables,
        DiffScope::Interfaces,
        DiffScope::BfdProfiles,
    ];
    let mut circuits = Circuits {
        inst,
        watchdog_socket,
        link_table: links,
        handles: HashMap::new(),
    };
    while !*shutdown.borrow() {
        match nos_daemon::config::subscribe_diff(&config_socket, scopes.clone()).await {
            Ok(mut reader) => {
                info!(socket = %config_socket.display(), "connected to nos-configd diff stream");
                // The first diff on a connection is authoritative: resync now too.
                resync(&config_socket, &instance, &mut circuits).await;
                let mut reapply = tokio::time::interval(REAPPLY_INTERVAL);
                reapply.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                reapply.tick().await;
                loop {
                    tokio::select! {
                        event = reader.next() => match event {
                            Some(Ok(Event::Diff(_))) => {
                                resync(&config_socket, &instance, &mut circuits).await;
                            }
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                warn!(error = %e, "error reading diff stream, reconnecting");
                                break;
                            }
                            None => {
                                warn!("diff stream closed, reconnecting");
                                break;
                            }
                        },
                        _ = reapply.tick() => {
                            resync(&config_socket, &instance, &mut circuits).await;
                        }
                        _ = shutdown.changed() => break,
                    }
                }
            }
            Err(e) => warn!(
                error = %e,
                socket = %config_socket.display(),
                "failed to connect to nos-configd"
            ),
        }
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            () = tokio::time::sleep(RECONNECT_DELAY) => {}
            _ = shutdown.changed() => {}
        }
    }
    circuits.shutdown().await;
    info!("isis reconciliation loop stopped");
}

async fn resync(config_socket: &Path, instance: &str, circuits: &mut Circuits) {
    let cfg = match nos_daemon::config::fetch_config(config_socket).await {
        Ok(cfg) => cfg,
        Err(e) => {
            warn!(error = %e, "failed to fetch running config, keeping previous state");
            return;
        }
    };
    circuits
        .inst
        .engine
        .lock()
        .set_config(desired_instance(&cfg, instance), std::time::Instant::now());
    circuits.inst.table.send_if_modified(|t| {
        let new = desired_table(&cfg, instance);
        if *t == new {
            false
        } else {
            *t = new;
            true
        }
    });
    *circuits.inst.bfd.lock().unwrap() = desired_bfd(&cfg, instance);
    circuits
        .inst
        .delays
        .measure(desired_measured(&cfg, instance));
    let desired = desired_circuits(&cfg, instance);
    let count = desired.len();
    circuits.reconcile(desired).await;
    debug!(count, "reconciled isis circuits");
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::{IsisNetworkType, Subinterface};
    use nos_proto::{Interface, IsisInstance, IsisProfile, RoutingTable};

    #[allow(
        clippy::field_reassign_with_default,
        reason = "a fixture built field by field"
    )]
    fn base() -> Config {
        let mut cfg = Config::default();
        cfg.isis_instances = vec![IsisInstance {
            name: "i".into(),
            net: "49.0001.0000.0000.0001.00".into(),
            hostname: Some("r1".into()),
            is_type: IsisType::Level1And2,
            ..Default::default()
        }];
        cfg.isis_profiles = vec![IsisProfile {
            name: "p".into(),
            network_type: IsisNetworkType::PointToPoint,
            ..Default::default()
        }];
        cfg.routing_tables = vec![RoutingTable {
            name: "rt".into(),
            isis_instance: Some("i".into()),
            ..Default::default()
        }];
        let sub = |tag, table: Option<&str>, profile: Option<&str>| Subinterface {
            tag,
            routing_table: table.map(str::to_string),
            isis_profile: profile.map(str::to_string),
            ..Default::default()
        };
        cfg.interfaces = vec![
            Interface {
                name: "eth1".into(),
                subinterfaces: vec![
                    sub(0, Some("rt"), Some("p")),
                    sub(100, Some("rt"), Some("p")),
                ],
                ..Default::default()
            },
            Interface {
                name: "eth2".into(),
                subinterfaces: vec![sub(0, Some("other"), Some("p")), sub(5, Some("rt"), None)],
                ..Default::default()
            },
            Interface {
                name: "loopback-rt".into(),
                routing_table: Some("rt".into()),
                isis_profile: Some("p".into()),
                ..Default::default()
            },
        ];
        cfg
    }

    #[test]
    fn a_circuit_is_in_mt_2_when_the_instance_and_its_profile_are() {
        use nos_proto::schema::IsisCircuitMt;
        let mut cfg = base();
        let mt = |cfg: &Config| -> Vec<bool> {
            desired_circuits(cfg, "i")
                .iter()
                .map(|c| c.mt_ipv6)
                .collect()
        };
        assert!(mt(&cfg).iter().all(|m| !m));
        cfg.isis_instances[0].multi_topology_ipv6 = true;
        assert!(desired_instance(&cfg, "i").unwrap().mt_ipv6);
        // Segment routing only when enabled; LFA flags pass through.
        assert!(desired_instance(&cfg, "i")
            .unwrap()
            .segment_routing
            .is_none());
        cfg.isis_instances[0].segment_routing.enabled = true;
        cfg.isis_instances[0].remote_lfa = true;
        let d = desired_instance(&cfg, "i").unwrap();
        assert!(d.segment_routing.is_some() && d.remote_lfa && !d.lfa);
        assert!(d.ti_lfa.is_none() && d.links.is_empty());
        assert!(desired_measured(&cfg, "i").is_empty());
        cfg.isis_profiles[0].delay_measurement = true;
        assert!(desired_measured(&cfg, "i").contains("eth1.0"));
        assert!(desired_measured(&cfg, "other").is_empty());
        cfg.isis_profiles[0].delay_measurement = false;
        // The link attributes reach the engine and leave the circuit alone.
        let before = desired_circuits(&cfg, "i");
        cfg.isis_instances[0].ti_lfa = Some(nos_proto::TiLfaMode::Node);
        cfg.isis_profiles[0].admin_groups = vec![1];
        cfg.isis_profiles[0].srlg = vec![7];
        let d = desired_instance(&cfg, "i").unwrap();
        assert_eq!(d.ti_lfa, Some(nos_proto::TiLfaMode::Node));
        let (attrs, srlg) = d.links.values().next().unwrap();
        assert_eq!((&attrs.admin_groups[..], &srlg[..]), (&[2][..], &[7][..]));
        assert!(before.iter().any(|c| d.links.contains_key(&c.name)));
        assert_eq!(desired_circuits(&cfg, "i"), before);
        assert!(mt(&cfg).iter().all(|m| *m));
        cfg.isis_profiles[0].multi_topology_ipv6 = IsisCircuitMt::Disabled;
        assert!(mt(&cfg).iter().all(|m| !m));
    }

    #[test]
    fn bfd_profiles_follow_the_non_passive_circuits_of_the_table() {
        use nos_proto::schema::BfdProfile;
        let mut cfg = base();
        assert!(desired_bfd(&cfg, "i").is_empty());
        cfg.bfd_profiles = vec![BfdProfile {
            name: "fast".into(),
            ..Default::default()
        }];
        cfg.isis_profiles[0].bfd = Some("fast".into());
        let b = desired_bfd(&cfg, "i");
        let mut names: Vec<_> = b.keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["eth1", "eth1.100"]);
        assert_eq!(b["eth1"].name, "fast");
        // A dangling name, a passive profile, an unknown instance: nothing.
        cfg.isis_profiles[0].bfd = Some("gone".into());
        assert!(desired_bfd(&cfg, "i").is_empty());
        cfg.isis_profiles[0].bfd = Some("fast".into());
        cfg.isis_profiles[0].passive = true;
        assert!(desired_bfd(&cfg, "i").is_empty());
        assert!(desired_bfd(&cfg, "nope").is_empty());
    }

    #[test]
    fn authentication_keys_resolve_per_scope() {
        use nos_proto::schema::{AdminKey, IsisAuth, IsisAuthAlgorithm, IsisAuthKey};
        let mut cfg = base();
        cfg.admin.keys.push(AdminKey {
            label: "k".into(),
            secret: "s".into(),
        });
        let auth = |id| IsisAuth {
            keys: vec![IsisAuthKey {
                key_id: id,
                algorithm: IsisAuthAlgorithm::HmacMd5,
                key: "k".into(),
                is_current: true,
            }],
            send_only: false,
        };
        assert_eq!(desired_instance(&cfg, "i").unwrap().auth, [None, None]);
        cfg.isis_instances[0].area_authentication = auth(1);
        cfg.isis_instances[0].domain_authentication = auth(2);
        cfg.isis_profiles[0].hello_authentication = auth(3);
        let i = desired_instance(&cfg, "i").unwrap();
        let ids = i.auth.map(|k| k.map(|k| k.current().unwrap().id));
        assert_eq!(ids, [Some(1), Some(2)]);
        let c = desired_circuits(&cfg, "i");
        assert_eq!(
            c[0].hello_auth.as_ref().map(|k| k.current().unwrap().id),
            Some(3)
        );
        // The loopback is passive: it sends no hello.
        assert!(c[2].passive && c[2].hello_auth.is_none());
    }

    #[test]
    fn circuits_follow_the_table_the_profile_and_the_tags() {
        let c = desired_circuits(&base(), "i");
        let names: Vec<_> = c.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["eth1", "eth1.100", "loopback-rt"]);
        assert!(c[2].passive && !c[0].passive);
        assert_eq!(c[1].device, "eth1.100");
        assert_eq!((c[1].interface.as_str(), c[1].tag), ("eth1", 100));
        assert_eq!(c[0].system_id, SystemId([0, 0, 0, 0, 0, 1]));
        assert_eq!(c[0].areas, vec![vec![0x49, 0, 1]]);
        assert_eq!(c[0].hostname.as_deref(), Some("r1"));
        assert_eq!(c[0].network, IsisNetworkType::PointToPoint);
        assert_eq!(c[0].hello_interval, [10, 10]);
    }

    #[test]
    fn circuit_type_is_the_intersection_with_the_instance() {
        let mut cfg = base();
        cfg.isis_instances[0].is_type = IsisType::Level2;
        assert_eq!(
            desired_circuits(&cfg, "i")[0].circuit_type,
            IsisType::Level2
        );
        cfg.isis_profiles[0].circuit_type = IsisType::Level1;
        assert_eq!(desired_circuits(&cfg, "i"), []);
    }

    #[test]
    fn unknown_instance_unclaimed_instance_and_bad_net_give_nothing() {
        let cfg = base();
        assert_eq!(desired_circuits(&cfg, "nope"), []);
        let mut unclaimed = base();
        unclaimed.routing_tables[0].isis_instance = None;
        assert_eq!(desired_circuits(&unclaimed, "i"), []);
        let mut bad = base();
        bad.isis_instances[0].net = "zz".into();
        assert_eq!(desired_circuits(&bad, "i"), []);
    }

    #[test]
    fn port_aggregate_members_are_skipped() {
        let mut cfg = base();
        cfg.interfaces[0].port_aggregate = Some("bond".into());
        cfg.interfaces[2].isis_profile = None;
        assert_eq!(desired_circuits(&cfg, "i"), []);
    }

    #[test]
    fn intersect_table() {
        use IsisType::{Level1, Level1And2, Level2};
        assert_eq!(intersect(Level1And2, Level1And2), Some(Level1And2));
        assert_eq!(intersect(Level1And2, Level1), Some(Level1));
        assert_eq!(intersect(Level2, Level1And2), Some(Level2));
        assert_eq!(intersect(Level1, Level2), None);
    }

    async fn until(mut ok: impl FnMut() -> bool) {
        for _ in 0..100 {
            if ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("condition not reached in 5 s");
    }

    #[tokio::test]
    async fn run_builds_circuits_from_the_config_and_removes_them_with_it() {
        use nos_test_support::{Fake, Fakes};
        let mut cfg = base();
        // passive: no raw socket in a unit test
        cfg.isis_profiles[0].passive = true;
        let fakes = Fakes::start(&[Fake::Configd(cfg)]);
        let configd = fakes.configd.as_ref().unwrap();
        let inst = Instance::new(crate::lsdb::Timers::default());
        let shared = inst.shared.clone();
        let (_links_tx, links_rx) = watch::channel(LinkTable::default());
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(run(
            configd.path().to_path_buf(),
            PathBuf::from("/nonexistent/watchdog.sock"),
            "i".into(),
            inst,
            links_rx,
            stop_rx,
        ));
        until(|| shared.lock().unwrap().len() == 3).await; // eth1, eth1.100 and the loopback
                                                           // a changed spec restarts the circuit, a removed instance stops them all
        let mut changed = configd.config();
        changed.isis_profiles[0].metric_level_1 = 99;
        configd.set_config(changed);
        configd.push_diff(nos_proto::ConfigDiff::default());
        until(|| {
            shared
                .lock()
                .unwrap()
                .values()
                .all(|c| c.spec.metric[0] == 99)
        })
        .await;
        configd.set_config(Config::default());
        configd.push_diff(nos_proto::ConfigDiff::default());
        until(|| shared.lock().unwrap().is_empty()).await;
        stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }
}
