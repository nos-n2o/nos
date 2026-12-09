//! Steady-state loop: a config diff (or the 10 s tick) re-fetches the config,
//! resolves every virtual router (`resolve`: the kernel device and the
//! source address, asked of `nos-interfaced`) and makes the router tasks
//! match: new ones spawn, edited ones get the new config through a `watch`,
//! removed ones stop (an Active one sends priority 0 first). The tick also
//! re-pushes the Active set (a restarted `nos-interfaced` starts empty).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use nos_proto::schema::vrrp::{virtual_routers, VirtualRouter};
use nos_proto::schema::{VrrpAttach, VrrpRouterId};
use nos_proto::{DiffScope, Event, InterfaceEvent, InterfaceRequest, Role, ServiceRef};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::active::Pusher;
use crate::link_client::LinkTable;
use crate::router::{Status, VrCfg};
use crate::socket;
use crate::track::Tracker;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const REAPPLY_INTERVAL: Duration = Duration::from_secs(10);
/// A stopping Active router sends one advertisement and one push.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// The interfaced query that tells a virtual router's device and link-local.
#[must_use]
pub fn query(attach: &VrrpAttach) -> InterfaceRequest {
    match attach {
        VrrpAttach::Interface(n) | VrrpAttach::Subinterface { interface: n, .. } => {
            InterfaceRequest::GetInterface { name: n.clone() }
        }
        VrrpAttach::BroadcastDomain(n) => InterfaceRequest::GetBroadcastDomain { name: n.clone() },
    }
}

/// The kernel device and IPv6 link-local an interfaced reply gives `attach`.
#[must_use]
pub fn from_reply(
    attach: &VrrpAttach,
    reply: &InterfaceEvent,
) -> (Option<String>, Option<std::net::Ipv6Addr>) {
    match (attach, reply) {
        (VrrpAttach::Interface(n), InterfaceEvent::Interface(s)) => (
            Some(n.clone()),
            s.link_local_address.or_else(|| {
                s.subinterfaces
                    .iter()
                    .find(|x| x.tag == 0)
                    .and_then(|x| x.link_local_address)
            }),
        ),
        (VrrpAttach::Subinterface { tag, .. }, InterfaceEvent::Interface(s)) => (
            attach.device(),
            s.subinterfaces
                .iter()
                .find(|x| x.tag == *tag)
                .and_then(|x| x.link_local_address),
        ),
        (VrrpAttach::BroadcastDomain(_), InterfaceEvent::BroadcastDomain(d)) => {
            (d.bridge_name.clone(), d.link_local_address)
        }
        _ => (None, None),
    }
}

/// `vr` with its device and primary address, given what interfaced said.
#[must_use]
pub fn resolved(
    vr: VirtualRouter,
    device: Option<String>,
    link_local: Option<std::net::Ipv6Addr>,
) -> Option<VrCfg> {
    let primary = if vr.v6 {
        IpAddr::V6(link_local?)
    } else {
        vr.own
            .iter()
            .map(|a| a.address.addr())
            .find(IpAddr::is_ipv4)?
    };
    Some(VrCfg {
        device: device?,
        primary,
        vr,
    })
}

async fn resolve(watchdog: &Path, vr: VirtualRouter) -> Option<VrCfg> {
    let socket = nos_daemon::watchdog::resolve_once(watchdog, &ServiceRef::Interfaces).await?;
    let reply: InterfaceEvent =
        nos_daemon::ipc::one_shot(&socket, Role::Interfaced, query(&vr.attach)).await?;
    let (device, ll) = from_reply(&vr.attach, &reply);
    resolved(vr, device, ll)
}

struct Handle {
    cfg: watch::Sender<VrCfg>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

pub struct Routers {
    pub watchdog_socket: PathBuf,
    pub links: watch::Receiver<LinkTable>,
    pub bfd_up: watch::Receiver<BTreeSet<IpAddr>>,
    pub pusher: Arc<Pusher>,
    pub status: Status,
    handles: HashMap<VrrpRouterId, Handle>,
}

impl Routers {
    #[must_use]
    pub fn new(
        watchdog_socket: PathBuf,
        links: watch::Receiver<LinkTable>,
        bfd_up: watch::Receiver<BTreeSet<IpAddr>>,
        pusher: Arc<Pusher>,
        status: Status,
    ) -> Self {
        Self {
            watchdog_socket,
            links,
            bfd_up,
            pusher,
            status,
            handles: HashMap::new(),
        }
    }

    async fn stop(&mut self, ids: Vec<VrrpRouterId>) {
        let stopping: Vec<_> = ids
            .into_iter()
            .filter_map(|id| self.handles.remove(&id).map(|h| (id, h)))
            .map(|(id, mut h)| {
                let (status, pusher) = (self.status.clone(), self.pusher.clone());
                async move {
                    let _ = h.stop.send(true);
                    if tokio::time::timeout(STOP_GRACE, &mut h.task).await.is_err() {
                        h.task.abort();
                        status.remove(&id);
                        let _ = pusher.set(&id, false).await;
                    }
                }
            })
            .collect();
        futures::future::join_all(stopping).await;
    }

    /// Makes the tasks match `desired`.
    pub async fn reconcile(&mut self, desired: Vec<VrCfg>) {
        let stale: Vec<VrrpRouterId> = self
            .handles
            .iter()
            .filter(|(id, h)| h.task.is_finished() || !desired.iter().any(|d| &d.id() == *id))
            .map(|(id, _)| id.clone())
            .collect();
        self.stop(stale).await;
        for cfg in desired {
            let id = cfg.id();
            if let Some(h) = self.handles.get(&id) {
                h.cfg.send_if_modified(|c| {
                    let changed = *c != cfg;
                    *c = cfg;
                    changed
                });
                continue;
            }
            info!(interface = %cfg.vr.attach, vrid = cfg.vr.group.vrid, family = cfg.family(), "vrrp virtual router started");
            self.status.update(&cfg, |_| {});
            let (cfg_tx, cfg_rx) = watch::channel(cfg);
            let (stop, stop_rx) = watch::channel(false);
            let task = tokio::spawn(socket::run(socket::Inputs {
                cfg: cfg_rx,
                links: self.links.clone(),
                bfd_up: self.bfd_up.clone(),
                stop: stop_rx,
                pusher: self.pusher.clone(),
                status: self.status.clone(),
            }));
            self.handles.insert(
                id,
                Handle {
                    cfg: cfg_tx,
                    stop,
                    task,
                },
            );
        }
    }

    pub async fn shutdown(&mut self) {
        let all: Vec<VrrpRouterId> = self.handles.keys().cloned().collect();
        self.stop(all).await;
    }
}

pub async fn run(
    config_socket: PathBuf,
    mut routers: Routers,
    mut tracker: Tracker,
    mut shutdown: watch::Receiver<bool>,
) {
    let scopes = vec![
        DiffScope::Interfaces,
        DiffScope::BroadcastDomains,
        DiffScope::BfdProfiles,
        DiffScope::AnycastGatewayMac,
    ];
    while !*shutdown.borrow() {
        match nos_daemon::config::subscribe_diff(&config_socket, scopes.clone()).await {
            Ok(mut reader) => {
                info!(socket = %config_socket.display(), "connected to nos-configd diff stream");
                let mut reapply = tokio::time::interval(REAPPLY_INTERVAL);
                reapply.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                reapply.tick().await;
                loop {
                    tokio::select! {
                        event = reader.next() => match event {
                            Some(Ok(Event::Diff(_))) => resync(&config_socket, &mut routers, &mut tracker).await,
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
                            resync(&config_socket, &mut routers, &mut tracker).await;
                            if !routers.pusher.active().await.is_empty() {
                                routers.pusher.repush().await;
                            }
                        }
                        _ = shutdown.changed() => break,
                    }
                }
            }
            Err(e) => warn!(error = %e, "failed to connect to nos-configd"),
        }
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            () = sleep(RECONNECT_DELAY) => {}
            _ = shutdown.changed() => {}
        }
    }
    routers.shutdown().await;
    info!("vrrp reconciliation loop stopped");
}

async fn resync(config_socket: &Path, routers: &mut Routers, tracker: &mut Tracker) {
    let cfg = match nos_daemon::config::fetch_config(config_socket).await {
        Ok(cfg) => cfg,
        Err(e) => {
            warn!(error = %e, "failed to fetch running config, keeping previous state");
            return;
        }
    };
    tracker.reconcile(&cfg);
    let mut desired = Vec::new();
    for vr in virtual_routers(&cfg) {
        let attach = vr.attach.clone();
        if let Some(c) = resolve(&routers.watchdog_socket, vr).await {
            desired.push(c);
        } else {
            debug!(interface = %attach, "vrrp virtual router not resolvable yet");
        }
    }
    let count = desired.len();
    routers.reconcile(desired).await;
    debug!(count, "reconciled vrrp virtual routers");
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    reason = "machine action lists read best as empty"
)]
mod tests {
    use super::*;
    use crate::router::tests::cfg;

    fn iface(tag: u16, ll: &str) -> InterfaceEvent {
        InterfaceEvent::Interface(
            serde_json::from_value(serde_json::json!({
                "name": "eth1", "addresses": [], "mtu": 1500, "err_disabled": false,
                "subinterfaces": [{"tag": tag, "addresses": [], "mtu": 1500, "link_local_address": ll}],
            }))
            .unwrap(),
        )
    }

    #[test]
    fn replies_resolve_device_and_link_local() {
        let ll: std::net::Ipv6Addr = "fe80::5".parse().unwrap();
        let sub = VrrpAttach::Subinterface {
            interface: "eth1".into(),
            tag: 10,
        };
        assert!(matches!(query(&sub), InterfaceRequest::GetInterface { .. }));
        let reply = iface(10, "fe80::5");
        assert_eq!(from_reply(&sub, &reply), (Some("eth1.10".into()), Some(ll)));
        let one = VrrpAttach::Interface("eth1".into());
        assert_eq!(from_reply(&one, &reply), (Some("eth1".into()), None));
        assert_eq!(
            from_reply(&one, &iface(0, "fe80::5")),
            (Some("eth1".into()), Some(ll))
        );
        let dom = VrrpAttach::BroadcastDomain("d".into());
        assert!(matches!(
            query(&dom),
            InterfaceRequest::GetBroadcastDomain { .. }
        ));
        let d = InterfaceEvent::BroadcastDomain(
            serde_json::from_value(serde_json::json!({
                "name": "d", "addresses": [], "bridge_name": "br4", "link_local_address": "fe80::5",
            }))
            .unwrap(),
        );
        assert_eq!(from_reply(&dom, &d), (Some("br4".into()), Some(ll)));
        assert_eq!(from_reply(&dom, &InterfaceEvent::NotFound), (None, None));
    }

    #[test]
    fn primary_is_the_first_ipv4_or_the_link_local() {
        let all = cfg(&["10.0.0.1", "2001:db8::1"]);
        let (v4, v6) = (all[0].vr.clone(), all[1].vr.clone());
        let ll = "fe80::5".parse().unwrap();
        let c = resolved(v4.clone(), Some("eth1".into()), None).unwrap();
        assert_eq!(c.primary, "10.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(resolved(v6.clone(), Some("eth1".into()), None), None);
        assert_eq!(
            resolved(v6, Some("eth1".into()), Some(ll)).unwrap().primary,
            IpAddr::V6(ll)
        );
        assert_eq!(resolved(v4, None, None), None);
    }

    /// The task bookkeeping, against a device that does not exist (the
    /// router task waits for it): start, edit in place, stop.
    #[tokio::test]
    async fn routers_follow_the_desired_set() {
        let tmp = tempfile::tempdir().unwrap();
        let wd = nos_test_support::FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let (_l, links) = watch::channel(LinkTable::default());
        let (_b, bfd) = watch::channel(BTreeSet::new());
        let status = Status::default();
        let mut r = Routers::new(
            wd.path().to_path_buf(),
            links,
            bfd,
            Arc::new(Pusher::new(wd.path().to_path_buf())),
            status.clone(),
        );
        let mut c = cfg(&["10.0.0.1"]).remove(0);
        c.device = "nosuchdev0".into();
        r.reconcile(vec![c.clone()]).await;
        assert_eq!(status.rows().len(), 1);
        c.vr.group.priority = 120;
        r.reconcile(vec![c.clone()]).await;
        assert_eq!(r.handles[&c.id()].cfg.borrow().vr.group.priority, 120);
        r.reconcile(vec![]).await;
        assert!(r.handles.is_empty());
        assert!(status.rows().is_empty());
        r.reconcile(vec![c]).await;
        r.shutdown().await;
        assert!(r.handles.is_empty());
    }

    /// The loop against a config daemon, with no nos-interfaced to resolve
    /// anything: it runs, resyncs and stops on shutdown.
    #[tokio::test]
    async fn run_resyncs_and_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let wd = nos_test_support::FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let config = nos_proto::Config {
            interfaces: vec![nos_proto::Interface {
                name: "eth1".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let cd = nos_test_support::FakeConfigd::new(&tmp.path().join("c.sock"), config);
        let (_l, links) = watch::channel(LinkTable::default());
        let (bfd_tx, bfd) = watch::channel(BTreeSet::new());
        let (sd_tx, sd_rx) = watch::channel(false);
        let routers = Routers::new(
            wd.path().to_path_buf(),
            links,
            bfd,
            Arc::new(Pusher::new(wd.path().to_path_buf())),
            Status::default(),
        );
        let tracker = Tracker::new(wd.path().to_path_buf(), bfd_tx, sd_rx.clone());
        let task = tokio::spawn(run(cd.path().to_path_buf(), routers, tracker, sd_rx));
        for _ in 0..100 {
            if cd.gets() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(cd.gets() > 0, "resynced on the first diff");
        sd_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }
}
