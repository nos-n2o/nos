//! `track bfd`: registers every tracked peer with `nos-bfdd` through the
//! shared `nos_daemon::bfd_client` (one client per routing table) and keeps
//! the set of peers whose session is Up. Not Up (never Up, Down, `nos-bfdd`
//! unreachable) trips the track: fail closed, like `nos-ribd`'s static routes.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nos_daemon::bfd_client::{self, Host, Target, Want};
use nos_proto::schema::vrrp::virtual_routers;
use nos_proto::{BfdDiag, Config};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// The BFD sessions wanted per routing table, from the config.
#[must_use]
pub fn targets(cfg: &Config) -> HashMap<String, Target> {
    let mut out: HashMap<String, Target> = HashMap::new();
    for vr in virtual_routers(cfg) {
        let Some(table) = vr.routing_table.clone() else {
            continue;
        };
        for t in &vr.group.track_bfd {
            let Some(profile) = cfg.bfd_profiles.iter().find(|p| p.name == t.profile) else {
                continue;
            };
            out.entry(table.clone()).or_default().insert(
                (t.remote_address, None),
                Want {
                    profile: profile.clone(),
                    local: None,
                    interface: None,
                },
            );
        }
    }
    out
}

/// One table's client host: its target and the shared Up set.
pub struct TableHost {
    target: Mutex<Target>,
    up: watch::Sender<BTreeSet<IpAddr>>,
}

impl Host for TableHost {
    fn target(&self) -> impl std::future::Future<Output = Target> + Send {
        std::future::ready(self.target.lock().unwrap().clone())
    }

    async fn down(&self, peer: IpAddr, _interface: Option<String>, _diag: BfdDiag) {
        self.up.send_if_modified(|s| s.remove(&peer));
    }

    async fn up(&self, peer: IpAddr, _interface: Option<String>) {
        self.up.send_if_modified(|s| s.insert(peer));
    }
}

/// One table's client: its host, its table name channel, its task.
type Client = (
    Arc<TableHost>,
    watch::Sender<Option<String>>,
    JoinHandle<()>,
);

/// Every table's client, created on first need and fed new targets.
pub struct Tracker {
    watchdog_socket: PathBuf,
    up: watch::Sender<BTreeSet<IpAddr>>,
    shutdown: watch::Receiver<bool>,
    tables: HashMap<String, Client>,
}

impl Tracker {
    #[must_use]
    pub fn new(
        watchdog_socket: PathBuf,
        up: watch::Sender<BTreeSet<IpAddr>>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            watchdog_socket,
            up,
            shutdown,
            tables: HashMap::new(),
        }
    }

    /// Makes the clients follow `cfg`; a peer no longer tracked leaves the
    /// Up set (its session is deregistered by the client).
    pub fn reconcile(&mut self, cfg: &Config) {
        let wanted = targets(cfg);
        for (table, target) in &wanted {
            if let Some((host, _, _)) = self.tables.get(table) {
                host.target.lock().unwrap().clone_from(target);
                continue;
            }
            let host = Arc::new(TableHost {
                target: Mutex::new(target.clone()),
                up: self.up.clone(),
            });
            let (table_tx, table_rx) = watch::channel(Some(table.clone()));
            let task = bfd_client::spawn(
                self.watchdog_socket.clone(),
                host.clone(),
                table_rx,
                self.shutdown.clone(),
            );
            self.tables.insert(table.clone(), (host, table_tx, task));
        }
        for (table, (host, _, _)) in &self.tables {
            if !wanted.contains_key(table) {
                host.target.lock().unwrap().clear();
            }
        }
        let tracked: BTreeSet<IpAddr> = wanted
            .values()
            .flat_map(|t| t.keys().map(|(a, _)| *a))
            .collect();
        self.up.send_if_modified(|s| {
            let before = s.len();
            s.retain(|a| tracked.contains(a));
            s.len() != before
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::{
        BfdProfile, Interface, InterfaceAddress, RoutingTable, Subinterface, VrrpGroup,
        VrrpTrackBfd,
    };

    fn cfg(peers: &[&str]) -> Config {
        Config {
            routing_tables: vec![RoutingTable {
                name: "rt".into(),
                ..Default::default()
            }],
            bfd_profiles: vec![BfdProfile {
                name: "f".into(),
                ..Default::default()
            }],
            interfaces: vec![Interface {
                name: "eth1".into(),
                subinterfaces: vec![Subinterface {
                    routing_table: Some("rt".into()),
                    addresses: vec![InterfaceAddress {
                        address: "10.0.0.2/24".parse().unwrap(),
                        label: None,
                    }],
                    vrrp_groups: vec![VrrpGroup {
                        vrid: 1,
                        virtual_addresses: vec!["10.0.0.1".parse().unwrap()],
                        track_bfd: peers
                            .iter()
                            .map(|p| VrrpTrackBfd {
                                remote_address: p.parse().unwrap(),
                                profile: "f".into(),
                                decrement: 10,
                            })
                            .chain(std::iter::once(VrrpTrackBfd {
                                remote_address: "10.0.0.99".parse().unwrap(),
                                profile: "missing".into(),
                                decrement: 10,
                            }))
                            .collect(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn targets_per_table_skip_unknown_profiles() {
        let t = targets(&cfg(&["10.0.0.9"]));
        assert_eq!(t.len(), 1);
        assert_eq!(t["rt"].len(), 1);
        assert!(t["rt"].contains_key(&("10.0.0.9".parse().unwrap(), None)));
        assert!(targets(&Config::default()).is_empty());
    }

    #[tokio::test]
    async fn host_tracks_up_and_down_and_reconcile_prunes() {
        let tmp = tempfile::tempdir().unwrap();
        let (up_tx, up_rx) = watch::channel(BTreeSet::new());
        let (_sd_tx, sd_rx) = watch::channel(false);
        let mut tr = Tracker::new(tmp.path().join("wd.sock"), up_tx, sd_rx);
        tr.reconcile(&cfg(&["10.0.0.9", "10.0.0.8"]));
        let host = tr.tables["rt"].0.clone();
        assert_eq!(host.target().await.len(), 2);
        let p: IpAddr = "10.0.0.9".parse().unwrap();
        host.up(p, None).await;
        host.up("10.0.0.8".parse().unwrap(), None).await;
        assert!(up_rx.borrow().contains(&p));
        host.down(p, None, BfdDiag::NoDiagnostic).await;
        assert!(!up_rx.borrow().contains(&p));
        tr.reconcile(&cfg(&["10.0.0.9"]));
        assert!(up_rx.borrow().is_empty(), "untracked peer pruned");
        tr.reconcile(&Config::default());
        assert!(host.target().await.is_empty());
    }
}
