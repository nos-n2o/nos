//! Follows the config: one `link::run` task per subinterface with a
//! `dhcp-client`. A diff is only a trigger, the whole config is read again.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::future::join_all;
use futures::StreamExt;
use nos_proto::{loopback_table_name, Config, DiffScope, Event, Subinterface};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::link::{self, LinkConfig, Stop};
use crate::link_client::Links;
use crate::socket::Wire;
use crate::state::Shared;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// Insurance against a missed diff.
const REAPPLY_INTERVAL: Duration = Duration::from_secs(30);
/// More than a task needs to give its leases back.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// The clients of `cfg`.
pub fn desired(cfg: &Config) -> Vec<LinkConfig> {
    let mut out = Vec::new();
    let mut add = |interface: &str, aggregate: bool, subs: &[Subinterface]| {
        for s in subs {
            let mut profiles = cfg.dhcp_client_profiles.iter();
            let used =
                |p: &&nos_proto::schema::DhcpClientProfile| s.dhcp_client.as_ref() == Some(&p.name);
            if let Some(p) = profiles.find(used) {
                out.push(LinkConfig {
                    interface: interface.to_string(),
                    aggregate,
                    tag: s.tag,
                    table: s.routing_table.clone(),
                    profile: p.clone(),
                });
            }
        }
    };
    for i in &cfg.interfaces {
        add(&i.name, false, &i.subinterfaces);
    }
    for a in &cfg.port_aggregates {
        add(&a.name, true, &a.subinterfaces);
    }
    out
}

/// The addresses the config gives the router in `table`.
pub fn taken(cfg: &Config, table: Option<&str>) -> Vec<IpAddr> {
    let subs = cfg
        .interfaces
        .iter()
        .flat_map(|i| &i.subinterfaces)
        .chain(cfg.port_aggregates.iter().flat_map(|a| &a.subinterfaces))
        .map(|s| (s.routing_table.as_deref(), &s.addresses));
    let flat = cfg.interfaces.iter().map(|i| {
        let of_name = loopback_table_name(&i.name);
        (of_name.or(i.routing_table.as_deref()), &i.addresses)
    });
    let domains = cfg
        .broadcast_domains
        .iter()
        .map(|d| (d.routing_table.as_deref(), &d.addresses));
    let all = subs.chain(flat).chain(domains);
    all.filter(|(t, _)| *t == table)
        .flat_map(|(_, a)| a.iter().map(|a| a.address.addr()))
        .collect()
}

/// What the task of `old` gives back when its link becomes `new`. The same
/// client goes on with the lease; a family that is off, or another client id,
/// does not.
fn end_of(old: &LinkConfig, new: Option<&LinkConfig>) -> Stop {
    let keeps = |on: fn(&LinkConfig) -> bool| new.is_some_and(on);
    let same_id = new.is_some_and(|n| n.profile.client_id == old.profile.client_id);
    Stop {
        v4: !(keeps(|n| n.profile.ipv4) && same_id),
        v6: !keeps(|n| n.profile.ipv6),
    }
}

struct Handle {
    cfg: LinkConfig,
    taken: watch::Sender<Vec<IpAddr>>,
    stop: watch::Sender<Option<Stop>>,
    task: JoinHandle<()>,
}

impl Handle {
    async fn stop(mut self, how: Stop) {
        let _ = self.stop.send(Some(how));
        if tokio::time::timeout(STOP_GRACE, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
    }
}

/// The running tasks.
pub struct Clients {
    state: Shared,
    links: watch::Receiver<Links>,
    watchdog_socket: PathBuf,
    tasks: HashMap<String, Handle>,
}

impl Clients {
    /// No task yet.
    pub fn new(state: Shared, links: watch::Receiver<Links>, watchdog_socket: PathBuf) -> Self {
        Self {
            state,
            links,
            watchdog_socket,
            tasks: HashMap::new(),
        }
    }

    /// Makes the tasks those of `cfg`.
    pub async fn apply(&mut self, cfg: &Config) {
        let desired: HashMap<String, LinkConfig> =
            desired(cfg).into_iter().map(|l| (l.name(), l)).collect();
        let old: Vec<String> = self
            .tasks
            .iter()
            .filter(|(n, h)| h.task.is_finished() || desired.get(*n) != Some(&h.cfg))
            .map(|(n, _)| n.clone())
            .collect();
        let handles = old.iter().filter_map(|n| self.tasks.remove_entry(n));
        join_all(handles.map(|(n, h)| {
            let how = end_of(&h.cfg, desired.get(&n));
            h.stop(how)
        }))
        .await;
        for n in &old {
            self.state.remove(n);
        }
        for (name, l) in desired {
            let addresses = taken(cfg, l.table.as_deref());
            if let Some(h) = self.tasks.get(&name) {
                h.taken.send_if_modified(|t| {
                    let changed = *t != addresses;
                    *t = addresses;
                    changed
                });
                continue;
            }
            let (taken, taken_rx) = watch::channel(addresses);
            let (stop, stop_rx) = watch::channel(None);
            let task = tokio::spawn(link::run(
                l.clone(),
                taken_rx,
                self.links.clone(),
                self.state.clone(),
                self.watchdog_socket.clone(),
                Wire::default(),
                stop_rx,
            ));
            info!(interface = %name, profile = %l.profile.name, "dhcp client started");
            let handle = Handle {
                cfg: l,
                taken,
                stop,
                task,
            };
            self.tasks.insert(name, handle);
        }
    }

    /// The process ends: a lease is given back only with `release-on-shutdown`.
    pub async fn shutdown(&mut self) {
        let all = self.tasks.drain().map(|(_, h)| {
            let on = h.cfg.profile.release_on_shutdown;
            h.stop(Stop { v4: on, v6: on })
        });
        join_all(all).await;
    }
}

/// Follows `nos-configd` until `shutdown`.
pub async fn run(
    config_socket: PathBuf,
    mut clients: Clients,
    mut shutdown: watch::Receiver<bool>,
) {
    let scopes = vec![
        DiffScope::Interfaces,
        DiffScope::PortAggregates,
        DiffScope::BroadcastDomains,
        DiffScope::DhcpClientProfiles,
    ];
    while !*shutdown.borrow() {
        match nos_daemon::config::subscribe_diff(&config_socket, scopes.clone()).await {
            Ok(mut reader) => {
                info!(socket = %config_socket.display(), "connected to nos-configd diff stream");
                let mut reapply = tokio::time::interval(REAPPLY_INTERVAL);
                reapply.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        event = reader.next() => match event {
                            Some(Ok(Event::Diff(_))) => resync(&config_socket, &mut clients).await,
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
                        _ = reapply.tick() => resync(&config_socket, &mut clients).await,
                        _ = shutdown.changed() => break,
                    }
                }
            }
            Err(e) => warn!(error = %e, "failed to connect to nos-configd"),
        }
        tokio::select! {
            () = tokio::time::sleep(RECONNECT_DELAY) => {}
            _ = shutdown.wait_for(|s| *s) => {}
        }
    }
    clients.shutdown().await;
    info!("dhcp client reconciliation loop stopped");
}

async fn resync(config_socket: &Path, clients: &mut Clients) {
    match nos_daemon::config::fetch_config_versioned(config_socket).await {
        Ok((version, cfg)) => {
            clients.apply(&cfg).await;
            debug!(clients = clients.tasks.len(), "reconciled dhcp clients");
            nos_daemon::config::applied(version);
        }
        Err(e) => {
            warn!(error = %e, "failed to fetch running config, keeping previous state");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link_client::tests::link;
    use nos_proto::schema::DhcpClientProfile;
    use nos_proto::{
        DhcpClientState, InterfaceAddress, InterfaceEvent, InterfaceStatus, PortAggregate,
        SubinterfaceStatus,
    };
    use nos_test_support::{Fake, Fakes};

    fn address(a: &str) -> InterfaceAddress {
        InterfaceAddress {
            address: a.parse().unwrap(),
            label: None,
        }
    }

    fn config() -> Config {
        let sub = |tag, table: Option<&str>, a: &str| Subinterface {
            tag,
            dhcp_client: Some("p".into()),
            routing_table: table.map(Into::into),
            addresses: vec![address(a)],
            ..Default::default()
        };
        Config {
            dhcp_client_profiles: vec![DhcpClientProfile {
                name: "p".into(),
                ipv4: true,
                ipv6: true,
                ..Default::default()
            }],
            interfaces: vec![
                nos_proto::Interface {
                    name: "eth1".into(),
                    subinterfaces: vec![
                        sub(0, None, "10.0.0.1/24"),
                        sub(5, Some("red"), "10.0.0.2/24"),
                    ],
                    ..Default::default()
                },
                nos_proto::Interface {
                    name: "loopback-red".into(),
                    addresses: vec![address("10.255.0.1/32")],
                    ..Default::default()
                },
            ],
            port_aggregates: vec![PortAggregate {
                name: "b1".into(),
                subinterfaces: vec![sub(7, Some("red"), "10.0.0.3/24")],
                ..Default::default()
            }],
            broadcast_domains: vec![nos_proto::BroadcastDomain {
                name: "bd".into(),
                addresses: vec![address("10.0.0.4/24")],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn clients_and_taken_addresses_follow_the_config() {
        let mut cfg = config();
        let names: Vec<_> = desired(&cfg).iter().map(LinkConfig::name).collect();
        assert_eq!(names, ["eth1", "eth1.5", "b1.7"]);
        assert!(desired(&cfg)[2].aggregate);
        let in_table = |t| {
            let all = taken(&cfg, t);
            all.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(in_table(None), ["10.0.0.1", "10.0.0.4"]);
        assert_eq!(
            in_table(Some("red")),
            ["10.0.0.2", "10.0.0.3", "10.255.0.1"]
        );
        cfg.dhcp_client_profiles.clear();
        assert_eq!(desired(&cfg).len(), 0);
    }

    #[test]
    fn only_a_client_that_goes_away_gives_its_lease_back() {
        let old = desired(&config()).remove(0);
        let with = |f: fn(&mut LinkConfig)| {
            let mut n = old.clone();
            f(&mut n);
            end_of(&old, Some(&n))
        };
        let (all, none) = (Stop { v4: true, v6: true }, Stop::default());
        assert_eq!(end_of(&old, None), all);
        assert_eq!(with(|n| n.profile.distance = Some(3)), none);
        assert_eq!(with(|n| n.table = Some("red".into())), none);
        assert_eq!(
            with(|n| n.profile.ipv4 = false),
            Stop {
                v4: true,
                v6: false
            }
        );
        assert_eq!(
            with(|n| n.profile.ipv6 = false),
            Stop {
                v4: false,
                v6: true
            }
        );
        let id = with(|n| n.profile.client_id = Some("x".into()));
        assert_eq!(
            id,
            Stop {
                v4: true,
                v6: false
            }
        );
    }

    /// The tasks against fake daemons, on a link that is down: no socket.
    #[tokio::test]
    async fn tasks_start_keep_the_address_and_stop() {
        nos_pki::testing::shared().install("dhcpcd", "");
        let fakes = Fakes::start(&[
            Fake::Configd(Config::default()),
            Fake::Watchdog,
            Fake::Interfaced,
        ]);
        let interfaced = fakes.interfaced.as_ref().unwrap();
        let configd = fakes.configd.as_ref().unwrap();
        let mut cfg = config();
        cfg.port_aggregates.clear();
        cfg.interfaces[0].subinterfaces.truncate(1);
        cfg.interfaces[0].subinterfaces[0].addresses.clear();
        configd.set_config(cfg.clone());
        let lease = nos_proto::DhcpLeaseAddress {
            address: "10.0.0.50/24".parse().unwrap(),
            valid_secs: 600,
            preferred_secs: 600,
        };
        interfaced.set_interface(InterfaceStatus {
            name: "eth1".into(),
            addresses: Vec::new(),
            routing_table: None,
            switching_profile: None,
            port_aggregate: None,
            mtu: 1500,
            subinterfaces: vec![SubinterfaceStatus {
                tag: 0,
                addresses: Vec::new(),
                routing_table: None,
                mtu: 1500,
                link_local_address: None,
                link: None,
                shutdown: false,
                description: None,
                dhcp_leases: vec![lease],
            }],
            link_local_address: None,
            err_disabled: false,
            err_disable_sources: Vec::new(),
            speed_mbps: None,
            link: None,
            shutdown: false,
            description: None,
        });
        let mut links = Links::default();
        links.apply(InterfaceEvent::LinkSnapshot {
            observed: true,
            links: vec![link("eth1", 3, false)],
        });
        let (_links_tx, links_rx) = watch::channel(links);
        let state = Shared::default();
        let clients = Clients::new(state.clone(), links_rx, fakes.watchdog_socket());
        let (tx, rx) = watch::channel(false);
        let loop_task = tokio::spawn(run(fakes.config_socket(), clients, rx));
        // The address of the process before is known and pushed again.
        let pushed = |want: usize| move |r: &nos_proto::InterfaceRequest| matches!(r, nos_proto::InterfaceRequest::PushDhcpLease { leases, .. } if leases.len() == want);
        let wait = async |ok: &dyn Fn() -> bool| {
            for _ in 0..200 {
                if ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("never");
        };
        wait(&|| interfaced.take_pushed().iter().any(pushed(1))).await;
        let rows = state.snapshot().clients;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].address, Some(lease.address));
        assert_eq!(rows[0].state, DhcpClientState::NoLink);
        // Without the client the task ends and the last push has no lease.
        cfg.interfaces[0].subinterfaces[0].dhcp_client = None;
        configd.set_config(cfg.clone());
        configd.push_diff(nos_proto::ConfigDiff::default());
        wait(&|| interfaced.take_pushed().iter().any(pushed(0))).await;
        wait(&|| state.snapshot().clients.is_empty()).await;
        // Back again; the shutdown keeps the address.
        cfg.interfaces[0].subinterfaces[0].dhcp_client = Some("p".into());
        configd.set_config(cfg);
        configd.push_diff(nos_proto::ConfigDiff::default());
        wait(&|| interfaced.take_pushed().iter().any(pushed(1))).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(8), loop_task)
            .await
            .unwrap()
            .unwrap();
        assert!(!interfaced.take_pushed().iter().any(pushed(0)));
    }
}
