//! Steady-state loop: subscribes to `Interfaces`/`BroadcastDomains`/
//! `DhcpRelayProfiles`/`RoutingTables` diffs purely as a resync trigger and
//! re-fetches the whole config (`nos-radvd`'s shape), resolves VRF devices and
//! SVI bridges through the watchdog broker, and hands the result to the `Hub`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::StreamExt;
use nos_daemon::{ipc, watchdog};
use nos_proto::{DiffScope, Event, InterfaceEvent, InterfaceRequest, Role, ServiceRef};
use tokio::sync::watch;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::core::{self, BdInfo};
use crate::hub::{Hub, Resolved};

const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// Insurance against a missed diff; also retries a link whose device, VRF or
/// address did not exist yet.
const REAPPLY_INTERVAL: Duration = Duration::from_secs(5);

/// The VRF device of `table`; `None` for the default table (no VRF), and
/// `Err(())` while a named table has no device yet.
async fn vrf(
    watchdog_socket: &Path,
    cache: &mut HashMap<String, Option<String>>,
    table: Option<&String>,
) -> Result<Option<String>, ()> {
    let Some(t) = table else { return Ok(None) };
    if let Some(v) = cache.get(t) {
        return Ok(v.clone());
    }
    match nos_daemon::vrf::vrf_device(watchdog_socket, t).await {
        Some(v) => {
            cache.insert(t.clone(), Some(v.clone()));
            Ok(Some(v))
        }
        None => Err(()),
    }
}

async fn broadcast_domains(
    watchdog_socket: &Path,
    cfg: &nos_proto::Config,
) -> HashMap<String, BdInfo> {
    let mut out = HashMap::new();
    let wanted: Vec<&str> = cfg
        .broadcast_domains
        .iter()
        .filter(|d| d.dhcp_relay.is_some())
        .map(|d| d.name.as_str())
        .collect();
    if wanted.is_empty() {
        return out;
    }
    let Some(socket) = watchdog::resolve_once(watchdog_socket, &ServiceRef::Interfaces).await
    else {
        return out;
    };
    for name in wanted {
        let req = InterfaceRequest::GetBroadcastDomain {
            name: name.to_string(),
        };
        if let Some(InterfaceEvent::BroadcastDomain(s)) =
            ipc::one_shot(&socket, Role::Interfaced, req).await
            && let Some(bridge) = s.bridge_name
        {
            out.insert(
                name.to_string(),
                BdInfo {
                    bridge,
                    addrs: s.addresses.iter().map(|a| a.address).collect(),
                    table: s.routing_table,
                },
            );
        }
    }
    out
}

/// Every link whose VRF devices are known; a server in an unknown table is
/// left out, a link in one waits.
async fn resolve(watchdog_socket: &Path, cfg: &nos_proto::Config) -> Vec<Resolved> {
    let bds = broadcast_domains(watchdog_socket, cfg).await;
    let mut cache = HashMap::new();
    let mut out = Vec::new();
    for l in core::desired_links(cfg, &bds) {
        if vrf(watchdog_socket, &mut cache, l.table.as_ref())
            .await
            .is_err()
        {
            debug!(interface = %l.device, "dhcp relay waits for its VRF");
            continue;
        }
        let (mut srv4, mut srv6) = (Vec::new(), Vec::new());
        for (addr, table) in l.servers(false).into_iter().chain(l.servers(true)) {
            let Ok(dev) = vrf(watchdog_socket, &mut cache, table.as_ref()).await else {
                debug!(server = %addr, "dhcp relay server waits for its VRF");
                continue;
            };
            match addr {
                std::net::IpAddr::V4(a) => srv4.push((a, dev)),
                std::net::IpAddr::V6(a) => srv6.push((a, dev)),
            }
        }
        out.push(Resolved { cfg: l, srv4, srv6 });
    }
    out
}

pub async fn run(
    config_socket: PathBuf,
    watchdog_socket: PathBuf,
    hub: Hub,
    mut shutdown: watch::Receiver<bool>,
) {
    let scopes = vec![
        DiffScope::Interfaces,
        DiffScope::BroadcastDomains,
        DiffScope::DhcpRelayProfiles,
        DiffScope::RoutingTables,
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
                            Some(Ok(Event::Diff(_))) => resync(&config_socket, &watchdog_socket, &hub).await,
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
                        _ = reapply.tick() => resync(&config_socket, &watchdog_socket, &hub).await,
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
    hub.shutdown();
    info!("dhcp relay reconciliation loop stopped");
}

async fn resync(config_socket: &Path, watchdog_socket: &Path, hub: &Hub) {
    let cfg = match nos_daemon::config::fetch_config(config_socket).await {
        Ok(cfg) => cfg,
        Err(e) => {
            warn!(error = %e, "failed to fetch running config, keeping previous state");
            return;
        }
    };
    hub.apply(resolve(watchdog_socket, &cfg).await);
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::{DhcpRelayProfile, DhcpRelayServer};
    use nos_proto::{Config, Interface};

    fn cfg() -> Config {
        Config {
            dhcp_relay_profiles: vec![DhcpRelayProfile {
                name: "p".into(),
                servers: vec![
                    DhcpRelayServer {
                        address: "192.0.2.9".parse().unwrap(),
                        routing_table: None,
                    },
                    DhcpRelayServer {
                        address: "2001:db8::9".parse().unwrap(),
                        routing_table: Some("red".into()),
                    },
                ],
                ..Default::default()
            }],
            interfaces: vec![
                Interface {
                    name: "eth0".into(),
                    dhcp_relay: Some("p".into()),
                    ..Default::default()
                },
                Interface {
                    name: "eth1".into(),
                    dhcp_relay: Some("p".into()),
                    routing_table: Some("red".into()),
                    ..Default::default()
                },
            ],
            broadcast_domains: vec![nos_proto::BroadcastDomain {
                name: "bd1".into(),
                dhcp_relay: Some("p".into()),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn links_in_an_unknown_vrf_wait_and_servers_in_one_are_left_out() {
        let gone = Path::new("/nonexistent/watchdog.sock");
        let r = resolve(gone, &cfg()).await;
        // eth1 sits in table `red`, which has no device: it waits.
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].cfg.device, "eth0");
        assert_eq!(r[0].srv4.len(), 1);
        assert!(r[0].srv6.is_empty());
        assert!(broadcast_domains(gone, &cfg()).await.is_empty());
        let mut cache = HashMap::new();
        assert_eq!(vrf(gone, &mut cache, None).await, Ok(None));
        assert!(vrf(gone, &mut cache, Some(&"red".to_string()))
            .await
            .is_err());
        cache.insert("red".into(), Some("vrf-red".into()));
        assert_eq!(
            vrf(gone, &mut cache, Some(&"red".to_string())).await,
            Ok(Some("vrf-red".into()))
        );
    }

    #[tokio::test]
    async fn the_loop_survives_a_missing_configd_and_stops() {
        let hub = Hub::new(crate::state::Shared::default());
        let (tx, rx) = watch::channel(false);
        let t = tokio::spawn(run(
            "/nonexistent/c.sock".into(),
            "/nonexistent/w.sock".into(),
            hub.clone(),
            rx,
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .unwrap()
            .unwrap();
        resync(
            Path::new("/nonexistent/c"),
            Path::new("/nonexistent/w"),
            &hub,
        )
        .await;
    }
}
