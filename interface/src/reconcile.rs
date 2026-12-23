use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use nos_proto::{DiffScope, Event};
use tokio::sync::{broadcast, watch, RwLock};
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::driver::links::LinkEvent;
use crate::driver::InterfaceDriver;
use crate::state::{build_from_config, Interfaces};
use nos_daemon::config;

/// Fixed reconnect delay for the config subscription, matching
/// `nos-rib`'s `reconcile::RECONNECT_DELAY`/`nos-watchdog`'s
/// `bgp_instances::RECONNECT_DELAY` for consistency across the codebase's
/// config-subscribing consumers.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// How often to re-apply desired state even without a new config diff.
/// Needed because `nos-interfaced` depends on an external, non-config
/// condition — the owning `nos-ribd` instance having allocated/created its
/// VRF, reported over IPC (see `driver::linux`) — that no config commit
/// ever signals; this is what makes that dependency eventually converge.
const REAPPLY_INTERVAL: Duration = Duration::from_secs(10);

/// A new netdev (the VRF `nos-ribd` just created is one) wakes a resync
/// (#1768); the delay lets a burst of devices (our own bridges, bonds) settle.
const LINK_ADDED_DEBOUNCE: Duration = Duration::from_millis(200);

/// Runs until `shutdown` fires. Subscribes to `Interfaces`, `BroadcastDomains`,
/// `SwitchingProfiles`, and `PortAggregates` diffs purely as an edge
/// trigger: every `Event::Diff` received (including the first, synthesized
/// one) causes a full `resync` — a fresh `Request::Get` plus a from-scratch
/// `Interfaces` rebuild — rather than incremental diff application, since
/// `SectionDiff`/`FieldDiff` only carry pre-formatted display strings, not
/// structured data (mirrors `nos-rib`'s `reconcile::run`). `BroadcastDomains`/
/// `SwitchingProfiles`/`PortAggregates` are included so a domain/profile/
/// aggregate-only edit (no `Interface` object itself touched) still
/// triggers a resync — otherwise a newly added `BroadcastDomain`/
/// `PortAggregate` wouldn't get its bridge/bond created until some
/// unrelated interface change happened to resync anyway. A periodic tick
/// alongside the diff stream also triggers `resync`, independent of any
/// config change — see `REAPPLY_INTERVAL`.
pub async fn run(
    config_socket: PathBuf,
    interfaces: Arc<RwLock<Interfaces>>,
    driver: Arc<dyn InterfaceDriver>,
    mut shutdown: watch::Receiver<bool>,
) {
    let scopes = vec![
        DiffScope::Interfaces,
        DiffScope::BroadcastDomains,
        DiffScope::SwitchingProfiles,
        DiffScope::PortAggregates,
        DiffScope::SpanningTree,
        DiffScope::MirrorSessions,
        DiffScope::RoutingTables,
    ];
    while !*shutdown.borrow() {
        match config::subscribe_diff(&config_socket, scopes.clone()).await {
            Ok(mut reader) => {
                info!(socket = %config_socket.display(), "connected to nos-configd diff stream");
                let mut reapply = tokio::time::interval(REAPPLY_INTERVAL);
                reapply.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // Consume the immediate first tick: the diff stream's own
                // synthesized first `Event::Diff` already triggers a
                // resync, so this would otherwise be a redundant duplicate.
                reapply.tick().await;
                let mut link_rx = driver.watch_links().rx;
                loop {
                    tokio::select! {
                        added = next_link_added(&mut link_rx) => {
                            if added {
                                sleep(LINK_ADDED_DEBOUNCE).await;
                                resync(&config_socket, &interfaces, driver.as_ref()).await;
                            }
                        }
                        event = reader.next() => match event {
                            Some(Ok(Event::Diff(_))) => {
                                resync(&config_socket, &interfaces, driver.as_ref()).await;
                            }
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                warn!(error = %e, "error reading diff stream, reconnecting");
                                break;
                            }
                            None => {
                                warn!(socket = %config_socket.display(), "diff stream closed, reconnecting");
                                break;
                            }
                        },
                        _ = reapply.tick() => {
                            resync(&config_socket, &interfaces, driver.as_ref()).await;
                            debug!(evt = "interface-reapply-done", "interface reapply tick done");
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
        if wait_or_shutdown(RECONNECT_DELAY, &mut shutdown).await {
            break;
        }
    }

    info!("reconciliation loop stopped");
}

/// Resolves `true` once a device was added (or events were missed); pends
/// forever without a receiver (noop driver). `false` for other events.
async fn next_link_added(rx: &mut Option<broadcast::Receiver<LinkEvent>>) -> bool {
    let Some(rx) = rx else {
        return std::future::pending().await;
    };
    match rx.recv().await {
        Ok(LinkEvent::Added(_)) | Err(broadcast::error::RecvError::Lagged(_)) => true,
        Ok(_) => false,
        // Hub gone (driver dropped): stop waking, the tick stays.
        Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
    }
}

async fn resync(
    config_socket: &Path,
    interfaces: &Arc<RwLock<Interfaces>>,
    driver: &dyn InterfaceDriver,
) {
    match config::fetch_config_versioned(config_socket).await {
        Ok((version, cfg)) => {
            if let Err(e) = driver
                .ensure_mirror_devices(&crate::driver::erspan::specs(&cfg))
                .await
            {
                warn!(error = %e, "failed to reconcile the erspan devices");
            }
            // macsec devices first: the interface `apply` below configures them (#1847).
            if let Err(e) = driver
                .ensure_macsec_links(&crate::driver::macsec::specs(&cfg))
                .await
            {
                warn!(error = %e, "failed to reconcile the macsec links");
            }
            let previous = interfaces.read().await.clone();
            let mut new_interfaces = build_from_config(&cfg, driver, &previous).await;
            debug!(
                count = cfg.interfaces.len(),
                evt = "reconciled-interfaces",
                "reconciled interfaces"
            );
            // A push (lacpd, bfdd, stpd) may have landed while the build ran:
            // `live` holds the newest, so it wins and is re-applied (#617).
            let mut live = interfaces.write().await;
            let adopted = new_interfaces.adopt_pushed(&live);
            *live = new_interfaces;
            drop(live);
            driver.applied();
            for i in adopted.interfaces {
                if let Err(e) = driver.apply(&i).await {
                    warn!(interface = %i.name, error = %e, "failed to re-apply pushed state");
                }
            }
            for a in adopted.aggregates {
                if let Err(e) = driver.ensure_port_aggregate(&a).await {
                    warn!(port_aggregate = %a.name, error = %e, "failed to re-apply err-disabled");
                }
            }
            for (port, state) in adopted.stp_writes {
                if let Err(e) = driver.set_bridge_port_state(&port, state).await {
                    warn!(port = ?port, error = %e, "failed to re-apply bridge port state");
                }
            }
            // VRRP macvlans (#1766): idempotent, so every resync.
            let specs = interfaces.read().await.vrrp_specs().to_vec();
            if let Err(e) = driver.apply_vrrp(&specs).await {
                warn!(error = %e, "failed to apply the vrrp virtual routers");
            }
            // MACsec associations (#1847): idempotent, so every resync.
            let states = interfaces.read().await.macsec_states();
            for s in states {
                if let Err(e) = driver.apply_macsec(&s).await {
                    warn!(interface = %s.interface, error = %e, "failed to apply the macsec associations");
                }
            }
            // Conversation steering (#895): idempotent, so every resync.
            let desired: Vec<_> = {
                let live = interfaces.read().await;
                live.aggregate_names()
                    .iter()
                    .map(|a| live.steering_state(a))
                    .collect()
            };
            for d in desired {
                if let Err(e) = driver.apply_conversation_steering(&d).await {
                    warn!(port_aggregate = %d.aggregate, error = %e, "failed to apply conversation steering");
                }
            }
            config::applied(version);
        }
        Err(e) => {
            warn!(error = %e, "failed to fetch running config, keeping previous state");
        }
    }
}

/// Local copy of `nos-watchdog::supervisor::wait_or_shutdown` — not
/// imported, per the star-dependency rule.
async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = sleep(delay) => false,
        _ = shutdown.changed() => *shutdown.borrow(),
    }
}
