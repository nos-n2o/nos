//! Keeps this domain's `Fdb` in step with the running config: subscribes to
//! the relevant diffs purely as a resync trigger (always re-fetching the whole
//! config, like `nos-ribd`), and also resyncs on a fixed tick, since the
//! bridge and VTEP address becoming available are external conditions no
//! config diff signals.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use nos_proto::evpn_id::{parse_esi, parse_rd, parse_rt};
use nos_proto::{BroadcastDomain, Config, DiffScope, Event};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::driver::is_advertisable_ip;
use crate::fdb::{EsPort, Fdb, Ready, TICK};
use crate::interface_client;
use nos_daemon::config;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);

pub async fn run(
    config_socket: PathBuf,
    watchdog_socket: PathBuf,
    domain: String,
    fdb: Arc<Fdb>,
    mut shutdown: watch::Receiver<bool>,
) {
    let scopes = vec![
        DiffScope::BroadcastDomains,
        DiffScope::Interfaces,
        DiffScope::BgpInstances,
        DiffScope::RoutingTables,
        DiffScope::PortAggregates,
        DiffScope::SwitchingProfiles,
    ];
    // `esi-auto` aggregates currently waiting for a partner (log once per entry).
    let mut waiting = HashSet::new();
    'outer: while !*shutdown.borrow() {
        let mut events = match config::subscribe_diff(&config_socket, scopes.clone()).await {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "failed to subscribe to config diffs, retrying");
                tokio::select! {
                    () = tokio::time::sleep(RECONNECT_DELAY) => continue,
                    _ = shutdown.changed() => break,
                }
            }
        };
        let mut retry = next_retry(
            None,
            resync(
                &config_socket,
                &watchdog_socket,
                &domain,
                &fdb,
                &mut waiting,
            )
            .await,
        );
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                ev = events.next() => match ev {
                    Some(Ok(Event::Diff(_))) => {}
                    Some(Ok(_)) => continue,
                    Some(Err(_)) | None => {
                        warn!("config subscription dropped, reconnecting");
                        tokio::select! {
                            () = tokio::time::sleep(RECONNECT_DELAY) => continue 'outer,
                            _ = shutdown.changed() => break 'outer,
                        }
                    }
                },
                _ = tick.tick() => {}
                () = async {
                    match retry {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending().await,
                    }
                } => {}
                _ = shutdown.changed() => break 'outer,
            }
            let complete = resync(
                &config_socket,
                &watchdog_socket,
                &domain,
                &fdb,
                &mut waiting,
            )
            .await;
            retry = next_retry(retry, complete);
        }
    }
    info!(domain = %domain, "reconciliation loop stopped");
}

async fn resync(
    config_socket: &Path,
    watchdog_socket: &Path,
    domain: &str,
    fdb: &Fdb,
    waiting: &mut HashSet<String>,
) -> bool {
    let cfg = match config::fetch_config(config_socket).await {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "failed to fetch running config, keeping previous state");
            return false;
        }
    };
    let mut pending = false;
    let ready = match cfg.broadcast_domains.iter().find(|d| d.name == domain) {
        Some(d) => resolve(&cfg, d, watchdog_socket, waiting, &mut pending).await,
        // The watchdog stops this process when the domain goes; until it does,
        // hold nothing.
        None => None,
    };
    let complete = ready.is_some() && !pending;
    fdb.set_ready(ready).await;
    complete
}

/// Delay before the next retry while something this domain needs is missing
/// (the VTEP address, the bridge, a bond, the IP-VRF; no event reaches this
/// daemon): 1 s doubling to `TICK`; `None` once complete (#1768).
fn next_retry(prev: Option<Duration>, complete: bool) -> Option<Duration> {
    if complete {
        return None;
    }
    Some(prev.map_or(Duration::from_secs(1), |d| (d * 2).min(TICK)))
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_the_tick_and_resets() {
        let mut d = next_retry(None, false);
        assert_eq!(d, Some(Duration::from_secs(1)));
        for want in [2, 4, 8, 16, 32, 60, 60] {
            d = next_retry(d, false);
            assert_eq!(d, Some(Duration::from_secs(want)));
        }
        assert_eq!(next_retry(d, true), None);
    }
}

/// `None` while anything needed is missing — logged at `debug`, retried by the
/// tick (a bridge or address that isn't there *yet* is the normal case).
async fn resolve(
    cfg: &Config,
    d: &BroadcastDomain,
    watchdog_socket: &Path,
    waiting: &mut HashSet<String>,
    pending: &mut bool,
) -> Option<Ready> {
    let vni = d.vni?;
    let (Some(rd), Some(source), Some(instance)) = (
        d.rd.as_deref().and_then(parse_rd),
        d.vtep_source.as_ref(),
        d.mac_redistribute.clone(),
    ) else {
        debug!(domain = %d.name, "evpn config incomplete (needs rd, vtep-source and redistribute), idle");
        return None;
    };
    let table = cfg
        .bgp_instances
        .iter()
        .find(|i| i.name == instance)
        .and_then(|i| i.routing_table.as_deref());
    let Some((vtep, underlay)) =
        interface_client::resolve_vtep(watchdog_socket, table, source).await
    else {
        debug!(domain = %d.name, "vtep-source has no address yet");
        return None;
    };
    let Some(bridge) = interface_client::bridge_name(watchdog_socket, &d.name).await else {
        debug!(domain = %d.name, "bridge not created by nos-interfaced yet");
        return None;
    };
    let rts = |v: &[String]| v.iter().filter_map(|r| parse_rt(r)).collect();
    let es_ports = es_ports(cfg, &d.name, watchdog_socket, waiting, pending).await;
    // RFC 9135 symmetric IRB: the SVI's table is an IP-VRF on our instance
    // (validated at commit). Unanswered = asymmetric for now; the tick retries.
    let irb_table = d.routing_table.as_deref().filter(|t| {
        cfg.routing_tables.iter().any(|rt| {
            rt.name == *t
                && rt.evpn.l3_vni.is_some()
                && rt.evpn.bgp_instance.as_deref() == Some(instance.as_str())
        })
    });
    let irb = match irb_table {
        Some(t) => {
            let irb = interface_client::evpn_irb(watchdog_socket, t).await;
            if irb.is_none() {
                *pending = true;
                debug!(domain = %d.name, table = %t, "ip-vrf not up yet, mac+ip routes asymmetric");
            }
            irb
        }
        None => None,
    };
    Some(Ready {
        vni,
        bridge,
        vtep,
        underlay,
        rd,
        rt_import: rts(&d.route_targets_import),
        rt_export: rts(&d.route_targets_export),
        bgp_instance: instance.clone(),
        arp: d.arp_redistribute.as_deref() == Some(instance.as_str()),
        connected: if d.connected_redistribute.as_deref() == Some(instance.as_str()) {
            d.addresses
                .iter()
                .map(|a| a.address.addr())
                .filter(|ip| is_advertisable_ip(*ip))
                .collect()
        } else {
            Vec::new()
        },
        es_ports,
        neigh_suppress: d.neigh_suppress,
        igmp_snooping: d.igmp_snooping,
        mld_snooping: d.mld_snooping,
        leave_sync_delta: d.leave_sync_delta.unwrap_or(1),
        anycast_mac: nos_proto::schema::vrrp::effective_anycast_mac(cfg, &d.name),
        max_remote_macs: d.max_remote_macs,
        irb,
        inner_vlans: cfg.inner_vlans(&d.name),
        oism: oism_of(cfg, d),
    })
}

/// The domain's OISM settings (RFC 9625): its SVI's table runs OISM.
fn oism_of(cfg: &Config, d: &BroadcastDomain) -> Option<crate::oism::OismReady> {
    let t = cfg
        .routing_tables
        .iter()
        .find(|t| Some(&t.name) == d.routing_table.as_ref())
        .filter(|t| t.multicast_routing.enabled && t.multicast_routing.oism.enabled)?;
    let o = &t.multicast_routing.oism;
    Some(crate::oism::OismReady {
        table: t.name.clone(),
        sbd: d.oism_sbd,
        ipmg: o.ipmg,
        peg: o.peg,
        pim: d.multicast.pim.enabled,
        pmsi_vni: d.oism_pmsi_vni,
        sbd_pmsi_vni: cfg
            .broadcast_domains
            .iter()
            .find(|x| x.oism_sbd && x.routing_table == d.routing_table)
            .and_then(|x| x.oism_pmsi_vni),
        case: o.tenant_router_case,
        gateway: o.gateway_bd.as_ref() == Some(&d.name),
    })
}

/// The bridge ports of `domain` that attach an Ethernet Segment: each port
/// aggregate with an `esi` (or an `esi-auto` one whose partner `nos-lacpd`
/// has derived an ESI from) whose switching profile has `domain` as a member,
/// as the bond itself (untagged member) or its `<bond>.<tag>` VLAN sub-link
/// (`Dot1q`). A bond `nos-interfaced` hasn't created yet is skipped and
/// picked up by the tick; so is an `esi-auto` aggregate without a partner.
async fn es_ports(
    cfg: &Config,
    domain: &str,
    watchdog_socket: &Path,
    waiting: &mut HashSet<String>,
    pending: &mut bool,
) -> Vec<EsPort> {
    let mut out = Vec::new();
    for agg in &cfg.port_aggregates {
        let explicit = agg.esi.as_deref().and_then(parse_esi);
        if explicit.is_none() && !agg.esi_auto {
            continue;
        }
        let Some(profile) = agg
            .switching_profile
            .as_ref()
            .and_then(|n| cfg.switching_profiles.iter().find(|p| &p.name == n))
        else {
            continue;
        };
        let Some(member) = profile
            .members
            .iter()
            .find(|m| m.broadcast_domain == domain)
        else {
            continue;
        };
        let Some(info) = interface_client::port_aggregate(watchdog_socket, &agg.name).await else {
            *pending = true;
            continue;
        };
        let Some(bond) = info.bond_name else {
            debug!(aggregate = %agg.name, "bond not created by nos-interfaced yet");
            *pending = true;
            continue;
        };
        let derived = info.derived_esi.as_deref().and_then(|s| {
            let e = parse_esi(s);
            if e.is_none() {
                warn!(aggregate = %agg.name, derived_esi = %s, "unparsable derived esi, ignored");
            }
            e
        });
        let esi = explicit.or(if agg.esi_auto { derived } else { None });
        if note_waiting(waiting, &agg.name, esi.is_none()) {
            info!(aggregate = %agg.name, evt = "esi-auto-waiting-for-lacp-partner", "esi-auto waiting for lacp partner");
        }
        let Some(esi) = esi else {
            *pending = true;
            continue;
        };
        let port = member.tag.link_name(&bond);
        out.push(EsPort {
            port,
            esi,
            single_active: agg.redundancy_mode == nos_proto::EsRedundancy::SingleActive,
            df_algorithm: agg.df_algorithm,
            df_preference: agg
                .df_preference
                .unwrap_or(nos_proto::evpn_id::DF_PREF_DEFAULT),
        });
    }
    out
}

/// Tracks aggregates waiting for an ESI; `true` only when `name` newly
/// enters the waiting set (the caller logs then, so the tick stays quiet).
fn note_waiting(waiting: &mut HashSet<String>, name: &str, is_waiting: bool) -> bool {
    if is_waiting {
        waiting.insert(name.to_string())
    } else {
        waiting.remove(name);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oism_needs_a_table_with_oism_and_multicast_routing() {
        let mut cfg = Config::default();
        let mut t = nos_proto::RoutingTable {
            name: "t1".into(),
            ..Default::default()
        };
        t.multicast_routing.enabled = true;
        t.multicast_routing.oism.enabled = true;
        t.multicast_routing.oism.peg = true;
        cfg.routing_tables.push(t);
        let mut d = BroadcastDomain {
            name: "sbd".into(),
            routing_table: Some("t1".into()),
            oism_sbd: true,
            oism_pmsi_vni: Some(7000),
            ..Default::default()
        };
        let o = oism_of(&cfg, &d).unwrap();
        assert!(o.sbd && o.peg && !o.ipmg && !o.pim);
        assert_eq!((o.table.as_str(), o.pmsi_vni), ("t1", Some(7000)));
        cfg.routing_tables[0].multicast_routing.oism.enabled = false;
        assert!(oism_of(&cfg, &d).is_none());
        d.routing_table = None;
        assert!(oism_of(&cfg, &d).is_none());
    }

    #[test]
    fn waiting_is_logged_once_per_transition() {
        let mut w = HashSet::new();
        assert!(note_waiting(&mut w, "bond1", true));
        assert!(!note_waiting(&mut w, "bond1", true));
        assert!(!note_waiting(&mut w, "bond1", false));
        assert!(note_waiting(&mut w, "bond1", true));
    }
}
