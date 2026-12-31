//! Binds `--listen-socket` and serves `IsisRequest` from the live circuit
//! state: `show isis neighbor`, `interface`, `database` and `route`, and takes
//! the redistributed routes `nos-ribd` pushes.

use std::path::Path;
use std::time::Instant;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{
    IpcCodec, IsisEvent, IsisInterfaceSummary, IsisLevel, IsisNeighborSummary, IsisRequest, Role,
};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, trace, warn};

use crate::adjacency::Adjacencies;
use crate::circuit::{CircuitShared, Shared};
use crate::instance::Instance;

/// Binds the listener and serves until aborted.
pub fn start(
    listen_socket: &Path,
    inst: Instance,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "isis IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, inst)))
}

/// Who may send what; no wildcard arm, so a new request must be classified.
/// Queries: people, and `nos-restd` on their behalf. `RedistributeRoutes`:
/// `nos-ribd`, fire-and-forget.
#[must_use]
pub fn allowed(role: Role, req: &IsisRequest) -> bool {
    match req {
        IsisRequest::GetNeighbors
        | IsisRequest::GetInterfaces
        | IsisRequest::GetDatabase
        | IsisRequest::GetRoutes
        | IsisRequest::GetStatus
        | IsisRequest::GetSegmentRouting => matches!(role, Role::User | Role::Restd),
        IsisRequest::RedistributeRoutes(_) => role == Role::Ribd,
        IsisRequest::SubscribeTopology => role == Role::Bgpd,
    }
}

async fn accept_loop(listener: Listener, inst: Instance) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, inst.clone()));
    }
}

async fn serve(incoming: Incoming, inst: Instance) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle_connection(stream, role, inst).await,
        Err(e) => debug!(error = %e, "isis IPC handshake refused"),
    }
}

async fn handle_connection(stream: Stream, role: Role, inst: Instance) {
    let shared = inst.shared.clone();
    // The parts of a chunked `Full`, until its closing frame.
    let mut staged: Vec<nos_proto::RedistributedRoute> = Vec::new();
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<IsisRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<IsisEvent>::default());
    while let Some(msg) = reader.next().await {
        let req = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "isis IPC read error");
                break;
            }
        };
        if !allowed(role, &req) {
            warn!(
                role = role.as_str(),
                "isis request refused: this role may not send it"
            );
            break;
        }
        let event = match req {
            IsisRequest::GetNeighbors => {
                trace!("serving isis neighbor query");
                IsisEvent::Neighbors(neighbors(&shared, Instant::now()))
            }
            IsisRequest::SubscribeTopology => {
                let feed = &inst.topology;
                return feed
                    .serve(&mut reader, &mut writer, IsisEvent::Topology)
                    .await;
            }
            IsisRequest::GetInterfaces => IsisEvent::Interfaces(interfaces(&shared)),
            IsisRequest::GetStatus => {
                IsisEvent::Status(status(&inst.engine.lock(), Instant::now()))
            }
            IsisRequest::GetSegmentRouting => {
                IsisEvent::SegmentRouting(inst.engine.lock().sr_summary())
            }
            IsisRequest::GetDatabase => {
                IsisEvent::Database(inst.engine.lock().database(Instant::now()))
            }
            IsisRequest::GetRoutes => {
                let names = ifnames(&shared);
                let name = |i: u32| names.get(&i).cloned().unwrap_or_else(|| i.to_string());
                IsisEvent::Routes(inst.engine.lock().route_summaries(&name))
            }
            IsisRequest::RedistributeRoutes(update) => {
                use nos_proto::RedistributeUpdate::{Full, FullPart};
                let update = match update {
                    FullPart(r) => {
                        staged.extend(r);
                        continue;
                    }
                    Full(r) => {
                        staged.extend(r);
                        Full(std::mem::take(&mut staged))
                    }
                    u => u,
                };
                inst.engine.lock().redistribute(update);
                continue;
            }
        };
        if writer.send(event).await.is_err() {
            break;
        }
    }
}

/// Kernel interface index to circuit name, for `show isis route`.
fn ifnames(shared: &Shared) -> std::collections::HashMap<u32, String> {
    shared
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, c)| c.ifindex != 0)
        .map(|(n, c)| (c.ifindex, n.clone()))
        .collect()
}

fn mac(m: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Every adjacency of every circuit, ordered by interface, level, system ID.
#[must_use]
pub fn neighbors(shared: &Shared, now: Instant) -> Vec<IsisNeighborSummary> {
    let mut out = Vec::new();
    for (name, c) in shared.lock().unwrap().iter() {
        let Some(adj) = &c.adj else { continue };
        for (level, n) in adj.neighbors() {
            out.push(IsisNeighborSummary {
                system_id: n.system_id.to_string(),
                hostname: n.hostname.clone(),
                interface: name.clone(),
                level,
                state: n.state,
                snpa: mac(n.snpa),
                hold_time_secs: u32::try_from(n.deadline.saturating_duration_since(now).as_secs())
                    .unwrap_or(u32::MAX),
                area_addresses: n.areas.iter().map(|a| hex(a)).collect(),
                priority: n.priority,
                three_way: n.three_way,
                ipv4_address: n.ipv4.first().copied(),
                ipv6_address: n.ipv6.first().copied(),
                bfd: adj.bfd_state(n).map(str::to_string),
                topologies: n.topologies.clone(),
                restart_hold_secs: n
                    .restart_until
                    .filter(|t| *t > now)
                    .map(|t| crate::restart::secs(t.saturating_duration_since(now))),
            });
        }
    }
    out.sort_by(|a, b| {
        (&a.interface, a.level, &a.system_id).cmp(&(&b.interface, b.level, &b.system_id))
    });
    out
}

fn dis_text(adj: Option<&Adjacencies>, level: IsisLevel) -> Option<String> {
    adj.and_then(|a| a.dis(level)).map(|d| d.to_string())
}

fn interface_row(name: &str, c: &CircuitShared) -> IsisInterfaceSummary {
    let adj = c.adj.as_ref();
    let broadcast = c.spec.network == nos_proto::schema::IsisNetworkType::Broadcast;
    IsisInterfaceSummary {
        interface: name.to_string(),
        circuit_type: c.spec.circuit_type.as_str().to_string(),
        network_type: c.spec.network.as_str().to_string(),
        state: if c.up { "up" } else { "down" }.to_string(),
        dis_level_1: broadcast.then(|| dis_text(adj, IsisLevel::L1)).flatten(),
        dis_level_2: broadcast.then(|| dis_text(adj, IsisLevel::L2)).flatten(),
        metric_level_1: c.spec.metric[0],
        metric_level_2: c.spec.metric[1],
        adjacency_count: u32::try_from(adj.map_or(0, Adjacencies::up_count)).unwrap_or(u32::MAX),
        padded_hellos: c.stats.padded_hellos,
        oversize_dropped: c.stats.oversize_dropped,
        auth_failures: c.stats.auth_failures,
    }
}

/// The instance status: the authentication failure counters per level, the
/// configured restart mode, the RFC 8706 restart state and timers, and the
/// configured topologies.
#[must_use]
pub fn status(engine: &crate::engine::Engine, now: Instant) -> nos_proto::IsisStatus {
    use nos_proto::schema::IsisRestartMode;
    let cfg = engine.cfg.as_ref();
    let mode = match cfg.map_or(IsisRestartMode::default(), |c| c.restart_mode) {
        IsisRestartMode::Helper => "helper",
        IsisRestartMode::Restarter => "restarter",
        IsisRestartMode::Off => "off",
    };
    let mut topologies = vec![0];
    if cfg.is_some_and(|c| c.mt_ipv6) {
        topologies.push(crate::packet::MT_IPV6);
    }
    nos_proto::IsisStatus {
        restart_mode: mode.to_string(),
        restart_state: engine.restart.phase().as_str().to_string(),
        t3_remaining_secs: engine.restart.t3_remaining(now),
        t2_level_1_remaining_secs: engine.restart.t2_remaining(IsisLevel::L1, now),
        t2_level_2_remaining_secs: engine.restart.t2_remaining(IsisLevel::L2, now),
        auth_failures_level_1: engine.stats.auth_failures[0],
        auth_failures_level_2: engine.stats.auth_failures[1],
        topologies,
    }
}

/// Every circuit, ordered by name.
#[must_use]
pub fn interfaces(shared: &Shared) -> Vec<IsisInterfaceSummary> {
    shared
        .lock()
        .unwrap()
        .iter()
        .map(|(name, c)| interface_row(name, c))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::adjacency::CircuitConfig;
    use crate::circuit::{CircuitSpec, Stats};
    use crate::packet::{IihP2p, SystemId, Tlv};
    use nos_pki::PeerId;
    use nos_proto::schema::{IsisNetworkType, IsisType};

    fn spec() -> CircuitSpec {
        CircuitSpec {
            name: "eth1".into(),
            device: "eth1".into(),
            interface: "eth1".into(),
            tag: 0,
            network: IsisNetworkType::PointToPoint,
            circuit_type: IsisType::Level1And2,
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: None,
            hello_interval: [10, 10],
            hello_multiplier: 3,
            priority: [64, 64],
            metric: [10, 20],
            passive: false,
            padding: true,
            hello_auth: None,
            mt_ipv6: false,
        }
    }

    fn shared_with_neighbor(now: Instant) -> Shared {
        let s = spec();
        let mut adj = Adjacencies::new(CircuitConfig {
            network: s.network,
            circuit_type: s.circuit_type,
            system_id: s.system_id,
            areas: s.areas.clone(),
            hello_interval: s.hello_interval,
            hello_multiplier: 3,
            priority: s.priority,
            snpa: [2, 0, 0, 0, 0, 1],
            circuit_id: 1,
            ext_circuit_id: 7,
            hostname: None,
            mt_ipv6: false,
        });
        adj.on_p2p_iih(
            now,
            [2, 0, 0, 0, 0, 2],
            &IihP2p {
                circuit_type: 3,
                source: SystemId([0, 0, 0, 0, 0, 2]),
                holding_time: 30,
                local_circuit_id: 4,
                tlvs: vec![
                    Tlv::AreaAddresses(vec![vec![0x49, 0, 1]]),
                    Tlv::Hostname("peer".into()),
                ],
            },
        );
        let shared: Shared = Arc::default();
        shared.lock().unwrap().insert(
            "eth1".into(),
            CircuitShared {
                spec: s,
                adj: Some(adj),
                stats: Stats {
                    padded_hellos: 5,
                    auth_failures: 3,
                    ..Stats::default()
                },
                up: true,
                ifindex: 2,
                mtu: 1500,
                prefixes: Vec::new(),
            },
        );
        shared
    }

    #[test]
    fn a_neighbor_in_planned_restart_shows_its_hold() {
        use crate::packet::{restart_flag, RestartTlv};
        let now = Instant::now();
        let shared = shared_with_neighbor(now);
        assert_eq!(neighbors(&shared, now)[0].restart_hold_secs, None);
        {
            let mut g = shared.lock().unwrap();
            let adj = g.get_mut("eth1").unwrap().adj.as_mut().unwrap();
            adj.set_restart(crate::restart::HelloGr {
                enabled: true,
                own: crate::restart::Own::Normal,
            });
            adj.on_p2p_iih(
                now,
                [2, 0, 0, 0, 0, 2],
                &IihP2p {
                    circuit_type: 3,
                    source: SystemId([0, 0, 0, 0, 0, 2]),
                    holding_time: 30,
                    local_circuit_id: 4,
                    tlvs: vec![
                        Tlv::AreaAddresses(vec![vec![0x49, 0, 1]]),
                        Tlv::Restart(RestartTlv {
                            flags: restart_flag::PR,
                            remaining_time: Some(80),
                            neighbor: None,
                        }),
                    ],
                },
            );
        }
        let n = neighbors(&shared, now + Duration::from_secs(10));
        assert_eq!(n[0].restart_hold_secs, Some(70));
        assert_eq!(n[0].bfd, None);
        let n = neighbors(&shared, now + Duration::from_secs(80));
        assert_eq!(n[0].restart_hold_secs, None);
    }

    #[test]
    fn summaries_carry_the_neighbor_and_the_circuit() {
        let now = Instant::now();
        let shared = shared_with_neighbor(now);
        let n = neighbors(&shared, now + Duration::from_secs(5));
        assert_eq!(n.len(), 2, "one row per level");
        assert_eq!(n[0].system_id, "0000.0000.0002");
        assert_eq!(n[0].hostname.as_deref(), Some("peer"));
        assert_eq!(n[0].hold_time_secs, 25);
        assert_eq!(n[0].snpa, "02:00:00:00:00:02");
        assert_eq!(n[0].area_addresses, vec!["490001".to_string()]);
        assert_eq!((n[0].level, n[1].level), (IsisLevel::L1, IsisLevel::L2));
        let i = interfaces(&shared);
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].circuit_type, "level-1-2");
        assert_eq!(i[0].network_type, "point-to-point");
        assert_eq!(i[0].adjacency_count, 2);
        assert_eq!((i[0].metric_level_1, i[0].metric_level_2), (10, 20));
        assert_eq!(i[0].padded_hellos, 5);
        assert_eq!(i[0].auth_failures, 3);
        assert!(i[0].dis_level_1.is_none());
    }

    #[test]
    fn status_reports_auth_failures_restart_mode_and_topologies() {
        use crate::engine::{Engine, InstanceCfg};
        use nos_proto::schema::IsisRestartMode;
        let mut e = Engine::new(crate::lsdb::Timers::default());
        let s = status(&e, Instant::now());
        assert_eq!(
            (s.restart_mode.as_str(), s.restart_state.as_str()),
            ("helper", "normal")
        );
        assert_eq!(s.topologies, vec![0]);
        let cfg = |restart_mode, mt_ipv6| InstanceCfg {
            srv6_locators: Vec::new(),
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: None,
            is_type: IsisType::Level1And2,
            overload: false,
            leak_l2_into_l1: false,
            redistribute_metric: 0,
            auth: [None, None],
            restart_mode,
            restart_timers: (3, 60, 60),
            mt_ipv6,
            segment_routing: None,
            lfa: false,
            remote_lfa: false,
            ti_lfa: None,
            links: std::collections::BTreeMap::new(),
        };
        e.set_config(Some(cfg(IsisRestartMode::Restarter, true)), Instant::now());
        e.stats.auth_failures = [4, 9];
        let s = status(&e, Instant::now());
        assert_eq!(s.restart_mode, "restarter");
        assert_eq!(s.topologies, vec![0, 2]);
        assert_eq!((s.auth_failures_level_1, s.auth_failures_level_2), (4, 9));
        e.set_config(Some(cfg(IsisRestartMode::Off, false)), Instant::now());
        assert_eq!(status(&e, Instant::now()).restart_mode, "off");
        // A restart in progress shows its state and timers.
        let now = Instant::now();
        e.restart.begin(
            crate::restart::Phase::Restarting,
            [true, false],
            Duration::from_secs(60),
            now,
        );
        let s = status(&e, now);
        assert_eq!(s.restart_state, "restarting");
        assert_eq!(s.t3_remaining_secs, Some(65_535));
        assert_eq!(
            (s.t2_level_1_remaining_secs, s.t2_level_2_remaining_secs),
            (Some(60), None)
        );
    }

    #[test]
    fn authorization_has_no_wildcard() {
        for role in Role::ALL {
            let q = matches!(role, Role::User | Role::Restd);
            assert_eq!(allowed(role, &IsisRequest::GetNeighbors), q, "{role:?}");
            assert_eq!(allowed(role, &IsisRequest::GetInterfaces), q, "{role:?}");
            assert_eq!(
                allowed(
                    role,
                    &IsisRequest::RedistributeRoutes(nos_proto::bgp::RedistributeUpdate::Full(
                        vec![]
                    ))
                ),
                role == Role::Ribd,
                "{role:?}"
            );
        }
    }

    #[tokio::test]
    async fn serves_queries_and_closes_other_roles() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("isis.sock");
        let mut inst = Instance::new(crate::lsdb::Timers::default());
        inst.shared = shared_with_neighbor(Instant::now());
        let id = nos_pki::testing::shared().identity("isisd", "i");
        let _server = start(&path, inst, &id).unwrap();
        for role in [Role::User, Role::Bgpd] {
            let id = nos_pki::testing::shared().identity(role.as_str(), "x");
            let conn = id.connect(&path, &PeerId::new("isisd", "i")).await.unwrap();
            let (rd, wr) = tokio::io::split(conn);
            let mut r = FramedRead::new(rd, IpcCodec::<IsisEvent>::default());
            let mut w = FramedWrite::new(wr, IpcCodec::<IsisRequest>::default());
            w.send(IsisRequest::GetInterfaces).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), r.next())
                .await
                .unwrap();
            if role == Role::User {
                let Some(Ok(IsisEvent::Interfaces(rows))) = reply else {
                    panic!("no interfaces");
                };
                assert_eq!(rows.len(), 1);
                w.send(IsisRequest::GetNeighbors).await.unwrap();
                let Some(Ok(IsisEvent::Neighbors(rows))) = r.next().await else {
                    panic!("no neighbors");
                };
                assert_eq!(rows.len(), 2);
            } else {
                assert!(reply.is_none(), "refused role must get no reply");
            }
        }
    }

    #[tokio::test]
    async fn database_and_route_queries_answer_empty_and_ribd_feed_gets_no_reply() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("isis.sock");
        let id = nos_pki::testing::shared().identity("isisd", "i");
        let _server = start(&path, Instance::new(crate::lsdb::Timers::default()), &id).unwrap();
        let connect = |role: Role| {
            let path = path.clone();
            async move {
                let id = nos_pki::testing::shared().identity(role.as_str(), "x");
                let conn = id.connect(&path, &PeerId::new("isisd", "i")).await.unwrap();
                let (rd, wr) = tokio::io::split(conn);
                (
                    FramedRead::new(rd, IpcCodec::<IsisEvent>::default()),
                    FramedWrite::new(wr, IpcCodec::<IsisRequest>::default()),
                )
            }
        };
        let (mut r, mut w) = connect(Role::User).await;
        w.send(IsisRequest::GetDatabase).await.unwrap();
        assert!(matches!(
            r.next().await,
            Some(Ok(IsisEvent::Database(d))) if d.is_empty()
        ));
        w.send(IsisRequest::GetRoutes).await.unwrap();
        assert!(matches!(
            r.next().await,
            Some(Ok(IsisEvent::Routes(d))) if d.is_empty()
        ));
        // ribd's feed is accepted, answered with nothing, the connection stays open
        let (mut rr, mut rw) = connect(Role::Ribd).await;
        rw.send(IsisRequest::RedistributeRoutes(
            nos_proto::bgp::RedistributeUpdate::Full(vec![]),
        ))
        .await
        .unwrap();
        rw.send(IsisRequest::RedistributeRoutes(
            nos_proto::bgp::RedistributeUpdate::Full(vec![]),
        ))
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), rr.next())
                .await
                .is_err(),
            "no reply to a fire-and-forget feed"
        );
        assert_eq!(hex(&[0x49, 0x00, 0x01]), "490001");
        assert_eq!(mac([2, 0, 0, 0, 0, 0xab]), "02:00:00:00:00:ab");
    }
}
