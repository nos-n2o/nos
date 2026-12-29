//! Pushes this instance's SPF routes to the owning `nos-ribd` for kernel
//! installation: the IS-IS analogue of `nos-ospf`'s `rib_push_client`. One
//! persistent connection per routing table, a `Full` snapshot on connect,
//! then diffed `Add`/`Remove`. `nos-ribd` never replies, so a read returning
//! means it went away: reconnect and send a fresh `Full`. The RFC 8660 ILM
//! goes as a whole set (`PushMplsRoutes`): on connect before the `Full`
//! (#1897), then whenever it changes; empty removes it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use ipnet::IpNet;
use nos_proto::{IlmRoute, IpcCodec, IsisRoute, IsisRouteUpdate, RibRequest, Role, ServiceRef};
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio_util::codec::FramedWrite;
use tracing::{debug, info, warn};

use nos_daemon::watchdog::resolve_once;

/// Matches every other reconnect loop in this codebase.
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// What one SPF gives `nos-ribd`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RibState {
    /// The routes.
    pub routes: Vec<IsisRoute>,
    /// The ILM (empty with segment routing off).
    pub ilm: Vec<IlmRoute>,
}

/// What changed from `old` to `new`, as push updates: every added or
/// changed route, every vanished prefix.
#[must_use]
pub fn diff(
    old: &BTreeMap<IpNet, IsisRoute>,
    new: &BTreeMap<IpNet, IsisRoute>,
) -> Vec<IsisRouteUpdate> {
    let mut out: Vec<IsisRouteUpdate> = old
        .keys()
        .filter(|p| !new.contains_key(*p))
        .map(|p| IsisRouteUpdate::Remove(*p))
        .collect();
    out.extend(
        new.iter()
            .filter(|(p, r)| old.get(*p) != Some(*r))
            .map(|(_, r)| IsisRouteUpdate::Add(r.clone())),
    );
    out
}

fn by_prefix(routes: &[IsisRoute]) -> BTreeMap<IpNet, IsisRoute> {
    routes.iter().map(|r| (r.prefix, r.clone())).collect()
}

async fn push<S>(writer: &mut S, instance: &str, updates: Vec<IsisRouteUpdate>) -> bool
where
    S: futures::Sink<RibRequest> + Unpin,
{
    if updates.is_empty() {
        return true;
    }
    nos_proto::chunk::send_all(
        writer,
        IsisRouteUpdate::frames(updates)
            .into_iter()
            .map(|updates| RibRequest::PushIsisRoutes {
                instance: instance.to_string(),
                updates,
            }),
    )
    .await
}

/// Sends the instance's whole ILM set (`PushMplsRoutes` replaces it; empty
/// removes it).
async fn push_ilm<S>(writer: &mut S, instance: &str, routes: &[IlmRoute]) -> bool
where
    S: futures::Sink<RibRequest> + Unpin,
{
    nos_proto::chunk::send_all(
        writer,
        [RibRequest::PushMplsRoutes {
            instance: instance.to_string(),
            routes: routes.to_vec(),
        }],
    )
    .await
}

/// The first push on a new connection (#1897, as `nos-ospfd`): the ILM set
/// when not empty, then the route `Full`, so the ILM is in `nos-ribd`'s RIB
/// before that `Full` ends its startup hold. No `Full` when the ILM write
/// fails. `false` means the connection is gone.
async fn push_snapshot<S>(writer: &mut S, instance: &str, state: &RibState) -> bool
where
    S: futures::Sink<RibRequest> + Unpin,
{
    if !state.ilm.is_empty() && !push_ilm(writer, instance, &state.ilm).await {
        return false;
    }
    push(
        writer,
        instance,
        vec![IsisRouteUpdate::Full(state.routes.clone())],
    )
    .await
}

/// Waits `d` or until shutdown; `true` means shutting down.
async fn wait(d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(d) => *shutdown.borrow(),
        _ = shutdown.changed() => true,
    }
}

/// Owns the push connection until `shutdown`.
pub async fn run(
    watchdog_socket: PathBuf,
    mut table_rx: watch::Receiver<Option<String>>,
    mut routes: watch::Receiver<Option<RibState>>,
    mut shutdown: watch::Receiver<bool>,
    instance: String,
) {
    while !*shutdown.borrow() {
        let Some(table) = table_rx.borrow().clone() else {
            tokio::select! {
                _ = table_rx.changed() => {}
                _ = shutdown.changed() => {}
            }
            continue;
        };
        // Nothing computed yet (or an RFC 8706 restart holds the routes):
        // no `Full`, so `nos-ribd` keeps what it has.
        if routes.borrow().is_none() {
            tokio::select! {
                r = routes.changed() => if r.is_err() { return },
                _ = shutdown.changed() => {}
            }
            continue;
        }
        let Some(sock) = resolve_once(&watchdog_socket, &ServiceRef::RibTable(table.clone())).await
        else {
            debug!(table = %table, "failed to resolve nos-ribd, retrying");
            if wait(RETRY_DELAY, &mut shutdown).await {
                break;
            }
            continue;
        };
        let stream = match nos_pki::connect(&sock, Role::Ribd, &table).await {
            Ok(s) => s,
            Err(e) => {
                warn!(table = %table, error = %e, "failed to connect to nos-ribd, retrying");
                if wait(RETRY_DELAY, &mut shutdown).await {
                    break;
                }
                continue;
            }
        };
        let (mut reader, write_half) = tokio::io::split(stream);
        let mut writer = FramedWrite::new(write_half, IpcCodec::<RibRequest>::default());
        let mut eof = [0u8; 1];
        let state = routes.borrow_and_update().clone().unwrap_or_default();
        let mut last = by_prefix(&state.routes);
        let mut last_ilm = state.ilm.clone();
        if !push_snapshot(&mut writer, &instance, &state).await {
            warn!(table = %table, "failed to send the initial isis route snapshot, retrying");
            if wait(RETRY_DELAY, &mut shutdown).await {
                break;
            }
            continue;
        }
        info!(table = %table, routes = last.len(), "sent initial isis route snapshot to nos-ribd");
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = reader.read(&mut eof) => {
                    warn!(table = %table, "nos-ribd closed the isis push connection, reconnecting");
                    break;
                }
                changed = table_rx.changed() => {
                    if changed.is_err() { return; }
                    if table_rx.borrow().as_deref() != Some(table.as_str()) {
                        // Withdraw everything from this connection.
                        push(&mut writer, &instance, vec![IsisRouteUpdate::Full(Vec::new())]).await;
                        push_ilm(&mut writer, &instance, &[]).await;
                        break;
                    }
                }
                changed = routes.changed() => {
                    if changed.is_err() { return; }
                    let state = routes.borrow_and_update().clone().unwrap_or_default();
                    let new = by_prefix(&state.routes);
                    let updates = diff(&last, &new);
                    if !updates.is_empty() {
                        debug!(table = %table, changes = updates.len(), "pushing isis route changes");
                    }
                    if !push(&mut writer, &instance, updates).await {
                        warn!(table = %table, "write failure sending isis routes, reconnecting");
                        break;
                    }
                    last = new;
                    if state.ilm != last_ilm {
                        if !push_ilm(&mut writer, &instance, &state.ilm).await {
                            warn!(table = %table, "write failure sending the isis ilm, reconnecting");
                            break;
                        }
                        info!(table = %table, entries = state.ilm.len(), "pushed isis ilm to nos-ribd");
                        last_ilm = state.ilm;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(p: &str, metric: u32) -> IsisRoute {
        IsisRoute {
            prefix: p.parse().unwrap(),
            next_hops: vec![("10.0.0.2".parse().unwrap(), Some(2))],
            metric,
            level: nos_proto::IsisLevel::L2,
            external: false,
            up_down: false,
            tag: None,
            next_hop_labels: vec![],
            backup_next_hop: None,
            backup_interface_id: None,
            backup_tunnel: None,
            backup_next_hop_labels: Vec::new(),
        }
    }

    #[test]
    fn diff_adds_changes_and_removes() {
        let old = by_prefix(&[route("10.0.0.0/24", 5), route("10.1.0.0/24", 5)]);
        let new = by_prefix(&[route("10.0.0.0/24", 6), route("10.2.0.0/24", 5)]);
        let d = diff(&old, &new);
        assert_eq!(d.len(), 3);
        assert!(d.contains(&IsisRouteUpdate::Remove("10.1.0.0/24".parse().unwrap())));
        assert!(d.contains(&IsisRouteUpdate::Add(route("10.0.0.0/24", 6))));
        assert!(d.contains(&IsisRouteUpdate::Add(route("10.2.0.0/24", 5))));
        assert_eq!(diff(&new, &new), []);
        // A backup-only change is an `Add` too.
        let mut b = route("10.0.0.0/24", 6);
        b.backup_tunnel = Some("10.255.0.4".parse().unwrap());
        let backed = by_prefix(&[b.clone(), route("10.2.0.0/24", 5)]);
        assert_eq!(diff(&new, &backed), vec![IsisRouteUpdate::Add(b)]);
    }

    #[tokio::test]
    async fn push_sends_nothing_for_no_updates_and_frames_otherwise() {
        let (mut tx, mut rx) = futures::channel::mpsc::unbounded::<RibRequest>();
        assert!(push(&mut tx, "i", vec![]).await);
        assert!(rx.try_recv().is_err());
        assert!(
            push(
                &mut tx,
                "i",
                vec![IsisRouteUpdate::Add(route("10.0.0.0/24", 5))]
            )
            .await
        );
        let Ok(RibRequest::PushIsisRoutes { instance, updates }) = rx.try_recv() else {
            panic!("expected a push");
        };
        assert_eq!(instance, "i");
        assert_eq!(updates.len(), 1);
        drop(rx);
        assert!(
            !push(
                &mut tx,
                "i",
                vec![IsisRouteUpdate::Remove("10.0.0.0/24".parse().unwrap())]
            )
            .await
        );
    }

    /// #1897: the ILM set goes before the route `Full`; an empty one is not
    /// sent; a failed ILM write sends no `Full`.
    #[tokio::test]
    async fn the_snapshot_sends_the_ilm_before_the_full() {
        let ilm = vec![IlmRoute {
            label: 16001,
            hops: vec![],
            sid: None,
        }];
        let with = RibState {
            routes: vec![route("10.0.0.0/24", 5)],
            ilm: ilm.clone(),
        };
        let (mut tx, mut rx) = futures::channel::mpsc::unbounded::<RibRequest>();
        assert!(push_snapshot(&mut tx, "i", &with).await);
        assert!(
            matches!(rx.try_recv(), Ok(RibRequest::PushMplsRoutes { routes, .. }) if routes == ilm)
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(RibRequest::PushIsisRoutes { updates, .. }) if matches!(&updates[..], [IsisRouteUpdate::Full(r)] if r.len() == 1)
        ));
        assert!(push_snapshot(&mut tx, "i", &RibState::default()).await);
        assert!(matches!(
            rx.try_recv(),
            Ok(RibRequest::PushIsisRoutes { .. })
        ));
        assert!(rx.try_recv().is_err());
        drop(rx);
        assert!(!push_snapshot(&mut tx, "i", &with).await);
        assert!(!push_ilm(&mut tx, "i", &[]).await);
    }

    #[tokio::test]
    async fn wait_returns_on_shutdown() {
        let (tx, mut rx) = watch::channel(false);
        assert!(!wait(Duration::from_millis(1), &mut rx).await);
        tx.send(true).unwrap();
        assert!(wait(Duration::from_secs(60), &mut rx).await);
    }

    #[tokio::test]
    async fn nothing_is_pushed_until_the_routes_exist() {
        let (_table_tx, table_rx) = watch::channel(Some("rt".to_string()));
        let (routes_tx, routes_rx) = watch::channel(None::<RibState>);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(run(
            PathBuf::from("/nonexistent/watchdog.sock"),
            table_rx,
            routes_rx,
            shutdown,
            "i".into(),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Routes arrive: the client goes on to resolve nos-ribd (absent here).
        routes_tx
            .send(Some(RibState {
                routes: vec![route("10.0.0.0/24", 5)],
                ilm: vec![],
            }))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        // The sender dropped while waiting: the task ends.
        let (_t, table_rx) = watch::channel(Some("rt".to_string()));
        let (routes_tx, routes_rx) = watch::channel(None::<RibState>);
        let (_s, shutdown) = watch::channel(false);
        let task = tokio::spawn(run(
            PathBuf::from("/nonexistent/watchdog.sock"),
            table_rx,
            routes_rx,
            shutdown,
            "i".into(),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(routes_tx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }
}
