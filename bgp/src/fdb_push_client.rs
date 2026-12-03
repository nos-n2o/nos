//! Pushes every EVPN route this instance received to its consumers — the
//! reverse direction of their own pushes of local routes to `nos-bgpd`, and
//! the EVPN twin of `rib_push_client` (one persistent connection per
//! consumer, `Full` on connect, diffed `Add`/`Remove` after). Two feeds:
//!
//! - `Feed::Domains`: the `nos-fdbd` of each broadcast domain whose
//!   `redistribute from mac to bgp` names this instance — every route but
//!   Type-5 (`FdbRequest::PushEvpnRoutes`).
//! - `Feed::Tables`: the `nos-ribd` of each routing table whose
//!   `evpn.bgp_instance` names this instance — every Type-5 route
//!   (`RibRequest::PushEvpnRoutes`).
//!
//! Change-driven like `rib_push_client` (#420): woken by
//! `SessionManager::push_changed`, a short hold-down, a `FALLBACK_TICK`
//! safety net, and `RETRY_DELAY` while a consumer is not connected yet.
//! Each wake drains the feed's change set (`BgpRib::evpn_feed_drain`, #1892):
//! only the changed selection groups are recomputed, under the RIB lock,
//! into one mirror per feed; their `Add`/`Remove`s go to every consumer and a
//! new connection gets a `Full` of the mirror.
//! Route-Target filtering is the receiver's job, so every consumer of a feed
//! gets every route of it. The write-only connection is also watched for
//! EOF, so a restarted consumer (which lost what it was told) gets a fresh
//! `Full` at once.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nos_proto::{
    EvpnKey, EvpnRoute, EvpnUpdate, FdbRequest, IpcCodec, RibRequest, Role, ServiceRef,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::FramedWrite;
use tracing::{debug, info, warn};

use crate::push_conn::{any_eof, split, PushReader};
use crate::rib::{EvpnDrained, EvpnGroup};
use crate::session::SessionManager;
use nos_daemon::watchdog::resolve_once;

/// Safety-net re-diff when no change was signalled.
const FALLBACK_TICK: Duration = Duration::from_secs(10);
/// Coalesces a burst of RIB mutations into one snapshot + diff.
const HOLD_DOWN: Duration = Duration::from_millis(50);
/// Reconnect cadence while a consumer is not reachable.
const RETRY_DELAY: Duration = Duration::from_secs(1);

type Routes = HashMap<EvpnKey, EvpnRoute>;

/// Which consumers a feed task serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feed {
    Domains,
    Tables,
}

impl Feed {
    fn service(self, name: &str) -> ServiceRef {
        match self {
            Feed::Domains => ServiceRef::FdbDomain(name.to_string()),
            Feed::Tables => ServiceRef::RibTable(name.to_string()),
        }
    }

    fn role(self) -> Role {
        match self {
            Feed::Domains => Role::Fdbd,
            Feed::Tables => Role::Ribd,
        }
    }

    fn peer(self) -> &'static str {
        match self {
            Feed::Domains => "nos-fdbd",
            Feed::Tables => "nos-ribd",
        }
    }
}

enum Writer {
    Fdb(FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<FdbRequest>>),
    Rib(FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<RibRequest>>),
}

/// Sends `update` cut at `budget` encoded bytes (`EvpnUpdate::split_with`),
/// in order, stopping at the first write error.
async fn send_split<S, T>(
    sink: &mut S,
    update: EvpnUpdate,
    budget: usize,
    wrap: fn(EvpnUpdate) -> T,
) -> bool
where
    S: futures::Sink<T> + Unpin,
{
    nos_proto::chunk::send_all(sink, update.split_with(budget).into_iter().map(wrap)).await
}

impl Writer {
    async fn send(&mut self, update: EvpnUpdate) -> bool {
        let budget = nos_proto::fdb::evpn_push_budget();
        match self {
            Writer::Fdb(w) => send_split(w, update, budget, FdbRequest::PushEvpnRoutes).await,
            Writer::Rib(w) => send_split(w, update, budget, RibRequest::PushEvpnRoutes).await,
        }
    }
}

pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    feed: Feed,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(run(watchdog_socket, sessions, feed, shutdown))
}

struct Conn {
    writer: Writer,
    reader: PushReader,
}

/// What every consumer of the feed holds, per selection group (#1892): one
/// copy per feed, kept up to date from the RIB's change set.
type Mirror = HashMap<EvpnGroup, Routes>;

async fn run(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    feed: Feed,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut conns: HashMap<String, Conn> = HashMap::new();
    let mut mirror = Mirror::new();
    // Subscribed before the first drain: a change after it is never lost.
    let mut changed = sessions.push_changed();
    while !*shutdown.borrow() {
        let mut unconnected = false;
        // No consumer (or deferring): the RIB records nothing, the next
        // consumer gets a `Full` built from scratch.
        let Some((targets, drained)) = sessions.evpn_feed_drain(feed == Feed::Tables).await else {
            mirror.clear();
            conns.clear();
            if wait(&mut changed, &mut shutdown, &mut conns, FALLBACK_TICK).await {
                break;
            }
            continue;
        };
        // Up to date before any `Full` is built from it.
        let updates = apply(&mut mirror, drained);
        // A consumer no longer attached (or whose write failed, or that
        // closed the connection) just loses it; the next pass reconnects
        // with a `Full`.
        conns.retain(|t, c| targets.contains(t) && !c.reader.closed());
        for target in targets {
            if let Some(conn) = conns.get_mut(&target) {
                for u in &updates {
                    if !conn.writer.send(u.clone()).await {
                        warn!(target = %target, peer = feed.peer(), "write failure pushing evpn routes, reconnecting");
                        conns.remove(&target);
                        unconnected = true;
                        break;
                    }
                }
            } else if let Some(conn) = connect(&watchdog_socket, feed, &target, &mirror).await {
                conns.insert(target, conn);
            } else {
                unconnected = true;
            }
        }
        let tick = if unconnected {
            RETRY_DELAY
        } else {
            FALLBACK_TICK
        };
        if wait(&mut changed, &mut shutdown, &mut conns, tick).await {
            break;
        }
    }
}

/// Waits for a RIB change (plus `HOLD_DOWN`), `tick`, a consumer closing
/// its connection or shutdown; `true` to stop.
async fn wait(
    changed: &mut watch::Receiver<u64>,
    shutdown: &mut watch::Receiver<bool>,
    conns: &mut HashMap<String, Conn>,
    tick: Duration,
) -> bool {
    let eof = any_eof(conns.values_mut().map(|c| &mut c.reader));
    tokio::select! {
        () = tokio::time::sleep(tick) => {}
        r = changed.changed() => {
            if r.is_ok() {
                tokio::time::sleep(HOLD_DOWN).await;
                // Covered by the drain taken next.
                changed.borrow_and_update();
            }
        }
        () = eof => {}
        _ = shutdown.changed() => {}
    }
    *shutdown.borrow()
}

/// Brings `mirror` up to `drained` and returns the `Add`/`Remove`s that do
/// the same to a consumer holding the old mirror. Pure, unit-tested.
fn apply(mirror: &mut Mirror, drained: EvpnDrained) -> Vec<EvpnUpdate> {
    let mut gone = if drained.all {
        std::mem::take(mirror)
    } else {
        Mirror::new()
    };
    let mut updates = Vec::new();
    for (group, routes) in drained.entries {
        let old = gone
            .remove(&group)
            .or_else(|| mirror.remove(&group))
            .unwrap_or_default();
        updates.extend(diff(&old, &routes));
        if !routes.is_empty() {
            mirror.insert(group, routes);
        }
    }
    for old in gone.into_values() {
        updates.extend(old.into_keys().map(EvpnUpdate::Remove));
    }
    updates
}

async fn connect(
    watchdog_socket: &Path,
    feed: Feed,
    target: &str,
    mirror: &Mirror,
) -> Option<Conn> {
    let socket = resolve_once(watchdog_socket, &feed.service(target)).await?;
    let stream = match nos_pki::connect(&socket, feed.role(), target).await {
        Ok(s) => s,
        Err(e) => {
            debug!(target = %target, peer = feed.peer(), error = %e, "evpn consumer not reachable yet, retrying");
            return None;
        }
    };
    let (write_half, reader) = split(stream);
    let mut writer = match feed {
        Feed::Domains => Writer::Fdb(FramedWrite::new(write_half, IpcCodec::default())),
        Feed::Tables => Writer::Rib(FramedWrite::new(write_half, IpcCodec::default())),
    };
    let routes: Vec<EvpnRoute> = mirror.values().flat_map(|r| r.values().cloned()).collect();
    let count = routes.len();
    if !writer.send(EvpnUpdate::Full(routes)).await {
        warn!(target = %target, peer = feed.peer(), "failed to send the initial evpn snapshot, retrying");
        return None;
    }
    match feed {
        Feed::Domains => {
            info!(domain = %target, routes = count, "sent initial evpn snapshot to nos-fdbd");
        }
        Feed::Tables => {
            info!(table = %target, routes = count, "sent initial evpn snapshot to nos-ribd");
        }
    }
    Some(Conn { writer, reader })
}

/// The `Add`/`Remove`s that bring `last_sent` up to `new`. Pure, unit-tested.
fn diff(last_sent: &Routes, new: &Routes) -> Vec<EvpnUpdate> {
    let mut updates = Vec::new();
    for (key, route) in new {
        if last_sent.get(key) != Some(route) {
            updates.push(EvpnUpdate::Add(route.clone()));
        }
    }
    for key in last_sent.keys() {
        if !new.contains_key(key) {
            updates.push(EvpnUpdate::Remove(key.clone()));
        }
    }
    updates
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(mac: u8, vni: u32) -> (EvpnKey, EvpnRoute) {
        let key = EvpnKey::Mac {
            rd: [0; 8],
            mac: [0, 0, 0, 0, 0, mac],
            tag: 0,
        };
        (
            key.clone(),
            EvpnRoute {
                key,
                vni,
                next_hop: "192.0.2.1".parse().unwrap(),
                ext_communities: vec![],
                esi: [0; 10],
                l3_vni: None,
                mcast: None,
                flood_vtep: None,
            },
        )
    }

    #[test]
    fn diff_adds_changes_and_removes_only_what_moved() {
        let old: Routes = [route(1, 10), route(2, 10)].into();
        let new: Routes = [route(1, 10), route(2, 20), route(3, 10)].into();
        let mut updates = diff(&old, &new);
        updates.sort_by_key(|u| format!("{u:?}"));
        assert_eq!(updates.len(), 2);
        assert!(matches!(&updates[0], EvpnUpdate::Add(r) if r.vni == 20));
        assert!(matches!(&updates[1], EvpnUpdate::Add(r) if r.vni == 10));
        let mut removals = diff(&new, &[route(1, 10)].into());
        removals.sort_by_key(|u| format!("{u:?}"));
        assert_eq!(
            removals,
            vec![
                EvpnUpdate::Remove(route(2, 0).0),
                EvpnUpdate::Remove(route(3, 0).0)
            ]
        );
    }

    #[tokio::test]
    async fn a_large_full_goes_as_ordered_parts_closed_by_a_full() {
        let routes: Vec<EvpnRoute> = (0..10).map(|i| route(i, 10).1).collect();
        let one = postcard::to_allocvec(&routes[0]).unwrap().len();
        let mut sent: Vec<FdbRequest> = Vec::new();
        // Three routes per frame.
        assert!(
            send_split(
                &mut sent,
                EvpnUpdate::Full(routes.clone()),
                one * 3,
                FdbRequest::PushEvpnRoutes
            )
            .await
        );
        let kinds: Vec<_> = sent
            .iter()
            .map(|r| match r {
                FdbRequest::PushEvpnRoutes(EvpnUpdate::FullPart(p)) => (true, p.len()),
                FdbRequest::PushEvpnRoutes(EvpnUpdate::Full(p)) => (false, p.len()),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(kinds, [(true, 3), (true, 3), (true, 3), (false, 1)]);
        let mut one_frame: Vec<RibRequest> = Vec::new();
        assert!(
            send_split(
                &mut one_frame,
                EvpnUpdate::Full(routes),
                usize::MAX,
                RibRequest::PushEvpnRoutes
            )
            .await
        );
        assert_eq!(one_frame.len(), 1);
    }

    fn group(mac: u8) -> EvpnGroup {
        EvpnGroup::Mac {
            tag: 0,
            mac: [0, 0, 0, 0, 0, mac],
        }
    }

    fn drained(all: bool, entries: Vec<(EvpnGroup, Routes)>) -> EvpnDrained {
        crate::rib::Drained { all, entries }
    }

    #[test]
    fn apply_sends_the_changed_groups_and_an_all_drain_drops_the_rest() {
        let mut mirror = Mirror::new();
        let one = |m, v| Routes::from([route(m, v)]);
        let u = apply(
            &mut mirror,
            drained(true, vec![(group(1), one(1, 10)), (group(2), one(2, 10))]),
        );
        assert_eq!(u.len(), 2);
        // Only the group that changed, and only its change.
        let u = apply(&mut mirror, drained(false, vec![(group(2), one(2, 20))]));
        assert!(matches!(&u[..], [EvpnUpdate::Add(r)] if r.vni == 20));
        let u = apply(&mut mirror, drained(false, vec![(group(1), Routes::new())]));
        assert_eq!(u, vec![EvpnUpdate::Remove(route(1, 0).0)]);
        assert!(!mirror.contains_key(&group(1)));
        // An all drain without group 2: it is gone.
        let u = apply(&mut mirror, drained(true, vec![(group(3), one(3, 10))]));
        let mut u: Vec<_> = u.iter().map(|u| format!("{u:?}")).collect();
        u.sort();
        assert_eq!(u.len(), 2);
        assert!(
            u[0].starts_with("Add") && u[1].starts_with("Remove"),
            "{u:?}"
        );
        assert_eq!(mirror.len(), 1);
    }

    /// Against a fake `nos-ribd` behind a fake broker: a `Full` on connect,
    /// again after it drops the connection, nothing while nothing changed.
    #[tokio::test]
    async fn a_consumer_gets_a_full_on_connect_and_on_reconnect() {
        use nos_test_support::{serve, FakeWatchdog, Reply};
        let tmp = tempfile::tempdir().unwrap();
        let watchdog = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let t1_path = tmp.path().join("t1.sock");
        let t1 = serve(&t1_path, "ribd", "t1", |_: &RibRequest| Reply::<()>::None);
        watchdog.set(ServiceRef::RibTable("t1".into()), t1_path);
        let sessions = SessionManager::new("r1".into());
        sessions
            .rib()
            .lock()
            .await
            .set_evpn_tables(vec!["t1".into()]);
        let (tx, rx) = watch::channel(false);
        let task = spawn(
            watchdog.path().to_path_buf(),
            sessions.clone(),
            Feed::Tables,
            rx,
        );
        let seen = || async {
            for _ in 0..100 {
                let seen = t1.take_seen();
                if !seen.is_empty() {
                    return seen;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("no push");
        };
        let empty_full = |s: &[RibRequest]| matches!(s, [RibRequest::PushEvpnRoutes(EvpnUpdate::Full(r))] if r.is_empty());
        assert!(empty_full(&seen().await));
        // A wake with no change sends nothing.
        sessions
            .rib()
            .lock()
            .await
            .set_evpn_tables(vec!["t1".into()]);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(t1.take_seen().is_empty());
        t1.close_connections();
        assert!(empty_full(&seen().await));
        tx.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn feeds_name_their_consumers() {
        assert_eq!(
            Feed::Tables.service("tenant"),
            ServiceRef::RibTable("tenant".to_string())
        );
        assert_eq!(Feed::Tables.role(), Role::Ribd);
        assert_eq!(
            Feed::Domains.service("bd1"),
            ServiceRef::FdbDomain("bd1".to_string())
        );
        assert_eq!(Feed::Domains.role(), Role::Fdbd);
    }
}
