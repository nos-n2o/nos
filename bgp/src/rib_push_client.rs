//! Pushes this instance's current BGP best-path routes to the owning
//! `nos-ribd` instance for kernel installation, mirroring `nos-rib`'s
//! `bgp_client.rs` (a persistent connection, `Full` snapshot on connect,
//! diffed `Add`/`Remove` afterward) but role-reversed: this side connects
//! out and pushes.
//!
//! Change-driven (#420): it wakes on [`SessionManager::push_changed`] (a
//! generation bumped whenever the shared RIB is mutated), waits
//! [`HOLD_DOWN`] so a burst of UPDATEs becomes one push, then drains the
//! prefixes that changed ([`SessionManager::bgp_push_drain`], #1892) into its
//! mirror of what `nos-ribd` holds and sends their `Add`/`Remove`; a new
//! connection gets a `Full` of the mirror. A [`FALLBACK_TICK`] drain is the
//! safety net when no change was signalled. The write-only connection
//! is also watched for EOF (like `fdb_push_client`), so a restarted
//! `nos-ribd` gets a fresh `Full` at once instead of at the next route
//! change (#718).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::SinkExt;
use ipnet::IpNet;
use nos_proto::{BgpRoute, BgpRouteUpdate, BgpSrPath, IpcCodec, RibRequest, Role, ServiceRef};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::FramedWrite;
use tracing::{debug, warn};

use crate::push_conn::{split, PushReader};
use crate::rib::Drained;
use crate::session::SessionManager;
use nos_daemon::watchdog::resolve_once;

/// Safety-net re-diff when no change was signalled.
const FALLBACK_TICK: Duration = Duration::from_secs(60);
/// Coalesces a burst of RIB mutations into one snapshot + diff.
const HOLD_DOWN: Duration = Duration::from_millis(50);
/// Matches every other reconnect/resolve loop in this codebase.
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// Spawns the background task that owns the route-push connection for this
/// process's lifetime.
pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(run(watchdog_socket, sessions, shutdown))
}

type Routes = HashMap<IpNet, crate::rib::Hops>;
/// Link-local next hop to kernel device (`SessionManager::link_local_interfaces`).
type Ifaces = HashMap<std::net::IpAddr, String>;
type Writer = FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<RibRequest>>;

/// The live connection: its table, writer and EOF watch.
struct Conn {
    table: String,
    writer: Writer,
    reader: PushReader,
    /// The version of the SR policies `nos-ribd` holds (#2061).
    sr_sent: Option<u64>,
}

impl Conn {
    /// Withdraws everything from a table that is no longer ours, best-effort.
    async fn retire(mut self) {
        if send_policies(&mut self.writer, Vec::new()).await.is_ok() {
            let _ = send(&mut self.writer, vec![BgpRouteUpdate::Full(Vec::new())]).await;
        }
    }
}

async fn run(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    mut shutdown: watch::Receiver<bool>,
) {
    // What `nos-ribd` holds once every send succeeded (#1892): kept up to
    // date from the RIB's change set, the source of every `Full`.
    let mut mirror = Routes::new();
    let mut conn: Option<Conn> = None;
    // Subscribed before the first drain: a change after it is never lost.
    let mut changed = sessions.push_changed();
    while !*shutdown.borrow() {
        let mut retry = false;
        let ifaces = sessions.link_local_interfaces().await;
        match sessions.bgp_push_drain().await {
            Err(table) => {
                mirror.clear();
                if let Some(c) = conn.take()
                    && table.is_none()
                {
                    // No owning table any more. A deferral sends nothing (the
                    // table keeps what it holds until the `Full` after it).
                    c.retire().await;
                }
            }
            Ok((table, drained)) => {
                let updates = apply(&mut mirror, drained, &ifaces);
                if let Some(c) = conn.take_if(|c| c.table != table) {
                    c.retire().await;
                }
                if conn.as_mut().is_some_and(|c| c.reader.closed()) {
                    warn!(table = %table, "nos-ribd closed the push connection, reconnecting");
                    conn = None;
                }
                let policies = sessions
                    .sr_policies(conn.as_ref().and_then(|c| c.sr_sent))
                    .await;
                if let Some(c) = &mut conn {
                    if push(c, policies, updates).await.is_err() {
                        warn!(table = %table, "write failure sending bgp route update, reconnecting");
                        conn = None;
                        retry = true;
                    }
                } else {
                    let policies = policies.unwrap_or_default();
                    conn = connect(&watchdog_socket, &table, &mirror, &ifaces, policies).await;
                    retry = conn.is_none();
                }
            }
        }
        if retry {
            if wait_or_shutdown(RETRY_DELAY, &mut shutdown).await {
                break;
            }
            continue;
        }
        let reader = conn.as_mut().map(|c| &mut c.reader);
        match wait_change(&mut changed, &mut shutdown, reader).await {
            Wake::Stop => break,
            Wake::Closed => {
                if let Some(c) = conn.take() {
                    warn!(table = %c.table, "nos-ribd closed the push connection, reconnecting");
                }
            }
            Wake::Changed => {}
        }
    }
}

/// Connects to `table`'s `nos-ribd` and sends it a `Full` of `mirror`.
async fn connect(
    watchdog_socket: &Path,
    table: &str,
    mirror: &Routes,
    ifaces: &Ifaces,
    policies: (u64, Vec<BgpSrPath>),
) -> Option<Conn> {
    let Some(rib_socket) =
        resolve_once(watchdog_socket, &ServiceRef::RibTable(table.to_string())).await
    else {
        debug!(table = %table, "failed to resolve nos-ribd instance via nos-watchdogd, retrying");
        return None;
    };
    let stream = match nos_pki::connect(&rib_socket, Role::Ribd, table).await {
        Ok(stream) => stream,
        Err(e) => {
            warn!(
                table = %table,
                socket = %rib_socket.display(),
                error = %e,
                "failed to connect to nos-ribd, retrying"
            );
            return None;
        }
    };
    let (write_half, reader) = split(stream);
    let mut c = Conn {
        table: table.to_string(),
        writer: FramedWrite::new(write_half, IpcCodec::<RibRequest>::default()),
        reader,
        sr_sent: None,
    };
    let full = vec![BgpRouteUpdate::Full(to_routes(mirror, ifaces))];
    if push(&mut c, Some(policies), full).await.is_err() {
        warn!(table = %table, "failed to send initial bgp route snapshot to nos-ribd, retrying");
        return None;
    }
    debug!(table = %table, routes = mirror.len(), evt = "sent-initial-bgp-route-snapshot", "sent initial bgp route snapshot to nos-ribd");
    Some(c)
}

/// One push: the SR policies when they changed, then the routes (a coloured
/// route is steered from the start, and `nos-ribd`'s startup hold ends with
/// the routes).
async fn push(
    c: &mut Conn,
    policies: Option<(u64, Vec<BgpSrPath>)>,
    updates: Vec<BgpRouteUpdate>,
) -> std::io::Result<()> {
    if let Some((version, paths)) = policies {
        send_policies(&mut c.writer, paths).await?;
        c.sr_sent = Some(version);
    }
    send(&mut c.writer, updates).await
}

/// Sends the whole set of SR policy candidate paths.
async fn send_policies(writer: &mut Writer, paths: Vec<BgpSrPath>) -> std::io::Result<()> {
    for (more, paths) in BgpSrPath::frames(paths) {
        writer
            .feed(RibRequest::PushSrPolicies { more, paths })
            .await?;
    }
    writer.flush().await
}

/// Brings `mirror` up to `drained` and returns the `Add`/`Remove`s that do
/// the same to a `nos-ribd` holding the old mirror. Pure, unit-tested.
fn apply(
    mirror: &mut Routes,
    drained: Drained<IpNet, Option<crate::rib::Hops>>,
    ifaces: &Ifaces,
) -> Vec<BgpRouteUpdate> {
    let mut gone = if drained.all {
        std::mem::take(mirror)
    } else {
        Routes::new()
    };
    let mut updates = Vec::new();
    for (prefix, hops) in drained.entries {
        let old = gone.remove(&prefix).or_else(|| mirror.remove(&prefix));
        match hops {
            Some(h) => {
                if old.as_ref() != Some(&h) {
                    updates.push(BgpRouteUpdate::Add(to_route(prefix, &h, ifaces)));
                }
                mirror.insert(prefix, h);
            }
            None if old.is_some() => updates.push(BgpRouteUpdate::Remove(prefix)),
            None => {}
        }
    }
    updates.extend(gone.into_keys().map(BgpRouteUpdate::Remove));
    updates
}

/// Sends one push cut into frames that each fit the codec's `MAX_FRAME`
/// (a full-internet `Full` is ~1M routes, well past it): see
/// `BgpRouteUpdate::frames`. Nothing is sent for an empty push.
async fn send<S>(
    writer: &mut FramedWrite<S, IpcCodec<RibRequest>>,
    updates: Vec<BgpRouteUpdate>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    for frame in BgpRouteUpdate::frames(updates) {
        writer.feed(RibRequest::PushBgpRoutes(frame)).await?;
    }
    writer.flush().await
}

/// Why [`wait_change`] returned.
#[derive(Debug, PartialEq, Eq)]
enum Wake {
    Changed,
    /// The consumer closed the connection.
    Closed,
    Stop,
}

/// Waits for a RIB change (plus [`HOLD_DOWN`]), [`FALLBACK_TICK`], or the
/// consumer closing `reader`, whichever is first.
async fn wait_change<S: tokio::io::AsyncRead + Unpin>(
    changed: &mut watch::Receiver<u64>,
    shutdown: &mut watch::Receiver<bool>,
    reader: Option<&mut PushReader<S>>,
) -> Wake {
    let eof = async {
        match reader {
            Some(r) => r.eof().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        r = changed.changed() => {
            if r.is_ok() {
                tokio::time::sleep(HOLD_DOWN).await;
                // Everything up to here is covered by the snapshot taken next.
                changed.borrow_and_update();
            } else {
                tokio::time::sleep(FALLBACK_TICK).await;
            }
            Wake::Changed
        }
        () = tokio::time::sleep(FALLBACK_TICK) => Wake::Changed,
        () = eof => Wake::Closed,
        _ = shutdown.changed() => if *shutdown.borrow() { Wake::Stop } else { Wake::Changed },
    }
}

/// Waits out `delay`, interruptible by `shutdown` firing. Returns `true` if
/// the caller should stop entirely.
async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => false,
        _ = shutdown.changed() => *shutdown.borrow(),
    }
}

fn to_route(
    prefix: IpNet,
    (next_hops, backup_next_hop, discard, metric, ibgp, tag, labels, weights, colors, attrs): &crate::rib::Hops,
    ifaces: &Ifaces,
) -> BgpRoute {
    BgpRoute {
        attrs: attrs.clone(),
        tag: *tag,
        ibgp: *ibgp,
        prefix,
        next_hops: next_hops.clone(),
        backup_next_hop: *backup_next_hop,
        discard: *discard,
        metric: *metric,
        // ponytail: a link-local next hop that is not an unnumbered peer's
        // own address (a third-party next hop) has no device here.
        interfaces: next_hops
            .iter()
            .chain(backup_next_hop)
            .filter_map(|h| Some((*h, ifaces.get(h)?.clone())))
            .collect(),
        // RFC 8277 (#1819): the label stack toward the single next hop.
        next_hop_labels: if labels.is_empty() {
            Vec::new()
        } else {
            vec![labels.clone()]
        },
        // #1783: UCMP weights of `next_hops`, empty for equal cost.
        next_hop_weights: weights.clone(),
        // #2059: the colours that steer each of `next_hops`.
        next_hop_colors: colors.clone(),
    }
}

fn to_routes(routes: &HashMap<IpNet, crate::rib::Hops>, ifaces: &Ifaces) -> Vec<BgpRoute> {
    routes
        .iter()
        .map(|(&prefix, hops)| to_route(prefix, hops, ifaces))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    /// `apply` of an all-keys drain of `new_routes` over `last_sent`.
    fn diff_routes(last_sent: &Routes, new_routes: &Routes) -> Vec<BgpRouteUpdate> {
        let mut mirror = last_sent.clone();
        let entries = new_routes
            .iter()
            .map(|(p, h)| (*p, Some(h.clone())))
            .collect();
        let updates = apply(&mut mirror, Drained { all: true, entries }, &Ifaces::new());
        assert_eq!(&mirror, new_routes);
        updates
    }

    #[test]
    fn a_link_local_next_hop_carries_its_peers_interface() {
        let ll: IpAddr = "fe80::2".parse().unwrap();
        let hops = (
            vec![ll, "10.0.0.1".parse().unwrap()],
            None,
            false,
            None,
            false,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
        );
        let ifaces = Ifaces::from([(ll, "eth1".to_string())]);
        let r = to_route("198.51.100.0/24".parse().unwrap(), &hops, &ifaces);
        assert_eq!(r.interfaces.len(), 1);
        assert_eq!(r.interfaces[&ll], "eth1");
    }

    #[test]
    fn a_keyed_drain_touches_only_its_prefixes() {
        let mut mirror = routes(&[("10.0.0.0/24", "10.0.0.1"), ("10.0.1.0/24", "10.0.1.1")]);
        let p: IpNet = "10.0.1.0/24".parse().unwrap();
        let none = apply(
            &mut mirror,
            Drained {
                all: false,
                entries: vec![(p, None), ("10.9.0.0/24".parse().unwrap(), None)],
            },
            &Ifaces::new(),
        );
        assert_eq!(none, vec![BgpRouteUpdate::Remove(p)]);
        assert_eq!(mirror.len(), 1);
    }

    /// The requests `f` gets next (5 s at most).
    async fn next_push(f: &nos_test_support::Server<RibRequest>) -> Vec<RibRequest> {
        for _ in 0..100 {
            let mut seen = f.take_seen();
            if !seen.is_empty() {
                // The policies and the routes are two frames of one write.
                tokio::time::sleep(Duration::from_millis(50)).await;
                seen.extend(f.take_seen());
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no push");
    }

    /// Against a fake `nos-ribd`: a `Full` on connect, a delta for one
    /// change, a `Full` again after it closes the connection; an owning
    /// table change empties the old table and fills the new one.
    #[tokio::test]
    async fn pushes_a_full_then_deltas_and_follows_the_table() {
        use nos_test_support::{serve, FakeWatchdog, Reply};
        let tmp = tempfile::tempdir().unwrap();
        let watchdog = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let mut fakes = Vec::new();
        for t in ["rt1", "rt2"] {
            let path = tmp.path().join(format!("{t}.sock"));
            fakes.push(serve(&path, "ribd", t, |_: &RibRequest| Reply::<()>::None));
            watchdog.set(ServiceRef::RibTable(t.into()), path);
        }
        let sessions = SessionManager::new("r1".into());
        sessions
            .rib()
            .lock()
            .await
            .set_routing_table(Some("rt1".into()));
        let (tx, rx) = watch::channel(false);
        let task = spawn(watchdog.path().to_path_buf(), sessions.clone(), rx);
        let seen = |i: usize| next_push(&fakes[i]);
        let full = |s: &[RibRequest]| matches!(s, [RibRequest::PushSrPolicies { more: false, paths }, RibRequest::PushBgpRoutes(u)] if paths.is_empty() && matches!(&u[..], [BgpRouteUpdate::Full(r)] if r.is_empty()));
        assert!(full(&seen(0).await));
        fakes[0].close_connections();
        assert!(full(&seen(0).await), "a Full again after a reconnect");
        sessions
            .rib()
            .lock()
            .await
            .set_routing_table(Some("rt2".into()));
        assert!(full(&seen(0).await), "the old table is emptied");
        assert!(full(&seen(1).await), "the new one gets a Full");
        tx.send(true).unwrap();
        task.await.unwrap();
    }

    fn routes(pairs: &[(&str, &str)]) -> HashMap<IpNet, crate::rib::Hops> {
        pairs
            .iter()
            .map(|(p, gw)| {
                (
                    p.parse().unwrap(),
                    (
                        vec![gw.parse().unwrap()],
                        None,
                        false,
                        None,
                        false,
                        None,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        None,
                    ),
                )
            })
            .collect()
    }

    fn route(prefix: &str, gws: &[&str], backup: Option<&str>) -> BgpRoute {
        BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            next_hop_colors: Vec::new(),
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: prefix.parse().unwrap(),
            next_hops: gws.iter().map(|g| g.parse().unwrap()).collect(),
            discard: false,
            metric: None,
            backup_next_hop: backup.map(|b| b.parse().unwrap()),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn change_wakes_within_hold_down_not_fallback_tick() {
        let (tx, mut rx) = watch::channel(0u64);
        let (_stx, mut srx) = watch::channel(false);
        let start = tokio::time::Instant::now();
        let waiter =
            tokio::spawn(
                async move { wait_change(&mut rx, &mut srx, None::<&mut PushReader>).await },
            );
        tokio::time::sleep(Duration::from_millis(5)).await;
        tx.send_modify(|g| *g += 1);
        assert_eq!(waiter.await.unwrap(), Wake::Changed);
        assert!(start.elapsed() < FALLBACK_TICK);
        assert!(start.elapsed() >= HOLD_DOWN);
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_rib_wakes_on_fallback_tick() {
        let (_tx, mut rx) = watch::channel(0u64);
        let (_stx, mut srx) = watch::channel(false);
        let start = tokio::time::Instant::now();
        assert_eq!(
            wait_change(&mut rx, &mut srx, None::<&mut PushReader>).await,
            Wake::Changed
        );
        assert_eq!(start.elapsed(), FALLBACK_TICK);
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_wakes_immediately() {
        let (_tx, mut rx) = watch::channel(0u64);
        let (_stx, mut srx) = watch::channel(false);
        let (a, b) = tokio::io::duplex(64);
        let (_w, mut reader) = split(a);
        drop(b);
        let start = tokio::time::Instant::now();
        assert_eq!(
            wait_change(&mut rx, &mut srx, Some(&mut reader)).await,
            Wake::Closed
        );
        assert!(start.elapsed() < FALLBACK_TICK);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_stops() {
        let (_tx, mut rx) = watch::channel(0u64);
        let (stx, mut srx) = watch::channel(false);
        stx.send(true).unwrap();
        assert_eq!(
            wait_change(&mut rx, &mut srx, None::<&mut PushReader>).await,
            Wake::Stop
        );
    }

    #[test]
    fn diff_empty_to_empty_is_empty() {
        assert_eq!(diff_routes(&HashMap::new(), &HashMap::new()), []);
    }

    #[test]
    fn diff_unchanged_prefix_is_noop() {
        let r = routes(&[("10.0.0.0/24", "10.0.0.1")]);
        assert_eq!(diff_routes(&r, &r), []);
    }

    #[test]
    fn diff_changed_next_hop_is_add() {
        let last_sent = routes(&[("10.0.0.0/24", "10.0.0.1")]);
        let new_routes = routes(&[("10.0.0.0/24", "10.0.0.2")]);
        assert_eq!(
            diff_routes(&last_sent, &new_routes),
            vec![BgpRouteUpdate::Add(route(
                "10.0.0.0/24",
                &["10.0.0.2"],
                None
            ))]
        );
    }

    #[test]
    fn diff_removed_prefix_is_remove() {
        let last_sent = routes(&[("10.0.0.0/24", "10.0.0.1")]);
        assert_eq!(
            diff_routes(&last_sent, &HashMap::new()),
            vec![BgpRouteUpdate::Remove("10.0.0.0/24".parse().unwrap())]
        );
    }

    #[test]
    fn diff_mixed_add_and_remove() {
        let last_sent = routes(&[("10.0.0.0/24", "10.0.0.1"), ("10.0.1.0/24", "10.0.1.1")]);
        let new_routes = routes(&[("10.0.0.0/24", "10.0.0.1"), ("10.0.2.0/24", "10.0.2.1")]);
        let mut updates = diff_routes(&last_sent, &new_routes);
        updates.sort_by_key(|u| format!("{u:?}"));
        let mut expected = vec![
            BgpRouteUpdate::Add(route("10.0.2.0/24", &["10.0.2.1"], None)),
            BgpRouteUpdate::Remove("10.0.1.0/24".parse().unwrap()),
        ];
        expected.sort_by_key(|u| format!("{u:?}"));
        assert_eq!(updates, expected);
    }

    /// RFC 7999: a route flipping to a blackhole is re-pushed as a discard.
    #[test]
    fn diff_blackhole_flip_is_add_with_discard() {
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let p: IpNet = "10.0.0.1/32".parse().unwrap();
        let last_sent = HashMap::from([(
            p,
            (
                vec![gw],
                None,
                false,
                None,
                false,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        let new_routes = HashMap::from([(
            p,
            (
                vec![],
                None,
                true,
                None,
                false,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        let want = BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            next_hop_colors: Vec::new(),
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: p,
            next_hops: vec![],
            backup_next_hop: None,
            discard: true,
            metric: None,
        };
        assert_eq!(
            diff_routes(&last_sent, &new_routes),
            vec![BgpRouteUpdate::Add(want)]
        );
    }

    #[test]
    fn diff_ibgp_flip_is_add_with_flag() {
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let p: IpNet = "10.0.0.0/24".parse().unwrap();
        let last_sent = HashMap::from([(
            p,
            (
                vec![gw],
                None,
                false,
                None,
                false,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        let new_routes = HashMap::from([(
            p,
            (
                vec![gw],
                None,
                false,
                None,
                true,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        let mut want = route("10.0.0.0/24", &["10.0.0.1"], None);
        want.ibgp = true;
        assert_eq!(
            diff_routes(&last_sent, &new_routes),
            vec![BgpRouteUpdate::Add(want)]
        );
        assert_eq!(diff_routes(&new_routes, &new_routes), []);
    }

    #[test]
    fn diff_backup_only_change_is_add() {
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let bk: IpAddr = "10.0.9.9".parse().unwrap();
        let p: IpNet = "10.0.0.0/24".parse().unwrap();
        let last_sent = HashMap::from([(
            p,
            (
                vec![gw],
                None,
                false,
                None,
                false,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        let new_routes = HashMap::from([(
            p,
            (
                vec![gw],
                Some(bk),
                false,
                None,
                false,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        assert_eq!(
            diff_routes(&last_sent, &new_routes),
            vec![BgpRouteUpdate::Add(route(
                "10.0.0.0/24",
                &["10.0.0.1"],
                Some("10.0.9.9")
            ))]
        );
    }

    #[test]
    fn diff_multipath_set_only_change_is_add() {
        let gw: IpAddr = "10.0.0.1".parse().unwrap();
        let gw2: IpAddr = "10.0.0.2".parse().unwrap();
        let p: IpNet = "10.0.0.0/24".parse().unwrap();
        let last_sent = HashMap::from([(
            p,
            (
                vec![gw],
                None,
                false,
                None,
                false,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        let new_routes = HashMap::from([(
            p,
            (
                vec![gw, gw2],
                None,
                false,
                None,
                false,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        )]);
        assert_eq!(
            diff_routes(&last_sent, &new_routes),
            vec![BgpRouteUpdate::Add(route(
                "10.0.0.0/24",
                &["10.0.0.1", "10.0.0.2"],
                None
            ))]
        );
    }
}
