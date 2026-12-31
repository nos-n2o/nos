//! The labels of our own (`rib::vpn_label`, `rib::labeled`; #1819, #2072)
//! toward the owning `nos-ribd`, over one persistent connection: allocates
//! them (`AllocateBgpLabels`), pushes the whole ILM set and the label guards
//! (`PushBgpMpls`), and tells the RIB what the kernel has: only then a
//! label is advertised.
//!
//! Wakes on every RIB change (after a hold-down) and every few seconds,
//! while something waits for a label also without a change. A closed
//! connection is a restarted `nos-ribd` that lost the set: it is pushed
//! again. After our own restart the set is `partial` until it is whole
//! (`rib::labeled::IlmHold`): `nos-ribd` then removes nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, RibEvent, RibRequest, Role, ServiceRef};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::rib::MplsPush;
use crate::session::SessionManager;
use nos_daemon::watchdog::resolve_once;

const RETRY: Duration = Duration::from_secs(5);
const HOLD_DOWN: Duration = Duration::from_millis(50);
/// A kernel sync of a large set takes a while; no answer at all is a dead peer.
const ANSWER: Duration = Duration::from_secs(60);
/// Rounds of one pass: a route that falls back to its next path may need
/// another label at once. The rest waits for the next pass.
const ROUNDS: usize = 4;

pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut changed = sessions.push_changed();
        let mut conn: Option<Conn> = None;
        while !*shutdown.borrow() {
            conn = sync_once(&watchdog_socket, &sessions, conn).await;
            tokio::select! {
                r = changed.changed() => {
                    if r.is_err() { break }
                    tokio::time::sleep(HOLD_DOWN).await;
                    changed.borrow_and_update();
                }
                () = closed(conn.as_mut()) => {
                    info!(evt = "bgp-mpls-connection-closed", "nos-ribd closed the label connection, pushing again");
                    conn = None;
                    // Not at once: a consumer that refuses us must not spin.
                    tokio::time::sleep(HOLD_DOWN).await;
                }
                _ = shutdown.changed() => {}
                () = tokio::time::sleep(RETRY) => {}
            }
        }
    })
}

/// The connection to `table`'s `nos-ribd` and what it last got.
struct Conn {
    table: String,
    writer: FramedWrite<WriteHalf<nos_pki::Stream>, IpcCodec<RibRequest>>,
    reader: FramedRead<ReadHalf<nos_pki::Stream>, IpcCodec<RibEvent>>,
    pushed: Option<MplsPush>,
}

impl Conn {
    async fn open(watchdog_socket: &Path, table: &str) -> Option<Self> {
        let r = ServiceRef::RibTable(table.to_string());
        let socket = resolve_once(watchdog_socket, &r).await?;
        let stream = nos_pki::connect(&socket, Role::Ribd, table).await.ok()?;
        let (r, w) = tokio::io::split(stream);
        Some(Self {
            table: table.to_string(),
            writer: FramedWrite::new(w, IpcCodec::default()),
            reader: FramedRead::new(r, IpcCodec::default()),
            pushed: None,
        })
    }

    /// `None`: the connection is unusable.
    async fn ask(&mut self, req: RibRequest) -> Option<RibEvent> {
        self.writer.send(req).await.ok()?;
        let answer = tokio::time::timeout(ANSWER, self.reader.next()).await;
        answer.ok()??.ok()
    }
}

/// Resolves when `nos-ribd` closes the connection. Cancel-safe.
async fn closed(conn: Option<&mut Conn>) {
    match conn {
        Some(c) => {
            c.reader.next().await;
        }
        None => std::future::pending().await,
    }
}

/// One pass: allocations first (they change the set), then the set if it
/// differs from what the table last got or something waits for it. Returns
/// the connection while it is usable.
async fn sync_once(
    watchdog_socket: &Path,
    sessions: &SessionManager,
    conn: Option<Conn>,
) -> Option<Conn> {
    let table = sessions.push_table().await?;
    let mut conn = conn.filter(|c| c.table == table);
    for round in 0..ROUNDS {
        let wanted = sessions.take_label_requests().await;
        // `None`: a selection deferral runs, `nos-ribd` keeps the previous
        // process's set meanwhile.
        let push = sessions.mpls_push().await;
        let pushed = conn.as_ref().and_then(|c| c.pushed.as_ref());
        let due = push
            .as_ref()
            .is_some_and(|(p, waits)| pushed != Some(p) || (*waits && round == 0));
        if wanted.is_empty() && !due {
            return conn;
        }
        if conn.is_none() {
            conn = Conn::open(watchdog_socket, &table).await;
        }
        let Some(c) = &mut conn else {
            debug!(table = %table, "bgp labels: nos-ribd not reachable yet");
            sessions.request_labels(wanted).await;
            return None;
        };
        if !wanted.is_empty() {
            let req = RibRequest::AllocateBgpLabels {
                instance: sessions.instance().to_string(),
                keys: wanted.clone(),
            };
            match c.ask(req).await {
                Some(RibEvent::BgpLabels(labels)) => {
                    info!(table = %table, count = labels.len(), evt = "bgp-labels-allocated", "bgp labels allocated");
                    sessions.set_local_labels(labels).await;
                }
                other => {
                    warn!(table = %table, count = wanted.len(), "bgp label allocation failed, retrying");
                    sessions.request_labels(wanted).await;
                    return conn.filter(|_| other.is_some());
                }
            }
        }
        // Read again: with the new labels.
        let Some((push, _)) = sessions.mpls_push().await else {
            return conn;
        };
        let req = RibRequest::PushBgpMpls {
            instance: sessions.instance().to_string(),
            prefixes: push.prefixes.clone(),
            next_hops: push.next_hops.clone(),
            guards: push.guards.clone(),
            partial: push.partial,
        };
        match c.ask(req).await {
            Some(RibEvent::BgpMpls { failed, unguarded }) => {
                let entries = push.prefixes.len() + push.next_hops.len();
                info!(table = %table, entries, partial = push.partial, guards = push.guards.len(), failed = failed.len(), evt_key = format!("{table} {entries} {}", failed.len()), evt = "labeled-ilm-pushed", "bgp labels: ilm set pushed");
                sessions.mpls_pushed(&push, &failed, &unguarded).await;
                c.pushed = Some(push);
            }
            // `nos-ribd` cannot tell yet (its startup hold): what was
            // installed counts as such until it can.
            Some(RibEvent::Error(e)) => {
                debug!(table = %table, error = %e, "bgp labels: no verdict yet, retrying");
                c.pushed = None;
                return conn;
            }
            _ => {
                warn!(table = %table, "bgp labels: no answer from nos-ribd, reconnecting");
                return None;
            }
        }
    }
    conn
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Lab {
        _dir: tempfile::TempDir,
        ribd: nos_test_support::FakeRibd,
        wd: nos_test_support::FakeWatchdog,
        sessions: Arc<SessionManager>,
    }

    async fn lab() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let ribd = nos_test_support::FakeRibd::new(&dir.path().join("rib.sock"), "rt1");
        let wd = nos_test_support::FakeWatchdog::new(&dir.path().join("wd.sock"));
        wd.set(
            ServiceRef::RibTable("rt1".into()),
            ribd.path().to_path_buf(),
        );
        let sessions = SessionManager::new("r1".into());
        sessions
            .rib()
            .lock()
            .await
            .set_routing_table(Some("rt1".into()));
        Lab {
            _dir: dir,
            ribd,
            wd,
            sessions,
        }
    }

    fn pushes(ribd: &nos_test_support::FakeRibd) -> Vec<RibRequest> {
        let seen = ribd.take_pushed().into_iter();
        seen.filter(|r| matches!(r, RibRequest::PushBgpMpls { instance, .. } if instance == "r1"))
            .collect()
    }

    /// No owning table: nothing is asked, nothing pushed.
    #[tokio::test]
    async fn nothing_without_a_table() {
        let sessions = SessionManager::new("r1".into());
        let conn = sync_once(Path::new("/nonexistent"), &sessions, None).await;
        assert!(conn.is_none());
    }

    /// Against a fake `nos-ribd`: the set is pushed once, then only on a change.
    #[tokio::test]
    async fn the_set_is_pushed_to_the_owning_table() {
        let Lab {
            _dir,
            ribd,
            wd,
            sessions,
        } = lab().await;
        let partial = |ribd: &_| -> Vec<bool> {
            let of = |r| matches!(r, RibRequest::PushBgpMpls { partial: true, .. });
            pushes(ribd).into_iter().map(of).collect()
        };
        // #2072: a restarted instance pushes a partial set at once, the full
        // one (equal here) only when the hold ends; a `nos-ribd` that
        // restarts between them gets the partial one again.
        sessions.begin_ilm_hold().await;
        let conn = sync_once(wd.path(), &sessions, None).await;
        assert_eq!(partial(&ribd), [true]);
        let conn = sync_once(wd.path(), &sessions, conn).await;
        assert_eq!(partial(&ribd), Vec::<bool>::new());
        drop(conn);
        let conn = sync_once(wd.path(), &sessions, None).await;
        assert_eq!(partial(&ribd), [true]);
        sessions
            .rib()
            .lock()
            .await
            .set_labeled_peers(std::collections::HashSet::new());
        let conn = sync_once(wd.path(), &sessions, conn).await;
        assert_eq!(partial(&ribd), [false]);
        let conn = sync_once(wd.path(), &sessions, conn).await;
        assert_eq!(pushes(&ribd).len(), 0, "unchanged: not pushed again");

        // A label request is answered and lands in the RIB; a table without
        // `nos-ribd` keeps it.
        let p = nos_proto::LabelKey::Prefix("10.0.0.0/8".parse().unwrap());
        sessions.request_labels(vec![p.clone()]).await;
        assert!(sync_once(Path::new("/nonexistent"), &sessions, None)
            .await
            .is_none());
        assert_eq!(sessions.take_label_requests().await, vec![p.clone()]);
        sessions.request_labels(vec![p]).await;
        assert!(sync_once(wd.path(), &sessions, conn).await.is_some());
        assert_eq!(sessions.take_label_requests().await, vec![], "answered");
    }

    /// Without a verdict (`nos-ribd`'s startup hold) the set is sent again
    /// though it did not change.
    #[tokio::test]
    async fn no_verdict_is_asked_again() {
        let l = lab().await;
        l.ribd.set_bgp_mpls(None);
        let conn = sync_once(l.wd.path(), &l.sessions, None).await;
        assert!(conn.as_ref().is_some_and(|c| c.pushed.is_none()));
        l.ribd.set_bgp_mpls(Some((vec![], vec![])));
        let conn = sync_once(l.wd.path(), &l.sessions, conn).await;
        assert!(conn.is_some_and(|c| c.pushed.is_some()));
        assert_eq!(pushes(&l.ribd).len(), 2);
    }

    /// #2072: a restarted `nos-ribd` lost the ILM set: it gets it again
    /// though nothing changed here.
    #[tokio::test]
    async fn a_restarted_ribd_gets_the_set_again() {
        let l = lab().await;
        let (_stop, shutdown) = watch::channel(false);
        let _task = spawn(l.wd.path().to_path_buf(), l.sessions.clone(), shutdown);
        for run in 0..2 {
            let mut seen = 0;
            for _ in 0..200 {
                seen += pushes(&l.ribd).len();
                if seen > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(seen > 0, "ribd run {run} got no push");
            l.ribd.close_connections();
        }
    }

    /// The task stops when told to.
    #[tokio::test]
    async fn the_task_stops_on_shutdown() {
        let sessions = SessionManager::new("r1".into());
        let (stop, shutdown) = watch::channel(false);
        let task = spawn(PathBuf::from("/nonexistent"), sessions, shutdown);
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
    }

    /// A pass that finds nothing to do does not wake the push tasks (it
    /// would wake itself forever).
    #[tokio::test]
    async fn an_idle_pass_does_not_bump_the_rib_generation() {
        let sessions = SessionManager::new("r1".into());
        let mut changed = sessions.push_changed();
        changed.borrow_and_update();
        assert_eq!(sessions.take_label_requests().await, vec![]);
        sessions.request_labels(vec![]).await;
        sessions.set_local_labels(vec![]).await;
        let _ = sessions.mpls_push().await;
        sessions.mpls_pushed(&MplsPush::default(), &[], &[]).await;
        assert!(!changed.has_changed().unwrap());
    }
}
