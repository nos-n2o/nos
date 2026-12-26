//! Labeled unicast (#1819) toward the owning `nos-ribd`: asks for the label
//! of each prefix re-advertised next-hop-self (`AllocateBgpLabels`) and
//! pushes this instance's ILM set (`PushMplsRoutes`) whenever it changes.
//! Wakes on every RIB change, retries every few seconds.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nos_proto::{IlmRoute, ServiceRef};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::rib_client;
use crate::session::SessionManager;
use nos_daemon::watchdog::resolve_once;

const RETRY: Duration = Duration::from_secs(5);

pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut changed = sessions.push_changed();
        let mut pushed: Option<(String, Vec<IlmRoute>)> = None;
        while !*shutdown.borrow() {
            sync_once(&watchdog_socket, &sessions, &mut pushed).await;
            tokio::select! {
                r = changed.changed() => if r.is_err() { break },
                _ = shutdown.changed() => {}
                () = tokio::time::sleep(RETRY) => {}
            }
        }
    })
}

/// One pass: allocations first (they change the ILM set), then the ILM set
/// if it differs from what the table last got.
async fn sync_once(
    watchdog_socket: &Path,
    sessions: &SessionManager,
    pushed: &mut Option<(String, Vec<IlmRoute>)>,
) {
    let Some(table) = sessions.push_table().await else {
        return;
    };
    let wanted = sessions.take_label_requests().await;
    // `None`: the first push is still held (#2071), `nos-ribd` keeps the
    // previous process's set meanwhile.
    let ilm = sessions.labeled_ilm().await;
    let ilm_due = ilm.is_some_and(|i| pushed.as_ref() != Some(&(table.clone(), i)));
    if wanted.is_empty() && !ilm_due {
        return;
    }
    let Some(socket) = resolve_once(watchdog_socket, &ServiceRef::RibTable(table.clone())).await
    else {
        debug!(table = %table, "labeled unicast: nos-ribd not resolvable yet");
        sessions.request_labels(wanted).await;
        return;
    };
    if !wanted.is_empty() {
        if let Some(labels) =
            rib_client::allocate_bgp_labels(&socket, sessions.instance(), &wanted).await
        {
            info!(table = %table, count = labels.len(), "labeled unicast: labels allocated");
            sessions.set_local_labels(labels).await;
        } else {
            warn!(table = %table, count = wanted.len(), "labeled unicast: label allocation failed, retrying");
            sessions.request_labels(wanted).await;
        }
    }
    let Some(ilm) = sessions.labeled_ilm().await else {
        return;
    };
    if pushed.as_ref() == Some(&(table.clone(), ilm.clone())) {
        return;
    }
    if rib_client::push_ilm(&socket, sessions.instance(), ilm.clone()).await {
        info!(table = %table, entries = ilm.len(), evt = "labeled-ilm-pushed", "labeled unicast: ilm set pushed");
        *pushed = Some((table, ilm));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::RibRequest;

    /// No owning table: nothing is asked, nothing pushed.
    #[tokio::test]
    async fn nothing_without_a_table() {
        let sessions = SessionManager::new("r1".into());
        let mut pushed = None;
        sync_once(Path::new("/nonexistent"), &sessions, &mut pushed).await;
        assert_eq!(pushed, None);
    }

    /// Against a fake `nos-ribd`: the ILM set is pushed once, then only on a change.
    #[tokio::test]
    async fn the_ilm_set_is_pushed_to_the_owning_table() {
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
        let mut pushed = None;
        // #2071: a restarted instance pushes nothing before its labeled
        // peers' End-of-RIB: `nos-ribd` keeps the previous set.
        sessions.begin_ilm_hold().await;
        sync_once(wd.path(), &sessions, &mut pushed).await;
        assert_eq!(pushed, None, "no ILM push before the End-of-RIB");
        assert_eq!(ribd.take_pushed().len(), 0);
        sessions
            .rib()
            .lock()
            .await
            .set_labeled_peers(std::collections::HashSet::new());
        sync_once(wd.path(), &sessions, &mut pushed).await;
        assert_eq!(pushed, Some(("rt1".to_string(), vec![])));
        let mut seen = Vec::new();
        for _ in 0..100 {
            seen.extend(ribd.take_pushed());
            if !seen.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            seen.iter().any(
                |r| matches!(r, RibRequest::PushMplsRoutes { instance, .. } if instance == "r1")
            ),
            "{seen:?}"
        );
        sync_once(wd.path(), &sessions, &mut pushed).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(ribd.take_pushed().len(), 0, "unchanged: not pushed again");

        // A label request is answered and lands in the RIB.
        let p: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();
        sessions.request_labels(vec![p]).await;
        sync_once(wd.path(), &sessions, &mut pushed).await;
        assert_eq!(sessions.take_label_requests().await, vec![], "answered");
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
        let _ = sessions.labeled_ilm().await;
        assert!(!changed.has_changed().unwrap());
    }
}
