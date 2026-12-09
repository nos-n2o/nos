//! The Active set pushed to `nos-interfaced` (`PushVrrpActive`): the whole
//! set every time, so a restarted `nos-interfaced` (which starts with none)
//! is healed by the next push; `reconcile` re-pushes it every tick.

use std::collections::BTreeSet;
use std::path::PathBuf;

use nos_proto::schema::VrrpRouterId;
use nos_proto::{InterfaceEvent, InterfaceRequest, Role, ServiceRef};
use tokio::sync::Mutex;
use tracing::warn;

pub struct Pusher {
    watchdog_socket: PathBuf,
    set: Mutex<BTreeSet<VrrpRouterId>>,
}

impl Pusher {
    #[must_use]
    pub fn new(watchdog_socket: PathBuf) -> Self {
        Self {
            watchdog_socket,
            set: Mutex::new(BTreeSet::new()),
        }
    }

    /// Marks `id` Active or not and pushes the set; `true` once
    /// `nos-interfaced` applied it.
    pub async fn set(&self, id: &VrrpRouterId, active: bool) -> bool {
        let mut set = self.set.lock().await;
        if active {
            set.insert(id.clone());
        } else {
            set.remove(id);
        }
        self.push(&set).await
    }

    /// Pushes the current set again.
    pub async fn repush(&self) -> bool {
        let set = self.set.lock().await;
        self.push(&set).await
    }

    /// The ids currently Active.
    pub async fn active(&self) -> BTreeSet<VrrpRouterId> {
        self.set.lock().await.clone()
    }

    async fn push(&self, set: &BTreeSet<VrrpRouterId>) -> bool {
        let Some(socket) =
            nos_daemon::watchdog::resolve_once(&self.watchdog_socket, &ServiceRef::Interfaces)
                .await
        else {
            warn!("nos-interfaced not resolvable, vrrp active set not pushed");
            return false;
        };
        let req = InterfaceRequest::PushVrrpActive(set.iter().cloned().collect());
        match nos_daemon::ipc::request::<_, InterfaceEvent>(&socket, Role::Interfaced, req).await {
            Ok(InterfaceEvent::Applied) => true,
            Ok(other) => {
                warn!(reply = ?other, "unexpected reply to the vrrp active set push");
                false
            }
            Err(e) => {
                warn!(error = %e, "vrrp active set push failed");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::VrrpAttach;
    use nos_test_support::{FakeInterfaced, FakeWatchdog};

    #[tokio::test]
    async fn pushes_the_whole_set_and_fails_softly_without_interfaced() {
        let tmp = tempfile::tempdir().unwrap();
        let wd = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let p = Pusher::new(wd.path().to_path_buf());
        let id = VrrpRouterId {
            attach: VrrpAttach::Interface("eth1".into()),
            vrid: 1,
            v6: false,
        };
        assert!(!p.set(&id, true).await, "no nos-interfaced yet");
        assert_eq!(p.active().await.len(), 1);
        let ifd = FakeInterfaced::new(&tmp.path().join("if.sock"));
        wd.set(ServiceRef::Interfaces, ifd.path().to_path_buf());
        assert!(p.repush().await);
        assert!(p.set(&id, false).await);
        assert!(p.active().await.is_empty());
    }
}
