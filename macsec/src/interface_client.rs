//! One-shot calls to `nos-interfaced`: pushing a link's associations (waits
//! for `Applied`, so the receive side is programmed before our next MKPDU
//! claims it) and reading the kernel counters.

use std::path::Path;

use nos_proto::{InterfaceEvent, InterfaceRequest, MacsecKernel, MacsecState, Role, ServiceRef};

async fn socket(watchdog: &Path) -> Option<std::path::PathBuf> {
    nos_daemon::watchdog::resolve_once(watchdog, &ServiceRef::Interfaces).await
}

/// Pushes `state`; true once `nos-interfaced` applied it.
pub async fn push(watchdog: &Path, state: MacsecState) -> bool {
    let Some(s) = socket(watchdog).await else {
        return false;
    };
    matches!(
        nos_daemon::ipc::one_shot::<_, InterfaceEvent>(
            &s,
            Role::Interfaced,
            InterfaceRequest::PushMacsec(state)
        )
        .await,
        Some(InterfaceEvent::Applied)
    )
}

/// The kernel's associations of `name`; absent when nothing answered.
pub async fn kernel(watchdog: &Path, name: &str) -> MacsecKernel {
    let Some(s) = socket(watchdog).await else {
        return MacsecKernel::default();
    };
    match nos_daemon::ipc::one_shot::<_, InterfaceEvent>(
        &s,
        Role::Interfaced,
        InterfaceRequest::GetMacsec {
            name: name.to_string(),
        },
    )
    .await
    {
        Some(InterfaceEvent::Macsec(k)) => k,
        _ => MacsecKernel::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::MacsecCipher;
    use nos_test_support::{FakeInterfaced, FakeWatchdog};

    fn state() -> MacsecState {
        MacsecState {
            interface: "macsec0".into(),
            cipher: MacsecCipher::default(),
            peers: Vec::new(),
            sas: Vec::new(),
        }
    }

    #[tokio::test]
    async fn push_and_read_wait_for_nos_interfaced() {
        let tmp = tempfile::tempdir().unwrap();
        let wd = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        assert!(!push(wd.path(), state()).await, "nothing resolves yet");
        assert!(!kernel(wd.path(), "macsec0").await.present);
        let ifd = FakeInterfaced::new(&tmp.path().join("if.sock"));
        wd.set(ServiceRef::Interfaces, ifd.path().to_path_buf());
        assert!(push(wd.path(), state()).await);
        assert_eq!(ifd.take_pushed().len(), 1);
        let k = kernel(wd.path(), "macsec0").await;
        assert!(k.present && k.encoding_sa == 1);
    }
}
