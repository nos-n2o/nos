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
