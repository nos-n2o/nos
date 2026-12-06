//! Follows `nos-interfaced`'s link stream (`SubscribeLinks`) so a change of a
//! device's oper state wakes `reconcile::run` at once instead of on the next
//! 10 s tick (#1700). The map is only a wake-up: `resync` still asks
//! `GetInterfaces` and `connected_entries` decides.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_daemon::watchdog;
use nos_proto::{InterfaceEvent, InterfaceRequest, IpcCodec, Role, ServiceRef};
use tokio::sync::watch;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{info, warn};

const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// Device name -> `is_up()`. Only this bit, so counters never wake the rib.
pub type LinkUp = HashMap<String, bool>;

/// Folds one event into the map; true when the map changed.
pub fn apply(up: &mut LinkUp, event: InterfaceEvent) -> bool {
    match event {
        InterfaceEvent::LinkSnapshot { links, .. } => {
            let new: LinkUp = links
                .into_iter()
                .map(|l| (l.name.clone(), l.is_up()))
                .collect();
            std::mem::replace(up, new) != *up
        }
        InterfaceEvent::LinkAdded(l) | InterfaceEvent::LinkChanged(l) => {
            up.insert(l.name.clone(), l.is_up()) != Some(l.is_up())
        }
        InterfaceEvent::LinkRemoved { name } => up.remove(&name).is_some(),
        // An applied address: flip a sentinel entry so `changed()` fires and
        // `resync` re-reads `GetInterfaces` (#1768).
        InterfaceEvent::Applied => {
            let e = up.entry(String::new()).or_default();
            *e = !*e;
            true
        }
        _ => false,
    }
}

pub fn spawn(
    watchdog_socket: PathBuf,
    shutdown: watch::Receiver<bool>,
) -> (watch::Receiver<LinkUp>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = watch::channel(LinkUp::new());
    (rx, tokio::spawn(run(watchdog_socket, tx, shutdown)))
}

async fn run(
    watchdog_socket: PathBuf,
    tx: watch::Sender<LinkUp>,
    mut shutdown: watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        if let Some(socket) =
            watchdog::resolve_once(&watchdog_socket, &ServiceRef::Interfaces).await
        {
            tokio::select! {
                () = stream(&socket, &tx) => {}
                _ = shutdown.changed() => break,
            }
        }
        tokio::select! {
            () = tokio::time::sleep(RECONNECT_DELAY) => {}
            _ = shutdown.changed() => {}
        }
    }
}

/// One connection's lifetime; the last map is kept when it ends.
async fn stream(socket: &Path, tx: &watch::Sender<LinkUp>) {
    let Ok(conn) = nos_pki::connect(socket, Role::Interfaced, "").await else {
        return;
    };
    let (r, w) = tokio::io::split(conn);
    let mut reader = FramedRead::new(r, IpcCodec::<InterfaceEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default());
    if writer.send(InterfaceRequest::SubscribeLinks).await.is_err() {
        return;
    }
    info!("rib link stream connected");
    while let Some(Ok(event)) = reader.next().await {
        tx.send_if_modified(|t| apply(t, event));
    }
    warn!("rib link stream lost, the 10 s tick is the fallback");
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::LinkState;

    fn ls(name: &str, admin_up: bool, carrier: bool) -> LinkState {
        LinkState {
            name: name.into(),
            ifindex: 1,
            admin_up,
            carrier,
            port_aggregate: None,
            mirror_session: None,
        }
    }

    #[test]
    fn only_oper_state_changes_count() {
        let mut up = LinkUp::new();
        let snap = |l| InterfaceEvent::LinkSnapshot {
            observed: true,
            links: vec![l],
        };
        assert!(apply(&mut up, snap(ls("a", true, true))));
        assert!(!apply(&mut up, snap(ls("a", true, true))));
        assert!(apply(
            &mut up,
            InterfaceEvent::LinkChanged(ls("a", false, true))
        ));
        assert!(!apply(
            &mut up,
            InterfaceEvent::LinkChanged(ls("a", true, false))
        ));
        assert!(apply(
            &mut up,
            InterfaceEvent::LinkAdded(ls("b", true, true))
        ));
        assert!(apply(
            &mut up,
            InterfaceEvent::LinkRemoved { name: "b".into() }
        ));
        assert!(!apply(
            &mut up,
            InterfaceEvent::LinkRemoved { name: "b".into() }
        ));
        assert!(!apply(&mut up, InterfaceEvent::NotFound));
        assert!(apply(&mut up, InterfaceEvent::Applied));
        assert!(apply(&mut up, InterfaceEvent::Applied));
    }
}
