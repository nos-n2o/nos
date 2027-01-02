//! The kernel links as `nos-interfaced` streams them (`SubscribeLinks`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_proto::dhcp_client::link_name;
use nos_proto::{InterfaceEvent, InterfaceRequest, IpcCodec, LinkState, Role, ServiceRef};
use tokio::sync::watch;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info};

const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// The links as last streamed; kept when the stream is lost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Links {
    /// Counts the snapshots: a new one can be a new `nos-interfaced`, which
    /// has none of our leases.
    pub session: u64,
    by_name: HashMap<String, LinkState>,
}

/// The kernel device of a subinterface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its kernel name.
    pub name: String,
    /// Its index: another one is another device.
    pub ifindex: u32,
    /// Administratively up, with carrier.
    pub up: bool,
}

impl Links {
    /// The device of tag `tag` of `interface`, a physical interface or a port
    /// aggregate (the kernel calls its bond something else).
    pub fn device(&self, interface: &str, tag: u16) -> Option<Device> {
        let is_bond = |l: &&LinkState| l.port_aggregate.as_deref() == Some(interface);
        let bond = self.by_name.values().find(is_bond);
        let base = bond.map_or(interface, |l| &l.name);
        let l = self.by_name.get(&link_name(base, tag))?;
        Some(Device {
            name: l.name.clone(),
            ifindex: l.ifindex,
            up: l.is_up(),
        })
    }

    /// Folds in one event; false when nothing changed.
    pub fn apply(&mut self, event: InterfaceEvent) -> bool {
        match event {
            InterfaceEvent::LinkSnapshot { links, .. } => {
                self.session += 1;
                self.by_name = links.into_iter().map(|l| (l.name.clone(), l)).collect();
                true
            }
            InterfaceEvent::LinkAdded(l) | InterfaceEvent::LinkChanged(l) => {
                self.by_name.insert(l.name.clone(), l.clone()) != Some(l)
            }
            InterfaceEvent::LinkRemoved { name } => self.by_name.remove(&name).is_some(),
            _ => false,
        }
    }
}

/// Follows the links until `shutdown`.
pub async fn run(
    watchdog_socket: PathBuf,
    tx: watch::Sender<Links>,
    mut shutdown: watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let connect = async {
            let interfaces = ServiceRef::Interfaces;
            if let Some(s) = nos_daemon::watchdog::resolve_once(&watchdog_socket, &interfaces).await
            {
                stream(&s, &tx).await;
            }
            tokio::time::sleep(RECONNECT_DELAY).await;
        };
        tokio::select! {
            () = connect => {}
            _ = shutdown.changed() => {}
        }
    }
}

/// One connection.
async fn stream(socket: &Path, tx: &watch::Sender<Links>) {
    let Ok(conn) = nos_pki::connect(socket, Role::Interfaced, "").await else {
        return;
    };
    let (r, w) = tokio::io::split(conn);
    let mut reader = FramedRead::new(r, IpcCodec::<InterfaceEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default());
    if writer.send(InterfaceRequest::SubscribeLinks).await.is_err() {
        return;
    }
    info!("dhcp client link stream connected");
    while let Some(Ok(event)) = reader.next().await {
        tx.send_if_modified(|t| t.apply(event));
    }
    debug!("dhcp client link stream lost, keeping the last links");
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn link(name: &str, ifindex: u32, up: bool) -> LinkState {
        LinkState {
            name: name.into(),
            ifindex,
            admin_up: true,
            carrier: up,
            port_aggregate: None,
            mirror_session: None,
        }
    }

    #[test]
    fn devices_follow_the_events() {
        let mut t = Links::default();
        assert_eq!(t.device("eth1", 0), None);
        let bond = LinkState {
            port_aggregate: Some("uplink".into()),
            ..link("bond0", 7, true)
        };
        let links = vec![link("eth1", 3, true), bond, link("bond0.100", 8, true)];
        let snap = |links| InterfaceEvent::LinkSnapshot {
            observed: true,
            links,
        };
        assert!(t.apply(snap(links.clone())));
        assert_eq!(t.device("eth1", 0).unwrap().ifindex, 3);
        assert_eq!(t.device("uplink", 100).unwrap().name, "bond0.100");
        assert_eq!(t.device("uplink", 0).unwrap().name, "bond0");
        assert_eq!(t.device("eth1", 100), None);
        // The same links again are a new session still.
        assert!(t.apply(snap(links)));
        assert_eq!(t.session, 2);
        let down = link("eth1", 3, false);
        assert!(t.apply(InterfaceEvent::LinkChanged(down.clone())));
        assert!(!t.apply(InterfaceEvent::LinkChanged(down)));
        assert!(!t.device("eth1", 0).unwrap().up);
        let gone = || InterfaceEvent::LinkRemoved {
            name: "eth1".into(),
        };
        assert!(t.apply(gone()));
        assert!(!t.apply(gone()));
        assert!(!t.apply(InterfaceEvent::Applied));
        assert!(t.apply(InterfaceEvent::LinkAdded(link("eth1", 9, true))));
        assert_eq!(t.device("eth1", 0).unwrap().ifindex, 9);
    }
}
