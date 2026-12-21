//! Unnumbered peers (#1742): per interface, the link-local address of the
//! router heard there, from `nos-radvd`'s `SubscribeNeighbours` push, gated
//! by `nos-interfaced`'s link table (`SubscribeLinks`). `reconcile::resync`
//! turns each `interface-peer` with a neighbour into an ordinary
//! `ResolvedPeer` (link-local `remote_address`, `scope_id` = ifindex); a
//! change of what is known here wakes it at once.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_proto::{
    InterfaceEvent, InterfaceRequest, IpcCodec, RadvEvent, RadvNeighbour, RadvRequest, Role,
    ServiceRef,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::session::SessionManager;

const RECONNECT_DELAY: Duration = Duration::from_secs(2);

/// What is known about the links of unnumbered peers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Discovery {
    /// The last `RadvEvent::Neighbours` push, and when it came.
    pub neighbours: Vec<RadvNeighbour>,
    pub received: Option<Instant>,
    /// Per kernel device, up or not, once `nos-interfaced` sent a snapshot
    /// (with a driver that watches the kernel); `None`: no gating.
    pub links: Option<HashMap<String, bool>>,
}

impl Discovery {
    /// The router to peer with on `interface`: the most recently heard one
    /// (ponytail: several routers on one link, the freshest RA wins; a
    /// configured peer address is the upgrade). `None` while the link is
    /// down or absent, or nothing was heard.
    pub fn neighbour(&self, interface: &str) -> Option<&RadvNeighbour> {
        if let Some(links) = &self.links
            && !links.get(interface).copied().unwrap_or(false)
        {
            return None;
        }
        self.neighbours
            .iter()
            .filter(|n| n.interface == interface)
            .min_by_key(|n| n.age_secs)
    }

    /// Seconds since the last RA heard on `interface`, at `now`.
    pub fn ra_age(&self, interface: &str, now: Instant) -> Option<u64> {
        let n = self
            .neighbours
            .iter()
            .filter(|n| n.interface == interface)
            .min_by_key(|n| n.age_secs)?;
        let since = self
            .received
            .map_or(0, |r| now.saturating_duration_since(r).as_secs());
        Some(n.age_secs + since)
    }
}

/// Folds one `nos-interfaced` link event into `links`; true when it changed.
fn apply_link(links: &mut Option<HashMap<String, bool>>, event: InterfaceEvent) -> bool {
    let before = links.clone();
    match event {
        InterfaceEvent::LinkSnapshot { observed, links: l } => {
            *links = observed.then(|| l.into_iter().map(|l| (l.name.clone(), l.is_up())).collect());
        }
        InterfaceEvent::LinkAdded(l) | InterfaceEvent::LinkChanged(l) => {
            if let Some(m) = links {
                m.insert(l.name.clone(), l.is_up());
            }
        }
        InterfaceEvent::LinkRemoved { name } => {
            if let Some(m) = links {
                m.remove(&name);
            }
        }
        _ => {}
    }
    *links != before
}

/// Logs each interface whose chosen neighbour changed.
fn log_changes(old: &Discovery, new: &Discovery) {
    let mut names: Vec<&str> = new
        .neighbours
        .iter()
        .map(|n| n.interface.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        let (o, n) = (old.neighbour(name), new.neighbour(name));
        if let Some(n) = n
            && o.map(|o| o.source) != Some(n.source)
        {
            info!(interface = %name, neighbour = %n.source, ifindex = n.ifindex, evt = "bgp-unnumbered-neighbour-discovered", "bgp unnumbered: neighbour discovered");
        }
    }
}

/// Spawns both subscriptions for the process's lifetime.
pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::join!(
            follow(&watchdog_socket, &sessions, shutdown.clone(), Feed::Radv),
            follow(&watchdog_socket, &sessions, shutdown, Feed::Links),
        );
    })
}

#[derive(Debug, Clone, Copy)]
enum Feed {
    Radv,
    Links,
}

async fn follow(
    watchdog_socket: &Path,
    sessions: &SessionManager,
    mut shutdown: watch::Receiver<bool>,
    feed: Feed,
) {
    while !*shutdown.borrow() {
        tokio::select! {
            () = stream(watchdog_socket, sessions, feed) => {}
            _ = shutdown.changed() => break,
        }
        tokio::select! {
            () = tokio::time::sleep(RECONNECT_DELAY) => {}
            _ = shutdown.changed() => {}
        }
    }
}

/// One connection's lifetime; what it learned is kept when it ends (a lost
/// stream says nothing about the links).
async fn stream(watchdog_socket: &Path, sessions: &SessionManager, feed: Feed) {
    let (service, role) = match feed {
        Feed::Radv => (ServiceRef::Radv, Role::Radvd),
        Feed::Links => (ServiceRef::Interfaces, Role::Interfaced),
    };
    let Some(socket) = nos_daemon::watchdog::resolve_once(watchdog_socket, &service).await else {
        debug!(?feed, "bgp unnumbered: service not resolvable yet");
        return;
    };
    let Ok(conn) = nos_pki::connect(&socket, role, "").await else {
        return;
    };
    let (r, w) = tokio::io::split(conn);
    match feed {
        Feed::Radv => {
            let mut reader = FramedRead::new(r, IpcCodec::<RadvEvent>::default());
            let mut writer = FramedWrite::new(w, IpcCodec::<RadvRequest>::default());
            if writer.send(RadvRequest::SubscribeNeighbours).await.is_err() {
                return;
            }
            while let Some(Ok(event)) = reader.next().await {
                if let RadvEvent::Neighbours(neighbours) = event {
                    sessions.update_discovery(|d| {
                        let old = d.clone();
                        d.neighbours = neighbours;
                        d.received = Some(Instant::now());
                        log_changes(&old, d);
                        true
                    });
                }
            }
        }
        Feed::Links => {
            let mut reader = FramedRead::new(r, IpcCodec::<InterfaceEvent>::default());
            let mut writer = FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default());
            if writer.send(InterfaceRequest::SubscribeLinks).await.is_err() {
                return;
            }
            while let Some(Ok(event)) = reader.next().await {
                sessions.update_discovery(|d| apply_link(&mut d.links, event));
            }
        }
    }
    warn!(
        ?feed,
        "bgp unnumbered: subscription lost, keeping what it said"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(interface: &str, source: &str, age_secs: u64) -> RadvNeighbour {
        RadvNeighbour {
            interface: interface.into(),
            ifindex: 7,
            source: source.parse().unwrap(),
            age_secs,
        }
    }

    fn link(name: &str, up: bool) -> nos_proto::LinkState {
        nos_proto::LinkState {
            name: name.into(),
            ifindex: 7,
            admin_up: up,
            carrier: up,
            port_aggregate: None,
            mirror_session: None,
        }
    }

    #[test]
    fn the_freshest_router_wins_and_a_down_link_hides_it() {
        let mut d = Discovery {
            neighbours: vec![n("eth1", "fe80::1", 20), n("eth1", "fe80::2", 3)],
            received: None,
            links: None,
        };
        assert_eq!(d.neighbour("eth1").unwrap().source.to_string(), "fe80::2");
        assert!(d.neighbour("eth2").is_none());
        assert_eq!(d.ra_age("eth1", Instant::now()), Some(3));
        assert_eq!(d.ra_age("eth2", Instant::now()), None);

        let snapshot = |up| InterfaceEvent::LinkSnapshot {
            observed: true,
            links: vec![link("eth1", up)],
        };
        assert!(apply_link(&mut d.links, snapshot(false)));
        assert!(d.neighbour("eth1").is_none(), "admin-down");
        assert!(apply_link(
            &mut d.links,
            InterfaceEvent::LinkChanged(link("eth1", true))
        ));
        assert!(d.neighbour("eth1").is_some());
        assert!(!apply_link(
            &mut d.links,
            InterfaceEvent::LinkChanged(link("eth1", true))
        ));
        assert!(apply_link(
            &mut d.links,
            InterfaceEvent::LinkRemoved {
                name: "eth1".into()
            }
        ));
        assert!(d.neighbour("eth1").is_none(), "absent");
        assert!(apply_link(
            &mut d.links,
            InterfaceEvent::LinkAdded(link("eth1", true))
        ));
        assert!(d.neighbour("eth1").is_some());

        // A driver that does not watch the kernel gates nothing.
        let unobserved = InterfaceEvent::LinkSnapshot {
            observed: false,
            links: vec![],
        };
        assert!(apply_link(&mut d.links, unobserved));
        assert!(d.neighbour("eth1").is_some());
        assert!(!apply_link(
            &mut d.links,
            InterfaceEvent::LinkAdded(link("eth9", true))
        ));
        log_changes(&Discovery::default(), &d);
    }

    #[tokio::test]
    async fn both_feeds_fill_the_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let radv = nos_test_support::serve(
            &dir.path().join("radv.sock"),
            "radvd",
            "",
            |_: &RadvRequest| {
                nos_test_support::Reply::Stream(
                    vec![RadvEvent::Neighbours(vec![n("eth1", "fe80::9", 1)])],
                    futures::stream::pending().boxed(),
                )
            },
        );
        let ifaced = nos_test_support::FakeInterfaced::new(&dir.path().join("if.sock"));
        ifaced.set_links(true, vec![link("eth1", true)]);
        let wd = nos_test_support::FakeWatchdog::new(&dir.path().join("wd.sock"));
        wd.set(ServiceRef::Radv, radv.path.clone());
        wd.set(ServiceRef::Interfaces, ifaced.path().to_path_buf());

        let sessions = SessionManager::new("r1".into());
        let (stop, shutdown) = watch::channel(false);
        let task = spawn(wd.path().to_path_buf(), sessions.clone(), shutdown);
        let mut rx = sessions.discovery();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            {
                let d = rx.borrow_and_update();
                if d.links.is_some() && d.neighbour("eth1").is_some() {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "discovery never filled");
            let _ = tokio::time::timeout(Duration::from_millis(200), rx.changed()).await;
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }
}
