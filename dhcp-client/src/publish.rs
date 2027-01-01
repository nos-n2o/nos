//! Gives the leases of one link to `nos-interfaced` and their routes to the
//! `nos-ribd` of its table. Both take whole sets and hold them, so the same
//! push is repeated: at each change, when one of the two comes back, and every
//! `REPEAT` in case one was dropped by a resync with an older config.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use futures::SinkExt;
use ipnet::{IpNet, Ipv4Net};
use nos_daemon::watchdog::resolve_once;
use nos_proto::{
    DhcpRoute, InterfaceEvent, InterfaceRequest, IpcCodec, RibRequest, Role, ServiceRef,
};
use tokio::io::{AsyncReadExt, ReadHalf, WriteHalf};
use tokio::sync::watch;
use tokio_util::codec::FramedWrite;
use tracing::{debug, warn};

use crate::lease::Lease;
use crate::link_client::Links;

const RETRY: Duration = Duration::from_secs(1);
const REPEAT: Duration = Duration::from_secs(30);

/// What the link must have now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    /// The leases of both families.
    pub leases: Vec<Lease>,
}

type Route = (Ipv4Net, std::net::Ipv4Addr);

impl Wanted {
    fn v4(&self) -> Option<&Lease> {
        self.leases.iter().find(|l| l.address.addr().is_ipv4())
    }

    /// The routes; `None` while they are not known (an address from before a
    /// restart that no server confirmed yet): what `nos-ribd` has stays.
    fn routes(&self) -> Option<Vec<Route>> {
        match self.v4() {
            Some(l) if l.server.is_none() => None,
            l => Some(l.map_or_default(|l| l.routes.clone())),
        }
    }
}

/// The link and where its routes go.
#[derive(Debug, Clone)]
pub struct Target {
    /// The interface or port aggregate.
    pub interface: String,
    /// Its tag.
    pub tag: u16,
    /// The routing table; without one a lease gives an address only.
    pub table: Option<String>,
    /// `distance` of the profile.
    pub distance: Option<u8>,
    /// The broker.
    pub watchdog_socket: PathBuf,
}

/// The connection to `nos-ribd`, kept open to see it go.
struct Rib(Option<(ReadHalf<nos_pki::Stream>, Writer)>);
type Writer = FramedWrite<WriteHalf<nos_pki::Stream>, IpcCodec<RibRequest>>;

impl Rib {
    async fn send(&mut self, watchdog: &Path, table: &str, req: RibRequest) -> bool {
        if self.0.is_none() {
            let service = ServiceRef::RibTable(table.to_string());
            let Some(socket) = resolve_once(watchdog, &service).await else {
                return false;
            };
            let Ok(s) = nos_pki::connect(&socket, Role::Ribd, table).await else {
                return false;
            };
            let (r, w) = tokio::io::split(s);
            self.0 = Some((r, FramedWrite::new(w, IpcCodec::default())));
        }
        let ok = match &mut self.0 {
            Some((_, w)) => w.send(req).await.is_ok(),
            None => false,
        };
        if !ok {
            self.0 = None;
        }
        ok
    }

    /// Returns when `nos-ribd` went away; it never writes.
    async fn closed(&mut self) {
        match &mut self.0 {
            Some((r, _)) => {
                let _ = r.read(&mut [0u8; 1]).await;
                self.0 = None;
            }
            None => std::future::pending().await,
        }
    }
}

/// What the last push did.
#[derive(Default)]
struct Done {
    address: Option<IpNet>,
    routes: Vec<Route>,
}

/// The routes to send before the address changes: those of before that stay.
/// The kernel drops the routes of an address that goes.
fn first(done: &Done, address: Option<IpNet>, routes: &[Route]) -> Option<Vec<Route>> {
    let keep: Vec<Route> = if done.address == address {
        let old = done.routes.iter().copied();
        old.filter(|r| routes.contains(r)).collect()
    } else {
        Vec::new()
    };
    (keep != done.routes).then_some(keep)
}

/// Pushes what `want` says until its sender is dropped; then once more.
pub async fn run(
    target: Target,
    mut want: watch::Receiver<Wanted>,
    mut links: watch::Receiver<Links>,
) {
    let mut rib = Rib(None);
    let mut done = Done::default();
    loop {
        let wanted = want.borrow_and_update().clone();
        let last = want.has_changed().is_err();
        let (session, device) = {
            let l = links.borrow_and_update();
            (l.session, l.device(&target.interface, target.tag))
        };
        let name = device.as_ref().map(|d| d.name.clone());
        let ok = push(&target, &wanted, name.as_deref(), &mut rib, &mut done).await;
        if last {
            return;
        }
        let moved = async {
            while links.changed().await.is_ok() {
                let l = links.borrow_and_update();
                let now = l.device(&target.interface, target.tag);
                if l.session != session || now != device {
                    return;
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = want.changed() => {}
            () = moved => {}
            () = rib.closed() => {
                debug!(interface = %target.interface, tag = target.tag, "nos-ribd went away, pushing again");
            }
            () = tokio::time::sleep(if ok { REPEAT } else { RETRY }) => {}
        }
    }
}

/// One push. False: try again soon.
async fn push(
    t: &Target,
    want: &Wanted,
    device: Option<&str>,
    rib: &mut Rib,
    done: &mut Done,
) -> bool {
    let address = want.v4().map(|l| l.address);
    let routes = want.routes();
    if let (Some(table), Some(routes)) = (&t.table, &routes)
        && let Some(keep) = first(done, address, routes)
        && rib
            .send(&t.watchdog_socket, table, request(t, device, &keep))
            .await
    {
        done.routes = keep;
    }
    if !push_leases(t, want).await {
        return false;
    }
    done.address = address;
    let (Some(table), Some(routes)) = (&t.table, routes) else {
        return true;
    };
    if device.is_none() && !routes.is_empty() {
        return false;
    }
    let req = request(t, device, &routes);
    if !rib.send(&t.watchdog_socket, table, req).await {
        debug!(interface = %t.interface, table = %table, "nos-ribd did not take the dhcp routes, retrying");
        return false;
    }
    done.routes = routes;
    true
}

fn request(t: &Target, device: Option<&str>, routes: &[Route]) -> RibRequest {
    RibRequest::PushDhcpRoutes {
        interface: nos_proto::dhcp_client::link_name(&t.interface, t.tag),
        device: device.unwrap_or_default().to_string(),
        routes: routes
            .iter()
            .map(|(prefix, gateway)| DhcpRoute {
                prefix: *prefix,
                gateway: *gateway,
                distance: t.distance,
            })
            .collect(),
    }
}

async fn push_leases(t: &Target, want: &Wanted) -> bool {
    let interfaces = ServiceRef::Interfaces;
    let Some(socket) = resolve_once(&t.watchdog_socket, &interfaces).await else {
        return false;
    };
    let now = Instant::now();
    let req = InterfaceRequest::PushDhcpLease {
        interface: t.interface.clone(),
        tag: t.tag,
        leases: want.leases.iter().map(|l| l.to_wire(now)).collect(),
    };
    match nos_daemon::ipc::request(&socket, Role::Interfaced, req).await {
        Ok(InterfaceEvent::Applied) => true,
        // It has not read this config yet.
        Ok(_) => false,
        Err(e) => {
            warn!(interface = %t.interface, tag = t.tag, error = %e, "nos-interfaced did not take the lease, retrying");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::ServerId;
    use crate::link_client::tests::link;
    use nos_proto::DhcpLeaseAddress;
    use nos_test_support::{Fake, Fakes};

    fn lease(address: &str, gateways: &[&str]) -> Lease {
        let a = DhcpLeaseAddress {
            address: address.parse().unwrap(),
            valid_secs: 600,
            preferred_secs: 600,
        };
        let default = "0.0.0.0/0".parse().unwrap();
        Lease {
            server: Some(ServerId::V4("10.0.0.1".parse().unwrap())),
            routes: gateways
                .iter()
                .map(|g| (default, g.parse().unwrap()))
                .collect(),
            ..Lease::held(&a, Instant::now())
        }
    }

    #[test]
    fn routes_go_before_their_address() {
        let a: Option<IpNet> = Some("10.0.0.5/24".parse().unwrap());
        let r: Vec<Route> = lease("10.0.0.5/24", &["10.0.0.1"]).routes;
        let done = Done {
            address: a,
            routes: r.clone(),
        };
        assert_eq!(first(&done, a, &r), None);
        assert_eq!(first(&done, a, &[]), Some(vec![]));
        assert_eq!(first(&done, None, &[]), Some(vec![]));
        let b = Some("10.0.0.6/24".parse().unwrap());
        assert_eq!(first(&done, b, &r), Some(vec![]));
        assert_eq!(first(&Done::default(), a, &r), None);
    }

    #[test]
    fn routes_of_an_address_from_before_a_restart_are_not_known() {
        let mut l = lease("10.0.0.5/24", &["10.0.0.1"]);
        let want = |l: &Lease| Wanted {
            leases: vec![l.clone()],
        };
        assert_eq!(want(&l).routes().unwrap().len(), 1);
        l.server = None;
        assert_eq!(want(&l).routes(), None);
        assert_eq!(Wanted::default().routes(), Some(vec![]));
        let six = Wanted {
            leases: vec![lease("2001:db8::5/128", &[])],
        };
        assert_eq!(six.routes(), Some(vec![]));
    }

    /// Every push until nothing comes for a while.
    async fn until<T>(mut get: impl FnMut() -> Vec<T>, stop: impl Fn(&T) -> bool) -> Vec<T> {
        let mut all = Vec::new();
        for _ in 0..200 {
            all.extend(get());
            if all.last().is_some_and(&stop) {
                return all;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("not pushed");
    }

    fn rib_len(r: &RibRequest) -> Option<usize> {
        match r {
            RibRequest::PushDhcpRoutes { routes, .. } => Some(routes.len()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn both_daemons_get_the_lease_again_when_they_come_back() {
        nos_pki::testing::shared().install("dhcpcd", "");
        let fakes = Fakes::start(&[Fake::Watchdog, Fake::Interfaced, Fake::Ribd("red".into())]);
        let ribd = &fakes.ribd["red"];
        let interfaced = fakes.interfaced.as_ref().unwrap();
        let mut links = Links::default();
        let snapshot = || InterfaceEvent::LinkSnapshot {
            observed: true,
            links: vec![link("eth1", 3, true)],
        };
        links.apply(snapshot());
        let (links_tx, links_rx) = watch::channel(links);
        let (tx, rx) = watch::channel(Wanted::default());
        let target = Target {
            interface: "eth1".into(),
            tag: 0,
            table: Some("red".into()),
            distance: Some(9),
            watchdog_socket: fakes.watchdog_socket(),
        };
        let task = tokio::spawn(run(target, rx, links_rx));
        // Without a lease the empty sets go out at once: both may wait for them.
        let seen = until(|| ribd.take_pushed(), |r| rib_len(r) == Some(0)).await;
        assert_eq!(seen.len(), 1);
        until(
            || interfaced.take_pushed(),
            |r| matches!(r, InterfaceRequest::PushDhcpLease { leases, .. } if leases.is_empty()),
        )
        .await;
        tx.send(Wanted {
            leases: vec![lease("10.0.0.5/24", &["10.0.0.1"])],
        })
        .unwrap();
        let seen = until(|| ribd.take_pushed(), |r| rib_len(r) == Some(1)).await;
        let Some(RibRequest::PushDhcpRoutes {
            interface,
            device,
            routes,
        }) = seen.last()
        else {
            panic!("no routes");
        };
        assert_eq!((interface.as_str(), device.as_str()), ("eth1", "eth1"));
        assert_eq!(routes[0].distance, Some(9));
        // ribd restarts.
        ribd.close_connections();
        until(|| ribd.take_pushed(), |r| rib_len(r) == Some(1)).await;
        // interfaced restarts: a new snapshot with the same links.
        interfaced.take_pushed();
        links_tx.send_modify(|l| {
            l.apply(snapshot());
        });
        until(
            || interfaced.take_pushed(),
            |r| matches!(r, InterfaceRequest::PushDhcpLease { leases, .. } if leases.len() == 1),
        )
        .await;
        // The end: the last state goes out before the task ends.
        ribd.take_pushed();
        tx.send(Wanted::default()).unwrap();
        drop(tx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        until(|| ribd.take_pushed(), |r| rib_len(r) == Some(0)).await;
    }

    #[tokio::test]
    async fn a_lease_waits_for_the_daemons() {
        nos_pki::testing::shared().install("dhcpcd", "");
        let fakes = Fakes::start(&[Fake::Watchdog, Fake::Interfaced]);
        let mut target = Target {
            interface: "eth1".into(),
            tag: 7,
            table: None,
            distance: None,
            watchdog_socket: "/nonexistent/w.sock".into(),
        };
        let want = Wanted {
            leases: vec![lease("10.0.0.5/24", &["10.0.0.1"])],
        };
        let (mut rib, mut done) = (Rib(None), Done::default());
        assert!(!push(&target, &want, Some("eth1.7"), &mut rib, &mut done).await);
        target.watchdog_socket = fakes.watchdog_socket();
        // No table: an address and no routes.
        assert!(push(&target, &want, None, &mut rib, &mut done).await);
        target.table = Some("red".into());
        assert!(!push(&target, &want, None, &mut rib, &mut done).await);
        assert!(!push(&target, &want, Some("eth1.7"), &mut rib, &mut done).await);
    }
}
