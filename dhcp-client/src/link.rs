//! The task of one subinterface: its clients, their sockets and timers. It
//! tells `publish` what the link must have and `state` what to show.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use futures::future::{pending, select_all, BoxFuture, FutureExt};
use nos_daemon::watchdog::resolve_once;
use nos_proto::dhcp_client::link_name;
use nos_proto::schema::DhcpClientProfile;
use nos_proto::{
    DhcpClientState, DhcpLeaseAddress, InterfaceEvent, InterfaceRequest, Role, ServiceRef,
    SubinterfaceStatus,
};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::lease::Lease;
use crate::link_client::{Device, Links};
use crate::machine::{Core, Machine, Packet};
use crate::publish::{self, Target, Wanted};
use crate::socket::{self, Link, Wire};
use crate::state::Shared;
use crate::{v4, v6};

/// Between two tries to open the sockets, or to read the link.
const RETRY: Duration = Duration::from_secs(1);
/// How long the end of a client may take to give the lease back.
const FINAL_PUSH: Duration = Duration::from_secs(3);

/// What the config says about one link; another value starts a new task.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkConfig {
    /// The interface or port aggregate.
    pub interface: String,
    /// It is a port aggregate.
    pub aggregate: bool,
    /// Its tag.
    pub tag: u16,
    /// Its routing table.
    pub table: Option<String>,
    /// The profile.
    pub profile: DhcpClientProfile,
}

impl LinkConfig {
    /// The name `show dhcp client` uses.
    pub fn name(&self) -> String {
        link_name(&self.interface, self.tag)
    }
}

/// How a task ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stop {
    /// Give the v4 lease back.
    pub v4: bool,
    /// Give the v6 lease back.
    pub v6: bool,
}

struct Client {
    family: &'static str,
    machine: Box<dyn Machine>,
    socket: Option<Link>,
}

fn random() -> u32 {
    let mut b = [0; 4];
    // A predictable transaction id still works; getrandom does not fail on Linux.
    let _ = getrandom::fill(&mut b);
    u32::from_ne_bytes(b)
}

/// The clients of `cfg`, with the addresses held from before.
fn clients(cfg: &LinkConfig, held: &[DhcpLeaseAddress]) -> Vec<Client> {
    let p = &cfg.profile;
    let now = Instant::now();
    let find = |v6: bool| {
        let mut all = held.iter();
        let of_family = all.find(|a| a.address.addr().is_ipv6() == v6);
        of_family.map(|a| Lease::held(a, now))
    };
    let mut out = Vec::new();
    if p.ipv4 {
        let params = v4::Params {
            client_id: p.client_id.clone(),
            hostname: p.hostname.clone().unwrap_or_default(),
            dns: p.request_dns,
            ntp: p.request_ntp,
        };
        out.push(Client {
            family: "v4",
            machine: Box::new(v4::Client::new(params, find(false), random)),
            socket: None,
        });
    }
    if p.ipv6 {
        let params = v6::Params {
            iaid: u32::from(cfg.tag),
            dns: p.request_dns,
            ntp: p.request_ntp,
        };
        out.push(Client {
            family: "v6",
            machine: Box::new(v6::Client::new(params, find(true), random)),
            socket: None,
        });
    }
    out
}

/// The leases `nos-interfaced` has of this link; `None`: it does not say yet.
async fn held(watchdog: &Path, cfg: &LinkConfig) -> Option<Vec<DhcpLeaseAddress>> {
    let socket = resolve_once(watchdog, &ServiceRef::Interfaces).await?;
    let name = cfg.interface.clone();
    let req = if cfg.aggregate {
        InterfaceRequest::GetPortAggregate { name }
    } else {
        InterfaceRequest::GetInterface { name }
    };
    let event = nos_daemon::ipc::one_shot(&socket, Role::Interfaced, req).await?;
    let subs: Vec<SubinterfaceStatus> = match event {
        InterfaceEvent::Interface(i) => i.subinterfaces,
        InterfaceEvent::PortAggregate(a) => a.subinterfaces,
        _ => return None,
    };
    Some(subs.into_iter().find(|s| s.tag == cfg.tag)?.dhcp_leases)
}

/// Logs what changed between two states of a client.
fn log_change(link: &str, family: &str, old: &Core, new: &Core) {
    let text = |l: Option<&Lease>| l.map_or_else(String::new, |l| l.address.to_string());
    let address = text(new.held.as_ref());
    if new.binds != old.binds {
        info!(interface = %link, family, address = %address, evt = "dhcp-client-bound", "dhcp lease obtained");
    } else if new.renewals != old.renewals {
        info!(interface = %link, family, address = %address, evt = "dhcp-client-renewed", "dhcp lease extended");
    } else if old.held.is_some() && new.held.is_none() {
        let was = text(old.held.as_ref());
        let why = if new.expiries == old.expiries {
            new.last_error.as_deref().unwrap_or("released")
        } else {
            "expired"
        };
        info!(interface = %link, family, address = %was, reason = %why, evt = "dhcp-client-lost", "dhcp lease ended");
    }
    if new.last_error.is_some() && new.last_error != old.last_error {
        let error = new.last_error.as_deref().unwrap_or_default();
        warn!(interface = %link, family, error = %error, "dhcp client");
    }
}

struct Task {
    cfg: LinkConfig,
    clients: Vec<Client>,
    state: Shared,
    want: watch::Sender<Wanted>,
    wire: Wire,
    /// The device the sockets are open on.
    device: Option<Device>,
}

impl Task {
    async fn send(&mut self, i: usize, packets: Vec<Packet>) {
        let c = &mut self.clients[i];
        let Some(s) = &c.socket else { return };
        for p in packets {
            if let Err(e) = s.send(&p).await {
                // The timer of the state sends it again.
                c.machine.core_mut().last_error = Some(format!("send: {e}"));
            }
        }
    }

    /// Runs `f` on client `i`, sends its packets and tells the rest.
    async fn step(&mut self, i: usize, f: impl FnOnce(&mut dyn Machine) -> Vec<Packet>) {
        let old = self.clients[i].machine.core().clone();
        let packets = f(self.clients[i].machine.as_mut());
        self.send(i, packets).await;
        let c = &self.clients[i];
        let new = c.machine.core();
        log_change(&self.cfg.name(), c.family, &old, new);
        let key = (self.cfg.name(), c.family);
        self.state.set(key, &self.cfg.profile.name, new.clone());
        self.publish();
    }

    fn publish(&self) {
        let held = self.clients.iter().filter_map(|c| {
            let l = c.machine.core().held.clone()?;
            (l.valid_until.is_none_or(|t| t > Instant::now())).then_some(l)
        });
        let want = Wanted {
            leases: held.collect(),
        };
        self.want.send_if_modified(|w| {
            let changed = *w != want;
            *w = want;
            changed
        });
    }

    /// Follows the device: false when it must be tried again soon.
    async fn follow(&mut self, device: Option<Device>) -> bool {
        let device = device.filter(|d| d.up);
        if device == self.device {
            return true;
        }
        self.device = None;
        for i in 0..self.clients.len() {
            self.clients[i].socket = None;
            if self.clients[i].machine.core().state != DhcpClientState::NoLink {
                self.step(i, |m| {
                    m.core_mut().link_down();
                    Vec::new()
                })
                .await;
            }
        }
        let Some(d) = device else { return true };
        let mac = match socket::mac(&d.name) {
            Ok(m) => m,
            Err(e) => {
                warn!(interface = %d.name, error = %e, "dhcp client cannot read the MAC address");
                return false;
            }
        };
        for i in 0..self.clients.len() {
            let v6 = self.clients[i].family == "v6";
            match Link::open(&d, v6, &self.wire) {
                Ok(s) => self.clients[i].socket = Some(s),
                Err(e) => {
                    warn!(interface = %d.name, error = %e, "dhcp client socket failed");
                    return false;
                }
            }
        }
        self.device = Some(d);
        for i in 0..self.clients.len() {
            self.step(i, |m| {
                m.set_mac(mac);
                m.start(Instant::now())
            })
            .await;
        }
        true
    }

    /// The next packet of any client; an error is a dead socket.
    async fn recv(&self) -> (usize, std::io::Result<Vec<u8>>) {
        let open = self.clients.iter().enumerate();
        let all: Vec<BoxFuture<_>> = open
            .filter_map(|(i, c)| {
                let s = c.socket.as_ref()?;
                Some(async move { (i, s.recv().await) }.boxed())
            })
            .collect();
        if all.is_empty() {
            return pending().await;
        }
        select_all(all).await.0
    }

    /// Until the first timer.
    async fn timer(&self) {
        let all = self.clients.iter();
        match all.filter_map(|c| c.machine.core().deadline()).min() {
            Some(t) => tokio::time::sleep_until(t.into()).await,
            None => pending().await,
        }
    }
}

/// Runs the clients of `cfg` until `stop` says how to end.
pub async fn run(
    cfg: LinkConfig,
    mut taken: watch::Receiver<Vec<IpAddr>>,
    mut links: watch::Receiver<Links>,
    state: Shared,
    watchdog_socket: PathBuf,
    wire: Wire,
    mut stop: watch::Receiver<Option<Stop>>,
) {
    let name = cfg.name();
    for c in &clients(&cfg, &[]) {
        state.set((name.clone(), c.family), &cfg.profile.name, Core::default());
    }
    // Without this answer a restart would take the address away.
    let held = loop {
        if let Some(h) = held(&watchdog_socket, &cfg).await {
            break h;
        }
        tokio::select! {
            () = tokio::time::sleep(RETRY) => {}
            _ = stop.changed() => {
                state.remove(&name);
                return;
            }
        }
    };
    let target = Target {
        interface: cfg.interface.clone(),
        tag: cfg.tag,
        table: cfg.table.clone(),
        distance: cfg.profile.distance,
        watchdog_socket,
    };
    let (want, want_rx) = watch::channel(Wanted::default());
    let mut task = Task {
        clients: clients(&cfg, &held),
        cfg,
        state,
        want,
        wire,
        device: None,
    };
    for i in 0..task.clients.len() {
        let taken = taken.borrow_and_update().clone();
        task.step(i, |m| m.set_taken(Instant::now(), &taken)).await;
    }
    let mut publisher = tokio::spawn(publish::run(target, want_rx, links.clone()));
    let end = loop {
        let device = {
            let l = links.borrow_and_update();
            l.device(&task.cfg.interface, task.cfg.tag)
        };
        let opened = task.follow(device).await;
        let retry = async {
            if opened {
                pending::<()>().await;
            } else {
                tokio::time::sleep(RETRY).await;
            }
        };
        tokio::select! {
            _ = links.changed() => {}
            () = retry => {}
            (i, r) = task.recv() => match r {
                Ok(pkt) => task.step(i, |m| m.on_packet(Instant::now(), &pkt)).await,
                // The device is gone: the next link event opens it again.
                Err(e) => {
                    warn!(interface = %name, error = %e, "dhcp client socket lost");
                    task.device = None;
                    task.clients[i].socket = None;
                    tokio::time::sleep(RETRY).await;
                }
            },
            () = task.timer() => {
                for i in 0..task.clients.len() {
                    task.step(i, |m| m.on_timer(Instant::now())).await;
                }
            }
            _ = taken.changed() => {
                let now = taken.borrow_and_update().clone();
                for i in 0..task.clients.len() {
                    task.step(i, |m| m.set_taken(Instant::now(), &now)).await;
                }
            }
            _ = stop.changed() => break stop.borrow().unwrap_or_default(),
        }
    };
    for i in 0..task.clients.len() {
        let release = if task.clients[i].family == "v6" {
            end.v6
        } else {
            end.v4
        };
        if release {
            task.step(i, |m| m.release()).await;
        }
    }
    task.state.remove(&name);
    if end == Stop::default() {
        // The address and the routes stay for the next process or task.
        publisher.abort();
        return;
    }
    drop(task);
    if tokio::time::timeout(FINAL_PUSH, &mut publisher)
        .await
        .is_err()
    {
        publisher.abort();
    }
}

#[cfg(test)]
#[path = "link_tests.rs"]
mod tests;
