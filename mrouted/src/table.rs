//! One table's task: feeds its `Engine` with inputs (packets, upcalls, RPF
//! answers, timers, config) and executes the outputs through a `Kernel`.
//! Generic over `Kernel` and the RPF lookup, so it runs against fakes in
//! tests; `kernel.rs` is the real one.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nos_proto::{MulticastRouting, PrefixRoutes};
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use crate::engine::{Engine, Input, LinkInfo, Output};
use crate::rpf::{self, LinkPrefixes, SbdAlias};

/// Executes the engine's kernel and socket outputs.
pub trait Kernel: Send {
    /// Runs one output; `Some` when it answers at once (`ReadCounters`).
    fn apply(&mut self, output: &Output) -> Option<Input>;
}

/// Looks an address up in the table's `nos-ribd` (`None`: no answer).
pub type Lookup =
    Arc<dyn Fn(IpAddr) -> Pin<Box<dyn Future<Output = Option<PrefixRoutes>> + Send>> + Send + Sync>;

/// What the table runs with now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Setup {
    /// `multicast-routing`.
    pub routing: MulticastRouting,
    /// Links found in the kernel.
    pub links: Vec<LinkInfo>,
    /// Every address configured in the table, the loopback's included.
    pub locals: BTreeSet<IpAddr>,
    /// OISM: the IP-VRF's L3 VNI bridge, whose routes RPF maps to the SBD.
    pub l3_device: Option<String>,
}

/// The SBD alias of `s` (OISM with its SBD link found), else `None`.
fn sbd_alias(s: &Setup) -> Option<SbdAlias> {
    Some(SbdAlias {
        l3_device: s.l3_device.clone()?,
        sbd_device: s.links.iter().find(|l| l.sbd)?.device.clone(),
    })
}

fn prefixes(links: &[LinkInfo]) -> Vec<LinkPrefixes> {
    links
        .iter()
        .map(|l| LinkPrefixes {
            device: l.device.clone(),
            prefixes: l.addrs.clone(),
        })
        .collect()
}

/// Runs until `shutdown` flips or `setup` closes. `inputs` carries packets,
/// upcalls and route changes from the readers; RPF answers come back on it.
pub async fn run<K: Kernel>(
    engine: Arc<Mutex<Engine>>,
    mut kernel: K,
    mut setup: watch::Receiver<Setup>,
    inputs_tx: mpsc::Sender<Input>,
    mut inputs: mpsc::Receiver<Input>,
    lookup: Lookup,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut links: Vec<LinkPrefixes> = Vec::new();
    let mut alias: Option<SbdAlias> = None;
    let mut first = true;
    loop {
        let deadline = engine.lock().ok().and_then(|e| e.next_deadline());
        let sleep = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d.into()).await,
                None => std::future::pending().await,
            }
        };
        let now = Instant::now();
        let outs: Vec<Output> = tokio::select! {
            // Setup before packets: a packet needs its link.
            biased;
            _ = shutdown.changed() => return,
            changed = setup.changed(), if !first => {
                if changed.is_err() {
                    return;
                }
                apply_setup(&engine, &setup.borrow_and_update().clone(), &mut links, &mut alias)
            }
            () = async {}, if first => {
                first = false;
                apply_setup(&engine, &setup.borrow_and_update().clone(), &mut links, &mut alias)
            }
            Some(input) = inputs.recv() => {
                engine.lock().map_or_default(|mut e| e.handle(Instant::now(), input))
            }
            () = sleep => engine.lock().map_or_default(|mut e| e.poll(Instant::now())),
        };
        let _ = now;
        execute(
            &engine,
            &mut kernel,
            outs,
            &inputs_tx,
            &lookup,
            &links,
            alias.as_ref(),
        );
    }
}

fn apply_setup(
    engine: &Arc<Mutex<Engine>>,
    s: &Setup,
    links: &mut Vec<LinkPrefixes>,
    alias: &mut Option<SbdAlias>,
) -> Vec<Output> {
    *links = prefixes(&s.links);
    *alias = sbd_alias(s);
    let Ok(mut e) = engine.lock() else {
        return Vec::new();
    };
    let now = Instant::now();
    let mut out = e.handle(now, Input::Locals(s.locals.clone()));
    out.extend(e.handle(now, Input::Links(s.links.clone())));
    out.extend(e.handle(now, Input::Routing(s.routing.clone())));
    out
}

/// Runs outputs; answers that come at once are fed back until none is left.
fn execute<K: Kernel>(
    engine: &Arc<Mutex<Engine>>,
    kernel: &mut K,
    mut outs: Vec<Output>,
    inputs_tx: &mpsc::Sender<Input>,
    lookup: &Lookup,
    links: &[LinkPrefixes],
    alias: Option<&SbdAlias>,
) {
    while !outs.is_empty() {
        let mut next = Vec::new();
        for o in outs {
            if let Output::Lookup(addr) = o {
                let (tx, lookup, links, alias) = (
                    inputs_tx.clone(),
                    lookup.clone(),
                    links.to_vec(),
                    alias.cloned(),
                );
                tokio::spawn(async move {
                    let routes = lookup(addr).await;
                    let rpf = rpf::resolve(addr, routes.as_ref(), &links, alias.as_ref());
                    debug!(%addr, ?rpf, "rpf lookup");
                    let _ = tx.send(Input::Rpf { addr, rpf }).await;
                });
                continue;
            }
            if let Some(input) = kernel.apply(&o) {
                if let Ok(mut e) = engine.lock() {
                    next.extend(e.handle(Instant::now(), input));
                } else {
                    warn!("engine lock poisoned");
                }
            }
        }
        outs = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake(Arc<Mutex<Vec<Output>>>);

    impl Kernel for Fake {
        fn apply(&mut self, o: &Output) -> Option<Input> {
            self.0.lock().unwrap().push(o.clone());
            match o {
                Output::ReadCounters { source, group } => Some(Input::Counters {
                    source: *source,
                    group: *group,
                    counts: Some((1, 1, 0)),
                }),
                _ => None,
            }
        }
    }

    #[tokio::test]
    async fn setup_upcall_lookup_and_shutdown() {
        let engine = Arc::new(Mutex::new(Engine::new("rt1".into(), Instant::now(), 1)));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let cfg = nos_proto::MulticastInterface {
            igmp: true,
            ..Default::default()
        };
        let (setup_tx, setup_rx) = watch::channel(Setup {
            routing: MulticastRouting {
                enabled: true,
                ..Default::default()
            },
            links: vec![
                LinkInfo {
                    device: "eth1".into(),
                    ifindex: 2,
                    addrs: vec!["10.1.0.1/24".parse().unwrap()],
                    cfg: cfg.clone(),
                    domain: None,
                    sbd: false,
                },
                LinkInfo {
                    device: "eth2".into(),
                    ifindex: 3,
                    addrs: vec!["10.2.0.1/24".parse().unwrap()],
                    cfg,
                    domain: None,
                    sbd: false,
                },
            ],
            locals: BTreeSet::new(),
            l3_device: None,
        });
        let (tx, rx) = mpsc::channel(16);
        let (stop_tx, stop_rx) = watch::channel(false);
        let lookup: Lookup = Arc::new(|_| Box::pin(async { None }));
        let task = tokio::spawn(run(
            engine.clone(),
            Fake(seen.clone()),
            setup_rx,
            tx.clone(),
            rx,
            lookup,
            stop_rx,
        ));
        tx.send(Input::Upcall(nos_mroute::Upcall {
            kind: nos_mroute::UpcallKind::NoCache,
            vif: 0,
            source: "10.1.0.9".parse().unwrap(),
            group: "232.1.1.1".parse().unwrap(),
            packet: Vec::new(),
        }))
        .await
        .unwrap();
        let mut ok = false;
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            ok = seen
                .lock()
                .unwrap()
                .iter()
                .any(|o| matches!(o, Output::AddMfc(m) if m.iif == 0));
            if ok {
                break;
            }
        }
        assert!(ok, "the flow is installed once the lookup answered");
        setup_tx.send(Setup::default()).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(seen
            .lock()
            .unwrap()
            .iter()
            .any(|o| matches!(o, Output::DelVif { .. })));
        stop_tx.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn the_sbd_alias_needs_oism_and_the_sbd_link() {
        let l = |sbd| LinkInfo {
            device: "br9".into(),
            ifindex: 9,
            addrs: vec![],
            cfg: nos_proto::MulticastInterface::default(),
            domain: Some("sbd".into()),
            sbd,
        };
        let mut s = Setup {
            links: vec![l(true)],
            l3_device: Some("brv5000".into()),
            ..Setup::default()
        };
        assert_eq!(sbd_alias(&s).unwrap().sbd_device, "br9");
        s.links = vec![l(false)];
        assert!(sbd_alias(&s).is_none());
        s.l3_device = None;
        assert!(sbd_alias(&s).is_none());
    }
}
