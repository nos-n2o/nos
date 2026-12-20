//! The one actor: polls the config every 5 s, follows the link table of
//! `nos-interfaced`, and applies each attached interface's profile once per
//! change (`plan::apply`). A failed apply is retried on the next tick.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_proto::schema::{Config, QosProfile};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::kernel::Kernel;
use crate::link_client::{self, LinkTable};
use crate::plan;
use crate::status::Attached;

/// Config poll and retry period.
const TICK: Duration = Duration::from_secs(5);

/// What the daemon needs to find its peers.
pub struct Params {
    pub config_socket: PathBuf,
    pub watchdog_socket: PathBuf,
}

/// The attached interfaces `show qos` reads.
#[derive(Clone, Default)]
pub struct Shared(Arc<Mutex<Vec<Attached>>>);

impl Shared {
    pub fn new() -> Self {
        Self::default()
    }
    /// A copy.
    pub fn get(&self) -> Vec<Attached> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn put(&self, v: Vec<Attached>) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = v;
    }
}

/// The device of `name`: the interface itself, else the bond of the aggregate.
fn ifindex(links: &LinkTable, name: &str) -> Option<u32> {
    links.links.get(name).map(|l| l.ifindex).or_else(|| {
        links
            .bond(name)
            .and_then(|b| links.links.get(b))
            .map(|l| l.ifindex)
    })
}

/// One pass: brings the kernel to `want`, returns the new attached list.
/// Nothing is applied before `nos-interfaced` reports a real link table.
pub fn reconcile(
    kernel: &dyn Kernel,
    prev: &[Attached],
    want: &[(String, QosProfile)],
    links: &LinkTable,
) -> Vec<Attached> {
    if !links.known {
        return prev.to_vec();
    }
    for old in prev {
        let kept = want.iter().any(|(n, _)| *n == old.name);
        if let (false, true, Some(i)) = (kept, old.applied, old.ifindex) {
            match kernel.run(&plan::teardown(i)) {
                Ok(()) => info!(interface = %old.name, "qos removed"),
                Err(e) => warn!(interface = %old.name, error = %e, "qos removal failed"),
            }
        }
    }
    want.iter()
        .map(|(name, profile)| {
            let idx = ifindex(links, name);
            let same = prev.iter().find(|o| o.name == *name);
            let mut a = Attached {
                name: name.clone(),
                ifindex: idx,
                profile: profile.clone(),
                applied: false,
            };
            if let (Some(o), Some(_)) = (same, idx)
                && o.applied
                && o.ifindex == idx
                && o.profile == *profile
            {
                a.applied = true;
                return a;
            }
            let Some(i) = idx else {
                debug!(interface = %name, "qos pending: the device is absent");
                return a;
            };
            match kernel.run(&plan::apply(i, profile)) {
                Ok(()) => {
                    a.applied = true;
                    info!(interface = %name, profile = %profile.name, "qos applied");
                    nos_daemon::emit(nos_proto::EventKind::Milestone {
                        name: "qos-applied".into(),
                        fields: vec![
                            ("interface".into(), name.clone()),
                            ("profile".into(), profile.name.clone()),
                        ],
                    });
                }
                Err(e) => warn!(interface = %name, error = %e, "qos apply failed, retrying"),
            }
            a
        })
        .collect()
}

/// Runs until shutdown.
pub async fn run(
    p: Params,
    shared: Shared,
    kernel: Arc<dyn Kernel>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (link_tx, mut link_rx) = watch::channel(LinkTable::default());
    tokio::spawn(link_client::run(
        p.watchdog_socket.clone(),
        link_tx,
        shutdown.clone(),
    ));
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut want: Option<Vec<(String, QosProfile)>> = None;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            Ok(()) = link_rx.changed() => {}
            _ = tick.tick() => {
                match nos_daemon::config::fetch_config(&p.config_socket).await {
                    Ok(c) => want = Some(wanted(&c)),
                    Err(e) => debug!(error = %e, "qos: config fetch failed"),
                }
            }
        }
        let Some(w) = want.clone() else { continue };
        let links = link_rx.borrow().clone();
        let prev = shared.get();
        let k = kernel.clone();
        let next = tokio::task::spawn_blocking(move || reconcile(&*k, &prev, &w, &links)).await;
        match next {
            Ok(n) => shared.put(n),
            Err(e) => warn!(error = %e, "qos pass failed"),
        }
    }
}

fn wanted(c: &Config) -> Vec<(String, QosProfile)> {
    plan::wanted(c)
}

#[cfg(test)]
mod tests {
    use nos_proto::schema::{QosInterface, QosTrust};
    use nos_proto::LinkState;

    use super::*;
    use crate::kernel::Noop;

    fn link(name: &str, ifindex: u32, aggregate: Option<&str>) -> LinkState {
        LinkState {
            name: name.into(),
            ifindex,
            admin_up: true,
            carrier: true,
            port_aggregate: aggregate.map(Into::into),
            mirror_session: None,
        }
    }

    fn links() -> LinkTable {
        let mut t = LinkTable {
            known: true,
            ..LinkTable::default()
        };
        for l in [link("eth1", 3, None), link("bond1", 9, Some("ae1"))] {
            t.links.insert(l.name.clone(), l);
        }
        t
    }

    fn profile(trust: QosTrust) -> QosProfile {
        QosProfile {
            name: "q".into(),
            trust,
            interfaces: vec![QosInterface {
                name: "eth1".into(),
            }],
            ..QosProfile::default()
        }
    }

    fn sent(k: &Noop) -> usize {
        k.sent.lock().unwrap().len()
    }

    #[test]
    fn applies_once_retries_a_failure_and_tears_down() {
        let k = Noop::default();
        let want = vec![
            ("eth1".to_string(), profile(QosTrust::None)),
            ("ae1".to_string(), profile(QosTrust::None)),
        ];
        // Unknown link table: nothing.
        let none = reconcile(&k, &[], &want, &LinkTable::default());
        assert_eq!(none.len(), 0);
        assert_eq!(sent(&k), 0);
        // A failing kernel leaves them unapplied.
        *k.fail.lock().unwrap() = true;
        let a = reconcile(&k, &[], &want, &links());
        assert!(a.iter().all(|x| !x.applied));
        *k.fail.lock().unwrap() = false;
        let a = reconcile(&k, &a, &want, &links());
        assert_eq!(
            a.iter().map(|x| x.ifindex).collect::<Vec<_>>(),
            [Some(3), Some(9)]
        );
        assert!(a.iter().all(|x| x.applied));
        let n = sent(&k);
        // Unchanged: no kernel call.
        let a = reconcile(&k, &a, &want, &links());
        assert_eq!(sent(&k), n);
        // A new profile for eth1 is re-applied, the bond is untouched.
        let changed = vec![
            ("eth1".to_string(), profile(QosTrust::Dscp)),
            want[1].clone(),
        ];
        let a = reconcile(&k, &a, &changed, &links());
        assert!(sent(&k) > n);
        // Dropping ae1 tears its device down.
        let before = sent(&k);
        let a = reconcile(&k, &a, &changed[..1], &links());
        assert_eq!(a.len(), 1);
        assert_eq!(sent(&k), before + plan::teardown(9).len());
        // An absent device stays pending.
        let gone = reconcile(
            &k,
            &[],
            &[("nope".to_string(), profile(QosTrust::None))],
            &links(),
        );
        assert!(!gone[0].applied && gone[0].ifindex.is_none());
    }

    /// A fake peer: answers every request of every connection with `f`'s
    /// events and keeps the connection open (a streaming subscription).
    fn fake_peer<Req, Ev>(
        path: &std::path::Path,
        role: &str,
        f: impl Fn(Req) -> Vec<Ev> + Send + Sync + 'static,
    ) where
        Req: serde::de::DeserializeOwned + Send + 'static,
        Ev: serde::Serialize + Send + 'static,
    {
        use futures::{SinkExt, StreamExt};
        use nos_proto::IpcCodec;
        use tokio_util::codec::{FramedRead, FramedWrite};
        async fn conn<Req, Ev>(incoming: nos_pki::Incoming, f: Arc<impl Fn(Req) -> Vec<Ev>>)
        where
            Req: serde::de::DeserializeOwned,
            Ev: serde::Serialize,
        {
            let Ok((stream, _)) = incoming.handshake().await else {
                return;
            };
            let (r, w) = tokio::io::split(stream);
            let mut r = FramedRead::new(r, IpcCodec::<Req>::default());
            let mut w = FramedWrite::new(w, IpcCodec::<Ev>::default());
            while let Some(Ok(req)) = r.next().await {
                for ev in f(req) {
                    let _ = w.send(ev).await;
                }
            }
        }
        let listener = nos_pki::testing::shared()
            .identity(role, "")
            .listen(path)
            .unwrap();
        let f = Arc::new(f);
        tokio::spawn(async move {
            loop {
                let incoming = listener.accept_resilient().await;
                tokio::spawn(conn(incoming, f.clone()));
            }
        });
    }

    /// The whole actor against fake `nos-watchdogd`, `nos-configd` and
    /// `nos-interfaced`: it fetches the config, learns the ifindex from the
    /// link stream and applies the profile to the kernel.
    #[tokio::test]
    async fn the_actor_applies_a_profile_from_the_config_and_the_link_stream() {
        use nos_proto::{
            Config, Event, InterfaceEvent, Request, ServiceRef, WatchdogEvent, WatchdogRequest,
        };
        nos_pki::testing::shared().install("qosd", "");
        let tmp = tempfile::tempdir().unwrap();
        let (wd, cfg, ifd) = (
            tmp.path().join("wd.sock"),
            tmp.path().join("cfg.sock"),
            tmp.path().join("ifd.sock"),
        );
        let config = Config {
            qos_profiles: vec![profile(QosTrust::Dscp)],
            ..Config::default()
        };
        let (cfg_path, ifd_path) = (cfg.clone(), ifd.clone());
        fake_peer(&wd, "watchdog", move |r: WatchdogRequest| {
            let WatchdogRequest::ResolveEndpoint { service } = r else {
                return vec![];
            };
            let path = match service {
                ServiceRef::Config => cfg_path.clone(),
                _ => ifd_path.clone(),
            };
            vec![WatchdogEvent::Endpoint(path)]
        });
        fake_peer(&cfg, "configd", move |r: Request| match r {
            Request::Get => vec![Event::Config(config.clone())],
            _ => vec![],
        });
        fake_peer(
            &ifd,
            "interfaced",
            |r: nos_proto::InterfaceRequest| match r {
                nos_proto::InterfaceRequest::SubscribeLinks => {
                    vec![InterfaceEvent::LinkSnapshot {
                        observed: true,
                        links: vec![link("eth1", 3, None)],
                    }]
                }
                _ => vec![],
            },
        );
        let shared = Shared::new();
        let kernel = Arc::new(Noop::default());
        let (stop_tx, stop_rx) = watch::channel(false);
        let actor = tokio::spawn(run(
            Params {
                config_socket: cfg,
                watchdog_socket: wd,
            },
            shared.clone(),
            kernel.clone(),
            stop_rx,
        ));
        let applied = loop {
            let att = shared.get();
            if att.first().is_some_and(|a| a.applied) {
                break att;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(applied[0].ifindex, Some(3));
        assert_eq!(applied[0].name, "eth1");
        assert!(sent(&kernel) > 0);
        stop_tx.send(true).unwrap();
        actor.await.unwrap();
    }
}
