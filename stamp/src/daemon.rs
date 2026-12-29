//! Follows the config: one task per session and per reflector socket. A task is
//! restarted only when its own spec changed, so an edit elsewhere loses no
//! counters and no measured value.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use nos_proto::{Config, DiffScope, Event};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::reflector::{self, Limit, Reflector};
use crate::session::{Place, Session, Spec};
use crate::shared::Shared;
use crate::socket;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);

type Reflectors = BTreeMap<(String, bool), (Arc<Reflector>, JoinHandle<()>)>;

/// The running tasks.
pub struct Tasks {
    watchdog: PathBuf,
    shared: Shared,
    limit: Limit,
    sessions: BTreeMap<String, (Spec, JoinHandle<()>)>,
    reflectors: Reflectors,
}

impl Drop for Tasks {
    fn drop(&mut self) {
        self.sessions.values().for_each(|(_, h)| h.abort());
        self.reflectors.values().for_each(|(_, h)| h.abort());
    }
}

impl Tasks {
    #[must_use]
    pub fn new(watchdog: PathBuf, shared: Shared) -> Self {
        Self {
            watchdog,
            shared,
            limit: Limit::default(),
            sessions: BTreeMap::new(),
            reflectors: BTreeMap::new(),
        }
    }

    /// Makes the running tasks match `cfg`.
    pub fn apply(&mut self, cfg: &Config) {
        let want = Spec::all(cfg);
        self.sessions.retain(|_, (spec, h)| {
            let keep = want.contains(spec);
            if !keep {
                h.abort();
            }
            keep
        });
        let names: Vec<&str> = want.iter().map(|s| s.name.as_str()).collect();
        let links: Vec<&str> = want
            .iter()
            .filter_map(|s| match &s.place {
                Place::Link(l) => Some(l.as_str()),
                Place::Table(_) => None,
            })
            .collect();
        let new: Vec<Session> = want
            .iter()
            .filter(|s| !self.sessions.contains_key(&s.name))
            .map(|s| Session::new(s.clone(), Instant::now()))
            .collect();
        self.shared.set(&new, &names, &links);
        for session in new {
            let spec = session.spec().clone();
            let run = socket::run_session(session, self.watchdog.clone(), self.shared.clone());
            self.sessions
                .insert(spec.name.clone(), (spec, tokio::spawn(run)));
        }

        let want = reflector::Spec::all(cfg);
        self.reflectors.retain(|_, (r, h)| {
            let keep = want.contains(&r.spec);
            if !keep {
                h.abort();
            }
            keep
        });
        for spec in want {
            // A family without a prefix has no socket.
            for v6 in [false, true] {
                let key = (spec.table.clone(), v6);
                let used = spec.allow_from.iter().any(|n| n.addr().is_ipv6() == v6);
                if !used || self.reflectors.contains_key(&key) {
                    continue;
                }
                let r = Arc::new(Reflector::new(spec.clone(), v6, self.limit.clone()));
                let run = socket::run_reflector(r.clone(), self.watchdog.clone(), None);
                self.reflectors.insert(key, (r, tokio::spawn(run)));
            }
        }
        let all = self.reflectors.iter();
        self.shared
            .set_reflectors(all.map(|(k, (r, _))| (k.clone(), r.clone())).collect());
    }
}

/// Follows the running config until shutdown.
pub async fn run(
    config_socket: PathBuf,
    watchdog: PathBuf,
    shared: Shared,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tasks = Tasks::new(watchdog, shared);
    tokio::select! {
        () = follow(&config_socket, &mut tasks) => {}
        _ = shutdown.changed() => {}
    }
}

async fn follow(config_socket: &std::path::Path, tasks: &mut Tasks) {
    let scopes = vec![
        DiffScope::StampProfiles,
        DiffScope::StampSessions,
        DiffScope::StampReflectors,
        // The keys of the authenticated mode.
        DiffScope::Admin,
    ];
    loop {
        match nos_daemon::config::subscribe_diff(config_socket, scopes.clone()).await {
            Ok(mut reader) => {
                info!(socket = %config_socket.display(), "connected to nos-configd diff stream");
                // The first event is the whole config.
                while let Some(event) = reader.next().await {
                    if !matches!(event, Ok(Event::Diff(_))) {
                        break;
                    }
                    match nos_daemon::config::fetch_config_versioned(config_socket).await {
                        Ok((commit, cfg)) => {
                            tasks.apply(&cfg);
                            nos_daemon::config::applied(commit);
                        }
                        Err(e) => {
                            warn!(error = %e, "stamp: config fetch failed");
                            break;
                        }
                    }
                }
                warn!("diff stream closed, reconnecting");
            }
            Err(e) => warn!(error = %e, "failed to connect to nos-configd"),
        }
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{Auth, Key};
    use nos_proto::schema::{AdminKey, StampProfile, StampReflector, StampSession};
    use nos_proto::StampSessionState;
    use nos_test_support::{Fake, Fakes};

    fn config() -> Config {
        let mut c = Config::default();
        c.stamp_profiles.push(StampProfile {
            name: "p".into(),
            ..StampProfile::default()
        });
        for (name, interface, table) in [
            ("link", Some("eth9.0".into()), None),
            ("table", None, Some("rt1".into())),
        ] {
            c.stamp_sessions.push(StampSession {
                name: name.into(),
                interface,
                routing_table: table,
                destination: Some("10.0.0.2".parse().unwrap()),
                profile: "p".into(),
            });
        }
        c.stamp_reflectors.push(StampReflector {
            name: "rt1".into(),
            allow_from: vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()],
            ..StampReflector::default()
        });
        c
    }

    async fn until(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timeout: {what}");
    }

    #[tokio::test]
    async fn only_a_changed_spec_restarts_its_task() {
        let shared = Shared::default();
        let mut t = Tasks::new("/nonexistent".into(), shared.clone());
        let mut c = config();
        t.apply(&c);
        let ids = |t: &Tasks| {
            let mut v: Vec<_> = t.sessions.values().map(|(_, h)| h.id()).collect();
            v.extend(t.reflectors.values().map(|(_, h)| h.id()));
            v
        };
        let before = ids(&t);
        assert_eq!(before.len(), 4);
        assert_eq!(shared.sessions().len(), 2);
        let families: Vec<_> = shared.reflectors().into_iter().map(|r| r.family).collect();
        assert_eq!(families, ["ipv4", "ipv6"]);
        assert_eq!(shared.delays().borrow().as_ref().unwrap().len(), 1);

        c.hostname = "other".into();
        c.stamp_sessions[1].destination = Some("10.0.0.3".parse().unwrap());
        t.apply(&c);
        let after = ids(&t);
        assert_eq!(before[0], after[0]);
        assert_ne!(before[1], after[1]);
        assert_eq!(before[2..], after[2..]);

        // A new secret behind the same label restarts what uses it.
        c.stamp_reflectors[0].auth_key = Some("k".into());
        c.admin.keys.push(AdminKey {
            label: "k".into(),
            secret: "a".into(),
        });
        t.apply(&c);
        let first = ids(&t);
        c.admin.keys[0].secret = "b".into();
        t.apply(&c);
        assert_eq!(first[..2], ids(&t)[..2]);
        assert_ne!(first[2..], ids(&t)[2..]);

        t.apply(&Config::default());
        assert_eq!(ids(&t), []);
        assert!(shared.sessions().is_empty() && shared.reflectors().is_empty());
        assert_eq!(shared.delays().borrow().as_ref().unwrap().len(), 0);
    }

    /// A watcher that waits since before the first config gets every link at once:
    /// a link that is missing in the snapshot loses its held value in the IGPs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_first_snapshot_has_every_link() {
        let mut c = config();
        c.stamp_sessions = (0..200)
            .map(|i| StampSession {
                name: format!("s{i}"),
                interface: Some(format!("eth{i}.0")),
                ..c.stamp_sessions[0].clone()
            })
            .collect();
        for _ in 0..10 {
            let shared = Shared::default();
            let mut rx = shared.delays();
            let first = std::thread::spawn(move || loop {
                if let Some(m) = &*rx.borrow_and_update() {
                    return m.len();
                }
            });
            let mut t = Tasks::new("/nonexistent".into(), shared);
            t.apply(&c);
            assert_eq!(first.join().unwrap(), 200);
        }
    }

    /// The scheduled end of an interval counts, not the moment when it is handled:
    /// here the real clock stands still.
    #[tokio::test(start_paused = true)]
    async fn the_damping_runs_on_the_scheduled_instants() {
        let spec = Spec::all(&config()).remove(0);
        assert_eq!(spec.profile.effective_hold_time(), 120);
        let shared = Shared::default();
        let session = Session::new(spec, tokio::time::Instant::now().into_std());
        shared.set(std::slice::from_ref(&session), &["link"], &["eth9.0"]);
        let run = socket::run_session(session, "/nonexistent".into(), shared.clone());
        let task = tokio::spawn(run);
        let state = || shared.delays().borrow().as_ref().unwrap()["eth9.0"].state;
        tokio::time::sleep(Duration::from_millis(119_900)).await;
        assert_eq!(state(), nos_proto::LinkDelayState::Pending);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(state(), nos_proto::LinkDelayState::Lost);
        task.abort();
    }

    /// The source address is chosen when the socket opens, so a session that gets
    /// no answer opens a new one.
    #[tokio::test]
    async fn a_session_without_answers_opens_a_new_socket() {
        let far = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut spec = Spec::all(&config()).remove(0);
        spec.place = Place::Link("lo.0".into());
        spec.destination = "127.0.0.1".parse().unwrap();
        spec.profile.port = far.local_addr().unwrap().port();
        spec.profile.interval = 100;
        spec.profile.measurement_interval = 1;
        let shared = Shared::default();
        let session = Session::new(spec, Instant::now());
        shared.set(std::slice::from_ref(&session), &["link"], &["lo.0"]);
        let task = tokio::spawn(socket::run_session(
            session,
            "/nonexistent".into(),
            shared.clone(),
        ));
        let mut buf = [0; 100];
        let (_, first) = far.recv_from(&mut buf).await.unwrap();
        let other = async { while far.recv_from(&mut buf).await.unwrap().1 == first {} };
        tokio::time::timeout(Duration::from_secs(15), other)
            .await
            .expect("still the first socket");
        assert_eq!(shared.sessions()[0].state, StampSessionState::Down);
        task.abort();
    }

    #[tokio::test]
    async fn the_config_is_followed() {
        let f = Fakes::start(&[Fake::Configd(config())]);
        let shared = Shared::default();
        let (stop, rx) = watch::channel(false);
        let h = tokio::spawn(run(
            f.config_socket(),
            "/nonexistent".into(),
            shared.clone(),
            rx,
        ));
        until("two sessions", || shared.sessions().len() == 2).await;
        f.configd.as_ref().unwrap().set_config(Config::default());
        f.configd
            .as_ref()
            .unwrap()
            .push_diff(nos_proto::ConfigDiff::default());
        until("no session", || shared.sessions().is_empty()).await;
        stop.send(true).unwrap();
        h.await.unwrap();
    }

    /// Both ends over the loopback: real sockets, kernel time stamps, no
    /// capability (the port is above 1023).
    #[tokio::test]
    async fn a_session_and_a_reflector_on_the_loopback() {
        for (addr, auth) in [
            ("127.0.0.1", Auth::Open),
            ("127.0.0.1", Auth::Keyed(Key::new("k"))),
            ("::1", Auth::Open),
        ] {
            let destination: std::net::IpAddr = addr.parse().unwrap();
            let port = std::net::UdpSocket::bind((destination, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let spec = reflector::Spec {
                table: "rt1".into(),
                allow_from: vec![destination.into()],
                port,
                auth: auth.clone(),
            };
            let r = Arc::new(Reflector::new(
                spec,
                destination.is_ipv6(),
                Limit::default(),
            ));
            let answer = tokio::spawn(socket::run_reflector(
                r.clone(),
                "/nonexistent".into(),
                Some("lo".into()),
            ));
            until("the reflector listens", || r.status().listening).await;

            let shared = Shared::default();
            let session = Session::new(
                Spec {
                    name: "s".into(),
                    place: Place::Link("lo.0".into()),
                    destination,
                    profile: StampProfile {
                        port,
                        interval: 100,
                        measurement_interval: 1,
                        ..StampProfile::default()
                    },
                    auth,
                },
                Instant::now(),
            );
            shared.set(std::slice::from_ref(&session), &["s"], &["lo.0"]);
            let ask = tokio::spawn(socket::run_session(
                session,
                "/nonexistent".into(),
                shared.clone(),
            ));
            until(&format!("a result over {addr}"), || {
                let s = shared.sessions().remove(0);
                s.advertised_min_us.is_some()
            })
            .await;
            let s = shared.sessions().remove(0);
            assert_eq!(s.state, StampSessionState::Up, "{s:?}");
            assert!(s.last.unwrap().min_delay_us.unwrap() < 100_000, "{s:?}");
            assert!(r.status().reflected > 0);
            assert_eq!(s.auth_failures + s.invalid_replies, 0);
            ask.abort();
            answer.abort();
        }
    }
}
