//! The measured link delays of `nos-stampd` for the IGP daemons (RFC 7471, RFC
//! 8570): one subscription, open only while a link wants a measured delay.
//!
//! All damping is in `nos-stampd`: a value here goes into the LSA or LSP as it
//! is. While the connection is lost each value lives for its own hold time, so a
//! `nos-stampd` restart moves no traffic.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, LinkDelay, LinkDelayState, Role, ServiceRef, StampEvent, StampRequest};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::watchdog::resolve_once;

const RETRY_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct Measured {
    min: u32,
    max: u32,
    hold: Duration,
}

#[derive(Debug, Default)]
struct State {
    delays: BTreeMap<String, Measured>,
    /// Since when there is no connection.
    away: Option<Instant>,
}

impl State {
    fn apply(&mut self, d: LinkDelay) {
        match d.state {
            LinkDelayState::Valid { min, max } => {
                let hold = Duration::from_secs(d.hold_time_secs.into());
                self.delays.insert(d.interface, Measured { min, max, hold });
            }
            LinkDelayState::Lost => {
                self.delays.remove(&d.interface);
            }
            // A new session, for example after a restart of nos-stampd: the last
            // value holds until the first result, or `Lost` at the hold time.
            LinkDelayState::Pending => {}
        }
    }

    fn snapshot(&mut self, all: Vec<LinkDelay>, now: Instant) {
        // A value whose hold time passed is over: `Pending` must not bring it back.
        let away = self.away_for(now);
        self.away = None;
        self.delays
            .retain(|l, m| away < m.hold && all.iter().any(|d| d.interface == *l));
        for d in all {
            self.apply(d);
        }
    }

    fn away_for(&self, now: Instant) -> Duration {
        self.away
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t))
    }

    fn valid(&self, now: Instant) -> impl Iterator<Item = (&String, (u32, u32))> {
        let away = self.away_for(now);
        self.delays
            .iter()
            .filter(move |(_, m)| away < m.hold)
            .map(|(l, m)| (l, (m.min, m.max)))
    }
}

/// The measured delays, cheap to clone.
#[derive(Debug, Clone)]
pub struct LinkDelays {
    state: Arc<Mutex<State>>,
    wanted: watch::Sender<HashSet<String>>,
}

impl Default for LinkDelays {
    fn default() -> Self {
        Self {
            state: Arc::default(),
            wanted: watch::channel(HashSet::new()).0,
        }
    }
}

impl LinkDelays {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The links (`<interface>.<tag>`) whose profile has `delay-measurement`.
    pub fn measure(&self, links: HashSet<String>) {
        self.wanted.send_if_modified(|w| {
            let changed = *w != links;
            *w = links;
            changed
        });
    }

    /// Every link that `nos-stampd` knows now; another one is `Lost`.
    pub fn snapshot(&self, all: Vec<LinkDelay>) {
        self.state().snapshot(all, Instant::now());
    }

    /// The measured minimum and maximum delay in microseconds of every wanted
    /// link that has one now. A link that is not here keeps its configured delay.
    #[must_use]
    pub fn valid(&self) -> Vec<(String, (u32, u32))> {
        let wanted = self.wanted.borrow();
        self.state()
            .valid(Instant::now())
            .filter(|(l, _)| wanted.contains(*l))
            .map(|(l, d)| (l.clone(), d))
            .collect()
    }

    /// Follows `nos-stampd` until the task is aborted.
    #[must_use]
    pub fn spawn(&self, watchdog_socket: PathBuf) -> JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut wanted = this.wanted.subscribe();
            loop {
                if wanted.wait_for(|w| !w.is_empty()).await.is_err() {
                    return;
                }
                tokio::select! {
                    r = this.follow(&watchdog_socket) => {
                        if let Err(e) = r {
                            debug!(error = %e, "no link delays from nos-stampd");
                        }
                    }
                    _ = async { wanted.wait_for(HashSet::is_empty).await.map(drop) } => {}
                }
                this.state().away.get_or_insert_with(Instant::now);
                tokio::time::sleep(RETRY_DELAY).await;
            }
        })
    }

    async fn follow(&self, watchdog: &std::path::Path) -> std::io::Result<()> {
        let Some(path) = resolve_once(watchdog, &ServiceRef::Stamp).await else {
            return Err(std::io::Error::other("nos-stampd is not known yet"));
        };
        let stream = nos_pki::connect(&path, Role::Stampd, "").await?;
        let (r, w) = tokio::io::split(stream);
        let mut reader = FramedRead::new(r, IpcCodec::<StampEvent>::default());
        let mut writer = FramedWrite::new(w, IpcCodec::<StampRequest>::default());
        writer.send(StampRequest::WatchLinkDelay).await?;
        while let Some(event) = reader.next().await {
            match event? {
                StampEvent::LinkDelays(all) => {
                    info!(links = all.len(), "following the link delays of nos-stampd");
                    self.snapshot(all);
                }
                StampEvent::LinkDelay(d) => self.state().apply(d),
                e => warn!(event = ?e, "unexpected event from nos-stampd"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delay(link: &str, state: LinkDelayState) -> LinkDelay {
        LinkDelay {
            interface: link.into(),
            state,
            hold_time_secs: 120,
        }
    }
    const V: LinkDelayState = LinkDelayState::Valid { min: 5, max: 9 };

    fn links(s: &State, now: Instant) -> Vec<&str> {
        s.valid(now).map(|(l, _)| l.as_str()).collect()
    }

    #[test]
    fn valid_replaces_pending_keeps_and_lost_removes() {
        let now = Instant::now();
        let mut s = State::default();
        let all = vec![
            delay("eth1.0", V),
            delay("eth2.0", LinkDelayState::Pending),
            delay("eth3.0", V),
        ];
        s.snapshot(all, now);
        assert_eq!(links(&s, now), ["eth1.0", "eth3.0"]);
        assert_eq!(s.valid(now).next().unwrap().1, (5, 9));
        // nos-stampd started again, and the session of eth3 is gone.
        s.snapshot(vec![delay("eth1.0", LinkDelayState::Pending)], now);
        assert_eq!(links(&s, now), ["eth1.0"]);
        s.apply(delay("eth1.0", LinkDelayState::Lost));
        assert_eq!(links(&s, now), [""; 0]);
        s.apply(delay("eth1.0", V));
        assert_eq!(links(&s, now), ["eth1.0"]);
    }

    /// Answers every broker question with `path`.
    fn broker(dir: &std::path::Path, path: PathBuf) -> PathBuf {
        let p = dir.join("w.sock");
        let id = nos_pki::testing::shared().identity("watchdog", "");
        let listener = id.listen(&p).unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
                let (r, w) = tokio::io::split(stream);
                let mut r = FramedRead::new(r, IpcCodec::<nos_proto::WatchdogRequest>::default());
                let mut w = FramedWrite::new(w, IpcCodec::<nos_proto::WatchdogEvent>::default());
                let _ = r.next().await;
                let _ = w
                    .send(nos_proto::WatchdogEvent::Endpoint(path.clone()))
                    .await;
            }
        });
        p
    }

    async fn until(d: &LinkDelays, want: &[(&str, (u32, u32))]) {
        let want: Vec<_> = want.iter().map(|(l, d)| ((*l).to_string(), *d)).collect();
        for _ in 0..500 {
            if d.valid() == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{:?} is not {want:?}", d.valid());
    }

    #[tokio::test]
    async fn follows_nos_stampd_only_while_a_link_wants_it() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("stamp.sock");
        let id = nos_pki::testing::shared().identity("stampd", "");
        let listener = id.listen(&path).unwrap();
        let watchdog = broker(tmp.path(), path);
        let d = LinkDelays::default();
        let task = d.spawn(watchdog);
        let accept = || async {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            let (r, w) = tokio::io::split(stream);
            let mut r = FramedRead::new(r, IpcCodec::<StampRequest>::default());
            let got = r.next().await.unwrap().unwrap();
            assert_eq!(got, StampRequest::WatchLinkDelay);
            (r, FramedWrite::new(w, IpcCodec::<StampEvent>::default()))
        };
        let idle = tokio::time::timeout(Duration::from_millis(100), accept()).await;
        assert!(idle.is_err(), "no link, no connection");

        d.measure(HashSet::from(["eth1.0".into()]));
        let (r, mut w) = accept().await;
        let all = vec![delay("eth1.0", V), delay("eth2.0", V)];
        w.send(StampEvent::LinkDelays(all)).await.unwrap();
        until(&d, &[("eth1.0", (5, 9))]).await;
        let two = LinkDelayState::Valid { min: 6, max: 6 };
        w.send(StampEvent::LinkDelay(delay("eth1.0", two)))
            .await
            .unwrap();
        until(&d, &[("eth1.0", (6, 6))]).await;

        // nos-stampd dies: the value stays, and the client comes back.
        drop((r, w));
        let (mut r, mut w) = accept().await;
        assert_eq!(d.valid().len(), 1);
        w.send(StampEvent::LinkDelays(vec![])).await.unwrap();
        until(&d, &[]).await;

        // No link any more: the client hangs up.
        d.measure(HashSet::new());
        let end = tokio::time::timeout(Duration::from_secs(10), r.next()).await;
        assert!(!matches!(end, Ok(Some(Ok(_))) | Err(_)), "{end:?}");
        task.abort();
    }

    #[test]
    fn a_value_outlives_the_connection_by_its_hold_time() {
        let now = Instant::now();
        let at = |secs| now + Duration::from_secs(secs);
        // nos-stampd comes back before and after the hold time: a value that the
        // IGP stopped to advertise does not come back with `Pending`.
        for (back, held) in [(119, true), (120, false), (500, false)] {
            let mut s = State::default();
            s.snapshot(vec![delay("eth1.0", V)], now);
            s.away = Some(now);
            assert_eq!(links(&s, at(119)), ["eth1.0"]);
            assert_eq!(links(&s, at(120)), [""; 0]);
            s.snapshot(vec![delay("eth1.0", LinkDelayState::Pending)], at(back));
            assert_eq!(links(&s, at(1000)).len(), usize::from(held), "{back}");
        }
    }
}
