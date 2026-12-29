//! What the session and reflector tasks tell the IPC server.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use nos_proto::{LinkDelay, StampReflectorStatus, StampSessionStatus};
use tokio::sync::watch;

use crate::reflector::Reflector;
use crate::session::Session;

/// The delay of every link session by interface; `None` before the first config.
pub type Delays = Option<BTreeMap<String, LinkDelay>>;

/// Shared state, cheap to clone.
#[derive(Clone)]
pub struct Shared(Arc<Inner>);

struct Inner {
    sessions: Mutex<BTreeMap<String, StampSessionStatus>>,
    reflectors: Mutex<BTreeMap<(String, bool), Arc<Reflector>>>,
    delays: watch::Sender<Delays>,
}

impl Default for Shared {
    fn default() -> Self {
        Self(Arc::new(Inner {
            sessions: Mutex::default(),
            reflectors: Mutex::default(),
            delays: watch::channel(None).0,
        }))
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Every session, by name.
    #[must_use]
    pub fn sessions(&self) -> Vec<StampSessionStatus> {
        lock(&self.0.sessions).values().cloned().collect()
    }

    /// Every reflector socket.
    #[must_use]
    pub fn reflectors(&self) -> Vec<StampReflectorStatus> {
        lock(&self.0.reflectors)
            .values()
            .map(|r| r.status())
            .collect()
    }

    /// Follows the link delays.
    #[must_use]
    pub fn delays(&self) -> watch::Receiver<Delays> {
        self.0.delays.subscribe()
    }

    /// New numbers of `session`; ignored after [`Self::set`] dropped it.
    pub fn update(&self, session: &Session) {
        let st = session.status();
        if let Some(e) = lock(&self.0.sessions).get_mut(&st.name) {
            e.clone_from(st);
        }
        let Some(d) = session.link_delay() else {
            return;
        };
        self.0.delays.send_if_modified(|m| {
            let e = m.as_mut().and_then(|m| m.get_mut(&d.interface));
            match e {
                Some(e) if *e != d => {
                    *e = d;
                    true
                }
                _ => false,
            }
        });
    }

    /// The config is `names` and `links` now, and the sessions of `new` start
    /// (again) with new counters and a new link delay. One change for a watcher:
    /// a snapshot with only some links would end the measured delay of the others.
    pub fn set(&self, new: &[Session], names: &[&str], links: &[&str]) {
        {
            let mut all = lock(&self.0.sessions);
            all.retain(|n, _| names.contains(&n.as_str()));
            for st in new.iter().map(Session::status) {
                all.insert(st.name.clone(), st.clone());
            }
        }
        let new: Vec<LinkDelay> = new.iter().filter_map(Session::link_delay).collect();
        self.0.delays.send_if_modified(|m| {
            let first = m.is_none();
            let m = m.get_or_insert_default();
            let before = m.len();
            m.retain(|l, _| links.contains(&l.as_str()));
            let changed = first || m.len() != before || !new.is_empty();
            m.extend(new.into_iter().map(|d| (d.interface.clone(), d)));
            changed
        });
    }

    /// The reflectors that run now.
    pub fn set_reflectors(&self, all: BTreeMap<(String, bool), Arc<Reflector>>) {
        *lock(&self.0.reflectors) = all;
    }
}
