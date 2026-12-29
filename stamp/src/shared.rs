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

    /// `session` starts (again): its counters and its link delay are new.
    pub fn add(&self, session: &Session) {
        let st = session.status().clone();
        lock(&self.0.sessions).insert(st.name.clone(), st);
        if let Some(d) = session.link_delay() {
            self.0.delays.send_modify(|m| {
                m.get_or_insert_default().insert(d.interface.clone(), d);
            });
        }
    }

    /// New numbers of `session`; ignored after [`Self::keep`] dropped it.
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

    /// Drops every session and link that the config does not have any more. From
    /// the first call on, a subscriber gets its snapshot.
    pub fn keep(&self, names: &[&str], links: &[&str]) {
        lock(&self.0.sessions).retain(|n, _| names.contains(&n.as_str()));
        self.0.delays.send_if_modified(|m| {
            let first = m.is_none();
            let m = m.get_or_insert_default();
            let before = m.len();
            m.retain(|l, _| links.contains(&l.as_str()));
            first || m.len() != before
        });
    }

    /// The reflectors that run now.
    pub fn set_reflectors(&self, all: BTreeMap<(String, bool), Arc<Reflector>>) {
        *lock(&self.0.reflectors) = all;
    }
}
