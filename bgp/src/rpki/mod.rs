//! RPKI origin validation (RFC 6811) and ASPA path verification, fed by an
//! RPKI-to-Router client running inside this `nos-bgpd`, one session per
//! instance, inside its VRF.

pub mod aspa;
pub mod community;
pub mod rtr;
pub mod vrp;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ipnet::IpNet;
use nos_proto::{Config, RpkiCache, RpkiCacheStatus, RpkiSessionState};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub use aspa::AspaTable;
pub use vrp::{origin_as, Vrp, VrpTable};

use crate::as_path::AsPath;
use crate::session::ResolvedAuth;

/// One complete data set of a cache: both tables change together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpkiData {
    pub vrps: Arc<VrpTable>,
    pub aspas: Arc<AspaTable>,
}

/// Which entries of one table changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Changed<T> {
    #[default]
    Nothing,
    /// Ascending.
    These(Vec<T>),
    /// Too many to look for one by one, or the table filled or emptied: that
    /// changes how a route is judged even where no record covers it.
    Everything,
}

/// With more changed VRP prefixes than this, looking for one that covers a
/// route costs more than validating the route again.
const VRP_PREFIXES_MAX: usize = 16;

impl<T: Ord> Changed<T> {
    fn new(changed: Vec<T>, flipped: bool) -> Self {
        if flipped {
            Self::Everything
        } else if changed.is_empty() {
            Self::Nothing
        } else {
            Self::These(changed)
        }
    }

    fn capped(self, max: usize) -> Self {
        match self {
            Self::These(c) if c.len() > max => Self::Everything,
            c => c,
        }
    }

    pub fn any(&self) -> bool {
        *self != Self::Nothing
    }

    /// Adds a later change to this one.
    pub fn merge(&mut self, later: Self) {
        *self = match (std::mem::take(self), later) {
            (Self::Everything, _) | (_, Self::Everything) => Self::Everything,
            (Self::Nothing, c) | (c, Self::Nothing) => c,
            (Self::These(mut a), Self::These(b)) => {
                a.extend(b);
                a.sort_unstable();
                a.dedup();
                Self::These(a)
            }
        }
    }
}

impl Changed<IpNet> {
    /// Whether a changed VRP can cover `prefix`.
    pub fn touches_prefix(&self, prefix: IpNet) -> bool {
        match self {
            Self::Nothing => false,
            Self::These(vrps) => vrps.iter().any(|v| v.contains(&prefix)),
            Self::Everything => true,
        }
    }
}

impl Changed<u32> {
    /// Whether `path` holds a customer AS with a changed ASPA record.
    pub fn touches_path(&self, path: &AsPath) -> bool {
        match self {
            Self::Nothing => false,
            Self::These(asns) => path.flat().iter().any(|a| asns.binary_search(a).is_ok()),
            Self::Everything => true,
        }
    }
}

/// The difference between two data sets, by what it can touch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpkiDelta {
    /// Prefixes of changed VRPs.
    pub vrps: Changed<IpNet>,
    /// Customers of changed ASPA records.
    pub aspas: Changed<u32>,
}

impl RpkiDelta {
    pub fn merge(&mut self, later: Self) {
        self.vrps.merge(later.vrps);
        self.aspas.merge(later.aspas);
    }
}

impl RpkiData {
    /// What changed since `old`. Reads both tables: not under the RIB lock.
    pub fn delta(&self, old: &Self) -> RpkiDelta {
        let vrps = if Arc::ptr_eq(&self.vrps, &old.vrps) {
            Vec::new()
        } else {
            self.vrps.changed_since(&old.vrps)
        };
        let aspas = if Arc::ptr_eq(&self.aspas, &old.aspas) {
            Vec::new()
        } else {
            self.aspas.changed_since(&old.aspas)
        };
        RpkiDelta {
            vrps: Changed::new(
                vrps,
                self.vrps.is_empty() != old.vrps.is_empty(),
            )
            .capped(VRP_PREFIXES_MAX),
            aspas: Changed::new(aspas, self.aspas.is_empty() != old.aspas.is_empty()),
        }
    }
}

/// Where a cache is reached.
pub fn socket_addr(c: &RpkiCache) -> SocketAddr {
    SocketAddr::new(c.address, c.effective_port())
}

/// Every cache's `auth`, labels looked up in the admin keystore, keyed by the
/// cache's socket address. Part of what the client was started with, so a
/// rotated secret restarts it.
pub fn resolve_auths(caches: &[RpkiCache], cfg: &Config) -> HashMap<SocketAddr, ResolvedAuth> {
    caches
        .iter()
        .filter_map(|c| {
            let auth = ResolvedAuth::resolve(c.auth.as_ref()?, cfg)?;
            Some((socket_addr(c), auth))
        })
        .collect()
}

/// One configured cache's live state, in `rtr::run`'s preference order.
#[derive(Debug, Clone)]
pub struct CacheStatus {
    pub cache: RpkiCache,
    pub state: RpkiSessionState,
    pub active: bool,
    pub version: Option<u8>,
    pub session_id: Option<u16>,
    pub serial: Option<u32>,
    pub vrp_count: usize,
    pub aspa_count: usize,
    /// The key exchange group of a connected TLS session.
    pub tls_group: Option<String>,
    pub last_update: Option<Instant>,
}

pub type SharedStatus = Arc<Mutex<Vec<CacheStatus>>>;

/// RFC 8210 §10: the lowest preference first, ties in configured order.
pub fn sorted(mut caches: Vec<RpkiCache>) -> Vec<RpkiCache> {
    caches.sort_by_key(|c| c.preference);
    caches
}

pub fn new_status(caches: &[RpkiCache]) -> SharedStatus {
    Arc::new(Mutex::new(
        caches
            .iter()
            .map(|c| CacheStatus {
                cache: c.clone(),
                state: RpkiSessionState::Idle,
                active: false,
                version: None,
                session_id: None,
                serial: None,
                vrp_count: 0,
                aspa_count: 0,
                tls_group: None,
                last_update: None,
            })
            .collect(),
    ))
}

pub fn summaries(status: &SharedStatus) -> Vec<RpkiCacheStatus> {
    status
        .lock()
        .expect("rpki status lock")
        .iter()
        .map(|s| RpkiCacheStatus {
            address: s.cache.address,
            port: s.cache.effective_port(),
            preference: s.cache.preference,
            state: s.state,
            active: s.active,
            version: s.version,
            session_id: s.session_id,
            serial: s.serial,
            vrp_count: s.vrp_count,
            last_update_secs: s.last_update.map(|t| t.elapsed().as_secs()),
            authenticated: s.cache.auth.is_some(),
            aspa_count: s.aspa_count,
            transport: match (&s.cache.tls, &s.tls_group) {
                (None, _) => "tcp".into(),
                (Some(_), None) => "tls".into(),
                (Some(_), Some(g)) => format!("tls {g}"),
            },
        })
        .collect()
}

/// A running RTR client: what it was started with, and how to stop it.
pub struct Client {
    pub caches: Vec<RpkiCache>,
    pub auths: HashMap<SocketAddr, ResolvedAuth>,
    pub vrf: Option<String>,
    pub status: SharedStatus,
    pub task: JoinHandle<()>,
}

impl Client {
    /// Starts `rtr::run`, seeded with `current` so a restart (a config or
    /// VRF change) keeps validating with the last data until the new
    /// session's first End of Data.
    #[allow(
        clippy::implicit_hasher,
        reason = "one concrete map, built by resolve_auths"
    )]
    pub fn spawn(
        caches: &[RpkiCache],
        auths: HashMap<SocketAddr, ResolvedAuth>,
        vrf: Option<String>,
        current: RpkiData,
    ) -> (Self, watch::Receiver<RpkiData>) {
        let caches = sorted(caches.to_vec());
        let status = new_status(&caches);
        let (tx, rx) = watch::channel(current);
        let task = tokio::spawn(rtr::run(
            caches.clone(),
            auths.clone(),
            vrf.clone(),
            status.clone(),
            tx,
        ));
        (
            Self {
                caches,
                auths,
                vrf,
                status,
                task,
            },
            rx,
        )
    }
}
