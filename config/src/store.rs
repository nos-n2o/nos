use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use garde::Validate as _;
use nos_proto::{
    config_path::ListPosition, diff_configs, diff_configs_for_role, schema::redact::ViewClass,
    sync_routing_table_refs, Config, ConfigDiff, ConfigOp, DiffScope, Event, Role, TransactionBase,
    TransactionSnapshot,
};
use tokio::sync::{broadcast, mpsc, Mutex, OnceCell, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::error::ConfigError;
use crate::history::History;
use crate::nss_users::{names_differ, ExternalUserError, UserDb};
use crate::path_edit::{self, Planned};
use crate::secrets::unmask_op;
use crate::users::{hash_clear_passwords, is_clear, normalize_names};

const BROADCAST_CAPACITY: usize = 16;
/// The terminal `Event::Error` sent to a subscriber that fell behind (#632).
pub(crate) const LAGGED: &str = "lagged";
/// Set by `main` once its dhat profiler runs (`HeapStats::get` panics without
/// one); then every commit logs the live heap (#796).
#[cfg(feature = "dhat-heap")]
pub static DHAT_PROFILING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// Most open transactions at once; a new name past this is refused (#388).
pub const MAX_TRANSACTIONS: usize = 32;
pub const MAX_TX_NAME: usize = 64;
/// A transaction untouched this long is dropped when the next one is opened.
const TX_IDLE_TTL: Duration = Duration::from_hours(4);
/// Clear-text passwords one edit may carry: each costs an argon2id hash.
pub const MAX_CLEAR_PASSWORDS_PER_EDIT: usize = 4;

/// What [`ConfigStore::edit_transaction_path`] replies with
/// (`Event::TransactionEdit`, #774).
#[derive(Debug)]
pub struct PathEdit {
    pub generation: u64,
    pub dirty: bool,
    /// JSON text of the subsection at the edited path; `None` after a remove.
    pub value: Option<String>,
}

#[derive(Debug, Clone)]
struct Transaction {
    /// Shared with running after `open(Current)` until the first edit.
    config: Arc<Config>,
    /// Running as it was at `open(Current)` (the same `Arc`, no copy): the
    /// merge base at commit (#1034). `None` for `Blank`, which commits wholesale.
    base: Option<Arc<Config>>,
    dirty: bool,
    /// See `TransactionSnapshot::generation`.
    generation: u64,
    /// Last open/edit/read; drives the idle sweep in `open_transaction`.
    last_used: Instant,
}

impl Transaction {
    fn snapshot(&self, name: &str, resumed: bool) -> TransactionSnapshot {
        TransactionSnapshot {
            name: name.to_string(),
            config: (*self.config).clone(),
            dirty: self.dirty,
            resumed,
            generation: self.generation,
        }
    }

    /// Whether this transaction differs from the config it was opened on in
    /// `user`'s password alone. A `Blank` transaction (no base) never does.
    fn changes_only_password_of(&self, user: &str) -> bool {
        let Some(base) = &self.base else {
            return false;
        };
        let mut c = (*self.config).clone();
        let Some(mine) = c.users.iter_mut().find(|u| u.name == user) else {
            return false;
        };
        let Some(was) = base.users.iter().find(|u| u.name == user) else {
            return false;
        };
        mine.password.clone_from(&was.password);
        c == **base
    }

    /// RFC 9110 §13.1.1: `Some(list)` must contain the current generation
    /// (an empty list never does); `None` is unconditional.
    fn check(&self, if_match: Option<&[u64]>) -> Result<(), ConfigError> {
        match if_match {
            Some(expected) if !expected.contains(&self.generation) => {
                Err(ConfigError::PreconditionFailed {
                    expected: expected.to_vec(),
                    actual: self.generation,
                })
            }
            _ => Ok(()),
        }
    }
}

/// An edit `finish_edit` hashes off-lock, then stores.
enum Edit {
    Whole(Box<Config>),
    Users(Vec<nos_proto::User>),
}

/// One committed change, broadcast to every subscriber connection — the new
/// running config, shared with `running` (no copy). `Subscribe` projects it
/// for its role (`Config::for_role`); `SubscribeDiff` takes
/// [`CommitUpdate::diff_for`]. Internal only — never sent over the wire.
///
/// A ring slot stays lean (#773): the previous config is held only until
/// every visibility class with a live diff subscriber at send time has its
/// diff, then released, so a slot keeps `config` plus delta-sized diffs.
pub(crate) struct CommitUpdate {
    pub config: Arc<Config>,
    /// Commit order (#631): bumped under the `running` write guard, so it
    /// matches swap order. A subscriber drops updates `<=` the seq of the
    /// snapshot it started from.
    pub seq: u64,
    state: std::sync::Mutex<DiffState>,
}

struct DiffState {
    /// The running config before this commit (#384); `None` once released.
    prev: Option<Arc<Config>>,
    /// Classes whose diff is still owed to a subscriber; empty releases `prev`.
    pending: HashSet<ViewClass>,
    /// One diff per visibility class, computed once for all subscribers (#751).
    diffs: HashMap<ViewClass, Arc<OnceCell<Arc<ConfigDiff>>>>,
}

impl CommitUpdate {
    /// `pending`: the visibility classes of the live diff subscribers.
    pub(crate) fn new(config: Arc<Config>, prev: Arc<Config>, pending: HashSet<ViewClass>) -> Self {
        Self {
            config,
            seq: 0,
            state: std::sync::Mutex::new(DiffState {
                prev: (!pending.is_empty()).then_some(prev),
                pending,
                diffs: HashMap::new(),
            }),
        }
    }

    fn with_seq(mut self, seq: u64) -> Self {
        self.seq = seq;
        self
    }

    fn state(&self) -> std::sync::MutexGuard<'_, DiffState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The diff of `role`'s own view (a key it may not see never shows up as
    /// an Added/Modified field), shared by every role of its visibility
    /// class and computed off the runtime threads. `None` when the
    /// computation panicked, or `prev` was already released (a class not
    /// subscribed at send time): that subscriber skips this commit.
    pub(crate) async fn diff_for(self: &Arc<Self>, role: Role) -> Option<Arc<ConfigDiff>> {
        let class = ViewClass::of(role);
        let (cell, prev) = {
            let mut s = self.state();
            let cell = Arc::clone(s.diffs.entry(class).or_default());
            (cell, s.prev.clone())
        };
        let config = Arc::clone(&self.config);
        let init = || async move {
            let prev = prev.ok_or("previous config already released")?;
            tokio::task::spawn_blocking(move || {
                // No whole-config projection per class (#778).
                Arc::new(diff_configs_for_role(&prev, &config, role))
            })
            .await
            .map_err(|e| e.to_string())
        };
        let res = cell.get_or_try_init(init).await.map(Arc::clone);
        let mut s = self.state();
        if s.pending.remove(&class) && s.pending.is_empty() {
            s.prev = None;
        }
        drop(s);
        match res {
            Ok(d) => Some(d),
            Err(e) => {
                warn!(error = %e, "commit diff failed, subscribers skip this commit");
                None
            }
        }
    }
}

/// Live diff subscriber count per visibility class; dropping it unregisters.
struct DiffSubscriber {
    store: ConfigStore,
    class: ViewClass,
}

impl Drop for DiffSubscriber {
    fn drop(&mut self) {
        let mut subs = self.store.diff_subscribers();
        if let Some(n) = subs.get_mut(&self.class) {
            *n -= 1;
            if *n == 0 {
                subs.remove(&self.class);
            }
        }
    }
}

struct Inner {
    /// Factory default (#1841): the router started with no config file and
    /// nothing was committed since. Cleared by every broadcast.
    factory_default: std::sync::atomic::AtomicBool,
    running: RwLock<Arc<Config>>,
    transactions: Mutex<HashMap<String, Transaction>>,
    tx: broadcast::Sender<Arc<CommitUpdate>>,
    /// Count of broadcasts; only bumped under the `running` write guard (#631).
    seq: std::sync::atomic::AtomicU64,
    /// `seq` as of the last successful save: `seq != saved_seq` means the
    /// running config (a commit, a password rehash, the ssh host key) is not
    /// on disk (#1139).
    saved_seq: std::sync::atomic::AtomicU64,
    /// The `unsaved` flag, pushed to `Role::User` subscribers (the shell's
    /// live `*`, #1139).
    unsaved_tx: tokio::sync::watch::Sender<bool>,
    /// Held across registering and `tx.subscribe()`, and across reading it
    /// and `tx.send()`, so a commit's `pending` classes are exactly those of
    /// the receivers that get it.
    diff_subscribers: std::sync::Mutex<HashMap<ViewClass, usize>>,
    config_path: Option<PathBuf>,
    idle_ttl: Duration,
    /// Mirrors the user names to the NSS passwd file (#999); `None` in tests.
    user_db: Option<UserDb>,
    /// Replaced running configs on disk (#1141); `None` without a config path.
    history: Option<Arc<History>>,
    /// The armed confirmed commit, if any (#1144); held across a whole commit
    /// so arming and refusing cannot race. Lock order: before `transactions`.
    pending: Mutex<Option<Pending>>,
}

/// `confirm-timeout` bounds in seconds (RFC 6241 8.4 has no bounds; these keep a typo sane).
pub const CONFIRM_MIN_SECS: u32 = 30;
pub const CONFIRM_MAX_SECS: u32 = 86_400;

/// A confirmed commit waiting for its confirmation. Not persisted: after a
/// restart the saved config loads, the safe state (#1144).
struct Pending {
    /// Running before the confirmed commit: what expiry restores.
    prev: Arc<Config>,
    /// `seq` right after the commit; the timer acts only if it still matches.
    generation: u64,
    committer: String,
}

/// A cheap, cloneable handle to the daemon's config state: the running
/// config, all named in-progress transactions, and the broadcast channel
/// used to notify subscribers of committed changes.
///
/// Lock ordering: always lock `transactions` before `running` to avoid
/// deadlock (every method below follows this).
#[derive(Clone)]
pub struct ConfigStore(Arc<Inner>);

impl ConfigStore {
    pub fn new(initial: Config, config_path: Option<PathBuf>) -> Self {
        Self::with_broadcast_capacity(initial, config_path, BROADCAST_CAPACITY)
    }

    /// `new` with an explicit broadcast capacity; only tests pass anything but
    /// `BROADCAST_CAPACITY` (a test that must not lag, #976).
    fn with_broadcast_capacity(initial: Config, config_path: Option<PathBuf>, cap: usize) -> Self {
        Self::build(initial, config_path, cap, None)
    }

    /// `new`, plus keeping `db`'s passwd file in step with the users (#999): written once
    /// now (the seeded `admin`, a restart) and on every commit that changes the user names.
    pub fn new_with_user_db(initial: Config, config_path: Option<PathBuf>, db: UserDb) -> Self {
        let store = Self::build(initial, config_path, BROADCAST_CAPACITY, Some(db));
        if let (Some(db), Ok(running)) = (&store.0.user_db, store.0.running.try_read()) {
            db.sync(&running.users);
        }
        store
    }

    fn build(
        initial: Config,
        config_path: Option<PathBuf>,
        cap: usize,
        user_db: Option<UserDb>,
    ) -> Self {
        let mut initial = initial;
        sync_routing_table_refs(&mut initial);
        // A name loaded from the file is PRECIS-normalized before a clear-text
        // password seeded in the file (or by `seed_default_user`) is hashed here.
        normalize_names(&mut initial.users);
        hash_clear_passwords(&mut initial.users, &[]);
        let (tx, _) = broadcast::channel(cap);
        let history = config_path.as_deref().and_then(History::open).map(Arc::new);
        Self(Arc::new(Inner {
            factory_default: std::sync::atomic::AtomicBool::new(false),
            pending: Mutex::new(None),
            history,
            running: RwLock::new(Arc::new(initial)),
            transactions: Mutex::new(HashMap::new()),
            tx,
            seq: std::sync::atomic::AtomicU64::new(0),
            saved_seq: std::sync::atomic::AtomicU64::new(0),
            unsaved_tx: tokio::sync::watch::channel(false).0,
            diff_subscribers: std::sync::Mutex::default(),
            config_path,
            idle_ttl: TX_IDLE_TTL,
            user_db,
        }))
    }

    /// Marks the store as at factory default (`main`, when no config file
    /// existed at start). The first change of the running config clears it.
    pub fn set_factory_default(&self) {
        self.0
            .factory_default
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the router is at factory default (#1841).
    pub fn factory_default(&self) -> bool {
        self.0
            .factory_default
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `Request::ZtpApply` (#1841): the provisioned `config` becomes the
    /// running config through the normal commit path (validation, hashing of
    /// clear passwords, history, broadcast) and is saved. Refused unless the
    /// router is at factory default and `config` defines a user.
    /// ponytail: one ZTP daemon sends this, one at a time; no claim lock.
    pub async fn ztp_apply(&self, config: Config) -> Result<Vec<String>, ConfigError> {
        if !self.factory_default() {
            return Err(ConfigError::ZtpRefused(
                "the router is not at factory default",
            ));
        }
        if config.users.is_empty() {
            return Err(ConfigError::ZtpRefused("the config defines no user"));
        }
        // What `build` does to a config loaded from disk: the commit path only
        // validates, so a clear password must be hashed first (argon2: off the runtime).
        let config = tokio::task::spawn_blocking(move || {
            let mut c = config;
            sync_routing_table_refs(&mut c);
            normalize_names(&mut c.users);
            hash_clear_passwords(&mut c.users, &[]);
            c
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        let warnings = self.revert(Arc::new(config), "ztp", "nos-ztpd").await?;
        self.save_to_disk().await?;
        Ok(warnings)
    }

    /// The running config, shared (no copy).
    pub async fn running_snapshot(&self) -> Arc<Config> {
        Arc::clone(&*self.0.running.read().await)
    }

    /// Whether the running config has a user `name`; scans under the read
    /// lock, no clone (#755).
    pub async fn user_exists(&self, name: &str) -> bool {
        self.0
            .running
            .read()
            .await
            .users
            .iter()
            .any(|u| u.name == name)
    }

    /// `name`'s role in the running config, looked up per request so a role
    /// change applies at once (#1147). Scans under the read lock, no clone.
    /// Fails closed: a user the config no longer has is read-only. A config
    /// with no users at all (never the case on a running system: one is
    /// seeded and the last cannot be removed) has no roles to apply.
    /// `claim` is the role an external backend (RADIUS) put in the caller's
    /// certificate; it applies only to a name the config has no entry for.
    pub async fn user_role(
        &self,
        name: &str,
        claim: Option<nos_proto::UserRole>,
    ) -> nos_proto::UserRole {
        let r = self.0.running.read().await;
        if r.users.is_empty() {
            return nos_proto::UserRole::Admin;
        }
        r.users
            .iter()
            .find(|u| u.name == name)
            .map_or(claim.unwrap_or(nos_proto::UserRole::ReadOnly), |u| u.role)
    }

    /// BGP instance names of the running config (no config clone, #759).
    pub async fn bgp_instance_names(&self) -> Vec<String> {
        let r = self.0.running.read().await;
        r.bgp_instances.iter().map(|i| i.name.clone()).collect()
    }

    /// OSPF instance names of the running config (no config clone, #759).
    pub async fn ospf_instance_names(&self) -> Vec<String> {
        let r = self.0.running.read().await;
        r.ospf_instances.iter().map(|i| i.name.clone()).collect()
    }

    /// `OSPFv3` instance names of the running config (no config clone, #759).
    pub async fn ospfv3_instance_names(&self) -> Vec<String> {
        let r = self.0.running.read().await;
        r.ospfv3_instances.iter().map(|i| i.name.clone()).collect()
    }

    /// IS-IS instance names of the running config (no config clone).
    pub async fn isis_instance_names(&self) -> Vec<String> {
        let r = self.0.running.read().await;
        r.isis_instances.iter().map(|i| i.name.clone()).collect()
    }

    /// `rest_api` pinned to routing table `table` in the running config (#759).
    pub async fn rest_api(&self, table: &str) -> Option<nos_proto::RestApi> {
        let r = self.0.running.read().await;
        r.routing_tables
            .iter()
            .find(|t| t.name == table)
            .and_then(|t| t.rest_api.clone())
    }

    /// `gnmi_api` pinned to routing table `table` in the running config (#1776).
    pub async fn gnmi_api(&self, table: &str) -> Option<nos_proto::GnmiApi> {
        let r = self.0.running.read().await;
        r.routing_tables
            .iter()
            .find(|t| t.name == table)
            .and_then(|t| t.gnmi_api.clone())
    }

    fn diff_subscribers(&self) -> std::sync::MutexGuard<'_, HashMap<ViewClass, usize>> {
        self.0
            .diff_subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `running`'s config and the seq of the last broadcast, read together
    /// under the read guard (a commit bumps seq under the write guard).
    pub(crate) async fn snapshot_seq(&self) -> (Arc<Config>, u64) {
        let r = self.0.running.read().await;
        (
            Arc::clone(&r),
            self.0.seq.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// Hands a commit to every subscriber, owing a diff to each live class.
    /// Must be called with the `running` write guard held, so broadcast order
    /// equals swap order and seq is consistent with snapshots (#631).
    fn broadcast(&self, config: Arc<Config>, prev: Arc<Config>) {
        let subs = self.diff_subscribers();
        let pending = subs.keys().copied().collect();
        let seq = self.0.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        self.0.unsaved_tx.send_replace(true);
        // The commit number the e2e harness orders on (#2035): `seq` is it.
        nos_log_client::emit(nos_proto::EventKind::ConfigCommitted { commit: seq });
        self.0
            .factory_default
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // Ignore send errors — no active receivers is not a failure.
        let _ = self.0.tx.send(Arc::new(
            CommitUpdate::new(config, prev, pending).with_seq(seq),
        ));
    }

    /// `Request::Subscribe`: forwards every later commit to `out` as
    /// `role`'s `Event::Config`, and returns the initial event (the current
    /// config) with the forwarder task (abort it to unsubscribe).
    pub async fn subscribe_config(
        &self,
        role: Role,
        mask: bool,
        out: mpsc::Sender<Event>,
    ) -> (Event, JoinHandle<()>) {
        let rx = self.0.tx.subscribe();
        let (snap, seq) = self.snapshot_seq().await;
        // ponytail: `mask` is fixed at subscribe time; a role change reaches an open subscription only on reconnect.
        let view = move |c: &Config| {
            let c = c.for_role(role);
            if mask {
                c.masked()
            } else {
                c
            }
        };
        let task = forward(rx, seq, None, out, move |u| async move {
            Some(Event::Config(view(&u.config)))
        });
        let initial = Event::Config(view(&snap));
        (initial, task)
    }

    /// `Request::SubscribeDiff`: forwards every later commit's diff of
    /// `role`'s view, scoped, skipping empty ones; returns the initial diff
    /// (everything running, as `Added`) with the forwarder task.
    pub async fn subscribe_diff(
        &self,
        role: Role,
        scopes: Vec<DiffScope>,
        out: mpsc::Sender<Event>,
    ) -> (Event, JoinHandle<()>) {
        let class = ViewClass::of(role);
        let rx = {
            let mut subs = self.diff_subscribers();
            *subs.entry(class).or_default() += 1;
            self.0.tx.subscribe()
        };
        let guard = DiffSubscriber {
            store: self.clone(),
            class,
        };
        let task_scopes = scopes.clone();
        let (snap, seq) = self.snapshot_seq().await;
        let task = forward(rx, seq, Some(guard), out, move |u| {
            let wanted = task_scopes.clone();
            async move {
                let diff = u.diff_for(role).await?.scoped(&wanted);
                (!diff.is_empty()).then_some(Event::Diff(diff))
            }
        });
        // Everything running, as `Added` (a diff against empty never has
        // `Removed`/`Modified`).
        let initial =
            Event::Diff(diff_configs_for_role(&Config::default(), &snap, role).scoped(&scopes));
        (initial, task)
    }

    /// Serializes the running config to disk at the daemon's configured
    /// `--config-file` path. Errors if none was configured.
    pub async fn save_to_disk(&self) -> Result<(), ConfigError> {
        let path = self
            .0
            .config_path
            .as_ref()
            .ok_or(ConfigError::PersistenceNotConfigured)?;
        // Read before the snapshot: a commit racing the write stays unsaved.
        let seq = self.0.seq.load(std::sync::atomic::Ordering::SeqCst);
        let cfg = self.running_snapshot().await;
        crate::persistence::save_to_disk(&cfg, path)?;
        self.0
            .saved_seq
            .store(seq, std::sync::atomic::Ordering::SeqCst);
        self.0.unsaved_tx.send_replace(self.unsaved());
        Ok(())
    }

    /// Pushes `Event::SaveStatus` to `out` now and on every change, until
    /// `out` closes or the returned task is aborted.
    pub fn subscribe_unsaved(&self, out: mpsc::Sender<Event>) -> JoinHandle<()> {
        let mut rx = self.0.unsaved_tx.subscribe();
        tokio::spawn(async move {
            loop {
                let unsaved = *rx.borrow_and_update();
                if out.send(Event::SaveStatus { unsaved }).await.is_err()
                    || rx.changed().await.is_err()
                {
                    break;
                }
            }
        })
    }

    /// Whether the running config differs from what was last saved (or
    /// loaded at startup); every change to running counts (#1139).
    pub fn unsaved(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.0.seq.load(SeqCst) != self.0.saved_seq.load(SeqCst)
    }

    /// Opens a named transaction: creates it from `base` if it doesn't
    /// already exist, or resumes its current in-progress config unchanged
    /// (ignoring `base`) if it does. Creating is bounded: name charset and
    /// length, `MAX_TRANSACTIONS` open at once (idle ones are swept first).
    pub async fn open_transaction(
        &self,
        name: &str,
        base: TransactionBase,
    ) -> Result<TransactionSnapshot, ConfigError> {
        let mut txs = self.0.transactions.lock().await;
        let ttl = self.0.idle_ttl;
        txs.retain(|_, t| t.last_used.elapsed() <= ttl);
        if let Some(existing) = txs.get_mut(name) {
            existing.last_used = Instant::now();
            debug!(transaction = %name, resumed = true, "opened transaction");
            return Ok(existing.snapshot(name, true));
        }
        if name.is_empty()
            || name.len() > MAX_TX_NAME
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(ConfigError::InvalidTransactionName);
        }
        if txs.len() >= MAX_TRANSACTIONS {
            return Err(ConfigError::TooManyTransactions(MAX_TRANSACTIONS));
        }
        let (config, merge_base) = match base {
            TransactionBase::Blank => (Arc::new(Config::default()), None),
            TransactionBase::Current => {
                let running = self.running_snapshot().await;
                (Arc::clone(&running), Some(running))
            }
        };
        let txn = Transaction {
            config,
            base: merge_base,
            dirty: false,
            generation: 0,
            last_used: Instant::now(),
        };
        let snap = txn.snapshot(name, false);
        txs.insert(name.to_string(), txn);
        debug!(transaction = %name, ?base, resumed = false, "opened transaction");
        Ok(snap)
    }

    /// Applies one edit to a named transaction's in-progress config. Never
    /// runs `garde` validation — only `commit_transaction` does.
    pub async fn apply_op(
        &self,
        name: &str,
        op: ConfigOp,
    ) -> Result<TransactionSnapshot, ConfigError> {
        let (base, generation) = self.checkout(name, None).await?;
        // The kind only: an op may carry a secret (and `?op` goes to `nos-logd`).
        debug!(transaction = %name, op = op.kind(), "applying op");
        let op = unmask_op(op, &[&base, &*self.running_snapshot().await])?;
        let users_before = base.users.clone();
        // ponytail: one Config copy per op, since an op may fail half-applied
        // and has no plan step; only the shell sends ops (REST/provision PUTs
        // are O(edit), #775). Fix: a per-op section snapshot to roll back.
        let mut config = (*base).clone();
        drop(base);
        op.apply(&mut config)?;
        self.finish_edit(
            name,
            Edit::Whole(Box::new(config)),
            users_before,
            generation,
            |t, n| t.snapshot(n, true),
        )
        .await
    }

    /// Sets or removes the subsection of a named transaction's in-progress
    /// config addressed by `path` (see `nos_proto::config_path`). Atomic: a
    /// failed edit changes nothing. Costs the addressed section (one element
    /// of a top-level list, one static route), not the config (#775). Never
    /// runs `garde` validation.
    /// `if_match` refuses the edit once the generation has moved on.
    pub async fn set_transaction_path(
        &self,
        name: &str,
        path: &[String],
        value: Option<&str>,
        if_match: Option<Vec<u64>>,
        position: Option<ListPosition>,
    ) -> Result<TransactionSnapshot, ConfigError> {
        self.edit_path(name, path, value, if_match, position, |t, n| {
            t.snapshot(n, true)
        })
        .await
    }

    /// [`Self::set_transaction_path`] without the full-config snapshot
    /// reply (#774): the new generation and the edited subsection, which
    /// costs that subsection, not the config.
    pub async fn edit_transaction_path(
        &self,
        name: &str,
        path: &[String],
        value: Option<&str>,
        if_match: Option<Vec<u64>>,
        position: Option<ListPosition>,
    ) -> Result<PathEdit, ConfigError> {
        let set = value.is_some();
        self.edit_path(name, path, value, if_match, position, |t, _| {
            Ok(PathEdit {
                generation: t.generation,
                dirty: t.dirty,
                value: set
                    .then(|| path_edit::get(&t.config, path).map(|v| v.to_string()))
                    .transpose()?,
            })
        })
        .await?
    }

    /// O(edit) (#775): the edit is planned on the shared config under the
    /// lock, then applied in place (`Arc::make_mut`: the first edit after
    /// `open(Current)` copies once, later ones don't). A user-list edit
    /// hashes off-lock through `finish_edit`.
    async fn edit_path<R>(
        &self,
        name: &str,
        path: &[String],
        value: Option<&str>,
        if_match: Option<Vec<u64>>,
        position: Option<ListPosition>,
        reply: impl FnOnce(&Transaction, &str) -> R,
    ) -> Result<R, ConfigError> {
        let mut txs = self.0.transactions.lock().await;
        let txn = txs
            .get_mut(name)
            .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?;
        txn.check(if_match.as_deref())?;
        txn.last_used = Instant::now();
        let json = value.map(serde_json::from_str).transpose()?;
        let running = self.running_snapshot().await;
        let planned = path_edit::plan(&txn.config, &running, path, json, position.as_ref())?;
        drop(running);
        debug!(transaction = %name, path = %path.join("/"), remove = value.is_none(), "set transaction path");
        let edit = match planned {
            Planned::Apply(apply) => {
                apply(Arc::make_mut(&mut txn.config));
                txn.dirty = true;
                txn.generation += 1;
                return Ok(reply(txn, name));
            }
            Planned::Users(users) => Edit::Users(users),
            Planned::Whole(config) => Edit::Whole(config),
        };
        let (users_before, generation) = (txn.config.users.clone(), txn.generation);
        drop(txs);
        self.finish_edit(name, edit, users_before, generation, reply)
            .await
    }

    /// Shares a transaction's config out under the lock (checking `if_match`,
    /// no copy), so the edit and the argon2 hashing run with no lock held.
    async fn checkout(
        &self,
        name: &str,
        if_match: Option<Vec<u64>>,
    ) -> Result<(Arc<Config>, u64), ConfigError> {
        let mut txs = self.0.transactions.lock().await;
        let txn = txs
            .get_mut(name)
            .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?;
        txn.check(if_match.as_deref())?;
        txn.last_used = Instant::now();
        Ok((Arc::clone(&txn.config), txn.generation))
    }

    /// PRECIS-normalizes every user name, hashes any clear-text password (on
    /// the blocking pool, reusing a matching hash from the transaction's
    /// previous users or the running config), then stores `config` unless the
    /// transaction moved past `generation` meanwhile (a retryable
    /// `PreconditionFailed`, like a stale `if_match`).
    async fn finish_edit<R>(
        &self,
        name: &str,
        mut edit: Edit,
        users_before: Vec<nos_proto::User>,
        generation: u64,
        reply: impl FnOnce(&Transaction, &str) -> R,
    ) -> Result<R, ConfigError> {
        let users = match &mut edit {
            Edit::Whole(config) => &mut config.users,
            Edit::Users(users) => users,
        };
        normalize_names(users);
        let clear = users.iter().filter(|u| is_clear(u)).count();
        if clear > MAX_CLEAR_PASSWORDS_PER_EDIT {
            return Err(ConfigError::TooManyClearPasswords(
                MAX_CLEAR_PASSWORDS_PER_EDIT,
            ));
        }
        if clear > 0 {
            let running = self.0.running.read().await.users.clone();
            let mut taken = std::mem::take(users);
            *users = tokio::task::spawn_blocking(move || {
                hash_clear_passwords(&mut taken, &[&users_before, &running]);
                taken
            })
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        let mut txs = self.0.transactions.lock().await;
        let txn = txs
            .get_mut(name)
            .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?;
        txn.check(Some(&[generation]))?;
        match edit {
            Edit::Whole(config) => txn.config = Arc::new(*config),
            Edit::Users(users) => Arc::make_mut(&mut txn.config).users = users,
        }
        txn.dirty = true;
        txn.generation += 1;
        txn.last_used = Instant::now();
        Ok(reply(txn, name))
    }

    pub async fn get_transaction(&self, name: &str) -> Result<TransactionSnapshot, ConfigError> {
        let mut txs = self.0.transactions.lock().await;
        let txn = txs
            .get_mut(name)
            .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?;
        txn.last_used = Instant::now();
        Ok(txn.snapshot(name, true))
    }

    /// Validates the named transaction and, if valid, atomically promotes it
    /// to running, broadcasts the change to subscribers, and removes the
    /// transaction. If invalid (or `if_match` names a stale generation), the
    /// transaction is left intact so the caller can keep editing and retry.
    pub async fn commit_transaction(
        &self,
        name: &str,
        if_match: Option<Vec<u64>>,
    ) -> Result<Vec<String>, ConfigError> {
        self.commit_transaction_as(name, if_match, None).await
    }

    /// [`Self::commit_transaction`] for a caller that is not an admin
    /// (`own_password_only` = its user name): refused unless the transaction
    /// differs from its base in that user's password alone (#1147).
    pub async fn commit_transaction_as(
        &self,
        name: &str,
        if_match: Option<Vec<u64>>,
        own_password_only: Option<&str>,
    ) -> Result<Vec<String>, ConfigError> {
        self.commit_as(name, if_match, own_password_only, "commit", "")
            .await
    }

    /// The commit history, newest first (#1141).
    pub async fn history(&self) -> Result<Vec<nos_proto::HistoryEntry>, ConfigError> {
        let h = self.history_handle()?;
        let entries = tokio::task::spawn_blocking(move || h.entries())
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(entries.into_iter().map(|(e, _)| e).collect())
    }

    /// The config `index` commits back (#1458): `0` is the running config
    /// (served even without a history), otherwise `History::get`.
    pub async fn history_config(&self, index: u32) -> Result<Arc<Config>, ConfigError> {
        if index == 0 {
            return Ok(self.running_snapshot().await);
        }
        let h = self.history_handle()?;
        tokio::task::spawn_blocking(move || h.get(index))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?
    }

    fn history_handle(&self) -> Result<Arc<History>, ConfigError> {
        self.0
            .history
            .clone()
            .ok_or(ConfigError::HistoryUnavailable)
    }

    /// Restores the config `index` commits back through the normal commit
    /// path (a transaction holding it: validation, `NoUsersLeft`, warnings,
    /// one broadcast), which records its own history entry. `0` is a no-op.
    /// Refused while a confirmed commit is pending (#1144).
    pub async fn rollback(&self, index: u32, actor: &str) -> Result<Vec<String>, ConfigError> {
        if index == 0 {
            return Ok(Vec::new());
        }
        let pending = self.0.pending.lock().await;
        if pending.is_some() {
            return Err(ConfigError::ConfirmPending);
        }
        let h = self.history_handle()?;
        let config = tokio::task::spawn_blocking(move || h.get(index))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))??;
        self.revert(config, "rollback", actor).await
    }

    /// Commits `config` as the new running config under a throwaway transaction.
    async fn revert(
        &self,
        config: Arc<Config>,
        kind: &'static str,
        actor: &str,
    ) -> Result<Vec<String>, ConfigError> {
        let name = format!(
            "{kind}-{}",
            self.0.seq.load(std::sync::atomic::Ordering::SeqCst)
        );
        let txn = Transaction {
            config,
            base: None,
            dirty: true,
            generation: 0,
            last_used: Instant::now(),
        };
        self.0.transactions.lock().await.insert(name.clone(), txn);
        let res = self.commit_inner(&name, None, None, kind, actor).await;
        if res.is_err() {
            self.0.transactions.lock().await.remove(&name);
        }
        res.map(|(w, _)| w)
    }

    /// `commit_as` plus the confirmed-commit rules (#1144). While one is
    /// pending a plain commit by an admin confirms it; a confirmed commit or
    /// a non-admin (`own_password_only`) commit is refused. `confirm`: arm a
    /// rollback after that many seconds.
    pub(crate) async fn commit_confirmable(
        &self,
        name: &str,
        if_match: Option<Vec<u64>>,
        own_password_only: Option<&str>,
        actor: &str,
        confirm: Option<u32>,
    ) -> Result<Vec<String>, ConfigError> {
        if let Some(s) = confirm
            && !(CONFIRM_MIN_SECS..=CONFIRM_MAX_SECS).contains(&s)
        {
            return Err(ConfigError::BadConfirmTimeout);
        }
        let mut pending = self.0.pending.lock().await;
        if pending.is_some() && (confirm.is_some() || own_password_only.is_some()) {
            return Err(ConfigError::ConfirmPending);
        }
        let kind = if confirm.is_some() {
            "commit-confirmed"
        } else {
            "commit"
        };
        let (warnings, prev) = self
            .commit_inner(name, if_match, own_password_only, kind, actor)
            .await?;
        if let Some(old) = pending.take() {
            info!(committer = ?old.committer, confirmer = ?actor, "confirmed commit confirmed by a plain commit");
        }
        if let Some(secs) = confirm {
            let generation = self.0.seq.load(std::sync::atomic::Ordering::SeqCst);
            *pending = Some(Pending {
                prev,
                generation,
                committer: actor.to_string(),
            });
            let store = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(u64::from(secs))).await;
                store.expire(generation).await;
            });
        }
        Ok(warnings)
    }

    /// The timer's rollback, unless the commit was confirmed or cancelled meanwhile.
    async fn expire(&self, generation: u64) {
        let mut pending = self.0.pending.lock().await;
        if pending.as_ref().is_none_or(|p| p.generation != generation) {
            info!(
                evt = "confirm-timer-idle",
                "confirm timer fired, commit already confirmed or replaced"
            );
            return;
        }
        let Some(p) = pending.take() else { return };
        warn!(committer = ?p.committer, evt = "confirmed-commit-not-confirmed-in-time-rolling-back", "confirmed commit not confirmed in time, rolling back");
        if let Err(e) = self.revert(p.prev, "auto-rollback", &p.committer).await {
            warn!(error = %e, "automatic rollback failed");
        }
    }

    /// Disarms the pending confirmed commit; returns its committer.
    pub async fn confirm_commit(&self) -> Result<String, ConfigError> {
        let p = self
            .0
            .pending
            .lock()
            .await
            .take()
            .ok_or(ConfigError::NoPendingConfirm)?;
        Ok(p.committer)
    }

    /// Rolls the pending confirmed commit back now; returns its committer and the warnings.
    pub async fn cancel_commit(&self, actor: &str) -> Result<(String, Vec<String>), ConfigError> {
        let mut pending = self.0.pending.lock().await;
        let p = pending.take().ok_or(ConfigError::NoPendingConfirm)?;
        let warnings = self.revert(p.prev, "cancel-rollback", actor).await?;
        Ok((p.committer, warnings))
    }

    pub(crate) async fn commit_as(
        &self,
        name: &str,
        if_match: Option<Vec<u64>>,
        own_password_only: Option<&str>,
        kind: &'static str,
        actor: &str,
    ) -> Result<Vec<String>, ConfigError> {
        self.commit_inner(name, if_match, own_password_only, kind, actor)
            .await
            .map(|(w, _)| w)
    }

    async fn commit_inner(
        &self,
        name: &str,
        if_match: Option<Vec<u64>>,
        own_password_only: Option<&str>,
        kind: &'static str,
        actor: &str,
    ) -> Result<(Vec<String>, Arc<Config>), ConfigError> {
        let mut txs = self.0.transactions.lock().await;
        let txn = txs
            .get(name)
            .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?;
        txn.check(if_match.as_deref())?;
        if let Some(user) = own_password_only
            && !txn.changes_only_password_of(user)
        {
            return Err(ConfigError::Forbidden(
                "this role may only change its own password".to_string(),
            ));
        }
        // Fast path: nothing committed since open, so validate before taking
        // the write guard. Otherwise merge under it (#1034).
        let fast = match &txn.base {
            Some(b) => Arc::ptr_eq(b, &*self.0.running.read().await),
            None => true,
        };
        if fast {
            // Pass the config itself as the validation context (cross-reference checks).
            validate_config(&txn.config)?;
        }
        // Held through the swap and broadcast: the check must not go stale (#631).
        let mut running = self.0.running.write().await;
        let mut merged = None;
        if let Some(b) = txn.base.as_ref().filter(|b| !Arc::ptr_eq(b, &running)) {
            let m = nos_proto::merge_configs(b, &txn.config, &running).map_err(|c| {
                ConfigError::StaleBase {
                    paths: c.iter().map(ToString::to_string).collect(),
                }
            })?;
            validate_config(&m).map_err(|e| ConfigError::MergedInvalid(Box::new(e)))?;
            merged = Some(Arc::new(m));
        }
        let users_empty = merged
            .as_ref()
            .map_or(txn.config.users.is_empty(), |m| m.users.is_empty());
        if users_empty && !running.users.is_empty() {
            return Err(ConfigError::NoUsersLeft);
        }
        let users = merged.as_ref().map_or(&txn.config.users, |m| &m.users);
        if !users.is_empty() && !users.iter().any(|u| u.role == nos_proto::UserRole::Admin) {
            return Err(ConfigError::NoAdminLeft);
        }
        let removed = txs
            .remove(name)
            .map(|t| t.config)
            .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?;
        drop(txs);
        let was_merged = merged.is_some();
        let mut config = merged.unwrap_or(removed);
        // Unshared once the transaction is gone (no copy), unless it was never
        // edited since `open(Current)`; the same Arc then becomes running.
        sync_routing_table_refs(Arc::make_mut(&mut config));
        let mut warnings = crate::warnings::commit_warnings(&config);
        if was_merged {
            info!(transaction = %name, "merged with concurrent commits");
            warnings.push(
                "merged with changes committed by other transactions since this one was opened"
                    .to_string(),
            );
        }

        let prev = std::mem::replace(&mut *running, Arc::clone(&config));
        info!(transaction = %name, evt = "config-committed", "config committed");
        if let Some(h) = &self.0.history {
            h.push(Arc::clone(&prev), kind, actor);
        }
        // Under the `running` write guard, so two commits never write out of order.
        // ponytail: sync IO, a few hundred bytes on tmpfs; spawn_blocking if user counts grow.
        if let Some(db) = &self.0.user_db
            && names_differ(&prev.users, &config.users)
        {
            db.sync(&config.users);
        }
        self.broadcast(config, Arc::clone(&prev));
        drop(running);
        #[cfg(feature = "dhat-heap")]
        if DHAT_PROFILING.load(std::sync::atomic::Ordering::Relaxed) {
            let s = dhat::HeapStats::get();
            info!(
                curr_bytes = s.curr_bytes,
                max_bytes = s.max_bytes,
                "heap after commit"
            );
        }
        Ok((warnings, prev))
    }

    /// Swaps `user`'s password hash `old` for `new` in the running config
    /// (see `Request::UpgradePasswordHash`), broadcasting it like a commit.
    pub async fn upgrade_password_hash(
        &self,
        user: &str,
        old: &str,
        new: String,
    ) -> Result<(), ConfigError> {
        if !nos_password::is_hash(&new) {
            return Err(ConfigError::HashUpgradeRefused);
        }
        // `transactions` first (lock order): open transactions follow the swap.
        let mut txs = self.0.transactions.lock().await;
        let mut running = self.0.running.write().await;
        let Some(i) = running
            .users
            .iter()
            .position(|u| u.name == user && u.password == old)
        else {
            return Err(ConfigError::HashUpgradeRefused);
        };
        // Copies once: `prev` must stay intact for the diff subscribers.
        let mut config = Arc::clone(&running);
        Arc::make_mut(&mut config).users[i].password = new;
        let new = config.users[i].password.clone();
        // Keep base == running for this user, or the merge sees a conflict.
        for t in txs.values_mut() {
            let Some(base) = t.base.as_mut() else {
                continue;
            };
            // Base is exactly running (maybe untouched config too): share the new Arc.
            let same_cfg = Arc::ptr_eq(&t.config, base);
            if Arc::ptr_eq(base, &running) {
                *base = Arc::clone(&config);
                if same_cfg {
                    t.config = Arc::clone(&config);
                    continue;
                }
            }
            for c in [Some(base), Some(&mut t.config)].into_iter().flatten() {
                if let Some(u) = c
                    .users
                    .iter()
                    .position(|u| u.name == user && u.password == old)
                {
                    Arc::make_mut(c).users[u].password.clone_from(&new);
                }
            }
        }
        drop(txs);
        let prev = std::mem::replace(&mut *running, Arc::clone(&config));
        info!(user = ?user, "password hash upgraded");
        self.broadcast(config, prev);
        drop(running);
        Ok(())
    }

    /// Console recovery (see `Request::ResetUserPassword`): sets `user`'s hash to
    /// `hash`, creating `user` as an admin when absent, broadcasts it like a
    /// commit and saves to disk (a reset a restart undoes is useless). `mode` is
    /// only for the audit line. Never logs the hash.
    pub async fn reset_user_password(
        &self,
        user: &str,
        hash: String,
        mode: &str,
    ) -> Result<(), ConfigError> {
        if !nos_password::is_hash(&hash) {
            return Err(ConfigError::PasswordResetRefused);
        }
        let set = |c: &mut Config| match c.users.iter_mut().find(|u| u.name == user) {
            Some(u) => u.password.clone_from(&hash),
            None => c.users.push(nos_proto::User {
                name: user.to_string(),
                password: hash.clone(),
                role: nos_proto::UserRole::Admin,
            }),
        };
        // `transactions` first (lock order): open transactions follow the reset.
        let mut txs = self.0.transactions.lock().await;
        let mut running = self.0.running.write().await;
        let mut config = Arc::clone(&running);
        set(Arc::make_mut(&mut config));
        for t in txs.values_mut() {
            let Some(base) = t.base.as_mut() else {
                continue;
            };
            let same_cfg = Arc::ptr_eq(&t.config, base);
            if Arc::ptr_eq(base, &running) {
                *base = Arc::clone(&config);
                if same_cfg {
                    t.config = Arc::clone(&config);
                    continue;
                }
            } else {
                set(Arc::make_mut(base));
            }
            // An edit that dropped the user keeps it dropped.
            if t.config.users.iter().any(|u| u.name == user) {
                set(Arc::make_mut(&mut t.config));
            }
        }
        drop(txs);
        let prev = std::mem::replace(&mut *running, Arc::clone(&config));
        info!(
            evt = "configd-admin-password-reset-audit",
            "admin password reset audit user=\"{user}\" actor=\"root\" mode=\"{mode}\""
        );
        self.broadcast(config, prev);
        drop(running);
        self.save_to_disk().await
    }

    /// Stores `seed` as the admin key `ssh-host-key` unless one exists (see
    /// `Request::SetSshHostKey`), broadcasting it like a commit.
    pub async fn set_ssh_host_key(&self, seed: String) -> Result<(), ConfigError> {
        // 32 bytes of base64: 44 characters, one `=` of padding.
        let well_formed = seed.len() == 44
            && seed.ends_with('=')
            && seed[..43]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
        if !well_formed {
            return Err(ConfigError::SshHostKeyRefused);
        }
        let mut running = self.0.running.write().await;
        if running.key(nos_proto::SSH_HOST_KEY_LABEL).is_some() {
            return Err(ConfigError::SshHostKeyRefused);
        }
        let mut config = Arc::clone(&running);
        Arc::make_mut(&mut config)
            .admin
            .keys
            .push(nos_proto::AdminKey {
                label: nos_proto::SSH_HOST_KEY_LABEL.into(),
                secret: seed,
            });
        let prev = std::mem::replace(&mut *running, Arc::clone(&config));
        info!("ssh host key generated");
        self.broadcast(config, prev);
        drop(running);
        Ok(())
    }

    /// `Request::AllocateExternalUser` (#1374): the uid of external user `name`.
    /// Under the `running` write guard, like a commit, so no commit rewrites the passwd
    /// file from a stale user list in between.
    pub async fn allocate_external_user(&self, name: &str) -> Result<u32, ConfigError> {
        let running = self.0.running.write().await;
        let db = self.external_db()?;
        Ok(db.allocate_external(name, &running.users)?)
    }

    /// `Request::ClearExternalUser`: drops the entry, the uid stays reserved.
    pub async fn clear_external_user(&self, name: &str) -> Result<u32, ConfigError> {
        let running = self.0.running.write().await;
        let db = self.external_db()?;
        Ok(db.clear_external(name, &running.users)?)
    }

    /// `Request::ListExternalUsers`: `(name, uid)` by name.
    pub fn list_external_users(&self) -> Result<Vec<(String, u32)>, ConfigError> {
        Ok(self.external_db()?.list_external())
    }

    fn external_db(&self) -> Result<&UserDb, ConfigError> {
        self.0
            .user_db
            .as_ref()
            .ok_or(ExternalUserError::Unavailable.into())
    }

    /// Computes the structural difference between the running config and a
    /// named transaction's in-progress config. Runs no validation — matches
    /// `get_transaction`'s behavior, so an invalid in-progress config can
    /// still be diffed.
    pub async fn diff_transaction(&self, name: &str) -> Result<ConfigDiff, ConfigError> {
        let txs = self.0.transactions.lock().await;
        let candidate = Arc::clone(
            &txs.get(name)
                .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?
                .config,
        );
        drop(txs);
        let running = self.running_snapshot().await;
        Ok(diff_configs(&running, &candidate))
    }

    /// Deletes a named transaction without touching the running config
    /// (refused, and kept, if `if_match` names a stale generation).
    pub async fn discard_transaction(
        &self,
        name: &str,
        if_match: Option<Vec<u64>>,
    ) -> Result<(), ConfigError> {
        let mut txs = self.0.transactions.lock().await;
        txs.get(name)
            .ok_or_else(|| ConfigError::TransactionNotFound(name.to_string()))?
            .check(if_match.as_deref())?;
        txs.remove(name);
        debug!(transaction = %name, "discarded transaction");
        Ok(())
    }

    /// Binds the given address and starts the IPC server in the background.
    ///
    /// Returns a `JoinHandle` — keep it alive for the server to continue running.
    pub fn start_ipc_server(
        &self,
        addr: &crate::server::ListenAddr,
        identity: &nos_pki::Identity,
    ) -> std::io::Result<tokio::task::JoinHandle<()>> {
        crate::server::start(addr, self.clone(), identity)
    }
}

/// Bridges the store's commit broadcast to one subscriber's `mpsc`.
/// `to_event` builds the event this subscriber wants from each commit;
/// `None` skips it (how a `SubscribeDiff` subscriber is never woken for a
/// commit outside its scopes). `guard` lives as long as the task.
fn forward<Fut>(
    mut rx: broadcast::Receiver<Arc<CommitUpdate>>,
    min_seq: u64,
    guard: Option<DiffSubscriber>,
    tx: mpsc::Sender<Event>,
    to_event: impl Fn(Arc<CommitUpdate>) -> Fut + Send + 'static,
) -> JoinHandle<()>
where
    Fut: std::future::Future<Output = Option<Event>> + Send,
{
    tokio::spawn(async move {
        let _guard = guard;
        loop {
            match rx.recv().await {
                Ok(update) => {
                    // Already inside the subscriber's initial snapshot (#631).
                    if update.seq <= min_seq {
                        continue;
                    }
                    let Some(event) = to_event(update).await else {
                        continue;
                    };
                    if tx.send(event).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!(
                        lagged = n,
                        "IPC subscriber lagged, closing connection to force a resync"
                    );
                    // Terminal: the connection loop closes after writing it.
                    let _ = tx.send(Event::Error(LAGGED.into())).await;
                    break;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

/// Everything a commit checks (and a loaded file must pass, #634): garde rules
/// with the config as the cross-reference context, plus the TLS trust anchors.
pub fn validate_config(config: &Config) -> Result<(), ConfigError> {
    config.validate_with(config)?;
    check_timezone(config)?;
    check_trust_anchors(config)
}

/// `timezone` must be in jiff's bundled zone database (#1774). Done here,
/// not in `nos-proto`'s garde rules: proto must not carry the zone data (it
/// only bounds length and charset).
fn check_timezone(config: &Config) -> Result<(), ConfigError> {
    jiff::tz::TimeZone::get(&config.timezone)
        .map(|_| ())
        .map_err(|_| ConfigError::UnknownTimezone(config.timezone.clone()))
}

/// The `trust_anchor` of a syslog server or an RPKI cache must parse as PEM
/// certificates, and a cache's `server_name` as a DNS name. Done here, not in `nos-proto`'s garde rules: proto must not gain an X.509 crate (the
/// same split as password hashing).
fn check_trust_anchors(config: &Config) -> Result<(), ConfigError> {
    for s in &config.logging.syslog {
        if let Some(pem) = s.tls.as_ref().and_then(|t| t.trust_anchor.as_deref()) {
            nos_pki::outbound::parse_trust_anchor(pem).map_err(|e| {
                ConfigError::SyslogTrustAnchor {
                    server: s.name.clone(),
                    reason: e.to_string(),
                }
            })?;
        }
    }
    for i in &config.bgp_instances {
        for c in &i.rpki_caches {
            let Some(t) = &c.tls else { continue };
            let bad = |e: std::io::Error| ConfigError::RpkiCacheTls {
                instance: i.name.clone(),
                cache: c.address,
                reason: e.to_string(),
            };
            if let Some(pem) = &t.trust_anchor {
                nos_pki::outbound::parse_trust_anchor(pem).map_err(bad)?;
            }
            if let Some(name) = &t.server_name {
                nos_pki::outbound::check_dns_name(name).map_err(bad)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use nos_proto::{BgpInstance, BgpInstanceOp};

    use super::*;

    /// #999: the passwd file follows user names only; a password change leaves it alone.
    #[tokio::test]
    async fn commits_mirror_user_names_to_the_passwd_file() {
        use nos_proto::{ConfigOp, TransactionBase, UserOp};
        let t = tempfile::tempdir().unwrap();
        let passwd = t.path().join("passwd");
        let db = UserDb::open(passwd.clone(), &t.path().join("ids")).unwrap();
        let store = ConfigStore::new_with_user_db(Config::default(), None, db);
        assert_eq!(std::fs::read_to_string(&passwd).unwrap(), "");
        let set = |n: &str, pw: &str| {
            ConfigOp::User(UserOp::SetPassword {
                name: n.into(),
                password: pw.into(),
            })
        };
        for (ops, want_rewrite) in [
            (vec![set("alice", "pw")], true),
            (vec![set("alice", "other")], false),
        ] {
            store
                .open_transaction("t", TransactionBase::Current)
                .await
                .unwrap();
            for op in ops {
                store.apply_op("t", op).await.unwrap();
            }
            std::fs::write(&passwd, "sentinel").unwrap();
            store.commit_transaction("t", None).await.unwrap();
            let rewritten = std::fs::read_to_string(&passwd).unwrap() != "sentinel";
            assert_eq!(rewritten, want_rewrite);
        }
        assert!(!std::fs::read_to_string(&passwd).unwrap().contains("argon2"));
    }

    /// #755: `user_exists` follows the running config, not open transactions.
    #[tokio::test]
    async fn user_exists_tracks_the_running_config() {
        let store = ConfigStore::new(
            Config {
                users: vec![nos_proto::User {
                    name: "alice".into(),
                    password: "pw".into(),
                    ..Default::default()
                }],
                ..Config::default()
            },
            None,
        );
        assert!(store.user_exists("alice").await);
        assert!(!store.user_exists("bob").await);
        store
            .open_transaction("t", nos_proto::TransactionBase::Current)
            .await
            .unwrap();
        store
            .apply_op(
                "t",
                nos_proto::ConfigOp::User(nos_proto::UserOp::SetPassword {
                    name: "bob".into(),
                    password: "pw".into(),
                }),
            )
            .await
            .unwrap();
        assert!(!store.user_exists("bob").await, "uncommitted");
        store.commit_transaction("t", None).await.unwrap();
        assert!(store.user_exists("bob").await);
        store
            .open_transaction("d", nos_proto::TransactionBase::Current)
            .await
            .unwrap();
        store
            .apply_op(
                "d",
                nos_proto::ConfigOp::User(nos_proto::UserOp::Delete {
                    name: "alice".into(),
                }),
            )
            .await
            .unwrap();
        store.commit_transaction("d", None).await.unwrap();
        assert!(!store.user_exists("alice").await);
    }

    fn update_adding_a_user() -> Arc<CommitUpdate> {
        let user = nos_proto::User {
            name: "u".into(),
            password: "hash".into(),
            ..Default::default()
        };
        let pending = [Role::User, Role::Bgpd, Role::Watchdog]
            .into_iter()
            .map(ViewClass::of)
            .collect();
        Arc::new(CommitUpdate::new(
            Arc::new(Config {
                users: vec![user],
                ..Config::default()
            }),
            Arc::default(),
            pending,
        ))
    }

    /// #751: concurrent subscribers of one visibility class share one
    /// computation; a role that cannot see `users` never sees the change.
    #[tokio::test]
    async fn diff_for_is_computed_once_per_visibility_class() {
        let u = update_adding_a_user();
        let (user, restd, bgpd1, bgpd2, wd) = tokio::join!(
            u.diff_for(Role::User),
            u.diff_for(Role::Restd),
            u.diff_for(Role::Bgpd),
            u.diff_for(Role::Bgpd),
            u.diff_for(Role::Watchdog),
        );
        let (user, restd) = (user.unwrap(), restd.unwrap());
        let (bgpd1, bgpd2, wd) = (bgpd1.unwrap(), bgpd2.unwrap(), wd.unwrap());
        assert!(
            Arc::ptr_eq(&user, &restd),
            "User and Restd see the same config"
        );
        assert!(Arc::ptr_eq(&bgpd1, &bgpd2));
        assert!(!Arc::ptr_eq(&user, &bgpd1));
        assert_eq!(user.users.len(), 1);
        assert_eq!(wd.users.len(), 1);
        assert!(
            bgpd1.is_empty(),
            "bgpd must not see a user change: {bgpd1:?}"
        );
        let s = u.state();
        assert_eq!(s.diffs.len(), 3);
        assert!(
            s.prev.is_none(),
            "prev released once every owed diff exists"
        );
    }

    /// #773: `prev` stays until the last owed class has its diff; a commit
    /// with no diff subscriber keeps no `prev` at all.
    #[tokio::test]
    async fn prev_is_released_after_the_owed_diffs() {
        let u = update_adding_a_user();
        u.diff_for(Role::User).await.unwrap();
        u.diff_for(Role::Bgpd).await.unwrap();
        assert!(u.state().prev.is_some(), "Watchdog's diff still owed");
        u.diff_for(Role::Watchdog).await.unwrap();
        assert!(u.state().prev.is_none());
        // A class nobody owed after the release: skipped, not a stale diff.
        assert!(u.diff_for(Role::Ospfd).await.is_none());
        let lone = CommitUpdate::new(Arc::default(), Arc::default(), HashSet::new());
        assert!(lone.state().prev.is_none());
    }

    /// #773: the store registers each live diff subscriber's class, so a
    /// commit owes exactly those diffs, and unregisters on unsubscribe.
    #[tokio::test]
    async fn subscribe_diff_registers_its_class_until_dropped() {
        let store = ConfigStore::new(Config::default(), None);
        let (out, mut rx) = mpsc::channel(4);
        let (initial, task) = store
            .subscribe_diff(Role::User, vec![DiffScope::Hostname], out)
            .await;
        assert!(matches!(initial, Event::Diff(_)));
        store
            .open_transaction("t", TransactionBase::Current)
            .await
            .unwrap();
        store
            .set_transaction_path("t", &segs("hostname"), Some("\"h\""), None, None)
            .await
            .unwrap();
        store.commit_transaction("t", None).await.unwrap();
        let Some(Event::Diff(d)) = rx.recv().await else {
            panic!("no diff")
        };
        assert!(!d.is_empty());
        assert_eq!(
            store.diff_subscribers().get(&ViewClass::of(Role::User)),
            Some(&1)
        );
        task.abort();
        let _ = task.await;
        assert!(store.diff_subscribers().is_empty());
    }

    fn user(name: &str) -> nos_proto::User {
        nos_proto::User {
            name: name.into(),
            password: "pw".into(),
            ..Default::default()
        }
    }

    /// #631: an update at or below the snapshot's seq is dropped.
    #[tokio::test]
    async fn forward_drops_updates_already_in_the_snapshot() {
        let (btx, rx) = broadcast::channel(8);
        let (out, mut orx) = mpsc::channel(8);
        for seq in 1..=3 {
            let u = CommitUpdate::new(Arc::default(), Arc::default(), HashSet::new());
            let _ = btx.send(Arc::new(u.with_seq(seq)));
        }
        let task = forward(rx, 2, None, out, |u| async move {
            Some(Event::Config(u.config.for_role(Role::User)))
        });
        drop(btx);
        let _ = task.await;
        assert!(orx.recv().await.is_some());
        assert!(orx.recv().await.is_none(), "only seq 3 forwarded");
    }

    /// #632: a subscriber that overflows the ring gets a terminal error and the task ends.
    #[tokio::test]
    async fn lagged_subscriber_gets_terminal_error() {
        let (btx, rx) = broadcast::channel(2);
        let (out, mut orx) = mpsc::channel(8);
        for seq in 1..=3 {
            let u = CommitUpdate::new(Arc::default(), Arc::default(), HashSet::new());
            let _ = btx.send(Arc::new(u.with_seq(seq)));
        }
        let task = forward(rx, 0, None, out, |u| async move {
            Some(Event::Config(u.config.for_role(Role::User)))
        });
        task.await.unwrap();
        assert!(matches!(orx.recv().await, Some(Event::Error(m)) if m == LAGGED));
        assert!(orx.recv().await.is_none());
    }

    /// #631: commits and hash upgrades racing end with the subscriber on running.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_commits_broadcast_in_swap_order() {
        // 40 broadcasts at most: a capacity above that makes lag impossible (#976).
        let store = ConfigStore::with_broadcast_capacity(
            Config {
                users: vec![user("a")],
                ..Config::default()
            },
            None,
            64,
        );
        let (out, mut rx) = mpsc::channel(1024);
        let (first, task) = store.subscribe_config(Role::Watchdog, false, out).await;
        assert!(matches!(first, Event::Config(_)));
        let mut hs = Vec::new();
        for i in 0..20 {
            let s = store.clone();
            hs.push(tokio::spawn(async move {
                let t = format!("t{i}");
                s.open_transaction(&t, TransactionBase::Current)
                    .await
                    .unwrap();
                s.apply_op(
                    &t,
                    ConfigOp::User(nos_proto::UserOp::SetPassword {
                        name: format!("u{i}"),
                        password: "pw".into(),
                    }),
                )
                .await
                .unwrap();
                let _ = s.commit_transaction(&t, None).await;
            }));
            let s = store.clone();
            hs.push(tokio::spawn(async move {
                let cur = s.running_snapshot().await;
                if let Some(u) = cur.users.iter().find(|u| u.name == "a") {
                    let _ = s
                        .upgrade_password_hash("a", &u.password.clone(), format!("$argon2id$x{i}"))
                        .await;
                }
            }));
        }
        for h in hs {
            h.await.unwrap();
        }
        let last = store.running_snapshot().await.for_role(Role::Watchdog);
        // Every task is joined, so `last` is final: wait for the chain to reach
        // it. Users only grow (commits add, upgrades keep the count), so a
        // shrinking count would be out-of-order delivery.
        let mut len = 0;
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("timed out waiting for the final config")
                .expect("channel closed");
            let Event::Config(c) = ev else {
                panic!("unexpected event (lagged?)")
            };
            assert!(c.users.len() >= len, "out-of-order delivery");
            len = c.users.len();
            if c.users == last.users {
                break;
            }
        }
        task.abort();
    }

    /// #631: a subscriber's initial snapshot plus later events has no
    /// duplicate or gap, however commits interleave with the subscribe.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn subscribe_races_commits_without_gap_or_duplicate() {
        let store = ConfigStore::new(Config::default(), None);
        let writer = {
            let s = store.clone();
            tokio::spawn(async move {
                for i in 0..12 {
                    // < BROADCAST_CAPACITY: no lag
                    s.open_transaction("w", TransactionBase::Current)
                        .await
                        .unwrap();
                    s.set_transaction_path(
                        "w",
                        &segs("hostname"),
                        Some(&format!("\"h{i}\"")),
                        None,
                        None,
                    )
                    .await
                    .unwrap();
                    s.commit_transaction("w", None).await.unwrap();
                }
            })
        };
        let mut subs = Vec::new();
        for _ in 0..20 {
            let (out, rx) = mpsc::channel(1024);
            let (first, task) = store.subscribe_config(Role::Watchdog, false, out).await;
            subs.push((first, rx, task));
            tokio::task::yield_now().await;
        }
        writer.await.unwrap();
        let n = |c: &Config| {
            let d: String = c.hostname.chars().filter(char::is_ascii_digit).collect();
            if d.is_empty() {
                0
            } else {
                d.parse::<i32>().unwrap() + 1
            }
        };
        for (first, mut rx, task) in subs {
            let Event::Config(c) = first else { panic!() };
            let mut cur = n(&c);
            while cur < 12 {
                let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                    .await
                    .expect("timed out waiting for the final config")
                    .expect("channel closed");
                let Event::Config(c) = ev else {
                    panic!("lagged?")
                };
                assert_eq!(n(&c), cur + 1, "gap or duplicate");
                cur += 1;
            }
            assert_eq!(cur, 12);
            assert!(rx.try_recv().is_err(), "update past the last commit");
            task.abort();
        }
    }

    /// #631: two commits that each empty the users never both pass the check.
    #[tokio::test]
    async fn racing_commits_cannot_empty_the_users() {
        let store = ConfigStore::new(
            Config {
                users: vec![user("a")],
                ..Config::default()
            },
            None,
        );
        for i in 0..2 {
            let t = format!("t{i}");
            store
                .open_transaction(&t, TransactionBase::Current)
                .await
                .unwrap();
            store
                .apply_op(
                    &t,
                    ConfigOp::User(nos_proto::UserOp::Delete { name: "a".into() }),
                )
                .await
                .unwrap();
        }
        let (a, b) = tokio::join!(
            store.commit_transaction("t0", None),
            store.commit_transaction("t1", None)
        );
        assert!(a.is_err() && b.is_err(), "emptying users is refused");
        assert_eq!(store.running_snapshot().await.users.len(), 1);
    }

    fn instance(name: &str, asn: u32) -> BgpInstance {
        BgpInstance {
            name: name.to_string(),
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            asn,
            peer_groups: Vec::new(),
            peers: Vec::new(),
            cluster_id: None,
            maximum_paths: None,
            maximum_paths_weighted: false,
            confederation: nos_proto::BgpConfederation::default(),
            mac_mobility: nos_proto::BgpMacMobility::default(),
            rpki_caches: Vec::new(),
            bmp_stations: Vec::new(),
            aggregates: Vec::new(),
            graceful_restart: nos_proto::BgpGracefulRestart::default(),
            routing_table: None,
            redistribute_policy: None,
            listen_ranges: Vec::new(),
            listen_limit: None,
            listen_idle: None,
            interface_peers: Vec::new(),
            link_state_sources: Vec::new(),
            link_state_as: None,
        }
    }

    fn set_asn_op(name: &str, asn: u32) -> ConfigOp {
        ConfigOp::BgpInstance(BgpInstanceOp::SetAsn {
            name: name.to_string(),
            asn,
        })
    }

    fn ensure_op(name: &str) -> ConfigOp {
        ConfigOp::BgpInstance(BgpInstanceOp::Ensure {
            name: name.to_string(),
        })
    }

    fn ensure_routing_table_op(name: &str) -> ConfigOp {
        ConfigOp::RoutingTable(nos_proto::RoutingTableOp::Ensure {
            name: name.to_string(),
        })
    }

    fn set_routing_table_bgp_instance_op(name: &str, bgp_instance: &str) -> ConfigOp {
        ConfigOp::RoutingTable(nos_proto::RoutingTableOp::SetBgpInstance {
            name: name.to_string(),
            bgp_instance: bgp_instance.to_string(),
        })
    }

    fn set_routing_table_static_routing_instance_op(name: &str, sri: &str) -> ConfigOp {
        ConfigOp::RoutingTable(nos_proto::RoutingTableOp::SetStaticRoutingInstance {
            name: name.to_string(),
            static_routing_instance: sri.to_string(),
        })
    }

    fn ensure_static_routing_instance_op(name: &str) -> ConfigOp {
        ConfigOp::StaticRoutingInstance(nos_proto::StaticRoutingInstanceOp::Ensure {
            name: name.to_string(),
        })
    }

    fn segs(p: &str) -> Vec<String> {
        p.split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    }

    #[tokio::test]
    async fn set_transaction_path_threads_the_list_position() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Blank)
            .await
            .unwrap();
        let put = |name: &'static str, pos: Option<ListPosition>| {
            let store = store.clone();
            async move {
                let body = serde_json::to_string(&instance(name, 1)).unwrap();
                store
                    .set_transaction_path(
                        "t",
                        &segs(&format!("bgp-instance/{name}")),
                        Some(&body),
                        None,
                        pos,
                    )
                    .await
            }
        };
        put("a", None).await.unwrap();
        put("b", None).await.unwrap();
        put("c", Some(ListPosition::First)).await.unwrap();
        let snap = put("a", Some(ListPosition::After("b".into())))
            .await
            .unwrap();
        let order: Vec<_> = snap
            .config
            .bgp_instances
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        assert_eq!(order, ["c", "b", "a"]);
        // An unknown anchor is refused and changes nothing.
        assert!(put("a", Some(ListPosition::Before("zz".into())))
            .await
            .is_err());
        // A position without a value is refused.
        let err = store
            .set_transaction_path(
                "t",
                &segs("bgp-instance/a"),
                None,
                None,
                Some(ListPosition::Last),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("needs a value"), "{err}");
        let snap = store.get_transaction("t").await.unwrap();
        assert_eq!(snap.config.bgp_instances.len(), 3);
    }

    #[tokio::test]
    async fn set_transaction_path_sets_subsection_and_marks_dirty() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Blank)
            .await
            .unwrap();
        let body = serde_json::to_string(&instance("r1", 65000)).unwrap();
        let snap = store
            .set_transaction_path("t", &segs("bgp-instance/r1"), Some(&body), None, None)
            .await
            .unwrap();
        assert!(snap.dirty);
        assert_eq!(snap.config.bgp_instances.len(), 1);

        let snap = store
            .set_transaction_path("t", &segs("hostname"), Some("\"rest-host\""), None, None)
            .await
            .unwrap();
        assert_eq!(snap.config.hostname, "rest-host");

        let snap = store
            .set_transaction_path("t", &segs("bgp-instance/r1"), None, None, None)
            .await
            .unwrap();
        assert_eq!(snap.config.bgp_instances, [] as [nos_proto::BgpInstance; 0]);
        assert_eq!(
            store.running_snapshot().await.bgp_instances,
            [] as [nos_proto::BgpInstance; 0]
        );
    }

    #[tokio::test]
    async fn set_transaction_path_whole_config_and_failures_leave_it_untouched() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Blank)
            .await
            .unwrap();
        let whole = Config {
            hostname: "whole".to_string(),
            bgp_instances: vec![instance("r1", 1)],
            ..Default::default()
        };
        store
            .set_transaction_path(
                "t",
                &[],
                Some(&serde_json::to_string(&whole).unwrap()),
                None,
                None,
            )
            .await
            .unwrap();

        // Type mismatch: rejected, transaction unchanged.
        assert!(store
            .set_transaction_path("t", &segs("hostname"), Some("42"), None, None)
            .await
            .is_err());
        // Unknown path / unknown transaction.
        assert!(store
            .set_transaction_path("t", &segs("nope"), Some("1"), None, None)
            .await
            .is_err());
        assert!(store
            .set_transaction_path("missing", &[], Some("{}"), None, None)
            .await
            .is_err());
        assert_eq!(store.get_transaction("t").await.unwrap().config, whole);
    }

    #[tokio::test]
    async fn new_derives_routing_table_refs_from_initial_config() {
        let store = ConfigStore::new(
            Config {
                bgp_instances: vec![instance("r1", 65000)],
                routing_tables: vec![nos_proto::RoutingTable {
                    segment_routing: nos_proto::schema::TableSegmentRouting::default(),
                    srv6_locators: Vec::new(),
                    import_routes: Vec::new(),
                    multicast_routing: nos_proto::MulticastRouting::default(),
                    description: None,
                    rest_api: None,
                    ssh_server: None,
                    gnmi_api: None,
                    evpn: nos_proto::RoutingTableEvpn::default(),
                    vpn: nos_proto::RoutingTableVpn::default(),
                    distance: nos_proto::RoutingTableDistance::default(),
                    ospfv3_instances: Vec::new(),
                    name: "rt1".to_string(),
                    bgp_instance: Some("r1".to_string()),
                    ospf_instance: None,
                    isis_instance: None,
                    static_routing_instance: None,
                    redistribute: Vec::new(),
                }],
                ..Default::default()
            },
            None,
        );
        let running = store.running_snapshot().await;
        assert_eq!(
            running.bgp_instances[0].routing_table.as_deref(),
            Some("rt1")
        );
    }

    #[tokio::test]
    async fn open_blank_starts_empty_even_if_running_is_not() {
        let store = ConfigStore::new(
            Config {
                bgp_instances: vec![instance("default", 65000)],
                ..Default::default()
            },
            None,
        );
        let snap = store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        assert_eq!(snap.config.bgp_instances, [] as [nos_proto::BgpInstance; 0]);
        assert!(!snap.dirty);
        assert!(!snap.resumed);
    }

    #[tokio::test]
    async fn open_current_clones_running() {
        let store = ConfigStore::new(
            Config {
                bgp_instances: vec![instance("default", 65000)],
                ..Default::default()
            },
            None,
        );
        let snap = store
            .open_transaction("t1", TransactionBase::Current)
            .await
            .unwrap();
        assert_eq!(snap.config.bgp_instances.len(), 1);
        assert!(!snap.resumed);
    }

    #[tokio::test]
    async fn reopen_resumes_existing_transaction_and_ignores_base() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store.apply_op("t1", ensure_op("r1")).await.unwrap();

        let snap = store
            .open_transaction("t1", TransactionBase::Current)
            .await
            .unwrap();
        assert!(snap.resumed);
        assert!(snap.dirty);
        assert_eq!(snap.config.bgp_instances.len(), 1);
        assert_eq!(snap.config.bgp_instances[0].name, "r1");
    }

    #[tokio::test]
    async fn apply_op_updates_transaction_leaves_running_unchanged() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        let snap = store.apply_op("t1", ensure_op("r1")).await.unwrap();
        assert_eq!(snap.config.bgp_instances.len(), 1);
        assert_eq!(
            store.running_snapshot().await.bgp_instances,
            [] as [nos_proto::BgpInstance; 0]
        );
    }

    #[tokio::test]
    async fn apply_op_missing_transaction_returns_error() {
        let store = ConfigStore::new(Config::default(), None);
        let err = store
            .apply_op("missing", ensure_op("r1"))
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::TransactionNotFound(n) if n == "missing"));
    }

    #[tokio::test]
    async fn unsaved_tracks_every_running_change_until_saved() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(Config::default(), Some(dir.path().join("c.yaml")));
        assert!(!store.unsaved());
        commit_password(&store, "t1", "alice", "one").await;
        assert!(store.unsaved());
        let (out, mut rx) = mpsc::channel(8);
        let _task = store.subscribe_unsaved(out);
        assert!(matches!(
            rx.recv().await,
            Some(Event::SaveStatus { unsaved: true })
        ));
        store.save_to_disk().await.unwrap();
        assert!(!store.unsaved());
        assert!(matches!(
            rx.recv().await,
            Some(Event::SaveStatus { unsaved: false })
        ));
        let old = store.running_snapshot().await.users[0].password.clone();
        store
            .upgrade_password_hash("alice", &old, nos_password::hash("one"))
            .await
            .unwrap();
        assert!(store.unsaved(), "rehash counts");
        store.save_to_disk().await.unwrap();
        store.set_ssh_host_key("A".repeat(43) + "=").await.unwrap();
        assert!(store.unsaved(), "host key counts");
        store.save_to_disk().await.unwrap();
        assert!(!store.unsaved());
        // A failed save leaves it unsaved.
        let bad = ConfigStore::new(Config::default(), None);
        commit_password(&bad, "t1", "alice", "one").await;
        assert!(bad.save_to_disk().await.is_err());
        assert!(bad.unsaved());
    }

    fn ztp_file(host: &str, with_user: bool) -> Config {
        let mut c = Config {
            hostname: host.into(),
            ..Config::default()
        };
        if with_user {
            c.users.push(nos_proto::User {
                name: "ops".into(),
                password: "pw".into(),
                role: nos_proto::UserRole::Admin,
            });
        }
        c
    }

    /// #1841: `ztp_apply` works once at factory default (replaces, hashes, saves),
    /// then never again; before that it refuses a file with no user.
    #[tokio::test]
    async fn ztp_apply_only_at_factory_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        // Not marked factory default: refused.
        let store = ConfigStore::new(Config::default(), Some(path.clone()));
        assert!(!store.factory_default());
        let e = store.ztp_apply(ztp_file("z", true)).await.unwrap_err();
        assert!(e.to_string().starts_with("validation failed"), "{e}");
        assert!(!path.exists());

        store.set_factory_default();
        assert!(store.factory_default());
        // No user in the file: refused, still factory default, nothing saved.
        assert!(store.ztp_apply(ztp_file("z", false)).await.is_err());
        assert!(store.factory_default() && !path.exists());
        // A good file: applied, hashed, saved; the flag is off.
        store.ztp_apply(ztp_file("z", true)).await.unwrap();
        let running = store.running_snapshot().await;
        assert_eq!(running.hostname, "z");
        assert!(running.users[0].password.starts_with("$argon2id$"));
        assert!(!store.factory_default() && !store.unsaved());
        let saved: Config = serde_norway::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.hostname, "z");
        // A second apply is refused.
        assert!(store.ztp_apply(ztp_file("y", true)).await.is_err());
        assert_eq!(store.running_snapshot().await.hostname, "z");
    }

    /// Any commit ends factory default.
    #[tokio::test]
    async fn a_commit_clears_factory_default() {
        let store = ConfigStore::new(Config::default(), None);
        store.set_factory_default();
        commit_password(&store, "t1", "alice", "one").await;
        assert!(!store.factory_default());
        assert!(store.ztp_apply(ztp_file("z", true)).await.is_err());
    }

    #[tokio::test]
    async fn commit_valid_transaction_updates_running_and_removes_transaction() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store.apply_op("t1", ensure_op("r1")).await.unwrap();
        store.apply_op("t1", set_asn_op("r1", 65000)).await.unwrap();

        store.commit_transaction("t1", None).await.unwrap();

        let running = store.running_snapshot().await;
        assert_eq!(running.bgp_instances.len(), 1);
        assert_eq!(running.bgp_instances[0].name, "r1");
        assert!(matches!(
            store.get_transaction("t1").await,
            Err(ConfigError::TransactionNotFound(_))
        ));
    }

    #[tokio::test]
    async fn commit_invalid_transaction_leaves_running_unchanged_and_keeps_transaction_alive() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        // ASN 0 is invalid, and Ensure leaves asn at the placeholder 0.
        store.apply_op("t1", ensure_op("bad")).await.unwrap();

        assert!(store.commit_transaction("t1", None).await.is_err());
        assert_eq!(
            store.running_snapshot().await.bgp_instances,
            [] as [nos_proto::BgpInstance; 0]
        );

        // The transaction must still be there, editable, for a retry.
        let snap = store.get_transaction("t1").await.unwrap();
        assert_eq!(snap.config.bgp_instances.len(), 1);
    }

    #[tokio::test]
    async fn commit_rejects_names_colliding_after_normalization() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        for n in ["vrf-a", "vrf_a"] {
            store.apply_op("t1", ensure_op(n)).await.unwrap();
            store.apply_op("t1", set_asn_op(n, 65000)).await.unwrap();
        }
        let err = store.commit_transaction("t1", None).await.unwrap_err();
        assert!(err.to_string().contains("collides with"), "{err}");
        assert_eq!(
            store.running_snapshot().await.bgp_instances,
            [] as [nos_proto::BgpInstance; 0]
        );
    }

    fn store_with_r1() -> ConfigStore {
        ConfigStore::new(
            Config {
                bgp_instances: vec![instance("r1", 65000)],
                ..Default::default()
            },
            None,
        )
    }

    async fn open_current(store: &ConfigStore, names: &[&str]) {
        for n in names {
            store
                .open_transaction(n, TransactionBase::Current)
                .await
                .unwrap();
        }
    }

    /// #1034: the lost update. b adds r2 and commits; a, opened earlier,
    /// changes r1 only and keeps r2 on commit, with exactly two broadcasts.
    #[tokio::test]
    async fn commit_rebases_onto_concurrent_commit() {
        let store = store_with_r1();
        let mut rx = store.0.tx.subscribe();
        open_current(&store, &["a", "b"]).await;
        store.apply_op("b", ensure_op("r2")).await.unwrap();
        store.apply_op("b", set_asn_op("r2", 65002)).await.unwrap();
        assert_eq!(store.commit_transaction("b", None).await.unwrap().len(), 0);
        store.apply_op("a", set_asn_op("r1", 65001)).await.unwrap();
        let warnings = store.commit_transaction("a", None).await.unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("merged with changes")),
            "{warnings:?}"
        );
        let running = store.running_snapshot().await;
        let asns: Vec<_> = running
            .bgp_instances
            .iter()
            .map(|i| (i.name.as_str(), i.asn))
            .collect();
        assert_eq!(asns, [("r1", 65001), ("r2", 65002)]);
        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(first.config.bgp_instances.len(), 2);
        assert_eq!(second.config.bgp_instances[0].asn, 65001);
        assert!(rx.try_recv().is_err());
        assert!(store.unsaved());
    }

    #[tokio::test]
    async fn commit_conflict_is_stale_base_and_keeps_the_transaction() {
        let store = store_with_r1();
        open_current(&store, &["a", "b"]).await;
        store.apply_op("b", set_asn_op("r1", 65001)).await.unwrap();
        store.commit_transaction("b", None).await.unwrap();
        store.apply_op("a", set_asn_op("r1", 65002)).await.unwrap();
        let err = store.commit_transaction("a", None).await.unwrap_err();
        assert!(matches!(err, ConfigError::StaleBase { .. }), "{err}");
        assert!(err.to_string().starts_with("precondition failed"), "{err}");
        assert_eq!(store.running_snapshot().await.bgp_instances[0].asn, 65001);
        // Intact; resolved by re-applying on a fresh transaction.
        assert!(store.get_transaction("a").await.is_ok());
        store.discard_transaction("a", None).await.unwrap();
        open_current(&store, &["a"]).await;
        store.apply_op("a", set_asn_op("r1", 65002)).await.unwrap();
        store.commit_transaction("a", None).await.unwrap();
        assert_eq!(store.running_snapshot().await.bgp_instances[0].asn, 65002);
    }

    #[tokio::test]
    async fn commit_remove_vs_modify_conflicts() {
        let store = store_with_r1();
        open_current(&store, &["a", "b"]).await;
        store
            .set_transaction_path("b", &segs("bgp-instance/r1"), None, None, None)
            .await
            .unwrap();
        store.commit_transaction("b", None).await.unwrap();
        store.apply_op("a", set_asn_op("r1", 65002)).await.unwrap();
        assert!(matches!(
            store.commit_transaction("a", None).await,
            Err(ConfigError::StaleBase { .. })
        ));
        assert_eq!(store.running_snapshot().await.bgp_instances.len(), 0);
    }

    /// a binds a table to r1 while b removes r1: no textual conflict, but the
    /// merge result dangles, so it is refused (422) and a stays open.
    #[tokio::test]
    async fn commit_merged_invalid_is_refused_and_keeps_the_transaction() {
        let store = store_with_r1();
        open_current(&store, &["a", "b"]).await;
        store
            .set_transaction_path("b", &segs("bgp-instance/r1"), None, None, None)
            .await
            .unwrap();
        store.commit_transaction("b", None).await.unwrap();
        store
            .apply_op("a", ensure_routing_table_op("rt1"))
            .await
            .unwrap();
        store
            .apply_op("a", set_routing_table_bgp_instance_op("rt1", "r1"))
            .await
            .unwrap();
        let err = store.commit_transaction("a", None).await.unwrap_err();
        assert!(matches!(err, ConfigError::MergedInvalid(_)), "{err}");
        assert!(
            err.to_string()
                .starts_with("validation failed: after merging concurrent changes"),
            "{err}"
        );
        assert!(store.get_transaction("a").await.is_ok());
        assert_eq!(store.running_snapshot().await.routing_tables.len(), 0);
    }

    #[tokio::test]
    async fn blank_transaction_commits_wholesale_after_an_intervening_commit() {
        let store = store_with_r1();
        store
            .open_transaction("w", TransactionBase::Blank)
            .await
            .unwrap();
        store.apply_op("w", ensure_op("only")).await.unwrap();
        store
            .apply_op("w", set_asn_op("only", 65009))
            .await
            .unwrap();
        open_current(&store, &["b"]).await;
        store.apply_op("b", set_asn_op("r1", 65001)).await.unwrap();
        store.commit_transaction("b", None).await.unwrap();
        let warnings = store.commit_transaction("w", None).await.unwrap();
        assert_eq!(warnings.len(), 0);
        let running = store.running_snapshot().await;
        assert_eq!(running.bgp_instances.len(), 1);
        assert_eq!(running.bgp_instances[0].name, "only");
    }

    #[tokio::test]
    async fn unchanged_running_commits_without_the_merge_warning() {
        let store = store_with_r1();
        open_current(&store, &["a"]).await;
        store.apply_op("a", set_asn_op("r1", 65001)).await.unwrap();
        assert_eq!(store.commit_transaction("a", None).await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn no_users_left_is_checked_on_the_merged_config() {
        let store = ConfigStore::new(Config::default(), None);
        commit_password(&store, "seed", "root", "pw").await;
        open_current(&store, &["a", "b"]).await;
        store.apply_op("b", ensure_op("r1")).await.unwrap();
        store.apply_op("b", set_asn_op("r1", 1)).await.unwrap();
        store.commit_transaction("b", None).await.unwrap();
        store
            .set_transaction_path("a", &segs("user/root"), None, None, None)
            .await
            .unwrap();
        assert!(matches!(
            store.commit_transaction("a", None).await,
            Err(ConfigError::NoUsersLeft)
        ));
        assert_eq!(store.running_snapshot().await.users.len(), 1);
    }

    /// A hash upgrade between open and commit is neither a conflict nor lost,
    /// whether the transaction left the user alone or re-set the same password.
    #[tokio::test]
    async fn hash_upgrade_between_open_and_commit_neither_conflicts_nor_is_lost() {
        let store = ConfigStore::new(Config::default(), None);
        commit_password(&store, "seed", "root", "pw").await;
        open_current(&store, &["untouched", "reset"]).await;
        store
            .apply_op("reset", set_password_op("root", "pw"))
            .await
            .unwrap();
        store.apply_op("untouched", ensure_op("r1")).await.unwrap();
        store
            .apply_op("untouched", set_asn_op("r1", 1))
            .await
            .unwrap();
        store.apply_op("reset", ensure_op("r2")).await.unwrap();
        store.apply_op("reset", set_asn_op("r2", 2)).await.unwrap();
        let old = store.running_snapshot().await.users[0].password.clone();
        let new = nos_password::hash("pw");
        assert_ne!(old, new);
        store
            .upgrade_password_hash("root", &old, new.clone())
            .await
            .unwrap();
        store.commit_transaction("untouched", None).await.unwrap();
        assert_eq!(store.running_snapshot().await.users[0].password, new);
        store.commit_transaction("reset", None).await.unwrap();
        let running = store.running_snapshot().await;
        assert_eq!(running.users[0].password, new);
        assert_eq!(running.bgp_instances.len(), 2);
    }

    #[tokio::test]
    async fn commit_missing_transaction_returns_error() {
        let store = ConfigStore::new(Config::default(), None);
        assert!(matches!(
            store.commit_transaction("missing", None).await,
            Err(ConfigError::TransactionNotFound(_))
        ));
    }

    #[tokio::test]
    async fn diff_transaction_reports_changes_against_running() {
        let store = ConfigStore::new(
            Config {
                bgp_instances: vec![instance("r1", 65000)],
                ..Default::default()
            },
            None,
        );
        store
            .open_transaction("t1", TransactionBase::Current)
            .await
            .unwrap();
        store.apply_op("t1", set_asn_op("r1", 65001)).await.unwrap();

        let diff = store.diff_transaction("t1").await.unwrap();
        assert_eq!(diff.bgp_instances.len(), 1);
        assert_eq!(diff.bgp_instances[0].header, "bgp instance r1");
    }

    #[tokio::test]
    async fn diff_transaction_missing_transaction_returns_error() {
        let store = ConfigStore::new(Config::default(), None);
        assert!(matches!(
            store.diff_transaction("missing").await,
            Err(ConfigError::TransactionNotFound(_))
        ));
    }

    #[tokio::test]
    async fn discard_removes_transaction_without_touching_running() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store.apply_op("t1", ensure_op("r1")).await.unwrap();

        store.discard_transaction("t1", None).await.unwrap();

        assert!(matches!(
            store.get_transaction("t1").await,
            Err(ConfigError::TransactionNotFound(_))
        ));
        assert_eq!(
            store.running_snapshot().await.bgp_instances,
            [] as [nos_proto::BgpInstance; 0]
        );
    }

    #[tokio::test]
    async fn generation_counts_edits_and_a_stale_if_match_is_refused_untouched() {
        let store = ConfigStore::new(Config::default(), None);
        assert_eq!(
            store
                .open_transaction("t", TransactionBase::Blank)
                .await
                .unwrap()
                .generation,
            0
        );
        assert_eq!(
            store
                .apply_op("t", ensure_op("r1"))
                .await
                .unwrap()
                .generation,
            1
        );
        // A matching precondition passes and bumps; `None` is unconditional.
        let snap = store
            .set_transaction_path("t", &segs("hostname"), Some("\"h1\""), Some(vec![1]), None)
            .await
            .unwrap();
        assert_eq!(snap.generation, 2);
        let snap = store
            .set_transaction_path("t", &segs("hostname"), Some("\"h2\""), None, None)
            .await
            .unwrap();
        assert_eq!(snap.generation, 3);

        // Stale: refused, nothing changed, the transaction stays.
        let stale = Some(vec![2]);
        assert!(matches!(
            store
                .set_transaction_path("t", &segs("hostname"), Some("\"h3\""), stale.clone(), None)
                .await,
            Err(ConfigError::PreconditionFailed { ref expected, actual: 3 }) if expected == &[2]
        ));
        // An empty list never matches (a list with the current entry does: see discard below).
        assert!(matches!(
            store.commit_transaction("t", Some(vec![])).await,
            Err(ConfigError::PreconditionFailed { .. })
        ));
        assert!(matches!(
            store.commit_transaction("t", stale.clone()).await,
            Err(ConfigError::PreconditionFailed { .. })
        ));
        assert!(matches!(
            store.discard_transaction("t", stale).await,
            Err(ConfigError::PreconditionFailed { .. })
        ));
        let snap = store.get_transaction("t").await.unwrap();
        assert_eq!((snap.generation, snap.config.hostname.as_str()), (3, "h2"));
        assert_eq!(
            store.running_snapshot().await.bgp_instances,
            [] as [nos_proto::BgpInstance; 0]
        );

        // Current: discard goes through.
        store
            .discard_transaction("t", Some(vec![2, 3]))
            .await
            .unwrap();
        assert!(matches!(
            store.get_transaction("t").await,
            Err(ConfigError::TransactionNotFound(_))
        ));
    }

    #[tokio::test]
    async fn discard_missing_transaction_returns_error() {
        let store = ConfigStore::new(Config::default(), None);
        assert!(matches!(
            store.discard_transaction("missing", None).await,
            Err(ConfigError::TransactionNotFound(_))
        ));
    }

    #[tokio::test]
    async fn commit_refuses_a_malformed_syslog_trust_anchor() {
        use nos_proto::{LoggingOp, SyslogTransport};
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        let name = || "c1".to_string();
        for op in [
            LoggingOp::EnsureSyslog { name: name() },
            LoggingOp::SetSyslogAddress {
                name: name(),
                address: "192.0.2.9".parse().unwrap(),
            },
            LoggingOp::SetSyslogTransport {
                name: name(),
                transport: SyslogTransport::Tls,
            },
            LoggingOp::SetSyslogTlsTrustAnchor {
                name: name(),
                pem: Some("not a certificate".into()),
            },
        ] {
            store.apply_op("t1", ConfigOp::Logging(op)).await.unwrap();
        }
        let err = store.commit_transaction("t1", None).await.unwrap_err();
        assert!(
            matches!(err, ConfigError::SyslogTrustAnchor { .. }),
            "{err}"
        );
    }

    #[test]
    fn rpki_cache_tls_must_parse() {
        let run = |anchor: Option<&str>, name: &str| {
            let c = Config {
                bgp_instances: vec![nos_proto::BgpInstance {
                    name: "r1".into(),
                    rpki_caches: vec![nos_proto::RpkiCache {
                        tls: Some(nos_proto::RpkiTls {
                            trust_anchor: anchor.map(Into::into),
                            fingerprint: None,
                            server_name: Some(name.into()),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            };
            check_trust_anchors(&c)
        };
        for (anchor, name, ok) in [
            (None, "cache.example", true),
            (None, "not a name", false),
            (Some("not a certificate"), "cache.example", false),
        ] {
            let r = run(anchor, name);
            assert_eq!(r.is_ok(), ok, "{anchor:?} {name}");
            assert!(ok || matches!(r, Err(ConfigError::RpkiCacheTls { .. })));
        }
    }

    #[test]
    fn timezone_must_be_in_the_zone_database() {
        let mut c = Config::default();
        for ok in ["UTC", "Europe/Paris", "Asia/Kolkata", "America/St_Johns"] {
            c.timezone = ok.into();
            validate_config(&c).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        c.timezone = "Mars/Olympus".into();
        assert!(matches!(
            validate_config(&c),
            Err(ConfigError::UnknownTimezone(_))
        ));
    }

    /// `ConfigOp` cannot construct two `BgpInstance`s with the same name
    /// through the public op API (`Ensure` is idempotent per name), so this
    /// seeds the duplicate directly into the transaction map (test-only
    /// access via `super::*`) to confirm `garde` validation genuinely still
    /// runs at commit regardless of how the transaction's `Config` was
    /// populated.
    #[tokio::test]
    async fn commit_duplicate_names_returns_error() {
        let store = ConfigStore::new(Config::default(), None);
        let bad_config = Config {
            bgp_instances: vec![instance("vrf-a", 65001), instance("vrf-a", 65002)],
            ..Default::default()
        };
        store.0.transactions.lock().await.insert(
            "t1".to_string(),
            Transaction {
                config: Arc::new(bad_config),
                base: None,
                dirty: true,
                generation: 0,
                last_used: Instant::now(),
            },
        );

        assert!(store.commit_transaction("t1", None).await.is_err());
        assert_eq!(
            store.running_snapshot().await.bgp_instances,
            [] as [nos_proto::BgpInstance; 0]
        );
    }

    #[tokio::test]
    async fn routing_table_with_both_associations_round_trips_through_commit() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store.apply_op("t1", ensure_op("r1")).await.unwrap();
        store.apply_op("t1", set_asn_op("r1", 65000)).await.unwrap();
        store
            .apply_op("t1", ensure_static_routing_instance_op("sri1"))
            .await
            .unwrap();
        store
            .apply_op("t1", ensure_routing_table_op("rt1"))
            .await
            .unwrap();
        store
            .apply_op("t1", set_routing_table_bgp_instance_op("rt1", "r1"))
            .await
            .unwrap();
        store
            .apply_op(
                "t1",
                set_routing_table_static_routing_instance_op("rt1", "sri1"),
            )
            .await
            .unwrap();

        store.commit_transaction("t1", None).await.unwrap();

        let running = store.running_snapshot().await;
        assert_eq!(running.routing_tables.len(), 1);
        assert_eq!(
            running.routing_tables[0].bgp_instance.as_deref(),
            Some("r1")
        );
        assert_eq!(
            running.bgp_instances[0].routing_table.as_deref(),
            Some("rt1"),
            "commit must derive the reflexive BgpInstance.routing_table reference"
        );
        assert_eq!(
            running.routing_tables[0].static_routing_instance.as_deref(),
            Some("sri1")
        );
    }

    #[tokio::test]
    async fn commit_fails_when_routing_table_references_missing_bgp_instance() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store
            .apply_op("t1", ensure_routing_table_op("rt1"))
            .await
            .unwrap();
        store
            .apply_op(
                "t1",
                set_routing_table_bgp_instance_op("rt1", "does-not-exist"),
            )
            .await
            .unwrap();

        assert!(store.commit_transaction("t1", None).await.is_err());
        assert_eq!(
            store.running_snapshot().await.routing_tables,
            [] as [nos_proto::RoutingTable; 0]
        );
    }

    #[tokio::test]
    async fn commit_fails_when_two_routing_tables_claim_same_bgp_instance() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store.apply_op("t1", ensure_op("r1")).await.unwrap();
        store
            .apply_op("t1", ensure_routing_table_op("rt1"))
            .await
            .unwrap();
        store
            .apply_op("t1", ensure_routing_table_op("rt2"))
            .await
            .unwrap();
        store
            .apply_op("t1", set_routing_table_bgp_instance_op("rt1", "r1"))
            .await
            .unwrap();
        store
            .apply_op("t1", set_routing_table_bgp_instance_op("rt2", "r1"))
            .await
            .unwrap();

        assert!(store.commit_transaction("t1", None).await.is_err());
        assert_eq!(
            store.running_snapshot().await.routing_tables,
            [] as [nos_proto::RoutingTable; 0]
        );
    }

    #[tokio::test]
    async fn commit_fails_when_two_routing_tables_claim_same_static_routing_instance() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store
            .apply_op("t1", ensure_static_routing_instance_op("sri1"))
            .await
            .unwrap();
        store
            .apply_op("t1", ensure_routing_table_op("rt1"))
            .await
            .unwrap();
        store
            .apply_op("t1", ensure_routing_table_op("rt2"))
            .await
            .unwrap();
        store
            .apply_op(
                "t1",
                set_routing_table_static_routing_instance_op("rt1", "sri1"),
            )
            .await
            .unwrap();
        store
            .apply_op(
                "t1",
                set_routing_table_static_routing_instance_op("rt2", "sri1"),
            )
            .await
            .unwrap();

        assert!(store.commit_transaction("t1", None).await.is_err());
        assert_eq!(
            store.running_snapshot().await.routing_tables,
            [] as [nos_proto::RoutingTable; 0]
        );
    }

    #[tokio::test]
    async fn static_routing_instance_with_route_round_trips_through_commit() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t1", TransactionBase::Blank)
            .await
            .unwrap();
        store
            .apply_op("t1", ensure_static_routing_instance_op("sri1"))
            .await
            .unwrap();
        store
            .apply_op(
                "t1",
                ConfigOp::StaticRoute(nos_proto::StaticRouteOp::Set {
                    instance: "sri1".to_string(),
                    subnet: "10.0.0.0/24".parse().unwrap(),
                    gateway: "10.0.0.1".parse().unwrap(),
                }),
            )
            .await
            .unwrap();

        store.commit_transaction("t1", None).await.unwrap();

        let running = store.running_snapshot().await;
        assert_eq!(running.static_routing_instances.len(), 1);
        assert_eq!(running.static_routing_instances[0].routes.len(), 1);
    }

    fn set_password_op(name: &str, password: &str) -> ConfigOp {
        ConfigOp::User(nos_proto::UserOp::SetPassword {
            name: name.to_string(),
            password: password.to_string(),
        })
    }

    async fn commit_password(store: &ConfigStore, tx: &str, name: &str, password: &str) {
        store
            .open_transaction(tx, TransactionBase::Current)
            .await
            .unwrap();
        store
            .apply_op(tx, set_password_op(name, password))
            .await
            .unwrap();
        store.commit_transaction(tx, None).await.unwrap();
    }

    #[tokio::test]
    async fn clear_password_is_hashed_and_resetting_the_same_one_is_no_diff() {
        let store = ConfigStore::new(Config::default(), None);
        commit_password(&store, "t1", "alice", "hunter2").await;
        let hash = store.running_snapshot().await.users[0].password.clone();
        assert!(nos_password::verify("hunter2", &hash));

        // Same clear password again: hash untouched, so the transaction diff is empty.
        store
            .open_transaction("t2", TransactionBase::Current)
            .await
            .unwrap();
        let snap = store
            .apply_op("t2", set_password_op("alice", "hunter2"))
            .await
            .unwrap();
        assert_eq!(snap.config.users[0].password, hash);
        assert!(store.diff_transaction("t2").await.unwrap().is_empty());
        store.discard_transaction("t2", None).await.unwrap();

        // A different password does change it, and shows up as a (hidden) diff.
        store
            .open_transaction("t3", TransactionBase::Current)
            .await
            .unwrap();
        store
            .apply_op("t3", set_password_op("alice", "other"))
            .await
            .unwrap();
        let diff = store.diff_transaction("t3").await.unwrap();
        assert_eq!(diff.users.len(), 1);
        assert_ne!(
            store.get_transaction("t3").await.unwrap().config.users[0].password,
            hash
        );
    }

    #[tokio::test]
    async fn ssh_host_key_is_set_once_and_seen_only_by_sshd() {
        let store = ConfigStore::new(Config::default(), None);
        let seed = "A".repeat(43) + "=";
        for bad in ["", "short=", &"A".repeat(44), &("!".repeat(43) + "=")] {
            assert!(store.set_ssh_host_key(bad.into()).await.is_err(), "{bad}");
        }
        let mut rx = store.0.tx.subscribe();
        store.set_ssh_host_key(seed.clone()).await.unwrap();
        assert!(rx.try_recv().is_ok(), "broadcast like a commit");
        let second = "B".repeat(43) + "=";
        assert!(store.set_ssh_host_key(second).await.is_err());
        let running = store.running_snapshot().await;
        assert_eq!(running.key("ssh-host-key"), Some(seed.as_str()));
        assert!(running
            .for_role(nos_proto::Role::Sshd)
            .key("ssh-host-key")
            .is_some());
        assert!(running
            .for_role(nos_proto::Role::Bgpd)
            .key("ssh-host-key")
            .is_none());
    }

    #[tokio::test]
    async fn sshd_hears_about_its_key_on_an_admin_diff_subscription() {
        let store = ConfigStore::new(Config::default(), None);
        let (out, mut rx) = mpsc::channel(4);
        let (_initial, _task) = store
            .subscribe_diff(Role::Sshd, vec![DiffScope::Admin], out)
            .await;
        store.set_ssh_host_key("A".repeat(43) + "=").await.unwrap();
        let Some(Event::Diff(d)) = rx.recv().await else {
            panic!("no diff")
        };
        assert!(!d.is_empty());
    }

    #[tokio::test]
    async fn password_hash_upgrade_is_a_compare_and_swap_of_hashes() {
        let store = ConfigStore::new(Config::default(), None);
        commit_password(&store, "t1", "alice", "one").await;
        let old = store.running_snapshot().await.users[0].password.clone();
        let new = nos_password::hash("one");
        let mut rx = store.0.tx.subscribe();

        assert!(store
            .upgrade_password_hash("alice", "stale", new.clone())
            .await
            .is_err());
        assert!(store
            .upgrade_password_hash("alice", &old, "clear".into())
            .await
            .is_err());
        assert!(store
            .upgrade_password_hash("bob", &old, new.clone())
            .await
            .is_err());
        store
            .upgrade_password_hash("alice", &old, new.clone())
            .await
            .unwrap();
        assert_eq!(store.running_snapshot().await.users[0].password, new);
        assert_eq!(rx.recv().await.unwrap().config.users[0].password, new);
    }

    #[tokio::test]
    async fn reset_replaces_only_that_hash_saves_and_keeps_open_transactions_valid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let store = ConfigStore::new(Config::default(), Some(path.clone()));
        commit_password(&store, "t1", "admin", "old").await;
        commit_password(&store, "t2", "bob", "bobpw").await;
        open_current(&store, &["open"]).await;
        store.apply_op("open", ensure_op("r1")).await.unwrap();
        store
            .apply_op("open", set_asn_op("r1", 65001))
            .await
            .unwrap();
        let bob = store.running_snapshot().await.users[1].password.clone();

        assert!(store
            .reset_user_password("admin", "clear".into(), "online")
            .await
            .is_err());
        let new = nos_password::hash("new");
        store
            .reset_user_password("admin", new.clone(), "online")
            .await
            .unwrap();
        let users = store.running_snapshot().await.users.clone();
        assert_eq!(users[0].password, new);
        assert_eq!(users[1].password, bob);
        // Saved: a fresh load sees the new hash.
        assert_eq!(
            crate::persistence::load_or_default(&path).users[0].password,
            new
        );
        // The open transaction still commits, with no stale-base conflict.
        store.commit_transaction("open", None).await.unwrap();
        let running = store.running_snapshot().await;
        assert_eq!(running.users[0].password, new);
        assert_eq!(running.bgp_instances.len(), 1);
    }

    #[tokio::test]
    async fn reset_creates_a_missing_admin() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(Config::default(), Some(dir.path().join("config.yaml")));
        commit_password(&store, "t1", "bob", "bobpw").await;
        let h = nos_password::hash("x");
        store
            .reset_user_password("admin", h.clone(), "offline")
            .await
            .unwrap();
        let users = store.running_snapshot().await.users.clone();
        let admin = users.iter().find(|u| u.name == "admin").unwrap();
        assert_eq!(admin.password, h);
        assert_eq!(admin.role, nos_proto::UserRole::Admin);
    }

    #[tokio::test]
    async fn reverting_to_the_running_password_inside_a_transaction_is_no_diff() {
        let store = ConfigStore::new(Config::default(), None);
        commit_password(&store, "t1", "alice", "one").await;
        store
            .open_transaction("t2", TransactionBase::Current)
            .await
            .unwrap();
        store
            .apply_op("t2", set_password_op("alice", "two"))
            .await
            .unwrap();
        store
            .apply_op("t2", set_password_op("alice", "one"))
            .await
            .unwrap();
        assert!(store.diff_transaction("t2").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn clear_password_set_through_a_path_put_is_hashed() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Blank)
            .await
            .unwrap();
        let snap = store
            .set_transaction_path(
                "t",
                &segs("user/bob"),
                Some(r#"{"name":"bob","password":"pw"}"#),
                None,
                None,
            )
            .await
            .unwrap();
        assert!(nos_password::verify("pw", &snap.config.users[0].password));
    }

    #[tokio::test]
    async fn clear_password_seeded_at_startup_is_hashed() {
        let mut cfg = Config::default();
        crate::users::seed_default_user(&mut cfg);
        let store = ConfigStore::new(cfg, None);
        let users = store.running_snapshot().await.users.clone();
        assert!(nos_password::verify("admin", &users[0].password));
    }

    #[tokio::test]
    async fn commit_that_leaves_no_admin_is_refused() {
        use nos_proto::UserRole::{Admin, ReadOnly};
        let store = ConfigStore::new(Config::default(), None);
        commit_password(&store, "t1", "alice", "pw").await;
        commit_password(&store, "t2", "bob", "pw").await;
        assert_eq!(store.user_role("alice", None).await, Admin);
        assert_eq!(
            store.user_role("nobody", None).await,
            ReadOnly,
            "fails closed"
        );
        assert_eq!(
            store
                .user_role("radius-bob", Some(nos_proto::UserRole::Operator))
                .await,
            nos_proto::UserRole::Operator,
            "an external claim covers a name the config lacks"
        );
        assert_eq!(
            store
                .user_role("alice", Some(nos_proto::UserRole::ReadOnly))
                .await,
            Admin,
            "a local entry wins over a claim"
        );
        let demote = |who: &'static str| {
            let store = store.clone();
            async move {
                let t = format!("d-{who}");
                store
                    .open_transaction(&t, TransactionBase::Current)
                    .await
                    .unwrap();
                let path = segs(&format!("users/{who}/role"));
                store
                    .set_transaction_path(&t, &path, Some("\"ReadOnly\""), None, None)
                    .await
                    .unwrap();
                store.commit_transaction(&t, None).await
            }
        };
        demote("alice").await.unwrap();
        assert!(matches!(demote("bob").await, Err(ConfigError::NoAdminLeft)));
        assert_eq!(store.user_role("alice", None).await, ReadOnly);
        assert_eq!(store.user_role("bob", None).await, Admin);
    }

    #[tokio::test]
    async fn commit_that_removes_every_user_is_refused() {
        let store = ConfigStore::new(Config::default(), None);
        commit_password(&store, "t1", "alice", "pw").await;
        store
            .open_transaction("t2", TransactionBase::Current)
            .await
            .unwrap();
        store
            .apply_op(
                "t2",
                ConfigOp::User(nos_proto::UserOp::Delete {
                    name: "alice".into(),
                }),
            )
            .await
            .unwrap();
        assert!(matches!(
            store.commit_transaction("t2", None).await,
            Err(ConfigError::NoUsersLeft)
        ));
        assert_eq!(store.running_snapshot().await.users.len(), 1);
    }

    fn set_key_op(label: &str, secret: &str) -> ConfigOp {
        ConfigOp::Admin(nos_proto::AdminOp::SetKey {
            label: label.into(),
            secret: secret.into(),
        })
    }

    #[tokio::test]
    async fn the_mask_keeps_a_stored_secret_through_ops_and_paths() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Blank)
            .await
            .unwrap();
        store.apply_op("t", set_key_op("k", "real")).await.unwrap();

        // Op: the mask keeps the value in the transaction.
        let snap = store
            .apply_op("t", set_key_op("k", "<hidden>"))
            .await
            .unwrap();
        assert_eq!(snap.config.key("k"), Some("real"));
        // Op on a label that exists nowhere: refused, nothing changed.
        assert!(store
            .apply_op("t", set_key_op("new", "<hidden>"))
            .await
            .is_err());

        // Path: a GET'd (redacted) whole config PUT back keeps the secret.
        let redacted = serde_json::to_string(&snap.config.redacted()).unwrap();
        let snap = store
            .set_transaction_path("t", &[], Some(&redacted), None, None)
            .await
            .unwrap();
        assert_eq!(snap.config.key("k"), Some("real"));
        // Section path, new label with the mask: refused, transaction unchanged.
        let body = r#"{"label":"n","secret":"<hidden>"}"#;
        assert!(store
            .set_transaction_path("t", &segs("admin/key/n"), Some(body), None, None)
            .await
            .is_err());
        assert_eq!(
            store
                .get_transaction("t")
                .await
                .unwrap()
                .config
                .admin
                .keys
                .len(),
            1
        );

        // Once committed, a later transaction's mask resolves against running.
        store.commit_transaction("t", None).await.unwrap();
        store
            .open_transaction("u", TransactionBase::Blank)
            .await
            .unwrap();
        let snap = store
            .apply_op("u", set_key_op("k", "<hidden>"))
            .await
            .unwrap();
        assert_eq!(snap.config.key("k"), Some("real"));
    }

    fn user_json(n: usize) -> String {
        let users: Vec<_> = (0..n)
            .map(|i| serde_json::json!({"name": format!("u{i}"), "password": "pw"}))
            .collect();
        serde_json::to_string(&users).unwrap()
    }

    #[tokio::test]
    async fn transaction_count_is_capped_and_a_slot_frees_on_discard() {
        let store = ConfigStore::new(Config::default(), None);
        for i in 0..MAX_TRANSACTIONS {
            store
                .open_transaction(&format!("t{i}"), TransactionBase::Blank)
                .await
                .unwrap();
        }
        let err = store
            .open_transaction("extra", TransactionBase::Blank)
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::TooManyTransactions(_)));
        // Resuming at the cap still works.
        assert!(
            store
                .open_transaction("t0", TransactionBase::Blank)
                .await
                .unwrap()
                .resumed
        );
        store.discard_transaction("t1", None).await.unwrap();
        store
            .open_transaction("extra", TransactionBase::Blank)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn transaction_names_are_bounded() {
        let store = ConfigStore::new(Config::default(), None);
        for bad in ["", "a/b", "sp ace", &"x".repeat(MAX_TX_NAME + 1)] {
            let err = store
                .open_transaction(bad, TransactionBase::Blank)
                .await
                .unwrap_err();
            assert!(matches!(err, ConfigError::InvalidTransactionName), "{bad}");
        }
        store
            .open_transaction(&"x".repeat(MAX_TX_NAME), TransactionBase::Blank)
            .await
            .unwrap();
        store
            .open_transaction("cli.1_a-b", TransactionBase::Blank)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn idle_transactions_are_swept_on_open() {
        let mut store = ConfigStore::new(Config::default(), None);
        Arc::get_mut(&mut store.0).unwrap().idle_ttl = Duration::from_millis(30);
        store
            .open_transaction("old", TransactionBase::Blank)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        store
            .open_transaction("new", TransactionBase::Blank)
            .await
            .unwrap();
        assert!(store.get_transaction("old").await.is_err());
        assert!(store.get_transaction("new").await.is_ok());
    }

    #[tokio::test]
    async fn too_many_clear_passwords_in_one_edit_is_refused_unhashed() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Blank)
            .await
            .unwrap();
        let body = user_json(50);
        let started = Instant::now();
        let err = store
            .set_transaction_path("t", &segs("users"), Some(&body), None, None)
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::TooManyClearPasswords(_)));
        assert!(started.elapsed() < Duration::from_millis(500));
        let ok = user_json(MAX_CLEAR_PASSWORDS_PER_EDIT);
        let snap = store
            .set_transaction_path("t", &segs("users"), Some(&ok), None, None)
            .await
            .unwrap();
        assert!(snap.config.users.iter().all(|u| !is_clear(u)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hashing_does_not_block_other_transactions() {
        let store = ConfigStore::new(Config::default(), None);
        for t in ["a", "b"] {
            store
                .open_transaction(t, TransactionBase::Blank)
                .await
                .unwrap();
        }
        let body = user_json(MAX_CLEAR_PASSWORDS_PER_EDIT);
        let s2 = store.clone();
        let hashing = tokio::spawn(async move {
            s2.set_transaction_path("a", &segs("users"), Some(&body), None, None)
                .await
                .unwrap();
        });
        tokio::time::sleep(Duration::from_millis(5)).await;
        let started = Instant::now();
        store.get_transaction("b").await.unwrap();
        store.running_snapshot().await;
        let quick = started.elapsed();
        hashing.await.unwrap();
        assert!(quick < Duration::from_millis(50), "{quick:?}");
    }

    /// #773: a transaction opened from running shares its Arc until the first
    /// edit, which never reaches running; a committed config stays put while
    /// a later transaction edits; a failed edit changes nothing.
    #[tokio::test]
    async fn shared_configs_are_never_edited_in_place() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Current)
            .await
            .unwrap();
        let running = store.running_snapshot().await;
        let txn = store.checkout("t", None).await.unwrap().0;
        assert!(Arc::ptr_eq(&running, &txn), "open(Current) shares running");
        drop(txn);
        store.apply_op("t", ensure_op("a")).await.unwrap();
        store.apply_op("t", set_asn_op("a", 65000)).await.unwrap();
        assert_eq!(store.running_snapshot().await.bgp_instances.len(), 0);
        store.commit_transaction("t", None).await.unwrap();
        let committed = store.running_snapshot().await;

        store
            .open_transaction("u", TransactionBase::Current)
            .await
            .unwrap();
        store.apply_op("u", ensure_op("b")).await.unwrap();
        store
            .set_transaction_path("u", &segs("hostname"), Some("\"x\""), None, None)
            .await
            .unwrap();
        assert_eq!(committed.bgp_instances.len(), 1);
        assert_eq!(store.running_snapshot().await.hostname, committed.hostname);

        let before = store.get_transaction("u").await.unwrap();
        assert!(store.apply_op("u", set_asn_op("zz", 1)).await.is_err());
        assert!(store
            .set_transaction_path("u", &segs("hostname"), Some("{"), None, None)
            .await
            .is_err());
        // Planned on the unshared config, refused before it is touched.
        let other = r#"{"name":"other"}"#;
        assert!(store
            .edit_transaction_path("u", &segs("bgp-instance/b"), Some(other), None, None)
            .await
            .is_err());
        let after = store.get_transaction("u").await.unwrap();
        assert_eq!(after.config, before.config);
        assert_eq!(after.generation, before.generation);
        // A stale generation is still refused.
        let err = store
            .set_transaction_path("u", &segs("hostname"), Some("\"y\""), Some(vec![0]), None)
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::PreconditionFailed { .. }));
        let g = store
            .edit_transaction_path("u", &segs("hostname"), Some("\"y\""), Some(vec![2]), None)
            .await
            .unwrap();
        assert_eq!((g.generation, g.dirty), (3, true));
        assert_eq!(g.value.as_deref(), Some("\"y\""));
        assert_eq!(
            store.get_transaction("u").await.unwrap().config.hostname,
            "y"
        );
    }

    #[tokio::test]
    async fn an_edit_that_lost_the_race_is_refused() {
        let store = ConfigStore::new(Config::default(), None);
        store
            .open_transaction("t", TransactionBase::Blank)
            .await
            .unwrap();
        let (config, generation) = store.checkout("t", None).await.unwrap();
        store.apply_op("t", ensure_op("x")).await.unwrap();
        let err = store
            .finish_edit(
                "t",
                Edit::Whole(Box::new((*config).clone())),
                Vec::new(),
                generation,
                |_, _| (),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::PreconditionFailed { .. }));
    }

    async fn commit_op(store: &ConfigStore, tx: &str, op: ConfigOp) {
        store
            .open_transaction(tx, TransactionBase::Current)
            .await
            .unwrap();
        store.apply_op(tx, op).await.unwrap();
        store.commit_transaction(tx, None).await.unwrap();
    }

    /// #1144: expiry rolls back (as a history entry), a confirm keeps, a
    /// second confirmed or non-admin commit is refused, cancel rolls back now.
    #[tokio::test(start_paused = true)]
    async fn confirmed_commit_expires_confirms_and_cancels() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(Config::default(), Some(dir.path().join("c.yaml")));
        commit_password(&store, "t0", "alice", "pw").await;
        let count = |s: &ConfigStore| {
            let s = s.clone();
            async move { s.running_snapshot().await.bgp_instances.len() }
        };
        let confirmed = |name: &'static str, secs: Option<u32>| {
            let store = store.clone();
            async move {
                store
                    .open_transaction(name, TransactionBase::Current)
                    .await
                    .unwrap();
                store.apply_op(name, ensure_op(name)).await.unwrap();
                store.apply_op(name, set_asn_op(name, 65000)).await.unwrap();
                store
                    .commit_confirmable(name, None, None, "alice", secs)
                    .await
            }
        };
        assert!(matches!(
            confirmed("bad", Some(5)).await,
            Err(ConfigError::BadConfirmTimeout)
        ));
        confirmed("a", Some(60)).await.unwrap();
        assert_eq!(count(&store).await, 1);
        assert!(matches!(
            confirmed("b", Some(60)).await,
            Err(ConfigError::ConfirmPending)
        ));
        assert!(matches!(
            store.rollback(1, "x").await,
            Err(ConfigError::ConfirmPending)
        ));
        assert!(matches!(
            store
                .commit_confirmable("b", None, Some("bob"), "bob", None)
                .await,
            Err(ConfigError::ConfirmPending)
        ));
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(count(&store).await, 0, "expiry rolled back");
        let h = store.history().await.unwrap();
        assert_eq!(
            (h[0].kind.as_str(), h[0].actor.as_str()),
            ("auto-rollback", "alice")
        );
        assert!(matches!(
            store.confirm_commit().await,
            Err(ConfigError::NoPendingConfirm)
        ));

        // Confirmed by a plain commit: the timer then does nothing.
        confirmed("c", Some(60)).await.unwrap();
        store
            .commit_confirmable("b", None, None, "carol", None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(count(&store).await, 2);

        // Confirmed explicitly.
        confirmed("d", Some(60)).await.unwrap();
        assert_eq!(store.confirm_commit().await.unwrap(), "alice");
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(count(&store).await, 3);

        // Cancelled.
        confirmed("e", Some(60)).await.unwrap();
        let (who, _) = store.cancel_commit("bob").await.unwrap();
        assert_eq!(who, "alice");
        assert_eq!(count(&store).await, 3);
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(count(&store).await, 3, "cancelled timer is inert");
    }

    /// #1141: rollback restores a deleted section, is itself a history entry,
    /// 0 is a no-op, out of range is refused, and it survives a restart.
    #[tokio::test]
    async fn rollback_restores_a_deleted_section_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        let store = ConfigStore::new(Config::default(), Some(path.clone()));
        commit_password(&store, "t0", "alice", "pw").await;
        store
            .open_transaction("t1", TransactionBase::Current)
            .await
            .unwrap();
        store.apply_op("t1", ensure_op("a")).await.unwrap();
        store.apply_op("t1", set_asn_op("a", 65000)).await.unwrap();
        store.commit_transaction("t1", None).await.unwrap();
        commit_op(
            &store,
            "t2",
            ConfigOp::BgpInstance(BgpInstanceOp::Delete { name: "a".into() }),
        )
        .await;
        assert_eq!(store.running_snapshot().await.bgp_instances.len(), 0);
        let h = store.history().await.unwrap();
        assert_eq!(h.len(), 3);
        assert_eq!((h[0].index, h[0].kind.as_str()), (1, "commit"));

        store.rollback(0, "x").await.unwrap();
        assert_eq!(store.history().await.unwrap().len(), 3, "0 is a no-op");
        store.rollback(1, "bob").await.unwrap();
        assert_eq!(store.running_snapshot().await.bgp_instances.len(), 1);
        let h = store.history().await.unwrap();
        assert_eq!(h.len(), 4);
        assert_eq!(
            (h[0].kind.as_str(), h[0].actor.as_str()),
            ("rollback", "bob")
        );
        assert!(matches!(
            store.rollback(99, "bob").await,
            Err(ConfigError::HistoryOutOfRange { .. })
        ));

        // #1458: history_config.
        assert_eq!(
            *store.history_config(0).await.unwrap(),
            *store.running_snapshot().await
        );
        assert_eq!(
            store.history_config(1).await.unwrap().bgp_instances.len(),
            0
        );
        assert!(matches!(
            store.history_config(99).await,
            Err(ConfigError::HistoryOutOfRange { .. })
        ));

        // A new daemon on the same config path still has the history.
        let again = ConfigStore::new(Config::default(), Some(path));
        assert_eq!(again.history().await.unwrap().len(), 4);
        again.rollback(1, "bob").await.unwrap();
        assert_eq!(again.running_snapshot().await.bgp_instances.len(), 0);
    }

    #[tokio::test]
    async fn rollback_that_would_leave_no_user_is_refused_and_unavailable_without_a_path() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(Config::default(), Some(dir.path().join("c.yaml")));
        commit_password(&store, "t1", "alice", "pw").await;
        // Entry 1 is the blank config: no users.
        assert!(matches!(
            store.rollback(1, "x").await,
            Err(ConfigError::NoUsersLeft)
        ));
        assert_eq!(
            store.history().await.unwrap().len(),
            1,
            "failed rollback adds nothing"
        );
        assert_eq!(store.running_snapshot().await.users.len(), 1);
        let none = ConfigStore::new(Config::default(), None);
        assert!(matches!(
            none.rollback(1, "x").await,
            Err(ConfigError::HistoryUnavailable)
        ));
        assert!(matches!(
            none.history_config(1).await,
            Err(ConfigError::HistoryUnavailable)
        ));
        assert!(none.history_config(0).await.is_ok());
    }

    #[tokio::test]
    async fn failed_commit_leaves_history_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(Config::default(), Some(dir.path().join("c.yaml")));
        assert!(store.commit_transaction("missing", None).await.is_err());
        assert_eq!(store.history().await.unwrap().len(), 0);
    }
}
