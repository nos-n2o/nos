//! The `tracing` → `nos-logd` forwarding layer, shared by every NOS daemon.
//!
//! This is a leaf crate: it depends only on `nos-proto` (for `LogEntry`/
//! `LogRequest`), never on another component crate, so the star dependency
//! graph in the root `CLAUDE.md` still holds — no daemon gains a dependency
//! on another daemon by using it.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::SinkExt;
use nos_pki::{Identity, PeerId};
use nos_proto::{EventKind, IpcCodec, LogEntry, LogLevel, LogRequest, Role, TelemetryEvent};
use tokio::sync::{watch, Notify};
use tokio_util::codec::FramedWrite;
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;

/// Bounded so a burst of events can never build unbounded memory while
/// `nos-logd` is unreachable; a full queue means "drop the oldest queued
/// entry, never block the caller emitting a `tracing` event."
const CHANNEL_CAPACITY: usize = 1024;

/// Bounded drop-oldest queue shared by the layer and the forwarding task.
#[derive(Default)]
struct Queue {
    entries: Mutex<VecDeque<LogEntry>>,
    notify: Notify,
}

impl Queue {
    /// Never blocks (the lock is held only for the push/pop); evicts the
    /// oldest entry when full so the newest (e.g. a panic line) survives.
    fn push(&self, entry: LogEntry) {
        let mut q = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() >= CHANNEL_CAPACITY {
            q.pop_front();
        }
        q.push_back(entry);
        drop(q);
        self.notify.notify_one();
    }

    fn pop(&self) -> Option<LogEntry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
    }

    fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    async fn recv(&self) -> LogEntry {
        loop {
            if let Some(e) = self.pop() {
                return e;
            }
            self.notify.notified().await;
        }
    }
}

/// Queued events beyond this are dropped (oldest first) and reported by a
/// `Dropped` event: the typed stream never loses an event silently (#2035).
const EVENT_CAPACITY: usize = 8192;

/// Typed-event queue, separate from the log queue so log volume cannot evict
/// an event. Holds `source_seq` and the drop count under one lock so the
/// numbering matches the order of the queue.
#[derive(Default)]
struct EventQueue {
    state: Mutex<EventState>,
    notify: Notify,
    capacity: Mutex<Option<usize>>,
}

#[derive(Default)]
struct EventState {
    queue: VecDeque<TelemetryEvent>,
    next_seq: u64,
    dropped: u64,
    /// Keys of per-item milestones (`evt` plus `evt_key`) not yet sent, per name.
    /// Per name: the arrival number of its oldest pending key, and the keys.
    batches: std::collections::BTreeMap<String, (u64, Vec<String>)>,
    batch_seq: u64,
    /// Route changes not yet sent (`emit_route_change`), oldest first.
    routes: Vec<nos_proto::RouteChange>,
    /// When the oldest pending key or route change arrived: it is flushed [`BATCH_IDLE`] later.
    pending_since: Option<std::time::Instant>,
}

/// Keys per batch event: a batch is sent when it holds this many, or when the queue has been
/// idle for [`BATCH_IDLE`]. Nothing is shed: thousands of per-route messages become a few events.
const BATCH_KEYS: usize = 256;

/// A partial batch waits this long for more keys before it is sent. Flushing as soon as the
/// writer is idle turns a burst into one event per key (a fast writer keeps up), which overflows
/// every ring and subscriber (#2051).
const BATCH_IDLE: Duration = Duration::from_millis(50);

impl EventQueue {
    fn cap(&self) -> usize {
        self.capacity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or(EVENT_CAPACITY)
    }

    /// Pushes `kind` after everything batched before it, so the order of events is kept.
    fn push(&self, kind: EventKind, commit: Option<u64>) {
        self.flush_batches();
        self.push_now(kind, commit);
    }

    fn push_now(&self, kind: EventKind, commit: Option<u64>) {
        let cap = self.cap();
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let make = |st: &mut EventState, kind| {
            st.next_seq += 1;
            TelemetryEvent {
                seq: 0,
                boot: 0,
                source: String::new(),
                pid: std::process::id(),
                source_seq: st.next_seq,
                emitted_ms: now_ms(),
                commit,
                kind,
            }
        };
        if st.queue.len() >= cap {
            let gone = st.queue.pop_front();
            st.dropped += 1;
            // Say what was lost, for the first few drops of a burst (stderr is in the docker logs).
            if st.dropped <= 3 {
                println!("nos-log-client: event queue full ({cap}), dropped {gone:?}");
            }
        } else if st.dropped > 0 {
            // Room again: report the loss before this event, in order.
            let count = std::mem::take(&mut st.dropped);
            let d = make(&mut st, EventKind::Dropped { count });
            st.queue.push_back(d);
        }
        let e = make(&mut st, kind);
        st.queue.push_back(e);
        drop(st);
        self.notify.notify_one();
    }

    /// Adds `key` to the batch of milestone `name`; a full batch becomes one event now.
    fn batch(&self, name: &str, key: String) {
        let full = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.pending_since.get_or_insert_with(std::time::Instant::now);
            st.batch_seq += 1;
            let n = st.batch_seq;
            let (first, v) = st.batches.entry(name.to_string()).or_default();
            if v.is_empty() {
                *first = n;
            }
            v.push(key);
            (v.len() >= BATCH_KEYS).then(|| std::mem::take(v))
        };
        if let Some(keys) = full {
            self.push_now(batch_event(name, &keys), None);
        } else {
            self.notify.notify_one();
        }
    }

    /// Turns every pending batch into an event.
    fn flush_batches(&self) {
        let (all, routes): (Vec<(String, Vec<String>)>, Vec<nos_proto::RouteChange>) = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.pending_since = None;
            let mut all: Vec<_> = std::mem::take(&mut st.batches)
                .into_iter()
                .filter(|(_, (_, v))| !v.is_empty())
                .map(|(name, (first, v))| (first, name, v))
                .collect();
            // Oldest pending key first, so two names keep the order their first keys came in.
            all.sort_by_key(|(first, ..)| *first);
            (
                all.into_iter().map(|(_, name, v)| (name, v)).collect(),
                std::mem::take(&mut st.routes),
            )
        };
        // ponytail: batched milestones and route changes go out before the event that
        // triggered the flush; between the two kinds the order is by flush, not by emit.
        for (name, keys) in all {
            self.push_now(batch_event(&name, &keys), None);
        }
        if !routes.is_empty() {
            self.push_now(EventKind::RouteChangedBatch { changes: routes }, None);
        }
    }

    /// Adds one route change to the pending batch; a full batch becomes one event now.
    fn route(&self, change: nos_proto::RouteChange) {
        let full = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.pending_since.get_or_insert_with(std::time::Instant::now);
            st.routes.push(change);
            (st.routes.len() >= BATCH_KEYS).then(|| std::mem::take(&mut st.routes))
        };
        if let Some(changes) = full {
            self.push_now(EventKind::RouteChangedBatch { changes }, None);
        } else {
            self.notify.notify_one();
        }
    }

    #[cfg(test)]
    fn has_batches(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .batches
            .values()
            .any(|(_, v)| !v.is_empty())
    }

    fn pop(&self) -> Option<TelemetryEvent> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queue
            .pop_front()
    }

    async fn recv(&self) -> TelemetryEvent {
        loop {
            if let Some(e) = self.pop() {
                return e;
            }
            // Pending batches go out BATCH_IDLE after their first key, not at once: the deadline
            // is absolute, so a recv dropped by a `select!` loses no wait.
            let since = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_since;
            match since {
                Some(t) if t.elapsed() >= BATCH_IDLE => self.flush_batches(),
                Some(t) => {
                    let due = tokio::time::Instant::from_std(t + BATCH_IDLE);
                    tokio::select! {
                        () = tokio::time::sleep_until(due) => {}
                        () = self.notify.notified() => {}
                    }
                }
                None => self.notify.notified().await,
            }
        }
    }
}

/// The batch milestone: `count` keys, newline-joined in `keys` (#2035).
fn batch_event(name: &str, keys: &[String]) -> EventKind {
    EventKind::Milestone {
        name: name.to_string(),
        fields: vec![
            ("count".to_string(), keys.len().to_string()),
            ("keys".to_string(), keys.join("\n")),
        ],
    }
}

static EVENTS: OnceLock<Arc<EventQueue>> = OnceLock::new();

/// Emits one typed event to `nos-logd` (`GET /v1/events`). Non-blocking; call
/// it next to the `info!` it replaces. A no-op before `ForwardingLayer::install`.
pub fn emit(kind: EventKind) {
    if let Some(q) = EVENTS.get() {
        q.push(kind, None);
    }
}

/// Like [`emit`], stamping the running-config commit this process has applied.
pub fn emit_at(commit: u64, kind: EventKind) {
    if let Some(q) = EVENTS.get() {
        q.push(kind, Some(commit));
    }
}

/// Emits one per-item milestone `name` for `key` (batched like `evt_key`, never shed). For
/// code that has no tracing call to tag (#2035).
pub fn emit_keyed(name: &str, key: String) {
    if let Some(q) = EVENTS.get() {
        q.batch(name, key);
    }
}

/// Emits one kernel route change, batched with its neighbours (`RouteChangedBatch`): a burst of
/// thousands of changes is a few events and none is shed (#2035). Order against every other event
/// is kept: any other event first sends the pending batch.
pub fn emit_route_change(change: nos_proto::RouteChange) {
    if let Some(q) = EVENTS.get() {
        q.route(change);
    }
}

/// The installed layer's queue, so the panic hook can wait for it to drain.
static QUEUE: OnceLock<Arc<Queue>> = OnceLock::new();

/// Fixed reconnect delay, matching every other reconnect loop in this
/// codebase (`watchdog_client::RETRY_DELAY`, `reconcile::RECONNECT_DELAY`).
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// A `tracing_subscriber::Layer` that forwards every event to `nos-logd`,
/// installed alongside the process's existing `fmt` layer (see `main.rs`) —
/// this is purely additive, stdout logging is unaffected.
pub struct ForwardingLayer {
    source: String,
    queue: Arc<Queue>,
}

impl ForwardingLayer {
    /// Spawns the background task that owns the connection to `log_socket`
    /// and returns the `Layer` to add to this process's subscriber registry.
    /// `shutdown` stops the background task's connect/reconnect loop.
    pub fn install(
        source: impl Into<String>,
        log_socket: PathBuf,
        identity: Identity,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let queue = Arc::new(Queue::default());
        let _ = QUEUE.set(queue.clone());
        let events = EVENTS.get_or_init(Default::default).clone();
        tokio::spawn(run(log_socket, identity, queue.clone(), events, shutdown));
        Self {
            source: source.into(),
            queue,
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for ForwardingLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let visitor_evt = visitor.evt.take();
        let visitor_key = visitor.evt_key.take();
        let entry = LogEntry {
            timestamp_ms: now_ms(),
            level: to_level(*event.metadata().level()),
            source: self.source.clone(),
            target: event.metadata().target().to_string(),
            message: visitor.message.unwrap_or_default(),
            fields: visitor.fields,
        };
        // A tracing event marked `evt = "name"` is also a typed milestone (#2035); with an
        // `evt_key` it is a per-item milestone, batched and never shed.
        if let (Some(name), Some(q)) = (visitor_evt, EVENTS.get()) {
            match visitor_key {
                // `evt_key = "*"`: the key is the whole log line (message, then `k=v` fields),
                // so a phase matches the same tokens the plain stdout shows (#2035).
                Some(key) if key == "*" => {
                    let mut line = entry.message.clone();
                    for (k, v) in &entry.fields {
                        line.push(' ');
                        line.push_str(k);
                        line.push('=');
                        line.push_str(v);
                    }
                    q.batch(&name, line);
                }
                Some(key) => q.batch(&name, key),
                None => q.push(
                    EventKind::Milestone {
                        name,
                        fields: entry.fields.clone(),
                    },
                    None,
                ),
            }
        }
        // Non-blocking: a full queue drops the oldest entry rather than
        // stalling whatever code just emitted a tracing event.
        self.queue.push(entry);
    }
}

#[derive(Default)]
struct FieldVisitor {
    /// The `evt` field, quotes trimmed: the milestone name, kept out of `fields`.
    evt: Option<String>,
    /// The `evt_key` field: the item a per-item milestone is about.
    evt_key: Option<String>,
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let text = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(text);
        } else if field.name() == "evt" {
            self.evt = Some(text.trim_matches('"').to_string());
        } else if field.name() == "evt_key" {
            self.evt_key = Some(text.trim_matches('"').to_string());
        } else {
            self.fields.push((field.name().to_string(), text));
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn to_level(level: tracing::Level) -> LogLevel {
    match level {
        tracing::Level::TRACE => LogLevel::Trace,
        tracing::Level::DEBUG => LogLevel::Debug,
        tracing::Level::INFO => LogLevel::Info,
        tracing::Level::WARN => LogLevel::Warn,
        tracing::Level::ERROR => LogLevel::Error,
    }
}

/// Owns the connection to `nos-logd` for this process's whole lifetime:
/// connects (retrying on a fixed delay, like every other reconnect loop in
/// this codebase), then forwards every entry from `queue` as `LogRequest::Push`
/// until the connection breaks, at which point it reconnects. No reply is
/// ever read — `Push` gets none (see `nos_proto::log`).
async fn run(
    log_socket: PathBuf,
    identity: Identity,
    queue: Arc<Queue>,
    events: Arc<EventQueue>,
    mut shutdown: watch::Receiver<bool>,
) {
    let logd = PeerId::new(Role::Logd.as_str(), "");
    while !*shutdown.borrow() {
        let Ok(stream) = identity.connect(&log_socket, &logd).await else {
            if wait_or_shutdown(RETRY_DELAY, &mut shutdown).await {
                return;
            }
            continue;
        };
        let mut writer = FramedWrite::new(stream, IpcCodec::<LogRequest>::default());
        loop {
            let req = tokio::select! {
                entry = queue.recv() => LogRequest::Push(entry),
                ev = events.recv() => LogRequest::PushEvent(ev),
                _ = shutdown.changed() => return,
            };
            if writer.send(req).await.is_err() {
                break;
            }
        }
    }
}

/// Local copy of `nos-watchdog::supervisor::wait_or_shutdown` — not
/// imported, per the star-dependency rule.
async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => false,
        _ = shutdown.changed() => *shutdown.borrow(),
    }
}

/// Message for a panic: `file:line`, thread and payload text.
fn panic_message(info: &std::panic::PanicHookInfo<'_>) -> String {
    let payload = info.payload();
    let text = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload");
    let at = info.location().map_or_else(
        || "unknown location".to_string(),
        |l| format!("{}:{}", l.file(), l.line()),
    );
    let thread = std::thread::current();
    format!(
        "panic at {at}: {text} (thread {})",
        thread.name().unwrap_or("<unnamed>")
    )
}

/// Replaces the default panic hook: log the panic through `tracing` (stderr
/// and `nos-logd`), give the forwarding task a bounded moment to push it,
/// then abort so the watchdog restarts the daemon. A panic in a spawned task
/// would otherwise only kill that task and leave the daemon half alive (#419).
/// Aborts in every profile; call it from daemon `main`s only, after the
/// subscriber is initialised.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        tracing::error!("{}", panic_message(info));
        // ponytail: wait (<=200 ms) for the queue to empty; empty does not
        // mean the bytes are on the wire, and on a current_thread runtime
        // this sleep blocks the forwarder itself. A synchronous flush API
        // if this proves lossy.
        if let Some(q) = QUEUE.get() {
            for _ in 0..40 {
                if q.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        std::process::abort();
    }));
}

/// Spawns a task that must live as long as the process (an rtnetlink
/// connection). If it ever completes the daemon is useless: log and exit so
/// the watchdog restarts it. Shutdown drops the runtime, so it never trips.
pub fn spawn_critical<F>(name: &'static str, task: F)
where
    F: std::future::Future + Send + 'static,
{
    tokio::spawn(async move {
        task.await;
        tracing::error!(task = name, "long-lived task ended unexpectedly, exiting");
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::process::exit(1);
    });
}

#[cfg(test)]
mod panic_tests {
    #[test]
    fn message_formats_str_and_string_payloads() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |i| {
            s.lock().unwrap().push(super::panic_message(i));
        }));
        let _ = std::panic::catch_unwind(|| panic!("static"));
        let _ = std::panic::catch_unwind(|| panic!("owned {}", 1));
        std::panic::set_hook(prev);
        let seen = seen.lock().unwrap();
        assert!(seen[0].contains("panic at ") && seen[0].contains(": static"));
        assert!(seen[1].contains(": owned 1"));
    }
}

#[cfg(test)]
mod event_tests {
    use super::*;

    #[test]
    fn numbers_in_order_and_reports_drops_before_the_next_event() {
        let queue = EventQueue::default();
        *queue.capacity.lock().unwrap() = Some(2);
        for i in 0..4 {
            queue.push(EventKind::Probe { tag: i.to_string() }, None);
        }
        // Capacity 2: 0 and 1 evicted by 2 and 3 (2 dropped).
        let first = queue.pop().unwrap();
        let second = queue.pop().unwrap();
        assert!(queue.pop().is_none());
        assert_eq!((first.source_seq, second.source_seq), (3, 4));
        // Room again: the next push reports the loss first.
        queue.push(EventKind::Probe { tag: "z".into() }, Some(7));
        let dropped = queue.pop().unwrap();
        assert_eq!(dropped.kind, EventKind::Dropped { count: 2 });
        let last = queue.pop().unwrap();
        assert_eq!(
            (dropped.source_seq, last.source_seq, last.commit),
            (5, 6, Some(7))
        );
    }
}

#[cfg(test)]
mod queue_tests {
    use super::*;

    fn entry(msg: &str) -> LogEntry {
        LogEntry {
            timestamp_ms: 0,
            level: LogLevel::Info,
            source: "t".into(),
            target: "t".into(),
            message: msg.into(),
            fields: vec![],
        }
    }

    fn drain_last(q: &Queue) -> Option<LogEntry> {
        let mut last = None;
        while let Some(e) = q.pop() {
            last = Some(e);
        }
        last
    }

    #[test]
    fn overflow_evicts_oldest_and_keeps_newest() {
        let q = Queue::default();
        for i in 0..=CHANNEL_CAPACITY {
            q.push(entry(&i.to_string()));
        }
        assert_eq!(q.pop().unwrap().message, "1");
        assert_eq!(
            drain_last(&q).unwrap().message,
            CHANNEL_CAPACITY.to_string()
        );
        assert!(q.is_empty());
    }

    #[test]
    fn panic_line_survives_a_full_queue() {
        let q = Queue::default();
        for _ in 0..CHANNEL_CAPACITY {
            q.push(entry("noise"));
        }
        q.push(entry("panic at x"));
        assert_eq!(drain_last(&q).unwrap().message, "panic at x");
    }

    #[tokio::test]
    async fn recv_wakes_on_push() {
        let q = Arc::new(Queue::default());
        let q2 = q.clone();
        let h = tokio::spawn(async move { q2.recv().await.message });
        tokio::task::yield_now().await;
        q.push(entry("hi"));
        assert_eq!(h.await.unwrap(), "hi");
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    fn keys_of(e: &TelemetryEvent) -> Vec<String> {
        let EventKind::Milestone { fields, .. } = &e.kind else {
            panic!("not a milestone: {e:?}");
        };
        fields
            .iter()
            .find(|(k, _)| k == "keys")
            .map_or_else(Vec::new, |(_, v)| v.lines().map(str::to_string).collect())
    }

    /// 300 per-item milestones are 2 events, in order, none lost (#2035).
    #[test]
    fn many_keys_become_a_few_events_and_none_is_shed() {
        let q = EventQueue::default();
        for i in 0..300 {
            q.batch("route-learned", format!("10.0.{}.{}/32", i / 256, i % 256));
        }
        let first = q.pop().expect("a full batch is sent at once");
        assert_eq!(keys_of(&first).len(), BATCH_KEYS);
        assert!(q.pop().is_none());
        assert!(q.has_batches());
        q.flush_batches();
        let rest = q.pop().expect("the idle flush sends the remainder");
        let mut all = keys_of(&first);
        all.extend(keys_of(&rest));
        assert_eq!(all.len(), 300);
        assert_eq!(all[299], "10.0.1.43/32");
        assert!(!q.has_batches());
        assert_eq!(first.source_seq + 1, rest.source_seq, "gap-free numbering");
    }

    /// Two pending names go out in the order their first keys came in, not by name.
    #[test]
    fn pending_names_keep_their_arrival_order() {
        let q = EventQueue::default();
        q.batch("zz-first", "1".into());
        q.batch("aa-second", "2".into());
        q.flush_batches();
        let name = |e: TelemetryEvent| match e.kind {
            EventKind::Milestone { name, .. } => name,
            k => panic!("{k:?}"),
        };
        assert_eq!(name(q.pop().unwrap()), "zz-first");
        assert_eq!(name(q.pop().unwrap()), "aa-second");
    }

    /// A burst that a fast writer keeps up with is one event, not one per key: the partial
    /// batch waits `BATCH_IDLE` (#2051).
    #[tokio::test]
    async fn a_partial_batch_waits_for_more_keys() {
        let q = std::sync::Arc::new(EventQueue::default());
        let reader = tokio::spawn({
            let q = q.clone();
            async move { q.recv().await }
        });
        for i in 0..20 {
            q.batch("route-learned", format!("10.0.0.{i}/32"));
            tokio::task::yield_now().await;
        }
        let e = reader.await.unwrap();
        assert_eq!(keys_of(&e).len(), 20);
    }

    /// Route changes batch in order, and another event first sends the pending batch.
    #[test]
    fn route_changes_are_batched_and_ordered_before_the_next_event() {
        let q = EventQueue::default();
        let change = |i: u32| nos_proto::RouteChange {
            table_id: 1,
            prefix: format!("10.0.{}.{}/32", i / 256, i % 256),
            installed: true,
            source: String::new(),
            backup: false,
            discard: false,
            next_hops: 1,
            gateway: String::new(),
            tunnel: false,
            replaced: false,
            grouped: false,
        };
        for i in 0..300 {
            q.route(change(i));
        }
        q.push(EventKind::DaemonReady, None);
        let mut sizes = Vec::new();
        let mut last = None;
        while let Some(e) = q.pop() {
            match e.kind {
                EventKind::RouteChangedBatch { changes } => sizes.push(changes.len()),
                EventKind::DaemonReady => last = Some(e.source_seq),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(sizes, vec![BATCH_KEYS, 300 - BATCH_KEYS]);
        assert_eq!(
            last,
            Some(3),
            "the batches were sent before the event, numbering gap-free"
        );
    }
}
