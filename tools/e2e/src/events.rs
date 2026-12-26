//! A router's typed event stream (#2035): `GET /v1/events` held open by a
//! background task. Every event gets a receive stamp (`rx`, monotonic), and a
//! phase waits on the ORDER of events after a cursor, never on a window.
//!
//! A `Dropped` or `Lagged` event, or a `source_seq` gap of one process, is a
//! failure (`Events::check`), never silent. A timeout is only the failure
//! bound of `next`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::bail;
use futures::StreamExt;
use nos_proto::{EventKind, TelemetryEvent};
use tokio::task::JoinHandle;

use crate::rest::Rest;

/// One received event and when this harness got it.
#[derive(Clone, Debug)]
pub struct Rx {
    pub ev: TelemetryEvent,
    pub rx: Instant,
}

/// Position in the event list: events at or after it are "new".
#[derive(Clone, Copy, Debug)]
pub struct Cursor(usize);

impl Cursor {
    /// The start: every event received since the router attached.
    pub const START: Cursor = Cursor(0);
}

#[derive(Default)]
struct Store {
    events: Vec<Rx>,
    /// Highest `seq` seen, for the resume cursor.
    last_seq: u64,
    /// First stream-health failure, kept until read.
    fault: Option<String>,
    /// Last `source_seq` per `(source, pid)`.
    per_source: HashMap<(String, u32), (u64, u64)>,
    /// Every logd `seq` seen, also of events stored unpacked (they carry no seq).
    seqs: Vec<u64>,
}

pub struct Events {
    store: Arc<Mutex<Store>>,
    task: JoinHandle<()>,
}

impl Drop for Events {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Events {
    pub fn follow(rest: Rest) -> Self {
        let store = Arc::new(Mutex::new(Store::default()));
        let task = tokio::spawn(follow_forever(rest, store.clone()));
        Self { store, task }
    }

    /// The position after every event received so far. Take it BEFORE the stimulus.
    pub fn cursor(&self) -> Cursor {
        Cursor(self.store.lock().unwrap().events.len())
    }

    /// Fails when the stream lost an event (`Dropped`, `Lagged`, `source_seq` gap).
    pub fn check(&self) -> anyhow::Result<()> {
        match &self.store.lock().unwrap().fault {
            Some(f) => bail!("{f}"),
            None => Ok(()),
        }
    }

    /// The first event after `from` that `pred` accepts; waits up to `secs`
    /// (the failure bound, not a pass condition).
    pub async fn next(
        &self,
        from: Cursor,
        what: &str,
        secs: u64,
        pred: impl Fn(&TelemetryEvent) -> bool,
    ) -> anyhow::Result<Rx> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            self.check()?;
            if let Some(e) = self.find(from, &pred) {
                return Ok(e);
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "no event '{what}' within {secs}s; last events after the cursor: {}",
                    self.tail(from, 12)
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Like [`Self::next`], but returns the cursor right after the matched event: a window
    /// that starts at that event, whenever the phase gets to read it.
    pub async fn after_next(
        &self,
        from: Cursor,
        what: &str,
        secs: u64,
        pred: impl Fn(&TelemetryEvent) -> bool,
    ) -> anyhow::Result<Cursor> {
        let first = self.next(from, what, secs, &pred).await?;
        let s = self.store.lock().unwrap();
        let at = s
            .events
            .iter()
            .skip(from.0)
            .position(|e| e.ev.seq == first.ev.seq)
            .map_or(from.0, |i| from.0 + i + 1);
        Ok(Cursor(at))
    }

    /// The milestones after `from` whose name starts with `prefix`, oldest first, with their
    /// fields and seconds since `from`'s first event, for a failure message.
    pub fn trace(&self, from: Cursor, prefixes: &[&str]) -> String {
        let s = self.store.lock().unwrap();
        let v = s.events.get(from.0..).unwrap_or_default();
        let t0 = v.first().map(|e| e.rx);
        v.iter()
            .filter_map(|e| match &e.ev.kind {
                EventKind::Milestone { name, fields }
                    if prefixes.iter().any(|p| name.starts_with(p)) =>
                {
                    Some(format!(
                        "+{:.2}s {name} {fields:?}",
                        t0.map_or(0.0, |t| e.rx.duration_since(t).as_secs_f64())
                    ))
                }
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The last `n` events after `from`, as `source kind-or-milestone`, for a failure message.
    pub fn tail(&self, from: Cursor, n: usize) -> String {
        let s = self.store.lock().unwrap();
        let v = s.events.get(from.0..).unwrap_or_default();
        v.iter()
            .rev()
            .take(n)
            .map(|e| match &e.ev.kind {
                EventKind::Milestone { name, .. } => format!("{}:{name}", e.ev.source),
                k => format!(
                    "{}:{}",
                    e.ev.source,
                    format!("{k:?}").split([' ', '{']).next().unwrap_or("")
                ),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// A copy of the events after `from`, in order, with their receive stamps.
    pub fn since(&self, from: Cursor) -> Vec<Rx> {
        let s = self.store.lock().unwrap();
        s.events.get(from.0..).unwrap_or_default().to_vec()
    }

    /// `field` of the latest milestone `name` whose fields include `want`.
    pub fn last_field(&self, name: &str, want: &[(String, String)], field: &str) -> Option<String> {
        let s = self.store.lock().unwrap();
        s.events.iter().rev().find_map(|e| {
            if !milestone_matches(&e.ev, name, want) {
                return None;
            }
            let EventKind::Milestone { fields, .. } = &e.ev.kind else {
                return None;
            };
            fields
                .iter()
                .find(|(k, _)| k == field)
                .map(|(_, v)| v.clone())
        })
    }

    fn find(&self, from: Cursor, pred: &impl Fn(&TelemetryEvent) -> bool) -> Option<Rx> {
        let s = self.store.lock().unwrap();
        s.events
            .get(from.0..)?
            .iter()
            .find(|e| pred(&e.ev))
            .cloned()
    }

    /// The pid of the last event whose source starts with `source`: the process a kill is about
    /// to replace, so a wait can tell the new process's events from the old one's.
    pub fn last_pid(&self, source: &str) -> Option<u32> {
        let s = self.store.lock().unwrap();
        s.events
            .iter()
            .rev()
            .find(|e| e.ev.source.starts_with(source))
            .map(|e| e.ev.pid)
    }

    /// How many events after `from` `pred` accepts (a read of what was received so far).
    /// Sum of `q.weight` over the events after `from`.
    pub fn count_q(&self, from: Cursor, q: &RouteQ) -> usize {
        let s = self.store.lock().unwrap();
        s.events
            .get(from.0..)
            .map_or(0, |v| v.iter().map(|e| q.weight(&e.ev)).sum())
    }

    /// Counts after `from` by any [`EvQ`].
    pub fn count_ev(&self, from: Cursor, q: &dyn EvQ) -> usize {
        let s = self.store.lock().unwrap();
        s.events
            .get(from.0..)
            .map_or(0, |v| v.iter().map(|e| q.weight_of(&e.ev)).sum())
    }

    pub fn count_since(&self, from: Cursor, pred: impl Fn(&TelemetryEvent) -> bool) -> usize {
        let s = self.store.lock().unwrap();
        s.events
            .get(from.0..)
            .map_or(0, |v| v.iter().filter(|e| pred(&e.ev)).count())
    }

    /// "`bad` did not happen": waits for `marker` after `from`, then fails when a
    /// `bad` event sits between them. One daemon's events are in one queue, so
    /// the marker proves `bad` would already be there (R2).
    pub async fn none_before(
        &self,
        from: Cursor,
        what: &str,
        secs: u64,
        bad: impl Fn(&TelemetryEvent) -> bool,
        marker: impl Fn(&TelemetryEvent) -> bool,
    ) -> anyhow::Result<()> {
        let m = self.next(from, what, secs, &marker).await?;
        let s = self.store.lock().unwrap();
        let end = s
            .events
            .iter()
            .position(|e| e.ev.seq == m.ev.seq)
            .unwrap_or(0);
        if let Some(b) = s.events[from.0..end].iter().find(|e| bad(&e.ev)) {
            bail!("unexpected event before '{what}': {:?}", b.ev.kind);
        }
        Ok(())
    }

    /// Fails unless every event so far has the `seq` after its predecessor's
    /// (`nos-logd` numbers gap-free), so no event was lost between logd and here.
    pub fn contiguous(&self) -> anyhow::Result<()> {
        let s = self.store.lock().unwrap();
        let seqs: Vec<u64> = s.seqs.clone();
        for w in seqs.windows(2) {
            if w[1] != w[0] + 1 {
                bail!("event seq {} follows {}: events lost", w[1], w[0]);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn feed(&self, ev: TelemetryEvent) {
        push(&self.store, ev, Instant::now());
    }
}

/// A typed route event to wait for or rule out: the typed twin of an
/// `added route prefix=..` / `removed route prefix=..` log pattern. `None` fields are free.
pub struct RoutePat<'a> {
    pub prefix: &'a str,
    pub installed: bool,
    pub source: Option<&'a str>,
    pub next_hops: Option<u32>,
    pub backup: Option<bool>,
    pub discard: Option<bool>,
}

impl RoutePat<'_> {
    pub fn matches(&self, e: &TelemetryEvent) -> bool {
        let EventKind::RouteChanged {
            prefix,
            installed,
            source,
            backup,
            discard,
            next_hops,
            ..
        } = &e.kind
        else {
            return false;
        };
        // A prefix with no `/len` matches any length, like the regex it replaces.
        (prefix == self.prefix
            || (!self.prefix.contains('/') && prefix.starts_with(&format!("{}/", self.prefix))))
            && *installed == self.installed
            && self.source.is_none_or(|x| source.contains(x))
            && self.next_hops.is_none_or(|x| *next_hops == x)
            && self.backup.is_none_or(|x| backup == &x)
            && self.discard.is_none_or(|x| discard == &x)
    }
}

/// A key-line needle: a plain substring, or `re:<regex>` for a pattern (a metric `[1-9]`).
fn needle_hits(line: &str, needle: &str) -> bool {
    match needle.strip_prefix("re:") {
        Some(re) => regex::Regex::new(re).is_ok_and(|r| r.is_match(line)),
        None => line.contains(needle),
    }
}

/// A route event to count or wait for (the typed twin of an `added route ...` / `removed route ...`
/// log pattern). Every field left unset is free.
#[derive(Clone, Debug, Default)]
pub struct RouteQ {
    pub prefix: String,
    /// `prefix` is the start of the wanted prefix (a `198.19.*` pattern), not all of it.
    pub starts: bool,
    pub installed: bool,
    pub source: Option<String>,
    pub next_hops: Option<u32>,
    pub backup: Option<bool>,
    pub discard: Option<bool>,
    pub gateway: Option<String>,
    pub tunnel: Option<bool>,
    pub replaced: Option<bool>,
    pub grouped: Option<bool>,
    /// A per-item milestone query (`evt_key`, batched by `nos-log-client`): the batch events named
    /// `key_name`, one count per key line that holds every needle.
    pub key_name: Option<String>,
    pub needles: Vec<String>,
    /// Only events whose emitting process (`nos-restd[..]`) starts with this.
    pub emitter: Option<String>,
}

impl RouteQ {
    /// Counts the key lines of the batched milestone `name` that hold every one of `needles`.
    pub fn keys(name: &str, needles: impl IntoIterator<Item = String>) -> Self {
        Self {
            key_name: Some(name.to_string()),
            needles: needles.into_iter().collect(),
            ..Self::default()
        }
    }

    /// How many matches `e` is worth: 1 for a route event, the matching key lines for a batch.
    pub fn weight(&self, e: &TelemetryEvent) -> usize {
        match &self.key_name {
            None => usize::from(self.matches(e)),
            Some(name) => {
                let EventKind::Milestone { name: got, fields } = &e.kind else {
                    return 0;
                };
                if got != name
                    || self
                        .emitter
                        .as_ref()
                        .is_some_and(|x| !e.source.starts_with(x))
                {
                    return 0;
                }
                fields
                    .iter()
                    .find(|(k, _)| k == "keys")
                    .map_or(0, |(_, v)| {
                        v.lines()
                            .filter(|l| self.needles.iter().all(|n| needle_hits(l, n)))
                            .count()
                    })
            }
        }
    }

    /// Counts only what the process `emitter` (a source prefix) sent.
    pub fn emitted_by(mut self, emitter: &str) -> Self {
        self.emitter = Some(emitter.to_string());
        self
    }

    pub fn new(prefix: &str, installed: bool) -> Self {
        Self {
            prefix: prefix.to_string(),
            installed,
            ..Self::default()
        }
    }
    pub fn starts(mut self) -> Self {
        self.starts = true;
        self
    }
    pub fn source(mut self, s: &str) -> Self {
        self.source = Some(s.to_string());
        self
    }
    pub fn next_hops(mut self, n: u32) -> Self {
        self.next_hops = Some(n);
        self
    }
    pub fn backup(mut self, b: bool) -> Self {
        self.backup = Some(b);
        self
    }
    pub fn discard(mut self, b: bool) -> Self {
        self.discard = Some(b);
        self
    }
    pub fn gateway(mut self, g: &str) -> Self {
        self.gateway = Some(g.to_string());
        self
    }
    pub fn tunnel(mut self, b: bool) -> Self {
        self.tunnel = Some(b);
        self
    }
    pub fn replaced(mut self, b: bool) -> Self {
        self.replaced = Some(b);
        self
    }
    pub fn grouped(mut self, b: bool) -> Self {
        self.grouped = Some(b);
        self
    }
    pub fn matches(&self, e: &TelemetryEvent) -> bool {
        let EventKind::RouteChanged {
            prefix,
            installed,
            source,
            backup,
            discard,
            next_hops,
            gateway,
            tunnel,
            replaced,
            grouped,
            ..
        } = &e.kind
        else {
            return false;
        };
        let prefix_ok = if self.starts {
            prefix.starts_with(&self.prefix)
        } else {
            *prefix == self.prefix
                || (!self.prefix.contains('/') && prefix.starts_with(&format!("{}/", self.prefix)))
        };
        prefix_ok
            && *installed == self.installed
            && self
                .source
                .as_ref()
                .is_none_or(|x| source.contains(x.as_str()))
            && self.next_hops.is_none_or(|x| *next_hops == x)
            && self.backup.is_none_or(|x| *backup == x)
            && self.discard.is_none_or(|x| *discard == x)
            && self.discard.is_none_or(|x| *discard == x)
            && self.gateway.as_ref().is_none_or(|g| gateway == g)
            && self.tunnel.is_none_or(|x| *tunnel == x)
            && self.replaced.is_none_or(|x| *replaced == x)
            && self.grouped.is_none_or(|x| *grouped == x)
    }
}

/// `key=value` split at the first `=`, for a log-pattern token like `link=eth0.0`.
pub fn split_kv(token: &str) -> (String, String) {
    token
        .split_once('=')
        .map_or((token.to_string(), String::new()), |(k, v)| {
            (k.to_string(), v.to_string())
        })
}

/// `(key, value)` pairs from literals, for `wait_ms`/`assert_no_ms`.
pub fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

/// A milestone to wait for: its name and wanted fields.
pub type Pat = (String, Vec<(String, String)>);

pub fn pat(name: &str, want: &[(String, String)]) -> Pat {
    (name.to_string(), want.to_vec())
}

/// One `(key, value)` pair.
pub fn kv1(k: &str, v: &str) -> (String, String) {
    (k.to_string(), v.to_string())
}

/// A typed event query: how many matches one event is worth (a [`Pat`] 0 or 1, a [`RouteQ`] its
/// route event or its key lines).
pub trait EvQ: std::fmt::Debug {
    fn weight_of(&self, e: &TelemetryEvent) -> usize;
}
impl EvQ for RouteQ {
    fn weight_of(&self, e: &TelemetryEvent) -> usize {
        self.weight(e)
    }
}
impl EvQ for Pat {
    fn weight_of(&self, e: &TelemetryEvent) -> usize {
        usize::from(milestone_matches(e, &self.0, &self.1))
    }
}

/// What `Router::wait_pat` accepts.
pub trait AsPat {
    fn parts(&self) -> (&str, &[(String, String)]);
}
impl AsPat for Pat {
    fn parts(&self) -> (&str, &[(String, String)]) {
        (&self.0, &self.1)
    }
}
impl AsPat for &Pat {
    fn parts(&self) -> (&str, &[(String, String)]) {
        (&self.0, &self.1)
    }
}
impl AsPat for (&str, &[(String, String)]) {
    fn parts(&self) -> (&str, &[(String, String)]) {
        (self.0, self.1)
    }
}

/// A milestone `name` event whose fields include every pair of `want`.
/// An empty wanted value means "the field is present"; a value starting with `~`
/// means "the field contains the rest".
pub fn milestone_matches(e: &TelemetryEvent, name: &str, want: &[(String, String)]) -> bool {
    let EventKind::Milestone { name: got, fields } = &e.kind else {
        return false;
    };
    got == name
        && want.iter().all(|(k, v)| {
            fields.iter().any(|(fk, fv)| {
                fk == k
                    && (v.is_empty()
                        || fv == v
                        || v.strip_prefix('~').is_some_and(|s| fv.contains(s)))
            })
        })
}

/// The receive-stamp gap of two events.
pub struct Gap(pub Duration);

pub fn gap(first: &Rx, second: &Rx) -> Gap {
    Gap(second.rx.saturating_duration_since(first.rx))
}

/// Extra tolerance for the RFC jitter of one timer (R3), added to the default band.
#[derive(Clone, Copy)]
pub struct Band {
    pub jitter_lo: Duration,
    pub jitter_hi: Duration,
}

impl Band {
    pub const NONE: Band = Band {
        jitter_lo: Duration::ZERO,
        jitter_hi: Duration::ZERO,
    };
}

impl Gap {
    /// The gap lies in `[t - lo, t + hi]`: `lo = max(250 ms, 10 %)`,
    /// `hi = max(1 s, 25 %)`, plus the timer's jitter. The lower bound proves
    /// "did not fire early"; the upper bound is the failure bound.
    pub fn within(&self, timer: Duration, band: Band) -> anyhow::Result<()> {
        let lo =
            timer.saturating_sub((timer / 10).max(Duration::from_millis(250)) + band.jitter_lo);
        let hi = timer + (timer / 4).max(Duration::from_secs(1)) + band.jitter_hi;
        if self.0 < lo || self.0 > hi {
            bail!(
                "timer gap {:?} outside [{lo:?}, {hi:?}] around {timer:?}",
                self.0
            );
        }
        Ok(())
    }
}

/// Batched milestones the harness unpacks into one event per key line (their keys are `k=v ...`).
const EXPAND: &[&str] = &["rib-kernel-applied"];

fn push(store: &Mutex<Store>, ev: TelemetryEvent, rx: Instant) {
    let mut s = store.lock().unwrap();
    // A reconnect re-reads the backlog after the cursor; skip what we have.
    if ev.seq > 0 && ev.seq <= s.last_seq {
        return;
    }
    if ev.seq > 0 {
        s.last_seq = ev.seq;
        s.seqs.push(ev.seq);
    }
    let fault = match &ev.kind {
        EventKind::Dropped { count } => Some(format!("{}: dropped {count} events", ev.source)),
        EventKind::Lagged { from_seq, to_seq } => Some(format!(
            "event stream lagged: seq {from_seq}..{to_seq} lost"
        )),
        _ => None,
    };
    if ev.source_seq != 0 {
        let key = (ev.source.clone(), ev.pid);
        if let Some((prev, prev_seq)) = s.per_source.insert(key, (ev.source_seq, ev.seq))
            && ev.source_seq != prev + 1
            && fault.is_none()
        {
            let f = format!(
                "{}: source_seq {prev} -> {} (events lost; logd seq {prev_seq} -> {}, kind {:?})",
                ev.source,
                ev.source_seq,
                ev.seq,
                std::mem::discriminant(&ev.kind)
            );
            s.fault.get_or_insert(f);
        }
    }
    if let Some(f) = fault {
        s.fault.get_or_insert(f);
    }
    // A batched milestone of an `EXPAND` name is stored as one milestone per key line, its
    // `k=v` tokens as fields: phases wait on, count and order single events (#2035).
    if let EventKind::Milestone { name, fields } = &ev.kind
        && EXPAND.contains(&name.as_str())
        && let Some((_, keys)) = fields.iter().find(|(k, _)| k == "keys")
    {
        for line in keys.lines() {
            let mut one = ev.clone();
            one.seq = 0;
            one.source_seq = 0;
            one.kind = EventKind::Milestone {
                name: name.clone(),
                fields: line
                    .split(' ')
                    .filter_map(|t| t.split_once('='))
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            };
            s.events.push(Rx { ev: one, rx });
        }
        return;
    }
    // A route batch is stored as one `RouteChanged` per change, in order: phases match single
    // route events. The batch itself passed the seq checks above; its parts carry no stamps.
    if let EventKind::RouteChangedBatch { changes } = &ev.kind {
        for c in changes {
            let mut one = ev.clone();
            one.seq = 0;
            one.source_seq = 0;
            one.kind = EventKind::RouteChanged {
                table_id: c.table_id,
                prefix: c.prefix.clone(),
                installed: c.installed,
                source: c.source.clone(),
                backup: c.backup,
                discard: c.discard,
                next_hops: c.next_hops,
                gateway: c.gateway.clone(),
                tunnel: c.tunnel,
                replaced: c.replaced,
                grouped: c.grouped,
            };
            s.events.push(Rx { ev: one, rx });
        }
        return;
    }
    s.events.push(Rx { ev, rx });
}

async fn follow_forever(rest: Rest, store: Arc<Mutex<Store>>) {
    loop {
        let after = store.lock().unwrap().last_seq;
        let url = format!("{}/v1/events?after={after}", rest.base());
        if let Ok(client) = rest.stream_client().await
            && let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
        {
            read_stream(resp, &store).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn read_stream(resp: reqwest::Response, store: &Mutex<Store>) {
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    while let Some(Ok(chunk)) = stream.next().await {
        buf.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(end) = buf.find("\n\n") {
            let block: String = buf.drain(..end + 2).collect();
            match parse_event(&block) {
                Ok(Some(ev)) => push(store, ev, Instant::now()),
                Ok(None) => {}
                // A frame that does not parse is a lost event: fail loudly (#2035).
                Err(e) => {
                    store.lock().unwrap().fault.get_or_insert(e);
                }
            }
        }
    }
}

fn parse_event(block: &str) -> Result<Option<TelemetryEvent>, String> {
    let mut is_event = false;
    let mut data = String::new();
    for line in block.lines() {
        if let Some(v) = line.strip_prefix("event:") {
            is_event = v.trim() == "event";
        } else if let Some(v) = line.strip_prefix("data:") {
            data.push_str(v.strip_prefix(' ').unwrap_or(v));
        }
    }
    if is_event {
        serde_json::from_str(&data).map(Some).map_err(|e| {
            format!(
                "event frame does not parse ({e}): {}",
                data.chars().take(300).collect::<String>()
            )
        })
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_wanted_value_means_the_field_is_present() {
        let e = ev(
            1,
            1,
            EventKind::Milestone {
                name: "m".into(),
                fields: vec![("peer".into(), "10.0.0.1".into())],
            },
        );
        let want = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        assert!(milestone_matches(&e, "m", &want("peer", "")));
        assert!(milestone_matches(&e, "m", &want("peer", "10.0.0.1")));
        assert!(!milestone_matches(&e, "m", &want("peer", "10.0.0.2")));
        assert!(!milestone_matches(&e, "m", &want("other", "")));
    }

    fn ev(seq: u64, src_seq: u64, kind: EventKind) -> TelemetryEvent {
        TelemetryEvent {
            seq,
            boot: 1,
            source: "nos-bgpd[r1]".into(),
            pid: 7,
            source_seq: src_seq,
            emitted_ms: 0,
            commit: None,
            kind,
        }
    }

    fn probe(t: &str) -> EventKind {
        EventKind::Probe { tag: t.into() }
    }

    fn is(t: &'static str) -> impl Fn(&TelemetryEvent) -> bool {
        move |x| matches!(&x.kind, EventKind::Probe { tag } if tag == t)
    }

    fn events() -> Events {
        Events {
            store: Arc::default(),
            task: tokio::spawn(async {}),
        }
    }

    #[tokio::test]
    async fn a_route_batch_is_unpacked_in_order_and_stays_gap_free() {
        let e = events();
        let change = |p: &str, installed: bool| nos_proto::RouteChange {
            table_id: 100,
            prefix: p.into(),
            installed,
            source: String::new(),
            backup: false,
            discard: false,
            next_hops: 1,
            gateway: "10.0.0.1".into(),
            tunnel: false,
            replaced: false,
            grouped: false,
        };
        e.feed(ev(
            1,
            1,
            EventKind::RouteChangedBatch {
                changes: vec![change("10.1.0.0/24", true), change("10.2.0.0/24", false)],
            },
        ));
        e.feed(ev(2, 2, probe("after")));
        let q = RouteQ::new("10.2.0.0/24", false).gateway("10.0.0.1");
        assert_eq!(e.count_q(Cursor::START, &q), 1);
        assert_eq!(
            e.count_q(Cursor::START, &RouteQ::new("10.1.0.0/24", true)),
            1
        );
        assert!(e.check().is_ok(), "source_seq 1 then 2: no gap");
    }

    #[tokio::test]
    async fn a_batched_milestone_is_unpacked_into_one_event_per_key() {
        let e = events();
        e.feed(ev(
            1,
            1,
            EventKind::Milestone {
                name: "rib-kernel-applied".into(),
                fields: vec![
                    ("count".into(), "2".into()),
                    (
                        "keys".into(),
                        "table=rt1 routes=3\ntable=rt1 routes=0".into(),
                    ),
                ],
            },
        ));
        let want = |r: &str| {
            vec![
                ("table".to_string(), "rt1".to_string()),
                ("routes".to_string(), r.to_string()),
            ]
        };
        assert_eq!(
            e.count_since(Cursor::START, |x| milestone_matches(
                x,
                "rib-kernel-applied",
                &want("3")
            )),
            1
        );
        assert_eq!(
            e.count_since(Cursor::START, |x| milestone_matches(
                x,
                "rib-kernel-applied",
                &want("0")
            )),
            1
        );
    }

    #[tokio::test]
    async fn next_finds_after_the_cursor_only() {
        let e = events();
        e.feed(ev(1, 1, probe("old")));
        let c = e.cursor();
        e.feed(ev(2, 2, probe("new")));
        assert_eq!(e.next(c, "new", 1, is("new")).await.unwrap().ev.seq, 2);
        assert!(e.next(c, "old", 0, is("old")).await.is_err());
    }

    #[tokio::test]
    async fn drops_lags_and_gaps_fail_the_check() {
        let e = events();
        e.feed(ev(1, 1, probe("a")));
        e.check().unwrap();
        e.feed(ev(2, 3, probe("b"))); // source_seq 2 missing
        assert!(e.check().unwrap_err().to_string().contains("events lost"));
        let e = events();
        e.feed(ev(1, 1, EventKind::Dropped { count: 4 }));
        assert!(e.check().unwrap_err().to_string().contains("dropped 4"));
        let e = events();
        e.feed(ev(
            0,
            0,
            EventKind::Lagged {
                from_seq: 5,
                to_seq: 9,
            },
        ));
        assert!(e.check().is_err());
    }

    #[tokio::test]
    async fn none_before_sees_a_bad_event_ahead_of_the_marker() {
        let e = events();
        let c = e.cursor();
        e.feed(ev(1, 1, probe("bad")));
        e.feed(ev(2, 2, probe("mark")));
        assert!(e
            .none_before(c, "m", 1, is("bad"), is("mark"))
            .await
            .is_err());
        assert!(e
            .none_before(c, "m", 1, is("nope"), is("mark"))
            .await
            .is_ok());
    }

    #[test]
    fn gap_band() {
        let t = Instant::now();
        let mk = |ms| Rx {
            ev: ev(1, 1, probe("x")),
            rx: t + Duration::from_millis(ms),
        };
        let g = |a: u64, b: u64| gap(&mk(a), &mk(b));
        let six = Duration::from_secs(6);
        assert!(g(0, 6100).within(six, Band::NONE).is_ok());
        assert!(g(0, 5600).within(six, Band::NONE).is_ok());
        assert!(g(0, 4000).within(six, Band::NONE).is_err()); // fired early
        assert!(g(0, 9000).within(six, Band::NONE).is_err()); // late
    }
}
