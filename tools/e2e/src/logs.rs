//! A router's logs, collected over its REST API.
//!
//! A background task holds `GET /v1/logs/follow` (Server-Sent Events) open and
//! appends every entry to a growing list, so assertions never depend on the
//! `nos-logd` ring buffer not wrapping. On a dropped stream it reconnects and
//! re-reads the buffered backlog, de-duplicating by entry.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use nos_proto::LogEntry;
use regex::Regex;
use tokio::task::JoinHandle;

use crate::rest::Rest;

#[derive(Default)]
struct Store {
    lines: Vec<String>,
    /// `timestamp_ms` of each line in `lines`, same index.
    stamps: Vec<u64>,
    seen: HashSet<(u64, String)>,
}

pub struct Logs {
    store: Arc<Mutex<Store>>,
    task: JoinHandle<()>,
}

impl Drop for Logs {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One entry as `LEVEL target: message k=v k=v` — the shape `tracing`'s own fmt
/// layer prints (minus the timestamp and colors), so patterns written against
/// container stdout keep working.
pub fn render(e: &LogEntry) -> String {
    let mut s = format!("{:?} {}: {}", e.level, e.target, e.message);
    for (k, v) in &e.fields {
        let _ = write!(s, " {k}={v}");
    }
    s
}

/// Translates a POSIX basic regex (what the old script's `grep` patterns were)
/// into a `regex` crate pattern: `\|` is alternation, and `( ) + ? { } |` are
/// literals in BRE but operators here.
pub fn bre(pattern: &str) -> Regex {
    let mut out = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('|') => out.push('|'),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push_str("\\\\"),
            },
            '(' | ')' | '+' | '?' | '{' | '}' | '|' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    Regex::new(&out).unwrap_or_else(|e| panic!("bad log pattern {pattern:?}: {e}"))
}

impl Logs {
    /// Starts following a router's logs over its REST API.
    pub fn follow(rest: Rest) -> Self {
        let store = Arc::new(Mutex::new(Store::default()));
        let task = tokio::spawn(follow_forever(rest, store.clone()));
        Self { store, task }
    }

    /// Waits until the backlog has been read, so baselines taken right after
    /// attaching aren't racing the first fetch: up to 60s for the stream to
    /// deliver (more than one line), then 400ms without a new line, at most
    /// `cap` from that first delivery. On a cap it warns and returns: a router
    /// with a 300ms BFD session never goes quiet (#1757).
    pub async fn settle(&self, cap: Duration) {
        // `""` matches every line: more than one means the stream delivers.
        if !self.wait_over("", 1, Duration::from_secs(60)).await {
            self.warn_capped("settle delivery", Duration::from_secs(60), 0);
            return;
        }
        let from = self.len();
        if !self.quiesce(1, 1, Duration::from_millis(400), cap).await {
            self.warn_capped("settle", cap, from);
        }
    }

    /// Returns once the stored line count has been unchanged for 2 consecutive
    /// 250ms polls (#884): quiescence, not a guarantee every line was
    /// delivered. Capped at 10s so a chatty router cannot hang the harness;
    /// on the cap it warns and returns.
    #[allow(dead_code, reason = "reached via Router::count_fresh (#885-#887)")]
    pub async fn barrier(&self) {
        let (from, cap) = (self.len(), Duration::from_secs(10));
        if !self.quiesce(0, 2, Duration::from_millis(250), cap).await {
            self.warn_capped("barrier", cap, from);
        }
    }

    fn len(&self) -> usize {
        self.store.lock().unwrap().lines.len()
    }

    fn warn_capped(&self, wait: &str, cap: Duration, from: usize) {
        crate::router::log(format!(
            "log {wait}: cap of {cap:?} reached, continuing; {}",
            self.added_since(from)
        ));
    }

    /// How many lines were added past line `from`, and the most frequent
    /// `target: message` among them: names what kept a capped wait busy.
    fn added_since(&self, from: usize) -> String {
        let st = self.store.lock().unwrap();
        let added = st.lines.get(from..).unwrap_or_default();
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for line in added {
            *counts.entry(target_message(line)).or_default() += 1;
        }
        let top = counts.into_iter().max_by_key(|&(what, n)| (n, what));
        match top {
            Some((what, n)) => format!("{} lines added, top: {n} x `{what}`", added.len()),
            None => "0 lines added".to_string(),
        }
    }

    /// Polls every `step` until the line count is `> min_lines` and unchanged
    /// for `stable` consecutive polls; `false` if `cap` elapses first.
    async fn quiesce(&self, min_lines: usize, stable: u32, step: Duration, cap: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + cap;
        let mut last = usize::MAX;
        let mut same = 0;
        while tokio::time::Instant::now() < deadline {
            let now = self.len();
            same = if now == last { same + 1 } else { 0 };
            if now > min_lines && same >= stable {
                return true;
            }
            last = now;
            tokio::time::sleep(step).await;
        }
        false
    }

    /// `(timestamp_ms, line)` of every match past the first `baseline`.
    pub fn matches_since(&self, pattern: &str, baseline: usize) -> Vec<(u64, String)> {
        let re = bre(pattern);
        let st = self.store.lock().unwrap();
        st.lines
            .iter()
            .zip(&st.stamps)
            .filter(|(l, _)| re.is_match(l))
            .skip(baseline)
            .map(|(l, t)| (*t, l.clone()))
            .collect()
    }

    /// Timestamp of the `n`th (0-based) match of `pattern`, or, with `None`,
    /// of the last stored line.
    pub fn stamp_of(&self, pattern: &str, n: Option<usize>) -> Option<u64> {
        let st = self.store.lock().unwrap();
        match n {
            None => st.stamps.last().copied(),
            Some(n) => {
                let re = bre(pattern);
                st.lines
                    .iter()
                    .zip(&st.stamps)
                    .filter(|(l, _)| re.is_match(l))
                    .nth(n)
                    .map(|(_, t)| *t)
            }
        }
    }

    /// Number of collected lines matching the BRE `pattern`.
    pub fn count(&self, pattern: &str) -> usize {
        let re = bre(pattern);
        self.store
            .lock()
            .unwrap()
            .lines
            .iter()
            .filter(|l| re.is_match(l))
            .count()
    }

    /// Milliseconds (the daemons' own log timestamps) from the first
    /// `before` match past `before_baseline` to the first `after` match past
    /// `after_baseline`. `None` if either is missing or the install came
    /// after the removal.
    pub fn delay_ms(
        &self,
        before: &str,
        before_baseline: usize,
        after: &str,
        after_baseline: usize,
    ) -> Option<u64> {
        let stamp = |p: &str, n: usize| self.stamp_of(p, Some(n));
        let t_after = stamp(after, after_baseline)?;
        let t_before = stamp(before, before_baseline)?;
        t_after.checked_sub(t_before)
    }

    /// `(timestamp_ms, line)` of every match stamped at or after `t0`.
    pub fn matches_from(&self, pattern: &str, t0: u64) -> Vec<(u64, String)> {
        let mut v = self.matches_since(pattern, 0);
        v.retain(|(t, _)| *t >= t0);
        v
    }

    /// The most recent line matching `pattern`.
    pub fn last(&self, pattern: &str) -> Option<String> {
        let re = bre(pattern);
        self.store
            .lock()
            .unwrap()
            .lines
            .iter()
            .rev()
            .find(|l| re.is_match(l))
            .cloned()
    }

    /// The last `n` lines matching `pattern`, oldest first.
    pub fn tail(&self, pattern: &str, n: usize) -> Vec<String> {
        let re = bre(pattern);
        let store = self.store.lock().unwrap();
        let mut out: Vec<_> = store
            .lines
            .iter()
            .rev()
            .filter(|l| re.is_match(l))
            .take(n)
            .cloned()
            .collect();
        out.reverse();
        out
    }

    /// Waits until more than `baseline` lines match; `false` on timeout.
    pub async fn wait_over(&self, pattern: &str, baseline: usize, timeout: Duration) -> bool {
        let start = tokio::time::Instant::now();
        let deadline = start + timeout;
        loop {
            if self.count(pattern) > baseline {
                crate::timing::add_wait(start.elapsed());
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                crate::timing::add_wait(start.elapsed());
                return false;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

/// `target: message` of a [`render`]ed line: level and ` k=v` fields cut off.
// ponytail: a message that holds a `=` is cut early; it still names the line.
fn target_message(line: &str) -> &str {
    let rest = line.split_once(' ').map_or(line, |(_, r)| r);
    match rest.split_once('=') {
        Some((head, _)) => head.rsplit_once(' ').map_or(head, |(m, _)| m),
        None => rest,
    }
}

async fn follow_forever(rest: Rest, store: Arc<Mutex<Store>>) {
    // `limit` trims the backlog to the most recent N; ask for "everything".
    let url = format!("{}/v1/logs/follow?limit=100000000", rest.base());
    let log = |msg: String| crate::router::log(format!("log follow {}: {msg}", rest.base()));
    let mut retry = Retry::default();
    loop {
        // Not yet up (or being restarted) is just "try again", but say why.
        let failure = match rest.stream_client().await {
            Err(e) => Some(format!("no client: {e:#}")),
            Ok(client) => match client.get(&url).send().await {
                Err(e) => Some(format!("connect failed: {e}")),
                Ok(resp) if !resp.status().is_success() => {
                    Some(format!("status {}", resp.status()))
                }
                Ok(resp) => {
                    retry.opened();
                    let before = store.lock().unwrap().lines.len();
                    let started = std::time::Instant::now();
                    read_stream(resp, &store).await;
                    let added = store.lock().unwrap().lines.len() - before;
                    log(format!(
                        "stream ended after {:?}, {added} new entries",
                        started.elapsed()
                    ));
                    None
                }
            },
        };
        if let Some(failure) = failure.filter(|f| retry.is_news(f)) {
            log(failure);
        }
        tokio::time::sleep(retry.delay()).await;
    }
}

/// How `follow_forever` retries: fast until the first stream opens (a router
/// that is booting), and one line per distinct failure.
#[derive(Default)]
struct Retry {
    opened: bool,
    last: String,
}

impl Retry {
    fn opened(&mut self) {
        self.opened = true;
        self.last.clear();
    }

    /// `true` unless `failure` repeats the previous one.
    fn is_news(&mut self, failure: &str) -> bool {
        let news = self.last != failure;
        if news {
            self.last = failure.to_string();
        }
        news
    }

    fn delay(&self) -> Duration {
        if self.opened {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(250)
        }
    }
}

async fn read_stream(resp: reqwest::Response, store: &Mutex<Store>) {
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    while let Some(Ok(chunk)) = stream.next().await {
        buf.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(end) = buf.find("\n\n") {
            let event: String = buf.drain(..end + 2).collect();
            if let Some(entry) = parse_event(&event) {
                push(store, &entry);
            }
        }
    }
}

fn push(store: &Mutex<Store>, entry: &LogEntry) {
    let line = render(entry);
    let mut s = store.lock().unwrap();
    if s.seen.insert((entry.timestamp_ms, line.clone())) {
        s.lines.push(line);
        s.stamps.push(entry.timestamp_ms);
    }
}

/// The `LogEntry` of one SSE event block, if it is an `event: log`.
fn parse_event(block: &str) -> Option<LogEntry> {
    let mut is_log = false;
    let mut data = String::new();
    for line in block.lines() {
        if let Some(v) = line.strip_prefix("event:") {
            is_log = v.trim() == "log";
        } else if let Some(v) = line.strip_prefix("data:") {
            data.push_str(v.strip_prefix(' ').unwrap_or(v));
        }
    }
    if is_log {
        serde_json::from_str(&data).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logs_with(lines: &[(u64, &str)]) -> Logs {
        let store = Arc::new(Mutex::new(Store::default()));
        for (t, m) in lines {
            let e = LogEntry {
                timestamp_ms: *t,
                level: nos_proto::LogLevel::Info,
                source: "s".into(),
                target: "t".into(),
                message: (*m).into(),
                fields: vec![],
            };
            push(&store, &e);
        }
        Logs {
            store,
            task: tokio::spawn(async {}),
        }
    }

    #[tokio::test]
    async fn matches_since_skips_baseline_and_keeps_stamps() {
        let l = logs_with(&[(10, "up a"), (20, "down"), (30, "up b"), (45, "up c")]);
        assert_eq!(
            l.matches_since("up", 1),
            vec![(30, "Info t: up b".into()), (45, "Info t: up c".into())]
        );
        assert_eq!(l.matches_since("up", 3).len(), 0);
        assert_eq!(l.stamp_of("up", Some(1)), Some(30));
        assert_eq!(l.stamp_of("up", None), Some(45));
    }

    #[tokio::test]
    async fn delay_ms_uses_first_install_past_baseline() {
        let l = logs_with(&[
            (100, "inst"),
            (5000, "inst"),
            (5400, "gone"),
            (9000, "inst"),
        ]);
        // baseline 1: the install at 5000, a stale earlier one is ignored
        assert_eq!(l.delay_ms("inst", 1, "gone", 0), Some(400));
        // baseline 0 would pick the stale one
        assert_eq!(l.delay_ms("inst", 0, "gone", 0), Some(5300));
        // no install past the baseline
        assert_eq!(l.delay_ms("inst", 3, "gone", 0), None);
        // install after the removal
        assert_eq!(l.delay_ms("inst", 2, "gone", 0), None);
    }

    #[tokio::test]
    async fn matches_from_filters_by_stamp() {
        let l = logs_with(&[(10, "up a"), (30, "up b"), (45, "up c")]);
        assert_eq!(l.matches_from("up", 30).len(), 2);
        assert_eq!(l.matches_from("up", 46).len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn barrier_returns_once_pushes_stop() {
        let l = logs_with(&[(1, "a")]);
        let t0 = tokio::time::Instant::now();
        l.barrier().await;
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn barrier_is_capped_when_store_keeps_growing() {
        let l = logs_with(&[(1, "a")]);
        let store = l.store.clone();
        let feeder = tokio::spawn(async move {
            for i in 0..1000u64 {
                {
                    let mut s = store.lock().unwrap();
                    s.lines.push(format!("x{i}"));
                    s.stamps.push(i);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let t0 = tokio::time::Instant::now();
        l.barrier().await;
        let e = t0.elapsed();
        feeder.abort();
        assert!(e >= Duration::from_secs(10) && e < Duration::from_secs(11));
    }

    #[tokio::test]
    async fn added_since_counts_and_names_the_most_frequent_line() {
        let l = logs_with(&[
            (1, "old"),
            (2, "rare"),
            (3, "chatty peer=a"),
            (4, "chatty peer=b"),
        ]);
        assert_eq!(l.added_since(1), "3 lines added, top: 2 x `t: chatty`");
        assert_eq!(l.added_since(4), "0 lines added");
        assert_eq!(l.added_since(9), "0 lines added");
    }

    /// Appends one line every `every`, `n` times, after `after`.
    fn feed(l: &Logs, after: Duration, every: Duration, n: u64) -> JoinHandle<()> {
        let store = l.store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            for i in 0..n {
                {
                    let mut s = store.lock().unwrap();
                    s.lines.push(format!("x{i}"));
                    s.stamps.push(i);
                }
                tokio::time::sleep(every).await;
            }
        })
    }

    async fn settle_time(l: &Logs) -> Duration {
        let t0 = tokio::time::Instant::now();
        l.settle(Duration::from_secs(10)).await;
        t0.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn settle_returns_once_a_delivered_store_is_quiet() {
        let l = logs_with(&[(1, "a"), (2, "b")]);
        assert!(settle_time(&l).await < Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn settle_is_capped_when_store_keeps_growing() {
        let l = logs_with(&[(1, "a"), (2, "b")]);
        let feeder = feed(&l, Duration::ZERO, Duration::from_millis(100), 1000);
        let e = settle_time(&l).await;
        feeder.abort();
        assert!(
            e >= Duration::from_secs(10) && e < Duration::from_secs(11),
            "{e:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn settle_cap_counts_from_the_first_lines() {
        let l = logs_with(&[]);
        let late = Duration::from_secs(30);
        let feeder = feed(&l, late, Duration::from_millis(100), 1000);
        let e = settle_time(&l).await.checked_sub(late).unwrap();
        feeder.abort();
        assert!(
            e >= Duration::from_secs(10) && e < Duration::from_secs(11),
            "{e:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn settle_gives_up_on_a_silent_stream_after_60s() {
        let l = logs_with(&[(1, "a")]);
        let e = settle_time(&l).await;
        assert!(
            e >= Duration::from_secs(60) && e < Duration::from_secs(61),
            "{e:?}"
        );
    }

    #[test]
    fn retry_is_fast_until_a_stream_opens_and_reports_changes_only() {
        let mut r = Retry::default();
        assert_eq!(r.delay(), Duration::from_millis(250));
        assert!(r.is_news("refused"));
        assert!(!r.is_news("refused"));
        assert!(r.is_news("status 503"));
        r.opened();
        assert_eq!(r.delay(), Duration::from_secs(1));
        assert!(r.is_news("status 503"), "a new outage is reported again");
    }

    #[test]
    fn target_message_cuts_level_and_fields() {
        assert_eq!(target_message("Debug a::b: got it x=1 y=2"), "a::b: got it");
        assert_eq!(target_message("Info a: plain"), "a: plain");
    }

    #[test]
    fn bre_translates_grep_patterns() {
        assert!(bre("source=Some(Ospf)").is_match("added route source=Some(Ospf)"));
        assert!(bre("a\\|b").is_match("xb"));
        assert!(bre("addresses=\\[10.0.0.1\\]").is_match("addresses=[10.0.0.1]"));
        assert!(bre("lsa installed.*neighbor=1.1.1.1").is_match("lsa installed x neighbor=1.1.1.1"));
    }

    #[test]
    fn parses_a_log_event_and_ignores_others() {
        let block = "event: log\ndata: {\"timestamp_ms\":1,\"level\":\"Info\",\"source\":\"s\",\"target\":\"t\",\"message\":\"m\",\"fields\":[[\"k\",\"v\"]]}\n\n";
        let e = parse_event(block).unwrap();
        assert_eq!(render(&e), "Info t: m k=v");
        assert!(parse_event("event: error\ndata: boom\n\n").is_none());
    }
}
