//! The typed event ring (#2035). Separate from the log ring so log volume
//! can never evict an event; `seq` is assigned here, in arrival order.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use nos_proto::TelemetryEvent;
use tokio::sync::broadcast;

/// Events kept for resume. A subscriber that resumes older than this gets a
/// `Lagged` event from the server (see `server::tail_events`).
const KEPT: usize = 65_536;
const LIVE_CHANNEL: usize = 4096;

struct Inner {
    ring: VecDeque<TelemetryEvent>,
    next_seq: u64,
}

/// Cheap-`Clone` handle.
#[derive(Clone)]
pub struct EventStore {
    inner: Arc<Mutex<Inner>>,
    tx: broadcast::Sender<TelemetryEvent>,
    boot: u64,
}

impl Default for EventStore {
    fn default() -> Self {
        let boot = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1));
        Self {
            inner: Arc::new(Mutex::new(Inner {
                ring: VecDeque::new(),
                next_seq: 1,
            })),
            tx: broadcast::channel(LIVE_CHANNEL).0,
            boot,
        }
    }
}

impl EventStore {
    /// Stamps `seq`/`boot`/`source` and keeps and broadcasts the event.
    pub fn record(&self, mut e: TelemetryEvent, source: String) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        e.seq = g.next_seq;
        g.next_seq += 1;
        e.boot = self.boot;
        e.source = source;
        if g.ring.len() >= KEPT {
            g.ring.pop_front();
        }
        g.ring.push_back(e.clone());
        // Sent under the lock: `subscribe_after` sees each event in its
        // backlog or on its receiver, never both, never neither.
        let _ = self.tx.send(e);
    }

    /// The kept events with `seq > after`, plus a live receiver, atomically.
    /// The `Option` is `(first_missing, last_missing)` when `after` is older
    /// than the oldest kept event (a resume gap).
    pub fn subscribe_after(
        &self,
        after: u64,
    ) -> (
        Vec<TelemetryEvent>,
        broadcast::Receiver<TelemetryEvent>,
        Option<(u64, u64)>,
    ) {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rx = self.tx.subscribe();
        let backlog: Vec<TelemetryEvent> =
            g.ring.iter().filter(|e| e.seq > after).cloned().collect();
        let gap = g
            .ring
            .front()
            .filter(|f| f.seq > after + 1)
            .map(|f| (after + 1, f.seq - 1));
        (backlog, rx, gap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::EventKind;

    fn ev(tag: &str) -> TelemetryEvent {
        TelemetryEvent {
            seq: 0,
            boot: 0,
            source: String::new(),
            pid: 1,
            source_seq: 0,
            emitted_ms: 0,
            commit: None,
            kind: EventKind::Probe { tag: tag.into() },
        }
    }

    #[test]
    fn seq_is_gap_free_and_resume_skips_seen() {
        let s = EventStore::default();
        for t in ["a", "b", "c"] {
            s.record(ev(t), "x".into());
        }
        let (all, _rx, gap) = s.subscribe_after(0);
        assert_eq!(all.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2, 3]);
        assert!(gap.is_none() && all.iter().all(|e| e.source == "x"));
        let (rest, _rx, _) = s.subscribe_after(2);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].seq, 3);
    }

    #[test]
    fn resume_older_than_the_ring_reports_a_gap() {
        let s = EventStore::default();
        for _ in 0..KEPT + 10 {
            s.record(ev("n"), "x".into());
        }
        let (b, _rx, gap) = s.subscribe_after(0);
        assert_eq!(b.len(), KEPT);
        assert_eq!(gap, Some((1, 10)));
    }
}
