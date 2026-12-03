//! The keys a push feed must resend (#1892): one `Changes` per push task,
//! marked by the RIB's mutators and drained by the task under the RIB lock
//! (`RibGuard::quiet`), so a push costs the changes, not the whole table.
//!
//! Off while the feed has no consumer: nothing is recorded and the task's
//! mirror is empty. Turning it on reports "all keys" (the consumer needs
//! every route), and so does a change that touches every route (a peer or
//! VRF set change, an IGP change).
// ponytail: an "all keys" drain recomputes the whole table in one lock hold
// (a peer loss, an IGP or VRF change, a new consumer): one copy per such
// event, the pre-#1892 cost of every wake. Chunk it if a full-table event
// ever shows as UPDATE latency.

use std::collections::HashSet;
use std::hash::Hash;

/// What a feed must resend.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Changes<K: Hash + Eq> {
    /// No consumer: nothing recorded.
    #[default]
    Off,
    /// Every key.
    All,
    /// These keys only.
    Keys(HashSet<K>),
}

impl<K: Hash + Eq> Changes<K> {
    /// Records `key` (nothing while off or already all).
    pub fn mark(&mut self, key: K) {
        if let Changes::Keys(keys) = self {
            keys.insert(key);
        }
    }

    /// Records every key (nothing while off).
    pub fn mark_all(&mut self) {
        if !matches!(self, Changes::Off) {
            *self = Changes::All;
        }
    }

    /// Turns recording on (from off: every key) or off (forgets all).
    pub fn set_on(&mut self, on: bool) {
        match (on, &*self) {
            (false, _) => *self = Changes::Off,
            (true, Changes::Off) => *self = Changes::All,
            (true, _) => {}
        }
    }

    pub fn is_on(&self) -> bool {
        !matches!(self, Changes::Off)
    }

    /// What was recorded since the last drain; recording stays on.
    #[must_use]
    pub fn drain(&mut self) -> Changes<K> {
        match self {
            Changes::Off => Changes::Off,
            _ => std::mem::replace(self, Changes::Keys(HashSet::new())),
        }
    }
}

/// A push task's drain: per changed key, what it outputs now. With `all`,
/// every key is listed, so a key the task mirrors and `entries` lacks is gone.
#[derive(Debug)]
pub struct Drained<K, V> {
    pub all: bool,
    pub entries: Vec<(K, V)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_records_nothing_and_on_starts_with_all() {
        let mut c: Changes<u8> = Changes::default();
        c.mark(1);
        c.mark_all();
        assert_eq!(c.drain(), Changes::Off);
        c.set_on(true);
        assert_eq!(c.drain(), Changes::All);
        c.mark(2);
        c.set_on(true);
        assert_eq!(c.drain(), Changes::Keys([2].into()));
        assert_eq!(c.drain(), Changes::Keys(HashSet::new()));
        c.mark(3);
        c.mark_all();
        c.mark(4);
        assert_eq!(c.drain(), Changes::All);
        c.set_on(false);
        assert!(!c.is_on());
    }
}
