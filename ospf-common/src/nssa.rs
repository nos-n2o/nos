//! RFC 3101 §3.1 translator election hold-down, shared by `nos-ospf` and
//! `nos-ospfv3`. A NOS extension: RFC 3101's `TranslatorStabilityInterval`
//! keeps a translator that *loses* translating; this delays one that newly
//! *wins*, so a transient win (the other ABR's B-bit Router-LSA not yet in
//! the LSDB) never originates and flushes Type-5s.

use std::time::Duration;

/// The hold-down used when `nssa-translator-hold-down` is unset.
pub const DEFAULT_HOLD_DOWN: Duration = Duration::from_secs(5);

/// One NSSA's translator state, updated by every origination pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Role {
    elected_since: Option<Duration>,
    translating: bool,
}

impl Role {
    /// Records this pass's election result and returns whether to translate.
    /// `now` is any monotonic offset. Losing stops translation at once;
    /// `always` and a zero `hold` translate at once. A win must last `hold`
    /// without a loss in between (the next pass after expiry flips it, so the
    /// real delay is `hold` rounded up to the caller's pass interval).
    pub fn update(&mut self, elected: bool, always: bool, hold: Duration, now: Duration) -> bool {
        if !elected {
            *self = Self::default();
            return false;
        }
        let since = *self.elected_since.get_or_insert(now);
        self.translating = always || now.saturating_sub(since) >= hold;
        self.translating
    }

    pub fn translating(&self) -> bool {
        self.translating
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn wins_then_holds_then_translates() {
        let mut r = Role::default();
        assert!(!r.update(true, false, S(5), S(0)));
        assert!(!r.update(true, false, S(5), S(4)));
        assert!(r.update(true, false, S(5), S(5)));
        assert!(r.translating());
    }

    #[test]
    fn loss_before_expiry_never_translates_and_restarts_the_clock() {
        let mut r = Role::default();
        assert!(!r.update(true, false, S(5), S(0)));
        assert!(!r.update(false, false, S(5), S(3)));
        assert!(!r.update(true, false, S(5), S(4)));
        assert!(!r.update(true, false, S(5), S(8)));
        assert!(r.update(true, false, S(5), S(9)));
    }

    #[test]
    fn loss_stops_a_translator_at_once() {
        let mut r = Role::default();
        assert!(r.update(true, false, S(0), S(0)));
        assert!(!r.update(false, false, S(0), S(1)));
        assert!(!r.translating());
    }

    #[test]
    fn always_and_zero_hold_skip_the_wait() {
        let mut r = Role::default();
        assert!(r.update(true, true, S(300), S(0)));
        let mut r = Role::default();
        assert!(r.update(true, false, S(0), S(0)));
    }
}
