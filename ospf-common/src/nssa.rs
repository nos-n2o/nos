//! RFC 3101 §3.1 translator election hold-down, shared by `nos-ospf` and
//! `nos-ospfv3`. A NOS extension: RFC 3101's `TranslatorStabilityInterval`
//! keeps a translator that *loses* translating; this delays one that newly
//! *wins*, so a transient win (the other ABR's B-bit Router-LSA not yet in
//! the LSDB) never originates and flushes Type-5s.

use std::time::Duration;

use crate::neighbor::NeighborState;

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
    /// `settled` is false while a neighbor in the NSSA is still forming its
    /// adjacency (`settling`): a router that is not translating yet then
    /// does not start (or restarts) its hold-down, since the other ABR's
    /// B-bit Router-LSA may still be on its way. A running translator is
    /// never stopped by it.
    pub fn update(
        &mut self,
        elected: bool,
        always: bool,
        settled: bool,
        hold: Duration,
        now: Duration,
    ) -> bool {
        if !elected {
            *self = Self::default();
            return false;
        }
        if !always && !settled && !self.translating {
            self.elected_since = None;
            return false;
        }
        let since = *self.elected_since.get_or_insert(now);
        self.translating = always || now.saturating_sub(since) >= hold;
        self.translating
    }

    /// Whether the role is translating now.
    pub fn translating(&self) -> bool {
        self.translating
    }
}

/// A neighbor that is on its way to `Full`, so the NSSA's LSDB is still
/// incomplete (#1642). `TwoWay` counts on a link that is not broadcast
/// (it moves on at once there); on a broadcast link a `TwoWay` `DROther` pair
/// is by design, but every neighbor is `TwoWay` while the link waits for its
/// DR election (`waiting`, up to the dead interval), so the link as a whole
/// is unsettled then.
pub fn settling(state: NeighborState, broadcast: bool, waiting: bool) -> bool {
    waiting
        || matches!(
            state,
            NeighborState::Init
                | NeighborState::ExStart
                | NeighborState::Exchange
                | NeighborState::Loading
        )
        || (state == NeighborState::TwoWay && !broadcast)
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn wins_then_holds_then_translates() {
        let mut r = Role::default();
        assert!(!r.update(true, false, true, S(5), S(0)));
        assert!(!r.update(true, false, true, S(5), S(4)));
        assert!(r.update(true, false, true, S(5), S(5)));
        assert!(r.translating());
    }

    #[test]
    fn loss_before_expiry_never_translates_and_restarts_the_clock() {
        let mut r = Role::default();
        assert!(!r.update(true, false, true, S(5), S(0)));
        assert!(!r.update(false, false, true, S(5), S(3)));
        assert!(!r.update(true, false, true, S(5), S(4)));
        assert!(!r.update(true, false, true, S(5), S(8)));
        assert!(r.update(true, false, true, S(5), S(9)));
    }

    #[test]
    fn loss_stops_a_translator_at_once() {
        let mut r = Role::default();
        assert!(r.update(true, false, true, S(0), S(0)));
        assert!(!r.update(false, false, true, S(0), S(1)));
        assert!(!r.translating());
    }

    #[test]
    fn unsettled_neighbors_hold_the_clock_but_never_stop_a_translator() {
        let mut r = Role::default();
        assert!(!r.update(true, false, false, S(5), S(0)));
        assert!(
            !r.update(true, false, false, S(5), S(9)),
            "clock not started"
        );
        assert!(!r.update(true, false, true, S(5), S(10)));
        assert!(!r.update(true, false, false, S(5), S(12)), "restarted");
        assert!(!r.update(true, false, true, S(5), S(13)));
        assert!(r.update(true, false, true, S(5), S(18)));
        assert!(r.update(true, false, false, S(5), S(19)), "kept");
        let mut a = Role::default();
        assert!(
            a.update(true, true, false, S(300), S(0)),
            "always ignores it"
        );
    }

    #[test]
    fn settling_states() {
        let s = |st, bc, w| settling(st, bc, w);
        assert!(s(NeighborState::Init, true, false) && s(NeighborState::Loading, true, false));
        assert!(!s(NeighborState::Down, true, false));
        assert!(!s(NeighborState::Full, true, false));
        // DROther pair on a broadcast link: by design.
        assert!(!s(NeighborState::TwoWay, true, false));
        // Waiting for the DR election, or TwoWay on a p2p link: not yet.
        assert!(s(NeighborState::TwoWay, true, true));
        assert!(s(NeighborState::TwoWay, false, false));
        assert!(s(NeighborState::Full, true, true));
    }

    #[test]
    fn always_and_zero_hold_skip_the_wait() {
        let mut r = Role::default();
        assert!(r.update(true, true, true, S(300), S(0)));
        let mut r = Role::default();
        assert!(r.update(true, false, true, S(0), S(0)));
    }
}
