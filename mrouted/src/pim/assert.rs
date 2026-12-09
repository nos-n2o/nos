//! Assert metrics and the per-interface Assert state machine (RFC 7761
//! 4.6). One machine is for one (S,G) or (*,G) on one interface.

use std::cmp::{Ordering, Reverse};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// `Assert_Time` (4.11).
const ASSERT_TIME: Duration = Duration::from_secs(180);
/// When the winner sends again: `Assert_Time` minus
/// `Assert_Override_Interval` (3 s, 4.11).
const WINNER_REFRESH: Duration = Duration::from_secs(180 - 3);

/// An assert metric (4.6.4). The greater metric is the better one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertMetric {
    /// True for an RPT (*,G) metric.
    pub rpt: bool,
    /// The metric preference (lower is better).
    pub preference: u32,
    /// The route metric (lower is better).
    pub metric: u32,
    /// The address of the router on the interface (higher is better).
    pub address: IpAddr,
}

impl AssertMetric {
    fn key(&self) -> (bool, Reverse<u32>, Reverse<u32>, IpAddr) {
        (
            !self.rpt,
            Reverse(self.preference),
            Reverse(self.metric),
            self.address,
        )
    }
}

/// 4.6.4: rpt=false beats true, then the lower preference, then the lower
/// metric, then the higher address. `a > b` means `a` is preferred.
impl Ord for AssertMetric {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for AssertMetric {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The infinite metric (4.6.4), also the metric of an `AssertCancel`.
#[must_use]
pub fn infinite_metric(address: IpAddr) -> AssertMetric {
    AssertMetric {
        rpt: true,
        preference: 0x7fff_ffff,
        metric: u32::MAX,
        address,
    }
}

/// The Assert state of one interface (4.6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertState {
    /// No assert state.
    NoInfo,
    /// We won: we forward on the interface.
    Winner,
    /// We lost: another router forwards.
    Loser,
}

/// What the caller must do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertAction {
    /// Send an Assert with this metric.
    SendAssert(AssertMetric),
    /// Send an `AssertCancel` (our address, infinite metric).
    SendAssertCancel,
    /// We lost: stop forwarding on the interface.
    PruneOif,
    /// The loss is over: forward on the interface again.
    RestoreOif,
}

/// The Assert state machine of one (S,G) or (*,G) on one interface.
#[derive(Debug, Clone)]
pub struct AssertMachine {
    state: AssertState,
    winner: Option<AssertMetric>,
    timer: Option<Instant>,
}

impl Default for AssertMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl AssertMachine {
    /// A machine in `NoInfo`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AssertState::NoInfo,
            winner: None,
            timer: None,
        }
    }

    fn win(&mut self, now: Instant, my: &AssertMetric) -> Vec<AssertAction> {
        self.state = AssertState::Winner;
        self.winner = Some(*my);
        self.timer = Some(now + WINNER_REFRESH);
        vec![AssertAction::SendAssert(*my)]
    }

    fn lose(&mut self, now: Instant, winner: &AssertMetric) -> Vec<AssertAction> {
        let was_loser = self.state == AssertState::Loser;
        self.state = AssertState::Loser;
        self.winner = Some(*winner);
        self.timer = Some(now + ASSERT_TIME);
        if was_loser {
            vec![]
        } else {
            vec![AssertAction::PruneOif]
        }
    }

    /// Ends a loss: back to `NoInfo`, forward again. Only a Loser calls it.
    fn reset(&mut self) -> Vec<AssertAction> {
        *self = Self::new();
        vec![AssertAction::RestoreOif]
    }

    /// A data packet arrived on an interface in the olist (4.6.1): in
    /// `NoInfo` we send an Assert and win. Else nothing.
    pub fn on_data_on_oif(&mut self, now: Instant, my: &AssertMetric) -> Vec<AssertAction> {
        if self.state == AssertState::NoInfo {
            self.win(now, my)
        } else {
            vec![]
        }
    }

    /// An Assert arrived (4.6.1). `could_assert` is CouldAssert(S,G,I).
    pub fn on_assert(
        &mut self,
        now: Instant,
        received: &AssertMetric,
        my: &AssertMetric,
        could_assert: bool,
    ) -> Vec<AssertAction> {
        let preferred = received > my;
        match self.state {
            // ponytail: a preferred assert always makes us a loser, as if
            // AssertTrackingDesired were true; refine when the olist logic needs it.
            AssertState::NoInfo if preferred => self.lose(now, received),
            AssertState::NoInfo if could_assert => self.win(now, my),
            AssertState::NoInfo => vec![],
            AssertState::Winner if !could_assert => {
                *self = Self::new();
                vec![AssertAction::SendAssertCancel]
            }
            AssertState::Winner if preferred => self.lose(now, received),
            AssertState::Winner => self.win(now, my),
            AssertState::Loser => self.on_assert_as_loser(now, received, my, could_assert),
        }
    }

    fn on_assert_as_loser(
        &mut self,
        now: Instant,
        received: &AssertMetric,
        my: &AssertMetric,
        could_assert: bool,
    ) -> Vec<AssertAction> {
        if !could_assert {
            return self.reset();
        }
        let from_winner = self.winner.is_some_and(|w| w.address == received.address);
        if from_winner {
            // An acceptable assert refreshes the winner; an inferior one
            // (an AssertCancel too) ends the loss.
            return if received > my {
                self.lose(now, received)
            } else {
                self.reset()
            };
        }
        if self.winner.is_none_or(|w| *received > w) {
            self.lose(now, received)
        } else {
            vec![]
        }
    }

    /// The Assert Timer (4.6.1). The winner sends again; the loser goes
    /// back to `NoInfo`.
    pub fn poll(&mut self, now: Instant, my: &AssertMetric) -> Vec<AssertAction> {
        if self.timer.is_none_or(|t| t > now) {
            return vec![];
        }
        match self.state {
            AssertState::Winner => self.win(now, my),
            _ => self.reset(),
        }
    }

    /// When the Assert Timer fires.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.timer
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> AssertState {
        self.state
    }

    /// The current winner (ourselves when we won).
    #[must_use]
    pub fn winner(&self) -> Option<&AssertMetric> {
        self.winner.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(preference: u32, metric: u32, addr: &str) -> AssertMetric {
        AssertMetric {
            rpt: false,
            preference,
            metric,
            address: addr.parse().unwrap(),
        }
    }

    fn my() -> AssertMetric {
        m(110, 20, "10.0.0.5")
    }

    #[test]
    fn metric_order() {
        let base = m(110, 20, "10.0.0.5");
        assert!(m(100, 99, "10.0.0.1") > base, "lower preference");
        assert!(m(110, 10, "10.0.0.1") > base, "lower metric");
        assert!(m(110, 20, "10.0.0.9") > base, "higher address");
        assert!(
            AssertMetric {
                rpt: true,
                ..m(0, 0, "10.0.0.9")
            } < base,
            "SPT beats RPT"
        );
        assert!(infinite_metric("10.0.0.9".parse().unwrap()) < base);
        assert_eq!(base.partial_cmp(&base), Some(Ordering::Equal));
    }

    #[test]
    fn noinfo_data_wins_and_winner_refreshes() {
        let t0 = Instant::now();
        let mut a = AssertMachine::default();
        assert_eq!(
            a.on_data_on_oif(t0, &my()),
            [AssertAction::SendAssert(my())]
        );
        assert_eq!(a.state(), AssertState::Winner);
        assert_eq!(a.winner(), Some(&my()));
        assert_eq!(a.next_deadline(), Some(t0 + Duration::from_secs(177)));
        assert_eq!(a.on_data_on_oif(t0, &my()), []);
        assert_eq!(a.poll(t0, &my()), []);
        let t1 = t0 + Duration::from_secs(177);
        assert_eq!(a.poll(t1, &my()), [AssertAction::SendAssert(my())]);
        assert_eq!(a.next_deadline(), Some(t1 + Duration::from_secs(177)));
    }

    #[test]
    fn noinfo_asserts() {
        let t0 = Instant::now();
        let worse = m(120, 1, "10.0.0.9");
        let better = m(100, 1, "10.0.0.9");
        let mut a = AssertMachine::new();
        assert_eq!(a.on_assert(t0, &worse, &my(), false), []);
        assert_eq!(a.state(), AssertState::NoInfo);
        assert_eq!(a.poll(t0, &my()), [], "no timer in NoInfo");
        assert_eq!(
            a.on_assert(t0, &worse, &my(), true),
            [AssertAction::SendAssert(my())]
        );
        assert_eq!(a.state(), AssertState::Winner);
        let mut a = AssertMachine::new();
        assert_eq!(
            a.on_assert(t0, &better, &my(), true),
            [AssertAction::PruneOif]
        );
        assert_eq!(a.state(), AssertState::Loser);
        assert_eq!(a.winner(), Some(&better));
        assert_eq!(a.next_deadline(), Some(t0 + Duration::from_secs(180)));
    }

    #[test]
    fn winner_transitions() {
        let t0 = Instant::now();
        let mut a = AssertMachine::new();
        a.on_data_on_oif(t0, &my());
        assert_eq!(
            a.on_assert(t0, &m(200, 1, "10.0.0.9"), &my(), true),
            [AssertAction::SendAssert(my())]
        );
        assert_eq!(
            a.on_assert(t0, &m(1, 1, "10.0.0.9"), &my(), true),
            [AssertAction::PruneOif]
        );
        assert_eq!(a.state(), AssertState::Loser);
        let mut a = AssertMachine::new();
        a.on_data_on_oif(t0, &my());
        assert_eq!(
            a.on_assert(t0, &m(200, 1, "10.0.0.9"), &my(), false),
            [AssertAction::SendAssertCancel]
        );
        assert_eq!(a.state(), AssertState::NoInfo);
        assert_eq!(a.winner(), None);
    }

    #[test]
    fn loser_transitions() {
        let t0 = Instant::now();
        let w = m(100, 1, "10.0.0.9");
        let lose = |a: &mut AssertMachine| a.on_assert(t0, &w, &my(), true);
        // Acceptable assert from the winner: refresh, still a loser.
        let mut a = AssertMachine::new();
        lose(&mut a);
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(a.on_assert(t1, &m(100, 5, "10.0.0.9"), &my(), true), []);
        assert_eq!(a.next_deadline(), Some(t1 + Duration::from_secs(180)));
        // Inferior assert (AssertCancel) from the winner: NoInfo.
        let cancel = infinite_metric("10.0.0.9".parse().unwrap());
        assert_eq!(
            a.on_assert(t1, &cancel, &my(), true),
            [AssertAction::RestoreOif]
        );
        assert_eq!(a.state(), AssertState::NoInfo);
        // A better router takes over; a worse other router is ignored.
        let mut a = AssertMachine::new();
        lose(&mut a);
        let best = m(50, 1, "10.0.0.7");
        assert_eq!(a.on_assert(t0, &m(105, 1, "10.0.0.8"), &my(), true), []);
        assert_eq!(a.on_assert(t0, &best, &my(), true), []);
        assert_eq!(a.winner(), Some(&best));
        // CouldAssert false: NoInfo.
        assert_eq!(
            a.on_assert(t0, &best, &my(), false),
            [AssertAction::RestoreOif]
        );
        // The timer ends the loss.
        let mut a = AssertMachine::new();
        lose(&mut a);
        assert_eq!(a.on_data_on_oif(t0, &my()), []);
        assert_eq!(
            a.poll(t0 + Duration::from_secs(180), &my()),
            [AssertAction::RestoreOif]
        );
        assert_eq!(a.state(), AssertState::NoInfo);
    }

    #[test]
    fn loser_without_winner_takes_any_assert() {
        // Defensive branch: a Loser always has a winner, but the code does
        // not rely on it.
        let t0 = Instant::now();
        let mut a = AssertMachine {
            state: AssertState::Loser,
            winner: None,
            timer: None,
        };
        let w = m(1, 1, "10.0.0.9");
        assert_eq!(a.on_assert(t0, &w, &my(), true), []);
        assert_eq!(a.winner(), Some(&w));
    }
}
