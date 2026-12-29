//! Which measured delay the IGPs advertise (RFC 7471 and RFC 8570, sections 5
//! to 7): every change floods an LSA or LSP and runs a new SPF everywhere, so
//! most changes stay here. Pure: the clock is an argument.
//!
//! [`Damping::on_interval`] runs at the end of each measurement interval, and
//! only there: the hold time is thus rounded up to a measurement interval.

use std::time::{Duration, Instant};

use nos_proto::schema::StampProfile;
use nos_proto::LinkDelayState;

/// The damping part of a `stamp-profile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    /// Time between two comparisons.
    pub interval: Duration,
    /// Smallest change, percent of the advertised minimum.
    pub threshold: u16,
    /// Smallest change, microseconds.
    pub floor: u32,
    /// A larger change than this, percent, does not wait for `interval`.
    pub accelerated: Option<u16>,
    /// How long a value lives without a new result.
    pub hold: Duration,
}

impl From<&StampProfile> for Rules {
    fn from(p: &StampProfile) -> Self {
        Self {
            interval: Duration::from_secs(p.advertise_interval.into()),
            threshold: p.advertise_threshold,
            floor: p.advertise_minimum_change,
            accelerated: p.accelerated_threshold,
            hold: Duration::from_secs(p.effective_hold_time().into()),
        }
    }
}

/// The advertised value of one link.
#[derive(Debug)]
pub struct Damping {
    rules: Rules,
    state: LinkDelayState,
    compared: Instant,
    last_result: Instant,
}

impl Damping {
    /// Nothing measured yet.
    #[must_use]
    pub fn new(rules: Rules, now: Instant) -> Self {
        Self {
            rules,
            state: LinkDelayState::Pending,
            compared: now,
            last_result: now,
        }
    }

    /// What the IGPs advertise.
    #[must_use]
    pub fn state(&self) -> LinkDelayState {
        self.state
    }

    /// Whether the change from `old` to `new` reaches `percent` and the floor.
    fn moved(&self, old: u32, new: u32, percent: u16) -> bool {
        let d = u64::from(old.abs_diff(new));
        d > 0 && d >= u64::from(self.rules.floor) && d * 100 >= u64::from(percent) * u64::from(old)
    }

    /// A measurement interval ended, with its minimum and maximum delay if it
    /// had one: whether [`Self::state`] changed.
    pub fn on_interval(&mut self, result: Option<(u32, u32)>, now: Instant) -> bool {
        let Some((min, max)) = result else {
            let over = now.saturating_duration_since(self.last_result) >= self.rules.hold;
            if over && self.state != LinkDelayState::Lost {
                self.state = LinkDelayState::Lost;
                return true;
            }
            return false;
        };
        self.last_result = now;
        let due = now.saturating_duration_since(self.compared) >= self.rules.interval;
        let advertise = match self.state {
            LinkDelayState::Pending | LinkDelayState::Lost => true,
            LinkDelayState::Valid { min: old, .. } => {
                (due && self.moved(old, min, self.rules.threshold))
                    || self
                        .rules
                        .accelerated
                        .is_some_and(|p| self.moved(old, min, p))
            }
        };
        if due || advertise {
            self.compared = now;
        }
        if advertise {
            self.state = LinkDelayState::Valid { min, max };
        }
        advertise
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn valid(min: u32, max: u32) -> LinkDelayState {
        LinkDelayState::Valid { min, max }
    }

    /// 30 s measurement, 120 s advertisement, 10 %, 100 us, hold 120 s.
    struct Bench(Damping, Instant);

    impl Bench {
        fn new(accelerated: Option<u16>) -> Self {
            let rules = Rules::from(&StampProfile {
                accelerated_threshold: accelerated,
                ..StampProfile::default()
            });
            let t = Instant::now();
            Self(Damping::new(rules, t), t)
        }
        /// The end of the next measurement interval.
        fn next(&mut self, r: Option<(u32, u32)>) -> bool {
            self.1 += Duration::from_secs(30);
            self.0.on_interval(r, self.1)
        }
        /// How many of the next `n` intervals change the value.
        fn floods(&mut self, n: usize, r: (u32, u32)) -> usize {
            (0..n).filter(|_| self.next(Some(r))).count()
        }
    }

    #[test]
    fn the_first_result_is_advertised_at_once() {
        let mut b = Bench::new(None);
        assert_eq!(b.0.state(), LinkDelayState::Pending);
        assert!(b.next(Some((5000, 6000))));
        assert_eq!(b.0.state(), valid(5000, 6000));
    }

    #[test]
    fn a_change_waits_for_the_advertisement_interval() {
        let mut b = Bench::new(None);
        b.next(Some((5000, 6000)));
        assert_eq!(b.floods(3, (10_000, 11_000)), 0);
        assert!(b.next(Some((10_000, 11_000))));
        assert_eq!(b.0.state(), valid(10_000, 11_000));
        // A short peak between two comparisons is never sent.
        assert_eq!(b.floods(2, (90_000, 90_000)), 0);
        assert_eq!(b.floods(10, (10_000, 11_000)), 0);
    }

    #[test]
    fn small_changes_and_the_maximum_alone_never_flood() {
        // Under 10 % (20 ms to 20.5 ms is the e2e case), over the floor.
        let mut b2 = Bench::new(None);
        b2.next(Some((10_000, 10_100)));
        assert_eq!(b2.floods(20, (10_250, 10_400)), 0);
        assert_eq!(b2.floods(20, (10_000, 900_000)), 0);
        // Exactly 10 %.
        assert_eq!(b2.floods(4, (11_000, 11_000)), 1);
        // Over 10 %, under the floor of 100 us.
        let mut b3 = Bench::new(Some(10));
        b3.next(Some((200, 300)));
        assert_eq!(b3.floods(20, (299, 300)), 0);
        assert_eq!(b3.floods(20, (300, 300)), 1);
        assert_eq!(b3.0.state(), valid(300, 300));
    }

    #[test]
    fn no_threshold_still_needs_a_change() {
        let mut b = Bench::new(None);
        b.0.rules.threshold = 0;
        b.0.rules.floor = 0;
        b.next(Some((5000, 6000)));
        assert_eq!(b.floods(8, (5000, 7000)), 0);
        assert_eq!(b.floods(8, (5001, 7000)), 1);
    }

    #[test]
    fn accelerated_does_not_wait_and_restarts_the_interval() {
        let mut b = Bench::new(Some(50));
        b.next(Some((10_000, 10_000)));
        assert!(!b.next(Some((14_000, 14_000))), "40 % waits");
        assert!(b.next(Some((15_000, 15_000))), "50 % does not");
        assert_eq!(b.floods(3, (20_000, 20_000)), 0, "33 % waits again");
        assert!(b.next(Some((20_000, 20_000))));
        assert!(b.next(Some((9_000, 9_000))), "a decrease counts too");
    }

    #[test]
    fn hold_then_lost_then_back() {
        let mut b = Bench::new(None);
        b.next(Some((5000, 6000)));
        assert!(!b.next(None) && !b.next(None) && !b.next(None));
        assert_eq!(b.0.state(), valid(5000, 6000), "held");
        assert!(b.next(None));
        assert_eq!(b.0.state(), LinkDelayState::Lost);
        assert!(!b.next(None), "only once");
        assert!(b.next(Some((5000, 6000))), "back at once");
        assert_eq!(b.0.state(), valid(5000, 6000));
        // One good interval restarts the hold time.
        assert!(!b.next(None) && !b.next(None) && !b.next(None));
        b.next(Some((5000, 6000)));
        assert!(!b.next(None));
    }

    #[test]
    fn a_session_that_never_answers_is_lost_after_the_hold_time() {
        let mut b = Bench::new(None);
        assert!(!b.next(None) && !b.next(None) && !b.next(None));
        assert_eq!(b.0.state(), LinkDelayState::Pending);
        assert!(b.next(None));
        assert_eq!(b.0.state(), LinkDelayState::Lost);
    }
}
