//! The packet-rate limit of the stateless reflectors (S-BFD, STAMP).

use std::time::{Duration, Instant};

/// A token bucket, pure: `now` is an argument.
#[derive(Debug)]
pub struct Bucket {
    rate: u64,
    burst: u64,
    tokens: u64,
    last: Instant,
}

impl Bucket {
    /// A full bucket of `burst` tokens, refilled at `rate` tokens a second.
    #[must_use]
    pub fn new(rate: u64, burst: u64, now: Instant) -> Self {
        Self {
            rate,
            burst,
            tokens: burst,
            last: now,
        }
    }

    /// Takes one token, `false` when there is none.
    pub fn take(&mut self, now: Instant) -> bool {
        let us =
            u64::try_from(now.saturating_duration_since(self.last).as_micros()).unwrap_or(u64::MAX);
        let add = us.saturating_mul(self.rate) / 1_000_000;
        if add > 0 {
            // Keep the remainder: only advance by the time the tokens paid for.
            self.last += Duration::from_micros(add * 1_000_000 / self.rate);
            self.tokens = (self.tokens + add).min(self.burst);
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_then_the_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::new(1000, 5, t0);
        assert_eq!((0..10).filter(|_| b.take(t0)).count(), 5);
        // 2.5 ms pay for two tokens, and the half stays.
        assert_eq!(
            (0..10)
                .filter(|_| b.take(t0 + Duration::from_micros(2500)))
                .count(),
            2
        );
        assert!(b.take(t0 + Duration::from_millis(3)));
        // Never more than the burst.
        let later = t0 + Duration::from_secs(9);
        assert_eq!((0..10).filter(|_| b.take(later)).count(), 5);
    }
}
