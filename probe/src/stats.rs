//! Round-trip statistics, integer only (microseconds): count, mean, min,
//! max, last and the standard deviation from the sum of squares.

/// Running statistics of one series.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rtt {
    n: u32,
    sum: u128,
    sumsq: u128,
    min: u64,
    max: u64,
    last: u64,
}

impl Rtt {
    /// Adds one sample.
    pub fn add(&mut self, us: u64) {
        if self.n == 0 || us < self.min {
            self.min = us;
        }
        self.max = self.max.max(us);
        self.last = us;
        self.n += 1;
        self.sum += u128::from(us);
        self.sumsq += u128::from(us) * u128::from(us);
    }

    /// Samples so far.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.n
    }

    /// Mean.
    #[must_use]
    pub fn avg(&self) -> Option<u64> {
        let n = u128::from(self.n);
        (n > 0).then(|| u64::try_from(self.sum / n).unwrap_or(u64::MAX))
    }

    /// Smallest sample.
    #[must_use]
    pub fn min(&self) -> Option<u64> {
        (self.n > 0).then_some(self.min)
    }

    /// Largest sample.
    #[must_use]
    pub fn max(&self) -> Option<u64> {
        (self.n > 0).then_some(self.max)
    }

    /// Latest sample.
    #[must_use]
    pub fn last(&self) -> Option<u64> {
        (self.n > 0).then_some(self.last)
    }

    /// Population standard deviation.
    #[must_use]
    pub fn stdev(&self) -> Option<u64> {
        let n = u128::from(self.n);
        if n == 0 {
            return None;
        }
        let mean = self.sum / n;
        let var = (self.sumsq / n).saturating_sub(mean * mean);
        Some(u64::try_from(var.isqrt()).unwrap_or(u64::MAX))
    }
}

/// Loss in tenths of a percent (rounded down).
#[must_use]
pub fn loss_permille(sent: u32, received: u32) -> u32 {
    if sent == 0 {
        return 0;
    }
    let lost = u64::from(sent.saturating_sub(received));
    u32::try_from(lost * 1000 / u64::from(sent)).unwrap_or(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_has_nothing() {
        let r = Rtt::default();
        assert_eq!(
            (r.avg(), r.min(), r.max(), r.last(), r.stdev()),
            (None, None, None, None, None)
        );
    }

    #[test]
    fn known_series() {
        let mut r = Rtt::default();
        for v in [2000, 4000, 4000, 4000, 5000, 5000, 7000, 9000] {
            r.add(v);
        }
        assert_eq!(r.count(), 8);
        assert_eq!(r.avg(), Some(5000));
        assert_eq!(
            (r.min(), r.max(), r.last()),
            (Some(2000), Some(9000), Some(9000))
        );
        // The textbook series with sigma 2000.
        assert_eq!(r.stdev(), Some(2000));
    }

    #[test]
    fn loss() {
        assert_eq!(loss_permille(0, 0), 0);
        assert_eq!(loss_permille(3, 3), 0);
        assert_eq!(loss_permille(3, 0), 1000);
        assert_eq!(loss_permille(3, 2), 333);
        assert_eq!(loss_permille(1, 2), 0);
    }
}
