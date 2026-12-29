//! The results of one measurement interval. Pure.

use nos_proto::StampResult;

/// The largest delay the IGP attributes hold (24 bits), microseconds.
const MAX_DELAY_US: u64 = 0x00ff_ffff;

/// A delay in microseconds, 1 to 16777215: 0 is not a delay a link can have,
/// and the config refuses it for the static value too.
#[must_use]
pub fn micros(ns: u64) -> u32 {
    u32::try_from((ns / 1000).clamp(1, MAX_DELAY_US)).unwrap_or(u32::MAX)
}

/// The samples of the running measurement interval.
#[derive(Debug, Default)]
pub struct Interval {
    answered: u32,
    lost: u32,
    samples: u64,
    min: u64,
    max: u64,
    sum: u64,
    jitter_sum: u64,
    jitter_n: u64,
    /// The delay before this one; it lives on into the next interval.
    previous: Option<u64>,
}

impl Interval {
    /// One answered probe with its delay (nanoseconds), or without one when the
    /// sample was discarded.
    pub fn answered(&mut self, delay: Option<u64>) {
        self.answered += 1;
        let Some(d) = delay else { return };
        self.min = if self.samples == 0 {
            d
        } else {
            self.min.min(d)
        };
        self.max = self.max.max(d);
        self.sum += d;
        self.samples += 1;
        if let Some(p) = self.previous.replace(d) {
            self.jitter_sum += p.abs_diff(d);
            self.jitter_n += 1;
        }
    }

    /// One probe without an answer.
    pub fn lost(&mut self) {
        self.lost += 1;
    }

    /// Ends the interval and starts the next one. `None` when no probe had an
    /// outcome: that says nothing about the path.
    pub fn close(&mut self) -> Option<StampResult> {
        let next = Self {
            previous: self.previous,
            ..Self::default()
        };
        let i = std::mem::replace(self, next);
        let probes = i.answered + i.lost;
        if probes == 0 {
            return None;
        }
        let some = |v: u64| (i.samples > 0).then(|| micros(v));
        Some(StampResult {
            probes,
            lost: i.lost,
            min_delay_us: some(i.min),
            avg_delay_us: some(i.sum / i.samples.max(1)),
            max_delay_us: some(i.max),
            jitter_us: (i.jitter_n > 0)
                .then(|| u32::try_from(i.jitter_sum / i.jitter_n / 1000).unwrap_or(u32::MAX)),
            loss_percent: u8::try_from((u64::from(i.lost) * 100).div_ceil(u64::from(probes)))
                .unwrap_or(100),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_max_average_jitter_and_loss() {
        let mut i = Interval::default();
        for d in [2_000_000, 1_000_000, 4_000_000] {
            i.answered(Some(d));
        }
        i.lost();
        assert_eq!(
            i.close(),
            Some(StampResult {
                probes: 4,
                lost: 1,
                min_delay_us: Some(1000),
                avg_delay_us: Some(2333),
                max_delay_us: Some(4000),
                jitter_us: Some(2000), // (1 ms + 3 ms) / 2
                loss_percent: 25,
            })
        );
        // The next interval starts empty, and its jitter knows the last delay.
        i.answered(Some(4_500_000));
        let r = i.close().unwrap();
        assert_eq!((r.min_delay_us, r.jitter_us), (Some(4500), Some(500)));
    }

    #[test]
    fn no_outcome_no_sample_and_limits() {
        let mut i = Interval::default();
        assert_eq!(i.close(), None);
        i.answered(None);
        let r = i.close().unwrap();
        assert_eq!((r.probes, r.min_delay_us, r.loss_percent), (1, None, 0));
        i.lost();
        assert_eq!(i.close().unwrap().loss_percent, 100);
        // A single loss is never shown as 0 %.
        (0..999).for_each(|_| i.answered(Some(1)));
        i.lost();
        assert_eq!(i.close().unwrap().loss_percent, 1);
        assert_eq!((micros(1), micros(u64::MAX)), (1, 0x00ff_ffff));
    }
}
