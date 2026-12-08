//! Per-server clock filter and the cross-server selection (RFC 5905 §10-11,
//! simplified: lowest-delay filter, Marzullo intersection).

use std::collections::VecDeque;

use crate::packet::Sample;

/// Samples kept per server.
pub const FILTER_LEN: usize = 8;
/// Added to each interval half-width (clock precision and path asymmetry).
const MARGIN_NS: i64 = 5_000_000;

/// The last eight samples of one server.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    samples: VecDeque<Sample>,
}

impl Filter {
    /// Add one sample.
    pub fn push(&mut self, s: Sample) {
        if self.samples.len() == FILTER_LEN {
            self.samples.pop_front();
        }
        self.samples.push_back(s);
    }

    /// Forget everything (after a step the offsets are stale).
    pub fn clear(&mut self) {
        self.samples.clear();
    }

    /// The sample with the lowest delay.
    pub fn best(&self) -> Option<Sample> {
        self.samples.iter().min_by_key(|s| s.delay_ns).copied()
    }

    /// RMS of the offset differences to the best sample, nanoseconds.
    pub fn jitter_ns(&self) -> u64 {
        let Some(best) = self.best() else { return 0 };
        let n = self.samples.len().saturating_sub(1).max(1) as f64;
        let sum: f64 = self
            .samples
            .iter()
            .map(|s| ((s.offset_ns - best.offset_ns) as f64).powi(2))
            .sum();
        (sum / n).sqrt() as u64
    }
}

/// One server entering selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Index in the caller's list.
    pub id: usize,
    /// Best offset.
    pub offset_ns: i64,
    /// Its delay.
    pub delay_ns: i64,
    /// `prefer` in the config.
    pub prefer: bool,
}

/// Outcome of selection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    /// The server the clock follows.
    pub selected: Option<usize>,
    /// Servers whose interval does not meet the majority.
    pub falsetickers: Vec<usize>,
}

/// Pick the server to follow. With one or two candidates the best one is
/// used (nothing to cross-check); with three or more, falsetickers are cut
/// by interval intersection first.
pub fn select(cands: &[Candidate]) -> Selection {
    let n = cands.len();
    let mut true_ids: Vec<usize> = cands.iter().map(|c| c.id).collect();
    if n >= 3 {
        let iv = |c: &Candidate| {
            (
                c.offset_ns - c.delay_ns / 2 - MARGIN_NS,
                c.offset_ns + c.delay_ns / 2 + MARGIN_NS,
            )
        };
        // Allow 0, 1, .. falsetickers while a majority remains.
        for f in 0..n.div_ceil(2) {
            let need = n - f;
            if need * 2 <= n {
                break;
            }
            let mut ends: Vec<(i64, i32)> = Vec::new();
            for c in cands {
                let (lo, hi) = iv(c);
                ends.push((lo, 1));
                ends.push((hi, -1));
            }
            // Entering before leaving at equal offsets.
            ends.sort_by_key(|e| (e.0, -e.1));
            let (mut count, mut found) = (0usize, None);
            for (i, (off, kind)) in ends.iter().enumerate() {
                count = (count as i64 + i64::from(*kind)) as usize;
                if *kind == 1 && count >= need {
                    let hi = ends[i + 1..]
                        .iter()
                        .find(|e| e.1 == -1)
                        .map_or(*off, |e| e.0);
                    found = Some((*off, hi));
                    break;
                }
            }
            if let Some((lo, hi)) = found {
                true_ids = cands
                    .iter()
                    .filter(|c| {
                        let (a, b) = iv(c);
                        a <= hi && b >= lo
                    })
                    .map(|c| c.id)
                    .collect();
                break;
            }
            if f + 1 == n.div_ceil(2) {
                return Selection::default();
            }
        }
    }
    let falsetickers = cands
        .iter()
        .map(|c| c.id)
        .filter(|i| !true_ids.contains(i))
        .collect();
    let pool = cands.iter().filter(|c| true_ids.contains(&c.id));
    let selected = pool.min_by_key(|c| (!c.prefer, c.delay_ns)).map(|c| c.id);
    Selection {
        selected,
        falsetickers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: usize, off_ms: i64, delay_ms: i64, prefer: bool) -> Candidate {
        Candidate {
            id,
            offset_ns: off_ms * 1_000_000,
            delay_ns: delay_ms * 1_000_000,
            prefer,
        }
    }

    fn s(off: i64, delay: i64) -> Sample {
        Sample {
            offset_ns: off,
            delay_ns: delay,
            stratum: 2,
        }
    }

    #[test]
    fn filter_keeps_lowest_delay_and_eight() {
        let mut f = Filter::default();
        assert!(f.best().is_none());
        for i in 0..10 {
            f.push(s(i, 100 - i));
        }
        assert_eq!(f.samples.len(), FILTER_LEN);
        assert_eq!(f.best().unwrap().delay_ns, 91);
        assert!(f.jitter_ns() > 0);
        f.clear();
        assert!(f.best().is_none());
    }

    #[test]
    fn one_or_two_use_the_best() {
        assert_eq!(select(&[]).selected, None);
        assert_eq!(select(&[c(0, 5, 10, false)]).selected, Some(0));
        let two = [c(0, 5000, 10, false), c(1, 0, 20, false)];
        assert_eq!(select(&two).selected, Some(0));
        let pref = [c(0, 5000, 10, false), c(1, 0, 20, true)];
        assert_eq!(select(&pref).selected, Some(1));
    }

    #[test]
    fn a_falseticker_is_cut() {
        let v = [
            c(0, 1, 10, false),
            c(1, 10_000, 5, false),
            c(2, 2, 20, false),
        ];
        let r = select(&v);
        assert_eq!(r.falsetickers, vec![1]);
        assert_eq!(r.selected, Some(0));
    }

    #[test]
    fn no_majority_selects_nothing() {
        let v = [
            c(0, 0, 2, false),
            c(1, 10_000, 2, false),
            c(2, 20_000, 2, false),
        ];
        assert_eq!(select(&v).selected, None);
    }

    #[test]
    fn prefer_wins_among_truechimers() {
        let v = [c(0, 1, 10, false), c(1, 2, 30, true), c(2, 0, 5, false)];
        assert_eq!(select(&v).selected, Some(1));
    }
}
