//! Where a phase's time goes (#1771): every log wait (`Logs::wait_over`) and
//! every `assert_quiet` sleep adds its duration here; `run_phase` resets the
//! counters, then prints them in the phase's time line. Concurrent calls
//! (`join_all` over two routers) add up, so `waits` can exceed the phase.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static WAITS_MS: AtomicU64 = AtomicU64::new(0);
static QUIET_MS: AtomicU64 = AtomicU64::new(0);

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

pub fn add_wait(d: Duration) {
    WAITS_MS.fetch_add(ms(d), Ordering::Relaxed);
}

pub fn add_quiet(d: Duration) {
    QUIET_MS.fetch_add(ms(d), Ordering::Relaxed);
}

/// `(waits, quiet)` since the last call, and resets both.
pub fn take() -> (Duration, Duration) {
    (
        Duration::from_millis(WAITS_MS.swap(0, Ordering::Relaxed)),
        Duration::from_millis(QUIET_MS.swap(0, Ordering::Relaxed)),
    )
}

/// The phase time line; it holds neither `===` nor `<word>: FAILED:`, so the
/// `e2e-result-line.sh` greps never see it. `tools/ci/e2e-phase-times.sh`
/// parses it.
pub fn line(
    name: &str,
    ok: bool,
    took: Duration,
    (waits, quiet): (Duration, Duration),
    budget: Duration,
) -> String {
    let over = if took > budget { " OVER" } else { "" };
    format!(
        "[nos-e2e] phase {name} {} {}s (waits {}s, quiet {}s) budget {}s{over}",
        if ok { "PASS" } else { "FAIL" },
        took.as_secs(),
        waits.as_secs(),
        quiet.as_secs(),
        budget.as_secs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_add_and_reset() {
        // One test owns the statics: parallel tests would race on them.
        let _ = take();
        add_wait(Duration::from_millis(1500));
        add_wait(Duration::from_millis(500));
        add_quiet(Duration::from_secs(3));
        assert_eq!(take(), (Duration::from_secs(2), Duration::from_secs(3)));
        assert_eq!(take(), (Duration::ZERO, Duration::ZERO));
    }

    #[test]
    fn the_line() {
        let s = Duration::from_secs;
        assert_eq!(
            line("ospf", true, s(42), (s(30), s(5)), s(60)),
            "[nos-e2e] phase ospf PASS 42s (waits 30s, quiet 5s) budget 60s"
        );
        assert_eq!(
            line("lacp", false, s(61), (s(0), s(0)), s(60)),
            "[nos-e2e] phase lacp FAIL 61s (waits 0s, quiet 0s) budget 60s OVER"
        );
    }
}
