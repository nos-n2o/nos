//! What to do with the selected offset (settled step policy, #1769).

/// Up to this offset the kernel PLL slews.
pub const SLEW_MAX_NS: i64 = 125_000_000;
/// Above this a later step is refused (`ntp panic`).
pub const PANIC_NS: i64 = 1_000_000_000_000;
/// A step above this makes the watchdog re-issue certificates (seconds).
pub const PKI_STEP_SECS: i64 = 60;

/// The decision for one offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Slew by this offset.
    Slew(i64),
    /// Step the clock by this offset; `warn` asks for a warning log.
    Step {
        /// Offset to add, nanoseconds.
        offset_ns: i64,
        /// Log at `warn`.
        warn: bool,
    },
    /// Do nothing and report `ntp panic`.
    Refuse,
}

/// First sync: any offset steps (a small one slews). Later: slew up to
/// 125 ms, step up to 1000 s with a warning, refuse above.
pub fn decide(offset_ns: i64, first_sync: bool) -> Action {
    let a = offset_ns.unsigned_abs();
    if a <= SLEW_MAX_NS as u64 {
        Action::Slew(offset_ns)
    } else if first_sync {
        Action::Step {
            offset_ns,
            warn: false,
        }
    } else if a <= PANIC_NS as u64 {
        Action::Step {
            offset_ns,
            warn: true,
        }
    } else {
        Action::Refuse
    }
}

/// A step this large moves the clock past certificate dates.
pub fn needs_pki_refresh(offset_ns: i64) -> bool {
    offset_ns.unsigned_abs() > (PKI_STEP_SECS as u64) * 1_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy() {
        assert_eq!(decide(50_000_000, false), Action::Slew(50_000_000));
        assert_eq!(decide(-125_000_000, false), Action::Slew(-125_000_000));
        let big = 3_600_000_000_000;
        assert_eq!(
            decide(big, true),
            Action::Step {
                offset_ns: big,
                warn: false
            }
        );
        assert_eq!(
            decide(-2_000_000_000, false),
            Action::Step {
                offset_ns: -2_000_000_000,
                warn: true
            }
        );
        assert_eq!(decide(2_000_000_000_000, false), Action::Refuse);
        // First sync steps even an hour.
        assert!(matches!(
            decide(2_000_000_000_000, true),
            Action::Step { .. }
        ));
    }

    #[test]
    fn pki_threshold() {
        assert!(!needs_pki_refresh(60_000_000_000));
        assert!(needs_pki_refresh(61_000_000_000));
        assert!(needs_pki_refresh(-3_600_000_000_000));
    }
}
