//! The system clock behind a trait: `Linux` (`clock_adjtime`,
//! `clock_settime`, needs `CAP_SYS_TIME`) and `Noop` (the lab: a real step
//! would move the host clock, there is no time namespace). Excluded from the
//! coverage metric like the other drivers; `nos-e2e ntp` runs the read-only
//! `probe` against the real kernel.

#![allow(
    unsafe_code,
    reason = "clock_adjtime/clock_settime: neither std nor socket2 sets the clock"
)]

use std::io;
use std::sync::Mutex;

/// What `nos-ntpd` needs from a clock.
pub trait Clock: Send + Sync {
    /// Unix nanoseconds now.
    fn now_ns(&self) -> i128;
    /// Slew by `offset_ns` (|offset| at most 500 ms) and mark the clock
    /// synchronised (clears `STA_UNSYNC`).
    fn slew(&self, offset_ns: i64) -> io::Result<()>;
    /// Step by `offset_ns`.
    fn step(&self, offset_ns: i64) -> io::Result<()>;
    /// `linux` or `noop`.
    fn name(&self) -> &'static str;
}

/// The real kernel clock.
pub struct Linux;

fn realtime_ns() -> i128 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out pointer for the call.
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &raw mut ts) };
    i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec)
}

impl Clock for Linux {
    fn now_ns(&self) -> i128 {
        realtime_ns()
    }

    fn slew(&self, offset_ns: i64) -> io::Result<()> {
        // SAFETY: `timex` is plain old data; all-zero is a valid value.
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        tx.modes = libc::ADJ_OFFSET
            | libc::ADJ_NANO
            | libc::ADJ_STATUS
            | libc::ADJ_MAXERROR
            | libc::ADJ_ESTERROR;
        tx.offset = offset_ns;
        // PLL on, UNSYNC off: `ntp_adjtime()` is then not `TIME_ERROR`, the
        // check RFC 8915 section 8.5 names.
        tx.status = libc::STA_PLL;
        tx.maxerror = 1000;
        tx.esterror = 1000;
        // SAFETY: `tx` is a valid in/out pointer.
        let r = unsafe { libc::clock_adjtime(libc::CLOCK_REALTIME, &raw mut tx) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn step(&self, offset_ns: i64) -> io::Result<()> {
        let target = realtime_ns() + i128::from(offset_ns);
        let ts = libc::timespec {
            // The field's type is inferred: naming `libc::time_t` is deprecated on musl (#2009).
            tv_sec: target
                .div_euclid(1_000_000_000)
                .try_into()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
            tv_nsec: target.rem_euclid(1_000_000_000) as libc::c_long,
        };
        // SAFETY: `ts` is a valid in pointer.
        let r = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const ts) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        "linux"
    }
}

/// Read-only `adjtimex(0)`: proves the FFI loads without setting anything.
/// Returns the kernel clock state (`TIME_OK`, ...).
pub fn probe() -> io::Result<i32> {
    // SAFETY: all-zero `timex` with `modes = 0` only reads.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::adjtimex(&raw mut tx) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Records what it was asked, changes nothing.
#[derive(Default)]
pub struct Noop {
    /// `(kind, offset_ns)` of every call, oldest first.
    pub calls: Mutex<Vec<(&'static str, i64)>>,
}

impl Clock for Noop {
    fn now_ns(&self) -> i128 {
        realtime_ns()
    }

    fn slew(&self, offset_ns: i64) -> io::Result<()> {
        self.calls.lock().expect("lock").push(("slew", offset_ns));
        Ok(())
    }

    fn step(&self, offset_ns: i64) -> io::Result<()> {
        self.calls.lock().expect("lock").push(("step", offset_ns));
        Ok(())
    }

    fn name(&self) -> &'static str {
        "noop"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_records_and_probe_reads() {
        let n = Noop::default();
        n.step(5).unwrap();
        n.slew(-3).unwrap();
        assert_eq!(*n.calls.lock().unwrap(), vec![("step", 5), ("slew", -3)]);
        assert!(n.now_ns() > 1_700_000_000_000_000_000);
        // Read-only: works without a capability.
        assert!(probe().is_ok());
    }
}
