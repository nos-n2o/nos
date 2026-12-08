//! Build-time clock rule shared by `nos-ztpd` and `nos-ntpd`'s NTS-KE client.

/// When this binary was built (seconds since the epoch, from `build.rs`).
pub const BUILD_UNIX: i64 = {
    // `parse` is not const; the env text is a decimal literal.
    let b = env!("NOS_BUILD_UNIX").as_bytes();
    let mut i = 0;
    let mut n: i64 = 0;
    while i < b.len() {
        n = n * 10 + (b[i] - b'0') as i64;
        i += 1;
    }
    n
};

/// Date check. A clock before the build time is not trusted (a router with no
/// NTP boots at 1970): then `notBefore` is skipped. `notAfter` always applies.
pub fn dates_ok(not_before: i64, not_after: i64, now: i64, build: i64) -> bool {
    now <= not_after && (now < build || now >= not_before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert!(dates_ok(10, 20, 15, 5));
        assert!(!dates_ok(10, 20, 25, 5));
        assert!(!dates_ok(10, 20, 5, 1));
        assert!(dates_ok(10, 20, 5, 100));
        assert!(!dates_ok(10, 20, 25, 100));
        const { assert!(BUILD_UNIX > 1_700_000_000) };
    }
}
