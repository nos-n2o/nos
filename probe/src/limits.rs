//! What a session may ask for: input validation against `Config.probe_policy`
//! and the fixed ranges, the destination rule, the per-session token bucket
//! and the session slots. Pure.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_proto::schema::ProbePolicy;
use nos_proto::{CaptureSpec, ProbeKind, ProbeSpec, TraceMethod};

/// Probes one session may send, whatever the policy.
pub const MAX_PROBES: u32 = 2000;
const TIMEOUT_MS: (u32, u32) = (100, 5000);
const INTERVAL_MAX_MS: u32 = 10_000;

/// A validated session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The tool.
    pub kind: ProbeKind,
    /// Probes (ping) or cycles (mtr).
    pub count: u32,
    /// Payload bytes.
    pub size: u32,
    /// Between two probes.
    pub interval: Duration,
    /// Wait for one reply.
    pub timeout: Duration,
    /// Ping TTL.
    pub ttl: u8,
    /// Last hop.
    pub max_hops: u8,
    /// Probes per hop (traceroute).
    pub queries: u8,
    /// Traceroute packet.
    pub method: TraceMethod,
    /// Don't fragment.
    pub df: bool,
    /// The session ends at this cap.
    pub max_duration: Duration,
    /// Packets per second.
    pub rate_pps: u32,
}

fn within(name: &str, v: u32, lo: u32, hi: u32) -> Result<u32, String> {
    if (lo..=hi).contains(&v) {
        Ok(v)
    } else {
        Err(format!("{name} {v} is outside {lo}..={hi}"))
    }
}

/// Checks `spec` against `policy`.
pub fn plan(spec: &ProbeSpec, policy: &ProbePolicy) -> Result<Plan, String> {
    let kind = spec.kind;
    let ping = kind == ProbeKind::Ping;
    let trace = kind == ProbeKind::Traceroute;
    let count = if trace {
        1
    } else {
        within(
            "count",
            spec.count.unwrap_or(if ping { 5 } else { 10 }),
            1,
            policy.max_count,
        )?
    };
    let size = within(
        "size",
        spec.size.unwrap_or(56.min(policy.max_size)),
        0,
        policy.max_size,
    )?;
    let interval_ms = within(
        "interval",
        spec.interval_ms.unwrap_or(1000.max(policy.min_interval_ms)),
        policy.min_interval_ms,
        INTERVAL_MAX_MS,
    )?;
    let timeout_ms = within(
        "timeout",
        spec.timeout_ms.unwrap_or(1000),
        TIMEOUT_MS.0,
        TIMEOUT_MS.1,
    )?;
    let hops_max = if trace { 64 } else { 30 };
    let max_hops = within(
        "max-hops",
        u32::from(spec.max_hops.unwrap_or(30)),
        1,
        hops_max,
    )?;
    let queries = if trace {
        within("queries", u32::from(spec.queries.unwrap_or(3)), 1, 5)?
    } else {
        1
    };
    let ttl = within("ttl", u32::from(spec.ttl.unwrap_or(64)), 1, 255)?;
    let probes = match kind {
        ProbeKind::Ping => count,
        ProbeKind::Mtr => count.saturating_mul(max_hops),
        ProbeKind::Traceroute => max_hops * queries,
    };
    if probes > MAX_PROBES {
        return Err(format!("{probes} probes is over the limit of {MAX_PROBES}"));
    }
    if kind != ProbeKind::Traceroute {
        let total_ms = u64::from(count) * u64::from(interval_ms) + u64::from(timeout_ms);
        if total_ms > u64::from(policy.max_duration_secs) * 1000 {
            return Err(format!(
                "count x interval + timeout takes {total_ms} ms, over max-duration {} s",
                policy.max_duration_secs
            ));
        }
    }
    let narrow = |v: u32| u8::try_from(v).map_err(|e| e.to_string());
    Ok(Plan {
        kind,
        count,
        size,
        interval: Duration::from_millis(u64::from(interval_ms)),
        timeout: Duration::from_millis(u64::from(timeout_ms)),
        ttl: narrow(ttl)?,
        max_hops: narrow(max_hops)?,
        queries: narrow(queries)?,
        method: spec.method.unwrap_or(TraceMethod::Udp),
        df: spec.df_bit,
        max_duration: Duration::from_secs(u64::from(policy.max_duration_secs)),
        rate_pps: policy.rate_pps,
    })
}

/// Fixed ceilings of a capture (#1775); no config keyword raises them.
pub const CAPTURE_MAX_PACKETS: u32 = 10_000;
/// Bytes one capture may send in total.
pub const CAPTURE_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Seconds one capture may run.
pub const CAPTURE_MAX_SECS: u32 = 300;
const SNAPLEN: (u32, u32) = (64, 262_144);

/// A validated capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturePlan {
    /// Stop after this many packets.
    pub count: u32,
    /// Stop after this long.
    pub duration: Duration,
    /// Bytes kept per packet.
    pub snaplen: u32,
}

/// Checks a capture's numbers against the ceilings.
pub fn capture_plan(spec: &CaptureSpec) -> Result<CapturePlan, String> {
    Ok(CapturePlan {
        count: within("count", spec.count.unwrap_or(100), 1, CAPTURE_MAX_PACKETS)?,
        duration: Duration::from_secs(u64::from(within(
            "duration",
            spec.duration_s.unwrap_or(60),
            1,
            CAPTURE_MAX_SECS,
        )?)),
        snaplen: within("size", spec.size.unwrap_or(SNAPLEN.1), SNAPLEN.0, SNAPLEN.1)?,
    })
}

/// Unicast only: no unspecified, multicast or limited broadcast.
pub fn check_destination(ip: IpAddr) -> Result<(), String> {
    let bad = match ip {
        IpAddr::V4(a) => a.is_unspecified() || a.is_multicast() || a.is_broadcast(),
        IpAddr::V6(a) => a.is_unspecified() || a.is_multicast(),
    };
    if bad {
        return Err(format!("{ip} is not a unicast destination"));
    }
    Ok(())
}

/// A token bucket: `rate` packets per second, a burst of one second's worth.
pub struct Bucket {
    rate: u32,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    /// A full bucket.
    #[must_use]
    pub fn new(rate: u32, now: Instant) -> Self {
        Self {
            rate: rate.max(1),
            tokens: f64::from(rate.max(1)),
            at: now,
        }
    }

    /// Takes one token: `None` when sent now, else how long to wait.
    pub fn take(&mut self, now: Instant) -> Option<Duration> {
        let rate = f64::from(self.rate);
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + dt * rate).min(rate);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            None
        } else {
            Some(Duration::from_secs_f64((1.0 - self.tokens) / rate))
        }
    }
}

/// The running sessions: one per user, `max` in total.
#[derive(Clone, Default, Debug)]
pub struct Slots(Arc<Mutex<HashSet<String>>>);

/// A held slot: dropping it frees the user's session.
#[derive(Debug)]
pub struct Slot {
    slots: Slots,
    user: String,
}

impl Slots {
    /// Takes `user`'s slot.
    pub fn acquire(&self, user: &str, max: u32) -> Result<Slot, String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.contains(user) {
            return Err(format!("{user} already has a probe session running"));
        }
        if s.len() >= usize::try_from(max).unwrap_or(usize::MAX) {
            return Err(format!("{max} probe sessions are running"));
        }
        s.insert(user.to_string());
        Ok(Slot {
            slots: self.clone(),
            user: user.to_string(),
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut s = self
            .slots
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.remove(&self.user);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: ProbeKind) -> ProbeSpec {
        ProbeSpec {
            kind,
            host: "192.0.2.1".parse().unwrap(),
            routing_table: None,
            source: None,
            count: None,
            size: None,
            interval_ms: None,
            timeout_ms: None,
            ttl: None,
            max_hops: None,
            queries: None,
            method: None,
            df_bit: false,
        }
    }

    #[test]
    fn defaults_are_valid() {
        let p = ProbePolicy::default();
        let ping = plan(&spec(ProbeKind::Ping), &p).unwrap();
        assert_eq!((ping.count, ping.size, ping.ttl), (5, 56, 64));
        assert_eq!(ping.interval, Duration::from_secs(1));
        assert_eq!(plan(&spec(ProbeKind::Mtr), &p).unwrap().count, 10);
        let t = plan(&spec(ProbeKind::Traceroute), &p).unwrap();
        assert_eq!((t.max_hops, t.queries, t.method), (30, 3, TraceMethod::Udp));
    }

    #[test]
    fn every_boundary() {
        let p = ProbePolicy::default();
        let ping = |f: &dyn Fn(&mut ProbeSpec)| {
            let mut s = spec(ProbeKind::Ping);
            s.interval_ms = Some(100);
            f(&mut s);
            plan(&s, &p)
        };
        assert!(ping(&|s| s.count = Some(100)).is_ok());
        assert!(ping(&|s| s.count = Some(101)).is_err());
        assert!(ping(&|s| s.count = Some(0)).is_err());
        assert!(ping(&|s| s.size = Some(1400)).is_ok());
        assert!(ping(&|s| s.size = Some(1401)).is_err());
        assert!(ping(&|s| s.interval_ms = Some(99)).is_err());
        assert!(ping(&|s| s.interval_ms = Some(10_001)).is_err());
        assert!(ping(&|s| s.timeout_ms = Some(99)).is_err());
        assert!(ping(&|s| s.timeout_ms = Some(5000)).is_ok());
        assert!(ping(&|s| s.timeout_ms = Some(5001)).is_err());
        assert!(ping(&|s| s.ttl = Some(0)).is_err());
        assert!(ping(&|s| s.max_hops = Some(31)).is_err());
        // 100 x 1 s + 1 s is over the 120 s cap only when the interval grows.
        assert!(ping(&|s| (s.count, s.interval_ms) = (Some(100), Some(1191))).is_err());
    }

    #[test]
    fn traceroute_and_mtr_ranges() {
        let p = ProbePolicy::default();
        let mut t = spec(ProbeKind::Traceroute);
        t.max_hops = Some(64);
        assert!(plan(&t, &p).is_ok());
        t.max_hops = Some(65);
        assert!(plan(&t, &p).is_err());
        t.max_hops = None;
        t.queries = Some(6);
        assert!(plan(&t, &p).is_err());
        let mut m = spec(ProbeKind::Mtr);
        m.max_hops = Some(31);
        assert!(plan(&m, &p).is_err());
        m.max_hops = Some(30);
        m.count = Some(67);
        assert!(plan(&m, &p).is_err(), "2010 probes");
        m.count = Some(66);
        assert!(plan(&m, &p).is_ok());
    }

    #[test]
    fn policy_tightens() {
        let p = ProbePolicy {
            max_count: 2,
            ..Default::default()
        };
        let mut s = spec(ProbeKind::Ping);
        s.count = Some(3);
        assert!(plan(&s, &p).is_err());
        s.count = Some(2);
        assert!(plan(&s, &p).is_ok());
    }

    #[test]
    fn destinations() {
        for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
            assert!(check_destination(bad.parse().unwrap()).is_err(), "{bad}");
        }
        for ok in ["192.0.2.1", "127.0.0.1", "2001:db8::1", "fe80::1"] {
            assert!(check_destination(ok.parse().unwrap()).is_ok(), "{ok}");
        }
    }

    #[test]
    fn bucket_paces() {
        let t0 = Instant::now();
        let mut b = Bucket::new(10, t0);
        for _ in 0..10 {
            assert!(b.take(t0).is_none());
        }
        let wait = b.take(t0).unwrap();
        assert_eq!(wait, Duration::from_millis(100));
        assert!(b.take(t0 + Duration::from_millis(100)).is_none());
    }

    #[test]
    fn slots_are_per_user_and_freed_on_drop() {
        let s = Slots::default();
        let a = s.acquire("alice", 2).unwrap();
        assert!(s.acquire("alice", 2).is_err());
        let _b = s.acquire("bob", 2).unwrap();
        assert!(s.acquire("carol", 2).unwrap_err().contains('2'));
        drop(a);
        assert!(s.acquire("alice", 2).is_ok());
    }

    #[test]
    fn capture_limits() {
        let spec = |count, duration_s, size| CaptureSpec {
            interface: "eth1".into(),
            filter: vec![],
            count,
            duration_s,
            size,
        };
        let p = capture_plan(&spec(None, None, None)).unwrap();
        assert_eq!((p.count, p.snaplen), (100, 262_144));
        assert_eq!(p.duration, Duration::from_secs(60));
        assert!(capture_plan(&spec(Some(CAPTURE_MAX_PACKETS), Some(300), Some(64))).is_ok());
        assert!(capture_plan(&spec(Some(CAPTURE_MAX_PACKETS + 1), None, None)).is_err());
        assert!(capture_plan(&spec(Some(0), None, None)).is_err());
        assert!(capture_plan(&spec(None, Some(301), None)).is_err());
        assert!(capture_plan(&spec(None, None, Some(63))).is_err());
        assert!(capture_plan(&spec(None, None, Some(262_145))).is_err());
    }
}
