//! The stateless Session-Reflector: which probes are answered. The checks and
//! the answer are pure; `socket.rs` feeds [`Reflector::handle`].
//!
//! It must never amplify and never loop: the answer has the size of the probe
//! (44 octets for a shorter one), `allow-from` is mandatory, all reflectors share
//! one rate limit, and a probe from the reflector port itself is dropped, or one
//! forged packet between two reflectors would live for ever.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use nos_daemon::ratelimit::Bucket;
use nos_proto::{Config, StampReflectorStatus};

use crate::packet::{self, Auth, Reject};

/// Answers per second, all reflectors together.
/// ponytail: one bucket, so one allowed sender can starve the others; a bucket
/// per source if that matters.
pub const RATE_PPS: u64 = 10_000;
/// Answers back to back.
pub const BURST: u64 = 2_000;

/// What the config asks of the reflector of one routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub table: String,
    pub allow_from: Vec<IpNet>,
    pub port: u16,
    pub auth: Auth,
}

impl Spec {
    /// Every reflector of `cfg`.
    #[must_use]
    pub fn all(cfg: &Config) -> Vec<Self> {
        cfg.stamp_reflectors
            .iter()
            .map(|r| Self {
                table: r.name.clone(),
                allow_from: r.allow_from.clone(),
                port: r.port,
                auth: Auth::of(r.auth_key.as_ref(), cfg),
            })
            .collect()
    }
}

/// The shared rate limit.
#[derive(Clone)]
pub struct Limit(Arc<Mutex<Bucket>>);

impl Default for Limit {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Bucket::new(
            RATE_PPS,
            BURST,
            Instant::now(),
        ))))
    }
}

/// One socket's policy and counters.
pub struct Reflector {
    pub spec: Spec,
    pub v6: bool,
    pub listening: AtomicBool,
    limit: Limit,
    received: AtomicU64,
    reflected: AtomicU64,
    source: AtomicU64,
    looped: AtomicU64,
    rate: AtomicU64,
    auth: AtomicU64,
    malformed: AtomicU64,
}

impl Reflector {
    #[must_use]
    pub fn new(spec: Spec, v6: bool, limit: Limit) -> Self {
        Self {
            spec,
            v6,
            listening: AtomicBool::new(false),
            limit,
            received: AtomicU64::new(0),
            reflected: AtomicU64::new(0),
            source: AtomicU64::new(0),
            looped: AtomicU64::new(0),
            rate: AtomicU64::new(0),
            auth: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
        }
    }

    /// The answer to one probe from `src`, received at `t2` (since the epoch)
    /// with `ttl`; `t3` reads the clock when the answer is ready.
    pub fn handle(
        &self,
        now: Instant,
        src: SocketAddr,
        data: &[u8],
        ttl: u8,
        t2: Duration,
        t3: impl FnOnce() -> Duration,
    ) -> Option<Vec<u8>> {
        let count = |c: &AtomicU64| {
            c.fetch_add(1, Relaxed);
        };
        count(&self.received);
        if src.port() == self.spec.port {
            count(&self.looped);
            return None;
        }
        if !self.spec.allow_from.iter().any(|n| n.contains(&src.ip())) {
            count(&self.source);
            return None;
        }
        // After the two free checks, before the HMAC: a flood from elsewhere does
        // not use up the tokens, and an allowed one does not cost more than that.
        let token = self
            .limit
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(now);
        if !token {
            count(&self.rate);
            return None;
        }
        let reply = packet::reflect(data, &self.spec.auth, ttl, packet::ntp(t2), || {
            packet::ntp(t3())
        });
        match &reply {
            Ok(_) => count(&self.reflected),
            Err(Reject::Auth) => count(&self.auth),
            Err(Reject::Malformed) => count(&self.malformed),
        }
        reply.ok()
    }

    #[must_use]
    pub fn status(&self) -> StampReflectorStatus {
        StampReflectorStatus {
            routing_table: self.spec.table.clone(),
            family: if self.v6 { "ipv6" } else { "ipv4" }.into(),
            port: self.spec.port,
            listening: self.listening.load(Relaxed),
            authenticated: self.spec.auth != Auth::Open,
            received: self.received.load(Relaxed),
            reflected: self.reflected.load(Relaxed),
            dropped_source: self.source.load(Relaxed),
            dropped_loop: self.looped.load(Relaxed),
            dropped_rate: self.rate.load(Relaxed),
            dropped_auth: self.auth.load(Relaxed),
            dropped_malformed: self.malformed.load(Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Key;
    use nos_proto::schema::StampReflector;

    fn reflector(auth: Auth) -> Reflector {
        let spec = Spec {
            table: "rt1".into(),
            allow_from: vec!["10.0.0.0/8".parse().unwrap()],
            port: 862,
            auth,
        };
        Reflector::new(spec, false, Limit::default())
    }

    fn ask(r: &Reflector, now: Instant, src: &str, data: &[u8]) -> Option<Vec<u8>> {
        let t = Duration::from_hours(500_000);
        r.handle(now, src.parse().unwrap(), data, 255, t, || t)
    }

    #[test]
    fn every_drop_reason_is_counted() {
        let r = reflector(Auth::Open);
        let now = Instant::now();
        let probe = packet::probe(1, 1, &Auth::Open).unwrap();
        let sealed = packet::probe(1, 1, &Auth::Keyed(Key::new("k"))).unwrap();
        assert_eq!(ask(&r, now, "10.0.0.1:5000", &probe).unwrap().len(), 44);
        assert!(ask(&r, now, "10.0.0.1:862", &probe).is_none(), "loop");
        assert!(ask(&r, now, "192.0.2.1:5000", &probe).is_none(), "prefix");
        assert!(ask(&r, now, "10.0.0.1:5000", &sealed).is_none(), "mode");
        assert!(ask(&r, now, "10.0.0.1:5000", &[1; 5]).is_none(), "short");
        let s = r.status();
        assert_eq!((s.received, s.reflected), (5, 1));
        assert_eq!(
            (
                s.dropped_loop,
                s.dropped_source,
                s.dropped_auth,
                s.dropped_malformed,
                s.dropped_rate
            ),
            (1, 1, 1, 1, 0)
        );
        assert_eq!((&s.family[..], s.listening), ("ipv4", false));

        let r = reflector(Auth::Missing);
        assert!(ask(&r, now, "10.0.0.1:5000", &probe).is_none());
        assert_eq!(r.status().dropped_auth, 1);
    }

    #[test]
    fn one_rate_limit_for_all_and_a_flood_from_elsewhere_does_not_use_it() {
        let limit = Limit::default();
        let make = || Reflector::new(reflector(Auth::Open).spec, true, limit.clone());
        let (a, b) = (make(), make());
        let now = Instant::now();
        let probe = packet::probe(1, 1, &Auth::Open).unwrap();
        for _ in 0..3 * BURST {
            assert!(ask(&a, now, "192.0.2.1:5000", &probe).is_none());
        }
        let answered = (0..BURST + 500)
            .filter(|_| ask(&a, now, "10.0.0.1:5000", &probe).is_some())
            .count();
        // The bucket was made a moment before `now`.
        assert!((2000..=2400).contains(&answered), "{answered}");
        assert!(ask(&b, now, "10.0.0.1:5000", &probe).is_none());
        assert_eq!(b.status().dropped_rate, 1);
        let later = now + Duration::from_millis(10);
        assert!(ask(&b, later, "10.0.0.1:5000", &probe).is_some());
    }

    #[test]
    fn specs_come_from_the_config() {
        let mut c = Config::default();
        c.stamp_reflectors.push(StampReflector {
            name: "rt1".into(),
            allow_from: vec!["10.0.0.0/8".parse().unwrap()],
            ..StampReflector::default()
        });
        assert_eq!(Spec::all(&c), [reflector(Auth::Open).spec]);
    }
}
