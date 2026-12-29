//! One `stamp-session`: which probes wait for an answer, which answers count,
//! the results, the alarms and the delay for the IGPs. Pure: packets and both
//! clocks are arguments.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use nos_proto::schema::{StampProfile, StampSession};
use nos_proto::{
    Config, LinkDelay, LinkDelayState, StampResult, StampSessionState, StampSessionStatus,
};

use crate::damping::{Damping, Rules};
use crate::packet::{self, Auth, Reject};
use crate::stats::Interval;

/// A probe without an answer after this time is lost.
pub const TIMEOUT: Duration = Duration::from_secs(3);

/// Both clocks at one moment: the time stamps need the wall clock, and the
/// monotonic one tells whether the wall clock stepped in between.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    /// Since the Unix epoch.
    pub wall: Duration,
    /// Monotonic.
    pub mono: Instant,
}

impl Clock {
    /// Reads both clocks.
    #[must_use]
    pub fn now() -> Self {
        Self {
            wall: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
            mono: Instant::now(),
        }
    }
}

/// Whether the wall clock stepped between `a` and `b`: it moved more than 100 us
/// plus 0.1 % away from the monotonic clock (`nos-ntpd` slews by 0.05 %).
fn stepped(a: &Clock, b: &Clock) -> bool {
    let nanos = |d: Duration| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX);
    let mono = nanos(b.mono.saturating_duration_since(a.mono));
    let wall = nanos(b.wall) - nanos(a.wall);
    (wall - mono).abs() > 100_000 + mono / 1000
}

/// Where a session's probes leave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// A link, by its name in the config (`eth1.0`).
    Link(String),
    /// A routing table.
    Table(String),
}

/// What the config asks of one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub name: String,
    pub place: Place,
    pub destination: IpAddr,
    pub profile: StampProfile,
    pub auth: Auth,
}

impl Spec {
    fn of(s: &StampSession, cfg: &Config) -> Option<Self> {
        let profile = cfg.stamp_profiles.iter().find(|p| p.name == s.profile)?;
        Some(Self {
            name: s.name.clone(),
            place: match (&s.interface, &s.routing_table) {
                (Some(i), _) => Place::Link(i.clone()),
                (None, Some(t)) => Place::Table(t.clone()),
                (None, None) => return None,
            },
            destination: s.destination?,
            profile: profile.clone(),
            auth: Auth::of(profile.auth_key.as_ref(), cfg),
        })
    }

    /// Every session of `cfg`.
    #[must_use]
    pub fn all(cfg: &Config) -> Vec<Self> {
        cfg.stamp_sessions
            .iter()
            .filter_map(|s| Self::of(s, cfg))
            .collect()
    }

    /// The kernel device of a link session (`eth1.0` is `eth1`).
    #[must_use]
    pub fn device(&self) -> Option<&str> {
        match &self.place {
            Place::Link(l) => Some(l.strip_suffix(".0").unwrap_or(l)),
            Place::Table(_) => None,
        }
    }
}

/// Whether probes to `to` can leave from `from`, the source that the kernel picked.
/// It picks no address on an IPv4 device without one, and the link-local address
/// while the global one is tentative (DAD): the far end drops both.
#[must_use]
pub fn source_ok(from: IpAddr, to: IpAddr) -> bool {
    let link_local = |a| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
    !from.is_unspecified() && (link_local(to) || !link_local(from))
}

/// What a closed measurement interval changed, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// An alarm began (`true`) or ended.
    Alarm {
        /// `delay` or `loss`.
        kind: &'static str,
        exceeded: bool,
        /// Microseconds or percent.
        value: u32,
        threshold: u32,
    },
    /// The IGPs get this state.
    Advertise(LinkDelayState),
}

#[derive(Debug)]
struct Waiting {
    seq: u32,
    t1: u64,
    sent: Clock,
}

/// The state of a session.
#[derive(Debug)]
pub struct Session {
    spec: Spec,
    next_seq: u32,
    /// Oldest first; at most `TIMEOUT` / 100 ms of them.
    waiting: VecDeque<Waiting>,
    interval: Interval,
    /// Link sessions only.
    damping: Option<Damping>,
    status: StampSessionStatus,
}

impl Session {
    #[must_use]
    pub fn new(spec: Spec, now: Instant) -> Self {
        let link = matches!(spec.place, Place::Link(_));
        let status = StampSessionStatus {
            name: spec.name.clone(),
            interface: match &spec.place {
                Place::Link(l) => Some(l.clone()),
                Place::Table(_) => None,
            },
            routing_table: match &spec.place {
                Place::Link(_) => None,
                Place::Table(t) => Some(t.clone()),
            },
            destination: spec.destination,
            port: spec.profile.port,
            profile: spec.profile.name.clone(),
            state: StampSessionState::Pending,
            authenticated: spec.auth != Auth::Open,
            blocked: if spec.auth == Auth::Missing {
                "no-key".into()
            } else {
                String::new()
            },
            sent: 0,
            received: 0,
            lost: 0,
            auth_failures: 0,
            invalid_replies: 0,
            discarded_samples: 0,
            last: None,
            delay_threshold_exceeded: false,
            loss_threshold_exceeded: false,
            advertised_min_us: None,
            advertised_max_us: None,
            advertisements: 0,
        };
        Self {
            damping: link.then(|| Damping::new(Rules::from(&spec.profile), now)),
            spec,
            next_seq: 0,
            waiting: VecDeque::new(),
            interval: Interval::default(),
            status,
        }
    }

    #[must_use]
    pub fn spec(&self) -> &Spec {
        &self.spec
    }

    #[must_use]
    pub fn status(&self) -> &StampSessionStatus {
        &self.status
    }

    /// What the IGPs get, for a link session.
    #[must_use]
    pub fn link_delay(&self) -> Option<LinkDelay> {
        Some(LinkDelay {
            interface: self.status.interface.clone()?,
            state: self.damping.as_ref()?.state(),
            hold_time_secs: self.spec.profile.effective_hold_time(),
        })
    }

    /// The next probe, `None` while the key is missing. `now` is T1.
    pub fn probe(&mut self, now: Clock) -> Option<Vec<u8>> {
        self.expire(now.mono);
        let (seq, t1) = (self.next_seq, packet::ntp(now.wall));
        let bytes = packet::probe(seq, t1, &self.spec.auth)?;
        self.next_seq = seq.wrapping_add(1);
        self.waiting.push_back(Waiting { seq, t1, sent: now });
        self.status.sent += 1;
        self.status.blocked.clear();
        Some(bytes)
    }

    /// The last probe did not leave this router: it is not a lost one.
    pub fn unsent(&mut self) {
        if self.waiting.pop_back().is_some() {
            self.status.sent -= 1;
        }
        self.no_socket();
    }

    /// There is no socket to send with.
    pub fn no_socket(&mut self) {
        if self.spec.auth != Auth::Missing {
            self.status.blocked = "no-socket".into();
        }
    }

    /// An answer, received by the kernel at `t4` and read at `now`.
    pub fn reply(&mut self, data: &[u8], t4: Duration, now: Clock) {
        self.expire(now.mono);
        let r = match packet::decode_reply(data, &self.spec.auth) {
            Ok(r) => r,
            Err(Reject::Auth) => {
                self.status.auth_failures += 1;
                return;
            }
            Err(Reject::Malformed) => {
                self.status.invalid_replies += 1;
                return;
            }
        };
        let at = self
            .waiting
            .iter()
            .position(|w| (w.seq, w.t1) == (r.seq, r.t1));
        let Some(w) = at.and_then(|i| self.waiting.remove(i)) else {
            // Late, twice, or forged.
            self.status.invalid_replies += 1;
            return;
        };
        self.status.received += 1;
        let round = packet::ntp_diff(packet::ntp(t4), w.t1);
        let reflector = packet::ntp_diff(r.t3, r.t2);
        let possible = (0..=round).contains(&reflector) && !stepped(&w.sent, &now);
        let delay = possible.then(|| (round - reflector).unsigned_abs() / 2);
        if delay.is_none() {
            self.status.discarded_samples += 1;
        }
        self.interval.answered(delay);
    }

    /// Counts the probes that waited too long as lost.
    fn expire(&mut self, now: Instant) {
        while self
            .waiting
            .front()
            .is_some_and(|w| now.saturating_duration_since(w.sent.mono) >= TIMEOUT)
        {
            self.waiting.pop_front();
            self.status.lost += 1;
            self.interval.lost();
        }
    }

    /// The end of a measurement interval.
    pub fn close_interval(&mut self, now: Instant) -> Vec<Note> {
        self.expire(now);
        let result = self.interval.close();
        let mut notes = Vec::new();
        if let Some(r) = result {
            self.status.last = Some(r);
            self.status.state = if r.lost < r.probes {
                StampSessionState::Up
            } else {
                StampSessionState::Down
            };
            notes.extend(self.alarms(&r));
        } else if !self.status.blocked.is_empty() {
            self.status.state = StampSessionState::Down;
        }
        let delay = result.and_then(|r| Some((r.min_delay_us?, r.max_delay_us?)));
        if let Some(d) = &mut self.damping
            && d.on_interval(delay, now)
        {
            let state = d.state();
            (self.status.advertised_min_us, self.status.advertised_max_us) = match state {
                LinkDelayState::Valid { min, max } => (Some(min), Some(max)),
                LinkDelayState::Pending | LinkDelayState::Lost => (None, None),
            };
            self.status.advertisements += 1;
            notes.push(Note::Advertise(state));
        }
        notes
    }

    fn alarms(&mut self, r: &StampResult) -> Vec<Note> {
        let mut notes = Vec::new();
        let mut set = |flag: &mut bool, kind, exceeded, value, threshold| {
            if std::mem::replace(flag, exceeded) != exceeded {
                notes.push(Note::Alarm {
                    kind,
                    exceeded,
                    value,
                    threshold,
                });
            }
        };
        if let (Some(t), Some(avg)) = (self.spec.profile.delay_threshold, r.avg_delay_us) {
            let flag = &mut self.status.delay_threshold_exceeded;
            set(flag, "delay", avg > t, avg, t);
        }
        if let Some(t) = self.spec.profile.loss_threshold {
            let over = u64::from(r.lost) * 100 > u64::from(t) * u64::from(r.probes);
            let flag = &mut self.status.loss_threshold_exceeded;
            set(flag, "loss", over, r.loss_percent.into(), t.into());
        }
        notes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Key;

    fn spec() -> Spec {
        Spec {
            name: "s".into(),
            place: Place::Link("eth1.0".into()),
            destination: "10.0.0.2".parse().unwrap(),
            profile: StampProfile {
                name: "p".into(),
                delay_threshold: Some(5000),
                loss_threshold: Some(10),
                ..StampProfile::default()
            },
            auth: Auth::Open,
        }
    }

    /// Two routers whose clocks differ by a minute.
    struct Bench {
        s: Session,
        now: Clock,
        remote_offset: Duration,
    }

    impl Bench {
        fn new(spec: Spec) -> Self {
            let now = Clock {
                wall: Duration::from_hours(500_000),
                mono: Instant::now(),
            };
            Self {
                s: Session::new(spec, now.mono),
                now,
                remote_offset: Duration::from_secs(60),
            }
        }
        fn wait(&mut self, us: u64) {
            self.now.wall += Duration::from_micros(us);
            self.now.mono += Duration::from_micros(us);
        }
        fn remote(&self) -> u64 {
            packet::ntp(self.now.wall + self.remote_offset)
        }
        /// One probe: `there` us, then `inside` us in the reflector, `back` us.
        fn round(&mut self, there: u64, inside: u64, back: u64) -> Vec<u8> {
            let q = self.s.probe(self.now).unwrap();
            self.wait(there);
            let t2 = self.remote();
            self.wait(inside);
            let t3 = self.remote();
            let auth = self.s.spec().auth.clone();
            let r = packet::reflect(&q, &auth, 255, t2, || t3).unwrap();
            self.wait(back);
            r
        }
        fn answer(&mut self, r: &[u8]) {
            self.s.reply(r, self.now.wall, self.now);
        }
        fn close(&mut self) -> (Vec<Note>, StampResult) {
            let n = self.s.close_interval(self.now.mono);
            (n, self.s.status().last.unwrap())
        }
    }

    #[test]
    fn half_the_round_trip_without_the_reflector_and_the_clock_offset() {
        let mut b = Bench::new(spec());
        let r = b.round(20_000, 700, 1000);
        b.answer(&r);
        let (notes, last) = b.close();
        let d = last.min_delay_us.unwrap();
        assert!((10_499..=10_500).contains(&d), "{d}");
        assert_eq!(b.s.status().state, StampSessionState::Up);
        let LinkDelayState::Valid { min, max } = b.s.link_delay().unwrap().state else {
            panic!("{:?}", b.s.link_delay());
        };
        assert_eq!((min, max), (d, d));
        assert_eq!(b.s.status().advertised_min_us, Some(d));
        assert_eq!(
            notes,
            [
                Note::Alarm {
                    kind: "delay",
                    exceeded: true,
                    value: d,
                    threshold: 5000
                },
                Note::Advertise(LinkDelayState::Valid { min, max })
            ]
        );
        let r = b.round(100, 0, 100);
        b.answer(&r);
        let (notes, _) = b.close();
        assert!(
            matches!(
                notes[..],
                [Note::Alarm {
                    kind: "delay",
                    exceeded: false,
                    ..
                }]
            ),
            "{notes:?}"
        );
    }

    #[test]
    fn a_clock_step_or_impossible_times_drop_the_sample_only() {
        let mut b = Bench::new(spec());
        // The wall clock jumps by 1 ms while the probe is out.
        let r = b.round(500, 0, 500);
        b.now.wall += Duration::from_millis(1);
        b.answer(&r);
        assert_eq!(b.s.status().discarded_samples, 1);
        // Backwards, so that T4 is before T1.
        let r = b.round(500, 0, 500);
        b.now.wall -= Duration::from_secs(5);
        b.answer(&r);
        assert_eq!(b.s.status().discarded_samples, 2);
        // T3 before T2, and a reflector time above the round trip.
        for (t2, t3) in [(9, 5), (0, 5_000_000)] {
            let q = b.s.probe(b.now).unwrap();
            let base = b.remote();
            let r = packet::reflect(&q, &Auth::Open, 1, base + (t2 << 20), || base + (t3 << 20));
            b.wait(1000);
            b.answer(&r.unwrap());
        }
        assert_eq!(b.s.status().discarded_samples, 4);
        assert_eq!(b.s.status().received, 4);
        let (notes, last) = b.close();
        assert_eq!((last.probes, last.lost, last.min_delay_us), (4, 0, None));
        assert_eq!((notes, b.s.status().state), (vec![], StampSessionState::Up));
        // A slewing clock (0.05 %) is not a step.
        let q = b.round(1_000_000, 0, 1_000_000);
        b.now.wall += Duration::from_millis(1);
        b.answer(&q);
        assert_eq!(b.s.status().discarded_samples, 4);
    }

    #[test]
    fn loss_late_double_and_forged_replies() {
        let mut b = Bench::new(spec());
        let late = b.round(10, 0, 10);
        b.wait(3_000_000);
        b.answer(&late);
        let st = b.s.status();
        assert_eq!((st.lost, st.received, st.invalid_replies), (1, 0, 1));
        let r = b.round(10, 0, 10);
        b.answer(&r);
        b.answer(&r);
        let mut forged = b.round(10, 0, 10);
        forged[30] ^= 1; // the sender time stamp
        b.answer(&forged);
        b.answer(&[0; 20]);
        let st = b.s.status();
        assert_eq!((st.sent, st.received, st.invalid_replies), (3, 1, 4));
        b.wait(3_000_000);
        let (notes, last) = b.close();
        assert_eq!((last.probes, last.lost, last.loss_percent), (3, 2, 67));
        assert!(
            notes.contains(&Note::Alarm {
                kind: "loss",
                exceeded: true,
                value: 67,
                threshold: 10
            }),
            "{notes:?}"
        );
        assert_eq!(b.s.status().lost, 2);
    }

    #[test]
    fn total_loss_is_down_then_lost_after_the_hold_time() {
        let mut b = Bench::new(spec());
        let r = b.round(1000, 0, 1000);
        b.answer(&r);
        b.wait(30_000_000);
        b.close();
        for i in 1..=4 {
            b.s.probe(b.now).unwrap();
            b.wait(30_000_000);
            let (notes, _) = b.close();
            assert_eq!(b.s.status().state, StampSessionState::Down);
            let gone = notes.contains(&Note::Advertise(LinkDelayState::Lost));
            assert_eq!(gone, i == 4, "{i}: {notes:?}");
        }
        assert_eq!(b.s.link_delay().unwrap().state, LinkDelayState::Lost);
        assert_eq!(b.s.status().advertised_min_us, None);
        assert_eq!(b.s.status().advertisements, 2);
    }

    #[test]
    fn a_wrong_key_gives_only_losses_and_a_counter() {
        let mut b = Bench::new(Spec {
            auth: Auth::Keyed(Key::new("a")),
            ..spec()
        });
        let r = b.round(10, 0, 10);
        b.answer(&r);
        assert_eq!(b.s.status().received, 1);
        let mut r = b.round(10, 0, 10);
        r[100] ^= 1;
        b.answer(&r);
        b.wait(3_000_000);
        b.close();
        let st = b.s.status();
        assert_eq!((st.received, st.lost, st.auth_failures), (1, 1, 1));
        assert!(st.authenticated);
    }

    #[test]
    fn nothing_is_sent_without_the_key_or_a_socket() {
        let mut b = Bench::new(Spec {
            auth: Auth::Missing,
            place: Place::Table("rt1".into()),
            ..spec()
        });
        assert!(b.s.probe(b.now).is_none());
        b.s.no_socket();
        assert_eq!(
            (&b.s.status().blocked[..], b.s.status().sent),
            ("no-key", 0)
        );
        assert_eq!(b.s.close_interval(b.now.mono), []);
        assert_eq!(b.s.status().state, StampSessionState::Down);
        assert_eq!(b.s.link_delay(), None, "a table session has no link");

        let mut b = Bench::new(spec());
        assert!(b.s.probe(b.now).is_some());
        b.s.unsent();
        let st = b.s.status();
        assert_eq!((&st.blocked[..], st.sent), ("no-socket", 0));
        b.wait(9_000_000);
        b.s.close_interval(b.now.mono);
        assert_eq!((b.s.status().lost, b.s.status().last), (0, None));
        b.s.probe(b.now).unwrap();
        assert_eq!(b.s.status().blocked, "");
    }

    #[test]
    fn a_source_that_the_reflector_drops_is_refused() {
        for (from, to, ok) in [
            ("10.0.0.1", "10.0.0.2", true),
            ("0.0.0.0", "10.0.0.2", false),
            ("169.254.0.1", "10.0.0.2", true),
            ("2001:db8::1", "2001:db8::2", true),
            ("::", "2001:db8::2", false),
            ("fe80::1", "2001:db8::2", false),
            ("fe80::1", "fe80::2", true),
        ] {
            let got = source_ok(from.parse().unwrap(), to.parse().unwrap());
            assert_eq!(got, ok, "{from} to {to}");
        }
    }

    #[test]
    fn specs_come_from_the_config() {
        let mut c = Config::default();
        c.stamp_profiles.push(StampProfile {
            name: "p".into(),
            auth_key: Some("gone".into()),
            ..StampProfile::default()
        });
        let base = StampSession {
            name: "a".into(),
            interface: Some("eth1.0".into()),
            destination: Some("10.0.0.2".parse().unwrap()),
            profile: "p".into(),
            ..StampSession::default()
        };
        c.stamp_sessions = vec![
            base.clone(),
            StampSession {
                interface: Some("eth1.100".into()),
                ..base.clone()
            },
            StampSession {
                interface: None,
                routing_table: Some("rt1".into()),
                ..base.clone()
            },
            StampSession {
                interface: None,
                ..base.clone()
            },
            StampSession {
                profile: "gone".into(),
                ..base
            },
        ];
        let all = Spec::all(&c);
        let devices: Vec<_> = all.iter().map(Spec::device).collect();
        assert_eq!(devices, [Some("eth1"), Some("eth1.100"), None]);
        assert_eq!(all[2].place, Place::Table("rt1".into()));
        assert_eq!(all[0].auth, Auth::Missing);
    }
}
