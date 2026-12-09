//! The RFC 9568 s6.4 state machine of one virtual router, pure: `now` is
//! passed in and every input returns the actions to take, in order. Priority
//! 255 (address owner) is refused by the schema, so `Initialize` always goes
//! to `Backup`. Times are centiseconds on the wire, `Duration` here.

use std::net::IpAddr;
use std::time::{Duration, Instant};

pub use nos_proto::VrrpState as State;

/// What the router task does for the machine, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Put the virtual addresses on (push `PushVrrpActive`, wait for it).
    BecomeActive,
    /// Take them off.
    BecomeBackup,
    /// Send an advertisement with this priority (0: leaving).
    Advertise(u8),
    /// Gratuitous ARP / unsolicited NA for every virtual address.
    Announce,
}

/// The settings the machine runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Effective priority (after tracking), 1..=254.
    pub priority: u8,
    /// Our advertisement interval, centiseconds.
    pub interval: u16,
    pub preempt: bool,
    /// No preemption before this instant (`preempt-delay` after start).
    pub preempt_after: Option<Instant>,
    /// Our primary address: the tie-break on equal priority (s6.4.3).
    pub primary: IpAddr,
}

fn cs(n: u32) -> Duration {
    Duration::from_millis(u64::from(n) * 10)
}

#[derive(Debug, Clone)]
pub struct Machine {
    pub params: Params,
    pub state: State,
    /// `Active_Adver_Interval`: learned from the Active router while Backup.
    pub active_interval: u16,
    /// The Active router's primary address (ours while Active).
    pub active_address: Option<IpAddr>,
    /// Down timer while Backup, advertisement timer while Active.
    pub deadline: Option<Instant>,
    pub transitions: u64,
}

impl Machine {
    #[must_use]
    pub fn new(params: Params) -> Self {
        Self {
            active_interval: params.interval,
            params,
            state: State::Initialize,
            active_address: None,
            deadline: None,
            transitions: 0,
        }
    }

    /// `Skew_Time` (s6.1), centiseconds.
    #[must_use]
    pub fn skew(&self) -> u32 {
        (256 - u32::from(self.params.priority)) * u32::from(self.active_interval) / 256
    }

    /// `Active_Down_Interval` (s6.1), centiseconds.
    #[must_use]
    pub fn down_interval(&self) -> u32 {
        3 * u32::from(self.active_interval) + self.skew()
    }

    fn arm_down(&mut self, now: Instant) {
        self.deadline = Some(now + cs(self.down_interval()));
    }

    fn arm_advert(&mut self, now: Instant) {
        self.deadline = Some(now + cs(u32::from(self.params.interval)));
    }

    fn enter(&mut self, s: State) {
        if self.state != s {
            self.state = s;
            self.transitions += 1;
        }
    }

    /// Startup event (s6.4.1): Backup, waiting the down interval.
    pub fn start(&mut self, now: Instant) -> Vec<Action> {
        self.active_interval = self.params.interval;
        self.active_address = None;
        self.enter(State::Backup);
        self.arm_down(now);
        vec![Action::BecomeBackup]
    }

    /// Shutdown event: an Active router sends priority 0 (s6.4.3).
    pub fn stop(&mut self) -> Vec<Action> {
        let was_active = self.state == State::Active;
        self.enter(State::Initialize);
        self.deadline = None;
        self.active_address = None;
        if was_active {
            vec![Action::Advertise(0), Action::BecomeBackup]
        } else {
            Vec::new()
        }
    }

    /// The deadline passed.
    pub fn on_timer(&mut self, now: Instant) -> Vec<Action> {
        if self.deadline.is_none_or(|d| now < d) {
            return Vec::new();
        }
        match self.state {
            State::Backup => {
                self.enter(State::Active);
                self.active_address = Some(self.params.primary);
                self.arm_advert(now);
                vec![
                    Action::BecomeActive,
                    Action::Advertise(self.params.priority),
                    Action::Announce,
                ]
            }
            State::Active => {
                self.arm_advert(now);
                vec![Action::Advertise(self.params.priority)]
            }
            State::Initialize => {
                self.deadline = None;
                Vec::new()
            }
        }
    }

    fn may_preempt(&self, now: Instant) -> bool {
        self.params.preempt && self.params.preempt_after.is_none_or(|t| now >= t)
    }

    /// A valid advertisement for our VRID (s6.4.2, s6.4.3).
    pub fn on_advert(
        &mut self,
        now: Instant,
        source: IpAddr,
        priority: u8,
        interval: u16,
    ) -> Vec<Action> {
        match self.state {
            State::Initialize => Vec::new(),
            State::Backup => {
                if priority == 0 {
                    // The Active router is leaving: take over after the skew.
                    self.deadline = Some(now + cs(self.skew()));
                } else if !self.may_preempt(now) || priority >= self.params.priority {
                    self.active_interval = interval.max(1);
                    self.active_address = Some(source);
                    self.arm_down(now);
                }
                Vec::new()
            }
            State::Active => {
                if priority == 0 {
                    self.arm_advert(now);
                    return vec![Action::Advertise(self.params.priority)];
                }
                let wins = priority > self.params.priority
                    || (priority == self.params.priority && source > self.params.primary);
                if wins {
                    self.active_interval = interval.max(1);
                    self.active_address = Some(source);
                    self.enter(State::Backup);
                    self.arm_down(now);
                    vec![Action::BecomeBackup]
                } else {
                    Vec::new()
                }
            }
        }
    }

    /// New settings (a config edit or a tracking change). An Active router
    /// advertises the new priority at once.
    pub fn set_params(&mut self, now: Instant, p: Params) -> Vec<Action> {
        let changed = p.priority != self.params.priority || p.interval != self.params.interval;
        self.params = p;
        if self.state == State::Active {
            self.active_address = Some(p.primary);
            if changed {
                self.arm_advert(now);
                return vec![Action::Advertise(p.priority)];
            }
        }
        Vec::new()
    }
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    reason = "machine action lists read best as empty"
)]
mod tests {
    use super::*;

    fn p(priority: u8) -> Params {
        Params {
            priority,
            interval: 100,
            preempt: true,
            preempt_after: None,
            primary: "10.0.0.2".parse().unwrap(),
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn intervals() {
        let m = Machine::new(p(100));
        // (256 - 100) * 100 / 256 = 60; 3 * 100 + 60.
        assert_eq!((m.skew(), m.down_interval()), (60, 360));
        let m = Machine::new(p(254));
        assert_eq!((m.skew(), m.down_interval()), (0, 300));
    }

    #[test]
    fn backup_takes_over_after_the_down_interval() {
        let t0 = Instant::now();
        let mut m = Machine::new(p(100));
        assert_eq!(m.start(t0), [Action::BecomeBackup]);
        assert_eq!(m.state, State::Backup);
        assert!(m.on_timer(t0 + cs(359)).is_empty());
        assert_eq!(
            m.on_timer(t0 + cs(360)),
            [
                Action::BecomeActive,
                Action::Advertise(100),
                Action::Announce
            ]
        );
        assert_eq!(m.state, State::Active);
        assert_eq!(m.active_address, Some(ip("10.0.0.2")));
        assert_eq!(m.on_timer(t0 + cs(460)), [Action::Advertise(100)]);
        assert_eq!(m.transitions, 2);
    }

    #[test]
    fn backup_follows_a_higher_or_equal_active_and_learns_its_interval() {
        let t0 = Instant::now();
        let mut m = Machine::new(p(100));
        m.start(t0);
        assert!(m.on_advert(t0, ip("10.0.0.3"), 200, 50).is_empty());
        assert_eq!(m.active_interval, 50);
        assert_eq!(m.active_address, Some(ip("10.0.0.3")));
        // 3 * 50 + (156 * 50 / 256 = 30).
        assert_eq!(m.deadline, Some(t0 + cs(180)));
        // A lower one is discarded with preempt on: the timer keeps running.
        assert!(m.on_advert(t0 + cs(10), ip("10.0.0.4"), 50, 100).is_empty());
        assert_eq!(m.deadline, Some(t0 + cs(180)));
        // With preempt off it is followed.
        let mut q = p(100);
        q.preempt = false;
        m.set_params(t0, q);
        m.on_advert(t0 + cs(10), ip("10.0.0.4"), 50, 100);
        assert_eq!(m.deadline, Some(t0 + cs(10 + 360)));
    }

    #[test]
    fn preempt_delay_holds_preemption() {
        let t0 = Instant::now();
        let mut q = p(200);
        q.preempt_after = Some(t0 + Duration::from_secs(30));
        let mut m = Machine::new(q);
        m.start(t0);
        m.on_advert(t0, ip("10.0.0.3"), 100, 100);
        assert_eq!(
            m.active_address,
            Some(ip("10.0.0.3")),
            "followed while delayed"
        );
        let before = m.deadline;
        m.on_advert(t0 + Duration::from_secs(31), ip("10.0.0.3"), 100, 100);
        assert_eq!(m.deadline, before, "discarded once the delay passed");
    }

    #[test]
    fn priority_zero_takes_over_after_the_skew() {
        let t0 = Instant::now();
        let mut m = Machine::new(p(100));
        m.start(t0);
        m.on_advert(t0, ip("10.0.0.3"), 200, 100);
        m.on_advert(t0 + cs(50), ip("10.0.0.3"), 0, 100);
        assert_eq!(m.deadline, Some(t0 + cs(50 + 60)));
    }

    #[test]
    fn active_yields_to_higher_priority_and_to_a_higher_address_on_a_tie() {
        let t0 = Instant::now();
        let mut m = Machine::new(p(100));
        m.start(t0);
        m.on_timer(t0 + cs(400));
        assert!(
            m.on_advert(t0, ip("10.0.0.1"), 100, 100).is_empty(),
            "lower address"
        );
        assert!(
            m.on_advert(t0, ip("10.0.0.9"), 50, 100).is_empty(),
            "lower priority"
        );
        assert_eq!(
            m.on_advert(t0, ip("10.0.0.3"), 100, 100),
            [Action::BecomeBackup]
        );
        assert_eq!(m.state, State::Backup);
        m.on_timer(t0 + cs(1000));
        assert_eq!(
            m.on_advert(t0, ip("10.0.0.1"), 101, 100),
            [Action::BecomeBackup]
        );
        // An Active that hears priority 0 advertises at once.
        m.on_timer(t0 + cs(2000));
        assert_eq!(
            m.on_advert(t0, ip("10.0.0.1"), 0, 100),
            [Action::Advertise(100)]
        );
    }

    #[test]
    fn stop_sends_priority_zero_only_when_active() {
        let t0 = Instant::now();
        let mut m = Machine::new(p(100));
        m.start(t0);
        assert!(m.stop().is_empty());
        assert_eq!(m.state, State::Initialize);
        assert!(m.on_timer(t0 + cs(1000)).is_empty());
        assert!(m.on_advert(t0, ip("10.0.0.3"), 1, 1).is_empty());
        m.start(t0);
        m.on_timer(t0 + cs(400));
        assert_eq!(m.stop(), [Action::Advertise(0), Action::BecomeBackup]);
        // An Initialize machine with a stale deadline drops it.
        m.deadline = Some(t0);
        assert!(m.on_timer(t0).is_empty());
        assert_eq!(m.deadline, None);
    }

    #[test]
    fn tracking_change_is_advertised_by_an_active_router() {
        let t0 = Instant::now();
        let mut m = Machine::new(p(100));
        m.start(t0);
        assert!(
            m.set_params(t0, p(90)).is_empty(),
            "backup: nothing to send"
        );
        m.on_timer(t0 + cs(400));
        assert!(m.set_params(t0, p(90)).is_empty(), "unchanged");
        assert_eq!(m.set_params(t0, p(70)), [Action::Advertise(70)]);
    }
}
