//! Bootstrap Router election and RP-Set distribution (RFC 5059), for one
//! routing table and one family.
//!
//! A candidate BSR runs the machine of 3.1.1 (C-BSR, P-BSR, E-BSR). Other
//! routers run the machine of 3.1.2 (No Info, Accept Any, Accept
//! Preferred). A BSR is preferred to another for a higher priority, then
//! a higher address. The elected BSR builds its RP-Set from the C-RP-Advs
//! it stores and from our own candidate RP.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;

use super::codec::{Bootstrap, BsrGroup, BsrRp, CandidateRpAdv};
use super::rp::{all_groups, fold};

/// `BS_Period` (RFC 5059 5).
const BS_PERIOD: Duration = Duration::from_secs(60);
/// `BS_Timeout` (RFC 5059 5).
const BS_TIMEOUT: Duration = Duration::from_secs(130);
/// `SZ_Timeout` (RFC 5059 5).
const SZ_TIMEOUT: Duration = Duration::from_secs(1300);

/// The BSR state (RFC 5059 3.1.1, 3.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BsrState {
    /// Not a candidate; no BSR known.
    NoInfo,
    /// Not a candidate; the BSR was lost, any BSM is accepted.
    AcceptAny,
    /// Not a candidate; only BSMs of the BSR or a preferred one count.
    AcceptPreferred,
    /// A candidate; another, preferred router is the BSR.
    CandidateBsr,
    /// A candidate; we will become the BSR when the timer ends.
    PendingBsr,
    /// A candidate; we are the BSR.
    ElectedBsr,
}

/// Our candidate-BSR configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Our BSR address.
    pub address: IpAddr,
    /// Our BSR priority (higher is better).
    pub priority: u8,
    /// The hash mask length we send.
    pub hash_mask_len: u8,
}

/// What the caller must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BsrAction {
    /// Send these fragments out of every PIM interface.
    Originate(Vec<Bootstrap>),
    /// Send this BSM again out of every PIM interface but the one it came in on.
    Forward(Bootstrap),
    /// Give this to `RpSet::set_bsr`: `(range, rp, priority, expires)`.
    RpSet {
        /// The hash mask length of the BSR.
        hash_mask_len: u8,
        /// The RP-Set entries.
        entries: Vec<(IpNet, IpAddr, u8, Instant)>,
    },
    /// Unicast this C-RP-Adv to the elected BSR.
    SendCandidateRpAdv {
        /// The elected BSR.
        to: IpAddr,
        /// Our advertisement.
        adv: CandidateRpAdv,
    },
}

/// The BSR machine of one table and family.
#[derive(Debug, Clone)]
pub struct Bsr {
    state: BsrState,
    candidate: Option<Candidate>,
    rp_candidate: Option<CandidateRpAdv>,
    rp_adv_period: Duration,
    mtu: usize,
    /// The elected BSR when it is another router: (address, priority, hash mask).
    current: Option<(IpAddr, u8, u8)>,
    /// The Bootstrap Timer, or the Scope-Zone Expiry Timer in Accept Any.
    bs_timer: Option<Instant>,
    crp_timer: Option<Instant>,
    /// The fragment tag of the BSM being collected, and its ranges so far.
    tag: Option<u16>,
    pending: BTreeMap<IpNet, (u8, Vec<BsrRp>)>,
    /// The complete ranges of the received RP-Set: (rp, priority, expires).
    rp_set: BTreeMap<IpNet, Vec<(IpAddr, u8, Instant)>>,
    /// As the elected BSR: the stored C-RP-Advs and their expiry.
    crps: BTreeMap<IpAddr, (CandidateRpAdv, Instant)>,
    next_tag: u16,
}

/// Our C-RP-Adv with its holdtime set to 2.5 x the period (RFC 5059 4.2).
fn with_holdtime(adv: Option<CandidateRpAdv>, period: Duration) -> Option<CandidateRpAdv> {
    let holdtime = u16::try_from(period.as_millis().saturating_mul(5) / 2000).unwrap_or(u16::MAX);
    adv.map(|a| CandidateRpAdv { holdtime, ..a })
}

fn secs(s: u16) -> Duration {
    Duration::from_secs(u64::from(s))
}

impl Bsr {
    /// A new machine. A candidate starts in P-BSR (RFC 5059 3.1.1); other
    /// routers start in No Info.
    #[must_use]
    pub fn new(
        now: Instant,
        candidate: Option<Candidate>,
        rp_candidate: Option<CandidateRpAdv>,
        rp_adv_period: Duration,
        mtu: usize,
    ) -> Self {
        let mut b = Self {
            state: BsrState::NoInfo,
            candidate,
            rp_candidate: with_holdtime(rp_candidate, rp_adv_period),
            rp_adv_period,
            mtu,
            current: None,
            bs_timer: None,
            crp_timer: None,
            tag: None,
            pending: BTreeMap::new(),
            rp_set: BTreeMap::new(),
            crps: BTreeMap::new(),
            next_tag: 0,
        };
        b.crp_timer = b.rp_candidate.as_ref().map(|_| now);
        if candidate.is_some() {
            b.state = BsrState::PendingBsr;
            b.bs_timer = Some(now + b.rand_override());
        }
        b
    }

    /// Applies a new configuration.
    pub fn reconfigure(
        &mut self,
        now: Instant,
        candidate: Option<Candidate>,
        rp_candidate: Option<CandidateRpAdv>,
        rp_adv_period: Duration,
    ) {
        self.rp_adv_period = rp_adv_period;
        let rp_candidate = with_holdtime(rp_candidate, rp_adv_period);
        if rp_candidate != self.rp_candidate {
            self.crp_timer = rp_candidate.as_ref().map(|_| now);
            self.rp_candidate = rp_candidate;
        }
        if candidate == self.candidate {
            return;
        }
        let old = std::mem::replace(&mut self.candidate, candidate);
        let Some(c) = candidate else {
            self.crps.clear();
            if self.current.is_some() {
                self.state = BsrState::AcceptPreferred;
                self.bs_timer.get_or_insert(now + BS_TIMEOUT);
            } else {
                self.state = BsrState::NoInfo;
                self.bs_timer = None;
            }
            return;
        };
        let stays_elected =
            self.state == BsrState::ElectedBsr && old.is_some_and(|o| o.address == c.address);
        if stays_elected {
            return;
        }
        self.crps.clear();
        if self
            .current
            .is_some_and(|(a, p, _)| (p, a) > (c.priority, c.address))
        {
            self.state = BsrState::CandidateBsr;
            self.bs_timer.get_or_insert(now + BS_TIMEOUT);
        } else {
            self.state = BsrState::PendingBsr;
            self.bs_timer = Some(now + self.rand_override());
        }
    }

    /// `BS_Rand_Override` (RFC 5059 5): 5 s + 2 x log2(1 + priority delta) +
    /// an address delay.
    // ponytail: floor log2 and addrDelay = 2 - addr/2^31 s in both cases
    // (the RFC uses log2(bestAddr - myAddr) on equal priority); only the
    // spread between candidates matters.
    fn rand_override(&self) -> Duration {
        let Some(c) = self.candidate else {
            return Duration::ZERO;
        };
        let best = self
            .current
            .map_or(c.priority, |(_, p, _)| p.max(c.priority));
        let delta = u32::from(best - c.priority) + 1;
        let priority_delay = 2 * u64::from(delta.ilog2());
        let addr_delay_ms = 2000 - ((u64::from(fold(c.address)) * 1000) >> 31);
        Duration::from_secs(5 + priority_delay) + Duration::from_millis(addr_delay_ms)
    }

    /// A Bootstrap message arrived (RFC 5059 3.1.1, 3.1.2). `rpf_ok`: it came
    /// from the RPF neighbor toward the BSR, or by unicast; else it is dropped.
    pub fn on_bootstrap(&mut self, now: Instant, bsm: &Bootstrap, rpf_ok: bool) -> Vec<BsrAction> {
        let own = self.candidate.map(|c| c.address);
        if !rpf_ok || own == Some(bsm.bsr) {
            return vec![];
        }
        let key = (bsm.priority, bsm.bsr);
        let from_current = self.current.is_some_and(|(a, ..)| a == bsm.bsr);
        let at_least_current = self.current.is_none_or(|(a, p, _)| key >= (p, a));
        let Some(c) = self.candidate else {
            return match self.state {
                BsrState::AcceptPreferred if !(from_current || at_least_current) => vec![],
                _ => self.accept(now, bsm, BsrState::AcceptPreferred),
            };
        };
        let over_me = key > (c.priority, c.address);
        match self.state {
            BsrState::CandidateBsr if over_me && (from_current || at_least_current) => {
                self.accept(now, bsm, BsrState::CandidateBsr)
            }
            BsrState::CandidateBsr if from_current => {
                // The BSR is now worse than us: take over soon.
                self.state = BsrState::PendingBsr;
                self.bs_timer = Some(now + self.rand_override());
                Self::forward(bsm)
            }
            BsrState::PendingBsr | BsrState::ElectedBsr if over_me => {
                self.accept(now, bsm, BsrState::CandidateBsr)
            }
            BsrState::PendingBsr => Self::forward(bsm),
            BsrState::ElectedBsr => self.originate(now),
            _ => vec![],
        }
    }

    fn forward(bsm: &Bootstrap) -> Vec<BsrAction> {
        if bsm.no_forward {
            vec![]
        } else {
            vec![BsrAction::Forward(bsm.clone())]
        }
    }

    /// Accepts a BSM: store its RP-Set, forward it, restart the timer.
    fn accept(&mut self, now: Instant, bsm: &Bootstrap, state: BsrState) -> Vec<BsrAction> {
        let new_bsr = self.current.is_none_or(|(a, ..)| a != bsm.bsr);
        if new_bsr {
            self.rp_set.clear();
            self.tag = None;
            // Tell the new BSR about our RP at once.
            self.crp_timer = self.rp_candidate.as_ref().map(|_| now);
        }
        self.state = state;
        self.crps.clear();
        self.current = Some((bsm.bsr, bsm.priority, bsm.hash_mask_len));
        self.bs_timer = Some(now + BS_TIMEOUT);
        self.store(now, bsm);
        let mut out = Self::forward(bsm);
        out.push(self.received_rp_set(now));
        out
    }

    /// Adds a fragment (RFC 5059 4.1). A range replaces the old one only
    /// when all its RPs (`rp_count`) arrived; a count of 0 removes it.
    fn store(&mut self, now: Instant, bsm: &Bootstrap) {
        if self.tag != Some(bsm.fragment_tag) {
            self.tag = Some(bsm.fragment_tag);
            self.pending.clear();
        }
        for g in &bsm.groups {
            let (count, rps) = self.pending.entry(g.range).or_default();
            *count = g.rp_count;
            for rp in &g.rps {
                if !rps.iter().any(|r| r.rp == rp.rp) {
                    rps.push(rp.clone());
                }
            }
            if rps.len() < usize::from(*count) {
                continue;
            }
            if *count == 0 {
                self.rp_set.remove(&g.range);
            } else {
                let set = rps
                    .iter()
                    .map(|r| (r.rp, r.priority, now + secs(r.holdtime)))
                    .collect();
                self.rp_set.insert(g.range, set);
            }
        }
    }

    fn received_rp_set(&self, now: Instant) -> BsrAction {
        let entries = self
            .rp_set
            .iter()
            .flat_map(|(range, rps)| {
                rps.iter()
                    .map(move |(rp, prio, exp)| (*range, *rp, *prio, *exp))
            })
            .filter(|e| e.3 > now)
            .collect();
        BsrAction::RpSet {
            hash_mask_len: self.current.map_or(0, |c| c.2),
            entries,
        }
    }

    /// The C-RP-Advs of the elected BSR's RP-Set, our own included.
    fn own_rp_set(&self, now: Instant) -> BTreeMap<IpNet, Vec<BsrRp>> {
        let mut set: BTreeMap<IpNet, Vec<BsrRp>> = BTreeMap::new();
        let stored = self
            .crps
            .values()
            .filter(|(_, exp)| *exp > now)
            .map(|(adv, _)| adv);
        for adv in stored.chain(self.rp_candidate.as_ref()) {
            let groups = if adv.groups.is_empty() {
                vec![all_groups(adv.rp)]
            } else {
                adv.groups.clone()
            };
            for range in groups {
                let rps = set.entry(range).or_default();
                if rps.len() < usize::from(u8::MAX) && !rps.iter().any(|r| r.rp == adv.rp) {
                    rps.push(BsrRp {
                        rp: adv.rp,
                        holdtime: adv.holdtime,
                        priority: adv.priority,
                    });
                }
            }
        }
        set
    }

    /// Sends our BSM and feeds our own RP-Set.
    fn originate(&mut self, now: Instant) -> Vec<BsrAction> {
        let Some(c) = self.candidate else {
            return vec![];
        };
        self.state = BsrState::ElectedBsr;
        self.current = None;
        self.bs_timer = Some(now + BS_PERIOD);
        self.next_tag = self.next_tag.wrapping_add(1);
        let set = self.own_rp_set(now);
        let entries = set
            .iter()
            .flat_map(|(range, rps)| {
                rps.iter()
                    .map(move |r| (*range, r.rp, r.priority, now + secs(r.holdtime)))
            })
            .collect();
        let groups = set
            .into_iter()
            .map(|(range, rps)| BsrGroup {
                range,
                rp_count: u8::try_from(rps.len()).unwrap_or(u8::MAX),
                rps,
            })
            .collect();
        let bsm = Bootstrap {
            fragment_tag: self.next_tag,
            hash_mask_len: c.hash_mask_len,
            priority: c.priority,
            bsr: c.address,
            groups,
            no_forward: false,
        };
        vec![
            BsrAction::Originate(fragment(&bsm, self.mtu, c.address.is_ipv6())),
            BsrAction::RpSet {
                hash_mask_len: c.hash_mask_len,
                entries,
            },
        ]
    }

    /// A C-RP-Adv arrived (RFC 5059 3.3). Only the elected BSR stores it;
    /// holdtime 0 removes the RP. Returns the new local RP-Set on a change.
    pub fn on_candidate_rp_adv(&mut self, now: Instant, adv: &CandidateRpAdv) -> Vec<BsrAction> {
        if self.state != BsrState::ElectedBsr {
            return vec![];
        }
        if adv.holdtime == 0 {
            self.crps.remove(&adv.rp);
        } else {
            self.crps
                .insert(adv.rp, (adv.clone(), now + secs(adv.holdtime)));
        }
        let hash_mask_len = self.candidate.map_or(0, |c| c.hash_mask_len);
        let entries = self
            .own_rp_set(now)
            .iter()
            .flat_map(|(range, rps)| {
                rps.iter()
                    .map(move |r| (*range, r.rp, r.priority, now + secs(r.holdtime)))
            })
            .collect();
        vec![BsrAction::RpSet {
            hash_mask_len,
            entries,
        }]
    }

    /// Runs the timers: the Bootstrap Timer, the Scope-Zone Expiry Timer,
    /// C-RP-Adv aging and our C-RP-Adv period.
    pub fn poll(&mut self, now: Instant) -> Vec<BsrAction> {
        let mut out = Vec::new();
        if self.bs_timer.is_some_and(|t| t <= now) {
            out = self.bootstrap_timer(now);
        }
        self.crps.retain(|_, (_, exp)| *exp > now);
        if self.crp_timer.is_some_and(|t| t <= now) {
            self.crp_timer = Some(now + self.rp_adv_period);
            if let (Some(adv), Some((to, ..)), false) =
                (&self.rp_candidate, self.current, self.is_elected())
            {
                out.push(BsrAction::SendCandidateRpAdv {
                    to,
                    adv: adv.clone(),
                });
            }
        }
        out
    }

    fn bootstrap_timer(&mut self, now: Instant) -> Vec<BsrAction> {
        match self.state {
            BsrState::CandidateBsr => {
                // The BSR is lost. Its priority still sets our delay.
                self.bs_timer = Some(now + self.rand_override());
                self.current = None;
                self.state = BsrState::PendingBsr;
                vec![]
            }
            BsrState::PendingBsr | BsrState::ElectedBsr => self.originate(now),
            BsrState::AcceptPreferred => {
                self.current = None;
                self.state = BsrState::AcceptAny;
                self.bs_timer = Some(now + SZ_TIMEOUT);
                vec![]
            }
            BsrState::AcceptAny | BsrState::NoInfo => {
                self.state = BsrState::NoInfo;
                self.bs_timer = None;
                self.rp_set.clear();
                vec![BsrAction::RpSet {
                    hash_mask_len: 0,
                    entries: vec![],
                }]
            }
        }
    }

    /// The next timer.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        let crps = self.crps.values().map(|(_, exp)| *exp);
        self.bs_timer
            .into_iter()
            .chain(self.crp_timer)
            .chain(crps)
            .min()
    }

    /// The elected BSR: (address, priority, hash mask length).
    #[must_use]
    pub fn elected(&self) -> Option<(IpAddr, u8, u8)> {
        if self.is_elected() {
            return self
                .candidate
                .map(|c| (c.address, c.priority, c.hash_mask_len));
        }
        self.current
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> BsrState {
        self.state
    }

    /// True if we are the elected BSR.
    #[must_use]
    pub fn is_elected(&self) -> bool {
        self.state == BsrState::ElectedBsr
    }

    /// The time left on the Bootstrap (or Scope-Zone) Timer.
    #[must_use]
    pub fn expires_in(&self, now: Instant) -> Duration {
        self.bs_timer
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or_default()
    }
}

/// Splits a BSM so each fragment, with its IP header (20 or 40 bytes),
/// fits `mtu` (RFC 5059 4.1). Every fragment keeps the fragment tag and the
/// total RP count of each range. A group with one RP always goes out, even
/// if it alone is larger than `mtu`.
#[must_use]
pub fn fragment(bsm: &Bootstrap, mtu: usize, ipv6: bool) -> Vec<Bootstrap> {
    let (ip, addr) = if ipv6 { (40, 16) } else { (20, 4) };
    let base = ip + 4 + 4 + 2 + addr;
    let group_size = 4 + addr + 4;
    let rp_size = 2 + addr + 4;
    let empty = || Bootstrap {
        groups: vec![],
        ..bsm.clone()
    };
    let mut out = Vec::new();
    let mut cur = empty();
    let mut size = base;
    for g in &bsm.groups {
        let mut rps = g.rps.as_slice();
        loop {
            let need = group_size + if rps.is_empty() { 0 } else { rp_size };
            if size + need > mtu && !cur.groups.is_empty() {
                out.push(std::mem::replace(&mut cur, empty()));
                size = base;
            }
            let room = (mtu.saturating_sub(size + group_size) / rp_size).max(1);
            let n = room.min(rps.len());
            let (head, tail) = rps.split_at(n);
            cur.groups.push(BsrGroup {
                range: g.range,
                rp_count: g.rp_count,
                rps: head.to_vec(),
            });
            size += group_size + n * rp_size;
            rps = tail;
            if rps.is_empty() {
                break;
            }
        }
    }
    if !cur.groups.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::codec::{encode, PimMessage};
    use super::*;

    const MTU: usize = 1500;
    const PERIOD: Duration = Duration::from_secs(60);

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn cand(addr: &str, priority: u8) -> Candidate {
        Candidate {
            address: a(addr),
            priority,
            hash_mask_len: 30,
        }
    }

    fn crp(rp: &str, priority: u8, holdtime: u16, groups: &[&str]) -> CandidateRpAdv {
        CandidateRpAdv {
            priority,
            holdtime,
            rp: a(rp),
            groups: groups.iter().map(|g| n(g)).collect(),
        }
    }

    fn bsm(bsr: &str, priority: u8, groups: Vec<BsrGroup>) -> Bootstrap {
        Bootstrap {
            fragment_tag: 7,
            hash_mask_len: 30,
            priority,
            bsr: a(bsr),
            groups,
            no_forward: false,
        }
    }

    fn originated(actions: &[BsrAction]) -> Vec<Bootstrap> {
        let Some(BsrAction::Originate(f)) = actions.first() else {
            panic!("no Originate: {actions:?}")
        };
        f.clone()
    }

    fn rp_set(actions: &[BsrAction]) -> Vec<(IpNet, IpAddr, u8, Instant)> {
        actions
            .iter()
            .find_map(|x| match x {
                BsrAction::RpSet { entries, .. } => Some(entries.clone()),
                _ => None,
            })
            .expect("no RpSet")
    }

    /// A candidate that elected itself at `t0 + 10 s`, and its first BSM.
    fn elected(t0: Instant, addr: &str, prio: u8) -> (Bsr, Bootstrap) {
        let mut b = Bsr::new(t0, Some(cand(addr, prio)), None, PERIOD, MTU);
        assert_eq!(b.state(), BsrState::PendingBsr);
        assert!(b.expires_in(t0) <= Duration::from_secs(7));
        let out = b.poll(t0 + Duration::from_secs(10));
        assert!(b.is_elected());
        (b, originated(&out).remove(0))
    }

    fn election(low_first: bool) {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(10);
        let (mut x, bx) = elected(t0, "10.0.0.1", 10);
        let (mut y, by) = elected(t0, "10.0.0.2", 20);
        let run_x = |x: &mut Bsr| {
            let out = x.on_bootstrap(t1, &by, true);
            assert!(out.contains(&BsrAction::Forward(by.clone())));
            assert_eq!(x.state(), BsrState::CandidateBsr);
        };
        let run_y = |y: &mut Bsr| {
            let out = y.on_bootstrap(t1, &bx, true);
            assert_eq!(
                originated(&out)[0].bsr,
                a("10.0.0.2"),
                "the BSR answers with its own BSM"
            );
            assert!(y.is_elected());
        };
        if low_first {
            run_x(&mut x);
            run_y(&mut y);
        } else {
            run_y(&mut y);
            run_x(&mut x);
        }
        assert_eq!(x.elected(), Some((a("10.0.0.2"), 20, 30)));
        assert_eq!(y.elected(), Some((a("10.0.0.2"), 20, 30)));
    }

    #[test]
    fn election_both_orders() {
        election(true);
        election(false);
    }

    #[test]
    fn preemption_and_timeout() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(10);
        let (mut y, _) = elected(t0, "10.0.0.2", 20);
        let better = bsm("10.0.0.3", 30, vec![]);
        y.on_bootstrap(t1, &better, true);
        assert_eq!(y.state(), BsrState::CandidateBsr);
        assert_eq!(y.expires_in(t1), BS_TIMEOUT);
        assert_eq!(y.poll(t1 + Duration::from_secs(129)), []);
        // BS_Timeout: the BSR is lost; the delay grows with the priority gap.
        let t2 = t1 + BS_TIMEOUT;
        assert_eq!(y.poll(t2), []);
        assert_eq!(y.state(), BsrState::PendingBsr);
        assert_eq!(y.elected(), None);
        let wait = y.expires_in(t2);
        assert!(
            wait > Duration::from_secs(12) && wait < Duration::from_secs(14),
            "{wait:?}"
        );
        let out = y.poll(y.next_deadline().unwrap());
        assert!(y.is_elected());
        assert_eq!(originated(&out)[0].bsr, a("10.0.0.2"));
    }

    #[test]
    fn candidate_non_preferred_bsms() {
        let t0 = Instant::now();
        let mut x = Bsr::new(t0, Some(cand("10.0.0.1", 10)), None, PERIOD, MTU);
        // P-BSR: a worse BSM is only forwarded (unless N is set).
        let worse = bsm("10.0.0.9", 5, vec![]);
        assert_eq!(
            x.on_bootstrap(t0, &worse, true),
            [BsrAction::Forward(worse.clone())]
        );
        let no_fwd = Bootstrap {
            no_forward: true,
            ..worse.clone()
        };
        assert_eq!(x.on_bootstrap(t0, &no_fwd, true), []);
        assert_eq!(x.state(), BsrState::PendingBsr);
        // C-BSR: a worse BSM from another router is dropped.
        x.on_bootstrap(t0, &bsm("10.0.0.2", 20, vec![]), true);
        assert_eq!(x.on_bootstrap(t0, &bsm("10.0.0.3", 15, vec![]), true), []);
        assert_eq!(x.state(), BsrState::CandidateBsr);
        // C-BSR: the BSR refreshes: the timer restarts.
        let t1 = t0 + Duration::from_secs(50);
        assert_eq!(
            x.on_bootstrap(t1, &bsm("10.0.0.2", 20, vec![]), true).len(),
            2
        );
        assert_eq!(x.expires_in(t1), BS_TIMEOUT);
        // C-BSR: the BSR itself drops below us: P-BSR.
        let fallen = bsm("10.0.0.2", 5, vec![]);
        assert_eq!(
            x.on_bootstrap(t0, &fallen, true),
            [BsrAction::Forward(fallen)]
        );
        assert_eq!(x.state(), BsrState::PendingBsr);
        // Bad RPF and our own BSM are dropped.
        assert_eq!(x.on_bootstrap(t0, &bsm("10.0.0.9", 99, vec![]), false), []);
        assert_eq!(x.on_bootstrap(t0, &bsm("10.0.0.1", 99, vec![]), true), []);
    }

    #[test]
    fn candidate_rp_advs_and_aging() {
        let t0 = Instant::now();
        let (mut y, first) = elected(t0, "10.0.0.2", 20);
        assert_eq!(first.groups.len(), 0);
        let t1 = t0 + Duration::from_secs(10);
        let adv = crp("10.0.0.7", 1, 150, &["239.0.0.0/8"]);
        let out = y.on_candidate_rp_adv(t1, &adv);
        assert_eq!(
            rp_set(&out),
            [(
                n("239.0.0.0/8"),
                a("10.0.0.7"),
                1,
                t1 + Duration::from_secs(150)
            )]
        );
        let out = y.poll(t1 + BS_PERIOD);
        let groups = &originated(&out)[0].groups;
        assert_eq!(groups[0].rps[0].rp, a("10.0.0.7"));
        assert_eq!(groups[0].rp_count, 1);
        // The holdtime ends: the next BSM no longer has it.
        assert_eq!(y.next_deadline(), Some(t1 + 2 * BS_PERIOD));
        y.poll(t1 + 2 * BS_PERIOD);
        let out = y.poll(t1 + 3 * BS_PERIOD);
        assert_eq!(originated(&out)[0].groups.len(), 0);
        // Holdtime 0 removes the RP at once.
        y.on_candidate_rp_adv(t1, &adv);
        let out = y.on_candidate_rp_adv(
            t1,
            &CandidateRpAdv {
                holdtime: 0,
                ..adv.clone()
            },
        );
        assert_eq!(rp_set(&out), []);
        // A router that is not the BSR ignores C-RP-Advs.
        let mut x = Bsr::new(t0, None, None, PERIOD, MTU);
        assert_eq!(x.on_candidate_rp_adv(t1, &adv), []);
    }

    #[test]
    fn own_candidate_rp() {
        let t0 = Instant::now();
        let own = crp("10.0.0.2", 0, 0, &[]);
        let mut y = Bsr::new(
            t0,
            Some(cand("10.0.0.2", 20)),
            Some(own.clone()),
            PERIOD,
            MTU,
        );
        assert_eq!(y.poll(t0), [], "no BSR yet to send the C-RP-Adv to");
        let t1 = t0 + Duration::from_secs(10);
        let out = y.poll(t1);
        let groups = &originated(&out)[0].groups;
        assert_eq!(groups[0].range, n("224.0.0.0/4"));
        assert_eq!(groups[0].rps[0].holdtime, 150, "2.5 x the period");
        assert_eq!(
            rp_set(&out),
            [(
                n("224.0.0.0/4"),
                a("10.0.0.2"),
                0,
                t1 + Duration::from_secs(150)
            )]
        );
        // A non-BSR sends its C-RP-Adv to the BSR, at once and then each period.
        let mut x = Bsr::new(t0, None, Some(crp("10.0.0.1", 3, 0, &[])), PERIOD, MTU);
        x.on_bootstrap(t1, &originated(&out)[0], true);
        let want = BsrAction::SendCandidateRpAdv {
            to: a("10.0.0.2"),
            adv: crp("10.0.0.1", 3, 150, &[]),
        };
        assert_eq!(x.poll(t1), std::slice::from_ref(&want));
        assert_eq!(x.poll(t1 + Duration::from_secs(59)), []);
        assert_eq!(x.poll(t1 + PERIOD), [want]);
    }

    #[test]
    fn non_candidate_states() {
        let t0 = Instant::now();
        let mut x = Bsr::new(t0, None, None, PERIOD, MTU);
        assert_eq!(x.state(), BsrState::NoInfo);
        assert_eq!(x.next_deadline(), None);
        assert_eq!(x.expires_in(t0), Duration::ZERO);
        let range = n("239.0.0.0/8");
        let rps = vec![BsrRp {
            rp: a("10.0.0.7"),
            holdtime: 100,
            priority: 2,
        }];
        let g = vec![BsrGroup {
            range,
            rp_count: 1,
            rps,
        }];
        let from_y = bsm("10.0.0.2", 20, g.clone());
        let out = x.on_bootstrap(t0, &from_y, true);
        assert_eq!(x.state(), BsrState::AcceptPreferred);
        assert_eq!(
            rp_set(&out),
            [(range, a("10.0.0.7"), 2, t0 + Duration::from_secs(100))]
        );
        // Accept Preferred: a worse BSR is dropped, a better one taken.
        assert_eq!(x.on_bootstrap(t0, &bsm("10.0.0.1", 15, vec![]), true), []);
        let out = x.on_bootstrap(t0, &bsm("10.0.0.3", 30, vec![]), true);
        assert_eq!(rp_set(&out), [], "a new BSR replaces the RP-Set");
        assert_eq!(x.elected(), Some((a("10.0.0.3"), 30, 30)));
        // The BSR is lost: Accept Any, then a worse BSR is fine.
        let t1 = t0 + BS_TIMEOUT;
        assert_eq!(x.poll(t1), []);
        assert_eq!(x.state(), BsrState::AcceptAny);
        assert_eq!(x.expires_in(t1), SZ_TIMEOUT);
        x.on_bootstrap(t1, &bsm("10.0.0.1", 15, vec![]), true);
        assert_eq!(x.state(), BsrState::AcceptPreferred);
        x.poll(t1 + BS_TIMEOUT);
        let out = x.poll(t1 + BS_TIMEOUT + SZ_TIMEOUT);
        assert_eq!(x.state(), BsrState::NoInfo);
        assert_eq!(
            out,
            [BsrAction::RpSet {
                hash_mask_len: 0,
                entries: vec![]
            }]
        );
        // Expired RPs are not handed out again.
        let t2 = t1 + Duration::from_secs(5000);
        x.on_bootstrap(t0, &from_y, true);
        let out = x.on_bootstrap(t2, &bsm("10.0.0.2", 20, vec![]), true);
        assert_eq!(rp_set(&out), []);
    }

    #[test]
    fn fragments_and_union() {
        let t0 = Instant::now();
        let rps: Vec<BsrRp> = (1..=4)
            .map(|i| BsrRp {
                rp: a(&format!("10.0.0.{i}")),
                holdtime: 100,
                priority: 1,
            })
            .collect();
        let full = bsm(
            "10.0.0.9",
            20,
            vec![
                BsrGroup {
                    range: n("224.0.0.0/4"),
                    rp_count: 4,
                    rps,
                },
                BsrGroup {
                    range: n("239.0.0.0/8"),
                    rp_count: 0,
                    rps: vec![],
                },
            ],
        );
        assert_eq!(fragment(&full, MTU, false), std::slice::from_ref(&full));
        let frags = fragment(&full, 70, false);
        assert_eq!(frags.len(), 3);
        for f in &frags {
            assert_eq!(f.fragment_tag, 7);
            assert!(encode(&PimMessage::Bootstrap(f.clone()), false).len() + 20 <= 70);
        }
        assert_eq!(frags[0].groups[0].rp_count, 4);
        assert_eq!(frags[0].groups[0].rps.len(), 2);
        let mut x = Bsr::new(t0, None, None, PERIOD, MTU);
        assert_eq!(
            rp_set(&x.on_bootstrap(t0, &frags[0], true)),
            [],
            "range incomplete"
        );
        assert_eq!(
            rp_set(&x.on_bootstrap(t0, &frags[0], true)).len(),
            0,
            "a repeat adds nothing"
        );
        assert_eq!(
            rp_set(&x.on_bootstrap(t0, &frags[1], true)).len(),
            4,
            "the union"
        );
        assert_eq!(rp_set(&x.on_bootstrap(t0, &frags[2], true)).len(), 4);
        // A new message (new tag) with RP count 0 removes the range.
        let gone = Bootstrap {
            fragment_tag: 8,
            groups: vec![BsrGroup {
                range: n("224.0.0.0/4"),
                rp_count: 0,
                rps: vec![],
            }],
            ..full.clone()
        };
        assert_eq!(rp_set(&x.on_bootstrap(t0, &gone, true)), []);
        // Tiny MTU: one RP per fragment still goes out; no group: one fragment.
        assert_eq!(fragment(&full, 10, true).len(), 5);
        let empty = bsm("10.0.0.9", 20, vec![]);
        assert_eq!(fragment(&empty, 10, false), [empty]);
    }

    #[test]
    fn reconfigure_paths() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(10);
        // Elected, same address, new priority: stays elected.
        let (mut y, _) = elected(t0, "10.0.0.2", 20);
        y.reconfigure(t1, Some(cand("10.0.0.2", 25)), None, PERIOD);
        assert!(y.is_elected());
        // No longer a candidate, no other BSR: No Info.
        y.reconfigure(t1, None, None, PERIOD);
        assert_eq!(y.state(), BsrState::NoInfo);
        assert_eq!(y.next_deadline(), None);
        // A known BSR: Accept Preferred, then C-BSR when we become a worse candidate.
        y.on_bootstrap(t1, &bsm("10.0.0.3", 30, vec![]), true);
        y.reconfigure(t1, None, None, PERIOD);
        assert_eq!(y.state(), BsrState::AcceptPreferred);
        y.reconfigure(t1, Some(cand("10.0.0.2", 10)), None, PERIOD);
        assert_eq!(y.state(), BsrState::CandidateBsr);
        y.reconfigure(t1, None, None, PERIOD);
        assert_eq!(y.state(), BsrState::AcceptPreferred);
        // A better candidate than the BSR: P-BSR.
        y.reconfigure(t1, Some(cand("10.0.0.2", 40)), None, PERIOD);
        assert_eq!(y.state(), BsrState::PendingBsr);
        // A new C-RP starts its timer now.
        y.reconfigure(
            t1,
            Some(cand("10.0.0.2", 40)),
            Some(crp("10.0.0.2", 0, 0, &[])),
            PERIOD,
        );
        assert_eq!(y.next_deadline(), Some(t1));
    }

    #[test]
    fn defensive_states() {
        // States that cannot happen without a candidate do nothing.
        let t0 = Instant::now();
        let mut x = Bsr::new(t0, None, None, PERIOD, MTU);
        x.state = BsrState::PendingBsr;
        x.bs_timer = Some(t0);
        assert_eq!(x.poll(t0), []);
        assert_eq!(x.rand_override(), Duration::ZERO);
        let mut y = Bsr::new(t0, Some(cand("10.0.0.2", 20)), None, PERIOD, MTU);
        y.state = BsrState::NoInfo;
        assert_eq!(y.on_bootstrap(t0, &bsm("10.0.0.3", 30, vec![]), true), []);
        // A BSR with more than 255 RPs for one range keeps 255.
        let (mut z, _) = elected(t0, "10.0.0.2", 20);
        for i in 0..300u16 {
            let rp = IpAddr::from([10, 1, (i >> 8) as u8, (i & 0xff) as u8]);
            z.on_candidate_rp_adv(
                t0,
                &CandidateRpAdv {
                    priority: 0,
                    holdtime: 100,
                    rp,
                    groups: vec![],
                },
            );
        }
        let out = z.poll(t0 + Duration::from_secs(70));
        let total: usize = originated(&out)
            .iter()
            .flat_map(|f| &f.groups)
            .map(|g| g.rps.len())
            .sum();
        assert_eq!(total, 255);
    }
}
