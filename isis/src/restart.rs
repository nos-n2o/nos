//! RFC 8706 graceful restart, pure (the clock is injected): the Restart TLV
//! (211) rules of our hellos and of received ones, the restarting router's
//! timers (T2 per level, T3 once per system; T1 is the circuit's hello pace
//! while no RA came, `circuit.rs`) and the `<instance>.gr` marker that tells
//! a respawned `nos-isisd` it restarts (same idea as `ospf-common/src/restart.rs`).
//!
//! - Helper (mode `helper` or `restarter`, `adjacency.rs`): a neighbor's IIH
//!   with RR keeps its adjacency `Up` ("Restart mode") and gets RA with our
//!   holding time at once, plus CSNPs and SRM on every LSP (`Engine::help_restart`);
//!   PR keeps the adjacency for the advertised time and gets PA.
//! - Restarting (mode `restarter`, marker found): IIHs with RR until an RA
//!   arrives on the circuit, T3 = the smallest RA remaining time; no own LSP
//!   and no route push until every level is synchronized (a CSNP from every
//!   `Up` circuit and every LSP it listed received) or its T2 ran out. T3
//!   expiry floods our LSPs with the overload bit.
//! - Starting (mode `restarter`, no marker): IIHs with SA, our LSPs carry the
//!   overload bit until every T2 ends; routes are pushed as usual.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use nos_proto::IsisLevel;

use crate::packet::{restart_flag as flag, LspId, RestartTlv, SystemId, Tlv};

/// T3's start value: the largest Remaining Time (RFC 8706 section 3.3.1).
const T3_MAX: Duration = Duration::from_secs(65_535);

/// What our own IIHs announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Own {
    /// Nothing of ours: TLV 211 only answers neighbors.
    #[default]
    Normal,
    /// RR: we restarted with our forwarding state kept.
    Restarting,
    /// SA: we start without saved state.
    Starting,
    /// PR with the remaining time: we are about to restart (planned).
    Planned(u16),
}

/// The graceful-restart settings a circuit's adjacency table needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HelloGr {
    /// TLV 211 is sent and honoured (mode not `off`).
    pub enabled: bool,
    /// What our IIHs announce.
    pub own: Own,
}

/// The flags of a received TLV 211 that matter, after the RFC 8706 section
/// 3.2 rules: an invalid flag combination is ignored whole, RA and PR need a
/// Remaining Time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Received {
    /// RR: the neighbor restarts.
    pub rr: bool,
    /// SA: do not advertise our adjacency to the neighbor.
    pub sa: bool,
    /// PR: the neighbor restarts soon, keep it this many seconds.
    pub pr: Option<u16>,
    /// RA: the neighbor acknowledges a restart, with its remaining time and
    /// the restarting system it names.
    pub ra: Option<(u16, Option<SystemId>)>,
}

/// The TLV 211 of a hello, read with the RFC 8706 rules.
#[must_use]
pub fn received(tlvs: &[Tlv]) -> Received {
    let Some(t) = tlvs.iter().find_map(|t| match t {
        Tlv::Restart(r) => Some(*r),
        _ => None,
    }) else {
        return Received::default();
    };
    if !t.valid_combination() {
        return Received::default();
    }
    Received {
        rr: t.has(flag::RR),
        sa: t.has(flag::SA),
        pr: t.remaining_time.filter(|_| t.has(flag::PR)),
        ra: t
            .remaining_time
            .filter(|_| t.has(flag::RA))
            .map(|r| (r, t.neighbor)),
    }
}

/// A neighbor this circuit helps: its system ID, planned (PR) or not (RR),
/// and the remaining time to announce.
pub type Helped = (SystemId, bool, u16);

/// The TLV 211 our hello carries: our own restart first (RR, SA or PR),
/// else the RA (PA for a planned restart) of a neighbor we help, else an
/// empty TLV that says we support restart. `None` with restart off.
#[must_use]
pub fn hello_tlv(gr: HelloGr, helped: Option<Helped>) -> Option<RestartTlv> {
    if !gr.enabled {
        return None;
    }
    let tlv = |flags, remaining_time, neighbor| RestartTlv {
        flags,
        remaining_time,
        neighbor,
    };
    Some(match (gr.own, helped) {
        (Own::Restarting, _) => tlv(flag::RR, None, None),
        (Own::Starting, _) => tlv(flag::SA, None, None),
        (Own::Planned(t), _) => tlv(flag::PR, Some(t), None),
        (Own::Normal, Some((sid, planned, t))) => tlv(
            if planned { flag::PA } else { flag::RA },
            Some(t),
            Some(sid),
        ),
        (Own::Normal, None) => tlv(0, None, None),
    })
}

// ---- marker -----------------------------------------------------------------

/// What the previous incarnation left in `<instance>.gr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marker {
    /// Unix seconds after which the restart is no longer graceful.
    pub deadline: u64,
    /// Written at a SIGTERM (PR sent), not by the running refresh (a crash).
    pub planned: bool,
}

/// The marker text: the deadline, then `planned` or `unplanned`.
#[must_use]
pub fn encode_marker(m: Marker) -> String {
    format!(
        "{}\n{}",
        m.deadline,
        if m.planned { "planned" } else { "unplanned" }
    )
}

/// `None` for garbage or a deadline not ahead of `now` or more than a
/// `u16` away (a clock jump).
#[must_use]
pub fn parse_marker(content: &str, now: u64) -> Option<Marker> {
    let mut lines = content.lines();
    let deadline: u64 = lines.next()?.trim().parse().ok()?;
    if !(now < deadline && deadline <= now + u64::from(u16::MAX)) {
        return None;
    }
    let planned = match lines.next().map(str::trim) {
        Some("planned") => true,
        Some("unplanned") => false,
        _ => return None,
    };
    Some(Marker { deadline, planned })
}

/// Writes the marker atomically (a temporary file renamed over it).
///
/// # Errors
/// When the file cannot be written.
pub fn write_marker(path: &Path, m: Marker) -> io::Result<()> {
    let tmp = path.with_extension("gr.tmp");
    std::fs::write(&tmp, encode_marker(m))?;
    std::fs::rename(&tmp, path)
}

/// Reads and deletes the marker; `Some` only when it is valid at `now`.
#[must_use]
pub fn take_marker(path: &Path, now: u64) -> Option<Marker> {
    let content = std::fs::read_to_string(path).ok()?;
    let _ = std::fs::remove_file(path);
    parse_marker(&content, now)
}

// ---- restarting router ------------------------------------------------------

/// Where this router stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    /// No restart running.
    #[default]
    Normal,
    /// Restarting with saved forwarding state (T3 running).
    Restarting,
    /// Starting without saved state (SA set).
    Starting,
}

impl Phase {
    /// The `GetStatus` text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Restarting => "restarting",
            Self::Starting => "starting",
        }
    }
}

/// Something the instance logs or acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// T3 ran out: our LSPs go out with the overload bit.
    T3Expired,
    /// A level is done: synchronized, or its T2 ran out.
    LevelDone {
        /// The level.
        level: IsisLevel,
        /// `true` when synchronized, `false` on T2 expiry.
        synced: bool,
    },
    /// Every level is done: normal operation (origination, routes).
    Finished,
}

/// The restarting (or starting) router's state.
#[derive(Debug, Default)]
pub struct Restarter {
    phase: Phase,
    t2: [Option<Instant>; 2],
    t3: Option<Instant>,
    t3_expired: bool,
    /// Circuits that sent a CSNP since the restart, per level.
    csnp: [BTreeSet<String>; 2],
    /// LSPs a CSNP listed that we still lack, per level.
    awaiting: [BTreeSet<LspId>; 2],
}

const fn li(level: IsisLevel) -> usize {
    match level {
        IsisLevel::L1 => 0,
        IsisLevel::L2 => 1,
    }
}

impl Restarter {
    /// Starts restarting or starting: T2 for each level run, T3 at its
    /// maximum when restarting.
    pub fn begin(&mut self, phase: Phase, levels: [bool; 2], t2: Duration, now: Instant) {
        *self = Self {
            phase,
            t2: levels.map(|run| run.then_some(now + t2)),
            t3: (phase == Phase::Restarting).then_some(now + T3_MAX),
            ..Self::default()
        };
        if self.t2.iter().all(Option::is_none) {
            self.phase = Phase::Normal;
            self.t3 = None;
        }
    }

    /// The current phase.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// An RA came with `remaining` seconds: T3 is the smallest of them.
    pub fn on_ra(&mut self, remaining: u16, now: Instant) {
        if let Some(t3) = &mut self.t3 {
            *t3 = (*t3).min(now + Duration::from_secs(u64::from(remaining)));
        }
    }

    /// A CSNP of `level` came on `circuit`.
    pub fn on_csnp(&mut self, circuit: &str, level: IsisLevel) {
        if self.phase != Phase::Normal {
            self.csnp[li(level)].insert(circuit.to_string());
        }
    }

    /// A CSNP listed an LSP we lack: synchronization waits for it.
    pub fn requested(&mut self, level: IsisLevel, id: LspId) {
        if self.phase != Phase::Normal {
            self.awaiting[li(level)].insert(id);
        }
    }

    /// An LSP came.
    pub fn received(&mut self, level: IsisLevel, id: LspId) {
        self.awaiting[li(level)].remove(&id);
    }

    /// Advances the timers. `up` lists, per level, the circuits with an
    /// `Up` adjacency: a level is synchronized once each of them sent a
    /// CSNP and every LSP those listed came.
    pub fn tick(&mut self, now: Instant, up: &[Vec<String>; 2]) -> Vec<Step> {
        let mut out = Vec::new();
        if self.phase == Phase::Normal {
            return out;
        }
        if !self.t3_expired && self.t3.is_some_and(|t| now >= t) {
            self.t3_expired = true;
            out.push(Step::T3Expired);
        }
        for (l, level) in [IsisLevel::L1, IsisLevel::L2].into_iter().enumerate() {
            let Some(t2) = self.t2[l] else { continue };
            let synced = !up[l].is_empty()
                && up[l].iter().all(|c| self.csnp[l].contains(c))
                && self.awaiting[l].is_empty();
            if synced || now >= t2 {
                self.t2[l] = None;
                out.push(Step::LevelDone { level, synced });
            }
        }
        if self.t2.iter().all(Option::is_none) {
            *self = Self::default();
            out.push(Step::Finished);
        }
        out
    }

    /// Our LSPs are held back (restarting, T3 still running).
    #[must_use]
    pub fn holds_origination(&self) -> bool {
        self.phase == Phase::Restarting && !self.t3_expired
    }

    /// Our LSPs carry the overload bit (starting, or T3 expired).
    #[must_use]
    pub fn overload(&self) -> bool {
        self.phase == Phase::Starting || (self.phase == Phase::Restarting && self.t3_expired)
    }

    /// No route goes to `nos-ribd`: it keeps the previous ones.
    #[must_use]
    pub fn holds_routes(&self) -> bool {
        self.phase == Phase::Restarting
    }

    /// Seconds left on T3.
    #[must_use]
    pub fn t3_remaining(&self, now: Instant) -> Option<u32> {
        self.t3
            .filter(|_| !self.t3_expired)
            .map(|t| secs(t.saturating_duration_since(now)))
    }

    /// Seconds left on the T2 of `level`.
    #[must_use]
    pub fn t2_remaining(&self, level: IsisLevel, now: Instant) -> Option<u32> {
        self.t2[li(level)].map(|t| secs(t.saturating_duration_since(now)))
    }
}

/// The wall clock, Unix seconds (the marker outlives the process, so not
/// an `Instant`).
#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whole seconds, saturating.
#[must_use]
pub fn secs(d: Duration) -> u32 {
    u32::try_from(d.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(flags: u8, remaining_time: Option<u16>, neighbor: Option<SystemId>) -> Vec<Tlv> {
        vec![Tlv::Restart(RestartTlv {
            flags,
            remaining_time,
            neighbor,
        })]
    }

    const S: SystemId = SystemId([0, 0, 0, 0, 0, 7]);

    #[test]
    fn received_flag_combinations() {
        assert_eq!(received(&[]), Received::default());
        let r = received(&tlv(flag::RR, None, None));
        assert!(r.rr && !r.sa && r.pr.is_none() && r.ra.is_none());
        // RR + SA is the one valid pair.
        let r = received(&tlv(flag::RR | flag::SA, None, None));
        assert!(r.rr && r.sa);
        // Every other pair is ignored whole.
        for f in [
            flag::RR | flag::RA,
            flag::RA | flag::SA,
            flag::PR | flag::RR,
            flag::PA | flag::RA,
        ] {
            assert_eq!(received(&tlv(f, Some(5), Some(S))), Received::default());
        }
        // RA and PR need the remaining time; reserved bits do not count.
        assert_eq!(received(&tlv(flag::RA, None, None)).ra, None);
        assert_eq!(
            received(&tlv(flag::RA | 0x80, Some(30), Some(S))).ra,
            Some((30, Some(S)))
        );
        assert_eq!(received(&tlv(flag::PR, Some(60), None)).pr, Some(60));
        assert_eq!(received(&tlv(flag::PR, None, None)).pr, None);
        // PA alone: nothing for us to do.
        assert_eq!(
            received(&tlv(flag::PA, Some(5), Some(S))),
            Received::default()
        );
    }

    #[test]
    fn hello_tlv_puts_our_restart_first() {
        let on = |own| HelloGr { enabled: true, own };
        assert_eq!(hello_tlv(HelloGr::default(), Some((S, false, 9))), None);
        let f = |gr, h| hello_tlv(gr, h).map(|t| (t.flags, t.remaining_time, t.neighbor));
        assert_eq!(f(on(Own::Normal), None), Some((0, None, None)));
        assert_eq!(
            f(on(Own::Normal), Some((S, false, 30))),
            Some((flag::RA, Some(30), Some(S)))
        );
        assert_eq!(
            f(on(Own::Normal), Some((S, true, 60))),
            Some((flag::PA, Some(60), Some(S)))
        );
        assert_eq!(
            f(on(Own::Restarting), Some((S, false, 30))),
            Some((flag::RR, None, None))
        );
        assert_eq!(f(on(Own::Starting), None), Some((flag::SA, None, None)));
        assert_eq!(
            f(on(Own::Planned(45)), None),
            Some((flag::PR, Some(45), None))
        );
        // What we send is valid by the rules we read with.
        for own in [Own::Restarting, Own::Starting, Own::Planned(1)] {
            assert!(hello_tlv(on(own), None).unwrap().valid_combination());
        }
    }

    #[test]
    fn marker_round_trip_and_checks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.gr");
        assert_eq!(take_marker(&path, 1000), None);
        for planned in [true, false] {
            let m = Marker {
                deadline: 1060,
                planned,
            };
            write_marker(&path, m).unwrap();
            assert_eq!(take_marker(&path, 1000), Some(m));
            assert!(!path.exists(), "consumed");
        }
        // Expired, too far, garbage: dropped, and the file is gone.
        write_marker(
            &path,
            Marker {
                deadline: 1000,
                planned: true,
            },
        )
        .unwrap();
        assert_eq!(take_marker(&path, 1000), None);
        assert!(!path.exists());
        assert_eq!(parse_marker("70000\nplanned", 1000), None);
        assert_eq!(parse_marker("1060\nmaybe", 1000), None);
        assert_eq!(parse_marker("1060", 1000), None);
        assert_eq!(parse_marker("x\nplanned", 1000), None);
        assert!(write_marker(
            &dir.path().join("no/such/dir.gr"),
            Marker {
                deadline: 1,
                planned: true
            }
        )
        .is_err());
    }

    fn up(l1: &[&str], l2: &[&str]) -> [Vec<String>; 2] {
        let v = |x: &[&str]| x.iter().map(|s| (*s).to_string()).collect();
        [v(l1), v(l2)]
    }

    fn id(n: u8) -> LspId {
        LspId {
            system_id: SystemId([0, 0, 0, 0, 0, n]),
            pseudonode: 0,
            fragment: 0,
        }
    }

    #[test]
    fn restarting_holds_until_every_level_is_synchronized() {
        let t0 = Instant::now();
        let mut r = Restarter::default();
        assert_eq!(r.tick(t0, &up(&[], &[])), []);
        r.begin(Phase::Restarting, [true, true], Duration::from_secs(60), t0);
        assert_eq!(r.phase(), Phase::Restarting);
        assert!(r.holds_origination() && r.holds_routes() && !r.overload());
        assert_eq!(r.t3_remaining(t0), Some(65_535));
        r.on_ra(30, t0);
        r.on_ra(40, t0);
        assert_eq!(r.t3_remaining(t0), Some(30));
        assert_eq!(r.t2_remaining(IsisLevel::L1, t0), Some(60));
        // No adjacency yet: not synchronized.
        assert_eq!(r.tick(t0, &up(&[], &[])), []);
        // A CSNP on eth1 at both levels, listing an LSP we lack.
        r.on_csnp("eth1", IsisLevel::L1);
        r.on_csnp("eth1", IsisLevel::L2);
        r.requested(IsisLevel::L2, id(2));
        let s = r.tick(t0, &up(&["eth1"], &["eth1"]));
        assert_eq!(
            s,
            [Step::LevelDone {
                level: IsisLevel::L1,
                synced: true
            }]
        );
        // A second circuit at level 2 without a CSNP, then the LSP: done.
        r.received(IsisLevel::L2, id(2));
        assert_eq!(r.tick(t0, &up(&["eth1"], &["eth1", "eth2"])), []);
        r.on_csnp("eth2", IsisLevel::L2);
        let s = r.tick(t0, &up(&["eth1"], &["eth1", "eth2"]));
        assert_eq!(
            s,
            [
                Step::LevelDone {
                    level: IsisLevel::L2,
                    synced: true
                },
                Step::Finished
            ]
        );
        assert_eq!(r.phase(), Phase::Normal);
        assert!(!r.holds_origination() && !r.holds_routes());
        // Normal: CSNPs and requests are not recorded.
        r.on_csnp("eth1", IsisLevel::L1);
        r.requested(IsisLevel::L1, id(3));
        assert!(r.csnp[0].is_empty() && r.awaiting[0].is_empty());
    }

    #[test]
    fn t3_expiry_floods_with_overload_and_t2_expiry_ends_a_level() {
        let t0 = Instant::now();
        let mut r = Restarter::default();
        r.begin(
            Phase::Restarting,
            [true, false],
            Duration::from_secs(60),
            t0,
        );
        r.on_ra(10, t0);
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(r.tick(t1, &up(&[], &[])), [Step::T3Expired]);
        assert!(!r.holds_origination() && r.overload() && r.holds_routes());
        assert_eq!(r.t3_remaining(t1), None);
        assert_eq!(r.tick(t1, &up(&[], &[])), []);
        let t2 = t0 + Duration::from_secs(60);
        assert_eq!(
            r.tick(t2, &up(&[], &[])),
            [
                Step::LevelDone {
                    level: IsisLevel::L1,
                    synced: false
                },
                Step::Finished
            ]
        );
        assert!(!r.overload());
    }

    #[test]
    fn starting_sets_overload_without_holding_routes_and_no_level_means_nothing() {
        let t0 = Instant::now();
        let mut r = Restarter::default();
        r.begin(Phase::Starting, [false, true], Duration::from_secs(5), t0);
        assert_eq!(r.phase().as_str(), "starting");
        assert!(r.overload() && !r.holds_routes() && !r.holds_origination());
        assert_eq!(r.t3_remaining(t0), None);
        assert_eq!(r.t2_remaining(IsisLevel::L1, t0), None);
        let s = r.tick(t0 + Duration::from_secs(5), &up(&[], &[]));
        assert_eq!(s.last(), Some(&Step::Finished));
        r.begin(
            Phase::Restarting,
            [false, false],
            Duration::from_secs(5),
            t0,
        );
        assert_eq!(r.phase().as_str(), "normal");
        assert_eq!(Phase::Restarting.as_str(), "restarting");
        assert_eq!(secs(Duration::from_secs(3)), 3);
    }
}
