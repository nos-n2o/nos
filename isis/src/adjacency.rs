//! The IS-IS adjacency state machine of one circuit, pure and driven by an
//! injected clock (`now` is a parameter; nothing here sleeps or reads a socket).
//!
//! - LAN: ISO 10589 section 8.4.2 (an adjacency per neighbor SNPA and level,
//!   `Up` only once the neighbor's TLV 6 lists our SNPA), the area check on
//!   level 1 and the DIS election of section 8.4.5.
//! - Point-to-point: section 8.2.4 with the RFC 5303 three-way handshake
//!   (state table of RFC 5303 section 3.2, copied as `three_way_transition`).
//!   A P2P IIH without TLV 240 is a legacy two-way link: `Up` on the first
//!   acceptable hello.
//! - RFC 6213 BFD: TLV 148 in our hellos on a circuit with a `bfd-profile`;
//!   when both ends list a common `(MT, NLPID)`, an adjacency does not reach
//!   `Up` before the BFD session of that address family is `Up`
//!   ([`Adjacencies::bfd_session_up`]); a BFD failure brings it `Down` at once
//!   ([`Adjacencies::bfd_session_down`]).
//! - RFC 5120 multi-topology: an MT-2 circuit lists MT 0 and MT 2 in TLV
//!   229; each neighbor's set is kept. A P2P adjacency needs a common
//!   topology (section 2.1), a LAN one does not (section 2.2).
//! - RFC 8706 helper (`restart.rs`): an IIH with RR keeps an `Up` adjacency
//!   `Up` (no reinitialization) and our hellos answer RA; PR holds the
//!   adjacency for the advertised time and gets PA; SA hides the adjacency
//!   from our LSPs. A restarting router accepts the helper's `Up` with RA.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use nos_proto::schema::{IsisNetworkType, IsisType};
use nos_proto::{IsisAdjState, IsisLevel, IsisThreeWay};

use crate::packet::{
    global_v6, IihLan, IihP2p, LanId, MtEntry, SystemId, ThreeWayTlv, Tlv, MT_IPV6, NLPID_IPV4,
    NLPID_IPV6, TLV_GLOBAL_V6,
};
use crate::restart::{self, HelloGr, Helped, Own, Received};

/// Index of a level into the per-level arrays.
const fn idx(level: IsisLevel) -> usize {
    match level {
        IsisLevel::L1 => 0,
        IsisLevel::L2 => 1,
    }
}

const LEVELS: [IsisLevel; 2] = [IsisLevel::L1, IsisLevel::L2];

/// Circuit type bits of an IIH: 1 level-1, 2 level-2, 3 both.
#[must_use]
pub const fn circuit_bits(t: IsisType) -> u8 {
    match t {
        IsisType::Level1 => 1,
        IsisType::Level2 => 2,
        IsisType::Level1And2 => 3,
    }
}

const fn bits_have(bits: u8, level: IsisLevel) -> bool {
    bits & (1 << idx(level)) != 0
}

/// What the circuit is configured as.
#[derive(Debug, Clone)]
pub struct CircuitConfig {
    /// Broadcast (LAN) or point-to-point.
    pub network: IsisNetworkType,
    /// Levels the circuit takes part in (already limited to the instance's `is-type`).
    pub circuit_type: IsisType,
    /// Our system ID.
    pub system_id: SystemId,
    /// Our area addresses.
    pub areas: Vec<Vec<u8>>,
    /// Hello interval per level (level-1 first), seconds.
    pub hello_interval: [u16; 2],
    /// Hello multiplier.
    pub hello_multiplier: u8,
    /// DIS priority per level.
    pub priority: [u8; 2],
    /// Our MAC address on this circuit.
    pub snpa: [u8; 6],
    /// Our local circuit ID (the pseudonode number when we are the DIS, and the
    /// P2P local circuit ID); never 0.
    pub circuit_id: u8,
    /// Our extended local circuit ID (RFC 5303), unique on this system.
    pub ext_circuit_id: u32,
    /// Our dynamic hostname.
    pub hostname: Option<String>,
    /// RFC 5120: the circuit is in the IPv6 topology (MT 2) as well as MT 0.
    pub mt_ipv6: bool,
}

/// One neighbor as the adjacency tables see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    /// Its system ID.
    pub system_id: SystemId,
    /// Its SNPA (source MAC).
    pub snpa: [u8; 6],
    /// Adjacency state.
    pub state: IsisAdjState,
    /// When the adjacency expires without another hello.
    pub deadline: Instant,
    /// Its area addresses.
    pub areas: Vec<Vec<u8>>,
    /// Its LAN priority (0 on P2P).
    pub priority: u8,
    /// The DIS it reports (LAN).
    pub lan_id: LanId,
    /// Its dynamic hostname.
    pub hostname: Option<String>,
    /// Its IPv4 interface addresses (TLV 132).
    pub ipv4: Vec<Ipv4Addr>,
    /// Its IPv6 interface addresses (TLV 232, link-local).
    pub ipv6: Vec<Ipv6Addr>,
    /// Its global IPv6 interface addresses (TLV 233).
    pub ipv6_global: Vec<Ipv6Addr>,
    /// Three-way state it reported (P2P with TLV 240).
    pub three_way: Option<IsisThreeWay>,
    /// Its extended local circuit ID (P2P with TLV 240).
    pub ext_circuit_id: Option<u32>,
    /// Its protocols (TLV 129).
    pub protocols: Vec<u8>,
    /// Its RFC 6213 BFD-enabled `(MT ID, NLPID)` pairs (TLV 148).
    pub bfd_enabled: Vec<(u16, u8)>,
    /// RFC 6213: held below `Up` until its BFD session is `Up`.
    pub bfd_waiting: bool,
    /// RFC 8706 helper: the neighbor is in restart mode until then.
    pub restart_until: Option<Instant>,
    /// Its restart is planned (PR, answered with PA) rather than RR.
    pub restart_planned: bool,
    /// The PR remaining time it announced, seconds.
    pub restart_remaining: u16,
    /// SA: our LSPs do not advertise this adjacency.
    pub suppress: bool,
    /// Its RFC 5120 topologies (TLV 229, sorted; `[0]` without it).
    pub topologies: Vec<u16>,
}

/// Something the daemon must act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// An adjacency reached `Up`.
    Up {
        /// The level.
        level: IsisLevel,
        /// The neighbor.
        system_id: SystemId,
        /// Its SNPA.
        snpa: [u8; 6],
    },
    /// An adjacency left `Up` (or an unusable one was dropped).
    Down {
        /// The level.
        level: IsisLevel,
        /// The neighbor.
        system_id: SystemId,
        /// Why.
        reason: &'static str,
    },
    /// RFC 6213: the adjacency would be `Up` but waits for its BFD session.
    BfdWait {
        /// The level.
        level: IsisLevel,
        /// The neighbor.
        system_id: SystemId,
    },
    /// RFC 8706: the neighbor restarts (RR) or is about to (PR); we help.
    Restart {
        /// The level.
        level: IsisLevel,
        /// The neighbor.
        system_id: SystemId,
        /// Seconds the adjacency is held.
        remaining: u16,
        /// PR (planned) rather than RR.
        planned: bool,
        /// The first hello of this restart (log, CSNP and SRM once).
        first: bool,
    },
    /// RFC 5120 section 2.1: a point-to-point neighbor shares no topology
    /// with us, no adjacency (reported once per neighbor).
    NoCommonTopology {
        /// The neighbor.
        system_id: SystemId,
    },
    /// The Designated IS of a level changed (broadcast only).
    Dis {
        /// The level.
        level: IsisLevel,
        /// The new DIS, `None` when there is none.
        dis: Option<LanId>,
    },
}

/// Why a hello was not accepted (for counters and logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// The hello carries our own system ID.
    OwnSystemId,
    /// The hello is for a level this circuit does not run.
    LevelMismatch,
    /// Level 1 and no area address in common.
    AreaMismatch,
    /// RFC 5303: the neighbor fields do not name us.
    ThreeWayMismatch,
    /// RFC 5303 table: a neighbor claiming `Up` while we are `Down`.
    ThreeWayRestart,
    /// The circuit type of the hello shares no level with ours.
    NoCommonLevel,
    /// RFC 5120 section 2.1: a point-to-point neighbor in none of our topologies.
    NoCommonTopology,
}

/// Result of processing one hello.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Events for the daemon.
    pub events: Vec<Event>,
    /// Set when the hello was discarded.
    pub rejected: Option<Reject>,
    /// RFC 8706: the hello acknowledged our restart (RA naming us) with
    /// this remaining time.
    pub ra: Option<u16>,
}

/// One RFC 5303 section 3.2 table row result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreeWayAction {
    /// Go to (or stay in) `Initializing`, no event.
    Initialize,
    /// Go to `Up`.
    Up,
    /// Delete the adjacency ("Neighbor restarted").
    Down,
    /// Stay as we are.
    Accept,
}

/// RFC 5303 section 3.2: local adjacency state against the state the
/// neighbor reported.
#[must_use]
pub fn three_way_transition(local: IsisAdjState, received: IsisThreeWay) -> ThreeWayAction {
    use IsisAdjState as L;
    use IsisThreeWay as R;
    use ThreeWayAction as A;
    match (local, received) {
        (_, R::Down) => A::Initialize,
        (L::Down | L::Initializing, R::Initializing) | (L::Initializing, R::Up) => A::Up,
        (L::Down, R::Up) => A::Down,
        (L::Up, R::Initializing | R::Up) => A::Accept,
    }
}

/// The adjacencies of one circuit.
#[derive(Debug)]
pub struct Adjacencies {
    cfg: CircuitConfig,
    /// LAN neighbors per level, keyed by SNPA.
    lan: [BTreeMap<[u8; 6], Neighbor>; 2],
    /// The one point-to-point neighbor and the levels its adjacency serves.
    p2p: Option<(Neighbor, Vec<IsisLevel>)>,
    dis: [Option<LanId>; 2],
    ipv4: Vec<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    ipv6_global: Vec<Ipv6Addr>,
    /// RFC 6213: the circuit has a `bfd-profile`.
    bfd_on: bool,
    /// Neighbor addresses whose BFD session is `Up`.
    bfd_up: BTreeSet<IpAddr>,
    /// RFC 8706 settings of our hellos.
    gr: HelloGr,
    /// The P2P neighbor last reported without a common topology.
    mt_reported: Option<SystemId>,
}

/// The reason of an adjacency brought down by BFD.
pub const BFD_DOWN: &str = "bfd session down";

/// Whether two area-address lists share an address.
fn areas_intersect(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.iter().any(|x| b.contains(x))
}

fn collect_areas(tlvs: &[Tlv]) -> Vec<Vec<u8>> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::AreaAddresses(a) => Some(a.iter().cloned()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn collect_ipv4(tlvs: &[Tlv]) -> Vec<Ipv4Addr> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::Ipv4Addresses(a) => Some(a.iter().copied()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn collect_ipv6(tlvs: &[Tlv]) -> Vec<Ipv6Addr> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::Ipv6Addresses(a) => Some(a.iter().copied()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn collect_protocols(tlvs: &[Tlv]) -> Vec<u8> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::ProtocolsSupported(p) => Some(p.iter().copied()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn hostname_of(tlvs: &[Tlv]) -> Option<String> {
    tlvs.iter().find_map(|t| match t {
        Tlv::Hostname(h) => Some(h.clone()),
        _ => None,
    })
}

fn lists_snpa(tlvs: &[Tlv], snpa: [u8; 6]) -> bool {
    tlvs.iter().any(|t| match t {
        Tlv::IsNeighbors(n) => n.contains(&snpa),
        _ => false,
    })
}

fn bfd_enabled_of(tlvs: &[Tlv]) -> Vec<(u16, u8)> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::BfdEnabled(b) => Some(b.iter().copied()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// RFC 5120 section 7.1: the union of the TLV 229 MT IDs, `[0]` without one.
fn topologies_of(tlvs: &[Tlv]) -> Vec<u16> {
    let mut v: Vec<u16> = tlvs
        .iter()
        .filter_map(|t| match t {
            Tlv::MultiTopology(m) => Some(m.iter().map(|e| e.mt_id)),
            _ => None,
        })
        .flatten()
        .collect();
    if v.is_empty() {
        v.push(0);
    }
    v.sort_unstable();
    v.dedup();
    v
}

fn three_way_of(tlvs: &[Tlv]) -> Option<ThreeWayTlv> {
    tlvs.iter().find_map(|t| match t {
        Tlv::ThreeWay(w) => Some(*w),
        _ => None,
    })
}

impl Adjacencies {
    /// A circuit with no neighbors.
    #[must_use]
    pub fn new(cfg: CircuitConfig) -> Self {
        let mut a = Self {
            cfg,
            lan: [BTreeMap::new(), BTreeMap::new()],
            p2p: None,
            dis: [None, None],
            ipv4: Vec::new(),
            ipv6: None,
            ipv6_global: Vec::new(),
            bfd_on: false,
            bfd_up: BTreeSet::new(),
            gr: HelloGr::default(),
            mt_reported: None,
        };
        if a.cfg.network == IsisNetworkType::Broadcast {
            for l in LEVELS {
                if a.runs(l) {
                    a.dis[idx(l)] = a.elect(l);
                }
            }
        }
        a
    }

    /// The circuit's configuration.
    #[must_use]
    pub fn config(&self) -> &CircuitConfig {
        &self.cfg
    }

    /// Sets the interface addresses advertised in our hellos.
    pub fn set_addresses(&mut self, ipv4: Vec<Ipv4Addr>, ipv6_link_local: Option<Ipv6Addr>) {
        self.ipv4 = ipv4;
        self.ipv6 = ipv6_link_local;
    }

    /// Sets the global IPv6 interface addresses advertised in our hellos
    /// (TLV 233, at most 15: RFC 6119 section 4.1).
    pub fn set_global_ipv6(&mut self, mut addrs: Vec<Ipv6Addr>) {
        addrs.truncate(15);
        self.ipv6_global = addrs;
    }

    /// RFC 6213: whether the circuit has a `bfd-profile` (TLV 148 sent,
    /// adjacencies gated). Turning it on keeps every live adjacency (section
    /// 4); turning it off forgets the session states.
    pub fn set_bfd(&mut self, on: bool) {
        if !on {
            self.bfd_up.clear();
        }
        self.bfd_on = on;
    }

    /// The TLV 148 pairs we send: one per address family with an address on
    /// the circuit.
    fn bfd_entries(&self) -> Vec<(u16, u8)> {
        let mut v = Vec::new();
        if !self.bfd_on {
            return v;
        }
        if !self.ipv4.is_empty() {
            v.push((0, NLPID_IPV4));
        }
        if self.ipv6.is_some() {
            // RFC 6213 section 2: IPv6 runs in MT 2 on an MT circuit.
            v.push((if self.cfg.mt_ipv6 { MT_IPV6 } else { 0 }, NLPID_IPV6));
        }
        v
    }

    /// The neighbor addresses whose BFD session gates `n`: the address
    /// families both ends list in TLV 148 (RFC 6213 section 3) and for
    /// which the neighbor gave an address (none: no session to wait for).
    fn bfd_required(&self, n: &Neighbor) -> Vec<IpAddr> {
        self.bfd_entries()
            .into_iter()
            .filter(|e| n.bfd_enabled.contains(e))
            .filter_map(|(_, nlpid)| match nlpid {
                NLPID_IPV4 => n.ipv4.first().map(|a| IpAddr::V4(*a)),
                _ => n.ipv6.first().map(|a| IpAddr::V6(*a)),
            })
            .collect()
    }

    fn bfd_blocks(&self, n: &Neighbor) -> bool {
        self.bfd_required(n)
            .iter()
            .any(|a| !self.bfd_up.contains(a))
    }

    /// The RFC 6213 state of `n` for `show`: `None` when BFD does not gate
    /// it, `up`, `waiting` (held below `Up`), or `down` (an `Up` adjacency
    /// whose session is not `Up`: the section 4 transition).
    #[must_use]
    pub fn bfd_state(&self, n: &Neighbor) -> Option<&'static str> {
        let req = self.bfd_required(n);
        if req.is_empty() {
            None
        } else if req.iter().all(|a| self.bfd_up.contains(a)) {
            Some("up")
        } else if n.state == IsisAdjState::Up {
            Some("down")
        } else {
            Some("waiting")
        }
    }

    /// The single-hop BFD sessions this circuit wants: `(neighbor, local)`
    /// per neighbor and address family both ends have an address in.
    #[must_use]
    pub fn bfd_peers(&self) -> BTreeSet<(IpAddr, IpAddr)> {
        let mut v = BTreeSet::new();
        if !self.bfd_on {
            return v;
        }
        for (_, n) in self.neighbors() {
            if let (Some(p), Some(l)) = (n.ipv4.first(), self.ipv4.first()) {
                v.insert((IpAddr::V4(*p), IpAddr::V4(*l)));
            }
            if let (Some(p), Some(l)) = (n.ipv6.first(), self.ipv6) {
                v.insert((IpAddr::V6(*p), IpAddr::V6(l)));
            }
        }
        v
    }

    /// Forgets the `Up` state of sessions no longer wanted (deregistered: a
    /// new registration starts `Down` and reports its own `Up`).
    pub fn bfd_retain(&mut self, wanted: &BTreeSet<IpAddr>) {
        self.bfd_up.retain(|a| wanted.contains(a));
    }

    /// The BFD session to `addr` is `Up`: the adjacency may come `Up` at
    /// the next hello. Returns whether `addr` belongs to this circuit.
    pub fn bfd_session_up(&mut self, addr: IpAddr) -> bool {
        if !self.bfd_peers().iter().any(|(p, _)| *p == addr) {
            return false;
        }
        self.bfd_up.insert(addr);
        true
    }

    /// The BFD session to `addr` went `Down` (RFC 6213 section 3, RFC 5882
    /// section 4.1): every `Up` adjacency with that address goes `Down` at
    /// once (LAN: dropped from our hello; P2P: three-way state `Down`).
    /// A neighbor in RFC 8706 restart mode keeps its adjacency for its
    /// remaining time (RFC 6213 section 5).
    pub fn bfd_session_down(&mut self, addr: IpAddr, now: Instant) -> Vec<Event> {
        let mut events = Vec::new();
        self.bfd_up.remove(&addr);
        let hit = |n: &Neighbor| {
            n.state == IsisAdjState::Up
                && n.restart_until.is_none_or(|t| t <= now)
                && match addr {
                    IpAddr::V4(a) => n.ipv4.contains(&a),
                    IpAddr::V6(a) => n.ipv6.contains(&a),
                }
        };
        for level in LEVELS {
            let i = idx(level);
            let dead: Vec<[u8; 6]> = self.lan[i]
                .iter()
                .filter(|(_, n)| hit(n))
                .map(|(k, _)| *k)
                .collect();
            if dead.is_empty() {
                continue;
            }
            for k in dead {
                if let Some(n) = self.lan[i].remove(&k) {
                    events.push(Event::Down {
                        level,
                        system_id: n.system_id,
                        reason: BFD_DOWN,
                    });
                }
            }
            self.reelect(level, &mut events);
        }
        if self.p2p.as_ref().is_some_and(|(n, _)| hit(n)) {
            self.drop_p2p(BFD_DOWN, &mut events);
        }
        events
    }

    /// RFC 6213 gate of a neighbor the hello would bring (or keep) `Up`:
    /// a new adjacency waits (`Initializing`, one `BfdWait` event); a live
    /// one stays `Up` without its hold time refreshed (section 4).
    fn bfd_gate(
        &self,
        n: &mut Neighbor,
        prev: Option<(IsisAdjState, Instant, bool)>,
        levels: &[IsisLevel],
        events: &mut Vec<Event>,
    ) {
        if n.state != IsisAdjState::Up || !self.bfd_blocks(n) {
            return;
        }
        if let Some((IsisAdjState::Up, deadline, _)) = prev {
            n.deadline = deadline;
            return;
        }
        n.state = IsisAdjState::Initializing;
        n.bfd_waiting = true;
        if !prev.is_some_and(|p| p.2) {
            for &level in levels {
                events.push(Event::BfdWait {
                    level,
                    system_id: n.system_id,
                });
            }
        }
    }

    /// RFC 8706: what our hellos announce and whether we help.
    pub fn set_restart(&mut self, gr: HelloGr) {
        self.gr = gr;
    }

    /// The TLV 211 of a received hello; nothing with restart off.
    fn restart_rx(&self, tlvs: &[Tlv]) -> Received {
        if self.gr.enabled {
            restart::received(tlvs)
        } else {
            Received::default()
        }
    }

    /// RFC 8706 helper rules for a neighbor whose hello carries `rx`
    /// (section 3.2.1): RR keeps a live adjacency `Up` and puts it in
    /// restart mode for its hold time; PR holds it for the announced time;
    /// neither ends restart mode. SA is kept for our LSPs.
    fn help(
        n: &mut Neighbor,
        old: Option<(IsisAdjState, Option<Instant>)>,
        rx: Received,
        now: Instant,
        levels: &[IsisLevel],
        events: &mut Vec<Event>,
    ) {
        n.suppress = rx.sa;
        let first = old.and_then(|o| o.1).is_none();
        let (remaining, planned) = if rx.rr {
            if old.is_some_and(|o| o.0 == IsisAdjState::Up) {
                n.state = IsisAdjState::Up;
            }
            n.restart_until = Some(n.deadline);
            (n.deadline.saturating_duration_since(now), false)
        } else if let Some(t) = rx.pr {
            let until = now + Duration::from_secs(u64::from(t));
            n.deadline = n.deadline.max(until);
            n.restart_until = Some(until);
            n.restart_remaining = t;
            (until.saturating_duration_since(now), true)
        } else {
            return;
        };
        n.restart_planned = planned;
        for &level in levels {
            events.push(Event::Restart {
                level,
                system_id: n.system_id,
                remaining: u16::try_from(remaining.as_secs()).unwrap_or(u16::MAX),
                planned,
                first,
            });
        }
    }

    /// The neighbor of `level` we help, for the RA/PA of our hello: an RR
    /// is answered with our holding time, a PR with its own time.
    fn helped(&self, level: IsisLevel) -> Option<Helped> {
        let (_, n) = self
            .neighbors()
            .into_iter()
            .find(|(l, n)| *l == level && n.restart_until.is_some())?;
        let t = if n.restart_planned {
            n.restart_remaining
        } else {
            self.holding_time(level)
        };
        Some((n.system_id, n.restart_planned, t))
    }

    /// The topologies this circuit is in (RFC 5120): MT 0, and MT 2 when on.
    #[must_use]
    pub fn topologies(&self) -> Vec<u16> {
        if self.cfg.mt_ipv6 {
            vec![0, MT_IPV6]
        } else {
            vec![0]
        }
    }

    /// Whether `n` is in the IPv6 topology with us: its IS reachability goes
    /// into our TLV 222 and the MT 2 SPF (RFC 5120 sections 2.1 and 3).
    #[must_use]
    pub fn in_mt_ipv6(&self, n: &Neighbor) -> bool {
        self.cfg.mt_ipv6 && n.topologies.contains(&MT_IPV6)
    }

    /// Whether the circuit runs `level`.
    #[must_use]
    pub fn runs(&self, level: IsisLevel) -> bool {
        match level {
            IsisLevel::L1 => self.cfg.circuit_type.has_l1(),
            IsisLevel::L2 => self.cfg.circuit_type.has_l2(),
        }
    }

    /// The Designated IS of `level` as we currently elect it.
    #[must_use]
    pub fn dis(&self, level: IsisLevel) -> Option<LanId> {
        self.dis[idx(level)]
    }

    /// Whether we are the DIS of `level`.
    #[must_use]
    pub fn is_dis(&self, level: IsisLevel) -> bool {
        self.dis(level)
            .is_some_and(|d| d.system_id == self.cfg.system_id)
    }

    /// The interval at which hellos of `level` go out: the configured one, or
    /// a third of it while we are the DIS (ISO 10589 section 8.4.2).
    #[must_use]
    pub fn hello_interval(&self, level: IsisLevel) -> Duration {
        let secs = u64::from(self.cfg.hello_interval[idx(level)]);
        if self.cfg.network == IsisNetworkType::Broadcast && self.is_dis(level) {
            Duration::from_millis(secs * 1000 / 3).max(Duration::from_millis(100))
        } else {
            Duration::from_secs(secs)
        }
    }

    /// The holding time our hello of `level` carries, seconds.
    #[must_use]
    pub fn holding_time(&self, level: IsisLevel) -> u16 {
        let interval = self.hello_interval(level);
        let ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
        let secs = (ms * u64::from(self.cfg.hello_multiplier)).div_ceil(1000);
        u16::try_from(secs.max(1)).unwrap_or(u16::MAX)
    }

    fn elect(&self, level: IsisLevel) -> Option<LanId> {
        let me = (
            self.cfg.priority[idx(level)],
            self.cfg.snpa,
            self.cfg.system_id,
        );
        let mut best = me;
        let mut best_lan: Option<LanId> = Some(LanId {
            system_id: self.cfg.system_id,
            pseudonode: self.cfg.circuit_id,
        });
        for n in self.lan[idx(level)]
            .values()
            .filter(|n| n.state == IsisAdjState::Up)
        {
            let cand = (n.priority, n.snpa, n.system_id);
            if (cand.0, cand.1) > (best.0, best.1) {
                best = cand;
                best_lan = Some(if n.lan_id.system_id == n.system_id {
                    n.lan_id
                } else {
                    LanId {
                        system_id: n.system_id,
                        pseudonode: 1,
                    }
                });
            }
        }
        best_lan
    }

    fn reelect(&mut self, level: IsisLevel, out: &mut Vec<Event>) {
        let new = self.elect(level);
        if self.dis[idx(level)] != new {
            self.dis[idx(level)] = new;
            out.push(Event::Dis { level, dis: new });
        }
    }

    /// Processes a LAN IIH received from `src_snpa`.
    pub fn on_lan_iih(&mut self, now: Instant, src_snpa: [u8; 6], iih: &IihLan) -> Outcome {
        let mut out = Outcome::default();
        if self.cfg.network != IsisNetworkType::Broadcast {
            return out;
        }
        if iih.source == self.cfg.system_id {
            out.rejected = Some(Reject::OwnSystemId);
            return out;
        }
        let level = iih.level;
        if !self.runs(level) || !bits_have(iih.circuit_type, level) {
            out.rejected = Some(Reject::LevelMismatch);
            return out;
        }
        let areas = collect_areas(&iih.tlvs);
        let i = idx(level);
        if level == IsisLevel::L1 && !areas_intersect(&areas, &self.cfg.areas) {
            // ISO 10589 8.4.2.5: no area in common, reject; level 2 is unaffected.
            if let Some(old) = self.lan[i].remove(&src_snpa) {
                if old.state == IsisAdjState::Up {
                    out.events.push(Event::Down {
                        level,
                        system_id: old.system_id,
                        reason: "area mismatch",
                    });
                }
                self.reelect(level, &mut out.events);
            }
            out.rejected = Some(Reject::AreaMismatch);
            return out;
        }
        // A different system behind the same MAC replaces the old neighbor.
        if self.lan[i]
            .get(&src_snpa)
            .is_some_and(|n| n.system_id != iih.source)
            && let Some(old) = self.lan[i].remove(&src_snpa)
            && old.state == IsisAdjState::Up
        {
            out.events.push(Event::Down {
                level,
                system_id: old.system_id,
                reason: "system id changed",
            });
        }
        let listed = lists_snpa(&iih.tlvs, self.cfg.snpa);
        let rx = self.restart_rx(&iih.tlvs);
        out.ra = rx
            .ra
            .filter(|(_, s)| *s == Some(self.cfg.system_id))
            .map(|r| r.0);
        let before = self.lan[i]
            .get(&src_snpa)
            .map(|n| (n.state, n.deadline, n.bfd_waiting));
        let old_restart = self.lan[i]
            .get(&src_snpa)
            .map(|n| (n.state, n.restart_until));
        let prev = before.map(|b| b.0);
        let state = if listed {
            IsisAdjState::Up
        } else {
            IsisAdjState::Initializing
        };
        let mut n = Neighbor {
            system_id: iih.source,
            snpa: src_snpa,
            state,
            deadline: now + Duration::from_secs(u64::from(iih.holding_time)),
            areas,
            priority: iih.priority,
            lan_id: iih.lan_id,
            hostname: hostname_of(&iih.tlvs),
            ipv4: collect_ipv4(&iih.tlvs),
            ipv6: collect_ipv6(&iih.tlvs),
            ipv6_global: global_v6(&iih.tlvs),
            three_way: None,
            ext_circuit_id: None,
            protocols: collect_protocols(&iih.tlvs),
            bfd_enabled: bfd_enabled_of(&iih.tlvs),
            bfd_waiting: false,
            restart_until: None,
            restart_planned: false,
            restart_remaining: 0,
            suppress: false,
            topologies: topologies_of(&iih.tlvs),
        };
        Self::help(&mut n, old_restart, rx, now, &[level], &mut out.events);
        self.bfd_gate(&mut n, before, &[level], &mut out.events);
        let state = n.state;
        self.lan[i].insert(src_snpa, n);
        match (prev, state) {
            (Some(IsisAdjState::Up), IsisAdjState::Up) => {}
            (_, IsisAdjState::Up) => out.events.push(Event::Up {
                level,
                system_id: iih.source,
                snpa: src_snpa,
            }),
            (Some(IsisAdjState::Up), _) => out.events.push(Event::Down {
                level,
                system_id: iih.source,
                reason: "neighbor no longer lists us",
            }),
            _ => {}
        }
        self.reelect(level, &mut out.events);
        out
    }

    /// The levels a P2P adjacency with a neighbor of `their_bits` and
    /// `areas_match` serves (ISO 10589 section 8.2.4.2); empty: reject.
    fn p2p_levels(&self, their_bits: u8, areas_match: bool) -> Vec<IsisLevel> {
        let l1 = self.runs(IsisLevel::L1) && bits_have(their_bits, IsisLevel::L1);
        let l2 = self.runs(IsisLevel::L2) && bits_have(their_bits, IsisLevel::L2);
        let mut v = Vec::new();
        // Level 1 needs a common area; level 2 does not (section 8.2.4.2 table).
        if l1 && areas_match {
            v.push(IsisLevel::L1);
        }
        if l2 {
            v.push(IsisLevel::L2);
        }
        v
    }

    /// Processes a point-to-point IIH received from `src_snpa`.
    pub fn on_p2p_iih(&mut self, now: Instant, src_snpa: [u8; 6], iih: &IihP2p) -> Outcome {
        let mut out = Outcome::default();
        if self.cfg.network != IsisNetworkType::PointToPoint {
            return out;
        }
        if iih.source == self.cfg.system_id {
            out.rejected = Some(Reject::OwnSystemId);
            return out;
        }
        let areas = collect_areas(&iih.tlvs);
        let levels = self.p2p_levels(iih.circuit_type, areas_intersect(&areas, &self.cfg.areas));
        if levels.is_empty() {
            let reject = if (self.runs(IsisLevel::L1) && bits_have(iih.circuit_type, IsisLevel::L1))
                || (self.runs(IsisLevel::L2) && bits_have(iih.circuit_type, IsisLevel::L2))
            {
                Reject::AreaMismatch
            } else {
                Reject::NoCommonLevel
            };
            self.drop_p2p("no usable level", &mut out.events);
            out.rejected = Some(reject);
            return out;
        }
        let tw = three_way_of(&iih.tlvs);
        if let Some(w) = tw
            && let Some((sid, circuit)) = w.neighbor
            && (sid != self.cfg.system_id || circuit != self.cfg.ext_circuit_id)
        {
            // RFC 5303 section 3.2: the neighbor fields do not name us.
            out.rejected = Some(Reject::ThreeWayMismatch);
            return out;
        }
        // RFC 5120 section 2.1: no adjacency without a common topology (a
        // LAN forms one regardless, section 2.2).
        let mine = self.topologies();
        if !topologies_of(&iih.tlvs).iter().any(|t| mine.contains(t)) {
            self.drop_p2p("no common topology", &mut out.events);
            if self.mt_reported != Some(iih.source) {
                self.mt_reported = Some(iih.source);
                out.events.push(Event::NoCommonTopology {
                    system_id: iih.source,
                });
            }
            out.rejected = Some(Reject::NoCommonTopology);
            return out;
        }
        self.mt_reported = None;
        // A different neighbor system replaces the adjacency.
        if self
            .p2p
            .as_ref()
            .is_some_and(|(n, _)| n.system_id != iih.source)
        {
            self.drop_p2p("neighbor system id changed", &mut out.events);
        }
        let cur = self
            .p2p
            .as_ref()
            .map_or(IsisAdjState::Down, |(n, _)| n.state);
        let rx = self.restart_rx(&iih.tlvs);
        out.ra = rx
            .ra
            .filter(|(_, s)| s.is_none_or(|s| s == self.cfg.system_id))
            .map(|r| r.0);
        let next = match tw {
            None => IsisAdjState::Up, // legacy two-way (ISO 10589 8.2.4.2)
            // RFC 8706 section 3.2.1: a restarting neighbor's RR does not
            // reinitialize a live adjacency.
            Some(_) if rx.rr && cur == IsisAdjState::Up => IsisAdjState::Up,
            Some(w) => match three_way_transition(cur, w.state) {
                ThreeWayAction::Initialize => IsisAdjState::Initializing,
                ThreeWayAction::Up => IsisAdjState::Up,
                ThreeWayAction::Accept => cur,
                // We restarted: the helper kept the adjacency and acknowledged.
                ThreeWayAction::Down if self.gr.own == Own::Restarting && out.ra.is_some() => {
                    IsisAdjState::Up
                }
                ThreeWayAction::Down => {
                    // "Neighbor restarted": nothing is created.
                    self.drop_p2p("Neighbor restarted", &mut out.events);
                    out.rejected = Some(Reject::ThreeWayRestart);
                    return out;
                }
            },
        };
        let was_up = cur == IsisAdjState::Up;
        let before = self
            .p2p
            .as_ref()
            .map(|(n, _)| (n.state, n.deadline, n.bfd_waiting));
        let old_restart = self.p2p.as_ref().map(|(n, _)| (n.state, n.restart_until));
        let mut n = Neighbor {
            system_id: iih.source,
            snpa: src_snpa,
            state: next,
            deadline: now + Duration::from_secs(u64::from(iih.holding_time)),
            areas,
            priority: 0,
            lan_id: LanId::default(),
            hostname: hostname_of(&iih.tlvs),
            ipv4: collect_ipv4(&iih.tlvs),
            ipv6: collect_ipv6(&iih.tlvs),
            ipv6_global: global_v6(&iih.tlvs),
            three_way: tw.map(|w| w.state),
            ext_circuit_id: tw.and_then(|w| w.local_circuit_id),
            protocols: collect_protocols(&iih.tlvs),
            bfd_enabled: bfd_enabled_of(&iih.tlvs),
            bfd_waiting: false,
            restart_until: None,
            restart_planned: false,
            restart_remaining: 0,
            suppress: false,
            topologies: topologies_of(&iih.tlvs),
        };
        Self::help(&mut n, old_restart, rx, now, &levels, &mut out.events);
        self.bfd_gate(&mut n, before, &levels, &mut out.events);
        let next = n.state;
        self.p2p = Some((n, levels.clone()));
        match (was_up, next == IsisAdjState::Up) {
            (false, true) => {
                for level in levels {
                    out.events.push(Event::Up {
                        level,
                        system_id: iih.source,
                        snpa: src_snpa,
                    });
                }
            }
            (true, false) => {
                for level in levels {
                    out.events.push(Event::Down {
                        level,
                        system_id: iih.source,
                        reason: "three-way handshake restarted",
                    });
                }
            }
            _ => {}
        }
        out
    }

    fn drop_p2p(&mut self, reason: &'static str, events: &mut Vec<Event>) {
        if let Some((n, levels)) = self.p2p.take()
            && n.state == IsisAdjState::Up
        {
            for level in levels {
                events.push(Event::Down {
                    level,
                    system_id: n.system_id,
                    reason,
                });
            }
        }
    }

    /// Drops every adjacency whose hold time ran out at `now`.
    pub fn expire(&mut self, now: Instant) -> Vec<Event> {
        let mut events = Vec::new();
        for level in LEVELS {
            let i = idx(level);
            let dead: Vec<[u8; 6]> = self.lan[i]
                .iter()
                .filter(|(_, n)| n.deadline <= now)
                .map(|(k, _)| *k)
                .collect();
            if dead.is_empty() {
                continue;
            }
            for k in dead {
                if let Some(n) = self.lan[i].remove(&k)
                    && n.state == IsisAdjState::Up
                {
                    events.push(Event::Down {
                        level,
                        system_id: n.system_id,
                        reason: "hold time expired",
                    });
                }
            }
            self.reelect(level, &mut events);
        }
        if self.p2p.as_ref().is_some_and(|(n, _)| n.deadline <= now) {
            self.drop_p2p("hold time expired", &mut events);
        }
        events
    }

    /// Drops everything (carrier lost, interface down, shutdown).
    pub fn flush(&mut self, reason: &'static str) -> Vec<Event> {
        let mut events = Vec::new();
        for level in LEVELS {
            let i = idx(level);
            for n in std::mem::take(&mut self.lan[i]).into_values() {
                if n.state == IsisAdjState::Up {
                    events.push(Event::Down {
                        level,
                        system_id: n.system_id,
                        reason,
                    });
                }
            }
            if self.cfg.network == IsisNetworkType::Broadcast && self.runs(level) {
                self.reelect(level, &mut events);
            }
        }
        self.drop_p2p(reason, &mut events);
        events
    }

    /// The earliest moment an adjacency can expire.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.lan
            .iter()
            .flat_map(|m| m.values().map(|n| n.deadline))
            .chain(self.p2p.iter().map(|(n, _)| n.deadline))
            .min()
    }

    /// Every neighbor with the level it serves (a P2P adjacency of both
    /// levels appears twice).
    #[must_use]
    pub fn neighbors(&self) -> Vec<(IsisLevel, &Neighbor)> {
        let mut v: Vec<(IsisLevel, &Neighbor)> = Vec::new();
        for level in LEVELS {
            v.extend(self.lan[idx(level)].values().map(|n| (level, n)));
        }
        if let Some((n, levels)) = &self.p2p {
            v.extend(levels.iter().map(|l| (*l, n)));
        }
        v
    }

    /// Number of neighbors `Up`, over both levels.
    #[must_use]
    pub fn up_count(&self) -> usize {
        self.neighbors()
            .iter()
            .filter(|(_, n)| n.state == IsisAdjState::Up)
            .count()
    }

    fn base_tlvs(&self, level: IsisLevel) -> Vec<Tlv> {
        let mut t = vec![
            Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
            Tlv::AreaAddresses(self.cfg.areas.clone()),
        ];
        if let Some(h) = &self.cfg.hostname {
            t.push(Tlv::Hostname(h.clone()));
        }
        if !self.ipv4.is_empty() {
            t.push(Tlv::Ipv4Addresses(self.ipv4.clone()));
        }
        if let Some(a) = self.ipv6 {
            t.push(Tlv::Ipv6Addresses(vec![a]));
        }
        if !self.ipv6_global.is_empty() {
            t.push(Tlv::Unknown {
                ty: TLV_GLOBAL_V6,
                data: self.ipv6_global.iter().flat_map(Ipv6Addr::octets).collect(),
            });
        }
        // RFC 5120 section 7.1: MT 0 alone may go unsaid; otherwise list all.
        if self.cfg.mt_ipv6 {
            t.push(Tlv::MultiTopology(
                self.topologies()
                    .into_iter()
                    .map(|mt_id| MtEntry {
                        mt_id,
                        overload: false,
                        attached: false,
                    })
                    .collect(),
            ));
        }
        let bfd = self.bfd_entries();
        if !bfd.is_empty() {
            t.push(Tlv::BfdEnabled(bfd));
        }
        if let Some(r) = restart::hello_tlv(self.gr, self.helped(level)) {
            t.push(Tlv::Restart(r));
        }
        t
    }

    /// The LAN IIH to send for `level` (none when the level is not run).
    #[must_use]
    pub fn build_lan_iih(&self, level: IsisLevel) -> Option<IihLan> {
        if self.cfg.network != IsisNetworkType::Broadcast || !self.runs(level) {
            return None;
        }
        let mut tlvs = self.base_tlvs(level);
        let heard: Vec<[u8; 6]> = self.lan[idx(level)].keys().copied().collect();
        if !heard.is_empty() {
            tlvs.push(Tlv::IsNeighbors(heard));
        }
        Some(IihLan {
            level,
            circuit_type: circuit_bits(self.cfg.circuit_type),
            source: self.cfg.system_id,
            holding_time: self.holding_time(level),
            priority: self.cfg.priority[idx(level)],
            lan_id: self.dis(level).unwrap_or_default(),
            tlvs,
        })
    }

    /// The point-to-point IIH to send (none on a LAN circuit).
    #[must_use]
    pub fn build_p2p_iih(&self) -> Option<IihP2p> {
        if self.cfg.network != IsisNetworkType::PointToPoint {
            return None;
        }
        let (state, neighbor) = match &self.p2p {
            None => (IsisThreeWay::Down, None),
            Some((n, _)) => (
                match n.state {
                    IsisAdjState::Up => IsisThreeWay::Up,
                    IsisAdjState::Initializing => IsisThreeWay::Initializing,
                    IsisAdjState::Down => IsisThreeWay::Down,
                },
                n.ext_circuit_id.map(|c| (n.system_id, c)),
            ),
        };
        let hold_level = p2p_hello_level(self.cfg.circuit_type);
        let level = self
            .p2p
            .as_ref()
            .and_then(|(_, l)| l.first().copied())
            .unwrap_or(hold_level);
        let mut tlvs = self.base_tlvs(level);
        tlvs.push(Tlv::ThreeWay(ThreeWayTlv {
            state,
            local_circuit_id: Some(self.cfg.ext_circuit_id),
            neighbor,
        }));
        let hold = self.holding_time(hold_level);
        Some(IihP2p {
            circuit_type: circuit_bits(self.cfg.circuit_type),
            source: self.cfg.system_id,
            holding_time: hold,
            local_circuit_id: self.cfg.circuit_id,
            tlvs,
        })
    }
}

/// The level whose hello interval a point-to-point circuit uses: one IIH
/// serves both levels, so its send interval and holding time take level 1 of
/// a circuit that has it, else level 2.
#[must_use]
pub fn p2p_hello_level(circuit_type: IsisType) -> IsisLevel {
    if circuit_type.has_l1() {
        IsisLevel::L1
    } else {
        IsisLevel::L2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const US_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const THEM_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const AREA: [u8; 3] = [0x49, 0, 1];

    fn sid(n: u8) -> SystemId {
        SystemId([0, 0, 0, 0, 0, n])
    }

    fn cfg(network: IsisNetworkType, t: IsisType) -> CircuitConfig {
        CircuitConfig {
            network,
            circuit_type: t,
            system_id: sid(1),
            areas: vec![AREA.to_vec()],
            hello_interval: [10, 10],
            hello_multiplier: 3,
            priority: [64, 64],
            snpa: US_MAC,
            circuit_id: 1,
            ext_circuit_id: 7,
            hostname: Some("us".into()),
            mt_ipv6: false,
        }
    }

    fn lan_iih(level: IsisLevel, listed: bool, area: &[u8], prio: u8) -> IihLan {
        let mut tlvs = vec![Tlv::AreaAddresses(vec![area.to_vec()])];
        if listed {
            tlvs.push(Tlv::IsNeighbors(vec![US_MAC]));
        }
        IihLan {
            level,
            circuit_type: 3,
            source: sid(2),
            holding_time: 30,
            priority: prio,
            lan_id: LanId {
                system_id: sid(2),
                pseudonode: 5,
            },
            tlvs,
        }
    }

    fn p2p_iih(bits: u8, area: &[u8], tw: Option<ThreeWayTlv>) -> IihP2p {
        let mut tlvs = vec![Tlv::AreaAddresses(vec![area.to_vec()])];
        if let Some(w) = tw {
            tlvs.push(Tlv::ThreeWay(w));
        }
        IihP2p {
            circuit_type: bits,
            source: sid(2),
            holding_time: 30,
            local_circuit_id: 9,
            tlvs,
        }
    }

    fn tw(state: IsisThreeWay, names_us: bool) -> ThreeWayTlv {
        ThreeWayTlv {
            state,
            local_circuit_id: Some(99),
            neighbor: names_us.then_some((sid(1), 7)),
        }
    }

    #[test]
    fn rfc5303_state_table() {
        use IsisAdjState as L;
        use IsisThreeWay as R;
        use ThreeWayAction as A;
        let rows = [
            (L::Down, R::Down, A::Initialize),
            (L::Down, R::Initializing, A::Up),
            (L::Down, R::Up, A::Down),
            (L::Initializing, R::Down, A::Initialize),
            (L::Initializing, R::Initializing, A::Up),
            (L::Initializing, R::Up, A::Up),
            (L::Up, R::Down, A::Initialize),
            (L::Up, R::Initializing, A::Accept),
            (L::Up, R::Up, A::Accept),
        ];
        for (l, r, want) in rows {
            assert_eq!(three_way_transition(l, r), want, "{l:?} x {r:?}");
        }
    }

    #[test]
    fn lan_goes_up_only_when_the_neighbor_lists_our_snpa() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1And2));
        let o = a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, false, &AREA, 64));
        assert!(!o.events.iter().any(|e| matches!(e, Event::Up { .. })));
        assert_eq!(a.up_count(), 0);
        let o = a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert!(o.events.contains(&Event::Up {
            level: IsisLevel::L1,
            system_id: sid(2),
            snpa: THEM_MAC
        }));
        assert_eq!(a.up_count(), 1);
        // the neighbor stops listing us: back to Init, a Down event
        let o = a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, false, &AREA, 64));
        assert!(o.events.iter().any(|e| matches!(e, Event::Down { .. })));
        assert_eq!(a.up_count(), 0);
    }

    #[test]
    fn area_mismatch_blocks_level_1_but_not_level_2() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1And2));
        let other = [0x49, 0, 9];
        let o = a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &other, 64));
        assert_eq!(o.rejected, Some(Reject::AreaMismatch));
        assert_eq!(a.up_count(), 0);
        let o = a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L2, true, &other, 64));
        assert_eq!(o.rejected, None);
        assert_eq!(a.up_count(), 1);
        assert!(a.neighbors().iter().all(|(l, _)| *l == IsisLevel::L2));
    }

    #[test]
    fn level_and_own_id_filters() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        let o = a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L2, true, &AREA, 64));
        assert_eq!(o.rejected, Some(Reject::LevelMismatch));
        let mut own = lan_iih(IsisLevel::L1, true, &AREA, 64);
        own.source = sid(1);
        assert_eq!(
            a.on_lan_iih(t0, THEM_MAC, &own).rejected,
            Some(Reject::OwnSystemId)
        );
        // a neighbor whose circuit type has no bit for the level
        let mut l2only = lan_iih(IsisLevel::L1, true, &AREA, 64);
        l2only.circuit_type = 2;
        assert_eq!(
            a.on_lan_iih(t0, THEM_MAC, &l2only).rejected,
            Some(Reject::LevelMismatch)
        );
    }

    #[test]
    fn hold_time_expires_the_adjacency() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert_eq!(a.next_deadline(), Some(t0 + Duration::from_secs(30)));
        assert_eq!(a.expire(t0 + Duration::from_secs(29)), []);
        let ev = a.expire(t0 + Duration::from_secs(30));
        assert!(ev.iter().any(|e| matches!(
            e,
            Event::Down {
                reason: "hold time expired",
                ..
            }
        )));
        assert_eq!(a.up_count(), 0);
        assert_eq!(a.next_deadline(), None);
    }

    #[test]
    fn dis_election_priority_then_snpa_and_hello_third() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        // alone: we are the DIS, hellos go out three times as often
        assert!(a.is_dis(IsisLevel::L1));
        assert_eq!(a.hello_interval(IsisLevel::L1), Duration::from_millis(3333));
        // a neighbor with a higher priority wins
        let o = a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 100));
        assert!(!a.is_dis(IsisLevel::L1));
        assert!(o.events.contains(&Event::Dis {
            level: IsisLevel::L1,
            dis: Some(LanId {
                system_id: sid(2),
                pseudonode: 5
            })
        }));
        assert_eq!(a.hello_interval(IsisLevel::L1), Duration::from_secs(10));
        // lower priority: we win again
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 10));
        assert!(a.is_dis(IsisLevel::L1));
        // equal priority: the higher MAC wins (THEM_MAC > US_MAC)
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert!(!a.is_dis(IsisLevel::L1));
        // the DIS goes away: we take over
        let ev = a.expire(t0 + Duration::from_secs(31));
        assert!(ev.iter().any(|e| matches!(e, Event::Dis { .. })));
        assert!(a.is_dis(IsisLevel::L1));
    }

    #[test]
    fn our_lan_iih_names_the_dis_and_lists_heard_neighbors() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.set_addresses(vec!["10.0.0.1".parse().unwrap()], None);
        let first = a.build_lan_iih(IsisLevel::L1).unwrap();
        assert_eq!(first.lan_id.system_id, sid(1));
        assert!(!first.tlvs.iter().any(|t| matches!(t, Tlv::IsNeighbors(_))));
        assert!(a.build_lan_iih(IsisLevel::L2).is_none());
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, false, &AREA, 64));
        let iih = a.build_lan_iih(IsisLevel::L1).unwrap();
        assert!(iih
            .tlvs
            .iter()
            .any(|t| *t == Tlv::IsNeighbors(vec![THEM_MAC])));
        assert!(iih
            .tlvs
            .iter()
            .any(|t| matches!(t, Tlv::ProtocolsSupported(p) if p.contains(&NLPID_IPV4) && p.contains(&NLPID_IPV6))));
        assert_eq!(iih.holding_time, 10, "3 x 3.33 s, rounded up");
    }

    #[test]
    fn p2p_three_way_handshake_reaches_up_on_both_levels() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level1And2));
        // their first hello says Down
        let o = a.on_p2p_iih(
            t0,
            THEM_MAC,
            &p2p_iih(3, &AREA, Some(tw(IsisThreeWay::Down, false))),
        );
        assert_eq!(o.events, []);
        assert_eq!(a.neighbors()[0].1.state, IsisAdjState::Initializing);
        // our hello now reports Initializing and their circuit id
        let mine = a.build_p2p_iih().unwrap();
        assert!(mine.tlvs.iter().any(|t| matches!(
            t,
            Tlv::ThreeWay(ThreeWayTlv {
                state: IsisThreeWay::Initializing,
                local_circuit_id: Some(7),
                neighbor: Some((s, 99))
            }) if *s == sid(2)
        )));
        // they have seen us: Initializing naming us
        let o = a.on_p2p_iih(
            t0,
            THEM_MAC,
            &p2p_iih(3, &AREA, Some(tw(IsisThreeWay::Initializing, true))),
        );
        let ups: Vec<_> = o
            .events
            .iter()
            .filter_map(|e| match e {
                Event::Up { level, .. } => Some(*level),
                _ => None,
            })
            .collect();
        assert_eq!(ups, vec![IsisLevel::L1, IsisLevel::L2]);
        assert_eq!(a.up_count(), 2);
        // they restart (Down): back to Initializing, Down events for both levels
        let o = a.on_p2p_iih(
            t0,
            THEM_MAC,
            &p2p_iih(3, &AREA, Some(tw(IsisThreeWay::Down, false))),
        );
        assert_eq!(
            o.events
                .iter()
                .filter(|e| matches!(e, Event::Down { .. }))
                .count(),
            2
        );
        assert_eq!(a.up_count(), 0);
    }

    #[test]
    fn p2p_discards_a_hello_that_does_not_name_us_and_refuses_up_from_down() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level1And2));
        let wrong = ThreeWayTlv {
            state: IsisThreeWay::Initializing,
            local_circuit_id: Some(1),
            neighbor: Some((sid(9), 7)),
        };
        let o = a.on_p2p_iih(t0, THEM_MAC, &p2p_iih(3, &AREA, Some(wrong)));
        assert_eq!(o.rejected, Some(Reject::ThreeWayMismatch));
        assert_eq!(a.neighbors(), []);
        let wrong_circuit = ThreeWayTlv {
            neighbor: Some((sid(1), 8)),
            ..wrong
        };
        let o = a.on_p2p_iih(t0, THEM_MAC, &p2p_iih(3, &AREA, Some(wrong_circuit)));
        assert_eq!(o.rejected, Some(Reject::ThreeWayMismatch));
        // local Down x received Up
        let o = a.on_p2p_iih(
            t0,
            THEM_MAC,
            &p2p_iih(3, &AREA, Some(tw(IsisThreeWay::Up, true))),
        );
        assert_eq!(o.rejected, Some(Reject::ThreeWayRestart));
        assert_eq!(a.neighbors(), []);
    }

    #[test]
    fn p2p_without_tlv_240_is_a_two_way_link() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level2));
        let o = a.on_p2p_iih(t0, THEM_MAC, &p2p_iih(2, &AREA, None));
        assert_eq!(
            o.events,
            vec![Event::Up {
                level: IsisLevel::L2,
                system_id: sid(2),
                snpa: THEM_MAC
            }]
        );
    }

    #[test]
    fn p2p_level_selection_follows_iso_8_2_4_2() {
        use IsisLevel::{L1, L2};
        let other = [0x49, 0, 9];
        let levels = |ours: IsisType, bits: u8, area: &[u8]| {
            let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, ours));
            let o = a.on_p2p_iih(Instant::now(), THEM_MAC, &p2p_iih(bits, area, None));
            let mut v: Vec<IsisLevel> = o
                .events
                .iter()
                .filter_map(|e| match e {
                    Event::Up { level, .. } => Some(*level),
                    _ => None,
                })
                .collect();
            v.sort();
            (v, o.rejected)
        };
        // both L1/L2: area match gives both levels, no match gives level 2 only
        assert_eq!(levels(IsisType::Level1And2, 3, &AREA).0, vec![L1, L2]);
        assert_eq!(levels(IsisType::Level1And2, 3, &other).0, vec![L2]);
        // neighbor level-1 only: needs the area
        assert_eq!(levels(IsisType::Level1And2, 1, &AREA).0, vec![L1]);
        assert_eq!(
            levels(IsisType::Level1And2, 1, &other),
            (vec![], Some(Reject::AreaMismatch))
        );
        // neighbor level-2 only
        assert_eq!(levels(IsisType::Level1And2, 2, &other).0, vec![L2]);
        // we are level 1 only
        assert_eq!(levels(IsisType::Level1, 3, &AREA).0, vec![L1]);
        assert_eq!(
            levels(IsisType::Level1, 3, &other),
            (vec![], Some(Reject::AreaMismatch))
        );
        assert_eq!(
            levels(IsisType::Level1, 2, &AREA),
            (vec![], Some(Reject::NoCommonLevel))
        );
        // we are level 2 only
        assert_eq!(levels(IsisType::Level2, 3, &other).0, vec![L2]);
        assert_eq!(
            levels(IsisType::Level2, 1, &AREA),
            (vec![], Some(Reject::NoCommonLevel))
        );
    }

    #[test]
    fn p2p_expiry_and_flush_report_every_level() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level1And2));
        a.on_p2p_iih(t0, THEM_MAC, &p2p_iih(3, &AREA, None));
        assert_eq!(a.up_count(), 2);
        let ev = a.expire(t0 + Duration::from_secs(30));
        assert_eq!(ev.len(), 2);
        a.on_p2p_iih(t0, THEM_MAC, &p2p_iih(3, &AREA, None));
        let ev = a.flush("link down");
        assert_eq!(ev.len(), 2);
        assert!(ev.iter().all(|e| matches!(
            e,
            Event::Down {
                reason: "link down",
                ..
            }
        )));
        assert_eq!(a.up_count(), 0);
    }

    #[test]
    fn p2p_hello_before_any_neighbor_says_down() {
        let a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level1And2));
        let h = a.build_p2p_iih().unwrap();
        assert_eq!(h.circuit_type, 3);
        assert_eq!(h.holding_time, 30);
        assert!(h.tlvs.iter().any(|t| matches!(
            t,
            Tlv::ThreeWay(ThreeWayTlv {
                state: IsisThreeWay::Down,
                local_circuit_id: Some(7),
                neighbor: None
            })
        )));
        assert!(a.build_lan_iih(IsisLevel::L1).is_none());
    }

    #[test]
    fn neighbor_facts_are_kept() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        let mut iih = lan_iih(IsisLevel::L1, true, &AREA, 64);
        iih.tlvs.push(Tlv::Hostname("peer".into()));
        iih.tlvs
            .push(Tlv::Ipv4Addresses(vec!["10.0.0.2".parse().unwrap()]));
        iih.tlvs
            .push(Tlv::Ipv6Addresses(vec!["fe80::2".parse().unwrap()]));
        a.on_lan_iih(t0, THEM_MAC, &iih);
        let (_, n) = a.neighbors()[0];
        assert_eq!(n.hostname.as_deref(), Some("peer"));
        assert_eq!(n.ipv4, vec!["10.0.0.2".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(n.ipv6, vec!["fe80::2".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(n.areas, vec![AREA.to_vec()]);
    }

    #[test]
    fn an_up_lan_neighbor_goes_down_on_an_area_change_or_a_new_system_behind_the_mac() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1And2));
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert_eq!(a.up_count(), 1);
        let o = a.on_lan_iih(
            t0,
            THEM_MAC,
            &lan_iih(IsisLevel::L1, true, &[0x49, 0, 9], 64),
        );
        assert_eq!(o.rejected, Some(Reject::AreaMismatch));
        assert!(o.events.iter().any(|e| matches!(
            e,
            Event::Down {
                reason: "area mismatch",
                ..
            }
        )));
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert_eq!(a.up_count(), 1);
        let mut other = lan_iih(IsisLevel::L1, true, &AREA, 64);
        other.source = sid(3);
        let o = a.on_lan_iih(t0, THEM_MAC, &other);
        assert!(o.events.iter().any(|e| matches!(
            e,
            Event::Down {
                reason: "system id changed",
                ..
            }
        )));
        // Our own system ID is rejected, and a p2p circuit ignores LAN hellos.
        let mut own = lan_iih(IsisLevel::L1, true, &AREA, 64);
        own.source = sid(1);
        assert_eq!(
            a.on_lan_iih(t0, THEM_MAC, &own).rejected,
            Some(Reject::OwnSystemId)
        );
        let mut p = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level1And2));
        let o = p.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert!(o.rejected.is_none() && o.events.is_empty());
    }

    // ---- RFC 6213 BFD ----------------------------------------------------

    const THEM4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const THEM6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    fn with_bfd(mut tlvs: Vec<Tlv>, entries: Vec<(u16, u8)>) -> Vec<Tlv> {
        tlvs.push(Tlv::Ipv4Addresses(vec![THEM4]));
        tlvs.push(Tlv::Ipv6Addresses(vec![THEM6]));
        if !entries.is_empty() {
            tlvs.push(Tlv::BfdEnabled(entries));
        }
        tlvs
    }

    fn bfd_lan() -> Adjacencies {
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.set_addresses(
            vec![Ipv4Addr::new(10, 0, 0, 1)],
            Some("fe80::1".parse().unwrap()),
        );
        a.set_bfd(true);
        a
    }

    fn bfd_lan_iih(entries: Vec<(u16, u8)>) -> IihLan {
        let mut i = lan_iih(IsisLevel::L1, true, &AREA, 64);
        i.tlvs = with_bfd(i.tlvs, entries);
        i
    }

    #[test]
    fn tlv_148_lists_one_pair_per_address_family_only_with_bfd() {
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        let has = |a: &Adjacencies| {
            a.build_lan_iih(IsisLevel::L1)
                .unwrap()
                .tlvs
                .into_iter()
                .find_map(|t| match t {
                    Tlv::BfdEnabled(b) => Some(b),
                    _ => None,
                })
        };
        a.set_bfd(true);
        assert_eq!(has(&a), None, "no address: nothing to run BFD on");
        a.set_addresses(vec![Ipv4Addr::new(10, 0, 0, 1)], None);
        assert_eq!(has(&a), Some(vec![(0, NLPID_IPV4)]));
        a.set_addresses(
            vec![Ipv4Addr::new(10, 0, 0, 1)],
            Some("fe80::1".parse().unwrap()),
        );
        assert_eq!(has(&a), Some(vec![(0, NLPID_IPV4), (0, NLPID_IPV6)]));
        a.set_bfd(false);
        assert_eq!(has(&a), None);
        assert_eq!(a.bfd_peers().len(), 0);
    }

    #[test]
    fn lan_waits_for_every_common_family_then_comes_up() {
        let t0 = Instant::now();
        let mut a = bfd_lan();
        let both = vec![(0, NLPID_IPV4), (0, NLPID_IPV6)];
        let o = a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(both.clone()));
        assert_eq!(
            o.events,
            vec![Event::BfdWait {
                level: IsisLevel::L1,
                system_id: sid(2)
            }]
        );
        assert_eq!(a.up_count(), 0);
        let n = a.neighbors()[0].1.clone();
        assert_eq!(a.bfd_state(&n), Some("waiting"));
        // Still waiting: no second BfdWait.
        let o = a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(both.clone()));
        assert_eq!(o.events.len(), 0);
        // The sessions: one per family, with our address as the local one.
        assert_eq!(a.bfd_peers().len(), 2);
        assert!(a.bfd_session_up(IpAddr::V4(THEM4)));
        assert!(
            !a.bfd_session_up("192.0.2.9".parse().unwrap()),
            "a stranger"
        );
        a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(both.clone()));
        assert_eq!(a.up_count(), 0, "IPv6 still down");
        assert!(a.bfd_session_up(IpAddr::V6(THEM6)));
        let o = a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(both));
        assert!(matches!(o.events[0], Event::Up { .. }));
        let n = a.neighbors()[0].1.clone();
        assert_eq!(a.bfd_state(&n), Some("up"));
    }

    #[test]
    fn no_common_pair_or_no_bfd_does_not_gate() {
        let t0 = Instant::now();
        // The neighbor lists only IPv6 in MT 2: nothing in common.
        let mut a = bfd_lan();
        a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(vec![(2, NLPID_IPV6)]));
        assert_eq!(a.up_count(), 1);
        assert_eq!(a.bfd_state(&a.neighbors()[0].1.clone()), None);
        // The neighbor does not send TLV 148 at all.
        let mut a = bfd_lan();
        a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(vec![]));
        assert_eq!(a.up_count(), 1);
        // We have no bfd profile.
        let mut a = bfd_lan();
        a.set_bfd(false);
        a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(vec![(0, NLPID_IPV4)]));
        assert_eq!(a.up_count(), 1);
        // A common family but no neighbor address of it: no session to wait for.
        let mut a = bfd_lan();
        let mut i = lan_iih(IsisLevel::L1, true, &AREA, 64);
        i.tlvs.push(Tlv::BfdEnabled(vec![(0, NLPID_IPV4)]));
        a.on_lan_iih(t0, THEM_MAC, &i);
        assert_eq!(a.up_count(), 1);
    }

    #[test]
    fn bfd_added_to_a_live_adjacency_keeps_it_without_refreshing_the_hold() {
        let t0 = Instant::now();
        let mut a = bfd_lan();
        a.set_bfd(false);
        let v4 = vec![(0, NLPID_IPV4)];
        a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(v4.clone()));
        assert_eq!(a.up_count(), 1);
        a.set_bfd(true);
        let t1 = t0 + Duration::from_secs(10);
        let o = a.on_lan_iih(t1, THEM_MAC, &bfd_lan_iih(v4.clone()));
        assert_eq!(o.events.len(), 0);
        assert_eq!(a.up_count(), 1);
        assert_eq!(a.next_deadline(), Some(t0 + Duration::from_secs(30)));
        assert_eq!(a.bfd_state(&a.neighbors()[0].1.clone()), Some("down"));
        // The session comes up: the hold time is refreshed again.
        a.bfd_session_up(IpAddr::V4(THEM4));
        a.on_lan_iih(t1, THEM_MAC, &bfd_lan_iih(v4));
        assert_eq!(a.next_deadline(), Some(t1 + Duration::from_secs(30)));
    }

    #[test]
    fn bfd_down_drops_the_lan_neighbor_from_our_hello() {
        let t0 = Instant::now();
        let mut a = bfd_lan();
        let v4 = vec![(0, NLPID_IPV4)];
        a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(v4.clone()));
        a.bfd_session_up(IpAddr::V4(THEM4));
        a.on_lan_iih(t0, THEM_MAC, &bfd_lan_iih(v4));
        assert_eq!(a.up_count(), 1);
        assert_eq!(
            a.bfd_session_down("192.0.2.9".parse().unwrap(), t0).len(),
            0
        );
        let ev = a.bfd_session_down(IpAddr::V4(THEM4), t0);
        assert!(ev.contains(&Event::Down {
            level: IsisLevel::L1,
            system_id: sid(2),
            reason: BFD_DOWN
        }));
        assert!(ev.iter().any(|e| matches!(e, Event::Dis { .. })));
        assert_eq!(a.neighbors().len(), 0);
        let iih = a.build_lan_iih(IsisLevel::L1).unwrap();
        assert!(!iih.tlvs.iter().any(|t| matches!(t, Tlv::IsNeighbors(_))));
        // Retain forgets a session no longer wanted.
        a.bfd_session_up(IpAddr::V4(THEM4));
        a.bfd_retain(&BTreeSet::new());
        assert_eq!(a.bfd_up.len(), 0);
    }

    #[test]
    fn p2p_waits_for_bfd_then_bfd_down_sends_three_way_down() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level1And2));
        a.set_addresses(vec![Ipv4Addr::new(10, 0, 0, 1)], None);
        a.set_bfd(true);
        let hello = |state| {
            let mut i = p2p_iih(3, &AREA, Some(tw(state, true)));
            i.tlvs = with_bfd(i.tlvs, vec![(0, NLPID_IPV4)]);
            i
        };
        let o = a.on_p2p_iih(t0, THEM_MAC, &hello(IsisThreeWay::Initializing));
        assert_eq!(
            o.events
                .iter()
                .filter(|e| matches!(e, Event::BfdWait { .. }))
                .count(),
            2,
            "one per level"
        );
        assert_eq!(a.up_count(), 0);
        let iih = a.build_p2p_iih().unwrap();
        assert!(iih.tlvs.iter().any(|t| matches!(t,
            Tlv::ThreeWay(w) if w.state == IsisThreeWay::Initializing)));
        assert!(a.bfd_session_up(IpAddr::V4(THEM4)));
        a.on_p2p_iih(t0, THEM_MAC, &hello(IsisThreeWay::Initializing));
        assert_eq!(a.up_count(), 2);
        let ev = a.bfd_session_down(IpAddr::V4(THEM4), t0);
        assert_eq!(ev.len(), 2);
        let iih = a.build_p2p_iih().unwrap();
        assert!(iih.tlvs.iter().any(|t| matches!(t,
            Tlv::ThreeWay(w) if w.state == IsisThreeWay::Down)));
        // A second Down finds nothing to drop.
        assert_eq!(a.bfd_session_down(IpAddr::V4(THEM4), t0).len(), 0);
    }

    // ---- RFC 8706 helper and restarter --------------------------------------

    use crate::packet::{restart_flag as rf, RestartTlv};

    fn gr(own: Own) -> HelloGr {
        HelloGr { enabled: true, own }
    }

    fn rtlv(flags: u8, remaining_time: Option<u16>, neighbor: Option<SystemId>) -> Tlv {
        Tlv::Restart(RestartTlv {
            flags,
            remaining_time,
            neighbor,
        })
    }

    fn our_211(a: &Adjacencies, level: IsisLevel) -> Option<RestartTlv> {
        let tlvs = match a.cfg.network {
            IsisNetworkType::Broadcast => a.build_lan_iih(level).unwrap().tlvs,
            IsisNetworkType::PointToPoint => a.build_p2p_iih().unwrap().tlvs,
        };
        tlvs.into_iter().find_map(|t| match t {
            Tlv::Restart(r) => Some(r),
            _ => None,
        })
    }

    #[test]
    fn lan_helper_keeps_a_restarting_neighbor_up_and_answers_ra() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.set_restart(gr(Own::Normal));
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert_eq!(our_211(&a, IsisLevel::L1).map(|r| r.flags), Some(0));
        // It restarted: it no longer lists us, but sends RR.
        let mut rr = lan_iih(IsisLevel::L1, false, &AREA, 64);
        rr.tlvs.push(rtlv(rf::RR, None, None));
        let o = a.on_lan_iih(t0, THEM_MAC, &rr);
        assert_eq!(a.up_count(), 1, "no reinitialization");
        assert_eq!(
            o.events
                .iter()
                .filter(|e| matches!(
                    e,
                    Event::Restart {
                        first: true,
                        planned: false,
                        ..
                    }
                ))
                .count(),
            1
        );
        let n = a.neighbors()[0].1.clone();
        assert_eq!(n.restart_until, Some(t0 + Duration::from_secs(30)));
        assert_eq!(
            our_211(&a, IsisLevel::L1),
            Some(RestartTlv {
                flags: rf::RA,
                remaining_time: Some(a.holding_time(IsisLevel::L1)),
                neighbor: Some(sid(2)),
            })
        );
        // Resent RR: not the first any more.
        let o = a.on_lan_iih(t0, THEM_MAC, &rr);
        assert!(o
            .events
            .iter()
            .any(|e| matches!(e, Event::Restart { first: false, .. })));
        // RFC 6213 section 5: a BFD failure is ignored in restart mode.
        let mut with4 = rr.clone();
        with4
            .tlvs
            .push(Tlv::Ipv4Addresses(vec![Ipv4Addr::new(10, 0, 0, 2)]));
        a.on_lan_iih(t0, THEM_MAC, &with4);
        assert_eq!(a.bfd_session_down("10.0.0.2".parse().unwrap(), t0).len(), 0);
        assert_eq!(a.up_count(), 1);
        // Done: a hello without RR ends restart mode (and lists us again).
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        assert_eq!(a.neighbors()[0].1.restart_until, None);
        assert_eq!(our_211(&a, IsisLevel::L1).map(|r| r.flags), Some(0));
    }

    #[test]
    fn helper_off_ignores_tlv_211_and_sends_none() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.on_lan_iih(t0, THEM_MAC, &lan_iih(IsisLevel::L1, true, &AREA, 64));
        let mut rr = lan_iih(IsisLevel::L1, false, &AREA, 64);
        rr.tlvs.push(rtlv(rf::RR, None, None));
        a.on_lan_iih(t0, THEM_MAC, &rr);
        assert_eq!(a.up_count(), 0, "plain ISO rules: it no longer lists us");
        assert_eq!(our_211(&a, IsisLevel::L1), None);
    }

    #[test]
    fn planned_restart_holds_the_adjacency_and_answers_pa() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.set_restart(gr(Own::Normal));
        let mut pr = lan_iih(IsisLevel::L1, true, &AREA, 64);
        pr.tlvs.push(rtlv(rf::PR, Some(90), None));
        let o = a.on_lan_iih(t0, THEM_MAC, &pr);
        assert!(o.events.iter().any(|e| matches!(
            e,
            Event::Restart {
                planned: true,
                remaining: 90,
                ..
            }
        )));
        assert_eq!(a.next_deadline(), Some(t0 + Duration::from_secs(90)));
        assert_eq!(
            our_211(&a, IsisLevel::L1),
            Some(RestartTlv {
                flags: rf::PA,
                remaining_time: Some(90),
                neighbor: Some(sid(2)),
            })
        );
        // Still Up 60 s later (its hold was 30 s): expiry waits for PR.
        assert_eq!(a.expire(t0 + Duration::from_secs(60)), []);
        assert_eq!(a.up_count(), 1);
        a.expire(t0 + Duration::from_secs(90));
        assert_eq!(a.up_count(), 0);
    }

    #[test]
    fn sa_suppresses_the_adjacency_and_an_invalid_combination_is_ignored() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.set_restart(gr(Own::Normal));
        let mut sa = lan_iih(IsisLevel::L1, true, &AREA, 64);
        sa.tlvs.push(rtlv(rf::SA, None, None));
        a.on_lan_iih(t0, THEM_MAC, &sa);
        assert!(a.neighbors()[0].1.suppress);
        let mut bad = lan_iih(IsisLevel::L1, false, &AREA, 64);
        bad.tlvs.push(rtlv(rf::RR | rf::RA, Some(5), Some(sid(1))));
        let o = a.on_lan_iih(t0, THEM_MAC, &bad);
        assert_eq!(o.ra, None);
        assert_eq!(a.up_count(), 0, "RR ignored: not listed means not Up");
    }

    #[test]
    fn lan_ra_counts_only_when_it_names_us() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level1));
        a.set_restart(gr(Own::Restarting));
        assert_eq!(our_211(&a, IsisLevel::L1).map(|r| r.flags), Some(rf::RR));
        let mut ra = lan_iih(IsisLevel::L1, true, &AREA, 64);
        ra.tlvs.push(rtlv(rf::RA, Some(25), Some(sid(9))));
        assert_eq!(a.on_lan_iih(t0, THEM_MAC, &ra).ra, None);
        let mut ra = lan_iih(IsisLevel::L1, true, &AREA, 64);
        ra.tlvs.push(rtlv(rf::RA, Some(25), Some(sid(1))));
        assert_eq!(a.on_lan_iih(t0, THEM_MAC, &ra).ra, Some(25));
    }

    #[test]
    fn p2p_helper_ignores_the_restarters_three_way_down() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level2));
        a.set_restart(gr(Own::Normal));
        a.on_p2p_iih(
            t0,
            THEM_MAC,
            &p2p_iih(2, &AREA, Some(tw(IsisThreeWay::Initializing, true))),
        );
        assert_eq!(a.up_count(), 1);
        let mut rr = p2p_iih(2, &AREA, Some(tw(IsisThreeWay::Down, false)));
        rr.tlvs.push(rtlv(rf::RR, None, None));
        let o = a.on_p2p_iih(t0, THEM_MAC, &rr);
        assert_eq!(a.up_count(), 1);
        assert!(!o.events.iter().any(|e| matches!(e, Event::Down { .. })));
        let r = our_211(&a, IsisLevel::L2).unwrap();
        assert_eq!((r.flags, r.neighbor), (rf::RA, Some(sid(2))));
        // Without RR the same hello restarts the handshake.
        let o = a.on_p2p_iih(
            t0,
            THEM_MAC,
            &p2p_iih(2, &AREA, Some(tw(IsisThreeWay::Down, false))),
        );
        assert!(o.events.iter().any(|e| matches!(e, Event::Down { .. })));
    }

    #[test]
    fn p2p_restarter_accepts_the_helpers_up_with_ra() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level2));
        let mut up_ra = p2p_iih(2, &AREA, Some(tw(IsisThreeWay::Up, true)));
        up_ra.tlvs.push(rtlv(rf::RA, Some(30), None));
        // Not restarting: (Down, Up) is "neighbor restarted".
        a.set_restart(gr(Own::Normal));
        let o = a.on_p2p_iih(t0, THEM_MAC, &up_ra);
        assert_eq!(o.rejected, Some(Reject::ThreeWayRestart));
        // Restarting: the acknowledged adjacency comes straight Up.
        a.set_restart(gr(Own::Restarting));
        let o = a.on_p2p_iih(t0, THEM_MAC, &up_ra);
        assert_eq!(o.ra, Some(30));
        assert_eq!(a.up_count(), 1);
        // An RA naming someone else is not ours.
        let mut other = p2p_iih(2, &AREA, Some(tw(IsisThreeWay::Up, true)));
        other.tlvs.push(rtlv(rf::RA, Some(30), Some(sid(9))));
        assert_eq!(a.on_p2p_iih(t0, THEM_MAC, &other).ra, None);
    }

    fn mt(ids: &[u16]) -> Tlv {
        Tlv::MultiTopology(
            ids.iter()
                .map(|&mt_id| MtEntry {
                    mt_id,
                    overload: false,
                    attached: false,
                })
                .collect(),
        )
    }

    fn mt_cfg(network: IsisNetworkType) -> CircuitConfig {
        CircuitConfig {
            mt_ipv6: true,
            ..cfg(network, IsisType::Level2)
        }
    }

    fn mt_of(tlvs: &[Tlv]) -> Option<Vec<u16>> {
        tlvs.iter().find_map(|t| match t {
            Tlv::MultiTopology(m) => Some(m.iter().map(|e| e.mt_id).collect()),
            _ => None,
        })
    }

    #[test]
    fn mt_hellos_list_mt_0_and_mt_2_and_bfd_runs_ipv6_in_mt_2() {
        let mut a = Adjacencies::new(mt_cfg(IsisNetworkType::PointToPoint));
        assert_eq!(mt_of(&a.build_p2p_iih().unwrap().tlvs), Some(vec![0, 2]));
        a.set_addresses(
            vec![Ipv4Addr::new(10, 0, 0, 1)],
            Some("fe80::1".parse().unwrap()),
        );
        a.set_bfd(true);
        assert_eq!(
            a.bfd_entries(),
            vec![(0, NLPID_IPV4), (MT_IPV6, NLPID_IPV6)]
        );
        let l = Adjacencies::new(mt_cfg(IsisNetworkType::Broadcast));
        assert_eq!(
            mt_of(&l.build_lan_iih(IsisLevel::L2).unwrap().tlvs),
            Some(vec![0, 2])
        );
        // MT 0 only: no TLV 229 (RFC 5120 section 2).
        let o = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level2));
        assert_eq!(mt_of(&o.build_p2p_iih().unwrap().tlvs), None);
        assert_eq!(o.topologies(), vec![0]);
    }

    #[test]
    fn the_neighbor_topologies_are_recorded() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(mt_cfg(IsisNetworkType::PointToPoint));
        a.on_p2p_iih(t0, THEM_MAC, &p2p_iih(2, &AREA, None));
        let n = a.neighbors()[0].1.clone();
        assert_eq!(n.topologies, vec![0], "no TLV 229: MT 0 only");
        assert!(!a.in_mt_ipv6(&n));
        let mut h = p2p_iih(2, &AREA, None);
        h.tlvs.push(mt(&[2]));
        h.tlvs.push(mt(&[0, 2]));
        a.on_p2p_iih(t0, THEM_MAC, &h);
        let n = a.neighbors()[0].1.clone();
        assert_eq!(n.topologies, vec![0, 2], "the union, sorted");
        assert!(a.in_mt_ipv6(&n));
        // Our circuit out of MT 2: the neighbor is not in MT 2 with us.
        let off = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level2));
        assert!(!off.in_mt_ipv6(&n));
    }

    #[test]
    fn p2p_needs_a_common_topology_but_a_lan_does_not() {
        let t0 = Instant::now();
        let mut a = Adjacencies::new(cfg(IsisNetworkType::PointToPoint, IsisType::Level2));
        let mut h = p2p_iih(2, &AREA, None);
        h.tlvs.push(mt(&[2]));
        let o = a.on_p2p_iih(t0, THEM_MAC, &h);
        assert_eq!(o.rejected, Some(Reject::NoCommonTopology));
        assert_eq!(
            o.events,
            vec![Event::NoCommonTopology { system_id: sid(2) }]
        );
        assert_eq!(a.up_count(), 0);
        // Reported once.
        assert_eq!(a.on_p2p_iih(t0, THEM_MAC, &h).events, vec![]);
        // MT 2 on our side: a common topology, the adjacency forms.
        let mut both = Adjacencies::new(mt_cfg(IsisNetworkType::PointToPoint));
        assert_eq!(both.on_p2p_iih(t0, THEM_MAC, &h).rejected, None);
        assert_eq!(both.up_count(), 1);
        // An Up adjacency that loses the common topology goes Down.
        let mut h3 = p2p_iih(2, &AREA, None);
        h3.tlvs.push(mt(&[3]));
        let o = both.on_p2p_iih(t0, THEM_MAC, &h3);
        assert!(o.events.contains(&Event::Down {
            level: IsisLevel::L2,
            system_id: sid(2),
            reason: "no common topology",
        }));
        // A good hello in between resets the report.
        a.on_p2p_iih(t0, THEM_MAC, &p2p_iih(2, &AREA, None));
        assert_eq!(a.on_p2p_iih(t0, THEM_MAC, &h).events.len(), 2);
        // LAN: the adjacency forms regardless (RFC 5120 section 2.2).
        let mut lan = Adjacencies::new(cfg(IsisNetworkType::Broadcast, IsisType::Level2));
        let mut lh = lan_iih(IsisLevel::L2, true, &AREA, 64);
        lh.tlvs.push(mt(&[3]));
        assert_eq!(lan.on_lan_iih(t0, THEM_MAC, &lh).rejected, None);
        assert_eq!(lan.up_count(), 1);
        assert_eq!(lan.neighbors()[0].1.topologies, vec![3]);
    }
}
