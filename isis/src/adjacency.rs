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

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use nos_proto::schema::{IsisNetworkType, IsisType};
use nos_proto::{IsisAdjState, IsisLevel, IsisThreeWay};

use crate::packet::{IihLan, IihP2p, LanId, SystemId, ThreeWayTlv, Tlv, NLPID_IPV4, NLPID_IPV6};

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
    /// Three-way state it reported (P2P with TLV 240).
    pub three_way: Option<IsisThreeWay>,
    /// Its extended local circuit ID (P2P with TLV 240).
    pub ext_circuit_id: Option<u32>,
    /// Its protocols (TLV 129).
    pub protocols: Vec<u8>,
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
}

/// Result of processing one hello.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Events for the daemon.
    pub events: Vec<Event>,
    /// Set when the hello was discarded.
    pub rejected: Option<Reject>,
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
}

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
        let prev = self.lan[i].get(&src_snpa).map(|n| n.state);
        let state = if listed {
            IsisAdjState::Up
        } else {
            IsisAdjState::Initializing
        };
        let n = Neighbor {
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
            three_way: None,
            ext_circuit_id: None,
            protocols: collect_protocols(&iih.tlvs),
        };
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
        let next = match tw {
            None => IsisAdjState::Up, // legacy two-way (ISO 10589 8.2.4.2)
            Some(w) => match three_way_transition(cur, w.state) {
                ThreeWayAction::Initialize => IsisAdjState::Initializing,
                ThreeWayAction::Up => IsisAdjState::Up,
                ThreeWayAction::Accept => cur,
                ThreeWayAction::Down => {
                    // "Neighbor restarted": nothing is created.
                    self.drop_p2p("Neighbor restarted", &mut out.events);
                    out.rejected = Some(Reject::ThreeWayRestart);
                    return out;
                }
            },
        };
        let was_up = cur == IsisAdjState::Up;
        let n = Neighbor {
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
            three_way: tw.map(|w| w.state),
            ext_circuit_id: tw.and_then(|w| w.local_circuit_id),
            protocols: collect_protocols(&iih.tlvs),
        };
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

    fn base_tlvs(&self) -> Vec<Tlv> {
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
        t
    }

    /// The LAN IIH to send for `level` (none when the level is not run).
    #[must_use]
    pub fn build_lan_iih(&self, level: IsisLevel) -> Option<IihLan> {
        if self.cfg.network != IsisNetworkType::Broadcast || !self.runs(level) {
            return None;
        }
        let mut tlvs = self.base_tlvs();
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
        let mut tlvs = self.base_tlvs();
        tlvs.push(Tlv::ThreeWay(ThreeWayTlv {
            state,
            local_circuit_id: Some(self.cfg.ext_circuit_id),
            neighbor,
        }));
        let hold = self.holding_time(if self.cfg.circuit_type.has_l1() {
            IsisLevel::L1
        } else {
            IsisLevel::L2
        });
        Some(IihP2p {
            circuit_type: circuit_bits(self.cfg.circuit_type),
            source: self.cfg.system_id,
            holding_time: hold,
            local_circuit_id: self.cfg.circuit_id,
            tlvs,
        })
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
}
