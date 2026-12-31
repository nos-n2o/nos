//! The instance's link-state engine: the two LSDBs, origination, flooding
//! (ISO 10589 section 7.3.14 to 7.3.17: SRM and SSN flags, CSNP and PSNP) and
//! the decision process. Pure: the clock is injected and PDUs go in and out as
//! values, so the whole of it runs under unit tests with a fake clock. The
//! circuit tasks and `run` (in `instance.rs`) do the I/O.
//!
//! One `Engine` per `nos-isisd`, behind one mutex. Lock order: the engine,
//! then the circuits' `Shared` map (`instance::build_info`); never the engine
//! from inside a `Shared` closure.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use nos_l2_socket::{ISIS_ALL_ISS, ISIS_ALL_L1, ISIS_ALL_L2};
use nos_proto::schema::{IsisNetworkType, IsisRestartMode, IsisType};
use nos_proto::{
    IlmRoute, IsisLevel, IsisLspSummary, IsisRoute, IsisRouteSummary, IsisSrSummary,
    RedistributedRoute,
};
use nos_spf::flex::{select_fad, winning_fad, Fad, LinkAttrs};
use nos_spf::ti_lfa::Budget;
use tracing::{debug, info, warn};

use crate::auth::{AuthError, KeySet, LogLimit};
use crate::lsdb::{build_purge, compare, purge_acceptable, seal, Cmp, Lsdb, Timers};
use crate::originate::{self, idx, Leaked, OwnInfo, Redist};
use crate::packet::{Csnp, LanId, Lsp, LspEntry, LspId, Pdu, Psnp, SystemId, Tlv, MT_IPV6};
use crate::restart::{HelloGr, Own, Phase, Restarter, Step};
use crate::spf::{self, Route, SpfResult};
use crate::sr::{self as segment, AdjLabels, Conflict, SrDb};

/// LSPs sent per circuit per poll (about 130 a second at the 250 ms poll).
const LSPS_PER_POLL: usize = 32;
/// LSP entries one TLV 9 holds (255 / 16).
const ENTRIES_PER_TLV: usize = 15;

/// What the instance configuration says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent configuration knobs"
)]
pub struct InstanceCfg {
    /// Our system ID.
    pub system_id: SystemId,
    /// Our area addresses.
    pub areas: Vec<Vec<u8>>,
    /// Our hostname.
    pub hostname: Option<String>,
    /// The levels we run.
    pub is_type: IsisType,
    /// The overload bit.
    pub overload: bool,
    /// Leak level 2 into level 1.
    pub leak_l2_into_l1: bool,
    /// The metric of redistributed prefixes.
    pub redistribute_metric: u32,
    /// The keys of level 1 (`area-authentication`) and level 2
    /// (`domain-authentication`), for LSPs and SNPs (RFC 5304 section 2).
    pub auth: [Option<KeySet>; 2],
    /// The configured graceful-restart mode (`GetStatus`).
    pub restart_mode: IsisRestartMode,
    /// RFC 8706 `(t1, t2, hold)`, seconds.
    pub restart_timers: (u16, u16, u16),
    /// Multi-topology IPv6 (MT 2) is configured (`GetStatus`).
    pub mt_ipv6: bool,
    /// RFC 8667 segment routing, `Some` when enabled.
    pub segment_routing: Option<nos_proto::schema::IsisSegmentRouting>,
    /// RFC 5286 loop-free alternates.
    pub lfa: bool,
    /// RFC 7490 remote LFA.
    pub remote_lfa: bool,
    /// TI-LFA (RFC 9855).
    pub ti_lfa: Option<nos_proto::TiLfaMode>,
    /// Per circuit, what the flexible algorithms and TI-LFA read of its link:
    /// the attributes and the shared risk link groups. Here and not in
    /// `CircuitSpec`: a change must not restart the circuit.
    pub links: BTreeMap<String, (LinkAttrs, Vec<u32>)>,
    /// `SRv6` locators of the instance's routing table (RFC 9352, #1862).
    pub srv6_locators: Vec<nos_proto::Srv6Locator>,
}

/// What a circuit tells the engine about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitView {
    /// Broadcast or point-to-point.
    pub network: IsisNetworkType,
    /// The levels it runs.
    pub levels: [bool; 2],
    /// An adjacency is `Up` at the level.
    pub up: [bool; 2],
    /// We are the DIS at the level.
    pub is_dis: [bool; 2],
    /// The source ID of our SNPs: system ID and circuit ID.
    pub source: LanId,
    /// The interface MTU.
    pub mtu: usize,
}

#[derive(Debug)]
struct CircuitState {
    view: CircuitView,
    ssn: [BTreeMap<LspId, LspEntry>; 2],
    ssn_since: [Option<Instant>; 2],
    next_csnp: [Option<Instant>; 2],
    csnp_now: [bool; 2],
}

/// One PDU to send and its destination MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    /// The PDU.
    pub pdu: Vec<u8>,
    /// The destination MAC.
    pub dst: [u8; 6],
}

/// Counters, for the log and the tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// LSPs dropped for a bad checksum.
    pub bad_checksum: u64,
    /// LSPs dropped because the database was full.
    pub over_cap: u64,
    /// SPF runs.
    pub spf_runs: u64,
    /// LSPs and SNPs dropped by authentication, per level.
    pub auth_failures: [u64; 2],
    /// RFC 5304 section 2.1 sequence raises: an own LSP that failed
    /// authentication carried a higher sequence number than ours.
    pub auth_seq_raises: u64,
}

/// The link-state engine.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts, not one state"
)]
pub struct Engine {
    /// The instance configuration.
    pub cfg: Option<InstanceCfg>,
    /// The timers.
    pub timers: Timers,
    /// Rate limit of the authentication failure log lines.
    auth_log: LogLimit,
    /// The keys changed: our LSPs are re-originated and so re-signed.
    resign: bool,
    /// The databases, level 1 then level 2.
    pub db: [Lsdb; 2],
    circuits: BTreeMap<String, CircuitState>,
    /// A higher sequence number a neighbor holds of one of our LSPs.
    floor: HashMap<(IsisLevel, LspId), u32>,
    /// The LSP IDs we currently originate.
    own: [BTreeSet<LspId>; 2],
    last_regen: Option<Instant>,
    /// An own LSP needs regenerating now (a neighbor held a newer copy).
    pub force_regen: bool,
    /// The database changed: run the SPF after the hold-down.
    spf_due: Option<Instant>,
    spf: [SpfResult; 2],
    /// The MT 2 runs per level (RFC 5120), empty while MT is off.
    spf_mt: [SpfResult; 2],
    merged: Vec<Route>,
    /// The IPv6 routes to the `SRv6` locators of the flexible algorithms.
    /// Never leaked, nor in `merged`: a flexible algorithm ends at the level.
    flex_locators: Vec<Route>,
    /// The `end-x` entries (locator, interface) logged as left out.
    end_x_unidentified: BTreeSet<(String, String)>,
    /// The attached bit we advertise.
    pub attached: bool,
    /// The prefixes we leak per level.
    pub leaked: [Vec<Leaked>; 2],
    redistributed: BTreeMap<ipnet::IpNet, RedistributedRoute>,
    /// Counters.
    pub stats: EngineStats,
    /// RFC 8706 restarting or starting state.
    pub restart: Restarter,
    /// A restart to begin once the configuration is known: the phase and
    /// whether it was planned (set at start from the marker).
    pub pending_restart: Option<(Phase, bool)>,
    /// A planned shutdown: our hellos carry PR with this many seconds.
    pub planned_shutdown: Option<u16>,
    /// The received segment routing state per level, as of the last SPF.
    sr: [SrDb; 2],
    /// The ILM of the last SPF (empty with segment routing off).
    ilm: Vec<IlmRoute>,
    /// The flexible algorithms we take part in, per level (`run_spf`).
    pub algorithms: [Vec<u8>; 2],
    /// The originator of the winning definition per level and algorithm.
    fad_winners: [BTreeMap<u8, SystemId>; 2],
    /// Per level and configured algorithm, the winning originator or why we
    /// do not take part, as last logged.
    flex_state: BTreeMap<(IsisLevel, u8), Result<SystemId, &'static str>>,
    /// The last run left routes out of the TI-LFA search (logged).
    ti_lfa_limited: bool,
    /// The Prefix-SID conflicts already logged.
    conflicts: BTreeSet<(IsisLevel, Conflict)>,
    /// The PQ nodes without a Prefix-SID already logged.
    pq_without_sid: BTreeSet<(IsisLevel, SystemId)>,
    /// The dynamic Adj-SID labels (`instance::build_info`).
    pub adj_labels: AdjLabels,
}

fn dst_for(network: IsisNetworkType, level: IsisLevel) -> [u8; 6] {
    match (network, level) {
        (IsisNetworkType::PointToPoint, _) => ISIS_ALL_ISS,
        (IsisNetworkType::Broadcast, IsisLevel::L1) => ISIS_ALL_L1,
        (IsisNetworkType::Broadcast, IsisLevel::L2) => ISIS_ALL_L2,
    }
}

fn level_of_idx(l: usize) -> IsisLevel {
    if l == 0 {
        IsisLevel::L1
    } else {
        IsisLevel::L2
    }
}

fn entries_of(tlvs: &[Tlv]) -> Vec<LspEntry> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::LspEntries(e) => Some(e.iter().copied()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// The next LSP ID in wire order, or `None` at the end.
fn successor(id: LspId) -> Option<LspId> {
    let mut v = u64::from_be_bytes([
        id.system_id.0[0],
        id.system_id.0[1],
        id.system_id.0[2],
        id.system_id.0[3],
        id.system_id.0[4],
        id.system_id.0[5],
        id.pseudonode,
        id.fragment,
    ]);
    v = v.checked_add(1)?;
    let b = v.to_be_bytes();
    Some(LspId {
        system_id: SystemId([b[0], b[1], b[2], b[3], b[4], b[5]]),
        pseudonode: b[6],
        fragment: b[7],
    })
}

const ID_MAX: LspId = LspId {
    system_id: SystemId([0xff; 6]),
    pseudonode: 0xff,
    fragment: 0xff,
};

impl Engine {
    /// An engine with no configuration.
    #[must_use]
    pub fn new(timers: Timers) -> Self {
        Self {
            cfg: None,
            timers,
            auth_log: LogLimit::default(),
            resign: false,
            db: [Lsdb::new(IsisLevel::L1), Lsdb::new(IsisLevel::L2)],
            circuits: BTreeMap::new(),
            floor: HashMap::new(),
            own: [BTreeSet::new(), BTreeSet::new()],
            last_regen: None,
            force_regen: false,
            spf_due: None,
            spf: [SpfResult::default(), SpfResult::default()],
            spf_mt: [SpfResult::default(), SpfResult::default()],
            merged: Vec::new(),
            flex_locators: Vec::new(),
            end_x_unidentified: BTreeSet::new(),
            attached: false,
            leaked: [Vec::new(), Vec::new()],
            redistributed: BTreeMap::new(),
            stats: EngineStats::default(),
            restart: Restarter::default(),
            pending_restart: None,
            planned_shutdown: None,
            sr: [SrDb::default(), SrDb::default()],
            ilm: Vec::new(),
            algorithms: [Vec::new(), Vec::new()],
            fad_winners: [BTreeMap::new(), BTreeMap::new()],
            flex_state: BTreeMap::new(),
            ti_lfa_limited: false,
            conflicts: BTreeSet::new(),
            pq_without_sid: BTreeSet::new(),
            adj_labels: AdjLabels::default(),
        }
    }

    fn sid(&self) -> SystemId {
        self.cfg
            .as_ref()
            .map_or_else(SystemId::default, |c| c.system_id)
    }

    fn hostname(&self) -> Option<String> {
        self.cfg.as_ref().and_then(|c| c.hostname.clone())
    }

    /// The keys of level index `l`.
    fn keys(&self, l: usize) -> Option<KeySet> {
        self.cfg.as_ref().and_then(|c| c.auth[l].clone())
    }

    /// Authentication is enforced at level index `l` (on, not send-only).
    fn auth_on(&self, l: usize) -> bool {
        self.cfg
            .as_ref()
            .and_then(|c| c.auth[l].as_ref())
            .is_some_and(|k| !k.send_only)
    }

    /// Bytes the authentication TLV takes in an LSP or SNP of either level,
    /// so the packing leaves room for it.
    #[must_use]
    pub fn auth_overhead(&self) -> usize {
        self.cfg.as_ref().map_or(0, |c| {
            c.auth
                .iter()
                .flatten()
                .map(KeySet::tlv_len)
                .max()
                .unwrap_or(0)
        })
    }

    /// Applies the instance configuration; a new system ID drops everything.
    pub fn set_config(&mut self, cfg: Option<InstanceCfg>, now: Instant) {
        if self.cfg == cfg {
            return;
        }
        if self.cfg.as_ref().map(|c| &c.auth) != cfg.as_ref().map(|c| &c.auth) {
            self.resign = true;
            self.force_regen = true;
            for (scope, k) in ["area", "domain"]
                .iter()
                .zip(cfg.iter().flat_map(|c| &c.auth))
            {
                if let Some(key_id) = k.as_ref().and_then(KeySet::missing_key) {
                    warn!(scope, key_id, "isis authentication key unavailable");
                }
            }
        }
        if self.cfg.as_ref().map(|c| c.system_id) != cfg.as_ref().map(|c| c.system_id) {
            for db in &mut self.db {
                db.map.clear();
            }
            self.floor.clear();
            self.own = [BTreeSet::new(), BTreeSet::new()];
        }
        self.cfg = cfg;
        self.spf_due = Some(now);
        if let Some(c) = &self.cfg
            && let Some((phase, planned)) = self.pending_restart.take()
            && c.restart_mode == IsisRestartMode::Restarter
        {
            let levels = [c.is_type.has_l1(), c.is_type.has_l2()];
            let t2 = Duration::from_secs(u64::from(c.restart_timers.1));
            self.restart.begin(phase, levels, t2, now);
            info!(
                planned,
                state = phase.as_str(),
                evt = "isis-gr-started",
                "isis graceful restart: started"
            );
        }
    }

    /// What our hellos announce (RFC 8706): PR during a planned shutdown,
    /// else RR or SA while restarting or starting; off with mode `off`.
    #[must_use]
    pub fn hello_gr(&self) -> HelloGr {
        let enabled = self.cfg.as_ref().is_some_and(|c| c.restart_mode.helps());
        let own = match (self.planned_shutdown, self.restart.phase()) {
            (Some(t), _) => Own::Planned(t),
            (None, Phase::Restarting) => Own::Restarting,
            (None, Phase::Starting) => Own::Starting,
            (None, Phase::Normal) => Own::Normal,
        };
        HelloGr { enabled, own }
    }

    /// RFC 8706 T1: how often an unacknowledged RR is resent.
    #[must_use]
    pub fn restart_t1(&self) -> Duration {
        Duration::from_secs(u64::from(
            self.cfg.as_ref().map_or(3, |c| c.restart_timers.0),
        ))
    }

    /// An RA acknowledged our restart with `remaining` seconds (T3).
    pub fn restart_on_ra(&mut self, remaining: u16, now: Instant) {
        self.restart.on_ra(remaining, now);
    }

    /// RFC 8706 helper: a neighbor on `circuit` restarts at `level`: every
    /// LSP is flagged for it and a complete CSNP set goes out.
    pub fn help_restart(&mut self, circuit: &str, level: IsisLevel) {
        let l = idx(level);
        if !self.circuit_ok(circuit, l) {
            return;
        }
        for e in self.db[l].map.values_mut() {
            e.srm.insert(circuit.to_string(), None);
        }
        if let Some(c) = self.circuits.get_mut(circuit) {
            c.csnp_now[l] = true;
        }
    }

    /// Advances the restart timers; at the end, origination and the SPF
    /// resume.
    pub fn restart_tick(&mut self, now: Instant) -> Vec<Step> {
        let up: [Vec<String>; 2] = [0, 1].map(|l| {
            self.circuits
                .iter()
                .filter(|(_, c)| c.view.levels[l] && c.view.up[l])
                .map(|(n, _)| n.clone())
                .collect()
        });
        let steps = self.restart.tick(now, &up);
        if !steps.is_empty() {
            self.force_regen = true;
            self.spf_due.get_or_insert(now);
        }
        steps
    }

    /// Records the circuit's state; floods the database over a circuit that
    /// just got an adjacency (ISO 10589 section 7.3.17).
    pub fn update_circuit(&mut self, name: &str, view: &CircuitView, now: Instant) {
        let st = self
            .circuits
            .entry(name.to_string())
            .or_insert_with(|| CircuitState {
                view: CircuitView {
                    up: [false; 2],
                    is_dis: [false; 2],
                    ..view.clone()
                },
                ssn: [BTreeMap::new(), BTreeMap::new()],
                ssn_since: [None, None],
                next_csnp: [None, None],
                csnp_now: [false, false],
            });
        let old = std::mem::replace(&mut st.view, view.clone());
        for l in 0..2 {
            if view.up[l] && !old.up[l] {
                for e in self.db[l].map.values_mut() {
                    e.srm.insert(name.to_string(), None);
                }
                if view.network == IsisNetworkType::PointToPoint {
                    st.csnp_now[l] = true;
                }
            }
            if !view.up[l] && old.up[l] {
                for e in self.db[l].map.values_mut() {
                    e.srm.remove(name);
                }
                st.ssn[l].clear();
                st.ssn_since[l] = None;
                st.csnp_now[l] = false;
            }
            if view.is_dis[l] && view.up[l] {
                if st.next_csnp[l].is_none() {
                    st.next_csnp[l] = Some(now);
                }
            } else {
                st.next_csnp[l] = None;
            }
        }
        if view.up != old.up || view.is_dis != old.is_dis {
            self.spf_due.get_or_insert(now);
        }
    }

    /// Forgets a circuit that is gone.
    pub fn remove_circuit(&mut self, name: &str, now: Instant) {
        if self.circuits.remove(name).is_some() {
            for db in &mut self.db {
                for e in db.map.values_mut() {
                    e.srm.remove(name);
                }
            }
            self.spf_due.get_or_insert(now);
        }
    }

    fn targets(&self, level: usize, except: Option<&str>) -> Vec<String> {
        self.circuits
            .iter()
            .filter(|(n, c)| c.view.levels[level] && c.view.up[level] && Some(n.as_str()) != except)
            .map(|(n, _)| n.clone())
            .collect()
    }

    fn all_circuits(&self, level: usize) -> Vec<String> {
        self.targets(level, None)
    }

    // ---- receiving ------------------------------------------------------

    /// Handles a PDU received on `circuit`. `raw` is the LSP as received
    /// (empty for an SNP).
    pub fn on_pdu(&mut self, circuit: &str, pdu: Pdu, raw: &[u8], now: Instant) {
        // Authentication first (RFC 5304 section 2, RFC 5310 section 3.5).
        let level = match &pdu {
            Pdu::Lsp(x) => Some(x.level),
            Pdu::Csnp(x) => Some(x.level),
            Pdu::Psnp(x) => Some(x.level),
            Pdu::IihLan(_) | Pdu::IihP2p(_) => None,
        };
        if let Some(level) = level {
            let l = idx(level);
            if let Some(Err(e)) = self.keys(l).map(|k| k.verify(raw)) {
                self.auth_failed(circuit, &pdu, l, e, now);
                return;
            }
        }
        match pdu {
            Pdu::Lsp(l) => self.on_lsp(circuit, l, raw, now),
            Pdu::Csnp(c) => self.on_csnp(circuit, &c, now),
            Pdu::Psnp(p) => self.on_psnp(circuit, &p, now),
            Pdu::IihLan(_) | Pdu::IihP2p(_) => {}
        }
    }

    /// Counts and logs (rate-limited) a PDU that failed authentication;
    /// RFC 5304 section 2.1: an own LSP with a higher sequence number
    /// raises ours.
    fn auth_failed(&mut self, circuit: &str, pdu: &Pdu, l: usize, e: AuthError, now: Instant) {
        self.stats.auth_failures[l] += 1;
        let kind = match pdu {
            Pdu::Lsp(_) => "lsp",
            Pdu::Csnp(_) => "csnp",
            Pdu::Psnp(_) => "psnp",
            Pdu::IihLan(_) | Pdu::IihP2p(_) => "iih",
        };
        let level = level_of_idx(l);
        if self.auth_log.allow(l, e, now) {
            warn!(pdu = kind, level = %level, interface = circuit, reason = %e, evt = "isis-authentication-failed", "isis authentication failed");
        }
        let Pdu::Lsp(lsp) = pdu else { return };
        let id = lsp.lsp_id;
        let ours = self.db[l].map.get(&id).map_or(0, |e| e.lsp.sequence);
        if self.cfg.is_some()
            && id.system_id == self.sid()
            && self.own[l].contains(&id)
            && lsp.sequence > ours
        {
            // ponytail: no cap; an attacker that replays our LSP ID with a
            // high sequence number pushes ours up. `auth_seq_raises` and
            // the log show it; rate-limit the raise if that is ever abused.
            let f = self.floor.entry((level, id)).or_insert(0);
            *f = (*f).max(lsp.sequence);
            self.force_regen = true;
            self.stats.auth_seq_raises += 1;
            warn!(lsp = %id, seq = lsp.sequence, raises = self.stats.auth_seq_raises,
                "isis own lsp failed authentication with a higher sequence, raising ours");
        }
    }

    fn circuit_ok(&self, circuit: &str, level: usize) -> bool {
        self.circuits
            .get(circuit)
            .is_some_and(|c| c.view.levels[level] && c.view.up[level])
    }

    fn ssn_add(&mut self, circuit: &str, level: usize, entry: LspEntry, now: Instant) {
        if let Some(c) = self.circuits.get_mut(circuit) {
            c.ssn[level].insert(entry.lsp_id, entry);
            c.ssn_since[level].get_or_insert(now);
        }
    }

    fn is_p2p(&self, circuit: &str) -> bool {
        self.circuits
            .get(circuit)
            .is_some_and(|c| c.view.network == IsisNetworkType::PointToPoint)
    }

    fn on_lsp(&mut self, circuit: &str, mut lsp: Lsp, raw: &[u8], now: Instant) {
        let l = idx(lsp.level);
        if !self.circuit_ok(circuit, l) || self.cfg.is_none() || raw.len() < 27 {
            return;
        }
        let raw = &raw[..raw
            .len()
            .min(usize::from(u16::from_be_bytes([raw[8], raw[9]])))];
        // A purge without a checksum is accepted; any other LSP must verify
        // (ISO 10589 section 7.3.15.1 a).
        if (lsp.remaining_lifetime != 0 || lsp.checksum != 0)
            && !crate::fletcher::lsp_checksum_ok(raw)
        {
            self.stats.bad_checksum += 1;
            debug!(circuit, lsp = %lsp.lsp_id, "isis lsp dropped: bad checksum");
            return;
        }
        if !purge_acceptable(&lsp, self.auth_on(l)) {
            debug!(circuit, lsp = %lsp.lsp_id, "isis purge dropped: not authenticated or carries other TLVs");
            return;
        }
        lsp.remaining_lifetime = lsp.remaining_lifetime.min(crate::lsdb::MAX_AGE_WIRE);
        let id = lsp.lsp_id;
        self.restart.received(lsp.level, id);
        if id.system_id == self.sid() {
            if !self.restart.holds_origination() {
                self.on_own_lsp(circuit, &lsp, now);
                return;
            }
            // RFC 8706: our LSP from before the restart is kept as any
            // other (not purged) and our next one goes above it.
            let f = self.floor.entry((lsp.level, id)).or_insert(0);
            *f = (*f).max(lsp.sequence);
        }
        let cur = self.db[l]
            .map
            .get(&id)
            .map(|e| (e.lsp.sequence, e.remaining(now)));
        let cmp = cur.map_or(Cmp::Newer, |(s, r)| {
            compare(lsp.sequence, lsp.remaining_lifetime, s, r)
        });
        let p2p = self.is_p2p(circuit);
        let header = LspEntry {
            remaining_lifetime: lsp.remaining_lifetime,
            lsp_id: id,
            sequence: lsp.sequence,
            checksum: lsp.checksum,
        };
        if cur.is_none() && lsp.remaining_lifetime == 0 {
            // A purge of an LSP we do not hold: acknowledge, keep nothing.
            if p2p {
                self.ssn_add(circuit, l, header, now);
            }
            return;
        }
        match cmp {
            Cmp::Newer => {
                let to = self.targets(l, Some(circuit));
                let raw = raw.to_vec();
                let from_lifetime = lsp.remaining_lifetime;
                let stored = self.db[l].install(lsp, Some(raw), now, false, &to);
                if !stored {
                    self.stats.over_cap += 1;
                    warn!(circuit, lsp = %id, "isis lsdb full, lsp dropped");
                    return;
                }
                debug!(circuit, lsp = %id, seq = header.sequence, life = from_lifetime, "isis lsp installed");
                self.spf_due.get_or_insert(now);
                if p2p {
                    self.ssn_add(circuit, l, header, now);
                }
            }
            Cmp::Same => {
                if let Some(e) = self.db[l].map.get_mut(&id) {
                    e.srm.remove(circuit);
                }
                if p2p {
                    self.ssn_add(circuit, l, header, now);
                }
            }
            Cmp::Older => {
                if let Some(e) = self.db[l].map.get_mut(&id) {
                    e.srm.insert(circuit.to_string(), None);
                }
                if let Some(c) = self.circuits.get_mut(circuit) {
                    c.ssn[l].remove(&id);
                }
            }
        }
    }

    /// ISO 10589 section 7.3.16.1 to 7.3.16.4: a received copy of our own LSP.
    fn on_own_lsp(&mut self, circuit: &str, lsp: &Lsp, now: Instant) {
        let l = idx(lsp.level);
        let id = lsp.lsp_id;
        let p2p = self.is_p2p(circuit);
        let header = LspEntry {
            remaining_lifetime: lsp.remaining_lifetime,
            lsp_id: id,
            sequence: lsp.sequence,
            checksum: lsp.checksum,
        };
        let cur = self.db[l]
            .map
            .get(&id)
            .map(|e| (e.lsp.sequence, e.remaining(now)));
        if !self.own[l].contains(&id) {
            // We do not originate it (any more): purge it.
            if lsp.remaining_lifetime == 0 {
                if p2p {
                    self.ssn_add(circuit, l, header, now);
                }
                return;
            }
            let sid = self.sid();
            let host = self.hostname();
            let (purge, raw) = build_purge(lsp, sid, host.as_deref(), self.keys(l).as_ref());
            let to = self.all_circuits(l);
            info!(lsp = %id, seq = lsp.sequence, "isis purging an lsp of ours that we do not originate");
            self.db[l].install(purge, Some(raw), now, true, &to);
            if let Some(e) = self.db[l].map.get_mut(&id) {
                e.own = false;
            }
            return;
        }
        let cmp = cur.map_or(Cmp::Newer, |(s, r)| {
            compare(lsp.sequence, lsp.remaining_lifetime, s, r)
        });
        match cmp {
            Cmp::Newer => {
                let f = self.floor.entry((lsp.level, id)).or_insert(0);
                *f = (*f).max(lsp.sequence);
                self.force_regen = true;
                info!(lsp = %id, seq = lsp.sequence, "isis neighbor holds a newer copy of our lsp, re-originating");
                if p2p {
                    self.ssn_add(circuit, l, header, now);
                }
            }
            Cmp::Same => {
                if let Some(e) = self.db[l].map.get_mut(&id) {
                    e.srm.remove(circuit);
                }
                if p2p {
                    self.ssn_add(circuit, l, header, now);
                }
            }
            Cmp::Older => {
                if let Some(e) = self.db[l].map.get_mut(&id) {
                    e.srm.insert(circuit.to_string(), None);
                }
            }
        }
    }

    fn on_csnp(&mut self, circuit: &str, csnp: &Csnp, now: Instant) {
        let l = idx(csnp.level);
        if !self.circuit_ok(circuit, l) {
            return;
        }
        self.restart.on_csnp(circuit, csnp.level);
        let listed = entries_of(&csnp.tlvs);
        let mut mentioned = BTreeSet::new();
        for h in &listed {
            mentioned.insert(h.lsp_id);
            match self.db[l].map.get_mut(&h.lsp_id) {
                None => {
                    if h.remaining_lifetime != 0 && h.sequence != 0 {
                        self.restart.requested(csnp.level, h.lsp_id);
                        let req = LspEntry {
                            remaining_lifetime: 0,
                            lsp_id: h.lsp_id,
                            sequence: 0,
                            checksum: 0,
                        };
                        self.ssn_add(circuit, l, req, now);
                    }
                }
                Some(e) => match compare(
                    h.sequence,
                    h.remaining_lifetime,
                    e.lsp.sequence,
                    e.remaining(now),
                ) {
                    Cmp::Same => {
                        e.srm.remove(circuit);
                    }
                    Cmp::Newer => {
                        let hdr = e.header(now);
                        self.restart.requested(csnp.level, h.lsp_id);
                        self.ssn_add(circuit, l, hdr, now);
                    }
                    Cmp::Older => {
                        e.srm.insert(circuit.to_string(), None);
                    }
                },
            }
        }
        // What we hold in the range and the sender did not list. A reversed
        // range (hostile) panics `BTreeMap::range_mut`: it covers nothing.
        if csnp.start > csnp.end {
            return;
        }
        for (id, e) in self.db[l].map.range_mut(csnp.start..=csnp.end) {
            if !mentioned.contains(id) {
                e.srm.insert(circuit.to_string(), None);
            }
        }
    }

    fn on_psnp(&mut self, circuit: &str, psnp: &Psnp, now: Instant) {
        let l = idx(psnp.level);
        if !self.circuit_ok(circuit, l) {
            return;
        }
        for h in entries_of(&psnp.tlvs) {
            let Some(e) = self.db[l].map.get_mut(&h.lsp_id) else {
                // ponytail: a request for an LSP we do not hold is ignored
                // (ISO 10589 7.3.15.2 would create a placeholder).
                continue;
            };
            match compare(
                h.sequence,
                h.remaining_lifetime,
                e.lsp.sequence,
                e.remaining(now),
            ) {
                Cmp::Same => {
                    e.srm.remove(circuit);
                }
                Cmp::Older => {
                    e.srm.insert(circuit.to_string(), None);
                }
                Cmp::Newer => {
                    let hdr = e.header(now);
                    self.ssn_add(circuit, l, hdr, now);
                }
            }
        }
    }

    // ---- sending --------------------------------------------------------

    /// The PDUs `circuit` has to send now: flagged LSPs (retransmitted every
    /// `minimumLSPTransmissionInterval` on point-to-point), PSNPs, CSNPs.
    pub fn poll_tx(&mut self, circuit: &str, now: Instant) -> Vec<Tx> {
        let Some(view) = self.circuits.get(circuit).map(|c| c.view.clone()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let p2p = view.network == IsisNetworkType::PointToPoint;
        let sid = self.sid();
        let mtu_pdu = view.mtu.saturating_sub(3).max(100);
        for l in 0..2 {
            if !view.levels[l] || !view.up[l] {
                continue;
            }
            let keys = self.keys(l);
            // A scope without its secret sends nothing (fails closed).
            if keys.as_ref().and_then(KeySet::missing_key).is_some() {
                continue;
            }
            let room = mtu_pdu.saturating_sub(keys.as_ref().map_or(0, KeySet::tlv_len));
            let level = level_of_idx(l);
            let dst = dst_for(view.network, level);
            // LSPs.
            let retransmit = self.timers.retransmit;
            let mut sent = 0;
            let mut done = Vec::new();
            for (id, e) in &mut self.db[l].map {
                if sent >= LSPS_PER_POLL {
                    break;
                }
                let Some(last) = e.srm.get(circuit).copied() else {
                    continue;
                };
                let due = match last {
                    None => true,
                    Some(t) => p2p && now.saturating_duration_since(t) >= retransmit,
                };
                if !due {
                    continue;
                }
                let wire = e.wire(now);
                if wire.len() > mtu_pdu {
                    warn!(lsp = %id, len = wire.len(), "isis lsp larger than the circuit MTU not sent");
                    done.push(*id);
                    continue;
                }
                out.push(Tx { pdu: wire, dst });
                sent += 1;
                if p2p {
                    e.srm.insert(circuit.to_string(), Some(now));
                } else {
                    done.push(*id);
                }
            }
            for id in done {
                if let Some(e) = self.db[l].map.get_mut(&id) {
                    e.srm.remove(circuit);
                }
            }
            // PSNPs.
            let Some(st) = self.circuits.get_mut(circuit) else {
                continue;
            };
            let psnp_due = st.ssn_since[l]
                .is_some_and(|t| p2p || now.saturating_duration_since(t) >= self.timers.psnp);
            if psnp_due && !st.ssn[l].is_empty() {
                let per_pdu = ((room.saturating_sub(17)) / 242).max(1) * ENTRIES_PER_TLV;
                let all: Vec<LspEntry> = std::mem::take(&mut st.ssn[l]).into_values().collect();
                for chunk in all.chunks(per_pdu) {
                    let mut tlvs = vec![Tlv::LspEntries(chunk.to_vec())];
                    out.push(Tx {
                        pdu: signed(&mut tlvs, keys.as_ref(), |tlvs| {
                            Psnp {
                                level,
                                source: view.source,
                                tlvs,
                            }
                            .encode()
                        }),
                        dst,
                    });
                }
                st.ssn_since[l] = None;
            }
            // CSNPs.
            let csnp_due = st.csnp_now[l] || st.next_csnp[l].is_some_and(|t| t <= now);
            if csnp_due {
                st.csnp_now[l] = false;
                if view.is_dis[l] {
                    st.next_csnp[l] = Some(now + self.timers.csnp);
                }
                let headers = self.db[l].headers(now);
                out.extend(csnps(
                    level,
                    view.source,
                    &headers,
                    room,
                    dst,
                    keys.as_ref(),
                ));
            }
        }
        let _ = sid;
        out
    }

    // ---- origination ----------------------------------------------------

    /// Whether `regenerate` has work: a change is due, or a refresh.
    #[must_use]
    pub fn regen_due(&self, now: Instant) -> bool {
        if self.force_regen {
            return true;
        }
        self.last_regen
            .is_none_or(|t| now.saturating_duration_since(t) >= self.timers.min_gen)
    }

    /// Originates, refreshes and purges our LSPs to match `info`.
    pub fn regenerate(&mut self, info: &OwnInfo, now: Instant) {
        self.force_regen = false;
        let mut any = false;
        let sid = self.sid();
        let host = self.hostname();
        let resign = std::mem::take(&mut self.resign);
        for l in 0..2 {
            let level = level_of_idx(l);
            let keys = self.keys(l);
            let desired = originate::build(info, level);
            let to = self.all_circuits(l);
            let refresh = std::time::Duration::from_secs(u64::from(self.timers.refresh));
            for (id, (flags, tlvs)) in &desired {
                let cur = self.db[l].map.get(id);
                let floor = self.floor.get(&(level, *id)).copied().unwrap_or(0);
                let same = cur.is_some_and(|e| {
                    !e.is_purged()
                        && e.lsp.flags == *flags
                        && unsigned(&e.lsp.tlvs).eq(tlvs.iter())
                        && e.lsp.sequence > floor
                });
                let refresh_due =
                    cur.is_some_and(|e| now.saturating_duration_since(e.originated) >= refresh);
                if same && !refresh_due && !resign {
                    continue;
                }
                let base = cur.map_or(0, |e| e.lsp.sequence).max(floor);
                if base == u32::MAX {
                    warn!(lsp = %id, "isis lsp sequence number exhausted");
                    continue;
                }
                let (lsp, raw) = seal(
                    Lsp {
                        level,
                        remaining_lifetime: self.timers.max_age,
                        lsp_id: *id,
                        sequence: base + 1,
                        checksum: 0,
                        flags: *flags,
                        tlvs: tlvs.clone(),
                    },
                    keys.as_ref(),
                );
                debug!(lsp = %id, seq = lsp.sequence, "isis lsp originated");
                self.db[l].install(lsp, Some(raw), now, true, &to);
                any = true;
                if !same {
                    self.spf_due.get_or_insert(now);
                }
            }
            let gone: Vec<LspId> = self.db[l]
                .map
                .iter()
                .filter(|(id, e)| {
                    id.system_id == sid && e.own && !e.is_purged() && !desired.contains_key(id)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in gone {
                let Some(e) = self.db[l].map.get(&id) else {
                    continue;
                };
                let next = Lsp {
                    sequence: e.lsp.sequence.saturating_add(1),
                    ..e.lsp.clone()
                };
                let (p, raw) = build_purge(&next, sid, host.as_deref(), keys.as_ref());
                debug!(lsp = %id, seq = p.sequence, "isis lsp purged");
                self.db[l].install(p, Some(raw), now, true, &to);
                any = true;
                self.spf_due.get_or_insert(now);
            }
            self.own[l] = desired.keys().copied().collect();
        }
        if any {
            self.last_regen = Some(now);
        }
    }

    /// Ages both databases; a purged or expired LSP changes the topology.
    pub fn age(&mut self, now: Instant) {
        let sid = self.sid();
        let host = self.hostname();
        for l in 0..2 {
            let all = self.all_circuits(l);
            let keys = self.keys(l);
            if self.db[l].age(now, &self.timers, sid, host.as_deref(), &all, keys.as_ref()) {
                self.spf_due.get_or_insert(now);
            }
        }
    }

    // ---- decision process ------------------------------------------------

    /// Whether the SPF hold-down has elapsed.
    #[must_use]
    pub fn spf_ready(&self, now: Instant) -> bool {
        self.spf_due
            .is_some_and(|t| now.saturating_duration_since(t) >= self.timers.spf_delay)
    }

    /// Schedules an SPF run (an input outside the LSDB changed).
    pub fn schedule_spf(&mut self, now: Instant) {
        self.spf_due.get_or_insert(now);
    }

    /// Runs the SPF of both levels; returns whether the leak, attached or
    /// flexible algorithm inputs of our own LSPs changed (the caller
    /// regenerates).
    pub fn run_spf(&mut self, info: &OwnInfo) -> bool {
        self.spf_due = None;
        self.stats.spf_runs += 1;
        // One budget for the levels and topologies: the run holds the engine.
        let budget = Budget::default();
        let nodes = [0, 1].map(|l| {
            if info.runs(level_of_idx(l)) {
                spf::parse_nodes(&self.db[l])
            } else {
                spf::Nodes::new()
            }
        });
        for l in 0..2 {
            let level = level_of_idx(l);
            self.sr[l] = SrDb::from_lsdb(&self.db[l]);
            self.spf[l] = if info.runs(level) {
                spf::run_with(&nodes[l], info, level, 0, &self.sr[l], &budget)
            } else {
                SpfResult::default()
            };
            // RFC 5120 section 6: one decision process per topology; MT 2
            // routes go to the same IPv6 table (MT 0 then carries IPv4 only).
            self.spf_mt[l] = if info.runs(level) && info.mt_ipv6 {
                spf::run_with(&nodes[l], info, level, MT_IPV6, &self.sr[l], &budget)
            } else {
                SpfResult::default()
            };
        }
        self.merged = spf::merge(&[&self.spf[0], &self.spf[1], &self.spf_mt[0], &self.spf_mt[1]]);
        self.log_conflicts();
        self.log_ti_lfa_limit(budget.exhausted());
        self.log_end_x(info.end_x_unidentified());
        let (algorithms, flex_routes) = self.run_flex(info, &nodes);
        let labelled: Vec<Route> = self.merged.iter().cloned().chain(flex_routes).collect();
        self.ilm = info.sr.as_ref().map_or_else(Vec::new, |s| {
            let adjs: Vec<segment::AdjPop> = info
                .circuits
                .iter()
                .flat_map(|c| {
                    c.adjacencies.iter().flat_map(move |a| {
                        [
                            a.adj_sid[0].zip(a.nh4.map(std::net::IpAddr::V4)),
                            a.adj_sid[1].zip(a.nh6.map(std::net::IpAddr::V6)),
                        ]
                        .into_iter()
                        .flatten()
                        .map(move |(label, gw)| (label, gw, c.ifindex))
                    })
                })
                .collect();
            segment::ilm(
                s.srgb(),
                &s.prefix_sids,
                &algorithms.concat(),
                &labelled,
                &adjs,
            )
        });
        let both = info.runs(IsisLevel::L1) && info.runs(IsisLevel::L2);
        let attached = both && self.spf[1].other_area;
        let mut leaked: [Vec<Leaked>; 2] = [Vec::new(), Vec::new()];
        if both {
            let conv = |v: Vec<(ipnet::IpNet, u32, bool, Option<crate::packet::PrefixSid>)>| {
                v.into_iter()
                    .map(|(prefix, metric, up_down, sid)| Leaked {
                        prefix,
                        metric,
                        up_down,
                        sid,
                    })
                    .collect::<Vec<_>>()
            };
            leaked[1] = conv(spf::leaked(&self.merged, IsisLevel::L2));
            if info.leak_l2_into_l1 {
                leaked[0] = conv(spf::leaked(&self.merged, IsisLevel::L1));
            }
        }
        let changed =
            attached != self.attached || leaked != self.leaked || algorithms != self.algorithms;
        self.algorithms = algorithms;
        self.attached = attached;
        self.leaked = leaked;
        changed
    }

    /// The topology for the BGP-LS feed (#2061), from the last SPF run.
    #[must_use]
    pub fn topology(&self, info: &OwnInfo) -> nos_proto::topology::TopologyMap {
        let reach = [0, 1].map(|l| {
            let systems = self.spf[l].reach.keys().chain(self.spf_mt[l].reach.keys());
            systems.copied().chain([info.system_id]).collect()
        });
        crate::topology::build([(&self.db[0], &reach[0]), (&self.db[1], &reach[1])])
    }

    /// Elects the definition of every flexible algorithm (RFC 9350 section
    /// 5.3) per level and runs those we take part in: configured, with a
    /// winning definition we support. Returns their numbers per level and
    /// their routes, for the ILM. Logs what changed.
    fn run_flex(&mut self, info: &OwnInfo, nodes: &[spf::Nodes; 2]) -> ([Vec<u8>; 2], Vec<Route>) {
        let configured: &[nos_proto::FlexAlgorithm] =
            info.sr.as_ref().map_or(&[], |s| &s.flex_algorithms);
        let own: Vec<Fad> = configured
            .iter()
            .filter(|a| a.advertise_definition)
            .map(segment::own_fad)
            .collect();
        let mut active = [Vec::new(), Vec::new()];
        let mut state = BTreeMap::new();
        let mut runs: BTreeMap<u8, Vec<SpfResult>> = BTreeMap::new();
        for (l, active) in active.iter_mut().enumerate() {
            let level = level_of_idx(l);
            self.fad_winners[l].clear();
            if !info.runs(level) {
                continue;
            }
            // Ours count before our LSP carries them.
            let fads: Vec<(SystemId, &Fad)> = self.sr[l]
                .fads
                .iter()
                .filter(|(s, _)| **s != info.system_id)
                .flat_map(|(s, f)| f.iter().map(move |f| (*s, f)))
                .chain(own.iter().map(|f| (info.system_id, f)))
                .collect();
            let reach = &self.spf[l].reach;
            let reachable = |s: SystemId| s == info.system_id || reach.contains_key(&s);
            for a in fads
                .iter()
                .map(|(_, f)| f.algorithm)
                .collect::<BTreeSet<_>>()
            {
                if let Some((s, _)) = winning_fad(fads.iter().copied(), reachable, a) {
                    self.fad_winners[l].insert(a, s);
                }
            }
            for a in configured {
                let fad = match select_fad(fads.iter().copied(), reachable, a.id) {
                    Ok((s, fad)) => {
                        state.insert((level, a.id), Ok(s));
                        fad
                    }
                    Err(reason) => {
                        state.insert((level, a.id), Err(reason));
                        continue;
                    }
                };
                active.push(a.id);
                let out = runs.entry(a.id).or_default();
                let mts = [(0, &self.spf[l]), (MT_IPV6, &self.spf_mt[l])];
                for (mt, base) in mts.into_iter().take(1 + usize::from(info.mt_ipv6)) {
                    let sr = &self.sr[l];
                    out.push(spf::run_flex(&nodes[l], info, level, mt, sr, &fad, base));
                }
            }
        }
        for ((level, algorithm), now) in &state {
            match now {
                _ if self.flex_state.get(&(*level, *algorithm)) == Some(now) => {}
                Ok(s) => {
                    info!(level = %level, algorithm, fad_router = %s, evt = "isis-flex-algo-participating", "isis flex-algo participating");
                }
                Err(reason) => {
                    info!(level = %level, algorithm, reason, evt = "isis-flex-algo-stopped", "isis flex-algo stopped");
                }
            }
        }
        for (level, algorithm) in self.flex_state.keys().filter(|k| !state.contains_key(k)) {
            info!(level = %level, algorithm, reason = "removed", evt = "isis-flex-algo-stopped", "isis flex-algo stopped");
        }
        self.flex_state = state;
        let routes = runs
            .values()
            .flat_map(|r| spf::merge(&r.iter().collect::<Vec<_>>()))
            .collect();
        // One locator, one algorithm; else the lowest (RFC 9352 section 5
        // leaves a choice), and any prefix reachability entry goes first.
        let mut seen: BTreeSet<ipnet::IpNet> = self.merged.iter().map(|r| r.prefix).collect();
        self.flex_locators = runs
            .values()
            .flat_map(|r| spf::merge_routes(r.iter().flat_map(|r| &r.locators)))
            .filter(|r| seen.insert(r.prefix))
            .collect();
        (active, routes)
    }

    /// Logs (once) every Prefix-SID conflict and every PQ node without a
    /// Prefix-SID of the last SPF; one that cleared is forgotten, so it logs
    /// again if it comes back.
    fn log_conflicts(&mut self) {
        let now: BTreeSet<(IsisLevel, Conflict)> = [&self.spf, &self.spf_mt]
            .into_iter()
            .flat_map(|runs| runs.iter().zip([IsisLevel::L1, IsisLevel::L2]))
            .flat_map(|(r, level)| r.conflicts.iter().map(move |c| (level, c.clone())))
            .collect();
        for (level, c) in now.difference(&self.conflicts) {
            warn!(level = %level, prefix = %c.prefix, sid = c.value, advertiser = %c.loser,
                winner = %c.winner, winner_prefix = %c.winner_prefix, evt = "isis-prefix-sid-conflict", "isis prefix-sid conflict");
        }
        self.conflicts = now;
        let pq: BTreeSet<(IsisLevel, SystemId)> = [&self.spf, &self.spf_mt]
            .into_iter()
            .flat_map(|runs| runs.iter().zip([IsisLevel::L1, IsisLevel::L2]))
            .flat_map(|(r, level)| r.pq_without_sid.iter().map(move |s| (level, *s)))
            .collect();
        for (level, s) in pq.difference(&self.pq_without_sid) {
            warn!(level = %level, pq = %s, "isis remote lfa: pq node has no prefix-sid");
        }
        self.pq_without_sid = pq;
    }

    /// Logs each `end-x` SID that is not advertised because its next hop is no
    /// adjacency we know.
    fn log_end_x(&mut self, now: BTreeSet<(String, String)>) {
        for (locator, interface) in now.difference(&self.end_x_unidentified) {
            warn!(%locator, %interface, evt = "isis-end-x-no-adjacency", "srv6 end-x sid not advertised: its next hop is not the link-local address of an adjacency");
        }
        self.end_x_unidentified = now;
    }

    /// Logs when the TI-LFA searches start or stop to reach their limit.
    fn log_ti_lfa_limit(&mut self, limited: bool) {
        if limited == self.ti_lfa_limited {
            return;
        }
        self.ti_lfa_limited = limited;
        if limited {
            warn!(
                evt = "isis-ti-lfa-limited",
                "isis ti-lfa search limit reached, some routes have no repair"
            );
        } else {
            info!(
                evt = "isis-ti-lfa-complete",
                "isis ti-lfa searches all routes again"
            );
        }
    }

    /// The ILM to install (RFC 8660), empty with segment routing off.
    #[must_use]
    pub fn ilm(&self) -> Vec<IlmRoute> {
        self.ilm.clone()
    }

    /// `GET /v1/isis/segment-routing`.
    #[must_use]
    pub fn sr_summary(&self) -> IsisSrSummary {
        segment::summary(&self.sr, &self.fad_winners)
    }

    /// The routes to install, as the RIB wants them.
    #[must_use]
    pub fn rib_routes(&self) -> Vec<IsisRoute> {
        self.merged
            .iter()
            .chain(&self.flex_locators)
            .map(|r| IsisRoute {
                prefix: r.prefix,
                next_hops: r.next_hops.iter().map(|(a, i)| (*a, Some(*i))).collect(),
                metric: r.metric,
                level: r.level,
                external: r.external,
                up_down: r.up_down,
                tag: None,
                next_hop_labels: if r.labels.is_empty() {
                    Vec::new()
                } else {
                    r.next_hops
                        .iter()
                        .map(|h| r.labels.get(h).cloned().unwrap_or_default())
                        .collect()
                },
                backup_next_hop: r.backup.as_ref().and_then(|b| b.next_hop.map(|h| h.0)),
                backup_interface_id: r.backup.as_ref().and_then(|b| b.next_hop.map(|h| h.1)),
                backup_tunnel: r.backup.as_ref().and_then(|b| b.tunnel),
                backup_next_hop_labels: r.backup.as_ref().map_or_default(|b| b.labels.clone()),
            })
            .collect()
    }

    // ---- redistribution ---------------------------------------------------

    /// Replaces (`Full`) or edits the redistributed set.
    pub fn redistribute(&mut self, update: nos_proto::RedistributeUpdate) {
        use nos_proto::RedistributeUpdate::{Add, Full, FullPart, Remove};
        match update {
            Full(r) => {
                self.redistributed = r.into_iter().map(|x| (x.prefix, x)).collect();
            }
            Add(r) => {
                self.redistributed.insert(r.prefix, r);
            }
            Remove(p) => {
                self.redistributed.remove(&p);
            }
            FullPart(_) => {}
        }
    }

    /// The redistributed prefixes with their metric.
    #[must_use]
    pub fn redistributed(&self, metric: u32) -> Vec<Redist> {
        self.redistributed
            .keys()
            .map(|p| Redist { prefix: *p, metric })
            .collect()
    }

    // ---- show -------------------------------------------------------------

    /// The LSP headers of both levels.
    #[must_use]
    pub fn database(&self, now: Instant) -> Vec<IsisLspSummary> {
        let mut out = Vec::new();
        for (l, db) in self.db.iter().enumerate() {
            for (id, e) in &db.map {
                out.push(IsisLspSummary {
                    lsp_id: id.to_string(),
                    level: level_of_idx(l),
                    sequence: e.lsp.sequence,
                    checksum: e.lsp.checksum,
                    remaining_lifetime: e.remaining(now),
                });
            }
        }
        out
    }

    /// The computed routes.
    #[must_use]
    pub fn route_summaries(&self, ifname: &dyn Fn(u32) -> String) -> Vec<IsisRouteSummary> {
        self.merged
            .iter()
            .chain(&self.flex_locators)
            .map(|r| IsisRouteSummary {
                prefix: r.prefix.to_string(),
                level: r.level,
                metric: r.metric,
                next_hops: r
                    .next_hops
                    .iter()
                    .map(|(a, i)| format!("{a} dev {}", ifname(*i)))
                    .collect(),
                backup: r.backup.as_ref().and_then(|b| match b.tunnel {
                    Some(pq) => Some(format!("tunnel {pq}")),
                    None => b.next_hop.map(|(a, i)| {
                        let mut s = format!("{a} dev {}", ifname(i));
                        if !b.labels.is_empty() {
                            s = format!("{s} labels {}", label_text(Some(&b.labels)));
                        }
                        s
                    }),
                }),
                labels: if r.labels.is_empty() {
                    Vec::new()
                } else {
                    r.next_hops
                        .iter()
                        .map(|h| label_text(r.labels.get(h).map(Vec::as_slice)))
                        .collect()
                },
            })
            .collect()
    }
}

/// A label stack as `show isis route` prints it: `a/b`, `implicit-null`
/// for an empty stack (PHP), `-` for a plain IP hop.
fn label_text(stack: Option<&[u32]>) -> String {
    match stack {
        None => "-".into(),
        Some([]) => "implicit-null".into(),
        Some(s) => s.iter().map(u32::to_string).collect::<Vec<_>>().join("/"),
    }
}

/// The TLVs of `tlvs` but the authentication TLV.
fn unsigned(tlvs: &[Tlv]) -> impl Iterator<Item = &Tlv> {
    tlvs.iter().filter(|t| !matches!(t, Tlv::Authentication(_)))
}

/// Encodes an SNP whose TLVs are `tlvs` and, with `keys`, adds the
/// authentication TLV and signs it.
fn signed(
    tlvs: &mut Vec<Tlv>,
    keys: Option<&KeySet>,
    encode: impl FnOnce(Vec<Tlv>) -> Vec<u8>,
) -> Vec<u8> {
    if let Some(k) = keys {
        k.add_placeholder(tlvs);
    }
    let mut pdu = encode(std::mem::take(tlvs));
    if let Some(k) = keys {
        k.sign(&mut pdu);
    }
    pdu
}

/// CSNPs covering `headers` (sorted by LSP ID): contiguous ranges from
/// `00..00` to `ff..ff`, each PDU at most `mtu_pdu` bytes (the
/// authentication TLV excluded), signed with `keys`.
fn csnps(
    level: IsisLevel,
    source: LanId,
    headers: &[LspEntry],
    mtu_pdu: usize,
    dst: [u8; 6],
    keys: Option<&KeySet>,
) -> Vec<Tx> {
    let per_pdu = ((mtu_pdu.saturating_sub(33)) / 242).max(1) * ENTRIES_PER_TLV;
    let chunks: Vec<&[LspEntry]> = if headers.is_empty() {
        vec![&[]]
    } else {
        headers.chunks(per_pdu).collect()
    };
    let mut out = Vec::new();
    let mut start = LspId::default();
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let end = if last {
            ID_MAX
        } else {
            chunk.last().map_or(ID_MAX, |h| h.lsp_id)
        };
        let mut tlvs = if chunk.is_empty() {
            Vec::new()
        } else {
            vec![Tlv::LspEntries(chunk.to_vec())]
        };
        out.push(Tx {
            pdu: signed(&mut tlvs, keys, |tlvs| {
                Csnp {
                    level,
                    source,
                    start,
                    end,
                    tlvs,
                }
                .encode()
            }),
            dst,
        });
        if let Some(n) = successor(end) {
            start = n;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::originate::{AdjInfo, CircuitInfo};
    use crate::packet::decode;

    fn sid(n: u8) -> SystemId {
        SystemId([0, 0, 0, 0, 0, n])
    }

    fn cfg(n: u8) -> InstanceCfg {
        InstanceCfg {
            srv6_locators: Vec::new(),
            system_id: sid(n),
            areas: vec![vec![0x49, 0, 1]],
            hostname: Some(format!("r{n}")),
            is_type: IsisType::Level1And2,
            overload: false,
            leak_l2_into_l1: false,
            redistribute_metric: 0,
            auth: [None, None],
            restart_mode: IsisRestartMode::Helper,
            restart_timers: (3, 60, 60),
            mt_ipv6: false,
            segment_routing: None,
            lfa: false,
            remote_lfa: false,
            ti_lfa: None,
            links: std::collections::BTreeMap::new(),
        }
    }

    fn view(network: IsisNetworkType, up: bool, dis: bool) -> CircuitView {
        CircuitView {
            network,
            levels: [true, true],
            up: [up, up],
            is_dis: [dis, dis],
            source: LanId {
                system_id: sid(1),
                pseudonode: 3,
            },
            mtu: 1500,
        }
    }

    fn info(adj: bool) -> OwnInfo {
        OwnInfo {
            system_id: sid(1),
            areas: vec![vec![0x49, 0, 1]],
            hostname: Some("r1".into()),
            is_type: Some(IsisType::Level1And2),
            lsp_size: 1497,
            circuits: vec![CircuitInfo {
                name: "eth1".into(),
                ifindex: 2,
                network: IsisNetworkType::PointToPoint,
                levels: [true, true],
                metric: [10, 10],
                circuit_id: 3,
                prefixes: vec!["10.0.0.1/24".parse().unwrap()],
                adjacencies: if adj {
                    [IsisLevel::L1, IsisLevel::L2]
                        .map(|level| AdjInfo {
                            level,
                            system_id: sid(2),
                            nh4: Some("10.0.0.2".parse().unwrap()),
                            nh6: None,
                            global6: None,
                            remote_id: None,
                            mt_ipv6: false,
                            adj_sid: [None, None],
                        })
                        .to_vec()
                } else {
                    vec![]
                },
                dis: [None, None],
                is_dis: [false, false],
                attrs: LinkAttrs::default(),
                srlg: vec![],
            }],
            ..Default::default()
        }
    }

    fn engine() -> (Engine, Instant) {
        let now = Instant::now();
        let mut e = Engine::new(Timers::default());
        e.set_config(Some(cfg(1)), now);
        e.update_circuit(
            "eth1",
            &view(IsisNetworkType::PointToPoint, true, false),
            now,
        );
        (e, now)
    }

    fn remote_lsp(level: IsisLevel, n: u8, seq: u32, life: u16) -> (Lsp, Vec<u8>) {
        let mut lsp = Lsp {
            level,
            remaining_lifetime: life,
            lsp_id: LspId {
                system_id: sid(n),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: seq,
            checksum: 0,
            flags: 3,
            tlvs: vec![Tlv::Hostname(format!("r{n}"))],
        };
        if life == 0 {
            lsp.tlvs.clear();
        }
        seal(lsp, None)
    }

    fn feed(e: &mut Engine, lsp: &(Lsp, Vec<u8>), now: Instant) {
        e.on_pdu("eth1", Pdu::Lsp(lsp.0.clone()), &lsp.1, now);
    }

    fn sent(e: &mut Engine, now: Instant) -> Vec<Pdu> {
        e.poll_tx("eth1", now)
            .iter()
            .map(|t| decode(&t.pdu).unwrap())
            .collect()
    }

    fn lsps(p: &[Pdu]) -> Vec<&Lsp> {
        p.iter()
            .filter_map(|p| match p {
                Pdu::Lsp(l) => Some(l),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_new_lsp_is_installed_flooded_elsewhere_and_acked_on_p2p() {
        let (mut e, now) = engine();
        e.update_circuit(
            "eth2",
            &view(IsisNetworkType::PointToPoint, true, false),
            now,
        );
        let l = remote_lsp(IsisLevel::L2, 2, 5, 1000);
        feed(&mut e, &l, now);
        let id = l.0.lsp_id;
        let entry = &e.db[1].map[&id];
        assert!(entry.srm.contains_key("eth2") && !entry.srm.contains_key("eth1"));
        // eth1 acknowledges with a PSNP; eth2 gets the LSP.
        let p = sent(&mut e, now);
        assert!(p
            .iter()
            .any(|x| matches!(x, Pdu::Psnp(s) if entries_of(&s.tlvs)[0].sequence == 5)));
        let p2 = e.poll_tx("eth2", now);
        assert!(p2
            .iter()
            .any(|t| matches!(decode(&t.pdu), Ok(Pdu::Lsp(l)) if l.sequence == 5)));
    }

    #[test]
    fn an_older_lsp_makes_us_send_ours_and_the_same_one_clears_srm() {
        let (mut e, now) = engine();
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 5, 1000), now);
        let id = remote_lsp(IsisLevel::L2, 2, 5, 1000).0.lsp_id;
        // Same: SRM on eth1 stays clear, nothing to resend.
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 5, 1000), now);
        assert!(!e.db[1].map[&id].srm.contains_key("eth1"));
        // Older: SRM set on eth1, we send our copy (seq 5).
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 4, 1000), now);
        assert!(e.db[1].map[&id].srm.contains_key("eth1"));
        let p = sent(&mut e, now);
        assert!(lsps(&p).iter().any(|l| l.sequence == 5));
    }

    #[test]
    fn a_bad_checksum_is_dropped_and_a_zero_checksum_purge_of_an_unknown_lsp_is_acked_only() {
        let (mut e, now) = engine();
        let mut l = remote_lsp(IsisLevel::L2, 2, 5, 1000);
        l.1[30] ^= 0xff;
        feed(&mut e, &l, now);
        assert!(e.db[1].map.is_empty());
        assert_eq!(e.stats.bad_checksum, 1);
        let mut p = remote_lsp(IsisLevel::L2, 9, 7, 0);
        p.0.checksum = 0;
        p.1[24] = 0;
        p.1[25] = 0;
        feed(&mut e, &p, now);
        assert!(e.db[1].map.is_empty());
        let out = sent(&mut e, now);
        assert!(out.iter().any(|x| matches!(x, Pdu::Psnp(_))));
    }

    #[test]
    fn a_purge_replaces_the_lsp_and_is_flooded() {
        let (mut e, now) = engine();
        e.update_circuit(
            "eth2",
            &view(IsisNetworkType::PointToPoint, true, false),
            now,
        );
        let l = remote_lsp(IsisLevel::L2, 2, 5, 1000);
        feed(&mut e, &l, now);
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 6, 0), now);
        let entry = &e.db[1].map[&l.0.lsp_id];
        assert!(entry.is_purged());
        assert_eq!(entry.lsp.sequence, 6);
        assert!(entry.srm.contains_key("eth2"));
    }

    #[test]
    fn a_csnp_requests_what_is_missing_and_resends_what_is_not_listed() {
        let (mut e, now) = engine();
        let ours = remote_lsp(IsisLevel::L2, 2, 5, 1000);
        feed(&mut e, &ours, now);
        e.poll_tx("eth1", now);
        let theirs = remote_lsp(IsisLevel::L2, 3, 9, 800).0;
        let csnp = Csnp {
            level: IsisLevel::L2,
            source: LanId {
                system_id: sid(9),
                pseudonode: 0,
            },
            start: LspId::default(),
            end: ID_MAX,
            tlvs: vec![Tlv::LspEntries(vec![LspEntry {
                remaining_lifetime: 800,
                lsp_id: theirs.lsp_id,
                sequence: 9,
                checksum: theirs.checksum,
            }])],
        };
        e.on_pdu("eth1", Pdu::Csnp(csnp), &[], now);
        // We lack system 3: a PSNP request with sequence 0; system 2 is not
        // listed: SRM.
        assert!(e.db[1].map[&ours.0.lsp_id].srm.contains_key("eth1"));
        let p = sent(&mut e, now);
        let req = p
            .iter()
            .find_map(|x| match x {
                Pdu::Psnp(s) => Some(entries_of(&s.tlvs)),
                _ => None,
            })
            .unwrap();
        assert_eq!((req[0].lsp_id, req[0].sequence), (theirs.lsp_id, 0));
        assert!(lsps(&p).iter().any(|l| l.lsp_id == ours.0.lsp_id));
    }

    #[test]
    fn p2p_retransmits_until_a_psnp_and_broadcast_sends_once() {
        let (mut e, now) = engine();
        let l = remote_lsp(IsisLevel::L2, 2, 5, 1000);
        e.update_circuit(
            "eth2",
            &view(IsisNetworkType::PointToPoint, true, false),
            now,
        );
        e.update_circuit("lan", &view(IsisNetworkType::Broadcast, true, false), now);
        feed(&mut e, &l, now);
        let id = l.0.lsp_id;
        let n_lsps = |e: &mut Engine, c: &str, at: Instant| {
            e.poll_tx(c, at)
                .iter()
                .filter(|t| matches!(decode(&t.pdu), Ok(Pdu::Lsp(_))))
                .count()
        };
        assert_eq!(n_lsps(&mut e, "eth2", now), 1);
        assert_eq!(n_lsps(&mut e, "eth2", now + Duration::from_secs(1)), 0);
        assert_eq!(n_lsps(&mut e, "eth2", now + Duration::from_secs(6)), 1);
        // The PSNP ack clears it.
        let ack = Psnp {
            level: IsisLevel::L2,
            source: LanId {
                system_id: sid(2),
                pseudonode: 0,
            },
            tlvs: vec![Tlv::LspEntries(vec![LspEntry {
                remaining_lifetime: 900,
                lsp_id: id,
                sequence: 5,
                checksum: l.0.checksum,
            }])],
        };
        e.on_pdu("eth2", Pdu::Psnp(ack), &[], now);
        assert_eq!(n_lsps(&mut e, "eth2", now + Duration::from_secs(20)), 0);
        // Broadcast: one send, flag gone.
        assert_eq!(n_lsps(&mut e, "lan", now), 1);
        assert!(!e.db[1].map[&id].srm.contains_key("lan"));
    }

    #[test]
    fn our_lsps_are_originated_refreshed_changed_and_purged() {
        let (mut e, now) = engine();
        e.regenerate(&info(true), now);
        let ours = LspId {
            system_id: sid(1),
            pseudonode: 0,
            fragment: 0,
        };
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 1);
        assert!(e.db[1].map[&ours].own);
        // Unchanged: no new sequence.
        e.regenerate(&info(true), now + Duration::from_secs(10));
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 1);
        // Refresh at 900 s.
        e.regenerate(&info(true), now + Duration::from_secs(901));
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 2);
        // A change.
        e.regenerate(&info(false), now + Duration::from_secs(910));
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 3);
        // The level goes away: purged with a higher sequence.
        let mut gone = info(false);
        gone.is_type = Some(IsisType::Level2);
        e.regenerate(&gone, now + Duration::from_secs(920));
        let l1 = &e.db[0].map[&ours];
        assert!(l1.is_purged());
        assert!(l1.lsp.sequence > 1);
    }

    #[test]
    fn a_newer_copy_of_our_lsp_makes_us_re_originate_above_it() {
        let (mut e, now) = engine();
        e.regenerate(&info(true), now);
        let ours = LspId {
            system_id: sid(1),
            pseudonode: 0,
            fragment: 0,
        };
        let mut theirs = e.db[1].map[&ours].lsp.clone();
        theirs.sequence = 57;
        let (theirs, raw) = seal(theirs, None);
        e.on_pdu("eth1", Pdu::Lsp(theirs), &raw, now);
        assert!(e.force_regen);
        e.regenerate(&info(true), now + Duration::from_secs(1));
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 58);
    }

    #[test]
    fn an_older_copy_of_our_lsp_is_answered_with_ours_and_an_unknown_one_is_purged() {
        let (mut e, now) = engine();
        e.regenerate(&info(true), now);
        let ours = LspId {
            system_id: sid(1),
            pseudonode: 0,
            fragment: 0,
        };
        let mut old = e.db[1].map[&ours].lsp.clone();
        old.sequence = 0;
        let (old, raw) = seal(old, None);
        e.on_pdu("eth1", Pdu::Lsp(old), &raw, now);
        assert!(e.db[1].map[&ours].srm.contains_key("eth1"));
        // A fragment we do not originate.
        let stray = LspId {
            fragment: 9,
            ..ours
        };
        let mut s = e.db[1].map[&ours].lsp.clone();
        s.lsp_id = stray;
        s.sequence = 4;
        let (s, raw) = seal(s, None);
        e.on_pdu("eth1", Pdu::Lsp(s), &raw, now);
        let purged = &e.db[1].map[&stray];
        assert!(purged.is_purged());
        assert_eq!(purged.lsp.sequence, 4);
    }

    #[test]
    fn the_dis_sends_a_csnp_every_interval_and_p2p_one_at_adjacency_up() {
        let (mut e, now) = engine();
        e.update_circuit("lan", &view(IsisNetworkType::Broadcast, true, true), now);
        e.regenerate(&info(true), now);
        let first = e.poll_tx("lan", now);
        assert!(first
            .iter()
            .any(|t| matches!(decode(&t.pdu), Ok(Pdu::Csnp(_)))));
        assert_eq!(e.poll_tx("lan", now + Duration::from_secs(5)), []);
        let again = e.poll_tx("lan", now + Duration::from_secs(10));
        assert!(again
            .iter()
            .any(|t| matches!(decode(&t.pdu), Ok(Pdu::Csnp(_)))));
        // P2P: one CSNP when the adjacency came up, none after.
        let p = sent(&mut e, now);
        assert!(p.iter().any(|x| matches!(x, Pdu::Csnp(_))));
        assert!(!sent(&mut e, now + Duration::from_secs(30))
            .iter()
            .any(|x| matches!(x, Pdu::Csnp(_))));
    }

    #[test]
    fn a_reversed_csnp_range_is_ignored() {
        let (mut e, now) = engine();
        let csnp = Csnp {
            level: IsisLevel::L2,
            source: LanId::default(),
            start: ID_MAX,
            end: LspId::default(),
            tlvs: vec![],
        };
        e.on_pdu("eth1", Pdu::Csnp(csnp), &[], now);
    }

    #[test]
    fn csnp_ranges_are_contiguous_and_cover_everything() {
        let headers: Vec<LspEntry> = (1..=40u8)
            .map(|n| LspEntry {
                remaining_lifetime: 100,
                lsp_id: LspId {
                    system_id: sid(n),
                    pseudonode: 0,
                    fragment: 0,
                },
                sequence: 1,
                checksum: 1,
            })
            .collect();
        let tx = csnps(IsisLevel::L2, LanId::default(), &headers, 130, [0; 6], None);
        assert!(tx.len() > 1);
        let mut prev_end = None;
        let mut n = 0;
        for t in &tx {
            let Ok(Pdu::Csnp(c)) = decode(&t.pdu) else {
                panic!()
            };
            match prev_end {
                None => assert_eq!(c.start, LspId::default()),
                Some(p) => assert_eq!(Some(c.start), successor(p)),
            }
            n += entries_of(&c.tlvs).len();
            prev_end = Some(c.end);
        }
        assert_eq!(n, 40);
        assert_eq!(prev_end, Some(ID_MAX));
    }

    #[test]
    fn spf_follows_the_lsdb_and_reports_leak_changes() {
        let (mut e, now) = engine();
        let mut i = info(true);
        let mut far = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1000,
            lsp_id: LspId {
                system_id: sid(2),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs: vec![
                Tlv::AreaAddresses(vec![vec![0x49, 0, 2]]),
                Tlv::ExtendedIsReach(vec![crate::packet::IsReach {
                    neighbor: LanId {
                        system_id: sid(1),
                        pseudonode: 0,
                    },
                    metric: 10,
                    sub_tlvs: vec![],
                }]),
                Tlv::ExtendedIpReach(vec![crate::packet::IpReach4 {
                    metric: 1,
                    up_down: false,
                    prefix: "192.0.2.0/24".parse().unwrap(),
                    sub_tlvs: vec![],
                }]),
            ],
        };
        far.checksum = 0;
        let (far, raw) = seal(far, None);
        e.on_pdu("eth1", Pdu::Lsp(far), &raw, now);
        assert!(e.spf_ready(now + Duration::from_secs(1)));
        i.attached = false;
        let changed = e.run_spf(&i);
        assert!(
            changed,
            "an L2 system in another area sets the attached bit"
        );
        assert!(e.attached);
        let routes = e.rib_routes();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].metric, 11);
        assert_eq!(
            routes[0].next_hops,
            vec![("10.0.0.2".parse().unwrap(), Some(2))]
        );
        assert!(!e.run_spf(&i), "the same input changes nothing");
        assert_eq!(
            e.route_summaries(&|_| "eth1".into())[0].next_hops,
            vec!["10.0.0.2 dev eth1"]
        );
    }

    /// RFC 8667 through the engine: labels on the route, the ILM (egress,
    /// PHP pop, Adj-SID pop), the summary, the conflict log state.
    #[test]
    fn segment_routing_labels_the_routes_and_builds_the_ilm() {
        use crate::packet::{sr, IpReach4, PrefixSid, RouterCap, SidLabel, SrCapabilities};
        let (mut e, now) = engine();
        let sid_of = |flags, index| {
            PrefixSid {
                flags,
                algorithm: 0,
                sid: SidLabel::Index(index),
            }
            .encode()
        };
        let pfx = |p: &str, sub: Vec<u8>| IpReach4 {
            metric: 1,
            up_down: false,
            prefix: p.parse().unwrap(),
            sub_tlvs: sub,
        };
        let two = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1000,
            lsp_id: LspId {
                system_id: sid(2),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs: vec![
                Tlv::RouterCapability(RouterCap::sr(
                    "192.0.2.2".parse().unwrap(),
                    0,
                    &SrCapabilities {
                        flags: sr::CAP_I,
                        srgb: vec![(20000, 100)],
                    },
                    &[0],
                )),
                Tlv::ExtendedIsReach(vec![crate::packet::IsReach {
                    neighbor: LanId {
                        system_id: sid(1),
                        pseudonode: 0,
                    },
                    metric: 10,
                    sub_tlvs: vec![],
                }]),
                Tlv::ExtendedIpReach(vec![
                    pfx("192.0.2.2/32", sid_of(sr::PREFIX_N | sr::PREFIX_P, 2)),
                    // Our own index: a conflict 1 wins.
                    pfx("192.0.2.9/32", sid_of(sr::PREFIX_N, 1)),
                ]),
            ],
        };
        e.db[1].install(two, None, now, false, &[]);
        let mut i = info(true);
        i.is_type = Some(IsisType::Level2);
        i.circuits[0].prefixes.push("192.0.2.1/32".parse().unwrap());
        for a in &mut i.circuits[0].adjacencies {
            a.adj_sid = [Some(24000), None];
        }
        let own = nos_proto::schema::IsisPrefixSid {
            prefix: "192.0.2.1/32".parse().unwrap(),
            index: 1,
            no_php: false,
            explicit_null: false,
            flex_sids: vec![],
        };
        i.sr = Some(nos_proto::schema::IsisSegmentRouting {
            enabled: true,
            prefix_sids: vec![own],
            ..Default::default()
        });
        // Our LSP, so our SID is in the database too.
        e.regenerate(&i, now);
        e.run_spf(&i);
        let r = e
            .rib_routes()
            .into_iter()
            .find(|r| r.prefix.to_string() == "192.0.2.2/32")
            .unwrap();
        assert_eq!(r.next_hop_labels, vec![vec![20002]]);
        let s = e.route_summaries(&|_| "eth1".into());
        let row = |p: &str| s.iter().find(|x| x.prefix == p).unwrap().labels.clone();
        assert_eq!(row("192.0.2.2/32"), vec!["20002"]);
        assert_eq!(row("192.0.2.9/32"), Vec::<String>::new());
        assert_eq!(e.conflicts.len(), 1);
        let ilm = e.ilm();
        let labels: Vec<u32> = ilm.iter().map(|x| x.label).collect();
        assert_eq!(labels, vec![16001, 16002, 24000]);
        assert!(ilm[0].hops.is_empty(), "our SID: egress");
        assert_eq!(ilm[1].hops[0].labels, vec![20002]);
        assert_eq!(ilm[2].hops[0].gateway.to_string(), "10.0.0.2");
        let summary = e.sr_summary();
        assert_eq!(summary.srgb.len(), 2, "theirs and ours");
        assert!(summary
            .prefix_sids
            .iter()
            .any(|p| p.prefix == "192.0.2.1/32" && p.label == Some(16001)));
        // Off: no labels, empty ILM.
        i.sr = None;
        e.run_spf(&i);
        assert_eq!(e.ilm(), vec![]);
        assert!(e.rib_routes().iter().all(|r| r.next_hop_labels.is_empty()));
        assert_eq!(e.conflicts, BTreeSet::new());
        assert_eq!(label_text(None), "-");
        assert_eq!(label_text(Some(&[])), "implicit-null");
        assert_eq!(label_text(Some(&[1, 2])), "1/2");
    }

    /// Installs in `level` the LSP of system `n` next to us, advertising
    /// `algorithms`, `fad` and a flexible SID.
    fn flex_neighbor(e: &mut Engine, level: IsisLevel, n: u8, algorithms: &[u8], fad: Option<Fad>) {
        use crate::packet::{
            sr, IpReach4, IsReach, PrefixSid, RouterCap, SidLabel, SrCapabilities,
        };
        let id = "192.0.2.2".parse().unwrap();
        let caps = SrCapabilities {
            flags: sr::CAP_I,
            srgb: vec![(20000, 1000)],
        };
        let sid_of = |algorithm, i| {
            PrefixSid {
                flags: sr::PREFIX_N | sr::PREFIX_P,
                algorithm,
                sid: SidLabel::Index(i),
            }
            .encode()
        };
        let mut tlvs = vec![
            Tlv::RouterCapability(RouterCap::sr(id, 0, &caps, algorithms)),
            Tlv::ExtendedIsReach(vec![IsReach {
                neighbor: LanId {
                    system_id: sid(1),
                    pseudonode: 0,
                },
                metric: 10,
                sub_tlvs: vec![],
            }]),
            Tlv::ExtendedIpReach(vec![IpReach4 {
                metric: 0,
                up_down: false,
                prefix: "192.0.2.2/32".parse().unwrap(),
                sub_tlvs: [sid_of(0, 2), sid_of(128, 102)].concat(),
            }]),
        ];
        tlvs.extend(fad.map(|f| Tlv::RouterCapability(RouterCap::fad(id, &f))));
        let lsp = Lsp {
            level,
            remaining_lifetime: 1000,
            lsp_id: LspId {
                system_id: sid(n),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs,
        };
        e.db[idx(level)].install(lsp, None, Instant::now(), false, &[]);
    }

    fn flex_info(advertise: bool) -> OwnInfo {
        let mut i = info(true);
        i.sr = Some(nos_proto::schema::IsisSegmentRouting {
            enabled: true,
            prefix_sids: vec![nos_proto::schema::IsisPrefixSid {
                prefix: "192.0.2.1/32".parse().unwrap(),
                index: 1,
                flex_sids: vec![nos_proto::OspfFlexSid {
                    algorithm: 128,
                    index: 101,
                    no_php: false,
                    explicit_null: false,
                }],
                ..Default::default()
            }],
            flex_algorithms: vec![nos_proto::FlexAlgorithm {
                id: 128,
                priority: Some(50),
                advertise_definition: advertise,
                ..Default::default()
            }],
            ..Default::default()
        });
        i
    }

    /// RFC 9350 section 5.3, per level: no definition or one we do not build
    /// keeps us out, and one counts whatever its originator takes part in.
    #[test]
    fn a_flexible_algorithm_needs_a_supported_definition_per_level() {
        let labels = |e: &Engine| e.ilm().iter().map(|x| x.label).collect::<Vec<_>>();
        let fad = Fad {
            algorithm: 128,
            priority: 100,
            ..Default::default()
        };
        let i = flex_info(false);
        // No definition at all.
        let (mut e, _) = engine();
        flex_neighbor(&mut e, IsisLevel::L2, 2, &[0, 128], None);
        e.run_spf(&i);
        assert_eq!(e.algorithms, [Vec::<u8>::new(), vec![]]);
        assert_eq!(labels(&e), [16001, 16002]);
        // Defined in level 2 by a router that takes part: we do too, there.
        let (mut e, _) = engine();
        flex_neighbor(&mut e, IsisLevel::L1, 2, &[0, 128], None);
        flex_neighbor(&mut e, IsisLevel::L2, 2, &[0, 128], Some(fad.clone()));
        assert!(e.run_spf(&i), "our LSP changes");
        assert_eq!(e.algorithms, [vec![], vec![128]]);
        assert_eq!(labels(&e), [16001, 16002, 16101, 16102]);
        let hop = &e.ilm()[3].hops[0];
        assert_eq!(
            (hop.gateway.to_string(), &hop.labels),
            ("10.0.0.2".into(), &vec![20102])
        );
        // No IP route comes of it.
        assert_eq!(e.rib_routes().len(), 1);
        assert_eq!(
            e.flex_state[&(IsisLevel::L1, 128)],
            Err("no-fad"),
            "level 1 has none"
        );
        // The originator does not take part: its definition counts all the
        // same (so we announce), but no path crosses it.
        let (mut e, _) = engine();
        flex_neighbor(&mut e, IsisLevel::L2, 2, &[0], Some(fad.clone()));
        e.run_spf(&i);
        assert_eq!(e.algorithms, [vec![], vec![128]]);
        assert_eq!(labels(&e), [16001, 16002, 16101]);
        // A definition we cannot build: out.
        let (mut e, _) = engine();
        let bad = Fad {
            flags: vec![0x40],
            ..fad.clone()
        };
        flex_neighbor(&mut e, IsisLevel::L2, 2, &[0, 128], Some(bad));
        e.run_spf(&i);
        assert_eq!(e.algorithms, [Vec::<u8>::new(), vec![]]);
        // Ours, before our LSP carries it, in both levels; the neighbor's in
        // level 2 has the higher priority.
        let (mut e, now) = engine();
        flex_neighbor(&mut e, IsisLevel::L2, 2, &[0, 128], Some(fad));
        let mut i = flex_info(true);
        e.run_spf(&i);
        assert_eq!(e.algorithms, [vec![128], vec![128]]);
        assert_eq!(e.fad_winners[0][&128], sid(1));
        assert_eq!(e.fad_winners[1][&128], sid(2));
        // Announced, and shown.
        i.algorithms.clone_from(&e.algorithms);
        e.regenerate(&i, now);
        assert!(!e.run_spf(&i), "stable");
        let s = e.sr_summary();
        let ours: Vec<_> = s
            .algorithms
            .iter()
            .filter(|a| a.system_id == sid(1).to_string())
            .map(|a| (a.level, a.algorithms.clone()))
            .collect();
        assert_eq!(
            ours,
            [(IsisLevel::L1, vec![0, 128]), (IsisLevel::L2, vec![0, 128])]
        );
        let win: Vec<_> = s
            .flex_definitions
            .iter()
            .map(|d| (d.level, d.system_id.clone(), d.winning))
            .collect();
        assert_eq!(
            win,
            [
                (IsisLevel::L1, sid(1).to_string(), true),
                (IsisLevel::L2, sid(1).to_string(), false),
                (IsisLevel::L2, sid(2).to_string(), true)
            ]
        );
        assert!(s.flex_sids.iter().any(|f| f.label == Some(20102)));
        assert!(s.prefix_sids.iter().all(|p| p.label != Some(20102)));
        // Not configured any more.
        i.sr.as_mut().unwrap().flex_algorithms.clear();
        assert!(e.run_spf(&i));
        assert!(e.flex_state.is_empty());
        assert_eq!(labels(&e), [16001, 16002]);
    }

    /// #2058: the locator of a flexible algorithm is an IP route while we take
    /// part, is never leaked, and gives way to a prefix reachability entry.
    #[test]
    fn a_flexible_srv6_locator_is_a_route_and_stays_in_its_level() {
        use crate::packet::{IpReach6, Srv6Loc};
        let locator = |algorithm, p: &str| Srv6Loc {
            metric: 1,
            flags: 0,
            algorithm,
            prefix: p.parse().unwrap(),
            sub_tlvs: vec![],
        };
        let (mut e, _) = engine();
        let mut i = flex_info(true);
        for a in &mut i.circuits[0].adjacencies {
            a.nh6 = Some("fe80::2".parse().unwrap());
        }
        for level in [IsisLevel::L1, IsisLevel::L2] {
            flex_neighbor(&mut e, level, 2, &[0, 128], None);
            let db = &mut e.db[idx(level)];
            let mut lsp = db.map.values().next().unwrap().lsp.clone();
            lsp.sequence += 1;
            lsp.tlvs.push(Tlv::Srv6Locator(
                0,
                vec![
                    locator(0, "fc00:0:2::/48"),
                    locator(128, "fc00:0:128::/48"),
                    locator(128, "fc00:0:129::/48"),
                ],
            ));
            lsp.tlvs.push(Tlv::Ipv6Reach(vec![IpReach6 {
                metric: 5,
                up_down: false,
                external: false,
                prefix: "fc00:0:129::/48".parse().unwrap(),
                sub_tlvs: vec![],
            }]));
            db.install(lsp, None, Instant::now(), false, &[]);
        }
        e.run_spf(&i);
        let v6 = |e: &Engine| -> Vec<(String, u32, IsisLevel)> {
            let r = e.rib_routes().into_iter();
            r.filter(|r| r.prefix.addr().is_ipv6())
                .map(|r| (r.prefix.to_string(), r.metric, r.level))
                .collect()
        };
        let l1 = IsisLevel::L1;
        assert_eq!(
            v6(&e),
            [
                ("fc00:0:2::/48".into(), 11, l1),
                ("fc00:0:129::/48".into(), 15, l1),
                ("fc00:0:128::/48".into(), 11, l1),
            ]
        );
        assert_eq!(e.route_summaries(&|_| "eth0".into()).len(), 4);
        let leaked: Vec<_> = e.leaked[1].iter().map(|l| l.prefix.to_string()).collect();
        assert!(leaked.contains(&"fc00:0:2::/48".to_string()));
        assert!(!leaked.contains(&"fc00:0:128::/48".to_string()));
        // Out of the algorithm: no route.
        i.sr.as_mut().unwrap().flex_algorithms.clear();
        e.run_spf(&i);
        assert_eq!(v6(&e).len(), 2);
    }

    #[test]
    fn an_end_x_without_an_adjacency_is_logged_once_and_forgotten() {
        let (mut e, _) = engine();
        let entry = BTreeSet::from([("l".to_string(), "eth0".to_string())]);
        e.log_end_x(entry.clone());
        assert_eq!(e.end_x_unidentified, entry);
        e.log_end_x(BTreeSet::new());
        assert!(e.end_x_unidentified.is_empty());
    }

    /// The three backup forms on the RIB wire and in `show isis route`, and
    /// the PQ-without-SID log state.
    #[test]
    fn backups_reach_the_rib_and_the_show() {
        use crate::spf::RouteBackup;
        let (mut e, _) = engine();
        let route = |p: &str, b: RouteBackup| Route {
            prefix: p.parse().unwrap(),
            metric: 20,
            level: IsisLevel::L2,
            external: false,
            up_down: false,
            next_hops: vec![("10.0.2.2".parse().unwrap(), 2)],
            synthetic: false,
            labels: BTreeMap::new(),
            sid: None,
            sid_srgb: None,
            backup: Some(b),
        };
        e.merged = vec![
            route(
                "10.255.0.2/32",
                RouteBackup {
                    next_hop: Some(("10.0.3.3".parse().unwrap(), 3)),
                    tunnel: None,
                    labels: vec![],
                },
            ),
            route(
                "10.255.0.3/32",
                RouteBackup {
                    next_hop: None,
                    tunnel: Some("10.255.0.4".parse().unwrap()),
                    labels: vec![],
                },
            ),
            route(
                "10.255.0.4/32",
                RouteBackup {
                    next_hop: Some(("10.0.3.3".parse().unwrap(), 3)),
                    tunnel: None,
                    labels: vec![21004, 3],
                },
            ),
        ];
        let rib = e.rib_routes();
        assert_eq!(rib[0].backup_next_hop, Some("10.0.3.3".parse().unwrap()));
        assert_eq!(rib[0].backup_interface_id, Some(3));
        assert_eq!(rib[1].backup_tunnel, Some("10.255.0.4".parse().unwrap()));
        assert_eq!(rib[1].backup_next_hop, None);
        assert_eq!(rib[2].backup_next_hop_labels, vec![21004, 3]);
        let show: Vec<Option<String>> = e
            .route_summaries(&|i| format!("eth{i}"))
            .into_iter()
            .map(|r| r.backup)
            .collect();
        assert_eq!(
            show,
            vec![
                Some("10.0.3.3 dev eth3".into()),
                Some("tunnel 10.255.0.4".into()),
                Some("10.0.3.3 dev eth3 labels 21004/3".into()),
            ]
        );
        e.spf[1].pq_without_sid = vec![sid(4)];
        e.log_conflicts();
        assert_eq!(e.pq_without_sid, BTreeSet::from([(IsisLevel::L2, sid(4))]));
    }

    #[test]
    fn mt_routes_join_the_mt_0_routes() {
        let (mut e, now) = engine();
        let mut i = info(true);
        i.mt_ipv6 = true;
        for a in &mut i.circuits[0].adjacencies {
            a.mt_ipv6 = true;
            a.nh6 = Some("fe80::2".parse().unwrap());
        }
        let back = vec![crate::packet::IsReach {
            neighbor: LanId {
                system_id: sid(1),
                pseudonode: 0,
            },
            metric: 10,
            sub_tlvs: vec![],
        }];
        let v6 = |p: &str| {
            vec![crate::packet::IpReach6 {
                metric: 1,
                up_down: false,
                external: false,
                prefix: p.parse().unwrap(),
                sub_tlvs: vec![],
            }]
        };
        let far = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1000,
            lsp_id: LspId {
                system_id: sid(2),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs: vec![
                Tlv::ExtendedIsReach(back.clone()),
                Tlv::MtIsReach(MT_IPV6, back),
                Tlv::ExtendedIpReach(vec![crate::packet::IpReach4 {
                    metric: 1,
                    up_down: false,
                    prefix: "192.0.2.0/24".parse().unwrap(),
                    sub_tlvs: vec![],
                }]),
                Tlv::MtIpv6Reach(MT_IPV6, v6("2001:db8::/64")),
                Tlv::Ipv6Reach(v6("2001:db8:9::/64")),
            ],
        };
        let (far, raw) = seal(far, None);
        e.on_pdu("eth1", Pdu::Lsp(far), &raw, now);
        e.run_spf(&i);
        let got: Vec<String> = e
            .rib_routes()
            .iter()
            .map(|r| r.prefix.to_string())
            .collect();
        assert_eq!(got, vec!["192.0.2.0/24", "2001:db8::/64"]);
    }

    #[test]
    fn a_circuit_that_goes_down_loses_its_flags() {
        let (mut e, now) = engine();
        let l = remote_lsp(IsisLevel::L2, 2, 5, 1000);
        e.update_circuit(
            "eth2",
            &view(IsisNetworkType::PointToPoint, true, false),
            now,
        );
        feed(&mut e, &l, now);
        assert!(e.db[1].map[&l.0.lsp_id].srm.contains_key("eth2"));
        e.update_circuit(
            "eth2",
            &view(IsisNetworkType::PointToPoint, false, false),
            now,
        );
        assert!(!e.db[1].map[&l.0.lsp_id].srm.contains_key("eth2"));
        // An LSP on a circuit without an adjacency is ignored.
        e.on_pdu("eth2", Pdu::Lsp(l.0.clone()), &l.1, now);
        e.remove_circuit("eth2", now);
        assert_eq!(e.poll_tx("eth2", now), []);
    }

    #[test]
    fn redistribution_edits_the_set() {
        use nos_proto::RedistributeUpdate::{Add, Full, Remove};
        let (mut e, _) = engine();
        let r = |p: &str| RedistributedRoute {
            attrs: None,
            prefix: p.parse().unwrap(),
            gateway: "10.0.0.2".parse().unwrap(),
            tag: None,
        };
        e.redistribute(Full(vec![r("192.0.2.0/24")]));
        e.redistribute(Add(r("198.51.100.0/24")));
        assert_eq!(e.redistributed(7).len(), 2);
        e.redistribute(Remove("192.0.2.0/24".parse().unwrap()));
        let v = e.redistributed(7);
        assert_eq!((v.len(), v[0].metric), (1, 7));
    }

    #[test]
    fn a_new_system_id_drops_the_database() {
        let (mut e, now) = engine();
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 5, 1000), now);
        e.set_config(Some(cfg(9)), now);
        assert!(e.db[1].map.is_empty());
        assert_eq!(e.database(now), []);
    }

    fn lan_engine() -> (Engine, Instant) {
        let now = Instant::now();
        let mut e = Engine::new(Timers::default());
        e.set_config(Some(cfg(1)), now);
        e.update_circuit("eth1", &view(IsisNetworkType::Broadcast, true, false), now);
        (e, now)
    }

    #[test]
    fn on_a_broadcast_circuit_receipt_is_not_acked_and_the_database_lists_everything() {
        let (mut e, now) = lan_engine();
        let l = remote_lsp(IsisLevel::L2, 2, 5, 1000);
        feed(&mut e, &l, now);
        // Same copy again, then an older one.
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 5, 1000), now);
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 4, 1000), now);
        assert!(e.db[1].map[&l.0.lsp_id].srm.contains_key("eth1"));
        assert!(e.circuits["eth1"].ssn[1].is_empty());
        let db = e.database(now);
        assert_eq!(db.len(), 1);
        assert_eq!(db[0].sequence, 5);
        e.remove_circuit("eth1", now);
        assert!(e.db[1].map[&l.0.lsp_id].srm.is_empty());
        e.remove_circuit("eth1", now);
    }

    #[test]
    fn own_lsp_copies_on_a_broadcast_circuit_and_unknown_purges() {
        let (mut e, now) = lan_engine();
        e.regenerate(&info(false), now);
        let ours = LspId {
            system_id: sid(1),
            pseudonode: 0,
            fragment: 0,
        };
        let base = e.db[1].map[&ours].lsp.clone();
        // The same copy clears SRM, an older one sets it, a newer one forces
        // a re-origination.
        for (seq, force) in [
            (base.sequence, false),
            (0, false),
            (base.sequence + 9, true),
        ] {
            let mut l = base.clone();
            l.sequence = seq;
            let (l, raw) = seal(l, None);
            e.on_pdu("eth1", Pdu::Lsp(l), &raw, now);
            assert_eq!(e.force_regen, force);
        }
        assert!(e.circuits["eth1"].ssn[1].is_empty());
        // A purge of a fragment we do not originate is only acknowledged.
        let mut stray = base;
        stray.lsp_id.fragment = 7;
        stray.remaining_lifetime = 0;
        stray.tlvs.clear();
        let (stray, raw) = seal(stray, None);
        let id = stray.lsp_id;
        e.on_pdu("eth1", Pdu::Lsp(stray), &raw, now);
        assert!(!e.db[1].map.contains_key(&id));
        // On point-to-point the same purge is acknowledged with a PSNP.
        let (mut p, now) = engine();
        let mut stray = LspId {
            fragment: 7,
            ..ours
        };
        stray.fragment = 7;
        let (purge, raw) = seal(
            Lsp {
                level: IsisLevel::L2,
                remaining_lifetime: 0,
                lsp_id: stray,
                sequence: 3,
                checksum: 0,
                flags: 3,
                tlvs: vec![],
            },
            None,
        );
        p.on_pdu("eth1", Pdu::Lsp(purge), &raw, now);
        assert!(sent(&mut p, now).iter().any(|x| matches!(x, Pdu::Psnp(_))));
    }

    // ---- authentication (#1967) -----------------------------------------

    fn keys(secret: &str) -> KeySet {
        use nos_proto::schema::IsisAuthAlgorithm;
        KeySet::new(
            vec![crate::auth::Key::new(
                1,
                IsisAuthAlgorithm::HmacSha256,
                secret.as_bytes(),
            )],
            1,
            false,
        )
        .unwrap()
    }

    fn auth_engine(k: &KeySet) -> (Engine, Instant) {
        let (mut e, now) = engine();
        e.set_config(
            Some(InstanceCfg {
                auth: [Some(k.clone()), Some(k.clone())],
                ..cfg(1)
            }),
            now,
        );
        (e, now)
    }

    fn signed_lsp(k: &KeySet, n: u8, seq: u32, life: u16) -> (Lsp, Vec<u8>) {
        let (l, _) = remote_lsp(IsisLevel::L2, n, seq, life);
        seal(l, Some(k))
    }

    #[test]
    fn with_auth_every_pdu_we_send_is_signed_and_unsigned_ones_are_dropped() {
        let k = keys("area");
        let (mut e, now) = auth_engine(&k);
        assert!(e.regen_due(now));
        e.regenerate(&info(true), now);
        // An unsigned LSP is dropped and counted; a signed one is installed.
        feed(&mut e, &remote_lsp(IsisLevel::L2, 7, 1, 1000), now);
        assert_eq!(e.stats.auth_failures, [0, 1]);
        feed(&mut e, &remote_lsp(IsisLevel::L2, 7, 1, 1000), now);
        assert_eq!(e.stats.auth_failures, [0, 2], "every failure counts");
        let theirs = signed_lsp(&k, 8, 1, 1000);
        feed(&mut e, &theirs, now);
        assert_eq!(e.db[1].map.len(), 2);
        // Received LSPs are stored and flooded byte for byte.
        let id = theirs.0.lsp_id;
        assert_eq!(e.db[1].map[&id].raw, theirs.1);
        // An SNP without authentication is dropped too.
        e.on_pdu(
            "eth1",
            Pdu::Psnp(Psnp {
                level: IsisLevel::L1,
                source: LanId::default(),
                tlvs: vec![],
            }),
            &[],
            now,
        );
        assert_eq!(e.stats.auth_failures, [1, 2]);
        // Everything we send verifies: our LSPs, CSNPs, PSNPs.
        let tx = e.poll_tx("eth1", now);
        assert!(tx.len() >= 4);
        for t in &tx {
            assert_eq!(k.verify(&t.pdu), Ok(()), "{:?}", decode(&t.pdu));
        }
        let kinds: Vec<_> = tx.iter().map(|t| t.pdu[4]).collect();
        assert!(kinds.contains(&crate::packet::PDU_L2_CSNP));
        assert!(kinds.contains(&crate::packet::PDU_L2_PSNP));
        assert!(kinds.contains(&crate::packet::PDU_L2_LSP));
        // Room for the TLV 10: 5 + 32 bytes.
        assert_eq!(e.auth_overhead(), 37);
    }

    #[test]
    fn with_auth_purges_carry_the_tlv_and_bad_purges_are_refused() {
        let k = keys("area");
        let (mut e, now) = auth_engine(&k);
        feed(&mut e, &signed_lsp(&k, 7, 1, 1000), now);
        let id = remote_lsp(IsisLevel::L2, 7, 1, 1000).0.lsp_id;
        // An unauthenticated purge fails authentication.
        feed(&mut e, &remote_lsp(IsisLevel::L2, 7, 2, 0), now);
        assert!(!e.db[1].map[&id].is_purged());
        // A signed purge that carries another TLV is refused.
        let (mut p, _) = remote_lsp(IsisLevel::L2, 7, 2, 0);
        p.tlvs.push(Tlv::ProtocolsSupported(vec![0xcc]));
        feed(&mut e, &seal(p, Some(&k)), now);
        assert!(!e.db[1].map[&id].is_purged());
        assert_eq!(e.stats.auth_failures, [0, 1]);
        // A signed bare purge is accepted.
        feed(&mut e, &signed_lsp(&k, 7, 2, 0), now);
        assert!(e.db[1].map[&id].is_purged());
        // Our own purge of an aged-out LSP is signed.
        feed(&mut e, &signed_lsp(&k, 9, 1, 10), now);
        e.age(now + Duration::from_secs(11));
        let gone = remote_lsp(IsisLevel::L2, 9, 1, 10).0.lsp_id;
        assert!(e.db[1].map[&gone].is_purged());
        assert_eq!(k.verify(&e.db[1].map[&gone].raw), Ok(()));
        // An LSP of ours we no longer originate is purged, signed.
        let mut stray = signed_lsp(&k, 1, 4, 1000);
        stray.0.lsp_id.fragment = 9;
        let stray = seal(stray.0, Some(&k));
        feed(&mut e, &stray, now);
        let s = &e.db[1].map[&stray.0.lsp_id];
        assert!(s.is_purged());
        assert_eq!(k.verify(&s.raw), Ok(()));
    }

    #[test]
    fn a_key_change_re_signs_our_lsps_and_a_removed_level_purges_signed() {
        let a = keys("old");
        let (mut e, now) = auth_engine(&a);
        e.regenerate(&info(true), now);
        let ours = LspId {
            system_id: sid(1),
            pseudonode: 0,
            fragment: 0,
        };
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 1);
        assert_eq!(a.verify(&e.db[1].map[&ours].raw), Ok(()));
        // Unchanged content and keys: no new sequence (the TLV 10 is ignored).
        e.regenerate(&info(true), now + Duration::from_secs(10));
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 1);
        // New keys: re-originated at once, signed with them.
        let b = keys("new");
        e.set_config(
            Some(InstanceCfg {
                auth: [Some(b.clone()), Some(b.clone())],
                ..cfg(1)
            }),
            now,
        );
        assert!(e.regen_due(now));
        e.regenerate(&info(true), now + Duration::from_secs(11));
        assert_eq!(e.db[1].map[&ours].lsp.sequence, 2);
        assert_eq!(b.verify(&e.db[1].map[&ours].raw), Ok(()));
        // Level 1 goes away: the purge is signed.
        let mut gone = info(true);
        gone.is_type = Some(IsisType::Level2);
        e.regenerate(&gone, now + Duration::from_secs(20));
        let l1 = &e.db[0].map[&ours];
        assert!(l1.is_purged());
        assert_eq!(b.verify(&l1.raw), Ok(()));
    }

    #[test]
    fn an_own_lsp_failing_auth_with_a_higher_sequence_raises_ours() {
        let k = keys("now");
        let (mut e, now) = auth_engine(&k);
        e.regenerate(&info(true), now);
        // Our pre-restart LSP, signed with the old key, sequence 50.
        let (mut old, _) = remote_lsp(IsisLevel::L2, 1, 50, 1000);
        old.tlvs = vec![];
        let old = seal(old, Some(&keys("before")));
        feed(&mut e, &old, now);
        assert_eq!(e.stats.auth_failures, [0, 1]);
        assert_eq!(e.stats.auth_seq_raises, 1);
        assert!(e.regen_due(now));
        e.regenerate(&info(true), now + Duration::from_secs(1));
        assert_eq!(e.db[1].map[&old.0.lsp_id].lsp.sequence, 51);
        // A lower one, or one of another system, raises nothing.
        let (mut low, _) = remote_lsp(IsisLevel::L2, 1, 3, 1000);
        low.tlvs = vec![];
        feed(&mut e, &seal(low, Some(&keys("before"))), now);
        feed(&mut e, &signed_lsp(&keys("before"), 5, 90, 1000), now);
        assert_eq!(e.stats.auth_seq_raises, 1);
        assert_eq!(e.stats.auth_failures, [0, 3]);
    }

    #[test]
    fn a_level_without_its_secret_drops_everything_and_sends_nothing() {
        let now = Instant::now();
        let mut e = Engine::new(Timers::default());
        e.set_config(
            Some(InstanceCfg {
                auth: [Some(KeySet::unavailable(9)), None],
                ..cfg(1)
            }),
            now,
        );
        e.update_circuit(
            "eth1",
            &view(IsisNetworkType::PointToPoint, true, false),
            now,
        );
        let l1 = remote_lsp(IsisLevel::L1, 2, 1, 1000);
        let l2 = remote_lsp(IsisLevel::L2, 2, 1, 1000);
        feed(&mut e, &l1, now);
        feed(&mut e, &l2, now);
        assert_eq!(e.stats.auth_failures, [1, 0]);
        assert!(e.db[0].map.is_empty());
        assert_eq!(e.db[1].map.len(), 1);
        e.regenerate(&info(true), now);
        let p = sent(&mut e, now);
        assert_ne!(p.len(), 0);
        assert!(p.iter().all(|p| match p {
            Pdu::Lsp(x) => x.level == IsisLevel::L2,
            Pdu::Csnp(x) => x.level == IsisLevel::L2,
            Pdu::Psnp(x) => x.level == IsisLevel::L2,
            _ => true,
        }));
    }

    #[test]
    fn send_only_signs_but_accepts_unsigned_pdus_and_purges() {
        let mut k = keys("area");
        k.send_only = true;
        let (mut e, now) = auth_engine(&k);
        e.regenerate(&info(true), now);
        feed(&mut e, &remote_lsp(IsisLevel::L2, 7, 1, 1000), now);
        feed(&mut e, &remote_lsp(IsisLevel::L2, 7, 2, 0), now);
        let id = remote_lsp(IsisLevel::L2, 7, 1, 1000).0.lsp_id;
        assert!(e.db[1].map[&id].is_purged());
        assert_eq!(e.stats.auth_failures, [0, 0]);
        let strict = keys("area");
        for t in e.poll_tx("eth1", now) {
            assert_eq!(strict.verify(&t.pdu), Ok(()));
        }
    }

    // ---- RFC 8706 ----------------------------------------------------------

    fn restarter_cfg() -> InstanceCfg {
        InstanceCfg {
            restart_mode: IsisRestartMode::Restarter,
            restart_timers: (2, 30, 45),
            ..cfg(1)
        }
    }

    #[test]
    fn a_pending_restart_begins_with_the_config_only_for_a_restarter() {
        let now = Instant::now();
        let mut e = Engine::new(Timers::default());
        assert_eq!(e.hello_gr(), HelloGr::default());
        assert_eq!(e.restart_t1(), Duration::from_secs(3));
        e.pending_restart = Some((Phase::Restarting, true));
        e.set_config(Some(cfg(1)), now);
        assert_eq!(e.restart.phase(), Phase::Normal, "helper: no restart");
        assert_eq!(
            e.hello_gr(),
            HelloGr {
                enabled: true,
                own: Own::Normal
            }
        );
        e.pending_restart = Some((Phase::Restarting, true));
        e.set_config(Some(restarter_cfg()), now);
        assert_eq!(e.restart.phase(), Phase::Restarting);
        assert_eq!(e.hello_gr().own, Own::Restarting);
        assert_eq!(e.restart_t1(), Duration::from_secs(2));
        e.planned_shutdown = Some(45);
        assert_eq!(e.hello_gr().own, Own::Planned(45));
        let mut s = Engine::new(Timers::default());
        s.pending_restart = Some((Phase::Starting, false));
        s.set_config(Some(restarter_cfg()), now);
        assert_eq!(s.hello_gr().own, Own::Starting);
        s.set_config(
            Some(InstanceCfg {
                restart_mode: IsisRestartMode::Off,
                ..restarter_cfg()
            }),
            now,
        );
        assert!(!s.hello_gr().enabled);
    }

    #[test]
    fn restarting_keeps_our_old_lsp_and_syncs_from_the_csnp() {
        let now = Instant::now();
        let mut e = Engine::new(Timers::default());
        e.pending_restart = Some((Phase::Restarting, false));
        e.set_config(Some(restarter_cfg()), now);
        e.update_circuit(
            "eth1",
            &view(IsisNetworkType::PointToPoint, true, false),
            now,
        );
        e.restart_on_ra(20, now);
        assert_eq!(e.restart.t3_remaining(now), Some(20));
        // The helper's CSNP lists our old LSP and a neighbor's.
        let ours = remote_lsp(IsisLevel::L2, 1, 7, 1000);
        let theirs = remote_lsp(IsisLevel::L2, 2, 3, 1000);
        let csnp = Csnp {
            level: IsisLevel::L2,
            source: LanId::default(),
            start: LspId::default(),
            end: ID_MAX,
            tlvs: vec![Tlv::LspEntries(vec![
                LspEntry {
                    remaining_lifetime: 1000,
                    lsp_id: ours.0.lsp_id,
                    sequence: 7,
                    checksum: ours.0.checksum,
                },
                LspEntry {
                    remaining_lifetime: 1000,
                    lsp_id: theirs.0.lsp_id,
                    sequence: 3,
                    checksum: theirs.0.checksum,
                },
            ])],
        };
        e.on_pdu("eth1", Pdu::Csnp(csnp), &[], now);
        // Level 1 got no CSNP; level 2 waits for two LSPs.
        assert_eq!(e.restart_tick(now), []);
        // Our own LSP is installed as received, not purged.
        e.on_pdu("eth1", Pdu::Lsp(ours.0.clone()), &ours.1, now);
        let held = &e.db[1].map[&ours.0.lsp_id];
        assert_eq!((held.lsp.sequence, held.is_purged()), (7, false));
        feed(&mut e, &theirs, now);
        let csnp1 = Csnp {
            level: IsisLevel::L1,
            source: LanId::default(),
            start: LspId::default(),
            end: ID_MAX,
            tlvs: vec![],
        };
        e.on_pdu("eth1", Pdu::Csnp(csnp1), &[], now);
        let steps = e.restart_tick(now);
        assert_eq!(steps.last(), Some(&Step::Finished));
        assert!(e.force_regen);
        // Origination resumes above the old sequence number.
        e.regenerate(&info(true), now);
        assert_eq!(e.db[1].map[&ours.0.lsp_id].lsp.sequence, 8);
    }

    #[test]
    fn a_helper_floods_everything_and_a_csnp_to_the_restarting_neighbor() {
        let (mut e, now) = engine();
        feed(&mut e, &remote_lsp(IsisLevel::L2, 2, 1, 1000), now);
        sent(&mut e, now);
        assert_eq!(lsps(&sent(&mut e, now)).len(), 0);
        e.help_restart("eth1", IsisLevel::L2);
        e.help_restart("nope", IsisLevel::L2);
        let p = sent(&mut e, now);
        assert_eq!(lsps(&p).len(), 1);
        assert!(p
            .iter()
            .any(|p| matches!(p, Pdu::Csnp(c) if c.level == IsisLevel::L2)));
    }
}
