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
use std::time::Instant;

use nos_l2_socket::{ISIS_ALL_ISS, ISIS_ALL_L1, ISIS_ALL_L2};
use nos_proto::schema::{IsisNetworkType, IsisType};
use nos_proto::{IsisLevel, IsisLspSummary, IsisRoute, IsisRouteSummary, RedistributedRoute};
use tracing::{debug, info, warn};

use crate::lsdb::{build_purge, compare, purge_acceptable, seal, Cmp, Lsdb, Timers};
use crate::originate::{self, idx, Leaked, OwnInfo, Redist};
use crate::packet::{Csnp, LanId, Lsp, LspEntry, LspId, Pdu, Psnp, SystemId, Tlv};
use crate::spf::{self, Route, SpfResult};

/// LSPs sent per circuit per poll (about 130 a second at the 250 ms poll).
const LSPS_PER_POLL: usize = 32;
/// LSP entries one TLV 9 holds (255 / 16).
const ENTRIES_PER_TLV: usize = 15;

/// What the instance configuration says.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// The link-state engine.
#[derive(Debug)]
pub struct Engine {
    /// The instance configuration.
    pub cfg: Option<InstanceCfg>,
    /// The timers.
    pub timers: Timers,
    /// Authentication is configured (#1967): purges are checked harder.
    pub auth_on: bool,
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
    merged: Vec<Route>,
    /// The attached bit we advertise.
    pub attached: bool,
    /// The prefixes we leak per level.
    pub leaked: [Vec<Leaked>; 2],
    redistributed: BTreeMap<ipnet::IpNet, RedistributedRoute>,
    /// Counters.
    pub stats: EngineStats,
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
            auth_on: false,
            db: [Lsdb::new(IsisLevel::L1), Lsdb::new(IsisLevel::L2)],
            circuits: BTreeMap::new(),
            floor: HashMap::new(),
            own: [BTreeSet::new(), BTreeSet::new()],
            last_regen: None,
            force_regen: false,
            spf_due: None,
            spf: [SpfResult::default(), SpfResult::default()],
            merged: Vec::new(),
            attached: false,
            leaked: [Vec::new(), Vec::new()],
            redistributed: BTreeMap::new(),
            stats: EngineStats::default(),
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

    /// Applies the instance configuration; a new system ID drops everything.
    pub fn set_config(&mut self, cfg: Option<InstanceCfg>, now: Instant) {
        if self.cfg == cfg {
            return;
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
        match pdu {
            Pdu::Lsp(l) => self.on_lsp(circuit, l, raw, now),
            Pdu::Csnp(c) => self.on_csnp(circuit, &c, now),
            Pdu::Psnp(p) => self.on_psnp(circuit, &p, now),
            Pdu::IihLan(_) | Pdu::IihP2p(_) => {}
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
        if !purge_acceptable(&lsp, self.auth_on) {
            return;
        }
        lsp.remaining_lifetime = lsp.remaining_lifetime.min(crate::lsdb::MAX_AGE_WIRE);
        let id = lsp.lsp_id;
        if id.system_id == self.sid() {
            self.on_own_lsp(circuit, &lsp, now);
            return;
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
            let purge = build_purge(lsp, sid, host.as_deref(), None);
            let raw = purge.encode();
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
        let listed = entries_of(&csnp.tlvs);
        let mut mentioned = BTreeSet::new();
        for h in &listed {
            mentioned.insert(h.lsp_id);
            match self.db[l].map.get_mut(&h.lsp_id) {
                None => {
                    if h.remaining_lifetime != 0 && h.sequence != 0 {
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
                let per_pdu = ((mtu_pdu.saturating_sub(17)) / 242).max(1) * ENTRIES_PER_TLV;
                let all: Vec<LspEntry> = std::mem::take(&mut st.ssn[l]).into_values().collect();
                for chunk in all.chunks(per_pdu) {
                    out.push(Tx {
                        pdu: Psnp {
                            level,
                            source: view.source,
                            tlvs: vec![Tlv::LspEntries(chunk.to_vec())],
                        }
                        .encode(),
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
                out.extend(csnps(level, view.source, &headers, mtu_pdu, dst));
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
        for l in 0..2 {
            let level = level_of_idx(l);
            let desired = originate::build(info, level);
            let to = self.all_circuits(l);
            let refresh = std::time::Duration::from_secs(u64::from(self.timers.refresh));
            for (id, (flags, tlvs)) in &desired {
                let cur = self.db[l].map.get(id);
                let floor = self.floor.get(&(level, *id)).copied().unwrap_or(0);
                let same = cur.is_some_and(|e| {
                    !e.is_purged()
                        && e.lsp.flags == *flags
                        && e.lsp.tlvs == *tlvs
                        && e.lsp.sequence > floor
                });
                let refresh_due =
                    cur.is_some_and(|e| now.saturating_duration_since(e.originated) >= refresh);
                if same && !refresh_due {
                    continue;
                }
                let base = cur.map_or(0, |e| e.lsp.sequence).max(floor);
                if base == u32::MAX {
                    warn!(lsp = %id, "isis lsp sequence number exhausted");
                    continue;
                }
                let (lsp, raw) = seal(Lsp {
                    level,
                    remaining_lifetime: self.timers.max_age,
                    lsp_id: *id,
                    sequence: base + 1,
                    checksum: 0,
                    flags: *flags,
                    tlvs: tlvs.clone(),
                });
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
                let mut p = build_purge(&e.lsp, sid, host.as_deref(), None);
                p.sequence = e.lsp.sequence.saturating_add(1);
                let (p, raw) = seal(p);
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
            if self.db[l].age(now, &self.timers, sid, host.as_deref(), &all) {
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

    /// Runs the SPF of both levels; returns whether the leak or attached
    /// inputs of our own LSPs changed (the caller regenerates).
    pub fn run_spf(&mut self, info: &OwnInfo) -> bool {
        self.spf_due = None;
        self.stats.spf_runs += 1;
        for l in 0..2 {
            let level = level_of_idx(l);
            self.spf[l] = if info.runs(level) {
                spf::run(&self.db[l], info, level)
            } else {
                SpfResult::default()
            };
        }
        self.merged = spf::merge(&[&self.spf[0], &self.spf[1]]);
        let both = info.runs(IsisLevel::L1) && info.runs(IsisLevel::L2);
        let attached = both && self.spf[1].other_area;
        let mut leaked: [Vec<Leaked>; 2] = [Vec::new(), Vec::new()];
        if both {
            let conv = |v: Vec<(ipnet::IpNet, u32, bool)>| {
                v.into_iter()
                    .map(|(prefix, metric, up_down)| Leaked {
                        prefix,
                        metric,
                        up_down,
                    })
                    .collect::<Vec<_>>()
            };
            leaked[1] = conv(spf::leaked(&self.merged, IsisLevel::L2));
            if info.leak_l2_into_l1 {
                leaked[0] = conv(spf::leaked(&self.merged, IsisLevel::L1));
            }
        }
        let changed = attached != self.attached || leaked != self.leaked;
        self.attached = attached;
        self.leaked = leaked;
        changed
    }

    /// The routes to install, as the RIB wants them.
    #[must_use]
    pub fn rib_routes(&self) -> Vec<IsisRoute> {
        self.merged
            .iter()
            .map(|r| IsisRoute {
                prefix: r.prefix,
                next_hops: r.next_hops.iter().map(|(a, i)| (*a, Some(*i))).collect(),
                metric: r.metric,
                level: r.level,
                external: r.external,
                up_down: r.up_down,
                tag: None,
                next_hop_labels: Vec::new(),
                backup_next_hop: None,
                backup_interface_id: None,
                backup_tunnel: None,
                backup_next_hop_labels: Vec::new(),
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
            .map(|r| IsisRouteSummary {
                prefix: r.prefix.to_string(),
                level: r.level,
                metric: r.metric,
                next_hops: r
                    .next_hops
                    .iter()
                    .map(|(a, i)| format!("{a} dev {}", ifname(*i)))
                    .collect(),
                backup: None,
                labels: Vec::new(),
            })
            .collect()
    }
}

/// CSNPs covering `headers` (sorted by LSP ID): contiguous ranges from
/// `00..00` to `ff..ff`, each PDU at most `mtu_pdu` bytes.
fn csnps(
    level: IsisLevel,
    source: LanId,
    headers: &[LspEntry],
    mtu_pdu: usize,
    dst: [u8; 6],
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
        out.push(Tx {
            pdu: Csnp {
                level,
                source,
                start,
                end,
                tlvs: if chunk.is_empty() {
                    Vec::new()
                } else {
                    vec![Tlv::LspEntries(chunk.to_vec())]
                },
            }
            .encode(),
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
            system_id: sid(n),
            areas: vec![vec![0x49, 0, 1]],
            hostname: Some(format!("r{n}")),
            is_type: IsisType::Level1And2,
            overload: false,
            leak_l2_into_l1: false,
            redistribute_metric: 0,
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
                        })
                        .to_vec()
                } else {
                    vec![]
                },
                dis: [None, None],
                is_dis: [false, false],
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
        seal(lsp)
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
        let (theirs, raw) = seal(theirs);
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
        let (old, raw) = seal(old);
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
        let (s, raw) = seal(s);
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
        let tx = csnps(IsisLevel::L2, LanId::default(), &headers, 130, [0; 6]);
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
        let (far, raw) = seal(far);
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
            let (l, raw) = seal(l);
            e.on_pdu("eth1", Pdu::Lsp(l), &raw, now);
            assert_eq!(e.force_regen, force);
        }
        assert!(e.circuits["eth1"].ssn[1].is_empty());
        // A purge of a fragment we do not originate is only acknowledged.
        let mut stray = base;
        stray.lsp_id.fragment = 7;
        stray.remaining_lifetime = 0;
        stray.tlvs.clear();
        let (stray, raw) = seal(stray);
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
        let (purge, raw) = seal(Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 0,
            lsp_id: stray,
            sequence: 3,
            checksum: 0,
            flags: 3,
            tlvs: vec![],
        });
        p.on_pdu("eth1", Pdu::Lsp(purge), &raw, now);
        assert!(sent(&mut p, now).iter().any(|x| matches!(x, Pdu::Psnp(_))));
    }
}
