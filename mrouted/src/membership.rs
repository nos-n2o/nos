//! Router side of IGMP v3 (RFC 3376 sections 6 and 7) and MLD v2 (RFC 3810
//! sections 7 and 8) for one link and one family. Pure: the caller gives
//! the clock (`now`) and sends the queries that this module asks for.
//!
//! The model is family-agnostic (`IpAddr`): MLD uses the same state table
//! with the MLD names. The shared wire types (`Query`, `Report`) and the
//! decoder helpers for `igmp` and `mld` are here too.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// A Membership Query (IGMP type 0x11, MLD type 130).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// IGMP 1..=3 or MLD 1..=2, as decoded or to encode.
    pub version: u8,
    /// `None`: a general query.
    pub group: Option<IpAddr>,
    /// The sources of a group-and-source-specific query (IGMP v3, MLD v2).
    pub sources: Vec<IpAddr>,
    /// Maximum Response Time (RFC 3376 4.1.1, RFC 3810 5.1.3).
    pub max_resp: Duration,
    /// Suppress Router-Side Processing (RFC 3376 4.1.5).
    pub s_flag: bool,
    /// Querier's Robustness Variable, 0..=7 (RFC 3376 4.1.6).
    pub qrv: u8,
    /// Querier's Query Interval, from QQIC (RFC 3376 4.1.7).
    pub qqi: Duration,
}

/// The type of a group record (RFC 3376 4.2.12, RFC 3810 5.2.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// `MODE_IS_INCLUDE` (1), a current-state record.
    IsInclude,
    /// `MODE_IS_EXCLUDE` (2), a current-state record.
    IsExclude,
    /// `CHANGE_TO_INCLUDE_MODE` (3), a filter-mode-change record.
    ToInclude,
    /// `CHANGE_TO_EXCLUDE_MODE` (4), a filter-mode-change record.
    ToExclude,
    /// `ALLOW_NEW_SOURCES` (5), a source-list-change record.
    AllowNew,
    /// `BLOCK_OLD_SOURCES` (6), a source-list-change record.
    BlockOld,
}

impl RecordKind {
    /// The kind of record type `code`; `None` for an unknown type.
    pub(crate) fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::IsInclude,
            2 => Self::IsExclude,
            3 => Self::ToInclude,
            4 => Self::ToExclude,
            5 => Self::AllowNew,
            6 => Self::BlockOld,
            _ => return None,
        })
    }
}

/// One group record of an IGMP v3 or MLD v2 report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    /// The record type.
    pub kind: RecordKind,
    /// The multicast address.
    pub group: IpAddr,
    /// The source list.
    pub sources: Vec<IpAddr>,
}

/// A membership report, any version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// IGMP v1 (0x12) or v2 (0x16) report, MLD v1 report (131).
    Join {
        /// The multicast address.
        group: IpAddr,
        /// 1 or 2 (IGMP), 1 (MLD).
        version: u8,
    },
    /// IGMP v2 leave (0x17), MLD v1 done (132).
    Leave {
        /// The multicast address.
        group: IpAddr,
    },
    /// IGMP v3 (0x22) or MLD v2 (143) report. Unknown record types are skipped.
    V3(Vec<GroupRecord>),
}

/// A decoded IGMP or MLD message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A query.
    Query(Query),
    /// A report.
    Report(Report),
}

/// Why a message does not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The message is shorter than its fields say.
    Truncated,
    /// The IGMP checksum is wrong.
    BadChecksum,
    /// An unknown message type.
    Unknown(u8),
    /// A field has a value that is not permitted.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated message"),
            Self::BadChecksum => f.write_str("bad checksum"),
            Self::Unknown(t) => write!(f, "unknown message type {t}"),
            Self::Invalid(what) => write!(f, "invalid message: {what}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A 4-byte or a 16-byte address. The caller gives exactly 4 or 16 bytes.
pub(crate) fn addr(b: &[u8]) -> IpAddr {
    if let Ok(a) = <[u8; 4]>::try_from(b) {
        return IpAddr::from(a);
    }
    let mut a = [0; 16];
    a.copy_from_slice(b);
    IpAddr::from(a)
}

/// `None` for the unspecified address (the group field of a general query).
pub(crate) fn opt_group(a: IpAddr) -> Option<IpAddr> {
    (!a.is_unspecified()).then_some(a)
}

/// `n` addresses of `alen` bytes from `msg[start..]`.
pub(crate) fn decode_sources(
    msg: &[u8],
    start: usize,
    n: usize,
    alen: usize,
) -> Result<Vec<IpAddr>, DecodeError> {
    let body = msg
        .get(start..start + n * alen)
        .ok_or(DecodeError::Truncated)?;
    Ok(body.chunks_exact(alen).map(addr).collect())
}

/// `n` group records from `msg[off..]` (RFC 3376 4.2.4, RFC 3810 5.2.4).
pub(crate) fn decode_records(
    msg: &[u8],
    mut off: usize,
    n: usize,
    alen: usize,
) -> Result<Vec<GroupRecord>, DecodeError> {
    let mut out = Vec::new();
    for _ in 0..n {
        let hdr = msg.get(off..off + 4 + alen).ok_or(DecodeError::Truncated)?;
        let nsrc = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let start = off + 4 + alen;
        let sources = decode_sources(msg, start, nsrc, alen)?;
        off = start + nsrc * alen + usize::from(hdr[1]) * 4;
        if let Some(kind) = RecordKind::from_code(hdr[0]) {
            out.push(GroupRecord {
                kind,
                group: addr(&hdr[4..]),
                sources,
            });
        }
    }
    if off > msg.len() {
        return Err(DecodeError::Truncated);
    }
    Ok(out)
}

/// The value of an 8-bit Max Resp Code or QQIC (RFC 3376 4.1.1, 4.1.7).
pub(crate) fn decode_code8(code: u8) -> u32 {
    if code < 128 {
        return u32::from(code);
    }
    (u32::from(code & 0x0f) | 0x10) << (((code >> 4) & 7) + 3)
}

/// The 8-bit code of `v`: exact below 128, else the floating-point format
/// (rounded down, at most 31744).
pub(crate) fn encode_code8(v: u32) -> u8 {
    if let Ok(c @ 0..=127) = u8::try_from(v) {
        return c;
    }
    for exp in 0..8u8 {
        let mant = v >> (exp + 3);
        if mant < 0x20 {
            // `mant` is 16..=31 here: the low nibble only.
            return 0x80 | (exp << 4) | u8::try_from(mant & 0x0f).unwrap_or(0);
        }
    }
    0xff
}

/// The protocol settings of one link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// MLD (`true`) or IGMP (`false`).
    pub ipv6: bool,
    /// The version we query with: IGMP 2 or 3, MLD 1 or 2.
    pub version: u8,
    /// Robustness Variable (RFC 3376 8.1), also the Last Member Query Count.
    pub robustness: u8,
    /// Query Interval (RFC 3376 8.2).
    pub query_interval: Duration,
    /// Query Response Interval (RFC 3376 8.3).
    pub query_response: Duration,
    /// Last Member Query Interval (RFC 3376 8.8).
    pub last_member_query: Duration,
}

impl Default for Params {
    /// The IGMP v3 defaults of RFC 3376 section 8.
    fn default() -> Self {
        Self {
            ipv6: false,
            version: 3,
            robustness: 2,
            query_interval: Duration::from_secs(125),
            query_response: Duration::from_secs(10),
            last_member_query: Duration::from_secs(1),
        }
    }
}

/// The filter mode of a group (RFC 3376 6.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    /// Forward only the listed sources.
    Include,
    /// Forward every source but the listed ones.
    Exclude,
}

/// One group, as `show` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    /// The multicast address.
    pub group: IpAddr,
    /// The filter mode.
    pub mode: FilterMode,
    /// Include mode: the forwarded sources. Exclude mode: the blocked sources.
    pub sources: Vec<IpAddr>,
    /// The group compatibility version in force (RFC 3376 7.3.2).
    pub version: u8,
    /// The last host that sent a report for this group.
    pub last_reporter: IpAddr,
    /// Exclude mode: the group timer. Include mode: the longest source timer.
    pub expires: Duration,
}

/// What the caller must do after an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send `query` to `dst` (encode it with `igmp::encode_query` or
    /// `mld::encode_query`).
    Send {
        /// The destination address.
        dst: IpAddr,
        /// The query.
        query: Query,
    },
    /// The forwarding interest changed: read `wants` again.
    Changed,
}

/// The state of one group (RFC 3376 6.2.1). `sources` maps a source to its
/// timer; `None` is a timer of 0 (the "excluded" list of Exclude mode).
#[derive(Debug)]
struct Group {
    mode: FilterMode,
    timer: Option<Instant>,
    sources: BTreeMap<IpAddr, Option<Instant>>,
    /// Older Version Host Present timers: IGMP v1 (or MLD v1), IGMP v2.
    older: [Option<Instant>; 2],
    /// The sources a static SSM mapping joined for v1/v2 hosts (RFC 4604).
    mapped: BTreeSet<IpAddr>,
    last_reporter: IpAddr,
    /// Pending group-specific (and group-and-source-specific) queries.
    q_version: u8,
    q_group_left: u8,
    q_sources: BTreeMap<IpAddr, u8>,
    q_next: Option<Instant>,
}

/// What a state-table row asks: "Send Q(G)" and "Send Q(G,S)".
type QueryAsk = (bool, BTreeSet<IpAddr>);

impl Group {
    fn new(from: IpAddr) -> Self {
        Self {
            mode: FilterMode::Include,
            timer: None,
            sources: BTreeMap::new(),
            older: [None; 2],
            mapped: BTreeSet::new(),
            last_reporter: from,
            q_version: 0,
            q_group_left: 0,
            q_sources: BTreeMap::new(),
            q_next: None,
        }
    }

    /// The group compatibility mode (RFC 3376 7.3.2); `full` without an
    /// older host.
    fn compat(&self, full: u8) -> u8 {
        match self.older {
            [Some(_), _] => 1,
            [None, Some(_)] => 2,
            [None, None] => full,
        }
    }

    /// The filter mode with the sources that `wants` depends on.
    fn interest(&self) -> (FilterMode, Vec<IpAddr>) {
        let exclude = self.mode == FilterMode::Exclude;
        let list = self
            .sources
            .iter()
            .filter(|(_, t)| t.is_none() == exclude)
            .map(|(s, _)| *s);
        (self.mode, list.collect())
    }

    fn is_empty(&self) -> bool {
        self.mode == FilterMode::Include && self.sources.is_empty()
    }

    fn set(&mut self, b: &BTreeSet<IpAddr>, t: Option<Instant>) {
        for s in b {
            self.sources.insert(*s, t);
        }
    }

    /// RFC 3376 6.4.1 and 6.4.2 (RFC 3810 7.4.1, 7.4.2). `b` is the record's
    /// source list, `gmi` the time that is a Group Membership Interval away.
    fn apply(&mut self, kind: RecordKind, b: &BTreeSet<IpAddr>, gmi: Instant) -> QueryAsk {
        use FilterMode::{Exclude, Include};
        use RecordKind::{AllowNew, BlockOld, IsExclude, IsInclude, ToExclude, ToInclude};
        let keys: BTreeSet<IpAddr> = self.sources.keys().copied().collect();
        let mut ask = (false, BTreeSet::new());
        match (self.mode, kind) {
            (_, IsInclude | AllowNew) => self.set(b, Some(gmi)),
            (Include, ToInclude) => {
                ask.1 = &keys - b;
                self.set(b, Some(gmi));
            }
            (Include, BlockOld) => ask.1 = &keys & b,
            (Include, IsExclude | ToExclude) => {
                self.sources.retain(|s, _| b.contains(s));
                for s in b {
                    self.sources.entry(*s).or_insert(None);
                }
                self.mode = Exclude;
                self.timer = Some(gmi);
                if kind == ToExclude {
                    ask.1 = &keys & b;
                }
            }
            (Exclude, ToInclude) => {
                ask = (true, self.requested().filter(|s| !b.contains(s)).collect());
                self.set(b, Some(gmi));
            }
            (Exclude, BlockOld) => {
                for s in b {
                    self.sources.entry(*s).or_insert(self.timer);
                }
                ask.1 = self.requested().filter(|s| b.contains(s)).collect();
            }
            (Exclude, IsExclude | ToExclude) => {
                self.sources.retain(|s, _| b.contains(s));
                let new = if kind == IsExclude {
                    Some(gmi)
                } else {
                    self.timer
                };
                for s in b {
                    self.sources.entry(*s).or_insert(new);
                }
                if kind == ToExclude {
                    ask.1 = self.requested().collect();
                }
                self.timer = Some(gmi);
            }
        }
        ask
    }

    /// "Send Q(G)" and "Send Q(G,S)": the querier lowers the timers and
    /// queues Last Member Query Count queries (RFC 3376 6.6.3). `p` gives the
    /// query version and the count, `lmqt` is the Last Member Query Time from now.
    fn schedule(&mut self, now: Instant, ask: &QueryAsk, p: &Params, lmqt: Instant) {
        let (q_g, q_src) = ask;
        let full = if p.ipv6 { 2 } else { 3 };
        let v = p.version.min(self.compat(full));
        // IGMP v1 has no group-specific query.
        if (!q_g && q_src.is_empty()) || (v == 1 && !p.ipv6) {
            return;
        }
        if *q_g {
            self.timer = self.timer.map(|t| t.min(lmqt));
            self.q_group_left = p.robustness;
        }
        // ponytail: an IGMP v2/MLD v1 query has no sources, so Q(G,S) is skipped
        // and the sources age out with their timers.
        if v == full {
            for s in q_src {
                self.q_sources.insert(*s, p.robustness);
            }
            let asked = self.sources.iter_mut().filter(|(s, _)| q_src.contains(s));
            for t in asked.filter_map(|(_, t)| t.as_mut()) {
                *t = (*t).min(lmqt);
            }
        }
        self.q_version = v;
        if self.q_group_left > 0 || !self.q_sources.is_empty() {
            self.q_next = Some(now);
        }
    }

    /// The timers of the mapped sources end at `lmqt` unless a host answers.
    fn lower_mapped(&mut self, lmqt: Instant) {
        for s in &self.mapped {
            if let Some(Some(t)) = self.sources.get_mut(s) {
                *t = (*t).min(lmqt);
            }
        }
    }

    /// The sources with a running timer (Exclude mode: the "requested" list).
    fn requested(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.sources
            .iter()
            .filter(|(_, t)| t.is_some())
            .map(|(s, _)| *s)
    }

    /// Timer expiry (RFC 3376 6.3, 6.5, 7.3.2).
    fn expire(&mut self, now: Instant) {
        let due = |t: &Option<Instant>| t.is_some_and(|t| t <= now);
        for t in &mut self.older {
            if due(t) {
                *t = None;
            }
        }
        if self.mode == FilterMode::Include {
            self.sources.retain(|_, t| !due(t));
            return;
        }
        for t in self.sources.values_mut() {
            if due(t) {
                *t = None;
            }
        }
        if due(&self.timer) {
            self.mode = FilterMode::Include;
            self.timer = None;
            self.sources.retain(|_, t| t.is_some());
        }
    }

    fn deadlines(&self) -> impl Iterator<Item = Instant> + '_ {
        let fixed = [self.timer, self.older[0], self.older[1], self.q_next];
        fixed
            .into_iter()
            .chain(self.sources.values().copied())
            .flatten()
    }
}

/// The mapped sources of a group in the SSM range (may be empty), `None` outside.
pub type SsmSources<'a> = &'a dyn Fn(IpAddr) -> Option<BTreeSet<IpAddr>>;

/// The router side of IGMP or MLD on one link.
#[derive(Debug)]
pub struct Membership {
    params: Params,
    own: IpAddr,
    querier: bool,
    other: Option<IpAddr>,
    other_present: Option<Instant>,
    next_general: Instant,
    startup_left: u8,
    groups: BTreeMap<IpAddr, Group>,
    ssm_ignored: u64,
}

/// A query with the querier fields (QRV, QQI) of `p`.
fn query(
    p: &Params,
    version: u8,
    group: Option<IpAddr>,
    sources: Vec<IpAddr>,
    max_resp: Duration,
    s_flag: bool,
) -> Query {
    Query {
        version,
        group,
        sources,
        max_resp,
        s_flag,
        // RFC 3376 4.1.6: a Robustness Variable above 7 is sent as 0.
        qrv: if p.robustness <= 7 { p.robustness } else { 0 },
        qqi: p.query_interval,
    }
}

/// Groups this module never tracks (RFC 3376 6, RFC 3810 6): not multicast,
/// the other family, IPv4 224.0.0.0/24, IPv6 scope 0 to 2.
fn ignored(group: IpAddr, ipv6: bool) -> bool {
    match group {
        IpAddr::V4(g) => ipv6 || !g.is_multicast() || g.octets()[..3] == [224, 0, 0],
        IpAddr::V6(g) => !ipv6 || !g.is_multicast() || g.segments()[0] & 0xf <= 2,
    }
}

impl Membership {
    /// A new link. We are the querier at start and send Startup Query Count
    /// (= robustness) general queries, Query Interval / 4 apart (RFC 3376 8.6, 8.7).
    pub fn new(params: Params, own: IpAddr, now: Instant) -> Self {
        Self {
            startup_left: params.robustness,
            params,
            own,
            querier: true,
            other: None,
            other_present: None,
            next_general: now,
            groups: BTreeMap::new(),
            ssm_ignored: 0,
        }
    }

    /// Replace the settings.
    pub fn set_params(&mut self, params: Params) {
        self.params = params;
    }

    /// Our address changed. The election uses it from the next query.
    pub fn set_own_address(&mut self, own: IpAddr) {
        self.own = own;
    }

    fn full(&self) -> u8 {
        if self.params.ipv6 {
            2
        } else {
            3
        }
    }

    /// Group Membership Interval, also Older Host Present Interval (RFC 3376 8.4, 8.13).
    fn gmi(&self) -> Duration {
        self.params.query_interval * u32::from(self.params.robustness) + self.params.query_response
    }

    /// Last Member Query Time (RFC 3376 8.14).
    fn lmqt(&self) -> Duration {
        self.params.last_member_query * u32::from(self.params.robustness)
    }

    /// A query from `from`. The lowest address is the querier (RFC 3376
    /// 6.6.2, RFC 3810 7.6.2; for MLD the caller gives link-local
    /// addresses). As a non-querier, lower the timers of a group-specific or
    /// group-and-source-specific query without the S flag (RFC 3376 6.6.1).
    pub fn on_query(&mut self, now: Instant, from: IpAddr, q: &Query) {
        let rv = if q.qrv == 0 {
            self.params.robustness
        } else {
            q.qrv
        };
        if from < self.own {
            let qi = if q.qqi.is_zero() {
                self.params.query_interval
            } else {
                q.qqi
            };
            self.querier = false;
            self.other = Some(from);
            // Other Querier Present Interval (RFC 3376 8.5).
            self.other_present = Some(now + qi * u32::from(rv) + self.params.query_response / 2);
        }
        if self.querier || q.s_flag {
            return;
        }
        let Some(g) = q.group.and_then(|a| self.groups.get_mut(&a)) else {
            return;
        };
        let lmqt = now + q.max_resp * u32::from(rv);
        if q.sources.is_empty() {
            g.timer = g.timer.map(|t| t.min(lmqt));
            g.lower_mapped(lmqt);
        }
        for s in &q.sources {
            if let Some(Some(t)) = g.sources.get_mut(s) {
                *t = (*t).min(lmqt);
            }
        }
    }

    /// A report from `from`. `ssm` gives the sources a static mapping has for
    /// a group of the SSM range (RFC 4604), `None` outside it. In the range a
    /// v1/v2 join is a join of the mapped sources; without a mapping it is
    /// ignored and counted, like an exclude-mode record.
    pub fn on_report(
        &mut self,
        now: Instant,
        from: IpAddr,
        r: &Report,
        ssm: SsmSources,
    ) -> Vec<Action> {
        let mut changed = false;
        match r {
            Report::Join { group, version } => {
                let mapped = ssm(*group).filter(|_| !ignored(*group, self.params.ipv6));
                let mapped = mapped.unwrap_or_default();
                if !mapped.is_empty() || self.accept(*group, true, ssm) {
                    // RFC 3376 7.3.2: a v1/v2 report is IS_EX({}).
                    let until = now + self.gmi();
                    let g = self
                        .groups
                        .entry(*group)
                        .or_insert_with(|| Group::new(from));
                    g.older[usize::from(*version >= 2)] = Some(until);
                    g.mapped.clone_from(&mapped);
                    let kind = if mapped.is_empty() {
                        RecordKind::IsExclude
                    } else {
                        RecordKind::IsInclude
                    };
                    let sources: Vec<IpAddr> = mapped.into_iter().collect();
                    changed |= self.record(now, from, *group, kind, &sources);
                }
            }
            Report::Leave { group } => {
                // RFC 3376 7.3.2: a leave is TO_IN({}), ignored with an IGMP v1 host.
                let v1 =
                    !self.params.ipv6 && self.groups.get(group).is_some_and(|g| g.compat(3) == 1);
                let has_map = self.groups.get(group).is_some_and(|g| !g.mapped.is_empty());
                if has_map && !v1 {
                    self.leave_mapped(now, *group);
                } else if !has_map && self.accept(*group, true, ssm) && !v1 {
                    changed |= self.record(now, from, *group, RecordKind::ToInclude, &[]);
                }
            }
            Report::V3(records) => {
                for rec in records {
                    let exclude = matches!(rec.kind, RecordKind::IsExclude | RecordKind::ToExclude);
                    if self.accept(rec.group, exclude, ssm) {
                        changed |= self.record(now, from, rec.group, rec.kind, &rec.sources);
                    }
                }
            }
        }
        let mut out = self.send_due(now);
        if changed {
            out.push(Action::Changed);
        }
        out
    }

    /// A v2 leave of a mapped group: the querier asks whether another host
    /// still wants it (Q(G)), then the mapped sources go.
    fn leave_mapped(&mut self, now: Instant, group: IpAddr) {
        let (lmqt, full) = (now + self.lmqt(), self.full());
        if let Some(g) = self.groups.get_mut(&group).filter(|_| self.querier) {
            g.lower_mapped(lmqt);
            g.q_group_left = self.params.robustness;
            g.q_version = self.params.version.min(g.compat(full));
            g.q_next = Some(now);
        }
    }

    fn accept(&mut self, group: IpAddr, exclude: bool, ssm: SsmSources) -> bool {
        if ignored(group, self.params.ipv6) {
            return false;
        }
        if exclude && ssm(group).is_some() {
            self.ssm_ignored += 1;
            return false;
        }
        true
    }

    /// One record; `true` when `wants` changed.
    fn record(
        &mut self,
        now: Instant,
        from: IpAddr,
        group: IpAddr,
        kind: RecordKind,
        sources: &[IpAddr],
    ) -> bool {
        let full = self.full();
        let before = self.groups.get(&group).map(Group::interest);
        let older = self
            .groups
            .get(&group)
            .is_some_and(|g| g.compat(full) < full);
        // RFC 3376 7.3.2: with an older host, BLOCK is ignored, TO_EX(x) is TO_EX({}).
        let b: BTreeSet<IpAddr> = match kind {
            RecordKind::BlockOld if older => return false,
            RecordKind::ToExclude if older => BTreeSet::new(),
            _ => sources.iter().copied().collect(),
        };
        let (gmi, lmqt) = (now + self.gmi(), now + self.lmqt());
        let g = self.groups.entry(group).or_insert_with(|| Group::new(from));
        g.last_reporter = from;
        let ask = g.apply(kind, &b, gmi);
        if self.querier {
            g.schedule(now, &ask, &self.params, lmqt);
        }
        if self.groups.get(&group).is_some_and(Group::is_empty) {
            self.groups.remove(&group);
        }
        before != self.groups.get(&group).map(Group::interest)
    }

    /// The group-specific queries that are due (RFC 3376 6.6.3.1, 6.6.3.2).
    fn send_due(&mut self, now: Instant) -> Vec<Action> {
        let lmqt = now + self.lmqt();
        let p = &self.params;
        let mut out = Vec::new();
        for (&group, g) in &mut self.groups {
            if g.q_next.is_none_or(|t| t > now) {
                continue;
            }
            if !self.querier {
                g.q_group_left = 0;
                g.q_sources.clear();
                g.q_next = None;
                continue;
            }
            let version = g.q_version;
            let mut send = |sources: Vec<IpAddr>, s_flag: bool| {
                let query = query(
                    p,
                    version,
                    Some(group),
                    sources,
                    p.last_member_query,
                    s_flag,
                );
                out.push(Action::Send { dst: group, query });
            };
            if g.q_group_left > 0 {
                g.q_group_left -= 1;
                send(Vec::new(), g.timer.is_some_and(|t| t > lmqt));
            }
            let (high, low): (Vec<IpAddr>, Vec<IpAddr>) = g
                .q_sources
                .keys()
                .partition(|s| matches!(g.sources.get(s), Some(Some(t)) if *t > lmqt));
            for (list, s_flag) in [(high, true), (low, false)] {
                if !list.is_empty() {
                    send(list, s_flag);
                }
            }
            g.q_sources.retain(|_, c| {
                *c = c.saturating_sub(1);
                *c > 0
            });
            g.q_next =
                (g.q_group_left > 0 || !g.q_sources.is_empty()).then(|| now + p.last_member_query);
        }
        out
    }

    /// Run the timers: the querier's general queries, pending group-specific
    /// queries, and the group, source and older-host timers.
    pub fn poll(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        if !self.querier && self.other_present.is_some_and(|t| t <= now) {
            // RFC 3376 6.6.2: no other querier any more; query at once.
            self.querier = true;
            self.other = None;
            self.other_present = None;
            self.next_general = now;
        }
        if self.querier && self.next_general <= now {
            let p = &self.params;
            let dst = if p.ipv6 {
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1))
            } else {
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))
            };
            let query = query(p, p.version, None, Vec::new(), p.query_response, false);
            out.push(Action::Send { dst, query });
            self.startup_left = self.startup_left.saturating_sub(1);
            let qi = self.params.query_interval;
            self.next_general = now + if self.startup_left > 0 { qi / 4 } else { qi };
        }
        let mut changed = false;
        self.groups.retain(|_, g| {
            let before = g.interest();
            g.expire(now);
            changed |= before != g.interest();
            !g.is_empty()
        });
        out.extend(self.send_due(now));
        if changed {
            out.push(Action::Changed);
        }
        out
    }

    /// The next time `poll` has work.
    pub fn next_deadline(&self) -> Option<Instant> {
        let own = if self.querier {
            Some(self.next_general)
        } else {
            self.other_present
        };
        own.into_iter()
            .chain(self.groups.values().flat_map(Group::deadlines))
            .min()
    }

    /// Every group, sorted by address.
    pub fn groups(&self, now: Instant) -> Vec<GroupView> {
        let full = self.full();
        let view = |(&group, g): (&IpAddr, &Group)| {
            let (mode, sources) = g.interest();
            let until = match mode {
                FilterMode::Exclude => g.timer,
                FilterMode::Include => g.sources.values().copied().flatten().max(),
            };
            GroupView {
                group,
                mode,
                sources,
                version: g.compat(full),
                last_reporter: g.last_reporter,
                expires: until.map_or(Duration::ZERO, |t| t.saturating_duration_since(now)),
            }
        };
        self.groups.iter().map(view).collect()
    }

    /// RFC 3376 6.3: do the hosts want `source` for `group`? Include mode:
    /// the source is listed with a running timer. Exclude mode: the source
    /// is not in the excluded list.
    pub fn wants(&self, group: IpAddr, source: IpAddr) -> bool {
        match self.groups.get(&group) {
            None => false,
            Some(g) if g.mode == FilterMode::Include => {
                matches!(g.sources.get(&source), Some(Some(_)))
            }
            Some(g) => !matches!(g.sources.get(&source), Some(None)),
        }
    }

    /// The groups with any interest.
    pub fn joined_groups(&self) -> Vec<IpAddr> {
        self.groups.keys().copied().collect()
    }

    /// Are we the querier of the link?
    pub fn is_querier(&self) -> bool {
        self.querier
    }

    /// The querier: our address when we are, else the other router's.
    pub fn querier_address(&self) -> Option<IpAddr> {
        if self.querier {
            Some(self.own)
        } else {
            self.other
        }
    }

    /// How many SSM-range joins, leaves and exclude records we ignored.
    pub fn ssm_ignored(&self) -> u64 {
        self.ssm_ignored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "239.1.1.1";
    const S: Duration = Duration::from_secs(1);
    const GMI: Duration = Duration::from_secs(260);

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn src(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    fn srcs(ns: &[u8]) -> Vec<IpAddr> {
        ns.iter().map(|n| src(*n)).collect()
    }

    fn no_ssm(_: IpAddr) -> Option<BTreeSet<IpAddr>> {
        None
    }

    fn gr(group: &str, kind: RecordKind, ns: &[u8]) -> GroupRecord {
        GroupRecord {
            kind,
            group: ip(group),
            sources: srcs(ns),
        }
    }

    fn rec_for(group: &str, kind: RecordKind, ns: &[u8]) -> Report {
        Report::V3(vec![gr(group, kind, ns)])
    }

    fn rec(kind: RecordKind, ns: &[u8]) -> Report {
        rec_for(G, kind, ns)
    }

    /// A querier that has sent its first general query.
    fn link_with(params: Params, own: &str, t0: Instant) -> Membership {
        let mut m = Membership::new(params, ip(own), t0);
        assert_eq!(m.poll(t0).len(), 1);
        m
    }

    fn link(t0: Instant) -> Membership {
        link_with(Params::default(), "10.0.0.100", t0)
    }

    fn report(m: &mut Membership, t: Instant, r: &Report) -> Vec<Action> {
        m.on_report(t, ip("10.0.0.50"), r, &no_ssm)
    }

    /// (mode, sources with a timer, sources at 0).
    fn state(m: &Membership) -> (FilterMode, Vec<IpAddr>, Vec<IpAddr>) {
        let g = &m.groups[&ip(G)];
        let (on, off): (Vec<_>, Vec<_>) = g.sources.iter().partition(|(_, t)| t.is_some());
        let keys = |v: Vec<(&IpAddr, &Option<Instant>)>| v.into_iter().map(|(s, _)| *s).collect();
        (g.mode, keys(on), keys(off))
    }

    /// (Q(G) sent, sources of the Q(G,S) sent).
    fn queries(actions: &[Action]) -> (bool, Vec<IpAddr>) {
        let mut out = (false, Vec::new());
        for q in sent(actions) {
            assert_eq!(q.group, Some(ip(G)));
            out.0 |= q.sources.is_empty();
            out.1.extend(&q.sources);
        }
        out.1.sort();
        out
    }

    fn sent(actions: &[Action]) -> Vec<Query> {
        let send = |a: &Action| match a {
            Action::Send { query, .. } => Some(query.clone()),
            Action::Changed => None,
        };
        actions.iter().filter_map(send).collect()
    }

    #[test]
    fn rfc3376_tables_6_4_1_and_6_4_2() {
        use FilterMode::{Exclude, Include};
        use RecordKind::{AllowNew, BlockOld, IsExclude, IsInclude, ToExclude, ToInclude};
        // Include rows start at INCLUDE({1,2}) and get B = {2,3}.
        // Exclude rows start at EXCLUDE({1,2},{3,4}) and get A = {2,3,5}.
        type Row = (
            FilterMode,
            RecordKind,
            FilterMode,
            &'static [u8],
            &'static [u8],
            bool,
            &'static [u8],
        );
        #[rustfmt::skip]
        let rows: [Row; 12] = [
            (Include, IsInclude, Include, &[1, 2, 3], &[], false, &[]),
            (Include, IsExclude, Exclude, &[2], &[3], false, &[]),
            (Include, AllowNew, Include, &[1, 2, 3], &[], false, &[]),
            (Include, BlockOld, Include, &[1, 2], &[], false, &[2]),
            (Include, ToExclude, Exclude, &[2], &[3], false, &[2]),
            (Include, ToInclude, Include, &[1, 2, 3], &[], false, &[1]),
            (Exclude, IsInclude, Exclude, &[1, 2, 3, 5], &[4], false, &[]),
            (Exclude, IsExclude, Exclude, &[2, 5], &[3], false, &[]),
            (Exclude, AllowNew, Exclude, &[1, 2, 3, 5], &[4], false, &[]),
            (Exclude, BlockOld, Exclude, &[1, 2, 5], &[3, 4], false, &[2, 5]),
            (Exclude, ToExclude, Exclude, &[2, 5], &[3], false, &[2, 5]),
            (Exclude, ToInclude, Exclude, &[1, 2, 3, 5], &[4], true, &[1]),
        ];
        for (i, (from, kind, mode, on, off, q_g, q_src)) in rows.into_iter().enumerate() {
            let t0 = Instant::now();
            let mut m = link(t0);
            let b: &[u8] = if from == Include {
                report(&mut m, t0, &rec(IsInclude, &[1, 2]));
                &[2, 3]
            } else {
                report(&mut m, t0, &rec(IsExclude, &[3, 4]));
                report(&mut m, t0, &rec(AllowNew, &[1, 2]));
                &[2, 3, 5]
            };
            let actions = report(&mut m, t0, &rec(kind, b));
            assert_eq!(state(&m), (mode, srcs(on), srcs(off)), "row {i}");
            assert_eq!(queries(&actions), (q_g, srcs(q_src)), "row {i}");
        }
    }

    #[test]
    fn timers_of_the_tables() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(&mut m, t0, &rec(RecordKind::IsExclude, &[3]));
        let g = &m.groups[&ip(G)];
        assert_eq!((g.timer, g.sources[&src(3)]), (Some(t0 + GMI), None));
        // EXCLUDE BLOCK: a new source gets the group timer, then Q(G,S)
        // lowers it to LMQT (2 s).
        let t1 = t0 + S;
        let actions = report(&mut m, t1, &rec(RecordKind::BlockOld, &[5]));
        assert_eq!(queries(&actions), (false, srcs(&[5])));
        assert_eq!(m.groups[&ip(G)].sources[&src(5)], Some(t1 + 2 * S));
        // EXCLUDE TO_EX: a new source gets the group timer, then GMI.
        let t2 = t1 + S;
        report(&mut m, t2, &rec(RecordKind::ToExclude, &[5, 6]));
        let g = &m.groups[&ip(G)];
        assert_eq!(g.timer, Some(t2 + GMI));
        assert_eq!(g.sources[&src(6)], Some(t2 + 2 * S));
    }

    #[test]
    fn changed_only_when_interest_changes() {
        let t0 = Instant::now();
        let mut m = link(t0);
        let join = rec(RecordKind::IsInclude, &[1]);
        assert_eq!(report(&mut m, t0, &join), vec![Action::Changed]);
        assert_eq!(report(&mut m, t0, &join), vec![]);
        // Two records in one report: one `Changed`.
        let two = Report::V3(vec![
            gr(G, RecordKind::AllowNew, &[2]),
            gr("239.1.1.2", RecordKind::AllowNew, &[2]),
        ]);
        assert_eq!(report(&mut m, t0, &two), vec![Action::Changed]);
        assert_eq!(m.joined_groups(), vec![ip(G), ip("239.1.1.2")]);
        // BLOCK for an unknown group makes no state.
        let block = rec_for("239.9.9.9", RecordKind::BlockOld, &[1]);
        assert_eq!(report(&mut m, t0, &block), vec![]);
        assert_eq!(m.joined_groups().len(), 2);
    }

    #[test]
    fn wants_rule() {
        let t0 = Instant::now();
        let mut m = link(t0);
        assert!(!m.wants(ip(G), src(1)));
        report(&mut m, t0, &rec(RecordKind::IsInclude, &[1]));
        assert!(m.wants(ip(G), src(1)));
        assert!(!m.wants(ip(G), src(2)));
        report(&mut m, t0, &rec(RecordKind::IsExclude, &[2]));
        assert!(m.wants(ip(G), src(9)));
        assert!(!m.wants(ip(G), src(2)));
        report(&mut m, t0, &rec(RecordKind::AllowNew, &[2]));
        assert!(m.wants(ip(G), src(2)));
    }

    #[test]
    fn group_timer_expiry_switches_to_include() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(&mut m, t0, &rec(RecordKind::IsExclude, &[2]));
        report(&mut m, t0 + 10 * S, &rec(RecordKind::AllowNew, &[1, 3]));
        report(&mut m, t0 + 20 * S, &rec(RecordKind::AllowNew, &[1]));
        assert!(m.poll(t0 + GMI).contains(&Action::Changed));
        assert_eq!(state(&m), (FilterMode::Include, srcs(&[1, 3]), vec![]));
        assert!(!m.wants(ip(G), src(9)));
        assert!(m.poll(t0 + 10 * S + GMI).contains(&Action::Changed));
        assert_eq!(state(&m).1, srcs(&[1]));
        assert!(m.poll(t0 + 20 * S + GMI).contains(&Action::Changed));
        assert_eq!(m.joined_groups().len(), 0);
    }

    #[test]
    fn exclude_source_expiry_stops_forwarding() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(&mut m, t0, &rec(RecordKind::AllowNew, &[1]));
        report(&mut m, t0 + 40 * S, &rec(RecordKind::IsExclude, &[1, 2]));
        assert!(m.wants(ip(G), src(1)));
        assert!(m.poll(t0 + GMI).contains(&Action::Changed));
        assert!(!m.wants(ip(G), src(1)));
        assert_eq!(state(&m), (FilterMode::Exclude, vec![], srcs(&[1, 2])));
    }

    #[test]
    fn startup_and_general_queries() {
        let t0 = Instant::now();
        let mut m = Membership::new(Params::default(), ip("10.0.0.100"), t0);
        assert!(m.is_querier());
        assert_eq!(m.querier_address(), Some(ip("10.0.0.100")));
        let general = Query {
            version: 3,
            group: None,
            sources: vec![],
            max_resp: 10 * S,
            s_flag: false,
            qrv: 2,
            qqi: 125 * S,
        };
        let want = vec![Action::Send {
            dst: ip("224.0.0.1"),
            query: general,
        }];
        assert_eq!(m.poll(t0), want);
        let startup = t0 + Duration::from_millis(31_250);
        assert_eq!(m.next_deadline(), Some(startup));
        assert_eq!(m.poll(startup.checked_sub(S).unwrap()), vec![]);
        assert_eq!(m.poll(startup), want);
        assert_eq!(m.next_deadline(), Some(startup + 125 * S));
    }

    fn general_from(qrv: u8, qqi: Duration) -> Query {
        Query {
            version: 3,
            group: None,
            sources: vec![],
            max_resp: 10 * S,
            s_flag: false,
            qrv,
            qqi,
        }
    }

    #[test]
    fn querier_election() {
        let t0 = Instant::now();
        let mut m = link(t0);
        m.on_query(t0, ip("10.0.0.200"), &general_from(0, Duration::ZERO));
        assert!(m.is_querier());
        m.on_query(t0, ip("10.0.0.1"), &general_from(0, Duration::ZERO));
        assert!(!m.is_querier());
        assert_eq!(m.querier_address(), Some(ip("10.0.0.1")));
        // Other Querier Present Interval: 2 * 125 + 10 / 2 = 255 s.
        assert_eq!(m.next_deadline(), Some(t0 + 255 * S));
        assert_eq!(m.poll(t0 + 254 * S), vec![]);
        let actions = m.poll(t0 + 255 * S);
        assert_eq!(sent(&actions).len(), 1);
        assert!(m.is_querier());
        // The received QRV and QQI: 3 * 60 + 5 = 185 s.
        let t1 = t0 + 300 * S;
        m.on_query(t1, ip("10.0.0.1"), &general_from(3, 60 * S));
        assert_eq!(m.next_deadline(), Some(t1 + 185 * S));
        // A new own address that is lower wins at the next query.
        m.set_own_address(ip("10.0.0.0"));
        assert_eq!(m.querier_address(), Some(ip("10.0.0.1")));
        assert_eq!(sent(&m.poll(t1 + 185 * S)).len(), 1);
        m.on_query(
            t1 + 186 * S,
            ip("10.0.0.1"),
            &general_from(0, Duration::ZERO),
        );
        assert_eq!(m.querier_address(), Some(ip("10.0.0.0")));
    }

    #[test]
    fn non_querier_lowers_timers_and_sends_nothing() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(&mut m, t0, &rec(RecordKind::IsExclude, &[]));
        report(&mut m, t0, &rec(RecordKind::AllowNew, &[1]));
        let mut q = general_from(0, Duration::ZERO);
        q.group = Some(ip(G));
        q.max_resp = S;
        q.s_flag = true;
        m.on_query(t0, ip("10.0.0.1"), &q);
        assert_eq!(m.groups[&ip(G)].timer, Some(t0 + GMI));
        q.s_flag = false;
        m.on_query(t0, ip("10.0.0.1"), &q);
        assert_eq!(m.groups[&ip(G)].timer, Some(t0 + 2 * S));
        q.sources = srcs(&[1, 2]);
        q.qrv = 3;
        m.on_query(t0, ip("10.0.0.1"), &q);
        assert_eq!(m.groups[&ip(G)].sources[&src(1)], Some(t0 + 3 * S));
        q.group = Some(ip("239.9.9.9"));
        m.on_query(t0, ip("10.0.0.1"), &q);
        // A leave: no query from a non-querier.
        let actions = report(&mut m, t0, &Report::Leave { group: ip(G) });
        assert_eq!(sent(&actions).len(), 0);
    }

    #[test]
    fn pending_queries_stop_when_another_router_takes_over() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(&mut m, t0, &rec(RecordKind::IsExclude, &[]));
        let actions = report(&mut m, t0, &Report::Leave { group: ip(G) });
        assert_eq!(queries(&actions), (true, vec![]));
        m.on_query(t0, ip("10.0.0.1"), &general_from(0, Duration::ZERO));
        assert_eq!(sent(&m.poll(t0 + S)).len(), 0);
        assert_eq!(m.groups[&ip(G)].q_next, None);
    }

    #[test]
    fn group_query_retransmission_and_s_flag() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(&mut m, t0, &rec(RecordKind::IsExclude, &[]));
        let actions = report(&mut m, t0, &rec(RecordKind::ToInclude, &[]));
        let q = sent(&actions);
        assert_eq!(
            (q.len(), q[0].s_flag, q[0].max_resp, q[0].version),
            (1, false, S, 3)
        );
        assert_eq!(m.next_deadline(), Some(t0 + S));
        report(&mut m, t0 + S / 2, &rec(RecordKind::IsExclude, &[]));
        let q = sent(&m.poll(t0 + S));
        assert_eq!((q.len(), q[0].s_flag), (1, true));
        assert_eq!(sent(&m.poll(t0 + 2 * S)).len(), 0);
        assert!(m.wants(ip(G), src(1)));
    }

    #[test]
    fn last_member_leaves() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(
            &mut m,
            t0,
            &Report::Join {
                group: ip(G),
                version: 2,
            },
        );
        report(&mut m, t0, &Report::Leave { group: ip(G) });
        assert_eq!(sent(&m.poll(t0 + S)).len(), 1);
        assert_eq!(m.poll(t0 + 2 * S), vec![Action::Changed]);
        assert_eq!(m.joined_groups().len(), 0);
    }

    #[test]
    fn source_query_splits_on_s_flag() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(&mut m, t0, &rec(RecordKind::IsInclude, &[1, 2]));
        let actions = report(&mut m, t0, &rec(RecordKind::ToInclude, &[]));
        let q = sent(&actions);
        assert_eq!(
            (q.len(), q[0].s_flag, q[0].sources.clone()),
            (1, false, srcs(&[1, 2]))
        );
        report(&mut m, t0 + S / 2, &rec(RecordKind::IsInclude, &[1]));
        let q = sent(&m.poll(t0 + S));
        assert_eq!(q.len(), 2);
        assert_eq!((q[0].s_flag, q[0].sources.clone()), (true, srcs(&[1])));
        assert_eq!((q[1].s_flag, q[1].sources.clone()), (false, srcs(&[2])));
        let actions = m.poll(t0 + 2 * S);
        assert_eq!(actions, vec![Action::Changed]);
        assert_eq!(state(&m).1, srcs(&[1]));
    }

    #[test]
    fn igmpv2_compat() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(
            &mut m,
            t0,
            &Report::Join {
                group: ip(G),
                version: 2,
            },
        );
        assert_eq!(m.groups(t0)[0].version, 2);
        // BLOCK is ignored, TO_EX(x) is TO_EX({}).
        assert_eq!(report(&mut m, t0, &rec(RecordKind::BlockOld, &[1])), vec![]);
        report(&mut m, t0, &rec(RecordKind::ToExclude, &[1]));
        assert_eq!(state(&m), (FilterMode::Exclude, vec![], vec![]));
        // A v3 host's TO_IN: Q(G) as IGMP v2, no Q(G,S).
        report(&mut m, t0, &rec(RecordKind::AllowNew, &[1]));
        let q = sent(&report(&mut m, t0, &rec(RecordKind::ToInclude, &[])));
        assert_eq!(q.len(), 1);
        assert_eq!((q[0].version, q[0].sources.clone()), (2, vec![]));
        // The older host timer runs out: IGMP v3 again.
        let t1 = t0 + 10 * S;
        report(&mut m, t1, &rec(RecordKind::IsExclude, &[]));
        m.poll(t0 + GMI);
        assert_eq!(m.groups(t0 + GMI)[0].version, 3);
    }

    #[test]
    fn igmpv1_compat() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(
            &mut m,
            t0,
            &Report::Join {
                group: ip(G),
                version: 1,
            },
        );
        assert_eq!(m.groups(t0)[0].version, 1);
        assert_eq!(report(&mut m, t0, &Report::Leave { group: ip(G) }), vec![]);
        // A v3 TO_IN is applied, but IGMP v1 has no group-specific query.
        let actions = report(&mut m, t0, &rec(RecordKind::ToInclude, &[1]));
        assert_eq!(actions, vec![]);
        assert_eq!(m.groups[&ip(G)].timer, Some(t0 + GMI));
    }

    #[test]
    fn igmpv2_querier_sends_no_source_queries() {
        let t0 = Instant::now();
        let params = Params {
            version: 2,
            ..Params::default()
        };
        let mut m = Membership::new(params, ip("10.0.0.100"), t0);
        assert_eq!(sent(&m.poll(t0))[0].version, 2);
        report(&mut m, t0, &rec(RecordKind::IsInclude, &[1, 2]));
        assert_eq!(
            sent(&report(&mut m, t0, &rec(RecordKind::ToInclude, &[]))).len(),
            0
        );
    }

    #[test]
    fn mld() {
        let t0 = Instant::now();
        let params = Params {
            ipv6: true,
            version: 2,
            ..Params::default()
        };
        let mut m = Membership::new(params, ip("fe80::100"), t0);
        let a = m.poll(t0);
        assert!(
            matches!(&a[0], Action::Send { dst, query } if *dst == ip("ff02::1") && query.version == 2)
        );
        let g = ip("ff05::1");
        let from = ip("fe80::50");
        let join = Report::Join {
            group: g,
            version: 1,
        };
        assert_eq!(m.on_report(t0, from, &join, &no_ssm), vec![Action::Changed]);
        assert_eq!(m.groups(t0)[0].version, 1);
        let a = m.on_report(t0, from, &Report::Leave { group: g }, &no_ssm);
        assert!(matches!(&a[0], Action::Send { dst, query } if *dst == g && query.version == 1));
        for ignored in ["ff02::5", "ff12::1", "ff01::1", "fe80::1", "239.1.1.1"] {
            let join = Report::Join {
                group: ip(ignored),
                version: 1,
            };
            assert_eq!(m.on_report(t0, from, &join, &no_ssm), vec![], "{ignored}");
        }
        m.on_query(t0, ip("fe80::1"), &general_from(0, Duration::ZERO));
        assert_eq!(m.querier_address(), Some(ip("fe80::1")));
    }

    #[test]
    fn ignored_groups() {
        let t0 = Instant::now();
        let mut m = link(t0);
        for g in ["224.0.0.5", "224.0.0.255", "10.0.0.1", "ff05::1"] {
            assert_eq!(
                report(
                    &mut m,
                    t0,
                    &Report::Join {
                        group: ip(g),
                        version: 2
                    }
                ),
                vec![],
                "{g}"
            );
            assert_eq!(
                report(&mut m, t0, &rec_for(g, RecordKind::IsInclude, &[1])),
                vec![],
                "{g}"
            );
        }
        assert_eq!(m.joined_groups().len(), 0);
        assert_eq!(
            report(
                &mut m,
                t0,
                &Report::Join {
                    group: ip("224.0.1.1"),
                    version: 2
                }
            ),
            vec![Action::Changed]
        );
    }

    #[test]
    fn ssm_ignores_any_source_requests() {
        let t0 = Instant::now();
        let mut m = link(t0);
        let ssm =
            |g: IpAddr| matches!(g, IpAddr::V4(a) if a.octets()[0] == 232).then(BTreeSet::new);
        let g = "232.1.1.1";
        let from = ip("10.0.0.50");
        for r in [
            Report::Join {
                group: ip(g),
                version: 2,
            },
            Report::Leave { group: ip(g) },
            rec_for(g, RecordKind::IsExclude, &[]),
            rec_for(g, RecordKind::ToExclude, &[1]),
        ] {
            assert_eq!(m.on_report(t0, from, &r, &ssm), vec![]);
        }
        assert_eq!(m.ssm_ignored(), 4);
        let join = rec_for(g, RecordKind::IsInclude, &[1]);
        assert_eq!(m.on_report(t0, from, &join, &ssm), vec![Action::Changed]);
        assert!(m.wants(ip(g), src(1)));
        let block = rec_for(g, RecordKind::BlockOld, &[1]);
        assert_eq!(sent(&m.on_report(t0, from, &block, &ssm)).len(), 1);
        assert_eq!(m.ssm_ignored(), 4);
    }

    /// RFC 4604 section 3 with a static mapping: a v2/MLDv1 report joins the
    /// mapped sources; a leave asks Q(G), then they go unless a host answers.
    #[test]
    fn ssm_mapping_of_older_hosts() {
        let t0 = Instant::now();
        let from = ip("10.0.0.50");
        let g = ip("232.1.1.1");
        let ssm = |a: IpAddr| {
            a.to_string()
                .starts_with("232.")
                .then(|| srcs(&[1, 2]).into_iter().collect())
        };
        let join = Report::Join {
            group: g,
            version: 2,
        };
        let leave = Report::Leave { group: g };
        let mut m = link(t0);
        assert_eq!(m.on_report(t0, from, &join, &ssm), vec![Action::Changed]);
        assert!(m.wants(g, src(1)) && m.wants(g, src(2)) && !m.wants(g, src(3)));
        let v = &m.groups(t0)[0];
        assert_eq!((v.mode, v.version), (FilterMode::Include, 2));
        // A leave: Q(G) as IGMPv2, twice; a host answers, the sources stay.
        let q = sent(&m.on_report(t0, from, &leave, &ssm));
        assert_eq!(q.len(), 1);
        assert_eq!((q[0].version, q[0].group, q[0].s_flag), (2, Some(g), false));
        assert_eq!(m.on_report(t0 + S, from, &join, &ssm).len(), 1, "2nd Q(G)");
        m.poll(t0 + 3 * S);
        assert!(m.wants(g, src(1)));
        // Nobody answers: gone after the Last Member Query Time.
        let t1 = t0 + 10 * S;
        m.on_report(t1, from, &leave, &ssm);
        m.poll(t1 + S);
        assert!(m.wants(g, src(1)));
        assert!(m.poll(t1 + 2 * S).contains(&Action::Changed));
        assert!(!m.wants(g, src(1)) && m.joined_groups().is_empty());
        // A late leave has no mapped state: ignored and counted.
        assert_eq!(m.on_report(t1 + 3 * S, from, &leave, &ssm), vec![]);
        assert_eq!(m.ssm_ignored(), 1);
        // A non-querier sends nothing; the querier's Q(G) lowers the timers.
        m.on_report(t1, from, &join, &ssm);
        let mut q = general_from(2, Duration::ZERO);
        m.on_query(t1, ip("10.0.0.1"), &q);
        assert_eq!(m.on_report(t1, from, &leave, &ssm), vec![]);
        q.group = Some(g);
        q.max_resp = S;
        m.on_query(t1, ip("10.0.0.1"), &q);
        m.poll(t1 + 2 * S);
        assert!(!m.wants(g, src(1)));
        // With an IGMPv1 host a leave does nothing.
        let mut m = link(t0);
        let v1 = Report::Join {
            group: g,
            version: 1,
        };
        m.on_report(t0, from, &v1, &ssm);
        assert_eq!(m.on_report(t0, from, &leave, &ssm), vec![]);
    }

    #[test]
    fn group_views() {
        let t0 = Instant::now();
        let mut m = link(t0);
        report(
            &mut m,
            t0,
            &rec_for("239.1.1.2", RecordKind::IsInclude, &[1]),
        );
        report(
            &mut m,
            t0 + S,
            &rec_for("239.1.1.2", RecordKind::IsInclude, &[2]),
        );
        m.on_report(
            t0,
            ip("10.0.0.7"),
            &rec(RecordKind::IsExclude, &[3]),
            &no_ssm,
        );
        let views = m.groups(t0 + 10 * S);
        let want = [
            GroupView {
                group: ip(G),
                mode: FilterMode::Exclude,
                sources: srcs(&[3]),
                version: 3,
                last_reporter: ip("10.0.0.7"),
                expires: GMI.checked_sub(10 * S).unwrap(),
            },
            GroupView {
                group: ip("239.1.1.2"),
                mode: FilterMode::Include,
                sources: srcs(&[1, 2]),
                version: 3,
                last_reporter: ip("10.0.0.50"),
                expires: GMI.checked_sub(9 * S).unwrap(),
            },
        ];
        assert_eq!(views, want);
        assert_eq!(m.groups(t0 + 1000 * S)[0].expires, Duration::ZERO);
    }

    #[test]
    fn params_changes() {
        let t0 = Instant::now();
        let mut m = link(t0);
        m.set_params(Params {
            robustness: 9,
            ..Params::default()
        });
        report(&mut m, t0, &rec(RecordKind::IsInclude, &[1]));
        assert_eq!(
            m.groups[&ip(G)].sources[&src(1)],
            Some(t0 + 9 * 125 * S + 10 * S)
        );
        let q = sent(&report(&mut m, t0, &rec(RecordKind::BlockOld, &[1])));
        assert_eq!(q[0].qrv, 0);
        assert_eq!(Params::default().robustness, 2);
    }

    #[test]
    fn decode_error_display() {
        assert_eq!(DecodeError::Truncated.to_string(), "truncated message");
        assert_eq!(DecodeError::BadChecksum.to_string(), "bad checksum");
        assert_eq!(
            DecodeError::Unknown(7).to_string(),
            "unknown message type 7"
        );
        assert_eq!(DecodeError::Invalid("x").to_string(), "invalid message: x");
    }
}
