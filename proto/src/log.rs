use serde::{Deserialize, Serialize};

/// Wire twin of `tracing::Level` — kept separate so no component needs to
/// depend on `tracing`'s own (de)serialization support.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, nos_proto_derive::Cli)]
pub enum LogLevel {
    /// Very fine-grained diagnostics.
    Trace,
    /// Debugging detail.
    Debug,
    /// Normal operation.
    Info,
    /// Something unexpected but recoverable.
    Warn,
    /// Something failed.
    Error,
}

impl LogLevel {
    /// Severity order, `Trace` lowest; for minimum-level filters.
    pub const fn rank(self) -> u8 {
        match self {
            LogLevel::Trace => 0,
            LogLevel::Debug => 1,
            LogLevel::Info => 2,
            LogLevel::Warn => 3,
            LogLevel::Error => 4,
        }
    }
}

/// One structured log record, as forwarded by any component process to
/// `nos-logd` (`LogRequest::Push`) or returned to a querying client
/// (`LogEvent::Logs`/`Line`).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Milliseconds since the Unix epoch, from the forwarding process's own
    /// clock — `nos-logd` never rewrites this on receipt, so ordering
    /// reflects when the event was emitted, not when it arrived.
    pub timestamp_ms: u64,
    /// Severity.
    pub level: LogLevel,
    /// Identifies which process emitted this entry, e.g. `"nos-ribd[rt1]"`,
    /// `"nos-bgpd[r1]"`, `"nos-interfaced"`, `"nos-configd"`,
    /// `"nos-watchdogd"` — the same identity `nos-watchdogd` already uses
    /// for its own `ProcessSpec` names.
    pub source: String,
    /// The `tracing` event's target (typically a module path).
    pub target: String,
    /// The message text, including structured fields.
    pub message: String,
    /// The event's structured fields (other than `message`), flattened to
    /// their `Display`/`Debug` text — e.g. `("table", "rt1")`.
    pub fields: Vec<(String, String)>,
}

impl LogEntry {
    /// True when the entry is at least `min_level` and, if given, `needle`
    /// is a case-insensitive substring of the source, target, message or any
    /// field (as its key, value or `key=value`). Raw text, not sanitised.
    pub fn matches(&self, min_level: Option<LogLevel>, needle: Option<&str>) -> bool {
        if min_level.is_some_and(|m| self.level.rank() < m.rank()) {
            return false;
        }
        let Some(n) = needle else { return true };
        let n = n.to_lowercase();
        let hit = |h: &str| h.to_lowercase().contains(&n);
        hit(&self.source)
            || hit(&self.target)
            || hit(&self.message)
            || self
                .fields
                .iter()
                .any(|(k, v)| hit(k) || hit(v) || hit(&format!("{k}={v}")))
    }
}

/// Messages sent from a client to `nos-logd`'s IPC socket.
///
/// New variants must always be appended, never inserted — `postcard` encodes
/// enum variants by index, so reordering breaks wire compatibility with
/// already-built binaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogRequest {
    /// Forwards one log record. Sent by every other component process over
    /// one long-lived connection held for the process's whole lifetime — not
    /// a one-shot request, so `nos-logd` sends no reply to it (see
    /// `LogEvent`'s doc comment).
    Push(LogEntry),
    /// One-shot: the current buffer, optionally filtered by `source` (exact
    /// match) and capped to the most recent `limit` entries.
    GetLogs {
        /// Only entries from this daemon.
        source: Option<String>,
        /// Maximum number of entries to return.
        limit: Option<usize>,
    },
    /// Like `GetLogs`, but the connection stays open afterwards: the reply
    /// is followed by one `LogEvent::Line` per new matching entry, streamed
    /// until the client disconnects.
    Tail {
        /// Only entries from this daemon.
        source: Option<String>,
    },
    /// Forwards one typed event (`nos_log_client::emit`). `seq`, `boot` and
    /// `source` of the pushed value are overwritten by `nos-logd`. No reply.
    PushEvent(TelemetryEvent),
    /// One-shot, then streaming: the events after `after` (a `seq`, 0 = all
    /// kept), as `LogEvent::Events`, then one `LogEvent::EventLine` per new
    /// event. A `LogEvent::EventLine` carrying `EventKind::Lagged` means the
    /// subscriber fell behind and events were skipped.
    TailEvents {
        /// Resume after this `seq` (exclusive).
        after: u64,
    },
}

/// Messages sent from `nos-logd` to a client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogEvent {
    /// Reply to `GetLogs`, and the first reply to `Tail` (the buffer as it
    /// stood at subscribe time, before any streamed `Line`).
    Logs(Vec<LogEntry>),
    /// One new matching entry, streamed after `Tail`'s initial `Logs` reply.
    Line(LogEntry),
    /// Something failed.
    Error(String),
    /// Reply to `TailEvents`: the kept events after the cursor.
    Events(Vec<TelemetryEvent>),
    /// One new event, streamed after `Events`.
    EventLine(TelemetryEvent),
}

/// Which protocol timer an event is about (`TimerStarted`/`Fired`/`Stopped`).
/// Append-only, like every wire enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimerId {
    /// BGP hold timer (RFC 4271 §4.4).
    BgpHold,
    /// BGP send-hold timer (RFC 9687).
    BgpSendHold,
    /// BGP keepalive timer.
    BgpKeepalive,
}

/// What happened to an LSA (`EventKind::OspfLsa`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LsaOp {
    /// This router originated (or refreshed) it.
    Originated,
    /// A neighbor's copy was installed.
    Installed,
    /// This router flushed its own LSA (RFC 2328 §14.1).
    PrematurelyAged,
    /// Aging evicted it at `MaxAge`.
    MaxageFlushed,
}

/// The steps of an EVPN IGMP sync (RFC 9251 Types 7 and 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IgmpSyncOp {
    /// A Type 7 (join sync) was originated.
    JoinOriginated,
    /// A Type 7 from the peer was installed.
    Installed,
    /// A Type 8 (leave sync) was originated.
    LeaveOriginated,
    /// The leave timer started on the receiving PE.
    LeaveTimerStarted,
    /// The synced membership was removed.
    Removed,
}

/// What happened, typed. Harness phases wait on these in order instead of
/// parsing log lines (#2035). New variants are appended, never inserted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EventKind {
    /// A supervised daemon finished starting (emitted by the daemon itself).
    DaemonReady,
    /// `nos-watchdogd` has every daemon it wants running up.
    AllReady,
    /// The sender's queue overflowed: `count` events were lost before this one.
    Dropped {
        /// Number of lost events.
        count: u64,
    },
    /// A subscriber fell behind: events `from_seq..=to_seq` were not delivered.
    Lagged {
        /// First skipped `seq`.
        from_seq: u64,
        /// Last skipped `seq`.
        to_seq: u64,
    },
    /// `nos-configd` committed running config number `commit`.
    ConfigCommitted {
        /// The commit number (starts at 1, +1 per commit).
        commit: u64,
    },
    /// A BGP session changed state.
    BgpSession {
        /// Peer address.
        peer: String,
        /// Old state name.
        from: String,
        /// New state name.
        to: String,
        /// Why (the same text the log line carries).
        reason: String,
    },
    /// A BGP NOTIFICATION was sent (`sent` true) or received.
    BgpNotification {
        /// Peer address.
        peer: String,
        /// True when this router sent it.
        sent: bool,
        /// Error code.
        code: u8,
        /// Error subcode.
        subcode: u8,
    },
    /// A protocol timer was armed. `ms` is its length.
    TimerStarted {
        /// Which timer.
        timer: TimerId,
        /// Scope, e.g. the peer address.
        scope: String,
        /// Length in ms.
        ms: u64,
    },
    /// A protocol timer expired.
    TimerFired {
        /// Which timer.
        timer: TimerId,
        /// Scope, e.g. the peer address.
        scope: String,
    },
    /// A protocol timer was cancelled before it expired.
    TimerStopped {
        /// Which timer.
        timer: TimerId,
        /// Scope, e.g. the peer address.
        scope: String,
    },
    /// `nos-lacpd` derived (or re-derived) the ESI of an `esi-auto` aggregate.
    EsiDerived {
        /// The aggregate name.
        aggregate: String,
        /// The derived ESI.
        esi: String,
    },
    /// `nos-lacpd` withdrew the derived ESI of an aggregate.
    EsiWithdrawn {
        /// The aggregate name.
        aggregate: String,
    },
    /// `nos-fdbd` handled an EVPN IGMP sync (RFC 9251) step for a group.
    IgmpSync {
        /// What happened.
        op: IgmpSyncOp,
        /// The broadcast domain.
        domain: String,
        /// The multicast group.
        group: String,
    },
    /// `nos-ribd` programmed (`installed`) or removed an MPLS ILM entry.
    IlmChanged {
        /// The routing table.
        table: String,
        /// The incoming label.
        label: u32,
        /// True when installed, false when removed.
        installed: bool,
    },
    /// `nos-ribd` programmed (`installed`) or removed a kernel route.
    RouteChanged {
        /// The kernel table id.
        table_id: u32,
        /// The prefix.
        prefix: String,
        /// True when added or replaced, false when removed.
        installed: bool,
        /// The route source (`Ospf`, `Bgp`, ...); empty for a removal.
        source: String,
        /// A backup (LFA) route.
        backup: bool,
        /// A discard (blackhole) route.
        discard: bool,
        /// How many next hops it has; 0 for a removal.
        next_hops: u32,
        /// The gateways of the hops, comma-joined (the `gateway=` of the log line).
        gateway: String,
        /// A remote-LFA tunnel route.
        tunnel: bool,
        /// The add replaced a route that held the slot.
        replaced: bool,
        /// The route uses a nexthop group.
        grouped: bool,
    },
    /// An OSPF (`protocol` `ospf`/`ospfv3`) neighbor reached Full.
    OspfNeighborFull {
        /// `ospf` or `ospfv3`.
        protocol: String,
        /// The link (attach point).
        link: String,
        /// The neighbor router id.
        neighbor: String,
    },
    /// An IS-IS adjacency came up.
    IsisAdjacencyUp {
        /// The interface.
        interface: String,
        /// The neighbor system id.
        neighbor: String,
    },
    /// A BFD session changed to Up (`up`) or Down/AdminDown.
    BfdSession {
        /// The peer address.
        peer: String,
        /// True when Up.
        up: bool,
    },
    /// A VRRP virtual router changed state.
    VrrpStateChanged {
        /// The attach point (`eth1.0`).
        interface: String,
        /// The VRID.
        vrid: u8,
        /// `ipv4` or `ipv6`.
        family: String,
        /// `active`, `backup` or `initialize`.
        state: String,
    },
    /// An OSPF or `OSPFv3` LSA was originated, installed, prematurely aged or flushed at `MaxAge`.
    OspfLsa {
        /// `ospf` or `ospfv3`.
        protocol: String,
        /// What happened.
        op: LsaOp,
        /// The LSA type (`OSPFv3`: the 16-bit function code).
        lsa_type: u32,
        /// Link State ID.
        link_state_id: String,
        /// Advertising router.
        advertising_router: String,
        /// For an installed LSA: the neighbor that sent it.
        neighbor: Option<String>,
        /// For an installed LSA: the link it came in on.
        link: Option<String>,
    },
    /// An OSPF neighbor changed state (`init`, `two-way`, `down`).
    OspfNeighborState {
        /// `ospf` or `ospfv3`.
        protocol: String,
        /// The link (attach point).
        link: String,
        /// The neighbor router id; `None` when only a count of expired ones is known.
        neighbor: Option<String>,
        /// The new state.
        state: String,
    },
    /// The local router took a role on a broadcast link (`dr`, `backup`, `dr-other`).
    OspfInterfaceRole {
        /// `ospf` or `ospfv3`.
        protocol: String,
        /// The link (attach point).
        link: String,
        /// The role.
        role: String,
        /// The elected DR.
        dr: String,
        /// The elected BDR, when known.
        bdr: Option<String>,
    },
    /// An SPF run was scheduled by the throttle.
    OspfSpfScheduled {
        /// The delay in ms.
        delay_ms: u64,
        /// The throttle state (`initial`, `short`, `long`).
        state: String,
    },
    /// A named milestone a daemon marked with an `evt = \"name\"` field on a `tracing`
    /// event (`nos_log_client::ForwardingLayer` turns it into this). `fields` are the
    /// event's other fields, as text. The name is stable; the human message may change.
    Milestone {
        /// The milestone name (`ospf-helper-grace-period-entered`).
        name: String,
        /// The event's other fields.
        fields: Vec<(String, String)>,
    },
    /// A harness probe: `nos-logd` echoes it so the `events` phase can test
    /// order, resume and drops without a protocol (`dev-args` use only).
    Probe {
        /// Caller-chosen label.
        tag: String,
    },
    /// Several `RouteChanged` events at once (`nos-ribd` batches a burst so a 75,000-route
    /// install is a few hundred events, never shed). The order inside is the order of the
    /// changes; consumers unpack it into one `RouteChanged` each.
    RouteChangedBatch {
        /// The changes, oldest first.
        changes: Vec<RouteChange>,
    },
    /// An SR policy of `nos-ribd` changed its active candidate path.
    SrPolicyChanged {
        /// The routing table.
        table: String,
        /// The policy name.
        policy: String,
        /// The preference of the active path; `None`: no valid path.
        active_preference: Option<u32>,
    },
}

/// One kernel route change inside a `RouteChangedBatch` (the fields of `RouteChanged`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags of one route, as in RouteChanged"
)]
pub struct RouteChange {
    /// The kernel table id.
    pub table_id: u32,
    /// The prefix.
    pub prefix: String,
    /// True when added or replaced, false when removed.
    pub installed: bool,
    /// The route source; empty for a removal.
    pub source: String,
    /// A backup (LFA) route.
    pub backup: bool,
    /// A discard (blackhole) route.
    pub discard: bool,
    /// How many next hops it has; 0 for a removal.
    pub next_hops: u32,
    /// The gateways, comma-joined.
    pub gateway: String,
    /// A remote-LFA tunnel route.
    pub tunnel: bool,
    /// The add replaced a route that held the slot.
    pub replaced: bool,
    /// The route uses a nexthop group.
    pub grouped: bool,
}

/// One typed event with its ordering stamps. `nos-logd` assigns `seq`/`boot`/
/// `source`; the sender fills the rest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    /// Gap-free per `nos-logd` boot, in arrival order.
    pub seq: u64,
    /// `nos-logd` boot id: a new boot restarts `seq`.
    pub boot: u64,
    /// Emitting process, from its certificate (`nos-bgpd[r1]`).
    pub source: String,
    /// Emitting process id.
    pub pid: u32,
    /// Per emitting process, gap-free: a gap means a dropped event.
    pub source_seq: u64,
    /// Emitter's clock (ms since the epoch). Diagnostics only.
    pub emitted_ms: u64,
    /// Running-config commit the emitter has applied, when it knows.
    pub commit: Option<u64>,
    /// What happened.
    pub kind: EventKind,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(level: LogLevel) -> LogEntry {
        LogEntry {
            timestamp_ms: 0,
            level,
            source: "nos-ribd[rt1]".into(),
            target: "nos_rib::driver".into(),
            message: "Route Installed".into(),
            fields: vec![("Prefix".into(), "10.0.0.0/8".into())],
        }
    }

    #[test]
    fn level_filter() {
        use LogLevel::*;
        assert!(Trace.rank() < Debug.rank() && Warn.rank() < Error.rank());
        for (min, keeps) in [
            (Trace, [true; 5]),
            (Warn, [false, false, false, true, true]),
            (Error, [false, false, false, false, true]),
        ] {
            for (l, k) in [Trace, Debug, Info, Warn, Error].into_iter().zip(keeps) {
                assert_eq!(entry(l).matches(Some(min), None), k, "{min:?} {l:?}");
            }
        }
    }

    #[test]
    fn needle() {
        let e = entry(LogLevel::Info);
        assert!(e.matches(None, None));
        assert!(e.matches(None, Some("")));
        for n in [
            "RIBD[RT1]",
            "NOS_RIB::",
            "route installed",
            "prefix",
            "10.0.0.0",
            "prefix=10.0",
        ] {
            assert!(e.matches(None, Some(n)), "{n}");
        }
        assert!(!e.matches(None, Some("rt1nos_rib")));
        assert!(!e.matches(None, Some("absent")));
        assert!(!e.matches(Some(LogLevel::Warn), Some("route")));
        assert!(e.matches(Some(LogLevel::Info), Some("route")));
        let mut u = e;
        u.message = "café".into();
        assert!(u.matches(None, Some("CAFÉ")));
    }

    #[test]
    fn every_event_kind_round_trips_on_the_wire() {
        let kinds = vec![
            EventKind::DaemonReady,
            EventKind::AllReady,
            EventKind::Dropped { count: 3 },
            EventKind::Lagged {
                from_seq: 1,
                to_seq: 9,
            },
            EventKind::ConfigCommitted { commit: 7 },
            EventKind::BgpSession {
                peer: "p".into(),
                from: "a".into(),
                to: "b".into(),
                reason: String::new(),
            },
            EventKind::BgpNotification {
                peer: "p".into(),
                sent: true,
                code: 8,
                subcode: 0,
            },
            EventKind::TimerStarted {
                timer: TimerId::BgpSendHold,
                scope: "p".into(),
                ms: 12_000,
            },
            EventKind::TimerFired {
                timer: TimerId::BgpHold,
                scope: "p".into(),
            },
            EventKind::TimerStopped {
                timer: TimerId::BgpKeepalive,
                scope: "p".into(),
            },
            EventKind::EsiDerived {
                aggregate: "ae1".into(),
                esi: "01:00".into(),
            },
            EventKind::EsiWithdrawn {
                aggregate: "ae1".into(),
            },
            EventKind::IgmpSync {
                op: IgmpSyncOp::LeaveTimerStarted,
                domain: "d".into(),
                group: "239.1.1.1".into(),
            },
            EventKind::IlmChanged {
                table: "rt1".into(),
                label: 16004,
                installed: true,
            },
            EventKind::OspfLsa {
                protocol: "ospf".into(),
                op: LsaOp::Installed,
                lsa_type: 5,
                link_state_id: "1.1.1.1".into(),
                advertising_router: "2.2.2.2".into(),
                neighbor: Some("3.3.3.3".into()),
                link: None,
            },
            EventKind::OspfNeighborState {
                protocol: "ospf".into(),
                link: "l".into(),
                neighbor: None,
                state: "down".into(),
            },
            EventKind::OspfInterfaceRole {
                protocol: "ospf".into(),
                link: "l".into(),
                role: "dr".into(),
                dr: "1.1.1.1".into(),
                bdr: None,
            },
            EventKind::OspfSpfScheduled {
                delay_ms: 50,
                state: "initial".into(),
            },
            EventKind::Milestone {
                name: "n".into(),
                fields: vec![("k".into(), "v".into())],
            },
            EventKind::Probe { tag: "t".into() },
        ];
        for kind in kinds {
            let e = TelemetryEvent {
                seq: 1,
                boot: 2,
                source: "s".into(),
                pid: 3,
                source_seq: 4,
                emitted_ms: 5,
                commit: Some(6),
                kind,
            };
            let bytes = serde_json::to_vec(&e).unwrap();
            assert_eq!(serde_json::from_slice::<TelemetryEvent>(&bytes).unwrap(), e);
        }
    }
}
