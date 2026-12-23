//! RFC 2328 §10.6-10.8's Database Description negotiation and summary-list
//! exchange, unchanged by RFC 5340 beyond the LSA header it carries — shared
//! by `nos-ospf` and `nos-ospfv3`. Pure with respect to I/O (no sockets, no
//! timers), but — unlike `neighbor::step` — mutates the `AdjacencyData` it's
//! given directly, since that data (request/retransmission lists) is built
//! up incrementally across many packets rather than swapped wholesale.
//!
//! Real RFC 2328 §10.8 pagination: the local LSDB summary is chunked into
//! `max_headers`-sized pieces, one chunk per DD sequence number, each acked
//! before the next is sent, in both directions. `max_headers` is derived per
//! link from its effective MTU (`mtu_based_max_headers`) unless a daemon's
//! `--dbd-max-headers` test/debug flag overrides it.
//!
//! Also the LSR/LSU/LSAck handling (RFC 2328 §10.7, §13, §13.5). Where the
//! families differ (stub/NSSA scope, opaque LSAs, store routing, the Grace
//! exemption, the DBD Options value, the header overhead) the daemon passes
//! a closure or a `Params`/`Stores` value.

use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::flood::{ack_action, floods_back, AckAction, LinkFlood, Receipt, RxVerdict};
use crate::lsa::{Lsa, LsaHeader, MAX_AGE};
use crate::lsdb::{InstallOutcome, Key, Lsdb, Origin, MIN_LS_ARRIVAL};
use crate::neighbor::{Event, NeighborState};

/// The LSA header's wire length, identical in RFC 2328 and RFC 5340.
pub const LSA_HEADER_LEN: usize = 20;

/// Fixed per-DBD-packet LSA-header budget used as `--dbd-max-headers`'s
/// default when a test/debug run wants a fixed override rather than the real
/// MTU-derived one (`mtu_based_max_headers`).
pub const DEFAULT_DBD_MAX_HEADERS: usize = 64;

/// How many LSA headers fit in one DBD packet on a link of this MTU: the MTU
/// minus `overhead` (IP header + OSPF header + fixed DBD body: v2 20+24+8, v3
/// 40+16+12), over `LSA_HEADER_LEN` — floored at 1 so a tiny MTU still makes
/// progress.
pub fn mtu_based_max_headers(mtu: u16, overhead: usize) -> usize {
    (mtu as usize)
        .saturating_sub(overhead)
        .checked_div(LSA_HEADER_LEN)
        .unwrap_or(0)
        .max(1)
}

/// Receive buffer for one OSPF packet: the largest IP datagram.
pub const RECV_BUF_LEN: usize = 65_535;

/// `recv` with `MSG_TRUNC` returns the datagram's real length: `true` when it
/// did not fit the `cap`-byte buffer, so the bytes held are a cut-off packet.
pub fn truncated(n: usize, cap: usize) -> bool {
    n > cap
}

/// Splits `items` into consecutive chunks whose summed `size_of` stays within
/// `budget` bytes (greedy, order kept). Every chunk holds at least one item, so
/// an item larger than the budget travels alone (RFC 2328 §13.3: the kernel
/// then fragments it); empty input gives no chunks.
pub fn chunk_by_budget<T>(items: &[T], budget: usize, size_of: impl Fn(&T) -> usize) -> Vec<&[T]> {
    let mut chunks = Vec::new();
    let (mut start, mut used) = (0, 0);
    for (i, item) in items.iter().enumerate() {
        let size = size_of(item);
        if i > start && used + size > budget {
            chunks.push(&items[start..i]);
            (start, used) = (i, 0);
        }
        used += size;
    }
    if start < items.len() {
        chunks.push(&items[start..]);
    }
    chunks
}

/// RFC 2328 §10.6 (RFC 5340 §4.2.1 keeps it): a DBD whose Interface MTU
/// exceeds this link's effective MTU is rejected, since the neighbor could send
/// DBDs we can't receive whole. Smaller, equal and 0 (not advertised) are fine,
/// and `ignore` (`mtu-ignore`) skips the check.
pub fn mtu_acceptable(neighbor_mtu: u16, local_mtu: u16, ignore: bool) -> bool {
    ignore || neighbor_mtu <= local_mtu
}

/// One Database Description packet's contents (RFC 2328 A.3.3, RFC 5340
/// A.3.3), wire-agnostic: each daemon's `packet.rs` aliases it and keeps the
/// codec. `options` is v2's 8-bit or v3's 24-bit Options field.
// The wire's I/M/MS/R flag bits, each read on its own.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq)]
pub struct Dbd<H, X = ()> {
    pub router_id: Ipv4Addr,
    pub area_id: Ipv4Addr,
    pub interface_mtu: u16,
    pub options: u32,
    /// "I"nit bit: this is the first packet in the exchange.
    pub init: bool,
    /// "M"ore bit: the sender has more summary list entries to send.
    pub more: bool,
    /// "MS" bit: the sender considers itself master for this exchange.
    pub master: bool,
    /// RFC 4811 "R" bit: the DBD belongs to an out-of-band resynchronization
    /// (`OSPFv2` only; v3 never sets it).
    pub resync: bool,
    pub dd_sequence_number: u32,
    pub lsa_headers: Vec<H>,
    /// RFC 5613 LLS block carried after the packet (`OSPFv2` only; `()` for v3).
    pub lls: Option<X>,
}

/// The `Dbd` of an LSA family `L`.
type DbdOf<L> = Dbd<<L as Lsa>::Header, <L as Lsa>::Lls>;

/// A retransmission-list entry: the LSA and when it was last sent (#1516).
#[derive(Debug, Clone, PartialEq)]
pub struct Rxmt<L: Lsa> {
    pub lsa: Arc<L>,
    pub last_sent: Instant,
}

/// One neighbor's DBD/LSR/LSU exchange state, from `ExStart` onward.
// Independent flags, each read on its own.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq)]
pub struct AdjacencyData<L: Lsa> {
    pub is_master: bool,
    /// RFC 4811 §2.2 `OOBResync`: this adjacency is resynchronizing out of band
    /// (every DBD we send carries the R bit); only ever true in
    /// `ExStart`/`Exchange`/`Loading`.
    pub oob_resync: bool,
    pub dd_sequence_number: u32,
    /// LSAs this router still needs a full copy of via LSR/LSU.
    pub request_list: Vec<Key<L>>,
    /// LSAs sent via LSU, awaiting an `LSAck` — resent by `link.rs`'s
    /// retransmit sweep until acked.
    pub retransmission_list: HashMap<Key<L>, Rxmt<L>>,
    /// The most recent DBD this router sent this neighbor (negotiation
    /// packet, poll, or reply) — resent by `link.rs`'s retransmit sweep
    /// until superseded by the next stage of the exchange. Necessary
    /// because the two sides' Hello-driven `TwoWay`/`ExStart` transitions
    /// aren't synchronized: whichever side reaches `ExStart` first sends a
    /// negotiation packet the other side isn't ready to receive yet, so
    /// without a resend that first packet is silently dropped forever.
    pub last_dbd_sent: Option<Dbd<L::Header, L::Lls>>,
    /// RFC 2328 §10.8: local LSDB headers not yet sent to this neighbor —
    /// seeded once from a full LSDB snapshot at `ExStart` exit, then drained
    /// `max_headers` at a time (`pop_chunk`), one chunk per DD sequence
    /// number, until empty.
    pub summary_remaining: VecDeque<L::Header>,
    /// RFC 2328 §13.5 delayed acknowledgment: headers of LSAs received from
    /// this neighbor and not yet acknowledged. The daemon's
    /// `on_lsu_received` appends here instead of answering each LSU with its
    /// own `LSAck`; `link.rs`'s `RXMT_INTERVAL` sweep (`flush_pending_acks`,
    /// via `take_pending_acks`) sends them as one packet.
    pub pending_acks: Vec<L::Header>,
    /// When `pending_acks` last went from empty to non-empty — purely for
    /// the "how long was this batch held" figure the flush logs.
    pub pending_acks_since: Option<Instant>,
    /// RFC 5250 §3 (v2 only): the neighbor's DBD set the O-bit, so it may be
    /// sent opaque LSAs. Learnt in `ExStart` (`Params::peer_opaque_capable`).
    pub opaque_capable: bool,
    /// v2 only: the link is in a stub area (RFC 2328 §3.6) or an NSSA.
    pub stub: bool,
    /// v2 only: the link is in an NSSA (RFC 3101).
    pub nssa: bool,
    /// Master only, set by `start_negotiation`: no real poll (only the bare
    /// negotiation packet) has gone out yet. A master whose summary is empty
    /// from the start (a restarting router, RFC 3623) must still send one on
    /// the first reply, or the slave — which answered the bare packet —
    /// never sees the M=0 poll that ends its exchange.
    pub unpolled: bool,
    /// RFC 2328 §13 step 8: when the database copy of an LSA was last sent
    /// back to this neighbor for an older instance it flooded; one per
    /// `MIN_LS_ARRIVAL` per LSA. Pruned on each use, so bounded by the LSAs
    /// refuted within that window.
    pub db_resent: HashMap<Key<L>, Instant>,
    /// #1626: when an LSR was last sent to this neighbor for an LSA of ours
    /// that its `LSAck` showed in a newer instance (`lsack_hint`); one per
    /// `MIN_LS_ARRIVAL` per LSA, pruned on use.
    pub ack_requested: HashMap<Key<L>, Instant>,
}

// By hand: a derive would demand `L: Default`.
impl<L: Lsa> Default for AdjacencyData<L> {
    fn default() -> Self {
        Self {
            oob_resync: false,
            is_master: false,
            dd_sequence_number: 0,
            request_list: Vec::new(),
            retransmission_list: HashMap::new(),
            last_dbd_sent: None,
            summary_remaining: VecDeque::new(),
            pending_acks: Vec::new(),
            pending_acks_since: None,
            opaque_capable: false,
            stub: false,
            nssa: false,
            unpolled: false,
            db_resent: HashMap::new(),
            ack_requested: HashMap::new(),
        }
    }
}

/// One effect `link.rs` must carry out — sending a packet, or feeding an
/// `Event` back into `neighbor::step`.
#[derive(Debug, Clone, PartialEq)]
pub enum Action<L: Lsa> {
    SendDbd(Dbd<L::Header, L::Lls>),
    SendLsr(Vec<Key<L>>),
    SendLsu(Vec<Arc<L>>),
    SendLsAck(Vec<L::Header>),
    NeighborEvent(Event),
    /// RFC 4811 §2.4: a `Full` neighbor opened an out-of-band resynchronization.
    /// The daemon restarts the adjacency at `ExStart` with `oob_resync` set,
    /// without the usual teardown, and feeds the same DBD back in.
    OobResyncStart,
}

/// The per-call values `on_dbd_received` needs from the daemon's link.
#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub local_router_id: Ipv4Addr,
    /// LSA headers per DBD (`mtu_based_max_headers` or the test override).
    pub max_headers: usize,
    /// The link's effective MTU, sent as Interface MTU.
    pub mtu: u16,
    /// The Options field of every DBD we send on this link.
    pub dbd_options: u32,
    /// v2: the received DBD set the O-bit (RFC 5250 §3); v3: always false.
    pub peer_opaque_capable: bool,
    /// v2: the DBD's LLS block carried the LR bit (RFC 4811 §2.1); v3: false.
    pub peer_oob_capable: bool,
}

/// Pops up to `max` headers off the front of `remaining` for the next DBD
/// packet, returning the chunk plus whether any remain after it (the `more`
/// bit). `VecDeque::pop_front` keeps this O(chunk size) per call.
fn pop_chunk<H>(remaining: &mut VecDeque<H>, max: usize) -> (Vec<H>, bool) {
    let chunk: Vec<H> = std::iter::from_fn(|| remaining.pop_front())
        .take(max)
        .collect();
    (chunk, !remaining.is_empty())
}

/// Handles one received DBD packet, given `state` (the neighbor's state
/// *before* this packet — `link.rs` applies any resulting `NeighborEvent`
/// via `neighbor::step` itself and passes the pre-transition state in on
/// the next call), driving RFC 2328 §10.6's master/slave negotiation
/// (`ExStart`) and §10.8's summary exchange (`Exchange`). The neighbor is
/// `dbd.router_id`.
///
/// `local_lsdb_headers` is a snapshot the caller takes from its LSDB before
/// calling this — kept out of this function's own state so it stays free of
/// any lock/await. `in_scope` says whether a header may be exchanged on this
/// link at all (v2: stub/NSSA, `lsa::in_area_scope`; v3: always); a DBD
/// listing one that isn't is `SeqNumberMismatch`, and it is never summarized.
/// `is_opaque` keeps opaque LSAs out of the summary for a neighbor that is
/// not opaque-capable (v3: never opaque).
pub fn on_dbd_received<L, FS, FO>(
    adj: &mut AdjacencyData<L>,
    state: NeighborState,
    p: &Params,
    dbd: &Dbd<L::Header, L::Lls>,
    local_lsdb_headers: &[L::Header],
    in_scope: FS,
    is_opaque: FO,
) -> Vec<Action<L>>
where
    L: Lsa,
    FS: Fn(&L::Header) -> bool,
    FO: Fn(&L::Header) -> bool,
{
    // RFC 4811 §2.4 DBD rules (the R bit never appears on v3).
    if adj.oob_resync && !dbd.resync {
        return vec![Action::NeighborEvent(Event::SeqNumberMismatch)];
    }
    if !adj.oob_resync && dbd.resync {
        if !p.peer_oob_capable {
            return vec![Action::NeighborEvent(Event::SeqNumberMismatch)];
        }
        if state == NeighborState::Full && dbd.init && dbd.more && dbd.master {
            return vec![Action::OobResyncStart];
        }
        return if matches!(
            state,
            NeighborState::Exchange | NeighborState::Loading | NeighborState::Full
        ) {
            vec![Action::NeighborEvent(Event::SeqNumberMismatch)]
        } else {
            Vec::new()
        };
    }
    // RFC 2328 §10.6: an AS-external LSA listed on a stub area's link (or a
    // Type-7 outside an NSSA) means the two databases can't agree — restart
    // the exchange.
    if matches!(state, NeighborState::ExStart | NeighborState::Exchange)
        && dbd.lsa_headers.iter().any(|h| !in_scope(h))
    {
        return vec![Action::NeighborEvent(Event::SeqNumberMismatch)];
    }
    match state {
        NeighborState::ExStart => {
            on_dbd_in_exstart(adj, p, dbd, local_lsdb_headers, &in_scope, &is_opaque)
        }
        NeighborState::Exchange => on_dbd_in_exchange(adj, p, dbd, local_lsdb_headers),
        NeighborState::Loading | NeighborState::Full => on_dbd_in_loading_or_full(adj, dbd),
        // `Down`/`Init`/`TwoWay`: no adjacency exists yet to receive a DBD
        // for in the first place.
        NeighborState::Down | NeighborState::Init | NeighborState::TwoWay => Vec::new(),
    }
}

/// RFC 2328 §10.6, a DBD received in `Loading`/`Full`:
/// - I-bit set: `SeqNumberMismatch`. Hello alone doesn't catch a peer that
///   hit `SeqNumberMismatch` on its own side (`BadLSReq`, an out-of-sequence
///   DBD, a packet lost in an auth key-change window) while Hellos still
///   list both routers: it sits in `ExStart` sending Init DBDs, and ignoring
///   them would leave it there for good. This also covers a graceful-restart
///   helper whose neighbor restarted while still `Full`.
/// - We are the slave and this is the master's duplicate of its last poll:
///   resend our last DBD. Without it, a lost final reply leaves the master
///   stuck in `Exchange` while we are already `Full`.
/// - Anything else (the master's duplicate, other strays): discarded.
fn on_dbd_in_loading_or_full<L: Lsa>(
    adj: &AdjacencyData<L>,
    dbd: &Dbd<L::Header, L::Lls>,
) -> Vec<Action<L>> {
    if dbd.init {
        return vec![Action::NeighborEvent(Event::SeqNumberMismatch)];
    }
    if !adj.is_master && dbd.master && dbd.dd_sequence_number == adj.dd_sequence_number {
        return adj
            .last_dbd_sent
            .clone()
            .map(Action::SendDbd)
            .into_iter()
            .collect();
    }
    Vec::new()
}

fn on_dbd_in_exstart<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    p: &Params,
    dbd: &Dbd<L::Header, L::Lls>,
    local_lsdb_headers: &[L::Header],
    in_scope: &impl Fn(&L::Header) -> bool,
    is_opaque: &impl Fn(&L::Header) -> bool,
) -> Vec<Action<L>> {
    let is_negotiation_attempt = dbd.init && dbd.more && dbd.master;

    match dbd.router_id.cmp(&p.local_router_id) {
        Ordering::Greater => {
            // Neighbor has the higher router-id: it is master, we are
            // slave. Accept either its genuine negotiation attempt
            // (I=1,M=1,MS=1) or its poll (I=0,MS=1, `more` either way) as
            // the trigger. The two sides' Hello-driven ExStart entry isn't
            // synchronized: if the master sent its attempt before we reached
            // 2-Way with it, `handle_dbd` had no adjacency to receive it into
            // and dropped it (and every retransmitted copy, since the master
            // only ever resends its latest packet). The only packet we ever
            // get is then its reply to our own late attempt; waiting for the
            // original would wait forever (found by the `ospf-dr` e2e
            // scenario: a third router joining a converged DR/BDR pair).
            let is_master_reply = !dbd.init && dbd.master;
            if !is_negotiation_attempt && !is_master_reply {
                return Vec::new();
            }
            adj.is_master = false;
            seed_summary(adj, p, local_lsdb_headers, in_scope, is_opaque);
            // Real content always starts with *our* reply (RFC 2328 §10.6) —
            // correct whether `dbd` is the bare attempt (no headers) or the
            // master's poll arriving first.
            let (reply, done) = slave_process_poll(adj, p, dbd, local_lsdb_headers);
            let mut actions = vec![
                Action::SendDbd(reply),
                Action::NeighborEvent(Event::NegotiationDone),
            ];
            if done {
                push_exchange_done(adj, &mut actions);
            }
            actions
        }
        Ordering::Less => {
            // We have the higher router-id: we are master. Accept either the
            // neighbor's negotiation attempt or its reply (MS bit clear) —
            // RFC 2328 §10.6 allows either, and the reply matters for the
            // same unsynchronized-ExStart reason as above: the neighbor,
            // already past ExStart, never resends its attempt.
            if !is_negotiation_attempt && dbd.master {
                return Vec::new();
            }
            // A reply must answer our ExStart sequence number; a stale one
            // is ignored and our negotiation DBD keeps being retransmitted.
            if !is_negotiation_attempt && dbd.dd_sequence_number != adj.dd_sequence_number {
                return Vec::new();
            }
            adj.is_master = true;
            seed_summary(adj, p, local_lsdb_headers, in_scope, is_opaque);
            if is_negotiation_attempt {
                // The bare handshake only. RFC 2328 §10.8: the master's own
                // content only starts once the slave's real reply arrives;
                // sending our first chunk now would race the slave's
                // identically-numbered reply instead of following it. Our
                // negotiation packet keeps being retransmitted
                // (`last_dbd_sent`) until superseded.
                return vec![Action::NeighborEvent(Event::NegotiationDone)];
            }
            // `dbd` is the neighbor's reply, arriving before any bare
            // attempt: process it like a normal in-`Exchange` reply.
            let (maybe_poll, done) = master_process_reply(adj, p, dbd, local_lsdb_headers);
            let mut actions = Vec::new();
            if let Some(poll) = maybe_poll {
                actions.push(Action::SendDbd(poll));
            }
            actions.push(Action::NeighborEvent(Event::NegotiationDone));
            if done {
                push_exchange_done(adj, &mut actions);
            }
            actions
        }
        // Equal router-ids can't happen on a real network (every router-id
        // is required to be unique) — nothing sensible to negotiate.
        Ordering::Equal => Vec::new(),
    }
}

/// Records whether the neighbor is opaque-capable and seeds the summary list
/// with every in-scope header — without opaque LSAs for a neighbor that
/// isn't (RFC 5250 §3).
fn seed_summary<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    p: &Params,
    local_lsdb_headers: &[L::Header],
    in_scope: &impl Fn(&L::Header) -> bool,
    is_opaque: &impl Fn(&L::Header) -> bool,
) {
    adj.opaque_capable = p.peer_opaque_capable;
    adj.summary_remaining = local_lsdb_headers
        .iter()
        .filter(|h| (adj.opaque_capable || !is_opaque(h)) && in_scope(h))
        .copied()
        .collect();
}

/// RFC 5243 §3 summary optimization: drops from our pending summary every
/// header the neighbor's DBD already lists at an equal or newer instance, so
/// we do not describe LSAs it has. Only the content shrinks; M/MS/I bits and
/// sequence numbers are untouched, and an emptied summary still ends with M=0.
fn trim_summary<L: Lsa>(adj: &mut AdjacencyData<L>, dbd: &Dbd<L::Header, L::Lls>) {
    if dbd.lsa_headers.is_empty() || adj.summary_remaining.is_empty() {
        return;
    }
    let theirs: HashMap<_, _> = dbd.lsa_headers.iter().map(|h| (h.key(), h)).collect();
    let before = adj.summary_remaining.len();
    adj.summary_remaining.retain(|h| {
        theirs
            .get(&h.key())
            .is_none_or(|n| n.is_newer(h) == Ordering::Less)
    });
    let removed = before - adj.summary_remaining.len();
    if removed > 0 {
        tracing::debug!(removed, neighbor = %dbd.router_id, evt = "ospf-dbd-summary-trimmed", "ospf dbd summary trimmed");
    }
}

/// The slave's side of one round: adopt the sender's sequence number,
/// extend the request list from its chunk, and reply with our own next
/// chunk. Shared by `on_dbd_in_exstart` (the first round, where the sequence
/// number is adopted unconditionally — the master is authoritative) and
/// `on_dbd_in_exchange` (later rounds, already validated). Returns the reply
/// plus whether both sides are now out of data (§10.8's termination test).
fn slave_process_poll<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    p: &Params,
    dbd: &Dbd<L::Header, L::Lls>,
    local_lsdb_headers: &[L::Header],
) -> (Dbd<L::Header, L::Lls>, bool) {
    adj.dd_sequence_number = dbd.dd_sequence_number;
    adj.request_list
        .extend(compute_request_list(&dbd.lsa_headers, local_lsdb_headers));
    trim_summary(adj, dbd);
    let (chunk, more) = pop_chunk(&mut adj.summary_remaining, p.max_headers);
    let reply = Dbd {
        router_id: p.local_router_id,
        area_id: dbd.area_id,
        interface_mtu: p.mtu,
        options: p.dbd_options,
        init: false,
        resync: adj.oob_resync,
        more,
        master: false,
        dd_sequence_number: adj.dd_sequence_number,
        lsa_headers: chunk,
        lls: None,
    };
    let done = !dbd.more && !more;
    (reply, done)
}

/// The master's side of one round: extend the request list from the
/// slave's reply, then — unless both sides are now out of data — advance
/// the sequence number and pop our own next chunk to poll with (an empty
/// chunk still polls, to let the slave send its next one). Returns the next
/// poll (`None` once done) plus whether both sides are now done.
fn master_process_reply<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    p: &Params,
    dbd: &Dbd<L::Header, L::Lls>,
    local_lsdb_headers: &[L::Header],
) -> (Option<DbdOf<L>>, bool) {
    adj.request_list
        .extend(compute_request_list(&dbd.lsa_headers, local_lsdb_headers));
    // Judged before trimming: a summary emptied by RFC 5243 has not yet been
    // answered by a final M=0 poll, which the slave needs to finish.
    let had_nothing_left = adj.summary_remaining.is_empty();
    trim_summary(adj, dbd);
    if !dbd.more && had_nothing_left && !adj.unpolled {
        return (None, true);
    }
    adj.unpolled = false;
    adj.dd_sequence_number = adj.dd_sequence_number.wrapping_add(1);
    let (chunk, more) = pop_chunk(&mut adj.summary_remaining, p.max_headers);
    let poll = Dbd {
        router_id: p.local_router_id,
        area_id: dbd.area_id,
        interface_mtu: p.mtu,
        options: p.dbd_options,
        init: false,
        resync: adj.oob_resync,
        more,
        master: true,
        dd_sequence_number: adj.dd_sequence_number,
        lsa_headers: chunk,
        lls: None,
    };
    (Some(poll), false)
}

fn on_dbd_in_exchange<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    p: &Params,
    dbd: &Dbd<L::Header, L::Lls>,
    local_lsdb_headers: &[L::Header],
) -> Vec<Action<L>> {
    // A negotiation-shaped packet (I=1,M=1,MS=1) here means the peer is
    // still retransmitting its very first message; the two sides'
    // retransmit timers race independently, so this is an expected,
    // harmless duplicate, not a restart (a genuine restart is caught via
    // Hello). Treating it as `SeqNumberMismatch` would make both sides
    // re-pick sequence numbers in lockstep forever.
    if dbd.init && dbd.more && dbd.master {
        return Vec::new();
    }

    if adj.is_master {
        // Expect the slave's reply to our last poll: same sequence number,
        // MS bit clear.
        // RFC 2328 §10.6: a duplicate of the previous reply (we already
        // advanced past it) is discarded; anything else is a mismatch.
        if !dbd.master && dbd.dd_sequence_number == adj.dd_sequence_number.wrapping_sub(1) {
            return Vec::new();
        }
        if dbd.dd_sequence_number != adj.dd_sequence_number || dbd.master {
            return vec![Action::NeighborEvent(Event::SeqNumberMismatch)];
        }
        let (maybe_poll, done) = master_process_reply(adj, p, dbd, local_lsdb_headers);
        let mut actions = Vec::new();
        if let Some(poll) = maybe_poll {
            actions.push(Action::SendDbd(poll));
        }
        if done {
            push_exchange_done(adj, &mut actions);
        }
        actions
    } else {
        // RFC 2328 §10.6: the master's duplicate of the poll we already
        // answered: resend our last DBD (nothing if we have none).
        if dbd.master && dbd.dd_sequence_number == adj.dd_sequence_number {
            return adj
                .last_dbd_sent
                .clone()
                .map(Action::SendDbd)
                .into_iter()
                .collect();
        }
        // Expect the master's next poll: MS bit set, sequence number one
        // past the last one we accepted.
        if !dbd.master || dbd.dd_sequence_number != adj.dd_sequence_number.wrapping_add(1) {
            return vec![Action::NeighborEvent(Event::SeqNumberMismatch)];
        }
        let (reply, done) = slave_process_poll(adj, p, dbd, local_lsdb_headers);
        let mut actions = vec![Action::SendDbd(reply)];
        if done {
            push_exchange_done(adj, &mut actions);
        }
        actions
    }
}

/// `ExchangeDone`, preceded by the first LSR when there is something to load
/// (RFC 2328 §10.8) so it leaves at once instead of on the retransmit sweep.
fn push_exchange_done<L: Lsa>(adj: &AdjacencyData<L>, actions: &mut Vec<Action<L>>) {
    if !adj.request_list.is_empty() {
        actions.push(Action::SendLsr(adj.request_list.clone()));
    }
    actions.push(Action::NeighborEvent(Event::ExchangeDone {
        more_to_load: !adj.request_list.is_empty(),
    }));
}

/// RFC 2328 §13.5: takes every queued ack for this neighbor as one `LSAck`
/// to send now — `None` if nothing is pending. Called by `link.rs` on every
/// `RXMT_INTERVAL` sweep.
pub fn take_pending_acks<L: Lsa>(adj: &mut AdjacencyData<L>) -> Option<Action<L>> {
    if adj.pending_acks.is_empty() {
        return None;
    }
    adj.pending_acks_since = None;
    Some(Action::SendLsAck(std::mem::take(&mut adj.pending_acks)))
}

/// RFC 2328 §13.5 on a broadcast link: drains every neighbor's queued acks
/// into one set for a single multicast `LSAck`, deduplicated by exact header
/// (the same LSA instance heard from two neighbors is acked once), plus the
/// oldest `pending_acks_since` among the drained queues. Empty set when
/// nothing is pending.
// ponytail: `contains` dedupe is O(n^2); the ack batch per 5s tick is a handful.
pub fn take_all_pending_acks<'a, L: Lsa + 'a>(
    adjs: impl Iterator<Item = &'a mut AdjacencyData<L>>,
) -> (Vec<L::Header>, Option<Instant>) {
    let (mut all, mut since): (Vec<L::Header>, Option<Instant>) = (Vec::new(), None);
    for adj in adjs {
        if adj.pending_acks.is_empty() {
            continue;
        }
        since = match (since, adj.pending_acks_since.take()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        for h in adj.pending_acks.drain(..) {
            if !all.contains(&h) {
                all.push(h);
            }
        }
    }
    (all, since)
}

/// Handles one received `LSAck`'s headers: RFC 2328 §10.9 — stop
/// retransmitting whatever it acknowledges.
pub fn on_lsack_received<L: Lsa>(adj: &mut AdjacencyData<L>, acked: &[L::Header]) {
    for header in acked {
        // §13.7: only an ack of the very same instance counts; one for an
        // older or newer instance leaves the entry to be retransmitted.
        if adj
            .retransmission_list
            .get(&header.key())
            .is_some_and(|r| r.lsa.header().is_newer(header) == std::cmp::Ordering::Equal)
        {
            adj.retransmission_list.remove(&header.key());
        }
    }
}

/// #1626, deviation from §13.7 (which discards an ack for an LSA not on the
/// retransmission list): an `LSAck` header of an LSA this router advertises
/// that is NEWER than the held copy shows the neighbor holds an instance of
/// ours we have lost (a forged or pre-restart one). The answer is an LSR for it,
/// so §13.4 re-originates above it. One LSR per neighbor and LSA per
/// `MIN_LS_ARRIVAL`; the caller gates on neighbor state (Exchange or later).
pub fn lsack_hint<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    stores: &[&Lsdb<L>],
    local: Ipv4Addr,
    acked: &[L::Header],
    now: Instant,
) -> Vec<Action<L>> {
    let mut keys = Vec::new();
    for h in acked {
        if h.advertising_router() != local {
            continue;
        }
        let Some(held) = stores.iter().find_map(|s| s.get(&h.key())) else {
            continue;
        };
        // An age-only difference (same sequence and checksum) is the same instance.
        if h.is_newer(held.header()) != Ordering::Greater
            || (h.seq() == held.header().seq() && h.checksum() == held.header().checksum())
        {
            continue;
        }
        adj.ack_requested
            .retain(|_, t| now.saturating_duration_since(*t) < MIN_LS_ARRIVAL);
        if adj.ack_requested.insert(h.key(), now).is_none() {
            tracing::debug!(lsa = ?h, "ospf lsack shows newer instance of own lsa, requesting it");
            keys.push(h.key());
        }
    }
    if keys.is_empty() {
        Vec::new()
    } else {
        vec![Action::SendLsr(keys)]
    }
}

/// RFC 2328 §13.6: the retransmission-list entries due for another send
/// (`now - last_sent >= rxmt`), stamped `last_sent = now` so the next sweep
/// skips them. `HashMap` order; the daemon chunks with `chunk_by_budget`.
pub fn due_retransmissions<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    now: Instant,
    rxmt: Duration,
) -> Vec<Arc<L>> {
    adj.retransmission_list
        .values_mut()
        .filter(|r| now.saturating_duration_since(r.last_sent) >= rxmt)
        .map(|r| {
            r.last_sent = now;
            Arc::clone(&r.lsa)
        })
        .collect()
}

/// Which store a received LSA belongs in (`on_lsu_received`'s `scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Area,
    /// v2 type 9 (RFC 5250), v3 Link-LSA (RFC 5340 §4.5.1): this link's
    /// own store, so no other link floods it.
    LinkLocal,
    /// v3 only (RFC 5340 §4.5.1): the router's one AS-scope store.
    As,
}

/// The stores one link's LSU lands in. v2 has no AS-scope store (`None`).
pub struct Stores<'a, L: Lsa> {
    pub area: &'a mut Lsdb<L>,
    pub link_local: &'a mut Lsdb<L>,
    pub as_scope: Option<&'a mut Lsdb<L>>,
}

/// Handles one received LSR: looks every requested key up in `stores`, in
/// order (a key lives in only one). A key held nowhere is RFC 2328 §10.7's
/// `BadLSReq`: the databases have diverged, so negotiation restarts
/// (`SeqNumberMismatch`) rather than sending a partial answer. Otherwise
/// sends everything found as one LSU and keeps it on the retransmission list
/// until acked (`on_lsack_received`).
pub fn on_lsr_received<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    stores: &[&Lsdb<L>],
    requests: &[Key<L>],
    now: Instant,
) -> Vec<Action<L>> {
    let mut found = Vec::with_capacity(requests.len());
    for key in requests {
        match stores.iter().find_map(|s| s.get(key)) {
            Some(l) => found.push(l),
            None => return vec![Action::NeighborEvent(Event::SeqNumberMismatch)],
        }
    }
    if found.is_empty() {
        return Vec::new();
    }
    for l in &found {
        adj.retransmission_list.insert(
            l.header().key(),
            Rxmt {
                lsa: l.clone(),
                last_sent: now,
            },
        );
    }
    vec![Action::SendLsu(found)]
}

/// The link facts `on_lsu_received` needs for RFC 2328 §13.5 Table 19. `rx.from_dr_or_bdr` doubles as
/// "from the DR" when we are the BDR (the only case `ack_action` reads it).
#[derive(Debug, Clone, Copy)]
pub struct AckCtx {
    pub link: LinkFlood,
    pub rx: Receipt,
    pub other_adjacent: bool,
}

/// What `on_lsu_received` did.
#[derive(Debug)]
pub struct LsuResult<L: Lsa> {
    pub actions: Vec<Action<L>>,
    /// Headers actually installed/superseded, so the daemon logs nothing for
    /// the duplicates a flood echoes back.
    pub installed: Vec<L::Header>,
    /// The §13.5 row of every acknowledged-or-not LSA.
    pub verdicts: Vec<(L::Header, RxVerdict)>,
}

/// Handles one received LSU (RFC 2328 §13): installs every carried LSA into
/// the store `scope` picks, clears now-satisfied requests and acknowledges per
/// `ack`. Fires `LoadingDone` once the request list is empty.
///
/// - `discard`: dropped, neither installed nor acked (§13 step 3; v2: out of
///   stub/NSSA scope, v3: S2/S1 reserved).
/// - `exempt_max_age`: skips §13 step 4 (v3 Grace-LSA: never held, and its
///   `MaxAge` copy is what ends a grace).
/// - `origin`: who sent the LSU, handed to the store's flood sink.
/// - `ack`: Table 19 through `ack_action`: `Direct` is an `Action::SendLsAck`
///   for the daemon to unicast at once, `Delayed` queues on `adj.pending_acks`
///   (flushed by the daemon's `ACK_INTERVAL` tick).
///
/// A `Rejected` instance equal to one on the sender's retransmission list is
/// an implied ack (§13 step 7a): the entry is removed.
#[allow(clippy::too_many_arguments)]
pub fn on_lsu_received<L, FS, FD, FE>(
    adj: &mut AdjacencyData<L>,
    stores: &mut Stores<'_, L>,
    lsas: &[L],
    now: Instant,
    scope: FS,
    discard: FD,
    exempt_max_age: FE,
    origin: Option<Origin>,
    ack: AckCtx,
) -> LsuResult<L>
where
    L: Lsa,
    FS: Fn(&L::Header) -> Scope,
    FD: Fn(&L::Header) -> bool,
    FE: Fn(&L::Header) -> bool,
{
    let mut res = LsuResult {
        actions: Vec::new(),
        installed: Vec::new(),
        verdicts: Vec::new(),
    };
    // Hash view of the request list: O(list + LSAs) per LSU, not O(LSAs x list).
    // Keys leave it as they're satisfied; one `retain` at the end keeps the Vec's order.
    let mut pending: std::collections::HashSet<Key<L>> = adj.request_list.iter().copied().collect();
    // §13 step 8: database copies answering older instances, one LSU.
    let mut db_copies: Vec<Arc<L>> = Vec::new();
    for l in lsas {
        let h = *l.header();
        if discard(&h) {
            continue;
        }
        let store = match scope(&h) {
            Scope::Area => &mut *stores.area,
            Scope::LinkLocal => &mut *stores.link_local,
            Scope::As => {
                // A caller bug (v2 never says `As`): drop unacked rather
                // than crash the daemon.
                debug_assert!(stores.as_scope.is_some(), "Scope::As without an AS store");
                let Some(s) = stores.as_scope.as_deref_mut() else {
                    continue;
                };
                s
            }
        };
        let key = h.key();
        // §13 step 4: a MaxAge instance of an LSA held nowhere here is acked
        // and discarded, unless this adjacency requested it. Without this,
        // two routers each holding a flushed copy for `MAX_AGE_HOLD_TICKS`
        // would reinstall each other's echo forever.
        if h.age() >= MAX_AGE
            && !exempt_max_age(&h)
            && store.get(&key).is_none()
            && !pending.contains(&key)
        {
            ack_lsa(adj, &mut res, &ack, h, RxVerdict::MaxAgeNoCopy);
            continue;
        }
        let verdict = match store.install_received(l.clone(), now, origin) {
            // §13 step 5a (`MinLSArrival`): neither acked nor answering a
            // request; the sender's retransmission brings it back.
            // `max-lsa` (#1146): discarded unacked, like a bad checksum.
            InstallOutcome::TooSoon | InstallOutcome::LimitReached => continue,
            InstallOutcome::Rejected => {
                if adj
                    .retransmission_list
                    .get(&key)
                    .is_some_and(|r| r.lsa.header().is_newer(&h) == Ordering::Equal)
                {
                    adj.retransmission_list.remove(&key);
                    RxVerdict::DuplicateImplied
                } else if store
                    .get(&key)
                    .is_some_and(|held| h.is_newer(held.header()) == Ordering::Less)
                {
                    RxVerdict::DbNewer
                } else {
                    RxVerdict::Duplicate
                }
            }
            InstallOutcome::Installed | InstallOutcome::Superseded => {
                res.installed.push(h);
                if floods_back(ack.rx, ack.link, ack.other_adjacent) {
                    RxVerdict::NewerFloodedBack
                } else {
                    RxVerdict::Newer
                }
            }
        };
        ack_lsa(adj, &mut res, &ack, h, verdict);
        pending.remove(&key);
        if verdict == RxVerdict::DbNewer
            && let Some(held) = store.get(&key)
        {
            resend_db_copy(adj, &mut db_copies, held, &h, now);
        }
    }
    if !db_copies.is_empty() {
        res.actions.push(Action::SendLsu(db_copies));
    }
    if pending.len() != adj.request_list.len() {
        adj.request_list.retain(|k| pending.contains(k));
    }
    if adj.request_list.is_empty() {
        res.actions.push(Action::NeighborEvent(Event::LoadingDone));
    }
    res
}

/// §13 step 8: queues the database copy `held` for the sender of the older
/// `received` header, unless it is `MaxAge` with `MaxSequenceNumber` (nothing
/// newer can exist) or one went out within `MIN_LS_ARRIVAL`. Never goes on the
/// retransmission list and the older instance is not acked.
fn resend_db_copy<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    out: &mut Vec<Arc<L>>,
    held: Arc<L>,
    received: &L::Header,
    now: Instant,
) {
    let hh = held.header();
    if hh.age() >= MAX_AGE && hh.seq() == i32::MAX {
        return;
    }
    // Same sequence and checksum, only an age more than `MAX_AGE_DIFF` apart
    // (a restart, or a scaled aging clock): the same instance, not an older
    // one, so nothing to refute and answering would reset the peer's age clock.
    if received.seq() == hh.seq() && received.checksum() == hh.checksum() {
        return;
    }
    adj.db_resent
        .retain(|_, t| now.saturating_duration_since(*t) < MIN_LS_ARRIVAL);
    let key = hh.key();
    if adj.db_resent.contains_key(&key) {
        return;
    }
    adj.db_resent.insert(key, now);
    tracing::debug!(
        lsa = ?received,
        held_seq = hh.seq(),
        "ospf lsa older than database, sent database copy"
    );
    out.push(held);
}

/// Records `verdict` for `h` and acknowledges it per `ack`.
fn ack_lsa<L: Lsa>(
    adj: &mut AdjacencyData<L>,
    res: &mut LsuResult<L>,
    ack: &AckCtx,
    h: L::Header,
    verdict: RxVerdict,
) {
    res.verdicts.push((h, verdict));
    let what = ack_action(verdict, ack.link.we_are_bdr, ack.rx.from_dr_or_bdr);
    match what {
        AckAction::None => {}
        AckAction::Delayed => adj.pending_acks.push(h),
        AckAction::Direct => res.actions.push(Action::SendLsAck(vec![h])),
    }
}

/// RFC 2328 §10.8: request any LSA the neighbor's summary lists that this
/// router either doesn't have, or holds an older instance of.
fn compute_request_list<H: LsaHeader>(neighbor_headers: &[H], local_headers: &[H]) -> Vec<H::Key> {
    let local: std::collections::HashMap<H::Key, &H> =
        local_headers.iter().map(|h| (h.key(), h)).collect();
    neighbor_headers
        .iter()
        .filter(|nh| match local.get(&nh.key()) {
            None => true,
            Some(lh) => nh.is_newer(lh) == Ordering::Greater,
        })
        .map(LsaHeader::key)
        .collect()
}

#[cfg(test)]
mod tests;
