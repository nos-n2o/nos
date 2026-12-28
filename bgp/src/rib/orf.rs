//! The receive side of prefix ORF (RFC 5291/5292, #2063): the filter a peer
//! sent, applied in `build_advertisement` (so `fan_out`, `ADD-PATH`,
//! `default-originate`, `resend_all` and the outbox backlog all obey it, combined
//! with the export policy), and the 30 s wait of a fresh session's first dump.

use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;
use nos_proto::AddressFamily;

use super::{info, warn, BgpRib, OutboundUpdate};
use crate::orf::{OrfFilter, OrfList, OrfRefresh, FIRST_WAIT, IMMEDIATE, TYPE_PREFIX};

/// The slot of a family in the `[ipv4, ipv6]` arrays; `None` for any other.
pub(crate) fn slot(family: AddressFamily) -> Option<usize> {
    match family {
        AddressFamily::Ipv4Unicast => Some(0),
        AddressFamily::Ipv6Unicast => Some(1),
        _ => None,
    }
}

const FAMILIES: [AddressFamily; 2] = [AddressFamily::Ipv4Unicast, AddressFamily::Ipv6Unicast];

/// One session's ORF state of the peer (`PeerOutbox::orf`): lives and dies
/// with the session (RFC 5291 section 6).
#[derive(Debug, Default)]
pub(super) struct PeerOrf {
    /// Filter in force, per `[ipv4, ipv6]`.
    active: [OrfFilter; 2],
    /// Entries received and not yet in force (a DEFER, or a refresh the rate
    /// limiter held back).
    staged: [Option<OrfList>; 2],
    /// An IMMEDIATE refresh (or a plain one after a DEFER) found no
    /// refresh-limiter token: the staged list goes in force at the next tick,
    /// unless a DEFER arrives first (a new list is being built).
    pending: [bool; 2],
    /// The first dump of the family still waits for the peer's first refresh.
    waiting: [bool; 2],
    /// The peer may send entries for the family (negotiated).
    recv: [bool; 2],
    /// When the wait ends whatever the peer does.
    deadline: Option<Instant>,
}

impl PeerOrf {
    pub(super) fn new(recv: [bool; 2], now: Instant) -> Self {
        Self {
            waiting: recv,
            recv,
            deadline: recv.contains(&true).then(|| now + FIRST_WAIT),
            ..Self::default()
        }
    }

    /// Whether `prefix` may be sent: nothing while the first filter is awaited,
    /// then the first-match rule (RFC 5292 section 4).
    pub(super) fn permits(&self, prefix: IpNet) -> bool {
        let i = usize::from(prefix.addr().is_ipv6());
        !self.waiting[i] && self.active[i].permits(prefix)
    }

    /// Whether `family`'s dump is still held back.
    pub(super) fn is_waiting(&self, family: AddressFamily) -> bool {
        slot(family).is_some_and(|i| self.waiting[i])
    }

    /// Entries held for `family`, for `show` and tests.
    pub(super) fn len(&self, family: AddressFamily) -> usize {
        slot(family).map_or(0, |i| self.active[i].list().len())
    }
}

impl BgpRib {
    /// Records, before `peer_established`, the families `peer` may send ORF
    /// entries for (both sides agreed: our Receive, its Send).
    pub fn set_peer_orf_recv(&mut self, peer: IpAddr, recv: [bool; 2]) {
        if recv.contains(&true) {
            self.orf_recv.insert(peer, recv);
        } else {
            self.orf_recv.remove(&peer);
        }
    }

    /// How many ORF entries `peer` has in force for `family`.
    pub fn orf_entries(&self, peer: IpAddr, family: AddressFamily) -> usize {
        self.peer_outboxes
            .get(&peer)
            .map_or(0, |o| o.orf.len(family))
    }

    /// An ORF refresh from `peer`. `allow` is the refresh limiter's verdict
    /// for the family: the entries are always stored; a refused one stays
    /// pending and the next tick puts it in force (at most one commit per
    /// tick) unless the peer sends a DEFER meanwhile: it then waits for the
    /// peer's own IMMEDIATE or plain refresh. A malformed block removes the list of its
    /// type (RFC 5291 section 6), an unknown type is ignored.
    pub fn orf_refresh(&mut self, peer: IpAddr, r: &OrfRefresh, allow: bool) {
        let family = match (r.afi, r.safi) {
            (1, 1) => AddressFamily::Ipv4Unicast,
            (2, 1) => AddressFamily::Ipv6Unicast,
            _ => return,
        };
        let Some(i) = slot(family) else { return };
        let Some(o) = self.peer_outboxes.get_mut(&peer) else {
            return;
        };
        if !o.orf.recv[i] {
            return;
        }
        for b in r.blocks.iter().filter(|b| b.orf_type == TYPE_PREFIX) {
            let staged = o.orf.staged[i].get_or_insert_with(|| o.orf.active[i].list().clone());
            if staged.apply(b.entries.as_deref()) {
                warn!(peer = %peer, family = %family, limit = crate::orf::MAX_ENTRIES, evt = "orf-list-over-the-limit", "bgp: ORF list over the limit, dropped");
            }
            if b.entries.is_none() {
                warn!(peer = %peer, family = %family, evt = "orf-block-malformed", "bgp: malformed ORF block, the list of this type was removed");
            }
        }
        if r.when == IMMEDIATE {
            self.orf_commit_or_hold(peer, i, allow);
        } else if let Some(o) = self.peer_outboxes.get_mut(&peer) {
            // A DEFER starts or extends a list that is not whole yet (our own
            // order is REMOVE-ALL, then the entries): an earlier refused
            // IMMEDIATE must not bring it into force at the tick. The peer's
            // own IMMEDIATE or plain refresh does (RFC 5291 section 4).
            o.orf.pending[i] = false;
        }
    }

    /// Every commit a peer triggers costs a refresh-limiter token (`allow`):
    /// without one it stays pending for the tick. The commit that ends a
    /// family's first-dump wait is free, once per session.
    fn orf_commit_or_hold(&mut self, peer: IpAddr, i: usize, allow: bool) {
        let Some(o) = self.peer_outboxes.get_mut(&peer) else {
            return;
        };
        if allow || o.orf.waiting[i] {
            self.orf_commit(peer, i);
        } else {
            o.orf.pending[i] = true;
            info!(peer = %peer, family = %FAMILIES[i], evt = "orf-refresh-rate-limited", "bgp: ORF refresh rate-limited, it goes in force at the next tick");
        }
    }

    /// A plain ROUTE-REFRESH of `family` from `peer`: entries stored by a
    /// DEFER (or held by the limiter) come into force, and a dump that
    /// waited for the filter goes out (RFC 5291 section 4). `allow` is the
    /// limiter's verdict for this refresh, as for `orf_refresh`.
    pub fn orf_plain_refresh(&mut self, peer: IpAddr, family: AddressFamily, allow: bool) {
        if let Some(i) = slot(family)
            && self
                .peer_outboxes
                .get(&peer)
                .is_some_and(|o| o.orf.recv[i] && (o.orf.staged[i].is_some() || o.orf.waiting[i]))
        {
            self.orf_commit_or_hold(peer, i, allow);
        }
    }

    /// Puts the staged list of family slot `i` in force and re-diffs what
    /// `peer` is sent; a dump that waited ends with its End-of-RIB.
    fn orf_commit(&mut self, peer: IpAddr, i: usize) {
        let family = FAMILIES[i];
        let mut was_waiting = false;
        self.reexport_unicast(peer, |o| {
            if let Some(list) = o.orf.staged[i].take() {
                o.orf.active[i] = OrfFilter::new(list);
            }
            was_waiting = std::mem::replace(&mut o.orf.waiting[i], false);
            o.orf.pending[i] = false;
        });
        let Some(o) = self.peer_outboxes.get(&peer) else {
            return;
        };
        info!(peer = %peer, family = %family, entries = o.orf.active[i].list().len(), evt = "orf-in-force", "bgp: ORF filter in force");
        // The End-of-RIB `initial_update` held back for this family.
        if was_waiting && !self.deferring() && self.gr.contains_key(&peer) {
            o.tx.send(OutboundUpdate::EndOfRib(family));
        }
    }

    /// Puts in force what the limiter held back, and ends the first-dump wait
    /// of every peer whose 30 s ran out: what it sent is put in force, else
    /// the family is sent unfiltered.
    // ponytail: driven by the 5 s `gr_tick`, so the wait may run to 35 s.
    pub(super) fn orf_tick_at(&mut self, now: Instant) {
        let held: Vec<(IpAddr, usize)> = self
            .peer_outboxes
            .iter()
            .flat_map(|(p, o)| (0..2).filter(|i| o.orf.pending[*i]).map(move |i| (*p, i)))
            .collect();
        for (peer, i) in held {
            self.orf_commit(peer, i);
        }
        let due: Vec<(IpAddr, usize)> = self
            .peer_outboxes
            .iter()
            .filter(|(_, o)| o.orf.deadline.is_some_and(|d| d <= now))
            .flat_map(|(p, o)| (0..2).filter(|i| o.orf.waiting[*i]).map(move |i| (*p, i)))
            .collect();
        for (peer, i) in due {
            warn!(peer = %peer, family = %FAMILIES[i], evt = "orf-first-refresh-not-received", "bgp: no ORF received in time, sending the family unfiltered");
            self.orf_commit(peer, i);
        }
        for o in self.peer_outboxes.values_mut() {
            if o.orf.deadline.is_some_and(|d| d <= now) {
                o.orf.deadline = None;
            }
        }
    }
}
