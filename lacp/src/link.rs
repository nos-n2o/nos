//! One member port's own Receive/Periodic-Transmission/Mux machines and I/O
//! — the LACP counterpart of `ospf::link.rs`'s per-link `run()` shape.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_proto::LacpRate;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::churn_machine::{self, ChurnState};
use crate::conversation::send_version;
use crate::conversation::PortAlgorithm;
use crate::cscd::{Advert, PartnerV2};
use crate::link_client::{gate, Gate, LinkTable};
use crate::mux_machine::{self, MuxState};
use crate::packet::{self, state_bit, ConvDigest, Lacpdu, PortInfo, V2Tlvs};
use crate::periodic_tx_machine::interval_for;
use crate::receive_machine::{self, ReceiveState};
use crate::socket::LacpSocket;

/// Static, aggregate-wide identity handed to every one of its member ports
/// — see `aggregate.rs`'s doc comment for how `system_id`/`key` are
/// derived.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    pub interface: String,
    pub actor_system_id: [u8; 6],
    pub actor_system_priority: u16,
    pub actor_key: u16,
    pub actor_port_priority: u16,
    /// 802.1AX §6.3.4 Port Number: unique and non-zero across the daemon
    /// (`aggregate::PortNumbers`), never derived from the ifindex.
    pub actor_port_number: u16,
    /// `LACP_Activity`: `false` = Passive (see `periodic_tx_machine`).
    pub actor_active: bool,
    /// Live `lacp-mode` changes (`true` = Active): applied in place, the link
    /// is not restarted (it would bounce the partner's bundle).
    pub active_rx: watch::Receiver<bool>,
    /// How fast we ask the partner to send (our advertised `LACP_Timeout`),
    /// and so how long we wait for it — see `receive_machine`.
    pub rate: LacpRate,
    /// This aggregate's `selected_rx.borrow()` reflects Selection Logic's
    /// current verdict for this specific port — updated by `aggregate.rs`
    /// whenever it re-runs `selection::select` (on any port's observation
    /// change).
    pub selected_rx: watch::Receiver<bool>,
    /// Held back by `max-links`: out of sync by design, so never churn.
    pub standby_rx: watch::Receiver<bool>,
    /// `nos-interfaced`'s link table: ends the task when the device is recreated.
    pub links: watch::Receiver<LinkTable>,
    /// 802.1AX `Churn_Detection_Time` (60s; shortened only by tests/e2e via
    /// `NOS_LACP_CHURN_SECS`, see `aggregate.rs`).
    pub churn_time: Duration,
    /// The configured `lacp-version` (1 or 2): what [`send_version`] starts from.
    pub version_pref: u8,
    /// This member's `lacp-link-number`, advertised in the digest TLV.
    pub link_number: Option<u16>,
    /// The aggregate's advertisement (algorithm + map digest), republished by
    /// `aggregate.rs` whenever the Distributing set or the config changes.
    pub advert_rx: watch::Receiver<Advert>,
}

/// Per-port frame counters for `show lacp` (in memory only). Reported with
/// the observation but never a reason to wake selection (see [`report`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counters {
    /// LACPDUs that decoded, before the receive rate limiter.
    pub lacpdus_rx: u64,
    /// LACPDUs successfully written to the socket.
    pub lacpdus_tx: u64,
    /// Frames failing decode (not an unsupported version, not a Marker).
    pub illegal_pdus: u64,
    /// LACPDUs dropped for a Version byte other than 1 or 2.
    pub unsupported_version_pdus: u64,
    /// Marker requests received (limiter drops included).
    pub marker_pdus_rx: u64,
    /// Marker Responses sent.
    pub marker_responses_tx: u64,
    /// Marker Responses received.
    pub marker_responses_rx: u64,
    /// When the Receive Machine last accepted a LACPDU (not a version-dropped
    /// one); the LACP fallback dwell (#1575) starts here.
    pub last_pdu: Option<Instant>,
}

/// One member port's currently-observed state, as reported up to
/// `aggregate.rs` after every event that could change it — the input to
/// `selection::select`, the active-member-set computation, and `show lacp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortObservation {
    pub receive_state: ReceiveState,
    pub mux_state: MuxState,
    pub actor_port: u16,
    /// The partner's last recorded Actor information — `None` until a
    /// LACPDU has been heard, and again once the Receive Machine gives up
    /// (Defaulted): `None` means "the administrative default". While
    /// `Expired` it is kept (Synchronization/Collecting cleared), like Linux.
    pub partner: Option<PortInfo>,
    pub actor_churn: ChurnState,
    pub partner_churn: ChurnState,
    /// Frame counters since this link task started.
    pub counters: Counters,
    /// The partner's version and v2 TLVs from its last LACPDU (#894).
    pub v2: PartnerV2,
}

impl PortObservation {
    /// A churned port (either side stuck out of sync for a whole
    /// `Churn_Detection_Time`) carries no traffic: `aggregate.rs` leaves it
    /// out of the active-member set.
    pub fn is_churned(&self) -> bool {
        self.actor_churn == ChurnState::Churn || self.partner_churn == ChurnState::Churn
    }

    /// The partner's last LACPDU cleared `Actor_State.Aggregation`: it treats
    /// the link as an Individual one, not aggregatable with any other.
    pub fn partner_individual(&self) -> bool {
        self.partner
            .is_some_and(|p| !p.has_state(state_bit::AGGREGATION))
    }

    pub fn current(&self) -> bool {
        self.receive_state == ReceiveState::Current
    }

    /// May take part in selection: `Current`, or `Expired` with a partner
    /// actually learned from a LACPDU (kept through one missed PDU, 802.1AX
    /// §6.4.12). A never-heard (Expired from start) or `Defaulted` port has
    /// `partner == None` and is never selectable, so defaulted ports cannot
    /// form a bogus all-default partner group.
    pub fn selectable(&self) -> bool {
        self.current() || (self.receive_state == ReceiveState::Expired && self.partner.is_some())
    }
}

/// How long our v2 PDUs must have been on the wire before a partner's v1 PDU
/// downgrades us (see `Port::on_frame`).
const V2_GRACE: Duration = Duration::from_secs(3);

/// A deadline far enough in the future to act as "this timer is disabled" —
/// simpler than threading `Option<Instant>` through every `tokio::select!`
/// branch for a state (`Waiting`) this port spends only a couple of seconds
/// in per selection change.
fn far_future() -> Instant {
    Instant::now() + Duration::from_hours(24)
}

/// What the engine needs of the member's socket to transmit: the seam that
/// lets tests drive a [`Port`] without `CAP_NET_RAW` (#346).
trait FrameSink {
    fn send(&self, pdu: &[u8]) -> io::Result<()>;
}

/// A [`FrameSink`] that also yields the next received PDU.
trait FrameLink: FrameSink {
    async fn recv(&self) -> io::Result<Vec<u8>>;
}

impl FrameSink for LacpSocket {
    fn send(&self, pdu: &[u8]) -> io::Result<()> {
        LacpSocket::send(self, pdu)
    }
}

impl FrameLink for LacpSocket {
    async fn recv(&self) -> io::Result<Vec<u8>> {
        LacpSocket::recv(self).await
    }
}

/// The device behind a socket opened under `opened_epoch` was removed or
/// re-added, or is gone now.
fn recreated(table: &LinkTable, name: &str, opened_epoch: u64) -> bool {
    table.epoch(name) != opened_epoch || gate(table, name) == Gate::Down("absent")
}

/// Runs one member port's LACP engine until its socket dies or the
/// aggregate drops it (the caller aborts this task — see
/// `aggregate.rs::reconcile`, mirroring `ospf::link::LinkManager`'s own
/// abort-based teardown). Reports every observable state change into
/// `observations[interface]`, then signals `changed` so `aggregate.rs` can
/// re-run Selection Logic and recompute the aggregate's active-member set.
#[allow(clippy::implicit_hasher)] // always the default hasher; never needs to be generic here
pub async fn run(
    config: LinkConfig,
    observations: Arc<Mutex<HashMap<String, PortObservation>>>,
    changed: Arc<Notify>,
) {
    // Read before the open: a bump racing it only causes a spare respawn.
    let opened_epoch = config.links.borrow().epoch(&config.interface);
    let socket = match crate::socket::open(&config.interface) {
        Ok(s) => s,
        Err(e) => {
            warn!(interface = %config.interface, error = %e, "failed to open lacp socket");
            return;
        }
    };
    let port_number = config.actor_port_number;
    let selected_rx = config.selected_rx.clone();
    let p = Port::new(config, observations, changed, port_number);
    drive(p, selected_rx, &socket, opened_epoch).await;
}

/// The event loop of one port: timers, Selection Logic verdicts and received
/// PDUs, until the aggregate is gone or the link's receive side fails.
async fn drive<L: FrameLink>(
    mut p: Port,
    mut selected_rx: watch::Receiver<bool>,
    link: &L,
    opened_epoch: u64,
) {
    let mut links_rx = p.config.links.clone();
    let mut advert_rx = p.config.advert_rx.clone();
    let mut active_rx = p.config.active_rx.clone();
    let mut standby_rx = p.config.standby_rx.clone();
    loop {
        tokio::select! {
            // The netdev was recreated (#1431): the socket is bound to the old
            // ifindex; `reconcile` respawns the task.
            Ok(()) = links_rx.changed() => {
                if recreated(&links_rx.borrow_and_update(), &p.config.interface, opened_epoch) {
                    warn!(interface = %p.config.interface, evt = "lacp-interface-recreated-link-task-exiting", "lacp interface recreated, link task exiting");
                    p.detach();
                    return;
                }
            }
            () = tokio::time::sleep_until(p.tx.next_periodic_send) => p.on_periodic(link),
            () = tokio::time::sleep_until(p.current_while_deadline) => {
                p.on_current_while_expired(link);
            }
            () = tokio::time::sleep_until(p.churn.actor_deadline) => p.on_actor_churn(),
            () = tokio::time::sleep_until(p.churn.partner_deadline) => p.on_partner_churn(),
            () = tokio::time::sleep_until(p.wait_while_deadline) => {
                p.on_wait_while_expired(link);
            }
            Ok(()) = standby_rx.changed() => {
                p.standby = *standby_rx.borrow_and_update();
                p.settle();
            }
            result = selected_rx.changed() => {
                if result.is_err() {
                    debug!(interface = %p.config.interface, "aggregate manager gone, lacp link task exiting");
                    return;
                }
                let selected = *selected_rx.borrow_and_update();
                p.on_selection(selected, link);
            }
            // An advert sender that is gone ends the loop one turn later via
            // `selected_rx` (the manager owns both), so just ignore the error.
            Ok(()) = advert_rx.changed() => {
                p.on_advert(advert_rx.borrow_and_update().clone(), link);
            }
            Ok(()) = active_rx.changed() => {
                p.on_activity(*active_rx.borrow_and_update(), link);
            }
            recv = link.recv() => {
                let Ok(bytes) = recv else {
                    warn!(interface = %p.config.interface, error = ?recv.err(), "lacp socket closed, link task exiting");
                    p.detach();
                    return;
                };
                p.on_frame(&bytes, link);
            }
        }
    }
}

/// One member port's whole state: the three machines, their deadlines, the
/// transmit state and what was last reported. One method per event of
/// [`run`]'s loop, so tests can drive them with a fake [`FrameSink`].
struct Port {
    config: LinkConfig,
    observations: Arc<Mutex<HashMap<String, PortObservation>>>,
    changed: Arc<Notify>,
    number: u16,
    receive_state: ReceiveState,
    mux_state: MuxState,
    partner: Option<PortInfo>,
    current_while_deadline: Instant,
    wait_while_deadline: Instant,
    tx: TxState,
    marker_limiter: TxLimiter,
    /// Inbound LACPDU budget (802.3 Annex 57A: 10 slow-protocol frames/s).
    rx_limiter: TxLimiter,
    /// LACPDUs dropped since the last accepted one (warned once per burst).
    rx_dropped: u64,
    /// Whether the loopback warning already fired for the current run of
    /// looped LACPDUs (reset by the next accepted one).
    loopback_logged: bool,
    /// Frame counters (`show lacp`); `lacpdus_tx` is filled from `tx.sent`.
    counters: Counters,
    churn: Churn,
    /// Mirror of `config.standby_rx`, fed to [`Churn::eval`].
    standby: bool,
    /// Whether the last LACPDU's Partner block described us (recordPDU).
    partner_view_matches: bool,
    /// The partner's version and v2 TLVs (reset when it is given up).
    partner_v2: PartnerV2,
    /// What [`send_version`] last chose; changes are logged.
    sent_version: u8,
    advert: Advert,
    /// When we last started sending v2 (`None` while sending v1): a v1 PDU
    /// within [`V2_GRACE`] of it is no downgrade, see `on_frame`.
    v2_since: Option<Instant>,
}

impl Port {
    /// The Receive machine's `Started` event, the first (immediate) periodic
    /// send armed, and the initial observation reported.
    fn new(
        config: LinkConfig,
        observations: Arc<Mutex<HashMap<String, PortObservation>>>,
        changed: Arc<Notify>,
        port_number: u16,
    ) -> Self {
        let mut current_while_deadline = Instant::now();
        let (receive_state, action) = receive_machine::step(
            ReceiveState::Current, // overwritten by Started
            receive_machine::Event::Started,
        );
        apply_receive_action(action, &mut current_while_deadline);

        // First send is immediate; each later one is scheduled from the state
        // at the time of the previous send (see `interval_for`).
        let mut tx = TxState::new();
        tx.update_periodic(&config.interface, config.actor_active, receive_state, None);
        let mut churn = Churn::new(&config.interface, config.churn_time);
        churn.eval(MuxState::Detached, None, false);
        let sent_version = send_version(config.version_pref, None);
        let advert = config.advert_rx.borrow().clone();
        let port = Self {
            config,
            observations,
            changed,
            number: port_number,
            receive_state,
            mux_state: MuxState::Detached,
            partner: None,
            current_while_deadline,
            wait_while_deadline: far_future(),
            tx,
            marker_limiter: TxLimiter::new(Instant::now(), MAX_MARKER_PER_WINDOW),
            rx_limiter: TxLimiter::new(Instant::now(), MAX_RX_PER_WINDOW),
            rx_dropped: 0,
            loopback_logged: false,
            counters: Counters::default(),
            churn,
            standby: false,
            partner_view_matches: true,
            partner_v2: PartnerV2::default(),
            sent_version,
            advert,
            v2_since: (sent_version >= 2).then(Instant::now),
        };
        port.report();
        port
    }

    fn pdu(&self) -> Lacpdu {
        build_pdu(
            &self.config,
            self.number,
            self.receive_state,
            self.mux_state,
            self.partner,
            self.sent_version,
            &self.advert,
        )
    }

    /// NTT send, then publish the counters (`lacpdus_tx` moves on a send).
    /// Records whether the partner's view of us is current. 802.1AX §6.4.12
    /// `update_NTT` (#1824): a stale view means it must hear from us again even
    /// if our PDU did not change.
    fn record_view(&mut self, view_matches: bool) {
        self.partner_view_matches = view_matches;
        if !view_matches {
            self.tx.last_sent = None;
        }
    }

    fn send_if_changed(&mut self, sink: &dyn FrameSink) {
        self.tx
            .send_if_changed(sink, &self.config.interface, self.pdu());
        self.report();
    }

    fn report(&self) {
        report(
            &self.observations,
            &self.changed,
            &self.config.interface,
            self.number,
            self.receive_state,
            self.mux_state,
            self.partner,
            &self.churn,
            Counters {
                lacpdus_tx: self.tx.sent,
                ..self.counters
            },
            self.partner_v2,
        );
    }

    /// The aggregate's advertisement changed (Distributing set or config):
    /// a differing PDU goes out through the usual `TxLimiter`.
    fn on_advert(&mut self, advert: Advert, sink: &dyn FrameSink) {
        self.advert = advert;
        self.send_if_changed(sink);
    }

    /// Re-evaluates what depends on the machines' state after any event, then
    /// reports it.
    fn settle(&mut self) {
        self.churn.eval(self.mux_state, self.partner, self.standby);
        self.report();
    }

    /// A `lacp-mode` change: the Activity bit of our `Actor_State` and the
    /// Periodic Tx machine follow at once; the PDU goes out if it differs.
    fn on_activity(&mut self, active: bool, sink: &dyn FrameSink) {
        if self.config.actor_active == active {
            return;
        }
        self.config.actor_active = active;
        self.tx.update_periodic(
            &self.config.interface,
            active,
            self.receive_state,
            self.partner,
        );
        self.settle();
        self.send_if_changed(sink);
    }

    fn on_periodic(&mut self, sink: &dyn FrameSink) {
        let pdu = self.pdu();
        // Must move the deadline forward every time it fires, or the elapsed
        // deadline re-fires immediately: a hot loop. A send denied by the
        // limiter retries at the next refill instead (`transmit` sets that).
        self.tx.next_periodic_send = Instant::now()
            + interval_for(
                self.receive_state,
                self.config.actor_active,
                self.partner
                    .is_some_and(|p| p.has_state(state_bit::ACTIVITY)),
                self.partner
                    .is_some_and(|p| p.has_state(state_bit::TIMEOUT)),
            )
            .unwrap_or(Duration::from_hours(24));
        self.tx.transmit(sink, &self.config.interface, pdu);
        self.report();
    }

    fn on_current_while_expired(&mut self, sink: &dyn FrameSink) {
        let (rs, action) = receive_machine::step(
            self.receive_state,
            receive_machine::Event::CurrentWhileTimerExpired,
        );
        self.receive_state = rs;
        apply_receive_action(action, &mut self.current_while_deadline);
        if self.receive_state != ReceiveState::Current {
            // Expired keeps the partner (only its Sync/Collecting drop, its
            // timeout turns short); Defaulted records the admin default.
            self.partner = match self.receive_state {
                ReceiveState::Expired => self.partner.map(|mut p| {
                    p.state &= !(state_bit::SYNCHRONIZATION | state_bit::COLLECTING);
                    p.state |= state_bit::TIMEOUT;
                    p
                }),
                _ => None,
            };
            if self.receive_state == ReceiveState::Defaulted {
                self.partner_v2 = PartnerV2::default();
            }
            let (ms, mux_action) = mux_machine::step(
                self.mux_state,
                mux_machine::Event::PartnerStateChanged {
                    synchronized: false,
                    collecting: false,
                },
            );
            self.mux_state = ms;
            apply_mux_action(mux_action, &mut self.wait_while_deadline);
        }
        info!(interface = %self.config.interface, receive_state = ?self.receive_state, evt = "lacp-receive-state", "lacp receive machine transitioned");
        self.tx.update_periodic(
            &self.config.interface,
            self.config.actor_active,
            self.receive_state,
            self.partner,
        );
        self.settle();
        self.send_if_changed(sink);
    }

    fn on_actor_churn(&mut self) {
        self.churn.expire_actor();
        self.report();
    }

    fn on_partner_churn(&mut self) {
        self.churn.expire_partner();
        self.report();
    }

    fn on_wait_while_expired(&mut self, sink: &dyn FrameSink) {
        let (ms, action) =
            mux_machine::step(self.mux_state, mux_machine::Event::WaitWhileTimerExpired);
        self.mux_state = ms;
        apply_mux_action(action, &mut self.wait_while_deadline);
        info!(interface = %self.config.interface, mux_state = ?self.mux_state, evt = "lacp-mux-state", "lacp mux machine transitioned");
        self.settle();
        self.send_if_changed(sink);
    }

    /// The task is ending on its own: forget the observation so selection does
    /// not keep a stale Distributing verdict until `reconcile` respawns it.
    fn detach(&self) {
        if let Ok(mut o) = self.observations.lock() {
            o.remove(&self.config.interface);
        }
        self.changed.notify_one();
    }

    fn on_selection(&mut self, selected: bool, sink: &dyn FrameSink) {
        let (ms, action) = mux_machine::step(
            self.mux_state,
            mux_machine::Event::SelectionChanged { selected },
        );
        self.mux_state = ms;
        apply_mux_action(action, &mut self.wait_while_deadline);
        info!(interface = %self.config.interface, mux_state = ?self.mux_state, selected, evt = "lacp-mux-state", "lacp mux machine transitioned");
        self.settle();
        self.send_if_changed(sink);
    }

    fn on_frame(&mut self, bytes: &[u8], sink: &dyn FrameSink) {
        if let Some(m) = packet::decode_marker(bytes) {
            self.counters.marker_pdus_rx += 1;
            // §6.5.4.2 responder: stateless, same port, no effect on the LACP machines.
            if self.marker_limiter.try_take(Instant::now()) {
                match sink.send(&packet::encode_marker_response(&m)) {
                    Ok(()) => {
                        self.counters.marker_responses_tx += 1;
                        info!(interface = %self.config.interface, requester_port = m.requester_port, requester_system = ?m.requester_system, transaction_id = m.transaction_id, evt = "lacp-marker-answered", "lacp marker answered");
                    }
                    Err(e) if crate::socket::is_link_down(&e) => {
                        debug!(interface = %self.config.interface, "link down, marker response not sent");
                    }
                    Err(e) => {
                        warn!(interface = %self.config.interface, error = %e, "failed to send marker response");
                    }
                }
            } else {
                debug!(interface = %self.config.interface, "marker rate limit hit, dropping");
            }
            self.report();
            return;
        }
        if packet::is_marker_response(bytes) {
            self.counters.marker_responses_rx += 1;
            self.report();
            return;
        }
        let decoded = packet::decode(bytes);
        // Dropped before touching any machine: a flood costs one decode.
        if decoded.is_err() && !matches!(decoded, Err(packet::PacketError::UnsupportedVersion(_))) {
            self.counters.illegal_pdus += 1;
            self.report();
            return;
        }
        if decoded.is_ok() {
            self.counters.lacpdus_rx += 1;
        }
        if !self.rx_limiter.try_take(Instant::now()) {
            self.rx_dropped += 1;
            self.report();
            if self.rx_dropped == 1 {
                warn!(interface = %self.config.interface, "lacp receive rate limit hit, dropping");
            }
            return;
        }
        if self.rx_dropped > 0 {
            debug!(interface = %self.config.interface, dropped = self.rx_dropped, "lacp receive rate limit burst over");
            self.rx_dropped = 0;
        }
        let Ok(pdu) = decoded else {
            // Silent in the log (flood vector); counted, and rate-limited
            // above so a flood cannot spin selection.
            self.counters.unsupported_version_pdus += 1;
            self.report();
            return;
        };
        // Our own system id on the wire: a looped link (the source-MAC filter
        // cannot catch members that keep their own MACs). Never a partner.
        if pdu.actor.system == self.config.actor_system_id {
            if self.loopback_logged {
                debug!(interface = %self.config.interface, "lacp loopback LACPDU ignored");
            } else {
                self.loopback_logged = true;
                warn!(interface = %self.config.interface, evt = "lacp-loopback-detected-ignoring-own-lacpdus", "lacp loopback detected, ignoring own LACPDUs");
            }
            return;
        }
        self.loopback_logged = false;
        self.counters.last_pdu = Some(Instant::now());
        let before = (self.receive_state, self.mux_state, self.partner);
        // update_Selected: a changed partner identity deselects the port at
        // once (mux leaves Collecting/Distributing); selection re-runs from
        // the fresh observation.
        if self
            .partner
            .is_some_and(|old| partner_identity(&old) != partner_identity(&pdu.actor))
        {
            let (ms, a) = mux_machine::step(
                self.mux_state,
                mux_machine::Event::PartnerStateChanged {
                    synchronized: false,
                    collecting: false,
                },
            );
            self.mux_state = ms;
            apply_mux_action(a, &mut self.wait_while_deadline);
        }
        // recordPDU match; an Individual partner has no tuple to match.
        let ours = actor_info(
            &self.config,
            self.number,
            actor_state_byte(
                self.receive_state,
                self.mux_state,
                self.config.rate,
                self.config.actor_active,
            ),
        );
        let matched = !pdu.actor.has_state(state_bit::AGGREGATION)
            || partner_matches_actor(&pdu.partner, &ours);
        if self.partner_view_matches && !matched {
            info!(interface = %self.config.interface, partner_system = ?pdu.actor.system, evt = "lacp-partner-view-mismatch", "lacp partner view mismatch");
        }
        self.record_view(matched);
        let mut recorded = pdu.actor;
        if !matched {
            recorded.state &= !state_bit::SYNCHRONIZATION;
        }
        self.partner = Some(recorded);
        // Decode accepts any version >= 1, so byte 1 is the partner's.
        let v2 = pdu.v2.as_ref();
        self.partner_v2 = PartnerV2 {
            version: bytes.get(1).copied(),
            algorithm: v2.and_then(|v| v.algorithm),
            digest: v2.and_then(|v| v.conv_digest),
        };
        let version = send_version(self.config.version_pref, self.partner_v2.version);
        // A v2-capable partner that has not yet seen our v2 still sends v1; if
        // each side downgraded on that, two NOS routers would stay on v1
        // forever. So a v1 PDU only downgrades once our v2 has been out for
        // `V2_GRACE`; a genuinely v1-only partner keeps sending v1 and follows.
        let hold =
            version < self.sent_version && self.v2_since.is_some_and(|t| t.elapsed() < V2_GRACE);
        if version != self.sent_version && !hold {
            info!(interface = %self.config.interface, version, evt = "lacp-sent-version-changed", "lacp sent version changed");
            self.sent_version = version;
            self.v2_since = (version >= 2).then(Instant::now);
        }
        let (rs, action) = receive_machine::step(
            self.receive_state,
            receive_machine::Event::LacpduReceived {
                we_advertise_short_timeout: self.config.rate == LacpRate::Fast,
            },
        );
        self.receive_state = rs;
        apply_receive_action(action, &mut self.current_while_deadline);
        let (ms, mux_action) = mux_machine::step(
            self.mux_state,
            mux_machine::Event::PartnerStateChanged {
                synchronized: matched && pdu.actor.has_state(state_bit::SYNCHRONIZATION),
                collecting: matched && pdu.actor.has_state(state_bit::COLLECTING),
            },
        );
        self.mux_state = ms;
        apply_mux_action(mux_action, &mut self.wait_while_deadline);
        if before == (self.receive_state, self.mux_state, self.partner) {
            debug!(interface = %self.config.interface, "lacp lacpdu received, unchanged");
        } else {
            info!(
                interface = %self.config.interface,
                receive_state = ?self.receive_state,
                mux_state = ?self.mux_state,
                partner_system = ?pdu.actor.system,
                partner_view_matches = matched,
                evt_key = "*", evt = "lacp-lacpdu-received", "lacp lacpdu received"
            );
        }
        self.tx.update_periodic(
            &self.config.interface,
            self.config.actor_active,
            self.receive_state,
            self.partner,
        );
        self.settle();
        self.send_if_changed(sink);
    }
}

fn apply_receive_action(action: receive_machine::Action, current_while_deadline: &mut Instant) {
    match action {
        receive_machine::Action::StartCurrentWhileTimer(duration) => {
            *current_while_deadline = Instant::now() + duration.as_duration();
        }
        // `Defaulted` has no timer of its own — it waits indefinitely for a
        // fresh LACPDU (`Event::LacpduReceived`, handled separately below).
        // Without disabling the deadline here, the just-elapsed short timer
        // that triggered this very transition would immediately re-fire on
        // the next loop iteration.
        // `RecordDefault` (entering `Defaulted`) and `None` (`Defaulted`
        // re-expiring) both leave no live timer: `Defaulted` waits
        // indefinitely for a fresh LACPDU. Without disarming here, the
        // just-elapsed timer would re-fire on the next loop iteration.
        receive_machine::Action::RecordDefault | receive_machine::Action::None => {
            *current_while_deadline = far_future();
        }
    }
}

fn apply_mux_action(action: mux_machine::Action, wait_while_deadline: &mut Instant) {
    match action {
        mux_machine::Action::StartWaitWhileTimer => {
            *wait_while_deadline = Instant::now() + mux_machine::AGGREGATE_WAIT_TIME;
        }
        // `None` means nothing happened (e.g. a LACPDU arrived while still
        // `Waiting`): a pending wait must keep running.
        mux_machine::Action::None => {}
        // Every other action means the wait (if any) is over or moot. Leaving
        // the just-elapsed deadline in place would make the `sleep_until`
        // branch in `run` fire on every loop iteration — a hot loop that
        // floods the log and the wire.
        _ => {
            *wait_while_deadline = far_future();
        }
    }
}

#[allow(clippy::implicit_hasher, clippy::too_many_arguments)] // default hasher only; one call-site shape
fn report(
    observations: &Arc<Mutex<HashMap<String, PortObservation>>>,
    changed: &Arc<Notify>,
    interface: &str,
    actor_port: u16,
    receive_state: ReceiveState,
    mux_state: MuxState,
    partner: Option<PortInfo>,
    churn: &Churn,
    counters: Counters,
    v2: PartnerV2,
) {
    let observation = PortObservation {
        receive_state,
        mux_state,
        actor_port,
        partner,
        actor_churn: churn.actor,
        partner_churn: churn.partner,
        counters,
        v2,
    };
    let mut observations = observations.lock().unwrap();
    // Only signal on a real change: `aggregate.rs` reacts to every
    // notification by re-running Selection Logic and feeding verdicts back to
    // the ports, so a redundant signal is one turn of a potential feedback
    // loop.
    // Counters are stored but never wake selection: every frame would.
    let quiet = |o: PortObservation| PortObservation {
        counters: Counters::default(),
        ..o
    };
    let same = observations
        .get(interface)
        .is_some_and(|old| quiet(*old) == quiet(observation));
    observations.insert(interface.to_string(), observation);
    drop(observations);
    if !same {
        changed.notify_one();
    }
}

/// Both Churn Detection machines (§6.4.17) with their timer deadlines.
struct Churn {
    interface: String,
    actor: ChurnState,
    partner: ChurnState,
    actor_deadline: Instant,
    partner_deadline: Instant,
    time: Duration,
}

impl Churn {
    fn new(interface: &str, time: Duration) -> Self {
        Self {
            interface: interface.to_string(),
            actor: ChurnState::NoChurn,
            partner: ChurnState::NoChurn,
            actor_deadline: far_future(),
            partner_deadline: far_future(),
            time,
        }
    }

    /// Re-evaluates both sides' Synchronization bit after any state change.
    fn eval(&mut self, mux_state: MuxState, partner: Option<PortInfo>, standby: bool) {
        // A standby port is out of sync by design (`max-links`): not churn.
        let actor_sync = standby
            || matches!(
                mux_state,
                MuxState::Attached | MuxState::Collecting | MuxState::Distributing
            );
        let partner_sync =
            standby || partner.is_some_and(|p| p.has_state(state_bit::SYNCHRONIZATION));
        let sync = |in_sync| churn_machine::Event::Sync { in_sync };
        self.feed_actor(sync(actor_sync));
        self.feed_partner(sync(partner_sync));
    }

    fn expire_actor(&mut self) {
        self.feed_actor(churn_machine::Event::TimerExpired);
    }

    fn expire_partner(&mut self) {
        self.feed_partner(churn_machine::Event::TimerExpired);
    }

    fn feed_actor(&mut self, event: churn_machine::Event) {
        let before = self.actor;
        Self::feed(&mut self.actor, &mut self.actor_deadline, event, self.time);
        self.log("actor", before, self.actor);
    }

    fn feed_partner(&mut self, event: churn_machine::Event) {
        let before = self.partner;
        Self::feed(
            &mut self.partner,
            &mut self.partner_deadline,
            event,
            self.time,
        );
        self.log("partner", before, self.partner);
    }

    fn log(&self, side: &str, before: ChurnState, after: ChurnState) {
        if before != after {
            info!(interface = %self.interface, churn = ?after, side = %side, evt = "lacp-churn-state", "lacp {side} churn machine transitioned");
        }
    }

    fn feed(
        state: &mut ChurnState,
        deadline: &mut Instant,
        event: churn_machine::Event,
        time: Duration,
    ) {
        let (next, action) = churn_machine::step(*state, event);
        *state = next;
        match action {
            churn_machine::Action::StartTimer => *deadline = Instant::now() + time,
            // Only `None` after an expiry leaves an elapsed deadline armed
            // (a hot loop) — disarm on anything but a still-running timer.
            churn_machine::Action::StopTimer => *deadline = far_future(),
            churn_machine::Action::None => {
                if next != ChurnState::Monitor {
                    *deadline = far_future();
                }
            }
        }
    }
}

/// This port's own advertised `Actor_State` byte — see 802.1AX Table 6-4.
/// `Activity` follows the configured `lacp-mode`; `Aggregation` is always set
/// (our own bit stays set: only configured member ports run LACP at all, so
/// we never declare ourselves Individual — see `docs/internals/lacp.md`);
/// `Timeout` is the aggregate's `LacpRate` (set = Fast, asking the partner
/// to send every second); the rest reflect the live state machines.
fn actor_state_byte(
    receive_state: ReceiveState,
    mux_state: MuxState,
    rate: LacpRate,
    active: bool,
) -> u8 {
    let mut state = state_bit::AGGREGATION;
    if active {
        state |= state_bit::ACTIVITY;
    }
    if rate == LacpRate::Fast {
        state |= state_bit::TIMEOUT;
    }
    if matches!(
        mux_state,
        MuxState::Attached | MuxState::Collecting | MuxState::Distributing
    ) {
        state |= state_bit::SYNCHRONIZATION;
    }
    if matches!(mux_state, MuxState::Collecting | MuxState::Distributing) {
        state |= state_bit::COLLECTING;
    }
    if mux_state == MuxState::Distributing {
        state |= state_bit::DISTRIBUTING;
    }
    match receive_state {
        ReceiveState::Defaulted => state |= state_bit::DEFAULTED,
        ReceiveState::Expired => state |= state_bit::EXPIRED,
        ReceiveState::Current => {}
    }
    state
}

/// Our Actor information block: shared by the PDU we send and by
/// [`partner_matches_actor`], so they cannot drift.
fn actor_info(config: &LinkConfig, port_number: u16, state: u8) -> PortInfo {
    PortInfo {
        system_priority: config.actor_system_priority,
        system: config.actor_system_id,
        key: config.actor_key,
        port_priority: config.actor_port_priority,
        port: port_number,
        state,
    }
}

/// 802.1AX §6.4.9 recordPDU "match": does the partner's view of us (the
/// Partner block of its LACPDU) describe our current Actor identity? Same
/// fields as Linux `bond_3ad.c` `__record_pdu`/`__choose_matched`: port,
/// port priority, system, system priority, key and the Aggregation bit.
fn partner_matches_actor(pdu_partner: &PortInfo, our_actor: &PortInfo) -> bool {
    pdu_partner.port == our_actor.port
        && pdu_partner.port_priority == our_actor.port_priority
        && pdu_partner.system == our_actor.system
        && pdu_partner.system_priority == our_actor.system_priority
        && pdu_partner.key == our_actor.key
        && pdu_partner.has_state(state_bit::AGGREGATION)
            == our_actor.has_state(state_bit::AGGREGATION)
}

/// §6.4.9 `update_Selected`: the identity fields whose change means the
/// partner is no longer the one we selected against.
fn partner_identity(p: &PortInfo) -> (u16, u16, [u8; 6], u16, u16, bool) {
    (
        p.port,
        p.port_priority,
        p.system,
        p.system_priority,
        p.key,
        p.has_state(state_bit::AGGREGATION),
    )
}

fn build_pdu(
    config: &LinkConfig,
    port_number: u16,
    receive_state: ReceiveState,
    mux_state: MuxState,
    partner: Option<PortInfo>,
    sent_version: u8,
    advert: &Advert,
) -> Lacpdu {
    let actor = actor_info(
        config,
        port_number,
        actor_state_byte(receive_state, mux_state, config.rate, config.actor_active),
    );
    // No (or a given-up) partner: advertise 802.1AX's administrative default.
    let partner = partner.unwrap_or(PortInfo::ADMINISTRATIVE_DEFAULT);
    Lacpdu {
        actor,
        partner,
        collector_max_delay: 0,
        v2: (sent_version >= 2).then(|| {
            let ln = advert
                .link_numbers
                .get(&config.interface)
                .copied()
                .or(config.link_number);
            let attached = matches!(
                mux_state,
                MuxState::Attached | MuxState::Collecting | MuxState::Distributing
            );
            v2_tlvs(advert, ln, attached)
        }),
    }
}

/// Version-2 TLVs (6.4.2.4, p.57-58): the Port Algorithm always, the Link
/// Digest only with an algorithm, a digest and a `Link_Number` (the operational
/// one: adopted or administrative). Until the port is attached to the
/// aggregator it advertises Unspecified and no digest (6.6.3, p.91).
fn v2_tlvs(advert: &Advert, link_number: Option<u16>, attached: bool) -> V2Tlvs {
    if !attached {
        return V2Tlvs {
            algorithm: Some(PortAlgorithm::Unspecified),
            ..V2Tlvs::default()
        };
    }
    let conv_digest = match (advert.digest, link_number) {
        (Ok(digest), Some(link_number)) => Some(ConvDigest {
            link_number,
            digest,
        }),
        _ => None,
    };
    V2Tlvs {
        algorithm: Some(advert.algorithm),
        conv_digest,
        ..V2Tlvs::default()
    }
}

fn send_lacpdu(socket: &dyn FrameSink, interface: &str, pdu: &Lacpdu) -> bool {
    match socket.send(&packet::encode(pdu)) {
        Ok(()) => return true,
        // Expected while the link is down; the fast periodic send retries.
        Err(e) if crate::socket::is_link_down(&e) => {
            debug!(interface = %interface, "link down, lacpdu not sent");
        }
        Err(e) => warn!(interface = %interface, error = %e, "failed to send lacpdu"),
    }
    false
}

/// 802.1AX §6.4.16: at most 3 LACPDUs per `Fast_Periodic_Time`, whatever the
/// NTT events. A fixed window refilled once per second.
const MAX_TX_PER_WINDOW: u8 = 3;
/// Marker Responses get their own budget so a Marker flood can't starve
/// LACPDUs; 3 + 5 stays under 802.3 Annex 57A's 10 slow-protocol frames/s.
const MAX_MARKER_PER_WINDOW: u8 = 5;
/// Inbound LACPDUs per `TX_WINDOW`; LACPDUs only (Markers have their own limiter).
const MAX_RX_PER_WINDOW: u8 = 10;
const TX_WINDOW: Duration = Duration::from_secs(1);

struct TxLimiter {
    max: u8,
    tokens: u8,
    window_start: Instant,
}

impl TxLimiter {
    fn new(now: Instant, max: u8) -> Self {
        Self {
            max,
            tokens: max,
            window_start: now,
        }
    }

    fn try_take(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= TX_WINDOW {
            self.tokens = self.max;
            self.window_start = now;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    fn next_refill(&self) -> Instant {
        self.window_start + TX_WINDOW
    }
}

/// The Transmit machine's state: what we last sent (NTT), the rate limiter,
/// and when the periodic timer next fires.
struct TxState {
    last_sent: Option<Lacpdu>,
    limiter: TxLimiter,
    next_periodic_send: Instant,
    /// 802.1AX `NO_PERIODIC`: both ends Passive. Nothing is transmitted at all
    /// (periodic or event-driven) until a partner LACPDU says it is Active.
    no_periodic: bool,
    /// LACPDUs successfully written.
    sent: u64,
}

fn needs_transmit(last_sent: Option<&Lacpdu>, pdu: &Lacpdu) -> bool {
    last_sent != Some(pdu)
}

impl TxState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            last_sent: None,
            limiter: TxLimiter::new(now, MAX_TX_PER_WINDOW),
            // First send is immediate.
            next_periodic_send: now,
            no_periodic: false,
            sent: 0,
        }
    }

    /// Re-evaluates `NO_PERIODIC` after anything that changes the partner
    /// view or receive state; arms the first send on leaving it.
    fn update_periodic(
        &mut self,
        interface: &str,
        actor_active: bool,
        receive_state: ReceiveState,
        partner: Option<PortInfo>,
    ) {
        let interval = interval_for(
            receive_state,
            actor_active,
            partner.is_some_and(|p| p.has_state(state_bit::ACTIVITY)),
            partner.is_some_and(|p| p.has_state(state_bit::TIMEOUT)),
        );
        let no_periodic = interval.is_none();
        if no_periodic {
            self.next_periodic_send = far_future();
        } else if self.no_periodic {
            self.next_periodic_send = Instant::now();
        }
        if no_periodic != self.no_periodic {
            self.no_periodic = no_periodic;
            info!(interface = %interface, no_periodic, evt = "lacp-periodic-transmission-machine-transitioned", "lacp periodic transmission machine transitioned");
        }
    }

    /// Sends `pdu` if the limiter allows. A denied send leaves `last_sent`
    /// untouched (so the change still counts as unsent) and pulls the
    /// periodic timer forward to the next refill, which rebuilds the PDU from
    /// live state — so a suppressed change is delayed, never lost.
    fn transmit(&mut self, socket: &dyn FrameSink, interface: &str, pdu: Lacpdu) {
        if self.no_periodic {
            return;
        }
        if self.limiter.try_take(Instant::now()) {
            // #1824: a failed send is not "sent": the next event or periodic
            // tick sends it again.
            if send_lacpdu(socket, interface, &pdu) {
                self.sent += 1;
                self.last_sent = Some(pdu);
            }
        } else {
            debug!(interface = %interface, "lacpdu rate limit hit, deferring");
            self.next_periodic_send = self.limiter.next_refill();
        }
    }

    /// 802.1AX's NTT ("need to transmit"): an event-driven send happens only
    /// if what we'd advertise differs from what we last sent. Replying to
    /// every received LACPDU unconditionally made two peers ping-pong at wire
    /// speed; with this they settle as soon as their states agree, and the
    /// periodic timer alone keeps the partner's `Current_While_Timer` alive.
    fn send_if_changed(&mut self, socket: &dyn FrameSink, interface: &str, pdu: Lacpdu) {
        if needs_transmit(self.last_sent.as_ref(), &pdu) {
            self.transmit(socket, interface, pdu);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_observation_does_not_notify() {
        use futures::FutureExt;

        let observations = Arc::new(Mutex::new(HashMap::new()));
        let changed = Arc::new(Notify::new());
        let counters = std::cell::Cell::new(Counters::default());
        let report_once = || {
            report(
                &observations,
                &changed,
                "eth1",
                1,
                ReceiveState::Expired,
                MuxState::Detached,
                None,
                &Churn::new("eth1", Duration::from_secs(60)),
                counters.get(),
                PartnerV2::default(),
            );
        };

        report_once();
        assert!(
            changed.notified().now_or_never().is_some(),
            "first report notifies"
        );

        report_once();
        assert!(
            changed.notified().now_or_never().is_none(),
            "an identical report must not notify"
        );

        counters.set(Counters {
            lacpdus_rx: 5,
            ..Counters::default()
        });
        report_once();
        assert!(
            changed.notified().now_or_never().is_none(),
            "a counter-only change must not notify"
        );
        assert_eq!(observations.lock().unwrap()["eth1"].counters.lacpdus_rx, 5);
    }

    #[test]
    fn limiter_allows_three_per_window() {
        let t0 = Instant::now();
        let mut l = TxLimiter::new(t0, MAX_TX_PER_WINDOW);
        assert!((0..3).all(|_| l.try_take(t0)));
        assert!(!l.try_take(t0 + Duration::from_millis(999)));
        assert_eq!(l.next_refill(), t0 + TX_WINDOW);
        assert!(l.try_take(t0 + TX_WINDOW));
    }

    /// Regression: a LACPDU arriving while `Waiting` yields `Action::None`;
    /// disarming the wait timer on it meant the port never left `Waiting`.
    #[test]
    fn a_no_op_event_leaves_a_pending_wait_armed() {
        let (state, action) = mux_machine::step(
            MuxState::Waiting,
            mux_machine::Event::PartnerStateChanged {
                synchronized: false,
                collecting: false,
            },
        );
        assert_eq!(state, MuxState::Waiting);
        let pending = Instant::now() + Duration::from_secs(2);
        let mut deadline = pending;
        apply_mux_action(action, &mut deadline);
        assert_eq!(deadline, pending);
    }

    #[test]
    fn fast_rate_sets_the_advertised_timeout_bit_and_slow_clears_it() {
        let state = |rate| actor_state_byte(ReceiveState::Current, MuxState::Detached, rate, true);
        assert_ne!(state(LacpRate::Fast) & state_bit::TIMEOUT, 0);
        assert_eq!(state(LacpRate::Slow) & state_bit::TIMEOUT, 0);
    }

    #[test]
    fn passive_clears_the_activity_bit() {
        let state = |active| {
            actor_state_byte(
                ReceiveState::Current,
                MuxState::Detached,
                LacpRate::Slow,
                active,
            )
        };
        assert_ne!(state(true) & state_bit::ACTIVITY, 0);
        assert_eq!(state(false) & state_bit::ACTIVITY, 0);
    }

    #[test]
    fn identical_advertisement_is_not_retransmitted() {
        let config_pdu = |state: u8| Lacpdu {
            actor: PortInfo {
                system_priority: 1,
                system: [1; 6],
                key: 1,
                port_priority: 1,
                port: 1,
                state,
            },
            partner: PortInfo {
                system_priority: 0,
                system: [0; 6],
                key: 0,
                port_priority: 0,
                port: 0,
                state: 0,
            },
            collector_max_delay: 0,
            v2: None,
        };
        let sent = config_pdu(1);
        assert!(needs_transmit(None, &sent), "first send goes out");
        assert!(
            !needs_transmit(Some(&sent), &config_pdu(1)),
            "unchanged: no reply"
        );
        assert!(
            needs_transmit(Some(&sent), &config_pdu(9)),
            "changed state goes out"
        );
    }

    fn elapsed() -> Instant {
        Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("monotonic clock is more than 1s past its origin")
    }

    /// The regression guard for a real hot loop: `run`'s `sleep_until` arms
    /// resolve immediately for a deadline in the past, so if handling an
    /// elapsed timer leaves that deadline elapsed, the loop spins — flooding
    /// the log and the wire (it once grew `nos-logd` to ~14 GB). After
    /// handling a timer-expiry event, its deadline must be in the future.
    #[test]
    fn handling_wait_while_expiry_disarms_the_timer() {
        let (state, action) =
            mux_machine::step(MuxState::Waiting, mux_machine::Event::WaitWhileTimerExpired);
        assert_eq!(state, MuxState::Attached);
        let mut deadline = elapsed();
        apply_mux_action(action, &mut deadline);
        assert!(deadline > Instant::now());
    }

    #[test]
    fn handling_current_while_expiry_never_leaves_an_elapsed_deadline() {
        for state in [
            ReceiveState::Expired,
            ReceiveState::Current,
            ReceiveState::Defaulted,
        ] {
            let (_, action) =
                receive_machine::step(state, receive_machine::Event::CurrentWhileTimerExpired);
            let mut deadline = elapsed();
            apply_receive_action(action, &mut deadline);
            assert!(
                deadline > Instant::now(),
                "{state:?} left an elapsed deadline"
            );
        }
    }

    #[test]
    fn every_mux_transition_other_than_starting_the_wait_disarms_it() {
        for state in [
            MuxState::Detached,
            MuxState::Waiting,
            MuxState::Attached,
            MuxState::Collecting,
            MuxState::Distributing,
        ] {
            for event in [
                mux_machine::Event::WaitWhileTimerExpired,
                mux_machine::Event::SelectionChanged { selected: false },
                mux_machine::Event::PartnerStateChanged {
                    synchronized: true,
                    collecting: true,
                },
                mux_machine::Event::PartnerStateChanged {
                    synchronized: false,
                    collecting: false,
                },
            ] {
                let (_, action) = mux_machine::step(state, event);
                if action == mux_machine::Action::None {
                    continue;
                }
                let mut deadline = elapsed();
                apply_mux_action(action, &mut deadline);
                assert!(
                    deadline > Instant::now(),
                    "{state:?} + {event:?} left an elapsed wait-while deadline"
                );
            }
        }
    }
}

#[cfg(test)]
mod port_tests;

#[cfg(test)]
mod churn_tests {
    use super::*;

    #[test]
    fn expiry_never_leaves_an_elapsed_deadline_and_sync_recovers() {
        let mut c = Churn::new("eth1", Duration::from_millis(1));
        c.eval(MuxState::Detached, None, false);
        assert_eq!(
            (c.actor, c.partner),
            (ChurnState::Monitor, ChurnState::Monitor)
        );
        c.expire_actor();
        c.expire_partner();
        assert_eq!((c.actor, c.partner), (ChurnState::Churn, ChurnState::Churn));
        assert!(c.actor_deadline > Instant::now() && c.partner_deadline > Instant::now());
        c.eval(MuxState::Attached, None, false);
        assert_eq!(c.actor, ChurnState::NoChurn);
        assert_eq!(c.partner, ChurnState::Churn, "no partner sync yet");
    }

    #[test]
    fn standby_never_churns_and_leaving_it_restarts_the_timer() {
        let mut c = Churn::new("eth1", Duration::from_millis(1));
        c.eval(MuxState::Detached, None, true);
        assert_eq!(
            (c.actor, c.partner),
            (ChurnState::NoChurn, ChurnState::NoChurn)
        );
        c.eval(MuxState::Detached, None, false);
        assert_eq!(
            (c.actor, c.partner),
            (ChurnState::Monitor, ChurnState::Monitor)
        );
    }
}
