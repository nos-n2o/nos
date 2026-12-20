//! RFC 3623 graceful restart and RFC 6987 max-metric.
//! Moved verbatim out of `link.rs`.

use std::collections::BTreeSet;

use nos_ospf_common::lsa::helper_deadline_secs;
use nos_ospf_common::restart;

use super::rx::next_crypto_seq;
use super::{
    info, lsa, packet, warn, Duration, GraceLsaBody, Instant, Ipv4Addr, LinkCommand, LinkConfig,
    LinkManager, LinkSocket, Lsa, LsaBody, LsaHeader, LsuPacket, MaxMetric, NeighborState,
    Ordering, StatusHandle, GRACE_SEND_WINDOW, MAX_METRIC_SHUTDOWN_HOLD_MAX,
};

pub(super) fn in_grace(status: &StatusHandle, neighbor_id: Ipv4Addr) -> bool {
    status
        .borrow()
        .neighbors
        .get(&neighbor_id)
        .is_some_and(|n| n.grace_deadline.is_some())
}

/// RFC 3623 helper side: a Grace-LSA from a `Full` neighbor on this link
/// starts (or, idempotently, refreshes) its grace period; a `MaxAge` one —
/// the restarting router flushing it — ends it. Matched on the advertising
/// router id, which is how neighbors are keyed here (the IP Interface
/// Address TLV only matters where neighbors are keyed by address).
///
/// The grace period honoured is what the Grace-LSA has left (its period
/// minus its age), at most `cfg.helper_max_grace_period`; one already used
/// up is not helped (RFC 3623 §3.1). `exit_grace_on_topology_change` is the
/// §3.2 (c) strict LSA check.
pub(super) fn on_grace_lsa(
    cfg: &LinkConfig,
    status: &StatusHandle,
    header: &LsaHeader,
    body: GraceLsaBody,
) {
    let neighbor_id = header.advertising_router;
    let Some((state, deadline)) = status
        .borrow()
        .neighbors
        .get(&neighbor_id)
        .map(|n| (n.state, n.grace_deadline))
    else {
        return;
    };
    if header.age >= lsa::MAX_AGE {
        if deadline.is_some() {
            info!(link = %cfg.attach_point, neighbor = %neighbor_id, evt = "ospf-helper-grace-lsa-flushed-exiting-grace", "ospf helper: grace-lsa flushed, exiting grace");
            status.send_modify(|s| {
                if let Some(n) = s.neighbors.get_mut(&neighbor_id) {
                    n.grace_deadline = None;
                }
            });
        }
        return;
    }
    if state != NeighborState::Full {
        warn!(link = %cfg.attach_point, neighbor = %neighbor_id, evt = "ospf-helper-ignoring-grace-lsa-from-a-neighbor-that-is-not-full", "ospf helper: ignoring grace-lsa from a neighbor that is not full");
        return;
    }
    let Some(effective) =
        helper_deadline_secs(body.grace_period, header.age, cfg.helper_max_grace_period)
    else {
        warn!(link = %cfg.attach_point, neighbor = %neighbor_id, grace_period = body.grace_period, age = header.age,
            evt = "ospf-helper-grace-lsa-not-honoured-age-grace-period", "ospf helper: grace-lsa not honoured, age >= grace period"
        );
        if deadline.is_some() {
            status.send_modify(|s| {
                if let Some(n) = s.neighbors.get_mut(&neighbor_id) {
                    n.grace_deadline = None;
                }
            });
        }
        return;
    };
    if deadline.is_none() {
        info!(link = %cfg.attach_point, neighbor = %neighbor_id,
            grace_period = body.grace_period, restart_reason = body.restart_reason,
            effective_grace = effective,
            evt = "ospf-helper-grace-period-entered", "ospf helper: grace period entered"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(u64::from(effective));
    status.send_modify(|s| {
        if let Some(n) = s.neighbors.get_mut(&neighbor_id) {
            n.grace_deadline = Some(deadline);
        }
    });
}

/// RFC 4812 helper side: a `Full` neighbor signalling a restart (`RS`) is held
/// in grace for `helper_max_grace_period` seconds (not extended if it is
/// already in grace, e.g. from its Grace-LSA): its Router-LSA link
/// stays and a one-way Hello does not tear the adjacency
/// down. It ends like an RFC 3623 grace (reaching `Full` again, expiry, or a
/// topology change). Not honoured with a zero cap.
pub(super) fn enter_lls_grace(cfg: &LinkConfig, status: &StatusHandle, neighbor_id: Ipv4Addr) {
    if cfg.helper_max_grace_period == 0 {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(u64::from(cfg.helper_max_grace_period));
    let started = status.send_if_modified(|s| {
        s.neighbors.get_mut(&neighbor_id).is_some_and(|n| {
            let full = n.state == NeighborState::Full;
            if full && n.grace_deadline.is_none() {
                n.grace_deadline = Some(deadline);
            }
            full
        })
    });
    if started {
        info!(link = %cfg.attach_point, neighbor = %neighbor_id, evt = "ospf-lls-restart-signal", "ospf lls restart signal");
    }
}

/// RFC 3623 §3.2 (c) strict LSA checking: `origins` are the routers whose
/// topology LSAs changed in this link's area. A neighbor in grace ends it
/// when anyone but the neighbor itself changed one; it is then subject to the
/// ordinary inactivity timer again, restarted from now.
pub(super) fn exit_grace_on_topology_change(
    cfg: &LinkConfig,
    status: &StatusHandle,
    origins: &[Ipv4Addr],
) {
    let exiting: Vec<Ipv4Addr> = status
        .borrow()
        .neighbors
        .iter()
        .filter(|(id, n)| n.grace_deadline.is_some() && origins.iter().any(|o| o != *id))
        .map(|(id, _)| *id)
        .collect();
    if exiting.is_empty() {
        return;
    }
    let now = Instant::now();
    for id in &exiting {
        info!(link = %cfg.attach_point, neighbor = %id, evt = "ospf-helper-topology-change-exiting-grace", "ospf helper: topology change, exiting grace");
    }
    status.send_modify(|s| {
        for id in &exiting {
            if let Some(n) = s.neighbors.get_mut(id) {
                n.grace_deadline = None;
                n.last_heard = now;
            }
        }
    });
}

/// Ends every grace period whose deadline has passed; the neighbor is then
/// subject to the ordinary inactivity timer again, restarted from now.
pub(super) fn expire_grace(cfg: &LinkConfig, status: &StatusHandle) {
    let now = Instant::now();
    let expired: Vec<Ipv4Addr> = status
        .borrow()
        .neighbors
        .iter()
        .filter(|(_, n)| n.grace_deadline.is_some_and(|d| d <= now))
        .map(|(id, _)| *id)
        .collect();
    for id in &expired {
        warn!(link = %cfg.attach_point, neighbor = %id, evt = "ospf-helper-grace-period-expired", "ospf helper: grace period expired");
    }
    if !expired.is_empty() {
        status.send_modify(|s| {
            for id in &expired {
                if let Some(n) = s.neighbors.get_mut(id) {
                    n.grace_deadline = None;
                    n.last_heard = now;
                }
            }
        });
    }
}

/// RFC 3623's restarting side: one Grace-LSA (type 9, opaque type 3) unicast
/// to every `Full` neighbor on this link, just before the process exits.
/// Never installed locally.
pub(super) fn send_grace_lsas(
    socket: &LinkSocket,
    cfg: &LinkConfig,
    local_router_id: Ipv4Addr,
    status: &StatusHandle,
    grace_period: u32,
    age: u16,
    next_seq: &mut u64,
) {
    let grace = Lsa {
        header: LsaHeader {
            age,
            options: 0,
            lsa_type: lsa::LSA_TYPE_OPAQUE_LINK,
            link_state_id: lsa::GRACE_LINK_STATE_ID,
            advertising_router: local_router_id,
            sequence_number: lsa::INITIAL_SEQUENCE_NUMBER,
            checksum: 0,
            length: 0,
        },
        body: LsaBody::Grace(GraceLsaBody {
            grace_period,
            restart_reason: lsa::RESTART_REASON_SOFTWARE,
            interface_address: Some(cfg.local_addr),
        }),
    };
    let auth = cfg
        .auth
        .as_outgoing(next_crypto_seq(next_seq, &cfg.auth), cfg.local_addr);
    let payload = packet::encode_lsu(
        &LsuPacket {
            discarded: 0,
            last_error: None,
            router_id: local_router_id,
            area_id: cfg.area_id,
            lsas: vec![grace],
        },
        &auth,
    );
    let full: Vec<(Ipv4Addr, Ipv4Addr)> = status
        .borrow()
        .neighbors
        .iter()
        .filter(|(_, n)| n.state == NeighborState::Full)
        .map(|(id, n)| (*id, n.address))
        .collect();
    for (neighbor_id, address) in full {
        match socket.send_unicast(address, &payload) {
            Ok(()) if age >= lsa::MAX_AGE => {
                info!(link = %cfg.attach_point, neighbor = %neighbor_id,
                    evt = "ospf-graceful-restart-grace-lsa-flushed", "ospf graceful restart: grace-lsa flushed"
                );
            }
            Ok(()) => info!(link = %cfg.attach_point, neighbor = %neighbor_id, grace_period,
                evt = "ospf-graceful-restart-grace-lsa-sent", "ospf graceful restart: grace-lsa sent"
            ),
            Err(e) => {
                warn!(link = %cfg.attach_point, neighbor = %neighbor_id, error = %e, "failed to send ospf grace-lsa");
            }
        }
    }
}

/// What restart mode waits for.
#[derive(Debug)]
pub(super) struct RestartState {
    expected: BTreeSet<Ipv4Addr>,
    deadline: Instant,
}

impl LinkManager {
    /// RFC 3623 §2: enters restart mode (this process respawned after a
    /// planned restart, `boot::take_grace_marker`) for at most `remaining`,
    /// until every `expected` neighbor (`Full` when the previous process
    /// stopped) is `Full` again. Meanwhile nothing is originated and the
    /// route push holds back, so helpers keep our LSAs and `nos-ribd` keeps
    /// the routes it has. No neighbors, no restart mode.
    pub fn begin_restart(&self, expected: BTreeSet<Ipv4Addr>, remaining: Duration) {
        if expected.is_empty() {
            return;
        }
        info!(
            neighbors = expected.len(),
            remaining_secs = remaining.as_secs(),
            evt = "ospf-restart-mode-entered",
            "ospf restart mode: entered"
        );
        *self
            .restart
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(RestartState {
            expected,
            deadline: Instant::now() + remaining,
        });
        self.restart_on.store(true, Ordering::Relaxed);
    }

    /// Whether restart mode is still on.
    pub fn restart_active(&self) -> bool {
        self.restart_on.load(Ordering::Relaxed)
    }

    /// Router ids of every neighbor `Full` on any link now.
    pub async fn full_neighbor_ids(&self) -> BTreeSet<Ipv4Addr> {
        self.links
            .lock()
            .await
            .values()
            .flat_map(|e| {
                e.status
                    .borrow()
                    .neighbors
                    .iter()
                    .filter(|(_, n)| n.state == NeighborState::Full)
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Ends restart mode when `restart::exit_reason` says so (1 s aging tick):
    /// flushes the Grace-LSA (§2.3) and wakes the origination pass; the route
    /// push then sends its first `Full`. `topology_changed`: strict LSA
    /// checking saw a router other than us change an installed LSA (§2.2).
    pub async fn restart_tick(&self, topology_changed: bool) {
        if !self.restart_active() {
            return;
        }
        let full = self.full_neighbor_ids().await;
        let reason = {
            let mut guard = self
                .restart
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(state) = guard.as_ref() else {
                return;
            };
            let Some(reason) = restart::exit_reason(
                &state.expected,
                &full,
                Instant::now() >= state.deadline,
                topology_changed,
            ) else {
                return;
            };
            *guard = None;
            reason
        };
        self.restart_on.store(false, Ordering::Relaxed);
        info!(reason = %reason.as_str(), evt = "ospf-restart-mode-exited", "ospf restart mode: exited");
        self.send_to_links(LinkCommand::FlushGrace).await;
        self.reoriginate.notify_one();
    }

    pub fn set_graceful_restart(&self, grace_period: Option<u16>) {
        self.grace_period
            .store(grace_period.unwrap_or(0), Ordering::Relaxed);
    }

    pub(super) fn max_metric_state(&self) -> std::sync::MutexGuard<'_, MaxMetric> {
        self.max_metric
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Set once, before the first `set_max_metric`, when this process is the
    /// respawn of a graceful restart (`boot::take_grace_marker`).
    pub fn set_after_graceful_restart(&self, after: bool) {
        self.max_metric_state().after_graceful_restart = after;
    }

    /// RFC 6987 knobs, every resync. The first call (the first config
    /// resolution after start) arms the on-startup period — skipped after a
    /// graceful restart; later calls never re-arm it (it takes effect on the
    /// next start), and `None` ends a running one.
    pub fn set_max_metric(
        &self,
        on_startup: Option<u32>,
        on_shutdown: Option<u8>,
        administrative: bool,
    ) {
        let mut mm = self.max_metric_state();
        mm.administrative = administrative;
        mm.on_shutdown = on_shutdown.unwrap_or(0);
        if !mm.armed {
            mm.armed = true;
            match on_startup {
                Some(_) if mm.after_graceful_restart => {
                    info!("ospf stub router on-startup skipped after graceful restart");
                }
                Some(secs) => {
                    mm.until = Some(Instant::now() + Duration::from_secs(u64::from(secs)));
                }
                None => {}
            }
        } else if on_startup.is_none() {
            mm.until = None;
        }
    }

    /// RFC 6987: whether this router advertises itself as a stub router
    /// (max-metric transit links) — administratively, or still inside its
    /// on-startup period — or as an RFC 8770 host router, whose transit
    /// links are always at max metric.
    pub fn max_metric_active(&self) -> bool {
        let mm = self.max_metric_state();
        mm.administrative
            || mm.until.is_some_and(|t| Instant::now() < t)
            || self.host_router.load(Ordering::Relaxed)
    }

    /// `max_metric_active`, logging a change (read once per origination tick).
    pub(super) fn max_metric_tick(&self) -> bool {
        let mut mm = self.max_metric_state();
        let starting = mm.until.is_some_and(|t| Instant::now() < t);
        let active = mm.administrative || starting;
        if active != mm.logged {
            mm.logged = active;
            let reason = if active && mm.administrative {
                "administrative"
            } else if active {
                "on-startup"
            } else if mm.until.take().is_some() {
                "expired"
            } else {
                "cleared"
            };
            info!(
                active,
                reason,
                evt = "ospf-stub-router-max-metric-changed",
                "ospf stub router max-metric changed"
            );
        }
        active
    }

    /// RFC 6987 on-shutdown: re-originates the Router-LSAs with max-metric
    /// transit links (flooded by event) and holds `on_shutdown` seconds so
    /// neighbors move traffic away before the flush. Skipped when off, when
    /// max-metric is already active (neighbors already avoid us), and when
    /// `MinLSInterval` holds the Router-LSA back (it changed under 5s ago).
    pub(super) async fn max_metric_on_shutdown(&self) {
        let hold = self.max_metric_state().on_shutdown;
        if hold == 0 || self.max_metric_active() {
            return;
        }
        let Some(router_id) = *self.router_id.lock().await else {
            return;
        };
        if !self.originate_router_lsas_with(router_id, true).await {
            info!("ospf stub router on-shutdown skipped, router-lsa unchanged or changed too recently");
            return;
        }
        info!(
            active = true,
            reason = "on-shutdown",
            evt = "ospf-stub-router-max-metric-changed",
            "ospf stub router max-metric changed"
        );
        tokio::time::sleep(Duration::from_secs(u64::from(hold)).min(MAX_METRIC_SHUTDOWN_HOLD_MAX))
            .await;
    }

    /// The configured RFC 3623 grace period, seconds (0 = off).
    pub fn grace_period(&self) -> u16 {
        self.grace_period.load(Ordering::Relaxed)
    }

    /// RFC 3623: when graceful restart is configured, has every link send a
    /// Grace-LSA to its `Full` neighbors (twice) and waits for them to go
    /// out, then makes `shutdown` keep this router's LSAs. Called on a
    /// planned restart (SIGTERM) only, before `shutdown`.
    pub async fn announce_graceful_restart(&self) {
        let grace_period = self.grace_period.load(Ordering::Relaxed);
        if grace_period == 0 {
            return;
        }
        info!(
            grace_period,
            evt = "ospf-graceful-restart-announcing-grace-period-before-shutdown",
            "ospf graceful restart: announcing grace period before shutdown"
        );
        self.restarting.store(true, Ordering::Relaxed);
        for _ in 0..2 {
            self.send_to_links(LinkCommand::Grace(u32::from(grace_period)))
                .await;
            tokio::time::sleep(GRACE_SEND_WINDOW).await;
        }
    }
}
