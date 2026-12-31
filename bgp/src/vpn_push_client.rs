//! Pushes the VPN routes this (underlay) instance imports into each VRF
//! (`rib::vpn_import`) to that VRF table's `nos-ribd`
//! (`RibRequest::PushVpnRoutes`, the `Vpn` route source), with each PE next
//! hop resolved in this instance's own table (`RibRequest::ResolveNextHop`):
//! the hops and the transport labels of the IGP, or of the SR policy that the
//! colours of the path name (#2059), above the received label.
//! A next hop whose PE does not resolve there is withheld until it does
//! (the route goes once none resolves); the rest of its multipath set stays.
//!
//! The loop is `fdb_push_client`'s `Feed::Tables` one: a persistent
//! connection per VRF, `Full` on connect then `Add`/`Remove`, woken by
//! `SessionManager::push_changed`, by a change of the underlay table that
//! concerns a PE (`SubscribeRouteChanges`) and by `FALLBACK_TICK` (which also
//! re-resolves), EOF-watched so a restarted `nos-ribd` gets a fresh `Full`.
//! Each wake drains the changed customer prefixes (`vpn_import_drain`,
//! #1892) into a `Mirror`, resolves the distinct PEs and rebuilds only the
//! prefixes that changed or whose PE resolution changed.
// ponytail: copied from `fdb_push_client` rather than generalized; merge the
// two when a third table feed appears.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use ipnet::IpNet;
use nos_proto::{
    IpcCodec, NextHop, NextHopQuery, ResolvedNextHop, RibEvent, RibRequest, Role, ServiceRef,
    VpnPath, VpnRoute, VpnRouteUpdate,
};
use tokio::io::WriteHalf;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::push_conn::{any_eof, split, PushReader};
use crate::rib::{SooSkip, VpnImport, VpnImportDrain, VpnImportPath};
use crate::rib_client::resolve_next_hops;
use crate::session::SessionManager;
use crate::vpn::{format_rd, format_soo};
use nos_daemon::watchdog::resolve_once;

const FALLBACK_TICK: Duration = Duration::from_secs(60);
const HOLD_DOWN: Duration = Duration::from_millis(50);
const RETRY_DELAY: Duration = Duration::from_secs(1);

type Routes = HashMap<IpNet, VpnRoute>;
type Resolved = HashMap<NextHopQuery, ResolvedNextHop>;

pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(run(watchdog_socket, sessions, shutdown))
}

struct Conn {
    writer: FramedWrite<WriteHalf<nos_pki::Stream>, IpcCodec<RibRequest>>,
    reader: PushReader,
}

/// What the RIB imports, per customer prefix, and what each VRF table was
/// built from it (#1892).
#[derive(Default)]
struct Mirror {
    imports: HashMap<IpNet, HashMap<String, VpnImport>>,
    soo: HashMap<IpNet, HashSet<SooSkip>>,
    /// Per PE and colours, the prefixes whose import names it.
    pes: HashMap<NextHopQuery, HashSet<IpNet>>,
    resolved: Resolved,
    /// Per VRF table, what its `nos-ribd` holds (once every send succeeded).
    sent: HashMap<String, Routes>,
}

impl Mirror {
    /// Takes one drain in; returns the prefixes to rebuild.
    fn absorb(&mut self, d: VpnImportDrain) -> HashSet<IpNet> {
        let mut dirty: HashSet<IpNet> = HashSet::new();
        self.sent.retain(|t, _| d.tables.contains(t));
        let mut new_table = false;
        for t in &d.tables {
            if !self.sent.contains_key(t) {
                self.sent.insert(t.clone(), Routes::new());
                new_table = true;
            }
        }
        if d.drained.all || new_table {
            dirty.extend(self.imports.keys().copied());
        }
        if d.drained.all {
            self.imports.clear();
            self.pes.clear();
            for (prefix, now) in std::mem::take(&mut self.soo) {
                let mut held = now;
                if !d.drained.entries.iter().any(|(p, _)| *p == prefix) {
                    log_soo_skips(&mut held, HashSet::new());
                }
            }
        }
        for (prefix, (imports, soo)) in d.drained.entries {
            dirty.insert(prefix);
            for pe in pes_of(self.imports.get(&prefix)) {
                if let Some(set) = self.pes.get_mut(&pe) {
                    set.remove(&prefix);
                    if set.is_empty() {
                        self.pes.remove(&pe);
                    }
                }
            }
            let mut held = self.soo.remove(&prefix).unwrap_or_default();
            log_soo_skips(&mut held, soo);
            if !held.is_empty() {
                self.soo.insert(prefix, held);
            }
            if imports.is_empty() {
                self.imports.remove(&prefix);
                continue;
            }
            for pe in pes_of(Some(&imports)) {
                self.pes.entry(pe).or_default().insert(prefix);
            }
            self.imports.insert(prefix, imports);
        }
        dirty
    }

    /// Takes a PE resolution in; returns the prefixes whose PE answer moved.
    fn resolve(&mut self, resolved: Resolved) -> HashSet<IpNet> {
        let mut dirty = HashSet::new();
        for (pe, prefixes) in &self.pes {
            if self.resolved.get(pe) != resolved.get(pe) {
                dirty.extend(prefixes.iter().copied());
            }
        }
        self.resolved = resolved;
        dirty
    }

    /// Rebuilds `dirty` in every table: the `Add`/`Remove`s per table.
    fn rebuild(&mut self, dirty: &HashSet<IpNet>) -> HashMap<String, Vec<VpnRouteUpdate>> {
        let mut out: HashMap<String, Vec<VpnRouteUpdate>> = HashMap::new();
        for (table, routes) in &mut self.sent {
            let updates = out.entry(table.clone()).or_default();
            for prefix in dirty {
                let new = self
                    .imports
                    .get(prefix)
                    .and_then(|i| i.get(table))
                    .and_then(|imp| build_route(table, *prefix, imp, &self.resolved));
                let old = routes.get(prefix);
                log_change(table, *prefix, old, new.as_ref());
                match new {
                    Some(r) if old != Some(&r) => {
                        updates.push(VpnRouteUpdate::Add(r.clone()));
                        routes.insert(*prefix, r);
                    }
                    Some(_) => {}
                    None => {
                        if routes.remove(prefix).is_some() {
                            updates.push(VpnRouteUpdate::Remove(*prefix));
                        }
                    }
                }
            }
        }
        out
    }
}

/// How `p` is resolved: an `SRv6` path through its SID's locator route.
fn query_of(p: &VpnImportPath) -> NextHopQuery {
    NextHopQuery {
        address: p.srv6.map_or(p.pe, IpAddr::V6),
        colors: p.colors.clone(),
        srv6_sid: p.srv6,
        next_hop: (p.srv6.is_some() && !p.colors.is_empty()).then_some(p.pe),
        vpn: true,
    }
}

fn pes_of(imports: Option<&HashMap<String, VpnImport>>) -> HashSet<NextHopQuery> {
    imports
        .into_iter()
        .flat_map(HashMap::values)
        .flat_map(|i| i.paths.iter().map(query_of))
        .collect()
}

async fn run(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut conns: HashMap<String, Conn> = HashMap::new();
    let mut mirror = Mirror::default();
    let mut changed = sessions.push_changed();
    // The underlay table followed for route changes.
    let mut follow: Option<(String, Following)> = None;
    while !*shutdown.borrow() {
        let mut unconnected = false;
        // `None`: no VRF, or deferring (graceful restart): every VRF keeps
        // what it has, the next consumer gets a `Full` built from scratch.
        if let Some(d) = sessions.vpn_import_drain().await {
            let underlay = d.underlay.clone();
            let mut dirty = mirror.absorb(d);
            // A failed query keeps the last answers: dropping them would
            // withdraw every VPN route on a transient error.
            if follow.as_ref().map(|(t, _)| t) != underlay.as_ref() {
                follow = underlay
                    .clone()
                    .map(|t| (t.clone(), Following::start(watchdog_socket.clone(), t)));
            }
            let pes: Vec<NextHopQuery> = mirror.pes.keys().cloned().collect();
            if let Some(r) = resolve(&watchdog_socket, underlay, pes).await {
                dirty.extend(mirror.resolve(r));
            } else {
                unconnected = true; // asked again soon: `nos-ribd` restarts
            }
            let mut updates = mirror.rebuild(&dirty);
            conns.retain(|t, c| mirror.sent.contains_key(t) && !c.reader.closed());
            for (table, routes) in &mirror.sent {
                let u = updates.remove(table).unwrap_or_default();
                if let Some(conn) = conns.get_mut(table) {
                    if u.is_empty() {
                        continue;
                    }
                    if !send_frames(&mut conn.writer, u).await {
                        warn!(table = %table, "write failure pushing vpn routes, reconnecting");
                        conns.remove(table);
                        unconnected = true;
                    }
                } else if let Some(conn) = connect(&watchdog_socket, table, routes).await {
                    conns.insert(table.clone(), conn);
                } else {
                    unconnected = true;
                }
            }
        } else {
            mirror = Mirror::default();
            conns.clear();
            follow = None;
        }
        let tick = if unconnected {
            RETRY_DELAY
        } else {
            FALLBACK_TICK
        };
        let eof = any_eof(conns.values_mut().map(|c| &mut c.reader));
        tokio::select! {
            () = tokio::time::sleep(tick) => {}
            r = changed.changed() => {
                if r.is_ok() {
                    tokio::time::sleep(HOLD_DOWN).await;
                    changed.borrow_and_update();
                }
            }
            () = eof => {}
            () = moved(follow.as_mut().map(|(_, f)| f), &mirror.pes) => {}
            _ = shutdown.changed() => {}
        }
    }
}

/// The route changes of the underlay table (`SubscribeRouteChanges`): a new
/// path to a PE moves its VPN routes at once, not at the next tick. Stops
/// when dropped.
struct Following(mpsc::Receiver<Vec<IpNet>>);

impl Following {
    fn start(watchdog_socket: PathBuf, table: String) -> Self {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            while !tx.is_closed() {
                follow_once(&watchdog_socket, &table, &tx).await;
                tokio::select! {
                    () = tokio::time::sleep(RETRY_DELAY) => {}
                    () = tx.closed() => {}
                }
            }
        });
        Self(rx)
    }
}

/// Forwards one subscription until either end closes.
async fn follow_once(watchdog_socket: &Path, table: &str, tx: &mpsc::Sender<Vec<IpNet>>) {
    let table = ServiceRef::RibTable(table.to_string());
    let Some(socket) = resolve_once(watchdog_socket, &table).await else {
        return;
    };
    let Ok(stream) = nos_pki::connect_role(&socket, Role::Ribd).await else {
        return;
    };
    let (r, w) = tokio::io::split(stream);
    let mut writer = FramedWrite::new(w, IpcCodec::<RibRequest>::default());
    let mut reader = FramedRead::new(r, IpcCodec::<RibEvent>::default());
    if writer
        .send(RibRequest::SubscribeRouteChanges)
        .await
        .is_err()
    {
        return;
    }
    loop {
        let event = tokio::select! {
            e = reader.next() => e,
            () = tx.closed() => return,
        };
        let Some(Ok(RibEvent::RoutesChanged(prefixes))) = event else {
            return;
        };
        if tx.send(prefixes).await.is_err() {
            return;
        }
    }
}

/// Resolves once a change that may move one of `pes` arrives (no prefix:
/// anything may have changed), after the hold-down.
async fn moved(follow: Option<&mut Following>, pes: &HashMap<NextHopQuery, HashSet<IpNet>>) {
    let Some(Following(rx)) = follow else {
        return std::future::pending().await;
    };
    while let Some(prefixes) = rx.recv().await {
        let hits = |q: &NextHopQuery| prefixes.iter().any(|p| p.contains(&q.address));
        if !pes.is_empty() && (prefixes.is_empty() || pes.keys().any(hits)) {
            tokio::time::sleep(HOLD_DOWN).await;
            while rx.try_recv().is_ok() {}
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Resolves every distinct PE `pes` in the `underlay` table; `None` when the
/// query failed (no table yet, `nos-ribd` down).
async fn resolve(
    watchdog_socket: &Path,
    underlay: Option<String>,
    mut pes: Vec<NextHopQuery>,
) -> Option<Resolved> {
    pes.sort_unstable();
    pes.dedup();
    if pes.is_empty() {
        return Some(Resolved::new());
    }
    let socket = resolve_once(watchdog_socket, &ServiceRef::RibTable(underlay?)).await?;
    let hops = resolve_next_hops(&socket, pes.clone()).await?;
    Some(
        pes.into_iter()
            .zip(hops)
            .filter_map(|(pe, h)| Some((pe, h?)))
            .collect(),
    )
}

/// One prefix's route in `table` as pushed: one path per underlay hop of each
/// import path whose PE resolved (`None`: withheld), the received label under
/// the transport ones; every PE takes an equal share of the traffic. Pure.
fn build_route(
    table: &str,
    prefix: IpNet,
    imp: &VpnImport,
    resolved: &Resolved,
) -> Option<VpnRoute> {
    let mut groups: Vec<(u32, Vec<(u32, VpnPath)>)> = Vec::new();
    let mut backups: Vec<NextHop> = Vec::new();
    let mut sr_policy: Vec<String> = Vec::new();
    let mut any = false;
    for p in &imp.paths {
        let Some(r) = resolved.get(&query_of(p)) else {
            debug!(table = %table, prefix = %prefix, next_hop = %p.pe, "vpn route withheld, pe next hop unresolved in the underlay");
            continue;
        };
        any = true;
        // The hops to an SRv6 service hold every segment already.
        let service = |mut h: NextHop| {
            if p.srv6.is_none() {
                h.labels.extend(&p.labels);
            }
            h
        };
        if let Some(name) = &r.sr_policy
            && !sr_policy.contains(name)
        {
            sr_policy.push(name.clone());
        }
        backups.extend(r.backup.clone().map(service));
        let share = r.hops.iter().map(|h| {
            let hop = NextHop {
                weight: None,
                ..service(h.clone())
            };
            let path = VpnPath {
                srv6_sid: p.srv6,
                pe_next_hop: p.pe,
                rd: format_rd(&p.rd),
                hop,
            };
            (h.weight.unwrap_or(1), path)
        });
        if !r.hops.is_empty() {
            groups.push((1, share.collect()));
        }
    }
    if !any {
        return None;
    }
    let shared = nos_proto::share_weights(groups);
    let equal = shared.iter().all(|(w, _)| *w == 1);
    let paths: Vec<VpnPath> = shared
        .into_iter()
        .map(|(w, mut p)| {
            p.hop.weight = (!equal).then_some(w);
            p
        })
        .collect();
    let used = |b: &NextHop| {
        paths
            .iter()
            .any(|p| (p.hop.gateway, &p.hop.labels) == (b.gateway, &b.labels))
    };
    Some(VpnRoute {
        attrs: imp.attrs.clone(),
        prefix,
        backup: backups.into_iter().find(|b| !used(b)),
        // Every PE that resolves is behind a policy that drops.
        discard: paths.is_empty(),
        sr_policy,
        paths,
    })
}

/// Logs each path newly refused by Site of Origin, once; `held` becomes `now`.
fn log_soo_skips(held: &mut HashSet<SooSkip>, now: HashSet<SooSkip>) {
    for (table, rd, prefix, soo) in now.difference(held) {
        info!(table = %table, rd = %format_rd(rd), prefix = %prefix, soo = %format_soo(*soo), evt_key = "*", evt = "vpn-route-skipped-by-site-of-origin", "vpn route skipped by site of origin");
    }
    *held = now;
}

/// The imported/unimported log lines of one prefix in one table.
fn log_change(table: &str, prefix: IpNet, old: Option<&VpnRoute>, new: Option<&VpnRoute>) {
    match (old, new) {
        (None, Some(r)) => {
            // One line per next hop, the single-path format unchanged.
            for p in &r.paths {
                info!(table = %table, prefix = %prefix, labels = ?p.hop.labels, rd = %p.rd, next_hop = %p.pe_next_hop, evt_key = "*", evt = "vpn-route-imported", "vpn route imported");
            }
        }
        (Some(b), Some(r)) if b != r => {
            for p in &r.paths {
                debug!(table = %table, prefix = %prefix, labels = ?p.hop.labels, rd = %p.rd, next_hop = %p.pe_next_hop, "vpn route import changed");
            }
        }
        (Some(_), None) => {
            info!(table = %table, prefix = %prefix, evt_key = "*", evt = "vpn-route-unimported", "vpn route unimported");
        }
        _ => {}
    }
}

async fn connect(watchdog_socket: &Path, table: &str, routes: &Routes) -> Option<Conn> {
    let socket = resolve_once(watchdog_socket, &ServiceRef::RibTable(table.to_string())).await?;
    let stream = match nos_pki::connect(&socket, Role::Ribd, table).await {
        Ok(s) => s,
        Err(e) => {
            debug!(table = %table, error = %e, "vrf nos-ribd not reachable yet, retrying");
            return None;
        }
    };
    let (write_half, reader) = split(stream);
    let mut writer = FramedWrite::new(write_half, IpcCodec::default());
    let full = VpnRouteUpdate::Full(routes.values().cloned().collect());
    if !send_frames(&mut writer, vec![full]).await {
        warn!(table = %table, "failed to send the initial vpn snapshot, retrying");
        return None;
    }
    info!(table = %table, routes = routes.len(), evt = "sent-initial-vpn-snapshot-to-nos-ribd", "sent initial vpn snapshot to nos-ribd");
    Some(Conn { writer, reader })
}

/// Sends one push cut by `VpnRouteUpdate::frames` (an internet VRF's `Full`
/// passes the 16 MiB frame cap), in order, stopping at the first write
/// error: the caller then drops the connection and the reconnect resends a
/// whole `Full`, so `nos-ribd` never applies half of one.
async fn send_frames<S>(sink: &mut S, updates: Vec<VpnRouteUpdate>) -> bool
where
    S: futures::Sink<RibRequest> + Unpin,
{
    for frame in VpnRouteUpdate::frames(updates) {
        if sink.send(RibRequest::PushVpnRoutes(frame)).await.is_err() {
            return false;
        }
    }
    true
}

/// Every table's routes built from whole imports (the test reference).
#[cfg(test)]
fn build(imports: &crate::rib::VpnImports, resolved: &Resolved) -> HashMap<String, Routes> {
    imports
        .iter()
        .map(|(t, routes)| {
            let built = routes
                .iter()
                .filter_map(|(p, imp)| Some((*p, build_route(t, *p, imp, resolved)?)))
                .collect();
            (t.clone(), built)
        })
        .collect()
}

/// `log_change` over two whole builds.
#[cfg(test)]
fn log_changes(old: &HashMap<String, Routes>, new: &HashMap<String, Routes>) {
    let empty = Routes::new();
    for t in old.keys().chain(new.keys()) {
        let (o, n) = (old.get(t).unwrap_or(&empty), new.get(t).unwrap_or(&empty));
        for p in o.keys().chain(n.keys()) {
            log_change(t, *p, o.get(p), n.get(p));
        }
    }
}

/// The `Add`/`Remove`s that bring `last_sent` up to `new`.
#[cfg(test)]
fn diff(last_sent: &Routes, new: &Routes) -> Vec<VpnRouteUpdate> {
    let mut updates: Vec<VpnRouteUpdate> = new
        .iter()
        .filter(|(p, r)| last_sent.get(p) != Some(r))
        .map(|(_, r)| VpnRouteUpdate::Add(r.clone()))
        .collect();
    updates.extend(
        last_sent
            .keys()
            .filter(|p| !new.contains_key(p))
            .map(|p| VpnRouteUpdate::Remove(*p)),
    );
    updates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::{VpnImportPath, VpnImports};
    use nos_proto::RouteSourceKind;

    /// The query of a plain PE next hop.
    fn pe(s: &str) -> NextHopQuery {
        NextHopQuery {
            vpn: true,
            ..ip(s).into()
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hop(gw: &str, oif: u32, labels: &[u32]) -> NextHop {
        NextHop {
            gateway: ip(gw),
            interface_id: Some(oif),
            labels: labels.to_vec(),
            weight: None,
        }
    }

    fn answer(hops: Vec<NextHop>) -> ResolvedNextHop {
        ResolvedNextHop {
            hops,
            backup: None,
            discard: false,
            sr_policy: None,
            source: RouteSourceKind::Ospf,
        }
    }

    /// #2059: the transport stack goes above the VPN label, two PEs share
    /// equally whatever their hop count, the policy's backup and name are kept,
    /// a dropped PE leaves its share, and all dropped is a discard.
    #[test]
    fn transport_labels_weights_backup_and_discard() {
        let color = nos_proto::SrColor { color: 100, co: 0 };
        let mut gold = path("192.0.2.1", 100);
        gold.colors = vec![color];
        let q = NextHopQuery {
            colors: vec![color],
            ..pe("192.0.2.1")
        };
        let mut steered = answer(vec![
            hop("10.0.0.3", 5, &[16103, 16104]),
            hop("10.0.0.4", 6, &[16104]),
        ]);
        steered.backup = Some(hop("10.0.0.1", 3, &[16004]));
        steered.sr_policy = Some("GOLD".into());
        let plain = answer(vec![hop("10.0.0.2", 4, &[16005])]);
        let mut r: Resolved = [(q.clone(), steered), (pe("192.0.2.2"), plain.clone())].into();
        let imp = VpnImport {
            attrs: None,
            paths: vec![gold, path("192.0.2.2", 200)],
        };
        let p: IpNet = "10.1.0.0/24".parse().unwrap();
        let route = build_route("red", p, &imp, &r).unwrap();
        let got: Vec<_> = route
            .paths
            .iter()
            .map(|p| (p.hop.labels.clone(), p.hop.weight))
            .collect();
        assert_eq!(
            got,
            [
                (vec![16103, 16104, 100], Some(1)),
                (vec![16104, 100], Some(1)),
                (vec![16005, 200], Some(2))
            ]
        );
        assert_eq!(route.backup, Some(hop("10.0.0.1", 3, &[16004, 100])));
        assert_eq!(route.sr_policy, ["GOLD"]);
        // The policy goes down and drops: the other PE carries on, then none.
        let dropped = ResolvedNextHop {
            discard: true,
            sr_policy: Some("GOLD".into()),
            ..answer(vec![])
        };
        r.insert(q, dropped.clone());
        let route = build_route("red", p, &imp, &r).unwrap();
        assert_eq!((route.paths.len(), route.discard), (1, false));
        r.insert(pe("192.0.2.2"), dropped);
        let route = build_route("red", p, &imp, &r).unwrap();
        assert!(route.paths.is_empty() && route.discard);
    }

    /// #2059: an `SRv6` path is resolved by its SID and pushes the segments
    /// of the answer as they are.
    #[test]
    fn an_srv6_path_keeps_the_resolved_segments() {
        let sid: std::net::Ipv6Addr = "fc00:0:3:e064::".parse().unwrap();
        let mut srv6 = path("192.0.2.1", 0xe0640);
        srv6.srv6 = Some(sid);
        let q = query_of(&srv6);
        assert_eq!((q.address, q.srv6_sid), (IpAddr::V6(sid), Some(sid)));
        assert_eq!(q.next_hop, None, "no colour, no policy endpoint");
        srv6.colors = vec![nos_proto::SrColor { color: 100, co: 0 }];
        assert_eq!(query_of(&srv6).next_hop, Some(srv6.pe));
        srv6.colors.clear();
        let segments = nos_proto::srv6_labels(&["fc00:0:2:3:e064::".parse().unwrap()]);
        let r: Resolved = [(q, answer(vec![hop("fe80::1", 3, &segments)]))].into();
        let imp = VpnImport {
            attrs: None,
            paths: vec![srv6],
        };
        let route = build_route("red", "10.1.0.0/24".parse().unwrap(), &imp, &r).unwrap();
        assert_eq!(route.paths[0].hop.labels, segments);
    }

    /// #2059: only a change that covers a PE, or an unknown one, wakes.
    #[tokio::test(start_paused = true)]
    async fn an_underlay_change_wakes_only_for_a_pe() {
        let (tx, rx) = mpsc::channel(8);
        let mut f = Following(rx);
        let mut pes: HashMap<NextHopQuery, HashSet<IpNet>> =
            [(pe("192.0.2.1"), HashSet::new())].into();
        let wait = Duration::from_secs(5);
        let net = |s: &str| vec![s.parse::<IpNet>().unwrap()];
        tx.send(net("10.0.0.0/24")).await.unwrap();
        assert!(tokio::time::timeout(wait, moved(Some(&mut f), &pes))
            .await
            .is_err());
        for hit in [net("192.0.2.1/32"), vec![]] {
            tx.send(hit).await.unwrap();
            moved(Some(&mut f), &pes).await;
        }
        pes.clear();
        tx.send(vec![]).await.unwrap();
        assert!(tokio::time::timeout(wait, moved(Some(&mut f), &pes))
            .await
            .is_err());
        assert!(tokio::time::timeout(wait, moved(None, &pes)).await.is_err());
    }

    fn path(pe: &str, label: u32) -> VpnImportPath {
        VpnImportPath {
            srv6: None,
            colors: vec![],
            pe: ip(pe),
            labels: vec![label],
            rd: [0, 0, 0xfd, 0xe9, 0, 0, 0, 1],
        }
    }

    fn multi(paths: Vec<VpnImportPath>) -> VpnImports {
        [(
            "red".to_string(),
            [(
                "10.1.0.0/24".parse().unwrap(),
                VpnImport { attrs: None, paths },
            )]
            .into(),
        )]
        .into()
    }

    fn resolved2() -> Resolved {
        let mut r = resolved("10.0.0.1");
        r.insert(pe("192.0.2.2"), answer(vec![hop("10.0.0.2", 4, &[])]));
        r
    }

    #[test]
    fn multipath_pushes_the_resolved_subset_and_withholds_when_none() {
        let both = multi(vec![path("192.0.2.1", 100), path("192.0.2.2", 200)]);
        let key = "10.1.0.0/24".parse().unwrap();
        let red = |t: &HashMap<String, Routes>| t["red"].clone();
        let full = build(&both, &resolved2());
        assert_eq!(full["red"][&key].paths.len(), 2);
        assert_eq!(full["red"][&key].paths[1].hop.labels, vec![200]);
        // One PE unresolved: a subset, an Add with the smaller set, no Remove.
        let subset = build(&both, &resolved("10.0.0.1"));
        assert_eq!(subset["red"][&key].paths.len(), 1);
        let updates = diff(&red(&full), &red(&subset));
        assert!(
            matches!(&updates[..], [VpnRouteUpdate::Add(r)] if r.paths.len() == 1),
            "{updates:?}"
        );
        // A label-only change is an Add.
        let relabel = build(
            &multi(vec![path("192.0.2.1", 100), path("192.0.2.2", 201)]),
            &resolved2(),
        );
        assert!(matches!(
            &diff(&red(&full), &red(&relabel))[..],
            [VpnRouteUpdate::Add(_)]
        ));
        // None resolved: withheld.
        assert!(build(&both, &Resolved::new())["red"].is_empty());
        log_changes(&full, &subset);
    }

    fn imports(label: u32) -> VpnImports {
        let imp = |pe: &str| VpnImport {
            attrs: None,
            paths: vec![path(pe, label)],
        };
        [
            (
                "red".to_string(),
                [
                    ("10.1.0.0/24".parse().unwrap(), imp("192.0.2.1")),
                    ("10.2.0.0/24".parse().unwrap(), imp("192.0.2.9")),
                ]
                .into(),
            ),
            ("blue".to_string(), HashMap::new()),
        ]
        .into()
    }

    fn resolved(gw: &str) -> Resolved {
        [(pe("192.0.2.1"), answer(vec![hop(gw, 3, &[])]))].into()
    }

    #[test]
    fn an_unresolved_pe_is_withheld_and_every_vrf_is_a_target() {
        let tables = build(&imports(100), &resolved("10.0.0.1"));
        assert!(tables["blue"].is_empty());
        let red = &tables["red"];
        assert_eq!(red.len(), 1, "192.0.2.9 does not resolve");
        let r = &red[&"10.1.0.0/24".parse().unwrap()];
        assert_eq!(
            r.paths,
            vec![VpnPath {
                srv6_sid: None,
                pe_next_hop: ip("192.0.2.1"),
                rd: "65001:1".to_string(),
                hop: hop("10.0.0.1", 3, &[100]),
            }]
        );
    }

    #[test]
    fn a_label_or_resolution_change_is_an_add_and_a_loss_a_remove() {
        let base = build(&imports(100), &resolved("10.0.0.1"));
        let red = |t: &HashMap<String, Routes>| t["red"].clone();
        assert_eq!(
            diff(&red(&base), &red(&base)),
            [] as [nos_proto::VpnRouteUpdate; 0]
        );
        for changed in [
            build(&imports(200), &resolved("10.0.0.1")),
            build(&imports(100), &resolved("10.0.0.2")),
        ] {
            let updates = diff(&red(&base), &red(&changed));
            assert!(
                matches!(&updates[..], [VpnRouteUpdate::Add(_)]),
                "{updates:?}"
            );
        }
        let gone = build(&imports(100), &Resolved::new());
        assert_eq!(
            diff(&red(&base), &red(&gone)),
            vec![VpnRouteUpdate::Remove("10.1.0.0/24".parse().unwrap())]
        );
        // A Site of Origin skip is logged once, then again after it clears.
        let skip: SooSkip = ("red".into(), [0; 8], "10.1.0.0/24".parse().unwrap(), 7);
        let mut held = HashSet::new();
        log_soo_skips(&mut held, [skip.clone()].into());
        assert_eq!(held.len(), 1);
        log_soo_skips(&mut held, HashSet::new());
        assert!(held.is_empty());
        // Logging covers appear, change and disappear without panicking.
        log_changes(&HashMap::new(), &base);
        log_changes(&base, &build(&imports(200), &resolved("10.0.0.1")));
        log_changes(&base, &HashMap::new());
    }

    /// #1892: a drain rebuilds its prefixes, a PE resolution change only
    /// the prefixes of that PE, and the mirror equals the whole build.
    #[test]
    fn a_pe_resolution_change_rebuilds_only_its_routes() {
        let drain = |all: bool, imports: &VpnImports| {
            let mut entries: HashMap<IpNet, (HashMap<String, VpnImport>, HashSet<SooSkip>)> =
                HashMap::new();
            for (t, routes) in imports {
                for (p, i) in routes {
                    entries
                        .entry(*p)
                        .or_default()
                        .0
                        .insert(t.clone(), i.clone());
                }
            }
            VpnImportDrain {
                tables: imports.keys().cloned().collect(),
                underlay: None,
                drained: crate::rib::Drained {
                    all,
                    entries: entries.into_iter().collect(),
                },
            }
        };
        let mut m = Mirror::default();
        let dirty = m.absorb(drain(true, &imports(100)));
        assert_eq!(dirty.len(), 2);
        let mut dirty = dirty;
        dirty.extend(m.resolve(resolved("10.0.0.1")));
        m.rebuild(&dirty);
        assert_eq!(m.sent, build(&imports(100), &resolved("10.0.0.1")));
        // 192.0.2.1 moves: only 10.1.0.0/24 is rebuilt.
        let moved = m.resolve(resolved("10.0.0.2"));
        assert_eq!(moved, HashSet::from(["10.1.0.0/24".parse().unwrap()]));
        let updates = m.rebuild(&moved);
        assert!(matches!(&updates["red"][..], [VpnRouteUpdate::Add(_)]));
        assert_eq!(updates["blue"], [] as [VpnRouteUpdate; 0]);
        assert_eq!(m.sent, build(&imports(100), &resolved("10.0.0.2")));
        // An unchanged answer rebuilds nothing.
        assert!(m.resolve(resolved("10.0.0.2")).is_empty());
    }

    #[tokio::test]
    async fn a_snapshot_over_the_frame_budget_goes_as_parts_then_a_full() {
        let routes: Vec<VpnRoute> = (0..20_000u32)
            .map(|i| VpnRoute {
                attrs: None,
                backup: None,
                discard: false,
                sr_policy: vec![],
                prefix: IpNet::new(IpAddr::from(i.to_be_bytes()), 32).unwrap(),
                paths: vec![build(&imports(7), &resolved("10.0.0.1"))["red"]
                    .values()
                    .next()
                    .unwrap()
                    .paths[0]
                    .clone()],
            })
            .collect();
        let mut sent: Vec<RibRequest> = Vec::new();
        assert!(send_frames(&mut sent, vec![VpnRouteUpdate::Full(routes.clone())]).await);
        let mut got = Vec::new();
        let n = sent.len();
        for (i, req) in sent.into_iter().enumerate() {
            let RibRequest::PushVpnRoutes(frame) = req else {
                panic!("{req:?}")
            };
            match &frame[..] {
                [VpnRouteUpdate::FullPart(r)] if i + 1 < n => got.extend(r.clone()),
                [VpnRouteUpdate::Full(r)] if i + 1 == n => got.extend(r.clone()),
                other => panic!("frame {i}/{n}: {other:?}"),
            }
        }
        assert_eq!(n, 2, "40 000 weight is two frames");
        assert_eq!(got, routes);
    }

    #[tokio::test]
    async fn resolution_without_pes_or_underlay() {
        let tmp = tempfile::tempdir().unwrap();

        assert_eq!(
            resolve(tmp.path(), None, vec![]).await,
            Some(Resolved::new())
        );
        assert_eq!(resolve(tmp.path(), None, vec![pe("192.0.2.1")]).await, None);
    }

    /// Against a fake underlay `nos-ribd` (it resolves nothing) and a fake
    /// VRF `nos-ribd` behind a fake broker: every VRF gets a `Full` on
    /// connect, again after it drops the connection.
    #[tokio::test]
    async fn resolves_through_the_underlay_and_pushes_a_full_per_vrf() {
        use nos_test_support::{serve, FakeRibd, FakeWatchdog, Reply};
        let tmp = tempfile::tempdir().unwrap();
        let watchdog = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let underlay = FakeRibd::new(&tmp.path().join("rt1.sock"), "rt1");
        watchdog.set(ServiceRef::RibTable("rt1".into()), underlay.path().into());
        assert_eq!(
            resolve(watchdog.path(), Some("rt1".into()), vec![pe("192.0.2.1")]).await,
            Some(Resolved::new())
        );

        let red_path = tmp.path().join("red.sock");
        let red = serve(&red_path, "ribd", "red", |_: &RibRequest| Reply::<()>::None);
        watchdog.set(ServiceRef::RibTable("red".into()), red_path);
        let sessions = SessionManager::new("r1".into());
        let vrf = crate::vpn::Vrf {
            table: "red".into(),
            rd: [0; 8],
            import: vec![],
            export: vec![],
            soo: None,
            redistribute: false,
        };
        sessions.set_vpn_vrfs(crate::vpn::VrfSet(vec![vrf])).await;
        let (tx, rx) = watch::channel(false);
        let task = spawn(watchdog.path().to_path_buf(), sessions, rx);
        let full = || async {
            for _ in 0..100 {
                let seen = red.take_seen();
                if !seen.is_empty() {
                    return seen;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("no push");
        };
        let is_empty_full = |s: &[RibRequest]| matches!(s, [RibRequest::PushVpnRoutes(u)] if u == &[VpnRouteUpdate::Full(vec![])]);
        assert!(is_empty_full(&full().await));
        red.close_connections();
        assert!(is_empty_full(&full().await));
        tx.send(true).unwrap();
        task.await.unwrap();
    }
}
