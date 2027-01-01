use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener};
use nos_proto::{
    BgpRoute, BgpRouteUpdate, EvpnRouteInfo, EvpnUpdate, IpNet, IpcCodec, IsisRouteUpdate,
    OspfRoute, OspfRouteUpdate, PrefixRoutes, RibEvent, RibRequest, RibSummary, Role, RouteEntry,
    RouteFilter, RouteSourceKind, VpnRoute, VpnRouteInfo, VpnRouteUpdate, ROUTES_PAGE_MAX,
};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, error, info, trace, warn};

use crate::driver::RibDriver;
use crate::evpn::EvpnState;
use crate::reconcile::{GateGuard, KernelGate, Pending};
use crate::rib::{BestPathChange, IgpFamily, IgpOwner, Rib, RibEntry, RouteClass, RouteSource};
use nos_proto::RoutePathClass;

/// Shared, read-only context every connection dispatches against: the
/// table's in-memory `Rib` (for `GetRoutes`/`Lookup`) and the driver
/// backing this instance (for `GetVrfName`, which asks the driver directly
/// rather than caching the answer — see `RibDriver::vrf_name`).
pub struct Context {
    table: String,
    rib: Arc<RwLock<Rib>>,
    kernel: Arc<KernelGate>,
    driver: Arc<dyn RibDriver>,
}

impl Context {
    /// The table this daemon serves.
    pub(crate) fn table(&self) -> &str {
        &self.table
    }

    /// The context `leak_client` applies leaked routes through (#1762).
    pub fn new(
        table: String,
        rib: Arc<RwLock<Rib>>,
        kernel: Arc<KernelGate>,
        driver: Arc<dyn RibDriver>,
    ) -> Self {
        Self {
            table,
            rib,
            kernel,
            driver,
        }
    }
}

/// Binds `listen_socket` and spawns the IPC accept loop for route queries.
///
/// Returns a `JoinHandle` the caller must keep alive for the server to run.
pub fn start(
    listen_socket: &Path,
    table: String,
    rib: Arc<RwLock<Rib>>,
    kernel: Arc<KernelGate>,
    driver: Arc<dyn RibDriver>,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(table = %table, socket = %listen_socket.display(), "RIB IPC server listening");
    let ctx = Arc::new(Context {
        table,
        rib,
        kernel,
        driver,
    });
    Ok(tokio::spawn(accept_loop(listener, ctx)))
}

/// Who may send what. Route pushes are the sensitive part — they become
/// kernel routes — so each is reserved for the one daemon family that owns
/// that source. No wildcard arm: a new request must be classified.
// ponytail: role-level only. `bgpd/r2` could still push into `rt1`; binding
// an instance to its table needs a config lookup — add it if that matters.
/// Roles that resolve a VRF (or a loopback VTEP's table id) through this instance.
fn vrf_resolver(role: Role) -> bool {
    matches!(
        role,
        Role::User
            | Role::Logd
            | Role::Restd
            | Role::Interfaced
            | Role::Bgpd
            | Role::Ospfd
            | Role::Ospfv3d
            | Role::Ribd
            | Role::Fdbd
            | Role::Bfdd
            | Role::Ntpd
            | Role::Sflowd
            | Role::Relayd
            | Role::Probed
            | Role::Mrouted
            | Role::Stampd
    )
}

fn allowed(role: Role, req: &RibRequest) -> bool {
    match req {
        // `nos-mrouted`'s RPF lookups (#1827).
        RibRequest::Lookup { .. } => matches!(role, Role::User | Role::Restd | Role::Mrouted),
        RibRequest::GetRoutes
        | RibRequest::GetRoutesPage { .. }
        | RibRequest::GetSummary
        | RibRequest::GetVpnLabel
        | RibRequest::GetSrPolicies => {
            matches!(role, Role::User | Role::Restd)
        }
        // `ribd`/`fdbd` name a loopback VTEP's device (`lo<table id>`) of
        // the underlay table.
        // `logd` scopes a syslog collector's socket into its table's VRF.
        // `sshd` binds its listener inside the VRF; it never needs the table id.
        // `watchdog` scopes a RADIUS server's socket into it (#1153).
        RibRequest::GetVrfName => matches!(role, Role::Sshd | Role::Watchdog) || vrf_resolver(role),
        // `acld`: a PBR rule's `routing-table` (#1790).
        RibRequest::GetTableId => vrf_resolver(role) || role == Role::Acld,
        // `BgpRouteCount`: a restarted `nos-bgpd`'s graceful-restart check.
        RibRequest::PushBgpRoutes(_)
        | RibRequest::PushEvpnRoutes(_)
        | RibRequest::PushVpnRoutes(_)
        | RibRequest::PushSrPolicies { .. }
        | RibRequest::AllocateBgpLabels { .. }
        | RibRequest::PushBgpMpls { .. }
        | RibRequest::BgpRouteCount => role == Role::Bgpd,
        // `nos-ospfv3d` shares the OSPF route source: its SPF results are
        // pushed with the same request.
        RibRequest::PushOspfRoutes { .. } => matches!(role, Role::Ospfd | Role::Ospfv3d),
        // The ILM set of segment routing (#1165, #1968): every SR-capable IGP
        // (`nos-bgpd` has `PushBgpMpls`).
        RibRequest::PushMplsRoutes { .. } => {
            matches!(role, Role::Ospfd | Role::Ospfv3d | Role::Isisd)
        }
        // IS-IS routes: only `nos-isisd` (instance = identity name).
        RibRequest::PushIsisRoutes { .. } => role == Role::Isisd,
        // The routes of a DHCP lease (#2068).
        RibRequest::PushDhcpRoutes { .. } => role == Role::Dhcpcd,
        // `ResolveNextHop`: `nos-bgpd` resolving its VPN PE next hops.
        RibRequest::IgpCosts | RibRequest::ResolveNextHop { .. } => {
            matches!(role, Role::User | Role::Restd | Role::Bgpd)
        }
        // Symmetric IRB: the `nos-fdbd` of a domain whose SVI is in this table.
        RibRequest::GetEvpnIrb => role == Role::Fdbd,
        // Route leaking (#1762): another table's `nos-ribd` importing ours.
        RibRequest::SubscribeBest => role == Role::Ribd,
        // RPF re-lookups of the multicast routes (#1827), VPN next hops (#2059).
        RibRequest::SubscribeRouteChanges => matches!(role, Role::Mrouted | Role::Bgpd),
    }
}

async fn accept_loop(listener: Listener, ctx: Arc<Context>) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, ctx.clone()));
    }
}

async fn serve(incoming: Incoming, ctx: Arc<Context>) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, name)) => handle_connection(stream, role, name, ctx).await,
        Err(e) => debug!(table = %ctx.table, error = %e, "RIB IPC handshake refused"),
    }
}

async fn handle_connection(stream: nos_pki::Stream, role: Role, name: String, ctx: Arc<Context>) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<RibRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<RibEvent>::default());
    let mut staging = FullStaging::default();

    while let Some(msg) = reader.next().await {
        let event = match msg {
            Ok(
                RibRequest::PushOspfRoutes { instance, .. }
                | RibRequest::PushMplsRoutes { instance, .. }
                | RibRequest::AllocateBgpLabels { instance, .. }
                | RibRequest::PushBgpMpls { instance, .. }
                | RibRequest::PushIsisRoutes { instance, .. },
            ) if instance != name => {
                // A daemon pushes only as itself (identity `nos://ospfd/<name>`,
                // name = instance), never as a sibling instance.
                warn!(
                    table = %ctx.table, role = role.as_str(), name = %name, instance = %instance,
                    "RIB request refused: OSPF push for another instance"
                );
                break;
            }
            Ok(req) if !allowed(role, &req) => {
                warn!(
                    table = %ctx.table, role = role.as_str(), name = %name,
                    "RIB request refused: this role may not send it"
                );
                break;
            }
            Ok(RibRequest::SubscribeBest) => {
                info!(table = %ctx.table, subscriber = %name, "best routes subscribed for leaking");
                serve_best(&ctx, &mut reader, &mut writer).await;
                break;
            }
            Ok(RibRequest::SubscribeRouteChanges) => {
                push_route_changes(&ctx, &mut writer).await;
                break;
            }
            Ok(req) => match staging.absorb(&ctx.table, req) {
                Some(req) => dispatch(&ctx, push_family(role), req).await,
                None => None,
            },
            Err(e) => {
                warn!(table = %ctx.table, error = %e, "RIB IPC read error");
                break;
            }
        };
        if let Some(event) = event
            && writer.send(event).await.is_err()
        {
            break;
        }
    }
}

/// How often a `SubscribeBest` stream looks for a change of the table.
const BEST_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// `SubscribeBest` (#1762): the best set (`Rib::best_for_leak`) as
/// `BestSnapshot` frames, then a `BestDelta` per change, until the
/// subscriber closes. The set is recomputed only when `Rib::generation`
/// moved.
// ponytail: each change recomputes the whole best set (O(table)) at most
// every `BEST_POLL` per subscriber; a per-prefix change feed if leaked
// tables get large and busy.
async fn serve_best<R, W>(
    ctx: &Context,
    reader: &mut FramedRead<R, IpcCodec<RibRequest>>,
    writer: &mut FramedWrite<W, IpcCodec<RibEvent>>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut sent: Option<HashMap<IpNet, Option<u32>>> = None;
    let mut generation = None;
    loop {
        let now = {
            let rib = ctx.rib.read().await;
            let g = rib.generation();
            (generation != Some(g)).then(|| {
                generation = Some(g);
                rib.best_for_leak()
            })
        };
        if let Some(now) = now {
            let frames = best_frames(sent.as_ref(), &now);
            sent = Some(now.into_iter().map(|r| (r.prefix, r.tag)).collect());
            for frame in frames {
                if writer.send(frame).await.is_err() {
                    return;
                }
            }
        }
        tokio::select! {
            // The subscriber never writes again: anything is its end.
            _ = reader.next() => return,
            () = tokio::time::sleep(BEST_POLL) => {}
        }
    }
}

/// The frames that bring a subscriber from `sent` (`None`: nothing yet, a
/// snapshot) to `now`, each at most `BEST_CHUNK` routes. Pure.
fn best_frames(
    sent: Option<&HashMap<IpNet, Option<u32>>>,
    now: &[nos_proto::BestRoute],
) -> Vec<RibEvent> {
    use nos_proto::rib::BEST_CHUNK;
    let Some(sent) = sent else {
        let mut chunks: Vec<Vec<nos_proto::BestRoute>> =
            now.chunks(BEST_CHUNK).map(<[_]>::to_vec).collect();
        if chunks.is_empty() {
            chunks.push(Vec::new());
        }
        let n = chunks.len();
        return chunks
            .into_iter()
            .enumerate()
            .map(|(i, routes)| RibEvent::BestSnapshot {
                routes,
                last: i + 1 == n,
            })
            .collect();
    };
    let upserts: Vec<_> = now
        .iter()
        .filter(|r| sent.get(&r.prefix) != Some(&r.tag))
        .cloned()
        .collect();
    let keep: std::collections::HashSet<IpNet> = now.iter().map(|r| r.prefix).collect();
    let mut removes: Vec<IpNet> = sent
        .keys()
        .filter(|p| !keep.contains(*p))
        .copied()
        .collect();
    removes.sort_unstable();
    let mut out = Vec::new();
    for chunk in upserts.chunks(BEST_CHUNK) {
        out.push(RibEvent::BestDelta {
            upserts: chunk.to_vec(),
            removes: Vec::new(),
        });
    }
    for chunk in removes.chunks(BEST_CHUNK) {
        out.push(RibEvent::BestDelta {
            upserts: Vec::new(),
            removes: chunk.to_vec(),
        });
    }
    out
}

/// Serves a `SubscribeRouteChanges` subscriber until it goes away: one empty
/// `RoutesChanged` at once, then every change; a lagging subscriber gets an
/// empty one ("anything may have changed").
async fn push_route_changes<W>(ctx: &Context, writer: &mut W)
where
    W: futures::Sink<RibEvent> + Unpin,
{
    let mut rx = ctx.kernel.subscribe_changes();
    let mut next = Some(Vec::new());
    while let Some(prefixes) = next.take() {
        if writer
            .send(RibEvent::RoutesChanged(prefixes))
            .await
            .is_err()
        {
            return;
        }
        next = match rx.recv().await {
            Ok(p) => Some(p),
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some(Vec::new()),
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        };
    }
}

/// One connection's chunked BGP/EVPN/VPN/OSPF `Full` snapshot in progress
/// (`BgpRouteUpdate::FullPart`s, see `BgpRouteUpdate::frames`): nothing
/// reaches the `Rib` until the closing `Full`, so the table never shows half
/// a snapshot, and a connection lost mid-snapshot simply drops it.
#[derive(Default)]
struct FullStaging {
    bgp: nos_proto::chunk::FullStaging<BgpRoute>,
    evpn: nos_proto::chunk::FullStaging<nos_proto::EvpnRoute>,
    vpn: nos_proto::chunk::FullStaging<VpnRoute>,
    /// Per pushing instance: one connection may carry several (#1277).
    ospf: HashMap<String, nos_proto::chunk::FullStaging<OspfRoute>>,
    /// Same, for `PushIsisRoutes`.
    isis: HashMap<String, nos_proto::chunk::FullStaging<nos_proto::IsisRoute>>,
    /// The frames of a `PushSrPolicies` so far.
    sr: Vec<nos_proto::BgpSrPath>,
}

impl FullStaging {
    /// Stages every `FullPart` of a `PushBgpRoutes`/`PushEvpnRoutes`/
    /// `PushVpnRoutes`/`PushOspfRoutes` and folds
    /// the staged routes into the closing `Full` (`None`: a part, nothing to
    /// dispatch yet); any other request passes through.
    fn absorb(&mut self, table: &str, req: RibRequest) -> Option<RibRequest> {
        let updates = match req {
            RibRequest::PushBgpRoutes(u) => u,
            RibRequest::PushSrPolicies { more, paths } => {
                self.sr.extend(paths);
                return (!more).then(|| RibRequest::PushSrPolicies {
                    more,
                    paths: std::mem::take(&mut self.sr),
                });
            }
            RibRequest::PushEvpnRoutes(u) => {
                let (u, parts) = u.absorb(&mut self.evpn)?;
                if parts > 1
                    && let EvpnUpdate::Full(r) = &u
                {
                    info!(table = %table,
                        routes = r.len(),
                        parts,
                        evt = "rib-chunked-evpn-snapshot-assembled",
                        "assembled chunked evpn route snapshot"
                    );
                }
                return Some(RibRequest::PushEvpnRoutes(u));
            }
            RibRequest::PushVpnRoutes(updates) => {
                let mut out = Vec::with_capacity(updates.len());
                for update in updates {
                    match update {
                        VpnRouteUpdate::FullPart(routes) => self.vpn.part(routes),
                        VpnRouteUpdate::Full(routes) if self.vpn.is_staging() => {
                            let (all, parts) = self.vpn.close(routes);
                            info!(table = %table,
                                routes = all.len(),
                                parts,
                                evt = "assembled-chunked-vpn-route-snapshot", "assembled chunked vpn route snapshot"
                            );
                            out.push(VpnRouteUpdate::Full(all));
                        }
                        update => out.push(update),
                    }
                }
                return Some(RibRequest::PushVpnRoutes(out));
            }
            RibRequest::PushOspfRoutes { instance, updates } => {
                let mut out = Vec::with_capacity(updates.len());
                let staging = self.ospf.entry(instance.clone()).or_default();
                for update in updates {
                    match update {
                        OspfRouteUpdate::FullPart(routes) => staging.part(routes),
                        OspfRouteUpdate::Full(routes) if staging.is_staging() => {
                            let (all, parts) = staging.close(routes);
                            info!(
                                table = %table,
                                routes = all.len(),
                                parts,
                                instance = %instance,
                                evt = "ospf-route-snapshot-assembled",
                                "assembled chunked ospf route snapshot"
                            );
                            out.push(OspfRouteUpdate::Full(all));
                        }
                        update => out.push(update),
                    }
                }
                return Some(RibRequest::PushOspfRoutes {
                    instance,
                    updates: out,
                });
            }
            RibRequest::PushIsisRoutes { instance, updates } => {
                let mut out = Vec::with_capacity(updates.len());
                let staging = self.isis.entry(instance.clone()).or_default();
                for update in updates {
                    match update {
                        IsisRouteUpdate::FullPart(routes) => staging.part(routes),
                        IsisRouteUpdate::Full(routes) if staging.is_staging() => {
                            let (all, parts) = staging.close(routes);
                            info!(
                                table = %table,
                                routes = all.len(),
                                parts,
                                instance = %instance,
                                "assembled chunked isis route snapshot"
                            );
                            out.push(IsisRouteUpdate::Full(all));
                        }
                        update => out.push(update),
                    }
                }
                return Some(RibRequest::PushIsisRoutes {
                    instance,
                    updates: out,
                });
            }
            req => return Some(req),
        };
        let mut out = Vec::with_capacity(updates.len());
        for update in updates {
            match update {
                BgpRouteUpdate::FullPart(routes) => self.bgp.part(routes),
                BgpRouteUpdate::Full(routes) if self.bgp.is_staging() => {
                    let (all, parts) = self.bgp.close(routes);
                    info!(
                        table = %table,
                        routes = all.len(),
                        parts,
                        evt = "assembled-chunked-bgp-route-snapshot", "assembled chunked bgp route snapshot"
                    );
                    out.push(BgpRouteUpdate::Full(all));
                }
                update => out.push(update),
            }
        }
        Some(RibRequest::PushBgpRoutes(out))
    }
}

/// Byte budget of one `RoutesPage`: half the codec's `MAX_FRAME`.
const PAGE_BYTES: usize = nos_proto::codec::MAX_FRAME / 2;

/// One `RoutesPage` reply: at most `limit` (0 or over [`ROUTES_PAGE_MAX`]:
/// the maximum) prefixes, cut early once their encoding passes `budget`
/// bytes (a page always holds at least one prefix, so a walk advances).
fn routes_page(
    rib: &Rib,
    render: &Render<'_>,
    after: Option<IpNet>,
    limit: u32,
    filter: &RouteFilter,
    budget: usize,
) -> RibEvent {
    let limit = match limit {
        0 => ROUTES_PAGE_MAX,
        n => n.min(ROUTES_PAGE_MAX),
    };
    let (page, mut more) = rib.routes_page(after, limit as usize, filter);
    let mut routes = Vec::with_capacity(page.len());
    let mut bytes = 0;
    for (prefix, candidates) in page {
        let pr = to_prefix_routes(prefix, &candidates, rib, render);
        bytes += pr.wire_len();
        if bytes > budget && !routes.is_empty() {
            more = true;
            break;
        }
        routes.push(pr);
    }
    let next = more.then(|| routes.last().map(|r| r.prefix)).flatten();
    RibEvent::RoutesPage { routes, next }
}

/// The owner family a pushing role's routes and ILM set carry (`Ospf` for
/// every role that never pushes them: `allowed` refused them already).
fn push_family(role: Role) -> IgpFamily {
    match role {
        Role::Ospfv3d => IgpFamily::Ospfv3,
        Role::Isisd => IgpFamily::Isis,
        Role::Bgpd => IgpFamily::Bgp,
        _ => IgpFamily::Ospf,
    }
}

async fn dispatch(ctx: &Context, family: IgpFamily, req: RibRequest) -> Option<RibEvent> {
    trace!(table = %ctx.table, request = ?req, "serving RIB query");
    match req {
        RibRequest::GetRoutes => Some(RibEvent::Error(
            "GetRoutes removed, use GetRoutesPage".to_string(),
        )),
        RibRequest::GetRoutesPage {
            after,
            limit,
            filter,
        } => {
            let guard = ctx.rib.read().await;
            let ifname = |i| ctx.driver.interface_name(i);
            let installed = ctx.driver.installed_check(&ctx.table);
            let render = Render {
                installed: &*installed,
                ifname: &ifname,
            };
            Some(routes_page(
                &guard, &render, after, limit, &filter, PAGE_BYTES,
            ))
        }
        RibRequest::Lookup { addr } => {
            let guard = ctx.rib.read().await;
            let ifname = |i| ctx.driver.interface_name(i);
            let installed = ctx.driver.installed_check(&ctx.table);
            let render = Render {
                installed: &*installed,
                ifname: &ifname,
            };
            Some(match guard.lookup(addr) {
                Some((prefix, candidates)) => {
                    RibEvent::Match(to_prefix_routes(prefix, &candidates, &guard, &render))
                }
                None => RibEvent::NoMatch,
            })
        }
        RibRequest::GetSummary => {
            let (ipv4_prefixes, ipv6_prefixes, sources) = ctx.rib.read().await.summary_counts();
            Some(RibEvent::Summary(RibSummary {
                table: ctx.table.clone(),
                vrf: ctx.driver.vrf_name(&ctx.table).await,
                kernel_table: ctx.driver.table_id(&ctx.table).await,
                ipv4_prefixes,
                ipv6_prefixes,
                sources,
            }))
        }
        RibRequest::GetVrfName => Some(RibEvent::VrfName(ctx.driver.vrf_name(&ctx.table).await)),
        RibRequest::GetTableId => Some(RibEvent::TableId(ctx.driver.table_id(&ctx.table).await)),
        RibRequest::PushBgpRoutes(updates) => {
            apply_bgp_route_update(ctx, updates).await;
            None
        }
        RibRequest::PushOspfRoutes { instance, updates } => {
            let owner = IgpOwner {
                family,
                name: instance,
            };
            apply_ospf_route_update(ctx, &owner, updates).await;
            None
        }
        RibRequest::PushIsisRoutes { instance, updates } => {
            let owner = IgpOwner::isis(instance);
            apply_igp_update(ctx, &owner, updates.into_iter().map(isis_update).collect()).await;
            None
        }
        req @ RibRequest::PushDhcpRoutes { .. } => apply_dhcp_routes(ctx, req).await,
        RibRequest::PushMplsRoutes { instance, routes } => {
            let owner = IgpOwner {
                family,
                name: instance,
            };
            let gate = ctx.kernel.lock().await;
            let deltas = ctx.rib.write().await.set_ilm(owner, routes);
            apply_sr(ctx, &gate, deltas, true).await;
            None
        }
        RibRequest::PushSrPolicies { paths, .. } => {
            debug!(table = %ctx.table, paths = paths.len(), evt = "bgp-sr-policies-received", "sr policy candidate paths received from bgp");
            let gate = ctx.kernel.lock().await;
            let deltas = ctx.rib.write().await.set_sr_bgp(paths);
            apply_sr(ctx, &gate, deltas, false).await;
            None
        }
        // bgpd keeps the costs and the resolved PEs it has on an `Error`.
        RibRequest::IgpCosts if ctx.kernel.awaits(|p| matches!(p, Pending::Igp(_))) => Some(
            RibEvent::Error("igp routes not back yet: startup hold".into()),
        ),
        RibRequest::IgpCosts => Some(RibEvent::IgpCosts(ctx.rib.read().await.igp_costs())),
        RibRequest::BgpRouteCount => Some(bgp_route_count(ctx).await),
        RibRequest::PushEvpnRoutes(update) => {
            apply_evpn_route_update(
                &ctx.table,
                &ctx.rib,
                &ctx.kernel,
                ctx.driver.as_ref(),
                update,
            )
            .await;
            None
        }
        RibRequest::GetEvpnIrb => Some(RibEvent::EvpnIrb(ctx.rib.read().await.evpn.irb())),
        RibRequest::AllocateBgpLabels { instance, keys } => {
            let reserved = ctx.rib.read().await.bgp_reserved.clone();
            Some(
                match ctx.driver.bgp_labels(&instance, &keys, &reserved).await {
                    Ok(labels) => RibEvent::BgpLabels(keys.into_iter().zip(labels).collect()),
                    Err(e) => {
                        error!(table = %ctx.table, instance = %instance, error = %e, "bgp label allocation failed");
                        RibEvent::Error(format!("bgp label allocation failed: {e}"))
                    }
                },
            )
        }
        RibRequest::PushBgpMpls {
            instance,
            prefixes,
            next_hops,
            guards,
            partial,
        } => {
            let set = (prefixes, next_hops, guards);
            Some(push_bgp_mpls(ctx, instance, set, partial).await)
        }
        RibRequest::PushVpnRoutes(updates) => {
            apply_vpn_route_update(ctx, updates).await;
            None
        }
        // ponytail: CLI only; REST `GET /v1/routes/<t>` does not show the label.
        RibRequest::GetVpnLabel => Some(RibEvent::VpnLabel(ctx.rib.read().await.vpn_label)),
        // A PE next hop may also resolve through labeled BGP routes.
        RibRequest::ResolveNextHop { .. }
            if ctx
                .kernel
                .awaits(|p| matches!(p, Pending::Igp(_) | Pending::Source(RouteSource::Bgp))) =>
        {
            Some(RibEvent::Error("routes not back yet: startup hold".into()))
        }
        RibRequest::ResolveNextHop { queries } => {
            let guard = ctx.rib.read().await;
            Some(RibEvent::NextHops(
                queries.iter().map(|q| guard.resolve(q)).collect(),
            ))
        }
        RibRequest::GetSrPolicies => Some(RibEvent::SrPolicies(
            ctx.rib.read().await.show_sr_policies(),
        )),
        // Taken by `handle_connection` (a stream, not a reply).
        RibRequest::SubscribeBest | RibRequest::SubscribeRouteChanges => None,
    }
}

/// `BgpRouteCount`. Under the startup hold the kernel still has the BGP state
/// of before our own restart: a `nos-bgpd` that restarted too must see it.
async fn bgp_route_count(ctx: &Context) -> RibEvent {
    let held = u32::from(ctx.kernel.holding());
    RibEvent::BgpRouteCount(ctx.rib.read().await.bgp_state_count().max(held))
}

/// `PushBgpMpls` (#2072): the guards and the ILM entries go to the kernel,
/// then the answer says what is not there. No verdict while the startup hold
/// waits for another producer and something is missing: the IGP may not have
/// pushed yet, and a "failed" would make `nos-bgpd` withdraw what still works.
///
/// A `partial` set (a restarted `nos-bgpd`) only adds: no entry, guarded
/// label or allocation goes, and the startup hold still waits for the full one.
async fn push_bgp_mpls(
    ctx: &Context,
    instance: String,
    (prefixes, next_hops, guards): (
        Vec<nos_proto::IlmRoute>,
        Vec<nos_proto::IlmRoute>,
        Vec<nos_proto::LabelGuard>,
    ),
    partial: bool,
) -> RibEvent {
    let keep: std::collections::HashSet<u32> = next_hops.iter().map(|r| r.label).collect();
    let mine: std::collections::HashSet<u32> = prefixes
        .iter()
        .map(|r| r.label)
        .chain(keep.iter().copied())
        .collect();
    let gate = ctx.kernel.lock().await;
    let deltas = {
        let mut g = ctx.rib.write().await;
        g.set_bgp_mpls(instance.clone(), prefixes, next_hops, guards, partial)
    };
    // Synced here for the answer.
    let _ = ctx.rib.write().await.take_ilm_moved();
    let (mut failed, open) = crate::reconcile::sync_ilm(
        &ctx.table,
        &ctx.rib,
        &ctx.kernel,
        &gate,
        ctx.driver.as_ref(),
    )
    .await;
    apply_sr(ctx, &gate, deltas, false).await;
    let unguarded = {
        let g = ctx.rib.read().await;
        failed.extend(g.bgp_mpls_failed());
        g.unguarded(&open)
    };
    failed.retain(|l| mine.contains(l));
    failed.sort_unstable();
    failed.dedup();
    if !partial && ctx.kernel.source_done(&gate, &Pending::BgpMpls) {
        release_hold(ctx, &gate).await;
    }
    if !(failed.is_empty() && unguarded.is_empty()) && ctx.kernel.awaits(|p| *p != Pending::BgpMpls)
    {
        return RibEvent::Error("bgp mpls entries not settled yet: startup hold".into());
    }
    if partial {
        return RibEvent::BgpMpls { failed, unguarded };
    }
    if let Err(e) = ctx.driver.release_bgp_labels(&instance, &keep).await {
        warn!(table = %ctx.table, instance = %instance, error = %e, "bgp label release failed");
    }
    RibEvent::BgpMpls { failed, unguarded }
}

/// Every producer pushed again: the startup hold ends.
async fn release_hold(ctx: &Context, gate: &GateGuard<'_>) {
    ctx.kernel
        .release_hold(
            &ctx.table,
            &ctx.rib,
            gate,
            ctx.driver.as_ref(),
            "all sources re-pushed",
        )
        .await;
}

/// Applies the winners the SR policies moved, then the policies' own state.
async fn apply_sr(
    ctx: &Context,
    gate: &GateGuard<'_>,
    deltas: HashMap<IpNet, Option<RibEntry>>,
    ilm: bool,
) {
    // The routes first: a binding SID leaves after them (#2059).
    if !deltas.is_empty() {
        apply_deltas(
            &ctx.table,
            &ctx.rib,
            &ctx.kernel,
            gate,
            ctx.driver.as_ref(),
            deltas,
            "failed to apply sr policy route deltas to kernel",
        )
        .await;
    }
    sr_changed(ctx, gate, ilm).await;
}

/// `reconcile::sr_changed` for this table.
async fn sr_changed(ctx: &Context, gate: &GateGuard<'_>, ilm: bool) {
    crate::reconcile::sr_changed(
        &ctx.table,
        &ctx.rib,
        &ctx.kernel,
        gate,
        ctx.driver.as_ref(),
        ilm,
    )
    .await;
}

/// A pushed VPN route as a `Rib` candidate: one without a path (`discard`)
/// is a blackhole.
fn vpn_entry(r: &VpnRoute) -> RibEntry {
    let backup = r.backup.as_ref().filter(|_| !r.discard);
    RibEntry {
        prefix: r.prefix,
        next_hops: r.paths.iter().map(|p| p.hop.clone()).collect(),
        source: RouteSource::Vpn,
        backup: backup.map(|b| b.gateway),
        backup_interface_id: backup.and_then(|b| b.interface_id),
        backup_tunnel: false,
        backup_labels: backup.map_or_default(|b| b.labels.clone()),
        via: Vec::new(),
        colors: std::collections::BTreeMap::new(),
        distance: None,
        tag: None,
        interfaces: std::collections::BTreeMap::new(),
        class: None,
    }
}

/// The PE and RD of each of `r`'s paths, in next-hop order.
fn vpn_info(r: &VpnRoute) -> Vec<VpnRouteInfo> {
    r.paths
        .iter()
        .map(|p| VpnRouteInfo {
            pe_next_hop: p.pe_next_hop,
            rd: p.rd.clone(),
            srv6_sid: p.srv6_sid,
        })
        .collect()
}

/// Applies one batch of VPN routes imported by the underlay `nos-bgpd` —
/// the `Vpn`-source twin of `apply_bgp_route_update` (`Full` replaces only
/// the `Vpn` candidates, so a CE-facing instance's `Bgp` routes in the same
/// table are untouched). A `Vpn` winner is installed as a labelled route;
/// a changed label or PE resolution is a changed winner (`apply_delta`).
async fn apply_vpn_route_update(ctx: &Context, updates: Vec<VpnRouteUpdate>) {
    let gate = ctx.kernel.lock().await;
    let mut guard = ctx.rib.write().await;
    let mut deltas: HashMap<IpNet, Option<RibEntry>> = HashMap::new();
    let mut full_replace = false;
    if guard.vpn_redistribute {
        ctx.kernel.mark_igp_pushed();
    }
    for update in updates {
        let (prefix, change) = match update {
            VpnRouteUpdate::Full(routes) => {
                guard.vpn_attrs = routes
                    .iter()
                    .filter_map(|r| Some((r.prefix, r.attrs.clone()?)))
                    .collect();
                guard.vpn_info = routes.iter().map(|r| (r.prefix, vpn_info(r))).collect();
                guard.vpn_sr = routes
                    .iter()
                    .filter(|r| !r.sr_policy.is_empty())
                    .map(|r| (r.prefix, r.sr_policy.clone()))
                    .collect();
                guard.replace_source(RouteSource::Vpn, routes.iter().map(vpn_entry));
                full_replace = true;
                continue;
            }
            VpnRouteUpdate::Add(mut r) => {
                match r.attrs.take() {
                    Some(a) => guard.vpn_attrs.insert(r.prefix, a),
                    None => guard.vpn_attrs.remove(&r.prefix),
                };
                guard.vpn_info.insert(r.prefix, vpn_info(&r));
                if r.sr_policy.is_empty() {
                    guard.vpn_sr.remove(&r.prefix);
                } else {
                    guard.vpn_sr.insert(r.prefix, r.sr_policy.clone());
                }
                (r.prefix, guard.upsert_and_diff(vpn_entry(&r)))
            }
            VpnRouteUpdate::Remove(prefix) => {
                guard.vpn_info.remove(&prefix);
                guard.vpn_sr.remove(&prefix);
                guard.vpn_attrs.remove(&prefix);
                (prefix, guard.remove_and_diff(&prefix, RouteSource::Vpn))
            }
            // Staged by `FullStaging::absorb` before dispatch.
            VpnRouteUpdate::FullPart(_) => continue,
        };
        match change {
            BestPathChange::Unchanged => {}
            BestPathChange::Installed(e) => {
                deltas.insert(prefix, Some(e));
            }
            BestPathChange::Removed => {
                deltas.insert(prefix, None);
            }
        }
    }
    let result = if full_replace {
        let routes = guard.best_routes_for_kernel();
        drop(guard);
        let r = ctx.driver.apply(&ctx.table, &routes).await;
        if ctx
            .kernel
            .source_done(&gate, &Pending::Source(RouteSource::Vpn))
        {
            ctx.kernel
                .release_hold(
                    &ctx.table,
                    &ctx.rib,
                    &gate,
                    ctx.driver.as_ref(),
                    "all sources re-pushed",
                )
                .await;
        }
        r
    } else {
        drop(guard);
        if !deltas.is_empty() {
            apply_deltas(
                &ctx.table,
                &ctx.rib,
                &ctx.kernel,
                &gate,
                ctx.driver.as_ref(),
                deltas,
                "failed to apply vpn-pushed routes to kernel",
            )
            .await;
        }
        return;
    };
    if let Err(e) = result {
        error!(table = %ctx.table, error = %e, evt = "rib-kernel-apply-failed", "failed to apply vpn-pushed routes to kernel");
        ctx.kernel.mark_dirty();
    }
    drop(gate);
}

/// Applies one push of received Type-5 routes. `Full` keeps the raw set
/// (`EvpnState.received`), rebuilds the `Evpn` candidates and resyncs the
/// kernel (devices, remote VTEPs, every route). `Add`/`Remove` (#763) recompute
/// only the touched prefix (`Rib::apply_evpn_diff`): the devices are synced
/// only when the remote VTEP set changed, the routes through `apply_delta`.
pub(crate) async fn apply_evpn_route_update(
    table: &str,
    rib: &RwLock<Rib>,
    kernel: &KernelGate,
    driver: &dyn RibDriver,
    update: EvpnUpdate,
) {
    let gate = kernel.lock().await;
    let (key, route) = match update {
        EvpnUpdate::Full(routes) => {
            {
                let mut guard = rib.write().await;
                guard.evpn.received = routes.into_iter().map(|r| (r.key.clone(), r)).collect();
                guard.refresh_evpn();
            }
            crate::reconcile::apply_to_kernel(table, rib, kernel, &gate, driver).await;
            if kernel.source_done(&gate, &Pending::Source(RouteSource::Evpn)) {
                kernel
                    .release_hold(table, rib, &gate, driver, "all sources re-pushed")
                    .await;
            }
            return;
        }
        EvpnUpdate::Add(r) => (r.key.clone(), Some(r)),
        EvpnUpdate::Remove(key) => (key, None),
        // Staged by the connection handler (`FullStaging::absorb`).
        EvpnUpdate::FullPart(_) => return,
    };
    let (change, first_sync) = {
        let mut guard = rib.write().await;
        let change = guard.apply_evpn_diff(&key, route);
        // The bridge never built yet: its Router's MAC is still unknown.
        (
            change,
            guard.evpn.local.is_some() && guard.evpn.rmac.is_none(),
        )
    };
    let Some((prefix, change, remotes_changed)) = change else {
        return;
    };
    if remotes_changed || first_sync {
        crate::reconcile::sync_l3vni(table, rib, &gate, driver).await;
    }
    let delta = match change {
        BestPathChange::Unchanged => return,
        BestPathChange::Installed(e) => Some(e),
        BestPathChange::Removed => None,
    };
    let deltas = HashMap::from([(prefix, delta)]);
    // On failure, `run` re-applies the whole table at once.
    apply_deltas(
        table,
        rib,
        kernel,
        &gate,
        driver,
        deltas,
        "failed to apply evpn route delta to kernel",
    )
    .await;
}

/// Applies one batch of BGP-pushed route updates (one poll tick's worth,
/// see `nos_proto::rib::RibRequest::PushBgpRoutes`) to the shared `Rib`,
/// independent of `crate::reconcile::resync`'s own periodic apply — safe
/// because the two writers only ever touch disjoint `RouteSource`
/// candidates (see `Rib::replace_source`'s doc comment). `Full` (rare —
/// only on BGP connect/reconnect/withdraw) goes through the driver's full
/// dump-diff-converge `apply`, since it replaces the whole `Bgp`-sourced
/// set at once. `Add`/`Remove` (the frequent per-route hot path) instead
/// recompute only the touched prefix's winning route (`Rib::upsert_and_diff`/
/// `remove_and_diff`) and, only for a prefix whose winner actually changed,
/// queue a delta applied directly via `apply_delta` — never a whole-table
/// recompute or a fresh kernel dump for an incremental push.
async fn apply_bgp_route_update(ctx: &Context, updates: Vec<BgpRouteUpdate>) {
    let gate = ctx.kernel.lock().await;
    let mut guard = ctx.rib.write().await;
    let mut deltas: HashMap<IpNet, Option<RibEntry>> = HashMap::new();
    let mut full_replace = false;

    // The export of a VRF reads its BGP routes and their attributes (#2072).
    // ponytail: a whole resync, debounced; a per-prefix export if a VRF with
    // a very large table churns.
    if guard.vpn_label.is_some() {
        ctx.kernel.mark_igp_pushed();
    }
    for update in updates {
        match update {
            BgpRouteUpdate::Full(routes) => {
                guard.bgp_attrs = routes
                    .iter()
                    .filter_map(|r| Some((r.prefix, r.attrs.clone()?)))
                    .collect();
                guard.set_bgp_metrics(
                    routes
                        .iter()
                        .filter_map(|r| Some((r.prefix, r.metric?)))
                        .collect(),
                );
                guard.replace_source(RouteSource::Bgp, routes.into_iter().map(bgp_entry));
                full_replace = true;
            }
            BgpRouteUpdate::Add(mut r) => {
                let prefix = r.prefix;
                match r.attrs.take() {
                    Some(a) => guard.bgp_attrs.insert(prefix, a),
                    None => guard.bgp_attrs.remove(&prefix),
                };
                guard.set_bgp_metric(prefix, r.metric);
                match guard.upsert_and_diff(bgp_entry(r)) {
                    BestPathChange::Unchanged => {}
                    BestPathChange::Installed(e) => {
                        deltas.insert(prefix, Some(e));
                    }
                    BestPathChange::Removed => {
                        deltas.insert(prefix, None);
                    }
                }
            }
            // Staged by `FullStaging::absorb` before dispatch.
            BgpRouteUpdate::FullPart(_) => {}
            BgpRouteUpdate::Remove(prefix) => {
                guard.bgp_attrs.remove(&prefix);
                guard.set_bgp_metric(prefix, None);
                match guard.remove_and_diff(&prefix, RouteSource::Bgp) {
                    BestPathChange::Unchanged => {}
                    BestPathChange::Installed(e) => {
                        deltas.insert(prefix, Some(e));
                    }
                    BestPathChange::Removed => {
                        deltas.insert(prefix, None);
                    }
                }
            }
        }
    }

    // A VPN label may resolve through a labeled route of this push (#2072).
    guard.refresh_bgp_mpls();
    if full_replace {
        let routes = guard.best_routes_for_kernel();
        drop(guard);
        info!(table = %ctx.table, prefixes = routes.len(), evt = "applying-bgp-pushed-routes-to-kernel", "applying bgp-pushed routes to kernel");
        if let Err(e) = ctx.driver.apply(&ctx.table, &routes).await {
            error!(table = %ctx.table, error = %e, evt = "rib-kernel-apply-failed", "failed to apply bgp-pushed routes to kernel");
            ctx.kernel.mark_dirty();
        }
        // `nos-bgpd` resolves its VPN next hops again (#2072).
        ctx.kernel.changed(Vec::new());
        if ctx
            .kernel
            .source_done(&gate, &Pending::Source(RouteSource::Bgp))
        {
            ctx.kernel
                .release_hold(
                    &ctx.table,
                    &ctx.rib,
                    &gate,
                    ctx.driver.as_ref(),
                    "all sources re-pushed",
                )
                .await;
        }
    } else {
        drop(guard);
        if !deltas.is_empty() {
            info!(table = %ctx.table, changed = deltas.len(), "applying bgp route deltas to kernel");
            apply_deltas(
                &ctx.table,
                &ctx.rib,
                &ctx.kernel,
                &gate,
                ctx.driver.as_ref(),
                deltas,
                "failed to apply bgp route deltas to kernel",
            )
            .await;
        }
    }
    sr_changed(ctx, &gate, false).await;
}

/// Applies one batch of OSPF-pushed route updates to the shared `Rib` — the
/// OSPF analogue of `apply_bgp_route_update` above, identical shape (`Full`
/// goes through the driver's full `apply`, `Add`/`Remove` recompute only the
/// touched prefix's winner and `apply_delta` just that), since the two
/// writers only ever touch disjoint `RouteSource` candidates.
async fn apply_ospf_route_update(ctx: &Context, owner: &IgpOwner, updates: Vec<OspfRouteUpdate>) {
    apply_igp_update(ctx, owner, updates.into_iter().map(ospf_update).collect()).await;
}

/// One IGP push update, already turned into `Rib` candidates with their SPF cost.
pub(crate) enum IgpUpdate {
    Full(Vec<(RibEntry, u32)>),
    Add(RibEntry, u32),
    Remove(IpNet),
    /// A `FullPart`: staged before dispatch, so nothing to do here.
    Part,
}

fn ospf_update(u: OspfRouteUpdate) -> IgpUpdate {
    match u {
        OspfRouteUpdate::Full(r) => IgpUpdate::Full(
            r.into_iter()
                .map(|r| {
                    let m = r.metric;
                    (ospf_entry(r), m)
                })
                .collect(),
        ),
        OspfRouteUpdate::FullPart(_) => IgpUpdate::Part,
        OspfRouteUpdate::Add(r) => {
            let m = r.metric;
            IgpUpdate::Add(ospf_entry(r), m)
        }
        OspfRouteUpdate::Remove(p) => IgpUpdate::Remove(p),
    }
}

fn isis_update(u: IsisRouteUpdate) -> IgpUpdate {
    match u {
        IsisRouteUpdate::Full(r) => IgpUpdate::Full(
            r.into_iter()
                .map(|r| {
                    let m = r.metric;
                    (isis_entry(r), m)
                })
                .collect(),
        ),
        IsisRouteUpdate::FullPart(_) => IgpUpdate::Part,
        IsisRouteUpdate::Add(r) => {
            let m = r.metric;
            IgpUpdate::Add(isis_entry(r), m)
        }
        IsisRouteUpdate::Remove(p) => IgpUpdate::Remove(p),
    }
}

/// Applies one batch of pushed IGP updates (OSPF or IS-IS, by `owner`).
pub(crate) async fn apply_igp_update(ctx: &Context, owner: &IgpOwner, updates: Vec<IgpUpdate>) {
    let label = match owner.source() {
        RouteSource::Isis => "isis",
        RouteSource::Leak => "leak",
        RouteSource::Dhcp => "dhcp",
        _ => "ospf",
    };
    let gate = ctx.kernel.lock().await;
    // The resync (redistribution) waits for the gate held until we return.
    ctx.kernel.mark_igp_pushed();
    let mut guard = ctx.rib.write().await;
    let mut deltas: HashMap<IpNet, Option<RibEntry>> = HashMap::new();
    let mut full_replace = false;

    for update in updates {
        match update {
            IgpUpdate::Full(routes) => {
                guard.replace_igp(owner, routes);
                full_replace = true;
            }
            IgpUpdate::Part => {}
            IgpUpdate::Add(entry, metric) => {
                let prefix = entry.prefix;
                match guard.upsert_igp_and_diff(owner, entry, metric) {
                    BestPathChange::Unchanged => {}
                    BestPathChange::Installed(e) => {
                        deltas.insert(prefix, Some(e));
                    }
                    BestPathChange::Removed => {
                        deltas.insert(prefix, None);
                    }
                }
            }
            IgpUpdate::Remove(prefix) => match guard.remove_igp_and_diff(owner, &prefix) {
                BestPathChange::Unchanged => {}
                BestPathChange::Installed(e) => {
                    deltas.insert(prefix, Some(e));
                }
                BestPathChange::Removed => {
                    deltas.insert(prefix, None);
                }
            },
        }
    }

    // A static recursing through an OSPF route follows its path (#1527).
    deltas.extend(guard.reresolve());

    if full_replace {
        let routes = guard.best_routes_for_kernel();
        drop(guard);
        info!(table = %ctx.table, prefixes = routes.len(), "applying {label}-pushed routes to kernel");
        if let Err(e) = ctx.driver.apply(&ctx.table, &routes).await {
            error!(table = %ctx.table, error = %e, evt = "rib-kernel-apply-failed", "failed to apply {label}-pushed routes to kernel");
            ctx.kernel.mark_dirty();
        }
        // The same e2e clock as `reconcile::apply_to_kernel` (#2035).
        nos_log_client::emit_keyed(
            "rib-kernel-applied",
            format!("table={} routes={}", ctx.table, routes.len()),
        );
        if ctx.kernel.source_done(&gate, &Pending::Igp(owner.clone())) {
            ctx.kernel
                .release_hold(
                    &ctx.table,
                    &ctx.rib,
                    &gate,
                    ctx.driver.as_ref(),
                    "all sources re-pushed",
                )
                .await;
        }
    } else {
        drop(guard);
        if !deltas.is_empty() {
            info!(table = %ctx.table, changed = deltas.len(), "applying {label} route deltas to kernel");
            apply_deltas(
                &ctx.table,
                &ctx.rib,
                &ctx.kernel,
                &gate,
                ctx.driver.as_ref(),
                deltas,
                &format!("failed to apply {label} route deltas to kernel"),
            )
            .await;
        }
    }
    sr_changed(ctx, &gate, false).await;
}

/// The only `apply_delta` caller here (#1891): every producer's per-prefix
/// deltas pass `Rib::filter_kernel_deltas` first (a prefix whose link is down
/// or whose winner is `Connected` never reaches the kernel, as in a full
/// apply), then the driver; a failure marks the gate dirty. The caller holds
/// the gate, under which alone `connected_down` changes (`resync`).
pub(crate) async fn apply_deltas(
    table: &str,
    rib: &RwLock<Rib>,
    kernel: &KernelGate,
    _gate: &GateGuard<'_>,
    driver: &dyn RibDriver,
    mut deltas: HashMap<IpNet, Option<RibEntry>>,
    failed: &str,
) {
    let held = rib.read().await.filter_kernel_deltas(&mut deltas);
    for prefix in held {
        info!(table = %table, %prefix, evt = "route-held-back-link-down", "route held back: connected link down");
    }
    if let Err(e) = driver.apply_delta(table, &deltas).await {
        error!(table = %table, error = %e, evt = "rib-kernel-apply-failed", "{failed}");
        kernel.mark_dirty();
    }
    if !deltas.is_empty() {
        kernel.changed(deltas.into_keys().collect());
    }
}

/// A pushed BGP route as a `Rib` candidate: an RFC 7999 blackhole (`discard`)
/// has no next hop and no backup — see `RibEntry::is_discard`.
fn bgp_entry(r: BgpRoute) -> RibEntry {
    let mut colors: std::collections::BTreeMap<std::net::IpAddr, Vec<nos_proto::SrColor>> =
        std::collections::BTreeMap::new();
    // Two paths to one next hop share one resolution: their colours merge.
    for (hop, c) in r.next_hops.iter().zip(r.next_hop_colors) {
        if !c.is_empty() {
            let of = colors.entry(*hop).or_default();
            of.extend(c);
            of.sort_unstable();
            of.dedup();
        }
    }
    RibEntry {
        prefix: r.prefix,
        next_hops: if r.discard {
            Vec::new()
        } else {
            // RFC 8277 (#1819): the label stack to push toward each hop;
            // #1783: its UCMP weight.
            let labels = r.next_hop_labels;
            let weights = r.next_hop_weights;
            r.next_hops
                .into_iter()
                .enumerate()
                .map(|(i, h)| {
                    let mut hop: nos_proto::NextHop = (h, None).into();
                    hop.labels = labels.get(i).cloned().unwrap_or_default();
                    hop.weight = weights.get(i).copied();
                    hop
                })
                .collect()
        },
        source: RouteSource::Bgp,
        backup: r.backup_next_hop.filter(|_| !r.discard),
        backup_interface_id: None,
        backup_tunnel: false,
        backup_labels: Vec::new(),
        via: Vec::new(),
        colors,
        distance: None,
        tag: r.tag,
        // #1742: the device of each link-local gateway (unnumbered peers).
        interfaces: r.interfaces,
        class: Some(if r.ibgp {
            RouteClass::Ibgp
        } else {
            RouteClass::Ebgp
        }),
    }
}

/// A pushed OSPF route as a `Rib` candidate: a discard route is one with no
/// next hop (and so no backup) — see `RibEntry::is_discard`.
fn ospf_entry(r: OspfRoute) -> RibEntry {
    RibEntry {
        prefix: r.prefix,
        next_hops: if r.discard {
            Vec::new()
        } else {
            let labels = r.next_hop_labels;
            r.next_hops
                .into_iter()
                .enumerate()
                .map(|(i, h)| {
                    let mut hop: nos_proto::NextHop = h.into();
                    hop.labels = labels.get(i).cloned().unwrap_or_default();
                    hop
                })
                .collect()
        },
        source: RouteSource::Ospf,
        backup: r.backup_next_hop.or(r.backup_tunnel).filter(|_| !r.discard),
        backup_interface_id: r.backup_interface_id,
        backup_tunnel: r.backup_next_hop.is_none() && r.backup_tunnel.is_some() && !r.discard,
        // TI-LFA (#1811): the repair stack, only toward a plain next-hop backup.
        backup_labels: if r.backup_next_hop.is_some() && !r.discard {
            r.backup_next_hop_labels
        } else {
            Vec::new()
        },
        distance: None,
        tag: r.tag,
        interfaces: std::collections::BTreeMap::new(),
        class: Some(match r.class {
            None | Some(RoutePathClass::IntraArea) => RouteClass::OspfIntra,
            Some(RoutePathClass::InterArea) => RouteClass::OspfInter,
            Some(RoutePathClass::External1 | RoutePathClass::External2) => RouteClass::OspfExternal,
        }),
        via: Vec::new(),
        colors: std::collections::BTreeMap::new(),
    }
}

/// A pushed IS-IS route as a `Rib` candidate (kernel protocol 200 like every
/// NOS route). No discard routes: IS-IS has no area ranges.
fn isis_entry(r: nos_proto::IsisRoute) -> RibEntry {
    let labels = r.next_hop_labels;
    RibEntry {
        prefix: r.prefix,
        next_hops: r
            .next_hops
            .into_iter()
            .enumerate()
            .map(|(i, h)| {
                let mut hop: nos_proto::NextHop = h.into();
                hop.labels = labels.get(i).cloned().unwrap_or_default();
                hop
            })
            .collect(),
        source: RouteSource::Isis,
        backup: r.backup_next_hop.or(r.backup_tunnel),
        backup_interface_id: r.backup_interface_id,
        backup_tunnel: r.backup_next_hop.is_none() && r.backup_tunnel.is_some(),
        backup_labels: if r.backup_next_hop.is_some() {
            r.backup_next_hop_labels
        } else {
            Vec::new()
        },
        distance: None,
        tag: r.tag,
        interfaces: std::collections::BTreeMap::new(),
        class: Some(RouteClass::Isis),
        via: Vec::new(),
        colors: std::collections::BTreeMap::new(),
    }
}

/// `PushDhcpRoutes`: no answer.
async fn apply_dhcp_routes(ctx: &Context, req: RibRequest) -> Option<RibEvent> {
    let RibRequest::PushDhcpRoutes {
        interface,
        device,
        routes,
    } = req
    else {
        return None;
    };
    let routes: Vec<RibEntry> = routes.iter().map(|r| dhcp_entry(r, &device)).collect();
    let owner = IgpOwner::dhcp(interface);
    // Repeated every 30 s: a table that has them already is not written.
    if !ctx.rib.read().await.igp_is(&owner, &routes) {
        let full = IgpUpdate::Full(routes.into_iter().map(|r| (r, 0)).collect());
        apply_igp_update(ctx, &owner, vec![full]).await;
    }
    None
}

/// A route of a DHCP lease (#2068): it leaves over the device of the lease.
fn dhcp_entry(r: &nos_proto::DhcpRoute, device: &str) -> RibEntry {
    let gateway = std::net::IpAddr::V4(r.gateway);
    RibEntry {
        prefix: IpNet::V4(r.prefix.trunc()),
        next_hops: vec![(gateway, None).into()],
        source: RouteSource::Dhcp,
        backup: None,
        backup_interface_id: None,
        backup_tunnel: false,
        backup_labels: Vec::new(),
        distance: r.distance,
        tag: None,
        interfaces: [(gateway, device.to_string())].into(),
        class: None,
        via: Vec::new(),
        colors: std::collections::BTreeMap::new(),
    }
}

/// What `to_prefix_routes` needs beyond the `Rib`.
struct Render<'a> {
    /// The driver's record holds this winner (#1896,
    /// `RibDriver::installed_check`).
    installed: &'a (dyn Fn(&RibEntry) -> bool + Send + Sync),
    /// Kernel interface name for an ifindex.
    ifname: &'a dyn Fn(u32) -> Option<String>,
}

#[cfg(test)]
fn plain() -> Render<'static> {
    Render {
        installed: &|_| true,
        ifname: &|_| None,
    }
}

fn to_prefix_routes(
    prefix: nos_proto::IpNet,
    candidates: &[RibEntry],
    rib: &Rib,
    render: &Render<'_>,
) -> PrefixRoutes {
    let (evpn, vpn_info) = (&rib.evpn, &rib.vpn_info);
    PrefixRoutes {
        prefix,
        candidates: candidates
            .iter()
            .enumerate()
            .map(|(i, e)| RouteEntry {
                sr_policy: match e.source {
                    RouteSource::Bgp => rib.sr_policies_of(e),
                    RouteSource::Vpn => rib.vpn_sr.get(&prefix).cloned().unwrap_or_default(),
                    _ => Vec::new(),
                },
                leaked_from: (e.source == RouteSource::Leak)
                    .then(|| rib.leaked_from.get(&prefix).cloned())
                    .flatten(),
                metric: rib.metric(&prefix, e.source),
                preference: rib.preference(e),
                age_secs: rib.age_secs(&prefix, e.source),
                interfaces: e
                    .next_hops
                    .iter()
                    .map(|h| {
                        h.interface_id
                            .and_then(render.ifname)
                            .or_else(|| rib.iface_for_gateway(h.gateway).map(String::from))
                    })
                    .collect(),
                // Candidates arrive best first: the first is the kernel winner
                // (`best_routes_for_kernel`), except a `Connected` one; the
                // driver's record says whether it really went in (#1896).
                installed: i == 0
                    && rib.goes_to_kernel(&prefix, e)
                    && !rib.is_unresolved(&prefix, e)
                    && rib.kernel_entry(e).is_some_and(|k| (render.installed)(&k)),
                gateways: e.next_hops.iter().map(|h| h.gateway).collect(),
                source: to_source_kind(e.source),
                backup: e.backup,
                discard: e.is_discard(),
                // A BGP discard is an RFC 7999 blackhole, a static one an
                // operator blackhole; an OSPF ABR's is neither.
                blackhole: e.is_discard()
                    && matches!(e.source, RouteSource::Bgp | RouteSource::Static),
                tag: e.tag,
                evpn: evpn_info(e, evpn),
                backup_tunnel: e.backup_tunnel,
                backup_labels: e.backup_labels.clone(),
                mpls_labels: e
                    .next_hops
                    .iter()
                    .map(|h| {
                        if h.srv6_sid().is_some() {
                            Vec::new()
                        } else {
                            h.labels.clone()
                        }
                    })
                    .collect(),
                weights: if e.next_hops.iter().any(|h| h.weight.is_some()) {
                    e.next_hops.iter().map(|h| h.weight.unwrap_or(1)).collect()
                } else {
                    Vec::new()
                },
                vpn: if e.source == RouteSource::Vpn {
                    vpn_info.get(&prefix).cloned().unwrap_or_default()
                } else {
                    Vec::new()
                },
            })
            .collect(),
    }
}

/// `show route`'s view of an `Evpn` candidate: its VTEP, that PE's Router's
/// MAC and the L3 VNI.
fn evpn_info(e: &RibEntry, evpn: &EvpnState) -> Option<EvpnRouteInfo> {
    let vtep = e.next_hops.first()?.gateway;
    (e.source == RouteSource::Evpn).then(|| EvpnRouteInfo {
        vtep,
        router_mac: evpn
            .remotes
            .get(&vtep)
            .map_or_default(nos_proto::evpn_id::format_mac),
        vni: evpn.local.as_ref().map_or(0, |l| l.vni),
    })
}

pub(crate) fn to_source_kind(source: RouteSource) -> RouteSourceKind {
    match source {
        RouteSource::Static => RouteSourceKind::Static,
        RouteSource::Bgp => RouteSourceKind::Bgp,
        RouteSource::Ospf => RouteSourceKind::Ospf,
        RouteSource::Connected => RouteSourceKind::Connected,
        RouteSource::Evpn => RouteSourceKind::Evpn,
        RouteSource::Vpn => RouteSourceKind::Vpn,
        RouteSource::Isis => RouteSourceKind::Isis,
        RouteSource::Leak => RouteSourceKind::Leak,
        RouteSource::Dhcp => RouteSourceKind::Dhcp,
    }
}

#[cfg(test)]
mod authz_tests {
    use super::*;

    fn br(p: &str, tag: Option<u32>) -> nos_proto::BestRoute {
        nos_proto::BestRoute {
            prefix: p.parse().unwrap(),
            tag,
        }
    }

    /// #1762: only another `nos-ribd` may subscribe; the first frames are a
    /// snapshot (one empty closing frame for an empty table), then only
    /// what changed (a new tag is an upsert, a gone prefix a remove).
    #[test]
    fn best_frames_snapshot_then_deltas() {
        assert!(allowed(Role::Ribd, &RibRequest::SubscribeBest));
        assert!(!allowed(Role::User, &RibRequest::SubscribeBest));
        let snap = best_frames(None, &[]);
        assert!(
            matches!(&snap[..], [RibEvent::BestSnapshot { routes, last: true }] if routes.is_empty())
        );
        let now = [br("10.1.0.0/24", None), br("10.2.0.0/24", Some(3))];
        let snap = best_frames(None, &now);
        assert!(
            matches!(&snap[..], [RibEvent::BestSnapshot { routes, last: true }] if routes.len() == 2)
        );
        let sent: HashMap<IpNet, Option<u32>> = now.iter().map(|r| (r.prefix, r.tag)).collect();
        assert!(best_frames(Some(&sent), &now).is_empty());
        let next = [br("10.2.0.0/24", Some(4)), br("10.3.0.0/24", None)];
        let d = best_frames(Some(&sent), &next);
        assert_eq!(d.len(), 2);
        assert!(
            matches!(&d[0], RibEvent::BestDelta { upserts, removes } if upserts.len() == 2 && removes.is_empty())
        );
        assert!(
            matches!(&d[1], RibEvent::BestDelta { upserts, removes } if upserts.is_empty() && removes == &vec!["10.1.0.0/24".parse::<IpNet>().unwrap()])
        );
        // A snapshot over the chunk size is several frames, the last closing.
        let many: Vec<_> = (0..=nos_proto::rib::BEST_CHUNK)
            .map(|i| nos_proto::BestRoute {
                prefix: IpNet::new(
                    std::net::IpAddr::from(u32::try_from(i).unwrap().to_be_bytes()),
                    32,
                )
                .unwrap(),
                tag: None,
            })
            .collect();
        let snap = best_frames(None, &many);
        assert!(matches!(
            &snap[..],
            [
                RibEvent::BestSnapshot { last: false, .. },
                RibEvent::BestSnapshot { last: true, .. }
            ]
        ));
    }

    /// A `Leak` candidate shows its source table.
    #[test]
    fn a_leaked_candidate_shows_its_source_table() {
        let mut rib = Rib::new();
        let e = RibEntry {
            prefix: "10.9.0.0/24".parse().unwrap(),
            next_hops: vec![("0.0.0.0".parse().unwrap(), None).into()],
            source: RouteSource::Leak,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: Some(200),
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: Some(RouteClass::Leak),
        };
        rib.replace_igp(&IgpOwner::leak("blue"), [(e.clone(), 0)]);
        let shown = to_prefix_routes(e.prefix, &[e], &rib, &plain());
        assert_eq!(shown.candidates[0].leaked_from.as_deref(), Some("blue"));
        assert_eq!(shown.candidates[0].source, RouteSourceKind::Leak);
    }

    #[test]
    fn a_discard_ospf_route_has_no_next_hop() {
        let route = OspfRoute {
            tag: None,
            class: None,
            prefix: "10.9.0.0/16".parse().unwrap(),
            next_hops: vec![("10.0.0.1".parse().unwrap(), None)],
            backup_next_hop: Some("10.0.0.2".parse().unwrap()),
            backup_interface_id: None,
            metric: 3,
            discard: true,
            backup_tunnel: None,
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        };
        let entry = ospf_entry(route.clone());
        assert!(entry.is_discard());
        assert_eq!(entry.backup, None);
        assert!(
            to_prefix_routes(entry.prefix, &[entry], &Rib::new(), &plain()).candidates[0].discard
        );
        assert!(!ospf_entry(OspfRoute {
            discard: false,
            ..route
        })
        .is_discard());
    }

    #[test]
    fn an_ospf_route_carries_its_labels_per_next_hop() {
        let entry = ospf_entry(OspfRoute {
            tag: None,
            class: None,
            prefix: "10.9.0.0/16".parse().unwrap(),
            next_hops: vec![
                ("10.0.0.1".parse().unwrap(), None),
                ("10.0.1.1".parse().unwrap(), None),
            ],
            backup_next_hop: None,
            backup_interface_id: None,
            metric: 3,
            discard: false,
            backup_tunnel: None,
            next_hop_labels: vec![vec![16001, 16002]],
            backup_next_hop_labels: Vec::new(),
        });
        assert_eq!(entry.next_hops[0].labels, vec![16001, 16002]);
        assert!(entry.next_hops[1].labels.is_empty(), "missing stack: plain");
    }

    /// #1819: `nos-bgpd`'s labels are stable per prefix, and its ILM set
    /// is its own owner beside an OSPF instance of the same name.
    #[tokio::test]
    async fn bgp_labels_and_ilm_set() {
        use nos_proto::rib::LabelKey;
        use nos_proto::IlmRoute;
        let driver = Arc::new(crate::NoopRibDriver::default());
        let ctx = Context {
            table: "rt1".into(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::new(KernelGate::default()),
            driver: driver.clone(),
        };
        let ask = |p: &str| RibRequest::AllocateBgpLabels {
            instance: "bgp-test-1819".into(),
            keys: vec![LabelKey::Prefix(p.parse().unwrap())],
        };
        let Some(RibEvent::BgpLabels(a)) = dispatch(&ctx, IgpFamily::Bgp, ask("10.0.0.0/8")).await
        else {
            panic!("no labels");
        };
        let Some(RibEvent::BgpLabels(b)) = dispatch(&ctx, IgpFamily::Bgp, ask("10.0.0.0/8")).await
        else {
            panic!("no labels");
        };
        assert_eq!(a, b);
        assert!(a[0].1 >= crate::driver::table_registry::BGP_LABEL_BASE);
        let push = |label| RibRequest::PushMplsRoutes {
            instance: "o1".into(),
            routes: vec![IlmRoute {
                label,
                hops: vec![],
                sid: None,
            }],
        };
        dispatch(&ctx, IgpFamily::Ospf, push(16001)).await;
        let hop = |gw: &str| nos_proto::NextHop {
            gateway: gw.parse().unwrap(),
            interface_id: None,
            labels: vec![1000],
            weight: None,
        };
        let entry = |label, gw: &str| IlmRoute {
            label,
            hops: vec![hop(gw)],
            sid: None,
        };
        let bgp = |guards| RibRequest::PushBgpMpls {
            instance: "o1".into(),
            prefixes: vec![entry(100_001, "fe80::1"), entry(16001, "fe80::1")],
            next_hops: vec![entry(100_002, "10.0.0.9")],
            guards,
            partial: false,
        };
        let guard = |peer: &str, interface_id| nos_proto::LabelGuard {
            peer: peer.parse().unwrap(),
            interface_id,
            labels: vec![100_001],
        };
        let guards = vec![guard("fe80::1", Some(4)), guard("10.0.0.9", None)];
        let answer = |e: Option<RibEvent>| match e {
            Some(RibEvent::BgpMpls { failed, unguarded }) => (failed, unguarded),
            _ => panic!("no answer"),
        };
        let (failed, unguarded) = answer(dispatch(&ctx, IgpFamily::Bgp, bgp(guards)).await);
        assert_eq!(failed, [100_002], "no route to its next hop");
        assert_eq!(unguarded, ["10.0.0.9".parse::<std::net::IpAddr>().unwrap()]);
        let labels: Vec<u32> = driver.ilm_routes("rt1").iter().map(|r| r.label).collect();
        assert_eq!(labels, [16001, 100_001], "two owners, the first claim wins");
        let on = driver.guards("rt1").unwrap();
        assert_eq!(
            on.keys().collect::<Vec<_>>(),
            [&crate::driver::GuardLink::Ifindex(4)]
        );
        // A route to the next hop: the entry follows without a new push.
        let leaf = |gw: &str| {
            OspfRouteUpdate::Add(nos_proto::OspfRoute {
                prefix: "10.0.0.9/32".parse().unwrap(),
                next_hops: vec![(gw.parse().unwrap(), Some(4))],
                next_hop_labels: vec![vec![16009]],
                metric: 1,
                backup_next_hop: None,
                backup_interface_id: None,
                discard: false,
                backup_tunnel: None,
                backup_next_hop_labels: vec![],
                class: Option::default(),
                tag: None,
            })
        };
        let push = RibRequest::PushOspfRoutes {
            instance: "o1".into(),
            updates: vec![leaf("10.0.0.2")],
        };
        dispatch(&ctx, IgpFamily::Ospf, push).await;
        let last = driver.ilm_routes("rt1").pop().unwrap();
        assert_eq!(
            (last.label, &last.hops[0].labels[..]),
            (100_002, &[16009, 1000][..])
        );
    }

    /// A restarted `nos-ribd` whose IGP has not pushed yet gives no verdict,
    /// and leaves a predecessor's guards alone before the push (#2072).
    #[tokio::test]
    async fn bgp_labels_have_no_verdict_under_the_startup_hold() {
        /// With the instances whose labels were released.
        #[derive(Default)]
        struct Found(crate::NoopRibDriver, std::sync::Mutex<Vec<String>>);
        #[async_trait::async_trait]
        impl RibDriver for Found {
            async fn apply(
                &self,
                t: &str,
                r: &HashMap<IpNet, RibEntry>,
            ) -> Result<(), crate::driver::DriverError> {
                self.0.apply(t, r).await
            }
            async fn apply_delta(
                &self,
                t: &str,
                c: &HashMap<IpNet, Option<RibEntry>>,
            ) -> Result<(), crate::driver::DriverError> {
                self.0.apply_delta(t, c).await
            }
            async fn teardown(&self, t: &str) -> Result<(), crate::driver::DriverError> {
                self.0.teardown(t).await
            }
            async fn vrf_name(&self, t: &str) -> Option<String> {
                self.0.vrf_name(t).await
            }
            async fn table_id(&self, t: &str) -> Option<u32> {
                self.0.table_id(t).await
            }
            async fn has_nos_routes(&self, _: &str) -> bool {
                true
            }
            async fn release_bgp_labels(
                &self,
                instance: &str,
                _: &std::collections::HashSet<u32>,
            ) -> Result<(), crate::driver::DriverError> {
                self.1.lock().unwrap().push(instance.into());
                Ok(())
            }
            async fn sync_guards(
                &self,
                t: &str,
                g: &std::collections::BTreeMap<
                    crate::driver::GuardLink,
                    std::collections::BTreeSet<u32>,
                >,
                add_only: bool,
            ) -> Result<(), (Vec<crate::driver::GuardLink>, crate::driver::DriverError)>
            {
                self.0.sync_guards(t, g, add_only).await
            }
        }
        let driver = Arc::new(Found::default());
        let ctx = Context {
            table: "rt1".into(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::new(KernelGate::default()),
            driver: driver.clone(),
        };
        ctx.kernel.start_hold("rt1", driver.as_ref()).await;
        // Half a table would tell bgpd its next hops are gone.
        let costs = dispatch(&ctx, IgpFamily::Bgp, RibRequest::IgpCosts).await;
        assert!(matches!(costs, Some(RibEvent::Error(_))), "{costs:?}");
        let resolve = RibRequest::ResolveNextHop { queries: vec![] };
        let hops = dispatch(&ctx, IgpFamily::Bgp, resolve).await;
        assert!(matches!(hops, Some(RibEvent::Error(_))), "{hops:?}");
        let igp = RibRequest::PushMplsRoutes {
            instance: "o1".into(),
            routes: vec![],
        };
        dispatch(&ctx, IgpFamily::Ospf, igp).await;
        assert_eq!(driver.0.guards("rt1"), None);
        // `nos-bgpd` restarted too: the kernel still has its labels.
        let count = dispatch(&ctx, IgpFamily::Bgp, RibRequest::BgpRouteCount).await;
        assert!(
            matches!(count, Some(RibEvent::BgpRouteCount(1))),
            "{count:?}"
        );
        // What the predecessor left on a link.
        let link = crate::driver::GuardLink::Ifindex(4);
        let left = std::collections::BTreeMap::from([(link, [100_007].into())]);
        driver
            .0
            .sync_guards("rt1", &left, false)
            .await
            .expect("noop");
        let push = |next_hops, partial| RibRequest::PushBgpMpls {
            instance: "b1".into(),
            prefixes: vec![],
            next_hops,
            guards: vec![],
            partial,
        };
        let lost = nos_proto::IlmRoute {
            label: 100_000,
            hops: vec![nos_proto::NextHop {
                gateway: "10.0.0.9".parse().unwrap(),
                interface_id: None,
                labels: vec![1000],
                weight: None,
            }],
            sid: None,
        };
        let got = dispatch(&ctx, IgpFamily::Bgp, push(vec![lost.clone()], true)).await;
        assert!(matches!(got, Some(RibEvent::Error(_))));
        // The IGP is back: a verdict, though the full set is still to come.
        let igp = Pending::Igp(IgpOwner::new(false, "o1"));
        let gate = ctx.kernel.lock().await;
        let wait = std::collections::HashSet::from([igp.clone(), Pending::BgpMpls]);
        assert!(!ctx.kernel.arm_hold(&gate, &wait, driver.as_ref(), "rt1"));
        assert!(!ctx.kernel.source_done(&gate, &igp));
        drop(gate);
        let got = dispatch(&ctx, IgpFamily::Bgp, push(vec![lost], true)).await;
        assert!(
            matches!(&got, Some(RibEvent::BgpMpls { failed, .. }) if *failed == [100_000]),
            "{got:?}"
        );
        assert!(ctx.kernel.holding(), "a partial set does not end the hold");
        assert_eq!(driver.0.guards("rt1"), Some(left), "only added to");
        assert!(driver.1.lock().unwrap().is_empty(), "no label released");
        // The first resync, with its connected prefixes.
        ctx.rib
            .write()
            .await
            .replace_source(RouteSource::Connected, []);
        let got = dispatch(&ctx, IgpFamily::Bgp, push(vec![], false)).await;
        assert!(
            matches!(got, Some(RibEvent::BgpMpls { .. })),
            "nothing missing"
        );
        assert!(!ctx.kernel.holding());
        assert!(driver.0.guards("rt1").unwrap().is_empty());
        assert_eq!(*driver.1.lock().unwrap(), ["b1"]);
    }

    /// #2072: the attributes of a CE's route reach the export and the
    /// redistribution, and go with the route.
    #[tokio::test]
    async fn path_attributes_follow_the_route() {
        let ctx = Context {
            table: "rt1".into(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::new(KernelGate::default()),
            driver: Arc::new(crate::NoopRibDriver::default()),
        };
        let attrs = Box::new(nos_proto::VpnAttrs {
            med: Some(7),
            ..nos_proto::VpnAttrs::default()
        });
        let p: IpNet = "10.1.0.0/24".parse().unwrap();
        let bgp = |attrs| BgpRoute {
            attrs,
            next_hop_colors: vec![],
            prefix: p,
            next_hops: vec!["10.0.0.2".parse().unwrap()],
            next_hop_weights: vec![],
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: vec![],
            tag: None,
            ibgp: false,
            backup_next_hop: None,
            discard: false,
            metric: None,
        };
        let vpn = |attrs| VpnRoute {
            attrs,
            prefix: p,
            paths: vec![],
            backup: None,
            discard: false,
            sr_policy: vec![],
        };
        for u in [
            BgpRouteUpdate::Full(vec![bgp(Some(attrs.clone()))]),
            BgpRouteUpdate::Add(bgp(Some(attrs.clone()))),
        ] {
            dispatch(&ctx, IgpFamily::Bgp, RibRequest::PushBgpRoutes(vec![u])).await;
            assert_eq!(ctx.rib.read().await.bgp_attrs.get(&p), Some(&attrs));
        }
        for u in [
            VpnRouteUpdate::Full(vec![vpn(Some(attrs.clone()))]),
            VpnRouteUpdate::Add(vpn(Some(attrs.clone()))),
        ] {
            dispatch(&ctx, IgpFamily::Bgp, RibRequest::PushVpnRoutes(vec![u])).await;
            assert_eq!(ctx.rib.read().await.vpn_attrs.get(&p), Some(&attrs));
        }
        let plain = RibRequest::PushBgpRoutes(vec![BgpRouteUpdate::Add(bgp(None))]);
        dispatch(&ctx, IgpFamily::Bgp, plain).await;
        let plain = RibRequest::PushVpnRoutes(vec![VpnRouteUpdate::Add(vpn(None))]);
        dispatch(&ctx, IgpFamily::Bgp, plain).await;
        let g = ctx.rib.read().await;
        assert!(g.bgp_attrs.is_empty() && g.vpn_attrs.is_empty());
    }

    /// The ILM set reaches the driver merged, per owner, and a pushed
    /// set replaces the previous one (#1165).
    #[tokio::test]
    async fn pushed_ilm_sets_are_merged_and_replaced() {
        use nos_proto::IlmRoute;
        let driver = Arc::new(crate::NoopRibDriver::default());
        let ctx = Context {
            table: "rt1".into(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::new(KernelGate::default()),
            driver: driver.clone(),
        };
        let ilm = |label| IlmRoute {
            label,
            hops: vec![],
            sid: None,
        };
        let push = |instance: &str, labels: &[u32]| RibRequest::PushMplsRoutes {
            instance: instance.into(),
            routes: labels.iter().map(|&l| ilm(l)).collect(),
        };
        assert!(dispatch(&ctx, IgpFamily::Ospf, push("o1", &[16002, 16001]))
            .await
            .is_none());
        dispatch(&ctx, IgpFamily::Ospfv3, push("o1", &[16003, 16001])).await;
        let labels = |d: &crate::NoopRibDriver| {
            d.ilm_routes("rt1")
                .iter()
                .map(|r| r.label)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            labels(&driver),
            [16001, 16002, 16003],
            "v2 and v3 merge, first wins"
        );
        dispatch(&ctx, IgpFamily::Ospf, push("o1", &[])).await;
        assert_eq!(labels(&driver), [16001, 16003], "v2's set replaced by none");
        dispatch(&ctx, IgpFamily::Ospfv3, push("o1", &[])).await;
        assert_eq!(driver.ilm_routes("rt1").len(), 0);
        // A label the kernel would refuse leaves the driver's set alone.
        dispatch(&ctx, IgpFamily::Ospf, push("o1", &[3])).await;
        assert_eq!(driver.ilm_routes("rt1").len(), 0);
        // IS-IS owns its own set under the same instance name (#1968).
        dispatch(&ctx, IgpFamily::Ospf, push("o1", &[16001])).await;
        dispatch(&ctx, IgpFamily::Isis, push("o1", &[16001, 16004])).await;
        assert_eq!(labels(&driver), [16001, 16004], "first wins across IGPs");
        dispatch(&ctx, IgpFamily::Ospf, push("o1", &[])).await;
        assert_eq!(
            labels(&driver),
            [16001, 16004],
            "OSPF's withdraw keeps IS-IS's"
        );
        dispatch(&ctx, IgpFamily::Isis, push("o1", &[])).await;
        assert_eq!(driver.ilm_routes("rt1").len(), 0, "an empty push withdraws");
    }

    #[test]
    fn a_static_shows_its_tag_distance_and_blackhole() {
        let e = RibEntry {
            next_hops: Vec::new(),
            distance: Some(250),
            tag: Some(77),
            ..RibEntry {
                prefix: "10.9.0.0/24".parse().unwrap(),
                next_hops: Vec::new(),
                source: RouteSource::Static,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: std::collections::BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: std::collections::BTreeMap::new(),
                class: None,
            }
        };
        let c = &to_prefix_routes(e.prefix, &[e], &Rib::new(), &plain()).candidates[0];
        assert_eq!((c.tag, c.preference), (Some(77), 250));
        assert!(c.discard && c.blackhole);
    }

    #[test]
    fn a_remote_lfa_becomes_a_tunnel_backup() {
        let pq: std::net::IpAddr = "10.255.0.4".parse().unwrap();
        let entry = ospf_entry(OspfRoute {
            tag: None,
            class: None,
            prefix: "10.255.0.2/32".parse().unwrap(),
            next_hops: vec![("10.1.2.2".parse().unwrap(), None)],
            backup_next_hop: None,
            backup_interface_id: None,
            metric: 2,
            discard: false,
            backup_tunnel: Some(pq),
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        });
        assert_eq!((entry.backup, entry.backup_tunnel), (Some(pq), true));
        let shown = to_prefix_routes(entry.prefix, &[entry], &Rib::new(), &plain());
        assert!(shown.candidates[0].backup_tunnel);
    }

    /// `backup_tunnel` needs a tunnel target, no plain backup next hop and no
    /// discard: each condition alone must be enough to clear it (#364).
    #[test]
    fn a_tunnel_backup_needs_all_three_conditions() {
        let route = |backup_next_hop, backup_tunnel, discard| OspfRoute {
            tag: None,
            class: None,
            prefix: "10.255.0.2/32".parse().unwrap(),
            next_hops: vec![("10.1.2.2".parse().unwrap(), None)],
            backup_next_hop,
            backup_interface_id: None,
            metric: 2,
            discard,
            backup_tunnel,
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        };
        let ip: std::net::IpAddr = "10.255.0.4".parse().unwrap();
        assert!(ospf_entry(route(None, Some(ip), false)).backup_tunnel);
        assert!(!ospf_entry(route(None, None, false)).backup_tunnel);
        assert!(!ospf_entry(route(Some(ip), None, false)).backup_tunnel);
        assert!(!ospf_entry(route(Some(ip), Some(ip), false)).backup_tunnel);
        assert!(!ospf_entry(route(None, Some(ip), true)).backup_tunnel);
        // TI-LFA (#1811): the stack follows a next-hop backup only.
        let with_labels = |bn, tun, discard| {
            let mut r = route(bn, tun, discard);
            r.backup_next_hop_labels = vec![16004, 24043];
            ospf_entry(r).backup_labels
        };
        assert_eq!(with_labels(Some(ip), None, false), [16004, 24043]);
        assert_eq!(with_labels(None, Some(ip), false), [] as [u32; 0]);
        assert_eq!(with_labels(Some(ip), None, true), [] as [u32; 0]);
    }

    fn color(color: u32) -> nos_proto::SrColor {
        nos_proto::SrColor { color, co: 0 }
    }

    /// #1742/#1819: a pushed BGP route keeps the device of its link-local
    /// gateway and the label stack of each hop.
    #[test]
    fn a_bgp_route_keeps_its_interfaces_and_labels() {
        let ll: std::net::IpAddr = "fe80::2".parse().unwrap();
        let e = bgp_entry(BgpRoute {
            attrs: None,
            // Out of order, twice: sorted and merged per next hop.
            next_hop_colors: vec![vec![color(200), color(100), color(200)]],
            next_hop_weights: vec![1, 3],
            interfaces: [(ll, "eth1".to_string())].into(),
            next_hop_labels: vec![vec![3001]],
            tag: None,
            ibgp: false,
            prefix: "198.51.100.0/24".parse().unwrap(),
            next_hops: vec![ll, "10.0.0.2".parse().unwrap()],
            backup_next_hop: None,
            discard: false,
            metric: None,
        });
        assert_eq!(e.interfaces[&ll], "eth1");
        assert_eq!(e.colors, [(ll, vec![color(100), color(200)])].into());
        assert_eq!(e.next_hops[0].labels, vec![3001]);
        assert_eq!(e.next_hops[1].labels, [] as [u32; 0]);
        // #1783: each hop's UCMP weight, shown by `show route`.
        assert_eq!(
            (e.next_hops[0].weight, e.next_hops[1].weight),
            (Some(1), Some(3))
        );
        let mut rib = Rib::new();
        rib.upsert(e.clone());
        let shown = to_prefix_routes(e.prefix, &[e], &rib, &plain());
        assert_eq!(shown.candidates[0].weights, [1, 3]);
    }

    /// RFC 7999: a BGP discard has no hop or backup and is reported as a
    /// blackhole; an OSPF ABR discard is a plain discard.
    #[test]
    fn a_bgp_discard_is_a_blackhole_and_an_ospf_one_is_not() {
        let b = bgp_entry(BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            next_hop_colors: Vec::new(),
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: "198.51.100.7/32".parse().unwrap(),
            next_hops: vec![],
            backup_next_hop: Some("10.0.0.9".parse().unwrap()),
            discard: true,
            metric: None,
        });
        assert!(b.is_discard() && b.backup.is_none());
        let normal = bgp_entry(BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            next_hop_colors: Vec::new(),
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: "198.51.100.8/32".parse().unwrap(),
            next_hops: vec!["10.0.0.2".parse().unwrap()],
            backup_next_hop: None,
            discard: false,
            metric: None,
        });
        assert!(!normal.is_discard());
        let o = ospf_entry(OspfRoute {
            tag: None,
            class: None,
            prefix: "10.2.0.0/24".parse().unwrap(),
            next_hops: vec![],
            metric: 1,
            discard: true,
            backup_next_hop: None,
            backup_tunnel: None,
            backup_interface_id: None,
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        });
        let rib = Rib::new();
        let flags = |e: RibEntry| {
            let c = &to_prefix_routes(e.prefix, &[e], &rib, &plain()).candidates[0];
            (c.discard, c.blackhole)
        };
        assert_eq!(flags(b), (true, true));
        assert_eq!(flags(normal), (false, false));
        assert_eq!(flags(o), (true, false));
    }

    #[test]
    fn an_evpn_candidate_shows_its_router_mac_and_vni() {
        let vtep: std::net::IpAddr = "10.50.0.3".parse().unwrap();
        let entry = RibEntry {
            prefix: "10.2.0.0/24".parse().unwrap(),
            next_hops: vec![(vtep, None).into()],
            source: RouteSource::Evpn,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        };
        let evpn = EvpnState {
            remotes: [(vtep, [2, 0, 0, 0, 0, 3])].into(),
            ..EvpnState::default()
        };
        let mut rib = Rib::new();
        rib.evpn = evpn;
        let shown = to_prefix_routes(entry.prefix, &[entry], &rib, &plain());
        let info = shown.candidates[0].evpn.as_ref().unwrap();
        assert_eq!(shown.candidates[0].source, RouteSourceKind::Evpn);
        assert_eq!(
            (info.vtep, info.router_mac.as_str()),
            (vtep, "02:00:00:00:00:03")
        );
    }

    #[test]
    fn only_the_owning_daemon_family_may_push_routes() {
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &RibRequest::PushBgpRoutes(vec![])),
                role == Role::Bgpd
            );
            assert_eq!(
                allowed(
                    role,
                    &RibRequest::PushOspfRoutes {
                        instance: String::new(),
                        updates: vec![OspfRouteUpdate::FullPart(vec![])]
                    }
                ),
                matches!(role, Role::Ospfd | Role::Ospfv3d)
            );
            assert_eq!(
                allowed(
                    role,
                    &RibRequest::PushIsisRoutes {
                        instance: String::new(),
                        updates: vec![]
                    }
                ),
                role == Role::Isisd
            );
            assert_eq!(
                allowed(
                    role,
                    &RibRequest::PushMplsRoutes {
                        instance: String::new(),
                        routes: vec![]
                    }
                ),
                matches!(role, Role::Ospfd | Role::Ospfv3d | Role::Isisd)
            );
            assert_eq!(
                allowed(
                    role,
                    &RibRequest::AllocateBgpLabels {
                        instance: String::new(),
                        keys: vec![]
                    }
                ),
                role == Role::Bgpd
            );
            assert_eq!(
                allowed(
                    role,
                    &RibRequest::PushBgpMpls {
                        instance: String::new(),
                        prefixes: vec![],
                        next_hops: vec![],
                        guards: vec![],
                        partial: false,
                    }
                ),
                role == Role::Bgpd
            );
            assert_eq!(
                allowed(role, &RibRequest::PushEvpnRoutes(EvpnUpdate::Full(vec![]))),
                role == Role::Bgpd
            );
            assert_eq!(
                allowed(
                    role,
                    &RibRequest::PushSrPolicies {
                        more: false,
                        paths: vec![]
                    }
                ),
                role == Role::Bgpd
            );
            assert_eq!(
                allowed(role, &RibRequest::PushVpnRoutes(vec![])),
                role == Role::Bgpd
            );
        }
    }

    /// #2068: the routes of a lease lose to every other source, leave over the
    /// device of the lease, and a repeated push writes nothing.
    #[tokio::test]
    async fn dhcp_routes_are_the_last_choice_and_replace_each_other() {
        let ctx = Context {
            table: "rt1".into(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::new(KernelGate::default()),
            driver: Arc::new(crate::NoopRibDriver::default()),
        };
        let push = |gws: &[(&str, &str, Option<u8>)]| RibRequest::PushDhcpRoutes {
            interface: "eth1.100".into(),
            device: "eth1.100".into(),
            routes: gws
                .iter()
                .map(|(p, gw, distance)| nos_proto::DhcpRoute {
                    prefix: p.parse().unwrap(),
                    gateway: gw.parse().unwrap(),
                    distance: *distance,
                })
                .collect(),
        };
        let default: IpNet = "0.0.0.0/0".parse().unwrap();
        let two = [
            ("0.0.0.0/0", "10.0.0.1", None),
            ("192.0.2.9/24", "10.0.0.2", Some(5)),
        ];
        assert!(dispatch(&ctx, IgpFamily::Ospf, push(&two)).await.is_none());
        {
            let rib = ctx.rib.read().await;
            let e = rib.best_route(&default).unwrap();
            assert_eq!(to_source_kind(e.source), RouteSourceKind::Dhcp);
            assert_eq!(e.preference(crate::rib::Distances::default()), 254);
            assert_eq!(e.interfaces.values().next().unwrap(), "eth1.100");
            // Host bits are cut, the distance of the profile is its own.
            let other = rib.best_route(&"192.0.2.0/24".parse().unwrap()).unwrap();
            assert_eq!(other.distance, Some(5));
        }
        let before = ctx.rib.read().await.generation();
        dispatch(&ctx, IgpFamily::Ospf, push(&two)).await;
        assert_eq!(ctx.rib.read().await.generation(), before);
        for source in [RouteSource::Static, RouteSource::Ospf, RouteSource::Bgp] {
            let mut rib = ctx.rib.read().await.clone();
            let mut e = rib.best_route(&default).unwrap().clone();
            e.source = source;
            e.interfaces.clear();
            rib.insert(e);
            assert_eq!(rib.best_route(&default).unwrap().source, source);
        }
        dispatch(&ctx, IgpFamily::Ospf, push(&two[1..])).await;
        assert!(ctx.rib.read().await.best_route(&default).is_none());
        dispatch(&ctx, IgpFamily::Ospf, push(&[])).await;
        assert_eq!(ctx.rib.read().await.count_source(RouteSource::Dhcp), 0);
        for role in Role::ALL {
            assert_eq!(allowed(role, &push(&[])), role == Role::Dhcpcd, "{role:?}");
        }
    }

    fn isis_route(prefix: &str, metric: u32) -> nos_proto::IsisRoute {
        nos_proto::IsisRoute {
            prefix: prefix.parse().unwrap(),
            next_hops: vec![
                ("10.0.0.2".parse().unwrap(), Some(4)),
                ("fe80::2".parse().unwrap(), Some(5)),
            ],
            metric,
            level: nos_proto::IsisLevel::L2,
            external: false,
            up_down: false,
            tag: Some(7),
            next_hop_labels: vec![],
            backup_next_hop: None,
            backup_interface_id: None,
            backup_tunnel: None,
            backup_next_hop_labels: vec![],
        }
    }

    #[test]
    fn an_isis_route_becomes_an_isis_candidate_with_its_class() {
        let e = isis_entry(isis_route("10.9.0.0/24", 20));
        assert_eq!(e.source, RouteSource::Isis);
        assert_eq!(e.class, Some(RouteClass::Isis));
        assert_eq!(e.next_hops.len(), 2);
        assert_eq!(e.next_hops[0].interface_id, Some(4));
        assert_eq!(e.tag, Some(7));
        assert!(!e.backup_tunnel && e.backup.is_none());
        assert_eq!(to_source_kind(RouteSource::Isis), RouteSourceKind::Isis);
    }

    #[test]
    fn pushing_roles_key_their_owner_family() {
        assert_eq!(push_family(Role::Ospfd), IgpFamily::Ospf);
        assert_eq!(push_family(Role::Ospfv3d), IgpFamily::Ospfv3);
        assert_eq!(push_family(Role::Isisd), IgpFamily::Isis);
        assert_eq!(push_family(Role::Bgpd), IgpFamily::Bgp);
    }

    /// An SR repair tunnel's labels ride the backup next hop; they are part of
    /// the entry, so a label-only change is a changed winner (#1968).
    #[test]
    fn an_isis_backup_carries_its_label_stack() {
        let backup: std::net::IpAddr = "10.0.0.3".parse().unwrap();
        let mut r = isis_route("10.9.0.0/24", 20);
        r.next_hop_labels = vec![vec![16009], vec![]];
        r.backup_next_hop = Some(backup);
        r.backup_interface_id = Some(6);
        r.backup_next_hop_labels = vec![16004, 16009];
        let e = isis_entry(r.clone());
        assert_eq!(e.next_hops[0].labels, [16009], "primary labels kept");
        assert_eq!(
            (e.backup, e.backup_interface_id, e.backup_tunnel),
            (Some(backup), Some(6), false)
        );
        assert_eq!(e.backup_labels, [16004, 16009]);
        r.backup_next_hop_labels = vec![16005, 16009];
        assert_ne!(isis_entry(r.clone()), e, "a label change re-installs");
        // Labels without a backup next hop (a tunnel backup) are dropped.
        r.backup_next_hop = None;
        r.backup_tunnel = Some(backup);
        let t = isis_entry(r);
        assert!(t.backup_tunnel && t.backup_labels.is_empty());
        assert_eq!(t.backup, Some(backup));
    }

    #[test]
    fn isis_updates_map_to_igp_updates() {
        use nos_proto::IsisRouteUpdate as U;
        let full = isis_update(U::Full(vec![isis_route("10.9.0.0/24", 20)]));
        assert!(matches!(full, IgpUpdate::Full(v) if v.len() == 1 && v[0].1 == 20));
        assert!(matches!(isis_update(U::FullPart(vec![])), IgpUpdate::Part));
        assert!(matches!(
            isis_update(U::Add(isis_route("10.9.0.0/24", 9))),
            IgpUpdate::Add(_, 9)
        ));
        assert!(matches!(
            isis_update(U::Remove("10.9.0.0/24".parse().unwrap())),
            IgpUpdate::Remove(_)
        ));
    }

    #[test]
    fn a_chunked_isis_full_is_staged_per_instance_until_the_closing_full() {
        use nos_proto::IsisRouteUpdate as U;
        let mut st = FullStaging::default();
        let part = |i: &str, r: Vec<nos_proto::IsisRoute>| RibRequest::PushIsisRoutes {
            instance: i.into(),
            updates: vec![U::FullPart(r)],
        };
        assert!(st
            .absorb("rt", part("a", vec![isis_route("10.1.0.0/24", 1)]))
            .is_some_and(
                |r| matches!(r, RibRequest::PushIsisRoutes { updates, .. } if updates.is_empty())
            ));
        let closing = RibRequest::PushIsisRoutes {
            instance: "a".into(),
            updates: vec![U::Full(vec![isis_route("10.2.0.0/24", 1)])],
        };
        let Some(RibRequest::PushIsisRoutes { updates, .. }) = st.absorb("rt", closing) else {
            panic!("no push");
        };
        assert!(matches!(&updates[0], U::Full(r) if r.len() == 2));
    }

    #[test]
    fn next_hop_resolution_is_for_bgpd_and_readers_only() {
        for role in Role::ALL {
            let expected = matches!(role, Role::User | Role::Restd | Role::Bgpd);
            let req = RibRequest::ResolveNextHop { queries: vec![] };
            assert_eq!(allowed(role, &req), expected, "{role:?}");
        }
    }

    /// Every kernel write fails.
    struct FailingDriver;

    #[async_trait::async_trait]
    impl RibDriver for FailingDriver {
        async fn apply(
            &self,
            _: &str,
            _: &HashMap<IpNet, RibEntry>,
        ) -> Result<(), crate::driver::DriverError> {
            Err(crate::driver::DriverError::Other("boom".into()))
        }
        async fn apply_delta(
            &self,
            _: &str,
            _: &HashMap<IpNet, Option<RibEntry>>,
        ) -> Result<(), crate::driver::DriverError> {
            Err(crate::driver::DriverError::Other("boom".into()))
        }
        async fn teardown(&self, _: &str) -> Result<(), crate::driver::DriverError> {
            Ok(())
        }
        async fn vrf_name(&self, _: &str) -> Option<String> {
            None
        }
        async fn table_id(&self, _: &str) -> Option<u32> {
            None
        }
    }

    /// #653: a failed full apply or delta, from any producer, marks the gate dirty.
    #[tokio::test]
    async fn a_failed_kernel_write_marks_the_gate_dirty() {
        let ctx = Context {
            table: "t".to_string(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::default(),
            driver: Arc::new(FailingDriver),
        };
        let dirty = |ctx: &Context| ctx.kernel.take_dirty_for_test();
        let d = FailingDriver;
        assert!(d.teardown("t").await.is_ok());
        assert_eq!((d.vrf_name("t").await, d.table_id("t").await), (None, None));
        let r = |p: &str| BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            next_hop_colors: Vec::new(),
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: p.parse().unwrap(),
            next_hops: vec!["10.0.0.2".parse().unwrap()],
            backup_next_hop: None,
            discard: false,
            metric: None,
        };
        apply_bgp_route_update(&ctx, vec![BgpRouteUpdate::Add(r("10.1.0.0/24"))]).await;
        assert!(dirty(&ctx));
        apply_bgp_route_update(&ctx, vec![BgpRouteUpdate::Full(vec![])]).await;
        assert!(dirty(&ctx));
        let o = OspfRoute {
            tag: None,
            class: None,
            prefix: "10.2.0.0/24".parse().unwrap(),
            next_hops: vec![],
            metric: 1,
            discard: true,
            backup_next_hop: None,
            backup_tunnel: None,
            backup_interface_id: None,
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        };
        apply_ospf_route_update(
            &ctx,
            &IgpOwner::new(false, "o1"),
            vec![OspfRouteUpdate::Add(o)],
        )
        .await;
        assert!(dirty(&ctx));
        apply_ospf_route_update(
            &ctx,
            &IgpOwner::new(false, "o1"),
            vec![OspfRouteUpdate::Full(vec![])],
        )
        .await;
        assert!(dirty(&ctx));
        apply_vpn_route_update(&ctx, vec![VpnRouteUpdate::Add(vpn_route("10.3.0.0/24", 1))]).await;
        assert!(dirty(&ctx));
        apply_vpn_route_update(&ctx, vec![VpnRouteUpdate::Full(vec![])]).await;
        assert!(dirty(&ctx));
    }

    /// Records whether `keep_stale` was on at each full apply.
    #[derive(Default)]
    struct HoldProbe {
        keep: std::sync::atomic::AtomicBool,
        applies: std::sync::Mutex<Vec<bool>>,
        deltas: std::sync::Mutex<Vec<HashMap<IpNet, Option<RibEntry>>>>,
    }

    #[async_trait::async_trait]
    impl RibDriver for HoldProbe {
        async fn apply(
            &self,
            _: &str,
            _: &HashMap<IpNet, RibEntry>,
        ) -> Result<(), crate::driver::DriverError> {
            let on = self.keep.load(std::sync::atomic::Ordering::SeqCst);
            self.applies.lock().unwrap().push(on);
            Ok(())
        }
        fn keep_stale(&self, on: bool) {
            self.keep.store(on, std::sync::atomic::Ordering::SeqCst);
        }
        async fn apply_delta(
            &self,
            _: &str,
            d: &HashMap<IpNet, Option<RibEntry>>,
        ) -> Result<(), crate::driver::DriverError> {
            self.deltas.lock().unwrap().push(d.clone());
            Ok(())
        }
        async fn teardown(&self, _: &str) -> Result<(), crate::driver::DriverError> {
            Ok(())
        }
        async fn vrf_name(&self, _: &str) -> Option<String> {
            None
        }
        async fn table_id(&self, _: &str) -> Option<u32> {
            None
        }
    }

    /// A driver whose record lacks one prefix (#1896).
    struct Lacks(IpNet);

    #[async_trait::async_trait]
    impl RibDriver for Lacks {
        async fn apply(
            &self,
            _: &str,
            _: &HashMap<IpNet, RibEntry>,
        ) -> Result<(), crate::driver::DriverError> {
            Ok(())
        }
        async fn apply_delta(
            &self,
            _: &str,
            _: &HashMap<IpNet, Option<RibEntry>>,
        ) -> Result<(), crate::driver::DriverError> {
            Ok(())
        }
        fn installed_check(&self, _: &str) -> crate::driver::InstalledCheck<'_> {
            Box::new(|e| e.prefix != self.0)
        }
        async fn teardown(&self, _: &str) -> Result<(), crate::driver::DriverError> {
            Ok(())
        }
        async fn vrf_name(&self, _: &str) -> Option<String> {
            None
        }
        async fn table_id(&self, _: &str) -> Option<u32> {
            None
        }
    }

    /// #1896: `installed` follows the driver's record, per prefix, in both
    /// queries, and a query never waits for the kernel gate.
    #[tokio::test]
    async fn installed_follows_the_driver_record_without_the_gate() {
        let skipped: IpNet = "10.71.0.0/24".parse().unwrap();
        let ctx = Context {
            table: "t".to_string(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::default(),
            driver: Arc::new(Lacks(skipped)),
        };
        for p in ["10.70.0.0/24", "10.71.0.0/24"] {
            ctx.rib.write().await.insert(RibEntry {
                prefix: p.parse().unwrap(),
                next_hops: vec![("10.0.0.2".parse().unwrap(), None).into()],
                source: RouteSource::Static,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: std::collections::BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: std::collections::BTreeMap::new(),
                class: None,
            });
        }
        // A kernel write in progress holds the gate; queries do not wait.
        let _gate = ctx.kernel.lock().await;
        let page = RibRequest::GetRoutesPage {
            after: None,
            limit: 0,
            filter: RouteFilter::default(),
        };
        let Some(RibEvent::RoutesPage { routes, .. }) = dispatch(&ctx, IgpFamily::Ospf, page).await
        else {
            panic!("no page");
        };
        let shown: Vec<_> = routes
            .iter()
            .map(|r| (r.prefix, r.candidates[0].installed))
            .collect();
        assert_eq!(
            shown,
            [("10.70.0.0/24".parse().unwrap(), true), (skipped, false)]
        );
        let lookup = RibRequest::Lookup {
            addr: "10.71.0.1".parse().unwrap(),
        };
        let Some(RibEvent::Match(m)) = dispatch(&ctx, IgpFamily::Ospf, lookup).await else {
            panic!("no match");
        };
        assert!(!m.candidates[0].installed);
        // `noop` keeps every winner installed.
        let noop = crate::driver::NoopRibDriver::default();
        let check = noop.installed_check("t");
        assert!(check(&ctx.rib.read().await.best_routes()[&skipped]));
    }

    /// #1891: with a prefix's link down, no producer's delta installs it,
    /// and `show route` does not mark its winner installed.
    #[tokio::test]
    async fn no_push_installs_a_prefix_whose_link_is_down() {
        let p: IpNet = "10.61.1.0/24".parse().unwrap();
        let fresh = || async {
            let probe = Arc::new(HoldProbe::default());
            let ctx = Context {
                table: "t".to_string(),
                rib: Arc::new(RwLock::new(Rib::new())),
                kernel: Arc::default(),
                driver: probe.clone(),
            };
            ctx.rib.write().await.connected_down.insert(p);
            (probe, ctx)
        };
        // Each push changed the prefix's winner, yet reached the kernel only
        // as a removal.
        let held = |probe: &HoldProbe| {
            let d = probe.deltas.lock().unwrap().clone();
            d.len() == 1 && d[0].get(&p) == Some(&None)
        };
        let (probe, ctx) = fresh().await;
        let bgp = BgpRoute {
            attrs: None,
            next_hop_weights: Vec::new(),
            next_hop_colors: Vec::new(),
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: Vec::new(),
            tag: None,
            ibgp: false,
            prefix: p,
            next_hops: vec!["10.0.0.2".parse().unwrap()],
            backup_next_hop: None,
            discard: false,
            metric: None,
        };
        apply_bgp_route_update(&ctx, vec![BgpRouteUpdate::Add(bgp)]).await;
        assert!(held(&probe), "bgp");
        {
            let rib = ctx.rib.read().await;
            let (_, c) = rib.lookup(p.addr()).unwrap();
            assert!(!to_prefix_routes(p, &c, &rib, &plain()).candidates[0].installed);
        }
        let ospf = |prefix: IpNet, hop: &str| OspfRoute {
            tag: None,
            class: None,
            prefix,
            next_hops: vec![(hop.parse().unwrap(), None)],
            metric: 1,
            discard: false,
            backup_next_hop: None,
            backup_tunnel: None,
            backup_interface_id: None,
            next_hop_labels: Vec::new(),
            backup_next_hop_labels: Vec::new(),
        };
        for v3 in [false, true] {
            let (probe, ctx) = fresh().await;
            let add = OspfRouteUpdate::Add(ospf(p, "10.0.0.3"));
            apply_ospf_route_update(&ctx, &IgpOwner::new(v3, "o"), vec![add]).await;
            assert!(held(&probe), "ospf v3={v3}");
        }
        let (probe, ctx) = fresh().await;
        apply_vpn_route_update(
            &ctx,
            vec![VpnRouteUpdate::Add(vpn_route("10.61.1.0/24", 1))],
        )
        .await;
        assert!(held(&probe), "vpn");

        // A recursive static whose cover an OSPF push brings: its
        // re-resolution is held too.
        let (probe, ctx) = fresh().await;
        ctx.rib.write().await.replace_source(
            RouteSource::Static,
            [RibEntry {
                prefix: p,
                next_hops: vec![("10.62.0.9".parse().unwrap(), None).into()],
                source: RouteSource::Static,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: std::collections::BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: std::collections::BTreeMap::new(),
                class: None,
            }],
        );
        let _ = ctx.rib.write().await.reresolve();
        let cover = OspfRouteUpdate::Add(ospf("10.62.0.0/24".parse().unwrap(), "10.0.0.4"));
        apply_ospf_route_update(&ctx, &IgpOwner::new(false, "o"), vec![cover]).await;
        let d = probe.deltas.lock().unwrap().clone();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].get(&p), Some(&None), "recursive static: {d:?}");
    }

    /// #1894: a BGP `Full` that beats the first resync is applied with the
    /// startup hold on (it removes only its own routes) and releases nothing.
    #[tokio::test]
    async fn a_full_before_the_first_resync_is_applied_under_the_hold() {
        let probe = Arc::new(HoldProbe::default());
        let ctx = Context {
            table: "t".to_string(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::default(),
            driver: probe.clone(),
        };
        ctx.kernel.start_hold("t", probe.as_ref()).await;
        let full = RibRequest::PushBgpRoutes(vec![BgpRouteUpdate::Full(vec![])]);
        assert!(dispatch(&ctx, IgpFamily::Ospf, full).await.is_none());
        assert_eq!(*probe.applies.lock().unwrap(), [true], "one apply, hold on");
        assert!(
            probe.keep.load(std::sync::atomic::Ordering::SeqCst),
            "not released"
        );
    }

    fn vpn_path(rd: &str, label: u32) -> nos_proto::VpnPath {
        nos_proto::VpnPath {
            srv6_sid: None,
            pe_next_hop: "192.0.2.3".parse().unwrap(),
            rd: rd.to_string(),
            hop: nos_proto::NextHop {
                gateway: "10.0.0.3".parse().unwrap(),
                interface_id: None,
                labels: vec![label],
                weight: None,
            },
        }
    }

    fn vpn_route(prefix: &str, label: u32) -> VpnRoute {
        VpnRoute {
            attrs: None,
            prefix: prefix.parse().unwrap(),
            paths: vec![vpn_path("65001:1", label)],
            backup: None,
            discard: false,
            sr_policy: Vec::new(),
        }
    }

    /// #2059: the backup of a steered VPN route is its second slot, and one
    /// without a path is a blackhole.
    #[test]
    fn a_vpn_route_carries_its_backup_or_is_dropped() {
        let mut r = vpn_route("10.1.0.0/24", 100);
        r.backup = Some(nos_proto::NextHop {
            gateway: "10.0.0.9".parse().unwrap(),
            interface_id: Some(4),
            labels: vec![16004, 100],
            weight: None,
        });
        let e = vpn_entry(&r);
        assert_eq!(e.backup, r.backup.as_ref().map(|b| b.gateway));
        assert_eq!(e.backup_interface_id, Some(4));
        assert_eq!(e.backup_labels, [16004, 100]);
        r.discard = true;
        r.paths.clear();
        let e = vpn_entry(&r);
        assert!(e.is_discard() && e.backup.is_none());
    }

    /// #2059: a pushed ILM set moves the routes of a policy first, then the
    /// binding SID; the policy is shown and named on the route.
    #[tokio::test]
    async fn an_ilm_push_steers_and_shows_the_policy() {
        use nos_proto::schema::{SrCandidatePath, SrPolicy, TableSegmentRouting};
        let driver = Arc::new(crate::driver::NoopRibDriver::default());
        let ctx = Context {
            table: "rt1".to_string(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::default(),
            driver: driver.clone(),
        };
        let d: std::net::IpAddr = "10.255.0.4".parse().unwrap();
        ctx.rib.write().await.set_sr_config(&TableSegmentRouting {
            policies: vec![SrPolicy {
                name: "GOLD".into(),
                color: 100,
                endpoint: Some(d),
                binding_sid: Some(15100),
                candidate_paths: vec![SrCandidatePath {
                    preference: 1,
                    algorithm: Some(128),
                    ..SrCandidatePath::default()
                }],
                ..SrPolicy::default()
            }],
            ..TableSegmentRouting::default()
        });
        let route = BgpRoute {
            attrs: None,
            next_hop_colors: vec![vec![color(100)]],
            prefix: "10.100.0.0/24".parse().unwrap(),
            next_hops: vec![d],
            next_hop_weights: vec![],
            interfaces: std::collections::BTreeMap::new(),
            next_hop_labels: vec![],
            tag: None,
            ibgp: true,
            backup_next_hop: None,
            discard: false,
            metric: None,
        };
        let push = RibRequest::PushBgpRoutes(vec![BgpRouteUpdate::Full(vec![route])]);
        assert!(dispatch(&ctx, IgpFamily::Bgp, push).await.is_none());
        let mut changes = ctx.kernel.subscribe_changes();
        let ilm = RibRequest::PushMplsRoutes {
            instance: "o1".into(),
            routes: vec![nos_proto::IlmRoute {
                label: 16104,
                hops: vec![nos_proto::NextHop {
                    gateway: "10.0.2.3".parse().unwrap(),
                    interface_id: None,
                    labels: vec![16104],
                    weight: None,
                }],
                sid: Some(nos_proto::IlmSid {
                    prefix: d.into(),
                    algorithm: 128,
                    index: 104,
                    srgb: (16000, 8000),
                }),
            }],
        };
        assert!(dispatch(&ctx, IgpFamily::Ospf, ilm).await.is_none());
        assert_eq!(
            changes.try_recv().unwrap(),
            ["10.100.0.0/24".parse::<IpNet>().unwrap()]
        );
        assert!(changes.try_recv().unwrap().is_empty(), "the policies moved");
        let labels: Vec<u32> = driver.ilm_routes("rt1").iter().map(|r| r.label).collect();
        assert_eq!(labels, [15100, 16104]);
        assert!(allowed(Role::Restd, &RibRequest::GetSrPolicies));
        assert!(!allowed(Role::Bgpd, &RibRequest::GetSrPolicies));
        let Some(RibEvent::SrPolicies(p)) =
            dispatch(&ctx, IgpFamily::Ospf, RibRequest::GetSrPolicies).await
        else {
            panic!("no policies");
        };
        assert!(p.policies[0].up);
        let addr = "10.100.0.1".parse().unwrap();
        let Some(RibEvent::Match(m)) =
            dispatch(&ctx, IgpFamily::Ospf, RibRequest::Lookup { addr }).await
        else {
            panic!("no route");
        };
        assert_eq!(m.candidates[0].sr_policy, ["GOLD"]);

        // #2061: the paths `nos-bgpd` received, in two frames; the next set
        // replaces them.
        let frame = |more, discriminator| RibRequest::PushSrPolicies {
            more,
            paths: vec![nos_proto::BgpSrPath {
                color: 300,
                endpoint: d,
                discriminator,
                originator: (65000, "10.255.0.9".parse().unwrap()),
                preference: 100,
                binding_sid: None,
                binding_sid_only: false,
                drop_upon_invalid: false,
                name: None,
                segment_lists: vec![nos_proto::BgpSrList {
                    weight: 1,
                    segments: vec![nos_proto::BgpSrSegment {
                        sid: nos_proto::BgpSrSid::Label(16104),
                        verify: false,
                    }],
                }],
            }],
        };
        let mut staging = FullStaging::default();
        assert!(staging.absorb("rt1", frame(true, 1)).is_none());
        let set = staging.absorb("rt1", frame(false, 2)).unwrap();
        let none = RibRequest::PushSrPolicies {
            more: false,
            paths: vec![],
        };
        for (push, want) in [
            (set, vec!["65000/10.255.0.9/1", "65000/10.255.0.9/2"]),
            (none, vec![]),
        ] {
            assert!(dispatch(&ctx, IgpFamily::Bgp, push).await.is_none());
            let Some(RibEvent::SrPolicies(p)) =
                dispatch(&ctx, IgpFamily::Ospf, RibRequest::GetSrPolicies).await
            else {
                panic!("no policies");
            };
            let mut held: Vec<_> = p
                .policies
                .iter()
                .filter(|p| p.color == 300)
                .flat_map(|p| {
                    p.candidate_paths
                        .iter()
                        .filter_map(|c| c.originator.clone())
                })
                .collect();
            held.sort_unstable();
            assert_eq!(held, want);
        }
    }

    /// #594: the same PE under two RDs with different labels is two next
    /// hops of one candidate, each with its own labels, PE and RD.
    #[test]
    fn a_multi_path_vpn_route_keeps_one_hop_per_path() {
        let r = VpnRoute {
            attrs: None,
            prefix: "10.1.0.0/24".parse().unwrap(),
            paths: vec![vpn_path("65001:1", 100), vpn_path("65001:2", 200)],
            backup: None,
            discard: false,
            sr_policy: Vec::new(),
        };
        let e = vpn_entry(&r);
        let labels: Vec<_> = e.next_hops.iter().map(|h| h.labels.clone()).collect();
        assert_eq!(labels, vec![vec![100], vec![200]]);
        assert_eq!(e.next_hops[0].gateway, e.next_hops[1].gateway);
        let mut rib = Rib::new();
        rib.vpn_info.insert(r.prefix, vpn_info(&r));
        let shown = &to_prefix_routes(r.prefix, &[e], &rib, &plain()).candidates[0];
        assert_eq!(shown.mpls_labels, labels);
        let rds: Vec<_> = shown.vpn.iter().map(|v| v.rd.as_str()).collect();
        assert_eq!(rds, ["65001:1", "65001:2"]);
    }

    #[tokio::test]
    async fn vpn_pushes_land_as_the_vpn_source_and_show_their_pe() {
        let ctx = Context {
            table: "red".to_string(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::default(),
            driver: Arc::new(crate::driver::NoopRibDriver::default()),
        };
        let a = vpn_route("10.1.0.0/24", 100);
        let b = vpn_route("10.2.0.0/24", 200);
        apply_vpn_route_update(&ctx, vec![VpnRouteUpdate::Full(vec![a.clone()])]).await;
        apply_vpn_route_update(
            &ctx,
            vec![VpnRouteUpdate::Add(b), VpnRouteUpdate::Remove(a.prefix)],
        )
        .await;
        // A delta that changes nothing in the kernel is a no-op.
        apply_vpn_route_update(&ctx, vec![VpnRouteUpdate::Remove(a.prefix)]).await;
        let Some(RibEvent::RoutesPage { routes, next: None }) = dispatch(
            &ctx,
            IgpFamily::Ospf,
            RibRequest::GetRoutesPage {
                after: None,
                limit: 0,
                filter: RouteFilter::default(),
            },
        )
        .await
        else {
            panic!("no routes");
        };
        assert_eq!(routes.len(), 1);
        let c = &routes[0].candidates[0];
        assert_eq!(
            (c.source, c.mpls_labels.clone()),
            (RouteSourceKind::Vpn, vec![vec![200]])
        );
        assert_eq!(c.vpn[0].rd, "65001:1");
        let Some(RibEvent::NextHops(hops)) = dispatch(
            &ctx,
            IgpFamily::Ospf,
            RibRequest::ResolveNextHop {
                queries: vec!["10.2.0.1".parse::<std::net::IpAddr>().unwrap().into()],
            },
        )
        .await
        else {
            panic!("no next hops");
        };
        // A Vpn route never resolves a next hop.
        assert_eq!(hops, vec![None]);
        ctx.rib.write().await.vpn_label = Some(1000);
        assert!(matches!(
            dispatch(&ctx, IgpFamily::Ospf, RibRequest::GetVpnLabel).await,
            Some(RibEvent::VpnLabel(Some(1000)))
        ));
    }

    #[test]
    fn route_attributes_are_rendered_per_candidate() {
        let mut rib = Rib::new();
        let p: IpNet = "10.5.0.0/24".parse().unwrap();
        let mk = |source, gw: &str, ifx| RibEntry {
            prefix: p,
            next_hops: vec![(gw.parse().unwrap(), ifx).into()],
            source,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        };
        rib.insert(mk(RouteSource::Bgp, "10.0.0.1", Some(7)));
        rib.insert(mk(RouteSource::Static, "10.0.0.2", None));
        rib.insert(mk(RouteSource::Connected, "10.5.0.1", None));
        rib.set_bgp_metric(p, Some(42));
        rib.connected_iface
            .insert("10.0.0.0/24".parse().unwrap(), "eth0.3".into());
        let name = |i: u32| (i == 7).then(|| "eth7".to_string());
        let show = |rib: &Rib, ok| {
            let r = Render {
                installed: &move |_: &RibEntry| ok,
                ifname: &name,
            };
            let (_, c) = rib
                .routes_page(None, 1, &RouteFilter::default())
                .0
                .remove(0);
            to_prefix_routes(p, &c, rib, &r).candidates
        };
        let c = show(&rib, true);
        // Best first: Connected, Static, Bgp.
        let src: Vec<_> = c.iter().map(|e| (e.preference, e.installed)).collect();
        assert_eq!(src, [(0, false), (1, false), (20, false)]);
        assert_eq!(c[2].metric, Some(42));
        assert_eq!(c[2].interfaces, [Some("eth7".to_string())]);
        assert_eq!(c[1].interfaces, [Some("eth0.3".to_string())]);

        // Without the Connected shadow, Static wins and only it is installed.
        rib.remove(&p, RouteSource::Connected);
        let c = show(&rib, true);
        assert_eq!(
            c.iter().map(|e| e.installed).collect::<Vec<_>>(),
            [true, false]
        );
        assert_eq!(rib.best_routes_for_kernel()[&p].source, RouteSource::Static);
        // Not in the driver record (#1896): not installed.
        assert!(show(&rib, false).iter().all(|e| !e.installed));
    }

    fn static_rib(n: u8) -> Rib {
        let mut rib = Rib::new();
        for i in 0..n {
            rib.insert(RibEntry {
                prefix: format!("10.0.{i}.0/24").parse().unwrap(),
                next_hops: vec![("10.9.9.9".parse().unwrap(), None).into()],
                source: RouteSource::Static,
                backup: None,
                backup_interface_id: None,
                backup_tunnel: false,
                backup_labels: Vec::new(),
                via: Vec::new(),
                colors: std::collections::BTreeMap::new(),
                distance: None,
                tag: None,
                interfaces: std::collections::BTreeMap::new(),
                class: None,
            });
        }
        rib
    }

    fn page_of(e: RibEvent) -> (Vec<String>, Option<String>) {
        let RibEvent::RoutesPage { routes, next } = e else {
            panic!("not a page");
        };
        (
            routes.iter().map(|r| r.prefix.to_string()).collect(),
            next.map(|n| n.to_string()),
        )
    }

    #[test]
    fn routes_pages_walk_the_table_by_cursor() {
        let rib = static_rib(5);
        let (p, next) = page_of(routes_page(
            &rib,
            &plain(),
            None,
            2,
            &RouteFilter::default(),
            usize::MAX,
        ));
        assert_eq!(
            (p.as_slice(), next.as_deref()),
            (
                &["10.0.0.0/24".into(), "10.0.1.0/24".into()][..],
                Some("10.0.1.0/24")
            )
        );
        let (p, next) = page_of(routes_page(
            &rib,
            &plain(),
            "10.0.1.0/24".parse().ok(),
            2,
            &RouteFilter::default(),
            usize::MAX,
        ));
        assert_eq!((p.len(), next.as_deref()), (2, Some("10.0.3.0/24")));
        // The last, short page ends the walk; limit 0 means the maximum.
        let (p, next) = page_of(routes_page(
            &rib,
            &plain(),
            "10.0.3.0/24".parse().ok(),
            0,
            &RouteFilter::default(),
            usize::MAX,
        ));
        assert_eq!((p, next), (vec!["10.0.4.0/24".to_string()], None));
    }

    #[test]
    fn a_byte_budget_cuts_a_page_but_always_advances() {
        let rib = static_rib(5);
        // A 1-byte budget still returns one prefix and a cursor.
        let (p, next) = page_of(routes_page(
            &rib,
            &plain(),
            None,
            100,
            &RouteFilter::default(),
            1,
        ));
        assert_eq!((p.len(), next.as_deref()), (1, Some("10.0.0.0/24")));
        let one = rib.routes_page(None, 1, &RouteFilter::default()).0;
        let len = to_prefix_routes(one[0].0, &one[0].1, &rib, &plain()).wire_len();
        let (p, next) = page_of(routes_page(
            &rib,
            &plain(),
            None,
            100,
            &RouteFilter::default(),
            len * 2,
        ));
        assert_eq!((p.len(), next.as_deref()), (2, Some("10.0.1.0/24")));
    }

    #[tokio::test]
    async fn the_removed_get_routes_answers_with_an_error() {
        let ctx = Context {
            table: "t".to_string(),
            rib: Arc::new(RwLock::new(Rib::new())),
            kernel: Arc::default(),
            driver: Arc::new(crate::driver::NoopRibDriver::default()),
        };
        assert!(matches!(
            dispatch(&ctx, IgpFamily::Ospf, RibRequest::GetRoutes).await,
            Some(RibEvent::Error(m)) if m.contains("GetRoutesPage")
        ));
    }

    #[test]
    fn route_queries_are_for_people_and_the_rest_api() {
        for role in Role::ALL {
            let expected = matches!(role, Role::User | Role::Restd);
            assert_eq!(allowed(role, &RibRequest::GetRoutes), expected, "{role:?}");
            let page = RibRequest::GetRoutesPage {
                after: None,
                limit: 1,
                filter: RouteFilter::default(),
            };
            assert_eq!(allowed(role, &page), expected, "{role:?}");
            assert_eq!(allowed(role, &RibRequest::GetSummary), expected, "{role:?}");
            assert_eq!(
                allowed(role, &RibRequest::GetVpnLabel),
                expected,
                "{role:?}"
            );
        }
        // The daemons that resolve a VRF (or a loopback VTEP) through this instance.
        for role in [
            Role::Interfaced,
            Role::Bgpd,
            Role::Ospfd,
            Role::Ospfv3d,
            Role::Ribd,
            Role::Fdbd,
            Role::Logd,
            Role::Bfdd,
            Role::Stampd,
            Role::Sshd,
            Role::Watchdog,
        ] {
            assert!(allowed(role, &RibRequest::GetVrfName), "{role:?}");
        }
        assert!(!allowed(Role::Sshd, &RibRequest::GetTableId));
        assert!(!allowed(Role::Watchdog, &RibRequest::GetTableId));
        assert!(!allowed(Role::Lacpd, &RibRequest::GetVrfName));
    }

    #[test]
    fn igp_costs_are_for_bgpd_and_readers_only() {
        for role in Role::ALL {
            let expected = matches!(role, Role::User | Role::Restd | Role::Bgpd);
            assert_eq!(allowed(role, &RibRequest::IgpCosts), expected, "{role:?}");
        }
    }

    #[test]
    fn evpn_irb_is_for_fdbd_only_and_none_before_the_router_mac() {
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &RibRequest::GetEvpnIrb),
                role == Role::Fdbd,
                "{role:?}"
            );
        }
        assert_eq!(EvpnState::default().irb(), None);
    }

    #[test]
    fn bgp_route_count_is_for_bgpd_only() {
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &RibRequest::BgpRouteCount),
                role == Role::Bgpd,
                "{role:?}"
            );
        }
    }
}
