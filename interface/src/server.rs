use std::path::Path;
use std::sync::Arc;

use futures::{Sink, SinkExt, Stream as FStream, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{
    BroadcastDomainStatus, ErrDisableSource, InterfaceEvent, InterfaceRequest, InterfaceStatus,
    IpcCodec, PortAggregateStatus, Role, SubinterfaceStatus,
};
use tokio::sync::{broadcast, RwLock};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, trace, warn};

use crate::driver::links::LinkEvent;
use crate::driver::{InterfaceDriver, LinkWatch};
use crate::state::{BroadcastDomainState, InterfaceState, Interfaces, PortAggregateState};

/// Bundles this instance's shared in-memory state (for the read-only query
/// kinds) and its driver (so a `PushLacpMembers` push can apply the newly
/// gated interfaces to the kernel immediately) — mirrors `nos-ribd`'s own
/// `Context`.
struct Context {
    interfaces: Arc<RwLock<Interfaces>>,
    driver: Arc<dyn InterfaceDriver>,
}

/// Binds `listen_socket` and spawns the IPC accept loop for interface
/// queries.
///
/// Returns a `JoinHandle` the caller must keep alive for the server to run.
pub fn start(
    listen_socket: &Path,
    interfaces: Arc<RwLock<Interfaces>>,
    driver: Arc<dyn InterfaceDriver>,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "interface IPC server listening");
    let ctx = Arc::new(Context { interfaces, driver });
    Ok(tokio::spawn(accept_loop(listener, ctx)))
}

/// Status queries: people, the REST API on their behalf, and the routing
/// daemons that resolve an interface's address (`nos-bgpd`'s `source-address`,
/// the OSPF daemons' link addressing, `nos-fdbd`'s VTEP address and bridge,
/// `nos-ribd`'s connected prefixes from every applied address — `GetInterfaces`
/// plus `GetBroadcastDomain` per SVI). The LACP member push rewrites kernel
/// bond membership, so it is `nos-lacpd`'s alone (and the micro-BFD Up set
/// push `nos-bfdd`'s alone, and the bridge-port state/flush writes `nos-stpd`'s,
/// which also gets the link stream for carrier events, as does `nos-acld`
/// for device existence, and `nos-ribd` to wake its connected-prefix resync, #1700). No wildcard arm: a new
/// request must be classified.
fn allowed(role: Role, req: &InterfaceRequest) -> bool {
    match req {
        // `nos-stpd` reads the err-disabled flag back on a restart (#697):
        // the two list queries only.
        InterfaceRequest::GetInterfaces | InterfaceRequest::GetPortAggregates => {
            matches!(
                role,
                Role::User
                    | Role::Restd
                    | Role::Bgpd
                    | Role::Ribd
                    | Role::Ospfd
                    | Role::Ospfv3d
                    | Role::Fdbd
                    | Role::Stpd
                    // Counter samples of the sampled interfaces (#1800).
                    | Role::Sflowd
            )
        }
        // A kernel dump per query: people and their REST daemon only.
        InterfaceRequest::GetMdb { .. }
        | InterfaceRequest::GetNeighbours { .. }
        | InterfaceRequest::ClearNeighbours { .. }
        | InterfaceRequest::GetFdb { .. }
        | InterfaceRequest::ClearFdb { .. } => matches!(role, Role::User | Role::Restd),
        InterfaceRequest::GetInterface { .. }
        | InterfaceRequest::GetBroadcastDomain { .. }
        | InterfaceRequest::GetPortAggregate { .. } => {
            matches!(
                role,
                Role::User
                    | Role::Restd
                    | Role::Bgpd
                    | Role::Ribd
                    | Role::Ospfd
                    | Role::Ospfv3d
                    | Role::Fdbd
                    | Role::Relayd
                    | Role::Isisd
                    // The bridge of a broadcast-domain vrrp-group (#1766).
                    | Role::Vrrpd
                    // The leased address after its restart (#2068).
                    | Role::Dhcpcd
                    | Role::Mrouted
            )
        }
        InterfaceRequest::PushLacpMembers(_)
        | InterfaceRequest::PushLacpConversations(_)
        | InterfaceRequest::PushLacpEsi(_) => role == Role::Lacpd,
        InterfaceRequest::PushBfdMembers(_) => role == Role::Bfdd,
        InterfaceRequest::PushVrrpActive(_) => role == Role::Vrrpd,
        InterfaceRequest::PushDhcpLease { .. } => role == Role::Dhcpcd,
        InterfaceRequest::PushMacsec(_) => role == Role::Macsecd,
        InterfaceRequest::GetMacsec { .. } => {
            matches!(role, Role::Macsecd | Role::User | Role::Restd)
        }
        InterfaceRequest::SubscribeLinks => {
            matches!(
                role,
                Role::Ospfd
                    | Role::Ospfv3d
                    | Role::Isisd
                    | Role::Stpd
                    | Role::Acld
                    | Role::Lacpd
                    | Role::Lldpd
                    | Role::Radvd
                    | Role::Udldd
                    | Role::Ribd
                    | Role::Vrrpd
                    // Unnumbered BGP peers end with their link (#1742).
                    | Role::Bgpd
                    // The ifindex of a sampled interface (#1800).
                    | Role::Sflowd
                    // The ifindex of a QoS interface (#1804).
                    | Role::Qosd
                    // A recreated macsec link kills the EAPOL socket (#1847).
                    | Role::Macsecd
                    // The links of the DHCP clients (#2068).
                    | Role::Dhcpcd
                    // gNMI ON_CHANGE of interface state (#1776).
                    | Role::Restd
            )
        }
        InterfaceRequest::SetStpPortStates(_) | InterfaceRequest::FlushFdb { .. } => {
            role == Role::Stpd
        }
        InterfaceRequest::SetErrDisabled { source, .. } => match source {
            ErrDisableSource::Stp => role == Role::Stpd,
            ErrDisableSource::Udld => role == Role::Udldd,
            // Mac is set by interfaced itself (never over IPC).
            ErrDisableSource::Mac => false,
            ErrDisableSource::Storm => role == Role::Acld,
        },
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
        Err(e) => debug!(error = %e, "interface IPC handshake refused"),
    }
}

async fn handle_connection(stream: Stream, role: Role, name: String, ctx: Arc<Context>) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<InterfaceRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<InterfaceEvent>::default());

    while let Some(msg) = reader.next().await {
        let event = match msg {
            Ok(req) if !allowed(role, &req) => {
                warn!(
                    role = role.as_str(), name = %name,
                    "interface request refused: this role may not send it"
                );
                break;
            }
            Ok(InterfaceRequest::SubscribeLinks) => {
                debug!(role = role.as_str(), name = %name, "link subscriber connected");
                stream_links(&mut reader, &mut writer, || ctx.driver.watch_links()).await;
                break;
            }
            Ok(req) => dispatch(&ctx, req).await,
            Err(e) => {
                warn!(error = %e, "interface IPC read error");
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

#[allow(clippy::too_many_lines, reason = "one arm per request")]
async fn dispatch(ctx: &Context, req: InterfaceRequest) -> Option<InterfaceEvent> {
    trace!(request = ?req, "serving interface query");
    match req {
        InterfaceRequest::GetInterfaces => {
            let all = ctx.interfaces.read().await.all();
            let mut out = Vec::with_capacity(all.len());
            for i in all {
                out.push(status_with_speed(ctx, i).await);
            }
            Some(InterfaceEvent::Interfaces(out))
        }
        InterfaceRequest::GetInterface { name } => {
            let iface = ctx.interfaces.read().await.get(&name).cloned();
            Some(match iface {
                Some(iface) => InterfaceEvent::Interface(status_with_speed(ctx, iface).await),
                None => InterfaceEvent::NotFound,
            })
        }
        InterfaceRequest::GetBroadcastDomain { name } => {
            let domain = ctx.interfaces.read().await.get_domain(&name).cloned();
            Some(match domain {
                Some(d) => {
                    let mut s = to_domain_status(d);
                    s.speed_mbps = sample_speed(ctx, s.bridge_name.as_deref()).await;
                    InterfaceEvent::BroadcastDomain(s)
                }
                None => InterfaceEvent::NotFound,
            })
        }
        InterfaceRequest::GetMdb { domain } => {
            let d = ctx.interfaces.read().await.get_domain(&domain).cloned();
            debug!(domain = %domain, "serving mdb query");
            Some(match d {
                Some(d) => InterfaceEvent::Mdb(mdb_view(ctx, &d).await),
                None => InterfaceEvent::NotFound,
            })
        }
        InterfaceRequest::GetNeighbours {
            family,
            routing_table,
            interface,
        } => Some(
            match neighbour_rows(ctx, family, routing_table, interface).await {
                Ok((rows, truncated)) => {
                    InterfaceEvent::Neighbours(nos_proto::NeighbourTable { rows, truncated })
                }
                Err(e) => {
                    warn!(error = %e, "neighbour dump failed");
                    InterfaceEvent::NotFound
                }
            },
        ),
        InterfaceRequest::ClearNeighbours {
            family,
            routing_table,
            interface,
            address,
        } => {
            let rows = neighbour_rows(ctx, family, routing_table, interface).await;
            let mut count = 0u32;
            for r in rows.map_or_default(|(r, _)| r) {
                // Static and EVPN entries are never cleared.
                if r.origin != nos_proto::NeighbourOrigin::Dynamic
                    || address.is_some_and(|a| a != r.address)
                {
                    continue;
                }
                match ctx.driver.delete_neighbour(&r.interface, r.address).await {
                    Ok(()) => count += 1,
                    Err(e) => {
                        warn!(interface = %r.interface, error = %e, "neighbour delete failed");
                    }
                }
            }
            info!(count, "cleared neighbours");
            Some(InterfaceEvent::Cleared { count })
        }
        InterfaceRequest::GetFdb { domain, mac } => {
            let d = ctx.interfaces.read().await.get_domain(&domain).cloned();
            Some(match d {
                Some(d) => {
                    let bridge = d.bridge_name.clone();
                    let entries = match &bridge {
                        Some(b) => ctx.driver.bridge_fdb(b).await.unwrap_or_else(|e| {
                            warn!(domain = %domain, error = %e, "fdb dump failed");
                            Vec::new()
                        }),
                        None => Vec::new(),
                    };
                    InterfaceEvent::Fdb(crate::driver::bridge_fdb::table(
                        &domain,
                        bridge.as_deref(),
                        &entries,
                        mac.as_deref(),
                    ))
                }
                None => InterfaceEvent::NotFound,
            })
        }
        InterfaceRequest::ClearFdb {
            domain,
            mac,
            interface,
        } => {
            let d = ctx.interfaces.read().await.get_domain(&domain).cloned();
            let Some(bridge) = d.and_then(|d| d.bridge_name) else {
                return Some(InterfaceEvent::NotFound);
            };
            let entries = ctx.driver.bridge_fdb(&bridge).await.unwrap_or_default();
            let mut count = 0u32;
            // Dynamic entries only: static, permanent and EVPN ones stay.
            for e in
                crate::driver::bridge_fdb::matching(&entries, mac.as_deref(), interface.as_deref())
                    .filter(|e| e.dynamic())
            {
                match ctx.driver.delete_bridge_fdb(&bridge, e).await {
                    Ok(()) => count += 1,
                    Err(err) => warn!(port = %e.port, error = %err, "fdb delete failed"),
                }
            }
            info!(domain = %domain, count, "cleared fdb entries");
            Some(InterfaceEvent::Cleared { count })
        }
        InterfaceRequest::GetPortAggregates => {
            let aggregates = ctx.interfaces.read().await.all_port_aggregates();
            let mut out = Vec::with_capacity(aggregates.len());
            for a in aggregates {
                out.push(status_with_steering(ctx, a).await);
            }
            Some(InterfaceEvent::PortAggregates(out))
        }
        InterfaceRequest::GetPortAggregate { name } => {
            let agg = ctx
                .interfaces
                .read()
                .await
                .get_port_aggregate(&name)
                .cloned();
            Some(match agg {
                Some(agg) => InterfaceEvent::PortAggregate(status_with_steering(ctx, agg).await),
                None => InterfaceEvent::NotFound,
            })
        }
        InterfaceRequest::PushLacpMembers(msg) => {
            apply_lacp_push(ctx, msg).await;
            None
        }
        InterfaceRequest::PushLacpConversations(msg) => {
            if msg
                .links
                .iter()
                .any(|l| l.mask.len() != nos_proto::interface::LACP_CONVERSATION_MASK_LEN)
            {
                warn!(aggregate = %msg.aggregate, "lacp conversations push has a malformed mask, dropped");
            } else {
                let aggregate = msg.aggregate.clone();
                ctx.interfaces.write().await.set_lacp_conversations(msg);
                steer(ctx, &aggregate).await;
            }
            None
        }
        InterfaceRequest::PushLacpEsi(msg) => {
            ctx.interfaces.write().await.set_lacp_esi(msg);
            None
        }
        InterfaceRequest::PushBfdMembers(msg) => {
            let updated = ctx
                .interfaces
                .write()
                .await
                .set_bfd_up_members(&msg.aggregate, msg.up_members);
            apply_pushed(ctx, updated).await;
            steer(ctx, &msg.aggregate).await;
            None
        }
        InterfaceRequest::SetStpPortStates(assignments) => {
            let writes = ctx
                .interfaces
                .write()
                .await
                .set_stp_port_states(assignments);
            for (port, state) in writes {
                if let Err(e) = ctx.driver.set_bridge_port_state(&port, state).await {
                    warn!(port = ?port, error = %e, "failed to set bridge port state");
                }
            }
            None
        }
        InterfaceRequest::SetErrDisabled {
            port,
            disabled,
            source,
        } => {
            let (iface, agg) = ctx
                .interfaces
                .write()
                .await
                .set_err_disabled(&port, disabled, source);
            info!(port = %port, disabled, "err-disabled changed");
            if let Some(i) = iface
                && let Err(e) = ctx.driver.apply(&i).await
            {
                warn!(interface = %port, error = %e, "failed to apply err-disabled");
            }
            if let Some(a) = agg
                && let Err(e) = ctx.driver.ensure_port_aggregate(&a).await
            {
                warn!(port_aggregate = %port, error = %e, "failed to apply err-disabled");
            }
            None
        }
        InterfaceRequest::FlushFdb { port, domain } => {
            let target = ctx.interfaces.read().await.bridge_port(&port, &domain);
            match target {
                Some(p) => {
                    if let Err(e) = ctx.driver.flush_bridge_port(&p).await {
                        warn!(port = ?p, error = %e, "failed to flush bridge port");
                    }
                }
                None => {
                    debug!(port = %port, domain = %domain, "flush for a port that is not a bridge member");
                }
            }
            None
        }
        InterfaceRequest::PushDhcpLease {
            interface,
            tag,
            leases,
        } => Some(apply_dhcp_push(ctx, &interface, tag, &leases).await),
        InterfaceRequest::PushVrrpActive(active) => {
            apply_vrrp_push(ctx, active).await;
            Some(InterfaceEvent::Applied)
        }
        InterfaceRequest::PushMacsec(state) => {
            debug!(interface = %state.interface, sas = state.sas.len(), "macsec state pushed");
            ctx.interfaces.write().await.set_macsec(state.clone());
            if let Err(e) = ctx.driver.apply_macsec(&state).await {
                warn!(interface = %state.interface, error = %e, "failed to apply the macsec associations");
            }
            Some(InterfaceEvent::Applied)
        }
        InterfaceRequest::GetMacsec { name } => Some(InterfaceEvent::Macsec(
            ctx.driver.macsec_kernel(&name).await,
        )),
        // Streaming: `handle_connection` owns the connection for it.
        InterfaceRequest::SubscribeLinks => None,
    }
}

/// Stores `nos-vrrpd`'s Active set and applies it at once (#1766).
async fn apply_vrrp_push(ctx: &Context, active: Vec<nos_proto::schema::VrrpRouterId>) {
    debug!(active = active.len(), "vrrp active set pushed");
    let specs = ctx.interfaces.write().await.set_vrrp_active(active);
    if let Err(e) = ctx.driver.apply_vrrp(&specs).await {
        warn!(error = %e, "failed to apply the vrrp active set");
    }
}

/// Replaces the leases of one subinterface and writes them to the kernel.
/// `NotFound` while the last resync has no `dhcp-client` there: the sender
/// tries again.
async fn apply_dhcp_push(
    ctx: &Context,
    interface: &str,
    tag: u16,
    leases: &[nos_proto::DhcpLeaseAddress],
) -> InterfaceEvent {
    let (iface, agg) = {
        let live = ctx.interfaces.read().await;
        let Some(slot) = live.dhcp(interface, tag) else {
            debug!(interface = %interface, tag, "dhcp lease for a subinterface without a client");
            return InterfaceEvent::NotFound;
        };
        slot.set(leases);
        (
            live.get(interface).cloned(),
            live.get_port_aggregate(interface).cloned(),
        )
    };
    debug!(interface = %interface, tag, leases = leases.len(), "dhcp lease pushed");
    if let Some(i) = iface {
        if let Err(e) = ctx.driver.apply(&i).await {
            warn!(interface = %interface, error = %e, "failed to apply the dhcp lease");
        }
    } else if let Some(a) = agg
        && let Err(e) = ctx.driver.ensure_port_aggregate(&a).await
    {
        warn!(port_aggregate = %interface, error = %e, "failed to apply the dhcp lease");
    }
    // An address the kernel ended by itself is a change too.
    ctx.driver.applied();
    InterfaceEvent::Applied
}

/// Serves one `SubscribeLinks`: the snapshot, then every change, until the
/// client writes anything (it must not) or closes, or a write fails. After a
/// lag it sends a fresh snapshot rather than leave a silent gap.
async fn stream_links<R, W>(reader: &mut R, writer: &mut W, watch: impl Fn() -> LinkWatch)
where
    R: FStream + Unpin,
    W: Sink<InterfaceEvent> + Unpin,
{
    let first = watch();
    let mut rx = first.rx;
    let snapshot = InterfaceEvent::LinkSnapshot {
        observed: first.observed,
        links: first.links,
    };
    if writer.send(snapshot).await.is_err() {
        return;
    }
    loop {
        let event = tokio::select! {
            ev = async {
                match rx.as_mut() {
                    Some(r) => Some(r.recv().await),
                    None => std::future::pending().await,
                }
            } => ev.expect("only Some arm completes"),
            _ = reader.next() => return,
        };
        let out = match event {
            Ok(LinkEvent::Added(l)) => InterfaceEvent::LinkAdded(l),
            Ok(LinkEvent::Changed(l)) => InterfaceEvent::LinkChanged(l),
            Ok(LinkEvent::Removed(name)) => InterfaceEvent::LinkRemoved { name },
            Ok(LinkEvent::Applied) => InterfaceEvent::Applied,
            Err(broadcast::error::RecvError::Lagged(n)) => {
                warn!(skipped = n, "link subscriber lagged, resending snapshot");
                let w = watch();
                rx = w.rx;
                InterfaceEvent::LinkSnapshot {
                    observed: w.observed,
                    links: w.links,
                }
            }
            Err(broadcast::error::RecvError::Closed) => {
                rx = None;
                continue;
            }
        };
        if writer.send(out).await.is_err() {
            return;
        }
    }
}

/// Applies one `nos-lacpd` push: replaces the aggregate's active-member set
/// and immediately re-`apply`s every affected interface, rather than
/// waiting for the periodic re-apply tick — mirrors `nos-ribd`'s
/// `apply_bgp_route_update`'s immediate-apply precedent.
async fn apply_lacp_push(ctx: &Context, msg: nos_proto::LacpAggregateMembers) {
    let updated = ctx
        .interfaces
        .write()
        .await
        .set_lacp_active_members(&msg.aggregate, msg.active_members);
    apply_pushed(ctx, updated).await;
    steer(ctx, &msg.aggregate).await;
}

async fn status_with_steering(ctx: &Context, agg: PortAggregateState) -> PortAggregateStatus {
    let steering = ctx.driver.steering_stats(&agg.name).await;
    let speed_mbps = sample_speed(ctx, agg.bond_name.as_deref()).await;
    let link = sample_oper(ctx, agg.bond_name.as_deref()).await;
    let bond = agg.bond_name.clone();
    let mut st = PortAggregateStatus {
        steering,
        speed_mbps,
        link,
        ..to_port_aggregate_status(agg)
    };
    fill_sub_links(ctx, bond.as_deref(), &mut st.subinterfaces).await;
    st
}

/// Brings the tc steering of `aggregate` in line with the current state (#895).
async fn steer(ctx: &Context, aggregate: &str) {
    let desired = ctx.interfaces.read().await.steering_state(aggregate);
    if let Err(e) = ctx.driver.apply_conversation_steering(&desired).await {
        warn!(port_aggregate = %aggregate, error = %e, "failed to apply conversation steering");
    }
}

async fn apply_pushed(ctx: &Context, updated: Vec<InterfaceState>) {
    for iface in updated {
        if let Err(e) = ctx.driver.apply(&iface).await {
            warn!(interface = %iface.name, error = %e, "failed to apply pushed enslavement");
        }
    }
}

/// Effective sub-link MTU: the override, else the parent's.
fn sub_status(s: crate::state::SubinterfaceState, parent_mtu: u32) -> SubinterfaceStatus {
    let leases = s.dhcp.map(|d| d.current(&s.addresses)).unwrap_or_default();
    let mut addresses = s.addresses;
    addresses.extend(leases.iter().map(|l| nos_proto::InterfaceAddress {
        address: l.address,
        label: None,
    }));
    SubinterfaceStatus {
        dhcp_leases: leases,
        tag: s.tag,
        addresses,
        routing_table: s.routing_table,
        mtu: s.mtu.unwrap_or(parent_mtu),
        link_local_address: s.link_local_address,
        link: None,
        shutdown: s.shutdown,
        description: s.description,
    }
}

/// Observed admin/oper state sampled now, like `sample_speed`.
async fn sample_oper(ctx: &Context, kernel_name: Option<&str>) -> Option<nos_proto::LinkOper> {
    let name = kernel_name?;
    let mut link = ctx.driver.link_oper(name).await?;
    // Counters are sampled per query, never kept in `LinkHub` (they would
    // make every packet a `LinkEvent::Changed`).
    link.counters = ctx.driver.link_counters(name).await;
    Some(link)
}

/// Fills each subinterface's `link` from its kernel device: `<base>.<tag>`,
/// or `base` itself for the untagged tag 0 (same naming as `build_subinterfaces`).
async fn fill_sub_links(ctx: &Context, base: Option<&str>, subs: &mut [SubinterfaceStatus]) {
    let Some(base) = base else { return };
    for s in subs {
        let dev = if s.tag == 0 {
            base.to_string()
        } else {
            format!("{base}.{}", s.tag)
        };
        s.link = sample_oper(ctx, Some(&dev)).await;
    }
}

/// Kernel link speed sampled now (it changes at runtime: renegotiation, bond
/// slaves up/down), so never cached in the state.
async fn sample_speed(ctx: &Context, kernel_name: Option<&str>) -> Option<u32> {
    ctx.driver.link_speed_mbps(kernel_name?).await
}

async fn status_with_speed(ctx: &Context, iface: InterfaceState) -> InterfaceStatus {
    let dev = ctx.driver.kernel_device(&iface.name).await;
    let speed_mbps = sample_speed(ctx, dev.as_deref()).await;
    let link = sample_oper(ctx, dev.as_deref()).await;
    let name = iface.name.clone();
    let mut st = InterfaceStatus {
        speed_mbps,
        link,
        ..to_status(iface)
    };
    fill_sub_links(ctx, Some(&name), &mut st.subinterfaces).await;
    st
}

fn to_status(iface: InterfaceState) -> InterfaceStatus {
    let mtu = iface.mtu.unwrap_or(crate::driver::DEFAULT_MTU);
    InterfaceStatus {
        name: iface.name,
        addresses: iface.addresses,
        routing_table: iface.routing_table,
        switching_profile: iface.switching_profile,
        port_aggregate: iface.port_aggregate,
        mtu,
        subinterfaces: iface
            .subinterfaces
            .into_iter()
            .map(|s| sub_status(s, mtu))
            .collect(),
        // A loopback interface's own flat L3 config has no live link-local
        // Hello exchange to source (see `InterfaceState`'s doc comment) —
        // never populated for this attach-point kind.
        link_local_address: None,
        err_disabled: iface.stp.err_disabled,
        err_disable_sources: iface.stp.err_sources,
        speed_mbps: None,
        link: None,
        shutdown: iface.shutdown,
        description: iface.description,
    }
}

/// A domain with snooping off, or no bridge yet, answers without a groups
/// list; a kernel read that fails does too (logged), never an error.
/// The filtered neighbour dump rows (`select`) and whether it was cut.
async fn neighbour_rows(
    ctx: &Context,
    family: nos_proto::NeighbourFamily,
    routing_table: Option<String>,
    interface: Option<String>,
) -> Result<(Vec<nos_proto::NeighbourEntry>, bool), crate::driver::DriverError> {
    let raw = ctx.driver.neighbours(family).await?;
    let tables = ctx.interfaces.read().await.kernel_tables();
    Ok(crate::driver::neighbours::select(
        raw,
        &tables,
        routing_table.as_deref(),
        interface.as_deref(),
    ))
}

async fn mdb_view(ctx: &Context, d: &BroadcastDomainState) -> nos_proto::MdbView {
    let snooping = d.igmp_snooping || d.mld_snooping;
    let Some(bridge) = d.bridge_name.as_deref().filter(|_| snooping) else {
        return nos_proto::MdbView {
            domain: d.name.clone(),
            bridge: d.bridge_name.clone(),
            snooping,
            router_ports: Vec::new(),
            groups: Vec::new(),
            truncated: false,
        };
    };
    let snapshot = ctx.driver.mdb(bridge).await.unwrap_or_else(|e| {
        warn!(domain = %d.name, error = %e, "mdb read failed");
        crate::driver::MdbSnapshot::default()
    });
    crate::driver::mdb::view(&d.name, bridge, snooping, &snapshot)
}

fn to_domain_status(domain: BroadcastDomainState) -> BroadcastDomainStatus {
    BroadcastDomainStatus {
        name: domain.name,
        addresses: domain.addresses,
        routing_table: domain.routing_table,
        bridge_name: domain.bridge_name,
        link_local_address: domain.link_local_address,
        mtu: domain.mtu,
        speed_mbps: None,
    }
}

fn to_port_aggregate_status(agg: PortAggregateState) -> PortAggregateStatus {
    let mtu = agg.mtu.unwrap_or(crate::driver::DEFAULT_MTU);
    PortAggregateStatus {
        name: agg.name,
        mode: agg.mode,
        switching_profile: agg.switching_profile,
        mtu,
        subinterfaces: agg
            .subinterfaces
            .into_iter()
            .map(|s| sub_status(s, mtu))
            .collect(),
        link_local_address: agg.link_local_address,
        bond_name: agg.bond_name,
        err_disabled: agg.stp.err_disabled,
        err_disable_sources: agg.stp.err_sources,
        steering: Vec::new(),
        speed_mbps: None,
        link: None,
        derived_esi: agg.derived_esi,
        shutdown: agg.shutdown,
        description: agg.description,
    }
}

#[cfg(test)]
mod mtu_tests {
    use super::*;
    use crate::state::SubinterfaceState;

    #[test]
    fn sub_status_mtu_is_override_else_parent() {
        let sub = |mtu| SubinterfaceState {
            dhcp: None,
            description: None,
            shutdown: false,
            l3: nos_proto::L3Settings::default(),
            tag: 100,
            addresses: Vec::new(),
            routing_table: None,
            mtu,
            link_local_address: None,
        };
        assert_eq!(sub_status(sub(None), 9000).mtu, 9000);
        assert_eq!(sub_status(sub(Some(1400)), 9000).mtu, 1400);
    }
}

#[cfg(test)]
mod kernel_device_tests {
    use super::*;
    use crate::state::build_from_config;
    use crate::state::tests::{cfg, interface, RecordingDriver};

    async fn status(driver: RecordingDriver) -> (InterfaceStatus, RecordingDriver) {
        let driver = Arc::new(driver);
        let interfaces = build_from_config(
            &cfg(vec![interface("loopback-rt1")]),
            &*driver,
            &Interfaces::new(),
        )
        .await;
        let ctx = Context {
            interfaces: Arc::new(RwLock::new(Interfaces::new())),
            driver: driver.clone(),
        };
        let st = status_with_speed(&ctx, interfaces.get("loopback-rt1").unwrap().clone()).await;
        drop(ctx);
        (st, Arc::into_inner(driver).unwrap())
    }

    #[tokio::test]
    async fn loopback_is_sampled_on_its_kernel_device() {
        let (st, d) = status(RecordingDriver::mapping("loopback-rt1", Some("lo100"))).await;
        assert!(st.link.unwrap().oper_up);
        assert_eq!(*d.oper_asked.lock().unwrap(), ["lo100"]);
    }

    #[tokio::test]
    async fn unresolved_table_id_leaves_link_unobserved() {
        let (st, d) = status(RecordingDriver::mapping("loopback-rt1", None)).await;
        assert!(st.link.is_none());
        assert!(d.oper_asked.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod authz_tests {
    use super::*;

    #[test]
    fn only_lacpd_may_push_esi() {
        let push = InterfaceRequest::PushLacpEsi(nos_proto::LacpAggregateEsi {
            aggregate: String::new(),
            esi: None,
        });
        for role in Role::ALL {
            assert_eq!(allowed(role, &push), role == Role::Lacpd, "{role:?}");
        }
    }

    #[test]
    fn only_lacpd_may_push_conversations() {
        let push = InterfaceRequest::PushLacpConversations(nos_proto::LacpAggregateConversations {
            aggregate: String::new(),
            links: Vec::new(),
            discard_wrong: false,
        });
        for role in Role::ALL {
            assert_eq!(allowed(role, &push), role == Role::Lacpd, "{role:?}");
        }
    }

    #[test]
    fn only_lacpd_may_rewrite_bond_membership() {
        let push = InterfaceRequest::PushLacpMembers(nos_proto::LacpAggregateMembers {
            aggregate: String::new(),
            active_members: Vec::new(),
        });
        for role in Role::ALL {
            assert_eq!(allowed(role, &push), role == Role::Lacpd, "{role:?} push");
            let query = matches!(
                role,
                Role::User
                    | Role::Restd
                    | Role::Bgpd
                    | Role::Ribd
                    | Role::Ospfd
                    | Role::Ospfv3d
                    | Role::Fdbd
            );
            assert_eq!(
                allowed(role, &InterfaceRequest::GetInterfaces),
                query || role == Role::Stpd || role == Role::Sflowd,
                "{role:?} query"
            );
            assert_eq!(
                allowed(role, &InterfaceRequest::GetPortAggregates),
                query || role == Role::Stpd || role == Role::Sflowd,
                "{role:?} aggregates query"
            );
            assert_eq!(
                allowed(
                    role,
                    &InterfaceRequest::GetInterface {
                        name: String::new()
                    }
                ),
                query
                    || matches!(
                        role,
                        Role::Relayd | Role::Isisd | Role::Vrrpd | Role::Mrouted | Role::Dhcpcd
                    ),
                "{role:?} single query"
            );
            assert_eq!(
                allowed(
                    role,
                    &InterfaceRequest::GetPortAggregate {
                        name: String::new()
                    }
                ),
                query
                    || matches!(
                        role,
                        Role::Relayd | Role::Isisd | Role::Vrrpd | Role::Mrouted | Role::Dhcpcd
                    ),
                "{role:?} single aggregate query"
            );
            assert_eq!(
                allowed(
                    role,
                    &InterfaceRequest::GetBroadcastDomain {
                        name: String::new()
                    }
                ),
                query
                    || matches!(
                        role,
                        Role::Relayd | Role::Isisd | Role::Vrrpd | Role::Mrouted | Role::Dhcpcd
                    ),
                "{role:?} domain query"
            );
        }
        // nos-ribd derives connected prefixes from both, and nothing else.
        assert!(allowed(Role::Ribd, &InterfaceRequest::GetInterfaces));
        assert!(!allowed(Role::Ribd, &push));
    }

    #[test]
    fn only_vrrpd_may_push_the_active_set() {
        let lease = InterfaceRequest::PushDhcpLease {
            interface: "eth1".into(),
            tag: 0,
            leases: Vec::new(),
        };
        for role in Role::ALL {
            assert_eq!(allowed(role, &lease), role == Role::Dhcpcd, "{role:?}");
        }
        let push = InterfaceRequest::PushVrrpActive(Vec::new());
        for role in Role::ALL {
            assert_eq!(allowed(role, &push), role == Role::Vrrpd, "{role:?}");
        }
    }

    #[test]
    fn only_macsecd_may_push_macsec_state() {
        let push = InterfaceRequest::PushMacsec(nos_proto::MacsecState {
            interface: String::new(),
            cipher: nos_proto::schema::MacsecCipher::default(),
            peers: Vec::new(),
            sas: Vec::new(),
        });
        let get = InterfaceRequest::GetMacsec {
            name: String::new(),
        };
        for role in Role::ALL {
            assert_eq!(allowed(role, &push), role == Role::Macsecd, "{role:?}");
            assert_eq!(
                allowed(role, &get),
                matches!(role, Role::Macsecd | Role::User | Role::Restd),
                "{role:?}"
            );
        }
    }

    #[test]
    fn only_bfdd_may_push_bfd_members() {
        let push = InterfaceRequest::PushBfdMembers(nos_proto::BfdAggregateMembers {
            aggregate: String::new(),
            up_members: Vec::new(),
        });
        for role in Role::ALL {
            assert_eq!(allowed(role, &push), role == Role::Bfdd, "{role:?}");
        }
    }

    #[test]
    fn only_the_link_following_daemons_may_subscribe_to_links() {
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &InterfaceRequest::SubscribeLinks),
                matches!(
                    role,
                    Role::Ospfd
                        | Role::Ospfv3d
                        | Role::Isisd
                        | Role::Stpd
                        | Role::Acld
                        | Role::Sflowd
                        | Role::Qosd
                        | Role::Macsecd
                        | Role::Lacpd
                        | Role::Lldpd
                        | Role::Radvd
                        | Role::Dhcpcd
                        | Role::Udldd
                        | Role::Ribd
                        | Role::Bgpd
                        | Role::Vrrpd
                        | Role::Restd
                ),
                "{role:?} subscribe"
            );
        }
    }

    #[test]
    fn only_stpd_may_write_bridge_port_state() {
        let set = InterfaceRequest::SetStpPortStates(Vec::new());
        let flush = InterfaceRequest::FlushFdb {
            port: String::new(),
            domain: String::new(),
        };
        let err = InterfaceRequest::SetErrDisabled {
            port: String::new(),
            disabled: true,
            source: ErrDisableSource::Stp,
        };
        let neigh = InterfaceRequest::GetNeighbours {
            family: nos_proto::NeighbourFamily::V4,
            routing_table: None,
            interface: None,
        };
        let clear = InterfaceRequest::ClearNeighbours {
            family: nos_proto::NeighbourFamily::V6,
            routing_table: None,
            interface: None,
            address: None,
        };
        for role in Role::ALL {
            let user = matches!(role, Role::User | Role::Restd);
            assert_eq!(allowed(role, &neigh), user, "{role:?} neighbours");
            assert_eq!(allowed(role, &clear), user, "{role:?} clear neighbours");
            let fdb = InterfaceRequest::GetFdb {
                domain: String::new(),
                mac: None,
            };
            let fdb_clear = InterfaceRequest::ClearFdb {
                domain: String::new(),
                mac: None,
                interface: None,
            };
            assert_eq!(allowed(role, &fdb), user, "{role:?} get fdb");
            assert_eq!(allowed(role, &fdb_clear), user, "{role:?} clear fdb");
            assert_eq!(allowed(role, &err), role == Role::Stpd, "{role:?} err");
            assert_eq!(allowed(role, &set), role == Role::Stpd, "{role:?} set");
            assert_eq!(allowed(role, &flush), role == Role::Stpd, "{role:?} flush");
        }
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use crate::driver::links::LinkHub;
    use futures::channel::mpsc;
    use nos_proto::LinkState;

    fn l(name: &str, up: bool) -> LinkState {
        LinkState {
            name: name.into(),
            ifindex: 1,
            admin_up: up,
            carrier: up,
            port_aggregate: None,
            mirror_session: None,
        }
    }

    type Req = Result<InterfaceRequest, std::io::Error>;

    #[tokio::test]
    async fn snapshot_then_changes_then_eof_ends() {
        let hub = Arc::new(LinkHub::new(16));
        hub.upsert(l("a", true));
        let (req_tx, mut req_rx) = mpsc::unbounded::<Req>();
        let (mut ev_tx, mut ev_rx) = mpsc::unbounded::<InterfaceEvent>();
        let h = hub.clone();
        let task = tokio::spawn(async move {
            stream_links(&mut req_rx, &mut ev_tx, || h.watch()).await;
        });
        let first = ev_rx.next().await.unwrap();
        assert!(
            matches!(first, InterfaceEvent::LinkSnapshot { observed: true, links } if links == vec![l("a", true)])
        );
        hub.upsert(l("a", false));
        assert!(
            matches!(ev_rx.next().await.unwrap(), InterfaceEvent::LinkChanged(s) if s == l("a", false))
        );
        hub.remove("a");
        assert!(
            matches!(ev_rx.next().await.unwrap(), InterfaceEvent::LinkRemoved { name } if name == "a")
        );
        hub.upsert(l("a", true));
        assert!(
            matches!(ev_rx.next().await.unwrap(), InterfaceEvent::LinkAdded(s) if s == l("a", true))
        );
        drop(req_tx);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn lag_sends_fresh_snapshot() {
        let hub = Arc::new(LinkHub::new(1));
        let (_req_tx, mut req_rx) = mpsc::unbounded::<Req>();
        let (mut ev_tx, mut ev_rx) = mpsc::unbounded::<InterfaceEvent>();
        let h = hub.clone();
        let task = tokio::spawn(async move {
            stream_links(&mut req_rx, &mut ev_tx, || h.watch()).await;
        });
        assert!(matches!(
            ev_rx.next().await.unwrap(),
            InterfaceEvent::LinkSnapshot { .. }
        ));
        // Single-threaded runtime: the task cannot poll until we yield.
        for n in ["a", "b", "c"] {
            hub.upsert(l(n, true));
        }
        let mut last = None;
        while let Ok(Some(ev)) =
            tokio::time::timeout(std::time::Duration::from_millis(200), ev_rx.next()).await
        {
            last = Some(ev);
        }
        match last.unwrap() {
            InterfaceEvent::LinkSnapshot { links, .. } => assert_eq!(links, hub.watch().links),
            other => panic!("expected snapshot, got {other:?}"),
        }
        task.abort();
    }

    #[tokio::test]
    async fn unobserved_sends_snapshot_then_waits() {
        let (req_tx, mut req_rx) = mpsc::unbounded::<Req>();
        let (mut ev_tx, mut ev_rx) = mpsc::unbounded::<InterfaceEvent>();
        let task = tokio::spawn(async move {
            stream_links(&mut req_rx, &mut ev_tx, || LinkWatch {
                observed: false,
                links: vec![],
                rx: None,
            })
            .await;
        });
        assert!(matches!(
            ev_rx.next().await.unwrap(),
            InterfaceEvent::LinkSnapshot {
                observed: false,
                ..
            }
        ));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!task.is_finished());
        drop(req_tx);
        task.await.unwrap();
    }
}
