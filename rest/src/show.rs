//! Read-only endpoints: one per `nos-cli` `show` command, returning the
//! daemon's own reply payload as JSON.

use std::net::IpAddr;

use std::convert::Infallible;

use axum::extract::{Path, Query, State};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::Json;
use futures::{Stream, StreamExt};
use nos_proto::mroute::{
    MembershipEntry, MrouteEntry, MroutedEvent, MroutedRequest, MulticastInterfaceState,
    PimBsrState, PimNeighborEntry, PimRpEntry, PimRpHash,
};
use nos_proto::{
    AclEvent, AclRequest, AclStatus, BfdEvent, BfdRequest, BfdSessionView, BgpEvent, BgpRequest,
    Config, EvpnRouteSummary, FdbEvent, FdbRequest, FdbTable, FlowspecRouteSummary,
    FlowspecRuleStatus, InterfaceEvent, InterfaceRequest, InterfaceStatus, LacpEvent, LacpRequest,
    LldpEvent, LldpLinkStats, LldpNeighbor, LldpRequest, LogEntry, LogEvent, LogLevel, LogRequest,
    LsaSummary, MdbView, MirrorStatus, NeighborSummary, OspfEvent, OspfRequest, Ospfv3Event,
    Ospfv3LsaSummary, Ospfv3NeighborSummary, Ospfv3Request, PeerSummary, PortAggregateLacpSummary,
    PortAggregateStatus, PrefixRoutes, RadvEvent, RadvLinkAdvertisement, RadvLinkStats,
    RadvRequest, ReflectorView, RibEvent, RibRequest, RibSummary, RouteFilter, RouteSourceKind,
    ServiceRef, SrPolicies, StormStatus, StpEvent, StpInstance, StpMst, StpPortCounters,
    StpRequest, StpSummary, VersionInfo, BGP_PAGE_MAX, ROUTES_PAGE_MAX,
};
use nos_proto::{DhcpClientEvent, DhcpClientRequest, DhcpClientStatus};
use nos_proto::{
    MacsecEvent, MacsecRequest, MacsecStatus, NeighbourFamily, NeighbourTable, QosEvent,
    QosRequest, QosStatus, SflowEvent, SflowRequest, SflowStatus, StampEvent, StampReflectorStatus,
    StampRequest, StampSessionStatus, UdldEvent, UdldPortStatus, UdldRequest,
};
use nos_proto::{
    NtpEvent, NtpRequest, NtpStatus, RelayEvent, RelayRequest, RelayStatus, ZtpEvent, ZtpRequest,
    ZtpStatus,
};
use nos_proto::{VrrpEvent, VrrpRequest, VrrpRouterStatus};
use serde::{Deserialize, Serialize};

use utoipa::ToSchema;

use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::ipc::{unexpected, Daemons};

#[utoipa::path(get, path = "/v1/version", tag = "show", summary = "Build version and revision of nos-restd", responses((status = 200, body = VersionInfo)))]
pub async fn version() -> Json<VersionInfo> {
    Json(VersionInfo::current())
}

#[utoipa::path(get, path = "/v1/config", tag = "show", summary = "Running config", responses((status = 200, body = Config)))]
pub async fn config(State(d): State<Daemons>) -> ApiResult<Json<serde_json::Value>> {
    // Secrets (admin keys, user password hashes) leave the daemons as `<hidden>`.
    Ok(Json(d.running_config().await?.redacted()))
}

/// Pagination of a listing endpoint (#713; the convention #714 reuses): the
/// page size served and the cursor to pass back as `?after=`, `null` on the
/// last page. Keyset paging without a snapshot: a listing that changes
/// mid-walk never loops or repeats an item, but may miss or include a
/// concurrent change.
#[derive(Serialize, ToSchema)]
pub struct Pagination {
    /// The page size that applied (the requested `limit`, clamped).
    limit: u32,
    /// Cursor of the next page, `null` on the last page.
    next: Option<String>,
}

/// One page of `GET /v1/routes/{table}`.
#[derive(Serialize, ToSchema)]
pub struct RoutesPage {
    /// Prefixes in ascending CIDR order, each with its candidates best to worst.
    items: Vec<PrefixRoutes>,
    pagination: Pagination,
}

/// Filters of the neighbour dumps and their `clear` twins.
#[derive(Deserialize)]
pub struct NeighbourQuery {
    #[serde(rename = "routing-table")]
    pub(crate) routing_table: Option<String>,
    pub(crate) interface: Option<String>,
    pub(crate) address: Option<IpAddr>,
}

async fn neighbours_of(
    d: &Daemons,
    family: NeighbourFamily,
    q: NeighbourQuery,
) -> ApiResult<NeighbourTable> {
    match d
        .service(
            ServiceRef::Interfaces,
            InterfaceRequest::GetNeighbours {
                family,
                routing_table: q.routing_table,
                interface: q.interface,
            },
        )
        .await?
    {
        InterfaceEvent::Neighbours(t) => Ok(t),
        other => Err(unexpected("nos-interfaced", &other)),
    }
}

#[utoipa::path(get, path = "/v1/arp", tag = "show", summary = "The kernel ARP table", params(("routing-table" = Option<String>, Query, description = "only interfaces in this routing table"), ("interface" = Option<String>, Query, description = "only this interface")), responses((status = 200, body = NeighbourTable), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn arp(
    State(d): State<Daemons>,
    Query(q): Query<NeighbourQuery>,
) -> ApiResult<Json<NeighbourTable>> {
    Ok(Json(neighbours_of(&d, NeighbourFamily::V4, q).await?))
}

#[utoipa::path(get, path = "/v1/ipv6/neighbors", tag = "show", summary = "The kernel IPv6 neighbour (ND) table", params(("routing-table" = Option<String>, Query, description = "only interfaces in this routing table"), ("interface" = Option<String>, Query, description = "only this interface")), responses((status = 200, body = NeighbourTable), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ipv6_neighbors(
    State(d): State<Daemons>,
    Query(q): Query<NeighbourQuery>,
) -> ApiResult<Json<NeighbourTable>> {
    Ok(Json(neighbours_of(&d, NeighbourFamily::V6, q).await?))
}

#[utoipa::path(get, path = "/v1/udld", tag = "show", summary = "Every UDLD-enabled interface: mode, verdict, neighbours, err-disabled", responses((status = 200, body = Vec<UdldPortStatus>), (status = 503, body = ErrorBody, description = "nos-udldd is not running")))]
pub async fn udld(State(d): State<Daemons>) -> ApiResult<Json<Vec<UdldPortStatus>>> {
    match d.service(ServiceRef::Udld, UdldRequest::GetPorts).await? {
        UdldEvent::Ports(p) => Ok(Json(p)),
        other @ UdldEvent::Cleared(_) => Err(unexpected("nos-udldd", &other)),
    }
}

#[utoipa::path(get, path = "/v1/ztp", tag = "show", summary = "Zero-touch provisioning: state, interface, URL, last error, attempts", responses((status = 200, body = ZtpStatus), (status = 503, body = ErrorBody, description = "nos-ztpd is not running")))]
pub async fn ztp(State(d): State<Daemons>) -> ApiResult<Json<ZtpStatus>> {
    let ZtpEvent::Status(s) = d.service(ServiceRef::Ztp, ZtpRequest::Status).await?;
    Ok(Json(s))
}

#[utoipa::path(get, path = "/v1/ntp", tag = "show", summary = "NTP/NTS time status: synchronized, step, slew, per-server state", responses((status = 200, body = NtpStatus), (status = 503, body = ErrorBody, description = "nos-ntpd is not running")))]
pub async fn ntp(State(d): State<Daemons>) -> ApiResult<Json<NtpStatus>> {
    let NtpEvent::Status(s) = d.service(ServiceRef::Ntp, NtpRequest::Status).await?;
    Ok(Json(s))
}

#[utoipa::path(get, path = "/v1/sflow", tag = "show", summary = "sFlow agent: collectors (datagrams, errors) and sampled interfaces (flow samples, counter samples, drops)", responses((status = 200, body = SflowStatus), (status = 503, body = ErrorBody, description = "nos-sflowd is not running")))]
pub async fn sflow(State(d): State<Daemons>) -> ApiResult<Json<SflowStatus>> {
    let SflowEvent::Status(s) = d
        .service(ServiceRef::Sflow, SflowRequest::GetStatus)
        .await?;
    Ok(Json(s))
}

#[utoipa::path(get, path = "/v1/qos", tag = "show", summary = "Egress QoS per interface with a qos-profile: profile, trust, and per class packets, bytes, drops, overlimits, backlog", responses((status = 200, body = QosStatus), (status = 503, body = ErrorBody, description = "nos-qosd is not running")))]
pub async fn qos(State(d): State<Daemons>) -> ApiResult<Json<QosStatus>> {
    let QosEvent::Status(s) = d.service(ServiceRef::Qos, QosRequest::GetStatus).await?;
    Ok(Json(s))
}

#[utoipa::path(get, path = "/v1/macsec", tag = "show", summary = "MACsec links: SCI, key server, current SAK identifier and age, live peers, MKPDU counters and the kernel counters of every secure association (never a key)", responses((status = 200, body = MacsecStatus), (status = 503, body = ErrorBody, description = "nos-macsecd is not running")))]
pub async fn macsec(State(d): State<Daemons>) -> ApiResult<Json<MacsecStatus>> {
    let MacsecEvent::Status(s) = d
        .service(ServiceRef::Macsec, MacsecRequest::GetStatus)
        .await?;
    Ok(Json(s))
}

#[utoipa::path(get, path = "/v1/stamp/sessions", tag = "show", summary = "STAMP sessions: state, probe counters, delay, jitter and loss of the last measurement interval, and the link delay the IGPs advertise (never a key)", responses((status = 200, body = Vec<StampSessionStatus>), (status = 503, body = ErrorBody, description = "nos-stampd is not running")))]
pub async fn stamp_sessions(State(d): State<Daemons>) -> ApiResult<Json<Vec<StampSessionStatus>>> {
    match d
        .service(ServiceRef::Stamp, StampRequest::GetSessions)
        .await?
    {
        StampEvent::Sessions(s) => Ok(Json(s)),
        e => Err(unexpected("nos-stampd", &e)),
    }
}

#[utoipa::path(get, path = "/v1/stamp/reflector", tag = "show", summary = "STAMP reflector sockets, one per routing table and address family: answered probes and drops by reason", responses((status = 200, body = Vec<StampReflectorStatus>), (status = 503, body = ErrorBody, description = "nos-stampd is not running")))]
pub async fn stamp_reflector(
    State(d): State<Daemons>,
) -> ApiResult<Json<Vec<StampReflectorStatus>>> {
    match d
        .service(ServiceRef::Stamp, StampRequest::GetReflector)
        .await?
    {
        StampEvent::Reflector(s) => Ok(Json(s)),
        e => Err(unexpected("nos-stampd", &e)),
    }
}

#[utoipa::path(get, path = "/v1/dhcp-relay", tag = "show", summary = "DHCP relay counters per link and family: relayed packets and drops by reason", responses((status = 200, body = RelayStatus), (status = 503, body = ErrorBody, description = "nos-relayd is not running")))]
pub async fn dhcp_relay(State(d): State<Daemons>) -> ApiResult<Json<RelayStatus>> {
    let RelayEvent::Status(s) = d.service(ServiceRef::Relay, RelayRequest::Status).await?;
    Ok(Json(s))
}

#[utoipa::path(get, path = "/v1/dhcp-client", tag = "show", summary = "DHCP clients: state, leased address, timers and counters per subinterface and family", responses((status = 200, body = DhcpClientStatus), (status = 503, body = ErrorBody, description = "nos-dhcpcd is not running")))]
pub async fn dhcp_client(State(d): State<Daemons>) -> ApiResult<Json<DhcpClientStatus>> {
    let DhcpClientEvent::Status(s) = d
        .service(ServiceRef::DhcpClient, DhcpClientRequest::Status)
        .await?;
    Ok(Json(s))
}

#[utoipa::path(get, path = "/v1/vrrp", tag = "show", summary = "Every VRRP virtual router: state, priorities, Active router, counters", responses((status = 200, body = Vec<VrrpRouterStatus>), (status = 503, body = ErrorBody, description = "nos-vrrpd is not running")))]
pub async fn vrrp(State(d): State<Daemons>) -> ApiResult<Json<Vec<VrrpRouterStatus>>> {
    match d.service(ServiceRef::Vrrp, VrrpRequest::GetRouters).await? {
        VrrpEvent::Routers(r) => Ok(Json(r)),
    }
}

#[derive(Deserialize)]
pub struct PageQuery {
    after: Option<String>,
    limit: Option<u32>,
    protocol: Option<String>,
    prefix: Option<String>,
    longer: Option<bool>,
}

/// One routing table of `GET /v1/routes`.
#[derive(Serialize, ToSchema)]
pub struct RouteTable {
    /// The table's name.
    table: String,
    /// Whether its `nos-ribd` answered.
    running: bool,
    /// Its summary; `null` while `nos-ribd` is not running.
    summary: Option<RibSummary>,
}

async fn summary_of(d: &Daemons, table: String) -> ApiResult<RibSummary> {
    match d
        .service(ServiceRef::RibTable(table), RibRequest::GetSummary)
        .await?
    {
        RibEvent::Summary(s) => Ok(s),
        RibEvent::Error(e) => Err(ApiError::BadGateway(e)),
        other => Err(unexpected("nos-ribd", &other)),
    }
}

#[utoipa::path(get, path = "/v1/routes", tag = "show", summary = "Every routing table with its prefix counts", responses((status = 200, body = Vec<RouteTable>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn route_tables(State(d): State<Daemons>) -> ApiResult<Json<Vec<RouteTable>>> {
    let tables = d.running_config().await?.routing_tables;
    let answers = futures::future::join_all(tables.into_iter().map(|t| {
        let d = d.clone();
        async move { (t.name.clone(), summary_of(&d, t.name).await) }
    }))
    .await;
    answers
        .into_iter()
        .map(|(table, r)| match r {
            Ok(s) => Ok(RouteTable {
                table,
                running: true,
                summary: Some(s),
            }),
            Err(ApiError::Unavailable(_)) => Ok(RouteTable {
                table,
                running: false,
                summary: None,
            }),
            Err(e) => Err(e),
        })
        .collect::<ApiResult<Vec<_>>>()
        .map(Json)
}

/// One routing table of `GET /v1/segment-routing/policies`.
#[derive(Serialize, ToSchema)]
pub struct SrPolicyTable {
    /// The table's name.
    table: String,
    /// Its SR policies and on-demand colours; `null` while its `nos-ribd`
    /// is not running.
    state: Option<SrPolicies>,
}

/// The query of `GET /v1/segment-routing/policies`.
#[derive(Deserialize)]
pub struct TableQuery {
    table: Option<String>,
}

#[utoipa::path(get, path = "/v1/segment-routing/policies", tag = "show", summary = "Segment routing policies per routing table: state, candidate paths, segment lists, on-demand colours", params(("table" = Option<String>, Query, description = "only this routing table")), responses((status = 200, body = Vec<SrPolicyTable>), (status = 404, body = ErrorBody, description = "no such routing table"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn sr_policies(
    State(d): State<Daemons>,
    Query(q): Query<TableQuery>,
) -> ApiResult<Json<Vec<SrPolicyTable>>> {
    let mut out = Vec::new();
    for t in d.running_config().await?.routing_tables {
        if q.table.as_ref().is_some_and(|want| *want != t.name) {
            continue;
        }
        let service = ServiceRef::RibTable(t.name.clone());
        let state = match d.service(service, RibRequest::GetSrPolicies).await {
            Ok(RibEvent::SrPolicies(p)) => Some(p),
            Ok(other) => return Err(unexpected("nos-ribd", &other)),
            Err(ApiError::Unavailable(_)) => None,
            Err(e) => return Err(e),
        };
        out.push(SrPolicyTable {
            table: t.name,
            state,
        });
    }
    match q.table {
        Some(t) if out.is_empty() => Err(ApiError::NotFound(format!("no routing table '{t}'"))),
        _ => Ok(Json(out)),
    }
}

#[utoipa::path(get, path = "/v1/routes/{table}/summary", tag = "show", summary = "A routing table's prefix counts per family and candidates per source", params(("table" = String, Path, description = "routing table name")), responses((status = 200, body = RibSummary), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn route_summary(
    State(d): State<Daemons>,
    Path(table): Path<String>,
) -> ApiResult<Json<RibSummary>> {
    summary_of(&d, table).await.map(Json)
}

/// The `protocol`/`prefix`/`longer` query as a ribd filter.
fn route_filter(q: &PageQuery) -> ApiResult<RouteFilter> {
    let bad = ApiError::BadRequest;
    let source = q
        .protocol
        .as_deref()
        .map(|p| p.parse::<RouteSourceKind>().map_err(bad))
        .transpose()?;
    let prefix = q
        .prefix
        .as_deref()
        .map(|p| {
            p.parse()
                .map_err(|_| ApiError::BadRequest(format!("prefix '{p}' is not a CIDR prefix")))
        })
        .transpose()?;
    let longer = q.longer.unwrap_or(false);
    if longer && prefix.is_none() {
        return Err(ApiError::BadRequest("longer needs a prefix".into()));
    }
    Ok(RouteFilter {
        source,
        prefix,
        longer,
    })
}

#[utoipa::path(get, path = "/v1/routes/{table}", tag = "show", summary = "One page of a table's routes, best to worst per prefix", description = "Pages of prefixes in ascending CIDR order; follow `pagination.next` as `?after=` until it is null. The table is not snapshotted: a walk may miss or include routes that change meanwhile, but never loops or repeats a prefix.", params(("table" = String, Path, description = "routing table name"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (a prefix such as 10.0.0.0/8)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)"), ("protocol" = Option<String>, Query, description = "only this source: static, bgp, ospf, connected, evpn, vpn (other sources' candidates are dropped)"), ("prefix" = Option<String>, Query, description = "only this prefix (exact)"), ("longer" = Option<bool>, Query, description = "with prefix: it and every longer prefix under it")), responses((status = 200, body = RoutesPage), (status = 400, body = ErrorBody, description = "after, prefix or protocol is invalid, or longer without prefix"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn routes(
    State(d): State<Daemons>,
    Path(table): Path<String>,
    Query(q): Query<PageQuery>,
) -> ApiResult<Json<RoutesPage>> {
    let filter = route_filter(&q)?;
    let after = q
        .after
        .map(|a| {
            a.parse()
                .map_err(|_| ApiError::BadRequest(format!("after '{a}' is not a prefix")))
        })
        .transpose()?;
    let limit = q.limit.unwrap_or(ROUTES_PAGE_MAX).clamp(1, ROUTES_PAGE_MAX);
    match d
        .service(
            ServiceRef::RibTable(table),
            RibRequest::GetRoutesPage {
                after,
                limit,
                filter,
            },
        )
        .await?
    {
        RibEvent::RoutesPage { routes, next } => Ok(Json(RoutesPage {
            items: routes,
            pagination: Pagination {
                limit,
                next: next.map(|n| n.to_string()),
            },
        })),
        RibEvent::Error(e) => Err(ApiError::BadGateway(e)),
        other => Err(unexpected("nos-ribd", &other)),
    }
}

#[utoipa::path(get, path = "/v1/fdb/{domain}", tag = "show", summary = "A broadcast domain's forwarding database: local and EVPN-learned MACs, flood list", params(("domain" = String, Path, description = "broadcast domain name")), responses((status = 200, body = FdbTable), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn fdb(
    State(d): State<Daemons>,
    Path(domain): Path<String>,
) -> ApiResult<Json<FdbTable>> {
    let cfg = d.running_config().await?;
    let Some(b) = cfg.broadcast_domains.iter().find(|b| b.name == domain) else {
        return Err(ApiError::NotFound(format!(
            "no broadcast domain '{domain}'"
        )));
    };
    // A domain with a vni is `nos-fdbd`'s; a plain one is the bridge FDB.
    if b.vni.is_none() {
        return match d
            .service(
                ServiceRef::Interfaces,
                InterfaceRequest::GetFdb {
                    domain: domain.clone(),
                    mac: None,
                },
            )
            .await?
        {
            InterfaceEvent::Fdb(t) => Ok(Json(t)),
            InterfaceEvent::NotFound => Err(ApiError::NotFound(format!(
                "no broadcast domain '{domain}'"
            ))),
            other => Err(unexpected("nos-interfaced", &other)),
        };
    }
    match d
        .service(ServiceRef::FdbDomain(domain), FdbRequest::GetMacs)
        .await?
    {
        FdbEvent::Table(t) => Ok(Json(t)),
    }
}

/// Longest-prefix-match lookup for one address.
#[utoipa::path(get, path = "/v1/routes/{table}/{addr}", tag = "show", summary = "Longest-prefix-match lookup", params(("table" = String, Path, description = "routing table name"), ("addr" = String, Path, description = "destination address")), responses((status = 200, body = PrefixRoutes), (status = 404, body = ErrorBody, description = "no route covers the address"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn route_lookup(
    State(d): State<Daemons>,
    Path((table, addr)): Path<(String, IpAddr)>,
) -> ApiResult<Json<PrefixRoutes>> {
    match d
        .service(ServiceRef::RibTable(table), RibRequest::Lookup { addr })
        .await?
    {
        RibEvent::Match(r) => Ok(Json(r)),
        RibEvent::NoMatch => Err(ApiError::NotFound(format!("no route covers {addr}"))),
        RibEvent::Error(e) => Err(ApiError::BadGateway(e)),
        other => Err(unexpected("nos-ribd", &other)),
    }
}

#[utoipa::path(get, path = "/v1/interfaces", tag = "show", summary = "Every interface", responses((status = 200, body = Vec<InterfaceStatus>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn interfaces(State(d): State<Daemons>) -> ApiResult<Json<Vec<InterfaceStatus>>> {
    match d
        .service(ServiceRef::Interfaces, InterfaceRequest::GetInterfaces)
        .await?
    {
        InterfaceEvent::Interfaces(v) => Ok(Json(v)),
        other => Err(unexpected("nos-interfaced", &other)),
    }
}

#[utoipa::path(get, path = "/v1/interfaces/{name}", tag = "show", summary = "One interface", params(("name" = String, Path, description = "interface name")), responses((status = 200, body = InterfaceStatus), (status = 404, body = ErrorBody), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn interface(
    State(d): State<Daemons>,
    Path(name): Path<String>,
) -> ApiResult<Json<InterfaceStatus>> {
    match d
        .service(
            ServiceRef::Interfaces,
            InterfaceRequest::GetInterface { name: name.clone() },
        )
        .await?
    {
        InterfaceEvent::Interface(v) => Ok(Json(v)),
        InterfaceEvent::NotFound => Err(ApiError::NotFound(format!("no interface '{name}'"))),
        other => Err(unexpected("nos-interfaced", &other)),
    }
}

async fn mdb_of(d: &Daemons, domain: String) -> ApiResult<MdbView> {
    match d
        .service(
            ServiceRef::Interfaces,
            InterfaceRequest::GetMdb {
                domain: domain.clone(),
            },
        )
        .await?
    {
        InterfaceEvent::Mdb(v) => Ok(v),
        InterfaceEvent::NotFound => Err(ApiError::NotFound(format!(
            "no broadcast domain '{domain}'"
        ))),
        other => Err(unexpected("nos-interfaced", &other)),
    }
}

#[utoipa::path(get, path = "/v1/multicast-snooping", tag = "show", summary = "Multicast groups learned by every broadcast domain with IGMP or MLD snooping on (config order)", responses((status = 200, body = Vec<MdbView>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn multicast_snooping(State(d): State<Daemons>) -> ApiResult<Json<Vec<MdbView>>> {
    let domains = d.running_config().await?.broadcast_domains;
    let mut out = Vec::new();
    for b in domains
        .into_iter()
        .filter(|b| b.igmp_snooping || b.mld_snooping)
    {
        out.push(mdb_of(&d, b.name).await?);
    }
    Ok(Json(out))
}

#[utoipa::path(get, path = "/v1/multicast-snooping/{domain}", tag = "show", summary = "Multicast groups, listening ports and router ports of one broadcast domain's bridge", params(("domain" = String, Path, description = "broadcast domain name")), responses((status = 200, body = MdbView), (status = 404, body = ErrorBody), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn multicast_snooping_domain(
    State(d): State<Daemons>,
    Path(domain): Path<String>,
) -> ApiResult<Json<MdbView>> {
    Ok(Json(mdb_of(&d, domain).await?))
}

#[utoipa::path(get, path = "/v1/port-aggregates", tag = "show", summary = "Every port aggregate", responses((status = 200, body = Vec<PortAggregateStatus>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn port_aggregates(
    State(d): State<Daemons>,
) -> ApiResult<Json<Vec<PortAggregateStatus>>> {
    match d
        .service(ServiceRef::Interfaces, InterfaceRequest::GetPortAggregates)
        .await?
    {
        InterfaceEvent::PortAggregates(v) => Ok(Json(v)),
        other => Err(unexpected("nos-interfaced", &other)),
    }
}

#[utoipa::path(get, path = "/v1/port-aggregates/{name}", tag = "show", summary = "One port aggregate", params(("name" = String, Path, description = "port aggregate name")), responses((status = 200, body = PortAggregateStatus), (status = 404, body = ErrorBody), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn port_aggregate(
    State(d): State<Daemons>,
    Path(name): Path<String>,
) -> ApiResult<Json<PortAggregateStatus>> {
    match d
        .service(
            ServiceRef::Interfaces,
            InterfaceRequest::GetPortAggregate { name: name.clone() },
        )
        .await?
    {
        InterfaceEvent::PortAggregate(v) => Ok(Json(v)),
        InterfaceEvent::NotFound => Err(ApiError::NotFound(format!("no port-aggregate '{name}'"))),
        other => Err(unexpected("nos-interfaced", &other)),
    }
}

async fn lacp_summary(d: &Daemons) -> ApiResult<Vec<PortAggregateLacpSummary>> {
    match d.service(ServiceRef::Lacp, LacpRequest::GetSummary).await? {
        LacpEvent::Summary(v) => Ok(v),
    }
}

#[utoipa::path(get, path = "/v1/lacp", tag = "show", summary = "LACP state of every aggregate", responses((status = 200, body = Vec<PortAggregateLacpSummary>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn lacp(State(d): State<Daemons>) -> ApiResult<Json<Vec<PortAggregateLacpSummary>>> {
    Ok(Json(lacp_summary(&d).await?))
}

#[utoipa::path(get, path = "/v1/lacp/{name}", tag = "show", summary = "LACP state of one aggregate", params(("name" = String, Path, description = "port aggregate name")), responses((status = 200, body = PortAggregateLacpSummary), (status = 404, body = ErrorBody), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn lacp_one(
    State(d): State<Daemons>,
    Path(name): Path<String>,
) -> ApiResult<Json<PortAggregateLacpSummary>> {
    lacp_summary(&d)
        .await?
        .into_iter()
        .find(|a| a.aggregate == name)
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("no lacp aggregate '{name}'")))
}

async fn acls(d: &Daemons, name: Option<String>) -> ApiResult<Vec<AclStatus>> {
    match d
        .service(ServiceRef::Acl, AclRequest::Show { name })
        .await?
    {
        AclEvent::Acls(v) => Ok(v),
        other @ (AclEvent::Ack
        | AclEvent::Flowspec(_)
        | AclEvent::Cleared { .. }
        | AclEvent::Storm(_)
        | AclEvent::Mirror(_)) => Err(unexpected("nos-acld", &other)),
    }
}

#[utoipa::path(get, path = "/v1/flowspec", tag = "show", summary = "Every flowspec rule nos-acld holds: installed or why not, with packet and byte counters", responses((status = 200, body = Vec<FlowspecRuleStatus>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn flowspec_rules(State(d): State<Daemons>) -> ApiResult<Json<Vec<FlowspecRuleStatus>>> {
    match d.service(ServiceRef::Acl, AclRequest::ShowFlowspec).await? {
        AclEvent::Flowspec(v) => Ok(Json(v)),
        other @ (AclEvent::Ack
        | AclEvent::Acls(_)
        | AclEvent::Cleared { .. }
        | AclEvent::Storm(_)
        | AclEvent::Mirror(_)) => Err(unexpected("nos-acld", &other)),
    }
}

#[utoipa::path(get, path = "/v1/storm-control", tag = "show", summary = "Every storm-control limit with its matched and dropped packet counters", responses((status = 200, body = Vec<StormStatus>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn storm_control(State(d): State<Daemons>) -> ApiResult<Json<Vec<StormStatus>>> {
    match d.service(ServiceRef::Acl, AclRequest::ShowStorm).await? {
        AclEvent::Storm(v) => Ok(Json(v)),
        other => Err(unexpected("nos-acld", &other)),
    }
}

#[utoipa::path(get, path = "/v1/mirror-session", tag = "show", summary = "Every mirror session source with its state and copied packet and byte counters", responses((status = 200, body = Vec<MirrorStatus>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn mirror_sessions(State(d): State<Daemons>) -> ApiResult<Json<Vec<MirrorStatus>>> {
    match d.service(ServiceRef::Acl, AclRequest::ShowMirror).await? {
        AclEvent::Mirror(v) => Ok(Json(v)),
        other => Err(unexpected("nos-acld", &other)),
    }
}

#[utoipa::path(get, path = "/v1/acl", tag = "show", summary = "Every ACL: attachments and per-rule packet and byte counters", responses((status = 200, body = Vec<AclStatus>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn acl_list(State(d): State<Daemons>) -> ApiResult<Json<Vec<AclStatus>>> {
    Ok(Json(acls(&d, None).await?))
}

#[utoipa::path(get, path = "/v1/acl/{name}", tag = "show", summary = "One ACL with its counters", params(("name" = String, Path, description = "ACL name")), responses((status = 200, body = AclStatus), (status = 404, body = ErrorBody), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn acl_one(
    State(d): State<Daemons>,
    Path(name): Path<String>,
) -> ApiResult<Json<AclStatus>> {
    one_acl(acls(&d, Some(name.clone())).await?, &name).map(Json)
}

/// The reply to a named query holds the ACL, or nothing when it is unknown.
fn one_acl(found: Vec<AclStatus>, name: &str) -> ApiResult<AclStatus> {
    found
        .into_iter()
        .find(|a| a.name == name)
        .ok_or_else(|| ApiError::NotFound(format!("no acl '{name}'")))
}

#[utoipa::path(get, path = "/v1/lldp/neighbors", tag = "show", summary = "Every LLDP neighbor", responses((status = 200, body = Vec<LldpNeighbor>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn lldp_neighbors(State(d): State<Daemons>) -> ApiResult<Json<Vec<LldpNeighbor>>> {
    match d
        .service(ServiceRef::Lldp, LldpRequest::GetNeighbors)
        .await?
    {
        LldpEvent::Neighbors(v) => Ok(Json(v)),
        other @ LldpEvent::Statistics(_) => Err(unexpected("nos-lldpd", &other)),
    }
}

#[utoipa::path(get, path = "/v1/spanning-tree", tag = "show", summary = "The spanning-tree bridge and every port's role and state (`enabled: false` when the mode is neither rstp nor mstp)", responses((status = 200, body = StpSummary), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn spanning_tree(State(d): State<Daemons>) -> ApiResult<Json<StpSummary>> {
    stp_summary(&d).await.map(Json)
}

async fn stp_summary(d: &Daemons) -> ApiResult<StpSummary> {
    match d.service(ServiceRef::Stp, StpRequest::GetSummary).await? {
        StpEvent::Summary(s) => Ok(s),
        other @ (StpEvent::Mcheck { .. } | StpEvent::ErrDisabledCleared { .. }) => {
            Err(crate::ipc::unexpected("nos-stpd", &other))
        }
    }
}

#[utoipa::path(get, path = "/v1/spanning-tree/instance/{id}", tag = "show", summary = "One spanning-tree instance of the MST region (0 is the CIST)", params(("id" = u16, Path, description = "MST instance id")), responses((status = 200, body = StpInstance), (status = 404, body = ErrorBody, description = "spanning tree is not in mode mstp, or no such instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn spanning_tree_instance(
    State(d): State<Daemons>,
    Path(id): Path<u16>,
) -> ApiResult<Json<StpInstance>> {
    stp_summary(&d)
        .await?
        .mst
        .and_then(|m| m.instances.into_iter().find(|i| i.id == id))
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("no spanning-tree instance {id}")))
}

#[utoipa::path(get, path = "/v1/spanning-tree/domain/{name}", tag = "show", summary = "One broadcast domain's Rapid-PVST+ tree", params(("name" = String, Path, description = "Broadcast domain name")), responses((status = 200, body = StpInstance), (status = 404, body = ErrorBody, description = "spanning tree is not in mode rapid-pvst, or the domain has no tree"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn spanning_tree_domain(
    State(d): State<Daemons>,
    Path(name): Path<String>,
) -> ApiResult<Json<StpInstance>> {
    stp_summary(&d)
        .await?
        .pvst
        .into_iter()
        .find(|i| i.domains.contains(&name))
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("no spanning-tree tree for domain {name}")))
}

/// One row of `GET /v1/spanning-tree/counters`: a port's RFC 4318 counters
/// in one tree. Outside Rapid-PVST+ the counters belong to the port (the
/// CIST and every MSTI share them), so `tree` is `cist`.
#[derive(Debug, Serialize, ToSchema)]
pub struct StpCounterRow {
    /// `cist`, or the broadcast domain's name in `mode rapid-pvst`.
    pub tree: String,
    pub port: String,
    pub counters: StpPortCounters,
}

fn stp_counter_rows(s: &StpSummary) -> Vec<StpCounterRow> {
    let row = |tree: &str, port: &str, counters| StpCounterRow {
        tree: tree.into(),
        port: port.into(),
        counters,
    };
    let mut rows: Vec<_> = s
        .ports
        .iter()
        .map(|p| row("cist", &p.name, p.counters))
        .collect();
    for t in &s.pvst {
        rows.extend(
            t.ports
                .iter()
                .map(|p| row(&t.domains.join(","), &p.name, p.counters)),
        );
    }
    rows
}

#[utoipa::path(get, path = "/v1/spanning-tree/counters", tag = "show", summary = "Every spanning-tree port's BPDU and topology-change counters (RFC 4318 names), one row per port and tree", responses((status = 200, body = Vec<StpCounterRow>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn spanning_tree_counters(
    State(d): State<Daemons>,
) -> ApiResult<Json<Vec<StpCounterRow>>> {
    stp_summary(&d)
        .await
        .map(|s| stp_counter_rows(&s))
        .map(Json)
}

#[utoipa::path(get, path = "/v1/spanning-tree/mst-config", tag = "show", summary = "The MST region name, revision, digest and the instance to VLAN map", responses((status = 200, body = StpMst), (status = 404, body = ErrorBody, description = "spanning tree is not in mode mstp"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn spanning_tree_mst_config(State(d): State<Daemons>) -> ApiResult<Json<StpMst>> {
    stp_summary(&d)
        .await?
        .mst
        .map(Json)
        .ok_or_else(|| ApiError::NotFound("spanning tree is not in mode mstp".into()))
}

#[utoipa::path(get, path = "/v1/lldp/statistics", tag = "show", summary = "Every LLDP-enabled interface's IEEE 802.1AB counters", responses((status = 200, body = Vec<LldpLinkStats>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn lldp_statistics(State(d): State<Daemons>) -> ApiResult<Json<Vec<LldpLinkStats>>> {
    match d
        .service(ServiceRef::Lldp, LldpRequest::GetStatistics)
        .await?
    {
        LldpEvent::Statistics(v) => Ok(Json(v)),
        other @ LldpEvent::Neighbors(_) => Err(unexpected("nos-lldpd", &other)),
    }
}

#[utoipa::path(get, path = "/v1/ipv6/router-advertisements", tag = "show", summary = "What every advertising link sends in its Router Advertisements, with the other routers heard", responses((status = 200, body = Vec<RadvLinkAdvertisement>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn radv_advertisements(
    State(d): State<Daemons>,
) -> ApiResult<Json<Vec<RadvLinkAdvertisement>>> {
    match d
        .service(ServiceRef::Radv, RadvRequest::GetAdvertisements)
        .await?
    {
        RadvEvent::Advertisements(v) => Ok(Json(v)),
        other @ (RadvEvent::Statistics(_) | RadvEvent::Neighbours(_)) => {
            Err(unexpected("nos-radvd", &other))
        }
    }
}

#[utoipa::path(get, path = "/v1/ipv6/router-advertisements/statistics", tag = "show", summary = "Every advertising link's Router Advertisement counters", responses((status = 200, body = Vec<RadvLinkStats>), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn radv_statistics(State(d): State<Daemons>) -> ApiResult<Json<Vec<RadvLinkStats>>> {
    match d
        .service(ServiceRef::Radv, RadvRequest::GetStatistics)
        .await?
    {
        RadvEvent::Statistics(v) => Ok(Json(v)),
        other @ (RadvEvent::Advertisements(_) | RadvEvent::Neighbours(_)) => {
            Err(unexpected("nos-radvd", &other))
        }
    }
}

#[derive(Deserialize)]
pub struct BfdQuery {
    peer: Option<String>,
}

#[utoipa::path(get, path = "/v1/bfd/sessions", tag = "show", summary = "Every BFD session, or those to one peer", params(("peer" = Option<String>, Query, description = "only sessions to this peer address")), responses((status = 200, body = Vec<BfdSessionView>), (status = 400, body = ErrorBody, description = "peer is not an IP address"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bfd_sessions(
    State(d): State<Daemons>,
    Query(q): Query<BfdQuery>,
) -> ApiResult<Json<Vec<BfdSessionView>>> {
    let peer = q
        .peer
        .map(|p| {
            p.parse::<IpAddr>()
                .map_err(|_| ApiError::BadRequest(format!("peer '{p}' is not an IP address")))
        })
        .transpose()?;
    match d
        .service(ServiceRef::Bfd, BfdRequest::GetSessions { peer })
        .await?
    {
        BfdEvent::Sessions(v) => Ok(Json(v)),
        other => Err(unexpected("nos-bfdd", &other)),
    }
}

#[utoipa::path(get, path = "/v1/bfd/reflector", tag = "show", summary = "The S-BFD reflector's discriminators and counters", responses((status = 200, body = ReflectorView), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bfd_reflector(State(d): State<Daemons>) -> ApiResult<Json<ReflectorView>> {
    match d.service(ServiceRef::Bfd, BfdRequest::GetReflector).await? {
        BfdEvent::Reflector(v) => Ok(Json(v)),
        other => Err(unexpected("nos-bfdd", &other)),
    }
}

#[derive(Deserialize)]
pub struct LogQuery {
    source: Option<String>,
    limit: Option<usize>,
    level: Option<String>,
    #[serde(rename = "match")]
    match_: Option<String>,
}

/// `level` (minimum severity) and `match` (case-insensitive substring) of the
/// log endpoints. Parsed from strings so a bad level is our 400 `ErrorBody`.
struct LogFilter {
    min: Option<LogLevel>,
    needle: Option<String>,
}

impl LogFilter {
    /// `level` is case-insensitive; an empty `match` counts as absent.
    fn new(level: Option<&str>, needle: Option<String>) -> Result<Self, ApiError> {
        let min = match level {
            None => None,
            Some(l) => Some(match l.to_ascii_lowercase().as_str() {
                "trace" => LogLevel::Trace,
                "debug" => LogLevel::Debug,
                "info" => LogLevel::Info,
                "warn" => LogLevel::Warn,
                "error" => LogLevel::Error,
                _ => {
                    return Err(ApiError::BadRequest(format!(
                        "level '{l}' is not one of trace, debug, info, warn, error"
                    )))
                }
            }),
        };
        Ok(Self {
            min,
            needle: needle.filter(|n| !n.is_empty()),
        })
    }

    fn is_none(&self) -> bool {
        self.min.is_none() && self.needle.is_none()
    }

    fn keep(&self, e: &LogEntry) -> bool {
        e.matches(self.min, self.needle.as_deref())
    }
}

/// One-shot buffer snapshot (`show log`). With `level`/`match` the whole
/// buffer is fetched, filtered, then trimmed to the most recent `limit`.
#[utoipa::path(get, path = "/v1/logs", tag = "show", summary = "Log buffer snapshot", params(("source" = Option<String>, Query, description = "only entries from this source"), ("limit" = Option<usize>, Query, description = "most recent N entries (after filtering)"), ("level" = Option<String>, Query, description = "minimum severity: trace, debug, info, warn or error"), ("match" = Option<String>, Query, description = "case-insensitive substring of source, target, message or a field")), responses((status = 200, body = Vec<LogEntry>), (status = 400, body = ErrorBody, description = "unknown level"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn logs(
    State(d): State<Daemons>,
    Query(q): Query<LogQuery>,
) -> ApiResult<Json<Vec<LogEntry>>> {
    let f = LogFilter::new(q.level.as_deref(), q.match_)?;
    let limit = if f.is_none() { q.limit } else { None };
    match d
        .service(
            ServiceRef::Log,
            LogRequest::GetLogs {
                source: q.source,
                limit,
            },
        )
        .await?
    {
        LogEvent::Logs(mut v) => {
            if !f.is_none() {
                v.retain(|e| f.keep(e));
                if let Some(n) = q.limit {
                    v.drain(..v.len().saturating_sub(n));
                }
            }
            Ok(Json(v))
        }
        LogEvent::Error(e) => Err(ApiError::BadGateway(e)),
        other @ (LogEvent::Line(_) | LogEvent::Events(_) | LogEvent::EventLine(_)) => {
            Err(unexpected("nos-logd", &other))
        }
    }
}

/// Named so `#[utoipa::path]` can take them as a `body` (it cannot parse nested generics).
pub type BgpSummaryReport = Vec<InstanceReport<Vec<PeerSummary>>>;
pub type BgpEvpnReport = Vec<InstanceReport<BgpEvpnPage>>;
/// `GET /v1/bgp/flowspec`.
pub type BgpFlowspecReport = Vec<InstanceReport<BgpFlowspecPage>>;
/// `GET /v1/bgp/vpnv4` and `/v1/bgp/vpnv6`.
pub type BgpVpnReport = Vec<InstanceReport<BgpVpnPage>>;
/// `GET /v1/bgp/ipv4-labeled-unicast` and `/v1/bgp/ipv6-labeled-unicast`.
pub type BgpLabeledReport = Vec<InstanceReport<BgpLabeledPage>>;
/// `GET /v1/bgp/link-state`.
pub type BgpLinkStateReport = Vec<InstanceReport<BgpLinkStatePage>>;
pub type BgpRoutesReport = Vec<InstanceReport<BgpRoutesPage>>;
pub type BgpRpkiReport = Vec<InstanceReport<Vec<nos_proto::RpkiCacheStatus>>>;
/// `GET /v1/bgp/bmp`.
pub type BgpBmpReport = Vec<InstanceReport<Vec<nos_proto::BmpStationStatus>>>;
pub type OspfNeighborsReport = Vec<InstanceReport<Vec<NeighborSummary>>>;
pub type OspfInterfacesReport = Vec<InstanceReport<Vec<nos_proto::InterfaceSummary>>>;
pub type OspfDatabaseReport = Vec<InstanceReport<Vec<LsaSummary>>>;
pub type OspfSegmentRoutingReport = Vec<InstanceReport<nos_proto::SrSummary>>;
/// `GET /v1/ospfv3/segment-routing` (#1815).
pub type Ospfv3SegmentRoutingReport = Vec<InstanceReport<nos_proto::Ospfv3SrSummary>>;
/// `GET /v1/ospf/instance` (#1439).
pub type OspfInstanceReport = Vec<InstanceReport<nos_proto::InstanceSummary>>;
/// `GET /v1/ospfv3/instance` (#1439).
pub type Ospfv3InstanceReport = OspfInstanceReport;
pub type Ospfv3NeighborsReport = Vec<InstanceReport<Vec<Ospfv3NeighborSummary>>>;
/// `GET /v1/ospf/routes`: the computed routes of every OSPF instance.
pub type OspfRoutesReport = Vec<InstanceReport<Vec<nos_proto::RouteSummary>>>;
/// `GET /v1/ospfv3/routes`: the computed routes of every `OSPFv3` instance.
pub type Ospfv3RoutesReport = Vec<InstanceReport<Vec<nos_proto::Ospfv3RouteSummary>>>;
pub type Ospfv3InterfacesReport = Vec<InstanceReport<Vec<nos_proto::Ospfv3InterfaceSummary>>>;
pub type Ospfv3DatabaseReport = Vec<InstanceReport<Vec<Ospfv3LsaSummary>>>;
/// `GET /v1/isis/neighbors`.
pub type IsisNeighborsReport = Vec<InstanceReport<Vec<nos_proto::IsisNeighborSummary>>>;
/// `GET /v1/isis/interfaces`.
pub type IsisInterfacesReport = Vec<InstanceReport<Vec<nos_proto::IsisInterfaceSummary>>>;
/// `GET /v1/isis/database`.
pub type IsisDatabaseReport = Vec<InstanceReport<Vec<nos_proto::IsisLspSummary>>>;
/// `GET /v1/isis/routes`.
pub type IsisRoutesReport = Vec<InstanceReport<Vec<nos_proto::IsisRouteSummary>>>;
/// `GET /v1/isis/status`.
pub type IsisStatusReport = Vec<InstanceReport<nos_proto::IsisStatus>>;
/// `GET /v1/isis/segment-routing`.
pub type IsisSegmentRoutingReport = Vec<InstanceReport<nos_proto::IsisSrSummary>>;

#[derive(Deserialize)]
pub struct FollowQuery {
    source: Option<String>,
    limit: Option<usize>,
    level: Option<String>,
    #[serde(rename = "match")]
    match_: Option<String>,
}

/// `show log --follow`: a Server-Sent Events stream. The buffer as it stands
/// (trimmed to the most recent `limit`, if given) is sent first, then each new
/// entry as it is logged, until the client disconnects. Every entry is a `log`
/// event whose data is the JSON `LogEntry`; a daemon-side failure is an `error`
/// event with the message as data.
#[utoipa::path(
    get, path = "/v1/logs/follow", tag = "show", summary = "Follow the log (Server-Sent Events)",
    params(
        ("source" = Option<String>, Query, description = "only entries from this source"),
        ("limit" = Option<usize>, Query, description = "trim the initial backlog to the most recent N entries (after filtering)"),
        ("level" = Option<String>, Query, description = "minimum severity: trace, debug, info, warn or error"),
        ("match" = Option<String>, Query, description = "case-insensitive substring of source, target, message or a field")
    ),
    responses(
        (status = 200, content_type = "text/event-stream", body = String,
         description = "`event: log` per entry, data = a JSON LogEntry"),
        (status = 400, body = ErrorBody, description = "unknown level"),
        (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")
    )
)]
pub async fn logs_follow(
    State(d): State<Daemons>,
    Query(q): Query<FollowQuery>,
) -> ApiResult<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>> {
    let f = LogFilter::new(q.level.as_deref(), q.match_)?;
    let (reader, writer) = d
        .open_stream::<_, LogEvent>(ServiceRef::Log, LogRequest::Tail { source: q.source })
        .await?;
    let mut backlog_limit = q.limit;
    let events = reader.flat_map(move |item| {
        let entries: Vec<SseEvent> = match item {
            Ok(LogEvent::Logs(mut v)) => {
                v.retain(|e| f.keep(e));
                if let Some(n) = backlog_limit.take() {
                    v.drain(..v.len().saturating_sub(n));
                }
                v.iter().filter_map(log_event).collect()
            }
            Ok(LogEvent::Line(e)) if f.keep(&e) => log_event(&e).into_iter().collect(),
            Ok(LogEvent::Line(_) | LogEvent::Events(_) | LogEvent::EventLine(_)) => Vec::new(),
            Ok(LogEvent::Error(m)) => vec![SseEvent::default().event("error").data(m)],
            Err(e) => vec![SseEvent::default().event("error").data(e.to_string())],
        };
        futures::stream::iter(entries.into_iter().map(Ok))
    });
    // Holding the write half until the stream is dropped keeps the daemon's
    // side of the tail subscription open.
    let events = events.map(move |e| {
        let _keep_open = &writer;
        e
    });
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize)]
pub struct EventsQuery {
    after: Option<u64>,
    source: Option<String>,
    kind: Option<String>,
}

/// `GET /v1/events`: the typed event stream (#2035). The events kept by
/// `nos-logd` after the cursor, then each new one, in `nos-logd` arrival order.
/// `id:` is the event `seq`; resume with `Last-Event-ID` or `?after=`. A hole is
/// never silent: a subscriber too slow, or resuming too old, gets an event of
/// kind `Lagged{from_seq,to_seq}`.
#[utoipa::path(
    get, path = "/v1/events", tag = "show", summary = "Follow the typed event stream (Server-Sent Events)",
    params(
        ("after" = Option<u64>, Query, description = "resume after this seq (default: the Last-Event-ID header, else everything kept)"),
        ("source" = Option<String>, Query, description = "only events from this source, e.g. nos-bgpd[r1]"),
        ("kind" = Option<String>, Query, description = "only events of this kind, by variant name, e.g. BgpSession")
    ),
    responses(
        (status = 200, content_type = "text/event-stream", body = String,
         description = "`event: event` per event, `id:` = seq, data = a JSON event"),
        (status = 503, body = ErrorBody, description = "nos-logd is not running")
    )
)]
pub async fn events_follow(
    State(d): State<Daemons>,
    headers: axum::http::HeaderMap,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>> {
    let after = q
        .after
        .or_else(|| {
            headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0);
    let (reader, writer) = d
        .open_stream::<_, LogEvent>(ServiceRef::Log, LogRequest::TailEvents { after })
        .await?;
    let keep = move |e: &nos_proto::TelemetryEvent| {
        q.source.as_deref().is_none_or(|s| e.source == s)
            && q.kind.as_deref().is_none_or(|k| {
                // `Lagged` and `Dropped` always pass: a filter must not hide a hole.
                serde_json::to_value(&e.kind)
                    .is_ok_and(|v| v.get(k).is_some() || v.as_str() == Some(k))
                    || matches!(
                        e.kind,
                        nos_proto::EventKind::Lagged { .. } | nos_proto::EventKind::Dropped { .. }
                    )
            })
    };
    let events = reader.flat_map(move |item| {
        let out: Vec<SseEvent> = match item {
            Ok(LogEvent::Events(v)) => v
                .iter()
                .filter(|e| keep(e))
                .filter_map(telemetry_event)
                .collect(),
            Ok(LogEvent::EventLine(e)) if keep(&e) => telemetry_event(&e).into_iter().collect(),
            Ok(LogEvent::Error(m)) => vec![SseEvent::default().event("error").data(m)],
            Ok(_) => Vec::new(),
            Err(e) => vec![SseEvent::default().event("error").data(e.to_string())],
        };
        futures::stream::iter(out.into_iter().map(Ok))
    });
    let events = events.map(move |e| {
        let _keep_open = &writer;
        e
    });
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

fn telemetry_event(e: &nos_proto::TelemetryEvent) -> Option<SseEvent> {
    let ev = SseEvent::default().event("event").json_data(e).ok()?;
    // A `Lagged` from the server has seq 0: no id, so a resume cursor never moves back.
    Some(if e.seq > 0 {
        ev.id(e.seq.to_string())
    } else {
        ev
    })
}

fn log_event(entry: &LogEntry) -> Option<SseEvent> {
    SseEvent::default().event("log").json_data(entry).ok()
}

/// One instance's answer to a router-wide query: its payload, or why it has none.
#[derive(Serialize, ToSchema)]
pub struct InstanceReport<T> {
    pub instance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Asks every named instance's daemon the same question, like `nos-cli`'s
/// router-wide `show bgp summary`: an instance whose daemon isn't reachable
/// gets an `error` entry instead of failing the whole query.
async fn per_instance<Req, Ev, T>(
    d: &Daemons,
    names: Vec<String>,
    service: impl Fn(String) -> ServiceRef,
    request: impl Fn(&str) -> Req,
    extract: impl Fn(Ev) -> Option<T>,
) -> Vec<InstanceReport<T>>
where
    Req: Serialize,
    Ev: serde::de::DeserializeOwned,
{
    let mut out = Vec::new();
    for instance in names {
        let reply = d
            .service::<_, Ev>(service(instance.clone()), request(&instance))
            .await;
        let (result, error) = match reply {
            Ok(ev) => match extract(ev) {
                Some(t) => (Some(t), None),
                None => (None, Some("unexpected reply".to_string())),
            },
            Err(ApiError::Unavailable(_)) => (None, Some("not running".to_string())),
            Err(e) => {
                tracing::warn!(error = ?e, %instance, "instance query failed");
                (None, Some("daemon error".to_string()))
            }
        };
        out.push(InstanceReport {
            instance,
            result,
            error,
        });
    }
    out
}

/// `GET /v1/bgp/summary` filters.
#[derive(Deserialize)]
pub struct BgpSummaryQuery {
    /// Only this BGP instance.
    instance: Option<String>,
    /// Only the session with this peer address.
    peer: Option<String>,
}

#[utoipa::path(get, path = "/v1/bgp/summary", tag = "show", summary = "BGP session summary, per instance", description = "`instance` keeps one instance, `peer` keeps the one session with that address (searched in every instance unless `instance` is given).", params(("instance" = Option<String>, Query, description = "only this BGP instance"), ("peer" = Option<String>, Query, description = "only the session with this peer address")), responses((status = 200, body = BgpSummaryReport), (status = 400, body = ErrorBody, description = "peer is not an IP address"), (status = 404, body = ErrorBody, description = "no such bgp instance or peer"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_summary(
    State(d): State<Daemons>,
    Query(q): Query<BgpSummaryQuery>,
) -> ApiResult<Json<BgpSummaryReport>> {
    let peer: Option<IpAddr> = q
        .peer
        .as_deref()
        .map(|p| {
            p.parse()
                .map_err(|_| ApiError::BadRequest(format!("peer '{p}' is not an IP address")))
        })
        .transpose()?;
    let names = bgp_scope(d.bgp_instance_names().await?, q.instance.as_deref())?;
    let mut report = per_instance(
        &d,
        names,
        ServiceRef::BgpInstance,
        |_| BgpRequest::GetSummary,
        |e| match e {
            BgpEvent::Summary(v) => Some(v),
            _ => None,
        },
    )
    .await;
    if let Some(peer) = peer {
        // ponytail: filtered after the fetch (bgpd returns every peer); a
        // GetSummary { peer } request would need a nos-proto change.
        for r in &mut report {
            if let Some(v) = &mut r.result {
                v.retain(|p| p.remote_address == peer);
            }
        }
        if report.iter().all(|r| r.error.is_none())
            && !report
                .iter()
                .any(|r| r.result.as_ref().is_some_and(|v| !v.is_empty()))
        {
            return Err(ApiError::NotFound(format!("no bgp peer '{peer}'")));
        }
    }
    Ok(Json(report))
}

/// One page of one instance's `GET /v1/bgp/evpn`.
#[derive(Serialize, ToSchema)]
pub struct BgpEvpnPage {
    /// Routes in (peer, route text) order.
    items: Vec<EvpnRouteSummary>,
    pagination: Pagination,
}

/// One page of one instance's `GET /v1/bgp/flowspec`.
#[derive(Serialize, ToSchema)]
pub struct BgpFlowspecPage {
    /// Rules in (peer, family, rule text) order.
    items: Vec<FlowspecRouteSummary>,
    pagination: Pagination,
}

/// One page of one instance's `GET /v1/bgp/vpnv4` or `/v1/bgp/vpnv6`.
#[derive(Serialize, ToSchema)]
pub struct BgpVpnPage {
    /// Paths in (peer, route distinguisher, prefix) order.
    items: Vec<nos_proto::VpnRouteSummary>,
    pagination: Pagination,
}

/// One page of one instance's `GET /v1/bgp/ipv4-labeled-unicast` or `/v1/bgp/ipv6-labeled-unicast`.
#[derive(Serialize, ToSchema)]
pub struct BgpLabeledPage {
    /// Paths in (peer, prefix) order.
    items: Vec<nos_proto::LabeledRouteSummary>,
    pagination: Pagination,
}

/// `names` narrowed to `instance`; an unknown one is `404`.
fn bgp_scope(mut names: Vec<String>, instance: Option<&str>) -> ApiResult<Vec<String>> {
    if let Some(want) = instance {
        names.retain(|n| n == want);
        if names.is_empty() {
            return Err(ApiError::NotFound(format!("no bgp instance '{want}'")));
        }
    }
    Ok(names)
}

/// The instances a paged BGP query asks and its page size. `after`/`limit`
/// without `instance` is `400`; an unknown `instance` is `404`.
async fn bgp_page_scope(d: &Daemons, q: &BgpPageQuery) -> ApiResult<(Vec<String>, u32)> {
    if q.instance.is_none() && (q.after.is_some() || q.limit.is_some()) {
        return Err(ApiError::BadRequest(
            "pagination requires ?instance=".to_string(),
        ));
    }
    Ok((
        bgp_scope(d.bgp_instance_names().await?, q.instance.as_deref())?,
        q.limit.unwrap_or(BGP_PAGE_MAX).clamp(1, BGP_PAGE_MAX),
    ))
}

/// Parses the opaque `after` cursor of a paged BGP query.
fn bgp_after<C: std::str::FromStr>(after: Option<&str>) -> ApiResult<Option<C>> {
    after
        .map(|a| {
            a.parse()
                .map_err(|_| ApiError::BadRequest(format!("after '{a}' is not a cursor")))
        })
        .transpose()
}

#[utoipa::path(get, path = "/v1/bgp/evpn", tag = "show", summary = "One page of received EVPN routes, per instance", description = "Each instance's `result` is `{items, pagination}`. Without `instance`, every instance's FIRST page is returned (`pagination.next` is non-null when more exist); `after` and `limit` then need `?instance=`. Continue with `?instance=<name>&after=<pagination.next>` until it is null. `after` is an opaque cursor: pass it back verbatim. The daemon keeps a sorted key snapshot per connection, so entries added mid-walk appear on the next walk; a walk never repeats or loops.", params(("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpEvpnReport), (status = 400, body = ErrorBody, description = "after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_evpn(
    State(d): State<Daemons>,
    Query(q): Query<BgpPageQuery>,
) -> ApiResult<Json<BgpEvpnReport>> {
    let (names, limit) = bgp_page_scope(&d, &q).await?;
    let after: Option<nos_proto::EvpnRouteCursor> = bgp_after(q.after.as_deref())?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::BgpInstance,
            |_| BgpRequest::GetEvpnRoutesPage {
                after: after.clone(),
                limit,
            },
            |e| match e {
                BgpEvent::EvpnRoutesPage { routes, next } => Some(BgpEvpnPage {
                    items: routes,
                    pagination: Pagination {
                        limit,
                        next: next.map(|n| n.to_string()),
                    },
                }),
                _ => None,
            },
        )
        .await,
    ))
}

/// The query of `GET /v1/bgp/flowspec`.
#[derive(Deserialize)]
pub struct FlowspecPageQuery {
    family: Option<String>,
    vrf: Option<String>,
    instance: Option<String>,
    after: Option<String>,
    limit: Option<u32>,
}

#[utoipa::path(get, path = "/v1/bgp/flowspec", tag = "show", summary = "One page of received Flowspec routes, per instance", description = "Each instance's `result` is `{items, pagination}`. Without `instance`, every instance's FIRST page is returned (`pagination.next` is non-null when more exist); `after` and `limit` then need `?instance=`. Continue with `?instance=<name>&after=<pagination.next>` until it is null. `after` is an opaque cursor: pass it back verbatim. The daemon keeps a sorted key snapshot per connection, so entries added mid-walk appear on the next walk; a walk never repeats or loops. Without `family` or `vrf` only the SAFI 133 rules are returned; `family` (`ipv4-flowspec`, `ipv6-flowspec`, `vpnv4-flowspec`, `vpnv6-flowspec`) selects one family (a VPN rule carries its `rd`); `vrf` returns the SAFI 134 rules imported into that VRF table, with their validity there. A walk must keep both constant.", params(("family" = Option<String>, Query, description = "only this family: ipv4-flowspec, ipv6-flowspec, vpnv4-flowspec or vpnv6-flowspec"), ("vrf" = Option<String>, Query, description = "only the VPN Flowspec rules imported into this VRF table (routing table name)"), ("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpFlowspecReport), (status = 400, body = ErrorBody, description = "family is not a Flowspec family, after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_flowspec(
    State(d): State<Daemons>,
    Query(q): Query<FlowspecPageQuery>,
) -> ApiResult<Json<BgpFlowspecReport>> {
    use nos_proto::AddressFamily as F;
    let family = q
        .family
        .as_deref()
        .map(|w| {
            [
                F::Ipv4Flowspec,
                F::Ipv6Flowspec,
                F::Vpnv4Flowspec,
                F::Vpnv6Flowspec,
            ]
            .into_iter()
            .find(|f| f.as_str() == w)
            .ok_or_else(|| ApiError::BadRequest(format!("family '{w}' is not a Flowspec family")))
        })
        .transpose()?;
    let page = BgpPageQuery {
        instance: q.instance.clone(),
        after: q.after.clone(),
        limit: q.limit,
    };
    let (names, limit) = bgp_page_scope(&d, &page).await?;
    let after: Option<nos_proto::FlowspecRouteCursor> = bgp_after(q.after.as_deref())?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::BgpInstance,
            |_| BgpRequest::GetFlowspecRoutesPage {
                after: after.clone(),
                limit,
                family,
                vrf: q.vrf.clone(),
            },
            |e| match e {
                BgpEvent::FlowspecRoutesPage { routes, next } => Some(BgpFlowspecPage {
                    items: routes,
                    pagination: Pagination {
                        limit,
                        next: next.map(|n| n.to_string()),
                    },
                }),
                _ => None,
            },
        )
        .await,
    ))
}

#[derive(Deserialize)]
pub struct VpnPageQuery {
    rd: Option<String>,
    instance: Option<String>,
    after: Option<String>,
    limit: Option<u32>,
}

#[utoipa::path(get, path = "/v1/bgp/vpnv4", tag = "show", summary = "One page of received VPN-IPv4 routes (SAFI 128), per instance, optionally of one Route Distinguisher", description = "Each instance's `result` is `{items, pagination}`. Without `instance`, every instance's FIRST page is returned (`pagination.next` is non-null when more exist); `after` and `limit` then need `?instance=`. Continue with `?instance=<name>&after=<pagination.next>` until it is null. `after` is an opaque cursor: pass it back verbatim. The daemon keeps a sorted key snapshot per connection, so entries added mid-walk appear on the next walk; a walk never repeats or loops. `rd` filters every page the same way; a walk must keep it constant.", params(("rd" = Option<String>, Query, description = "only routes with this Route Distinguisher (65001:1)"), ("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpVpnReport), (status = 400, body = ErrorBody, description = "rd is not a Route Distinguisher, after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_vpnv4(
    State(d): State<Daemons>,
    Query(q): Query<VpnPageQuery>,
) -> ApiResult<Json<BgpVpnReport>> {
    bgp_vpn(&d, nos_proto::AddressFamily::Vpnv4Unicast, q).await
}

#[utoipa::path(get, path = "/v1/bgp/vpnv6", tag = "show", summary = "One page of received VPN-IPv6 routes (SAFI 128), per instance, optionally of one Route Distinguisher", description = "Each instance's `result` is `{items, pagination}`. Without `instance`, every instance's FIRST page is returned (`pagination.next` is non-null when more exist); `after` and `limit` then need `?instance=`. Continue with `?instance=<name>&after=<pagination.next>` until it is null. `after` is an opaque cursor: pass it back verbatim. The daemon keeps a sorted key snapshot per connection, so entries added mid-walk appear on the next walk; a walk never repeats or loops. `rd` filters every page the same way; a walk must keep it constant.", params(("rd" = Option<String>, Query, description = "only routes with this Route Distinguisher (65001:1)"), ("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpVpnReport), (status = 400, body = ErrorBody, description = "rd is not a Route Distinguisher, after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_vpnv6(
    State(d): State<Daemons>,
    Query(q): Query<VpnPageQuery>,
) -> ApiResult<Json<BgpVpnReport>> {
    bgp_vpn(&d, nos_proto::AddressFamily::Vpnv6Unicast, q).await
}

async fn bgp_vpn(
    d: &Daemons,
    family: nos_proto::AddressFamily,
    q: VpnPageQuery,
) -> ApiResult<Json<BgpVpnReport>> {
    if let Some(rd) = q.rd.as_deref()
        && nos_proto::evpn_id::parse_rd(rd).is_none()
    {
        return Err(ApiError::BadRequest(format!(
            "rd '{rd}' is not a Route Distinguisher"
        )));
    }
    let scope = BgpPageQuery {
        instance: q.instance,
        after: q.after,
        limit: q.limit,
    };
    let (names, limit) = bgp_page_scope(d, &scope).await?;
    let after: Option<nos_proto::VpnRouteCursor> = bgp_after(scope.after.as_deref())?;
    Ok(Json(
        per_instance(
            d,
            names,
            ServiceRef::BgpInstance,
            |_| BgpRequest::GetVpnRoutesPage {
                family,
                rd: q.rd.clone(),
                after,
                limit,
            },
            |e| match e {
                BgpEvent::VpnRoutesPage { routes, next } => Some(BgpVpnPage {
                    items: routes,
                    pagination: Pagination {
                        limit,
                        next: next.map(|n| n.to_string()),
                    },
                }),
                _ => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/bgp/ipv4-labeled-unicast", tag = "show", summary = "One page of received IPv4 labeled-unicast routes (RFC 8277, SAFI 4), per instance", description = "Each instance's `result` is `{items, pagination}`, paths in (peer, prefix) order with the label as received and the best-path flag. Without `instance`, every instance's FIRST page is returned; continue with `?instance=<name>&after=<pagination.next>` until it is null.", params(("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpLabeledReport), (status = 400, body = ErrorBody, description = "after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_ipv4_labeled(
    State(d): State<Daemons>,
    Query(q): Query<BgpPageQuery>,
) -> ApiResult<Json<BgpLabeledReport>> {
    bgp_labeled(&d, nos_proto::AddressFamily::Ipv4LabeledUnicast, q).await
}

#[utoipa::path(get, path = "/v1/bgp/ipv6-labeled-unicast", tag = "show", summary = "One page of received IPv6 labeled-unicast routes (RFC 8277, SAFI 4), per instance", description = "Same as `/v1/bgp/ipv4-labeled-unicast`, for IPv6.", params(("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpLabeledReport), (status = 400, body = ErrorBody, description = "after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_ipv6_labeled(
    State(d): State<Daemons>,
    Query(q): Query<BgpPageQuery>,
) -> ApiResult<Json<BgpLabeledReport>> {
    bgp_labeled(&d, nos_proto::AddressFamily::Ipv6LabeledUnicast, q).await
}

async fn bgp_labeled(
    d: &Daemons,
    family: nos_proto::AddressFamily,
    q: BgpPageQuery,
) -> ApiResult<Json<BgpLabeledReport>> {
    let (names, limit) = bgp_page_scope(d, &q).await?;
    let after: Option<nos_proto::LabeledRouteCursor> = bgp_after(q.after.as_deref())?;
    Ok(Json(
        per_instance(
            d,
            names,
            ServiceRef::BgpInstance,
            |_| BgpRequest::GetLabeledRoutesPage {
                family,
                after,
                limit,
            },
            |e| match e {
                BgpEvent::LabeledRoutesPage { routes, next } => Some(BgpLabeledPage {
                    items: routes,
                    pagination: Pagination {
                        limit,
                        next: next.map(|n| n.to_string()),
                    },
                }),
                _ => None,
            },
        )
        .await,
    ))
}

/// Query of `GET /v1/bgp/link-state`.
#[derive(Deserialize)]
pub struct LinkStateQuery {
    kind: Option<nos_proto::LinkStateKind>,
    instance: Option<String>,
    after: Option<String>,
    limit: Option<u32>,
}

#[utoipa::path(get, path = "/v1/bgp/link-state", tag = "show", summary = "One page of BGP-LS objects (RFC 9552), per instance, optionally of one kind", description = "Each instance's `result` is `{items, sources, pagination}`: `items` are the paths in (NLRI bytes, peer) order, decoded, a TLV that is not known in hex; `sources` is the state of each `link-state-source` of the instance. Without `instance`, every instance's FIRST page is returned; continue with `?instance=<name>&after=<pagination.next>` until it is null, `kind` unchanged.", params(("kind" = Option<String>, Query, description = "node, link or prefix"), ("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpLinkStateReport), (status = 400, body = ErrorBody, description = "kind is unknown, after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_link_state(
    State(d): State<Daemons>,
    Query(q): Query<LinkStateQuery>,
) -> ApiResult<Json<BgpLinkStateReport>> {
    let scope = BgpPageQuery {
        instance: q.instance,
        after: q.after,
        limit: q.limit,
    };
    let (names, limit) = bgp_page_scope(&d, &scope).await?;
    let after: Option<nos_proto::LinkStateCursor> = bgp_after(scope.after.as_deref())?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::BgpInstance,
            |_| BgpRequest::GetLinkStatePage {
                kind: q.kind,
                after: after.clone(),
                limit,
            },
            |e| match e {
                BgpEvent::LinkStatePage {
                    routes,
                    sources,
                    next,
                } => Some(BgpLinkStatePage {
                    items: routes,
                    sources,
                    pagination: Pagination {
                        limit,
                        next: next.map(|n| n.to_string()),
                    },
                }),
                _ => None,
            },
        )
        .await,
    ))
}

/// One page of one instance's `GET /v1/bgp/link-state`.
#[derive(Serialize, ToSchema)]
pub struct BgpLinkStatePage {
    /// Paths in (NLRI bytes, peer) order.
    items: Vec<nos_proto::LinkStateRouteSummary>,
    /// Every `link-state-source` of the instance.
    sources: Vec<nos_proto::LinkStateSourceStatus>,
    pagination: Pagination,
}

/// One page of one instance's `GET /v1/bgp/routes`.
#[derive(Serialize, ToSchema)]
pub struct BgpRoutesPage {
    /// Paths in (prefix, peer, path id) order, locally redistributed first per prefix.
    items: Vec<nos_proto::BgpRouteSummary>,
    pagination: Pagination,
}

#[derive(Deserialize)]
pub struct BgpPageQuery {
    instance: Option<String>,
    after: Option<String>,
    limit: Option<u32>,
}

#[utoipa::path(get, path = "/v1/bgp/routes", tag = "show", summary = "One page of IPv4/IPv6 unicast routes with RPKI origin validation state, per instance", description = "Each instance's `result` is `{items, pagination}`. Without `instance`, every instance's FIRST page is returned (`pagination.next` is non-null when more exist); `after` and `limit` then need `?instance=`. Continue with `?instance=<name>&after=<pagination.next>` until it is null. `after` is an opaque cursor: pass it back verbatim. The daemon keeps a sorted key snapshot per connection, so routes added mid-walk appear on the next walk; a walk never repeats or loops.", params(("instance" = Option<String>, Query, description = "only this BGP instance; required with after or limit"), ("after" = Option<String>, Query, description = "cursor: the previous page's pagination.next (opaque)"), ("limit" = Option<u32>, Query, description = "page size, 1 to 1000 (default 1000)")), responses((status = 200, body = BgpRoutesReport), (status = 400, body = ErrorBody, description = "after is not a cursor, or after/limit without instance"), (status = 404, body = ErrorBody, description = "no such bgp instance"), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_routes(
    State(d): State<Daemons>,
    Query(q): Query<BgpPageQuery>,
) -> ApiResult<Json<BgpRoutesReport>> {
    let (names, limit) = bgp_page_scope(&d, &q).await?;
    let after: Option<nos_proto::BgpRouteCursor> = bgp_after(q.after.as_deref())?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::BgpInstance,
            |_| BgpRequest::GetRoutesPage { after, limit },
            |e| match e {
                BgpEvent::RoutesPage { routes, next } => Some(BgpRoutesPage {
                    items: routes,
                    pagination: Pagination {
                        limit,
                        next: next.map(|n| n.to_string()),
                    },
                }),
                _ => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/bgp/rpki", tag = "show", summary = "RPKI cache sessions (RFC 8210), per instance", responses((status = 200, body = BgpRpkiReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_rpki(State(d): State<Daemons>) -> ApiResult<Json<BgpRpkiReport>> {
    let names = d.bgp_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::BgpInstance,
            |_| BgpRequest::GetRpkiSummary,
            |e| match e {
                BgpEvent::RpkiSummary(v) => Some(v),
                _ => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/bgp/bmp", tag = "show", summary = "BMP station connections and frame counters (RFC 7854), per instance", responses((status = 200, body = BgpBmpReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn bgp_bmp(State(d): State<Daemons>) -> ApiResult<Json<BgpBmpReport>> {
    let names = d.bgp_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::BgpInstance,
            |i| BgpRequest::ShowBmp {
                instance: i.to_string(),
            },
            |e| match e {
                BgpEvent::BmpStatus(v) => Some(v),
                _ => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospf/neighbors", tag = "show", summary = "OSPF neighbors, per instance", responses((status = 200, body = OspfNeighborsReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospf_neighbors(State(d): State<Daemons>) -> ApiResult<Json<OspfNeighborsReport>> {
    let names = d.ospf_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::OspfInstance,
            |_| OspfRequest::GetNeighbors,
            |e| match e {
                OspfEvent::Neighbors(v) => Some(v),
                OspfEvent::Database(_)
                | OspfEvent::SegmentRouting(_)
                | OspfEvent::Interfaces(_)
                | OspfEvent::Routes(_)
                | OspfEvent::Instance(_)
                | OspfEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospf/interfaces", tag = "show", summary = "OSPF interfaces, per instance", responses((status = 200, body = OspfInterfacesReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospf_interfaces(State(d): State<Daemons>) -> ApiResult<Json<OspfInterfacesReport>> {
    let names = d.ospf_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::OspfInstance,
            |_| OspfRequest::GetInterfaces,
            |e| match e {
                OspfEvent::Interfaces(v) => Some(v),
                OspfEvent::Neighbors(_)
                | OspfEvent::Database(_)
                | OspfEvent::SegmentRouting(_)
                | OspfEvent::Routes(_)
                | OspfEvent::Instance(_)
                | OspfEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospf/database", tag = "show", summary = "OSPF LSDB summary, per instance", responses((status = 200, body = OspfDatabaseReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospf_database(State(d): State<Daemons>) -> ApiResult<Json<OspfDatabaseReport>> {
    let names = d.ospf_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::OspfInstance,
            |_| OspfRequest::GetDatabase,
            |e| match e {
                OspfEvent::Database(v) => Some(v),
                OspfEvent::Neighbors(_)
                | OspfEvent::SegmentRouting(_)
                | OspfEvent::Interfaces(_)
                | OspfEvent::Routes(_)
                | OspfEvent::Instance(_)
                | OspfEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospf/instance", tag = "show", summary = "OSPF instance summary (router id, ABR/ASBR, SPF, areas), per instance", responses((status = 200, body = OspfInstanceReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospf_instance(State(d): State<Daemons>) -> ApiResult<Json<OspfInstanceReport>> {
    let names = d.ospf_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::OspfInstance,
            |_| OspfRequest::GetInstance,
            |e| match e {
                OspfEvent::Instance(v) => Some(v),
                OspfEvent::Neighbors(_)
                | OspfEvent::Database(_)
                | OspfEvent::SegmentRouting(_)
                | OspfEvent::Interfaces(_)
                | OspfEvent::Routes(_)
                | OspfEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospf/segment-routing", tag = "show", summary = "OSPF segment routing (SRGB, Prefix-SIDs, Adj-SIDs), per instance", responses((status = 200, body = OspfSegmentRoutingReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospf_segment_routing(
    State(d): State<Daemons>,
) -> ApiResult<Json<OspfSegmentRoutingReport>> {
    let names = d.ospf_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::OspfInstance,
            |_| OspfRequest::GetSegmentRouting,
            |e| match e {
                OspfEvent::SegmentRouting(v) => Some(v),
                OspfEvent::Neighbors(_)
                | OspfEvent::Database(_)
                | OspfEvent::Interfaces(_)
                | OspfEvent::Routes(_)
                | OspfEvent::Instance(_)
                | OspfEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospf/routes", tag = "show", summary = "OSPF routes, per instance", responses((status = 200, body = OspfRoutesReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospf_routes(State(d): State<Daemons>) -> ApiResult<Json<OspfRoutesReport>> {
    let names = d.ospf_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::OspfInstance,
            |_| OspfRequest::GetRoutes,
            |e| match e {
                OspfEvent::Routes(v) => Some(v),
                OspfEvent::Neighbors(_)
                | OspfEvent::Database(_)
                | OspfEvent::SegmentRouting(_)
                | OspfEvent::Interfaces(_)
                | OspfEvent::Instance(_)
                | OspfEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospfv3/routes", tag = "show", summary = "OSPFv3 routes, per instance", responses((status = 200, body = Ospfv3RoutesReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospfv3_routes(State(d): State<Daemons>) -> ApiResult<Json<Ospfv3RoutesReport>> {
    let names = d.ospfv3_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::Ospfv3Instance,
            |_| Ospfv3Request::GetRoutes,
            |e| match e {
                Ospfv3Event::Routes(v) => Some(v),
                Ospfv3Event::Neighbors(_)
                | Ospfv3Event::Database(_)
                | Ospfv3Event::Interfaces(_)
                | Ospfv3Event::Instance(_)
                | Ospfv3Event::SegmentRouting(_)
                | Ospfv3Event::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospfv3/segment-routing", tag = "show", summary = "OSPFv3 segment routing (SRGB, Prefix-SIDs, Adj-SIDs, flexible algorithms), per instance", responses((status = 200, body = Ospfv3SegmentRoutingReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospfv3_segment_routing(
    State(d): State<Daemons>,
) -> ApiResult<Json<Ospfv3SegmentRoutingReport>> {
    let names = d.ospfv3_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::Ospfv3Instance,
            |_| Ospfv3Request::GetSegmentRouting,
            |e| match e {
                Ospfv3Event::SegmentRouting(v) => Some(v),
                Ospfv3Event::Neighbors(_)
                | Ospfv3Event::Database(_)
                | Ospfv3Event::Interfaces(_)
                | Ospfv3Event::Routes(_)
                | Ospfv3Event::Instance(_)
                | Ospfv3Event::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/isis/neighbors", tag = "show", summary = "IS-IS neighbors, per instance", responses((status = 200, body = IsisNeighborsReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn isis_neighbors(State(d): State<Daemons>) -> ApiResult<Json<IsisNeighborsReport>> {
    let names = d.isis_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::IsisInstance,
            |_| nos_proto::IsisRequest::GetNeighbors,
            |e| match e {
                nos_proto::IsisEvent::Neighbors(v) => Some(v),
                nos_proto::IsisEvent::Interfaces(_)
                | nos_proto::IsisEvent::Database(_)
                | nos_proto::IsisEvent::Routes(_)
                | nos_proto::IsisEvent::Status(_)
                | nos_proto::IsisEvent::SegmentRouting(_)
                | nos_proto::IsisEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/isis/interfaces", tag = "show", summary = "IS-IS interfaces, per instance", responses((status = 200, body = IsisInterfacesReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn isis_interfaces(State(d): State<Daemons>) -> ApiResult<Json<IsisInterfacesReport>> {
    let names = d.isis_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::IsisInstance,
            |_| nos_proto::IsisRequest::GetInterfaces,
            |e| match e {
                nos_proto::IsisEvent::Interfaces(v) => Some(v),
                nos_proto::IsisEvent::Neighbors(_)
                | nos_proto::IsisEvent::Database(_)
                | nos_proto::IsisEvent::Routes(_)
                | nos_proto::IsisEvent::Status(_)
                | nos_proto::IsisEvent::SegmentRouting(_)
                | nos_proto::IsisEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/isis/database", tag = "show", summary = "IS-IS database, per instance", responses((status = 200, body = IsisDatabaseReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn isis_database(State(d): State<Daemons>) -> ApiResult<Json<IsisDatabaseReport>> {
    let names = d.isis_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::IsisInstance,
            |_| nos_proto::IsisRequest::GetDatabase,
            |e| match e {
                nos_proto::IsisEvent::Database(v) => Some(v),
                nos_proto::IsisEvent::Neighbors(_)
                | nos_proto::IsisEvent::Interfaces(_)
                | nos_proto::IsisEvent::Routes(_)
                | nos_proto::IsisEvent::Status(_)
                | nos_proto::IsisEvent::SegmentRouting(_)
                | nos_proto::IsisEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/isis/routes", tag = "show", summary = "IS-IS routes, per instance", responses((status = 200, body = IsisRoutesReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn isis_routes(State(d): State<Daemons>) -> ApiResult<Json<IsisRoutesReport>> {
    let names = d.isis_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::IsisInstance,
            |_| nos_proto::IsisRequest::GetRoutes,
            |e| match e {
                nos_proto::IsisEvent::Routes(v) => Some(v),
                nos_proto::IsisEvent::Neighbors(_)
                | nos_proto::IsisEvent::Interfaces(_)
                | nos_proto::IsisEvent::Database(_)
                | nos_proto::IsisEvent::Status(_)
                | nos_proto::IsisEvent::SegmentRouting(_)
                | nos_proto::IsisEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/isis/status", tag = "show", summary = "IS-IS restart and authentication state, per instance", responses((status = 200, body = IsisStatusReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn isis_status(State(d): State<Daemons>) -> ApiResult<Json<IsisStatusReport>> {
    let names = d.isis_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::IsisInstance,
            |_| nos_proto::IsisRequest::GetStatus,
            |e| match e {
                nos_proto::IsisEvent::Status(v) => Some(v),
                nos_proto::IsisEvent::Neighbors(_)
                | nos_proto::IsisEvent::Interfaces(_)
                | nos_proto::IsisEvent::Database(_)
                | nos_proto::IsisEvent::Routes(_)
                | nos_proto::IsisEvent::SegmentRouting(_)
                | nos_proto::IsisEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/isis/segment-routing", tag = "show", summary = "IS-IS segment routing (SRGB, Prefix-SIDs, Adj-SIDs), per instance", responses((status = 200, body = IsisSegmentRoutingReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn isis_segment_routing(
    State(d): State<Daemons>,
) -> ApiResult<Json<IsisSegmentRoutingReport>> {
    let names = d.isis_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::IsisInstance,
            |_| nos_proto::IsisRequest::GetSegmentRouting,
            |e| match e {
                nos_proto::IsisEvent::SegmentRouting(v) => Some(v),
                nos_proto::IsisEvent::Neighbors(_)
                | nos_proto::IsisEvent::Interfaces(_)
                | nos_proto::IsisEvent::Database(_)
                | nos_proto::IsisEvent::Routes(_)
                | nos_proto::IsisEvent::Status(_)
                | nos_proto::IsisEvent::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospfv3/neighbors", tag = "show", summary = "OSPFv3 neighbors, per instance", responses((status = 200, body = Ospfv3NeighborsReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospfv3_neighbors(State(d): State<Daemons>) -> ApiResult<Json<Ospfv3NeighborsReport>> {
    let names = d.ospfv3_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::Ospfv3Instance,
            |_| Ospfv3Request::GetNeighbors,
            |e| match e {
                Ospfv3Event::Neighbors(v) => Some(v),
                Ospfv3Event::Database(_)
                | Ospfv3Event::Interfaces(_)
                | Ospfv3Event::Routes(_)
                | Ospfv3Event::Instance(_)
                | Ospfv3Event::SegmentRouting(_)
                | Ospfv3Event::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospfv3/interfaces", tag = "show", summary = "OSPFv3 interfaces, per instance", responses((status = 200, body = Ospfv3InterfacesReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospfv3_interfaces(
    State(d): State<Daemons>,
) -> ApiResult<Json<Ospfv3InterfacesReport>> {
    let names = d.ospfv3_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::Ospfv3Instance,
            |_| Ospfv3Request::GetInterfaces,
            |e| match e {
                Ospfv3Event::Interfaces(v) => Some(v),
                Ospfv3Event::Neighbors(_)
                | Ospfv3Event::Database(_)
                | Ospfv3Event::Routes(_)
                | Ospfv3Event::Instance(_)
                | Ospfv3Event::SegmentRouting(_)
                | Ospfv3Event::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospfv3/database", tag = "show", summary = "OSPFv3 LSDB summary, per instance", responses((status = 200, body = Ospfv3DatabaseReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospfv3_database(State(d): State<Daemons>) -> ApiResult<Json<Ospfv3DatabaseReport>> {
    let names = d.ospfv3_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::Ospfv3Instance,
            |_| Ospfv3Request::GetDatabase,
            |e| match e {
                Ospfv3Event::Database(v) => Some(v),
                Ospfv3Event::Neighbors(_)
                | Ospfv3Event::Interfaces(_)
                | Ospfv3Event::Routes(_)
                | Ospfv3Event::Instance(_)
                | Ospfv3Event::SegmentRouting(_)
                | Ospfv3Event::Topology(_) => None,
            },
        )
        .await,
    ))
}

#[utoipa::path(get, path = "/v1/ospfv3/instance", tag = "show", summary = "OSPFv3 instance summary (router id, ABR/ASBR, SPF, areas), per instance", responses((status = 200, body = Ospfv3InstanceReport), (status = 503, body = ErrorBody, description = "a daemon this query needs is not running")))]
pub async fn ospfv3_instance(State(d): State<Daemons>) -> ApiResult<Json<Ospfv3InstanceReport>> {
    let names = d.ospfv3_instance_names().await?;
    Ok(Json(
        per_instance(
            &d,
            names,
            ServiceRef::Ospfv3Instance,
            |_| Ospfv3Request::GetInstance,
            |e| match e {
                Ospfv3Event::Instance(v) => Some(v),
                Ospfv3Event::Neighbors(_)
                | Ospfv3Event::Database(_)
                | Ospfv3Event::Interfaces(_)
                | Ospfv3Event::Routes(_)
                | Ospfv3Event::SegmentRouting(_)
                | Ospfv3Event::Topology(_) => None,
            },
        )
        .await,
    ))
}

/// One `nos-mrouted` query (#1827); `pick` takes the reply it expects.
async fn mrouted<T>(
    d: &Daemons,
    req: MroutedRequest,
    pick: fn(MroutedEvent) -> Result<T, MroutedEvent>,
) -> ApiResult<Json<T>> {
    let ev = d.service(ServiceRef::Mrouted, req).await?;
    pick(ev)
        .map(Json)
        .map_err(|other| unexpected("nos-mrouted", &other))
}

#[utoipa::path(get, path = "/v1/mroute", tag = "show", summary = "Every multicast route, IPv4 and IPv6", responses((status = 200, body = Vec<MrouteEntry>), (status = 503, body = ErrorBody, description = "nos-mrouted is not running")))]
pub async fn mroute(State(d): State<Daemons>) -> ApiResult<Json<Vec<MrouteEntry>>> {
    mrouted(&d, MroutedRequest::GetMroutes, |e| match e {
        MroutedEvent::Mroutes(v) => Ok(v),
        other => Err(other),
    })
    .await
}

#[utoipa::path(get, path = "/v1/multicast/membership", tag = "show", summary = "Every IGMP/MLD group joined on a link", responses((status = 200, body = Vec<MembershipEntry>), (status = 503, body = ErrorBody, description = "nos-mrouted is not running")))]
pub async fn multicast_membership(
    State(d): State<Daemons>,
) -> ApiResult<Json<Vec<MembershipEntry>>> {
    mrouted(&d, MroutedRequest::GetMembership, |e| match e {
        MroutedEvent::Membership(v) => Ok(v),
        other => Err(other),
    })
    .await
}

#[utoipa::path(get, path = "/v1/multicast/interfaces", tag = "show", summary = "Multicast state (IGMP/MLD, PIM) of every link and family", responses((status = 200, body = Vec<MulticastInterfaceState>), (status = 503, body = ErrorBody, description = "nos-mrouted is not running")))]
pub async fn multicast_interfaces(
    State(d): State<Daemons>,
) -> ApiResult<Json<Vec<MulticastInterfaceState>>> {
    mrouted(&d, MroutedRequest::GetInterfaces, |e| match e {
        MroutedEvent::Interfaces(v) => Ok(v),
        other => Err(other),
    })
    .await
}

#[utoipa::path(get, path = "/v1/pim/neighbors", tag = "show", summary = "Every PIM neighbor", responses((status = 200, body = Vec<PimNeighborEntry>), (status = 503, body = ErrorBody, description = "nos-mrouted is not running")))]
pub async fn pim_neighbors(State(d): State<Daemons>) -> ApiResult<Json<Vec<PimNeighborEntry>>> {
    mrouted(&d, MroutedRequest::GetPimNeighbors, |e| match e {
        MroutedEvent::PimNeighbors(v) => Ok(v),
        other => Err(other),
    })
    .await
}

#[utoipa::path(get, path = "/v1/pim/rp", tag = "show", summary = "The PIM RP-Set of every routing table", responses((status = 200, body = Vec<PimRpEntry>), (status = 503, body = ErrorBody, description = "nos-mrouted is not running")))]
pub async fn pim_rp(State(d): State<Daemons>) -> ApiResult<Json<Vec<PimRpEntry>>> {
    mrouted(&d, MroutedRequest::GetPimRp, |e| match e {
        MroutedEvent::PimRp(v) => Ok(v),
        other => Err(other),
    })
    .await
}

/// The query of `GET /v1/pim/rp-hash`.
#[derive(Deserialize)]
pub struct RpHashQuery {
    table: String,
    group: IpAddr,
}

#[utoipa::path(get, path = "/v1/pim/rp-hash", tag = "show", summary = "The RP the PIM hash picks for one group (RFC 7761 section 4.7.1)", params(("table" = String, Query, description = "routing table"), ("group" = String, Query, description = "multicast group address")), responses((status = 200, body = PimRpHash), (status = 400, body = ErrorBody, description = "bad group address"), (status = 404, body = ErrorBody, description = "no multicast routing in the table"), (status = 503, body = ErrorBody, description = "nos-mrouted is not running")))]
pub async fn pim_rp_hash(
    State(d): State<Daemons>,
    Query(q): Query<RpHashQuery>,
) -> ApiResult<Json<PimRpHash>> {
    let req = MroutedRequest::GetPimRpHash {
        table: q.table.clone(),
        group: q.group,
    };
    match d.service(ServiceRef::Mrouted, req).await? {
        MroutedEvent::PimRpHash(Some(h)) => Ok(Json(h)),
        MroutedEvent::PimRpHash(None) => Err(ApiError::NotFound(format!(
            "no multicast routing in table '{}'",
            q.table
        ))),
        other => Err(unexpected("nos-mrouted", &other)),
    }
}

#[utoipa::path(get, path = "/v1/pim/bsr", tag = "show", summary = "PIM Bootstrap Router state of every routing table and family", responses((status = 200, body = Vec<PimBsrState>), (status = 503, body = ErrorBody, description = "nos-mrouted is not running")))]
pub async fn pim_bsr(State(d): State<Daemons>) -> ApiResult<Json<Vec<PimBsrState>>> {
    mrouted(&d, MroutedRequest::GetPimBsr, |e| match e {
        MroutedEvent::PimBsr(v) => Ok(v),
        other => Err(other),
    })
    .await
}

#[cfg(test)]
mod acl_tests {
    use nos_proto::schema::AclAction;

    use super::*;

    fn acl(name: &str) -> AclStatus {
        AclStatus {
            name: name.into(),
            default_action: AclAction::Deny,
            default_packets: 0,
            default_bytes: 0,
            levels: 0,
            filters: 2,
            attached: vec![],
            rules: vec![],
        }
    }

    #[test]
    fn a_wrong_acld_reply_is_a_bad_gateway() {
        assert!(matches!(
            unexpected("nos-acld", &AclEvent::Ack),
            ApiError::BadGateway(m) if m == "nos-acld sent an unexpected reply: Ack"
        ));
    }

    #[test]
    fn a_named_acl_is_found_or_is_a_404() {
        assert_eq!(one_acl(vec![acl("EDGE")], "EDGE").unwrap().name, "EDGE");
        assert!(matches!(
            one_acl(vec![], "EDGE"),
            Err(ApiError::NotFound(m)) if m == "no acl 'EDGE'"
        ));
    }
}
