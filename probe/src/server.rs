//! Binds `--listen-socket` and runs one probe session per request. Only
//! `User` and `Restd` (on a user's behalf) may ask; `nos-configd` says whether
//! that person may probe (read-only may not). The client closing the
//! connection cancels the session (the opposite of a config subscriber).

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_daemon::config::fetch_config;
use nos_daemon::ipc::one_shot;
use nos_daemon::watchdog::resolve_once;
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_probe_socket::Bind;
use nos_proto::{
    Actor, CaptureSpec, Config, Event, IpcCodec, ProbeEvent, ProbeRequest, ProbeSpec, RefusalKind,
    Request, Role, ServiceRef, UserRole,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::bpf;
use crate::limits::{capture_plan, check_destination, plan, CapturePlan, Slots};
use crate::socket::{capture, run, Counters};

/// No wildcard arm: a new request must be classified.
#[must_use]
pub fn allowed(role: Role, request: &ProbeRequest) -> bool {
    match request {
        ProbeRequest::Run { .. } | ProbeRequest::Capture { .. } => {
            matches!(role, Role::User | Role::Restd)
        }
    }
}

type Refusal = (RefusalKind, String);

fn invalid<T>(s: impl Into<String>) -> Result<T, Refusal> {
    Err((RefusalKind::Invalid, s.into()))
}

/// Whom a session is attributed to: a `User` is its certificate (a body actor
/// is ignored); `Restd` vouches for the REST user it names.
#[must_use]
pub fn attribution(
    role: Role,
    cert_name: &str,
    cert_claim: Option<UserRole>,
    body: Option<Actor>,
) -> Option<(String, Option<UserRole>)> {
    match role {
        Role::User => Some((cert_name.to_string(), cert_claim)),
        Role::Restd => body
            .filter(|a| {
                !a.name.is_empty() && a.name.len() <= 64 && !a.name.chars().any(char::is_control)
            })
            .map(|a| (a.name, a.claim)),
        _ => None,
    }
}

/// The socket parameters of a session: VRF device, source address.
pub fn bind_for(
    cfg: &Config,
    table: Option<&str>,
    source: Option<&str>,
    vrf: Option<String>,
) -> Result<Bind, Refusal> {
    if let Some(t) = table
        && !cfg.routing_tables.iter().any(|r| r.name == t)
    {
        return invalid(format!("no routing table {t}"));
    }
    let mut bind = Bind {
        device: vrf,
        ..Bind::default()
    };
    let Some(src) = source else { return Ok(bind) };
    if let Ok(ip) = src.parse::<IpAddr>() {
        bind.source = Some(ip);
        return Ok(bind);
    }
    let Some(i) = cfg.interfaces.iter().find(|i| i.name == src) else {
        return invalid(format!("no interface {src}"));
    };
    if let Some(t) = table
        && i.routing_table.as_deref() != Some(t)
    {
        return invalid(format!("interface {src} is not in routing table {t}"));
    }
    // ponytail: with a routing table the socket binds to the VRF, not the
    // interface; the interface only has to belong to it.
    if table.is_none() {
        bind.device = Some(src.to_string());
    }
    Ok(bind)
}

/// Everything before the first probe: role, policy, name, route, slot.
async fn prepare(
    watchdog: &Path,
    slots: &Slots,
    spec: &ProbeSpec,
    who: &(String, Option<UserRole>),
) -> Result<(crate::limits::Plan, IpAddr, Bind, crate::limits::Slot), Refusal> {
    let unavailable = |s: &str| (RefusalKind::Unavailable, s.to_string());
    let config_socket = resolve_once(watchdog, &ServiceRef::Config)
        .await
        .ok_or_else(|| unavailable("nos-configd is not reachable"))?;
    let Some(Event::UserRole(role)) = one_shot(
        &config_socket,
        Role::Configd,
        Request::GetUserRole {
            name: who.0.clone(),
            claim: who.1,
        },
    )
    .await
    else {
        return Err(unavailable("cannot look up the user's role"));
    };
    if role == UserRole::ReadOnly {
        return Err((
            RefusalKind::Forbidden,
            "probes need operator or admin".to_string(),
        ));
    }
    let cfg = fetch_config(&config_socket)
        .await
        .map_err(|e| unavailable(&format!("config: {e}")))?;
    let plan = plan(spec, &cfg.probe_policy).map_err(|e| (RefusalKind::Invalid, e))?;
    let table = spec.routing_table.as_deref();
    let vrf = match table {
        Some(t) => Some(
            nos_daemon::vrf::vrf_device(watchdog, t)
                .await
                .ok_or_else(|| unavailable(&format!("routing table {t} has no VRF yet")))?,
        ),
        None => None,
    };
    let bind = bind_for(&cfg, table, spec.source.as_deref(), vrf)?;
    let resolver = nos_daemon::dns::resolver(watchdog, &cfg.dns).await;
    let family = match bind.source {
        Some(IpAddr::V4(_)) => nos_dns::Family::V4,
        Some(IpAddr::V6(_)) => nos_dns::Family::V6,
        None => nos_dns::Family::Any,
    };
    let dst = nos_daemon::dns::resolve_host(&resolver, &spec.host, family)
        .await
        .map_err(|e| (RefusalKind::Invalid, format!("dns: {e}")))?
        .first()
        .copied()
        .ok_or((RefusalKind::Invalid, "dns: no address".to_string()))?;
    check_destination(dst).map_err(|e| (RefusalKind::Invalid, e))?;
    if let IpAddr::V6(a) = dst
        && a.segments()[0] & 0xffc0 == 0xfe80
        && bind.device.is_none()
    {
        return invalid("a link-local destination needs source <interface>");
    }
    if bind.source.is_some_and(|s| s.is_ipv6() != dst.is_ipv6()) {
        return invalid("the source and the destination differ in address family");
    }
    let slot = slots
        .acquire(&who.0, cfg.probe_policy.max_sessions)
        .map_err(|e| (RefusalKind::Busy, e))?;
    Ok((plan, dst, bind, slot))
}

/// Whether `name` is a configured interface, subinterface (`eth1.100`) or
/// port aggregate.
#[must_use]
pub fn interface_known(cfg: &Config, name: &str) -> bool {
    cfg.interfaces.iter().any(|i| {
        i.name == name
            || name
                .strip_prefix(&format!("{}.", i.name))
                .and_then(|t| t.parse::<u16>().ok())
                .is_some_and(|t| i.subinterfaces.iter().any(|s| s.tag == t))
    }) || cfg.port_aggregates.iter().any(|p| p.name == name)
}

type Capturing = (
    CapturePlan,
    nos_l2_socket::CaptureSocket,
    crate::limits::Slot,
);

/// Everything before the first packet: admin, limits, filter, interface,
/// slot (one capture per interface), the open and filtering socket.
async fn prepare_capture(
    watchdog: &Path,
    slots: &Slots,
    spec: &CaptureSpec,
    who: &(String, Option<UserRole>),
) -> Result<Capturing, Refusal> {
    let unavailable = |s: String| (RefusalKind::Unavailable, s);
    let config_socket = resolve_once(watchdog, &ServiceRef::Config)
        .await
        .ok_or_else(|| unavailable("nos-configd is not reachable".into()))?;
    // A local user's role is in the config, not in the certificate claim.
    let Some(Event::UserRole(role)) = one_shot(
        &config_socket,
        Role::Configd,
        Request::GetUserRole {
            name: who.0.clone(),
            claim: who.1,
        },
    )
    .await
    else {
        return Err(unavailable("cannot look up the user's role".into()));
    };
    if role != UserRole::Admin {
        return Err((RefusalKind::Forbidden, "capture needs admin".to_string()));
    }
    let plan = capture_plan(spec).map_err(|e| (RefusalKind::Invalid, e))?;
    let prog = bpf::compile(&spec.filter).map_err(|e| (RefusalKind::Invalid, e))?;
    let cfg = fetch_config(&config_socket)
        .await
        .map_err(|e| unavailable(format!("config: {e}")))?;
    if !interface_known(&cfg, &spec.interface) {
        return invalid(format!("no interface {}", spec.interface));
    }
    let slot = slots
        .acquire(
            &format!("capture {}", spec.interface),
            cfg.probe_policy.max_sessions,
        )
        .map_err(|e| (RefusalKind::Busy, e))?;
    let sock = nos_l2_socket::CaptureSocket::open(&spec.interface, &prog, plan.snaplen as usize)
        .map_err(|e| unavailable(format!("cannot capture on {}: {e}", spec.interface)))?;
    Ok((plan, sock, slot))
}

/// Forwards `rx` to the client until `session` ends or the client leaves
/// (closing the connection cancels the session); returns why it ended.
async fn drive<T>(
    session: impl std::future::Future<Output = Result<(), String>>,
    rx: &mut mpsc::Receiver<ProbeEvent>,
    reader: &mut FramedRead<tokio::io::ReadHalf<Stream>, IpcCodec<T>>,
    writer: &mut FramedWrite<tokio::io::WriteHalf<Stream>, IpcCodec<ProbeEvent>>,
) -> String
where
    IpcCodec<T>: tokio_util::codec::Decoder,
{
    tokio::pin!(session);
    let reason = loop {
        tokio::select! {
            r = &mut session => break match r {
                Ok(()) => "completed".to_string(),
                Err(e) => e,
            },
            Some(e) = rx.recv() => {
                if writer.send(e).await.is_err() {
                    break "cancelled".to_string();
                }
            }
            gone = reader.next() => {
                if !matches!(gone, Some(Ok(_))) {
                    break "cancelled".to_string();
                }
            }
        }
    };
    while let Ok(e) = rx.try_recv() {
        if writer.send(e).await.is_err() {
            break;
        }
    }
    reason
}

pub fn start(
    listen_socket: &Path,
    watchdog: PathBuf,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "probe IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, watchdog)))
}

async fn accept_loop(listener: Listener, watchdog: PathBuf) {
    let slots = Slots::default();
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, watchdog.clone(), slots.clone()));
    }
}

async fn serve(incoming: Incoming, watchdog: PathBuf, slots: Slots) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, name)) => handle_connection(stream, role, name, &watchdog, slots).await,
        Err(e) => debug!(error = %e, "probe IPC handshake refused"),
    }
}

async fn handle_connection(
    stream: Stream,
    role: Role,
    name: String,
    watchdog: &Path,
    slots: Slots,
) {
    let cert_claim = stream
        .peer_claim()
        .as_deref()
        .and_then(UserRole::from_claim);
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<ProbeRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<ProbeEvent>::default());
    let Some(Ok(request)) = reader.next().await else {
        return;
    };
    if !allowed(role, &request) {
        warn!(
            role = role.as_str(),
            "probe request refused: this role may not send it"
        );
        return;
    }
    let (spec, actor) = match request {
        ProbeRequest::Run { spec, actor } => (spec, actor),
        ProbeRequest::Capture { spec, actor } => {
            capture_session(
                &mut reader,
                &mut writer,
                spec,
                (role, &name, cert_claim, actor),
                watchdog,
                &slots,
            )
            .await;
            return;
        }
    };
    let Some(who) = attribution(role, &name, cert_claim, actor) else {
        let _ = writer
            .send(ProbeEvent::Refused {
                kind: RefusalKind::Forbidden,
                reason: "no user to attribute the session to".into(),
            })
            .await;
        return;
    };
    let (plan, dst, bind, _slot) = match prepare(watchdog, &slots, &spec, &who).await {
        Ok(p) => p,
        Err((kind, reason)) => {
            info!(user = %who.0, kind = spec.kind.as_str(), reason = %reason, "probe session refused");
            let _ = writer.send(ProbeEvent::Refused { kind, reason }).await;
            return;
        }
    };
    info!(
        user = %who.0, claim = ?who.1, kind = spec.kind.as_str(), dst = %dst,
        table = ?spec.routing_table, source = ?spec.source, count = plan.count,
        "probe session started"
    );
    let (tx, mut rx) = mpsc::channel(64);
    let mut counters = Counters::default();
    let reason = {
        let session = run(&plan, dst, &bind, &tx, &mut counters);
        drive(session, &mut rx, &mut reader, &mut writer).await
    };
    info!(
        user = %who.0, sent = counters.sent, received = counters.received, reason = %reason,
        "probe session ended"
    );
}

type Reader = FramedRead<tokio::io::ReadHalf<Stream>, IpcCodec<ProbeRequest>>;
type Writer = FramedWrite<tokio::io::WriteHalf<Stream>, IpcCodec<ProbeEvent>>;

/// One `monitor traffic` / `GET /v1/capture` session (#1775).
async fn capture_session(
    reader: &mut Reader,
    writer: &mut Writer,
    spec: CaptureSpec,
    (role, name, claim, actor): (Role, &str, Option<UserRole>, Option<Actor>),
    watchdog: &Path,
    slots: &Slots,
) {
    let Some(who) = attribution(role, name, claim, actor) else {
        let _ = writer
            .send(ProbeEvent::Refused {
                kind: RefusalKind::Forbidden,
                reason: "no user to attribute the session to".into(),
            })
            .await;
        return;
    };
    let (plan, sock, _slot) = match prepare_capture(watchdog, slots, &spec, &who).await {
        Ok(p) => p,
        Err((kind, reason)) => {
            info!(user = %who.0, interface = %spec.interface, reason = %reason, "capture refused");
            let _ = writer.send(ProbeEvent::Refused { kind, reason }).await;
            return;
        }
    };
    info!(
        user = %who.0, interface = %spec.interface, terms = spec.filter.len(),
        count = plan.count, snaplen = plan.snaplen, "capture started"
    );
    if writer
        .send(ProbeEvent::CaptureStarted {
            snaplen: plan.snaplen,
        })
        .await
        .is_err()
    {
        return;
    }
    let (tx, mut rx) = mpsc::channel(64);
    let mut counters = Counters::default();
    let reason = {
        let session = capture(&plan, &sock, &tx, &mut counters);
        drive(session, &mut rx, reader, writer).await
    };
    info!(
        user = %who.0, interface = %spec.interface, packets = counters.received, reason = %reason,
        "capture ended"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::RoutingTable;

    #[test]
    fn only_users_and_restd_may_run() {
        let req = ProbeRequest::Run {
            spec: ProbeSpec {
                kind: nos_proto::ProbeKind::Ping,
                host: "192.0.2.1".parse().unwrap(),
                routing_table: None,
                source: None,
                count: None,
                size: None,
                interval_ms: None,
                timeout_ms: None,
                ttl: None,
                max_hops: None,
                queries: None,
                method: None,
                df_bit: false,
            },
            actor: None,
        };
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &req),
                matches!(role, Role::User | Role::Restd),
                "{role:?}"
            );
        }
    }

    #[test]
    fn attribution_rules() {
        let a = |n: &str, c| {
            Some(Actor {
                name: n.into(),
                claim: c,
            })
        };
        let op = Some(UserRole::Operator);
        // A user is its certificate, whatever the body says.
        assert_eq!(
            attribution(Role::User, "bob", op, a("root", None)),
            Some(("bob".into(), op))
        );
        assert_eq!(
            attribution(Role::Restd, "restd", None, a("alice", op)),
            Some(("alice".into(), op))
        );
        assert_eq!(attribution(Role::Restd, "restd", None, None), None);
        assert_eq!(attribution(Role::Restd, "restd", None, a("", None)), None);
        assert_eq!(
            attribution(Role::Restd, "restd", None, a("a\nb", None)),
            None
        );
        assert_eq!(attribution(Role::Bgpd, "x", None, None), None);
    }

    fn cfg() -> Config {
        let mut c = Config::default();
        c.routing_tables.push(RoutingTable {
            name: "rt1".into(),
            ..Default::default()
        });
        c.interfaces.push(nos_proto::schema::Interface {
            name: "eth1".into(),
            routing_table: Some("rt1".into()),
            ..Default::default()
        });
        c.interfaces.push(nos_proto::schema::Interface {
            name: "eth2".into(),
            ..Default::default()
        });
        c
    }

    #[test]
    fn bind_rules() {
        let c = cfg();
        assert!(bind_for(&c, Some("rt9"), None, None).is_err());
        let b = bind_for(&c, Some("rt1"), Some("192.0.2.1"), Some("vrf-rt1".into())).unwrap();
        assert_eq!(b.device.as_deref(), Some("vrf-rt1"));
        assert_eq!(b.source, Some("192.0.2.1".parse().unwrap()));
        assert!(bind_for(&c, None, Some("nope"), None).is_err());
        // An interface outside the table is refused; inside it is accepted.
        assert!(bind_for(&c, Some("rt1"), Some("eth2"), Some("v".into())).is_err());
        let b = bind_for(&c, Some("rt1"), Some("eth1"), Some("v".into())).unwrap();
        assert_eq!(b.device.as_deref(), Some("v"));
        // Without a table the interface is the device.
        let b = bind_for(&c, None, Some("eth2"), None).unwrap();
        assert_eq!(b.device.as_deref(), Some("eth2"));
    }

    fn run_spec() -> ProbeSpec {
        ProbeSpec {
            kind: nos_proto::ProbeKind::Ping,
            host: "192.0.2.1".parse().unwrap(),
            routing_table: None,
            source: None,
            count: None,
            size: None,
            interval_ms: None,
            timeout_ms: None,
            ttl: None,
            max_hops: None,
            queries: None,
            method: None,
            df_bit: false,
        }
    }

    /// One request as `role`; the first event of the answer, if any.
    async fn ask(path: &Path, role: Role, actor: Option<Actor>) -> Option<ProbeEvent> {
        use nos_pki::PeerId;
        let id = nos_pki::testing::shared().identity(role.as_str(), "bob");
        let s = id.connect(path, &PeerId::new("probed", "")).await.unwrap();
        let (r, w) = tokio::io::split(s);
        let mut r = FramedRead::new(r, IpcCodec::<ProbeEvent>::default());
        let mut w = FramedWrite::new(w, IpcCodec::<ProbeRequest>::default());
        w.send(ProbeRequest::Run {
            spec: run_spec(),
            actor,
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), r.next())
            .await
            .expect("connection left open")
            .and_then(Result::ok)
    }

    #[tokio::test]
    async fn the_server_refuses_what_it_cannot_serve() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("probe.sock");
        let id = nos_pki::testing::shared().identity("probed", "");
        let _server = start(&path, tmp.path().join("no-watchdog.sock"), &id).unwrap();
        // A user is attributed, but nos-configd cannot be found.
        let Some(ProbeEvent::Refused { kind, reason }) = ask(&path, Role::User, None).await else {
            panic!("no refusal")
        };
        assert_eq!(kind, RefusalKind::Unavailable);
        assert!(reason.contains("nos-configd"), "{reason}");
        // `Restd` with no actor has nobody to attribute the session to.
        let Some(ProbeEvent::Refused { kind, .. }) = ask(&path, Role::Restd, None).await else {
            panic!("no refusal")
        };
        assert_eq!(kind, RefusalKind::Forbidden);
        // A daemon role gets no answer at all.
        assert!(ask(&path, Role::Bgpd, None).await.is_none());
        // A request that never comes, or a bad handshake, is just dropped.
        let anon = nos_pki::testing::shared().anonymous();
        let _ = anon
            .connect(&path, &nos_pki::PeerId::new("probed", ""))
            .await;
    }

    fn fake<Req, Ev>(role: &str, path: &Path, handler: impl Fn(Req) -> Ev + Send + Sync + 'static)
    where
        Req: serde::de::DeserializeOwned + Send + 'static,
        Ev: serde::Serialize + Send + 'static,
    {
        let listener = nos_pki::testing::shared()
            .identity(role, "")
            .listen(path)
            .unwrap();
        let handler = std::sync::Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let incoming = listener.accept_resilient().await;
                let handler = handler.clone();
                tokio::spawn(async move {
                    let Ok((s, _, _)) = incoming.handshake_as(Role::parse).await else {
                        return;
                    };
                    let (r, w) = tokio::io::split(s);
                    let mut r = FramedRead::new(r, IpcCodec::<Req>::default());
                    let mut w = FramedWrite::new(w, IpcCodec::<Ev>::default());
                    while let Some(Ok(req)) = r.next().await {
                        let _ = w.send(handler(req)).await;
                    }
                });
            }
        });
    }

    /// A probed with a fake watchdog and a fake configd whose answer for the
    /// user's role is `role`; returns the probed socket.
    fn lab(tmp: &Path, role: UserRole, cfg: Config) -> PathBuf {
        use nos_proto::{WatchdogEvent, WatchdogRequest};
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| nos_pki::testing::shared().install("probed", ""));
        let (wd, cs, ps) = (
            tmp.join("wd.sock"),
            tmp.join("cs.sock"),
            tmp.join("probe.sock"),
        );
        let cs2 = cs.clone();
        fake("watchdog", &wd, move |r: WatchdogRequest| match r {
            WatchdogRequest::ResolveEndpoint { .. } => WatchdogEvent::Endpoint(cs2.clone()),
            _ => WatchdogEvent::NotAvailable,
        });
        fake("configd", &cs, move |r: Request| match r {
            Request::GetUserRole { .. } => Event::UserRole(role),
            Request::Get => Event::Config(cfg.clone()),
            _ => Event::Error("unexpected".into()),
        });
        let id = nos_pki::testing::shared().identity("probed", "");
        std::mem::forget(start(&ps, wd, &id).unwrap());
        ps
    }

    async fn first_event(ps: &Path, spec: ProbeSpec) -> ProbeEvent {
        maybe_event(ps, spec).await.expect("closed")
    }

    async fn maybe_event(ps: &Path, spec: ProbeSpec) -> Option<ProbeEvent> {
        use nos_pki::PeerId;
        let id = nos_pki::testing::shared().identity("user", "bob");
        let s = id.connect(ps, &PeerId::new("probed", "")).await.unwrap();
        let (r, w) = tokio::io::split(s);
        let mut r = FramedRead::new(r, IpcCodec::<ProbeEvent>::default());
        let mut w = FramedWrite::new(w, IpcCodec::<ProbeRequest>::default());
        w.send(ProbeRequest::Run { spec, actor: None })
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), r.next())
            .await
            .expect("no event")
            .and_then(Result::ok)
    }

    #[tokio::test]
    async fn a_read_only_user_is_forbidden_and_a_bad_spec_is_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        let ps = lab(tmp.path(), UserRole::ReadOnly, cfg());
        let ProbeEvent::Refused { kind, .. } = first_event(&ps, run_spec()).await else {
            panic!("not refused")
        };
        assert_eq!(kind, RefusalKind::Forbidden);

        let tmp2 = tempfile::tempdir().unwrap();
        let ps = lab(tmp2.path(), UserRole::Operator, cfg());
        let mut bad = run_spec();
        bad.count = Some(100_000);
        let ProbeEvent::Refused { kind, .. } = first_event(&ps, bad).await else {
            panic!("not refused")
        };
        assert_eq!(kind, RefusalKind::Invalid);
        let mut bad = run_spec();
        bad.routing_table = Some("nope".into());
        bad.host = "224.0.0.1".parse().unwrap();
        assert!(matches!(
            first_event(&ps, bad).await,
            ProbeEvent::Refused { .. }
        ));
        // A routing table whose VRF nobody knows yet is unavailable, not a hang.
        let mut vrf = run_spec();
        vrf.routing_table = Some("rt1".into());
        let ProbeEvent::Refused { kind, .. } = first_event(&ps, vrf).await else {
            panic!("not refused")
        };
        assert_eq!(kind, RefusalKind::Unavailable);
        // A link-local destination needs a source interface; a source of the
        // other family is refused.
        let mut ll = run_spec();
        ll.host = "fe80::1".parse().unwrap();
        let ProbeEvent::Refused { reason, .. } = first_event(&ps, ll).await else {
            panic!("not refused")
        };
        assert!(reason.contains("link-local"), "{reason}");
        let mut mixed = run_spec();
        mixed.source = Some("2001:db8::1".into());
        let ProbeEvent::Refused { reason, .. } = first_event(&ps, mixed).await else {
            panic!("not refused")
        };
        assert!(reason.contains("family"), "{reason}");
        let mut unreachable_name = run_spec();
        unreachable_name.host = "no-such-host.invalid".parse().unwrap();
        let ProbeEvent::Refused { reason, .. } = first_event(&ps, unreachable_name).await else {
            panic!("not refused")
        };
        assert!(reason.starts_with("dns"), "{reason}");
    }

    #[tokio::test]
    async fn an_operator_session_starts_and_ends() {
        let tmp = tempfile::tempdir().unwrap();
        let ps = lab(tmp.path(), UserRole::Operator, cfg());
        let mut spec = run_spec();
        spec.count = Some(1);
        spec.timeout_ms = Some(200);
        // Without CAP_NET_RAW the socket cannot open: the session still ends
        // cleanly (a Done or an error reason, never a hang).
        // Any outcome but a hang or a panic is fine.
        let _ = maybe_event(&ps, spec).await;
    }

    #[test]
    fn interfaces_a_capture_may_name() {
        let mut c = cfg();
        c.interfaces[0]
            .subinterfaces
            .push(nos_proto::schema::Subinterface {
                tag: 100,
                ..Default::default()
            });
        for ok in ["eth1", "eth2", "eth1.100"] {
            assert!(interface_known(&c, ok), "{ok}");
        }
        for bad in ["eth9", "eth1.101", "eth1.x", "eth2.100", "lo"] {
            assert!(!interface_known(&c, bad), "{bad}");
        }
    }

    #[test]
    fn capture_is_classified_like_run() {
        let req = ProbeRequest::Capture {
            spec: CaptureSpec {
                interface: "eth1".into(),
                filter: vec![],
                count: None,
                duration_s: None,
                size: None,
            },
            actor: None,
        };
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &req),
                matches!(role, Role::User | Role::Restd),
                "{role:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_capture_needs_an_admin_and_a_known_interface() {
        let cap = |interface: &str| CaptureSpec {
            interface: interface.into(),
            filter: vec![],
            count: None,
            duration_s: None,
            size: None,
        };
        let ask = |ps: PathBuf, spec: CaptureSpec| async move {
            use nos_pki::PeerId;
            let id = nos_pki::testing::shared().identity("user", "bob");
            let s = id.connect(&ps, &PeerId::new("probed", "")).await.unwrap();
            let (r, w) = tokio::io::split(s);
            let mut r = FramedRead::new(r, IpcCodec::<ProbeEvent>::default());
            let mut w = FramedWrite::new(w, IpcCodec::<ProbeRequest>::default());
            w.send(ProbeRequest::Capture { spec, actor: None })
                .await
                .unwrap();
            let ProbeEvent::Refused { kind, reason } =
                tokio::time::timeout(std::time::Duration::from_secs(10), r.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
            else {
                panic!("not refused")
            };
            (kind, reason)
        };
        for role in [UserRole::Operator, UserRole::ReadOnly] {
            let tmp = tempfile::tempdir().unwrap();
            let ps = lab(tmp.path(), role, cfg());
            let (kind, reason) = ask(ps, cap("eth1")).await;
            assert_eq!(kind, RefusalKind::Forbidden);
            assert!(reason.contains("admin"), "{reason}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let ps = lab(tmp.path(), UserRole::Admin, cfg());
        let (kind, reason) = ask(ps.clone(), cap("nope")).await;
        assert_eq!(kind, RefusalKind::Invalid, "{reason}");
        let mut over = cap("eth1");
        over.count = Some(1_000_000);
        assert_eq!(ask(ps.clone(), over).await.0, RefusalKind::Invalid);
        // An unknown configd (no fake) cannot say who the user is.
        let tmp = tempfile::tempdir().unwrap();
        let none = tmp.path().join("probe.sock");
        let id = nos_pki::testing::shared().identity("probed", "");
        let _server = start(&none, tmp.path().join("no-watchdog.sock"), &id).unwrap();
        assert_eq!(ask(none, cap("eth1")).await.0, RefusalKind::Unavailable);
    }
}
