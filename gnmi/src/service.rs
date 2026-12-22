//! The gNMI service: `Capabilities`, `Get`, `Set` and `Subscribe`.
//!
//! Every RPC is authenticated by the connection's client certificate
//! (`nos_daemon::serve::verify`, the same check as REST, per RPC). `Set` is one
//! `nos-configd` transaction per request; `nos-configd` refuses a role that may
//! not edit, which is `PERMISSION_DENIED` here.

use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{Stream, StreamExt};
use nos_daemon::pool::{CallError, Daemons};
use nos_daemon::serve::{verify, AuthFail, PeerUser};
use nos_proto::{
    Actor, BgpRequest, Event, InterfaceRequest, Request as CfgRequest, ServiceRef, TransactionBase,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tonic::{Request, Response, Status, Streaming};

use crate::model::{self, PathFail, ReadFail, Root, Store, Target};
use crate::pb::{self, g_nmi_server::GNmi};

/// Smallest `sample_interval` (the issue's floor): a lower one is raised to it.
pub const MIN_SAMPLE: Duration = Duration::from_secs(1);
/// `sample_interval` 0 and `TARGET_DEFINED` without a push source.
pub const DEFAULT_SAMPLE: Duration = Duration::from_secs(10);
/// Subscriptions per `SubscriptionList`, and `Subscribe` RPCs per process.
pub const MAX_SUBSCRIPTIONS: usize = 64;
/// Concurrent `Subscribe` RPCs (a cap per process, not per client).
pub const MAX_STREAMS: usize = 256;

/// The service; one per listener.
#[derive(Clone)]
pub struct Gnmi {
    /// IPC pool.
    pub daemons: Daemons,
    streams: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Gnmi {
    /// A service over `daemons`.
    pub fn new(daemons: Daemons) -> Self {
        Self {
            daemons,
            streams: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS)),
        }
    }

    async fn authn<T>(&self, req: &Request<T>) -> Result<PeerUser, Status> {
        let peer = req.extensions().get::<PeerUser>().cloned();
        verify(&self.daemons, peer).await.map_err(|e| match e {
            AuthFail::Unauthorized => Status::unauthenticated(
                "a client certificate is required (POST /v1/login on the REST API to get one)",
            ),
            AuthFail::Call(e) => call_status(e),
        })
    }
}

fn actor(p: &PeerUser) -> Option<Actor> {
    p.0.clone().map(|name| Actor { name, claim: p.2 })
}

/// A daemon error as a gRPC status. The detail of an unreachable daemon is
/// generic by construction (no path leaves the box).
pub fn call_status(e: CallError) -> Status {
    match e {
        CallError::Unavailable(m) => {
            tracing::warn!(detail = %m, "gnmi: daemon unavailable");
            Status::unavailable("a daemon this request needs is not running")
        }
        CallError::BadGateway(m) => {
            tracing::warn!(detail = %m, "gnmi: bad reply from a daemon");
            Status::internal("a daemon sent an unexpected reply")
        }
        CallError::GatewayTimeout(_) => {
            Status::deadline_exceeded("a daemon did not answer in time")
        }
        CallError::Config(m) if m.starts_with("forbidden") => Status::permission_denied(m),
        CallError::Config(m) => Status::invalid_argument(m),
    }
}

fn read_status(e: ReadFail) -> Status {
    match e {
        ReadFail::NotFound(m) => Status::not_found(m),
        ReadFail::Invalid(m) => Status::invalid_argument(m),
        ReadFail::Call(e) => call_status(e),
    }
}

fn path_status(e: PathFail) -> Status {
    match e {
        PathFail::Invalid(m) => Status::invalid_argument(m),
        PathFail::Origin(o) => {
            Status::invalid_argument(format!("unknown origin '{o}' (nos-config or nos-state)"))
        }
    }
}

fn now_ns() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    )
    .unwrap_or(i64::MAX)
}

/// How a value is encoded on the wire; PROTO, ASCII and BYTES are refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Enc {
    /// `JSON`.
    Json,
    /// `JSON_IETF`.
    JsonIetf,
}

/// The encoding a request asks for.
pub fn encoding(raw: i32) -> Result<Enc, Status> {
    match pb::Encoding::try_from(raw) {
        Ok(pb::Encoding::Json) => Ok(Enc::Json),
        Ok(pb::Encoding::JsonIetf) => Ok(Enc::JsonIetf),
        Ok(other) => Err(Status::unimplemented(format!(
            "encoding {other:?} is not supported (JSON, JSON_IETF)"
        ))),
        Err(_) => Err(Status::invalid_argument(format!("unknown encoding {raw}"))),
    }
}

fn typed(v: &Value, enc: Enc) -> pb::TypedValue {
    use pb::typed_value::Value as V;
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    pb::TypedValue {
        value: Some(match enc {
            Enc::Json => V::JsonVal(bytes),
            Enc::JsonIetf => V::JsonIetfVal(bytes),
        }),
    }
}

fn json_of(v: &pb::TypedValue) -> Result<Value, Status> {
    use pb::typed_value::Value as V;
    match &v.value {
        Some(V::JsonVal(b) | V::JsonIetfVal(b)) => serde_json::from_slice(b)
            .map_err(|e| Status::invalid_argument(format!("value is not JSON: {e}"))),
        Some(V::StringVal(s)) => Ok(Value::String(s.clone())),
        Some(V::BoolVal(b)) => Ok(Value::Bool(*b)),
        Some(V::UintVal(n)) => Ok(Value::from(*n)),
        Some(V::IntVal(n)) => Ok(Value::from(*n)),
        _ => Err(Status::unimplemented(
            "only JSON, JSON_IETF and scalar values are supported",
        )),
    }
}

/// One notification: the value at `path` (as asked) under `prefix`.
fn notification(
    prefix: Option<&pb::Path>,
    path: &pb::Path,
    value: &Value,
    enc: Enc,
) -> pb::Notification {
    pb::Notification {
        timestamp: now_ns(),
        prefix: prefix.cloned(),
        update: vec![pb::Update {
            path: Some(path.clone()),
            val: Some(typed(value, enc)),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// `Get`'s data type against a tree: `CONFIG` is the config tree, `STATE` and
/// `OPERATIONAL` the state tree, `ALL` both.
fn wanted(kind: i32, store: Store) -> bool {
    use pb::get_request::DataType as D;
    matches!(
        (D::try_from(kind).unwrap_or(D::All), store),
        (D::All, _) | (D::Config, Store::Config) | (D::State | D::Operational, Store::State(_))
    )
}

type Resp<T> = Result<Response<T>, Status>;

#[tonic::async_trait]
impl GNmi for Gnmi {
    async fn capabilities(
        &self,
        req: Request<pb::CapabilityRequest>,
    ) -> Resp<pb::CapabilityResponse> {
        self.authn(&req).await?;
        let version = nos_proto::version::VERSION.to_string();
        let model = |name: &str| pb::ModelData {
            name: name.into(),
            organization: "NOS".into(),
            version: version.clone(),
        };
        Ok(Response::new(pb::CapabilityResponse {
            supported_models: vec![model(model::ORIGIN_CONFIG), model(model::ORIGIN_STATE)],
            supported_encodings: vec![pb::Encoding::Json as i32, pb::Encoding::JsonIetf as i32],
            g_nmi_version: "0.10.0".into(),
            ..Default::default()
        }))
    }

    async fn get(&self, req: Request<pb::GetRequest>) -> Resp<pb::GetResponse> {
        self.authn(&req).await?;
        let r = req.into_inner();
        let enc = encoding(r.encoding)?;
        let mut paths = r.path.clone();
        if paths.is_empty() {
            paths.push(pb::Path::default());
        }
        let mut out = Vec::new();
        for path in &paths {
            // An empty path with data type ALL is both trees.
            let mut targets = vec![model::resolve(r.prefix.as_ref(), path).map_err(path_status)?];
            if path.elem.is_empty() && r.prefix.is_none() && path.origin.is_empty() {
                let (c, s) = (Store::Config, Store::State(None));
                targets = vec![c, s]
                    .into_iter()
                    .map(|store| Target {
                        store,
                        segs: vec![],
                    })
                    .collect();
            }
            for t in targets.iter().filter(|t| wanted(r.r#type, t.store)) {
                let v = model::read(&self.daemons, t).await.map_err(read_status)?;
                let mut shown = path.clone();
                if shown.elem.is_empty() && shown.origin.is_empty() {
                    shown.origin = match t.store {
                        Store::Config => model::ORIGIN_CONFIG,
                        Store::State(_) => model::ORIGIN_STATE,
                    }
                    .into();
                }
                out.push(notification(r.prefix.as_ref(), &shown, &v, enc));
            }
        }
        Ok(Response::new(pb::GetResponse {
            notification: out,
            ..Default::default()
        }))
    }

    async fn set(&self, req: Request<pb::SetRequest>) -> Resp<pb::SetResponse> {
        let peer = self.authn(&req).await?;
        let r = req.into_inner();
        if !r.union_replace.is_empty() {
            return Err(Status::unimplemented("union_replace is not supported"));
        }
        let results = set(&self.daemons, actor(&peer), &r).await?;
        Ok(Response::new(pb::SetResponse {
            prefix: r.prefix,
            response: results,
            timestamp: now_ns(),
            ..Default::default()
        }))
    }

    type SubscribeStream =
        Pin<Box<dyn Stream<Item = Result<pb::SubscribeResponse, Status>> + Send>>;

    async fn subscribe(
        &self,
        req: Request<Streaming<pb::SubscribeRequest>>,
    ) -> Resp<Self::SubscribeStream> {
        self.authn(&req).await?;
        Ok(Response::new(self.subscribe_with(req.into_inner()).await?))
    }
}

impl Gnmi {
    /// `Subscribe` over any stream of requests (a test feeds a channel).
    pub async fn subscribe_with<S>(
        &self,
        mut inbound: S,
    ) -> Result<<Self as GNmi>::SubscribeStream, Status>
    where
        S: Stream<Item = Result<pb::SubscribeRequest, Status>> + Unpin + Send + 'static,
    {
        let permit = self
            .streams
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("too many open subscriptions"))?;
        let first = inbound
            .next()
            .await
            .ok_or_else(|| Status::invalid_argument("empty Subscribe stream"))??;
        let Some(pb::subscribe_request::Request::Subscribe(list)) = first.request else {
            return Err(Status::invalid_argument(
                "the first SubscribeRequest must carry a SubscriptionList",
            ));
        };
        let plan = Plan::new(&list)?;
        let (tx, rx) = mpsc::channel(64);
        let daemons = self.daemons.clone();
        tokio::spawn(async move {
            let _permit = permit;
            run(daemons, plan, inbound, tx).await;
        });
        Ok(Box::pin(
            tonic::codegen::tokio_stream::wrappers::ReceiverStream::new(rx),
        ))
    }
}

/// The listener of one routing table: serves the gNMI service on the address
/// its `gnmi_api` pins, once it is bound in the table's VRF.
pub fn listener(table: String, daemons: Daemons) -> nos_daemon::serve::Listener {
    let want: nos_daemon::serve::Want = Box::new(|d, table| {
        Box::pin(async move {
            match d.gnmi_api(table).await {
                Ok(api) => Some(api.map(|a| (a.address, a.port))),
                Err(e) => {
                    tracing::debug!(error = ?e, "could not read config; keeping current listener");
                    None
                }
            }
        })
    });
    nos_daemon::serve::Listener {
        table,
        router: tonic::service::Routes::new(pb::g_nmi_server::GNmiServer::new(Gnmi::new(
            daemons.clone(),
        )))
        .into_axum_router(),
        daemons,
        noun: "gnmi api",
        listening_evt: "gnmi-api-listening",
        want,
    }
}

/// One validated `Subscription`.
struct Sub {
    path: pb::Path,
    target: Target,
    mode: SubMode,
    suppress_redundant: bool,
}

#[derive(Clone, Copy)]
enum SubMode {
    Sample(Duration),
    OnChange,
}

/// A validated `SubscriptionList`.
struct Plan {
    prefix: Option<pb::Path>,
    mode: pb::subscription_list::Mode,
    enc: Enc,
    updates_only: bool,
    subs: Vec<Sub>,
}

/// Whether a push source exists for `ON_CHANGE` on `t` (`change_source`).
fn has_source(t: &Target) -> bool {
    match t.store {
        Store::Config => true,
        Store::State(Some(r)) => r.has_change_source(),
        Store::State(None) => false,
    }
}

impl Plan {
    fn new(list: &pb::SubscriptionList) -> Result<Self, Status> {
        use pb::subscription_list::Mode;
        let mode = Mode::try_from(list.mode)
            .map_err(|_| Status::invalid_argument(format!("unknown mode {}", list.mode)))?;
        let enc = encoding(list.encoding)?;
        if list.subscription.is_empty() {
            return Err(Status::invalid_argument("no subscription"));
        }
        if list.subscription.len() > MAX_SUBSCRIPTIONS {
            return Err(Status::resource_exhausted(format!(
                "at most {MAX_SUBSCRIPTIONS} subscriptions per list"
            )));
        }
        let mut subs = Vec::new();
        for s in &list.subscription {
            let path = s.path.clone().unwrap_or_default();
            let target = model::resolve(list.prefix.as_ref(), &path).map_err(path_status)?;
            let interval = match s.sample_interval {
                0 => DEFAULT_SAMPLE,
                ns => Duration::from_nanos(ns).max(MIN_SAMPLE),
            };
            let sm = pb::SubscriptionMode::try_from(s.mode).map_err(|_| {
                Status::invalid_argument(format!("unknown subscription mode {}", s.mode))
            })?;
            let push = has_source(&target);
            let mode = match sm {
                pb::SubscriptionMode::OnChange if !push => {
                    return Err(Status::invalid_argument(
                        "ON_CHANGE is available for the config tree, bgp and interfaces",
                    ))
                }
                pb::SubscriptionMode::OnChange => SubMode::OnChange,
                pb::SubscriptionMode::TargetDefined if push => SubMode::OnChange,
                pb::SubscriptionMode::Sample | pb::SubscriptionMode::TargetDefined => {
                    SubMode::Sample(interval)
                }
            };
            subs.push(Sub {
                path,
                target,
                mode,
                suppress_redundant: s.suppress_redundant,
            });
        }
        Ok(Plan {
            prefix: list.prefix.clone(),
            mode,
            enc,
            updates_only: list.updates_only,
            subs,
        })
    }
}

type Out = mpsc::Sender<Result<pb::SubscribeResponse, Status>>;

fn update(n: pb::Notification) -> pb::SubscribeResponse {
    pb::SubscribeResponse {
        response: Some(pb::subscribe_response::Response::Update(n)),
        ..Default::default()
    }
}

fn sync() -> pb::SubscribeResponse {
    pb::SubscribeResponse {
        response: Some(pb::subscribe_response::Response::SyncResponse(true)),
        ..Default::default()
    }
}

/// Sends every subscription's current value; `false` when the client left or a
/// read failed (the failure is sent as the stream's status).
async fn send_all(d: &Daemons, plan: &Plan, out: &Out) -> bool {
    for s in &plan.subs {
        match model::read(d, &s.target).await {
            Ok(v) => {
                let n = notification(plan.prefix.as_ref(), &s.path, &v, plan.enc);
                if out.send(Ok(update(n))).await.is_err() {
                    return false;
                }
            }
            Err(e) => {
                let _ = out.send(Err(read_status(e))).await;
                return false;
            }
        }
    }
    true
}

async fn run<S: Stream<Item = Result<pb::SubscribeRequest, Status>> + Unpin + Send + 'static>(
    d: Daemons,
    plan: Plan,
    mut inbound: S,
    out: Out,
) {
    use pb::subscription_list::Mode;
    match plan.mode {
        Mode::Once => {
            if send_all(&d, &plan, &out).await {
                let _ = out.send(Ok(sync())).await;
            }
        }
        Mode::Poll => {
            if !send_all(&d, &plan, &out).await || out.send(Ok(sync())).await.is_err() {
                return;
            }
            while let Some(Ok(msg)) = inbound.next().await {
                if let Some(pb::subscribe_request::Request::Poll(_)) = msg.request
                    && (!send_all(&d, &plan, &out).await || out.send(Ok(sync())).await.is_err())
                {
                    return;
                }
            }
        }
        Mode::Stream => stream(d, plan, inbound, out).await,
    }
}

async fn stream<S: Stream<Item = Result<pb::SubscribeRequest, Status>> + Unpin + Send>(
    d: Daemons,
    plan: Plan,
    mut inbound: S,
    out: Out,
) {
    // The value each subscription last sent: the baseline of ON_CHANGE and of
    // `suppress_redundant`. `updates_only` still reads it, but sends nothing.
    let mut last: Vec<Option<Value>> = Vec::new();
    for s in &plan.subs {
        match model::read(&d, &s.target).await {
            Ok(v) => {
                if !plan.updates_only {
                    let n = notification(plan.prefix.as_ref(), &s.path, &v, plan.enc);
                    if out.send(Ok(update(n))).await.is_err() {
                        return;
                    }
                }
                last.push(Some(v));
            }
            Err(e) => {
                let _ = out.send(Err(read_status(e))).await;
                return;
            }
        }
    }
    if out.send(Ok(sync())).await.is_err() {
        return;
    }
    let plan = std::sync::Arc::new(plan);
    let mut tasks = Vec::new();
    for (i, last) in last.into_iter().enumerate() {
        let (d, plan, out) = (d.clone(), plan.clone(), out.clone());
        tasks.push(tokio::spawn(follow(d, plan, i, last, out)));
    }
    // The client ends the call (or sends nothing more): stop every follower.
    loop {
        tokio::select! {
            m = inbound.next() => if !matches!(m, Some(Ok(_))) { break },
            () = out.closed() => break,
        }
    }
    for t in tasks {
        t.abort();
    }
}

/// One subscription's follow-up notifications.
async fn follow(
    daemons: Daemons,
    plan: std::sync::Arc<Plan>,
    index: usize,
    mut last: Option<Value>,
    out: Out,
) {
    let sub = &plan.subs[index];
    let mut trigger = match sub.mode {
        SubMode::Sample(every) => {
            let (tx, rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
                loop {
                    tick.tick().await;
                    if tx.send(()).await.is_err() {
                        break;
                    }
                }
            });
            rx
        }
        SubMode::OnChange => change_source(&daemons, &sub.target).await,
    };
    while trigger.recv().await.is_some() {
        let value = match model::read(&daemons, &sub.target).await {
            Ok(value) => value,
            // A daemon that went away is not an error of the stream: the next
            // trigger tries again.
            Err(ReadFail::Call(_)) => continue,
            Err(e) => {
                let _ = out.send(Err(read_status(e))).await;
                return;
            }
        };
        let same = last.as_ref() == Some(&value);
        let skip = same && (matches!(sub.mode, SubMode::OnChange) || sub.suppress_redundant);
        if skip {
            continue;
        }
        let note = notification(plan.prefix.as_ref(), &sub.path, &value, plan.enc);
        if out.send(Ok(update(note))).await.is_err() {
            return;
        }
        last = Some(value);
    }
}

/// A channel that fires when the thing `t` reads may have changed: any config
/// commit, any BGP peer state change, any link change. Coalesced (one pending
/// trigger is enough: the reader re-reads). The forwarding tasks end when the
/// channel's receiver is dropped.
async fn change_source(d: &Daemons, t: &Target) -> mpsc::Receiver<()> {
    let (tx, rx) = mpsc::channel(1);
    match t.store {
        Store::Config => {
            if let Ok(stream) =
                nos_pki::connect(&d.config_socket, nos_proto::Role::Configd, "").await
            {
                forward(
                    stream,
                    CfgRequest::Subscribe,
                    nos_proto::IpcCodec::<Event>::default(),
                    tx,
                );
            }
        }
        Store::State(Some(Root::Interfaces)) => {
            if let Ok((r, w)) = d
                .open_stream::<_, nos_proto::InterfaceEvent>(
                    ServiceRef::Interfaces,
                    InterfaceRequest::SubscribeLinks,
                )
                .await
            {
                pump(r, w, tx);
            }
        }
        Store::State(Some(Root::Bgp)) => {
            let names = d
                .names(CfgRequest::ListBgpInstances)
                .await
                .unwrap_or_default();
            for n in names {
                if let Ok((r, w)) = d
                    .open_stream::<_, nos_proto::BgpEvent>(
                        ServiceRef::BgpInstance(n),
                        BgpRequest::SubscribePeers,
                    )
                    .await
                {
                    pump(r, w, tx.clone());
                }
            }
        }
        Store::State(_) => {}
    }
    rx
}

/// Forwards every event of a subscribed stream as one trigger; the write half
/// stays open (the daemon takes a closed connection as the client leaving).
fn pump<Ev: Send + 'static, W: Send + 'static>(
    mut reader: impl Stream<Item = Result<Ev, std::io::Error>> + Unpin + Send + 'static,
    writer: W,
    tx: mpsc::Sender<()>,
) {
    tokio::spawn(async move {
        let _keep = writer;
        while let Some(Ok(_)) = reader.next().await {
            match tx.try_send(()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(())) => {}
                Err(mpsc::error::TrySendError::Closed(())) => break,
            }
        }
    });
}

/// `pump` over a raw stream that first needs its request written.
fn forward<
    Rq: serde::Serialize + Send + 'static,
    Ev: serde::de::DeserializeOwned + Send + 'static,
>(
    stream: nos_pki::Stream,
    req: Rq,
    codec: nos_proto::IpcCodec<Ev>,
    tx: mpsc::Sender<()>,
) {
    use futures::SinkExt;
    tokio::spawn(async move {
        let (r, w) = tokio::io::split(stream);
        let mut w = tokio_util::codec::FramedWrite::new(w, nos_proto::IpcCodec::<Rq>::default());
        if w.send(req).await.is_err() {
            return;
        }
        let r = tokio_util::codec::FramedRead::new(r, codec);
        pump(r, w, tx);
    });
}

/// `Set`: deletes, then replaces, then updates, in one transaction. Nothing is
/// visible unless the commit succeeds; a failure discards the transaction.
async fn set(
    d: &Daemons,
    who: Option<Actor>,
    r: &pb::SetRequest,
) -> Result<Vec<pb::UpdateResult>, Status> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!(
        "gnmi-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let snap = match d
        .config(CfgRequest::OpenTransaction {
            name: name.clone(),
            base: TransactionBase::Current,
            actor: who.clone(),
        })
        .await
        .map_err(call_status)?
    {
        Event::Transaction(s) => s,
        other => {
            return Err(call_status(nos_daemon::pool::unexpected(
                "nos-configd",
                &other,
            )))
        }
    };
    let res = edit(
        d,
        who.as_ref(),
        r,
        &name,
        serde_json::to_value(&snap.config).unwrap_or_default(),
    )
    .await;
    if res.is_err() {
        let _ = d
            .config(CfgRequest::DiscardTransaction {
                name,
                if_match: None,
            })
            .await;
    }
    res
}

/// The config path a `Set` path names (config tree only).
fn config_segs(prefix: Option<&pb::Path>, path: &pb::Path) -> Result<Vec<String>, Status> {
    let t = model::resolve(prefix, path).map_err(path_status)?;
    match t.store {
        Store::Config if !t.segs.is_empty() => Ok(t.segs),
        Store::Config => Err(Status::invalid_argument("a Set path may not be the root")),
        Store::State(_) => Err(Status::invalid_argument("the state tree is read-only")),
    }
}

/// `update` semantics: object members merge, anything else is replaced.
fn merge(cur: &Value, new: Value) -> Value {
    match (cur, new) {
        (Value::Object(a), Value::Object(b)) => {
            let mut out = a.clone();
            for (k, v) in b {
                let m = out.get(&k).map_or(v.clone(), |c| merge(c, v));
                out.insert(k, m);
            }
            Value::Object(out)
        }
        (_, new) => new,
    }
}

async fn edit(
    d: &Daemons,
    who: Option<&Actor>,
    r: &pb::SetRequest,
    name: &str,
    root: Value,
) -> Result<Vec<pb::UpdateResult>, Status> {
    use pb::update_result::Operation;
    let mut results = Vec::new();
    let mut put = |path: &pb::Path, op: Operation| {
        results.push(pb::UpdateResult {
            path: Some(path.clone()),
            op: op as i32,
            ..Default::default()
        });
    };
    let mut edits: Vec<(Vec<String>, Option<Value>)> = Vec::new();
    for p in &r.delete {
        edits.push((config_segs(r.prefix.as_ref(), p)?, None));
        put(p, Operation::Delete);
    }
    for (list, merging) in [(&r.replace, false), (&r.update, true)] {
        for u in list {
            let p = u.path.clone().unwrap_or_default();
            let segs = config_segs(r.prefix.as_ref(), &p)?;
            let val = u
                .val
                .as_ref()
                .ok_or_else(|| Status::invalid_argument("an update without a value"))?;
            let mut v = json_of(val)?;
            if merging && let Ok(cur) = nos_proto::config_path::get(&root, &segs) {
                v = merge(cur, v);
            }
            edits.push((segs, Some(v)));
            put(
                &p,
                if merging {
                    Operation::Update
                } else {
                    Operation::Replace
                },
            );
        }
    }
    for (path, value) in edits {
        match d
            .config(CfgRequest::EditTransactionPath {
                name: name.to_string(),
                path,
                value: value.map(|v| v.to_string()),
                if_match: None,
                position: None,
                actor: who.cloned(),
            })
            .await
            .map_err(call_status)?
        {
            Event::TransactionEdit { .. } => {}
            other => {
                return Err(call_status(nos_daemon::pool::unexpected(
                    "nos-configd",
                    &other,
                )))
            }
        }
    }
    match d
        .config(CfgRequest::CommitTransaction {
            name: name.to_string(),
            if_match: None,
            actor: who.cloned(),
            confirm_timeout: None,
        })
        .await
        .map_err(call_status)?
    {
        Event::Committed { .. } => Ok(results),
        other => Err(call_status(nos_daemon::pool::unexpected(
            "nos-configd",
            &other,
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tonic::Code;

    #[test]
    fn update_merges_objects_and_replaces_scalars() {
        let cur = json!({"a": {"x": 1, "y": 2}, "b": 1});
        assert_eq!(
            merge(&cur, json!({"a": {"y": 3}, "c": 4})),
            json!({"a": {"x": 1, "y": 3}, "b": 1, "c": 4})
        );
        assert_eq!(merge(&json!(1), json!(2)), json!(2));
        assert_eq!(merge(&json!({"a": 1}), json!([1])), json!([1]));
    }

    #[test]
    fn only_json_encodings_are_served() {
        assert_eq!(encoding(0).unwrap(), Enc::Json);
        assert_eq!(encoding(4).unwrap(), Enc::JsonIetf);
        for raw in [1, 2, 3] {
            assert_eq!(
                encoding(raw).unwrap_err().code(),
                tonic::Code::Unimplemented
            );
        }
        assert_eq!(
            encoding(99).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn data_type_picks_the_tree() {
        let all = pb::get_request::DataType::All as i32;
        let cfg = pb::get_request::DataType::Config as i32;
        let st = pb::get_request::DataType::State as i32;
        assert!(wanted(all, Store::Config) && wanted(all, Store::State(None)));
        assert!(wanted(cfg, Store::Config) && !wanted(cfg, Store::State(None)));
        assert!(!wanted(st, Store::Config) && wanted(st, Store::State(Some(Root::Bgp))));
    }

    fn sub(path: &str, mode: pb::SubscriptionMode) -> pb::Subscription {
        pb::Subscription {
            path: Some(pb::Path {
                elem: path
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(|n| pb::PathElem {
                        name: n.into(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }),
            mode: mode as i32,
            ..Default::default()
        }
    }

    #[test]
    fn subscription_plan_validates_modes_and_floors_the_interval() {
        let list = |s: pb::Subscription| pb::SubscriptionList {
            subscription: vec![s],
            ..Default::default()
        };
        let mut s = sub("/qos", pb::SubscriptionMode::Sample);
        s.sample_interval = 1;
        let p = Plan::new(&list(s)).unwrap();
        assert!(matches!(p.subs[0].mode, SubMode::Sample(d) if d == MIN_SAMPLE));
        // No push source for qos: ON_CHANGE is refused, TARGET_DEFINED samples.
        let e = Plan::new(&list(sub("/qos", pb::SubscriptionMode::OnChange)))
            .err()
            .unwrap();
        assert_eq!(e.code(), tonic::Code::InvalidArgument);
        let p = Plan::new(&list(sub("/qos", pb::SubscriptionMode::TargetDefined))).unwrap();
        assert!(matches!(p.subs[0].mode, SubMode::Sample(d) if d == DEFAULT_SAMPLE));
        let p = Plan::new(&list(sub("/bgp", pb::SubscriptionMode::TargetDefined))).unwrap();
        assert!(matches!(p.subs[0].mode, SubMode::OnChange));
        let none = pb::SubscriptionList::default();
        assert!(Plan::new(&none).is_err());
    }

    #[test]
    fn scalar_and_json_values_are_read_and_the_rest_is_refused() {
        use pb::typed_value::Value as V;
        let tv = |v: V| pb::TypedValue { value: Some(v) };
        assert_eq!(json_of(&tv(V::StringVal("a".into()))).unwrap(), json!("a"));
        assert_eq!(json_of(&tv(V::BoolVal(true))).unwrap(), json!(true));
        assert_eq!(json_of(&tv(V::UintVal(7))).unwrap(), json!(7));
        assert_eq!(json_of(&tv(V::IntVal(-7))).unwrap(), json!(-7));
        assert_eq!(
            json_of(&tv(V::JsonVal(b"{\"a\":1}".to_vec()))).unwrap(),
            json!({"a": 1})
        );
        let bad = json_of(&tv(V::JsonIetfVal(b"{".to_vec()))).unwrap_err();
        assert_eq!(bad.code(), Code::InvalidArgument);
        let other = json_of(&tv(V::AsciiVal("x".into()))).unwrap_err();
        assert_eq!(other.code(), Code::Unimplemented);
        assert_eq!(
            json_of(&pb::TypedValue::default()).unwrap_err().code(),
            Code::Unimplemented
        );
    }

    #[test]
    fn a_bad_subscription_list_is_refused_with_its_reason() {
        use pb::subscription_list::Mode;
        let one = sub("/bgp", pb::SubscriptionMode::Sample);
        let bad_mode = pb::SubscriptionList {
            subscription: vec![one.clone()],
            mode: 99,
            ..Default::default()
        };
        assert_eq!(
            Plan::new(&bad_mode).err().unwrap().code(),
            Code::InvalidArgument
        );
        let mut odd = one.clone();
        odd.mode = 99;
        let bad_sub = pb::SubscriptionList {
            subscription: vec![odd],
            ..Default::default()
        };
        assert_eq!(
            Plan::new(&bad_sub).err().unwrap().code(),
            Code::InvalidArgument
        );
        let many = pb::SubscriptionList {
            subscription: vec![one; MAX_SUBSCRIPTIONS + 1],
            mode: Mode::Once as i32,
            ..Default::default()
        };
        assert_eq!(
            Plan::new(&many).err().unwrap().code(),
            Code::ResourceExhausted
        );
    }

    #[test]
    fn a_daemon_that_answers_wrongly_is_internal_and_a_read_failure_keeps_its_kind() {
        assert_eq!(
            call_status(CallError::BadGateway("x".into())).code(),
            Code::Internal
        );
        assert_eq!(
            read_status(ReadFail::Invalid("x".into())).code(),
            Code::InvalidArgument
        );
        assert_eq!(
            read_status(ReadFail::Call(CallError::Unavailable("x".into()))).code(),
            Code::Unavailable
        );
    }

    #[test]
    fn errors_map_to_grpc_codes() {
        assert_eq!(
            call_status(CallError::Unavailable("x".into())).code(),
            Code::Unavailable
        );
        assert_eq!(
            call_status(CallError::GatewayTimeout("x".into())).code(),
            Code::DeadlineExceeded
        );
        assert_eq!(
            call_status(CallError::Config("forbidden: no".into())).code(),
            Code::PermissionDenied
        );
        assert_eq!(
            call_status(CallError::Config("bad".into())).code(),
            Code::InvalidArgument
        );
        assert_eq!(
            read_status(ReadFail::NotFound("x".into())).code(),
            Code::NotFound
        );
    }
}
