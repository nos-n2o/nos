//! The gNMI service against a real `ConfigStore` behind `nos-configd`'s own
//! IPC server, a fake watchdog broker and fake `nos-bgpd`/`nos-interfaced`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, Stream, StreamExt};
use nos_config::{Config, ConfigStore, ListenAddr};
use nos_daemon::pool::Daemons;
use nos_daemon::serve::PeerUser;
use nos_gnmi::pb::{self, g_nmi_server::GNmi};
use nos_gnmi::service::Gnmi;
use nos_pki::testing::shared;
use nos_proto::bgp::{BgpSessionState, PeerSummary};
use nos_proto::{
    BgpEvent, BgpInstance, BgpRequest, InterfaceEvent, InterfaceRequest, IpcCodec, MacsecEvent,
    MacsecRequest, MacsecStatus, OspfEvent, OspfRequest, QosEvent, QosRequest, QosStatus,
    ServiceRef, User, UserRole, VrrpEvent, VrrpRequest, WatchdogEvent, WatchdogRequest,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio_util::codec::{FramedRead, FramedWrite};
use tonic::{Code, Request};

const ADMIN: &str = "tester";
const READER: &str = "reader";
const PASSWORD: &str = "secret";
const PEER: &str = "10.0.0.2";

/// A request/reply fake, `handler` per request, forever.
fn serve<Req, Ev>(
    path: &Path,
    who: (&str, &str),
    handler: impl Fn(Req) -> Ev + Send + Sync + 'static,
) where
    Req: DeserializeOwned + Send + 'static,
    Ev: Serialize + Send + 'static,
{
    let listener = shared().identity(who.0, who.1).listen(path).unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            let handler = handler.clone();
            tokio::spawn(async move {
                let (r, w) = tokio::io::split(stream);
                let mut reader = FramedRead::new(r, IpcCodec::<Req>::default());
                let mut writer = FramedWrite::new(w, IpcCodec::<Ev>::default());
                while let Some(Ok(req)) = reader.next().await {
                    if writer.send(handler(req)).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
}

/// `nos-bgpd`: `GetSummary` answers the peer in the state `up` says; every
/// `SubscribePeers` gets a snapshot, then another each time `change` fires.
fn bgp(path: &Path, up: Arc<AtomicBool>, change: Arc<Notify>) {
    let listener = shared().identity("bgpd", "r1").listen(path).unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            tokio::spawn(bgp_connection(stream, up.clone(), change.clone()));
        }
    });
}

async fn bgp_connection(stream: nos_pki::Stream, up: Arc<AtomicBool>, change: Arc<Notify>) {
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<BgpRequest>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<BgpEvent>::default());
    while let Some(Ok(req)) = reader.next().await {
        match req {
            BgpRequest::GetSummary => {
                let summary = BgpEvent::Summary(vec![peer(up.load(Ordering::SeqCst))]);
                if writer.send(summary).await.is_err() {
                    return;
                }
            }
            BgpRequest::SubscribePeers => loop {
                let snapshot = BgpEvent::PeerSnapshot(vec![peer(up.load(Ordering::SeqCst))]);
                if writer.send(snapshot).await.is_err() {
                    return;
                }
                change.notified().await;
            },
            other => panic!("unexpected {other:?}"),
        }
    }
}

fn peer(up: bool) -> PeerSummary {
    use nos_proto::bgp::{BgpBfdState, MessageCounts, PeerIdleStatus};
    PeerSummary {
        remote_address: PEER.parse().unwrap(),
        peer_group: "g".into(),
        shutdown: false,
        remote_as: Some(65001),
        remote_bgp_id: None,
        state: if up {
            BgpSessionState::Established
        } else {
            BgpSessionState::Idle
        },
        uptime_secs: None,
        negotiated_hold_time: None,
        negotiated_keepalive: None,
        dynamic: false,
        listen_range: None,
        interface: None,
        ra_age_secs: None,
        allowas_in: None,
        as_override: false,
        remove_private_as: None,
        default_originate: None,
        refresh_tokens: None,
        local_role: None,
        remote_role: None,
        ao_current_key: None,
        ao_rnext_key: None,
        ao_packets_good: None,
        ao_packets_bad: None,
        ao_packets_key_not_found: None,
        max_prefix_held: false,
        accepted_prefixes: None,
        graceful_restart: None,
        stale_prefixes: 0,
        llgr_stale_prefixes: 0,
        status: PeerIdleStatus::None,
        msg_received: MessageCounts::default(),
        msg_sent: MessageCounts::default(),
        messages_received: 0,
        messages_sent: 0,
        last_notification_sent: None,
        last_notification_received: None,
        last_reset_reason: None,
        flap_count: 0,
        disabled_families: vec![],
        received_prefixes: None,
        advertised_prefixes: None,
        negotiated: None,
        local_address: None,
        local_port: None,
        bfd_state: BgpBfdState::None,
    }
}

/// `nos-interfaced`: `GetInterfaces` answers none; `SubscribeLinks` sends a
/// snapshot, then another each time `links` fires.
fn interfaced(path: &Path, links: Arc<Notify>) {
    let listener = shared().identity("interfaced", "").listen(path).unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            tokio::spawn(interfaced_connection(stream, links.clone()));
        }
    });
}

async fn interfaced_connection(stream: nos_pki::Stream, links: Arc<Notify>) {
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<InterfaceRequest>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<InterfaceEvent>::default());
    while let Some(Ok(req)) = reader.next().await {
        match req {
            InterfaceRequest::GetInterfaces => {
                if writer
                    .send(InterfaceEvent::Interfaces(vec![]))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            InterfaceRequest::SubscribeLinks => loop {
                let snapshot = InterfaceEvent::LinkSnapshot {
                    observed: true,
                    links: vec![],
                };
                if writer.send(snapshot).await.is_err() {
                    return;
                }
                links.notified().await;
            },
            other => panic!("unexpected {other:?}"),
        }
    }
}

struct Fixture {
    gnmi: Gnmi,
    links: Arc<Notify>,
    up: Arc<AtomicBool>,
    change: Arc<Notify>,
    dir: tempfile::TempDir,
}

#[allow(
    clippy::unused_async,
    reason = "the spawned fakes need the test runtime"
)]
async fn fixture() -> Fixture {
    fixture_without(&[]).await
}

/// `fixture`, with the broker not knowing the daemons in `down`.
#[allow(
    clippy::unused_async,
    reason = "the spawned fakes need the test runtime"
)]
async fn fixture_without(down: &[ServiceRef]) -> Fixture {
    shared().install("restd", "rt1");
    let dir = tempfile::tempdir().unwrap();
    let config_socket = dir.path().join("config.sock");
    let config = Config {
        users: vec![
            User {
                name: ADMIN.into(),
                password: PASSWORD.into(),
                ..Default::default()
            },
            User {
                name: READER.into(),
                password: PASSWORD.into(),
                role: UserRole::ReadOnly,
            },
        ],
        routing_tables: vec![nos_proto::RoutingTable {
            name: "rt1".into(),
            gnmi_api: Some(nos_proto::GnmiApi {
                address: "10.9.9.9".parse().unwrap(),
                port: 9339,
            }),
            ..Default::default()
        }],
        ospf_instances: vec![nos_proto::OspfInstance {
            name: "o1".into(),
            router_id: "2.2.2.2".parse().unwrap(),
            ..Default::default()
        }],
        bgp_instances: vec![BgpInstance {
            name: "r1".into(),
            asn: 65000,
            ..Default::default()
        }],
        ..Config::default()
    };
    ConfigStore::new(config, None)
        .start_ipc_server(
            &ListenAddr::Unix(config_socket.clone()),
            &shared().identity("configd", ""),
        )
        .unwrap();
    let (bgp_socket, if_socket) = (dir.path().join("bgp.sock"), dir.path().join("if.sock"));
    let (up, change) = (Arc::new(AtomicBool::new(true)), Arc::new(Notify::new()));
    bgp(&bgp_socket, up.clone(), change.clone());
    let links = Arc::new(Notify::new());
    interfaced(&if_socket, links.clone());
    let paths: Vec<PathBuf> = ["qos", "macsec", "vrrp"]
        .iter()
        .map(|n| dir.path().join(format!("{n}.sock")))
        .collect();
    serve(&paths[0], ("qosd", ""), |_: QosRequest| {
        QosEvent::Status(QosStatus { interfaces: vec![] })
    });
    serve(&paths[1], ("macsecd", ""), |_: MacsecRequest| {
        MacsecEvent::Status(MacsecStatus { links: vec![] })
    });
    let ospf_socket = dir.path().join("ospf.sock");
    serve(&ospf_socket, ("ospfd", "o1"), |_: OspfRequest| {
        OspfEvent::Neighbors(vec![])
    });
    serve(&paths[2], ("vrrpd", ""), |_: VrrpRequest| {
        VrrpEvent::Routers(vec![])
    });
    let services: Vec<(ServiceRef, PathBuf)> = vec![
        (ServiceRef::BgpInstance("r1".into()), bgp_socket),
        (ServiceRef::Interfaces, if_socket),
        (ServiceRef::Qos, paths[0].clone()),
        (ServiceRef::Macsec, paths[1].clone()),
        (ServiceRef::Vrrp, paths[2].clone()),
        (ServiceRef::OspfInstance("o1".into()), ospf_socket),
    ];
    let services: Vec<_> = services
        .into_iter()
        .filter(|(s, _)| !down.contains(s))
        .collect();
    let watchdog_socket = dir.path().join("watchdog.sock");
    serve(
        &watchdog_socket,
        ("watchdog", ""),
        move |req: WatchdogRequest| match req {
            WatchdogRequest::ResolveEndpoint { service } => services
                .iter()
                .find(|(s, _)| *s == service)
                .map_or(WatchdogEvent::NotAvailable, |(_, p)| {
                    WatchdogEvent::Endpoint(p.clone())
                }),
            WatchdogRequest::RestCertCheck { serial, .. } if serial != "revoked" => {
                WatchdogEvent::RestSessionLive { claim: None }
            }
            WatchdogRequest::RestCertCheck { .. } => WatchdogEvent::Denied("expired".into()),
            other => panic!("the fake broker does not handle {other:?}"),
        },
    );
    Fixture {
        gnmi: Gnmi::new(Daemons::new(watchdog_socket, config_socket)),
        up,
        change,
        links,
        dir,
    }
}

/// A request as `nos_daemon::serve` would deliver it for `user`'s certificate.
fn as_user<T>(user: &str, msg: T) -> Request<T> {
    let mut r = Request::new(msg);
    r.extensions_mut()
        .insert(PeerUser(Some(user.into()), Some("live".into()), None));
    r
}

fn path(elems: &[(&str, &[(&str, &str)])]) -> pb::Path {
    pb::Path {
        elem: elems
            .iter()
            .map(|(n, k)| pb::PathElem {
                name: (*n).into(),
                key: k.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect(),
            })
            .collect(),
        ..Default::default()
    }
}

fn json_of(n: &pb::Notification) -> Value {
    use pb::typed_value::Value as V;
    match n.update[0].val.as_ref().unwrap().value.as_ref().unwrap() {
        V::JsonVal(b) | V::JsonIetfVal(b) => serde_json::from_slice(b).unwrap(),
        other => panic!("{other:?}"),
    }
}

async fn get(
    f: &Fixture,
    user: &str,
    p: pb::Path,
    kind: pb::get_request::DataType,
) -> Result<Value, tonic::Status> {
    let r = f
        .gnmi
        .get(as_user(
            user,
            pb::GetRequest {
                path: vec![p],
                r#type: kind as i32,
                encoding: pb::Encoding::JsonIetf as i32,
                ..Default::default()
            },
        ))
        .await?
        .into_inner();
    assert_eq!(r.notification.len(), 1, "{r:?}");
    Ok(json_of(&r.notification[0]))
}

fn json_val(v: &Value) -> pb::TypedValue {
    pb::TypedValue {
        value: Some(pb::typed_value::Value::JsonIetfVal(
            serde_json::to_vec(v).unwrap(),
        )),
    }
}

fn set_hostname(v: &Value) -> pb::SetRequest {
    pb::SetRequest {
        update: vec![pb::Update {
            path: Some(path(&[("hostname", &[])])),
            val: Some(json_val(v)),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn subscribe(
    list: pb::SubscriptionList,
) -> impl Stream<Item = Result<pb::SubscribeRequest, tonic::Status>> + Unpin {
    futures::stream::iter([Ok(pb::SubscribeRequest {
        request: Some(pb::subscribe_request::Request::Subscribe(list)),
        ..Default::default()
    })])
    .chain(futures::stream::pending())
}

fn sub(p: pb::Path, mode: pb::SubscriptionMode) -> pb::Subscription {
    pb::Subscription {
        path: Some(p),
        mode: mode as i32,
        ..Default::default()
    }
}

#[allow(
    deprecated,
    reason = "the proto still has the deprecated Error response"
)]
async fn next(
    s: &mut (impl Stream<Item = Result<pb::SubscribeResponse, tonic::Status>> + Unpin),
) -> Option<pb::Notification> {
    use pb::subscribe_response::Response;
    let m = tokio::time::timeout(Duration::from_secs(10), s.next())
        .await
        .expect("a message within the failure bound")
        .expect("the stream is open")
        .expect("no error");
    match m.response.unwrap() {
        Response::Update(n) => Some(n),
        Response::SyncResponse(_) => None,
        other @ Response::Error(_) => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn capabilities_need_a_certificate_and_name_both_models() {
    let f = fixture().await;
    let e = f
        .gnmi
        .capabilities(Request::new(pb::CapabilityRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unauthenticated);
    let mut revoked = Request::new(pb::CapabilityRequest::default());
    revoked
        .extensions_mut()
        .insert(PeerUser(Some(ADMIN.into()), Some("revoked".into()), None));
    assert_eq!(
        f.gnmi.capabilities(revoked).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    // A certificate for a user the config does not have.
    let e = f
        .gnmi
        .capabilities(as_user("ghost", pb::CapabilityRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unauthenticated);
    let r = f
        .gnmi
        .capabilities(as_user(ADMIN, pb::CapabilityRequest::default()))
        .await
        .unwrap()
        .into_inner();
    let names: Vec<_> = r.supported_models.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["nos-config", "nos-state"]);
    assert!(r
        .supported_encodings
        .contains(&(pb::Encoding::JsonIetf as i32)));
}

#[tokio::test]
async fn get_reads_config_and_state() {
    use pb::get_request::DataType as D;
    let f = fixture().await;
    let pin = get(
        &f,
        ADMIN,
        path(&[("routing-table", &[("name", "rt1")]), ("gnmi-api", &[])]),
        D::Config,
    )
    .await
    .unwrap();
    assert_eq!(pin, json!({"address": "10.9.9.9", "port": 9339}));
    let state = get(
        &f,
        ADMIN,
        path(&[
            ("bgp", &[]),
            ("instance", &[("name", "r1")]),
            ("neighbor", &[("remote-address", PEER)]),
            ("state", &[]),
        ]),
        D::All,
    )
    .await
    .unwrap();
    assert_eq!(state, json!("Established"));
    // The empty path is both trees; secrets stay masked, state is per root.
    let all = f
        .gnmi
        .get(as_user(ADMIN, pb::GetRequest::default()))
        .await
        .unwrap()
        .into_inner();
    let origins: Vec<_> = all
        .notification
        .iter()
        .map(|n| n.update[0].path.as_ref().unwrap().origin.clone())
        .collect();
    assert_eq!(origins, ["nos-config", "nos-state"]);
    // Errors: unknown path, wildcard, bad origin, encoding, state asked as config.
    let code = |r: Result<Value, tonic::Status>| r.unwrap_err().code();
    assert_eq!(
        code(get(&f, ADMIN, path(&[("nope", &[])]), D::Config).await),
        Code::NotFound
    );
    assert_eq!(
        code(get(&f, ADMIN, path(&[("bgp", &[]), ("*", &[])]), D::All).await),
        Code::InvalidArgument
    );
    let mut odd = path(&[("bgp", &[])]);
    odd.origin = "openconfig".into();
    assert_eq!(
        code(get(&f, ADMIN, odd, D::All).await),
        Code::InvalidArgument
    );
    let e = f
        .gnmi
        .get(as_user(
            ADMIN,
            pb::GetRequest {
                path: vec![path(&[("bgp", &[])])],
                encoding: pb::Encoding::Proto as i32,
                ..Default::default()
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unimplemented);
    let none = f
        .gnmi
        .get(as_user(
            ADMIN,
            pb::GetRequest {
                path: vec![path(&[("bgp", &[])])],
                r#type: D::Config as i32,
                ..Default::default()
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(none.notification.len(), 0);
}

#[tokio::test]
async fn set_commits_one_transaction_or_nothing() {
    use pb::get_request::DataType as D;
    let f = fixture().await;
    let r = f
        .gnmi
        .set(as_user(ADMIN, set_hostname(&json!("gnmi-host"))))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.response.len(), 1);
    assert_eq!(
        r.response[0].op,
        pb::update_result::Operation::Update as i32
    );
    let host = get(&f, ADMIN, path(&[("hostname", &[])]), D::Config)
        .await
        .unwrap();
    assert_eq!(host, json!("gnmi-host"));
    // Replace and delete in one request; an object update merges.
    let req = pb::SetRequest {
        replace: vec![pb::Update {
            path: Some(path(&[("hostname", &[])])),
            val: Some(json_val(&json!("again"))),
            ..Default::default()
        }],
        update: vec![pb::Update {
            path: Some(path(&[
                ("routing-table", &[("name", "rt1")]),
                ("gnmi-api", &[]),
            ])),
            val: Some(json_val(&json!({"port": 9340}))),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r = f.gnmi.set(as_user(ADMIN, req)).await.unwrap().into_inner();
    let ops: Vec<_> = r.response.iter().map(|u| u.op).collect();
    assert_eq!(
        ops,
        [
            pb::update_result::Operation::Replace as i32,
            pb::update_result::Operation::Update as i32
        ]
    );
    let pin = get(
        &f,
        ADMIN,
        path(&[("routing-table", &[("name", "rt1")]), ("gnmi-api", &[])]),
        D::Config,
    )
    .await
    .unwrap();
    assert_eq!(pin, json!({"address": "10.9.9.9", "port": 9340}));
    // A bad value refuses the whole request; nothing changed.
    let bad = pb::SetRequest {
        update: set_hostname(&json!(42)).update,
        delete: vec![path(&[
            ("routing-table", &[("name", "rt1")]),
            ("gnmi-api", &[]),
        ])],
        ..Default::default()
    };
    let e = f.gnmi.set(as_user(ADMIN, bad)).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e:?}");
    let pin = get(
        &f,
        ADMIN,
        path(&[("routing-table", &[("name", "rt1")]), ("gnmi-api", &[])]),
        D::Config,
    )
    .await
    .unwrap();
    assert_eq!(pin["port"], 9340);
    // The state tree and the root are read-only.
    let mut s = set_hostname(&json!("x"));
    s.update[0].path = Some(path(&[("bgp", &[])]));
    assert_eq!(
        f.gnmi.set(as_user(ADMIN, s)).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    let mut s = set_hostname(&json!("x"));
    s.update[0].path = Some(pb::Path::default());
    assert_eq!(
        f.gnmi.set(as_user(ADMIN, s)).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    let mut s = set_hostname(&json!("x"));
    s.union_replace = s.update.clone();
    assert_eq!(
        f.gnmi.set(as_user(ADMIN, s)).await.unwrap_err().code(),
        Code::Unimplemented
    );
}

#[tokio::test]
async fn a_read_only_user_reads_and_cannot_set() {
    use pb::get_request::DataType as D;
    let f = fixture().await;
    get(&f, READER, path(&[("bgp", &[])]), D::State)
        .await
        .unwrap();
    let e = f
        .gnmi
        .set(as_user(READER, set_hostname(&json!("nope"))))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e:?}");
    let host = get(&f, READER, path(&[("hostname", &[])]), D::Config)
        .await
        .unwrap();
    assert_ne!(host, json!("nope"));
}

fn list(mode: pb::subscription_list::Mode, subs: Vec<pb::Subscription>) -> pb::SubscriptionList {
    pb::SubscriptionList {
        subscription: subs,
        mode: mode as i32,
        encoding: pb::Encoding::JsonIetf as i32,
        ..Default::default()
    }
}

#[tokio::test]
async fn once_and_poll_answer_then_sync() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let mut s = f
        .gnmi
        .subscribe_with(subscribe(list(
            Mode::Once,
            vec![sub(
                path(&[("interfaces", &[])]),
                pb::SubscriptionMode::Sample,
            )],
        )))
        .await
        .unwrap();
    assert_eq!(
        json_of(&next(&mut s).await.unwrap()),
        json!({"interface": []})
    );
    assert!(next(&mut s).await.is_none());
    assert!(s.next().await.is_none(), "ONCE ends after the sync");

    // POLL: initial + sync, then one more round per Poll message.
    let first = pb::SubscribeRequest {
        request: Some(pb::subscribe_request::Request::Subscribe(list(
            Mode::Poll,
            vec![sub(
                path(&[("interfaces", &[])]),
                pb::SubscriptionMode::Sample,
            )],
        ))),
        ..Default::default()
    };
    let poll = pb::SubscribeRequest {
        request: Some(pb::subscribe_request::Request::Poll(pb::Poll::default())),
        ..Default::default()
    };
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Ok(first)).await.unwrap();
    let mut s = f.gnmi.subscribe_with(tokio_stream_of(rx)).await.unwrap();
    assert!(next(&mut s).await.is_some());
    assert!(next(&mut s).await.is_none());
    tx.send(Ok(poll)).await.unwrap();
    assert!(next(&mut s).await.is_some());
    assert!(next(&mut s).await.is_none());
}

fn tokio_stream_of(
    mut rx: tokio::sync::mpsc::Receiver<Result<pb::SubscribeRequest, tonic::Status>>,
) -> impl Stream<Item = Result<pb::SubscribeRequest, tonic::Status>> + Unpin {
    Box::pin(futures::stream::poll_fn(move |cx| rx.poll_recv(cx)))
}

#[tokio::test]
async fn on_change_follows_the_peer_state() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let bgp = path(&[("bgp", &[])]);
    let mut s = f
        .gnmi
        .subscribe_with(subscribe(list(
            Mode::Stream,
            vec![sub(bgp, pb::SubscriptionMode::OnChange)],
        )))
        .await
        .unwrap();
    let state = |n: &pb::Notification| json_of(n)["instance"][0]["neighbor"][0]["state"].clone();
    assert_eq!(state(&next(&mut s).await.unwrap()), json!("Established"));
    assert!(next(&mut s).await.is_none(), "sync after the initial state");
    f.up.store(false, Ordering::SeqCst);
    f.change.notify_waiters();
    assert_eq!(state(&next(&mut s).await.unwrap()), json!("Idle"));
    f.up.store(true, Ordering::SeqCst);
    f.change.notify_waiters();
    assert_eq!(state(&next(&mut s).await.unwrap()), json!("Established"));
}

#[tokio::test]
async fn sample_repeats_and_updates_only_skips_the_initial_state() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let mut every_second = sub(path(&[("interfaces", &[])]), pb::SubscriptionMode::Sample);
    every_second.sample_interval = 1_000_000_000;
    let mut s = f
        .gnmi
        .subscribe_with(subscribe(list(Mode::Stream, vec![every_second])))
        .await
        .unwrap();
    assert!(next(&mut s).await.is_some());
    assert!(next(&mut s).await.is_none());
    // One interval later (the 1 s floor): the same value again.
    assert!(next(&mut s).await.is_some());
    // updates_only: sync first, no initial notification.
    let mut l = list(
        Mode::Stream,
        vec![sub(
            path(&[("interfaces", &[])]),
            pb::SubscriptionMode::Sample,
        )],
    );
    l.updates_only = true;
    let mut s = f.gnmi.subscribe_with(subscribe(l)).await.unwrap();
    assert!(next(&mut s).await.is_none());
}

#[tokio::test]
async fn subscribe_refuses_what_it_cannot_serve() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let refused = |l: pb::SubscriptionList| {
        let f = &f;
        async move {
            f.gnmi
                .subscribe_with(subscribe(l))
                .await
                .err()
                .map(|e| e.code())
        }
    };
    // No push source for qos.
    assert_eq!(
        refused(list(
            Mode::Stream,
            vec![sub(path(&[("qos", &[])]), pb::SubscriptionMode::OnChange)]
        ))
        .await,
        Some(Code::InvalidArgument)
    );
    assert_eq!(
        refused(list(Mode::Once, vec![])).await,
        Some(Code::InvalidArgument)
    );
    let mut proto = list(
        Mode::Once,
        vec![sub(path(&[("bgp", &[])]), pb::SubscriptionMode::Sample)],
    );
    proto.encoding = pb::Encoding::Proto as i32;
    assert_eq!(refused(proto).await, Some(Code::Unimplemented));
    // The first message must be a SubscriptionList.
    let poll = futures::stream::iter([Ok(pb::SubscribeRequest {
        request: Some(pb::subscribe_request::Request::Poll(pb::Poll::default())),
        ..Default::default()
    })]);
    assert_eq!(
        f.gnmi.subscribe_with(poll).await.err().map(|e| e.code()),
        Some(Code::InvalidArgument)
    );
    let empty = futures::stream::empty();
    assert_eq!(
        f.gnmi.subscribe_with(empty).await.err().map(|e| e.code()),
        Some(Code::InvalidArgument)
    );
}

#[tokio::test]
async fn every_state_root_is_one_daemon_query() {
    use pb::get_request::DataType as D;
    let f = fixture().await;
    for (root, want) in [
        ("qos", json!({"interfaces": []})),
        ("macsec", json!({"links": []})),
        ("vrrp", json!({"router": []})),
        (
            "ospf",
            json!({"instance": [{"name": "o1", "neighbor": []}]}),
        ),
        ("interfaces", json!({"interface": []})),
    ] {
        let got = get(&f, ADMIN, path(&[(root, &[])]), D::State)
            .await
            .unwrap();
        assert_eq!(got, want, "{root}");
    }
}

#[tokio::test]
async fn a_broker_that_is_down_fails_closed() {
    let f = fixture().await;
    let down = Gnmi::new(Daemons::new(
        f.dir.path().join("nobody.sock"),
        f.dir.path().join("config.sock"),
    ));
    let e = down
        .capabilities(as_user(ADMIN, pb::CapabilityRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
}

#[tokio::test]
async fn the_listener_binds_what_the_table_pins() {
    let f = fixture().await;
    let listener = nos_gnmi::service::listener("rt1".into(), f.gnmi.daemons.clone());
    assert_eq!(listener.noun, "gnmi api");
    let want = |table: &'static str| {
        let (l, d) = (&listener, &f.gnmi.daemons);
        async move { (l.want)(d, table).await }
    };
    let pinned = want("rt1").await;
    assert_eq!(pinned, Some(Some(("10.9.9.9".parse().unwrap(), 9339))));
    assert_eq!(want("no-such-table").await, Some(None));
    // A config that cannot be read keeps the current listener (`None`).
    let dead = Daemons::new(f.dir.path().join("a.sock"), f.dir.path().join("b.sock"));
    assert_eq!((listener.want)(&dead, "rt1").await, None);
}

#[tokio::test]
async fn on_change_on_the_config_follows_a_commit() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let host = path(&[("hostname", &[])]);
    let mut s = f
        .gnmi
        .subscribe_with(subscribe(list(
            Mode::Stream,
            vec![sub(host, pb::SubscriptionMode::TargetDefined)],
        )))
        .await
        .unwrap();
    let first = next(&mut s).await.unwrap();
    assert_ne!(json_of(&first), json!("changed-by-set"));
    assert!(next(&mut s).await.is_none());
    f.gnmi
        .set(as_user(ADMIN, set_hostname(&json!("changed-by-set"))))
        .await
        .unwrap();
    assert_eq!(
        json_of(&next(&mut s).await.unwrap()),
        json!("changed-by-set")
    );
}

#[tokio::test]
async fn on_change_on_interfaces_follows_the_link_stream_without_noise() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let mut s = f
        .gnmi
        .subscribe_with(subscribe(list(
            Mode::Stream,
            vec![sub(
                path(&[("interfaces", &[])]),
                pb::SubscriptionMode::OnChange,
            )],
        )))
        .await
        .unwrap();
    assert!(next(&mut s).await.is_some());
    assert!(next(&mut s).await.is_none());
    // A link event that changes nothing reads the same value: nothing is sent.
    f.links.notify_waiters();
    let quiet = tokio::time::timeout(Duration::from_millis(500), s.next()).await;
    assert!(quiet.is_err(), "an unchanged value was sent");
}

#[tokio::test]
async fn a_read_that_fails_ends_the_stream_with_its_status() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let bad = path(&[("no-such-config-node", &[])]);
    // ONCE: the error is the only message.
    let mut s = f
        .gnmi
        .subscribe_with(subscribe(list(
            Mode::Once,
            vec![sub(bad.clone(), pb::SubscriptionMode::Sample)],
        )))
        .await
        .unwrap();
    assert_eq!(s.next().await.unwrap().unwrap_err().code(), Code::NotFound);
    // STREAM and POLL: the same, before any sync.
    for mode in [Mode::Stream, Mode::Poll] {
        let mut s = f
            .gnmi
            .subscribe_with(subscribe(list(
                mode,
                vec![sub(bad.clone(), pb::SubscriptionMode::Sample)],
            )))
            .await
            .unwrap();
        assert_eq!(
            s.next().await.unwrap().unwrap_err().code(),
            Code::NotFound,
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn a_client_that_hangs_up_frees_its_stream_slot() {
    use pb::subscription_list::Mode;
    let f = fixture().await;
    let sample = || {
        vec![sub(
            path(&[("interfaces", &[])]),
            pb::SubscriptionMode::Sample,
        )]
    };
    // 256 streams fit, the next is refused; dropping them frees the slots.
    let mut open = Vec::new();
    for _ in 0..256 {
        open.push(
            f.gnmi
                .subscribe_with(subscribe(list(Mode::Stream, sample())))
                .await
                .unwrap(),
        );
    }
    let full = f
        .gnmi
        .subscribe_with(subscribe(list(Mode::Stream, sample())))
        .await;
    assert_eq!(full.err().unwrap().code(), Code::ResourceExhausted);
    drop(open);
    let mut freed = false;
    for _ in 0..100 {
        if f.gnmi
            .subscribe_with(subscribe(list(Mode::Stream, sample())))
            .await
            .is_ok()
        {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(freed, "the slots were not freed");
}

#[tokio::test]
async fn a_set_with_scalar_values_and_a_missing_value() {
    use pb::get_request::DataType as D;
    let f = fixture().await;
    let mut req = set_hostname(&json!("x"));
    req.update[0].val = Some(pb::TypedValue {
        value: Some(pb::typed_value::Value::StringVal("scalar-host".into())),
    });
    f.gnmi.set(as_user(ADMIN, req)).await.unwrap();
    let host = get(&f, ADMIN, path(&[("hostname", &[])]), D::Config)
        .await
        .unwrap();
    assert_eq!(host, json!("scalar-host"));
    let mut req = set_hostname(&json!("x"));
    req.update[0].val = None;
    assert_eq!(
        f.gnmi.set(as_user(ADMIN, req)).await.unwrap_err().code(),
        Code::InvalidArgument
    );
}

#[tokio::test]
async fn a_daemon_that_is_not_running_is_unavailable_and_left_out_of_the_whole_state() {
    use pb::get_request::DataType as D;
    let f = fixture_without(&[ServiceRef::Vrrp]).await;
    let e = get(&f, ADMIN, path(&[("vrrp", &[])]), D::State)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
    let mut all = path(&[]);
    all.origin = "nos-state".into();
    let whole = get(&f, ADMIN, all, D::State).await.unwrap();
    let roots: Vec<_> = whole.as_object().unwrap().keys().cloned().collect();
    assert_eq!(roots, ["bgp", "interfaces", "macsec", "ospf", "qos"]);
}

/// The tonic glue end to end without a socket: a framed gRPC `Subscribe` (ONCE)
/// through the axum router the daemon serves, with the connection's `PeerUser`.
#[tokio::test]
async fn the_grpc_router_serves_a_framed_subscribe() {
    use prost::Message;
    use tonic::codegen::http::{header, Request as HttpRequest};
    use tower::ServiceExt;
    let f = fixture().await;
    let router = nos_gnmi::service::listener("rt1".into(), f.gnmi.daemons.clone()).router;
    let req = pb::SubscribeRequest {
        request: Some(pb::subscribe_request::Request::Subscribe(list(
            pb::subscription_list::Mode::Once,
            vec![sub(
                path(&[("interfaces", &[])]),
                pb::SubscriptionMode::Sample,
            )],
        ))),
        ..Default::default()
    };
    let body = req.encode_to_vec();
    let mut framed = vec![0u8];
    framed.extend((u32::try_from(body.len()).unwrap()).to_be_bytes());
    framed.extend(body);
    let mut http = HttpRequest::builder()
        .method("POST")
        .uri("/gnmi.gNMI/Subscribe")
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .body(axum::body::Body::from(framed))
        .unwrap();
    http.extensions_mut()
        .insert(PeerUser(Some(ADMIN.into()), Some("live".into()), None));
    let resp = router.oneshot(http).await.unwrap();
    assert_eq!(resp.status(), 200);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    // Two messages: the interface list, then the sync marker.
    let mut at = 0;
    let mut got = Vec::new();
    while at + 5 <= bytes.len() && bytes[at] == 0 {
        let len = u32::from_be_bytes(bytes[at + 1..at + 5].try_into().unwrap()) as usize;
        got.push(pb::SubscribeResponse::decode(&bytes[at + 5..at + 5 + len]).unwrap());
        at += 5 + len;
    }
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(matches!(
        got[0].response,
        Some(pb::subscribe_response::Response::Update(_))
    ));
    assert!(matches!(
        got[1].response,
        Some(pb::subscribe_response::Response::SyncResponse(true))
    ));
}
