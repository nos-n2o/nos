//! The REST layer against a real `ConfigStore` behind `nos-configd`'s own IPC
//! server (so the path-set semantics tested here are the shipped ones), plus a
//! fake watchdog broker and fake daemons for the show endpoints.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request as HttpRequest, StatusCode};
use axum::Router;
use futures::{SinkExt, StreamExt};
use nos_config::{Config, ConfigStore, ListenAddr};
use nos_pki::testing::shared;
use nos_proto::{
    BfdEvent, BfdRequest, BgpEvent, BgpInstance, BgpRequest, InterfaceEvent, InterfaceRequest,
    IpcCodec, LogEntry, LogEvent, LogLevel, LogRequest, PrefixRoutes, RibEvent, RibRequest,
    RouteEntry, RouteFilter, RouteSourceKind, ServiceRef, User, WatchdogEvent, WatchdogRequest,
    INVALID_CREDENTIALS,
};
use nos_rest::auth::PeerUser;
use nos_rest::{api, ipc::Daemons};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use tokio_util::codec::{FramedRead, FramedWrite};
use tower::ServiceExt;

/// Serves `handler` on `path`, one reply per request, forever. Returns how
/// many connections it has accepted.
fn serve<Req, Ev>(
    path: &Path,
    who: (&str, &str),
    handler: impl Fn(Req) -> Ev + Send + Sync + 'static,
) -> Arc<AtomicUsize>
where
    Req: DeserializeOwned + Send + 'static,
    Ev: Serialize + Send + 'static,
{
    serve_with(path, who, false, handler)
}

/// `serve`, optionally hanging up after every reply — a daemon that restarted
/// between two requests, as far as a pooled connection can tell.
fn serve_with<Req, Ev>(
    path: &Path,
    (role, name): (&str, &str),
    hang_up_after_reply: bool,
    handler: impl Fn(Req) -> Ev + Send + Sync + 'static,
) -> Arc<AtomicUsize>
where
    Req: DeserializeOwned + Send + 'static,
    Ev: Serialize + Send + 'static,
{
    let listener = shared().identity(role, name).listen(path).unwrap();
    let handler = Arc::new(handler);
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let handler = handler.clone();
            tokio::spawn(async move {
                let (r, w) = tokio::io::split(stream);
                let mut reader = FramedRead::new(r, IpcCodec::<Req>::default());
                let mut writer = FramedWrite::new(w, IpcCodec::<Ev>::default());
                while let Some(Ok(req)) = reader.next().await {
                    if writer.send(handler(req)).await.is_err() || hang_up_after_reply {
                        break;
                    }
                }
            });
        }
    });
    accepted
}

/// The process-wide IPC identity is `nos-restd`'s (the real configd only answers
/// `UserExists` to that role); first call wins, later ones are no-ops.
fn as_restd() {
    shared().install("restd", "rt1");
}

/// The one user every fixture's config starts with (clear text here —
/// `ConfigStore::new` hashes it, like a seeded config file).
const USER: &str = "tester";
const PASSWORD: &str = "secret";

struct Fixture {
    app: Router,
    dir: tempfile::TempDir,
}

/// `services` are the fake daemons the broker knows about. `async` only for the
/// tokio context the spawned servers need.
async fn fixture(services: Vec<(ServiceRef, PathBuf)>) -> Fixture {
    fixture_with(services, None).await
}

/// `fixture`, with `nos-configd` saving to `config_file` (relative to the
/// fixture's temp dir) — `None` means no `--config-file`, so `Save` fails.
#[allow(clippy::unused_async)]
async fn fixture_with(services: Vec<(ServiceRef, PathBuf)>, config_file: Option<&str>) -> Fixture {
    as_restd();
    let dir = tempfile::tempdir().unwrap();
    let config_file = config_file.map(|f| dir.path().join(f));
    let config_socket = dir.path().join("config.sock");
    let config = Config {
        users: vec![User {
            name: USER.to_string(),
            password: PASSWORD.to_string(),
            ..Default::default()
        }],
        routing_tables: ["rt1", "rt2"]
            .map(|name| nos_proto::RoutingTable {
                name: name.into(),
                ..Default::default()
            })
            .into(),
        broadcast_domains: [("bd1", true), ("bd2", false)]
            .map(|(name, snoop)| nos_proto::BroadcastDomain {
                name: name.into(),
                igmp_snooping: snoop,
                // bd2 is an EVPN domain: its table is nos-fdbd's.
                vni: (name == "bd2").then_some(5000),
                ..Default::default()
            })
            .into(),
        ..Config::default()
    };
    ConfigStore::new(config, config_file)
        .start_ipc_server(
            &ListenAddr::Unix(config_socket.clone()),
            &shared().identity("configd", ""),
        )
        .unwrap();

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
            // A stand-in CA: one fixed certificate for the right password.
            WatchdogRequest::RestLogin { password, .. } if password == PASSWORD => {
                WatchdogEvent::Issued {
                    cert_der: vec![1, 2, 3],
                    lifetime_secs: 60,
                }
            }
            WatchdogRequest::RestLogin { .. } => {
                WatchdogEvent::Denied(INVALID_CREDENTIALS.to_string())
            }
            // The watchdog's allowlist, reduced to: serial "revoked" is not live.
            // Serials `claimed-<role>` stand for a RADIUS login granting that role.
            WatchdogRequest::RestCertCheck { serial, .. } if serial != "revoked" => {
                WatchdogEvent::RestSessionLive {
                    claim: serial
                        .strip_prefix("claimed-")
                        .and_then(nos_proto::UserRole::from_claim),
                }
            }
            WatchdogRequest::RestCertCheck { .. } => {
                WatchdogEvent::Denied("session expired".to_string())
            }
            WatchdogRequest::RestRenew { serial, .. } if serial == "revoked" => {
                WatchdogEvent::Denied("session expired".to_string())
            }
            WatchdogRequest::RestRenew { user, .. } if user == USER => WatchdogEvent::Issued {
                cert_der: vec![4, 5, 6],
                lifetime_secs: 60,
            },
            WatchdogRequest::RestRenew { .. } => WatchdogEvent::Denied("no such user".to_string()),
            other => panic!("the fake broker does not handle {other:?}"),
        },
    );
    let app = api::router(Daemons::new(watchdog_socket, config_socket));
    Fixture { app, dir }
}

/// The listener pins what the table's `rest_api` says, and keeps the current one
/// when the config cannot be read.
#[tokio::test]
async fn the_listener_wants_the_tables_rest_api() {
    let f = fixture(vec![]).await;
    let daemons = Daemons::new(
        f.dir.path().join("watchdog.sock"),
        f.dir.path().join("config.sock"),
    );
    let l = nos_rest::listen::listener("rt1".into(), &daemons, Router::new());
    assert_eq!(l.noun, "rest api");
    // The fixture's tables pin no REST API.
    assert_eq!((l.want)(&daemons.pool(), "rt1").await, Some(None));
    let dead = Daemons::new(f.dir.path().join("a.sock"), f.dir.path().join("b.sock"));
    assert_eq!((l.want)(&dead.pool(), "rt1").await, None);
}

async fn send(app: &Router, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    send_as(app, method, uri, body, Some(USER)).await
}

/// Like `send`, as the user a verified client certificate would name (`None`
/// = the connection presented no certificate). The listener sets that per
/// connection; TLS itself is covered by `over_tls` below.
async fn send_as(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    user: Option<&str>,
) -> (StatusCode, Value) {
    let (status, _, value) = send_full(app, method, uri, body, user, None).await;
    (status, value)
}

/// `send_as` with one extra request header, also returning the reply's `ETag`.
async fn send_full(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    user: Option<&str>,
    extra: Option<(header::HeaderName, &str)>,
) -> (StatusCode, Option<String>, Value) {
    let mut req = HttpRequest::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .extension(PeerUser(
            user.map(str::to_string),
            user.map(|_| "live".to_string()),
            None,
        ));
    if let Some((name, value)) = extra {
        req = req.header(name, value);
    }
    let req = req
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let etag = resp
        .headers()
        .get(header::ETAG)
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (status, etag, json)
}

/// Status of a request carrying the given headers.
async fn send_headers(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(header::HeaderName, &str)],
) -> StatusCode {
    let mut req = HttpRequest::builder()
        .method(method)
        .uri(uri)
        .extension(PeerUser(
            Some(USER.to_string()),
            Some("live".to_string()),
            None,
        ));
    for (n, v) in headers {
        req = req.header(n, *v);
    }
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

fn bgp_instance(name: &str, asn: u32) -> Value {
    serde_json::to_value(BgpInstance {
        name: name.to_string(),
        router_id: Ipv4Addr::new(1, 1, 1, 1),
        asn,
        peer_groups: Vec::new(),
        peers: Vec::new(),
        cluster_id: None,
        maximum_paths: None,
        maximum_paths_weighted: false,
        confederation: nos_proto::BgpConfederation::default(),
        mac_mobility: nos_proto::BgpMacMobility::default(),
        rpki_caches: Vec::new(),
        bmp_stations: Vec::new(),
        aggregates: Vec::new(),
        graceful_restart: nos_proto::BgpGracefulRestart::default(),
        routing_table: None,
        redistribute_policy: None,
        listen_ranges: Vec::new(),
        listen_limit: None,
        listen_idle: None,
        interface_peers: Vec::new(),
        link_state_sources: Vec::new(),
        link_state_as: None,
    })
    .unwrap()
}

#[tokio::test]
async fn version_reports_build_info() {
    let f = fixture(vec![]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/version", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v,
        json!({"version": nos_proto::version::VERSION, "revision": nos_proto::version::REVISION})
    );
}

#[tokio::test]
async fn transaction_lifecycle_over_the_config_tree() {
    let f = fixture(vec![]).await;
    let app = &f.app;

    let (s, snap) = send(app, Method::POST, "/v1/transactions/t1?base=current", None).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(snap["dirty"], false);
    // Resuming reports 200, not 201.
    assert_eq!(
        send(app, Method::POST, "/v1/transactions/t1", None).await.0,
        StatusCode::OK
    );

    // Scalar, then a whole list element, then a subsection nested inside it.
    let (s, v) = send(
        app,
        Method::PUT,
        "/v1/transactions/t1/hostname",
        Some(json!("rest-host")),
    )
    .await;
    assert_eq!((s, v), (StatusCode::OK, json!("rest-host")));
    let (s, _) = send(
        app,
        Method::PUT,
        "/v1/transactions/t1/bgp-instance/r1",
        Some(bgp_instance("r1", 65000)),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let mut r1 = bgp_instance("r1", 65001);
    r1["router_id"] = json!("2.2.2.2");
    let (s, v) = send(
        app,
        Method::PUT,
        "/v1/transactions/t1/bgp-instance/r1/",
        Some(r1),
    )
    .await;
    assert_eq!((s, v["asn"].clone()), (StatusCode::OK, json!(65001)));

    // Read a subsection back, by path and via the whole transaction.
    let (s, v) = send(
        app,
        Method::GET,
        "/v1/transactions/t1/bgp-instance/r1/asn",
        None,
    )
    .await;
    assert_eq!((s, v), (StatusCode::OK, json!(65001)));
    let (_, whole) = send(app, Method::GET, "/v1/transactions/t1", None).await;
    assert_eq!(whole["config"]["hostname"], "rest-host");
    assert_eq!(whole["dirty"], true);

    // Nothing reaches running until commit.
    assert_eq!(
        send(app, Method::GET, "/v1/config", None).await.1["hostname"],
        "nos"
    );
    let (s, d) = send(app, Method::GET, "/v1/transactions/t1/diff", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(d["bgp_instances"].is_array());

    let (s, v) = send(app, Method::POST, "/v1/transactions/t1/commit", None).await;
    assert_eq!(
        (s, v),
        (
            StatusCode::OK,
            json!({ "committed": "t1", "warnings": [], "unsaved": true })
        )
    );
    let (s, v) = send(app, Method::GET, "/v1/config/status", None).await;
    assert_eq!((s, v), (StatusCode::OK, json!({ "unsaved": true })));
    let (_, running) = send(app, Method::GET, "/v1/config", None).await;
    assert_eq!(running["hostname"], "rest-host");
    assert_eq!(running["bgp_instances"][0]["asn"], 65001);
    // A committed transaction is gone.
    assert_eq!(
        send(app, Method::GET, "/v1/transactions/t1", None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn put_with_a_position_query_inserts_or_moves_a_list_element() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/t1?base=blank", None).await;
    let put = |name: &'static str, query: &'static str| async move {
        send(
            app,
            Method::PUT,
            &format!("/v1/transactions/t1/bgp-instance/{name}{query}"),
            Some(bgp_instance(name, 1)),
        )
        .await
        .0
    };
    let order = || async move {
        let (_, v) = send(app, Method::GET, "/v1/transactions/t1/bgp-instance", None).await;
        v.as_array()
            .unwrap()
            .iter()
            .map(|i| i["name"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    for (name, query) in [("a", ""), ("b", ""), ("c", "?first"), ("a", "?after=b")] {
        assert_eq!(put(name, query).await, StatusCode::OK, "{name}{query}");
    }
    assert_eq!(order().await, ["c", "b", "a"]);
    assert_eq!(put("c", "?last").await, StatusCode::OK);
    assert_eq!(order().await, ["b", "a", "c"]);
    // Unknown anchor: 404, nothing moved. More than one, unknown or empty: 400.
    assert_eq!(put("a", "?after=zz").await, StatusCode::NOT_FOUND);
    for bad in [
        "?first&last",
        "?before=",
        "?sideways",
        "?first=1",
        "?before=a&after=b",
    ] {
        assert_eq!(put("a", bad).await, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(order().await, ["b", "a", "c"]);
}

#[tokio::test]
async fn an_ambiguous_list_key_is_409_and_the_exact_key_wins() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/t1?base=blank", None).await;
    // A list PUT carries both: a keyed PUT of `pg-a` would resolve `pga` (the
    // single insensitive candidate) and replace it.
    let both = json!([bgp_instance("pga", 1), bgp_instance("pg-a", 2)]);
    let (s, _) = send(
        app,
        Method::PUT,
        "/v1/transactions/t1/bgp-instance",
        Some(both),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let base = "/v1/transactions/t1/bgp-instance";
    let (s, v) = send(app, Method::GET, &format!("{base}/pg-a"), None).await;
    assert_eq!((s, v["name"].as_str()), (StatusCode::OK, Some("pg-a")));
    let (s, v) = send(app, Method::GET, &format!("{base}/PGA"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(
        v["detail"].as_str().unwrap().contains("ambiguous key"),
        "{v}"
    );
    let (s, _) = send(
        app,
        Method::PUT,
        &format!("{base}/PGA"),
        Some(bgp_instance("PGA", 1)),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = send(app, Method::DELETE, &format!("{base}/PGA"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = send(app, Method::DELETE, &format!("{base}/pg-a"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, v) = send(app, Method::GET, base, None).await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["name"], "pga");
}

#[tokio::test]
async fn save_writes_the_running_config_to_disk() {
    let f = fixture_with(vec![], Some("config.yaml")).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/s?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/s/hostname",
        Some(json!("saved-host")),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/s/commit", None).await;

    let (s, v) = send(app, Method::POST, "/v1/config/save", None).await;
    assert_eq!((s, v), (StatusCode::NO_CONTENT, Value::Null));
    let saved = std::fs::read_to_string(f.dir.path().join("config.yaml")).unwrap();
    assert!(saved.contains("saved-host"), "{saved}");
}

/// #1141: history lists a commit, rollback undoes it, an unknown index is 404.
#[tokio::test]
async fn history_and_rollback() {
    let f = fixture_with(vec![], Some("config.yaml")).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/h?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/h/hostname",
        Some(json!("hist-host")),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/h/commit", None).await;
    let (s, v) = send(app, Method::GET, "/v1/history", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (v[0]["index"].clone(), v[0]["kind"].clone()),
        (json!(1), json!("commit"))
    );
    let (s, v) = send(app, Method::POST, "/v1/rollback/1", None).await;
    assert_eq!(
        (s, v["committed"].clone()),
        (StatusCode::OK, json!("rollback 1"))
    );
    let (_, cfg) = send(app, Method::GET, "/v1/config", None).await;
    assert_ne!(cfg["hostname"], json!("hist-host"));
    let (s, _) = send(app, Method::POST, "/v1/rollback/99", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// #1144: `confirm-timeout` bounds and parsing, 409 while pending or when
/// nothing is pending, confirm keeps, cancel rolls back.
#[tokio::test]
async fn confirmed_commit_over_rest() {
    let f = fixture_with(vec![], Some("config.yaml")).await;
    let app = &f.app;
    let edit = |tx: &'static str, host: &'static str| async move {
        send(
            app,
            Method::POST,
            &format!("/v1/transactions/{tx}?base=current"),
            None,
        )
        .await;
        send(
            app,
            Method::PUT,
            &format!("/v1/transactions/{tx}/hostname"),
            Some(json!(host)),
        )
        .await;
    };
    edit("c", "confirm-host").await;
    for bad in ["5", "86401", "abc"] {
        let uri = format!("/v1/transactions/c/commit?confirm-timeout={bad}");
        let (s, _) = send(app, Method::POST, &uri, None).await;
        let want = if bad == "abc" {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        assert_eq!(s, want, "{bad}");
    }
    let (s, _) = send(app, Method::POST, "/v1/commit/confirm", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing pending");
    let (s, _) = send(app, Method::POST, "/v1/commit/cancel", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing pending");

    let uri = "/v1/transactions/c/commit?x=1&confirm-timeout=60";
    let (s, _) = send(app, Method::POST, uri, None).await;
    assert_eq!(s, StatusCode::OK);
    edit("d", "other-host").await;
    let (s, _) = send(
        app,
        Method::POST,
        "/v1/transactions/d/commit?confirm-timeout=60",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "second confirmed commit");
    let (s, v) = send(app, Method::POST, "/v1/commit/confirm", None).await;
    assert_eq!(
        (s, v["committed"].clone()),
        (StatusCode::OK, json!("confirm"))
    );
    let (_, cfg) = send(app, Method::GET, "/v1/config", None).await;
    assert_eq!(cfg["hostname"], json!("confirm-host"));

    send(
        app,
        Method::POST,
        "/v1/transactions/d/commit?confirm-timeout=60",
        None,
    )
    .await;
    let (s, v) = send(app, Method::POST, "/v1/commit/cancel", None).await;
    assert_eq!(
        (s, v["committed"].clone()),
        (StatusCode::OK, json!("cancel"))
    );
    let (_, cfg) = send(app, Method::GET, "/v1/config", None).await;
    assert_eq!(cfg["hostname"], json!("confirm-host"), "cancel undid it");
}

#[tokio::test]
async fn history_without_a_config_file_is_a_bad_gateway() {
    let f = fixture(vec![]).await;
    let (s, _) = send(&f.app, Method::GET, "/v1/history", None).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn save_failure_is_a_bad_gateway() {
    // No config file: nos-configd refuses the save, through no fault of the client.
    let f = fixture(vec![]).await;
    let (s, v) = send(&f.app, Method::POST, "/v1/config/save", None).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!(v["status"], 502);
}

#[tokio::test]
async fn whole_config_put_delete_path_and_discard() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/t2?base=blank", None).await;

    let mut whole = send(app, Method::GET, "/v1/transactions/t2", None).await.1["config"].clone();
    whole["hostname"] = json!("bulk");
    whole["bgp_instances"] = json!([bgp_instance("a", 1), bgp_instance("b", 2)]);
    let (s, put) = send(app, Method::PUT, "/v1/transactions/t2", Some(whole)).await;
    assert_eq!(s, StatusCode::OK);
    // The whole-config PUT still replies with the transaction, like a GET.
    let (_, got) = send(app, Method::GET, "/v1/transactions/t2", None).await;
    assert_eq!(put, got);

    assert_eq!(
        send(
            app,
            Method::DELETE,
            "/v1/transactions/t2/bgp-instance/a",
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (_, list) = send(app, Method::GET, "/v1/transactions/t2/bgp-instance", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "b");

    assert_eq!(
        send(app, Method::DELETE, "/v1/transactions/t2", None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(app, Method::GET, "/v1/transactions/t2", None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(app, Method::DELETE, "/v1/transactions/t2", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn errors_map_to_statuses_and_leave_the_transaction_intact() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/t3?base=blank", None).await;

    // Unknown path / unknown transaction: 404. Malformed or ill-typed body: 400.
    assert_eq!(
        send(app, Method::GET, "/v1/transactions/t3/nonsense", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(app, Method::GET, "/v1/transactions/nope/hostname", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            app,
            Method::PUT,
            "/v1/transactions/t3/hostname",
            Some(json!(42))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (s, e) = send(
        app,
        Method::PUT,
        "/v1/transactions/t3/bgp-instance/x",
        Some(bgp_instance("y", 1)),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(e["detail"].as_str().unwrap().contains("does not match"));
    assert_eq!(
        send(app, Method::POST, "/v1/transactions/t3?base=bogus", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // A commit that fails validation is 422 and keeps the transaction.
    send(
        app,
        Method::PUT,
        "/v1/transactions/t3/hostname",
        Some(json!("bad host name!")),
    )
    .await;
    assert_eq!(
        send(app, Method::POST, "/v1/transactions/t3/commit", None)
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (_, v) = send(app, Method::GET, "/v1/transactions/t3/hostname", None).await;
    assert_eq!(v, json!("bad host name!"));
}

/// RFC 9110 §8.8.1/§13.1.1/§13.1.2: a strong `ETag` on every transaction
/// reply, `If-Match` → 412 (nothing changed), `If-None-Match` → 304 (no body).
#[tokio::test]
async fn etag_if_match_and_if_none_match_on_transactions() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    let tx = "/v1/transactions/t4";
    let host = "/v1/transactions/t4/hostname";
    let with = |m: Method,
                uri: &'static str,
                body: Option<Value>,
                h: header::HeaderName,
                v: &'static str| async move {
        send_full(app, m, uri, body, Some(USER), Some((h, v))).await
    };

    let (s, etag, _) = send_full(
        app,
        Method::POST,
        "/v1/transactions/t4?base=current",
        None,
        Some(USER),
        None,
    )
    .await;
    assert_eq!((s, etag.as_deref()), (StatusCode::CREATED, Some("\"0\"")));

    // Stale `If-Match`: 412 problem document, the transaction untouched.
    let (s, etag, e) = with(
        Method::PUT,
        host,
        Some(json!("h1")),
        header::IF_MATCH,
        "\"9\"",
    )
    .await;
    assert_eq!(
        (s, etag, e["status"].clone()),
        (StatusCode::PRECONDITION_FAILED, None, json!(412))
    );
    let (s, etag, v) = send_full(app, Method::GET, host, None, Some(USER), None).await;
    assert_eq!(
        (s, etag.as_deref(), v),
        (StatusCode::OK, Some("\"0\""), json!("nos"))
    );

    // Matching (then `*`, then none at all): each edit bumps the tag.
    let (s, etag, _) = with(
        Method::PUT,
        host,
        Some(json!("h1")),
        header::IF_MATCH,
        "\"0\"",
    )
    .await;
    assert_eq!((s, etag.as_deref()), (StatusCode::OK, Some("\"1\"")));
    let (s, etag, _) = with(Method::PUT, host, Some(json!("h2")), header::IF_MATCH, "*").await;
    assert_eq!((s, etag.as_deref()), (StatusCode::OK, Some("\"2\"")));
    let (s, etag, _) = send_full(app, Method::PUT, host, Some(json!("h3")), Some(USER), None).await;
    assert_eq!((s, etag.as_deref()), (StatusCode::OK, Some("\"3\"")));
    assert_eq!(
        with(Method::PUT, host, Some(json!("h4")), header::IF_MATCH, "3")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // `If-None-Match`: current or `*` → 304 with the tag and no body; stale → 200.
    let (s, etag, v) = with(Method::GET, tx, None, header::IF_NONE_MATCH, "\"3\"").await;
    assert_eq!(
        (s, etag.as_deref(), v),
        (StatusCode::NOT_MODIFIED, Some("\"3\""), Value::Null)
    );
    let (s, _, v) = with(Method::GET, host, None, header::IF_NONE_MATCH, "*").await;
    assert_eq!((s, v), (StatusCode::NOT_MODIFIED, Value::Null));
    let (s, etag, v) = with(Method::GET, host, None, header::IF_NONE_MATCH, "\"2\"").await;
    assert_eq!(
        (s, etag.as_deref(), v),
        (StatusCode::OK, Some("\"3\""), json!("h3"))
    );
    // A subsection DELETE and a commit honour it too; a refused commit keeps
    // the transaction, and a subsection DELETE's 204 carries the new tag.
    send(
        app,
        Method::PUT,
        "/v1/transactions/t4/bgp-instance/r1",
        Some(bgp_instance("r1", 1)),
    )
    .await;
    let (s, _, _) = with(
        Method::DELETE,
        "/v1/transactions/t4/bgp-instance/r1",
        None,
        header::IF_MATCH,
        "\"3\"",
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED);
    let (s, etag, _) = with(
        Method::DELETE,
        "/v1/transactions/t4/bgp-instance/r1",
        None,
        header::IF_MATCH,
        "\"4\"",
    )
    .await;
    assert_eq!(
        (s, etag.as_deref()),
        (StatusCode::NO_CONTENT, Some("\"5\""))
    );
    let (s, _, _) = with(
        Method::POST,
        "/v1/transactions/t4/commit",
        None,
        header::IF_MATCH,
        "\"4\"",
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED);
    assert_eq!(send(app, Method::GET, tx, None).await.0, StatusCode::OK);
    let (s, _, _) = with(
        Method::POST,
        "/v1/transactions/t4/commit",
        None,
        header::IF_MATCH,
        "\"5\"",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        send(app, Method::GET, "/v1/config", None).await.1["hostname"],
        "h3"
    );

    // Discarding the whole transaction: 412 when stale, 204 (no tag) when current.
    send(app, Method::POST, "/v1/transactions/t5?base=blank", None).await;
    let (s, _, _) = with(
        Method::DELETE,
        "/v1/transactions/t5",
        None,
        header::IF_MATCH,
        "\"1\"",
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED);
    let (s, etag, _) = with(
        Method::DELETE,
        "/v1/transactions/t5",
        None,
        header::IF_MATCH,
        "\"0\"",
    )
    .await;
    assert_eq!((s, etag), (StatusCode::NO_CONTENT, None));
}

/// RFC 9110 §13.1: entity-tag lists, weak vs strong comparison, `If-Match` on
/// GET, and `If-Match` on a missing transaction.
#[tokio::test]
async fn etag_lists_weak_tags_and_missing_transaction() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    let tx = "/v1/transactions/t7";
    let host = "/v1/transactions/t7/hostname";
    send(app, Method::POST, "/v1/transactions/t7?base=blank", None).await;

    // If-None-Match: lists and weak tags (weak comparison); malformed is 400.
    for (raw, want) in [
        ("W/\"0\"", StatusCode::NOT_MODIFIED),
        ("W/\"0\", \"4\"", StatusCode::NOT_MODIFIED),
        ("\"1\", \"abc\"", StatusCode::OK),
        ("0", StatusCode::BAD_REQUEST),
    ] {
        let st = send_headers(app, Method::GET, tx, &[(header::IF_NONE_MATCH, raw)]).await;
        assert_eq!(st, want, "{raw}");
    }
    // If-Match on GET: strong comparison, evaluated before If-None-Match.
    for (m, none_match, want) in [
        ("\"1\", \"0\"", None, StatusCode::OK),
        ("W/\"0\"", None, StatusCode::PRECONDITION_FAILED),
        ("\"abc\"", None, StatusCode::PRECONDITION_FAILED),
        ("\"2\"", Some("\"0\""), StatusCode::PRECONDITION_FAILED),
        ("\"0\"", Some("\"0\""), StatusCode::NOT_MODIFIED),
    ] {
        let mut hs = vec![(header::IF_MATCH, m)];
        hs.extend(none_match.map(|n| (header::IF_NONE_MATCH, n)));
        let st = send_headers(app, Method::GET, tx, &hs).await;
        assert_eq!(st, want, "{m} / {none_match:?}");
    }

    // A list `If-Match` PUT passes when any strong entry is current; a weak one never does.
    let put = |m: &'static str| async move {
        send_full(
            app,
            Method::PUT,
            host,
            Some(json!("h")),
            Some(USER),
            Some((header::IF_MATCH, m)),
        )
        .await
    };
    let (st, etag, _) = put("\"7\", \"0\"").await;
    assert_eq!((st, etag.as_deref()), (StatusCode::OK, Some("\"1\"")));
    let (st, etag, _) = put("W/\"1\"").await;
    assert_eq!((st, etag), (StatusCode::PRECONDITION_FAILED, None));

    // Any `If-Match` on a missing transaction is 412; without it, still 404.
    let gone = "/v1/transactions/nope/hostname";
    for m in ["*", "\"1\""] {
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            let body = (method == Method::PUT).then(|| json!("x"));
            let (st, ..) = send_full(
                app,
                method,
                gone,
                body,
                Some(USER),
                Some((header::IF_MATCH, m)),
            )
            .await;
            assert_eq!(st, StatusCode::PRECONDITION_FAILED);
        }
    }
    assert_eq!(
        send(app, Method::GET, gone, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn show_routes_via_the_broker_and_missing_daemons_are_503() {
    let dir = tempfile::tempdir().unwrap();
    let rib = dir.path().join("rib.sock");
    serve(&rib, ("ribd", "rt1"), |req: RibRequest| match req {
        RibRequest::GetRoutesPage {
            after,
            limit,
            filter,
        } => {
            assert_eq!((after, limit, filter), (None, 1000, RouteFilter::default()));
            RibEvent::RoutesPage {
                routes: vec![PrefixRoutes {
                    prefix: "10.0.0.0/8".parse().unwrap(),
                    candidates: vec![RouteEntry {
                        leaked_from: None,
                        sr_policy: Vec::new(),
                        weights: Vec::new(),
                        gateways: vec!["192.0.2.1".parse().unwrap()],
                        source: RouteSourceKind::Static,
                        backup: None,
                        discard: false,
                        evpn: None,
                        backup_tunnel: false,
                        mpls_labels: vec![],
                        vpn: vec![],
                        blackhole: false,
                        metric: None,
                        preference: 0,
                        age_secs: 0,
                        interfaces: vec![],
                        installed: false,
                        tag: None,
                        backup_labels: Vec::new(),
                    }],
                }],
                next: Some("10.0.0.0/8".parse().unwrap()),
            }
        }
        RibRequest::Lookup { .. } => RibEvent::NoMatch,
        _ => RibEvent::Error("unsupported".into()),
    });
    let f = fixture(vec![(ServiceRef::RibTable("rt1".into()), rib)]).await;

    let (s, v) = send(&f.app, Method::GET, "/v1/routes/rt1", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["items"][0]["prefix"], "10.0.0.0/8");
    assert_eq!(v["pagination"]["limit"], 1000);
    assert_eq!(v["pagination"]["next"], "10.0.0.0/8");
    assert_eq!(
        send(&f.app, Method::GET, "/v1/routes/rt1/192.0.2.9", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (st, v) = send(&f.app, Method::GET, "/v1/routes/other", None).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["detail"], "a backend daemon is unavailable");
    assert_eq!(
        send(&f.app, Method::GET, "/v1/interfaces", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn show_bfd_sessions_filters_by_peer_and_rejects_a_bad_one() {
    let dir = tempfile::tempdir().unwrap();
    let bfd = dir.path().join("bfd.sock");
    serve(&bfd, ("bfdd", ""), |req: BfdRequest| match req {
        BfdRequest::GetSessions { peer } => BfdEvent::Sessions(
            [("192.0.2.1", 1u32), ("192.0.2.2", 2)]
                .into_iter()
                .filter(|(p, _)| peer.is_none_or(|q| q.to_string() == *p))
                .map(|(p, n)| nos_proto::BfdSessionView {
                    key: nos_proto::SessionKey {
                        aggregate: None,
                        table: "rt1".into(),
                        peer: p.parse().unwrap(),
                        local: None,
                        interface: None,
                        multihop: false,
                    },
                    state: nos_proto::BfdState::Up,
                    diag: nos_proto::BfdDiag::NoDiagnostic,
                    local_discriminator: n,
                    remote_discriminator: 9,
                    tx_interval_us: 100_000,
                    detection_time_us: 300_000,
                    auth_method: None,
                    auth_key_id: None,
                    auth_failures: 0,
                    echo_active: false,
                    echo_interval_us: 0,
                    echo_only: false,
                    tx_pdu_bytes: 0,
                    kind: nos_proto::BfdSessionKind::Classical,
                    uptime_secs: None,
                    last_change_secs: 0,
                    down_count: 0,
                    tx_packets: 0,
                    rx_packets: 0,
                    remote_min_rx_us: None,
                    remote_desired_min_tx_us: None,
                    remote_detect_mult: None,
                    clients: vec![],
                    demand: false,
                    remote_demand: false,
                    remote_admin_down: false,
                })
                .collect(),
        ),
        _ => panic!("only GetSessions is asked"),
    });
    let f = fixture(vec![(ServiceRef::Bfd, bfd)]).await;

    let (s, v) = send(&f.app, Method::GET, "/v1/bfd/sessions", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert_eq!(v[0]["state"], "Up");
    let (s, v) = send(&f.app, Method::GET, "/v1/bfd/sessions?peer=192.0.2.2", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["key"]["peer"], "192.0.2.2");
    assert_eq!(
        send(&f.app, Method::GET, "/v1/bfd/sessions?peer=nope", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // No nos-bfdd registered with the broker: 503.
    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/bfd/sessions", None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn show_multicast_snooping_serves_one_and_the_snooping_domains() {
    let dir = tempfile::tempdir().unwrap();
    let ifd = dir.path().join("interfaced.sock");
    serve(
        &ifd,
        ("interfaced", ""),
        |req: InterfaceRequest| match req {
            InterfaceRequest::GetMdb { domain } if domain == "nope" => InterfaceEvent::NotFound,
            InterfaceRequest::GetMdb { domain } => InterfaceEvent::Mdb(nos_proto::MdbView {
                domain,
                bridge: Some("br1".into()),
                snooping: true,
                router_ports: vec!["eth1".into()],
                groups: vec![nos_proto::MdbGroup {
                    group: "239.1.2.3".parse().unwrap(),
                    vid: None,
                    ports: vec![nos_proto::MdbPort {
                        port: "eth1".into(),
                        permanent: false,
                        mode: Some(nos_proto::MdbMode::Include),
                        sources: vec!["10.0.0.1".parse().unwrap()],
                        expires_secs: Some(250),
                    }],
                }],
                truncated: false,
            }),
            _ => panic!("only GetMdb is asked"),
        },
    );
    let f = fixture(vec![(ServiceRef::Interfaces, ifd)]).await;

    let (s, v) = send(&f.app, Method::GET, "/v1/multicast-snooping/bd1", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["groups"][0]["group"], "239.1.2.3");
    assert_eq!(v["groups"][0]["ports"][0]["mode"], "include");
    assert_eq!(v["router_ports"][0], "eth1");
    assert_eq!(
        send(&f.app, Method::GET, "/v1/multicast-snooping/nope", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // Only `bd1` has snooping on.
    let (s, v) = send(&f.app, Method::GET, "/v1/multicast-snooping", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["domain"], "bd1");

    // No nos-interfaced registered with the broker: 503.
    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/multicast-snooping/bd1", None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn fdb_goes_to_interfaced_for_a_plain_domain_and_to_fdbd_for_a_vni_domain() {
    let dir = tempfile::tempdir().unwrap();
    let ifd = dir.path().join("interfaced.sock");
    let fdbd = dir.path().join("fdb.sock");
    let table = |domain: &str, vni| nos_proto::FdbTable {
        domain: domain.into(),
        vni,
        bridge: None,
        vxlan: None,
        macs: Vec::new(),
        neighbours: Vec::new(),
        flood: Vec::new(),
        segments: Vec::new(),
        neigh_suppress: false,
        inner_vlans: Vec::new(),
        mcast_sync: Vec::new(),
        truncated: false,
    };
    serve(
        &ifd,
        ("interfaced", ""),
        move |req: InterfaceRequest| match req {
            InterfaceRequest::GetFdb { domain, .. } => InterfaceEvent::Fdb(table(&domain, 0)),
            InterfaceRequest::ClearFdb { domain, .. } if domain == "bd1" => {
                InterfaceEvent::Cleared { count: 4 }
            }
            _ => InterfaceEvent::NotFound,
        },
    );
    serve(&fdbd, ("fdbd", "bd2"), move |_: nos_proto::FdbRequest| {
        nos_proto::FdbEvent::Table(table("bd2", 5000))
    });
    let f = fixture(vec![
        (ServiceRef::Interfaces, ifd),
        (ServiceRef::FdbDomain("bd2".into()), fdbd),
    ])
    .await;
    let (s, v) = send(&f.app, Method::GET, "/v1/fdb/bd1", None).await;
    assert_eq!((s, &v["vni"]), (StatusCode::OK, &serde_json::json!(0)));
    let (s, v) = send(&f.app, Method::GET, "/v1/fdb/bd2", None).await;
    assert_eq!((s, &v["vni"]), (StatusCode::OK, &serde_json::json!(5000)));
    assert_eq!(
        send(&f.app, Method::GET, "/v1/fdb/nope", None).await.0,
        StatusCode::NOT_FOUND
    );
    let (s, v) = send(
        &f.app,
        Method::POST,
        "/v1/fdb/bd1/clear?mac=02:00:00:00:00:01",
        None,
    )
    .await;
    assert_eq!((s, &v["count"]), (StatusCode::OK, &serde_json::json!(4)));
    // An EVPN domain is not cleared here, an unknown one does not exist.
    assert_eq!(
        send(&f.app, Method::POST, "/v1/fdb/bd2/clear", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&f.app, Method::POST, "/v1/fdb/nope/clear", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn udld_is_served_and_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("udld.sock");
    serve(
        &sock,
        ("udldd", ""),
        |req: nos_proto::UdldRequest| match req {
            nos_proto::UdldRequest::GetPorts => {
                nos_proto::UdldEvent::Ports(vec![nos_proto::UdldPortStatus {
                    interface: "eth1".into(),
                    mode: nos_proto::UdldMode::Shutdown,
                    state: nos_proto::UdldState::Unidirectional,
                    neighbours: vec!["0200000000b2 eth2".into()],
                    err_disabled: true,
                }])
            }
            nos_proto::UdldRequest::Clear { interface } => {
                nos_proto::UdldEvent::Cleared(interface == "eth1")
            }
        },
    );
    let f = fixture(vec![(ServiceRef::Udld, sock)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/udld", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v[0]["state"], "unidirectional");
    assert_eq!(v[0]["mode"], "Shutdown");
    assert_eq!(v[0]["err_disabled"], true);
    let (s, v) = send(&f.app, Method::POST, "/v1/udld/eth1/clear", None).await;
    assert_eq!((s, &v["count"]), (StatusCode::OK, &serde_json::json!(1)));
    assert_eq!(
        send(&f.app, Method::POST, "/v1/udld/eth9/clear", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/udld", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn sflow_is_served() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sflow.sock");
    serve(
        &sock,
        ("sflowd", ""),
        |req: nos_proto::SflowRequest| match req {
            nos_proto::SflowRequest::GetStatus => {
                nos_proto::SflowEvent::Status(nos_proto::SflowStatus {
                    sampling_rate: 4096,
                    polling_interval: 30,
                    collectors: vec![nos_proto::SflowCollectorStatus {
                        name: "c1".into(),
                        target: "192.0.2.9:6343".into(),
                        datagrams: 3,
                        errors: 0,
                        last_error: None,
                    }],
                    interfaces: vec![nos_proto::SflowInterfaceStatus {
                        interface: "eth1".into(),
                        ifindex: Some(7),
                        flow_samples: 5,
                        counter_samples: 2,
                        sample_pool: 20480,
                        drops: 0,
                    }],
                })
            }
        },
    );
    let f = fixture(vec![(ServiceRef::Sflow, sock)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/sflow", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["sampling_rate"], 4096);
    assert_eq!(v["collectors"][0]["datagrams"], 3);
    assert_eq!(v["interfaces"][0]["sample_pool"], 20480);
    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/sflow", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn mrouted_queries_are_served() {
    use nos_proto::mroute::{MroutedEvent as E, MroutedRequest as R};
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("mrouted.sock");
    serve(&sock, ("mrouted", ""), |req: R| match req {
        R::GetMroutes => E::Mroutes(vec![nos_proto::mroute::MrouteEntry {
            table: "default".into(),
            source: Some("10.0.0.1".parse().unwrap()),
            group: "232.1.1.1".parse().unwrap(),
            kind: nos_proto::mroute::MrouteKind::Sg,
            iif: Some("eth1".into()),
            oifs: vec!["eth2".into()],
            rp: None,
            rpf_neighbor: None,
            spt: true,
            register: "none".into(),
            packets: 3,
            bytes: 300,
            wrong_if: 0,
            uptime_secs: 5,
        }]),
        R::GetMembership => E::Membership(Vec::new()),
        R::GetInterfaces => E::Interfaces(Vec::new()),
        R::GetPimNeighbors => E::PimNeighbors(Vec::new()),
        R::GetPimRp => E::PimRp(Vec::new()),
        R::GetPimRpHash { table, group } => {
            E::PimRpHash((table == "default").then(|| nos_proto::mroute::PimRpHash {
                table,
                group,
                rp: Some("10.0.0.9".parse().unwrap()),
                source: Some(nos_proto::mroute::RpSource::Static),
                ssm: false,
            }))
        }
        R::GetPimBsr => E::PimBsr(Vec::new()),
        R::SubscribeMembership
        | R::SubscribeSgInterest
        | R::PushInterest { .. }
        | R::SetGatewayDr { .. }
        | R::PushRelaySources { .. } => E::Error("boom".into()),
    });
    let broken = dir.path().join("broken.sock");
    serve(&broken, ("mrouted", ""), |_: R| E::Error("boom".into()));
    let bad = fixture(vec![(ServiceRef::Mrouted, broken)]).await;
    for path in [
        "/v1/mroute",
        "/v1/multicast/membership",
        "/v1/multicast/interfaces",
        "/v1/pim/neighbors",
        "/v1/pim/rp",
        "/v1/pim/rp-hash?table=default&group=239.1.1.1",
        "/v1/pim/bsr",
    ] {
        let s = send(&bad.app, Method::GET, path, None).await.0;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{path}");
    }
    let f = fixture(vec![(ServiceRef::Mrouted, sock)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/mroute", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v[0]["kind"], "sg");
    assert_eq!(v[0]["group"], "232.1.1.1");
    for path in [
        "/v1/multicast/membership",
        "/v1/multicast/interfaces",
        "/v1/pim/neighbors",
        "/v1/pim/rp",
        "/v1/pim/bsr",
    ] {
        let (s, v) = send(&f.app, Method::GET, path, None).await;
        assert_eq!((s, v), (StatusCode::OK, serde_json::json!([])), "{path}");
    }
    let (s, v) = send(
        &f.app,
        Method::GET,
        "/v1/pim/rp-hash?table=default&group=239.1.1.1",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["rp"], "10.0.0.9");
    for (path, want) in [
        (
            "/v1/pim/rp-hash?table=other&group=239.1.1.1",
            StatusCode::NOT_FOUND,
        ),
        (
            "/v1/pim/rp-hash?table=default&group=nope",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            send(&f.app, Method::GET, path, None).await.0,
            want,
            "{path}"
        );
    }
    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/pim/bsr", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn neighbours_are_served_and_cleared_with_their_filters() {
    let dir = tempfile::tempdir().unwrap();
    let ifd = dir.path().join("interfaced.sock");
    serve(
        &ifd,
        ("interfaced", ""),
        |req: InterfaceRequest| match req {
            InterfaceRequest::GetNeighbours {
                family,
                routing_table,
                interface,
            } => {
                assert_eq!(routing_table.as_deref(), Some("vrf1"));
                assert_eq!(interface.as_deref(), Some("eth0"));
                let v4 = family == nos_proto::NeighbourFamily::V4;
                InterfaceEvent::Neighbours(nos_proto::NeighbourTable {
                    rows: vec![nos_proto::NeighbourEntry {
                        address: if v4 { "10.0.0.2" } else { "fe80::2" }.parse().unwrap(),
                        mac: Some("02:00:00:00:00:02".into()),
                        interface: "eth0".into(),
                        routing_table: Some("vrf1".into()),
                        state: nos_proto::NeighbourState::Reachable,
                        origin: nos_proto::NeighbourOrigin::Dynamic,
                    }],
                    truncated: false,
                })
            }
            InterfaceRequest::ClearNeighbours { address, .. } => {
                assert_eq!(address, Some("10.0.0.2".parse().unwrap()));
                InterfaceEvent::Cleared { count: 1 }
            }
            _ => panic!("only neighbour queries are asked"),
        },
    );
    let f = fixture(vec![(ServiceRef::Interfaces, ifd)]).await;
    let q = "?routing-table=vrf1&interface=eth0";
    let (s, v) = send(&f.app, Method::GET, &format!("/v1/arp{q}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["rows"][0]["address"], "10.0.0.2");
    assert_eq!(v["rows"][0]["state"], "reachable");
    assert_eq!(v["truncated"], false);
    let (s, v) = send(&f.app, Method::GET, &format!("/v1/ipv6/neighbors{q}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["rows"][0]["address"], "fe80::2");
    let (s, v) = send(&f.app, Method::POST, "/v1/arp/clear?address=10.0.0.2", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["count"], 1);
    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/arp", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn show_router_advertisements_serves_both_queries_and_503s_without_radvd() {
    let dir = tempfile::tempdir().unwrap();
    let radv = dir.path().join("radv.sock");
    serve(
        &radv,
        ("radvd", ""),
        |req: nos_proto::RadvRequest| match req {
            nos_proto::RadvRequest::GetAdvertisements => {
                nos_proto::RadvEvent::Advertisements(vec![nos_proto::RadvLinkAdvertisement {
                    interface: "eth1".into(),
                    profile: "lan".into(),
                    managed: true,
                    ..nos_proto::RadvLinkAdvertisement::default()
                }])
            }
            nos_proto::RadvRequest::GetStatistics => {
                nos_proto::RadvEvent::Statistics(vec![nos_proto::RadvLinkStats {
                    interface: "eth1".into(),
                    ras_unsolicited: 3,
                    ..nos_proto::RadvLinkStats::default()
                }])
            }
            nos_proto::RadvRequest::SubscribeNeighbours => nos_proto::RadvEvent::Neighbours(vec![]),
        },
    );
    let f = fixture(vec![(ServiceRef::Radv, radv)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/ipv6/router-advertisements", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v[0]["interface"], "eth1");
    assert_eq!(v[0]["managed"], true);
    let (s, v) = send(
        &f.app,
        Method::GET,
        "/v1/ipv6/router-advertisements/statistics",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v[0]["ras_unsolicited"], 3);

    let none = fixture(vec![]).await;
    for path in [
        "/v1/ipv6/router-advertisements",
        "/v1/ipv6/router-advertisements/statistics",
    ] {
        assert_eq!(
            send(&none.app, Method::GET, path, None).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}

#[tokio::test]
async fn show_lldp_neighbors_serializes_the_med_object() {
    let dir = tempfile::tempdir().unwrap();
    let lldp = dir.path().join("lldp.sock");
    serve(&lldp, ("lldpd", ""), |_: nos_proto::LldpRequest| {
        nos_proto::LldpEvent::Neighbors(vec![nos_proto::LldpNeighbor {
            local_interface: "eth1".into(),
            med: Some(nos_proto::lldp::LldpMed {
                device_type: "endpoint-class-3".into(),
                policies: vec![nos_proto::lldp::LldpMedPolicy {
                    app_type: "voice".into(),
                    vlan: Some(100),
                    tagged: true,
                    unknown: false,
                    priority: 5,
                    dscp: 46,
                }],
                ..Default::default()
            }),
            ..Default::default()
        }])
    });
    let f = fixture(vec![(ServiceRef::Lldp, lldp)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/lldp/neighbors", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v[0]["med"]["device_type"], "endpoint-class-3");
    assert_eq!(v[0]["med"]["policies"][0]["vlan"], 100);
}

#[tokio::test]
async fn show_spanning_tree_serves_the_summary_and_503s_without_stpd() {
    let dir = tempfile::tempdir().unwrap();
    let stp = dir.path().join("stp.sock");
    serve(&stp, ("stpd", ""), |_: nos_proto::StpRequest| {
        nos_proto::StpEvent::Summary(nos_proto::StpSummary {
            enabled: true,
            bridge_id: "8000.02:00:00:00:00:01".into(),
            ports: vec![nos_proto::StpPortInfo {
                name: "eth1".into(),
                role: nos_proto::StpRole::Alternate,
                state: nos_proto::StpState::Discarding,
                ..nos_proto::StpPortInfo::default()
            }],
            ..nos_proto::StpSummary::default()
        })
    });
    let f = fixture(vec![(ServiceRef::Stp, stp)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/spanning-tree", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["enabled"], true);
    assert_eq!(v["ports"][0]["role"], "alternate");
    assert_eq!(v["ports"][0]["state"], "discarding");

    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/spanning-tree", None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn show_spanning_tree_mst_views_404_outside_mstp() {
    let dir = tempfile::tempdir().unwrap();
    let (rstp, mstp) = (dir.path().join("rstp.sock"), dir.path().join("mstp.sock"));
    serve(&rstp, ("stpd", ""), |_: nos_proto::StpRequest| {
        nos_proto::StpEvent::Summary(nos_proto::StpSummary::default())
    });
    serve(&mstp, ("stpd", ""), |_: nos_proto::StpRequest| {
        nos_proto::StpEvent::Summary(nos_proto::StpSummary {
            enabled: true,
            mst: Some(nos_proto::StpMst {
                region_name: "lab".into(),
                revision: 2,
                digest: "00".repeat(16),
                max_hops: 20,
                instances: vec![nos_proto::StpInstance {
                    id: 1,
                    vlans: "10".into(),
                    ..nos_proto::StpInstance::default()
                }],
            }),
            ..nos_proto::StpSummary::default()
        })
    });
    let off = fixture(vec![(ServiceRef::Stp, rstp)]).await;
    for path in [
        "/v1/spanning-tree/instance/1",
        "/v1/spanning-tree/mst-config",
    ] {
        assert_eq!(
            send(&off.app, Method::GET, path, None).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let on = fixture(vec![(ServiceRef::Stp, mstp)]).await;
    let (s, v) = send(&on.app, Method::GET, "/v1/spanning-tree/instance/1", None).await;
    assert_eq!((s, v["vlans"].as_str()), (StatusCode::OK, Some("10")));
    let (s, v) = send(&on.app, Method::GET, "/v1/spanning-tree/mst-config", None).await;
    assert_eq!(
        (s, v["region_name"].as_str()),
        (StatusCode::OK, Some("lab"))
    );
    assert_eq!(
        send(&on.app, Method::GET, "/v1/spanning-tree/instance/7", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn show_spanning_tree_domain_serves_a_pvst_tree_and_404s_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    let (rstp, pvst) = (dir.path().join("rstp.sock"), dir.path().join("pvst.sock"));
    serve(&rstp, ("stpd", ""), |_: nos_proto::StpRequest| {
        nos_proto::StpEvent::Summary(nos_proto::StpSummary::default())
    });
    serve(&pvst, ("stpd", ""), |_: nos_proto::StpRequest| {
        nos_proto::StpEvent::Summary(nos_proto::StpSummary {
            enabled: true,
            pvst: vec![nos_proto::StpInstance {
                id: 10,
                vlans: "10".into(),
                domains: vec!["bd1".into()],
                ..nos_proto::StpInstance::default()
            }],
            ..nos_proto::StpSummary::default()
        })
    });
    let off = fixture(vec![(ServiceRef::Stp, rstp)]).await;
    assert_eq!(
        send(&off.app, Method::GET, "/v1/spanning-tree/domain/bd1", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let on = fixture(vec![(ServiceRef::Stp, pvst)]).await;
    let (s, v) = send(&on.app, Method::GET, "/v1/spanning-tree/domain/bd1", None).await;
    assert_eq!((s, v["id"].as_u64()), (StatusCode::OK, Some(10)));
    assert_eq!(
        send(&on.app, Method::GET, "/v1/spanning-tree/domain/nope", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn show_spanning_tree_counters_lists_one_row_per_port_and_tree() {
    let dir = tempfile::tempdir().unwrap();
    let (rstp, pvst) = (dir.path().join("rstp.sock"), dir.path().join("pvst.sock"));
    let counters = nos_proto::StpPortCounters {
        in_rstp_bpdu: 4,
        ..nos_proto::StpPortCounters::default()
    };
    serve(&rstp, ("stpd", ""), move |_: nos_proto::StpRequest| {
        nos_proto::StpEvent::Summary(nos_proto::StpSummary {
            enabled: true,
            ports: vec![nos_proto::StpPortInfo {
                name: "eth1".into(),
                counters,
                ..nos_proto::StpPortInfo::default()
            }],
            topology: nos_proto::StpTopology {
                count: 2,
                ..nos_proto::StpTopology::default()
            },
            ..nos_proto::StpSummary::default()
        })
    });
    serve(&pvst, ("stpd", ""), move |_: nos_proto::StpRequest| {
        nos_proto::StpEvent::Summary(nos_proto::StpSummary {
            enabled: true,
            pvst: vec![nos_proto::StpInstance {
                domains: vec!["bd1".into()],
                ports: vec![nos_proto::StpInstancePort {
                    name: "eth2".into(),
                    counters,
                    ..nos_proto::StpInstancePort::default()
                }],
                ..nos_proto::StpInstance::default()
            }],
            ..nos_proto::StpSummary::default()
        })
    });
    let f = fixture(vec![(ServiceRef::Stp, rstp)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/spanning-tree/counters", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (
            &v[0]["tree"],
            &v[0]["port"],
            &v[0]["counters"]["in_rstp_bpdu"]
        ),
        (&json!("cist"), &json!("eth1"), &json!(4))
    );
    let (_, v) = send(&f.app, Method::GET, "/v1/spanning-tree", None).await;
    assert_eq!(v["topology"]["count"], 2);
    let p = fixture(vec![(ServiceRef::Stp, pvst)]).await;
    let (_, v) = send(&p.app, Method::GET, "/v1/spanning-tree/counters", None).await;
    assert_eq!(
        (&v[0]["tree"], &v[0]["port"]),
        (&json!("bd1"), &json!("eth2"))
    );
    let none = fixture(vec![]).await;
    assert_eq!(
        send(&none.app, Method::GET, "/v1/spanning-tree/counters", None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// #1439: `GET /v1/ospf/instance` and `/v1/ospfv3/instance` relay each
/// daemon's `InstanceSummary`.
#[tokio::test]
async fn ospf_instance_summary_is_relayed_per_instance() {
    use nos_proto::{
        AreaSummary, AreaType, InstanceSummary, OspfEvent, OspfInstance, OspfRequest, Ospfv3Event,
        Ospfv3Instance, Ospfv3Request,
    };
    let dir = tempfile::tempdir().unwrap();
    let (v2, v3) = (dir.path().join("o.sock"), dir.path().join("v.sock"));
    let summary = || InstanceSummary {
        router_id: Some(Ipv4Addr::new(1, 1, 1, 1)),
        abr: true,
        asbr: false,
        spf_runs: 2,
        last_spf_age_secs: Some(3),
        last_spf_duration_micros: Some(40),
        areas: vec![AreaSummary {
            area_id: Ipv4Addr::UNSPECIFIED,
            area_type: AreaType::Normal,
            lsa_count: 4,
            interface_count: 1,
            full_neighbor_count: 1,
        }],
    };
    as_restd();
    serve(&v2, ("ospfd", "o1"), move |_: OspfRequest| {
        OspfEvent::Instance(summary())
    });
    serve(&v3, ("ospfv3d", "v1"), move |_: Ospfv3Request| {
        Ospfv3Event::Instance(summary())
    });
    let f = fixture(vec![
        (ServiceRef::OspfInstance("o1".into()), v2),
        (ServiceRef::Ospfv3Instance("v1".into()), v3),
    ])
    .await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/t5?base=current", None).await;
    let o1 = OspfInstance {
        name: "o1".into(),
        ..OspfInstance::default()
    };
    let v1 = Ospfv3Instance {
        name: "v1".into(),
        ..Ospfv3Instance::default()
    };
    send(
        app,
        Method::PUT,
        "/v1/transactions/t5/ospf-instance/o1",
        Some(serde_json::to_value(o1).unwrap()),
    )
    .await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/t5/ospfv3-instance/v1",
        Some(serde_json::to_value(v1).unwrap()),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/t5/commit", None).await;
    for (uri, name) in [("/v1/ospf/instance", "o1"), ("/v1/ospfv3/instance", "v1")] {
        let (s, v) = send(app, Method::GET, uri, None).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert_eq!(v[0]["instance"], name, "{v}");
        assert_eq!(v[0]["result"]["abr"], true, "{v}");
        assert_eq!(v[0]["result"]["areas"][0]["lsa_count"], 4, "{v}");
        assert_eq!(v[0]["result"]["areas"][0]["area_type"], "normal", "{v}");
    }
}

#[tokio::test]
async fn router_wide_show_reports_each_instance_that_is_not_running() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/t4?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/t4/bgp-instance/r1",
        Some(bgp_instance("r1", 1)),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/t4/commit", None).await;

    let (s, v) = send(app, Method::GET, "/v1/bgp/summary", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!([{ "instance": "r1", "error": "not running" }]));
    let (s, v) = send(
        app,
        Method::GET,
        "/v1/bgp/summary?instance=r1&peer=192.0.2.2",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = send(app, Method::GET, "/v1/bgp/summary?instance=nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = send(app, Method::GET, "/v1/bgp/summary?peer=nonsense", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = send(app, Method::GET, "/v1/bgp/evpn", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!([{ "instance": "r1", "error": "not running" }]));
    let (s, v) = send(app, Method::GET, "/v1/bgp/rpki", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!([{ "instance": "r1", "error": "not running" }]));
    let (s, v) = send(app, Method::GET, "/v1/bgp/bmp", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!([{ "instance": "r1", "error": "not running" }]));
    assert_eq!(
        send(app, Method::GET, "/v1/ospf/neighbors", None).await.1,
        json!([])
    );
    for uri in ["/v1/ospf/routes", "/v1/ospfv3/routes"] {
        assert_eq!(
            send(app, Method::GET, uri, None).await.1,
            json!([]),
            "{uri}"
        );
    }
}

/// Every error is an RFC 9457 problem document whose `status` repeats the
/// HTTP status, with the right code for each kind of failure.
#[tokio::test]
async fn errors_are_problem_json_with_the_right_status() {
    let f = fixture(vec![]).await;
    send(&f.app, Method::POST, "/v1/transactions/p1?base=blank", None).await;
    send(
        &f.app,
        Method::PUT,
        "/v1/transactions/p1/hostname",
        Some(json!("bad host name!")),
    )
    .await;
    let cases: [(Method, &str, Option<&str>, StatusCode); 9] = [
        (
            Method::POST,
            "/v1/transactions/p2?base=bogus",
            Some(USER),
            StatusCode::BAD_REQUEST,
        ),
        (Method::GET, "/v1/config", None, StatusCode::UNAUTHORIZED),
        (
            Method::GET,
            "/v1/transactions/nope",
            Some(USER),
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/v1/transactions/p1/commit",
            Some(USER),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            Method::GET,
            "/v1/interfaces",
            Some(USER),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            Method::GET,
            "/v1/interfaces/eth9",
            Some(USER),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        // The framework's own errors, not a handler's: an extractor rejection
        // (`limit` is a `usize`), an unknown route, a wrong method.
        (
            Method::GET,
            "/v1/logs?limit=abc",
            Some(USER),
            StatusCode::BAD_REQUEST,
        ),
        (
            Method::GET,
            "/v1/no-such-route",
            Some(USER),
            StatusCode::NOT_FOUND,
        ),
        (
            Method::DELETE,
            "/v1/config",
            Some(USER),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ];
    for (method, uri, user, want) in cases {
        let req = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .extension(PeerUser(
                user.map(str::to_string),
                user.map(|_| "live".to_string()),
                None,
            ))
            .body(Body::empty())
            .unwrap();
        let resp = f.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), want, "{uri}");
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "application/problem+json",
            "{uri}"
        );
        // RFC 9110 §15.5.2 / §15.5.6.
        if want == StatusCode::UNAUTHORIZED {
            let c = resp.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
            assert!(
                c.contains("Mutual") && c.contains("/v1/login"),
                "{uri}: {c}"
            );
        }
        if want == StatusCode::METHOD_NOT_ALLOWED {
            assert!(resp.headers().contains_key(header::ALLOW), "{uri}");
        }
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["type"], "about:blank", "{uri}");
        assert_eq!(p["status"], want.as_u16(), "{uri}");
        assert_eq!(p["title"], want.canonical_reason().unwrap(), "{uri}");
        assert!(!p["detail"].as_str().unwrap().is_empty(), "{uri}");
    }
}

#[tokio::test]
async fn serves_its_openapi_document() {
    let f = fixture(vec![]).await;
    let (s, doc) = send(&f.app, Method::GET, "/openapi.json", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(doc["openapi"].as_str().unwrap().starts_with("3."));
    // Error responses are documented as problem documents, never plain JSON.
    let text = doc["paths"].to_string();
    assert!(text.contains("application/problem+json"));
    assert!(!text
        .contains(r##""application/json":{"schema":{"$ref":"#/components/schemas/ErrorBody"}}"##));
    assert_eq!(
        doc["components"]["schemas"]["ErrorBody"]["required"],
        json!(["type", "title", "status", "detail"])
    );
    let paths = doc["paths"].as_object().unwrap();
    assert!(!paths.contains_key("/v1/transactions/{tx}/bgp-instance/{bgp_instance}/name"));
    assert!(paths
        .contains_key("/v1/transactions/{tx}/bgp-instance/{bgp_instance}/peer-group/{peer_group}"));
    assert!(paths.contains_key("/v1/routes/{table}"));
}

#[tokio::test]
async fn serves_swagger_ui_from_vendored_assets() {
    let f = fixture(vec![]).await;
    let (s, html) = send(&f.app, Method::GET, "/swagger-ui/", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.as_str().unwrap().contains("Swagger UI"));
    let (s, _) = send(&f.app, Method::GET, "/swagger-ui/swagger-ui.css", None).await;
    assert_eq!(s, StatusCode::OK);
    // #408: hardening headers; CSP on the UI only.
    for (uri, csp) in [("/swagger-ui/", true), ("/openapi.json", false)] {
        let req = HttpRequest::builder()
            .uri(uri)
            .extension(PeerUser(Some(USER.to_string()), Some("live".into()), None))
            .body(Body::empty())
            .unwrap();
        let resp = f.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
        assert_eq!(
            resp.headers().contains_key("content-security-policy"),
            csp,
            "{uri}"
        );
    }
}

fn log_entry(source: &str, message: &str) -> LogEntry {
    LogEntry {
        timestamp_ms: 1,
        level: LogLevel::Info,
        source: source.to_string(),
        target: "t".to_string(),
        message: message.to_string(),
        fields: vec![],
    }
}

/// A fake `nos-logd`: a `Tail` gets a backlog of two entries, then one
/// streamed line, then the connection closes (which ends the SSE stream).
fn serve_logd(path: &Path) {
    let listener = shared().identity("logd", "").listen(path).unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            tokio::spawn(async move {
                let (r, w) = tokio::io::split(stream);
                let mut reader = FramedRead::new(r, IpcCodec::<LogRequest>::default());
                let mut writer = FramedWrite::new(w, IpcCodec::<LogEvent>::default());
                if let Some(Ok(LogRequest::Tail { source })) = reader.next().await {
                    let src = source.unwrap_or_else(|| "any".to_string());
                    writer
                        .send(LogEvent::Logs(vec![
                            log_entry(&src, "old-1"),
                            log_entry(&src, "old-2"),
                        ]))
                        .await
                        .unwrap();
                    writer
                        .send(LogEvent::Line(log_entry(&src, "live-1")))
                        .await
                        .unwrap();
                }
            });
        }
    });
}

#[tokio::test]
async fn follow_logs_streams_backlog_then_live_lines_as_sse() {
    let dir = tempfile::tempdir().unwrap();
    let logd = dir.path().join("log.sock");
    serve_logd(&logd);
    let f = fixture(vec![(ServiceRef::Log, logd)]).await;

    let req = HttpRequest::builder()
        .uri("/v1/logs/follow?source=nos-x")
        .extension(PeerUser(Some(USER.to_string()), Some("live".into()), None))
        .body(Body::empty())
        .unwrap();
    let resp = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert_eq!(body.matches("event: log").count(), 3, "{body}");
    assert!(
        body.contains("old-1") && body.contains("live-1") && body.contains("nos-x"),
        "{body}"
    );

    // `limit` trims the backlog only: the newest backlog entry and the live line remain.
    let req = HttpRequest::builder()
        .uri("/v1/logs/follow?limit=1")
        .extension(PeerUser(Some(USER.to_string()), Some("live".into()), None))
        .body(Body::empty())
        .unwrap();
    let resp = f.app.clone().oneshot(req).await.unwrap();
    let body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        !body.contains("old-1") && body.contains("old-2") && body.contains("live-1"),
        "{body}"
    );

    // Without a running nos-logd it is a plain 503, not a hung stream.
    let f = fixture(vec![]).await;
    let (s, _) = send(&f.app, Method::GET, "/v1/logs/follow", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

/// A fake `nos-probed`: the host picks the answer.
fn serve_probed(path: &Path) {
    use nos_proto::{ProbeEvent, ProbeRequest, RefusalKind, Summary};
    let listener = shared().identity("probed", "").listen(path).unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            tokio::spawn(async move {
                let (r, w) = tokio::io::split(stream);
                let mut reader = FramedRead::new(r, IpcCodec::<ProbeRequest>::default());
                let mut writer = FramedWrite::new(w, IpcCodec::<ProbeEvent>::default());
                let Some(Ok(ProbeRequest::Run { spec, actor })) = reader.next().await else {
                    return;
                };
                let refuse = |kind, reason: &str| ProbeEvent::Refused {
                    kind,
                    reason: reason.into(),
                };
                match spec.host.to_string().as_str() {
                    "192.0.2.1" => {
                        // The REST user is vouched for in the request.
                        assert_eq!(actor.unwrap().name, USER);
                        let dst = "192.0.2.1".parse().unwrap();
                        for e in [
                            ProbeEvent::Started { dst },
                            ProbeEvent::Reply {
                                seq: 1,
                                ttl: 64,
                                from: dst,
                                rtt_us: 300,
                                kind: nos_proto::ReplyKind::Echo,
                            },
                            ProbeEvent::Done(Summary {
                                sent: 1,
                                received: 1,
                                loss_permille: 0,
                                min_us: Some(300),
                                avg_us: Some(300),
                                max_us: Some(300),
                                mdev_us: Some(0),
                                truncated: None,
                                reached: false,
                            }),
                        ] {
                            writer.send(e).await.unwrap();
                        }
                    }
                    "192.0.2.2" => {
                        let _ = writer
                            .send(refuse(RefusalKind::Forbidden, "read-only"))
                            .await;
                    }
                    "192.0.2.3" => {
                        let _ = writer.send(refuse(RefusalKind::Busy, "busy")).await;
                    }
                    _ => {
                        let _ = writer.send(refuse(RefusalKind::Invalid, "count 101")).await;
                    }
                }
            });
        }
    });
}

async fn post_probe(app: &Router, path: &str, body: &str) -> (StatusCode, String) {
    let req = HttpRequest::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .extension(PeerUser(Some(USER.to_string()), Some("live".into()), None))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn probe_streams_sse_and_maps_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let probed = dir.path().join("probe.sock");
    serve_probed(&probed);
    let f = fixture(vec![(ServiceRef::Probe, probed)]).await;

    let (s, body) = post_probe(&f.app, "/v1/ping", r#"{"host":"192.0.2.1","count":1}"#).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    for ev in ["event: started", "event: reply", "event: done"] {
        assert!(body.contains(ev), "{ev}: {body}");
    }
    let (s, _) = post_probe(&f.app, "/v1/traceroute", r#"{"host":"192.0.2.2"}"#).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = post_probe(&f.app, "/v1/mtr", r#"{"host":"192.0.2.3"}"#).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let (s, _) = post_probe(&f.app, "/v1/ping", r#"{"host":"192.0.2.4","count":101}"#).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = post_probe(&f.app, "/v1/ping", r#"{"count":1}"#).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a body without a host");

    // Without a running nos-probed it is a plain 503.
    let f = fixture(vec![]).await;
    let (s, _) = post_probe(&f.app, "/v1/ping", r#"{"host":"192.0.2.1"}"#).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn bgp_vpn_routes_pass_the_family_and_rd_through() {
    let dir = tempfile::tempdir().unwrap();
    let bgpd = dir.path().join("bgp.sock");
    serve(&bgpd, ("bgpd", "r1"), |req: BgpRequest| match req {
        BgpRequest::GetVpnRoutesPage {
            family,
            rd,
            after,
            limit,
        } => BgpEvent::VpnRoutesPage {
            routes: vec![nos_proto::VpnRouteSummary {
                local_label: Some(100_000),
                srv6_sid: None,
                peer: "192.0.2.1".parse().unwrap(),
                rd: rd.unwrap_or_default(),
                prefix: family.to_string(),
                labels: vec![100],
                next_hop: "192.0.2.1".parse().unwrap(),
                route_targets: vec!["RT:65000:1".into()],
                as_path: "65001".into(),
                local_pref: limit,
                best: true,
                site_of_origin: None,
                path_id: None,
            }],
            // A first page has a next one, the continuation is the last.
            next: after.is_none().then(|| nos_proto::VpnRouteCursor {
                peer: "192.0.2.1".parse().unwrap(),
                rd: [0, 0, 0xfd, 0xe9, 0, 0, 0, 1],
                prefix: "10.0.0.0/24".parse().unwrap(),
                path_id: 0,
            }),
        },
        _ => BgpEvent::PeerNotFound,
    });
    let f = fixture(vec![(ServiceRef::BgpInstance("r1".into()), bgpd)]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/v1?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/v1/bgp-instance/r1",
        Some(bgp_instance("r1", 1)),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/v1/commit", None).await;

    let (s, v) = send(app, Method::GET, "/v1/bgp/vpnv4?rd=65001:1", None).await;
    assert_eq!(s, StatusCode::OK);
    let r = &v[0]["result"]["items"][0];
    assert_eq!(
        (&v[0]["instance"], &r["rd"], &r["prefix"], &r["labels"]),
        (
            &json!("r1"),
            &json!("65001:1"),
            &json!("vpnv4"),
            &json!([100])
        )
    );
    // The cursor continues the same walk, with the same filter, to the end.
    let next = v[0]["result"]["pagination"]["next"].as_str().unwrap();
    assert!(!next.contains(['/', '.', ':']), "opaque, URL-safe: {next}");
    let (s, v) = send(
        app,
        Method::GET,
        &format!("/v1/bgp/vpnv4?rd=65001:1&instance=r1&limit=7&after={next}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let r = &v[0]["result"];
    assert_eq!(r["items"][0]["rd"], json!("65001:1"));
    assert_eq!(r["items"][0]["local_pref"], json!(7));
    assert_eq!(r["pagination"], json!({"limit": 7, "next": null}));
    let (_, v) = send(app, Method::GET, "/v1/bgp/vpnv6", None).await;
    assert_eq!(v[0]["result"]["items"][0]["prefix"], json!("vpnv6"));
    for bad in [
        "/v1/bgp/vpnv4?rd=nope",
        "/v1/bgp/vpnv4?limit=2",
        "/v1/bgp/vpnv6?instance=r1&after=nope",
    ] {
        let (s, _) = send(app, Method::GET, bad, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, _) = send(app, Method::GET, "/v1/bgp/vpnv4?instance=zz", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// #1819: `/v1/bgp/ipv4|ipv6-labeled-unicast` ask for their family and page.
#[tokio::test]
async fn bgp_labeled_routes_pass_the_family_through() {
    let dir = tempfile::tempdir().unwrap();
    let bgpd = dir.path().join("bgp.sock");
    serve(&bgpd, ("bgpd", "r1"), |req: BgpRequest| match req {
        BgpRequest::GetLabeledRoutesPage {
            family,
            after,
            limit,
        } => BgpEvent::LabeledRoutesPage {
            routes: vec![nos_proto::LabeledRouteSummary {
                peer: "192.0.2.1".parse().unwrap(),
                prefix: family.to_string(),
                label: 3001,
                next_hop: "192.0.2.1".parse().unwrap(),
                as_path: "65001".into(),
                local_pref: limit,
                best: true,
            }],
            next: after.is_none().then(|| nos_proto::LabeledRouteCursor {
                peer: "192.0.2.1".parse().unwrap(),
                prefix: "10.0.0.0/24".parse().unwrap(),
            }),
        },
        _ => BgpEvent::PeerNotFound,
    });
    let f = fixture(vec![(ServiceRef::BgpInstance("r1".into()), bgpd)]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/v1?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/v1/bgp-instance/r1",
        Some(bgp_instance("r1", 1)),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/v1/commit", None).await;

    let (s, v) = send(app, Method::GET, "/v1/bgp/ipv4-labeled-unicast", None).await;
    assert_eq!(s, StatusCode::OK);
    let r = &v[0]["result"]["items"][0];
    assert_eq!(
        (&r["prefix"], &r["label"]),
        (&json!("ipv4-labeled-unicast"), &json!(3001))
    );
    let next = v[0]["result"]["pagination"]["next"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, v) = send(
        app,
        Method::GET,
        &format!("/v1/bgp/ipv6-labeled-unicast?instance=r1&limit=5&after={next}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v[0]["result"]["items"][0]["prefix"],
        json!("ipv6-labeled-unicast")
    );
    assert_eq!(
        v[0]["result"]["pagination"],
        json!({"limit": 5, "next": null})
    );
    let (s, _) = send(
        app,
        Method::GET,
        "/v1/bgp/ipv4-labeled-unicast?limit=2",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// #2061: `/v1/bgp/link-state` passes the kind and the page, and shows the
/// sources beside the objects.
#[tokio::test]
async fn bgp_link_state_pages_with_its_sources() {
    let dir = tempfile::tempdir().unwrap();
    let bgpd = dir.path().join("bgp.sock");
    serve(&bgpd, ("bgpd", "r1"), |req: BgpRequest| match req {
        BgpRequest::GetLinkStatePage { kind, after, limit } => BgpEvent::LinkStatePage {
            routes: vec![nos_proto::LinkStateRouteSummary {
                peer: None,
                kind: kind.unwrap_or(nos_proto::LinkStateKind::Node),
                protocol: "isis-l2".into(),
                instance_id: u64::from(limit),
                node: nos_proto::LinkStateNode::default(),
                remote_node: None,
                descriptors: vec![],
                prefix: None,
                route_type: None,
                attributes: vec![],
                next_hop: None,
                as_path: String::new(),
                local_pref: 100,
                best: true,
                stale: false,
                nlri: "00".into(),
            }],
            sources: vec![nos_proto::LinkStateSourceStatus {
                name: "s1".into(),
                ..Default::default()
            }],
            next: after.is_none().then(|| nos_proto::LinkStateCursor {
                nlri: vec![0, 1],
                peer: None,
            }),
        },
        _ => BgpEvent::PeerNotFound,
    });
    let f = fixture(vec![(ServiceRef::BgpInstance("r1".into()), bgpd)]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/v1?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/v1/bgp-instance/r1",
        Some(bgp_instance("r1", 1)),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/v1/commit", None).await;

    let (s, v) = send(app, Method::GET, "/v1/bgp/link-state", None).await;
    assert_eq!(s, StatusCode::OK);
    let r = &v[0]["result"];
    assert_eq!(r["items"][0]["kind"], json!("node"));
    assert_eq!(r["sources"][0]["name"], json!("s1"));
    let next = r["pagination"]["next"].as_str().unwrap().to_string();
    let uri = format!("/v1/bgp/link-state?kind=prefix&instance=r1&limit=5&after={next}");
    let (s, v) = send(app, Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK);
    let r = &v[0]["result"];
    assert_eq!(
        (&r["items"][0]["kind"], &r["items"][0]["instance_id"]),
        (&json!("prefix"), &json!(5))
    );
    assert_eq!(r["pagination"]["next"], json!(null));
    let (s, _) = send(app, Method::GET, "/v1/bgp/link-state?kind=x", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn clear_bgp_peer_maps_the_daemons_reply_to_a_status() {
    let dir = tempfile::tempdir().unwrap();
    let bgpd = dir.path().join("bgp.sock");
    serve(&bgpd, ("bgpd", "r1"), |req: BgpRequest| match req {
        BgpRequest::ClearPeer { peer } if peer.to_string() == "192.0.2.1" => BgpEvent::PeerCleared,
        _ => BgpEvent::PeerNotFound,
    });
    let f = fixture(vec![(ServiceRef::BgpInstance("r1".into()), bgpd)]).await;
    let (s, v) = send(
        &f.app,
        Method::POST,
        "/v1/bgp/r1/peer/192.0.2.1/clear",
        None,
    )
    .await;
    assert_eq!(
        (s, v),
        (
            StatusCode::OK,
            json!({ "instance": "r1", "peer": "192.0.2.1", "cleared": true })
        )
    );
    let (s, _) = send(
        &f.app,
        Method::POST,
        "/v1/bgp/r1/peer/192.0.2.9/clear",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn clear_bgp_soft_in_maps_the_daemons_reply_to_a_status() {
    let dir = tempfile::tempdir().unwrap();
    let bgpd = dir.path().join("bgp.sock");
    serve(&bgpd, ("bgpd", "r1"), |req: BgpRequest| match req {
        BgpRequest::SendRouteRefresh { peer } if peer.to_string() == "192.0.2.1" => {
            BgpEvent::RouteRefreshSent
        }
        BgpRequest::SendRouteRefresh { peer } if peer.to_string() == "192.0.2.5" => {
            BgpEvent::SoftInReevaluated {
                families: vec![nos_proto::FamilyReeval {
                    family: nos_proto::ReevalFamily::Ipv4Unicast,
                    retained: 3,
                    accepted: 2,
                }],
            }
        }
        BgpRequest::SendRouteRefresh { peer } if peer.to_string() == "192.0.2.6" => {
            BgpEvent::Error("re-evaluation superseded/aborted: superseded".into())
        }
        _ => BgpEvent::PeerNotFound,
    });
    let f = fixture(vec![(ServiceRef::BgpInstance("r1".into()), bgpd)]).await;

    let (s, v) = send(
        &f.app,
        Method::POST,
        "/v1/bgp/r1/peer/192.0.2.1/soft-in",
        None,
    )
    .await;
    assert_eq!(
        (s, v),
        (
            StatusCode::OK,
            json!({ "instance": "r1", "peer": "192.0.2.1", "route_refresh": "sent" })
        )
    );
    // A peer-group with soft reconfiguration inbound re-evaluates locally.
    let (s, v) = send(
        &f.app,
        Method::POST,
        "/v1/bgp/r1/peer/192.0.2.5/soft-in",
        None,
    )
    .await;
    assert_eq!(
        (s, v),
        (
            StatusCode::OK,
            json!({ "instance": "r1", "peer": "192.0.2.5", "route_refresh": "none",
                    "reevaluated": [{ "family": "ipv4-unicast", "retained": 3, "accepted": 2 }] })
        )
    );
    assert_eq!(
        send(
            &f.app,
            Method::POST,
            "/v1/bgp/r1/peer/192.0.2.6/soft-in",
            None
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // No Established session (or unknown peer): 404. Unknown instance: 503. Bad address: 400.
    assert_eq!(
        send(
            &f.app,
            Method::POST,
            "/v1/bgp/r1/peer/192.0.2.9/soft-in",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &f.app,
            Method::POST,
            "/v1/bgp/r2/peer/192.0.2.1/soft-in",
            None
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        send(
            &f.app,
            Method::POST,
            "/v1/bgp/r1/peer/not-an-ip/soft-in",
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // It is an action, not a query.
    assert_eq!(
        send(
            &f.app,
            Method::GET,
            "/v1/bgp/r1/peer/192.0.2.1/soft-in",
            None
        )
        .await
        .0,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn every_route_requires_a_certificate_of_an_existing_user() {
    let f = fixture(vec![]).await;
    let app = &f.app;

    for uri in [
        "/v1/config",
        "/openapi.json",
        "/swagger-ui/",
        "/v1/logs/follow",
        "/v1/transactions/t1",
    ] {
        let (s, _) = send_as(app, Method::GET, uri, None, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{uri} without a certificate");
        let (s, _) = send_as(app, Method::GET, uri, None, Some("nobody")).await;
        assert_eq!(
            s,
            StatusCode::UNAUTHORIZED,
            "{uri} for a user that does not exist"
        );
    }
    let (s, _) = send_as(
        app,
        Method::POST,
        "/v1/renew",
        Some(json!({"csr": ""})),
        None,
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "renewal needs the certificate to renew"
    );

    for uri in ["/v1/config", "/openapi.json"] {
        let (s, _) = send(app, Method::GET, uri, None).await;
        assert_eq!(s, StatusCode::OK, "{uri} with a valid certificate");
    }
    // The OpenAPI document advertises the scheme, and login is the one exception.
    let (_, doc) = send(app, Method::GET, "/openapi.json", None).await;
    assert_eq!(
        doc["components"]["securitySchemes"]["mtls"]["type"],
        "mutualTLS"
    );
    assert_eq!(doc["security"], json!([{"mtls": []}]));
    assert_eq!(
        doc["paths"]["/v1/login"]["post"]["security"],
        json!([{}]),
        "login must be documented as needing no certificate"
    );
}

#[tokio::test]
async fn secrets_never_leave_and_the_mask_round_trips() {
    let f = fixture_with(vec![], Some("config.yaml")).await;
    let app = &f.app;
    let saved = || std::fs::read_to_string(f.dir.path().join("config.yaml")).unwrap();

    send(app, Method::POST, "/v1/transactions/t1", None).await;
    let (s, _) = send(
        app,
        Method::PUT,
        "/v1/transactions/t1/admin/key/k1",
        Some(json!({"label": "k1", "secret": "needle-one"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // The PUT reply, a section GET and the whole-transaction GET are all masked.
    let (_, whole) = send(app, Method::GET, "/v1/transactions/t1", None).await;
    let (_, key) = send(app, Method::GET, "/v1/transactions/t1/admin/key/k1", None).await;
    assert_eq!(key, json!({"label": "k1", "secret": "<hidden>"}));
    assert!(!whole.to_string().contains("needle-one"), "{whole}");
    let (s, _) = send(app, Method::POST, "/v1/transactions/t1/commit", None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, running) = send(app, Method::GET, "/v1/config", None).await;
    assert_eq!(running["admin"]["keys"][0]["secret"], "<hidden>");
    assert!(!running.to_string().contains("needle-one"), "{running}");

    // GET, then PUT the same document back: the stored secret survives.
    send(app, Method::POST, "/v1/transactions/t2", None).await;
    let (_, cfg) = send(app, Method::GET, "/v1/transactions/t2", None).await;
    let (s, _) = send(
        app,
        Method::PUT,
        "/v1/transactions/t2",
        Some(cfg["config"].clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = send(app, Method::POST, "/v1/transactions/t2/commit", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = send(app, Method::POST, "/v1/config/save", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(saved().contains("needle-one"), "mask destroyed the secret");
    assert!(!saved().contains("<hidden>"));

    // The mask on a label that does not exist is refused, not stored.
    send(app, Method::POST, "/v1/transactions/t3", None).await;
    let (s, _) = send(
        app,
        Method::PUT,
        "/v1/transactions/t3/admin/key/ghost",
        Some(json!({"label": "ghost", "secret": "<hidden>"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_user_deleted_from_the_config_is_locked_out_on_the_next_request() {
    let f = fixture(vec![]).await;
    let app = &f.app;

    // A certificate for a user who is not in the running config yet is refused…
    let (s, _) = send_as(app, Method::GET, "/v1/config", None, Some("bob")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    send(app, Method::POST, "/v1/transactions/t1", None).await;
    let (s, _) = send(
        app,
        Method::PUT,
        "/v1/transactions/t1/user/bob",
        Some(json!({"name": "bob", "password": "bobpw"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, snap) = send(app, Method::GET, "/v1/transactions/t1/user/bob", None).await;
    // Neither the clear text nor even the hash is returned (#507).
    assert_eq!(snap["password"], "<hidden>", "{snap}");
    // …still refused while the user only exists in an open transaction…
    let (s, _) = send_as(app, Method::GET, "/v1/config", None, Some("bob")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // …accepted once committed…
    let (s, _) = send(app, Method::POST, "/v1/transactions/t1/commit", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = send_as(app, Method::GET, "/v1/config", None, Some("bob")).await;
    assert_eq!(s, StatusCode::OK);

    // …and locked out again as soon as they are deleted.
    send(app, Method::POST, "/v1/transactions/t2?base=current", None).await;
    let (s, _) = send(app, Method::DELETE, "/v1/transactions/t2/user/bob", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = send(app, Method::POST, "/v1/transactions/t2/commit", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = send_as(app, Method::GET, "/v1/config", None, Some("bob")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_needs_no_certificate_and_a_failed_one_costs_a_second() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    let login = |password: &str, csr: &str| json!({"user": USER, "password": password, "csr": csr});

    let (s, body) = send_as(
        app,
        Method::POST,
        "/v1/login",
        Some(login(PASSWORD, "AQID")),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["certificate"], "AQID"); // base64 of the stand-in CA's [1, 2, 3]
    assert_eq!(body["lifetime_secs"], 60);

    let started = std::time::Instant::now();
    let (s, _) = send_as(
        app,
        Method::POST,
        "/v1/login",
        Some(login("nope", "AQID")),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(started.elapsed() >= std::time::Duration::from_secs(1));

    let (s, _) = send_as(
        app,
        Method::POST,
        "/v1/login",
        Some(login(PASSWORD, "!!!")),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a csr that is not base64");
}

/// However many streams or connections the guesses arrive on, one account
/// takes one guess per second.
#[tokio::test]
async fn guesses_at_one_account_are_serialised() {
    let f = fixture(vec![]).await;
    let started = std::time::Instant::now();
    let guess = |i: u8| {
        let app = f.app.clone();
        async move {
            let body = json!({"user": USER, "password": format!("wrong{i}"), "csr": "AQID"});
            send_as(&app, Method::POST, "/v1/login", Some(body), None)
                .await
                .0
        }
    };
    let statuses = futures::future::join_all((0..3).map(guess)).await;
    assert!(statuses.iter().all(|s| *s == StatusCode::UNAUTHORIZED));
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(3),
        "three guesses at one account must not run in parallel: {:?}",
        started.elapsed()
    );
}

/// RFC 6585: after five failures the account gets 429 + Retry-After at once.
#[tokio::test]
async fn too_many_failed_logins_get_429_with_retry_after() {
    let f = fixture(vec![]).await;
    let guess = |user: &str, password: &str| {
        let body = json!({"user": user, "password": password, "csr": "AQID"});
        HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/login")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(PeerUser(None, None, None))
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    for _ in 0..5 {
        let resp = f.app.clone().oneshot(guess(USER, "nope")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let started = std::time::Instant::now();
    // Even the right password is refused while locked out.
    let resp = f.app.clone().oneshot(guess(USER, PASSWORD)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let secs: u64 = resp.headers()[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&secs), "{secs}");
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
}

/// #635: five bad logins from one address lock out only that address's
/// attempts on the user; the right password from another address still works.
#[tokio::test]
async fn login_lockout_is_per_source_address() {
    let f = fixture(vec![]).await;
    let guess = |ip: &str, password: &str| {
        let body = json!({"user": USER, "password": password, "csr": "AQID"});
        HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/login")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(PeerUser(None, None, None))
            .extension(nos_rest::login::ClientIp(ip.parse().unwrap()))
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    for _ in 0..5 {
        let resp = f
            .app
            .clone()
            .oneshot(guess("192.0.2.1", "nope"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let locked = f
        .app
        .clone()
        .oneshot(guess("192.0.2.1", PASSWORD))
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    let other = f
        .app
        .clone()
        .oneshot(guess("192.0.2.2", PASSWORD))
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::OK);
}

/// A certificate the watchdog no longer vouches for (password changed,
/// session past its cap) is refused on every route, renewal included.
#[tokio::test]
async fn a_revoked_certificate_gets_401_everywhere_including_renew() {
    let f = fixture(vec![]).await;
    for (method, uri, body) in [
        (Method::GET, "/v1/config", None),
        (Method::POST, "/v1/renew", Some(json!({"csr": "AQID"}))),
    ] {
        let req = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(PeerUser(
                Some(USER.to_string()),
                Some("revoked".into()),
                None,
            ))
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let resp = f.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
}

/// #1360: a user with no local entry gets in only on a claimed (RADIUS)
/// session, whose role `nos-configd` then enforces; the certificate's SAN and
/// the watchdog's session must agree.
#[tokio::test]
async fn a_radius_claimed_session_reaches_the_api_with_its_role() {
    use nos_proto::UserRole;
    let f = fixture(vec![]).await;
    let get = |serial: &str, cert_claim: Option<UserRole>, method: Method| {
        let req = HttpRequest::builder()
            .method(method)
            .uri("/v1/config")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(PeerUser(
                Some("rad".to_string()),
                Some(serial.to_string()),
                cert_claim,
            ))
            .body(Body::empty())
            .unwrap();
        let app = f.app.clone();
        async move { app.oneshot(req).await.unwrap().status() }
    };
    let ro = Some(UserRole::ReadOnly);
    assert_eq!(
        get("claimed-read-only", ro, Method::GET).await,
        StatusCode::OK
    );
    // No claim: an unknown user is refused as before.
    assert_eq!(
        get("live", None, Method::GET).await,
        StatusCode::UNAUTHORIZED
    );
    // The certificate holds a stronger claim than the session: refused.
    assert_eq!(
        get("claimed-read-only", Some(UserRole::Admin), Method::GET).await,
        StatusCode::UNAUTHORIZED
    );
    // A session claim the certificate does not carry: refused.
    assert_eq!(
        get("claimed-admin", None, Method::GET).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn renewal_is_for_the_user_the_certificate_names() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    let (s, body) = send_as(
        app,
        Method::POST,
        "/v1/renew",
        Some(json!({"csr": "AQID"})),
        Some(USER),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["certificate"], "BAUG");
}

// By value: it is the `serve` handler shape.
#[allow(clippy::needless_pass_by_value)]
fn rib_with_one_route(req: RibRequest) -> RibEvent {
    match req {
        RibRequest::GetRoutesPage { .. } => RibEvent::RoutesPage {
            routes: vec![PrefixRoutes {
                prefix: "10.0.0.0/8".parse().unwrap(),
                candidates: vec![],
            }],
            next: None,
        },
        _ => RibEvent::Error("unsupported".into()),
    }
}

/// Every IPC connection is a mutual-TLS handshake: repeated requests must ride
/// one connection per daemon, not open a fresh one each time.
#[tokio::test]
async fn requests_reuse_one_ipc_connection_per_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let rib = dir.path().join("rib.sock");
    let ribd = serve(&rib, ("ribd", "rt1"), rib_with_one_route);
    let f = fixture(vec![(ServiceRef::RibTable("rt1".into()), rib)]).await;

    for _ in 0..10 {
        let (s, _) = send(&f.app, Method::GET, "/v1/routes/rt1", None).await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(
        ribd.load(Ordering::SeqCst),
        1,
        "ten requests, one handshake to nos-ribd"
    );
}

/// A parked connection whose daemon has gone away is retried on a fresh one,
/// not surfaced as an error.
#[tokio::test]
async fn a_stale_pooled_connection_is_retried_on_a_fresh_one() {
    let dir = tempfile::tempdir().unwrap();
    let rib = dir.path().join("rib.sock");
    let ribd = serve_with(&rib, ("ribd", "rt1"), true, rib_with_one_route);
    let f = fixture(vec![(ServiceRef::RibTable("rt1".into()), rib)]).await;

    for _ in 0..3 {
        let (s, _) = send(&f.app, Method::GET, "/v1/routes/rt1", None).await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(ribd.load(Ordering::SeqCst), 3);
}

/// `after`/`limit` reach `nos-ribd` (limit clamped), a bad cursor is a 400,
/// and the last page's `next` is null.
#[tokio::test]
async fn routes_pagination_params_are_forwarded_and_validated() {
    let dir = tempfile::tempdir().unwrap();
    let rib = dir.path().join("rib.sock");
    serve(&rib, ("ribd", "rt1"), |req: RibRequest| match req {
        RibRequest::GetRoutesPage { after, limit, .. } => {
            assert_eq!(after, Some("10.0.0.0/8".parse().unwrap()));
            RibEvent::RoutesPage {
                routes: vec![],
                next: (limit == 5).then(|| "11.0.0.0/8".parse().unwrap()),
            }
        }
        _ => RibEvent::Error("unsupported".into()),
    });
    let f = fixture(vec![(ServiceRef::RibTable("rt1".into()), rib)]).await;
    let (s, v) = send(
        &f.app,
        Method::GET,
        "/v1/routes/rt1?after=10.0.0.0/8&limit=5",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["pagination"]["limit"], 5);
    assert_eq!(v["pagination"]["next"], "11.0.0.0/8");
    // 0 and over-large limits are clamped to 1 and 1000.
    let (_, v) = send(
        &f.app,
        Method::GET,
        "/v1/routes/rt1?after=10.0.0.0/8&limit=0",
        None,
    )
    .await;
    assert_eq!(v["pagination"]["limit"], 1);
    assert!(v["pagination"]["next"].is_null());
    let (_, v) = send(
        &f.app,
        Method::GET,
        "/v1/routes/rt1?after=10.0.0.0/8&limit=99999",
        None,
    )
    .await;
    assert_eq!(v["pagination"]["limit"], 1000);
    let (s, _) = send(&f.app, Method::GET, "/v1/routes/rt1?after=nope", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

mod over_tls {
    //! The real listener loop: TLS 1.3 with post-quantum key exchange, HTTP/2,
    //! and the user taken from the client's certificate.

    use std::net::Ipv4Addr;
    use std::time::Duration;

    use hyper_util::rt::{TokioExecutor, TokioIo};
    use nos_pki::rest::{client_config, RestServer};
    use nos_pki::{generate_csr_for, Ca, KeyAlg, PeerId};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    use super::*;

    type Sender = hyper::client::conn::http2::SendRequest<Body>;

    struct Tls {
        ca: Ca,
        addr: std::net::SocketAddr,
        _stop: watch::Sender<bool>,
        _fixture: Fixture,
    }

    async fn start() -> Tls {
        start_capped(nos_rest::listen::MAX_CONNECTIONS).await
    }

    async fn start_capped(cap: usize) -> Tls {
        let f = fixture(vec![]).await;
        let ca = Ca::new(KeyAlg::EcdsaP256).unwrap();
        let server = Arc::new(RestServer::new(ca.cert_der()).unwrap());
        let (csr, key) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
        let cert = ca
            .sign_server_csr(
                &csr,
                &[Ipv4Addr::LOCALHOST.into()],
                Duration::from_secs(3600),
            )
            .unwrap();
        server.set_certificate(&cert, &key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = watch::channel(false);
        tokio::spawn(nos_rest::listen::serve(
            listener,
            f.app.clone(),
            server,
            stop_rx,
            cap,
        ));
        Tls {
            ca,
            addr,
            _stop: stop,
            _fixture: f,
        }
    }

    fn user_cert(ca: &Ca, name: &str) -> (Vec<u8>, Vec<u8>) {
        let (csr, key) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
        let cert = ca
            .sign_csr(&csr, &PeerId::new("user", name), Duration::from_secs(3600))
            .unwrap();
        (cert, key.to_vec())
    }

    impl Tls {
        /// An HTTP/2 connection presenting `identity`; asserts ALPN chose h2.
        async fn connect(&self, identity: Option<(&[u8], &[u8])>) -> Sender {
            let cfg = client_config(self.ca.cert_pem().as_bytes(), identity).unwrap();
            let tcp = TcpStream::connect(self.addr).await.unwrap();
            let tls = TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()), tcp)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(conn);
            sender
        }
    }

    async fn get(mut sender: Sender, path: &str) -> StatusCode {
        let req = HttpRequest::builder()
            .uri(format!("https://127.0.0.1{path}"))
            .body(Body::empty())
            .unwrap();
        sender.send_request(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn many_requests_multiplex_over_one_connection_and_the_certificate_names_the_user() {
        let t = start().await;
        let (cert, key) = user_cert(&t.ca, USER);
        let sender = t.connect(Some((&cert, &key))).await;
        let statuses =
            futures::future::join_all((0..20).map(|_| get(sender.clone(), "/v1/config"))).await;
        assert!(
            statuses.iter().all(|s| *s == StatusCode::OK),
            "{statuses:?}"
        );
    }

    #[tokio::test]
    async fn a_connection_past_the_cap_is_closed_unhandshaken_and_its_slot_is_reused() {
        use tokio::io::AsyncReadExt;
        let t = start_capped(1).await;
        let (cert, key) = user_cert(&t.ca, USER);
        let first = t.connect(Some((&cert, &key))).await;
        assert_eq!(get(first.clone(), "/v1/config").await, StatusCode::OK);

        let mut second = TcpStream::connect(t.addr).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
            .await
            .expect("refused connection must be closed promptly");
        assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");

        drop(first);
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let tcp = TcpStream::connect(t.addr).await.unwrap();
            let cfg = client_config(t.ca.cert_pem().as_bytes(), Some((&cert, &key))).unwrap();
            if TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()), tcp)
                .await
                .is_ok()
            {
                return;
            }
        }
        panic!("the slot was never released");
    }

    #[tokio::test]
    async fn a_certificate_for_an_unknown_user_or_none_at_all_is_401() {
        let t = start().await;
        let (cert, key) = user_cert(&t.ca, "nobody");
        assert_eq!(
            get(t.connect(Some((&cert, &key))).await, "/v1/config").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get(t.connect(None).await, "/v1/config").await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn login_works_without_a_certificate_over_tls() {
        let t = start().await;
        let mut sender = t.connect(None).await;
        let req = HttpRequest::builder()
            .method(Method::POST)
            .uri("https://127.0.0.1/v1/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"user": USER, "password": PASSWORD, "csr": "AQID"}).to_string(),
            ))
            .unwrap();
        assert_eq!(
            sender.send_request(req).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_certificate_from_another_ca_never_gets_a_request_through() {
        let t = start().await;
        let other = Ca::new(KeyAlg::EcdsaP256).unwrap();
        let (cert, key) = user_cert(&other, USER);
        let cfg = client_config(t.ca.cert_pem().as_bytes(), Some((&cert, &key))).unwrap();
        let tcp = TcpStream::connect(t.addr).await.unwrap();
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()), tcp)
            .await;
        // TLS 1.3 completes the client side before the server rules on its
        // certificate, so the rejection shows up on first use.
        let refused = match tls {
            Err(_) => true,
            Ok(tls) => {
                let handshake = hyper::client::conn::http2::handshake::<_, _, Body>(
                    TokioExecutor::new(),
                    TokioIo::new(tls),
                )
                .await;
                match handshake {
                    Err(_) => true,
                    Ok((mut sender, conn)) => {
                        tokio::spawn(conn);
                        let req = HttpRequest::builder()
                            .uri("https://127.0.0.1/v1/config")
                            .body(Body::empty())
                            .unwrap();
                        sender.send_request(req).await.is_err()
                    }
                }
            }
        };
        assert!(refused, "a certificate from another CA must not be served");
    }
}

#[tokio::test]
async fn bgp_routes_are_paged_per_instance_with_an_opaque_cursor() {
    use nos_proto::{BgpRouteCursor, BgpRouteSummary, RpkiValidationState};
    let key = |n: u8| BgpRouteCursor {
        prefix: format!("10.0.{n}.0/24").parse().unwrap(),
        peer: None,
        path_id: 0,
    };
    let dir = tempfile::tempdir().unwrap();
    let bgpd = dir.path().join("bgp.sock");
    serve(&bgpd, ("bgpd", "r1"), move |req: BgpRequest| match req {
        BgpRequest::GetRoutesPage { after, limit } => {
            let rest: Vec<u8> = (0..3)
                .filter(|n| after.is_none_or(|a| key(*n) > a))
                .collect();
            let take = &rest[..rest.len().min(limit as usize)];
            BgpEvent::RoutesPage {
                routes: take
                    .iter()
                    .map(|n| BgpRouteSummary {
                        prefix: key(*n).prefix.to_string(),
                        peer: None,
                        next_hop: None,
                        as_path: String::new(),
                        origin_as: None,
                        local_pref: limit,
                        best: true,
                        validation_state: RpkiValidationState::NotFound,
                        unknown_attributes: vec![nos_proto::UnknownAttributeSummary {
                            attr_type: 0xfe,
                            flags: 0xe0,
                            value: "deadbeef".into(),
                        }],
                        tag: None,
                        aspa_state: Some(nos_proto::AspaState::Unknown),
                    })
                    .collect(),
                next: (take.len() < rest.len()).then(|| key(*take.last().unwrap())),
            }
        }
        _ => BgpEvent::PeerNotFound,
    });
    let f = fixture(vec![(ServiceRef::BgpInstance("r1".into()), bgpd)]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/v1?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/v1/bgp-instance/r1",
        Some(bgp_instance("r1", 1)),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/v1/commit", None).await;

    // No parameters: every instance's first page at the default size.
    let (s, v) = send(app, Method::GET, "/v1/bgp/routes", None).await;
    assert_eq!(s, StatusCode::OK);
    let r = &v[0]["result"];
    assert_eq!(r["items"].as_array().unwrap().len(), 3);
    assert_eq!(r["pagination"], json!({"limit": 1000, "next": null}));
    assert_eq!(
        r["items"][0]["unknown_attributes"],
        json!([{"attr_type": 254, "flags": 224, "value": "deadbeef"}])
    );

    // Two pages by following the opaque cursor.
    let (_, v) = send(app, Method::GET, "/v1/bgp/routes?instance=r1&limit=2", None).await;
    let r = &v[0]["result"];
    assert_eq!(r["items"].as_array().unwrap().len(), 2);
    let next = r["pagination"]["next"].as_str().unwrap().to_string();
    assert!(!next.contains(['/', '.', ':']), "opaque, URL-safe: {next}");
    let (s, v) = send(
        app,
        Method::GET,
        &format!("/v1/bgp/routes?instance=r1&limit=2&after={next}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let r = &v[0]["result"];
    assert_eq!(r["items"][0]["prefix"], json!("10.0.2.0/24"));
    assert_eq!(r["pagination"], json!({"limit": 2, "next": null}));

    // The limit is clamped to 1..=1000.
    let (_, v) = send(app, Method::GET, "/v1/bgp/routes?instance=r1&limit=0", None).await;
    assert_eq!(v[0]["result"]["pagination"]["limit"], json!(1));
    let (_, v) = send(
        app,
        Method::GET,
        "/v1/bgp/routes?instance=r1&limit=5000",
        None,
    )
    .await;
    assert_eq!(v[0]["result"]["pagination"]["limit"], json!(1000));

    // Pagination needs ?instance=, a bad cursor is 400, an unknown instance 404.
    for bad in [
        "/v1/bgp/routes?limit=2",
        "/v1/bgp/routes?after=AAAA",
        "/v1/bgp/routes?instance=r1&after=nope",
    ] {
        let (s, _) = send(app, Method::GET, bad, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, _) = send(app, Method::GET, "/v1/bgp/routes?instance=zz", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// #723: `/v1/bgp/evpn` and `/v1/bgp/flowspec` use the same envelope, opaque
/// cursor and `?instance=` rule as `/v1/bgp/routes`.
#[tokio::test]
async fn bgp_evpn_and_flowspec_are_paged_per_instance_with_an_opaque_cursor() {
    use nos_proto::{EvpnRouteCursor, EvpnRouteSummary, FlowspecRouteCursor, FlowspecRouteSummary};
    let peer: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let bgpd = dir.path().join("bgp.sock");
    serve(&bgpd, ("bgpd", "r1"), move |req: BgpRequest| match req {
        BgpRequest::GetEvpnRoutesPage { after, limit } => BgpEvent::EvpnRoutesPage {
            routes: vec![EvpnRouteSummary {
                peer,
                route_type: 2,
                route: after.as_ref().map_or("first", |_| "second").into(),
                next_hop: peer,
                extended_communities: vec![limit.to_string()],
                local_pref: 0,
                communities: vec![0xFFFF_0000],
                tunnel_endpoint: None,
                best: false,
                as_path: String::new(),
                originator_id: None,
                cluster_list: Vec::new(),
            }],
            next: after.is_none().then(|| EvpnRouteCursor {
                peer,
                route: "first".into(),
            }),
        },
        BgpRequest::GetFlowspecRoutesPage { after, .. } => BgpEvent::FlowspecRoutesPage {
            routes: vec![FlowspecRouteSummary {
                peer,
                nlri: after.as_ref().map_or("first", |_| "second").into(),
                extended_communities: vec![],
                validity: "valid".into(),
                actions: vec![],
                dataplane: None,
                family: "ipv4-flowspec".into(),
                rd: None,
                path_id: None,
            }],
            next: after.is_none().then(|| FlowspecRouteCursor {
                peer,
                family: "ipv4-flowspec".into(),
                nlri: "first".into(),
            }),
        },
        _ => BgpEvent::PeerNotFound,
    });
    let f = fixture(vec![(ServiceRef::BgpInstance("r1".into()), bgpd)]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/v1?base=current", None).await;
    send(
        app,
        Method::PUT,
        "/v1/transactions/v1/bgp-instance/r1",
        Some(bgp_instance("r1", 1)),
    )
    .await;
    send(app, Method::POST, "/v1/transactions/v1/commit", None).await;

    for (path, field) in [("evpn", "route"), ("flowspec", "nlri")] {
        // No parameters: the first page of every instance, with a next.
        let (s, v) = send(app, Method::GET, &format!("/v1/bgp/{path}"), None).await;
        assert_eq!(s, StatusCode::OK);
        let r = &v[0]["result"];
        assert_eq!(r["items"][0][field], json!("first"), "{path}");
        let next = r["pagination"]["next"].as_str().unwrap().to_string();
        assert_eq!(r["pagination"]["limit"], json!(1000));
        assert!(!next.contains(['/', '.', ':']), "opaque, URL-safe: {next}");
        let (_, v) = send(
            app,
            Method::GET,
            &format!("/v1/bgp/{path}?instance=r1&limit=5&after={next}"),
            None,
        )
        .await;
        let r = &v[0]["result"];
        assert_eq!(r["items"][0][field], json!("second"), "{path}");
        assert_eq!(r["pagination"], json!({"limit": 5, "next": null}));
        for bad in [
            format!("/v1/bgp/{path}?limit=2"),
            format!("/v1/bgp/{path}?instance=r1&after=nope"),
        ] {
            let (s, _) = send(app, Method::GET, &bad, None).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        }
        let (s, _) = send(
            app,
            Method::GET,
            &format!("/v1/bgp/{path}?instance=zz"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }
}

/// `n` IPv4 /24 static routes from `10.<base>.0.0`, as the config's JSON.
fn static_routes(base: u32, n: u32) -> Vec<Value> {
    (0..n)
        .map(|i| {
            json!({
                "subnet": format!("10.{}.{}.0/24", base + i / 256, i % 256),
                "gateway": "192.0.2.1",
                "bfd": null,
            })
        })
        .collect()
}

/// Many routes go in as whole-subsection PUTs (#754): 20k in one list PUT, then
/// the same count as four instances of 5k. A list PUT replaces the list, and a
/// body past axum's 2 MiB default is refused with 413, not truncated.
#[tokio::test]
async fn a_large_list_goes_in_as_one_subsection_put() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    let tx = "/v1/transactions/big";
    assert_eq!(
        send(app, Method::POST, &format!("{tx}?base=blank"), None)
            .await
            .0,
        StatusCode::CREATED
    );

    // The instance first, then every route of its list in one request.
    let (s, _) = send(
        app,
        Method::PUT,
        &format!("{tx}/static-routing-instance/s1"),
        Some(json!({"name": "s1", "routes": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = send(
        app,
        Method::PUT,
        &format!("{tx}/static-routing-instance/s1/route"),
        Some(Value::Array(static_routes(0, 20_000))),
    )
    .await;
    assert_eq!(
        (s, v.as_array().map(Vec::len)),
        (StatusCode::OK, Some(20_000))
    );

    // A second PUT of the list replaces it, it does not append.
    let (s, v) = send(
        app,
        Method::PUT,
        &format!("{tx}/static-routing-instance/s1/route"),
        Some(Value::Array(static_routes(0, 3))),
    )
    .await;
    assert_eq!((s, v.as_array().map(Vec::len)), (StatusCode::OK, Some(3)));

    // The split structure: four instances (a list each) of 5k routes.
    for (i, base) in [0u32, 30, 60, 90].into_iter().enumerate() {
        let name = format!("part{i}");
        let (s, _) = send(
            app,
            Method::PUT,
            &format!("{tx}/static-routing-instance/{name}"),
            Some(json!({"name": name, "routes": static_routes(base, 5_000)})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{name}");
    }
    let (_, whole) = send(app, Method::GET, tx, None).await;
    let counts: Vec<_> = whole["config"]["static_routing_instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["routes"].as_array().unwrap().len())
        .collect();
    assert_eq!(counts, [3, 5_000, 5_000, 5_000, 5_000]);

    // Past the 2 MiB body limit the list is refused whole.
    let (s, _) = send(
        app,
        Method::PUT,
        &format!("{tx}/static-routing-instance/s1/route"),
        Some(Value::Array(static_routes(0, 40_000))),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let (_, v) = send(
        app,
        Method::GET,
        &format!("{tx}/static-routing-instance/s1/route"),
        None,
    )
    .await;
    assert_eq!(v.as_array().map(Vec::len), Some(3));
}

/// #755: authentication probes `UserExists`; it never fetches the config
/// (`Request::Get`), and an unreachable `nos-configd` fails closed (503).
#[tokio::test]
async fn client_auth_probes_user_exists_and_never_fetches_the_config() {
    use nos_proto::{Event, Request};
    as_restd();
    let dir = tempfile::tempdir().unwrap();
    let (config_socket, watchdog_socket) = (dir.path().join("c.sock"), dir.path().join("w.sock"));
    let (gets, probes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (g, p) = (gets.clone(), probes.clone());
    serve(
        &config_socket,
        ("configd", ""),
        move |req: Request| match req {
            Request::UserExists { name } => {
                p.fetch_add(1, Ordering::SeqCst);
                Event::UserExists(name == USER)
            }
            Request::Get => {
                g.fetch_add(1, Ordering::SeqCst);
                Event::Error("no".into())
            }
            _ => Event::Error("unsupported".into()),
        },
    );
    serve(&watchdog_socket, ("watchdog", ""), |_: WatchdogRequest| {
        WatchdogEvent::RestSessionLive { claim: None }
    });
    let app = api::router(Daemons::new(watchdog_socket, config_socket));

    for _ in 0..5 {
        let (s, _) = send(&app, Method::GET, "/openapi.json", None).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, _) = send_as(&app, Method::GET, "/openapi.json", None, Some("mallory")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(
        gets.load(Ordering::SeqCst),
        0,
        "auth must not fetch the config"
    );
    assert_eq!(probes.load(Ordering::SeqCst), 6);

    // configd unreachable: fail closed.
    let dir2 = tempfile::tempdir().unwrap();
    let watchdog = dir2.path().join("w.sock");
    serve(&watchdog, ("watchdog", ""), |_: WatchdogRequest| {
        WatchdogEvent::RestSessionLive { claim: None }
    });
    let app = api::router(Daemons::new(watchdog, dir2.path().join("missing.sock")));
    let (s, _) = send(&app, Method::GET, "/openapi.json", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

/// #759: the show routes list instances with `ListBgpInstances` /
/// `ListOspfInstances` / `ListOspfv3Instances`, and the listener reads its
/// table with `GetRestApi`; none of them sends `Request::Get`.
#[tokio::test]
async fn show_routes_and_listener_never_fetch_the_config() {
    use nos_proto::{Event, Request};
    as_restd();
    let dir = tempfile::tempdir().unwrap();
    let (config_socket, watchdog_socket) = (dir.path().join("c.sock"), dir.path().join("w.sock"));
    let (gets, lists, apis) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (g, l, a) = (gets.clone(), lists.clone(), apis.clone());
    serve(
        &config_socket,
        ("configd", ""),
        move |req: Request| match req {
            Request::UserExists { name } => Event::UserExists(name == USER),
            Request::ListBgpInstances
            | Request::ListOspfInstances
            | Request::ListOspfv3Instances
            | Request::ListIsisInstances => {
                l.fetch_add(1, Ordering::SeqCst);
                Event::InstanceNames(vec![])
            }
            Request::GetRestApi { .. } => {
                a.fetch_add(1, Ordering::SeqCst);
                Event::RestApi(None)
            }
            Request::Get => {
                g.fetch_add(1, Ordering::SeqCst);
                Event::Error("no".into())
            }
            _ => Event::Error("unsupported".into()),
        },
    );
    serve(&watchdog_socket, ("watchdog", ""), |_: WatchdogRequest| {
        WatchdogEvent::RestSessionLive { claim: None }
    });
    let daemons = Daemons::new(watchdog_socket, config_socket);
    let app = api::router(daemons.clone());
    for uri in [
        "/v1/bgp/summary",
        "/v1/bgp/rpki",
        "/v1/bgp/bmp",
        "/v1/bgp/evpn",
        "/v1/ospf/neighbors",
        "/v1/ospf/database",
        "/v1/ospf/segment-routing",
        "/v1/ospf/routes",
        "/v1/ospf/instance",
        "/v1/ospfv3/instance",
        "/v1/ospfv3/neighbors",
        "/v1/ospfv3/database",
        "/v1/ospfv3/routes",
        "/v1/isis/neighbors",
        "/v1/isis/interfaces",
        "/v1/isis/database",
        "/v1/isis/routes",
    ] {
        let (s, _) = send(&app, Method::GET, uri, None).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
    }
    assert_eq!(lists.load(Ordering::SeqCst), 17);
    assert_eq!(daemons.rest_api("rt1").await.unwrap(), None);
    assert_eq!(apis.load(Ordering::SeqCst), 1);
    assert_eq!(gets.load(Ordering::SeqCst), 0, "no Request::Get");
}

/// `PATCH` with an explicit `Content-Type` and optional `If-Match`.
async fn patch(
    app: &Router,
    uri: &str,
    ctype: &str,
    body: &str,
    if_match: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = HttpRequest::builder()
        .method(Method::PATCH)
        .uri(uri)
        .header(header::CONTENT_TYPE, ctype)
        .extension(PeerUser(
            Some(USER.to_string()),
            Some("live".to_string()),
            None,
        ));
    if let Some(t) = if_match {
        req = req.header(header::IF_MATCH, t);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn patch_merges_keeps_siblings_deletes_on_null_and_honours_if_match() {
    const MP: &str = "application/merge-patch+json";
    let f = fixture(vec![]).await;
    let app = &f.app;
    send(app, Method::POST, "/v1/transactions/t1?base=blank", None).await;
    let url = "/v1/transactions/t1/bgp-instance/r1";
    let mut r1 = bgp_instance("r1", 65000);
    r1["cluster_id"] = json!("9.9.9.9");
    send(app, Method::PUT, url, Some(r1)).await;

    // In-place change: siblings survive.
    let (s, v) = patch(app, url, MP, r#"{"asn":65009}"#, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (&v["asn"], &v["router_id"]),
        (&json!(65009), &json!("1.1.1.1"))
    );
    // Parameters on the media type are fine.
    let ct = "application/merge-patch+json; charset=utf-8";
    assert_eq!(
        patch(app, url, ct, r#"{"asn":65010}"#, None).await.0,
        StatusCode::OK
    );
    // null deletes the key.
    let (s, v) = patch(app, url, MP, r#"{"cluster_id":null}"#, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["cluster_id"].is_null(), "{v}");
    assert_eq!(v["asn"], 65010);
    // A scalar field addressed directly.
    let (s, v) = patch(app, "/v1/transactions/t1/hostname", MP, r#""h2""#, None).await;
    assert_eq!((s, v), (StatusCode::OK, json!("h2")));

    // Media type and body errors; nothing changes.
    for ct in ["application/json", "text/plain"] {
        assert_eq!(
            patch(app, url, ct, "{}", None).await.0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }
    assert_eq!(
        patch(app, url, MP, "{", None).await.0,
        StatusCode::BAD_REQUEST
    );

    // If-Match: a stale tag is 412 and changes nothing; the current one works.
    let (_, etag, _) = send_full(
        app,
        Method::GET,
        "/v1/transactions/t1",
        None,
        Some(USER),
        None,
    )
    .await;
    let cur = etag.unwrap();
    assert_eq!(
        patch(app, url, MP, r#"{"asn":1}"#, Some("\"999\"")).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        patch(
            app,
            "/v1/transactions/gone/hostname",
            MP,
            r#""x""#,
            Some("*")
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        patch(app, "/v1/transactions/gone/hostname", MP, r#""x""#, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (_, v) = send(app, Method::GET, &format!("{url}/asn"), None).await;
    assert_eq!(v, 65010);
    assert_eq!(
        patch(app, url, MP, r#"{"asn":1}"#, Some(&cur)).await.0,
        StatusCode::OK
    );
}

/// RESTCONF (#1176): one request, with optional body and one header; returns
/// status, headers and the JSON body.
async fn rc(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    hdr: Option<(header::HeaderName, &str)>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = HttpRequest::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/yang-data+json")
        .extension(PeerUser(
            Some(USER.to_string()),
            Some("live".to_string()),
            None,
        ));
    if let Some((n, v)) = hdr {
        req = req.header(n, v);
    }
    let resp = app
        .clone()
        .oneshot(
            req.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[allow(clippy::many_single_char_names)]
async fn restconf_crud_etag_and_errors() {
    let f = fixture(vec![]).await;
    let app = &f.app;
    let d = "/restconf/data";
    let r1 = "/restconf/data/nos-config:bgp-instance=r1";

    // POST creates (201 + Location), again is 409 data-exists.
    let body = json!({"nos-config:bgp_instances": [bgp_instance("r1", 65000)]});
    let (s, h, _) = rc(app, Method::POST, d, Some(body.clone()), None).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(
        h[header::LOCATION],
        "/restconf/data/nos-config:bgp_instances=r1"
    );
    let (s, _, v) = rc(app, Method::POST, d, Some(body), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(
        v["ietf-restconf:errors"]["error"][0]["error-tag"],
        "data-exists"
    );

    // GET: wrapped entry, ETag, 304 on If-None-Match, depth and fields.
    let (s, h, v) = rc(app, Method::GET, r1, None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "application/yang-data+json");
    assert_eq!(v["nos-config:bgp-instance"][0]["asn"], 65000);
    let tag = h[header::ETAG].to_str().unwrap().to_string();
    let inm = Some((header::IF_NONE_MATCH, tag.as_str()));
    assert_eq!(
        rc(app, Method::GET, r1, None, inm).await.0,
        StatusCode::NOT_MODIFIED
    );
    let (_, _, v) = rc(app, Method::GET, &format!("{r1}?fields=asn"), None, None).await;
    assert_eq!(v["nos-config:bgp-instance"], json!([{"asn": 65000}]));
    let (_, _, v) = rc(
        app,
        Method::GET,
        &format!("{d}/nos-config:config?depth=1"),
        None,
        None,
    )
    .await;
    assert_eq!(v["nos-config:config"], json!({}));
    let nonconfig = format!("{r1}?content=nonconfig");
    assert_eq!(
        rc(app, Method::GET, &nonconfig, None, None).await.0,
        StatusCode::NO_CONTENT
    );
    let bogus = format!("{r1}?bogus=1");
    assert_eq!(
        rc(app, Method::GET, &bogus, None, None).await.0,
        StatusCode::BAD_REQUEST
    );

    // PATCH merges; a stale If-Match is 412 and changes nothing.
    let patch = json!({"nos-config:bgp-instance": [{"asn": 65001}]});
    let im = Some((header::IF_MATCH, tag.as_str()));
    let (s, ..) = rc(app, Method::PATCH, r1, Some(patch.clone()), im.clone()).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, v) = rc(app, Method::PATCH, r1, Some(patch), im).await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        v["ietf-restconf:errors"]["error"][0]["error-tag"],
        "operation-failed"
    );
    let (_, _, v) = rc(app, Method::GET, &format!("{r1}/asn"), None, None).await;
    assert_eq!(v["asn"], 65001);

    // PUT on a scalar replaces (204); a wrong node name is 400.
    let host = "/restconf/data/nos-config:hostname";
    let put = |b: Value| rc(app, Method::PUT, host, Some(b), None);
    // `hostname` has a default, so it already exists: replace, not create.
    assert_eq!(
        put(json!({"nos-config:hostname": "h1"})).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        put(json!({"hostname": "h2"})).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(put(json!({"asn": 1})).await.0, StatusCode::BAD_REQUEST);

    // PUT of a new list entry creates it.
    let r2 = json!({"nos-config:bgp-instance": [bgp_instance("r2", 65002)]});
    let (s, ..) = rc(
        app,
        Method::PUT,
        "/restconf/data/nos-config:bgp-instance=r2",
        Some(r2),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // DELETE, then 404 missing-element.
    assert_eq!(
        rc(app, Method::DELETE, r1, None, None).await.0,
        StatusCode::NO_CONTENT
    );
    let (s, _, v) = rc(app, Method::DELETE, r1, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(
        v["ietf-restconf:errors"]["error"][0]["error-tag"],
        "missing-element"
    );
    assert_eq!(
        rc(app, Method::GET, r1, None, None).await.0,
        StatusCode::NOT_FOUND
    );

    // OPTIONS, content negotiation, discovery.
    let (s, h, _) = rc(app, Method::OPTIONS, r1, None, None).await;
    assert!(s.is_success() && h[header::ALLOW].to_str().unwrap().contains("PATCH"));
    let xml = Some((header::ACCEPT, "application/yang-data+xml"));
    assert_eq!(
        rc(app, Method::GET, r1, None, xml).await.0,
        StatusCode::NOT_ACCEPTABLE
    );
    for p in [
        "/restconf",
        "/restconf/yang-library-version",
        "/restconf/yang/nos-config.yang",
        "/.well-known/host-meta",
    ] {
        assert_eq!(rc(app, Method::GET, p, None, None).await.0, StatusCode::OK);
    }
    let lib = "/restconf/data/ietf-yang-library:yang-library";
    let (_, _, v) = rc(app, Method::GET, lib, None, None).await;
    assert_eq!(
        v["ietf-yang-library:yang-library"]["module-set"][0]["module"][0]["name"],
        "nos-config"
    );

    // Implicit transactions never leak: all 32 slots are still free.
    for i in 0..32 {
        let uri = format!("/v1/transactions/after{i}?base=blank");
        let (s, ..) = send_full(app, Method::POST, &uri, None, Some(USER), None).await;
        assert_eq!(s, StatusCode::CREATED, "{i}");
    }
}

fn summary(table: &str) -> nos_proto::RibSummary {
    nos_proto::RibSummary {
        table: table.into(),
        vrf: None,
        kernel_table: None,
        ipv4_prefixes: 2,
        ipv6_prefixes: 0,
        sources: vec![],
    }
}

/// The route filter reaches `nos-ribd`; bad filters are 400s; `/summary` is a
/// passthrough and not parsed as an address; the table list marks a table
/// whose ribd is down as not running (#1445).
#[tokio::test]
async fn route_filter_summary_and_table_list() {
    let dir = tempfile::tempdir().unwrap();
    let rib = dir.path().join("rib.sock");
    serve(&rib, ("ribd", "rt1"), |req: RibRequest| match req {
        RibRequest::GetRoutesPage { filter, .. } => {
            assert_eq!(
                filter,
                RouteFilter {
                    source: Some(RouteSourceKind::Bgp),
                    prefix: Some("10.0.0.0/8".parse().unwrap()),
                    longer: true,
                }
            );
            RibEvent::RoutesPage {
                routes: vec![],
                next: None,
            }
        }
        RibRequest::GetSummary => RibEvent::Summary(summary("rt1")),
        RibRequest::GetSrPolicies => RibEvent::SrPolicies(nos_proto::SrPolicies {
            policies: vec![],
            on_demand: vec![nos_proto::SrOnDemandState {
                color: 200,
                algorithm: 128,
                next_hops: vec![],
            }],
        }),
        _ => RibEvent::Error("unsupported".into()),
    });
    let f = fixture(vec![(ServiceRef::RibTable("rt1".into()), rib)]).await;
    let (s, _) = send(
        &f.app,
        Method::GET,
        "/v1/routes/rt1?protocol=bgp&prefix=10.0.0.0/8&longer=true",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    for bad in ["protocol=nope", "prefix=nope", "longer=true"] {
        let uri = format!("/v1/routes/rt1?{bad}");
        let (s, _) = send(&f.app, Method::GET, &uri, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, v) = send(&f.app, Method::GET, "/v1/routes/rt1/summary", None).await;
    assert_eq!((s, v["ipv4_prefixes"].clone()), (StatusCode::OK, 2.into()));
    let (s, v) = send(&f.app, Method::GET, "/v1/routes", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v[0]["table"], "rt1");
    assert_eq!(v[0]["running"], true);
    assert_eq!(v[0]["summary"]["table"], "rt1");
    assert_eq!(v[1]["table"], "rt2");
    assert_eq!(v[1]["running"], false);
    assert!(v[1]["summary"].is_null());

    // #2059: the SR policies, of every table or of one.
    let path = "/v1/segment-routing/policies";
    let (s, v) = send(&f.app, Method::GET, path, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v[0]["state"]["on_demand"][0]["algorithm"], 128);
    assert!(v[1]["state"].is_null());
    let (s, v) = send(&f.app, Method::GET, &format!("{path}?table=rt2"), None).await;
    assert_eq!((s, v[0]["table"].clone()), (StatusCode::OK, "rt2".into()));
    let (s, _) = send(&f.app, Method::GET, &format!("{path}?table=nope"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn show_dhcp_client_serves_the_status() {
    use nos_proto::{
        DhcpClientEvent, DhcpClientLinkStatus, DhcpClientRequest, DhcpClientState, DhcpClientStatus,
    };
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("dhcp-client.sock");
    serve(&sock, ("dhcpcd", ""), |_: DhcpClientRequest| {
        DhcpClientEvent::Status(DhcpClientStatus {
            clients: vec![DhcpClientLinkStatus {
                interface: "eth1.0".into(),
                state: DhcpClientState::NoLink,
                address: Some("10.0.0.5/24".parse().unwrap()),
                ..Default::default()
            }],
        })
    });
    let f = fixture(vec![(ServiceRef::DhcpClient, sock)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/dhcp-client", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["clients"][0]["state"], "no-link");
    assert_eq!(v["clients"][0]["address"], "10.0.0.5/24");
    let none = fixture(vec![]).await;
    let (s, _) = send(&none.app, Method::GET, "/v1/dhcp-client", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn show_stamp_serves_the_sessions_and_the_reflector() {
    use nos_proto::{StampEvent, StampReflectorStatus, StampRequest};
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("stamp.sock");
    serve(&sock, ("stampd", ""), |req: StampRequest| match req {
        StampRequest::GetSessions => StampEvent::Sessions(vec![]),
        StampRequest::GetReflector => StampEvent::Reflector(vec![StampReflectorStatus {
            routing_table: "rt1".into(),
            family: "ipv4".into(),
            port: 862,
            listening: true,
            authenticated: false,
            received: 2,
            reflected: 1,
            dropped_source: 1,
            dropped_loop: 0,
            dropped_rate: 0,
            dropped_auth: 0,
            dropped_malformed: 0,
        }]),
        StampRequest::WatchLinkDelay => panic!("REST never watches"),
    });
    let f = fixture(vec![(ServiceRef::Stamp, sock)]).await;
    let (s, v) = send(&f.app, Method::GET, "/v1/stamp/sessions", None).await;
    assert_eq!((s, v), (StatusCode::OK, serde_json::json!([])));
    let (s, v) = send(&f.app, Method::GET, "/v1/stamp/reflector", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (&v[0]["port"], &v[0]["reflected"]),
        (&862.into(), &1.into())
    );

    let none = fixture(vec![]).await;
    for path in ["/v1/stamp/sessions", "/v1/stamp/reflector"] {
        let (s, _) = send(&none.app, Method::GET, path, None).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }
}
