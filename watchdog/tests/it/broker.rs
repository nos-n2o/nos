use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use nos_pki::{generate_csr, generate_csr_for, Identity, KeyAlg, PeerId};
use nos_proto::{
    Aaa, Admin, Config, Event, IpcCodec, Request, Role, ServiceRef, User, WatchdogEvent,
    WatchdogRequest, CERT_LIMIT,
};
use nos_watchdog::broker::{self, Limits, Sockets};
use nos_watchdog::{EndpointKind, EndpointRegistry, Pki};
use tokio::io::split;
use tokio_util::codec::{FramedRead, FramedWrite};

struct Env {
    tmp: tempfile::TempDir,
    pki: Arc<Pki>,
    broker: PathBuf,
    users: Arc<Mutex<Vec<User>>>,
    /// The `aaa` section and admin keystore the stand-in configd serves.
    aaa: Arc<Mutex<(Aaa, Admin)>>,
    /// The stand-in configd revokes this user while it answers the next
    /// `Get`, once: a deletion racing a login or renewal (#1881).
    revoke_on_get: Arc<Mutex<Option<String>>>,
}

/// A broker plus a stand-in `nos-configd` (a real TLS server holding the
/// `configd` identity) answering `Get` with `users`.
async fn env(users: Vec<User>) -> Env {
    env_with_limits(users, Limits::default()).await
}

async fn env_with_limits(users: Vec<User>, limits: Limits) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let pki = Pki::start(
        tmp.path(),
        Duration::from_secs(60),
        Duration::from_secs(30),
        Duration::from_secs(120),
    )
    .unwrap();
    let users = Arc::new(Mutex::new(users));
    let aaa = Arc::new(Mutex::new((Aaa::default(), Admin::default())));

    let config_socket = tmp.path().join("config.sock");
    let configd = Identity::from_bundle(&pki.mint(Role::Configd, "").unwrap()).unwrap();
    let listener = configd.listen(&config_socket).unwrap();
    let served = users.clone();
    let served_aaa = aaa.clone();
    let revoke_on_get = Arc::new(Mutex::new(None::<String>));
    let (racer, racing_pki) = (revoke_on_get.clone(), pki.clone());
    tokio::spawn(async move {
        loop {
            let incoming = listener.accept().await.unwrap();
            let served = served.clone();
            let served_aaa = served_aaa.clone();
            let (racer, racing_pki) = (racer.clone(), racing_pki.clone());
            tokio::spawn(async move {
                let Ok((stream, _)) = incoming.handshake().await else {
                    return;
                };
                let (r, w) = split(stream);
                let mut reader = FramedRead::new(r, IpcCodec::<Request>::default());
                let mut writer = FramedWrite::new(w, IpcCodec::<Event>::default());
                while let Some(Ok(request)) = reader.next().await {
                    let racing = matches!(request, Request::Get)
                        .then(|| racer.lock().unwrap().take())
                        .flatten();
                    if let Some(user) = racing {
                        racing_pki.revoke_user(&user);
                    }
                    let Some(event) = stub_reply(&served, &served_aaa, request) else {
                        return;
                    };
                    writer.send(event).await.unwrap();
                }
            });
        }
    });

    let registry = EndpointRegistry::default();
    registry
        .set(
            EndpointKind::RibTable,
            "rt1",
            PathBuf::from("/run/nos/rib-rt1.sock"),
        )
        .await;
    let broker_socket = tmp.path().join("watchdog.sock");
    let task = broker::start_with_limits(
        &broker_socket,
        registry,
        Sockets {
            config: config_socket,
            interfaces: PathBuf::from("/run/nos/interface.sock"),
            log: PathBuf::from("/run/nos/log.sock"),
            lacp: PathBuf::from("/run/nos/lacp.sock"),
            lldp: PathBuf::from("/run/nos/lldp.sock"),
            bfd: PathBuf::from("/run/nos/bfd.sock"),
            stp: PathBuf::from("/run/nos/stp.sock"),
            acl: PathBuf::from("/run/nos/acl.sock"),
            radv: PathBuf::from("/run/nos/radv.sock"),
            udld: PathBuf::from("/run/nos/udld.sock"),
            ztp: PathBuf::from("/run/nos/ztp.sock"),
            ntp: PathBuf::from("/run/nos/ntp.sock"),
            probe: "/run/nos/probe.sock".into(),
            vrrp: "/run/nos/vrrp.sock".into(),
            relay: "/run/nos/relay.sock".into(),
            mrouted: "/run/nos/mrouted.sock".into(),
            sflow: "/run/nos/sflow.sock".into(),
            qos: "/run/nos/qos.sock".into(),
            macsec: "/run/nos/macsec.sock".into(),
            stamp: "/run/nos/stamp.sock".into(),
            dhcp_client: "/run/nos/dhcp-client.sock".into(),
        },
        pki.clone(),
        limits,
    )
    .unwrap();
    std::mem::forget(task); // runs for the test's lifetime
    Env {
        tmp,
        pki,
        broker: broker_socket,
        users,
        aaa,
        revoke_on_get,
    }
}

/// The stand-in `nos-configd`'s answer to one request.
fn stub_reply(
    users: &Mutex<Vec<User>>,
    aaa: &Mutex<(Aaa, Admin)>,
    request: Request,
) -> Option<Event> {
    Some(match request {
        Request::Get => {
            let (aaa, admin) = aaa.lock().unwrap().clone();
            Event::Config(Config {
                users: users.lock().unwrap().clone(),
                aaa,
                admin,
                ..Config::default()
            })
        }
        Request::UpgradePasswordHash { user, old, new } => {
            let mut users = users.lock().unwrap();
            match users
                .iter_mut()
                .find(|u| u.name == user && u.password == old)
            {
                Some(u) => {
                    u.password = new;
                    Event::Committed {
                        warnings: vec![],
                        unsaved: true,
                    }
                }
                None => Event::Error("stale".into()),
            }
        }
        Request::ResetUserPassword { user, hash } => {
            let mut users = users.lock().unwrap();
            match users.iter_mut().find(|u| u.name == user) {
                Some(u) => u.password = hash,
                None => users.push(User {
                    name: user,
                    password: hash,
                    ..Default::default()
                }),
            }
            Event::Committed {
                warnings: vec![],
                unsaved: true,
            }
        }
        _ => return None,
    })
}

fn user(name: &str, password: &str) -> User {
    User {
        name: name.to_string(),
        password: nos_password::hash(password),
        ..Default::default()
    }
}

impl Env {
    /// What `nos-cli` does before it has logged in: trust `ca.crt`, present nothing.
    fn anonymous(&self) -> Identity {
        Identity::anonymous_from_pem(&std::fs::read(self.tmp.path().join("ca.crt")).unwrap())
            .unwrap()
    }

    fn daemon(&self, role: Role, name: &str) -> Identity {
        Identity::from_bundle(&self.pki.mint(role, name).unwrap()).unwrap()
    }
}

type Conn = (
    FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<WatchdogEvent>>,
    FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<WatchdogRequest>>,
);

async fn dial(identity: &Identity, path: &Path) -> Conn {
    let stream = identity
        .connect(path, &PeerId::new(Role::Watchdog.as_str(), ""))
        .await
        .unwrap();
    let (r, w) = split(stream);
    (
        FramedRead::new(r, IpcCodec::<WatchdogEvent>::default()),
        FramedWrite::new(w, IpcCodec::<WatchdogRequest>::default()),
    )
}

async fn ask(conn: &mut Conn, request: WatchdogRequest) -> WatchdogEvent {
    conn.1.send(request).await.unwrap();
    conn.0.next().await.unwrap().unwrap()
}

fn login(user: &str, password: &str, csr: Vec<u8>) -> WatchdogRequest {
    WatchdogRequest::Login {
        user: user.to_string(),
        password: password.to_string(),
        csr_der: csr,
    }
}

#[tokio::test]
async fn resolves_config_and_registered_rib_table() {
    let e = env(vec![]).await;
    let mut conn = dial(&e.daemon(Role::Bgpd, "r1"), &e.broker).await;

    let event = ask(
        &mut conn,
        WatchdogRequest::ResolveEndpoint {
            service: ServiceRef::Config,
        },
    )
    .await;
    assert!(matches!(event, WatchdogEvent::Endpoint(p) if p.ends_with("config.sock")));

    let event = ask(
        &mut conn,
        WatchdogRequest::ResolveEndpoint {
            service: ServiceRef::RibTable("rt1".to_string()),
        },
    )
    .await;
    assert!(matches!(event, WatchdogEvent::Endpoint(p) if p == Path::new("/run/nos/rib-rt1.sock")));

    let event = ask(
        &mut conn,
        WatchdogRequest::ResolveEndpoint {
            service: ServiceRef::RibTable("nope".to_string()),
        },
    )
    .await;
    assert!(matches!(event, WatchdogEvent::NotAvailable));
}

#[tokio::test]
async fn an_unauthenticated_peer_can_only_log_in() {
    let e = env(vec![]).await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let event = ask(
        &mut conn,
        WatchdogRequest::ResolveEndpoint {
            service: ServiceRef::Config,
        },
    )
    .await;
    assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
    // ...and the broker hangs up after that first refusal.
    assert!(conn.0.next().await.is_none_or(|r| r.is_err()));
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let event = ask(&mut conn, WatchdogRequest::RenewCert { csr_der: vec![] }).await;
    assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
    assert!(conn.0.next().await.is_none_or(|r| r.is_err()));
}

#[tokio::test]
async fn an_authenticated_wrong_role_peer_stays_connected_after_a_denial() {
    let e = env(vec![]).await;
    let mut conn = dial(&e.daemon(Role::Bgpd, "r1"), &e.broker).await;
    for _ in 0..2 {
        let event = ask(&mut conn, WatchdogRequest::RenewCert { csr_der: vec![] }).await;
        assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
    }
}

#[tokio::test]
async fn login_issues_a_certificate_for_the_authenticated_user_on_the_callers_key() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let (csr, key) = generate_csr().unwrap();
    let id = e.anonymous();
    let mut conn = dial(&id, &e.broker).await;

    let WatchdogEvent::Issued {
        cert_der,
        lifetime_secs,
    } = ask(&mut conn, login("alice", "s3cret", csr)).await
    else {
        panic!("login refused");
    };
    assert_eq!(lifetime_secs, 120);

    id.set_certificate(cert_der, key).unwrap();
    assert_eq!(id.peer(), Some(PeerId::new("user", "alice")));

    // …and the broker now treats that same identity as authenticated.
    let mut conn = dial(&id, &e.broker).await;
    let event = ask(
        &mut conn,
        WatchdogRequest::ResolveEndpoint {
            service: ServiceRef::Config,
        },
    )
    .await;
    assert!(matches!(event, WatchdogEvent::Endpoint(_)), "{event:?}");
}

#[tokio::test]
async fn wrong_password_and_unknown_user_are_indistinguishable_and_slow() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();

    let started = Instant::now();
    let wrong = ask(&mut conn, login("alice", "nope", csr.clone())).await;
    let unknown = ask(&mut conn, login("mallory", "s3cret", csr)).await;
    let (WatchdogEvent::Denied(a), WatchdogEvent::Denied(b)) = (wrong, unknown) else {
        panic!("a bad login was accepted");
    };
    assert_eq!(a, b, "the reply must not reveal which usernames exist");
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "each failure should cost a delay"
    );
}

#[tokio::test]
async fn five_failed_logins_drop_the_connection() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    for _ in 0..5 {
        let event = ask(&mut conn, login("alice", "nope", csr.clone())).await;
        assert!(matches!(event, WatchdogEvent::Denied(_)));
    }
    conn.1.send(login("alice", "s3cret", csr)).await.ok();
    assert!(
        conn.0.next().await.is_none_or(|r| r.is_err()),
        "connection should be closed"
    );
}

#[tokio::test]
async fn a_garbage_csr_is_refused_after_a_correct_password() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let event = ask(&mut conn, login("alice", "s3cret", b"not a csr".to_vec())).await;
    assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
}

#[tokio::test]
async fn a_user_can_renew_until_they_are_deleted_and_daemons_cannot_renew_at_all() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let id = e.anonymous();
    let (csr, key) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(
        &mut dial(&id, &e.broker).await,
        login("alice", "s3cret", csr),
    )
    .await
    else {
        panic!("login refused");
    };
    id.set_certificate(cert_der, key).unwrap();

    let (csr, key) = generate_csr().unwrap();
    let mut conn = dial(&id, &e.broker).await;
    let WatchdogEvent::Issued { cert_der, .. } =
        ask(&mut conn, WatchdogRequest::RenewCert { csr_der: csr }).await
    else {
        panic!("renewal refused");
    };
    id.set_certificate(cert_der, key).unwrap();
    assert_eq!(id.peer(), Some(PeerId::new("user", "alice")));

    let (csr, _) = generate_csr().unwrap();
    let daemon = ask(
        &mut dial(&e.daemon(Role::Bgpd, "r1"), &e.broker).await,
        WatchdogRequest::RenewCert {
            csr_der: csr.clone(),
        },
    )
    .await;
    assert!(matches!(daemon, WatchdogEvent::Denied(_)), "{daemon:?}");

    e.users.lock().unwrap().clear();
    let gone = ask(
        &mut dial(&id, &e.broker).await,
        WatchdogRequest::RenewCert { csr_der: csr },
    )
    .await;
    assert!(matches!(gone, WatchdogEvent::Denied(_)), "{gone:?}");
}

/// Renewals inherit the login time, so they stop at the IPC session cap, and
/// a fresh password login starts a new session.
#[tokio::test]
async fn ipc_renewals_stop_at_the_session_cap() {
    let e = env(vec![user("alice", "s3cret")]).await;
    e.pki.set_ipc_session_max(Duration::from_secs(3));
    let id = e.anonymous();
    let (csr, key) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(
        &mut dial(&id, &e.broker).await,
        login("alice", "s3cret", csr),
    )
    .await
    else {
        panic!("login refused");
    };
    id.set_certificate(cert_der, key).unwrap();

    let (csr, key) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(
        &mut dial(&id, &e.broker).await,
        WatchdogRequest::RenewCert { csr_der: csr },
    )
    .await
    else {
        panic!("renewal inside the cap refused");
    };
    id.set_certificate(cert_der, key).unwrap();

    tokio::time::sleep(Duration::from_secs(4)).await;
    let (csr, _) = generate_csr().unwrap();
    let late = ask(
        &mut dial(&id, &e.broker).await,
        WatchdogRequest::RenewCert { csr_der: csr },
    )
    .await;
    assert!(
        matches!(&late, WatchdogEvent::Denied(m) if m == nos_proto::SESSION_EXPIRED),
        "{late:?}"
    );
}

/// `revoke_user` locks out every IPC certificate the user was issued (the
/// broker enforces the CRL at once), and `revoke` a daemon's, while other
/// identities are untouched.
#[tokio::test]
async fn revoked_user_and_daemon_certificates_no_longer_open_the_broker() {
    let e = env(vec![user("alice", "s3cret"), user("bob", "s3cret")]).await;
    let logged_in = |name: &'static str| {
        let e = &e;
        async move {
            let id = e.anonymous();
            let (csr, key) = generate_csr().unwrap();
            let WatchdogEvent::Issued { cert_der, .. } =
                ask(&mut dial(&id, &e.broker).await, login(name, "s3cret", csr)).await
            else {
                panic!("login refused");
            };
            id.set_certificate(cert_der, key).unwrap();
            id
        }
    };
    let (alice1, alice2, bob) = (
        logged_in("alice").await,
        logged_in("alice").await,
        logged_in("bob").await,
    );
    let bundle = e.pki.mint(Role::Bgpd, "r1").unwrap();
    let daemon = Identity::from_bundle(&bundle).unwrap();
    let watchdog = PeerId::new(Role::Watchdog.as_str(), "");
    let opens = |id: &Identity| {
        let (id, path, watchdog) = (id.clone(), e.broker.clone(), watchdog.clone());
        async move {
            match id.connect(&path, &watchdog).await {
                // A TLS 1.3 client learns of a refused certificate on its first read.
                Ok(s) => {
                    let (r, w) = split(s);
                    let mut conn = (
                        FramedRead::new(r, IpcCodec::<WatchdogEvent>::default()),
                        FramedWrite::new(w, IpcCodec::<WatchdogRequest>::default()),
                    );
                    conn.1
                        .send(WatchdogRequest::ResolveEndpoint {
                            service: ServiceRef::Config,
                        })
                        .await
                        .is_ok()
                        && matches!(conn.0.next().await, Some(Ok(WatchdogEvent::Endpoint(_))))
                }
                Err(_) => false,
            }
        }
    };
    assert!(opens(&alice1).await && opens(&alice2).await && opens(&daemon).await);

    e.pki.revoke_user("alice");
    e.pki.revoke(
        Role::Bgpd,
        "r1",
        vec![nos_pki::Serial::of(&bundle.cert).unwrap()],
    );
    assert!(!opens(&alice1).await);
    assert!(!opens(&alice2).await);
    assert!(!opens(&daemon).await);
    assert!(opens(&bob).await, "another user is untouched");
    assert!(
        opens(&e.daemon(Role::Bgpd, "r1")).await,
        "a fresh leaf is fine"
    );
}

fn rest_login(user: &str, password: &str, csr: Vec<u8>) -> WatchdogRequest {
    WatchdogRequest::RestLogin {
        user: user.to_string(),
        password: password.to_string(),
        csr_der: csr,
    }
}

#[tokio::test]
async fn only_restd_may_use_the_rest_requests() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let requests = || {
        [
            rest_login("alice", "s3cret", csr.clone()),
            WatchdogRequest::RestRenew {
                user: "alice".into(),
                serial: "00".into(),
                csr_der: csr.clone(),
            },
            WatchdogRequest::RestCertCheck {
                user: "alice".into(),
                serial: "00".into(),
            },
            WatchdogRequest::IssueRestServerCert {
                addresses: vec!["127.0.0.1".parse().unwrap()],
                csr_der: csr.clone(),
            },
        ]
    };
    for role in [Role::Bgpd, Role::User, Role::Configd] {
        let mut conn = dial(&e.daemon(role, "x"), &e.broker).await;
        for request in requests() {
            let event = ask(&mut conn, request).await;
            assert!(
                matches!(event, WatchdogEvent::Denied(_)),
                "{role:?}: {event:?}"
            );
        }
    }
    for request in requests() {
        // The broker hangs up on an anonymous peer after a refusal.
        let mut conn = dial(&e.anonymous(), &e.broker).await;
        let event = ask(&mut conn, request).await;
        assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
    }
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    for request in requests() {
        // Allowed for restd; the made-up serial is just not a live certificate.
        let unknown_serial = matches!(
            request,
            WatchdogRequest::RestRenew { .. } | WatchdogRequest::RestCertCheck { .. }
        );
        let event = ask(&mut conn, request).await;
        match event {
            WatchdogEvent::Denied(m) => assert!(unknown_serial && m == "session expired"),
            _ => assert!(!unknown_serial || matches!(event, WatchdogEvent::RestSessionLive { .. })),
        }
    }
}

#[tokio::test]
async fn restd_gets_rest_certificates_that_do_not_open_ipc_sockets() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;

    let (csr, key) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let WatchdogEvent::Issued { cert_der, .. } =
        ask(&mut conn, rest_login("alice", "s3cret", csr)).await
    else {
        panic!("rest login refused");
    };

    // The REST CA is published beside the IPC one, and is a different root.
    let rest_ca = std::fs::read_to_string(e.tmp.path().join("rest-ca.crt")).unwrap();
    assert_ne!(
        rest_ca,
        std::fs::read_to_string(e.tmp.path().join("ca.crt")).unwrap()
    );
    nos_pki::rest::client_config(rest_ca.as_bytes(), Some((&cert_der, &key))).unwrap();

    // Presenting it to the IPC broker fails: wrong CA and wrong algorithm.
    let id = e.anonymous();
    id.set_certificate(cert_der, key).unwrap();
    let stream = id
        .connect(&e.broker, &PeerId::new(Role::Watchdog.as_str(), ""))
        .await;
    if let Ok(stream) = stream {
        let (r, w) = split(stream);
        let mut conn: Conn = (
            FramedRead::new(r, IpcCodec::<WatchdogEvent>::default()),
            FramedWrite::new(w, IpcCodec::<WatchdogRequest>::default()),
        );
        conn.1
            .send(WatchdogRequest::ResolveEndpoint {
                service: ServiceRef::Config,
            })
            .await
            .ok();
        assert!(
            !matches!(conn.0.next().await, Some(Ok(WatchdogEvent::Endpoint(_)))),
            "a REST certificate must not authenticate on the IPC broker"
        );
    }
}

#[tokio::test]
async fn rest_login_failures_are_not_throttled_by_the_broker_connection() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let started = Instant::now();
    for _ in 0..4 {
        let event = ask(&mut conn, rest_login("alice", "nope", csr.clone())).await;
        assert!(matches!(event, WatchdogEvent::Denied(_)));
    }
    // …so the shared connection survives, and a correct login still works.
    let event = ask(&mut conn, rest_login("alice", "s3cret", csr)).await;
    assert!(matches!(event, WatchdogEvent::Issued { .. }), "{event:?}");
    assert!(started.elapsed() < Duration::from_secs(4));
}

/// A REST login as `user` (password `s3cret`), returning the certificate's serial.
async fn rest_serial(conn: &mut Conn, user: &str) -> String {
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(conn, rest_login(user, "s3cret", csr)).await
    else {
        panic!("rest login refused");
    };
    nos_pki::Serial::of(&cert_der).unwrap().to_string()
}

fn check(user: &str, serial: &str) -> WatchdogRequest {
    WatchdogRequest::RestCertCheck {
        user: user.into(),
        serial: serial.into(),
    }
}

/// A revoked user's REST certificates fail the per-request check and cannot
/// renew; other users and fresh logins are untouched.
#[tokio::test]
async fn revoking_a_user_kills_their_rest_certificates() {
    let e = env(vec![user("alice", "s3cret"), user("bob", "s3cret")]).await;
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let (a, b) = (
        rest_serial(&mut conn, "alice").await,
        rest_serial(&mut conn, "bob").await,
    );
    assert!(matches!(
        ask(&mut conn, check("alice", &a)).await,
        WatchdogEvent::RestSessionLive { .. }
    ));
    // A certificate is only good for the user it names.
    assert!(matches!(
        ask(&mut conn, check("bob", &a)).await,
        WatchdogEvent::Denied(_)
    ));

    e.pki.revoke_user("alice");
    assert!(matches!(
        ask(&mut conn, check("alice", &a)).await,
        WatchdogEvent::Denied(_)
    ));
    let renew = WatchdogRequest::RestRenew {
        user: "alice".into(),
        serial: a,
        csr_der: csr,
    };
    assert!(matches!(
        ask(&mut conn, renew).await,
        WatchdogEvent::Denied(_)
    ));
    assert!(matches!(
        ask(&mut conn, check("bob", &b)).await,
        WatchdogEvent::RestSessionLive { .. }
    ));
    let fresh = rest_serial(&mut conn, "alice").await;
    assert!(matches!(
        ask(&mut conn, check("alice", &fresh)).await,
        WatchdogEvent::RestSessionLive { .. }
    ));
}

/// Renewals inherit the login time, so they stop at the session cap.
#[tokio::test]
async fn rest_renewals_stop_at_the_session_cap() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    e.pki.set_rest_session_max(Duration::from_secs(3));

    let first = rest_serial(&mut conn, "alice").await;
    let renew = |serial: &str| WatchdogRequest::RestRenew {
        user: "alice".into(),
        serial: serial.into(),
        csr_der: csr.clone(),
    };
    let WatchdogEvent::Issued { cert_der, .. } = ask(&mut conn, renew(&first)).await else {
        panic!("renewal inside the cap refused");
    };
    let second = nos_pki::Serial::of(&cert_der).unwrap().to_string();

    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(matches!(
        ask(&mut conn, check("alice", &second)).await,
        WatchdogEvent::Denied(_)
    ));
    assert!(matches!(
        ask(&mut conn, renew(&second)).await,
        WatchdogEvent::Denied(_)
    ));
    // Logging in with the password starts a new session.
    let third = rest_serial(&mut conn, "alice").await;
    assert!(matches!(
        ask(&mut conn, check("alice", &third)).await,
        WatchdogEvent::RestSessionLive { .. }
    ));
}

#[tokio::test]
async fn rest_renewal_is_refused_for_a_deleted_user_and_server_certs_carry_the_rest_ca() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();

    let serial = rest_serial(&mut conn, "alice").await;
    let renew = |user: &str| WatchdogRequest::RestRenew {
        user: user.into(),
        serial: serial.clone(),
        csr_der: csr.clone(),
    };
    assert!(matches!(
        ask(&mut conn, renew("alice")).await,
        WatchdogEvent::Issued { .. }
    ));
    e.users.lock().unwrap().clear();
    assert!(matches!(
        ask(&mut conn, renew("alice")).await,
        WatchdogEvent::Denied(_)
    ));

    let WatchdogEvent::RestServerCert { ca_der, .. } = ask(
        &mut conn,
        WatchdogRequest::IssueRestServerCert {
            addresses: vec!["10.0.0.1".parse().unwrap()],
            csr_der: csr,
        },
    )
    .await
    else {
        panic!("server certificate refused");
    };
    assert_ne!(ca_der, [] as [u8; 0]);
}

#[tokio::test]
async fn a_weak_hash_is_upgraded_on_login_once() {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    let weak = argon2::Argon2::default()
        .hash_password(b"s3cret", &SaltString::generate(&mut OsRng))
        .unwrap()
        .to_string();
    let e = env(vec![User {
        name: "alice".into(),
        password: weak.clone(),
        ..Default::default()
    }])
    .await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();

    let event = ask(&mut conn, login("alice", "nope", csr.clone())).await;
    assert!(matches!(event, WatchdogEvent::Denied(_)));
    assert_eq!(
        e.users.lock().unwrap()[0].password,
        weak,
        "wrong password must not upgrade"
    );

    let event = ask(&mut conn, login("alice", "s3cret", csr.clone())).await;
    assert!(matches!(event, WatchdogEvent::Issued { .. }));
    let upgraded = e.users.lock().unwrap()[0].password.clone();
    assert!(upgraded.contains("m=65536,t=3,p=4"), "{upgraded}");
    assert!(nos_password::verify("s3cret", &upgraded));

    let event = ask(&mut conn, login("alice", "s3cret", csr)).await;
    assert!(matches!(event, WatchdogEvent::Issued { .. }));
    assert_eq!(
        e.users.lock().unwrap()[0].password,
        upgraded,
        "no second upgrade"
    );
}

fn ticket_login(user: &str, password: &str) -> WatchdogRequest {
    WatchdogRequest::LoginTicket {
        user: user.to_string(),
        password: password.to_string(),
    }
}

fn redeem(ticket: Vec<u8>, csr: Vec<u8>) -> WatchdogRequest {
    WatchdogRequest::RedeemTicket {
        ticket,
        csr_der: csr,
    }
}

async fn get_ticket(e: &Env, user: &str, password: &str) -> Vec<u8> {
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    match ask(&mut conn, ticket_login(user, password)).await {
        WatchdogEvent::Ticket { ticket, ttl_secs } => {
            assert_eq!((ticket.len(), ttl_secs), (32, 60));
            ticket
        }
        other => panic!("ticket refused: {other:?}"),
    }
}

fn is_invalid_ticket(event: &WatchdogEvent) -> bool {
    matches!(event, WatchdogEvent::Denied(m) if m == nos_proto::INVALID_TICKET)
}

#[tokio::test]
async fn a_ticket_is_redeemed_once_for_a_certificate_on_the_redeemers_key() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let ticket = get_ticket(&e, "alice", "s3cret").await;
    // A different connection redeems it (PAM mints, `nos` redeems).
    let id = e.anonymous();
    let (csr, key) = generate_csr().unwrap();
    let mut conn = dial(&id, &e.broker).await;
    let WatchdogEvent::Issued {
        cert_der,
        lifetime_secs,
    } = ask(&mut conn, redeem(ticket.clone(), csr.clone())).await
    else {
        panic!("redeem refused");
    };
    assert_eq!(lifetime_secs, 120);
    id.set_certificate(cert_der, key).unwrap();
    assert_eq!(id.peer(), Some(PeerId::new("user", "alice")));

    let mut conn = dial(&e.anonymous(), &e.broker).await;
    assert!(is_invalid_ticket(
        &ask(&mut conn, redeem(ticket, csr)).await
    ));
}

#[tokio::test]
async fn a_bad_ticket_password_looks_like_a_bad_login() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let started = Instant::now();
    let wrong = ask(&mut conn, ticket_login("alice", "nope")).await;
    let unknown = ask(&mut conn, ticket_login("mallory", "s3cret")).await;
    let (WatchdogEvent::Denied(a), WatchdogEvent::Denied(b)) = (wrong, unknown) else {
        panic!("a bad login was accepted");
    };
    assert_eq!(a, nos_proto::INVALID_CREDENTIALS);
    assert_eq!(a, b);
    assert!(started.elapsed() >= Duration::from_secs(2));
}

#[tokio::test]
async fn five_bad_redeems_drop_the_connection() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    for _ in 0..5 {
        let event = ask(&mut conn, redeem(vec![9; 32], csr.clone())).await;
        assert!(is_invalid_ticket(&event));
    }
    conn.1.send(redeem(vec![9; 32], csr)).await.ok();
    assert!(conn.0.next().await.is_none_or(|r| r.is_err()));
}

#[tokio::test]
async fn a_ticket_for_a_user_deleted_meanwhile_is_refused() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let ticket = get_ticket(&e, "alice", "s3cret").await;
    e.users.lock().unwrap().clear();
    let (csr, _) = generate_csr().unwrap();
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    assert!(is_invalid_ticket(
        &ask(&mut conn, redeem(ticket, csr)).await
    ));
}

#[tokio::test]
async fn a_password_change_drops_an_unredeemed_ticket() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let ticket = get_ticket(&e, "alice", "s3cret").await;
    e.pki.revoke_user("alice"); // what the user-delete / password-change paths call
    let (csr, _) = generate_csr().unwrap();
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    assert!(is_invalid_ticket(
        &ask(&mut conn, redeem(ticket, csr)).await
    ));
}

#[tokio::test]
async fn deleting_the_user_revokes_a_certificate_obtained_by_ticket() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let ticket = get_ticket(&e, "alice", "s3cret").await;
    let id = e.anonymous();
    let (csr, key) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } =
        ask(&mut dial(&id, &e.broker).await, redeem(ticket, csr)).await
    else {
        panic!("redeem refused");
    };
    id.set_certificate(cert_der, key).unwrap();
    let resolve = || async {
        let watchdog = PeerId::new(Role::Watchdog.as_str(), "");
        // A TLS 1.3 client learns of a refused certificate on its first read.
        let Ok(s) = id.connect(&e.broker, &watchdog).await else {
            return false;
        };
        let (r, w) = split(s);
        let mut conn = (
            FramedRead::new(r, IpcCodec::<WatchdogEvent>::default()),
            FramedWrite::new(w, IpcCodec::<WatchdogRequest>::default()),
        );
        let req = WatchdogRequest::ResolveEndpoint {
            service: ServiceRef::Config,
        };
        conn.1.send(req).await.is_ok()
            && matches!(conn.0.next().await, Some(Ok(WatchdogEvent::Endpoint(_))))
    };
    assert!(resolve().await);
    e.pki.revoke_user("alice");
    assert!(!resolve().await);
}

#[tokio::test]
async fn ticket_requests_are_open_to_anonymous_and_daemon_peers() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let (csr, _) = generate_csr().unwrap();
    for id in [e.anonymous(), e.daemon(Role::Bgpd, "r1")] {
        let mut conn = dial(&id, &e.broker).await;
        let event = ask(&mut conn, ticket_login("alice", "s3cret")).await;
        assert!(matches!(event, WatchdogEvent::Ticket { .. }), "{event:?}");
        let event = ask(&mut conn, redeem(vec![1; 32], csr.clone())).await;
        assert!(is_invalid_ticket(&event));
    }
}

fn resolve_config() -> WatchdogRequest {
    WatchdogRequest::ResolveEndpoint {
        service: ServiceRef::Config,
    }
}

/// True when the connection yields EOF or an error within `secs`.
async fn closed_within(conn: &mut Conn, secs: u64) -> bool {
    tokio::time::timeout(Duration::from_secs(secs), conn.0.next())
        .await
        .is_ok_and(|r| r.is_none_or(|r| r.is_err()))
}

#[tokio::test]
async fn anonymous_connections_are_capped_and_authenticated_ones_are_not() {
    let e = env_with_limits(
        vec![],
        Limits {
            max_anonymous: 2,
            anonymous_idle: Duration::from_secs(60),
        },
    )
    .await;
    let anon = e.anonymous();
    let first = dial(&anon, &e.broker).await;
    let _second = dial(&anon, &e.broker).await;
    // Let the broker take both permits before the third dial.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut third = dial(&anon, &e.broker).await;
    assert!(closed_within(&mut third, 5).await);

    let mut daemon = dial(&e.daemon(Role::Bgpd, "r1"), &e.broker).await;
    let event = ask(&mut daemon, resolve_config()).await;
    assert!(matches!(event, WatchdogEvent::Endpoint(_)), "{event:?}");

    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut again = dial(&anon, &e.broker).await;
    let event = ask(&mut again, resolve_config()).await;
    assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
}

#[tokio::test]
async fn an_idle_anonymous_connection_is_closed_but_an_authenticated_one_is_not() {
    let e = env_with_limits(
        vec![],
        Limits {
            max_anonymous: 4,
            anonymous_idle: Duration::from_millis(300),
        },
    )
    .await;
    let mut daemon = dial(&e.daemon(Role::Bgpd, "r1"), &e.broker).await;
    let mut anon = dial(&e.anonymous(), &e.broker).await;
    assert!(closed_within(&mut anon, 3).await);
    let event = ask(&mut daemon, resolve_config()).await;
    assert!(matches!(event, WatchdogEvent::Endpoint(_)), "{event:?}");
}

#[tokio::test]
async fn an_active_anonymous_client_is_not_cut_by_the_idle_timeout() {
    let e = env_with_limits(
        vec![],
        Limits {
            max_anonymous: 4,
            anonymous_idle: Duration::from_millis(300),
        },
    )
    .await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    for _ in 0..2 {
        let event = ask(&mut conn, login("nobody", "x", vec![])).await;
        assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A daemon's `Heartbeat` is recorded for its supervisor; a person or an
/// anonymous peer may not send one (#1150).
#[tokio::test]
async fn heartbeat_is_for_daemons_only() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let mut conn = dial(&e.daemon(Role::Bgpd, "hb-r1"), &e.broker).await;
    assert_eq!(nos_watchdog::heartbeat::last("bgpd", "hb-r1"), None);
    assert!(matches!(
        ask(&mut conn, WatchdogRequest::Heartbeat).await,
        WatchdogEvent::Ok
    ));
    assert!(nos_watchdog::heartbeat::last("bgpd", "hb-r1").is_some());

    let mut conn = dial(&e.daemon(Role::User, "alice"), &e.broker).await;
    assert!(matches!(
        ask(&mut conn, WatchdogRequest::Heartbeat).await,
        WatchdogEvent::Denied(_)
    ));
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    assert!(matches!(
        ask(&mut conn, WatchdogRequest::Heartbeat).await,
        WatchdogEvent::Denied(_)
    ));
}

/// A RADIUS stub: accepts `alice`/`pw` with Filter-Id `operator`, rejects the
/// rest; `silent` never answers.
async fn radius_stub(silent: bool) -> std::net::SocketAddr {
    use nos_radius::{attr, make_reply, Code, Packet};
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            if silent {
                continue;
            }
            let req = Packet::decode(&buf[..n]).unwrap();
            let (code, attrs) = if req.attr(attr::USER_NAME) == Some(b"alice") {
                (
                    Code::AccessAccept,
                    vec![(attr::FILTER_ID, b"operator".to_vec())],
                )
            } else {
                (Code::AccessReject, vec![])
            };
            let _ = sock
                .send_to(&make_reply(code, &req, b"sh4red", attrs, true), from)
                .await;
        }
    });
    addr
}

fn use_radius(e: &Env, addr: std::net::SocketAddr, order: Vec<nos_proto::LoginBackend>) {
    let mut g = e.aaa.lock().unwrap();
    g.1.keys = vec![nos_proto::AdminKey {
        label: "radius".into(),
        secret: "sh4red".into(),
    }];
    g.0 = Aaa {
        servers: vec![nos_proto::RadiusServer {
            name: "r1".into(),
            address: nos_proto::schema::Host::Ip(addr.ip()),
            port: Some(addr.port()),
            accounting_port: Some(addr.port()),
            routing_table: None,
            secret_ref: "radius".into(),
            timeout_secs: Some(1),
            retries: Some(0),
            require_message_authenticator: None,
        }],
        login_order: order,
        ..Aaa::default()
    };
}

/// A TACACS+ stub on a loopback port: `alice` is an operator, `eve` has no role AV pair.
async fn tacacs_stub() -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let user = |n: &str, role: &str| nos_tacacs::StubUser {
        name: n.into(),
        password: "pw".into(),
        role: role.into(),
        fail_with: None,
    };
    tokio::spawn(nos_tacacs::serve_listener(
        l,
        b"t4cacs",
        vec![user("alice", "operator"), user("eve", "")],
    ));
    addr
}

fn use_tacacs(e: &Env, addr: std::net::SocketAddr, order: Vec<nos_proto::LoginBackend>) {
    use_tacacs_with(e, addr, order, nos_proto::TacacsAuthentication::Pap, false);
}

fn use_tacacs_with(
    e: &Env,
    addr: std::net::SocketAddr,
    order: Vec<nos_proto::LoginBackend>,
    authentication: nos_proto::TacacsAuthentication,
    single_connect: bool,
) {
    let mut g = e.aaa.lock().unwrap();
    g.1.keys = vec![nos_proto::AdminKey {
        label: "tac".into(),
        secret: "t4cacs".into(),
    }];
    g.0 = Aaa {
        tacacs_servers: vec![nos_proto::TacacsServer {
            name: "t1".into(),
            address: nos_proto::schema::Host::Ip(addr.ip()),
            port: Some(addr.port()),
            routing_table: None,
            key_ref: "tac".into(),
            timeout_secs: Some(1),
            authentication,
            single_connect,
        }],
        login_order: order,
        ..Aaa::default()
    };
}

#[tokio::test]
async fn tacacs_ascii_and_single_connect_logins_give_the_same_role() {
    use nos_proto::{LoginBackend::Tacacs, TacacsAuthentication::Ascii};
    let e = env(vec![]).await;
    use_tacacs_with(&e, tacacs_stub().await, vec![Tacacs], Ascii, true);
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    for _ in 0..2 {
        let (csr, _) = generate_csr().unwrap();
        let WatchdogEvent::Issued { cert_der, .. } =
            ask(&mut conn, login("alice", "pw", csr)).await
        else {
            panic!("tacacs ascii login refused");
        };
        assert_eq!(claim_of(&cert_der).as_deref(), Some("operator"));
    }
    let (csr, _) = generate_csr().unwrap();
    assert!(matches!(
        ask(&mut conn, login("alice", "wrong", csr)).await,
        WatchdogEvent::Denied(_)
    ));
}

#[tokio::test]
async fn tacacs_accept_puts_the_role_in_the_certificate_and_a_reject_is_final() {
    use nos_proto::LoginBackend::{Local, Tacacs};
    let e = env(vec![user("bob", "localpw")]).await;
    use_tacacs(&e, tacacs_stub().await, vec![Tacacs, Local]);
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(&mut conn, login("alice", "pw", csr)).await
    else {
        panic!("tacacs login refused");
    };
    assert_eq!(claim_of(&cert_der).as_deref(), Some("operator"));
    // No `role` AV pair: read-only.
    let (csr, _) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(&mut conn, login("eve", "pw", csr)).await
    else {
        panic!("tacacs login refused");
    };
    assert_eq!(claim_of(&cert_der).as_deref(), Some("read-only"));
    // A FAIL never falls through to the local user of that name.
    let (csr, _) = generate_csr().unwrap();
    assert!(matches!(
        ask(&mut conn, login("bob", "localpw", csr)).await,
        WatchdogEvent::Denied(_)
    ));
}

#[tokio::test]
async fn silent_tacacs_falls_through_to_local() {
    use nos_proto::LoginBackend::{Local, Tacacs};
    let e = env(vec![user("bob", "localpw")]).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    use_tacacs(&e, dead, vec![Tacacs, Local]);
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    assert!(matches!(
        ask(&mut conn, login("bob", "localpw", csr)).await,
        WatchdogEvent::Issued { .. }
    ));
}

fn claim_of(cert: &[u8]) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(cert).unwrap();
    let san = c.subject_alternative_name().unwrap().unwrap();
    san.value.general_names.iter().find_map(|g| match g {
        x509_parser::extensions::GeneralName::URI(u) => {
            u.strip_prefix("nos://claim/").map(str::to_string)
        }
        _ => None,
    })
}

#[tokio::test]
async fn radius_accept_mints_a_transient_user_with_the_role_in_the_certificate() {
    use nos_proto::LoginBackend::{Local, Radius};
    let e = env(vec![user("bob", "localpw")]).await;
    use_radius(&e, radius_stub(false).await, vec![Radius, Local]);
    let id = e.anonymous();
    let mut conn = dial(&id, &e.broker).await;
    let (csr, key) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(&mut conn, login("alice", "pw", csr)).await
    else {
        panic!("radius login refused");
    };
    assert_eq!(claim_of(&cert_der).as_deref(), Some("operator"));
    id.set_certificate(cert_der, key).unwrap();
    assert_eq!(id.peer(), Some(PeerId::new("user", "alice")));

    // A renewal re-reads the claim from the presented certificate.
    let mut conn = dial(&id, &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } =
        ask(&mut conn, WatchdogRequest::RenewCert { csr_der: csr }).await
    else {
        panic!("renewal refused");
    };
    assert_eq!(claim_of(&cert_der).as_deref(), Some("operator"));
}

/// #1360: a REST login honours `login-order` like IPC; the role stays in the
/// session (and the SAN), `RestCertCheck` returns it and a renewal keeps it.
#[tokio::test]
async fn rest_login_through_radius_keeps_the_claim_in_the_session() {
    use nos_proto::LoginBackend::{Local, Radius};
    let e = env(vec![user("bob", "localpw")]).await;
    use_radius(&e, radius_stub(false).await, vec![Radius, Local]);
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let WatchdogEvent::Issued { cert_der, .. } =
        ask(&mut conn, rest_login("alice", "pw", csr)).await
    else {
        panic!("rest radius login refused");
    };
    assert_eq!(claim_of(&cert_der).as_deref(), Some("operator"));
    let serial = nos_pki::Serial::of(&cert_der).unwrap().to_string();
    assert!(matches!(
        ask(&mut conn, check("alice", &serial)).await,
        WatchdogEvent::RestSessionLive {
            claim: Some(nos_proto::UserRole::Operator)
        }
    ));

    // The renewal's claim is the stored session's: the client cannot change it.
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let renew = WatchdogRequest::RestRenew {
        user: "alice".into(),
        serial,
        csr_der: csr,
    };
    let WatchdogEvent::Issued { cert_der, .. } = ask(&mut conn, renew).await else {
        panic!("renewal refused");
    };
    assert_eq!(claim_of(&cert_der).as_deref(), Some("operator"));
    let serial = nos_pki::Serial::of(&cert_der).unwrap().to_string();
    assert!(matches!(
        ask(&mut conn, check("alice", &serial)).await,
        WatchdogEvent::RestSessionLive {
            claim: Some(nos_proto::UserRole::Operator)
        }
    ));

    // A reject never falls back to the local user; a local login has no claim.
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let event = ask(&mut conn, rest_login("bob", "localpw", csr)).await;
    assert!(matches!(&event, WatchdogEvent::Denied(m) if m == nos_proto::INVALID_CREDENTIALS));
}

#[tokio::test]
async fn rest_local_first_login_has_no_claim() {
    use nos_proto::LoginBackend::{Local, Radius};
    let e = env(vec![user("bob", "localpw")]).await;
    use_radius(&e, radius_stub(false).await, vec![Local, Radius]);
    let mut conn = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    let WatchdogEvent::Issued { cert_der, .. } =
        ask(&mut conn, rest_login("bob", "localpw", csr)).await
    else {
        panic!("local rest login refused");
    };
    assert_eq!(claim_of(&cert_der), None);
    let serial = nos_pki::Serial::of(&cert_der).unwrap().to_string();
    assert!(matches!(
        ask(&mut conn, check("bob", &serial)).await,
        WatchdogEvent::RestSessionLive { claim: None }
    ));
}

#[tokio::test]
async fn radius_reject_never_falls_back_to_the_local_user() {
    use nos_proto::LoginBackend::{Local, Radius};
    let e = env(vec![user("bob", "localpw")]).await;
    use_radius(&e, radius_stub(false).await, vec![Radius, Local]);
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    let event = ask(&mut conn, login("bob", "localpw", csr)).await;
    assert!(matches!(&event, WatchdogEvent::Denied(m) if m == nos_proto::INVALID_CREDENTIALS));
}

#[tokio::test]
async fn silent_radius_falls_back_to_local_only_when_local_is_listed() {
    use nos_proto::LoginBackend::{Local, Radius};
    let e = env(vec![user("bob", "localpw")]).await;
    use_radius(&e, radius_stub(true).await, vec![Radius, Local]);
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    let event = ask(&mut conn, login("bob", "localpw", csr)).await;
    let WatchdogEvent::Issued { cert_der, .. } = event else {
        panic!("{event:?}");
    };
    assert_eq!(claim_of(&cert_der), None, "a local user carries no claim");

    use_radius(&e, radius_stub(true).await, vec![Radius]);
    let (csr, _) = generate_csr().unwrap();
    let event = ask(&mut conn, login("bob", "localpw", csr)).await;
    assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
}

#[tokio::test]
async fn local_first_order_decides_a_local_user_locally() {
    use nos_proto::LoginBackend::{Local, Radius};
    let e = env(vec![user("bob", "localpw")]).await;
    use_radius(&e, radius_stub(false).await, vec![Local, Radius]);
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    let event = ask(&mut conn, login("bob", "wrong", csr)).await;
    assert!(matches!(&event, WatchdogEvent::Denied(m) if m == nos_proto::INVALID_CREDENTIALS));
    let (csr, _) = generate_csr().unwrap();
    let event = ask(&mut conn, login("alice", "pw", csr)).await;
    assert!(matches!(event, WatchdogEvent::Issued { .. }), "{event:?}");
}

/// A RADIUS stub that accepts every login and acknowledges every accounting
/// request, forwarding `(status, user, session)` of each accounting one.
async fn radius_acct_stub() -> (
    std::net::SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<(u32, String, String)>,
) {
    use nos_radius::{attr, make_reply, Code, Packet};
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let req = Packet::decode(&buf[..n]).unwrap();
            let text = |t| String::from_utf8_lossy(req.attr(t).unwrap_or_default()).into_owned();
            let reply = if req.code == Code::AccountingRequest {
                let status = u32::from_be_bytes(
                    req.attr(attr::ACCT_STATUS_TYPE)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                let _ = tx.send((status, text(attr::USER_NAME), text(attr::ACCT_SESSION_ID)));
                make_reply(Code::AccountingResponse, &req, b"sh4red", vec![], false)
            } else {
                make_reply(Code::AccessAccept, &req, b"sh4red", vec![], true)
            };
            let _ = sock.send_to(&reply, from).await;
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn accounting_sends_start_and_stop_and_a_commit_record_from_configd() {
    use nos_proto::LoginBackend::Radius;
    let e = env(vec![]).await;
    let (addr, mut records) = radius_acct_stub().await;
    use_radius(&e, addr, vec![Radius]);
    e.aaa.lock().unwrap().0.accounting = true;

    let id = e.anonymous();
    let mut conn = dial(&id, &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    assert!(matches!(
        ask(&mut conn, login("alice", "pw", csr)).await,
        WatchdogEvent::Issued { .. }
    ));
    let (status, user, session) = records.recv().await.unwrap();
    assert_eq!((status, user.as_str()), (1, "alice"));

    // A commit record only from nos-configd.
    let mut cfgd = dial(&e.daemon(Role::Configd, ""), &e.broker).await;
    let commit = || WatchdogRequest::AccountCommit {
        actor: "carol".into(),
        transaction: "tx9".into(),
    };
    assert!(matches!(ask(&mut cfgd, commit()).await, WatchdogEvent::Ok));
    // A commit is a Start then a Stop (#1842).
    for status in [1, 2] {
        assert_eq!(
            records.recv().await.unwrap(),
            (status, "carol".into(), "commit:tx9".into())
        );
    }
    let mut other = dial(&e.daemon(Role::Bgpd, "r1"), &e.broker).await;
    assert!(matches!(
        ask(&mut other, commit()).await,
        WatchdogEvent::Denied(_)
    ));

    // The session ends when its certificates are revoked.
    e.pki.revoke_user("alice");
    let (status, user, stop_session) =
        tokio::time::timeout(Duration::from_secs(20), records.recv())
            .await
            .expect("a Stop within a few poll intervals")
            .unwrap();
    assert_eq!((status, user.as_str()), (2, "alice"));
    assert_eq!(stop_session, session);
}

#[tokio::test]
async fn accounting_is_silent_while_switched_off() {
    use nos_proto::LoginBackend::Radius;
    let e = env(vec![]).await;
    let (addr, mut records) = radius_acct_stub().await;
    use_radius(&e, addr, vec![Radius]);
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    assert!(matches!(
        ask(&mut conn, login("alice", "pw", csr)).await,
        WatchdogEvent::Issued { .. }
    ));
    let mut cfgd = dial(&e.daemon(Role::Configd, ""), &e.broker).await;
    ask(
        &mut cfgd,
        WatchdogRequest::AccountCommit {
            actor: "c".into(),
            transaction: "t".into(),
        },
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), records.recv())
            .await
            .is_err()
    );
}

/// An event for a failure message, without a certificate's bytes.
fn brief(ev: &WatchdogEvent) -> String {
    match ev {
        WatchdogEvent::Issued { .. } => "Issued".into(),
        other => format!("{other:?}"),
    }
}

/// #1881: a user may hold `user_cert_limit` unexpired IPC certificates, the
/// next login or renewal is refused with `CERT_LIMIT`; another user is not.
#[tokio::test]
async fn logins_and_renewals_stop_at_the_per_user_certificate_limit() {
    let e = env(vec![user("alice", "s3cret"), user("bob", "s3cret")]).await;
    e.pki.set_cert_limits(2, 100);
    let limit = |ev: &WatchdogEvent| matches!(ev, WatchdogEvent::Denied(m) if m == CERT_LIMIT);
    let id = e.anonymous();
    for i in 0..3 {
        let (csr, key) = generate_csr().unwrap();
        let ev = ask(
            &mut dial(&e.anonymous(), &e.broker).await,
            login("alice", "s3cret", csr),
        )
        .await;
        match (i, ev) {
            (0, WatchdogEvent::Issued { cert_der, .. }) => {
                id.set_certificate(cert_der, key).unwrap();
            }
            (1, WatchdogEvent::Issued { .. }) => {}
            (2, ev) => assert!(limit(&ev), "{}", brief(&ev)),
            (_, ev) => panic!("{}", brief(&ev)),
        }
    }
    let (csr, _) = generate_csr().unwrap();
    let ev = ask(
        &mut dial(&id, &e.broker).await,
        WatchdogRequest::RenewCert { csr_der: csr },
    )
    .await;
    assert!(limit(&ev), "{}", brief(&ev));
    let (csr, _) = generate_csr().unwrap();
    let ev = ask(
        &mut dial(&e.anonymous(), &e.broker).await,
        login("bob", "s3cret", csr),
    )
    .await;
    assert!(matches!(ev, WatchdogEvent::Issued { .. }), "{}", brief(&ev));
    // A revocation removes nothing from the count: the CRL holds them all.
    e.pki.revoke_user("alice");
    let (csr, _) = generate_csr().unwrap();
    let ev = ask(
        &mut dial(&e.anonymous(), &e.broker).await,
        login("alice", "s3cret", csr),
    )
    .await;
    assert!(limit(&ev), "{}", brief(&ev));
}

/// #1881: a user revoked while a login, ticket redeem or renewal (IPC or REST)
/// waits on `nos-configd` gets no certificate, with that path's usual reply.
#[tokio::test]
async fn a_revocation_during_a_request_leaves_no_new_certificate() {
    let e = env(vec![user("alice", "s3cret")]).await;
    let race = || *e.revoke_on_get.lock().unwrap() = Some("alice".into());
    let denied = |ev: &WatchdogEvent, m: &str| matches!(ev, WatchdogEvent::Denied(d) if d == m);

    // IPC password login.
    race();
    let (csr, _) = generate_csr().unwrap();
    let ev = ask(
        &mut dial(&e.anonymous(), &e.broker).await,
        login("alice", "s3cret", csr),
    )
    .await;
    assert!(denied(&ev, "login unavailable"), "{}", brief(&ev));

    // Ticket: revoked while the password is checked; the redeem refuses it.
    race();
    let ticket = get_ticket(&e, "alice", "s3cret").await;
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let (csr, _) = generate_csr().unwrap();
    let ev = ask(&mut conn, redeem(ticket, csr.clone())).await;
    assert!(is_invalid_ticket(&ev), "{}", brief(&ev));

    // IPC renewal.
    let id = e.anonymous();
    let (csr, key) = generate_csr().unwrap();
    let WatchdogEvent::Issued { cert_der, .. } = ask(
        &mut dial(&id, &e.broker).await,
        login("alice", "s3cret", csr),
    )
    .await
    else {
        panic!("login refused");
    };
    id.set_certificate(cert_der, key).unwrap();
    let mut conn = dial(&id, &e.broker).await;
    race();
    let (csr, _) = generate_csr().unwrap();
    let ev = ask(&mut conn, WatchdogRequest::RenewCert { csr_der: csr }).await;
    assert!(denied(&ev, nos_proto::SESSION_EXPIRED), "{}", brief(&ev));

    // REST login and renewal.
    let mut rest = dial(&e.daemon(Role::Restd, "rt1"), &e.broker).await;
    let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
    race();
    let ev = ask(&mut rest, rest_login("alice", "s3cret", csr.clone())).await;
    assert!(denied(&ev, "login unavailable"), "{}", brief(&ev));
    let serial = rest_serial(&mut rest, "alice").await;
    race();
    let renew = WatchdogRequest::RestRenew {
        user: "alice".into(),
        serial: serial.clone(),
        csr_der: csr,
    };
    let ev = ask(&mut rest, renew).await;
    assert!(denied(&ev, nos_proto::SESSION_EXPIRED), "{}", brief(&ev));
    assert!(denied(
        &ask(&mut rest, check("alice", &serial)).await,
        nos_proto::SESSION_EXPIRED
    ));

    // After the race a new login works.
    let (csr, _) = generate_csr().unwrap();
    let ev = ask(
        &mut dial(&e.anonymous(), &e.broker).await,
        login("alice", "s3cret", csr),
    )
    .await;
    assert!(matches!(ev, WatchdogEvent::Issued { .. }), "{}", brief(&ev));
}

/// #1917: the root-only admin socket resets `admin`'s password (creating it),
/// refuses a bad password, and the normal broker socket refuses the request.
#[tokio::test]
async fn the_admin_socket_resets_the_admin_password() {
    let e = env(vec![]).await;
    let socket = e.tmp.path().join("admin/reset.sock");
    let task = nos_watchdog::admin::start(&socket, e.pki.clone(), e.tmp.path().join("config.sock"))
        .unwrap();
    let ca = std::fs::read(e.tmp.path().join("ca.crt")).unwrap();

    nos_watchdog::admin::send_reset(&ca, &socket, "new-pw".into())
        .await
        .unwrap();
    let hash = e.users.lock().unwrap()[0].password.clone();
    assert!(nos_password::verify("new-pw", &hash));
    assert_eq!(e.users.lock().unwrap()[0].name, "admin");

    let err = nos_watchdog::admin::send_reset(&ca, &socket, String::new())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("empty"), "{err}");

    // The normal broker socket never serves it, for anyone.
    let mut conn = dial(&e.anonymous(), &e.broker).await;
    let event = ask(
        &mut conn,
        WatchdogRequest::ResetAdminPassword {
            password: "x".into(),
        },
    )
    .await;
    assert!(matches!(event, WatchdogEvent::Denied(_)), "{event:?}");
    task.abort();
}
