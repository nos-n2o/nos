use std::net::Ipv4Addr;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_config::{BgpInstance, Config, ConfigStore, ListenAddr};
use nos_pki::testing::TestPki;
use nos_pki::{Identity, PeerId, Stream};
use nos_proto::{
    BgpInstanceOp, ConfigOp, DiffScope, DiffStatus, Event, IpcCodec, Request, Topic,
    TransactionBase,
};
use tokio_util::codec::{FramedRead, FramedWrite};

fn instance(name: &str, asn: u32) -> BgpInstance {
    BgpInstance {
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
    }
}

fn ensure_op(name: &str) -> ConfigOp {
    ConfigOp::BgpInstance(BgpInstanceOp::Ensure {
        name: name.to_string(),
    })
}

fn set_asn_op(name: &str, asn: u32) -> ConfigOp {
    ConfigOp::BgpInstance(BgpInstanceOp::SetAsn {
        name: name.to_string(),
        asn,
    })
}

fn ensure_routing_table_op(name: &str) -> ConfigOp {
    ConfigOp::RoutingTable(nos_proto::RoutingTableOp::Ensure {
        name: name.to_string(),
    })
}

fn set_routing_table_bgp_instance_op(name: &str, bgp_instance: &str) -> ConfigOp {
    ConfigOp::RoutingTable(nos_proto::RoutingTableOp::SetBgpInstance {
        name: name.to_string(),
        bgp_instance: bgp_instance.to_string(),
    })
}

fn ensure_static_routing_instance_op(name: &str) -> ConfigOp {
    ConfigOp::StaticRoutingInstance(nos_proto::StaticRoutingInstanceOp::Ensure {
        name: name.to_string(),
    })
}

/// One CA per test binary: the server identity `start_ipc_server` is given
/// and every client `connect`s with come from it.
static PKI: std::sync::LazyLock<TestPki> = std::sync::LazyLock::new(TestPki::new);

fn server_identity() -> Identity {
    PKI.identity("configd", "")
}

fn configd() -> PeerId {
    PeerId::new("configd", "")
}

type Reader = FramedRead<tokio::io::ReadHalf<Stream>, IpcCodec<Event>>;
type Writer = FramedWrite<tokio::io::WriteHalf<Stream>, IpcCodec<Request>>;

/// Connects as a person: the role allowed to do everything.
async fn connect(socket_path: &std::path::Path) -> (Reader, Writer) {
    connect_as(socket_path, "user", "tester").await
}

async fn connect_as(socket_path: &std::path::Path, role: &str, name: &str) -> (Reader, Writer) {
    let stream = PKI
        .identity(role, name)
        .connect(socket_path, &configd())
        .await
        .unwrap();
    let (r, w) = tokio::io::split(stream);
    (
        FramedRead::new(r, IpcCodec::<Event>::default()),
        FramedWrite::new(w, IpcCodec::<Request>::default()),
    )
}

/// A bounded read: a dead dispatcher/forwarder fails the test in seconds
/// instead of hanging (or ending a mutant as a Timeout, #374).
async fn next_event(reader: &mut Reader) -> Event {
    tokio::time::timeout(Duration::from_secs(5), reader.next())
        .await
        .expect("no reply within 5s")
        .expect("connection closed without a reply")
        .expect("undecodable reply")
}

#[tokio::test]
async fn get_returns_current_config() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("default")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("default", 65000))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&path).await;
    writer.send(Request::Get).await.unwrap();

    let event = next_event(&mut reader).await;
    match event {
        Event::Config(c) => {
            assert_eq!(c.bgp_instances.len(), 1);
            assert_eq!(c.bgp_instances[0].name, "default");
        }
        other => panic!("expected Config event, got {other:?}"),
    }
}

/// #2025: `GetVersioned` carries the commit count with the snapshot.
#[tokio::test]
async fn get_versioned_counts_commits() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    let version = || async {
        let (mut reader, mut writer) = connect(&path).await;
        writer.send(Request::GetVersioned).await.unwrap();
        match next_event(&mut reader).await {
            Event::ConfigVersioned { version, .. } => version,
            other => panic!("expected ConfigVersioned, got {other:?}"),
        }
    };
    let before = version().await;
    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("default")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("default", 65000))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();
    assert_eq!(version().await, before + 1);
}

#[tokio::test]
async fn subscribe_receives_initial_snapshot_then_updates() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    // Give the accept loop a moment to be ready.
    tokio::time::sleep(Duration::from_millis(10)).await;

    let (mut reader, mut writer) = connect_as(&path, "watchdog", "t").await;
    writer.send(Request::Subscribe).await.unwrap();

    // Initial snapshot — empty config.
    let event = next_event(&mut reader).await;
    assert!(matches!(event, Event::Config(c) if c.bgp_instances.is_empty()));

    // Commit a change directly through the store (in-process, as a future
    // daemon-internal caller would).
    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("vrf-a")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("vrf-a", 65001))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();

    // Receive the update.
    let event = next_event(&mut reader).await;
    match event {
        Event::Config(c) => assert_eq!(c.bgp_instances[0].name, "vrf-a"),
        other => panic!("expected Config event, got {other:?}"),
    }
}

/// A shell (`Role::User`) also gets the live unsaved flag; daemons never do (#1139).
#[tokio::test]
async fn user_subscription_pushes_the_unsaved_flag_live() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let cfg_path = tmp.path().join("config.yaml");
    let store = ConfigStore::new(Config::default(), Some(cfg_path));
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let (mut reader, mut writer) = connect(&path).await;
    writer.send(Request::Subscribe).await.unwrap();
    let mut flags = Vec::new();
    // Config, then the initial flag.
    while flags.is_empty() {
        if let Event::SaveStatus { unsaved } = next_event(&mut reader).await {
            flags.push(unsaved);
        }
    }
    assert_eq!(flags, [false]);

    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("vrf-a")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("vrf-a", 65001))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();
    loop {
        if let Event::SaveStatus { unsaved } = next_event(&mut reader).await {
            assert!(unsaved, "a commit flips it on");
            break;
        }
    }
    // A save flips it off while the shell sits idle.
    store.save_to_disk().await.unwrap();
    loop {
        if let Event::SaveStatus { unsaved } = next_event(&mut reader).await {
            assert!(!unsaved, "a save flips it off");
            break;
        }
    }
}

#[tokio::test]
async fn unsubscribe_stops_updates() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let (mut reader, mut writer) = connect_as(&path, "watchdog", "t").await;
    writer.send(Request::Subscribe).await.unwrap();

    // Consume initial snapshot.
    next_event(&mut reader).await;

    // Unsubscribe, then commit.
    writer.send(Request::Unsubscribe).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await; // let server process Unsubscribe

    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("vrf-b")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("vrf-b", 65002))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // No event should arrive within a short timeout.
    let result = tokio::time::timeout(Duration::from_millis(50), reader.next()).await;
    assert!(
        result.is_err(),
        "expected timeout, but received an event after Unsubscribe"
    );
}

/// Regression test: a `Subscribe` client is documented (`client::subscribe`)
/// to send its request then drop its write half — "the caller owns its
/// lifetime" — so the connection must keep delivering events after that
/// half-close, not just the initial snapshot. Over TLS the halves come from
/// `tokio::io::split`, so dropping `writer` must leave `reader` (and the
/// stream behind it) untouched, mirroring real client usage exactly.
#[tokio::test]
async fn subscribe_survives_client_dropping_its_write_half() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let mut reader = {
        let (mut reader, mut writer) = connect_as(&path, "watchdog", "t").await;
        writer.send(Request::Subscribe).await.unwrap();
        next_event(&mut reader).await; // initial snapshot
        reader
        // `writer` dropped here — the connection's write-to-server half closes.
    };

    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("vrf-c")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("vrf-c", 65003))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();

    let event = tokio::time::timeout(Duration::from_millis(200), reader.next())
        .await
        .expect("expected a Config event after commit, connection closed instead")
        .unwrap()
        .unwrap();
    match event {
        Event::Config(c) => assert_eq!(c.bgp_instances[0].name, "vrf-c"),
        other => panic!("expected Config event, got {other:?}"),
    }
}

/// Same regression as `subscribe_survives_client_dropping_its_write_half`,
/// for the `SubscribeDiff` path.
#[tokio::test]
async fn subscribe_diff_survives_client_dropping_its_write_half() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let mut reader = {
        let (mut reader, mut writer) = connect(&path).await;
        writer
            .send(Request::SubscribeDiff {
                scopes: vec![DiffScope::BgpInstances],
            })
            .await
            .unwrap();
        next_event(&mut reader).await; // initial diff
        reader
        // `writer` dropped here — the connection's write-to-server half closes.
    };

    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("vrf-d")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("vrf-d", 65004))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();

    let event = tokio::time::timeout(Duration::from_millis(200), reader.next())
        .await
        .expect("expected a Diff event after commit, connection closed instead")
        .unwrap()
        .unwrap();
    match event {
        Event::Diff(diff) => {
            assert_eq!(diff.bgp_instances.len(), 1);
            assert_eq!(diff.bgp_instances[0].name, "vrf-d");
            assert_eq!(diff.bgp_instances[0].status, DiffStatus::Added);
        }
        other => panic!("expected Diff event, got {other:?}"),
    }
}

#[tokio::test]
async fn subscribe_diff_reports_pre_existing_instance_as_added_then_incremental_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("r1")).await.unwrap();
    store.apply_op("t1", set_asn_op("r1", 65000)).await.unwrap();
    store.commit_transaction("t1", None).await.unwrap();

    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(Request::SubscribeDiff {
            scopes: vec![DiffScope::BgpInstances],
        })
        .await
        .unwrap();

    // Initial diff: the pre-existing instance shows up as Added, since it's
    // synthesized against an empty config.
    let event = next_event(&mut reader).await;
    match event {
        Event::Diff(diff) => {
            assert_eq!(diff.bgp_instances.len(), 1);
            assert_eq!(diff.bgp_instances[0].name, "r1");
            assert_eq!(diff.bgp_instances[0].status, DiffStatus::Added);
        }
        other => panic!("expected Diff event, got {other:?}"),
    }

    // Add a second instance and remove the first in one commit.
    store
        .open_transaction("t2", TransactionBase::Current)
        .await
        .unwrap();
    store.apply_op("t2", ensure_op("r2")).await.unwrap();
    store.apply_op("t2", set_asn_op("r2", 65001)).await.unwrap();
    store
        .apply_op(
            "t2",
            ConfigOp::BgpInstance(BgpInstanceOp::Delete {
                name: "r1".to_string(),
            }),
        )
        .await
        .unwrap();
    store.commit_transaction("t2", None).await.unwrap();

    let event = next_event(&mut reader).await;
    match event {
        Event::Diff(diff) => {
            assert_eq!(diff.bgp_instances.len(), 2);
            let added = diff
                .bgp_instances
                .iter()
                .find(|s| s.status == DiffStatus::Added)
                .expect("added section");
            let removed = diff
                .bgp_instances
                .iter()
                .find(|s| s.status == DiffStatus::Removed)
                .expect("removed section");
            assert_eq!(added.name, "r2");
            assert_eq!(removed.name, "r1");
        }
        other => panic!("expected Diff event, got {other:?}"),
    }
}

#[tokio::test]
async fn subscribe_diff_skips_commits_outside_requested_scope() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(Request::SubscribeDiff {
            scopes: vec![DiffScope::BgpInstances],
        })
        .await
        .unwrap();

    // Initial diff — nothing configured yet, so it's empty.
    let event = next_event(&mut reader).await;
    assert!(matches!(event, Event::Diff(d) if d.is_empty()));

    // A hostname-only commit is out of scope and must never be forwarded.
    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store
        .apply_op("t1", ConfigOp::SetHostname("router-b".to_string()))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let result = tokio::time::timeout(Duration::from_millis(50), reader.next()).await;
    assert!(
        result.is_err(),
        "expected timeout, but received a Diff event for an out-of-scope commit"
    );
}

#[tokio::test]
async fn save_persists_running_config_to_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");
    let config_path = tmp.path().join("config.yaml");

    let store = ConfigStore::new(Config::default(), Some(config_path.clone()));
    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("default")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("default", 65000))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer.send(Request::SaveStatus).await.unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::SaveStatus { unsaved: true }
    ));
    let (mut reader, mut writer) = connect(&sock_path).await;
    writer.send(Request::Save { actor: None }).await.unwrap();

    let event = next_event(&mut reader).await;
    assert!(matches!(event, Event::Saved));
    let (mut reader, mut writer) = connect(&sock_path).await;
    writer.send(Request::SaveStatus).await.unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::SaveStatus { unsaved: false }
    ));

    let saved = nos_config::persistence::load_or_default(&config_path);
    assert_eq!(saved.bgp_instances.len(), 1);
    assert_eq!(saved.bgp_instances[0].name, "default");
}

#[tokio::test]
async fn save_without_configured_path_returns_error() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer.send(Request::Save { actor: None }).await.unwrap();

    let event = next_event(&mut reader).await;
    assert!(matches!(event, Event::Error(_)));
}

#[tokio::test]
async fn open_transaction_blank_and_current_over_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(
        Config {
            bgp_instances: vec![instance("default", 65000)],
            ..Default::default()
        },
        None,
    );
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "blank1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => {
            assert_eq!(
                snap.config.bgp_instances,
                [] as [nos_config::BgpInstance; 0]
            );
            assert!(!snap.resumed);
        }
        other => panic!("expected Transaction event, got {other:?}"),
    }

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "current1".to_string(),
            base: TransactionBase::Current,
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => {
            assert_eq!(snap.config.bgp_instances.len(), 1);
            assert!(!snap.resumed);
        }
        other => panic!("expected Transaction event, got {other:?}"),
    }
}

#[tokio::test]
async fn resume_by_reopening_over_new_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    // Connection A: open + edit, then drop.
    {
        let (mut reader, mut writer) = connect(&sock_path).await;
        writer
            .send(Request::OpenTransaction {
                actor: None,
                name: "t1".to_string(),
                base: TransactionBase::Blank,
            })
            .await
            .unwrap();
        next_event(&mut reader).await;

        writer
            .send(Request::ApplyOp {
                actor: None,
                name: "t1".to_string(),
                op: ensure_op("r1"),
            })
            .await
            .unwrap();
        next_event(&mut reader).await;
    }

    // Connection B: reopen the same name.
    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Current,
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => {
            assert!(snap.resumed);
            assert!(snap.dirty);
            assert_eq!(snap.config.bgp_instances.len(), 1);
            assert_eq!(snap.config.bgp_instances[0].name, "r1");
        }
        other => panic!("expected Transaction event, got {other:?}"),
    }
}

#[tokio::test]
async fn apply_op_over_ipc_reflects_in_get_transaction() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;

    writer
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: ensure_op("r1"),
        })
        .await
        .unwrap();
    next_event(&mut reader).await;

    writer
        .send(Request::GetTransaction {
            name: "t1".to_string(),
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => {
            assert_eq!(snap.config.bgp_instances.len(), 1);
            assert_eq!(snap.config.bgp_instances[0].name, "r1");
        }
        other => panic!("expected Transaction event, got {other:?}"),
    }
}

#[tokio::test]
async fn commit_over_ipc_updates_running_visible_to_fresh_get() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    writer
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: ensure_op("r1"),
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    writer
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: set_asn_op("r1", 65001),
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    writer
        .send(Request::CommitTransaction {
            actor: None,
            name: "t1".to_string(),
            if_match: None,
            confirm_timeout: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Committed { warnings, .. } if warnings.is_empty()
    ));

    // Fresh connection, one-shot Get, matching the CLI's actual usage pattern.
    let (mut reader2, mut writer2) = connect(&sock_path).await;
    writer2.send(Request::Get).await.unwrap();
    match next_event(&mut reader2).await {
        Event::Config(c) => {
            assert_eq!(c.bgp_instances.len(), 1);
            assert_eq!(c.bgp_instances[0].name, "r1");
            assert_eq!(c.bgp_instances[0].asn, 65001);
        }
        other => panic!("expected Config event, got {other:?}"),
    }
}

#[tokio::test]
async fn commit_invalid_over_ipc_returns_error_and_transaction_still_resumable() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    // Ensure leaves asn at the invalid placeholder 0.
    writer
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: ensure_op("bad"),
        })
        .await
        .unwrap();
    next_event(&mut reader).await;

    writer
        .send(Request::CommitTransaction {
            actor: None,
            name: "t1".to_string(),
            if_match: None,
            confirm_timeout: None,
        })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Error(_)));

    writer
        .send(Request::GetTransaction {
            name: "t1".to_string(),
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => assert_eq!(snap.config.bgp_instances.len(), 1),
        other => panic!("expected Transaction event, got {other:?}"),
    }
}

#[tokio::test]
async fn stale_if_match_over_ipc_returns_precondition_error_and_keeps_transaction() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    writer
        .send(Request::SetTransactionPath {
            name: "t1".to_string(),
            path: vec!["hostname".to_string()],
            value: Some("\"h1\"".to_string()),
            if_match: Some(vec![0]),
            position: None,
            actor: None,
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => assert_eq!(snap.generation, 1),
        other => panic!("expected Transaction event, got {other:?}"),
    }

    for req in [
        Request::SetTransactionPath {
            name: "t1".to_string(),
            path: vec!["hostname".to_string()],
            value: Some("\"h2\"".to_string()),
            if_match: Some(vec![0]),
            position: None,
            actor: None,
        },
        Request::CommitTransaction {
            actor: None,
            name: "t1".to_string(),
            if_match: Some(vec![0]),
            confirm_timeout: None,
        },
    ] {
        writer.send(req).await.unwrap();
        match next_event(&mut reader).await {
            Event::Error(msg) => assert!(msg.starts_with("precondition failed"), "{msg}"),
            other => panic!("expected Error event, got {other:?}"),
        }
    }
    writer
        .send(Request::GetTransaction {
            name: "t1".to_string(),
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => {
            assert_eq!((snap.generation, snap.config.hostname.as_str()), (1, "h1"));
        }
        other => panic!("expected Transaction event, got {other:?}"),
    }
}

#[tokio::test]
async fn edit_transaction_path_over_ipc_replies_with_the_subsection_only() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();
    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    let path = vec!["bgp-instance".to_string(), "r1".to_string()];
    let edit = |value: Option<String>, if_match| Request::EditTransactionPath {
        name: "t1".to_string(),
        path: path.clone(),
        value,
        if_match,
        position: None,
        actor: None,
    };
    let body = serde_json::to_value(instance("r1", 65000)).unwrap();

    writer
        .send(edit(Some(body.to_string()), Some(vec![0])))
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::TransactionEdit {
            generation: 1,
            dirty: true,
            value: Some(v),
        } => assert_eq!(serde_json::from_str::<serde_json::Value>(&v).unwrap(), body),
        other => panic!("expected TransactionEdit, got {other:?}"),
    }
    // A stale generation: 412-style error, nothing changed.
    writer.send(edit(None, Some(vec![0]))).await.unwrap();
    match next_event(&mut reader).await {
        Event::Error(msg) => assert!(msg.starts_with("precondition failed"), "{msg}"),
        other => panic!("expected Error event, got {other:?}"),
    }
    // A remove carries no subsection.
    writer.send(edit(None, Some(vec![1]))).await.unwrap();
    match next_event(&mut reader).await {
        Event::TransactionEdit {
            generation: 2,
            dirty: true,
            value: None,
        } => {}
        other => panic!("expected TransactionEdit, got {other:?}"),
    }
    // Removing it again: not found.
    writer.send(edit(None, None)).await.unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Error(_)));
}

#[tokio::test]
async fn positioned_set_over_ipc_reorders_and_shows_in_the_diff() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");
    let group = |n: &str| nos_proto::BgpPeerGroup {
        name: n.to_string(),
        ..Default::default()
    };
    let mut inst = instance("r1", 1);
    inst.peer_groups = vec![group("a"), group("b")];
    let running = Config {
        bgp_instances: vec![inst],
        ..Default::default()
    };
    let store = ConfigStore::new(running, None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Current,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    writer
        .send(Request::SetTransactionPath {
            name: "t1".to_string(),
            path: ["bgp-instance", "r1", "peer-group", "b"]
                .map(String::from)
                .to_vec(),
            value: Some(serde_json::to_string(&group("b")).unwrap()),
            if_match: None,
            position: Some(nos_proto::config_path::ListPosition::First),
            actor: None,
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => {
            let names: Vec<_> = snap.config.bgp_instances[0]
                .peer_groups
                .iter()
                .map(|g| g.name.as_str())
                .collect();
            assert_eq!(names, ["b", "a"]);
        }
        other => panic!("expected Transaction event, got {other:?}"),
    }
    writer
        .send(Request::DiffTransaction {
            name: "t1".to_string(),
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Diff(d) => {
            assert_eq!(d.bgp_instances[0].status, DiffStatus::Modified);
            assert!(d.bgp_instances[0].fields[0].label.ends_with("order"));
        }
        other => panic!("expected Diff event, got {other:?}"),
    }
}

#[tokio::test]
async fn commit_missing_transaction_over_ipc_returns_error() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::CommitTransaction {
            actor: None,
            name: "missing".to_string(),
            if_match: None,
            confirm_timeout: None,
        })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Error(_)));
}

#[tokio::test]
async fn discard_over_ipc_removes_transaction_so_reopen_is_fresh() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    writer
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: ensure_op("r1"),
        })
        .await
        .unwrap();
    next_event(&mut reader).await;

    writer
        .send(Request::DiscardTransaction {
            name: "t1".to_string(),
            if_match: None,
        })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Discarded));

    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    match next_event(&mut reader).await {
        Event::Transaction(snap) => {
            assert!(!snap.resumed);
            assert_eq!(
                snap.config.bgp_instances,
                [] as [nos_config::BgpInstance; 0]
            );
        }
        other => panic!("expected Transaction event, got {other:?}"),
    }
}

#[tokio::test]
async fn subscribed_client_receives_broadcast_after_named_transaction_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    // Connection A: subscribes (stands in for a future daemon like nos-bgp).
    let (mut reader_a, mut writer_a) = connect_as(&sock_path, "watchdog", "t").await;
    writer_a.send(Request::Subscribe).await.unwrap();
    let initial = next_event(&mut reader_a).await;
    assert!(matches!(initial, Event::Config(c) if c.bgp_instances.is_empty()));

    // Connection B: opens, edits, and commits a named transaction.
    let (mut reader_b, mut writer_b) = connect(&sock_path).await;
    writer_b
        .send(Request::OpenTransaction {
            actor: None,
            name: "demo".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader_b).await;
    writer_b
        .send(Request::ApplyOp {
            actor: None,
            name: "demo".to_string(),
            op: ensure_op("r1"),
        })
        .await
        .unwrap();
    next_event(&mut reader_b).await;
    writer_b
        .send(Request::ApplyOp {
            actor: None,
            name: "demo".to_string(),
            op: set_asn_op("r1", 65001),
        })
        .await
        .unwrap();
    next_event(&mut reader_b).await;
    writer_b
        .send(Request::CommitTransaction {
            actor: None,
            name: "demo".to_string(),
            if_match: None,
            confirm_timeout: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader_b).await,
        Event::Committed { .. }
    ));

    // Connection A must receive the broadcast update.
    let update = tokio::time::timeout(Duration::from_millis(200), reader_a.next())
        .await
        .expect("subscribed connection did not receive a broadcast update")
        .unwrap()
        .unwrap();
    match update {
        Event::Config(c) => {
            assert_eq!(c.bgp_instances.len(), 1);
            assert_eq!(c.bgp_instances[0].name, "r1");
            assert_eq!(c.bgp_instances[0].asn, 65001);
        }
        other => panic!("expected Config event, got {other:?}"),
    }
}

#[tokio::test]
async fn hostname_change_is_broadcast_to_all_subscribers() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    // Two independently-connected subscribers, standing in for two `nos`
    // shells watching the same daemon.
    let (mut reader_a, mut writer_a) = connect_as(&sock_path, "watchdog", "t").await;
    writer_a.send(Request::Subscribe).await.unwrap();
    let initial_a = next_event(&mut reader_a).await;
    assert!(matches!(initial_a, Event::Config(c) if c.hostname == "nos"));

    let (mut reader_b, mut writer_b) = connect_as(&sock_path, "watchdog", "t").await;
    writer_b.send(Request::Subscribe).await.unwrap();
    let initial_b = next_event(&mut reader_b).await;
    assert!(matches!(initial_b, Event::Config(c) if c.hostname == "nos"));

    // A third connection commits a hostname change.
    let (mut reader_c, mut writer_c) = connect(&sock_path).await;
    writer_c
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader_c).await;
    writer_c
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: ConfigOp::SetHostname("router1".to_string()),
        })
        .await
        .unwrap();
    next_event(&mut reader_c).await;
    writer_c
        .send(Request::CommitTransaction {
            actor: None,
            name: "t1".to_string(),
            if_match: None,
            confirm_timeout: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader_c).await,
        Event::Committed { .. }
    ));

    // Both subscribers — every connected client — must see the new hostname.
    for reader in [&mut reader_a, &mut reader_b] {
        let update = tokio::time::timeout(Duration::from_millis(200), reader.next())
            .await
            .expect("subscribed connection did not receive the hostname broadcast")
            .unwrap()
            .unwrap();
        assert!(matches!(update, Event::Config(c) if c.hostname == "router1"));
    }
}

#[tokio::test]
async fn routing_table_and_static_routing_instance_round_trip_over_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;

    for op in [
        ensure_op("r1"),
        set_asn_op("r1", 65000),
        ensure_static_routing_instance_op("sri1"),
        ConfigOp::StaticRoute(nos_proto::StaticRouteOp::Set {
            instance: "sri1".to_string(),
            subnet: "10.0.0.0/24".parse().unwrap(),
            gateway: "10.0.0.1".parse().unwrap(),
        }),
        ensure_routing_table_op("rt1"),
        set_routing_table_bgp_instance_op("rt1", "r1"),
        ConfigOp::RoutingTable(nos_proto::RoutingTableOp::SetStaticRoutingInstance {
            name: "rt1".to_string(),
            static_routing_instance: "sri1".to_string(),
        }),
    ] {
        writer
            .send(Request::ApplyOp {
                actor: None,
                name: "t1".to_string(),
                op,
            })
            .await
            .unwrap();
        next_event(&mut reader).await;
    }

    writer
        .send(Request::CommitTransaction {
            actor: None,
            name: "t1".to_string(),
            if_match: None,
            confirm_timeout: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Committed { .. }
    ));

    let (mut reader2, mut writer2) = connect(&path).await;
    writer2.send(Request::Get).await.unwrap();
    match next_event(&mut reader2).await {
        Event::Config(c) => {
            assert_eq!(c.routing_tables.len(), 1);
            assert_eq!(c.routing_tables[0].bgp_instance.as_deref(), Some("r1"));
            assert_eq!(
                c.routing_tables[0].static_routing_instance.as_deref(),
                Some("sri1")
            );
            assert_eq!(c.static_routing_instances.len(), 1);
            assert_eq!(c.static_routing_instances[0].routes.len(), 1);
        }
        other => panic!("expected Config event, got {other:?}"),
    }
}

#[tokio::test]
async fn commit_fails_when_static_routing_instance_referenced_table_is_missing_over_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "t1".to_string(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    next_event(&mut reader).await;

    writer
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: ensure_routing_table_op("rt1"),
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    writer
        .send(Request::ApplyOp {
            actor: None,
            name: "t1".to_string(),
            op: set_routing_table_bgp_instance_op("rt1", "does-not-exist"),
        })
        .await
        .unwrap();
    next_event(&mut reader).await;

    writer
        .send(Request::CommitTransaction {
            actor: None,
            name: "t1".to_string(),
            if_match: None,
            confirm_timeout: None,
        })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Error(_)));
}

#[tokio::test]
async fn describe_returns_the_requested_topics_doc() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");

    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(Request::Describe {
            topic: Topic::Hostname,
        })
        .await
        .unwrap();

    let event = next_event(&mut reader).await;
    match event {
        Event::Description(doc) => {
            assert_eq!(doc.topic, Topic::Hostname);
            assert_ne!(doc.summary, "");
            assert_ne!(doc.detail, "");
        }
        other => panic!("expected Description event, got {other:?}"),
    }
}

/// A daemon may read the config but not edit it; the refusal is reported and
/// the connection closed, while the daemon's *read* on another connection is
/// unaffected.
#[tokio::test]
async fn a_daemon_role_can_read_but_not_edit() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect_as(&path, "bgpd", "r1").await;
    writer.send(Request::Get).await.unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Config(_)));

    writer
        .send(Request::OpenTransaction {
            actor: None,
            name: "sneaky".into(),
            base: TransactionBase::Blank,
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Error(m) if m == "permission denied"
    ));
    assert!(
        reader.next().await.is_none_or(|r| r.is_err()),
        "connection should close"
    );
    assert!(
        store.get_transaction("sneaky").await.is_err(),
        "the edit must not have happened"
    );
}

/// `nos-ztpd` asks whether the router is at factory default and applies a
/// provisioned config; `nos-probed` asks for a user's role (#1841, #1735).
#[tokio::test]
async fn ztp_and_probe_requests_over_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect_as(&path, "ztpd", "").await;
    writer.send(Request::IsFactoryDefault).await.unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::FactoryDefault(_)
    ));
    // A config with no user is refused by the apply.
    writer
        .send(Request::ZtpApply {
            config: Box::new(Config::default()),
        })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Error(_)));

    let (mut reader, mut writer) = connect_as(&path, "probed", "").await;
    writer
        .send(Request::GetUserRole {
            name: "nobody".into(),
            claim: None,
        })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::UserRole(_)));
}

/// `Restd` edits on behalf of a user, so it must be let through.
#[tokio::test]
async fn restd_and_users_can_edit() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    for (role, name) in [("restd", "rt1"), ("user", "alice")] {
        let (mut reader, mut writer) = connect_as(&path, role, name).await;
        writer
            .send(Request::OpenTransaction {
                actor: None,
                name: format!("t-{role}"),
                base: TransactionBase::Blank,
            })
            .await
            .unwrap();
        assert!(
            matches!(next_event(&mut reader).await, Event::Transaction(_)),
            "{role} should be allowed to edit"
        );
    }
}

/// #1360: what `Restd` may assert. A claim applies only to a name with no
/// local entry, and only from a `Restd` connection.
#[tokio::test]
async fn restd_claim_applies_to_unknown_names_only() {
    use nos_proto::{Actor, User, UserRole};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let cfg = Config {
        users: vec![User {
            name: "local-ro".into(),
            password: String::new(),
            role: UserRole::ReadOnly,
        }],
        ..Config::default()
    };
    let store = ConfigStore::new(cfg, None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    let claim = |name: &str, c| Actor {
        name: name.into(),
        claim: Some(c),
    };
    // An unknown name takes the claimed role: admin edits, read-only may not.
    let (mut reader, mut writer) = connect_as(&path, "restd", "rt1").await;
    writer
        .send(Request::OpenTransaction {
            name: "t".into(),
            base: TransactionBase::Blank,
            actor: Some(claim("rad", UserRole::ReadOnly)),
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Transaction(_)
    ));
    let send_apply = |who: Actor| Request::ApplyOp {
        name: "t".into(),
        op: ensure_op("x"),
        actor: Some(who),
    };
    writer
        .send(send_apply(claim("rad", UserRole::Admin)))
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Transaction(_)
    ));
    for who in [
        claim("rad", UserRole::ReadOnly),
        // a local name: the forged admin claim is ignored
        claim("local-ro", UserRole::Admin),
        Actor::local("rad"),
    ] {
        writer.send(send_apply(who.clone())).await.unwrap();
        assert!(
            matches!(next_event(&mut reader).await, Event::Error(m) if m.starts_with("forbidden")),
            "{who:?}"
        );
    }
    // A person's own connection ignores a body claim.
    let (mut ur, mut uw) = connect_as(&path, "user", "stranger").await;
    uw.send(send_apply(claim("stranger", UserRole::Admin)))
        .await
        .unwrap();
    assert!(matches!(next_event(&mut ur).await, Event::Error(m) if m.starts_with("forbidden")));
}

/// A certificate from some other CA never gets as far as a request.
#[tokio::test]
async fn a_peer_from_another_ca_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let outsider = TestPki::new().identity("user", "mallory");
    let outcome = async {
        let stream = outsider.connect(&path, &configd()).await?;
        let (r, w) = tokio::io::split(stream);
        let mut writer = FramedWrite::new(w, IpcCodec::<Request>::default());
        let mut reader = FramedRead::new(r, IpcCodec::<Event>::default());
        writer.send(Request::Get).await?;
        reader.next().await.transpose()
    }
    .await;
    assert!(
        !matches!(outcome, Ok(Some(_))),
        "an outsider must not get a config back"
    );
}

/// Every role against a read, an edit and a password-hash upgrade (#364):
/// a refused request gets `permission denied` and the connection is closed,
/// a permitted one gets any other reply. Bounded waits, so a broken gate
/// fails fast instead of hanging.
#[tokio::test]
async fn every_role_is_gated_live_for_reads_edits_and_hash_upgrades() {
    use nos_proto::Role;

    async fn next(reader: &mut Reader) -> Option<Event> {
        tokio::time::timeout(Duration::from_secs(5), reader.next())
            .await
            .expect("no reply and the connection is still open")
            .and_then(Result::ok)
    }
    fn denied(e: Option<&Event>) -> bool {
        matches!(e, Some(Event::Error(m)) if m == "permission denied")
    }

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    for role in Role::ALL {
        let people = matches!(role, Role::User | Role::Restd);

        let (mut reader, mut writer) = connect_as(&path, role.as_str(), "x").await;
        writer.send(Request::Get).await.unwrap();
        assert!(
            matches!(next(&mut reader).await, Some(Event::Config(_))),
            "{role:?} must read"
        );

        writer
            .send(Request::OpenTransaction {
                actor: None,
                name: format!("tx-{}", role.as_str()),
                base: TransactionBase::Blank,
            })
            .await
            .unwrap();
        let reply = next(&mut reader).await;
        assert_eq!(
            denied(reply.as_ref()),
            !people,
            "{role:?} editing: {reply:?}"
        );
        assert_eq!(
            store
                .get_transaction(&format!("tx-{}", role.as_str()))
                .await
                .is_ok(),
            people,
            "{role:?}: the transaction must exist only if the edit was allowed"
        );

        let (mut reader, mut writer) = connect_as(&path, role.as_str(), "x").await;
        writer
            .send(Request::UpgradePasswordHash {
                user: "nobody".into(),
                old: "a".into(),
                new: "b".into(),
            })
            .await
            .unwrap();
        let reply = next(&mut reader).await;
        assert_eq!(
            denied(reply.as_ref()),
            role != Role::Watchdog,
            "{role:?} hash upgrade: {reply:?}"
        );

        let (mut reader, mut writer) = connect_as(&path, role.as_str(), "x").await;
        writer
            .send(Request::ResetUserPassword {
                user: "admin".into(),
                hash: "clear".into(),
            })
            .await
            .unwrap();
        let reply = next(&mut reader).await;
        assert_eq!(
            denied(reply.as_ref()),
            role != Role::Watchdog,
            "{role:?} password reset: {reply:?}"
        );
    }
}

/// A running config with a user, a BGP-referenced key and an unreferenced one.
fn config_with_secrets() -> Config {
    let key = |l: &str| nos_proto::AdminKey {
        label: l.into(),
        secret: format!("SECRET-{l}"),
    };
    let mut c = Config::default();
    c.admin.keys = vec![key("kbgp"), key("kspare")];
    c.users = vec![nos_proto::User {
        name: "u".into(),
        password: "SECRET-hash".into(),
        ..Default::default()
    }];
    let mut i = instance("default", 65000);
    i.peer_groups = vec![nos_proto::BgpPeerGroup {
        auth: Some(nos_proto::BgpAuth::Md5 {
            key_ref: "kbgp".into(),
        }),
        ..Default::default()
    }];
    c.bgp_instances = vec![i];
    c
}

#[tokio::test]
async fn get_and_subscribe_hand_each_role_only_its_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(config_with_secrets(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    // (role, sees the user hash, sees the BGP key, sees the spare key)
    let cases = [
        ("lldpd", false, false, false),
        ("lacpd", false, false, false),
        ("ribd", false, false, false),
        ("watchdog", true, false, false),
        ("bgpd", false, true, false),
        ("user", true, true, true),
        ("restd", true, true, true),
    ];
    for (role, hash, bgp, spare) in cases {
        for req in [Request::Get, Request::Subscribe] {
            let req = format!("{req:?}");
            let (mut reader, mut writer) = connect_as(&path, role, "x").await;
            writer
                .send(if req == "Get" {
                    Request::Get
                } else {
                    Request::Subscribe
                })
                .await
                .unwrap();
            let Event::Config(c) = next_event(&mut reader).await else {
                panic!("{role}: not a config")
            };
            let labels = format!("{:?}", c.admin.keys);
            assert_eq!(!c.users.is_empty(), hash, "{role} {req:?} users");
            assert_eq!(labels.contains("kbgp"), bgp, "{role} {req:?} bgp key");
            assert_eq!(labels.contains("kspare"), spare, "{role} {req:?} spare key");
            // Non-secret content is always there.
            assert_eq!(c.bgp_instances.len(), 1, "{role}");
        }
    }
}

#[tokio::test]
async fn diffs_are_projected_per_role_too() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let mut cfg = config_with_secrets();
    cfg.bgp_instances.clear(); // a peer-group without a name would fail the commit
    let store = ConfigStore::new(cfg, None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    let scopes = vec![DiffScope::Hostname, DiffScope::Admin, DiffScope::Users];

    let mut subs = Vec::new();
    for role in ["ribd", "user"] {
        let (mut reader, mut writer) = connect_as(&path, role, "x").await;
        writer
            .send(Request::SubscribeDiff {
                scopes: scopes.clone(),
            })
            .await
            .unwrap();
        let initial = format!("{:?}", next_event(&mut reader).await);
        assert_eq!(initial.contains("kspare"), role == "user", "{role} initial");
        subs.push((role, reader, writer));
    }

    store
        .open_transaction("t", TransactionBase::Current)
        .await
        .unwrap();
    for op in [
        ConfigOp::SetHostname("renamed".into()),
        ConfigOp::Admin(nos_proto::AdminOp::SetKey {
            label: "knew".into(),
            secret: "SECRET-new".into(),
        }),
    ] {
        store.apply_op("t", op).await.unwrap();
    }
    store.commit_transaction("t", None).await.unwrap();

    for (role, mut reader, _w) in subs {
        let after = format!("{:?}", next_event(&mut reader).await);
        assert!(after.contains("renamed"), "{role}: {after}");
        assert_eq!(after.contains("knew"), role == "user", "{role}: {after}");
    }
}

#[test]
fn a_listen_address_displays_with_its_scheme() {
    let addr = ListenAddr::Unix("/run/nos/config.sock".into());
    assert_eq!(addr.to_string(), "unix:/run/nos/config.sock");
}

/// #755: the auth probe answers present/absent, only for `Restd`; anyone
/// else is refused and disconnected.
#[tokio::test]
async fn user_exists_round_trips_for_restd_only() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let cfg = Config {
        users: vec![nos_proto::User {
            name: "alice".into(),
            password: "pw".into(),
            ..Default::default()
        }],
        ..Config::default()
    };
    let store = ConfigStore::new(cfg, None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect_as(&path, "restd", "rt1").await;
    for (name, want) in [("alice", true), ("bob", false)] {
        writer
            .send(Request::UserExists { name: name.into() })
            .await
            .unwrap();
        assert!(matches!(next_event(&mut reader).await, Event::UserExists(b) if b == want));
    }

    let (mut reader, mut writer) = connect_as(&path, "bgpd", "r1").await;
    writer
        .send(Request::UserExists {
            name: "alice".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Error(m) if m == "permission denied"
    ));
}

/// #759: instance-name lists and the per-table `rest_api` probe, Restd only.
#[tokio::test]
async fn instance_lists_and_rest_api_round_trip_for_restd_only() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let api = nos_proto::RestApi {
        address: "10.0.0.1".parse().unwrap(),
        port: 8443,
    };
    let cfg = Config {
        bgp_instances: vec![nos_proto::BgpInstance {
            name: "b1".into(),
            ..Default::default()
        }],
        routing_tables: vec![
            nos_proto::RoutingTable {
                name: "rt1".into(),
                rest_api: Some(api.clone()),
                ..Default::default()
            },
            nos_proto::RoutingTable {
                name: "rt2".into(),
                ..Default::default()
            },
        ],
        ..Config::default()
    };
    let store = ConfigStore::new(cfg, None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect_as(&path, "restd", "rt1").await;
    writer.send(Request::ListBgpInstances).await.unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::InstanceNames(n) if n == ["b1"]));
    writer.send(Request::ListOspfInstances).await.unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::InstanceNames(n) if n.is_empty()));
    writer.send(Request::ListOspfv3Instances).await.unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::InstanceNames(n) if n.is_empty()));
    for (t, want) in [("rt1", Some(api)), ("rt2", None), ("nope", None)] {
        writer
            .send(Request::GetRestApi { table: t.into() })
            .await
            .unwrap();
        assert!(matches!(next_event(&mut reader).await, Event::RestApi(r) if r == want));
    }

    let (mut reader, mut writer) = connect_as(&path, "bgpd", "r1").await;
    writer.send(Request::ListBgpInstances).await.unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Error(m) if m == "permission denied"
    ));
}

/// Name padding: a bigger diff per instance, so fewer instances (the name
/// collision check is quadratic in the list) still stall the socket.
const PAD: &str = "lag-instance-padding-padding-padding-padding-padding";
const PER_DIFF: usize = 1;

/// Commits `n` transactions of `per` new instances each, so a client that never
/// reads fills the socket buffers and stalls the forwarder.
async fn commit_bulk(store: &ConfigStore, n: usize, per: usize) {
    for i in 0..n {
        let t = format!("bulk{i}");
        store
            .open_transaction(&t, TransactionBase::Current)
            .await
            .unwrap();
        for j in 0..per {
            // Distinguishing part first (cheap name-collision compare), padding after.
            let n = format!("{i}x{j}-{PAD}");
            store.apply_op(&t, ensure_op(&n)).await.unwrap();
            store.apply_op(&t, set_asn_op(&n, 65000)).await.unwrap();
        }
        store.commit_transaction(&t, None).await.unwrap();
    }
}

/// #632: a subscriber that falls behind the broadcast ring is sent a terminal
/// `Error("lagged")` and disconnected; a fresh subscription is authoritative.
async fn lagged_subscriber_is_disconnected(request: fn() -> Request, commits: usize, per: usize) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let (mut reader, mut writer) = connect(&path).await;
    writer.send(request()).await.unwrap();
    next_event(&mut reader).await; // initial
                                   // Never read: the socket fills, the forwarder stalls, the ring overflows.
    commit_bulk(&store, commits, per).await;

    let mut saw_lagged = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), reader.next())
            .await
            .expect("connection never closed")
        {
            Some(Ok(Event::Error(m))) => {
                assert_eq!(m, "lagged");
                saw_lagged = true;
            }
            Some(Ok(_)) => {}
            Some(Err(_)) | None => break,
        }
    }
    assert!(saw_lagged, "terminal lagged error not delivered");

    let (mut r2, mut w2) = connect(&path).await;
    w2.send(request()).await.unwrap();
    match next_event(&mut r2).await {
        Event::Diff(d) => assert_eq!(d.bgp_instances.len(), commits * per),
        Event::Config(c) => assert_eq!(c.bgp_instances.len(), commits * per),
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn lagged_diff_subscriber_is_disconnected_and_resyncs() {
    lagged_subscriber_is_disconnected(
        || Request::SubscribeDiff {
            scopes: vec![DiffScope::BgpInstances],
        },
        40,
        PER_DIFF,
    )
    .await;
}

#[tokio::test]
async fn lagged_full_subscriber_is_disconnected() {
    lagged_subscriber_is_disconnected(|| Request::Subscribe, 100, 3).await;
}

/// #632: a client that keeps up is never disconnected.
#[tokio::test]
async fn prompt_subscriber_is_never_disconnected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(Request::SubscribeDiff {
            scopes: vec![DiffScope::BgpInstances],
        })
        .await
        .unwrap();
    next_event(&mut reader).await;
    for i in 0..100 {
        let t = format!("p{i}");
        store
            .open_transaction(&t, TransactionBase::Current)
            .await
            .unwrap();
        let n = format!("i{i}");
        store.apply_op(&t, ensure_op(&n)).await.unwrap();
        store.apply_op(&t, set_asn_op(&n, 65000)).await.unwrap();
        store.commit_transaction(&t, None).await.unwrap();
        assert!(matches!(next_event(&mut reader).await, Event::Diff(_)));
    }
}

/// #1034: a commit rebases onto what other transactions committed since it
/// opened (merge warning); a same-key change is `precondition failed`.
#[tokio::test]
async fn commit_rebases_over_ipc_and_conflicts_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");
    let store = ConfigStore::new(
        Config {
            bgp_instances: vec![instance("r1", 65000)],
            ..Default::default()
        },
        None,
    );
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();
    let (mut reader, mut writer) = connect(&sock_path).await;
    let open = |n: &str| Request::OpenTransaction {
        actor: None,
        name: n.to_string(),
        base: TransactionBase::Current,
    };
    let op = |n: &str, op| Request::ApplyOp {
        actor: None,
        name: n.to_string(),
        op,
    };
    let commit = |n: &str| Request::CommitTransaction {
        actor: None,
        name: n.to_string(),
        if_match: None,
        confirm_timeout: None,
    };
    for n in ["a", "b", "c"] {
        writer.send(open(n)).await.unwrap();
        next_event(&mut reader).await;
    }
    for r in [op("b", ensure_op("r2")), op("b", set_asn_op("r2", 65002))] {
        writer.send(r).await.unwrap();
        next_event(&mut reader).await;
    }
    writer.send(commit("b")).await.unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Committed { warnings, .. } if warnings.is_empty()
    ));
    writer.send(op("a", set_asn_op("r1", 65001))).await.unwrap();
    next_event(&mut reader).await;
    writer.send(commit("a")).await.unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Committed { warnings, .. } if warnings.iter().any(|w| w.contains("merged with changes"))
    ));
    let running = store.running_snapshot().await;
    assert_eq!(running.bgp_instances.len(), 2);
    assert_eq!(running.bgp_instances[0].asn, 65001);
    // c changed r1's asn too, and a committed it first: same key.
    writer.send(op("c", set_asn_op("r1", 65003))).await.unwrap();
    next_event(&mut reader).await;
    writer.send(commit("c")).await.unwrap();
    match next_event(&mut reader).await {
        Event::Error(m) => assert!(m.starts_with("precondition failed"), "{m}"),
        other => panic!("expected Error, got {other:?}"),
    }
}

/// #1141: list the history and roll back over the wire; a daemon is refused.
#[tokio::test]
async fn history_and_rollback_over_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("config.sock");
    let store = ConfigStore::new(Config::default(), Some(tmp.path().join("config.yaml")));
    store
        .open_transaction("t1", TransactionBase::Blank)
        .await
        .unwrap();
    store.apply_op("t1", ensure_op("default")).await.unwrap();
    store
        .apply_op("t1", set_asn_op("default", 65000))
        .await
        .unwrap();
    store.commit_transaction("t1", None).await.unwrap();
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(sock_path.clone()), &server_identity())
        .unwrap();

    let (mut reader, mut writer) = connect(&sock_path).await;
    writer.send(Request::ListHistory).await.unwrap();
    let Event::History(h) = next_event(&mut reader).await else {
        panic!("expected History");
    };
    assert_eq!(h.len(), 1);
    assert_eq!((h[0].index, h[0].kind.as_str()), (1, "commit"));

    writer
        .send(Request::Rollback {
            index: 1,
            actor: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        Event::Committed { .. }
    ));
    assert_eq!(store.running_snapshot().await.bgp_instances.len(), 0);

    writer
        .send(Request::Rollback {
            index: 50,
            actor: None,
        })
        .await
        .unwrap();
    let Event::Error(e) = next_event(&mut reader).await else {
        panic!("expected Error");
    };
    assert!(e.starts_with("no history entry"), "{e}");

    // #1458: GetHistoryConfig. After the rollback the running config is the
    // blank one and history entry 2 holds the bgp instance rollback replaced.
    writer
        .send(Request::GetHistoryConfig { index: 0 })
        .await
        .unwrap();
    let Event::Config(run) = next_event(&mut reader).await else {
        panic!("expected Config");
    };
    assert_eq!(
        run,
        store
            .running_snapshot()
            .await
            .for_role(nos_proto::Role::User)
    );
    assert_eq!(run.bgp_instances.len(), 0);
    writer
        .send(Request::GetHistoryConfig { index: 1 })
        .await
        .unwrap();
    let Event::Config(old) = next_event(&mut reader).await else {
        panic!("expected Config");
    };
    assert_eq!(old.bgp_instances.len(), 1, "what the rollback replaced");
    writer
        .send(Request::GetHistoryConfig { index: 50 })
        .await
        .unwrap();
    let Event::Error(e) = next_event(&mut reader).await else {
        panic!("expected Error");
    };
    assert!(e.starts_with("no history entry"), "{e}");
    let (mut reader, mut writer) = connect_as(&sock_path, "bgpd", "default").await;
    writer
        .send(Request::GetHistoryConfig { index: 1 })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Error(m) if m == "permission denied"));

    let (mut reader, mut writer) = connect_as(&sock_path, "bgpd", "default").await;
    writer.send(Request::ListHistory).await.unwrap();
    assert!(matches!(next_event(&mut reader).await, Event::Error(m) if m == "permission denied"));
}

fn person(name: &str, role: nos_proto::UserRole) -> nos_proto::User {
    nos_proto::User {
        name: name.into(),
        password: "$argon2id$secret".into(),
        role,
    }
}

fn edit_path(name: &str, path: &[&str], value: &str) -> Request {
    Request::EditTransactionPath {
        name: name.into(),
        path: path.iter().map(|s| (*s).to_string()).collect(),
        value: Some(value.into()),
        if_match: None,
        position: None,
        actor: None,
    }
}

fn open_t() -> Request {
    Request::OpenTransaction {
        name: "t".into(),
        base: TransactionBase::Current,
        actor: None,
    }
}

fn is_forbidden(e: &Event) -> bool {
    matches!(e, Event::Error(m) if m.starts_with("forbidden"))
}

/// #1147: a non-admin person reads masked, cannot edit or save, may change
/// only its own password; an admin keeps everything.
#[tokio::test]
async fn roles_gate_what_a_person_may_do_over_ipc() {
    use nos_proto::UserRole::{Admin, Operator, ReadOnly};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let cfg = Config {
        users: vec![
            person("root", Admin),
            person("op", Operator),
            person("ro", ReadOnly),
        ],
        ..Config::default()
    };
    let store = ConfigStore::new(cfg, None);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();

    for who in ["ro", "op"] {
        let (mut r, mut w) = connect_as(&path, "user", who).await;
        w.send(Request::Get).await.unwrap();
        let Event::Config(c) = next_event(&mut r).await else {
            panic!("config expected");
        };
        assert!(c.users.iter().all(|u| u.password == "<hidden>"), "{who}");
        // Refused, and the connection stays usable.
        w.send(Request::Save { actor: None }).await.unwrap();
        assert!(is_forbidden(&next_event(&mut r).await), "{who} save");
        w.send(open_t()).await.unwrap();
        assert!(matches!(next_event(&mut r).await, Event::Transaction(_)));
        w.send(edit_path("t", &["hostname"], "\"x\""))
            .await
            .unwrap();
        assert!(is_forbidden(&next_event(&mut r).await), "{who} edit");
        let apply = Request::ApplyOp {
            name: "t".into(),
            op: ConfigOp::User(nos_proto::UserOp::Delete {
                name: "root".into(),
            }),
            actor: None,
        };
        w.send(apply).await.unwrap();
        assert!(is_forbidden(&next_event(&mut r).await), "{who} apply");
        w.send(Request::DiscardTransaction {
            name: "t".into(),
            if_match: None,
        })
        .await
        .unwrap();
        assert!(matches!(next_event(&mut r).await, Event::Discarded));
    }

    // Own password: allowed through commit, role untouched.
    let (mut r, mut w) = connect_as(&path, "user", "ro").await;
    w.send(open_t()).await.unwrap();
    next_event(&mut r).await;
    w.send(edit_path("t", &["users", "ro", "password"], "\"newpw\""))
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut r).await,
        Event::TransactionEdit { .. }
    ));
    // An admin slips another edit into the shared transaction: refused at commit.
    let (mut ar, mut aw) = connect_as(&path, "user", "root").await;
    aw.send(edit_path("t", &["hostname"], "\"evil\""))
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut ar).await,
        Event::TransactionEdit { .. }
    ));
    let commit = Request::CommitTransaction {
        name: "t".into(),
        if_match: None,
        actor: None,
        confirm_timeout: None,
    };
    w.send(commit).await.unwrap();
    assert!(is_forbidden(&next_event(&mut r).await), "mixed commit");
    aw.send(Request::DiscardTransaction {
        name: "t".into(),
        if_match: None,
    })
    .await
    .unwrap();
    next_event(&mut ar).await;

    w.send(open_t()).await.unwrap();
    next_event(&mut r).await;
    w.send(edit_path("t", &["users", "ro", "password"], "\"newpw\""))
        .await
        .unwrap();
    next_event(&mut r).await;
    w.send(Request::CommitTransaction {
        name: "t".into(),
        if_match: None,
        actor: None,
        confirm_timeout: None,
    })
    .await
    .unwrap();
    assert!(matches!(next_event(&mut r).await, Event::Committed { .. }));
    assert_eq!(store.user_role("ro", None).await, ReadOnly);

    // The admin still edits and saves status.
    aw.send(Request::SaveStatus).await.unwrap();
    assert!(matches!(
        next_event(&mut ar).await,
        Event::SaveStatus { .. }
    ));
}

/// #1374: external-user allocation over real mutual TLS: the watchdog allocates, people
/// manage (admin only), every other daemon is refused, and the passwd file follows.
#[tokio::test]
async fn external_users_round_trip_over_mutual_tls() {
    use nos_proto::{User, UserRole};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.sock");
    let passwd = tmp.path().join("passwd");
    let db = nos_config::nss_users::UserDb::open(passwd.clone(), &tmp.path().join("ids")).unwrap();
    let user = |name: &str, role| User {
        name: name.into(),
        password: "pw".into(),
        role,
    };
    let cfg = Config {
        users: vec![
            user("boss", UserRole::Admin),
            user("viewer", UserRole::ReadOnly),
        ],
        ..Config::default()
    };
    let store = ConfigStore::new_with_user_db(cfg, None, db);
    let _srv = store
        .start_ipc_server(&ListenAddr::Unix(path.clone()), &server_identity())
        .unwrap();
    let alloc = |n: &str| Request::AllocateExternalUser { name: n.into() };

    let (mut r, mut w) = connect_as(&path, "watchdog", "wd").await;
    w.send(alloc("alice")).await.unwrap();
    let Event::ExternalUser { uid } = next_event(&mut r).await else {
        panic!("expected a uid")
    };
    assert!((20_000..=59_999).contains(&uid));
    // idempotent; refusals are errors on the same connection
    w.send(alloc("alice")).await.unwrap();
    assert!(matches!(next_event(&mut r).await, Event::ExternalUser { uid: u } if u == uid));
    for bad in ["boss", "nos-wd", "Bad:Name", ""] {
        w.send(alloc(bad)).await.unwrap();
        assert!(
            matches!(next_event(&mut r).await, Event::Error(m) if m.starts_with("external user refused")),
            "{bad}"
        );
    }
    let text = std::fs::read_to_string(&passwd).unwrap();
    assert!(text.contains(&format!("alice:{uid}:{uid}:/nonexistent:/usr/bin/nos\n")));

    // any other daemon: refused, and the connection is closed
    for role in ["bgpd", "restd", "sshd"] {
        let (mut r, mut w) = connect_as(&path, role, "boss").await;
        w.send(alloc("mallory")).await.unwrap();
        assert!(
            matches!(next_event(&mut r).await, Event::Error(m) if m == "permission denied"),
            "{role}"
        );
    }

    // an admin lists, pre-allocates and clears; a read-only user may do none of it
    let (mut r, mut w) = connect_as(&path, "user", "boss").await;
    w.send(alloc("mallory")).await.unwrap();
    assert!(matches!(next_event(&mut r).await, Event::Error(m) if m == "permission denied"));
    let (mut r, mut w) = connect_as(&path, "user", "boss").await;
    w.send(Request::AdminAllocateExternalUser { name: "bob".into() })
        .await
        .unwrap();
    let Event::ExternalUser { uid: bob } = next_event(&mut r).await else {
        panic!("expected a uid")
    };
    assert_ne!(bob, uid);
    w.send(Request::ListExternalUsers).await.unwrap();
    assert!(matches!(
        next_event(&mut r).await,
        Event::ExternalUsers(l) if l == vec![("alice".to_string(), uid), ("bob".to_string(), bob)]
    ));
    w.send(Request::ClearExternalUser { name: "bob".into() })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut r).await, Event::ExternalUser { uid: u } if u == bob));
    assert!(!std::fs::read_to_string(&passwd).unwrap().contains("bob:"));
    w.send(Request::ClearExternalUser { name: "bob".into() })
        .await
        .unwrap();
    assert!(matches!(next_event(&mut r).await, Event::Error(_)));

    let (mut r, mut w) = connect_as(&path, "user", "viewer").await;
    for req in [
        Request::ListExternalUsers,
        Request::AdminAllocateExternalUser { name: "eve".into() },
        Request::ClearExternalUser {
            name: "alice".into(),
        },
    ] {
        w.send(req).await.unwrap();
        assert!(matches!(next_event(&mut r).await, Event::Error(m) if m.starts_with("forbidden")));
    }
}
