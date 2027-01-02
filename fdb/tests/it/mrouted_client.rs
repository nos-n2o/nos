//! `mrouted_client` against a fake `nos-mrouted` (#1834): the SBD subscribes
//! to the table's membership and PEG `(S,G)`s, turns them into SBD-SMETs, and
//! pushes the remote interest; a fresh connection resends everything.

use std::sync::Arc;
use std::time::Duration;

use futures::stream;
use nos_fdb::fdb::Ready;
use nos_fdb::oism::OismReady;
use nos_fdb::{mrouted_client, Fdb, NoopFdbDriver};
use nos_proto::mroute::{
    FilterMode, MembershipEntry, MroutedEvent, MroutedRequest, SgInterestEntry,
};
use nos_proto::{EvpnKey, ServiceRef};
use nos_test_support::{serve, FakeWatchdog, Reply};
use tokio::sync::watch;

fn ready() -> Ready {
    Ready {
        vni: 10299,
        bridge: "br9".into(),
        vtep: "192.0.2.1".parse().unwrap(),
        underlay: "eth0".into(),
        rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 1],
        rt_import: vec![1],
        rt_export: vec![1],
        bgp_instance: "r1".into(),
        arp: false,
        connected: Vec::new(),
        es_ports: Vec::new(),
        neigh_suppress: false,
        max_remote_macs: None,
        irb: None,
        inner_vlans: Vec::new(),
        igmp_snooping: true,
        mld_snooping: false,
        leave_sync_delta: 1,
        oism: Some(OismReady {
            table: "t1".into(),
            sbd: true,
            ipmg: false,
            peg: true,
            pim: false,
            pmsi_vni: None,
            sbd_pmsi_vni: None,
            case: nos_proto::schema::multicast::OismTenantRouterCase::NoRouter,
            gateway: false,
        }),
        anycast_mac: None,
    }
}

#[tokio::test]
async fn the_sbd_subscribes_originates_and_pushes() {
    nos_pki::testing::shared().install("fdbd", "sbd");
    let dir = tempfile::tempdir().unwrap();
    let wd = FakeWatchdog::new(&dir.path().join("wd.sock"));
    let member = MembershipEntry {
        table: "t1".into(),
        interface: "br2".into(),
        group: "239.1.1.1".parse().unwrap(),
        mode: FilterMode::Exclude,
        sources: vec![],
        version: 3,
        last_reporter: "10.0.0.9".parse().unwrap(),
        expires_secs: 0,
    };
    let sg = SgInterestEntry {
        table: "t1".into(),
        source: Some("10.1.0.9".parse().unwrap()),
        group: "232.1.1.1".parse().unwrap(),
    };
    let mrouted = serve(
        &dir.path().join("m.sock"),
        "mrouted",
        "",
        move |req: &MroutedRequest| match req {
            MroutedRequest::SubscribeMembership => Reply::Stream(
                vec![MroutedEvent::Membership(vec![member.clone()])],
                Box::pin(stream::pending()),
            ),
            MroutedRequest::SubscribeSgInterest => Reply::Stream(
                vec![MroutedEvent::SgInterest(vec![sg.clone()])],
                Box::pin(stream::pending()),
            ),
            _ => Reply::<MroutedEvent>::None,
        },
    );
    wd.set(ServiceRef::Mrouted, mrouted.path.clone());

    let fdb = Fdb::new("sbd".into(), Arc::new(NoopFdbDriver), Duration::ZERO);
    let mut target = fdb.subscribe();
    let (stop_tx, stop) = watch::channel(false);
    let task = mrouted_client::spawn(wd.path().to_path_buf(), "sbd".into(), fdb.clone(), stop);
    fdb.set_ready(Some(ready())).await;

    // Both tenant flows become SBD-SMETs.
    let smets = |t: &nos_fdb::fdb::EvpnTarget| {
        t.routes
            .keys()
            .filter(|k| matches!(k, EvpnKey::SelectiveMulticast { .. }))
            .count()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while smets(&target.borrow_and_update()) < 2 {
            target.changed().await.unwrap();
        }
    })
    .await
    .expect("SBD-SMETs originated");
    // The (empty) interest went out on connect.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if mrouted.take_seen().iter().any(
                |r| matches!(r, MroutedRequest::PushInterest { domain, .. } if domain == "sbd"),
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("PushInterest sent");

    // A dropped connection reconnects and pushes again.
    let before = mrouted.connections();
    mrouted.close_connections();
    tokio::time::timeout(Duration::from_secs(10), async {
        while mrouted.connections() <= before {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("reconnected");

    // Leaving OISM drops the tenant flows.
    let mut plain = ready();
    plain.oism = None;
    fdb.set_ready(Some(plain)).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while smets(&target.borrow_and_update()) != 0 {
            target.changed().await.unwrap();
        }
    })
    .await
    .expect("SBD-SMETs withdrawn");
    let _ = stop_tx.send(true);
    task.await.unwrap();
}
