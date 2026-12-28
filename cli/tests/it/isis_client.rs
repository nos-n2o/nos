//! `get_neighbors` and `get_interfaces` of `isis_client` (#1965).
use futures::{SinkExt, StreamExt};
use nos_cli::isis_client;
use nos_pki::testing::shared;
use nos_proto::{
    IpcCodec, IsisAdjState, IsisEvent, IsisInterfaceSummary, IsisLevel, IsisNeighborSummary,
    IsisRequest,
};
use tokio_util::codec::{FramedRead, FramedWrite};

fn neighbor() -> IsisNeighborSummary {
    IsisNeighborSummary {
        system_id: "0000.0000.0002".into(),
        hostname: Some("r2".into()),
        interface: "eth1".into(),
        level: IsisLevel::L1,
        state: IsisAdjState::Up,
        snpa: "02:00:00:00:00:02".into(),
        hold_time_secs: 9,
        area_addresses: vec!["490001".into()],
        priority: 64,
        three_way: None,
        ipv4_address: None,
        ipv6_address: None,
        bfd: None,
        topologies: vec![0],
        restart_hold_secs: None,
    }
}

fn circuit() -> IsisInterfaceSummary {
    IsisInterfaceSummary {
        interface: "eth1".into(),
        circuit_type: "level-1-2".into(),
        network_type: "broadcast".into(),
        state: "up".into(),
        dis_level_1: None,
        dis_level_2: None,
        metric_level_1: 10,
        metric_level_2: 10,
        adjacency_count: 1,
        padded_hellos: 3,
        oversize_dropped: 0,
        auth_failures: 0,
    }
}

/// Serves one connection per `(expected request is a neighbor query, reply)`.
async fn fake(path: std::path::PathBuf, replies: Vec<IsisEvent>) {
    let listener = shared().identity("isisd", "i1").listen(&path).unwrap();
    for reply in replies {
        let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
        let (r, w) = tokio::io::split(stream);
        let mut reader = FramedRead::new(r, IpcCodec::<IsisRequest>::default());
        let mut writer = FramedWrite::new(w, IpcCodec::<IsisEvent>::default());
        let _ = reader.next().await.unwrap().unwrap();
        writer.send(reply).await.unwrap();
    }
}

#[tokio::test]
async fn neighbors_and_interfaces_are_returned_and_a_wrong_reply_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("isis.sock");
    let server = tokio::spawn(fake(
        path.clone(),
        vec![
            IsisEvent::Neighbors(vec![neighbor()]),
            IsisEvent::Interfaces(vec![circuit()]),
            IsisEvent::SegmentRouting(nos_proto::IsisSrSummary::default()),
            IsisEvent::Routes(vec![]),
            IsisEvent::Routes(vec![]),
            IsisEvent::Routes(vec![]),
        ],
    ));
    // the socket is bound inside the spawned task
    for _ in 0..50 {
        if path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        isis_client::get_neighbors(&path).await.unwrap(),
        vec![neighbor()]
    );
    assert_eq!(
        isis_client::get_interfaces(&path).await.unwrap(),
        vec![circuit()]
    );
    assert_eq!(
        isis_client::get_segment_routing(&path).await.unwrap(),
        nos_proto::IsisSrSummary::default()
    );
    assert!(isis_client::get_neighbors(&path).await.is_err());
    assert!(isis_client::get_interfaces(&path).await.is_err());
    assert!(isis_client::get_segment_routing(&path).await.is_err());
    server.await.unwrap();
    assert!(isis_client::get_neighbors(&tmp.path().join("none.sock"))
        .await
        .is_err());
}
