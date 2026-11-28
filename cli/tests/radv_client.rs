use futures::{SinkExt, StreamExt};
use nos_cli::radv_client::{get_advertisements, get_statistics};
use nos_pki::testing::shared;
use nos_proto::{IpcCodec, RadvEvent, RadvLinkAdvertisement, RadvLinkStats, RadvRequest};
use tokio_util::codec::{FramedRead, FramedWrite};

fn sample() -> RadvLinkAdvertisement {
    RadvLinkAdvertisement {
        interface: "eth1".to_string(),
        profile: "lan".to_string(),
        max_interval: 200,
        last_ra_age_secs: Some(3),
        ..RadvLinkAdvertisement::default()
    }
}

#[tokio::test]
async fn get_advertisements_returns_neighbors_on_success() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("radv.sock");
    let listener = shared().identity("radvd", "").listen(&path).unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
        let (r, w) = tokio::io::split(stream);
        let mut reader = FramedRead::new(r, IpcCodec::<RadvRequest>::default());
        let mut writer = FramedWrite::new(w, IpcCodec::<RadvEvent>::default());
        let got = reader.next().await.unwrap().unwrap();
        assert!(matches!(got, RadvRequest::GetAdvertisements));
        writer
            .send(RadvEvent::Advertisements(vec![sample()]))
            .await
            .unwrap();
    });

    assert_eq!(get_advertisements(&path).await.unwrap(), vec![sample()]);
    server.await.unwrap();
}

#[tokio::test]
async fn get_advertisements_reports_a_connect_error_when_nothing_listens() {
    let tmp = tempfile::tempdir().unwrap();
    let err = get_advertisements(&tmp.path().join("missing.sock"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("could not connect to nos-radvd"));
}

#[tokio::test]
async fn get_statistics_returns_counters_and_rejects_a_wrong_reply() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("radv.sock");
    let listener = shared().identity("radvd", "").listen(&path).unwrap();
    let stats = RadvLinkStats {
        interface: "eth1".to_string(),
        ras_unsolicited: 4,
        ..RadvLinkStats::default()
    };

    let reply = stats.clone();
    let server = tokio::spawn(async move {
        for event in [
            RadvEvent::Statistics(vec![reply]),
            RadvEvent::Advertisements(Vec::new()),
        ] {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            let (r, w) = tokio::io::split(stream);
            let mut reader = FramedRead::new(r, IpcCodec::<RadvRequest>::default());
            let mut writer = FramedWrite::new(w, IpcCodec::<RadvEvent>::default());
            let got = reader.next().await.unwrap().unwrap();
            assert!(matches!(got, RadvRequest::GetStatistics));
            writer.send(event).await.unwrap();
        }
    });

    assert_eq!(get_statistics(&path).await.unwrap(), vec![stats]);
    assert!(get_statistics(&path)
        .await
        .unwrap_err()
        .to_string()
        .contains("unexpected reply"));
    server.await.unwrap();
}
