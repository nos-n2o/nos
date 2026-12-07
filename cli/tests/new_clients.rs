use futures::{SinkExt, StreamExt};
use nos_pki::testing::shared;
use nos_proto::{
    IpcCodec, NtpEvent, NtpRequest, NtpStatus, RelayEvent, RelayRequest, RelayStatus, ZtpEvent,
    ZtpRequest, ZtpStatus,
};
use tokio_util::codec::{FramedRead, FramedWrite};

#[tokio::test]
async fn ntp_status_round_trip_and_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ntp.sock");
    let listener = shared().identity("ntpd", "").listen(&path).unwrap();
    let want = NtpStatus {
        synchronized: true,
        clock_driver: "noop".into(),
        last_step: None,
        last_slew: None,
        panic: None,
        servers: vec![],
    };
    let sent = want.clone();
    let server = tokio::spawn(async move {
        // First connection: a real answer. Second: the server hangs up.
        let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
        let (r, w) = tokio::io::split(stream);
        let mut reader = FramedRead::new(r, IpcCodec::<NtpRequest>::default());
        let mut writer = FramedWrite::new(w, IpcCodec::<NtpEvent>::default());
        assert!(matches!(
            reader.next().await.unwrap().unwrap(),
            NtpRequest::Status
        ));
        writer.send(NtpEvent::Status(sent)).await.unwrap();
        let _ = listener.accept().await.unwrap().handshake().await.unwrap();
    });
    assert_eq!(nos_cli::ntp_client::get_status(&path).await.unwrap(), want);
    let e = nos_cli::ntp_client::get_status(&path).await.unwrap_err();
    assert!(
        e.to_string().contains("closed") || e.to_string().contains("i/o"),
        "{e}"
    );
    server.abort();
    let e = nos_cli::ntp_client::get_status(&tmp.path().join("missing.sock"))
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("could not connect to nos-ntpd"),
        "{e}"
    );
    let _ = (tmp,);
}

#[tokio::test]
async fn relay_status_round_trip_and_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("relay.sock");
    let listener = shared().identity("relayd", "").listen(&path).unwrap();
    let want = RelayStatus::default();
    let sent = want.clone();
    let server = tokio::spawn(async move {
        // First connection: a real answer. Second: the server hangs up.
        let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
        let (r, w) = tokio::io::split(stream);
        let mut reader = FramedRead::new(r, IpcCodec::<RelayRequest>::default());
        let mut writer = FramedWrite::new(w, IpcCodec::<RelayEvent>::default());
        assert!(matches!(
            reader.next().await.unwrap().unwrap(),
            RelayRequest::Status
        ));
        writer.send(RelayEvent::Status(sent)).await.unwrap();
        let _ = listener.accept().await.unwrap().handshake().await.unwrap();
    });
    assert_eq!(
        nos_cli::relay_client::get_status(&path).await.unwrap(),
        want
    );
    let e = nos_cli::relay_client::get_status(&path).await.unwrap_err();
    assert!(
        e.to_string().contains("closed") || e.to_string().contains("i/o"),
        "{e}"
    );
    server.abort();
    let e = nos_cli::relay_client::get_status(&tmp.path().join("missing.sock"))
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("could not connect to nos-relayd"),
        "{e}"
    );
    let _ = (tmp,);
}

#[tokio::test]
async fn ztp_status_round_trip_and_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ztp.sock");
    let listener = shared().identity("ztpd", "").listen(&path).unwrap();
    let want = ZtpStatus {
        state: nos_proto::ZtpState::Idle,
        interface: None,
        url: None,
        last_error: None,
        attempts: 0,
        applied_at: None,
    };
    let sent = want.clone();
    let server = tokio::spawn(async move {
        // First connection: a real answer. Second: the server hangs up.
        let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
        let (r, w) = tokio::io::split(stream);
        let mut reader = FramedRead::new(r, IpcCodec::<ZtpRequest>::default());
        let mut writer = FramedWrite::new(w, IpcCodec::<ZtpEvent>::default());
        assert!(matches!(
            reader.next().await.unwrap().unwrap(),
            ZtpRequest::Status
        ));
        writer.send(ZtpEvent::Status(sent)).await.unwrap();
        let _ = listener.accept().await.unwrap().handshake().await.unwrap();
    });
    assert_eq!(nos_cli::ztp_client::get_status(&path).await.unwrap(), want);
    let e = nos_cli::ztp_client::get_status(&path).await.unwrap_err();
    assert!(
        e.to_string().contains("closed") || e.to_string().contains("i/o"),
        "{e}"
    );
    server.abort();
    let e = nos_cli::ztp_client::get_status(&tmp.path().join("missing.sock"))
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("could not connect to nos-ztpd"),
        "{e}"
    );
    let _ = (tmp,);
}

#[tokio::test]
async fn probe_start_reports_a_missing_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let spec = nos_proto::ProbeSpec {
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
    };
    let e = nos_cli::probe_client::start(&tmp.path().join("missing.sock"), spec)
        .await
        .err()
        .expect("must fail");
    assert!(
        e.to_string().contains("could not connect to nos-probed"),
        "{e}"
    );
}
