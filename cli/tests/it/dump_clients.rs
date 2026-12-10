//! The one-shot clients of the neighbour, FDB and UDLD queries (#1737, #1738,
//! #1859) against a fake daemon that answers exactly one request.

use futures::{SinkExt, StreamExt};
use nos_cli::interface_client::{clear_fdb, clear_neighbours, get_fdb, get_neighbours};
use nos_cli::udld_client;
use nos_pki::testing::shared;
use nos_pki::Listener;
use nos_proto::{
    FdbTable, InterfaceEvent, InterfaceRequest, IpcCodec, NeighbourFamily, NeighbourTable,
    UdldEvent, UdldMode, UdldPortStatus, UdldRequest, UdldState,
};
use serde::{de::DeserializeOwned, Serialize};
use tokio_util::codec::{FramedRead, FramedWrite};

/// Accepts one connection, checks the request, sends `reply`.
async fn serve_once<Req, Ev>(listener: Listener, want: Req, reply: Ev)
where
    Req: DeserializeOwned + Serialize + std::fmt::Debug,
    Ev: DeserializeOwned + Serialize,
{
    let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<Req>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<Ev>::default());
    let got = reader.next().await.unwrap().unwrap();
    assert_eq!(format!("{got:?}"), format!("{want:?}"));
    writer.send(reply).await.unwrap();
}

fn table() -> FdbTable {
    FdbTable {
        domain: "bd1".into(),
        vni: 0,
        bridge: Some("br1".into()),
        vxlan: None,
        macs: Vec::new(),
        neighbours: Vec::new(),
        flood: Vec::new(),
        segments: Vec::new(),
        neigh_suppress: false,
        inner_vlans: Vec::new(),
        mcast_sync: Vec::new(),
        truncated: false,
    }
}

#[tokio::test]
async fn neighbours_round_trip_and_a_wrong_reply_is_an_error() {
    for (reply, ok) in [
        (
            InterfaceEvent::Neighbours(NeighbourTable {
                rows: Vec::new(),
                truncated: true,
            }),
            true,
        ),
        (InterfaceEvent::NotFound, false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("i.sock");
        let listener = shared().identity("interfaced", "").listen(&path).unwrap();
        let server = tokio::spawn(serve_once(
            listener,
            InterfaceRequest::GetNeighbours {
                family: NeighbourFamily::V6,
                routing_table: Some("rt1".into()),
                interface: None,
            },
            reply,
        ));
        let got = get_neighbours(&path, NeighbourFamily::V6, Some("rt1".into()), None).await;
        assert_eq!(got.map(|t| t.truncated).ok(), ok.then_some(true));
        server.await.unwrap();
    }
}

#[tokio::test]
async fn clear_neighbours_reports_the_count() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("i.sock");
    let listener = shared().identity("interfaced", "").listen(&path).unwrap();
    let addr: std::net::IpAddr = "10.0.0.2".parse().unwrap();
    let server = tokio::spawn(serve_once(
        listener,
        InterfaceRequest::ClearNeighbours {
            family: NeighbourFamily::V4,
            routing_table: None,
            interface: Some("eth0".into()),
            address: Some(addr),
        },
        InterfaceEvent::Cleared { count: 3 },
    ));
    let n = clear_neighbours(
        &path,
        NeighbourFamily::V4,
        None,
        Some("eth0".into()),
        Some(addr),
    )
    .await
    .unwrap();
    assert_eq!(n, 3);
    server.await.unwrap();
}

#[tokio::test]
async fn fdb_get_and_clear_distinguish_found_not_found_and_garbage() {
    for (reply, want) in [
        (InterfaceEvent::Fdb(table()), Some(true)),
        (InterfaceEvent::NotFound, Some(false)),
        (InterfaceEvent::Applied, None),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("i.sock");
        let listener = shared().identity("interfaced", "").listen(&path).unwrap();
        let server = tokio::spawn(serve_once(
            listener,
            InterfaceRequest::GetFdb {
                domain: "bd1".into(),
                mac: Some("02:00:00:00:00:01".into()),
            },
            reply,
        ));
        let got = get_fdb(&path, "bd1", Some("02:00:00:00:00:01")).await;
        assert_eq!(got.ok().map(|t| t.is_some()), want);
        server.await.unwrap();
    }
    for (reply, want) in [
        (InterfaceEvent::Cleared { count: 2 }, Some(Some(2))),
        (InterfaceEvent::NotFound, Some(None)),
        (InterfaceEvent::Applied, None),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("i.sock");
        let listener = shared().identity("interfaced", "").listen(&path).unwrap();
        let server = tokio::spawn(serve_once(
            listener,
            InterfaceRequest::ClearFdb {
                domain: "bd1".into(),
                mac: None,
                interface: Some("eth1".into()),
            },
            reply,
        ));
        let got = clear_fdb(&path, "bd1", None, Some("eth1".into())).await;
        assert_eq!(got.ok(), want);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn udld_ports_and_clear_round_trip() {
    let port = UdldPortStatus {
        interface: "eth1".into(),
        mode: UdldMode::Shutdown,
        state: UdldState::Unidirectional,
        neighbours: vec!["0200000000b2 eth2".into()],
        err_disabled: true,
    };
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("u.sock");
    let listener = shared().identity("udldd", "").listen(&path).unwrap();
    let server = tokio::spawn(serve_once(
        listener,
        UdldRequest::GetPorts,
        UdldEvent::Ports(vec![port.clone()]),
    ));
    assert_eq!(udld_client::get_ports(&path).await.unwrap(), [port]);
    server.await.unwrap();

    for (reply, want) in [
        (UdldEvent::Cleared(true), Some(true)),
        (UdldEvent::Cleared(false), Some(false)),
        (UdldEvent::Ports(Vec::new()), None),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("u.sock");
        let listener = shared().identity("udldd", "").listen(&path).unwrap();
        let server = tokio::spawn(serve_once(
            listener,
            UdldRequest::Clear {
                interface: "eth1".into(),
            },
            reply,
        ));
        assert_eq!(udld_client::clear(&path, "eth1".into()).await.ok(), want);
        server.await.unwrap();
    }
    // Nothing listens: a connect error naming the daemon.
    let err = udld_client::get_ports(std::path::Path::new("/nonexistent/udld.sock"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("could not connect to nos-udldd"));
}

#[tokio::test]
async fn mrouted_query_round_trip_and_errors() {
    use nos_cli::mrouted_client;
    use nos_proto::mroute::{MroutedEvent, MroutedRequest};
    for (reply, ok) in [
        (MroutedEvent::PimRp(Vec::new()), true),
        (MroutedEvent::Error("bad table".into()), false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("m.sock");
        let listener = shared().identity("mrouted", "").listen(&path).unwrap();
        let server = tokio::spawn(serve_once(listener, MroutedRequest::GetPimRp, reply));
        let got = mrouted_client::query(&path, MroutedRequest::GetPimRp).await;
        assert_eq!(got.is_ok(), ok);
        if let Err(e) = got {
            assert_eq!(e.to_string(), "nos-mrouted: bad table");
        }
        server.await.unwrap();
    }
    let err = mrouted_client::query(
        std::path::Path::new("/nonexistent/mrouted.sock"),
        MroutedRequest::GetMroutes,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("could not connect to nos-mrouted"));
}
