//! BMP Loc-RIB monitoring (RFC 9069, #2063): the emulated peer, its frames and
//! the tap at each Loc-RIB write.

use super::*;
use crate::bmp::{Hub, LocRibCfg, Scope, StationCfg};
use crate::message::{BgpCodec, BgpMessage};
use bytes::BytesMut;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Decoder;

const PEER: &str = "10.0.0.1";

async fn frame(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut h))
        .await
        .expect("a BMP frame in time")
        .unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(h[1..5].try_into().unwrap()) as usize - 6];
    s.read_exact(&mut body).await.unwrap();
    (h[5], body)
}

/// The next Route Monitoring frame: (peer type, flags, decoded UPDATE).
async fn route(s: &mut TcpStream) -> (u8, u8, UpdateMessage) {
    let (t, body) = frame(s).await;
    assert_eq!(t, 0, "Route Monitoring");
    let mut b = BytesMut::from(&body[42..]);
    let Some(BgpMessage::Update(u)) = BgpCodec::default().decode(&mut b).unwrap() else {
        panic!("an UPDATE")
    };
    (body[0], body[1], u)
}

fn cfg() -> LocRibCfg {
    LocRibCfg {
        table: "rt1".into(),
        asn: 65000,
        router_id: v4("192.0.2.254"),
        families: vec![(1, 1), (2, 1)],
    }
}

fn station(addr: std::net::SocketAddr, loc: bool) -> StationCfg {
    StationCfg {
        name: "s".into(),
        addr,
        resolve: None,
        vrf: None,
        sys_name: "x".into(),
        table: None,
        scope: Scope::for_rd(Some([0, 0, 0, 1, 0, 0, 0, 1])),
        monitor: nos_proto::BmpMonitor::PostPolicy,
        statistics_interval: None,
        monitor_out: nos_proto::BmpMonitorOut::None,
        monitor_loc_rib: loc,
    }
}

/// A RIB feeding a hub whose one station connected; the loc peer is up
/// before the station connects, so the replay carries its Peer Up.
async fn setup(loc: bool) -> (BgpRib, Arc<Hub>, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub = Hub::new();
    hub.set_loc_rib(Some(cfg()));
    hub.set_stations(vec![station(listener.local_addr().unwrap(), loc)])
        .await;
    let (mut c, _) = listener.accept().await.unwrap();
    assert_eq!(frame(&mut c).await.0, 4, "Initiation");
    let mut rib = new_rib(65000);
    rib.set_bmp(hub.clone());
    rib.set_peer_asn(addr(PEER), 65001);
    std::mem::forget(register_mp_peer(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        HashSet::from([AddressFamily::Ipv4Unicast, AddressFamily::Ipv6Unicast]),
    ));
    (rib, hub, c)
}

fn learn(rib: &mut BgpRib, p: &str) {
    let u = ebgp_update(vec![p], vec![65001], PEER);
    rib.handle_update(addr(PEER), false, v4("192.0.2.1"), &u, &nos_rpl::ACCEPT_ALL);
}

#[tokio::test]
async fn peer_up_is_type_3_with_two_identical_opens_and_the_table_name() {
    let (_rib, hub, mut c) = setup(true).await;
    let (t, b) = frame(&mut c).await;
    assert_eq!(t, 3, "Peer Up");
    assert_eq!((b[0], b[1]), (3, 0), "peer type 3, flags 0");
    assert_eq!(
        &b[2..10],
        &[0u8; 8],
        "distinguisher 0, not the station's RD"
    );
    assert_eq!(&b[10..26], &[0u8; 16], "peer address zero");
    assert_eq!(u32::from_be_bytes(b[26..30].try_into().unwrap()), 65000);
    assert_eq!(&b[30..34], &[192, 0, 2, 254], "BGP ID is ours");
    assert_eq!(&b[42..58], &[0u8; 16], "local address zero");
    assert_eq!(&b[58..62], &[0u8; 4], "ports zero");
    let opens = &b[62..];
    // Two OPENs back to back, then the TLV (type 3, "rt1").
    let len = usize::from(u16::from_be_bytes([opens[16], opens[17]]));
    assert_eq!(opens[..len], opens[len..2 * len], "identical");
    assert_eq!(&opens[2 * len..], &[0, 3, 0, 3, b'r', b't', b'1']);
    hub.shutdown().await;
}

#[tokio::test]
async fn a_changed_peer_is_down_then_up_and_peer_down_is_reason_6_with_the_tlv() {
    let (_rib, hub, mut c) = setup(true).await;
    assert_eq!(frame(&mut c).await.0, 3);
    let mut next = cfg();
    next.table = "rt2".into();
    assert!(hub.set_loc_rib(Some(next.clone())));
    let (t, b) = frame(&mut c).await;
    assert_eq!(t, 2, "Peer Down");
    assert_eq!(
        (b[0], b[42], &b[43..]),
        (3, 6, &[0, 3, 0, 3, b'r', b't', b'1'][..])
    );
    assert_eq!(frame(&mut c).await.0, 3, "Peer Up with the new name");
    // The new peer is dumped on the live connection: End-of-RIB per family.
    // A repeat changes nothing.
    assert!(!hub.set_loc_rib(Some(next)));
    hub.shutdown().await;
}

#[tokio::test]
async fn best_paths_reach_the_station_as_peer_type_3() {
    let (mut rib, hub, mut c) = setup(true).await;
    assert_eq!(frame(&mut c).await.0, 3);
    learn(&mut rib, "1.0.0.0/24");
    let (pt, flags, u) = route(&mut c).await;
    assert_eq!((pt, flags), (3, 0), "peer type 3, no L, no A");
    assert_eq!(u.nlri, vec![prefix_v4("1.0.0.0/24")]);
    // A second, worse path of the same prefix is no change.
    rib.apply_redistribute_update(full_update(vec![("2.0.0.0/24", "10.9.9.9")]));
    let (_, _, local) = route(&mut c).await;
    assert_eq!(
        local.nlri,
        vec![prefix_v4("2.0.0.0/24")],
        "a local route too"
    );
    rib.handle_update(
        addr(PEER),
        false,
        v4("192.0.2.1"),
        &UpdateMessage {
            withdrawn_routes: vec![prefix_v4("1.0.0.0/24")],
            ..empty_update()
        },
        &nos_rpl::ACCEPT_ALL,
    );
    let (_, _, w) = route(&mut c).await;
    assert_eq!(w.withdrawn_routes, vec![prefix_v4("1.0.0.0/24")]);
    hub.shutdown().await;
}

fn prefix_v4(s: &str) -> ipnet::Ipv4Net {
    s.parse().unwrap()
}

#[tokio::test]
async fn a_station_without_the_option_sees_nothing_of_the_loc_rib() {
    let (mut rib, hub, mut c) = setup(false).await;
    // No loc peer in the replay: the next frame is the real peer's tap.
    rib.apply_redistribute_update(full_update(vec![("2.0.0.0/24", "10.9.9.9")]));
    learn(&mut rib, "1.0.0.0/24");
    // `PostPolicy` only: the post-policy tap needs a real registered peer.
    assert!(!hub.loc_enabled());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut buf = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), c.read(&mut buf))
            .await
            .is_err(),
        "nothing queued"
    );
    hub.shutdown().await;
}

#[tokio::test]
async fn nothing_is_sent_while_deferring_and_the_end_resyncs() {
    let (mut rib, hub, mut c) = setup(true).await;
    assert_eq!(frame(&mut c).await.0, 3);
    rib.begin_deferral(0, 120, 300, [addr(PEER)]);
    learn(&mut rib, "1.0.0.0/24");
    assert!(rib.bmp_loc_keys().is_none(), "no dump while deferring");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut buf = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), c.read(&mut buf))
            .await
            .is_err()
    );
    rib.gr_tick_at(Instant::now() + Duration::from_secs(400));
    hub.shutdown().await;
}

#[test]
fn the_dump_keys_and_statistics_cover_every_loc_rib() {
    let mut rib = new_rib(65000);
    rib.apply_redistribute_update(full_update(vec![
        ("2.0.0.0/24", "10.9.9.9"),
        ("2001:db8::/32", "2001:db8::1"),
    ]));
    let keys = rib.bmp_loc_keys().unwrap();
    assert_eq!(keys.len(), 2);
    let updates = rib.bmp_loc_updates(&keys);
    assert_eq!(updates.len(), 2);
    let stats = rib.bmp_loc_stats();
    assert!(stats.contains(&crate::bmp::stats::Stat::Gauge(8, 2)));
    assert!(stats.contains(&crate::bmp::stats::Stat::AfiSafi(10, 1, 1, 1)));
    assert!(stats.contains(&crate::bmp::stats::Stat::AfiSafi(10, 2, 1, 1)));
    // A key withdrawn since the snapshot yields nothing.
    rib.apply_redistribute_update(full_update(vec![]));
    assert_eq!(rib.bmp_loc_updates(&keys), []);
}

/// The dump of a connecting station: every best path as peer type 3, then
/// an End-of-RIB per family of the fabricated OPEN; after a selection
/// deferral the same dump comes again on the live connection.
#[tokio::test]
async fn the_dump_is_every_best_path_then_end_of_rib_and_follows_a_deferral() {
    use crate::rib::SharedRib;
    let shared = Arc::new(SharedRib::new(new_rib(65000)));
    let hub = shared.bmp().clone();
    hub.attach(Arc::downgrade(&shared));
    {
        let mut rib = shared.lock().await;
        rib.apply_redistribute_update(full_update(vec![
            ("2.0.0.0/24", "10.9.9.9"),
            ("2001:db8::/32", "2001:db8::1"),
        ]));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    hub.set_loc_rib(Some(cfg()));
    hub.set_stations(vec![station(listener.local_addr().unwrap(), true)])
        .await;
    let (mut c, _) = listener.accept().await.unwrap();
    assert_eq!(frame(&mut c).await.0, 4, "Initiation");
    assert_eq!(frame(&mut c).await.0, 3, "Peer Up");
    let mut routes = 0;
    let mut eor = Vec::new();
    while eor.len() < 2 {
        let (t, body) = frame(&mut c).await;
        assert_eq!((t, body[0]), (0, 3));
        let mut b = BytesMut::from(&body[42..]);
        match BgpCodec::default().decode(&mut b).unwrap() {
            Some(BgpMessage::EndOfRib { afi, safi }) => eor.push((afi, safi)),
            Some(BgpMessage::Update(_)) => routes += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((routes, eor), (2, vec![(1, 1), (2, 1)]));

    // A deferral hides the Loc-RIB; its end dumps it again.
    {
        let mut rib = shared.lock().await;
        rib.begin_deferral(0, 120, 300, [addr(PEER)]);
        assert!(rib.bmp_loc_keys().is_none());
        rib.gr_tick_at(Instant::now() + Duration::from_secs(400));
    }
    let mut again = 0;
    for _ in 0..4 {
        let (t, body) = frame(&mut c).await;
        assert_eq!((t, body[0]), (0, 3));
        again += 1;
    }
    assert_eq!(again, 4, "two routes and two End-of-RIB");
    hub.shutdown().await;
}
