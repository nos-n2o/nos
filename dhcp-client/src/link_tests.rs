use super::*;
use crate::link_client::tests::link;
use nos_dhcp::v4::{self as wire4, Reply};
use nos_dhcp::MsgType;
use nos_proto::{DhcpClientLinkStatus, PortAggregateStatus, RibRequest};
use nos_test_support::{Fake, Fakes};
use tokio::net::UdpSocket;

/// A server on the loopback that answers every DISCOVER and REQUEST.
async fn server(sock: UdpSocket, kinds: tokio::sync::mpsc::UnboundedSender<MsgType>) {
    let reply = Reply {
        yiaddr: "10.0.0.50".parse().unwrap(),
        server_id: Some("10.0.0.1".parse().unwrap()),
        subnet_mask: Some("255.255.255.0".parse().unwrap()),
        routers: vec!["10.0.0.1".parse().unwrap()],
        lease_secs: Some(600),
        ..Reply::default()
    };
    let mut buf = [0; 1500];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await.unwrap();
        let (xid, mac, kind) = wire4::parse_request(&buf[..n]).unwrap();
        let _ = kinds.send(kind);
        let answer = match kind {
            MsgType::Discover => MsgType::Offer,
            MsgType::Request => MsgType::Ack,
            _ => continue,
        };
        let out = wire4::encode_reply(answer, xid, mac, &reply);
        sock.send_to(&out, from).await.unwrap();
    }
}

async fn until<T>(mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..400 {
        if let Some(t) = f() {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never");
}

/// A whole life over the loopback device: lease, link down and up again,
/// a static address that clashes, the end.
#[tokio::test]
async fn a_client_gets_confirms_and_declines_a_lease() {
    nos_pki::testing::shared().install("dhcpcd", "");
    let fakes = Fakes::start(&[Fake::Watchdog, Fake::Interfaced, Fake::Ribd("red".into())]);
    fakes.interfaced.as_ref().unwrap().set_port_aggregate(
        "up",
        PortAggregateStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: "up".into(),
            mode: nos_proto::PortAggregateMode::Xor,
            switching_profile: None,
            mtu: 1500,
            link_local_address: None,
            bond_name: None,
            err_disabled: false,
            steering: Vec::new(),
            speed_mbps: None,
            link: None,
            derived_esi: None,
            subinterfaces: vec![nos_proto::SubinterfaceStatus {
                tag: 0,
                addresses: Vec::new(),
                routing_table: None,
                mtu: 1500,
                link_local_address: None,
                link: None,
                shutdown: false,
                description: None,
                dhcp_leases: Vec::new(),
            }],
        },
    );
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wire = Wire {
        local: [0, 0],
        raw: false,
        all_v4: sock.local_addr().unwrap(),
        ..Wire::default()
    };
    let (kinds_tx, mut kinds) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(server(sock, kinds_tx));
    // The bond of the aggregate is the loopback device here.
    let bond = |up| nos_proto::LinkState {
        port_aggregate: Some("up".into()),
        ..link("lo", 1, up)
    };
    let mut links = Links::default();
    links.apply(InterfaceEvent::LinkSnapshot {
        observed: true,
        links: vec![bond(true)],
    });
    let (links_tx, links_rx) = watch::channel(links);
    let (taken, taken_rx) = watch::channel(Vec::new());
    let (stop, stop_rx) = watch::channel(None);
    let state = Shared::default();
    let cfg = LinkConfig {
        interface: "up".into(),
        aggregate: true,
        tag: 0,
        table: Some("red".into()),
        profile: DhcpClientProfile {
            name: "p".into(),
            ipv4: true,
            ..Default::default()
        },
    };
    let task = tokio::spawn(run(
        cfg,
        taken_rx,
        links_rx,
        state.clone(),
        fakes.watchdog_socket(),
        wire,
        stop_rx,
    ));
    let row = |ok: fn(&DhcpClientLinkStatus) -> bool| {
        let state = state.clone();
        move || state.snapshot().clients.into_iter().find(&ok)
    };
    let r = until(row(|r| r.state == DhcpClientState::Bound)).await;
    assert_eq!((r.interface.as_str(), r.binds), ("up", 1));
    assert_eq!(r.address.unwrap().to_string(), "10.0.0.50/24");
    let ribd = &fakes.ribd["red"];
    let device = until(|| {
        ribd.take_pushed().into_iter().find_map(|p| match p {
            RibRequest::PushDhcpRoutes { device, routes, .. } if !routes.is_empty() => Some(device),
            _ => None,
        })
    })
    .await;
    assert_eq!(device, "lo");
    // No carrier: the lease stays; with a carrier it is confirmed.
    let set = |up| {
        links_tx.send_modify(|l| {
            l.apply(InterfaceEvent::LinkChanged(bond(up)));
        });
    };
    set(false);
    let r = until(row(|r| r.state == DhcpClientState::NoLink)).await;
    assert!(r.address.is_some());
    set(true);
    let r = until(row(|r| r.renewals == 1)).await;
    assert_eq!(r.state, DhcpClientState::Bound);
    // The operator gives the router the same address.
    taken.send(vec!["10.0.0.50".parse().unwrap()]).unwrap();
    let r = until(row(|r| r.declines == 1)).await;
    assert_eq!((r.state, r.address), (DhcpClientState::Init, None));
    taken.send(Vec::new()).unwrap();
    set(false);
    until(row(|r| r.state == DhcpClientState::NoLink)).await;
    set(true);
    until(row(|r| r.binds == 2)).await;
    stop.send(Some(Stop {
        v4: true,
        v6: false,
    }))
    .unwrap();
    tokio::time::timeout(Duration::from_secs(8), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.snapshot().clients.len(), 0);
    // The RELEASE is unicast to a server that is not on the loopback: the e2e
    // phase sees it.
    let seen: Vec<MsgType> = std::iter::from_fn(|| kinds.try_recv().ok()).collect();
    assert_eq!(
        seen.iter().filter(|k| **k == MsgType::Decline).count(),
        1,
        "{seen:?}"
    );
}

#[tokio::test]
async fn a_task_that_waits_for_interfaced_still_stops() {
    let (_links_tx, links) = watch::channel(Links::default());
    let (_taken_tx, taken) = watch::channel(Vec::new());
    let (stop, stop_rx) = watch::channel(None);
    let cfg = LinkConfig {
        interface: "eth1".into(),
        aggregate: false,
        tag: 5,
        table: None,
        profile: DhcpClientProfile {
            ipv4: true,
            ipv6: true,
            ..Default::default()
        },
    };
    let state = Shared::default();
    let t = tokio::spawn(run(
        cfg,
        taken,
        links,
        state.clone(),
        "/nonexistent/w.sock".into(),
        Wire::default(),
        stop_rx,
    ));
    let rows = || Some(state.snapshot().clients.len()).filter(|n| *n == 2);
    until(rows).await;
    stop.send(Some(Stop::default())).unwrap();
    tokio::time::timeout(Duration::from_secs(5), t)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.snapshot().clients.len(), 0);
}
