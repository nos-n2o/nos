//! #1784/#1785: a MAC mobility entry lives exactly as long as a route for it
//! (RFC 7432 §15); a withdraw re-elects among the remaining routes.

use super::*;

const MAC: [u8; 6] = [0, 0, 0, 0, 0, 1];

fn nlri(rd_n: u8) -> EvpnNlri {
    EvpnNlri::MacIp {
        rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, rd_n],
        esi: [0; 10],
        tag: 0,
        mac: MAC,
        ip: None,
        labels: vec![10100],
    }
}

fn rib_with(n: u8) -> (BgpRib, Vec<mpsc::Receiver<OutboundUpdate>>) {
    let mut rib = new_rib(65000);
    let rxs = (1..=n)
        .map(|i| {
            register_mp_peer(
                &mut rib,
                addr(&format!("10.0.0.{i}")),
                false,
                addr("10.0.0.254"),
                HashSet::from([AddressFamily::Ipv4Unicast, AddressFamily::L2vpnEvpn]),
            )
        })
        .collect();
    (rib, rxs)
}

/// Peer `n` announces the MAC (next hop `192.0.2.<n>`), with sequence `seq`.
fn announce(rib: &mut BgpRib, n: u8, seq: Option<u32>) {
    let peer = format!("10.0.0.{n}");
    let mut u = evpn_reach(vec![nlri(n)], vec![65001]);
    if let Some(s) = seq {
        u.attributes
            .as_mut()
            .unwrap()
            .extended_communities
            .push(nos_proto::evpn_id::mac_mobility_ext(s, false));
    }
    u.mp_reach[0].next_hop = addr(&format!("192.0.2.{n}"));
    rib.handle_update(addr(&peer), false, v4(&peer), &u, &deny_all_policy());
}

fn withdraw(rib: &mut BgpRib, n: u8) {
    let peer = format!("10.0.0.{n}");
    let mut u = ebgp_update(vec![], vec![65001], "192.0.2.1");
    u.mp_unreach = vec![message::MpUnreachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi: message::AFI_L2VPN,
        safi: message::SAFI_EVPN,
        withdrawn: vec![],
        withdrawn_path_ids: vec![],
        evpn: vec![nlri(n)],
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
    }];
    rib.handle_update(addr(&peer), false, v4(&peer), &u, &deny_all_policy());
}

fn holders(rib: &BgpRib) -> Vec<IpAddr> {
    rib.evpn_push_snapshot()
        .values()
        .map(|r| r.next_hop)
        .collect()
}

#[test]
fn a_live_route_survives_the_sweep() {
    let (mut rib, _rx) = rib_with(1);
    announce(&mut rib, 1, Some(3));
    rib.mac_mobility_tick();
    assert_eq!(holders(&rib), [addr("192.0.2.1")]);
    withdraw(&mut rib, 1);
    rib.mac_mobility_tick();
    assert_eq!(holders(&rib), Vec::<IpAddr>::new());
}

#[test]
fn a_lower_sequence_announce_holds_after_the_holder_withdraws() {
    let (mut rib, _rx) = rib_with(2);
    announce(&mut rib, 1, Some(3));
    withdraw(&mut rib, 1);
    announce(&mut rib, 2, None);
    assert_eq!(holders(&rib), [addr("192.0.2.2")]);
}

#[test]
fn the_best_remaining_route_holds_after_a_withdraw_or_peer_down() {
    let (mut rib, _rx) = rib_with(3);
    announce(&mut rib, 1, Some(3));
    announce(&mut rib, 2, Some(0));
    announce(&mut rib, 3, Some(1));
    assert_eq!(holders(&rib), [addr("192.0.2.1")]);
    withdraw(&mut rib, 1);
    assert_eq!(holders(&rib), [addr("192.0.2.3")]);
    rib.peer_disconnected(addr("10.0.0.3"), Disconnect::Hard);
    assert_eq!(holders(&rib), [addr("192.0.2.2")]);
}

#[test]
fn a_local_route_is_announced_again_when_the_remote_winner_withdraws() {
    let (mut rib, mut rxs) = rib_with(1);
    let local = nos_proto::EvpnRoute {
        key: nos_proto::EvpnKey::Mac {
            rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 9],
            mac: MAC,
            tag: 0,
        },
        vni: 10100,
        next_hop: addr("192.0.2.9"),
        ext_communities: vec![0x0002_fde8_0000_2774],
        esi: [0; 10],
        l3_vni: None,
        mcast: None,
        flood_vtep: None,
    };
    rib.apply_evpn_local("bd1", nos_proto::EvpnUpdate::Add(local));
    let _ = recv_all(&mut rxs[0]);
    // A remote claim with a higher sequence beats ours: we withdraw.
    announce(&mut rib, 1, Some(5));
    assert!(recv_all(&mut rxs[0])
        .iter()
        .any(|u| matches!(u, OutboundUpdate::WithdrawEvpn(_))));
    // It goes away: our route holds again and is re-announced.
    withdraw(&mut rib, 1);
    assert!(recv_all(&mut rxs[0])
        .iter()
        .any(|u| matches!(u, OutboundUpdate::AnnounceEvpn(_))));
}

/// #1748: every PE advertises the anycast gateway MAC with the Default
/// Gateway community; that is neither a move nor a duplicate, and every
/// copy reaches the feeds (nos-fdbd decides what to do with them).
#[test]
fn default_gateway_routes_are_exempt_from_mobility() {
    let (mut rib, _rx) = rib_with(2);
    let announce_dg = |rib: &mut BgpRib, n: u8| {
        let peer = format!("10.0.0.{n}");
        let mut u = evpn_reach(vec![nlri(n)], vec![65001]);
        u.attributes
            .as_mut()
            .unwrap()
            .extended_communities
            .push(nos_proto::evpn_id::DEFAULT_GATEWAY);
        u.mp_reach[0].next_hop = addr(&format!("192.0.2.{n}"));
        rib.handle_update(addr(&peer), false, v4(&peer), &u, &deny_all_policy());
    };
    for _ in 0..10 {
        announce_dg(&mut rib, 1);
        announce_dg(&mut rib, 2);
        withdraw(&mut rib, 1);
    }
    announce_dg(&mut rib, 1);
    let mut h = holders(&rib);
    h.sort();
    assert_eq!(h, [addr("192.0.2.1"), addr("192.0.2.2")]);
    assert!(!rib
        .mac_mobility
        .holds(10100, 0, MAC, addr("192.0.2.1"), [0; 10]));
}
