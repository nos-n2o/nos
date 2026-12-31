//! #2057: the EVPN Loc-RIB, RFC 4456 reflection of EVPN routes and the
//! `evpn-export-policy`.

use super::*;

const RD1: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1];
const RD2: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 2];

fn mac_nlri(rd: [u8; 8], mac_last: u8) -> EvpnNlri {
    EvpnNlri::MacIp {
        rd,
        esi: [0; 10],
        tag: 0,
        mac: [0xaa, 0, 0, 0, 0, mac_last],
        ip: None,
        labels: vec![10_100],
    }
}

fn imet(rd: [u8; 8], origin: &str) -> EvpnNlri {
    EvpnNlri::InclusiveMulticast {
        rd,
        tag: 0,
        origin: addr(origin),
    }
}

fn evpn_afs() -> HashSet<AddressFamily> {
    HashSet::from([AddressFamily::Ipv4Unicast, AddressFamily::L2vpnEvpn])
}

/// A reflector 1.1.1.1 / cluster 9.9.9.9.
fn reflector() -> BgpRib {
    new_rib_with_identity(65000, v4("1.1.1.1"), v4("9.9.9.9"))
}

fn peer(
    rib: &mut BgpRib,
    n: u8,
    ibgp: bool,
    client: bool,
) -> (IpAddr, mpsc::Receiver<OutboundUpdate>) {
    let a = addr(&format!("10.0.0.{n}"));
    let (tx, rx) = test_channel();
    rib.peer_established(
        a,
        ibgp,
        Some(addr("10.0.0.254")),
        evpn_afs(),
        true,
        None,
        client,
        false,
        HashSet::new(),
        accept_all_policy(),
        tx,
    );
    (a, rx)
}

/// Peer `from` announces `nlris` with next hop `vtep`.
fn send(rib: &mut BgpRib, from: IpAddr, nlris: Vec<EvpnNlri>, vtep: &str, ecs: &[u64]) {
    let ibgp = rib.peer_outboxes[&from].is_ibgp;
    let mut u = evpn_reach(nlris, if ibgp { vec![] } else { vec![65001] });
    u.mp_reach[0].next_hop = addr(vtep);
    u.attributes
        .as_mut()
        .unwrap()
        .extended_communities
        .extend(ecs);
    rib.handle_update(from, ibgp, v4(&from.to_string()), &u, &deny_all_policy());
}

fn unsend(rib: &mut BgpRib, from: IpAddr, nlris: Vec<EvpnNlri>) {
    let ibgp = rib.peer_outboxes[&from].is_ibgp;
    let mut u = ebgp_update(vec![], vec![], "192.0.2.1");
    u.mp_unreach = vec![message::MpUnreachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi: message::AFI_L2VPN,
        safi: message::SAFI_EVPN,
        withdrawn: vec![],
        withdrawn_path_ids: vec![],
        evpn: nlris,
        flowspec: vec![],
        flowspec_vpn: vec![],
        vpn: vec![],
        rtc: vec![],
    }];
    rib.handle_update(from, ibgp, v4(&from.to_string()), &u, &deny_all_policy());
}

fn announces(rx: &mut mpsc::Receiver<OutboundUpdate>) -> Vec<AdvertisedEvpn> {
    recv_all(rx)
        .into_iter()
        .filter_map(|u| match u {
            OutboundUpdate::AnnounceEvpn(a) => Some(a),
            _ => None,
        })
        .collect()
}

fn withdraws(updates: &[OutboundUpdate]) -> usize {
    updates
        .iter()
        .filter(|u| matches!(u, OutboundUpdate::WithdrawEvpn(_)))
        .count()
}

/// RFC 4456 section 6: from a client to everyone, from a non-client to
/// clients only, never back to the source; eBGP only under a policy. The
/// next hop and the extended communities are untouched, the reflection
/// attributes are set.
#[test]
fn a_reflector_passes_routes_by_the_rfc_4456_matrix() {
    let mut rib = reflector();
    let (c1, mut c1rx) = peer(&mut rib, 1, true, true);
    let (c2, mut c2rx) = peer(&mut rib, 2, true, true);
    let (n1, mut n1rx) = peer(&mut rib, 3, true, false);
    let (e1, mut e1rx) = peer(&mut rib, 4, false, false);
    let rt = 0x0002_fde8_0000_2710;
    send(&mut rib, c1, vec![mac_nlri(RD1, 1)], "192.0.2.11", &[]);
    assert_eq!(announces(&mut c1rx).len(), 0);
    for rx in [&mut c2rx, &mut n1rx] {
        let [a] = announces(rx).try_into().unwrap();
        assert_eq!(a.next_hop, addr("192.0.2.11"));
        assert_eq!(a.extended_communities, vec![rt]);
        assert_eq!(a.extra.originator_id, Some(v4("10.0.0.1")));
        assert_eq!(a.extra.cluster_list, vec![v4("9.9.9.9")]);
    }
    assert_eq!(announces(&mut e1rx).len(), 0);
    // From a non-client: clients only.
    send(&mut rib, n1, vec![mac_nlri(RD2, 2)], "192.0.2.12", &[]);
    assert_eq!(announces(&mut c1rx).len(), 1);
    assert_eq!(announces(&mut c2rx).len(), 1);
    assert_eq!(announces(&mut n1rx).len(), 0);
    assert_eq!(announces(&mut e1rx).len(), 0);
    let _ = (c2, e1);
}

/// RFC 4456 section 8: a route already through this cluster, or ours, dies.
#[test]
fn a_looping_reflected_route_is_dropped() {
    let mut rib = reflector();
    let (c1, _c1rx) = peer(&mut rib, 1, true, true);
    let (_c2, mut c2rx) = peer(&mut rib, 2, true, true);
    for (cluster, originator) in [(vec![v4("9.9.9.9")], None), (vec![], Some(v4("1.1.1.1")))] {
        let mut u = evpn_reach(vec![mac_nlri(RD1, 1)], vec![]);
        let a = u.attributes.as_mut().unwrap();
        a.cluster_list = cluster;
        a.originator_id = originator;
        rib.handle_update(c1, true, v4("10.0.0.1"), &u, &deny_all_policy());
    }
    assert_eq!(announces(&mut c2rx).len(), 0);
    assert_eq!(rib.evpn_loc_len(), 0);
}

/// Two PEs with two RDs are two keys: both go out. The same key from two
/// peers is one route: the other copy takes over on a withdrawal with no
/// withdrawal on the wire.
#[test]
fn different_rds_are_both_sent_and_one_key_is_one_route() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (c2, _r2) = peer(&mut rib, 2, true, true);
    let (_c3, mut rx3) = peer(&mut rib, 3, true, true);
    send(&mut rib, c1, vec![mac_nlri(RD1, 1)], "192.0.2.11", &[]);
    send(&mut rib, c2, vec![mac_nlri(RD2, 1)], "192.0.2.12", &[]);
    assert_eq!(announces(&mut rx3).len(), 2);
    // The same key (RD1) from c2 as well: no second announcement of a
    // route the peer already has with the same attributes... the winner
    // stays c1's (lowest peer on the final tie), so nothing is sent.
    send(&mut rib, c2, vec![mac_nlri(RD1, 1)], "192.0.2.11", &[]);
    assert_eq!(recv_all(&mut rx3).len(), 0);
    unsend(&mut rib, c1, vec![mac_nlri(RD1, 1)]);
    let got = recv_all(&mut rx3);
    assert_eq!(withdraws(&got), 0, "{got:?}");
    assert!(got
        .iter()
        .all(|u| matches!(u, OutboundUpdate::AnnounceEvpn(a) if a.next_hop == addr("192.0.2.11"))));
    unsend(&mut rib, c2, vec![mac_nlri(RD1, 1)]);
    assert_eq!(withdraws(&recv_all(&mut rx3)), 1);
}

/// One RD shared by two PEs: the higher MAC Mobility sequence wins, a
/// static MAC wins over any sequence, both before `LOCAL_PREF`.
#[test]
fn a_shared_rd_is_decided_by_static_then_sequence() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (c2, _r2) = peer(&mut rib, 2, true, true);
    let (_c3, mut rx3) = peer(&mut rib, 3, true, true);
    let seq = |s, sticky| nos_proto::evpn_id::mac_mobility_ext(s, sticky);
    send(
        &mut rib,
        c1,
        vec![mac_nlri(RD1, 1)],
        "192.0.2.11",
        &[seq(1, false)],
    );
    send(
        &mut rib,
        c2,
        vec![mac_nlri(RD1, 1)],
        "192.0.2.12",
        &[seq(2, false)],
    );
    let last = announces(&mut rx3).pop().unwrap();
    assert_eq!(last.next_hop, addr("192.0.2.12"));
    send(
        &mut rib,
        c1,
        vec![mac_nlri(RD1, 1)],
        "192.0.2.11",
        &[seq(1, true)],
    );
    let last = announces(&mut rx3).pop().unwrap();
    assert_eq!(last.next_hop, addr("192.0.2.11"));
}

/// A local withdrawal reselects first: a key another peer still provides is
/// not withdrawn.
#[test]
fn a_local_withdrawal_leaves_a_key_a_peer_still_provides() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (_c2, mut rx2) = peer(&mut rib, 2, true, true);
    let local = nos_proto::EvpnRoute {
        key: nos_proto::EvpnKey::Imet {
            rd: RD1,
            tag: 0,
            origin: addr("192.0.2.9"),
        },
        vni: 10_100,
        next_hop: addr("192.0.2.9"),
        ext_communities: vec![],
        esi: [0; 10],
        l3_vni: None,
        mcast: None,
        flood_vtep: None,
    };
    rib.apply_evpn_local("bd1", nos_proto::EvpnUpdate::Add(local.clone()));
    send(&mut rib, c1, vec![imet(RD1, "192.0.2.9")], "192.0.2.9", &[]);
    let _ = recv_all(&mut rx2);
    rib.apply_evpn_local("bd1", nos_proto::EvpnUpdate::Remove(local.key));
    let got = recv_all(&mut rx2);
    assert_eq!(withdraws(&got), 0, "{got:?}");
}

/// RFC 9251 section 9.5 binds a PE that imports the ES-Import RT, not a
/// reflector: a Type 7 without an EVI-RT is held and reflected, and never
/// reaches the feed.
#[test]
fn a_type_7_without_an_evi_rt_is_reflected_but_not_fed() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (_c2, mut rx2) = peer(&mut rib, 2, true, true);
    let t7 = EvpnNlri::McastMembershipSync {
        rd: RD1,
        esi: [7; 10],
        tag: 0,
        grp: crate::evpn::McastGroup {
            source: None,
            group: addr("232.1.1.1"),
            origin: addr("192.0.2.9"),
        },
        flags: 0x04,
    };
    send(&mut rib, c1, vec![t7], "192.0.2.9", &[]);
    assert_eq!(announces(&mut rx2).len(), 1);
    assert!(rib.evpn_push_snapshot().is_empty());
}

/// Types 9 and 11 (RFC 9572) pass as opaque; any other unknown type does
/// not (RFC 7606 section 5.4).
#[test]
fn unknown_route_types_are_reflected_only_for_9_and_11() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (_c2, mut rx2) = peer(&mut rib, 2, true, true);
    let unk = |t| EvpnNlri::Unknown {
        route_type: t,
        body: vec![1, 2, 3],
    };
    send(
        &mut rib,
        c1,
        vec![unk(9), unk(11), unk(12)],
        "192.0.2.9",
        &[],
    );
    let types: Vec<u8> = announces(&mut rx2)
        .iter()
        .map(|a| a.nlri.route_type())
        .collect();
    assert_eq!(types.len(), 2);
    assert!(types.contains(&9) && types.contains(&11));
}

/// An eBGP spine: without a policy it passes nothing on; with one it passes
/// the route with the VTEP as next hop and its own AS in the path.
#[test]
fn an_ebgp_peer_gets_received_routes_only_under_a_policy() {
    let mut rib = reflector();
    let (e1, _r1) = peer(&mut rib, 1, false, false);
    let (e2, mut rx2) = peer(&mut rib, 2, false, false);
    send(&mut rib, e1, vec![mac_nlri(RD1, 1)], "192.0.2.11", &[]);
    assert_eq!(announces(&mut rx2).len(), 0);
    // Applied in place, without a session reset.
    rib.reexport_peer(e2, accept_all_policy(), None, Some(accept_all_policy()));
    let [a] = announces(&mut rx2).try_into().unwrap();
    assert_eq!(a.next_hop, addr("192.0.2.11"));
    assert_eq!(a.as_path, crate::as_path::AsPath::from(vec![65000, 65001]));
    // A rejecting policy withdraws it, an accepting one brings it back.
    rib.reexport_peer(e2, accept_all_policy(), None, Some(deny_all_policy()));
    assert_eq!(withdraws(&recv_all(&mut rx2)), 1);
    rib.reexport_peer(e2, accept_all_policy(), None, Some(accept_all_policy()));
    assert_eq!(announces(&mut rx2).len(), 1);
    // Type 4 bypasses the policy.
    rib.reexport_peer(e2, accept_all_policy(), None, Some(deny_all_policy()));
    let _ = recv_all(&mut rx2);
    let t4 = EvpnNlri::EthernetSegment {
        rd: RD1,
        esi: [7; 10],
        origin: addr("192.0.2.11"),
    };
    send(&mut rib, e1, vec![t4], "192.0.2.11", &[]);
    assert_eq!(announces(&mut rx2).len(), 1);
}

/// The cost of a change: one route change selects one key, however many
/// keys the table holds.
#[test]
fn one_route_change_selects_one_key() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (_c2, _r2) = peer(&mut rib, 2, true, true);
    let nlris: Vec<_> = (0..10_000u32)
        .map(|i| EvpnNlri::MacIp {
            rd: RD1,
            esi: [0; 10],
            tag: 0,
            mac: [
                0xaa,
                0,
                i.to_be_bytes()[1],
                i.to_be_bytes()[2],
                i.to_be_bytes()[3],
                0,
            ],
            ip: None,
            labels: vec![10_100],
        })
        .collect();
    for chunk in nlris.chunks(500) {
        send(&mut rib, c1, chunk.to_vec(), "192.0.2.11", &[]);
    }
    assert_eq!(rib.evpn_loc_len(), 10_000);
    let before = rib.evpn_selects();
    send(&mut rib, c1, vec![nlris[77].clone()], "192.0.2.12", &[]);
    assert_eq!(rib.evpn_selects() - before, 1);
    let before = rib.evpn_selects();
    unsend(&mut rib, c1, vec![nlris[78].clone()]);
    assert_eq!(rib.evpn_selects() - before, 1);
}

/// A late older copy of one PE's MAC from a second reflector (same VTEP,
/// zero ESI) must not set the sequence back: another PE's claim of
/// sequence 4 loses to the sequence 5 the first reflector delivered.
#[test]
fn a_late_older_copy_from_a_second_reflector_does_not_set_the_sequence_back() {
    let mut rib = new_rib(65000);
    let mut rx = Vec::new();
    for n in 1..=2 {
        rx.push(register_mp_peer(
            &mut rib,
            addr(&format!("10.0.0.{n}")),
            false,
            addr("10.0.0.254"),
            evpn_afs(),
        ));
    }
    let (r1, r2) = (addr("10.0.0.1"), addr("10.0.0.2"));
    let seq = |s| nos_proto::evpn_id::mac_mobility_ext(s, false);
    let x = mac_nlri(RD1, 1);
    let y = mac_nlri(RD2, 1);
    send(&mut rib, r1, vec![x.clone()], "192.0.2.1", &[seq(5)]);
    send(&mut rib, r1, vec![y.clone()], "192.0.2.2", &[seq(4)]);
    // The second reflector is late: it still has X at sequence 3.
    send(&mut rib, r2, vec![x], "192.0.2.1", &[seq(3)]);
    send(&mut rib, r2, vec![y], "192.0.2.2", &[seq(4)]);
    let snap = rib.evpn_push_snapshot();
    assert_eq!(snap.len(), 1, "{snap:?}");
    assert!(snap.values().all(|r| r.next_hop == addr("192.0.2.1")));
}

/// RFC 4724: a stale copy stays a candidate, so a client sees no withdrawal
/// while its source restarts; End-of-RIB purges what was not re-announced.
#[test]
fn a_stale_copy_stays_reflected_until_end_of_rib() {
    let mut rib = reflector();
    let c1 = addr("10.0.0.1");
    rib.set_peer_gr(c1, Some(gr(true, &[(AddressFamily::L2vpnEvpn, true)])));
    let _ = peer(&mut rib, 1, true, true);
    let (_c2, mut rx2) = peer(&mut rib, 2, true, true);
    send(
        &mut rib,
        c1,
        vec![mac_nlri(RD1, 1), mac_nlri(RD1, 2)],
        "192.0.2.11",
        &[],
    );
    assert_eq!(announces(&mut rx2).len(), 2);
    rib.peer_disconnected(c1, Disconnect::Transport);
    assert_eq!(recv_all(&mut rx2), []);
    assert_eq!(rib.evpn_loc_len(), 2);
    let _ = peer(&mut rib, 1, true, true);
    send(&mut rib, c1, vec![mac_nlri(RD1, 1)], "192.0.2.11", &[]);
    rib.end_of_rib(c1, AddressFamily::L2vpnEvpn);
    let got = recv_all(&mut rx2);
    assert_eq!(withdraws(&got), 1, "{got:?}");
    assert_eq!(rib.evpn_loc_len(), 1);
}

/// What `nos-fdbd` is given is the Adj-RIB-In's multihoming view, not the
/// Loc-RIB's: every PE's Type 1 and Type 4, one Type 2 per segment. (Run
/// unchanged against the commit before #2057 to prove the feed did not move.)
#[test]
fn the_feed_of_a_multihomed_set_is_every_pes_type_1_and_4_and_one_type_2() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (c2, _r2) = peer(&mut rib, 2, true, true);
    let esi = [7; 10];
    for (from, n, rd, vtep) in [(c1, 1u8, RD1, "192.0.2.11"), (c2, 2, RD2, "192.0.2.12")] {
        let ecs = [0x0002_fde8_0000_2710];
        send(
            &mut rib,
            from,
            vec![
                EvpnNlri::EthernetSegment {
                    rd,
                    esi,
                    origin: addr(vtep),
                },
                EvpnNlri::EthernetAd {
                    rd,
                    esi,
                    tag: nos_proto::fdb::AD_TAG_ES,
                    label: 0,
                },
                EvpnNlri::MacIp {
                    rd,
                    esi,
                    tag: 0,
                    mac: [0xaa, 0, 0, 0, 0, 9],
                    ip: None,
                    labels: vec![10_100],
                },
            ],
            vtep,
            &ecs,
        );
        let _ = n;
    }
    let snap = rib.evpn_push_snapshot();
    let mut kinds: Vec<&str> = snap
        .keys()
        .map(|k| match k {
            nos_proto::EvpnKey::EthernetSegment { .. } => "t4",
            nos_proto::EvpnKey::EthernetAd { .. } => "t1",
            nos_proto::EvpnKey::Mac { .. } => "t2",
            _ => "other",
        })
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, ["t1", "t1", "t2", "t4", "t4"], "{snap:?}");
    let t2 = snap
        .iter()
        .find(|(k, _)| matches!(k, nos_proto::EvpnKey::Mac { .. }))
        .unwrap();
    assert_eq!(t2.1.next_hop, addr("192.0.2.11"), "lowest VTEP");
}

/// Defect 2 of #2057: a received iBGP `LOCAL_PREF` ranks the copies of a
/// Type 5 (it was stored as 100 before).
#[test]
fn a_received_ibgp_local_pref_ranks_type_5_copies() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (c2, _r2) = peer(&mut rib, 2, true, true);
    let t5 = |rd| EvpnNlri::IpPrefix {
        rd,
        esi: [0; 10],
        tag: 0,
        prefix: prefix("10.9.0.0/24"),
        gateway: addr("0.0.0.0"),
        label: 5000,
    };
    for (from, rd, vtep, pref) in [(c1, RD1, "192.0.2.11", 100), (c2, RD2, "192.0.2.12", 200)] {
        let mut u = evpn_reach(vec![t5(rd)], vec![]);
        u.mp_reach[0].next_hop = addr(vtep);
        u.attributes.as_mut().unwrap().local_pref = Some(pref);
        rib.handle_update(from, true, v4("10.0.0.9"), &u, &deny_all_policy());
    }
    let snap = rib.evpn_push_snapshot();
    assert_eq!(snap.len(), 1, "{snap:?}");
    assert!(snap.values().all(|r| r.next_hop == addr("192.0.2.12")));
}

/// Every attribute but `ORIGINATOR_ID` and `CLUSTER_LIST` reaches the client
/// as received, through the codec: a PMSI with flags and another tunnel
/// type, large communities, an unknown transitive attribute, `MED`.
#[test]
fn a_reflected_route_keeps_every_attribute() {
    let mut rib = reflector();
    let (c1, _r1) = peer(&mut rib, 1, true, true);
    let (_c2, mut rx2) = peer(&mut rib, 2, true, true);
    let mut u = evpn_reach(vec![imet(RD1, "192.0.2.9")], vec![]);
    let a = u.attributes.as_mut().unwrap();
    a.local_pref = Some(150);
    a.med = Some(7);
    a.large_communities = vec![(65000, 1, 2)];
    a.communities = vec![0xFDE9_0064];
    // Flags 0x01 (leaf information required), tunnel type 2 (mLDP).
    a.pmsi_raw = Some(bytes::Bytes::from_static(&[1, 2, 0, 0, 0, 9, 9, 9, 9]));
    a.unknown = std::sync::Arc::from([message::RawAttribute {
        flags: 0xC0,
        attr_type: 99,
        value: bytes::Bytes::from_static(&[1, 2, 3]),
    }]);
    u.mp_reach[0].next_hop = addr("192.0.2.9");
    rib.handle_update(c1, true, v4("10.0.0.1"), &u, &deny_all_policy());
    let [adv] = announces(&mut rx2).try_into().unwrap();
    assert_eq!(adv.local_pref, Some(150));
    assert_eq!(adv.extra.med, Some(7));
    assert_eq!(adv.extra.large_communities, vec![(65000, 1, 2)]);
    assert_eq!(adv.communities, vec![0xFDE9_0064]);
    assert_eq!(adv.extra.unknown.len(), 1);
    assert_eq!(
        adv.extra.pmsi_raw.as_deref(),
        Some(&[1u8, 2, 0, 0, 0, 9, 9, 9, 9][..])
    );
    // And on the wire.
    let msg = crate::fsm::outbound_update_to_message(OutboundUpdate::AnnounceEvpn(adv));
    let message::BgpMessage::Update(m) = msg else {
        panic!("not an UPDATE")
    };
    let a = m.attributes.unwrap();
    assert_eq!(a.originator_id, Some(v4("10.0.0.1")));
    assert_eq!(a.cluster_list, vec![v4("9.9.9.9")]);
    assert_eq!(
        a.pmsi_raw.as_deref(),
        Some(&[1u8, 2, 0, 0, 0, 9, 9, 9, 9][..])
    );
}

/// The memory of one stored EVPN route (#2057): `cargo test ... -- --ignored
/// --nocapture evpn_route_size`. `Old` mirrors the struct before this change.
#[test]
#[ignore = "a measurement, run by hand"]
fn evpn_route_size() {
    #[allow(dead_code)]
    struct Old {
        nlri: EvpnNlri,
        next_hop: IpAddr,
        pmsi: Option<message::Pmsi>,
        extended_communities: Vec<u64>,
        communities: Vec<u32>,
        local_pref: u32,
    }
    let (old, new) = (std::mem::size_of::<Old>(), std::mem::size_of::<EvpnRoute>());
    // Per route on the heap, both: the Type-2 label list (4 bytes) and one
    // Route Target (8 bytes); the new struct adds `RibRoute`'s `Arc`s, shared
    // by every route of one UPDATE, and empty `Vec`s (no allocation).
    println!(
        "EvpnRoute inline: old {old} B, new {new} B (+{} B)",
        new - old
    );
}
