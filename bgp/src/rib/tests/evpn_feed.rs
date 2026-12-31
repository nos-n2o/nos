//! The EVPN push feeds (#1892): the change sets and drains against the
//! full snapshot, and the timing of one full snapshot.

use super::*;
use crate::rib::{Changes, EvpnGroup};

type Mirror = HashMap<EvpnGroup, HashMap<nos_proto::EvpnKey, nos_proto::EvpnRoute>>;

/// One drain of the feed into `m`, as `fdb_push_client` mirrors it;
/// returns the number of groups drained, `None` with no consumer.
fn sync(rib: &mut BgpRib, to_tables: bool, m: &mut Mirror) -> Option<usize> {
    let Some((_, d)) = rib.evpn_feed_drain(to_tables) else {
        m.clear();
        return None;
    };
    if d.all {
        m.clear();
    }
    let n = d.entries.len();
    for (g, routes) in d.entries {
        if routes.is_empty() {
            m.remove(&g);
        } else {
            m.insert(g, routes);
        }
    }
    Some(n)
}

/// Both feeds drained and equal to the filtered full snapshot.
fn check(rib: &mut BgpRib, m: &mut [Mirror; 2], step: &str) {
    for (to_tables, m) in [false, true].into_iter().zip(m.iter_mut()) {
        sync(rib, to_tables, m);
        let mut want = rib.evpn_push_snapshot();
        want.retain(|_, r| evpn_feeds(r, to_tables));
        if rib.deferring() {
            want.clear();
        }
        let got: HashMap<_, _> = m
            .values()
            .flatten()
            .map(|(k, r)| (k.clone(), r.clone()))
            .collect();
        assert_eq!(got, want, "{step}, to_tables={to_tables}");
    }
}

fn mac(esi: u8, label: u32) -> EvpnNlri {
    EvpnNlri::MacIp {
        rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, esi],
        esi: [esi; 10],
        tag: 0,
        mac: [0xaa, 0, 0, 0, 0, 1],
        ip: None,
        labels: vec![label],
    }
}

/// Peer `10.0.0.<n>` announces `nlris` with next hop `192.0.2.<hop>` and
/// MAC mobility sequence `seq`.
fn announce(rib: &mut BgpRib, n: u8, hop: u8, nlris: Vec<EvpnNlri>, seq: u32) {
    let peer = addr(&format!("10.0.0.{n}"));
    let mut u = evpn_reach(nlris, vec![65001]);
    u.attributes
        .as_mut()
        .unwrap()
        .extended_communities
        .push(nos_proto::evpn_id::mac_mobility_ext(seq, false));
    u.mp_reach[0].next_hop = addr(&format!("192.0.2.{hop}"));
    rib.handle_update(
        peer,
        false,
        v4(&format!("10.0.0.{n}")),
        &u,
        &deny_all_policy(),
    );
}

fn withdraw(rib: &mut BgpRib, n: u8, nlris: Vec<EvpnNlri>) {
    let mut w = empty_update();
    w.mp_unreach = vec![message::MpUnreachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi: message::AFI_L2VPN,
        safi: message::SAFI_EVPN,
        withdrawn: vec![],
        withdrawn_path_ids: vec![],
        evpn: nlris,
        flowspec: Vec::new(),
        flowspec_vpn: Vec::new(),
        vpn: Vec::new(),
        rtc: Vec::new(),
    }];
    let peer = format!("10.0.0.{n}");
    rib.handle_update(addr(&peer), false, v4(&peer), &w, &deny_all_policy());
}

fn two_peers() -> (BgpRib, Vec<mpsc::Receiver<OutboundUpdate>>) {
    let mut rib = new_rib(65000);
    let rx = (1..=2)
        .map(|i| {
            register_peer(
                &mut rib,
                addr(&format!("10.0.0.{i}")),
                false,
                addr("10.0.0.254"),
            )
        })
        .collect();
    (rib, rx)
}

#[test]
fn the_mirrors_follow_the_snapshot_through_every_change() {
    let (mut rib, _rx) = two_peers();
    let mut m: [Mirror; 2] = Default::default();
    rib.set_fdb_domains(vec!["bd1".into()]);
    rib.set_evpn_tables(vec!["t1".into()]);
    check(&mut rib, &mut m, "empty");
    announce(&mut rib, 1, 1, vec![mac(1, 100), t5(1, 7)], 1);
    check(&mut rib, &mut m, "learn");
    assert_eq!(m[0].len() + m[1].len(), 2);
    announce(&mut rib, 1, 1, vec![mac(1, 101)], 1);
    check(&mut rib, &mut m, "replace");
    announce(&mut rib, 2, 2, vec![mac(2, 101)], 5);
    check(&mut rib, &mut m, "mac move");
    assert_eq!(
        m[0].values().flatten().next().unwrap().1.next_hop,
        addr("192.0.2.2")
    );
    withdraw(&mut rib, 2, vec![mac(2, 0)]);
    check(&mut rib, &mut m, "withdraw");
    announce(&mut rib, 2, 2, vec![mac(2, 101)], 5);
    check(&mut rib, &mut m, "re-learn");
    // A local claim with a higher sequence: no received copy holds the MAC.
    rib.apply_evpn_local(
        "bd1",
        nos_proto::EvpnUpdate::Add(nos_proto::EvpnRoute {
            key: nos_proto::EvpnKey::Mac {
                rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 9],
                mac: [0xaa, 0, 0, 0, 0, 1],
                tag: 0,
            },
            vni: 101,
            next_hop: addr("192.0.2.200"),
            ext_communities: vec![],
            esi: [0; 10],
            l3_vni: None,
            mcast: None,
            flood_vtep: None,
        }),
    );
    check(&mut rib, &mut m, "local claim");
    assert!(m[0].is_empty(), "the local PE holds the MAC");
    rib.set_peer_evpn_import_policy(addr("10.0.0.1"), Some(deny_all_policy()), false);
    check(&mut rib, &mut m, "import policy");
    rib.peer_disconnected(addr("10.0.0.2"), Disconnect::Transport);
    check(&mut rib, &mut m, "peer down");
    assert!(m[1].is_empty());
}

#[test]
fn no_consumer_records_nothing_and_a_new_one_gets_everything() {
    let (mut rib, _rx) = two_peers();
    let mut m = Mirror::new();
    assert_eq!(sync(&mut rib, true, &mut m), None);
    announce(&mut rib, 1, 1, vec![t5(1, 1), t5(1, 2)], 0);
    assert_eq!(*rib.evpn_adj_rib_in.changes_mut(true), Changes::Off);
    assert_eq!(sync(&mut rib, true, &mut m), None);
    rib.set_evpn_tables(vec!["t1".into()]);
    assert_eq!(sync(&mut rib, true, &mut m), Some(2), "all groups");
    assert_eq!(m.len(), 2);
    // The consumer leaves: off again, the mirror cleared.
    rib.set_evpn_tables(vec![]);
    assert_eq!(sync(&mut rib, true, &mut m), None);
    assert!(m.is_empty());
    // Deferring is no consumer either; its end sends everything.
    rib.set_evpn_tables(vec!["t1".into()]);
    rib.begin_deferral(5, 120, 360, []);
    let mut both: [Mirror; 2] = Default::default();
    check(&mut rib, &mut both, "deferring");
    assert_eq!(*rib.evpn_adj_rib_in.changes_mut(true), Changes::Off);
    rib.apply_redistribute_update(RedistributeUpdate::Full(Vec::new()));
    assert!(!rib.deferring());
    check(&mut rib, &mut both, "deferral end");
    assert_eq!(both[1].len(), 2);
}

#[test]
fn the_lowest_peer_wins_an_output_key() {
    let (mut rib, _rx) = two_peers();
    rib.set_evpn_tables(vec!["t1".into()]);
    // The same RD and prefix from both peers: one output key.
    announce(&mut rib, 2, 1, vec![t5(1, 7)], 0);
    announce(&mut rib, 1, 9, vec![t5(1, 7)], 0);
    let snap = rib.evpn_push_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap.values().next().unwrap().next_hop, addr("192.0.2.9"));
    let mut m: [Mirror; 2] = Default::default();
    check(&mut rib, &mut m, "tie");
}

#[test]
fn one_change_drains_one_group_and_both_feeds_see_it() {
    let (mut rib, _rx) = two_peers();
    rib.set_fdb_domains(vec!["bd1".into()]);
    rib.set_evpn_tables(vec!["t1".into()]);
    let nlris: Vec<_> = (0..10_000).map(|i| t5(2, i)).collect();
    announce(&mut rib, 1, 1, nlris, 0);
    let mut m: [Mirror; 2] = Default::default();
    check(&mut rib, &mut m, "bulk");
    assert_eq!(m[1].len(), 10_000);
    announce(&mut rib, 2, 2, vec![t5(2, 5)], 0);
    // The tables feed drains first; the domains feed still has the group.
    assert_eq!(sync(&mut rib, true, &mut m[1]), Some(1));
    assert_eq!(sync(&mut rib, false, &mut m[0]), Some(1));
    assert_eq!(sync(&mut rib, true, &mut m[1]), Some(0));
}

/// Type-5 `i` of table `t`: a /32 under RD `65000:t`, label `5000 + t`.
fn t5(t: u8, i: u32) -> EvpnNlri {
    let [_, _, b, c] = i.to_be_bytes();
    EvpnNlri::IpPrefix {
        rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, t],
        esi: [0; 10],
        tag: 0,
        prefix: prefix(&format!("10.{}.{b}.{c}/32", 100 + t)),
        gateway: addr("0.0.0.0"),
        label: 5000 + u32::from(t),
    }
}

/// `evpn-l3-chunked`'s burst: 75 000 Type-5 routes in six tables, the
/// first 12 500 with 65 extended communities (`CHUNKED_EXTRA_RTS` + 1).
fn chunked_burst() -> BgpRib {
    let mut rib = new_rib(65000);
    let peer = addr("10.0.0.2");
    let _rx = register_peer(&mut rib, peer, false, addr("10.0.0.254"));
    for t in 0..6u8 {
        let nlris: Vec<_> = (0..12_500).map(|i| t5(t, i)).collect();
        for chunk in nlris.chunks(500) {
            let mut u = evpn_reach(chunk.to_vec(), vec![65002]);
            if t == 0 {
                u.attributes.as_mut().unwrap().extended_communities =
                    (0..65).map(|i| 0x0002_fde8_0000_2328 + i).collect();
            }
            rib.handle_update(peer, false, v4("10.0.0.2"), &u, &deny_all_policy());
        }
    }
    rib
}

/// The cost of one full EVPN copy at the `evpn-l3-chunked` volume. Run:
/// `cargo test --release -p nos-bgp evpn_push_snapshot_timing -- --ignored --nocapture`.
#[test]
#[ignore = "timing, release build"]
fn evpn_push_snapshot_timing() {
    let rib = chunked_burst();
    let start = std::time::Instant::now();
    let n = rib.evpn_push_snapshot().len();
    eprintln!("evpn_push_snapshot: {n} routes in {:?}", start.elapsed());
    assert_eq!(n, 75_000);
}
