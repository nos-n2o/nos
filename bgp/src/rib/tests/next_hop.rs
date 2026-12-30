//! RFC 4271 §6.3 `NEXT_HOP` validation in `handle_update`.

use super::*;

const PEER: &str = "10.0.0.3";
const OWN: &str = "10.0.0.254";

fn rib_with_peer() -> BgpRib {
    let mut rib = new_rib(65100);
    register_peer(&mut rib, addr(PEER), false, addr(OWN));
    rib
}

fn feed(rib: &mut BgpRib, u: &UpdateMessage) {
    rib.handle_update(addr(PEER), false, v4("3.3.3.3"), u, &accept_all_policy());
}

fn mp_update(p: &str, nh: &str) -> UpdateMessage {
    let mut u = ebgp_update(vec![], vec![65003], "192.0.2.3");
    u.mp_reach = vec![message::MpReachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi: if p.contains(':') { 2 } else { 1 },
        safi: 1,
        next_hop: addr(nh),
        nlri: vec![prefix(p)],
        nlri_path_ids: vec![],
        evpn: vec![],
        flowspec: Vec::new(),
        flowspec_vpn: Vec::new(),
        vpn: Vec::new(),
        rtc: Vec::new(),
    }];
    u
}

#[test]
fn martian_legacy_next_hop_withdraws_earlier_path() {
    for nh in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        OWN,
    ] {
        let mut rib = rib_with_peer();
        feed(
            &mut rib,
            &ebgp_update(vec!["198.51.100.0/24"], vec![65003], "192.0.2.3"),
        );
        assert!(rib.loc_rib.contains_key(&prefix("198.51.100.0/24")));
        feed(
            &mut rib,
            &ebgp_update(vec!["198.51.100.0/24"], vec![65003], nh),
        );
        assert!(rib.loc_rib.is_empty(), "{nh} accepted");
    }
}

#[test]
fn martian_mp_reach_next_hop_withdraws_earlier_path() {
    for (p, good, bad) in [
        ("198.51.100.0/24", "192.0.2.3", "240.0.0.1"),
        ("198.51.100.0/24", "192.0.2.3", OWN),
        ("2001:db8::/32", "2001:db8::3", "::"),
        ("2001:db8::/32", "2001:db8::3", "::1"),
        ("2001:db8::/32", "2001:db8::3", "ff02::1"),
    ] {
        let mut rib = rib_with_peer();
        feed(&mut rib, &mp_update(p, good));
        assert!(rib.loc_rib.contains_key(&prefix(p)), "{good} rejected");
        feed(&mut rib, &mp_update(p, bad));
        assert!(rib.loc_rib.is_empty(), "{bad} accepted");
    }
}

#[test]
fn own_ipv6_session_address_is_rejected() {
    let mut rib = new_rib(65100);
    register_peer(&mut rib, addr("2001:db8::3"), false, addr("2001:db8::1"));
    rib.handle_update(
        addr("2001:db8::3"),
        false,
        v4("3.3.3.3"),
        &mp_update("2001:db8:1::/48", "2001:db8::1"),
        &accept_all_policy(),
    );
    assert!(rib.loc_rib.is_empty());
}

#[test]
fn link_local_ipv6_next_hop_is_valid() {
    let mut rib = rib_with_peer();
    feed(&mut rib, &mp_update("2001:db8::/32", "fe80::3"));
    assert_eq!(rib.loc_rib.len(), 1);
}

#[test]
fn martian_table() {
    use crate::message::next_hop_is_martian as m;
    assert!(m(addr("::ffff:192.0.2.1"), None));
    assert!(!m(addr("192.0.2.1"), None));
    assert!(!m(addr("192.0.2.1"), Some(addr("192.0.2.2"))));
    assert!(m(addr("192.0.2.1"), Some(addr("192.0.2.1"))));
}

#[test]
fn next_hop_family_rule() {
    let ok = |p, nh, l: Option<&str>| next_hop_family_ok(prefix(p), addr(nh), l.map(addr));
    assert!(ok("2001:db8::/32", "2001:db8::1", None));
    assert!(!ok("2001:db8::/32", "192.0.2.1", Some("2001:db8::9")));
    // RFC 4798: v4 next hop for v6 only over a v4 session.
    assert!(ok("2001:db8::/32", "192.0.2.1", Some("10.0.0.9")));
    assert!(!ok("2001:db8::/32", "192.0.2.1", None));
    assert!(ok("198.51.100.0/24", "192.0.2.1", None));
    // RFC 8950: v6 next hop for v4 only over a v6 session.
    assert!(ok("198.51.100.0/24", "2001:db8::1", Some("2001:db8::9")));
    assert!(!ok("198.51.100.0/24", "2001:db8::1", Some("10.0.0.9")));
}

#[test]
fn import_policy_v4_next_hop_on_v6_route_is_ignored() {
    let mut rib = rib_with_peer();
    let policy = nos_rpl::compile(
        "set this.bgp.next_hop = 192.0.2.99\naccept\n",
        &nos_rpl::Symbols::EMPTY,
    )
    .unwrap();
    rib.handle_update(
        addr(PEER),
        false,
        v4("3.3.3.3"),
        &mp_update("2001:db8::/32", "2001:db8::3"),
        &policy,
    );
    let route = &rib.loc_rib[&prefix("2001:db8::/32")];
    assert_eq!(route.next_hop, Some(addr("2001:db8::3")));
}

#[test]
fn mapped_next_hop_is_accepted_on_v4_sessions_only() {
    let mut rib = rib_with_peer();
    feed(&mut rib, &mp_update("2001:db8::/32", "192.0.2.3"));
    assert_eq!(
        rib.loc_rib[&prefix("2001:db8::/32")].next_hop,
        Some(addr("192.0.2.3"))
    );
    let mut rib = new_rib(65100);
    register_peer(&mut rib, addr("2001:db8::3"), false, addr("2001:db8::1"));
    rib.handle_update(
        addr("2001:db8::3"),
        false,
        v4("3.3.3.3"),
        &mp_update("2001:db8:1::/48", "192.0.2.3"),
        &accept_all_policy(),
    );
    assert!(rib.loc_rib.is_empty());
}

/// #2071: `set_igp` re-decides only the prefixes whose candidates' next hops
/// resolve differently, with the same result as deciding every prefix: an
/// incremental RIB walked through random IGP tables matches a fresh RIB given
/// each table at once (its first `set_igp` decides everything).
#[test]
fn an_incremental_igp_change_decides_like_a_full_pass() {
    let mut seed: u64 = 0x2071;
    let mut rnd = |n: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % n
    };
    let peers = ["10.0.0.3", "10.0.0.4"];
    let mut updates = Vec::new();
    for i in 0..120u64 {
        for (k, peer) in peers.iter().enumerate() {
            if rnd(3) == 0 && k == 1 {
                continue;
            }
            let nh = format!("192.0.2.{}", 1 + rnd(8));
            let p = format!("198.51.{i}.0/24");
            updates.push((*peer, ebgp_update(vec![p.as_str()], vec![65003], &nh)));
        }
    }
    let build = || {
        let mut rib = new_rib(65100);
        for p in peers {
            register_peer(&mut rib, addr(p), true, addr(OWN));
        }
        for (peer, u) in &updates {
            rib.handle_update(addr(peer), true, v4("3.3.3.3"), u, &accept_all_policy());
        }
        rib
    };
    let view = |rib: &BgpRib| -> std::collections::BTreeMap<IpNet, Option<IpAddr>> {
        rib.loc_rib.iter().map(|(p, r)| (*p, r.next_hop)).collect()
    };
    let mut incremental = build();
    for round in 0..12 {
        let mut igp = HashMap::new();
        for h in 1..=8 {
            if rnd(3) != 0 {
                igp.insert(
                    prefix(&format!("192.0.2.{h}/32")),
                    u32::try_from(rnd(5)).unwrap(),
                );
            }
        }
        if rnd(2) == 0 {
            igp.insert(prefix("192.0.2.0/24"), 7);
        }
        incremental.set_igp(igp.clone());
        let mut full = build();
        full.set_igp(igp);
        assert_eq!(view(&incremental), view(&full), "round {round}");
    }
}

/// 1,000,000 prefixes over 8 next hops: `set_igp` when the metric of one next
/// hop changes, then when one next hop goes (the PR records the numbers).
/// `cargo test -p nos-bgp --release -- --ignored one_million`.
#[test]
#[ignore = "timing, run by hand"]
fn one_million_prefixes_one_metric_change() {
    let mut rib = new_rib(65100);
    register_peer(&mut rib, addr("10.0.0.3"), true, addr(OWN));
    for h in 0..8u32 {
        let nlri: Vec<String> = (0..125_000u32)
            .map(|i| {
                let a = (0x0b00_0000 + i * 8 + h).to_be_bytes();
                format!("{}/32", IpAddr::from(a))
            })
            .collect();
        for chunk in nlri.chunks(500) {
            let u = ebgp_update(
                chunk.iter().map(String::as_str).collect(),
                vec![65003],
                &format!("192.0.2.{}", 1 + h),
            );
            rib.handle_update(
                addr("10.0.0.3"),
                true,
                v4("3.3.3.3"),
                &u,
                &accept_all_policy(),
            );
        }
    }
    let mut igp: HashMap<IpNet, u32> = (1..=8)
        .map(|h| (prefix(&format!("192.0.2.{h}/32")), 10))
        .collect();
    let mut timed = |igp: &HashMap<IpNet, u32>| {
        let t = std::time::Instant::now();
        rib.set_igp(igp.clone());
        (t.elapsed(), rib.loc_rib.len())
    };
    let (first, n) = timed(&igp);
    assert_eq!(n, 1_000_000);
    igp.insert(prefix("192.0.2.5/32"), 20);
    let (metric, n) = timed(&igp);
    assert_eq!(n, 1_000_000);
    igp.remove(&prefix("192.0.2.5/32"));
    let (lost, n) = timed(&igp);
    assert_eq!(n, 875_000);
    eprintln!("1M prefixes: first set_igp {first:?}, one metric change {metric:?}, one next hop lost {lost:?}");
}
