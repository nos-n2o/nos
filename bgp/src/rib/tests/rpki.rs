//! ASPA states of held routes and incremental application of a data set (#2062).

use super::*;
use crate::rpki::{AspaTable, Changed, RpkiData, Vrp, VrpTable};
use nos_proto::AspaState::{self, Invalid, Unknown, Valid};

const LEAF: &str = "1.0.0.0/24";

fn aspas(records: &[(u32, &[u32])]) -> RpkiData {
    let mut t = AspaTable::default();
    for (customer, providers) in records {
        t.announce(*customer, (*providers).into());
    }
    RpkiData {
        aspas: Arc::new(t),
        ..Default::default()
    }
}

/// A peer whose AS is `asn`; `role` is ours toward it.
fn role_peer(
    rib: &mut BgpRib,
    peer: &str,
    asn: u32,
    role: Option<nos_proto::BgpRole>,
) -> mpsc::Receiver<OutboundUpdate> {
    let peer = addr(peer);
    rib.set_peer_asn(peer, asn);
    rib.set_peer_role(peer, role);
    register_peer(rib, peer, false, addr("10.0.0.254"))
}

fn announce(rib: &mut BgpRib, peer: &str, p: &str, path: &[u32], policy: &CompiledPolicy) {
    let u = ebgp_update(vec![p], path.to_vec(), peer);
    rib.handle_update(addr(peer), false, v4("192.0.2.1"), &u, policy);
}

fn state(rib: &BgpRib, peer: &str, p: &str) -> Option<AspaState> {
    rib.adj_rib_in[&addr(peer)][&prefix(p)][0].1.aspa_state
}

#[test]
fn verified_on_receipt_only_from_an_external_peer_with_a_role() {
    let mut rib = new_rib(65000);
    let _a = role_peer(&mut rib, "10.0.0.1", 65001, Some(Provider));
    let _b = role_peer(&mut rib, "10.0.0.2", 65002, None);
    let accept = &nos_rpl::ACCEPT_ALL;
    announce(&mut rib, "10.0.0.1", LEAF, &[65001, 65010], accept);
    assert_eq!(state(&rib, "10.0.0.1", LEAF), None, "no data yet");
    rib.apply_rpki(aspas(&[(65010, &[65001])]));
    assert_eq!(state(&rib, "10.0.0.1", LEAF), Some(Valid));
    announce(&mut rib, "10.0.0.2", LEAF, &[65002, 65010], accept);
    assert_eq!(state(&rib, "10.0.0.2", LEAF), None, "no role");
    announce(&mut rib, "10.0.0.1", LEAF, &[65001, 65020], accept);
    assert_eq!(state(&rib, "10.0.0.1", LEAF), Some(Unknown));
    announce(&mut rib, "10.0.0.1", LEAF, &[65001, 65002, 65010], accept);
    assert_eq!(state(&rib, "10.0.0.1", LEAF), Some(Invalid));
    let listed = rib.routes();
    let from = |p: &str| listed.iter().find(|r| r.peer == Some(addr(p))).unwrap();
    assert_eq!(from("10.0.0.1").aspa_state, Some(Invalid));
    assert_eq!(from("10.0.0.2").aspa_state, None);
    // The data goes away: nothing to judge by.
    rib.apply_rpki(RpkiData::default());
    assert_eq!(state(&rib, "10.0.0.1", LEAF), None);
}

#[test]
fn what_we_prepend_ourselves_is_not_verified() {
    let mut rib = new_rib(65000);
    let peer = "10.0.0.1";
    let _rx = role_peer(&mut rib, peer, 65001, Some(Provider));
    rib.set_peer_local_as(addr(peer), Some(local_as(65009, false, false)));
    let data = aspas(&[(65010, &[65001]), (65001, &[65555])]);
    rib.apply_rpki(data.clone());
    let prepend = nos_rpl::compile(
        "this.bgp.as_path.prepend(65001, 2)\naccept\n",
        &nos_rpl::Symbols::EMPTY,
    )
    .unwrap();
    announce(&mut rib, peer, LEAF, &[65001, 65010], &prepend);
    let route = &rib.adj_rib_in[&addr(peer)][&prefix(LEAF)][0].1;
    assert_eq!(
        route.as_path.flat(),
        vec![65001, 65001, 65009, 65001, 65010]
    );
    assert_eq!((route.added_hops, route.aspa_state), (3, Some(Valid)));
    // Verified again from the held route, which has our ASNs in front.
    rib.apply_rpki(aspas(&[(65010, &[65002]), (65001, &[65555])]));
    assert_eq!(state(&rib, peer, LEAF), Some(Invalid));
    rib.apply_rpki(data);
    assert_eq!(state(&rib, peer, LEAF), Some(Valid));
}

#[test]
fn a_changed_record_touches_only_its_own_paths() {
    let mut rib = new_rib(65000);
    let peer = "10.0.0.1";
    let _rx = role_peer(&mut rib, peer, 65001, Some(Provider));
    let mut other = register_peer(&mut rib, addr("10.0.0.2"), false, addr("10.0.0.253"));
    let accept = &nos_rpl::ACCEPT_ALL;
    rib.apply_rpki(aspas(&[(65010, &[65001])]));
    // Two prefixes with one path, and one path without the customer.
    let u = ebgp_update(vec![LEAF, "2.0.0.0/24"], vec![65001, 65010], peer);
    rib.handle_update(addr(peer), false, v4("192.0.2.1"), &u, accept);
    announce(&mut rib, peer, "3.0.0.0/24", &[65001, 65020], accept);
    recv_all(&mut other);

    let new = aspas(&[(65010, &[65002])]);
    let delta = new.delta(rib.rpki());
    assert_eq!(delta.aspas, Changed::These(vec![65010]));
    assert_eq!(delta.vrps, Changed::Nothing);
    rib.set_rpki(new, &delta);
    let r = rib.revalidate_peer(addr(peer), &delta);
    assert_eq!(r.verified, 1, "one path, verified once");
    let mut touched = r.touched;
    touched.sort_unstable();
    assert_eq!(touched, [prefix(LEAF), prefix("2.0.0.0/24")]);
    rib.redecide(&touched);
    assert_eq!(state(&rib, peer, LEAF), Some(Invalid));
    assert_eq!(state(&rib, peer, "3.0.0.0/24"), Some(Unknown));
    // An export policy may read the state, so these two are sent again.
    let mut again = sent(&mut other).0;
    again.sort_unstable();
    assert_eq!(again, touched);

    // Another customer's record: no path verified.
    assert_eq!(
        rib.apply_rpki(aspas(&[(65010, &[65002]), (65099, &[65001])])),
        0
    );
}

#[test]
fn not_evaluated_to_unknown_is_no_change() {
    let mut rib = new_rib(65000);
    let peer = "10.0.0.1";
    let _rx = role_peer(&mut rib, peer, 65001, Some(Provider));
    announce(&mut rib, peer, LEAF, &[65001, 65020], &nos_rpl::ACCEPT_ALL);
    let data = aspas(&[(65010, &[65001])]);
    let delta = data.delta(rib.rpki());
    assert_eq!(delta.aspas, Changed::Everything);
    rib.set_rpki(data, &delta);
    assert_eq!(rib.revalidate_peer(addr(peer), &delta).touched, []);
    assert_eq!(state(&rib, peer, LEAF), Some(Unknown));
    assert_eq!(rib.loc_rib[&prefix(LEAF)].aspa_state, Some(Unknown));
}

#[test]
fn reject_invalid_holds_the_route_but_does_not_use_it() {
    let mut rib = new_rib(65000);
    let (leaker, good) = ("10.0.0.1", "10.0.0.2");
    let _a = role_peer(&mut rib, leaker, 65001, Some(Provider));
    let _b = role_peer(&mut rib, good, 65002, Some(Provider));
    let mut c = register_peer(&mut rib, addr("10.0.0.3"), false, addr("10.0.0.254"));
    let mut rs = register_peer_full(
        &mut rib,
        addr("10.0.0.4"),
        false,
        addr("10.0.0.254"),
        false,
        true,
        HashSet::new(),
    );
    let mut all = register_peer_full(
        &mut rib,
        addr("10.0.0.5"),
        false,
        addr("10.0.0.254"),
        false,
        false,
        all_afs(),
    );
    let accept = &nos_rpl::ACCEPT_ALL;
    let bad = aspas(&[(65010, &[65002])]);
    rib.apply_rpki(bad.clone());
    announce(&mut rib, leaker, LEAF, &[65001, 65010], accept);
    assert_eq!(state(&rib, leaker, LEAF), Some(Invalid));
    assert!(rib.loc_rib.contains_key(&prefix(LEAF)), "used by default");
    for rx in [&mut c, &mut rs, &mut all] {
        assert!(announced(rx, LEAF).is_some());
    }

    rib.set_peer_aspa_reject(addr(leaker), true);
    assert!(!rib.loc_rib.contains_key(&prefix(LEAF)));
    for rx in [&mut c, &mut rs, &mut all] {
        assert_eq!(withdrawn(rx), [LEAF]);
    }
    let listed = rib.routes();
    assert_eq!(listed.len(), 1, "still listed");
    assert_eq!(
        (listed[0].aspa_state, listed[0].best),
        (Some(Invalid), false)
    );
    assert_eq!(rib.accepted_prefixes(addr(leaker)), [1, 0, 0]);

    // The good path is taken, although longer.
    announce(&mut rib, good, LEAF, &[65002, 65002, 65010], accept);
    assert_eq!(
        rib.loc_rib[&prefix(LEAF)].as_path.flat(),
        vec![65002, 65002, 65010]
    );
    // The record allows the first path: it comes back with no UPDATE.
    rib.apply_rpki(aspas(&[(65010, &[65001, 65002])]));
    assert_eq!(
        rib.loc_rib[&prefix(LEAF)].as_path.flat(),
        vec![65001, 65010]
    );
    rib.apply_rpki(bad);
    assert_eq!(rib.loc_rib[&prefix(LEAF)].as_path.flat()[0], 65002);
    rib.set_peer_aspa_reject(addr(leaker), false);
    assert_eq!(rib.loc_rib[&prefix(LEAF)].as_path.flat()[0], 65001);
}

#[test]
fn a_policy_sees_the_state_and_a_retained_route_is_judged_again() {
    let mut rib = new_rib(65000);
    let peer = "10.0.0.1";
    let _rx = role_peer(&mut rib, peer, 65001, Some(Provider));
    rib.set_peer_soft_reconfig(addr(peer), true);
    let policy = Arc::new(
        nos_rpl::compile(
            "if this.bgp.aspa_state == aspa.invalid:\n    reject\naccept\n",
            &nos_rpl::Symbols::EMPTY,
        )
        .unwrap(),
    );
    let bad = aspas(&[(65010, &[65002])]);
    rib.apply_rpki(bad.clone());
    announce(&mut rib, peer, LEAF, &[65001, 65010], &policy);
    announce(&mut rib, peer, "2.0.0.0/24", &[65001, 65020], &policy);
    assert_eq!(rib.accepted_prefixes(addr(peer)), [1, 0, 0]);

    let good = aspas(&[(65010, &[65001])]);
    let delta = good.delta(&bad);
    rib.apply_rpki(good);
    let mut pass = rib
        .begin_revalidation(addr(peer), policy.clone().into(), &delta)
        .unwrap();
    assert_eq!(
        rib.reevaluate_chunk(&mut pass, 100),
        super::ChunkOutcome::Done
    );
    assert_eq!(pass.families()[0].retained, 1, "only the affected prefix");
    assert_eq!(rib.accepted_prefixes(addr(peer)), [2, 0, 0]);
    assert_eq!(state(&rib, peer, LEAF), Some(Valid));
}

#[test]
fn a_changed_vrp_touches_only_what_it_covers() {
    let vrps = |list: &[(&str, u32)]| {
        let mut t = VrpTable::default();
        for (p, asn) in list {
            t.announce(Vrp {
                prefix: prefix(p),
                max_len: 24,
                asn: *asn,
            });
        }
        RpkiData {
            vrps: Arc::new(t),
            ..Default::default()
        }
    };
    let old = vrps(&[("1.0.0.0/8", 1), ("2.0.0.0/8", 2)]);
    let mut d = vrps(&[("1.0.0.0/8", 1), ("2.0.0.0/8", 3), ("3.0.0.0/8", 1)]).delta(&old);
    assert_eq!(
        d.vrps,
        Changed::These(vec![prefix("2.0.0.0/8"), prefix("3.0.0.0/8")])
    );
    assert!(d.vrps.touches_prefix(prefix("2.1.0.0/16")));
    assert!(!d.vrps.touches_prefix(prefix("1.1.0.0/16")));
    assert!(!d.vrps.touches_prefix(prefix("2.0.0.0/7")), "not covered");
    assert!(!d.aspas.any());
    d.merge(old.delta(&vrps(&[
        ("1.0.0.0/8", 1),
        ("2.0.0.0/8", 2),
        ("9.0.0.0/8", 1),
    ])));
    assert_eq!(
        d.vrps,
        Changed::These(vec![
            prefix("2.0.0.0/8"),
            prefix("3.0.0.0/8"),
            prefix("9.0.0.0/8")
        ])
    );
    d.merge(old.delta(&RpkiData::default()));
    assert_eq!(d.vrps, Changed::Everything);
    let many: Vec<String> = (10..30).map(|i| format!("{i}.0.0.0/8")).collect();
    let mut list: Vec<(&str, u32)> = many.iter().map(|p| (p.as_str(), 1)).collect();
    list.push(("1.0.0.0/8", 1));
    assert_eq!(
        vrps(&list).delta(&old).vrps,
        Changed::Everything,
        "too many"
    );
}

/// A measurement, not a check: `make cargo ARGS='test --release -p nos-bgp
/// --lib one_changed_record_cost -- --ignored --nocapture'`.
#[test]
#[ignore = "a measurement, not a check"]
fn one_changed_record_cost() {
    const PREFIXES: u32 = 1_000_000;
    const PER_PATH: u32 = 5;
    let mut rib = new_rib(65000);
    let accept = &nos_rpl::ACCEPT_ALL;
    let mut table = AspaTable::default();
    for origin in 0..PREFIXES / PER_PATH {
        table.announce(100_000 + origin, [64_512 + origin % 500][..].into());
    }
    let mut data = RpkiData {
        aspas: Arc::new(table),
        ..Default::default()
    };
    rib.apply_rpki(data.clone());
    let peers = ["10.0.0.1", "10.0.0.2"];
    for (peer, asn) in peers.into_iter().zip([65001, 65002]) {
        let _ = role_peer(&mut rib, peer, asn, Some(Customer));
        for origin in 0..PREFIXES / PER_PATH {
            let mut u = ebgp_update(
                vec![],
                vec![asn, 64_512 + origin % 500, 100_000 + origin],
                peer,
            );
            u.nlri = (0..PER_PATH)
                .map(|i| {
                    let a = 0x0100_0000 + ((origin * PER_PATH + i) << 8);
                    format!("{}/24", Ipv4Addr::from(a)).parse().unwrap()
                })
                .collect();
            rib.handle_update(addr(peer), false, v4("192.0.2.1"), &u, accept);
        }
    }
    let mut t = (*data.aspas).clone();
    t.announce(100_007, [64_999][..].into());
    let new = RpkiData {
        aspas: Arc::new(t),
        ..Default::default()
    };
    let started = std::time::Instant::now();
    let delta = new.delta(&data);
    println!(
        "compare two tables of {}: {:?}",
        new.aspas.len(),
        started.elapsed()
    );
    rib.set_rpki(new.clone(), &delta);
    for peer in peers {
        let started = std::time::Instant::now();
        let r = rib.revalidate_peer(addr(peer), &delta);
        let scanned = started.elapsed();
        let started = std::time::Instant::now();
        rib.redecide(&r.touched);
        println!(
            "{peer}: {} prefixes, verified {}, touched {}: lock held {scanned:?}, re-decided in {:?}",
            PREFIXES,
            r.verified,
            r.touched.len(),
            started.elapsed()
        );
    }
    data.aspas = Arc::default();
    let started = std::time::Instant::now();
    let verified = rib.apply_rpki(data);
    println!(
        "the table emptied: {verified} verified, {:?}",
        started.elapsed()
    );
    let started = std::time::Instant::now();
    let verified = rib.apply_rpki(new);
    println!(
        "the table filled: {verified} verified, {:?}",
        started.elapsed()
    );
}
