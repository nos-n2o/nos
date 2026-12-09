//! The unicast push feed (#1892): `unicast_drain` against `push_snapshot`.

use super::*;
use crate::rib::Changes;

type Mirror = HashMap<IpNet, Hops>;

/// One drain into `m`, as `rib_push_client` mirrors it; the number of
/// prefixes drained, `None` with no consumer.
fn sync(rib: &mut BgpRib, m: &mut Mirror) -> Option<usize> {
    let Ok((_, d)) = rib.unicast_drain() else {
        m.clear();
        return None;
    };
    if d.all {
        m.clear();
    }
    let n = d.entries.len();
    for (p, hops) in d.entries {
        match hops {
            Some(h) => m.insert(p, h),
            None => m.remove(&p),
        };
    }
    Some(n)
}

fn check(rib: &mut BgpRib, m: &mut Mirror, step: &str) {
    sync(rib, m);
    assert_eq!(*m, rib.push_snapshot().1, "{step}");
}

fn withdraw(rib: &mut BgpRib, peer: &str, p: &str) {
    let mut u = empty_update();
    u.withdrawn_routes = vec![p.parse().unwrap()];
    rib.handle_update(addr(peer), false, v4(peer), &u, &accept_all_policy());
}

fn learn(rib: &mut BgpRib, peer: &str, nlri: Vec<&str>, path: Vec<u32>) {
    let u = ebgp_update(nlri, path, peer);
    rib.handle_update(addr(peer), false, v4(peer), &u, &accept_all_policy());
}

#[test]
fn the_mirror_follows_the_snapshot_through_every_change() {
    let mut rib = new_rib(65000);
    let _a = register_peer(&mut rib, addr("10.0.0.1"), false, addr("10.0.0.254"));
    let _b = register_peer(&mut rib, addr("10.0.0.2"), false, addr("10.0.0.254"));
    rib.set_routing_table(Some("rt1".into()));
    let mut m = Mirror::new();
    check(&mut rib, &mut m, "empty");
    learn(
        &mut rib,
        "10.0.0.1",
        vec!["1.0.0.0/24", "2.0.0.0/24"],
        vec![65001, 65009],
    );
    check(&mut rib, &mut m, "learn");
    learn(&mut rib, "10.0.0.2", vec!["1.0.0.0/24"], vec![65002]);
    check(&mut rib, &mut m, "best change");
    assert_eq!(m[&prefix("1.0.0.0/24")].0, vec![addr("10.0.0.2")]);
    assert!(m[&prefix("1.0.0.0/24")].1.is_some(), "the backup");
    rib.set_maximum_paths(Some(2), false);
    learn(&mut rib, "10.0.0.1", vec!["1.0.0.0/24"], vec![65003]);
    check(&mut rib, &mut m, "multipath");
    rib.set_igp(HashMap::from([(prefix("10.0.0.0/24"), 10)]));
    check(&mut rib, &mut m, "igp");
    rib.set_peer_blackhole(
        addr("10.0.0.1"),
        Some(Arc::new(vec![nos_rpl::PrefixListEntry {
            cidr: prefix("0.0.0.0/0"),
            range: Some((0, 32)),
        }])),
    );
    check(&mut rib, &mut m, "blackhole list");
    withdraw(&mut rib, "10.0.0.1", "2.0.0.0/24");
    check(&mut rib, &mut m, "withdraw");
    rib.peer_disconnected(addr("10.0.0.2"), Disconnect::Transport);
    check(&mut rib, &mut m, "peer down");
    rib.set_routing_table(Some("rt2".into()));
    check(&mut rib, &mut m, "table change");
    assert_eq!(m.len(), 1);
}

#[test]
fn a_graceful_restart_purge_reaches_the_mirror() {
    let (mut rib, peer, _obs) = gr_rib(Some(gr(false, &[(AddressFamily::Ipv4Unicast, true)])));
    rib.set_routing_table(Some("rt1".into()));
    let mut m = Mirror::new();
    check(&mut rib, &mut m, "learn");
    rib.peer_disconnected(peer, Disconnect::Graceful);
    check(&mut rib, &mut m, "stale");
    let _rx = register_gr_peer(&mut rib, peer);
    rib.handle_update(
        peer,
        false,
        v4("192.0.2.1"),
        &ebgp_update(vec!["1.0.0.0/24"], vec![65001], "10.0.0.1"),
        &nos_rpl::ACCEPT_ALL,
    );
    rib.end_of_rib(peer, AddressFamily::Ipv4Unicast);
    check(&mut rib, &mut m, "purge");
    assert!(m.contains_key(&prefix("1.0.0.0/24")));
    assert!(!m.contains_key(&prefix("2.0.0.0/24")));
}

#[test]
fn no_owning_table_records_nothing_and_one_change_drains_one_prefix() {
    let mut rib = new_rib(65000);
    let _a = register_peer(&mut rib, addr("10.0.0.1"), false, addr("10.0.0.254"));
    let mut m = Mirror::new();
    let many: Vec<String> = (0..10_000u32)
        .map(|i| {
            let [_, _, b, c] = i.to_be_bytes();
            format!("20.{b}.{c}.0/24")
        })
        .collect();
    learn(
        &mut rib,
        "10.0.0.1",
        many.iter().map(String::as_str).collect(),
        vec![65001],
    );
    assert_eq!(sync(&mut rib, &mut m), None);
    assert_eq!(rib.unicast_changes, Changes::Off);
    rib.set_routing_table(Some("rt1".into()));
    assert_eq!(sync(&mut rib, &mut m), Some(10_000));
    learn(&mut rib, "10.0.0.1", vec!["30.0.0.0/24"], vec![65001]);
    assert_eq!(sync(&mut rib, &mut m), Some(1));
    // An unchanged blackhole list (every session registration sets it)
    // marks nothing.
    rib.set_peer_blackhole(addr("10.0.0.1"), None);
    assert_eq!(sync(&mut rib, &mut m), Some(0));
    assert_eq!(m, rib.push_snapshot().1);
}
