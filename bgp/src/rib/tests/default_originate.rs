//! #1740 `default-originate`: the synthetic default ignores the export policy
//! and, with a policy, follows the Loc-RIB.

use super::*;
use crate::rib::DefaultOrig;

fn peer_with_default(rib: &mut BgpRib, d: DefaultOrig) -> mpsc::Receiver<OutboundUpdate> {
    let peer = addr("10.0.0.2");
    rib.set_peer_default_originate(peer, d);
    let (tx, rx) = test_channel();
    rib.peer_established(
        peer,
        false,
        Some(addr("10.0.0.254")),
        all_afs(),
        false,
        None,
        false,
        false,
        HashSet::new(),
        deny_all_policy(),
        tx,
    );
    rx
}

#[test]
fn unconditional_default_ignores_the_export_policy() {
    let mut rib = new_rib(65000);
    let mut rx = peer_with_default(&mut rib, DefaultOrig::new(Some(None), None));
    let adv = announced(&mut rx, "0.0.0.0/0").expect("default announced");
    assert_eq!(adv.as_path, vec![65000]);
    // IPv6 was not asked for.
    assert!(announced(&mut rx, "::/0").is_none());
}

#[test]
fn conditional_default_follows_a_matching_loc_rib_route() {
    let policy = Arc::new(
        nos_rpl::compile(
            "if this.bgp.as_path.contains(65001):\n    accept\nreject\n",
            &nos_rpl::Symbols::EMPTY,
        )
        .unwrap(),
    );
    let mut rib = new_rib(65000);
    let mut rx = peer_with_default(&mut rib, DefaultOrig::new(Some(Some(policy)), None));
    assert!(announced(&mut rx, "0.0.0.0/0").is_none(), "no match yet");

    let p = "198.51.100.0/24";
    let u = ebgp_update(vec![p], vec![65001], "192.0.2.1");
    rib.handle_update(
        addr("10.0.0.1"),
        false,
        v4("1.1.1.1"),
        &u,
        &accept_all_policy(),
    );
    assert!(announced(&mut rx, "0.0.0.0/0").is_some(), "route matches");

    // A second match keeps it; the last one leaving withdraws it.
    let u2 = ebgp_update(vec!["198.51.101.0/24"], vec![65001], "192.0.2.1");
    rib.handle_update(
        addr("10.0.0.1"),
        false,
        v4("1.1.1.1"),
        &u2,
        &accept_all_policy(),
    );
    assert_eq!(withdrawn(&mut rx).len(), 0);
    rib.peer_disconnected(addr("10.0.0.1"), crate::rib::Disconnect::Hard);
    assert_eq!(withdrawn(&mut rx), vec!["0.0.0.0/0"]);
}

#[test]
fn a_backlog_resync_keeps_the_default() {
    let mut rib = new_rib(65000);
    let mut rx = peer_with_default(&mut rib, DefaultOrig::new(Some(None), None));
    assert!(announced(&mut rx, "0.0.0.0/0").is_some());
    rib.resync_prefix(addr("10.0.0.2"), prefix("0.0.0.0/0"), None);
    assert!(announced(&mut rx, "0.0.0.0/0").is_some());
}
