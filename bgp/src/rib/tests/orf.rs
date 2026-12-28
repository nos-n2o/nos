//! Prefix ORF, receive side (RFC 5291/5292, #2063): the peer's filter on what
//! it is sent.

use super::*;
use crate::orf::{OrfBlock, OrfEntry, OrfRefresh, PrefixOrf, DEFER, IMMEDIATE, TYPE_PREFIX};

const PEER: &str = "10.0.0.1";
const V4: AddressFamily = AddressFamily::Ipv4Unicast;

fn pfx(seq: u32, permit: bool, p: &str, min: u8, max: u8) -> OrfEntry {
    OrfEntry::Add(PrefixOrf {
        seq,
        permit,
        minlen: min,
        maxlen: max,
        prefix: prefix(p),
    })
}

fn refresh(when: u8, entries: Option<Vec<OrfEntry>>) -> OrfRefresh {
    OrfRefresh {
        afi: 1,
        safi: 1,
        when,
        blocks: vec![OrfBlock {
            orf_type: TYPE_PREFIX,
            entries,
        }],
    }
}

/// A peer that may send ORF entries for IPv4, with three local routes held.
fn setup() -> (BgpRib, mpsc::Receiver<OutboundUpdate>) {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(PEER), 65001);
    rib.set_peer_orf_recv(addr(PEER), [true, false]);
    rib.apply_redistribute_update(full_update(vec![
        ("10.1.0.0/16", "10.9.9.9"),
        ("10.2.0.0/16", "10.9.9.9"),
        ("192.0.2.0/24", "10.9.9.9"),
    ]));
    let rx = register_mp_peer(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        HashSet::from([V4]),
    );
    (rib, rx)
}

fn announced(rx: &mut mpsc::Receiver<OutboundUpdate>) -> Vec<String> {
    let mut out: Vec<String> = recv_all(rx)
        .into_iter()
        .filter_map(|u| match u {
            OutboundUpdate::Announce(a) => Some(a.prefix.to_string()),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

#[test]
fn nothing_is_sent_until_the_first_filter_then_only_what_it_permits() {
    let (mut rib, mut rx) = setup();
    assert_eq!(
        announced(&mut rx),
        Vec::<String>::new(),
        "waiting for the ORF"
    );
    // A route learned meanwhile is held back too.
    rib.apply_redistribute_update(RedistributeUpdate::Add(nos_proto::RedistributedRoute {
        tag: None,
        prefix: prefix("10.3.0.0/16"),
        gateway: addr("10.9.9.9"),
    }));
    assert_eq!(announced(&mut rx), Vec::<String>::new());
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(10, true, "10.0.0.0/8", 16, 16)])),
        true,
    );
    assert_eq!(
        announced(&mut rx),
        ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"]
    );
    assert_eq!(rib.orf_entries(addr(PEER), V4), 1);
    // New routes obey it: a match goes, a miss (implicit deny) does not.
    rib.apply_redistribute_update(RedistributeUpdate::Add(nos_proto::RedistributedRoute {
        tag: None,
        prefix: prefix("10.4.0.0/16"),
        gateway: addr("10.9.9.9"),
    }));
    rib.apply_redistribute_update(RedistributeUpdate::Add(nos_proto::RedistributedRoute {
        tag: None,
        prefix: prefix("198.51.100.0/24"),
        gateway: addr("10.9.9.9"),
    }));
    assert_eq!(announced(&mut rx), ["10.4.0.0/16"]);
}

#[test]
fn a_changed_filter_sends_only_the_difference() {
    let (mut rib, mut rx) = setup();
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(10, true, "10.1.0.0/16", 0, 0)])),
        true,
    );
    assert_eq!(announced(&mut rx), ["10.1.0.0/16"]);
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(20, true, "192.0.2.0/24", 0, 0)])),
        true,
    );
    assert_eq!(
        announced(&mut rx),
        ["192.0.2.0/24"],
        "10.1/16 is not sent again"
    );
    // REMOVE of the first entry: it is withdrawn nowhere (never lost its
    // permit); REMOVE-ALL lifts the filter and everything else goes out.
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![OrfEntry::RemoveAll])),
        true,
    );
    assert_eq!(announced(&mut rx), ["10.2.0.0/16"]);
    assert_eq!(rib.orf_entries(addr(PEER), V4), 0);
}

#[test]
fn a_deny_entry_withdraws_what_was_sent() {
    let (mut rib, mut rx) = setup();
    rib.orf_refresh(addr(PEER), &refresh(IMMEDIATE, Some(vec![])), true);
    assert_eq!(announced(&mut rx).len(), 3, "an empty list permits all");
    rib.orf_refresh(
        addr(PEER),
        &refresh(
            IMMEDIATE,
            Some(vec![
                pfx(1, false, "10.0.0.0/8", 0, 32),
                pfx(2, true, "0.0.0.0/0", 0, 32),
            ]),
        ),
        true,
    );
    assert_eq!(withdrawn(&mut rx), ["10.1.0.0/16", "10.2.0.0/16"]);
}

#[test]
fn defer_stores_and_a_plain_refresh_puts_it_in_force() {
    let (mut rib, mut rx) = setup();
    rib.orf_refresh(
        addr(PEER),
        &refresh(DEFER, Some(vec![pfx(10, true, "10.1.0.0/16", 0, 0)])),
        true,
    );
    assert_eq!(announced(&mut rx), Vec::<String>::new(), "still waiting");
    rib.orf_plain_refresh(addr(PEER), V4);
    assert_eq!(announced(&mut rx), ["10.1.0.0/16"]);
}

#[test]
fn a_rate_limited_refresh_keeps_its_entries_for_the_next() {
    let (mut rib, mut rx) = setup();
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(10, true, "10.2.0.0/16", 0, 0)])),
        false,
    );
    assert_eq!(announced(&mut rx), Vec::<String>::new());
    // The next (allowed) refresh brings the stored entries along.
    rib.orf_refresh(addr(PEER), &refresh(IMMEDIATE, Some(vec![])), true);
    assert_eq!(announced(&mut rx), ["10.2.0.0/16"]);
}

#[test]
fn the_first_dump_waits_at_most_thirty_seconds() {
    let (mut rib, mut rx) = setup();
    rib.gr_tick_at(Instant::now() + Duration::from_secs(10));
    assert_eq!(announced(&mut rx), Vec::<String>::new());
    rib.gr_tick_at(Instant::now() + Duration::from_secs(31));
    assert_eq!(announced(&mut rx).len(), 3, "unfiltered after the timer");
    assert_eq!(rib.orf_entries(addr(PEER), V4), 0);
}

#[test]
fn the_end_of_rib_follows_the_filtered_dump() {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(PEER), 65001);
    rib.set_peer_gr(addr(PEER), Some(gr(true, &[(V4, true)])));
    rib.set_peer_orf_recv(addr(PEER), [true, false]);
    let mut rx = register_mp_peer(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        HashSet::from([V4]),
    );
    let eor = |rx: &mut mpsc::Receiver<OutboundUpdate>| {
        recv_all(rx)
            .iter()
            .filter(|u| matches!(u, OutboundUpdate::EndOfRib(_)))
            .count()
    };
    assert_eq!(eor(&mut rx), 0, "held with the dump");
    rib.orf_refresh(addr(PEER), &refresh(IMMEDIATE, Some(vec![])), true);
    assert_eq!(eor(&mut rx), 1);
}

#[test]
fn a_malformed_block_removes_the_list_and_an_unknown_type_is_ignored() {
    let (mut rib, mut rx) = setup();
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(10, true, "10.1.0.0/16", 0, 0)])),
        true,
    );
    announced(&mut rx);
    let unknown = OrfRefresh {
        blocks: vec![OrfBlock {
            orf_type: 200,
            entries: None,
        }],
        ..refresh(IMMEDIATE, None)
    };
    rib.orf_refresh(addr(PEER), &unknown, true);
    assert_eq!(
        rib.orf_entries(addr(PEER), V4),
        1,
        "an unknown type is ignored"
    );
    rib.orf_refresh(addr(PEER), &refresh(IMMEDIATE, None), true);
    assert_eq!(rib.orf_entries(addr(PEER), V4), 0);
    assert_eq!(announced(&mut rx), ["10.2.0.0/16", "192.0.2.0/24"]);
}

#[test]
fn a_list_over_the_limit_is_removed() {
    let (mut rib, _rx) = setup();
    let adds: Vec<OrfEntry> = (0..=u32::try_from(crate::orf::MAX_ENTRIES).unwrap())
        .map(|i| pfx(i, true, "10.0.0.0/8", 0, 32))
        .collect();
    rib.orf_refresh(addr(PEER), &refresh(IMMEDIATE, Some(adds)), true);
    assert_eq!(rib.orf_entries(addr(PEER), V4), 0);
}

#[test]
fn entries_of_a_family_not_negotiated_are_ignored() {
    let (mut rib, _rx) = setup();
    let mut r = refresh(IMMEDIATE, Some(vec![pfx(1, true, "10.1.0.0/16", 0, 0)]));
    r.afi = 2;
    rib.orf_refresh(addr(PEER), &r, true);
    r.afi = 1;
    r.safi = 4;
    rib.orf_refresh(addr(PEER), &r, true);
    assert_eq!(rib.orf_entries(addr(PEER), V4), 0);
    // A peer that never negotiated ORF: its entries do nothing.
    let mut rib = new_rib(65000);
    let _rx = register_mp_peer(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        HashSet::from([V4]),
    );
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(1, true, "10.1.0.0/16", 0, 0)])),
        true,
    );
    assert_eq!(rib.orf_entries(addr(PEER), V4), 0);
}

#[test]
fn add_path_picks_its_best_paths_after_the_filter() {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(PEER), 65001);
    rib.set_peer_orf_recv(addr(PEER), [true, false]);
    let mut rx = register_peer_full(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        false,
        true,
        HashSet::from([V4]),
    );
    for (src, asn) in [("10.0.0.2", 65002), ("10.0.0.3", 65003)] {
        rib.handle_update(
            addr(src),
            false,
            v4(src),
            &ebgp_update(vec!["10.1.0.0/16", "192.0.2.0/24"], vec![asn], src),
            &nos_rpl::ACCEPT_ALL,
        );
    }
    recv_all(&mut rx);
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(10, true, "10.1.0.0/16", 0, 0)])),
        true,
    );
    let sent = announced(&mut rx);
    assert!(sent.iter().all(|p| p == "10.1.0.0/16"), "{sent:?}");
    assert_ne!(sent, Vec::<String>::new());
}
