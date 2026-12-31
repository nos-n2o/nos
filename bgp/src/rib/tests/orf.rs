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
        attrs: None,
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
        attrs: None,
        tag: None,
        prefix: prefix("10.4.0.0/16"),
        gateway: addr("10.9.9.9"),
    }));
    rib.apply_redistribute_update(RedistributeUpdate::Add(nos_proto::RedistributedRoute {
        attrs: None,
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
    rib.orf_plain_refresh(addr(PEER), V4, true);
    assert_eq!(announced(&mut rx), ["10.1.0.0/16"]);
}

/// The first commit ends the wait whatever the limiter says; a later one the
/// limiter refuses stays pending and the tick puts it in force (it is never
/// dropped).
#[test]
fn a_rate_limited_refresh_stays_pending_until_the_tick() {
    let (mut rib, mut rx) = setup();
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(10, true, "10.1.0.0/16", 0, 0)])),
        false,
    );
    assert_eq!(
        announced(&mut rx),
        ["10.1.0.0/16"],
        "the first commit is free"
    );
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(20, true, "10.2.0.0/16", 0, 0)])),
        false,
    );
    assert_eq!(
        announced(&mut rx),
        Vec::<String>::new(),
        "no token: pending"
    );
    assert_eq!(rib.orf_entries(addr(PEER), V4), 1, "the old filter stays");
    rib.gr_tick_at(Instant::now());
    assert_eq!(announced(&mut rx), ["10.2.0.0/16"]);
    assert_eq!(rib.orf_entries(addr(PEER), V4), 2);
    rib.gr_tick_at(Instant::now());
    assert_eq!(
        announced(&mut rx),
        Vec::<String>::new(),
        "nothing pending now"
    );
}

/// A DEFER after a refused IMMEDIATE starts a new list (our own order is
/// REMOVE-ALL, then the entries): the tick must not put the half-built list in
/// force, which right after the REMOVE-ALL is empty and permits everything.
#[test]
fn a_defer_cancels_the_pending_commit_of_an_earlier_immediate() {
    let (mut rib, mut rx) = setup();
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(10, true, "10.1.0.0/16", 0, 0)])),
        true,
    );
    assert_eq!(announced(&mut rx), ["10.1.0.0/16"]);
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(20, true, "10.2.0.0/16", 0, 0)])),
        false,
    );
    rib.orf_refresh(
        addr(PEER),
        &refresh(DEFER, Some(vec![OrfEntry::RemoveAll])),
        false,
    );
    rib.gr_tick_at(Instant::now());
    assert_eq!(recv_all(&mut rx).len(), 0, "the empty list is not in force");
    assert_eq!(rib.orf_entries(addr(PEER), V4), 1, "still the old filter");
    // The list completes with its own IMMEDIATE.
    rib.orf_refresh(
        addr(PEER),
        &refresh(IMMEDIATE, Some(vec![pfx(30, true, "192.0.2.0/24", 0, 0)])),
        true,
    );
    assert_eq!(announced(&mut rx), ["192.0.2.0/24"]);
    assert_eq!(rib.orf_entries(addr(PEER), V4), 1);
}

/// A peer cannot make the RIB re-diff by alternating DEFER and plain refresh:
/// the plain one needs a token like any refresh.
#[test]
fn defer_then_plain_refresh_costs_a_token() {
    let (mut rib, mut rx) = setup();
    let all = pfx(1000, true, "0.0.0.0/0", 0, 32);
    rib.orf_refresh(addr(PEER), &refresh(IMMEDIATE, Some(vec![all])), true);
    announced(&mut rx);
    for n in 0..5u32 {
        let e = pfx(n, false, "10.1.0.0/16", 0, 0);
        rib.orf_refresh(addr(PEER), &refresh(DEFER, Some(vec![e])), false);
        rib.orf_plain_refresh(addr(PEER), V4, false);
    }
    assert_eq!(
        recv_all(&mut rx).len(),
        0,
        "no token, no re-diff under the RIB lock"
    );
    assert_eq!(rib.orf_entries(addr(PEER), V4), 1, "still the old filter");
    rib.gr_tick_at(Instant::now());
    assert_eq!(
        withdrawn(&mut rx),
        ["10.1.0.0/16"],
        "one commit at the tick"
    );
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

/// Cost of one ORF commit under the RIB lock (#2063 review): 100,000 and
/// 1,000,000 prefixes (/24) in the Loc-RIB against 10,000 entries none of
/// which matches, in three shapes: longer than the table's prefixes (no
/// probe), `/24` entries (every route probes), and 10,000 entries on
/// `0.0.0.0/0` with bounds no route has (the hostile one: all on one prefix).
/// Run in release: `cargo test --release -p nos-bgp --lib orf_commit_cost --
/// --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn orf_commit_cost() {
    type Shape = (&'static str, fn(u32) -> OrfEntry);
    let shapes: [Shape; 3] = [
        ("distinct /32s (no probe)", |i| {
            pfx(
                i + 1,
                true,
                &format!("100.64.{}.{}/32", i >> 8, i & 255),
                0,
                0,
            )
        }),
        ("distinct /24s (every route probes)", |i| {
            pfx(
                i + 1,
                true,
                &format!("100.{}.{}.0/24", 65 + (i >> 8), i & 255),
                0,
                0,
            )
        }),
        ("10,000 x 0.0.0.0/0 bounds 32/32", |i| {
            pfx(i + 1, true, "0.0.0.0/0", 32, 32)
        }),
    ];
    for n in [100_000u32, 1_000_000] {
        for (name, make) in &shapes {
            orf_commit_cost_of(n, name, *make);
        }
    }
}

fn orf_commit_cost_of(n: u32, name: &str, make: fn(u32) -> OrfEntry) {
    let mut rib = new_rib(65000);
    rib.set_peer_asn(addr(PEER), 65001);
    rib.set_peer_orf_recv(addr(PEER), [true, false]);
    let routes = (0..n)
        .map(|i| nos_proto::RedistributedRoute {
            attrs: None,
            tag: None,
            prefix: prefix(&format!(
                "{}.{}.{}.0/24",
                11 + (i >> 16),
                (i >> 8) & 255,
                i & 255
            )),
            gateway: addr("10.9.9.9"),
        })
        .collect();
    rib.apply_redistribute_update(RedistributeUpdate::Full(routes));
    let mut rx = register_mp_peer(
        &mut rib,
        addr(PEER),
        false,
        addr("10.0.0.254"),
        HashSet::from([V4]),
    );
    let entries: Vec<OrfEntry> = (0..10_000u32).map(make).collect();
    let t = std::time::Instant::now();
    rib.orf_refresh(addr(PEER), &refresh(IMMEDIATE, Some(entries)), true);
    eprintln!("ORF commit, {n} prefixes, {name}: {:?}", t.elapsed());
    let _ = recv_all(&mut rx);
}
