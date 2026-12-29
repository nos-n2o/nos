use super::*;
use AspaState::{Invalid, Unknown, Valid};
use BgpRole::{Customer, Peer, Provider, RouteServer, RouteServerClient};

fn table(records: &[(u32, &[u32])]) -> AspaTable {
    let mut t = AspaTable::default();
    for (c, p) in records {
        t.announce(*c, (*p).into());
    }
    t
}

/// `A` is 1, `B` is 2 and so on, as in the example document.
fn letters(s: &str) -> Vec<u32> {
    s.bytes().map(|b| u32::from(b - b'A') + 1).collect()
}

fn lettered(records: &[(&str, &str)]) -> AspaTable {
    let mut t = AspaTable::default();
    for (c, p) in records {
        let list = if *p == "0" { vec![0] } else { letters(p) };
        t.announce(letters(c)[0], list.into());
    }
    t
}

/// The three tables of "ASPA-based AS path verification examples" (October
/// 2026), which the draft cites in section 6.1.
#[test]
fn the_examples_the_draft_cites() {
    let simple = lettered(&[
        ("A", "CD"),
        ("B", "E"),
        ("C", "F"),
        ("D", "FG"),
        ("G", "0"),
    ]);
    let complex = lettered(&[
        ("H", "0"),
        ("K", "0"),
        ("L", "K"),
        ("P", "0"),
        ("Q", "0"),
        ("R", "Q"),
        ("S", "R"),
    ]);
    let (up, down) = (Provider, Customer);
    let cases: [(&AspaTable, BgpRole, &[(&str, AspaState)]); 4] = [
        (
            &simple,
            up,
            &[
                ("FCA", Valid),
                ("DCA", Invalid),
                ("DFCA", Unknown),
                ("DEB", Unknown),
                ("ADEB", Invalid),
                ("ADGEB", Invalid),
                ("ACF", Invalid),
                ("ACFG", Invalid),
                ("EB", Valid),
            ],
        ),
        (
            &simple,
            down,
            &[
                ("EGFCA", Unknown),
                ("EGDA", Valid),
                ("EDCA", Unknown),
                ("EGDCA", Invalid),
                ("CFDG", Unknown),
                ("DGEB", Valid),
                ("CDGEB", Invalid),
                ("FCA", Valid),
                ("EA", Valid),
                ("ECA", Valid),
            ],
        ),
        (&complex, up, &[("JH", Invalid), ("QP", Invalid)]),
        (
            &complex,
            down,
            &[("KJH", Invalid), ("QP", Valid), ("RQP", Valid)],
        ),
    ];
    for (t, role, paths) in cases {
        for (path, want) in paths {
            let p = letters(path);
            assert_eq!(
                verify(&p.clone().into(), p[0], role, t),
                *want,
                "{path} as {role:?}"
            );
        }
    }
}

/// The path 30 20 10 (origin 10), for each role and each result.
#[test]
fn every_role_and_result() {
    let path: AsPath = vec![30, 20, 10].into();
    let up_ok = table(&[(10, &[20]), (20, &[30])]);
    let leak = table(&[(10, &[20]), (20, &[99])]);
    let gap = table(&[(10, &[20])]);
    for role in [Provider, Peer, RouteServer, RouteServerClient] {
        assert_eq!(verify(&path, 30, role, &up_ok), Valid, "{role:?}");
        assert_eq!(verify(&path, 30, role, &leak), Invalid, "{role:?}");
        assert_eq!(verify(&path, 30, role, &gap), Unknown, "{role:?}");
    }
    // From a provider the step 20 - 30 may also go down.
    assert_eq!(verify(&path, 30, Customer, &leak), Valid);
    let down_wrong = table(&[(10, &[99]), (20, &[99]), (30, &[99])]);
    assert_eq!(verify(&path, 30, Customer, &down_wrong), Invalid);
    let nothing_known = table(&[(1, &[2])]);
    assert_eq!(verify(&path, 30, Customer, &nothing_known), Unknown);
}

#[test]
fn the_neighbour_must_be_first_except_from_a_route_server() {
    let t = table(&[(10, &[20])]);
    let path: AsPath = vec![20, 10].into();
    for role in [Provider, Peer, RouteServer, Customer] {
        assert_eq!(verify(&path, 20, role, &t), Valid, "{role:?}");
        assert_eq!(verify(&path, 21, role, &t), Invalid, "{role:?}");
    }
    assert_eq!(verify(&path, 21, RouteServerClient, &t), Valid);
}

#[test]
fn prepends_count_once_and_an_empty_path_is_invalid() {
    let t = table(&[(10, &[20]), (20, &[30])]);
    let path: AsPath = vec![30, 30, 20, 10, 10, 10].into();
    assert_eq!(verify(&path, 30, Provider, &t), Valid);
    for role in [Provider, RouteServerClient, Customer] {
        assert_eq!(verify(&AsPath::default(), 30, role, &t), Invalid);
    }
    // One AS: the neighbour originates it.
    assert_eq!(verify(&vec![30].into(), 30, Peer, &t), Valid);
}

#[test]
fn a_set_or_a_confederation_segment_is_invalid() {
    let t = table(&[(10, &[20])]);
    for kind in [
        SegKind::Set,
        SegKind::ConfedSequence,
        SegKind::ConfedSet,
    ] {
        let mut p: AsPath = vec![20].into();
        p.push_segment(kind, &[10]);
        assert_eq!(verify(&p, 20, Provider, &t), Invalid, "{kind:?}");
    }
}

/// AS0 as the only provider: the customer has none.
#[test]
fn as0_authorizes_nobody() {
    let t = table(&[(10, &[0])]);
    assert_eq!(verify(&vec![20, 10].into(), 20, Provider, &t), Invalid);
    assert_eq!(verify(&vec![10].into(), 10, Peer, &t), Valid);
}

#[test]
fn the_table_replaces_withdraws_and_reports_what_changed() {
    let old = table(&[(1, &[2]), (3, &[4]), (5, &[6])]);
    let mut new = old.clone();
    assert!(new.changed_since(&old).is_empty());
    new.announce(3, [4, 7].into());
    new.withdraw(5);
    new.withdraw(5);
    new.announce(9, [1].into());
    assert_eq!(new.len(), 3);
    assert_eq!(new.changed_since(&old), [3, 5, 9]);
    assert_eq!(old.changed_since(&new), [3, 5, 9]);
}
