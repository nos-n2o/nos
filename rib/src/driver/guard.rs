//! The label guard (RFC 4364 sections 10 b and 13.1, #2072): Linux has one
//! label table per network namespace, so an external neighbour on a link with
//! `mpls input` could send any label, a VRF's included. On such a link one tc
//! ingress filter per label given to the neighbour passes and one drops every
//! other MPLS packet. Pure; `linux.rs` sends the requests.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use nos_tc::{
    Action, ActionKind, Filter, FilterStats, FlowerKeys, Hook, Kind, Protocol, Request, Verdict,
};

/// The priorities of `nos-ribd` on chain 0 (`tc/CLAUDE.md`): above the
/// flowspec band, below the ACL.
pub const PRIO_PASS: u16 = 98;
pub const PRIO_DROP: u16 = 99;

/// The filters of one link: the labels that pass (each filter's handle is its
/// label) and whether the drop filter is there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Installed {
    pub pass: BTreeSet<u32>,
    pub drop: bool,
}

/// What a chain-0 ingress dump holds of ours.
pub fn installed(rows: &[FilterStats]) -> Installed {
    let of = |prio| {
        rows.iter()
            .filter(move |r| r.chain == 0 && r.prio == prio && r.handle != 0)
            .map(|r| r.handle)
    };
    Installed {
        pass: of(PRIO_PASS).collect(),
        drop: of(PRIO_DROP).next().is_some(),
    }
}

fn add(ifindex: u32, prio: u16, handle: u32, label: Option<u32>, verdict: Verdict) -> Request {
    Request::AddFilter(Filter {
        ifindex,
        hook: Hook::Ingress,
        chain: 0,
        prio,
        protocol: Protocol::MplsUc,
        handle,
        kind: Kind::Flower(FlowerKeys {
            mpls_label: label,
            ..FlowerKeys::default()
        }),
        actions: vec![Action::new(ActionKind::Gact(verdict))],
        replace: true,
    })
}

/// Deletes one filter, or with `handle` 0 the whole priority.
fn del(ifindex: u32, prio: u16, handle: u32) -> Request {
    Request::DelFilter {
        ifindex,
        hook: Hook::Ingress,
        chain: 0,
        prio,
        protocol: Protocol::MplsUc,
        handle,
    }
}

/// From `have` to exactly `want` on a link: the new labels pass first, then
/// everything else is dropped, last the old labels go.
pub fn converge(ifindex: u32, have: &Installed, want: &BTreeSet<u32>) -> Vec<Request> {
    let mut out: Vec<Request> = want
        .difference(&have.pass)
        .map(|l| add(ifindex, PRIO_PASS, *l, Some(*l), Verdict::Ok))
        .collect();
    if !have.drop {
        out.push(add(ifindex, PRIO_DROP, 1, None, Verdict::Shot));
    }
    out.extend(
        have.pass
            .difference(want)
            .map(|l| del(ifindex, PRIO_PASS, *l)),
    );
    out
}

/// Puts what the guarded links let through now into `want`, so `converge`
/// only adds.
pub(super) fn keep(have: &BTreeMap<u32, Installed>, want: &mut HashMap<u32, BTreeSet<u32>>) {
    for (ifindex, i) in have.iter().filter(|(_, i)| i.drop) {
        want.entry(*ifindex).or_default().extend(&i.pass);
    }
}

/// Opens a link again: the drop filter goes first.
pub fn clear(ifindex: u32, have: &Installed) -> Vec<Request> {
    let mut out = Vec::new();
    if have.drop {
        out.push(del(ifindex, PRIO_DROP, 0));
    }
    if !have.pass.is_empty() {
        out.push(del(ifindex, PRIO_PASS, 0));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(chain: u32, prio: u16, handle: u32) -> FilterStats {
        FilterStats {
            chain,
            prio,
            handle,
            action: "gact".into(),
            cookie: Vec::new(),
            packets: 0,
            bytes: 0,
            index: 0,
        }
    }

    #[test]
    fn a_dump_reads_back_only_our_filters() {
        let rows = [
            row(0, 97, 5),
            row(0, 98, 100_000),
            row(0, 98, 100_001),
            row(0, 99, 1),
            row(0, 100, 1),
            row(1000, 98, 7),
        ];
        let got = installed(&rows);
        assert_eq!(got.pass, BTreeSet::from([100_000, 100_001]));
        assert!(got.drop);
        assert_eq!(installed(&rows[..1]), Installed::default());
    }

    #[test]
    fn a_guard_kept_loses_no_label_and_no_link() {
        let on = |pass: &[u32], drop| Installed {
            pass: pass.iter().copied().collect(),
            drop,
        };
        // Link 6 has no drop filter (a crash halfway): it is no guard.
        let have = BTreeMap::from([
            (4, on(&[100_000, 100_001], true)),
            (5, on(&[100_002], true)),
            (6, on(&[100_003], false)),
        ]);
        let mut want = HashMap::from([(4, BTreeSet::from([100_001, 100_004]))]);
        keep(&have, &mut want);
        assert_eq!(
            want,
            HashMap::from([
                (4, BTreeSet::from([100_000, 100_001, 100_004])),
                (5, BTreeSet::from([100_002]))
            ])
        );
        assert_eq!(converge(4, &have[&4], &want[&4]).len(), 1, "one label more");
    }

    #[test]
    fn labels_pass_before_the_drop_and_leave_after_it() {
        let want = BTreeSet::from([100_000, 100_002]);
        let first = converge(4, &Installed::default(), &want);
        let shape: Vec<(u16, u32, bool)> = first
            .iter()
            .map(|r| match r {
                Request::AddFilter(f) => {
                    assert_eq!((f.ifindex, f.chain, f.protocol), (4, 0, Protocol::MplsUc));
                    (f.prio, f.handle, f.replace)
                }
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            shape,
            [(98, 100_000, true), (98, 100_002, true), (99, 1, true)]
        );
        let have = Installed {
            pass: want,
            drop: true,
        };
        let next = converge(4, &have, &BTreeSet::from([100_002, 100_003]));
        assert_eq!(
            next,
            [
                add(4, 98, 100_003, Some(100_003), Verdict::Ok),
                del(4, 98, 100_000)
            ]
        );
        assert_eq!(converge(4, &have, &have.pass), []);
        // No label at all still closes the link.
        assert_eq!(
            converge(4, &Installed::default(), &BTreeSet::new()),
            [add(4, 99, 1, None, Verdict::Shot)]
        );
        assert_eq!(clear(4, &have), [del(4, 99, 0), del(4, 98, 0)]);
        assert_eq!(clear(4, &Installed::default()), []);
    }
}
