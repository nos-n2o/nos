//! The label guard (RFC 4364 sections 10 b and 13.1, #2072): Linux has one
//! label table per network namespace, so an external neighbour on a link with
//! `mpls input` could send any label, a VRF's included. On such a link one tc
//! ingress filter per label given to the neighbour passes and one drops every
//! other MPLS packet. Pure; `linux.rs` sends the requests.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rtnetlink::packet_route::route::{RouteAttribute, RouteMessage, RouteProtocol};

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
/// only adds. Without `all` only the links that `want` does not name.
pub(super) fn keep(
    have: &BTreeMap<u32, Installed>,
    want: &mut HashMap<u32, BTreeSet<u32>>,
    all: bool,
) {
    for (ifindex, i) in have.iter().filter(|(_, i)| i.drop) {
        if all || !want.contains_key(ifindex) {
            want.entry(*ifindex).or_default().extend(&i.pass);
        }
    }
}

/// The link of the FIB entry that covers an address, if the address is
/// directly connected there: a route of the kernel's own, from an interface
/// address. With the link down a default or IGP route covers the peer, maybe
/// without a gateway: that link is not the peer's.
pub(super) fn connected_link(route: &RouteMessage) -> Option<u32> {
    if route.header.protocol != RouteProtocol::Kernel {
        return None;
    }
    route.attributes.iter().find_map(|a| match a {
        RouteAttribute::Oif(i) => Some(*i),
        _ => None,
    })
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
    fn only_a_connected_route_names_the_link_of_a_peer() {
        let route = |protocol, ifindex| {
            let mut m = RouteMessage::default();
            m.header.protocol = protocol;
            m.attributes = vec![RouteAttribute::Oif(ifindex)];
            m
        };
        assert_eq!(connected_link(&route(RouteProtocol::Kernel, 4)), Some(4));
        // A device-only default route has no gateway either.
        assert_eq!(connected_link(&route(RouteProtocol::Static, 5)), None);
        assert_eq!(connected_link(&route(RouteProtocol::Other(201), 5)), None);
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
        let mut others = want.clone();
        keep(&have, &mut others, false);
        assert_eq!(others[&4], want[&4], "a link that is named is exact");
        assert_eq!(others[&5], have[&5].pass);
        keep(&have, &mut want, true);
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
