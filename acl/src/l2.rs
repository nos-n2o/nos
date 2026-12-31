//! Storm control (#1778), port mirroring (#1777) and sFlow sampling (#1800)
//! as chain-0 filters (pure): prio 4 mirrors a device's frames, prios 5 to 7
//! police broadcast and multicast, prio 8 samples to psample. Chain 0 is
//! shared with the ACL entry (prio 100), flowspec (10 to 97), the label guard of `nos-ribd` (98, 99), `nos-interfaced`
//! (1, 3): the priorities here are free.

use nos_tc::{
    Action, ActionKind, Filter, FilterStats, FlowerKeys, Kind, Protocol, RateUnit, Request, Verdict,
};

use crate::driver::Direction;

/// The mirror filter (both hooks).
pub const PRIO_MIRROR: u16 = 4;
/// Broadcast storm control (ingress).
pub const PRIO_BROADCAST: u16 = 5;
/// IPv4 multicast MACs (`01:00:5e`/25), storm control.
pub const PRIO_MULTICAST4: u16 = 6;
/// IPv6 multicast MACs (`33:33`/16), storm control.
pub const PRIO_MULTICAST6: u16 = 7;
/// sFlow ingress sampling: after the storm filters, before flowspec and the ACL.
pub const PRIO_SFLOW: u16 = 8;
/// Bytes of a sampled packet handed to psample (the sFlow header record).
pub const SFLOW_TRUNC: u32 = 128;

/// Cookie of the police action: its count is every frame of the class.
pub const POLICE_COOKIE: &[u8] = b"sp";
/// Cookie of the `gact drop` after it: its count is the dropped frames.
pub const DROP_COOKIE: &[u8] = b"sd";

/// What a storm filter matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StormClass {
    /// `ff:ff:ff:ff:ff:ff`.
    Broadcast,
    /// IPv4 multicast MACs.
    Multicast4,
    /// IPv6 multicast MACs. The two ranges are disjoint from each other and
    /// from broadcast, so a frame is never counted twice.
    Multicast6,
}

impl StormClass {
    /// The chain-0 priority.
    pub fn prio(self) -> u16 {
        match self {
            StormClass::Broadcast => PRIO_BROADCAST,
            StormClass::Multicast4 => PRIO_MULTICAST4,
            StormClass::Multicast6 => PRIO_MULTICAST6,
        }
    }

    /// The class of storm priority `prio`.
    pub fn of_prio(prio: u16) -> Option<Self> {
        [Self::Broadcast, Self::Multicast4, Self::Multicast6]
            .into_iter()
            .find(|c| c.prio() == prio)
    }

    /// `broadcast` or `multicast` (the config's two classes).
    pub fn name(self) -> &'static str {
        match self {
            StormClass::Broadcast => "broadcast",
            _ => "multicast",
        }
    }

    fn keys(self) -> FlowerKeys {
        let eth_dst = match self {
            StormClass::Broadcast => ([0xff; 6], None),
            StormClass::Multicast4 => (
                [0x01, 0x00, 0x5e, 0, 0, 0],
                Some([0xff, 0xff, 0xff, 0x80, 0, 0]),
            ),
            StormClass::Multicast6 => ([0x33, 0x33, 0, 0, 0, 0], Some([0xff, 0xff, 0, 0, 0, 0])),
        };
        FlowerKeys {
            eth_dst: Some(eth_dst),
            ..FlowerKeys::default()
        }
    }
}

/// One filter this module holds on a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L2Filter {
    /// Copies every frame to each destination ifindex, then goes on.
    Mirror(Vec<u32>),
    /// Police `rate` packets per second, `burst` packets; the excess drops.
    Storm {
        class: StormClass,
        rate: u32,
        burst: u32,
    },
    /// sFlow: one packet in `rate` goes to psample group
    /// `SFLOW_PSAMPLE_GROUP`, then classification goes on.
    Sflow { rate: u32 },
}

/// The cookie of a mirror action: its destination ifindex.
pub fn mirror_cookie(dest: u32) -> Vec<u8> {
    dest.to_be_bytes().to_vec()
}

/// The `AddFilter` requests of `filter` at `prio` on `ifindex`/`dir`.
pub fn requests(ifindex: u32, dir: Direction, prio: u16, filter: &L2Filter) -> Vec<Request> {
    let (keys, actions) = match filter {
        L2Filter::Mirror(dests) => (
            FlowerKeys::default(),
            dests
                .iter()
                .map(|d| Action {
                    kind: ActionKind::Mirror { ifindex: *d },
                    cookie: mirror_cookie(*d),
                })
                // Unspec: counted, then the storm filters and the ACL run.
                .chain([Action::new(ActionKind::Gact(Verdict::Unspec))])
                .collect(),
        ),
        L2Filter::Sflow { rate } => (
            FlowerKeys::default(),
            vec![
                Action::new(ActionKind::Sample {
                    rate: *rate,
                    trunc: SFLOW_TRUNC,
                    group: nos_proto::SFLOW_PSAMPLE_GROUP,
                }),
                // Unspec: counted, then the storm filters, flowspec and the ACL run.
                Action::new(ActionKind::Gact(Verdict::Unspec)),
            ],
        ),
        L2Filter::Storm { class, rate, burst } => (
            class.keys(),
            vec![
                Action {
                    kind: ActionKind::PoliceStorm {
                        rate: u64::from(*rate),
                        burst: *burst,
                        unit: RateUnit::Packets,
                    },
                    cookie: POLICE_COOKIE.to_vec(),
                },
                Action {
                    kind: ActionKind::Gact(Verdict::Shot),
                    cookie: DROP_COOKIE.to_vec(),
                },
            ],
        ),
    };
    vec![Request::AddFilter(Filter {
        ifindex,
        hook: dir.hook(),
        chain: 0,
        prio,
        protocol: Protocol::All,
        handle: 0,
        kind: Kind::Flower(keys),
        actions,
        replace: false,
    })]
}

/// Deletes everything at priority `prio` (all our filters use `Protocol::All`).
pub fn delete(ifindex: u32, dir: Direction, prio: u16) -> Request {
    Request::DelFilter {
        ifindex,
        hook: dir.hook(),
        chain: 0,
        prio,
        protocol: Protocol::All,
        handle: 0,
    }
}

fn ours(r: &FilterStats) -> bool {
    r.chain == 0 && (PRIO_MIRROR..=PRIO_SFLOW).contains(&r.prio)
}

/// The priorities of `rows` (a chain-0 dump) holding our filters.
pub fn prios_from(rows: &[FilterStats]) -> Vec<u16> {
    let mut v: Vec<u16> = rows.iter().filter(|r| ours(r)).map(|r| r.prio).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// `(frames of the class, frames dropped)` at storm priority `prio`.
pub fn storm_counts(rows: &[FilterStats], prio: u16) -> (u64, u64) {
    let at = |cookie: &[u8]| {
        rows.iter()
            .filter(|r| r.chain == 0 && r.prio == prio && r.cookie == cookie)
            .map(|r| r.packets)
            .sum()
    };
    (at(POLICE_COOKIE), at(DROP_COOKIE))
}

/// `(packets, bytes)` copied to each destination ifindex of the mirror filter.
pub fn mirror_counts(rows: &[FilterStats]) -> std::collections::BTreeMap<u32, (u64, u64)> {
    rows.iter()
        .filter(|r| r.chain == 0 && r.prio == PRIO_MIRROR && r.action == "mirred")
        .filter_map(|r| {
            let d = u32::from_be_bytes(<[u8; 4]>::try_from(r.cookie.as_slice()).ok()?);
            Some((d, (r.packets, r.bytes)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn sflow_samples_then_falls_through() {
        let f = L2Filter::Sflow { rate: 4096 };
        let [Request::AddFilter(r)] = &requests(3, Direction::In, PRIO_SFLOW, &f)[..] else {
            panic!("one add");
        };
        assert_eq!((r.prio, r.chain, r.ifindex), (8, 0, 3));
        assert_eq!(
            r.actions[0].kind,
            ActionKind::Sample {
                rate: 4096,
                trunc: SFLOW_TRUNC,
                group: nos_proto::SFLOW_PSAMPLE_GROUP
            }
        );
        assert_eq!(r.actions[1].kind, ActionKind::Gact(Verdict::Unspec));
        let rows = vec![FilterStats {
            chain: 0,
            prio: PRIO_SFLOW,
            ..FilterStats::default()
        }];
        assert_eq!(prios_from(&rows), [8], "an old sflow filter is adopted");
    }

    #[test]
    fn delete_names_the_priority_and_the_storm_classes_are_named() {
        let Request::DelFilter {
            prio,
            protocol,
            handle,
            ..
        } = delete(3, Direction::Out, 6)
        else {
            panic!("a delete");
        };
        assert_eq!((prio, protocol, handle), (6, Protocol::All, 0));
        assert_eq!(StormClass::Broadcast.name(), "broadcast");
        assert_eq!(StormClass::Multicast6.name(), "multicast");
        assert_eq!(StormClass::Multicast6.prio(), PRIO_MULTICAST6);
        let rows = [row(7, "gact", DROP_COOKIE, 1), row(100, "gact", &[], 1)];
        assert_eq!(prios_from(&rows), [7]);
    }

    use nos_tc::Hook;

    use super::*;

    fn row(prio: u16, action: &str, cookie: &[u8], packets: u64) -> FilterStats {
        FilterStats {
            chain: 0,
            prio,
            handle: 1,
            action: action.into(),
            cookie: cookie.to_vec(),
            packets,
            bytes: packets * 60,
            index: 0,
        }
    }

    #[test]
    fn storm_filters_police_then_drop_with_two_cookies() {
        let f = L2Filter::Storm {
            class: StormClass::Multicast4,
            rate: 100,
            burst: 10,
        };
        let [Request::AddFilter(r)] = &requests(3, Direction::In, 6, &f)[..] else {
            panic!("one request");
        };
        assert_eq!(r.prio, 6);
        assert_eq!(r.hook, Hook::Ingress);
        assert_eq!(r.protocol, Protocol::All);
        assert_eq!(r.actions.len(), 2);
        assert_eq!(r.actions[0].cookie, POLICE_COOKIE);
        assert_eq!(r.actions[1].kind, ActionKind::Gact(Verdict::Shot));
        let Kind::Flower(k) = &r.kind else { panic!() };
        assert_eq!(
            k.eth_dst,
            Some(([1, 0, 0x5e, 0, 0, 0], Some([0xff, 0xff, 0xff, 0x80, 0, 0])))
        );
    }

    #[test]
    fn mirror_copies_to_each_destination_then_continues() {
        let f = L2Filter::Mirror(vec![7, 9]);
        let [Request::AddFilter(r)] = &requests(3, Direction::Out, PRIO_MIRROR, &f)[..] else {
            panic!("one request");
        };
        assert_eq!(r.hook, Hook::Egress);
        assert_eq!(r.actions.len(), 3);
        assert_eq!(r.actions[0].kind, ActionKind::Mirror { ifindex: 7 });
        assert_eq!(r.actions[1].cookie, 9u32.to_be_bytes());
        assert_eq!(r.actions[2].kind, ActionKind::Gact(Verdict::Unspec));
    }

    #[test]
    fn counters_and_sweep_read_by_cookie() {
        let rows = vec![
            row(5, "police", POLICE_COOKIE, 100),
            row(5, "gact", DROP_COOKIE, 90),
            row(4, "mirred", &7u32.to_be_bytes(), 12),
            row(4, "gact", &[], 12),
            row(100, "gact", &[0, 0, 3, 232], 1),
            row(10, "gact", &[0, 0, 0, 0], 1),
        ];
        assert_eq!(storm_counts(&rows, 5), (100, 90));
        assert_eq!(storm_counts(&rows, 6), (0, 0));
        assert_eq!(mirror_counts(&rows)[&7], (12, 720));
        assert_eq!(prios_from(&rows), [4, 5]);
        assert_eq!(StormClass::of_prio(7), Some(StormClass::Multicast6));
        assert_eq!(StormClass::of_prio(4), None);
    }
}
