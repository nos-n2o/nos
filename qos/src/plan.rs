//! Pure: what a `qos-profile` becomes in tc. A class `c` (0 to 7, higher is
//! served first) is `skb->priority` `c` and band `7 - c` of one `ets` qdisc.
//! The ingress classifier writes `qos_mark(c)` (mark byte 3). `ip_forward`
//! overwrites `skb->priority` from the TOS after the ingress hook, so the
//! egress hook (before the qdisc) turns the mark back into the priority:
//! prio 20 resets it to 0, prio 21 sets it per class (`fw` on the mark), and
//! prios 22/23 rewrite the DSCP of a remarked class.

use nos_proto::schema::{Config, QosAqm, QosProfile, QosScheduler, QosTrust, QOS_CLASSES};
use nos_proto::{qos_mark, QOS_MARK_MASK};
use nos_tc::{
    handle, Action, ActionKind, Filter, FlowerKeys, Hook, Kind, Pedit, PeditFamily, Protocol,
    Qdisc, QdiscKind, Request, Verdict, QDISC_ROOT,
};

/// The ingress classifier's priority (`tc/CLAUDE.md`).
pub const CLASSIFY_PRIO: u16 = 9;
/// The egress priorities: reset, per class, remark IPv4, remark IPv6.
pub const RESET_PRIO: u16 = 20;
pub const PRIORITY_PRIO: u16 = 21;
pub const REMARK_PRIO_V4: u16 = 22;
pub const REMARK_PRIO_V6: u16 = 23;
/// DWRR bytes per round per unit of weight.
pub const QUANTUM_PER_WEIGHT: u32 = 1500;
/// The `ets` qdisc's major handle with and without a port shaper above it.
const ETS_UNDER_SHAPER: u16 = 2;
const ETS_ROOT: u16 = 1;

/// `(interface or aggregate name, profile)` of every attached interface.
pub fn wanted(cfg: &Config) -> Vec<(String, QosProfile)> {
    cfg.qos_profiles
        .iter()
        .flat_map(|p| {
            p.interfaces
                .iter()
                .map(move |i| (i.name.clone(), p.clone()))
        })
        .collect()
}

/// The band of a class.
pub fn band(class: u8) -> u8 {
    QOS_CLASSES - 1 - class
}

/// The major handle of the `ets` qdisc.
pub fn ets_major(p: &QosProfile) -> u16 {
    if p.port_shaper_rate.is_some() {
        ETS_UNDER_SHAPER
    } else {
        ETS_ROOT
    }
}

/// The handle of the class qdisc of `class`.
pub fn class_handle(p: &QosProfile, class: u8) -> u32 {
    handle(ets_major(p), u16::from(band(class)) + 1)
}

/// The handle of the `fq_codel` leaf of `class` (#2067): parent is the band
/// (unshaped) or the class `tbf`'s pseudo class (shaped, [`tbf_class`]).
pub fn leaf_handle(class: u8) -> u32 {
    handle(0x20 + u16::from(band(class)), 0)
}

/// The class a shaped band's `tbf` offers its child qdisc.
fn tbf_class(class: u8) -> u32 {
    handle(0x10 + u16::from(band(class)), 1)
}

/// kbit/s to bytes/s.
fn bytes_per_sec(kbit: u32) -> u64 {
    u64::from(kbit) * 125
}

/// A `tbf` for `kbit`/`burst`: the queue holds the burst plus 50 ms of traffic.
fn tbf(kbit: u32, burst: u32) -> QdiscKind {
    let rate = bytes_per_sec(kbit);
    let limit = u32::try_from(u64::from(burst) + rate / 20).unwrap_or(u32::MAX);
    QdiscKind::Tbf { rate, burst, limit }
}

/// The qdisc tree: `[tbf root] -> ets -> [tbf per shaped class]`. Replacing in
/// place keeps the counters and children of an unchanged qdisc.
pub fn qdiscs(ifindex: u32, profile: &QosProfile) -> Vec<Request> {
    let add = |parent, h, kind| {
        Request::AddQdisc(Qdisc {
            ifindex,
            parent,
            handle: h,
            kind,
        })
    };
    let mut out = Vec::new();
    let strict = u8::try_from(
        profile
            .classes
            .iter()
            .filter(|c| c.scheduler == QosScheduler::Strict)
            .count(),
    )
    .unwrap_or(u8::MAX);
    // Bands 0..strict are classes 7 down; the rest are DWRR.
    let quanta = (strict..QOS_CLASSES)
        .map(|b| u32::from(profile.class(band(b)).weight.unwrap_or(1)) * QUANTUM_PER_WEIGHT)
        .collect();
    let mut priomap = [0u8; 16];
    for (prio, slot) in priomap.iter_mut().enumerate() {
        *slot = band(u8::try_from(prio % 8).unwrap_or(0));
    }
    let ets = QdiscKind::Ets {
        strict,
        quanta,
        priomap,
    };
    let major = ets_major(profile);
    match (profile.port_shaper_rate, profile.port_shaper_burst) {
        (Some(rate), Some(burst)) => {
            out.push(add(QDISC_ROOT, handle(ETS_ROOT, 0), tbf(rate, burst)));
            out.push(add(handle(ETS_ROOT, 0), handle(major, 0), ets));
        }
        _ => out.push(add(QDISC_ROOT, handle(major, 0), ets)),
    }
    for class in 0..QOS_CLASSES {
        let parent = class_handle(profile, class);
        let settings = profile.class(class);
        let leaf = (settings.aqm == QosAqm::FqCodel).then(|| QdiscKind::FqCodel {
            // Mandatory with `aqm fq-codel` (the commit refuses without it).
            limit: settings.aqm_limit.unwrap_or(1),
            ecn: true,
            ce_threshold_us: settings.ecn_threshold,
        });
        let del = |parent| Request::DelQdisc {
            ifindex,
            parent,
            handle: 0,
        };
        match (settings.shaper_rate, settings.shaper_burst, leaf) {
            (Some(rate), Some(burst), Some(leaf)) => {
                out.push(add(
                    parent,
                    handle(0x10 + u16::from(band(class)), 0),
                    tbf(rate, burst),
                ));
                out.push(add(tbf_class(class), leaf_handle(class), leaf));
            }
            // A deleted `tbf` child becomes `noop`, and only a `tbf` replace
            // after it makes a new `bfifo` (`tbf_change`): the delete comes
            // first, the replace after it, or the class would drop everything.
            (Some(rate), Some(burst), None) => {
                out.push(del(tbf_class(class)));
                out.push(add(
                    parent,
                    handle(0x10 + u16::from(band(class)), 0),
                    tbf(rate, burst),
                ));
            }
            (_, _, Some(leaf)) => out.push(add(parent, leaf_handle(class), leaf)),
            // `ets` puts a default `pfifo` back under the band.
            _ => out.push(del(parent)),
        }
    }
    out
}

fn classify(class: u8) -> Vec<Action> {
    vec![
        Action::new(ActionKind::Classify {
            priority: u32::from(class),
            mark: qos_mark(class),
            mask: QOS_MARK_MASK,
            verdict: Verdict::Pipe,
        }),
        // Continue to the filters after ours (the ACL at prio 100).
        Action::new(ActionKind::Gact(Verdict::Unspec)),
    ]
}

/// Class 0 is the default priority: it needs a filter only when it is remarked
/// (the remark matches the class mark).
fn needs_filter(p: &QosProfile, class: u8) -> bool {
    class != 0 || p.remarks.iter().any(|r| r.class == 0)
}

fn classifier(
    ifindex: u32,
    protocol: Protocol,
    handle: u32,
    keys: FlowerKeys,
    class: u8,
) -> Request {
    Request::AddFilter(Filter {
        ifindex,
        hook: Hook::Ingress,
        chain: 0,
        prio: CLASSIFY_PRIO,
        protocol,
        handle,
        kind: Kind::Flower(keys),
        actions: classify(class),
        replace: false,
    })
}

/// The ingress prio 9 filters of the trust: one per (DSCP, family) or per PCP.
pub fn ingress(ifindex: u32, p: &QosProfile) -> Vec<Request> {
    let mut v = Vec::new();
    match p.trust {
        QosTrust::None => {}
        QosTrust::Dscp => {
            for dscp in 0..=63u8 {
                let class = p.class_of_dscp(dscp);
                if !needs_filter(p, class) {
                    continue;
                }
                for (n, eth_type) in [0x0800u16, 0x86DD].into_iter().enumerate() {
                    let keys = FlowerKeys {
                        eth_type: Some(eth_type),
                        ip_tos: Some(dscp),
                        ..FlowerKeys::default()
                    };
                    let h = u32::from(dscp) * 2 + u32::try_from(n).unwrap_or(0) + 1;
                    v.push(classifier(ifindex, Protocol::All, h, keys, class));
                }
            }
        }
        QosTrust::Pcp => {
            for pcp in 0..=7u8 {
                let class = p.class_of_pcp(pcp);
                if needs_filter(p, class) {
                    let keys = FlowerKeys {
                        vlan_prio: Some(pcp),
                        ..FlowerKeys::default()
                    };
                    v.push(classifier(
                        ifindex,
                        Protocol::Dot1Q,
                        u32::from(pcp) + 1,
                        keys,
                        class,
                    ));
                }
            }
        }
    }
    v
}

fn egress_filter(
    ifindex: u32,
    prio: u16,
    protocol: Protocol,
    handle: u32,
    kind: Kind,
    actions: Vec<Action>,
) -> Request {
    Request::AddFilter(Filter {
        ifindex,
        hook: Hook::Egress,
        chain: 0,
        prio,
        protocol,
        handle,
        kind,
        actions,
        replace: false,
    })
}

/// `skbedit priority`, the mark untouched, then on to the next filter.
fn set_priority(class: u8) -> Action {
    Action::new(ActionKind::Classify {
        priority: u32::from(class),
        mark: 0,
        mask: 0,
        verdict: Verdict::Unspec,
    })
}

/// The egress filters: priority from the class mark, then the DSCP rewrites.
pub fn egress(ifindex: u32, p: &QosProfile) -> Vec<Request> {
    // Unmarked packets are class 0, whatever `ip_forward` made of their priority.
    let mut v = vec![egress_filter(
        ifindex,
        RESET_PRIO,
        Protocol::All,
        1,
        Kind::Flower(FlowerKeys::default()),
        vec![set_priority(0)],
    )];
    for class in 1..QOS_CLASSES {
        v.push(egress_filter(
            ifindex,
            PRIORITY_PRIO,
            Protocol::All,
            qos_mark(class),
            Kind::Fw {
                mask: QOS_MARK_MASK,
            },
            vec![set_priority(class)],
        ));
    }
    for r in &p.remarks {
        for (prio, protocol, family) in [
            (REMARK_PRIO_V4, Protocol::Ip, PeditFamily::Ip),
            (REMARK_PRIO_V6, Protocol::Ipv6, PeditFamily::Ipv6),
        ] {
            v.push(egress_filter(
                ifindex,
                prio,
                protocol,
                qos_mark(r.class),
                Kind::Fw {
                    mask: QOS_MARK_MASK,
                },
                vec![
                    Action::new(ActionKind::Pedit(Pedit::Dscp {
                        value: r.value,
                        family,
                    })),
                    Action::new(ActionKind::Gact(Verdict::Unspec)),
                ],
            ));
        }
    }
    v
}

/// Removes our filters before a rewrite or at teardown (a missing priority is tolerated).
pub fn clear_filters(ifindex: u32) -> Vec<Request> {
    let del = |hook, prio, protocol| Request::DelFilter {
        ifindex,
        hook,
        chain: 0,
        prio,
        protocol,
        handle: 0,
    };
    vec![
        del(Hook::Ingress, CLASSIFY_PRIO, Protocol::All),
        del(Hook::Ingress, CLASSIFY_PRIO, Protocol::Dot1Q),
        del(Hook::Egress, RESET_PRIO, Protocol::All),
        del(Hook::Egress, PRIORITY_PRIO, Protocol::All),
        del(Hook::Egress, REMARK_PRIO_V4, Protocol::Ip),
        del(Hook::Egress, REMARK_PRIO_V6, Protocol::Ipv6),
    ]
}

/// Everything to apply one interface, in order.
pub fn apply(ifindex: u32, p: &QosProfile) -> Vec<Request> {
    let mut v = vec![Request::Clsact { ifindex }];
    v.extend(clear_filters(ifindex));
    v.extend(qdiscs(ifindex, p));
    v.extend(ingress(ifindex, p));
    v.extend(egress(ifindex, p));
    v
}

/// Everything to remove one interface's `QoS`.
pub fn teardown(ifindex: u32) -> Vec<Request> {
    let mut v = clear_filters(ifindex);
    v.push(Request::DelQdisc {
        ifindex,
        parent: QDISC_ROOT,
        handle: 0,
    });
    v
}

#[cfg(test)]
mod tests {
    use nos_proto::schema::{QosAqm, QosClass, QosDscpMap, QosInterface, QosRemark};

    use super::*;

    fn profile() -> QosProfile {
        QosProfile {
            name: "q".into(),
            trust: QosTrust::Dscp,
            interfaces: vec![QosInterface {
                name: "eth1".into(),
            }],
            classes: vec![
                QosClass {
                    id: 7,
                    scheduler: QosScheduler::Strict,
                    ..QosClass::default()
                },
                QosClass {
                    id: 1,
                    weight: Some(3),
                    shaper_rate: Some(8000),
                    shaper_burst: Some(10_000),
                    ..QosClass::default()
                },
            ],
            dscp_map: vec![QosDscpMap { dscp: 46, class: 7 }],
            remarks: vec![QosRemark {
                class: 7,
                value: 40,
            }],
            ..QosProfile::default()
        }
    }

    #[test]
    fn the_tree_has_a_strict_band_weights_and_a_shaper() {
        let p = profile();
        let r = qdiscs(4, &p);
        let Request::AddQdisc(root) = &r[0] else {
            panic!()
        };
        assert_eq!((root.parent, root.handle), (QDISC_ROOT, handle(1, 0)));
        let QdiscKind::Ets {
            strict,
            quanta,
            priomap,
        } = &root.kind
        else {
            panic!()
        };
        assert_eq!(*strict, 1);
        assert_eq!(quanta.len(), 7);
        // class 1 is band 6: the sixth DWRR band, weight 3.
        assert_eq!(quanta[5], 3 * QUANTUM_PER_WEIGHT);
        assert_eq!(quanta[0], QUANTUM_PER_WEIGHT);
        assert_eq!((priomap[7], priomap[0], priomap[8]), (0, 7, 7));
        let shapers: Vec<_> = r
            .iter()
            .filter_map(|x| match x {
                Request::AddQdisc(q) if matches!(q.kind, QdiscKind::Tbf { .. }) => Some(q),
                _ => None,
            })
            .collect();
        assert_eq!(shapers.len(), 1);
        assert_eq!(shapers[0].parent, class_handle(&p, 1));
        assert_eq!(
            r.iter()
                .filter(|x| matches!(x, Request::DelQdisc { .. }))
                .count(),
            8,
            "seven unshaped bands, and the shaped class's tbf child (aqm none)"
        );
    }

    fn aqm_class(id: u8, shaped: bool, ecn: Option<u32>) -> QosClass {
        QosClass {
            id,
            shaper_rate: shaped.then_some(1000),
            shaper_burst: shaped.then_some(5000),
            aqm: QosAqm::FqCodel,
            aqm_limit: Some(100),
            ecn_threshold: ecn,
            ..QosClass::default()
        }
    }

    /// #2067: the leaf sits under the band (unshaped) or under the class
    /// `tbf` (shaped); the `tbf` replace comes before the leaf.
    #[test]
    fn an_aqm_class_gets_an_fq_codel_leaf_under_its_band_or_its_tbf() {
        let mut p = profile();
        p.classes = vec![aqm_class(3, true, Some(2000)), aqm_class(4, false, None)];
        let r = qdiscs(4, &p);
        let leaf = |class| {
            r.iter().position(|x| match x {
                Request::AddQdisc(q) => q.handle == leaf_handle(class),
                _ => false,
            })
        };
        let Request::AddQdisc(shaped) = &r[leaf(3).unwrap()] else {
            panic!()
        };
        assert_eq!(shaped.parent, handle(0x10 + u16::from(band(3)), 1));
        assert_eq!(
            shaped.kind,
            QdiscKind::FqCodel {
                limit: 100,
                ecn: true,
                ce_threshold_us: Some(2000)
            }
        );
        let tbf_at = r
            .iter()
            .position(
                |x| matches!(x, Request::AddQdisc(q) if matches!(q.kind, QdiscKind::Tbf { .. })),
            )
            .unwrap();
        assert!(tbf_at < leaf(3).unwrap(), "tbf first, leaf under it");
        let Request::AddQdisc(plain) = &r[leaf(4).unwrap()] else {
            panic!()
        };
        assert_eq!(plain.parent, class_handle(&p, 4));
        assert_eq!(
            plain.kind,
            QdiscKind::FqCodel {
                limit: 100,
                ecn: true,
                ce_threshold_us: None
            }
        );
    }

    /// A shaped class without `aqm` deletes the `tbf`'s child before the
    /// `tbf` replace (a deleted child is `noop` and only `tbf_change` makes a
    /// new `bfifo`); an unshaped one deletes the band's child.
    #[test]
    fn dropping_aqm_deletes_the_leaf_before_the_tbf_replace() {
        let p = profile();
        let r = qdiscs(4, &p);
        let shaped_band = band(1);
        let del = r
            .iter()
            .position(|x| {
                matches!(x, Request::DelQdisc { parent, .. }
                    if *parent == handle(0x10 + u16::from(shaped_band), 1))
            })
            .unwrap();
        let tbf = r
            .iter()
            .position(
                |x| matches!(x, Request::AddQdisc(q) if matches!(q.kind, QdiscKind::Tbf { .. })),
            )
            .unwrap();
        assert_eq!(del + 1, tbf);
        assert!(r.iter().any(
            |x| matches!(x, Request::DelQdisc { parent, .. } if *parent == class_handle(&p, 2))
        ));
    }

    #[test]
    fn a_port_shaper_goes_above_the_ets() {
        let mut p = profile();
        p.port_shaper_rate = Some(1000);
        p.port_shaper_burst = Some(5000);
        let r = qdiscs(4, &p);
        let (Request::AddQdisc(a), Request::AddQdisc(b)) = (&r[0], &r[1]) else {
            panic!()
        };
        assert!(matches!(a.kind, QdiscKind::Tbf { rate: 125_000, .. }));
        assert_eq!((b.parent, b.handle), (handle(1, 0), handle(2, 0)));
        assert_eq!(class_handle(&p, 7), handle(2, 1));
    }

    #[test]
    fn trust_dscp_classifies_both_families_and_skips_class_zero() {
        let p = profile();
        let r = ingress(4, &p);
        // dscp 8..=63 are classes 1..=7 (46 is 7): 56 values, two families.
        assert_eq!(r.len(), 56 * 2);
        let mut p = profile();
        p.remarks = vec![QosRemark { class: 0, value: 8 }];
        assert_eq!(
            ingress(4, &p).len(),
            64 * 2,
            "class 0 is remarked: it needs the mark"
        );
        p.trust = QosTrust::None;
        assert_eq!(ingress(4, &p).len(), 0);
    }

    #[test]
    fn trust_pcp_uses_the_vlan_priority() {
        let mut p = profile();
        p.trust = QosTrust::Pcp;
        p.remarks.clear();
        let r = ingress(4, &p);
        assert_eq!(r.len(), 7);
        let Request::AddFilter(f) = &r[0] else {
            panic!()
        };
        assert_eq!(f.protocol, Protocol::Dot1Q);
    }

    #[test]
    fn a_remark_matches_the_class_mark_and_falls_through() {
        let r = egress(4, &profile());
        // reset, 7 class filters, one remark per family.
        assert_eq!(r.len(), 1 + 7 + 2);
        let Request::AddFilter(c5) = &r[5] else {
            panic!()
        };
        assert_eq!((c5.prio, c5.handle), (PRIORITY_PRIO, 6 << 24));
        assert!(matches!(
            c5.actions[0].kind,
            ActionKind::Classify {
                priority: 5,
                mask: 0,
                ..
            }
        ));
        let Request::AddFilter(f) = &r[8] else {
            panic!()
        };
        assert_eq!(f.handle, 8 << 24);
        assert_eq!(f.actions.len(), 2);
        assert_eq!(f.actions[1].kind, ActionKind::Gact(Verdict::Unspec));
    }

    #[test]
    fn apply_and_teardown_are_ordered() {
        let p = profile();
        let a = apply(4, &p);
        assert!(matches!(a[0], Request::Clsact { .. }));
        assert!(matches!(a[1], Request::DelFilter { .. }));
        assert!(matches!(a.last(), Some(Request::AddFilter(_))));
        let t = teardown(4);
        assert!(matches!(t.last(), Some(Request::DelQdisc { .. })));
        let cfg = Config {
            qos_profiles: vec![p],
            ..Config::default()
        };
        assert_eq!(wanted(&cfg)[0].0, "eth1");
    }
}
