//! Pure: the `show qos` view from what the daemon applied and the kernel's
//! class counters.

use nos_proto::schema::QosAqm;
use nos_proto::schema::{QosProfile, QosScheduler, QosTrust, QOS_CLASSES};
use nos_proto::{QosClassStatus, QosInterfaceStatus, QosStatus};
use nos_tc::{ClassStats, QdiscStats};

use crate::plan::{class_handle, leaf_handle};

/// One attached interface as the daemon knows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Attached {
    pub name: String,
    pub ifindex: Option<u32>,
    pub profile: QosProfile,
    /// The qdiscs were installed for this ifindex and profile.
    pub applied: bool,
}

fn trust(t: QosTrust) -> &'static str {
    match t {
        QosTrust::None => "none",
        QosTrust::Dscp => "dscp",
        QosTrust::Pcp => "pcp",
    }
}

/// The view of one interface; `stats` are its device's classes.
pub fn interface(a: &Attached, stats: &[ClassStats], qdiscs: &[QdiscStats]) -> QosInterfaceStatus {
    let classes = (0..QOS_CLASSES)
        .rev()
        .map(|c| {
            let s = a.profile.class(c);
            let k = stats
                .iter()
                .find(|k| k.kind == "ets" && k.handle == class_handle(&a.profile, c));
            // The marks live only in the leaf's xstats; drops and backlog
            // already reach every ancestor, the class read has them.
            let leaf = qdiscs
                .iter()
                .filter(|_| s.aqm == QosAqm::FqCodel)
                .find(|q| q.kind == "fq_codel" && q.handle == leaf_handle(c));
            QosClassStatus {
                class: c,
                aqm: match s.aqm {
                    QosAqm::None => "none",
                    QosAqm::FqCodel => "fq-codel",
                }
                .into(),
                aqm_limit: s.aqm_limit,
                ecn_marked: leaf.map_or(0, |q| q.ecn_mark),
                ce_marked: leaf.map_or(0, |q| q.ce_mark),
                scheduler: match s.scheduler {
                    QosScheduler::Strict => "strict",
                    QosScheduler::Dwrr => "dwrr",
                }
                .into(),
                shaper_rate: s.shaper_rate.map(u64::from),
                packets: k.map_or(0, |k| k.packets),
                bytes: k.map_or(0, |k| k.bytes),
                drops: k.map_or(0, |k| k.drops),
                overlimits: k.map_or(0, |k| k.overlimits),
                backlog: k.map_or(0, |k| k.backlog),
            }
        })
        .collect();
    QosInterfaceStatus {
        interface: a.name.clone(),
        profile: a.profile.name.clone(),
        trust: trust(a.profile.trust).into(),
        port_shaper_rate: a.profile.port_shaper_rate.map(u64::from),
        applied: a.applied,
        classes,
    }
}

/// The whole status, `classes_of` reading a device's class counters.
pub fn build(
    att: &[Attached],
    classes_of: impl Fn(u32) -> Vec<ClassStats>,
    qdiscs_of: impl Fn(u32) -> Vec<QdiscStats>,
) -> QosStatus {
    QosStatus {
        interfaces: att
            .iter()
            .map(|a| {
                let (stats, qdiscs) = match a.ifindex {
                    Some(i) if a.applied => (classes_of(i), qdiscs_of(i)),
                    _ => (Vec::new(), Vec::new()),
                };
                interface(a, &stats, &qdiscs)
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use nos_proto::schema::QosClass;

    use super::*;

    #[test]
    fn counters_land_on_their_class() {
        let profile = QosProfile {
            name: "q".into(),
            classes: vec![QosClass {
                id: 5,
                scheduler: QosScheduler::Strict,
                ..QosClass::default()
            }],
            ..QosProfile::default()
        };
        let a = Attached {
            name: "eth1".into(),
            ifindex: Some(3),
            profile: profile.clone(),
            applied: true,
        };
        let stats = vec![ClassStats {
            handle: class_handle(&profile, 5),
            kind: "ets".into(),
            packets: 9,
            bytes: 900,
            drops: 1,
            ..ClassStats::default()
        }];
        let s = build(
            std::slice::from_ref(&a),
            |i| {
                assert_eq!(i, 3);
                stats.clone()
            },
            |_| Vec::new(),
        );
        let c = &s.interfaces[0].classes;
        assert_eq!(c.len(), 8);
        assert_eq!(c[0].class, 7);
        let five = c.iter().find(|c| c.class == 5).unwrap();
        assert_eq!(
            (
                five.packets,
                five.bytes,
                five.drops,
                five.scheduler.as_str()
            ),
            (9, 900, 1, "strict")
        );
        assert_eq!(c.iter().map(|c| c.packets).sum::<u64>(), 9);
        // Not applied: no kernel read.
        let b = Attached {
            applied: false,
            ..a
        };
        let s = build(&[b], |_| panic!("no read"), |_| panic!("no read"));
        assert!(!s.interfaces[0].applied);
    }

    /// #2067: the marks come from the `fq_codel` leaf of the class, the rest
    /// from the `ets` class.
    #[test]
    fn marks_come_from_the_leaf() {
        let profile = QosProfile {
            name: "q".into(),
            classes: vec![QosClass {
                id: 3,
                aqm: QosAqm::FqCodel,
                aqm_limit: Some(100),
                ..QosClass::default()
            }],
            ..QosProfile::default()
        };
        let a = Attached {
            name: "eth1".into(),
            ifindex: Some(3),
            profile,
            applied: true,
        };
        let q = |handle, kind: &str, ecn, ce| QdiscStats {
            handle,
            kind: kind.into(),
            ecn_mark: ecn,
            ce_mark: ce,
            ..QdiscStats::default()
        };
        let s = build(
            &[a],
            |_| Vec::new(),
            |_| {
                vec![
                    q(leaf_handle(3), "fq_codel", 4, 9),
                    q(leaf_handle(2), "fq_codel", 100, 100),
                    q(leaf_handle(3), "tbf", 7, 7),
                ]
            },
        );
        let c = |n| {
            s.interfaces[0]
                .classes
                .iter()
                .find(|c| c.class == n)
                .unwrap()
                .clone()
        };
        let three = c(3);
        assert_eq!(
            (
                three.aqm.as_str(),
                three.aqm_limit,
                three.ecn_marked,
                three.ce_marked
            ),
            ("fq-codel", Some(100), 4, 9)
        );
        let two = c(2);
        assert_eq!(
            (two.aqm.as_str(), two.ecn_marked, two.ce_marked),
            ("none", 0, 0)
        );
    }
}
