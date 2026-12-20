//! Pure: the `show qos` view from what the daemon applied and the kernel's
//! class counters.

use nos_proto::schema::{QosProfile, QosScheduler, QosTrust, QOS_CLASSES};
use nos_proto::{QosClassStatus, QosInterfaceStatus, QosStatus};
use nos_tc::ClassStats;

use crate::plan::class_handle;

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
pub fn interface(a: &Attached, stats: &[ClassStats]) -> QosInterfaceStatus {
    let classes = (0..QOS_CLASSES)
        .rev()
        .map(|c| {
            let s = a.profile.class(c);
            let k = stats
                .iter()
                .find(|k| k.kind == "ets" && k.handle == class_handle(&a.profile, c));
            QosClassStatus {
                class: c,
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
pub fn build(att: &[Attached], classes_of: impl Fn(u32) -> Vec<ClassStats>) -> QosStatus {
    QosStatus {
        interfaces: att
            .iter()
            .map(|a| {
                let stats = match a.ifindex {
                    Some(i) if a.applied => classes_of(i),
                    _ => Vec::new(),
                };
                interface(a, &stats)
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
        let s = build(std::slice::from_ref(&a), |i| {
            assert_eq!(i, 3);
            stats.clone()
        });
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
        let s = build(&[b], |_| panic!("no read"));
        assert!(!s.interfaces[0].applied);
    }
}
