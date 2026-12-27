//! Egress `QoS` (`qos-profile`, #1804): ingress classification (DSCP, PCP, or an
//! ACL `set-class`) into eight classes, an `ets` scheduler and optional `tbf`
//! shapers on each attached interface's egress, and a DSCP remark. `nos-qosd`
//! owns the qdiscs and the classifier; `nos-acld` sets the class of an ACL rule.

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::unique_key_in;

use super::Config;

/// Classes are `0..QOS_CLASSES`; a higher class is a higher priority.
pub const QOS_CLASSES: u8 = 8;
/// Largest DWRR weight.
pub const QOS_WEIGHT_MAX: u8 = 100;
/// Largest DSCP.
pub const DSCP_MAX: u8 = 63;
/// Largest PCP.
pub const PCP_MAX: u8 = 7;

/// What the ingress classifier of an attached interface reads.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum QosTrust {
    /// Classify nothing (only an ACL `set-class` does).
    #[default]
    None,
    /// The IPv4 DSCP / IPv6 traffic class.
    Dscp,
    /// The 802.1Q priority of a tagged frame.
    Pcp,
}

/// Active queue management of a class (#2067).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum QosAqm {
    /// The plain FIFO.
    #[default]
    None,
    /// An `fq_codel` qdisc: marks ECT packets CE, drops the others.
    FqCodel,
}

/// How a class is served on egress.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum QosScheduler {
    /// Served by weight (deficit round robin).
    #[default]
    Dwrr,
    /// Always served before every lower class.
    Strict,
}

/// A DSCP value and the class it maps to.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct QosDscpMap {
    /// DSCP, 0 to 63; the key.
    #[cli(key)]
    pub dscp: u8,
    /// The class, 0 to 7.
    #[serde(default)]
    #[cli(topic = QosProfileDscpMapClass, words = "class")]
    pub class: u8,
}

/// A PCP value and the class it maps to.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct QosPcpMap {
    /// PCP, 0 to 7; the key.
    #[cli(key)]
    pub pcp: u8,
    /// The class, 0 to 7.
    #[serde(default)]
    #[cli(topic = QosProfilePcpMapClass, words = "class")]
    pub class: u8,
}

/// The egress settings of one class; a class not listed is `dwrr` weight 1.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct QosClass {
    /// Class, 0 to 7; the key.
    #[cli(key)]
    pub id: u8,
    /// Strict or weighted.
    #[serde(default)]
    #[cli(topic = QosProfileClassScheduler, words = "scheduler")]
    pub scheduler: QosScheduler,
    /// DWRR weight, 1 to 100 (`dwrr` only); unset is 1.
    #[serde(default)]
    #[cli(topic = QosProfileClassWeight, words = "weight")]
    pub weight: Option<u8>,
    /// Shaper rate in kilobits per second; needs `shaper-burst`.
    #[serde(default)]
    #[cli(topic = QosProfileClassShaperRate, words = "shaper-rate")]
    pub shaper_rate: Option<u32>,
    /// Shaper burst in bytes; needs `shaper-rate`.
    #[serde(default)]
    #[cli(topic = QosProfileClassShaperBurst, words = "shaper-burst")]
    pub shaper_burst: Option<u32>,
    /// Queue management: `none` or `fq-codel` (#2067).
    #[serde(default)]
    #[cli(topic = QosProfileClassAqm, words = "aqm")]
    pub aqm: QosAqm,
    /// Queue bound in packets (`aqm fq-codel` only, mandatory with it).
    #[serde(default)]
    #[cli(topic = QosProfileClassAqmLimit, words = "aqm-limit")]
    pub aqm_limit: Option<u32>,
    /// Mark CE above this queue delay in microseconds (`aqm fq-codel` only).
    #[serde(default)]
    #[cli(topic = QosProfileClassEcnThreshold, words = "ecn-threshold")]
    pub ecn_threshold: Option<u32>,
}

/// Packets of a class leave with this DSCP.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct QosRemark {
    /// Class, 0 to 7; the key.
    #[cli(key)]
    pub class: u8,
    /// The DSCP written on egress, 0 to 63.
    #[serde(default)]
    #[cli(topic = QosProfileRemarkDscp, words = "value")]
    pub value: u8,
}

/// One attached interface.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct QosInterface {
    /// Name of an `Interface` or `PortAggregate`; the key.
    #[cli(key)]
    pub name: String,
}

/// A named `QoS` profile.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
pub struct QosProfile {
    /// Profile name, 1 to 64 characters (letters, digits, `_`, `-`); the key.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.qos_profiles, |p| &p.name))
    )]
    #[cli(key)]
    pub name: String,

    /// What the ingress classifier reads.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfileTrust, words = "trust")]
    pub trust: QosTrust,

    /// DSCP to class (`trust dscp`); an unlisted DSCP maps to its precedence (`dscp / 8`).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfileDscpMap, words = "dscp-map")]
    pub dscp_map: Vec<QosDscpMap>,

    /// PCP to class (`trust pcp`); an unlisted PCP maps to itself.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfilePcpMap, words = "pcp-map")]
    pub pcp_map: Vec<QosPcpMap>,

    /// Per-class scheduler and shaper.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfileClass, words = "class")]
    pub classes: Vec<QosClass>,

    /// Whole-port shaper rate in kilobits per second; needs `port-shaper-burst`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfilePortShaperRate, words = "port-shaper-rate")]
    pub port_shaper_rate: Option<u32>,

    /// Whole-port shaper burst in bytes; needs `port-shaper-rate`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfilePortShaperBurst, words = "port-shaper-burst")]
    pub port_shaper_burst: Option<u32>,

    /// DSCP rewritten on egress, per class.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfileRemark, words = "remark")]
    pub remarks: Vec<QosRemark>,

    /// The interfaces the profile applies to (ingress classifier and egress scheduler).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = QosProfileInterface, words = "interface")]
    pub interfaces: Vec<QosInterface>,
}

impl QosProfile {
    /// The class of a DSCP: its map entry, else its precedence.
    pub fn class_of_dscp(&self, dscp: u8) -> u8 {
        self.dscp_map
            .iter()
            .find(|m| m.dscp == dscp)
            .map_or(dscp >> 3, |m| m.class)
    }

    /// The class of a PCP: its map entry, else itself.
    pub fn class_of_pcp(&self, pcp: u8) -> u8 {
        self.pcp_map
            .iter()
            .find(|m| m.pcp == pcp)
            .map_or(pcp, |m| m.class)
    }

    /// The settings of class `id` (the default when not listed).
    pub fn class(&self, id: u8) -> QosClass {
        self.classes
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .unwrap_or(QosClass {
                id,
                ..QosClass::default()
            })
    }
}

fn pair(what: &str, rate: Option<u32>, burst: Option<u32>) -> Result<(), String> {
    match (rate, burst) {
        (None, None) => Ok(()),
        (Some(r), Some(b)) if r > 0 && b > 0 => Ok(()),
        _ => Err(format!(
            "{what}: rate and burst are both needed and not zero"
        )),
    }
}

fn unique<T: PartialEq + Copy>(what: &str, keys: impl Iterator<Item = T>) -> Result<(), String> {
    let mut seen: Vec<T> = Vec::new();
    for k in keys {
        if seen.contains(&k) {
            return Err(format!("{what} repeated"));
        }
        seen.push(k);
    }
    Ok(())
}

fn check_profile(p: &QosProfile, others: &[&QosProfile], ctx: &Config) -> Result<(), String> {
    unique("dscp-map entry", p.dscp_map.iter().map(|m| m.dscp))?;
    unique("pcp-map entry", p.pcp_map.iter().map(|m| m.pcp))?;
    unique("class", p.classes.iter().map(|c| c.id))?;
    unique("remark class", p.remarks.iter().map(|r| r.class))?;
    if p.dscp_map
        .iter()
        .any(|m| m.dscp > DSCP_MAX || m.class >= QOS_CLASSES)
    {
        return Err("dscp-map: dscp is 0 to 63 and class 0 to 7".into());
    }
    if p.pcp_map
        .iter()
        .any(|m| m.pcp > PCP_MAX || m.class >= QOS_CLASSES)
    {
        return Err("pcp-map: pcp and class are 0 to 7".into());
    }
    if !p.dscp_map.is_empty() && p.trust != QosTrust::Dscp {
        return Err("dscp-map needs trust dscp".into());
    }
    if !p.pcp_map.is_empty() && p.trust != QosTrust::Pcp {
        return Err("pcp-map needs trust pcp".into());
    }
    for c in &p.classes {
        if c.id >= QOS_CLASSES {
            return Err("class is 0 to 7".into());
        }
        match (c.scheduler, c.weight) {
            (QosScheduler::Strict, Some(_)) => {
                return Err(format!("class {}: a strict class has no weight", c.id))
            }
            (_, Some(w)) if w == 0 || w > QOS_WEIGHT_MAX => {
                return Err(format!("class {}: weight is 1 to 100", c.id));
            }
            _ => {}
        }
        pair(&format!("class {}", c.id), c.shaper_rate, c.shaper_burst)?;
        match (c.aqm, c.aqm_limit, c.ecn_threshold) {
            (QosAqm::FqCodel, None, _) => {
                return Err(format!("class {}: aqm fq-codel needs aqm-limit", c.id));
            }
            (QosAqm::FqCodel, Some(0), _) => {
                return Err(format!("class {}: aqm-limit is at least 1", c.id));
            }
            (QosAqm::FqCodel, _, Some(0 | 1_000_001..)) => {
                return Err(format!("class {}: ecn-threshold is 1 to 1000000", c.id));
            }
            (QosAqm::None, l, t) if l.is_some() || t.is_some() => {
                return Err(format!(
                    "class {}: aqm-limit and ecn-threshold need aqm fq-codel",
                    c.id
                ));
            }
            _ => {}
        }
    }
    // ets serves its strict bands first: the strict classes are the top ones, 7 down.
    let strict = u8::try_from(
        p.classes
            .iter()
            .filter(|c| c.scheduler == QosScheduler::Strict)
            .count(),
    )
    .unwrap_or(u8::MAX);
    if p.classes
        .iter()
        .any(|c| c.scheduler == QosScheduler::Strict && c.id < QOS_CLASSES - strict)
    {
        return Err("the strict classes must be the highest consecutive ones (7, 6, ...)".into());
    }
    pair("port-shaper", p.port_shaper_rate, p.port_shaper_burst)?;
    if p.remarks
        .iter()
        .any(|r| r.class >= QOS_CLASSES || r.value > DSCP_MAX)
    {
        return Err("remark: class is 0 to 7 and dscp 0 to 63".into());
    }
    unique("interface", p.interfaces.iter().map(|i| i.name.as_str()))?;
    for i in &p.interfaces {
        let known = ctx
            .interfaces
            .iter()
            .any(|x| x.name == i.name && x.port_aggregate.is_none())
            || ctx.port_aggregates.iter().any(|a| a.name == i.name);
        if !known {
            return Err(format!(
                "interface '{}' is not an interface or port aggregate (aggregate members take the aggregate's profile)",
                i.name
            ));
        }
        if others
            .iter()
            .any(|o| o.interfaces.iter().any(|x| x.name == i.name))
        {
            return Err(format!("interface '{}' is in another qos-profile", i.name));
        }
    }
    Ok(())
}

/// `Config.qos_profiles`: every profile is well formed and an interface has one profile.
pub(crate) fn valid_qos_profiles(profiles: &[QosProfile], ctx: &Config) -> garde::Result {
    for (n, p) in profiles.iter().enumerate() {
        let others: Vec<&QosProfile> = profiles[..n].iter().collect();
        check_profile(p, &others, ctx)
            .map_err(|m| garde::Error::new(format!("qos-profile {}: {m}", p.name)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Interface;

    fn cfg(p: Vec<QosProfile>) -> Config {
        let iface = |n: &str| Interface {
            name: n.into(),
            ..Default::default()
        };
        Config {
            interfaces: vec![iface("eth0"), iface("eth1")],
            qos_profiles: p,
            ..Default::default()
        }
    }

    fn base() -> QosProfile {
        QosProfile {
            name: "q".into(),
            trust: QosTrust::Dscp,
            interfaces: vec![QosInterface {
                name: "eth0".into(),
            }],
            ..Default::default()
        }
    }

    fn ok(p: QosProfile) -> bool {
        let c = cfg(vec![p]);
        c.validate_with(&c).is_ok()
    }

    fn class(id: u8, scheduler: QosScheduler) -> QosClass {
        QosClass {
            id,
            scheduler,
            ..Default::default()
        }
    }

    #[test]
    fn a_plain_profile_passes_and_maps_by_default() {
        assert!(ok(base()));
        let p = base();
        assert_eq!(p.class_of_dscp(46), 5);
        assert_eq!(p.class_of_pcp(3), 3);
        assert_eq!(p.class(2).weight, None);
        let mut p = base();
        p.dscp_map = vec![QosDscpMap { dscp: 46, class: 7 }];
        assert_eq!(p.class_of_dscp(46), 7);
        assert!(ok(p));
    }

    #[test]
    fn maps_need_their_trust_and_stay_in_range() {
        let mut p = base();
        p.trust = QosTrust::None;
        p.dscp_map = vec![QosDscpMap { dscp: 1, class: 1 }];
        assert!(!ok(p), "a dscp-map without trust dscp");
        let mut p = base();
        p.dscp_map = vec![QosDscpMap { dscp: 64, class: 1 }];
        assert!(!ok(p));
        let mut p = base();
        p.dscp_map = vec![QosDscpMap { dscp: 1, class: 8 }];
        assert!(!ok(p));
        let mut p = base();
        p.trust = QosTrust::Pcp;
        p.pcp_map = vec![QosPcpMap { pcp: 8, class: 1 }];
        assert!(!ok(p));
        let mut p = base();
        p.dscp_map = vec![
            QosDscpMap { dscp: 1, class: 1 },
            QosDscpMap { dscp: 1, class: 2 },
        ];
        assert!(!ok(p), "a dscp twice");
    }

    #[test]
    fn schedulers_follow_the_ets_rules() {
        let mut p = base();
        p.classes = vec![
            class(7, QosScheduler::Strict),
            class(6, QosScheduler::Strict),
        ];
        assert!(ok(p));
        let mut p = base();
        p.classes = vec![
            class(7, QosScheduler::Strict),
            class(5, QosScheduler::Strict),
        ];
        assert!(!ok(p), "strict classes with a gap");
        let mut p = base();
        p.classes = vec![QosClass {
            weight: Some(5),
            ..class(7, QosScheduler::Strict)
        }];
        assert!(!ok(p), "a weight on a strict class");
        let mut p = base();
        p.classes = vec![QosClass {
            weight: Some(101),
            ..class(1, QosScheduler::Dwrr)
        }];
        assert!(!ok(p));
        let mut p = base();
        p.classes = vec![class(8, QosScheduler::Dwrr)];
        assert!(!ok(p));
        let mut p = base();
        p.classes = vec![class(1, QosScheduler::Dwrr), class(1, QosScheduler::Dwrr)];
        assert!(!ok(p));
    }

    #[test]
    fn shapers_need_rate_and_burst() {
        let mut p = base();
        p.port_shaper_rate = Some(1_000);
        assert!(!ok(p.clone()));
        p.port_shaper_burst = Some(0);
        assert!(!ok(p.clone()));
        p.port_shaper_burst = Some(10_000);
        assert!(ok(p));
        let mut p = base();
        p.classes = vec![QosClass {
            shaper_rate: Some(1_000),
            ..class(1, QosScheduler::Dwrr)
        }];
        assert!(!ok(p));
    }

    #[test]
    fn remarks_and_interfaces_are_checked() {
        let mut p = base();
        p.remarks = vec![QosRemark {
            class: 1,
            value: 64,
        }];
        assert!(!ok(p));
        let mut p = base();
        p.remarks = vec![QosRemark { class: 1, value: 8 }];
        assert!(ok(p));
        let mut p = base();
        p.interfaces = vec![QosInterface {
            name: "nope".into(),
        }];
        assert!(!ok(p));
        let mut second = base();
        second.name = "r".into();
        let c = cfg(vec![base(), second]);
        assert!(c.validate_with(&c).is_err(), "an interface in two profiles");
    }

    /// #2067: `aqm fq-codel` needs `aqm-limit` (at least 1); `aqm-limit` and
    /// `ecn-threshold` (1 to 1000000) need `aqm fq-codel`.
    #[test]
    fn aqm_needs_its_limit_and_its_knobs_need_aqm() {
        let aqm = |limit, ecn, on: bool| {
            let mut p = base();
            p.classes = vec![QosClass {
                aqm: if on { QosAqm::FqCodel } else { QosAqm::None },
                aqm_limit: limit,
                ecn_threshold: ecn,
                ..class(3, QosScheduler::Dwrr)
            }];
            ok(p)
        };
        assert!(aqm(Some(100), Some(2000), true));
        assert!(aqm(Some(1), None, true));
        assert!(aqm(None, None, false));
        assert!(!aqm(None, None, true), "no aqm-limit");
        assert!(!aqm(Some(0), None, true));
        assert!(!aqm(Some(10), Some(0), true));
        assert!(!aqm(Some(10), Some(1_000_001), true));
        assert!(aqm(Some(10), Some(1_000_000), true));
        assert!(!aqm(Some(10), None, false), "limit without aqm");
        assert!(!aqm(None, Some(10), false), "threshold without aqm");
    }
}
