//! SR policies of a routing table (RFC 9256, #2059): named segment lists,
//! policies keyed by (colour, endpoint) and on-demand colours. `nos-ribd` of
//! the table computes and installs them (`rib/src/sr_policy.rs`).

use std::net::{IpAddr, Ipv6Addr};

use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use super::Config;

/// Most segments of one list.
pub const SR_LIST_MAX_SEGMENTS: usize = 16;
/// The labels a binding SID may take: below the dynamic Adj-SIDs.
pub const SR_BINDING_SID_LABELS: std::ops::RangeInclusive<u32> = 16..=23_999;

/// `routing-table <t> segment-routing`: the SR policies of the table. Empty
/// by default.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct TableSegmentRouting {
    /// The named segment lists the candidate paths use.
    #[serde(default)]
    #[cli(topic = SrSegmentList, words = "segment-list")]
    pub segment_lists: Vec<SrSegmentList>,
    /// The SR policies, one per (colour, endpoint).
    #[serde(default)]
    #[cli(topic = SrPolicy, words = "policy")]
    pub policies: Vec<SrPolicy>,
    /// Colours that steer onto a flexible algorithm with no policy per
    /// endpoint.
    #[serde(default)]
    #[cli(topic = SrOnDemand, words = "on-demand")]
    pub on_demand: Vec<SrOnDemand>,
}

impl TableSegmentRouting {
    /// No policy and no on-demand colour: nothing to steer.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty() && self.on_demand.is_empty()
    }
}

/// One named segment list: the segments a packet follows, in the order of
/// their `seq`. SR-MPLS (`prefix`, `label`) or `SRv6` (`sid`, `usid`), never both.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct SrSegmentList {
    /// List name; the key.
    #[cli(key)]
    pub name: String,
    /// The segments, at most 16.
    #[serde(default)]
    #[cli(topic = SrSegment, words = "segment")]
    pub segments: Vec<SrSegment>,
    /// Leading bits the `usid` entries share (the SID block): 32 or 48.
    /// `None` = 32.
    #[serde(default)]
    #[cli(topic = SrUsidBlockLength, words = "usid-block-length")]
    pub usid_block_length: Option<u8>,
}

impl SrSegmentList {
    /// The segments in `seq` order.
    #[must_use]
    pub fn ordered(&self) -> Vec<&SrSegment> {
        let mut s: Vec<&SrSegment> = self.segments.iter().collect();
        s.sort_by_key(|s| s.seq);
        s
    }

    /// `usid_block_length`, default 32.
    #[must_use]
    pub fn block_len(&self) -> u8 {
        self.usid_block_length.unwrap_or(32)
    }

    /// An `SRv6` list (`sid` or `usid` entries).
    #[must_use]
    pub fn is_srv6(&self) -> bool {
        self.segments
            .iter()
            .any(|s| s.sid.is_some() || s.usid.is_some())
    }
}

/// One segment of a list: exactly one of `prefix`, `label`, `sid`, `usid`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct SrSegment {
    /// Position in the list, lowest first; the key.
    #[cli(key)]
    pub seq: u32,
    /// The Prefix-SID of this router address (SR-MPLS).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cli(topic = SrSegmentPrefix)]
    pub prefix: Option<IpAddr>,
    /// The algorithm of the Prefix-SID of `prefix`: 0 (default), or 128-255.
    #[serde(default)]
    #[cli(topic = SrSegmentAlgorithm)]
    pub algorithm: Option<u8>,
    /// A raw MPLS label (SR-MPLS), an Adj-SID for example.
    #[serde(default)]
    #[cli(topic = SrSegmentLabel)]
    pub label: Option<u32>,
    /// A full `SRv6` SID, sent as a segment of its own.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cli(topic = SrSegmentSid)]
    pub sid: Option<Ipv6Addr>,
    /// The 128-bit form of a uSID (uN, uA or uDT46): packed with its
    /// neighbours of the same block into one carrier.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cli(topic = SrSegmentUsid)]
    pub usid: Option<Ipv6Addr>,
}

/// One SR policy (RFC 9256 section 2).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct SrPolicy {
    /// Policy name; the key.
    #[cli(key)]
    pub name: String,
    /// The colour, 1 to 4294967295.
    #[cli(topic = SrPolicyColor)]
    pub color: u32,
    /// The endpoint: the BGP next hop the policy serves. `0.0.0.0` and `::`
    /// are the null endpoints, reached only by a Color-Only colour.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cli(topic = SrPolicyEndpoint)]
    pub endpoint: Option<IpAddr>,
    /// The binding SID: a label (16-23999) that steers onto the policy.
    #[serde(default)]
    #[cli(topic = SrPolicyBindingSid)]
    pub binding_sid: Option<u32>,
    /// Drop the traffic of the policy while no candidate path is valid,
    /// instead of sending it on the IGP path.
    #[serde(default)]
    #[cli(topic = SrPolicyDropUponInvalid)]
    pub drop_upon_invalid: bool,
    /// The candidate paths; the valid one with the highest preference is
    /// active.
    #[serde(default)]
    #[cli(topic = SrCandidatePath, words = "candidate-path")]
    pub candidate_paths: Vec<SrCandidatePath>,
}

/// One candidate path: weighted segment lists, or the endpoint's SID of an
/// algorithm.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct SrCandidatePath {
    /// Preference, the highest valid one wins; the key.
    #[cli(key)]
    pub preference: u32,
    /// The segment lists, traffic shared by weight.
    #[serde(default)]
    #[cli(topic = SrCandidatePathList, words = "segment-list")]
    pub segment_lists: Vec<SrWeightedList>,
    /// The Prefix-SID of the endpoint for this algorithm: 0, or 128-255.
    #[serde(default)]
    #[cli(topic = SrCandidatePathAlgorithm)]
    pub algorithm: Option<u8>,
}

/// One weighted segment list of a candidate path.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct SrWeightedList {
    /// The segment list; the key.
    #[cli(key)]
    pub name: String,
    /// Its share of the traffic (default 1).
    #[serde(default = "one")]
    #[cli(topic = SrCandidatePathWeight)]
    pub weight: u32,
}

fn one() -> u32 {
    1
}

impl Default for SrWeightedList {
    fn default() -> Self {
        Self {
            name: String::new(),
            weight: 1,
        }
    }
}

/// `on-demand <color> algorithm <n>`: a BGP next hop with this colour is
/// reached with its Prefix-SID of the algorithm.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli, Default)]
pub struct SrOnDemand {
    /// The colour; the key.
    #[cli(key)]
    pub color: u32,
    /// The algorithm: 0, or 128-255.
    #[cli(topic = SrOnDemandAlgorithm)]
    pub algorithm: u8,
}

fn err<T>(m: impl Into<String>) -> Result<T, garde::Error> {
    Err(garde::Error::new(m.into()))
}

fn algorithm_ok(a: u8) -> bool {
    a == 0 || a >= 128
}

fn duplicate<T: PartialEq>(items: impl IntoIterator<Item = T>) -> bool {
    let mut seen = Vec::new();
    items.into_iter().any(|i| {
        let dup = seen.contains(&i);
        seen.push(i);
        dup
    })
}

/// The `segment-routing` section of every table: called with the whole list,
/// since the binding SIDs are unique in the configuration.
pub(crate) fn valid_table_segment_routing(ctx: &Config) -> garde::Result {
    for t in &ctx.routing_tables {
        let sr = &t.segment_routing;
        valid_lists(&sr.segment_lists)?;
        valid_policies(sr, ctx)?;
        if duplicate(sr.on_demand.iter().map(|o| o.color)) {
            return err("on-demand colours must be unique");
        }
        for o in &sr.on_demand {
            if o.color == 0 {
                return err("an on-demand colour must be 1 or more");
            }
            if !algorithm_ok(o.algorithm) {
                return err("an on-demand algorithm must be 0 or 128-255");
            }
        }
    }
    let sids = |c: &Config| -> Vec<u32> {
        c.routing_tables
            .iter()
            .flat_map(|t| &t.segment_routing.policies)
            .filter_map(|p| p.binding_sid)
            .collect()
    };
    if duplicate(sids(ctx)) {
        return err("binding-sid labels must be unique in the configuration");
    }
    Ok(())
}

fn valid_lists(lists: &[SrSegmentList]) -> garde::Result {
    if duplicate(lists.iter().map(|l| &l.name)) {
        return err("segment-list names must be unique");
    }
    for l in lists {
        if l.name.is_empty() || l.name.len() > 64 {
            return err("a segment-list name must have 1 to 64 characters");
        }
        crate::validators::name_charset(&l.name)?;
        let name = &l.name;
        if l.segments.len() > SR_LIST_MAX_SEGMENTS {
            return err(format!(
                "segment-list {name}: at most {SR_LIST_MAX_SEGMENTS} segments"
            ));
        }
        if duplicate(l.segments.iter().map(|s| s.seq)) {
            return err(format!(
                "segment-list {name}: segment numbers must be unique"
            ));
        }
        if !matches!(l.block_len(), 32 | 48) {
            return err(format!(
                "segment-list {name}: usid-block-length must be 32 or 48"
            ));
        }
        for s in &l.segments {
            valid_segment(s, l.block_len()).map_err(|m| {
                garde::Error::new(format!("segment-list {name} segment {}: {m}", s.seq))
            })?;
        }
        if l.is_srv6()
            && l.segments
                .iter()
                .any(|s| s.prefix.is_some() || s.label.is_some())
        {
            return err(format!(
                "segment-list {name} mixes SR-MPLS and SRv6 segments"
            ));
        }
    }
    Ok(())
}

/// Whether one segment can be used: checked at commit, and by `nos-ribd` for
/// the segments a BGP peer sent (#2061).
///
/// # Errors
/// What is wrong with it.
pub fn valid_segment(s: &SrSegment, block: u8) -> Result<(), &'static str> {
    let kinds = [
        s.prefix.is_some(),
        s.label.is_some(),
        s.sid.is_some(),
        s.usid.is_some(),
    ];
    if kinds.into_iter().filter(|k| *k).count() != 1 {
        return Err("needs exactly one of prefix, label, sid and usid");
    }
    if s.algorithm.is_some() && s.prefix.is_none() {
        return Err("algorithm applies to a prefix only");
    }
    if !s.algorithm.is_none_or(algorithm_ok) {
        return Err("algorithm must be 0 or 128-255");
    }
    if s.prefix
        .is_some_and(|p| p.is_unspecified() || p.is_multicast())
    {
        return Err("prefix must be a unicast address");
    }
    if s.label.is_some_and(|l| !(16..=1_048_574).contains(&l)) {
        return Err("label must be 16 to 1048574");
    }
    if s.sid
        .or(s.usid)
        .is_some_and(|a| a.is_unspecified() || a.is_multicast())
    {
        return Err("a SID must be a unicast IPv6 address");
    }
    if s.usid.is_some_and(|u| crate::srv6::usid_len(u, block) == 0) {
        return Err("a usid has no bit after the block");
    }
    Ok(())
}

fn valid_policies(sr: &TableSegmentRouting, ctx: &Config) -> garde::Result {
    if duplicate(sr.policies.iter().map(|p| &p.name)) {
        return err("SR policy names must be unique");
    }
    if duplicate(sr.policies.iter().map(|p| (p.color, p.endpoint))) {
        return err("two SR policies of one routing table have the same color and endpoint");
    }
    for p in &sr.policies {
        if p.name.is_empty() || p.name.len() > 64 {
            return err("an SR policy name must have 1 to 64 characters");
        }
        crate::validators::name_charset(&p.name)?;
        valid_policy(p, sr, ctx)
            .map_err(|m| garde::Error::new(format!("SR policy {}: {m}", p.name)))?;
    }
    Ok(())
}

fn valid_policy(p: &SrPolicy, sr: &TableSegmentRouting, ctx: &Config) -> Result<(), String> {
    let bad = |m: &str| Err(m.to_string());
    if p.color == 0 {
        return bad("color must be 1 or more");
    }
    let Some(endpoint) = p.endpoint else {
        return bad("needs an endpoint");
    };
    if endpoint.is_multicast() {
        return bad("endpoint must be a unicast address, 0.0.0.0 or ::");
    }
    if duplicate(p.candidate_paths.iter().map(|c| c.preference)) {
        return bad("candidate-path preferences must be unique");
    }
    let mut srv6 = false;
    for c in &p.candidate_paths {
        let n = c.preference;
        if c.algorithm.is_some() != c.segment_lists.is_empty() {
            return Err(format!(
                "candidate-path {n} needs segment lists or an algorithm, not both"
            ));
        }
        if !c.algorithm.is_none_or(algorithm_ok) {
            return Err(format!(
                "candidate-path {n}: algorithm must be 0 or 128-255"
            ));
        }
        if c.algorithm.is_some() && endpoint.is_unspecified() {
            return Err(format!(
                "candidate-path {n}: an algorithm needs an endpoint other than 0.0.0.0 and ::"
            ));
        }
        if duplicate(c.segment_lists.iter().map(|l| &l.name)) {
            return Err(format!("candidate-path {n} names a segment list twice"));
        }
        for w in &c.segment_lists {
            let Some(l) = sr.segment_lists.iter().find(|l| l.name == w.name) else {
                return Err(format!(
                    "candidate-path {n}: segment-list {} does not exist",
                    w.name
                ));
            };
            srv6 |= l.is_srv6();
            if w.weight == 0 {
                return Err(format!("candidate-path {n}: weight must be 1 or more"));
            }
        }
    }
    let Some(label) = p.binding_sid else {
        return Ok(());
    };
    if srv6 {
        return bad("a binding-sid is an MPLS label: no SRv6 segment list can serve it");
    }
    if !SR_BINDING_SID_LABELS.contains(&label) {
        return bad("binding-sid must be 16 to 23999");
    }
    if ctx
        .routing_tables
        .iter()
        .any(|t| t.vpn.label == Some(label))
    {
        return bad("binding-sid is the vpn label of a routing table");
    }
    if srgbs(ctx).any(|(start, n)| (start..start.saturating_add(n)).contains(&label)) {
        return bad("binding-sid is inside the srgb of an instance");
    }
    Ok(())
}

/// The SRGB of every instance with segment routing on.
fn srgbs(ctx: &Config) -> impl Iterator<Item = (u32, u32)> + '_ {
    let v2 = ctx.ospf_instances.iter().map(|i| &i.segment_routing);
    let v3 = ctx.ospfv3_instances.iter().map(|i| &i.segment_routing);
    let isis = ctx.isis_instances.iter().map(|i| &i.segment_routing);
    v2.filter(|s| s.enabled)
        .map(super::SegmentRouting::srgb)
        .chain(
            v3.filter(|s| s.enabled)
                .map(super::Ospfv3SegmentRouting::srgb),
        )
        .chain(
            isis.filter(|s| s.enabled)
                .map(super::IsisSegmentRouting::srgb),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{OspfInstance, RoutingTable};

    fn seg(seq: u32, f: impl FnOnce(&mut SrSegment)) -> SrSegment {
        let mut s = SrSegment {
            seq,
            ..SrSegment::default()
        };
        f(&mut s);
        s
    }

    fn base() -> TableSegmentRouting {
        TableSegmentRouting {
            segment_lists: vec![
                SrSegmentList {
                    name: "VIA-C".into(),
                    segments: vec![
                        seg(20, |s| s.label = Some(24001)),
                        seg(10, |s| s.prefix = Some("10.255.0.3".parse().unwrap())),
                    ],
                    usid_block_length: None,
                },
                SrSegmentList {
                    name: "V6".into(),
                    segments: vec![
                        seg(1, |s| s.usid = Some("fcbb:bb00:2::".parse().unwrap())),
                        seg(2, |s| s.sid = Some("fc00:0:4:1::".parse().unwrap())),
                    ],
                    usid_block_length: Some(32),
                },
            ],
            policies: vec![SrPolicy {
                name: "GOLD".into(),
                color: 100,
                endpoint: Some("10.255.0.4".parse().unwrap()),
                binding_sid: Some(15100),
                drop_upon_invalid: false,
                candidate_paths: vec![
                    SrCandidatePath {
                        preference: 200,
                        segment_lists: vec![SrWeightedList {
                            name: "VIA-C".into(),
                            weight: 3,
                        }],
                        algorithm: None,
                    },
                    SrCandidatePath {
                        preference: 100,
                        segment_lists: vec![],
                        algorithm: Some(128),
                    },
                ],
            }],
            on_demand: vec![SrOnDemand {
                color: 200,
                algorithm: 128,
            }],
        }
    }

    fn check(f: impl FnOnce(&mut Config)) -> Result<(), String> {
        let mut cfg = Config {
            routing_tables: vec![RoutingTable {
                name: "rt1".into(),
                segment_routing: base(),
                ..RoutingTable::default()
            }],
            ..Config::default()
        };
        f(&mut cfg);
        valid_table_segment_routing(&cfg).map_err(|e| e.to_string())
    }

    fn sr(cfg: &mut Config) -> &mut TableSegmentRouting {
        &mut cfg.routing_tables[0].segment_routing
    }

    #[test]
    fn a_valid_section_passes_and_orders_by_seq() {
        check(|_| {}).unwrap();
        let l = &base().segment_lists[0];
        assert_eq!(
            l.ordered().iter().map(|s| s.seq).collect::<Vec<_>>(),
            [10, 20]
        );
        assert!(!l.is_srv6() && base().segment_lists[1].is_srv6());
        assert_eq!(l.block_len(), 32);
        assert_eq!(SrWeightedList::default().weight, 1);
        let w: SrWeightedList = serde_json::from_str(r#"{"name":"L"}"#).unwrap();
        assert_eq!(w.weight, 1);
        // An empty list is a run-time state, not a commit error.
        check(|c| sr(c).segment_lists[0].segments.clear()).unwrap();
    }

    #[allow(clippy::type_complexity)]
    #[test]
    #[allow(clippy::too_many_lines, reason = "one case per rule")]
    fn every_rule_refuses() {
        let cases: Vec<(&str, Box<dyn FnOnce(&mut Config)>)> = vec![
            ("names must be unique", {
                Box::new(|c| {
                    let l = sr(c).segment_lists[0].clone();
                    sr(c).segment_lists.push(l);
                })
            }),
            (
                "1 to 64 characters",
                Box::new(|c| sr(c).segment_lists[1].name.clear()),
            ),
            (
                "at most 16",
                Box::new(|c| {
                    sr(c).segment_lists[0].segments =
                        (0..17).map(|i| seg(i, |s| s.label = Some(16))).collect();
                }),
            ),
            (
                "segment numbers",
                Box::new(|c| sr(c).segment_lists[0].segments[0].seq = 10),
            ),
            (
                "usid-block-length",
                Box::new(|c| sr(c).segment_lists[1].usid_block_length = Some(40)),
            ),
            (
                "exactly one",
                Box::new(|c| sr(c).segment_lists[0].segments[0].label = None),
            ),
            (
                "exactly one",
                Box::new(|c| sr(c).segment_lists[0].segments[1].label = Some(17)),
            ),
            (
                "applies to a prefix",
                Box::new(|c| sr(c).segment_lists[0].segments[0].algorithm = Some(128)),
            ),
            (
                "0 or 128-255",
                Box::new(|c| sr(c).segment_lists[0].segments[1].algorithm = Some(5)),
            ),
            (
                "unicast address",
                Box::new(|c| {
                    sr(c).segment_lists[0].segments[1].prefix = Some("224.0.0.1".parse().unwrap());
                }),
            ),
            (
                "16 to 1048574",
                Box::new(|c| sr(c).segment_lists[0].segments[0].label = Some(3)),
            ),
            (
                "unicast IPv6",
                Box::new(|c| {
                    sr(c).segment_lists[1].segments[1].sid = Some("ff02::1".parse().unwrap());
                }),
            ),
            (
                "after the block",
                Box::new(|c| {
                    sr(c).segment_lists[1].segments[0].usid = Some("fcbb:bb00::".parse().unwrap());
                }),
            ),
            (
                "mixes",
                Box::new(|c| {
                    let s = seg(3, |s| s.label = Some(16));
                    sr(c).segment_lists[1].segments.push(s);
                }),
            ),
            (
                "policy names",
                Box::new(|c| {
                    let mut p = sr(c).policies[0].clone();
                    p.color = 1;
                    sr(c).policies.push(p);
                }),
            ),
            (
                "same color and endpoint",
                Box::new(|c| {
                    let mut p = sr(c).policies[0].clone();
                    p.name = "B".into();
                    sr(c).policies.push(p);
                }),
            ),
            (
                "policy name must",
                Box::new(|c| sr(c).policies[0].name.clear()),
            ),
            ("color must be 1", Box::new(|c| sr(c).policies[0].color = 0)),
            (
                "needs an endpoint",
                Box::new(|c| sr(c).policies[0].endpoint = None),
            ),
            (
                "endpoint must be",
                Box::new(|c| sr(c).policies[0].endpoint = Some("ff02::1".parse().unwrap())),
            ),
            (
                "preferences",
                Box::new(|c| sr(c).policies[0].candidate_paths[1].preference = 200),
            ),
            (
                "not both",
                Box::new(|c| sr(c).policies[0].candidate_paths[0].algorithm = Some(128)),
            ),
            (
                "not both",
                Box::new(|c| sr(c).policies[0].candidate_paths[1].algorithm = None),
            ),
            (
                "algorithm must be 0",
                Box::new(|c| sr(c).policies[0].candidate_paths[1].algorithm = Some(3)),
            ),
            (
                "needs an endpoint other",
                Box::new(|c| sr(c).policies[0].endpoint = Some("0.0.0.0".parse().unwrap())),
            ),
            (
                "twice",
                Box::new(|c| {
                    let l = sr(c).policies[0].candidate_paths[0].segment_lists[0].clone();
                    sr(c).policies[0].candidate_paths[0].segment_lists.push(l);
                }),
            ),
            (
                "does not exist",
                Box::new(|c| {
                    sr(c).policies[0].candidate_paths[0].segment_lists[0].name = "X".into();
                }),
            ),
            (
                "weight",
                Box::new(|c| sr(c).policies[0].candidate_paths[0].segment_lists[0].weight = 0),
            ),
            (
                "is an MPLS label",
                Box::new(|c| {
                    sr(c).policies[0].candidate_paths[0].segment_lists[0].name = "V6".into();
                }),
            ),
            (
                "16 to 23999",
                Box::new(|c| sr(c).policies[0].binding_sid = Some(24000)),
            ),
            (
                "vpn label",
                Box::new(|c| c.routing_tables[0].vpn.label = Some(15100)),
            ),
            (
                "inside the srgb",
                Box::new(|c| {
                    let mut i = OspfInstance {
                        name: "o".into(),
                        router_id: "1.1.1.1".parse().unwrap(),
                        ..OspfInstance::default()
                    };
                    i.segment_routing.enabled = true;
                    i.segment_routing.srgb_start = Some(15000);
                    c.ospf_instances.push(i);
                }),
            ),
            (
                "unique in the configuration",
                Box::new(|c| {
                    let mut t = c.routing_tables[0].clone();
                    t.name = "rt2".into();
                    c.routing_tables.push(t);
                }),
            ),
            (
                "colours must be unique",
                Box::new(|c| {
                    let o = sr(c).on_demand[0].clone();
                    sr(c).on_demand.push(o);
                }),
            ),
            (
                "colour must be 1",
                Box::new(|c| sr(c).on_demand[0].color = 0),
            ),
            (
                "on-demand algorithm",
                Box::new(|c| sr(c).on_demand[0].algorithm = 1),
            ),
        ];
        for (want, f) in cases {
            let e = check(f).expect_err(want);
            assert!(e.contains(want), "{want:?}: {e}");
        }
    }
}
