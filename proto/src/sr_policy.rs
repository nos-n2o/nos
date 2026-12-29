//! SR policies on the wire (RFC 9256, #2059): the colour of a BGP path and the
//! rows of `RibRequest::GetSrPolicies`.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// The value bits of a Color extended community (RFC 9012 section 4.3).
/// Ordered by colour: the highest is tried first.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SrColor {
    /// The colour.
    pub color: u32,
    /// The Color-Only type (RFC 9256 section 8.8.1), 0 to 3; 3 acts as 0.
    pub co: u8,
}

/// Type and subtype of the transitive opaque Color extended community.
const COLOR_TYPE: u64 = 0x030b;

impl SrColor {
    /// The colour in the extended community `raw`, when it is one.
    #[must_use]
    pub fn from_ext_community(raw: u64) -> Option<Self> {
        (raw >> 48 == COLOR_TYPE).then(|| Self {
            // The Color-Only bits are the two high bits of the flags.
            co: u8::try_from((raw >> 46) & 3).unwrap_or(0),
            color: u32::try_from(raw & 0xffff_ffff).unwrap_or(0),
        })
    }

    /// The extended community carrying this colour.
    #[must_use]
    pub fn to_ext_community(self) -> u64 {
        COLOR_TYPE << 48 | u64::from(self.co & 3) << 46 | u64::from(self.color)
    }
}

impl std::fmt::Display for SrColor {
    /// `color:<n>`, with `:<co>` for a Color-Only type other than 0.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "color:{}", self.color)?;
        if self.co == 0 {
            Ok(())
        } else {
            write!(f, ":{}", self.co)
        }
    }
}

/// Highest weight of a nexthop group member.
const MAX_WEIGHT: u128 = 256;

fn gcd(a: u128, b: u128) -> u128 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

/// Flattens weighted `groups` of weighted items: each group's weight is shared
/// between its items by their own weights, equal items are merged, and the
/// result is reduced by the common divisor and scaled to at most 256 (never
/// under 1). A weight of 0 counts as 1.
#[must_use]
pub fn share_weights<T: PartialEq>(groups: Vec<(u32, Vec<(u32, T)>)>) -> Vec<(u32, T)> {
    let total = |g: &[(u32, T)]| {
        g.iter()
            .map(|(w, _)| u128::from((*w).max(1)))
            .sum::<u128>()
            .max(1)
    };
    // A common multiple of the totals, bounded: past that the division rounds.
    let all = groups
        .iter()
        .map(|(_, g)| total(g))
        .fold(1, |l, t| (l / gcd(l, t) * t).min(1 << 40));
    let mut out: Vec<(u128, T)> = Vec::new();
    for (w, items) in groups {
        let unit = u128::from(w.max(1)) * all;
        let sum = total(&items);
        for (i, item) in items {
            let share = (unit * u128::from(i.max(1)) / sum).max(1);
            match out.iter_mut().find(|(_, x)| *x == item) {
                Some((s, _)) => *s += share,
                None => out.push((share, item)),
            }
        }
    }
    let g = out.iter().fold(0, |g, (s, _)| gcd(g, *s)).max(1);
    let top = out.iter().map(|(s, _)| s / g).max().unwrap_or(1);
    out.into_iter()
        .map(|(s, item)| {
            let w = s / g;
            let w = if top > MAX_WEIGHT {
                ((w * MAX_WEIGHT + top / 2) / top).max(1)
            } else {
                w
            };
            (u32::try_from(w).unwrap_or(1), item)
        })
        .collect()
}

/// The SR policies of a table: the reply of `RibRequest::GetSrPolicies`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrPolicies {
    /// The configured policies.
    pub policies: Vec<SrPolicyState>,
    /// The on-demand colours.
    pub on_demand: Vec<SrOnDemandState>,
}

/// One policy and the state of its candidate paths.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one flag per independent fact"
)]
pub struct SrPolicyState {
    /// Policy name.
    pub name: String,
    /// The colour.
    pub color: u32,
    /// The endpoint.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub endpoint: IpAddr,
    /// A candidate path is valid.
    pub up: bool,
    /// The preference of the active candidate path.
    pub active_preference: Option<u32>,
    /// The configured binding SID.
    pub binding_sid: Option<u32>,
    /// The binding SID is not installed: another source owns the label.
    pub binding_sid_conflict: bool,
    /// Traffic is dropped while the policy is down.
    pub drop_upon_invalid: bool,
    /// The candidate paths in selection order.
    pub candidate_paths: Vec<SrPathState>,
}

/// One candidate path.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrPathState {
    /// Preference.
    pub preference: u32,
    /// Protocol-Origin (RFC 9256 section 2.3): 30 is the configuration.
    pub protocol_origin: u8,
    /// The algorithm, for a path without segment lists.
    pub algorithm: Option<u8>,
    /// The policy uses this path.
    pub active: bool,
    /// The path can be used.
    pub valid: bool,
    /// Why the path is not active.
    pub reason: Option<String>,
    /// First hops: gateway, labels or segments, weight.
    pub next_hops: Vec<String>,
    /// The segment lists.
    pub segment_lists: Vec<SrListState>,
}

/// One segment list of a candidate path.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrListState {
    /// List name.
    pub name: String,
    /// Configured weight.
    pub weight: u32,
    /// The list can be used.
    pub valid: bool,
    /// Why it cannot.
    pub reason: Option<String>,
}

/// One on-demand colour.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrOnDemandState {
    /// The colour.
    pub color: u32,
    /// Its algorithm.
    pub algorithm: u8,
    /// The BGP next hops steered with it now.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub next_hops: Vec<IpAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_are_shared_merged_reduced_and_scaled() {
        let one = |v: &[&'static str]| v.iter().map(|i| (1, *i)).collect::<Vec<_>>();
        // 3 over two items, 1 over one: 3/2, 3/2, 1.
        assert_eq!(
            share_weights(vec![(3, one(&["a", "b"])), (1, one(&["c"]))]),
            [(3, "a"), (3, "b"), (2, "c")]
        );
        // Equal items merge; a lone item is 1.
        assert_eq!(
            share_weights(vec![(3, one(&["a"])), (1, one(&["a"]))]),
            [(1, "a")]
        );
        // Weighted items inside weighted groups.
        assert_eq!(
            share_weights(vec![(1, vec![(3, "a"), (1, "b")]), (1, one(&["c"]))]),
            [(3, "a"), (1, "b"), (4, "c")]
        );
        // Scaled to 256, never to 0; 0 is 1.
        assert_eq!(
            share_weights(vec![(1_000_000, one(&["a"])), (0, one(&["b"]))]),
            [(256, "a"), (1, "b")]
        );
        assert_eq!(
            share_weights(vec![(u32::MAX, one(&["a"])), (u32::MAX / 2, one(&["b"]))]),
            [(256, "a"), (128, "b")]
        );
        assert_eq!(share_weights::<u8>(vec![]), []);
        // Many coprime totals: their common multiple is far past a u128.
        let many = (0..32).map(|k| (1, vec![(u32::MAX - 2 * k, k)]));
        let equal: Vec<_> = (0..32).map(|k| (1, k)).collect();
        assert_eq!(share_weights(many.collect()), equal);
    }

    #[test]
    fn a_colour_round_trips_through_its_extended_community() {
        for (raw, color, co, text) in [
            (0x030b_0000_0000_0064, 100, 0, "color:100"),
            (0x030b_4000_0000_0064, 100, 1, "color:100:1"),
            (0x030b_8000_0000_0064, 100, 2, "color:100:2"),
            (0x030b_c000_ffff_ffff, u32::MAX, 3, "color:4294967295:3"),
        ] {
            let c = SrColor::from_ext_community(raw).unwrap();
            assert_eq!((c.color, c.co), (color, co));
            assert_eq!(c.to_ext_community(), raw);
            assert_eq!(c.to_string(), text);
        }
        // Unknown flags are ignored; other types are no colour.
        assert_eq!(
            SrColor::from_ext_community(0x030b_3fff_0000_0001),
            Some(SrColor { color: 1, co: 0 })
        );
        assert_eq!(SrColor::from_ext_community(0x430b_0000_0000_0001), None);
        assert_eq!(SrColor::from_ext_community(0x0002_0000_0000_0001), None);
    }
}
