//! Limits of `ping`/`traceroute`/`mtr` (`Config.probe_policy`, #1735),
//! enforced by `nos-probed`. Every value has a default and a hard ceiling
//! compiled in here: an operator can only tighten or loosen inside it.

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use super::Config;

/// Hard ceilings: no config can exceed these.
pub mod ceiling {
    /// Sessions at once.
    pub const SESSIONS: u32 = 32;
    /// Probes per ping/mtr.
    pub const COUNT: u32 = 1000;
    /// Payload bytes.
    pub const SIZE: u32 = 9000;
    /// Longest session, seconds.
    pub const DURATION_SECS: u32 = 600;
    /// Packets per second per session.
    pub const RATE_PPS: u32 = 200;
}
/// Shortest allowed interval between probes, milliseconds (hard floor).
pub const MIN_INTERVAL_FLOOR_MS: u32 = 20;

/// Probe limits.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct ProbePolicy {
    /// Probe sessions at once (1 to 32). Default 8.
    #[serde(default = "d_sessions")]
    #[garde(range(min = 1, max = ceiling::SESSIONS))]
    #[cli(topic = ProbePolicyMaxSessions, words = "max-sessions")]
    pub max_sessions: u32,

    /// Probes per session (1 to 1000). Default 100.
    #[serde(default = "d_count")]
    #[garde(range(min = 1, max = ceiling::COUNT))]
    #[cli(topic = ProbePolicyMaxCount, words = "max-count")]
    pub max_count: u32,

    /// Payload size in bytes (0 to 9000). Default 1400.
    #[serde(default = "d_size")]
    #[garde(range(max = ceiling::SIZE))]
    #[cli(topic = ProbePolicyMaxSize, words = "max-size")]
    pub max_size: u32,

    /// Shortest interval between probes in ms (20 to 10000). Default 100.
    #[serde(default = "d_interval")]
    #[garde(range(min = MIN_INTERVAL_FLOOR_MS, max = 10_000))]
    #[cli(topic = ProbePolicyMinInterval, words = "min-interval")]
    pub min_interval_ms: u32,

    /// Longest session in seconds (1 to 600). Default 120.
    #[serde(default = "d_duration")]
    #[garde(range(min = 1, max = ceiling::DURATION_SECS))]
    #[cli(topic = ProbePolicyMaxDuration, words = "max-duration")]
    pub max_duration_secs: u32,

    /// Packets per second per session (1 to 200). Default 20.
    #[serde(default = "d_rate")]
    #[garde(range(min = 1, max = ceiling::RATE_PPS))]
    #[cli(topic = ProbePolicyRate, words = "rate")]
    pub rate_pps: u32,
}

fn d_sessions() -> u32 {
    8
}
fn d_count() -> u32 {
    100
}
fn d_size() -> u32 {
    1400
}
fn d_interval() -> u32 {
    100
}
fn d_duration() -> u32 {
    120
}
fn d_rate() -> u32 {
    20
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            max_sessions: d_sessions(),
            max_count: d_count(),
            max_size: d_size(),
            min_interval_ms: d_interval(),
            max_duration_secs: d_duration(),
            rate_pps: d_rate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_ceilings_hold() {
        let c = Config::default();
        assert!(ProbePolicy::default().validate_with(&c).is_ok());
        let p = ProbePolicy {
            max_count: ceiling::COUNT + 1,
            ..Default::default()
        };
        assert!(p.validate_with(&c).is_err());
        let p = ProbePolicy {
            min_interval_ms: MIN_INTERVAL_FLOOR_MS - 1,
            ..Default::default()
        };
        assert!(p.validate_with(&c).is_err());
        let p: ProbePolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(p, ProbePolicy::default());
    }
}
