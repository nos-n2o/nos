use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::{bfd_reference_valid, unique_key_in};

use super::{Config, IsisAuth, IsisType};

/// Default interface metric (ISO 10589 section 7.2.7 suggests 10 for wide metrics too).
pub const ISIS_METRIC_DEFAULT: u32 = 10;
/// Largest wide metric of one link (RFC 5305: 2^24 - 2; 2^24 - 1 means unusable).
pub const ISIS_METRIC_MAX: u32 = 16_777_214;
/// Default hello interval, seconds (ISO 10589 section 7.3.21).
pub const ISIS_HELLO_INTERVAL_DEFAULT: u16 = 10;
/// Default hello multiplier (holding time = multiplier x interval).
pub const ISIS_HELLO_MULTIPLIER_DEFAULT: u8 = 3;
/// Default DIS priority (ISO 10589 section 7.1.4).
pub const ISIS_PRIORITY_DEFAULT: u8 = 64;

/// The link type of a circuit.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum IsisNetworkType {
    /// A LAN circuit: LAN IIHs, DIS election.
    #[default]
    Broadcast,
    /// A point-to-point circuit: P2P IIHs with the RFC 5303 three-way handshake.
    PointToPoint,
}

impl IsisNetworkType {
    /// The CLI spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Broadcast => "broadcast",
            Self::PointToPoint => "point-to-point",
        }
    }
}

fn default_metric() -> u32 {
    ISIS_METRIC_DEFAULT
}
fn default_hello() -> u16 {
    ISIS_HELLO_INTERVAL_DEFAULT
}
fn default_multiplier() -> u8 {
    ISIS_HELLO_MULTIPLIER_DEFAULT
}
fn default_priority() -> u8 {
    ISIS_PRIORITY_DEFAULT
}
/// Whether hellos are padded to the MTU. An enum, not a bool: the default is
/// on, and the CLI's bool is a flag that is off by default (like `Forwarding`).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum IsisPadding {
    /// Pad hellos with TLV 8 up to the MTU.
    #[default]
    Enabled,
    /// Send hellos unpadded.
    Disabled,
}

/// A named set of IS-IS circuit parameters, referenced by bare name from an
/// `Interface` or `Subinterface` (`isis-profile`). The profile name is unique
/// across the whole config.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
#[allow(clippy::struct_excessive_bools)] // one independent protocol knob per flag
pub struct IsisProfile {
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.isis_profiles, |p| &p.name))
    )]
    #[cli(key)]
    /// Profile name, 1 to 64 characters (letters, digits, `_`, `-`), unique among IS-IS profiles.
    pub name: String,

    /// The levels this circuit takes part in; must lie inside the instance's `is-type`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisProfileCircuitType, words = "circuit-type")]
    pub circuit_type: IsisType,

    /// `broadcast` (LAN) or `point-to-point`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisProfileNetworkType, words = "network-type")]
    pub network_type: IsisNetworkType,

    /// Link metric toward level 1, 1 to 16777214.
    #[serde(default = "default_metric")]
    #[garde(range(min = 1, max = ISIS_METRIC_MAX))]
    #[cli(topic = IsisProfileMetric, words = "metric-level-1")]
    pub metric_level_1: u32,

    /// Link metric toward level 2, 1 to 16777214.
    #[serde(default = "default_metric")]
    #[garde(range(min = 1, max = ISIS_METRIC_MAX))]
    #[cli(topic = IsisProfileMetric, words = "metric-level-2")]
    pub metric_level_2: u32,

    /// Hello interval for level 1, seconds, 1 to 600.
    #[serde(default = "default_hello")]
    #[garde(range(min = 1, max = 600))]
    #[cli(topic = IsisProfileHelloInterval, words = "hello-interval-level-1")]
    pub hello_interval_level_1: u16,

    /// Hello interval for level 2, seconds, 1 to 600.
    #[serde(default = "default_hello")]
    #[garde(range(min = 1, max = 600))]
    #[cli(topic = IsisProfileHelloInterval, words = "hello-interval-level-2")]
    pub hello_interval_level_2: u16,

    /// Hello multiplier, 2 to 100: the holding time sent in IIHs is
    /// multiplier x interval.
    #[serde(default = "default_multiplier")]
    #[garde(range(min = 2, max = 100))]
    #[cli(topic = IsisProfileHelloMultiplier)]
    pub hello_multiplier: u8,

    /// DIS priority for level 1, 0 to 127 (broadcast circuits).
    #[serde(default = "default_priority")]
    #[garde(range(max = 127))]
    #[cli(topic = IsisProfilePriority, words = "priority-level-1")]
    pub priority_level_1: u8,

    /// DIS priority for level 2, 0 to 127 (broadcast circuits).
    #[serde(default = "default_priority")]
    #[garde(range(max = 127))]
    #[cli(topic = IsisProfilePriority, words = "priority-level-2")]
    pub priority_level_2: u8,

    /// Passive circuit: no hellos are sent or accepted (its prefixes are
    /// advertised once LSP origination exists).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisProfilePassive)]
    pub passive: bool,

    /// Pad IIHs with TLV 8 up to the interface MTU (ISO 10589 section 8.4.2.1).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisProfilePadding)]
    pub padding: IsisPadding,

    /// RFC 5304/5310 authentication of this circuit's IIHs (the link key).
    #[serde(default)]
    #[garde(custom(|a: &IsisAuth, ctx: &Config| super::isis_instance::valid_isis_auth(a, ctx)))]
    #[cli(topic = IsisProfileHelloAuthentication, words = "hello-authentication")]
    pub hello_authentication: IsisAuth,

    /// The `bfd-profile` of the BFD sessions to this circuit's neighbors
    /// (RFC 6213: TLV 148 is sent and the adjacency follows the session).
    /// `None` runs no BFD.
    #[serde(default)]
    #[garde(custom(|b: &Option<String>, ctx: &Config| bfd_reference_valid(b.as_ref(), ctx)))]
    #[cli(topic = IsisProfileBfd, words = "bfd-profile")]
    pub bfd: Option<String>,

    /// Whether this circuit takes part in the IPv6 topology (MT 2) when the
    /// instance runs `multi-topology ipv6`. On by default.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisProfileMultiTopology, words = "multi-topology-ipv6")]
    pub multi_topology_ipv6: IsisCircuitMt,

    /// Administrative groups (0 to 31) of this circuit, advertised for the
    /// flexible algorithms (RFC 8919 ASLA).
    #[serde(default)]
    #[garde(custom(|g: &Vec<u32>, _ctx: &Config| super::ospf_profile::valid_admin_groups(g)))]
    #[cli(topic = OspfProfileAdminGroups, words = "admin-groups")]
    pub admin_groups: Vec<u32>,

    /// Static TE metric (0 to 16777215) advertised in the ASLA.
    #[serde(default)]
    #[garde(range(max = 0x00ff_ffff))]
    #[cli(topic = OspfProfileTeMetric, words = "te-metric")]
    pub te_metric: Option<u32>,

    /// Static minimum link delay in microseconds (1 to 16777215), advertised
    /// in the ASLA.
    #[serde(default)]
    #[garde(custom(|d: &Option<u32>, _ctx: &Config| super::ospf_profile::valid_delay(*d)))]
    #[cli(topic = OspfProfileDelay)]
    pub delay: Option<u32>,

    /// Advertise the delay that the `stamp-session` of each link measures
    /// instead of `delay`. `delay` is still used before the first result and
    /// after the measurement stops.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IgpProfileDelayMeasurement, words = "delay-measurement enable", alias = "delay-measurement")]
    pub delay_measurement: bool,

    /// Shared risk link groups of the links of this profile: a TI-LFA repair
    /// avoids every local link that shares a group with the protected one.
    /// Local to this router, never advertised.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IgpProfileSrlg)]
    pub srlg: Vec<u32>,
}

/// Whether a circuit joins the IPv6 topology (MT 2). An enum for the same
/// reason as [`IsisPadding`]: the default is on.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum IsisCircuitMt {
    /// The circuit is in MT 2 (and MT 0).
    #[default]
    Enabled,
    /// The circuit is in MT 0 only: no IPv6 route uses it.
    Disabled,
}

impl Default for IsisProfile {
    fn default() -> Self {
        Self {
            name: String::new(),
            circuit_type: IsisType::default(),
            network_type: IsisNetworkType::default(),
            metric_level_1: ISIS_METRIC_DEFAULT,
            metric_level_2: ISIS_METRIC_DEFAULT,
            hello_interval_level_1: ISIS_HELLO_INTERVAL_DEFAULT,
            hello_interval_level_2: ISIS_HELLO_INTERVAL_DEFAULT,
            hello_multiplier: ISIS_HELLO_MULTIPLIER_DEFAULT,
            priority_level_1: ISIS_PRIORITY_DEFAULT,
            priority_level_2: ISIS_PRIORITY_DEFAULT,
            passive: false,
            padding: IsisPadding::Enabled,
            hello_authentication: IsisAuth::default(),
            bfd: None,
            multi_topology_ipv6: IsisCircuitMt::Enabled,
            admin_groups: Vec::new(),
            te_metric: None,
            delay: None,
            delay_measurement: false,
            srlg: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_ranges_hold() {
        let cfg = Config {
            isis_profiles: vec![IsisProfile {
                name: "p".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(cfg.isis_profiles[0].validate_with(&cfg).is_ok());
        for bad in [
            |p: &mut IsisProfile| p.metric_level_1 = 0,
            |p: &mut IsisProfile| p.metric_level_2 = ISIS_METRIC_MAX + 1,
            |p: &mut IsisProfile| p.hello_interval_level_1 = 601,
            |p: &mut IsisProfile| p.hello_multiplier = 1,
            |p: &mut IsisProfile| p.priority_level_2 = 128,
            |p: &mut IsisProfile| p.admin_groups = vec![32],
            |p: &mut IsisProfile| p.te_metric = Some(0x0100_0000),
            |p: &mut IsisProfile| p.delay = Some(0),
        ] {
            let mut p = cfg.isis_profiles[0].clone();
            bad(&mut p);
            assert!(p.validate_with(&cfg).is_err());
        }
    }

    #[test]
    fn spellings_and_serde_defaults() {
        assert_eq!(IsisNetworkType::Broadcast.as_str(), "broadcast");
        assert_eq!(IsisNetworkType::PointToPoint.as_str(), "point-to-point");
        assert_eq!(IsisType::Level1.as_str(), "level-1");
        assert_eq!(IsisType::Level2.as_str(), "level-2");
        assert_eq!(IsisType::Level1And2.as_str(), "level-1-2");
        let p: IsisProfile = serde_json::from_str(r#"{"name":"p"}"#).unwrap();
        assert_eq!(
            p,
            IsisProfile {
                name: "p".into(),
                ..Default::default()
            }
        );
        assert_eq!(p.padding, IsisPadding::Enabled);
        assert_eq!(p.hello_multiplier, ISIS_HELLO_MULTIPLIER_DEFAULT);
    }
}
