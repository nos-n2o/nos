//! sFlow v5 agent settings (`Config.sflow`, #1800), read by `nos-sflowd`;
//! `nos-acld` installs the ingress sampling filters.

use std::net::IpAddr;

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::{name_charset, routing_table_reference_valid, unique_key_in};

use super::Config;

/// At most this many collectors.
pub const MAX_SFLOW_COLLECTORS: usize = 4;
/// Default collector UDP port.
pub const SFLOW_PORT_DEFAULT: u16 = 6343;
/// Default sampling rate: one packet in 4096.
pub const SFLOW_RATE_DEFAULT: u32 = 4096;
/// Largest sampling rate (24 bits).
pub const SFLOW_RATE_MAX: u32 = 16_777_215;
/// Default counter polling interval, seconds.
pub const SFLOW_POLLING_DEFAULT: u32 = 30;

fn default_rate() -> u32 {
    SFLOW_RATE_DEFAULT
}

fn default_polling() -> u32 {
    SFLOW_POLLING_DEFAULT
}

/// The sFlow agent: no collector or no interface means `nos-sflowd` idles.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct SflowSettings {
    /// Collectors the datagrams go to (0 to 4).
    #[serde(default)]
    #[garde(dive, length(max = 4))]
    #[cli(topic = SflowCollector, words = "collector")]
    pub collectors: Vec<SflowCollector>,

    /// The agent address in every datagram header; a unicast address.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[garde(custom(|a: &Option<IpAddr>, _ctx: &Config| agent_address_valid(a.as_ref())))]
    #[cli(topic = SflowAgentAddress, words = "agent-address")]
    pub agent_address: Option<IpAddr>,

    /// One packet in this many is sampled (1 to 16777215; 1 is for labs).
    #[serde(default = "default_rate")]
    #[garde(range(min = 1, max = 16_777_215))]
    #[cli(topic = SflowSamplingRate, words = "sampling-rate")]
    pub sampling_rate: u32,

    /// Seconds between counter samples (1 to 3600).
    #[serde(default = "default_polling")]
    #[garde(range(min = 1, max = 3600))]
    #[cli(topic = SflowPollingInterval, words = "polling-interval")]
    pub polling_interval: u32,

    /// The sampled interfaces: physical `Interface`s or `PortAggregate`s.
    #[serde(default)]
    #[garde(custom(|v: &Vec<String>, ctx: &Config| interfaces_valid(v, ctx)))]
    #[cli(topic = SflowInterface, words = "interface")]
    pub interfaces: Vec<String>,
}

impl Default for SflowSettings {
    fn default() -> Self {
        SflowSettings {
            collectors: Vec::new(),
            agent_address: None,
            sampling_rate: SFLOW_RATE_DEFAULT,
            polling_interval: SFLOW_POLLING_DEFAULT,
            interfaces: Vec::new(),
        }
    }
}

/// One collector.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct SflowCollector {
    /// Collector name, unique among collectors.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| name_charset(n)),
        custom(|n: &String, ctx: &Config| unique_key_in(n, &ctx.sflow.collectors, |c| &c.name))
    )]
    #[cli(key)]
    pub name: String,

    /// The collector's address; unicast.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[garde(custom(|a: &Option<IpAddr>, _ctx: &Config| collector_address_valid(a.as_ref())))]
    #[cli(topic = SflowCollectorAddress, words = "address")]
    pub address: Option<IpAddr>,

    /// UDP port. Default 6343.
    #[serde(default)]
    #[garde(range(min = 1))]
    #[cli(topic = SflowCollectorPort, words = "port")]
    pub port: Option<u16>,

    /// Send from inside this routing table's VRF. Default: the default netns.
    #[serde(default)]
    #[garde(custom(|rt: &Option<String>, ctx: &Config| routing_table_reference_valid(rt.as_ref(), ctx)))]
    #[cli(topic = SflowCollectorRoutingTable, words = "routing-table")]
    pub routing_table: Option<String>,
}

fn agent_address_valid(a: Option<&IpAddr>) -> garde::Result {
    let Some(a) = a else { return Ok(()) };
    if a.is_unspecified() || a.is_multicast() {
        return Err(garde::Error::new("agent-address must be unicast"));
    }
    Ok(())
}

fn collector_address_valid(a: Option<&IpAddr>) -> garde::Result {
    let Some(a) = a else {
        return Err(garde::Error::new("a collector needs an address"));
    };
    if a.is_unspecified() || a.is_multicast() {
        return Err(garde::Error::new("collector address must be unicast"));
    }
    Ok(())
}

fn interfaces_valid(v: &[String], ctx: &Config) -> garde::Result {
    let mut seen: Vec<&str> = Vec::new();
    for i in v {
        let known = ctx
            .interfaces
            .iter()
            .any(|x| x.name == *i && x.port_aggregate.is_none())
            || ctx.port_aggregates.iter().any(|a| a.name == *i);
        if !known {
            return Err(garde::Error::new(format!(
                "sflow interface '{}' is not an interface or port aggregate (bond members are sampled through the aggregate)",
                i
            )));
        }
        if seen.contains(&i.as_str()) {
            return Err(garde::Error::new(format!(
                "sflow interface '{}' repeated",
                i
            )));
        }
        seen.push(i);
    }
    Ok(())
}

/// Cross-field rule of the whole section: sampling needs an agent address.
pub(crate) fn valid_sflow(s: &SflowSettings, _ctx: &Config) -> garde::Result {
    if (!s.collectors.is_empty() || !s.interfaces.is_empty()) && s.agent_address.is_none() {
        return Err(garde::Error::new("sflow needs an agent-address"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Interface;

    fn cfg(s: SflowSettings) -> Config {
        Config {
            interfaces: vec![Interface {
                name: "eth1".into(),
                ..Default::default()
            }],
            sflow: s,
            ..Default::default()
        }
    }

    fn good() -> SflowSettings {
        SflowSettings {
            collectors: vec![SflowCollector {
                name: "c1".into(),
                address: Some("10.0.0.9".parse().unwrap()),
                ..Default::default()
            }],
            agent_address: Some("10.0.0.1".parse().unwrap()),
            interfaces: vec!["eth1".into()],
            ..Default::default()
        }
    }

    fn ok(s: SflowSettings) -> bool {
        let c = cfg(s);
        c.validate_with(&c).is_ok()
    }

    #[test]
    fn defaults_and_good_pass() {
        assert!(ok(SflowSettings::default()));
        assert!(ok(good()));
    }

    #[test]
    fn rules() {
        let mut s = good();
        s.agent_address = None;
        assert!(!ok(s), "agent address required");
        let mut s = good();
        s.sampling_rate = 0;
        assert!(!ok(s));
        let mut s = good();
        s.sampling_rate = SFLOW_RATE_MAX + 1;
        assert!(!ok(s));
        let mut s = good();
        s.polling_interval = 0;
        assert!(!ok(s));
        let mut s = good();
        s.interfaces[0] = "nope".into();
        assert!(!ok(s));
        let mut s = good();
        s.interfaces.push(s.interfaces[0].clone());
        assert!(!ok(s), "repeated interface");
        let mut s = good();
        s.collectors[0].address = Some("224.0.0.1".parse().unwrap());
        assert!(!ok(s), "multicast collector");
        let mut s = good();
        s.collectors[0].address = None;
        assert!(!ok(s));
        let mut s = good();
        s.collectors[0].routing_table = Some("ghost".into());
        assert!(!ok(s));
        let mut s = good();
        s.collectors = (0..5)
            .map(|i| SflowCollector {
                name: format!("c{i}"),
                address: Some("10.0.0.9".parse().unwrap()),
                ..Default::default()
            })
            .collect();
        assert!(!ok(s), "at most four collectors");
    }

    #[test]
    fn old_config_loads_with_defaults() {
        let s: SflowSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, SflowSettings::default());
    }
}
