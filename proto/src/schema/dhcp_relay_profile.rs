//! Named DHCP relay settings (`dhcp-relay-profile`, #1743), referenced by bare
//! name from an `Interface`, `Subinterface` or `BroadcastDomain`; `nos-relayd`
//! reads it. RFC 2131, 3046, 3527, 5107 (v4); RFC 8415 (v6).

use std::net::IpAddr;

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::{name_charset, routing_table_reference_valid, unique_key_in};

use super::Config;

/// At most this many servers per profile.
pub const MAX_SERVERS: usize = 8;
/// `max-hops` default (RFC 8415 `HOP_COUNT_LIMIT`).
pub const MAX_HOPS_DEFAULT: u8 = 8;
/// `rate-limit` default, packets per second per link.
pub const RATE_LIMIT_DEFAULT: u32 = 100;

/// A DHCP relay profile.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct DhcpRelayProfile {
    /// Profile name; the key.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| name_charset(n)),
        custom(|n: &String, ctx: &Config| unique_key_in(n, &ctx.dhcp_relay_profiles, |p| &p.name))
    )]
    #[cli(key)]
    pub name: String,

    /// Servers (1 to 8). A v4 address enables the `DHCPv4` relay, a v6 one the
    /// `DHCPv6` relay.
    #[serde(default)]
    #[garde(dive, custom(|v: &Vec<DhcpRelayServer>, ctx: &Config| servers_valid(v, ctx)))]
    #[cli(topic = DhcpRelayServers, words = "server")]
    pub servers: Vec<DhcpRelayServer>,

    /// An `Interface` (usually a loopback) whose address is the source of
    /// relayed packets and the v4 `giaddr`.
    #[serde(default)]
    #[garde(custom(|i: &Option<String>, ctx: &Config| source_interface_valid(i.as_ref(), ctx)))]
    #[cli(topic = DhcpRelaySourceInterface, words = "source-interface")]
    pub source_interface: Option<String>,

    /// Relay agent information option 82 (RFC 3046).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpRelayOption82, words = "option-82")]
    pub option_82: DhcpRelayOption82,

    /// Add sub-option 5, link selection (RFC 3527, v4 only).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpRelayLinkSelection, words = "link-selection")]
    pub link_selection: bool,

    /// Add sub-option 11, server identifier override (RFC 5107, v4 only).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpRelayServerIdOverride, words = "server-id-override")]
    pub server_id_override: bool,

    /// Hop limit (1 to 16). Default 8.
    #[serde(default = "hops_default")]
    #[garde(range(min = 1, max = 16))]
    #[cli(topic = DhcpRelayMaxHops, words = "max-hops")]
    pub max_hops: u8,

    /// Packets per second per link (1 to 100000). Default 100.
    #[serde(default = "rate_default")]
    #[garde(range(min = 1, max = 100_000))]
    #[cli(topic = DhcpRelayRateLimit, words = "rate-limit")]
    pub rate_limit: u32,
}

fn hops_default() -> u8 {
    MAX_HOPS_DEFAULT
}
fn rate_default() -> u32 {
    RATE_LIMIT_DEFAULT
}

impl Default for DhcpRelayProfile {
    fn default() -> Self {
        Self {
            name: String::new(),
            servers: Vec::new(),
            source_interface: None,
            option_82: DhcpRelayOption82::default(),
            link_selection: false,
            server_id_override: false,
            max_hops: MAX_HOPS_DEFAULT,
            rate_limit: RATE_LIMIT_DEFAULT,
        }
    }
}

/// Option 82 settings.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct DhcpRelayOption82 {
    /// Add option 82. Default off (RFC 3046 s2.1).
    #[serde(default)]
    #[cli(topic = DhcpRelayOption82Enable, words = "enable")]
    pub enable: bool,
    /// Sub-option 1 (and the `DHCPv6` Interface-Id). Default: the interface name.
    #[serde(default)]
    #[cli(topic = DhcpRelayCircuitId, words = "circuit-id")]
    pub circuit_id: Option<String>,
    /// Sub-option 2. No default: it is only sent when set.
    #[serde(default)]
    #[cli(topic = DhcpRelayRemoteId, words = "remote-id")]
    pub remote_id: Option<String>,
}

/// One server of a profile.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct DhcpRelayServer {
    /// The server's address; the key.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[garde(skip)]
    #[cli(key)]
    pub address: IpAddr,

    /// Reach the server inside this routing table. Default: the client link's.
    #[serde(default)]
    #[garde(custom(|rt: &Option<String>, ctx: &Config| routing_table_reference_valid(rt.as_ref(), ctx)))]
    #[cli(topic = DhcpRelayServerRoutingTable)]
    pub routing_table: Option<String>,
}

impl Default for DhcpRelayServer {
    fn default() -> Self {
        Self {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            routing_table: None,
        }
    }
}

fn servers_valid(v: &[DhcpRelayServer], _ctx: &Config) -> garde::Result {
    if v.is_empty() || v.len() > MAX_SERVERS {
        return Err(garde::Error::new("1 to 8 servers"));
    }
    for (i, s) in v.iter().enumerate() {
        let a = s.address;
        if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
            return Err(garde::Error::new(
                "server must not be unspecified, loopback or multicast",
            ));
        }
        if v[..i].iter().any(|p| p.address == a) {
            return Err(garde::Error::new("duplicate server"));
        }
    }
    Ok(())
}

fn source_interface_valid(i: Option<&String>, ctx: &Config) -> garde::Result {
    match i {
        Some(n) if !ctx.interfaces.iter().any(|x| &x.name == n) => Err(garde::Error::new(format!(
            "source interface '{n}' does not exist"
        ))),
        _ => Ok(()),
    }
}

impl DhcpRelayProfile {
    /// Cross-field rules (`link-selection`, `server-id-override` need a v4
    /// server; `source-interface` with v4 servers needs option 82 or link
    /// selection so a reply finds its link).
    pub fn check(&self) -> Result<(), String> {
        let v4 = self.servers.iter().any(|s| s.address.is_ipv4());
        if (self.link_selection || self.server_id_override) && !v4 {
            return Err("link-selection and server-id-override need a v4 server".into());
        }
        if self.source_interface.is_some() && v4 && !(self.option_82.enable || self.link_selection)
        {
            return Err(
                "source-interface with a v4 server needs option-82 or link-selection".into(),
            );
        }
        Ok(())
    }
}

/// If set, `dhcp_relay` must name an existing `DhcpRelayProfile`.
pub fn dhcp_relay_reference_valid(profile: Option<&String>, ctx: &Config) -> garde::Result {
    let Some(name) = profile else { return Ok(()) };
    if !ctx.dhcp_relay_profiles.iter().any(|p| &p.name == name) {
        return Err(garde::Error::new(format!(
            "dhcp relay profile '{name}' does not exist"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn srv(a: &str) -> DhcpRelayServer {
        DhcpRelayServer {
            address: a.parse().unwrap(),
            routing_table: None,
        }
    }

    #[test]
    fn server_rules() {
        let c = Config::default();
        assert!(servers_valid(&[srv("192.0.2.1"), srv("2001:db8::1")], &c).is_ok());
        assert!(servers_valid(&[], &c).is_err());
        assert!(servers_valid(&[srv("127.0.0.1")], &c).is_err());
        assert!(servers_valid(&[srv("ff02::1:2")], &c).is_err());
        assert!(servers_valid(&[srv("192.0.2.1"), srv("192.0.2.1")], &c).is_err());
    }

    #[test]
    fn cross_field_rules() {
        let mut p = DhcpRelayProfile {
            servers: vec![srv("2001:db8::1")],
            link_selection: true,
            ..Default::default()
        };
        assert!(p.check().is_err());
        p.servers = vec![srv("192.0.2.1")];
        assert!(p.check().is_ok());
        p.source_interface = Some("loopback-0".into());
        p.link_selection = false;
        assert!(p.check().is_err());
        p.option_82.enable = true;
        assert!(p.check().is_ok());
    }

    #[test]
    fn references_and_whole_profile_validation() {
        use garde::Validate;
        let mut c = Config::default();
        assert_eq!(DhcpRelayServer::default().address.to_string(), "0.0.0.0");
        assert!(dhcp_relay_reference_valid(None, &c).is_ok());
        let missing = "p".to_string();
        assert!(dhcp_relay_reference_valid(Some(&missing), &c).is_err());
        assert!(source_interface_valid(None, &c).is_ok());
        assert!(source_interface_valid(Some(&"lo0".to_string()), &c).is_err());
        c.interfaces.push(crate::schema::Interface {
            name: "lo0".into(),
            ..Default::default()
        });
        assert!(source_interface_valid(Some(&"lo0".to_string()), &c).is_ok());
        let p = DhcpRelayProfile {
            name: "p".into(),
            servers: vec![srv("192.0.2.1")],
            source_interface: Some("lo0".into()),
            ..Default::default()
        };
        let r = p.validate_with(&c);
        assert!(r.is_ok(), "{r:?}");
        c.dhcp_relay_profiles.push(p.clone());
        assert!(dhcp_relay_reference_valid(Some(&missing), &c).is_ok());
        // A bad name, no server, an unknown source and a zero rate all fail.
        let bad = DhcpRelayProfile {
            name: "has space".into(),
            servers: vec![],
            source_interface: Some("nope".into()),
            rate_limit: 0,
            ..Default::default()
        };
        assert!(bad.validate_with(&c).is_err());
    }
}
