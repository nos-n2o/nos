//! DNS resolver settings (`Config.dns`, #1773), read by every daemon that
//! resolves a `Host` name through `nos-dns`.

use std::net::IpAddr;

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::routing_table_reference_valid;

use super::host::valid_dns_name;
use super::Config;

/// At most this many resolver servers.
pub const MAX_DNS_SERVERS: usize = 3;
/// At most this many search domains.
pub const MAX_DNS_SEARCH: usize = 6;

/// The DNS resolver: servers (tried in order) and search domains.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct DnsSettings {
    /// Resolver servers, tried in order (0 to 3).
    #[serde(default)]
    #[garde(dive, custom(|v: &Vec<DnsServer>, _ctx: &Config| servers_valid(v)))]
    #[cli(topic = DnsServers, words = "server")]
    pub servers: Vec<DnsServer>,

    /// Search domains for a name without a dot (0 to 6).
    #[serde(default)]
    #[garde(custom(|v: &Vec<String>, _ctx: &Config| search_valid(v)))]
    #[cli(topic = DnsSearch, words = "search")]
    pub search: Vec<String>,
}

/// One resolver server.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct DnsServer {
    /// The server's address; the key.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[garde(skip)]
    #[cli(key)]
    pub address: IpAddr,

    /// Query from inside this routing table's VRF. Default: the default netns.
    #[serde(default)]
    #[garde(custom(|rt: &Option<String>, ctx: &Config| routing_table_reference_valid(rt.as_ref(), ctx)))]
    #[cli(topic = DnsServerRoutingTable)]
    pub routing_table: Option<String>,
}

impl Default for DnsServer {
    fn default() -> Self {
        Self {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            routing_table: None,
        }
    }
}

fn servers_valid(v: &[DnsServer]) -> garde::Result {
    if v.len() > MAX_DNS_SERVERS {
        return Err(garde::Error::new("at most 3 dns servers"));
    }
    for (i, s) in v.iter().enumerate() {
        if s.address.is_unspecified() || s.address.is_multicast() {
            return Err(garde::Error::new("dns server must be a unicast address"));
        }
        if v[..i].iter().any(|p| p.address == s.address) {
            return Err(garde::Error::new("duplicate dns server"));
        }
    }
    Ok(())
}

fn search_valid(v: &[String]) -> garde::Result {
    if v.len() > MAX_DNS_SEARCH {
        return Err(garde::Error::new("at most 6 search domains"));
    }
    if v.iter().any(|d| !valid_dns_name(d)) {
        return Err(garde::Error::new("a search domain is not a valid DNS name"));
    }
    Ok(())
}

/// A `Host` that is a name needs a resolver: `ctx.dns` must have a server.
pub fn host_resolvable(h: &super::Host, ctx: &Config) -> garde::Result {
    if matches!(h, super::Host::Name(_)) && ctx.dns.servers.is_empty() {
        return Err(garde::Error::new(
            "a DNS name needs at least one `dns server`",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let s = |a: &str| DnsServer {
            address: a.parse().unwrap(),
            routing_table: None,
        };
        assert!(servers_valid(&[s("192.0.2.1"), s("2001:db8::1")]).is_ok());
        assert!(servers_valid(&[s("192.0.2.1"), s("192.0.2.1")]).is_err());
        assert!(servers_valid(&[s("0.0.0.0")]).is_err());
        let four: Vec<_> = (1..5).map(|i| s(&format!("192.0.2.{i}"))).collect();
        assert!(servers_valid(&four).is_err());
        assert!(search_valid(&["example.com".into()]).is_ok());
        assert!(search_valid(&["bad name".into()]).is_err());
        let many = vec!["a.com".to_string(); 7];
        assert!(search_valid(&many).is_err());
    }

    #[test]
    fn name_needs_server() {
        let mut c = Config::default();
        let h: super::super::Host = "x.example".parse().unwrap();
        assert!(host_resolvable(&h, &c).is_err());
        c.dns.servers.push(DnsServer::default());
        assert!(host_resolvable(&h, &c).is_ok());
    }
}
