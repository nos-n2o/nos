//! A `nos_dns::Resolver` built from `Config.dns`, and `Host` resolution.

use std::net::IpAddr;
use std::path::Path;

use nos_dns::{DnsError, Family, Resolver, Server};
use nos_proto::schema::{DnsSettings, Host};

use crate::vrf::vrf_device;

/// The resolver for `dns`. A server whose routing table has no VRF device yet
/// is left out (the caller rebuilds on its next tick).
pub async fn resolver(watchdog_socket: &Path, dns: &DnsSettings) -> Resolver {
    let mut servers = Vec::new();
    for s in &dns.servers {
        let vrf = match &s.routing_table {
            Some(t) => match vrf_device(watchdog_socket, t).await {
                Some(v) => Some(v),
                None => continue,
            },
            None => None,
        };
        servers.push(Server::new(s.address, vrf));
    }
    Resolver::new(servers, dns.search.clone())
}

/// The addresses of `host`: a literal IP needs no query.
pub async fn resolve_host(
    resolver: &Resolver,
    host: &Host,
    family: Family,
) -> Result<Vec<IpAddr>, DnsError> {
    match host {
        Host::Ip(ip) => Ok(vec![*ip]),
        Host::Name(n) => resolver.resolve(n, family).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literal_needs_no_server() {
        let r = Resolver::new(vec![], vec![]);
        let h: Host = "192.0.2.1".parse().unwrap();
        assert_eq!(
            resolve_host(&r, &h, Family::Any).await.unwrap(),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        let n: Host = "x.example".parse().unwrap();
        assert!(resolve_host(&r, &n, Family::Any).await.is_err());
    }

    #[tokio::test]
    async fn server_in_unknown_vrf_is_skipped() {
        let dns = DnsSettings {
            servers: vec![nos_proto::schema::DnsServer {
                address: "192.0.2.53".parse().unwrap(),
                routing_table: Some("rt9".into()),
            }],
            search: vec![],
        };
        let r = resolver(Path::new("/nonexistent/wd.sock"), &dns).await;
        let n: Host = "x.example".parse().unwrap();
        assert!(resolve_host(&r, &n, Family::Any).await.is_err());
    }
}
