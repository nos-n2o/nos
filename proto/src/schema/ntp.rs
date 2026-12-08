//! NTP / NTS client settings (`Config.ntp`, #1769), read by `nos-ntpd`.

use std::net::IpAddr;

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::{name_charset, routing_table_reference_valid, unique_key_in};

use super::dns::host_resolvable;
use super::{Config, Host};

/// At most this many NTP servers.
pub const MAX_NTP_SERVERS: usize = 8;
/// Default NTP UDP port.
pub const NTP_PORT_DEFAULT: u16 = 123;

/// The time client: no server means `nos-ntpd` idles.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct NtpSettings {
    /// Time servers (0 to 8).
    #[serde(default)]
    #[garde(dive, length(max = 8), custom(|v: &Vec<NtpServer>, _ctx: &Config| tls_needs_nts(v)))]
    #[cli(topic = NtpServers, words = "server")]
    pub servers: Vec<NtpServer>,

    /// Source address of the queries; it must be local (`bind(2)`).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[garde(skip)]
    #[cli(topic = NtpSourceAddress, words = "source-address")]
    pub source_address: Option<IpAddr>,
}

/// One time server.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
#[garde(allow_unvalidated)]
pub struct NtpServer {
    /// Server name, unique among NTP servers.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| name_charset(n)),
        custom(|n: &String, ctx: &Config| unique_key_in(n, &ctx.ntp.servers, |s| &s.name))
    )]
    #[cli(key)]
    pub name: String,

    /// The server: an IP or a DNS name (a name needs `dns server`).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[garde(custom(|h: &Host, ctx: &Config| host_resolvable(h, ctx)))]
    #[cli(topic = NtpAddress)]
    pub address: Host,

    /// Query from inside this routing table's VRF. Default: the default netns.
    #[serde(default)]
    #[garde(custom(|rt: &Option<String>, ctx: &Config| routing_table_reference_valid(rt.as_ref(), ctx)))]
    #[cli(topic = NtpRoutingTable)]
    pub routing_table: Option<String>,

    /// Use NTS (RFC 8915): NTS-KE over TLS 1.3, then authenticated NTP.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = NtpNts)]
    pub nts: bool,

    /// Break selection ties in favour of this server.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = NtpPrefer)]
    pub prefer: bool,

    /// NTP UDP port. Default 123 (with NTS, the port NTS-KE returns).
    #[serde(default)]
    #[garde(range(min = 1))]
    #[cli(topic = NtpPort)]
    pub port: Option<u16>,

    /// How the NTS-KE server is authenticated; only with `nts`. Default: the
    /// public web roots.
    #[serde(default)]
    #[garde(custom(|t: &Option<NtpTls>, _ctx: &Config| tls_valid(t.as_ref())))]
    #[cli(topic = NtpTls)]
    pub tls: Option<NtpTls>,
}

/// Replaces the web roots for one NTS-KE server.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct NtpTls {
    /// PEM CA certificate(s) the server certificate must chain to. Exactly one
    /// of this and `fingerprint`.
    #[serde(default)]
    #[cli(topic = NtpTlsCa)]
    pub ca: Option<String>,

    /// `SHA-256:AB:CD:...` of the server's own certificate.
    #[serde(default)]
    #[cli(topic = NtpTlsFingerprint)]
    pub fingerprint: Option<String>,
}

fn tls_valid(t: Option<&NtpTls>) -> garde::Result {
    let Some(t) = t else { return Ok(()) };
    match (&t.ca, &t.fingerprint) {
        (Some(_), None) => Ok(()),
        (None, Some(f)) if super::logging::parse_fingerprint(f).is_some() => Ok(()),
        (None, Some(_)) => Err(garde::Error::new("fingerprint must be SHA-256:AB:CD:...")),
        _ => Err(garde::Error::new("set exactly one of ca and fingerprint")),
    }
}

/// `tls` needs `nts`.
fn tls_needs_nts(servers: &[NtpServer]) -> garde::Result {
    match servers.iter().find(|s| s.tls.is_some() && !s.nts) {
        Some(s) => Err(garde::Error::new(format!(
            "ntp server '{}': tls needs nts",
            s.name
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_rules() {
        assert!(tls_valid(None).is_ok());
        let both = NtpTls {
            ca: Some("x".into()),
            fingerprint: Some("y".into()),
        };
        assert!(tls_valid(Some(&both)).is_err());
        assert!(tls_valid(Some(&NtpTls::default())).is_err());
        let ca = NtpTls {
            ca: Some("pem".into()),
            fingerprint: None,
        };
        assert!(tls_valid(Some(&ca)).is_ok());
        let bad = NtpTls {
            ca: None,
            fingerprint: Some("nope".into()),
        };
        assert!(tls_valid(Some(&bad)).is_err());
    }

    #[test]
    fn tls_needs_nts_rule() {
        let mut servers = vec![NtpServer {
            name: "a".into(),
            tls: Some(NtpTls::default()),
            ..Default::default()
        }];
        assert!(tls_needs_nts(&servers).is_err());
        servers[0].nts = true;
        assert!(tls_needs_nts(&servers).is_ok());
    }
}
