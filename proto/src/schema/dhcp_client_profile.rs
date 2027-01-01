//! Named DHCP client settings (`dhcp-client-profile`, #2068), referenced by
//! bare name from a `Subinterface`; `nos-dhcpcd` reads it. RFC 2131, 2132,
//! 3442 (v4); RFC 8415 (v6).

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::{name_charset, unique_key_in};

use super::{Config, Subinterface};

/// A DHCP client profile.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
#[allow(clippy::struct_excessive_bools)] // each bool is an independent schema field
pub struct DhcpClientProfile {
    /// Profile name; the key.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| name_charset(n)),
        custom(|n: &String, ctx: &Config| unique_key_in(n, &ctx.dhcp_client_profiles, |p| &p.name))
    )]
    #[cli(key)]
    pub name: String,

    /// Run the `DHCPv4` client. At least one of `ipv4` and `ipv6` is needed.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpClientIpv4, words = "ipv4")]
    pub ipv4: bool,

    /// Run the `DHCPv6` client (addresses only, no prefix delegation). The
    /// link must have `l3 accept-ra`: `DHCPv6` carries no default route.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpClientIpv6, words = "ipv6")]
    pub ipv6: bool,

    /// Administrative distance of the routes of the lease, 1 to 255. Default:
    /// the `distance dhcp` of the routing table (254).
    #[serde(default)]
    #[garde(inner(range(min = 1)))]
    #[cli(topic = DhcpClientDistance, words = "distance")]
    pub distance: Option<u8>,

    /// Host name sent to the v4 server (option 12). Default: not sent.
    #[serde(default)]
    #[garde(inner(length(min = 1, max = 63), custom(|h: &String, _ctx: &Config| option_hostname(h))))]
    #[cli(topic = DhcpClientHostname, words = "hostname")]
    pub hostname: Option<String>,

    /// Client identifier sent to the v4 server (option 61, type 0). Default:
    /// the MAC address of the link (type 1).
    #[serde(default)]
    #[garde(inner(length(min = 1, max = 64), custom(|c: &String, _ctx: &Config| printable(c))))]
    #[cli(topic = DhcpClientClientId, words = "client-id")]
    pub client_id: Option<String>,

    /// Give the lease back when the client process stops. Default off: a
    /// restart keeps the address.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpClientReleaseOnShutdown, words = "release-on-shutdown")]
    pub release_on_shutdown: bool,

    /// Ask the server for DNS servers. They are shown, not applied.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpClientRequestDns, words = "request-dns")]
    pub request_dns: bool,

    /// Ask the server for NTP servers. They are shown, not applied.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = DhcpClientRequestNtp, words = "request-ntp")]
    pub request_ntp: bool,
}

fn option_hostname(h: &str) -> garde::Result {
    if h.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Ok(());
    }
    Err(garde::Error::new(
        "hostname must be letters, digits, '-' and '.'",
    ))
}

fn printable(c: &str) -> garde::Result {
    if c.bytes().all(|b| b.is_ascii_graphic()) {
        return Ok(());
    }
    Err(garde::Error::new(
        "client-id must be printable ASCII without spaces",
    ))
}

impl DhcpClientProfile {
    /// Cross-field rule: a profile without an address family does nothing.
    pub fn check(&self) -> Result<(), String> {
        if self.ipv4 || self.ipv6 {
            return Ok(());
        }
        Err(format!(
            "dhcp client profile '{}' needs ipv4, ipv6 or both",
            self.name
        ))
    }
}

/// If set, `dhcp_client` must name an existing `DhcpClientProfile`.
pub fn dhcp_client_reference_valid(profile: Option<&String>, ctx: &Config) -> garde::Result {
    let Some(name) = profile else { return Ok(()) };
    if !ctx.dhcp_client_profiles.iter().any(|p| &p.name == name) {
        return Err(garde::Error::new(format!(
            "dhcp client profile '{name}' does not exist"
        )));
    }
    Ok(())
}

/// The rules of `dhcp-client` against its siblings on one link: no relay on
/// the same subinterface, and `accept-ra` for an `ipv6` profile. Tag 0 is the
/// link itself, so its settings are those of `link` (`accept_ra`, has a relay).
pub(crate) fn valid_dhcp_clients(
    owner: &str,
    subs: &[Subinterface],
    link: (bool, bool),
    ctx: &Config,
) -> garde::Result {
    for sub in subs {
        let Some(name) = &sub.dhcp_client else {
            continue;
        };
        let (accept_ra, link_relay) = if sub.tag == 0 {
            link
        } else {
            (sub.l3.accept_ra, false)
        };
        let at = format!("{owner}.{}", sub.tag);
        if sub.dhcp_relay.is_some() || link_relay {
            return Err(garde::Error::new(format!(
                "{at} has both dhcp-client and dhcp-relay: set only one"
            )));
        }
        let v6 = ctx
            .dhcp_client_profiles
            .iter()
            .any(|p| &p.name == name && p.ipv6);
        if v6 && !accept_ra {
            return Err(garde::Error::new(format!(
                "{at} uses dhcp client profile '{name}' with ipv6: it needs l3 accept-ra, DHCPv6 gives no default route"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{DhcpRelayProfile, DhcpRelayServer, Interface, PortAggregate};

    fn profile(name: &str, ipv4: bool, ipv6: bool) -> DhcpClientProfile {
        DhcpClientProfile {
            name: name.into(),
            ipv4,
            ipv6,
            ..Default::default()
        }
    }

    /// `eth1` with a client on tag 0 and on tag 100.
    fn config() -> Config {
        let sub = |tag, client: &str| Subinterface {
            tag,
            dhcp_client: Some(client.into()),
            ..Default::default()
        };
        Config {
            dhcp_client_profiles: vec![profile("v4", true, false), profile("v6", false, true)],
            dhcp_relay_profiles: vec![DhcpRelayProfile {
                name: "relay".into(),
                servers: vec![DhcpRelayServer {
                    address: "192.0.2.1".parse().unwrap(),
                    routing_table: None,
                }],
                ..Default::default()
            }],
            interfaces: vec![Interface {
                name: "eth1".into(),
                subinterfaces: vec![sub(0, "v4"), sub(100, "v4")],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn error(c: &Config) -> String {
        c.validate_with(c)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn a_client_on_a_subinterface_is_valid_and_needs_its_profile() {
        let mut c = config();
        assert_eq!(error(&c), "");
        c.dhcp_client_profiles.remove(0);
        assert!(error(&c).contains("dhcp client profile 'v4' does not exist"));
    }

    #[test]
    fn a_profile_needs_a_family_and_sane_values() {
        let mut c = config();
        c.dhcp_client_profiles[0].ipv4 = false;
        assert!(error(&c).contains("needs ipv4, ipv6 or both"));
        type Set = fn(&mut DhcpClientProfile);
        let ok: [Set; 3] = [
            |p| p.distance = Some(1),
            |p| p.hostname = Some("edge-1.example".into()),
            |p| p.client_id = Some("site:42".into()),
        ];
        let bad: [Set; 6] = [
            |p| p.distance = Some(0),
            |p| p.hostname = Some(String::new()),
            |p| p.hostname = Some("a b".into()),
            |p| p.client_id = Some("a b".into()),
            |p| p.client_id = Some("x".repeat(65)),
            |p| p.name = "a b".into(),
        ];
        for (i, set) in ok.iter().enumerate() {
            let mut c = config();
            set(&mut c.dhcp_client_profiles[0]);
            assert_eq!(error(&c), "", "{i}");
        }
        for (i, set) in bad.iter().enumerate() {
            let mut c = config();
            set(&mut c.dhcp_client_profiles[0]);
            assert!(!error(&c).is_empty(), "{i}");
        }
    }

    #[test]
    fn relay_and_client_exclude_each_other_on_one_link() {
        let relay = Some("relay".to_string());
        let mut c = config();
        c.interfaces[0].subinterfaces[1]
            .dhcp_relay
            .clone_from(&relay);
        assert!(error(&c).contains("eth1.100 has both"));
        // On the link itself: the same device as tag 0.
        let mut c = config();
        c.interfaces[0].dhcp_relay = relay;
        assert!(error(&c).contains("eth1.0 has both"));
        // Tag 100 alone is another device.
        c.interfaces[0].subinterfaces.remove(0);
        assert_eq!(error(&c), "");
    }

    #[test]
    fn ipv6_needs_accept_ra_on_the_same_device() {
        let mut c = config();
        for s in &mut c.interfaces[0].subinterfaces {
            s.dhcp_client = Some("v6".into());
        }
        assert!(error(&c).contains("eth1.0 uses dhcp client profile 'v6'"));
        c.interfaces[0].l3.accept_ra = true;
        assert!(error(&c).contains("eth1.100 uses dhcp client profile 'v6'"));
        c.interfaces[0].subinterfaces[1].l3.accept_ra = true;
        assert_eq!(error(&c), "");
    }

    #[test]
    fn a_loopback_has_no_place_for_a_client_and_a_bond_does() {
        let mut c = config();
        c.routing_tables = vec![crate::schema::RoutingTable {
            name: "rt1".into(),
            ..Default::default()
        }];
        c.interfaces[0].name = "loopback-rt1".into();
        assert!(error(&c).contains("loopback interface must not have subinterfaces"));
        let mut c = config();
        let mut subs = std::mem::take(&mut c.interfaces[0].subinterfaces);
        subs[1].dhcp_client = Some("v6".into());
        c.port_aggregates = vec![PortAggregate {
            name: "bond1".into(),
            subinterfaces: subs,
            ..Default::default()
        }];
        assert!(error(&c).contains("bond1.100 uses dhcp client profile 'v6'"));
        c.port_aggregates[0].subinterfaces[1].l3.accept_ra = true;
        assert_eq!(error(&c), "");
    }
}
