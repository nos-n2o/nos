//! Port mirroring (`mirror-session`, #1777): SPAN to a local interface or
//! ERSPAN type II/III to a remote collector. `nos-acld` owns the tc mirror
//! filters; `nos-interfaced` only creates the ERSPAN device.

use std::net::IpAddr;

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::{routing_table_reference_valid, unique_key_in};

use super::Config;

/// At most this many mirror sessions.
pub const MAX_SESSIONS: usize = 4;
/// At most this many sources per session.
pub const MAX_SOURCES: usize = 16;
/// Largest ERSPAN session id (10 bits).
pub const ERSPAN_ID_MAX: u16 = 1023;

/// Which direction of a source is copied.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum MirrorDirection {
    /// Frames received on the source.
    In,
    /// Frames sent by the source.
    Out,
    /// Both directions.
    #[default]
    Both,
}

/// ERSPAN encapsulation version (the kernel's `erspan_ver` 1 and 2).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum ErspanVersion {
    /// Type II (`erspan_ver 1`).
    #[default]
    Ii,
    /// Type III (`erspan_ver 2`).
    Iii,
}

impl ErspanVersion {
    /// The kernel's `IFLA_GRE_ERSPAN_VER`.
    pub fn kernel(self) -> u8 {
        match self {
            ErspanVersion::Ii => 1,
            ErspanVersion::Iii => 2,
        }
    }
}

/// One mirrored interface.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
pub struct MirrorSource {
    /// Name of an `Interface` or `PortAggregate`; the key.
    #[garde(length(min = 1, max = 15))]
    #[cli(key)]
    pub name: String,

    /// Which direction is copied.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MirrorSessionSourceDirection, words = "direction")]
    pub direction: MirrorDirection,
}

/// A named mirror session.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
pub struct MirrorSession {
    /// Session name, 1 to 64 characters (letters, digits, `_`, `-`); the key.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.mirror_sessions, |s| &s.name))
    )]
    #[cli(key)]
    pub name: String,

    /// The mirrored interfaces.
    #[serde(default)]
    #[garde(dive, length(max = 16))]
    #[cli(topic = MirrorSessionSource, words = "source")]
    pub sources: Vec<MirrorSource>,

    /// SPAN: the local interface that receives the copies. Exclusive with
    /// `erspan-destination`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MirrorSessionDestinationInterface, words = "destination-interface")]
    pub destination_interface: Option<String>,

    /// ERSPAN: the tunnel's local address.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MirrorSessionErspanSource, words = "erspan-source")]
    pub erspan_source: Option<String>,

    /// ERSPAN: the collector's address, the same family as the source.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MirrorSessionErspanDestination, words = "erspan-destination")]
    pub erspan_destination: Option<String>,

    /// ERSPAN: the routing table (VRF) the underlay lookup uses; unset: the
    /// default VRF.
    #[serde(default)]
    #[garde(custom(|rt: &Option<String>, ctx: &Config| routing_table_reference_valid(rt.as_ref(), ctx)))]
    #[cli(topic = MirrorSessionErspanRoutingTable, words = "erspan-routing-table")]
    pub erspan_routing_table: Option<String>,

    /// ERSPAN session id, 0 to 1023.
    #[serde(default)]
    #[garde(range(max = 1023))]
    #[cli(topic = MirrorSessionErspanId, words = "erspan-id")]
    pub erspan_id: u16,

    /// ERSPAN version.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MirrorSessionErspanVersion, words = "erspan-version")]
    pub erspan_version: ErspanVersion,
}

impl MirrorSession {
    /// True when the session sends ERSPAN (the destination is a tunnel).
    pub fn is_erspan(&self) -> bool {
        self.erspan_destination.is_some()
    }
}

fn parse_addr(what: &str, v: Option<&str>) -> Result<Option<IpAddr>, String> {
    v.map(|s| {
        s.parse::<IpAddr>()
            .map_err(|_| format!("{what} '{s}' is not an IP address"))
    })
    .transpose()
}

/// `Config.mirror_sessions`: at most `MAX_SESSIONS`; every session names a
/// destination (exactly one kind), real sources and a destination that is
/// neither a source nor a bridge port.
pub(crate) fn valid_mirror_sessions(sessions: &[MirrorSession], ctx: &Config) -> garde::Result {
    if sessions.len() > MAX_SESSIONS {
        return Err(garde::Error::new(format!(
            "at most {MAX_SESSIONS} mirror sessions"
        )));
    }
    for s in sessions {
        check_session(s, ctx)
            .map_err(|m| garde::Error::new(format!("mirror-session {}: {m}", s.name)))?;
    }
    Ok(())
}

fn check_session(s: &MirrorSession, ctx: &Config) -> Result<(), String> {
    if s.sources.is_empty() {
        return Err("needs at least one source".into());
    }
    let mut seen: Vec<&str> = Vec::new();
    for src in &s.sources {
        let known = ctx
            .interfaces
            .iter()
            .any(|i| i.name == src.name && i.port_aggregate.is_none())
            || ctx.port_aggregates.iter().any(|a| a.name == src.name);
        if !known {
            return Err(format!(
                "source '{}' is not an interface or port aggregate (aggregate members are mirrored through the aggregate)",
                src.name
            ));
        }
        if seen.contains(&src.name.as_str()) {
            return Err(format!("source '{}' repeated", src.name));
        }
        seen.push(&src.name);
    }
    match (&s.destination_interface, &s.erspan_destination) {
        (Some(_), Some(_)) => {
            Err("destination-interface and erspan-destination are exclusive".into())
        }
        (None, None) => Err("needs a destination-interface or an erspan-destination".into()),
        (Some(d), None) => {
            if s.erspan_source.is_some() || s.erspan_routing_table.is_some() {
                return Err("erspan settings need an erspan-destination".into());
            }
            if seen.contains(&d.as_str()) {
                return Err(format!("destination '{d}' is also a source"));
            }
            let Some(i) = ctx.interfaces.iter().find(|i| &i.name == d) else {
                return Err(format!("destination interface '{d}' does not exist"));
            };
            if i.switching_profile.is_some() || i.port_aggregate.is_some() {
                return Err(format!("destination '{d}' is a bridge or bond port"));
            }
            Ok(())
        }
        (None, Some(_)) => {
            let src = parse_addr("erspan-source", s.erspan_source.as_deref())?
                .ok_or("erspan needs an erspan-source")?;
            let dst = parse_addr("erspan-destination", s.erspan_destination.as_deref())?
                .ok_or("erspan needs an erspan-destination")?;
            if src.is_ipv4() != dst.is_ipv4() {
                return Err(
                    "erspan-source and erspan-destination must share an address family".into(),
                );
            }
            if dst.is_unspecified() || dst.is_multicast() || src.is_unspecified() {
                return Err("erspan addresses must be unicast".into());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn versions_map_to_the_kernel_and_sessions_know_their_kind() {
        assert_eq!(ErspanVersion::Ii.kernel(), 1);
        assert_eq!(ErspanVersion::Iii.kernel(), 2);
        assert!(erspan("10.0.0.1", "10.0.0.2").is_erspan());
        assert!(!span("eth1").is_erspan());
    }

    #[test]
    fn more_destination_and_source_rules() {
        let mut s = span("eth1");
        s.erspan_source = Some("10.0.0.1".into());
        assert!(!ok(s), "erspan settings without an erspan destination");
        let mut s = span("eth1");
        s.sources.push(MirrorSource {
            name: "eth0".into(),
            ..Default::default()
        });
        assert!(!ok(s), "a source repeated");
        let mut s = erspan("10.0.0.1", "10.0.0.2");
        s.erspan_source = None;
        assert!(!ok(s), "erspan needs a source");
        let mut c = cfg(vec![span("eth1")]);
        c.interfaces[1].switching_profile = Some("sp".into());
        assert!(
            c.validate_with(&c).is_err(),
            "a bridge port is no destination"
        );
    }

    use super::*;
    use crate::schema::{Interface, RoutingTable};

    fn cfg(sessions: Vec<MirrorSession>) -> Config {
        let iface = |n: &str| Interface {
            name: n.into(),
            ..Default::default()
        };
        Config {
            interfaces: vec![iface("eth0"), iface("eth1"), iface("eth2")],
            routing_tables: vec![RoutingTable {
                name: "mgmt".into(),
                ..Default::default()
            }],
            mirror_sessions: sessions,
            ..Default::default()
        }
    }

    fn span(dst: &str) -> MirrorSession {
        MirrorSession {
            name: "s1".into(),
            sources: vec![MirrorSource {
                name: "eth0".into(),
                ..Default::default()
            }],
            destination_interface: Some(dst.into()),
            ..Default::default()
        }
    }

    fn erspan(src: &str, dst: &str) -> MirrorSession {
        MirrorSession {
            name: "e1".into(),
            sources: vec![MirrorSource {
                name: "eth0".into(),
                ..Default::default()
            }],
            erspan_source: Some(src.into()),
            erspan_destination: Some(dst.into()),
            erspan_routing_table: Some("mgmt".into()),
            erspan_id: 7,
            ..Default::default()
        }
    }

    fn ok(s: MirrorSession) -> bool {
        let c = cfg(vec![s]);
        c.validate_with(&c).is_ok()
    }

    #[test]
    fn span_and_erspan_pass() {
        assert!(ok(span("eth1")));
        assert!(ok(erspan("10.0.0.1", "10.0.0.2")));
        assert!(ok(erspan("2001:db8::1", "2001:db8::2")));
    }

    #[test]
    fn destination_rules() {
        assert!(!ok(span("eth0")), "destination is a source");
        assert!(!ok(span("nope")));
        assert!(!ok(erspan("10.0.0.1", "2001:db8::2")), "mixed families");
        assert!(!ok(erspan("10.0.0.1", "224.0.0.1")));
        assert!(!ok(erspan("x", "10.0.0.2")));
        let mut both = span("eth1");
        both.erspan_destination = Some("10.0.0.2".into());
        both.erspan_source = Some("10.0.0.1".into());
        assert!(!ok(both));
        let mut none = span("eth1");
        none.destination_interface = None;
        assert!(!ok(none));
        let mut vrf = erspan("10.0.0.1", "10.0.0.2");
        vrf.erspan_routing_table = Some("gone".into());
        assert!(!ok(vrf));
        let mut id = erspan("10.0.0.1", "10.0.0.2");
        id.erspan_id = 1024;
        assert!(!ok(id));
    }

    #[test]
    fn sources_and_limits() {
        let mut s = span("eth1");
        s.sources.clear();
        assert!(!ok(s));
        let mut s = span("eth1");
        s.sources[0].name = "nope".into();
        assert!(!ok(s));
        let many: Vec<_> = (0..5)
            .map(|i| MirrorSession {
                name: format!("s{i}"),
                ..span("eth1")
            })
            .collect();
        let c = cfg(many);
        assert!(c.validate_with(&c).is_err(), "more than four sessions");
    }
}
