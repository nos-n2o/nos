//! STAMP (RFC 8762) delay and loss measurement (#2065), run by `nos-stampd`:
//! `stamp-profile` holds the probe rate, the intervals and the damping of the
//! delay that the IGPs advertise; a `stamp-session` probes one destination over
//! a link or in a routing table; a `stamp-reflector` answers the probes of others.

use std::net::IpAddr;

use garde::Validate;
use ipnet::IpNet;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::{name_charset, routing_table_reference_valid, unique_key_in};

use super::Config;

/// The STAMP UDP port (RFC 8762 section 4).
pub const STAMP_PORT: u16 = 862;
/// Most `stamp-session` entries.
pub const STAMP_MAX_SESSIONS: usize = 256;
/// Default probe interval, milliseconds.
pub const STAMP_INTERVAL_DEFAULT: u32 = 1000;
/// Default measurement interval, seconds.
pub const STAMP_MEASUREMENT_INTERVAL_DEFAULT: u32 = 30;
/// Default advertisement interval, seconds.
pub const STAMP_ADVERTISE_INTERVAL_DEFAULT: u32 = 120;
/// Default advertisement threshold, percent.
pub const STAMP_ADVERTISE_THRESHOLD_DEFAULT: u16 = 10;
/// Default smallest change that is advertised, microseconds.
pub const STAMP_ADVERTISE_MINIMUM_CHANGE_DEFAULT: u32 = 100;
/// Default DSCP of the probes (CS6).
pub const STAMP_DSCP_DEFAULT: u8 = 48;

fn default_interval() -> u32 {
    STAMP_INTERVAL_DEFAULT
}
fn default_measurement_interval() -> u32 {
    STAMP_MEASUREMENT_INTERVAL_DEFAULT
}
fn default_advertise_interval() -> u32 {
    STAMP_ADVERTISE_INTERVAL_DEFAULT
}
fn default_advertise_threshold() -> u16 {
    STAMP_ADVERTISE_THRESHOLD_DEFAULT
}
fn default_advertise_minimum_change() -> u32 {
    STAMP_ADVERTISE_MINIMUM_CHANGE_DEFAULT
}
fn default_dscp() -> u8 {
    STAMP_DSCP_DEFAULT
}
fn default_port() -> u16 {
    STAMP_PORT
}

/// A named set of STAMP sender parameters, referenced by `stamp-session`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct StampProfile {
    /// Profile name, 1 to 64 characters (letters, digits, `_`, `-`); the key.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.stamp_profiles, |p| &p.name))
    )]
    #[cli(key)]
    pub name: String,

    /// Time between two probes, milliseconds, 100 to 60000.
    #[serde(default = "default_interval")]
    #[garde(range(min = 100, max = 60_000))]
    #[cli(topic = StampProfileInterval)]
    pub interval: u32,

    /// Length of one measurement interval, seconds, 1 to 3600: the minimum,
    /// maximum, average, jitter and loss are computed over it. It cannot be
    /// shorter than `interval`.
    #[serde(default = "default_measurement_interval")]
    #[garde(
        range(min = 1, max = 3600),
        custom(holds_a_probe(self.interval))
    )]
    #[cli(topic = StampProfileMeasurementInterval)]
    pub measurement_interval: u32,

    /// Seconds between two comparisons with the advertised delay, up to 86400.
    /// It cannot be shorter than `measurement-interval`.
    #[serde(default = "default_advertise_interval")]
    #[garde(
        range(min = 1, max = 86_400),
        custom(not_below(self.measurement_interval))
    )]
    #[cli(topic = StampProfileAdvertiseInterval)]
    pub advertise_interval: u32,

    /// Alarm when the average delay of a measurement interval is above this,
    /// microseconds. Unset: no delay alarm.
    #[serde(default)]
    #[garde(inner(range(min = 1)))]
    #[cli(topic = StampProfileDelayThreshold)]
    pub delay_threshold: Option<u32>,

    /// Alarm when the loss of a measurement interval is above this, percent,
    /// 0 to 99. Unset: no loss alarm.
    #[serde(default)]
    #[garde(inner(range(max = 99)))]
    #[cli(topic = StampProfileLossThreshold)]
    pub loss_threshold: Option<u8>,

    /// UDP port of the reflector.
    #[serde(default = "default_port")]
    #[garde(range(min = 1))]
    #[cli(topic = StampProfilePort)]
    pub port: u16,

    /// DSCP of the probes, 0 to 63.
    #[serde(default = "default_dscp")]
    #[garde(range(max = 63))]
    #[cli(topic = StampProfileDscp)]
    pub dscp: u8,

    /// Label of the admin key of the authenticated mode (HMAC-SHA-256). Unset:
    /// unauthenticated mode.
    #[serde(default)]
    #[garde(custom(|k: &Option<String>, ctx: &Config| valid_key(k.as_ref(), ctx)))]
    #[cli(topic = StampAuthKey, words = "auth key")]
    pub auth_key: Option<String>,

    /// Smallest change of the minimum delay that is advertised, percent of the
    /// advertised value, 0 to 1000.
    #[serde(default = "default_advertise_threshold")]
    #[garde(range(max = 1000))]
    #[cli(topic = StampProfileAdvertiseThreshold)]
    pub advertise_threshold: u16,

    /// Smallest change of the minimum delay that is advertised, microseconds.
    /// Both limits must be reached.
    #[serde(default = "default_advertise_minimum_change")]
    #[garde(skip)]
    #[cli(topic = StampProfileAdvertiseMinimumChange)]
    pub advertise_minimum_change: u32,

    /// Advertise at the end of a measurement interval, before the advertisement
    /// interval ends, when the minimum delay changed by more than this, percent,
    /// 1 to 1000. Unset: off.
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 1000)))]
    #[cli(topic = StampProfileAcceleratedThreshold)]
    pub accelerated_threshold: Option<u16>,

    /// Seconds that the last delay stays advertised after the measurement
    /// stops, up to 86400. Unset: `advertise-interval`.
    #[serde(default)]
    #[garde(inner(range(min = 1, max = 86_400)))]
    #[cli(topic = StampProfileHoldTime)]
    pub hold_time: Option<u32>,
}

impl StampProfile {
    /// `hold-time`, or its default.
    #[must_use]
    pub fn effective_hold_time(&self) -> u32 {
        self.hold_time.unwrap_or(self.advertise_interval)
    }
}

impl Default for StampProfile {
    fn default() -> Self {
        Self {
            name: String::new(),
            interval: STAMP_INTERVAL_DEFAULT,
            measurement_interval: STAMP_MEASUREMENT_INTERVAL_DEFAULT,
            advertise_interval: STAMP_ADVERTISE_INTERVAL_DEFAULT,
            delay_threshold: None,
            loss_threshold: None,
            port: STAMP_PORT,
            dscp: STAMP_DSCP_DEFAULT,
            auth_key: None,
            advertise_threshold: STAMP_ADVERTISE_THRESHOLD_DEFAULT,
            advertise_minimum_change: STAMP_ADVERTISE_MINIMUM_CHANGE_DEFAULT,
            accelerated_threshold: None,
            hold_time: None,
        }
    }
}

/// One measured path: a link (`interface`) or a destination in a routing table.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct StampSession {
    /// Session name, 1 to 64 characters (letters, digits, `_`, `-`); the key.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.stamp_sessions, |s| &s.name))
    )]
    #[cli(key)]
    pub name: String,

    /// The measured link, `<interface>.<tag>` (`eth1.0`): its delay is what an
    /// IGP profile with `delay-measurement` advertises. Excludes `routing-table`.
    #[serde(default)]
    #[garde(custom(valid_place(self.routing_table.is_some())))]
    #[cli(topic = StampSessionInterface)]
    pub interface: Option<String>,

    /// The routing table to probe in. Excludes `interface`.
    #[serde(default)]
    #[garde(custom(|t: &Option<String>, ctx: &Config| routing_table_reference_valid(t.as_ref(), ctx)))]
    #[cli(topic = StampSessionRoutingTable)]
    pub routing_table: Option<String>,

    /// Address of the reflector.
    #[serde(default)]
    #[garde(custom(valid_destination(self.interface.is_some())))]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cli(topic = StampSessionDestination)]
    pub destination: Option<IpAddr>,

    /// The `stamp-profile`.
    #[serde(default)]
    #[garde(custom(valid_profile))]
    #[cli(topic = StampSessionProfile)]
    pub profile: String,
}

/// Answers STAMP probes in one routing table.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
pub struct StampReflector {
    /// Name of the routing table; the key.
    #[garde(
        custom(|n: &String, ctx: &Config| routing_table_reference_valid(Some(n), ctx)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.stamp_reflectors, |r| &r.name))
    )]
    #[cli(key)]
    pub name: String,

    /// Only probes from these prefixes are answered; at least one is needed.
    #[serde(default)]
    #[garde(length(min = 1, max = 64))]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[cli(topic = StampReflectorAllowFrom, words = "allow-from")]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::vec_ip_net))]
    pub allow_from: Vec<IpNet>,

    /// UDP port to listen on.
    #[serde(default = "default_port")]
    #[garde(range(min = 1))]
    #[cli(topic = StampReflectorPort)]
    pub port: u16,

    /// Label of the admin key: only probes in authenticated mode with this key
    /// are answered. Unset: only probes in unauthenticated mode are.
    #[serde(default)]
    #[garde(custom(|k: &Option<String>, ctx: &Config| valid_key(k.as_ref(), ctx)))]
    #[cli(topic = StampAuthKey, words = "auth key")]
    pub auth_key: Option<String>,
}

impl Default for StampReflector {
    fn default() -> Self {
        Self {
            name: String::new(),
            allow_from: Vec::new(),
            port: STAMP_PORT,
            auth_key: None,
        }
    }
}

fn holds_a_probe(interval_ms: u32) -> impl FnOnce(&u32, &Config) -> garde::Result {
    move |secs, _ctx| {
        if u64::from(*secs) * 1000 < u64::from(interval_ms) {
            return Err(garde::Error::new(
                "measurement-interval must not be shorter than interval",
            ));
        }
        Ok(())
    }
}

fn not_below(measurement: u32) -> impl FnOnce(&u32, &Config) -> garde::Result {
    move |secs, _ctx| {
        if *secs < measurement {
            return Err(garde::Error::new(
                "advertise-interval must not be shorter than measurement-interval",
            ));
        }
        Ok(())
    }
}

fn valid_key(label: Option<&String>, cfg: &Config) -> garde::Result {
    match label {
        None => Ok(()),
        Some(l) => match cfg.key(l) {
            Some(s) if !s.is_empty() => Ok(()),
            Some(_) => Err(garde::Error::new(format!("admin key '{l}' is empty"))),
            None => Err(garde::Error::new(format!(
                "stamp auth references unknown admin key '{l}'"
            ))),
        },
    }
}

fn valid_place(routing_table: bool) -> impl FnOnce(&Option<String>, &Config) -> garde::Result {
    move |interface, ctx| match (interface, routing_table) {
        (Some(_), true) | (None, false) => Err(garde::Error::new(
            "a stamp-session needs exactly one of interface and routing-table",
        )),
        (None, true) => Ok(()),
        (Some(name), false) => {
            let exists = name.split_once('.').is_some_and(|(base, tag)| {
                ctx.interfaces.iter().any(|i| {
                    i.name == base && i.subinterfaces.iter().any(|s| s.tag.to_string() == tag)
                })
            });
            if !exists {
                return Err(garde::Error::new(format!(
                    "no subinterface '{name}' (write <interface>.<tag>, tag 0 for untagged)"
                )));
            }
            let users = ctx.stamp_sessions.iter();
            if users.filter(|s| s.interface.as_ref() == Some(name)).count() > 1 {
                return Err(garde::Error::new(format!(
                    "interface '{name}' already has a stamp-session"
                )));
            }
            Ok(())
        }
    }
}

fn valid_destination(link: bool) -> impl FnOnce(&Option<IpAddr>, &Config) -> garde::Result {
    move |destination, _ctx| {
        let Some(d) = destination else {
            return Err(garde::Error::new("a stamp-session needs a destination"));
        };
        if d.is_unspecified() || d.is_multicast() || d.is_loopback() {
            return Err(garde::Error::new("destination must be a unicast address"));
        }
        if !link && matches!(d, IpAddr::V6(a) if a.is_unicast_link_local()) {
            return Err(garde::Error::new(
                "a link-local destination needs an interface",
            ));
        }
        Ok(())
    }
}

fn valid_profile(name: &String, ctx: &Config) -> garde::Result {
    if ctx.stamp_profiles.iter().any(|p| &p.name == name) {
        Ok(())
    } else {
        Err(garde::Error::new(format!(
            "stamp-profile '{name}' does not exist"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{AdminKey, Interface, RoutingTable, Subinterface};

    fn cfg() -> Config {
        let mut c = Config::default();
        c.admin.keys.push(AdminKey {
            label: "k".into(),
            secret: "s".into(),
        });
        c.routing_tables.push(RoutingTable {
            name: "rt1".into(),
            ..Default::default()
        });
        c.interfaces.push(Interface {
            name: "eth1".into(),
            subinterfaces: vec![Subinterface::default()],
            ..Default::default()
        });
        c.stamp_profiles.push(StampProfile {
            name: "core".into(),
            ..Default::default()
        });
        c.stamp_sessions = vec![
            StampSession {
                name: "to-b".into(),
                interface: Some("eth1.0".into()),
                destination: Some("10.0.0.2".parse().unwrap()),
                profile: "core".into(),
                ..Default::default()
            },
            StampSession {
                name: "wan".into(),
                routing_table: Some("rt1".into()),
                destination: Some("2001:db8::9".parse().unwrap()),
                profile: "core".into(),
                ..Default::default()
            },
        ];
        c.stamp_reflectors.push(StampReflector {
            name: "rt1".into(),
            allow_from: vec!["10.0.0.0/8".parse().unwrap()],
            ..Default::default()
        });
        c
    }

    fn errors(edit: impl Fn(&mut Config)) -> String {
        let mut c = cfg();
        edit(&mut c);
        c.validate_with(&c)
            .map_or_else(|e| e.to_string(), |()| String::new())
    }

    #[test]
    fn a_good_config_passes_and_an_old_one_loads() {
        assert_eq!(errors(|_| {}), "");
        let mut v = serde_json::to_value(Config::default()).unwrap();
        for s in ["stamp_profiles", "stamp_sessions", "stamp_reflectors"] {
            v.as_object_mut().unwrap().remove(s).unwrap();
        }
        let c: Config = serde_json::from_value(v).unwrap();
        assert_eq!(c.stamp_sessions, []);
        let p: StampProfile = serde_json::from_str(r#"{"name":""}"#).unwrap();
        assert_eq!(p, StampProfile::default());
        assert_eq!(p.effective_hold_time(), 120);
        let r: StampReflector = serde_json::from_str(r#"{"name":""}"#).unwrap();
        assert_eq!(r, StampReflector::default());
    }

    #[test]
    fn profile_limits() {
        type Edit = fn(&mut StampProfile);
        let bad: [(Edit, &str); 13] = [
            (|p| p.interval = 99, "interval"),
            (|p| p.interval = 60_001, "interval"),
            (|p| p.interval = 31_000, "shorter than interval"),
            (|p| p.measurement_interval = 0, "measurement_interval"),
            (|p| p.advertise_interval = 29, "shorter than measurement"),
            (|p| p.delay_threshold = Some(0), "delay_threshold"),
            (|p| p.loss_threshold = Some(100), "loss_threshold"),
            (|p| p.port = 0, "port"),
            (|p| p.dscp = 64, "dscp"),
            (|p| p.advertise_threshold = 1001, "advertise_threshold"),
            (|p| p.accelerated_threshold = Some(0), "accelerated"),
            (|p| p.hold_time = Some(0), "hold_time"),
            (|p| p.auth_key = Some("nope".into()), "unknown admin key"),
        ];
        for (edit, want) in bad {
            let got = errors(|c| edit(&mut c.stamp_profiles[0]));
            assert!(got.contains(want), "{want}: {got}");
        }
        assert_eq!(
            errors(|c| c.stamp_profiles[0].auth_key = Some("k".into())),
            ""
        );
        let empty = errors(|c| {
            c.stamp_profiles[0].auth_key = Some("k".into());
            c.admin.keys[0].secret.clear();
        });
        assert!(empty.contains("is empty"), "{empty}");
    }

    #[test]
    fn session_rules() {
        type Edit = fn(&mut StampSession);
        let bad: [(Edit, &str); 9] = [
            (|s| s.routing_table = Some("rt1".into()), "exactly one"),
            (|s| s.interface = None, "exactly one"),
            (|s| s.interface = Some("eth1".into()), "no subinterface"),
            (|s| s.interface = Some("eth1.7".into()), "no subinterface"),
            (|s| s.destination = None, "needs a destination"),
            (
                |s| s.destination = Some("224.0.0.5".parse().unwrap()),
                "unicast",
            ),
            (|s| s.destination = Some("::".parse().unwrap()), "unicast"),
            (|s| s.profile = "gone".into(), "does not exist"),
            (|s| s.name = "wan".into(), "must be unique"),
        ];
        for (edit, want) in bad {
            let got = errors(|c| edit(&mut c.stamp_sessions[0]));
            assert!(got.contains(want), "{want}: {got}");
        }
        let link_local: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(
            errors(|c| c.stamp_sessions[0].destination = Some(link_local)),
            ""
        );
        let got = errors(|c| c.stamp_sessions[1].destination = Some(link_local));
        assert!(got.contains("needs an interface"), "{got}");
        let got = errors(|c| {
            let twin = StampSession {
                name: "twin".into(),
                ..c.stamp_sessions[0].clone()
            };
            c.stamp_sessions.push(twin);
        });
        assert!(got.contains("already has a stamp-session"), "{got}");
    }

    #[test]
    #[cfg_attr(miri, ignore = "validates 257 sessions: 15 minutes under Miri")]
    fn the_number_of_sessions_is_limited() {
        let got = errors(|c| {
            c.stamp_sessions = (0..=STAMP_MAX_SESSIONS)
                .map(|i| StampSession {
                    name: format!("s{i}"),
                    ..c.stamp_sessions[1].clone()
                })
                .collect();
        });
        assert!(got.contains("stamp_sessions"), "{got}");
    }

    #[test]
    fn a_reflector_needs_prefixes_and_a_table() {
        let got = errors(|c| c.stamp_reflectors[0].allow_from.clear());
        assert!(got.contains("allow_from"), "{got}");
        let got = errors(|c| c.stamp_reflectors[0].name = "gone".into());
        assert!(got.contains("does not exist"), "{got}");
        let got = errors(|c| {
            let twin = c.stamp_reflectors[0].clone();
            c.stamp_reflectors.push(twin);
        });
        assert!(got.contains("must be unique"), "{got}");
        let got = errors(|c| c.stamp_reflectors[0].auth_key = Some("gone".into()));
        assert!(got.contains("unknown admin key"), "{got}");
    }
}
