use garde::Validate;
use ipnet::IpNet;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::unique_key_in;

use super::ospf_instance::{
    valid_sr_parts, valid_ti_lfa, SidView, DEFAULT_SRGB_RANGE, DEFAULT_SRGB_START,
};

use super::{Config, FlexAlgorithm, OspfFlexSid, TiLfaMode};

/// Which levels an IS-IS instance (or circuit) takes part in (ISO 10589
/// section 3.3).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum IsisType {
    /// Level 1 only (intra-area).
    Level1,
    /// Level 2 only (inter-area).
    Level2,
    /// Both levels.
    #[default]
    Level1And2,
}

impl IsisType {
    /// Whether this type includes level 1.
    pub const fn has_l1(self) -> bool {
        matches!(self, Self::Level1 | Self::Level1And2)
    }

    /// Whether this type includes level 2.
    pub const fn has_l2(self) -> bool {
        matches!(self, Self::Level2 | Self::Level1And2)
    }

    /// The CLI spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Level1 => "level-1",
            Self::Level2 => "level-2",
            Self::Level1And2 => "level-1-2",
        }
    }
}

/// TLV format for metrics (RFC 5305). One value today, so narrow metrics
/// (ISO 10589 TLVs 2 and 128) can be added later without a schema break.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum IsisMetricStyle {
    /// 24-bit wide metrics (TLVs 22, 135, 236).
    #[default]
    Wide,
}

/// A parsed NET (ISO 10589 / ISO 8348): `area.system-id.00`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Net {
    /// The area address, 1 to 13 bytes.
    pub area: Vec<u8>,
    /// The 6-byte system ID.
    pub system_id: [u8; 6],
}

/// Parses a NET written as hex with optional dots, for example
/// `49.0001.0000.0000.0001.00`. The last byte (NSEL) must be 00, the six
/// bytes before it are the system ID, the rest is the area (1 to 13 bytes).
pub fn parse_net(s: &str) -> Result<Net, String> {
    let hex: String = s.chars().filter(|c| *c != '.').collect();
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("a NET is hex digits in whole bytes, e.g. 49.0001.0000.0000.0001.00".into());
    }
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0))
        .collect();
    // area (1..=13) + system id (6) + nsel (1)
    if bytes.len() < 8 || bytes.len() > 20 {
        return Err("a NET is 8 to 20 bytes: area (1 to 13), system-id (6), NSEL (1)".into());
    }
    if bytes[bytes.len() - 1] != 0 {
        return Err("the NSEL (last byte) of a router NET must be 00".into());
    }
    let sid_at = bytes.len() - 7;
    let mut system_id = [0u8; 6];
    system_id.copy_from_slice(&bytes[sid_at..sid_at + 6]);
    Ok(Net {
        area: bytes[..sid_at].to_vec(),
        system_id,
    })
}

/// A named IS-IS instance. `nos-isisd` runs one process per instance; a
/// `RoutingTable` claims it with `isis-instance`, and attach points join it
/// through an `IsisProfile`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
#[allow(clippy::struct_excessive_bools)] // one independent protocol knob per flag
pub struct IsisInstance {
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.isis_instances, |i| &i.name))
    )]
    #[cli(key)]
    /// Instance name, 1 to 64 characters (letters, digits, `_`, `-`), unique among IS-IS instances.
    pub name: String,

    /// The Network Entity Title, `area.system-id.00` in hex (ISO 10589).
    /// Area 1 to 13 bytes, system ID exactly 6 bytes, NSEL `00`. The system ID
    /// must differ between instances on the host.
    #[serde(default)]
    #[garde(custom(|n: &String, ctx: &Config| valid_net_unique(n, ctx)))]
    #[cli(topic = IsisInstanceNet)]
    pub net: String,

    /// The levels this router takes part in.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisInstanceType, words = "is-type")]
    pub is_type: IsisType,

    /// Dynamic hostname advertised in TLV 137 (RFC 5301); `None` advertises none.
    #[serde(default)]
    #[garde(inner(length(min = 1, max = 255)))]
    #[cli(topic = IsisInstanceHostname)]
    pub hostname: Option<String>,

    /// Metric format; only `wide` (RFC 5305).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisInstanceMetricStyle)]
    pub metric_style: IsisMetricStyle,

    /// Set the overload bit in every LSP (ISO 10589 section 7.3.19): other
    /// routers stop sending transit traffic through this one.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisInstanceOverload)]
    pub overload: bool,

    /// RFC 5302 route leaking: advertise level-2 routes into level 1 (with the
    /// up/down bit set). Off by default.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisInstanceLeak, words = "leak-level-2-into-level-1")]
    pub leak_level_2_into_level_1: bool,

    /// The name of the `RoutingTable` that claims this instance, mirrored from
    /// that table's `isis_instance`. Derived and read-only (see
    /// `crate::derive::sync_routing_table_refs`), never set by an op.
    #[serde(default)]
    #[garde(skip)]
    #[cli(hidden)]
    pub routing_table: Option<String>,

    /// The RPL policy filtering routes redistributed into this instance,
    /// mirrored from the owning table's `redistribute ... to isis` rule.
    /// Derived and read-only.
    #[serde(default)]
    #[garde(skip)]
    #[cli(hidden)]
    pub redistribute_policy: Option<String>,

    /// The metric of redistributed routes, mirrored like `redistribute_policy`
    /// (`None` = 0).
    #[serde(default)]
    #[garde(skip)]
    #[cli(hidden)]
    pub redistribute_metric: Option<u32>,

    /// RFC 5304/5310 authentication of level-1 LSPs and SNPs (the area key).
    /// No key means no authentication.
    #[serde(default)]
    #[garde(custom(|a: &IsisAuth, ctx: &Config| valid_isis_auth(a, ctx)))]
    #[cli(topic = IsisInstanceAreaAuthentication, words = "area-authentication")]
    pub area_authentication: IsisAuth,

    /// RFC 5304/5310 authentication of level-2 LSPs and SNPs (the domain key).
    #[serde(default)]
    #[garde(custom(|a: &IsisAuth, ctx: &Config| valid_isis_auth(a, ctx)))]
    #[cli(topic = IsisInstanceDomainAuthentication, words = "domain-authentication")]
    pub domain_authentication: IsisAuth,

    /// RFC 8706 graceful restart. Helper on, restarter off by default.
    #[serde(default)]
    #[garde(custom(|g: &IsisGracefulRestart, _ctx: &Config| valid_graceful_restart(g)))]
    #[cli(topic = IsisInstanceGracefulRestart, words = "graceful-restart")]
    pub graceful_restart: IsisGracefulRestart,

    /// RFC 5120 multi-topology: IPv6 is routed in topology 2 (TLVs 222, 229,
    /// 237) instead of the shared topology 0. Off by default.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisInstanceMultiTopology, words = "multi-topology ipv6")]
    pub multi_topology_ipv6: bool,

    /// RFC 8667 segment routing: SRGB and Prefix-SIDs. Off by default.
    #[serde(default)]
    #[garde(custom(|s: &IsisSegmentRouting, ctx: &Config| valid_isis_segment_routing(s, ctx)))]
    #[cli(topic = IsisInstanceSegmentRouting, words = "segment-routing")]
    pub segment_routing: IsisSegmentRouting,

    /// RFC 5286 loop-free alternates: a pre-installed backup next hop per
    /// route. Off by default.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisInstanceLfa, words = "lfa")]
    pub lfa: bool,

    /// RFC 7490 remote LFA (with `lfa`): IP-in-IP to the PQ node, or an SR
    /// tunnel with its Prefix-SID label when `segment-routing` is enabled.
    /// Enable it on every router of the level. Off by default.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = IsisInstanceRemoteLfa, words = "remote-lfa")]
    pub remote_lfa: bool,

    /// TI-LFA (RFC 9855): a backup that follows the post-convergence path as
    /// an SR label stack, per level and topology. Wins over LFA and remote
    /// LFA, which stay the fallback, and does not need `lfa`. Needs
    /// `segment-routing`; off by default.
    #[serde(default)]
    #[garde(custom(|t: &Option<TiLfaMode>, _ctx: &Config| valid_ti_lfa(*t, self.segment_routing.enabled)))]
    #[cli(topic = OspfInstanceTiLfa, words = "ti-lfa")]
    pub ti_lfa: Option<TiLfaMode>,
}

/// The HMAC of one IS-IS authentication key: RFC 5304 (MD5) or RFC 5310 (SHA).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum IsisAuthAlgorithm {
    /// RFC 5304 HMAC-MD5 (auth type 54, no key id on the wire).
    #[default]
    HmacMd5,
    /// RFC 5310 HMAC-SHA-1.
    HmacSha1,
    /// RFC 5310 HMAC-SHA-224.
    HmacSha224,
    /// RFC 5310 HMAC-SHA-256.
    HmacSha256,
    /// RFC 5310 HMAC-SHA-384.
    HmacSha384,
    /// RFC 5310 HMAC-SHA-512.
    HmacSha512,
}

/// One IS-IS authentication key. The secret is a label of the admin keystore.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct IsisAuthKey {
    #[cli(key)]
    /// Key ID: on the wire for RFC 5310; for MD5 it only names the key.
    pub key_id: u16,
    #[serde(default)]
    #[cli(topic = IsisAuthKey)]
    /// HMAC algorithm of this key.
    pub algorithm: IsisAuthAlgorithm,
    #[serde(default)]
    #[cli(topic = IsisAuthKey)]
    /// Label of the admin key holding the shared secret.
    pub key: String,
    #[serde(default)]
    #[cli(topic = IsisAuthKey, words = "current")]
    /// This key signs what we send; every key is accepted on receive.
    pub is_current: bool,
}

/// One authentication scope (area, domain or circuit hellos). No key means
/// no authentication.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct IsisAuth {
    /// The keys; exactly one is current when the list is not empty.
    #[serde(default)]
    #[cli(topic = IsisAuthKey, words = "key")]
    pub keys: Vec<IsisAuthKey>,
    /// Transition mode: sign what we send but also accept PDUs without (or
    /// with a bad) authentication, so keys can be rolled out router by router.
    #[serde(default)]
    #[cli(topic = IsisAuthSendOnly, words = "send-only")]
    pub send_only: bool,
}

impl IsisAuth {
    /// Whether this scope authenticates at all.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.keys.is_empty()
    }
}

/// Longest admin secret an IS-IS key may use.
const ISIS_AUTH_KEY_MAX: usize = 80;

/// Unique key ids, exactly one current key, known non-empty admin secrets.
pub(crate) fn valid_isis_auth(a: &IsisAuth, cfg: &Config) -> garde::Result {
    if a.keys.is_empty() {
        return Ok(());
    }
    for (i, k) in a.keys.iter().enumerate() {
        if a.keys[..i].iter().any(|o| o.key_id == k.key_id) {
            return Err(garde::Error::new("authentication key-ids must be unique"));
        }
        match cfg.key(&k.key) {
            None => {
                return Err(garde::Error::new(format!(
                    "authentication key references unknown admin key '{}'",
                    k.key
                )))
            }
            Some(s) if s.is_empty() || s.len() > ISIS_AUTH_KEY_MAX => {
                return Err(garde::Error::new(format!(
                    "admin key '{}' must be 1 to {ISIS_AUTH_KEY_MAX} bytes long",
                    k.key
                )))
            }
            Some(_) => {}
        }
    }
    if a.keys.iter().filter(|k| k.is_current).count() != 1 {
        return Err(garde::Error::new(
            "authentication needs exactly one current key",
        ));
    }
    Ok(())
}

/// The RFC 8706 role of this router.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum IsisRestartMode {
    /// Help restarting neighbors (keep the adjacency, answer RA); never
    /// restart gracefully ourselves.
    #[default]
    Helper,
    /// Help neighbors and restart gracefully ourselves (SIGTERM or crash).
    Restarter,
    /// No graceful restart: TLV 211 is neither sent nor honoured.
    Off,
}

impl IsisRestartMode {
    /// Whether this router helps a restarting neighbor.
    #[must_use]
    pub const fn helps(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Default RFC 8706 T1 (per interface), seconds.
pub const ISIS_GR_T1_DEFAULT: u16 = 3;
/// Default RFC 8706 T2 (per level LSDB sync), seconds.
pub const ISIS_GR_T2_DEFAULT: u16 = 60;
/// Default planned-restart hold (the PR remaining time), seconds.
pub const ISIS_GR_HOLD_DEFAULT: u16 = 60;

/// RFC 8706 graceful restart settings; unset timers keep the defaults.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct IsisGracefulRestart {
    /// `helper` (default), `restarter` or `off`.
    #[serde(default)]
    #[cli(topic = IsisInstanceGracefulRestart, words = "mode")]
    pub mode: IsisRestartMode,
    /// T1, seconds (1 to 60): resend RR until acknowledged; `None` is 3.
    #[serde(default)]
    #[cli(topic = IsisInstanceGracefulRestartTimers, words = "t1")]
    pub t1_secs: Option<u16>,
    /// T2, seconds (5 to 3600): LSDB sync per level; `None` is 60.
    #[serde(default)]
    #[cli(topic = IsisInstanceGracefulRestartTimers, words = "t2")]
    pub t2_secs: Option<u16>,
    /// Planned restart: how long neighbors keep us (PR remaining time),
    /// seconds (5 to 3600); `None` is 60.
    #[serde(default)]
    #[cli(topic = IsisInstanceGracefulRestartTimers, words = "hold-time")]
    pub hold_secs: Option<u16>,
}

impl IsisGracefulRestart {
    /// `(t1, t2, hold)` in seconds with the defaults applied.
    #[must_use]
    pub fn timers(&self) -> (u16, u16, u16) {
        (
            self.t1_secs.unwrap_or(ISIS_GR_T1_DEFAULT),
            self.t2_secs.unwrap_or(ISIS_GR_T2_DEFAULT),
            self.hold_secs.unwrap_or(ISIS_GR_HOLD_DEFAULT),
        )
    }
}

fn valid_graceful_restart(g: &IsisGracefulRestart) -> garde::Result {
    let (t1, t2, hold) = g.timers();
    if !(1..=60).contains(&t1) || !(5..=3600).contains(&t2) || !(5..=3600).contains(&hold) {
        return Err(garde::Error::new(
            "graceful-restart needs t1 1 to 60, t2 and hold-time 5 to 3600 seconds",
        ));
    }
    Ok(())
}

/// RFC 8667 segment routing of one IS-IS instance: SRGB, Prefix-SIDs and the
/// RFC 9350 flexible algorithms.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct IsisSegmentRouting {
    /// Advertise the SR-Capabilities in TLV 242, the Prefix-SIDs and Adj-SIDs.
    #[serde(default)]
    #[cli(topic = IsisInstanceSegmentRoutingEnabled, words = "enabled")]
    pub enabled: bool,
    /// First label of the SRGB; `None` means 16000.
    #[serde(default)]
    #[cli(topic = IsisInstanceSegmentRoutingSrgb, words = "srgb start")]
    pub srgb_start: Option<u32>,
    /// Number of labels in the SRGB; `None` means 8000.
    #[serde(default)]
    #[cli(topic = IsisInstanceSegmentRoutingSrgb, words = "srgb range")]
    pub srgb_range: Option<u32>,
    /// Prefix-SIDs, keyed by host prefix.
    #[serde(default)]
    #[cli(topic = IsisPrefixSid, words = "prefix-sid")]
    pub prefix_sids: Vec<IsisPrefixSid>,
    /// Flexible algorithms (RFC 9350), keyed by number 128 to 255.
    #[serde(default)]
    #[cli(topic = OspfInstanceFlexAlgorithm, words = "flex-algorithm")]
    pub flex_algorithms: Vec<FlexAlgorithm>,
}

impl IsisSegmentRouting {
    /// The effective SRGB as `(start, range)`.
    #[must_use]
    pub fn srgb(&self) -> (u32, u32) {
        (
            self.srgb_start.unwrap_or(DEFAULT_SRGB_START),
            self.srgb_range.unwrap_or(DEFAULT_SRGB_RANGE),
        )
    }
}

/// One RFC 8667 Prefix-SID (a Node-SID: N flag) on a /32 or /128.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct IsisPrefixSid {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    #[cli(key)]
    /// The host prefix (/32 or /128, typically a loopback); the key.
    pub prefix: IpNet,
    /// Index into the SRGB, below its range; unique among the SIDs.
    #[cli(topic = IsisPrefixSid)]
    pub index: u32,
    /// P flag: the penultimate hop keeps the label (PHP is the default).
    #[serde(default)]
    #[cli(topic = IsisPrefixSidNoPhp, words = "no-php")]
    pub no_php: bool,
    /// E flag: the penultimate hop swaps to explicit null. Needs `no-php`.
    #[serde(default)]
    #[cli(topic = IsisPrefixSidNoPhp, words = "explicit-null")]
    pub explicit_null: bool,
    /// Prefix-SIDs of flexible algorithms for the same prefix, keyed by algorithm.
    #[serde(default)]
    #[cli(topic = OspfPrefixSidFlex, words = "flex-sid")]
    pub flex_sids: Vec<OspfFlexSid>,
}

/// The IS-IS view of the segment routing rules shared with OSPF.
fn valid_isis_segment_routing(s: &IsisSegmentRouting, cfg: &Config) -> garde::Result {
    let sids: Vec<SidView> = s
        .prefix_sids
        .iter()
        .map(|p| SidView {
            host: p.prefix.prefix_len() == p.prefix.max_prefix_len(),
            key: match p.prefix.addr() {
                std::net::IpAddr::V4(a) => u128::from(a.to_ipv6_mapped()),
                std::net::IpAddr::V6(a) => u128::from(a),
            },
            index: p.index,
            no_php: p.no_php,
            explicit_null: p.explicit_null,
            flex_sids: &p.flex_sids,
        })
        .collect();
    valid_sr_parts(s.srgb(), &sids, &s.flex_algorithms, cfg, "/32 or a /128")
}

fn valid_net_unique(net: &str, ctx: &Config) -> garde::Result {
    let parsed = parse_net(net).map_err(garde::Error::new)?;
    let same = ctx
        .isis_instances
        .iter()
        .filter(|i| parse_net(&i.net).is_ok_and(|n| n.system_id == parsed.system_id))
        .count();
    if same > 1 {
        return Err(garde::Error::new(
            "system-id is already used by another isis instance",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_parsing() {
        let n = parse_net("49.0001.0000.0000.0001.00").unwrap();
        assert_eq!(n.area, [0x49, 0x00, 0x01]);
        assert_eq!(n.system_id, [0, 0, 0, 0, 0, 1]);
        assert!(parse_net("49.0001.0000.0000.0001.01").is_err(), "NSEL");
        assert!(parse_net("0000.0000.0001.00").is_err(), "empty area");
        assert!(parse_net("49.000").is_err(), "odd nibbles");
        assert!(parse_net("zz.0001.0000.0000.0001.00").is_err());
        let long = format!("{}.0000.0000.0001.00", "11".repeat(14));
        assert!(parse_net(&long).is_err(), "area over 13 bytes");
        let ok = format!("{}.0000.0000.0001.00", "11".repeat(13));
        assert_eq!(parse_net(&ok).unwrap().area.len(), 13);
    }

    #[test]
    fn duplicate_system_id_is_refused() {
        let mk = |n: &str, net: &str| IsisInstance {
            name: n.into(),
            net: net.into(),
            ..Default::default()
        };
        let cfg = Config {
            isis_instances: vec![
                mk("a", "49.0001.0000.0000.0001.00"),
                mk("b", "49.0002.0000.0000.0001.00"),
            ],
            ..Default::default()
        };
        assert!(cfg.isis_instances[0].validate_with(&cfg).is_err());
        let cfg2 = Config {
            isis_instances: vec![
                mk("a", "49.0001.0000.0000.0001.00"),
                mk("b", "49.0001.0000.0000.0002.00"),
            ],
            ..Default::default()
        };
        assert!(cfg2.isis_instances[0].validate_with(&cfg2).is_ok());
    }

    fn with_key(secret: &str) -> Config {
        let mut cfg = Config::default();
        cfg.admin.keys.push(crate::schema::AdminKey {
            label: "k".into(),
            secret: secret.into(),
        });
        cfg
    }

    fn key(id: u16, current: bool, label: &str) -> IsisAuthKey {
        IsisAuthKey {
            key_id: id,
            algorithm: IsisAuthAlgorithm::HmacSha256,
            key: label.into(),
            is_current: current,
        }
    }

    #[test]
    fn auth_rules() {
        let cfg = with_key("s3cret");
        let ok = |keys: Vec<IsisAuthKey>, cfg: &Config| {
            valid_isis_auth(
                &IsisAuth {
                    keys,
                    send_only: false,
                },
                cfg,
            )
            .is_ok()
        };
        assert!(ok(vec![], &cfg));
        assert!(!IsisAuth::default().enabled());
        assert!(ok(vec![key(1, true, "k"), key(2, false, "k")], &cfg));
        assert!(!ok(vec![key(1, true, "k"), key(1, false, "k")], &cfg));
        assert!(!ok(vec![key(1, false, "k")], &cfg), "no current key");
        assert!(!ok(vec![key(1, true, "k"), key(2, true, "k")], &cfg));
        assert!(!ok(vec![key(1, true, "nope")], &cfg), "unknown label");
        assert!(!ok(vec![key(1, true, "k")], &with_key("")), "empty secret");
    }

    #[test]
    fn graceful_restart_rules() {
        let g = IsisGracefulRestart::default();
        assert_eq!(g.timers(), (3, 60, 60));
        assert!(g.mode.helps());
        assert!(IsisRestartMode::Restarter.helps());
        assert!(!IsisRestartMode::Off.helps());
        assert!(valid_graceful_restart(&g).is_ok());
        for bad in [
            IsisGracefulRestart {
                t1_secs: Some(0),
                ..g
            },
            IsisGracefulRestart {
                t2_secs: Some(4),
                ..g
            },
            IsisGracefulRestart {
                hold_secs: Some(3601),
                ..g
            },
        ] {
            assert!(valid_graceful_restart(&bad).is_err());
        }
    }

    #[test]
    fn segment_routing_rules() {
        let sid = |p: &str, index| IsisPrefixSid {
            prefix: p.parse().unwrap(),
            index,
            no_php: false,
            explicit_null: false,
            flex_sids: vec![],
        };
        let cfg = Config::default();
        let check = |sids: Vec<IsisPrefixSid>, start: Option<u32>| {
            valid_isis_segment_routing(
                &IsisSegmentRouting {
                    enabled: true,
                    srgb_start: start,
                    srgb_range: None,
                    prefix_sids: sids,
                    flex_algorithms: vec![FlexAlgorithm {
                        id: 128,
                        ..Default::default()
                    }],
                },
                &cfg,
            )
            .is_ok()
        };
        assert!(check(
            vec![sid("10.0.0.1/32", 1), sid("2001:db8::1/128", 2)],
            None
        ));
        assert!(!check(vec![sid("10.0.0.0/24", 1)], None), "not a host");
        assert!(!check(vec![sid("10.0.0.1/32", 8000)], None), "out of range");
        assert!(!check(
            vec![sid("10.0.0.1/32", 1), sid("10.0.0.2/32", 1)],
            None
        ));
        assert!(!check(vec![], Some(15)), "below 16");
        assert!(!check(vec![], Some(1_048_574)), "past the label space");
        let mut en = sid("10.0.0.1/32", 1);
        en.explicit_null = true;
        assert!(
            !check(vec![en.clone()], None),
            "explicit-null without no-php"
        );
        en.no_php = true;
        assert!(check(vec![en], None));
        // Flex SIDs share the SRGB with every other SID, of both families.
        let flex = |algorithm, index| {
            let mut p = sid("10.0.0.1/32", 1);
            p.flex_sids = vec![OspfFlexSid {
                algorithm,
                index,
                ..Default::default()
            }];
            vec![p, sid("::a00:1/128", 2)]
        };
        assert!(check(flex(128, 3), None));
        assert!(!check(flex(128, 2), None), "index of the IPv6 SID");
        assert!(!check(flex(129, 3), None), "not a configured algorithm");
        let mut vpn = Config::default();
        vpn.routing_tables.push(crate::schema::RoutingTable {
            name: "t".into(),
            ..Default::default()
        });
        vpn.routing_tables[0].vpn.label = Some(16_005);
        assert!(valid_isis_segment_routing(&IsisSegmentRouting::default(), &vpn).is_err());
        assert_eq!(IsisSegmentRouting::default().srgb(), (16_000, 8_000));
        let mut i = IsisInstance {
            name: "i".into(),
            net: "49.0001.0000.0000.0001.00".into(),
            ti_lfa: Some(TiLfaMode::Link),
            ..Default::default()
        };
        assert!(
            i.validate_with(&cfg).is_err(),
            "ti-lfa needs segment-routing"
        );
        i.segment_routing.enabled = true;
        assert!(i.validate_with(&cfg).is_ok());
    }
}
