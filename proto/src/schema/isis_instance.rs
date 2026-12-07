use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::unique_key_in;

use super::Config;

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
}
