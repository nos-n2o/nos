//! Zero-touch provisioning settings (`Config.ztp`, #1841), read by `nos-ztpd`.

use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

/// Zero-touch provisioning: while the router is at factory default,
/// `nos-ztpd` asks DHCP for a config file and applies it.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct ZtpSettings {
    /// Never run ZTP. Default `false`: ZTP runs while the router is at factory
    /// default. (A negative flag, so the default is the type's own and a shown
    /// config replays.)
    #[serde(default)]
    #[cli(topic = ZtpDisable, words = "disable")]
    pub disable: bool,
    /// Physical interfaces ZTP may use; empty means every physical interface.
    /// A name that matches no interface is ignored.
    #[serde(default)]
    #[cli(topic = ZtpInterfaces, words = "interface")]
    pub interfaces: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_section_leaves_ztp_on() {
        let s: ZtpSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, ZtpSettings::default());
        assert!(!s.disable);
    }
}
