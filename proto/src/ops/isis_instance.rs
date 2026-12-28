use serde::{Deserialize, Serialize};

#[cfg(test)]
use crate::schema::IsisAuthKey;
use crate::schema::{
    Config, IsisAuth, IsisGracefulRestart, IsisInstance, IsisSegmentRouting, IsisType, TiLfaMode,
};

use super::OpError;

/// An edit to a single named `IsisInstance` within a transaction's
/// in-progress config. Applied without validation (`garde` runs at commit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsisInstanceOp {
    /// Creates the instance with defaults if missing; no-op otherwise.
    Ensure {
        /// Name of the IS-IS instance this op targets.
        name: String,
    },
    /// Sets the NET (`area.system-id.00`).
    SetNet {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// The NET, hex with optional dots.
        net: String,
    },
    /// Sets the levels the router takes part in.
    SetIsType {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// The new level set.
        is_type: IsisType,
    },
    /// Sets (`Some`) or clears (`None`) the dynamic hostname (RFC 5301).
    SetHostname {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// The hostname to advertise.
        hostname: Option<String>,
    },
    /// Turns the overload bit on or off.
    SetOverload {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// `true` sets the overload bit.
        enabled: bool,
    },
    /// Turns RFC 5302 level-2 to level-1 leaking on or off.
    SetLeakLevel2IntoLevel1 {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// `true` turns leaking on.
        enabled: bool,
    },
    /// Deletes the instance.
    Delete {
        /// Name of the IS-IS instance this op targets.
        name: String,
    },
    /// Replaces the level-1 (area) authentication (#1967).
    SetAreaAuthentication {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// The new keys; an empty list turns authentication off.
        auth: IsisAuth,
    },
    /// Replaces the level-2 (domain) authentication (#1967).
    SetDomainAuthentication {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// The new keys; an empty list turns authentication off.
        auth: IsisAuth,
    },
    /// Replaces the RFC 8706 graceful restart settings (#1967).
    SetGracefulRestart {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// The new settings.
        graceful_restart: IsisGracefulRestart,
    },
    /// Turns RFC 5120 IPv6 multi-topology on or off (#1967).
    SetMultiTopologyIpv6 {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// `true` routes IPv6 in MT 2.
        enabled: bool,
    },
    /// Replaces the segment routing section (#1968).
    SetSegmentRouting {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// The new section.
        segment_routing: IsisSegmentRouting,
    },
    /// Turns loop-free alternates on or off (#1968).
    SetLfa {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// `true` computes backups.
        enabled: bool,
    },
    /// Turns remote LFA on or off (#1968).
    SetRemoteLfa {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// `true` computes remote backups.
        enabled: bool,
    },
    /// Sets (`Some`) or clears (`None`) the TI-LFA mode (#2060).
    SetTiLfa {
        /// Name of the IS-IS instance this op targets.
        name: String,
        /// What the repair path protects.
        mode: Option<TiLfaMode>,
    },
}

fn find_mut<'a>(config: &'a mut Config, name: &str) -> Result<&'a mut IsisInstance, OpError> {
    config
        .isis_instances
        .iter_mut()
        .find(|i| i.name == name)
        .ok_or_else(|| OpError::IsisInstanceNotFound(name.to_string()))
}

impl IsisInstanceOp {
    /// Applies this edit to `config`; fails with an `OpError` when its target is missing.
    pub fn apply(&self, config: &mut Config) -> Result<(), OpError> {
        match self {
            Self::Ensure { name } => {
                if !config.isis_instances.iter().any(|i| &i.name == name) {
                    config.isis_instances.push(IsisInstance {
                        name: name.clone(),
                        ..Default::default()
                    });
                }
            }
            Self::SetNet { name, net } => find_mut(config, name)?.net.clone_from(net),
            Self::SetIsType { name, is_type } => find_mut(config, name)?.is_type = *is_type,
            Self::SetHostname { name, hostname } => {
                find_mut(config, name)?.hostname.clone_from(hostname);
            }
            Self::SetOverload { name, enabled } => find_mut(config, name)?.overload = *enabled,
            Self::SetLeakLevel2IntoLevel1 { name, enabled } => {
                find_mut(config, name)?.leak_level_2_into_level_1 = *enabled;
            }
            Self::Delete { name } => {
                let before = config.isis_instances.len();
                config.isis_instances.retain(|i| &i.name != name);
                if config.isis_instances.len() == before {
                    return Err(OpError::IsisInstanceNotFound(name.clone()));
                }
            }
            Self::SetAreaAuthentication { name, auth } => {
                find_mut(config, name)?.area_authentication = auth.clone();
            }
            Self::SetDomainAuthentication { name, auth } => {
                find_mut(config, name)?.domain_authentication = auth.clone();
            }
            Self::SetGracefulRestart {
                name,
                graceful_restart,
            } => find_mut(config, name)?.graceful_restart = *graceful_restart,
            Self::SetMultiTopologyIpv6 { name, enabled } => {
                find_mut(config, name)?.multi_topology_ipv6 = *enabled;
            }
            Self::SetSegmentRouting {
                name,
                segment_routing,
            } => find_mut(config, name)?.segment_routing = segment_routing.clone(),
            Self::SetLfa { name, enabled } => find_mut(config, name)?.lfa = *enabled,
            Self::SetRemoteLfa { name, enabled } => find_mut(config, name)?.remote_lfa = *enabled,
            Self::SetTiLfa { name, mode } => find_mut(config, name)?.ti_lfa = *mode,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_set_delete() {
        let mut c = Config::default();
        let n = || "i".to_string();
        IsisInstanceOp::Ensure { name: n() }.apply(&mut c).unwrap();
        IsisInstanceOp::Ensure { name: n() }.apply(&mut c).unwrap();
        assert_eq!(c.isis_instances.len(), 1);
        for op in [
            IsisInstanceOp::SetNet {
                name: n(),
                net: "49.0001.0000.0000.0001.00".into(),
            },
            IsisInstanceOp::SetIsType {
                name: n(),
                is_type: IsisType::Level2,
            },
            IsisInstanceOp::SetHostname {
                name: n(),
                hostname: Some("r1".into()),
            },
            IsisInstanceOp::SetOverload {
                name: n(),
                enabled: true,
            },
            IsisInstanceOp::SetLeakLevel2IntoLevel1 {
                name: n(),
                enabled: true,
            },
            IsisInstanceOp::SetAreaAuthentication {
                name: n(),
                auth: IsisAuth {
                    keys: vec![IsisAuthKey::default()],
                    send_only: false,
                },
            },
            IsisInstanceOp::SetDomainAuthentication {
                name: n(),
                auth: IsisAuth {
                    keys: vec![],
                    send_only: true,
                },
            },
            IsisInstanceOp::SetGracefulRestart {
                name: n(),
                graceful_restart: IsisGracefulRestart {
                    mode: crate::schema::IsisRestartMode::Restarter,
                    ..Default::default()
                },
            },
            IsisInstanceOp::SetMultiTopologyIpv6 {
                name: n(),
                enabled: true,
            },
            IsisInstanceOp::SetSegmentRouting {
                name: n(),
                segment_routing: IsisSegmentRouting {
                    enabled: true,
                    ..Default::default()
                },
            },
            IsisInstanceOp::SetLfa {
                name: n(),
                enabled: true,
            },
            IsisInstanceOp::SetRemoteLfa {
                name: n(),
                enabled: true,
            },
            IsisInstanceOp::SetTiLfa {
                name: n(),
                mode: Some(TiLfaMode::Node),
            },
        ] {
            op.apply(&mut c).unwrap();
        }
        let i = &c.isis_instances[0];
        assert_eq!(i.net, "49.0001.0000.0000.0001.00");
        assert_eq!(i.is_type, IsisType::Level2);
        assert_eq!(i.ti_lfa, Some(TiLfaMode::Node));
        assert_eq!(i.hostname.as_deref(), Some("r1"));
        assert!(i.overload && i.leak_level_2_into_level_1);
        assert!(i.area_authentication.enabled() && i.domain_authentication.send_only);
        assert!(i.multi_topology_ipv6 && i.segment_routing.enabled && i.lfa && i.remote_lfa);
        assert_eq!(
            i.graceful_restart.mode,
            crate::schema::IsisRestartMode::Restarter
        );
        IsisInstanceOp::Delete { name: n() }.apply(&mut c).unwrap();
        assert!(matches!(
            IsisInstanceOp::Delete { name: n() }.apply(&mut c),
            Err(OpError::IsisInstanceNotFound(_))
        ));
    }
}
