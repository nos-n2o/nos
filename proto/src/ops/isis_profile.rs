use serde::{Deserialize, Serialize};

use crate::schema::{
    Config, IsisAuth, IsisCircuitMt, IsisNetworkType, IsisPadding, IsisProfile, IsisType,
};

use super::OpError;

/// An edit to a named `IsisProfile`. Applied without validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsisProfileOp {
    /// Creates the profile with defaults if missing; no-op otherwise.
    Ensure {
        /// Name of the IS-IS profile this op targets.
        name: String,
    },
    /// Sets the circuit type (levels).
    SetCircuitType {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// The new circuit type.
        circuit_type: IsisType,
    },
    /// Sets the network type.
    SetNetworkType {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// The new network type.
        network_type: IsisNetworkType,
    },
    /// Sets the metric of both levels.
    SetMetric {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// Level-1 metric.
        level_1: u32,
        /// Level-2 metric.
        level_2: u32,
    },
    /// Sets the hello interval (seconds) of both levels.
    SetHelloInterval {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// Level-1 interval.
        level_1: u16,
        /// Level-2 interval.
        level_2: u16,
    },
    /// Sets the hello multiplier.
    SetHelloMultiplier {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// The multiplier.
        multiplier: u8,
    },
    /// Sets the DIS priority of both levels.
    SetPriority {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// Level-1 priority.
        level_1: u8,
        /// Level-2 priority.
        level_2: u8,
    },
    /// Turns the passive flag on or off.
    SetPassive {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// `true` makes the circuit passive.
        enabled: bool,
    },
    /// Turns hello padding on or off.
    SetPadding {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// `true` pads hellos to the MTU.
        enabled: bool,
    },
    /// Deletes the profile.
    Delete {
        /// Name of the IS-IS profile this op targets.
        name: String,
    },
    /// Replaces the hello authentication (#1967).
    SetHelloAuthentication {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// The new keys; an empty list turns authentication off.
        auth: IsisAuth,
    },
    /// Sets (`Some`) or clears (`None`) the `bfd-profile` (#1967).
    SetBfd {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// The BFD profile name.
        bfd: Option<String>,
    },
    /// Puts the circuit in the IPv6 topology (MT 2) or takes it out (#1967).
    SetMultiTopologyIpv6 {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// `true` (the default) keeps the circuit in MT 2.
        enabled: bool,
    },
    /// Replaces the flexible-algorithm link attributes (RFC 8919 ASLA, #2060).
    SetFlexLinkAttributes {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// Admin groups, 0 to 31.
        admin_groups: Vec<u32>,
        /// Static TE metric.
        te_metric: Option<u32>,
        /// Static link delay in microseconds.
        delay: Option<u32>,
    },
    /// Replaces the shared risk link groups (#2060).
    SetSrlg {
        /// Name of the IS-IS profile this op targets.
        name: String,
        /// The group numbers.
        srlg: Vec<u32>,
    },
}

fn find_mut<'a>(config: &'a mut Config, name: &str) -> Result<&'a mut IsisProfile, OpError> {
    config
        .isis_profiles
        .iter_mut()
        .find(|p| p.name == name)
        .ok_or_else(|| OpError::IsisProfileNotFound(name.to_string()))
}

impl IsisProfileOp {
    /// Applies this edit to `config`; fails with an `OpError` when its target is missing.
    pub fn apply(&self, config: &mut Config) -> Result<(), OpError> {
        match self {
            Self::Ensure { name } => {
                if !config.isis_profiles.iter().any(|p| &p.name == name) {
                    config.isis_profiles.push(IsisProfile {
                        name: name.clone(),
                        ..Default::default()
                    });
                }
            }
            Self::SetCircuitType { name, circuit_type } => {
                find_mut(config, name)?.circuit_type = *circuit_type;
            }
            Self::SetNetworkType { name, network_type } => {
                find_mut(config, name)?.network_type = *network_type;
            }
            Self::SetMetric {
                name,
                level_1,
                level_2,
            } => {
                let p = find_mut(config, name)?;
                p.metric_level_1 = *level_1;
                p.metric_level_2 = *level_2;
            }
            Self::SetHelloInterval {
                name,
                level_1,
                level_2,
            } => {
                let p = find_mut(config, name)?;
                p.hello_interval_level_1 = *level_1;
                p.hello_interval_level_2 = *level_2;
            }
            Self::SetHelloMultiplier { name, multiplier } => {
                find_mut(config, name)?.hello_multiplier = *multiplier;
            }
            Self::SetPriority {
                name,
                level_1,
                level_2,
            } => {
                let p = find_mut(config, name)?;
                p.priority_level_1 = *level_1;
                p.priority_level_2 = *level_2;
            }
            Self::SetPassive { name, enabled } => find_mut(config, name)?.passive = *enabled,
            Self::SetPadding { name, enabled } => {
                find_mut(config, name)?.padding = if *enabled {
                    IsisPadding::Enabled
                } else {
                    IsisPadding::Disabled
                };
            }
            Self::Delete { name } => {
                let before = config.isis_profiles.len();
                config.isis_profiles.retain(|p| &p.name != name);
                if config.isis_profiles.len() == before {
                    return Err(OpError::IsisProfileNotFound(name.clone()));
                }
            }
            Self::SetHelloAuthentication { name, auth } => {
                find_mut(config, name)?.hello_authentication = auth.clone();
            }
            Self::SetBfd { name, bfd } => find_mut(config, name)?.bfd.clone_from(bfd),
            Self::SetMultiTopologyIpv6 { name, enabled } => {
                find_mut(config, name)?.multi_topology_ipv6 = if *enabled {
                    IsisCircuitMt::Enabled
                } else {
                    IsisCircuitMt::Disabled
                };
            }
            Self::SetFlexLinkAttributes {
                name,
                admin_groups,
                te_metric,
                delay,
            } => {
                let p = find_mut(config, name)?;
                p.admin_groups.clone_from(admin_groups);
                p.te_metric = *te_metric;
                p.delay = *delay;
            }
            Self::SetSrlg { name, srlg } => find_mut(config, name)?.srlg.clone_from(srlg),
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
        let n = || "p".to_string();
        IsisProfileOp::Ensure { name: n() }.apply(&mut c).unwrap();
        IsisProfileOp::Ensure { name: n() }.apply(&mut c).unwrap();
        assert_eq!(c.isis_profiles.len(), 1);
        for op in [
            IsisProfileOp::SetCircuitType {
                name: n(),
                circuit_type: IsisType::Level1,
            },
            IsisProfileOp::SetNetworkType {
                name: n(),
                network_type: IsisNetworkType::PointToPoint,
            },
            IsisProfileOp::SetMetric {
                name: n(),
                level_1: 20,
                level_2: 30,
            },
            IsisProfileOp::SetHelloInterval {
                name: n(),
                level_1: 1,
                level_2: 2,
            },
            IsisProfileOp::SetHelloMultiplier {
                name: n(),
                multiplier: 5,
            },
            IsisProfileOp::SetPriority {
                name: n(),
                level_1: 7,
                level_2: 8,
            },
            IsisProfileOp::SetPassive {
                name: n(),
                enabled: true,
            },
            IsisProfileOp::SetPadding {
                name: n(),
                enabled: false,
            },
            IsisProfileOp::SetHelloAuthentication {
                name: n(),
                auth: IsisAuth {
                    keys: vec![],
                    send_only: true,
                },
            },
            IsisProfileOp::SetBfd {
                name: n(),
                bfd: Some("b".into()),
            },
            IsisProfileOp::SetMultiTopologyIpv6 {
                name: n(),
                enabled: false,
            },
            IsisProfileOp::SetFlexLinkAttributes {
                name: n(),
                admin_groups: vec![1],
                te_metric: Some(2),
                delay: Some(3),
            },
            IsisProfileOp::SetSrlg {
                name: n(),
                srlg: vec![4],
            },
        ] {
            op.apply(&mut c).unwrap();
        }
        let p = &c.isis_profiles[0];
        assert_eq!((p.te_metric, p.delay), (Some(2), Some(3)));
        assert_eq!((&p.admin_groups[..], &p.srlg[..]), (&[1][..], &[4][..]));
        assert_eq!(p.circuit_type, IsisType::Level1);
        assert_eq!(p.network_type, IsisNetworkType::PointToPoint);
        assert_eq!((p.metric_level_1, p.metric_level_2), (20, 30));
        assert_eq!((p.hello_interval_level_1, p.hello_interval_level_2), (1, 2));
        assert_eq!(p.hello_multiplier, 5);
        assert_eq!((p.priority_level_1, p.priority_level_2), (7, 8));
        assert!(p.passive && p.padding == IsisPadding::Disabled);
        assert!(p.hello_authentication.send_only && p.bfd.as_deref() == Some("b"));
        assert_eq!(p.multi_topology_ipv6, IsisCircuitMt::Disabled);
        IsisProfileOp::SetMultiTopologyIpv6 {
            name: n(),
            enabled: true,
        }
        .apply(&mut c)
        .unwrap();
        assert_eq!(
            c.isis_profiles[0].multi_topology_ipv6,
            IsisCircuitMt::Enabled
        );
        IsisProfileOp::Delete { name: n() }.apply(&mut c).unwrap();
        assert!(matches!(
            IsisProfileOp::Delete { name: n() }.apply(&mut c),
            Err(OpError::IsisProfileNotFound(_))
        ));
    }
}
