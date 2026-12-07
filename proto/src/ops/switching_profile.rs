use serde::{Deserialize, Serialize};

use crate::schema::{Config, InnerVlan, SwitchingProfile, SwitchingProfileMember, VlanTag};

use super::OpError;

/// An edit to a single named `SwitchingProfile` within a transaction's
/// in-progress config. Applied without validation, matching every other
/// `Op`. `AddMember`/`RemoveMember` are keyed by `broadcast_domain`, the
/// same nested-upsert shape as `StaticRouteOp` keyed by `subnet` under a
/// `StaticRoutingInstance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwitchingProfileOp {
    /// Creates the profile if it doesn't already exist; no-op if it does.
    /// Backs `edit switching-profile <name>`'s "create if missing, else
    /// navigate to it" semantics.
    Ensure {
        /// Name of the switching profile this op targets.
        name: String,
    },
    /// Upserts by `broadcast_domain` — a repeat `AddMember` for the same
    /// domain replaces its tag, mirroring `InterfaceOp::AddAddress`'s
    /// upsert-by-`address` semantics.
    AddMember {
        /// Name of the switching profile this op targets.
        name: String,
        /// Name of the member broadcast domain.
        broadcast_domain: String,
        /// 802.1Q VLAN tag identifying the subinterface on its parent.
        tag: VlanTag,
    },
    /// Removes member `broadcast_domain` from the switching profile.
    RemoveMember {
        /// Name of the switching profile this op targets.
        name: String,
        /// Name of the member broadcast domain.
        broadcast_domain: String,
    },
    /// Deletes the switching profile and everything nested under it.
    Delete {
        /// Name of the switching profile this op targets.
        name: String,
    },
    /// Upserts inner VLAN `vlan` on an existing member (Q-in-VNI).
    SetInnerVlan {
        /// Name of the switching profile this op targets.
        name: String,
        /// Name of the member broadcast domain.
        broadcast_domain: String,
        /// Inner dot1q VLAN id.
        vlan: u16,
        /// Ethernet Tag ID; `None`: the VLAN id.
        ethernet_tag: Option<u32>,
    },
    /// Removes inner VLAN `vlan` from a member.
    RemoveInnerVlan {
        /// Name of the switching profile this op targets.
        name: String,
        /// Name of the member broadcast domain.
        broadcast_domain: String,
        /// Inner dot1q VLAN id.
        vlan: u16,
    },
    /// Sets `isolated` on an existing member (#1855).
    SetMemberIsolated {
        /// Name of the switching profile this op targets.
        name: String,
        /// Name of the member broadcast domain.
        broadcast_domain: String,
        /// `true` makes the port isolated.
        isolated: bool,
    },
}

impl SwitchingProfileOp {
    /// Applies this edit to `config`; fails with an `OpError` when its target is missing.
    pub fn apply(&self, config: &mut Config) -> Result<(), OpError> {
        match self {
            SwitchingProfileOp::Ensure { name } => {
                if !config.switching_profiles.iter().any(|p| &p.name == name) {
                    config.switching_profiles.push(SwitchingProfile {
                        name: name.clone(),
                        members: Vec::new(),
                        ..Default::default()
                    });
                }
                Ok(())
            }
            SwitchingProfileOp::AddMember {
                name,
                broadcast_domain,
                tag,
            } => {
                let profile = find_profile_mut(config, name)?;
                match profile
                    .members
                    .iter_mut()
                    .find(|m| &m.broadcast_domain == broadcast_domain)
                {
                    Some(member) => member.tag = *tag,
                    None => profile.members.push(SwitchingProfileMember {
                        broadcast_domain: broadcast_domain.clone(),
                        tag: *tag,
                        stp_cost: None,
                        stp_priority: None,
                        inner_vlans: Vec::new(),
                        isolated: false,
                    }),
                }
                Ok(())
            }
            SwitchingProfileOp::RemoveMember {
                name,
                broadcast_domain,
            } => {
                let profile = find_profile_mut(config, name)?;
                let before = profile.members.len();
                profile
                    .members
                    .retain(|m| &m.broadcast_domain != broadcast_domain);
                if profile.members.len() == before {
                    return Err(OpError::SwitchingProfileMemberNotFound {
                        name: name.clone(),
                        broadcast_domain: broadcast_domain.clone(),
                    });
                }
                Ok(())
            }
            SwitchingProfileOp::SetInnerVlan {
                name,
                broadcast_domain,
                vlan,
                ethernet_tag,
            } => {
                let member = find_member_mut(config, name, broadcast_domain)?;
                match member.inner_vlans.iter_mut().find(|i| i.vlan == *vlan) {
                    Some(i) => i.ethernet_tag = *ethernet_tag,
                    None => member.inner_vlans.push(InnerVlan {
                        vlan: *vlan,
                        ethernet_tag: *ethernet_tag,
                    }),
                }
                Ok(())
            }
            SwitchingProfileOp::SetMemberIsolated {
                name,
                broadcast_domain,
                isolated,
            } => {
                find_member_mut(config, name, broadcast_domain)?.isolated = *isolated;
                Ok(())
            }
            SwitchingProfileOp::RemoveInnerVlan {
                name,
                broadcast_domain,
                vlan,
            } => {
                let member = find_member_mut(config, name, broadcast_domain)?;
                let before = member.inner_vlans.len();
                member.inner_vlans.retain(|i| i.vlan != *vlan);
                if member.inner_vlans.len() == before {
                    return Err(OpError::InnerVlanNotFound {
                        name: name.clone(),
                        broadcast_domain: broadcast_domain.clone(),
                        vlan: *vlan,
                    });
                }
                Ok(())
            }
            SwitchingProfileOp::Delete { name } => {
                let before = config.switching_profiles.len();
                config.switching_profiles.retain(|p| &p.name != name);
                if config.switching_profiles.len() == before {
                    return Err(OpError::SwitchingProfileNotFound(name.clone()));
                }
                Ok(())
            }
        }
    }
}

fn find_member_mut<'a>(
    config: &'a mut Config,
    name: &str,
    broadcast_domain: &str,
) -> Result<&'a mut SwitchingProfileMember, OpError> {
    find_profile_mut(config, name)?
        .members
        .iter_mut()
        .find(|m| m.broadcast_domain == broadcast_domain)
        .ok_or_else(|| OpError::SwitchingProfileMemberNotFound {
            name: name.to_string(),
            broadcast_domain: broadcast_domain.to_string(),
        })
}

fn find_profile_mut<'a>(
    config: &'a mut Config,
    name: &str,
) -> Result<&'a mut SwitchingProfile, OpError> {
    config
        .switching_profiles
        .iter_mut()
        .find(|p| p.name == name)
        .ok_or_else(|| OpError::SwitchingProfileNotFound(name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, members: Vec<SwitchingProfileMember>) -> SwitchingProfile {
        SwitchingProfile {
            name: name.to_string(),
            members,
            ..Default::default()
        }
    }

    #[test]
    fn ensure_creates_when_missing() {
        let mut cfg = Config::default();
        SwitchingProfileOp::Ensure {
            name: "sp1".to_string(),
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.switching_profiles.len(), 1);
        assert_eq!(cfg.switching_profiles[0].name, "sp1");
        assert_eq!(cfg.switching_profiles[0].members, []);
    }

    #[test]
    fn ensure_is_noop_when_present() {
        let mut cfg = Config {
            switching_profiles: vec![profile("sp1", vec![])],
            ..Default::default()
        };
        SwitchingProfileOp::Ensure {
            name: "sp1".to_string(),
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.switching_profiles.len(), 1);
    }

    #[test]
    fn add_member_creates_when_missing() {
        let mut cfg = Config {
            switching_profiles: vec![profile("sp1", vec![])],
            ..Default::default()
        };
        SwitchingProfileOp::AddMember {
            name: "sp1".to_string(),
            broadcast_domain: "bd1".to_string(),
            tag: VlanTag::Dot1q(100),
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.switching_profiles[0].members.len(), 1);
        assert_eq!(
            cfg.switching_profiles[0].members[0].tag,
            VlanTag::Dot1q(100)
        );
    }

    #[test]
    fn add_member_upserts_existing_domain() {
        let mut cfg = Config {
            switching_profiles: vec![profile(
                "sp1",
                vec![SwitchingProfileMember {
                    broadcast_domain: "bd1".to_string(),
                    tag: VlanTag::Dot1q(100),
                    ..Default::default()
                }],
            )],
            ..Default::default()
        };
        SwitchingProfileOp::AddMember {
            name: "sp1".to_string(),
            broadcast_domain: "bd1".to_string(),
            tag: VlanTag::Untagged,
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.switching_profiles[0].members.len(), 1);
        assert_eq!(cfg.switching_profiles[0].members[0].tag, VlanTag::Untagged);
    }

    #[test]
    fn add_member_missing_profile_errors() {
        let mut cfg = Config::default();
        let err = SwitchingProfileOp::AddMember {
            name: "sp1".to_string(),
            broadcast_domain: "bd1".to_string(),
            tag: VlanTag::Untagged,
        }
        .apply(&mut cfg)
        .unwrap_err();
        assert!(matches!(err, OpError::SwitchingProfileNotFound(n) if n == "sp1"));
    }

    #[test]
    fn remove_member_removes_existing() {
        let mut cfg = Config {
            switching_profiles: vec![profile(
                "sp1",
                vec![SwitchingProfileMember {
                    broadcast_domain: "bd1".to_string(),
                    tag: VlanTag::Dot1q(100),
                    ..Default::default()
                }],
            )],
            ..Default::default()
        };
        SwitchingProfileOp::RemoveMember {
            name: "sp1".to_string(),
            broadcast_domain: "bd1".to_string(),
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.switching_profiles[0].members, []);
    }

    #[test]
    fn remove_member_missing_errors() {
        let mut cfg = Config {
            switching_profiles: vec![profile("sp1", vec![])],
            ..Default::default()
        };
        let err = SwitchingProfileOp::RemoveMember {
            name: "sp1".to_string(),
            broadcast_domain: "bd1".to_string(),
        }
        .apply(&mut cfg)
        .unwrap_err();
        assert!(matches!(
            err,
            OpError::SwitchingProfileMemberNotFound { name, broadcast_domain }
            if name == "sp1" && broadcast_domain == "bd1"
        ));
    }

    #[test]
    fn inner_vlan_set_replace_remove() {
        let mut cfg = Config::default();
        let ops = |op: SwitchingProfileOp, cfg: &mut Config| op.apply(cfg);
        let set = |tag| SwitchingProfileOp::SetInnerVlan {
            name: "sp1".into(),
            broadcast_domain: "bd1".into(),
            vlan: 100,
            ethernet_tag: tag,
        };
        let rm = SwitchingProfileOp::RemoveInnerVlan {
            name: "sp1".into(),
            broadcast_domain: "bd1".into(),
            vlan: 100,
        };
        // No profile, then no member.
        assert!(ops(set(None), &mut cfg).is_err());
        cfg.switching_profiles = vec![profile("sp1", vec![])];
        assert!(matches!(
            ops(set(None), &mut cfg),
            Err(OpError::SwitchingProfileMemberNotFound { .. })
        ));
        cfg.switching_profiles[0].members = vec![SwitchingProfileMember {
            broadcast_domain: "bd1".into(),
            ..Default::default()
        }];
        ops(set(None), &mut cfg).unwrap();
        ops(set(Some(1100)), &mut cfg).unwrap();
        assert_eq!(
            cfg.switching_profiles[0].members[0].inner_vlans,
            [InnerVlan {
                vlan: 100,
                ethernet_tag: Some(1100)
            }]
        );
        ops(rm.clone(), &mut cfg).unwrap();
        assert_eq!(cfg.switching_profiles[0].members[0].inner_vlans, []);
        assert!(matches!(
            ops(rm, &mut cfg),
            Err(OpError::InnerVlanNotFound { vlan: 100, .. })
        ));
    }

    #[test]
    fn delete_removes_existing() {
        let mut cfg = Config {
            switching_profiles: vec![profile("sp1", vec![]), profile("sp2", vec![])],
            ..Default::default()
        };
        SwitchingProfileOp::Delete {
            name: "sp1".to_string(),
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.switching_profiles.len(), 1);
        assert_eq!(cfg.switching_profiles[0].name, "sp2");
    }

    #[test]
    fn delete_missing_profile_errors() {
        let mut cfg = Config::default();
        let err = SwitchingProfileOp::Delete {
            name: "sp1".to_string(),
        }
        .apply(&mut cfg)
        .unwrap_err();
        assert!(matches!(err, OpError::SwitchingProfileNotFound(n) if n == "sp1"));
    }
}
