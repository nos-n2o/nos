use std::net::Ipv4Addr;

use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};

use crate::schema::{Config, OspfAreaType, Ospfv3Area, Ospfv3AreaRange, Ospfv3VirtualLink};

use super::ospfv3_instance::find_instance_mut;
use super::OpError;

/// An edit to a single `Ospfv3Area` (keyed by `area_id`) nested under a
/// named `Ospfv3Instance`, within a transaction's in-progress config —
/// mirrors `OspfAreaOp` exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ospfv3AreaOp {
    /// Creates the `OSPFv3` area if it does not exist (idempotent).
    Ensure {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Area ID in dotted-quad form (`0.0.0.0` is the backbone).
        area_id: Ipv4Addr,
    },
    /// Deletes the `OSPFv3` area and everything nested under it.
    Delete {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Area ID in dotted-quad form (`0.0.0.0` is the backbone).
        area_id: Ipv4Addr,
    },
    /// Adds the RFC 5340 §4.4.3.3 range `cidr` to the area, or replaces its
    /// `not_advertise` (upsert).
    SetRange {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Area ID in dotted-quad form (`0.0.0.0` is the backbone).
        area_id: Ipv4Addr,
        /// The summarised prefix.
        cidr: Ipv6Net,
        /// Hide the covered prefixes from the other areas.
        not_advertise: bool,
    },
    /// Removes the range `cidr` from the area.
    RemoveRange {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Area ID in dotted-quad form (`0.0.0.0` is the backbone).
        area_id: Ipv4Addr,
        /// The range's prefix.
        cidr: Ipv6Net,
    },
    /// Sets the area type (normal, stub, totally-stubby).
    SetAreaType {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Area ID in dotted-quad form (`0.0.0.0` is the backbone).
        area_id: Ipv4Addr,
        /// Area type.
        area_type: OspfAreaType,
    },
    /// Sets the metric of the default an ABR sends into a stub area.
    SetStubDefaultCost {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Area ID in dotted-quad form (`0.0.0.0` is the backbone).
        area_id: Ipv4Addr,
        /// Metric; `None` is 1.
        cost: Option<u16>,
    },
    /// Adds the virtual link to `router_id` through the area, resetting its
    /// timers and auth if it exists (upsert).
    SetVirtualLink {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Transit area ID in dotted-quad form.
        area_id: Ipv4Addr,
        /// The far endpoint's router id.
        router_id: Ipv4Addr,
    },
    /// Removes the virtual link to `router_id` from the area.
    RemoveVirtualLink {
        /// Name of the `OSPFv3` instance owning the target.
        instance: String,
        /// Transit area ID in dotted-quad form.
        area_id: Ipv4Addr,
        /// The far endpoint's router id.
        router_id: Ipv4Addr,
    },
    /// Sets the NSSA translator hold-down of the area to `seconds`.
    SetNssaTranslatorHoldDown {
        /// Name of the instance owning the target.
        instance: String,
        /// Area ID in dotted-quad form.
        area_id: Ipv4Addr,
        /// Hold-down in seconds; `None` is the default (5).
        seconds: Option<u16>,
    },
}

impl Ospfv3AreaOp {
    /// Applies this edit to `config`; fails with an `OpError` when its target is missing.
    pub fn apply(&self, config: &mut Config) -> Result<(), OpError> {
        match self {
            Ospfv3AreaOp::Ensure { instance, area_id } => {
                let inst = find_instance_mut(config, instance)?;
                if !inst.areas.iter().any(|a| &a.area_id == area_id) {
                    inst.areas.push(Ospfv3Area {
                        area_id: *area_id,
                        ..Default::default()
                    });
                }
                Ok(())
            }
            Ospfv3AreaOp::Delete { instance, area_id } => {
                let inst = find_instance_mut(config, instance)?;
                let before = inst.areas.len();
                inst.areas.retain(|a| &a.area_id != area_id);
                if inst.areas.len() == before {
                    return Err(OpError::Ospfv3AreaNotFound {
                        instance: instance.clone(),
                        area_id: *area_id,
                    });
                }
                Ok(())
            }
            Ospfv3AreaOp::SetRange {
                instance,
                area_id,
                cidr,
                not_advertise,
            } => {
                let ranges = &mut find_area_mut(config, instance, *area_id)?.ranges;
                let range = Ospfv3AreaRange {
                    cidr: *cidr,
                    not_advertise: *not_advertise,
                };
                match ranges.iter_mut().find(|r| r.cidr == *cidr) {
                    Some(r) => *r = range,
                    None => ranges.push(range),
                }
                Ok(())
            }
            Ospfv3AreaOp::RemoveRange {
                instance,
                area_id,
                cidr,
            } => {
                let ranges = &mut find_area_mut(config, instance, *area_id)?.ranges;
                let before = ranges.len();
                ranges.retain(|r| r.cidr != *cidr);
                if ranges.len() == before {
                    return Err(OpError::Ospfv3AreaRangeNotFound {
                        instance: instance.clone(),
                        area_id: *area_id,
                        cidr: *cidr,
                    });
                }
                Ok(())
            }
            Ospfv3AreaOp::SetAreaType {
                instance,
                area_id,
                area_type,
            } => {
                find_area_mut(config, instance, *area_id)?.area_type = *area_type;
                Ok(())
            }
            Ospfv3AreaOp::SetNssaTranslatorHoldDown {
                instance,
                area_id,
                seconds,
            } => {
                find_area_mut(config, instance, *area_id)?.nssa_translator_hold_down = *seconds;
                Ok(())
            }
            Ospfv3AreaOp::SetStubDefaultCost {
                instance,
                area_id,
                cost,
            } => {
                find_area_mut(config, instance, *area_id)?.stub_default_cost = *cost;
                Ok(())
            }
            Ospfv3AreaOp::SetVirtualLink {
                instance,
                area_id,
                router_id,
            } => {
                let links = &mut find_area_mut(config, instance, *area_id)?.virtual_links;
                let link = Ospfv3VirtualLink {
                    router_id: *router_id,
                    ..Default::default()
                };
                match links.iter_mut().find(|v| v.router_id == *router_id) {
                    Some(v) => *v = link,
                    None => links.push(link),
                }
                Ok(())
            }
            Ospfv3AreaOp::RemoveVirtualLink {
                instance,
                area_id,
                router_id,
            } => {
                let links = &mut find_area_mut(config, instance, *area_id)?.virtual_links;
                let before = links.len();
                links.retain(|v| v.router_id != *router_id);
                if links.len() == before {
                    return Err(OpError::Ospfv3VirtualLinkNotFound {
                        instance: instance.clone(),
                        area_id: *area_id,
                        router_id: *router_id,
                    });
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn find_area_mut<'a>(
    config: &'a mut Config,
    instance: &str,
    area_id: Ipv4Addr,
) -> Result<&'a mut Ospfv3Area, OpError> {
    find_instance_mut(config, instance)?
        .areas
        .iter_mut()
        .find(|a| a.area_id == area_id)
        .ok_or_else(|| OpError::Ospfv3AreaNotFound {
            instance: instance.to_string(),
            area_id,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Ospfv3Instance;

    fn instance(name: &str, areas: Vec<Ospfv3Area>) -> Ospfv3Instance {
        Ospfv3Instance {
            name: name.to_string(),
            router_id: Ipv4Addr::new(1, 1, 1, 1),
            areas,
            routing_table: None,
            redistribute_policy: None,
            extended_lsa: false,
            extended_lsa_sparse: false,
            graceful_restart_grace_period: None,
            graceful_restart_helper_max_grace_period: None,
            max_metric_on_startup: None,
            max_metric_on_shutdown: None,
            max_metric_administrative: false,
            max_lsa: None,
            reference_bandwidth: None,
            address_family: crate::schema::Ospfv3AddressFamily::default(),
            segment_routing: crate::schema::Ospfv3SegmentRouting::default(),
            ti_lfa: None,
        }
    }

    fn area_id(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn virtual_link_upsert_and_remove() {
        let mut cfg = Config {
            ospfv3_instances: vec![instance(
                "o1",
                vec![Ospfv3Area {
                    area_id: area_id("0.0.0.1"),
                    ..Default::default()
                }],
            )],
            ..Default::default()
        };
        let (instance, area_id) = ("o1".to_string(), area_id("0.0.0.1"));
        let router_id = Ipv4Addr::new(2, 2, 2, 2);
        let set = Ospfv3AreaOp::SetVirtualLink {
            instance: instance.clone(),
            area_id,
            router_id,
        };
        set.apply(&mut cfg).unwrap();
        set.apply(&mut cfg).unwrap();
        assert_eq!(cfg.ospfv3_instances[0].areas[0].virtual_links.len(), 1);
        let remove = Ospfv3AreaOp::RemoveVirtualLink {
            instance,
            area_id,
            router_id,
        };
        remove.apply(&mut cfg).unwrap();
        assert_eq!(cfg.ospfv3_instances[0].areas[0].virtual_links, vec![]);
        assert!(matches!(
            remove.apply(&mut cfg),
            Err(OpError::Ospfv3VirtualLinkNotFound { .. })
        ));
    }

    #[test]
    fn ensure_creates_when_missing() {
        let mut cfg = Config {
            ospfv3_instances: vec![instance("o1", vec![])],
            ..Default::default()
        };
        Ospfv3AreaOp::Ensure {
            instance: "o1".to_string(),
            area_id: area_id("0.0.0.0"),
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.ospfv3_instances[0].areas.len(), 1);
        assert_eq!(cfg.ospfv3_instances[0].areas[0].area_id, area_id("0.0.0.0"));
    }

    #[test]
    fn ensure_missing_instance_errors() {
        let mut cfg = Config::default();
        let err = Ospfv3AreaOp::Ensure {
            instance: "o1".to_string(),
            area_id: area_id("0.0.0.0"),
        }
        .apply(&mut cfg)
        .unwrap_err();
        assert!(matches!(err, OpError::Ospfv3InstanceNotFound(n) if n == "o1"));
    }

    #[test]
    fn delete_removes_existing() {
        let mut cfg = Config {
            ospfv3_instances: vec![instance(
                "o1",
                vec![
                    Ospfv3Area {
                        area_id: area_id("0.0.0.0"),
                        profiles: Vec::new(),
                        ranges: Vec::new(),
                        area_type: crate::schema::OspfAreaType::Normal,
                        stub_default_cost: None,
                        nssa_translate_always: false,
                        nssa_translator_hold_down: None,
                        nssa_default_originate: false,
                        virtual_links: Vec::new(),
                    },
                    Ospfv3Area {
                        area_id: area_id("0.0.0.1"),
                        profiles: Vec::new(),
                        ranges: Vec::new(),
                        area_type: crate::schema::OspfAreaType::Normal,
                        stub_default_cost: None,
                        nssa_translate_always: false,
                        nssa_translator_hold_down: None,
                        nssa_default_originate: false,
                        virtual_links: Vec::new(),
                    },
                ],
            )],
            ..Default::default()
        };
        Ospfv3AreaOp::Delete {
            instance: "o1".to_string(),
            area_id: area_id("0.0.0.0"),
        }
        .apply(&mut cfg)
        .unwrap();
        assert_eq!(cfg.ospfv3_instances[0].areas.len(), 1);
        assert_eq!(cfg.ospfv3_instances[0].areas[0].area_id, area_id("0.0.0.1"));
    }

    #[test]
    fn delete_missing_area_errors() {
        let mut cfg = Config {
            ospfv3_instances: vec![instance("o1", vec![])],
            ..Default::default()
        };
        let err = Ospfv3AreaOp::Delete {
            instance: "o1".to_string(),
            area_id: area_id("0.0.0.0"),
        }
        .apply(&mut cfg)
        .unwrap_err();
        assert!(matches!(
            err,
            OpError::Ospfv3AreaNotFound { instance, area_id }
            if instance == "o1" && area_id == self::area_id("0.0.0.0")
        ));
    }

    #[test]
    fn set_area_type_and_stub_default_cost() {
        let mut cfg = Config {
            ospfv3_instances: vec![instance(
                "o1",
                vec![Ospfv3Area {
                    area_id: area_id("0.0.0.1"),
                    ..Default::default()
                }],
            )],
            ..Default::default()
        };
        let (instance, area) = ("o1".to_string(), area_id("0.0.0.1"));
        Ospfv3AreaOp::SetAreaType {
            instance: instance.clone(),
            area_id: area,
            area_type: OspfAreaType::TotallyStubby,
        }
        .apply(&mut cfg)
        .unwrap();
        Ospfv3AreaOp::SetNssaTranslatorHoldDown {
            instance: instance.clone(),
            area_id: area,
            seconds: Some(9),
        }
        .apply(&mut cfg)
        .unwrap();
        Ospfv3AreaOp::SetStubDefaultCost {
            instance: instance.clone(),
            area_id: area,
            cost: Some(7),
        }
        .apply(&mut cfg)
        .unwrap();
        let a = &cfg.ospfv3_instances[0].areas[0];
        assert_eq!(a.area_type, OspfAreaType::TotallyStubby);
        assert_eq!(a.stub_default_cost, Some(7));
        assert_eq!(a.nssa_translator_hold_down, Some(9));
        let err = Ospfv3AreaOp::SetAreaType {
            instance,
            area_id: area_id("0.0.0.9"),
            area_type: OspfAreaType::Stub,
        }
        .apply(&mut cfg)
        .unwrap_err();
        assert!(matches!(err, OpError::Ospfv3AreaNotFound { .. }));
    }

    #[test]
    fn set_range_upserts_and_remove_range_errors_when_missing() {
        let mut cfg = Config {
            ospfv3_instances: vec![instance(
                "o1",
                vec![Ospfv3Area {
                    area_id: area_id("0.0.0.1"),
                    ..Default::default()
                }],
            )],
            ..Default::default()
        };
        let cidr: Ipv6Net = "2001:db8::/32".parse().unwrap();
        let set = |not_advertise| Ospfv3AreaOp::SetRange {
            instance: "o1".to_string(),
            area_id: area_id("0.0.0.1"),
            cidr,
            not_advertise,
        };
        set(false).apply(&mut cfg).unwrap();
        set(true).apply(&mut cfg).unwrap();
        let ranges = &cfg.ospfv3_instances[0].areas[0].ranges;
        assert_eq!(ranges.len(), 1);
        assert!(ranges[0].not_advertise);
        let remove = Ospfv3AreaOp::RemoveRange {
            instance: "o1".to_string(),
            area_id: area_id("0.0.0.1"),
            cidr,
        };
        remove.apply(&mut cfg).unwrap();
        assert!(matches!(
            remove.apply(&mut cfg),
            Err(OpError::Ospfv3AreaRangeNotFound { .. })
        ));
    }
}
