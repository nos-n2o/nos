//! What the running config asks of `nos-mrouted`: every routing table with
//! `multicast-routing enabled` and its multicast links (pure).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use nos_proto::schema::multicast::local_addresses;
use nos_proto::{Config, MulticastInterface, MulticastRouting};

/// Where a link's kernel device name comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Device {
    /// A known name (`eth1`, `eth1.100`).
    Named(String),
    /// The bridge of a broadcast domain (`br<id>`), asked of `nos-interfaced`.
    Domain(String),
    /// A port aggregate's bond (`bond<id>`) and tag, asked of `nos-interfaced`.
    Aggregate(String, u16),
}

/// One multicast link of a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPlan {
    /// How its device is found.
    pub device: Device,
    /// Its settings.
    pub multicast: MulticastInterface,
    /// The table's OISM SBD (RFC 9625).
    pub sbd: bool,
}

/// One table running multicast routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePlan {
    /// Routing table name.
    pub table: String,
    /// Its `multicast-routing` section.
    pub routing: MulticastRouting,
    /// Its multicast links, in config order.
    pub links: Vec<LinkPlan>,
    /// Every address configured in the table, the loopback's included.
    pub locals: BTreeSet<IpAddr>,
    /// OISM: the L3 VNI bridge of the IP-VRF (`nos-ribd`'s `brv<l3-vni>`).
    pub l3_device: Option<String>,
}

/// The kernel device of a subinterface: the link itself for tag 0.
#[must_use]
pub fn sub_device(parent: &str, tag: u16) -> String {
    if tag == 0 {
        parent.to_string()
    } else {
        format!("{parent}.{tag}")
    }
}

/// Every table with `multicast-routing enabled`, by name.
#[must_use]
pub fn plan(cfg: &Config) -> BTreeMap<String, TablePlan> {
    let mut out: BTreeMap<String, TablePlan> = cfg
        .routing_tables
        .iter()
        .filter(|t| t.multicast_routing.enabled)
        .map(|t| {
            (
                t.name.clone(),
                TablePlan {
                    table: t.name.clone(),
                    routing: t.multicast_routing.clone(),
                    links: Vec::new(),
                    locals: local_addresses(cfg, &t.name)
                        .iter()
                        .map(|a| a.address.addr())
                        .collect(),
                    l3_device: t
                        .evpn
                        .l3_vni
                        .filter(|_| t.multicast_routing.oism.enabled)
                        .map(|v| format!("brv{v}")),
                },
            )
        })
        .collect();
    let mut add = |table: Option<&String>, device: Device, m: &MulticastInterface, sbd: bool| {
        if let Some(p) = table.and_then(|t| out.get_mut(t))
            && m.active()
        {
            p.links.push(LinkPlan {
                device,
                multicast: m.clone(),
                sbd: sbd && p.l3_device.is_some(),
            });
        }
    };
    for i in &cfg.interfaces {
        // A loopback carries no multicast routing (no link to route to).
        if !i.name.starts_with(nos_proto::LOOPBACK_PREFIX) {
            add(
                i.routing_table.as_ref(),
                Device::Named(i.name.clone()),
                &i.multicast,
                false,
            );
        }
        for s in &i.subinterfaces {
            add(
                s.routing_table.as_ref(),
                Device::Named(sub_device(&i.name, s.tag)),
                &s.multicast,
                false,
            );
        }
    }
    for p in &cfg.port_aggregates {
        for s in &p.subinterfaces {
            add(
                s.routing_table.as_ref(),
                Device::Aggregate(p.name.clone(), s.tag),
                &s.multicast,
                false,
            );
        }
    }
    for d in &cfg.broadcast_domains {
        add(
            d.routing_table.as_ref(),
            Device::Domain(d.name.clone()),
            &d.multicast,
            d.oism_sbd,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::{BroadcastDomain, Interface, PortAggregate, RoutingTable, Subinterface};

    fn igmp() -> MulticastInterface {
        MulticastInterface {
            igmp: true,
            ..MulticastInterface::default()
        }
    }

    #[test]
    fn plans_only_enabled_tables_and_active_links() {
        let rt = |n: &str, on: bool| RoutingTable {
            name: n.into(),
            multicast_routing: MulticastRouting {
                enabled: on,
                ..MulticastRouting::default()
            },
            ..RoutingTable::default()
        };
        let sub = |tag, t: &str, m| Subinterface {
            tag,
            routing_table: Some(t.into()),
            multicast: m,
            ..Subinterface::default()
        };
        let cfg = Config {
            routing_tables: vec![rt("a", true), rt("b", false)],
            interfaces: vec![
                Interface {
                    name: "eth1".into(),
                    subinterfaces: vec![
                        sub(0, "a", igmp()),
                        sub(10, "a", MulticastInterface::default()),
                        sub(20, "b", igmp()),
                    ],
                    ..Interface::default()
                },
                Interface {
                    name: "loopback-a".into(),
                    routing_table: Some("a".into()),
                    multicast: igmp(),
                    addresses: vec![nos_proto::InterfaceAddress {
                        address: "10.9.9.9/32".parse().unwrap(),
                        label: None,
                    }],
                    ..Interface::default()
                },
            ],
            port_aggregates: vec![PortAggregate {
                name: "pa1".into(),
                subinterfaces: vec![sub(5, "a", igmp())],
                ..PortAggregate::default()
            }],
            broadcast_domains: vec![BroadcastDomain {
                name: "bd1".into(),
                routing_table: Some("a".into()),
                multicast: igmp(),
                ..BroadcastDomain::default()
            }],
            ..Config::default()
        };
        let p = plan(&cfg);
        assert_eq!(p.keys().collect::<Vec<_>>(), ["a"]);
        let devs: Vec<_> = p["a"].links.iter().map(|l| l.device.clone()).collect();
        assert_eq!(
            devs,
            [
                Device::Named("eth1".into()),
                Device::Aggregate("pa1".into(), 5),
                Device::Domain("bd1".into()),
            ]
        );
        assert_eq!(p["a"].locals, ["10.9.9.9".parse().unwrap()].into());
        assert_eq!(sub_device("eth1", 7), "eth1.7");
        assert!(p["a"].l3_device.is_none() && !p["a"].links[2].sbd);
        // OISM: the L3 VNI bridge and the SBD link.
        let mut cfg = cfg;
        cfg.routing_tables[0].evpn.l3_vni = Some(5000);
        cfg.routing_tables[0].multicast_routing.oism.enabled = true;
        cfg.broadcast_domains[0].oism_sbd = true;
        let p = plan(&cfg);
        assert_eq!(p["a"].l3_device.as_deref(), Some("brv5000"));
        assert!(p["a"].links[2].sbd && !p["a"].links[0].sbd);
    }
}
