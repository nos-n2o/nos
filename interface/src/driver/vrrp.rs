//! VRRP virtual router macvlans (#1766). `nos-interfaced` owns one macvlan
//! per virtual router (`nos_proto::schema::vrrp::macvlan_name`, bridge mode,
//! the VMAC, enslaved to the parent's VRF, alias `MACVLAN_ALIAS`); its
//! virtual addresses sit on it only while `nos-vrrpd` reports it Active
//! (`InterfaceRequest::PushVrrpActive`). With `accept-mode` off an Active
//! macvlan also gets ingress drop filters for its virtual addresses, ND
//! excepted (the plan of this module, applied by the Linux driver).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use nos_proto::schema::vrrp::{
    virtual_routers, ACCEPT_PRIO_ND_PASS, ACCEPT_PRIO_V4_DROP, ACCEPT_PRIO_V6_DROP,
};
use nos_proto::schema::{VrrpAttach, VrrpRouterId};
use nos_proto::Config;
use nos_tc::{Action, ActionKind, Filter, FlowerKeys, Hook, Kind, Protocol, Request, Verdict};

/// One virtual router as the driver applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrrpSpec {
    pub id: VrrpRouterId,
    /// Kernel device of the attach point (`eth1.10`, `br3`).
    pub parent: String,
    /// The parent is a broadcast-domain bridge: the VMAC also gets a local
    /// FDB entry on it.
    pub bridge: bool,
    pub vmac: [u8; 6],
    pub routing_table: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub active: bool,
    pub accept_mode: bool,
}

impl VrrpSpec {
    /// The accept-mode drop filters belong on the macvlan now.
    pub fn drops(&self) -> bool {
        self.active && !self.accept_mode
    }
}

/// Every configured virtual router whose parent device is known: a bridge
/// comes from `bridges` (domain name to kernel bridge, from the resync).
#[allow(clippy::implicit_hasher, reason = "one caller, std hasher")]
pub fn specs(
    cfg: &Config,
    bridges: &HashMap<String, String>,
    active: &BTreeSet<VrrpRouterId>,
) -> Vec<VrrpSpec> {
    virtual_routers(cfg)
        .into_iter()
        .filter_map(|vr| {
            let (parent, bridge) = match &vr.attach {
                VrrpAttach::BroadcastDomain(d) => (bridges.get(d)?.clone(), true),
                a => (a.device()?, false),
            };
            let id = vr.id();
            Some(VrrpSpec {
                active: active.contains(&id),
                vmac: vr.vmac(),
                parent,
                bridge,
                routing_table: vr.routing_table.clone(),
                addresses: vr.addresses.clone(),
                accept_mode: vr.group.accept_mode,
                id,
            })
        })
        .collect()
}

fn drop_filter(
    ifindex: u32,
    prio: u16,
    protocol: Protocol,
    handle: u32,
    keys: FlowerKeys,
    verdict: Verdict,
    cookie: Vec<u8>,
) -> Request {
    Request::AddFilter(Filter {
        ifindex,
        hook: Hook::Ingress,
        chain: 0,
        prio,
        protocol,
        handle,
        kind: Kind::Flower(keys),
        actions: vec![Action {
            kind: ActionKind::Gact(verdict),
            cookie,
        }],
        replace: false,
    })
}

/// The accept-mode filters of `spec` on its macvlan `ifindex`: one drop per
/// virtual address (IPv4 at `ACCEPT_PRIO_V4_DROP`, IPv6 at
/// `ACCEPT_PRIO_V6_DROP`), and for IPv6 first a pass for Neighbor
/// Solicitation/Advertisement (`ACCEPT_PRIO_ND_PASS`), which RFC 9568 s6.4.3
/// requires even with accept-mode off. ARP is not IP and never matches.
pub fn accept_filters(ifindex: u32, spec: &VrrpSpec) -> Vec<Request> {
    let mut out = Vec::new();
    let v6 = spec.id.v6;
    if v6 {
        for (handle, icmp) in [(1, 135u8), (2, 136)] {
            out.push(drop_filter(
                ifindex,
                ACCEPT_PRIO_ND_PASS,
                Protocol::Ipv6,
                handle,
                FlowerKeys {
                    ip_proto: Some(58),
                    icmp_type: Some(icmp),
                    ..FlowerKeys::default()
                },
                Verdict::Ok,
                vec![icmp],
            ));
        }
    }
    let (prio, protocol, len) = if v6 {
        (ACCEPT_PRIO_V6_DROP, Protocol::Ipv6, 128)
    } else {
        (ACCEPT_PRIO_V4_DROP, Protocol::Ip, 32)
    };
    for (i, a) in spec.addresses.iter().enumerate() {
        out.push(drop_filter(
            ifindex,
            prio,
            protocol,
            u32::try_from(i + 1).unwrap_or(u32::MAX),
            FlowerKeys {
                dst_ip: Some((*a, len)),
                ..FlowerKeys::default()
            },
            Verdict::Shot,
            match a {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            },
        ));
    }
    out
}

/// What the macvlan holds of our priorities, as `(prio, handle, cookie)`
/// sorted: the identity of an installed accept-mode filter set (the cookie
/// carries the address or the `ICMPv6` type).
#[must_use]
pub fn installed(rows: &[nos_tc::FilterStats]) -> Vec<(u16, u32, Vec<u8>)> {
    let mut v: Vec<_> = rows
        .iter()
        .filter(|r| {
            [
                ACCEPT_PRIO_V4_DROP,
                ACCEPT_PRIO_ND_PASS,
                ACCEPT_PRIO_V6_DROP,
            ]
            .contains(&r.prio)
        })
        .map(|r| (r.prio, r.handle, r.cookie.clone()))
        .collect();
    v.sort();
    v
}

/// The same identity for the filters `accept_filters` would add.
#[must_use]
pub fn wanted(reqs: &[Request]) -> Vec<(u16, u32, Vec<u8>)> {
    let mut v: Vec<_> = reqs
        .iter()
        .filter_map(|r| match r {
            Request::AddFilter(f) => Some((f.prio, f.handle, f.actions[0].cookie.clone())),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

/// Deletes every accept-mode priority of the macvlan `ifindex` (whole
/// priorities, so a removed virtual address goes too).
pub fn accept_filter_removal(ifindex: u32, v6: bool) -> Vec<Request> {
    let del = |prio, protocol| Request::DelFilter {
        ifindex,
        hook: Hook::Ingress,
        chain: 0,
        prio,
        protocol,
        handle: 0,
    };
    if v6 {
        vec![
            del(ACCEPT_PRIO_ND_PASS, Protocol::Ipv6),
            del(ACCEPT_PRIO_V6_DROP, Protocol::Ipv6),
        ]
    } else {
        vec![del(ACCEPT_PRIO_V4_DROP, Protocol::Ip)]
    }
}

/// The host route prefix of a virtual address: `/32` or `/128` (no
/// connected route on the macvlan; the parent's subnet already has one).
pub fn host_net(a: IpAddr) -> nos_proto::IpNet {
    nos_proto::IpNet::new(a, if a.is_ipv4() { 32 } else { 128 }).expect("host prefix length")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::{
        BroadcastDomain, Interface, InterfaceAddress, RoutingTable, Subinterface, VrrpGroup,
    };

    fn cfg() -> Config {
        let addr = |s: &str| InterfaceAddress {
            address: s.parse().unwrap(),
            label: None,
        };
        let g = |vrid, vips: &[&str], accept| VrrpGroup {
            vrid,
            virtual_addresses: vips.iter().map(|v| v.parse().unwrap()).collect(),
            accept_mode: accept,
            ..Default::default()
        };
        Config {
            routing_tables: vec![RoutingTable {
                name: "rt".into(),
                ..Default::default()
            }],
            interfaces: vec![Interface {
                name: "eth1".into(),
                subinterfaces: vec![Subinterface {
                    tag: 10,
                    routing_table: Some("rt".into()),
                    addresses: vec![addr("10.0.0.2/24")],
                    vrrp_groups: vec![g(1, &["10.0.0.1", "2001:db8::1"], false)],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            broadcast_domains: vec![
                BroadcastDomain {
                    name: "d".into(),
                    routing_table: Some("rt".into()),
                    addresses: vec![addr("10.1.0.2/24")],
                    vrrp_groups: vec![g(2, &["10.1.0.1"], true)],
                    ..Default::default()
                },
                BroadcastDomain {
                    name: "nobridge".into(),
                    routing_table: Some("rt".into()),
                    addresses: vec![addr("10.2.0.2/24")],
                    vrrp_groups: vec![g(3, &["10.2.0.1"], false)],
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn specs_resolve_parents_and_mark_the_active_ones() {
        let bridges = HashMap::from([("d".to_string(), "br7".to_string())]);
        let mut active = BTreeSet::new();
        let all = specs(&cfg(), &bridges, &active);
        // The bridge of `nobridge` is not known yet: skipped.
        assert_eq!(all.len(), 3);
        assert!(all.iter().all(|s| !s.active));
        active.insert(all[0].id.clone());
        let all = specs(&cfg(), &bridges, &active);
        let (v4, v6, br) = (&all[0], &all[1], &all[2]);
        assert_eq!(
            (v4.parent.as_str(), v4.bridge, v4.active),
            ("eth1.10", false, true)
        );
        assert!(v4.drops());
        assert_eq!(v4.vmac, [0, 0, 0x5e, 0, 1, 1]);
        assert!(v6.id.v6 && !v6.active && !v6.drops());
        assert_eq!(v6.vmac, [0, 0, 0x5e, 0, 2, 1]);
        assert_eq!((br.parent.as_str(), br.bridge), ("br7", true));
        assert_eq!(br.routing_table.as_deref(), Some("rt"));
    }

    #[test]
    fn accept_filters_drop_each_address_and_pass_nd_for_ipv6() {
        let bridges = HashMap::new();
        let all = specs(&cfg(), &bridges, &BTreeSet::new());
        let v4 = accept_filters(9, &all[0]);
        assert_eq!(v4.len(), 1);
        let Request::AddFilter(f) = &v4[0] else {
            panic!()
        };
        assert_eq!(
            (f.ifindex, f.prio, f.protocol, f.handle),
            (9, 5, Protocol::Ip, 1)
        );
        let Kind::Flower(k) = &f.kind else { panic!() };
        assert_eq!(k.dst_ip, Some(("10.0.0.1".parse().unwrap(), 32)));
        assert_eq!(f.actions[0].kind, ActionKind::Gact(Verdict::Shot));

        let v6 = accept_filters(9, &all[1]);
        assert_eq!(v6.len(), 3);
        let prios: Vec<(u16, Verdict)> = v6
            .iter()
            .map(|r| match r {
                Request::AddFilter(f) => (
                    f.prio,
                    match f.actions[0].kind {
                        ActionKind::Gact(v) => v,
                        _ => panic!(),
                    },
                ),
                _ => panic!(),
            })
            .collect();
        assert_eq!(
            prios,
            [(6, Verdict::Ok), (6, Verdict::Ok), (7, Verdict::Shot)]
        );
    }

    #[test]
    fn installed_matches_wanted_by_prio_handle_and_cookie() {
        let all = specs(&cfg(), &HashMap::new(), &BTreeSet::new());
        let reqs = accept_filters(9, &all[1]);
        let row = |prio, handle, cookie: Vec<u8>| nos_tc::FilterStats {
            chain: 0,
            prio,
            handle,
            action: "gact".into(),
            cookie,
            packets: 3,
            bytes: 0,
            index: 0,
        };
        let vip: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let rows = vec![
            row(7, 1, vip.octets().to_vec()),
            row(6, 2, vec![136]),
            row(6, 1, vec![135]),
            row(100, 1, vec![]),
        ];
        assert_eq!(installed(&rows), wanted(&reqs));
        assert_ne!(installed(&rows[..2]), wanted(&reqs));
        assert_eq!(wanted(&accept_filter_removal(9, true)), Vec::new());
    }

    #[test]
    fn removal_covers_the_family_priorities() {
        assert_eq!(accept_filter_removal(3, false).len(), 1);
        assert_eq!(accept_filter_removal(3, true).len(), 2);
        assert!(matches!(
            accept_filter_removal(3, true)[1],
            Request::DelFilter {
                prio: 7,
                handle: 0,
                ..
            }
        ));
    }

    #[test]
    fn host_nets() {
        assert_eq!(
            host_net("10.0.0.1".parse().unwrap()).to_string(),
            "10.0.0.1/32"
        );
        assert_eq!(
            host_net("2001:db8::1".parse().unwrap()).to_string(),
            "2001:db8::1/128"
        );
    }
}
