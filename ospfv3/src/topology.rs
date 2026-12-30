//! The topology `nos-bgpd` exports as BGP-LS (RFC 9552, #2061), as
//! `nos-ospfd`'s `topology.rs`: a link is told by the interface identifiers of
//! its Router-LSA, a pseudonode by the DR's router and interface id. Not
//! exported: virtual links, Inter-Area-Router-LSAs, Link-LSAs, a prefix at
//! `LSInfinity`.
//!
//! ponytail: a whole walk of the LSDBs per SPF run, like the SPF itself.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ipnet::{IpNet, Ipv6Net};
use nos_ospf_common::sr::V3;
use nos_proto::topology::{
    LsAttr, LsAttrs, LsKey, LsLinkId, LsNode, LsNodeFlags, LsPrefixFlags, LsProtocol, LsRouteType,
    TopologyMap,
};

use crate::lsa::{self, AsExternalLsaBody, Lsa, LsaBody, NetworkLsaBody, RouterLsaBody};
use crate::spf::{live_lsas, routers_networks_links, NetId, Routers};
use crate::topology_attrs as attrs;

const PROTOCOL: LsProtocol = LsProtocol::Ospfv3;
/// RFC 2328 section 12.4.4: a metric that is never routed.
const LS_INFINITY: u32 = 0x00FF_FFFF;

/// One area: its LSAs in scope there, AS-scope ones included, and the routers
/// its SPF reached, ourselves included.
pub struct Area {
    /// The area.
    pub id: Ipv4Addr,
    /// Its LSAs.
    pub lsas: Vec<Arc<Lsa>>,
    /// The routers reached.
    pub reach: HashSet<Ipv4Addr>,
}

/// Every area's objects. `ipv4`: an RFC 5838 IPv4 instance, whose prefixes are
/// in `lsa`'s shadow form.
#[must_use]
pub fn build(areas: &[Area], ipv4: bool) -> TopologyMap {
    let mut out = TopologyMap::new();
    for a in areas {
        let lsas = live_lsas(&a.lsas);
        let (routers, networks, _) = routers_networks_links(&lsas);
        let v = View {
            area: a,
            routers,
            networks,
            lsas: &lsas,
            ipv4,
        };
        v.build(&mut out);
    }
    out
}

struct View<'a> {
    area: &'a Area,
    routers: Routers,
    networks: std::collections::HashMap<NetId, &'a NetworkLsaBody>,
    lsas: &'a [Arc<Lsa>],
    ipv4: bool,
}

struct Entry<'a> {
    node: LsNode,
    route_type: LsRouteType,
    prefix: Ipv6Net,
    metric: u32,
    options: u8,
    sub_tlvs: &'a [u8],
}

impl View<'_> {
    fn router(&self, id: Ipv4Addr) -> LsNode {
        LsNode {
            area: Some(self.area.id),
            router: id.octets().to_vec(),
        }
    }

    fn pseudonode(&self, (dr, interface): NetId) -> LsNode {
        LsNode {
            area: Some(self.area.id),
            router: [dr.octets(), interface.octets()].concat(),
        }
    }

    fn reached(&self, id: Ipv4Addr) -> Option<&RouterLsaBody> {
        let r = self.routers.get(&id)?;
        self.area.reach.contains(&id).then_some(r)
    }

    /// The reached members of a network that list it back.
    fn members(&self, id: NetId, n: &NetworkLsaBody) -> Vec<Ipv4Addr> {
        let back = |r: &RouterLsaBody| {
            r.links.iter().any(|l| {
                l.link_type == lsa::LINK_TYPE_TRANSIT_NETWORK
                    && l.neighbor_router_id == id.0
                    && lsa::interface_id_key(l.neighbor_interface_id) == id.1
            })
        };
        let all = n.attached_routers.iter().copied();
        all.filter(|m| self.reached(*m).is_some_and(back)).collect()
    }

    fn build(&self, out: &mut TopologyMap) {
        let protocol = PROTOCOL;
        for &id in self.routers.keys() {
            let Some(r) = self.reached(id) else { continue };
            self.links(id, r, out);
            let node = self.router(id);
            out.insert(LsKey::Node { protocol, node }, self.node_attrs(id, r));
        }
        let mut lans = HashSet::new();
        for (&id, n) in &self.networks {
            let members = self.members(id, n);
            if members.is_empty() {
                continue;
            }
            lans.insert(id);
            let node = self.pseudonode(id);
            for m in members {
                let key = LsKey::Link {
                    protocol,
                    local: node.clone(),
                    remote: self.router(m),
                    id: LsLinkId::default(),
                };
                let zero = LsAttr::IgpMetric {
                    metric: 0,
                    width: 2,
                };
                out.insert(key, vec![zero]);
            }
            out.insert(LsKey::Node { protocol, node }, LsAttrs::new());
        }
        self.prefixes(&lans, out);
    }

    fn node_attrs(&self, id: Ipv4Addr, r: &RouterLsaBody) -> LsAttrs {
        let mut out = vec![LsAttr::NodeFlags(LsNodeFlags {
            external: r.flags & lsa::ROUTER_FLAG_E != 0,
            abr: r.flags & lsa::ROUTER_FLAG_B != 0,
            router: r.options & lsa::OPTION_R != 0,
            v6: r.options & lsa::OPTION_V6 != 0,
            ..LsNodeFlags::default()
        })];
        for l in self.lsas {
            if let LsaBody::Opaque(b) = &l.body
                && l.header.lsa_type == lsa::LSA_TYPE_ROUTER_INFO
                && l.header.advertising_router == id
            {
                out.extend(attrs::router_info(b));
            }
        }
        out
    }

    fn links(&self, from: Ipv4Addr, r: &RouterLsaBody, out: &mut TopologyMap) {
        for l in &r.links {
            let remote = match l.link_type {
                lsa::LINK_TYPE_POINT_TO_POINT => {
                    let back = |far: &RouterLsaBody| {
                        far.links.iter().any(|b| {
                            b.link_type == lsa::LINK_TYPE_POINT_TO_POINT
                                && b.neighbor_router_id == from
                                && b.interface_id == l.neighbor_interface_id
                                && b.neighbor_interface_id == l.interface_id
                        })
                    };
                    if !self.reached(l.neighbor_router_id).is_some_and(back) {
                        continue;
                    }
                    self.router(l.neighbor_router_id)
                }
                lsa::LINK_TYPE_TRANSIT_NETWORK => {
                    let id = (
                        l.neighbor_router_id,
                        lsa::interface_id_key(l.neighbor_interface_id),
                    );
                    let n = self.networks.get(&id);
                    if !n.is_some_and(|n| n.attached_routers.contains(&from)) {
                        continue;
                    }
                    self.pseudonode(id)
                }
                _ => continue,
            };
            let mut a = vec![LsAttr::IgpMetric {
                metric: u32::from(l.metric),
                width: 2,
            }];
            a.extend(attrs::link(V3, &l.sub_tlvs));
            let key = LsKey::Link {
                protocol: PROTOCOL,
                local: self.router(from),
                remote,
                id: LsLinkId {
                    ids: Some((l.interface_id, l.neighbor_interface_id)),
                    ..LsLinkId::default()
                },
            };
            out.entry(key).or_insert(a);
        }
    }

    fn prefixes(&self, lans: &HashSet<NetId>, out: &mut TopologyMap) {
        // An ASBR of another area is reached through an ABR.
        let asbrs: HashSet<Ipv4Addr> = self
            .lsas
            .iter()
            .filter(|l| self.reached(l.header.advertising_router).is_some())
            .filter_map(|l| match &l.body {
                LsaBody::InterAreaRouter(r) if r.metric < LS_INFINITY => {
                    Some(r.destination_router_id)
                }
                _ => None,
            })
            .collect();
        for l in self.lsas {
            let from = l.header.advertising_router;
            let here = self.reached(from).is_some();
            match &l.body {
                LsaBody::IntraAreaPrefix(p) => {
                    let of = p.referenced_advertising_router;
                    let node = match p.referenced_ls_type {
                        lsa::LSA_TYPE_ROUTER | lsa::LSA_TYPE_E_ROUTER
                            if self.reached(of).is_some() =>
                        {
                            self.router(of)
                        }
                        lsa::LSA_TYPE_NETWORK | lsa::LSA_TYPE_E_NETWORK
                            if lans.contains(&(of, p.referenced_link_state_id)) =>
                        {
                            self.pseudonode((of, p.referenced_link_state_id))
                        }
                        _ => continue,
                    };
                    for e in &p.prefixes {
                        let e = Entry {
                            node: node.clone(),
                            route_type: LsRouteType::IntraArea,
                            prefix: e.prefix,
                            metric: e.metric,
                            options: e.options,
                            sub_tlvs: &e.sub_tlvs,
                        };
                        self.prefix(e, vec![], out);
                    }
                }
                LsaBody::InterAreaPrefix(p) if here => {
                    let e = Entry {
                        node: self.router(from),
                        route_type: LsRouteType::InterArea,
                        prefix: p.prefix,
                        metric: p.metric,
                        options: p.prefix_options,
                        sub_tlvs: &p.sub_tlvs,
                    };
                    self.prefix(e, vec![], out);
                }
                LsaBody::AsExternal(e) => {
                    let nssa =
                        matches!(l.header.lsa_type, lsa::LSA_TYPE_NSSA | lsa::LSA_TYPE_E_NSSA);
                    if !here && (nssa || !asbrs.contains(&from)) {
                        continue;
                    }
                    self.external(from, nssa, e, out);
                }
                _ => {}
            }
        }
    }

    fn external(&self, from: Ipv4Addr, nssa: bool, e: &AsExternalLsaBody, out: &mut TopologyMap) {
        let mut more = LsAttrs::new();
        if let Some(t) = e.route_tag.filter(|t| *t != 0) {
            more.push(LsAttr::RouteTag(vec![t]));
        }
        if let Some(a) = e.forwarding_address.filter(|a| !a.is_unspecified()) {
            let a = if self.ipv4 {
                IpAddr::V4(lsa::shadow_to_v4(a))
            } else {
                IpAddr::V6(a)
            };
            more.push(LsAttr::ForwardingAddress(a));
        }
        let entry = Entry {
            node: LsNode {
                // An AS-External-LSA belongs to no area: one object.
                area: nssa.then_some(self.area.id),
                router: from.octets().to_vec(),
            },
            route_type: match (nssa, e.type2) {
                (false, false) => LsRouteType::External1,
                (false, true) => LsRouteType::External2,
                (true, false) => LsRouteType::Nssa1,
                (true, true) => LsRouteType::Nssa2,
            },
            prefix: e.prefix,
            metric: e.metric,
            options: e.prefix_options,
            sub_tlvs: &e.sub_tlvs,
        };
        self.prefix(entry, more, out);
    }

    fn prefix(&self, e: Entry, more: LsAttrs, out: &mut TopologyMap) {
        if e.metric >= LS_INFINITY {
            return;
        }
        let prefix = if self.ipv4 {
            let Some(p) = lsa::shadow_to_v4_net(e.prefix) else {
                return;
            };
            IpNet::V4(p.trunc())
        } else {
            IpNet::V6(e.prefix.trunc())
        };
        let mut a = vec![LsAttr::PrefixMetric(e.metric)];
        if e.options != 0 {
            a.push(LsAttr::PrefixFlags(LsPrefixFlags {
                down: false,
                no_unicast: e.options & lsa::PREFIX_OPT_NU != 0,
                local: e.options & lsa::PREFIX_OPT_LA != 0,
                propagate: e.options & lsa::PREFIX_OPT_P != 0,
            }));
            // RFC 9085 section 2.3.2: the PrefixOptions.
            a.push(LsAttr::PrefixAttrFlags(vec![e.options]));
        }
        a.extend(more);
        a.extend(attrs::prefix(V3, e.sub_tlvs));
        let key = LsKey::Prefix {
            protocol: PROTOCOL,
            node: e.node,
            mt_id: None,
            route_type: Some(e.route_type),
            prefix,
        };
        out.entry(key).or_insert(a);
    }
}

#[cfg(test)]
mod tests {
    use nos_ospf_common::sr;
    use nos_proto::topology::LsSid;

    use super::*;
    use crate::lsa::{
        InterAreaPrefixLsaBody, InterAreaRouterLsaBody, IntraAreaPrefixEntry,
        IntraAreaPrefixLsaBody, LsaHeader, RouterLsaLink,
    };

    const A: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const B: Ipv4Addr = Ipv4Addr::new(2, 2, 2, 2);
    const C: Ipv4Addr = Ipv4Addr::new(3, 3, 3, 3);

    fn put(lsa_type: u16, from: Ipv4Addr, id: u32, body: LsaBody) -> Arc<Lsa> {
        Arc::new(Lsa {
            header: LsaHeader {
                age: 1,
                lsa_type,
                link_state_id: id.into(),
                advertising_router: from,
                sequence_number: 1,
                checksum: 0,
                length: 0,
            },
            body,
        })
    }

    fn router(from: Ipv4Addr, links: Vec<(u8, u32, u32, Ipv4Addr, Vec<u8>)>) -> Arc<Lsa> {
        let of = |(link_type, interface_id, neighbor_interface_id, to, sub_tlvs)| RouterLsaLink {
            link_type,
            metric: 10,
            interface_id,
            neighbor_interface_id,
            neighbor_router_id: to,
            sub_tlvs,
        };
        let body = RouterLsaBody {
            flags: lsa::ROUTER_FLAG_B,
            options: lsa::OPTION_R | lsa::OPTION_V6,
            links: links.into_iter().map(of).collect(),
        };
        put(lsa::LSA_TYPE_ROUTER, from, 0, LsaBody::Router(body))
    }

    fn intra(from: Ipv4Addr, id: u32, of: (u16, u32), prefix: &str, sub: Vec<u8>) -> Arc<Lsa> {
        let body = IntraAreaPrefixLsaBody {
            referenced_ls_type: of.0,
            referenced_link_state_id: of.1.into(),
            referenced_advertising_router: from,
            prefixes: vec![IntraAreaPrefixEntry {
                options: lsa::PREFIX_OPT_LA,
                metric: 3,
                prefix: prefix.parse().unwrap(),
                sub_tlvs: sub,
            }],
        };
        put(
            lsa::LSA_TYPE_INTRA_AREA_PREFIX,
            from,
            id,
            LsaBody::IntraAreaPrefix(body),
        )
    }

    fn node(area: Option<u32>, router: &[u8]) -> LsNode {
        LsNode {
            area: area.map(Ipv4Addr::from),
            router: router.to_vec(),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn links_by_interface_id_pseudonodes_and_every_prefix_kind() {
        let lan = (B, 5u32);
        let adj = sr::encode_adj_sid(V3, 24000, 0, false, None);
        let external = |t, type2, id: u32| {
            let body = AsExternalLsaBody {
                type2,
                metric: 20,
                prefix_options: 0,
                prefix: "2001:db8:e::/48".parse().unwrap(),
                forwarding_address: type2.then(|| "2001:db8::9".parse().unwrap()),
                route_tag: Some(77),
                referenced_ls_type: 0,
                referenced_link_state_id: None,
                sub_tlvs: vec![],
            };
            put(t, C, id, LsaBody::AsExternal(body))
        };
        let inter = |metric, id| {
            let body = InterAreaPrefixLsaBody {
                metric,
                prefix_options: 0,
                prefix: format!("2001:db8:{id}::/48").parse().unwrap(),
                sub_tlvs: vec![],
            };
            let t = lsa::LSA_TYPE_INTER_AREA_PREFIX;
            put(t, A, id, LsaBody::InterAreaPrefix(body))
        };
        let lsas = vec![
            router(
                A,
                vec![
                    (1, 7, 9, B, adj), // two parallel links
                    (1, 8, 10, B, vec![]),
                    (1, 11, 99, B, vec![]), // B has no interface 99
                    (2, 6, lan.1, lan.0, vec![]),
                    (4, 12, 13, B, vec![]), // virtual
                ],
            ),
            router(
                B,
                vec![
                    (1, 9, 7, A, vec![]),
                    (1, 10, 8, A, vec![]),
                    (2, 5, lan.1, lan.0, vec![]),
                ],
            ),
            put(
                lsa::LSA_TYPE_NETWORK,
                B,
                lan.1,
                LsaBody::Network(NetworkLsaBody {
                    options: 0,
                    attached_routers: vec![A, B, C],
                }),
            ),
            put(
                lsa::LSA_TYPE_ROUTER_INFO,
                A,
                0,
                LsaBody::Opaque({
                    let mut b = Vec::new();
                    sr::encode_sr_tlvs(&mut b, (16000, 8000), &[], &[]);
                    b
                }),
            ),
            intra(
                A,
                1,
                (lsa::LSA_TYPE_ROUTER, 0),
                "2001:db8::1/128",
                sr::encode_prefix_sid(V3, 0, 5, false, false),
            ),
            intra(B, 2, (lsa::LSA_TYPE_NETWORK, 5), "2001:db8:5::/64", vec![]),
            intra(B, 3, (lsa::LSA_TYPE_NETWORK, 6), "2001:db8:6::/64", vec![]), // no such LAN
            intra(C, 4, (lsa::LSA_TYPE_ROUTER, 0), "2001:db8:7::/64", vec![]),  // not reached
            inter(7, 20),
            inter(LS_INFINITY, 21),
            external(lsa::LSA_TYPE_NSSA, false, 2), // C is no NSSA router here
        ];
        let mut lsas_c = lsas.clone();
        // C, in another area, is reached through A.
        lsas_c.push(put(
            lsa::LSA_TYPE_INTER_AREA_ROUTER,
            A,
            C.into(),
            LsaBody::InterAreaRouter(InterAreaRouterLsaBody {
                options: 0,
                metric: 1,
                destination_router_id: C,
            }),
        ));
        lsas_c.push(external(lsa::LSA_TYPE_AS_EXTERNAL, true, 1));
        let area = |lsas| Area {
            id: 1.into(),
            lsas,
            reach: [A, B].into(),
        };
        let plain = build(&[area(lsas)], false);
        let m = build(&[area(lsas_c)], false);
        assert_eq!(m.len(), plain.len() + 1);

        let (a, b) = (node(Some(1), &A.octets()), node(Some(1), &B.octets()));
        let pn = node(Some(1), &[2, 2, 2, 2, 0, 0, 0, 5]);
        let protocol = PROTOCOL;
        let link = |local: &LsNode, remote: &LsNode, ids| LsKey::Link {
            protocol,
            local: local.clone(),
            remote: remote.clone(),
            id: LsLinkId {
                ids,
                ..LsLinkId::default()
            },
        };
        let metric = |metric| LsAttr::IgpMetric { metric, width: 2 };
        assert_eq!(
            m[&link(&a, &b, Some((7, 9)))],
            [
                metric(10),
                LsAttr::AdjSid {
                    flags: 0x60,
                    weight: 0,
                    sid: LsSid::Label(24000)
                }
            ]
        );
        for k in [
            link(&a, &b, Some((8, 10))),
            link(&b, &a, Some((9, 7))),
            link(&b, &a, Some((10, 8))),
            link(&a, &pn, Some((6, 5))),
            link(&b, &pn, Some((5, 5))),
        ] {
            assert_eq!(m[&k], [metric(10)], "{k:?}");
        }
        assert_eq!(m[&link(&pn, &a, None)], [metric(0)]);
        assert_eq!(m[&link(&pn, &b, None)], [metric(0)]);
        let count = |f: fn(&LsKey) -> bool| m.keys().filter(|k| f(k)).count();
        assert_eq!(count(|k| matches!(k, LsKey::Link { .. })), 8);
        assert_eq!(count(|k| matches!(k, LsKey::Node { .. })), 3);
        assert_eq!(count(|k| matches!(k, LsKey::Prefix { .. })), 4);

        assert_eq!(
            m[&LsKey::Node {
                protocol,
                node: a.clone()
            }],
            [
                LsAttr::NodeFlags(LsNodeFlags {
                    abr: true,
                    router: true,
                    v6: true,
                    ..LsNodeFlags::default()
                }),
                LsAttr::SrCapabilities {
                    flags: 0,
                    ranges: vec![(8000, LsSid::Label(16000))]
                },
                LsAttr::SrAlgorithms(vec![0]),
            ]
        );
        let at = |node: &LsNode, t, prefix: &str| {
            m[&LsKey::Prefix {
                protocol,
                node: node.clone(),
                mt_id: None,
                route_type: Some(t),
                prefix: prefix.parse().unwrap(),
            }]
                .clone()
        };
        let intra = |mut sids: LsAttrs| {
            let mut v = vec![
                LsAttr::PrefixMetric(3),
                LsAttr::PrefixFlags(LsPrefixFlags {
                    local: true,
                    ..LsPrefixFlags::default()
                }),
                LsAttr::PrefixAttrFlags(vec![lsa::PREFIX_OPT_LA]),
            ];
            v.append(&mut sids);
            v
        };
        let sid = LsAttr::PrefixSid {
            flags: 0,
            algorithm: 0,
            sid: LsSid::Index(5),
        };
        let t = LsRouteType::IntraArea;
        assert_eq!(at(&a, t, "2001:db8::1/128"), intra(vec![sid]));
        assert_eq!(at(&pn, t, "2001:db8:5::/64"), intra(vec![]));
        let t = LsRouteType::InterArea;
        assert_eq!(at(&a, t, "2001:db8:20::/48"), [LsAttr::PrefixMetric(7)]);
        let asbr = node(None, &C.octets());
        assert_eq!(
            at(&asbr, LsRouteType::External2, "2001:db8:e::/48"),
            [
                LsAttr::PrefixMetric(20),
                LsAttr::RouteTag(vec![77]),
                LsAttr::ForwardingAddress("2001:db8::9".parse().unwrap()),
            ]
        );
    }

    /// RFC 5838: the shadow prefixes are exported as IPv4; an NSSA prefix has
    /// its area.
    #[test]
    fn an_ipv4_instance_exports_ipv4_prefixes() {
        let v4: ipnet::Ipv4Net = "10.1.0.0/16".parse().unwrap();
        let fwd = Ipv4Addr::new(10, 0, 0, 9);
        let body = AsExternalLsaBody {
            type2: false,
            metric: 20,
            prefix_options: lsa::PREFIX_OPT_P,
            prefix: lsa::v4_net_to_shadow(v4),
            forwarding_address: Some(lsa::v4_to_shadow(fwd)),
            route_tag: None,
            referenced_ls_type: 0,
            referenced_link_state_id: None,
            sub_tlvs: vec![],
        };
        let lsas = vec![
            router(A, vec![]),
            put(lsa::LSA_TYPE_NSSA, A, 1, LsaBody::AsExternal(body)),
        ];
        let area = Area {
            id: 1.into(),
            lsas,
            reach: [A].into(),
        };
        let m = build(&[area], true);
        let key = LsKey::Prefix {
            protocol: PROTOCOL,
            node: node(Some(1), &A.octets()),
            mt_id: None,
            route_type: Some(LsRouteType::Nssa1),
            prefix: v4.into(),
        };
        assert!(m[&key].contains(&LsAttr::ForwardingAddress(fwd.into())));
        assert!(m[&key].contains(&LsAttr::PrefixFlags(LsPrefixFlags {
            propagate: true,
            ..LsPrefixFlags::default()
        })));
        assert_eq!(m.len(), 2);
    }
}
