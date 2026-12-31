//! The topology `nos-bgpd` exports as BGP-LS (RFC 9552, #2061): the LSAs of
//! every area as neutral objects. Pure, and run after an SPF run only while a
//! subscriber listens.
//!
//! - An ABR gives one node per area, a transit network one pseudonode.
//! - Only what the SPF reaches; a link counts when the far end links back.
//! - Not exported: virtual links, Type-4 and link-local LSAs, a prefix at
//!   `LSInfinity`.
//!
//! ponytail: a whole walk of the LSDBs per SPF run, like the SPF itself.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ipnet::{IpNet, Ipv4Net};
use nos_ospf_common::sr::V2;
use nos_proto::topology::{
    LsAttr, LsAttrs, LsKey, LsLinkId, LsNode, LsNodeFlags, LsPrefixFlags, LsProtocol, LsRouteType,
    TopologyMap,
};

use crate::lsa::{
    self, AsExternalLsaBody, ExtendedLink, Lsa, LsaBody, NetworkLsaBody, RouterLink, RouterLsaBody,
    TeBody, TeLink,
};
use crate::topology_attrs as attrs;

const PROTOCOL: LsProtocol = LsProtocol::Ospfv2;
/// RFC 2328 section 12.4.4: a metric that is never routed.
const LS_INFINITY: u32 = 0x00FF_FFFF;

/// One area: its LSAs in scope there, and the routers its SPF reached,
/// ourselves included.
pub struct Area {
    /// The area.
    pub id: Ipv4Addr,
    /// Its LSAs.
    pub lsas: Vec<Arc<Lsa>>,
    /// The routers reached.
    pub reach: HashSet<Ipv4Addr>,
}

/// Every area's objects.
#[must_use]
pub fn build(areas: &[Area]) -> TopologyMap {
    let mut out = TopologyMap::new();
    for a in areas {
        View::new(a).build(&mut out);
    }
    out
}

type LinkKey = (Ipv4Addr, u8, Ipv4Addr, Ipv4Addr);

struct View<'a> {
    area: &'a Area,
    routers: HashMap<Ipv4Addr, &'a RouterLsaBody>,
    /// By the DR's address (the Link State ID), with the DR's router id.
    networks: HashMap<Ipv4Addr, (Ipv4Addr, &'a NetworkLsaBody)>,
    ext_links: HashMap<LinkKey, ExtendedLink>,
    /// Flags and sub-TLVs of the Extended Prefix LSAs.
    ext_prefixes: HashMap<(Ipv4Addr, Ipv4Net), (u8, Vec<u8>)>,
    te_links: HashMap<Ipv4Addr, Vec<TeLink>>,
}

fn has_link(r: &RouterLsaBody, link_type: u8, to: Ipv4Addr) -> bool {
    let mut links = r.links.iter();
    links.any(|l| l.link_type == link_type && l.link_id == to)
}

fn net(addr: Ipv4Addr, mask: Ipv4Addr) -> Option<Ipv4Net> {
    Some(Ipv4Net::with_netmask(addr, mask).ok()?.trunc())
}

/// RFC 2328 A.4.2: `Link Data` of an unnumbered link is an interface index.
fn unnumbered(link_data: Ipv4Addr) -> bool {
    link_data.octets()[0] == 0
}

impl<'a> View<'a> {
    fn new(area: &'a Area) -> Self {
        let mut v = Self {
            area,
            routers: HashMap::new(),
            networks: HashMap::new(),
            ext_links: HashMap::new(),
            ext_prefixes: HashMap::new(),
            te_links: HashMap::new(),
        };
        let live = || area.lsas.iter().filter(|l| l.header.age < lsa::MAX_AGE);
        for l in live() {
            if let LsaBody::Router(r) = &l.body {
                v.routers.insert(l.header.advertising_router, r);
            }
        }
        for l in live() {
            let (from, id) = (l.header.advertising_router, l.header.link_state_id);
            match &l.body {
                // Only the DR's own: an old DR's LSA for the same network
                // may live for a while.
                LsaBody::Network(n)
                    if v.routers.get(&from).is_some_and(|r| {
                        let mut links = r.links.iter();
                        links.any(|l| {
                            l.link_type == lsa::LINK_TYPE_TRANSIT_NETWORK
                                && l.link_id == id
                                && l.link_data == id
                        })
                    }) =>
                {
                    v.networks.insert(id, (from, n));
                }
                LsaBody::Opaque(_) => v.opaque(l),
                _ => {}
            }
        }
        v
    }

    fn opaque(&mut self, l: &Lsa) {
        let from = l.header.advertising_router;
        if let Some(x) = lsa::decode_extended_link(l) {
            let key = (from, x.link_type, x.link_id, x.link_data);
            self.ext_links.insert(key, x);
        } else if let Some(x) = lsa::decode_extended_prefix(l) {
            if let Ok(p) = Ipv4Net::new(x.prefix, x.prefix_len) {
                let key = (from, p.trunc());
                self.ext_prefixes.insert(key, (x.flags, x.sub_tlvs));
            }
        } else if let Some(TeBody::Link(t)) = lsa::decode_te(l) {
            self.te_links.entry(from).or_default().push(t);
        }
    }

    fn router(&self, id: Ipv4Addr) -> LsNode {
        LsNode {
            area: Some(self.area.id),
            router: id.octets().to_vec(),
        }
    }

    /// The pseudonode of the network `dr_addr`: the DR's router id and address.
    fn pseudonode(&self, dr: Ipv4Addr, dr_addr: Ipv4Addr) -> LsNode {
        LsNode {
            area: Some(self.area.id),
            router: [dr.octets(), dr_addr.octets()].concat(),
        }
    }

    fn reached(&self, id: Ipv4Addr) -> Option<&'a RouterLsaBody> {
        let r = self.routers.get(&id)?;
        self.area.reach.contains(&id).then_some(*r)
    }

    /// The reached members of a network that list it back.
    fn members(&self, id: Ipv4Addr, n: &NetworkLsaBody) -> Vec<Ipv4Addr> {
        let back = |r: &RouterLsaBody| has_link(r, lsa::LINK_TYPE_TRANSIT_NETWORK, id);
        let all = n.attached_routers.iter().copied();
        all.filter(|m| self.reached(*m).is_some_and(back)).collect()
    }

    fn build(&self, out: &mut TopologyMap) {
        for (&id, r) in &self.routers {
            if self.reached(id).is_none() {
                continue;
            }
            let node = self.router(id);
            for l in &r.links {
                self.link(id, l, out);
                if l.link_type == lsa::LINK_TYPE_STUB_NETWORK
                    && let Some(p) = net(l.link_id, l.link_data)
                {
                    let metric = u32::from(l.metric);
                    self.prefix(out, id, node.clone(), LsRouteType::IntraArea, p, metric);
                }
            }
            let mut attrs = self.node_attrs(id, r);
            attrs.sort_by_key(|a| !matches!(a, LsAttr::NodeFlags(_)));
            let protocol = PROTOCOL;
            out.insert(LsKey::Node { protocol, node }, attrs);
        }
        for (&id, &(dr, n)) in &self.networks {
            let members = self.members(id, n);
            if members.is_empty() {
                continue;
            }
            let local = self.pseudonode(dr, id);
            for m in members {
                let key = LsKey::Link {
                    protocol: PROTOCOL,
                    local: local.clone(),
                    remote: self.router(m),
                    id: LsLinkId::default(),
                };
                out.insert(
                    key,
                    vec![LsAttr::IgpMetric {
                        metric: 0,
                        width: 2,
                    }],
                );
            }
            // A /32 mask hides the network (RFC 6860 section 2.2.2).
            if let Some(p) = net(id, n.network_mask).filter(|p| p.prefix_len() < 32) {
                self.prefix(out, dr, local.clone(), LsRouteType::IntraArea, p, 0);
            }
            let protocol = PROTOCOL;
            let node = local;
            out.insert(LsKey::Node { protocol, node }, LsAttrs::new());
        }
        self.other_prefixes(out);
    }

    fn node_attrs(&self, id: Ipv4Addr, r: &RouterLsaBody) -> LsAttrs {
        let mut out = LsAttrs::new();
        let flags = LsNodeFlags {
            external: r.flags & lsa::ROUTER_FLAG_E != 0,
            abr: r.flags & lsa::ROUTER_FLAG_B != 0,
            ..LsNodeFlags::default()
        };
        if flags != LsNodeFlags::default() {
            out.push(LsAttr::NodeFlags(flags));
        }
        for l in self.area.lsas.iter().filter(|l| {
            l.header.age < lsa::MAX_AGE
                && l.header.advertising_router == id
                && lsa::is_opaque(l.header.lsa_type)
        }) {
            match &l.body {
                LsaBody::Opaque(b)
                    if lsa::opaque_type(l.header.link_state_id) == lsa::OPAQUE_TYPE_ROUTER_INFO =>
                {
                    out.extend(attrs::router_info(b));
                }
                _ => {
                    if let Some(TeBody::RouterAddress(a)) = lsa::decode_te(l) {
                        out.push(LsAttr::LocalRouterId(IpAddr::V4(a)));
                    }
                }
            }
        }
        out
    }

    fn link(&self, from: Ipv4Addr, l: &RouterLink, out: &mut TopologyMap) {
        let te = self.te_link(from, l);
        let (remote, id) = match l.link_type {
            lsa::LINK_TYPE_POINT_TO_POINT => {
                let Some(far) = self.reached(l.link_id) else {
                    return;
                };
                if !has_link(far, lsa::LINK_TYPE_POINT_TO_POINT, from) {
                    return;
                }
                (self.router(l.link_id), self.p2p_id(from, l, far, te))
            }
            lsa::LINK_TYPE_TRANSIT_NETWORK => {
                let Some(&(dr, n)) = self.networks.get(&l.link_id) else {
                    return;
                };
                if !n.attached_routers.contains(&from) {
                    return;
                }
                let id = LsLinkId {
                    local_v4: Some(l.link_data),
                    ..LsLinkId::default()
                };
                (self.pseudonode(dr, l.link_id), id)
            }
            _ => return,
        };
        let mut a = vec![LsAttr::IgpMetric {
            metric: u32::from(l.metric),
            width: 2,
        }];
        if let Some(t) = te {
            a.extend(te_attrs(t));
        }
        let key = (from, l.link_type, l.link_id, l.link_data);
        if let Some(x) = self.ext_links.get(&key) {
            a.extend(attrs::link(V2, &x.sub_tlvs));
        }
        let key = LsKey::Link {
            protocol: PROTOCOL,
            local: self.router(from),
            remote,
            id,
        };
        out.entry(key).or_insert(a);
    }

    /// The TE Link TLV of `l`: the same kind, far end and own address.
    fn te_link(&self, from: Ipv4Addr, l: &RouterLink) -> Option<&TeLink> {
        // The RFC 3630 link types have the numbers of the Router-LSA's.
        self.te_links.get(&from)?.iter().find(|t| {
            t.link_type == l.link_type && t.link_id == l.link_id && t.local_addr == l.link_data
        })
    }

    /// The descriptors of a point-to-point link. A Router-LSA has only the
    /// near address: the far one comes from the TE LSA, else from the links
    /// `far` has back to us, the only one or the one in the same subnet.
    fn p2p_id(
        &self,
        from: Ipv4Addr,
        l: &RouterLink,
        far: &RouterLsaBody,
        te: Option<&TeLink>,
    ) -> LsLinkId {
        let back: Vec<Ipv4Addr> = far
            .links
            .iter()
            .filter(|b| b.link_type == lsa::LINK_TYPE_POINT_TO_POINT && b.link_id == from)
            .map(|b| b.link_data)
            .filter(|a| unnumbered(*a) == unnumbered(l.link_data))
            .collect();
        let alone = match self.routers.get(&from) {
            Some(r) => {
                let mut same = r.links.iter().filter(|x| {
                    x.link_type == l.link_type
                        && x.link_id == l.link_id
                        && unnumbered(x.link_data) == unnumbered(l.link_data)
                });
                same.nth(1).is_none() && back.len() == 1
            }
            None => false,
        };
        let only = back.first().copied().filter(|_| alone);
        if unnumbered(l.link_data) {
            return LsLinkId {
                ids: Some((l.link_data.into(), only.map_or(0, u32::from))),
                ..LsLinkId::default()
            };
        }
        let subnet = || {
            let subnets = [self.routers.get(&from).copied(), Some(far)];
            let stubs = subnets.into_iter().flatten().flat_map(|r| &r.links);
            let near = stubs
                .filter(|s| s.link_type == lsa::LINK_TYPE_STUB_NETWORK)
                .filter_map(|s| net(s.link_id, s.link_data))
                .filter(|n| n.prefix_len() < 32 && n.contains(&l.link_data))
                .max_by_key(Ipv4Net::prefix_len)?;
            back.iter().copied().find(|a| near.contains(a))
        };
        LsLinkId {
            local_v4: Some(l.link_data),
            remote_v4: te.and_then(|t| t.remote_addr).or(only).or_else(subnet),
            ..LsLinkId::default()
        }
    }

    fn prefix(
        &self,
        out: &mut TopologyMap,
        from: Ipv4Addr,
        node: LsNode,
        route_type: LsRouteType,
        prefix: Ipv4Net,
        metric: u32,
    ) -> Option<LsKey> {
        if metric >= LS_INFINITY {
            return None;
        }
        let mut a = vec![LsAttr::PrefixMetric(metric)];
        if let Some((flags, sub)) = self.ext_prefixes.get(&(from, prefix)) {
            if *flags != 0 {
                a.push(LsAttr::PrefixAttrFlags(vec![*flags]));
            }
            a.extend(attrs::prefix(V2, sub));
        }
        let key = LsKey::Prefix {
            protocol: PROTOCOL,
            node,
            mt_id: None,
            route_type: Some(route_type),
            prefix: IpNet::V4(prefix),
        };
        out.entry(key.clone()).or_insert(a);
        Some(key)
    }

    /// Type 3, 5 and 7.
    fn other_prefixes(&self, out: &mut TopologyMap) {
        // An ASBR of another area is reached through an ABR's Type 4.
        let asbrs: HashSet<Ipv4Addr> = self
            .area
            .lsas
            .iter()
            .filter(|l| {
                l.header.lsa_type == lsa::LSA_TYPE_ASBR_SUMMARY
                    && l.header.age < lsa::MAX_AGE
                    && self.reached(l.header.advertising_router).is_some()
                    && matches!(&l.body, LsaBody::Summary(s) if s.metric < LS_INFINITY)
            })
            .map(|l| l.header.link_state_id)
            .collect();
        for l in self
            .area
            .lsas
            .iter()
            .filter(|l| l.header.age < lsa::MAX_AGE)
        {
            let (from, id) = (l.header.advertising_router, l.header.link_state_id);
            let here = self.reached(from).is_some();
            match &l.body {
                LsaBody::Summary(s)
                    if here && l.header.lsa_type == lsa::LSA_TYPE_NETWORK_SUMMARY =>
                {
                    if let Some(p) = net(id, s.network_mask) {
                        let node = self.router(from);
                        self.prefix(out, from, node, LsRouteType::InterArea, p, s.metric);
                    }
                }
                LsaBody::AsExternal(e) => {
                    let nssa = l.header.lsa_type == lsa::LSA_TYPE_NSSA_EXTERNAL;
                    let route_type = match (nssa, e.e_type2) {
                        (false, false) => LsRouteType::External1,
                        (false, true) => LsRouteType::External2,
                        (true, false) => LsRouteType::Nssa1,
                        (true, true) => LsRouteType::Nssa2,
                    };
                    let node = LsNode {
                        // A Type 5 belongs to no area: one object, whatever
                        // the areas that hold a copy.
                        area: nssa.then_some(self.area.id),
                        router: from.octets().to_vec(),
                    };
                    if !here && (nssa || !asbrs.contains(&from)) {
                        continue;
                    }
                    let Some(p) = net(id, e.network_mask) else {
                        continue;
                    };
                    if let Some(k) = self.prefix(out, from, node, route_type, p, e.metric) {
                        let a = out.get_mut(&k).expect("just inserted");
                        let more = external_attrs(e, nssa && l.header.options & lsa::OPTION_P != 0);
                        // Another area's copy put them there already.
                        a.extend(
                            more.into_iter()
                                .filter(|x| !a.contains(x))
                                .collect::<Vec<_>>(),
                        );
                    }
                }
                _ => {}
            }
        }
    }
}

fn te_attrs(t: &TeLink) -> LsAttrs {
    // Zero is how `decode_te` says "not there".
    let mut out = LsAttrs::new();
    if t.admin_group != 0 {
        out.push(LsAttr::AdminGroup(t.admin_group));
    }
    if t.max_bandwidth != 0.0 {
        out.push(LsAttr::MaxBandwidth(t.max_bandwidth.to_bits()));
        out.push(LsAttr::MaxReservableBandwidth(t.max_reservable.to_bits()));
        let unreserved = t.unreserved.map(f32::to_bits);
        out.push(LsAttr::UnreservedBandwidth(unreserved));
    }
    if t.metric != 0 {
        out.push(LsAttr::TeMetric(t.metric));
    }
    out
}

fn external_attrs(e: &AsExternalLsaBody, propagate: bool) -> LsAttrs {
    let mut out = LsAttrs::new();
    if propagate {
        out.push(LsAttr::PrefixFlags(LsPrefixFlags {
            propagate,
            ..LsPrefixFlags::default()
        }));
    }
    if e.external_route_tag != 0 {
        out.push(LsAttr::RouteTag(vec![e.external_route_tag]));
    }
    if !e.forwarding_address.is_unspecified() {
        let a = IpAddr::V4(e.forwarding_address);
        out.push(LsAttr::ForwardingAddress(a));
    }
    out
}

#[cfg(test)]
mod tests {
    use nos_proto::topology::{diff_frames, LsSid};

    use super::*;
    use crate::lsa::{LsaHeader, SummaryLsaBody};

    const A: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const B: Ipv4Addr = Ipv4Addr::new(2, 2, 2, 2);
    const C: Ipv4Addr = Ipv4Addr::new(3, 3, 3, 3);
    const M30: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
    const M24: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    const M32: Ipv4Addr = Ipv4Addr::BROADCAST;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn put(lsa_type: u8, from: Ipv4Addr, id: Ipv4Addr, body: LsaBody) -> Arc<Lsa> {
        Arc::new(Lsa {
            header: LsaHeader {
                age: 1,
                options: 0,
                lsa_type,
                link_state_id: id,
                advertising_router: from,
                sequence_number: 1,
                checksum: 0,
                length: 0,
            },
            body,
        })
    }

    fn router(from: Ipv4Addr, flags: u8, links: &[(u8, &str, &str, u16)]) -> Arc<Lsa> {
        let links = links
            .iter()
            .map(|(link_type, id, data, metric)| RouterLink {
                link_id: ip(id),
                link_data: ip(data),
                link_type: *link_type,
                metric: *metric,
                tos: vec![],
            })
            .collect();
        let body = LsaBody::Router(RouterLsaBody { flags, links });
        put(lsa::LSA_TYPE_ROUTER, from, from, body)
    }

    fn opaque(from: Ipv4Addr, id: Ipv4Addr, body: Vec<u8>) -> Arc<Lsa> {
        put(lsa::LSA_TYPE_OPAQUE_AREA, from, id, LsaBody::Opaque(body))
    }

    fn area(id: &str, reach: &[Ipv4Addr], lsas: Vec<Arc<Lsa>>) -> Area {
        Area {
            id: ip(id),
            lsas,
            reach: reach.iter().copied().collect(),
        }
    }

    fn ids(m: &TopologyMap, from: Ipv4Addr) -> Vec<LsLinkId> {
        let of = |k: &LsKey| match k {
            LsKey::Link { local, id, .. } if local.router == from.octets() => Some(id.clone()),
            _ => None,
        };
        m.keys().filter_map(of).collect()
    }

    fn numbered(local: &str, remote: Option<&str>) -> LsLinkId {
        LsLinkId {
            local_v4: Some(ip(local)),
            remote_v4: remote.map(ip),
            ..LsLinkId::default()
        }
    }

    fn get(
        m: &TopologyMap,
        area: Option<&str>,
        from: Ipv4Addr,
        t: LsRouteType,
        p: &str,
    ) -> LsAttrs {
        let node = LsNode {
            area: area.map(ip),
            router: from.octets().to_vec(),
        };
        m[&LsKey::Prefix {
            protocol: PROTOCOL,
            node,
            mt_id: None,
            route_type: Some(t),
            prefix: p.parse().unwrap(),
        }]
            .clone()
    }

    #[test]
    fn point_to_point_links_get_the_far_address_or_identifiers() {
        let te = TeLink {
            link_type: lsa::TE_LINK_POINT_TO_POINT,
            link_id: C,
            local_addr: ip("10.9.0.1"),
            remote_addr: Some(ip("10.9.0.2")),
            metric: 5,
            max_bandwidth: 1.0,
            max_reservable: 0.5,
            unreserved: [0.0; 8],
            admin_group: 3,
        };
        let ext = ExtendedLink {
            link_type: 1,
            link_id: C,
            link_data: ip("10.9.0.1"),
            sub_tlvs: lsa::encode_adj_sid(24000, 0, false, None),
        };
        let lsas = vec![
            router(
                A,
                lsa::ROUTER_FLAG_B | lsa::ROUTER_FLAG_E,
                &[
                    // Two parallel links to B, paired by their subnet.
                    (1, "2.2.2.2", "10.0.1.1", 10),
                    (3, "10.0.1.0", "255.255.255.252", 10),
                    (1, "2.2.2.2", "10.0.2.1", 20),
                    (3, "10.0.2.0", "255.255.255.252", 20),
                    // Unnumbered.
                    (1, "2.2.2.2", "0.0.0.7", 30),
                    // C, by the TE LSA; and a virtual link.
                    (1, "3.3.3.3", "10.9.0.1", 1),
                    (4, "3.3.3.3", "10.9.0.1", 1),
                    // No router LSA; not reached.
                    (1, "4.4.4.4", "10.8.0.1", 1),
                    (3, "1.1.1.1", "255.255.255.255", 0),
                ],
            ),
            router(
                B,
                0,
                &[
                    (1, "1.1.1.1", "10.0.2.2", 21),
                    (1, "1.1.1.1", "10.0.1.2", 11),
                    (1, "1.1.1.1", "0.0.0.9", 31),
                    (1, "3.3.3.3", "10.7.0.1", 1), // C does not link back
                ],
            ),
            router(C, 0, &[(1, "1.1.1.1", "10.9.0.2", 1)]),
            opaque(A, lsa::te_link_state_id(1), lsa::encode_te_link(&te)),
            opaque(
                A,
                lsa::ext_state_id(lsa::OPAQUE_TYPE_EXT_LINK, 1),
                lsa::encode_extended_link(&ext),
            ),
            opaque(
                A,
                lsa::TE_ROUTER_ADDRESS_LINK_STATE_ID,
                lsa::encode_te_router_address(A),
            ),
            opaque(
                A,
                lsa::ROUTER_INFO_LINK_STATE_ID,
                lsa::encode_router_info_sr(0, Some((16000, 8000)), &[], &[]),
            ),
        ];
        let m = build(&[area("0.0.0.0", &[A, B, C], lsas.clone())]);
        let unnumbered = LsLinkId {
            ids: Some((7, 9)),
            ..LsLinkId::default()
        };
        let from_a = ids(&m, A);
        assert_eq!(from_a.len(), 4);
        for id in [
            numbered("10.0.1.1", Some("10.0.1.2")),
            numbered("10.0.2.1", Some("10.0.2.2")),
            numbered("10.9.0.1", Some("10.9.0.2")),
            unnumbered,
        ] {
            assert!(from_a.contains(&id), "{id:?} in {from_a:?}");
        }
        // B has no stub: the subnet is that of A.
        assert!(ids(&m, B).contains(&numbered("10.0.1.2", Some("10.0.1.1"))));
        assert_eq!(ids(&m, B).len(), 3);
        assert_eq!(ids(&m, C), [numbered("10.9.0.2", Some("10.9.0.1"))]);

        let to_c = m
            .iter()
            .find(|(k, _)| matches!(k, LsKey::Link { local, id, .. } if local.router == A.octets() && id.local_v4 == Some(ip("10.9.0.1"))))
            .unwrap()
            .1;
        assert_eq!(
            to_c[..],
            [
                LsAttr::IgpMetric {
                    metric: 1,
                    width: 2
                },
                LsAttr::AdminGroup(3),
                LsAttr::MaxBandwidth(1.0f32.to_bits()),
                LsAttr::MaxReservableBandwidth(0.5f32.to_bits()),
                LsAttr::UnreservedBandwidth([0; 8]),
                LsAttr::TeMetric(5),
                LsAttr::AdjSid {
                    flags: 0x60,
                    weight: 0,
                    sid: LsSid::Label(24000)
                },
            ]
        );
        let node = LsKey::Node {
            protocol: PROTOCOL,
            node: LsNode {
                area: Some(Ipv4Addr::UNSPECIFIED),
                router: A.octets().to_vec(),
            },
        };
        assert_eq!(
            m[&node],
            [
                LsAttr::NodeFlags(LsNodeFlags {
                    external: true,
                    abr: true,
                    ..LsNodeFlags::default()
                }),
                LsAttr::LocalRouterId(IpAddr::V4(A)),
                LsAttr::SrCapabilities {
                    flags: 0,
                    ranges: vec![(8000, LsSid::Label(16000))]
                },
                LsAttr::SrAlgorithms(vec![0]),
            ]
        );
        // A refresh changes nothing.
        let fresh = lsas
            .iter()
            .map(|l| {
                let mut l = (**l).clone();
                l.header.sequence_number += 1;
                l.header.age = 0;
                Arc::new(l)
            })
            .collect();
        let fresh = build(&[area("0.0.0.0", &[A, B, C], fresh)]);
        assert_eq!(diff_frames(&m, &fresh), vec![]);
    }

    #[test]
    fn a_transit_network_is_a_pseudonode_of_its_dr() {
        let lan = |own: &str| [(2, "10.0.0.1", own, 10u16)].map(|(t, i, _, m)| (t, i, m));
        let mk = |from, own: &'static str| {
            let [(t, id, m)] = lan(own);
            router(from, 0, &[(t, id, own, m)])
        };
        let network = |from, mask| {
            let body = LsaBody::Network(NetworkLsaBody {
                network_mask: mask,
                attached_routers: vec![A, B, C],
            });
            put(lsa::LSA_TYPE_NETWORK, from, ip("10.0.0.1"), body)
        };
        // C is listed but not reached; B's Network-LSA is one of a former DR.
        let mut lsas = vec![
            mk(A, "10.0.0.1"),
            mk(B, "10.0.0.2"),
            mk(C, "10.0.0.3"),
            network(A, M24),
            network(B, M30),
        ];
        let m = build(&[area("0.0.0.5", &[A, B], lsas.clone())]);
        let pn = LsNode {
            area: Some(ip("0.0.0.5")),
            router: [A.octets(), [10, 0, 0, 1]].concat(),
        };
        let nodes = m.keys().filter(|k| matches!(k, LsKey::Node { .. }));
        assert_eq!(nodes.count(), 3);
        let zero = LsAttr::IgpMetric {
            metric: 0,
            width: 2,
        };
        let from_pn: Vec<_> = m
            .iter()
            .filter(|(k, _)| matches!(k, LsKey::Link { local, .. } if *local == pn))
            .collect();
        assert_eq!(from_pn.len(), 2);
        assert!(from_pn.iter().all(|(_, a)| **a == [zero.clone()]));
        assert_eq!(ids(&m, A), [numbered("10.0.0.1", None)]);
        assert_eq!(ids(&m, B), [numbered("10.0.0.2", None)]);
        let prefixes: Vec<_> = m
            .keys()
            .filter_map(|k| match k {
                LsKey::Prefix { node, prefix, .. } => Some((node.clone(), prefix.to_string())),
                _ => None,
            })
            .collect();
        assert_eq!(prefixes, [(pn, "10.0.0.0/24".to_string())]);
        // RFC 6860: a hidden network has no prefix.
        lsas[3] = network(A, M32);
        let m = build(&[area("0.0.0.5", &[A, B], lsas)]);
        assert!(!m.keys().any(|k| matches!(k, LsKey::Prefix { .. })));
    }

    #[test]
    fn route_types_areas_and_externals() {
        let summary = |t, from, id: &str, mask, metric| {
            let body = LsaBody::Summary(SummaryLsaBody {
                network_mask: mask,
                metric,
                tos: vec![],
            });
            put(t, from, ip(id), body)
        };
        let ext = |t, from, id: &str, type2, options| {
            let body = LsaBody::AsExternal(AsExternalLsaBody {
                network_mask: M24,
                metric: 20,
                e_type2: type2,
                forwarding_address: if type2 {
                    ip("10.0.0.9")
                } else {
                    Ipv4Addr::UNSPECIFIED
                },
                external_route_tag: 77,
                tos: vec![],
            });
            let mut l = (*put(t, from, ip(id), body)).clone();
            l.header.options = options;
            Arc::new(l)
        };
        let sid = lsa::ExtendedPrefix {
            route_type: 3,
            prefix: ip("10.5.0.0"),
            prefix_len: 24,
            flags: lsa::EXT_PREFIX_FLAG_A,
            sub_tlvs: lsa::encode_prefix_sid(4, false, false),
        };
        let (t3, t4, t5, t7) = (
            lsa::LSA_TYPE_NETWORK_SUMMARY,
            lsa::LSA_TYPE_ASBR_SUMMARY,
            lsa::LSA_TYPE_AS_EXTERNAL,
            lsa::LSA_TYPE_NSSA_EXTERNAL,
        );
        let mut old = (*ext(t5, A, "10.66.0.0", false, 0)).clone();
        old.header.age = lsa::MAX_AGE;
        let backbone = area(
            "0.0.0.0",
            &[A],
            vec![
                router(A, 0, &[]),
                summary(t3, A, "10.5.0.0", M24, 7),
                summary(t3, A, "10.6.0.0", M24, LS_INFINITY),
                summary(t3, B, "10.7.0.0", M24, 7), // not reached
                summary(t4, A, "3.3.3.3", Ipv4Addr::UNSPECIFIED, 3),
                ext(t5, A, "10.20.0.0", false, 0),
                ext(t5, C, "10.21.0.0", true, 0), // by the Type 4
                ext(t5, B, "10.22.0.0", true, 0), // not reached
                Arc::new(old),
                opaque(
                    A,
                    lsa::ext_state_id(lsa::OPAQUE_TYPE_EXT_PREFIX, 1),
                    lsa::encode_extended_prefix(&sid),
                ),
            ],
        );
        let one = area(
            "0.0.0.1",
            &[A],
            vec![
                router(A, 0, &[]),
                ext(t5, A, "10.20.0.0", false, 0),
                ext(t7, A, "10.30.0.0", false, lsa::OPTION_P),
                ext(t7, A, "10.31.0.0", true, 0),
            ],
        );
        let m = build(&[backbone, one]);
        assert_eq!(m.len(), 2 + 1 + 2 + 2);
        let tag = LsAttr::RouteTag(vec![77]);
        let metric = LsAttr::PrefixMetric(20);
        let fwd = LsAttr::ForwardingAddress("10.0.0.9".parse().unwrap());
        let (e1, e2) = (LsRouteType::External1, LsRouteType::External2);
        assert_eq!(
            get(&m, None, A, e1, "10.20.0.0/24"),
            [metric.clone(), tag.clone()]
        );
        assert_eq!(
            get(&m, None, C, e2, "10.21.0.0/24"),
            [metric.clone(), tag.clone(), fwd.clone()]
        );
        let propagate = LsAttr::PrefixFlags(LsPrefixFlags {
            propagate: true,
            ..LsPrefixFlags::default()
        });
        let (n1, n2, inter) = (
            LsRouteType::Nssa1,
            LsRouteType::Nssa2,
            LsRouteType::InterArea,
        );
        let at = Some("0.0.0.1");
        assert_eq!(
            get(&m, at, A, n1, "10.30.0.0/24"),
            [metric.clone(), propagate, tag.clone()]
        );
        assert_eq!(get(&m, at, A, n2, "10.31.0.0/24"), [metric, tag, fwd]);
        assert_eq!(
            get(&m, Some("0.0.0.0"), A, inter, "10.5.0.0/24"),
            [
                LsAttr::PrefixMetric(7),
                LsAttr::PrefixAttrFlags(vec![lsa::EXT_PREFIX_FLAG_A]),
                LsAttr::PrefixSid {
                    flags: 0,
                    algorithm: 0,
                    sid: LsSid::Index(4)
                },
            ]
        );
    }

    /// The record the plan of #2061 asks for: `cargo test --release -p nos-ospf
    /// topology_benchmark -- --ignored --nocapture`.
    #[test]
    #[ignore = "benchmark"]
    fn topology_benchmark() {
        let all = 2000u32;
        let id = |n: u32| Ipv4Addr::from(0x0100_0000 + n % all);
        let link = |link_type, link_id, link_data| RouterLink {
            link_id,
            link_data,
            link_type,
            metric: 10,
            tos: vec![],
        };
        let lsas = (0..all)
            .map(|n| {
                let near = [n + all - 1, n + 1, n + all - 40, n + 40];
                let mut links: Vec<_> = (0u32..)
                    .zip(near)
                    .map(|(i, m)| link(1, id(m), Ipv4Addr::from(0x0a00_0000 + n * 8 + i)))
                    .collect();
                links.extend((0..5).map(|i| link(3, (0x0b00_0000 + n * 8 + i).into(), M32)));
                let body = LsaBody::Router(RouterLsaBody { flags: 0, links });
                put(lsa::LSA_TYPE_ROUTER, id(n), id(n), body)
            })
            .collect();
        let area = area("0.0.0.0", &(0..all).map(id).collect::<Vec<_>>(), lsas);
        let t = std::time::Instant::now();
        let m = build(&[area]);
        let built = t.elapsed();
        println!("{} objects of {all} routers: build {built:?}", m.len());
    }
}
