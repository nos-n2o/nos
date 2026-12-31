//! The CE's attributes over the VPN and the Site of Origin per peer (#2072).

use super::vpn::{export, feed, full, nlri, reach, reg, vrfs, I1, RD1, RT};
use super::*;
use nos_proto::{RedistributedRoute, VpnAttrs, VpnPrefix};

const CE: &str = "10.1.0.2"; // eBGP, AS 65010
const CE2: &str = "10.1.0.3"; // eBGP, AS 65020
const P: &str = "10.10.0.0/24";
const SOO: u64 = 0x0003_fde8_0000_004d; // 65000:77

fn v4_only() -> HashSet<AddressFamily> {
    HashSet::from([AddressFamily::Ipv4Unicast])
}
fn attrs() -> VpnAttrs {
    VpnAttrs {
        as_path: vec![(2, vec![65010, 65011]), (1, vec![65012]), (9, vec![1])],
        origin: 2,
        med: Some(50),
        communities: vec![0xfde8_0001],
        large_communities: vec![(1, 2, 3)],
        ext_communities: vec![SOO, RT],
    }
}
fn from_vpn(p: &str, attrs: VpnAttrs) -> RedistributeUpdate {
    RedistributeUpdate::Full(vec![RedistributedRoute {
        prefix: prefix(p),
        gateway: addr("10.255.0.1"),
        tag: Some(4),
        attrs: Some(Box::new(attrs)),
    }])
}
fn unicast(rx: &mut mpsc::Receiver<OutboundUpdate>) -> Vec<AdvertisedRoute> {
    recv_all(rx)
        .into_iter()
        .filter_map(|u| match u {
            OutboundUpdate::Announce(a) => Some(a),
            _ => None,
        })
        .collect()
}
/// A VRF's instance, AS 65000, with both CEs.
fn vrf() -> (BgpRib, Vec<mpsc::Receiver<OutboundUpdate>>) {
    let mut rib = new_rib(65000);
    rib.set_routing_table(Some("red".into()));
    rib.set_peer_asn(addr(CE), 65010);
    rib.set_peer_asn(addr(CE2), 65020);
    let rx = vec![
        reg(&mut rib, CE, false, false, v4_only()),
        reg(&mut rib, CE2, false, false, v4_only()),
    ];
    (rib, rx)
}
fn ce_update(asn: u32) -> UpdateMessage {
    let mut u = ebgp_update(vec![P], vec![asn], CE);
    let a = u.attributes.as_mut().unwrap();
    a.med = Some(7);
    a.communities = vec![0xfde8_0002];
    // A CE must not choose the VRFs its route enters (RFC 4364 section 4.3.1).
    a.extended_communities = vec![RT, 0x0003_0001_0000_0001];
    u
}

#[test]
fn a_ce_route_is_pushed_with_its_attributes_only_from_a_vpn_table() {
    let (mut rib, _rx) = vrf();
    rib.set_peer_site_of_origin(addr(CE), Some(SOO));
    feed(&mut rib, CE, false, &ce_update(65010));
    assert_eq!(rib.push_snapshot().1[&prefix(P)].9, None);
    let _ = rib.unicast_drain();
    rib.set_vpn_attrs(true);
    let drained = rib.unicast_drain().unwrap().1;
    assert_eq!(drained.entries.len(), 1, "every route again");
    let got = rib.push_snapshot().1[&prefix(P)].9.clone().unwrap();
    assert_eq!(
        *got,
        VpnAttrs {
            as_path: vec![(2, vec![65010])],
            origin: 0,
            med: Some(7),
            communities: vec![0xfde8_0002],
            large_communities: vec![],
            // The peer-group's Site of Origin, not the CE's, and no RT.
            ext_communities: vec![SOO],
        }
    );
    rib.set_peer_site_of_origin(addr(CE), None);
    feed(&mut rib, CE, false, &ce_update(65010));
    let got = rib.push_snapshot().1[&prefix(P)].9.clone().unwrap();
    assert_eq!(got.ext_communities, [0x0003_0001_0000_0001]);
}

/// The export (underlay) instance sends them, the remote VRF gets them back.
#[test]
fn the_attributes_cross_the_vpn_without_a_forged_route_target() {
    let mut rib = new_rib(65000);
    let mut rx = reg(
        &mut rib,
        I1,
        true,
        false,
        HashSet::from([AddressFamily::Vpnv4Unicast]),
    );
    let mut a = attrs();
    a.ext_communities.push(RT + 1);
    let r = VpnPrefix {
        attrs: Some(Box::new(a.clone())),
        ..export(P, 1000)
    };
    rib.apply_vpn_prefixes("red", full(vec![r.clone()]));
    let sent = super::vpn::advs(&mut rx);
    assert_eq!(sent.len(), 1);
    let s = &sent[0].route;
    assert_eq!(s.as_path.to_string(), "65010 65011 {65012}");
    assert_eq!(s.med, Some(50));
    assert_eq!(s.origin, message::Origin::Incomplete);
    assert_eq!(s.communities, [0xfde8_0001]);
    assert_eq!(s.large_communities, [(1, 2, 3)]);
    assert_eq!(s.extended_communities, [RT, SOO], "the VRF's RT only");
    // Unchanged: nothing is sent; an attribute alone is a change.
    rib.apply_vpn_prefixes("red", nos_proto::VpnPrefixUpdate::Add(r));
    assert_eq!(super::vpn::advs(&mut rx).len(), 0);
    a.origin = 1;
    let r = VpnPrefix {
        attrs: Some(Box::new(a)),
        ..export(P, 1000)
    };
    rib.apply_vpn_prefixes("red", nos_proto::VpnPrefixUpdate::Add(r));
    assert_eq!(
        super::vpn::advs(&mut rx)[0].route.origin,
        message::Origin::Egp
    );

    // The import side: only for a VRF that redistributes from vpn.
    let mut rib = new_rib(65000);
    let _rx = reg(
        &mut rib,
        I1,
        true,
        false,
        HashSet::from([AddressFamily::Vpnv4Unicast]),
    );
    let mut u = reach("10.255.0.1", vec![65010], vec![nlri(RD1, P, 1000)]);
    u.attributes.as_mut().unwrap().med = Some(50);
    rib.handle_update(addr(I1), true, v4("2.2.2.2"), &u, &nos_rpl::ACCEPT_ALL);
    let mut tables = vrfs();
    let of = |rib: &BgpRib| -> Vec<Option<Box<VpnAttrs>>> {
        let imports = rib.vpn_import_prefix(prefix(P));
        imports.into_values().map(|i| i.attrs).collect()
    };
    rib.set_vpn_vrfs(tables.clone());
    assert!(of(&rib).iter().all(Option::is_none) && !of(&rib).is_empty());
    for v in &mut tables.0 {
        v.redistribute = true;
    }
    rib.set_vpn_vrfs(tables);
    let got = of(&rib)[0].clone().unwrap();
    assert_eq!((got.as_path, got.med), (vec![(2, vec![65010])], Some(50)));
    assert_eq!(got.ext_communities, [] as [u64; 0]);
}

#[test]
fn a_vpn_route_goes_to_the_ce_and_loses_to_the_ces_own() {
    let (mut rib, mut rx) = vrf();
    rib.apply_redistribute_update(from_vpn(P, attrs()));
    let a = unicast(&mut rx[1]).remove(0);
    assert_eq!(a.as_path.to_string(), "65000 65010 65011 {65012}");
    assert_eq!(a.next_hop, addr("10.0.0.254"));
    assert_eq!(a.med, None, "a MED is not passed on to another AS");
    assert_eq!(a.communities, [0xfde8_0001]);
    // Nothing to install: `nos-ribd` has it from the VPN.
    assert!(!rib.push_snapshot().1.contains_key(&prefix(P)));
    // The same path length from the local CE wins (eBGP over iBGP).
    let u = ebgp_update(vec![P], vec![65010, 65011, 65012], CE);
    feed(&mut rib, CE, false, &u);
    assert!(rib.push_snapshot().1.contains_key(&prefix(P)));
    // A plain redistributed route still wins over every peer.
    rib.apply_redistribute_update(full_update(vec![(P, "10.9.9.9")]));
    assert!(!rib.push_snapshot().1.contains_key(&prefix(P)));
    // RFC 1997 holds across the VPN.
    recv_all(&mut rx[1]);
    let mut kept = attrs();
    kept.communities = vec![message::COMMUNITY_NO_EXPORT];
    rib.apply_redistribute_update(from_vpn("10.11.0.0/24", kept));
    assert!(unicast(&mut rx[1])
        .iter()
        .all(|a| a.prefix != prefix("10.11.0.0/24")));
}

/// A tie on every step is settled the same way in both orders.
#[test]
fn a_vpn_route_and_an_ibgp_one_never_tie() {
    let mut vpn = redistributed_route();
    vpn.learned_via_ibgp = true;
    let peer = RibRoute {
        origin: RouteOrigin::Peer(addr(I1)),
        ..vpn.clone()
    };
    let igp = HashMap::new();
    let (a, b) = ((vpn, 0), (peer, 0));
    assert!(crate::rib::decision::decision_cmp(&a, &b, &igp).is_gt());
    assert!(crate::rib::decision::decision_cmp(&b, &a, &igp).is_lt());
}

#[test]
fn a_route_of_the_peers_site_is_not_sent_back_to_it() {
    let (mut rib, mut rx) = vrf();
    rib.set_peer_site_of_origin(addr(CE), Some(SOO));
    rx[0] = reg(&mut rib, CE, false, false, v4_only());
    rib.apply_redistribute_update(from_vpn(P, attrs()));
    assert_eq!(unicast(&mut rx[0]).len(), 0);
    assert_eq!(unicast(&mut rx[1]).len(), 1, "another site gets it");
    // Without the Site of Origin it goes there.
    let mut a = attrs();
    a.ext_communities.clear();
    rib.apply_redistribute_update(from_vpn(P, a));
    assert_eq!(unicast(&mut rx[0]).len(), 1);
}
