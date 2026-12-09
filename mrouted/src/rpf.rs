//! Reverse-path forwarding from a `nos-ribd` lookup (pure): which multicast
//! link faces an address, and through which neighbor.
//!
//! Rules (docs/protocols/multicast.md):
//! - The winning candidate decides. A connected route has no neighbor: the
//!   address is on the link.
//! - Several next hops (ECMP/UCMP): the highest next-hop address wins, so
//!   every router of a LAN picks the same upstream.
//! - A next hop on no multicast link of this table (another VRF, a link
//!   without multicast) is an RPF failure.

use std::net::IpAddr;

use ipnet::IpNet;
use nos_proto::{PrefixRoutes, RouteSourceKind};

/// The RPF answer for one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rpf {
    /// The kernel device of the incoming link.
    pub link: String,
    /// The upstream neighbor; `None` when the address is on the link.
    pub neighbor: Option<IpAddr>,
}

/// One multicast link as RPF sees it: its device and its prefixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPrefixes {
    /// Kernel device.
    pub device: String,
    /// Its addresses with prefix length.
    pub prefixes: Vec<IpNet>,
}

fn link_of(links: &[LinkPrefixes], addr: IpAddr) -> Option<&LinkPrefixes> {
    links
        .iter()
        .find(|l| l.prefixes.iter().any(|p| p.contains(&addr)))
}

/// OISM (RFC 9625): a route over the IP-VRF's L3 VNI (`l3_device`, or any
/// EVPN route) faces the SBD (`sbd_device`): a remote source's traffic
/// arrives there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbdAlias {
    /// The L3 VNI bridge (`brv<l3-vni>`).
    pub l3_device: String,
    /// The SBD's SVI.
    pub sbd_device: String,
}

/// The RPF of `addr` from the lookup `routes` (`None`: no route).
#[must_use]
pub fn resolve(
    addr: IpAddr,
    routes: Option<&PrefixRoutes>,
    links: &[LinkPrefixes],
    sbd: Option<&SbdAlias>,
) -> Option<Rpf> {
    let local = |a: IpAddr| {
        link_of(links, a).map(|l| Rpf {
            link: l.device.clone(),
            neighbor: None,
        })
    };
    let Some(best) = routes.and_then(|r| r.candidates.first()) else {
        return local(addr);
    };
    if best.source == RouteSourceKind::Connected || (best.gateways.is_empty() && !best.discard) {
        return local(addr);
    }
    let (i, gw) = best.gateways.iter().enumerate().max_by_key(|(_, g)| **g)?;
    let named = best.interfaces.get(i).cloned().flatten();
    if let Some(a) = sbd
        && (best.source == RouteSourceKind::Evpn || named.as_deref() == Some(&a.l3_device))
    {
        return Some(Rpf {
            link: a.sbd_device.clone(),
            neighbor: None,
        });
    }
    let link = match named {
        Some(dev) if links.iter().any(|l| l.device == dev) => dev,
        Some(_) => return None,
        None => link_of(links, *gw)?.device.clone(),
    };
    Some(Rpf {
        link,
        neighbor: Some(*gw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::RouteEntry;

    fn links() -> Vec<LinkPrefixes> {
        vec![
            LinkPrefixes {
                device: "eth1".into(),
                prefixes: vec!["10.1.0.1/24".parse().unwrap()],
            },
            LinkPrefixes {
                device: "eth2".into(),
                prefixes: vec![
                    "10.2.0.1/24".parse().unwrap(),
                    "fd02::1/64".parse().unwrap(),
                ],
            },
        ]
    }

    fn routes(source: RouteSourceKind, gws: &[&str], ifs: Vec<Option<String>>) -> PrefixRoutes {
        let mut e: RouteEntry = serde_json::from_value(serde_json::json!({
            "gateways": [], "source": "Static", "backup": null
        }))
        .unwrap();
        e.source = source;
        e.gateways = gws.iter().map(|g| g.parse().unwrap()).collect();
        e.interfaces = ifs;
        PrefixRoutes {
            prefix: "0.0.0.0/0".parse().unwrap(),
            candidates: vec![e],
        }
    }

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn connected_and_no_route_are_local() {
        let r = routes(RouteSourceKind::Connected, &[], vec![]);
        assert_eq!(
            resolve(a("10.1.0.9"), Some(&r), &links(), None),
            Some(Rpf {
                link: "eth1".into(),
                neighbor: None
            })
        );
        assert_eq!(
            resolve(a("10.2.0.9"), None, &links(), None).unwrap().link,
            "eth2"
        );
        assert_eq!(resolve(a("10.9.0.9"), None, &links(), None), None);
    }

    #[test]
    fn highest_next_hop_wins_and_named_device_is_checked() {
        let r = routes(
            RouteSourceKind::Static,
            &["10.1.0.2", "10.2.0.7"],
            vec![None, None],
        );
        assert_eq!(
            resolve(a("192.0.2.1"), Some(&r), &links(), None),
            Some(Rpf {
                link: "eth2".into(),
                neighbor: Some(a("10.2.0.7"))
            })
        );
        let r = routes(
            RouteSourceKind::Static,
            &["fe80::2"],
            vec![Some("eth1".into())],
        );
        assert_eq!(
            resolve(a("2001:db8::1"), Some(&r), &links(), None)
                .unwrap()
                .link,
            "eth1"
        );
        let other_vrf = routes(
            RouteSourceKind::Static,
            &["10.1.0.2"],
            vec![Some("eth9".into())],
        );
        assert_eq!(
            resolve(a("192.0.2.1"), Some(&other_vrf), &links(), None),
            None
        );
        let off_link = routes(RouteSourceKind::Static, &["10.9.0.2"], vec![None]);
        assert_eq!(
            resolve(a("192.0.2.1"), Some(&off_link), &links(), None),
            None
        );
        let mut blackhole = routes(RouteSourceKind::Static, &[], vec![]);
        blackhole.candidates[0].discard = true;
        assert_eq!(
            resolve(a("192.0.2.1"), Some(&blackhole), &links(), None),
            None
        );
    }

    #[test]
    fn oism_routes_over_the_l3_vni_face_the_sbd() {
        let alias = SbdAlias {
            l3_device: "brv5000".into(),
            sbd_device: "br9".into(),
        };
        let want = Some(Rpf {
            link: "br9".into(),
            neighbor: None,
        });
        let evpn = routes(RouteSourceKind::Evpn, &["192.0.2.2"], vec![None]);
        assert_eq!(
            resolve(a("10.5.0.9"), Some(&evpn), &links(), Some(&alias)),
            want
        );
        let host = routes(
            RouteSourceKind::Bgp,
            &["192.0.2.2"],
            vec![Some("brv5000".into())],
        );
        assert_eq!(
            resolve(a("10.5.0.9"), Some(&host), &links(), Some(&alias)),
            want
        );
        // Without OISM the same route is an RPF failure; a connected source
        // stays on its own link.
        assert_eq!(resolve(a("10.5.0.9"), Some(&host), &links(), None), None);
        let conn = routes(RouteSourceKind::Connected, &[], vec![]);
        assert_eq!(
            resolve(a("10.1.0.9"), Some(&conn), &links(), Some(&alias))
                .unwrap()
                .link,
            "eth1"
        );
    }
}
