//! VRF export (RFC 4364 section 4.3.2, #580): this table's `vpn` config
//! resolved (`VrfExport`) and which of its best routes are exported as VPN
//! routes (`originated`). Pure; the label comes from
//! `driver::table_registry::ensure_label`, the push is `vpn_client.rs`'s.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;

use nos_proto::evpn_id::{is_soo, parse_rd, parse_rt, parse_soo};
use nos_proto::{Config, IpNet, VpnAttrs, VpnPrefix};

use crate::rib::{RibEntry, RouteSource};

/// One table's resolved `RoutingTable.vpn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfExport {
    pub rd: [u8; 8],
    /// Export Route Targets as extended communities.
    pub export: Vec<u64>,
    /// The table's Site of Origin (RFC 4364 section 7), attached beside the RTs.
    pub soo: Option<u64>,
    /// The underlay instance, `vpn.bgp_instance` (never `table.bgp_instance`).
    pub bgp_instance: String,
    /// That instance's routing table: where MPLS arrives and leaves.
    pub underlay: Option<String>,
    pub label: u32,
    /// The VRF's End.DT46 or uDT46 SID (#1862, #2058) when
    /// `vpn.srv6_locator` is set (`Srv6Locator::vrf_sid`).
    pub srv6: Option<nos_proto::Srv6Sid>,
}

/// The locator `name` of the table that holds the VPN underlay `instance`.
#[must_use]
pub fn locator<'a>(
    cfg: &'a Config,
    instance: &str,
    name: &str,
) -> Option<&'a nos_proto::Srv6Locator> {
    cfg.routing_tables
        .iter()
        .filter(|t| t.bgp_instance.as_deref() == Some(instance))
        .flat_map(|t| &t.srv6_locators)
        .find(|l| l.name == name)
}

/// The labels the configuration gives a use: every explicit `vpn label` and
/// binding SID (`fixed_labels`) and every configured SRGB. No BGP label is
/// one of them (#2072).
pub fn reserved_labels(cfg: &Config) -> HashSet<u32> {
    let ospf = cfg.ospf_instances.iter().map(|i| {
        let s = &i.segment_routing;
        (s.enabled, s.srgb())
    });
    let isis = cfg.isis_instances.iter().map(|i| {
        let s = &i.segment_routing;
        (s.enabled, s.srgb())
    });
    let blocks = ospf.chain(isis).filter(|(on, _)| *on);
    let mut out = fixed_labels(cfg);
    out.extend(blocks.flat_map(|(_, (start, range))| start..start.saturating_add(range)));
    out
}

fn fixed_labels(cfg: &Config) -> HashSet<u32> {
    cfg.routing_tables
        .iter()
        .flat_map(|t| {
            let binding = t.segment_routing.policies.iter().map(|p| p.binding_sid);
            binding.chain([t.vpn.label]).flatten()
        })
        .collect()
}

/// What `table` needs before it can export: `None` without a `vpn.rd` and
/// `vpn.bgp_instance` (commit validation guarantees a parsable RD). The
/// explicit `vpn.label` wins; otherwise `allocate` is asked, with every
/// explicit label of the config to stay clear of; `table_id` gives the
/// table's kernel table ID, asked for with a uSID locator only. `Err` is
/// theirs.
pub fn resolve<E>(
    cfg: &Config,
    table: &str,
    allocate: impl FnOnce(&HashSet<u32>) -> Result<u32, E>,
    table_id: impl FnOnce() -> Result<u32, E>,
) -> Result<Option<VrfExport>, E> {
    let Some(v) = cfg
        .routing_tables
        .iter()
        .find(|t| t.name == table)
        .map(|t| &t.vpn)
    else {
        return Ok(None);
    };
    let (Some(rd), Some(bgp_instance)) = (v.rd.as_deref().and_then(parse_rd), &v.bgp_instance)
    else {
        return Ok(None);
    };
    let label = if let Some(l) = v.label {
        l
    } else {
        allocate(&fixed_labels(cfg))?
    };
    // ponytail: the function number is the VRF's allocated label (stable,
    // never freed), or its table ID on a uSID locator; it must fit
    // `function-len`, else the export is refused.
    let srv6 = match v.srv6_locator.as_deref() {
        Some(name) => {
            let Some(loc) = locator(cfg, bgp_instance, name) else {
                return Ok(None);
            };
            let table_id = if loc.behavior == nos_proto::Srv6LocatorBehavior::Usid {
                table_id()?
            } else {
                0
            };
            match loc.vrf_sid(label, table_id) {
                Some(s) => Some(s.sid),
                None => return Ok(None),
            }
        }
        None => None,
    };
    Ok(Some(VrfExport {
        srv6,
        rd,
        export: v
            .route_targets_export
            .iter()
            .filter_map(|r| parse_rt(r))
            .collect(),
        bgp_instance: bgp_instance.clone(),
        underlay: cfg
            .bgp_instances
            .iter()
            .find(|i| &i.name == bgp_instance)
            .and_then(|i| i.routing_table.clone()),
        label,
        soo: v.site_of_origin.as_deref().and_then(parse_soo),
    }))
}

/// One VPN route per best route of the table, except the loop guard's
/// `Vpn` (imported) ones and `Evpn` ones (no EVPN/VPN stitching): when the
/// best route of a prefix is imported, nothing is exported for it. A route
/// the VRF learned by BGP takes its path attributes along (`attrs`, #2072); a
/// Site of Origin among them (the CE's peer-group's) replaces the table's.
// ponytail: no RPL policy here; `nos-bgpd`'s export policy edits the RTs/SoO after.
pub fn originated<S: BuildHasher>(
    best: &HashMap<IpNet, RibEntry, S>,
    attrs: &HashMap<IpNet, Box<VpnAttrs>, S>,
    vrf: &VrfExport,
) -> Vec<VpnPrefix> {
    best.values()
        .filter(|e| !matches!(e.source, RouteSource::Vpn | RouteSource::Evpn))
        .map(|e| {
            (
                e,
                attrs
                    .get(&e.prefix)
                    .filter(|_| e.source == RouteSource::Bgp),
            )
        })
        .map(|(e, attrs)| VpnPrefix {
            attrs: attrs.cloned(),
            rd: vrf.rd,
            prefix: e.prefix,
            // RFC 9252 section 4: implicit null when the SID travels apart.
            labels: vec![if vrf.srv6.is_some() { 3 } else { vrf.label }],
            srv6: vrf.srv6,
            ext_communities: {
                let own = attrs.is_some_and(|a| a.ext_communities.iter().any(|c| is_soo(*c)));
                let soo = vrf.soo.filter(|_| !own);
                vrf.export.iter().copied().chain(soo).collect()
            },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::{RoutingTable, RoutingTableVpn};

    fn cfg(label: Option<u32>, rd: Option<&str>) -> Config {
        Config {
            routing_tables: vec![
                RoutingTable {
                    name: "red".into(),
                    vpn: RoutingTableVpn {
                        srv6_locator: None,
                        rd: rd.map(Into::into),
                        route_targets_import: vec![],
                        route_targets_export: vec!["65000:1".into(), "junk".into()],
                        bgp_instance: Some("core".into()),
                        label,
                        site_of_origin: Some("65001:77".into()),
                    },
                    ..RoutingTable::default()
                },
                RoutingTable {
                    name: "blue".into(),
                    segment_routing: nos_proto::schema::TableSegmentRouting {
                        policies: vec![nos_proto::schema::SrPolicy {
                            binding_sid: Some(1001),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    vpn: RoutingTableVpn {
                        label: Some(1000),
                        ..RoutingTableVpn::default()
                    },
                    ..RoutingTable::default()
                },
            ],
            ..Config::default()
        }
    }

    type R = Result<Option<VrfExport>, ()>;

    #[test]
    fn resolve_uses_the_explicit_label_or_allocates_clear_of_every_explicit_one() {
        let got: R = resolve(
            &cfg(Some(77), Some("65000:1")),
            "red",
            |_| panic!(),
            || panic!(),
        );
        let got = got.unwrap().unwrap();
        assert_eq!(got.label, 77);
        assert_eq!(got.rd, parse_rd("65000:1").unwrap());
        assert_eq!(got.export, vec![parse_rt("65000:1").unwrap()]);
        assert_eq!(got.soo, parse_soo("65001:77"));
        assert_eq!(got.bgp_instance, "core");
        assert_eq!(got.underlay, None, "no such instance in the config");
        let clear = |reserved: &HashSet<u32>| {
            assert_eq!(*reserved, HashSet::from([1000, 1001]));
            Ok(1002)
        };
        let got: R = resolve(&cfg(None, Some("65000:1")), "red", clear, || panic!());
        assert_eq!(got.unwrap().unwrap().label, 1002);
        assert_eq!(
            resolve(&cfg(None, Some("65000:1")), "red", |_| Err(()), || panic!()),
            Err(())
        );
    }

    #[test]
    fn a_srv6_locator_makes_the_label_the_sid_function() {
        let mut c = cfg(None, Some("65000:1"));
        c.routing_tables[0].vpn.srv6_locator = Some("loc1".into());
        c.routing_tables.push(RoutingTable {
            name: "core".into(),
            bgp_instance: Some("core".into()),
            srv6_locators: vec![nos_proto::Srv6Locator {
                name: "loc1".into(),
                prefix: "fc00:0:1::/48".parse().unwrap(),
                block_len: 32,
                node_len: 16,
                ..nos_proto::Srv6Locator::default()
            }],
            ..RoutingTable::default()
        });
        let got: R = resolve(&c, "red", |_| Ok(1000), || panic!());
        let v = got.unwrap().unwrap();
        let s = v.srv6.unwrap();
        assert_eq!(s.sid.to_string(), "fc00:0:1:3e8::");
        assert_eq!((s.block_len, s.node_len, s.function_len), (32, 16, 16));
        let e = RibEntry {
            prefix: "10.1.0.0/24".parse().unwrap(),
            next_hops: vec![("10.1.0.1".parse().unwrap(), None).into()],
            source: RouteSource::Static,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        };
        let routes = HashMap::from([(e.prefix, e)]);
        let out = originated(&routes, &HashMap::new(), &v);
        assert_eq!(out[0].srv6, v.srv6);
        assert_eq!(out[0].labels, vec![3], "implicit null beside the SID");
        // A locator that does not exist withholds the export.
        c.routing_tables[0].vpn.srv6_locator = Some("nope".into());
        let none: R = resolve(&c, "red", |_| Ok(1000), || panic!());
        assert_eq!(none, Ok(None));
        // A uSID locator: the table ID in the local ID block, whatever the label.
        c.routing_tables[0].vpn.srv6_locator = Some("loc1".into());
        c.routing_tables[2].srv6_locators[0].behavior = nos_proto::Srv6LocatorBehavior::Usid;
        let got: R = resolve(&c, "red", |_| Ok(1000), || Ok(101));
        let s = got.unwrap().unwrap().srv6.unwrap();
        assert_eq!(
            (s.sid.to_string().as_str(), s.behavior),
            ("fc00:0:1:e065::", 64)
        );
        let failed: R = resolve(&c, "red", |_| Ok(1000), || Err(()));
        assert_eq!(failed, Err(()));
    }

    #[test]
    fn resolve_is_idle_without_rd_instance_or_table() {
        let none: R = resolve(&cfg(None, None), "red", |_| panic!(), || panic!());
        assert_eq!(none, Ok(None));
        let none: R = resolve(
            &cfg(None, Some("65000:1")),
            "blue",
            |_| panic!(),
            || panic!(),
        );
        assert_eq!(none, Ok(None), "no rd, no bgp instance");
        let none: R = resolve(
            &cfg(None, Some("65000:1")),
            "green",
            |_| panic!(),
            || panic!(),
        );
        assert_eq!(none, Ok(None));
    }

    /// #2072: a CE's route takes its attributes along, and its Site of
    /// Origin replaces the table's.
    #[test]
    fn originated_carries_the_ce_attributes() {
        let v = resolve::<()>(
            &cfg(Some(77), Some("65000:1")),
            "red",
            |_| panic!(),
            || panic!(),
        )
        .unwrap()
        .unwrap();
        let p: IpNet = "10.1.0.0/24".parse().unwrap();
        let entry = |source| RibEntry {
            prefix: p,
            next_hops: vec![("10.1.0.1".parse().unwrap(), None).into()],
            source,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        };
        let of = |source, ext: &[u64]| {
            let attrs = Box::new(VpnAttrs {
                ext_communities: ext.to_vec(),
                ..VpnAttrs::default()
            });
            let best = HashMap::from([(p, entry(source))]);
            let r = originated(&best, &HashMap::from([(p, attrs)]), &v).remove(0);
            (r.attrs.is_some(), r.ext_communities)
        };
        let rt = parse_rt("65000:1").unwrap();
        let table = parse_soo("65001:77").unwrap();
        let ce = parse_soo("65001:5").unwrap();
        assert_eq!(of(RouteSource::Bgp, &[ce]), (true, vec![rt]));
        assert_eq!(of(RouteSource::Bgp, &[7]), (true, vec![rt, table]));
        // The attributes are a losing BGP candidate's.
        assert_eq!(of(RouteSource::Static, &[ce]), (false, vec![rt, table]));
    }

    #[test]
    fn originated_skips_imported_and_evpn_routes() {
        let entry = |p: &str, source| RibEntry {
            prefix: p.parse().unwrap(),
            next_hops: vec![("10.1.0.1".parse().unwrap(), None).into()],
            source,
            backup: None,
            backup_interface_id: None,
            backup_tunnel: false,
            backup_labels: Vec::new(),
            via: Vec::new(),
            colors: std::collections::BTreeMap::new(),
            distance: None,
            tag: None,
            interfaces: std::collections::BTreeMap::new(),
            class: None,
        };
        let best: HashMap<IpNet, RibEntry> = [
            entry("10.1.0.0/24", RouteSource::Connected),
            entry("10.2.0.0/24", RouteSource::Static),
            entry("10.3.0.0/24", RouteSource::Bgp),
            entry("10.4.0.0/24", RouteSource::Ospf),
            entry("10.5.0.0/24", RouteSource::Vpn),
            entry("10.6.0.0/24", RouteSource::Evpn),
        ]
        .into_iter()
        .map(|e| (e.prefix, e))
        .collect();
        let vrf = VrfExport {
            srv6: None,
            rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 1],
            export: vec![7],
            soo: parse_soo("65001:77"),
            bgp_instance: "core".into(),
            underlay: None,
            label: 1000,
        };
        let mut out = originated(&best, &HashMap::new(), &vrf);
        out.sort_by_key(|r| r.prefix);
        let prefixes: Vec<String> = out.iter().map(|r| r.prefix.to_string()).collect();
        assert_eq!(
            prefixes,
            ["10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24", "10.4.0.0/24"]
        );
        assert!(out.iter().all(|r| r.rd == vrf.rd
            && r.labels == [1000]
            && r.ext_communities == [7, parse_soo("65001:77").unwrap()]));
        let plain = VrfExport { soo: None, ..vrf };
        assert!(originated(&best, &HashMap::new(), &plain)
            .iter()
            .all(|r| r.ext_communities == [7]));
    }
}
