//! EVPN OISM (RFC 9625, #1834): the pure decisions `nos-fdbd` makes for a
//! domain of an OISM IP-VRF. Every PE routes tenant multicast between its
//! own domains (`nos-mrouted`); between PEs it travels on the Supplementary
//! Broadcast Domain (SBD). This module says:
//! - which Multicast Flags bits our Type-3 carries (`imet_flags`);
//! - which SMET routes the domain originates: the SBD one SBD-SMET per
//!   tenant flow wanted anywhere in the table, the other domains none
//!   (RFC 9625 section 3.3 cases 1 and 2; `tenant_groups`);
//! - what the SBD tells `nos-mrouted` (the remote SBD-SMET interest) and
//!   whether this PE is the domain's PEG DR / IPMG-DF (`OismOut`).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use nos_proto::evpn_id::imet_flags as bits;
use nos_proto::evpn_id::mcast_flags::{valid_for, IE, V1, V2, V3};
use nos_proto::evpn_id::oism_flags;
use nos_proto::mroute::{FilterMode, InterestEntry, MembershipEntry, SgInterestEntry};
use nos_proto::{EvpnKey, EvpnRoute};

use crate::df;
use crate::driver::{is_link_local_group, Group};

/// A domain's OISM settings, resolved from its routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct OismReady {
    /// The routing table (IP-VRF).
    pub table: String,
    /// This domain is the table's SBD.
    pub sbd: bool,
    /// `oism ipmg` on the table.
    pub ipmg: bool,
    /// `oism peg` on the table.
    pub peg: bool,
    /// The domain's SVI runs PIM: its DR is PIM's, never the PEG DR
    /// (RFC 9625 section 7).
    pub pim: bool,
    /// `oism-pmsi-vni`: the label of our S-PMSI A-D `(C-*,C-*)`.
    pub pmsi_vni: Option<u32>,
    /// The SBD's `oism-pmsi-vni`: the IPMG-DF relays into `vx<it>`.
    pub sbd_pmsi_vni: Option<u32>,
    /// `tenant-router-case` (RFC 9625 section 3.3).
    pub case: nos_proto::schema::multicast::OismTenantRouterCase,
    /// This domain is the table's `gateway-bd` (section 6.2).
    pub gateway: bool,
}

impl OismReady {
    /// The OISM bits of our Type-3 (RFC 9625 section 8.1): OISM always, SBD
    /// on the SBD's, IPMG and PEG when the table acts as one.
    #[must_use]
    pub fn imet_flags(&self) -> u16 {
        let mut f = bits::OISM;
        if self.sbd {
            f |= bits::SBD;
        }
        if self.ipmg {
            f |= bits::IPMG;
        }
        if self.peg {
            f |= bits::PEG;
        }
        f
    }

    /// The SBD-IMET carries the RFC 8584 DF Election community: the IPMG-DF
    /// and PEG DR elections run over it (modulo, no AC-DF).
    #[must_use]
    pub fn df_election(&self) -> bool {
        self.sbd && (self.ipmg || self.peg)
    }
}

/// What a domain hands `nos-mrouted`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OismOut {
    /// The routing table (`None`: not OISM, nothing to send).
    pub table: Option<String>,
    /// Remote interest to route out of this domain's SVI: on the SBD the
    /// other PEs' SBD-SMETs; on a domain whose IPMG-DF we are, the non-OISM
    /// PEs' SMETs (RFC 9625 section 5.2.2).
    pub interest: Vec<InterestEntry>,
    /// PEG DR of this domain (`None`: no PEG election here).
    pub gateway_dr: Option<bool>,
    /// IPMG-DF of this domain (`None`: no IPMG election here).
    pub ipmg_df: Option<bool>,
    /// The SBD's bridge, on the SBD only: it subscribes to the table's
    /// membership for its SBD-SMETs (and to the PEG `(S,G)`s with `peg`).
    pub sbd_bridge: Option<String>,
    /// `oism peg` on the table.
    pub peg: bool,
    /// IPMG non-DF: the non-OISM PEs whose SMETs get no VXLAN MDB entry.
    pub suppress: BTreeSet<IpAddr>,
    /// IPMG-DF: the non-OISM PEs whose multicast the layer-2 relay mirrors
    /// into the SBD's second device (RFC 9625 section 5.2.1).
    pub relay_peers: Vec<IpAddr>,
    /// IPMG: the hosts behind non-OISM PEs (their Type-2 MAC+IP), never
    /// routed into the SBD by any PE (`PushRelaySources`).
    pub relay_sources: Vec<IpAddr>,
}

/// The tenant flows the SBD originates SBD-SMETs for: every membership of
/// another link of the table (`mrouted`'s `SubscribeMembership`; link-local
/// groups and the SBD's own SVI excluded), and the flows a PEG's PIM
/// neighbours joined, `(S,G)` or `(*,G)` (`SubscribeSgInterest`).
#[must_use]
pub fn tenant_groups(
    table: &str,
    sbd_bridge: &str,
    members: &[MembershipEntry],
    sg: &[SgInterestEntry],
) -> BTreeSet<Group> {
    let star = |g: IpAddr| Group {
        source: None,
        group: g,
        flags: if g.is_ipv6() {
            V1 | V2 | IE
        } else {
            V2 | V3 | IE
        },
    };
    let one = |s: IpAddr, g: IpAddr| Group {
        source: Some(s),
        group: g,
        flags: if g.is_ipv6() { V2 } else { V3 },
    };
    let mut out = BTreeSet::new();
    for m in members
        .iter()
        .filter(|m| m.table == table && m.interface != sbd_bridge && !is_link_local_group(m.group))
    {
        match m.mode {
            FilterMode::Exclude => {
                out.insert(star(m.group));
            }
            FilterMode::Include => out.extend(m.sources.iter().map(|s| one(*s, m.group))),
        }
    }
    out.extend(
        sg.iter()
            .filter(|e| e.table == table)
            .map(|e| e.source.map_or_else(|| star(e.group), |s| one(s, e.group))),
    );
    out
}

/// The `(*,*)` flows of both families (RFC 9625 §4.1): the unspecified group.
#[must_use]
pub fn wildcard_groups() -> [Group; 2] {
    [
        Group {
            source: None,
            group: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            flags: V2 | V3 | IE,
        },
        Group {
            source: None,
            group: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            flags: V1 | V2 | IE,
        },
    ]
}

/// The SMETs a domain originates (`local` its bridge's own memberships):
/// the SBD its table's tenant flows; another domain nothing in cases 1 and
/// 2, its own groups in case 3 (single-bd: its tenant router may need them);
/// and a `(*,*)` on the gateway domain (section 6.2) or where this PE is the
/// PEG DR (section 6.1.4). `None`: not OISM, the RFC 9251 rules apply.
#[must_use]
pub fn smet_groups(
    o: Option<&OismReady>,
    gateway_dr: Option<bool>,
    local: &BTreeSet<Group>,
    tenant: &BTreeSet<Group>,
) -> Option<BTreeSet<Group>> {
    let o = o?;
    if o.sbd {
        return Some(tenant.clone());
    }
    let mut v = if o.case == nos_proto::schema::multicast::OismTenantRouterCase::SingleBd {
        local.clone()
    } else {
        BTreeSet::new()
    };
    if o.gateway || gateway_dr == Some(true) {
        v.extend(wildcard_groups());
    }
    Some(v)
}

/// A received route is for this domain: one of our import RTs.
fn ours(rt_import: &[u64], route: &EvpnRoute) -> bool {
    route.ext_communities.iter().any(|c| rt_import.contains(c))
}

/// The OISM bits of every other PE's Type-3 for this domain, by origin.
fn peers(
    vtep: IpAddr,
    vni: u32,
    rt_import: &[u64],
    received: &HashMap<EvpnKey, EvpnRoute>,
) -> HashMap<IpAddr, u16> {
    received
        .values()
        .filter_map(|r| match &r.key {
            EvpnKey::Imet { origin, .. }
                if *origin != vtep && r.vni == vni && ours(rt_import, r) =>
            {
                Some((*origin, oism_flags(&r.ext_communities)))
            }
            _ => None,
        })
        .collect()
}

/// Whether we win the RFC 8584 (modulo) election among the PEs of this
/// domain whose Type-3 carries `flag` (we stand, so we carry it too).
fn elected(vtep: IpAddr, vni: u32, flag: u16, peers: &HashMap<IpAddr, u16>) -> bool {
    let others: BTreeSet<IpAddr> = peers
        .iter()
        .filter(|(_, f)| *f & flag != 0)
        .map(|(o, _)| *o)
        .collect();
    df::elect(vtep, &others, vni) == vtep
}

/// What this domain tells `nos-mrouted` now (pure).
#[must_use]
pub(crate) fn out(
    o: Option<&OismReady>,
    vtep: IpAddr,
    vni: u32,
    bridge: &str,
    rt_import: &[u64],
    received: &HashMap<EvpnKey, EvpnRoute>,
) -> OismOut {
    let Some(o) = o else {
        return OismOut::default();
    };
    let peers = peers(vtep, vni, rt_import, received);
    let ipmg_df = (o.ipmg && !o.sbd).then(|| elected(vtep, vni, bits::IPMG, &peers));
    // RFC 9625 section 6.1.4: a domain with PIM on its SVI uses PIM's DR.
    let gateway_dr = (o.peg && !o.sbd && !o.pim).then(|| elected(vtep, vni, bits::PEG, &peers));
    // The SBD: every other PE's SBD-SMET. An IPMG-DF domain: the SMETs of
    // the PEs whose Type-3 has no OISM bit (non-OISM PEs, section 5.2.2).
    let wanted = |origin: &IpAddr| {
        if o.sbd {
            true
        } else {
            ipmg_df == Some(true) && peers.get(origin).is_some_and(|f| f & bits::OISM == 0)
        }
    };
    let mut interest: Vec<InterestEntry> = (o.gateway)
        .then(|| {
            // Section 6.2: the gateway domain's ACs want every flow.
            wildcard_groups().map(|g| InterestEntry {
                source: None,
                group: g.group,
            })
        })
        .into_iter()
        .flatten()
        .chain(received.values().filter_map(|r| match &r.key {
            EvpnKey::SelectiveMulticast {
                source,
                group,
                origin,
                ..
            } if *origin != vtep
                && ours(rt_import, r)
                && wanted(origin)
                && r.mcast.is_some_and(|m| valid_for(group.is_ipv6(), m.flags)) =>
            {
                Some(InterestEntry {
                    source: *source,
                    group: *group,
                })
            }
            _ => None,
        }))
        .collect();
    interest.sort();
    interest.dedup();
    // RFC 9625 section 5.2.1: the PEs of this domain without the OISM bit.
    let non_oism: BTreeSet<IpAddr> = peers
        .iter()
        .filter(|(_, f)| **f & bits::OISM == 0)
        .map(|(o, _)| *o)
        .collect();
    let ipmg = o.ipmg && !o.sbd;
    let mut relay_sources: Vec<IpAddr> = if ipmg {
        received
            .values()
            .filter_map(|r| match &r.key {
                EvpnKey::MacIp { ip, .. }
                    if r.vni == vni
                        && non_oism.contains(&r.next_hop)
                        && ours(rt_import, r)
                        && crate::driver::is_advertisable_ip(*ip) =>
                {
                    Some(*ip)
                }
                _ => None,
            })
            .collect()
    } else {
        Vec::new()
    };
    relay_sources.sort();
    relay_sources.dedup();
    OismOut {
        suppress: if ipmg_df == Some(false) {
            non_oism.clone()
        } else {
            BTreeSet::new()
        },
        relay_peers: if ipmg_df == Some(true) {
            non_oism.into_iter().collect()
        } else {
            Vec::new()
        },
        relay_sources,
        table: Some(o.table.clone()),
        interest,
        gateway_dr,
        ipmg_df,
        sbd_bridge: o.sbd.then(|| bridge.to_string()),
        peg: o.peg,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::evpn_id::multicast_flags_bits_ext;
    use nos_proto::McastAttrs;

    const RT: u64 = 0x0002_fde8_0000_2774;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn oism(sbd: bool) -> OismReady {
        OismReady {
            table: "t1".into(),
            sbd,
            ipmg: false,
            peg: false,
            pim: false,
            pmsi_vni: None,
            sbd_pmsi_vni: None,
            case: nos_proto::schema::multicast::OismTenantRouterCase::NoRouter,
            gateway: false,
        }
    }

    #[test]
    fn smet_groups_follow_role_case_gateway_and_peg_dr() {
        let local: BTreeSet<Group> = [Group {
            source: None,
            group: "239.1.1.1".parse().unwrap(),
            flags: V2,
        }]
        .into();
        let tenant: BTreeSet<Group> = [Group {
            source: None,
            group: "239.2.2.2".parse().unwrap(),
            flags: V2,
        }]
        .into();
        assert_eq!(smet_groups(None, None, &local, &tenant), None);
        assert_eq!(
            smet_groups(Some(&oism(true)), None, &local, &tenant),
            Some(tenant.clone())
        );
        assert_eq!(
            smet_groups(Some(&oism(false)), Some(false), &local, &tenant),
            Some(BTreeSet::new())
        );
        let single = OismReady {
            case: nos_proto::schema::multicast::OismTenantRouterCase::SingleBd,
            ..oism(false)
        };
        assert_eq!(
            smet_groups(Some(&single), None, &local, &tenant),
            Some(local.clone())
        );
        let peg = smet_groups(Some(&oism(false)), Some(true), &local, &tenant).unwrap();
        assert_eq!(peg, wildcard_groups().into_iter().collect());
        let gw = OismReady {
            gateway: true,
            ..oism(false)
        };
        assert_eq!(
            smet_groups(Some(&gw), None, &local, &tenant).unwrap().len(),
            2
        );
        // The gateway domain wants every flow routed into it.
        let o = out(
            Some(&gw),
            "192.0.2.1".parse().unwrap(),
            100,
            "br9",
            &[RT],
            &HashMap::new(),
        );
        assert_eq!(o.interest.len(), 2);
        assert!(o.interest.iter().all(|e| e.group.is_unspecified()));
    }

    fn imet(origin: &str, flags: u16) -> EvpnRoute {
        EvpnRoute {
            key: EvpnKey::Imet {
                rd: [0; 8],
                origin: a(origin),
                tag: 0,
            },
            vni: 100,
            next_hop: a(origin),
            ext_communities: vec![RT, multicast_flags_bits_ext(flags | 1)],
            esi: [0; 10],
            l3_vni: None,
            mcast: None,
            flood_vtep: Some(a(origin)),
        }
    }

    fn smet(origin: &str, source: Option<&str>, group: &str) -> EvpnRoute {
        EvpnRoute {
            key: EvpnKey::SelectiveMulticast {
                rd: [0; 8],
                tag: 0,
                source: source.map(a),
                group: a(group),
                origin: a(origin),
            },
            vni: 0,
            next_hop: a(origin),
            ext_communities: vec![RT],
            esi: [0; 10],
            l3_vni: None,
            mcast: Some(McastAttrs {
                flags: V2 | V3,
                max_resp_time: 0,
            }),
            flood_vtep: None,
        }
    }

    fn recv(v: Vec<EvpnRoute>) -> HashMap<EvpnKey, EvpnRoute> {
        v.into_iter().map(|r| (r.key.clone(), r)).collect()
    }

    #[test]
    fn imet_bits_follow_the_role() {
        assert_eq!(oism(false).imet_flags(), bits::OISM);
        let all = OismReady {
            ipmg: true,
            peg: true,
            ..oism(true)
        };
        assert_eq!(
            all.imet_flags(),
            bits::OISM | bits::SBD | bits::IPMG | bits::PEG
        );
        assert!(all.df_election() && !oism(true).df_election());
        assert!(!OismReady {
            ipmg: true,
            ..oism(false)
        }
        .df_election());
    }

    #[test]
    fn tenant_groups_merge_the_table_minus_the_sbd_and_link_local() {
        let m = |table: &str, intf: &str, group: &str, mode, sources: &[&str]| MembershipEntry {
            table: table.into(),
            interface: intf.into(),
            group: a(group),
            mode,
            sources: sources.iter().map(|s| a(s)).collect(),
            version: 3,
            last_reporter: a("10.0.0.9"),
            expires_secs: 0,
        };
        let members = vec![
            m("t1", "br1", "239.1.1.1", FilterMode::Exclude, &[]),
            m("t1", "br2", "232.1.1.1", FilterMode::Include, &["10.1.0.9"]),
            m("t1", "br2", "ff0e::1", FilterMode::Exclude, &[]),
            m("t1", "brsbd", "239.9.9.9", FilterMode::Exclude, &[]),
            m("t1", "br1", "224.0.0.251", FilterMode::Exclude, &[]),
            m("t2", "br5", "239.5.5.5", FilterMode::Exclude, &[]),
        ];
        let sg = vec![
            SgInterestEntry {
                table: "t1".into(),
                source: Some(a("2001:db8::9")),
                group: a("ff3e::1"),
            },
            SgInterestEntry {
                table: "t1".into(),
                source: None,
                group: a("238.1.1.1"),
            },
            // The same flow as a local membership: one entry.
            SgInterestEntry {
                table: "t1".into(),
                source: None,
                group: a("239.1.1.1"),
            },
            SgInterestEntry {
                table: "t1".into(),
                source: None,
                group: a("ff3e::2"),
            },
            SgInterestEntry {
                table: "t2".into(),
                source: Some(a("10.9.0.1")),
                group: a("232.9.9.9"),
            },
        ];
        let got = tenant_groups("t1", "brsbd", &members, &sg);
        let want: BTreeSet<Group> = [
            (None, "239.1.1.1", V2 | V3 | IE),
            (Some("10.1.0.9"), "232.1.1.1", V3),
            (None, "ff0e::1", V1 | V2 | IE),
            (Some("2001:db8::9"), "ff3e::1", V2),
            (None, "238.1.1.1", V2 | V3 | IE),
            (None, "ff3e::2", V1 | V2 | IE),
        ]
        .into_iter()
        .map(|(s, g, flags)| Group {
            source: s.map(a),
            group: a(g),
            flags,
        })
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn the_sbd_reports_every_other_pes_smet() {
        let vtep = a("192.0.2.1");
        let mut own = smet("192.0.2.1", None, "239.1.1.1");
        own.key = EvpnKey::SelectiveMulticast {
            rd: [0; 8],
            tag: 0,
            source: None,
            group: a("239.7.7.7"),
            origin: vtep,
        };
        let mut foreign = smet("192.0.2.3", None, "239.8.8.8");
        foreign.ext_communities = vec![0x0002_fde8_0000_0001];
        let mut bad = smet("192.0.2.4", None, "239.6.6.6");
        bad.mcast = Some(McastAttrs {
            flags: 0,
            max_resp_time: 0,
        });
        let received = recv(vec![
            smet("192.0.2.2", None, "239.1.1.1"),
            smet("192.0.2.5", None, "239.1.1.1"),
            smet("192.0.2.2", Some("10.1.0.9"), "232.1.1.1"),
            own,
            foreign,
            bad,
        ]);
        let got = out(Some(&oism(true)), vtep, 100, "br9", &[RT], &received);
        assert_eq!(got.table.as_deref(), Some("t1"));
        assert_eq!((got.sbd_bridge.as_deref(), got.peg), (Some("br9"), false));
        assert_eq!(
            got.interest,
            vec![
                InterestEntry {
                    source: None,
                    group: a("239.1.1.1")
                },
                InterestEntry {
                    source: Some(a("10.1.0.9")),
                    group: a("232.1.1.1")
                },
            ]
        );
        assert_eq!((got.gateway_dr, got.ipmg_df), (None, None));
        // A plain (non-IPMG) domain reports nothing; no OISM, nothing at all.
        assert_eq!(
            out(Some(&oism(false)), vtep, 100, "br9", &[RT], &received).interest,
            vec![]
        );
        assert_eq!(
            out(None, vtep, 100, "br9", &[RT], &received),
            OismOut::default()
        );
    }

    #[test]
    fn peg_dr_and_ipmg_df_elections() {
        let vtep = a("192.0.2.2");
        let o = OismReady {
            ipmg: true,
            peg: true,
            ..oism(false)
        };
        // Alone: we win both.
        let got = out(Some(&o), vtep, 100, "br9", &[RT], &HashMap::new());
        assert_eq!((got.gateway_dr, got.ipmg_df), (Some(true), Some(true)));
        // Modulo over {.1, .2} with VNI 100: index 0, the lowest, wins.
        let received = recv(vec![
            imet("192.0.2.1", bits::OISM | bits::PEG | bits::IPMG),
            imet("192.0.2.3", 0),
            smet("192.0.2.3", None, "239.1.1.1"),
            smet("192.0.2.1", None, "239.2.2.2"),
        ]);
        let got = out(Some(&o), vtep, 100, "br9", &[RT], &received);
        assert_eq!((got.gateway_dr, got.ipmg_df), (Some(false), Some(false)));
        assert_eq!(got.interest, vec![]);
        // Non-DF: .3 (no OISM bit) is suppressed, nothing relayed; its host
        // is a relayed source either way.
        assert_eq!(got.suppress, BTreeSet::from([a("192.0.2.3")]));
        assert_eq!(got.relay_peers, Vec::<IpAddr>::new());
        let mut host = recv(vec![]);
        for (origin, ip) in [("192.0.2.3", "10.1.0.9"), ("192.0.2.1", "10.1.0.8")] {
            let k = EvpnKey::MacIp {
                rd: [0; 8],
                tag: 0,
                mac: [0, 1, 2, 3, 4, 5],
                ip: a(ip),
            };
            host.insert(
                k.clone(),
                EvpnRoute {
                    key: k,
                    vni: 100,
                    ..smet(origin, None, "239.1.1.1")
                },
            );
        }
        host.extend(received.clone());
        let got = out(Some(&o), vtep, 100, "br9", &[RT], &host);
        assert_eq!(got.relay_sources, vec![a("10.1.0.9")]);
        // VNI 101 makes .2 the DF: it routes the non-OISM PE's (.3) SMET,
        // never the OISM one (.1).
        let got = out(Some(&o), vtep, 101, "br9", &[RT], &{
            let mut r = received.clone();
            for v in r.values_mut() {
                if matches!(v.key, EvpnKey::Imet { .. }) {
                    v.vni = 101;
                }
            }
            r
        });
        assert_eq!((got.gateway_dr, got.ipmg_df), (Some(true), Some(true)));
        assert_eq!(
            (got.suppress.len(), got.relay_peers.clone()),
            (0, vec![a("192.0.2.3")])
        );
        assert_eq!(
            got.interest,
            vec![InterestEntry {
                source: None,
                group: a("239.1.1.1")
            }]
        );
        // PIM on the SVI: no PEG election (section 7).
        let pim = OismReady { pim: true, ..o };
        assert_eq!(
            out(Some(&pim), vtep, 100, "br9", &[RT], &received).gateway_dr,
            None
        );
    }
}
