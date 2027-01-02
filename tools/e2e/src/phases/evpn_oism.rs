//! EVPN OISM (RFC 9625, #1834): routed multicast between the EVPN domains of
//! an IP-VRF, with the Supplementary Broadcast Domain (SBD) between PEs.
//!
//! Layout of `evpn-oism`: router-a and router-b peer `l2vpn-evpn` over the
//! underlay; both have the IP-VRF `tenant` (L3 VNI 5000, multicast routing,
//! `oism enabled`) and the SBD (`sbd`, VNI 10299). router-a has `bd-a` (the
//! source's domain, host `e2e-oism-src` on its `eth1`) and `bd-c` (a local
//! listener, `e2e-oism-c` on `eth2`); router-b has `bd-b` (a listener,
//! `e2e-oism-b` on `eth1`). No domain but the SBD is stretched, so every
//! routed copy between the PEs crosses the SBD.

use std::time::Duration;

use anyhow::{bail, Context};
use nos_proto::evpn_id::vxlan_name;
use nos_proto::schema::{SwitchingProfile, SwitchingProfileMember, VlanTag};
use nos_proto::{
    BroadcastDomain, Config, Interface, InterfaceAddress, MulticastInterface, SourceAddress,
};
use reqwest::Method;
use serde_json::Value;

use super::multicast::{host, stream};
use crate::consts::{
    ASN_B, ASN_C, HOST_IMAGE, IP_A, IP_B, IP_C, L3_RD_A, L3_RD_B, L3_RT, L3_TABLE, L3_VNI,
    NETNS_HELPER_IMAGE, PYTHON_HELPER_IMAGE,
};
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, Id, Router, A, B, C};
use crate::world::World;

const NET_HOSTS: &str = "nos-verify-net-oism";
/// The hosts' end of their veth to the router.
const HL: &str = "h1";
const SRC: &str = "e2e-oism-src";
const RCV_C: &str = "e2e-oism-c";
const RCV_B: &str = "e2e-oism-b";
const SBD_VNI: u32 = 10299;
const SOURCE: &str = "10.201.0.9";
const SOURCE6: &str = "fd20:1::9";
/// Wanted by the listener behind router-b (bd-b).
const G_REMOTE: &str = "239.201.1.1";
/// Wanted by the listener behind router-a (bd-c) only.
const G_LOCAL: &str = "239.201.1.2";
/// Wanted by a listener on a plain routed link (no broadcast domain): of
/// router-b, then of router-a.
const G_PLAIN_B: &str = "239.201.1.4";
const G_PLAIN_A: &str = "239.201.1.5";
/// The host on both plain links: `HL` to router-b's `eth2`, `HL2` to
/// router-a's `eth3`.
const RCV_P: &str = "e2e-oism-p";
const HL2: &str = "h2";
/// Wanted by nobody.
const G_NONE: &str = "239.201.1.3";
/// An IPv6 SSM group the listener behind router-b joins for `SOURCE6`.
const G6: &str = "ff3e::201:1";

/// `name` (VNI `vni`, `rd`) in `tenant` with SVI `addrs`, snooping and the
/// IGMP/MLD router side on its SVI; `sbd` makes it the SBD.
fn domain(name: &str, vni: u32, rd: &str, addrs: &[&str], sbd: bool) -> BroadcastDomain {
    let rt = format!("65000:{vni}");
    BroadcastDomain {
        name: name.into(),
        addresses: addrs
            .iter()
            .map(|a| InterfaceAddress {
                address: a.parse().expect("constant"),
                label: None,
            })
            .collect(),
        routing_table: Some(L3_TABLE.into()),
        vni: Some(vni),
        rd: Some(rd.into()),
        route_targets_import: vec![rt.clone()],
        route_targets_export: vec![rt],
        vtep_source: Some(SourceAddress::Interface {
            interface: "eth0".into(),
            label: None,
        }),
        mac_redistribute: Some("r1".into()),
        igmp_snooping: true,
        mld_snooping: true,
        // IGMPv3/MLDv2 snooping: an `(S,G)` MDB entry is only a forwarding
        // entry then (in v2/v1 mode the group is held but has no port).
        igmp_version: Some(3),
        mld_version: Some(2),
        multicast: MulticastInterface {
            igmp: true,
            mld: true,
            ..MulticastInterface::default()
        },
        oism_sbd: sbd,
        ..BroadcastDomain::default()
    }
}

/// `link` an untagged port of `dom` (its own switching profile).
pub(super) fn port(c: &mut Config, link: &str, dom: &str) {
    let sp = format!("sp-{dom}");
    c.switching_profiles.retain(|p| p.name != sp);
    c.switching_profiles.push(SwitchingProfile {
        name: sp.clone(),
        members: vec![SwitchingProfileMember {
            broadcast_domain: dom.into(),
            tag: VlanTag::Untagged,
            ..SwitchingProfileMember::default()
        }],
        ..SwitchingProfile::default()
    });
    c.interfaces.retain(|i| i.name != link);
    c.interfaces.push(Interface {
        name: link.into(),
        switching_profile: Some(sp),
        ..Interface::default()
    });
}

/// `link` (tag 0) a routed link of `tenant` with `address` and `m`, in no
/// broadcast domain.
fn routed_link(c: &mut Config, link: &str, address: &str, m: MulticastInterface) {
    c.interfaces.retain(|i| i.name != link);
    c.interfaces.push(Interface {
        name: link.into(),
        subinterfaces: vec![nos_proto::Subinterface {
            tag: 0,
            addresses: vec![InterfaceAddress {
                address: address.parse().expect("constant"),
                label: None,
            }],
            routing_table: Some(L3_TABLE.into()),
            multicast: m,
            ..nos_proto::Subinterface::default()
        }],
        ..Interface::default()
    });
}

/// The IP-VRF with its L3 VNI, on the base EVPN peering.
fn pe_flags(id: Id, rd: &str) -> Vec<String> {
    let mut f = id.base_flags();
    f.extend(strings(&[
        "--peer-group",
        "pg-evpn",
        "--evpn",
        "--l3vni-table",
        L3_TABLE,
        "--l3vni",
        &L3_VNI.to_string(),
        "--l3vni-rd",
        rd,
        "--l3vni-rt",
        L3_RT,
        "--l3vni-vtep-source-interface",
        "eth0",
    ]));
    f
}

/// OISM on `r`: multicast routing and OISM in `tenant`, the SBD and
/// `domains` with their `ports` (link, domain).
async fn oism(
    r: &Router,
    sbd_addrs: [&'static str; 2],
    rd_base: u32,
    domains: Vec<BroadcastDomain>,
    ports: &[(&str, &str)],
) -> anyhow::Result<()> {
    let ports: Vec<(String, String)> = ports
        .iter()
        .map(|(l, d)| ((*l).to_string(), (*d).to_string()))
        .collect();
    r.edit(move |c| {
        let t = c
            .routing_tables
            .iter_mut()
            .find(|t| t.name == L3_TABLE)
            .context("no tenant table")?;
        t.multicast_routing.enabled = true;
        t.multicast_routing.oism.enabled = true;
        let sbd = domain(
            "sbd",
            SBD_VNI,
            &format!("{rd_base}:{SBD_VNI}"),
            &sbd_addrs,
            true,
        );
        for d in std::iter::once(sbd).chain(domains) {
            c.broadcast_domains.retain(|x| x.name != d.name);
            c.broadcast_domains.push(d);
        }
        for (l, d) in &ports {
            port(c, l, d);
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// Sends the report `args` from `host_name` (every 3 s, as a host repeats
/// unsolicited reports) until `r`'s membership lists `group`: a bridge port
/// just added is not forwarding yet.
async fn join(
    w: &World,
    r: &Router,
    host_name: &str,
    args: &[&str],
    group: &str,
) -> anyhow::Result<()> {
    for _ in 0..20 {
        host(w, host_name, args).await?;
        let v = r
            .rest_expect(Method::GET, "/v1/multicast/membership", None, 200)
            .await?;
        let v: Value = serde_json::from_str(&v)?;
        if v.as_array()
            .is_some_and(|x| x.iter().any(|e| e["group"] == group))
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(3)).await; // pace: IGMP report resend rate
    }
    bail!("{}: {group} never in the membership", r.name())
}

/// The flows of an SBD `oism remote interest changed` event.
fn sbd_flows(e: &nos_proto::TelemetryEvent) -> Option<&str> {
    let nos_proto::EventKind::Milestone { name, fields } = &e.kind else {
        return None;
    };
    let f = |k: &str| fields.iter().find(|(fk, _)| fk == k).map(|(_, v)| &**v);
    (name == "oism-remote-interest-changed" && f("domain") == Some("sbd")).then(|| f("flows"))?
}

/// `oism-remote-interest-changed` of `domain` with exactly these `flows` (`""`: none left).
fn interest(e: &nos_proto::TelemetryEvent, domain: &str, flows: &str) -> bool {
    let nos_proto::EventKind::Milestone { name, fields } = &e.kind else {
        return false;
    };
    let f = |k: &str, v: &str| fields.iter().any(|(fk, fv)| fk == k && fv == v);
    name == "oism-remote-interest-changed"
        && f("table", L3_TABLE)
        && f("domain", domain)
        && f("flows", flows)
}

/// The entries of `GET /v1/mroute` for `group`.
fn entries<'a>(v: &'a Value, group: &str) -> Vec<&'a Value> {
    v.as_array()
        .map_or_default(|a| a.iter().filter(|e| e["group"] == group).collect())
}

/// `evpn-oism` (#1834): see the module doc. Proves the OISM bits on both
/// PEs' Type-3s, the SBD-SMET for a remote listener, routed delivery across
/// the SBD (TTL minus 2: routed by the ingress PE into the SBD and by the
/// egress PE out of it), local routing with no copy to the other PE, no copy
/// to a PE without a listener, the leave, and one IPv6 SSM group (over the
/// IPv4 underlay: router-b's RPF is the IPv6 Type-5 via the IPv4-mapped VTEP).
/// Needs Linux >= 6.5 (VXLAN MDB) on the host kernel, like `evpn-mcast`.
// start-ok: fresh lab: the roles, relay set, interest and flood entries are first events of this phase
pub async fn evpn_oism(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![
        (A, Some(pe_flags(A, L3_RD_A)), &[]),
        (B, Some(pe_flags(B, L3_RD_B)), &[]),
    ])
    .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for router in ["router-a", "router-b"] {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                router,
                &[
                    "sh",
                    "-c",
                    "echo 1 > /proc/sys/net/ipv4/udp_l3mdev_accept; \
                     echo 1 > /proc/sys/net/ipv4/ip_forward",
                ],
            )
            .await?;
    }
    log("hosts: the source and a listener behind router-a, a listener behind router-b");
    // Veth pairs, not docker networks: a docker bridge snoops MLD and stops
    // flooding an unregistered IPv6 group to the router.
    if !w.dock.network_exists(NET_HOSTS).await {
        w.dock.network_create(NET_HOSTS, &[], false).await?;
    }
    for (router, link, host_name) in [
        ("router-a", "eth1", SRC),
        ("router-a", "eth2", RCV_C),
        ("router-b", "eth1", RCV_B),
        ("router-b", "eth2", RCV_P),
    ] {
        w.dock.start_host(host_name, HOST_IMAGE, NET_HOSTS).await?;
        w.ensure_veth_to(router, link, host_name, HL).await?;
        w.set_link(host_name, HL, true).await?;
    }
    w.ensure_veth_to("router-a", "eth3", RCV_P, HL2).await?;
    w.set_link(RCV_P, HL2, true).await?;

    oism(
        a,
        ["10.199.0.1/24", "fd99::1/64"],
        65001,
        vec![
            domain(
                "bd-a",
                10201,
                "65001:10201",
                &["10.201.0.1/24", "fd20:1::1/64"],
                false,
            ),
            domain(
                "bd-c",
                10203,
                "65001:10203",
                &["10.203.0.1/24", "fd20:3::1/64"],
                false,
            ),
        ],
        &[("eth1", "bd-a"), ("eth2", "bd-c")],
    )
    .await?;
    oism(
        b,
        ["10.199.0.2/24", "fd99::2/64"],
        65002,
        vec![domain(
            "bd-b",
            10202,
            "65002:10202",
            &["10.202.0.1/24", "fd20:2::1/64"],
            false,
        )],
        &[("eth1", "bd-b")],
    )
    .await?;
    let sbd_vx = vxlan_name(SBD_VNI);
    for r in [a, b] {
        r.wait_ms(
            crate::events::Cursor::START,
            "vxlan-device-ready",
            &[
                ("domain".to_string(), "sbd".to_string()),
                ("vni".to_string(), SBD_VNI.to_string()),
                ("vxlan".to_string(), sbd_vx.clone()),
            ],
            90,
        )
        .await?;
    }

    log("both SBD Type-3s carry the OISM and SBD bits");
    for r in [a, b] {
        // The plain domain's Type-3 (`oism` alone) arrives with the SBD one: wait for both.
        r.wait_state("/v1/bgp/evpn", 90, |v| {
            let s = v.to_string();
            s.contains("mcast-flags:igmp-proxy,mld-proxy,oism,oism-sbd")
                && s.contains("mcast-flags:igmp-proxy,mld-proxy,oism\"")
        })
        .await?;
    }
    let evpn = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !evpn.contains("mcast-flags:igmp-proxy,mld-proxy,oism\"") {
        bail!("router-a's show bgp evpn lacks a plain domain's oism flag: {evpn}");
    }

    log(format!(
        "the listener behind router-b joins {G_REMOTE}: router-b's SBD originates an SBD-SMET"
    ));
    let c_interest = a.events.cursor();
    join(
        w,
        b,
        RCV_B,
        &["igmp3", HL, "10.202.0.9", G_REMOTE],
        G_REMOTE,
    )
    .await?;
    a.wait_state("/v1/bgp/evpn", 60, |v| {
        let s = v.to_string();
        s.contains("\"route_type\":6") && s.contains(G_REMOTE)
    })
    .await?;
    a.events
        .next(c_interest, "SBD interest in the remote group", 30, |e| {
            interest(e, "sbd", &format!("*,{G_REMOTE}"))
        })
        .await?;

    log("a stream from the source on bd-a reaches router-b's listener across the SBD");
    let (got, ttl) = stream(w, (SRC, HL), (RCV_B, HL), SOURCE, G_REMOTE, 100).await?;
    let mroutes = b
        .wait_state("/v1/mroute", 20, |v| {
            entries(v, G_REMOTE).iter().any(|e| {
                e["source"] == SOURCE && e["oifs"].as_array().is_some_and(|o| o.len() == 1)
            })
        })
        .await?;
    log(format!("router-b: mroute {mroutes}"));
    // Routed twice: by router-a into the SBD and by router-b out of it.
    if got < 95 || ttl != 6 {
        bail!("router-b's listener got {got} of 100 packets with ttl {ttl} (want >= 95, ttl 6)");
    }
    let a_mroutes = a.rest_expect(Method::GET, "/v1/mroute", None, 200).await?;
    log(format!("router-a: mroute {a_mroutes}"));

    log(format!(
        "a listener on bd-c behind router-a: {G_LOCAL} is routed locally, router-b gets no copy"
    ));
    join(w, a, RCV_C, &["igmp3", HL, "10.203.0.9", G_LOCAL], G_LOCAL).await?;
    let (mut got, mut ttl) = stream(w, (SRC, HL), (RCV_C, HL), SOURCE, G_LOCAL, 50).await?;
    if got == 0 {
        // The first packets of a new (S,G) wait for the RPF lookup and the mroute install
        // (the IPv6 step below repeats the stream the same way): send the stream once more.
        (got, ttl) = stream(w, (SRC, HL), (RCV_C, HL), SOURCE, G_LOCAL, 50).await?;
    }
    if got < 47 || ttl != 7 {
        bail!("router-a's bd-c listener got {got} of 50 packets with ttl {ttl} (want ttl 7)");
    }
    let (got, _) = stream(w, (SRC, HL), (RCV_B, HL), SOURCE, G_NONE, 30).await?;
    if got != 0 {
        bail!("router-b's listener got {got} packets of a group nobody wants");
    }
    let bm = b.rest_expect(Method::GET, "/v1/mroute", None, 200).await?;
    let bv: Value = serde_json::from_str(&bm)?;
    if !entries(&bv, G_LOCAL).is_empty() || !entries(&bv, G_NONE).is_empty() {
        bail!("router-b saw traffic for a group it does not want: {bm}");
    }

    log("the leave withdraws the SBD-SMET: router-a stops routing into the SBD");
    let c_cleared = a.events.cursor();
    host(w, RCV_B, &["igmp3-leave", HL, "10.202.0.9", G_REMOTE]).await?;
    a.events
        .next(c_cleared, "SBD interest cleared", 60, |e| {
            interest(e, "sbd", "")
        })
        .await?;

    log("listeners on plain routed links of the table (no broadcast domain), one per router");
    for (r, link, addr) in [(a, "eth3", "10.205.0.1/24"), (b, "eth2", "10.204.0.1/24")] {
        r.edit(move |c| {
            let m = MulticastInterface {
                igmp: true,
                ..MulticastInterface::default()
            };
            routed_link(c, link, addr, m);
            Ok(())
        })
        .await?;
    }
    let c_plain = a.events.cursor();
    join(
        w,
        b,
        RCV_P,
        &["igmp3", HL, "10.204.0.9", G_PLAIN_B],
        G_PLAIN_B,
    )
    .await?;
    a.events
        .next(c_plain, "SBD interest from a plain link", 60, |e| {
            interest(e, "sbd", &format!("*,{G_PLAIN_B}"))
        })
        .await?;
    let (got, ttl) = stream(w, (SRC, HL), (RCV_P, HL), SOURCE, G_PLAIN_B, 100).await?;
    if got < 95 || ttl != 6 {
        bail!("router-b's plain-link listener got {got} of 100 with ttl {ttl} (want ttl 6)");
    }
    join(
        w,
        a,
        RCV_P,
        &["igmp3", HL2, "10.205.0.9", G_PLAIN_A],
        G_PLAIN_A,
    )
    .await?;
    let (got, ttl) = stream(w, (SRC, HL), (RCV_P, HL2), SOURCE, G_PLAIN_A, 50).await?;
    if got < 47 || ttl != 7 {
        bail!("router-a's plain-link listener got {got} of 50 with ttl {ttl} (want ttl 7)");
    }
    // router-b, without a listener for it, never saw a packet of the group:
    // its kernel would have raised NOCACHE and listed the flow.
    let bm = b.rest_expect(Method::GET, "/v1/mroute", None, 200).await?;
    if bm.contains(G_PLAIN_A) {
        bail!("router-b saw the group only router-a's plain link wants: {bm}");
    }
    let c_cleared = a.events.cursor();
    host(w, RCV_P, &["igmp3-leave", HL, "10.204.0.9", G_PLAIN_B]).await?;
    a.events
        .next(
            c_cleared,
            "SBD interest of the plain link cleared",
            60,
            |e| interest(e, "sbd", ""),
        )
        .await?;

    log(format!(
        "IPv6: the listener behind router-b joins ({SOURCE6},{G6})"
    ));
    join(w, b, RCV_B, &["mld2", HL, "fe80::b1", G6, SOURCE6], G6).await?;
    let want6 = pat(
        "oism-remote-interest-changed",
        &[
            kv("table", L3_TABLE),
            kv("domain", "sbd"),
            kv("flows", &format!("{SOURCE6},{G6}")),
        ],
    );
    a.wait_pat(crate::events::Cursor::START, &want6, 60).await?;
    // The first packets wait for both RPF lookups: repeat the stream once
    // when it did not get through.
    let mut got = (0, 0);
    for _ in 0..3 {
        got = stream(w, (SRC, HL), (RCV_B, HL), SOURCE6, G6, 50).await?;
        if got.0 >= 45 {
            break;
        }
    }
    if got.0 < 45 || got.1 != 6 {
        bail!(
            "router-b's listener got {} of 50 IPv6 packets with hop limit {}",
            got.0,
            got.1
        );
    }

    for h in [SRC, RCV_C, RCV_B, RCV_P] {
        w.dock.container_remove(h).await;
    }
    w.dock.network_remove(NET_HOSTS).await;
    Ok(())
}

/// `evpn-oism-ipmg`'s second VNI of the SBD (`oism-pmsi-vni`).
const SBD_PMSI_VNI: u32 = 10399;
const NET_IPMG: &str = "nos-verify-net-oism-ipmg";
const IPMG_SRC: &str = "e2e-ipmg-src";
const IPMG_RCV_C: &str = "e2e-ipmg-c";
const IPMG_RCV_B: &str = "e2e-ipmg-b";
const IPMG_RCV_A: &str = "e2e-ipmg-a";
/// The source host on router-c's `bd-s` and the group every listener joins.
const IPMG_SOURCE: &str = "10.211.0.9";
const IPMG_G: &str = "239.211.1.1";
/// `bd-s` (router-a, router-c) and `bd-r` (router-a, router-b, router-c).
/// RFC 8584 modulo over the IPMG routers (router-a 10.50.0.2, router-b
/// 10.50.0.3): VNI 10211 has router-a alone, odd VNI 10213 picks index 1,
/// router-b. Deterministic.
const BD_S_VNI: u32 = 10211;
const BD_R_VNI: u32 = 10213;

/// `me`'s IP-VRF flags with one more EVPN peer-group `pg` toward `peer`.
fn mesh_flags(me: Id, rd: &str, pg: &str, remote_as: u32, peer: &str) -> Vec<String> {
    let mut f = strings(&[
        "--address",
        &format!("{}/24", me.ip),
        "--asn",
        &me.asn.to_string(),
        "--router-id",
        me.rid,
        "--remote-as",
        &remote_as.to_string(),
        "--peer",
        peer,
    ]);
    f.extend(
        pe_flags(me, rd)
            .into_iter()
            .skip(me.base_flags().len())
            .map(|v| if v == "pg-evpn" { pg.to_string() } else { v }),
    );
    f
}

/// A plain (non-OISM) domain of router-c in `tenant`, its hosts advertised
/// as MAC+IP; `snoop` gives it the RFC 9251 proxy (and a bridge querier).
fn plain_domain(name: &str, vni: u32, addr: &str, snoop: bool) -> BroadcastDomain {
    BroadcastDomain {
        igmp_snooping: snoop,
        igmp_version: snoop.then_some(3),
        mld_snooping: false,
        mld_version: None,
        multicast_querier: snoop,
        multicast: MulticastInterface::default(),
        arp_redistribute: Some("r1".into()),
        ..domain(name, vni, &format!("65003:{vni}"), &[addr], false)
    }
}

/// `ipmg` on `r`'s OISM table, the SBD with its second VNI.
async fn ipmg(r: &Router) -> anyhow::Result<()> {
    r.edit(|c| {
        let t = c
            .routing_tables
            .iter_mut()
            .find(|t| t.name == L3_TABLE)
            .context("no tenant table")?;
        t.multicast_routing.oism.ipmg = true;
        if let Some(d) = c.broadcast_domains.iter_mut().find(|d| d.oism_sbd) {
            d.oism_pmsi_vni = Some(SBD_PMSI_VNI);
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// `evpn-oism-ipmg` (#1834, RFC 9625 section 5.2.1): three PEs in a full
/// EVPN mesh, all with the IP-VRF `tenant`. router-a and router-b run OISM
/// with `ipmg`; router-c sets no OISM bit. `bd-s` (router-a, router-c; the
/// source behind router-c, which does not snoop there: it floods), `bd-r`
/// (all three; listeners behind router-a and router-c), `bd-b` (router-b, a
/// listener) and the SBD (router-a, router-b, second VNI 10399).
/// Proves: the IPMG bits and the SBD's S-PMSI A-D with its own label;
/// router-a is bd-s's IPMG-DF and relays router-c's stream into the SBD's
/// second device (router-b's listener gets each packet once, TTL 7: routed by
/// router-b only); router-b is bd-r's IPMG-DF and routes the stream to
/// router-c's listener (once, TTL 7); router-a, the non-DF on bd-r, routes it
/// to its own bd-r listener with no copy to router-c (no VXLAN MDB entry for
/// router-c's SMET); router-a never routes the relayed source into the SBD.
#[allow(
    clippy::many_single_char_names,
    reason = "a, b, c are the routers, w the world"
)]
// start-ok: fresh lab: the roles, relay set, interest and flood entries are first events of this phase
pub async fn evpn_oism_ipmg(w: &mut World) -> anyhow::Result<()> {
    const RD_C: &str = "65003:5000";
    // Each listener gets every packet once, routed once (TTL 7): a second
    // copy (more than N, or TTL 6) would be a duplicate path.
    const N: u32 = 60;
    w.start_many(vec![
        (A, Some(pe_flags(A, L3_RD_A)), &[]),
        (B, Some(pe_flags(B, L3_RD_B)), &[]),
        (C, Some(pe_flags(C, RD_C)), &[]),
    ])
    .await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    a.provision_flags(&mesh_flags(A, L3_RD_A, "pg-c", ASN_C, IP_C.s()))
        .await?;
    b.provision_flags(&mesh_flags(B, L3_RD_B, "pg-c", ASN_C, IP_C.s()))
        .await?;
    c.provision_flags(&mesh_flags(C, RD_C, "pg-b", ASN_B, IP_B.s()))
        .await?;
    for (r, peers) in [
        (a, [IP_B.s(), IP_C.s()]),
        (b, [IP_A.s(), IP_C.s()]),
        (c, [IP_A.s(), IP_B.s()]),
    ] {
        for peer in peers {
            r.wait_peer_up(peer, 90).await?;
        }
    }
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for router in ["router-a", "router-b", "router-c"] {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                router,
                &[
                    "sh",
                    "-c",
                    "echo 1 > /proc/sys/net/ipv4/udp_l3mdev_accept; \
                     echo 1 > /proc/sys/net/ipv4/ip_forward",
                ],
            )
            .await?;
    }
    if !w.dock.network_exists(NET_IPMG).await {
        w.dock.network_create(NET_IPMG, &[], false).await?;
    }
    for (router, link, host_name) in [
        ("router-c", "eth1", IPMG_SRC),
        ("router-c", "eth2", IPMG_RCV_C),
        ("router-b", "eth1", IPMG_RCV_B),
        ("router-a", "eth1", IPMG_RCV_A),
    ] {
        w.dock.start_host(host_name, HOST_IMAGE, NET_IPMG).await?;
        w.ensure_veth_to(router, link, host_name, HL).await?;
        w.set_link(host_name, HL, true).await?;
    }

    log("router-a and router-b: OISM with ipmg; router-c: plain domains");
    oism(
        a,
        ["10.199.0.1/24", "fd99::1/64"],
        65001,
        vec![
            domain("bd-s", BD_S_VNI, "65001:10211", &["10.211.0.1/24"], false),
            domain("bd-r", BD_R_VNI, "65001:10213", &["10.213.0.1/24"], false),
        ],
        &[("eth1", "bd-r")],
    )
    .await?;
    oism(
        b,
        ["10.199.0.2/24", "fd99::2/64"],
        65002,
        vec![
            domain("bd-r", BD_R_VNI, "65002:10213", &["10.213.0.2/24"], false),
            domain("bd-b", 10212, "65002:10212", &["10.212.0.1/24"], false),
        ],
        &[("eth1", "bd-b")],
    )
    .await?;
    ipmg(a).await?;
    ipmg(b).await?;
    c.edit(|cfg| {
        for d in [
            plain_domain("bd-s", BD_S_VNI, "10.211.0.3/24", false),
            plain_domain("bd-r", BD_R_VNI, "10.213.0.3/24", true),
        ] {
            cfg.broadcast_domains.retain(|x| x.name != d.name);
            cfg.broadcast_domains.push(d);
        }
        port(cfg, "eth1", "bd-s");
        port(cfg, "eth2", "bd-r");
        Ok(())
    })
    .await?;
    let pmsi_vx = vxlan_name(SBD_PMSI_VNI);

    log("the SBD Type-3s carry ipmg; the SBD's S-PMSI A-D floods the second device");
    for r in [a, b] {
        r.wait_state("/v1/bgp/evpn", 90, |v| {
            let s = v.to_string();
            s.contains("oism,oism-sbd,ipmg") && s.contains("\"route_type\":10")
        })
        .await?;
    }
    for (r, peer) in [(a, IP_B), (b, IP_A)] {
        r.wait_pat(
            crate::events::Cursor::START,
            pat(
                "oism-pmsi-flood-entry-installed",
                &[
                    kv("domain", "sbd"),
                    kv("vni", &SBD_PMSI_VNI.to_string()),
                    kv("vtep", &peer.to_string()),
                ],
            ),
            60,
        )
        .await?;
    }

    log("IPMG-DF: router-a on bd-s, router-b on bd-r; router-a relays router-c's multicast");
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "oism-roles",
            &[
                kv("domain", "bd-s"),
                kv("peg_dr", "None"),
                kv("ipmg_df", "Some(true)"),
            ],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "oism-roles",
            &[
                kv("domain", "bd-r"),
                kv("peg_dr", "None"),
                kv("ipmg_df", "Some(false)"),
            ],
        ),
        60,
    )
    .await?;
    b.wait_pat(
        crate::events::Cursor::START,
        pat(
            "oism-roles",
            &[
                kv("domain", "bd-r"),
                kv("peg_dr", "None"),
                kv("ipmg_df", "Some(true)"),
            ],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "oism-ipmg-relay-set",
            &[
                kv("domain", "bd-s"),
                kv("peers", &IP_C.to_string()),
                kv("target", &pmsi_vx.clone()),
            ],
        ),
        60,
    )
    .await?;

    log("the source host's ARP makes router-c advertise it: a relayed source");
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            IPMG_SRC,
            &[
                "ip",
                "addr",
                "replace",
                &format!("{IPMG_SOURCE}/24"),
                "dev",
                HL,
            ],
        )
        .await?;
    // The host image has `ping`, the netns helper does not.
    let (code, out) = w
        .dock
        .exec(IPMG_SRC, &["ping", "-c", "3", "-W", "1", "10.211.0.3"])
        .await?;
    if code != 0 {
        bail!("the source host cannot ping router-c's bd-s SVI: {out}");
    }
    a.wait_ms(
        crate::events::Cursor::START,
        "oism-relayed-sources-changed",
        &[
            ("table".to_string(), L3_TABLE.to_string()),
            ("domain".to_string(), "bd-s".to_string()),
            ("sources".to_string(), IPMG_SOURCE.to_string()),
        ],
        90,
    )
    .await?;

    log(format!(
        "listeners join {IPMG_G}: behind router-c (bd-r), router-b (bd-b), router-a (bd-r)"
    ));
    let mut c_smet = false;
    for _ in 0..20 {
        host(w, IPMG_RCV_C, &["igmp3", HL, "10.213.0.9", IPMG_G]).await?;
        let v = b
            .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
            .await?;
        if v.contains("\"route_type\":6") && v.contains(IPMG_G) {
            c_smet = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(3)).await; // pace: IGMP report resend rate
    }
    if !c_smet {
        bail!("router-c's bd-r SMET for {IPMG_G} never reached router-b");
    }
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "oism-ipmg-non-df-suppression-changed",
            &[kv("domain", "bd-r"), kv("pes", &IP_C.to_string())],
        ),
        60,
    )
    .await?;
    b.events
        .next(
            crate::events::Cursor::START,
            "bd-r interest in the group",
            60,
            |e| interest(e, "bd-r", &format!("*,{IPMG_G}")),
        )
        .await?;
    join(
        w,
        b,
        IPMG_RCV_B,
        &["igmp3", HL, "10.212.0.9", IPMG_G],
        IPMG_G,
    )
    .await?;
    join(
        w,
        a,
        IPMG_RCV_A,
        &["igmp3", HL, "10.213.0.8", IPMG_G],
        IPMG_G,
    )
    .await?;
    a.events
        .next(
            crate::events::Cursor::START,
            "SBD interest in the group",
            60,
            |e| interest(e, "sbd", &format!("*,{IPMG_G}")),
        )
        .await?;

    for (rcv, who) in [
        (
            IPMG_RCV_B,
            "router-b's bd-b listener (relay, routed by router-b)",
        ),
        (
            IPMG_RCV_C,
            "router-c's bd-r listener (routed by the bd-r IPMG-DF)",
        ),
        (IPMG_RCV_A, "router-a's bd-r listener (routed locally)"),
    ] {
        let mut got = (0, 0);
        for _ in 0..3 {
            got = stream(w, (IPMG_SRC, HL), (rcv, HL), IPMG_SOURCE, IPMG_G, N).await?;
            if got.0 >= N * 95 / 100 {
                break;
            }
        }
        if got.0 < N * 95 / 100 || got.0 > N || got.1 != 7 {
            bail!(
                "{who}: {} of {N} packets with ttl {} (want >= {}, at most {N}, ttl 7)",
                got.0,
                got.1,
                N * 95 / 100
            );
        }
    }
    // router-a routes the relayed source into its bd-r listener only.
    let am = a.rest_expect(Method::GET, "/v1/mroute", None, 200).await?;
    let av: Value = serde_json::from_str(&am)?;
    if !entries(&av, IPMG_G)
        .iter()
        .all(|e| e["source"] != IPMG_SOURCE || e["oifs"].as_array().is_some_and(|o| o.len() == 1))
    {
        bail!("router-a routes the relayed source into more than its bd-r: {am}");
    }

    for h in [IPMG_SRC, IPMG_RCV_C, IPMG_RCV_B, IPMG_RCV_A] {
        w.dock.container_remove(h).await;
    }
    w.dock.network_remove(NET_IPMG).await;
    Ok(())
}

const NET_PEG: &str = "nos-verify-net-oism-peg";
const PEG_SUBNET: &str = "10.230.0.0/24";
/// router-a's end of the PIM link, and FRR's (also the RP).
const PEG_A: &str = "10.230.0.2";
const PEG_F: &str = "10.230.0.3";
const PEG_SRC_A: &str = "e2e-peg-src-a";
const PEG_SRC_B: &str = "e2e-peg-src-b";
const PEG_RCV_B: &str = "e2e-peg-rcv-b";
/// A source behind router-a's bd-a (ASM, registered to FRR) and behind
/// router-b's bd-b (SSM, joined by FRR).
const PEG_SOURCE_A: &str = "10.201.0.9";
const PEG_SOURCE_B: &str = "10.202.0.9";
/// The source on FRR's `s1`/`s0` veth (an external source).
const PEG_SOURCE_F: &str = "10.231.0.9";
const PEG_G_ASM: &str = "239.230.1.1";
const PEG_G_SSM: &str = "232.230.1.1";
/// A group of the range whose RP is router-a, a router of the tenant domain.
const PEG_G_RP_A: &str = "238.1.1.1";
const PEG_G_RP_A2: &str = "238.1.1.2";
const PEG_G_EXT: &str = "232.231.1.1";

/// FRR as the external PIM router and RP for 239/8: PIM on `eth0` (toward
/// router-a) and on `s0`, a veth whose peer `s1` the harness sends from and
/// counts on; the tenant's subnets via router-a.
fn peg_frr_conf() -> String {
    format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         ip route 10.0.0.0/8 {PEG_A}\n!\n\
         interface eth0\n ip pim\n ip pim hello 5\nexit\n!\n\
         interface s0\n ip pim\n ip igmp\n ip igmp version 3\nexit\n!\n\
         router pim\n rp {PEG_F} 239.0.0.0/8\n rp {PEG_A} 238.0.0.0/8\nexit\n"
    )
}

/// One `vtysh` configuration line on `s0` of router-f.
async fn frr_s0(w: &World, line: &str) -> anyhow::Result<()> {
    let (code, out) = w
        .dock
        .exec(
            "router-f",
            &[
                "vtysh",
                "-c",
                "configure terminal",
                "-c",
                "interface s0",
                "-c",
                line,
            ],
        )
        .await?;
    anyhow::ensure!(code == 0, "FRR `{line}` failed: {out}");
    Ok(())
}

/// `peg` and the RP on `r`'s OISM table; on router-a (`pim_link`) also the
/// PIM link `eth1` in `tenant` and the route to FRR's `s0` subnet.
async fn peg_router(r: &Router, pim_link: bool) -> anyhow::Result<()> {
    r.edit(move |c| {
        if pim_link {
            // PIM only: with IGMP the docker host's own reports on this
            // network (SSDP 239.255.255.250) would become tenant flows.
            let mut m = MulticastInterface::default();
            m.pim.enabled = true;
            m.pim.hello_interval = Some(5);
            m.pim.join_prune_interval = Some(10);
            routed_link(c, "eth1", &format!("{PEG_A}/24"), m);
        }
        let t = c
            .routing_tables
            .iter_mut()
            .find(|t| t.name == L3_TABLE)
            .context("no tenant table")?;
        t.multicast_routing.oism.peg = true;
        t.multicast_routing.rp = vec![nos_proto::StaticRp {
            address: PEG_F.parse()?,
            groups: vec!["239.0.0.0/8".parse()?],
            r#override: false,
        }];
        if !pim_link {
            return Ok(());
        }
        // router-b has no RP for this range: nobody registers its source, so
        // only an SBD-SMET can bring the flow to router-a.
        t.multicast_routing.rp.push(nos_proto::StaticRp {
            address: PEG_A.parse()?,
            groups: vec!["238.0.0.0/8".parse()?],
            r#override: false,
        });
        let name = t
            .static_routing_instance
            .get_or_insert_with(|| "peg-static".into())
            .clone();
        if !c.static_routing_instances.iter().any(|i| i.name == name) {
            c.static_routing_instances
                .push(nos_proto::StaticRoutingInstance {
                    name: name.clone(),
                    ..Default::default()
                });
        }
        let i = c
            .static_routing_instances
            .iter_mut()
            .find(|i| i.name == name)
            .context("no static instance")?;
        i.routes.push(serde_json::from_value(
            serde_json::json!({"subnet": "10.231.0.0/24", "gateway": PEG_F}),
        )?);
        Ok(())
    })
    .await
    .map(drop)
}

/// A PIM-enabled domain SVI (RFC 9625 section 7).
fn pim_domain(name: &str, vni: u32, rd: &str, addr: &str) -> BroadcastDomain {
    let mut d = domain(name, vni, rd, &[addr], false);
    d.multicast.pim.enabled = true;
    d.multicast.pim.hello_interval = Some(5);
    d
}

/// `evpn-oism-peg` (#1834, RFC 9625 sections 6.1.4, 6.2 and 7): router-a
/// and router-b run OISM with `peg`; FRR (`router-f`, `pimd`) is the
/// external PIM router on router-a's `eth1` and the RP of 239/8. Proves:
/// the PIM adjacency router-a/FRR; PIM on a stretched domain's SVIs
/// (section 7) makes router-a and router-b neighbours over it with one DR;
/// an external `(S,G)` join for a source behind router-b becomes router-a's
/// SBD-SMET `(S,G)` and the stream reaches FRR (TTL 5: router-b, router-a,
/// FRR), withdrawn on the leave; router-a, the PEG DR of bd-a, registers
/// bd-a's source to FRR (`pim register-stop received`); an external source
/// behind FRR reaches router-b's listener (TTL 5); `gateway-bd` makes
/// router-a want every flow on bd-a (`(*,*)`).
// start-ok: fresh lab: the roles, relay set, interest and flood entries are first events of this phase
pub async fn evpn_oism_peg(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![
        (A, Some(pe_flags(A, L3_RD_A)), &[]),
        (B, Some(pe_flags(B, L3_RD_B)), &[]),
    ])
    .await?;
    let (a, b) = (w.a()?, w.b()?);
    a.established().await?;
    b.established().await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    // The PIM link first: docker names it eth1, before any veth.
    if !w.dock.network_exists(NET_PEG).await {
        w.dock.network_create(NET_PEG, &[PEG_SUBNET], false).await?;
    }
    w.dock
        .network_connect_ip(NET_PEG, "router-a", PEG_A)
        .await?;
    for router in ["router-a", "router-b"] {
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                router,
                &[
                    "sh",
                    "-c",
                    "echo 1 > /proc/sys/net/ipv4/udp_l3mdev_accept; \
                     echo 1 > /proc/sys/net/ipv4/ip_forward",
                ],
            )
            .await?;
    }
    if !w.dock.network_exists(NET_HOSTS).await {
        w.dock.network_create(NET_HOSTS, &[], false).await?;
    }
    for (router, link, host_name) in [
        ("router-a", "eth2", PEG_SRC_A),
        ("router-b", "eth1", PEG_SRC_B),
        ("router-b", "eth2", PEG_RCV_B),
    ] {
        w.dock.start_host(host_name, HOST_IMAGE, NET_HOSTS).await?;
        w.ensure_veth_to(router, link, host_name, HL).await?;
        w.set_link(host_name, HL, true).await?;
    }
    super::frr::frr_start(
        w,
        "router-f",
        NET_PEG,
        PEG_F,
        &["pimd", "staticd"],
        "ip link add s0 type veth peer name s1 && ip addr add 10.231.0.1/24 dev s0 \
         && ip link set s0 up && ip link set s1 up",
        &peg_frr_conf(),
    )
    .await?;

    log("router-a: OISM with peg, PIM toward FRR on eth1; router-b: OISM with peg");
    oism(
        a,
        ["10.199.0.1/24", "fd99::1/64"],
        65001,
        vec![
            domain("bd-a", 10201, "65001:10201", &["10.201.0.1/24"], false),
            pim_domain("bd-p", 10209, "65001:10209", "10.209.0.1/24"),
        ],
        &[("eth2", "bd-a")],
    )
    .await?;
    peg_router(a, true).await?;
    oism(
        b,
        ["10.199.0.2/24", "fd99::2/64"],
        65002,
        vec![
            domain("bd-b", 10202, "65002:10202", &["10.202.0.1/24"], false),
            pim_domain("bd-p", 10209, "65002:10209", "10.209.0.2/24"),
        ],
        &[("eth1", "bd-b"), ("eth2", "bd-b")],
    )
    .await?;
    peg_router(b, false).await?;
    a.wait_state("/v1/pim/neighbors", 90, |v| v.to_string().contains(PEG_F))
        .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "oism-peg-dr-changed",
        &[
            ("table".to_string(), L3_TABLE.to_string()),
            ("domain".to_string(), "bd-a".to_string()),
            ("dr".to_string(), "true".to_string()),
        ],
        90,
    )
    .await?;

    log("section 7: PIM on bd-p's SVIs, the two routers are neighbours over it, one DR");
    for (r, peer) in [(a, "10.209.0.2"), (b, "10.209.0.1")] {
        r.wait_state("/v1/pim/neighbors", 90, |v| v.to_string().contains(peer))
            .await?;
    }
    // router-b (the higher address) was DR from the start: only router-a
    // logs a change, to router-b.
    a.wait_ms(
        crate::events::Cursor::START,
        "pim-dr-changed",
        &[
            ("table".to_string(), L3_TABLE.to_string()),
            ("interface".to_string(), String::new()),
            ("dr".to_string(), "10.209.0.2".to_string()),
        ],
        90,
    )
    .await?;
    b.assert_no_pat(
        crate::events::Cursor::START,
        pat(
            "pim-dr-changed",
            &[
                kv("table", "tenant"),
                kv("interface", ""),
                kv("dr", "10.209.0.1"),
            ],
        ),
    )?;

    log(format!(
        "an external ({PEG_SOURCE_B},{PEG_G_SSM}) join on FRR: router-a's SBD-SMET (S,G)"
    ));
    frr_s0(w, &format!("ip igmp join-group {PEG_G_SSM} {PEG_SOURCE_B}")).await?;
    b.wait_pat(
        crate::events::Cursor::START,
        pat(
            "oism-remote-interest-changed",
            &[
                kv("table", L3_TABLE),
                kv("domain", "sbd"),
                kv("flows", &format!("{PEG_SOURCE_B},{PEG_G_SSM}")),
            ],
        ),
        90,
    )
    .await?;
    let mut got = (0, 0);
    for _ in 0..3 {
        got = stream(
            w,
            (PEG_SRC_B, HL),
            ("router-f", "s1"),
            PEG_SOURCE_B,
            PEG_G_SSM,
            50,
        )
        .await?;
        if got.0 >= 45 {
            break;
        }
    }
    if got.0 < 45 || got.1 != 5 {
        bail!(
            "FRR's listener got {} of 50 packets from router-b's source, ttl {} (want ttl 5)",
            got.0,
            got.1
        );
    }
    let c_cleared = b.events.cursor();
    frr_s0(
        w,
        &format!("no ip igmp join-group {PEG_G_SSM} {PEG_SOURCE_B}"),
    )
    .await?;
    b.events
        .next(c_cleared, "SBD interest cleared", 120, |e| {
            interest(e, "sbd", "")
        })
        .await?;

    log(format!(
        "FRR's (*,{PEG_G_RP_A}) join at router-a, the RP inside the domain: an SBD-SMET (*,G)"
    ));
    let c_star = b.events.cursor();
    frr_s0(w, &format!("ip igmp join-group {PEG_G_RP_A}")).await?;
    a.wait_state("/v1/mroute", 90, |v| {
        entries(v, PEG_G_RP_A).iter().any(|e| e["source"].is_null())
    })
    .await?;
    // Both halves run before either is judged: the error says which failed.
    let smet = b
        .events
        .next(c_star, "SBD interest in the (*,G)", 60, |e| {
            interest(e, "sbd", &format!("*,{PEG_G_RP_A}"))
        })
        .await;
    let evpn = b
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    let (got, ttl) = stream(
        w,
        (PEG_SRC_B, HL),
        ("router-f", "s1"),
        PEG_SOURCE_B,
        PEG_G_RP_A,
        100,
    )
    .await?;
    if smet.is_err() || !evpn.contains(PEG_G_RP_A) || got < 95 || ttl != 5 {
        bail!(
            "(*,{PEG_G_RP_A}) joined at the RP router-a: FRR got {got} of 100 packets, ttl {ttl} \
             (want >= 95, ttl 5); SBD-SMET on router-b: {} ({:?})",
            evpn.contains(PEG_G_RP_A),
            smet.err()
        );
    }
    // A group without a stream: once FRR holds (S,G) state, its (*,G) Prune is
    // followed by a last (*,G) Join, which router-a must keep for 210 s.
    let star = format!("*,{PEG_G_RP_A2}");
    let c_join = b.events.cursor();
    frr_s0(w, &format!("ip igmp join-group {PEG_G_RP_A2}")).await?;
    b.events
        .next(c_join, "SBD interest in the second (*,G)", 60, |e| {
            sbd_flows(e).is_some_and(|f| f.contains(&star))
        })
        .await?;
    let c_leave = b.events.cursor();
    frr_s0(w, &format!("no ip igmp join-group {PEG_G_RP_A2}")).await?;
    b.events
        .next(
            c_leave,
            "SBD interest in the second (*,G) cleared",
            30,
            |e| sbd_flows(e).is_some_and(|f| !f.contains(&star)),
        )
        .await?;

    log(format!(
        "router-a, PEG DR of bd-a, registers ({PEG_SOURCE_A},{PEG_G_ASM}) to FRR, the RP"
    ));
    frr_s0(w, &format!("ip igmp join-group {PEG_G_ASM}")).await?;
    let stop = pat(
        "pim-register-stop-received",
        &[
            kv("table", L3_TABLE),
            kv("source", PEG_SOURCE_A),
            kv("group", PEG_G_ASM),
        ],
    );
    let base = a.events.cursor();
    let (got, _) = stream(
        w,
        (PEG_SRC_A, HL),
        ("router-f", "s1"),
        PEG_SOURCE_A,
        PEG_G_ASM,
        50,
    )
    .await?;
    a.wait_pat(base, &stop, 30).await?;
    if got < 25 {
        bail!("FRR's listener got {got} of 50 packets of bd-a's registered source");
    }

    log(format!(
        "an external source ({PEG_SOURCE_F},{PEG_G_EXT}) behind FRR reaches router-b's listener"
    ));
    join(
        w,
        b,
        PEG_RCV_B,
        &["igmp3", HL, "10.202.0.8", PEG_G_EXT, PEG_SOURCE_F],
        PEG_G_EXT,
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "oism-remote-interest-changed",
        &[
            ("table".to_string(), L3_TABLE.to_string()),
            ("domain".to_string(), "sbd".to_string()),
            ("flows".to_string(), format!("{PEG_SOURCE_F},{PEG_G_EXT}")),
        ],
        90,
    )
    .await?;
    let mut got = (0, 0);
    for _ in 0..3 {
        got = stream(
            w,
            ("router-f", "s1"),
            (PEG_RCV_B, HL),
            PEG_SOURCE_F,
            PEG_G_EXT,
            50,
        )
        .await?;
        if got.0 >= 45 {
            break;
        }
    }
    if got.0 < 45 || got.1 != 5 {
        bail!(
            "router-b's listener got {} of 50 packets of FRR's source, ttl {} (want ttl 5)",
            got.0,
            got.1
        );
    }

    log("gateway-bd bd-a (section 6.2): router-a wants every flow on bd-a");
    a.edit(|c| {
        let t = c
            .routing_tables
            .iter_mut()
            .find(|t| t.name == L3_TABLE)
            .context("no tenant table")?;
        t.multicast_routing.oism.gateway_bd = Some("bd-a".into());
        Ok(())
    })
    .await?;
    a.events
        .next(
            crate::events::Cursor::START,
            "bd-a interest in every flow",
            60,
            |e| interest(e, "bd-a", "*,0.0.0.0,*,::"),
        )
        .await?;

    for h in [PEG_SRC_A, PEG_SRC_B, PEG_RCV_B] {
        w.dock.container_remove(h).await;
    }
    w.dock.container_remove("router-f").await;
    w.dock.network_disconnect(NET_PEG, "router-a").await;
    w.dock.network_remove(NET_PEG).await;
    w.dock.network_remove(NET_HOSTS).await;
    Ok(())
}
