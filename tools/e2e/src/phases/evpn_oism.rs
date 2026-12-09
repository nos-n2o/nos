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

use super::bgp::netns;
use super::multicast::{host, stream};
use crate::consts::{
    HOST_IMAGE, L3_RD_A, L3_RD_B, L3_RT, L3_TABLE, L3_VNI, NETNS_HELPER_IMAGE, PYTHON_HELPER_IMAGE,
};
use crate::router::{log, strings, Id, Router, A, B};
use crate::world::World;

const NET_SRC: &str = "nos-verify-net-oism-src";
const NET_C: &str = "nos-verify-net-oism-c";
const NET_B: &str = "nos-verify-net-oism-b";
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
fn port(c: &mut Config, link: &str, dom: &str) {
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
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    bail!("{}: {group} never in the membership", r.name())
}

/// The entries of `GET /v1/mroute` for `group`.
fn entries<'a>(v: &'a Value, group: &str) -> Vec<&'a Value> {
    v.as_array()
        .map(|a| a.iter().filter(|e| e["group"] == group).collect())
        .unwrap_or_default()
}

/// `evpn-oism` (#1834): see the module doc. Proves the OISM bits on both
/// PEs' Type-3s, the SBD-SMET for a remote listener, routed delivery across
/// the SBD (TTL minus 2: routed by the ingress PE into the SBD and by the
/// egress PE out of it), local routing with no copy to the other PE, no copy
/// to a PE without a listener, the leave, and one IPv6 SSM group routed into
/// the SBD by the source's PE.
/// Needs Linux >= 6.5 (VXLAN MDB) on the host kernel, like `evpn-mcast`.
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
    for (net, router, host_name) in [
        (NET_SRC, "router-a", SRC),
        (NET_C, "router-a", RCV_C),
        (NET_B, "router-b", RCV_B),
    ] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[], false).await?;
        }
        w.dock.network_connect(net, router).await;
        w.dock.start_host(host_name, HOST_IMAGE, net).await?;
    }
    // Docker's own addresses on the router ends would sit beside the bridge.
    for (router, link) in [
        ("router-a", "eth1"),
        ("router-a", "eth2"),
        ("router-b", "eth1"),
    ] {
        netns(w, router, &["ip", "addr", "flush", "dev", link]).await?;
    }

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
        r.wait(&format!(
            "vxlan device ready domain=sbd vni={SBD_VNI} vxlan={sbd_vx}"
        ))
        .await?;
    }

    log("both SBD Type-3s carry the OISM and SBD bits");
    for r in [a, b] {
        r.wait_state("/v1/bgp/evpn", 90, |v| {
            v.to_string()
                .contains("mcast-flags:igmp-proxy,mld-proxy,oism,oism-sbd")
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
    let interest =
        format!("oism remote interest changed table={L3_TABLE} domain=sbd flows=\\*,{G_REMOTE}");
    let base = a.count(&interest);
    join(
        w,
        b,
        RCV_B,
        &["igmp3", "eth0", "10.202.0.9", G_REMOTE],
        G_REMOTE,
    )
    .await?;
    a.wait_state("/v1/bgp/evpn", 60, |v| {
        let s = v.to_string();
        s.contains("\"route_type\":6") && s.contains(G_REMOTE)
    })
    .await?;
    a.wait_new(&interest, base, 30).await?;

    log("a stream from the source on bd-a reaches router-b's listener across the SBD");
    let (got, ttl) = stream(w, (SRC, "eth0"), (RCV_B, "eth0"), SOURCE, G_REMOTE, 100).await?;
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
    join(
        w,
        a,
        RCV_C,
        &["igmp3", "eth0", "10.203.0.9", G_LOCAL],
        G_LOCAL,
    )
    .await?;
    let (got, ttl) = stream(w, (SRC, "eth0"), (RCV_C, "eth0"), SOURCE, G_LOCAL, 50).await?;
    if got < 47 || ttl != 7 {
        bail!("router-a's bd-c listener got {got} of 50 packets with ttl {ttl} (want ttl 7)");
    }
    let (got, _) = stream(w, (SRC, "eth0"), (RCV_B, "eth0"), SOURCE, G_NONE, 30).await?;
    if got != 0 {
        bail!("router-b's listener got {got} packets of a group nobody wants");
    }
    let bm = b.rest_expect(Method::GET, "/v1/mroute", None, 200).await?;
    let bv: Value = serde_json::from_str(&bm)?;
    if !entries(&bv, G_LOCAL).is_empty() || !entries(&bv, G_NONE).is_empty() {
        bail!("router-b saw traffic for a group it does not want: {bm}");
    }

    log("the leave withdraws the SBD-SMET: router-a stops routing into the SBD");
    let cleared = format!("oism remote interest changed table={L3_TABLE} domain=sbd flows=$");
    let base = a.count(&cleared);
    host(w, RCV_B, &["igmp3-leave", "eth0", "10.202.0.9", G_REMOTE]).await?;
    a.wait_new(&cleared, base, 60).await?;

    log(format!(
        "IPv6: the listener behind router-b joins ({SOURCE6},{G6})"
    ));
    join(w, b, RCV_B, &["mld2", "eth0", "fe80::b1", G6, SOURCE6], G6).await?;
    let want6 =
        format!("oism remote interest changed table={L3_TABLE} domain=sbd flows={SOURCE6},{G6}");
    a.wait(&want6).await?;
    // router-a routes the IPv6 flow into the SBD. ponytail: router-b cannot
    // accept it yet: `nos-ribd` installs no IPv6 Type-5 over an IPv4 VTEP
    // (same-family only, `rib/src/evpn.rs`), so it has no RPF for the source.
    // `GET /v1/mroute` does not hold an IPv6 entry long enough to read
    // (its counters read back empty), so the install line is the proof.
    let installed = format!(
        "mroute installed table={L3_TABLE} group={G6} source={SOURCE6} iif=br[0-9]* oifs=br[0-9]*$"
    );
    let base = a.count(&installed);
    for _ in 0..3 {
        let _ = stream(w, (SRC, "eth0"), (RCV_B, "eth0"), SOURCE6, G6, 50).await?;
        if a.count(&installed) > base {
            break;
        }
    }
    a.wait_new(&installed, base, 20).await?;
    log("router-a: the IPv6 flow is routed into the SBD");

    for h in [SRC, RCV_C, RCV_B] {
        w.dock.container_remove(h).await;
    }
    for (net, router) in [
        (NET_SRC, "router-a"),
        (NET_C, "router-a"),
        (NET_B, "router-b"),
    ] {
        w.dock.network_disconnect(net, router).await;
        w.dock.network_remove(net).await;
    }
    Ok(())
}
