//! `evpn-reflector` (#2057): a `nos` router as the route reflector of an EVPN
//! fabric.
//!
//! Layout: router-a is the reflector (cluster id, no broadcast domain, no
//! VNI, no IP-VRF); router-b and router-c are VTEPs that peer only with it
//! (iBGP, RT-Constraint on). Each VTEP has the domain `bd-rr` (access port
//! `eth1`, a host behind it) and the IP-VRF `tenant` (L3 VNI 5000, access
//! port `eth2`, a routed host). Router-g is a scripted iBGP speaker
//! (`evpn_reflect.py`) peering router-a.

#![allow(clippy::many_single_char_names, reason = "routers a, b, c and g")]

use anyhow::bail;
use nos_proto::{BroadcastDomain, SourceAddress};
use reqwest::Method;
use serde_json::Value;

use super::bgp::{host_sh, ping_until, policy_file};
use crate::consts::{
    ASN_A, EXABGP_VERSION, HOST_IMAGE, IP_A, IP_B, IP_C, IP_G, L3_RD_B, L3_RT, L3_TABLE, L3_VNI,
    NET, NETNS_HELPER_IMAGE, PY_SPEAKER_IMAGE, RID_A, RID_B, RID_C, RID_G,
};
use crate::router::{log, strings, Router, A, B, C};
use crate::world::World;

const DOMAIN: &str = "bd-rr";
const VNI: u32 = 10_500;
const RT: &str = "65000:10500";
const RD_B: &str = "65002:10500";
const RD_C: &str = "65003:10500";
const L3_RD_C: &str = "65003:5000";
const NET_HOSTS: &str = "nos-verify-net-rr";
/// The hosts' end of their veth to the router.
const HL: &str = "h1";
const HOST_B: &str = "e2e-rr-b";
const HOST_C: &str = "e2e-rr-c";
const L3_HOST_B: &str = "e2e-rr-l3-b";
const L3_HOST_C: &str = "e2e-rr-l3-c";
const IP_HOST_B: &str = "10.77.0.1";
const IP_HOST_C: &str = "10.77.0.2";
const L3_SUBNET_B: &str = "198.18.31.0/24";
const L3_SUBNET_C: &str = "198.18.32.0/24";
const L3_GW_B: &str = "198.18.31.2";
const L3_GW_C: &str = "198.18.32.2";
const L3_IP_B: &str = "198.18.31.10";
const L3_IP_C: &str = "198.18.32.10";

/// Router-a's flags for the client `peer` in its own peer-group `pg`.
fn hub(pg: &str, peer: &str) -> Vec<String> {
    strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        pg,
        "--remote-as",
        &ASN_A.to_string(),
        "--peer",
        peer,
        "--route-reflector-client",
        "--cluster-id",
        RID_A,
        "--evpn",
        "--rtc",
    ])
}

/// A VTEP's flags: iBGP to the reflector only, its IP-VRF.
fn vtep(rid: &str, ip: &str, l3_rd: &str) -> Vec<String> {
    strings(&[
        "--address",
        &format!("{ip}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        rid,
        "--peer-group",
        "pg-a",
        "--remote-as",
        &ASN_A.to_string(),
        "--peer",
        IP_A.s(),
        "--evpn",
        "--rtc",
        "--l3vni-table",
        L3_TABLE,
        "--l3vni",
        &L3_VNI.to_string(),
        "--l3vni-rd",
        l3_rd,
        "--l3vni-rt",
        L3_RT,
        "--l3vni-vtep-source-interface",
        "eth0",
        "--l3vni-interface",
        "eth2",
        "--l3vni-address",
        &format!("{}/24", if ip == IP_B.s() { L3_GW_B } else { L3_GW_C }),
    ])
}

/// The VTEP's MAC-VRF.
fn domain(rd: &str) -> BroadcastDomain {
    BroadcastDomain {
        name: DOMAIN.into(),
        vni: Some(VNI),
        rd: Some(rd.into()),
        route_targets_import: vec![RT.into()],
        route_targets_export: vec![RT.into()],
        vtep_source: Some(SourceAddress::Interface {
            interface: "eth0".into(),
            label: None,
        }),
        mac_redistribute: Some("r1".into()),
        ..BroadcastDomain::default()
    }
}

/// Every item of `GET /v1/bgp/evpn` (one reply per instance).
fn all(v: &Value) -> Vec<&Value> {
    v.as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i["result"]["items"].as_array().into_iter().flatten())
        .collect()
}

/// The `/v1/bgp/evpn` items of `v` of route type `t` whose next hop is `nh`.
fn items<'a>(v: &'a Value, t: u64, nh: &str) -> Vec<&'a Value> {
    all(v)
        .into_iter()
        .filter(|i| i["route_type"] == t && i["next_hop"] == nh)
        .collect()
}

/// Whether `v` holds a Type-`t` route of VTEP `nh` carrying the reflection
/// attributes of a route router-a reflected from `originator`.
fn reflected(v: &Value, t: u64, nh: &str, originator: &str) -> bool {
    items(v, t, nh).iter().any(|i| {
        i["originator_id"] == originator
            && i["cluster_list"]
                .as_array()
                .is_some_and(|c| c.iter().any(|x| x == RID_A))
    })
}

/// A host in `net` behind `router`'s `link`, with `addr`.
async fn host(w: &World, router: &str, link: &str, name: &str, addr: &str) -> anyhow::Result<()> {
    w.dock.start_host(name, HOST_IMAGE, NET_HOSTS).await?;
    w.ensure_veth_to(router, link, name, HL).await?;
    w.set_link(name, HL, true).await?;
    host_sh(w, name, &format!("ip addr add {addr}/24 dev {HL}")).await?;
    Ok(())
}

pub async fn evpn_reflector(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![
        (A, Some(hub("pg-b", IP_B.s())), &[]),
        (B, Some(vtep(RID_B, IP_B.s(), L3_RD_B)), &[]),
        (C, Some(vtep(RID_C, IP_C.s(), L3_RD_C)), &[]),
    ])
    .await?;
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    a.provision_flags(&hub("pg-c", IP_C.s())).await?;
    a.wait_peer_up(IP_B.s(), 90).await?;
    a.wait_peer_up(IP_C.s(), 90).await?;
    for r in [b, c] {
        r.wait_peer_up(IP_A.s(), 90).await?;
    }
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for router in ["router-b", "router-c"] {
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

    log("the VTEPs get their domain and access port; each has a host and a routed host");
    for (r, rd) in [(b, RD_B), (c, RD_C)] {
        r.edit(|cfg| {
            cfg.broadcast_domains.push(domain(rd));
            super::evpn_oism::port(cfg, "eth1", DOMAIN);
            Ok(())
        })
        .await?;
    }
    host(w, "router-b", "eth1", HOST_B, IP_HOST_B).await?;
    host(w, "router-c", "eth1", HOST_C, IP_HOST_C).await?;
    for (router, host_name, ip, gw, other) in [
        ("router-b", L3_HOST_B, L3_IP_B, L3_GW_B, L3_SUBNET_C),
        ("router-c", L3_HOST_C, L3_IP_C, L3_GW_C, L3_SUBNET_B),
    ] {
        w.dock.start_host(host_name, HOST_IMAGE, NET_HOSTS).await?;
        w.ensure_veth_to(router, "eth2", host_name, HL).await?;
        w.set_link(host_name, HL, true).await?;
        host_sh(
            w,
            host_name,
            &format!("ip addr add {ip}/24 dev {HL}; ip route add {other} via {gw}"),
        )
        .await?;
    }

    log("router-b and router-c each list the other's Types 3 and 5 with the VTEP next hop and the reflection attributes");
    for (r, other, other_rid) in [(b, IP_C.s(), RID_C), (c, IP_B.s(), RID_B)] {
        r.wait_state("/v1/bgp/evpn", 90, |v| {
            reflected(v, 3, other, other_rid) && reflected(v, 5, other, other_rid)
        })
        .await?;
    }

    log("the hosts ping across the VXLAN, and the routed hosts across the IP-VRF");
    ping_until(w, HOST_B, IP_HOST_C, 30).await?;
    ping_until(w, HOST_C, IP_HOST_B, 30).await?;
    ping_until(w, L3_HOST_B, L3_IP_C, 30).await?;
    ping_until(w, L3_HOST_C, L3_IP_B, 30).await?;
    log("their MACs are Type 2 routes of the other VTEP, reflected too");
    for (r, other, other_rid) in [(b, IP_C.s(), RID_C), (c, IP_B.s(), RID_B)] {
        r.wait_state("/v1/bgp/evpn", 60, |v| reflected(v, 2, other, other_rid))
            .await?;
    }

    log("router-a has no VXLAN device and holds the routes");
    let links = w
        .dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-a",
            &["ip", "-o", "link", "show", "type", "vxlan"],
        )
        .await?;
    if !links.trim().is_empty() {
        bail!("router-a, the reflector, has VXLAN devices: {links}");
    }
    let held = a
        .wait_state("/v1/bgp/evpn", 30, |v| {
            items(v, 2, IP_B.s()).iter().any(|i| i["best"] == true)
                && items(v, 2, IP_C.s()).iter().any(|i| i["best"] == true)
        })
        .await?;
    log(format!("router-a holds {} routes", all(&held).len()));

    export_policy(w, b, c).await?;
    scripted_speaker(w, b, c).await
}

/// An `evpn-export-policy` on router-a's group of router-c removes router-b's
/// MAC route (its RD) from router-c, then accept-all returns it; the session
/// stays up.
async fn export_policy(w: &World, b: &Router, c: &Router) -> anyhow::Result<()> {
    let a = w.a()?;
    let flaps = a.bgp_flaps().await?;
    let src = policy_file(
        "evpn-rr-drop-b",
        &format!("if this.bgp.rd == rd({RD_B}):\n    reject\nelse:\n    accept\n"),
    )?;
    let with = |policy: &[&str]| {
        let mut f = hub("pg-c", IP_C.s());
        f.extend(strings(policy));
        f
    };
    log("an export policy on router-c's group drops router-b's routes in place");
    a.provision_flags(&with(&[
        "--policy-name",
        "evpn-rr-drop-b",
        "--policy-source-file",
        &src,
        "--evpn-export-policy",
        "evpn-rr-drop-b",
    ]))
    .await?;
    c.wait_state("/v1/bgp/evpn", 60, |v| {
        items(v, 2, IP_B.s()).is_empty() && items(v, 3, IP_B.s()).is_empty()
    })
    .await?;
    a.assert_no_flap(&flaps).await?;
    log("router-b keeps router-c's routes: the policy is on router-c's group only");
    b.wait_state("/v1/bgp/evpn", 30, |v| !items(v, 3, IP_C.s()).is_empty())
        .await?;
    log("accept-all returns them");
    a.provision_flags(&with(&["--evpn-export-policy", "accept-all"]))
        .await?;
    c.wait_state("/v1/bgp/evpn", 60, |v| {
        !items(v, 2, IP_B.s()).is_empty() && !items(v, 3, IP_B.s()).is_empty()
    })
    .await?;
    a.assert_no_flap(&flaps).await?;
    ping_until(w, HOST_C, IP_HOST_B, 30).await
}

/// Router-g (iBGP, not a client) sends a Type 7 without an EVI-RT, a Type 3
/// with a flagged PMSI and an unknown attribute, and a route of unknown type 12.
async fn scripted_speaker(w: &World, b: &Router, c: &Router) -> anyhow::Result<()> {
    let a = w.a()?;
    log("router-g, a scripted iBGP speaker, peers router-a");
    let mut g = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-g",
        "--remote-as",
        &ASN_A.to_string(),
        "--peer",
        IP_G.s(),
        "--evpn",
    ]);
    g.extend(strings(&["--cluster-id", RID_A]));
    a.provision_flags(&g).await?;
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let script = include_str!("evpn_reflect.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@IP_G@", IP_G.s())
        .replace("@ASN@", &ASN_A.to_string())
        .replace("@RID@", RID_G)
        .replace("@VNI@", &VNI.to_string());
    w.dock
        .start_plain(
            "router-g",
            PY_SPEAKER_IMAGE,
            NET,
            IP_G.s(),
            &["/etc/evpn_reflect.py"],
            ("/etc", "evpn_reflect.py", script.as_bytes()),
        )
        .await?;
    a.wait_peer_up(IP_G.s(), 90).await?;

    log("the Type 7 without an EVI-RT and the flagged Type 3 reach both VTEPs");
    for r in [b, c] {
        r.wait_state("/v1/bgp/evpn", 90, |v| {
            let s = v.to_string();
            s.contains("232.2.2.2") && !items(v, 3, IP_G.s()).is_empty()
        })
        .await?;
    }
    log("router-a keeps the route of unknown type 12, logs that it is not reflected, and sends it nowhere");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "evpn-route-type-not-reflected",
            [format!("peer={IP_G} route_type=12")],
        ),
        0,
        60,
    )
    .await?;
    let on_a = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    if !on_a.contains("\"route_type\":12") {
        bail!("router-a does not show the route of type 12: {on_a}");
    }
    for r in [b, c] {
        let body = r
            .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
            .await?;
        if body.contains("\"route_type\":12") {
            bail!(
                "{}: a route of unknown type was reflected: {body}",
                r.name()
            );
        }
    }
    Ok(())
}
