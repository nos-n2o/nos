//! `evpn-reflector` (#2057): a `nos` router as the route reflector of an EVPN
//! fabric.
//!
//! Layout: router-a is the reflector (cluster id, no broadcast domain, no
//! VNI, no IP-VRF); router-b and router-c are VTEPs that peer only with it
//! (iBGP, RT-Constraint on). Each VTEP has the domain `bd-rr` (access port
//! `eth1`, a host behind it) and the IP-VRF `tenant` (L3 VNI 5000, access
//! port `eth2`, a routed host). Router-g is a scripted iBGP speaker
//! (`evpn_reflect.py`) peering router-a. A mover host (`e2e-rr-m`, one MAC,
//! one veth to each VTEP's `eth3`, one up at a time) shows a MAC move and a
//! withdrawal; last, the AS numbers change and router-a becomes an eBGP
//! spine.

#![allow(clippy::many_single_char_names, reason = "routers a, b, c and g")]

use anyhow::{bail, Context};
use nos_proto::{AddressFamily, BroadcastDomain, SourceAddress};
use reqwest::Method;
use serde_json::Value;

use super::bgp::{host_sh, ping_until, policy_file};
use crate::consts::{
    ASN_A, ASN_B, ASN_C, EXABGP_VERSION, HOST_IMAGE, IP_A, IP_B, IP_C, IP_G, L3_RD_B, L3_RT,
    L3_TABLE, L3_VNI, NET, NETNS_HELPER_IMAGE, PY_SPEAKER_IMAGE, RID_A, RID_B, RID_C, RID_G,
};
use crate::events::RouteQ;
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
/// The mover: one MAC and address, a veth to router-b (`h1`) and router-c (`h2`).
const HOST_M: &str = "e2e-rr-m";
const MV_MAC: &str = "02:00:77:00:00:09";
const MV_IP: &str = "10.77.0.9";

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

/// The MAC Mobility sequence of a received route (`0x0600..` in its extended
/// communities: type 6, subtype 0, flags, reserved, 4 bytes of sequence).
fn seq(i: &Value) -> Option<u32> {
    i["extended_communities"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find_map(|c| {
            let h = c
                .strip_prefix("0x")
                .filter(|h| h.len() == 16 && h.starts_with("0600"))?;
            u32::try_from(u64::from_str_radix(h, 16).ok()? & 0xffff_ffff).ok()
        })
}

/// The Type 2 routes of the mover's MAC whose next hop is `nh`.
fn mover<'a>(v: &'a Value, nh: &str) -> Vec<&'a Value> {
    items(v, 2, nh)
        .into_iter()
        .filter(|i| i["route"].as_str().is_some_and(|r| r.contains(MV_MAC)))
        .collect()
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
            super::evpn_oism::port(cfg, "eth3", DOMAIN);
            Ok(())
        })
        .await?;
    }
    host(w, "router-b", "eth1", HOST_B, IP_HOST_B).await?;
    host(w, "router-c", "eth1", HOST_C, IP_HOST_C).await?;
    w.dock.start_host(HOST_M, HOST_IMAGE, NET_HOSTS).await?;
    for (router, link, own) in [("router-b", "eth3", HL), ("router-c", "eth3", "h2")] {
        w.ensure_veth_to(router, link, HOST_M, own).await?;
        w.set_link(HOST_M, own, true).await?;
    }
    host_sh(
        w,
        HOST_M,
        &format!(
            "ip link set h2 down; for i in h1 h2; do ip link set $i address {MV_MAC}; \
             ip addr add {MV_IP}/24 dev $i; done; ip link set h2 up; ip link set h2 down"
        ),
    )
    .await?;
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
    scripted_speaker(w, b, c).await?;
    mac_move_and_withdrawal(w, b, c).await?;
    ebgp_spine(w, b, c).await
}

/// `bridge fdb show dev vx<vni>` on `router`.
async fn vxlan_fdb(w: &World, router: &str) -> anyhow::Result<String> {
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            router,
            &["bridge", "fdb", "show", "dev", &format!("vx{VNI}")],
        )
        .await
}

/// The mover's MAC (up on router-b) moves to router-c: router-c's Type 2 has
/// the higher MAC Mobility sequence, router-a passes it unchanged, router-b
/// lists it and the old route goes; then its link at router-c goes down (the bridge flushes the MAC)
/// and the withdrawal reaches router-b's REST and kernel FDB.
async fn mac_move_and_withdrawal(w: &World, b: &Router, c: &Router) -> anyhow::Result<()> {
    let a = w.a()?;
    log("the mover's MAC appears behind router-b: router-c lists it with router-b's VTEP");
    host_sh(w, HOST_M, &format!("arping -A -c 3 -I h1 {MV_IP} || true")).await?;
    let first = c
        .wait_state("/v1/bgp/evpn", 60, |v| !mover(v, IP_B.s()).is_empty())
        .await?;
    let before = mover(&first, IP_B.s())
        .iter()
        .find_map(|i| seq(i))
        .context("router-b's route for the mover has no MAC Mobility sequence")?;
    ping_until(w, HOST_C, MV_IP, 30).await?;

    log("the MAC is claimed behind router-c while router-b still holds it: the sequence rises and router-a passes it on unchanged");
    host_sh(
        w,
        HOST_M,
        &format!("ip link set h2 up; arping -A -c 3 -I h2 {MV_IP} || true"),
    )
    .await?;
    let moved = b
        .wait_state("/v1/bgp/evpn", 60, |v| {
            mover(v, IP_C.s())
                .iter()
                .any(|i| seq(i).is_some_and(|s| s > before))
        })
        .await?;
    let after = mover(&moved, IP_C.s())
        .iter()
        .find_map(|i| seq(i))
        .context("router-c's route for the mover has no sequence")?;
    a.wait_state("/v1/bgp/evpn", 30, |v| {
        mover(v, IP_C.s()).iter().any(|i| seq(i) == Some(after))
    })
    .await?;
    log(format!("sequence {before} behind router-b, {after} behind router-c, equal at router-a and router-b"));

    log("the old link goes down: router-b's flushed MAC is withdrawn");
    host_sh(w, HOST_M, "ip link set h1 down").await?;
    log("router-b's old route is gone at router-a and router-c; router-b's FDB points at router-c; the ping works from the other side");
    for r in [a, c] {
        r.wait_state("/v1/bgp/evpn", 60, |v| mover(v, IP_B.s()).is_empty())
            .await?;
    }
    crate::poll::until(
        60,
        "router-b's FDB never pointed the mover at router-c",
        || async {
            let fdb = vxlan_fdb(w, "router-b").await?;
            Ok(fdb
                .lines()
                .any(|l| l.contains(MV_MAC) && l.contains(&format!("dst {IP_C}")))
                .then_some(()))
        },
    )
    .await?;
    ping_until(w, HOST_B, MV_IP, 30).await?;

    log("the mover's link at router-c goes down (the bridge flushes the MAC): router-a withdraws it, router-b loses it in REST and in the kernel FDB");
    host_sh(w, HOST_M, "ip link set h2 down").await?;
    for r in [a, b] {
        r.wait_state("/v1/bgp/evpn", 60, |v| {
            mover(v, IP_C.s()).is_empty() && mover(v, IP_B.s()).is_empty()
        })
        .await?;
    }
    crate::poll::until(60, "router-b's FDB kept the withdrawn MAC", || async {
        Ok((!vxlan_fdb(w, "router-b").await?.contains(MV_MAC)).then_some(()))
    })
    .await
}

/// Router-a in its own AS, router-b and router-c in two others, all eBGP. Without
/// `evpn-export-policy` on the destination group router-a holds the routes and
/// passes none on; with it they arrive with the VTEP as next hop and the
/// spine's AS in the path.
async fn ebgp_spine(w: &World, b: &Router, c: &Router) -> anyhow::Result<()> {
    let a = w.a()?;
    log("router-a keeps its AS; router-b and router-c take their own; every session is eBGP");
    let cur = a.events.cursor();
    a.edit(|cfg| {
        let inst = cfg.bgp_instances.first_mut().context("no bgp instance")?;
        for g in &mut inst.peer_groups {
            match g.name.as_str() {
                "pg-b" => g.remote_as = ASN_B,
                "pg-c" => g.remote_as = ASN_C,
                _ => {}
            }
            if g.name != "pg-g" {
                g.route_reflector_client = false;
                // The policy of the export-policy step goes: none, then set below.
                g.evpn_export_policy = None;
                // RT-Constraint off: a spine with no VRF has no membership of
                // its own and (RFC 4684 section 3.2 reflects only over iBGP)
                // would be sent nothing.
                g.address_families
                    .retain(|f| *f != AddressFamily::RtConstraint);
            }
        }
        Ok(())
    })
    .await?;
    for (r, asn) in [(b, ASN_B), (c, ASN_C)] {
        r.edit(|cfg| {
            let inst = cfg.bgp_instances.first_mut().context("no bgp instance")?;
            inst.asn = asn;
            for g in &mut inst.peer_groups {
                g.address_families
                    .retain(|f| *f != AddressFamily::RtConstraint);
            }
            Ok(())
        })
        .await?;
    }
    for peer in [IP_B.s(), IP_C.s()] {
        a.wait_peer_up(peer, 90).await?;
    }
    let learned = |t: u8, rd: &str| {
        RouteQ::keys(
            "evpn-route-learned",
            [format!(
                "evpn route learned peer={IP_C} route_type={t} route=[{t}]:[{rd}]"
            )],
        )
    };
    // Router-c's Type 5 is the last of its initial dump: the Type 3 before it
    // has been decided on by then (one daemon, one queue).
    a.wait_ev(cur, &learned(5, L3_RD_C), 90).await?;
    let sent = RouteQ::keys(
        "evpn-route-advertised",
        [format!("route_type=3 route=[3]:[{RD_C}]")],
    );
    anyhow::ensure!(
        a.events.count_ev(cur, &sent) == 0,
        "router-a passed router-c's Type 3 on over eBGP without an evpn-export-policy"
    );
    a.wait_state("/v1/bgp/evpn", 30, |v| !items(v, 3, IP_C.s()).is_empty())
        .await?;
    b.wait_state("/v1/bgp/evpn", 30, |v| items(v, 3, IP_C.s()).is_empty())
        .await?;

    log("evpn-export-policy on both groups: the routes arrive with the VTEP next hop and the spine's AS");
    a.edit(|cfg| {
        let inst = cfg.bgp_instances.first_mut().context("no bgp instance")?;
        for g in &mut inst.peer_groups {
            if g.name == "pg-b" || g.name == "pg-c" {
                g.evpn_export_policy = Some("accept-all".into());
            }
        }
        Ok(())
    })
    .await?;
    for (r, other) in [(b, IP_C.s()), (c, IP_B.s())] {
        r.wait_state("/v1/bgp/evpn", 90, |v| {
            let spine = format!("{ASN_A}");
            items(v, 3, other).iter().any(|i| {
                i["as_path"].as_str().is_some_and(|p| p.starts_with(&spine))
                    && i["originator_id"].is_null()
            })
        })
        .await?;
    }
    ping_until(w, HOST_B, IP_HOST_C, 60).await?;
    ping_until(w, HOST_C, IP_HOST_B, 60).await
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
