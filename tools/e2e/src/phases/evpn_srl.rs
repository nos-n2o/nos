//! `evpn-esi-srl` (#1850): router-a against Nokia SR Linux (`router-s`), the one
//! peer found that runs the default modulo DF election (RFC 7432 §8.5) the way
//! NOS does, group `multi-evpn`. Gated by the lab check recorded in
//! `docs/e2e-phases.md`: anonymous pull from ghcr.io, about 30 s to a CLI, data
//! ports hot-plugged as veths named `e1-N`, an Ethernet Segment works without a
//! licence, about 2.3 GB of RAM.
//!
//! The segment: both PEs attach a bond/LAG with the same ESI, SR Linux's EVI
//! equals NOS's VNI (so both carve on 10100). Control plane and DF state only,
//! no forwarding. Also RFC 9785 Highest-Preference (#1946). Not covered: HRW, AC-DF, single-active.

use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::bail;
use serde_json::Value;

use super::bgp::{bond_name, netns_a};
use super::thirdparty::{tp_dump_on_err, tp_start_with, Image};
use crate::consts::*;
use crate::router::{log, strings, Router, A};
use crate::world::World;

const S: &str = "router-s";
const ASN_S: u32 = 65020;
/// SR Linux's system address, the origin of its Type-4. Above router-a's
/// (`IP_A` is 10.x.0.2 in every lab, this is 10.99.0.2), so the ascending
/// candidate list is `[router-a, router-s]` and `VNI mod 2 = 0` elects router-a:
/// deterministic in every lab slot.
const SYSTEM_IP: &str = "10.99.0.2";
const LINK_A: &str = "10.98.0.1";
const LINK_S: &str = "10.98.0.2";
const MAC_S: &str = "02:00:00:00:0a:aa";

/// Whether router-a (true) or router-s is the DF by modulo over the origins.
fn nos_is_df() -> bool {
    let ip = |s: &str| u32::from(s.parse::<Ipv4Addr>().expect("literal"));
    let mut c = [ip(IP_A.s()), ip(SYSTEM_IP)];
    c.sort_unstable();
    c[EVPN_VNI as usize % 2] == ip(IP_A.s())
}

fn srl_conf() -> String {
    // SR Linux counts a PE as a DF candidate only when its Type-4 origin (router-a's
    // VTEP, its eth0 address) is reachable: a route to it via the underlay link.
    let ip_a = IP_A.s();
    format!(
        "enter candidate\n\
         set / interface ethernet-1/1 admin-state enable\n\
         set / interface ethernet-1/1 subinterface 0 ipv4 admin-state enable\n\
         set / interface ethernet-1/1 subinterface 0 ipv4 address {LINK_S}/24\n\
         set / network-instance default interface ethernet-1/1.0\n\
         set / interface system0 admin-state enable\n\
         set / interface system0 subinterface 0 ipv4 admin-state enable\n\
         set / interface system0 subinterface 0 ipv4 address {SYSTEM_IP}/32\n\
         set / network-instance default interface system0.0\n\
         set / interface ethernet-1/2 admin-state enable\n\
         set / interface ethernet-1/2 ethernet aggregate-id lag1\n\
         set / interface lag1 admin-state enable\n\
         set / interface lag1 lag lag-type static\n\
         set / interface lag1 subinterface 0 type bridged\n\
         set / tunnel-interface vxlan1 vxlan-interface 1 type bridged\n\
         set / tunnel-interface vxlan1 vxlan-interface 1 ingress vni {EVPN_VNI}\n\
         set / system network-instance protocols evpn ethernet-segments bgp-instance 1 ethernet-segment ES1 admin-state enable\n\
         set / system network-instance protocols evpn ethernet-segments bgp-instance 1 ethernet-segment ES1 esi {ESI}\n\
         set / system network-instance protocols evpn ethernet-segments bgp-instance 1 ethernet-segment ES1 interface lag1\n\
         set / system network-instance protocols bgp-vpn bgp-instance 1\n\
         set / network-instance mac-vrf-1 type mac-vrf\n\
         set / network-instance mac-vrf-1 admin-state enable\n\
         set / network-instance mac-vrf-1 interface lag1.0\n\
         set / network-instance mac-vrf-1 vxlan-interface vxlan1.1\n\
         set / network-instance mac-vrf-1 protocols bgp-evpn bgp-instance 1 admin-state enable\n\
         set / network-instance mac-vrf-1 protocols bgp-evpn bgp-instance 1 vxlan-interface vxlan1.1\n\
         set / network-instance mac-vrf-1 protocols bgp-evpn bgp-instance 1 evi {EVPN_VNI}\n\
         set / network-instance mac-vrf-1 protocols bgp-vpn bgp-instance 1 route-target export-rt target:{EVPN_RT_IMPORT}\n\
         set / network-instance mac-vrf-1 protocols bgp-vpn bgp-instance 1 route-target import-rt target:{EVPN_RT_EXPORT}\n\
         set / network-instance default protocols bgp admin-state enable\n\
         set / network-instance default protocols bgp autonomous-system {ASN_S}\n\
         set / network-instance default protocols bgp router-id {SYSTEM_IP}\n\
         set / network-instance default protocols bgp afi-safi evpn admin-state enable\n\
         set / network-instance default protocols bgp group evpn-g peer-as {ASN_A}\n\
         set / network-instance default protocols bgp group evpn-g afi-safi evpn admin-state enable\n\
         set / network-instance default protocols bgp neighbor {LINK_A} peer-group evpn-g\n\
         set / network-instance default next-hop-groups group to-nos nexthop 1 ip-address {LINK_A}\n\
         set / network-instance default next-hop-groups group to-nos nexthop 1 admin-state enable\n\
         set / network-instance default static-routes route {ip_a}/32 next-hop-group to-nos\n\
         set / network-instance default static-routes route {ip_a}/32 admin-state enable\n\
         set / routing-policy policy all-accept default-action policy-result accept\n\
         set / network-instance default protocols bgp group evpn-g import-policy [ all-accept ]\n\
         set / network-instance default protocols bgp group evpn-g export-policy [ all-accept ]\n\
         commit now\n"
    )
}

/// `sr_cli` reads its commands from stdin; the image's default user may not use
/// it, so root runs it.
async fn srl(w: &World, cli: &str) -> anyhow::Result<String> {
    let (_, out) = w
        .dock
        .exec_root(
            S,
            &["sh", "-c", &format!("printf '%s\\n' '{cli}' | sr_cli")],
        )
        .await?;
    Ok(out)
}

async fn srl_until(
    w: &World,
    cli: &str,
    secs: u64,
    ok: impl Fn(&str) -> bool,
) -> anyhow::Result<String> {
    let mut out = String::new();
    for _ in 0..secs {
        out = srl(w, cli).await.unwrap_or_default();
        if ok(&out) {
            return Ok(out);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("SR Linux `{cli}` never matched within {secs}s:\n{out}")
}

fn nos_flags() -> Vec<String> {
    strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--peer-group",
        "pg-evpn",
        "--remote-as",
        &ASN_S.to_string(),
        "--peer",
        LINK_S,
        "--evpn",
    ])
}

pub async fn evpn_esi_srl(w: &mut World) -> anyhow::Result<()> {
    w.start(A, Some(nos_flags()), &[DF_WAIT_ARG]).await?;
    w.connect_bond_networks().await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    tp_start_with(
        w,
        S,
        Image::Pull(SRL_IMAGE),
        NET,
        IP_S.s(),
        &[],
        &[
            "sudo",
            "-E",
            "env",
            "SRLINUX=1",
            "bash",
            "-c",
            "/opt/srlinux/bin/sr_linux",
        ],
        &[],
        Some(&[
            ("net.ipv4.ip_forward", "0"),
            ("net.ipv6.conf.all.disable_ipv6", "0"),
            ("net.ipv6.conf.all.accept_dad", "0"),
            ("net.ipv6.conf.default.accept_dad", "0"),
            ("net.ipv6.conf.all.autoconf", "0"),
            ("net.ipv6.conf.default.autoconf", "0"),
        ]),
    )
    .await?;
    let r = steps(w).await;
    match r {
        Ok(()) => Ok(()),
        Err(e) => {
            let a = w.a()?;
            let cmds: &[&[&str]] = &[];
            let e = tp_dump_on_err(w, e, S, cmds, &[(a, "evpn\\|df\\|bgp")]).await;
            let sh = srl(
                w,
                "show system network-instance ethernet-segments detail\nshow network-instance default protocols bgp neighbor",
            )
            .await
            .unwrap_or_default();
            Err(e.context(format!("SR Linux:\n{sh}")))
        }
    }
}

async fn fdb_wait(a: &Router, secs: u64, pred: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
    a.wait_state(&format!("/v1/fdb/{EVPN_DOMAIN}"), secs, pred)
        .await
}

async fn steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("SR Linux boots to a CLI");
    srl_until(w, "show version", 120, |o| o.contains("Software Version")).await?;
    log("data ports: the underlay link and the LAG member are veths named e1-N");
    w.ensure_veth_to("router-a", "eth3", S, "e1-1").await?;
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            S,
            &[
                "sh",
                "-c",
                "ip link add e1-2 type veth peer name member2 && ip link set member2 up && ip link set e1-2 up",
            ],
        )
        .await?;
    // SR Linux's datapath forwards control-plane TCP with the checksum still
    // partial (the known containerlab caveat): both ends send with tx offload off.
    w.dock.ensure_helper_image(ETHTOOL_HELPER_IMAGE).await?;
    for (c, dev) in [("router-a", "eth3"), (S, "e1-1")] {
        w.dock
            .in_netns(
                ETHTOOL_HELPER_IMAGE,
                c,
                &["ethtool", "-K", dev, "tx", "off"],
            )
            .await?;
    }
    w.set_link("router-a", "eth3", true).await?;
    w.set_link(S, "e1-1", true).await?;

    // The one `--address` is the underlay link's: eth0 keeps its seeded address.
    let mut flags = nos_flags();
    let at = flags
        .iter()
        .position(|f| f == "--address")
        .expect("base flag");
    flags.splice(
        at..at + 2,
        strings(&["--interface", "eth3", "--address", &format!("{LINK_A}/24")]),
    );
    flags.extend(strings(&[
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        EVPN_RD,
        "--evpn-rt-import",
        EVPN_RT_IMPORT,
        "--evpn-rt-export",
        EVPN_RT_EXPORT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
        "--port-aggregate",
        "bond1",
        "--port-aggregate-esi",
        ESI,
        "--port-aggregate-untagged-domain",
        EVPN_DOMAIN,
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--enslave-interface-into-port-aggregate",
        "eth2",
    ]));
    let nos_flags_again = flags.clone();
    a.provision_flags(&flags).await?;
    let bond = bond_name(a, "bond1").await?;

    w.dock
        .upload(S, "/tmp", "es.cli", srl_conf().as_bytes())
        .await?;
    // The CLI answers before the management server finished loading its models
    // ("Unable to modify configuration ... during yang reload"): retry.
    let mut out = String::new();
    for _ in 0..60 {
        out = w
            .dock
            .exec_root(S, &["sh", "-c", "sr_cli < /tmp/es.cli"])
            .await?
            .1;
        if !out.contains("yang reload") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    anyhow::ensure!(
        out.contains("All changes have been committed"),
        "SR Linux: {out}"
    );

    log("the session; NOS reads SR Linux's Type-4 and per-ES/per-EVI Type-1; SR Linux lists NOS as an ES peer");
    srl_until(
        w,
        "show network-instance default protocols bgp neighbor",
        90,
        |o| o.to_lowercase().contains("| established"),
    )
    .await?;
    let ip_a = IP_A.s();
    let mut ordered = [ip_a, SYSTEM_IP];
    ordered.sort_by_key(|s| u32::from(s.parse::<Ipv4Addr>().expect("literal")));
    let t = fdb_wait(a, 120, |t| {
        t["segments"][0]["pes"]
            .as_array()
            .is_some_and(|p| p.iter().map(|x| x.as_str().unwrap_or("")).eq(ordered))
            && t["segments"][0]["ad_pes"].to_string().contains(SYSTEM_IP)
    })
    .await?;
    let bgp = a
        .wait_state("/v1/bgp/evpn", 60, |v| {
            let s = v.to_string();
            s.contains("ES-Import") && s.contains("\"route_type\":4") && s.contains("esi-label")
        })
        .await?;
    log(format!("SR Linux's EVPN routes on NOS: {bgp}"));
    let es = srl_until(
        w,
        "show system network-instance ethernet-segments",
        60,
        |o| o.contains(ip_a),
    )
    .await?;
    log(format!("SR Linux ES: {es}"));
    // RFC 7432 §7.6: NOS's Type-4 carries a type 1 RD `<vtep>:0`.
    srl_until(
        w,
        "show network-instance default protocols bgp routes evpn route-type 4 summary",
        60,
        |o| o.contains(&format!("{ip_a}:0")),
    )
    .await?;

    log("DF agreement: one DF by the modulo rule, both sides report the same");
    anyhow::ensure!(t["segments"][0]["df_algorithm"] == "Modulo", "{t}");
    let (df_ip, other) = if nos_is_df() {
        (ip_a, SYSTEM_IP)
    } else {
        (SYSTEM_IP, ip_a)
    };
    // timer: df-wait 12s (NOS applies the election when its DF wait ends)
    fdb_wait(a, 40, |t| {
        t["segments"][0]["designated_forwarder"] == nos_is_df()
    })
    .await?;
    srl_until(
        w,
        "show system network-instance ethernet-segments",
        60,
        |o| o.contains(&format!("{df_ip} (DF)")) && !o.contains(&format!("{other} (DF)")),
    )
    .await?;

    log("failover: SR Linux's LAG member goes down, NOS is alone and DF; up again, the modulo result returns");
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            S,
            &["ip", "link", "set", "member2", "down"],
        )
        .await?;
    fdb_wait(a, 60, |t| {
        t["segments"][0]["pes"]
            .as_array()
            .is_some_and(|p| p.len() == 1)
            && t["segments"][0]["designated_forwarder"] == true
    })
    .await?;
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            S,
            &["ip", "link", "set", "member2", "up"],
        )
        .await?;
    fdb_wait(a, 90, |t| {
        t["segments"][0]["pes"]
            .as_array()
            .is_some_and(|p| p.len() == 2)
            && t["segments"][0]["designated_forwarder"] == nos_is_df()
    })
    .await?;

    log("aliasing: a static MAC on SR Linux's ES reaches NOS with the ESI");
    srl(
        w,
        &format!(
            "enter candidate\nset / network-instance mac-vrf-1 bridge-table static-mac mac {MAC_S} destination lag1.0\ncommit now"
        ),
    )
    .await?;
    fdb_wait(a, 60, |t| {
        t["macs"].as_array().is_some_and(|m| {
            m.iter()
                .any(|x| x["mac"] == MAC_S && x["source"] == "Remote" && x["esi"] == ESI)
        })
    })
    .await?;

    log("RFC 9785 preference: SR Linux 50000 against NOS 40000, then NOS 60000: both name the same DF");
    let es = "set / system network-instance protocols evpn ethernet-segments bgp-instance 1 ethernet-segment ES1 df-election algorithm";
    let out = srl(
        w,
        &format!(
            "enter candidate\n{es} type preference\n{es} preference-alg preference-value 50000\ncommit now"
        ),
    )
    .await?;
    anyhow::ensure!(
        out.contains("All changes have been committed"),
        "SR Linux: {out}"
    );
    for (nos_pref, nos_wins) in [(40000, false), (60000, true)] {
        let mut f = nos_flags_again.clone();
        f.extend(strings(&[
            "--port-aggregate-df-algorithm",
            "preference",
            "--port-aggregate-df-preference",
            &nos_pref.to_string(),
        ]));
        a.provision_flags(&f).await?;
        let (df_ip, other) = if nos_wins {
            (ip_a, SYSTEM_IP)
        } else {
            (SYSTEM_IP, ip_a)
        };
        fdb_wait(a, 40, |t| {
            t["segments"][0]["designated_forwarder"] == nos_wins
                && t["segments"][0]["df_algorithm"] == "Preference"
        })
        .await?;
        srl_until(
            w,
            "show system network-instance ethernet-segments",
            60,
            |o| o.contains(&format!("{df_ip} (DF)")) && !o.contains(&format!("{other} (DF)")),
        )
        .await?;
    }
    let _ = (bond, netns_a);
    Ok(())
}
