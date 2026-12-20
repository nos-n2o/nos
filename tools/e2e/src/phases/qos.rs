//! `qos` (#1804): router-a forwards ICMP from router-b between two veths
//! (`eth1` in, `eth2` out, `10.99.0.0/24` is a black hole behind router-b).
//! A `qos-profile` on both ports classifies by DSCP on `eth1`'s ingress,
//! schedules and shapes on `eth2`'s egress, and rewrites the DSCP of one
//! class. Oracles: the kernel (`tc`), the `GET /v1/capture` tap on `eth2`
//! (the DSCP actually on the wire) and the per-class counters of
//! `GET /v1/qos`. The wait is the `qos-applied` event, never a delay.

use anyhow::{ensure, Context as _};
use nos_proto::schema::{
    Acl, AclAction, AclProtocol, AclRule, QosClass, QosInterface, QosProfile, QosRemark,
    QosScheduler, QosTrust,
};
use nos_proto::{Config, Interface};
use reqwest::Method;
use serde_json::Value;

use super::capture::{open, parse_pcapng};
use crate::consts::NETNS_HELPER_IMAGE;
use crate::router::{log, Router};
use crate::world::World;

/// A black hole behind router-b: forwarded by router-a, never answered.
const FAR: &str = "10.99.0.1";

fn profile() -> QosProfile {
    QosProfile {
        name: "edge".into(),
        trust: QosTrust::Dscp,
        classes: vec![
            QosClass {
                id: 7,
                scheduler: QosScheduler::Strict,
                ..QosClass::default()
            },
            QosClass {
                id: 5,
                weight: Some(4),
                shaper_rate: Some(100_000),
                shaper_burst: Some(20_000),
                ..QosClass::default()
            },
        ],
        port_shaper_rate: Some(900_000),
        port_shaper_burst: Some(100_000),
        // DSCP 46 is class 5 by default (46 / 8); it leaves as DSCP 10.
        remarks: vec![QosRemark {
            class: 5,
            value: 10,
        }],
        interfaces: ["eth1", "eth2"]
            .iter()
            .map(|n| QosInterface { name: (*n).into() })
            .collect(),
        ..QosProfile::default()
    }
}

fn plain(c: &mut Config) {
    c.interfaces
        .retain(|i| i.name != "eth1" && i.name != "eth2");
    for n in ["eth1", "eth2"] {
        c.interfaces.push(Interface {
            name: n.into(),
            ..Default::default()
        });
    }
}

async fn sh(w: &World, router: &str, script: &str) -> anyhow::Result<(i64, String)> {
    w.dock.exec_root(router, &["sh", "-c", script]).await
}

/// A shell in `router`'s netns from the privileged helper (it can write `/proc/sys`).
async fn netns_sh(w: &World, router: &str, script: &str) -> anyhow::Result<String> {
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, router, &["sh", "-c", script])
        .await
}

/// Router-b stamps every packet it sends out of `eth1` with this DSCP (the
/// image's busybox `ping` has no `-Q`).
async fn set_dscp(w: &World, dscp: u8) -> anyhow::Result<()> {
    let tos = u32::from(dscp) << 2;
    netns_sh(
        w,
        "router-b",
        &format!(
            "tc qdisc replace dev eth1 clsact; tc filter del dev eth1 egress prio 1; \
             tc filter add dev eth1 egress prio 1 protocol ip matchall \
             action pedit munge ip tos set {tos} retain 0xfc pipe action csum ip4h"
        ),
    )
    .await
    .map(drop)
}

async fn tc(w: &World, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = vec!["tc"];
    cmd.extend_from_slice(args);
    w.dock.in_netns(NETNS_HELPER_IMAGE, "router-a", &cmd).await
}

/// `packets` of class `class` on `eth2` in `GET /v1/qos`.
async fn class_packets(a: &Router, class: u64) -> anyhow::Result<u64> {
    let (_, body) = a.rest(Method::GET, "/v1/qos", None).await?;
    let j: Value = serde_json::from_str(&body)?;
    j["interfaces"]
        .as_array()
        .and_then(|i| i.iter().find(|x| x["interface"] == "eth2"))
        .and_then(|x| x["classes"].as_array())
        .and_then(|c| c.iter().find(|x| x["class"] == class))
        .and_then(|x| x["packets"].as_u64())
        .with_context(|| format!("no class {class} of eth2 in {body}"))
}

/// Two pings of DSCP `dscp` from router-b, captured on `eth2`:
/// the TOS byte of each forwarded request.
async fn forwarded_tos(w: &World, dscp: u8) -> anyhow::Result<Vec<u8>> {
    set_dscp(w, dscp).await?;
    let a = w.a()?;
    let client = a.rest.stream_client().await?;
    let filter = format!("proto icmp and host {FAR}");
    let resp = open(
        a,
        &client,
        &[("interface", "eth2"), ("filter", &filter), ("count", "2")],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    // The headers came after the tap was armed: the stimulus can go now.
    let ping = format!("ping -c 2 -W 1 {FAR} || true");
    sh(w, "router-b", &ping).await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    ensure!(pkts.len() == 2, "{} packets, want 2", pkts.len());
    pkts.iter()
        .map(|p| {
            ensure!(p.data.len() > 34, "short frame");
            ensure!(
                p.data[14] >> 4 == 4 && p.data[30..34] == [10, 99, 0, 1],
                "not our ping"
            );
            Ok(p.data[15])
        })
        .collect()
}

pub async fn qos(w: &mut World) -> anyhow::Result<()> {
    let (a, _) = (w.a()?, w.b()?);
    w.link_veths().await?;
    a.edit(|c| {
        plain(c);
        Ok(())
    })
    .await?;
    // Addresses and routes by `ip`: NOS leaves what it did not add alone.
    let (code, out) = sh(
        w,
        "router-a",
        "ip link set eth1 up; ip link set eth2 up; \
         ip addr replace 10.77.3.1/29 dev eth1; ip addr replace 10.78.3.1/29 dev eth2; \
         ip route replace 10.99.0.1/32 via 10.78.3.2",
    )
    .await?;
    ensure!(code == 0, "router-a setup: {out}");
    netns_sh(w, "router-a", "echo 1 > /proc/sys/net/ipv4/ip_forward").await?;
    // router-b: the far address is reached through router-a's `eth1`.
    let (code, out) = sh(
        w,
        "router-b",
        "ip link set eth1 up; ip link set eth2 up; ip addr replace 10.77.3.2/29 dev eth1; \
         ip addr replace 10.78.3.2/29 dev eth2; ip route replace 10.99.0.1/32 via 10.77.3.1",
    )
    .await?;
    ensure!(code == 0, "router-b setup: {out}");

    log("qos-profile on eth1 and eth2: applied, read back from the kernel");
    let cur = a.events.cursor();
    a.edit(|c| {
        plain(c);
        c.qos_profiles = vec![profile()];
        Ok(())
    })
    .await?;
    for i in ["eth1", "eth2"] {
        a.events
            .next(cur, &format!("qos-applied {i}"), 90, |e| {
                crate::events::milestone_matches(
                    e,
                    "qos-applied",
                    &[("interface".into(), i.into())],
                )
            })
            .await?;
    }
    let (_, body) = a.rest(Method::GET, "/v1/qos", None).await?;
    let j: Value = serde_json::from_str(&body)?;
    let eth2 = j["interfaces"]
        .as_array()
        .and_then(|i| i.iter().find(|x| x["interface"] == "eth2"))
        .with_context(|| format!("no eth2 in {body}"))?;
    ensure!(
        eth2["applied"] == true && eth2["trust"] == "dscp" && eth2["port_shaper_rate"] == 900_000,
        "{eth2}"
    );
    let qdisc = tc(w, &["qdisc", "show", "dev", "eth2"]).await?;
    ensure!(
        qdisc.contains("qdisc ets") && qdisc.matches("qdisc tbf").collect::<Vec<_>>().len() == 2,
        "{qdisc}"
    );
    ensure!(qdisc.contains("bands 8 strict 1"), "{qdisc}");
    let ingress = tc(w, &["filter", "show", "dev", "eth1", "ingress"]).await?;
    ensure!(
        ingress.contains("pref 9") && ingress.contains("priority :5"),
        "{ingress}"
    );
    let egress = tc(w, &["filter", "show", "dev", "eth2", "egress"]).await?;
    ensure!(
        egress.contains("pref 21")
            && egress.contains("pref 22")
            && egress.contains("handle 0x6000000"),
        "{egress}"
    );

    log("DSCP 46 is class 5 and leaves with DSCP 10; the class counter moves");
    let tos = forwarded_tos(w, 46).await?;
    ensure!(
        tos.iter().all(|t| *t == 10 << 2),
        "TOS on the wire: {tos:x?}"
    );
    ensure!(
        class_packets(a, 5).await? == 2,
        "class 5 counts the two pings"
    );

    log("DSCP 0 is class 0 and is not rewritten");
    let tos = forwarded_tos(w, 0).await?;
    ensure!(tos.iter().all(|t| *t == 0), "TOS on the wire: {tos:x?}");
    ensure!(class_packets(a, 5).await? == 2, "class 5 is unchanged");
    ensure!(class_packets(a, 0).await? >= 2, "class 0 counts the pings");

    log("an ACL set-class on eth1 wins over the DSCP: class 3, no rewrite");
    a.edit(|c| {
        plain(c);
        c.qos_profiles = vec![profile()];
        c.acls = vec![Acl {
            name: "qos-acl".into(),
            default_action: AclAction::Permit,
            rules: vec![AclRule {
                name: "icmp".into(),
                action: AclAction::Permit,
                protocol: Some(AclProtocol::Icmp),
                set_class: Some(3),
                ..Default::default()
            }],
        }];
        for i in &mut c.interfaces {
            if i.name == "eth1" {
                i.acl_in = Some("qos-acl".into());
            }
        }
        Ok(())
    })
    .await?;
    crate::poll::until(60, "the ACL entry filter is on eth1's ingress", || async {
        let shown = tc(w, &["filter", "show", "dev", "eth1", "ingress"]).await?;
        Ok(shown.contains("goto chain").then_some(()))
    })
    .await?;
    let tos = forwarded_tos(w, 46).await?;
    ensure!(tos.iter().all(|t| *t == 0xb8), "TOS on the wire: {tos:x?}");
    ensure!(
        class_packets(a, 3).await? == 2,
        "class 3 counts the two pings"
    );
    ensure!(class_packets(a, 5).await? == 2, "class 5 did not move");

    log("removing the profile removes the qdiscs and the filters");
    a.edit(|c| {
        c.qos_profiles.clear();
        Ok(())
    })
    .await?;
    crate::poll::until(60, "the ets qdisc is gone from eth2", || async {
        let q = tc(w, &["qdisc", "show", "dev", "eth2"]).await?;
        Ok((!q.contains("ets")).then_some(()))
    })
    .await?;
    let ingress = tc(w, &["filter", "show", "dev", "eth1", "ingress"]).await?;
    ensure!(!ingress.contains("pref 9"), "{ingress}");
    Ok(())
}
