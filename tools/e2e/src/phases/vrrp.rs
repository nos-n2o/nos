//! `vrrp` (#1766): `nos-vrrpd` on a LAN shared by both routers and a host.

use anyhow::{bail, Context};
use serde_json::Value;

use crate::consts::*;
use crate::router::{log, Router};
use crate::world::World;

const VRID: u8 = 10;
const VMAC4: &str = "00:00:5e:00:01:0a";
const VMAC6: &str = "00:00:5e:00:02:0a";
const VIP4: &str = "198.18.60.100";
const VIP6: &str = "2001:db8:60::100";
const BD_VRID: u8 = 20;
const BD_VMAC: &str = "00:00:5e:00:01:14";

async fn host_sh(w: &World, script: &str) -> anyhow::Result<(i64, String)> {
    w.dock.exec(VRRP_HOST, &["sh", "-c", script]).await
}

async fn netns(w: &World, router: &str, cmd: &[&str]) -> anyhow::Result<String> {
    w.dock.in_netns(NETNS_HELPER_IMAGE, router, cmd).await
}

/// The rows of `show vrrp` for our group, as `(family, state)`.
fn states(v: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["vrid"] == VRID)
        .map(|r| {
            (
                r["family"].as_str().unwrap_or_default().to_string(),
                r["state"].as_str().unwrap_or_default().to_lowercase(),
            )
        })
        .collect();
    out.sort();
    out
}

async fn wait_vrrp(r: &Router, want: &str, secs: u64) -> anyhow::Result<Value> {
    let w2 = want.to_string();
    r.wait_state("/v1/vrrp", secs, move |v| {
        let s = states(v);
        s.len() == 2 && s.iter().all(|(_, st)| *st == w2)
    })
    .await
    .with_context(|| format!("{}: vrrp group {VRID} not all {want}", r.name()))
}

/// Router `name`'s LAN config: `eth1` untagged in `rt1` with `ip4`/`ip6`, a
/// group with both virtual addresses; router-a also tracks `eth2`.
fn lan(
    c: &mut nos_proto::Config,
    ip4: &str,
    ip6: &str,
    priority: u8,
    track: bool,
) -> anyhow::Result<()> {
    use nos_proto::schema::{InterfaceAddress, Subinterface, VrrpGroup, VrrpTrackInterface};
    c.interfaces
        .retain(|i| i.name != "eth1" && i.name != "eth2");
    let addr = |s: &str| -> anyhow::Result<InterfaceAddress> {
        Ok(InterfaceAddress {
            address: s.parse()?,
            label: None,
        })
    };
    c.interfaces.push(nos_proto::Interface {
        name: "eth1".into(),
        subinterfaces: vec![Subinterface {
            tag: 0,
            routing_table: Some("rt1".into()),
            addresses: vec![addr(ip4)?, addr(ip6)?],
            vrrp_groups: vec![VrrpGroup {
                vrid: VRID,
                priority,
                virtual_addresses: vec![VIP4.parse()?, VIP6.parse()?],
                track_interfaces: if track {
                    vec![VrrpTrackInterface {
                        interface: "eth2".into(),
                        decrement: 150,
                    }]
                } else {
                    Vec::new()
                },
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    if track {
        c.interfaces.push(nos_proto::Interface {
            name: "eth2".into(),
            ..Default::default()
        });
    }
    Ok(())
}

/// The MAC `arping` reports for `ip` from the host.
async fn arping(w: &World, ip: &str) -> anyhow::Result<String> {
    let (code, out) = host_sh(w, &format!("arping -c 2 -w 3 -I eth0 {ip}")).await?;
    if code != 0 {
        bail!("arping {ip} failed: {out}");
    }
    Ok(out.to_lowercase())
}

async fn has_addr(w: &World, router: &str, ip: &str) -> anyhow::Result<bool> {
    Ok(netns(w, router, &["ip", "-br", "addr"]).await?.contains(ip))
}

/// `eth1.0` vrid `VRID` IPv4 became active (the typed twin of the log line, #2035).
fn b_active_ev(e: &nos_proto::TelemetryEvent) -> bool {
    matches!(&e.kind, nos_proto::EventKind::VrrpStateChanged { interface, vrid, family, state }
        if interface == "eth1.0" && *vrid == VRID && family == "ipv4" && state == "active")
}

async fn wait_addr(w: &World, router: &str, ip: &str, on: bool) -> anyhow::Result<()> {
    crate::poll::until(20, &format!("{router}: {ip} present={on}"), || async {
        Ok((has_addr(w, router, ip).await? == on).then_some(()))
    })
    .await
}

pub async fn vrrp(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    log("a LAN with both routers and a host, plus a tracked link on router-a");
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    for net in [NET_VRRP, NET_VRRP_TRACK] {
        if !w.dock.network_exists(net).await {
            w.dock.network_create(net, &[], false).await?;
        }
    }
    w.dock.network_connect(NET_VRRP, "router-a").await;
    w.dock.network_connect(NET_VRRP, "router-b").await;
    w.dock.network_connect(NET_VRRP_TRACK, "router-a").await;
    for (router, dev) in [
        ("router-a", "eth1"),
        ("router-b", "eth1"),
        ("router-a", "eth2"),
    ] {
        netns(w, router, &["ip", "addr", "flush", "dev", dev]).await?;
        let v6 = format!("echo 0 > /proc/sys/net/ipv6/conf/{dev}/disable_ipv6");
        netns(w, router, &["sh", "-c", &v6]).await?;
    }
    w.dock.start_host(VRRP_HOST, HOST_IMAGE, NET_VRRP).await?;
    netns(
        w,
        VRRP_HOST,
        &[
            "sh",
            "-c",
            "echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6",
        ],
    )
    .await?;
    let (code, out) = host_sh(
        w,
        "set -e; ip addr flush dev eth0; \
         ip addr add 198.18.60.10/24 dev eth0; ip addr add 2001:db8:60::10/64 dev eth0 nodad",
    )
    .await?;
    if code != 0 {
        bail!("host setup: {out}");
    }

    a.edit(|c| lan(c, "198.18.60.2/24", "2001:db8:60::2/64", 200, true))
        .await?;
    b.edit(|c| lan(c, "198.18.60.3/24", "2001:db8:60::3/64", 100, false))
        .await?;

    log("router-a (200) is active for both families, router-b (100) backup");
    wait_vrrp(a, "active", 30).await?;
    wait_vrrp(b, "backup", 30).await?;
    wait_addr(w, "router-a", VIP4, true).await?;
    wait_addr(w, "router-a", VIP6, true).await?;
    if has_addr(w, "router-b", VIP4).await? {
        bail!("router-b holds {VIP4} while backup");
    }
    let links = netns(w, "router-a", &["ip", "-br", "link"]).await?;
    if !links.contains(VMAC4) || !links.contains(VMAC6) {
        bail!("router-a has no macvlan with the VMACs: {links}");
    }

    log("the host resolves the virtual address to the VMAC");
    let mac = arping(w, VIP4).await?;
    if !mac.contains(VMAC4) {
        bail!("arping {VIP4} answered by {mac}, not {VMAC4}");
    }

    log("accept-mode off: a ping of the virtual address is dropped and counted");
    let (code, _) = host_sh(w, &format!("ping -c 2 -W 1 {VIP4}")).await?;
    if code == 0 {
        bail!("{VIP4} answered a ping with accept-mode off");
    }
    a.wait_state("/v1/vrrp", 20, |v| {
        v.as_array().into_iter().flatten().any(|r| {
            r["vrid"] == VRID && r["family"] == "ipv4" && r["accept_drops"].as_u64() > Some(0)
        })
    })
    .await
    .context("accept_drops never counted the pings")?;

    log("accept-mode on: the virtual address answers");
    a.edit(|c| {
        for i in &mut c.interfaces {
            for s in &mut i.subinterfaces {
                for g in &mut s.vrrp_groups {
                    g.accept_mode = true;
                }
            }
        }
        Ok(())
    })
    .await?;
    let mut ok = false;
    for _ in 0..15 {
        if host_sh(w, &format!("ping -c 1 -W 1 {VIP4}")).await?.0 == 0 {
            ok = true;
            break;
        }
    }
    if !ok {
        bail!("{VIP4} does not answer with accept-mode on");
    }

    log("graceful stop of router-a's nos-vrrpd: router-b takes over at once, router-a preempts back");
    let cur = b.events.cursor();
    w.dock
        .signal_process("router-a", "nos-vrrpd", "-INT")
        .await?;
    b.events
        .next(cur, "router-b vrrp active", 20, b_active_ev)
        .await?;
    wait_vrrp(a, "active", 40).await?;
    wait_vrrp(b, "backup", 20).await?;

    log("the tracked link goes down: router-a drops to 50, router-b takes over");
    let cur = b.events.cursor();
    a.edit(|c| {
        if let Some(i) = c.interfaces.iter_mut().find(|i| i.name == "eth2") {
            i.shutdown = true;
        }
        Ok(())
    })
    .await?;
    b.events
        .next(cur, "router-b vrrp active", 30, b_active_ev)
        .await?;
    wait_vrrp(b, "active", 20).await?;
    wait_vrrp(a, "backup", 20).await?;
    wait_addr(w, "router-b", VIP4, true).await?;
    wait_addr(w, "router-a", VIP4, false).await?;
    let neigh = host_sh(w, &format!("ip neigh show {VIP4}")).await?.1;
    if !neigh.to_lowercase().contains(VMAC4) {
        bail!("the host's entry for {VIP4} is not the VMAC after the move: {neigh}");
    }
    let mac = arping(w, VIP4).await?;
    if !mac.contains(VMAC4) {
        bail!("after takeover arping {VIP4} answered by {mac}");
    }

    log("the link comes back: router-a preempts");
    a.edit(|c| {
        if let Some(i) = c.interfaces.iter_mut().find(|i| i.name == "eth2") {
            i.shutdown = false;
        }
        Ok(())
    })
    .await?;
    wait_vrrp(a, "active", 30).await?;
    wait_vrrp(b, "backup", 20).await?;
    wait_addr(w, "router-a", VIP4, true).await?;

    broadcast_domain(w, a).await?;

    for r in [a, b] {
        r.edit(|c| {
            c.interfaces
                .retain(|i| i.name != "eth1" && i.name != "eth2");
            c.broadcast_domains.retain(|d| d.name != VRRP_DOMAIN);
            c.switching_profiles.retain(|p| p.name != "sp-vrrp");
            Ok(())
        })
        .await?;
    }
    w.dock.container_remove(VRRP_HOST).await;
    for (net, router) in [
        (NET_VRRP, "router-a"),
        (NET_VRRP, "router-b"),
        (NET_VRRP_TRACK, "router-a"),
    ] {
        w.dock.network_disconnect(net, router).await;
    }
    for net in [NET_VRRP, NET_VRRP_TRACK] {
        w.dock.network_remove(net).await;
    }
    Ok(())
}

/// A group on a broadcast domain's SVI (owner decision A2): the VMAC becomes a
/// local FDB entry of the bridge, and an anycast gateway MAC on the same
/// domain is refused at commit.
async fn broadcast_domain(w: &World, a: &Router) -> anyhow::Result<()> {
    use nos_proto::schema::{BroadcastDomain, InterfaceAddress, VrrpGroup};
    log("a group on a broadcast domain SVI: its VMAC is local to the bridge");
    a.edit(|c| {
        c.broadcast_domains.push(BroadcastDomain {
            name: VRRP_DOMAIN.into(),
            routing_table: Some("rt1".into()),
            addresses: vec![InterfaceAddress {
                address: "198.18.61.2/24".parse()?,
                label: None,
            }],
            vrrp_groups: vec![VrrpGroup {
                vrid: BD_VRID,
                virtual_addresses: vec!["198.18.61.1".parse()?],
                ..Default::default()
            }],
            ..Default::default()
        });
        // A bridge without a port has no carrier: eth2 (done with tracking)
        // becomes its untagged member.
        c.switching_profiles.push(nos_proto::SwitchingProfile {
            name: "sp-vrrp".into(),
            members: vec![nos_proto::SwitchingProfileMember {
                broadcast_domain: VRRP_DOMAIN.into(),
                tag: nos_proto::VlanTag::Untagged,
                ..Default::default()
            }],
            ..Default::default()
        });
        if let Some(i) = c.interfaces.iter_mut().find(|i| i.name == "eth2") {
            i.switching_profile = Some("sp-vrrp".into());
        }
        Ok(())
    })
    .await?;
    a.wait_state("/v1/vrrp", 30, |v| {
        v.as_array().into_iter().flatten().any(|r| {
            r["vrid"] == BD_VRID
                && r["state"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("active"))
        })
    })
    .await?;
    let fdb = crate::poll::until(15, "the virtual MAC in the bridge fdb", || async {
        let out = netns(w, "router-a", &["bridge", "fdb", "show"]).await?;
        Ok(out.contains(BD_VMAC).then_some(out))
    })
    .await
    .unwrap_or_default();
    if !fdb
        .lines()
        .any(|l| l.contains(BD_VMAC) && l.contains("permanent"))
    {
        bail!("no local FDB entry for {BD_VMAC} on the domain bridge: {fdb}");
    }

    log("an anycast gateway MAC on the same domain is refused at commit");
    let refused = a
        .edit(|c| {
            let d = c
                .broadcast_domains
                .iter_mut()
                .find(|d| d.name == VRRP_DOMAIN)
                .context("no vrrp domain")?;
            d.anycast_gateway_mac = Some("02:00:5e:10:00:09".parse().map_err(anyhow::Error::msg)?);
            Ok(())
        })
        .await;
    match refused {
        Err(e) if format!("{e:#}").contains("exclude each other") => Ok(()),
        other => bail!("expected anycast-gateway-mac + vrrp-group refused: {other:?}"),
    }
}
