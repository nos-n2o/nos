//! `mirror` (#1777): SPAN, ERSPAN type II and III over IPv4 and IPv6 in a VRF
//! underlay, and the ACL `mirror` action, against `router-l` (Debian +
//! iproute2 + python3). `router-l` is both the frame source (`eth1`), the
//! SPAN destination (`eth3`, `eth4`) and the ERSPAN collector: a plain Linux
//! `erspan`/`ip6erspan` tunnel on the underlay link (`eth2`), an independent
//! decapsulator. What the tunnel device receives is the inner frame, so its
//! raw-socket counter and the kernel's RX counter prove the encapsulation.

use anyhow::{ensure, Context as _};
use nos_proto::schema::{Acl, AclAction, AclRule};
use nos_proto::{
    Config, ErspanVersion, Interface, InterfaceAddress, MirrorSession, MirrorSource, RoutingTable,
    Subinterface,
};
use reqwest::Method;
use serde_json::Value;

use super::l2_protect::{send_and_count, send_and_count_et, start_l, teardown, L};
use crate::router::{log, Router};
use crate::world::World;

const BCAST: &str = "ff:ff:ff:ff:ff:ff";
const SRC: &str = "0200000000";
const NOS4: &str = "10.77.0.1/30";
const NOS6: &str = "fd77::1/126";

fn addr(a: &str) -> InterfaceAddress {
    InterfaceAddress {
        address: a.parse().expect("literal"),
        label: None,
    }
}

fn session(name: &str) -> MirrorSession {
    MirrorSession {
        name: name.into(),
        sources: vec![MirrorSource {
            name: "eth1".into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn span(dest: &str) -> MirrorSession {
    MirrorSession {
        destination_interface: Some(dest.into()),
        ..session("s1")
    }
}

fn erspan(v6: bool, version: ErspanVersion) -> MirrorSession {
    let (l, r) = if v6 {
        ("fd77::1", "fd77::2")
    } else {
        ("10.77.0.1", "10.77.0.2")
    };
    MirrorSession {
        erspan_source: Some(l.into()),
        erspan_destination: Some(r.into()),
        erspan_routing_table: Some("mir".into()),
        erspan_id: 7,
        erspan_version: version,
        ..session("s1")
    }
}

/// Plain ports eth1, eth3, eth4 and eth2 in VRF `mir` with both families.
fn base(c: &mut Config) {
    c.routing_tables.retain(|t| t.name != "mir");
    c.routing_tables.push(RoutingTable {
        name: "mir".into(),
        ..Default::default()
    });
    c.interfaces
        .retain(|i| !["eth1", "eth2", "eth3", "eth4"].contains(&i.name.as_str()));
    for n in ["eth1", "eth3", "eth4"] {
        c.interfaces.push(Interface {
            name: n.into(),
            ..Default::default()
        });
    }
    c.interfaces.push(Interface {
        name: "eth2".into(),
        subinterfaces: vec![Subinterface {
            tag: 0,
            routing_table: Some("mir".into()),
            addresses: vec![addr(NOS4), addr(NOS6)],
            ..Default::default()
        }],
        ..Default::default()
    });
}

async fn set_sessions(a: &Router, sessions: Vec<MirrorSession>, acl: bool) -> anyhow::Result<()> {
    a.edit(|c| {
        base(c);
        c.mirror_sessions = sessions;
        c.acls.retain(|x| x.name != "m1");
        for i in &mut c.interfaces {
            i.acl_in = None;
        }
        if acl {
            c.acls.push(Acl {
                name: "m1".into(),
                default_action: AclAction::Permit,
                rules: vec![AclRule {
                    name: "r1".into(),
                    action: AclAction::Permit,
                    ethertype: Some("0x88b5".parse().expect("ethertype")),
                    mirror: Some("s2".into()),
                    ..Default::default()
                }],
            });
            for i in &mut c.interfaces {
                if i.name == "eth1" {
                    i.acl_in = Some("m1".into());
                }
            }
        }
        Ok(())
    })
    .await?;
    Ok(())
}

async fn rows(a: &Router) -> anyhow::Result<Value> {
    let (_, text) = a.rest(Method::GET, "/v1/mirror-session", None).await?;
    Ok(serde_json::from_str(&text)?)
}

async fn copied(a: &Router, session: &str) -> u64 {
    rows(a)
        .await
        .ok()
        .and_then(|v| {
            v.as_array().map(|r| {
                r.iter()
                    .filter(|x| x["session"] == session)
                    .map(|x| x["packets"].as_u64().unwrap_or(0))
                    .sum()
            })
        })
        .unwrap_or(0)
}

/// Starts (or replaces) the Linux collector tunnel on router-l.
async fn collector(w: &World, v6: bool, ver: u8) -> anyhow::Result<()> {
    let script = if v6 {
        format!(
            "ip link del ers6 2>/dev/null; ip -6 addr replace fd77::2/126 dev eth2 nodad; \
             ip link add ers6 type ip6erspan local fd77::2 remote fd77::1 key 7 erspan_ver {ver} seq && ip link set ers6 up"
        )
    } else {
        format!(
            "ip link del ers4 2>/dev/null; ip addr replace 10.77.0.2/30 dev eth2; \
             ip link add ers4 type erspan local 10.77.0.2 remote 10.77.0.1 key 7 erspan_ver {ver} seq && ip link set ers4 up"
        )
    };
    let (code, out) = w.dock.exec(L, &["sh", "-c", &script]).await?;
    ensure!(code == 0, "collector tunnel: {out}");
    Ok(())
}

async fn rx_packets(w: &World, dev: &str) -> anyhow::Result<u64> {
    let (_, out) = w.dock.exec(L, &["ip", "-s", "link", "show", dev]).await?;
    let mut lines = out
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("RX:"));
    lines.next();
    lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|n| n.parse().ok())
        .with_context(|| format!("no RX counter in: {out}"))
}

/// Sends 5 frames and checks what the tunnel `dev` decapsulated.
async fn erspan_step(w: &World, dev: &str, what: &str) -> anyhow::Result<()> {
    let a = w.a()?;
    // Warm-up: the first frames wait for the collector's ARP/ND.
    let _ = send_and_count(w, "eth1", dev, 3, 100, SRC, BCAST, false, 2).await?;
    let before = copied(a, "s1").await;
    let rx0 = rx_packets(w, dev).await?;
    let seen = send_and_count(w, "eth1", dev, 5, 100, "0200000010", BCAST, false, 4).await?;
    let rx1 = rx_packets(w, dev).await?;
    ensure!(
        seen.frames == 5 && seen.macs.len() == 5,
        "{what}: the collector's {dev} must decapsulate 5 inner frames: {seen:?}"
    );
    ensure!(
        rx1 - rx0 >= 5,
        "{what}: the kernel's RX counter moved {} (< 5)",
        rx1 - rx0
    );
    let after = copied(a, "s1").await;
    ensure!(
        after >= before + 5,
        "{what}: show mirror-session counted {} new packets",
        after - before
    );
    log(format!("{what}: ok"));
    Ok(())
}

pub async fn mirror(w: &mut World) -> anyhow::Result<()> {
    let w: &World = w;
    start_l(w, 4, false).await?;
    let res = steps(w).await;
    let res = match res {
        Err(e) => {
            let a = w.a()?;
            let tail = a.tail("mirror\\|erspan\\|l2 filter\\|acl ", 40).join("\n");
            let (_, l) = w
                .dock
                .exec(L, &["sh", "-c", "ip -s link; ip route; ip -6 route"])
                .await
                .unwrap_or_default();
            let acl = a
                .rest(Method::GET, "/v1/acl", None)
                .await
                .map_or_else(|e| e.to_string(), |r| r.1);
            Err(e.context(format!(
                "router-a log tail:\n{tail}\nacl: {acl}\nrouter-l:\n{l}"
            )))
        }
        ok => ok,
    };
    let down = async {
        w.a()?
            .edit(|c| {
                c.mirror_sessions.clear();
                c.acls.retain(|x| x.name != "m1");
                c.interfaces
                    .retain(|i| !["eth1", "eth2", "eth3", "eth4"].contains(&i.name.as_str()));
                c.routing_tables.retain(|t| t.name != "mir");
                Ok(())
            })
            .await?;
        teardown(w, &["eth1", "eth2", "eth3", "eth4"]).await
    }
    .await;
    res.and(down)
}

async fn steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;

    log("SPAN: eth1 both directions to eth3");
    set_sessions(a, vec![span("eth3")], false).await?;
    a.wait_state("/v1/mirror-session", 60, |j| {
        j.as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x["session"] == "s1" && x["destination"] == "eth3" && x["state"].is_null())
        })
    })
    .await?;
    let before = copied(a, "s1").await;
    let seen = send_and_count(w, "eth1", "eth3", 5, 50, SRC, BCAST, false, 3).await?;
    ensure!(
        seen.frames == 5 && seen.macs.len() == 5,
        "SPAN must copy the 5 frames to eth3: {seen:?}"
    );
    let after = copied(a, "s1").await;
    ensure!(
        after >= before + 5,
        "show mirror-session counted {} new packets",
        after - before
    );
    a.established().await?;

    log("ERSPAN type II over IPv4 in VRF mir");
    set_sessions(a, vec![erspan(false, ErspanVersion::Ii)], false).await?;
    collector(w, false, 1).await?;
    a.wait_state("/v1/mirror-session", 60, |j| {
        j.as_array().is_some_and(|r| {
            r.iter().any(|x| {
                x["session"] == "s1" && x["state"].is_null() && x["destination"].is_string()
            })
        })
    })
    .await?;
    erspan_step(w, "ers4", "erspan II ipv4").await?;

    log("ERSPAN type III over IPv4");
    set_sessions(a, vec![erspan(false, ErspanVersion::Iii)], false).await?;
    collector(w, false, 2).await?;
    a.wait_state("/v1/mirror-session", 60, |j| {
        j.as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x["session"] == "s1" && x["state"].is_null())
        })
    })
    .await?;
    erspan_step(w, "ers4", "erspan III ipv4").await?;

    log("ip6erspan over IPv6 in VRF mir");
    set_sessions(a, vec![erspan(true, ErspanVersion::Ii)], false).await?;
    collector(w, true, 1).await?;
    a.wait_state("/v1/mirror-session", 60, |j| {
        j.as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x["session"] == "s1" && x["state"].is_null())
        })
    })
    .await?;
    erspan_step(w, "ers6", "ip6erspan II").await?;

    log("ACL mirror: only the matched ethertype is copied");
    let mut s2 = session("s2");
    s2.sources = vec![MirrorSource {
        name: "eth3".into(),
        direction: nos_proto::MirrorDirection::Out,
    }];
    s2.destination_interface = Some("eth4".into());
    set_sessions(a, vec![s2], true).await?;
    a.wait_state("/v1/acl", 60, |j| {
        j.as_array().is_some_and(|r| !r.is_empty())
    })
    .await?;
    a.wait_state("/v1/mirror-session", 60, |j| {
        j.as_array().is_some_and(|r| {
            r.iter()
                .any(|x| x["session"] == "s2" && x["state"].is_null())
        })
    })
    .await?;
    let hit = send_and_count(w, "eth1", "eth4", 4, 50, SRC, BCAST, false, 3).await?;
    ensure!(
        hit.frames == 4,
        "the matched ethertype must be mirrored: {hit:?}"
    );
    let miss = send_and_count_et(w, "eth1", "eth4", 4, 50, SRC, BCAST, false, 3, "88b6").await?;
    ensure!(
        miss.frames == 0,
        "another ethertype must not be mirrored: {miss:?}"
    );

    log("removal: no session, no copy");
    set_sessions(a, vec![], false).await?;
    a.wait_state("/v1/mirror-session", 60, |j| {
        j.as_array().is_some_and(Vec::is_empty)
    })
    .await?;
    let gone = send_and_count(w, "eth1", "eth4", 3, 50, SRC, BCAST, false, 2).await?;
    ensure!(
        gone.frames == 0,
        "a removed session must stop copying: {gone:?}"
    );
    a.established().await
}
