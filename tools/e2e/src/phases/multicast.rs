//! Routed multicast (#1827, #1830): `nos-mrouted` against real kernels.
//! router-b's netns plays the hosts (`mcast_host.py`, hand-built frames on
//! its ends of the veths), router-a (and router-c) route.
//!
//! Layout of `mroute`: two veths router-a `eth1`/`eth2` <-> router-b
//! `eth1`/`eth2`. router-a has `eth1` (receivers, 10.88.1.5/24, fd88:1::5/64)
//! and `eth2` (source side, 10.88.2.1/24, fd88:2::1/64) in `rt1` with IGMP
//! and MLD on. router-b's `eth2` sends the stream from 10.88.2.9, its `eth1`
//! reports and counts.

use std::time::Duration;

use anyhow::bail;
use nos_proto::{Interface, InterfaceAddress, MulticastInterface, MulticastRouting, Subinterface};
use serde_json::Value;

use crate::consts::PYTHON_HELPER_IMAGE;
use crate::router::{log, Router};
use crate::world::World;

const HOST: &str = include_str!("mcast_host.py");
pub(super) const GROUP: &str = "232.1.1.1";
pub(super) const SOURCE: &str = "10.88.2.9";
pub(super) const GROUP_V6: &str = "ff3e::1:1";

fn addr(a: &str) -> InterfaceAddress {
    InterfaceAddress {
        address: a.parse().expect("constant"),
        label: None,
    }
}

/// `name` tag 0 in `rt1` with `addrs` and `m`.
pub(super) fn link(name: &str, addrs: &[&str], m: MulticastInterface) -> Interface {
    Interface {
        name: name.to_string(),
        subinterfaces: vec![Subinterface {
            tag: 0,
            addresses: addrs.iter().map(|a| addr(a)).collect(),
            routing_table: Some("rt1".into()),
            multicast: m,
            ..Subinterface::default()
        }],
        ..Interface::default()
    }
}

/// IGMP and MLD on, plus `pim`.
pub(super) fn mcast(pim: bool) -> MulticastInterface {
    let mut m = MulticastInterface {
        igmp: true,
        mld: true,
        ..MulticastInterface::default()
    };
    m.pim.enabled = pim;
    m.pim.hello_interval = Some(5);
    m.pim.join_prune_interval = Some(10);
    m
}

/// Turns multicast routing on in `rt1` and adds `links` (replacing any of
/// the same name).
pub(super) async fn enable(
    r: &Router,
    links: Vec<Interface>,
    routing: MulticastRouting,
) -> anyhow::Result<()> {
    r.edit(|c| {
        let t = c
            .routing_tables
            .iter_mut()
            .find(|t| t.name == "rt1")
            .ok_or_else(|| anyhow::anyhow!("no rt1"))?;
        t.multicast_routing = MulticastRouting {
            enabled: true,
            ..routing
        };
        for l in links {
            c.interfaces.retain(|i| i.name != l.name);
            c.interfaces.push(l);
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// Runs `mcast_host.py <args>` in `router`'s netns.
pub(super) async fn host(w: &World, router: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = vec!["python3", "-c", HOST];
    cmd.extend_from_slice(args);
    w.dock.in_netns(PYTHON_HELPER_IMAGE, router, &cmd).await
}

/// Sends `n` packets from `src` on `tx` while counting on `rx`; returns
/// (received, last TTL).
pub(super) async fn stream(
    w: &World,
    tx: (&str, &str),
    rx: (&str, &str),
    src: &str,
    group: &str,
    n: u32,
) -> anyhow::Result<(u32, u8)> {
    let n_s = n.to_string();
    // The sender paces at 50 pps but opens a socket per frame: give the
    // counter twice the nominal time, plus the 2 s head start.
    let secs = (f64::from(n) / 25.0 + 5.0).to_string();
    let count_args = ["count", rx.1, group, secs.as_str()];
    let counter = host(w, rx.0, &count_args);
    let sender = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        host(w, tx.0, &["send", tx.1, src, group, &n_s, "8"]).await
    };
    let (got, _) = tokio::try_join!(counter, sender)?;
    let line = got
        .lines()
        .find(|l| l.starts_with("got "))
        .unwrap_or_default()
        .to_string();
    let mut it = line.split_whitespace();
    let count: u32 = it.nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    let ttl: u8 = it.nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    log(format!(
        "stream {src} -> {group}: {count} of {n} received, ttl {ttl}"
    ));
    Ok((count, ttl))
}

pub(super) fn has_group(v: &Value, iface: &str, group: &str) -> bool {
    v.as_array().is_some_and(|a| {
        a.iter()
            .any(|e| e["interface"] == iface && e["group"] == group)
    })
}

/// `mroute` (#1827): IGMP/MLD router side and `(S,G)` forwarding without
/// PIM on router-a.
pub async fn mroute(w: &mut World) -> anyhow::Result<()> {
    w.ensure_veth("eth1").await?;
    w.ensure_veth("eth2").await?;
    // router-b's ends are hosts NOS does not manage: bring them up (carrier,
    // so router-a's IPv6 link-local address leaves DAD).
    w.set_link("router-b", "eth1", true).await?;
    w.set_link("router-b", "eth2", true).await?;
    let a = w.a()?;
    enable(
        a,
        vec![
            link("eth1", &["10.88.1.5/24", "fd88:1::5/64"], mcast(false)),
            link("eth2", &["10.88.2.1/24", "fd88:2::1/64"], mcast(false)),
        ],
        MulticastRouting::default(),
    )
    .await?;
    // Both links come up as querier for both families.
    a.wait_state("/v1/multicast/interfaces", 60, |v| {
        v.as_array().is_some_and(|a| {
            a.iter()
                .filter(|e| {
                    e["querier"] == true && (e["interface"] == "eth1" || e["interface"] == "eth2")
                })
                .count()
                == 4
        })
    })
    .await?;
    log("router-a: querier on eth1 and eth2, IPv4 and IPv6");

    // IGMPv3 INCLUDE (S,G) report: membership over REST.
    host(
        w,
        "router-b",
        &["igmp3", "eth1", "10.88.1.2", GROUP, SOURCE],
    )
    .await?;
    let v = a
        .wait_state("/v1/multicast/membership", 20, |v| {
            has_group(v, "eth1", GROUP)
        })
        .await?;
    log(format!("router-a: membership {v}"));

    // The stream: NOCACHE, then an entry eth2 -> eth1, every packet with TTL - 1.
    let base = a.count("mroute installed");
    let (got, ttl) = stream(
        w,
        ("router-b", "eth2"),
        ("router-b", "eth1"),
        SOURCE,
        GROUP,
        100,
    )
    .await?;
    a.wait_new(
        "mroute installed table=rt1 group=232.1.1.1 source=10.88.2.9 iif=eth2 oifs=eth1",
        base,
        10,
    )
    .await?;
    let v = a
        .wait_state("/v1/mroute", 20, |v| {
            v.as_array().is_some_and(|a| {
                a.iter()
                    .any(|e| e["group"] == GROUP && e["iif"] == "eth2" && e["oifs"][0] == "eth1")
            })
        })
        .await?;
    log(format!("router-a: mroute {v}"));
    // The first packet waits in the kernel's unresolved queue: none is lost.
    if got < 98 || ttl != 7 {
        bail!("router-b got {got} of 100 packets with ttl {ttl} (want 100 with ttl 7)");
    }

    // Leave (router-a is still the querier: it sends the group-and-source
    // query and the source times out after the last member query time).
    host(
        w,
        "router-b",
        &["igmp3-leave", "eth1", "10.88.1.2", GROUP, SOURCE],
    )
    .await?;
    a.wait_state("/v1/multicast/membership", 30, |v| {
        !has_group(v, "eth1", GROUP)
    })
    .await?;

    // A foreign querier with a lower address wins the election.
    host(w, "router-b", &["igmp-query", "eth1", "10.88.1.2"]).await?;
    a.wait_state("/v1/multicast/interfaces", 20, |v| {
        v.as_array().is_some_and(|a| {
            a.iter().any(|e| {
                e["interface"] == "eth1"
                    && e["ipv6"] == false
                    && e["querier"] == false
                    && e["querier_address"] == "10.88.1.2"
            })
        })
    })
    .await?;
    log("router-a: 10.88.1.2 is the querier on eth1");

    // IGMPv2 compatibility for a non-SSM group.
    host(w, "router-b", &["igmp2", "eth1", "10.88.1.3", "239.9.9.9"]).await?;
    a.wait_state("/v1/multicast/membership", 20, |v| {
        v.as_array().is_some_and(|a| {
            a.iter()
                .any(|e| e["group"] == "239.9.9.9" && e["version"] == 2)
        })
    })
    .await?;
    log("router-a: 239.9.9.9 in IGMPv2 compatibility mode");

    // One MLDv2 group with its stream.
    host(
        w,
        "router-b",
        &["mld2", "eth1", "fe80::b1", GROUP_V6, "fd88:2::9"],
    )
    .await?;
    a.wait_state("/v1/multicast/membership", 20, |v| {
        has_group(v, "eth1", GROUP_V6)
    })
    .await?;
    let (got6, hlim) = stream(
        w,
        ("router-b", "eth2"),
        ("router-b", "eth1"),
        "fd88:2::9",
        GROUP_V6,
        50,
    )
    .await?;
    if got6 < 48 || hlim != 7 {
        bail!("router-b got {got6} of 50 IPv6 packets with hop limit {hlim}");
    }

    // The idle IPv4 entry is removed (state, not the log line).
    a.wait_state("/v1/mroute", 60, |v| {
        v.as_array()
            .is_some_and(|a| !a.iter().any(|e| e["group"] == GROUP))
    })
    .await?;
    log("router-a: leave and idle removal");
    Ok(())
}
