//! `l2-protect` (#1778, #1779): the per-port MAC limit (`log`, `drop`,
//! `shutdown`) and broadcast storm control (`drop`, `shutdown`) against a real
//! traffic source, `router-l` (Debian + iproute2 + python3, built by the
//! harness). `router-l` is wired to router-a's `eth1` (the limited, storm-
//! controlled port) and `eth2` (an observer port in the same broadcast domain
//! with no limit): what arrives on `eth2` is what the bridge forwarded.
//!
//! Oracles: router-l's own raw-socket counters (frames and distinct sources
//! seen on its `eth2`), router-a's `GET /v1/fdb/<domain>` and
//! `GET /v1/storm-control`, and `GET /v1/interfaces/eth1`.

use std::collections::BTreeSet;

use anyhow::{ensure, Context as _};
use nos_proto::{
    BroadcastDomain, Config, Interface, MacLimitAction, StormAction, SwitchingProfile,
    SwitchingProfileMember, VlanTag,
};
use reqwest::Method;
use serde_json::Value;

use super::thirdparty::{tp_start, Image};
use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, Router};
use crate::world::World;

pub(super) const L: &str = "router-l";
const SEND_PY: &str = include_str!("l2p_send.py");
const COUNT_PY: &str = include_str!("l2p_count.py");
const BCAST: &str = "ff:ff:ff:ff:ff:ff";

/// Debian + iproute2 + python3 (+ tcpdump for a failure dump).
pub(super) fn dockerfile() -> String {
    format!(
        "FROM {DEBIAN_BASE}\n\
         RUN for i in 1 2 3; do apt-get -o Acquire::Retries=5 update && \
         apt-get -o Acquire::Retries=5 install -y --no-install-recommends iproute2 python3 tcpdump && break; \
         done; rm -rf /var/lib/apt/lists/*; python3 --version\n"
    )
}

/// Starts router-l with veths `eth1..ethN` to router-a, all up.
/// `quiet` turns ARP and multicast off on every link (router-l then sends no
/// frame of its own, so no counted entry but the test sources).
pub(super) async fn start_l(w: &World, n: usize, quiet: bool) -> anyhow::Result<()> {
    w.ensure_network().await?;
    w.link_veths().await?;
    w.unlink_veths().await;
    tp_start(
        w,
        L,
        Image::Build(L2PROTECT_IMAGE, &dockerfile()),
        NET,
        IP_L.s(),
        &["NET_ADMIN", "NET_RAW"],
        &["sleep", "infinity"],
        &[
            ("/opt", "l2p_send.py", SEND_PY.as_bytes()),
            ("/opt", "l2p_count.py", COUNT_PY.as_bytes()),
        ],
    )
    .await?;
    for i in 1..=n {
        let e = format!("eth{i}");
        w.ensure_veth_to("router-a", &e, L, &e).await?;
        w.set_link("router-a", &e, true).await?;
        let mut up = vec!["ip", "link", "set", &e];
        if quiet {
            up.extend(["arp", "off", "multicast", "off"]);
        }
        up.push("up");
        w.dock.exec(L, &up).await?;
    }
    Ok(())
}

/// Removes router-l and puts the a<->b veths back.
pub(super) async fn teardown(w: &World, ports: &[&str]) -> anyhow::Result<()> {
    w.dock.container_remove(L).await;
    for p in ports {
        w.unlink_veth(p).await;
    }
    w.link_veths().await?;
    w.a()?.established().await
}

/// What router-l's `iface` saw.
#[derive(Debug, Default)]
pub(super) struct Seen {
    pub frames: usize,
    pub macs: BTreeSet<String>,
}

fn parse_seen(out: &str) -> anyhow::Result<Seen> {
    let line = out
        .lines()
        .find(|l| l.starts_with("frames="))
        .with_context(|| format!("no count line in: {out}"))?;
    let (f, m) = line.split_once(" macs=").context("count line")?;
    Ok(Seen {
        frames: f.trim_start_matches("frames=").parse()?,
        macs: m
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
    })
}

/// Sends `count` frames out of `from`, `interval_ms` apart, while `listen`
/// counts for `secs`.
#[allow(
    clippy::too_many_arguments,
    reason = "one stimulus, spelled out at each call"
)]
pub(super) async fn send_and_count(
    w: &World,
    from: &str,
    listen: &str,
    count: u32,
    interval_ms: u32,
    src5: &str,
    dst: &str,
    same: bool,
    secs: u32,
) -> anyhow::Result<Seen> {
    send_and_count_et(
        w,
        from,
        listen,
        count,
        interval_ms,
        src5,
        dst,
        same,
        secs,
        "88b5",
    )
    .await
}

/// [`send_and_count`] with an explicit EtherType (hex) on both sides.
#[allow(
    clippy::too_many_arguments,
    reason = "one stimulus, spelled out at each call"
)]
pub(super) async fn send_and_count_et(
    w: &World,
    from: &str,
    listen: &str,
    count: u32,
    interval_ms: u32,
    src5: &str,
    dst: &str,
    same: bool,
    secs: u32,
    ethertype: &str,
) -> anyhow::Result<Seen> {
    let kind = if same { "same" } else { "var" };
    let script = format!(
        "rm -f /tmp/ready; python3 /opt/l2p_count.py {listen} {secs} {ethertype} > /tmp/seen & \
         until [ -e /tmp/ready ]; do :; done; \
         python3 /opt/l2p_send.py {from} {count} {interval_ms} {src5} {dst} {kind} {ethertype}; wait; cat /tmp/seen"
    );
    let (_, out) = w.dock.exec(L, &["sh", "-c", &script]).await?;
    parse_seen(&out)
}

fn member(domain: &str) -> SwitchingProfileMember {
    SwitchingProfileMember {
        broadcast_domain: domain.into(),
        tag: VlanTag::Untagged,
        ..Default::default()
    }
}

fn port(name: &str, profile: &str) -> Interface {
    Interface {
        name: name.into(),
        switching_profile: Some(profile.into()),
        ..Default::default()
    }
}

/// What the limited profile `sp1` holds.
#[derive(Clone, Copy, Default)]
struct Protect {
    mac_limit: Option<(u32, MacLimitAction)>,
    storm_broadcast: Option<(u32, u32, StormAction)>,
}

/// d1 with eth1 in `sp1` (limits) and eth2 in `sp2` (none).
async fn configure(a: &Router, p: Protect) -> anyhow::Result<()> {
    a.edit(|c: &mut Config| {
        c.broadcast_domains.retain(|d| d.name != "d1");
        c.broadcast_domains.push(BroadcastDomain {
            name: "d1".into(),
            ..Default::default()
        });
        c.switching_profiles
            .retain(|s| s.name != "sp1" && s.name != "sp2");
        let mut sp1 = SwitchingProfile {
            name: "sp1".into(),
            members: vec![member("d1")],
            ..Default::default()
        };
        if let Some((l, action)) = p.mac_limit {
            sp1.mac_limit = Some(l);
            sp1.mac_limit_action = action;
        }
        if let Some((rate, burst, action)) = p.storm_broadcast {
            sp1.storm_broadcast = Some(rate);
            sp1.storm_burst = Some(burst);
            sp1.storm_action = action;
        }
        c.switching_profiles.push(sp1);
        c.switching_profiles.push(SwitchingProfile {
            name: "sp2".into(),
            members: vec![member("d1")],
            ..Default::default()
        });
        c.interfaces
            .retain(|i| i.name != "eth1" && i.name != "eth2");
        c.interfaces.push(port("eth1", "sp1"));
        c.interfaces.push(port("eth2", "sp2"));
        Ok(())
    })
    .await?;
    Ok(())
}

/// Dynamic entries of eth1 in d1's FDB.
async fn dynamic_on(a: &Router, port: &str) -> anyhow::Result<usize> {
    let (_, text) = a
        .rest(Method::GET, "/v1/fdb/d1", None)
        .await
        .context("GET /v1/fdb/d1")?;
    let v: Value = serde_json::from_str(&text)?;
    Ok(v["macs"].as_array().map_or(0, |m| {
        m.iter()
            .filter(|e| e["interface"] == port && e["kind"] == "dynamic")
            .fold(0, |n, _| n + 1)
    }))
}

async fn clear_fdb(a: &Router) -> anyhow::Result<()> {
    a.rest_expect(Method::POST, "/v1/fdb/d1/clear", None, 200)
        .await?;
    Ok(())
}

/// `l2-protect`, see the module doc.
pub async fn l2_protect(w: &mut World) -> anyhow::Result<()> {
    let w: &World = w;
    start_l(w, 2, true).await?;
    let res = steps(w).await;
    let res = match res {
        Err(e) => {
            let a = w.a()?;
            let tail = a
                .tail("mac limit\\|storm control\\|bridge port flag", 30)
                .join("\n");
            let fdb = a
                .rest(Method::GET, "/v1/fdb/d1", None)
                .await
                .map_or_else(|e| e.to_string(), |r| r.1);
            let (_, links) = w
                .dock
                .exec(L, &["ip", "-br", "link"])
                .await
                .unwrap_or_default();
            Err(e.context(format!(
                "router-a l2 log tail:\n{tail}\nfdb d1: {fdb}\nrouter-l links:\n{links}"
            )))
        }
        ok => ok,
    };
    let down = async {
        // The limits and domain go before the veths do.
        w.a()?
            .edit(|c| {
                c.switching_profiles
                    .retain(|s| s.name != "sp1" && s.name != "sp2");
                c.interfaces
                    .retain(|i| i.name != "eth1" && i.name != "eth2");
                c.broadcast_domains.retain(|d| d.name != "d1");
                Ok(())
            })
            .await?;
        teardown(w, &["eth1", "eth2"]).await
    }
    .await;
    res.and(down)
}

// start-ok: fresh lab: enslave, storm-control and limit events are first of their function
async fn steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;

    log("mac limit 8, action log: the 9th source is not learned but still flooded");
    let reached = a.events.cursor();
    configure(
        a,
        Protect {
            mac_limit: Some((8, MacLimitAction::Log)),
            ..Protect::default()
        },
    )
    .await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat("enslaved-interface-to-bridge", &[kv("interface", "eth2")]),
        60,
    )
    .await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat("enslaved-interface-to-bridge", &[kv("interface", "eth1")]),
        60,
    )
    .await?;
    // 12 sources, one every 250 ms: slower than the 200 ms count tick.
    let seen = send_and_count(w, "eth1", "eth2", 12, 250, "0200000000", BCAST, false, 6).await?;
    ensure!(
        seen.frames == 12 && seen.macs.len() == 12,
        "log mode must flood every frame: {seen:?}"
    );
    a.wait_pat(
        reached,
        pat(
            "mac-limit-reached",
            &[
                kv("interface", "eth1"),
                kv("domain", "d1"),
                kv("limit", "8"),
                kv("learned", ""),
            ],
        ),
        10,
    )
    .await?;
    // A burst may overshoot by what one tick missed (#2019): the tick trims
    // it right after the log line, so the port settles at exactly 8.
    crate::poll::until(10, "eth1 settles at 8 dynamic entries", || async {
        Ok((dynamic_on(a, "eth1").await? == 8).then_some(()))
    })
    .await?;

    log("mac limit 8, action drop: sources 9 to 12 never reach eth2, a known one still passes");
    let before_drop = a.events.cursor();
    configure(
        a,
        Protect {
            mac_limit: Some((8, MacLimitAction::Drop)),
            ..Protect::default()
        },
    )
    .await?;
    // The drop key cuts the still full port again: that event proves the
    // daemon applied the config. A clear before it can run against the old
    // log cut and race the config apply.
    a.wait_pat(
        before_drop,
        pat(
            "mac-limit-reached",
            &[kv("interface", "eth1"), kv("domain", "d1")],
        ),
        10,
    )
    .await?;
    clear_fdb(a).await?;
    // Learning is back after the clear (count 0 < 8): read the kernel port flag.
    crate::poll::until(30, "eth1 learns again", || async {
        let o = w
            .dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                "router-a",
                &["bridge", "-d", "link", "show", "dev", "eth1"],
            )
            .await?;
        Ok(o.contains("learning on").then_some(()))
    })
    .await?;
    let seen = send_and_count(w, "eth1", "eth2", 12, 250, "0200000000", BCAST, false, 6).await?;
    // router-l's kernel may add its own MAC (an RS, an NS) to the port's
    // entries: the limit counts it, so it takes one slot of the 8.
    let held = dynamic_on(a, "eth1").await?;
    let others = held.saturating_sub(seen.macs.len());
    ensure!(
        held == 8 && others <= 1 && seen.frames == 8 - others && seen.macs.len() == 8 - others,
        "drop mode must pass exactly the sources that fit the 8 entries ({held} held, {others} foreign): {seen:?}"
    );
    // A source that already has an entry keeps forwarding while the limit holds.
    let known = send_and_count(w, "eth1", "eth2", 3, 100, "0200000000", BCAST, true, 3).await?;
    ensure!(
        known.frames == 3,
        "a known source must still pass: {known:?}"
    );

    log("mac limit 4, action shutdown: err-disabled with source mac, released with the limit");
    configure(
        a,
        Protect {
            mac_limit: Some((4, MacLimitAction::Shutdown)),
            ..Protect::default()
        },
    )
    .await?;
    clear_fdb(a).await?;
    let _ = send_and_count(w, "eth1", "eth2", 8, 250, "0200000001", BCAST, false, 4).await?;
    a.wait_state("/v1/interfaces/eth1", 30, |j| {
        j["err_disabled"] == true
            && j["err_disable_sources"]
                .as_array()
                .is_some_and(|s| s.iter().any(|x| x == "mac"))
    })
    .await?;
    configure(a, Protect::default()).await?;
    a.wait_state("/v1/interfaces/eth1", 30, |j| j["err_disabled"] == false)
        .await?;

    storm(w).await
}

// start-ok: fresh lab: enslave, storm-control and limit events are first of their function
async fn storm(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("storm control 100 pps, burst 10, action drop");
    let hit = a.events.cursor();
    configure(
        a,
        Protect {
            storm_broadcast: Some((100, 10, StormAction::Drop)),
            ..Protect::default()
        },
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "storm-control-installed",
        &[
            ("interface".to_string(), "eth1".to_string()),
            ("class".to_string(), "broadcast".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_state("/v1/storm-control", 30, |j| {
        j.as_array()
            .is_some_and(|r| r.iter().any(|x| x["device"] == "eth1"))
    })
    .await?;
    let seen = send_and_count(w, "eth1", "eth2", 2000, 0, "0200000002", BCAST, true, 8).await?;
    log(format!("eth2 saw {} of 2000 broadcasts", seen.frames));
    ensure!(
        seen.frames > 0 && seen.frames < 600,
        "storm control must drop most of 2000 broadcasts: {seen:?}"
    );
    let rows = a
        .wait_state("/v1/storm-control", 30, |j| {
            j.as_array().is_some_and(|r| {
                r.iter().any(|x| {
                    x["device"] == "eth1"
                        && x["class"] == "broadcast"
                        && x["dropped"].as_u64().unwrap_or(0) > 1000
                })
            })
        })
        .await?;
    let row = rows
        .as_array()
        .and_then(|r| r.iter().find(|x| x["class"] == "broadcast"))
        .cloned()
        .unwrap_or_default();
    let (matched, dropped) = (
        row["matched"].as_u64().unwrap_or(0),
        row["dropped"].as_u64().unwrap_or(0),
    );
    ensure!(
        matched >= 2000
            && dropped + seen.frames as u64 >= 1990
            && dropped + seen.frames as u64 <= matched + 10,
        "counters disagree with the receiver: matched {matched} dropped {dropped} seen {}",
        seen.frames
    );
    a.wait_pat(
        hit,
        pat(
            "storm-control-limit-hit",
            &[kv("interface", "eth1"), kv("class", "broadcast")],
        ),
        15,
    )
    .await?;
    // Unicast (not a storm class) and the BGP session are untouched.
    let uni = send_and_count(
        w,
        "eth1",
        "eth2",
        50,
        0,
        "0200000003",
        "02:00:00:00:00:99",
        true,
        3,
    )
    .await?;
    ensure!(
        uni.frames > 0,
        "unicast frames are flooded (unknown) and unpoliced: {uni:?}"
    );
    a.established().await?;

    log("storm control action shutdown: the first excess err-disables the port");
    configure(
        a,
        Protect {
            storm_broadcast: Some((100, 10, StormAction::Shutdown)),
            ..Protect::default()
        },
    )
    .await?;
    // Only the action changed: the filter stays, so no new install event; the
    // err-disable below is the marker.
    let _ = send_and_count(w, "eth1", "eth2", 2000, 0, "0200000004", BCAST, true, 8).await;
    a.wait_state("/v1/interfaces/eth1", 30, |j| {
        j["err_disabled"] == true
            && j["err_disable_sources"]
                .as_array()
                .is_some_and(|s| s.iter().any(|x| x == "storm"))
    })
    .await?;
    configure(a, Protect::default()).await?;
    a.wait_state("/v1/interfaces/eth1", 30, |j| j["err_disabled"] == false)
        .await?;
    a.wait_state("/v1/storm-control", 30, |j| {
        j.as_array().is_some_and(Vec::is_empty)
    })
    .await
    .map(|_| ())
}
