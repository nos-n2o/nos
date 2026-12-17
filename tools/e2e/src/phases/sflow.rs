//! `sflow` (#1800): `nos-sflowd` samples router-a's `eth1` ingress (a veth to
//! router-b, both in `rt1`) at 1 in 1 and sends sFlow v5 to `sflowtool`
//! (InMon's own decoder, an independent implementation) on the lab network,
//! through the VRF (`rt1`, where `eth0` lives). The kernel (`tc filter show`)
//! and the collector's decoded lines are the oracle.

use std::time::Duration;

use anyhow::{bail, ensure};
use nos_proto::schema::{SflowCollector, SflowSettings};

use super::ping::eth1;
use crate::consts::*;
use crate::router::{log, Router, A, B};
use crate::world::World;

const NET_A: &str = "10.77.2.1/29";
const NET_B: &str = "10.77.2.2/29";
const IP_A: &str = "10.77.2.1";
const IP_B: &str = "10.77.2.2";
/// `SFLOW_PSAMPLE_GROUP` (0x53464c) as `tc` prints it.
const GROUP: &str = "5457484";

fn settings(rate: u32, interfaces: &[&str]) -> SflowSettings {
    SflowSettings {
        collectors: vec![SflowCollector {
            name: "c1".into(),
            address: Some(IP_SFLOW.s().parse().expect("ip")),
            port: None,
            routing_table: Some("rt1".into()),
        }],
        agent_address: Some(IP_A.parse().expect("ip")),
        sampling_rate: rate,
        polling_interval: 5,
        interfaces: interfaces.iter().map(|s| (*s).to_string()).collect(),
    }
}

async fn set(a: &Router, s: SflowSettings) -> anyhow::Result<()> {
    a.edit(|c| {
        c.sflow = s;
        Ok(())
    })
    .await
    .map(drop)
}

/// `tc filter show dev eth1 ingress` in router-a's netns.
async fn tc_show(w: &World) -> anyhow::Result<String> {
    w.dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-a",
            &["tc", "filter", "show", "dev", "eth1", "ingress"],
        )
        .await
}

/// Waits until the tc listing does (`present`) or does not contain `needle`.
async fn tc_has(w: &World, needle: &str, present: bool) -> anyhow::Result<()> {
    let mut last = String::new();
    for _ in 0..30 {
        last = tc_show(w).await?;
        if last.contains(needle) == present {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!(
        "`tc filter show dev eth1 ingress` never {} {needle:?}: {last}",
        if present { "listed" } else { "stopped listing" }
    )
}

/// The CSV lines `sflowtool -l` printed, split into fields.
async fn lines(w: &World) -> anyhow::Result<Vec<Vec<String>>> {
    Ok(w.dock
        .logs(SFLOW_COLLECTOR)
        .await?
        .lines()
        .filter(|l| l.starts_with("FLOW,") || l.starts_with("CNTR,"))
        .map(|l| l.split(',').map(str::to_string).collect())
        .collect())
}

async fn ifindex(a: &Router) -> anyhow::Result<u64> {
    let (_, body) = a.rest(reqwest::Method::GET, "/v1/sflow", None).await?;
    let j: serde_json::Value = serde_json::from_str(&body)?;
    j["interfaces"]
        .as_array()
        .and_then(|i| i.iter().find(|x| x["interface"] == "eth1"))
        .and_then(|x| x["ifindex"].as_u64())
        .ok_or_else(|| anyhow::anyhow!("no ifindex for eth1 in {body}"))
}

async fn flow_samples(a: &Router) -> anyhow::Result<u64> {
    let (_, body) = a.rest(reqwest::Method::GET, "/v1/sflow", None).await?;
    let j: serde_json::Value = serde_json::from_str(&body)?;
    Ok(j["interfaces"]
        .as_array()
        .and_then(|i| i.iter().find(|x| x["interface"] == "eth1"))
        .and_then(|x| x["flow_samples"].as_u64())
        .unwrap_or(0))
}

/// ICMP FLOW lines from router-b that the collector holds.
async fn icmp_flows(w: &World) -> anyhow::Result<usize> {
    Ok(lines(w)
        .await?
        .iter()
        .filter(|f| {
            f.len() > 12
                && f[0] == "FLOW"
                && f[1] == IP_A
                && f[9] == IP_B
                && f[10] == IP_A
                && f[11] == "1"
        })
        .count())
}

/// Waits until the collector holds at least `n` ICMP flow samples (failure bound 30 s).
async fn wait_icmp_flows(w: &World, n: usize) -> anyhow::Result<()> {
    let mut have = 0;
    for _ in 0..30 {
        have = icmp_flows(w).await?;
        if have >= n {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("the collector holds {have} ICMP flow samples, expected {n}")
}

/// `count` pings from router-b to router-a, out of `eth1`.
async fn burst(w: &World, count: u32) -> anyhow::Result<()> {
    let n = count.to_string();
    let (code, out) = w
        .dock
        .exec_root(
            "router-b",
            &["ping", "-I", "eth1", "-c", &n, "-i", "0.2", "-W", "1", IP_A],
        )
        .await?;
    ensure!(code == 0, "ping {IP_A} failed: {out}");
    log(format!("ping burst: {}", out.lines().last().unwrap_or("")));
    Ok(())
}

pub async fn sflow(w: &mut World) -> anyhow::Result<()> {
    let w: &World = w;
    let a = w.a()?;
    let res = match steps(w).await {
        Err(e) => {
            let st = a
                .rest(reqwest::Method::GET, "/v1/sflow", None)
                .await
                .map_or_else(|e| e.to_string(), |r| r.1);
            let coll = w.dock.logs(SFLOW_COLLECTOR).await.unwrap_or_default();
            let tail = a
                .tail(
                    "psample\\|sflow collector\\|sflow sampling\\|l2 filter\\|nos_sflow",
                    30,
                )
                .join("\n");
            let tc = tc_show(w).await.unwrap_or_default();
            let (_, link) = w
                .dock
                .exec_root("router-a", &["ip", "-s", "link", "show", "eth1"])
                .await
                .unwrap_or_default();
            Err(e.context(format!(
                "GET /v1/sflow: {st}\ncollector log:\n{coll}\nrouter-a log tail:\n{tail}\ntc:\n{tc}\neth1:\n{link}"
            )))
        }
        ok => ok,
    };
    let down = async {
        a.edit(|c| {
            c.sflow = SflowSettings::default();
            Ok(())
        })
        .await?;
        w.dock.container_remove(SFLOW_COLLECTOR).await;
        anyhow::Ok(())
    }
    .await;
    res.and(down)
}

async fn steps(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    a.provision_flags(&eth1(A, NET_A)).await?;
    b.provision_flags(&eth1(B, NET_B)).await?;
    w.dock
        .ensure_image(SFLOW_IMAGE, sflowtool_dockerfile())
        .await?;
    w.dock.container_remove(SFLOW_COLLECTOR).await;
    w.dock
        .start_third_party(
            SFLOW_COLLECTOR,
            SFLOW_IMAGE,
            NET,
            IP_SFLOW.s(),
            &["stdbuf", "-oL", "sflowtool", "-k", "-l"],
            &[],
            &[],
            None,
        )
        .await?;

    log("1 in 1 sampling of eth1, collector in rt1");
    set(a, settings(1, &["eth1"])).await?;
    a.wait_state("/v1/sflow", 60, |j| {
        j["interfaces"].as_array().is_some_and(|i| {
            i.iter()
                .any(|x| x["interface"] == "eth1" && x["ifindex"].is_u64())
        }) && j["collectors"]
            .as_array()
            .is_some_and(|c| c.iter().any(|x| x["name"] == "c1"))
    })
    .await?;
    tc_has(w, &format!("sample rate 1/1 group {GROUP}"), true).await?;
    ensure!(
        tc_show(w).await?.contains("pref 8"),
        "the sample filter is at priority 8"
    );
    let ix = ifindex(a).await?;

    log("a ping burst arrives as flow samples");
    let before = flow_samples(a).await?;
    burst(w, 10).await?;
    a.wait_state("/v1/sflow", 30, |j| {
        j["interfaces"].as_array().is_some_and(|i| {
            i.iter().any(|x| {
                x["interface"] == "eth1"
                    && x["flow_samples"].as_u64().unwrap_or(0) >= before + 10
                    && x["sample_pool"].as_u64().unwrap_or(0) >= 10
            })
        })
    })
    .await?;
    let want_in = ix.to_string();
    let mut seen = false;
    for _ in 0..20 {
        seen = lines(w).await?.iter().any(|f| {
            f.len() > 12
                && f[0] == "FLOW"
                && f[1] == IP_A
                && f[2] == want_in
                && f[9] == IP_B
                && f[10] == IP_A
                && f[11] == "1"
        });
        if seen {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if !seen {
        let logs = w.dock.logs(SFLOW_COLLECTOR).await.unwrap_or_default();
        bail!("sflowtool decoded no ICMP FLOW from {IP_B} on ifindex {ix}:\n{logs}");
    }

    log("counter samples within two polling intervals");
    let mut cntr = false;
    for _ in 0..15 {
        cntr = lines(w).await?.iter().any(|f| {
            f.len() > 8
                && f[0] == "CNTR"
                && f[1] == IP_A
                && f[2] == want_in
                && f[7].parse::<u64>().is_ok_and(|n| n > 0)
        });
        if cntr {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if !cntr {
        let logs = w.dock.logs(SFLOW_COLLECTOR).await.unwrap_or_default();
        bail!("no CNTR with ifInOctets > 0 for ifindex {ix}:\n{logs}");
    }
    a.established().await?;

    log("rate 1000000: the filter follows and no new flow sample shows");
    set(a, settings(1_000_000, &["eth1"])).await?;
    tc_has(w, "sample rate 1/1000000", true).await?;
    // Order, not a window (#2035). The collector gets samples in packet order,
    // so one marker ping sampled at rate 1 comes AFTER any sample the 20 pings
    // at 1 in 1000000 could have made. ND/MLD noise is not ICMP from router-b,
    // so count only those: the 10 pings of the first burst, then the marker.
    wait_icmp_flows(w, 10).await?;
    burst(w, 20).await?;
    set(a, settings(1, &["eth1"])).await?;
    tc_has(w, &format!("sample rate 1/1 group {GROUP}"), true).await?;
    burst(w, 1).await?;
    wait_icmp_flows(w, 11).await?;
    let n = icmp_flows(w).await?;
    ensure!(
        n == 11,
        "ICMP flow samples at 1 in 1000000 plus one marker: {n}, expected 11\n{}",
        tc_show(w).await?
    );

    log("removing the interface removes the filter");
    set(a, settings(1, &[])).await?;
    tc_has(w, "pref 8", false).await?;

    log("nos-acld killed: the filter stays and samples keep flowing");
    set(a, settings(1, &["eth1"])).await?;
    tc_has(w, &format!("sample rate 1/1 group {GROUP}"), true).await?;
    // `nos-sflowd` polls the config every 5 s: samples before it knows the
    // interface again are not counted.
    a.wait_state("/v1/sflow", 30, |j| {
        j["interfaces"]
            .as_array()
            .is_some_and(|i| i.iter().any(|x| x["interface"] == "eth1"))
    })
    .await?;
    let before = flow_samples(a).await?;
    w.dock.kill_process("router-a", "nos-acld").await?;
    tc_has(w, &format!("sample rate 1/1 group {GROUP}"), true).await?;
    burst(w, 10).await?;
    a.wait_state("/v1/sflow", 30, |j| {
        j["interfaces"].as_array().is_some_and(|i| {
            i.iter().any(|x| {
                x["interface"] == "eth1" && x["flow_samples"].as_u64().unwrap_or(0) > before
            })
        })
    })
    .await?;
    a.established().await?;
    Ok(())
}

fn sflowtool_dockerfile() -> &'static str {
    "FROM debian:trixie-slim\n\
     RUN apt-get update && apt-get install -y --no-install-recommends build-essential autoconf automake curl ca-certificates \\\n \
     && curl -fsSL -o /tmp/s.tgz https://github.com/sflow/sflowtool/archive/refs/tags/v6.12.tar.gz \\\n \
     && echo \"b69ffbe75d2eebe161467bea05d5a5d6d6791e70cd9cd9b4590243c56f33b832  /tmp/s.tgz\" | sha256sum -c - \\\n \
     && tar xzf /tmp/s.tgz -C /tmp && cd /tmp/sflowtool-6.12 && ./boot.sh && ./configure && make && make install \\\n \
     && apt-get purge -y build-essential autoconf automake curl && apt-get autoremove -y \\\n \
     && rm -rf /tmp/* /var/lib/apt/lists/*\n"
}
