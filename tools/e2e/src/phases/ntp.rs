//! `ntp` (#1769): `nos-ntpd` against `nos-ntp-stub` (plain NTP on 123-125,
//! NTS-KE on 4460). The lab runs `nos-ntpd --clock noop` (there is no time
//! namespace: a real step would move the host clock), so a step is proven by
//! the daemon's own log and `show ntp`, and the Linux clock FFI only by the
//! read-only `adjtimex(0)` probe line at start.

use std::time::Duration;

use anyhow::{bail, Context as _};
use nos_proto::schema::{Host, NtpServer, NtpTls};
use reqwest::Method;
use serde_json::Value;

use super::drivers::plain_docker_logs;
use crate::consts::*;
use crate::router::{log, Router};
use crate::world::World;

/// `nos-ntp-stub ctl` inside the stub container.
pub async fn ctl(w: &World, port: u16, key: &str, value: &str) -> anyhow::Result<()> {
    let (code, out) = w
        .dock
        .exec_root(
            NTP_STUB,
            &["nos-ntp-stub", "ctl", &port.to_string(), key, value],
        )
        .await?;
    if code != 0 {
        bail!("nos-ntp-stub ctl {port} {key} {value}: {code}: {out}");
    }
    Ok(())
}

/// A fresh stub; returns the SHA-256 fingerprint of its NTS-KE certificate in
/// `SHA-256:AB:CD:...` form.
pub async fn start_stub(w: &World) -> anyhow::Result<String> {
    w.ensure_network().await?;
    w.dock.container_remove(NTP_STUB).await;
    w.dock
        .start_nos_tool(
            NTP_STUB,
            NET,
            IP_NTP_STUB.s(),
            &[
                "nos-ntp-stub",
                "serve",
                "--ip",
                IP_NTP_STUB.s(),
                "--ports",
                "123,124,125",
            ],
            &[],
        )
        .await?;
    for _ in 0..20 {
        let logs = w.dock.logs(NTP_STUB).await?;
        if let Some(l) = logs
            .lines()
            .find(|l| l.contains("ntp-stub up fingerprint="))
        {
            let hex = l.rsplit('=').next().unwrap_or("").trim();
            let fp: Vec<String> = (0..hex.len() / 2)
                .map(|i| hex[2 * i..2 * i + 2].to_uppercase())
                .collect();
            return Ok(format!("SHA-256:{}", fp.join(":")));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    bail!(
        "{NTP_STUB}: never came up:\n{}",
        w.dock.logs(NTP_STUB).await?
    )
}

fn server(name: &str, port: u16) -> NtpServer {
    NtpServer {
        name: name.into(),
        address: Host::Ip(IP_NTP_STUB.s().parse().expect("ip")),
        routing_table: Some("rt1".into()),
        port: Some(port),
        ..NtpServer::default()
    }
}

async fn set_servers(a: &Router, servers: Vec<NtpServer>) -> anyhow::Result<()> {
    a.edit(|c| {
        c.ntp.servers = servers;
        Ok(())
    })
    .await
    .map(drop)
}

async fn show(a: &Router) -> anyhow::Result<Value> {
    let (s, b) = a.rest(Method::GET, "/v1/ntp", None).await?;
    if s != 200 {
        bail!("GET /v1/ntp: {s}: {b}");
    }
    Ok(serde_json::from_str(&b)?)
}

fn srv<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v["servers"].as_array()?.iter().find(|s| s["name"] == name)
}

async fn docker_count(w: &World, pat: &str) -> anyhow::Result<usize> {
    Ok(plain_docker_logs(w, "router-a").await?.matches(pat).count())
}

async fn wait_docker(w: &World, pat: &str, before: usize, secs: u64) -> anyhow::Result<()> {
    for _ in 0..secs * 2 {
        if docker_count(w, pat).await? > before {
            log(format!("router-a: saw '{pat}'"));
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    bail!("router-a: no new '{pat}' within {secs}s")
}

pub async fn ntp(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let fp = start_stub(w).await?;

    log("the Linux clock FFI loads (read-only adjtimex probe) and the lab clock is noop");
    let logs = plain_docker_logs(w, "router-a").await?;
    if !logs.contains("ntp clock probe ok") {
        bail!("nos-ntpd did not log 'ntp clock probe ok'");
    }

    log("first sync: any offset is stepped (+3600 s on a noop clock)");
    ctl(w, 123, "offset-ms", "3600000").await?;
    // The measured offset is 3599999 or 3600000 ms (truncated nanoseconds).
    let step = "ntp step server=s1 offset_ms=3";
    let (steps, rot) = (
        docker_count(w, "ntp step").await?,
        docker_count(w, "clock stepped: rotating every IPC certificate").await?,
    );
    set_servers(a, vec![server("s1", 123)]).await?;
    a.wait_state("/v1/ntp", 90, |j| {
        j["synchronized"] == true && j["clock_driver"] == "noop"
    })
    .await?;
    wait_docker(w, "ntp step", steps, 30).await?;
    if a.count(step) == 0 && docker_count(w, step).await? == 0 {
        bail!("no '{step}' line");
    }
    // A step above 60 s: the watchdog mints every IPC leaf again; the lab
    // must stay healthy (the certificates follow the real clock).
    wait_docker(w, "clock stepped: rotating every IPC certificate", rot, 30).await?;
    a.wait_state("/v1/ntp", 20, |j| {
        srv(j, "s1").is_some_and(|s| s["reachable"] == true)
    })
    .await?;

    log("+2000 s later: refused, panic shown, clock untouched");
    let panics = docker_count(w, "ntp panic").await?;
    ctl(w, 123, "offset-ms", "2000000").await?;
    wait_docker(w, "ntp panic", panics, 60).await?;
    a.wait_state("/v1/ntp", 20, |j| j["panic"].is_string())
        .await?;

    log("+50 ms: a slew");
    let slews = docker_count(w, "ntp synchronized server=s1 offset_us=").await?;
    ctl(w, 123, "offset-ms", "50").await?;
    wait_docker(w, "ntp synchronized server=s1 offset_us=", slews, 60).await?;
    a.wait_state("/v1/ntp", 30, |j| {
        j["panic"].is_null() && j["synchronized"] == true
    })
    .await?;

    log("KoD RATE doubles the poll interval; DENY stops the server");
    let poll0 = srv(&show(a).await?, "s1").map_or(0, |s| s["poll_secs"].as_u64().unwrap_or(0));
    ctl(w, 123, "kod", "RATE").await?;
    a.wait_state("/v1/ntp", 60, |j| {
        srv(j, "s1").is_some_and(|s| s["poll_secs"].as_u64().unwrap_or(0) > poll0)
    })
    .await?;
    ctl(w, 123, "kod", "DENY").await?;
    a.wait_state("/v1/ntp", 90, |j| {
        srv(j, "s1").is_some_and(|s| s["stopped"] == true)
    })
    .await?;
    ctl(w, 123, "kod", "none").await?;

    log("three servers, one 10 s wrong: the falseticker is not selected");
    ctl(w, 124, "offset-ms", "0").await?;
    ctl(w, 125, "offset-ms", "10000").await?;
    ctl(w, 123, "offset-ms", "0").await?;
    set_servers(
        a,
        vec![server("t1", 123), server("t2", 124), server("t3", 125)],
    )
    .await?;
    a.wait_state("/v1/ntp", 120, |j| {
        ["t1", "t2", "t3"]
            .iter()
            .all(|n| srv(j, n).is_some_and(|s| s["reachable"] == true))
            && srv(j, "t3").is_some_and(|s| s["selected"] == false)
            && ["t1", "t2"]
                .iter()
                .any(|n| srv(j, n).is_some_and(|s| s["selected"] == true))
    })
    .await?;

    log("NTS: keys by NTS-KE, cookies counted, authenticated NTP");
    let mut nts = server("n1", 123);
    nts.nts = true;
    nts.tls = Some(NtpTls {
        fingerprint: Some(fp.clone()),
        ..NtpTls::default()
    });
    ctl(w, 125, "offset-ms", "0").await?;
    set_servers(a, vec![nts.clone()]).await?;
    a.wait_state("/v1/ntp", 90, |j| {
        srv(j, "n1")
            .is_some_and(|s| s["reachable"] == true && s["nts_cookies"].as_u64().unwrap_or(0) > 0)
            && j["synchronized"] == true
    })
    .await?;
    let ke = w.dock.logs(NTP_STUB).await?;
    if !ke.contains("nts-ke ok") || !ke.contains("nts=true") {
        bail!("the stub saw no NTS-KE or no NTS request:\n{ke}");
    }

    log("a bad authenticator is dropped and NTS-KE runs again");
    let kes = w.dock.logs(NTP_STUB).await?.matches("nts-ke ok").count();
    ctl(w, 123, "badauth", "on").await?;
    a.wait_state("/v1/ntp", 60, |j| {
        srv(j, "n1").is_some_and(|s| s["last_error"].is_string())
    })
    .await?;
    ctl(w, 123, "badauth", "off").await?;
    crate::poll::until(120, "the awaited state", || async {
        if w.dock.logs(NTP_STUB).await?.matches("nts-ke ok").count() > kes {
            return Ok(Some(()));
        }
        Ok(None::<()>)
    })
    .await?;
    if w.dock.logs(NTP_STUB).await?.matches("nts-ke ok").count() <= kes {
        bail!("no new NTS-KE after the bad authenticator");
    }

    log("a wrong certificate fingerprint is refused");
    let mut bad = nts.clone();
    bad.name = "n2".into();
    bad.tls = Some(NtpTls {
        fingerprint: Some(format!("SHA-256:{}", vec!["00"; 32].join(":"))),
        ..NtpTls::default()
    });
    set_servers(a, vec![bad]).await?;
    a.wait_state("/v1/ntp", 60, |j| {
        srv(j, "n2").is_some_and(|s| s["reachable"] == false && s["last_error"].is_string())
    })
    .await?;

    set_servers(a, Vec::new()).await.context("cleanup")?;
    w.dock.container_remove(NTP_STUB).await;
    Ok(())
}
