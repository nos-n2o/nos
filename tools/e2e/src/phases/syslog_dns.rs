//! `syslog-dns` (#1773, #1735): a `Host` that is a name, resolved by the
//! shared `nos-dns` resolver inside `rt1`'s VRF against a real dnsmasq. The
//! syslog collector of `syslog` is the consumer: `logging syslog` by name.
//! Also `ping <name>` through the same server (the `nos-probed` consumer).

use anyhow::{bail, Context as _};
use nos_proto::schema::{DnsServer, Host};

use super::drivers::{
    collected, plain_docker_logs, start_syslog_collector, syslog_dockerfile, ServerCerts,
    SYSLOG_TCP_LOG,
};
use crate::consts::*;
use crate::router::log;
use crate::world::World;

const SEARCH: &str = "lab.test";
const NAME: &str = "collector";
const SYSLOG_NAME: &str = "c-dns";

fn dns_dockerfile() -> &'static str {
    "FROM debian:trixie-slim\n\
     RUN apt-get update && apt-get install -y --no-install-recommends dnsmasq \\\n \
     && rm -rf /var/lib/apt/lists/*\n"
}

/// dnsmasq as PID 1, answering only from the hosts file (`kill -HUP 1` reads
/// it again).
async fn start_dns(w: &World, hosts: &str) -> anyhow::Result<()> {
    w.dock.container_remove(DNS_CONTAINER).await;
    w.dock
        .start_plain(
            DNS_CONTAINER,
            DNS_IMAGE,
            NET,
            IP_DNS.s(),
            &[
                "dnsmasq",
                "-k",
                "--user=root",
                "--no-resolv",
                "--no-hosts",
                "--local-ttl=1",
                "--addn-hosts=/etc/dnsmasq.d/hosts",
            ],
            ("/etc/dnsmasq.d", "hosts", hosts.as_bytes()),
        )
        .await
}

async fn set_hosts(w: &World, hosts: &str) -> anyhow::Result<()> {
    w.dock
        .upload(DNS_CONTAINER, "/etc/dnsmasq.d", "hosts", hosts.as_bytes())
        .await?;
    let (code, out) = w
        .dock
        .exec_root(DNS_CONTAINER, &["sh", "-c", "kill -HUP 1"])
        .await?;
    if code != 0 {
        bail!("dnsmasq SIGHUP: {code}: {out}");
    }
    Ok(())
}

/// The log pattern count in router-a's `docker logs`.
async fn count(w: &World, pattern: &str) -> anyhow::Result<usize> {
    Ok(plain_docker_logs(w, "router-a")
        .await?
        .matches(pattern)
        .fold(0, |n, _| n + 1))
}

async fn wait_count(w: &World, pattern: &str, before: usize, secs: u64) -> anyhow::Result<()> {
    crate::poll::until(secs, &format!("router-a: a new '{pattern}'"), || async {
        Ok((count(w, pattern).await? > before).then_some(()))
    })
    .await?;
    log(format!("router-a: saw '{pattern}'"));
    Ok(())
}

/// Commits keep producing `nos-configd` info lines until the connected sink
/// forwards one: the collector's tcp file must grow.
async fn expect_delivery(w: &World) -> anyhow::Result<()> {
    let before = collected(w, SYSLOG_TCP_LOG).await?.len();
    crate::poll::until(40, "a line at the collector through the name", || async {
        w.a()?.provision(&["--hostname", SYSLOG_HOSTNAME]).await?;
        Ok((collected(w, SYSLOG_TCP_LOG).await?.len() > before).then_some(()))
    })
    .await
}

fn set_syslog_name(c: &mut nos_proto::Config, dns: bool) {
    if let Some(s) = c.logging.syslog.iter_mut().find(|s| s.name == SYSLOG_NAME) {
        s.address = Host::Name(NAME.into());
    }
    if dns {
        c.dns.servers = vec![DnsServer {
            address: IP_DNS.s().parse().expect("ip"),
            routing_table: Some("rt1".into()),
        }];
        c.dns.search = vec![SEARCH.into()];
    }
}

pub async fn syslog_dns(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    w.dock
        .ensure_image(SYSLOG_IMAGE, syslog_dockerfile())
        .await?;
    w.dock.ensure_image(DNS_IMAGE, dns_dockerfile()).await?;
    let certs = ServerCerts::generate(IP_SYSLOG.s())?;
    start_syslog_collector(w, &certs).await?;
    // The record is absent first: NXDOMAIN.
    start_dns(w, "").await?;

    a.provision(&[
        "--hostname",
        SYSLOG_HOSTNAME,
        "--syslog-server",
        SYSLOG_NAME,
        "--syslog-address",
        IP_SYSLOG.s(),
        "--syslog-transport",
        "tcp",
        "--syslog-routing-table",
        "rt1",
        "--syslog-facility",
        "local3",
    ])
    .await?;

    log("a name with no dns server is refused at commit");
    if a.edit(|c| {
        set_syslog_name(c, false);
        Ok(())
    })
    .await
    .is_ok()
    {
        bail!("a commit with a DNS name and no `dns server` was accepted");
    }
    let still = a.rest(reqwest::Method::GET, "/v1/config", None).await?.1;
    if still.contains(&format!("\"name\":\"{NAME}\"")) {
        bail!("the refused commit left the name in the running config");
    }

    log("NXDOMAIN: the sink reports dns, nothing crashes");
    let unavailable = format!("syslog collector unavailable server={SYSLOG_NAME} error=dns");
    let base = count(w, &unavailable).await?;
    a.edit(|c| {
        set_syslog_name(c, true);
        Ok(())
    })
    .await?;
    wait_count(w, &unavailable, base, 60).await?;

    log("the record appears (only through the search domain): connects without a restart");
    let connected = format!("syslog connected server={SYSLOG_NAME}");
    let base = count(w, &connected).await?;
    set_hosts(w, &format!("{} {NAME}.{SEARCH}\n", IP_SYSLOG.s())).await?;
    wait_count(w, &connected, base, 90).await?;
    expect_delivery(w).await?;

    log("the record moves: after the reconnect the sink resolves again");
    let any_failure = format!("syslog collector unavailable server={SYSLOG_NAME}");
    let base = count(w, &any_failure).await?;
    set_hosts(
        w,
        &format!("{} {NAME}.{SEARCH}\n", REDISTRIBUTE_GATEWAY.s()),
    )
    .await?;
    // The collector restarts: the TCP session ends, the next attempt asks DNS.
    start_syslog_collector(w, &certs).await?;
    wait_count(w, &any_failure, base, 90).await?;
    let base = count(w, &connected).await?;
    set_hosts(w, &format!("{} {NAME}.{SEARCH}\n", IP_SYSLOG.s())).await?;
    wait_count(w, &connected, base, 90).await?;
    expect_delivery(w).await?;

    log("ping by name through the same resolver (nos-probed)");
    set_hosts(w, &format!("{} {NAME}.{SEARCH}\n", IP_DNS.s())).await?;
    // The resolver reads the hosts file on change: ping until the name resolves.
    crate::poll::until(
        60,
        &format!("ping {NAME} by name gets 3 replies"),
        || async {
            let (status, body) = a
                .rest(
                    reqwest::Method::POST,
                    "/v1/ping",
                    Some(&format!(
                        r#"{{"host":"{NAME}","routing_table":"rt1","count":3,"timeout_ms":1000}}"#
                    )),
                )
                .await?;
            Ok(
                (status == 200 && body.matches("event: reply").fold(0, |n, _| n + 1) == 3)
                    .then_some(()),
            )
        },
    )
    .await?;

    log("cleanup");
    a.edit(|c| {
        c.logging.syslog.retain(|s| s.name != SYSLOG_NAME);
        c.dns = nos_proto::schema::DnsSettings::default();
        Ok(())
    })
    .await
    .context("removing the dns test config")?;
    a.provision(&["--hostname", "nos"]).await?;
    w.dock.container_remove(SYSLOG_COLLECTOR).await;
    w.dock.container_remove(DNS_CONTAINER).await;
    Ok(())
}
