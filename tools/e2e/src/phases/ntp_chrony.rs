//! `ntp-chrony` (#1769): NTS-KE and authenticated NTP against chrony, an
//! independent implementation of RFC 8915 (our own stub shares our reading of
//! the RFC). chrony runs `-x` (it never sets the lab's clock); `nos-ntpd`
//! runs `--clock noop`. Self-contained.

use anyhow::bail;
use nos_proto::schema::{Host, NtpServer, NtpTls};
use sha2::{Digest, Sha256};

use crate::consts::*;
use crate::router::log;
use crate::world::World;

fn chrony_dockerfile() -> &'static str {
    "FROM debian:trixie-slim\n\
     RUN apt-get update && apt-get install -y --no-install-recommends chrony \\\n \
     && rm -rf /var/lib/apt/lists/*\n"
}

const CONF: &str = "user root\n\
    port 123\n\
    ntsport 4460\n\
    ntsservercert /etc/chrony/nts.crt\n\
    ntsserverkey /etc/chrony/nts.key\n\
    local stratum 10\n\
    allow\n";

pub async fn ntp_chrony(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    let a = w.a()?;
    w.dock
        .ensure_image(CHRONY_IMAGE, chrony_dockerfile())
        .await?;
    let kp = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec![IP_CHRONY.s().to_string()])?.self_signed(&kp)?;
    let fp: Vec<String> = Sha256::digest(cert.der())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    w.dock.container_remove(CHRONY).await;
    w.dock
        .start_third_party(
            CHRONY,
            CHRONY_IMAGE,
            NET,
            IP_CHRONY.s(),
            &["chronyd", "-d", "-x", "-f", "/etc/chrony/chrony.conf"],
            &[
                ("/etc/chrony", "chrony.conf", CONF.as_bytes()),
                ("/etc/chrony", "nts.crt", cert.pem().as_bytes()),
                ("/etc/chrony", "nts.key", kp.serialize_pem().as_bytes()),
            ],
            &[],
            None,
        )
        .await?;
    crate::poll::until(60, "chronyd answers", || async {
        let (code, _) = w.dock.exec(CHRONY, &["chronyc", "-n", "tracking"]).await?;
        Ok((code == 0).then_some(()))
    })
    .await?;
    let (_, ver) = w.dock.exec(CHRONY, &["chronyd", "--version"]).await?;
    log(format!("chrony: {}", ver.trim()));

    a.edit(|c| {
        c.ntp.servers = vec![NtpServer {
            name: "chrony".into(),
            address: Host::Ip(IP_CHRONY.s().parse().expect("ip")),
            routing_table: Some("rt1".into()),
            nts: true,
            tls: Some(NtpTls {
                fingerprint: Some(format!("SHA-256:{}", fp.join(":"))),
                ..NtpTls::default()
            }),
            ..NtpServer::default()
        }];
        Ok(())
    })
    .await?;
    let st = a
        .wait_state("/v1/ntp", 120, |j| {
            j["synchronized"] == true
                && j["servers"].as_array().is_some_and(|s| {
                    s.iter().any(|x| {
                        x["name"] == "chrony"
                            && x["reachable"] == true
                            && x["nts_cookies"].as_u64().unwrap_or(0) > 0
                    })
                })
        })
        .await;
    if let Err(e) = st {
        let logs = w.dock.logs(CHRONY).await.unwrap_or_default();
        bail!("{e}\nchrony log:\n{logs}");
    }
    let (_, sources) = w
        .dock
        .exec(
            CHRONY,
            &["sh", "-c", "chronyc -h 127.0.0.1 serverstats 2>&1 || true"],
        )
        .await?;
    log(format!(
        "chrony serverstats: {}",
        sources.replace('\n', " | ")
    ));

    a.edit(|c| {
        c.ntp.servers.clear();
        Ok(())
    })
    .await?;
    w.dock.container_remove(CHRONY).await;
    Ok(())
}
