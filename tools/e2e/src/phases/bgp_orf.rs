//! Prefix ORF (RFC 5291/5292, #2063) against FRR.

use crate::consts::*;
use crate::router::{log, strings, A};
use crate::world::World;

use super::bgp::wait_peer;
use super::frr::{frr_start, frr_vtysh_json};

/// Router-a's three redistributed static routes: two inside FRR's `10.71.0.0/16`
/// filter, one outside it.
const ORF_S1: &str = "10.71.1.0/24";
const ORF_S2: &str = "10.71.2.0/24";
const ORF_S3: &str = "10.72.0.0/24";
/// What FRR originates (`network`).
const FRR_ORF_1: &str = "198.18.211.0/24";
const FRR_ORF_2: &str = "198.18.212.0/24";

/// One `vtysh` configuration command (several `-c`) on router-f.
async fn frr_conf(w: &World, cmds: &[&str]) -> anyhow::Result<String> {
    let mut argv = vec!["vtysh", "-c", "configure terminal"];
    for c in cmds {
        argv.extend(["-c", c]);
    }
    let (code, out) = w.dock.exec("router-f", &argv).await?;
    anyhow::ensure!(code == 0, "FRR `{cmds:?}` failed: {out}");
    Ok(out)
}

async fn frr_run(w: &World, cmd: &str) -> anyhow::Result<String> {
    let (code, out) = w.dock.exec("router-f", &["vtysh", "-c", cmd]).await?;
    anyhow::ensure!(code == 0, "FRR `{cmd}` failed: {out}");
    Ok(out)
}

/// Receive and send, both ways, against FRR 10.7 (`capability orf prefix-list
/// both`):
/// - FRR's inbound prefix-list reaches router-a as an ORF: of three routes,
///   only the two inside it are sent (`advertised_prefixes`, router-a's own
///   count, not FRR's inbound filtering);
/// - FRR adds an entry and pushes it (`in prefix-filter`): the third
///   route follows on the same session (no re-establishment);
/// - router-a sends a prefix-list of its own: FRR originates two prefixes and
///   sends one (`accepted_prefixes`); the list changes in place (REMOVE-ALL,
///   then the entries) and FRR follows, again with no reset.
pub async fn bgp_orf_frr(w: &mut World) -> anyhow::Result<()> {
    let flags = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--static-route",
        ORF_S1,
        "--static-route",
        ORF_S2,
        "--static-route",
        ORF_S3,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
        "--orf-receive",
    ]);
    w.start(A, Some(flags.clone()), &[]).await?;
    w.dock.container_remove("router-g").await;
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         ip prefix-list ORFIN seq 5 permit 10.71.0.0/16 le 24\n!\n\
         router bgp {ASN_G}\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
         no bgp network import-check\n neighbor {IP_A} remote-as {ASN_A}\n \
         address-family ipv4 unicast\n  network {FRR_ORF_1}\n  network {FRR_ORF_2}\n  \
         neighbor {IP_A} capability orf prefix-list both\n  \
         neighbor {IP_A} prefix-list ORFIN in\n exit-address-family\nexit\n"
    );
    frr_start(w, "router-f", NET, IP_G.s(), &["bgpd"], "", &conf).await?;
    let a = w.a()?;
    a.established().await?;

    log("FRR's inbound filter is router-a's outbound one: 2 of 3 routes are sent");
    wait_peer(
        a,
        IP_G.s(),
        "orf receive negotiated, 2 advertised",
        90,
        |p| {
            p["negotiated"]["orf"]
                .as_array()
                .is_some_and(|o| o.iter().any(|v| v == "ipv4 receive"))
                && p["advertised_prefixes"]["ipv4"] == 2
        },
    )
    .await?;
    let est = a.count_established();

    log("FRR adds an entry and pushes it: the third route follows, no reset");
    frr_conf(w, &["ip prefix-list ORFIN seq 10 permit 10.72.0.0/24"]).await?;
    frr_run(
        w,
        &format!("clear bgp ipv4 unicast {IP_A} in prefix-filter"),
    )
    .await?;
    wait_peer(a, IP_G.s(), "3 advertised", 60, |p| {
        p["advertised_prefixes"]["ipv4"] == 3
    })
    .await?;
    anyhow::ensure!(a.count_established() == est, "the session was reset");

    log("router-a sends a prefix-list of its own: FRR sends only its first prefix");
    let with = |extra: &[&str]| {
        let mut f = flags.clone();
        f.extend(strings(extra));
        f
    };
    a.provision_flags(&with(&[
        "--orf-send",
        "orf-out",
        "--orf-send-prefix",
        FRR_ORF_1,
    ]))
    .await?;
    wait_peer(a, IP_G.s(), "orf both ways, 1 accepted", 90, |p| {
        let orf = p["negotiated"]["orf"].to_string();
        orf.contains("ipv4 receive")
            && orf.contains("ipv4 send")
            && p["accepted_prefixes"]["ipv4"] == 1
    })
    .await?;
    let est = a.count_established();

    log("the list changes in place: a second entry, then FRR sends both");
    a.provision_flags(&with(&[
        "--orf-send",
        "orf-out",
        "--orf-send-prefix",
        FRR_ORF_1,
        "--orf-send-prefix",
        FRR_ORF_2,
    ]))
    .await?;
    wait_peer(a, IP_G.s(), "2 accepted", 60, |p| {
        p["accepted_prefixes"]["ipv4"] == 2
    })
    .await?;
    log("the first entry goes: FRR withdraws it");
    a.provision_flags(&with(&[
        "--orf-send",
        "orf-out",
        "--orf-send-prefix",
        FRR_ORF_2,
        "--orf-send-remove-prefix",
        FRR_ORF_1,
    ]))
    .await?;
    wait_peer(a, IP_G.s(), "1 accepted", 60, |p| {
        p["accepted_prefixes"]["ipv4"] == 1
    })
    .await?;
    anyhow::ensure!(
        a.count_established() == est,
        "the session was reset by a list change"
    );

    log("a list of 450 entries needs three messages: FRR obeys the entry of the last one");
    // 450 IPv4 /24 entries are about 5 KB: over the 4096 octets of one message.
    // The entry FRR must obey comes last, so only the last message carries it;
    // the one before it (FRR_ORF_2) goes.
    let fillers: Vec<String> = (0..450u32)
        .map(|i| format!("10.{}.{}.0/24", 200 + (i >> 8), i & 255))
        .collect();
    let mut extra = vec!["--orf-send".to_string(), "orf-out".to_string()];
    for f in &fillers {
        extra.extend(["--orf-send-prefix".to_string(), f.clone()]);
    }
    extra.extend(
        [
            "--orf-send-prefix",
            FRR_ORF_1,
            "--orf-send-remove-prefix",
            FRR_ORF_2,
        ]
        .map(String::from),
    );
    let relearned =
        crate::events::RouteQ::keys("loc-rib-best-path-updated", [format!("{FRR_ORF_1} ")]);
    let before = a.count_route(&relearned);
    let mut big = flags.clone();
    big.extend(extra);
    a.provision_flags(&big).await?;
    a.wait_n_route(&relearned, before, 60).await?;
    wait_peer(
        a,
        IP_G.s(),
        "only the last entry's prefix accepted",
        60,
        |p| p["accepted_prefixes"]["ipv4"] == 1,
    )
    .await?;
    anyhow::ensure!(
        a.count_established() == est,
        "the session was reset by a long list"
    );
    // FRR still sees router-a's ORF capability and its own routes.
    let v = frr_vtysh_json(w, "show bgp ipv4 unicast summary json").await?;
    anyhow::ensure!(v.to_string().contains(IP_A.s()), "FRR lost the peer: {v}");
    Ok(())
}
