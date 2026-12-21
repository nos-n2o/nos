//! `macsec` (#1847): MACsec with MKA, NOS to NOS, on the `link_veths` pair
//! (`eth1` of both). Each router has a `macsec0` link on `eth1` with an
//! address. Waits are on the typed `macsec-*` events (the SAK identifier is
//! the join key between the two routers), the oracles are `GET /v1/macsec`
//! (peers, key server, the kernel's per-association counters) and
//! `GET /v1/capture` on the parent (what is really on the wire).

use anyhow::{bail, ensure, Context as _};
use nos_proto::schema::{
    AdminKey, Interface, InterfaceAddress, MacsecAttach, MacsecProfile, Subinterface,
};
use nos_proto::{Config, EventKind, TelemetryEvent};
use reqwest::Method;
use serde_json::Value;

use super::capture::{open, parse_pcapng};
use crate::events::milestone_matches;
use crate::router::{log, Router};
use crate::world::World;

/// Test-only trigger file of `nos-macsecd --rekey-file` (dev-args builds).
const REKEY_FILE: &str = "/run/nos/macsec-rekey";
const ADDR_A: &str = "10.88.0.1";
const ADDR_B: &str = "10.88.0.2";
/// 256-bit CAKs (hex): the right one and a wrong one.
const CAK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const CAK_WRONG: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const CKN: &str = "6e6f732d6d6163736563";
const IFACE: &str = "macsec0";
const SPACING: &str = "sleep 0.1"; // pace: spacing of the ping stimulus

fn config(c: &mut Config, local: &str, priority: u8, cak: &str) {
    c.admin.keys.retain(|k| k.label != "cak1");
    c.admin.keys.push(AdminKey {
        label: "cak1".into(),
        secret: cak.into(),
    });
    c.macsec_profiles = vec![MacsecProfile {
        name: "m1".into(),
        cak_ref: Some("cak1".into()),
        ckn: Some(CKN.into()),
        key_server_priority: Some(priority),
        macsec_key_server: true,
        replay_window: Some(32),
        ..MacsecProfile::default()
    }];
    c.interfaces.retain(|i| i.name != "eth1" && i.name != IFACE);
    c.interfaces.push(Interface {
        name: "eth1".into(),
        ..Default::default()
    });
    c.interfaces.push(Interface {
        name: IFACE.into(),
        macsec: MacsecAttach {
            parent: Some("eth1".into()),
            profile: Some("m1".into()),
        },
        subinterfaces: vec![Subinterface {
            tag: 0,
            addresses: vec![InterfaceAddress {
                address: format!("{local}/30").parse().expect("an address"),
                label: None,
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
}

fn field(e: &TelemetryEvent, name: &str) -> Option<String> {
    match &e.kind {
        EventKind::Milestone { fields, .. } => fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone()),
        _ => None,
    }
}

fn ev(name: &'static str) -> impl Fn(&TelemetryEvent) -> bool {
    move |e| milestone_matches(e, name, &[("interface".into(), IFACE.into())])
}

async fn sh(w: &World, router: &str, script: &str) -> anyhow::Result<(i64, String)> {
    w.dock.exec_root(router, &["sh", "-c", script]).await
}

async fn status(r: &Router) -> anyhow::Result<Value> {
    let (s, body) = r.rest(Method::GET, "/v1/macsec", None).await?;
    ensure!(s == 200, "GET /v1/macsec: {s}: {body}");
    let j: Value = serde_json::from_str(&body)?;
    j["links"]
        .as_array()
        .and_then(|l| l.iter().find(|x| x["interface"] == IFACE))
        .cloned()
        .with_context(|| format!("no {IFACE} in {body}"))
}

/// `(direction, packets)` sums over the kernel associations of a status.
fn packets(link: &Value, dir: &str) -> u64 {
    link["sas"].as_array().map_or(0, |a| {
        a.iter()
            .filter(|s| s["direction"] == dir)
            .filter_map(|s| s["packets"].as_u64())
            .sum()
    })
}

/// Starts a loop of single pings from router-a, one `ok`/`lost` line each.
async fn start_pings(w: &World) -> anyhow::Result<()> {
    let script = format!(
        "rm -f /tmp/macsec-stop /tmp/macsec-ping.out; \
         (while [ ! -e /tmp/macsec-stop ]; do \
            if ping -c 1 -W 1 {ADDR_B} >/dev/null 2>&1; then echo ok; else echo lost; fi; \
            {SPACING}; done >/tmp/macsec-ping.out 2>&1; echo done >>/tmp/macsec-ping.out) \
         >/dev/null 2>&1 &"
    );
    let (code, out) = sh(w, "router-a", &script).await?;
    ensure!(code == 0, "ping loop: {out}");
    Ok(())
}

/// Stops the loop, waits for it to end, returns `(ok, lost)`.
async fn stop_pings(w: &World) -> anyhow::Result<(usize, usize)> {
    sh(w, "router-a", ": > /tmp/macsec-stop").await?;
    crate::poll::until(30, "the ping loop ended", || async {
        let (_, out) = sh(w, "router-a", "cat /tmp/macsec-ping.out").await?;
        Ok(out.lines().any(|l| l.trim() == "done").then_some(out))
    })
    .await
    .map(|out| {
        (
            out.lines()
                .filter(|l| l.trim() == "ok")
                .collect::<Vec<_>>()
                .len(),
            out.lines()
                .filter(|l| l.trim() == "lost")
                .collect::<Vec<_>>()
                .len(),
        )
    })
}

async fn ping_ok(w: &World, count: u32) -> anyhow::Result<bool> {
    let (code, _) = sh(
        w,
        "router-a",
        &format!("ping -c {count} -W 1 {ADDR_B} >/dev/null 2>&1"),
    )
    .await?;
    Ok(code == 0)
}

#[allow(clippy::many_single_char_names, reason = "a and b are the routers")]
pub async fn macsec(w: &mut World) -> anyhow::Result<()> {
    w.up(&[&format!("--macsecd-arg=--rekey-file={REKEY_FILE}")])
        .await?;
    w.link_veths().await?;
    let (a, b) = (w.a()?, w.b()?);
    for r in ["router-a", "router-b"] {
        let (code, out) = sh(w, r, "ip link set eth1 up").await?;
        ensure!(code == 0, "{r}: {out}");
    }

    log("both routers configure macsec0 on eth1: one SAK, both transmit, router-a (priority 10) is the key server");
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    a.edit(|c| {
        config(c, ADDR_A, 10, CAK);
        Ok(())
    })
    .await?;
    b.edit(|c| {
        config(c, ADDR_B, 20, CAK);
        Ok(())
    })
    .await?;
    let tx_a = a
        .events
        .next(ca, "macsec-tx-enabled on a", 90, ev("macsec-tx-enabled"))
        .await?;
    let sak = field(&tx_a.ev, "sak_id").context("no sak_id")?;
    b.events
        .next(cb, "macsec-tx-enabled on b with the same SAK", 90, |e| {
            ev("macsec-tx-enabled")(e) && field(e, "sak_id").as_deref() == Some(&sak)
        })
        .await?;
    let (la, lb) = (status(a).await?, status(b).await?);
    ensure!(
        la["peers"]
            .as_array()
            .is_some_and(|p| p.len() == 1 && p[0]["live"] == true),
        "a: {la}"
    );
    ensure!(
        lb["peers"]
            .as_array()
            .is_some_and(|p| p.len() == 1 && p[0]["live"] == true),
        "b: {lb}"
    );
    ensure!(
        la["is_key_server"] == true && lb["is_key_server"] == false,
        "exactly router-a is the key server: {la} {lb}"
    );
    ensure!(
        la["key_server"] == la["mi"] && lb["key_server"] == la["mi"],
        "both name router-a: {la} {lb}"
    );
    ensure!(
        la["sak_id"] == lb["sak_id"] && la["sak_id"] == sak.as_str(),
        "{la} {lb}"
    );
    ensure!(
        !la.to_string().contains(CAK),
        "the CAK leaks into the status"
    );

    log("traffic over macsec0: the kernel counts encrypted frames, the wire shows no IPv4");
    ensure!(ping_ok(w, 1).await?, "ping over macsec0 before the capture");
    let client = a.rest.stream_client().await?;
    let resp = open(a, &client, &[("interface", "eth1"), ("count", "8")])
        .await?
        .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    // The tap is armed: pings produce two encrypted frames each.
    ensure!(ping_ok(w, 6).await?, "ping over macsec0");
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    let types: Vec<u16> = pkts
        .iter()
        .map(|p| u16::from_be_bytes([p.data[12], p.data[13]]))
        .collect();
    ensure!(
        types.contains(&0x88E5),
        "no MACsec frame on the wire: {types:x?}"
    );
    // The kernel's own IPv6 link chatter (MLD, ND of eth1 itself, 0x86DD) is not the ping's
    // payload and rides outside MACsec; the data is IPv4, which must never appear in clear (#2035).
    ensure!(
        types.iter().all(|t| matches!(*t, 0x88E5 | 0x888E | 0x86DD)),
        "a frame that is neither MACsec, EAPOL nor IPv6 link chatter: {types:x?}"
    );
    let (la, lb) = (status(a).await?, status(b).await?);
    ensure!(
        packets(&la, "tx") >= 1 && packets(&lb, "rx") >= 1,
        "{la} {lb}"
    );

    log("a rekey: both SAs are installed, then transmit moves, then the old SA goes; no ping is lost");
    start_pings(w).await?;
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    sh(w, "router-a", &format!("echo 1 > {REKEY_FILE}")).await?;
    let new = a
        .events
        .next(ca, "a installs a new SAK", 90, |e| {
            ev("macsec-sak-installed")(e) && field(e, "sak_id").as_deref() != Some(&sak)
        })
        .await?;
    let new_sak = field(&new.ev, "sak_id").context("no sak_id")?;
    for (r, cur) in [(a, ca), (b, cb)] {
        r.events
            .next(cur, "tx moves to the new SAK", 90, |e| {
                ev("macsec-tx-enabled")(e) && field(e, "sak_id").as_deref() == Some(&new_sak)
            })
            .await?;
        r.events
            .next(cur, "the old SAK is retired", 90, ev("macsec-sak-retired"))
            .await?;
    }
    let (ok, lost) = stop_pings(w).await?;
    ensure!(
        ok > 0 && lost == 0,
        "the rekey lost pings: {ok} ok, {lost} lost"
    );
    ensure!(
        status(a).await?["sak_id"] == status(b).await?["sak_id"],
        "SAK ids differ"
    );
    for r in [a, b] {
        let l = status(r).await?;
        let n = |d: &str| {
            l["sas"].as_array().map_or(0, |v| {
                v.iter()
                    .filter(|x| x["direction"] == d)
                    .collect::<Vec<_>>()
                    .len()
            })
        };
        ensure!(
            n("tx") == 1 && n("rx") == 1,
            "the old SA is not removed: {l}"
        );
    }

    log("router-b changes its CAK: the peer is lost, no key remains, no ping passes");
    let ca = a.events.cursor();
    b.edit(|c| {
        config(c, ADDR_B, 20, CAK_WRONG);
        Ok(())
    })
    .await?;
    a.events
        .next(ca, "a loses its peer", 90, ev("macsec-peer-lost"))
        .await?;
    a.events
        .next(ca, "a drops its SAK", 90, ev("macsec-sak-retired"))
        .await?;
    // The empty set was pushed before the next MKPDU: no transmit association is left.
    let la = status(a).await?;
    ensure!(
        la["sas"]
            .as_array()
            .is_some_and(|s| s.iter().all(|x| x["direction"] != "tx")),
        "a transmit association is left: {la}"
    );
    ensure!(!ping_ok(w, 2).await?, "a ping crossed a link without a key");
    let lb = status(b).await?;
    ensure!(
        lb["peers"]
            .as_array()
            .is_some_and(|p| p.iter().all(|x| x["live"] != true)),
        "a wrong CAK made a live peer: {lb}"
    );
    ensure!(
        lb["rx_dropped"].as_u64().unwrap_or(0) > 0,
        "no MKPDU was dropped: {lb}"
    );

    log("the right CAK again: a new SAK, traffic recovers");
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    b.edit(|c| {
        config(c, ADDR_B, 20, CAK);
        Ok(())
    })
    .await?;
    let tx = a
        .events
        .next(ca, "a transmits again", 90, ev("macsec-tx-enabled"))
        .await?;
    let sak2 = field(&tx.ev, "sak_id").context("no sak_id")?;
    ensure!(sak2 != sak && sak2 != new_sak, "the old SAK came back");
    b.events
        .next(cb, "b transmits with the same SAK", 90, |e| {
            ev("macsec-tx-enabled")(e) && field(e, "sak_id").as_deref() == Some(&sak2)
        })
        .await?;
    ensure!(ping_ok(w, 3).await?, "no traffic after recovery");
    if a.events.check().is_err() || b.events.check().is_err() {
        bail!("an event stream lost events");
    }
    Ok(())
}
