//! `evpn-esi-frr` and `evpn-mobility-frr` (#1850): router-a's EVPN against FRR
//! 10.7 zebra/bgpd (`router-f`, at `IP_G`, peering router-a directly), group
//! `multi-evpn`.
//!
//! FRR's EVPN multi-homing elects the DF by preference only (`es-df-pref`, RFC
//! 9785 algorithm 2); it has no RFC 7432 modulo and no RFC 8584 HRW. Against
//! NOS's modulo default the two never agree on a DF: the first steps assert what
//! each side reports. With `df-algorithm preference` (#1946) both name the same
//! DF whatever the preferences. Forwarding is not tested.

use anyhow::Context as _;
use reqwest::Method;
use serde_json::Value;

use super::bgp::{bond_name, evpn_flags, netns_a};
use super::frr::{frr_dump_on_err, frr_start, frr_vtysh_json};
use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, Router, A};
use crate::world::World;

/// The ESI both PEs share (type 0, arbitrary), and FRR's preference for it.
const FRR_DF_PREF: u32 = 50000;
/// MACs: one behind FRR's bond, one behind NOS's bond, one mobile.
const FRR_ES_MAC: &str = "02:00:00:00:0f:01";
const NOS_ES_MAC: &str = "02:00:00:00:0f:02";

/// FRR's PE: a bridge `br0` with the domain's VXLAN device, an access port
/// `d2`, and (`es`) a bond `bond1` over a dummy member `d1` that is the
/// segment's port. Zebra starts the Type-4/Type-1 for it. `evpn mh
/// startup-delay` is low (default 180 s); the route targets are the lab's:
/// import what NOS exports, export what NOS imports.
fn frr_conf(es: bool) -> String {
    let es_cfg = if es {
        format!("interface bond1\n evpn mh es-id {ESI}\n evpn mh es-df-pref {FRR_DF_PREF}\nexit\n")
    } else {
        String::new()
    };
    format!(
        "frr defaults traditional\nhostname router-f\n!\nevpn mh startup-delay 5\n{es_cfg}!\n\
         router bgp {ASN_G}\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
         neighbor {IP_A} remote-as {ASN_A}\n address-family l2vpn evpn\n  \
         neighbor {IP_A} activate\n  advertise-all-vni\n  vni {EVPN_VNI}\n   \
         route-target import {EVPN_RT_EXPORT}\n   route-target export {EVPN_RT_IMPORT}\n  \
         exit-vni\n exit-address-family\nexit\n"
    )
}

fn frr_setup(es: bool) -> String {
    let bond = if es {
        " && ip link add bond1 type bond mode 802.3ad && ip link set d1 master bond1 \
         && ip link set bond1 master br0 && ip link set bond1 up"
    } else {
        ""
    };
    format!(
        "ip link add br0 type bridge && \
         ip link add vx{EVPN_VNI} type vxlan id {EVPN_VNI} local {IP_G} dstport 4789 nolearning && \
         ip link set vx{EVPN_VNI} master br0 && ip link add d1 type dummy && \
         ip link add d2 type dummy && ip link set d2 master br0 && ip link set d2 up{bond} && \
         ip link set d1 up && ip link set br0 up && ip link set vx{EVPN_VNI} up"
    )
}

/// router-a: the domain, a bond (`es`: with the ESI), an access port `evpn0`.
fn nos_flags(es: bool) -> Vec<String> {
    let mut f = evpn_flags();
    f.extend(strings(&[
        "--broadcast-domain",
        EVPN_DOMAIN,
        "--evpn-vni",
        &EVPN_VNI.to_string(),
        "--evpn-rd",
        EVPN_RD,
        "--evpn-rt-import",
        EVPN_RT_IMPORT,
        "--evpn-rt-export",
        EVPN_RT_EXPORT,
        "--evpn-vtep-source-interface",
        "eth0",
        "--evpn-redistribute-bgp",
        "r1",
    ]));
    if es {
        f.extend(strings(&[
            "--port-aggregate",
            "bond1",
            "--port-aggregate-esi",
            ESI,
            "--port-aggregate-untagged-domain",
            EVPN_DOMAIN,
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--enslave-interface-into-port-aggregate",
            "eth2",
        ]));
    }
    f
}

async fn fdb_table(a: &Router) -> anyhow::Result<Value> {
    let body = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    Ok(serde_json::from_str(&body)?)
}

/// Starts router-a (with the DF wait timer) and FRR as its EVPN peer.
// start-ok: fresh lab: the VXLAN device, DF election and MAC learn happen once per phase
async fn start(w: &mut World, es: bool) -> anyhow::Result<()> {
    w.start(A, Some(evpn_flags()), &[DF_WAIT_ARG]).await?;
    if es {
        w.connect_bond_networks().await?;
    }
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    frr_start(
        w,
        "router-f",
        NET,
        IP_G.s(),
        &["bgpd"],
        &frr_setup(es),
        &frr_conf(es),
    )
    .await?;
    w.a()?.provision_flags(&nos_flags(es)).await?;
    let a = w.a()?;
    a.wait_ms(
        crate::events::Cursor::START,
        "vxlan-device-ready",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("vni".to_string(), EVPN_VNI.to_string()),
            ("vxlan".to_string(), format!("vx{EVPN_VNI}")),
        ],
        90,
    )
    .await?;
    Ok(())
}

const SHOWS: [&str; 5] = [
    "show evpn es detail json",
    "show bgp l2vpn evpn es json",
    "show evpn mac vni all json",
    "show bgp l2vpn evpn summary json",
    "show bgp l2vpn evpn route json",
];

fn ip_u32(s: &str) -> u32 {
    u32::from(s.parse::<std::net::Ipv4Addr>().expect("literal"))
}

/// Whether router-a is the modulo DF against FRR: the candidates ascending by
/// address, `VNI mod 2`. Deterministic: `IP_A` (.2) is below `IP_G` (.6) in
/// every lab slot, so the list is `[router-a, router-f]` and 10100 mod 2 = 0.
fn nos_is_df() -> bool {
    let mut c = [ip_u32(IP_A.s()), ip_u32(IP_G.s())];
    c.sort_unstable();
    c[EVPN_VNI as usize % 2] == ip_u32(IP_A.s())
}

async fn fdb_wait(a: &Router, secs: u64, pred: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
    a.wait_state(&format!("/v1/fdb/{EVPN_DOMAIN}"), secs, pred)
        .await
}

fn has_mac(t: &Value, mac: &str, source: &str) -> bool {
    t["macs"]
        .as_array()
        .is_some_and(|m| m.iter().any(|x| x["mac"] == mac && x["source"] == source))
}

fn pes_are(t: &Value, want: &[&str]) -> bool {
    t["segments"][0]["pes"].as_array().is_some_and(|p| {
        p.iter()
            .map(|x| x.as_str().unwrap_or(""))
            .eq(want.iter().copied())
    })
}

/// Polls an FRR json `cmd` until `ok` holds.
async fn frr_json_until(
    w: &World,
    cmd: &str,
    secs: u64,
    ok: impl Fn(&Value) -> bool,
) -> anyhow::Result<Value> {
    crate::poll::until(secs, &format!("FRR `{cmd}` matches"), || async {
        Ok(frr_vtysh_json(w, cmd).await.ok().filter(|v| ok(v)))
    })
    .await
}

/// `ip`/`bridge` inside router-f.
async fn frr_sh(w: &World, cmd: &str) -> anyhow::Result<()> {
    let (code, out) = w.dock.exec("router-f", &["sh", "-c", cmd]).await?;
    anyhow::ensure!(code == 0, "router-f `{cmd}`: {out}");
    Ok(())
}

/// `frr_sh` until it succeeds: after an ES comes back zebra holds the bond
/// protodown for its startup delay, and the kernel refuses FDB writes meanwhile.
async fn frr_sh_retry(w: &World, cmd: &str, secs: u64) -> anyhow::Result<()> {
    crate::poll::until(secs, &format!("router-f `{cmd}` succeeds"), || async {
        let (code, _) = w.dock.exec("router-f", &["sh", "-c", cmd]).await?;
        Ok((code == 0).then_some(()))
    })
    .await
}

fn es_of(v: &Value) -> Value {
    v.as_array()
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null)
}

/// The `dfAlgorithm` FRR records for VTEP `ip` in `show evpn es detail json`
/// (`vteps[]` is `{vtep, dfAlgorithm, dfPreference, nexthopId}`); `None` while
/// zebra does not list that VTEP.
fn vtep_alg<'a>(v: &'a Value, ip: &str) -> Option<&'a str> {
    let first = v.as_array()?.first()?;
    let e = first["vteps"]
        .as_array()?
        .iter()
        .find(|e| e["vtep"] == ip)?;
    Some(e["dfAlgorithm"].as_str().unwrap_or(""))
}

fn flags_of(es: &Value) -> String {
    es["flags"].to_string()
}

pub async fn evpn_esi_frr(w: &mut World) -> anyhow::Result<()> {
    start(w, true).await?;
    match esi_steps(w).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let a = w.a()?;
            Err(frr_dump_on_err(w, e, &SHOWS, &[(a, "evpn\\|df\\|fdb")]).await)
        }
    }
}

// start-ok: fresh lab: the VXLAN device, DF election and MAC learn happen once per phase
async fn esi_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let bond = bond_name(a, "bond1").await?;
    let (ip_a, ip_g) = (IP_A.s(), IP_G.s());
    let both = [ip_a, ip_g].map(str::to_owned);
    let mut ordered = both.clone();
    ordered.sort_by_key(|s| ip_u32(s));
    let ordered: Vec<&str> = ordered.iter().map(String::as_str).collect();

    log("both ways: FRR's Type-4, Type-1 and Type-2 reach NOS; NOS is a remote VTEP of the ESI on FRR");
    let t = fdb_wait(a, 120, |t| {
        pes_are(t, &ordered) && t["segments"][0]["ad_pes"].to_string().contains(ip_g)
    })
    .await?;
    let bgp = a
        .wait_state("/v1/bgp/evpn", 60, |v| {
            let s = v.to_string();
            s.contains("df-election:preference")
                && s.contains("pref=50000")
                && s.contains("ES-Import:11:22:33:44:55:66")
        })
        .await?;
    anyhow::ensure!(
        bgp.to_string().contains("esi-label:all-active"),
        "FRR's per-ES A-D carries no ESI Label: {bgp}"
    );
    // RFC 7432 §7.6: NOS's Type-4 carries a type 1 RD `<vtep>:0`.
    frr_json_until(w, "show bgp l2vpn evpn route type es json", 60, |v| {
        v.to_string().contains(&format!("\"{ip_a}:0\""))
    })
    .await?;
    frr_json_until(w, "show bgp l2vpn evpn es json", 60, |v| {
        es_of(v)["vteps"].to_string().contains(ip_a)
            && es_of(v)["vteps"].to_string().contains("esr")
    })
    .await?;

    log("NOS's reading: modulo (FRR's alg 2 is none to NOS), no AC-DF; the winner follows the lab addresses");
    anyhow::ensure!(t["segments"][0]["df_algorithm"] == "Modulo", "{t}");
    let role = if nos_is_df() { "df" } else { "non-df" };
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "df-elected",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("esi", ESI),
                kv("port", &bond),
                kv("role", role),
                kv("algorithm", "modulo"),
                kv("ac_df", "false"),
                kv("pes", &ordered.join(",")),
            ],
        ),
        60,
    )
    .await?;
    // timer: df-wait 12s (the election applies when the DF wait ends)
    let t = fdb_wait(a, 40, |t| {
        t["segments"][0]["designated_forwarder"] == nos_is_df()
    })
    .await?;
    log(format!(
        "NOS DF={}",
        t["segments"][0]["designated_forwarder"]
    ));

    log("FRR's reading: NOS is service-carving (modulo) with no preference; FRR records its own DF flag");
    // Ordered waits (#1972): zebra learns the NOS VTEP first, then its DF algorithm.
    // A red run names the step that never came.
    frr_json_until(w, "show evpn es detail json", 45, |v| {
        vtep_alg(v, ip_a).is_some()
    })
    .await
    .map_err(|e| anyhow::anyhow!("step 1, zebra never listed the NOS VTEP: {e:#}"))?;
    let es = frr_json_until(w, "show evpn es detail json", 45, |v| {
        vtep_alg(v, ip_a) == Some("service-carving")
    })
    .await
    .map_err(|e| {
        anyhow::anyhow!("step 2, zebra listed the NOS VTEP but not service-carving (zebra holds the NOS VTEP without ESR: FRR does not re-send an ESR whose alg/pref are 0/0 after the per-EVI A-D; NOS must send the Type-4 first, #1990): {e:#}")
    })?;
    let es = es_of(&es);
    log(format!(
        "FRR flags {}: FRR does not implement modulo, it is non-DF whenever a peer is not preference-based",
        flags_of(&es)
    ));
    anyhow::ensure!(
        flags_of(&es).contains("nonDF"),
        "FRR is expected non-DF against a modulo peer: {es}"
    );

    log("RFC 9785: df-algorithm preference, NOS 40000 against FRR's 50000: FRR is the DF");
    let nos_df = preference_step(w, a, &bond, &ordered, 40000).await?;
    anyhow::ensure!(!nos_df, "NOS must lose with the lower preference");
    log("NOS 60000: NOS is the DF (FRR is revertive)");
    let nos_df = preference_step(w, a, &bond, &ordered, 60000).await?;
    anyhow::ensure!(nos_df, "NOS must win with the higher preference");
    log("equal preference (50000): the lower address wins on both sides");
    let nos_df = preference_step(w, a, &bond, &ordered, FRR_DF_PREF).await?;
    anyhow::ensure!(
        nos_df == (ip_u32(ip_a) < ip_u32(ip_g)),
        "tie must go to the lower address"
    );

    log("mass withdraw and aliasing: a MAC behind FRR's bond reaches NOS with the ESI while FRR's per-ES A-D is held");
    frr_sh(
        w,
        &format!("bridge fdb add {FRR_ES_MAC} dev bond1 master dynamic"),
    )
    .await?;
    fdb_wait(a, 40, |t| has_mac(t, FRR_ES_MAC, "Remote")).await?;
    log("ES down in FRR (a real zebra ES-down): Type-4 and Type-1 withdrawn, NOS drops the MAC");
    // The bond loses its carrier when its only member leaves it (a dummy member
    // that merely goes down does not come back into a 802.3ad aggregator).
    frr_sh(w, "ip link set d1 nomaster").await?;
    fdb_wait(a, 40, |t| {
        pes_are(t, &[ip_a])
            && t["segments"][0]["ad_pes"]
                .as_array()
                .is_some_and(Vec::is_empty)
            && !has_mac(t, FRR_ES_MAC, "Remote")
    })
    .await?;
    log("link up: the segment and the MAC come back");
    frr_sh(
        w,
        "ip link set d1 down && ip link set d1 master bond1 && ip link set d1 up",
    )
    .await?;
    frr_sh_retry(
        w,
        &format!("bridge fdb del {FRR_ES_MAC} dev bond1 master 2>/dev/null; bridge fdb add {FRR_ES_MAC} dev bond1 master dynamic"),
        45,
    )
    .await?;
    fdb_wait(a, 60, |t| {
        pes_are(t, &ordered) && has_mac(t, FRR_ES_MAC, "Remote")
    })
    .await?;

    log("the other way: a MAC pinned behind NOS's bond is known to FRR on the shared ES");
    netns_a(
        w,
        &[
            "bridge", "fdb", "add", NOS_ES_MAC, "dev", &bond, "master", "static",
        ],
    )
    .await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "local-mac-learned",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("mac", NOS_ES_MAC),
                kv("port", &bond.clone()),
            ],
        ),
        60,
    )
    .await?;
    frr_json_until(w, "show evpn mac vni all json", 40, |v| {
        v[EVPN_VNI.to_string()]["macs"][NOS_ES_MAC]["intf"] == "bond1"
    })
    .await?;
    Ok(())
}

/// Sets NOS's `df-preference` and checks both sides name the same DF. Returns
/// whether NOS is the DF. NOS's DF wait is over by then, so it re-elects at once.
// start-ok: fresh lab: the VXLAN device, DF election and MAC learn happen once per phase
async fn preference_step(
    w: &World,
    a: &Router,
    bond: &str,
    ordered: &[&str],
    pref: u32,
) -> anyhow::Result<bool> {
    let mut f = nos_flags(true);
    f.extend(strings(&[
        "--port-aggregate-df-algorithm",
        "preference",
        "--port-aggregate-df-preference",
        &pref.to_string(),
    ]));
    a.provision_flags(&f).await?;
    // Deterministic: the winner is the higher preference, a tie the lower address.
    let nos_df = pref > FRR_DF_PREF || (pref == FRR_DF_PREF && ip_u32(IP_A.s()) < ip_u32(IP_G.s()));
    let role = if nos_df { "df" } else { "non-df" };
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "df-elected",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("esi", ESI),
                kv("port", bond),
                kv("role", role),
                kv("algorithm", "preference"),
                kv("pes", &ordered.join(",")),
            ],
        ),
        60,
    )
    .await?;
    let t = fdb_wait(a, 40, |t| {
        t["segments"][0]["designated_forwarder"] == nos_df
            && t["segments"][0]["df_algorithm"] == "Preference"
    })
    .await?;
    anyhow::ensure!(t["segments"][0]["df_algorithm"] == "Preference", "{t}");
    let bgp = a
        .rest_expect(Method::GET, "/v1/bgp/evpn", None, 200)
        .await?;
    anyhow::ensure!(
        bgp.contains("df-election:preference") && bgp.contains("pref=50000"),
        "FRR's preference is not read as 50000: {bgp}"
    );
    frr_json_until(w, "show evpn es detail json", 40, |v| {
        flags_of(&es_of(v)).contains("nonDF") == nos_df
    })
    .await?;
    Ok(nos_df)
}

pub async fn evpn_mobility_frr(w: &mut World) -> anyhow::Result<()> {
    start(w, false).await?;
    match mobility_steps(w).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let a = w.a()?;
            Err(frr_dump_on_err(
                w,
                e,
                &[
                    "show evpn mac vni all json",
                    "show bgp l2vpn evpn route type macip json",
                ],
                &[(a, "evpn\\|mobility\\|fdb")],
            )
            .await)
        }
    }
}

/// FRR's view of `mac`: `(type, remoteSequence, localSequence)`.
fn frr_mac(v: &Value, mac: &str) -> Option<(String, u64, u64)> {
    let m = &v[EVPN_VNI.to_string()]["macs"][mac];
    Some((
        m["type"].as_str()?.to_string(),
        m["remoteSequence"].as_u64()?,
        m["localSequence"].as_u64()?,
    ))
}

#[allow(
    clippy::many_single_char_names,
    reason = "router and view handles, as in the other phases"
)]
// start-ok: fresh lab: the VXLAN device, DF election and MAC learn happen once per phase
async fn mobility_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let m = EVPN_MOBILE_MAC;
    let bridge = {
        let t = fdb_table(a).await?;
        t["bridge"].as_str().context("no bridge name")?.to_string()
    };
    netns_a(w, &["ip", "link", "add", EVPN_PORT, "type", "dummy"]).await?;
    netns_a(w, &["ip", "link", "set", EVPN_PORT, "master", &bridge]).await?;
    netns_a(w, &["ip", "link", "set", EVPN_PORT, "up"]).await?;

    log("a MAC learned on FRR's access port is a remote MAC on NOS");
    frr_sh(w, &format!("bridge fdb add {m} dev d2 master dynamic")).await?;
    fdb_wait(a, 90, |t| has_mac(t, m, "Remote")).await?;

    log("the host moves to NOS: NOS originates it with a higher sequence number, FRR's MAC turns remote");
    // A real frame's learning clears the extern_learn entry of the remote copy;
    // the manual pin has to do it, or `bridge fdb add` refuses the conflict.
    netns_a(
        w,
        &[
            "bridge",
            "fdb",
            "del",
            m,
            "dev",
            &format!("vx{EVPN_VNI}"),
            "master",
        ],
    )
    .await?;
    netns_a(
        w,
        &[
            "bridge", "fdb", "add", m, "dev", EVPN_PORT, "master", "static",
        ],
    )
    .await?;
    a.wait_pat(
        crate::events::Cursor::START,
        pat(
            "local-mac-learned",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("mac", m),
                kv("port", EVPN_PORT),
            ],
        ),
        60,
    )
    .await?;
    let v = frr_json_until(w, "show evpn mac vni all json", 60, |v| {
        frr_mac(v, m).is_some_and(|(t, rs, _)| t == "remote" && rs >= 1)
    })
    .await?;
    let (_, seq, _) = frr_mac(&v, m).expect("matched");
    log(format!("FRR: remote, sequence {seq}"));

    log("it moves back to FRR while NOS still holds it: FRR's higher sequence wins, NOS installs it as remote");
    // The receive side of a withdrawn owner is #1785: the move happens while the
    // old owner still advertises, as a real host move does.
    frr_sh(w, &format!("bridge fdb del {m} dev vx{EVPN_VNI} master")).await?;
    frr_sh(w, &format!("bridge fdb del {m} dev d2 master 2>/dev/null; bridge fdb add {m} dev d2 master dynamic")).await?;
    fdb_wait(a, 90, |t| has_mac(t, m, "Remote")).await?;
    // The remote install replaced NOS's pin in the bridge: nothing to delete.

    log("FRR withdraws it before the move: NOS removes the remote MAC, then originates cleanly");
    frr_sh(w, &format!("bridge fdb del {m} dev d2 master")).await?;
    fdb_wait(a, 60, |t| !has_mac(t, m, "Remote")).await?;
    netns_a(
        w,
        &[
            "bridge", "fdb", "add", m, "dev", EVPN_PORT, "master", "static",
        ],
    )
    .await?;
    frr_json_until(w, "show evpn mac vni all json", 60, |v| {
        frr_mac(v, m).is_some_and(|(t, _, _)| t == "remote")
    })
    .await?;
    let t = fdb_table(a).await?;
    anyhow::ensure!(
        !has_mac(&t, m, "Remote"),
        "NOS keeps a ghost remote entry for its own MAC: {t}"
    );

    // #1835 items 2 and 3: a lowered move limit and no auto-release freeze the
    // MAC after repeated moves; `clear bgp <instance> mac-mobility` (REST) lifts it.
    log("move-limit 2, auto-release off: repeated moves freeze the MAC");
    let mut instance = String::new();
    a.edit(|c| {
        let i = c.bgp_instances.first_mut().context("no bgp instance")?;
        instance.clone_from(&i.name);
        i.mac_mobility.move_limit = Some(2);
        i.mac_mobility.auto_release = Some(false);
        Ok(())
    })
    .await?;
    let frozen = pat("duplicate-mac-detected-freezing", &[]);
    let frozen0 = a.events.cursor();
    for _ in 0..4 {
        if a.count_pat(frozen0, &frozen) > 0 {
            break;
        }
        // FRR claims the MAC (a higher sequence each time), then NOS pins it again.
        let c_move = a.events.cursor();
        frr_sh(w, &format!("bridge fdb del {m} dev vx{EVPN_VNI} master 2>/dev/null; bridge fdb del {m} dev d2 master 2>/dev/null; bridge fdb add {m} dev d2 master dynamic")).await?;
        let _ = fdb_wait(a, 20, |t| has_mac(t, m, "Remote")).await;
        let _ = netns_a(
            w,
            &[
                "bridge",
                "fdb",
                "del",
                m,
                "dev",
                &format!("vx{EVPN_VNI}"),
                "master",
            ],
        )
        .await;
        let _ = netns_a(
            w,
            &[
                "bridge", "fdb", "add", m, "dev", EVPN_PORT, "master", "static",
            ],
        )
        .await;
        // NOS pinned the MAC again (learned) or froze it.
        a.events
            .next(c_move, "MAC learned again or frozen", 60, |e| {
                crate::events::milestone_matches(e, "duplicate-mac-detected-freezing", &[])
                    || crate::events::milestone_matches(
                        e,
                        "local-mac-learned",
                        &[kv("domain", EVPN_DOMAIN), kv("mac", m)],
                    )
            })
            .await?;
    }
    a.wait_pat(frozen0, &frozen, 60).await?;
    log("clear bgp mac-mobility releases it");
    let (status, body) = a
        .rest(
            Method::POST,
            &format!("/v1/bgp/{instance}/clear-mac-mobility?mac={m}"),
            None,
        )
        .await?;
    let released = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v["released"].as_u64());
    anyhow::ensure!(
        status == 200 && released.is_some_and(|n| n >= 1),
        "clear mac-mobility -> {status} {body}"
    );
    Ok(())
}

#[cfg(test)]
mod vtep_alg_tests {
    use super::vtep_alg;

    #[test]
    fn reads_the_algorithm_of_the_named_vtep() {
        let v = serde_json::json!([{"vteps": [
            {"vtep": "10.0.0.9", "dfAlgorithm": "preference"},
            {"vtep": "10.0.0.2", "dfAlgorithm": "service-carving"}]}]);
        assert_eq!(vtep_alg(&v, "10.0.0.2"), Some("service-carving"));
        assert_eq!(vtep_alg(&v, "10.0.0.3"), None);
        assert_eq!(vtep_alg(&serde_json::json!([]), "10.0.0.2"), None);
    }
}
