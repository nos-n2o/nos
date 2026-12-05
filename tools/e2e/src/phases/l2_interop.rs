//! `lacp-linux-bond` and `lldp-lldpd` (#1848): router-a's LACP against the Linux
//! 802.3ad bond and its LLDP against lldpd, both in `router-l`, group `interop`.
//!
//! `router-l` is built by the harness (`L2PEER_IMAGE`: Debian + iproute2 + lldpd,
//! digest-pinned base). Its veths to router-a replace the a<->b ones, like
//! `stp-mstp-interop`.
//!
//! Not covered, by design: the 90 s pure LACP-timeout expiry at slow rate (same
//! code path as the fast one in step 3b; the slow-rate carrier loss of step 3a
//! runs), and a kernel-side `max-links` (the Linux bond has none: its `ad_select`
//! picks one aggregator, not a link count), so step 4 caps NOS only.

use std::time::Duration;

use anyhow::{bail, Context as _};
use reqwest::Method;
use serde_json::{json, Value};

use super::drivers::{lacp_flags, lacp_port, wait_lacp_ports_n};
use super::thirdparty::{tp_dump_on_err, tp_start, tp_until, Image};
use crate::consts::*;
use crate::router::{log, strings, Router};
use crate::world::World;

const L: &str = "router-l";
const BOND: &str = "bond0";
/// Numerically below any veth MAC (those are random, locally administered, so
/// their first octet is non-zero): NOS wins every tie of the Selection Logic.
const NOS_SYSTEM_ID: &str = "00:00:00:00:00:02";
const NOS_SYSTEM_ID_BYTES: [u8; 6] = [0, 0, 0, 0, 0, 2];

/// Debian + iproute2 + lldpd. Both installs retry (a mirror hiccup must not fail a run).
pub(super) fn l2peer_dockerfile() -> String {
    format!(
        "FROM {DEBIAN_BASE}\n\
         RUN for i in 1 2 3; do apt-get -o Acquire::Retries=5 update && \
         apt-get -o Acquire::Retries=5 install -y --no-install-recommends iproute2 lldpd && break; \
         sleep 5; done; rm -rf /var/lib/apt/lists/*; lldpd -v\n"
    )
}

/// Starts router-l with `entry` as its script (run after the veths appear) and
/// veths eth1..ethN to router-a.
async fn setup(w: &World, n: usize, entry: &str) -> anyhow::Result<()> {
    w.ensure_network().await?;
    w.link_veths().await?;
    w.unlink_veths().await;
    tp_start(
        w,
        L,
        Image::Build(L2PEER_IMAGE, &l2peer_dockerfile()),
        NET,
        IP_L.s(),
        &["NET_ADMIN", "NET_RAW"],
        &["sh", "/etc/l2peer.sh"],
        &[("/etc", "l2peer.sh", entry.as_bytes())],
    )
    .await?;
    for i in 1..=n {
        let e = format!("eth{i}");
        w.ensure_veth_to("router-a", &e, L, &e).await?;
        w.set_link("router-a", &e, true).await?;
    }
    Ok(())
}

async fn dump(w: &World, e: anyhow::Error, cmds: &[&[&str]]) -> anyhow::Error {
    let a = w.a().expect("router-a exists");
    tp_dump_on_err(w, e, L, cmds, &[(a, "lacp\\|lldp")]).await
}

// ---------------------------------------------------------------- lacp

const BOND_SH: &str = r"set -e
until ip link show eth3 >/dev/null 2>&1; do sleep 1; done
ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast
for p in eth1 eth2 eth3; do ip link set $p down; ip link set $p master bond0; done
ip link set bond0 up
exec sleep infinity
";

/// One slave of `/proc/net/bonding/bond0`.
#[derive(Debug, Default, Clone)]
struct Slave {
    name: String,
    agg_id: u32,
    port_number: u32,
    actor_state: u32,
    partner_mac: String,
    partner_state: u32,
    partner_port: u32,
}

#[derive(Debug, Default)]
struct Bond {
    rate: String,
    mac: String,
    /// Partner MAC of the active aggregator.
    agg_partner: String,
    agg_ports: u32,
    slaves: Vec<Slave>,
}

fn after<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.trim().strip_prefix(key).map(str::trim)
}

fn parse_bond(text: &str) -> Bond {
    let mut b = Bond::default();
    let (mut in_agg, mut in_partner) = (false, false);
    for line in text.lines() {
        if let Some(v) = after(line, "LACP rate:") {
            b.rate = v.into();
        } else if let Some(v) = after(line, "System MAC address:") {
            b.mac = v.into();
        } else if line.starts_with("Active Aggregator Info") {
            in_agg = true;
        } else if line.starts_with("Slave Interface:") {
            in_agg = false;
            b.slaves.push(Slave {
                name: line.split(':').nth(1).unwrap_or("").trim().into(),
                ..Slave::default()
            });
            in_partner = false;
        } else if in_agg {
            if let Some(v) = after(line, "Partner Mac Address:") {
                b.agg_partner = v.into();
            } else if let Some(v) = after(line, "Number of ports:") {
                b.agg_ports = v.parse().unwrap_or(0);
            }
        } else if let Some(s) = b.slaves.last_mut() {
            if line.contains("details partner lacp pdu") {
                in_partner = true;
            } else if line.contains("details actor lacp pdu") {
                in_partner = false;
            } else if let Some(v) = after(line, "Aggregator ID:") {
                s.agg_id = v.parse().unwrap_or(0);
            } else if let Some(v) = after(line, "system mac address:") {
                if in_partner {
                    s.partner_mac = v.into();
                }
            } else if let Some(v) = after(line, "port number:") {
                if in_partner {
                    s.partner_port = v.parse().unwrap_or(0);
                } else {
                    s.port_number = v.parse().unwrap_or(0);
                }
            } else if let Some(v) = after(line, "port state:") {
                if in_partner {
                    s.partner_state = v.parse().unwrap_or(0);
                } else {
                    s.actor_state = v.parse().unwrap_or(0);
                }
            }
        }
    }
    b
}

async fn bond(w: &World) -> anyhow::Result<Bond> {
    let (_, out) = w.dock.exec(L, &["cat", "/proc/net/bonding/bond0"]).await?;
    Ok(parse_bond(&out))
}

/// Polls the kernel's bond until `ok` holds.
async fn bond_wait(
    w: &World,
    what: &str,
    secs: u64,
    ok: impl Fn(&Bond) -> bool,
) -> anyhow::Result<Bond> {
    let mut last = Bond::default();
    for _ in 0..secs {
        last = bond(w).await?;
        if ok(&last) {
            return Ok(last);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("kernel bond: {what} not reached in {secs}s: {last:?}")
}

fn mac_bytes(m: &str) -> Vec<u8> {
    m.split(':')
        .filter_map(|x| u8::from_str_radix(x, 16).ok())
        .collect()
}

// Port state bits (IEEE 802.1AX 6.4.2.3).
const SYNC: u32 = 8;
const COLLECTING: u32 = 16;
const DISTRIBUTING: u32 = 32;
const TIMEOUT: u32 = 2;

fn distributing(s: &Slave) -> bool {
    s.actor_state & DISTRIBUTING != 0
}

/// Sets the Linux bond's rate (the option needs the bond down).
async fn bond_rate(w: &World, rate: &str) -> anyhow::Result<()> {
    for argv in [
        vec!["ip", "link", "set", BOND, "down"],
        vec!["ip", "link", "set", BOND, "type", "bond", "lacp_rate", rate],
        vec!["ip", "link", "set", BOND, "up"],
    ] {
        let (code, out) = w.dock.exec(L, &argv).await?;
        anyhow::ensure!(code == 0, "{}: {out}", argv.join(" "));
    }
    Ok(())
}

fn nos_flags(rate: &str, members: &[&str], extra: &[&str]) -> Vec<String> {
    let mut f = lacp_flags(&["--lacp-rate", rate, "--lacp-system-id", NOS_SYSTEM_ID]);
    for m in members {
        f.extend(strings(&["--enslave-interface-into-port-aggregate", m]));
    }
    f.extend(strings(extra));
    f
}

async fn all_distributing(a: &Router, n: usize) -> anyhow::Result<()> {
    wait_lacp_ports_n(a, n, "all Distributing", |p| {
        p["mux_state"] == "Distributing"
    })
    .await
}

pub async fn lacp_linux_bond(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    setup(w, 3, BOND_SH).await?;
    let r = lacp_linux_bond_steps(w).await;
    match r {
        Ok(()) => Ok(()),
        Err(e) => Err(dump(w, e, &[&["cat", "/proc/net/bonding/bond0"]]).await),
    }
}

async fn lacp_linux_bond_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let removed = "removed interface from master enslavement interface=eth2";
    let two = ["eth1", "eth2"];
    tp_until(w, L, &["cat", "/proc/net/bonding/bond0"], 30, |o| {
        o.contains("Slave Interface: eth3")
    })
    .await?;

    log("step 1: fast rate on both sides, both Distributing, ids and ports agree");
    a.provision(&nos_flags("fast", &two, &[])).await?;
    all_distributing(a, 2).await?;
    let k = bond_wait(w, "two slaves in one aggregator", 40, |b| {
        let live: Vec<_> = b.slaves.iter().filter(|s| distributing(s)).collect();
        live.len() == 2
            && live[0].agg_id == live[1].agg_id
            && live.iter().all(|s| {
                mac_bytes(&s.partner_mac) == NOS_SYSTEM_ID_BYTES
                    && s.partner_state & (SYNC | COLLECTING | DISTRIBUTING)
                        == (SYNC | COLLECTING | DISTRIBUTING)
            })
    })
    .await?;
    anyhow::ensure!(k.agg_partner.to_lowercase() == NOS_SYSTEM_ID, "{k:?}");
    for s in k.slaves.iter().filter(|s| distributing(s)) {
        let p = lacp_port(a, &s.name).await?;
        anyhow::ensure!(
            p["partner_system_id"] == json!(mac_bytes(&k.mac))
                && p["partner_port_number"] == s.port_number
                && p["actor_port_number"] == s.partner_port,
            "{}: NOS and the kernel disagree on ids: {p} vs {s:?} (bond mac {})",
            s.name,
            k.mac
        );
    }

    log("step 2: slow rate on both sides: both stay Distributing");
    a.provision(&nos_flags("slow", &two, &[])).await?;
    bond_rate(w, "slow").await?;
    bond_wait(w, "slow and two distributing", 60, |b| {
        b.rate == "slow" && b.slaves.iter().filter(|s| distributing(s)).count() == 2
    })
    .await?;
    all_distributing(a, 2).await?;
    // The kernel advertises Timeout long now; NOS reads it from the partner state.
    bond_wait(w, "NOS partner state slow", 30, |b| {
        b.slaves.iter().all(|s| s.partner_state & TIMEOUT == 0)
    })
    .await?;

    log("step 3a (#1821): the peer's eth2 goes down at slow rate: NOS drops it within 10 s");
    let base = a.count(removed);
    w.set_link(L, "eth2", false).await?;
    a.wait_new(removed, base, 10).await?;
    w.set_link(L, "eth2", true).await?;
    all_distributing(a, 2).await?;

    log("step 3b: back at fast rate; eth2 leaves the kernel bond (link up, no LACPDUs)");
    a.provision(&nos_flags("fast", &two, &[])).await?;
    bond_rate(w, "fast").await?;
    all_distributing(a, 2).await?;
    w.dock
        .exec(L, &["ip", "link", "set", "eth2", "nomaster"])
        .await?;
    w.set_link(L, "eth2", true).await?;
    // Receive machine: Current_While 3 s -> Expired, 3 s more -> Defaulted.
    a.wait_state("/v1/lacp", 40, |v| {
        v.as_array().is_some_and(|s| {
            s.iter().any(|g| {
                g["ports"].as_array().is_some_and(|p| {
                    p.iter()
                        .any(|x| x["interface"] == "eth2" && x["receive_state"] == "Defaulted")
                })
            })
        })
    })
    .await?;
    let p = lacp_port(a, "eth2").await?;
    anyhow::ensure!(
        p["receive_state"] == "Defaulted" && p["mux_state"] != "Distributing",
        "eth2 not out of the bundle: {p}"
    );
    for argv in [
        vec!["ip", "link", "set", "eth2", "down"],
        vec!["ip", "link", "set", "eth2", "master", BOND],
    ] {
        let (code, out) = w.dock.exec(L, &argv).await?;
        anyhow::ensure!(code == 0, "{}: {out}", argv.join(" "));
    }
    all_distributing(a, 2).await?;

    log("step 4: three members, max-links 2: eth3 standby on NOS, out of sync on the kernel");
    a.provision(&nos_flags(
        "fast",
        &["eth1", "eth2", "eth3"],
        &["--max-links", "2"],
    ))
    .await?;
    a.wait_state("/v1/lacp", 60, |v| {
        v.as_array().is_some_and(|s| {
            s.iter().any(|g| {
                g["ports"].as_array().is_some_and(|p| {
                    p.iter()
                        .any(|x| x["interface"] == "eth3" && x["standby"] == true)
                        && p.iter()
                            .filter(|x| x["mux_state"] == "Distributing")
                            .count()
                            == 2
                })
            })
        })
    })
    .await?;
    bond_wait(
        w,
        "eth3 not synchronized/distributing on the kernel",
        40,
        |b| {
            let s3 = b.slaves.iter().find(|s| s.name == "eth3");
            s3.is_some_and(|s| s.partner_state & (SYNC | DISTRIBUTING) == 0)
                && b.slaves
                    .iter()
                    .filter(|s| s.name != "eth3" && distributing(s))
                    .count()
                    == 2
        },
    )
    .await?;

    log("step 5 (#1822): the kernel has the lower System ID, so its port order picks the links");
    let (code, out) = w
        .dock
        .exec(
            L,
            &[
                "ip",
                "link",
                "set",
                BOND,
                "type",
                "bond",
                "ad_actor_sys_prio",
                "100",
            ],
        )
        .await?;
    anyhow::ensure!(code == 0, "ad_actor_sys_prio: {out}");
    a.provision(&nos_flags(
        "fast",
        &["eth1", "eth2", "eth3"],
        &["--max-links", "2", "--lacp-system-priority", "65535"],
    ))
    .await?;
    a.wait_state("/v1/lacp", 60, |v| {
        v.as_array().is_some_and(|s| {
            s.iter().any(|g| {
                g["ports"].as_array().is_some_and(|p| {
                    p.iter()
                        .any(|x| x["interface"] == "eth3" && x["standby"] == true)
                        && p.iter()
                            .filter(|x| x["mux_state"] == "Distributing")
                            .count()
                            == 2
                })
            })
        })
    })
    .await?;
    // ponytail: the kernel numbers its ports eth1..eth3, so this agrees with the
    // actor order too; the unit test `lower_partner_system_id_orders_the_links`
    // is what tells the two rules apart. Ceiling: per-port priorities in nos-provision.
    Ok(())
}

// ---------------------------------------------------------------- lldp

const LLDP_ADDR: &str = "192.0.2.77";
const LLDP_SH: &str = r"set -e
until ip link show eth1 >/dev/null 2>&1; do sleep 1; done
ip addr add 192.0.2.77/24 dev eth1
ip link set eth1 up
exec sleep infinity
";

/// (Re)starts lldpd on eth1 (`med`: endpoint class 1) and sets its timers/name.
async fn lldpd_start(w: &World, med: bool) -> anyhow::Result<()> {
    let cmd = if med {
        "lldpd -M 1 -I eth1"
    } else {
        "lldpd -I eth1"
    };
    let (code, out) = w.dock.exec(L, &["sh", "-c", cmd]).await?;
    anyhow::ensure!(code == 0, "{cmd}: {out}");
    tp_until(w, L, &["lldpcli", "show", "chassis"], 20, |o| {
        o.contains("Chassis")
    })
    .await?;
    for c in [
        "configure lldp tx-interval 5",
        "configure system hostname router-l",
    ] {
        let argv: Vec<&str> = ["lldpcli"].into_iter().chain(c.split(' ')).collect();
        let (code, out) = w.dock.exec(L, &argv).await?;
        anyhow::ensure!(code == 0, "lldpcli {c}: {out}");
    }
    Ok(())
}

async fn lldpcli_json(w: &World) -> anyhow::Result<Value> {
    super::thirdparty::tp_json(
        w,
        L,
        &["lldpcli", "-f", "json", "show", "neighbors", "details"],
    )
    .await
}

/// The text of `lldpcli show neighbors details`.
async fn lldpcli_text(w: &World) -> anyhow::Result<String> {
    Ok(w.dock
        .exec(L, &["lldpcli", "show", "neighbors", "details"])
        .await?
        .1)
}

async fn nos_neighbor(a: &Router, pred: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
    let v = a
        .wait_state("/v1/lldp/neighbors", 60, |v| {
            v.as_array()
                .is_some_and(|n| n.iter().any(|x| x["local_interface"] == "eth1" && pred(x)))
        })
        .await?;
    v.as_array()
        .and_then(|n| n.iter().find(|x| x["local_interface"] == "eth1"))
        .cloned()
        .context("neighbor vanished")
}

fn nos_lldp(extra: &[&str]) -> Vec<String> {
    let mut f = strings(&[
        "--hostname",
        "router-a",
        "--lldp-transmit-interface",
        "eth1",
        "--lldp-receive-interface",
        "eth1",
        "--lldp-tx-interval",
        "5",
        "--lldp-management-address",
        IP_A.s(),
    ]);
    f.extend(strings(extra));
    f
}

pub async fn lldp_lldpd(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    setup(w, 1, LLDP_SH).await?;
    match lldp_lldpd_steps(w).await {
        Ok(()) => Ok(()),
        Err(e) => Err(dump(w, e, &[&["lldpcli", "show", "neighbors", "details"]]).await),
    }
}

#[allow(
    clippy::many_single_char_names,
    reason = "router and view handles, as in the other phases"
)]
async fn lldp_lldpd_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    tp_until(w, L, &["ip", "-4", "addr", "show", "eth1"], 30, |o| {
        o.contains(LLDP_ADDR)
    })
    .await?;
    let (_, ver) = w.dock.exec(L, &["lldpd", "-v"]).await?;
    log(format!("lldpd version {}", ver.trim()));
    lldpd_start(w, false).await?;

    log("step 1: NOS decodes lldpd's TLVs");
    a.provision(&nos_lldp(&[])).await?;
    let n = nos_neighbor(a, |x| x["system_name"] == "router-l").await?;
    log(format!("NOS neighbor: {n}"));
    anyhow::ensure!(
        !n["chassis_id"].as_str().unwrap_or("").is_empty()
            && !n["port_id"].as_str().unwrap_or("").is_empty()
            && n["ttl_remaining_secs"]
                .as_u64()
                .is_some_and(|t| t > 0 && t <= 120),
        "mandatory TLVs missing: {n}"
    );
    anyhow::ensure!(n["port_description"] == "eth1", "port description: {n}");
    anyhow::ensure!(
        n["system_description"]
            .as_str()
            .is_some_and(|d| !d.is_empty())
            && n["management_addresses"].to_string().contains(IP_L.s())
            && !n["capabilities"].as_array().is_none_or(Vec::is_empty),
        "optional TLVs missing: {n}"
    );
    // lldpd sends the 802.3 MAC/PHY and Link Aggregation TLVs but no Maximum
    // Frame Size; eth1 is no bond member.
    anyhow::ensure!(
        n["mac_phy"].is_object() && n["link_aggregation"]["enabled"] == false,
        "802.3 TLVs: {n}"
    );

    log("step 2: lldpd decodes NOS's TLVs");
    let mut last = String::new();
    for _ in 0..60 {
        last = lldpcli_text(w).await?;
        if last.contains("router-a") && last.contains("TTL") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let j = lldpcli_json(w).await?;
    let text = j.to_string();
    anyhow::ensure!(
        text.contains("router-a") && text.contains("\"eth1\""),
        "lldpd does not show NOS: {last}"
    );
    anyhow::ensure!(
        last.contains("TTL:") && last.contains("Descr:") && last.contains(IP_A.s()),
        "lldpd view of NOS incomplete: {last}"
    );
    // TTL = tx-interval 5 x tx-hold 4 + 1 (802.1AB 9.2.5.7.1, #1944).
    anyhow::ensure!(
        last.contains("TTL:          21") || last.contains("TTL: 21"),
        "TTL: {last}"
    );

    log("step 3: LLDP-MED gate: nothing sent until lldpd speaks MED");
    a.provision(&[
        "--link-interface",
        "eth1",
        "--lldp-med-profile",
        "e2e-gated",
        "--lldp-med-policy",
        "voice:100:5:46:tagged",
    ])
    .await?;
    // Positive marker: NOS's refreshed LLDPDU reached lldpd (TTL 21 is there already; wait for a new frame).
    let rx0 = lldp_stats(a).await?;
    a.wait_state("/v1/lldp/statistics", 30, |v| {
        v.as_array().is_some_and(|rows| {
            rows.iter().any(|r| {
                r["interface"] == "eth1" && r["frames_out"].as_u64().unwrap_or(0) >= rx0 + 2
            })
        })
    })
    .await?;
    let t = lldpcli_text(w).await?;
    anyhow::ensure!(
        !t.contains("LLDP-MED") || !t.contains("Network Policy"),
        "NOS sent MED to a non-MED peer: {t}"
    );
    log("lldpd restarts with MED: the gate opens");
    let (_, _) = w
        .dock
        .exec(L, &["sh", "-c", "kill -TERM $(pidof lldpd)"])
        .await?;
    tp_until(w, L, &["sh", "-c", "pidof lldpd || echo gone"], 20, |o| {
        o.contains("gone")
    })
    .await?;
    lldpd_start(w, true).await?;
    let mut t = String::new();
    for _ in 0..60 {
        t = lldpcli_text(w).await?;
        if t.contains("Network Policy") && t.to_lowercase().contains("voice") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    anyhow::ensure!(
        t.contains("Network Policy") && t.to_lowercase().contains("voice"),
        "lldpd shows no NOS network policy: {t}"
    );
    nos_neighbor(a, |x| x["med"].is_object()).await?;

    log("step 4: shutdown both ways");
    let (_, _) = w
        .dock
        .exec(L, &["sh", "-c", "kill -TERM $(pidof lldpd)"])
        .await?;
    // The TTL-0 LLDPDU: far below the 21 s TTL.
    a.wait_state("/v1/lldp/neighbors", 8, |v| {
        v.as_array()
            .is_some_and(|n| !n.iter().any(|x| x["local_interface"] == "eth1"))
    })
    .await?;
    lldpd_start(w, true).await?;
    nos_neighbor(a, |x| x["system_name"] == "router-l").await?;
    a.provision(&["--no-lldp-transmit-interface", "eth1"])
        .await?;
    let mut t = String::new();
    for _ in 0..10 {
        t = lldpcli_text(w).await?;
        if !t.contains("router-a") {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("lldpd still lists NOS after NOS stopped transmitting: {t}")
}

async fn lldp_stats(a: &Router) -> anyhow::Result<u64> {
    let body = a
        .rest_expect(Method::GET, "/v1/lldp/statistics", None, 200)
        .await?;
    let v: Value = serde_json::from_str(&body)?;
    v.as_array()
        .and_then(|r| r.iter().find(|r| r["interface"] == "eth1"))
        .and_then(|r| r["frames_out"].as_u64())
        .with_context(|| format!("no eth1 statistics: {body}"))
}
