//! IS-IS against FRR (`router-f`), group `isis` (#1965): FRR `isisd` peers
//! router-a over a docker network (`isis-frr-lan`, router-a's eth0) and over a
//! veth (`isis-frr-p2p`, `isis-frr-holdtimer`, router-a's eth1). Adjacency
//! state is read from router-a's REST `show isis` views; FRR's own view is a
//! second witness. The helpers here are reused by the later IS-IS phases.

use serde_json::Value;

use super::frr::{frr_dump_on_err, frr_start, frr_until};
use super::ospf::with_base;
use super::ospf_frr::eth1;
use crate::consts::*;
use crate::events::pat;
use crate::router::{log, strings, A};
use crate::world::World;

/// router-a's NET (area 49.0001, system id 0000.0000.0001).
const NOS_NET: &str = "49.0001.0000.0000.0001.00";
pub(super) const NOS_SID: &str = "0000.0000.0001";
/// FRR's NET in the same area, and in another one (the area-mismatch step).
pub(super) const FRR_NET: &str = "49.0001.0000.0000.00f1.00";
const FRR_NET_OTHER_AREA: &str = "49.0002.0000.0000.00f1.00";
pub(super) const FRR_SID: &str = "0000.0000.00f1";
/// Hello 1 s x 3 on both sides keeps the hold-time steps short.
const HELLO_SECS: &str = "1";
pub(super) const SHOW_NEIGHBORS: &str = "/v1/isis/neighbors";
pub(super) const SHOW_INTERFACES: &str = "/v1/isis/interfaces";

/// router-a's IS-IS flags: instance `isis1` (type `is_type`), profile
/// `e2e-isis` with `circuit` levels and the `network` link type.
fn nos_flags(is_type: &str, circuit: &str, network: &str) -> Vec<String> {
    strings(&[
        "--isis-instance",
        "isis1",
        "--isis-net",
        NOS_NET,
        "--isis-type",
        is_type,
        "--isis-hostname",
        "nos-a",
        "--isis-profile",
        "e2e-isis",
        "--isis-circuit-type",
        circuit,
        "--isis-network-type",
        network,
        "--isis-hello-interval",
        HELLO_SECS,
        "--isis-hello-multiplier",
        "3",
    ])
}

/// FRR's `frr.conf`: one IS-IS circuit on `iface`, `network` is `broadcast`
/// or `point-to-point`, `extra` further interface lines.
fn frr_conf(iface: &str, network: &str, net: &str, extra: &str) -> String {
    format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         interface {iface}\n no shutdown\n ip router isis 1\n ipv6 router isis 1\n \
         isis circuit-type level-1-2\n isis network {network}\n \
         isis hello-interval {HELLO_SECS}\n isis hello-multiplier 3\n{extra}exit\n!\n\
         router isis 1\n net {net}\n is-type level-1-2\n metric-style wide\nexit\n"
    )
}

/// Every neighbor row of a `show isis neighbors` reply, across instances.
pub(super) fn rows(v: &Value) -> Vec<&Value> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("result"))
        .filter_map(Value::as_array)
        .flatten()
        .collect()
}

/// Whether the reply holds FRR as an `Up` neighbor at `level`.
pub(super) fn up_at(v: &Value, level: &str) -> bool {
    rows(v)
        .iter()
        .any(|r| r["system_id"] == FRR_SID && r["level"] == level && r["state"] == "Up")
}

/// Whether the reply holds FRR as a neighbor (any state) at `level`.
pub(super) fn present_at(v: &Value, level: &str) -> bool {
    rows(v)
        .iter()
        .any(|r| r["system_id"] == FRR_SID && r["level"] == level)
}

/// The `dis_level_<n>` of circuit `iface` in a `show isis interfaces` reply.
fn dis_of(v: &Value, iface: &str, level: u8) -> Option<String> {
    v.as_array()?
        .iter()
        .filter_map(|i| i.get("result")?.as_array())
        .flatten()
        .find(|r| r["interface"] == iface)?
        .get(format!("dis_level_{level}"))?
        .as_str()
        .map(str::to_string)
}

/// Failure dump: FRR's IS-IS views plus router-a's IS-IS log lines.
async fn dump(w: &World, e: anyhow::Error) -> anyhow::Error {
    let routers = [(w.a().expect("router-a"), "isis")];
    frr_dump_on_err(
        w,
        e,
        &[
            "show isis neighbor",
            "show isis interface detail",
            "show isis summary",
        ],
        &routers,
    )
    .await
}

/// `isis-frr-lan`: a broadcast circuit on the docker network. L1/L2, L1 only
/// and L2 only come up, the DIS election goes both ways, an area mismatch
/// blocks level 1 only, and the hellos are padded and never over the MTU.
pub async fn isis_frr_lan(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    let conf = frr_conf("eth0", "broadcast", FRR_NET, " isis priority 100\n");
    frr_start(w, "router-f", NET, IP_G.s(), &["isisd"], "", &conf).await?;
    let a = w.a()?;
    let steps = async {
        log("level-1-2 on both sides: both levels Up");
        a.provision_flags(&with_base(
            A,
            nos_flags("level-1-2", "level-1-2", "broadcast"),
        ))
        .await?;
        a.wait_state(SHOW_NEIGHBORS, 60, |v| up_at(v, "L1") && up_at(v, "L2"))
            .await?;

        log("FRR priority 100 beats NOS 64: FRR is the DIS on both levels");
        for level in [1u8, 2] {
            a.wait_state(SHOW_INTERFACES, 30, |v| {
                dis_of(v, "eth0", level).is_some_and(|d| d.starts_with(FRR_SID))
            })
            .await?;
        }
        log("FRR priority 1: NOS (64) takes over");
        w.dock
            .exec(
                "router-f",
                &[
                    "vtysh",
                    "-c",
                    "configure terminal",
                    "-c",
                    "interface eth0",
                    "-c",
                    "isis priority 1",
                ],
            )
            .await?;
        for level in [1u8, 2] {
            a.wait_state(SHOW_INTERFACES, 30, |v| {
                dis_of(v, "eth0", level).is_some_and(|d| d.starts_with(NOS_SID))
            })
            .await?;
        }

        log("hellos are padded to the MTU and none was over it");
        let v = a
            .wait_state(SHOW_INTERFACES, 30, |v| {
                v.as_array()
                    .into_iter()
                    .flatten()
                    .any(|i| i["result"][0]["padded_hellos"].as_u64().unwrap_or(0) > 0)
            })
            .await?;
        anyhow::ensure!(
            v[0]["result"][0]["oversize_dropped"].as_u64() == Some(0),
            "a hello was dropped for exceeding the MTU: {v}"
        );

        log("NOS runs level 1 only: only the level-1 adjacency");
        a.provision_flags(&with_base(
            A,
            nos_flags("level-1-2", "level-1", "broadcast"),
        ))
        .await?;
        a.wait_state(SHOW_NEIGHBORS, 60, |v| {
            up_at(v, "L1") && !present_at(v, "L2")
        })
        .await?;
        log("NOS runs level 2 only: only the level-2 adjacency");
        a.provision_flags(&with_base(
            A,
            nos_flags("level-1-2", "level-2", "broadcast"),
        ))
        .await?;
        a.wait_state(SHOW_NEIGHBORS, 60, |v| {
            up_at(v, "L2") && !present_at(v, "L1")
        })
        .await?;

        log("both levels again, then FRR moves to another area: level 1 stays down");
        a.provision_flags(&with_base(
            A,
            nos_flags("level-1-2", "level-1-2", "broadcast"),
        ))
        .await?;
        a.wait_state(SHOW_NEIGHBORS, 60, |v| up_at(v, "L1") && up_at(v, "L2"))
            .await?;
        w.dock
            .exec(
                "router-f",
                &[
                    "vtysh",
                    "-c",
                    "configure terminal",
                    "-c",
                    "router isis 1",
                    "-c",
                    &format!("no net {FRR_NET}"),
                    "-c",
                    &format!("net {FRR_NET_OTHER_AREA}"),
                ],
            )
            .await?;
        a.wait_state(SHOW_NEIGHBORS, 60, |v| {
            up_at(v, "L2") && !present_at(v, "L1")
        })
        .await?;
        // timer: isis hello-interval 1s x3 (L1 must stay absent over several holds)
        tokio::time::sleep(std::time::Duration::from_secs(8)).await;
        let v = a.wait_state(SHOW_NEIGHBORS, 5, |v| up_at(v, "L2")).await?;
        anyhow::ensure!(!present_at(&v, "L1"), "level 1 came up across areas: {v}");
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        return Err(dump(w, e).await);
    }
    w.dock.container_remove("router-f").await;
    Ok(())
}

/// FRR on `NET` plus a veth `eth1` to router-a, FRR configured with `conf`,
/// router-a given `flags` on eth1.
pub(super) async fn p2p_up(w: &mut World, conf: &str, flags: Vec<String>) -> anyhow::Result<()> {
    p2p_up_with(w, &["isisd"], conf, flags).await
}

/// [`p2p_up`] with FRR running `daemons`.
pub(super) async fn p2p_up_with(
    w: &mut World,
    daemons: &[&str],
    conf: &str,
    flags: Vec<String>,
) -> anyhow::Result<()> {
    w.up(&[]).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    frr_start(w, "router-f", NET, IP_G.s(), daemons, "", conf).await?;
    w.ensure_veth_to("router-a", "eth1", "router-f", "eth1")
        .await?;
    w.set_link("router-f", "eth1", true).await?;
    w.a()?
        .provision_flags(&eth1("10.78.0.1/24", None, flags))
        .await
}

/// `isis-frr-p2p`: a point-to-point circuit over a veth. The RFC 5303 three-way
/// handshake brings both levels Up; FRR sees router-a Up too. The FRR
/// container and the veth stay for `isis-frr-holdtimer`.
pub async fn isis_frr_p2p(w: &mut World) -> anyhow::Result<()> {
    let conf = frr_conf("eth1", "point-to-point", FRR_NET, "");
    p2p_up(
        w,
        &conf,
        nos_flags("level-1-2", "level-1-2", "point-to-point"),
    )
    .await?;
    let a = w.a()?;
    let waited = async {
        a.wait_state(SHOW_NEIGHBORS, 60, |v| {
            up_at(v, "L1")
                && up_at(v, "L2")
                && rows(v)
                    .iter()
                    .any(|r| r["system_id"] == FRR_SID && r["three_way"] == "Up")
        })
        .await?;
        // FRR names a neighbor by hostname once it has its LSP (#1966), else by system id.
        frr_until(w, "show isis neighbor", 60, |o| {
            o.lines()
                .any(|l| (l.contains(NOS_SID) || l.contains("nos-a")) && l.contains("Up"))
        })
        .await
    }
    .await;
    if let Err(e) = waited {
        return Err(dump(w, e).await);
    }
    Ok(())
}

/// `isis-frr-holdtimer` (after `isis-frr-p2p`): FRR's `isisd` stops sending
/// (SIGSTOP): the adjacency leaves Up within the hold time, comes back when it
/// runs again; an admin-down link flushes it at once. Removes FRR and the veth.
pub async fn isis_frr_holdtimer(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let steps = async {
        a.wait_state(SHOW_NEIGHBORS, 30, |v| up_at(v, "L1")).await?;
        log("FRR isisd stops: the adjacency leaves Up within the 3 s hold time");
        w.dock.signal_process("router-f", "isisd", "-STOP").await?;
        a.wait_state(SHOW_NEIGHBORS, 15, |v| {
            !present_at(v, "L1") && !present_at(v, "L2")
        })
        .await?;
        log("FRR isisd runs again: Up again");
        w.dock.signal_process("router-f", "isisd", "-CONT").await?;
        a.wait_state(SHOW_NEIGHBORS, 60, |v| up_at(v, "L1") && up_at(v, "L2"))
            .await?;
        log("router-a's link goes admin-down: the adjacency is flushed at once");
        w.set_link("router-a", "eth1", false).await?;
        a.wait_state(SHOW_NEIGHBORS, 5, |v| rows(v).is_empty())
            .await?;
        w.set_link("router-a", "eth1", true).await?;
        a.wait_state(SHOW_NEIGHBORS, 60, |v| up_at(v, "L1") && up_at(v, "L2"))
            .await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        let _ = w.dock.signal_process("router-f", "isisd", "-CONT").await;
        return Err(dump(w, e).await);
    }
    w.dock.container_remove("router-f").await;
    w.unlink_veth("eth1").await;
    Ok(())
}

// ---- #1966: routes and LSP behaviour -------------------------------------

/// FRR's loopback prefixes and router-a's.
pub(super) const FRR_LO4: &str = "192.0.2.1/32";
pub(super) const FRR_LO6: &str = "2001:db8:f::1/128";
const NOS_LO4: &str = "10.255.0.1/32";
/// A static route router-a redistributes into IS-IS.
const STATIC_PREFIX: &str = "198.51.100.0/24";
pub(super) const SHOW_ROUTES: &str = "/v1/isis/routes";
const SHOW_DATABASE: &str = "/v1/isis/database";
pub(super) const SHOW_RIB: &str = "/v1/routes/rt1";

/// router-a's flags for one circuit: `profile` with `circuit` levels and the
/// `network` link type; `is_type` is the instance's.
pub(super) fn nos_flags_p(
    profile: &str,
    is_type: &str,
    circuit: &str,
    network: &str,
) -> Vec<String> {
    let mut f = nos_flags(is_type, circuit, network);
    if let Some(i) = f.iter().position(|x| x == "e2e-isis") {
        f[i] = profile.to_string();
    }
    f.extend(strings(&["--isis-metric", "10"]));
    f
}

/// FRR's `frr.conf`: a LAN circuit on eth0, a point-to-point one on eth1 (with
/// addresses, so both give next hops) and a passive loopback with prefixes.
fn frr_conf_routes() -> String {
    let isis = " ip router isis 1\n ipv6 router isis 1\n isis hello-interval 1\n \
                 isis hello-multiplier 3\n isis circuit-type level-1-2\n";
    format!(
        "frr defaults traditional\nhostname router-f\n!\n\
         interface lo\n ip address {FRR_LO4}\n ipv6 address {FRR_LO6}\n \
         ip router isis 1\n ipv6 router isis 1\n isis passive\nexit\n!\n\
         interface eth0\n no shutdown\n{isis}exit\n!\n\
         interface eth1\n no shutdown\n ip address 10.78.0.2/24\n ipv6 address fd00:78::2/64\n\
         {isis} isis network point-to-point\nexit\n!\n\
         router isis 1\n net {FRR_NET}\n is-type level-1-2\n metric-style wide\nexit\n"
    )
}

/// Runs a `vtysh` configuration on router-f: `lines` after `configure terminal`.
pub(super) async fn frr_conf_t(w: &World, lines: &[&str]) -> anyhow::Result<()> {
    let mut cmd = vec!["vtysh", "-c", "configure terminal"];
    for l in lines {
        cmd.extend(["-c", l]);
    }
    let (code, out) = w.dock.exec("router-f", &cmd).await?;
    anyhow::ensure!(code == 0, "vtysh {lines:?} failed ({code}): {out}");
    Ok(())
}

/// router-a's kernel routes of `prefix` in `rt1`'s table (`ip [-6] route show`).
async fn kernel_routes(w: &World, prefix: &str) -> anyhow::Result<String> {
    let table = RT1_KERNEL_TABLE.to_string();
    let family = if prefix.contains(':') { "-6" } else { "-4" };
    w.dock
        .ip(
            NETNS_HELPER_IMAGE,
            Some("router-a"),
            false,
            &[family, "route", "show", "table", &table, prefix],
        )
        .await
}

/// Polls router-a's kernel table until `prefix`'s routes satisfy `ok`.
async fn kernel_until(
    w: &World,
    prefix: &str,
    secs: u64,
    ok: impl Fn(&str) -> bool,
) -> anyhow::Result<String> {
    let mut last = String::new();
    for _ in 0..secs {
        last = kernel_routes(w, prefix).await.unwrap_or_default();
        if ok(&last) {
            return Ok(last);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    anyhow::bail!("kernel route {prefix} never matched within {secs}s; last: {last:?}")
}

/// The `show isis route` row of `prefix`.
pub(super) fn route_row<'a>(v: &'a Value, prefix: &str) -> Option<&'a Value> {
    rows(v).into_iter().find(|r| r["prefix"] == prefix)
}

/// How many next hops the `show isis route` row of `prefix` has, at `level`.
fn hops_at(v: &Value, prefix: &str, level: &str) -> usize {
    route_row(v, prefix)
        .filter(|r| r["level"] == level)
        .and_then(|r| r["next_hops"].as_array())
        .map_or(0, Vec::len)
}

/// The `Isis` candidate of `prefix` in a `GET /v1/routes/rt1` page.
pub(super) fn isis_candidate<'a>(page: &'a Value, prefix: &str) -> Option<&'a Value> {
    page["items"]
        .as_array()?
        .iter()
        .find(|p| p["prefix"] == prefix)?["candidates"]
        .as_array()?
        .iter()
        .find(|c| c["source"] == "Isis")
}

/// The sequence number of FRR's LSP (`0000.0000.00f1.00-00`) at `level` in a
/// `show isis database` reply.
fn frr_seq(v: &Value, level: &str) -> Option<u64> {
    rows(v).into_iter().find(|r| {
        r["level"] == level && r["lsp_id"].as_str().is_some_and(|i| i.starts_with(FRR_SID))
    })?["sequence"]
        .as_u64()
}

/// router-a's circuits: the LAN profile on eth0 and the point-to-point one on
/// eth1, both with the given levels; plus the loopback.
async fn nos_circuits(w: &World, is_type: &str, circuit: &str) -> anyhow::Result<()> {
    let a = w.a()?;
    // The instance's levels must always cover the profiles': widen it first,
    // set the profiles, then narrow it.
    let widen = |network: &str, profile: &str| nos_flags_p(profile, "level-1-2", circuit, network);
    a.provision_flags(&with_base(A, widen("broadcast", "e2e-isis")))
        .await?;
    // A loopback cannot run a broadcast profile: it joins the point-to-point one.
    let mut p2p = widen("point-to-point", "e2e-isis-p2p");
    p2p.extend(strings(&["--loopback-address", NOS_LO4, "--isis-loopback"]));
    a.provision_flags(&eth1("10.78.0.1/24", Some("fd00:78::1/64"), p2p))
        .await?;
    a.provision_flags(&with_base(
        A,
        strings(&[
            "--isis-instance",
            "isis1",
            "--isis-net",
            NOS_NET,
            "--isis-type",
            is_type,
        ]),
    ))
    .await
}

/// Starts FRR with `conf`, the veth and router-a's circuits.
async fn routes_up(w: &mut World, up_args: &[&str], conf: &str) -> anyhow::Result<()> {
    w.up(up_args).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    frr_start(w, "router-f", NET, IP_G.s(), &["isisd"], "", conf).await?;
    w.ensure_veth_to("router-a", "eth1", "router-f", "eth1")
        .await?;
    w.set_link("router-f", "eth1", true).await?;
    nos_circuits(w, "level-1-2", "level-1-2").await
}

/// Both circuits `Up` at both levels (four adjacencies).
fn four_up(v: &Value) -> bool {
    rows(v)
        .iter()
        .filter(|r| r["system_id"] == FRR_SID && r["state"] == "Up")
        .count()
        == 4
}

async fn routes_dump(w: &World, e: anyhow::Error) -> anyhow::Error {
    let routers = [(w.a().expect("router-a"), "isis")];
    frr_dump_on_err(
        w,
        e,
        &[
            "show isis neighbor",
            "show isis route",
            "show isis database detail",
            "show ip route isis",
        ],
        &routers,
    )
    .await
}

/// `isis-frr-routes`: router-a computes routes from FRR's LSPs and installs
/// them. Level 1, level 2 and both; ECMP over the LAN and the veth; IPv4 and
/// IPv6; FRR's narrow metric TLVs; the `distance isis` override. Asserted on
/// `show isis route`, then the RIB candidate (source `Isis`, preference 115),
/// then the kernel (protocol 200) and last FRR's own view of router-a.
pub async fn isis_frr_routes(w: &mut World) -> anyhow::Result<()> {
    routes_up(w, &[], &frr_conf_routes()).await?;
    let nos = w.a()?;
    let steps = async {
        log("level-1-2: four adjacencies, ECMP route to FRR's loopback over both circuits");
        nos.wait_state(SHOW_NEIGHBORS, 90, four_up).await?;
        let reply = nos
            .wait_state(SHOW_ROUTES, 90, |reply| hops_at(reply, FRR_LO4, "L1") == 2)
            .await?;
        let row = route_row(&reply, FRR_LO4).expect("row");
        anyhow::ensure!(row["metric"] == 20, "wanted metric 10 + 10: {row}");

        log("the RIB candidate: source Isis, preference 115, installed");
        let page = nos.wait_rt1_candidate(FRR_LO4, "Isis", 30).await?;
        let cand = isis_candidate(&page, FRR_LO4).expect("candidate");
        anyhow::ensure!(
            cand["preference"] == 115 && cand["metric"] == 20,
            "wrong candidate: {cand}"
        );

        log("the kernel holds one multipath route, protocol 200, over both interfaces");
        let kern = kernel_until(w, FRR_LO4, 30, |out| {
            out.contains("dev eth0") && out.contains("dev eth1") && out.contains("proto 200")
        })
        .await?;
        log(format!("kernel {FRR_LO4}: {}", kern.replace('\n', " | ")));

        log("IPv6: FRR's IPv6 loopback over a link-local next hop");
        nos.wait_state(SHOW_ROUTES, 60, |reply| route_row(reply, FRR_LO6).is_some())
            .await?;
        let k6 = kernel_until(w, FRR_LO6, 30, |out| {
            out.contains("fe80:") && out.contains("proto 200")
        })
        .await?;
        log(format!("kernel {FRR_LO6}: {}", k6.replace('\n', " | ")));

        log("FRR learns router-a's loopback and sees its LSP (our checksum and flooding)");
        frr_until(w, "show isis route", 60, |out| out.contains(NOS_LO4)).await?;
        frr_until(w, "show isis database", 60, |out| {
            out.contains("nos-a.00-00")
        })
        .await?;

        log("distance isis 130 moves the candidate, 115 puts it back");
        nos.provision_flags(&with_base(A, strings(&["--distance-isis", "130"])))
            .await?;
        nos.wait_state(&format!("{SHOW_RIB}?prefix={FRR_LO4}"), 30, |page| {
            isis_candidate(page, FRR_LO4).is_some_and(|cand| cand["preference"] == 130)
        })
        .await?;
        nos.provision_flags(&with_base(A, strings(&["--distance-isis", "115"])))
            .await?;
        nos.wait_state(&format!("{SHOW_RIB}?prefix={FRR_LO4}"), 30, |page| {
            isis_candidate(page, FRR_LO4).is_some_and(|cand| cand["preference"] == 115)
        })
        .await?;

        log("level 2 only: the route is a level-2 route");
        nos_circuits(w, "level-2", "level-2").await?;
        nos.wait_state(SHOW_ROUTES, 90, |reply| hops_at(reply, FRR_LO4, "L2") == 2)
            .await?;
        log("level 1 only: the route is a level-1 route");
        nos_circuits(w, "level-1", "level-1").await?;
        nos.wait_state(SHOW_ROUTES, 90, |reply| hops_at(reply, FRR_LO4, "L1") == 2)
            .await?;
        log("both levels again");
        nos_circuits(w, "level-1-2", "level-1-2").await?;
        nos.wait_state(SHOW_NEIGHBORS, 90, four_up).await?;

        log("FRR sends narrow metrics (TLVs 2 and 128): the route stays");
        let before = nos
            .wait_state(SHOW_DATABASE, 30, |reply| frr_seq(reply, "L1").is_some())
            .await?;
        let seq0 = frr_seq(&before, "L1").unwrap_or(0);
        frr_conf_t(w, &["router isis 1", "metric-style narrow"]).await?;
        nos.wait_state(SHOW_DATABASE, 60, |reply| {
            frr_seq(reply, "L1").is_some_and(|seq| seq > seq0)
        })
        .await?;
        frr_until(
            w,
            &format!("show isis database detail {FRR_SID}.00-00"),
            30,
            |out| out.contains("IP Reachability") && !out.contains("Extended IP Reachability"),
        )
        .await?;
        let reply = nos
            .wait_state(SHOW_ROUTES, 60, |reply| hops_at(reply, FRR_LO4, "L1") == 2)
            .await?;
        anyhow::ensure!(
            route_row(&reply, FRR_LO4).is_some_and(|row| row["metric"] == 20),
            "the narrow-metric route has the wrong metric: {reply}"
        );
        frr_conf_t(w, &["router isis 1", "metric-style wide"]).await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        return Err(routes_dump(w, e).await);
    }
    Ok(())
}

/// `isis-frr-lsp`, self-contained (own `up`, timers 100 times faster): redistribution seen by FRR, FRR's
/// restart (its sequence numbers fall back, ours are newer and it must go
/// above them), the overload bit on both sides and our own LSP refresh with no
/// adjacency flap. The attached bit is unit-tested only: FRR sets it in some
/// runs and not in others, so the lab cannot assert it. Removes FRR and the veth.
pub async fn isis_frr_lsp(w: &mut World) -> anyhow::Result<()> {
    routes_up(
        w,
        &["--isisd-arg=--isis-age-multiplier=100"],
        &frr_conf_routes(),
    )
    .await?;
    let a = w.a()?;
    let steps = async {
        a.wait_state(SHOW_NEIGHBORS, 90, four_up).await?;
        log("our LSP refreshes every 9 s: the sequence climbs and no adjacency flaps");
        let flaps = a.count_pat(
            crate::events::Cursor::START,
            pat("isis-adjacency-down", &[]),
        );
        a.wait_state(SHOW_DATABASE, 60, |v| {
            rows(v).iter().any(|r| {
                r["lsp_id"].as_str().is_some_and(|i| i.starts_with(NOS_SID))
                    && r["sequence"].as_u64() > Some(4)
            })
        })
        .await?;
        frr_until(w, "show isis neighbor", 5, |o| {
            o.contains("nos-a") && o.contains("Up")
        })
        .await?;
        anyhow::ensure!(
            a.count_pat(
                crate::events::Cursor::START,
                pat("isis-adjacency-down", &[])
            ) == flaps,
            "an adjacency flapped while our LSP refreshed"
        );

        log("redistribute static: FRR learns the prefix");
        a.provision_flags(&with_base(
            A,
            strings(&[
                "--static-route",
                STATIC_PREFIX,
                "--static-gateway",
                IP_G.s(),
                "--redistribute-to-isis",
                "--isis-instance",
                "isis1",
                "--isis-net",
                NOS_NET,
            ]),
        ))
        .await?;
        frr_until(w, "show isis route", 60, |o| o.contains(STATIC_PREFIX)).await?;

        log("FRR's overload bit: its own prefixes still count");
        frr_conf_t(w, &["router isis 1", "set-overload-bit"]).await?;
        frr_until(w, "show isis database", 90, |o| {
            o.lines().any(|l| {
                l.contains(".00-00")
                    && l.split_whitespace().nth(1) == Some("*")
                    && l.trim_end().ends_with("0/0/1")
            })
        })
        .await?;
        a.wait_state(SHOW_ROUTES, 30, |v| hops_at(v, FRR_LO4, "L1") == 2)
            .await?;
        frr_conf_t(w, &["router isis 1", "no set-overload-bit"]).await?;

        log("our overload bit: FRR shows OL on our LSP");
        a.edit(|c| {
            for i in &mut c.isis_instances {
                i.overload = true;
            }
            Ok(())
        })
        .await?;
        frr_until(w, "show isis database", 60, |o| {
            o.lines()
                .any(|l| l.contains("nos-a.00-00") && l.trim_end().ends_with("0/0/1"))
        })
        .await?;
        a.edit(|c| {
            for i in &mut c.isis_instances {
                i.overload = false;
            }
            Ok(())
        })
        .await?;
        frr_until(w, "show isis database", 60, |o| {
            o.lines()
                .any(|l| l.contains("nos-a.00-00") && l.trim_end().ends_with("0/0/0"))
        })
        .await?;

        log("FRR's isisd restarts: it re-originates below our copy and goes above it");
        let v = a
            .wait_state(SHOW_DATABASE, 30, |v| frr_seq(v, "L2").is_some())
            .await?;
        let seq0 = frr_seq(&v, "L2").unwrap_or(0);
        w.dock.signal_process("router-f", "isisd", "-KILL").await?;
        a.wait_state(SHOW_NEIGHBORS, 90, four_up).await?;
        a.wait_state(SHOW_DATABASE, 90, |v| {
            frr_seq(v, "L2").is_some_and(|s| s > seq0)
        })
        .await?;
        a.wait_state(SHOW_ROUTES, 60, |v| hops_at(v, FRR_LO4, "L1") == 2)
            .await?;

        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        return Err(routes_dump(w, e).await);
    }
    w.dock.container_remove("router-f").await;
    w.unlink_veth("eth1").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reply(rows: &Value) -> Value {
        json!([{"instance": "isis1", "result": rows}])
    }

    #[test]
    fn row_helpers_read_the_rest_shape() {
        let v = reply(&json!([
            {"system_id": FRR_SID, "level": "L1", "state": "Up"},
            {"system_id": FRR_SID, "level": "L2", "state": "Initializing"},
            {"system_id": "0000.0000.0009", "level": "L2", "state": "Up"},
        ]));
        assert!(up_at(&v, "L1"));
        assert!(!up_at(&v, "L2"), "Init is not Up");
        assert!(present_at(&v, "L2"));
        assert_eq!(rows(&v).len(), 3);
        assert_eq!(
            rows(&json!([{"instance": "i", "error": "down"}])),
            Vec::<&Value>::new()
        );
    }

    #[test]
    fn dis_is_read_per_circuit_and_level() {
        let v = reply(&json!([
            {"interface": "eth0", "dis_level_1": "0000.0000.00f1.01", "dis_level_2": null},
        ]));
        assert_eq!(dis_of(&v, "eth0", 1).as_deref(), Some("0000.0000.00f1.01"));
        assert_eq!(dis_of(&v, "eth0", 2), None);
        assert_eq!(dis_of(&v, "eth9", 1), None);
    }

    #[test]
    fn flags_and_conf_carry_the_levels() {
        let f = nos_flags("level-1-2", "level-1", "broadcast");
        assert!(f
            .windows(2)
            .any(|w| w[0] == "--isis-circuit-type" && w[1] == "level-1"));
        let c = frr_conf("eth1", "point-to-point", FRR_NET, "");
        assert!(c.contains("isis network point-to-point") && c.contains("net 49.0001"));
        assert!(c.contains("metric-style wide"));
    }
}
