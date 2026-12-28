//! IS-IS flexible algorithms (RFC 9350) with FRR `isisd` as the oracle, group
//! `isis` (#2060). FRR 10.7.1 supports the IGP metric only, so the TE and delay
//! metrics are unit-tested, and elects a definition from its level 1 LSDB only
//! (`_isis_flex_algo_elected`), so the phase runs in level 1. State is read from the REST views first, then
//! FRR's, then the kernel's ILM and MPLS counters.

use serde_json::{json, Value};

use super::frr::{frr_dump_on_err, frr_start, frr_until};
use super::isis_ext_frr::sr_of;
use super::isis_frr::{frr_conf_t, FRR_NET, FRR_SID, NOS_SID, SHOW_NEIGHBORS};
use super::isis_lfa::{isis_flags, up_count};
use super::ospf::{mpls_packets, ring_loopback};
use super::ospf_sr_lfa::{explicit_path, ilm_line, ilm_until, pair_link};
use crate::consts::*;
use crate::events::Cursor;
use crate::router::{log, strings, Router, A, B, C};
use crate::world::World;

/// Labels of router `n`'s loopback: algorithm 0 at index `n`, 128 at `100 + n`.
const SRGB: u32 = 16000;
const SHOW_SR: &str = "/v1/isis/segment-routing";

/// FRR as router 4 of the diamond: eth1 to router-b (metric 10, group RED =
/// bit 1), eth2 to router-c (metric 100), and the definition of algorithm 128
/// that excludes RED.
fn frr_conf() -> String {
    let lo = format!("{}/32", ring_loopback(4));
    let circuit = |iface: &str, addr: &str, extra: &str| {
        format!(
            "interface {iface}\n no shutdown\n ip address {addr}\n ip router isis 1\n \
             isis network point-to-point\n isis hello-interval 1\n isis hello-multiplier 3\n\
             {extra}exit\n!\n"
        )
    };
    format!(
        "frr defaults traditional\nhostname router-f\n!\naffinity-map RED bit-position 1\n!\n\
         interface lo\n ip address {lo}\n ip router isis 1\n isis passive\nexit\n!\n\
         {}{}router isis 1\n net {FRR_NET}\n is-type level-1\n metric-style wide\n \
         mpls-te on\n mpls-te router-address {}\n \
         segment-routing on\n segment-routing global-block {SRGB} 23999\n \
         segment-routing prefix {lo} index 4\n \
         segment-routing prefix {lo} algorithm 128 index 104\n \
         flex-algo 128\n  advertise-definition\n  affinity exclude-any RED\n  priority 130\n  \
         dataplane sr-mpls\n exit\nexit\n",
        circuit(
            "eth1",
            "10.64.3.2/24",
            " link-params\n  affinity RED\n exit-link-params\n"
        ),
        circuit("eth2", "10.64.4.2/24", " isis metric 100\n"),
        ring_loopback(4),
    )
}

/// NOS router `n` (1 to 3) on `iface`: a-b and b-d at metric 10, a-c and c-d
/// at 100, group 1 on router-b's end of b-d; it takes part in algorithm 128
/// and defines nothing.
fn flags(n: usize, iface: &str) -> Vec<String> {
    let (id, address, profile) = match (n, iface) {
        (1, "eth1") => (A, "10.64.1.1/24", ("p", 10)),
        (1, _) => (A, "10.64.2.1/24", ("heavy", 100)),
        (2, "eth1") => (B, "10.64.1.2/24", ("p", 10)),
        (2, _) => (B, "10.64.3.1/24", ("ag", 10)),
        (_, "eth1") => (C, "10.64.2.2/24", ("heavy", 100)),
        _ => (C, "10.64.4.1/24", ("heavy", 100)),
    };
    let lo = format!("{}/32", ring_loopback(n));
    let mut extra = strings(&[
        "--loopback-address",
        &lo,
        "--isis-loopback",
        "--isis-srgb",
        &format!("{SRGB}:8000"),
        "--isis-prefix-sid",
        &format!("{lo}={n}"),
        "--isis-flex-algorithm",
        "128",
        "--isis-flex-sid",
        &format!("{lo}=128:{}", 100 + n),
    ]);
    if profile.0 == "ag" {
        extra.extend(strings(&["--isis-admin-groups", "1"]));
    }
    let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
    let mut f = isis_flags(id, n, (iface, address), profile, &extra);
    for x in f.iter_mut().filter(|x| *x == "level-2") {
        *x = "level-1".into();
    }
    f
}

/// The system ID whose definition of algorithm 128 wins, in a `SHOW_SR` reply.
fn winner(v: &Value) -> Option<&str> {
    sr_of(v)["flex_definitions"]
        .as_array()?
        .iter()
        .find(|f| f["algorithm"] == 128 && f["winning"] == true)?["system_id"]
        .as_str()
}

/// The algorithms `system` announces.
fn algorithms<'a>(v: &'a Value, system: &str) -> Option<&'a Value> {
    sr_of(v)["algorithms"]
        .as_array()?
        .iter()
        .find(|a| a["system_id"] == system)
        .map(|a| &a["algorithms"])
}

/// Whether FRR's algorithm 128 table has router-a's loopback over `iface`.
fn frr_route_over(out: &str, iface: &str) -> bool {
    let lo = format!("{}/32", ring_loopback(1));
    out.lines()
        .any(|l| l.contains(&lo) && l.split_whitespace().any(|t| t == iface))
}

/// Polls router-a's ILM until algorithm 0 crosses router-b and algorithm 128
/// goes over `dev`.
async fn a_uses(w: &World, dev: &str) -> anyhow::Result<()> {
    let dev = format!("dev {dev}");
    let out = ilm_until(w, "router-a", 60, |o| {
        ilm_line(o, SRGB + 4).is_some_and(|l| l.contains("dev eth1"))
            && ilm_line(o, SRGB + 104).is_some_and(|l| l.contains(&dev))
    })
    .await?;
    log(format!("router-a's ILM: {}", out.replace('\n', " | ")));
    Ok(())
}

/// A packet with router-a's algorithm 128 label crosses `over` and not `not`.
async fn labelled_ping(
    w: &World,
    hop: (&str, &str),
    (over, not): (&str, &str),
) -> anyhow::Result<()> {
    let rx = |r| async move { mpls_packets(w, r).await.map(|p| p.0) };
    let (o0, n0) = (rx(over).await?, rx(not).await?);
    explicit_path(w, "router-a", SRGB + 104, hop, &ring_loopback(4), true).await?;
    let (o1, n1) = (rx(over).await?, rx(not).await?);
    log(format!("mpls rx: {over} {o0}->{o1}, {not} {n0}->{n1}"));
    anyhow::ensure!(
        o1 >= o0 + 5 && n1 == n0,
        "algorithm 128 did not cross {over} only: {over} {o0}->{o1}, {not} {n0}->{n1}"
    );
    Ok(())
}

/// Router-a's definition of algorithm 128 at priority 200, or none.
async fn define(a: &Router, on: bool) -> anyhow::Result<()> {
    a.edit(|c| {
        for f in c
            .isis_instances
            .iter_mut()
            .flat_map(|i| &mut i.segment_routing.flex_algorithms)
        {
            f.advertise_definition = on;
            f.priority = Some(200);
            f.exclude_admin_groups = vec![1];
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// `isis-flex-algo-frr` (self-contained, #2060): the diamond a-b-d (cheap) /
/// a-c-d with FRR `isisd` as router-d and group 1 on both ends of b-d.
/// FRR's definition of algorithm 128 (exclude group 1) wins, then router-a's
/// at a higher priority, on both implementations. NOS' ILM and FRR's `show
/// isis route algorithm 128` both go around b-d through router-c, and a
/// labelled packet crosses router-c only. With the group on FRR's end only
/// (d to b), a to d uses router-b and d to a still does not: the groups count
/// in the path direction (RFC 9917 section 3). With no definition left the
/// ILM entry goes and no NOS router announces algorithm 128.
#[allow(clippy::too_many_lines)]
pub async fn isis_flex_algo_frr(w: &mut World) -> anyhow::Result<()> {
    w.start_many([A, B, C].map(|id| (id, None, &[][..])).to_vec())
        .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    frr_start(w, "router-f", NET, IP_G.s(), &["isisd"], "", &frr_conf()).await?;
    for (from, to) in [
        (("router-a", "eth1"), ("router-b", "eth1")),
        (("router-a", "eth2"), ("router-c", "eth1")),
        (("router-b", "eth2"), ("router-f", "eth1")),
        (("router-c", "eth2"), ("router-f", "eth2")),
    ] {
        pair_link(w, from, to).await?;
    }
    for iface in ["eth1", "eth2"] {
        w.set_link("router-f", iface, true).await?;
    }
    for (n, id) in [(1, A), (2, B), (3, C)] {
        for iface in ["eth1", "eth2"] {
            w.get(id)?.provision_flags(&flags(n, iface)).await?;
        }
    }
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    let steps = async {
        for r in [a, b, c] {
            r.wait_state(SHOW_NEIGHBORS, 90, |v| up_count(v) == 2)
                .await?;
        }
        super::bgp::mpls_ready(w, &["router-a", "router-b", "router-c", "router-f"]).await?;

        log("FRR's definition wins, every router takes part");
        let first = a
            .wait_state(SHOW_SR, 90, |v| {
                winner(v) == Some(FRR_SID)
                    && [NOS_SID, "0000.0000.0002", "0000.0000.0003", FRR_SID]
                        .iter()
                        .all(|s| algorithms(v, s) == Some(&json!([0, 128])))
            })
            .await?;
        log(format!("router-a: {}", sr_of(&first)["flex_definitions"]));
        // start-ok: fresh lab: the first participation of this phase
        a.wait_ms(
            Cursor::START,
            "isis-flex-algo-participating",
            &[
                ("level".to_string(), "L1".to_string()),
                ("algorithm".to_string(), "128".to_string()),
                ("fad_router".to_string(), FRR_SID.to_string()),
            ],
            60,
        )
        .await?;
        a_uses(w, "eth2").await?;
        frr_until(w, "show isis route algorithm 128", 60, |o| {
            frr_route_over(o, "eth2")
        })
        .await?;
        log("a packet with the algorithm 128 label crosses router-c only");
        labelled_ping(w, ("10.64.2.2", "eth2"), ("router-c", "router-b")).await?;

        log("router-a defines 128 at priority 200: it wins on FRR and on router-b");
        define(a, true).await?;
        b.wait_state(SHOW_SR, 60, |v| winner(v) == Some(NOS_SID))
            .await?;
        frr_until(w, "show isis flex-algo", 60, |o| {
            o.contains(NOS_SID) && o.contains("200")
        })
        .await?;
        a_uses(w, "eth2").await?;
        frr_until(w, "show isis route algorithm 128", 60, |o| {
            frr_route_over(o, "eth2")
        })
        .await?;

        log("the group on d to b only: a to d uses router-b, d to a does not");
        b.edit(|c| {
            for p in c.isis_profiles.iter_mut().filter(|p| p.name == "ag") {
                p.admin_groups = Vec::new();
            }
            Ok(())
        })
        .await?;
        a_uses(w, "eth1").await?;
        labelled_ping(w, ("10.64.1.2", "eth1"), ("router-b", "router-c")).await?;
        // FRR has router-b's new LSP: it is what moved router-a.
        frr_until(w, "show isis route algorithm 128", 60, |o| {
            frr_route_over(o, "eth2") && !frr_route_over(o, "eth1")
        })
        .await?;

        log("no definition left: the ILM entry goes and 128 is not announced");
        let c_stop = a.events.cursor();
        frr_conf_t(
            w,
            &["router isis 1", "flex-algo 128", "no advertise-definition"],
        )
        .await?;
        define(a, false).await?;
        a.wait_ms(
            c_stop,
            "isis-flex-algo-stopped",
            &[
                ("algorithm".to_string(), "128".to_string()),
                ("reason".to_string(), "\"no-fad\"".to_string()),
            ],
            60,
        )
        .await?;
        ilm_until(w, "router-a", 60, |o| {
            ilm_line(o, SRGB + 104).is_none() && ilm_line(o, SRGB + 4).is_some()
        })
        .await?;
        a.wait_state(SHOW_SR, 60, |v| {
            winner(v).is_none()
                && [NOS_SID, "0000.0000.0002", "0000.0000.0003"]
                    .iter()
                    .all(|s| algorithms(v, s) == Some(&json!([0])))
        })
        .await?;
        frr_until(
            w,
            "show isis database detail 0000.0000.0001.00-00",
            30,
            |o| o.contains("0: SPF") && !o.contains("128: Flex-Algo"),
        )
        .await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        return Err(frr_dump_on_err(
            w,
            e,
            &[
                "show isis neighbor",
                "show isis flex-algo",
                "show isis route algorithm 128",
                "show isis database detail",
            ],
            &[(a, "isis"), (b, "isis")],
        )
        .await);
    }
    w.dock.container_remove("router-f").await;
    w.remove(C).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_and_flags() {
        let v = json!([{"result": {
            "flex_definitions": [
                {"system_id": NOS_SID, "algorithm": 128, "winning": false},
                {"system_id": FRR_SID, "algorithm": 128, "winning": true}],
            "algorithms": [{"system_id": NOS_SID, "algorithms": [0, 128]}],
        }}]);
        assert_eq!(winner(&v), Some(FRR_SID));
        assert_eq!(algorithms(&v, NOS_SID), Some(&json!([0, 128])));
        assert_eq!(algorithms(&v, FRR_SID), None);
        let out = " 10.62.0.1/32  110  eth2  10.64.4.1  16101\n";
        assert!(frr_route_over(out, "eth2") && !frr_route_over(out, "eth1"));
        assert!(flags(2, "eth2").iter().any(|f| f == "--isis-admin-groups"));
        assert!(!flags(2, "eth1").iter().any(|f| f == "--isis-admin-groups"));
        assert!(!flags(1, "eth1").iter().any(|f| f == "level-2"));
        assert!(frr_conf().contains("  affinity exclude-any RED\n"));
    }
}
