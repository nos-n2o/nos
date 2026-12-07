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
use crate::router::{log, strings, A};
use crate::world::World;

/// router-a's NET (area 49.0001, system id 0000.0000.0001).
const NOS_NET: &str = "49.0001.0000.0000.0001.00";
const NOS_SID: &str = "0000.0000.0001";
/// FRR's NET in the same area, and in another one (the area-mismatch step).
const FRR_NET: &str = "49.0001.0000.0000.00f1.00";
const FRR_NET_OTHER_AREA: &str = "49.0002.0000.0000.00f1.00";
const FRR_SID: &str = "0000.0000.00f1";
/// Hello 1 s x 3 on both sides keeps the hold-time steps short.
const HELLO_SECS: &str = "1";
const SHOW_NEIGHBORS: &str = "/v1/isis/neighbors";
const SHOW_INTERFACES: &str = "/v1/isis/interfaces";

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
fn rows(v: &Value) -> Vec<&Value> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("result"))
        .filter_map(Value::as_array)
        .flatten()
        .collect()
}

/// Whether the reply holds FRR as an `Up` neighbor at `level`.
fn up_at(v: &Value, level: &str) -> bool {
    rows(v)
        .iter()
        .any(|r| r["system_id"] == FRR_SID && r["level"] == level && r["state"] == "Up")
}

/// Whether the reply holds FRR as a neighbor (any state) at `level`.
fn present_at(v: &Value, level: &str) -> bool {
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
async fn p2p_up(w: &mut World, conf: &str, flags: Vec<String>) -> anyhow::Result<()> {
    w.up(&[]).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    frr_start(w, "router-f", NET, IP_G.s(), &["isisd"], "", conf).await?;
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
        // FRR names a neighbor by hostname once it has its LSP (#1966), by system id now.
        frr_until(w, "show isis neighbor", 60, |o| {
            o.lines().any(|l| l.contains(NOS_SID) && l.contains("Up"))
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
