//! Driver phases: what nos-interfaced / nos-ribd / nos-lacpd / nos-lldpd
//! actually program into a real kernel, proven by the log line each driver
//! emits when it does.

use std::time::Duration;

use anyhow::{bail, Context as _};
use nos_proto::{StpRole, StpState};
use reqwest::Method;

use crate::consts::*;
use crate::events::RoutePat;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, Router, A, B, R};
use crate::world::World;

/// `none_before`/`quiet_over_marker` predicate of the milestone `p`.
fn is(p: &crate::events::Pat) -> impl Fn(&nos_proto::TelemetryEvent) -> bool + '_ {
    move |e| crate::events::milestone_matches(e, &p.0, &p.1)
}

pub async fn loopback(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let a_start = a.events.cursor();
    // #275: the link watcher streams the kernel's own view; baselines because
    // an earlier phase may already have created lo100.
    let changed = pat("link-state-changed", &[kv("name", LOOPBACK_DEVICE)]);
    let removed = pat("link-removed", &[kv("name", LOOPBACK_DEVICE)]);
    let (changed_base, removed_base) = (a.events.cursor(), a.events.cursor());
    a.provision(&["--loopback-address", LOOPBACK_ADDRESS])
        .await?;
    a.wait_pat(
        a_start,
        pat("created-loopback-device", &[kv("device", LOOPBACK_DEVICE)]),
        60,
    )
    .await?;
    a.wait_pat(changed_base, &changed, 30).await?;
    a.wait_pat(
        a_start,
        pat(
            "enslaved-interface-to-vrf",
            &[kv("interface", "loopback-rt1")],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "added-interface-address",
            &[
                kv("interface", "loopback-rt1"),
                kv("address", LOOPBACK_ADDRESS),
            ],
        ),
        60,
    )
    .await?;
    // #117: `--loopback-address` sets no routing-table; the name alone puts
    // it in rt1, connected route included.
    a.wait_connected(LOOPBACK_ADDRESS).await?;

    // #655: a prefix-length change on one IPv6 address must converge
    // (remove old, then add new) instead of failing with EEXIST.
    a.provision(&[
        "--loopback-remove-address",
        LOOPBACK_ADDRESS,
        "--loopback-address",
        LOOPBACK_V6_OLD,
    ])
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "added-interface-address",
            &[
                kv("interface", "loopback-rt1"),
                kv("address", LOOPBACK_V6_OLD),
            ],
        ),
        60,
    )
    .await?;
    let failed_base = a.events.cursor();
    let added_new = pat(
        "added-interface-address",
        &[
            kv("interface", "loopback-rt1"),
            kv("address", LOOPBACK_V6_NEW),
        ],
    );
    let removed_old_base = a.events.cursor();
    let added_base = a.events.cursor();
    a.provision(&[
        "--loopback-remove-address",
        LOOPBACK_V6_OLD,
        "--loopback-address",
        LOOPBACK_V6_NEW,
    ])
    .await?;
    a.wait_ms(
        removed_old_base,
        "removed-interface-address",
        &[
            ("interface".to_string(), "loopback-rt1".to_string()),
            ("address".to_string(), LOOPBACK_V6_OLD.to_string()),
        ],
        30,
    )
    .await?;
    a.wait_pat(added_base, &added_new, 30).await?;
    a.assert_no_pat(failed_base, pat("interface-address-failed", &[]))?;

    log("removing router-a's loopback interface");
    a.provision(&["--delete-loopback"]).await?;
    a.wait_pat(
        a_start,
        pat(
            "deleted-loopback-device",
            &[
                kv("interface", "loopback-rt1"),
                kv("device", LOOPBACK_DEVICE),
            ],
        ),
        60,
    )
    .await?;
    a.wait_pat(removed_base, &removed, 30).await?;

    // #639: remove a routing table and re-add it at once. The watchdog must
    // wait for the old `nos-ribd` to exit before starting the new one, or the
    // old teardown deletes the new one's VRF.
    let waiting = pat("waiting-for-previous-instance", &[kv("name", "rt-drain")]);
    let spawning = pat("spawning-instance", &[kv("name", "rt-drain")]);
    let add = |c: &mut nos_proto::Config| {
        c.routing_tables.push(nos_proto::RoutingTable {
            name: "rt-drain".to_string(),
            ..Default::default()
        });
        Ok(())
    };
    let spawning_base = a.events.cursor();
    a.edit(add).await?;
    a.wait_pat(spawning_base, &spawning, 30).await?;
    let respawning_base = a.events.cursor();
    a.edit(|c| {
        c.routing_tables.retain(|t| t.name != "rt-drain");
        Ok(())
    })
    .await?;
    a.edit(add).await?;
    a.wait_pat(respawning_base, &waiting, 30).await?;
    a.wait_pat(respawning_base, &spawning, 30).await?;
    a.edit(|c| {
        c.routing_tables.retain(|t| t.name != "rt-drain");
        Ok(())
    })
    .await?;
    Ok(())
}

/// #615: an unanswerable `nos-ribd` ("which VRF?") is unknown, not "no VRF":
/// while router-a's `nos-ribd` is dead eth0 stays enslaved to rt1's VRF across
/// several 10 s re-apply ticks, and the session survives.
pub async fn vrf_unknown(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    // A NOS route in rt1, or the restarted nos-ribd has nothing to hold
    // and never logs the release (#1894).
    let added = RoutePat {
        prefix: HOLD_STATIC,
        installed: true,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let base = a.events.cursor();
    a.provision(&[
        "--static-route",
        HOLD_STATIC,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
    ])
    .await?;
    a.wait_route_pat(base, &added, 60).await?;
    let removed_cur = a.events.cursor();
    log("SIGKILL router-a's nos-ribd: its VRF name is unanswerable until it is back");
    // One kill leaves a restart window shorter than the 10 s re-apply tick
    // (and `nos-restd` is down with it, so no config commit can resync
    // meanwhile). Kill it again as soon as it respawns: the watchdog's crash
    // backoff doubles (1, 2, 4, 8 s), so `nos-ribd` is down across a tick.
    let ribd =
        |what: &str| crate::events::RouteQ::keys(what, ["process=nos-ribd[rt1]".to_string()]);
    for _ in 0..5 {
        let cur = a.events.cursor();
        w.dock.kill_process("router-a", "nos-ribd").await?;
        a.wait_ev(cur, &ribd("process-exited"), 60).await?;
        a.wait_ev(cur, &ribd("process-starting"), 90).await?;
    }
    // The last respawn's own release (#1894): taken after its start event, so
    // an earlier, killed respawn's release cannot satisfy it.
    let last_start = a.events.cursor();
    let gone = |e: &nos_proto::TelemetryEvent| {
        crate::events::milestone_matches(e, "removed-interface-from-master-enslavement", &[])
    };
    a.quiet_over_marker("interface-reapply-done", removed_cur, 1, 60, gone)
        .await?;
    a.wait_ms(
        last_start,
        "startup-hold-released",
        &[kv("table", "rt1")],
        90,
    )
    .await?;
    a.quiet_over_marker("interface-reapply-done", removed_cur, 3, 90, gone)
        .await?;
    super::bgp::established_retry(a).await?;
    a.provision(&["--remove-static-route", HOLD_STATIC]).await
}

/// #1767: none of the `bad` events came since `from` through one whole `nos-interfaced`
/// resync that ends after this call: a reapply tick (`interface-reapply-done`) is the
/// marker, and one daemon's events are in one queue, so a bad apply would already be there.
async fn absent_through_resync(
    r: &Router,
    from: crate::events::Cursor,
    bad: &[&crate::events::Pat],
) -> anyhow::Result<()> {
    let mark = r.events.cursor();
    r.wait_ms(mark, "interface-reapply-done", &[], 60).await?;
    for b in bad {
        r.assert_no_pat(from, *b)?;
    }
    Ok(())
}

async fn ip(w: &World, args: &[&str]) -> anyhow::Result<String> {
    w.dock
        .ip(NETNS_HELPER_IMAGE, Some("router-a"), false, args)
        .await
}

/// #1515: `nos-interfaced` removes only what it added. An address and a VLAN
/// sub-interface created behind its back on eth0 survive every resync, while
/// an address and a sub-interface NOS added are still removed, also after a
/// `nos-interfaced` restart (the marker lives in the kernel: `IFA_PROTO`,
/// `IFLA_IFALIAS`).
pub async fn adopted_link_guard(w: &mut World) -> anyhow::Result<()> {
    const FOREIGN_ADDR: &str = "192.0.2.77/24";
    const OWN_ADDR: &str = "198.51.100.1/24";
    // `--address6-extra` requires `--address6`; any prefix works, it stays.
    const KEEP_ADDR: &str = "198.51.100.9/24";
    let a = w.a()?;
    // Idempotent: a failed earlier run may have left the foreign state.
    let _ = ip(w, &["addr", "del", FOREIGN_ADDR, "dev", "eth0"]).await;
    let _ = ip(w, &["link", "del", "eth0.77"]).await;
    ip(w, &["addr", "add", FOREIGN_ADDR, "dev", "eth0"]).await?;
    ip(
        w,
        &[
            "link", "add", "link", "eth0", "name", "eth0.77", "type", "vlan", "id", "77",
        ],
    )
    .await?;

    let foreign_removed = pat(
        "removed-interface-address",
        &[kv("interface", "eth0"), kv("address", FOREIGN_ADDR)],
    );
    let foreign_deleted = pat(
        "deleted-vlan-sub-interface",
        &[kv("interface", "eth0"), kv("sub_interface", "eth0.77")],
    );
    let own_added = pat(
        "added-interface-address",
        &[kv("interface", "eth0"), kv("address", OWN_ADDR)],
    );
    let own_removed = pat(
        "removed-interface-address",
        &[kv("interface", "eth0"), kv("address", OWN_ADDR)],
    );
    let tag = SUBINTERFACE_TAG.to_string();
    let sub_created = pat(
        "created-vlan-sub-interface",
        &[
            kv("interface", "eth0"),
            kv("sub_interface", &format!("eth0.{tag}")),
        ],
    );
    let sub_deleted = pat(
        "deleted-vlan-sub-interface",
        &[
            kv("interface", "eth0"),
            kv("sub_interface", &format!("eth0.{tag}")),
        ],
    );
    let sub = |extra: &[&str]| {
        let mut f = strings(&[
            "--address",
            SUBINTERFACE_ADDRESS,
            "--subinterface-tag",
            &tag,
            "--routing-table",
            "rt1",
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            IP_B.s(),
        ]);
        f.extend(strings(extra));
        f
    };

    // NOS adds an address and a sub-interface; the foreign ones stay.
    let foreign_cur = a.events.cursor();
    let (added_base, created_base) = (a.events.cursor(), a.events.cursor());
    a.provision(&["--address6", KEEP_ADDR, "--address6-extra", OWN_ADDR])
        .await?;
    a.wait_pat(added_base, &own_added, 2).await?;
    a.provision_flags(&sub(&[])).await?;
    a.wait_pat(created_base, &sub_created, 2).await?;
    absent_through_resync(a, foreign_cur, &[&foreign_removed, &foreign_deleted]).await?;

    // Positive control: what NOS added is removed, the sub-link too.
    let (removed_base, deleted_base) = (a.events.cursor(), a.events.cursor());
    a.provision_flags(&sub(&["--delete-subinterface"])).await?;
    a.provision(&["--address6", KEEP_ADDR, "--remove-address6-extra", OWN_ADDR])
        .await?;
    a.wait_pat(removed_base, &own_removed, 30).await?;
    a.wait_pat(deleted_base, &sub_deleted, 30).await?;
    absent_through_resync(a, foreign_cur, &[&foreign_removed, &foreign_deleted]).await?;

    // The marker survives a `nos-interfaced` restart: removing the address
    // from config afterwards still removes it, the foreign one stays.
    let added_base = a.events.cursor();
    a.provision(&["--address6", KEEP_ADDR, "--address6-extra", OWN_ADDR])
        .await?;
    a.wait_pat(added_base, &own_added, 30).await?;
    w.dock.kill_process("router-a", "nos-interfaced").await?;
    let removed_base = a.events.cursor();
    a.provision(&["--address6", KEEP_ADDR, "--remove-address6-extra", OWN_ADDR])
        .await?;
    a.wait_ms(
        removed_base,
        "removed-interface-address",
        &[
            ("interface".to_string(), "eth0".to_string()),
            ("address".to_string(), OWN_ADDR.to_string()),
        ],
        90,
    )
    .await?;
    absent_through_resync(a, foreign_cur, &[&foreign_removed, &foreign_deleted]).await?;

    ip(w, &["addr", "del", FOREIGN_ADDR, "dev", "eth0"]).await?;
    ip(w, &["link", "del", "eth0.77"]).await?;
    // `KEEP_ADDR` would be a second source address for `source-address`.
    a.edit(|c| {
        nos_proto::ConfigOp::Subinterface(nos_proto::SubinterfaceOp::RemoveAddress {
            interface: "eth0".to_string(),
            tag: 0,
            address: KEEP_ADDR.parse()?,
        })
        .apply(c)
        .map_err(|e| anyhow::anyhow!("{e}"))
    })
    .await?;
    a.established().await
}

/// Sets eth0's MTU, then clears it: unset is 1500, enforced (#117), and
/// REST reports what the link is held at. Leaves eth0 at the docker default
/// for later phases.
pub async fn mtu(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let cur = a.events.cursor();
    a.provision(&["--mtu", &MTU_VALUE.to_string()]).await?;
    a.wait_pat(
        cur,
        pat(
            "applied-interface-mtu",
            &[kv("interface", "eth0"), kv("mtu", &MTU_VALUE.to_string())],
        ),
        60,
    )
    .await?;
    expect_eth0_mtu(a, MTU_VALUE).await?;

    let reset = pat(
        "applied-interface-mtu",
        &[kv("interface", "eth0"), kv("mtu", "1500")],
    );
    let base = a.events.cursor();
    a.provision(&["--clear-mtu"]).await?;
    a.wait_pat(base, &reset, 30).await?;
    expect_eth0_mtu(a, 1500).await?;
    vlan_sub_link_mtu(a).await
}

/// #843: a VLAN sub-link follows its parent's MTU (parent raised first, so
/// a sub-link created at 1500 reaches 9000), an override wins, clearing the
/// override restores the parent's value, and lowering the parent brings the
/// sub-link back down.
async fn vlan_sub_link_mtu(a: &Router) -> anyhow::Result<()> {
    let tag = SUBINTERFACE_TAG;
    let sub = |extra: &[&str]| {
        let mut f = strings(&[
            "--address",
            SUBINTERFACE_ADDRESS,
            "--subinterface-tag",
            &tag.to_string(),
            "--routing-table",
            "rt1",
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            IP_B.s(),
        ]);
        f.extend(strings(extra));
        f
    };
    let applied = |mtu: u32| {
        pat(
            "applied-sub-interface-mtu",
            &[
                kv("interface", "eth0"),
                kv("sub_interface", &format!("eth0.{tag}")),
                kv("mtu", &mtu.to_string()),
            ],
        )
    };
    // Created at the parent's 1500.
    let created = pat(
        "created-vlan-sub-interface",
        &[
            kv("interface", "eth0"),
            kv("sub_interface", &format!("eth0.{tag}")),
        ],
    );
    let base = a.events.cursor();
    a.provision_flags(&sub(&[])).await?;
    a.wait_pat(base, &created, 30).await?;
    expect_sub_mtu(a, 1500).await?;

    // Parent raised first: the existing sub-link follows.
    let (p9000, base) = (applied(MTU_VALUE), a.events.cursor());
    a.provision_flags(&sub(&["--mtu", &MTU_VALUE.to_string()]))
        .await?;
    a.wait_pat(base, &p9000, 30).await?;
    expect_sub_mtu(a, MTU_VALUE).await?;

    // An override below the parent wins.
    let (p1400, base) = (applied(1400), a.events.cursor());
    a.provision_flags(&sub(&["--subinterface-mtu", "1400"]))
        .await?;
    a.wait_pat(base, &p1400, 30).await?;
    expect_sub_mtu(a, 1400).await?;

    // Clearing it follows the parent again.
    let base = a.events.cursor();
    a.provision_flags(&sub(&["--clear-subinterface-mtu"]))
        .await?;
    a.wait_pat(base, &p9000, 30).await?;
    expect_sub_mtu(a, MTU_VALUE).await?;

    // Lowering the parent: the kernel clamps the sub-link itself, so the
    // driver logs the parent's change only.
    let reset = pat(
        "applied-interface-mtu",
        &[kv("interface", "eth0"), kv("mtu", "1500")],
    );
    let base = a.events.cursor();
    a.provision_flags(&sub(&["--clear-mtu"])).await?;
    a.wait_pat(base, &reset, 30).await?;
    expect_sub_mtu(a, 1500).await?;

    let deleting = a.events.cursor();
    a.provision_flags(&sub(&["--delete-subinterface"])).await?;
    a.wait_pat(
        deleting,
        pat(
            "deleted-vlan-sub-interface",
            &[
                kv("interface", "eth0"),
                kv("sub_interface", &format!("eth0.{tag}")),
            ],
        ),
        60,
    )
    .await
}

async fn expect_sub_mtu(a: &Router, want: u32) -> anyhow::Result<()> {
    let tag = SUBINTERFACE_TAG;
    // The view follows the driver's event: state first, polled (#2035).
    a.wait_state("/v1/interfaces/eth0", 30, |status| {
        status["subinterfaces"]
            .as_array()
            .and_then(|v| v.iter().find(|s| s["tag"] == tag))
            .is_some_and(|s| s["mtu"] == want)
    })
    .await
    .map_err(|e| anyhow::anyhow!("router-a: eth0 subinterface {tag} mtu is not {want}: {e:#}"))?;
    log(format!("router-a: rest reports eth0.{tag} mtu {want}"));
    Ok(())
}

const COUNTER_KEYS: [&str; 4] = ["rx_packets", "tx_packets", "rx_bytes", "tx_bytes"];

/// #1368: `speed_mbps` on the interface status is the kernel's
/// `/sys/class/net/<dev>/speed` read at query time (null when it reads -1/0),
/// and never set for `lo`. What a veth really reports is logged, not assumed.
pub async fn interface_speed(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let (_, raw) = w
        .dock
        .exec("router-a", &["cat", "/sys/class/net/eth0/speed"])
        .await?;
    let want = raw.trim().parse::<u32>().ok().filter(|&v| v > 0);
    log(format!("router-a: kernel eth0 speed reads {raw:?}"));
    let body = a
        .rest_expect(Method::GET, "/v1/interfaces/eth0", None, 200)
        .await?;
    let status: serde_json::Value = serde_json::from_str(&body)?;
    let got = status["speed_mbps"].as_u64();
    if got != want.map(u64::from) {
        bail!("router-a: GET /v1/interfaces/eth0 reports speed_mbps {got:?}, sysfs says {want:?}");
    }
    log(format!("router-a: rest reports eth0 speed_mbps {got:?}"));
    // #1454: the observed link state of the same device.
    let link = &status["link"];
    if link["admin_up"] != true
        || link["oper_up"] != true
        || !link["down_reason"].is_null()
        || !link["last_change_secs"].is_u64()
    {
        bail!("router-a: eth0 link is not up with an age: {link}");
    }
    log(format!("router-a: rest reports eth0 link {link}"));
    // #1455: kernel counters, non-zero after the BGP session, then monotonic.
    let first: Vec<u64> = COUNTER_KEYS
        .iter()
        .map(|k| link["counters"][k].as_u64().unwrap_or(0))
        .collect();
    if first.contains(&0) {
        bail!(
            "router-a: eth0 counters missing or zero: {}",
            link["counters"]
        );
    }
    let body = a
        .rest_expect(Method::GET, "/v1/interfaces/eth0", None, 200)
        .await?;
    let again: serde_json::Value = serde_json::from_str(&body)?;
    for (k, f) in COUNTER_KEYS.iter().zip(&first) {
        let n = again["link"]["counters"][k].as_u64().unwrap_or(0);
        if n < *f {
            bail!("router-a: eth0 {k} went backwards: {f} -> {n}");
        }
    }
    log(format!("router-a: rest reports eth0 counters {first:?}"));
    // `lo` is not a configured interface (404), or if listed has no speed.
    let (code, text) = a.rest(Method::GET, "/v1/interfaces/lo", None).await?;
    if code == 200 {
        let lo: serde_json::Value = serde_json::from_str(&text)?;
        if !lo["speed_mbps"].is_null() {
            bail!("router-a: lo reports speed_mbps {}", lo["speed_mbps"]);
        }
    }
    Ok(())
}

async fn expect_eth0_mtu(a: &Router, want: u32) -> anyhow::Result<()> {
    a.wait_state("/v1/interfaces/eth0", 30, |status| status["mtu"] == want)
        .await
        .map_err(|e| anyhow::anyhow!("router-a: eth0 mtu is not {want}: {e:#}"))?;
    log(format!("router-a: rest reports eth0 mtu {want}"));
    Ok(())
}

pub async fn port_aggregate(w: &mut World) -> anyhow::Result<()> {
    // Clean start: a leftover veth `eth1` would take the name docker gives the
    // bond NIC (#1687).
    w.unlink_veths().await;
    w.connect_bond_networks().await?;
    let a = w.a()?;
    let a_start = a.events.cursor();
    let members = [
        "--port-aggregate",
        "bond1",
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--enslave-interface-into-port-aggregate",
        "eth2",
    ];
    a.provision(&members).await?;
    a.wait_pat(
        a_start,
        pat(
            "created-port-aggregate-bond",
            &[
                kv("port_aggregate", "bond1"),
                kv("bond", "bond1"),
                kv("mode", "Xor"),
            ],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", "eth1"), kv("bond", "bond1")],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", "eth2"), kv("bond", "bond1")],
        ),
        60,
    )
    .await?;
    // #117: a bond subinterface's address is a connected route too.
    a.provision(
        &[
            &members[..],
            &["--port-aggregate-address", PORT_AGGREGATE_ADDRESS],
        ]
        .concat(),
    )
    .await?;
    a.wait_connected(PORT_AGGREGATE_SUBNET).await?;
    // #1454: the bond device's own observed link state (up or not depends on
    // its slaves' carrier, so only its shape is asserted).
    let body = a
        .rest_expect(Method::GET, "/v1/port-aggregates/bond1", None, 200)
        .await?;
    let bond: serde_json::Value = serde_json::from_str(&body)?;
    let link = &bond["link"];
    if link["admin_up"] != true || !link["last_change_secs"].is_u64() {
        bail!("router-a: bond1 link is not admin up with an age: {link}");
    }
    log(format!("router-a: rest reports bond1 link {link}"));

    let mut delete = members.to_vec();
    delete.push("--delete-port-aggregate");
    a.provision(&delete).await?;
    // Deleting the bond already releases both slaves as a kernel side effect
    // of destroying their master, so there is no separate "unenslaved" line:
    // the bond's own deletion is this phase's teardown assertion.
    a.wait_pat(
        a_start,
        pat(
            "deleted-port-aggregate-bond",
            &[kv("port_aggregate", "bond1"), kv("bond", "bond1")],
        ),
        60,
    )
    .await
}

/// `esi-auto` (#1545, #1546): router-a derives its Type-1 ESI from router-b's
/// LACP system id and key, and `nos-fdbd` attaches the bond to the EVPN domain
/// as an Ethernet Segment with it: router-a waits while there is no partner,
/// runs the DF wait and election for the derived ESI once router-b's aggregate
/// is up, and, 30 s (the lacpd hold-down) after router-b's aggregate goes,
/// withdraws it. Direct veth pairs like `lacp`; no GoBGP (the Type-1/Type-4
/// advertisement is `evpn-esi`'s).
pub async fn evpn_esi_auto(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![
        (A, Some(super::bgp::evpn_flags()), &[DF_WAIT_ARG]),
        (B, None, &[]),
    ])
    .await?;
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    let both = [
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--enslave-interface-into-port-aggregate",
        "eth2",
    ];
    let mut on_a = super::bgp::evpn_flags();
    on_a.extend(strings(&[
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
    on_a.extend(lacp_flags(&[
        "--lacp-rate",
        "fast",
        "--lacp-system-id",
        LACP_SYSTEM_ID_A,
        "--port-aggregate-esi-auto",
        "--port-aggregate-untagged-domain",
        EVPN_DOMAIN,
    ]));
    on_a.extend(strings(&both));
    let mut on_b = lacp_flags(&["--lacp-rate", "fast", "--lacp-system-id", LACP_SYSTEM_ID_B]);
    on_b.extend(strings(&both));
    let waiting_base = a.events.cursor();
    // Cursor before any stimulus: the ESI events are waited on in order (#2035).
    let cur = a.events.cursor();
    a.provision_flags(&on_a).await?;
    log("no partner yet: the aggregate is a plain port, no segment");
    a.wait_ms(
        waiting_base,
        "esi-auto-waiting-for-lacp-partner",
        &[("aggregate".to_string(), LACP_AGGREGATE.to_string())],
        60,
    )
    .await?;
    // The same nos-fdbd pass found no ESI, so it has no segment to wait on.
    a.assert_no_pat(
        waiting_base,
        pat("df-wait-started", &[kv("domain", EVPN_DOMAIN)]),
    )?;
    b.provision(&on_b).await?;

    // The partner's identity: router-b's configured system id and its actor key.
    // The commit reply does not wait for nos-lacpd, so poll for the aggregate (#1753).
    let key = crate::poll::until(
        30,
        &format!("actor_key for {LACP_AGGREGATE} in show lacp"),
        || async {
            let body = b
                .rest_expect(reqwest::Method::GET, "/v1/lacp", None, 200)
                .await?;
            let summary: serde_json::Value = serde_json::from_str(&body)?;
            Ok(summary
                .as_array()
                .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
                .and_then(|s| s["actor_key"].as_u64()))
        },
    )
    .await?;
    let want = format!(
        "01:02:00:00:00:0b:01:{:02x}:{:02x}:00",
        key >> 8,
        key & 0xff
    );
    log(format!("router-a derives {want} from router-b"));
    a.events
        .next(cur, "EsiDerived", 60, |e| {
            matches!(&e.kind, nos_proto::EventKind::EsiDerived { aggregate, esi }
                if aggregate == LACP_AGGREGATE && *esi == want)
        })
        .await?;
    let bond = super::bgp::bond_name(a, LACP_AGGREGATE).await?;
    log("nos-fdbd attaches the bond to the domain with the derived ESI: DF wait, then election");
    a.wait_pat(
        cur,
        pat(
            "df-wait-started",
            &[
                kv("domain", EVPN_DOMAIN),
                kv("esi", &want.clone()),
                kv("port", &bond.clone()),
            ],
        ),
        60,
    )
    .await?;
    a.wait_ms(
        cur,
        "df-elected",
        &[
            ("domain".to_string(), EVPN_DOMAIN.to_string()),
            ("esi".to_string(), want.clone()),
            ("port".to_string(), bond.clone()),
            ("role".to_string(), "df".to_string()),
        ],
        90,
    )
    .await?;
    let show = async |r: &Router| -> anyhow::Result<serde_json::Value> {
        let body = r
            .rest_expect(
                reqwest::Method::GET,
                &format!("/v1/port-aggregates/{LACP_AGGREGATE}"),
                None,
                200,
            )
            .await?;
        Ok(serde_json::from_str(&body)?)
    };
    // The view follows the event: state first, no one-shot read (#2035).
    let path = format!("/v1/port-aggregates/{LACP_AGGREGATE}");
    a.wait_state(&path, 30, |v| v["derived_esi"] == want.as_str())
        .await?;
    // Only the esi-auto end derives one.
    let other = show(b).await?;
    if !other["derived_esi"].is_null() {
        bail!("router-b has no esi-auto but shows a derived_esi: {other}");
    }

    log("the partner goes: the ESI is held, then withdrawn after the 30s hold-down");
    let mut gone = lacp_flags(&["--lacp-rate", "fast"]);
    gone.extend(strings(&both));
    gone.push("--delete-port-aggregate".into());
    let cur = a.events.cursor();
    b.provision(&gone).await?;
    a.events
        .next(cur, "EsiWithdrawn", 90, |e| {
            matches!(&e.kind, nos_proto::EventKind::EsiWithdrawn { aggregate }
                if aggregate == LACP_AGGREGATE)
        })
        .await?;
    // The view can lag the event: wait on the state, not one read.
    // (a failure bound: the status reaches the view within one of nos-interfaced's ticks)
    a.wait_state(&path, 100, |v| v["derived_esi"].is_null())
        .await?;
    log("fdbd returns the aggregate to waiting and drops the segment");
    // nos-fdbd learns the withdrawal on its 60 s tick (no event reaches it, #1768): the
    // bound covers one tick plus the resync; it is a failure bound, not a timer check.
    a.wait_ms(cur, "esi-auto-waiting-for-lacp-partner", &[], 100)
        .await?;
    let table = a
        .rest_expect(Method::GET, &format!("/v1/fdb/{EVPN_DOMAIN}"), None, 200)
        .await?;
    if table.contains(&want) {
        bail!("show fdb still lists the withdrawn segment {want}: {table}");
    }

    let mut off = lacp_flags(&[]);
    off.extend(strings(&both));
    off.push("--delete-port-aggregate".into());
    a.provision(&off).await?;
    w.unlink_veths().await;
    Ok(())
}

pub(super) fn lacp_flags(extra: &[&str]) -> Vec<String> {
    let mut f = strings(&[
        "--port-aggregate",
        LACP_AGGREGATE,
        "--port-aggregate-mode",
        "lacp",
    ]);
    f.extend(strings(extra));
    f
}

pub async fn lacp(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    // The kernel bond is named from nos-interfaced's registry id (bond<id>),
    // which depends on which aggregates earlier phases created — so match any
    // bond name, with baselines taken before provisioning.
    let enslave_base = [a.events.cursor(), b.events.cursor()];
    let release_base = a.events.cursor();

    w.link_veths().await?;
    let both = [
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--enslave-interface-into-port-aggregate",
        "eth2",
    ];
    // A configured Actor System ID per router (`lacp-system-id`), proven on
    // the wire below by each side seeing the other's as its partner.
    let mut on = lacp_flags(&["--lacp-rate", "fast"]);
    on.extend(strings(&both));
    let mut on_a = on.clone();
    on_a.extend(strings(&["--lacp-system-id", LACP_SYSTEM_ID_A]));
    on_a.extend(strings(&[
        "--lacp-system-priority",
        &LACP_SYSTEM_PRIORITY_A.to_string(),
        "--lacp-port-priority",
        &LACP_PORT_PRIORITY_A.to_string(),
    ]));
    let mut on_b = on;
    on_b.extend(strings(&["--lacp-system-id", LACP_SYSTEM_ID_B]));
    on_b.extend(strings(&[
        "--lacp-system-priority",
        &LACP_SYSTEM_PRIORITY_B.to_string(),
        "--lacp-port-priority",
        &LACP_PORT_PRIORITY_B.to_string(),
    ]));
    a.provision(&on_a).await?;
    b.provision(&on_b).await?;

    log("waiting for real lacpdu negotiation to reach Distributing on both routers/both links");
    // State (#1765): the aggregate's two members, each Distributing.
    for r in [a, b] {
        wait_lacp_ports_n(r, 2, "eth1 and eth2 Distributing", |p| {
            p["mux_state"] == "Distributing"
        })
        .await?;
    }

    log("actor port numbers are allocated 1..n (not the ifindex), and the partner sees them");
    for r in [a, b] {
        for (iface, want) in [("eth1", 1), ("eth2", 2)] {
            let p = lacp_port(r, iface).await?;
            if p["actor_port_number"] != want {
                bail!("{}: {iface} actor_port_number is not {want}: {p}", r.name());
            }
            if p["partner_port_number"] != want {
                bail!(
                    "{}: {iface} partner_port_number is not {want}: {p}",
                    r.name()
                );
            }
        }
    }

    log("the configured lacp-system-id is the actor id, and the partner sees it");
    let body = a
        .rest_expect(reqwest::Method::GET, "/v1/lacp", None, 200)
        .await?;
    let summary: serde_json::Value = serde_json::from_str(&body)?;
    let agg = summary
        .as_array()
        .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
        .with_context(|| format!("no {LACP_AGGREGATE} in show lacp: {body}"))?;
    let id = |mac: [u8; 6]| serde_json::json!(mac);
    if agg["actor_system_id"] != id([2, 0, 0, 0, 0x0a, 1]) {
        bail!("router-a's actor system id is not the configured one: {body}");
    }
    if !agg["ports"].as_array().is_some_and(|p| {
        p.iter()
            .all(|p| p["partner_system_id"] == id([2, 0, 0, 0, 0x0b, 1]))
    }) {
        bail!("router-a's partners are not router-b's configured system id: {body}");
    }

    log("configured system/port priorities are advertised, and each side sees the other's");
    for (r, sys, port, p_sys, p_port) in [
        (
            a,
            LACP_SYSTEM_PRIORITY_A,
            LACP_PORT_PRIORITY_A,
            LACP_SYSTEM_PRIORITY_B,
            LACP_PORT_PRIORITY_B,
        ),
        (
            b,
            LACP_SYSTEM_PRIORITY_B,
            LACP_PORT_PRIORITY_B,
            LACP_SYSTEM_PRIORITY_A,
            LACP_PORT_PRIORITY_A,
        ),
    ] {
        let body = r
            .rest_expect(reqwest::Method::GET, "/v1/lacp", None, 200)
            .await?;
        let summary: serde_json::Value = serde_json::from_str(&body)?;
        let agg = summary
            .as_array()
            .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
            .with_context(|| format!("no {LACP_AGGREGATE} in show lacp: {body}"))?;
        if agg["actor_system_priority"] != sys
            || !agg["ports"].as_array().is_some_and(|ports| {
                ports.iter().all(|p| {
                    p["actor_port_priority"] == port
                        && p["partner_system_priority"] == p_sys
                        && p["partner_port_priority"] == p_port
                })
            })
        {
            bail!("lacp priorities are not the configured ones (want sys {sys} port {port}, partner {p_sys}/{p_port}): {body}");
        }
    }

    log("waiting for both routers to actually enslave eth1/eth2 into the real kernel bond");
    for (r, base) in [a, b].into_iter().zip(enslave_base) {
        for iface in ["eth1", "eth2"] {
            r.wait_pat(
                base,
                pat(
                    "enslaved-interface-to-bond",
                    &[kv("interface", iface), kv("bond", "~bond")],
                ),
                60,
            )
            .await?;
        }
    }

    // 802.1AX §6.5 Marker responder: a real Marker PDU injected on router-b's
    // eth1 (source = its own MAC, so only router-a answers) must come back as
    // a byte-correct Marker Response, and router-a logs it.
    log("router-a answers a real injected Marker PDU on eth1");
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    let marker_base = a.events.cursor();
    // #1522: counters are silent (no log line), read through the REST view.
    for r in [a, b] {
        for f in ["lacpdus_rx", "lacpdus_tx"] {
            anyhow::ensure!(
                lacp_counter(r, f).await? > 0,
                "{}: eth1 {f} is 0 after Distributing",
                r.name()
            );
        }
    }
    let marker_rx = lacp_counter(a, "marker_pdus_rx").await?;
    let marker_tx = lacp_counter(a, "marker_responses_tx").await?;
    w.dock
        .in_netns(
            PYTHON_HELPER_IMAGE,
            "router-b",
            &["python3", "-c", include_str!("marker.py")],
        )
        .await?;
    a.wait_pat(
        marker_base,
        pat(
            "lacp-marker-answered",
            &[
                kv("interface", "eth1"),
                kv("requester_port", "7"),
                kv("transaction_id", "1313821529"),
            ],
        ),
        15,
    )
    .await?;
    lacp_counter_reaches(a, "marker_pdus_rx", marker_rx + 1).await?;
    lacp_counter_reaches(a, "marker_responses_tx", marker_tx + 1).await?;

    // #688: a version-2 LACPDU (longer than 110 bytes, extra TLVs) must reach
    // the Receive machine, a version-3 one is read as v1 (#1840), and only a
    // version-0 one is dropped and counted.
    log("router-a accepts injected v2 and v3 LACPDUs and counts a v0 one on eth1");
    let v2_seen = crate::events::RouteQ::keys(
        "lacp-lacpdu-received",
        [
            "lacp lacpdu received interface=eth1".to_string(),
            "partner_system=[2, 0, 0, 0, 10, 2]".to_string(),
        ],
    );
    let v2_base = a.count_route(&v2_seen);
    let v3_base = a.count_route(&crate::events::RouteQ::keys(
        "lacp-lacpdu-received",
        [
            "lacp lacpdu received interface=eth1".to_string(),
            "partner_system=[2, 0, 0, 0, 10, 3]".to_string(),
        ],
    ));
    let illegal_before = lacp_counter(a, "illegal_pdus").await?;
    let resp_rx_before = lacp_counter(a, "marker_responses_rx").await?;
    let unsupported_before = lacp_port(a, "eth1").await?["unsupported_version_pdus"]
        .as_u64()
        .context("unsupported_version_pdus missing from GET /v1/lacp")?;
    let injected_at = a.events.cursor();
    w.dock
        .in_netns(
            PYTHON_HELPER_IMAGE,
            "router-b",
            &["python3", "-c", include_str!("lacpdu.py")],
        )
        .await?;
    a.wait_n_route(&v2_seen, v2_base, 15).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "lacp-lacpdu-received",
            [
                "lacp lacpdu received interface=eth1".to_string(),
                "partner_system=[2, 0, 0, 0, 10, 3]".to_string(),
            ],
        ),
        v3_base,
        15,
    )
    .await?;
    let unsupported_after = lacp_port(a, "eth1").await?["unsupported_version_pdus"]
        .as_u64()
        .context("unsupported_version_pdus missing from GET /v1/lacp")?;
    anyhow::ensure!(
        unsupported_after == unsupported_before + 1,
        "v0 LACPDU should add exactly one: {unsupported_before} -> {unsupported_after}"
    );
    // The same script injected one short frame and one Marker Response; the
    // Marker Response must not count as illegal.
    lacp_counter_reaches(a, "illegal_pdus", illegal_before + 1).await?;
    lacp_counter_reaches(a, "marker_responses_rx", resp_rx_before + 1).await?;
    anyhow::ensure!(
        a.count_route(&crate::events::RouteQ::keys(
            "lacp-lacpdu-received",
            [
                "lacp lacpdu received interface=eth1".to_string(),
                "partner_system=[2, 0, 0, 0, 10, 0]".to_string()
            ]
        )) == 0,
        "the v0 LACPDU must not reach the Receive machine"
    );

    // #658: a LACPDU carrying router-a's own system id (a looped link) is
    // dropped with a warning and never becomes a partner.
    log("router-a ignores an injected LACPDU carrying its own system id");
    // The injector sends from router-b's eth1: it must be settled too, or the
    // send fails ENETDOWN while the bond re-enslavement still cycles the link
    // (#1332, run 4). The script also retries ENETDOWN.
    // The injected foreign system id above took eth1 out of the active set and back: `nos-lacpd`
    // pushes the smaller set after its micro-BFD grace (a stale one, eth1 is Distributing again
    // by then) and the bigger one after the push coalescing, so the bond releases eth1 and
    // enslaves it again, later than the state shows it settled. That re-enslavement is the
    // marker that nothing of it is still on its way (#2051).
    a.wait_pat(
        injected_at,
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", "eth1"), kv("bond", "~bond")],
        ),
        60,
    )
    .await?;
    lacp_settled(a).await?;
    lacp_settled(b).await?;
    let loop_pattern = pat(
        "lacp-loopback-detected-ignoring-own-lacpdus",
        &[kv("interface", "eth1")],
    );
    let loop_base = a.events.cursor();
    let released_base = a.events.cursor();
    w.dock
        .in_netns(
            PYTHON_HELPER_IMAGE,
            "router-b",
            &["python3", "-c", include_str!("lacp_loop.py")],
        )
        .await?;
    a.wait_pat(loop_base, &loop_pattern, 15).await?;
    // No partner recorded from the injected id: eth1 still shows router-b's
    // configured system id and keeps Distributing (and so its enslavement).
    let eth1 = lacp_port(a, "eth1").await?;
    if eth1["partner_system_id"] != serde_json::json!([2, 0, 0, 0, 0x0b, 1])
        || eth1["mux_state"] != "Distributing"
    {
        let dump = a.lacp_dump(a.log_mark().saturating_sub(20_000)).await;
        bail!("the looped LACPDU disturbed eth1: {eth1}{dump}");
    }
    a.assert_no_ms(
        released_base,
        "removed-interface-from-master-enslavement",
        &[("interface".to_string(), "eth1".to_string())],
    )?;

    // Withdraw eth2 from router-b's aggregate (its veth stays up): router-a's
    // nos-lacpd must detect the silence via its real Receive Machine timeout
    // and nos-interfaced must release eth2 — proving the enslavement is
    // dynamic. Both sides run `lacp-rate fast`, so the 30s budget is far under
    // the 90s Long timer, which proves the fast rate is really in effect. The
    // Expired baseline is taken here since a port also passes through Expired
    // while first starting up.
    let rx_state = |st: &str| {
        pat(
            "lacp-receive-state",
            &[kv("interface", "eth2"), kv("receive_state", st)],
        )
    };
    let churn_state = |st: &str| {
        pat(
            "lacp-churn-state",
            &[
                kv("side", "partner"),
                kv("interface", "eth2"),
                kv("churn", st),
            ],
        )
    };
    let withdraw_cur = a.events.cursor();
    let mut withdraw = lacp_flags(&["--lacp-rate", "fast"]);
    withdraw.extend(strings(&[
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--clear-port-aggregate-member",
        "eth2",
    ]));
    b.provision(&withdraw).await?;
    let detached = pat(
        "lacp-mux-state",
        &[kv("interface", "eth2"), kv("mux_state", "Detached")],
    );
    a.wait_pat(withdraw_cur, rx_state("Expired"), 30).await?;
    // #687: Expired keeps the partner and the selection (the short timeout
    // gives it 3s before Defaulted), so the Mux must not fall to Detached yet:
    // no Detached between Expired and the Defaulted that follows it.
    log("Expired does not detach the member (partner kept, still selected)");
    let defaulted = rx_state("Defaulted");
    a.events
        .none_before(
            withdraw_cur,
            "eth2 Defaulted",
            30,
            is(&detached),
            is(&defaulted),
        )
        .await?;
    a.wait_pat(
        release_base,
        pat(
            "removed-interface-from-master-enslavement",
            &[kv("interface", "eth2")],
        ),
        30,
    )
    .await?;

    // 802.1AX churn detection: eth2 stays out of sync past the (shortened)
    // churn-detection time, so it is flagged churned — and, being kept out of
    // the active set, stays out of the bond — while eth1 is untouched.
    log("the silent partner port is flagged as churned in show lacp");
    a.wait_pat(withdraw_cur, churn_state("Churn"), 30).await?;
    let body = a
        .rest_expect(reqwest::Method::GET, "/v1/lacp", None, 200)
        .await?;
    let summary: serde_json::Value = serde_json::from_str(&body)?;
    let port = |name: &str| {
        summary
            .as_array()
            .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
            .and_then(|s| s["ports"].as_array())
            .and_then(|p| p.iter().find(|p| p["interface"] == name))
            .cloned()
    };
    let (eth1, eth2) = (port("eth1"), port("eth2"));
    if eth2.is_none_or(|p| p["partner_churn"] != true)
        || eth1.is_none_or(|p| p["partner_churn"] != false)
    {
        bail!("expected eth2 partner_churn=true and eth1 partner_churn=false: {body}");
    }

    // Recovery: router-b takes eth2 back, the partner syncs again, so the
    // churn flag clears and nos-interfaced enslaves eth2 into the bond anew.
    log("the partner port comes back: churn clears and eth2 rejoins the bond");
    let cleared_base = a.events.cursor();
    let rejoin_base = a.events.cursor();
    let mut restore = lacp_flags(&["--lacp-rate", "fast"]);
    restore.extend(strings(&both));
    b.provision(&restore).await?;
    a.wait_pat(cleared_base, churn_state("NoChurn"), 60).await?;
    a.wait_pat(
        rejoin_base,
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", "eth2"), kv("bond", "~bond")],
        ),
        60,
    )
    .await?;
    let body = a
        .rest_expect(reqwest::Method::GET, "/v1/lacp", None, 200)
        .await?;
    if body.contains("\"partner_churn\":true") {
        bail!("a partner is still flagged churned after recovery: {body}");
    }

    // A changed system priority restarts router-a's members, which
    // renegotiate: router-b ends up seeing the new value from a Current,
    // Distributing partner again.
    log("changing router-a's system priority restarts its members and they renegotiate");
    let mut changed = lacp_flags(&["--lacp-rate", "fast"]);
    changed.extend(strings(&both));
    changed.extend(strings(&[
        "--lacp-system-priority",
        &LACP_SYSTEM_PRIORITY_A_CHANGED.to_string(),
    ]));
    a.provision(&changed).await?;
    b.wait_state("/v1/lacp", 30, |summary| {
        summary
            .as_array()
            .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
            .and_then(|s| s["ports"].as_array())
            .is_some_and(|ports| {
                ports.iter().all(|p| {
                    p["partner_system_priority"] == LACP_SYSTEM_PRIORITY_A_CHANGED
                        && p["mux_state"] == "Distributing"
                })
            })
    })
    .await?;

    lacp_system_id_change(a, b, &both).await?;
    lacp_passive(a, b, &both).await?;
    lacp_fallback(a, b, &both).await?;
    lacp_min_links(w, &both).await?;
    lacp_max_links(w, &both).await?;
    lacp_v2(w, &both).await?;
    lacp_steering(w, &both).await?;
    lacp_recreated_member(w, a).await?;

    let mut off = lacp_flags(&[]);
    off.extend(strings(&both));
    off.push("--delete-port-aggregate".into());
    // router-b's aggregate is deleted inside `lacp_linux_peer`, which then
    // plays a kernel 802.3ad bond on its veth against router-a's v2 config.
    let (del_a, del_b) = (a.events.cursor(), b.events.cursor());
    lacp_linux_peer(w, a, b, &off).await?;
    a.provision(&off).await?;
    let deleted = pat(
        "deleted-port-aggregate-bond",
        &[kv("port_aggregate", LACP_AGGREGATE), kv("bond", "")],
    );
    a.wait_pat(del_a, &deleted, 60).await?;
    b.wait_pat(del_b, &deleted, 60).await?;

    w.unlink_veths().await;
    Ok(())
}

/// #1333: a member netdev deleted and recreated under the same name (new
/// ifindex) must be picked up again: the old `AF_PACKET` socket is bound to
/// the dead ifindex and never sees a frame. An in-container veth pair
/// `lpx0`/`lpx1` on router-a, `lpx0` in a throwaway Lacp aggregate, `lpx1`
/// played by `lacp_partner.py`. `nos-lacpd` is told by `nos-interfaced`
/// (`LinkAdded`), the task exits and `reconcile`'s 10 s tick respawns it.
async fn lacp_recreated_member(w: &World, a: &Router) -> anyhow::Result<()> {
    log("a recreated member netdev is reopened by nos-lacpd");
    let netns = async |script: &str| {
        w.dock
            .in_netns(NETNS_HELPER_IMAGE, "router-a", &["sh", "-c", script])
            .await
    };
    let mkpair =
        "ip link add lpx0 type veth peer name lpx1 && ip link set lpx0 up && ip link set lpx1 up";
    let heard = crate::events::RouteQ::keys(
        "lacp-lacpdu-received",
        ["lacp lacpdu received interface=lpx0".to_string()],
    );
    let partner = async |secs: &str| {
        w.dock
            .in_netns(
                PYTHON_HELPER_IMAGE,
                "router-a",
                &["python3", "-c", include_str!("lacp_partner.py"), secs],
            )
            .await
    };
    netns(mkpair).await?;
    let flags = strings(&[
        "--port-aggregate",
        "lpxagg",
        "--port-aggregate-mode",
        "lacp",
        "--lacp-rate",
        "fast",
        "--enslave-interface-into-port-aggregate",
        "lpx0",
    ]);
    let base = a.count_route(&heard);
    a.provision(&flags).await?;
    let result = async {
        partner("8").await?;
        a.wait_n_route(&heard, base, 20).await?;

        let (heard_base, exit_base) = (a.count_route(&heard), a.events.cursor());
        netns("ip link del lpx0").await?;
        netns(mkpair).await?;
        // The task exits on `nos-interfaced`'s LinkRemoved/LinkAdded within
        // seconds (no 5 s poll, #1431); `reconcile`'s 10 s tick respawns it.
        a.wait_pat(
            exit_base,
            pat(
                "lacp-interface-recreated-link-task-exiting",
                &[kv("interface", "lpx0")],
            ),
            3,
        )
        .await?;
        partner("25").await?;
        a.wait_n_route(&heard, heard_base, 15).await?;
        Ok(())
    }
    .await;
    let mut del = flags;
    del.push("--delete-port-aggregate".into());
    let _ = a.provision(&del).await;
    let _ = netns("ip link del lpx0").await;
    result
}

/// #657: three live `lacp-system-id` changes on router-a against the real
/// Linux peer. Router-b's bond still describes the old id until it hears
/// router-a's first LACPDU, so a stale Partner block can reach router-a; it
/// must never advance a mux (race-dependent whether one arrives at all: the
/// mismatch line is only logged, the unit tests carry the guarantee).
async fn lacp_system_id_change(a: &Router, b: &Router, both: &[&str]) -> anyhow::Result<()> {
    for n in 1..=3u8 {
        let new = format!("02:00:00:00:00:a{n}");
        log(format!("changing router-a's lacp-system-id to {new}"));
        let advanced = crate::events::RouteQ::keys(
            "lacp-lacpdu-received",
            ["re:mux_state=(Collecting|Distributing).*partner_view_matches=false".to_string()],
        );
        let base = a.count_route(&advanced);
        let matched_base = ["eth1", "eth2"].map(|i| {
            a.count_route(&crate::events::RouteQ::keys(
                "lacp-lacpdu-received",
                [
                    format!("lacp lacpdu received interface={i}"),
                    "partner_view_matches=true".to_string(),
                ],
            ))
        });
        let mismatch = pat("lacp-partner-view-mismatch", &[]);
        let mismatch_base = a.events.cursor();
        let mut flags = lacp_flags(&["--lacp-rate", "fast"]);
        flags.extend(strings(both));
        flags.extend(strings(&["--lacp-system-id", &new]));
        a.provision(&flags).await?;
        let id = serde_json::json!([2, 0, 0, 0, 0, 0xa0 + n]);
        let sees_a = |p: &serde_json::Value| {
            p["partner_system_id"] == id && p["mux_state"] == "Distributing"
        };
        wait_lacp_ports(b, "router-b sees router-a's new system id", sees_a).await?;
        wait_lacp_ports(a, "router-a Distributing", |p| {
            p["mux_state"] == "Distributing"
        })
        .await?;
        for (iface, base) in ["eth1", "eth2"].into_iter().zip(matched_base) {
            a.wait_n_route(
                &crate::events::RouteQ::keys(
                    "lacp-lacpdu-received",
                    [
                        format!("lacp lacpdu received interface={iface}"),
                        "partner_view_matches=true".to_string(),
                    ],
                ),
                base,
                30,
            )
            .await?;
        }
        // The next LACPDU of each port (waited for above) is the marker: no stale view
        // advanced a mux before it.
        a.assert_count_route(&advanced, base)?;
        if a.count_pat(mismatch_base, &mismatch) > 0 {
            log("a stale partner view was seen and ignored");
        }
    }
    Ok(())
}

/// #1575: router-b withdraws both members; with fallback off nothing happens,
/// with `lacp-fallback` on router-a eth1 carries traffic alone after the
/// timeout, and router-b coming back ends it with `reason="partner"`. The
/// bond is briefly empty between the end and `Distributing` (accepted).
async fn lacp_fallback(a: &Router, b: &Router, both: &[&str]) -> anyhow::Result<()> {
    log("lacp fallback: off by default, active after the timeout, ended by a partner");
    let active = pat(
        "lacp-fallback-active",
        &[kv("interface", "~eth"), kv("timeout", "5")],
    );
    let active_cur = a.events.cursor();
    let mut withdraw = lacp_flags(&["--lacp-rate", "fast"]);
    withdraw.extend(strings(&[
        "--clear-port-aggregate-member",
        "eth1",
        "--clear-port-aggregate-member",
        "eth2",
    ]));
    b.provision(&withdraw).await?;
    wait_lacp_ports(a, "no port Distributing", |p| {
        p["mux_state"] != "Distributing"
    })
    .await?;
    // Defaulted is 3 s after the last LACPDU at the fast rate.
    quiet_over_lacpdus(a, active_cur, 20, 90, &pat("lacp-fallback-active", &[]), 0).await?;

    let single = pat(
        "lacp-members-reconciled",
        &[kv("aggregate", LACP_AGGREGATE), kv("members", "1")],
    );
    let mut on = lacp_flags(&[
        "--lacp-rate",
        "fast",
        "--lacp-fallback",
        "--lacp-fallback-timeout",
        "5",
    ]);
    on.extend(strings(both));
    a.provision(&on).await?;
    a.wait_pat(active_cur, &active, 40).await?;
    a.wait_pat(active_cur, &single, 15).await?;
    // Which of the two carries it can move (enslaving flaps the link and
    // restarts the dwell), so the check is one read of both ports, polled:
    // exactly one Active and one Armed.
    a.wait_state("/v1/lacp", 40, |sum| {
        let fb = |want: &str| {
            sum.as_array()
                .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
                .and_then(|s| s["ports"].as_array())
                .map(|p| p.iter().filter(|p| p["fallback"] == want).count())
        };
        fb("Active") == Some(1) && fb("Armed") == Some(1)
    })
    .await
    .context("expected one Active and one Armed port")?;

    let ended = pat(
        "lacp-fallback-ended",
        &[kv("interface", "~eth"), kv("reason", "\"partner\"")],
    );
    let ended_base = a.events.cursor();
    let mut restore = lacp_flags(&["--lacp-rate", "fast"]);
    restore.extend(strings(both));
    b.provision(&restore).await?;
    a.wait_pat(ended_base, &ended, 60).await?;
    wait_lacp_ports(a, "all ports Distributing", |p| {
        p["mux_state"] == "Distributing"
    })
    .await?;

    let mut off = lacp_flags(&["--lacp-rate", "fast", "--no-lacp-fallback"]);
    off.extend(strings(both));
    a.provision(&off).await?;
    lacp_settled(a).await?;
    lacp_settled(b).await
}

/// Polls `GET /v1/lacp` on `r` until every port of the aggregate satisfies
/// `want` (and there is at least one), up to 40s.
async fn wait_lacp_ports(
    r: &Router,
    what: &str,
    want: impl Fn(&serde_json::Value) -> bool,
) -> anyhow::Result<()> {
    wait_lacp_ports_n(r, 0, what, want).await
}

/// No more than `allowed` milestones `name` while `r`'s LACP ports send `n` more LACPDUs
/// (the daemon's own clock: one per port per fast period, #2035). `secs` bounds the wait.
async fn quiet_over_lacpdus(
    r: &Router,
    from: crate::events::Cursor,
    n: u64,
    secs: u64,
    bad: &crate::events::Pat,
    allowed: usize,
) -> anyhow::Result<()> {
    let tx = |v: &serde_json::Value| -> u64 {
        v.as_array()
            .and_then(|a| a.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
            .and_then(|s| s["ports"].as_array())
            .map_or(0, |ports| {
                ports.iter().filter_map(|p| p["lacpdus_tx"].as_u64()).sum()
            })
    };
    let base = tx(&r.wait_state("/v1/lacp", 10, |_| true).await?);
    crate::poll::until(secs, &format!("{}: {n} LACPDUs sent", r.name()), || async {
        let now = tx(&r.wait_state("/v1/lacp", 10, |_| true).await?);
        Ok((now >= base + n).then_some(()))
    })
    .await?;
    let seen = r.events.count_since(from, is(bad));
    let name = &bad.0;
    anyhow::ensure!(
        seen <= allowed,
        "{}: {seen} {name} events over {n} LACPDUs (allowed {allowed}):\n{}",
        r.name(),
        r.events
            .trace(from, &["lacp-members", "lacp-min", "enslaved"])
    );
    Ok(())
}

/// `wait_lacp_ports` with exactly `n` ports (0: any number but none).
pub(super) async fn wait_lacp_ports_n(
    r: &Router,
    n: usize,
    what: &str,
    want: impl Fn(&serde_json::Value) -> bool,
) -> anyhow::Result<()> {
    let held = r
        .wait_state("/v1/lacp", 40, |summary| {
            summary
                .as_array()
                .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
                .and_then(|s| s["ports"].as_array())
                .is_some_and(|ports| {
                    !ports.is_empty() && (n == 0 || ports.len() == n) && ports.iter().all(&want)
                })
        })
        .await;
    if let Err(e) = held {
        let dump = r.lacp_dump(r.log_mark().saturating_sub(40_000)).await;
        bail!("{}: {what} never held: {e:#}{dump}", r.name())
    }
    Ok(())
}

/// State barrier (#1337): every port Distributing, in sync with its partner
/// and not churned. Replaces counting log lines until they stop.
async fn lacp_settled(r: &Router) -> anyhow::Result<()> {
    let settled = |p: &serde_json::Value| {
        p["mux_state"] == "Distributing"
            && p["synchronized"] == true
            && p["actor_churn"] == false
            && p["partner_churn"] == false
            && p["individual"] == false
    };
    wait_lacp_ports(r, "all ports Distributing, in sync, no churn", settled).await?;
    Ok(())
}

/// One member port of `LACP_AGGREGATE` in `r`'s `GET /v1/lacp`.
/// One of eth1's silent counters from `GET /v1/lacp` (#1522).
async fn lacp_counter(r: &Router, field: &str) -> anyhow::Result<u64> {
    lacp_port(r, "eth1").await?[field]
        .as_u64()
        .with_context(|| format!("{field} missing from GET /v1/lacp"))
}

/// Waits (15s) until eth1's `field` is exactly `want`: the peer never sends
/// these frame classes, so it must not overshoot.
async fn lacp_counter_reaches(r: &Router, field: &str, want: u64) -> anyhow::Result<()> {
    crate::poll::until(
        15,
        &format!("{}: eth1 {field} is {want}", r.name()),
        || async { Ok((lacp_counter(r, field).await? == want).then_some(())) },
    )
    .await
}

pub(super) async fn lacp_port(r: &Router, name: &str) -> anyhow::Result<serde_json::Value> {
    let body = r
        .rest_expect(reqwest::Method::GET, "/v1/lacp", None, 200)
        .await?;
    let summary: serde_json::Value = serde_json::from_str(&body)?;
    summary
        .as_array()
        .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
        .and_then(|s| s["ports"].as_array())
        .and_then(|p| p.iter().find(|p| p["interface"] == name))
        .cloned()
        .with_context(|| format!("no port {name} in show lacp: {body}"))
}

/// `min-links`: with 2 and one member silent the bond is emptied (the other
/// port keeps negotiating), and refills when it returns; then a scripted
/// partner that clears Actor_State.Aggregation makes eth2 an Individual port,
/// which is never selected. (No kernel bond can play that partner: bonding
/// always sets Aggregation, even on an unknown-duplex slave.)
async fn lacp_min_links(w: &World, both: &[&str]) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let min_links = |n: &str| {
        let mut f = lacp_flags(&["--lacp-rate", "fast", "--min-links", n]);
        f.extend(strings(both));
        f
    };
    // The previous step ends as soon as REST shows Distributing, but the push
    // that follows is coalesced (PUSH_COALESCE, 1s): a late push of the full
    // set is no min-links effect, only an emptied bond is.
    lacp_settled(b).await?;
    lacp_settled(a).await?;
    // REST shows Distributing while the daemon may still hold a push back (the coalescing
    // window, 1 s) or a link just cycled by an enslavement: hold until 3 LACPDUs of its own
    // clock (3 s, over the window) pass with no push and no emptied bond.
    let pushing = |e: &nos_proto::TelemetryEvent| {
        ["lacp-members-reconciled", "lacp-min-links-emptied"]
            .iter()
            .any(|n| crate::events::milestone_matches(e, n, &[]))
    };
    loop {
        let from = a.events.cursor();
        quiet_over_lacpdus(
            a,
            from,
            3,
            60,
            &pat("lacp-members-reconciled", &[]),
            usize::MAX,
        )
        .await?;
        if a.events.count_since(from, pushing) == 0 {
            break;
        }
    }
    log("min-links 2 with both members Distributing changes nothing");
    let cur = a.events.cursor();
    a.provision(&min_links("2")).await?;
    // Over 5 LACPDUs of the daemon's own clock (the selection loop reacts within 1 s).
    quiet_over_lacpdus(a, cur, 5, 60, &pat("lacp-min-links-emptied", &[]), 0).await?;

    log("router-b withdraws eth2: below min-links the bond is emptied, eth1 keeps negotiating");
    let emptied = pat("lacp-min-links-emptied", &[kv("aggregate", LACP_AGGREGATE)]);
    let emptied_base = a.events.cursor();
    let release_base = a.events.cursor();
    let enslave_base = a.events.cursor();
    let mut withdraw = lacp_flags(&["--lacp-rate", "fast"]);
    withdraw.extend(strings(&[
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--clear-port-aggregate-member",
        "eth2",
    ]));
    b.provision(&withdraw).await?;
    a.wait_pat(emptied_base, &emptied, 30).await?;
    a.wait_pat(
        release_base,
        pat(
            "removed-interface-from-master-enslavement",
            &[kv("interface", "eth1")],
        ),
        30,
    )
    .await?;
    let eth1 = lacp_port(a, "eth1").await?;
    if eth1["mux_state"] != "Distributing" || eth1["selected"] != true {
        bail!("eth1 stopped negotiating when min-links emptied the bond: {eth1}");
    }

    log("a partner that clears Aggregation makes eth2 an Individual port: never selected");
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    log("the same LACPDUs behind an 802.1Q tag are ignored (#690)");
    w.dock
        .in_netns(
            PYTHON_HELPER_IMAGE,
            "router-b",
            &["python3", "-c", include_str!("individual.py"), "tagged"],
        )
        .await?;
    let eth2 = lacp_port(a, "eth2").await?;
    if eth2["individual"] != false
        || eth2["partner_system_id"] == serde_json::json!([2, 0, 0, 0, 12, 1])
    {
        bail!("a tagged LACPDU reached nos-lacpd on eth2 (#690): {eth2}");
    }
    let inject = w.dock.in_netns(
        PYTHON_HELPER_IMAGE,
        "router-b",
        &["python3", "-c", include_str!("individual.py")],
    );
    let check = async {
        let eth2 = crate::poll::until(10, "eth2 individual=true", || async {
            let p = lacp_port(a, "eth2").await?;
            Ok((p["individual"] == true).then_some(p))
        })
        .await?;
        let eth1 = lacp_port(a, "eth1").await?;
        if eth2["receive_state"] != "Current"
            || eth2["selected"] != false
            || eth2["mux_state"] == "Distributing"
            || eth1["selected"] != true
        {
            bail!("individual eth2 was selected or cost eth1 its selection: {eth2} {eth1}");
        }
        anyhow::Ok(())
    };
    let (injected, checked) = tokio::join!(inject, check);
    injected?;
    checked?;

    log("router-b restores eth2: the bond refills");
    let mut restore = lacp_flags(&["--lacp-rate", "fast"]);
    restore.extend(strings(both));
    b.provision(&restore).await?;
    a.wait_pat(
        enslave_base,
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", "eth1"), kv("bond", "~bond")],
        ),
        60,
    )
    .await?;
    wait_lacp_ports(a, "both ports Distributing again", |p| {
        p["mux_state"] == "Distributing" && p["individual"] == false
    })
    .await?;

    a.provision(&min_links("1")).await
}

/// `max-links` (#1548): a third member on router-a with `max-links 2` is the
/// one standby port (stable selection: the established pair keeps its slots),
/// a failed selected member is replaced by it, and the returning one does not
/// pre-empt; raising the cap promotes it. Only router-a caps.
async fn lacp_max_links(w: &World, both: &[&str]) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.ensure_veth("eth3").await?;
    let flags = |extra: &[&str], members: &[&str]| {
        let mut f = lacp_flags(&["--lacp-rate", "fast"]);
        f.extend(strings(extra));
        f.extend(strings(members));
        f
    };
    let three: Vec<&str> = both
        .iter()
        .copied()
        .chain(["--enslave-interface-into-port-aggregate", "eth3"])
        .collect();
    let standby = pat("lacp-standby", &[kv("aggregate", ""), kv("interface", "")]);
    let enslaved = |i: &str| {
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", i), kv("bond", "~bond")],
        )
    };
    lacp_settled(b).await?;
    lacp_settled(a).await?;

    log("max-links 2 with a third member: exactly one standby, the pair keeps its slots");
    let standby_base = a.events.cursor();
    let standby_cur = a.events.cursor();
    let eth3_base = a.events.cursor();
    a.provision(&flags(&["--max-links", "2"], &three)).await?;
    b.provision(&flags(&[], &three)).await?;
    a.wait_pat(standby_base, &standby, 60).await?;
    wait_lacp_ports_named(a, "eth3", "eth3 standby, not selected", |p| {
        p["standby"] == true && p["selected"] == false
    })
    .await?;
    quiet_over_lacpdus(a, standby_cur, 8, 60, &pat("lacp-standby", &[]), 1).await?;
    for i in ["eth1", "eth2"] {
        wait_lacp_ports_named(a, i, "selected, not standby", |p| {
            p["selected"] == true && p["standby"] == false && p["mux_state"] == "Distributing"
        })
        .await?;
    }
    if lacp_aggregate(a).await?["max_links"] != 2 {
        bail!("GET /v1/lacp does not show max_links 2");
    }
    a.assert_no_pat(eth3_base, enslaved("eth3"))?;

    log("router-b withdraws eth1: the standby eth3 is promoted and enslaved");
    let promoted_base = a.events.cursor();
    let keep = [
        "--enslave-interface-into-port-aggregate",
        "eth2",
        "--enslave-interface-into-port-aggregate",
        "eth3",
    ];
    let no_eth1 = flags(&["--clear-port-aggregate-member", "eth1"], &keep);
    b.provision(&no_eth1).await?;
    a.wait_ms(
        promoted_base,
        "lacp-standby-promoted",
        &[
            ("aggregate".to_string(), String::new()),
            ("interface".to_string(), String::new()),
        ],
        60,
    )
    .await?;
    a.wait_pat(eth3_base, &enslaved("eth3"), 60).await?;

    log("eth1 returns: it stays standby, no pre-emption");
    let standby_base = a.events.cursor();
    let promoted_cur = a.events.cursor();
    b.provision(&flags(&[], &three)).await?;
    a.wait_ms(
        standby_base,
        "lacp-standby",
        &[
            ("aggregate".to_string(), String::new()),
            ("interface".to_string(), String::new()),
        ],
        60,
    )
    .await?;
    quiet_over_lacpdus(
        a,
        promoted_cur,
        15,
        90,
        &pat("lacp-standby-promoted", &[]),
        0,
    )
    .await?;
    wait_lacp_ports_named(a, "eth1", "eth1 standby", |p| p["standby"] == true).await?;

    log("max-links 3: the standby port is promoted, all three Distributing");
    a.provision(&flags(&["--max-links", "3"], &three)).await?;
    wait_lacp_ports(a, "all three Distributing", |p| {
        p["mux_state"] == "Distributing" && p["standby"] == false
    })
    .await?;

    log("eth3 leaves both aggregates");
    for r in [a, b] {
        r.provision(&flags(&["--clear-port-aggregate-member", "eth3"], both))
            .await?;
    }
    lacp_settled(a).await?;
    let _ = w
        .dock
        .ip(
            NETNS_HELPER_IMAGE,
            Some("router-a"),
            false,
            &["link", "del", "eth3"],
        )
        .await;
    Ok(())
}

/// `show lacp` of `LACP_AGGREGATE` on `r`.
async fn lacp_aggregate(r: &Router) -> anyhow::Result<serde_json::Value> {
    let body = r
        .rest_expect(reqwest::Method::GET, "/v1/lacp", None, 200)
        .await?;
    let summary: serde_json::Value = serde_json::from_str(&body)?;
    summary
        .as_array()
        .and_then(|v| v.iter().find(|s| s["aggregate"] == LACP_AGGREGATE))
        .cloned()
        .with_context(|| format!("no {LACP_AGGREGATE} in show lacp: {body}"))
}

/// Polls the aggregate summary on `r` until `want` holds (40s).
async fn wait_lacp_aggregate(
    r: &Router,
    what: &str,
    want: impl Fn(&serde_json::Value) -> bool,
) -> anyhow::Result<()> {
    crate::poll::until(40, &format!("{}: {what}", r.name()), || async {
        let v = lacp_aggregate(r).await?;
        Ok(want(&v).then_some(()))
    })
    .await
}

/// #894 (LACP v2, 802.1AX-2020 6.6): `lacp-version 2` is an explicit opt-in
/// (the default is 1, so a v1-only partner never sees a v2 PDU). Two NOS
/// routers agree on a map (flap invariance of the digest is unit-tested: interfaced re-ups a downed veth and a recreated veth leaves the link task on a stale socket); a
/// swapped `lacp-link-number` is reconciled by Link_Number adoption;
/// `unspecified` advertises only the algorithm; a v1 partner makes a v2 router
/// downgrade; and a different map digest is a mismatch. Conversations are
/// steered whenever a map exists, the collection filter needs agreement.
async fn lacp_v2(w: &World, both: &[&str]) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let flags = |version: &str, algorithm: &str, map: Option<&str>| {
        let mut f = lacp_flags(&[
            "--lacp-rate",
            "fast",
            "--lacp-version",
            version,
            "--lacp-port-algorithm",
            algorithm,
            "--lacp-link-number",
            "1",
        ]);
        f.extend(strings(both));
        if let Some(m) = map {
            f.extend(strings(&["--lacp-conversation-map", m]));
        }
        f
    };
    let state = |r: &Router, s: &str, reason: Option<&str>| {
        let mut want = vec![kv("aggregate", LACP_AGGREGATE), kv("state", s)];
        want.extend(reason.map(|x| kv("reason", x)));
        (pat("lacp-agreement", &want), r.events.cursor())
    };
    let agreement_is = |want: &'static str| {
        move |s: &serde_json::Value| {
            s["agreement"] == want
                && s["ports"]
                    .as_array()
                    .is_some_and(|p| p.iter().all(|p| p["mux_state"] == "Distributing"))
        }
    };

    log("lacp-version 2 + c-vlan on both routers: the maps agree and are split 2048/2048");
    let (pa, ba) = state(a, "Agreed", None);
    let (pb, bb) = state(b, "Agreed", None);
    a.provision(&flags("2", "c-vlan", None)).await?;
    b.provision(&flags("2", "c-vlan", None)).await?;
    a.wait_pat(ba, &pa, 90).await?;
    b.wait_pat(bb, &pb, 90).await?;
    for r in [a, b] {
        wait_lacp_aggregate(r, "agreement Agreed", agreement_is("Agreed")).await?;
        let s = lacp_aggregate(r).await?;
        if s["conversations_per_link"] != serde_json::json!([["eth1", 2048], ["eth2", 2048]])
            || s["ports"].as_array().is_none_or(|p| {
                p.iter().any(|p| {
                    p["partner_version"] != 2
                        || p["fallback"] != "Disabled"
                        || p["partner_port_algorithm"] != "CVlan"
                })
            })
        {
            bail!("{}: unexpected v2 summary: {s}", r.name());
        }
    }
    a.wait_ms(
        ba,
        "lacp-conversations-pushed",
        &[
            ("aggregate".to_string(), LACP_AGGREGATE.to_string()),
            ("links".to_string(), "2".to_string()),
        ],
        90,
    )
    .await?;

    log("router-b numbers its members the other way round: still Agreed, one end adopts the other's Link_Numbers");
    let adopted = pat("lacp-link-number-adopted", &[]);
    let (adopted_a, adopted_b) = (a.events.cursor(), b.events.cursor());
    let mut swapped = flags("2", "c-vlan", None);
    swapped.push("--lacp-link-number-descending".into());
    b.provision(&swapped).await?;
    let (adopted_by_a, adopted_by_b) = (
        a.wait_pat(adopted_a, &adopted, 90),
        b.wait_pat(adopted_b, &adopted, 90),
    );
    tokio::select! {
        r = adopted_by_a => r?,
        r = adopted_by_b => r?,
    }
    for r in [a, b] {
        wait_lacp_aggregate(r, "Agreed with split conversations after the swap", |s| {
            agreement_is("Agreed")(s)
                && s["conversations_per_link"]
                    == serde_json::json!([["eth1", 2048], ["eth2", 2048]])
        })
        .await?;
    }

    // The summary shows the wanted set at once; the push trails by up to the 1 s coalescing
    // window and is skipped when the set equals the last push. Wait until the daemon pushed
    // the split, so the next push (the empty set) is owed (#2051).
    crate::poll::until(90, "router-a pushed the 2048/2048 split", || async {
        Ok((a.events.last_field(
            "lacp-conversations-pushed",
            &[("aggregate".to_string(), LACP_AGGREGATE.to_string())],
            "links",
        ) == Some("2".to_string()))
        .then_some(()))
    })
    .await?;

    log(
        "unspecified algorithm: v2 stays on the wire, agreement is not requested, no conversations",
    );
    let (pa, ba) = state(a, "NotRequested", None);
    let push_base = a.events.cursor();
    a.provision(&flags("2", "unspecified", None)).await?;
    b.provision(&flags("2", "unspecified", None)).await?;
    a.wait_pat(ba, &pa, 90).await?;
    a.wait_ms(
        push_base,
        "lacp-conversations-pushed",
        &[
            ("aggregate".to_string(), LACP_AGGREGATE.to_string()),
            ("links".to_string(), "0".to_string()),
        ],
        30,
    )
    .await?;
    wait_lacp_aggregate(a, "v2 partner, no agreement", |s| {
        s["agreement"] == "NotApplicable"
            && s["ports"].as_array().is_some_and(|p| {
                p.iter().all(|p| {
                    p["partner_version"] == 2 && p["partner_port_algorithm"] == "Unspecified"
                })
            })
    })
    .await?;

    log("router-b stays on version 1: router-a downgrades to v1 and the ports still bundle");
    let down = pat(
        "lacp-sent-version-changed",
        &[kv("interface", "eth1"), kv("version", "1")],
    );
    let down_base = a.events.cursor();
    let (pa, ba) = state(a, "PartnerV1", None);
    let steer_base = a.events.cursor();
    a.provision(&flags("2", "c-vlan", None)).await?;
    b.provision(&flags("1", "unspecified", None)).await?;
    a.wait_pat(down_base, &down, 90).await?;
    a.wait_pat(ba, &pa, 90).await?;
    wait_lacp_aggregate(a, "V1Partner and Distributing", agreement_is("V1Partner")).await?;
    // Steering needs no agreement; the collection filter stays off.
    a.wait_ms(
        steer_base,
        "lacp-conversations-pushed",
        &[
            ("aggregate".to_string(), LACP_AGGREGATE.to_string()),
            ("links".to_string(), "2".to_string()),
            ("discard_wrong".to_string(), "false".to_string()),
        ],
        30,
    )
    .await?;
    let s = lacp_aggregate(a).await?;
    if s["conversations_per_link"] != serde_json::json!([["eth1", 2048], ["eth2", 2048]]) {
        bail!("no steering towards a v1 partner: {s}");
    }

    log("router-b back on v2 with a different explicit map: digest mismatch, plain hashing");
    let up = pat(
        "lacp-sent-version-changed",
        &[kv("interface", "eth1"), kv("version", "2")],
    );
    let up_base = a.events.cursor();
    let (pa, ba) = state(a, "Mismatch", Some("digest"));
    b.provision(&flags("2", "c-vlan", Some("0-99:eth1,100-4095:eth2")))
        .await?;
    a.wait_pat(up_base, &up, 90).await?;
    a.wait_pat(ba, &pa, 90).await?;
    wait_lacp_aggregate(a, "Mismatch and Distributing", agreement_is("Mismatch")).await?;
    let s = lacp_aggregate(a).await?;
    if s["conversations_per_link"] != serde_json::json!([["eth1", 2048], ["eth2", 2048]]) {
        bail!("a digest mismatch must still steer (filter off): {s}");
    }
    Ok(())
}

/// One member's steering row of `GET /v1/port-aggregates` (#895).
#[derive(Debug, Clone, PartialEq)]
struct SteerRow {
    member: String,
    conversations: u64,
    redirected: u64,
    dropped: u64,
}

async fn steering_rows(r: &Router) -> anyhow::Result<Vec<SteerRow>> {
    let body = r
        .rest_expect(Method::GET, "/v1/port-aggregates", None, 200)
        .await?;
    let all: serde_json::Value = serde_json::from_str(&body)?;
    let agg = all
        .as_array()
        .and_then(|v| v.iter().find(|a| a["name"] == LACP_AGGREGATE))
        .with_context(|| format!("no {LACP_AGGREGATE} in port aggregates: {body}"))?;
    let n = |row: &serde_json::Value, k: &str| row[k].as_u64().unwrap_or(0);
    Ok(agg["steering"]
        .as_array()
        .context("no steering field")?
        .iter()
        .map(|row| SteerRow {
            member: row["member"].as_str().unwrap_or_default().to_string(),
            conversations: n(row, "conversations"),
            redirected: n(row, "redirected_packets"),
            dropped: n(row, "dropped_packets"),
        })
        .collect())
}

fn row<'a>(rows: &'a [SteerRow], member: &str) -> anyhow::Result<&'a SteerRow> {
    rows.iter()
        .find(|r| r.member == member)
        .with_context(|| format!("no steering row for {member}: {rows:?}"))
}

async fn lacp_vlan(w: &World, router: &str, args: &[&str]) -> anyhow::Result<()> {
    let mut cmd = vec!["python3", "-c", include_str!("lacp_vlan.py")];
    cmd.extend(args);
    w.dock.in_netns(PYTHON_HELPER_IMAGE, router, &cmd).await?;
    Ok(())
}

/// #895: conversation steering on the real kernel. Both routers run `c-vlan`
/// with the same explicit map (VLAN 10 on eth1, VLAN 20 on eth2) and routed
/// VLAN sub-interfaces on the aggregate: tc redirects on the bond egress pin
/// each VLAN to its link, ingress drops on the members implement the
/// collection filter, and the per-link counters on `show port-aggregate`
/// (REST `steering`) prove both. Untagged traffic (conversation 0) cannot be
/// matched by flower and stays on the bond hash, so the LACPDUs themselves
/// (untagged) are the proof it is unaffected: both ports stay Distributing.
async fn lacp_steering(w: &World, both: &[&str]) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let flags = |me: u8, algorithm: &str, mapped: bool| {
        let mut f = lacp_flags(&[
            "--lacp-rate",
            "fast",
            "--lacp-version",
            "2",
            "--lacp-port-algorithm",
            algorithm,
            "--lacp-link-number",
            "1",
            "--lacp-conversation-map",
            // a map needs an algorithm: unspecified clears it (empty value)
            if algorithm == "unspecified" || !mapped {
                ""
            } else {
                "0-15:eth1,16-4095:eth2"
            },
        ]);
        f.extend(strings(both));
        for vlan in [10, 20] {
            f.extend(strings(&[
                "--port-aggregate-vlan-address",
                &format!("{vlan}=10.{vlan}.0.{me}/24"),
            ]));
        }
        f
    };
    let installed = |links: u8, discard_wrong: bool| {
        pat(
            "lacp-conversation-steering-installed",
            &[
                kv("aggregate", LACP_AGGREGATE),
                kv("conversations", "4094"),
                kv("links", &links.to_string()),
                kv("discard_wrong", &discard_wrong.to_string()),
            ],
        )
    };
    let distributing = |s: &serde_json::Value| {
        s["ports"]
            .as_array()
            .is_some_and(|p| p.iter().all(|p| p["mux_state"] == "Distributing"))
    };

    log("c-vlan + identical explicit maps: both routers install the steering with the collection filter");
    let full = installed(2, true);
    let bases = [a.events.cursor(), b.events.cursor()];
    a.provision(&flags(1, "c-vlan", true)).await?;
    b.provision(&flags(2, "c-vlan", true)).await?;
    a.wait_pat(bases[0], &full, 90).await?;
    b.wait_pat(bases[1], &full, 90).await?;
    for r in [a, b] {
        let rows = steering_rows(r).await?;
        if rows.iter().map(|x| x.conversations).sum::<u64>() != 4094 || rows.len() != 2 {
            bail!(
                "{}: expected 4094 conversations over 2 links: {rows:?}",
                r.name()
            );
        }
    }

    log("VLAN 10 traffic leaves on eth1 only, VLAN 20 on eth2 only, and nothing is dropped");
    // ARP/ND of the other VLAN's interface is background noise, hence the slack.
    let (before_a, before_b) = (steering_rows(a).await?, steering_rows(b).await?);
    lacp_vlan(w, "router-a", &["udp", "10", "200", "1"]).await?;
    let mid = steering_rows(a).await?;
    let d10 = |m: &str| -> anyhow::Result<u64> {
        Ok(row(&mid, m)?.redirected - row(&before_a, m)?.redirected)
    };
    if d10("eth1")? < 150 || d10("eth2")? > 30 {
        bail!(
            "VLAN 10 was not pinned to eth1: eth1 +{} eth2 +{}",
            d10("eth1")?,
            d10("eth2")?
        );
    }
    lacp_vlan(w, "router-a", &["udp", "20", "200", "1"]).await?;
    let after = steering_rows(a).await?;
    let d20 = |m: &str| -> anyhow::Result<u64> {
        Ok(row(&after, m)?.redirected - row(&mid, m)?.redirected)
    };
    if d20("eth2")? < 150 || d20("eth1")? > 30 {
        bail!(
            "VLAN 20 was not pinned to eth2: eth1 +{} eth2 +{}",
            d20("eth1")?,
            d20("eth2")?
        );
    }
    let after_b = steering_rows(b).await?;
    for (rows, base, who) in [
        (&after, &before_a, "router-a"),
        (&after_b, &before_b, "router-b"),
    ] {
        for m in ["eth1", "eth2"] {
            if row(rows, m)?.dropped != row(base, m)?.dropped {
                bail!("{who}: {m} dropped steered traffic: {rows:?}");
            }
        }
    }

    log("a frame for VLAN 10 arriving on eth2 (mapped to eth1) is dropped by router-b's collection filter");
    let dropped = row(&after_b, "eth2")?.dropped;
    lacp_vlan(w, "router-a", &["raw", "10", "20"]).await?;
    let now = steering_rows(b).await?;
    if row(&now, "eth2")?.dropped < dropped + 20
        || row(&now, "eth1")?.dropped != row(&after_b, "eth1")?.dropped
    {
        bail!("the wrong-link VLAN 10 frames were not dropped on eth2 only: {now:?}");
    }

    log("LACPDUs (untagged) keep flowing with the filters installed");
    for r in [a, b] {
        wait_lacp_aggregate(r, "Agreed and Distributing", |s| {
            s["agreement"] == "Agreed" && distributing(s)
        })
        .await?;
    }

    log("router-b withdraws eth1: router-a steers everything over eth2, and again over both after the return");
    let one = installed(1, false);
    let one_base = a.events.cursor();
    let mut withdraw = lacp_flags(&["--lacp-rate", "fast"]);
    withdraw.extend(strings(&[
        "--enslave-interface-into-port-aggregate",
        "eth2",
        "--clear-port-aggregate-member",
        "eth1",
        // the map may not name a non-member
        "--lacp-conversation-map",
        "0-4095:eth2",
    ]));
    b.provision(&withdraw).await?;
    a.wait_pat(one_base, &one, 60).await?;
    let (e1, e2) = {
        let rows = steering_rows(a).await?;
        (
            row(&rows, "eth1").map_or(0, |r| r.redirected),
            row(&rows, "eth2")?.redirected,
        )
    };
    lacp_vlan(w, "router-a", &["udp", "10", "100", "1"]).await?;
    let rows = steering_rows(a).await?;
    if row(&rows, "eth2")?.redirected < e2 + 80
        || row(&rows, "eth1").map_or(0, |r| r.redirected) != e1
    {
        bail!("VLAN 10 did not move to eth2 when eth1 left: {rows:?}");
    }
    let back_base = a.events.cursor();
    b.provision(&flags(2, "c-vlan", true)).await?;
    a.wait_pat(back_base, &full, 90).await?;
    wait_lacp_aggregate(a, "Agreed and Distributing again", |s| {
        s["agreement"] == "Agreed" && distributing(s)
    })
    .await?;

    log("lacp-port-algorithm unspecified removes the steering on both routers");
    let removed = pat(
        "lacp-conversation-steering-removed",
        &[kv("aggregate", LACP_AGGREGATE)],
    );
    let bases = [a.events.cursor(), b.events.cursor()];
    a.provision(&flags(1, "unspecified", true)).await?;
    b.provision(&flags(2, "unspecified", true)).await?;
    a.wait_pat(bases[0], &removed, 60).await?;
    b.wait_pat(bases[1], &removed, 60).await?;
    for r in [a, b] {
        let rows = steering_rows(r).await?;
        if !rows.is_empty() {
            bail!("{}: steering rows left after removal: {rows:?}", r.name());
        }
    }
    // Leave router-a as `lacp_v2` did (c-vlan, no map) for the next step.
    a.provision(&flags(1, "c-vlan", false)).await?;
    wait_lacp_aggregate(a, "Distributing again", distributing).await?;
    Ok(())
}

/// #894 / #865: a real kernel 802.3ad bond (v1 only) as the peer of a
/// `lacp-version 2` router-a on eth1: router-a downgrades to v1, the port
/// bundles and is steered every conversation (the collection filter is off). router-b's NOS aggregate is deleted
/// first; the helper image creates `bond0` in its namespace.
async fn lacp_linux_peer(w: &World, a: &Router, b: &Router, off: &[String]) -> anyhow::Result<()> {
    log("a kernel 802.3ad bond as router-a's peer on eth1: v1 only, tolerated");
    let down = pat(
        "lacp-sent-version-changed",
        &[kv("interface", "eth1"), kv("version", "1")],
    );
    let down_base = a.events.cursor();
    // Delete router-b's eth1/eth2 `Interface`s too: `nos-interfaced` re-applies
    // every configured interface's master each 10 s and would release the
    // kernel bond's slave (#1332).
    let released_base = b.events.cursor();
    let mut b_flags = off.to_vec();
    b_flags.extend(strings(&[
        "--delete-interface",
        "eth1",
        "--delete-interface",
        "eth2",
    ]));
    b.provision(&b_flags).await?;
    b.wait_pat(
        released_base,
        pat(
            "deleted-port-aggregate-bond",
            &[kv("port_aggregate", LACP_AGGREGATE), kv("bond", "")],
        ),
        60,
    )
    .await?;
    // The resync that drops the interfaces may still release eth1; let it
    // finish (`nos-interfaced` applied the commit) before the script enslaves it.
    b.quiet_after_commit(released_base, "nos-interfaced", 60, |_| false)
        .await?;
    // A bond slave must be down when enslaved; nothing brings eth1 up again.
    let script = "ip link add bond0 type bond mode 802.3ad lacp_rate fast && \
        ip link set eth1 down && ip link set eth1 master bond0 && \
        ip link set bond0 up && ip link set eth1 up";
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, "router-b", &["sh", "-c", script])
        .await?;
    let result = async {
        wait_lacp_ports_named(a, "eth1", "Distributing against the kernel bond", |p| {
            p["mux_state"] == "Distributing" && p["partner_version"] == 1
        })
        .await?;
        a.wait_pat(down_base, &down, 60).await?;
        let s = lacp_aggregate(a).await?;
        if s["agreement"] != "V1Partner"
            || s["conversations_per_link"] != serde_json::json!([["eth1", 4096]])
        {
            bail!("a kernel v1 bond: eth1 carries every conversation, filter off: {s}");
        }
        Ok(())
    }
    .await;
    let _ = w
        .dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-b",
            &["ip", "link", "del", "bond0"],
        )
        .await;
    result
}

/// Like `wait_lacp_ports` for the one port `name`.
async fn wait_lacp_ports_named(
    r: &Router,
    name: &str,
    what: &str,
    want: impl Fn(&serde_json::Value) -> bool,
) -> anyhow::Result<()> {
    crate::poll::until(60, &format!("{}: {what}", r.name()), || async {
        let v = lacp_port(r, name).await?;
        Ok(want(&v).then_some(()))
    })
    .await
}

/// `lacp-mode` (802.1AX LACP_Activity, NO_PERIODIC): passive against active
/// still converges, passive against passive never forms a bundle and stays
/// silent, and back to active converges again.
async fn lacp_passive(a: &Router, b: &Router, both: &[&str]) -> anyhow::Result<()> {
    let flags = |mode: &str| {
        let mut f = lacp_flags(&["--lacp-rate", "fast", "--lacp-mode", mode]);
        f.extend(strings(both));
        f
    };
    let distributing = |p: &serde_json::Value| p["mux_state"] == "Distributing";

    log("router-a passive, router-b active: the passive port still answers and both converge");
    a.provision(&flags("passive")).await?;
    wait_lacp_ports(a, "passive port Distributing", |p| {
        distributing(p) && p["mode"] == "Passive"
    })
    .await?;
    wait_lacp_ports(b, "active port Distributing", distributing).await?;

    log("both passive: nobody speaks, no port is Distributing and the bond is emptied");
    let none = pat(
        "lacp-periodic-transmission-machine-transitioned",
        &[kv("interface", "eth1"), kv("no_periodic", "true")],
    );
    let (none_a, none_b) = (a.events.cursor(), b.events.cursor());
    let release = a.events.cursor();
    b.provision(&flags("passive")).await?;
    a.wait_pat(none_a, &none, 30).await?;
    b.wait_pat(none_b, &none, 30).await?;
    a.wait_pat(
        release,
        pat(
            "removed-interface-from-master-enslavement",
            &[kv("interface", "eth1")],
        ),
        30,
    )
    .await?;
    for r in [a, b] {
        wait_lacp_ports(r, "no port Distributing", |p| !distributing(p)).await?;
    }
    // Nobody speaks. The protocol timer is the window: a port's receive machine goes
    // Expired when its last LACPDU is 3 s old (the fast rate), so no in-flight one is
    // left, then Defaulted after 3 s more, and any LACPDU in between would be an event.
    let eth1_rx = |st: &str| {
        pat(
            "lacp-receive-state",
            &[kv("interface", "eth1"), kv("receive_state", st)],
        )
    };
    // eth1's own LACPDUs only: eth2's receive machine runs its own clock, and its last
    // LACPDU may still be in flight when eth1 expires. The milestone is batched: the key
    // line names the interface.
    let any_lacpdu = |e: &nos_proto::TelemetryEvent| {
        matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
            if name == "lacp-lacpdu-received"
                && fields.iter().any(|(k, v)| k == "keys"
                    && v.lines().any(|l| l.contains("interface=eth1 "))))
    };
    // Both routers at once: each one's window starts at its own Expired.
    let silent = async |r: &Router, from: crate::events::Cursor| {
        let expired = eth1_rx("Expired");
        let quiet_from = r
            .events
            .after_next(from, "eth1 Expired", 60, is(&expired))
            .await?;
        let defaulted = eth1_rx("Defaulted");
        r.events
            .none_before(quiet_from, "eth1 Defaulted", 60, any_lacpdu, is(&defaulted))
            .await
    };
    tokio::try_join!(silent(a, none_a), silent(b, none_b))?;

    log("router-a back to active: the pair converges again");
    // The bond refills after the push (coalesced, and under CPU starvation
    // `nos-interfaced` lags): enslaving cycles the link, which costs a fast
    // LACPDU window. Wait for both enslavements so the next step starts after
    // that flap, not during it (#1337, run8: eth1 enslaved at +2ms of the
    // min-links window, Expired 2s later).
    let enslaved = |i: &str| {
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", i), kv("bond", "~bond")],
        )
    };
    let enslave_bases: Vec<_> = [a, b]
        .into_iter()
        .flat_map(|r| ["eth1", "eth2"].map(|i| (r, i, r.events.cursor())))
        .collect();
    a.provision(&flags("active")).await?;
    for r in [a, b] {
        wait_lacp_ports(r, "Distributing again", distributing).await?;
    }
    // b is still passive; put it back so later phases see the default.
    b.provision(&flags("active")).await?;
    for r in [a, b] {
        wait_lacp_ports(r, "Distributing, both active", |p| {
            distributing(p) && p["mode"] == "Active"
        })
        .await?;
    }
    for (r, i, base) in enslave_bases {
        r.wait_pat(base, &enslaved(i), 30).await?;
    }
    for r in [a, b] {
        lacp_settled(r).await?;
    }
    Ok(())
}

/// Polls `GET /v1/bfd/sessions` on `r` until the aggregate's micro-BFD
/// sessions are exactly `want` (member, state) pairs.
/// No `bfd-session-down` event while `r`'s micro-BFD sessions receive `n` more Control
/// packets in total (the sessions' own clock, #2035); `secs` bounds the wait.
/// Waits until `r`'s micro-BFD sessions received `n` more Control packets in total (their
/// own clock); `secs` bounds the wait.
async fn wait_micro_rx(r: &Router, n: u64, secs: u64) -> anyhow::Result<()> {
    let rx = || async {
        let body = r
            .rest_expect(Method::GET, "/v1/bfd/sessions", None, 200)
            .await?;
        let v: serde_json::Value = serde_json::from_str(&body)?;
        anyhow::Ok(
            v.as_array()
                .into_iter()
                .flatten()
                .filter(|s| s["key"]["aggregate"] == MICRO_AGGREGATE)
                .filter_map(|s| s["rx_packets"].as_u64())
                .sum::<u64>(),
        )
    };
    let base = rx().await?;
    crate::poll::until(
        secs,
        &format!("{}: {n} micro-bfd packets", r.name()),
        || async { Ok((rx().await? >= base + n).then_some(())) },
    )
    .await
}

async fn quiet_over_micro_rx(
    r: &Router,
    from: crate::events::Cursor,
    n: u64,
    secs: u64,
) -> anyhow::Result<()> {
    wait_micro_rx(r, n, secs).await?;
    let down = r.events.count_since(from, |e| {
        crate::events::milestone_matches(e, "bfd-session-down", &[])
    });
    anyhow::ensure!(
        down == 0,
        "{}: {down} bfd session down over {n} packets",
        r.name()
    );
    Ok(())
}

async fn micro_sessions_are(r: &Router, want: &[(&str, &str)], secs: u64) -> anyhow::Result<()> {
    crate::poll::until(
        secs,
        &format!("{}: micro-bfd sessions {want:?}", r.name()),
        || async {
            let body = r
                .rest_expect(Method::GET, "/v1/bfd/sessions", None, 200)
                .await?;
            let v: serde_json::Value = serde_json::from_str(&body)?;
            let mut got: Vec<(String, String)> = v
                .as_array()
                .into_iter()
                .flatten()
                .filter(|s| s["key"]["aggregate"] == MICRO_AGGREGATE)
                .map(|s| {
                    (
                        s["key"]["interface"].as_str().unwrap_or("").to_string(),
                        s["state"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect();
            got.sort();
            Ok(got
                .iter()
                .map(|(m, s)| (m.as_str(), s.as_str()))
                .eq(want.iter().copied())
                .then_some(()))
        },
    )
    .await
}

/// `micro-bfd` (RFC 7130): a static (`xor`) aggregate over the `lacp` phase's
/// veth pairs with `bfd fast` (100 ms x 3) on both routers. A member is
/// enslaved only while its micro-BFD session is Up; the sessions run on the
/// member itself, so they must keep receiving once it is enslaved (the packet
/// socket is bound to the member, the bond's rx_handler re-targets the skb).
/// Dropping UDP 6784 on router-a's eth2 takes that member out of the bond
/// within the detection time, eth1 untouched; lifting it puts it back.
/// #1064: on a micro-BFD "stay Up" failure, each router's recent bfd/enslave/
/// link lines and the member rx counters (`/proc/net/dev`), to tell "no frames
/// reached the enslaved member" from "frames arrived late" (CPU starvation).
async fn dump_micro_bfd_state(w: &World) {
    for r in [w.a(), w.b()].into_iter().flatten() {
        let dev = w
            .dock
            .exec(r.name(), &["cat", "/proc/net/dev"])
            .await
            .map_or_else(|e| e.to_string(), |(_, out)| out);
        log(format!("{}: member rx counters:", r.name()));
        for l in dev.lines().filter(|l| l.contains("eth")) {
            log(format!("  {l}"));
        }
        log(format!("{}: last bfd/enslave/link lines:", r.name()));
        for l in r.logs.tail("bfd\\|enslav\\|link state", 60) {
            log(format!("  {l}"));
        }
    }
}

pub async fn micro_bfd(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let enslaved = |iface: &str| {
        pat(
            "enslaved-interface-to-bond",
            &[kv("interface", iface), kv("bond", "~bond")],
        )
    };
    let released = |iface: &str| {
        pat(
            "removed-interface-from-master-enslavement",
            &[kv("interface", iface)],
        )
    };
    let enslave_base = [a.events.cursor(), b.events.cursor()];
    w.link_veths().await?;
    let flags = |addr: &str, peer: &str| {
        strings(&[
            "--port-aggregate",
            MICRO_AGGREGATE,
            "--port-aggregate-address",
            addr,
            "--port-aggregate-bfd",
            "fast",
            "--port-aggregate-bfd-peer",
            peer,
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--enslave-interface-into-port-aggregate",
            "eth2",
        ])
    };
    let (ip_a, ip_b) = (
        MICRO_ADDRESS_A.split('/').next().unwrap_or_default(),
        MICRO_ADDRESS_B.split('/').next().unwrap_or_default(),
    );
    a.provision(&flags(MICRO_ADDRESS_A, ip_b)).await?;
    b.provision(&flags(MICRO_ADDRESS_B, ip_a)).await?;

    log("micro-bfd sessions reach Up on every member, then the members are enslaved");
    for ((r, peer), base) in [(a, ip_b), (b, ip_a)].into_iter().zip(enslave_base) {
        for iface in ["eth1", "eth2"] {
            r.wait_ms(
                base,
                "bfd-session-up",
                &[
                    ("aggregate".to_string(), MICRO_AGGREGATE.to_string()),
                    ("member".to_string(), iface.to_string()),
                    ("peer".to_string(), peer.to_string()),
                ],
                90,
            )
            .await?;
        }
    }
    for (r, base) in [a, b].into_iter().zip(enslave_base) {
        for iface in ["eth1", "eth2"] {
            r.wait_pat(base, &enslaved(iface), 60).await?;
        }
    }

    // The risk of the whole design: with both members enslaved the sessions
    // must stay Up, i.e. frames still reach the member-bound packet sockets.
    log("enslaved members keep receiving: the sessions stay Up");
    let stayed_up = async {
        // #839, #1064: the last enslave can still cost one detection-time expiry (a
        // `down` +87ms into the window), and an `Up` read right after the enslave
        // bounce can be the stale state. Both sides receive 20 Control packets (2 s
        // at 100 ms: over six detection times, the sessions' own clock) before the
        // Up check and the quiet window, so the window judges only the steady state.
        for r in [a, b] {
            wait_micro_rx(r, 20, 90).await?;
        }
        micro_sessions_are(a, &[("eth1", "Up"), ("eth2", "Up")], 30).await?;
        micro_sessions_are(b, &[("eth1", "Up"), ("eth2", "Up")], 30).await?;
        quiet_over_micro_rx(a, a.events.cursor(), 20, 90).await?;
        micro_sessions_are(a, &[("eth1", "Up"), ("eth2", "Up")], 10).await?;
        micro_sessions_are(b, &[("eth1", "Up"), ("eth2", "Up")], 10).await
    };
    if let Err(e) = stayed_up.await {
        dump_micro_bfd_state(w).await;
        return Err(e);
    }

    log("dropping UDP 6784 on router-a's eth2: it leaves the bond, eth1 stays");
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let up_eth2 = pat(
        "bfd-session-up",
        &[kv("aggregate", MICRO_AGGREGATE), kv("member", "eth2")],
    );
    let down_eth2 = pat(
        "bfd-session-down",
        &[kv("aggregate", MICRO_AGGREGATE), kv("member", "eth2")],
    );
    let (down2, rel2, rel1, up2, ens2) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    super::bfd::tc(&w.dock, &["qdisc", "add", "dev", "eth2", "clsact"]).await?;
    let dropped = super::bfd::tc(
        &w.dock,
        &[
            "filter", "add", "dev", "eth2", "ingress", "protocol", "ip", "u32", "match", "ip",
            "protocol", "17", "0xff", "match", "ip", "dport", "6784", "0xffff", "action", "drop",
        ],
    )
    .await;
    let result = async {
        dropped?;
        a.wait_pat(down2, &down_eth2, 10).await?;
        a.wait_pat(rel2, &released("eth2"), 10).await?;
        micro_sessions_are(a, &[("eth1", "Up"), ("eth2", "Down")], 10).await?;
        // eth1 rides the same BFD member push that released eth2.
        a.assert_no_pat(rel1, released("eth1"))
    }
    .await;
    // Lift it whatever happened, so a failure does not leave the lab broken.
    let lifted = super::bfd::tc(&w.dock, &["qdisc", "del", "dev", "eth2", "clsact"]).await;
    result?;
    lifted?;

    log("filter lifted: eth2 is Up again and rejoins the bond");
    a.wait_pat(up2, &up_eth2, 30).await?;
    a.wait_pat(ens2, &enslaved("eth2"), 30).await?;
    micro_sessions_are(a, &[("eth1", "Up"), ("eth2", "Up")], 10).await?;

    // #693: a deleted and recreated member leaves the receive sockets on a
    // stale ifindex; the loops must rebuild them instead of exiting for good.
    log("eth2 deleted and recreated: the receive sockets are rebuilt, the session returns");
    let (recreated, up2, ens2) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    w.dock
        .ip(
            NETNS_HELPER_IMAGE,
            Some("router-a"),
            false,
            &["link", "del", "eth2"],
        )
        .await?;
    w.link_veths().await?;
    a.wait_pat(
        recreated,
        pat(
            "bfd-micro-receive-socket-recreated",
            &[kv("member", "eth2")],
        ),
        30,
    )
    .await?;
    a.wait_pat(up2, &up_eth2, 30).await?;
    a.wait_pat(ens2, &enslaved("eth2"), 30).await?;
    micro_sessions_are(a, &[("eth1", "Up"), ("eth2", "Up")], 10).await?;

    log("removing the aggregate stops the sessions");
    for r in [a, b] {
        r.provision(&[
            "--port-aggregate",
            MICRO_AGGREGATE,
            "--enslave-interface-into-port-aggregate",
            "eth1",
            "--enslave-interface-into-port-aggregate",
            "eth2",
            "--delete-port-aggregate",
        ])
        .await?;
        micro_sessions_are(r, &[], 10).await?;
    }
    w.unlink_veths().await;
    Ok(())
}

/// `micro-bfd-lacp` (RFC 7130 §3, #1541): the `micro-bfd` setup on a `Lacp`
/// aggregate. A member is probed only while `nos-lacpd` lists it
/// Distributing: the sessions follow `bfd micro lacp members changed`. Both
/// routers going passive silences LACP, the members leave Distributing, the
/// sessions are stopped (AdminDown sent, not timed out) and come back when
/// LACP does.
pub async fn micro_bfd_lacp(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    let both = strings(&[
        "--enslave-interface-into-port-aggregate",
        "eth1",
        "--enslave-interface-into-port-aggregate",
        "eth2",
    ]);
    let flags = |addr: &str, peer: &str, mode: &str| {
        let mut f = strings(&[
            "--port-aggregate",
            MICRO_AGGREGATE,
            "--port-aggregate-mode",
            "lacp",
            "--lacp-rate",
            "fast",
            "--lacp-mode",
            mode,
            "--port-aggregate-address",
            addr,
            "--port-aggregate-bfd",
            "fast",
            "--port-aggregate-bfd-peer",
            peer,
        ]);
        f.extend(both.clone());
        f
    };
    let (ip_a, ip_b) = (
        MICRO_ADDRESS_A.split('/').next().unwrap_or_default(),
        MICRO_ADDRESS_B.split('/').next().unwrap_or_default(),
    );
    let changed = |m: &str| {
        pat(
            "bfd-micro-lacp-members-changed",
            &[kv("aggregate", MICRO_AGGREGATE), kv("members", m)],
        )
    };
    let both_set = changed("[\"eth1\", \"eth2\"]");
    let empty_set = changed("[]");
    let stopped = pat(
        "bfd-micro-session-stopped",
        &[kv("aggregate", MICRO_AGGREGATE), kv("member", "~eth")],
    );
    let started = pat(
        "bfd-micro-session-started",
        &[kv("aggregate", MICRO_AGGREGATE), kv("member", "~eth")],
    );
    let admin_base = a.events.cursor();
    a.provision(&flags(MICRO_ADDRESS_A, ip_b, "active")).await?;
    b.provision(&flags(MICRO_ADDRESS_B, ip_a, "active")).await?;

    log("sessions follow LACP: the set is pushed first, then both members reach Up");
    a.wait_pat(admin_base, &both_set, 60).await?;
    micro_sessions_are(a, &[("eth1", "Up"), ("eth2", "Up")], 30).await?;
    micro_sessions_are(b, &[("eth1", "Up"), ("eth2", "Up")], 30).await?;

    log("both routers passive: LACP falls silent, the members leave Distributing, sessions stop");
    let timed_out = crate::events::RouteQ::keys(
        "bfd-session-down",
        [
            format!("bfd session down aggregate={MICRO_AGGREGATE}"),
            "control-detection-time-expired".to_string(),
        ],
    );
    // Fresh: a late expiry line of the previous phase must not count (#887).
    let timed_out_base = a.count_route(&timed_out);
    let passive_cur = a.events.cursor();
    a.provision(&flags(MICRO_ADDRESS_A, ip_b, "passive"))
        .await?;
    b.provision(&flags(MICRO_ADDRESS_B, ip_a, "passive"))
        .await?;
    a.wait_pat(passive_cur, &empty_set, 60).await?;
    a.wait_pat(passive_cur, &stopped, 10).await?;
    a.wait_ms(
        admin_base,
        "bfd-session-admin-down-sent",
        &[("peer".to_string(), String::new())],
        10,
    )
    .await?;
    micro_sessions_are(a, &[], 10).await?;
    // Removed by the gate, not timed out: the peer heard AdminDown.
    // The sessions are gone, so none can time out later.
    a.assert_count_route(&timed_out, timed_out_base)?;

    log("LACP back: the sessions restart and return Up");
    let back_cur = a.events.cursor();
    a.provision(&flags(MICRO_ADDRESS_A, ip_b, "active")).await?;
    b.provision(&flags(MICRO_ADDRESS_B, ip_a, "active")).await?;
    a.wait_pat(back_cur, &started, 60).await?;
    micro_sessions_are(a, &[("eth1", "Up"), ("eth2", "Up")], 30).await?;
    micro_sessions_are(b, &[("eth1", "Up"), ("eth2", "Up")], 30).await?;

    log("removing the aggregate stops the sessions");
    for r in [a, b] {
        let mut f = strings(&["--port-aggregate", MICRO_AGGREGATE]);
        f.extend(both.clone());
        f.push("--delete-port-aggregate".into());
        r.provision(&f).await?;
        micro_sessions_are(r, &[], 10).await?;
    }
    w.unlink_veths().await;
    Ok(())
}

/// The text of `field` of a milestone event (empty when absent).
fn ms_field(e: &nos_proto::TelemetryEvent, field: &str) -> String {
    match &e.kind {
        nos_proto::EventKind::Milestone { fields, .. } => fields
            .iter()
            .find(|(k, _)| k == field)
            .map_or_default(|(_, v)| v.clone()),
        _ => String::new(),
    }
}

/// A predicate for a `lldp-neighbor-learned` event of router-a on `iface` whose fields are
/// exactly `fields` (a value starting with `re:` is a regex that must match all of it).
fn learned_is<'a>(
    iface: &'a str,
    fields: &'a [(&'a str, &'a str)],
) -> impl Fn(&nos_proto::TelemetryEvent) -> bool + 'a {
    move |e| {
        crate::events::milestone_matches(
            e,
            "lldp-neighbor-learned",
            &[kv("interface", iface), kv("system_name", "router-a")],
        ) && fields.iter().all(|(k, v)| {
            let got = ms_field(e, k);
            match v.strip_prefix("re:") {
                Some(re) => {
                    regex::Regex::new(&format!("^(?:{re})$")).is_ok_and(|r| r.is_match(&got))
                }
                None => got == *v,
            }
        })
    }
}

/// A `lldp-neighbor-learned` milestone about `system_name` on eth1 with `extra` fields.
fn learned_pat(system_name: &str, extra: &[(&str, &str)]) -> crate::events::Pat {
    let mut want = vec![kv("interface", "eth1"), kv("system_name", system_name)];
    want.extend(extra.iter().map(|(k, v)| kv(k, v)));
    pat("lldp-neighbor-learned", &want)
}

pub async fn lldp(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let learned_a = |extra: &[(&str, &str)]| learned_pat("router-b", extra);
    let learned_b = |extra: &[(&str, &str)]| learned_pat("router-a", extra);
    let shutdown = pat(
        "lldp-neighbor-removed",
        &[kv("interface", "eth1"), kv("reason", "\"shutdown\"")],
    );
    // Each router advertises its container name as its System Name.
    let host = |name: &'static str, extra: &[&str]| {
        let mut f = vec!["--hostname", name];
        f.extend_from_slice(extra);
        f.into_iter().map(String::from).collect::<Vec<_>>()
    };
    let (base_a, base_b) = (a.events.cursor(), b.events.cursor());
    let started_a = a.events.cursor();
    // The last frame of an 802.1AB fast-start burst (txFastInit = 4 at 1s).
    let burst_done = crate::events::RouteQ::keys(
        "lldp-fast-start-tx",
        ["lldp fast-start tx interface=eth1 remaining=0".to_string()],
    );
    let (burst_a, burst_b) = (a.count_route(&burst_done), b.count_route(&burst_done));

    w.link_veths().await?;
    let on = [
        "--lldp-transmit-interface",
        "eth1",
        "--lldp-receive-interface",
        "eth1",
    ];
    a.provision(&host("router-a", &on)).await?;
    b.provision(&host("router-b", &on)).await?;

    log("waiting for both routers' nos-lldpd to learn the other over the real veth");
    // ttl=121 is the 802.1AB default (tx-interval 30 x tx-hold 4, plus 1), and the
    // System Description defaults to a bare "nos" (no version).
    let dflt = [
        ("port_id", "eth1"),
        ("system_description", "nos"),
        ("ttl", "121"),
    ];
    a.wait_pat(base_a, learned_a(&dflt), 60).await?;
    b.wait_pat(base_b, learned_b(&dflt), 60).await?;
    // Link start and the new neighbor each open a fast-start burst: all four
    // frames go out within seconds (at 1s spacing), not one per 30s interval.
    a.wait_n_route(&burst_done, burst_a, 15).await?;
    b.wait_n_route(&burst_done, burst_b, 15).await?;

    lldp_tagged(w).await?;

    // Tunable timers + Management Address TLVs: tx-interval 5 x tx-hold 3 must
    // show up as the TTL the neighbor learned (16), and each router's own
    // address as a management address carrying its eth0's real ifIndex
    // (resolved in the sender's netns; docker keeps the veth's host-side
    // index, so only non-zero is checked). router-b also advertises an
    // address on no interface, sent with the "unknown" numbering: two TLVs in
    // one LLDPDU.
    // The address, then its non-zero ifIndex (checked below on the event's field).
    let on_if = |ip: &str| format!("~{ip} (ifindex ");
    let (base_ma, base_mb) = (a.events.cursor(), b.events.cursor());
    a.provision(&host(
        "router-a",
        &[
            "--lldp-tx-interval",
            "5",
            "--lldp-tx-hold",
            "3",
            "--lldp-management-address",
            IP_A.s(),
        ],
    ))
    .await?;
    b.provision(&host(
        "router-b",
        &[
            "--lldp-tx-interval",
            "5",
            "--lldp-tx-hold",
            "3",
            "--lldp-management-address",
            IP_B.s(),
            "--lldp-management-address",
            MGMT_NOWHERE,
        ],
    ))
    .await?;
    let ma = format!("~,{MGMT_NOWHERE}");
    let mgmt_a = learned_a(&[
        ("ttl", "16"),
        ("management_addresses", &on_if(IP_B.s())),
        ("management_addresses", &ma),
    ]);
    let mgmt_b = learned_b(&[("ttl", "16"), ("management_addresses", &on_if(IP_A.s()))]);
    a.wait_pat(base_ma, &mgmt_a, 60).await?;
    b.wait_pat(base_mb, &mgmt_b, 60).await?;
    for (r, ip, from, want) in [
        (a, IP_B.s(), base_ma, &mgmt_a),
        (b, IP_A.s(), base_mb, &mgmt_b),
    ] {
        let rx = r
            .events
            .next(from, "management address", 5, |e| {
                crate::events::milestone_matches(e, &want.0, &want.1)
            })
            .await?;
        let field = ms_field(&rx.ev, "management_addresses");
        let at = field
            .find(&format!("{ip} (ifindex "))
            .map_or("", |i| &field[i + ip.len() + 10..]);
        if !at.starts_with(|c: char| ('1'..='9').contains(&c)) {
            bail!(
                "{}: management address {ip} has no real ifIndex: {field}",
                r.name()
            );
        }
    }

    // Removing one address restarts router-b's link; router-a relearns it
    // with only the other.
    let base_ob = a.events.cursor();
    b.provision(&host(
        "router-b",
        &["--no-lldp-management-address", MGMT_NOWHERE],
    ))
    .await?;
    // Relearned with router-b's own address only (no NOWHERE one).
    let only_b = learned_a(&[("ttl", "16"), ("management_addresses", &on_if(IP_B.s()))]);
    a.events
        .next(base_ob, "router-b learned with one address", 60, |e| {
            crate::events::milestone_matches(e, &only_b.0, &only_b.1)
                && !ms_field(e, "management_addresses").contains(MGMT_NOWHERE)
        })
        .await?;

    // The System Description knob: router-b learns router-a's custom text
    // (the link restarts on the change).
    let custom = learned_b(&[("ttl", "16"), ("system_description", "e2e-edge")]);
    let base_custom = b.events.cursor();
    a.provision(&host(
        "router-a",
        &["--lldp-system-description", "e2e-edge"],
    ))
    .await?;
    b.wait_pat(base_custom, &custom, 60).await?;

    lldp_org_tlvs(w).await?;
    lldp_med(w).await?;
    // #1945: a's link restarted at the last MED detach and its table is empty
    // until b sends again. Freeze b only once a holds it, or nothing can expire.
    a.wait_state("/v1/lldp/neighbors", 30, |v| {
        v.as_array().is_some_and(|n| {
            n.iter()
                .any(|x| x["local_interface"] == "eth1" && x["system_name"] == "router-b")
        })
    })
    .await?;

    // 802.1AB counters over REST: both sides sent and received real frames,
    // none of them bad, and nos sends only TLVs nos recognizes.
    for r in [a, b] {
        let s = lldp_eth1_stats(r).await?;
        if s.frames_out == 0
            || s.frames_in == 0
            || s.frames_in_errors != 0
            || s.tlvs_unrecognized != 0
        {
            bail!("{}: unexpected lldp counters on eth1: {s:?}", r.name());
        }
    }

    // TTL expiry for real: freeze router-b's nos-lldpd (no shutdown frame) and
    // router-a must age it out on the 15s TTL alone, counting it, then learn
    // it again once it resumes.
    let expired = pat(
        "lldp-neighbor-removed",
        &[kv("interface", "eth1"), kv("reason", "\"expired\"")],
    );
    let (base_exp, ageouts) = (a.events.cursor(), lldp_eth1_stats(a).await?.ageouts);
    log("freezing router-b's nos-lldpd: router-a must age it out within its 16s ttl");
    w.dock
        .signal_process("router-b", "nos-lldpd", "-STOP")
        .await?;
    let aged = a.wait_pat(base_exp, &expired, 25).await;
    let base_a = a.events.cursor();
    w.dock
        .signal_process("router-b", "nos-lldpd", "-CONT")
        .await?;
    aged?;
    if lldp_eth1_stats(a).await?.ageouts != ageouts + 1 {
        bail!("router-a's lldp ageouts counter did not go up by one");
    }
    a.wait_pat(base_a, learned_a(&[]), 30).await?;

    // Destination group. Both on customer-bridge: still neighbors. Then only
    // router-b back on nearest-bridge: the groups never see each other, though
    // both keep transmitting. Then router-a follows and both learn again.
    let (base_a, base_b) = (a.events.cursor(), b.events.cursor());
    let cb = ["--lldp-destination-interface", "eth1=customer-bridge"];
    a.provision(&host("router-a", &cb)).await?;
    b.provision(&host("router-b", &cb)).await?;
    a.wait_pat(base_a, learned_a(&[]), 60).await?;
    b.wait_pat(base_b, learned_b(&[]), 60).await?;

    let removed = a.events.cursor();
    let nb = ["--lldp-destination-interface", "eth1=nearest-bridge"];
    b.provision(&host("router-b", &nb)).await?;
    a.wait_pat(removed, &shutdown, 30).await?;
    let (base_a, base_b) = (a.events.cursor(), b.events.cursor());
    log("mismatched destination groups: neither side may learn the other");
    // Both keep transmitting (tx-interval 5 s): after three more frames out of each,
    // nothing was learned. The daemons' own transmit counters are the clock.
    let (out_a, out_b) = (
        lldp_eth1_stats(a).await?.frames_out,
        lldp_eth1_stats(b).await?.frames_out,
    );
    for (r, out) in [(a, out_a), (b, out_b)] {
        crate::poll::until(60, &format!("{}: 3 more LLDPDUs out", r.name()), || async {
            Ok((lldp_eth1_stats(r).await?.frames_out >= out + 3).then_some(()))
        })
        .await?;
    }
    a.assert_no_pat(base_a, learned_a(&[]))?;
    b.assert_no_pat(base_b, learned_b(&[]))?;
    a.provision(&host("router-a", &nb)).await?;
    a.wait_pat(base_a, learned_a(&[]), 60).await?;
    b.wait_pat(base_b, learned_b(&[]), 60).await?;

    // router-b stops transmitting: on the way out its link sends a real TTL-0
    // shutdown LLDPDU, which router-a must act on within seconds (far under the
    // 120s TTL) — proving shutdown handling rather than aging.
    let removed = a.events.cursor();
    b.provision(&host("router-b", &["--no-lldp-transmit-interface", "eth1"]))
        .await?;
    a.wait_pat(removed, &shutdown, 30).await?;

    // Transmit comes back: router-a learns router-b again, and router-b (which
    // restarted with an empty table) learns router-a quickly, because learning
    // a *new* neighbor triggers a fast-start burst.
    let (base_a, base_b) = (a.events.cursor(), b.events.cursor());
    b.provision(&host("router-b", &["--lldp-transmit-interface", "eth1"]))
        .await?;
    a.wait_pat(base_a, learned_a(&[]), 30).await?;
    b.wait_pat(base_b, learned_b(&[]), 15).await?;

    // #1431: the veth deleted and recreated under the same name (new ifindex):
    // both nos-lldpd reopen their sockets on nos-interfaced's LinkAdded and
    // learn each other again, without a send error on the dead socket.
    let (base_a, base_b) = (a.events.cursor(), b.events.cursor());
    let reopened = pat("lldp-socket-reopened", &[kv("interface", "eth1")]);
    let (re_a, re_b) = (a.events.cursor(), b.events.cursor());
    let send_err = pat("failed-to-send-lldpdu", &[kv("interface", "eth1")]);
    let (err_a, err_b) = (a.events.cursor(), b.events.cursor());
    log("recreating the eth1 veth: both nos-lldpd must reopen their sockets");
    w.unlink_veth("eth1").await;
    w.ensure_veth("eth1").await?;
    a.wait_pat(re_a, &reopened, 20).await?;
    b.wait_pat(re_b, &reopened, 20).await?;
    a.wait_pat(base_a, learned_a(&[]), 30).await?;
    b.wait_pat(base_b, learned_b(&[]), 30).await?;
    // Each peer learned the other: both sent on the new socket.
    a.assert_no_pat(err_a, &send_err)?;
    b.assert_no_pat(err_b, &send_err)?;

    // #1519: carrier loss / admin-down flushes the neighbors at once (not at
    // the 15s TTL), keeps the socket, and the fast-start path relearns.
    let flushed = |r: &str| {
        pat(
            "lldp-neighbors-flushed",
            &[kv("interface", "eth1"), kv("reason", &format!("\"{r}\""))],
        )
    };
    let (fl_a, fl_b) = (a.events.cursor(), b.events.cursor());
    let (base_exp, base_a, base_b) = (a.events.cursor(), a.events.cursor(), b.events.cursor());
    log("router-b's eth1 down: router-a loses carrier, router-b is admin-down");
    // #1879: `nos-interfaced` on router-b would set eth1 up again on its next
    // tick, and router-a would learn the neighbor again before the read.
    super::ospf::sync_to_reapply(b).await?;
    w.set_link("router-b", "eth1", false).await?;
    a.wait_pat(fl_a, &flushed("no-carrier"), 10).await?;
    b.wait_pat(fl_b, &flushed("admin-down"), 10).await?;
    let body = a
        .rest_expect(Method::GET, "/v1/lldp/neighbors", None, 200)
        .await?;
    if body.contains("\"eth1\"") {
        bail!(
            "router-a still lists an eth1 neighbor after carrier loss: {body}\nrouter-a: {:#?}\nrouter-b: {:#?}",
            a.tail("lldp neighbor", 10),
            b.tail("link state changed\\|reconciled interfaces", 10)
        );
    }
    if a.count_pat(base_exp, &expired) > 0 {
        bail!("the flush came from the ttl ageout, not the carrier loss");
    }
    w.set_link("router-b", "eth1", true).await?;
    a.wait_pat(base_a, learned_a(&[]), 30).await?;
    b.wait_pat(base_b, learned_b(&[]), 30).await?;

    // Drop receive on router-a: its link restarts as transmit-only.
    a.provision(&host("router-a", &["--no-lldp-receive-interface", "eth1"]))
        .await?;
    a.wait_pat(
        started_a,
        pat(
            "lldp-link-started",
            &[
                kv("interface", "eth1"),
                kv("transmit", "true"),
                kv("receive", "false"),
            ],
        ),
        30,
    )
    .await?;

    // Tear down. The baseline is taken here: every restart above also logs a
    // "link stopped" line.
    let stopped = a.events.cursor();
    a.provision(&host("router-a", &["--no-lldp-transmit-interface", "eth1"]))
        .await?;
    b.provision(&host(
        "router-b",
        &[
            "--no-lldp-transmit-interface",
            "eth1",
            "--no-lldp-receive-interface",
            "eth1",
        ],
    ))
    .await?;
    a.wait_ms(
        stopped,
        "lldp-link-stopped",
        &[("interface".to_string(), "eth1".to_string())],
        30,
    )
    .await?;

    w.unlink_veths().await;
    Ok(())
}

/// 802.1/802.3 org TLVs (#63), router-a sending, router-b receiving. The
/// domain and profile are `switching`'s own `bd1`/`sp1`: bridge ids are
/// allocated once per name and never freed, so a new domain here would take
/// the `br1` that phase expects for `bd1`.
/// #690: an LLDPDU behind an 802.1Q tag is not a neighbor of the physical port.
/// The untagged copy sent right after it must be learned, so the check is not
/// vacuous.
/// `nos-radvd` (RFC 4861) over the direct `eth1` veth: both routers advertise
/// a /64 + RDNSS, each hears (and validates, hop limit 255) the other's, an M
/// flag change re-advertises in place, and removing the attach point sends
/// the final lifetime-0 RAs and then goes quiet. `eth1`'s IPv6 link-local
/// address is the kernel's; a tentative one only delays the first RA by the
/// daemon's one-second retry.
pub async fn radv(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let sent = pat("router-advertisement-sent", &[kv("interface", "eth1")]);
    let foreign = pat("foreign-router-advertisement", &[kv("interface", "eth1")]);
    let sent_managed = pat(
        "router-advertisement-sent",
        &[kv("interface", "eth1"), kv("managed", "true")],
    );
    let foreign_managed = pat(
        "foreign-router-advertisement",
        &[kv("interface", "eth1"), kv("managed", "true")],
    );
    let final_ra = pat("router-advertisement-final", &[kv("interface", "eth1")]);
    let foreign_final = pat(
        "foreign-router-advertisement",
        &[kv("interface", "eth1"), kv("lifetime", "0")],
    );
    let profile = |extra: &[&str]| {
        let mut f = vec![
            "--ra-profile",
            "lan",
            "--ra-interface",
            "eth1",
            "--ra-prefix",
            "2001:db8:1::/64",
            "--ra-rdnss",
            "2001:db8::53",
        ];
        f.extend_from_slice(extra);
        strings(&f)
    };
    let (sent_a, sent_b) = (a.events.cursor(), b.events.cursor());

    w.link_veths().await?;
    a.provision(&profile(&[])).await?;
    b.provision(&profile(&[])).await?;

    log("waiting for both routers to send and to hear a Router Advertisement over the veth");
    a.wait_pat(sent_a, &sent, 60).await?;
    b.wait_pat(sent_b, &sent, 60).await?;
    a.wait_pat(sent_a, &foreign, 60).await?;
    b.wait_pat(sent_b, &foreign, 60).await?;

    // A profile edit re-advertises at once, without final RAs.
    let (managed_a, managed_b) = (a.events.cursor(), b.events.cursor());
    a.provision(&profile(&["--ra-managed"])).await?;
    a.wait_pat(managed_a, &sent_managed, 20).await?;
    b.wait_pat(managed_b, &foreign_managed, 20).await?;
    a.assert_no_pat(managed_a, &final_ra)
        .map_err(|e| anyhow::anyhow!("router-a sent final RAs for a mere M-flag change: {e}"))?;

    // #1586: the REST view agrees with what was sent and heard.
    for r in [a, b] {
        let link = radv_eth1(r)
            .await?
            .with_context(|| format!("{}: no eth1 in router advertisements", r.name()))?;
        if link.profile != "lan"
            || link.prefixes.len() != 1
            || link.prefixes[0].prefix.to_string() != "2001:db8:1::/64"
            || link.rdnss.len() != 1
            || link.rdnss[0].address.to_string() != "2001:db8::53"
        {
            bail!(
                "{}: advertisement does not show the profile: {link:?}",
                r.name()
            );
        }
        if link.managed != (r.name() == "router-a") {
            bail!("{}: managed flag wrong in {link:?}", r.name());
        }
        if link.last_ra_age_secs.is_none() {
            bail!("{}: no last RA age in {link:?}", r.name());
        }
        if !link
            .foreign_routers
            .iter()
            .any(|f| f.source.segments()[0] == 0xfe80)
        {
            bail!("{}: no link-local foreign router in {link:?}", r.name());
        }
        let stats = radv_eth1_stats(r).await?;
        if stats.ras_unsolicited + stats.ras_solicited < 1 || stats.ra_received < 1 {
            bail!("{}: counters empty: {stats:?}", r.name());
        }
    }

    // #1842 RA-2 (RFC 4191 s2.2): high preference is heard, but with router
    // lifetime 0 the RA carries preference 00 whatever the profile says.
    a.provision(&profile(&["--ra-high-preference"])).await?;
    radv_heard_by_b(b, |l, p| {
        l > 0 && p == nos_proto::schema::RaPreference::High
    })
    .await?;
    a.provision(&profile(&[
        "--ra-high-preference",
        "--ra-router-lifetime",
        "0",
    ]))
    .await?;
    radv_heard_by_b(b, |l, p| {
        l == 0 && p == nos_proto::schema::RaPreference::Medium
    })
    .await?;

    // Detaching the profile: three final RAs, router-b sees lifetime 0, then silence.
    let heard_final = b.events.cursor();
    let detach = a.events.cursor();
    a.provision(&strings(&["--clear-ra-profile", "--ra-interface", "eth1"]))
        .await?;
    a.wait_pat(detach, &final_ra, 20).await?;
    let after_first_final = a.events.cursor();
    a.wait_n_pat(detach, &final_ra, 3, 20).await?;
    b.wait_pat(heard_final, &foreign_final, 20).await?;
    // The link task ends after its third final RA (`radv-link-stopped`): one daemon's
    // events are in one queue, so a later unsolicited RA would sit before it.
    a.wait_pat(
        detach,
        pat("radv-link-stopped", &[kv("interface", "eth1")]),
        20,
    )
    .await?;
    a.assert_no_pat(after_first_final, &sent)?;
    if radv_eth1(a).await?.is_some() {
        bail!("router-a still lists eth1 after the profile was detached");
    }
    Ok(())
}

/// Waits up to 30 s until the first foreign router on `r`'s eth1 satisfies `ok(lifetime, preference)`.
async fn radv_heard_by_b(
    r: &Router,
    ok: impl Fn(u16, nos_proto::schema::RaPreference) -> bool,
) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!(
            "{}: the peer's RA never showed the expected lifetime/preference",
            r.name()
        ),
        || async {
            let heard = radv_eth1(r).await?.and_then(|l| {
                l.foreign_routers
                    .first()
                    .map(|f| (f.router_lifetime, f.preference))
            });
            if heard.is_some_and(|(l, p)| ok(l, p)) {
                return Ok(Some(()));
            }
            Ok(None::<()>)
        },
    )
    .await
}

/// `eth1`'s entry of `GET /v1/ipv6/router-advertisements`, if it advertises.
async fn radv_eth1(r: &Router) -> anyhow::Result<Option<nos_proto::RadvLinkAdvertisement>> {
    let body = r
        .rest_expect(Method::GET, "/v1/ipv6/router-advertisements", None, 200)
        .await?;
    let rows: Vec<nos_proto::RadvLinkAdvertisement> = serde_json::from_str(&body)?;
    Ok(rows.into_iter().find(|s| s.interface == "eth1"))
}

/// `eth1`'s row of `GET /v1/ipv6/router-advertisements/statistics`.
async fn radv_eth1_stats(r: &Router) -> anyhow::Result<nos_proto::RadvLinkStats> {
    let body = r
        .rest_expect(
            Method::GET,
            "/v1/ipv6/router-advertisements/statistics",
            None,
            200,
        )
        .await?;
    let rows: Vec<nos_proto::RadvLinkStats> = serde_json::from_str(&body)?;
    rows.into_iter()
        .find(|s| s.interface == "eth1")
        .with_context(|| format!("{}: no eth1 row in radv statistics: {body}", r.name()))
}

async fn lldp_tagged(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    let learned = |port: &str| {
        pat(
            "lldp-neighbor-learned",
            &[kv("interface", "eth1"), kv("port_id", port)],
        )
    };
    let (base_tagged, base_ctl) = (a.events.cursor(), a.events.cursor());
    w.dock
        .in_netns(
            PYTHON_HELPER_IMAGE,
            "router-b",
            &["python3", "-c", include_str!("lldp_tagged.py")],
        )
        .await?;
    // The untagged copy follows the tagged one on the same socket: it is the marker.
    a.wait_pat(base_ctl, learned("untagged-ctl"), 15).await?;
    a.assert_no_pat(base_tagged, learned("tagged-vlan"))
        .map_err(|e| {
            anyhow::anyhow!("router-a learned an 802.1Q-tagged LLDPDU on eth1 (#690): {e}")
        })?;
    Ok(())
}

async fn lldp_org_tlvs(w: &World) -> anyhow::Result<()> {
    let host = |name: &str, extra: &[&str]| {
        let mut f = vec!["--hostname", name];
        f.extend_from_slice(extra);
        strings(&f)
    };
    let (a, b) = (w.a()?, w.b()?);
    // A switching-profile port with a jumbo MTU: the Bridge bit, Maximum
    // Frame Size (MTU + 18) and one VLAN Name per dot1q member. The link
    // restarts on the change (shutdown frame, then a fresh "learned").
    let trunk = [
        ("capabilities", "bridge,router"),
        ("max_frame_size", "9018"),
        ("vlans", "100:bd1"),
        ("aggregation", "-"),
        ("med", "-"),
    ];
    let base = b.events.cursor();
    a.provision(&host(
        "router-a",
        &[
            "--link-interface",
            "eth1",
            "--mtu",
            "9000",
            "--switching-profile",
            "sp1",
            "--switching-profile-member",
            "bd1:100",
        ],
    ))
    .await?;
    b.events
        .next(
            base,
            "router-a learned with the trunk TLVs",
            60,
            learned_is("eth1", &trunk),
        )
        .await?;

    // A port-aggregate member, enslaved first so the very first LLDPDU
    // already carries the bond's ifIndex (only non-zero is checked: it
    // depends on how many links the container created before).
    let bond = [
        "--port-aggregate",
        "po-lldp",
        "--enslave-interface-into-port-aggregate",
        "eth2",
    ];
    let enslaved = pat(
        "enslaved-interface-to-bond",
        &[kv("interface", "eth2"), kv("bond", "")],
    );
    let base = a.events.cursor();
    a.provision(&host("router-a", &bond)).await?;
    a.wait_pat(base, &enslaved, 60).await?;
    let member = [
        ("max_frame_size", "1518"),
        ("vlans", ""),
        ("aggregation", "re:enabled/[1-9][0-9]*"),
        ("med", "-"),
    ];
    let base = b.events.cursor();
    a.provision(&host("router-a", &["--lldp-transmit-interface", "eth2"]))
        .await?;
    b.provision(&host("router-b", &["--lldp-receive-interface", "eth2"]))
        .await?;
    b.events
        .next(
            base,
            "router-a learned on the bond member",
            60,
            learned_is("eth2", &member),
        )
        .await?;

    // Back to the base state the rest of the phase expects.
    let plain = [
        ("capabilities", "router"),
        ("max_frame_size", "1518"),
        ("vlans", ""),
        ("aggregation", "-"),
        ("med", "-"),
    ];
    let base = b.events.cursor();
    let mut undo = bond.to_vec();
    undo.extend([
        "--delete-port-aggregate",
        "--no-lldp-transmit-interface",
        "eth2",
        "--link-interface",
        "eth1",
        "--clear-mtu",
        "--delete-switching-profile",
    ]);
    a.provision(&host("router-a", &undo)).await?;
    b.provision(&host("router-b", &["--no-lldp-receive-interface", "eth2"]))
        .await?;
    b.events
        .next(
            base,
            "router-a learned in the base state",
            60,
            learned_is("eth1", &plain),
        )
        .await
        .map(drop)
}

/// LLDP-MED transmit (#1572): router-a's `eth1` advertises a profile with
/// `advertise-always` and router-b renders it; without `advertise-always` the
/// gate stays closed, because router-b has no MED profile and so never sends
/// MED Capabilities. Every change restarts router-a's link, so router-b
/// relearns (a `New` neighbor is the only one logged as `learned`).
async fn lldp_med(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let med = [(
        "med",
        "re:.*network-connectivity.*voice:vlan=100t/p5/dscp46.*elin:4155550100.*power:pse/primary/low/15\\.4W.*",
    )];
    let none = [("med", "-")];
    let host = |extra: &[&str]| {
        let mut f = vec!["--hostname", "router-a", "--link-interface", "eth1"];
        f.extend_from_slice(extra);
        strings(&f)
    };
    let policy = [
        "--lldp-med-policy",
        "voice:100:5:46:tagged",
        "--lldp-med-poe",
        "primary:low:154",
        "--lldp-med-elin",
        "4155550100",
    ];
    let with = |name: &'static str, always: bool| {
        let mut f = vec!["--lldp-med-profile", name];
        f.extend_from_slice(&policy);
        if always {
            f.push("--lldp-med-advertise-always");
        }
        f
    };

    log("lldp-med: advertise-always profile on router-a's eth1");
    let base = b.events.cursor();
    a.provision(&host(&with("e2e-always", true))).await?;
    b.events
        .next(
            base,
            "router-a learned with MED",
            60,
            learned_is("eth1", &med),
        )
        .await?;
    // #1840: MED comes with the 802.3 MAC/PHY TLV (static "unknown").
    let body = b
        .rest_expect(Method::GET, "/v1/lldp/neighbors", None, 200)
        .await?;
    anyhow::ensure!(
        body.contains("\"mac_phy\":{") || body.contains("\"mac_phy\": {"),
        "no mac_phy from router-a with MED: {body}"
    );

    log("lldp-med: detaching the profile, router-b relearns without MED");
    let base = b.events.cursor();
    a.provision(&host(&["--no-lldp-med-profile"])).await?;
    b.events
        .next(
            base,
            "router-a learned without MED",
            60,
            learned_is("eth1", &none),
        )
        .await?;

    log("lldp-med: gated profile, router-b is not MED so nothing is sent");
    let base = b.events.cursor();
    a.provision(&host(&with("e2e-gated", false))).await?;
    b.events
        .none_before(
            base,
            "router-a learned without MED",
            60,
            learned_is("eth1", &med),
            learned_is("eth1", &none),
        )
        .await?;

    let base = b.events.cursor();
    a.provision(&host(&["--no-lldp-med-profile"])).await?;
    b.events
        .next(
            base,
            "router-a learned without MED",
            60,
            learned_is("eth1", &none),
        )
        .await
        .map(drop)
}

/// `eth1`'s row of `GET /v1/lldp/statistics`.
async fn lldp_eth1_stats(r: &Router) -> anyhow::Result<nos_proto::LldpLinkStats> {
    let body = r
        .rest_expect(Method::GET, "/v1/lldp/statistics", None, 200)
        .await?;
    let rows: Vec<nos_proto::LldpLinkStats> = serde_json::from_str(&body)?;
    rows.into_iter()
        .find(|s| s.interface == "eth1")
        .with_context(|| format!("{}: no eth1 row in lldp statistics: {body}", r.name()))
}

pub async fn switching(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let a_start = a.events.cursor();
    a.provision(&[
        "--switching-profile",
        "sp1",
        "--switching-profile-member",
        "bd1:100",
        "--switching-profile-member",
        "bd2:200",
    ])
    .await?;
    // Bridge ids are allocated once per name and never freed: after earlier phases in
    // the same lab `bd1` is not `br1` (a shuffled order, #2035). Read the names back.
    let created = |d: &str| pat("created-broadcast-domain-bridge", &[kv("domain", d)]);
    a.wait_pat(a_start, created("bd1"), 90).await?;
    a.wait_pat(a_start, created("bd2"), 90).await?;
    let bridge_of = |d: &str| {
        a.last_ms_field(
            "created-broadcast-domain-bridge",
            &[kv("domain", d)],
            "bridge",
        )
        .unwrap_or_default()
    };
    let (br1, br2) = (bridge_of("bd1"), bridge_of("bd2"));
    a.wait_ms(
        a_start,
        "created-vlan-sub-interface",
        &[
            ("interface".to_string(), "eth0".to_string()),
            ("sub_interface".to_string(), "eth0.100".to_string()),
            ("tag".to_string(), "100".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_ms(
        a_start,
        "created-vlan-sub-interface",
        &[
            ("interface".to_string(), "eth0".to_string()),
            ("sub_interface".to_string(), "eth0.200".to_string()),
            ("tag".to_string(), "200".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "enslaved-interface-to-bridge",
            &[kv("interface", "eth0.100"), kv("bridge", &br1.clone())],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "enslaved-interface-to-bridge",
            &[kv("interface", "eth0.200"), kv("bridge", &br2.clone())],
        ),
        60,
    )
    .await?;

    a.provision(&["--delete-switching-profile"]).await?;
    a.wait_pat(
        a_start,
        pat(
            "deleted-vlan-sub-interface",
            &[kv("interface", "eth0"), kv("sub_interface", "eth0.100")],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "deleted-vlan-sub-interface",
            &[kv("interface", "eth0"), kv("sub_interface", "eth0.200")],
        ),
        60,
    )
    .await?;
    switching_qinvni(a, &br1).await
}

/// #1589 Q-in-VNI: a domain with a `vni` and a member listing inner VLANs gets
/// a VLAN-aware bridge and a tagged VLAN table on the member's sub-link; the
/// driver reads the kernel table back (`bridge port vlans verified`). Dropping
/// a VLAN removes it, dropping them all turns filtering off. The data plane is
/// `evpn-qinvni`'s (#1569).
async fn switching_qinvni(a: &Router, br1: &str) -> anyhow::Result<()> {
    let cur = a.events.cursor();
    let base = [
        "--broadcast-domain",
        "bd1",
        "--evpn-vni",
        "1000",
        "--switching-profile",
        "sp1",
        "--switching-profile-member",
        "bd1:100",
    ];
    let with = |extra: &[&'static str]| -> Vec<&'static str> {
        base.iter().chain(extra).copied().collect()
    };
    a.provision(&with(&["--inner-vlan", "100", "--inner-vlan", "200"]))
        .await?;
    let verified = |vlans: &str| {
        pat(
            "bridge-port-vlans-verified",
            &[
                kv("bridge", br1),
                kv("port", "eth0.100"),
                kv("vlans", vlans),
            ],
        )
    };
    a.wait_ms(
        cur,
        "bridge-vlan-filtering-applied",
        &[
            ("domain".to_string(), "bd1".to_string()),
            ("bridge".to_string(), br1.to_string()),
            ("enabled".to_string(), "true".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_pat(cur, verified("[100, 200]"), 60).await?;
    // A second resync changes nothing.
    let (applied, filtering) = (
        pat("bridge-port-vlans-applied", &[]),
        pat("bridge-vlan-filtering-applied", &[]),
    );
    let second = a.events.cursor();
    absent_through_resync(a, second, &[&applied, &filtering]).await?;

    let removing = a.events.cursor();
    a.provision(&with(&["--remove-inner-vlan", "200"])).await?;
    a.wait_pat(removing, verified("[100]"), 60).await?;

    a.provision(&with(&["--remove-inner-vlan", "100"])).await?;
    a.wait_ms(
        cur,
        "bridge-vlan-filtering-applied",
        &[
            ("domain".to_string(), "bd1".to_string()),
            ("bridge".to_string(), br1.to_string()),
            ("enabled".to_string(), "false".to_string()),
        ],
        90,
    )
    .await?;

    a.provision(&["--delete-switching-profile"]).await?;
    a.provision(&["--broadcast-domain", "bd1", "--evpn-clear"])
        .await?;
    a.wait_pat(
        cur,
        pat(
            "deleted-vlan-sub-interface",
            &[kv("interface", "eth0"), kv("sub_interface", "eth0.100")],
        ),
        60,
    )
    .await
}

/// #326: with `spanning-tree mode` on, a trunk's new bridge port starts
/// Blocking and BPDU-trapped; turning STP off restores it.
pub async fn stp_failsafe(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let a_start = a.events.cursor();
    let port = "interface=eth0.100";
    // Two lines for the same step: the fail-safe one (no state from `nos-stpd`
    // yet), or the pushed state when `nos-stpd` won the race (#2017). The first
    // state written to the port must be Blocking either way.
    let states = pat("bridge-port-state", &[kv("interface", "eth0.100")]);
    a.provision(&[
        "--switching-profile",
        "sp1",
        "--switching-profile-member",
        "bd1:100",
        "--stp-mode",
        "rstp",
    ])
    .await?;
    let first = a
        .events
        .next(
            a_start,
            "first bridge port state of eth0.100",
            60,
            is(&states),
        )
        .await?;
    if ms_field(&first.ev, "state") != "Blocking" {
        bail!("{port} did not start Blocking: {:?}", first.ev.kind);
    }
    a.wait_ms(
        a_start,
        "bpdu-trap-installed",
        &[crate::events::split_kv(port)],
        90,
    )
    .await?;
    let restored = a.events.cursor();
    let removed = a.events.cursor();
    a.provision(&["--stp-mode", "disabled"]).await?;
    a.wait_pat(
        restored,
        pat(
            "bridge-port-forwarding-restored",
            &[kv("interface", "eth0.100")],
        ),
        30,
    )
    .await?;
    a.wait_pat(
        removed,
        pat("bpdu-trap-removed", &[kv("interface", "eth0.100")]),
        30,
    )
    .await?;

    a.provision(&["--delete-switching-profile"]).await?;
    a.wait_pat(
        a_start,
        pat(
            "deleted-vlan-sub-interface",
            &[kv("interface", "eth0"), kv("sub_interface", "eth0.100")],
        ),
        60,
    )
    .await?;
    a.established().await
}

/// `GET /v1/spanning-tree` (#328).
pub(super) async fn stp_summary(r: &Router) -> anyhow::Result<nos_proto::StpSummary> {
    let body = r
        .rest_expect(Method::GET, "/v1/spanning-tree", None, 200)
        .await?;
    Ok(serde_json::from_str(&body)?)
}

/// Waits until `r` has sent or received `n` more BPDUs (the sum of every `in_*`/`out_*_bpdu`
/// counter of its CIST rows: a hello per port): the daemon's own protocol clock (#2035).
/// `secs` is only the failure bound.
async fn wait_bpdus(r: &Router, n: u64, secs: u64) -> anyhow::Result<()> {
    let sent = || async {
        let body = r
            .rest_expect(Method::GET, "/v1/spanning-tree/counters", None, 200)
            .await?;
        let rows: serde_json::Value = serde_json::from_str(&body)?;
        let mut total = 0;
        for row in rows.as_array().into_iter().flatten() {
            let c: nos_proto::StpPortCounters = serde_json::from_value(row["counters"].clone())?;
            total += c.out_config_bpdu
                + c.out_tcn_bpdu
                + c.out_rstp_bpdu
                + c.out_mst_bpdu
                + c.in_config_bpdu
                + c.in_tcn_bpdu
                + c.in_rstp_bpdu
                + c.in_mst_bpdu;
        }
        anyhow::Ok(total)
    };
    let base = sent().await?;
    crate::poll::until(secs, &format!("{}: {n} BPDUs sent", r.name()), || async {
        Ok((sent().await? >= base + n).then_some(()))
    })
    .await
}

/// Quiet on protocol time (#2035): after `n` more BPDUs, fails when an event `bad` accepts
/// came since `from`. `secs` is only the failure bound.
async fn quiet_over_bpdus(
    r: &Router,
    from: crate::events::Cursor,
    n: u64,
    secs: u64,
    bad: impl Fn(&nos_proto::TelemetryEvent) -> bool,
) -> anyhow::Result<()> {
    wait_bpdus(r, n, secs).await?;
    let seen = r.events.count_since(from, bad);
    anyhow::ensure!(
        seen == 0,
        "{}: {seen} unexpected events over {n} BPDUs",
        r.name()
    );
    Ok(())
}

/// `GET /v1/spanning-tree/counters` (#323): the CIST row of `port`.
async fn stp_counters(r: &Router, port: &str) -> anyhow::Result<nos_proto::StpPortCounters> {
    let body = r
        .rest_expect(Method::GET, "/v1/spanning-tree/counters", None, 200)
        .await?;
    let rows: serde_json::Value = serde_json::from_str(&body)?;
    let row = rows
        .as_array()
        .and_then(|a| a.iter().find(|r| r["tree"] == "cist" && r["port"] == port))
        .ok_or_else(|| anyhow::anyhow!("no counters row for {port}: {body}"))?;
    Ok(serde_json::from_value(row["counters"].clone())?)
}

/// The last STP lines of `r`'s log, for failure messages (#1188).
fn stp_log_tail(r: &Router) -> String {
    let p = r"port role changed\|port state changed\|root bridge changed\|port carrier\|topology change";
    format!("{} log tail:\n{}", r.name(), r.logs.tail(p, 30).join("\n"))
}

/// Router-b's (root, alternate) ports from its REST summary, polled up to
/// 10s until it shows exactly one of each (#1188: not from the last role log
/// line, which can be stale while the tree is still settling).
async fn stp_b_roles(b: &Router) -> anyhow::Result<(&'static str, &'static str)> {
    let roles = crate::poll::until(
        10,
        "router-b has one root and one alternate port",
        || async {
            let sb = stp_summary(b).await?;
            let role = |p: &str| sb.ports.iter().find(|x| x.name == p).map(|x| x.role);
            Ok(match (role("eth1"), role("eth2")) {
                (Some(StpRole::Root), Some(StpRole::Alternate)) => Some(("eth1", "eth2")),
                (Some(StpRole::Alternate), Some(StpRole::Root)) => Some(("eth2", "eth1")),
                _ => None,
            })
        },
    )
    .await;
    roles.map_err(|e| anyhow::anyhow!("{e:#}\n{}", stp_log_tail(b)))
}

/// Polls until the four STP ports (both routers' `eth1`/`eth2`) hold exactly
/// one `Discarding` and three `Forwarding`, and still do after six more BPDUs on each router
/// (the protocol's own clock). The states come from `GET /v1/spanning-tree`, not the last log
/// line (#1251: a port that stays `Discarding` looked the same as one that never got its
/// `Forwarding`).
async fn stp_settle(routers: [&Router; 2], secs: u64) -> anyhow::Result<()> {
    let one_blocking = || async {
        let mut states = Vec::new();
        for r in routers {
            let s = stp_summary(r).await?;
            for p in ["eth1", "eth2"] {
                states.push(
                    s.ports
                        .iter()
                        .find(|x| x.name == p)
                        .map(|x| format!("{:?}", x.state)),
                );
            }
        }
        let n = |want: &str| {
            states
                .iter()
                .filter(|s| s.as_deref() == Some(want))
                .map(|_| 1_usize)
                .sum::<usize>()
        };
        anyhow::Ok((
            (n("Discarding") == 1 && n("Forwarding") == 3).then_some(()),
            format!("{states:?}"),
        ))
    };
    let settled = crate::poll::until(
        secs,
        "spanning tree settles on one blocking port",
        || async { Ok(one_blocking().await?.0) },
    )
    .await;
    let held = async {
        settled?;
        for r in routers {
            wait_bpdus(r, 6, 60).await?;
        }
        let (ok, last) = one_blocking().await?;
        anyhow::ensure!(ok.is_some(), "the settled tree moved again: {last}");
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = held {
        let mut diag = Vec::new();
        for r in routers {
            let ports = stp_summary(r).await.map(|s| s.ports);
            diag.push(format!("{ports:?}\n{}", stp_log_tail(r)));
        }
        let diag = diag.join("\n");
        bail!("spanning tree did not settle on one blocking port in {secs}s: {e:#}\n{diag}")
    }
    Ok(())
}

/// #327: `nos-stpd` runs RSTP over the two parallel veth links of one
/// domain: one root, one blocking port, no BPDU storm, sub-second failover
/// on a cut link, and reconvergence when it comes back.
pub async fn stp(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let routers = [a, b];
    let state = |p: &str, st: &str| pat("port-state-changed", &[kv("port", p), kv("state", st)]);

    w.link_veths().await?;
    // One profile per link, both holding the same untagged domain. Every
    // provision must repeat `--stp-mode rstp`: unset means disabled.
    for r in routers {
        r.provision(&[
            "--link-interface",
            "eth2",
            "--switching-profile",
            "stp-sp2",
            "--switching-profile-member",
            "stp-d:untagged",
        ])
        .await?;
        let mut on = strings(&[
            "--link-interface",
            "eth1",
            "--switching-profile",
            "stp-sp1",
            "--switching-profile-member",
            "stp-d:untagged",
            "--stp-mode",
            "rstp",
        ]);
        if r.name() == "router-a" {
            on.extend(strings(&["--stp-priority", "4096"]));
        }
        r.provision(&on).await?;
    }

    log("waiting for one root bridge and exactly one blocking port");
    stp_settle(routers, 60).await?;
    // #328, #1765: the root from `GET /v1/spanning-tree` on both routers, not
    // from the last `root bridge changed` line.
    let (sa, sb) = (stp_summary(a).await?, stp_summary(b).await?);
    if !sa.root_id.starts_with("1000.") {
        bail!("the root is not router-a (priority 4096): {sa:?}");
    }
    if !sa.enabled || sa.root_id != sb.root_id || sa.root_id != sa.bridge_id {
        bail!("summaries disagree on the root (router-a has priority 4096): {sa:?} vs {sb:?}");
    }
    if sa.root_port.is_some() || sb.root_port.is_none() {
        bail!("only router-b has a root port: {sa:?} vs {sb:?}");
    }
    let blocked = sa
        .ports
        .iter()
        .chain(&sb.ports)
        .filter(|p| p.role == StpRole::Alternate && p.state == StpState::Discarding)
        .map(|_| 1_usize)
        .sum::<usize>();
    if blocked != 1 || sa.ports.len() != 2 || sb.ports.len() != 2 {
        bail!("want exactly one alternate/discarding port: {sa:?} vs {sb:?}");
    }

    // No BPDU storm: a hello is 2s, so a 10s summary is ~5 per port.
    for r in routers {
        for p in ["eth1", "eth2"] {
            let cur = r.events.cursor();
            let rx = r
                .events
                .next(
                    cur,
                    "bpdu rx summary",
                    15,
                    is(&pat("bpdu-rx", &[kv("port", p)])),
                )
                .await?;
            let n: u32 = ms_field(&rx.ev, "count").parse()?;
            log(format!("{}: {p} received {n} BPDUs in 10s", r.name()));
            if n >= 20 {
                bail!("{}: {p} received {n} BPDUs in 10s (storm?)", r.name());
            }
        }
    }

    // Cut router-b's root port; its alternate must take over within 1s of
    // the carrier loss, both lines from router-b's own log.
    let (root_if, alt_if) = stp_b_roles(b).await?;
    let takeover = state(alt_if, "Forwarding");
    let lost = pat("port-carrier-lost", &[kv("port", root_if)]);
    let base_takeover = b.events.cursor();
    // #323: the change shows in the logs of both routers, and in the counters.
    let tc = pat("topology-change", &[]);
    let tc_rx = pat("topology-change", &[kv("cause", "received")]);
    let (tc_b, tc_a) = (b.events.cursor(), a.events.cursor());
    let counters_before = stp_counters(b, alt_if).await?;
    log(format!(
        "cutting router-b {root_if}; {alt_if} must take over"
    ));
    let up = pat("port-carrier-up", &[kv("port", root_if)]);
    let base_up = b.events.cursor();
    w.set_link("router-b", root_if, false).await?;
    let took = b
        .events
        .next(base_takeover, "takeover Forwarding", 10, is(&takeover))
        .await?;
    let cut = b
        .events
        .next(base_takeover, "carrier lost", 10, is(&lost))
        .await?;
    // Both events are `nos-stpd`'s own, stamped by its clock: under one second.
    let ms = took.ev.emitted_ms.saturating_sub(cut.ev.emitted_ms);
    anyhow::ensure!(
        ms < 1000,
        "router-b: {alt_if} took {ms} ms to take over after the carrier loss"
    );
    // #1188: `nos-interfaced`'s 10s re-apply tick (#615) sets the cut link
    // admin-up again, at a per-run phase offset. If it landed before this
    // read, `root_if` is Root again and the summary can no longer show the
    // takeover (a poll would not help); the Forwarding line proved it.
    let sb = stp_summary(b).await?;
    let took_over = sb.ports.iter().find(|p| p.name == alt_if);
    let ok = took_over.is_some_and(|p| p.role == StpRole::Root && p.state == StpState::Forwarding)
        && sb.root_port.as_deref() == Some(alt_if);
    if !ok {
        if b.count_pat(base_up, &up) == 0 {
            bail!(
                "router-b's {alt_if} should be the forwarding root port: {sb:?}\n{}",
                stp_log_tail(b)
            );
        }
        log(format!(
            "router-b: {root_if} re-upped before the summary read; takeover proven by the log"
        ));
    }

    // #323: topology-change tracking, RFC 4318 counters and the REST paths.
    b.wait_pat(tc_b, &tc, 15).await?;
    a.wait_pat(tc_a, &tc_rx, 15).await?;
    let sb = stp_summary(b).await?;
    if sb.topology.count == 0 || sb.topology.last_port.is_none() || sb.topology.last_cause.is_none()
    {
        bail!(
            "router-b logged a topology change but reports none: {:?}",
            sb.topology
        );
    }
    // The counters grow with the BPDUs: wait for them, not for a window.
    crate::poll::until(60, "router-b counters grow", || async {
        let c = stp_counters(b, alt_if).await?;
        Ok((c.in_rstp_bpdu > counters_before.in_rstp_bpdu
            && c.out_rstp_bpdu > counters_before.out_rstp_bpdu
            && c.forward_transitions > counters_before.forward_transitions)
            .then_some(c))
    })
    .await
    .map_err(|e| {
        anyhow::anyhow!("router-b {alt_if} counters did not grow from {counters_before:?}: {e:#}")
    })?;
    b.rest_expect(Method::GET, "/v1/spanning-tree/instance/999", None, 404)
        .await?;

    // The link comes back: reconverge to exactly one blocking port.
    w.set_link("router-b", root_if, true).await?;
    stp_settle(routers, 60).await?;

    // No cleanup: the runner resets the lab before the next unit (#1763).
    stp_live_edit(w).await
}

/// #662: on the converged tree, router-a (the root) gets a port cost edit and
/// a new port that sorts before `eth1` (`eth05`), then loses it again. Each
/// is applied in place: no existing port leaves Forwarding, no rebuild is
/// logged, and router-b still sees the same designated Port Identifiers
/// (a renumbering would change them on the wire).
async fn stp_live_edit(w: &World) -> anyhow::Result<()> {
    let in_place = pat("spanning-tree-plan-updated-in-place", &[]);
    let discard = |e: &nos_proto::TelemetryEvent| {
        crate::events::milestone_matches(e, "port-state-changed", &[kv("state", "Discarding")])
            && matches!(ms_field(e, "port").as_str(), "eth1" | "eth2")
    };
    let (a, b) = (w.a()?, w.b()?);
    let designated = |s: &nos_proto::StpSummary| -> Vec<(String, String)> {
        s.ports
            .iter()
            .map(|p| (p.name.clone(), p.designated_port.clone()))
            .collect()
    };
    let before = designated(&stp_summary(b).await?);
    let rebuilt = a.events.cursor();
    let root_b = b.events.cursor();
    w.ensure_veth("eth05").await?;
    // router-b has no config for it, so nothing else brings its end up.
    w.set_link("router-b", "eth05", true).await?;

    // The same provision as the phase's, plus the edit; priority stays.
    let on = |extra: &[&str]| {
        let mut args = strings(&[
            "--link-interface",
            "eth1",
            "--switching-profile",
            "stp-sp1",
            "--switching-profile-member",
            "stp-d:untagged",
            "--stp-mode",
            "rstp",
            "--stp-priority",
            "4096",
        ]);
        args.extend(strings(extra));
        args
    };
    log("router-a: eth1 cost edit, applied in place");
    let in_place_cur = a.events.cursor();
    a.provision(&on(&[
        "--stp-profile-interface",
        "eth1",
        "--stp-profile-field",
        "cost=500",
    ]))
    .await?;
    a.wait_pat(in_place_cur, &in_place, 20).await?;

    log("router-a: new port eth05 (sorts before eth1), applied in place");
    let in_place_cur = a.events.cursor();
    a.provision(&strings(&[
        "--link-interface",
        "eth05",
        "--switching-profile",
        "stp-sp3",
        "--switching-profile-member",
        "stp-d:untagged",
        "--stp-mode",
        "rstp",
        "--stp-priority",
        "4096",
    ]))
    .await?;
    a.wait_pat(in_place_cur, &in_place, 20).await?;
    a.wait_pat(
        in_place_cur,
        pat(
            "port-state-changed",
            &[kv("port", "eth05"), kv("state", "Forwarding")],
        ),
        60,
    )
    .await?;
    let sa = stp_summary(a).await?;
    if sa.ports.len() != 3 {
        bail!("router-a should have three STP ports: {sa:?}");
    }

    log("router-a: eth05 removed again, applied in place");
    let in_place_cur = a.events.cursor();
    a.provision(&strings(&[
        "--link-interface",
        "eth05",
        "--delete-switching-profile",
        "--stp-mode",
        "rstp",
        "--stp-priority",
        "4096",
    ]))
    .await?;
    a.wait_pat(in_place_cur, &in_place, 20).await?;
    let sa = stp_summary(a).await?;
    if sa.ports.len() != 2 {
        bail!("router-a should be back to two STP ports: {sa:?}");
    }

    a.assert_no_ms(rebuilt, "spanning-tree-plan-applied", &[])?;
    quiet_over_bpdus(a, rebuilt, 6, 60, discard).await?;
    let root_changed = pat("root-bridge-changed", &[]);
    quiet_over_bpdus(b, root_b, 6, 60, is(&root_changed)).await?;
    let after = designated(&stp_summary(b).await?);
    if before != after {
        bail!("router-b sees other designated ports of router-a: {before:?} -> {after:?}");
    }
    a.provision(&on(&[
        "--stp-profile-interface",
        "eth1",
        "--stp-profile-field",
        "cost=",
    ]))
    .await?;
    w.unlink_veth("eth05").await;
    Ok(())
}

/// #319: router-b is the root, forced to 802.1D (`force-version stp`), router-a stays
/// RSTP. Router-a's ports fall back to STP when they hear its Config BPDUs,
/// the tree still settles on one blocking port (legacy Listening/Learning, so
/// ~30 s), `mcheck` sends router-a back to RSTP and a legacy peer pulls it
/// straight down again; once router-b is RSTP again `mcheck` sticks.
pub async fn stp_legacy(w: &mut World) -> anyhow::Result<()> {
    let to_stp = pat("port-migrated-to-STP", &[]);
    let to_rstp = pat("port-migrated-to-RSTP", &[]);
    let (a, b) = (w.a()?, w.b()?);
    let routers = [a, b];
    let (a_stp, b_stp) = (a.events.cursor(), b.events.cursor());

    w.link_veths().await?;
    for r in routers {
        r.provision(&[
            "--link-interface",
            "eth2",
            "--switching-profile",
            "stp-sp2",
            "--switching-profile-member",
            "stp-d:untagged",
        ])
        .await?;
        let mut on = strings(&[
            "--link-interface",
            "eth1",
            "--switching-profile",
            "stp-sp1",
            "--switching-profile-member",
            "stp-d:untagged",
            "--stp-mode",
            "rstp",
        ]);
        // Router-b (legacy) is the root: a non-designated 802.1D port sends
        // no Config BPDU, so a root b is what keeps feeding router-a (#1229).
        if r.name() == "router-b" {
            on.extend(strings(&[
                "--stp-priority",
                "4096",
                "--stp-force-version",
                "stp",
            ]));
        } else {
            // #839: the `stp` phase left router-a at 4096; an equal priority
            // makes the root a coin flip on the random MACs.
            on.extend(strings(&["--stp-priority", "32768"]));
        }
        r.provision(&on).await?;
    }

    // Both of router-a's ports hear Config BPDUs and fall back, router-b
    // never leaves STP.
    log("waiting for router-a to migrate both ports to STP");
    a.wait_pat(a_stp, &to_stp, 30).await?;
    for r in routers {
        let sum = stp_summary(r).await?;
        if sum.ports.len() != 2 {
            bail!("{}: want two spanning-tree ports: {sum:?}", r.name());
        }
    }
    if b.count_pat(b_stp, &to_stp) == 0 {
        bail!("router-b should have been forced to STP");
    }

    log("waiting for one root bridge and exactly one blocking port (legacy timers)");
    stp_settle(routers, 150).await?;
    let (sa, sb) = (stp_summary(a).await?, stp_summary(b).await?);
    let blocked = sa
        .ports
        .iter()
        .chain(&sb.ports)
        .filter(|p| p.role == StpRole::Alternate && p.state == StpState::Discarding)
        .map(|_| 1_usize)
        .sum::<usize>();
    if !sb.enabled || sb.root_id != sb.bridge_id || sa.root_id != sb.root_id || blocked != 1 {
        bail!("legacy tree: router-b must be root with one alternate port: {sa:?} vs {sb:?}");
    }
    for r in routers {
        for p in ["eth1", "eth2"] {
            let cur = r.events.cursor();
            let rx = r
                .events
                .next(
                    cur,
                    "bpdu rx summary",
                    15,
                    is(&pat("bpdu-rx", &[kv("port", p)])),
                )
                .await?;
            let n: u32 = ms_field(&rx.ev, "count").parse()?;
            if n >= 20 {
                bail!("{}: {p} received {n} BPDUs in 10s (storm?)", r.name());
            }
        }
    }

    // mcheck: back to RSTP, then the STP peer pulls the port down again.
    let mcheck = a.events.cursor();
    a.rest_expect(Method::POST, "/v1/spanning-tree/mcheck", None, 200)
        .await?;
    a.wait_pat(mcheck, &to_rstp, 10).await?;
    a.wait_pat(mcheck, &to_stp, 20).await?;
    a.rest_expect(
        Method::POST,
        "/v1/spanning-tree/port/not-a-port/mcheck",
        None,
        404,
    )
    .await?;

    // Router-b upgrades: the same mcheck now leaves router-a on RSTP.
    let rstp_base = a.events.cursor();
    b.provision(&[
        "--link-interface",
        "eth1",
        "--switching-profile",
        "stp-sp1",
        "--switching-profile-member",
        "stp-d:untagged",
        "--stp-mode",
        "rstp",
        "--stp-force-version",
        "rstp",
    ])
    .await?;
    a.rest_expect(Method::POST, "/v1/spanning-tree/mcheck", None, 200)
        .await?;
    a.wait_pat(rstp_base, &to_rstp, 30).await?;
    let stp_base = a.events.cursor();
    a.rest_expect(Method::POST, "/v1/spanning-tree/mcheck", None, 200)
        .await?;
    quiet_over_bpdus(a, stp_base, 10, 90, is(&to_stp)).await?;

    for r in routers {
        for iface in ["eth1", "eth2"] {
            r.provision(&["--link-interface", iface, "--delete-switching-profile"])
                .await?;
        }
    }
    w.unlink_veths().await;
    a.established().await?;
    b.established().await
}

/// Polls `GET /v1/spanning-tree` on `r` until `want` holds for `port`.
async fn stp_wait_port(
    r: &Router,
    port: &str,
    secs: u64,
    want: impl Fn(&nos_proto::StpPortInfo) -> bool,
) -> anyhow::Result<()> {
    crate::poll::until(
        secs,
        &format!("{}: {port} reaches the wanted state", r.name()),
        || async {
            let sum = stp_summary(r).await?;
            Ok(sum
                .ports
                .iter()
                .find(|p| p.name == port)
                .filter(|p| want(p))
                .map(drop))
        },
    )
    .await
}

/// One `stp-protections` provision of `eth1`: RSTP at `prio`, and on router-a
/// the `e2e-prot` profile with `fields` (`name=json`, empty value deletes).
/// Every provision repeats `--stp-mode rstp`: unset means disabled.
async fn stp_prot_provision(r: &Router, prio: &str, fields: &[&str]) -> anyhow::Result<()> {
    let mut args = strings(&[
        "--link-interface",
        "eth1",
        "--switching-profile",
        "stp-sp1",
        "--switching-profile-member",
        "stp-d:untagged",
        "--stp-mode",
        "rstp",
        "--stp-priority",
        prio,
    ]);
    if r.name() == "router-a" {
        args.extend(strings(&["--stp-profile-interface", "eth1"]));
        for f in fields {
            args.extend(strings(&["--stp-profile-field", f]));
        }
    }
    r.provision(&args).await
}

/// #320: port protections on the second link only (`eth1`; `eth0` is the
/// management/BGP path and is never err-disabled). Root guard holds router-a's
/// port Discarding while router-b is the better root; BPDU guard on an
/// `edge-port admin` port err-disables it on the first BPDU, and the recovery
/// timer, `clear` and removing the guard each bring it back.
pub async fn stp_protections(w: &mut World) -> anyhow::Result<()> {
    const CLEAR: &str = "/v1/spanning-tree/port/eth1/err-disabled/clear";
    let disabled = pat(
        "port-err-disabled",
        &[kv("port", "eth1"), kv("reason", "bpdu-guard")],
    );
    let recovered = pat("port-err-disabled-recovered", &[kv("port", "eth1")]);
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;

    // Router-b is the better root (4096): a root-guarded eth1 on router-a is
    // root-inconsistent and stays Discarding, router-a keeps believing it is
    // the root.
    log("root guard on router-a eth1, router-b is the better root");
    let inconsistent = a.events.cursor();
    stp_prot_provision(b, "4096", &[]).await?;
    stp_prot_provision(a, "32768", &["root-guard=true"]).await?;
    a.wait_pat(
        inconsistent,
        pat("port-root-inconsistent", &[kv("port", "eth1")]),
        40,
    )
    .await?;
    stp_wait_port(a, "eth1", 20, |p| {
        p.root_guard
            && p.root_inconsistent
            && p.role == StpRole::Alternate
            && p.state == StpState::Discarding
    })
    .await?;
    if stp_summary(a).await?.root_port.is_some() {
        bail!("a root-guarded port must not become router-a's root port");
    }
    log("root guard removed: eth1 becomes the root port");
    stp_prot_provision(a, "32768", &["root-guard=false"]).await?;
    stp_wait_port(a, "eth1", 40, |p| {
        !p.root_guard && p.role == StpRole::Root && p.state == StpState::Forwarding
    })
    .await?;

    // BPDU guard: eth1 is an admin edge port, router-b's first BPDU shuts it.
    log("bpdu guard (edge admin, recovery 5s) on router-a eth1");
    let guard_cur = a.events.cursor();
    stp_prot_provision(
        a,
        "32768",
        &[
            "edge-port=\"Admin\"",
            "bpdu-guard=true",
            "bpdu-guard-recovery=5",
        ],
    )
    .await?;
    a.wait_pat(guard_cur, &disabled, 40).await?;
    let first_down = a.events.cursor();
    stp_wait_port(a, "eth1", 3, |p| {
        p.err_disabled && p.err_recovery_secs.is_some()
    })
    .await?;
    // The recovery timer lifts it; router-b's BPDU shuts it again.
    a.wait_pat(first_down, &recovered, 15).await?;
    a.wait_pat(first_down, &disabled, 20).await?;

    // Recovery off: only `clear` (or removing the guard) lifts it.
    log("recovery off: manual clear");
    stp_prot_provision(a, "32768", &["bpdu-guard-recovery="]).await?;
    stp_wait_port(a, "eth1", 40, |p| {
        p.err_disabled && p.err_recovery_secs.is_none()
    })
    .await?;
    a.rest_expect(
        Method::POST,
        "/v1/spanning-tree/port/not-a-port/err-disabled/clear",
        None,
        404,
    )
    .await?;
    // A restarted nos-stpd must not release what nos-interfaced still holds
    // down (#697): the full (here: manual) recovery applies again.
    log("nos-stpd restart: the err-disabled port stays down");
    let applied = a.events.cursor();
    w.dock.kill_process("router-a", "nos-stpd").await?;
    // The plan is applied, then no release came before the apply is done (one daemon's
    // events keep their order).
    a.events
        .none_before(
            applied,
            "spanning-tree-apply-done",
            40,
            is(&recovered),
            is(&pat("spanning-tree-apply-done", &[])),
        )
        .await?;
    let body = a
        .rest_expect(Method::GET, "/v1/interfaces/eth1", None, 200)
        .await?;
    let iface: serde_json::Value = serde_json::from_str(&body)?;
    if iface["err_disabled"] != true {
        bail!("eth1 must still be err_disabled after the restart: {body}");
    }
    stp_wait_port(a, "eth1", 20, |p| {
        p.err_disabled && p.err_recovery_secs.is_none()
    })
    .await?;
    let cleared = a.events.cursor();
    a.rest_expect(Method::POST, CLEAR, None, 200).await?;
    a.wait_pat(cleared, &recovered, 10).await?;
    // The guard is still on, so router-b's next BPDU shuts it again.
    a.wait_pat(cleared, &disabled, 30).await?;

    // Removing the guard from the profile recovers the port at once.
    log("guard removed: the port comes back");
    let up = a.events.cursor();
    stp_prot_provision(a, "32768", &["bpdu-guard=false"]).await?;
    a.wait_pat(up, &recovered, 10).await?;
    stp_wait_port(a, "eth1", 40, |p| {
        !p.err_disabled && !p.bpdu_guard && p.role == StpRole::Root
    })
    .await?;

    // #1840: an `edge-port auto` port is guarded too, not only an operEdge one.
    log("bpdu guard on an auto edge port trips on router-b's BPDU");
    let down = a.events.cursor();
    stp_prot_provision(a, "32768", &["edge-port=\"Auto\"", "bpdu-guard=true"]).await?;
    a.wait_pat(down, &disabled, 40).await?;
    let up = a.events.cursor();
    stp_prot_provision(a, "32768", &["bpdu-guard=false"]).await?;
    a.wait_pat(up, &recovered, 10).await?;

    for r in [a, b] {
        r.provision(&[
            "--link-interface",
            "eth1",
            "--delete-switching-profile",
            "--stp-priority",
            "32768",
        ])
        .await?;
    }
    a.provision(&[
        "--stp-profile-interface",
        "eth1",
        "--stp-profile-detach",
        "--stp-priority",
        "32768",
    ])
    .await?;
    w.unlink_veths().await;
    a.established().await?;
    b.established().await
}

/// `GET /v1/spanning-tree/instance/<id>`.
pub(super) async fn mst_instance(r: &Router, id: u16) -> anyhow::Result<nos_proto::StpInstance> {
    let body = r
        .rest_expect(
            Method::GET,
            &format!("/v1/spanning-tree/instance/{id}"),
            None,
            200,
        )
        .await?;
    Ok(serde_json::from_str(&body)?)
}

/// Polls instance `id` on `r` until `want` holds twice in a row (a state that
/// merely passes through is not settled).
pub(super) async fn mst_wait(
    r: &Router,
    id: u16,
    secs: u64,
    want: impl Fn(&nos_proto::StpInstance) -> bool,
) -> anyhow::Result<nos_proto::StpInstance> {
    let stable = std::cell::Cell::new(0_u32);
    crate::poll::until(
        secs,
        &format!("{}: instance {id} settles as wanted", r.name()),
        || async {
            let Ok(i) = mst_instance(r, id).await else {
                return Ok(None);
            };
            if want(&i) {
                stable.set(stable.get() + 1);
                Ok((stable.get() >= 2).then_some(i))
            } else {
                stable.set(0);
                Ok(None)
            }
        },
    )
    .await
}

/// `GET /v1/spanning-tree/mst-config`.
pub(super) async fn mst_config(r: &Router) -> anyhow::Result<nos_proto::StpMst> {
    let body = r
        .rest_expect(Method::GET, "/v1/spanning-tree/mst-config", None, 200)
        .await?;
    Ok(serde_json::from_str(&body)?)
}

/// The state `nos-interfaced` last wrote to bridge port `link` on `r`:
/// `None` when it never wrote one (the port is still in its blocking
/// failsafe).
fn kernel_port_state(r: &Router, link: &str) -> Option<String> {
    r.last_ms_field("bridge-port-state", &[kv("interface", link)], "state")
}

/// Waits until `link` is blocked (`blocked`) or forwarding on `r`.
pub(super) async fn kernel_wait(
    r: &Router,
    link: &str,
    blocked: bool,
    secs: u64,
) -> anyhow::Result<()> {
    crate::poll::until(
        secs,
        &format!(
            "{}: {link} is {} in the kernel",
            r.name(),
            if blocked { "blocking" } else { "forwarding" }
        ),
        || async {
            let last = kernel_port_state(r, link);
            let ok = if blocked {
                last.as_deref().is_none_or(|s| s == "Blocking")
            } else {
                last.as_deref() == Some("Forwarding")
            };
            Ok(ok.then_some(()))
        },
    )
    .await
}

/// One `stp-mstp` provision of `eth1` on `r`: region `lab` at `revision`, the
/// trunk `mstp-sp1` into `mst-d1` (VLAN 10, MSTI 1) and `mst-d2` (VLAN 20,
/// MSTI 2). Router-a is the CIST root and the root of MSTI 1, router-b the
/// root of MSTI 2; the other router's `eth1` is expensive in the tree it is
/// not the root of, so MSTI 1 blocks router-b's `eth1` and MSTI 2 router-a's.
async fn mstp_provision(r: &Router, revision: u16) -> anyhow::Result<()> {
    mstp_provision_with(r, revision, &[]).await
}

/// [`mstp_provision`] plus `extra` flags, applied after the base (so a repeated
/// `--stp-mst-instance` or cost overrides it).
async fn mstp_provision_with(r: &Router, revision: u16, extra: &[&str]) -> anyhow::Result<()> {
    mstp_provision_region(r, "lab", revision, extra).await
}

/// [`mstp_provision_with`] for region `name`.
async fn mstp_provision_region(
    r: &Router,
    name: &str,
    revision: u16,
    extra: &[&str],
) -> anyhow::Result<()> {
    let a = r.name() == "router-a";
    let mut args = strings(&[
        "--link-interface",
        "eth1",
        "--switching-profile",
        "mstp-sp1",
        "--switching-profile-member",
        "mst-d1:10",
        "--switching-profile-member",
        "mst-d2:20",
        "--stp-mode",
        "mstp",
        "--stp-priority",
        if a { "4096" } else { "32768" },
        "--stp-region",
        &format!("{name}:{revision}"),
        "--stp-mst-instance",
        if a { "1:4096" } else { "1:32768" },
        "--stp-mst-instance",
        if a { "2:32768" } else { "2:4096" },
        "--stp-domain-instance",
        "mst-d1:1",
        "--stp-domain-instance",
        "mst-d2:2",
        "--stp-profile-interface",
        "eth1",
        "--stp-profile-mst-cost",
        if a { "2:100000" } else { "1:100000" },
    ]);
    args.extend(strings(extra));
    r.provision(&args).await
}

/// #321: MSTP over the two parallel veth links of the `stp` phase, two
/// domains (VLAN 10 in MSTI 1, VLAN 20 in MSTI 2). Both routers must compute
/// the same MST configuration digest and join one region; MSTI 1 then blocks
/// router-b's `eth1` and MSTI 2 router-a's, each only on its own domain's
/// `ethX.<tag>` bridge port in the kernel. A different `revision` on
/// router-b makes the ports boundary ports with a single CIST (the second
/// link blocked for both domains), restoring it rejoins the region.
pub async fn stp_mstp(w: &mut World) -> anyhow::Result<()> {
    /// router-b eth1 CIST cost: the external cost it logs toward router-a.
    const EXT_COST: &str = "1000";
    let rg_on = pat(
        "port-root-inconsistent",
        &[kv("port", "eth1"), kv("msti", "1")],
    );
    let rg_off = pat(
        "port-root-consistent",
        &[kv("port", "eth1"), kv("msti", "1")],
    );
    let boundary_pat = pat(
        "mst-boundary-port",
        &[kv("port", "eth1"), kv("reason", "name")],
    );
    let in_place_pat = pat("spanning-tree-plan-updated-in-place", &[]);
    let (a, b) = (w.a()?, w.b()?);
    let routers = [a, b];
    let phase_start = routers.map(|r| r.events.cursor());

    w.link_veths().await?;
    // router-a's fresh veths stay admin-down, but earlier phases leave a bare
    // `Interface eth1` behind, so `nos-interfaced` may already have raised
    // them: the raise itself is no anchor here (#355) and is proven by the
    // driver's kernel test (#338). router-b's are raised here so router-a's
    // ports have carrier the moment they come up (a carrierless bridge port is
    // DISABLED, so the kernel forwards on carrier with no state write to log
    // until the next resync).
    for iface in ["eth1", "eth2"] {
        w.set_link("router-b", iface, true).await?;
    }
    let enetdown = routers.map(|r| r.events.cursor());
    for r in routers {
        r.provision(&[
            "--link-interface",
            "eth2",
            "--switching-profile",
            "mstp-sp2",
            "--switching-profile-member",
            "mst-d1:10",
            "--switching-profile-member",
            "mst-d2:20",
        ])
        .await?;
        mstp_provision(r, 1).await?;
    }

    log("waiting for both routers to join one MST region");
    // State (#1765): both report region `lab` revision 1 and no boundary port
    // in MSTI 1 (a region mismatch makes every MSTI port a boundary port).
    for r in routers {
        r.wait_state("/v1/spanning-tree/mst-config", 40, |v| {
            v["region_name"] == "lab" && v["revision"] == 1
        })
        .await?;
        mst_wait(r, 1, 40, |i| {
            !i.ports.is_empty() && i.ports.iter().all(|p| !p.boundary)
        })
        .await?;
    }
    // One whole resync later: no ENETDOWN retry loop on the admin-down parents.
    for (r, base) in routers.iter().zip(enetdown) {
        let apply_failed = pat("interface-apply-failed", &[kv("error", "~Network is down")]);
        absent_through_resync(r, base, &[&apply_failed]).await?;
    }
    let (ca, cb) = (mst_config(a).await?, mst_config(b).await?);
    if ca.digest != cb.digest || ca.digest == "ac36177f50283cd4b83821d8ab26de62" {
        bail!("the routers must compute the same non-default digest: {ca:?} vs {cb:?}");
    }
    let vlans = |c: &nos_proto::StpMst, id: u16| {
        c.instances
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.vlans.clone())
    };
    if (vlans(&ca, 1), vlans(&ca, 2)) != (Some("10".into()), Some("20".into())) {
        bail!("instance to VLAN map is wrong: {ca:?}");
    }

    log("waiting for MSTI 1 to block router-b eth1 and MSTI 2 router-a eth1");
    let blocked = |name: &str| {
        let name = name.to_string();
        move |i: &nos_proto::StpInstance| {
            i.ports.iter().all(|p| !p.boundary)
                && i.ports.iter().any(|p| {
                    p.name == name
                        && p.role == StpRole::Alternate
                        && p.state == StpState::Discarding
                })
                && i.ports
                    .iter()
                    .any(|p| p.name != name && p.state == StpState::Forwarding)
        }
    };
    let b1 = mst_wait(b, 1, 90, blocked("eth1")).await?;
    let a2 = mst_wait(a, 2, 90, blocked("eth1")).await?;
    // Each router is the root of the other tree, and forwards everywhere there.
    // A root has no root port from the first sample: wait for its ports too.
    let a1 = mst_wait(a, 1, 30, |i| {
        i.root_port.is_none() && i.ports.iter().all(|p| p.state == StpState::Forwarding)
    })
    .await?;
    let b2 = mst_wait(b, 2, 30, |i| {
        i.root_port.is_none() && i.ports.iter().all(|p| p.state == StpState::Forwarding)
    })
    .await?;
    if a1.root_id != a1.bridge_id
        || b2.root_id != b2.bridge_id
        || b1.root_port.as_deref() != Some("eth2")
        || a2.root_port.as_deref() != Some("eth2")
    {
        bail!("wrong MSTI roots: {a1:?} {b1:?} {a2:?} {b2:?}");
    }
    if a1
        .ports
        .iter()
        .chain(&b2.ports)
        .any(|p| p.state != StpState::Forwarding)
    {
        bail!("the root of an instance forwards on every port: {a1:?} {b2:?}");
    }

    // The logs name the tree and domain, and the kernel state is per
    // domain-bridge port: MSTI 1's block is on VLAN 10 only.
    let discarding = |msti: &str, domain: &str| {
        pat(
            "msti-port-state-changed",
            &[
                kv("port", "eth1"),
                kv("msti", msti),
                kv("state", "Discarding"),
                kv("domains", domain),
            ],
        )
    };
    b.wait_pat(phase_start[1], discarding("1", "mst-d1"), 60)
        .await?;
    a.wait_pat(phase_start[0], discarding("2", "mst-d2"), 60)
        .await?;
    kernel_wait(b, "eth1.10", true, 30).await?;
    kernel_wait(b, "eth1.20", false, 30).await?;
    kernel_wait(b, "eth2.10", false, 30).await?;
    kernel_wait(a, "eth1.20", true, 30).await?;
    kernel_wait(a, "eth1.10", false, 30).await?;
    kernel_wait(a, "eth2.20", false, 30).await?;

    // The CIST still has one root (router-a) and a root port on router-b.
    let (sa, sb) = (stp_summary(a).await?, stp_summary(b).await?);
    if sa.root_id != sa.bridge_id || sa.root_id != sb.root_id || sb.root_port.is_none() {
        bail!("the CIST must be rooted at router-a: {sa:?} vs {sb:?}");
    }

    // Another region name splits the region (#1550): two regions, every MSTI
    // port a boundary port following the CIST, which blocks router-b's second
    // link for both domains. router-b is the regional root of its own region
    // and sees router-a (the CIST root) over one external link of cost
    // `EXT_COST`, internal cost 0; its CIST Root Port eth1 is Master in both
    // MSTIs and forwards like the CIST.
    log("region lab2 on router-b: two regions, one CIST");
    let bid = stp_summary(b).await?.bridge_id;
    let aid = stp_summary(a).await?.bridge_id;
    let boundary = routers.map(|r| r.events.cursor());
    let vec_pat = pat(
        "cist-regional-root-changed",
        &[
            kv("root", &aid),
            kv("regional-root", &bid),
            kv("external-cost", EXT_COST),
            kv("internal-cost", "0"),
        ],
    );
    let vector = b.events.cursor();
    let master = b.events.cursor();
    let split = ["--stp-profile-field", &format!("cost={EXT_COST}")];
    mstp_provision_region(b, "lab2", 1, &split).await?;
    for (r, base) in routers.iter().zip(boundary) {
        r.wait_pat(base, &boundary_pat, 40).await?;
    }
    if let Err(e) = b.wait_pat(vector, &vec_pat, 40).await {
        bail!("{e}; seen: {:?}", b.tail("cist regional root changed", 6));
    }
    a.wait_pat(
        phase_start[0],
        pat(
            "cist-regional-root-changed",
            &[
                kv("root", &aid),
                kv("regional-root", &aid),
                kv("external-cost", "0"),
                kv("internal-cost", "0"),
            ],
        ),
        40,
    )
    .await?;
    for id in ["1", "2"] {
        b.wait_pat(
            master,
            pat(
                "msti-port-role-changed",
                &[kv("port", "eth1"), kv("msti", id), kv("role", "Master")],
            ),
            40,
        )
        .await?;
    }
    // router-b hears router-a's BPDUs on both ports. router-a only learns of
    // the split where router-b still transmits: its alternate port is silent,
    // and since the revision edit is applied in place (#1123) no restart makes
    // it send, so only `eth1` is required there.
    for (r, only_eth1) in [(a, true), (b, false)] {
        for id in [1, 2] {
            mst_wait(r, id, 40, |i| {
                let mut ports = i.ports.iter().filter(|p| !only_eth1 || p.name == "eth1");
                ports.clone().map(|_| 1_usize).sum::<usize>() > 0 && ports.all(|p| p.boundary)
            })
            .await?;
        }
    }
    kernel_wait(b, "eth1.10", false, 40).await?;
    kernel_wait(b, "eth1.20", false, 40).await?;
    kernel_wait(b, "eth2.10", true, 40).await?;
    kernel_wait(b, "eth2.20", true, 40).await?;
    kernel_wait(a, "eth1.20", false, 40).await?;

    // Restoring the revision rejoins the region and the per-tree blocking.
    log("region lab again: the region is back");
    mstp_provision_with(b, 1, &["--stp-profile-field", "cost="]).await?;
    // `blocked` also requires no boundary port: the region is one again.
    mst_wait(b, 1, 90, blocked("eth1")).await?;
    mst_wait(a, 2, 90, blocked("eth1")).await?;
    kernel_wait(b, "eth1.10", true, 30).await?;
    kernel_wait(a, "eth1.20", true, 30).await?;

    // #1123: edits of router-b's MSTP plan are applied in place, instance by
    // instance; its CIST ports and MSTI 1's states and designated ports stay.
    let view = |i: &nos_proto::StpInstance| -> Vec<(String, String, String)> {
        i.ports
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    format!("{:?}", p.state),
                    p.designated_port.clone(),
                )
            })
            .collect()
    };
    let snapshot = || -> Vec<Option<String>> {
        ["eth1.10", "eth2.10", "eth1.20", "eth2.20"]
            .map(|l| kernel_port_state(b, l))
            .to_vec()
    };
    let cist = |s: &nos_proto::StpSummary| -> Vec<(String, String, String)> {
        s.ports
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    format!("{:?}", p.state),
                    p.designated_port.clone(),
                )
            })
            .collect()
    };
    let snap = || async {
        anyhow::Ok((
            cist(&stp_summary(b).await?),
            view(&mst_wait(b, 1, 30, |i| !i.ports.is_empty()).await?),
            snapshot(),
        ))
    };
    // #1251: the snapshot must be steady, so wait for both routers' port
    // states to stop changing first.
    // Six BPDUs per router (the protocol's own clock) per round.
    for _ in 0..12 {
        let from = routers.map(|r| r.events.cursor());
        for r in routers {
            wait_bpdus(r, 6, 60).await?;
        }
        let changed = |e: &nos_proto::TelemetryEvent| {
            crate::events::milestone_matches(e, "port-state-changed", &[])
                || crate::events::milestone_matches(e, "msti-port-state-changed", &[])
        };
        if routers
            .iter()
            .zip(from)
            .all(|(r, from)| r.events.count_since(from, changed) == 0)
        {
            break;
        }
    }
    let before = snap().await?;
    let rebuilt = b.events.cursor();

    log("router-b: MSTI 2 priority and MSTI 1 eth1 cost, applied in place");
    let in_place = b.events.cursor();
    let edits = [
        "--stp-mst-instance",
        "2:8192",
        "--stp-profile-mst-cost",
        "1:150000",
    ];
    mstp_provision_with(b, 1, &edits).await?;
    b.wait_pat(in_place, &in_place_pat, 20).await?;
    // 8192 plus the MSTID 2 as extension is `2002` in a bridge id (#1676).
    mst_wait(b, 2, 30, |i| i.bridge_id.starts_with("2002.")).await?;
    mst_wait(b, 1, 30, |i| {
        i.ports
            .iter()
            .any(|p| p.name == "eth1" && p.cost == 150_000)
    })
    .await?;

    log("router-b: a third instance, applied in place");
    let in_place = b.events.cursor();
    let mut with_3 = edits.to_vec();
    with_3.extend(["--stp-mst-instance", "3:8192"]);
    mstp_provision_with(b, 1, &with_3).await?;
    b.wait_pat(in_place, &in_place_pat, 20).await?;
    let t3 = mst_wait(b, 3, 60, |i| {
        !i.ports.is_empty() && i.ports.iter().all(|p| p.state == StpState::Forwarding)
    })
    .await?;
    if t3.root_id != t3.bridge_id {
        bail!("router-b should root its own MSTI 3: {t3:?}");
    }

    log("router-b: the third instance removed again, applied in place");
    let in_place = b.events.cursor();
    let mut without_3 = edits.to_vec();
    without_3.extend(["--stp-delete-mst-instance", "3"]);
    mstp_provision_with(b, 1, &without_3).await?;
    b.wait_pat(in_place, &in_place_pat, 20).await?;
    let ids: Vec<u16> = mst_config(b)
        .await?
        .instances
        .iter()
        .map(|i| i.id)
        .collect();
    if ids != [0, 1, 2] {
        bail!("router-b should be back to the CIST and MSTIs 1 and 2: {ids:?}");
    }

    b.assert_no_ms(rebuilt, "spanning-tree-plan-applied", &[])?;
    // The edits may re-elect for a moment: poll for the steady state to come
    // back (20s: two hello periods plus the 10s re-apply tick).
    let steady = crate::poll::until(
        20,
        "router-b's CIST and MSTI 1 are steady again",
        || async {
            let now = snap().await?;
            Ok((before == now).then_some(now))
        },
    )
    .await;
    let after = match steady {
        Ok(now) => now,
        Err(_) => snap().await?,
    };
    if before != after {
        let tail = b
            .logs
            .tail("bridge port state set\\|msti port state changed", 30)
            .join("\n");
        bail!("router-b's CIST or MSTI 1 moved: {before:?} -> {after:?}\n{tail}");
    }
    // Back to the base plan (also in place).
    mstp_provision(b, 1).await?;

    // #1594: root guard on router-b's CIST root port shows as
    // `root_inconsistent` in instance 0 only, and clears with the guard.
    log("router-b: root guard on eth1, instance view reports root_inconsistent");
    let rg_cur = b.events.cursor();
    // eth1 must win MSTI 1 for the guard to bite: a cheap internal cost.
    let on = [
        "--stp-profile-field",
        "root-guard=true",
        "--stp-profile-mst-cost",
        "1:1",
    ];
    mstp_provision_with(b, 1, &on).await?;
    mst_wait(b, 0, 40, |i| {
        i.ports
            .iter()
            .any(|p| p.name == "eth1" && p.root_inconsistent)
    })
    .await?;
    // #1544: the guard is per tree. router-a (4096) roots MSTI 1, so eth1's
    // MSTI 1 info is superior too (flag + `msti=1` log); router-b roots MSTI 2.
    mst_wait(b, 1, 40, |i| {
        i.ports
            .iter()
            .any(|p| p.name == "eth1" && p.root_inconsistent)
    })
    .await?;
    b.wait_pat(rg_cur, &rg_on, 20).await?;
    if mst_instance(b, 2)
        .await?
        .ports
        .iter()
        .any(|p| p.root_inconsistent)
    {
        bail!("router-b roots MSTI 2: it must not report root_inconsistent");
    }
    let rg_on2 = pat(
        "port-root-inconsistent",
        &[kv("port", "eth1"), kv("msti", "2")],
    );
    quiet_over_bpdus(b, rg_cur, 4, 60, is(&rg_on2)).await?;
    mstp_provision_with(b, 1, &["--stp-profile-field", "root-guard=false"]).await?;
    mst_wait(b, 0, 60, |i| i.ports.iter().all(|p| !p.root_inconsistent)).await?;
    mst_wait(b, 1, 60, |i| i.ports.iter().all(|p| !p.root_inconsistent)).await?;
    // No cleanup: the runner resets the lab before the next unit (#1763).
    b.wait_pat(rg_cur, &rg_off, 20).await
}

/// `GET /v1/spanning-tree/domain/<bd>`.
async fn pvst_domain(r: &Router, bd: &str) -> anyhow::Result<nos_proto::StpInstance> {
    let body = r
        .rest_expect(
            Method::GET,
            &format!("/v1/spanning-tree/domain/{bd}"),
            None,
            200,
        )
        .await?;
    Ok(serde_json::from_str(&body)?)
}

/// Polls domain `bd` on `r` until `want` holds twice in a row.
async fn pvst_wait(
    r: &Router,
    bd: &str,
    secs: u64,
    want: impl Fn(&nos_proto::StpInstance) -> bool,
) -> anyhow::Result<nos_proto::StpInstance> {
    let stable = std::cell::Cell::new(0_u32);
    crate::poll::until(
        secs,
        &format!("{}: domain {bd} settles as wanted", r.name()),
        || async {
            let Ok(i) = pvst_domain(r, bd).await else {
                return Ok(None);
            };
            if want(&i) {
                stable.set(stable.get() + 1);
                Ok((stable.get() >= 2).then_some(i))
            } else {
                stable.set(0);
                Ok(None)
            }
        },
    )
    .await
}

/// Provisions `iface` of `r` for `stp-pvst`: the trunk `profile` into
/// `pv-d1` (VLAN 110), `pv-d2` (VLAN 120) and the untagged `pv-nat`. With
/// `rapid` it also turns `rapid-pvst` on (an unset `--stp-mode` means
/// disabled): router-a roots `pv-d1`, router-b `pv-d2`, and the other
/// router's member of the tree it does not root is expensive on one link, so
/// `pv-d1` blocks router-b's `eth1` and `pv-d2` router-a's `eth2`.
async fn pvst_provision(r: &Router, iface: &str, profile: &str, rapid: bool) -> anyhow::Result<()> {
    let a = r.name() == "router-a";
    let mut args = strings(&[
        "--link-interface",
        iface,
        "--switching-profile",
        profile,
        "--switching-profile-member",
        "pv-d1:110",
        "--switching-profile-member",
        "pv-d2:120",
        "--switching-profile-member",
        "pv-nat:untagged",
    ]);
    let expensive = match (a, iface) {
        (false, "eth1") => Some("pv-d1"),
        (true, "eth2") => Some("pv-d2"),
        _ => None,
    };
    if let Some(bd) = expensive {
        args.extend(strings(&[
            "--stp-member-cost",
            &format!("{profile}:{bd}:100000"),
        ]));
    }
    if rapid {
        args.extend(strings(&[
            "--stp-mode",
            "rapid-pvst",
            "--stp-priority",
            "32768",
            "--stp-domain-priority",
            if a { "pv-d1:4096" } else { "pv-d1:32768" },
            "--stp-domain-priority",
            if a { "pv-d2:32768" } else { "pv-d2:4096" },
        ]));
    }
    r.provision(&args).await
}

/// #322: Rapid-PVST+ over the `stp` phase's two veth links, with two tagged
/// domains (`pv-d1` VLAN 110, `pv-d2` VLAN 120) and an untagged one (`pv-nat`,
/// the native VLAN) on both. Each domain is its own RSTP tree: router-a roots
/// `pv-d1` and router-b `pv-d2`, and the per-member `stp-cost` makes `pv-d1`
/// block router-b's `eth1` and `pv-d2` block router-a's `eth2`, each only on
/// its own `ethX.<tag>` bridge port in the kernel. The untagged tree converges
/// over the links themselves (SSTP plus the IEEE form). Cutting the root port
/// of `pv-d1` moves it to the blocked link.
pub async fn stp_pvst(w: &mut World) -> anyhow::Result<()> {
    // Baseline of the looped-BPDU symptom (#1908, #1923): none may appear at
    // start-up or after the veth restore below.
    let backup_pat = pat(
        "pvst-port-role-changed",
        &[kv("domain", "~pv-d"), kv("role", "Backup")],
    );
    let in_place = pat("spanning-tree-plan-updated-in-place", &[]);
    let (a, b) = (w.a()?, w.b()?);
    let routers = [a, b];

    w.link_veths().await?;
    // A tagged trunk needs its parent up before `nos-interfaced` can bring the
    // `ethX.<tag>` sub-links up (it fails with ENETDOWN otherwise).
    for router in ["router-a", "router-b"] {
        for iface in ["eth1", "eth2"] {
            w.set_link(router, iface, true).await?;
        }
    }
    // #1677: start from a known state. `nos-provision` only adds members, so a
    // previous run's profile assignment is cleared first and every later edit
    // goes to a throwaway profile (`pvst-sp1b`, `pvst-spx`, `pvst-sp3`) that
    // no run re-attaches by name at its start.
    for r in routers {
        for iface in ["eth1", "eth2"] {
            r.provision(&["--link-interface", iface, "--delete-switching-profile"])
                .await?;
        }
    }
    let backup = [a.events.cursor(), b.events.cursor()];
    for r in routers {
        pvst_provision(r, "eth2", "pvst-sp2", false).await?;
        pvst_provision(r, "eth1", "pvst-sp1", true).await?;
    }

    log("waiting for pv-d1 to block router-b eth1 and pv-d2 router-a eth2");
    let blocked = |name: &'static str| {
        move |i: &nos_proto::StpInstance| {
            i.ports.iter().any(|p| {
                p.name == name && p.role == StpRole::Alternate && p.state == StpState::Discarding
            }) && i
                .ports
                .iter()
                .any(|p| p.name != name && p.state == StpState::Forwarding)
        }
    };
    let b1 = pvst_wait(b, "pv-d1", 90, blocked("eth1")).await?;
    let a2 = pvst_wait(a, "pv-d2", 90, blocked("eth2")).await?;
    // A root has no root port from the first sample, so wait for its ports
    // too: a transient Backup port is over within 6 s (#1908).
    let a1 = pvst_wait(a, "pv-d1", 30, |i| {
        i.root_port.is_none() && i.ports.iter().all(|p| p.state == StpState::Forwarding)
    })
    .await?;
    let b2 = pvst_wait(b, "pv-d2", 30, |i| {
        i.root_port.is_none() && i.ports.iter().all(|p| p.state == StpState::Forwarding)
    })
    .await?;
    let no_backup = |when: &str| -> anyhow::Result<()> {
        for (r, base) in routers.into_iter().zip(backup) {
            if r.count_pat(base, &backup_pat) != 0 {
                bail!(
                    "{}: a pv-d* port was a Backup {when}: its own BPDU came back",
                    r.name()
                );
            }
        }
        Ok(())
    };
    no_backup("at start-up")?;
    // The VLAN rides in the bridge id: priority 4096 + VLAN 110 is 0x106e.
    if a1.root_id != a1.bridge_id
        || !a1.bridge_id.starts_with("106e.")
        || b2.root_id != b2.bridge_id
        || !b2.bridge_id.starts_with("1078.")
        || b1.root_id != a1.bridge_id
        || a2.root_id != b2.bridge_id
        || b1.root_port.as_deref() != Some("eth2")
        || a2.root_port.as_deref() != Some("eth1")
    {
        bail!("wrong per-VLAN roots: {a1:?} {b1:?} {a2:?} {b2:?}");
    }
    if a1
        .ports
        .iter()
        .chain(&b2.ports)
        .any(|p| p.state != StpState::Forwarding)
    {
        bail!("the root of a tree forwards on every port: {a1:?} {b2:?}");
    }
    if [&a1, &b1, &a2, &b2]
        .iter()
        .flat_map(|i| &i.ports)
        .any(|p| p.inconsistent || p.compat)
    {
        bail!("two NOS bridges must not see PVID inconsistency or PVST+ peers");
    }

    // The logs name the tree, and the kernel state is per domain bridge port:
    // pv-d1's block is on VLAN 110 only.
    let alternate = |d: &str, p: &str| {
        pat(
            "pvst-port-role-changed",
            &[kv("domain", d), kv("port", p), kv("role", "Alternate")],
        )
    };
    b.wait_pat(backup[1], alternate("pv-d1", "eth1"), 60)
        .await?;
    a.wait_pat(backup[0], alternate("pv-d2", "eth2"), 60)
        .await?;
    b.wait_pat(
        backup[1],
        pat(
            "pvst-root-bridge-changed",
            &[kv("domain", "pv-d1"), kv("root", "~106e")],
        ),
        60,
    )
    .await?;
    kernel_wait(b, "eth1.110", true, 30).await?;
    kernel_wait(b, "eth1.120", false, 30).await?;
    kernel_wait(b, "eth2.110", false, 30).await?;
    kernel_wait(a, "eth2.120", true, 30).await?;
    kernel_wait(a, "eth2.110", false, 30).await?;
    kernel_wait(a, "eth1.120", false, 30).await?;

    // The native VLAN: one tree over the links themselves, one root, one block.
    log("waiting for the untagged pv-nat tree to converge");
    let both = |i: &nos_proto::StpInstance| {
        i.ports.len() == 2 && i.ports.iter().all(|p| p.role != StpRole::Disabled)
    };
    let (na, nb) = (
        pvst_wait(a, "pv-nat", 90, both).await?,
        pvst_wait(b, "pv-nat", 90, both).await?,
    );
    let discarding = na
        .ports
        .iter()
        .chain(&nb.ports)
        .filter(|p| p.role == StpRole::Alternate && p.state == StpState::Discarding)
        .map(|_| 1_usize)
        .sum::<usize>();
    if na.root_id != nb.root_id || !na.root_id.starts_with("8001.") || discarding != 1 {
        bail!(
            "pv-nat must have one root (8001. = priority 32768, VLAN 1) and one block: {na:?} {nb:?}"
        );
    }

    let (sa, sb) = (stp_summary(a).await?, stp_summary(b).await?);
    if sa.mode != nos_proto::StpMode::RapidPvst || sa.pvst.len() != 3 || sb.pvst.len() != 3 {
        bail!("GET /v1/spanning-tree should list three trees: {sa:?} {sb:?}");
    }

    // Cut router-b's pv-d1 root port: eth1 (blocked in pv-d1) takes over.
    log("cutting router-b eth2: pv-d1 must move to eth1");
    w.unlink_veth("eth2").await;
    pvst_wait(b, "pv-d1", 30, |i| {
        i.root_port.as_deref() == Some("eth1")
            && i.ports
                .iter()
                .any(|p| p.name == "eth1" && p.state == StpState::Forwarding)
    })
    .await?;
    w.ensure_veth("eth2").await?;
    pvst_wait(b, "pv-d1", 90, blocked("eth1")).await?;
    pvst_wait(a, "pv-d2", 90, blocked("eth2")).await?;
    no_backup("after the veth restore")?;

    // #1122: edits of router-a's plan are applied in place, tree by tree, and
    // router-b's untouched trees (pv-d2, pv-nat) do not move.
    let view = |i: &nos_proto::StpInstance| -> Vec<(String, String, String)> {
        i.ports
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    format!("{:?}", p.state),
                    p.designated_port.clone(),
                )
            })
            .collect()
    };
    let before = [
        view(&pvst_domain(b, "pv-d2").await?),
        view(&pvst_domain(b, "pv-nat").await?),
    ];
    let rebuilt = a.events.cursor();
    // The base provision of `pvst_provision`, plus the edit; `eth1` carries
    // the rapid settings, `eth2` only the members.
    let edit = |iface: &str, profile: &str, extra: &[&str]| {
        let mut args = strings(&[
            "--link-interface",
            iface,
            "--switching-profile",
            profile,
            "--switching-profile-member",
            "pv-d1:110",
            "--switching-profile-member",
            "pv-d2:120",
            "--switching-profile-member",
            "pv-nat:untagged",
        ]);
        args.extend(strings(extra));
        args
    };
    let rapid = [
        "--stp-mode",
        "rapid-pvst",
        "--stp-priority",
        "32768",
        "--stp-domain-priority",
        "pv-d2:32768",
        "--stp-domain-priority",
        "pv-d1:8192",
    ];

    log("router-a: pv-d1 priority and member cost edit, applied in place");
    let in_place_cur = a.events.cursor();
    let mut extra = vec!["--stp-member-cost", "pvst-sp1b:pv-d1:200"];
    extra.extend(rapid);
    a.provision(&edit("eth1", "pvst-sp1b", &extra)).await?;
    a.wait_pat(in_place_cur, &in_place, 20).await?;
    pvst_wait(a, "pv-d1", 30, |i| i.bridge_id.starts_with("206e.")).await?;

    log("router-a: third tagged domain pv-x on eth2, applied in place");
    let in_place_cur = a.events.cursor();
    // (its own profile, repeating the expensive pv-d2 member of `pvst-sp2`)
    let mut extra = vec![
        "--stp-member-cost",
        "pvst-spx:pv-d2:100000",
        "--switching-profile-member",
        "pv-x:130",
    ];
    extra.extend(["--stp-domain-priority", "pv-x:4096"]);
    extra.extend(rapid);
    let with_x = edit("eth2", "pvst-spx", &extra);
    a.provision(&with_x).await?;
    a.wait_pat(in_place_cur, &in_place, 20).await?;
    pvst_wait(a, "pv-x", 30, |i| i.ports.len() == 1).await?;
    if stp_summary(a).await?.pvst.len() != 4 {
        bail!("router-a should list four trees with pv-x");
    }

    log("router-a: pv-x removed again (eth2 moves to a profile without it)");
    let in_place_cur = a.events.cursor();
    // (the new profile repeats the expensive pv-d2 member of `pvst-spx`)
    let mut extra = vec!["--stp-member-cost", "pvst-sp3:pv-d2:100000"];
    extra.extend(rapid);
    let sp3 = edit("eth2", "pvst-sp3", &extra);
    a.provision(&sp3).await?;
    a.wait_pat(in_place_cur, &in_place, 20).await?;
    if stp_summary(a).await?.pvst.len() != 3 {
        bail!("router-a should be back to three trees");
    }

    a.assert_no_ms(rebuilt, "spanning-tree-plan-applied", &[])?;
    let after = [
        view(&pvst_domain(b, "pv-d2").await?),
        view(&pvst_domain(b, "pv-nat").await?),
    ];
    if before != after {
        bail!("router-b's pv-d2/pv-nat moved: {before:?} -> {after:?}");
    }
    kernel_wait(a, "eth2.120", true, 30).await?;

    for r in routers {
        for iface in ["eth1", "eth2"] {
            r.provision(&["--link-interface", iface, "--delete-switching-profile"])
                .await?;
        }
    }
    w.unlink_veths().await;
    a.established().await?;
    b.established().await
}

pub async fn svi(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let a_start = a.events.cursor();
    a.provision(&[
        "--routing-table",
        "rt1",
        "--broadcast-domain",
        "bd-svi",
        "--broadcast-domain-svi-address",
        SVI_ADDRESS,
    ])
    .await?;
    // bd-svi's bridge id depends on how many domains this container allocated
    // before, so its name is read from the line the driver just emitted.
    let created = pat("created-broadcast-domain-bridge", &[kv("domain", "bd-svi")]);
    a.wait_pat(a_start, &created, 90).await?;
    let Some(bridge) = a.last_ms_field(&created.0, &created.1, "bridge") else {
        bail!("no bridge name in the created-broadcast-domain-bridge event");
    };
    log(format!("router-a: created {bridge} for bd-svi"));
    a.wait_pat(
        a_start,
        pat(
            "enslaved-interface-to-vrf",
            &[kv("interface", &bridge.clone())],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "added-interface-address",
            &[kv("interface", &bridge.clone()), kv("address", SVI_ADDRESS)],
        ),
        60,
    )
    .await?;

    // #1576: a new bridge snoops by default; the driver writes it off.
    a.wait_ms(
        a_start,
        "multicast-snooping-applied",
        &[
            ("domain".to_string(), "bd-svi".to_string()),
            ("bridge".to_string(), bridge.clone()),
            ("igmp".to_string(), "false".to_string()),
            ("mld".to_string(), "false".to_string()),
            ("snooping".to_string(), "false".to_string()),
            ("querier".to_string(), "false".to_string()),
            ("igmp_version".to_string(), "2".to_string()),
            ("mld_version".to_string(), "1".to_string()),
        ],
        90,
    )
    .await?;
    // Bridge multicast attributes are written in place, read back from the kernel.
    let edit_cur = a.events.cursor();
    a.provision(&[
        "--broadcast-domain",
        "bd-svi",
        "--igmp-snooping",
        "true",
        "--mld-snooping",
        "true",
        "--multicast-querier",
        "true",
        "--igmp-version",
        "3",
        "--mld-version",
        "2",
    ])
    .await?;
    a.wait_ms(
        a_start,
        "multicast-snooping-applied",
        &[
            ("domain".to_string(), "bd-svi".to_string()),
            ("bridge".to_string(), bridge.clone()),
            ("igmp".to_string(), "true".to_string()),
            ("mld".to_string(), "true".to_string()),
            ("snooping".to_string(), "true".to_string()),
            ("querier".to_string(), "true".to_string()),
            ("igmp_version".to_string(), "3".to_string()),
            ("mld_version".to_string(), "2".to_string()),
        ],
        90,
    )
    .await?;
    let base = a.events.cursor();
    a.provision(&[
        "--broadcast-domain",
        "bd-svi",
        "--igmp-snooping",
        "false",
        "--mld-snooping",
        "false",
        "--multicast-querier",
        "false",
        "--igmp-version",
        "0",
        "--mld-version",
        "0",
    ])
    .await?;
    a.wait_pat(
        base,
        pat(
            "multicast-snooping-applied",
            &[
                kv("domain", "bd-svi"),
                kv("bridge", &bridge.clone()),
                kv("igmp", "false"),
                kv("mld", "false"),
                kv("snooping", "false"),
                kv("querier", "false"),
                kv("igmp_version", "2"),
                kv("mld_version", "1"),
            ],
        ),
        30,
    )
    .await?;
    a.assert_no_pat(
        edit_cur,
        pat("failed-to-ensure-broadcast-domain-bridge", &[]),
    )?;
    a.assert_no_pat(edit_cur, &created)?;

    a.provision(&[
        "--broadcast-domain",
        "bd-svi",
        "--delete-broadcast-domain-svi",
    ])
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "deleted-broadcast-domain-bridge",
            &[kv("domain", "bd-svi"), kv("bridge", &bridge.clone())],
        ),
        60,
    )
    .await
}

pub async fn routed_subinterface(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let a_start = a.events.cursor();
    let tag = SUBINTERFACE_TAG;
    let sub = |extra: &[&str]| {
        let mut f = strings(&[
            "--address",
            SUBINTERFACE_ADDRESS,
            "--subinterface-tag",
            &tag.to_string(),
        ]);
        f.extend(strings(&[
            "--asn",
            &ASN_A.to_string(),
            "--router-id",
            RID_A,
            "--remote-as",
            &ASN_B.to_string(),
            "--peer",
            IP_B.s(),
        ]));
        f.extend(strings(extra));
        f
    };
    a.provision_flags(&sub(&["--routing-table", "rt1"])).await?;
    a.wait_ms(
        a_start,
        "created-vlan-sub-interface",
        &[
            ("interface".to_string(), "eth0".to_string()),
            ("sub_interface".to_string(), format!("eth0.{tag}")),
            ("tag".to_string(), tag.to_string()),
        ],
        90,
    )
    .await?;
    // The same VRF eth0 itself is already a member of — a VRF has many members.
    a.wait_pat(
        a_start,
        pat(
            "enslaved-interface-to-vrf",
            &[kv("interface", &format!("eth0.{tag}"))],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "added-interface-address",
            &[
                kv("interface", &format!("eth0.{tag}")),
                kv("address", SUBINTERFACE_ADDRESS),
            ],
        ),
        60,
    )
    .await?;

    a.provision_flags(&sub(&["--delete-subinterface"])).await?;
    a.wait_pat(
        a_start,
        pat(
            "deleted-vlan-sub-interface",
            &[
                kv("interface", "eth0"),
                kv("sub_interface", &format!("eth0.{tag}")),
            ],
        ),
        60,
    )
    .await
}

/// `source-address` is resolved by nos-bgpd itself over a real IPC round trip to
/// nos-interfaced, including `loopback` derived from its own routing table.
pub async fn source_address(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let resolved = |ip: &str| {
        pat(
            "resolved-source-address",
            &[kv("peer_group", "pg1"), kv("addresses", &format!("[{ip}]"))],
        )
    };
    let cur = a.events.cursor();
    a.provision(&["--source-address-interface", "eth0"]).await?;
    a.wait_pat(cur, resolved(IP_A.s()), 60).await?;
    a.established().await?;
    b.established().await?;

    let cur = a.events.cursor();
    a.provision(&["--loopback-address", LOOPBACK_ADDRESS])
        .await?;
    a.wait_pat(
        cur,
        pat(
            "added-interface-address",
            &[
                kv("interface", "loopback-rt1"),
                kv("address", LOOPBACK_ADDRESS),
            ],
        ),
        60,
    )
    .await?;

    a.provision(&["--source-address-loopback"]).await?;
    let loopback_ip = LOOPBACK_ADDRESS
        .split('/')
        .next()
        .unwrap_or(LOOPBACK_ADDRESS);
    a.wait_pat(cur, resolved(loopback_ip), 60).await?;

    a.provision(&["--clear-source-address"]).await?;
    a.provision(&["--delete-loopback"]).await?;
    a.established().await
}

/// Polls `container`'s docker logs for `needle` — only for the checks below,
/// where REST (and so its log stream) is exactly what is being killed.
async fn wait_docker_log(
    w: &World,
    container: &str,
    needle: &str,
    secs: u64,
) -> anyhow::Result<()> {
    crate::poll::until(
        secs,
        &format!("{container}: no '{needle}' in its logs within {secs}s"),
        || async {
            if w.dock.logs(container).await?.contains(needle) {
                log(format!("{container}: saw '{needle}'"));
                return Ok(Some(()));
            }
            Ok(None::<()>)
        },
    )
    .await
}

// start-ok: state fact, the REST pin's spawn and listening happen while the lab comes up
pub async fn rest(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let a_start = a.events.cursor();
    let tx = format!("/v1/transactions/{REST_TX}");

    // Every router in this harness is booted with its REST API pinned, so the
    // pin's own effects are already in the log.
    a.wait_pat(
        crate::events::Cursor::START,
        pat("spawning-instance", &[kv("daemon", "~nos-restd")]),
        90,
    )
    .await?;
    a.wait_ms(
        crate::events::Cursor::START,
        "rest-api-listening",
        &[
            ("table".to_string(), "rt1".to_string()),
            ("address".to_string(), IP_A.to_string()),
            ("port".to_string(), REST_PORT.to_string()),
        ],
        90,
    )
    .await?;

    // Authentication is mutual TLS: every route refuses a client with no
    // certificate, and the one way to get a certificate — `POST /v1/login` —
    // refuses a wrong password and an unknown user alike.
    let anonymous = a.rest.anonymous()?;
    for path in ["/v1/config", "/openapi.json", "/swagger-ui/"] {
        let (status, body) = a.rest_with(&anonymous, Method::GET, path, None).await?;
        if status != 401 {
            bail!("router-a: GET {path} without a certificate -> {status}, want 401");
        }
        // Errors are RFC 9457 problem documents, whose status repeats the HTTP one.
        let problem: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
            anyhow::anyhow!("router-a: GET {path} 401 body is not JSON ({e}): {body}")
        })?;
        if problem["status"] != 401
            || problem["type"] != "about:blank"
            || problem["title"] != "Unauthorized"
        {
            bail!("router-a: GET {path} 401 body is not a problem document: {body}");
        }
    }
    // The same over an authenticated request: an unknown transaction is a 404
    // problem document, not a bare status.
    let (status, body) = a
        .rest(Method::GET, "/v1/transactions/no-such-tx", None)
        .await?;
    if status != 404 || !body.contains(r#""status":404"#) {
        bail!("router-a: GET of an unknown transaction -> {status} {body}, want a 404 problem");
    }
    for (user, password) in [(E2E_USER, "wrong-password"), ("nobody", E2E_PASSWORD)] {
        match a.rest.login(user, password).await? {
            Err(401) => {}
            Err(status) => bail!("router-a: login as {user} -> {status}, want 401"),
            Ok(_) => bail!("router-a: login as {user} with '{password}' was accepted"),
        }
    }
    log("router-a: REST refuses no certificate, a wrong password and an unknown user with 401");
    rest_transport(a).await?;

    // Show endpoints, answered by other daemons (config, rib, bgp, interface).
    let config = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
    let config: serde_json::Value = serde_json::from_str(&config)?;
    let Some(orig_hostname) = config["hostname"].as_str().map(str::to_string) else {
        bail!("no hostname in /v1/config");
    };
    a.rest_expect(Method::GET, "/v1/routes/rt1", None, 200)
        .await?;
    expect_body(
        &a.rest_expect(Method::GET, "/v1/interfaces", None, 200)
            .await?,
        "\"eth0\"",
    )?;
    expect_body(
        &a.rest_expect(Method::GET, "/v1/bgp/summary", None, 200)
            .await?,
        "\"instance\":\"r1\"",
    )?;
    // #759: router-wide show routes list instance names with the cheap
    // `List*Instances` probes; the OSPF families have no instance here, so
    // they answer 200 with an empty report.
    for route in [
        "/v1/bgp/rpki",
        "/v1/ospf/neighbors",
        "/v1/ospf/interfaces",
        "/v1/ospf/database",
        "/v1/ospf/segment-routing",
        "/v1/ospf/routes",
        "/v1/ospfv3/neighbors",
        "/v1/ospfv3/interfaces",
        "/v1/ospfv3/database",
        "/v1/ospfv3/routes",
    ] {
        a.rest_expect(Method::GET, route, None, 200).await?;
    }
    a.rest_expect(Method::GET, "/v1/routes/nonexistent-table", None, 503)
        .await?;
    expect_body(
        &a.rest_expect(
            Method::GET,
            "/v1/logs?source=nos-configd&limit=3",
            None,
            200,
        )
        .await?,
        "\"source\":\"nos-configd\"",
    )?;

    // `clear bgp r1 <peer> soft-in` as a POST: the Established session to
    // router-b really gets a ROUTE-REFRESH, and a peer with no session is a 404.
    let refresh_base = a.events.cursor();
    // RFC 7313: both nos speakers negotiate Enhanced Route Refresh, so the
    // resend comes back bracketed by BoRR/EoRR.
    let borr = pat("bgp-received-borr", &[kv("peer", &IP_B.to_string())]);
    let eorr = pat("bgp-received-eorr", &[kv("peer", &IP_B.to_string())]);
    let (borr_base, eorr_base) = (a.events.cursor(), a.events.cursor());
    expect_body(
        &a.rest_expect(
            Method::POST,
            &format!("/v1/bgp/r1/peer/{IP_B}/soft-in"),
            None,
            200,
        )
        .await?,
        "\"route_refresh\":\"sent\"",
    )?;
    a.wait_ms(
        refresh_base,
        "bgp-sent-route-refresh-request-to-peer",
        &[("peer".to_string(), IP_B.to_string())],
        30,
    )
    .await?;
    a.wait_pat(borr_base, &borr, 30).await?;
    a.wait_pat(eorr_base, &eorr, 30).await?;
    a.rest_expect(
        Method::POST,
        &format!("/v1/bgp/r1/peer/{REDISTRIBUTE_GATEWAY}/soft-in"),
        None,
        404,
    )
    .await?;

    // A transaction driven purely through the config-tree URLs.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    expect_body(
        &a.rest_expect(
            Method::PUT,
            &format!("{tx}/hostname"),
            Some("\"rest-host\""),
            200,
        )
        .await?,
        "\"rest-host\"",
    )?;
    expect_body(
        &a.rest_expect(
            Method::PUT,
            &format!("{tx}/prefix-list/rest-pl"),
            Some(r#"{"name":"rest-pl","entries":[{"cidr":"10.0.0.0/8","range":null}]}"#),
            200,
        )
        .await?,
        "\"rest-pl\"",
    )?;
    // A key containing '/' travels as one percent-encoded segment.
    expect_body(
        &a.rest_expect(
            Method::GET,
            &format!("{tx}/prefix-list/rest-pl/entry/10.0.0.0%2F8"),
            None,
            200,
        )
        .await?,
        "\"10.0.0.0/8\"",
    )?;
    // PATCH (#1151): RFC 7396 merge-patch. The array is replaced, the sibling
    // `name` is untouched, and a stale If-Match is a 412 that changes nothing.
    let pl = format!("{tx}/prefix-list/rest-pl");
    let (_, _, snap) = a
        .rest_full(&a.rest.client().await?, Method::GET, &tx, None, None)
        .await?;
    let snap: serde_json::Value = serde_json::from_str(&snap)?;
    let stale = format!("\"{}\"", snap["generation"].as_u64().unwrap_or(0) + 100);
    let (status, ..) = a
        .rest_full(
            &a.rest.client().await?,
            Method::PATCH,
            &pl,
            Some(r#"{"entries":[]}"#),
            Some(("if-match", &stale)),
        )
        .await?;
    if status != 412 {
        bail!("router-a: PATCH with a stale If-Match -> {status}, want 412");
    }
    let patched = a
        .rest_expect(
            Method::PATCH,
            &pl,
            Some(
                r#"{"entries":[{"cidr":"10.0.0.0/8","range":null},{"cidr":"172.16.0.0/12","range":null}]}"#,
            ),
            200,
        )
        .await?;
    if !patched.contains("172.16.0.0/12") || !patched.contains("\"name\":\"rest-pl\"") {
        bail!("router-a: PATCH reply lost the merge: {patched}");
    }
    a.wait_pat(
        a_start,
        pat(
            "rest-request",
            &[
                kv("user", &format!("\"{E2E_USER}\"")),
                kv("method", "PATCH"),
            ],
        ),
        60,
    )
    .await?;
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/hostname"),
        Some(r#"{"bad":true}"#),
        400,
    )
    .await?;
    a.rest_expect(Method::GET, &format!("{tx}/diff"), None, 200)
        .await?;
    // Nothing is running yet.
    if a.rest_expect(Method::GET, "/v1/config", None, 200)
        .await?
        .contains("rest-pl")
    {
        bail!("uncommitted transaction leaked into the running config");
    }
    expect_body(
        &a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
            .await?,
        &format!("\"committed\":\"{REST_TX}\",\"unsaved\":true"),
    )?;
    // A commit is live but unsaved (#1139); a save clears it.
    expect_body(
        &a.rest_expect(Method::GET, "/v1/config/status", None, 200)
            .await?,
        "\"unsaved\":true",
    )?;
    let running = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
    if !running.contains("\"rest-pl\"")
        || !running.contains("172.16.0.0/12")
        || !running.contains("\"hostname\":\"rest-host\"")
    {
        bail!("committed transaction is not in the running config");
    }
    // The audit trail names the REST user, not just `restd`: configd's commit
    // line and restd's request line both carry it (#400).
    a.wait_pat(
        a_start,
        pat(
            "config-commit-audit",
            &[
                kv("transaction", &format!("\"{REST_TX}\"")),
                kv("actor", &format!("\"{E2E_USER}\"")),
            ],
        ),
        60,
    )
    .await?;
    a.wait_pat(
        a_start,
        pat(
            "rest-request",
            &[kv("user", &format!("\"{E2E_USER}\"")), kv("method", "POST")],
        ),
        60,
    )
    .await?;
    // Persisted only once saved: the real nos-configd writes its real
    // --config-file. Any later phase that restarts nos-configd boots from this
    // file (with the undo below still unsaved) rather than from the seed.
    let saved_path = "/var/lib/nos/configd/config.yaml";
    a.rest_expect(Method::POST, "/v1/config/save", None, 204)
        .await?;
    match w.dock.exec_root("router-a", &["cat", saved_path]).await? {
        (0, saved) if saved.contains("rest-pl") && saved.contains("rest-host") => {}
        (code, saved) => bail!("router-a: {saved_path} after save (exit {code}):\n{saved}"),
    }
    expect_body(
        &a.rest_expect(Method::GET, "/v1/config/status", None, 200)
            .await?,
        "\"unsaved\":false",
    )?;
    log("router-a: POST /v1/config/save wrote the running config to disk");

    // Undo it the same way, exercising DELETE on a subsection and on the tx.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(
        Method::DELETE,
        &format!("{tx}/prefix-list/rest-pl"),
        None,
        204,
    )
    .await?;
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/hostname"),
        Some(&format!("\"{orig_hostname}\"")),
        200,
    )
    .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    if a.rest_expect(Method::GET, "/v1/config", None, 200)
        .await?
        .contains("rest-pl")
    {
        bail!("rest-pl still present after DELETE + commit");
    }
    // Commit history (#1141): `rollback 1` re-applies the config the undo
    // replaced, as a normal commit; rolling back again undoes that.
    expect_body(
        &a.rest_expect(Method::GET, "/v1/history", None, 200).await?,
        "\"index\":1",
    )?;
    // #1458: the config `n` commits back, before the rollback moves it.
    let running_now = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
    let old = a
        .rest_expect(Method::GET, "/v1/history/1", None, 200)
        .await?;
    if !old.contains("\"rest-pl\"") || running_now.contains("rest-pl") {
        bail!("GET /v1/history/1 is not the config the undo replaced: {old}");
    }
    let zero = a
        .rest_expect(Method::GET, "/v1/history/0", None, 200)
        .await?;
    if zero != running_now {
        bail!("GET /v1/history/0 differs from GET /v1/config:\n{zero}\n{running_now}");
    }
    a.rest_expect(Method::GET, "/v1/history/999", None, 404)
        .await?;
    let audit = pat("config-rollback-audit", &[kv("index", "1")]);
    let before = a.events.cursor();
    expect_body(
        &a.rest_expect(Method::POST, "/v1/rollback/1", None, 200)
            .await?,
        "\"committed\":\"rollback 1\"",
    )?;
    a.wait_pat(before, &audit, 30).await?;
    let running = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
    if !running.contains("\"rest-pl\"") || !running.contains("\"hostname\":\"rest-host\"") {
        bail!("rollback 1 did not re-apply the rest-pl config: {running}");
    }
    expect_body(
        &a.rest_expect(Method::GET, "/v1/history", None, 200).await?,
        "\"kind\":\"rollback\"",
    )?;
    a.rest_expect(Method::POST, "/v1/rollback/0", None, 200)
        .await?;
    a.rest_expect(Method::POST, "/v1/rollback/99", None, 404)
        .await?;
    a.rest_expect(Method::POST, "/v1/rollback/1", None, 200)
        .await?;
    if a.rest_expect(Method::GET, "/v1/config", None, 200)
        .await?
        .contains("rest-pl")
    {
        bail!("the second rollback 1 did not undo the first");
    }
    log("router-a: GET /v1/history, GET /v1/history/N and POST /v1/rollback/N re-apply and undo a commit");
    // Confirmed commit (#1144): unconfirmed it rolls back on its own, a
    // second one is refused (409), a confirmed one stays. 30s is the minimum.
    for (host, confirm) in [("expire-host", false), ("keep-host", true)] {
        let timer = a.events.cursor();
        a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
            .await?;
        a.rest_expect(
            Method::PUT,
            &format!("{tx}/hostname"),
            Some(&format!("\"{host}\"")),
            200,
        )
        .await?;
        a.rest_expect(
            Method::POST,
            &format!("{tx}/commit?confirm-timeout=30"),
            None,
            200,
        )
        .await?;
        let running = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
        if !running.contains(host) {
            bail!("{host}: confirmed commit not applied: {running}");
        }
        a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
            .await?;
        a.rest_expect(
            Method::POST,
            &format!("{tx}/commit?confirm-timeout=30"),
            None,
            409,
        )
        .await?;
        a.rest_expect(Method::DELETE, &tx, None, 204).await?;
        if confirm {
            a.rest_expect(Method::POST, "/v1/commit/confirm", None, 200)
                .await?;
            a.rest_expect(Method::POST, "/v1/commit/confirm", None, 409)
                .await?;
            // The confirm-timeout is 30 s: `nos-configd` marks the wake of the timer that
            // found nothing to roll back.
            a.wait_ms(timer, "confirm-timer-idle", &[], 90).await?;
            let running = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
            if !running.contains(host) {
                bail!("a confirmed commit was rolled back anyway: {running}");
            }
        } else {
            a.wait_ms(
                a_start,
                "confirmed-commit-not-confirmed-in-time-rolling-back",
                &[],
                90,
            )
            .await?;
            a.wait_state("/v1/config", 40, |v| !v.to_string().contains(host))
                .await
                .map_err(|e| {
                    anyhow::anyhow!("the unconfirmed commit was not rolled back: {e:#}")
                })?;
            expect_body(
                &a.rest_expect(Method::GET, "/v1/history", None, 200).await?,
                "\"kind\":\"auto-rollback\"",
            )?;
        }
    }
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/hostname"),
        Some(&format!("\"{orig_hostname}\"")),
        200,
    )
    .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    log("router-a: commit?confirm-timeout rolls back unconfirmed, 409 on a second, /v1/commit/confirm keeps");
    a.rest_expect(Method::POST, &format!("{tx}?base=blank"), None, 201)
        .await?;
    a.rest_expect(Method::DELETE, &tx, None, 204).await?;
    a.rest_expect(Method::GET, &tx, None, 404).await?;
    rest_etag(a).await?;

    expect_body(
        &a.rest_expect(Method::GET, "/openapi.json", None, 200)
            .await?,
        "/v1/transactions/{tx}/bgp-instance/{bgp_instance}/peer-group/{peer_group}",
    )?;
    expect_body(
        &a.rest_expect(Method::GET, "/swagger-ui/", None, 200)
            .await?,
        "Swagger UI",
    )?;

    // `show log --follow`: an SSE stream carrying a *live* entry, not just the
    // backlog. Follow nos-configd, then commit an empty transaction so it logs
    // "config committed" while the stream is open.
    let follow = |query: &str| {
        let url = format!("{}/v1/logs/follow?{query}", a.rest.base());
        let client = a.rest.client();
        async move {
            let client = client.await?;
            // The response head arrives once the stream is open: the stimulus after it
            // cannot beat the subscription.
            let resp = client.get(&url).send().await.ok();
            anyhow::Ok(tokio::spawn(async move {
                let mut text = String::new();
                let Some(resp) = resp else {
                    return text;
                };
                let mut chunks = futures::StreamExt::boxed(resp.bytes_stream());
                let _ = tokio::time::timeout(Duration::from_secs(6), async {
                    while let Some(Ok(chunk)) = futures::StreamExt::next(&mut chunks).await {
                        text.push_str(&String::from_utf8_lossy(&chunk));
                    }
                })
                .await;
                text
            }))
        }
    };
    let stream = follow("source=nos-configd&limit=1").await?;
    // #1451: the same stream restricted to warn and above must not carry the
    // info-level "config committed".
    let filtered = follow("source=nos-configd&level=warn&limit=1").await?;
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    let streamed = stream.await?;
    if !streamed.contains("event: log") || !streamed.contains("config committed") {
        bail!("the log follow stream carried no live 'config committed' entry:\n{streamed}");
    }
    let filtered = filtered.await?;
    if filtered.contains("config committed")
        || filtered.contains("\"level\":\"info\"")
        || filtered.contains("\"level\":\"debug\"")
    {
        bail!("level=warn follow stream carried a below-warn entry:\n{filtered}");
    }
    log("router-a: log follow streamed a live entry over sse, level=warn filtered it");

    // #1451: `level`/`match` on the snapshot. The commit above logged
    // "config committed" (info), so it is in the buffer by now.
    let levels = |body: &str| -> anyhow::Result<Vec<String>> {
        let v: serde_json::Value = serde_json::from_str(body)?;
        Ok(v.as_array().map_or_else(Vec::new, |a| {
            a.iter().map(|e| e["level"].to_string()).collect()
        }))
    };
    let errors = a
        .rest_expect(
            Method::GET,
            "/v1/logs?source=nos-configd&level=error&limit=100000000",
            None,
            200,
        )
        .await?;
    if let Some(l) = levels(&errors)?.iter().find(|l| *l != "\"error\"") {
        bail!("level=error returned a {l} entry:\n{errors}");
    }
    let hit = a
        .rest_expect(
            Method::GET,
            "/v1/logs?source=nos-configd&match=CONFIG%20COMMITTED&limit=100000000",
            None,
            200,
        )
        .await?;
    let n = levels(&hit)?.len();
    if n == 0
        || hit
            .to_lowercase()
            .matches("config committed")
            .map(|_| 1_usize)
            .sum::<usize>()
            < n
    {
        bail!("match=CONFIG COMMITTED: {n} entries, not all containing it:\n{hit}");
    }
    expect_body(
        &a.rest_expect(
            Method::GET,
            "/v1/logs?source=nos-configd&match=zzz-no-such",
            None,
            200,
        )
        .await?,
        "[]",
    )?;
    a.rest_expect(Method::GET, "/v1/logs?level=bogus", None, 400)
        .await?;
    log("router-a: /v1/logs level and match filters");

    rest_users(&w.dock, a).await?;
    rest_secrets(&w.dock, a).await?;
    rest_destructive(w).await
}

/// RFC 9110 §8.8/§13.1 on the transaction endpoints, against the real daemon:
/// a strong `ETag` on every reply, a stale `If-Match` refused with 412 and
/// nothing changed, the current one (alone or in a list) accepted,
/// `If-None-Match` → 304 (lists, weak tags), `If-Match` on GET and on a missing transaction → 412.
async fn rest_etag(a: &Router) -> anyhow::Result<()> {
    let tx = format!("/v1/transactions/{REST_TX}");
    let host = format!("{tx}/hostname");
    let quoted = |etag: &Option<String>| -> anyhow::Result<String> {
        let Some(e) = etag else {
            bail!("router-a: reply carried no ETag")
        };
        let digits = e.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        if digits.is_none_or(|d| d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit())) {
            bail!("router-a: ETag {e} is not a quoted decimal");
        }
        Ok(e.clone())
    };
    let orig = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
    let orig: serde_json::Value = serde_json::from_str(&orig)?;
    let orig_hostname = orig["hostname"].as_str().unwrap_or_default().to_string();

    let (etag, _) = a
        .rest_expect_full(Method::POST, &format!("{tx}?base=current"), None, None, 201)
        .await?;
    let opened = quoted(&etag)?;
    let (etag, _) = a
        .rest_expect_full(Method::GET, &tx, None, None, 200)
        .await?;
    if quoted(&etag)? != opened {
        bail!("router-a: GET ETag {etag:?} differs from the opened one {opened}");
    }

    // Stale If-Match: 412 problem document, the value untouched.
    let stale = "\"999999\"";
    let (_, body) = a
        .rest_expect_full(
            Method::PUT,
            &host,
            Some("\"etag-host\""),
            Some(("if-match", stale)),
            412,
        )
        .await?;
    expect_body(&body, "\"status\":412")?;
    let (_, body) = a
        .rest_expect_full(Method::GET, &host, None, None, 200)
        .await?;
    if body != format!("\"{orig_hostname}\"") {
        bail!("router-a: hostname changed by a refused PUT: {body}");
    }
    // The current one (in a list): accepted, and the reply's tag moves on.
    let (etag, _) = a
        .rest_expect_full(
            Method::PUT,
            &host,
            Some("\"etag-host\""),
            Some(("if-match", &format!("{stale}, {opened}"))),
            200,
        )
        .await?;
    let after_put = quoted(&etag)?;
    if after_put == opened {
        bail!("router-a: ETag did not change after a PUT ({opened})");
    }

    // A subsection DELETE: stale → 412, current → 204 with the new tag.
    a.rest_expect_full(
        Method::PUT,
        &format!("{tx}/prefix-list/etag-pl"),
        Some(r#"{"name":"etag-pl","entries":[]}"#),
        Some(("if-match", &after_put)),
        200,
    )
    .await?;
    a.rest_expect_full(
        Method::DELETE,
        &format!("{tx}/prefix-list/etag-pl"),
        None,
        Some(("if-match", &after_put)),
        412,
    )
    .await?;
    let (etag, _) = a
        .rest_expect_full(
            Method::DELETE,
            &format!("{tx}/prefix-list/etag-pl"),
            None,
            Some(("if-match", "*")),
            204,
        )
        .await?;
    let current = quoted(&etag)?;

    // If-None-Match: current → 304 with no body; stale → 200 with the value.
    let (etag, body) = a
        .rest_expect_full(
            Method::GET,
            &tx,
            None,
            Some(("if-none-match", &current)),
            304,
        )
        .await?;
    if quoted(&etag)? != current || !body.is_empty() {
        bail!("router-a: 304 carried ETag {etag:?} and body {body:?}");
    }
    let (_, body) = a
        .rest_expect_full(
            Method::GET,
            &host,
            None,
            Some(("if-none-match", &opened)),
            200,
        )
        .await?;
    expect_body(&body, "\"etag-host\"")?;
    // Lists and weak tags (weak comparison) on If-None-Match.
    a.rest_expect_full(
        Method::GET,
        &tx,
        None,
        Some(("if-none-match", &format!("{stale}, W/{current}"))),
        304,
    )
    .await?;
    // If-Match on GET is strong and wins over If-None-Match; a weak tag never matches.
    for m in [stale.to_string(), format!("W/{current}")] {
        a.rest_expect_full(Method::GET, &tx, None, Some(("if-match", &m)), 412)
            .await?;
    }
    // Any If-Match on a missing transaction is 412 (no current representation).
    a.rest_expect_full(
        Method::PUT,
        "/v1/transactions/etag-absent/hostname",
        Some("\"x\""),
        Some(("if-match", "*")),
        412,
    )
    .await?;
    a.rest_expect_full(
        Method::PUT,
        "/v1/transactions/etag-absent/hostname",
        Some("\"x\""),
        None,
        404,
    )
    .await?;

    // Commit: stale → 412 and the transaction stays open; current → 200.
    a.rest_expect_full(
        Method::POST,
        &format!("{tx}/commit"),
        None,
        Some(("if-match", stale)),
        412,
    )
    .await?;
    a.rest_expect(Method::GET, &tx, None, 200).await?;
    a.rest_expect_full(
        Method::POST,
        &format!("{tx}/commit"),
        None,
        Some(("if-match", &current)),
        200,
    )
    .await?;
    expect_body(
        &a.rest_expect(Method::GET, "/v1/config", None, 200).await?,
        "\"hostname\":\"etag-host\"",
    )?;
    log("router-a: transaction ETag/If-Match (412) and If-None-Match (304) verified");

    // Put the hostname back the way the other phases expect it.
    a.edit(|c| {
        c.hostname = orig_hostname;
        Ok(())
    })
    .await
    .map(drop)
}

/// The transport itself: post-quantum key exchange is mandatory, and requests
/// share connections instead of paying a handshake each — HTTP/2 multiplexing
/// on the client side, pooled IPC connections behind it.
async fn rest_transport(a: &Router) -> anyhow::Result<()> {
    // A client offering only classical X25519 is refused at the handshake.
    let failed = a.events.cursor();
    if classical_handshake(a).await.is_ok() {
        bail!(
            "router-a: the REST listener completed a handshake without post-quantum key exchange"
        );
    }
    a.wait_ms(failed, "rest-tls-handshake-failed", &[], 15)
        .await?;
    log("router-a: REST refuses a classical-only key exchange");

    // One connection carries every request of a client: a warm-up call learns
    // that the server speaks h2, then 40 concurrent ones multiplex over it.
    let Ok(identity) = a.rest.login(E2E_USER, E2E_PASSWORD).await? else {
        bail!("router-a: login as {E2E_USER} failed");
    };
    let client = a.rest.with_identity(&identity)?;
    let handshake = pat(
        "rest-tls-handshake-ok",
        &[
            kv("user", "\"e2e\""),
            kv("alpn", "h2"),
            kv("kx", "Some(X25519MLKEM768)"),
        ],
    );
    let before = a.events.cursor();
    a.rest_with(&client, Method::GET, "/v1/interfaces", None)
        .await?;
    let calls = (0..40).map(|_| a.rest_with(&client, Method::GET, "/v1/interfaces", None));
    for (status, _) in futures::future::try_join_all(calls).await? {
        if status != 200 {
            bail!("router-a: a multiplexed request -> {status}");
        }
    }
    a.wait_pat(before, &handshake, 15).await?;
    let opened = a.count_pat(before, &handshake);
    if opened != 1 {
        bail!("router-a: 41 requests took {opened} TLS handshakes, want exactly 1 (h2 over post-quantum TLS 1.3)");
    }
    log("router-a: 41 requests shared one post-quantum h2 connection");

    // Behind it, nos-restd reuses its IPC connections: a request that touches
    // the broker and nos-ribd used to cost a handshake each, so 40 of them
    // would show >=80 handshakes. Only nos-restd's own client side counts (other
    // daemons reconnect in the background), and the count is read after a
    // barrier: events of an `evt_key` batch reach the harness up to 50 ms late,
    // and a new REST connection's `rest-tls-handshake-ok` is sent after every
    // batch nos-restd still held (events.md).
    let ipc = crate::events::RouteQ::keys("ipc-tls-handshake-ok", ["side=client".to_string()])
        .emitted_by("nos-restd");
    a.rest_with(&client, Method::GET, "/v1/routes/rt1", None)
        .await?;
    rest_events_flushed(a, &identity).await?;
    let before = a.count_route(&ipc);
    for _ in 0..40 {
        a.rest_with(&client, Method::GET, "/v1/routes/rt1", None)
            .await?;
    }
    rest_events_flushed(a, &identity).await?;
    let opened = a.count_route(&ipc) - before;
    if opened >= 30 {
        bail!("router-a: 40 sequential requests opened {opened} IPC handshakes — connections are not being reused");
    }
    log(format!(
        "router-a: 40 requests opened {opened} IPC handshakes (pooled)"
    ));
    Ok(())
}

/// Barrier: once a fresh REST connection's handshake event is in, every earlier
/// event of `nos-restd` (batched ones included) is in too.
async fn rest_events_flushed(a: &Router, identity: &crate::rest::Identity) -> anyhow::Result<()> {
    let cur = a.events.cursor();
    let fresh = a.rest.with_identity(identity)?;
    a.rest_with(&fresh, Method::GET, "/v1/interfaces", None)
        .await?;
    a.wait_pat(
        cur,
        pat("rest-tls-handshake-ok", &[kv("user", "\"e2e\"")]),
        15,
    )
    .await
}

/// Dials the REST port offering only the classical X25519 key exchange.
async fn classical_handshake(a: &Router) -> anyhow::Result<()> {
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(a.rest.ca_pem())?)?;
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect((a.id.ip.s(), REST_PORT)).await?;
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect(
            ServerName::IpAddress(a.id.ip.s().parse::<std::net::IpAddr>()?.into()),
            tcp,
        )
        .await?;
    Ok(())
}

/// A clear password set through the config tree is stored as a hash; setting
/// the same one again changes nothing (no diff, identical hash); a different
/// one replaces it and the old one stops working.
async fn rest_users(dock: &crate::docker::Dock, a: &Router) -> anyhow::Result<()> {
    let tx = format!("/v1/transactions/{REST_TX}");
    let user = format!("{tx}/user/{REST_USER}");
    let set = |password: &str| format!(r#"{{"name":"{REST_USER}","password":"{password}"}}"#);
    // `POST /v1/login` as the user: 200 with a certificate, or the refusal.
    let login = |password: &'static str| async move {
        a.rest
            .login(REST_USER, password)
            .await
            .map(|r| r.map_or_else(|status| status, |_| 200))
    };
    // REST masks the hash (#507), so read it from the file `save` writes.
    let stored_hash = || async {
        let masked = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
        if masked.contains("$argon2id$") {
            bail!("router-a: GET /v1/config returned a password hash");
        }
        a.rest_expect(Method::POST, "/v1/config/save", None, 204)
            .await?;
        let (_, yaml) = dock.exec_root("router-a", &["cat", SAVED_CONFIG]).await?;
        let lines: Vec<&str> = yaml.lines().map(str::trim).collect();
        let at = lines
            .iter()
            .position(|l| l.trim_start_matches("- ") == format!("name: {REST_USER}"))
            .with_context(|| format!("no user {REST_USER} in {SAVED_CONFIG}"))?;
        lines[at..]
            .iter()
            .find_map(|l| l.strip_prefix("password:"))
            .map(|h| h.trim().trim_matches(['\'', '"']).to_string())
            .with_context(|| format!("no password for {REST_USER} in {SAVED_CONFIG}"))
    };

    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(Method::PUT, &user, Some(&set("first")), 200)
        .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    let hash = stored_hash().await?;
    if !hash.starts_with("$argon2id$") || hash.contains("first") {
        bail!("router-a: password is not stored as an argon2id hash: {hash}");
    }
    // The certificate that login issued is what the user's later calls carry.
    let Ok(identity) = a.rest.login(REST_USER, "first").await? else {
        bail!("router-a: the new user cannot log in with its password");
    };
    let as_user = a.rest.with_identity(&identity)?;
    let (status, _) = a
        .rest_with(&as_user, Method::GET, "/v1/config", None)
        .await?;
    if status != 200 {
        bail!("router-a: the new user's certificate is refused: {status}");
    }

    // Same clear password again: empty diff, identical hash after commit.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(Method::PUT, &user, Some(&set("first")), 200)
        .await?;
    let diff = a
        .rest_expect(Method::GET, &format!("{tx}/diff"), None, 200)
        .await?;
    let diff: serde_json::Value = serde_json::from_str(&diff)?;
    if diff["users"].as_array().is_none_or(|u| !u.is_empty()) {
        bail!("router-a: re-setting the same password shows a diff: {diff}");
    }
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    if stored_hash().await? != hash {
        bail!("router-a: re-setting the same password changed its hash");
    }
    log("router-a: re-setting the same password left the hash and diff unchanged");

    // A different password replaces it; the old one stops working.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(Method::PUT, &user, Some(&set("second")), 200)
        .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    if stored_hash().await? == hash {
        bail!("router-a: a different password kept the old hash");
    }
    if login("first").await? != 401 || login("second").await? != 200 {
        bail!("router-a: after the change only the new password should log in");
    }

    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(Method::DELETE, &user, None, 204).await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    if login("second").await? != 401 {
        bail!("router-a: a deleted user can still log in");
    }
    // Their certificate is still valid for hours, but the user is gone: it is
    // refused on the very next request, even on the connection already open.
    let (status, _) = a
        .rest_with(&as_user, Method::GET, "/v1/config", None)
        .await?;
    if status != 401 {
        bail!("router-a: a deleted user's certificate still works: {status}");
    }
    log("router-a: user password change and deletion verified over REST");
    Ok(())
}

const SAVED_CONFIG: &str = "/var/lib/nos/configd/config.yaml";
/// Distinctive secrets: a log line or REST body holding one is a leak.
const SECRET_ONE: &str = "e2e-admin-secret-7f3a91-one";
const SECRET_TWO: &str = "e2e-admin-secret-7f3a91-two";

/// The admin keystore (#507) against the real daemons: a secret set over REST
/// never comes back (reply, transaction GET, `/v1/config`) and never reaches
/// `nos-logd`; a GET-then-PUT round trip keeps the stored value (the mask is
/// not the value); rotation replaces it; the saved file is owner-only.
async fn rest_secrets(dock: &crate::docker::Dock, a: &Router) -> anyhow::Result<()> {
    let tx = format!("/v1/transactions/{REST_TX}");
    let key = format!("{tx}/admin/key/e2e-k1");
    let no_leak = |what: &str, body: &str| -> anyhow::Result<()> {
        if body.contains(SECRET_ONE) || body.contains(SECRET_TWO) {
            bail!("router-a: {what} leaked an admin secret: {body}");
        }
        Ok(())
    };
    let saved = || async {
        a.rest_expect(Method::POST, "/v1/config/save", None, 204)
            .await?;
        Ok::<_, anyhow::Error>(dock.exec_root("router-a", &["cat", SAVED_CONFIG]).await?.1)
    };
    let set = |secret: &str| format!(r#"{{"label":"e2e-k1","secret":"{secret}"}}"#);

    let commits = a.events.cursor();
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    let put = a
        .rest_expect(Method::PUT, &key, Some(&set(SECRET_ONE)), 200)
        .await?;
    no_leak("the PUT reply", &put)?;
    let whole = a.rest_expect(Method::GET, &tx, None, 200).await?;
    no_leak("GET of the transaction", &whole)?;
    no_leak(
        "GET of the key",
        &a.rest_expect(Method::GET, &key, None, 200).await?,
    )?;
    if !whole.contains("<hidden>") {
        bail!("router-a: the transaction does not show the masked secret: {whole}");
    }
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    let running = a.rest_expect(Method::GET, "/v1/config", None, 200).await?;
    no_leak("GET /v1/config", &running)?;
    if !running.contains("e2e-k1") {
        bail!("router-a: the committed key label is missing from /v1/config");
    }

    // GET-then-PUT of the whole (masked) config keeps the stored secret.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    let snapshot = a.rest_expect(Method::GET, &tx, None, 200).await?;
    let snapshot: serde_json::Value = serde_json::from_str(&snapshot)?;
    a.rest_expect(Method::PUT, &tx, Some(&snapshot["config"].to_string()), 200)
        .await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    let file = saved().await?;
    if !file.contains(SECRET_ONE) || file.contains("<hidden>") {
        bail!(
            "router-a: the mask round trip changed the stored secret:
{file}"
        );
    }
    // A mask for a label that holds nothing is refused, not stored.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(
        Method::PUT,
        &format!("{tx}/admin/key/ghost"),
        Some(r#"{"label":"ghost","secret":"<hidden>"}"#),
        422,
    )
    .await?;
    a.rest_expect(Method::DELETE, &tx, None, 204).await?;

    // Rotation under the same label: the old value is gone, the new one stored.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    no_leak(
        "the rotation PUT",
        &a.rest_expect(Method::PUT, &key, Some(&set(SECRET_TWO)), 200)
            .await?,
    )?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    let file = saved().await?;
    if file.contains(SECRET_ONE) || !file.contains(SECRET_TWO) {
        bail!(
            "router-a: rotation did not replace the stored secret:
{file}"
        );
    }
    match dock
        .exec_root("router-a", &["stat", "-c", "%a", SAVED_CONFIG])
        .await?
    {
        (0, mode) if mode.trim() == "600" => {}
        (code, mode) => bail!("router-a: {SAVED_CONFIG} mode is {mode:?} (exit {code}), want 600"),
    }

    // Clean up, then check nothing the daemons logged (the stream nos-logd
    // collects) ever held a secret.
    a.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    a.rest_expect(Method::DELETE, &key, None, 204).await?;
    a.rest_expect(Method::POST, &format!("{tx}/commit"), None, 200)
        .await?;
    a.wait_n_pat(commits, pat("config-committed", &[]), 4, 30)
        .await?;
    let logs = a
        .rest_expect(Method::GET, "/v1/logs?limit=20000", None, 200)
        .await?;
    no_leak("GET /v1/logs", &logs)?;
    for secret in [SECRET_ONE, SECRET_TWO] {
        // quiet: the assertion is on the text of the log lines themselves
        if a.count_fresh(secret).await != 0 {
            bail!("router-a: a log line holds the admin secret {secret}");
        }
    }
    log("router-a: admin secrets stay out of REST and logs; the mask round trip and rotation keep the stored value");
    Ok(())
}

/// The two checks that sever the very channel they are driven over, run on a
/// throwaway router: an address that is not on the VRF is retried rather than
/// fatal, and unpinning stops the process and closes the port.
async fn rest_destructive(w: &mut World) -> anyhow::Result<()> {
    w.start(R, None, &[]).await?;
    let r = w.get(R)?;
    // A commit that deletes every user is a semantic refusal: 422 (#675), not
    // 400, and the transaction stays open.
    let tx = format!("/v1/transactions/{REST_TX}");
    r.rest_expect(Method::POST, &format!("{tx}?base=current"), None, 201)
        .await?;
    r.rest_expect(Method::DELETE, &format!("{tx}/user"), None, 204)
        .await?;
    r.rest_expect(Method::POST, &format!("{tx}/commit"), None, 422)
        .await?;
    r.rest_expect(Method::GET, &tx, None, 200).await?;
    r.rest_expect(Method::DELETE, &tx, None, 204).await?;
    log("router-r: committing a config with no users is 422 and keeps the transaction");
    r.provision(&[
        "--rest-api-address",
        REST_ABSENT_ADDRESS.s(),
        "--rest-api-port",
        &REST_PORT.to_string(),
    ])
    .await?;
    wait_docker_log(w, "router-r", "rest api stopped listening", 30).await?;
    wait_docker_log(w, "router-r", "rest api not listening yet", 30).await?;

    w.start(R, None, &[]).await?;
    let r = w.get(R)?;
    r.provision(&["--clear-rest-api"]).await?;
    wait_docker_log(
        w,
        "router-r",
        "REST API removed from config, stopping nos-restd",
        30,
    )
    .await?;
    crate::poll::until(10, "the rest api no longer answers", || async {
        Ok((!matches!(r.rest(Method::GET, "/v1/config", None).await, Ok((200, _)))).then_some(()))
    })
    .await
    .map_err(|e| anyhow::anyhow!("the rest api still answers after being unpinned: {e:#}"))?;
    log("router-r: the rest api port is closed after unpinning");

    w.remove(R).await;
    Ok(())
}

// --- syslog (#71) ---

pub(super) const SYSLOG_UDP_LOG: &str = "/var/log/udp.log";
pub(super) const SYSLOG_TCP_LOG: &str = "/var/log/tcp.log";
/// One file per TLS listener: 6514 (defaults), 6515 (TLS 1.2 only, RSA leaf),
/// 6516 (TLS 1.3 with a classical group only).
const SYSLOG_TLS_LOG: &str = "/var/log/tls.log";
const SYSLOG_TLS12_LOG: &str = "/var/log/tls12.log";
const SYSLOG_TLSC_LOG: &str = "/var/log/tlsc.log";

/// A collector that parses RFC 5424 itself (syslog-ng's `syslog()` source),
/// writing one `HOST|PROGRAM|PID|LEVEL|FACILITY|SDATA|MSG` line per message
/// to a file per transport.
pub(super) fn syslog_dockerfile() -> &'static str {
    "FROM debian:trixie-slim\n\
     RUN apt-get update && apt-get install -y --no-install-recommends syslog-ng-core \\\n \
     && rm -rf /var/lib/apt/lists/*\n"
}

fn syslog_conf() -> String {
    // peer-verify(no): nos presents no client certificate (server auth only).
    let tls = |port: u16, cert: &str, extra: &str| {
        format!(
            "syslog(ip(0.0.0.0) transport(\"tls\") port({port}) \
             tls(key-file(\"/etc/syslog-ng/{cert}.key\") cert-file(\"/etc/syslog-ng/{cert}.crt\") \
             peer-verify(no) {extra}));"
        )
    };
    let (s_tls, s_tls12, s_tlsc) = (
        tls(6514, "ecdsa", ""),
        // RFC 9662's SHOULD-offer TLS 1.2 suite, and nothing newer.
        tls(
            6515,
            "rsa",
            "ssl-options(no-tlsv13) cipher-suite(\"ECDHE-RSA-AES128-GCM-SHA256\")",
        ),
        // TLS 1.3, but only a classical group: must be refused in every case.
        tls(
            6516,
            "ecdsa",
            "ssl-options(no-tlsv12) ecdh-curve-list(\"X25519\")",
        ),
    );
    format!(
        "@version: current\n\
         options {{ keep-hostname(yes); chain-hostnames(no); }};\n\
         source s_udp {{ syslog(ip(0.0.0.0) transport(\"udp\") port(514)); }};\n\
         source s_tcp {{ syslog(ip(0.0.0.0) transport(\"tcp\") port(601)); }};\n\
         source s_tls {{ {s_tls} }};\n\
         source s_tls12 {{ {s_tls12} }};\n\
         source s_tlsc {{ {s_tlsc} }};\n\
         template t_line {{ template(\"$HOST|$PROGRAM|$PID|$LEVEL|$FACILITY|$SDATA|$MSG\\n\"); }};\n\
         destination d_udp {{ file(\"{SYSLOG_UDP_LOG}\" template(t_line)); }};\n\
         destination d_tcp {{ file(\"{SYSLOG_TCP_LOG}\" template(t_line)); }};\n\
         destination d_tls {{ file(\"{SYSLOG_TLS_LOG}\" template(t_line)); }};\n\
         destination d_tls12 {{ file(\"{SYSLOG_TLS12_LOG}\" template(t_line)); }};\n\
         destination d_tlsc {{ file(\"{SYSLOG_TLSC_LOG}\" template(t_line)); }};\n\
         log {{ source(s_udp); destination(d_udp); }};\n\
         log {{ source(s_tcp); destination(d_tcp); }};\n\
         log {{ source(s_tls); destination(d_tls); }};\n\
         log {{ source(s_tls12); destination(d_tls12); }};\n\
         log {{ source(s_tlsc); destination(d_tlsc); }};\n"
    )
}

/// Certificates of a TLS server at one address (the syslog collector, an RPKI
/// cache), generated per run: one CA signing an ECDSA and an RSA-2048 leaf (an
/// IP SAN for that address plus a DNS SAN), and an unrelated CA to be refused.
pub(super) struct ServerCerts {
    pub(super) ecdsa_crt: String,
    pub(super) ecdsa_key: String,
    rsa_crt: String,
    rsa_key: String,
    /// `SHA-256:AB:CD:...` of the ECDSA leaf and of a certificate that is not
    /// the server's.
    ecdsa_fingerprint: String,
    wrong_fingerprint: String,
    /// Host files for `--syslog-trust-anchor-file`.
    pub(super) ca_file: std::path::PathBuf,
    other_ca_file: std::path::PathBuf,
}

pub(super) const SERVER_DNS_NAME: &str = "server.e2e";

impl ServerCerts {
    pub(super) fn generate(ip: &str) -> anyhow::Result<Self> {
        use rcgen::{
            BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, RsaKeySize, SanType,
            PKCS_RSA_SHA256,
        };
        use sha2::{Digest, Sha256};
        let ca = |name: &str| -> anyhow::Result<(String, Issuer<'static, KeyPair>)> {
            let key = KeyPair::generate()?;
            let mut p = CertificateParams::new(Vec::<String>::new())?;
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.distinguished_name
                .push(rcgen::DnType::CommonName, name.to_string());
            let cert = p.self_signed(&key)?;
            Ok((cert.pem(), Issuer::new(p, key)))
        };
        let (ca_pem, issuer) = ca("nos-e2e server CA")?;
        let (other_pem, _) = ca("nos-e2e unrelated CA")?;
        let leaf = |key: &KeyPair| -> anyhow::Result<rcgen::Certificate> {
            let mut p = CertificateParams::new(vec![SERVER_DNS_NAME.to_string()])?;
            p.subject_alt_names.push(SanType::IpAddress(ip.parse()?));
            Ok(p.signed_by(key, &issuer)?)
        };
        let ecdsa = KeyPair::generate()?;
        let rsa = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)?;
        let (ecdsa_cert, rsa_cert) = (leaf(&ecdsa)?, leaf(&rsa)?);
        let fingerprint = |der: &[u8]| {
            let hex: Vec<String> = Sha256::digest(der)
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            format!("SHA-256:{}", hex.join(":"))
        };
        // nosemgrep: rust.lang.security.temp-dir.temp-dir -- public CA certificates, not secrets.
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let write = |name: &str, pem: &str| -> anyhow::Result<std::path::PathBuf> {
            let path = dir.join(format!("nos-e2e-server-{pid}-{name}.pem"));
            std::fs::write(&path, pem)?;
            Ok(path)
        };
        Ok(Self {
            ecdsa_crt: ecdsa_cert.pem(),
            ecdsa_key: ecdsa.serialize_pem(),
            rsa_crt: rsa_cert.pem(),
            rsa_key: rsa.serialize_pem(),
            ecdsa_fingerprint: fingerprint(ecdsa_cert.der()),
            wrong_fingerprint: fingerprint(rsa_cert.der()),
            ca_file: write("ca", &ca_pem)?,
            other_ca_file: write("other-ca", &other_pem)?,
        })
    }
}

/// Starts the collector. syslog-ng reads its certificates at startup, so it
/// starts (in the idle container) after they are uploaded.
pub(super) async fn start_syslog_collector(w: &World, certs: &ServerCerts) -> anyhow::Result<()> {
    let conf = syslog_conf();
    w.dock
        .start_plain(
            SYSLOG_COLLECTOR,
            SYSLOG_IMAGE,
            NET,
            IP_SYSLOG.s(),
            &["sleep", "infinity"],
            ("/etc/syslog-ng", "syslog-ng.conf", conf.as_bytes()),
        )
        .await?;
    for (file, contents) in [
        ("ecdsa.crt", &certs.ecdsa_crt),
        ("ecdsa.key", &certs.ecdsa_key),
        ("rsa.crt", &certs.rsa_crt),
        ("rsa.key", &certs.rsa_key),
    ] {
        w.dock
            .upload(
                SYSLOG_COLLECTOR,
                "/etc/syslog-ng",
                file,
                contents.as_bytes(),
            )
            .await?;
    }
    let (code, out) = w
        .dock
        .exec(
            SYSLOG_COLLECTOR,
            &[
                "sh",
                "-c",
                "syslog-ng -F --no-caps -f /etc/syslog-ng/syslog-ng.conf </dev/null >/proc/1/fd/1 2>&1 &",
            ],
        )
        .await?;
    anyhow::ensure!(code == 0, "syslog-ng did not start: {out}");
    Ok(())
}

/// Every line the collector wrote to `file` (empty before the first one).
pub(super) async fn collected(w: &World, file: &str) -> anyhow::Result<Vec<Vec<String>>> {
    let (_, out) = w.dock.exec(SYSLOG_COLLECTOR, &["cat", file]).await?;
    Ok(out
        .lines()
        .filter(|l| l.matches('|').map(|_| 1_usize).sum::<usize>() >= 6)
        .map(|l| l.splitn(7, '|').map(str::to_string).collect())
        .collect())
}

/// Waits for a collected line `f` accepts and returns it.
pub(super) async fn wait_collected(
    w: &World,
    file: &str,
    what: &str,
    secs: u64,
    f: impl Fn(&[String]) -> bool,
) -> anyhow::Result<Vec<String>> {
    let l = crate::poll::until(
        secs,
        &format!("collector {file}: a line matching {what}"),
        || async { Ok(collected(w, file).await?.into_iter().find(|l| f(l))) },
    )
    .await?;
    log(format!("collector {file}: saw {what}"));
    Ok(l)
}

/// `docker logs` of `container` with ANSI colour codes removed (the daemons'
/// `fmt` layer colours field names even into a pipe).
pub(super) async fn plain_docker_logs(w: &World, container: &str) -> anyhow::Result<String> {
    let raw = w.dock.logs(container).await?;
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for e in chars.by_ref() {
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// RFC 5424 export from `nos-logd` to a real syslog-ng, over both transports,
/// from inside `rt1`'s VRF (eth0 is enslaved to it, so an unscoped socket
/// could not reach the collector): hostname, program, instance, facility and
/// level parsed by an independent implementation, the level filter, a TCP
/// reconnect after the collector restarts, and removal.
pub async fn syslog(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("building/starting the syslog collector");
    w.dock
        .ensure_image(SYSLOG_IMAGE, syslog_dockerfile())
        .await?;
    let certs = ServerCerts::generate(IP_SYSLOG.s())?;
    start_syslog_collector(w, &certs).await?;

    let addr = IP_SYSLOG.s().to_string();
    a.provision(&["--hostname", SYSLOG_HOSTNAME]).await?;
    for (name, transport) in [("c-udp", "udp"), ("c-tcp", "tcp")] {
        a.provision(&[
            "--hostname",
            SYSLOG_HOSTNAME,
            "--syslog-server",
            name,
            "--syslog-address",
            &addr,
            "--syslog-transport",
            transport,
            "--syslog-routing-table",
            "rt1",
            "--syslog-facility",
            "local3",
        ])
        .await?;
    }

    // Nothing logs at info in steady state, and each sink only sees what is
    // logged after it connected: one more commit gives both a line.
    a.provision(&["--hostname", SYSLOG_HOSTNAME]).await?;
    for file in [SYSLOG_UDP_LOG, SYSLOG_TCP_LOG] {
        // nos-configd's own commit line, with the hostname we configured,
        // the facility and an info level; its PROCID is the NILVALUE.
        let l = crate::poll::until(30, &format!("{file}: a nos-configd info line"), || async {
            // A sink that connected late missed the earlier commits.
            a.provision(&["--hostname", SYSLOG_HOSTNAME]).await?;
            Ok(collected(w, file).await?.into_iter().find(|l| {
                l[0] == SYSLOG_HOSTNAME
                    && l[1] == "nos-configd"
                    && l[3] == "info"
                    && l[4] == "local3"
                    // `nos-configd` logs a commit audit line too.
                    && l[6].contains("config committed")
            }))
        })
        .await?;
        if !l[5].contains("timeQuality") {
            bail!("unexpected structured data or text in {l:?}");
        }
    }

    // The routers run with RUST_LOG=debug; the default minimum is info, so a
    // collector with no level never sees a debug line.
    let debug = |l: &[String]| l[3] == "debug";
    if collected(w, SYSLOG_TCP_LOG).await?.iter().any(|l| debug(l)) {
        bail!("a debug line reached a collector at the default level");
    }
    a.provision(&[
        "--hostname",
        SYSLOG_HOSTNAME,
        "--syslog-server",
        "c-tcp",
        "--syslog-level",
        "debug",
    ])
    .await?;
    wait_collected(w, SYSLOG_TCP_LOG, "a debug line", 60, debug).await?;
    // An instance daemon: APP-NAME nos-ribd/nos-bgpd, PROCID its instance.
    wait_collected(w, SYSLOG_TCP_LOG, "an instance daemon's line", 60, |l| {
        (l[1] == "nos-ribd" && l[2] == "rt1") || (l[1] == "nos-bgpd" && l[2] == "r1")
    })
    .await?;
    if collected(w, SYSLOG_UDP_LOG).await?.iter().any(|l| debug(l)) {
        bail!("a debug line reached the udp collector, still at the default level");
    }

    log("restarting the collector: the tcp sink must reconnect");
    let connected = |logs: &str| {
        logs.matches("syslog connected server=c-tcp")
            .map(|_| 1_usize)
            .sum::<usize>()
    };
    let before = connected(&plain_docker_logs(w, "router-a").await?);
    start_syslog_collector(w, &certs).await?;
    crate::poll::until(
        60,
        "nos-logd logs a new 'syslog connected server=c-tcp'",
        || async {
            Ok((connected(&plain_docker_logs(w, "router-a").await?) > before).then_some(()))
        },
    )
    .await?;
    wait_collected(w, SYSLOG_TCP_LOG, "a line after the restart", 60, |_| true).await?;

    log("removing both collectors");
    a.provision(&[
        "--hostname",
        SYSLOG_HOSTNAME,
        "--no-syslog-server",
        "c-udp",
        "--no-syslog-server",
        "c-tcp",
    ])
    .await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (udp, tcp) = (
        collected(w, SYSLOG_UDP_LOG).await?.len(),
        collected(w, SYSLOG_TCP_LOG).await?.len(),
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    if collected(w, SYSLOG_UDP_LOG).await?.len() != udp
        || collected(w, SYSLOG_TCP_LOG).await?.len() != tcp
    {
        bail!("a collector kept receiving lines after its removal");
    }

    syslog_tls(w, &certs).await?;

    a.provision(&["--hostname", "nos"]).await?;
    w.dock.container_remove(SYSLOG_COLLECTOR).await;
    Ok(())
}

/// Polls router-a's `docker logs` (nos-logd does not forward its own logs to
/// the REST stream) until `pattern` shows up more often than `before` times.
pub(super) async fn wait_router_a_log(
    w: &World,
    pattern: &str,
    before: usize,
) -> anyhow::Result<()> {
    crate::poll::until(
        60,
        &format!("nos-logd never logged '{pattern}'"),
        || async {
            if plain_docker_logs(w, "router-a")
                .await?
                .matches(pattern)
                .map(|_| 1_usize)
                .sum::<usize>()
                > before
            {
                log(format!("router-a: saw '{pattern}'"));
                return Ok(Some(()));
            }
            Ok(None::<()>)
        },
    )
    .await
}

pub(super) async fn router_a_log_count(w: &World, pattern: &str) -> anyhow::Result<usize> {
    Ok(plain_docker_logs(w, "router-a")
        .await?
        .matches(pattern)
        .map(|_| 1_usize)
        .sum::<usize>())
}

/// Adds/updates TLS collector `name` on `port`; `extra` are the trust flags.
async fn tls_server(w: &World, name: &str, port: u16, extra: &[&str]) -> anyhow::Result<()> {
    let (addr, port) = (IP_SYSLOG.s().to_string(), port.to_string());
    let mut args = vec![
        "--hostname",
        SYSLOG_HOSTNAME,
        "--syslog-server",
        name,
        "--syslog-address",
        &addr,
        "--syslog-transport",
        "tls",
        "--syslog-port",
        &port,
        "--syslog-routing-table",
        "rt1",
        "--syslog-facility",
        "local3",
    ];
    args.extend_from_slice(extra);
    w.a()?.provision(&args).await
}

/// The collector received a line `file` did not hold before: commits keep
/// producing `nos-configd` info lines until a connected sink forwards one.
async fn expect_tls_delivery(w: &World, file: &str) -> anyhow::Result<()> {
    let before = collected(w, file).await?.len();
    crate::poll::until(
        30,
        &format!("collector {file}: no line arrived over tls"),
        || async {
            w.a()?.provision(&["--hostname", SYSLOG_HOSTNAME]).await?;
            if collected(w, file).await?.len() > before {
                log(format!("collector {file}: a line arrived over tls"));
                return Ok(Some(()));
            }
            Ok(None::<()>)
        },
    )
    .await
}

/// The handshake was refused: `nos-logd` logs it and no collector file grows.
async fn expect_tls_refused(
    w: &World,
    name: &str,
    file: &str,
    before: usize,
) -> anyhow::Result<()> {
    wait_router_a_log(
        w,
        &format!("syslog collector unavailable server={name} error=tls handshake"),
        before,
    )
    .await?;
    let lines = collected(w, file).await?.len();
    for _ in 0..3 {
        w.a()?.provision(&["--hostname", SYSLOG_HOSTNAME]).await?;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if collected(w, file).await?.len() != lines {
        bail!("a line reached {file} from '{name}', whose handshake was refused");
    }
    Ok(())
}

async fn remove_syslog_server(w: &World, name: &str) -> anyhow::Result<()> {
    w.a()?
        .provision(&["--hostname", SYSLOG_HOSTNAME, "--no-syslog-server", name])
        .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    Ok(())
}

/// RFC 5425 / RFC 9662 against syslog-ng (OpenSSL 3.5, which offers
/// `X25519MLKEM768`): trust by CA and by fingerprint over post-quantum TLS 1.3;
/// an unrelated CA, a wrong fingerprint, a wrong name, a TLS 1.2-only collector
/// and a TLS 1.3 collector with a classical group only are all refused by
/// default; `allow-tls12` reaches the TLS 1.2 one (classical, warned) but still
/// never a classical TLS 1.3 one, and turning it off again refuses it once more.
async fn syslog_tls(w: &World, certs: &ServerCerts) -> anyhow::Result<()> {
    let ca = certs.ca_file.to_str().context("ca path")?;
    let other_ca = certs.other_ca_file.to_str().context("other ca path")?;
    let connected = |name: &str, version: &str, kx: &str| {
        format!("syslog connected server={name} version={version} kx={kx}")
    };
    let refused =
        |name: &str| format!("syslog collector unavailable server={name} error=tls handshake");

    log("tls: trust anchor, then fingerprint, on the default (post-quantum TLS 1.3) listener");
    for (name, trust) in [
        ("c-tls-ca", ["--syslog-trust-anchor-file", ca]),
        (
            "c-tls-fp",
            ["--syslog-fingerprint", &certs.ecdsa_fingerprint],
        ),
    ] {
        tls_server(w, name, 6514, &trust).await?;
        wait_router_a_log(w, &connected(name, "TLSv1_3", "X25519MLKEM768"), 0).await?;
        expect_tls_delivery(w, SYSLOG_TLS_LOG).await?;
        remove_syslog_server(w, name).await?;
    }

    log("tls: server-name, right and wrong");
    tls_server(
        w,
        "c-tls-name",
        6514,
        &[
            "--syslog-trust-anchor-file",
            ca,
            "--syslog-server-name",
            SERVER_DNS_NAME,
        ],
    )
    .await?;
    wait_router_a_log(w, &connected("c-tls-name", "TLSv1_3", "X25519MLKEM768"), 0).await?;
    remove_syslog_server(w, "c-tls-name").await?;
    tls_server(
        w,
        "c-tls-badname",
        6514,
        &[
            "--syslog-trust-anchor-file",
            ca,
            "--syslog-server-name",
            "other.e2e",
        ],
    )
    .await?;
    expect_tls_refused(w, "c-tls-badname", SYSLOG_TLS_LOG, 0).await?;
    remove_syslog_server(w, "c-tls-badname").await?;

    log("tls: an unrelated CA and a wrong fingerprint are refused");
    tls_server(
        w,
        "c-tls-badca",
        6514,
        &["--syslog-trust-anchor-file", other_ca],
    )
    .await?;
    expect_tls_refused(w, "c-tls-badca", SYSLOG_TLS_LOG, 0).await?;
    remove_syslog_server(w, "c-tls-badca").await?;
    tls_server(
        w,
        "c-tls-badfp",
        6514,
        &["--syslog-fingerprint", &certs.wrong_fingerprint],
    )
    .await?;
    expect_tls_refused(w, "c-tls-badfp", SYSLOG_TLS_LOG, 0).await?;
    remove_syslog_server(w, "c-tls-badfp").await?;

    log("tls: policy refuses TLS 1.2 and classical TLS 1.3 by default");
    tls_server(w, "c-tls12", 6515, &["--syslog-trust-anchor-file", ca]).await?;
    expect_tls_refused(w, "c-tls12", SYSLOG_TLS12_LOG, 0).await?;
    tls_server(w, "c-tlsc", 6516, &["--syslog-trust-anchor-file", ca]).await?;
    expect_tls_refused(w, "c-tlsc", SYSLOG_TLSC_LOG, 0).await?;

    log("tls: allow-tls12 reaches the TLS 1.2 collector, nothing classical on TLS 1.3");
    tls_server(w, "c-tls12", 6515, &["--syslog-allow-tls12"]).await?;
    wait_router_a_log(w, &connected("c-tls12", "TLSv1_2", ""), 0).await?;
    wait_router_a_log(w, "syslog tls12 classical key exchange server=c-tls12", 0).await?;
    wait_router_a_log(w, "suite=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0).await?;
    expect_tls_delivery(w, SYSLOG_TLS12_LOG).await?;
    // The opt-in never downgrades a collector that does the hybrid exchange.
    remove_syslog_server(w, "c-tlsc").await?;
    tls_server(
        w,
        "c-tls-ca",
        6514,
        &["--syslog-trust-anchor-file", ca, "--syslog-allow-tls12"],
    )
    .await?;
    wait_router_a_log(w, &connected("c-tls-ca", "TLSv1_3", "X25519MLKEM768"), 1).await?;
    remove_syslog_server(w, "c-tls-ca").await?;
    // ... and still refuses the TLS 1.3 listener that offers a classical group only.
    let before = router_a_log_count(w, &refused("c-tlsc")).await?;
    tls_server(
        w,
        "c-tlsc",
        6516,
        &["--syslog-trust-anchor-file", ca, "--syslog-allow-tls12"],
    )
    .await?;
    expect_tls_refused(w, "c-tlsc", SYSLOG_TLSC_LOG, before).await?;
    remove_syslog_server(w, "c-tlsc").await?;

    log("tls: allow-tls12 off again refuses the TLS 1.2 collector");
    let before = router_a_log_count(w, &refused("c-tls12")).await?;
    tls_server(w, "c-tls12", 6515, &["--no-syslog-allow-tls12"]).await?;
    expect_tls_refused(w, "c-tls12", SYSLOG_TLS12_LOG, before).await?;
    remove_syslog_server(w, "c-tls12").await
}

fn expect_body(body: &str, needle: &str) -> anyhow::Result<()> {
    if body.contains(needle) {
        Ok(())
    } else {
        bail!("body lacks '{needle}': {body}")
    }
}

/// #691: an `AF_PACKET` socket created with a protocol is hooked on every
/// device until it is bound, so a frame arriving on *another* interface in
/// that window used to be queued on it. router-b floods eth2 with LLDPDUs
/// (port id `race-eth2`) while router-a's `nos-lldpd` reopens its eth1 socket
/// again and again (every tx-interval change restarts the link); router-a
/// must never learn that neighbor on eth1.
pub async fn l2_socket_race(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let a_start = a.events.cursor();
    w.link_veths().await?;
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    // eth2 carries no config in this phase: bring both ends up by hand.
    for router in ["router-a", "router-b"] {
        w.dock
            .ip(
                NETNS_HELPER_IMAGE,
                Some(router),
                false,
                &["link", "set", "eth2", "up"],
            )
            .await?;
    }
    let on = [
        "--hostname",
        "router-a",
        "--lldp-transmit-interface",
        "eth1",
        "--lldp-receive-interface",
        "eth1",
    ];
    a.provision(&on).await?;
    let link = pat(
        "lldp-link-started",
        &[
            kv("interface", "eth1"),
            kv("transmit", "true"),
            kv("receive", "true"),
        ],
    );
    a.wait_pat(a_start, &link, 60).await?;

    let leaked = pat(
        "lldp-neighbor-learned",
        &[kv("interface", "eth1"), kv("port_id", "race-eth2")],
    );
    let base = a.events.cursor();
    log("flooding eth2 while router-a's nos-lldpd reopens its eth1 socket");
    let flood = w.dock.in_netns(
        PYTHON_HELPER_IMAGE,
        "router-b",
        &["python3", "-c", include_str!("lldp_flood.py")],
    );
    let restarts = async {
        for i in 0..30 {
            let interval = (31 + i % 2).to_string();
            a.provision(&["--hostname", "router-a", "--lldp-tx-interval", &interval])
                .await?;
        }
        anyhow::Ok(())
    };
    let (flooded, restarted) = tokio::join!(flood, restarts);
    flooded?;
    restarted?;
    // Every provision above restarted the link: the socket really was reopened.
    a.wait_n_pat(base, &link, 10, 60).await?;
    a.assert_no_pat(base, &leaked).map_err(|e| {
        anyhow::anyhow!("router-a learned an eth2 frame on its eth1 socket (#691): {e}")
    })?;

    // Back to the default interval (the `lldp` phase expects ttl=120).
    a.provision(&[
        "--lldp-tx-interval",
        "30",
        "--no-lldp-transmit-interface",
        "eth1",
        "--no-lldp-receive-interface",
        "eth1",
    ])
    .await?;
    w.unlink_veths().await;
    Ok(())
}

/// `routes-paging` (#713): `GET /v1/routes/<table>` is paged. 25 extra
/// statics against a page size of 10 force three pages; the walk over
/// `pagination.next` must return each exactly once, in ascending order, and
/// a cursor past the end is an empty last page. (The 1000-prefix server
/// default is covered by unit tests; 1M routes are too heavy for CI.)
pub async fn routes_paging(w: &mut World) -> anyhow::Result<()> {
    const N: usize = 25;
    let a = w.a()?;
    let prefixes: Vec<String> = (0..N).map(|i| format!("10.88.{i}.0/24")).collect();
    let flags = |flag: &str| -> Vec<String> {
        prefixes
            .iter()
            .flat_map(|p| [flag.to_string(), p.clone()])
            .collect()
    };
    let mut add = flags("--static-route");
    add.extend(strings(&["--static-gateway", REDISTRIBUTE_GATEWAY.s()]));
    let get = |path: String| async move {
        let body = a.rest_expect(Method::GET, &path, None, 200).await?;
        anyhow::Ok(serde_json::from_str::<serde_json::Value>(&body)?)
    };
    let before = get("/v1/routes/rt1/summary".into()).await?;
    let static_v4 = |s: &serde_json::Value| {
        s["sources"]
            .as_array()
            .and_then(|v| v.iter().find(|c| c["source"] == "Static"))
            .and_then(|c| c["ipv4"].as_u64())
            .unwrap_or(0)
    };
    a.provision(&add).await?;

    let ours = |items: &[serde_json::Value]| -> Vec<String> {
        items
            .iter()
            .filter_map(|p| p["prefix"].as_str())
            .filter(|p| p.starts_with("10.88."))
            .map(String::from)
            .collect()
    };
    let seen = crate::poll::until(30, "the 25 statics are in the paged walk", || async {
        let seen = ours(&a.routes_walk("rt1", Some(10)).await?);
        Ok((seen.len() == N).then_some(seen))
    })
    .await?;
    if seen != prefixes {
        bail!("paged walk of rt1 returned {seen:?}, expected {prefixes:?}");
    }

    log("a static candidate carries its attributes (#1444)");
    // The `Rib` changes before the driver's record (#1896): poll.
    wait_installed(a, "10.88.0.0/24", "Static", true).await?;
    let all = a.routes_walk("rt1", None).await?;
    let cand = |prefix: &str, source: &str| {
        all.iter()
            .filter(|p| p["prefix"] == prefix)
            .flat_map(|p| p["candidates"].as_array().cloned().unwrap_or_default())
            .find(|c| c["source"] == source)
    };
    let st = cand("10.88.0.0/24", "Static")
        .ok_or_else(|| anyhow::anyhow!("no static candidate for 10.88.0.0/24"))?;
    if st["preference"] != 1
        || st["installed"] != true
        || st["interfaces"] != serde_json::json!([ROUTES_PAGING_IFACE])
        || st["age_secs"].as_u64().is_none_or(|n| n >= 120)
    {
        bail!("static candidate attributes are wrong: {st}");
    }
    let conn = cand(SUBNET.s(), "Connected")
        .ok_or_else(|| anyhow::anyhow!("no connected candidate for {}", SUBNET.s()))?;
    if conn["preference"] != 0 || conn["installed"] != false {
        bail!("connected candidate attributes are wrong: {conn}");
    }

    log("the first page is full and points at the next one");
    let body = a
        .rest_expect(Method::GET, "/v1/routes/rt1?limit=10", None, 200)
        .await?;
    let page: serde_json::Value = serde_json::from_str(&body)?;
    if page["items"].as_array().map(Vec::len) != Some(10)
        || page["pagination"]["limit"] != 10
        || !page["pagination"]["next"].is_string()
    {
        bail!("first page of GET /v1/routes/rt1?limit=10 is wrong: {body}");
    }
    let body = a
        .rest_expect(
            Method::GET,
            "/v1/routes/rt1?after=255.255.255.255/32",
            None,
            200,
        )
        .await?;
    let page: serde_json::Value = serde_json::from_str(&body)?;
    if page["items"] != serde_json::json!([]) || !page["pagination"]["next"].is_null() {
        bail!("a cursor past the end must be an empty last page: {body}");
    }
    a.rest_expect(Method::GET, "/v1/routes/rt1?after=nope", None, 400)
        .await?;

    log("the summary counts the 25 statics (#1445)");
    let after = get("/v1/routes/rt1/summary".into()).await?;
    if static_v4(&after) != static_v4(&before) + N as u64
        || after["ipv4_prefixes"].as_u64() != before["ipv4_prefixes"].as_u64().map(|n| n + N as u64)
    {
        bail!("summary did not grow by {N}: {before} -> {after}");
    }

    log("filters: protocol, exact prefix, longer (#1445)");
    // Walks `base` over `pagination.next`, returning every item.
    let walk = |base: &'static str| async move {
        let (mut items, mut next) = (Vec::new(), None::<String>);
        loop {
            let uri = match &next {
                Some(n) => format!("{base}&after={n}"),
                None => base.to_string(),
            };
            let page = get(uri).await?;
            items.extend(page["items"].as_array().cloned().unwrap_or_default());
            next = page["pagination"]["next"].as_str().map(String::from);
            if next.is_none() {
                return anyhow::Ok(items);
            }
        }
    };
    let statics = walk("/v1/routes/rt1?protocol=static&limit=10").await?;
    if !statics.iter().all(|p| {
        p["candidates"]
            .as_array()
            .is_some_and(|c| c.iter().all(|c| c["source"] == "Static"))
    }) || ours(&statics) != prefixes
    {
        bail!("protocol=static walk is wrong: {statics:?}");
    }
    if !ours(&walk("/v1/routes/rt1?protocol=ospf").await?).is_empty() {
        bail!("protocol=ospf must not list 10.88.x");
    }
    let covered = walk("/v1/routes/rt1?prefix=10.88.0.0/16&longer=true&limit=10").await?;
    let got: Vec<_> = covered
        .iter()
        .filter_map(|p| p["prefix"].as_str().map(String::from))
        .collect();
    if got != prefixes {
        bail!("prefix=10.88.0.0/16&longer=true returned {got:?}");
    }
    let exact = walk("/v1/routes/rt1?prefix=10.88.3.0/24").await?;
    if exact.len() != 1 || exact[0]["prefix"] != "10.88.3.0/24" {
        bail!("exact prefix returned {exact:?}");
    }
    for bad in ["protocol=nope", "prefix=nope", "longer=true"] {
        a.rest_expect(Method::GET, &format!("/v1/routes/rt1?{bad}"), None, 400)
            .await?;
    }

    log("the table list carries the VRF and kernel table (#1445)");
    let tables = get("/v1/routes".into()).await?;
    let rt1 = tables
        .as_array()
        .and_then(|t| t.iter().find(|t| t["table"] == "rt1"))
        .ok_or_else(|| anyhow::anyhow!("rt1 missing from GET /v1/routes: {tables}"))?;
    if rt1["running"] != true
        || rt1["summary"]["kernel_table"] != RT1_KERNEL_TABLE
        || !rt1["summary"]["vrf"].is_string()
    {
        bail!("rt1 entry is wrong: {rt1}");
    }

    a.provision(&flags("--remove-static-route")).await?;
    Ok(())
}

/// #1150: a daemon that stops (SIGSTOP: the process lives, its runtime does
/// not turn) stops beating; `nos-watchdogd` kills and restarts it. `nos-lldpd`
/// is the victim: a fixed singleton nothing else here depends on.
pub async fn daemon_heartbeat(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    let starting =
        crate::events::RouteQ::keys("process-starting", ["process=nos-lldpd".to_string()]);
    // It must have beaten once for the watchdog to expect more.
    // start-ok: state fact, the first beat of nos-lldpd since the lab started
    a.wait_pat(
        crate::events::Cursor::START,
        pat("first-heartbeat", &[kv("role", "~lld")]),
        60,
    )
    .await?;
    let cur = a.events.cursor();
    log("freezing router-a's nos-lldpd with SIGSTOP");
    w.dock
        .signal_process("router-a", "nos-lldpd", "-STOP")
        .await?;
    let a = w.a()?;
    a.wait_pat(
        cur,
        pat(
            "heartbeat-missed-killing-the-hung-process",
            &[kv("process", "nos-lldpd")],
        ),
        90,
    )
    .await?;
    a.wait_ev(cur, &starting, 60).await
}

/// `/proc/<pid>/status` of router-a's first process whose `comm` is `comm` (no `ps` or
/// `pgrep` in the image; status is world-readable).
pub(super) async fn proc_status(w: &World, comm: &str) -> anyhow::Result<String> {
    let script = format!(
        "for p in /proc/[0-9]*; do [ \"$(cat $p/comm 2>/dev/null)\" = {comm} ] && cat $p/status && break; done"
    );
    let (_, out) = w.dock.exec("router-a", &["sh", "-c", &script]).await?;
    if !out.contains("NoNewPrivs:") {
        bail!("no running process {comm} on router-a");
    }
    Ok(out)
}

/// `comm` must run with `NoNewPrivs` `nnp` and, if given, exactly the effective capabilities `cap_eff`.
pub(super) async fn assert_sandbox(
    w: &World,
    comm: &str,
    nnp: u8,
    cap_eff: Option<&str>,
) -> anyhow::Result<()> {
    let st = proc_status(w, comm).await?;
    let want_nnp = format!("NoNewPrivs:\t{nnp}");
    // #1217: the deny-list is one seccomp filter stacked on whatever the container already has
    // (Docker's default profile). Baseline = the unsandboxed `nos-watchdogd` in the same
    // container, so the check holds whatever the lab's profile; `nos-sshd` has no deny-list.
    let filters = |st: &str| {
        st.lines()
            .find_map(|l| l.strip_prefix("Seccomp_filters:"))
            .and_then(|v| v.trim().parse::<u32>().ok())
    };
    let base = filters(&proc_status(w, "nos-watchdogd").await?)
        .context("nos-watchdogd: no Seccomp_filters (host kernel < 5.9?)")?;
    let want_seccomp = format!("Seccomp_filters:\t{}", base + u32::from(nnp));
    let want_cap = cap_eff.map_or(String::new(), |c| format!("CapEff:\t{c}"));
    if !st.contains(&want_nnp) || !st.contains(&want_cap) || !st.contains(&want_seccomp) {
        bail!("{comm}: wanted `{want_nnp}`, `{want_seccomp}` and `{want_cap}`, got:\n{st}");
    }
    log(format!("{comm}: {want_nnp}, {want_seccomp}, {want_cap}"));
    Ok(())
}

/// #1211: every daemon is exec'd through `nos-sandbox-exec`, which sets `NO_NEW_PRIVS` and
/// keeps exactly the target's file capabilities (the same `CapEff` as a direct exec).
/// `nos-ospfd` is checked in `ospf`, `nos-sshd` (exempt, `NoNewPrivs: 0`) in `ssh-hostkey`.
pub async fn sandbox_nnp(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "process-starting",
            [
                "starting process=nos-ribd".to_string(),
                "sandbox=/usr/local/bin/nos-sandbox-exec".to_string(),
            ],
        ),
        0,
        60,
    )
    .await?;
    assert_sandbox(w, "nos-ribd", 1, Some(CAP_EFF_NET_ADMIN_RAW)).await?;
    assert_sandbox(w, "nos-interfaced", 1, Some(CAP_EFF_NET_ADMIN_RAW)).await?;
    assert_sandbox(w, "nos-bgpd", 1, Some(CAP_EFF_NET_RAW_BIND)).await?;
    assert_sandbox(w, "nos-configd", 1, Some(CAP_EFF_NONE)).await?;
    assert_sandbox(w, "nos-logd", 1, Some(CAP_EFF_NONE)).await?;
    assert_sandbox(w, "nos-ntpd", 1, Some(CAP_EFF_SYS_TIME)).await?;
    assert_sandbox(w, "nos-probed", 1, Some(CAP_EFF_NET_RAW)).await?;
    assert_sandbox(w, "nos-relayd", 1, Some(CAP_EFF_NET_RAW_BIND)).await?;
    assert_sandbox(w, "nos-dhcpcd", 1, Some(CAP_EFF_NET_RAW_BIND)).await?;
    assert_sandbox(w, "nos-stampd", 1, Some(CAP_EFF_NET_BIND)).await?;
    // #1217: no daemon was killed by the seccomp deny-list (SIGSYS) since the run began.
    a.assert_count_route(
        &crate::events::RouteQ::keys(
            "process-exited",
            ["exited".to_string(), "signal: 31".to_string()],
        ),
        0,
    )?;
    Ok(())
}

/// MPLS ILM entries (segment routing, #1165): `--ribd-arg=--test-ilm` stands
/// in for the OSPF SR daemon, so the real `nos-ribd` programs real `AF_MPLS`
/// routes, one of each kind: a swap, a PHP pop toward router-b, and a pop
/// followed by a lookup in `rt1`. Self-contained. The proof is `nos-ribd`'s
/// own log line, written only after the kernel accepted the route; removal
/// is the daemon's clean shutdown (SIGINT, `teardown`; read from `docker logs`, the forwarder is already stopped), after which the
/// watchdog's restart installs them again.
// start-ok: the test ILM entries install while the lab comes up, before the router is attached
pub async fn mpls_ilm(w: &mut World) -> anyhow::Result<()> {
    let gw = IP_B.s();
    w.up(&[
        &format!("--ribd-arg=--test-ilm={ILM_SWAP}={gw},{ILM_SWAP_OUT}"),
        &format!("--ribd-arg=--test-ilm={ILM_PHP}={gw}"),
        &format!("--ribd-arg=--test-ilm={ILM_LOCAL}"),
    ])
    .await?;
    // docker mounts /proc/sys read-only: the label space is the operator's.
    super::bgp::mpls_ready(w, &["router-a"]).await?;
    let a = w.a()?;
    let installed = |label: u32, out: &str| {
        pat(
            "installed-mpls-ilm-route",
            &[
                kv("table", "rt1"),
                kv("label", &label.to_string()),
                kv("out", out),
            ],
        )
    };
    a.wait_n_pat(
        crate::events::Cursor::START,
        &installed(ILM_SWAP, &format!("[[{ILM_SWAP_OUT}]]")),
        1,
        60,
    )
    .await?;
    a.wait_n_pat(
        crate::events::Cursor::START,
        &installed(ILM_PHP, "[[]]"),
        1,
        30,
    )
    .await?;
    a.wait_n_pat(
        crate::events::Cursor::START,
        &installed(ILM_LOCAL, "[]"),
        1,
        30,
    )
    .await?;
    // A steady state rewrites nothing: the 10 s re-apply finds each entry in
    // the kernel and in its shadow.
    let steady = a.events.cursor();
    a.quiet_over_marker("rib-kernel-applied", steady, 3, 120, |e| {
        matches!(
            &e.kind,
            nos_proto::EventKind::IlmChanged {
                installed: true,
                ..
            }
        )
    })
    .await?;

    let labels = [ILM_SWAP, ILM_PHP, ILM_LOCAL];
    let removed = |label: u32| format!("removed mpls ilm route table=rt1 label={label}");
    let reinstalled = a.events.cursor();
    let since = i32::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    w.dock
        .signal_process("router-a", "nos-ribd", "-INT")
        .await?;
    // `teardown` runs after the log forwarder is stopped, so the removal lines
    // reach `docker logs` (colour codes stripped) but never `nos-logd`.
    crate::poll::until(
        30,
        "the removal lines of every ILM label in docker logs",
        || async {
            let plain = strip_ansi(&w.dock.logs_since("router-a", since).await?);
            Ok(labels
                .iter()
                .all(|&l| plain.contains(&removed(l)))
                .then_some(()))
        },
    )
    .await?;
    a.wait_pat(reinstalled, pat("installed-mpls-ilm-route", &[]), 60)
        .await?;
    Box::pin(ilm_startup_hold(w)).await
}

/// `mpls-ilm`, #1897: a crash-restarted `nos-ribd` keeps a predecessor's ILM
/// entry (`ILM_STALE`, which no owner pushes again) through the startup hold,
/// which `rt1`'s ILM entries alone arm (it has no NOS table route), and
/// removes it at the release. `nos-bgpd` is frozen so the hold cannot end.
async fn ilm_startup_hold(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    super::bgp::established_retry(a).await?;
    let stale = ILM_STALE.to_string();
    let hold = pat("startup-hold-keeping-existing-kernel-routes", &[]);
    let held = pat(
        "keeping-stale-mpls-ilm-routes",
        &[kv("table", "rt1"), kv("held", "1")],
    );
    let released = pat("startup-hold-released", &[]);
    let removed = pat(
        "removed-mpls-ilm-route",
        &[kv("table", "rt1"), kv("label", &ILM_STALE.to_string())],
    );
    let hung = pat(
        "heartbeat-missed-killing-the-hung-process",
        &[kv("process", "nos-bgpd")],
    );
    let (hold_a, held_a, rel_a, rm_a, hung_a) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    let mpls_labels = || async {
        let out = ip(w, &["-f", "mpls", "route", "show"]).await?;
        anyhow::Ok(
            out.lines()
                .filter_map(|l| l.split_whitespace().next()?.parse::<u32>().ok())
                .collect::<Vec<_>>(),
        )
    };
    log("#1897: freeze nos-bgpd and nos-ribd, add a predecessor's ILM entry, SIGKILL nos-ribd");
    Box::pin(super::bgp::frozen(w, "router-a", "nos-bgpd", async {
        super::bgp::frozen(w, "router-a", "nos-ribd", async {
            let vrf = format!("vrf{RT1_KERNEL_TABLE}");
            ip(
                w,
                &[
                    "-f", "mpls", "route", "add", &stale, "dev", &vrf, "proto", "ospf",
                ],
            )
            .await?;
            w.dock.kill_process("router-a", "nos-ribd").await
        })
        .await?;
        a.wait_pat(hold_a, &hold, 20).await?;
        a.wait_pat(held_a, &held, 20).await?;
        if !mpls_labels().await?.contains(&ILM_STALE) {
            bail!("router-a: the held ILM entry {ILM_STALE} is gone");
        }
        a.assert_no_pat(rm_a, &removed)?;
        a.assert_no_pat(rel_a, &released)
    }))
    .await?;
    a.wait_pat(rel_a, &released, 60).await?;
    a.wait_pat(rm_a, &removed, 30).await?;
    a.assert_no_pat(hung_a, &hung)?;
    let labels = mpls_labels().await?;
    if labels.contains(&ILM_STALE)
        || ![ILM_SWAP, ILM_PHP, ILM_LOCAL]
            .iter()
            .all(|l| labels.contains(l))
    {
        bail!("router-a: after the release the ILM labels are {labels:?}");
    }
    Ok(())
}

/// Nexthop groups for multipath routes (#1587). Self-contained. Router-a runs
/// `nos-ribd --inline-multipath` (test-only), so its multipath statics are
/// `RTA_MULTIPATH` routes; `SIGUSR1` (also test-only) turns groups on and the
/// next re-apply migrates each route by one replace. Then: one group serves
/// two prefixes with the same hops and another hop set gets its own; a shrink
/// to one hop and a removal collect the groups only after their last route
/// (`removed nexthop group`, never a `removed route` on the replace). A fresh
/// lab then proves a killed `nos-ribd` adopts its groups: no new group, no
/// route churn.
pub async fn ecmp_nexthop_groups(w: &mut World) -> anyhow::Result<()> {
    let (g1, g2, g3) = (
        REDISTRIBUTE_GATEWAY.s(),
        NHG_GATEWAY_2.s(),
        NHG_GATEWAY_3.s(),
    );
    // The group id of the last grouped replace of `prefix`, from its `added-route` key line.
    let group_of = |a: &Router, prefix: &str, replaced: bool| -> Option<u64> {
        let keys = a.last_ms_field("added-route", &[], "keys")?;
        let line = keys.lines().rfind(|l| {
            l.contains(&format!("prefix={prefix} ")) && (!replaced || l.contains("replaced=true"))
        })?;
        let rest = line.split("nexthop_group=").nth(1)?;
        rest.split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    let added = |p: &str| crate::events::RouteQ::new(p, true).next_hops(2);
    let in_group = |p: &str| {
        crate::events::RouteQ::new(p, true)
            .next_hops(2)
            .grouped(true)
    };
    let installed = crate::events::RouteQ::keys("installed-nexthop-group", []);

    w.up(&["--ribd-arg=--inline-multipath"]).await?;
    let a = w.a()?;
    log("inline: two prefixes over the same two gateways, no group (--inline-multipath)");
    let (b1, b2) = (a.count_route(&added(NHG_P1)), a.count_route(&added(NHG_P2)));
    a.provision(&[
        "--static-route",
        NHG_P1,
        "--static-route",
        NHG_P2,
        "--static-gateway",
        g1,
        "--static-extra-gateway",
        &format!("{NHG_P1}={g2}"),
        "--static-extra-gateway",
        &format!("{NHG_P2}={g2}"),
    ])
    .await?;
    a.wait_n_route(&added(NHG_P1), b1, 60).await?;
    a.wait_n_route(&added(NHG_P2), b2, 60).await?;
    let leaked = a.count_route(&in_group(NHG_P1))
        + a.count_route(&in_group(NHG_P2))
        + a.count_route(&installed);
    if leaked != 0 {
        bail!("router-a: a nexthop group was installed under --inline-multipath");
    }

    log("migration: groups on, each inline route is replaced by one over a shared group");
    let (g_base, m1, m2) = (
        a.count_route(&installed),
        a.count_route(&in_group(NHG_P1)),
        a.count_route(&in_group(NHG_P2)),
    );
    w.dock
        .signal_process("router-a", "nos-ribd", "-USR1")
        .await?;
    a.wait_n_route(&in_group(NHG_P1), m1, 60).await?;
    a.wait_n_route(&in_group(NHG_P2), m2, 60).await?;
    let id1 = group_of(a, NHG_P1, true);
    let id2 = group_of(a, NHG_P2, true);
    if id1.is_none() || id1 != id2 {
        bail!("router-a: the two prefixes should share one group, got {id1:?} and {id2:?}");
    }
    let made = a.count_route(&installed) - g_base;
    if made != 1 {
        bail!("router-a: {made} groups installed for one hop set, expected 1");
    }

    log("a prefix with another hop set gets its own group");
    let b3 = a.count_route(&in_group(NHG_P3));
    a.provision(&[
        "--static-route",
        NHG_P3,
        "--static-gateway",
        g1,
        "--static-extra-gateway",
        &format!("{NHG_P3}={g3}"),
    ])
    .await?;
    a.wait_n_route(&in_group(NHG_P3), b3, 60).await?;
    let id3 = group_of(a, NHG_P3, false);
    if id3.is_none() || id3 == id1 {
        bail!("router-a: {NHG_P3} should have its own group, got {id3:?} (shared: {id1:?})");
    }

    log("shrink to one hop: replaced in place, its group is collected, the other stays");
    let one = crate::events::RouteQ::new(NHG_P3, true)
        .next_hops(1)
        .replaced(true);
    let removed_route = crate::events::RouteQ::new(NHG_P3, false);
    let removed_group = pat("removed-nexthop-group", &[]);
    let removed_shared = pat(
        "removed-nexthop-group",
        &[kv("id", &id1.unwrap_or(0).to_string())],
    );
    let (b_one, b_rr, b_rg) = (
        a.count_route(&one),
        a.count_route(&removed_route),
        a.events.cursor(),
    );
    a.provision(&["--remove-static-extra-gateway", &format!("{NHG_P3}={g3}")])
        .await?;
    a.wait_n_route(&one, b_one, 60).await?;
    a.wait_pat(b_rg, &removed_group, 60).await?;
    a.assert_count_route(&removed_route, b_rr)?;
    a.assert_no_pat(b_rg, &removed_shared)?;

    log("removals: the shared group goes with its last route");
    let gone_p1 = crate::events::RouteQ::new(NHG_P1, false);
    let b_p1 = a.count_route(&gone_p1);
    let shared_cur = a.events.cursor();
    a.provision(&["--remove-static-route", NHG_P3]).await?;
    a.provision(&["--remove-static-route", NHG_P1]).await?;
    // The group collect runs in the pass that removes the route.
    a.wait_n_route(&gone_p1, b_p1, 60).await?;
    a.assert_no_pat(shared_cur, &removed_shared)?;
    a.provision(&["--remove-static-route", NHG_P2]).await?;
    a.wait_pat(shared_cur, &removed_shared, 60).await?;

    log("adoption: a fresh lab, groups on; a killed nos-ribd finds its groups again");
    w.up(&[]).await?;
    let a = w.a()?;
    let b1 = a.count_route(&in_group(NHG_P1));
    a.provision(&[
        "--static-route",
        NHG_P1,
        "--static-gateway",
        g1,
        "--static-extra-gateway",
        &format!("{NHG_P1}={g2}"),
    ])
    .await?;
    a.wait_n_route(&in_group(NHG_P1), b1, 60).await?;
    let starts = a.events.cursor();
    w.dock
        .signal_process("router-a", "nos-ribd", "-KILL")
        .await?;
    a.wait_ms(starts, "nos-ribd-starting", &[], 60).await?;
    // The restarted nos-ribd syncs its table to the kernel at least twice (the daemon's own
    // clock): it adopted its groups, so no group and no route of NHG_P1 is installed again.
    let p1 = crate::events::RouteQ::new(NHG_P1, true);
    a.quiet_over_marker("rib-kernel-applied", starts, 2, 120, |e| {
        crate::events::milestone_matches(e, "installed-nexthop-group", &[]) || p1.matches(e)
    })
    .await
}

/// Prefixes the `ecmp-nexthop-convergence` phase shares one hop set over.
const NHG_CONVERGE_N: usize = 1000;

/// Group-level nexthop replace (#1588): 1000 static routes over the same
/// three gateways share ONE group; dropping one gateway from all of them moves
/// the group to its new two members in one `replaced nexthop group`, with no
/// per-prefix route replace. The elapsed time is logged, not asserted.
pub async fn ecmp_nexthop_convergence(w: &mut World) -> anyhow::Result<()> {
    let (g1, g2, g3) = (
        REDISTRIBUTE_GATEWAY.s(),
        NHG_GATEWAY_2.s(),
        NHG_GATEWAY_3.s(),
    );
    let prefix = |i: usize| format!("198.19.{}.{}/32", i >> 8, i & 255);
    w.up(&[]).await?;
    let a = w.a()?;
    let mut add = vec!["--static-gateway".to_string(), g1.to_string()];
    let mut drop3 = Vec::new();
    for i in 0..NHG_CONVERGE_N {
        let p = prefix(i);
        add.extend(["--static-route".to_string(), p.clone()]);
        add.extend([
            "--static-extra-gateway".to_string(),
            format!("{p}={g2},{g3}"),
        ]);
        drop3.extend([
            "--remove-static-extra-gateway".to_string(),
            format!("{p}={g3}"),
        ]);
    }
    let last = crate::events::RouteQ::new(&prefix(NHG_CONVERGE_N - 1), true)
        .next_hops(3)
        .grouped(true);
    let b_last = a.events.cursor();
    a.provision(&add).await?;
    a.wait_ev(b_last, &last, 120).await?;

    log("drop one sibling from every prefix: the shared group is replaced once");
    let replaced = pat("replaced-nexthop-group", &[]);
    let per_prefix = crate::events::RouteQ::new("198.19", true)
        .starts()
        .replaced(true);
    let (b_group, b_prefix) = (a.events.cursor(), a.count_route(&per_prefix));
    let t0 = std::time::Instant::now();
    a.provision(&drop3).await?;
    a.wait_pat(b_group, &replaced, 120).await?;
    log(format!(
        "nexthop group replaced {} ms after the commit",
        t0.elapsed().as_millis()
    ));
    a.assert_count_route(&per_prefix, b_prefix)?;
    let n = a.count_pat(b_group, &replaced);
    if n != 1 {
        bail!("router-a: {n} groups replaced for one shared hop set, expected 1");
    }
    Ok(())
}

/// A sysctl of router-a as the container sees it (`/proc/sys` is writable
/// there, `systempaths=unconfined`, #1536).
async fn sysctl_get(w: &World, path: &str) -> anyhow::Result<String> {
    match w
        .dock
        .exec_root("router-a", &["cat", &format!("/proc/sys/{path}")])
        .await?
    {
        (0, out) => Ok(out.trim().to_string()),
        (code, out) => bail!("cat /proc/sys/{path} exit {code}: {out}"),
    }
}

async fn sysctl_put(w: &World, path: &str, v: &str) -> anyhow::Result<()> {
    let cmd = format!("echo {v} > /proc/sys/{path}");
    match w.dock.exec_root("router-a", &["sh", "-c", &cmd]).await? {
        (0, _) => Ok(()),
        (code, out) => bail!("{cmd} exit {code}: {out}"),
    }
}

async fn expect_sysctl(w: &World, path: &str, want: &str) -> anyhow::Result<()> {
    let got = sysctl_get(w, path).await?;
    if got != want {
        bail!("/proc/sys/{path} is {got:?}, wanted {want:?}");
    }
    Ok(())
}

/// `Interface.mpls_input` (#1380) against the real kernel file
/// `net.mpls.conf.eth0.input`, which `nos-interfaced` writes itself now that
/// the router containers have a writable `/proc/sys` (#1536): set writes 1,
/// a steady state writes nothing, unset writes the 0 back. Self-contained;
/// needs the host module `mpls_router`.
pub async fn mpls_input(w: &mut World) -> anyhow::Result<()> {
    const FILE: &str = "net/mpls/conf/eth0/input";
    let on = pat(
        "set-mpls-input",
        &[kv("interface", "eth0"), kv("enabled", "true")],
    );
    let off = pat(
        "set-mpls-input",
        &[kv("interface", "eth0"), kv("enabled", "false")],
    );
    w.up(&[]).await?;
    sysctl_put(w, FILE, "0").await?;
    let base = w.a()?.events.cursor();
    w.a()?
        .provision(&["--mpls-input-interface", "eth0"])
        .await?;
    w.a()?.wait_pat(base, &on, 60).await?;
    expect_sysctl(w, FILE, "1").await?;
    // Steady state: nothing to write over two re-apply ticks.
    let base = w.a()?.events.cursor();
    absent_through_resync(w.a()?, base, &[&pat("set-mpls-input", &[])]).await?;
    let base = w.a()?.events.cursor();
    w.a()?
        .provision(&["--no-mpls-input-interface", "eth0"])
        .await?;
    w.a()?.wait_pat(base, &off, 60).await?;
    expect_sysctl(w, FILE, "0").await
}

/// Waits for the respawned `nos-interfaced` of `a` to apply the config once (`config-applied`
/// after `from`). `old` is the killed process's pid: its own last `config-applied` (a drift tick
/// just before the kill) is not the restart's.
async fn w_a_applied(
    a: &Router,
    from: crate::events::Cursor,
    old: Option<u32>,
) -> anyhow::Result<()> {
    a.events
        .next(from, "nos-interfaced config-applied", 90, |e| {
            e.source.starts_with("nos-interfaced")
                && Some(e.pid) != old
                && crate::events::milestone_matches(e, "config-applied", &[])
        })
        .await
        .map(drop)
}

/// Takes `eth1` out of router-a's config (provisioning only ever adds).
async fn drop_eth1(a: &Router) -> anyhow::Result<()> {
    a.edit(|c| {
        c.interfaces.retain(|i| i.name != "eth1");
        Ok(())
    })
    .await
    .map(drop)
}

/// `Interface.l3` (#1536) against the real `net.ipv{4,6}.conf` files. Writes
/// only on a difference, `conf.all` neutralised, `accept_ra` 2/1, the original
/// restored when a link leaves config and left (logged) after a
/// `nos-interfaced` restart forgot it. Self-contained; uses a veth `eth1`.
pub async fn interface_sysctl(w: &mut World) -> anyhow::Result<()> {
    let res = interface_sysctl_body(w).await;
    // The veth `eth1` would steal the name `port-aggregate`'s docker NICs
    // need (#1687); remove it even when an assertion failed.
    w.unlink_veth("eth1").await;
    res
}

async fn interface_sysctl_body(w: &mut World) -> anyhow::Result<()> {
    const PA0: &str = "net/ipv4/conf/eth0/proxy_arp";
    const PA1: &str = "net/ipv4/conf/eth1/proxy_arp";
    const SR_ALL: &str = "net/ipv4/conf/all/send_redirects";
    const SR0: &str = "net/ipv4/conf/eth0/send_redirects";
    const RA0: &str = "net/ipv6/conf/eth0/accept_ra";
    const RP0: &str = "net/ipv4/conf/eth0/rp_filter";
    const RP_ALL: &str = "net/ipv4/conf/all/rp_filter";
    let set = |dev: &str, path: &str, v: &str| {
        pat(
            "set-sysctl",
            &[kv("interface", dev), kv("sysctl", path), kv("value", v)],
        )
    };
    w.up(&[]).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.ensure_veth("eth1").await?;

    // 1. A configured knob is written to the real file.
    let want = set("eth0", PA0, "1");
    let base = w.a()?.events.cursor();
    w.a()?.provision(&["--proxy-arp-interface", "eth0"]).await?;
    w.a()?.wait_pat(base, &want, 60).await?;
    expect_sysctl(w, PA0, "1").await?;

    // 1b. #1872: container root writes net.* but nothing else under /proc/sys,
    // nor /proc/sysrq-trigger. An empty append opens the file for writing and
    // sends no byte, so a regression cannot change the lab host.
    let mpls = "net/mpls/platform_labels";
    if w.dock
        .exec_root("router-a", &["test", "-e", &format!("/proc/sys/{mpls}")])
        .await?
        .0
        == 0
    {
        let v = sysctl_get(w, mpls).await?;
        sysctl_put(w, mpls, &v).await?;
    }
    for path in [
        "/proc/sys/kernel/core_pattern",
        "/proc/sys/kernel/modprobe",
        "/proc/sys/vm/drop_caches",
        "/proc/sysrq-trigger",
    ] {
        let cmd = format!(": >> {path}");
        let (code, out) = w.dock.exec_root("router-a", &["sh", "-c", &cmd]).await?;
        anyhow::ensure!(
            // A rootless or userns-remapped docker (a dev host) denies it
            // with EACCES whatever the path lists say; rootful gives EROFS.
            code != 0
                && (out.contains("Read-only file system") || out.contains("Permission denied")),
            "root could open {path} for writing (exit {code}): {out}"
        );
    }
    let (code, out) = w
        .dock
        .exec_root("router-a", &["sh", "-c", "wc -c < /proc/kcore"])
        .await?;
    anyhow::ensure!(
        code == 0 && out.trim() == "0",
        "/proc/kcore is not masked (exit {code}): {out}"
    );

    // 2. `conf.all` is held at the neutral 0 (the kernel ORs it with the
    // device's), so the device's own send_redirects 0 takes effect.
    // The first resync after `up` wrote it (state, not an event that may be past).
    crate::poll::until(60, "conf.all send_redirects held at 0", || async {
        Ok((sysctl_get(w, SR_ALL).await? == "0").then_some(()))
    })
    .await?;
    expect_sysctl(w, SR0, "0").await?;

    // 3. A steady state writes nothing in a whole resync.
    let base = w.a()?.events.cursor();
    absent_through_resync(
        w.a()?,
        base,
        &[&pat("set-sysctl", &[kv("interface", "eth0")])],
    )
    .await?;

    // 4. accept_ra is 2 on a forwarding link, 1 once IPv6 forwarding is off.
    let (two, one) = (set("eth0", RA0, "2"), set("eth0", RA0, "1"));
    let base = w.a()?.events.cursor();
    w.a()?.provision(&["--accept-ra-interface", "eth0"]).await?;
    w.a()?.wait_pat(base, &two, 60).await?;
    expect_sysctl(w, RA0, "2").await?;
    let base = w.a()?.events.cursor();
    w.a()?
        .provision(&[
            "--accept-ra-interface",
            "eth0",
            "--no-ipv6-forwarding-interface",
            "eth0",
        ])
        .await?;
    w.a()?.wait_pat(base, &one, 60).await?;
    expect_sysctl(w, RA0, "1").await?;

    // 5. A link leaving config gets the value NOS replaced back.
    let pre = sysctl_get(w, PA1).await?;
    let want = set("eth1", PA1, "1");
    let base = w.a()?.events.cursor();
    w.a()?.provision(&["--proxy-arp-interface", "eth1"]).await?;
    w.a()?.wait_pat(base, &want, 60).await?;
    expect_sysctl(w, PA1, "1").await?;
    let restored = pat(
        "restored-sysctl",
        &[
            kv("interface", "eth1"),
            kv("sysctl", PA1),
            kv("value", &pre.clone()),
        ],
    );
    let base = w.a()?.events.cursor();
    drop_eth1(w.a()?).await?;
    w.a()?.wait_pat(base, &restored, 60).await?;
    expect_sysctl(w, PA1, &pre).await?;

    // 6. Restart limit: the new daemon forgot the original, so a removal
    // leaves the value and says so.
    let base = w.a()?.events.cursor();
    w.a()?.provision(&["--proxy-arp-interface", "eth1"]).await?;
    w.a()?.wait_pat(base, &want, 60).await?;
    let killed = w.a()?.events.cursor();
    let old = w.a()?.events.last_pid("nos-interfaced");
    w.dock.kill_process("router-a", "nos-interfaced").await?;
    w_a_applied(w.a()?, killed, old).await?;
    // Already right after the restart: nothing is written.
    absent_through_resync(w.a()?, killed, &[&want]).await?;
    let left = pat(
        "left-sysctl",
        &[
            kv("interface", "eth1"),
            kv("sysctl", PA1),
            kv("value", "1"),
            kv("reason", "\"no recorded original\""),
        ],
    );
    let base_left = w.a()?.events.cursor();
    drop_eth1(w.a()?).await?;
    w.a()?.wait_pat(base_left, &left, 60).await?;
    w.a()?.assert_no_pat(base_left, &restored)?;
    expect_sysctl(w, PA1, "1").await?;
    sysctl_put(w, PA1, &pre).await?;

    // 7. uRPF (#1538): unset manages nothing; a mode writes eth0's rp_filter
    // and holds conf.all at 0 (max(all, dev) rules); removal restores both.
    sysctl_put(w, RP_ALL, "2").await?; // a distro floor for NOS to neutralise
    let pre0 = sysctl_get(w, RP0).await?;
    let base = w.a()?.events.cursor();
    absent_through_resync(
        w.a()?,
        base,
        &[&pat("set-sysctl", &[kv("sysctl", "~rp_filter")])],
    )
    .await?;
    expect_sysctl(w, RP_ALL, "2").await?;
    for (mode, val) in [("strict", "1"), ("loose", "2"), ("off", "0")] {
        let want = set("eth0", RP0, val);
        let base = w.a()?.events.cursor();
        w.a()?
            .provision(&["--urpf-interface", &format!("eth0={mode}")])
            .await?;
        w.a()?.wait_pat(base, &want, 60).await?;
        expect_sysctl(w, RP0, val).await?;
        expect_sysctl(w, RP_ALL, "0").await?;
    }
    let unset_urpf = |c: &mut nos_proto::Config| {
        c.interfaces
            .iter_mut()
            .filter(|i| i.name == "eth0")
            .for_each(|i| i.l3.urpf = None);
        Ok(())
    };
    let restored_all = pat(
        "restored-sysctl",
        &[
            kv("interface", "all"),
            kv("sysctl", RP_ALL),
            kv("value", "2"),
        ],
    );
    let base = w.a()?.events.cursor();
    w.a()?.edit(unset_urpf).await?;
    w.a()?.wait_pat(base, &restored_all, 60).await?;
    expect_sysctl(w, RP_ALL, "2").await?;
    expect_sysctl(w, RP0, &pre0).await?;

    // Restart: the original is forgotten, removal leaves the values.
    let want = set("eth0", RP0, "1");
    let base = w.a()?.events.cursor();
    w.a()?
        .provision(&["--urpf-interface", "eth0=strict"])
        .await?;
    w.a()?.wait_pat(base, &want, 60).await?;
    let killed = w.a()?.events.cursor();
    let old = w.a()?.events.last_pid("nos-interfaced");
    w.dock.kill_process("router-a", "nos-interfaced").await?;
    w_a_applied(w.a()?, killed, old).await?;
    let left = pat(
        "left-sysctl",
        &[
            kv("interface", "eth0"),
            kv("sysctl", RP0),
            kv("value", "1"),
            kv("reason", "\"no recorded original\""),
        ],
    );
    let base_left = w.a()?.events.cursor();
    w.a()?.edit(unset_urpf).await?;
    w.a()?.wait_pat(base_left, &left, 60).await?;
    w.a()?.assert_no_pat(
        base_left,
        pat("restored-sysctl", &[kv("sysctl", "~rp_filter")]),
    )?;
    expect_sysctl(w, RP0, "1").await?;
    expect_sysctl(w, RP_ALL, "0").await?;
    sysctl_put(w, RP0, &pre0).await?;
    sysctl_put(w, RP_ALL, "0").await
}

/// `s` without ANSI colour sequences (`docker logs` keeps the daemons' own).
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for d in chars.by_ref() {
                if d == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// #1514: `nos-ribd` owns only the routes it installed (`rtm_protocol` 200).
/// A hand-added `proto boot` route in its table survives every reconcile,
/// while a stray route of protocol 200 is removed as unwanted; a foreign route
/// on a prefix NOS config wants is replaced once and then owned.
pub async fn foreign_route(w: &mut World) -> anyhow::Result<()> {
    const BOOT: &str = "203.0.113.0/24";
    const OURS: &str = "203.0.113.128/25";
    const CLASH: &str = "192.0.2.0/24";
    // #1891: a `proto kernel` route NOS must keep.
    const KERNEL: &str = "198.18.213.0/24";
    let a = w.a()?;
    let a_start = a.events.cursor();
    let dock = &w.dock;
    let table = RT1_KERNEL_TABLE.to_string();
    let gw = REDISTRIBUTE_GATEWAY.s();
    let stub = |op: &'static str, prefix: &'static str, proto: &'static str| {
        let table = table.clone();
        async move {
            let cmd = ["nos-route-stub", op, prefix, gw, &table, proto];
            match dock.exec_root("router-a", &cmd).await? {
                (0, _) => anyhow::Ok(()),
                (code, out) => bail!("nos-route-stub {op} {prefix} exit {code}: {out}"),
            }
        }
    };
    let has = |prefix: &'static str| {
        let table = table.clone();
        async move {
            let cmd = ["nos-route-stub", "has", prefix, &table];
            anyhow::Ok(dock.exec_root("router-a", &cmd).await?.0 == 0)
        }
    };
    let removed = |prefix: &str| crate::events::RouteQ::new(prefix, false);
    let boot_cur = a.events.cursor();
    let clash_base = a.count_route(&removed(CLASH));

    let redistributed = std::cell::Cell::new(false);
    log("hand-adding a proto boot route, a proto 200 route and a boot route on a wanted prefix");
    let res: anyhow::Result<()> = async {
        stub("add", BOOT, "3").await?;
        stub("add", OURS, "200").await?;
        stub("add", CLASH, "3").await?;
        a.provision(&["--static-route", CLASH, "--static-gateway", gw])
            .await?;
        a.wait_ms(
        a_start,
            "replaced-foreign-route",
            &[("prefix".to_string(), CLASH.to_string())],
            90,
        )
        .await?;
        a.wait_route(CLASH, true, None, None, None, None).await?;
        // #1896 control: a replaced foreign route is installed.
        wait_installed(a, CLASH, "Static", true).await?;
        // Our own protocol, not wanted: removed by the reconcile.
        a.wait_n_route(&removed(OURS), 0, 60).await?;
        // > 2 reapply ticks (10 s): the boot route is never touched.
        a.quiet_over_marker("rib-kernel-applied", boot_cur, 3, 120, |e| {
            matches!(&e.kind, nos_proto::EventKind::RouteChanged { prefix, installed: false, .. } if prefix == BOOT)
        })
        .await?;
        if !has(BOOT).await? {
            bail!("the proto boot route {BOOT} was removed");
        }
        a.provision(&["--remove-static-route", CLASH]).await?;
        a.wait_n_route(&removed(CLASH), clash_base, 30).await?;
        if !has(BOOT).await? {
            bail!("the proto boot route {BOOT} was removed with the static route");
        }

        // #1891: a `proto kernel` route (a connected one) is never replaced.
        log("a proto kernel route on a prefix a NOS static wants: kept");
        let kept = pat("kept-kernel-route", &[kv("prefix", KERNEL)]);
        let replaced = pat("replaced-foreign-route", &[kv("prefix", KERNEL)]);
        let kept_cur = a.events.cursor();
        stub("add", KERNEL, "2").await?;
        a.provision(&["--static-route", KERNEL, "--static-gateway", gw])
            .await?;
        a.wait_pat(kept_cur, &kept, 30).await?;
        a.assert_no_pat(kept_cur, &replaced)?;
        expect_kernel_proto(w, KERNEL).await?;
        // #1896: the kept kernel route is not ours: not installed.
        wait_installed(a, KERNEL, "Static", false).await?;

        // router-a must not redistribute statics into BGP here (an earlier
        // phase may leave `redistribute` on): its own static would be BGP's
        // best and router-b's route would never reach `nos-ribd` (#1895).
        a.edit(|c| {
            for t in c.routing_tables.iter_mut().filter(|t| t.name == "rt1") {
                let before = t.redistribute.len();
                t.redistribute
                    .retain(|r| r.to != nos_proto::RedistributeTarget::Bgp);
                redistributed.set(before != t.redistribute.len());
            }
            Ok(())
        })
        .await?;
        Box::pin(ipv4_replace_appends(w)).await
    }
    .await;
    if redistributed.get() {
        let _ = a.provision(&super::bgp::redistribute()).await;
    }
    let _ = a.provision(&["--remove-static-route", KERNEL]).await;
    let _ = stub("del", KERNEL, "2").await;
    let _ = stub("del", BOOT, "3").await;
    let _ = w
        .b()?
        .provision(&["--remove-static-route", STALE_PREFIX])
        .await;
    let _ = a.provision(&["--remove-static-route", STALE_PREFIX]).await;
    let table = RT1_KERNEL_TABLE.to_string();
    let _ = ip(
        w,
        &[
            "route",
            "del",
            STALE_PREFIX,
            "table",
            &table,
            "proto",
            "kernel",
        ],
    )
    .await;
    res
}

/// Polls (up to 30 s) `GET /v1/routes/rt1` until the `source` candidate of
/// `prefix` shows `installed` = `want` (#1896: the driver's record, updated
/// after the log line of a full apply).
async fn wait_installed(r: &Router, prefix: &str, source: &str, want: bool) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!("{}: {prefix} {source} installed={want}", r.name()),
        || async {
            let all = r.routes_walk("rt1", None).await?;
            let seen = all
                .iter()
                .filter(|p| p["prefix"] == prefix)
                .flat_map(|p| p["candidates"].as_array().cloned().unwrap_or_default())
                .find(|c| c["source"] == source)
                .map(|c| c["installed"].clone());
            Ok((seen == Some(serde_json::Value::Bool(want))).then_some(()))
        },
    )
    .await?;
    log(format!("{}: {prefix} {source} installed={want}", r.name()));
    Ok(())
}

/// `foreign-route`'s IPv4 prefix for the #1895 replace steps.
const STALE_PREFIX: &str = "198.18.214.0/24";

/// Router-a's routes for `prefix` in `rt1`'s kernel table, one per line.
async fn routes_of(w: &World, prefix: &str) -> anyhow::Result<Vec<String>> {
    let table = RT1_KERNEL_TABLE.to_string();
    let out = ip(w, &["route", "show", "table", &table, prefix]).await?;
    Ok(out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect())
}

/// Polls (up to 30 s) until `prefix` has exactly one route in `rt1`'s table
/// and it contains every one of `want`.
async fn one_route(w: &World, prefix: &str, want: &[&str]) -> anyhow::Result<()> {
    crate::poll::until(
        30,
        &format!("router-a: {prefix} wanted one route with {want:?}"),
        || async {
            let got = routes_of(w, prefix).await?;
            Ok((got.len() == 1 && want.iter().all(|x| got[0].contains(x))).then_some(()))
        },
    )
    .await
}

/// #1895: an IPv4 replace appends the new route and deletes the old one by
/// protocol 200, so it never overwrites a `proto kernel` route that took the
/// slot behind a stale record. `nos-configd` frozen makes that window
/// deterministic: no full apply can run, a BGP delta still reaches `nos-ribd`.
async fn ipv4_replace_appends(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let gw = REDISTRIBUTE_GATEWAY.s();
    let via_b = format!("via {} ", IP_B.s());
    let via_gw = format!("via {gw} ");
    let table = RT1_KERNEL_TABLE.to_string();
    let originate = [
        "--static-route",
        STALE_PREFIX,
        "--static-gateway",
        gw,
        "--redistribute",
    ];

    log("#1895: a distance-250 static, then router-b's BGP route replaces it");
    let added = crate::events::RouteQ::new(STALE_PREFIX, true);
    let base = a.events.cursor();
    a.provision(&[
        "--static-route",
        STALE_PREFIX,
        "--static-gateway",
        gw,
        "--static-distance",
        "250",
    ])
    .await?;
    a.wait_ev(base, &added, 30).await?;
    let to_b = crate::events::RouteQ::new(STALE_PREFIX, true)
        .gateway(IP_B.s())
        .replaced(true);
    let base = a.events.cursor();
    b.provision(&originate).await?;
    a.wait_ev(base, &to_b, 60).await?;
    one_route(w, STALE_PREFIX, &[&via_b, "proto 200"]).await?;
    let to_gw = crate::events::RouteQ::new(STALE_PREFIX, true)
        .gateway(gw)
        .replaced(true);
    let base = a.count_route(&to_gw);
    b.provision(&["--remove-static-route", STALE_PREFIX])
        .await?;
    a.wait_n_route(&to_gw, base, 60).await?;
    one_route(w, STALE_PREFIX, &[&via_gw, "proto 200"]).await?;

    log("#1895: a duplicate NOS route in the slot is removed");
    let dup = pat("removed-duplicate-route", &[kv("prefix", STALE_PREFIX)]);
    let base = a.events.cursor();
    ip(
        w,
        &[
            "route",
            "append",
            STALE_PREFIX,
            "table",
            &table,
            "via",
            IP_B.s(),
            "proto",
            "200",
        ],
    )
    .await?;
    a.wait_pat(base, &dup, 30).await?;
    one_route(w, STALE_PREFIX, &[&via_gw, "proto 200"]).await?;

    log("#1895: nos-configd frozen, a proto kernel route takes the slot, router-b originates");
    let gone = pat("replaced-route-already-gone", &[kv("prefix", STALE_PREFIX)]);
    let kept = pat("kept-kernel-route", &[kv("prefix", STALE_PREFIX)]);
    let hung = pat(
        "heartbeat-missed-killing-the-hung-process",
        &[kv("process", "nos-configd")],
    );
    let frozen_cur = a.events.cursor();
    let installed_b = crate::events::RouteQ::new(STALE_PREFIX, true).gateway(IP_B.s());
    Box::pin(super::bgp::frozen(w, "router-a", "nos-configd", async {
        // quiet: a resync already past its config read ends first, and nothing marks that
        tokio::time::sleep(Duration::from_secs(2)).await;
        ip(
            w,
            &[
                "route",
                "replace",
                STALE_PREFIX,
                "table",
                &table,
                "dev",
                "eth0",
                "scope",
                "link",
                "proto",
                "kernel",
            ],
        )
        .await?;
        b.provision(&originate).await?;
        if a.events
            .next(frozen_cur, "already gone", 10, is(&gone))
            .await
            .is_err()
        {
            log(
                "router-a: no 'already gone' line while nos-configd is frozen, going on after 10 s",
            );
        }
        Ok(())
    }))
    .await?;
    a.wait_pat(frozen_cur, &gone, 10).await?;
    a.wait_pat(frozen_cur, &kept, 10).await?;
    anyhow::ensure!(
        a.events.count_q(frozen_cur, &installed_b) == 0 && a.events.count_q(frozen_cur, &to_b) == 0,
        "router-a installed router-b's route over the kernel route"
    );
    a.assert_no_pat(frozen_cur, &hung)?;
    one_route(w, STALE_PREFIX, &["proto kernel"]).await?;
    // #1896: the BGP winner is not in the kernel.
    wait_installed(a, STALE_PREFIX, "Bgp", false).await
}

/// #1523: `nos-ribd` honours a static route's `distance`, `tag`, `blackhole`
/// and `interface` against the real kernel: a floating static yields to eBGP
/// and takes over when it is withdrawn, a blackhole is an `RTN_BLACKHOLE`
/// carrying its tag in `show route`, and an IPv6 link-local gateway installs
/// over its pinned interface.
pub async fn static_variants(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let gw = REDISTRIBUTE_GATEWAY.s();
    let added = |p: &str, g: &str| crate::events::RouteQ::new(p, true).gateway(g);
    let removed = |p: &str| crate::events::RouteQ::new(p, false);
    let res: anyhow::Result<()> = async {
        log("floating: router-b originates the prefix over BGP, router-a adds a distance-250 static");
        let bgp = added(FLOAT_PREFIX, IP_B.s());
        let bgp_base = a.count_route(&bgp);
        b.provision(&[
            "--static-route",
            FLOAT_PREFIX,
            "--static-gateway",
            gw,
            "--redistribute",
        ])
        .await?;
        a.wait_n_route(&bgp, bgp_base, 60).await?;
        let own = added(FLOAT_PREFIX, gw);
        let own_base = a.count_route(&own);
        a.provision(&[
            "--static-route",
            FLOAT_PREFIX,
            "--static-gateway",
            gw,
            "--static-distance",
            "250",
        ])
        .await?;
        // The resync has applied the static (preference 250) beside eBGP's 20.
        crate::poll::until(
            30,
            &format!("router-a: show route {FLOAT_PREFIX} has Static 250 beside Bgp 20"),
            || async {
                let shown = a.routes_walk("rt1", None).await?;
                let pref = |source: &str| {
                    shown
                        .iter()
                        .filter(|p| p["prefix"] == FLOAT_PREFIX)
                        .flat_map(|p| p["candidates"].as_array().cloned().unwrap_or_default())
                        .find(|c| c["source"] == source)
                        .map(|c| c["preference"].clone())
                };
                Ok((pref("Static") == Some(250.into()) && pref("Bgp") == Some(20.into()))
                    .then_some(()))
            },
        )
        .await?;
        // REST shows the resync applied the static: it chose no install.
        a.assert_count_route(&own, own_base)?;
        b.provision(&["--remove-static-route", FLOAT_PREFIX]).await?;
        a.wait_n_route(&own, own_base, 60).await?;
        a.provision(&["--remove-static-route", FLOAT_PREFIX]).await?;

        log("blackhole: a tagged blackhole static is a kernel discard route");
        let hole = RoutePat { prefix: BLACKHOLE_STATIC, installed: true, source: None, next_hops: None, backup: None, discard: Some(true) };
        let hole_base = a.events.cursor();
        a.provision(&[
            "--static-route",
            BLACKHOLE_STATIC,
            "--static-blackhole",
            "--static-tag",
            "77",
        ])
        .await?;
        a.wait_route_pat(hole_base, &hole, 30).await?;
        let shown = a.routes_walk("rt1", None).await?;
        let seen = shown
            .iter()
            .filter(|p| p["prefix"] == BLACKHOLE_STATIC)
            .any(|p| {
                p["candidates"].as_array().into_iter().flatten().any(|c| {
                    c["source"] == "Static" && c["tag"] == 77 && c["discard"] == true
                })
            });
        if !seen {
            bail!("router-a: show route lacks the tag-77 discard Static for {BLACKHOLE_STATIC}");
        }
        let gone = removed(BLACKHOLE_STATIC);
        let gone_base = a.count_route(&gone);
        a.provision(&["--remove-static-route", BLACKHOLE_STATIC])
            .await?;
        a.wait_n_route(&gone, gone_base, 30).await?;

        log("link-local: router-b's observed fe80 address as a gateway pinned to eth0");
        let body = b
            .rest_expect(Method::GET, "/v1/interfaces/eth0", None, 200)
            .await?;
        let status: serde_json::Value = serde_json::from_str(&body)?;
        // Observed kernel state: on the interface, or on the subinterface
        // that carries its address.
        let ll = std::iter::once(&status)
            .chain(status["subinterfaces"].as_array().into_iter().flatten())
            .find_map(|s| s["link_local_address"].as_str())
            .context("router-b: eth0 reports no link_local_address")?
            .to_string();
        let ll_added = crate::events::RouteQ::new(LINK_LOCAL_STATIC, true).gateway(&ll.clone());
        let ll_base = a.count_route(&ll_added);
        a.provision(&[
            "--static-route",
            LINK_LOCAL_STATIC,
            "--static-gateway",
            &ll,
            "--static-interface",
            "eth0",
        ])
        .await?;
        a.wait_n_route(&ll_added, ll_base, 30).await?;
        // #1896: the pinned hop's ifindex is only in the driver's record.
        wait_installed(a, LINK_LOCAL_STATIC, "Static", true).await?;
        let ll_gone = removed(LINK_LOCAL_STATIC);
        let ll_gone_base = a.count_route(&ll_gone);
        a.provision(&["--remove-static-route", LINK_LOCAL_STATIC])
            .await?;
        a.wait_n_route(&ll_gone, ll_gone_base, 30).await?;

        log("next-hops (#1556): two gateways are one RTA_MULTIPATH route, then one");
        let two = crate::events::RouteQ::new(ECMP_STATIC, true).next_hops(2);
        let two_base = a.count_route(&two);
        a.provision(&[
            "--static-route",
            ECMP_STATIC,
            "--static-gateway",
            gw,
            "--static-extra-gateway",
            &format!("{ECMP_STATIC}={}", ECMP_EXTRA_GATEWAY.s()),
        ])
        .await?;
        a.wait_n_route(&two, two_base, 30).await?;
        let one = crate::events::RouteQ::new(ECMP_STATIC, true)
            .next_hops(1)
            .replaced(true);
        let one_base = a.count_route(&one);
        a.provision(&[
            "--remove-static-extra-gateway",
            &format!("{ECMP_STATIC}={}", ECMP_EXTRA_GATEWAY.s()),
        ])
        .await?;
        a.wait_n_route(&one, one_base, 30).await?;
        let ecmp_gone = removed(ECMP_STATIC);
        let ecmp_gone_base = a.count_route(&ecmp_gone);
        a.provision(&["--remove-static-route", ECMP_STATIC]).await?;
        a.wait_n_route(&ecmp_gone, ecmp_gone_base, 30).await?;

        log("per-hop interface (#1616): two fe80 gateways on two links, one oif each");
        w.link_veths().await?;
        let eth1 = |id: crate::router::Id, v4: &str, v6: &str| {
            strings(&[
                "--interface",
                "eth1",
                "--address",
                v4,
                "--address6",
                v6,
                "--asn",
                &id.asn.to_string(),
                "--router-id",
                id.rid,
                "--remote-as",
                &id.remote_as.to_string(),
                "--peer",
                id.peer_ip.s(),
            ])
        };
        a.provision_flags(&eth1(crate::router::A, IFACE_ETH1_V4_A, IFACE_ETH1_V6_A))
            .await?;
        b.provision_flags(&eth1(crate::router::B, IFACE_ETH1_V4_B, IFACE_ETH1_V6_B))
            .await?;
        let mut lls = Vec::new();
        for dev in ["eth0", "eth1"] {
            // The link-local address appears once the kernel has the link up.
            let found = crate::poll::until(
                30,
                &format!("router-b: {dev} has a link_local_address"),
                || async {
                    // 404 until `nos-interfaced` has applied the new interface.
                    let Ok(body) = b
                        .rest_expect(Method::GET, &format!("/v1/interfaces/{dev}"), None, 200)
                        .await
                    else {
                        return Ok(None);
                    };
                    let st: serde_json::Value = serde_json::from_str(&body)?;
                    Ok(std::iter::once(&st)
                        .chain(st["subinterfaces"].as_array().into_iter().flatten())
                        .find_map(|x| x["link_local_address"].as_str())
                        .map(str::to_string))
                },
            )
            .await?;
            lls.push(found);
        }
        let hop_added = RoutePat { prefix: IFACE_STATIC, installed: true, source: None, next_hops: Some(2), backup: None, discard: None };
        let hop_base = a.events.cursor();
        a.provision(&[
            "--static-route",
            IFACE_STATIC,
            "--static-gateway",
            &lls[0],
            "--static-interface",
            "eth0",
            "--static-extra-gateway",
            &format!("{IFACE_STATIC}={}", lls[1]),
            "--static-extra-interface",
            &format!("{}=eth1", lls[1]),
        ])
        .await?;
        a.wait_route_pat(hop_base, &hop_added, 30).await?;
        let hop_one = crate::events::RouteQ::new(IFACE_STATIC, true).next_hops(1).replaced(true);
        let hop_one_base = a.count_route(&hop_one);
        a.provision(&[
            "--remove-static-extra-gateway",
            &format!("{IFACE_STATIC}={}", lls[1]),
        ])
        .await?;
        a.wait_n_route(&hop_one, hop_one_base, 30).await?;
        let hop_gone = removed(IFACE_STATIC);
        let hop_gone_base = a.count_route(&hop_gone);
        a.provision(&["--remove-static-route", IFACE_STATIC]).await?;
        a.wait_n_route(&hop_gone, hop_gone_base, 30).await?;

        log("recursive (#1527): a static whose gateway is covered by another static");
        let cover_added = added(RECURSIVE_COVER, gw);
        let cover_base = a.count_route(&cover_added);
        a.provision(&["--static-route", RECURSIVE_COVER, "--static-gateway", gw])
            .await?;
        a.wait_n_route(&cover_added, cover_base, 30).await?;
        // One batched milestone per static (a burst of thousands must not overflow the queue):
        // the key is the log line, `k=v` per field.
        let resolved = crate::events::RouteQ::keys(
            "static-next-hop-resolved",
            [
                format!("prefix={RECURSIVE_STATIC}"),
                format!("gateway={RECURSIVE_GATEWAY}"),
                format!("via={gw}"),
            ],
        );
        let unresolved = crate::events::RouteQ::keys(
            "static-next-hop-unresolved",
            [
                format!("prefix={RECURSIVE_STATIC}"),
                format!("gateway={RECURSIVE_GATEWAY}"),
            ],
        );
        let (res_base, rec_base) = (a.count_route(&resolved), a.count_route(&added(RECURSIVE_STATIC, gw)));
        a.provision(&[
            "--static-route",
            RECURSIVE_STATIC,
            "--static-gateway",
            RECURSIVE_GATEWAY,
        ])
        .await?;
        a.wait_n_route(&resolved, res_base, 30).await?;
        // Installed with the covering route's gateway, not the configured one.
        a.wait_n_route(&added(RECURSIVE_STATIC, gw), rec_base, 30).await?;
        let (unres_base, gone_base) = (a.count_route(&unresolved), a.count_route(&removed(RECURSIVE_STATIC)));
        a.provision(&["--remove-static-route", RECURSIVE_COVER])
            .await?;
        a.wait_n_route(&unresolved, unres_base, 30).await?;
        a.wait_n_route(&removed(RECURSIVE_STATIC), gone_base, 30).await?;
        let (res_base, rec_base) = (a.count_route(&resolved), a.count_route(&added(RECURSIVE_STATIC, gw)));
        a.provision(&["--static-route", RECURSIVE_COVER, "--static-gateway", gw])
            .await?;
        a.wait_n_route(&resolved, res_base, 30).await?;
        a.wait_n_route(&added(RECURSIVE_STATIC, gw), rec_base, 30).await?;
        let gone_base = a.count_route(&removed(RECURSIVE_STATIC));
        a.provision(&["--remove-static-route", RECURSIVE_STATIC])
            .await?;
        a.wait_n_route(&removed(RECURSIVE_STATIC), gone_base, 30).await
    }
    .await;
    // Best effort on every path, so a failure leaves no static behind.
    let cleanup = a
        .provision(&[
            "--remove-static-route",
            FLOAT_PREFIX,
            "--remove-static-route",
            BLACKHOLE_STATIC,
            "--remove-static-route",
            LINK_LOCAL_STATIC,
            "--remove-static-route",
            ECMP_STATIC,
            "--remove-static-route",
            IFACE_STATIC,
            "--remove-static-route",
            RECURSIVE_COVER,
            "--remove-static-route",
            RECURSIVE_STATIC,
        ])
        .await;
    // Log and carry on: the original `res` error is the one reported.
    if let Err(e) = cleanup {
        log(format!("static-variants cleanup (routes) failed: {e:#}"));
    }
    // ponytail: errors with InterfaceNotFound when eth1 was never configured (early failure); logged only.
    for r in [&a, &b] {
        if let Err(e) = r.provision(&["--delete-interface", "eth1"]).await {
            log(format!("static-variants cleanup (eth1) failed: {e:#}"));
        }
    }
    w.unlink_veths().await;
    if let Err(e) = b.provision(&["--remove-static-route", FLOAT_PREFIX]).await {
        log(format!("static-variants cleanup (b route) failed: {e:#}"));
    }
    res?;
    a.established().await
}

/// `connected-oper` (#1533): a connected prefix follows its link's operational
/// state. Router-a addresses `eth1` (a veth to router-b's unaddressed end) and
/// redistributes connected into BGP, so router-b learns `OPER_PREFIX`. Carrier
/// loss (router-b's end down) or admin down withdraws the Connected candidate
/// at once (`nos-ribd` follows `nos-interfaced`'s link events, #1700), and with it the BGP route on router-b; link up
/// restores both. Nothing may reach router-a's kernel for the prefix. The
/// per-device `ignore_routes_with_linkdown` write is real here: the harness
/// containers have `/proc/sys` writable (`systempaths=unconfined`).
pub async fn connected_oper(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    let learned = RoutePat {
        prefix: OPER_PREFIX,
        installed: true,
        source: Some("Bgp"),
        next_hops: None,
        backup: None,
        discard: None,
    };
    let dropped = RoutePat {
        prefix: OPER_PREFIX,
        installed: false,
        source: None,
        next_hops: None,
        backup: None,
        discard: None,
    };
    let withdrawn = pat(
        "connected-prefix-withdrawn-link-down",
        &[kv("prefix", OPER_PREFIX)],
    );
    let restored = pat(
        "connected-prefix-restored-link-up",
        &[kv("prefix", OPER_PREFIX)],
    );
    let installed = crate::events::RouteQ::new(OPER_PREFIX, true);
    let res: anyhow::Result<()> = async {
        let (learned_base, install_base) = (b.events.cursor(), a.events.cursor());
        a.provision_flags(&strings(&[
            "--interface",
            "eth1",
            "--address",
            IFACE_ETH1_V4_A,
            "--asn",
            &A.asn.to_string(),
            "--router-id",
            A.rid,
            "--remote-as",
            &A.remote_as.to_string(),
            "--peer",
            A.peer_ip.s(),
            "--redistribute-connected",
            "bgp",
            // #1689: a loopback's /32 must outlive the eth1 flaps below; it
            // does only while interfaced samples the loopback on `lo<id>`.
            "--loopback-address",
            LOOPBACK_ADDRESS,
        ]))
        .await?;
        w.set_link("router-b", "eth1", true).await?;
        a.wait_connected(OPER_PREFIX).await?;
        a.wait_connected(LOOPBACK_ADDRESS).await?;
        let lo_withdrawn = pat(
            "connected-prefix-withdrawn-link-down",
            &[kv("prefix", LOOPBACK_ADDRESS)],
        );
        let lo_base = a.events.cursor();
        a.wait_pat(
            install_base,
            pat("ignoring-routes-with-linkdown", &[kv("interface", "eth1")]),
            60,
        )
        .await?;
        b.wait_route_pat(learned_base, &learned, 60).await?;

        // Each leg: down withdraws, up restores, in both directions. Carrier
        // loss is held down by the e2e (strong checks). `nos-interfaced`
        // re-applies admin-up within <= 10 s, healing a manual admin down, so
        // that leg only asserts `withdrawn` then `restored` on router-a: the
        // link event wakes `nos-ribd` at once (#1700), a poll could miss it.
        for (router, name, held) in [
            ("router-b", "carrier loss", true),
            ("router-a", "admin down", false),
        ] {
            log(format!("{name}: eth1 of {router} down"));
            let (w_base, d_base) = (a.events.cursor(), b.events.cursor());
            let (r_base, l_base) = (a.events.cursor(), b.events.cursor());
            w.set_link(router, "eth1", false).await?;
            a.wait_pat(w_base, &withdrawn, if held { 15 } else { 30 })
                .await?;
            if held {
                if a.rt1_has(OPER_PREFIX, "Connected").await? {
                    bail!("{name}: rt1 still lists {OPER_PREFIX} as Connected");
                }
                b.wait_route_pat(d_base, &dropped, 60).await?;
                anyhow::ensure!(
                    a.events.count_q(install_base, &installed) == 0,
                    "{name}: router-a installed {OPER_PREFIX}"
                );
                a.assert_no_pat(lo_base, &lo_withdrawn)?;
                if !a.rt1_has(LOOPBACK_ADDRESS, "Connected").await? {
                    bail!("{name}: rt1 lost the loopback {LOOPBACK_ADDRESS}");
                }
                held_back_while_down(w, install_base, &installed).await?;
            }

            w.set_link(router, "eth1", true).await?;
            a.wait_pat(r_base, &restored, if held { 15 } else { 30 })
                .await?;
            a.wait_connected(OPER_PREFIX).await?;
            b.wait_route_pat(l_base, &learned, 60).await?;
            if held {
                expect_kernel_proto(w, OPER_PREFIX).await?;
            }
        }
        oper_shutdown(w, &withdrawn, &restored).await?;
        oper_arp(w).await?;
        Ok(())
    }
    .await;
    let _ = a.provision(&["--no-shutdown-interface", "eth1"]).await;
    let _ = b.provision(&["--remove-static-route", OPER_PREFIX]).await;
    let _ = a.provision(&super::bgp::redistribute()).await;
    let _ = a.provision(&["--delete-interface", "eth1"]).await;
    let _ = a.provision(&["--delete-loopback"]).await;
    w.unlink_veths().await;
    res?;
    a.established().await
}

/// The kernel's own connected route holds `prefix` in `rt1`'s table (#1891).
async fn expect_kernel_proto(w: &World, prefix: &str) -> anyhow::Result<()> {
    let table = RT1_KERNEL_TABLE.to_string();
    let out = ip(w, &["route", "show", "table", &table, prefix]).await?;
    if !out.contains("proto kernel") {
        bail!("router-a: table {table} has no proto kernel route for {prefix}: {out}");
    }
    Ok(())
}

/// `connected-oper`, link held down (#1891): router-b advertises router-a's
/// own down prefix; router-a holds the BGP delta back instead of replacing
/// the kernel's connected route, which stays. router-b withdraws it again
/// before the link comes up (or it would never relearn the prefix).
async fn held_back_while_down(
    w: &World,
    install_base: crate::events::Cursor,
    installed: &crate::events::RouteQ,
) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let held = pat("route-held-back-link-down", &[kv("prefix", OPER_PREFIX)]);
    let replaced = pat("replaced-foreign-route", &[kv("prefix", OPER_PREFIX)]);
    let held_base = a.events.cursor();
    b.provision(&[
        "--static-route",
        OPER_PREFIX,
        "--static-gateway",
        REDISTRIBUTE_GATEWAY.s(),
        "--redistribute",
    ])
    .await?;
    a.wait_pat(held_base, &held, 60).await?;
    anyhow::ensure!(
        a.events.count_q(install_base, installed) == 0,
        "router-a installed {OPER_PREFIX} while its link is down"
    );
    a.assert_no_pat(held_base, &replaced)?;
    expect_kernel_proto(w, OPER_PREFIX).await?;
    b.provision(&["--remove-static-route", OPER_PREFIX]).await
}

/// `l2-mcast-snooping` (#1577): `GET /v1/multicast-snooping/<domain>` lists
/// the groups the bridge learned. router-b sends hand-built IGMPv2 / MLDv1
/// reports into router-a's `eth1`, a plain bridge port with snooping on; the
/// REST view must list the group on `eth1` and agree with `bridge mdb show`
/// (the independent oracle, run in router-a's netns); a leave removes it; with
/// snooping off a report adds nothing.
pub async fn l2_mcast_snooping(w: &mut World) -> anyhow::Result<()> {
    const GROUPS: [(&str, &str); 2] = [("igmp", "239.1.2.3"), ("mld", "ff3e::1234")];
    const PATH: &str = "/v1/multicast-snooping/mc-d";
    let a = w.a()?;
    w.link_veths().await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(PYTHON_HELPER_IMAGE).await?;
    // router-b's end carries no NOS config: up by hand.
    w.dock
        .ip(
            NETNS_HELPER_IMAGE,
            Some("router-b"),
            false,
            &["link", "set", "eth1", "up"],
        )
        .await?;
    let on = |igmp: &str| {
        strings(&[
            "--link-interface",
            "eth1",
            "--switching-profile",
            "mc-sp",
            "--switching-profile-member",
            "mc-d:untagged",
            "--broadcast-domain",
            "mc-d",
            "--igmp-snooping",
            igmp,
            "--mld-snooping",
            igmp,
        ])
    };
    let applied = |on: bool| {
        pat(
            "multicast-snooping-applied",
            &[
                kv("domain", "mc-d"),
                kv("igmp", &on.to_string()),
                kv("mld", &on.to_string()),
                kv("snooping", &on.to_string()),
            ],
        )
    };
    // A new bridge already snoops by default: no `applied` line for "on", so
    // wait for the port to be enslaved instead.
    a.provision(&on("true")).await?;
    crate::poll::until(30, "router-a: eth1 becomes a bridge port", || async {
        let links = w
            .dock
            .in_netns(NETNS_HELPER_IMAGE, "router-a", &["bridge", "link", "show"])
            .await?;
        Ok(links
            .lines()
            .any(|l| l.contains(": eth1") && l.contains(" master br"))
            .then_some(()))
    })
    .await?;

    // The view, polled: the kernel learns a report asynchronously.
    let view = |secs: u64, want: bool, group: &'static str| async move {
        crate::poll::until(
            secs,
            &format!("router-a: group {group} listed={want}"),
            || async {
                let body = a.rest_expect(Method::GET, PATH, None, 200).await?;
                let v: serde_json::Value = serde_json::from_str(&body)?;
                let listed = v["groups"].as_array().is_some_and(|g| {
                    g.iter().any(|e| {
                        e["group"] == group
                            && e["ports"]
                                .as_array()
                                .is_some_and(|p| p.iter().any(|p| p["port"] == "eth1"))
                    })
                });
                Ok((listed == want).then_some(v))
            },
        )
        .await
    };
    let dock = &w.dock;
    let oracle = |group: &'static str| async move {
        let out = dock
            .in_netns(NETNS_HELPER_IMAGE, "router-a", &["bridge", "mdb", "show"])
            .await?;
        anyhow::Ok(out.contains(&format!("port eth1 grp {group}")))
    };
    let send = |fam: &'static str, action: &'static str, group: &'static str| async move {
        dock.in_netns(
            PYTHON_HELPER_IMAGE,
            "router-b",
            &[
                "python3",
                "-c",
                include_str!("igmp_report.py"),
                fam,
                action,
                group,
            ],
        )
        .await
    };

    let v = view(15, false, GROUPS[0].1).await?;
    if v["snooping"] != true || v["bridge"].is_null() {
        bail!("router-a: snooping view of an empty bridge is wrong: {v}");
    }
    for (fam, group) in GROUPS {
        send(fam, "join", group).await?;
        let v = view(15, true, group).await?;
        log(format!("router-a: {fam} group {group} listed: {v}"));
        if !oracle(group).await? {
            bail!("`bridge mdb show` does not list {group} on eth1 while the REST view does");
        }
    }
    mcast_fdb(w).await?;
    for (fam, group) in GROUPS {
        send(fam, "leave", group).await?;
        view(20, false, group).await?;
        if oracle(group).await? {
            bail!("`bridge mdb show` still lists {group} after the leave");
        }
    }

    // Snooping off: the view says so and a report adds nothing.
    let base = a.events.cursor();
    a.provision(&[
        "--broadcast-domain",
        "mc-d",
        "--igmp-snooping",
        "false",
        "--mld-snooping",
        "false",
    ])
    .await?;
    a.wait_pat(base, &applied(false), 30).await?;
    // The reports reached eth1 (its kernel rx counter, one per report) before the bridge
    // could have snooped them.
    let rx = || async {
        let out = w
            .dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                "router-a",
                &["cat", "/sys/class/net/eth1/statistics/rx_packets"],
            )
            .await?;
        anyhow::Ok(out.trim().parse::<u64>()?)
    };
    let rx_before = rx().await?;
    for (fam, group) in GROUPS {
        send(fam, "join", group).await?;
    }
    crate::poll::until(30, "eth1 received the reports", || async {
        Ok((rx().await? >= rx_before + GROUPS.len() as u64).then_some(()))
    })
    .await?;
    let v: serde_json::Value =
        serde_json::from_str(&a.rest_expect(Method::GET, PATH, None, 200).await?)?;
    if v["snooping"] != false || !v["groups"].as_array().is_some_and(Vec::is_empty) {
        bail!("router-a: snooping off, yet the view is not empty: {v}");
    }
    for (_, group) in GROUPS {
        if oracle(group).await? {
            bail!("a report was snooped while snooping is off: {group}");
        }
    }
    a.rest_expect(
        Method::GET,
        "/v1/multicast-snooping/no-such-domain",
        None,
        404,
    )
    .await?;

    a.provision(&["--link-interface", "eth1", "--delete-switching-profile"])
        .await?;
    w.unlink_veths().await;
    Ok(())
}

/// `connected-oper`, configured `shutdown` (#1734): the link goes down and stays
/// down across a re-apply tick and a `nos-interfaced` restart, the description
/// is the kernel alias, and removing `shutdown` brings the route back.
async fn oper_shutdown(
    w: &World,
    withdrawn: &crate::events::Pat,
    restored: &crate::events::Pat,
) -> anyhow::Result<()> {
    const TEXT: &str = "uplink to router-b";
    let a = w.a()?;
    let (w_base, r_base) = (a.events.cursor(), a.events.cursor());
    a.provision(&[
        "--shutdown-interface",
        "eth1",
        "--interface-description",
        &format!("eth1={TEXT}"),
    ])
    .await?;
    a.wait_pat(w_base, withdrawn, 30).await?;
    let st = a
        .wait_state("/v1/interfaces/eth1", 20, |v| {
            v["shutdown"] == true && v["link"]["admin_up"] == false
        })
        .await?;
    if st["description"] != TEXT {
        bail!("router-a: eth1 description is not {TEXT:?}: {st}");
    }
    let out = w
        .dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-a",
            &["ip", "-d", "link", "show", "eth1"],
        )
        .await?;
    let flags = out
        .split('<')
        .nth(1)
        .and_then(|s| s.split('>').next())
        .unwrap_or_default();
    if flags.split(',').any(|f| f == "UP") {
        bail!("router-a: eth1 is not admin down: {out}");
    }
    if !out.contains(TEXT) {
        bail!("router-a: eth1 alias is not {TEXT:?}: {out}");
    }
    // A re-apply tick (10 s) must not fight the config: wait for one to finish.
    let tick = a.events.cursor();
    a.wait_ms(tick, "interface-reapply-done", &[], 60).await?;
    a.wait_state("/v1/interfaces/eth1", 5, |v| v["link"]["admin_up"] == false)
        .await?;
    // A restart re-derives the shutdown from the config.
    w.dock
        .signal_process("router-a", "nos-interfaced", "-KILL")
        .await?;
    a.wait_state("/v1/interfaces/eth1", 60, |v| {
        v["shutdown"] == true && v["link"]["admin_up"] == false
    })
    .await?;
    a.provision(&["--no-shutdown-interface", "eth1"]).await?;
    a.wait_pat(r_base, restored, 40).await?;
    a.wait_state("/v1/interfaces/eth1", 20, |v| {
        v["shutdown"] == false && v["link"]["admin_up"] == true
    })
    .await?;
    Ok(())
}

/// `connected-oper`, `GET /v1/arp` and `POST /v1/arp/clear` (#1737) on the
/// management interface, where router-b is a live neighbour.
async fn oper_arp(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    // Polled: a respawned nos-interfaced answers `NotFound` (a 502) until its first resync.
    let v = a
        .wait_state("/v1/arp?interface=eth0", 60, |v| {
            v["rows"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|r| r["address"] == IP_B.s() && r["mac"].is_string())
            })
        })
        .await
        .context("router-a: /v1/arp lists no resolved row for router-b")?;
    let body = v.to_string();
    let rows = v["rows"].as_array().cloned().unwrap_or_default();
    let Some(peer) = rows
        .iter()
        .find(|r| r["address"] == IP_B.s() && r["mac"].is_string())
    else {
        bail!(
            "router-a: /v1/arp lists no resolved row for router-b ({}): {body}",
            IP_B.s()
        );
    };
    if !matches!(
        peer["state"].as_str(),
        Some("reachable" | "stale" | "delay" | "probe")
    ) {
        bail!("router-a: router-b's ARP row is not live: {peer}");
    }
    // nos-interfaced may have just been respawned by an earlier step of the phase: until its
    // first resync a query is answered "not found" (a 502 through nos-restd, #2035 notes it as
    // a product question), so the state is polled, not read once.
    let none = a
        .wait_state("/v1/arp?interface=eth0&routing-table=no-such", 60, |v| {
            v["rows"].as_array().is_some()
        })
        .await?;
    if !none["rows"].as_array().is_some_and(Vec::is_empty) {
        bail!("router-a: a wrong routing-table filter still lists rows: {none}");
    }
    let cleared = a
        .rest_expect(
            Method::POST,
            &format!("/v1/arp/clear?interface=eth0&address={}", IP_B.s()),
            None,
            200,
        )
        .await?;
    if serde_json::from_str::<serde_json::Value>(&cleared)?["count"] != 1 {
        bail!("router-a: clearing router-b's ARP entry did not report 1: {cleared}");
    }
    // The v6 table answers too (shape only: no IPv6 traffic is guaranteed).
    a.rest_expect(Method::GET, "/v1/ipv6/neighbors?interface=eth0", None, 200)
        .await?;
    Ok(())
}

/// `l2-mcast-snooping`, plain-domain MAC table (#1738): router-b's frames teach
/// router-a's `mc-d` bridge a dynamic MAC on `eth1`; `GET /v1/fdb/mc-d` lists
/// it and agrees with `bridge fdb show`; `POST /v1/fdb/mc-d/clear?mac=` removes it.
async fn mcast_fdb(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let oracle = |mac: String| async move {
        let out = w
            .dock
            .in_netns(NETNS_HELPER_IMAGE, "router-a", &["bridge", "fdb", "show"])
            .await?;
        anyhow::Ok(
            out.lines()
                .any(|l| l.starts_with(&mac) && l.contains("dev eth1")),
        )
    };
    let v = a
        .wait_state("/v1/fdb/mc-d", 15, |v| {
            v["macs"].as_array().is_some_and(|m| {
                m.iter()
                    .any(|e| e["interface"] == "eth1" && e["kind"] == "dynamic")
            })
        })
        .await?;
    if v["vni"] != 0 {
        bail!("router-a: a plain domain's table has a vni: {v}");
    }
    let mac = v["macs"]
        .as_array()
        .and_then(|m| {
            m.iter()
                .find(|e| e["interface"] == "eth1" && e["kind"] == "dynamic")
        })
        .and_then(|e| e["mac"].as_str())
        .map(str::to_string)
        .context("no mac")?;
    if !oracle(mac.clone()).await? {
        bail!("`bridge fdb show` does not list {mac} on eth1 while the REST view does");
    }
    let cleared = a
        .rest_expect(
            Method::POST,
            &format!("/v1/fdb/mc-d/clear?mac={mac}"),
            None,
            200,
        )
        .await?;
    if serde_json::from_str::<serde_json::Value>(&cleared)?["count"] != 1 {
        bail!("router-a: clear fdb mc-d did not report 1: {cleared}");
    }
    if oracle(mac.clone()).await? {
        bail!("`bridge fdb show` still lists {mac} after the clear");
    }
    a.rest_expect(Method::GET, "/v1/fdb/no-such-domain", None, 404)
        .await?;
    Ok(())
}

/// `udld` (#1859): NOS to NOS over the `link_veths` pair, with a one-way `tc`
/// drop. No third-party peer exists: no interoperability is claimed.
pub async fn udld(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let res = udld_steps(w, a, b).await;
    // Cleanup, whatever happened: no drop, no UDLD, no interface.
    let _ = w
        .dock
        .in_netns(
            NETNS_HELPER_IMAGE,
            "router-a",
            &["tc", "qdisc", "del", "dev", "eth1", "clsact"],
        )
        .await;
    for r in [a, b] {
        let _ = r.provision(&["--udld", "eth1=off"]).await;
        let _ = r.provision(&["--delete-interface", "eth1"]).await;
    }
    w.unlink_veths().await;
    res?;
    a.established().await
}

async fn udld_steps(w: &World, a: &Router, b: &Router) -> anyhow::Result<()> {
    let state_is = |want: &'static str| {
        move |v: &serde_json::Value| {
            v.as_array().is_some_and(|p| {
                p.iter()
                    .any(|e| e["interface"] == "eth1" && e["state"] == want)
            })
        }
    };
    for r in [a, b] {
        r.provision(&["--link-interface", "eth1", "--udld", "eth1=shutdown"])
            .await?;
    }
    // router-b's end carries no address: bring both ends up by config only.
    for r in [a, b] {
        r.wait_state("/v1/udld", 60, state_is("bidirectional"))
            .await?;
    }
    log("udld: both ends bidirectional");

    // One-way: nothing leaves router-a's eth1, so router-b hears nothing from it. Egress,
    // not ingress: the UDLD socket is an AF_PACKET tap, which sees a frame before tc ingress.
    let base = a.events.cursor();
    let dock = &w.dock;
    for cmd in [
        &["tc", "qdisc", "add", "dev", "eth1", "clsact"][..],
        &[
            "tc", "filter", "add", "dev", "eth1", "egress", "matchall", "action", "drop",
        ][..],
    ] {
        dock.in_netns(NETNS_HELPER_IMAGE, "router-a", cmd).await?;
    }
    // timer: holdtime 3 x 7 s message interval, then one tick
    a.wait_state("/v1/udld", 60, state_is("unidirectional"))
        .await?;
    a.wait_ms(base, "udld-err-disabled-the-link", &[], 10)
        .await?;
    let st = a
        .wait_state("/v1/interfaces/eth1", 20, |v| {
            v["err_disabled"] == true
                && v["err_disable_sources"] == serde_json::json!(["udld"])
                && v["link"]["admin_up"] == false
        })
        .await?;
    log(format!("udld: router-a err-disabled eth1: {st}"));
    // Normal mode: router-b only lost its neighbour.
    let bp = b.rest_expect(Method::GET, "/v1/udld", None, 200).await?;
    let bp: serde_json::Value = serde_json::from_str(&bp)?;
    if bp[0]["err_disabled"] != false || bp[0]["state"] == "unidirectional" {
        bail!("router-b judged the link unidirectional or err-disabled it: {bp}");
    }

    // Repair: remove the drop, release, both ends relearn each other.
    dock.in_netns(
        NETNS_HELPER_IMAGE,
        "router-a",
        &["tc", "qdisc", "del", "dev", "eth1", "clsact"],
    )
    .await?;
    let cleared = a
        .rest_expect(Method::POST, "/v1/udld/eth1/clear", None, 200)
        .await?;
    if serde_json::from_str::<serde_json::Value>(&cleared)?["count"] != 1 {
        bail!("router-a: clear udld did not report 1: {cleared}");
    }
    for r in [a, b] {
        r.wait_state("/v1/udld", 90, state_is("bidirectional"))
            .await?;
    }
    a.wait_state("/v1/interfaces/eth1", 30, |v| {
        v["err_disabled"] == false && v["link"]["admin_up"] == true
    })
    .await?;
    a.rest_expect(Method::POST, "/v1/udld/no-such/clear", None, 404)
        .await?;
    Ok(())
}

/// `l2-qinq-pvlan` (#1851, #1855): isolated bridge ports and 802.1ad sub-links.
/// Kernel state is read in router-a's netns (`ip -d link`, `bridge -d link`);
/// host netns on router-b's veth ends ping across it and `tcpdump -e` shows the
/// S-tag on the wire (the Linux kernel on the host side is the oracle).
pub async fn l2_qinq_pvlan(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    w.link_veths().await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    let res = qinq_steps(w, a).await;
    for link in ["eth1", "eth2"] {
        let _ = a
            .provision(&["--link-interface", link, "--delete-switching-profile"])
            .await;
    }
    let _ = a.provision(&["--stp-mode", "disabled"]).await;
    w.unlink_veths().await;
    res?;
    a.established().await
}

/// Polls `cmd` in router-a's netns until its output satisfies `pred`.
async fn netns_wait(
    w: &World,
    secs: u64,
    cmd: &[&str],
    what: &str,
    pred: impl Fn(&str) -> bool,
) -> anyhow::Result<String> {
    crate::poll::until(
        secs,
        &format!("router-a: {what}: `{}`", cmd.join(" ")),
        || async {
            let out = w
                .dock
                .in_netns(NETNS_HELPER_IMAGE, "router-a", cmd)
                .await
                .unwrap_or_else(|e| format!("error: {e}"));
            Ok(pred(&out).then_some(out))
        },
    )
    .await
}

/// Two host netns (`h1` on router-b's `eth1`, `h2` on `eth2`) run `body`
/// (shell) against router-a's ports. The netns die with the helper, and the
/// veths with them: callers call `link_veths` again for the next stage.
async fn hosts_run(w: &World, qinq: bool, body: &str) -> anyhow::Result<String> {
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    let setup = if qinq {
        // Provider tag S100 (802.1ad) outside, customer tag C200 (802.1Q) inside.
        "for i in 1 2; do ip -n h$i link add link eth$i name s$i type vlan protocol 802.1ad id 100; \
         ip -n h$i link add link s$i name c$i type vlan id 200; \
         ip -n h$i addr add 10.9.1.1$i/24 dev c$i; ip -n h$i link set s$i up; ip -n h$i link set c$i up; done"
    } else {
        "for i in 1 2; do ip -n h$i addr add 10.9.0.1$i/24 dev eth$i; done"
    };
    // The hosts' ports have carrier (spin, bounded by `timeout`) before `body` runs.
    let dev = if qinq { "c" } else { "eth" };
    let script = format!(
        "ip netns add h1; ip netns add h2; \
         ip link set eth1 netns h1; ip link set eth2 netns h2; \
         for i in 1 2; do ip -n h$i link set lo up; ip -n h$i link set eth$i up; done; \
         {setup}; \
         for i in 1 2; do timeout 10 sh -c \"until ip -n h$i -o link show {dev}$i | grep -q LOWER_UP; do :; done\"; done; \
         {body}"
    );
    w.dock
        .in_netns(HOST_IMAGE, "router-b", &["sh", "-c", &script])
        .await
}

/// Ping h1 to h2 once the hosts exist; prints `PING_RC=<n>`.
const PING: &str = "ip netns exec h1 ping -c 3 -W 2 10.9.0.12 >/dev/null 2>&1; echo PING_RC=$?";
const PING_Q: &str = "ip netns exec h1 ping -c 3 -W 2 10.9.1.12 >/dev/null 2>&1; echo PING_RC=$?";

async fn qinq_steps(w: &World, a: &Router) -> anyhow::Result<()> {
    // Isolated: both ports isolated members of one plain domain.
    for link in ["eth1", "eth2"] {
        a.provision(&[
            "--link-interface",
            link,
            "--switching-profile",
            "qp-iso",
            "--switching-profile-member",
            "bd-iso:untagged",
            "--broadcast-domain",
            "bd-iso",
            "--member-isolated",
            "true",
        ])
        .await?;
    }
    for link in ["eth1", "eth2"] {
        let bl = ["bridge", "-d", "link", "show", "dev", link];
        netns_wait(w, 30, &bl, "port isolated", |o| o.contains("isolated on")).await?;
    }
    // The pings come after the kernel state; the open case below is the control.
    let out = hosts_run(w, false, PING).await?;
    if !out.contains("PING_RC=1") {
        bail!("isolated ports exchanged frames: {out}");
    }
    log("l2-qinq-pvlan: isolated h1 cannot reach isolated h2");

    // eth1 moves to an open profile: an isolated port reaches a non-isolated one.
    a.provision(&[
        "--link-interface",
        "eth1",
        "--switching-profile",
        "qp-open",
        "--switching-profile-member",
        "bd-iso:untagged",
        "--broadcast-domain",
        "bd-iso",
        "--member-isolated",
        "false",
    ])
    .await?;
    w.link_veths().await?;
    netns_wait(
        w,
        30,
        &["bridge", "-d", "link", "show", "dev", "eth1"],
        "eth1 no longer isolated",
        |o| o.contains("isolated off"),
    )
    .await?;
    netns_wait(
        w,
        30,
        &["bridge", "-d", "link", "show", "dev", "eth2"],
        "eth2 isolated again",
        |o| o.contains("isolated on"),
    )
    .await?;
    let out = hosts_run(w, false, PING).await?;
    if !out.contains("PING_RC=0") {
        bail!("open port cannot reach isolated port: {out}");
    }
    log("l2-qinq-pvlan: open h1 reaches isolated h2");

    // QinQ: both ports S-tagged members of one domain; the hosts speak S100/C200.
    for link in ["eth1", "eth2"] {
        a.provision(&["--link-interface", link, "--delete-switching-profile"])
            .await?;
        a.provision(&[
            "--link-interface",
            link,
            "--switching-profile",
            "qp-q",
            "--switching-profile-member",
            "bd-q:dot1ad:100",
            "--broadcast-domain",
            "bd-q",
        ])
        .await?;
    }
    w.link_veths().await?;
    let sub = ["ip", "-d", "link", "show", "eth2.ad100"];
    let out = netns_wait(w, 30, &sub, "eth2.ad100 created", |o| {
        o.contains("802.1ad") && o.contains("id 100") && o.contains(" master br")
    })
    .await?;
    log(format!(
        "l2-qinq-pvlan: {}",
        out.lines().next().unwrap_or_default()
    ));
    netns_wait(
        w,
        30,
        &["ip", "link", "show", "eth1.ad100"],
        "eth1.ad100 created",
        |o| o.contains("master br"),
    )
    .await?;
    let body = format!(
        "ip netns exec h2 timeout 8 tcpdump -nn -e -l -i eth2 -c 4 >/tmp/cap 2>&1 & \
         timeout 8 sh -c 'until grep -q listening /tmp/cap; do :; done'; {PING_Q}; wait; cat /tmp/cap"
    );
    let out = hosts_run(w, true, &body).await?;
    if !out.contains("PING_RC=0") {
        bail!("QinQ S100/C200 ping failed through router-a: {out}");
    }
    if !(out.contains("0x88a8") && out.contains("vlan 100") && out.contains("vlan 200")) {
        bail!("no S100/C200 double tag on the wire: {out}");
    }
    log("l2-qinq-pvlan: S100/C200 frames cross router-a, tags untouched");

    // Rapid-PVST+ cannot carry an S-tag member: refused at commit.
    if a.provision(&["--stp-mode", "rapid-pvst"]).await.is_ok() {
        bail!("router-a: rapid-pvst was accepted with a dot1ad member");
    }

    // Removing the profile removes the sub-link.
    a.provision(&["--link-interface", "eth2", "--delete-switching-profile"])
        .await?;
    netns_wait(w, 30, &["ip", "link", "show"], "eth2.ad100 deleted", |o| {
        !o.contains("eth2.ad100")
    })
    .await?;
    Ok(())
}

/// #2035: the typed event stream. A commit is `ConfigCommitted` with a commit
/// number that grows by one; the session coming back is a `BgpSession` event
/// AFTER it (order, no window); `nos-logd`'s numbering has no gap; nothing was
/// dropped on the way.
pub async fn events(w: &mut World) -> anyhow::Result<()> {
    use nos_proto::EventKind;
    let a = w.a()?;
    let cur = a.events.cursor();
    a.provision(&["--hold-time", "30"]).await?;
    let c1 = a
        .events
        .next(cur, "ConfigCommitted", 30, |e| {
            matches!(e.kind, EventKind::ConfigCommitted { .. })
        })
        .await?;
    let EventKind::ConfigCommitted { commit: n1 } = c1.ev.kind else {
        unreachable!()
    };
    let est = a
        .events
        .next(cur, "BgpSession Established", 60, |e| {
            e.seq > c1.ev.seq
                && matches!(&e.kind, EventKind::BgpSession { to, .. } if to == "Established")
        })
        .await?;
    if est.ev.seq <= c1.ev.seq {
        anyhow::bail!(
            "session event seq {} not after the commit's {}",
            est.ev.seq,
            c1.ev.seq
        );
    }
    let cur2 = a.events.cursor();
    a.provision(&["--no-hold-time"]).await?;
    let c2 = a
        .events
        .next(cur2, "second ConfigCommitted", 30, |e| {
            matches!(e.kind, EventKind::ConfigCommitted { .. })
        })
        .await?;
    let EventKind::ConfigCommitted { commit: n2 } = c2.ev.kind else {
        unreachable!()
    };
    if n2 <= n1 {
        anyhow::bail!("commit number did not grow: {n1} then {n2}");
    }
    // R2: nothing was lost between the stimulus and the commit marker.
    a.events
        .none_before(
            cur2,
            "ConfigCommitted without Dropped",
            30,
            |e| matches!(e.kind, EventKind::Dropped { .. } | EventKind::Lagged { .. }),
            |e| matches!(e.kind, EventKind::ConfigCommitted { .. }),
        )
        .await?;
    super::bgp::established_retry(a).await?;
    a.events.contiguous()?;
    a.events.check()
}
