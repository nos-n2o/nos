//! `stamp` (#2065): two routers measure the delay of their `eth1` link with STAMP
//! (RFC 8762) and `OSPFv2`, `OSPFv3` and IS-IS advertise it. A `netem` qdisc on one
//! side makes the delay; T1 is taken before the queue, so both ends measure it.
//! The oracles are `GET /v1/stamp/*` and the `link_attributes` that the *other*
//! router has in its three `segment-routing` views.

use anyhow::{ensure, Context as _};
use nos_proto::schema::{
    AdminKey, Interface, InterfaceAddress, IsisInstance, IsisNetworkType, IsisProfile, IsisType,
    OspfArea, OspfInstance, OspfProfile, Ospfv3Area, Ospfv3Instance, Ospfv3Profile, StampProfile,
    StampReflector, StampSession, Subinterface,
};
use nos_proto::Config;
use reqwest::Method;
use serde_json::Value;

use super::drivers::assert_sandbox;
use crate::consts::{CAP_EFF_NET_BIND, NETNS_HELPER_IMAGE};
use crate::events::{kv1 as kv, pat};
use crate::router::{log, Router};
use crate::world::World;

/// Probes every 100 ms, a result every 5 s, a comparison every 5 s.
const MEASURE: u32 = 5;
/// The constant of the `OSPFv2` profile; the two others have none.
const CONSTANT: u64 = 1234;
const PROTOCOLS: [&str; 3] = ["ospf", "ospfv3", "isis"];
const KEY: &str = "stamp-e2e-secret";

/// `tc qdisc`: `spec` on `dev`'s egress (`delay 20ms`), or none.
pub(super) async fn netem(
    w: &World,
    router: &str,
    dev: &str,
    spec: Option<&str>,
) -> anyhow::Result<()> {
    let mut cmd = vec!["tc", "qdisc"];
    match spec {
        Some(s) => {
            cmd.extend(["replace", "dev", dev, "root", "netem"]);
            cmd.extend(s.split(' '));
        }
        None => cmd.extend(["del", "dev", dev, "root"]),
    }
    log(format!("{router} {dev}: netem {}", spec.unwrap_or("off")));
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, router, &cmd)
        .await
        .map(drop)
}

/// A link session, by the name of its profile `m`.
pub(super) fn session(name: &str, interface: &str, to: &str) -> StampSession {
    StampSession {
        name: name.into(),
        interface: Some(interface.into()),
        destination: Some(to.parse().expect("an address")),
        profile: "m".into(),
        ..StampSession::default()
    }
}

/// The reflector of `rt1` for `prefixes`.
pub(super) fn reflector(prefixes: &[&str]) -> StampReflector {
    StampReflector {
        name: "rt1".into(),
        allow_from: prefixes
            .iter()
            .map(|p| p.parse().expect("a prefix"))
            .collect(),
        ..StampReflector::default()
    }
}

/// `GET /v1/stamp/sessions` of `r`, the row of session `name`.
pub(super) async fn status(r: &Router, name: &str) -> anyhow::Result<Value> {
    let body = r
        .rest_expect(Method::GET, "/v1/stamp/sessions", None, 200)
        .await?;
    let v: Value = serde_json::from_str(&body)?;
    row(&v, name)
        .cloned()
        .with_context(|| format!("no session {name} in {body}"))
}

pub(super) fn row<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.as_array()?.iter().find(|s| s["name"] == name)
}

/// The sequence numbers of `advertiser`'s area-scoped opaque LSAs in `r`'s database.
pub(super) async fn opaque_seqs(r: &Router, advertiser: &str) -> anyhow::Result<Vec<String>> {
    let body = r
        .rest_expect(Method::GET, "/v1/ospf/database", None, 200)
        .await?;
    let v: Value = serde_json::from_str(&body)?;
    let mut seqs: Vec<String> = v[0]["result"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|l| l["lsa_type"] == 10 && l["advertising_router"] == advertiser)
        .map(|l| format!("{}={}", l["link_state_id"], l["sequence_number"]))
        .collect();
    seqs.sort();
    ensure!(!seqs.is_empty(), "no opaque LSA of {advertiser} in {body}");
    Ok(seqs)
}

fn rid(n: u8) -> String {
    format!("9.9.11.{n}")
}

/// Router `n`'s whole set-up on `eth1`. `key`: the secret of the authenticated mode.
fn config(c: &mut Config, n: u8, key: Option<&str>) {
    let other = 3 - n;
    c.admin.keys.retain(|k| k.label != "stamp");
    if let Some(secret) = key {
        c.admin.keys.push(AdminKey {
            label: "stamp".into(),
            secret: secret.into(),
        });
    }
    let label = key.map(|_| "stamp".to_string());
    c.stamp_profiles = vec![StampProfile {
        name: "m".into(),
        interval: 100,
        measurement_interval: MEASURE,
        advertise_interval: MEASURE,
        delay_threshold: Some(5000),
        hold_time: Some(4 * MEASURE),
        auth_key: label.clone(),
        ..StampProfile::default()
    }];
    c.stamp_sessions = vec![
        session("link", "eth1.0", &format!("10.91.0.{other}")),
        StampSession {
            interface: None,
            routing_table: Some("rt1".into()),
            ..session("table6", "", &format!("2001:db8:91::{other}"))
        },
    ];
    c.stamp_reflectors = vec![StampReflector {
        auth_key: label,
        ..reflector(&["10.91.0.0/24", "2001:db8:91::/64"])
    }];

    let mut o4 = OspfInstance {
        name: "st4".into(),
        router_id: rid(n).parse().expect("a router id"),
        areas: vec![OspfArea {
            profiles: vec![OspfProfile {
                name: "st4".into(),
                delay: u32::try_from(CONSTANT).ok(),
                delay_measurement: true,
                ..OspfProfile::default()
            }],
            ..OspfArea::default()
        }],
        ..OspfInstance::default()
    };
    o4.segment_routing.enabled = true;
    c.ospf_instances = vec![o4];
    let mut o6 = Ospfv3Instance {
        name: "st6".into(),
        router_id: rid(n).parse().expect("a router id"),
        extended_lsa: true,
        areas: vec![Ospfv3Area {
            profiles: vec![Ospfv3Profile {
                name: "st6".into(),
                delay_measurement: true,
                ..Ospfv3Profile::default()
            }],
            ..Ospfv3Area::default()
        }],
        ..Ospfv3Instance::default()
    };
    o6.segment_routing.enabled = true;
    c.ospfv3_instances = vec![o6];
    let mut is = IsisInstance {
        name: "sti".into(),
        net: format!("49.0001.0000.0000.000{n}.00"),
        is_type: IsisType::Level2,
        ..IsisInstance::default()
    };
    is.segment_routing.enabled = true;
    c.isis_instances = vec![is];
    c.isis_profiles = vec![IsisProfile {
        name: "sti".into(),
        network_type: IsisNetworkType::PointToPoint,
        delay_measurement: true,
        ..IsisProfile::default()
    }];
    if let Some(t) = c.routing_tables.iter_mut().find(|t| t.name == "rt1") {
        t.ospf_instance = Some("st4".into());
        t.ospfv3_instances = vec!["st6".into()];
        t.isis_instance = Some("sti".into());
    }
    c.interfaces.retain(|i| i.name != "eth1");
    c.interfaces.push(Interface {
        name: "eth1".into(),
        subinterfaces: vec![Subinterface {
            tag: 0,
            routing_table: Some("rt1".into()),
            addresses: [format!("10.91.0.{n}/24"), format!("2001:db8:91::{n}/64")]
                .map(|a| InterfaceAddress {
                    address: a.parse().expect("an address"),
                    label: None,
                })
                .to_vec(),
            ospf_profile: Some("st4".into()),
            ospfv3_profiles: vec!["st6".into()],
            isis_profile: Some("sti".into()),
            ..Subinterface::default()
        }],
        ..Interface::default()
    });
}

async fn apply(r: &Router, n: u8, key: Option<&str>) -> anyhow::Result<()> {
    r.edit(|c| {
        config(c, n, key);
        Ok(())
    })
    .await
    .map(drop)
}

/// The minimum delay that router `n` advertises, in a `segment-routing` view.
fn advertised(v: &Value, n: u8) -> Option<&Value> {
    let who = [rid(n), format!("0000.0000.000{n}")];
    v[0]["result"]["link_attributes"]
        .as_array()?
        .iter()
        .find(|l| {
            let by = l["router"].as_str().or(l["system_id"].as_str());
            by.is_some_and(|b| who.iter().any(|w| w == b))
        })
}

/// Waits until router `n`'s link in each of `protocols`, seen by `r`, has a minimum delay
/// that `ok` accepts (`None`: no attribute).
async fn seen(
    r: &Router,
    n: u8,
    protocols: &[&str],
    what: &str,
    ok: impl Fn(Option<u64>) -> bool,
) -> anyhow::Result<()> {
    for p in protocols {
        let v = r
            .wait_state(&format!("/v1/{p}/segment-routing"), 90, |v| {
                let l = advertised(v, n);
                let (min, max) = (
                    l.and_then(|l| l["min_delay_us"].as_u64()),
                    l.and_then(|l| l["max_delay_us"].as_u64()),
                );
                ok(min) && min <= max
            })
            .await
            .with_context(|| format!("{p}: {what}"))?;
        log(format!(
            "{} sees router {n} in {p} ({what}): {}",
            r.name(),
            advertised(&v, n).unwrap_or(&Value::Null)
        ));
    }
    Ok(())
}

/// Half of a 20 ms queue on one side.
fn about_10_ms(us: u64) -> bool {
    (9_900..=13_000).contains(&us)
}

#[allow(clippy::too_many_lines, reason = "one scenario, one lab")]
#[allow(clippy::many_single_char_names, reason = "a and b are the routers")]
pub async fn stamp(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    w.link_veths().await?;
    let (a, b) = (w.a()?, w.b()?);

    log("the measured delay replaces the constant (OSPFv2) or is the only one (OSPFv3, IS-IS)");
    for (r, n) in [(a, 1), (b, 2)] {
        w.set_link(r.name(), "eth1", true).await?;
        apply(r, n, None).await?;
    }
    for (r, n) in [(a, 2), (b, 1)] {
        seen(r, n, &PROTOCOLS, "measured", |d| {
            d.is_some_and(|d| d < CONSTANT)
        })
        .await?;
        let s = status(r, "table6").await?;
        ensure!(
            s["state"] == "Up" && s["interface"].is_null() && s["advertised_min_us"].is_null(),
            "the IPv6 session of the routing table: {s}"
        );
    }
    for r in [a, b] {
        // The first interval of a new link has the ARP and ND waits in it.
        r.wait_state("/v1/stamp/sessions", 60, |v| {
            v.as_array().is_some_and(|s| {
                s.len() == 2
                    && s.iter()
                        .all(|s| s["state"] == "Up" && s["delay_threshold_exceeded"] == false)
            })
        })
        .await?;
    }
    assert_sandbox(w, "nos-stampd", 1, Some(CAP_EFF_NET_BIND)).await?;

    log("20 ms on router-a's egress: 10 ms at both ends, an alarm, and in every IGP");
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    let alarm = |on: bool| {
        pat(
            if on {
                "stamp-threshold-exceeded"
            } else {
                "stamp-threshold-cleared"
            },
            &[kv("session", "link"), kv("kind", "delay")],
        )
    };
    netem(w, "router-a", "eth1", Some("delay 20ms")).await?;
    a.wait_pat(ca, &alarm(true), 60).await?;
    b.wait_pat(cb, &alarm(true), 60).await?;
    for (r, n) in [(a, 2), (b, 1)] {
        seen(r, n, &PROTOCOLS, "10 ms", |d| d.is_some_and(about_10_ms)).await?;
        for name in ["link", "table6"] {
            let v = r
                .wait_state("/v1/stamp/sessions", 60, |v| {
                    row(v, name)
                        .and_then(|s| s["last"]["min_delay_us"].as_u64())
                        .is_some_and(about_10_ms)
                })
                .await?;
            log(format!(
                "{} {name}: netem 20 ms one way, measured {}",
                r.name(),
                row(&v, name).unwrap_or(&Value::Null)["last"]
            ));
        }
    }

    log("nos-stampd killed on router-a: no new LSA, the value stays until the first new result");
    let before = opaque_seqs(b, &rid(1)).await?;
    let old = a.events.last_pid("nos-stampd");
    let c = a.events.cursor();
    w.dock.kill_process("router-a", "nos-stampd").await?;
    a.events
        .next(c, "nos-stampd applies the config again", 60, |e| {
            e.source.starts_with("nos-stampd")
                && Some(e.pid) != old
                && crate::events::milestone_matches(e, "config-applied", &[])
        })
        .await?;
    seen(b, 1, &PROTOCOLS, "held over the restart", |d| {
        d.is_some_and(about_10_ms)
    })
    .await?;
    let after = opaque_seqs(b, &rid(1)).await?;
    let s = status(a, "link").await?;
    ensure!(
        s["advertisements"] == 0 && s["state"] == "Pending",
        "the checks came after the first new result: {s}"
    );
    ensure!(before == after, "the restart flooded: {before:?} {after:?}");
    let first = pat("stamp-link-delay-advertised", &[kv("session", "link")]);
    a.wait_pat(c, &first, 60).await?;

    log("the delay goes: the alarms clear and every IGP follows");
    let (ca, cb) = (a.events.cursor(), b.events.cursor());
    netem(w, "router-a", "eth1", None).await?;
    a.wait_pat(ca, &alarm(false), 60).await?;
    b.wait_pat(cb, &alarm(false), 60).await?;
    seen(b, 1, &PROTOCOLS, "short again", |d| {
        d.is_some_and(|d| d < CONSTANT)
    })
    .await?;

    log("authenticated mode; the key is in no REST reply");
    for (r, n) in [(a, 1), (b, 2)] {
        apply(r, n, Some(KEY)).await?;
    }
    for r in [a, b] {
        for name in ["link", "table6"] {
            r.wait_state("/v1/stamp/sessions", 60, |v| {
                row(v, name).is_some_and(|s| {
                    s["state"] == "Up" && s["authenticated"] == true && s["last"]["lost"] == 0
                })
            })
            .await?;
        }
        for path in ["/v1/config", "/v1/stamp/sessions", "/v1/stamp/reflector"] {
            let body = r.rest_expect(Method::GET, path, None, 200).await?;
            ensure!(!body.contains(KEY), "the key is in {path}");
        }
    }

    log("a wrong key on router-b: only losses, held, then the constant or no attribute");
    let ca = a.events.cursor();
    apply(b, 2, Some("wrong")).await?;
    let v = a
        .wait_state("/v1/stamp/sessions", 60, |v| {
            row(v, "link").is_some_and(|s| s["state"] == "Down")
        })
        .await?;
    let s = row(&v, "link").context("the session")?;
    ensure!(
        s["advertised_min_us"].as_u64().is_some() && s["last"]["loss_percent"] == 100,
        "the value is not held: {s}"
    );
    b.wait_state("/v1/stamp/reflector", 60, |v| {
        v.as_array().is_some_and(|r| {
            r.len() == 2
                && r.iter()
                    .all(|x| x["dropped_auth"].as_u64() > Some(0) && x["reflected"] == 0)
        })
    })
    .await?;
    let lost = pat("stamp-link-delay-lost", &[kv("session", "link")]);
    a.wait_pat(ca, &lost, 90).await?;
    seen(b, 1, &["ospf"], "the constant", |d| d == Some(CONSTANT)).await?;
    seen(b, 1, &["ospfv3", "isis"], "no attribute", |d| d.is_none()).await?;

    log("the right key again: measured again");
    apply(b, 2, Some(KEY)).await?;
    seen(b, 1, &PROTOCOLS, "measured again", |d| {
        d.is_some_and(|d| d < CONSTANT)
    })
    .await?;
    w.unlink_veths().await;
    Ok(())
}
