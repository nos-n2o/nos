//! uSID (NEXT-C-SID, RFC 9800, #2058): `srv6-usid` on a triangle of three NOS
//! routers, under `OSPFv3` then IS-IS, and `srv6-frr` between NOS and FRR.
//! `srv6-usid` starts from the PEs and CE hosts of `srv6-ospfv3`. State is read
//! from REST first; the kernel routes and `GET /v1/capture` are the witnesses.
//!
//! No check here forwards through a uA of FRR: 10.7.1 installs it with a shift
//! of 16 bits instead of 32.

use anyhow::{ensure, Context as _};
use nos_proto::schema::{
    Config, FlexAlgorithm, Interface, InterfaceAddress, IsisInstance, IsisNetworkType, IsisProfile,
    IsisType, NetworkType, Ospfv3Area, Ospfv3Instance, Ospfv3Profile, PolicyDefinition,
    SrCandidatePath, SrPolicy, SrSegment, SrSegmentList, SrWeightedList, Subinterface,
    TableSegmentRouting,
};
use nos_proto::{Srv6EndX, Srv6Locator, Srv6LocatorBehavior};
use serde_json::Value;

use super::bgp::{host_sh, ping_until, vpn_dp_setup_with, vpn_dp_teardown};
use super::capture::{open, parse_pcapng};
use super::frr::{frr_dump_on_err, frr_start, frr_until};
use super::isis_frr::{rows, FRR_NET, FRR_SID, NOS_SID, SHOW_NEIGHBORS};
use super::isis_lfa::{isis_flags, up_count};
use super::leak::vrf_of;
use super::ospf_sr_lfa::pair_link;
use super::srv6::{ip6_routes, srv6_ready, steered_sid, Underlay};
use crate::consts::*;
use crate::router::{log, strings, Router, A, C};
use crate::world::World;

/// The names of the two locators of each router: algorithm 0 and 128.
const LOC: &str = "loc1";
const LOC_FLEX: &str = "loc1-flex";

/// The triangle: `(router, interface, peer, peer interface)` of each end, the
/// routers 1 to 3 (a, b, c). a-b is in admin group 1, which algorithm 128
/// excludes. `eth0` keeps the BGP session, `eth1` of a and b the CE.
const ENDS: [(usize, &str, usize, &str); 6] = [
    (1, "eth2", 2, "eth2"),
    (1, "eth3", 3, "eth1"),
    (2, "eth2", 1, "eth2"),
    (2, "eth3", 3, "eth2"),
    (3, "eth1", 1, "eth3"),
    (3, "eth2", 2, "eth3"),
];

/// The MAC of `iface` of router `n`, so that its link-local address is known.
fn mac(n: usize, iface: &str) -> String {
    format!("02:00:00:00:00:{n}{}", iface.trim_start_matches("eth"))
}

/// The EUI-64 link-local address of [`mac`].
fn link_local(n: usize, iface: &str) -> String {
    format!("fe80::ff:fe00:{n}{}", iface.trim_start_matches("eth"))
}

/// The function of router `n`'s uA over `iface`.
fn ua_function(iface: &str) -> u32 {
    0xE100 + u32::from(iface.as_bytes()[3] - b'0')
}

fn node(n: usize) -> char {
    char::from(b"abc"[n - 1])
}

fn locators(n: usize) -> Vec<Srv6Locator> {
    let end_x = ENDS
        .iter()
        .filter(|e| e.0 == n)
        .map(|(_, iface, peer, peer_if)| Srv6EndX {
            interface: (*iface).into(),
            next_hop: link_local(*peer, peer_if).parse().expect("link-local"),
            function: Some(ua_function(iface)),
        })
        .collect();
    let loc = |name: &str, prefix: String, algorithm, end_x| Srv6Locator {
        name: name.into(),
        prefix: prefix.parse().expect("locator"),
        block_len: 32,
        node_len: 16,
        function_len: None,
        argument_len: None,
        end: true,
        end_x,
        behavior: Srv6LocatorBehavior::Usid,
        algorithm,
    };
    vec![
        loc(LOC, format!("fc00:0:{}::/48", node(n)), 0, end_x),
        loc(LOC_FLEX, format!("fc00:0:1{}::/48", node(n)), 128, vec![]),
    ]
}

/// Router `n`'s whole underlay: its two links in `underlay` (and in nothing
/// else), algorithm 128 (router-a defines it) and the two uSID locators.
fn underlay_config(c: &mut Config, n: usize, underlay: Underlay) -> anyhow::Result<()> {
    let table = c
        .routing_tables
        .iter_mut()
        .find(|t| !t.srv6_locators.is_empty())
        .context("no table with a locator")?;
    table.srv6_locators = locators(n);
    table.ospfv3_instances.clear();
    table.isis_instance = None;
    let name = table.name.clone();
    for i in &mut c.interfaces {
        i.ospfv3_profiles.clear();
        i.isis_profile = None;
        for s in &mut i.subinterfaces {
            s.ospfv3_profiles.clear();
            s.isis_profile = None;
        }
    }
    (c.ospfv3_instances, c.isis_instances, c.isis_profiles) = (vec![], vec![], vec![]);
    let flex = vec![FlexAlgorithm {
        id: 128,
        advertise_definition: n == 1,
        exclude_admin_groups: vec![1],
        ..FlexAlgorithm::default()
    }];
    let profiles = [("plain", vec![]), ("ag", vec![1])];
    let table = c
        .routing_tables
        .iter_mut()
        .find(|t| t.name == name)
        .expect("found above");
    match underlay {
        Underlay::Ospfv3 => {
            table.ospfv3_instances = vec![OSPFV3_INSTANCE.into()];
            let mut inst = Ospfv3Instance {
                name: OSPFV3_INSTANCE.into(),
                // The same IDs as the PEs' setup, which leaves its LSAs behind.
                router_id: [OSPFV3_ROUTER_ID, OSPFV3_ROUTER_ID_B, OSPFV3_ROUTER_ID_C][n - 1]
                    .parse()?,
                extended_lsa: true,
                areas: vec![Ospfv3Area {
                    profiles: profiles
                        .into_iter()
                        .map(|(name, admin_groups)| Ospfv3Profile {
                            name: name.into(),
                            cost: Some(10),
                            network_type: Some(NetworkType::PointToPoint),
                            admin_groups,
                            ..Ospfv3Profile::default()
                        })
                        .collect(),
                    ..Ospfv3Area::default()
                }],
                ..Ospfv3Instance::default()
            };
            inst.segment_routing.enabled = true;
            inst.segment_routing.flex_algorithms = flex;
            c.ospfv3_instances = vec![inst];
        }
        Underlay::Isis => {
            table.isis_instance = Some("isis1".into());
            let mut inst = IsisInstance {
                name: "isis1".into(),
                net: format!("49.0001.0000.0000.{n:04}.00"),
                is_type: IsisType::Level2,
                ..IsisInstance::default()
            };
            inst.segment_routing.enabled = true;
            inst.segment_routing.flex_algorithms = flex;
            c.isis_instances = vec![inst];
            c.isis_profiles = profiles
                .into_iter()
                .map(|(name, admin_groups)| IsisProfile {
                    name: name.into(),
                    circuit_type: IsisType::Level2,
                    network_type: IsisNetworkType::PointToPoint,
                    // One hello for both levels on a point-to-point link.
                    hello_interval_level_1: 1,
                    hello_interval_level_2: 1,
                    hello_multiplier: 3,
                    admin_groups,
                    ..IsisProfile::default()
                })
                .collect();
        }
    }
    for (_, iface, peer, _) in ENDS.iter().filter(|e| e.0 == n) {
        let at = c.interfaces.iter().position(|i| i.name == *iface);
        let at = at.unwrap_or_else(|| {
            c.interfaces.push(Interface {
                name: (*iface).into(),
                ..Interface::default()
            });
            c.interfaces.len() - 1
        });
        // An address and a profile sit on a subinterface, here the untagged one.
        let i = &mut c.interfaces[at].subinterfaces;
        i.resize_with(1, Subinterface::default);
        let i = &mut i[0];
        i.addresses = vec![InterfaceAddress {
            address: format!("2001:db8:58:{}::{n}/64", n + peer).parse()?,
            label: None,
        }];
        i.routing_table = Some(name.clone());
        let profile = if n + peer == 3 { "ag" } else { "plain" }.to_string();
        match underlay {
            Underlay::Ospfv3 => i.ospfv3_profiles = vec![profile],
            Underlay::Isis => i.isis_profile = Some(profile),
        }
    }
    Ok(())
}

/// The `srv6` part of a `segment-routing` reply.
fn srv6_of(v: &Value) -> &Value {
    &v[0]["result"]["srv6"]
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    srv6_of(v)[key].as_array().map_or(&[], Vec::as_slice)
}

/// Whether the reply has the SID `sid` with `behavior` and its four lengths.
fn has_sid(v: &Value, sid: &str, behavior: u16, structure: [u8; 4]) -> bool {
    list(v, "sids").iter().any(|s| {
        let s = &s["sid"];
        s["sid"] == sid
            && s["behavior"] == behavior
            && ["block_len", "node_len", "function_len", "argument_len"]
                .iter()
                .zip(structure)
                .all(|(k, n)| s[k] == n)
    })
}

/// The interface of the first next hop of `prefix` in a routes reply.
fn hop_dev<'a>(v: &'a Value, prefix: &str) -> Option<&'a str> {
    let rows = v[0]["result"].as_array()?;
    let row = rows.iter().find(|r| r["prefix"] == prefix)?;
    let hop = row["next_hops"].get(0)?.as_str()?;
    Some(hop.split(" dev ").nth(1)?.trim_end_matches(".0"))
}

/// The kernel line of the route to `dst` with a `seg6local` action.
fn local_line<'a>(routes: &'a str, dst: &str) -> Option<&'a str> {
    routes
        .lines()
        .find(|l| l.split_whitespace().next() == Some(dst) && l.contains("seg6local"))
}

/// A ping from router-a's CE to router-b's, seen on `iface` of `at` as IPv4
/// right inside IPv6 (no segment routing header) to `dst`.
async fn ping_seen(w: &World, at: &Router, iface: &str, dst: &str) -> anyhow::Result<()> {
    log(format!("a CE ping crosses {} {iface} to {dst}", at.name()));
    let client = at.rest.stream_client().await?;
    let query = [("interface", iface), ("filter", "proto 4"), ("count", "1")];
    let resp = open(at, &client, &query)
        .await?
        .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    let want = dst.parse::<std::net::Ipv6Addr>()?.octets();
    let first = pkts.first().context("no IPv4-in-IPv6 frame")?;
    let got = first.data.get(38..54);
    ensure!(
        first.data.get(20) == Some(&4) && got == Some(&want[..]),
        "{} {iface}: not IPv4 in IPv6 to {dst}: {got:02x?}",
        at.name()
    );
    Ok(())
}

/// As [`ping_seen`], for a packet with a segment routing header (`encap.red`):
/// `dst`, then `next` as the only segment of the header, one segment left.
async fn ping_seen_srh(
    w: &World,
    at: &Router,
    iface: &str,
    dst: &str,
    next: &str,
) -> anyhow::Result<()> {
    log(format!(
        "a CE ping crosses {} {iface} to {dst}, then {next}",
        at.name()
    ));
    let client = at.rest.stream_client().await?;
    let query = [("interface", iface), ("filter", "proto 43"), ("count", "1")];
    let resp = open(at, &client, &query)
        .await?
        .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    ping_until(w, CE_HOST, L3_HOST_IP_B.s(), 30).await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    let first = pkts.first().context("no frame with a routing header")?;
    let addr = |s: &str| s.parse::<std::net::Ipv6Addr>().map(|a| a.octets());
    let (want_dst, want_next) = (addr(dst)?, addr(next)?);
    // Ethernet 14, IPv6 40 (destination at 24), then the header: next header
    // 4 (IPv4), 2 eight-byte units, type 4, segments left; the segment at 8.
    ensure!(
        first.data.get(38..54) == Some(&want_dst[..])
            && first.data.get(54..58) == Some(&[4, 2, 4, 1])
            && first.data.get(62..78) == Some(&want_next[..]),
        "{} {iface}: not {dst} then {next}: {:02x?}",
        at.name(),
        first.data.get(14..78)
    );
    Ok(())
}

/// One policy, colour 100 to router-b's locator, on one list of `segments`:
/// `usid` addresses, or `sid` ones.
fn one_list(usid: bool, segments: &[&str]) -> anyhow::Result<TableSegmentRouting> {
    let segments = segments
        .iter()
        .zip(1..)
        .map(|(s, seq)| {
            let a = Some(s.parse()?);
            Ok(SrSegment {
                seq,
                usid: a.filter(|_| usid),
                sid: a.filter(|_| !usid),
                ..SrSegment::default()
            })
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(TableSegmentRouting {
        segment_lists: vec![SrSegmentList {
            name: "L".into(),
            segments,
            ..SrSegmentList::default()
        }],
        policies: vec![SrPolicy {
            name: "GOLD".into(),
            color: 100,
            endpoint: Some("fc00:0:b::".parse()?),
            candidate_paths: vec![SrCandidatePath {
                preference: 100,
                segment_lists: vec![SrWeightedList {
                    name: "L".into(),
                    weight: 1,
                }],
                algorithm: None,
            }],
            ..SrPolicy::default()
        }],
        on_demand: vec![],
    })
}

/// Puts `sr` in router-a's underlay table and waits until the kernel sends the
/// VPN route by `segs`.
async fn use_list(
    w: &World,
    a: &Router,
    sr: TableSegmentRouting,
    segs: &str,
) -> anyhow::Result<()> {
    a.edit(|c| {
        c.routing_tables
            .iter_mut()
            .find(|t| !t.srv6_locators.is_empty())
            .context("no table with a locator")?
            .segment_routing = sr;
        Ok(())
    })
    .await?;
    policy_up(a, true).await?;
    kernel_segs(w, segs).await
}

/// Router-a's first kernel route to router-b's CE subnet has the segments `segs`.
async fn kernel_segs(w: &World, segs: &str) -> anyhow::Result<()> {
    let want = format!("[ {segs} ]");
    crate::poll::until(60, &format!("router-a's route by {want}"), || async {
        let out = ip6_routes(w, "router-a").await?;
        let mut lines = out.lines().filter(|l| l.starts_with(L3_SUBNET_B.s()));
        Ok(lines
            .next()
            .is_some_and(|l| l.contains(&want))
            .then_some(()))
    })
    .await
}

async fn policy_up(a: &Router, up: bool) -> anyhow::Result<()> {
    let v = a
        .wait_state("/v1/segment-routing/policies", 90, |v| {
            v.as_array().into_iter().flatten().any(|t| {
                let p = &t["state"]["policies"][0];
                p["name"] == "GOLD" && p["up"] == up
            })
        })
        .await?;
    log(format!("router-a: {v}"));
    Ok(())
}

/// SR policies over `SRv6` (#2059): router-b colours its VPN routes, router-a
/// steers them on lists through router-c.
async fn usid_policy(w: &World) -> anyhow::Result<()> {
    log("SR policy: router-b colours its VPN routes with 100");
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    b.edit(|c| {
        c.policy_definitions.push(PolicyDefinition {
            name: "GOLD".into(),
            source: "this.bgp.extended_communities.add(color(100))\naccept\n".into(),
        });
        for g in c.bgp_instances.iter_mut().flat_map(|i| &mut i.peer_groups) {
            g.export_policy = Some("GOLD".into());
        }
        Ok(())
    })
    .await?;
    // The session is eBGP: the colour of the peer counts only when asked for.
    a.edit(|c| {
        for g in c.bgp_instances.iter_mut().flat_map(|i| &mut i.peer_groups) {
            g.color_steering = true;
        }
        Ok(())
    })
    .await?;
    let sid = steered_under(a, "fc00:0:b:e0").await?;
    let tail = sid.strip_prefix("fc00:0:").context("block")?;

    // Router-b's uN stands before its uN and function in the service SID: it
    // shifts twice.
    let carrier = format!("fc00:0:c:b:{tail}");
    let two = ["fc00:0:c::", "fc00:0:b::"];
    use_list(w, a, one_list(true, &two)?, &carrier).await?;
    ping_seen(w, c, "eth1", &carrier).await?;
    ping_seen(w, c, "eth2", &format!("fc00:0:b:{tail}")).await?;

    log("eight uSIDs: six in the first carrier, two and the service SID in the second");
    let first = "fc00:0:c:b:c:b:c:b";
    let segs = format!("{first} {carrier}");
    use_list(w, a, one_list(true, &two.repeat(4))?, &segs).await?;
    ping_seen_srh(w, c, "eth1", first, &carrier).await?;

    log("a `sid` entry is a segment of its own");
    let by_sid = format!("fc00:0:c:: {sid}");
    use_list(w, a, one_list(false, &two[..1])?, &by_sid).await?;
    ping_seen_srh(w, c, "eth1", "fc00:0:c::", &sid).await?;

    log("router-c loses the locator of the first segment: the IGP path, then back");
    let set_locators = |l: Vec<Srv6Locator>| async move {
        c.edit(|cfg| {
            cfg.routing_tables
                .iter_mut()
                .find(|t| !t.srv6_locators.is_empty())
                .context("no table with a locator")?
                .srv6_locators = l;
            Ok(())
        })
        .await
    };
    let mut without = locators(3);
    without.retain(|l| l.name != LOC);
    set_locators(without).await?;
    policy_up(a, false).await?;
    kernel_segs(w, &sid).await?;
    ping_seen(w, a, "eth2", &sid).await?;
    set_locators(locators(3)).await?;
    policy_up(a, true).await?;
    kernel_segs(w, &by_sid).await?;
    ping_seen_srh(w, c, "eth1", "fc00:0:c::", &sid).await?;
    a.edit(|c| {
        for t in &mut c.routing_tables {
            t.segment_routing = TableSegmentRouting::default();
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// Router-a steers router-b's CE subnet to a SID under `prefix`.
async fn steered_under(a: &Router, prefix: &str) -> anyhow::Result<String> {
    crate::poll::until(120, &format!("a SID under {prefix}"), || async {
        let sid = steered_sid(a, L3_SUBNET_B.s()).await.ok();
        Ok(sid.filter(|s| s.starts_with(prefix)))
    })
    .await
}

/// The VRF export of router-b goes over locator `name`.
async fn export_over(b: &Router, name: &str) -> anyhow::Result<()> {
    b.edit(|c| {
        for t in &mut c.routing_tables {
            if t.name == VPN_TABLE {
                t.vpn.srv6_locator = Some(name.into());
            }
        }
        Ok(())
    })
    .await
    .map(drop)
}

/// The host route to router-b's CE through `carrier`, put in router-a's VRF by
/// hand: NOS packs no carrier by itself.
async fn carrier_route(w: &World, op: &str, table: u64, carrier: &str) -> anyhow::Result<()> {
    let c = link_local(3, "eth1");
    let host = L3_HOST_IP_B.s();
    let script = format!(
        "ip -6 route {op} {carrier}/128 via {c} dev eth3 table main && \
         ip route {op} {host}/32 encap seg6 mode encap.red segs {carrier} dev eth3 table {table}"
    );
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, "router-a", &["sh", "-c", &script])
        .await
        .map(drop)
}

/// One underlay: what each router advertises, installs and forwards.
async fn usid_under(w: &World, underlay: Underlay) -> anyhow::Result<()> {
    let (proto, name) = match underlay {
        Underlay::Ospfv3 => ("ospfv3", "OSPFv3"),
        Underlay::Isis => ("isis", "IS-IS"),
    };
    log(format!(
        "{name}: two uSID locators and two uA on each router"
    ));
    let (a, b, c) = (w.a()?, w.b()?, w.c()?);
    for (n, r) in [(1, a), (2, b), (3, c)] {
        r.edit(|cfg| underlay_config(cfg, n, underlay)).await?;
    }
    let sids_c = |v: &Value| {
        has_sid(v, "fc00:0:c::", 43, [32, 16, 0, 80])
            && has_sid(v, "fc00:0:1c::", 43, [32, 16, 0, 80])
            && has_sid(v, "fc00:0:c:e102::", 52, [32, 16, 16, 64])
    };
    let reply = a
        .wait_state(&format!("/v1/{proto}/segment-routing"), 120, |v| {
            list(v, "routers").len() == 3 && list(v, "locators").len() == 6 && sids_c(v)
        })
        .await?;
    log(format!("router-a: {}", srv6_of(&reply)));

    log("algorithm 0 is routed over a-b, algorithm 128 around it through router-c");
    a.wait_state(&format!("/v1/{proto}/routes"), 60, |v| {
        hop_dev(v, "fc00:0:b::/48") == Some("eth2") && hop_dev(v, "fc00:0:1b::/48") == Some("eth3")
    })
    .await?;

    log("kernel: uN /48 and uA /64 with NEXT-C-SID, the VRF's uDT46 /128 without");
    let kc = ip6_routes(w, "router-c").await?;
    for (dst, action, flavor) in [
        ("fc00:0:c::/48", "action End ", "lblen 32 nflen 16"),
        ("fc00:0:c:e102::/64", "action End.X ", "lblen 32 nflen 32"),
    ] {
        let line = local_line(&kc, dst).with_context(|| format!("no {dst} in\n{kc}"))?;
        log(line);
        ensure!(
            line.contains(action) && line.contains("next-csid") && line.contains(flavor),
            "{dst}: not {action}{flavor}: {line}"
        );
    }
    let sid = steered_under(a, "fc00:0:b:e0").await?;
    let kb = ip6_routes(w, "router-b").await?;
    let line = local_line(&kb, &sid).with_context(|| format!("no {sid} in\n{kb}"))?;
    ensure!(
        line.contains("action End.DT46") && !line.contains("next-csid"),
        "not a plain End.DT46: {line}"
    );
    ping_seen(w, a, "eth2", &sid).await?;

    // <block>:<router-c>[:<uA of router-c to router-b>]:<router-b>:<VRF>
    let tail = sid.strip_prefix("fc00:0:").context("block")?;
    let (_, table) = vrf_of(a, VPN_TABLE).await?;
    for via in ["c", "c:e102"] {
        let carrier = format!("fc00:0:{via}:{tail}");
        log(format!("carrier {carrier}: router-c shifts it"));
        carrier_route(w, "add", table, &carrier).await?;
        let seen = async {
            ping_seen(w, c, "eth1", &carrier).await?;
            ping_seen(w, c, "eth2", &sid).await
        }
        .await;
        carrier_route(w, "del", table, &carrier).await?;
        seen?;
    }

    log("the VRF on the algorithm 128 locator: its packets cross router-c");
    export_over(b, LOC_FLEX).await?;
    let flex = steered_under(a, "fc00:0:1b:e0").await?;
    ping_seen(w, c, "eth2", &flex).await?;
    export_over(b, LOC).await?;
    steered_under(a, "fc00:0:b:e0").await.map(drop)
}

/// `srv6-usid` (#2058): the PEs and CEs of `srv6-ospfv3`, moved from standard
/// to uSID locators on a triangle with router-c, under `OSPFv3` and then
/// IS-IS. Checks the capability, uN and uA with their structures in each
/// protocol, the three kernel routes, the CE ping over uDT46, a carrier through
/// router-c's uN and uA (the shifted address on the wire, no SRH), and a VRF
/// on an algorithm 128 locator, which avoids the a-b link. Then SR policies
/// (#2059): a list of two uSIDs in one carrier, one of eight in two carriers
/// with a segment routing header, a `sid` entry, and the fallback when the
/// first segment goes.
pub async fn srv6_usid(w: &mut World) -> anyhow::Result<()> {
    vpn_dp_setup_with(w, false, Some(Underlay::Ospfv3)).await?;
    w.start_many(vec![(C, None, &[])]).await?;
    srv6_ready(w, &["router-c"]).await?;
    let names = ["router-a", "router-b", "router-c"];
    for (n, iface, peer, peer_if) in ENDS.into_iter().filter(|e| e.0 < e.2) {
        pair_link(w, (names[n - 1], iface), (names[peer - 1], peer_if)).await?;
    }
    for (n, iface, ..) in ENDS {
        let m = mac(n, iface);
        w.dock
            .in_netns(
                NETNS_HELPER_IMAGE,
                names[n - 1],
                &["ip", "link", "set", iface, "address", &m],
            )
            .await?;
    }
    let c = ["--srv6-locator", LOC, "--srv6-prefix", "fc00:0:c::/48"];
    w.c()?.provision(&c).await?;
    let steps = async {
        usid_under(w, Underlay::Ospfv3).await?;
        usid_under(w, Underlay::Isis).await?;
        usid_policy(w).await
    }
    .await;
    if let Err(e) = steps {
        for r in names {
            log(format!(
                "{r}:\n{}",
                ip6_routes(w, r).await.unwrap_or_default()
            ));
        }
        return Err(e);
    }
    vpn_dp_teardown(w).await;
    w.remove(C).await;
    Ok(())
}

// ------------------------------------------------------------------ srv6-frr

/// Each site: the PE's address and the CE's, IPv4 then IPv6.
const SITE_NOS: [[&str; 2]; 2] = [
    ["198.18.58.1", "198.18.58.2"],
    ["2001:db8:5858::1", "2001:db8:5858::2"],
];
const SITE_FRR: [[&str; 2]; 2] = [
    ["198.18.59.1", "198.18.59.2"],
    ["2001:db8:5959::1", "2001:db8:5959::2"],
];

/// Drops docker's IPv6 address (the VPNv6 next hop is `fd00:5::f`), makes the VRF and `sr0` before FRR reads its configuration, and blocks on a
/// pipe until the harness wrote the sysctls (`/proc/sys` is read-only here).
const FRR_SETUP: &str = "mkfifo /go && ip -6 addr flush dev eth0 scope global && ip link add red type vrf table 10 && ip link set red up && \
     ip link add sr0 type dummy && ip link set sr0 up && \
     cat /go";

/// A CE host on a veth to `pe`'s `iface`, with a route to the `other` site.
async fn ce(
    w: &World,
    host: &str,
    (pe, iface): (&str, &str),
    site: [[&str; 2]; 2],
    other: [[&str; 2]; 2],
) -> anyhow::Result<()> {
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    w.dock.start_host(host, HOST_IMAGE, NET).await?;
    pair_link(w, (host, "ce0"), (pe, iface)).await?;
    let script = format!(
        "set -e; ip link set ce0 up; ip addr add {}/24 dev ce0; \
         ip -6 addr add {}/64 dev ce0 nodad; \
         ip route add {}/32 via {}; ip -6 route add {}/128 via {}",
        site[0][1], site[1][1], other[0][1], site[0][0], other[1][1], site[1][0]
    );
    host_sh(w, host, &script).await.map(drop)
}

/// `V6-HOP`: FRR cannot install a VPNv6 route whose next hop is IPv4-mapped (an
/// IPv4 session); any on-link address will do, the kernel follows the SID.
/// `disable-connected-check`: over eBGP it wants the SID itself on-link.
fn frr_conf() -> String {
    let af = |af: &str| {
        format!(
            " address-family {af} unicast\n  redistribute connected\n  \
             rd vpn export {ASN_G}:58\n  rt vpn both {VPN_RT}\n  export vpn\n  import vpn\n \
             exit-address-family\n"
        )
    };
    format!(
        "frr defaults traditional\nhostname router-f\n!\nip forwarding\nipv6 forwarding\n!\n\
         interface eth0\n ipv6 address fd00:5::f/64\nexit\n!\n\
         route-map V6-HOP permit 10\n set ipv6 next-hop global fd00:5::a\nexit\n!\n\
         interface lo\n ipv6 address 2001:db8:58::f/128\nexit\n!\n\
         interface ce0\n ip address {}/24\n ipv6 address {}/64\nexit\n!\n\
         interface eth1\n no shutdown\n ip address 10.78.0.2/24\n ip router isis 1\n \
         ipv6 router isis 1\n isis network point-to-point\n isis hello-interval 1\n \
         isis hello-multiplier 3\nexit\n!\n\
         segment-routing\n srv6\n  encapsulation\n   source-address 2001:db8:58::f\n  exit\n  \
         locators\n   locator loc1\n    \
         prefix fc00:0:f::/48 block-len 32 node-len 16 func-bits 16\n    behavior usid\n   \
         exit\n  exit\n exit\nexit\n!\n\
         router isis 1\n net {FRR_NET}\n is-type level-2-only\n metric-style wide\n \
         segment-routing srv6\n  locator loc1\n exit\nexit\n!\n\
         router bgp {ASN_G}\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
         no bgp default ipv4-unicast\n neighbor {IP_A} remote-as {ASN_A}\n \
         neighbor {IP_A} disable-connected-check\n \
         segment-routing srv6\n  locator loc1\n exit\n \
         address-family ipv4 vpn\n  neighbor {IP_A} activate\n exit-address-family\n \
         address-family ipv6 vpn\n  neighbor {IP_A} activate\n  \
         neighbor {IP_A} route-map V6-HOP in\n exit-address-family\nexit\n!\n\
         router bgp {ASN_G} vrf red\n bgp router-id {RID_G}\n no bgp ebgp-requires-policy\n \
         sid vpn per-vrf export auto\n{}{}exit\n",
        SITE_FRR[0][0],
        SITE_FRR[1][0],
        af("ipv4"),
        af("ipv6"),
    )
}

/// `srv6-frr` (self-contained, #2058): router-a and FRR 10.7.1 with a uSID
/// locator each, IS-IS level 2 on a veth and VPNv4 and VPNv6 over eBGP. Both
/// ways: the `SRv6` capability, uN and uA with their structures in the IS-IS
/// database, and pings between the VRFs over uDT46.
pub async fn srv6_frr(w: &mut World) -> anyhow::Result<()> {
    let bgp = strings(&[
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
        "--vpn",
    ]);
    w.start_many(vec![(A, Some(bgp.clone()), &[])]).await?;
    srv6_ready(w, &["router-a"]).await?;
    // The next hop FRR sends for VPNv6 is its fd00:5::f: it must be on-link.
    let mut link = bgp.clone();
    link[1] = "fd00:5::a/64".into();
    w.a()?.provision_flags(&link).await?;
    let daemons = ["isisd", "bgpd"];
    let conf = frr_conf();
    frr_start(w, "router-f", NET, IP_G.s(), &daemons, FRR_SETUP, &conf).await?;
    pair_link(w, ("router-a", "eth1"), ("router-f", "eth1")).await?;
    ce(w, CE_HOST, ("router-a", "eth2"), SITE_NOS, SITE_FRR).await?;
    ce(w, H_HOST, ("router-f", "ce0"), SITE_FRR, SITE_NOS).await?;
    // FRR's link-local address must be known: router-a's uA names it.
    let script = "ip link set eth1 address 02:00:00:00:00:f1; ip link set eth1 up; \
                  ip link set ce0 master red up; \
                  echo 1 > /proc/sys/net/ipv4/ip_forward; \
                  echo 1 > /proc/sys/net/ipv6/conf/all/forwarding; \
                  echo 1 > /proc/sys/net/ipv6/conf/all/seg6_enabled; \
                  echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; \
                  echo 0 > /proc/sys/net/ipv4/conf/red/rp_filter; \
                  echo 1 > /proc/sys/net/vrf/strict_mode";
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, "router-f", &["sh", "-c", script])
        .await?;
    let go = ["sh", "-c", "until [ -p /go ]; do :; done; echo > /go"];
    let (code, out) = w.dock.exec_root("router-f", &go).await?;
    ensure!(code == 0, "router-f setup: {out}");
    let a = w.a()?;
    let mut flags = isis_flags(A, 1, ("eth1", "10.78.0.1/24"), ("p", 10), &[]);
    // `isis_flags` names router-b as the peer; the session here is with FRR.
    for (k, v) in [("--peer", IP_G.s()), ("--remote-as", &ASN_G.to_string())] {
        let at = flags.iter().position(|f| f == k).context("flag")?;
        flags[at + 1] = v.to_string();
    }
    flags.extend(strings(&[
        "--vpn",
        "--srv6-locator",
        LOC,
        "--srv6-prefix",
        "fc00:0:a::/48",
        "--srv6-usid",
        "--srv6-end",
        "--srv6-end-x",
        "eth1=fe80::ff:fe00:f1=57600",
        "--vpn-table",
        VPN_TABLE,
        "--vpn-rd",
        VPN_RD_A,
        "--vpn-rt-export",
        VPN_RT,
        "--vpn-rt-import",
        VPN_RT,
        "--vpn-srv6-locator",
        LOC,
        "--l3vni-table",
        VPN_TABLE,
        "--l3vni-interface",
        "eth2",
        "--l3vni-address",
    ]));
    // The global address on eth1 is the source of the outer packets.
    let eth1 = ["10.78.0.1/24", "2001:db8:78::1/64"];
    let at = flags.iter().position(|f| f == eth1[0]).context("address")?;
    for (([pe, _], len), addr) in SITE_NOS.into_iter().zip([24, 64]).zip(eth1) {
        let mut f = flags.clone();
        f[at] = addr.to_string();
        f.push(format!("{pe}/{len}"));
        a.provision_flags(&f).await?;
    }
    let steps = async {
        a.wait_state(SHOW_NEIGHBORS, 90, |v| {
            up_count(v) == 1 && rows(v).iter().any(|r| r["system_id"] == FRR_SID)
        })
        .await?;
        log("router-a holds FRR's capability, locator, uN and uA with their structures");
        let v = a
            .wait_state("/v1/isis/segment-routing", 90, |v| {
                list(v, "routers").iter().any(|r| r["router"] == FRR_SID)
                    && list(v, "locators")
                        .iter()
                        .any(|l| l["router"] == FRR_SID && l["prefix"] == "fc00:0:f::/48")
                    && frr_sid(v, 43)
                    && frr_sid(v, 52)
            })
            .await?;
        log(format!("router-a: {}", srv6_of(&v)));
        log("FRR holds the same of router-a");
        frr_until(
            w,
            &format!("show isis database detail {NOS_SID}.00-00"),
            60,
            |o| {
                ["fc00:0:a::/48", "fc00:0:a::", "uN", "fc00:0:a:e100::", "uA"]
                    .iter()
                    .all(|s| o.contains(s))
            },
        )
        .await?;
        frr_until(w, "show isis segment-routing srv6 node", 30, |o| {
            o.lines()
                .any(|l| l.contains("0000.0000.0001") || l.contains("nos-a"))
        })
        .await?;

        log("VPNv4 and VPNv6: each CE pings the other over uDT46");
        for f in 0..2 {
            ping_until(w, CE_HOST, SITE_FRR[f][1], 60).await?;
            ping_until(w, H_HOST, SITE_NOS[f][1], 60).await?;
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = steps {
        log(ip6_routes(w, "router-a").await.unwrap_or_default());
        return Err(frr_dump_on_err(
            w,
            e,
            &[
                "show isis database detail",
                "show isis segment-routing srv6 node",
                "show segment-routing srv6 sid",
                "show bgp ipv4 vpn detail",
                "show bgp ipv6 vpn detail",
                "show bgp vrf red ipv6 unicast detail",
                "show ip route vrf red",
                "show ipv6 route vrf red",
                "show ipv6 route",
            ],
            &[(a, "srv6\\|vpn\\|isis")],
        )
        .await);
    }
    for c in ["router-f", CE_HOST, H_HOST] {
        w.dock.container_remove(c).await;
    }
    Ok(())
}

/// A SID of FRR with `behavior` and the structure block 32, node 16.
fn frr_sid(v: &Value, behavior: u16) -> bool {
    list(v, "sids").iter().any(|s| {
        s["router"] == FRR_SID
            && s["sid"]["behavior"] == behavior
            && s["sid"]["block_len"] == 32
            && s["sid"]["node_len"] == 16
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn readers() {
        let v = json!([{"result": {"srv6": {
            "routers": [{"router": FRR_SID}],
            "sids": [{"router": FRR_SID, "sid": {"sid": "fc00:0:f::", "behavior": 43,
                "block_len": 32, "node_len": 16, "function_len": 0, "argument_len": 0}}],
        }}}]);
        assert_eq!(list(&v, "routers").len(), 1);
        assert_eq!(list(&v, "locators").len(), 0);
        assert!(has_sid(&v, "fc00:0:f::", 43, [32, 16, 0, 0]));
        assert!(!has_sid(&v, "fc00:0:f::", 43, [32, 16, 16, 0]));
        assert!(frr_sid(&v, 43) && !frr_sid(&v, 52));
        let r = json!([{"result": [{"prefix": "p", "next_hops": ["fe80::1 dev eth3.0"]}]}]);
        assert_eq!(hop_dev(&r, "p"), Some("eth3"));
        assert_eq!(hop_dev(&r, "q"), None);
        let k = "a::/48 dev x\na::/48  encap seg6local action End dev y\n";
        assert!(local_line(k, "a::/48").unwrap().contains("dev y"));
        assert_eq!(local_line(k, "a::/64"), None);
    }

    #[test]
    fn both_underlays_make_a_valid_config() {
        for underlay in [Underlay::Ospfv3, Underlay::Isis] {
            for n in 1..=3 {
                let mut c = Config {
                    routing_tables: vec![nos_proto::schema::RoutingTable {
                        name: "underlay".into(),
                        srv6_locators: vec![Srv6Locator::default()],
                        ..Default::default()
                    }],
                    ..Config::default()
                };
                underlay_config(&mut c, n, underlay).unwrap();
                underlay_config(&mut c, n, underlay).unwrap();
                assert_eq!(c.interfaces.len(), 2);
                assert_eq!(c.routing_tables[0].srv6_locators.len(), 2);
                let ospf = usize::from(underlay == Underlay::Ospfv3);
                assert_eq!(c.ospfv3_instances.len(), ospf);
                assert_eq!(c.isis_instances.len(), 1 - ospf);
            }
        }
        assert_eq!(link_local(3, "eth2"), "fe80::ff:fe00:32");
        assert_eq!(mac(3, "eth2"), "02:00:00:00:00:32");
        assert!(frr_conf().contains("behavior usid"));
    }
}
