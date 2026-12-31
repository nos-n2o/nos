//! L3VPN between two ASes and toward a CE (#2072, group `interop`), with FRR
//! 10.7.1 as the other AS and as the CEs.
//!
//! `inter-as-frr`: router-a (PE), router-b (P) and router-c (border router)
//! are AS 65000 with OSPF segment routing on veths; router-f (FRR) is the
//! border router and the PE of AS 65010. `vpn-ce-bgp`: router-a and router-b
//! are PEs of one VRF, router-f a CE connected to both, router-g a CE of a
//! second site behind router-b.

use anyhow::Context;
use nos_proto::schema::{
    AddressFamily, BgpInstance, BgpPeer, BgpPeerGroup, Config, Interface, InterfaceAddress,
    NextHopMode, PolicyDefinition, Redistribute, RedistributeSource, RedistributeTarget,
    RoutingTable, RoutingTableVpn, SourceAddress, StaticRoute, StaticRoutingInstance, Subinterface,
    Urpf,
};
use serde_json::Value;

use super::bgp::mpls_ready;
use super::frr::{frr_dump_on_err, frr_start, frr_vtysh_json};
use super::ospf::ring_loopback;
use super::ospf_sr_lfa::{flags, pair_link};
use crate::consts::*;
use crate::events::{kv1 as kv, pat, RouteQ};
use crate::router::{log, Router, A, B, C};
use crate::world::World;

const ASN: u32 = 65000;
const ASN_F: u32 = 65010;
/// The kernel table and device of [`VPN_TABLE`]: the second table a router gets.
const VRF: &str = "vrf101";
const SHOW_VPN: &str = "/v1/bgp/vpnv4";

fn address(a: &str) -> anyhow::Result<InterfaceAddress> {
    Ok(InterfaceAddress {
        address: a.parse()?,
        label: None,
    })
}

/// A physical interface with one address in `table`; no uRPF: the paths are
/// not symmetrical.
fn port(name: &str, table: &str, a: &str) -> anyhow::Result<Interface> {
    let mut i = Interface {
        name: name.into(),
        subinterfaces: vec![Subinterface {
            routing_table: Some(table.into()),
            addresses: vec![address(a)?],
            ..Subinterface::default()
        }],
        ..Interface::default()
    };
    i.l3.urpf = Some(Urpf::Off);
    Ok(i)
}

fn bgp(c: &mut Config) -> anyhow::Result<&mut BgpInstance> {
    c.bgp_instances.first_mut().context("no bgp instance")
}

fn group(name: &str, remote_as: u32, families: &[AddressFamily]) -> BgpPeerGroup {
    BgpPeerGroup {
        name: name.into(),
        remote_as,
        address_families: families.to_vec(),
        connect_retry_time: Some(1),
        import_policy: Some("accept-all".into()),
        export_policy: Some("accept-all".into()),
        ..BgpPeerGroup::default()
    }
}

fn peer(ip: &str, group: &str) -> anyhow::Result<BgpPeer> {
    Ok(BgpPeer {
        remote_address: ip.parse()?,
        peer_group: group.into(),
        ..BgpPeer::default()
    })
}

/// A VRF `name` with one loopback, its label pinned.
fn vrf(c: &mut Config, name: &str, lo: &str, rd: &str, rt: &str, label: u32) -> anyhow::Result<()> {
    let instance = bgp(c)?.name.clone();
    c.routing_tables.push(RoutingTable {
        name: name.into(),
        vpn: RoutingTableVpn {
            rd: Some(rd.into()),
            route_targets_import: vec![rt.into()],
            route_targets_export: vec![rt.into()],
            bgp_instance: Some(instance),
            label: Some(label),
            ..RoutingTableVpn::default()
        },
        ..RoutingTable::default()
    });
    if !lo.is_empty() {
        c.interfaces.push(Interface {
            name: format!("loopback-{name}"),
            addresses: vec![address(&format!("{lo}/32"))?],
            routing_table: Some(name.into()),
            ..Interface::default()
        });
    }
    Ok(())
}

/// The paths of a paged `show bgp` view that hold `prefix`.
fn paths<'a>(v: &'a Value, prefix: &str) -> Vec<&'a Value> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i["result"]["items"].as_array())
        .flatten()
        .filter(|r| r["prefix"] == prefix)
        .collect()
}

/// `count` pings from `src` in `dev` of `from`: (sent, received).
async fn ping(
    w: &World,
    from: &str,
    dev: &str,
    src: &str,
    dst: &str,
    count: u32,
) -> anyhow::Result<(u32, u32)> {
    let count = count.to_string();
    let mut cmd = vec![
        "ping", "-c", &count, "-i", "0.1", "-W", "1", "-I", dev, "-I", src, dst,
    ];
    if dev.is_empty() {
        cmd.drain(7..9);
    }
    // No answer at all is an exit code 1, an answer here.
    let script = format!("{} || true", cmd.join(" "));
    let out = w
        .dock
        .in_netns(HOST_IMAGE, from, &["sh", "-c", &script])
        .await?;
    let line = out
        .lines()
        .find(|l| l.contains("packets transmitted"))
        .with_context(|| format!("no ping summary: {out}"))?;
    let n: Vec<u32> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok())
        .take(2)
        .collect();
    Ok((n[0], n[1]))
}

/// The data path follows the control plane router by router: retried until a
/// round of 5 loses nothing.
async fn ping_ok(w: &World, from: &str, dev: &str, src: &str, dst: &str) -> anyhow::Result<()> {
    crate::poll::until(60, &format!("{from}: {src} pings {dst}"), || async {
        let (sent, received) = ping(w, from, dev, src, dst, 5).await?;
        Ok((sent == received).then_some(()))
    })
    .await
}

/// The labels of one MPLS ping packet seen on `iface` of `at` while `from` pings.
async fn stack_on(
    w: &World,
    (at, iface): (&str, &str),
    (from, src, dst): (&str, &str, &str),
) -> anyhow::Result<Vec<u32>> {
    let dump = [
        "timeout", "30", "tcpdump", "-c", "1", "-Q", "in", "-ni", iface, "mpls",
    ];
    let filter = if at == from {
        // The sender's own packets leave.
        let mut d = dump;
        d[6] = "out";
        d
    } else {
        dump
    };
    let (seen, pinged) = tokio::join!(
        w.dock.in_netns(HOST_IMAGE, at, &filter),
        ping(w, from, VRF, src, dst, 50)
    );
    pinged?;
    let labels: Vec<u32> = seen?
        .split("label ")
        .skip(1)
        .filter_map(|l| l.split(',').next()?.trim().parse().ok())
        .collect();
    log(format!("{at} {iface}: labels {labels:?}"));
    Ok(labels)
}

async fn ip(w: &World, at: &str, cmd: &str) -> anyhow::Result<String> {
    w.dock
        .in_netns(NETNS_HELPER_IMAGE, at, &["sh", "-c", cmd])
        .await
}

/// `vtysh` configuration lines in one call.
async fn frr_conf(w: &World, name: &str, lines: &[&str]) -> anyhow::Result<()> {
    let mut cmd = vec!["vtysh", "-c", "configure terminal"];
    for l in lines {
        cmd.extend(["-c", l]);
    }
    let (code, out) = w.dock.exec(name, &cmd).await?;
    anyhow::ensure!(code == 0, "{name}: {lines:?}: {out}");
    Ok(())
}

/// Polls a `show ... json` of `name` until `ok`.
async fn frr_json(
    w: &World,
    name: &str,
    show: &str,
    ok: impl Fn(&Value) -> bool,
) -> anyhow::Result<Value> {
    let last = std::cell::RefCell::new(Value::Null);
    crate::poll::until(90, &format!("{name}: `{show}` matches"), || async {
        let v = super::thirdparty::tp_json(w, name, &["vtysh", "-c", show])
            .await
            .unwrap_or_default();
        *last.borrow_mut() = v.clone();
        Ok(ok(&v).then_some(v))
    })
    .await
    .with_context(|| format!("last: {}", last.borrow()))
}

// --- inter-as-frr ---

/// The customer address behind each PE, and router-c's own VRF `blue`.
const CUST_A: &str = "100.80.1.1";
const CUST_F: &str = "100.80.2.1";
const CUST_BLUE: &str = "100.80.3.1";
const LABEL_A: u32 = 3001;
const LABEL_BLUE: u32 = 3999;
const RT_BLUE: &str = "65000:99";
/// The link between the ASes.
const LINK_C: &str = "10.64.3.1";
const LINK_F: &str = "10.64.3.2";
const LO_F: &str = "10.62.0.9";

const FRR_BORDER: &str = "frr defaults traditional
hostname router-f
!
interface lo
 ip address 10.62.0.9/32
exit
!
interface eth1
 no shutdown
 ip address 10.64.3.2/24
 mpls enable
 mpls bgp forwarding
exit
!
router bgp 65010
 bgp router-id 10.62.0.9
 bgp graceful-restart
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 neighbor 10.64.3.1 remote-as 65000
 neighbor 10.64.3.1 timers connect 1
 address-family ipv4 vpn
  neighbor 10.64.3.1 activate
 exit-address-family
exit
!
router bgp 65010 vrf red
 bgp router-id 10.62.0.9
 address-family ipv4 unicast
  redistribute connected
  label vpn export auto
  rd vpn export 65010:1
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
exit
";

/// AS 65000 over OSPF segment routing, router-c its border router (option B).
async fn inter_as_setup(w: &mut World) -> anyhow::Result<()> {
    let routers = [A, B, C];
    w.start_many(routers.map(|id| (id, None, &[][..])).to_vec())
        .await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    let red = format!(
        "ip link add red type vrf table 10 && ip link set red up && \
         ip address add {CUST_F}/32 dev red"
    );
    frr_start(w, "router-f", NET, IP_G.s(), &["bgpd"], &red, FRR_BORDER).await?;
    for (from, to) in [
        (("router-a", "eth1"), ("router-b", "eth1")),
        (("router-b", "eth2"), ("router-c", "eth1")),
        (("router-c", "eth2"), ("router-f", "eth1")),
    ] {
        pair_link(w, from, to).await?;
    }
    w.set_link("router-f", "eth1", true).await?;

    for (id, n, iface, addr) in [
        (A, 1, "eth1", "10.64.1.1/24"),
        (B, 2, "eth1", "10.64.1.2/24"),
        (B, 2, "eth2", "10.64.2.1/24"),
        (C, 3, "eth1", "10.64.2.2/24"),
    ] {
        w.get(id)?
            .provision_flags(&flags(id, n, (iface, addr), "p", &[]))
            .await?;
    }
    let ibgp = |name: &str| BgpPeerGroup {
        source_address: Some(SourceAddress::Loopback { label: None }),
        ..group(name, ASN, &[AddressFamily::Vpnv4Unicast])
    };
    let no_urpf = |c: &mut Config| {
        for i in &mut c.interfaces {
            i.l3.urpf = Some(Urpf::Off);
        }
    };
    w.get(A)?
        .edit(|c| {
            no_urpf(c);
            let b = bgp(c)?;
            b.asn = ASN;
            b.peer_groups = vec![ibgp("core")];
            b.peers = vec![peer(&ring_loopback(3), "core")?];
            vrf(c, VPN_TABLE, CUST_A, "65000:1", VPN_RT, LABEL_A)
        })
        .await?;
    w.get(B)?
        .edit(|c| {
            no_urpf(c);
            Ok(())
        })
        .await?;
    w.get(C)?
        .edit(|c| {
            c.interfaces
                .push(port("eth2", "rt1", &format!("{LINK_C}/24"))?);
            no_urpf(c);
            c.policy_definitions.push(PolicyDefinition {
                name: "border".into(),
                source: format!(
                    "if this.bgp.extended_communities.contains(rt({VPN_RT})):\n    \
                     accept\nreject\n"
                ),
            });
            let b = bgp(c)?;
            b.asn = ASN;
            let border = BgpPeerGroup {
                vpn_next_hop_self: true,
                import_policy: Some("border".into()),
                export_policy: Some("border".into()),
                ..group("border", ASN_F, &[AddressFamily::Vpnv4Unicast])
            };
            let core = BgpPeerGroup {
                vpn_next_hop_self: true,
                ..ibgp("core")
            };
            b.peer_groups = vec![core, border];
            b.peers = vec![peer(&ring_loopback(1), "core")?, peer(LINK_F, "border")?];
            vrf(c, "blue", CUST_BLUE, "65000:99", RT_BLUE, LABEL_BLUE)
        })
        .await?;
    mpls_ready(w, &["router-a", "router-b", "router-c", "router-f"]).await?;
    // zebra installs the VRF label once, and that was before the sysctls.
    let vrf_label = |l| ["router bgp 65010 vrf red", "address-family ipv4 unicast", l];
    frr_conf(w, "router-f", &vrf_label("no label vpn export auto")).await?;
    frr_conf(w, "router-f", &vrf_label("label vpn export auto")).await
}

/// router-a's installed route to FRR's customer prefix: its label stack.
async fn stack_at_a(a: &Router, labels: usize) -> anyhow::Result<Vec<u64>> {
    let prefix = format!("{CUST_F}/32");
    let what = format!("router-a: {prefix} in {VPN_TABLE} with {labels} labels");
    crate::poll::until(90, &what, || async {
        let table = a.routes_walk(VPN_TABLE, None).await.unwrap_or_default();
        let found = table.iter().find(|p| p["prefix"] == prefix.as_str());
        let stack: Vec<u64> = found
            .and_then(|p| p["candidates"][0]["mpls_labels"][0].as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_u64)
            .collect();
        Ok((stack.len() == labels).then_some(stack))
    })
    .await
}

/// Packets the label guard dropped on router-c's link to FRR.
async fn guard_drops(w: &World) -> anyhow::Result<u64> {
    let out = ip(w, "router-c", "tc -s filter show dev eth2 ingress").await?;
    let last = out
        .split("pref 99 ")
        .last()
        .filter(|_| out.contains("pref 99 "))
        .with_context(|| format!("no label guard on router-c eth2: {out}"))?;
    let packets = last
        .split(" pkt")
        .next()
        .and_then(|s| s.split_whitespace().last());
    packets
        .and_then(|n| n.parse().ok())
        .with_context(|| format!("no packet count: {last}"))
}

/// The core address of router-b toward router-c, and the static instance with
/// a default route over it.
const CORE_B: &str = "10.64.2.1";
const COVER: &str = "cover";

/// The label guard on `dev` of router-c: the labels that pass and whether the
/// rest is dropped.
async fn guard_on(w: &World, dev: &str) -> anyhow::Result<(Vec<String>, bool)> {
    let out = ip(w, "router-c", &format!("tc filter show dev {dev} ingress")).await?;
    let mut pass: Vec<String> = out
        .lines()
        .filter_map(|l| l.trim().strip_prefix("mpls_label "))
        .map(|l| l.trim().to_string())
        .collect();
    pass.sort();
    Ok((pass, out.contains("pref 99 ")))
}

/// router-c's link to FRR goes down while a default route over the core
/// covers FRR's address, then `nos-ribd` is killed too: the guard stays where
/// it is and the core link gets none.
async fn guard_survives_link_down(w: &World) -> anyhow::Result<()> {
    log("router-c eth2 goes down under a default route over the core: the guard stays on eth2");
    let c = w.get(C)?;
    let guard = guard_on(w, "eth2").await?;
    anyhow::ensure!(
        guard.1 && !guard.0.is_empty(),
        "no guard to keep: {guard:?}"
    );
    c.edit(|c| {
        c.static_routing_instances.push(StaticRoutingInstance {
            name: COVER.into(),
            routes: vec![StaticRoute {
                subnet: "0.0.0.0/0".parse()?,
                gateway: CORE_B.parse()?,
                ..StaticRoute::default()
            }],
        });
        let rt1 = c.routing_tables.iter_mut().find(|t| t.name == "rt1");
        rt1.context("no rt1")?.static_routing_instance = Some(COVER.into());
        Ok(())
    })
    .await?;
    crate::poll::until(30, "router-c: a default route over eth1", || async {
        let out = ip(w, "router-c", "ip route show table 100 default").await?;
        Ok(out.contains(CORE_B).then_some(()))
    })
    .await?;
    let eth2 = |shutdown: bool| {
        c.edit(move |c| {
            let i = c.interfaces.iter_mut().find(|i| i.name == "eth2");
            i.context("no eth2")?.shutdown = shutdown;
            Ok(())
        })
    };
    let still = |when: &'static str| {
        let guard = &guard;
        async move {
            let (core, ext) = (guard_on(w, "eth1").await?, guard_on(w, "eth2").await?);
            anyhow::ensure!(
                core == (vec![], false) && ext == *guard,
                "{when}: eth1 {core:?}, eth2 {ext:?}, was {guard:?}"
            );
            anyhow::Ok(())
        }
    };
    let cur = c.events.cursor();
    eth2(true).await?;
    c.wait_pat(cur, pat("connected-prefix-withdrawn-link-down", &[]), 30)
        .await?;
    // The guards follow the routes of an apply: the second one has them.
    let applied = pat("rib-kernel-applied", &[kv("table", "rt1")]);
    c.wait_n_pat(c.events.cursor(), applied, 2, 60).await?;
    still("link down").await?;

    let cur = c.events.cursor();
    w.dock
        .kill_process_matching("router-c", "nos-ribd", "--table rt1 ")
        .await?;
    let released = pat("startup-hold-released", &[kv("table", "rt1")]);
    c.wait_pat(cur, released, 150).await?;
    still("nos-ribd restarted while the link is down").await?;

    eth2(false).await?;
    ping_ok(w, "router-a", VRF, CUST_A, CUST_F).await?;
    ping_ok(w, "router-f", "red", CUST_F, CUST_A).await?;
    still("link up again").await
}

/// The local label router-c gave the path of `prefix`.
async fn local_label(c: &Router, prefix: &str) -> anyhow::Result<u64> {
    let of = |v: &Value| {
        paths(v, prefix)
            .iter()
            .find_map(|r| r["local_label"].as_u64())
    };
    let v = c.wait_state(SHOW_VPN, 90, |v| of(v).is_some()).await?;
    of(&v).context("no local label")
}

/// Kills `what` on router-c while router-a pings FRR's customer; no packet may
/// be lost, and the labels are the same when `back` is seen.
async fn restart_on_c(
    w: &World,
    what: (&str, &str),
    back: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let c = w.get(C)?;
    let (a32, f32) = (format!("{CUST_A}/32"), format!("{CUST_F}/32"));
    let before = (local_label(c, &a32).await?, local_label(c, &f32).await?);
    log(format!(
        "{} killed on router-c: the entries stay and the ping loses nothing",
        what.0
    ));
    let flowing = ["timeout", "30", "tcpdump", "-c", "3", "-ni", "eth1", "mpls"];
    let (pinged, killed) = tokio::join!(ping(w, "router-a", VRF, CUST_A, CUST_F, 300), async {
        w.dock.in_netns(HOST_IMAGE, "router-b", &flowing).await?;
        w.dock
            .kill_process_matching("router-c", what.0, what.1)
            .await?;
        back.await
    });
    killed?;
    let (sent, received) = pinged?;
    anyhow::ensure!(
        sent == received,
        "the ping lost {} of {sent}",
        sent - received
    );
    ping_ok(w, "router-a", VRF, CUST_A, CUST_F).await?;
    ping_ok(w, "router-f", "red", CUST_F, CUST_A).await?;
    let after = (local_label(c, &a32).await?, local_label(c, &f32).await?);
    anyhow::ensure!(before == after, "labels changed: {before:?} {after:?}");
    Ok(())
}

async fn option_b(w: &World) -> anyhow::Result<()> {
    let (a, c) = (w.a()?, w.get(C)?);
    log("option B: each AS has the other's route with a label of router-c");
    let a32 = format!("{CUST_A}/32");
    let lc_a = local_label(c, &a32).await?;
    let lc_f = local_label(c, &format!("{CUST_F}/32")).await?;
    anyhow::ensure!(lc_a != lc_f && lc_a >= 100_000, "{lc_a} {lc_f}");
    let stack = stack_at_a(a, 2).await?;
    anyhow::ensure!(
        stack == [16003, lc_f],
        "router-a pushes {stack:?}, not [16003, {lc_f}]"
    );
    let vpn = "show bgp ipv4 vpn json";
    let v = frr_json(w, "router-f", vpn, |v| v.to_string().contains(&a32)).await?;
    let detail = frr_json(
        w,
        "router-f",
        &format!("show bgp ipv4 vpn rd 65000:1 {a32} json"),
        |v| v.to_string().contains(&format!("{lc_a}")),
    )
    .await?;
    anyhow::ensure!(
        detail.to_string().contains(LINK_C),
        "not next-hop-self: {detail}"
    );

    log("a route target the border policy rejects stays in AS 65000");
    let blue = format!("{CUST_BLUE}/32");
    a.wait_state(SHOW_VPN, 60, |v| !paths(v, &blue).is_empty())
        .await?;
    anyhow::ensure!(!v.to_string().contains(&blue), "{blue} crossed: {v}");

    log("the VRFs ping each other over router-b, which sees two labels");
    ping_ok(w, "router-a", VRF, CUST_A, CUST_F).await?;
    ping_ok(w, "router-f", "red", CUST_F, CUST_A).await?;
    let seen = stack_on(w, ("router-b", "eth1"), ("router-a", CUST_A, CUST_F)).await?;
    anyhow::ensure!(
        seen.iter().map(|l| u64::from(*l)).eq([16003, lc_f]),
        "labels on router-b: {seen:?}"
    );

    log("FRR sends the label of router-c's VRF blue, which it never got: dropped");
    let before = guard_drops(w).await?;
    ip(
        w,
        "router-f",
        &format!("ip route add {CUST_BLUE}/32 encap mpls {LABEL_BLUE} via inet {LINK_C} dev eth1"),
    )
    .await?;
    let (_, answered) = ping(w, "router-f", "", LINK_F, CUST_BLUE, 5).await?;
    ip(w, "router-f", &format!("ip route del {CUST_BLUE}/32")).await?;
    let dropped = guard_drops(w).await? - before;
    anyhow::ensure!(
        answered == 0 && dropped >= 5,
        "{answered} answers, {dropped} packets dropped by the guard"
    );
    ping_ok(w, "router-f", "red", CUST_F, CUST_A).await?;

    let cur = c.events.cursor();
    restart_on_c(w, ("nos-bgpd", ""), async {
        // The partial set is long in: what the full one removes counts.
        c.wait_pat(cur, pat("labeled-ilm-hold-ended", &[]), 150)
            .await
            .map(drop)
    })
    .await?;
    let cur = c.events.cursor();
    restart_on_c(w, ("nos-ribd", "--table rt1 "), async {
        c.wait_pat(
            cur,
            pat("startup-hold-released", &[kv("table", "rt1")]),
            150,
        )
        .await?;
        c.wait_pat(cur, pat("labeled-ilm-pushed", &[]), 60)
            .await
            .map(drop)
    })
    .await
}

/// Only the PE loopbacks cross in labeled unicast.
const LOOPBACKS: &str = "if this.prefix in 10.62.0.0/16:\n    accept\nreject\n";

async fn option_c(w: &World) -> anyhow::Result<()> {
    log("option C: router-c only gives labels for the PE loopbacks");
    let lu = [AddressFamily::Ipv4LabeledUnicast];
    w.get(C)?
        .edit(|c| {
            c.policy_definitions.push(PolicyDefinition {
                name: "loopbacks".into(),
                source: LOOPBACKS.into(),
            });
            for g in &mut bgp(c)?.peer_groups {
                g.address_families = lu.to_vec();
                g.vpn_next_hop_self = false;
                g.import_policy = Some("loopbacks".into());
                g.export_policy = Some("loopbacks".into());
                g.next_hop = Some(NextHopMode::SelfAddress);
            }
            Ok(())
        })
        .await?;
    w.a()?
        .edit(|c| {
            c.policy_definitions.push(PolicyDefinition {
                name: "loopbacks".into(),
                source: LOOPBACKS.into(),
            });
            let far = BgpPeerGroup {
                source_address: Some(SourceAddress::Loopback { label: None }),
                ..group("far", ASN_F, &[AddressFamily::Vpnv4Unicast])
            };
            let b = bgp(c)?;
            b.peer_groups[0].address_families = lu.to_vec();
            b.peer_groups[0].export_policy = Some("loopbacks".into());
            b.peer_groups.push(far);
            b.peers.push(peer(LO_F, "far")?);
            let rt1 = c.routing_tables.iter_mut().find(|t| t.name == "rt1");
            rt1.context("no rt1")?.redistribute = vec![Redistribute {
                from: RedistributeSource::Connected,
                to: RedistributeTarget::Bgp,
                ..Redistribute::default()
            }];
            Ok(())
        })
        .await?;
    let pe = ring_loopback(1);
    let n = |rest: &str| format!("neighbor {pe} {rest}");
    frr_conf(
        w,
        "router-f",
        &[
            "router bgp 65010",
            &n("remote-as 65000"),
            &n("ebgp-multihop 5"),
            &n("update-source lo"),
            "address-family ipv4 vpn",
            &format!("no neighbor {LINK_C} activate"),
            &n("activate"),
            "exit-address-family",
            "address-family ipv4 unicast",
            "network 10.62.0.9/32",
            "exit-address-family",
            "address-family ipv4 labeled-unicast",
            &format!("neighbor {LINK_C} activate"),
            "exit-address-family",
        ],
    )
    .await?;

    // From router-a itself: a route left from option B would ping too.
    let own = [format!("\"{pe}\""), format!("{LABEL_A}")];
    let show = format!("show bgp ipv4 vpn rd 65000:1 {CUST_A}/32 json");
    frr_json(w, "router-f", &show, |v| {
        let v = v.to_string();
        own.iter().all(|o| v.contains(o)) && !v.contains(LINK_C)
    })
    .await?;
    let stack = stack_at_a(w.a()?, 3).await?;
    anyhow::ensure!(stack[0] == 16003, "router-a pushes {stack:?}");
    ping_ok(w, "router-a", VRF, CUST_A, CUST_F).await?;
    ping_ok(w, "router-f", "red", CUST_F, CUST_A).await?;
    let seen = stack_on(w, ("router-a", "eth1"), ("router-a", CUST_A, CUST_F)).await?;
    anyhow::ensure!(
        seen.iter().map(|l| u64::from(*l)).eq(stack.iter().copied()),
        "labels sent by router-a: {seen:?}, not {stack:?}"
    );
    let held = |v: &Value| {
        [CUST_A, CUST_F]
            .iter()
            .all(|p| paths(v, &format!("{p}/32")).is_empty())
    };
    w.get(C)?.wait_state(SHOW_VPN, 30, held).await?;
    Ok(())
}

/// See the module doc. Option B with the label guard and both restarts, then
/// option C in the same lab.
pub async fn inter_as_frr(w: &mut World) -> anyhow::Result<()> {
    inter_as_setup(w).await?;
    let steps = async {
        option_b(w).await?;
        guard_survives_link_down(w).await?;
        option_c(w).await
    }
    .await;
    if let Err(e) = steps {
        for r in ["router-a", "router-b", "router-c", "router-f"] {
            let dump = "ip -f mpls route; ip route show table all | grep mpls; \
                        ip route show table 100; tc -s filter show dev eth2 ingress";
            let out = ip(w, r, &format!("{dump}; true")).await;
            log(format!("{r}:\n{}", out.unwrap_or_default()));
        }
        let cmds = [
            "show bgp summary",
            "show bgp ipv4 vpn",
            "show ip route vrf red",
            "show ip route",
            "show mpls table",
        ];
        let routers = [(w.a()?, "vpn"), (w.get(C)?, "label")];
        return Err(frr_dump_on_err(w, e, &cmds, &routers).await);
    }
    w.dock.container_remove("router-f").await;
    w.remove(C).await;
    Ok(())
}

// --- vpn-ce-bgp ---

/// The site of router-f (AS 65010) and the one of router-g (AS 65020).
const SITE_F: &str = "100.81.0.0/24";
const HOST_F: &str = "100.81.0.1";
const SITE_G: &str = "100.82.0.0/24";
const HOST_G: &str = "100.82.0.1";
const SOO_F: &str = "65000:77";
const SOO_G: &str = "65000:88";

/// A CE: its site prefix, its links (interface, address, PE). It announces
/// the site over the first link only, and takes back routes with its own AS.
fn ce_conf(name: &str, asn: u32, host: &str, site: &str, links: &[(&str, &str, &str)]) -> String {
    use std::fmt::Write as _;
    let mut s = format!(
        "frr defaults traditional\nhostname {name}\n!\ninterface lo\n ip address {host}/24\nexit\n"
    );
    for (i, a, _) in links {
        let _ = writeln!(s, "interface {i}\n no shutdown\n ip address {a}\nexit");
    }
    let _ = writeln!(
        s,
        "route-map TAG permit 10\n set community {asn}:7\n set metric 30\nexit\n\
         route-map NONE deny 10\nexit\n\
         router bgp {asn}\n bgp router-id {host}\n no bgp ebgp-requires-policy"
    );
    for (_, _, pe) in links {
        let _ = writeln!(
            s,
            " neighbor {pe} remote-as {ASN}\n neighbor {pe} timers connect 1"
        );
    }
    let _ = writeln!(s, " address-family ipv4 unicast\n  network {site}");
    for (n, (_, _, pe)) in links.iter().enumerate() {
        let map = if n == 0 { "TAG" } else { "NONE" };
        let _ = writeln!(
            s,
            "  neighbor {pe} route-map {map} out\n  neighbor {pe} allowas-in 3"
        );
    }
    s.push_str(" exit-address-family\nexit\n");
    s
}

/// A PE: iBGP VPNv4 to `other`, and its own instance in the VRF toward `ces`
/// (interface, own address, CE, CE's AS).
fn pe(c: &mut Config, n: u32, other: &str, ces: &[(&str, &str, &str, u32)]) -> anyhow::Result<()> {
    let b = bgp(c)?;
    b.asn = ASN;
    b.peer_groups = vec![group("core", ASN, &[AddressFamily::Vpnv4Unicast])];
    b.peers = vec![peer(other, "core")?];
    let mut red = BgpInstance {
        name: "red".into(),
        asn: ASN,
        router_id: format!("9.9.30.{n}").parse()?,
        ..BgpInstance::default()
    };
    for (iface, own, ce, asn) in ces {
        let name = format!("site-{asn}");
        red.peer_groups
            .push(group(&name, *asn, &[AddressFamily::Ipv4Unicast]));
        red.peers.push(peer(ce, &name)?);
        c.interfaces.push(port(iface, VPN_TABLE, own)?);
    }
    c.bgp_instances.push(red);
    vrf(c, VPN_TABLE, "", &format!("65000:{n}"), VPN_RT, 3000 + n)?;
    let table = c.routing_tables.last_mut().context("no vrf")?;
    table.bgp_instance = Some("red".into());
    table.redistribute = vec![Redistribute {
        from: RedistributeSource::Vpn,
        to: RedistributeTarget::Bgp,
        ..Redistribute::default()
    }];
    Ok(())
}

/// The Site of Origin of each CE's peer-group, or none.
async fn sites(w: &World, on: bool) -> anyhow::Result<()> {
    for r in [w.a()?, w.b()?] {
        r.edit(|c| {
            for g in c.bgp_instances.iter_mut().flat_map(|i| &mut i.peer_groups) {
                g.site_of_origin = match g.name.as_str() {
                    "site-65010" => Some(SOO_F.to_string()),
                    "site-65020" => Some(SOO_G.to_string()),
                    _ => None,
                }
                .filter(|_| on);
            }
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// The neighbours `name` holds a path to `prefix` from, with the AS paths.
fn ce_paths(v: &Value) -> Vec<(String, String)> {
    v["paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some((
                p["peer"]["peerId"].as_str()?.to_string(),
                p["aspath"]["string"].as_str()?.to_string(),
            ))
        })
        .collect()
}

async fn ce_steps(w: &World) -> anyhow::Result<()> {
    let own = format!("show bgp ipv4 unicast {SITE_F} json");
    let far = format!("show bgp ipv4 unicast {SITE_G} json");
    let (pe_a, pe_b) = ("10.65.1.1", "10.65.2.1");

    log("without site-of-origin: router-f's route comes back through the other PE");
    frr_json(w, "router-f", &own, |v| {
        ce_paths(v).contains(&(pe_b.to_string(), "65000 65010".to_string()))
    })
    .await?;

    log("the remote site's route comes over the VPN with its AS path and attributes");
    let v = frr_json(w, "router-f", &far, |v| {
        [pe_a, pe_b]
            .iter()
            .all(|p| ce_paths(v).contains(&((*p).to_string(), "65000 65020".to_string())))
    })
    .await?;
    let over_vpn = v["paths"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["peer"]["peerId"] == pe_a)
        .context("no path from router-a")?;
    anyhow::ensure!(
        over_vpn["community"]["string"] == "65020:7",
        "the community did not cross: {over_vpn}"
    );
    let at_a = w
        .a()?
        .wait_state(SHOW_VPN, 60, |v| !paths(v, SITE_G).is_empty())
        .await?;
    let path = paths(&at_a, SITE_G)[0];
    anyhow::ensure!(path["as_path"] == "65020", "VPN path: {path}");

    log("site-of-origin on both PEs: router-f's route does not come back, router-g gets it");
    let b = w.b()?;
    let kept = RouteQ::keys(
        "advertisement-suppressed-by-site-of-origin",
        [format!("peer=10.65.2.2 prefix={SITE_F}")],
    );
    let before = b.count_route(&kept);
    sites(w, true).await?;
    b.wait_n_route(&kept, before, 60).await?;
    let v = frr_json(w, "router-g", &own, |v| {
        ce_paths(v).iter().any(|(_, p)| p == "65000 65010")
    })
    .await?;
    log(format!("router-g: {:?}", ce_paths(&v)));
    b.wait_state(SHOW_VPN, 60, |v| {
        paths(v, SITE_F)
            .iter()
            .any(|r| r["site_of_origin"] == SOO_F)
    })
    .await?;
    let came_back = |v: &Value| ce_paths(v).iter().any(|(f, _)| f == pe_a || f == pe_b);
    frr_json(w, "router-f", &own, |v| !came_back(v)).await?;
    // Both sessions are up and dumped, and it still is not there.
    frr_json(w, "router-f", &far, |v| ce_paths(v).len() == 2).await?;
    let v = frr_vtysh_json(w, &own).await?;
    anyhow::ensure!(!came_back(&v), "router-f's own route came back: {v}");

    log("the two sites ping each other");
    ping_ok(w, "router-g", "", HOST_G, HOST_F).await?;
    ping_ok(w, "router-f", "", HOST_F, HOST_G).await
}

/// See the module doc.
pub async fn vpn_ce_bgp(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![(A, None, &[]), (B, None, &[])]).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.dock.ensure_helper_image(HOST_IMAGE).await?;
    let f = ce_conf(
        "router-f",
        65010,
        HOST_F,
        SITE_F,
        &[
            ("eth1", "10.65.1.2/24", "10.65.1.1"),
            ("eth2", "10.65.2.2/24", "10.65.2.1"),
        ],
    );
    let g = ce_conf(
        "router-g",
        65020,
        HOST_G,
        SITE_G,
        &[("eth1", "10.65.3.2/24", "10.65.3.1")],
    );
    frr_start(w, "router-f", NET, IP_G.s(), &["bgpd"], "", &f).await?;
    frr_start(w, "router-g", NET, IP_L.s(), &["bgpd"], "", &g).await?;
    for (from, to) in [
        (("router-a", "eth1"), ("router-f", "eth1")),
        (("router-b", "eth1"), ("router-f", "eth2")),
        (("router-b", "eth2"), ("router-g", "eth1")),
    ] {
        pair_link(w, from, to).await?;
        w.set_link(to.0, to.1, true).await?;
    }
    w.a()?
        .edit(|c| {
            let ce = ("eth1", "10.65.1.1/24", "10.65.1.2", 65010);
            pe(c, 1, IP_B.s(), &[ce])
        })
        .await?;
    w.b()?
        .edit(|c| {
            let f = ("eth1", "10.65.2.1/24", "10.65.2.2", 65010);
            let g = ("eth2", "10.65.3.1/24", "10.65.3.2", 65020);
            pe(c, 2, IP_A.s(), &[f, g])
        })
        .await?;
    mpls_ready(w, &["router-a", "router-b"]).await?;
    if let Err(e) = ce_steps(w).await {
        let cmds = ["show bgp summary", "show bgp ipv4 unicast", "show ip route"];
        let routers = [(w.a()?, "vpn"), (w.b()?, "vpn")];
        return Err(frr_dump_on_err(w, e, &cmds, &routers).await);
    }
    for r in ["router-f", "router-g"] {
        w.dock.container_remove(r).await;
    }
    Ok(())
}
