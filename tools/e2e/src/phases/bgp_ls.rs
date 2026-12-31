//! BGP-LS (RFC 9552, #2061, group `isis-ext`): the topology of the three IGPs
//! exported to FRR and GoBGP, and NOS as a reflector of objects it does not
//! decode, against a scripted speaker.

use std::collections::BTreeSet;

use anyhow::Context;
use nos_proto::schema::{AddressFamily, BgpLinkStateSource, Config, LinkStateProtocol};
use reqwest::Method;
use serde_json::Value;

use super::bgp::{gobgp, start_gobgp_as};
use super::frr::{frr_dump_on_err, frr_start, frr_vtysh_json};
use super::ospf::ring_loopback;
use super::thirdparty::tp_wait_log;
use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::lab::Addr;
use crate::router::{log, strings, Id, A, B};
use crate::world::World;

/// Every speaker of these phases is in this AS.
const ASN: u32 = ASN_A;
/// router-f, the FRR (or scripted) receiver.
const IP_F: Addr = Addr("10.50.0.65");
const RID_F: &str = "7.7.7.7";
const SHOW: &str = "/v1/bgp/link-state";
/// The BGP-LS identifiers of the IS-IS, `OSPFv2` and `OSPFv3` domains.
const DOMAINS: [(&str, LinkStateProtocol, &str, u64); 3] = [
    ("isis", LinkStateProtocol::Isis, "isis1", 101),
    ("ospf", LinkStateProtocol::Ospf, OSPF_INSTANCE, 102),
    ("ospfv3", LinkStateProtocol::Ospfv3, OSPFV3_INSTANCE, 103),
];

/// `c`'s one BGP instance as an iBGP speaker of BGP-LS alone toward `peers`.
fn link_state_only(c: &mut Config, peers: &[Addr]) -> anyhow::Result<()> {
    let bgp = c.bgp_instances.first_mut().context("no bgp instance")?;
    bgp.asn = ASN;
    let template = bgp.peers.first().context("no peer")?.clone();
    bgp.peers = peers
        .iter()
        .map(|p| {
            let mut peer = template.clone();
            peer.remote_address = p.s().parse()?;
            Ok(peer)
        })
        .collect::<anyhow::Result<_>>()?;
    let group = bgp.peer_groups.first_mut().context("no peer-group")?;
    group.remote_as = ASN;
    group.address_families = vec![AddressFamily::LinkState];
    group.connect_retry_time = Some(1);
    Ok(())
}

// --- bgp-ls ---

/// The three IGPs on eth0, or none.
fn lan_igps(c: &mut Config, on: bool) -> anyhow::Result<()> {
    let eth0 = c.interfaces.iter_mut().find(|i| i.name == "eth0");
    let sub = eth0.and_then(|i| i.subinterfaces.first_mut());
    let sub = sub.context("no eth0.0")?;
    let lan = on.then(|| "lan".to_string());
    sub.isis_profile.clone_from(&lan);
    sub.ospf_profile.clone_from(&lan);
    sub.ospfv3_profiles = lan.into_iter().collect();
    Ok(())
}

/// Router `n` with the three IGPs on `iface`: a LAN circuit on eth0, a
/// point-to-point one on eth1; its loopback has a Prefix-SID in each.
fn igp_flags(id: Id, n: usize, iface: &str) -> Vec<String> {
    let lan = iface == "eth0";
    let (address, address6, profile, network) = if lan {
        (
            format!("{}/24", id.ip),
            format!("2001:db8:64:1::{n}/64"),
            "lan",
            "broadcast",
        )
    } else {
        (
            format!("10.64.2.{n}/24"),
            format!("2001:db8:64:2::{n}/64"),
            "p2p",
            "point-to-point",
        )
    };
    let (lo, lo6) = (ring_loopback(n), format!("2001:db8:ff64::{n}"));
    let rid = format!("9.9.20.{n}");
    let mut f = strings(&[
        "--interface",
        iface,
        "--address",
        &address,
        "--address6",
        &address6,
        "--loopback-address",
        &format!("{lo}/32"),
    ]);
    f.extend(strings(&[
        "--isis-instance",
        "isis1",
        "--isis-net",
        &format!("49.0001.0000.0000.000{n}.00"),
        "--isis-hostname",
        &format!("nos-{n}"),
        "--isis-type",
        "level-2",
        "--isis-profile",
        profile,
        "--isis-circuit-type",
        "level-2",
        "--isis-network-type",
        network,
        "--isis-hello-interval",
        "1",
        "--isis-hello-multiplier",
        "3",
        "--isis-metric",
        "10",
        // router-b is the DIS: its pseudonode outlives a restart of router-a.
        "--isis-priority",
        if n == 2 { "100" } else { "10" },
        "--isis-srgb",
        "16000:8000",
        "--isis-prefix-sid",
        &format!("{lo}/32={n}"),
    ]));
    f.extend(strings(&[
        "--ospf-instance",
        OSPF_INSTANCE,
        "--ospf-router-id",
        &rid,
        "--ospf-area",
        OSPF_AREA,
        "--ospf-profile",
        profile,
        "--ospf-profile-network-type",
        network,
        "--ospf-interface-profile",
        profile,
        "--ospf-prefix-sid",
        &format!("{lo}={n}"),
        "--ospf-flex-algorithm",
        "128,advertise,priority=100,exclude=1",
    ]));
    f.extend(strings(&[
        "--ospfv3-instance",
        OSPFV3_INSTANCE,
        "--ospfv3-router-id",
        &rid,
        "--ospfv3-area",
        OSPF_AREA,
        "--ospfv3-profile",
        profile,
        "--ospfv3-profile-network-type",
        network,
        "--ospfv3-interface-profile",
        profile,
        "--ospfv3-extended-lsa",
        "--ospfv3-segment-routing",
        "on",
        "--ospfv3-prefix-sid",
        &format!("{lo6}={n}"),
    ]));
    if !lan {
        // No loopback runs a broadcast profile.
        f.extend(strings(&[
            "--isis-loopback",
            "--ospf-loopback-profile",
            profile,
            "--ospfv3-loopback-address",
            &format!("{lo6}/128"),
            "--ospfv3-loopback-profile",
            profile,
        ]));
    }
    f
}

/// The rows of `GET /v1/bgp/link-state`.
fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v[0]["result"]["items"].as_array().into_iter().flatten()
}

/// The NLRIs of our own sources, in hex.
fn own(v: &Value) -> BTreeSet<String> {
    items(v)
        .filter(|i| i["peer"].is_null())
        .filter_map(|i| i["nlri"].as_str().map(str::to_string))
        .collect()
}

/// The NLRIs router-b sent, in hex.
fn of_b(v: &Value) -> BTreeSet<String> {
    items(v)
        .filter(|i| i["peer"] == IP_B.s())
        .filter_map(|i| i["nlri"].as_str().map(str::to_string))
        .collect()
}

/// The own objects of the domain `id`.
fn own_of(v: &Value, id: u64) -> impl Iterator<Item = &Value> {
    items(v).filter(move |i| i["peer"].is_null() && i["instance_id"] == id)
}

/// How many own objects of `kind` the domain `id` has.
fn count(v: &Value, id: u64, kind: &str) -> usize {
    own_of(v, id)
        .filter(|i| i["kind"] == kind)
        .fold(0, |n, _| n + 1)
}

/// Every domain has that many nodes and half links.
fn shape(v: &Value, nodes: usize, links: usize) -> bool {
    DOMAINS
        .iter()
        .all(|(.., id)| count(v, *id, "node") == nodes && count(v, *id, "link") == links)
}

fn has_attr(item: &Value, text: &str) -> bool {
    let attrs = item["attributes"].as_array().into_iter().flatten();
    attrs.filter_map(Value::as_str).any(|a| a.contains(text))
}

/// Two routers, a LAN and a point-to-point link: per domain two routers and a
/// pseudonode, four half links through it and two between the routers.
fn complete(v: &Value) -> bool {
    shape(v, 3, 6) && sources_settled(v)
}

fn sources_settled(v: &Value) -> bool {
    let s = v[0]["result"]["sources"].as_array();
    s.is_some_and(|s| s.iter().all(|s| s["connected"] == true && s["stale"] == 0))
}

/// The number of paths of each object FRR holds.
async fn frr_paths(w: &World) -> anyhow::Result<Vec<usize>> {
    let v = frr_vtysh_json(w, "show bgp link-state link-state json").await?;
    let routes = v["routes"].as_object().context("no routes")?;
    Ok(routes
        .values()
        .map(|p| p.as_array().map_or(0, Vec::len))
        .collect())
}

async fn gobgp_nlris(w: &World) -> anyhow::Result<serde_json::Map<String, Value>> {
    let out = gobgp(w, &["global", "rib", "-a", "ls", "-j"]).await?;
    Ok(serde_json::from_str::<Value>(&out)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default())
}

/// `bgp-ls` (#2061, self-contained). router-a and router-b share the docker
/// LAN and a veth; IS-IS level 2, `OSPFv2` and `OSPFv3`, all with segment
/// routing, run on both. Both export the three domains in BGP-LS to FRR
/// (router-f), router-a also to GoBGP (router-g) and router-b to router-a.
///
/// - With the veth alone: FRR holds each object once with two paths, both
///   producers sent the same NLRI. Another identifier on router-b for IS-IS:
///   FRR holds two objects.
/// - With the LAN: `GET /v1/bgp/link-state` has per domain three nodes (a
///   pseudonode), six half links, the loopbacks with their Prefix-SID, SRGB,
///   Adj-SIDs, the FAD. GoBGP holds the same number of objects and reads the
///   SR attributes.
/// - The point-to-point link cut: only its half links and prefixes go.
/// - `nos-isisd` killed: every object stays, in GoBGP too, and is confirmed
///   when it is back.
/// - The source removed on router-b: its objects go at once.
pub async fn bgp_ls(w: &mut World) -> anyhow::Result<()> {
    w.start_many(vec![(A, None, &[]), (B, None, &[])]).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    w.ensure_veth("eth1").await?;
    for (id, n, peers) in [(A, 1, &[IP_B, IP_F, IP_G][..]), (B, 2, &[IP_A, IP_F][..])] {
        let r = w.get(id)?;
        for iface in ["eth1", "eth0"] {
            let mut f = igp_flags(id, n, iface);
            f.extend(strings(&[
                "--asn",
                &ASN.to_string(),
                "--router-id",
                id.rid,
                "--remote-as",
                &ASN.to_string(),
                "--peer",
                id.peer_ip.s(),
            ]));
            r.provision_flags(&f).await?;
        }
        r.edit(|c| {
            lan_igps(c, false)?;
            link_state_only(c, peers)?;
            let bgp = &mut c.bgp_instances[0];
            bgp.peer_groups[0].link_state_receive = n == 1;
            bgp.link_state_sources = DOMAINS
                .map(|(name, protocol, igp, instance_id)| BgpLinkStateSource {
                    name: name.into(),
                    protocol,
                    igp_instance: igp.into(),
                    instance_id,
                })
                .to_vec();
            Ok(())
        })
        .await?;
    }
    let conf = format!(
        "frr defaults traditional\nhostname router-f\n!\nrouter bgp {ASN}\n \
         bgp router-id {RID_F}\n no bgp default ipv4-unicast\n \
         neighbor {IP_A} remote-as {ASN}\n neighbor {IP_B} remote-as {ASN}\n \
         neighbor {IP_A} timers connect 1\n neighbor {IP_B} timers connect 1\n \
         address-family link-state link-state\n  neighbor {IP_A} activate\n  \
         neighbor {IP_B} activate\n exit-address-family\nexit\n"
    );
    // router-g first: its start removes a router-f left at its address.
    start_gobgp_as(w, &["ls"], ASN).await?;
    frr_start(w, "router-f", NET, IP_F.s(), &["bgpd"], "", &conf).await?;
    let steps = bgp_ls_steps(w).await;
    let out = match steps {
        Ok(()) => Ok(()),
        Err(e) => Err(frr_dump_on_err(
            w,
            e,
            &["show bgp summary", "show bgp link-state link-state"],
            &[],
        )
        .await),
    };
    w.dock.container_remove("router-f").await;
    w.dock.container_remove("router-g").await;
    w.unlink_veth("eth1").await;
    out
}

#[allow(clippy::too_many_lines)]
async fn bgp_ls_steps(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    log("a point-to-point link alone: router-a holds router-b's copy of each own object");
    let same = |v: &Value| of_b(v) == own(v) && sources_settled(v);
    let v = a
        .wait_state(SHOW, 120, |v| shape(v, 2, 2) && same(v))
        .await?;
    let isis = own_of(&v, DOMAINS[0].3).fold(0, |n, _| n + 1);
    let total = own(&v).len();

    log("FRR holds each object once, with the paths of both producers");
    let frr_holds = |total: usize, single: usize| async move {
        let what = format!("FRR holds {total} objects, {single} of one producer");
        crate::poll::until(60, &what, || async {
            let paths = frr_paths(w).await.unwrap_or_default();
            let ones = paths.iter().filter(|n| **n == 1).fold(0, |n, _| n + 1);
            let twos = paths.iter().filter(|n| **n == 2).fold(0, |n, _| n + 1);
            Ok(((ones, twos) == (single, total - single)).then_some(()))
        })
        .await
    };
    frr_holds(total, 0).await?;
    log("router-b exports IS-IS under another identifier: two objects");
    for (id, objects, single) in [(201, total + isis, 2 * isis), (DOMAINS[0].3, total, 0)] {
        b.edit(|c| {
            c.bgp_instances[0].link_state_sources[0].instance_id = id;
            Ok(())
        })
        .await?;
        frr_holds(objects, single).await?;
    }
    // FRR 10.7.1 resets the session on a link NLRI without a link descriptor,
    // which RFC 9552 section 5.2.2 allows: a pseudonode's links have none.
    w.dock.container_remove("router-f").await;

    log("the LAN too: a pseudonode per domain");
    for r in [a, b] {
        r.edit(|c| lan_igps(c, true)).await?;
    }
    let v = a.wait_state(SHOW, 120, |v| complete(v) && same(v)).await?;
    check_attributes(&v)?;
    let all = own(&v);
    log(format!("{} objects", all.len()));

    log("GoBGP holds the same objects and reads the segment routing attributes");
    let held = crate::poll::until(60, "GoBGP holds every object", || async {
        let held = gobgp_nlris(w).await?;
        Ok((held.len() == all.len()).then_some(held))
    })
    .await?;
    let text = Value::Object(held).to_string();
    for want in ["nos-1", "16000"] {
        anyhow::ensure!(text.contains(want), "GoBGP does not show {want:?}: {text}");
    }

    log("the point-to-point link is cut: only its objects go");
    // By the configuration: nos-interfaced undoes a cut made by hand (#1879).
    let shut = |on: bool| {
        a.edit(move |c| {
            let eth1 = c.interfaces.iter_mut().find(|i| i.name == "eth1");
            eth1.context("no eth1")?.shutdown = on;
            Ok(())
        })
    };
    shut(true).await?;
    let of_cut = |i: &Value| i["prefix"] == "10.64.2.0/24" || i["prefix"] == "2001:db8:64:2::/64";
    let cut = a
        .wait_state(SHOW, 60, |v| {
            let own = |i: &&Value| i["peer"].is_null() && of_cut(i);
            sources_settled(v) && shape(v, 3, 4) && items(v).find(own).is_none()
        })
        .await?;
    let left = own(&cut);
    anyhow::ensure!(left.is_subset(&all), "a new object after the cut");
    for i in items(&v).filter(|i| i["peer"].is_null()) {
        if left.contains(i["nlri"].as_str().unwrap_or_default()) {
            continue;
        }
        let of_link = match i["kind"].as_str() {
            Some("link") => !pseudonode(&i["node"]) && !pseudonode(&i["remote_node"]),
            _ => of_cut(i),
        };
        anyhow::ensure!(of_link, "the cut also withdrew {i}");
    }
    crate::poll::until(30, "GoBGP follows the cut", || async {
        Ok((gobgp_nlris(w).await?.len() == left.len()).then_some(()))
    })
    .await?;
    log("the link is back, and so are its objects");
    shut(false).await?;
    a.wait_state(SHOW, 90, |v| own(v) == all).await?;
    crate::poll::until(30, "GoBGP follows the link", || async {
        Ok((gobgp_nlris(w).await?.len() == all.len()).then_some(()))
    })
    .await?;

    log("nos-isisd is killed on router-a: no object is withdrawn");
    let killed = a.events.cursor();
    w.dock.kill_process("router-a", "nos-isisd").await?;
    let source = |n: &str| [kv("source", n)];
    a.wait_pat(killed, pat("link-state-feed-lost", &source("isis")), 30)
        .await?;
    let now = a.rest_expect(Method::GET, SHOW, None, 200).await?;
    anyhow::ensure!(
        own(&serde_json::from_str(&now)?) == all,
        "objects went with the daemon"
    );
    a.wait_state(SHOW, 60, |v| own(v) == all && sources_settled(v))
        .await?;
    a.assert_no_pat(killed, pat("link-state-hold-ended", &[]))?;
    anyhow::ensure!(
        gobgp_nlris(w).await?.len() == all.len(),
        "GoBGP lost objects over the restart of nos-isisd"
    );

    log("router-b drops the source: its objects go at once");
    let removed = b.events.cursor();
    b.edit(|c| {
        c.bgp_instances[0].link_state_sources.remove(0);
        Ok(())
    })
    .await?;
    b.wait_pat(
        removed,
        pat("link-state-source-removed", &source("isis")),
        20,
    )
    .await?;
    a.wait_state(SHOW, 30, |v| {
        let isis = |i: &&Value| i["peer"] == IP_B.s() && i["instance_id"] == DOMAINS[0].3;
        items(v).find(isis).is_none() && own(v) == all
    })
    .await
    .map(drop)
}

/// Whether `node` is a LAN: `0000.0000.0001.02` (IS-IS), `<router>:<dr>` (OSPF).
fn pseudonode(node: &Value) -> bool {
    let id = node["router_id"].as_str().unwrap_or_default();
    id.contains(':') || id.len() == "0000.0000.0001.02".len()
}

/// Segment routing and the other attributes, in each domain.
fn check_attributes(v: &Value) -> anyhow::Result<()> {
    let all: Vec<&Value> = items(v).filter(|i| i["peer"].is_null()).collect();
    let want = |id: u64, kind: &str, prefix: Option<&str>, text: &str| {
        let found = all.iter().any(|i| {
            i["instance_id"] == id
                && i["kind"] == kind
                && prefix.is_none_or(|p| i["prefix"] == p)
                && has_attr(i, text)
        });
        anyhow::ensure!(
            found,
            "domain {id}: no {kind} {prefix:?} with {text:?}: {v}"
        );
        Ok(())
    };
    let (lo, lo6) = (format!("{}/32", ring_loopback(1)), "2001:db8:ff64::1/128");
    for (.., id) in DOMAINS {
        want(id, "node", None, "srgb label 16000 size 8000")?;
        want(id, "link", None, "igp-metric ")?;
        want(id, "link", None, "adj-sid label ")?;
        let lo = if id == DOMAINS[2].3 { lo6 } else { &lo };
        want(id, "prefix", Some(lo), "prefix-sid index 1 algorithm 0")?;
    }
    want(DOMAINS[0].3, "node", None, "name nos-1")?;
    want(DOMAINS[1].3, "node", None, "flex-algorithm 128 ")?;
    Ok(())
}

// --- scripted speaker ---

/// Starts `bgp_script.py` as `name` at `ip`, peering router-a over iBGP with
/// the multiprotocol families `(afi, safi)`. Each step is a list of UPDATE
/// bodies in hex; the first goes out at session up, [`next_step`] sends the next.
pub(super) async fn scripted(
    w: &World,
    (name, ip, rid, asn): (&str, Addr, &str, u32),
    families: &[(u16, u8)],
    steps: &[Vec<String>],
) -> anyhow::Result<()> {
    w.dock
        .ensure_image(
            PY_SPEAKER_IMAGE,
            &format!(
                "FROM ghcr.io/exa-networks/exabgp:{EXABGP_VERSION}\n\
                 ENTRYPOINT [\"python3\", \"-u\"]\n"
            ),
        )
        .await?;
    let caps: Vec<String> = families
        .iter()
        .map(|(afi, safi)| format!("0104{afi:04x}00{safi:02x}"))
        .collect();
    let script = include_str!("bgp_script.py")
        .replace("@IP_A@", IP_A.s())
        .replace("@ASN@", &asn.to_string())
        .replace("@RID@", rid)
        .replace("@CAPS@", &caps.concat())
        .replace("@STEPS@", &serde_json::to_string(steps)?);
    w.dock
        .start_plain(
            name,
            PY_SPEAKER_IMAGE,
            NET,
            ip.s(),
            &["/etc/bgp_script.py"],
            ("/etc", "bgp_script.py", script.as_bytes()),
        )
        .await?;
    tp_wait_log(w, name, "speaker: session up", 60)
        .await
        .map(drop)
}

/// Releases the next step of the scripted speaker `name`.
pub(super) async fn next_step(w: &World, name: &str) -> anyhow::Result<()> {
    w.dock.signal_process(name, "python3", "-USR1").await
}

/// One path attribute in hex, extended length.
pub(super) fn attr(flags: u8, kind: u8, value: &str) -> String {
    format!(
        "{:02x}{kind:02x}{:04x}{value}",
        flags | 0x10,
        value.len() / 2
    )
}

/// An UPDATE body of `attrs` alone.
pub(super) fn update(attrs: &[String]) -> String {
    let attrs = attrs.concat();
    format!("0000{:04x}{attrs}", attrs.len() / 2)
}

/// ORIGIN, an empty `AS_PATH` and `LOCAL_PREF` 100.
pub(super) fn ibgp_base() -> String {
    [
        attr(0x40, 1, "00"),
        attr(0x40, 2, ""),
        attr(0x40, 5, "00000064"),
    ]
    .concat()
}

// --- bgp-ls-reflect ---

fn tlv(kind: u16, value: &str) -> String {
    format!("{kind:04x}{:04x}{value}", value.len() / 2)
}

/// The node NLRI of IS-IS level 2 system `n`, its TLVs as `descriptor` gives.
fn node_nlri(descriptor: &str) -> String {
    tlv(1, &format!("02{:016x}{}", 7, tlv(256, descriptor)))
}

fn node(n: u8) -> String {
    node_nlri(&(tlv(512, &format!("{ASN:08x}")) + &tlv(515, &format!("0000000000{n:02x}"))))
}

/// `bgp-ls-reflect` (#2061, self-contained): router-a reflects BGP-LS between
/// two iBGP clients, both scripted (router-g sends, router-f prints what it
/// gets in hex).
///
/// - An NLRI of an unknown type and an unknown attribute TLV arrive at
///   router-f byte for byte, with the next hop unchanged, `ORIGINATOR_ID` and
///   `CLUSTER_LIST`; `GET /v1/bgp/link-state` lists the unknown one in hex.
/// - A node whose TLVs are out of order is discarded, the next NLRI of the
///   same UPDATE is kept; an object with a malformed attribute is kept
///   without it. The session stays up.
/// - Withdrawals are reflected.
pub async fn bgp_ls_reflect(w: &mut World) -> anyhow::Result<()> {
    w.start(A, None, &[]).await?;
    let a = w.a()?;
    let mut flags = A.base_flags();
    flags.extend(strings(&["--link-state"]));
    a.provision_flags(&flags).await?;
    a.edit(|c| {
        link_state_only(c, &[IP_G, IP_F])?;
        let group = &mut c.bgp_instances[0].peer_groups[0];
        group.link_state_receive = true;
        group.route_reflector_client = true;
        Ok(())
    })
    .await?;

    let nh = format!("04{}", hex4(IP_G.s())?);
    let reach = |nlris: &[String]| attr(0x80, 14, &format!("400447{nh}00{}", nlris.concat()));
    let unreach = |nlris: &[String]| attr(0x80, 15, &format!("400447{}", nlris.concat()));
    let named = tlv(1026, "6e31") + &tlv(60000, "deadbeef");
    let unknown = tlv(0x1234, "0102030405060708090a0b0c0d");
    let unknown_attr = tlv(60001, "") + &tlv(60000, "00");
    // The AS after the router id: not in ascending order.
    let bad = node_nlri(&(tlv(515, "000000000009") + &tlv(512, &format!("{ASN:08x}"))));
    let malformed = "04020009".to_string();
    let send =
        |nlris: &[String], ls: &str| update(&[ibgp_base(), reach(nlris), attr(0x80, 29, ls)]);
    let steps = [
        vec![
            send(&[node(1)], &named),
            send(std::slice::from_ref(&unknown), &unknown_attr),
            send(&[bad.clone(), node(3)], &named),
            send(&[node(4)], &malformed),
        ],
        vec![update(&[unreach(&[node(1), unknown.clone()])])],
    ];
    let ls = [(16388, 71)];
    // router-g first: its start removes a router-f left at its address.
    scripted(w, ("router-g", IP_G, RID_G, ASN), &ls, &steps).await?;
    scripted(w, ("router-f", IP_F, RID_F, ASN), &ls, &[]).await?;

    log("router-a holds the good objects, the unknown one in hex");
    let v = a
        .wait_state(SHOW, 60, |v| items(v).fold(0, |n, _| n + 1) == 4)
        .await?;
    let by = |nlri: &str| items(&v).find(|i| i["nlri"] == nlri);
    anyhow::ensure!(by(&bad).is_none(), "the bad order was kept: {v}");
    let kind = |nlri: &str| by(nlri).map(|i| i["kind"].clone());
    anyhow::ensure!(kind(&unknown) == Some("unknown".into()), "{v}");
    anyhow::ensure!(
        by(&node(1)).is_some_and(|i| has_attr(i, "name n1") && has_attr(i, "tlv-60000 deadbeef")),
        "{v}"
    );
    anyhow::ensure!(
        by(&node(4)).is_some_and(|i| i["attributes"] == serde_json::json!([])),
        "{v}"
    );

    log("router-f gets them byte for byte");
    let (mut seen, objects) = (
        String::new(),
        [
            (node(1), Some(&named)),
            (unknown.clone(), Some(&unknown_attr)),
            (node(3), Some(&named)),
            (node(4), None),
        ],
    );
    for (nlri, ls) in &objects {
        // The MP_REACH_NLRI value: family, next hop, reserved, the NLRI.
        seen = tp_wait_log(w, "router-f", nlri, 30).await?;
        let line = seen
            .lines()
            .find(|l| l.contains(nlri.as_str()))
            .unwrap_or_default();
        let whole = format!(" 14/80/400447{nh}00");
        anyhow::ensure!(
            line.contains(&whole) || line.contains(whole.trim()),
            "{line}"
        );
        anyhow::ensure!(
            line.contains(" 9/80/06060606 ") && line.contains(" 10/80/"),
            "no ORIGINATOR_ID or CLUSTER_LIST: {line}"
        );
        match ls {
            Some(ls) => anyhow::ensure!(line.contains(&format!("29/80/{ls}")), "{line}"),
            None => anyhow::ensure!(!line.contains("29/80/"), "{line}"),
        }
    }
    anyhow::ensure!(!seen.contains(&bad), "the bad NLRI was reflected");

    log("the withdrawal is reflected, the session never went down");
    next_step(w, "router-g").await?;
    a.wait_state(SHOW, 30, |v| items(v).fold(0, |n, _| n + 1) == 2)
        .await?;
    for nlri in [node(1), unknown] {
        crate::poll::until(30, "router-f gets the withdrawal", || async {
            let logs = w.dock.logs("router-f").await?;
            let hit = logs
                .lines()
                .any(|l| l.contains("15/80/400447") && l.contains(&nlri));
            Ok(hit.then_some(()))
        })
        .await?;
    }
    for name in ["router-f", "router-g"] {
        let logs = w.dock.logs(name).await?;
        anyhow::ensure!(
            !logs.contains("notification") && !logs.contains("closed"),
            "{name}'s session went down: {logs}"
        );
        w.dock.container_remove(name).await;
    }
    Ok(())
}

/// `ip` as four octets in hex.
pub(super) fn hex4(ip: &str) -> anyhow::Result<String> {
    let ip: std::net::Ipv4Addr = ip.parse()?;
    Ok(format!("{:08x}", u32::from(ip)))
}
