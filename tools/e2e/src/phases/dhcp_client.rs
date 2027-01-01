//! `dhcp-client` (#2068): `nos-dhcpcd` on router-a against `nos-ztp-stub lease`
//! on router-b, over the veth `eth1`, in `rt1` (a VRF). The untagged link has
//! the v4 life: lease, renewal, a silent server, a NAK, a killed client, a
//! killed `nos-interfaced`, release. Tag 20 has both families, with the
//! default route of the v6 side from `nos-radvd` on router-b.

use anyhow::Context as _;
use nos_proto::schema::DhcpClientProfile;
use nos_proto::{EventKind, Interface, Subinterface, TelemetryEvent};
use serde_json::Value;

use super::ping::{eth1, strings};
use crate::consts::*;
use crate::events::{gap, kv, milestone_matches, Band, Cursor, RouteQ};
use crate::router::{log, Router, B};
use crate::world::World;

/// router-b on the untagged link, and the router of the lease.
const SERVER: &str = "10.77.4.1";
const LINK: &str = "10.77.4.0/24";
/// Only in option 121, by way of `SERVER`.
const CLASSLESS: &str = "10.78.0.0/16";
const TAG: u16 = 20;
const TAG_SERVER: &str = "10.77.5.1";
const TAG_OFFER: &str = "10.77.5.50";
const TAG_OFFER6: &str = "fd00:77:5::50";
/// Behind router-b: only the default route of the RA leads there.
const FAR6: &str = "fd00:77:9::1";
/// A second prefix of the tagged link, for a static default.
const STATIC6: &str = "fd00:77:6::1";

/// The stub on router-b's `dev`; the one before is stopped.
async fn stub(w: &World, dev: &str, args: &str) -> anyhow::Result<()> {
    let start =
        format!("nos-ztp-stub lease --iface {dev} {args} </dev/null >/tmp/lease.log 2>&1 &");
    // The device of a fresh subinterface or its address can be a moment late:
    // the stub then ends, and starts again at the next look.
    let started = std::cell::Cell::new(false);
    crate::poll::until(60, &format!("the lease server is up on {dev}"), || async {
        if started.get() && lease_log(w).await?.contains("lease up") {
            return Ok(Some(()));
        }
        silence(w).await?;
        w.dock.exec_root("router-b", &["sh", "-c", &start]).await?;
        started.set(true);
        Ok(None)
    })
    .await
}

async fn lease_log(w: &World) -> anyhow::Result<String> {
    let cat = ["cat", "/tmp/lease.log"];
    Ok(w.dock.exec_root("router-b", &cat).await?.1)
}

async fn silence(w: &World) -> anyhow::Result<()> {
    w.dock.kill_process("router-b", "nos-ztp-stub").await
}

/// Waits until the stub of now has logged `want`.
async fn stub_saw(w: &World, want: &str) -> anyhow::Result<()> {
    crate::poll::until(20, &format!("the lease server saw '{want}'"), || async {
        Ok(lease_log(w).await?.contains(want).then_some(()))
    })
    .await
}

/// `ip <args>` in router-a's namespace.
async fn kernel(w: &World, args: &str) -> anyhow::Result<String> {
    let args: Vec<&str> = args.split(' ').collect();
    w.dock
        .ip(NETNS_HELPER_IMAGE, Some("router-a"), false, &args)
        .await
}

async fn kernel_until(
    w: &World,
    args: &str,
    what: &str,
    ok: impl Fn(&str) -> bool,
) -> anyhow::Result<String> {
    let last = std::cell::RefCell::new(String::new());
    let got = crate::poll::until(20, what, || async {
        *last.borrow_mut() = kernel(w, args).await?;
        Ok(ok(&last.borrow()).then_some(()))
    })
    .await;
    got.with_context(|| format!("`ip {args}`: {}", last.borrow()))?;
    Ok(last.into_inner())
}

/// The row of one client.
fn row<'a>(j: &'a Value, link: &str, family: &str) -> Option<&'a Value> {
    let mut all = j["clients"].as_array()?.iter();
    all.find(|c| c["interface"] == link && c["family"] == family)
}

async fn client(
    a: &Router,
    link: &str,
    family: &str,
    ok: impl Fn(&Value) -> bool,
) -> anyhow::Result<Value> {
    let j = a
        .wait_state("/v1/dhcp-client", 70, |j| {
            row(j, link, family).is_some_and(&ok)
        })
        .await?;
    Ok(row(&j, link, family).cloned().unwrap_or_default())
}

fn ms<'a>(name: &'a str, want: &'a [(&'a str, &'a str)]) -> impl Fn(&TelemetryEvent) -> bool + 'a {
    move |e| milestone_matches(e, name, &kv(want))
}

fn ready(daemon: &str) -> impl Fn(&TelemetryEvent) -> bool + '_ {
    move |e| e.source.starts_with(daemon) && matches!(e.kind, EventKind::DaemonReady)
}

/// Whether `/v1/interfaces/eth1` has `address` as a lease of `tag`.
async fn leased(a: &Router, tag: u16, address: &str) -> anyhow::Result<()> {
    a.wait_state("/v1/interfaces/eth1", 70, |j| {
        let subs = j["subinterfaces"].as_array().into_iter().flatten();
        let mut subs = subs.filter(|s| s["tag"] == tag);
        subs.any(|s| {
            let has = |f: &str| {
                let list = s[f].as_array().into_iter().flatten();
                list.clone().any(|x| x["address"] == address)
            };
            has("addresses") && has("dhcp_leases")
        })
    })
    .await
    .map(drop)
}

/// The DHCP candidate of `prefix` in `rt1` has the default distance.
async fn dhcp_route(a: &Router, prefix: &str) -> anyhow::Result<()> {
    let page = a.wait_rt1_candidate(prefix, "Dhcp", 70).await?;
    let text = page.to_string();
    anyhow::ensure!(
        text.contains("\"preference\":254"),
        "{prefix} has not distance 254: {text}"
    );
    Ok(())
}

async fn no_dhcp_route(a: &Router, prefix: &str) -> anyhow::Result<()> {
    a.wait_state("/v1/routes/rt1", 70, |j| {
        j["items"].is_array() && !crate::router::has_candidate(j, prefix, "Dhcp")
    })
    .await
    .map(drop)
}

/// Puts a client on `eth1` with `tag`, or takes it off.
async fn attach(a: &Router, tag: u16, profile: Option<DhcpClientProfile>) -> anyhow::Result<()> {
    a.edit(|c| {
        if !c.interfaces.iter().any(|i| i.name == "eth1") {
            c.interfaces.push(Interface {
                name: "eth1".into(),
                ..Interface::default()
            });
        }
        let i = c.interfaces.iter_mut().find(|i| i.name == "eth1");
        let subs = &mut i.context("eth1")?.subinterfaces;
        if !subs.iter().any(|s| s.tag == tag) {
            subs.push(Subinterface {
                tag,
                ..Subinterface::default()
            });
        }
        let s = subs.iter_mut().find(|s| s.tag == tag).context("the tag")?;
        s.routing_table = Some("rt1".into());
        s.dhcp_client = profile.as_ref().map(|p| p.name.clone());
        s.l3.accept_ra = tag == TAG;
        if profile.is_none() {
            s.addresses.clear();
        }
        if let Some(p) = profile {
            c.dhcp_client_profiles.retain(|o| o.name != p.name);
            c.dhcp_client_profiles.push(p);
        }
        Ok(())
    })
    .await
    .map(drop)
}

pub async fn dhcp_client(w: &mut World) -> anyhow::Result<()> {
    w.link_veths().await?;
    w.b()?
        .provision_flags(&eth1(B, &format!("{SERVER}/24")))
        .await?;
    let start = bound_and_renewed(w).await?;
    silent_server(w, start).await?;
    refused(w).await?;
    restarts(w).await?;
    removal(w).await?;
    becomes_static(w).await?;
    tagged_both_families(w).await?;
    silence(w).await?;
    w.unlink_veths().await;
    Ok(())
}

/// Lease, routes, a static on top, renewal at T1. Returns where the
/// events of this client start.
async fn bound_and_renewed(w: &World) -> anyhow::Result<Cursor> {
    let a = w.a()?;
    log("a lease of 24 s: address, connected prefix, default route of distance 254");
    stub(
        w,
        "eth1",
        &format!("--ip {SERVER} --offer 10.77.4.50 --router {SERVER} --lease 24 --t1 6 --t2 12"),
    )
    .await?;
    let cur = a.events.cursor();
    let v4 = DhcpClientProfile {
        name: "wan".into(),
        ipv4: true,
        ..DhcpClientProfile::default()
    };
    attach(a, 0, Some(v4)).await?;
    let of_link: [(&str, &str); 2] = [("interface", "eth1"), ("address", "10.77.4.50/24")];
    let bound = a
        .events
        .next(cur, "the lease", 60, ms("dhcp-client-bound", &of_link))
        .await?;
    leased(a, 0, "10.77.4.50/24").await?;
    a.wait_connected(LINK).await?;
    dhcp_route(a, "0.0.0.0/0").await?;
    let addr = kernel_until(w, "-4 addr show dev eth1", "the leased address", |o| {
        o.contains("10.77.4.50/24")
    })
    .await?;
    anyhow::ensure!(
        !addr.contains("valid_lft forever"),
        "the leased address has no lifetime: {addr}"
    );
    let default = format!("-4 route show vrf {RLFA_VRF} default");
    kernel_until(w, &default, "the default route of the lease", |o| {
        o.contains(SERVER)
    })
    .await?;

    log("the renewal comes at T1, by unicast, and moves nothing");
    let renewed = a
        .events
        .next(cur, "a renewal", 30, ms("dhcp-client-renewed", &of_link))
        .await?;
    // timer: T1 of the lease (option 58, 6 s)
    gap(&bound, &renewed).within(std::time::Duration::from_secs(6), Band::NONE)?;
    stub_saw(
        w,
        "v4 unicast request ciaddr=10.77.4.50 requested=10.77.4.50 answer=ack",
    )
    .await?;
    let r = client(a, "eth1", "v4", |r| r["renewals"].as_u64() >= Some(1)).await?;
    anyhow::ensure!(r["binds"] == 1 && r["naks"] == 0, "{r}");

    log("a static default (distance 1) wins over the lease, then leaves");
    let st = strings(&["--static-route", "0.0.0.0/0", "--static-gateway", IP_B.s()]);
    a.provision(&st).await?;
    a.wait_rt1_candidate("0.0.0.0/0", "Static", 70).await?;
    dhcp_route(a, "0.0.0.0/0").await?;
    kernel_until(w, &default, "the static default route", |o| {
        o.contains(IP_B.s()) && !o.contains(SERVER)
    })
    .await?;
    a.provision(&["--remove-static-route", "0.0.0.0/0"]).await?;
    kernel_until(w, &default, "the default of the lease again", |o| {
        o.contains(SERVER) && !o.contains(IP_B.s())
    })
    .await?;
    Ok(cur)
}

/// No answer: T2, then the end of the lease.
async fn silent_server(w: &World, start: Cursor) -> anyhow::Result<()> {
    let a = w.a()?;
    log("a silent server: rebinding at T2, then the address and the route go");
    silence(w).await?;
    client(a, "eth1", "v4", |r| r["state"] == "rebinding").await?;
    let lost = a
        .events
        .next(
            start,
            "the end of the lease",
            40,
            ms(
                "dhcp-client-lost",
                &[("interface", "eth1"), ("reason", "expired")],
            ),
        )
        .await?;
    let all = a.events.since(start);
    let last = all
        .iter()
        .rfind(|e| ms("dhcp-client-renewed", &[("interface", "eth1")])(&e.ev))
        .context("no renewal")?;
    // timer: option 51, 24 s after the last ACK
    gap(last, &lost).within(std::time::Duration::from_secs(24), Band::NONE)?;
    no_dhcp_route(a, "0.0.0.0/0").await?;
    kernel_until(w, "-4 addr show dev eth1", "no leased address", |o| {
        !o.contains("10.77.4.")
    })
    .await?;
    let all = format!("-4 route show vrf {RLFA_VRF}");
    kernel_until(w, &all, "no route of the lease", |o| !o.contains(SERVER)).await?;
    Ok(())
}

/// A server that no longer knows the address; option 121 after that.
async fn refused(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("a server that refuses the address: NAK, then another lease, with option 121");
    let cur = a.events.cursor();
    stub(
        w,
        "eth1",
        &format!("--ip {SERVER} --offer 10.77.4.51 --lease 24 --t1 6 --t2 12"),
    )
    .await?;
    a.events
        .next(
            cur,
            "a lease of .51",
            90,
            ms("dhcp-client-bound", &[("address", "10.77.4.51/24")]),
        )
        .await?;
    stub(
        w,
        "eth1",
        &format!(
            "--ip {SERVER} --offer 10.77.4.52 --router 10.77.4.9 \
             --classless 0.0.0.0/0,{SERVER} --classless {CLASSLESS},{SERVER}"
        ),
    )
    .await?;
    a.events
        .next(
            cur,
            "a lease of .52",
            90,
            ms("dhcp-client-bound", &[("address", "10.77.4.52/24")]),
        )
        .await?;
    stub_saw(
        w,
        "request ciaddr=10.77.4.51 requested=10.77.4.51 answer=nak",
    )
    .await?;
    client(a, "eth1", "v4", |r| {
        r["naks"] == 1 && r["address"] == "10.77.4.52/24"
    })
    .await?;
    leased(a, 0, "10.77.4.52/24").await?;
    dhcp_route(a, "0.0.0.0/0").await?;
    dhcp_route(a, CLASSLESS).await?;
    let all = format!("-4 route show vrf {RLFA_VRF}");
    // Option 3 is ignored when option 121 is there (RFC 3442).
    kernel_until(w, &all, "the routes of option 121", |o| {
        o.contains(&format!("{CLASSLESS} via {SERVER}"))
            && o.contains(&format!("default via {SERVER}"))
            && !o.contains("10.77.4.9 ")
    })
    .await?;
    kernel_until(w, "-4 addr show dev eth1", "only the new address", |o| {
        o.contains("10.77.4.52/24") && !o.contains("10.77.4.51")
    })
    .await?;
    Ok(())
}

/// SIGKILL of the client, then of `nos-interfaced`.
async fn restarts(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("SIGKILL of nos-dhcpcd: the address stays, the server confirms it");
    let cur = a.events.cursor();
    w.dock.kill_process("router-a", "nos-dhcpcd").await?;
    let up = a
        .events
        .after_next(cur, "nos-dhcpcd is back", 60, ready("nos-dhcpcd"))
        .await?;
    a.events
        .next(
            up,
            "the lease confirmed",
            60,
            ms("dhcp-client-renewed", &[("address", "10.77.4.52/24")]),
        )
        .await?;
    stub_saw(
        w,
        "v4 broadcast request ciaddr=0.0.0.0 requested=10.77.4.52 answer=ack",
    )
    .await?;
    let r = client(a, "eth1", "v4", |r| r["state"] == "bound").await?;
    anyhow::ensure!(r["binds"] == 0, "a new lease, not a confirmed one: {r}");
    // Each daemon says when it applied a commit: what it did before is known then.
    a.add_marker_static(1).await?;
    let removed = ms(
        "removed-interface-address",
        &[("interface", "eth1"), ("address", "10.77.4.52/24")],
    );
    let applied = |d: &'static str| {
        move |e: &TelemetryEvent| {
            e.source.starts_with(d) && milestone_matches(e, "config-applied", &[])
        }
    };
    a.events
        .none_before(
            cur,
            "nos-interfaced applied a commit",
            70,
            removed,
            applied("nos-interfaced"),
        )
        .await?;
    a.events
        .next(cur, "nos-ribd applied a commit", 70, applied("nos-ribd"))
        .await?;
    let gone = a.events.count_q(cur, &RouteQ::new("0.0.0.0/0", false));
    anyhow::ensure!(gone == 0, "the default route left {gone} time(s)");

    log("SIGKILL of nos-interfaced: the leased address is there again");
    let cur = a.events.cursor();
    w.dock.kill_process("router-a", "nos-interfaced").await?;
    a.events
        .next(cur, "nos-interfaced is back", 60, ready("nos-interfaced"))
        .await?;
    leased(a, 0, "10.77.4.52/24").await?;
    kernel_until(w, "-4 addr show dev eth1", "the leased address", |o| {
        o.contains("10.77.4.52/24")
    })
    .await?;
    dhcp_route(a, "0.0.0.0/0").await
}

async fn removal(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("removal of the client: RELEASE, and nothing stays");
    attach(a, 0, None).await?;
    stub_saw(w, "v4 unicast release ciaddr=10.77.4.52").await?;
    a.wait_state("/v1/dhcp-client", 70, |j| {
        j["clients"].as_array().is_some_and(Vec::is_empty)
    })
    .await?;
    for p in ["0.0.0.0/0", CLASSLESS] {
        no_dhcp_route(a, p).await?;
    }
    kernel_until(w, "-4 addr show dev eth1", "no leased address", |o| {
        !o.contains("10.77.4.")
    })
    .await?;
    let all = format!("-4 route show vrf {RLFA_VRF}");
    kernel_until(w, &all, "no route of the lease", |o| !o.contains(SERVER)).await?;
    Ok(())
}

/// The leased address is configured as a static one, the client stays.
async fn becomes_static(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("a leased address that becomes static has no end in the kernel, the client declines it");
    let cur = a.events.cursor();
    let wan = DhcpClientProfile {
        name: "wan".into(),
        ipv4: true,
        ..DhcpClientProfile::default()
    };
    attach(a, 0, Some(wan)).await?;
    let want = [("interface", "eth1"), ("address", "10.77.4.52/24")];
    a.events
        .next(cur, "the lease", 60, ms("dhcp-client-bound", &want))
        .await?;
    let show = "-4 addr show dev eth1";
    kernel_until(w, show, "the address with an end", |o| {
        o.contains("10.77.4.52/24") && !o.contains("valid_lft forever")
    })
    .await?;
    // A client that reads the commit first takes the lease back: the address
    // is then new, and proves nothing. So it reads the commit last.
    w.dock
        .signal_process("router-a", "nos-dhcpcd", "-STOP")
        .await?;
    a.edit(|c| {
        let i = c.interfaces.iter_mut().find(|i| i.name == "eth1");
        let subs = &mut i.context("eth1")?.subinterfaces;
        let s = subs.iter_mut().find(|s| s.tag == 0).context("the tag")?;
        s.addresses.push(nos_proto::InterfaceAddress {
            address: "10.77.4.52/24".parse()?,
            label: None,
        });
        Ok(())
    })
    .await?;
    kernel_until(w, show, "the address without an end", |o| {
        o.contains("10.77.4.52/24") && o.contains("valid_lft forever")
    })
    .await?;
    w.dock
        .signal_process("router-a", "nos-dhcpcd", "-CONT")
        .await?;
    stub_saw(
        w,
        "v4 broadcast decline ciaddr=0.0.0.0 requested=10.77.4.52",
    )
    .await?;
    attach(a, 0, None).await?;
    kernel_until(w, show, "no address", |o| !o.contains("10.77.4."))
        .await
        .map(drop)
}

#[allow(clippy::many_single_char_names, reason = "a and b are the routers")]
async fn tagged_both_families(w: &World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    log("both families on a tagged link, the v6 default route is the one of the RA");
    b.edit(|c| {
        let i = c.interfaces.iter_mut().find(|i| i.name == "eth1");
        let at = |net: &str| -> anyhow::Result<_> {
            Ok(nos_proto::InterfaceAddress {
                address: net.parse()?,
                label: None,
            })
        };
        let subs = &mut i.context("eth1")?.subinterfaces;
        subs.retain(|s| s.tag != TAG);
        subs.push(Subinterface {
            tag: TAG,
            routing_table: Some("rt1".into()),
            addresses: vec![
                at(&format!("{TAG_SERVER}/24"))?,
                at("fd00:77:5::1/64")?,
                at(&format!("{STATIC6}/64"))?,
            ],
            ra_profile: Some("wan".into()),
            ..Subinterface::default()
        });
        c.ra_profiles.retain(|p| p.name != "wan");
        c.ra_profiles.push(nos_proto::schema::RaProfile {
            name: "wan".into(),
            managed: true,
            ..Default::default()
        });
        Ok(())
    })
    .await?;
    b.provision(&["--loopback-address", &format!("{FAR6}/128")])
        .await?;
    let dev = format!("eth1.{TAG}");
    stub(
        w,
        &dev,
        &format!("--ip {TAG_SERVER} --offer {TAG_OFFER} --router {TAG_SERVER} --offer6 {TAG_OFFER6} --t1 15 --t2 400"),
    )
    .await?;
    let cur = a.events.cursor();
    let both = DhcpClientProfile {
        name: "dual".into(),
        ipv4: true,
        ipv6: true,
        ..DhcpClientProfile::default()
    };
    attach(a, TAG, Some(both)).await?;
    for address in [format!("{TAG_OFFER}/24"), format!("{TAG_OFFER6}/128")] {
        let want = [("interface", dev.as_str()), ("address", address.as_str())];
        a.events
            .next(cur, &address, 90, ms("dhcp-client-bound", &want))
            .await?;
        leased(a, TAG, &address).await?;
        kernel_until(w, &format!("addr show dev {dev}"), "the lease", |o| {
            o.contains(&address)
        })
        .await?;
    }
    dhcp_route(a, "0.0.0.0/0").await?;
    let v4 = format!("-4 route show vrf {RLFA_VRF} default");
    kernel_until(w, &v4, "the v4 default in the VRF", |o| {
        o.contains(TAG_SERVER)
    })
    .await?;
    let v6 = format!("-6 route show vrf {RLFA_VRF} default");
    kernel_until(w, &v6, "the RA default route", |o| {
        o.contains("proto ra") && o.contains("via fe80:")
    })
    .await?;

    log("traffic to an address behind router-b follows the RA");
    let ping = format!(
        r#"{{"host":"{FAR6}","routing_table":"rt1","count":3,"interval_ms":200,"timeout_ms":1000}}"#
    );
    crate::poll::until(30, &format!("ping {FAR6}"), || async {
        let (s, body) = a
            .rest(reqwest::Method::POST, "/v1/ping", Some(&ping))
            .await?;
        Ok((s == 200 && body.contains("\"loss_permille\":0")).then_some(()))
    })
    .await?;

    log("the v6 renewal comes at T1");
    let want = [
        ("interface", dev.as_str()),
        ("address", &format!("{TAG_OFFER6}/128")),
    ];
    a.events
        .next(cur, "a v6 renewal", 40, ms("dhcp-client-renewed", &want))
        .await?;
    stub_saw(w, "lease v6 renew").await?;

    log("an ipv6 profile without accept-ra is refused at commit");
    let refused = a
        .edit(|c| {
            let i = c.interfaces.iter_mut().find(|i| i.name == "eth1");
            let subs = &mut i.context("eth1")?.subinterfaces;
            let s = subs.iter_mut().find(|s| s.tag == TAG).context("the tag")?;
            s.l3.accept_ra = false;
            Ok(())
        })
        .await;
    let why = refused.err().map_or_default(|e| format!("{e:#}"));
    anyhow::ensure!(why.contains("accept-ra"), "the commit went through: {why}");

    log("a NOS static ::/0 wins over the RA route (same kernel metric)");
    a.edit(|c| {
        let i = c.interfaces.iter_mut().find(|i| i.name == "eth1");
        let subs = &mut i.context("eth1")?.subinterfaces;
        let s = subs.iter_mut().find(|s| s.tag == TAG).context("the tag")?;
        s.addresses.push(nos_proto::InterfaceAddress {
            address: "fd00:77:6::2/64".parse()?,
            label: None,
        });
        Ok(())
    })
    .await?;
    a.wait_connected("fd00:77:6::/64").await?;
    a.provision(&["--static-route", "::/0", "--static-gateway", STATIC6])
        .await?;
    // It replaces the RA route; the next RA adds that again, after it.
    let get = format!("-6 route get {FAR6} vrf {RLFA_VRF}");
    kernel_until(w, &get, "the static default is used", |o| {
        o.contains(&format!("via {STATIC6}"))
    })
    .await?;
    a.provision(&["--remove-static-route", "::/0"]).await?;

    log("removal: both leases are given back");
    attach(a, TAG, None).await?;
    stub_saw(w, &format!("v4 unicast release ciaddr={TAG_OFFER}")).await?;
    stub_saw(w, "lease v6 release").await?;
    kernel_until(w, &format!("addr show dev {dev}"), "no lease", |o| {
        !o.contains(TAG_OFFER) && !o.contains(TAG_OFFER6)
    })
    .await?;
    Ok(())
}
