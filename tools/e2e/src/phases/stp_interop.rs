//! `stp-mstp-interop` (#1593): router-a's MSTP against a real peer, mstpd.
//!
//! The peer is mstpd 0.2.0 (GPL-2.0-or-later, https://github.com/mstpd/mstpd),
//! built by the harness from the pinned release tarball (`sha256sum -c`) and
//! run in `router-m`. It is 802.1Q-2005 MSTP and its README calls its MSTP
//! part "mainly untested": where it and NOS disagree, the standard text
//! decides, and a genuine mstpd bug is documented here and the assertion
//! narrowed, never silently dropped.
//!
//! Two harness facts the phase rests on (both found by spike):
//! - The kernel runs `/sbin/bridge-stp` (user-space STP) only for bridges in
//!   `init_net`; in a container netns a bridge with STP on falls back to
//!   *kernel* STP, which would run beside mstpd. So `br0` has `stp_state 0`.
//!   Then the bridge forwards BPDUs (01:80:C2:00:00:00) and consumes them in
//!   its rx handler, before mstpd's `ETH_P_802_2` packet socket sees them.
//! - Hence the **patched peer**: the image build changes that one socket to
//!   `ETH_P_ALL` (a tap: it sees the frame before the bridge) and makes
//!   `packet_rcv` ignore `PACKET_OUTGOING` (a tap also sees mstpd's own
//!   transmits). No state machine is touched. A tc `flower` drop of the BPDU
//!   address on each port's ingress (it runs after the tap, before the bridge)
//!   stops the bridge flooding one NOS port's BPDUs out of the other.
//!
//! - The kernel bridge in `router-m` never blocks a port (`stp_state 0`, so
//!   mstpd's states stay in user space), while NOS blocks per tree: the a-m-a
//!   ring is a real L2 loop. A single broadcast (MLD, ND) then storms at
//!   ~1.8 M pkt/s until the link cut, and on a small CI VM it starves both
//!   routers' REST APIs for minutes (#2051). Every `router-m` port therefore
//!   has egress flooding off: BPDUs (the only traffic the phase needs) are
//!   consumed or tapped, never flooded, so nothing can circle.
//!
//! mstpd needs `SYS_ADMIN` too: it answers `mstpctl` with `SCM_CREDENTIALS`
//! carrying the client's pid, which the kernel allows only with it.

use std::future::Future;

use anyhow::{bail, Context as _};
use nos_proto::{StpRole, StpState};
use serde_json::Value;

use super::drivers::{kernel_wait, mst_config, mst_wait, stp_summary};
use crate::consts::*;
use crate::events::{kv, pat, Pat};
use crate::router::{log, strings, Router};
use crate::world::World;

const M: &str = "router-m";
const BR: &str = "br0";
/// The `nos-stpd` milestone of a port that joined the region of its neighbor.
fn matched(port: &str) -> Pat {
    pat("mst-region-match", &kv(&[("port", port)]))
}

/// The `nos-stpd` milestone of a port at a region boundary, for the name.
fn boundary(port: &str) -> Pat {
    pat(
        "mst-boundary-port",
        &kv(&[("port", port), ("reason", "name")]),
    )
}
/// The NOS port-path cost of `eth1`: the external cost the CIST logs.
const EXT_COST: &str = "1000";

/// Builds mstpd from the pinned tarball and applies the two `packet.c` edits.
/// The runtime stage carries only the two binaries, iproute2 (`ip`, `bridge`,
/// `tc`) and the license.
pub(super) fn mstpd_dockerfile() -> String {
    format!(
        "FROM debian:trixie-slim AS build\n\
         RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl build-essential autoconf automake pkg-config && rm -rf /var/lib/apt/lists/*\n\
         RUN curl -fsSL -o /mstpd.tgz https://github.com/mstpd/mstpd/archive/refs/tags/{MSTPD_VERSION}.tar.gz \\\n \
         && echo \"{MSTPD_SHA256}  /mstpd.tgz\" | sha256sum -c - \\\n \
         && mkdir /src && tar -xzf /mstpd.tgz -C /src --strip-components=1\n\
         WORKDIR /src\n\
         RUN sed -i 's/htons(ETH_P_802_2));$/htons(ETH_P_ALL));/' packet.c \\\n \
         && sed -i 's/^    bridge_bpdu_rcv(sl.sll_ifindex, buf, cc);/    if(sl.sll_pkttype != PACKET_OUTGOING)\\n        bridge_bpdu_rcv(sl.sll_ifindex, buf, cc);/' packet.c \\\n \
         && test \"$(grep -c 'ETH_P_ALL\\|PACKET_OUTGOING' packet.c)\" = 2\n\
         RUN ./autogen.sh && ./configure && make && make install DESTDIR=/out\n\
         FROM debian:trixie-slim\n\
         RUN apt-get update && apt-get install -y --no-install-recommends iproute2 && rm -rf /var/lib/apt/lists/*\n\
         COPY --from=build /out/sbin/mstpd /out/sbin/mstpctl /usr/local/sbin/\n\
         COPY --from=build /out/usr/local/share/doc/mstpd/LICENSE /usr/share/doc/mstpd/LICENSE\n"
    )
}

/// router-m's setup, run once the harness's veths are there: builds the bridge
/// (`stp_state 0`, see the module doc) and starts mstpd, whose log (line
/// buffered: stdout is not a tty) goes to the container's `docker logs`.
const SETUP: &str = r"set -e
ip link add br0 type bridge vlan_filtering 1 stp_state 0
for p in eth1 eth2; do
  ip link set $p master br0
  bridge vlan add dev $p vid 10
  bridge vlan add dev $p vid 20
  bridge link set dev $p flood off mcast_flood off bcast_flood off
  tc qdisc add dev $p clsact
  tc filter add dev $p ingress protocol all flower dst_mac 01:80:c2:00:00:00 action drop
  ip link set $p up
done
ip link set br0 up
stdbuf -oL mstpd -d -v 3 </dev/null >/proc/1/fd/1 2>&1 &
";

/// `Dock::exec` of `mstpctl <args>` in router-m; its output.
async fn mstpctl(w: &World, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = vec!["mstpctl"];
    cmd.extend_from_slice(args);
    let (code, out) = w.dock.exec(M, &cmd).await?;
    if code != 0 || out.contains("Got return code -1") {
        bail!("mstpctl {}: exit {code}: {}", args.join(" "), out.trim());
    }
    Ok(out)
}

/// `mstpctl -f json <args>`, parsed.
async fn mstpctl_json(w: &World, args: &[&str]) -> anyhow::Result<Value> {
    let mut full = vec!["-f", "json"];
    full.extend_from_slice(args);
    // #1937: mstpd sometimes answers empty with exit 0; retry like any poll.
    let last = std::cell::RefCell::new(String::new());
    let r = crate::poll::until(10, "mstpctl json", || async {
        let r = mstpctl(w, &full).await.and_then(|out| {
            serde_json::from_str::<Value>(out.trim())
                .with_context(|| format!("mstpctl json: {out:?}"))
        });
        Ok(match r {
            Ok(v) => Some(v),
            Err(e) => {
                *last.borrow_mut() = format!("{e:#}");
                None
            }
        })
    })
    .await;
    r.map_err(|e| {
        anyhow::anyhow!(
            "mstpctl {} not answering: {e}: {}",
            full.join(" "),
            last.borrow()
        )
    })
}

/// A string field of a json object, or of the single object of a json array.
fn json_str(v: &Value, key: &str) -> Option<String> {
    let o = if v.is_array() { v.get(0)? } else { v };
    o.get(key)?.as_str().map(str::to_string)
}

/// `(role, state)` of `port` in a `showport` json array.
fn port_row(v: &Value, port: &str) -> Option<(String, String)> {
    let row = v.as_array()?.iter().find(|p| p["port"] == port)?;
    Some((row["role"].as_str()?.into(), row["state"].as_str()?.into()))
}

/// A bridge id in either notation, comparable in full: priority, the MSTID in
/// the 12-bit system id extension and MAC. mstpd prints `1.002.MAC`, NOS
/// `1002.mac` (#1676); both reduce to their hex digits.
fn norm_id(id: &str) -> String {
    id.chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_lowercase()
}

/// mstpd's `(port, role, state)` rows for `mstid` (0 = the CIST).
async fn mstpd_rows(w: &World, mstid: u16) -> anyhow::Result<Vec<(String, String, String)>> {
    let mut rows = vec![];
    if mstid == 0 {
        let v = mstpctl_json(w, &["showport", BR]).await?;
        for p in ["eth1", "eth2"] {
            let (r, s) = port_row(&v, p).with_context(|| format!("no CIST row for {p}: {v}"))?;
            rows.push((p.to_string(), r, s));
        }
    } else {
        for p in ["eth1", "eth2"] {
            let v = mstpctl_json(w, &["showtreeport", BR, p, &mstid.to_string()]).await?;
            let (r, s) = (json_str(&v, "role"), json_str(&v, "state"));
            rows.push((p.to_string(), r.unwrap_or_default(), s.unwrap_or_default()));
        }
    }
    Ok(rows)
}

fn has(rows: &[(String, String, String)], port: &str, role: &str, state: &str) -> bool {
    rows.iter()
        .any(|(p, r, s)| p == port && r == role && s == state)
}

/// Polls `f` for `secs` until it returns `Ok(true)`; `what` and
/// the last error or false-state go into the failure.
async fn until<F, Fut>(what: &str, secs: u64, mut f: F) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<(bool, String)>>,
{
    let last = std::cell::RefCell::new(String::new());
    let last_ref = &last;
    crate::poll::until(secs, what, || {
        let fut = f();
        async move {
            match fut.await {
                Ok((true, _)) => return Ok(Some(())),
                Ok((false, s)) => *last_ref.borrow_mut() = s,
                Err(e) => *last_ref.borrow_mut() = format!("{e:#}"),
            }
            Ok(None)
        }
    })
    .await
    .map_err(|e| anyhow::anyhow!("{e}: {}", last.borrow()))
}

/// Waits until mstpd's rows for `mstid` satisfy `(port, role, state)` for all
/// of `want`.
async fn mstpd_wait(
    w: &World,
    mstid: u16,
    secs: u64,
    want: &[(&str, &str, &str)],
) -> anyhow::Result<()> {
    until(&format!("mstpd tree {mstid} {want:?}"), secs, || async {
        let rows = mstpd_rows(w, mstid).await?;
        Ok((
            want.iter().all(|(p, r, s)| has(&rows, p, r, s)),
            format!("{rows:?}"),
        ))
    })
    .await
}

/// router-a's `eth1`/`eth2` provisioning: region `region:1`, CIST priority
/// 32768 (mstpd is the CIST root and MSTI 2's root), MSTI 1 priority 4096
/// (NOS roots MSTI 1), `eth1` the cheap link in the CIST and MSTI 2.
async fn nos_provision(a: &Router, region: &str, extra: &[&str]) -> anyhow::Result<()> {
    a.provision(&[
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
        "32768",
        "--stp-region",
        &format!("{region}:1"),
        "--stp-mst-instance",
        "1:4096",
        "--stp-mst-instance",
        "2:32768",
        "--stp-domain-instance",
        "mst-d1:1",
        "--stp-domain-instance",
        "mst-d2:2",
        "--stp-profile-interface",
        "eth1",
        "--stp-profile-field",
        &format!("cost={EXT_COST}"),
        "--stp-profile-mst-cost",
        "2:1000",
    ]);
    args.extend(strings(extra));
    a.provision(&args).await
}

/// Starts router-m, wires its veths to router-a and configures mstpd.
async fn setup(w: &World) -> anyhow::Result<()> {
    w.ensure_network().await?;
    w.dock
        .ensure_image(MSTPD_IMAGE, &mstpd_dockerfile())
        .await?;
    // eth1/eth2 of router-a: the a<->b veths of the earlier stp phases (or the
    // bond networks) go; deleting one end of a veth removes both.
    w.link_veths().await?;
    w.unlink_veth("eth1").await;
    w.unlink_veth("eth2").await;
    w.dock
        .start_plain_caps(
            M,
            MSTPD_IMAGE,
            NET,
            IP_M.s(),
            &["sleep", "infinity"],
            ("/etc", "mstpd-setup.sh", SETUP.as_bytes()),
            &["NET_ADMIN", "NET_RAW", "SYS_ADMIN"],
        )
        .await?;
    for iface in ["eth1", "eth2"] {
        w.ensure_veth_to("router-a", iface, M, iface).await?;
        w.set_link("router-a", iface, true).await?;
    }
    let (code, out) = w.dock.exec(M, &["sh", "/etc/mstpd-setup.sh"]).await?;
    anyhow::ensure!(code == 0, "router-m setup script exited {code}: {out}");
    until("mstpd answering mstpctl", 60, || async {
        let r = mstpctl(w, &["addbridge", BR]).await;
        Ok((r.is_ok(), format!("{r:?}")))
    })
    .await?;
    // #1937: the first json query right after addbridge raced mstpd.
    until("mstpd json answering", 30, || async {
        let r = mstpctl_json(w, &["showbridge", BR]).await;
        Ok((r.is_ok(), format!("{r:?}")))
    })
    .await?;
    for cmd in [
        &["setforcevers", BR, "mstp"][..],
        &["createtree", BR, "1"],
        &["createtree", BR, "2"],
        // FID = VID, so the VID -> MSTI table is NOS's `mst-d1:10`/`mst-d2:20`.
        &["setvid2fid", BR, "10:10", "20:20"],
        &["setfid2mstid", BR, "1:10", "2:20"],
        &["setmstconfid", BR, "1", "lab"],
        // Priorities are in units of 4096: mstpd roots the CIST and MSTI 2,
        // NOS (4096) roots MSTI 1 against mstpd's default 32768.
        &["settreeprio", BR, "0", "1"],
        &["settreeprio", BR, "2", "1"],
        // eth1 the cheap link everywhere.
        &["setportpathcost", BR, "eth1", "1000"],
        &["setportpathcost", BR, "eth2", "2000"],
        &["settreeportcost", BR, "eth1", "1", "1000"],
        &["settreeportcost", BR, "eth2", "1", "2000"],
        &["settreeportcost", BR, "eth1", "2", "1000"],
        &["settreeportcost", BR, "eth2", "2", "2000"],
    ] {
        mstpctl(w, cmd).await?;
    }
    Ok(())
}

/// Removes router-m and router-a's MSTP config, restores the a<->b veths.
async fn teardown(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    w.dock.container_remove(M).await;
    for iface in ["eth1", "eth2"] {
        a.provision(&["--link-interface", iface, "--delete-switching-profile"])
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
    w.unlink_veth("eth1").await;
    w.unlink_veth("eth2").await;
    w.link_veths().await?;
    a.established().await
}

/// #1593: MSTP against mstpd, see the module doc. Same region: the digest both
/// compute is equal and the three trees agree on roots, roles and states; two
/// regions: one CIST across the boundary, `Master` roles; a link failure moves
/// every tree to the other link on both sides.
pub async fn stp_mstp_interop(w: &mut World) -> anyhow::Result<()> {
    let w: &World = w;
    let res = async {
        setup(w).await?;
        scenarios(w).await
    }
    .await;
    // #1937: mstpd's own log decides fixture race vs product on a failure.
    let res = match res {
        Err(e) => {
            let logs = w.dock.logs(M).await.unwrap_or_default();
            let mut tail: Vec<&str> = logs.lines().rev().take(200).collect();
            tail.reverse();
            Err(e.context(format!("router-m log tail:\n{}", tail.join("\n"))))
        }
        ok => ok,
    };
    // Both paths: the earlier and later stp phases need the world back.
    let down = teardown(w).await;
    res.and(down)
}

async fn scenarios(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let cur = a.events.cursor();
    nos_provision(a, "lab", &[]).await?;

    log("same region: digest, roots, roles and states agree with mstpd");
    a.wait_pat(cur, &matched("eth1"), 60).await?;
    a.wait_pat(cur, &matched("eth2"), 60).await?;
    a.wait_pat(
        cur,
        &pat(
            "mst-configuration",
            &kv(&[("name", "lab"), ("revision", "1")]),
        ),
        30,
    )
    .await?;
    let cfg = mst_config(a).await?;
    let theirs = json_str(
        &mstpctl_json(w, &["showmstconfid", BR]).await?,
        "configuration-digest",
    )
    .context("mstpd digest")?;
    if cfg.digest.to_lowercase() != theirs.to_lowercase()
        || cfg.digest == "ac36177f50283cd4b83821d8ab26de62"
    {
        bail!("digest differs: NOS {} vs mstpd {theirs}", cfg.digest);
    }

    let (fwd, disc) = (StpState::Forwarding, StpState::Discarding);
    // CIST and MSTI 2: mstpd is the root, NOS's root port is eth1.
    let rooted_at_peer = |i: &nos_proto::StpInstance| {
        i.root_port.as_deref() == Some("eth1")
            && i.ports.iter().any(|p| {
                p.name == "eth1" && p.role == StpRole::Root && p.state == fwd && !p.boundary
            })
            && i.ports.iter().any(|p| {
                p.name == "eth2" && p.role == StpRole::Alternate && p.state == disc && !p.boundary
            })
    };
    let n0 = mst_wait(a, 0, 90, rooted_at_peer).await?;
    let n2 = mst_wait(a, 2, 90, rooted_at_peer).await?;
    let n1 = mst_wait(a, 1, 90, |i| {
        i.root_port.is_none()
            && i.ports.len() == 2
            && i.ports
                .iter()
                .all(|p| p.role == StpRole::Designated && p.state == fwd)
    })
    .await?;
    let m0 = mstpctl_json(w, &["showbridge", BR]).await?;
    let m1 = mstpctl_json(w, &["showtree", BR, "1"]).await?;
    let m2 = mstpctl_json(w, &["showtree", BR, "2"]).await?;
    let mbid = json_str(&m0, "bridge-id").context("mstpd bridge id")?;
    if norm_id(&n0.root_id) != norm_id(&mbid)
        || norm_id(&n2.root_id) != norm_id(&json_str(&m2, "bridge-id").unwrap_or_default())
        || norm_id(&json_str(&m1, "regional-root").unwrap_or_default()) != norm_id(&n1.bridge_id)
    {
        bail!("roots differ: NOS {n0:?} {n1:?} {n2:?} vs mstpd {m0} {m1} {m2}");
    }
    mstpd_wait(
        w,
        0,
        30,
        &[
            ("eth1", "Designated", "forwarding"),
            ("eth2", "Designated", "forwarding"),
        ],
    )
    .await?;
    mstpd_wait(
        w,
        1,
        30,
        &[
            ("eth1", "Root", "forwarding"),
            ("eth2", "Alternate", "discarding"),
        ],
    )
    .await?;
    mstpd_wait(
        w,
        2,
        30,
        &[
            ("eth1", "Designated", "forwarding"),
            ("eth2", "Designated", "forwarding"),
        ],
    )
    .await?;
    // The internal costs the peers agree on (#1551): NOS's MSTI 2 eth1 (1000)
    // is mstpd's root path cost to tree 2's root only in the other direction,
    // so compare what NOS reports for the link with what was configured.
    if !n2.ports.iter().any(|p| p.name == "eth1" && p.cost == 1000) {
        bail!("NOS MSTI 2 eth1 should cost 1000: {n2:?}");
    }
    // The kernel follows: MSTI 2 blocks eth2 (VLAN 20) only.
    kernel_wait(a, "eth2.20", true, 30).await?;
    kernel_wait(a, "eth1.20", false, 30).await?;
    kernel_wait(a, "eth1.10", false, 30).await?;
    kernel_wait(a, "eth2.10", false, 30).await?;

    // Two regions: mstpd's name changes, so NOS sees a boundary and one CIST.
    log("region lab2 on mstpd: two regions, one CIST");
    let sum = stp_summary(a).await?;
    let (aid, root) = (sum.bridge_id.clone(), sum.root_id.clone());
    if norm_id(&root) != norm_id(&mbid) {
        bail!("NOS CIST root {root} is not mstpd's {mbid}");
    }
    let split = a.events.cursor();
    mstpctl(w, &["setmstconfid", BR, "1", "lab2"]).await?;
    a.wait_pat(split, &boundary("eth1"), 40).await?;
    a.wait_pat(split, &boundary("eth2"), 40).await?;
    a.wait_pat(
        split,
        &pat(
            "cist-regional-root-changed",
            &kv(&[
                ("root", &root),
                ("regional-root", &aid),
                ("external-cost", EXT_COST),
                ("internal-cost", "0"),
            ]),
        ),
        40,
    )
    .await?;
    for id in ["1", "2"] {
        a.wait_pat(
            split,
            &pat(
                "msti-port-role-changed",
                &kv(&[("port", "eth1"), ("msti", id), ("role", "Master")]),
            ),
            40,
        )
        .await?;
    }
    for id in [1, 2] {
        mst_wait(a, id, 40, |i| {
            i.ports.len() == 2
                && i.ports.iter().all(|p| p.boundary)
                && i.ports
                    .iter()
                    .any(|p| p.name == "eth1" && p.role == StpRole::Master && p.state == fwd)
        })
        .await?;
    }
    // mstpd is the root of the CIST and its own region's regional root, with
    // internal cost 0; its designated root is the one NOS reports.
    let m0 = mstpctl_json(w, &["showbridge", BR]).await?;
    if json_str(&m0, "regional-root") != json_str(&m0, "bridge-id")
        || json_str(&m0, "internal-path-cost").as_deref() != Some("0")
        || norm_id(&json_str(&m0, "designated-root").unwrap_or_default()) != norm_id(&root)
    {
        bail!("mstpd must be the CIST root and regional root alone: {m0}");
    }
    // The kernel follows the CIST on every VLAN: eth1 forwards, eth2 blocks.
    for link in ["eth1.10", "eth1.20"] {
        kernel_wait(a, link, false, 40).await?;
    }
    for link in ["eth2.10", "eth2.20"] {
        kernel_wait(a, link, true, 40).await?;
    }

    // Back to one region: the match returns and no boundary line follows.
    log("region lab again: the region is back");
    let rejoin = a.events.cursor();
    mstpctl(w, &["setmstconfid", BR, "1", "lab"]).await?;
    a.wait_pat(rejoin, &matched("eth1"), 40).await?;
    a.wait_pat(rejoin, &matched("eth2"), 40).await?;
    mst_wait(a, 2, 60, rooted_at_peer).await?;
    mst_wait(a, 1, 60, |i| {
        i.root_port.is_none() && i.ports.iter().all(|p| !p.boundary)
    })
    .await?;
    // timer: stp hello time 2s (each BPDU could set the boundary again): the daemon's
    // `bpdu-rx` summary is one per port per 10 s, so 4 of them (2 ports) span 10 s or more.
    let back = a.events.cursor();
    a.quiet_over_marker("bpdu-rx", back, 4, 60, |e| {
        crate::events::milestone_matches(e, "mst-boundary-port", &[])
    })
    .await?;

    // Failover: cut the link carrying the root port; both sides take eth2.
    log("link eth1 down: every tree moves to eth2");
    // router-m's end: nos-interfaced keeps router-a's own eth1 admin-up.
    w.dock
        .exec(M, &["ip", "link", "set", "eth1", "down"])
        .await?;
    mst_wait(a, 0, 60, |i| {
        i.root_port.as_deref() == Some("eth2")
            && i.ports
                .iter()
                .any(|p| p.name == "eth2" && p.role == StpRole::Root && p.state == fwd)
    })
    .await?;
    mstpd_wait(w, 1, 60, &[("eth2", "Root", "forwarding")]).await?;
    log("link eth1 up: back to eth1");
    w.dock.exec(M, &["ip", "link", "set", "eth1", "up"]).await?;
    mst_wait(a, 0, 90, rooted_at_peer).await?;
    mstpd_wait(
        w,
        1,
        60,
        &[
            ("eth1", "Root", "forwarding"),
            ("eth2", "Alternate", "discarding"),
        ],
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dockerfile_pins_the_tarball_and_patches_the_socket() {
        let d = mstpd_dockerfile();
        assert!(d.contains(&format!("refs/tags/{MSTPD_VERSION}.tar.gz")));
        assert!(d.contains(&format!("{MSTPD_SHA256}  /mstpd.tgz")));
        assert!(d.contains("sha256sum -c"));
        assert!(d.contains("ETH_P_ALL") && d.contains("PACKET_OUTGOING"));
        assert!(MSTPD_IMAGE.ends_with(MSTPD_VERSION));
    }

    #[test]
    fn mstpctl_json_rows() {
        let ports = serde_json::json!([
            {"port":"eth1","role":"Root","state":"forwarding"},
            {"port":"eth2","role":"Alternate","state":"discarding"}
        ]);
        assert_eq!(
            port_row(&ports, "eth2"),
            Some(("Alternate".into(), "discarding".into()))
        );
        assert_eq!(port_row(&ports, "eth3"), None);
        let tree = serde_json::json!({"role":"Master","state":"forwarding"});
        assert_eq!(json_str(&tree, "role").as_deref(), Some("Master"));
        let bridge = serde_json::json!([{"bridge-id":"8.000.BE:12:23:A9:9E:B5"}]);
        assert_eq!(
            json_str(&bridge, "bridge-id").unwrap(),
            "8.000.BE:12:23:A9:9E:B5"
        );
    }

    #[test]
    fn bridge_ids_compare_across_notations() {
        assert_eq!(norm_id("8.000.BE:12:23:A9:9E:B5"), "8000be1223a99eb5");
        assert_eq!(norm_id("8000.be:12:23:a9:9e:b5"), "8000be1223a99eb5");
        assert_eq!(
            norm_id("1.002.BE:12:23:A9:9E:B5"),
            norm_id("1002.be:12:23:a9:9e:b5")
        );
        assert_ne!(
            norm_id("1.002.BE:12:23:A9:9E:B5"),
            norm_id("1001.be:12:23:a9:9e:b5")
        );
    }
}
