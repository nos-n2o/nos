//! `dhcp-relay` (#1743): `nos-relayd` on router-a relays a DHCP client on
//! the veth `eth1` (router-b, `nos-ztp-stub client`) to `nos-ztp-stub` as the
//! server on the lab network. The relay's source interface is `eth0` (an
//! address the server can answer, the anycast case): the reply carries the
//! relay's `giaddr`, so only the circuit id of option 82 finds the link.
//! DHCPv6 and a second VRF are not run here (the lab network has no IPv6).

use anyhow::bail;
use base64::Engine as _;
use reqwest::Method;
use serde_json::Value;

use super::ping::{eth1, strings};
use crate::consts::*;
use crate::router::{log, A, B};
use crate::world::World;

const CLIENT_NET_A: &str = "10.77.3.1/24";
const CLIENT_NET_B: &str = "10.77.3.2/24";
const LEASE: &str = "10.77.3.50";
const MAC: &str = "0242ac170099";

async fn start_stub(w: &World, no_echo: bool) -> anyhow::Result<()> {
    w.ensure_network().await?;
    w.dock.container_remove(ZTP_STUB).await;
    let cfg = base64::engine::general_purpose::STANDARD.encode("hostname: x\n");
    let mut argv = vec![
        "nos-ztp-stub",
        "--ip",
        IP_ZTP_STUB.s(),
        "--offer",
        LEASE,
        "--config-b64",
        &cfg,
    ];
    if no_echo {
        argv.push("--no-echo");
    }
    w.dock
        .start_nos_tool(ZTP_STUB, NET, IP_ZTP_STUB.s(), &argv, &[])
        .await?;
    crate::poll::until(20, &format!("{ZTP_STUB} comes up"), || async {
        Ok(w.dock
            .logs(ZTP_STUB)
            .await?
            .contains("ztp-stub up")
            .then_some(()))
    })
    .await
}

/// One client exchange on router-b: `(exit code, output)`.
async fn client(w: &World) -> anyhow::Result<(i64, String)> {
    w.dock
        .exec_root("router-b", &["nos-ztp-stub", "client", "eth1", MAC])
        .await
}

fn link(j: &Value) -> Option<&Value> {
    j["links"]
        .as_array()?
        .iter()
        .find(|l| l["interface"] == "eth1")
}

fn n(l: &Value, f: &str) -> u64 {
    l[f].as_u64().unwrap_or(0)
}

#[allow(
    clippy::many_single_char_names,
    reason = "router handles, as in the other phases"
)]
pub async fn dhcp_relay(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    a.provision_flags(&eth1(A, CLIENT_NET_A)).await?;
    b.provision_flags(&eth1(B, CLIENT_NET_B)).await?;
    start_stub(w, false).await?;

    log("relay on eth1 to the server, option 82 and link selection, source eth0");
    let mut relay = strings(&[
        "--dhcp-relay-profile",
        "relay1",
        "--dhcp-relay-server",
        IP_ZTP_STUB.s(),
        "--dhcp-relay-interface",
        "eth1",
        "--dhcp-relay-source-interface",
        "eth0",
        "--dhcp-relay-option82",
        "--dhcp-relay-link-selection",
    ]);
    a.provision(&relay).await?;
    a.wait_state("/v1/dhcp-relay", 60, |j| link(j).is_some())
        .await?;
    // Every later start of `nos-relayd` is a crash restart.
    let up = a.events.cursor();

    log("a client on the far link gets a lease through the relay");
    // Each try is a fresh DHCP exchange: the poll retries until an ack.
    let out = crate::poll::until(30, "a client ack", || async {
        let (code, o) = client(w).await?;
        Ok((code == 0 && o.contains("client ack")).then_some(o))
    })
    .await
    .unwrap_or_default();
    if !out.contains(&format!("client offer yiaddr={LEASE} opt82=false"))
        || !out.contains(&format!("client ack yiaddr={LEASE} opt82=false"))
    {
        let counters = a.rest(Method::GET, "/v1/dhcp-relay", None).await?.1;
        bail!(
            "client exchange through the relay failed:\n{out}\ncounters: {counters}\nrelay log: {}",
            a.tail("relay", 10).join("\n")
        );
    }
    let stub = w.dock.logs(ZTP_STUB).await?;
    for want in [
        format!("dhcp offer relayed giaddr={} hops=1 circuit=eth1", IP_A.s()),
        format!("dhcp ack relayed giaddr={}", IP_A.s()),
    ] {
        if !stub.contains(&want) {
            bail!("the server never saw '{want}':\n{stub}");
        }
    }
    a.wait_state("/v1/dhcp-relay", 20, |j| {
        link(j).is_some_and(|l| {
            n(l, "requests_relayed") >= 2 && n(l, "replies_relayed") >= 2 && n(l, "unmatched") == 0
        })
    })
    .await?;

    log("a server that does not echo option 82: the reply is unmatched and dropped");
    start_stub(w, true).await?;
    let (code, o) = client(w).await?;
    if code == 0 {
        bail!("a client got a lease from a server that dropped option 82:\n{o}");
    }
    a.wait_state("/v1/dhcp-relay", 20, |j| {
        link(j).is_some_and(|l| n(l, "unmatched") > 0)
    })
    .await?;

    log("detaching the profile stops relaying and removes the counters");
    relay = strings(&["--clear-dhcp-relay", "eth1"]);
    a.provision(&relay).await?;
    a.wait_state("/v1/dhcp-relay", 30, |j| link(j).is_none())
        .await?;
    let (code, _) = client(w).await?;
    if code == 0 {
        bail!("a client got a lease after the relay was detached");
    }
    let (s, _) = a.rest(Method::GET, "/v1/dhcp-relay", None).await?;
    if s != 200 {
        bail!("GET /v1/dhcp-relay: {s}");
    }
    // A panic aborts `nos-relayd`; the watchdog starts a second one, which sends a second `DaemonReady`.
    let restarts = a.events.count_since(up, |e| {
        e.source.starts_with("nos-relayd") && matches!(e.kind, nos_proto::EventKind::DaemonReady)
    });
    anyhow::ensure!(restarts == 0, "nos-relayd restarted {restarts} time(s)");

    w.dock.container_remove(ZTP_STUB).await;
    w.unlink_veths().await;
    Ok(())
}
