//! `ping` (#1735): `POST /v1/ping|traceroute|mtr` from `nos-probed` (raw
//! ICMP sockets in a VRF) over a direct veth between the routers, `eth1`
//! of both in `rt1`. The kernel and the peer are the oracle; the routing
//! loop case is covered by golden-byte unit tests only.

use anyhow::bail;
use reqwest::Method;

use crate::router::{log, Id, Router, A, B};
use crate::world::World;

const NET_A: &str = "10.77.2.1/29";
const NET_B: &str = "10.77.2.2/29";
const IP_PEER: &str = "10.77.2.2";
const IP_UNUSED: &str = "10.77.2.3";

pub(super) fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

pub(super) fn eth1(id: Id, addr: &str) -> Vec<String> {
    strings(&[
        "--interface",
        "eth1",
        "--address",
        addr,
        "--asn",
        &id.asn.to_string(),
        "--router-id",
        id.rid,
        "--remote-as",
        &id.remote_as.to_string(),
        "--peer",
        id.peer_ip.s(),
    ])
}

/// One probe session: `(status, SSE body)`.
async fn probe(r: &Router, tool: &str, body: &str) -> anyhow::Result<(u16, String)> {
    r.rest(Method::POST, &format!("/v1/{tool}"), Some(body))
        .await
}

fn events(body: &str, name: &str) -> usize {
    body.matches(&format!("event: {name}"))
        .fold(0, |n, _| n + 1)
}

pub async fn ping(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    a.provision_flags(&eth1(A, NET_A)).await?;
    b.provision_flags(&eth1(B, NET_B)).await?;
    let ok = format!(
        r#"{{"host":"{IP_PEER}","routing_table":"rt1","count":3,"interval_ms":200,"timeout_ms":1000}}"#
    );
    // The kernel needs a moment to put the address on the veth.
    let last = std::cell::RefCell::new(String::new());
    let got = crate::poll::until(
        30,
        &format!("ping {IP_PEER} in rt1 gets 3 replies"),
        || async {
            let (s, body) = probe(a, "ping", &ok).await?;
            if s == 200 && events(&body, "reply") == 3 {
                if !body.contains("\"loss_permille\":0") {
                    bail!("loss not 0: {body}");
                }
                return Ok(Some(()));
            }
            *last.borrow_mut() = format!("{s}: {body}");
            Ok(None)
        },
    )
    .await;
    if got.is_err() {
        bail!(
            "ping {IP_PEER} in rt1 never got 3 replies: {}",
            last.borrow()
        );
    }

    log("without the routing table the same ping fails: the VRF binding is real");
    let (s, body) = probe(
        a,
        "ping",
        &format!(r#"{{"host":"{IP_PEER}","count":2,"timeout_ms":500}}"#),
    )
    .await?;
    if s == 200 && events(&body, "reply") > 0 {
        bail!("a ping without a table reached a host that only exists in rt1: {body}");
    }

    log("an unused address answers nothing; an address with no route never answers");
    let (s, body) = probe(
        a,
        "ping",
        &format!(
            r#"{{"host":"{IP_UNUSED}","routing_table":"rt1","count":2,"interval_ms":200,"timeout_ms":500}}"#
        ),
    )
    .await?;
    if s != 200 || events(&body, "timeout") != 2 || !body.contains("\"loss_permille\":1000") {
        bail!("unused address: {s}: {body}");
    }
    let (s, body) = probe(
        a,
        "ping",
        r#"{"host":"203.0.113.9","routing_table":"rt1","count":2,"timeout_ms":500}"#,
    )
    .await?;
    if s == 200 && events(&body, "reply") > 0 {
        bail!("a routeless address answered: {body}");
    }

    log("traceroute reaches the peer; mtr counts per hop");
    let (s, body) = probe(
        a,
        "traceroute",
        &format!(r#"{{"host":"{IP_PEER}","routing_table":"rt1","max_hops":4,"timeout_ms":1000}}"#),
    )
    .await?;
    if s != 200 || !body.contains(IP_PEER) || !body.contains("\"reached\":true") {
        bail!("traceroute: {s}: {body}");
    }
    let (s, body) = probe(
        a,
        "mtr",
        &format!(
            r#"{{"host":"{IP_PEER}","routing_table":"rt1","count":3,"max_hops":3,"interval_ms":200,"timeout_ms":1000}}"#
        ),
    )
    .await?;
    if s != 200 || events(&body, "hop") == 0 || !body.contains(IP_PEER) {
        bail!("mtr: {s}: {body}");
    }

    log("policy: max-count 2 refuses count 3 and keeps count 2");
    a.edit(|c| {
        c.probe_policy.max_count = 2;
        Ok(())
    })
    .await?;
    let (s, _) = probe(a, "ping", &ok).await?;
    if s != 400 {
        bail!("count 3 under max-count 2: status {s}");
    }
    let (s, body) = probe(a, "ping", &ok.replace("\"count\":3", "\"count\":2")).await?;
    if s != 200 || events(&body, "reply") != 2 {
        bail!("count 2 under max-count 2: {s}: {body}");
    }
    a.edit(|c| {
        c.probe_policy = nos_proto::schema::ProbePolicy::default();
        Ok(())
    })
    .await?;
    let (s, _) = probe(a, "ping", &ok.replace("\"count\":3", "\"count\":101")).await?;
    if s != 400 {
        bail!("count 101: status {s}");
    }

    // `nos-probed` never restarted: a panic aborts it and the watchdog starts a
    // second one, which sends a second `DaemonReady` (#2035).
    let starts = a.events.count_since(crate::events::Cursor::START, |e| {
        e.source.starts_with("nos-probed") && matches!(e.kind, nos_proto::EventKind::DaemonReady)
    });
    if starts != 1 {
        bail!("nos-probed sent {starts} DaemonReady events, expected 1 (it restarted?)");
    }

    // Restore: the links are plain wires other phases make again.
    w.unlink_veths().await;
    Ok(())
}
