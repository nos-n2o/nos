//! `capture` (#1775): `GET /v1/capture` from `nos-probed` (an `AF_PACKET` tap
//! with a BPF filter compiled from the structured filter) over the `eth1` veth
//! between the routers. The stream's headers come after the socket is open and
//! filtering, so every stimulus is sent after `send()` returned: no race, no
//! wait. The pcapng bytes and the peer's traffic are the oracle.

use anyhow::{bail, ensure, Context};
use reqwest::Method;

use super::ping::eth1;
use crate::router::{log, Router, A, B};
use crate::world::World;

const NET_A: &str = "10.77.2.1/29";
const NET_B: &str = "10.77.2.2/29";
const IP_A: [u8; 4] = [10, 77, 2, 1];
const IP_B: [u8; 4] = [10, 77, 2, 2];

pub(super) struct Packet {
    ts_us: u64,
    orig: u32,
    pub(super) data: Vec<u8>,
}

fn le32(b: &[u8], at: usize) -> anyhow::Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(at..at + 4).context("short block")?.try_into()?,
    ))
}

/// The snap length and the packets of a pcapng file; errors on anything the
/// daemon must not send (a wrong block type, length or padding).
pub(super) fn parse_pcapng(b: &[u8]) -> anyhow::Result<(u32, Vec<Packet>)> {
    ensure!(le32(b, 0)? == 0x0A0D_0D0A, "no section header");
    ensure!(le32(b, 8)? == 0x1A2B_3C4D, "wrong byte order magic");
    let shb = le32(b, 4)? as usize;
    ensure!(
        le32(b, shb)? == 1,
        "no interface description after the header"
    );
    ensure!(
        u16::from_le_bytes([b[shb + 8], b[shb + 9]]) == 1,
        "link type is not Ethernet"
    );
    let snaplen = le32(b, shb + 12)?;
    let mut at = shb + le32(b, shb + 4)? as usize;
    let mut out = vec![];
    while at < b.len() {
        ensure!(le32(b, at)? == 6, "block at {at} is not a packet block");
        let total = le32(b, at + 4)? as usize;
        ensure!(
            total.is_multiple_of(4) && le32(b, at + total - 4)? as usize == total,
            "bad block length"
        );
        let cap = le32(b, at + 20)? as usize;
        ensure!(
            cap <= snaplen as usize,
            "packet longer than the snap length"
        );
        out.push(Packet {
            ts_us: u64::from(le32(b, at + 12)?) << 32 | u64::from(le32(b, at + 16)?),
            orig: le32(b, at + 24)?,
            data: b
                .get(at + 28..at + 28 + cap)
                .context("short packet")?
                .to_vec(),
        });
        at += total;
    }
    Ok((snaplen, out))
}

/// Opens a capture; `Ok(Err(status))` for a refusal. The response exists once
/// the daemon's socket is open and filtering.
pub(super) async fn open(
    r: &Router,
    client: &reqwest::Client,
    query: &[(&str, &str)],
) -> anyhow::Result<Result<reqwest::Response, u16>> {
    // The values are words, digits, `.`, `:` and `/`: only the space needs escaping.
    let qs: Vec<String> = query
        .iter()
        .map(|(k, v)| format!("{k}={}", v.replace(' ', "%20")))
        .collect();
    let resp = client
        .get(format!("{}/v1/capture?{}", r.rest.base(), qs.join("&")))
        .send()
        .await?;
    let s = resp.status().as_u16();
    Ok(if s == 200 { Ok(resp) } else { Err(s) })
}

/// A packet clock for a quiet window (#2051): `count` frames of `filter` (`""`: all) on
/// `iface` of `r` after this call. The protocol's own packets are the time, not a sleep;
/// `secs` only bounds the capture. Take the stimulus first, then wait on this, then check.
pub(super) async fn clock(
    r: &Router,
    iface: &str,
    filter: &str,
    count: usize,
    secs: u64,
) -> anyhow::Result<()> {
    let client = r.rest.stream_client().await?;
    let (n, d) = (count.to_string(), secs.to_string());
    let mut q = vec![
        ("interface", iface),
        ("count", &n[..]),
        ("duration", &d[..]),
    ];
    if !filter.is_empty() {
        q.push(("filter", filter));
    }
    let resp = open(r, &client, &q)
        .await?
        .map_err(|s| anyhow::anyhow!("{}: capture refused: {s}", r.name()))?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    ensure!(
        pkts.len() >= count,
        "{}: {} of {count} frames on {iface} within {secs}s",
        r.name(),
        pkts.len()
    );
    Ok(())
}

async fn probe(r: &Router, tool: &str, body: &str) -> anyhow::Result<()> {
    let (s, b) = r
        .rest(Method::POST, &format!("/v1/{tool}"), Some(body))
        .await?;
    ensure!(s == 200, "{tool}: {s}: {b}");
    Ok(())
}

#[allow(clippy::many_single_char_names, reason = "a and b are the routers")]
pub async fn capture(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    w.link_veths().await?;
    a.provision_flags(&eth1(A, NET_A)).await?;
    b.provision_flags(&eth1(B, NET_B)).await?;
    let ping = r#"{"host":"10.77.2.2","routing_table":"rt1","count":2,"interval_ms":200,"timeout_ms":1000}"#;
    // The veth needs a moment to carry the address: ping until it answers.
    crate::poll::until(30, "ping 10.77.2.2 in rt1 answers", || async {
        let (s, body) = a.rest(Method::POST, "/v1/ping", Some(ping)).await?;
        Ok((s == 200 && body.contains("event: reply")).then_some(()))
    })
    .await?;
    let client = a.rest.stream_client().await?;

    log("capture proto icmp on eth1: 2 pings are 4 frames, exact and complete");
    let resp = open(
        a,
        &client,
        &[
            ("interface", "eth1"),
            ("filter", "proto icmp and host 10.77.2.2"),
            ("count", "4"),
        ],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    ensure!(
        resp.headers()
            .get("content-type")
            .map(reqwest::header::HeaderValue::as_bytes)
            == Some(b"application/x-pcapng"),
        "content type"
    );
    probe(a, "ping", ping).await?;
    let (snap, pkts) = parse_pcapng(&resp.bytes().await?)?;
    ensure!(snap == 262_144, "default snap length {snap}");
    ensure!(pkts.len() == 4, "{} packets, want 4", pkts.len());
    let mut requests = 0;
    for p in &pkts {
        ensure!(p.data.len() == p.orig as usize, "an echo is not truncated");
        ensure!(p.ts_us > 1_600_000_000_000_000, "timestamp {}", p.ts_us);
        ensure!(
            p.data[12..14] == [0x08, 0x00] && p.data[23] == 1,
            "not IPv4 ICMP"
        );
        let (src, dst) = (&p.data[26..30], &p.data[30..34]);
        ensure!(
            (src == IP_A && dst == IP_B) || (src == IP_B && dst == IP_A),
            "foreign addresses {src:?} {dst:?}"
        );
        requests += usize::from(p.data[34] == 8);
    }
    ensure!(requests == 2, "{requests} echo requests, want 2");

    log("size 64 keeps 64 bytes and the real length");
    let resp = open(
        a,
        &client,
        &[
            ("interface", "eth1"),
            ("filter", "proto icmp"),
            ("count", "2"),
            ("size", "64"),
        ],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    probe(
        a,
        "ping",
        r#"{"host":"10.77.2.2","routing_table":"rt1","count":1,"size":200,"timeout_ms":1000}"#,
    )
    .await?;
    let (snap, pkts) = parse_pcapng(&resp.bytes().await?)?;
    ensure!(
        snap == 64 && pkts.len() == 2,
        "snap {snap}, {} packets",
        pkts.len()
    );
    ensure!(
        pkts.iter()
            .all(|p| p.data.len() == 64 && p.orig == 14 + 20 + 8 + 200),
        "lengths {:?}",
        pkts.iter()
            .map(|p| (p.data.len(), p.orig))
            .collect::<Vec<_>>()
    );

    log("a UDP port term sees the traceroute probe and nothing else");
    let resp = open(
        a,
        &client,
        &[
            ("interface", "eth1"),
            ("filter", "proto udp and dst port 33435"),
            ("duration", "20"),
            ("count", "1"),
        ],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    probe(
        a,
        "traceroute",
        r#"{"host":"10.77.2.2","routing_table":"rt1","max_hops":2,"queries":1,"timeout_ms":500}"#,
    )
    .await?;
    let (_, pkts) = parse_pcapng(&resp.bytes().await?)?;
    ensure!(pkts.len() == 1, "{} packets, want 1", pkts.len());
    let udp = &pkts[0].data;
    let ihl = usize::from(udp[14] & 0xf) * 4;
    ensure!(
        udp[23] == 17
            && udp[30..34] == IP_B
            && udp[14 + ihl + 2..14 + ihl + 4] == 33435u16.to_be_bytes(),
        "not the UDP probe: {udp:?}"
    );

    log("one capture per interface: a second is 429 until the first is dropped");
    let first = open(
        a,
        &client,
        &[
            ("interface", "eth1"),
            ("filter", "proto 99"),
            ("duration", "60"),
        ],
    )
    .await?
    .map_err(|s| anyhow::anyhow!("capture refused: {s}"))?;
    let second = open(a, &client, &[("interface", "eth1"), ("filter", "proto 99")]).await?;
    ensure!(second.err() == Some(429), "second capture on eth1");
    drop(first);
    crate::poll::until(30, "the slot frees when the client leaves", || async {
        Ok(open(
            a,
            &client,
            &[
                ("interface", "eth1"),
                ("filter", "proto 99"),
                ("duration", "1"),
            ],
        )
        .await?
        .is_ok()
        .then_some(()))
    })
    .await?;

    log("refusals are plain statuses before the stream");
    for (q, want) in [
        (vec![("interface", "eth1"), ("count", "10001")], 400),
        (vec![("interface", "eth1"), ("duration", "301")], 400),
        (vec![("interface", "eth1"), ("size", "10")], 400),
        (vec![("interface", "nope")], 400),
        (vec![("interface", "eth1"), ("filter", "port")], 400),
        (vec![("interface", "eth1"), ("filter", "tcp")], 400),
    ] {
        let got = open(a, &client, &q).await?.err();
        ensure!(got == Some(want), "{q:?}: {got:?}, want {want}");
    }
    for (name, role) in [
        ("cap-op", nos_proto::UserRole::Operator),
        ("cap-ro", nos_proto::UserRole::ReadOnly),
    ] {
        a.add_user(name, "cap-password", role).await?;
        let Ok(id) = a.rest.login(name, "cap-password").await? else {
            bail!("{name} could not log in");
        };
        let who = a.rest.with_identity(&id)?;
        let got = open(a, &who, &[("interface", "eth1")]).await?.err();
        ensure!(got == Some(403), "{name}: {got:?}, want 403");
    }
    a.edit(|c| {
        c.users.retain(|u| !u.name.starts_with("cap-"));
        Ok(())
    })
    .await?;

    // `nos-probed` never restarted: a panic aborts it and the watchdog starts a
    // second one, which sends a second `DaemonReady` (#2035).
    let starts = a.events.count_since(crate::events::Cursor::START, |e| {
        e.source.starts_with("nos-probed") && matches!(e.kind, nos_proto::EventKind::DaemonReady)
    });
    ensure!(
        starts == 1,
        "nos-probed sent {starts} DaemonReady events, expected 1"
    );
    w.unlink_veths().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_the_daemon_writes() {
        let mut f = nos_proto::capture::pcapng_header(96);
        f.extend(nos_proto::capture::pcapng_packet(
            1 << 32 | 7,
            99,
            &[1, 2, 3],
        ));
        let (snap, p) = parse_pcapng(&f).unwrap();
        assert_eq!(
            (snap, p.len(), p[0].ts_us, p[0].orig),
            (96, 1, 1 << 32 | 7, 99)
        );
        assert_eq!(p[0].data, [1, 2, 3]);
        assert!(parse_pcapng(&f[..f.len() - 1]).is_err());
        assert!(parse_pcapng(&[0; 8]).is_err());
    }
}
