//! The session runtime: sockets, clock and the event stream around the pure
//! core (`script`, `tracker`, `packet`, `stats`). Excluded from coverage (it
//! only runs against a real kernel: `nos-e2e ping`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Instant;

use nos_probe_socket::{Bind, ProbeSocket};
use nos_proto::{CaptureSummary, HopStat, ProbeEvent, ProbeKind, ReplyKind, Summary, TraceMethod};
use tokio::sync::mpsc::Sender;
use tokio::time::{sleep, sleep_until, Instant as TokioInstant};

use crate::limits::{Bucket, CapturePlan, Plan, CAPTURE_MAX_BYTES};
use crate::packet::{echo_request, parse};
use crate::script::Script;
use crate::stats::{loss_permille, Rtt};
use crate::tracker::{Tracker, BASE_PORT};

/// What the session did so far; the caller logs it, even after a cancel.
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    /// Probes sent.
    pub sent: u32,
    /// Replies matched.
    pub received: u32,
}

#[derive(Default)]
struct Hop {
    sent: u32,
    rtt: Rtt,
    addr: Option<IpAddr>,
}

fn hop_table(hops: &BTreeMap<u8, Hop>) -> Vec<HopStat> {
    hops.iter()
        .map(|(ttl, h)| HopStat {
            ttl: *ttl,
            addr: h.addr,
            sent: h.sent,
            received: h.rtt.count(),
            last_us: h.rtt.last(),
            avg_us: h.rtt.avg(),
            best_us: h.rtt.min(),
            worst_us: h.rtt.max(),
            stdev_us: h.rtt.stdev(),
        })
        .collect()
}

/// Runs one session to its end. `Err` only when the receiver of `ev` is
/// gone (the client left). Dropping the future cancels the session.
#[allow(clippy::too_many_lines, reason = "one loop: send, receive, expire")]
pub async fn run(
    plan: &Plan,
    dst: IpAddr,
    bind: &Bind,
    ev: &Sender<ProbeEvent>,
    c: &mut Counters,
) -> Result<(), String> {
    let v6 = dst.is_ipv6();
    let icmp = ProbeSocket::open(v6, false, bind).map_err(|e| format!("socket: {e}"))?;
    let udp_probe = plan.kind == ProbeKind::Traceroute && plan.method == TraceMethod::Udp;
    let udp = if udp_probe {
        Some(ProbeSocket::open(v6, true, bind).map_err(|e| format!("socket: {e}"))?)
    } else {
        None
    };
    let sport = match &udp {
        Some(u) => u.local_port().map_err(|e| e.to_string())?,
        None => 0,
    };
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| e.to_string())?;
    let mut tracker = Tracker::new(v6, u16::from_be_bytes(id), sport, plan.method);
    let mut script = Script::new(plan);
    let start = Instant::now();
    let deadline = start + plan.max_duration;
    let mut bucket = Bucket::new(plan.rate_pps, start);
    let mut all = Rtt::default();
    let mut hops: BTreeMap<u8, Hop> = BTreeMap::new();
    let mut next_send = start;
    let mut reached = false;
    let mut truncated = None;
    let mut exhausted = false;
    let size = plan.size as usize;
    let ping_ttl = plan.kind == ProbeKind::Ping;
    let sequential = plan.kind == ProbeKind::Traceroute;
    let mut peeked = None;
    let emit = |e| async { ev.send(e).await.map_err(|_| "client left".to_string()) };

    ev_started(ev, dst).await?;
    loop {
        let now = Instant::now();
        if now >= deadline {
            truncated = Some("duration".to_string());
            break;
        }
        if peeked.is_none() && !exhausted {
            peeked = script.next_probe();
            exhausted = peeked.is_none();
        }
        if let Some(p) = peeked
            && now >= next_send
            && !(sequential && tracker.pending() > 0)
        {
            if let Some(wait) = bucket.take(now) {
                sleep(wait).await;
            }
            peeked = None;
            if p.new_cycle {
                emit(ProbeEvent::HopStats(hop_table(&hops))).await?;
            }
            let sent_at = Instant::now();
            let res = if let Some(u) = &udp {
                let payload = vec![0u8; size];
                u.send_to(dst, BASE_PORT + p.seq, p.ttl, &payload).await
            } else {
                let pkt = echo_request(v6, u16::from_be_bytes(id), p.seq, size);
                icmp.send_to(dst, 0, p.ttl, &pkt).await
            };
            c.sent += 1;
            hops.entry(p.ttl).or_default().sent += 1;
            match res {
                Ok(()) => tracker.sent(p.seq, p.ttl, sent_at),
                Err(e) => {
                    emit(ProbeEvent::SendError {
                        seq: u32::from(p.seq),
                        error: e.to_string(),
                    })
                    .await?;
                }
            }
            if p.end_of_round {
                next_send = sent_at + plan.interval;
            }
            continue;
        }
        if exhausted && peeked.is_none() && tracker.pending() == 0 {
            break;
        }
        let mut wake = deadline;
        if let Some(d) = tracker.next_deadline(plan.timeout) {
            wake = wake.min(d);
        }
        if peeked.is_some() && now < next_send {
            wake = wake.min(next_send);
        }
        tokio::select! {
            r = icmp.recv() => {
                let Ok(r) = r else { continue };
                let Some(msg) = parse(v6, &r.data) else { continue };
                let Some(hit) = tracker.on_msg(Instant::now(), r.src, r.ttl, msg) else { continue };
                c.received += 1;
                all.add(hit.rtt_us);
                let h = hops.entry(hit.probe_ttl).or_default();
                h.rtt.add(hit.rtt_us);
                h.addr = Some(hit.from);
                if matches!(hit.kind, ReplyKind::Echo | ReplyKind::Destination)
                    && plan.kind != ProbeKind::Ping
                {
                    reached = true;
                    script.reached(hit.probe_ttl);
                    // Probes sent past the end are still in flight: ignore them.
                } else if matches!(hit.kind, ReplyKind::Unreachable(_)) {
                    script.reached(hit.probe_ttl);
                }
                let ttl = if ping_ttl { hit.reply_ttl.unwrap_or(0) } else { hit.probe_ttl };
                emit(ProbeEvent::Reply {
                    seq: u32::from(hit.seq),
                    ttl,
                    from: hit.from,
                    rtt_us: hit.rtt_us,
                    kind: hit.kind,
                }).await?;
            }
            () = sleep_until(TokioInstant::from_std(wake)) => {}
        }
        for (seq, ttl) in tracker.expire(Instant::now(), plan.timeout) {
            emit(ProbeEvent::Timeout {
                seq: u32::from(seq),
                ttl,
            })
            .await?;
        }
    }
    if plan.kind == ProbeKind::Mtr {
        emit(ProbeEvent::HopStats(hop_table(&hops))).await?;
    }
    emit(ProbeEvent::Done(Summary {
        sent: c.sent,
        received: c.received,
        loss_permille: loss_permille(c.sent, c.received),
        min_us: all.min(),
        avg_us: all.avg(),
        max_us: all.max(),
        mdev_us: all.stdev(),
        truncated,
        reached,
    }))
    .await
}

async fn ev_started(ev: &Sender<ProbeEvent>, dst: IpAddr) -> Result<(), String> {
    ev.send(ProbeEvent::Started { dst })
        .await
        .map_err(|_| "client left".to_string())
}

/// Runs one capture to its end. `Err` only when the receiver of `ev` is gone.
/// Dropping the future cancels it. The socket is already open and filtering.
pub async fn capture(
    plan: &CapturePlan,
    sock: &nos_l2_socket::CaptureSocket,
    ev: &Sender<ProbeEvent>,
    c: &mut Counters,
) -> Result<(), String> {
    let deadline = TokioInstant::now() + plan.duration;
    let mut bytes = 0u64;
    let mut truncated = None;
    while truncated.is_none() {
        let got = tokio::select! {
            r = sock.recv() => r.map_err(|e| format!("capture: {e}"))?,
            () = sleep_until(deadline) => {
                truncated = Some("duration".to_string());
                break;
            }
        };
        let (data, orig) = got;
        let ts_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(0));
        bytes += data.len() as u64;
        c.received += 1;
        let e = ProbeEvent::Packet {
            ts_us,
            orig_len: u32::try_from(orig).unwrap_or(u32::MAX),
            data,
        };
        ev.send(e).await.map_err(|_| "client gone".to_string())?;
        if c.received >= plan.count {
            break;
        }
        if bytes >= CAPTURE_MAX_BYTES {
            truncated = Some("bytes".to_string());
        }
    }
    let done = ProbeEvent::CaptureDone(CaptureSummary {
        captured: c.received,
        drops: sock.drops(),
        truncated,
    });
    ev.send(done).await.map_err(|_| "client gone".to_string())
}
