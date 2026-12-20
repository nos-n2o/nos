//! The `ping`/`traceroute`/`mtr` client of `nos-probed` (#1735): one request
//! opens a session, the daemon streams events, closing the connection cancels
//! it. `Printer` turns events into lines (pure).

use std::path::{Path, PathBuf};

use futures::SinkExt;
use nos_proto::{
    HopStat, IpcCodec, ProbeEvent, ProbeKind, ProbeRequest, ProbeSpec, ReplyKind, Role, Summary,
};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

use crate::format::{sanitize, sanitize_line};
use crate::table::{table, Col};

#[derive(Debug, Error)]
pub enum ProbeClientError {
    #[error("could not connect to nos-probed at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("i/o error talking to nos-probed: {0}")]
    Io(#[from] std::io::Error),
}

pub type Reader = FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<ProbeEvent>>;
/// Keep it alive for the whole session: dropping it cancels the probe.
pub type Writer = FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<ProbeRequest>>;

/// Opens a session.
pub async fn start(
    probe_socket: &Path,
    spec: ProbeSpec,
) -> Result<(Reader, Writer), ProbeClientError> {
    let stream = nos_pki::connect(probe_socket, Role::Probed, "")
        .await
        .map_err(|source| ProbeClientError::Connect {
            path: probe_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let reader = FramedRead::new(r, IpcCodec::<ProbeEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<ProbeRequest>::default());
    writer.send(ProbeRequest::Run { spec, actor: None }).await?;
    Ok((reader, writer))
}

/// Opens a capture session (#1775).
pub async fn start_capture(
    probe_socket: &Path,
    spec: nos_proto::CaptureSpec,
) -> Result<(Reader, Writer), ProbeClientError> {
    let stream = nos_pki::connect(probe_socket, Role::Probed, "")
        .await
        .map_err(|source| ProbeClientError::Connect {
            path: probe_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let reader = FramedRead::new(r, IpcCodec::<ProbeEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<ProbeRequest>::default());
    writer
        .send(ProbeRequest::Capture { spec, actor: None })
        .await?;
    Ok((reader, writer))
}

/// The line a capture event prints, if any.
#[must_use]
pub fn capture_line(e: &ProbeEvent) -> Option<String> {
    match e {
        ProbeEvent::Packet {
            ts_us,
            orig_len,
            data,
        } => Some(format!("{} {}", clock(*ts_us), summarize(data, *orig_len))),
        ProbeEvent::CaptureDone(s) => Some(format!(
            "{} packets captured, {} dropped by the kernel{}",
            s.captured,
            s.drops,
            s.truncated.as_ref().map_or_else(String::new, |t| format!(
                ", stopped at the {} limit",
                sanitize_line(t)
            ))
        )),
        ProbeEvent::Refused { reason, .. } => Some(format!("error: {}", sanitize_line(reason))),
        _ => None,
    }
}

/// `HH:MM:SS.uuuuuu` (UTC) of a microsecond timestamp.
fn clock(ts_us: u64) -> String {
    let (s, us) = (ts_us / 1_000_000, ts_us % 1_000_000);
    format!(
        "{:02}:{:02}:{:02}.{us:06}",
        s / 3600 % 24,
        s / 60 % 60,
        s % 60
    )
}

fn mac(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn tcp_flags(f: u8) -> String {
    let s: String = [
        (0x02, 'S'),
        (0x01, 'F'),
        (0x04, 'R'),
        (0x08, 'P'),
        (0x20, 'U'),
    ]
    .iter()
    .filter(|(m, _)| f & m != 0)
    .map(|(_, c)| *c)
    .collect();
    let s = if f & 0x10 != 0 { format!("{s}.") } else { s };
    if s.is_empty() {
        "none".into()
    } else {
        s
    }
}

/// The transport part: `1000 > 179: TCP [S.]`, ports and flags.
fn l4(proto: u8, p: &[u8], src: &str, dst: &str) -> String {
    let ports = |name: &str| match (be16(p, 0), be16(p, 2)) {
        (Some(a), Some(b)) => Some((a, b, name.to_string())),
        _ => None,
    };
    let hint = |a: u16, b: u16| if a == 179 || b == 179 { " (BGP)" } else { "" };
    match proto {
        6 => match ports("TCP") {
            Some((a, b, _)) => format!(
                "{src}.{a} > {dst}.{b}: TCP [{}]{}",
                tcp_flags(p.get(13).copied().unwrap_or(0)),
                hint(a, b)
            ),
            None => format!("{src} > {dst}: TCP (truncated)"),
        },
        17 => match ports("UDP") {
            Some((a, b, _)) => format!("{src}.{a} > {dst}.{b}: UDP"),
            None => format!("{src} > {dst}: UDP (truncated)"),
        },
        1 => format!(
            "{src} > {dst}: ICMP type {}",
            p.first().copied().unwrap_or(0)
        ),
        58 => format!(
            "{src} > {dst}: ICMPv6 type {}",
            p.first().copied().unwrap_or(0)
        ),
        89 => format!("{src} > {dst}: OSPF"),
        n => format!("{src} > {dst}: proto {n}"),
    }
}

/// One line for a captured Ethernet frame. Hostile bytes give a shorter
/// line, never a panic; only numbers and fixed words are printed.
#[must_use]
pub fn summarize(f: &[u8], orig_len: u32) -> String {
    let (Some(dst), Some(src)) = (f.get(0..6), f.get(6..12)) else {
        return format!("runt frame, {orig_len} bytes");
    };
    let mut ty = be16(f, 12).unwrap_or(0);
    let mut at = 14;
    let mut tag = String::new();
    if ty == 0x8100
        && let (Some(tci), Some(t2)) = (be16(f, 14), be16(f, 16))
    {
        tag = format!("vlan {} ", tci & 0x0fff);
        (ty, at) = (t2, 18);
    }
    let body = f.get(at..).unwrap_or(&[]);
    let what = match ty {
        0x0800 if body.len() >= 20 => {
            let ihl = usize::from(body[0] & 0xf) * 4;
            let s = std::net::Ipv4Addr::new(body[12], body[13], body[14], body[15]);
            let d = std::net::Ipv4Addr::new(body[16], body[17], body[18], body[19]);
            format!(
                "IP {}",
                l4(
                    body[9],
                    body.get(ihl.max(20)..).unwrap_or(&[]),
                    &s.to_string(),
                    &d.to_string()
                )
            )
        }
        0x86dd if body.len() >= 40 => {
            let a = |o: usize| {
                let mut x = [0u8; 16];
                x.copy_from_slice(&body[o..o + 16]);
                std::net::Ipv6Addr::from(x).to_string()
            };
            format!("IP6 {}", l4(body[6], &body[40..], &a(8), &a(24)))
        }
        0x0806 => "ARP".to_string(),
        t => format!("ethertype {t:#06x}"),
    };
    format!(
        "{} > {}, {tag}length {orig_len}: {what}",
        mac(src),
        mac(dst)
    )
}

/// Microseconds as `0.31`-style milliseconds.
fn ms(us: u64) -> String {
    format!("{}.{:02}", us / 1000, us % 1000 / 10)
}

fn opt_ms(us: Option<u64>) -> String {
    us.map_or_else(|| "-".to_string(), ms)
}

/// Events in, lines out.
pub struct Printer {
    kind: ProbeKind,
    last_ttl: Option<u8>,
    stats: Vec<HopStat>,
}

impl Printer {
    #[must_use]
    pub fn new(kind: ProbeKind) -> Self {
        Self {
            kind,
            last_ttl: None,
            stats: Vec::new(),
        }
    }

    fn hop_prefix(&mut self, ttl: u8) -> String {
        if self.last_ttl == Some(ttl) {
            return "    ".to_string();
        }
        self.last_ttl = Some(ttl);
        let n = ttl.to_string();
        format!("{n}{}", " ".repeat(4usize.saturating_sub(n.len())))
    }

    /// The lines one event prints.
    pub fn event(&mut self, e: &ProbeEvent) -> Vec<String> {
        let trace = self.kind == ProbeKind::Traceroute;
        match e {
            ProbeEvent::Started { dst } => vec![format!("{} {dst}", self.kind.as_str())],
            ProbeEvent::Reply {
                seq,
                ttl,
                from,
                rtt_us,
                kind,
            } => {
                let note = match kind {
                    ReplyKind::Unreachable(c) => format!(" !{c}"),
                    ReplyKind::Echo | ReplyKind::Hop | ReplyKind::Destination => String::new(),
                };
                match self.kind {
                    ProbeKind::Ping => vec![format!(
                        "reply from {from}: seq={seq} ttl={ttl} time={} ms",
                        ms(*rtt_us)
                    )],
                    ProbeKind::Traceroute => {
                        vec![format!(
                            "{}{from}  {} ms{note}",
                            self.hop_prefix(*ttl),
                            ms(*rtt_us)
                        )]
                    }
                    ProbeKind::Mtr => vec![],
                }
            }
            ProbeEvent::Timeout { seq, ttl } => match self.kind {
                ProbeKind::Ping => vec![format!("seq={seq} timeout")],
                ProbeKind::Traceroute => vec![format!("{}*", self.hop_prefix(*ttl))],
                ProbeKind::Mtr => vec![],
            },
            ProbeEvent::SendError { seq, error } => {
                vec![format!("seq={seq} error: {}", sanitize_line(error))]
            }
            ProbeEvent::HopStats(h) => {
                self.stats.clone_from(h);
                vec![]
            }
            ProbeEvent::Done(s) => self.done(s, trace),
            ProbeEvent::Refused { reason, .. } => {
                vec![format!("error: {}", sanitize_line(reason))]
            }
            // Capture events print through `capture_line`.
            ProbeEvent::CaptureStarted { .. }
            | ProbeEvent::Packet { .. }
            | ProbeEvent::CaptureDone(_) => vec![],
        }
    }

    fn done(&self, s: &Summary, trace: bool) -> Vec<String> {
        let mut out = Vec::new();
        match self.kind {
            ProbeKind::Mtr => out.extend(self.table()),
            ProbeKind::Traceroute => {
                if !s.reached {
                    out.push("destination not reached".to_string());
                }
            }
            ProbeKind::Ping => {}
        }
        if !trace {
            out.push(format!(
                "{} sent, {} received, {}.{}% loss",
                s.sent,
                s.received,
                s.loss_permille / 10,
                s.loss_permille % 10
            ));
        }
        if self.kind == ProbeKind::Ping && s.received > 0 {
            out.push(format!(
                "rtt min/avg/max/mdev = {}/{}/{}/{} ms",
                opt_ms(s.min_us),
                opt_ms(s.avg_us),
                opt_ms(s.max_us),
                opt_ms(s.mdev_us)
            ));
        }
        if let Some(t) = &s.truncated {
            out.push(format!("stopped early: {}", sanitize_line(t)));
        }
        out
    }

    /// The mtr report so far (also printed after a cancel).
    #[must_use]
    pub fn table(&self) -> Option<String> {
        if self.stats.is_empty() {
            return None;
        }
        let cols = [
            Col::right("Hop"),
            Col::left("Address"),
            Col::right("Loss%"),
            Col::right("Snt"),
            Col::right("Last"),
            Col::right("Avg"),
            Col::right("Best"),
            Col::right("Wrst"),
            Col::right("StDev"),
        ];
        let rows: Vec<Vec<String>> = self
            .stats
            .iter()
            .map(|h| {
                let lost = h.sent.saturating_sub(h.received);
                let pct = u64::from(lost) * 1000 / u64::from(h.sent.max(1));
                vec![
                    h.ttl.to_string(),
                    h.addr.map_or_else(|| "???".to_string(), |a| a.to_string()),
                    format!("{}.{}", pct / 10, pct % 10),
                    h.sent.to_string(),
                    opt_ms(h.last_us),
                    opt_ms(h.avg_us),
                    opt_ms(h.best_us),
                    opt_ms(h.worst_us),
                    opt_ms(h.stdev_us),
                ]
            })
            .collect();
        Some(table(&cols, &rows))
    }
}

/// Daemon text for a one-line error.
#[must_use]
pub fn clean(s: &str) -> String {
    sanitize(s).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(ttl: u8, from: &str, us: u64, kind: ReplyKind) -> ProbeEvent {
        ProbeEvent::Reply {
            seq: 1,
            ttl,
            from: from.parse().unwrap(),
            rtt_us: us,
            kind,
        }
    }

    #[test]
    fn ping_lines() {
        let mut p = Printer::new(ProbeKind::Ping);
        assert_eq!(
            p.event(&reply(64, "10.0.0.2", 310, ReplyKind::Echo)),
            ["reply from 10.0.0.2: seq=1 ttl=64 time=0.31 ms"]
        );
        assert_eq!(
            p.event(&ProbeEvent::Timeout { seq: 2, ttl: 64 }),
            ["seq=2 timeout"]
        );
        let done = ProbeEvent::Done(Summary {
            sent: 3,
            received: 2,
            loss_permille: 333,
            min_us: Some(300),
            avg_us: Some(310),
            max_us: Some(320),
            mdev_us: Some(10),
            truncated: None,
            reached: false,
        });
        assert_eq!(
            p.event(&done),
            [
                "3 sent, 2 received, 33.3% loss",
                "rtt min/avg/max/mdev = 0.30/0.31/0.32/0.01 ms"
            ]
        );
    }

    #[test]
    fn traceroute_groups_a_hop() {
        let mut p = Printer::new(ProbeKind::Traceroute);
        assert_eq!(
            p.event(&reply(3, "10.0.0.2", 400, ReplyKind::Hop)),
            ["3   10.0.0.2  0.40 ms"]
        );
        assert_eq!(p.event(&ProbeEvent::Timeout { seq: 2, ttl: 3 }), ["    *"]);
        assert_eq!(
            p.event(&reply(4, "10.0.0.9", 1500, ReplyKind::Unreachable(1))),
            ["4   10.0.0.9  1.50 ms !1"]
        );
    }

    #[test]
    fn mtr_prints_its_table_at_the_end() {
        let mut p = Printer::new(ProbeKind::Mtr);
        assert!(p.table().is_none());
        p.event(&ProbeEvent::HopStats(vec![HopStat {
            ttl: 1,
            addr: Some("10.0.0.2".parse().unwrap()),
            sent: 4,
            received: 3,
            last_us: Some(300),
            avg_us: Some(310),
            best_us: Some(290),
            worst_us: Some(330),
            stdev_us: Some(15),
        }]));
        let lines = p.event(&ProbeEvent::Done(Summary {
            sent: 4,
            received: 3,
            loss_permille: 250,
            min_us: None,
            avg_us: None,
            max_us: None,
            mdev_us: None,
            truncated: Some("duration".into()),
            reached: true,
        }));
        assert!(lines[0].contains("Loss%"), "{lines:?}");
        assert!(lines[0].contains("25.0"), "{lines:?}");
        assert!(lines.last().unwrap().contains("stopped early: duration"));
    }

    #[test]
    fn refusal_text_cannot_forge_lines() {
        let mut p = Printer::new(ProbeKind::Ping);
        let out = p.event(&ProbeEvent::Refused {
            kind: nos_proto::RefusalKind::Invalid,
            reason: "bad\nforged".into(),
        });
        assert_eq!(out.len(), 1);
        assert!(!out[0].contains('\n'));
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    #[test]
    #[allow(clippy::many_single_char_names, reason = "byte fixtures")]
    fn summaries_of_real_and_hostile_frames() {
        let mut ip = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        ip.extend_from_slice(&[0x03, 0xe8, 0x00, 0xb3, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x12]);
        let mut f = vec![2; 6];
        f.extend_from_slice(&[1; 6]);
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&ip);
        let l = summarize(&f, 54);
        assert!(
            l.contains("IP 10.0.0.1.1000 > 10.0.0.2.179: TCP [S.] (BGP)"),
            "{l}"
        );
        assert!(
            l.starts_with("01:01:01:01:01:01 > 02:02:02:02:02:02"),
            "{l}"
        );
        // Every prefix of the frame and a few other shapes: no panic.
        for n in 0..f.len() {
            let _ = summarize(&f[..n], 54);
        }
        let mut v = f[..12].to_vec();
        v.extend_from_slice(&[0x81, 0x00, 0x00, 0x0a, 0x86, 0xdd]);
        v.extend_from_slice(&[0x60, 0, 0, 0, 0, 8, 58, 64]);
        v.extend_from_slice(&[0; 15]);
        v.push(1);
        v.extend_from_slice(&[0; 15]);
        v.push(2);
        v.extend_from_slice(&[128, 0]);
        let l = summarize(&v, 70);
        assert!(
            l.contains("vlan 10") && l.contains("IP6 ::1 > ::2: ICMPv6 type 128"),
            "{l}"
        );
        assert!(summarize(&[0; 14], 14).contains("ethertype 0x0000"));
        assert!(summarize(&[1, 2], 2).contains("runt"));
        let mut a = f[..12].to_vec();
        a.extend_from_slice(&[0x08, 0x06]);
        assert!(summarize(&a, 60).ends_with("ARP"));
        for proto in [1u8, 17, 89, 99] {
            let mut p = f.clone();
            p[14 + 9] = proto;
            let _ = summarize(&p, 54);
        }
    }

    #[test]
    fn lines_of_events() {
        let pkt = ProbeEvent::Packet {
            ts_us: 3_723_000_456,
            orig_len: 3,
            data: vec![1, 2, 3],
        };
        assert!(capture_line(&pkt).unwrap().starts_with("01:02:03.000456 "));
        let done = ProbeEvent::CaptureDone(nos_proto::CaptureSummary {
            captured: 5,
            drops: 1,
            truncated: Some("duration".into()),
        });
        assert_eq!(
            capture_line(&done).unwrap(),
            "5 packets captured, 1 dropped by the kernel, stopped at the duration limit"
        );
        assert!(capture_line(&ProbeEvent::CaptureStarted { snaplen: 1 }).is_none());
        let r = ProbeEvent::Refused {
            kind: nos_proto::RefusalKind::Forbidden,
            reason: "a\nb".into(),
        };
        assert!(!capture_line(&r).unwrap().contains('\n'));
    }
}
