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
