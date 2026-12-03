//! The OOM check (#1886): a router whose cgroup logged an `oom_kill` since the
//! last check fails the phase. Pure logic only; `docker.rs` reads the counters.

use std::collections::HashMap;

/// Container label that marks a NOS router (the only containers with a memory cap).
pub const ROUTER_LABEL: &str = "nos-e2e.router";

/// What one look at a router container gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// Running: the text of `memory.events`.
    Events(String),
    /// Running, but the file could not be read (reason).
    Unreadable(String),
    /// Stopped: docker's `State.OOMKilled`.
    Stopped { oom_killed: bool },
}

/// The value of the exact key `oom_kill` (not `oom`, not `oom_group_kill`).
pub fn oom_kill(events: &str) -> Option<u64> {
    events.lines().find_map(|l| {
        let (k, v) = l.split_once(char::is_whitespace)?;
        (k == "oom_kill").then(|| v.trim().parse().ok())?
    })
}

/// The last count seen for each container id, and what the checks found.
#[derive(Default)]
pub struct Ledger {
    seen: HashMap<String, u64>,
    findings: Vec<String>,
}

impl Ledger {
    /// Turns a reading of container `id` (router `router`) into a finding or nothing.
    pub fn record(&mut self, router: &str, id: &str, reading: &Reading) {
        let (count, detail) = match reading {
            Reading::Events(text) => {
                let Some(n) = oom_kill(text) else {
                    self.findings.push(format!(
                        "{router}: no oom_kill key in memory.events (cannot check for OOM kills): {}",
                        text.trim().replace('\n', " ")
                    ));
                    return;
                };
                let all = text.split_whitespace().collect::<Vec<_>>().join(" ");
                (n, format!("memory.events: {all}"))
            }
            Reading::Unreadable(why) => {
                self.findings.push(format!(
                    "{router}: memory.events unreadable, OOM kills not checked: {why}"
                ));
                return;
            }
            Reading::Stopped { oom_killed } => (
                u64::from(*oom_killed),
                "docker State.OOMKilled=true".to_string(),
            ),
        };
        let last = self.seen.insert(id.to_string(), count).unwrap_or(0);
        if count > last {
            self.findings.push(format!(
                "{router}: OOM kill since the last check (oom_kill {last} -> {count}; {detail})"
            ));
        }
    }

    /// A finding that has no counter behind it (a failed docker call).
    pub fn note(&mut self, finding: String) {
        self.findings.push(finding);
    }

    /// A restarted container starts its counter again from 0.
    pub fn forget(&mut self, id: &str) {
        self.seen.remove(id);
    }

    /// The findings so far; clears them.
    pub fn take(&mut self) -> Vec<String> {
        std::mem::take(&mut self.findings)
    }
}

/// Held routers that the check did not read: a lost label must not pass in silence.
pub fn unread<'a>(held: impl IntoIterator<Item = &'a str>, read: &[String]) -> Vec<String> {
    held.into_iter()
        .filter(|h| !read.iter().any(|r| r == h))
        .map(|h| format!("{h}: held by the harness but not read by the OOM check"))
        .collect()
}

/// The phase result with the OOM findings: unchanged without findings, failed
/// with them, and for a failed phase the findings come first in the message.
pub fn verdict(result: anyhow::Result<()>, findings: &[String]) -> anyhow::Result<()> {
    if findings.is_empty() {
        return result;
    }
    let text = findings.join("; ");
    match result {
        Ok(()) => Err(anyhow::anyhow!(text)),
        Err(e) => Err(e.context(text)),
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;

    const EV: &str = "low 0\nhigh 0\nmax 81\noom 2\noom_kill 2\noom_group_kill 0\n";

    #[test]
    fn parses_the_exact_key() {
        assert_eq!(oom_kill(EV), Some(2));
        assert_eq!(oom_kill("low 0\noom 5\noom_group_kill 7\n"), None);
        assert_eq!(oom_kill("oom_kill x\n"), None);
        assert_eq!(oom_kill(""), None);
    }

    #[test]
    fn ledger_reports_only_a_rise() {
        let mut l = Ledger::default();
        let ev = |n: u64| Reading::Events(format!("oom 0\noom_kill {n}\n"));
        l.record("router-a", "id1", &ev(0));
        l.record("router-a", "id1", &ev(0));
        assert!(l.take().is_empty());
        l.record("router-a", "id1", &ev(2));
        let f = l.take();
        assert_eq!(f.len(), 1);
        assert!(
            f[0].starts_with("router-a: OOM kill since the last check (oom_kill 0 -> 2;"),
            "{f:?}"
        );
        assert!(f[0].contains("oom 0 oom_kill 2"), "{f:?}");
        l.record("router-a", "id1", &ev(2));
        assert!(l.take().is_empty());
        l.record("router-a", "id1", &ev(3));
        assert!(l.take()[0].contains("oom_kill 2 -> 3"));
        // A restart resets the counter: a new count of 1 is a new kill.
        l.forget("id1");
        l.record("router-a", "id1", &ev(1));
        assert!(l.take()[0].contains("oom_kill 0 -> 1"));
        // Another container id has its own count.
        l.record("router-a", "id2", &ev(0));
        assert!(l.take().is_empty());
    }

    #[test]
    fn unreadable_and_keyless_are_findings() {
        let mut l = Ledger::default();
        l.record(
            "router-b",
            "i",
            &Reading::Unreadable("exec timed out after 30s".into()),
        );
        l.record("router-b", "i", &Reading::Events("low 0\n".into()));
        let f = l.take();
        assert!(
            f[0].starts_with("router-b: memory.events unreadable") && f[0].contains("30s"),
            "{f:?}"
        );
        assert!(f[1].starts_with("router-b: no oom_kill key"), "{f:?}");
        assert!(l.take().is_empty());
    }

    #[test]
    fn stopped_container_uses_docker_flag_once() {
        let mut l = Ledger::default();
        l.record("router-a", "i", &Reading::Stopped { oom_killed: false });
        assert!(l.take().is_empty());
        l.record("router-a", "i", &Reading::Stopped { oom_killed: true });
        assert!(l.take()[0].contains("State.OOMKilled"));
        l.record("router-a", "i", &Reading::Stopped { oom_killed: true });
        assert!(l.take().is_empty());
    }

    #[test]
    fn unread_names_the_held_router() {
        let read = vec!["router-a".to_string()];
        assert_eq!(unread(["router-a"], &read), Vec::<String>::new());
        let f = unread(["router-a", "router-b"], &read);
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("router-b: "));
    }

    #[test]
    fn verdict_cases() {
        assert!(verdict(Ok(()), &[]).is_ok());
        assert_eq!(
            verdict(Err(anyhow::anyhow!("boom")), &[])
                .unwrap_err()
                .to_string(),
            "boom"
        );
        let f = vec!["router-a: OOM kill".to_string()];
        let e = verdict(Ok(()), &f).unwrap_err();
        assert!(e.to_string().starts_with("router-a: "));
        let e = verdict(Err(anyhow::anyhow!("phase boom")), &f).unwrap_err();
        let text = format!("{e:#}");
        assert!(text.starts_with("router-a: OOM kill: phase boom"), "{text}");
    }
}
