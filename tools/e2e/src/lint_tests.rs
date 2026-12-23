//! The ratchet that keeps windows out of the phases (#2035, owner rule R1).
//!
//! A phase waits on typed events or REST state, never on a sleep or a log
//! regex. Phases not converted yet are counted per file in `log-allow.txt`
//! (`<file> <log-calls> <sleeps>`): a count may only go down. A new file, or a
//! new call in a listed file, fails here. `NOS_E2E_BLESS=1 cargo test -p
//! nos-e2e lint` rewrites the file after a conversion lowered a count.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use regex::Regex;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// `(log-regex calls, sleeps)` per source file of the harness.
fn scan() -> BTreeMap<String, (usize, usize)> {
    let log = Regex::new(
        r"\.(wait_new|wait|count|count_fresh|assert_quiet|assert_absent|assert_absent_after|assert_unchanged|matches_since)\(|\bstdout_count\(",
    )
    .unwrap();
    let sleep =
        Regex::new(r"tokio::time::sleep|std::thread::sleep|time\.sleep|\bsleep [0-9]").unwrap();
    let mut out = BTreeMap::new();
    let mut dirs = vec![root().join("src")];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
                continue;
            }
            let name = p
                .strip_prefix(root().join("src"))
                .unwrap()
                .to_string_lossy()
                .into_owned();
            // The harness core (the helpers themselves) and tests are not phases.
            let is_phase = name.starts_with("phases/")
                && p.extension().is_some_and(|x| x == "rs" || x == "py")
                && name != "phases/mod.rs"
                && name != "phases/order.rs";
            if !is_phase {
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            // `# pace: <why>` marks traffic pacing: the stimulus, not a wait (R4).
            let s = text
                .lines()
                .filter(|l| !l.contains("pace:"))
                .map(|l| sleep.find_iter(l).count())
                .sum::<usize>();
            let l = log.find_iter(&text).count();
            if l + s > 0 {
                out.insert(name, (l, s));
            }
        }
    }
    out
}

fn allowed() -> BTreeMap<String, (usize, usize)> {
    std::fs::read_to_string(root().join("log-allow.txt"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (
                f[0].to_string(),
                (f[1].parse().unwrap(), f[2].parse().unwrap()),
            )
        })
        .collect()
}

#[test]
fn log_and_sleep_counts_only_go_down() {
    let (now, allow) = (scan(), allowed());
    if std::env::var_os("NOS_E2E_BLESS").is_some() {
        let mut s = String::from(
            "# file log-calls sleeps: counts only go down (lint_tests.rs, #2035). Empty at the end of #2035.\n",
        );
        // Keep the written reason after the two counts (the owner rule: every line has one).
        let old = std::fs::read_to_string(root().join("log-allow.txt")).unwrap_or_default();
        let reason = |f: &str| {
            old.lines()
                .find(|l| l.split_whitespace().next() == Some(f))
                .map_or_else(String::new, |l| {
                    l.split_whitespace().skip(3).collect::<Vec<_>>().join(" ")
                })
        };
        for (f, (l, sl)) in &now {
            {
                use std::fmt::Write as _;
                let _ = writeln!(s, "{f} {l} {sl} {}", reason(f));
            }
        }
        std::fs::write(root().join("log-allow.txt"), s).unwrap();
        return;
    }
    let mut bad = Vec::new();
    for (f, (l, s)) in &now {
        let (al, asl) = allow.get(f).copied().unwrap_or((0, 0));
        if *l > al || *s > asl {
            bad.push(format!(
                "{f}: {l} log calls / {s} sleeps, allowed {al} / {asl}: wait on events or REST state (tools/e2e/CLAUDE.md)"
            ));
        }
        if *l < al || *s < asl {
            bad.push(format!(
                "{f}: now {l} / {s}, listed {al} / {asl}: lower log-allow.txt (NOS_E2E_BLESS=1)"
            ));
        }
    }
    for f in allow.keys().filter(|f| !now.contains_key(*f)) {
        bad.push(format!(
            "{f}: listed but has no calls: remove the line (NOS_E2E_BLESS=1)"
        ));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Whether `after` (the text after a tag's value) is `, "message")`: the tag's call has
/// nothing but its message literal left.
fn only_the_message_follows(after: &str) -> bool {
    let after = after.trim_start();
    let after = after.strip_prefix(',').unwrap_or(after).trim_start();
    if !after.starts_with('"') {
        return false;
    }
    let mut chars = after[1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => return after[i + 2..].trim_start().starts_with(')'),
            _ => {}
        }
    }
    false
}

/// The `file:line` of every `evt = "..."` in `text` that is not right before the message.
fn misplaced_tags(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find("evt = \"") {
        let start = from + at;
        from = start + 7;
        // A comment that mentions the tag is not a call.
        let line_start = text[..start].rfind('\n').map_or(0, |i| i + 1);
        if text[line_start..start].trim_start().starts_with("//") {
            continue;
        }
        let rest = &text[from..];
        let ok = rest
            .find('"')
            .is_some_and(|q| only_the_message_follows(&rest[q + 1..]));
        if !ok {
            out.push(text[..start].matches('\n').count() + 1);
        }
    }
    out
}

/// Every `evt = "name"` tag of a `tracing` call is its LAST field: the plain stdout
/// shows fields in order after the message, and phases read patterns like
/// `syslog connected server=c-tcp`; a tag in front would break them (#2035).
#[test]
fn evt_tag_is_the_last_field_of_its_call() {
    let root = root().join("../..");
    let skip = ["target", ".git", "tools", "node_modules", ".codegraph"];
    let mut bad = Vec::new();
    let mut dirs = vec![root.clone()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if p.is_dir() && !skip.contains(&name.as_str()) {
                dirs.push(p);
            } else if p.extension().is_some_and(|x| x == "rs")
                && p.to_string_lossy().contains("/src/")
            {
                let text = std::fs::read_to_string(&p).unwrap();
                for line in misplaced_tags(&text) {
                    bad.push(format!(
                        "{}:{line}",
                        p.strip_prefix(&root).unwrap().display()
                    ));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "evt must be the last field, right before the message literal: {}",
        bad.join(", ")
    );
}

#[test]
fn the_tag_lint_tells_last_from_first() {
    assert_eq!(
        misplaced_tags("info!(a = 1, evt = \"x\", \"m\");"),
        Vec::<usize>::new()
    );
    assert_eq!(
        misplaced_tags("info!(\n evt = \"x\",\n a = 1,\n \"m\");"),
        vec![2]
    );
    assert_eq!(
        misplaced_tags("// a tag: evt = \"x\", in a comment"),
        Vec::<usize>::new()
    );
}
