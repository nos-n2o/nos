//! End-to-end verification against a real kernel: routers are real
//! `nos-watchdogd` containers, provisioned and observed only over their REST
//! API (see `router.rs`). Usage: `nos-e2e <phase|group|up|down|logs [n]|all>`.

// A test harness, not a daemon: the phase bodies are long, linear scripts over
// shared constants, so these pedantic lints only add noise.
#![allow(
    clippy::wildcard_imports,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::too_many_lines
)]

mod budget;
mod consts;
mod docker;
mod events;
#[cfg(test)]
mod fake_docker;
mod gnmi_client;
mod hrw;
mod lab;
#[cfg(test)]
mod lint_tests;
mod logd_mem;
mod logs;
mod modules;
mod oom;
#[cfg(test)]
mod oom_tests;
mod orchestrate;
mod phases;
mod poll;
mod rest;
mod router;
mod sshc;
mod timing;
mod world;

use std::future::Future;
use std::process::ExitCode;
use std::time::Duration;

use phases::order;
use world::World;

/// Replaces every entry of `phase_limit` (#1753).
const LIMIT_VAR: &str = "NOS_E2E_PHASE_TIMEOUT_SECS";

/// A stuck docker call in the failure dump must not hang the run.
const DUMP_LIMIT: Duration = Duration::from_secs(120);

/// A phase's result in keep-going mode.
struct Outcome<'a> {
    phase: &'a str,
    error: Option<String>,
    /// Not run: a phase it requires failed (#1763).
    skipped: Option<String>,
}

/// `NOS_E2E_KEEP_GOING=1` (the nightly only, #1294): run every phase, report at the end.
fn keep_going() -> bool {
    std::env::var("NOS_E2E_KEEP_GOING").as_deref() == Ok("1")
}

fn first_line(err: &str) -> String {
    err.lines().next().unwrap_or("").chars().take(200).collect()
}

/// `LIMIT_VAR`: unset, or a positive number of seconds.
fn parse_limit(var: Option<&str>) -> anyhow::Result<Option<u64>> {
    var.map(|v| match v.parse() {
        Ok(secs) if secs > 0 => Ok(secs),
        _ => Err(anyhow::anyhow!(
            "{LIMIT_VAR} must be a positive number of seconds, got '{v}'"
        )),
    })
    .transpose()
}

/// How long the phase `name` may run; `env` is `LIMIT_VAR`.
fn phase_limit(name: &str, env: Option<u64>) -> Duration {
    let default = match name {
        "evpn-l3-chunked" => 1800,
        _ => 900,
    };
    Duration::from_secs(env.unwrap_or(default))
}

/// `fut`, failed once `limit` passes. The dropped future runs no cleanup.
async fn bounded(
    name: &str,
    limit: Duration,
    fut: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    tokio::time::timeout(limit, fut).await.unwrap_or_else(|_| {
        Err(anyhow::anyhow!(
            "phase {name} timed out after {}s",
            limit.as_secs()
        ))
    })
}

/// One phase under its time limit, then its time line (#1771).
async fn run_phase(name: &str, w: &mut World, env: Option<u64>) -> anyhow::Result<()> {
    let _ = timing::take();
    let start = std::time::Instant::now();
    // Boxed: the future of all the phases is large.
    let phase = Box::pin(phases::run(name, w));
    let result = bounded(name, phase_limit(name, env), phase).await;
    // Outside the phase limit; a kill fails the phase (#1886).
    let result = oom::verdict(result, &w.check_oom().await);
    let took = start.elapsed();
    let strict = budget::fail_on_overrun(std::env::var("NOS_E2E_BUDGET_FAIL").ok().as_deref());
    let result = result.and_then(|()| budget::check(name, took, strict));
    eprintln!(
        "{}",
        timing::line(
            name,
            result.is_ok(),
            took,
            timing::take(),
            budget::budget(name)
        )
    );
    result
}

/// The failure log dump, given up after `DUMP_LIMIT`.
async fn bounded_dump(dump: impl Future<Output = ()>) {
    if tokio::time::timeout(DUMP_LIMIT, dump).await.is_err() {
        eprintln!(
            "[nos-e2e] docker log dump timed out after {}s",
            DUMP_LIMIT.as_secs()
        );
    }
}

/// `phase_start` tracks the unix second the running phase began. Fail-fast by
/// default (first error returns). With `keep_going` a phase error is recorded and
/// its docker logs dumped at once; only `up`/`established` stay fatal (nothing
/// later can run without the lab). The group runs as units (#1763): the lab is
/// reset before each, a phase whose requirement failed is skipped, and
/// `shuffle` (a seed) reorders the units.
async fn run_all<'a>(
    w: &mut World,
    names: &[&'a str],
    phase_start: &mut i32,
    keep_going: bool,
    n: usize,
    env: Option<u64>,
    shuffle: Option<u64>,
) -> anyhow::Result<Vec<Outcome<'a>>> {
    let mut outcomes = Vec::new();
    #[allow(clippy::redundant_closure, reason = "coerces the 'static output to 'a")]
    let mut units = order::units(names, |m| order::requires(m));
    if let Some(seed) = shuffle {
        order::shuffle(&mut units, seed);
        let heads: Vec<&str> = units.iter().filter_map(|u| u.first().copied()).collect();
        eprintln!("[nos-e2e] shuffle seed {seed}: {}", heads.join(" "));
    }
    // Failed or skipped: what a later phase of the same unit may require.
    let mut bad = std::collections::HashSet::new();
    // The reset cost of the group: the summary line `resets:` (#2035).
    let (mut resets, mut reset_ms) = (0u64, 0u128);
    for (i, unit) in units.iter().enumerate() {
        // #1763: every unit after `up`/`established` starts from their lab.
        if i > 0 {
            let start = std::time::Instant::now();
            let how = w.reset(order::self_contained(unit[0])).await?;
            eprintln!(
                "[nos-e2e] reset before {}: {how}, took {} ms",
                unit[0],
                start.elapsed().as_millis()
            );
            if how == "fresh lab" {
                resets += 1;
                reset_ms += start.elapsed().as_millis();
            }
        }
        for &name in unit {
            if let Some(why) = order::skip_reason(name, &order::requires(name), &bad) {
                eprintln!("[nos-e2e] phase {name} {why}");
                bad.insert(name.to_string());
                outcomes.push(Outcome {
                    phase: name,
                    error: None,
                    skipped: Some(why),
                });
                continue;
            }
            *phase_start = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i32::try_from(d.as_secs()).unwrap_or(0));
            match run_phase(name, w, env).await {
                Ok(()) => outcomes.push(Outcome {
                    phase: name,
                    error: None,
                    skipped: None,
                }),
                Err(e) if keep_going && !matches!(name, "up" | "established") => {
                    let err = format!("{e:#}");
                    eprintln!("[nos-e2e] phase {name} FAILED: {}", first_line(&err));
                    // The summary keeps 200 characters; the CI log needs the whole error (#1972).
                    eprintln!("[nos-e2e] phase {name} full error:\n{err}");
                    bounded_dump(w.dump_docker_logs(n, &err, *phase_start)).await;
                    // A failed or timed-out phase leaves what it set: a fresh lab next.
                    w.dock.set_tainted();
                    bad.insert(name.to_string());
                    outcomes.push(Outcome {
                        phase: name,
                        error: Some(err),
                        skipped: None,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        if i == 0 {
            // `up` itself is not a taint: the next unit starts on its lab.
            w.dock.take_taint();
        }
    }
    // Whole tenths of a second: no float cast (integer maths on a ms sum).
    let tenths = |ms: u128| ms / 100;
    let mean = reset_ms / u128::from(resets.max(1));
    eprintln!(
        "[nos-e2e] resets: {resets} fresh (total {}.{} s, mean {}.{} s)",
        tenths(reset_ms) / 10,
        tenths(reset_ms) % 10,
        tenths(mean) / 10,
        tenths(mean) % 10
    );
    Ok(outcomes)
}

/// The keep-going summary text and, when any phase failed, the group's error.
/// A failure after the first "may be a cascade": a failed phase skips its own
/// cleanup, so its leftovers are visible to every later phase.
fn summarize(group: &str, outcomes: &[Outcome]) -> (String, Option<anyhow::Error>) {
    use std::fmt::Write;
    let failed = outcomes.iter().filter(|o| o.error.is_some()).count();
    let skipped = outcomes.iter().filter(|o| o.skipped.is_some()).count();
    let mut text = format!(
        "[nos-e2e] {group} summary: {} run, {failed} failed, {skipped} skipped\n",
        outcomes.len() - skipped
    );
    let mut first: Option<(&str, &str)> = None;
    for o in outcomes {
        match &o.error {
            None if o.skipped.is_some() => {
                let _ = writeln!(text, "[nos-e2e]   SKIPPED {}", o.phase);
            }
            None => {
                let _ = writeln!(text, "[nos-e2e]   OK      {}", o.phase);
            }
            Some(e) => {
                let note = if first.is_some() {
                    "   (after an earlier failure: may be a cascade)"
                } else {
                    ""
                };
                let _ = writeln!(
                    text,
                    "[nos-e2e]   FAILED  {}: {}{note}",
                    o.phase,
                    first_line(e)
                );
                first.get_or_insert((o.phase, e));
            }
        }
    }
    let err = first
        .map(|(p, e)| anyhow::anyhow!("{failed} phase(s) failed, first {p}: {}", first_line(e)));
    (text, err)
}

/// The groups `nos-e2e all` runs: CI's matrix minus `pki-crl` (own job).
fn all_groups() -> impl Iterator<Item = &'static str> {
    phases::CI_GROUPS
        .iter()
        .copied()
        .filter(|g| *g != "pki-crl")
}

/// One self-contained group: dump the failing router's logs on error, tear down
/// either way (`VERIFY_E2E_KEEP=1` keeps the containers for `nos-e2e logs`).
async fn run_group(w: &mut World, group: &str, n: usize, env: Option<u64>) -> anyhow::Result<()> {
    // The standby-lab orchestrator (#2035): a fresh lab per unit, the next one booted
    // on a second slot meanwhile.
    if std::env::var("NOS_E2E_STANDBY").as_deref() == Ok("1") {
        return orchestrate::run(group).await;
    }
    let mut since = 0;
    let keep = keep_going();
    let names = phases::group(group).unwrap_or_default();
    let shuffle = order::shuffle_seed(std::env::var("NOS_E2E_SHUFFLE").ok().as_deref());
    let result = match shuffle {
        Ok(seed) => run_all(w, names, &mut since, keep, n, env, seed).await,
        Err(e) => Err(e),
    };
    if let Err(e) = &result {
        bounded_dump(w.dump_docker_logs(n, &format!("{e:#}"), since)).await;
    }
    let mut late = Vec::new();
    if std::env::var("VERIFY_E2E_KEEP").as_deref() != Ok("1") {
        w.down().await;
        // A kill recorded while the routers were removed fails the group.
        late = w.dock.take_oom();
    }
    let verdict = result.and_then(|outcomes| {
        if keep {
            let (text, err) = summarize(group, &outcomes);
            eprint!("{text}");
            if let Some(e) = err {
                return Err(e);
            }
        }
        Ok(())
    });
    oom::verdict(verdict, &late)
}

async fn dispatch(cmd: &str, n: usize, env: Option<u64>) -> anyhow::Result<()> {
    if cmd == "groups" {
        // No docker: `tools/ci/e2e-soak-area.sh` lists an area's shards with it.
        println!("{}", phases::CI_GROUPS.join("\n"));
        return Ok(());
    }
    let mut w = World::new().await?;
    match cmd {
        "down" => {
            w.down().await;
            Ok(())
        }
        "logs" => w.print_logs(n).await,
        "logd-mem" => logd_mem::run(&w).await,
        "mem-wave" => logd_mem::wave(&w).await,
        // #887: `all` = the CI groups in sequence, each on a fresh `up` (what CI
        // proves); one shared lab across every phase piles up stale log lines.
        "all" => {
            let keep = keep_going();
            let mut errs = Vec::new();
            for g in all_groups() {
                match run_group(&mut w, g, n, env).await {
                    Err(e) if keep => errs.push(format!("{g}: {e:#}")),
                    r => r?,
                }
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(anyhow::anyhow!("{}", errs.join("; ")))
            }
        }
        group if phases::group(group).is_some() => run_group(&mut w, group, n, env).await,
        // No log dump: the containers stay up for `nos-e2e logs`.
        phase => run_phase(phase, &mut w, env).await,
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!(
            "usage: nos-e2e <phase|{}|all|groups|up|down|logs [n]>",
            phases::CI_GROUPS.join("|")
        );
        return ExitCode::from(2);
    };
    let n = args.next().and_then(|s| s.parse().ok()).unwrap_or(200);
    let var = std::env::var_os(LIMIT_VAR).map(|v| v.to_string_lossy().into_owned());
    let env = match parse_limit(var.as_deref()) {
        Ok(env) => env,
        Err(e) => {
            eprintln!("[nos-e2e] {cmd}: FAILED: {e}");
            return ExitCode::from(2);
        }
    };
    match dispatch(&cmd, n, env).await {
        Ok(()) => {
            eprintln!("[nos-e2e] {cmd}: OK");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[nos-e2e] {cmd}: FAILED: {e:#}");
            modules::report_missing(&cmd);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o<'a>(phase: &'a str, error: Option<&str>) -> Outcome<'a> {
        Outcome {
            phase,
            error: error.map(String::from),
            skipped: None,
        }
    }

    #[test]
    fn skipped_is_neither_run_nor_failed() {
        let s = Outcome {
            phase: "b",
            error: None,
            skipped: Some("SKIPPED (requires a failed): b".into()),
        };
        let (t, e) = summarize("g", &[o("a", Some("x")), s]);
        assert!(t.contains("1 run, 1 failed, 1 skipped"), "{t}");
        assert!(t.contains("[nos-e2e]   SKIPPED b\n"), "{t}");
        assert_eq!(e.unwrap().to_string(), "1 phase(s) failed, first a: x");
    }

    #[test]
    fn all_ok() {
        let (t, e) = summarize("g", &[o("a", None), o("b", None)]);
        assert!(e.is_none() && !t.contains("FAILED") && t.contains("2 run, 0 failed"));
    }

    #[test]
    fn one_failure_keeps_first_line() {
        let (t, e) = summarize("g", &[o("a", None), o("b", Some("boom\nchain"))]);
        assert_eq!(e.unwrap().to_string(), "1 phase(s) failed, first b: boom");
        assert!(t.contains("FAILED  b: boom\n") && !t.contains("cascade"));
    }

    #[test]
    fn cascade_only_after_first() {
        let (t, e) = summarize("g", &[o("a", Some("x")), o("b", Some("y"))]);
        assert!(e
            .unwrap()
            .to_string()
            .contains("2 phase(s) failed, first a: x"));
        assert!(t.contains("FAILED  a: x\n"));
        assert!(t.contains("FAILED  b: y   (after an earlier failure: may be a cascade)"));
    }

    #[test]
    fn long_error_truncated() {
        let long = "z".repeat(500);
        let (t, _) = summarize("g", &[o("a", Some(&long))]);
        assert!(t.contains(&"z".repeat(200)) && !t.contains(&"z".repeat(201)));
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_fails_a_stuck_phase_at_its_limit() {
        let start = tokio::time::Instant::now();
        let e = bounded("x", Duration::from_mins(15), std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "phase x timed out after 900s");
        assert_eq!(start.elapsed(), Duration::from_mins(15));
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_keeps_the_phase_result() {
        let limit = Duration::from_secs(1);
        assert!(bounded("x", limit, async { Ok(()) }).await.is_ok());
        let e = bounded("x", limit, async { anyhow::bail!("boom") }).await;
        assert_eq!(e.unwrap_err().to_string(), "boom");
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_dump_is_given_up() {
        let start = tokio::time::Instant::now();
        bounded_dump(std::future::pending()).await;
        assert_eq!(start.elapsed(), DUMP_LIMIT);
    }

    #[test]
    fn phase_limits() {
        for (name, secs) in [("up", 900), ("evpn-l3-chunked", 1800)] {
            assert!(phases::ALL.contains(&name), "{name}");
            assert_eq!(phase_limit(name, None).as_secs(), secs, "{name}");
            assert_eq!(phase_limit(name, Some(7)).as_secs(), 7, "{name}");
        }
    }

    #[test]
    fn limit_variable() {
        assert_eq!(parse_limit(None).unwrap(), None);
        assert_eq!(parse_limit(Some("60")).unwrap(), Some(60));
        for bad in ["0", "", "-1", "1.5", "60s", "ten"] {
            let e = parse_limit(Some(bad)).unwrap_err().to_string();
            assert!(e.starts_with(LIMIT_VAR), "{e}");
            assert!(e.ends_with(&format!("got '{bad}'")), "{e}");
        }
    }

    /// `all` cannot drift from the phase list: every group resolves, and every
    /// phase of `ALL` is in some group of `all` or in the exempt `pki-crl`.
    #[test]
    fn all_groups_cover_every_phase() {
        let mut covered: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for g in all_groups().chain(["pki-crl"]) {
            covered.extend(
                phases::group(g)
                    .unwrap_or_else(|| panic!("group {g}"))
                    .iter()
                    .copied(),
            );
        }
        let orphans: Vec<&str> = phases::ALL
            .iter()
            .copied()
            .filter(|p| !covered.contains(p))
            .collect();
        assert_eq!(
            orphans,
            ["logd-memory", "config-mem"],
            "phases in no group (the memory probes are manual runs)"
        );
    }
}
