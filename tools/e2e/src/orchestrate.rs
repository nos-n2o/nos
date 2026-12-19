//! The standby-lab orchestrator (#2035). A fresh lab per unit costs about 10 s (down,
//! up, ready); this hides it. Two lab slots alternate: while unit N runs on one, the
//! next unit's lab (`up` + `established`) boots on the other, but ONLY when neither
//! unit has a timer check (`phases::is_timer`), so no boot ever runs during a timer
//! measurement. The old lab is removed in the background (also not during a timer unit).
//!
//! Each step is its own `nos-e2e` process (`NOS_E2E_LAB=<slot>`), because the lab id is
//! process-wide; the labs keep their state in containers, so a later process attaches
//! to what an earlier one built (the `up`, `established`, `<phase>` CLI chain).
//!
//! Enabled by `NOS_E2E_STANDBY=1` for a group run; `NOS_E2E_STANDBY_LAB=<k>` picks the
//! second slot (default: the next one, wrapping at `lab::LABS`).

use std::process::ExitStatus;
use std::time::Instant;

use crate::phases::{self, order};

/// One `nos-e2e <args>` child on lab `slot`.
#[allow(
    clippy::disallowed_types,
    reason = "the orchestrator re-runs this harness binary on a second lab slot; the lab id is process-wide"
)]
async fn child(slot: u8, args: &[&str]) -> anyhow::Result<ExitStatus> {
    let exe = std::env::current_exe()?;
    let status = tokio::process::Command::new(exe)
        .args(args)
        .env("NOS_E2E_LAB", slot.to_string())
        // The child runs one step: no nested orchestration, no fresh-lab reset of its own.
        .env_remove("NOS_E2E_STANDBY")
        .env_remove("NOS_E2E_FRESH")
        .status()
        .await?;
    Ok(status)
}

/// Boots a lab for a unit: `up` and `established`, unless the unit starts its own routers.
async fn prepare(slot: u8, self_contained: bool) -> anyhow::Result<()> {
    if self_contained {
        return Ok(());
    }
    for step in ["up", "established"] {
        let s = child(slot, &[step]).await?;
        anyhow::ensure!(s.success(), "lab {slot}: {step} failed");
    }
    Ok(())
}

/// The other slot.
fn other(slot: u8, standby: Option<u8>) -> u8 {
    standby.unwrap_or((slot + 1) % crate::lab::LABS)
}

/// Whether the standby lab for `next` may boot while `cur` runs: no timer phase in either.
pub fn standby_allowed(cur: &[&str], next: &[&str]) -> bool {
    !cur.iter().chain(next).any(|p| phases::is_timer(p))
}

/// Runs `group` as units over two lab slots; returns the per-phase outcomes' summary error.
pub async fn run(group: &str) -> anyhow::Result<()> {
    let names = phases::group(group).unwrap_or_default();
    let seed = order::shuffle_seed(std::env::var("NOS_E2E_SHUFFLE").ok().as_deref())?;
    // `NOS_E2E_FIXTURES=1`: every phase on its own lab, its `Requires` chain run as its
    // fixture first (a chain head repeats per dependent). Default: a chain is one unit.
    #[allow(clippy::redundant_closure, reason = "coerces the 'static output")]
    let mut units = if std::env::var("NOS_E2E_FIXTURES").as_deref() == Ok("1") {
        order::independent_units(names, |m| order::requires(m))
    } else {
        order::units(names, |m| order::requires(m))
    };
    if let Some(seed) = seed {
        order::shuffle(&mut units, seed);
    }
    // The leading `up`/`established` unit is each lab's own preparation here.
    let work: Vec<Vec<&str>> = units
        .into_iter()
        .map(|u| {
            u.into_iter()
                .filter(|p| !matches!(*p, "up" | "established"))
                .collect::<Vec<_>>()
        })
        .filter(|u| !u.is_empty())
        .collect();
    let slot0 = crate::lab::lab();
    let standby = std::env::var("NOS_E2E_STANDBY_LAB")
        .ok()
        .and_then(|v| v.parse::<u8>().ok());
    let slots = [slot0, other(slot0, standby)];
    anyhow::ensure!(slots[0] != slots[1], "the two lab slots must differ");

    let (mut bad, mut failed): (std::collections::HashSet<String>, Vec<String>) =
        (std::collections::HashSet::new(), Vec::new());
    let mut waits_ms = 0u128;
    let mut cur = 0usize;
    // A lab already booted for the coming unit (by the standby step).
    let mut booted: Option<tokio::task::JoinHandle<anyhow::Result<()>>> = None;
    // The background `down` of the lab the last unit used.
    let mut down: Option<tokio::task::JoinHandle<()>> = None;

    for (i, unit) in work.iter().enumerate() {
        let slot = slots[cur];
        let self_contained = order::self_contained(unit[0]);
        let timer = unit.iter().any(|p| phases::is_timer(p));
        let t = Instant::now();
        if let Some(h) = booted.take() {
            h.await??;
        } else {
            if let Some(d) = down.take() {
                d.await?;
            }
            prepare(slot, self_contained).await?;
        }
        // No background removal while a timer check runs.
        if timer && let Some(d) = down.take() {
            d.await?;
        }
        waits_ms += t.elapsed().as_millis();
        // Standby: the next unit's lab boots on the other slot meanwhile.
        if let Some(next) = work.get(i + 1)
            && standby_allowed(unit, next)
        {
            let (s2, sc) = (slots[1 - cur], order::self_contained(next[0]));
            if let Some(d) = down.take() {
                d.await?;
            }
            booted = Some(tokio::spawn(async move { prepare(s2, sc).await }));
        }
        for &name in unit {
            if let Some(why) = order::skip_reason(name, &order::requires(name), &bad) {
                eprintln!("[nos-e2e] phase {name} {why}");
                bad.insert(name.to_string());
                continue;
            }
            let s = child(slot, &[name]).await?;
            if !s.success() {
                eprintln!("[nos-e2e] phase {name} FAILED on lab {slot}");
                let _ = child(slot, &["logs", "300"]).await;
                bad.insert(name.to_string());
                failed.push(name.to_string());
            }
        }
        // The used lab goes away in the background (before its slot is next booted).
        let s_down = slot;
        down = Some(tokio::spawn(async move {
            let _ = child(s_down, &["down"]).await;
        }));
        cur = 1 - cur;
    }
    if let Some(h) = booted.take() {
        let _ = h.await;
    }
    if let Some(d) = down.take() {
        let _ = d.await;
    }
    let tenths = waits_ms / 100;
    eprintln!(
        "[nos-e2e] resets: {} units, waited {}.{} s for a lab (standby hides the rest)",
        work.len(),
        tenths / 10,
        tenths % 10
    );
    anyhow::ensure!(
        failed.is_empty(),
        "{} phase(s) failed, first {}",
        failed.len(),
        failed[0]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timer_phase_on_either_side_blocks_the_standby_boot() {
        assert!(standby_allowed(&["ping", "events"], &["reconnect"]));
        assert!(!standby_allowed(&["ping"], &["bfd"]));
        assert!(!standby_allowed(&["bfd"], &["ping"]));
    }

    #[test]
    fn the_second_slot_wraps_and_can_be_picked() {
        assert_eq!(other(0, None), 1);
        assert_eq!(other(2, None), 0);
        assert_eq!(other(0, Some(2)), 2);
    }
}
