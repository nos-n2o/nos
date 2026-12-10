//! Keeps the prose that lists the roles and daemons in step with `nos_proto::Role` (#1717).
//! A new `Role` variant fails these tests until the docs name it.

use nos_proto::Role;
use std::collections::BTreeSet;

const ROOT: &str = include_str!("../../../CLAUDE.md");
const IPC_SECURITY: &str = include_str!("../../../docs/architecture/ipc-security.md");
const SUPERVISION: &str = include_str!("../../../docs/architecture/supervision.md");

/// Process names `nos-watchdogd` spawns: every daemon role but itself.
fn spawned() -> Vec<(Role, String)> {
    Role::ALL
        .into_iter()
        .filter(|r| r.is_daemon() && *r != Role::Watchdog)
        .map(|r| (r, format!("nos-{}", r.as_str())))
        .collect()
}

fn check(misses: &[String]) {
    assert!(
        misses.is_empty(),
        "docs out of sync:\n{}",
        misses.join("\n")
    );
}

#[test]
fn ipc_security_names_every_role() {
    let bullet = IPC_SECURITY
        .lines()
        .find(|l| l.starts_with("- **Identity.**"))
        .expect("ipc-security.md has no `- **Identity.**` bullet");
    let list = bullet
        .split_once("`nos_proto::Role`:")
        .and_then(|(_, rest)| rest.split_once(')'))
        .expect("Identity bullet has no `nos_proto::Role`: ...) list")
        .0;
    let named: BTreeSet<&str> = list.split('`').skip(1).step_by(2).collect();
    let roles: BTreeSet<&str> = Role::ALL.iter().map(|r| r.as_str()).collect();
    let mut misses = Vec::new();
    for r in roles.difference(&named) {
        misses.push(format!(
            "docs/architecture/ipc-security.md Identity bullet has no `{r}` (Role::ALL): add it"
        ));
    }
    for n in named.difference(&roles) {
        misses.push(format!(
            "docs/architecture/ipc-security.md Identity bullet names `{n}`, which is not a Role in proto/src/broker.rs"
        ));
    }
    check(&misses);
}

#[test]
fn supervision_md_names_every_daemon() {
    let misses: Vec<String> = spawned()
        .into_iter()
        .filter(|(_, p)| !SUPERVISION.contains(&format!("`{p}`")))
        .map(|(r, p)| {
            format!(
                "docs/architecture/supervision.md has no mention of `{p}` (Role::{r:?}). Add it to the doc (a new Role means a new supervised daemon)."
            )
        })
        .collect();
    check(&misses);
}

#[test]
fn root_claude_md_supervision_bullet_names_every_daemon() {
    let bullet = ROOT
        .lines()
        .find(|l| l.contains("nos-watchdogd") && l.contains("supervises everything"))
        .expect("CLAUDE.md has no bullet with `nos-watchdogd` and `supervises everything`");
    // `configd` is always started and drawn in the process-model diagram.
    let misses: Vec<String> = spawned()
        .into_iter()
        .filter(|(r, p)| *r != Role::Configd && !bullet.contains(&format!("`{p}`")))
        .map(|(r, p)| {
            format!(
                "CLAUDE.md supervision bullet has no mention of `{p}` (Role::{r:?}). Add it to the doc."
            )
        })
        .collect();
    check(&misses);
}
