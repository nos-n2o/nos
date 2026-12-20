//! Run order of a group (#1763): units, skips and the shuffle. A unit is a
//! chain head plus every phase that `Requires` it (transitively); the runner
//! resets the lab before each unit, never inside one. `Requires` is read from
//! `docs/e2e-phases.md` (the table `doc_table_matches_registry` keeps in sync
//! with `phases::ALL`), so the doc stays the one place it is written.

use std::collections::HashSet;
use std::sync::OnceLock;

const DOC: &str = include_str!("../../../../docs/e2e-phases.md");

pub struct Row {
    pub phase: String,
    #[cfg_attr(not(test), allow(dead_code, reason = "read by the doc-table test"))]
    pub groups: Vec<String>,
    pub requires: Vec<String>,
    pub self_contained: bool,
}

/// The table rows of `docs/e2e-phases.md`: lines starting with ``| ` ``.
pub fn rows() -> Vec<Row> {
    let list = |cell: &str| -> Vec<String> {
        cell.split(',')
            .map(|s| s.trim().trim_matches('`').to_owned())
            .filter(|s| !s.is_empty() && s != "-" && s != "self-contained")
            .collect()
    };
    DOC.lines()
        .take_while(|l| !l.starts_with("## ")) // the phase table precedes every section
        .filter(|l| l.starts_with("| `"))
        .map(|l| {
            let cells: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
            assert_eq!(cells.len(), 5, "row needs 5 cells: {l}");
            Row {
                phase: cells[0].trim_matches('`').to_owned(),
                groups: list(cells[2]),
                requires: list(cells[3]),
                self_contained: cells[3] == "self-contained",
            }
        })
        .collect()
}

fn table() -> &'static [Row] {
    static ROWS: OnceLock<Vec<Row>> = OnceLock::new();
    ROWS.get_or_init(rows)
}

/// The phases `name` builds on, besides the lab of `up`/`established`.
pub fn requires(name: &str) -> Vec<&'static str> {
    table()
        .iter()
        .filter(|r| r.phase == name)
        .flat_map(|r| &r.requires)
        .map(String::as_str)
        .filter(|p| !matches!(*p, "up" | "established"))
        .collect()
}

/// Whether `name` starts its own routers.
pub fn self_contained(name: &str) -> bool {
    table().iter().any(|r| r.phase == name && r.self_contained)
}

/// `members` as units, in order of their first member: the leading
/// `up`/`established` first, then each phase with no `Requires` starts a unit
/// and every other joins the unit of what it requires (merging units when it
/// requires phases of several).
pub fn units<'a>(members: &[&'a str], req: impl Fn(&str) -> Vec<&'a str>) -> Vec<Vec<&'a str>> {
    let lead = members
        .iter()
        .take_while(|m| matches!(**m, "up" | "established"))
        .count();
    let mut units: Vec<Vec<&str>> = vec![members[..lead].to_vec()];
    for &m in &members[lead..] {
        let needs = req(m);
        let mut hits: Vec<usize> = (1..units.len())
            .filter(|&i| needs.iter().any(|n| units[i].contains(n)))
            .collect();
        match hits.first().copied() {
            None => units.push(vec![m]),
            Some(first) => {
                // Later units fold into the first one, in member order.
                while let Some(i) = hits.pop().filter(|i| *i != first) {
                    let moved = units.remove(i);
                    units[first].extend(moved);
                }
                units[first].push(m);
                let pos: HashSet<&str> = units[first].iter().copied().collect();
                units[first] = members
                    .iter()
                    .copied()
                    .filter(|p| pos.contains(p))
                    .collect();
            }
        }
    }
    units.retain(|u| !u.is_empty());
    units
}

/// One unit per phase (#2035, fixtures): each of `members` after the leading
/// `up`/`established` becomes `[its transitive Requires in member order.., itself]`,
/// so a dependent phase runs on its own lab and its chain head only builds the state
/// it needs (the head is a fixture). The leading unit comes first, as in [`units`].
pub fn independent_units<'a>(
    members: &[&'a str],
    req: impl Fn(&str) -> Vec<&'a str>,
) -> Vec<Vec<&'a str>> {
    let lead = members
        .iter()
        .take_while(|m| matches!(**m, "up" | "established"))
        .count();
    let mut out: Vec<Vec<&str>> = vec![members[..lead].to_vec()];
    for &m in &members[lead..] {
        let mut need: HashSet<&str> = HashSet::new();
        let mut todo = vec![m];
        while let Some(x) = todo.pop() {
            for r in req(x) {
                if need.insert(r) {
                    todo.push(r);
                }
            }
        }
        let mut unit: Vec<&str> = members[lead..]
            .iter()
            .copied()
            .filter(|p| need.contains(p))
            .collect();
        unit.push(m);
        out.push(unit);
    }
    out.retain(|u| !u.is_empty());
    out
}

/// `NOS_E2E_SHUFFLE`: unset or empty is today's order; else a seed (u64).
pub fn shuffle_seed(v: Option<&str>) -> anyhow::Result<Option<u64>> {
    match v.filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => s
            .parse()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("NOS_E2E_SHUFFLE={s}: expected a number")),
    }
}

/// Every unit but the first (`up`/`established`) in a seeded order: the same
/// seed gives the same order (xorshift64, no dependency).
pub fn shuffle<T>(units: &mut [T], seed: u64) {
    let mut x = seed.max(1);
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    // Fisher-Yates over units[1..].
    for i in (2..units.len()).rev() {
        let j = 1 + usize::try_from(next() % (i as u64)).unwrap_or(0);
        units.swap(i, j);
    }
}

/// Why `name` cannot run: a phase it requires failed or was skipped.
pub fn skip_reason(name: &str, req: &[&str], bad: &HashSet<String>) -> Option<String> {
    req.iter()
        .find(|r| bad.contains(**r))
        .map(|r| format!("SKIPPED (requires {r} failed): {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(m: &str) -> Vec<&'static str> {
        match m {
            "b" | "c" => vec!["a"],
            "d" => vec!["b"],
            "z" => vec!["x", "a"],
            _ => vec![],
        }
    }

    #[test]
    fn chains_stay_together() {
        let u = units(&["up", "established", "a", "x", "b", "y", "d"], req);
        assert_eq!(
            u,
            vec![
                vec!["up", "established"],
                vec!["a", "b", "d"],
                vec!["x"],
                vec!["y"]
            ]
        );
        // A phase that requires two units merges them, in member order.
        let u = units(&["up", "established", "a", "x", "b", "z"], req);
        assert_eq!(u, vec![vec!["up", "established"], vec!["a", "x", "b", "z"]]);
        // No leading up/established: the first unit is empty and dropped.
        assert_eq!(units(&["x", "a"], req), vec![vec!["x"], vec!["a"]]);
    }

    #[test]
    fn independent_units_repeat_the_chain_head_as_a_fixture() {
        let u = independent_units(&["up", "established", "a", "x", "b", "d"], req);
        assert_eq!(
            u,
            vec![
                vec!["up", "established"],
                vec!["a"],
                vec!["x"],
                vec!["a", "b"],
                vec!["a", "b", "d"],
            ]
        );
    }

    #[test]
    fn shuffle_is_seeded_and_keeps_the_first_unit() {
        let base: Vec<u32> = (0..10).collect();
        let (mut a, mut b, mut c) = (base.clone(), base.clone(), base.clone());
        shuffle(&mut a, 7);
        shuffle(&mut b, 7);
        shuffle(&mut c, 8);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, base);
        assert_eq!(a[0], 0);
        let mut sorted = a.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, base);
    }

    #[test]
    fn seed_variable() {
        assert_eq!(shuffle_seed(None).unwrap(), None);
        assert_eq!(shuffle_seed(Some("")).unwrap(), None);
        assert_eq!(shuffle_seed(Some("42")).unwrap(), Some(42));
        assert!(shuffle_seed(Some("x")).is_err());
    }

    #[test]
    fn skip_names_the_failed_requirement() {
        let bad: HashSet<String> = ["a".to_string()].into();
        assert_eq!(
            skip_reason("b", &["a"], &bad).unwrap(),
            "SKIPPED (requires a failed): b"
        );
        assert_eq!(skip_reason("x", &[], &bad), None);
    }

    /// Every CI group splits into units whose members all require only phases
    /// of their own unit, and `ospf`'s chain is one unit.
    #[test]
    fn ci_groups_split_into_closed_units() {
        for g in crate::phases::CI_GROUPS {
            let members = crate::phases::group(g).unwrap();
            for u in units(members, requires) {
                for m in &u {
                    for r in requires(m) {
                        assert!(
                            u.contains(&r),
                            "{g}: `{m}` needs `{r}` outside its unit {u:?}"
                        );
                    }
                }
            }
        }
        let u = units(crate::phases::group("ospf-resilience").unwrap(), requires);
        assert_eq!(u[1].len(), 7, "{u:?}");
        assert_eq!(u[1][0], "ospf");
    }
}
