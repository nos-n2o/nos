//! Phase time budgets (#1771): `tools/e2e/budgets.txt`, sparse. A phase not
//! listed has `DEFAULT`; an overrun prints `OVER` in the phase line and fails
//! the phase only with `NOS_E2E_BUDGET_FAIL=1`.

use std::time::Duration;

pub const DEFAULT: Duration = Duration::from_secs(60);
const FILE: &str = include_str!("../budgets.txt");

/// `(phase, secs)` of every non-comment line.
fn entries(text: &str) -> impl Iterator<Item = Result<(&str, u64), String>> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| match l.split_whitespace().collect::<Vec<_>>()[..] {
            [name, secs] => secs
                .parse()
                .map(|s| (name, s))
                .map_err(|_| format!("budgets.txt: bad seconds in '{l}'")),
            _ => Err(format!("budgets.txt: expected '<phase> <secs>', got '{l}'")),
        })
}

pub fn budget(name: &str) -> Duration {
    entries(FILE)
        .flatten()
        .find(|(n, _)| *n == name)
        .map_or(DEFAULT, |(_, s)| Duration::from_secs(s))
}

/// `NOS_E2E_BUDGET_FAIL=1`: an overrun fails the phase.
pub fn fail_on_overrun(env: Option<&str>) -> bool {
    env == Some("1")
}

/// The overrun error when `strict` and `took` is over the budget.
pub fn check(name: &str, took: Duration, strict: bool) -> anyhow::Result<()> {
    let b = budget(name);
    if strict && took > b {
        anyhow::bail!(
            "phase {name} took {}s, budget {}s",
            took.as_secs(),
            b.as_secs()
        );
    }
    Ok(())
}

/// What is wrong with a budgets file: `all` is `phases::ALL`, `limit` the hang limit.
#[cfg(test)]
fn file_error(text: &str, all: &[&str], limit: impl Fn(&str) -> Duration) -> Option<String> {
    let mut last = None;
    for e in entries(text) {
        let (name, secs) = match e {
            Ok(x) => x,
            Err(e) => return Some(e),
        };
        let Some(at) = all.iter().position(|p| *p == name) else {
            return Some(format!("budgets.txt: `{name}` is not a phase"));
        };
        if last.is_some_and(|l| at <= l) {
            return Some(format!(
                "budgets.txt: `{name}` is out of phases::ALL order or listed twice"
            ));
        }
        last = Some(at);
        if secs <= DEFAULT.as_secs() {
            return Some(format!(
                "budgets.txt: `{name}` {secs}s is not above the default {}s: drop the line",
                DEFAULT.as_secs()
            ));
        }
        if Duration::from_secs(secs) > limit(name) {
            return Some(format!(
                "budgets.txt: `{name}` {secs}s is above its hang limit"
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[&str] = &["up", "ospf", "lacp"];
    fn lim(_: &str) -> Duration {
        Duration::from_mins(15)
    }

    #[test]
    fn the_file_is_in_sync_with_the_phases() {
        let limit = |n: &str| crate::phase_limit(n, None);
        assert_eq!(file_error(FILE, crate::phases::ALL, limit), None);
    }

    #[test]
    fn default_and_listed() {
        assert_eq!(budget("no-such-phase"), DEFAULT);
        assert_eq!(
            entries("# c\n\nospf 120\n").collect::<Vec<_>>(),
            [Ok(("ospf", 120))]
        );
    }

    #[test]
    fn file_errors() {
        assert_eq!(file_error("# only\nospf 61\nlacp 900\n", ALL, lim), None);
        for (text, why) in [
            ("nope 120", "is not a phase"),
            ("lacp 120\nospf 120", "out of phases::ALL order"),
            ("ospf 120\nospf 130", "listed twice"),
            ("ospf 60", "not above the default"),
            ("ospf 901", "above its hang limit"),
            ("ospf x", "bad seconds"),
            ("ospf", "expected '<phase> <secs>'"),
        ] {
            let got = file_error(text, ALL, lim).unwrap_or_default();
            assert!(got.contains(why), "{text}: {got}");
        }
    }

    #[test]
    fn overrun_fails_only_when_strict() {
        let over = DEFAULT + Duration::from_secs(1);
        assert!(check("no-such-phase", over, false).is_ok());
        let e = check("no-such-phase", over, true).unwrap_err().to_string();
        assert_eq!(e, "phase no-such-phase took 61s, budget 60s");
        assert!(check("no-such-phase", DEFAULT, true).is_ok());
        assert!(
            fail_on_overrun(Some("1")) && !fail_on_overrun(None) && !fail_on_overrun(Some("0"))
        );
    }
}
