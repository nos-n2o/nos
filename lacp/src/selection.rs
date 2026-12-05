//! Config-scoped Selection Logic (802.1AX §6.4.14, deliberately narrowed —
//! see below). Pure, no I/O.
//!
//! Real 802.1AX Selection Logic *discovers* aggregate membership from
//! scratch, purely from which ports observe a consistent partner system-id
//! and key across an arbitrary pool of candidate ports. This crate doesn't
//! need that: a `PortAggregate`'s member set is already a config-defined,
//! operator-fixed reference (`Interface.port_aggregate`), and the
//! underlying kernel bond device is already fixed by `nos-interfaced`
//! independent of LACP. So this only ever compares ports already belonging
//! to the *same configured* aggregate — its job is to confirm the wire
//! agrees with what was configured (a consistent partner across every
//! currently-`Current` member), not to discover membership from the wire.
//! This is the deliberate, permanent v1 design, not a temporary cut.

use std::collections::HashSet;

/// One member port's current standing within its aggregate, as input to
/// [`select`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortCandidate {
    pub interface: String,
    /// Whether this port's Receive Machine is currently `Current` — a port
    /// that isn't is never selected, regardless of stale partner info it
    /// may still be holding.
    pub current: bool,
    pub partner_system_id: [u8; 6],
    pub partner_key: u16,
    /// The partner's `Actor_State.Aggregation` is clear: it treats this link as
    /// Individual, so the port is neither selected nor counted as a vote.
    pub partner_individual: bool,
    /// This port's own advertised Actor Port Priority and number (lower wins
    /// the tie-break in [`select`]).
    pub actor_port_priority: u16,
    pub actor_port_number: u16,
    /// Our Actor System ID (priority, MAC) and the partner's: the lower one
    /// decides which links stay active under a limit (802.1AX §6.4.14, #1822).
    pub actor_system: (u16, [u8; 6]),
    pub partner_system_priority: u16,
    /// The partner's own Port Priority and number for this link.
    pub partner_port_priority: u16,
    pub partner_port_number: u16,
}

/// [`select`]'s verdict: ports in neither set are unselected.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Selected {
    pub selected: HashSet<String>,
    /// Eligible ports held back by `max-links`.
    pub standby: HashSet<String>,
}

/// Picks the ports that should be `Selected`: every `current` port whose
/// partner (system-id, key) matches the aggregate's most common such pair
/// among its `current` ports (a basic split-detection; ports outside that
/// group are unselected, not standby). A tie between equally large groups
/// goes to the group holding the port with the lowest (actor port priority,
/// actor port number).
///
/// `max_links` caps the winning group (clamped to at least 1; `None` = no
/// cap): ports in `prev_selected` that are still eligible keep their place
/// first (no pre-emption, `ad_select=stable`), then the rest in
/// (priority, number) order; the remainder is standby. Pass an empty
/// `prev_selected` for strict priority order (always pre-empting).
#[allow(clippy::implicit_hasher)] // always the default hasher
pub fn select(
    all: &[PortCandidate],
    max_links: Option<u16>,
    prev_selected: &HashSet<String>,
) -> Selected {
    let mut group = winning_group(all);
    // §6.4.14: the system with the lower System ID (priority, then MAC)
    // decides; equal IDs go to us. When the partner is lower, its port order wins.
    let partner_decides = group
        .first()
        .is_some_and(|c| (c.partner_system_priority, c.partner_system_id) < c.actor_system);
    group.sort_by_key(|c| {
        let (priority, number) = if partner_decides {
            (c.partner_port_priority, c.partner_port_number)
        } else {
            (c.actor_port_priority, c.actor_port_number)
        };
        (!prev_selected.contains(&c.interface), priority, number)
    });
    let cap = max_links.map_or(usize::MAX, |m| usize::from(m.max(1)));
    let mut out = Selected::default();
    for (i, c) in group.into_iter().enumerate() {
        if i < cap {
            out.selected.insert(c.interface.clone());
        } else {
            out.standby.insert(c.interface.clone());
        }
    }
    out
}

fn winning_group(all: &[PortCandidate]) -> Vec<&PortCandidate> {
    // An Individual partner port is out before partner groups are counted.
    let candidates: Vec<&PortCandidate> = all.iter().filter(|c| !c.partner_individual).collect();
    let mut counts: Vec<([u8; 6], u16, usize)> = Vec::new();
    for c in candidates.iter().filter(|c| c.current) {
        let key = (c.partner_system_id, c.partner_key);
        match counts.iter_mut().find(|(sys, k, _)| (*sys, *k) == key) {
            Some((_, _, n)) => *n += 1,
            None => counts.push((key.0, key.1, 1)),
        }
    }
    let Some(&(_, _, best)) = counts.iter().max_by_key(|(_, _, n)| *n) else {
        return Vec::new();
    };
    let rank = |system: [u8; 6], key: u16| {
        candidates
            .iter()
            .filter(|c| c.current && (c.partner_system_id, c.partner_key) == (system, key))
            .map(|c| (c.actor_port_priority, c.actor_port_number))
            .min()
    };
    let &(winning_system, winning_key, _) = counts
        .iter()
        .filter(|(_, _, n)| *n == best)
        .min_by_key(|(s, k, _)| rank(*s, *k))
        .expect("a group of the best size exists");
    candidates
        .iter()
        .filter(|c| {
            c.current && c.partner_system_id == winning_system && c.partner_key == winning_key
        })
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{select as select_capped, *};

    fn select(c: &[PortCandidate]) -> HashSet<String> {
        select_capped(c, None, &HashSet::new()).selected
    }

    fn set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| (*n).to_string()).collect()
    }

    /// Ports eth1..eth4 agreeing on one partner, priorities by number.
    fn four() -> Vec<PortCandidate> {
        (1..=4u16)
            .map(|n| with_port(candidate(&format!("eth{n}"), true, 1, 1), 100, n))
            .collect()
    }

    #[test]
    fn cap_fills_by_priority_and_rest_is_standby() {
        let r = select_capped(&four(), Some(2), &HashSet::new());
        assert_eq!(r.selected, set(&["eth1", "eth2"]));
        assert_eq!(r.standby, set(&["eth3", "eth4"]));
        assert_eq!(
            select_capped(&four(), None, &HashSet::new()).standby.len(),
            0
        );
        assert_eq!(
            select_capped(&four(), Some(0), &HashSet::new())
                .selected
                .len(),
            1
        );
        assert_eq!(
            select_capped(&four(), Some(9), &HashSet::new())
                .selected
                .len(),
            4
        );
    }

    #[test]
    fn standby_is_promoted_on_failure_without_preemption() {
        let mut c = four();
        let prev = set(&["eth1", "eth2"]);
        c[0].current = false; // eth1 fails
        let r = select_capped(&c, Some(2), &prev);
        assert_eq!(r.selected, set(&["eth2", "eth3"]));
        // eth1 returns: eth3 keeps the slot although eth1 ranks better.
        c[0].current = true;
        let r = select_capped(&c, Some(2), &r.selected);
        assert_eq!(r.selected, set(&["eth2", "eth3"]));
        assert_eq!(r.standby, set(&["eth1", "eth4"]));
        // Empty prev gives strict priority order.
        let r = select_capped(&c, Some(2), &HashSet::new());
        assert_eq!(r.selected, set(&["eth1", "eth2"]));
    }

    #[test]
    fn cap_lowered_and_raised() {
        let r = select_capped(&four(), Some(3), &HashSet::new());
        let r = select_capped(&four(), Some(1), &r.selected);
        assert_eq!(r.selected, set(&["eth1"]));
        let r = select_capped(&four(), Some(3), &r.selected);
        assert_eq!(r.selected, set(&["eth1", "eth2", "eth3"]));
    }

    #[test]
    fn minority_group_is_unselected_not_standby() {
        let mut c = four();
        c[3] = candidate("eth4", true, 9, 9);
        let r = select_capped(&c, Some(2), &HashSet::new());
        assert!(!r.standby.contains("eth4") && !r.selected.contains("eth4"));
        assert_eq!(r.standby, set(&["eth3"]));
    }

    fn candidate(interface: &str, current: bool, system: u8, key: u16) -> PortCandidate {
        PortCandidate {
            interface: interface.to_string(),
            current,
            partner_system_id: [0, 0, 0, 0, 0, system],
            partner_key: key,
            partner_individual: false,
            actor_port_priority: 32768,
            actor_port_number: 1,
            actor_system: (32768, [0; 6]),
            partner_system_priority: 32768,
            partner_port_priority: 32768,
            partner_port_number: 1,
        }
    }

    /// #1822: with a lower partner System ID its port order picks the active links.
    #[test]
    fn lower_partner_system_id_orders_the_links() {
        // Actor order eth3, eth2, eth1 (by priority); partner order eth1, eth2, eth3.
        let ports = |actor: (u16, [u8; 6]), partner_prio: u16| -> Vec<PortCandidate> {
            (1..=3u16)
                .map(|n| PortCandidate {
                    actor_system: actor,
                    partner_system_priority: partner_prio,
                    partner_port_priority: 100,
                    partner_port_number: n,
                    ..with_port(candidate(&format!("eth{n}"), true, 1, 1), 100 - n, n)
                })
                .collect()
        };
        let two = |c: &[PortCandidate]| select_capped(c, Some(2), &HashSet::new()).selected;
        // Partner priority 100 beats ours (32768): the partner order wins.
        assert_eq!(two(&ports((32768, [0; 6]), 100)), set(&["eth1", "eth2"]));
        // We are lower: our order (eth3, eth2) wins.
        assert_eq!(two(&ports((1, [0; 6]), 100)), set(&["eth2", "eth3"]));
        // Equal priority, partner MAC lower... here equal MACs: actor decides.
        assert_eq!(two(&ports((100, [0; 6]), 100)), set(&["eth2", "eth3"]));
    }

    fn with_port(mut c: PortCandidate, priority: u16, number: u16) -> PortCandidate {
        c.actor_port_priority = priority;
        c.actor_port_number = number;
        c
    }

    #[test]
    fn tie_goes_to_lowest_port_priority_then_number() {
        let split = |p1, n1, p2, n2| {
            select(&[
                with_port(candidate("eth1", true, 1, 1), p1, n1),
                with_port(candidate("eth2", true, 2, 2), p2, n2),
            ])
        };
        assert_eq!(split(200, 1, 100, 2), HashSet::from(["eth2".to_string()]));
        assert_eq!(split(100, 1, 200, 2), HashSet::from(["eth1".to_string()]));
        assert_eq!(split(100, 2, 100, 1), HashSet::from(["eth2".to_string()]));
    }

    #[test]
    fn majority_beats_port_priority() {
        let selected = select(&[
            with_port(candidate("eth1", true, 1, 1), 1, 1),
            with_port(candidate("eth2", true, 2, 2), 9, 2),
            with_port(candidate("eth3", true, 2, 2), 9, 3),
        ]);
        assert_eq!(
            selected,
            HashSet::from(["eth2".to_string(), "eth3".to_string()])
        );
    }

    #[test]
    fn individual_partner_is_excluded_and_does_not_vote() {
        let ind = |name, sys| PortCandidate {
            partner_individual: true,
            ..candidate(name, true, sys, 1)
        };
        // Two individual ports (same partner) would outvote the one normal port.
        let selected = select(&[
            candidate("eth1", true, 1, 1),
            ind("eth2", 2),
            ind("eth3", 2),
        ]);
        assert_eq!(selected, HashSet::from(["eth1".to_string()]));
        // All individual: nothing selected.
        assert!(select(&[ind("eth1", 1), ind("eth2", 1)]).is_empty());
    }

    #[test]
    fn no_current_ports_selects_nothing() {
        let candidates = vec![
            candidate("eth1", false, 1, 1),
            candidate("eth2", false, 1, 1),
        ];
        assert!(select(&candidates).is_empty());
    }

    #[test]
    fn agreeing_current_ports_are_all_selected() {
        let candidates = vec![candidate("eth1", true, 1, 1), candidate("eth2", true, 1, 1)];
        let selected = select(&candidates);
        assert_eq!(selected.len(), 2);
        assert!(selected.contains("eth1"));
        assert!(selected.contains("eth2"));
    }

    #[test]
    fn disagreeing_port_is_excluded() {
        let candidates = vec![
            candidate("eth1", true, 1, 1),
            candidate("eth2", true, 1, 1),
            candidate("eth3", true, 9, 9),
        ];
        let selected = select(&candidates);
        assert_eq!(selected.len(), 2);
        assert!(!selected.contains("eth3"));
    }

    #[test]
    fn non_current_port_is_never_selected_even_if_it_agrees() {
        let candidates = vec![
            candidate("eth1", true, 1, 1),
            candidate("eth2", false, 1, 1),
        ];
        let selected = select(&candidates);
        assert_eq!(selected, HashSet::from(["eth1".to_string()]));
    }
}
