//! The engine's mirror (#1777) and storm-control (#1778) source: per device
//! the chain-0 priorities 4 to 7 follow the plan. Same lock and link feed as
//! the ACL; filters stay on a stop or crash and are adopted on start.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nos_proto::schema::{MirrorDirection, StormAction};
use nos_proto::{MirrorStatus, StormStatus};
use tracing::{error, info, warn};

use super::{resolve, Engine};
use crate::compile::Compiled;
use crate::driver::{Direction, Driver, L2Filter};
use crate::l2::{mirror_counts, storm_counts, StormClass, PRIO_MIRROR, PRIO_SFLOW};
use crate::plan::{MirrorDest, MirrorPlan, Plan, SflowPlan, StormPlan};

type Key = (String, Direction, u16);

/// What a storm poll asks of `nos-interfaced`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StormActions {
    /// Ports whose `action shutdown` limit was hit: err-disable (source storm).
    pub disable: Vec<String>,
    /// Ports whose limit left the config: release.
    pub release: Vec<String>,
}

#[derive(Debug, Default)]
pub(super) struct State {
    storm: BTreeMap<String, StormPlan>,
    mirrors: Vec<MirrorPlan>,
    sflow: Option<SflowPlan>,
    /// What each priority holds; `None`: found at start, rewritten or
    /// removed by the next pass.
    held: BTreeMap<Key, (u32, Option<L2Filter>)>,
    /// Sessions whose destination is missing, logged once.
    pending: BTreeSet<String>,
    /// The drop count last seen per (device, prio).
    dropped: BTreeMap<(String, u16), u64>,
    /// Ports an `action shutdown` limit asked to err-disable, not yet sent.
    to_disable: BTreeSet<String>,
    /// Ports already asked.
    disabled: BTreeSet<String>,
}

impl State {
    pub(super) fn set_plan(&mut self, plan: &Plan) {
        self.storm.clone_from(&plan.storm);
        self.mirrors.clone_from(&plan.mirrors);
        self.sflow.clone_from(&plan.sflow);
    }
}

fn dirs(d: MirrorDirection) -> &'static [Direction] {
    match d {
        MirrorDirection::In => &[Direction::In],
        MirrorDirection::Out => &[Direction::Out],
        MirrorDirection::Both => &[Direction::In, Direction::Out],
    }
}

impl<D: Driver> Engine<D> {
    /// Adopts a previous run's mirror and storm filters of `name`.
    pub(super) fn sweep_l2(&mut self, name: &str, ifindex: u32) {
        for dir in Direction::BOTH {
            match self.driver.l2_prios(ifindex, dir) {
                Ok(prios) => {
                    for p in prios {
                        self.l2
                            .held
                            .insert((name.to_string(), dir, p), (ifindex, None));
                    }
                }
                Err(e) => warn!(interface = %name, error = %e, "could not read the mirror filters"),
            }
        }
    }

    /// The destination ifindex of `session`, if its device exists.
    fn dest_ifindex(&self, session: &str) -> Option<u32> {
        let plan = self.l2.mirrors.iter().find(|m| m.session == session)?;
        match &plan.dest {
            MirrorDest::Interface(n) => self.links.links.get(n).map(|l| l.ifindex),
            MirrorDest::Erspan => self
                .links
                .links
                .values()
                .find(|l| l.mirror_session.as_deref() == Some(session))
                .map(|l| l.ifindex),
        }
    }

    /// `acl` with the destinations of its rules' mirror sessions resolved.
    pub(super) fn with_mirrors(&self, acl: &Arc<Compiled>) -> Arc<Compiled> {
        if acl.rule_mirrors.iter().all(Option::is_none) {
            return acl.clone();
        }
        let mut c = (**acl).clone();
        c.mirror_dests = acl
            .rule_mirrors
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                let dest = self.dest_ifindex(s.as_deref()?)?;
                Some((u32::try_from(i).ok()?, dest))
            })
            .collect();
        Arc::new(c)
    }

    fn desired_l2(&mut self) -> BTreeMap<Key, (u32, L2Filter)> {
        let mut want: BTreeMap<Key, (u32, L2Filter)> = BTreeMap::new();
        for (dev, sp) in &self.l2.storm {
            let Some(link) = self.links.links.get(dev) else {
                continue;
            };
            let classes = [
                (sp.broadcast, StormClass::Broadcast),
                (sp.multicast, StormClass::Multicast4),
                (sp.multicast, StormClass::Multicast6),
            ];
            for (rate, class) in classes {
                if let Some(rate) = rate {
                    let burst = sp.burst.unwrap_or(rate);
                    want.insert(
                        (dev.clone(), Direction::In, class.prio()),
                        (link.ifindex, L2Filter::Storm { class, rate, burst }),
                    );
                }
            }
        }
        if let Some(sf) = &self.l2.sflow {
            for device in &sf.devices {
                let resolved = resolve(device, &self.links);
                if let Some(link) = resolved.ok().and_then(|n| self.links.links.get(&n)) {
                    want.insert(
                        (link.name.clone(), Direction::In, PRIO_SFLOW),
                        (link.ifindex, L2Filter::Sflow { rate: sf.rate }),
                    );
                }
            }
        }
        let mut dests: BTreeMap<Key, (u32, BTreeSet<u32>)> = BTreeMap::new();
        let mut pending = BTreeSet::new();
        for m in &self.l2.mirrors {
            let Some(dest) = self.dest_ifindex(&m.session) else {
                pending.insert(m.session.clone());
                continue;
            };
            for (device, direction) in &m.sources {
                let resolved = resolve(device, &self.links);
                let Some(link) = resolved.ok().and_then(|n| self.links.links.get(&n)) else {
                    continue;
                };
                for dir in dirs(*direction) {
                    dests
                        .entry((link.name.clone(), *dir, PRIO_MIRROR))
                        .or_insert_with(|| (link.ifindex, BTreeSet::new()))
                        .1
                        .insert(dest);
                }
            }
        }
        for (key, (ifindex, set)) in dests {
            want.insert(key, (ifindex, L2Filter::Mirror(set.into_iter().collect())));
        }
        for s in pending.difference(&self.l2.pending) {
            info!(session = %s, reason = "no destination device", "mirror pending");
        }
        self.l2.pending = pending;
        want
    }

    /// Holds the kernel to the plan: sets what differs, clears what is no
    /// longer wanted. A refused install is retried on the next pass.
    pub(super) fn apply_l2(&mut self) {
        if !self.links.known || !self.swept {
            return;
        }
        let links = &self.links.links;
        // A device that went away took its qdisc, and our filters, with it.
        self.l2
            .held
            .retain(|(dev, _, _), (ix, _)| links.get(dev).is_some_and(|l| l.ifindex == *ix));
        let want = self.desired_l2();
        let stale: Vec<Key> = self
            .l2
            .held
            .keys()
            .filter(|k| !want.contains_key(*k))
            .cloned()
            .collect();
        for key in stale {
            let (ix, _) = self.l2.held[&key];
            match self.driver.l2_set(ix, key.1, key.2, None) {
                Ok(()) => {
                    self.l2.held.remove(&key);
                    info!(interface = %key.0, direction = %key.1, prio = key.2, "l2 filter removed");
                }
                Err(e) => {
                    error!(interface = %key.0, prio = key.2, error = %e, "l2 filter not removed");
                }
            }
        }
        for (key, (ix, filter)) in want {
            let same = self
                .l2
                .held
                .get(&key)
                .is_some_and(|(i, f)| *i == ix && f.as_ref() == Some(&filter));
            if same {
                continue;
            }
            match self.driver.l2_set(ix, key.1, key.2, Some(&filter)) {
                Ok(()) => {
                    log_set(&key, &filter, &self.l2, &self.links);
                    self.l2.held.insert(key, (ix, Some(filter)));
                }
                Err(e) => {
                    error!(interface = %key.0, prio = key.2, error = %e, "l2 filter not applied");
                    self.l2.held.insert(key, (ix, None));
                }
            }
        }
    }

    /// Reads the storm drop counters (5 s poll while a limit exists): one log
    /// line per device and class with new drops; returns the ports whose
    /// `action shutdown` limit was hit, once each.
    pub fn poll_storm(&mut self) -> StormActions {
        let live: BTreeSet<&String> = self
            .l2
            .storm
            .values()
            .filter(|s| s.action == StormAction::Shutdown)
            .map(|s| &s.port)
            .collect();
        // A port err-disabled by a limit that left the config is released.
        let release: Vec<String> = self
            .l2
            .disabled
            .iter()
            .filter(|p| !live.contains(*p))
            .cloned()
            .collect();
        for p in &release {
            self.l2.disabled.remove(p);
        }
        let keys: Vec<(Key, u32)> = self
            .l2
            .held
            .iter()
            .filter(|(_, (_, f))| matches!(f, Some(L2Filter::Storm { .. })))
            .map(|(k, (ix, _))| (k.clone(), *ix))
            .collect();
        for ((dev, dir, prio), ix) in keys {
            let Ok(rows) = self.driver.l2_rows(ix, dir) else {
                continue;
            };
            let (_, dropped) = storm_counts(&rows, prio);
            let last = self.l2.dropped.insert((dev.clone(), prio), dropped);
            let new = dropped.saturating_sub(last.unwrap_or(0));
            if new == 0 {
                continue;
            }
            let class = StormClass::of_prio(prio).map_or("", StormClass::name);
            warn!(evt = "storm-control-limit-hit", interface = %dev, class = %class, dropped = new, "storm control limit hit");
            if let Some(sp) = self.l2.storm.get(&dev)
                && sp.action == StormAction::Shutdown
                && self.l2.disabled.insert(sp.port.clone())
            {
                self.l2.to_disable.insert(sp.port.clone());
            }
        }
        StormActions {
            disable: std::mem::take(&mut self.l2.to_disable)
                .into_iter()
                .collect(),
            release,
        }
    }

    /// Whether the storm poll has work: a limit is held, or a port is still
    /// err-disabled by one.
    pub fn has_storm(&self) -> bool {
        !self.l2.disabled.is_empty()
            || self
                .l2
                .held
                .values()
                .any(|(_, f)| matches!(f, Some(L2Filter::Storm { .. })))
    }

    /// Every storm limit with its counters.
    pub fn show_storm(&mut self) -> Vec<StormStatus> {
        let mut out = Vec::new();
        let held: Vec<(Key, u32, L2Filter)> = self
            .l2
            .held
            .iter()
            .filter_map(|(k, (ix, f))| match f {
                Some(f @ L2Filter::Storm { .. }) => Some((k.clone(), *ix, f.clone())),
                _ => None,
            })
            .collect();
        for ((dev, dir, prio), ix, filter) in held {
            let L2Filter::Storm { class, rate, burst } = filter else {
                continue;
            };
            let (matched, dropped) = match self.driver.l2_rows(ix, dir) {
                Ok(rows) => storm_counts(&rows, prio),
                Err(e) => {
                    warn!(interface = %dev, error = %e, "could not read the storm counters");
                    continue;
                }
            };
            let action = self
                .l2
                .storm
                .get(&dev)
                .map_or(StormAction::Drop, |s| s.action);
            out.push(StormStatus {
                device: dev,
                class: class.name().to_string(),
                rate_pps: rate,
                burst,
                action: match action {
                    StormAction::Drop => "drop",
                    StormAction::Shutdown => "shutdown",
                }
                .to_string(),
                matched,
                dropped,
            });
        }
        out
    }

    /// `(packets, bytes)` copied to `dest` from `ifindex` in `direction`.
    fn copied(&mut self, ifindex: u32, direction: MirrorDirection, dest: u32) -> (u64, u64) {
        let mut sum = (0, 0);
        for dir in dirs(direction) {
            let Ok(rows) = self.driver.l2_rows(ifindex, *dir) else {
                continue;
            };
            let (p, b) = mirror_counts(&rows).get(&dest).copied().unwrap_or_default();
            sum = (sum.0 + p, sum.1 + b);
        }
        sum
    }

    /// Every mirror session source with its counters.
    pub fn show_mirror(&mut self) -> Vec<MirrorStatus> {
        let mut out = Vec::new();
        let sessions = self.l2.mirrors.clone();
        for m in &sessions {
            let dest = self.dest_ifindex(&m.session);
            let dest_name = dest.and_then(|d| {
                self.links
                    .links
                    .values()
                    .find(|l| l.ifindex == d)
                    .map(|l| l.name.clone())
            });
            for (device, direction) in &m.sources {
                let resolved = resolve(device, &self.links);
                let link = resolved
                    .as_ref()
                    .ok()
                    .and_then(|n| self.links.links.get(n))
                    .cloned();
                let (source, mut packets, mut bytes) = match (&link, &resolved) {
                    (Some(l), _) => (l.name.clone(), 0, 0),
                    (None, Ok(n) | Err(n)) => (n.clone(), 0, 0),
                };
                let mut state = dest.is_none().then(|| "pending".to_string());
                if let (Some(l), Some(d)) = (&link, dest) {
                    if state.is_none()
                        && !self.l2.held.contains_key(&(
                            l.name.clone(),
                            dirs(*direction)[0],
                            PRIO_MIRROR,
                        ))
                    {
                        state = Some("pending".to_string());
                    }
                    (packets, bytes) = self.copied(l.ifindex, *direction, d);
                } else if state.is_none() {
                    state = Some("pending".to_string());
                }
                out.push(MirrorStatus {
                    session: m.session.clone(),
                    source,
                    direction: match direction {
                        MirrorDirection::In => "in",
                        MirrorDirection::Out => "out",
                        MirrorDirection::Both => "both",
                    }
                    .to_string(),
                    destination: dest_name.clone(),
                    state,
                    packets,
                    bytes,
                });
            }
        }
        out
    }
}

fn log_set(key: &Key, f: &L2Filter, st: &State, links: &crate::link_client::LinkTable) {
    match f {
        L2Filter::Storm { class, rate, burst } => {
            info!(evt = "storm-control-installed", interface = %key.0, class = %class.name(), rate_pps = rate, burst, "storm control installed");
        }
        L2Filter::Sflow { rate } => {
            info!(interface = %key.0, rate, "sflow sampling installed");
        }
        L2Filter::Mirror(dests) => {
            for m in &st.mirrors {
                let name = |ix: &u32| {
                    links
                        .links
                        .values()
                        .find(|l| l.ifindex == *ix)
                        .map(|l| l.name.as_str())
                };
                for d in dests {
                    if let Some(n) = name(d) {
                        info!(session = %m.session, source = %key.0, direction = %key.1, dest = %n, "mirror session installed");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "engine_l2_tests.rs"]
mod tests;
