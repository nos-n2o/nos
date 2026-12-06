//! The per-port MAC limit (#1779). The kernel has only a per-bridge limit
//! (`IFLA_BR_FDB_MAX_LEARNED`), so `nos-interfaced` counts: every tick the
//! dynamic entries of each limited bridge port are counted from an
//! `AF_BRIDGE` dump (`bridge_fdb`, the same primitive as `show fdb`). At the
//! limit learning goes off (`log`), plus `locked` for `drop`: known sources
//! keep forwarding, unknown ones are flooded (`log`) or dropped (`drop`).
//! Below the limit again (entries age out, `clear fdb`) the flags return.
//! `shutdown` err-disables the port (source `mac`) and holds it until the
//! limit leaves the config.
//!
//! ponytail: a poll (`TICK`), not `RTNLGRP_NEIGH` events: a burst of new
//! sources between two ticks can overshoot the limit by what arrives in
//! `TICK`. Upgrade path: a neighbour-event subscription (`links.rs` shape).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use nos_proto::{ErrDisableSource, MacLimitAction};
use tokio::sync::{watch, RwLock};
use tracing::{info, warn};

use crate::driver::{BridgePortRef, InterfaceDriver};
use crate::state::{Interfaces, MacTarget};

/// How often the dynamic entries are counted while any limit is configured.
pub const TICK: Duration = Duration::from_millis(200);

/// What one tick does to one port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing changes.
    Hold,
    /// The limit is reached: learning off.
    Cut,
    /// Below the limit again: learning back on.
    Restore,
}

/// The pure state machine: `cut` is whether the port is cut now.
pub fn decide(count: usize, limit: u32, cut: bool) -> Step {
    let limit = limit as usize;
    match (cut, count >= limit) {
        (false, true) => Step::Cut,
        (true, false) => Step::Restore,
        _ => Step::Hold,
    }
}

type Key = (String, bool, String, String);

fn key(t: &MacTarget) -> Key {
    (
        t.port.name.clone(),
        t.port.aggregate,
        format!("{:?}", t.port.tag),
        t.domain.clone(),
    )
}

/// Runs until `shutdown` fires.
pub async fn run(
    interfaces: Arc<RwLock<Interfaces>>,
    driver: Arc<dyn InterfaceDriver>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cut: HashMap<Key, MacTarget> = HashMap::new();
    while !*shutdown.borrow() {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => break,
        }
        let targets = interfaces.read().await.mac_limit_targets();
        pass(&interfaces, &*driver, &targets, &mut cut).await;
    }
}

/// One tick over `targets`; `cut` remembers the ports held cut.
#[allow(clippy::implicit_hasher, reason = "the run loop owns the one map")]
pub async fn pass(
    interfaces: &RwLock<Interfaces>,
    driver: &dyn InterfaceDriver,
    targets: &[MacTarget],
    cut: &mut HashMap<Key, MacTarget>,
) {
    // A limit that left the config: give the port back.
    let live: BTreeSet<Key> = targets.iter().map(key).collect();
    let gone: Vec<Key> = cut.keys().filter(|k| !live.contains(*k)).cloned().collect();
    for k in gone {
        if let Some(t) = cut.remove(&k) {
            release(interfaces, driver, &t).await;
        }
    }
    for t in targets {
        let k = key(t);
        if t.action == MacLimitAction::Shutdown && cut.contains_key(&k) {
            continue; // held down until the limit leaves the config
        }
        let count = match driver.port_dynamic_macs(&t.port, &t.bridge).await {
            Ok(n) => n,
            Err(e) => {
                warn!(interface = %t.port.name, error = %e, "could not count the learned MACs");
                continue;
            }
        };
        match decide(count, t.limit, cut.contains_key(&k)) {
            Step::Hold => {}
            Step::Cut => {
                info!(interface = %t.port.name, domain = %t.domain, limit = t.limit, learned = count, "mac limit reached");
                cut.insert(k, t.clone());
                if t.action == MacLimitAction::Shutdown {
                    disable(interfaces, driver, &t.port, true).await;
                } else if let Err(e) = driver
                    .set_port_learning(&t.port, false, t.action == MacLimitAction::Drop)
                    .await
                {
                    warn!(interface = %t.port.name, error = %e, "could not stop learning");
                }
            }
            Step::Restore => {
                info!(interface = %t.port.name, domain = %t.domain, limit = t.limit, learned = count, "mac limit cleared");
                cut.remove(&k);
                if let Err(e) = driver.set_port_learning(&t.port, true, false).await {
                    warn!(interface = %t.port.name, error = %e, "could not resume learning");
                }
            }
        }
    }
}

async fn release(interfaces: &RwLock<Interfaces>, driver: &dyn InterfaceDriver, t: &MacTarget) {
    if t.action == MacLimitAction::Shutdown {
        disable(interfaces, driver, &t.port, false).await;
    } else if let Err(e) = driver.set_port_learning(&t.port, true, false).await {
        warn!(interface = %t.port.name, error = %e, "could not resume learning");
    }
}

/// Holds or releases the port err-disabled with source `mac`.
async fn disable(
    interfaces: &RwLock<Interfaces>,
    driver: &dyn InterfaceDriver,
    port: &BridgePortRef,
    on: bool,
) {
    let (iface, agg) =
        interfaces
            .write()
            .await
            .set_err_disabled(&port.name, on, ErrDisableSource::Mac);
    if let Some(i) = iface
        && let Err(e) = driver.apply(&i).await
    {
        warn!(interface = %port.name, error = %e, "failed to apply the mac err-disable");
    }
    if let Some(a) = agg
        && let Err(e) = driver.ensure_port_aggregate(&a).await
    {
        warn!(port_aggregate = %port.name, error = %e, "failed to apply the mac err-disable");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuts_at_the_limit_and_restores_below_it() {
        assert_eq!(decide(7, 8, false), Step::Hold);
        assert_eq!(decide(8, 8, false), Step::Cut);
        assert_eq!(decide(9, 8, false), Step::Cut);
        assert_eq!(decide(8, 8, true), Step::Hold);
        assert_eq!(decide(7, 8, true), Step::Restore);
        assert_eq!(decide(0, 8, false), Step::Hold);
    }
}
