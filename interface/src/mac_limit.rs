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
//! A burst of new sources between two ticks can overshoot the limit; the
//! tick that sees it deletes the newest extra dynamic entries (#2019), so a
//! port holds at most `limit` after one tick (`shutdown` is not trimmed).
//!
//! ponytail: a poll (`TICK`), not `RTNLGRP_NEIGH` events: the overshoot
//! lives up to `TICK`. Upgrade path: a neighbour-event subscription
//! (`links.rs` shape).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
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
        // The limit and action are part of the identity: changing either
        // releases the old cut and starts again.
        format!("{}:{}:{:?}", t.domain, t.limit, t.action),
    )
}

/// The three kernel-side operations one tick needs; the test fakes them.
#[async_trait]
pub trait Kernel: Sync {
    /// Dynamic entries of the target's port.
    async fn count(&self, t: &MacTarget) -> Result<usize, String>;
    /// `learning` and `locked` of the port.
    async fn learning(
        &self,
        port: &BridgePortRef,
        learning: bool,
        locked: bool,
    ) -> Result<(), String>;
    /// Deletes the newest dynamic entries of the target's port until `keep`
    /// remain.
    async fn trim(&self, t: &MacTarget, keep: usize) -> Result<(), String>;
    /// Holds (`true`) or releases the port err-disabled with source `mac`.
    async fn hold(&self, port: &BridgePortRef, on: bool);
}

struct Real<'a> {
    interfaces: &'a RwLock<Interfaces>,
    driver: &'a dyn InterfaceDriver,
}

#[async_trait]
impl Kernel for Real<'_> {
    async fn count(&self, t: &MacTarget) -> Result<usize, String> {
        self.driver
            .port_dynamic_macs(&t.port, &t.bridge)
            .await
            .map_err(|e| e.to_string())
    }

    async fn trim(&self, t: &MacTarget, keep: usize) -> Result<(), String> {
        self.driver
            .trim_port_dynamic_macs(&t.port, &t.bridge, keep)
            .await
            .map_err(|e| e.to_string())
    }

    async fn learning(
        &self,
        port: &BridgePortRef,
        learning: bool,
        locked: bool,
    ) -> Result<(), String> {
        self.driver
            .set_port_learning(port, learning, locked)
            .await
            .map_err(|e| e.to_string())
    }

    async fn hold(&self, port: &BridgePortRef, on: bool) {
        let (iface, agg) =
            self.interfaces
                .write()
                .await
                .set_err_disabled(&port.name, on, ErrDisableSource::Mac);
        if let Some(i) = iface
            && let Err(e) = self.driver.apply(&i).await
        {
            warn!(interface = %port.name, error = %e, "failed to apply the mac err-disable");
        }
        if let Some(a) = agg
            && let Err(e) = self.driver.ensure_port_aggregate(&a).await
        {
            warn!(port_aggregate = %port.name, error = %e, "failed to apply the mac err-disable");
        }
    }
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
        let kernel = Real {
            interfaces: &interfaces,
            driver: &*driver,
        };
        pass(&kernel, &targets, &mut cut).await;
    }
}

/// One tick over `targets`; `cut` remembers the ports held cut.
#[allow(clippy::implicit_hasher, reason = "the run loop owns the one map")]
pub async fn pass(kernel: &dyn Kernel, targets: &[MacTarget], cut: &mut HashMap<Key, MacTarget>) {
    // A limit that left the config: give the port back.
    let live: BTreeSet<Key> = targets.iter().map(key).collect();
    let gone: Vec<Key> = cut.keys().filter(|k| !live.contains(*k)).cloned().collect();
    for k in gone {
        if let Some(t) = cut.remove(&k) {
            release(kernel, &t).await;
        }
    }
    for t in targets {
        let k = key(t);
        if t.action == MacLimitAction::Shutdown && cut.contains_key(&k) {
            continue; // held down until the limit leaves the config
        }
        let count = match kernel.count(t).await {
            Ok(n) => n,
            Err(e) => {
                warn!(interface = %t.port.name, error = %e, "could not count the learned MACs");
                continue;
            }
        };
        let step = decide(count, t.limit, cut.contains_key(&k));
        let over = count > t.limit as usize && t.action != MacLimitAction::Shutdown;
        match step {
            Step::Hold => {
                // Cut already, yet over: a burst landed before learning went off.
                if over && cut.contains_key(&k) {
                    trim(kernel, t).await;
                }
            }
            Step::Cut => {
                info!(interface = %t.port.name, domain = %t.domain, limit = t.limit, learned = count, evt = "mac-limit-reached", "mac limit reached");
                cut.insert(k, t.clone());
                if t.action == MacLimitAction::Shutdown {
                    kernel.hold(&t.port, true).await;
                } else if let Err(e) = kernel
                    .learning(&t.port, false, t.action == MacLimitAction::Drop)
                    .await
                {
                    warn!(interface = %t.port.name, error = %e, "could not stop learning");
                } else if over {
                    trim(kernel, t).await;
                }
            }
            Step::Restore => {
                info!(interface = %t.port.name, domain = %t.domain, limit = t.limit, learned = count, evt = "mac-limit-cleared", "mac limit cleared");
                cut.remove(&k);
                if let Err(e) = kernel.learning(&t.port, true, false).await {
                    warn!(interface = %t.port.name, error = %e, "could not resume learning");
                }
            }
        }
    }
}

async fn trim(kernel: &dyn Kernel, t: &MacTarget) {
    if let Err(e) = kernel.trim(t, t.limit as usize).await {
        warn!(interface = %t.port.name, error = %e, "could not trim the learned MACs");
    }
}

async fn release(kernel: &dyn Kernel, t: &MacTarget) {
    if t.action == MacLimitAction::Shutdown {
        kernel.hold(&t.port, false).await;
    } else if let Err(e) = kernel.learning(&t.port, true, false).await {
        warn!(interface = %t.port.name, error = %e, "could not resume learning");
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

    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        count: Mutex<usize>,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Kernel for Fake {
        async fn count(&self, _t: &MacTarget) -> Result<usize, String> {
            Ok(*self.count.lock().unwrap())
        }
        async fn trim(&self, _t: &MacTarget, keep: usize) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("trim={keep}"));
            Ok(())
        }
        async fn learning(&self, _p: &BridgePortRef, l: bool, k: bool) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("learning={l} locked={k}"));
            Ok(())
        }
        async fn hold(&self, _p: &BridgePortRef, on: bool) {
            self.calls.lock().unwrap().push(format!("hold={on}"));
        }
    }

    fn target(action: MacLimitAction) -> MacTarget {
        MacTarget {
            port: BridgePortRef {
                name: "eth1".into(),
                aggregate: false,
                tag: nos_proto::VlanTag::Untagged,
            },
            domain: "d1".into(),
            bridge: "br1".into(),
            limit: 8,
            action,
        }
    }

    async fn run_ticks(
        action: MacLimitAction,
        counts: &[usize],
        gone_at: Option<usize>,
    ) -> Vec<String> {
        let k = Fake::default();
        let mut cut = HashMap::new();
        let t = target(action);
        for (i, c) in counts.iter().enumerate() {
            *k.count.lock().unwrap() = *c;
            let targets = if gone_at == Some(i) {
                vec![]
            } else {
                vec![t.clone()]
            };
            pass(&k, &targets, &mut cut).await;
        }
        let calls = k.calls.lock().unwrap().clone();
        #[allow(clippy::let_and_return, reason = "the lock guard must drop before k")]
        calls
    }

    #[tokio::test]
    async fn log_cuts_learning_at_the_limit_and_restores_below_it() {
        let calls = run_ticks(MacLimitAction::Log, &[3, 8, 9, 8, 7, 2], None).await;
        assert_eq!(
            calls,
            [
                "learning=false locked=false",
                "trim=8",
                "learning=true locked=false"
            ]
        );
    }

    #[tokio::test]
    async fn an_overshoot_is_trimmed_to_the_limit() {
        // 9 > 8: cut, then trim.
        let calls = run_ticks(MacLimitAction::Log, &[9, 8], None).await;
        assert_eq!(calls, ["learning=false locked=false", "trim=8"][..]);
        // A burst landing after the cut is trimmed on the held tick.
        let calls = run_ticks(MacLimitAction::Drop, &[8, 10], None).await;
        assert_eq!(calls, ["learning=false locked=true", "trim=8"]);
        // At exactly the limit nothing is trimmed.
        let calls = run_ticks(MacLimitAction::Log, &[8], None).await;
        assert_eq!(calls, ["learning=false locked=false"]);
    }

    #[tokio::test]
    async fn shutdown_is_not_trimmed() {
        let calls = run_ticks(MacLimitAction::Shutdown, &[12], None).await;
        assert_eq!(calls, ["hold=true"]);
    }

    #[tokio::test]
    async fn drop_also_locks_the_port() {
        let calls = run_ticks(MacLimitAction::Drop, &[8, 8], None).await;
        assert_eq!(calls, ["learning=false locked=true"]);
    }

    #[tokio::test]
    async fn shutdown_holds_once_and_releases_when_the_limit_leaves_the_config() {
        // Held at the limit; later ticks (count 0 on a down port) do not release it.
        let calls = run_ticks(MacLimitAction::Shutdown, &[8, 0, 0, 0], Some(3)).await;
        assert_eq!(calls, ["hold=true", "hold=false"]);
    }

    #[tokio::test]
    async fn a_limit_removed_while_cut_gives_learning_back() {
        let calls = run_ticks(MacLimitAction::Log, &[9, 9], Some(1)).await;
        assert_eq!(
            calls,
            [
                "learning=false locked=false",
                "trim=8",
                "learning=true locked=false"
            ]
        );
    }

    #[tokio::test]
    async fn changing_the_action_while_cut_restarts_from_the_new_one() {
        let k = Fake::default();
        let mut cut = HashMap::new();
        *k.count.lock().unwrap() = 8;
        pass(&k, &[target(MacLimitAction::Drop)], &mut cut).await;
        pass(&k, &[target(MacLimitAction::Shutdown)], &mut cut).await;
        let calls = k.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            [
                "learning=false locked=true",
                "learning=true locked=false",
                "hold=true"
            ]
        );
    }

    #[tokio::test]
    async fn the_real_kernel_adapter_works_against_the_noop_driver() {
        let interfaces = RwLock::new(Interfaces::new());
        let driver = crate::driver::NoopInterfaceDriver;
        let k = Real {
            interfaces: &interfaces,
            driver: &driver,
        };
        let t = target(MacLimitAction::Log);
        assert_eq!(k.count(&t).await, Ok(0));
        assert_eq!(k.learning(&t.port, false, true).await, Ok(()));
        assert_eq!(k.trim(&t, 8).await, Ok(()));
        // An unknown port holds nothing, and holding it again is harmless.
        k.hold(&t.port, true).await;
        k.hold(&t.port, false).await;
    }

    #[tokio::test]
    async fn the_task_stops_with_its_shutdown_signal() {
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run(
            Arc::new(RwLock::new(Interfaces::new())),
            Arc::new(crate::driver::NoopInterfaceDriver),
            rx,
        ));
        tokio::time::sleep(TICK * 2).await;
        tx.send(true).unwrap();
        task.await.unwrap();
    }
}
