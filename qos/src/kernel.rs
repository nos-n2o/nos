//! The only tc I/O: `Linux` calls `nos-tc` (blocking), `Noop` records for tests.

use std::sync::Mutex;

use nos_tc::{ClassStats, Request};

const ENOENT: i32 = 2;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;

/// The errnos that are fine for `req`: a delete of nothing, an existing clsact.
pub fn tolerated(req: &Request) -> &'static [i32] {
    match req {
        Request::Clsact { .. } => &[EEXIST],
        Request::DelFilter { .. } | Request::DelQdisc { .. } => &[ENOENT, EINVAL, ENODEV],
        _ => &[],
    }
}

/// The kernel side of the daemon. Calls block: run them on `spawn_blocking`.
pub trait Kernel: Send + Sync + 'static {
    /// Sends every request in order; the first failure stops (and is returned).
    fn run(&self, reqs: &[Request]) -> Result<(), String>;
    /// The qdisc classes of a device with their counters.
    fn classes(&self, ifindex: u32) -> Vec<ClassStats>;
}

/// `nos-tc` on the real kernel (excluded from coverage: `nos-e2e` is its test).
pub struct Linux;

impl Kernel for Linux {
    fn run(&self, reqs: &[Request]) -> Result<(), String> {
        for r in reqs {
            nos_tc::send(r, tolerated(r)).map_err(|e| format!("{r:?}: {e}"))?;
        }
        Ok(())
    }

    fn classes(&self, ifindex: u32) -> Vec<ClassStats> {
        nos_tc::dump_classes(ifindex).unwrap_or_default()
    }
}

/// Records what it was asked.
#[derive(Default)]
pub struct Noop {
    pub sent: Mutex<Vec<Request>>,
    pub fail: Mutex<bool>,
    pub stats: Mutex<Vec<ClassStats>>,
}

impl Kernel for Noop {
    fn run(&self, reqs: &[Request]) -> Result<(), String> {
        if *self.fail.lock().unwrap() {
            return Err("refused".into());
        }
        self.sent.lock().unwrap().extend_from_slice(reqs);
        Ok(())
    }

    fn classes(&self, _ifindex: u32) -> Vec<ClassStats> {
        self.stats.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletes_and_clsact_tolerate_their_errnos() {
        assert_eq!(tolerated(&Request::Clsact { ifindex: 1 }), &[EEXIST]);
        let del = Request::DelQdisc {
            ifindex: 1,
            parent: 0,
            handle: 0,
        };
        assert!(tolerated(&del).contains(&ENOENT));
        let flush = Request::FlushChain {
            ifindex: 1,
            hook: nos_tc::Hook::Ingress,
            chain: 0,
        };
        assert_eq!(tolerated(&flush).len(), 0);
    }
}
