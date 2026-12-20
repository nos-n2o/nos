//! The real kernel: `nos-tc` calls only, excluded from coverage (`nos-e2e qos` is its test).

use nos_tc::{ClassStats, Request};

use crate::kernel::{tolerated, Kernel};

/// `nos-tc` on the real kernel.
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
