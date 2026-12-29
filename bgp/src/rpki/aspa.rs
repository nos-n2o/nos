//! ASPA path verification (draft-ietf-sidrops-aspa-verification-34): which
//! ASes a customer authorizes as its providers, and whether an `AS_PATH` can
//! be a chain of such steps up, at most one lateral step, and steps down.

use std::collections::HashMap;
use std::sync::Arc;

use nos_proto::{AspaState, BgpRole};
use smallvec::SmallVec;

use crate::as_path::{AsPath, SegKind};

/// Every ASPA record: customer AS to its providers, ascending.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AspaTable {
    by_customer: HashMap<u32, Arc<[u32]>>,
}

/// §5.3: what the table says about one step from a customer to a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    NoAttestation,
    Provider,
    NotProvider,
}

impl AspaTable {
    pub fn len(&self) -> usize {
        self.by_customer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_customer.is_empty()
    }

    /// Adds the record of `customer`, or replaces it as a whole. `providers`
    /// is ascending (the RTR decoder refuses anything else).
    pub fn announce(&mut self, customer: u32, providers: Arc<[u32]>) {
        self.by_customer.insert(customer, providers);
    }

    pub fn withdraw(&mut self, customer: u32) {
        self.by_customer.remove(&customer);
    }

    /// The customers whose record differs from `old`'s, ascending.
    pub fn changed_since(&self, old: &Self) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .by_customer
            .iter()
            .filter(|(c, p)| old.by_customer.get(c) != Some(p))
            .map(|(c, _)| *c)
            .chain(
                old.by_customer
                    .keys()
                    .filter(|c| !self.by_customer.contains_key(c))
                    .copied(),
            )
            .collect();
        out.sort_unstable();
        out
    }

    fn hop(&self, customer: u32, provider: u32) -> Hop {
        match self.by_customer.get(&customer) {
            None => Hop::NoAttestation,
            Some(p) if p.binary_search(&provider).is_ok() => Hop::Provider,
            Some(_) => Hop::NotProvider,
        }
    }
}

/// §5.4 to §5.6 for a path received from the eBGP neighbour `neighbor_as`,
/// toward whom we are `our_role` (RFC 9234). `path` is the path as received:
/// nothing of ours in front.
pub fn verify(
    path: &AsPath,
    neighbor_as: u32,
    our_role: BgpRole,
    table: &AspaTable,
) -> AspaState {
    use AspaState::{Invalid, Unknown, Valid};
    if path.segments().any(|(k, _)| k != SegKind::Sequence) {
        return Invalid;
    }
    // AS(1) is the origin, so the ASNs are read from the right; prepends
    // count once.
    let mut asns: SmallVec<[u32; 16]> = path.flat().iter().rev().copied().collect();
    asns.dedup();
    let n = asns.len();
    // A route server does not put its AS in the path.
    if n == 0 || our_role != BgpRole::RouteServerClient && asns[n - 1] != neighbor_as {
        return Invalid;
    }
    // Ramps in number of ASes. The up-ramp starts at the origin; the
    // down-ramp, seen from us, starts at the neighbour. `max` stops at the
    // first step proven wrong, `min` at the first one not proven right.
    let ramp = |hop: &dyn Fn(usize) -> Hop| {
        let (mut min, mut max) = (n, n);
        for i in 1..n {
            match hop(i) {
                Hop::Provider => {}
                Hop::NoAttestation => min = min.min(i),
                Hop::NotProvider => {
                    min = min.min(i);
                    max = i;
                    break;
                }
            }
        }
        (min, max)
    };
    let (min_up, max_up) = ramp(&|i| table.hop(asns[i - 1], asns[i]));
    let (min_down, max_down) = if our_role == BgpRole::Customer {
        ramp(&|i| table.hop(asns[n - i], asns[n - i - 1]))
    } else {
        // From a customer, a peer or a route server (client): only up.
        (0, 0)
    };
    if max_up + max_down < n {
        Invalid
    } else if min_up + min_down < n {
        Unknown
    } else {
        Valid
    }
}

#[cfg(test)]
mod tests;
