//! The leased addresses of a subinterface with a `dhcp-client` (#2068), pushed
//! by `nos-dhcpcd` (`PushDhcpLease`). Not config: kept in memory, and in the
//! kernel, which ends an address by its own valid lifetime.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nos_proto::{DhcpLeaseAddress, InterfaceAddress, IpNet};

/// "Never" in `DhcpLeaseAddress` and in `IFA_CACHEINFO`.
const INFINITE: u32 = u32::MAX;
/// Kernel lifetime of a lease without an end: finite, so that a restart can
/// tell a leased address from a configured one (136 years).
const FOREVER: u32 = u32::MAX - 1;
/// A kernel lifetime this close to the wanted one is left alone.
const SLACK: u32 = 2;

#[derive(Debug, Clone, PartialEq)]
struct Lease {
    address: IpNet,
    valid_until: Option<Instant>,
    preferred_until: Option<Instant>,
}

/// An address for the kernel: `(address, preferred, valid)`, in seconds.
pub type KernelLease = (IpNet, u32, u32);

/// The leases of one subinterface. Every copy of its state shares them, so a
/// resync that runs during a push never applies the set before it.
#[derive(Debug, Clone, Default)]
pub struct DhcpLeases(Arc<Mutex<Option<Vec<Lease>>>>);

impl PartialEq for DhcpLeases {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.get() == other.get()
    }
}

fn left(until: Option<Instant>, now: Instant) -> u32 {
    until.map_or(INFINITE, |t| {
        let s = t.saturating_duration_since(now).as_secs();
        u32::try_from(s).unwrap_or(FOREVER).min(FOREVER)
    })
}

impl DhcpLeases {
    fn get(&self) -> Option<Vec<Lease>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the whole set.
    pub fn set(&self, leases: &[DhcpLeaseAddress]) {
        let now = Instant::now();
        let at = |s: u32| (s != INFINITE).then(|| now + Duration::from_secs(u64::from(s)));
        let new = leases.iter().map(|l| Lease {
            address: l.address,
            valid_until: at(l.valid_secs),
            preferred_until: at(l.preferred_secs),
        });
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(new.collect());
    }

    /// No push since this process started: an address of the process before
    /// must stay until `nos-dhcpcd` has spoken.
    pub fn unknown(&self) -> bool {
        self.get().is_none()
    }

    /// The leases that run, without an address `configured` has already.
    pub fn current(&self, configured: &[InterfaceAddress]) -> Vec<DhcpLeaseAddress> {
        let now = Instant::now();
        let taken = |a: IpAddr| configured.iter().any(|c| c.address.addr() == a);
        let all = self.get().unwrap_or_default();
        all.iter()
            .filter(|l| !taken(l.address.addr()))
            .map(|l| DhcpLeaseAddress {
                address: l.address,
                valid_secs: left(l.valid_until, now),
                preferred_secs: left(l.preferred_until, now),
            })
            .filter(|l| l.valid_secs > 0)
            .collect()
    }

    /// [`Self::current`] with the lifetimes the kernel gets.
    pub fn kernel(&self, configured: &[InterfaceAddress]) -> Vec<KernelLease> {
        let all = self.current(configured);
        all.iter()
            .map(|l| {
                let valid = l.valid_secs.min(FOREVER);
                (l.address, l.preferred_secs.min(valid), valid)
            })
            .collect()
    }
}

/// Whether the kernel's `(preferred, valid)` must be written again.
pub fn stale(have: (u32, u32), want: (u32, u32)) -> bool {
    have.0.abs_diff(want.0) > SLACK || have.1.abs_diff(want.1) > SLACK
}

/// Whether a kernel address is one of a lease: it has an end.
pub fn is_leased(valid: u32) -> bool {
    valid != INFINITE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(address: &str, valid_secs: u32, preferred_secs: u32) -> DhcpLeaseAddress {
        DhcpLeaseAddress {
            address: address.parse().unwrap(),
            valid_secs,
            preferred_secs,
        }
    }

    fn configured(address: &str) -> Vec<InterfaceAddress> {
        vec![InterfaceAddress {
            address: address.parse().unwrap(),
            label: None,
        }]
    }

    #[test]
    fn leases_run_out_and_never_hide_a_configured_address() {
        let d = DhcpLeases::default();
        assert!(d.unknown());
        assert_eq!(d.current(&[]).len(), 0);
        let shared = d.clone();
        d.set(&[
            lease("10.0.0.5/24", 100, 50),
            lease("10.0.0.6/24", 0, 0),
            lease("10.0.0.7/24", INFINITE, INFINITE),
        ]);
        assert!(!shared.unknown(), "a copy sees the push");
        assert_eq!(d, shared);
        assert_ne!(d, DhcpLeases::default());
        let now = d.current(&[]);
        assert_eq!(now.len(), 2, "{now:?}");
        assert!((98..=100).contains(&now[0].valid_secs));
        assert_eq!(now[1].valid_secs, INFINITE);
        // Another prefix length is the same address still.
        assert_eq!(d.current(&configured("10.0.0.5/32")).len(), 1);
        d.set(&[]);
        assert!(shared.current(&[]).is_empty() && !shared.unknown());
    }

    #[test]
    fn the_kernel_always_gets_an_end() {
        let d = DhcpLeases::default();
        d.set(&[
            lease("10.0.0.7/24", INFINITE, INFINITE),
            lease("10.0.0.8/24", 20, 30),
        ]);
        let k = d.kernel(&[]);
        assert_eq!((k[0].1, k[0].2), (FOREVER, FOREVER));
        assert!(k[1].1 <= k[1].2, "preferred is never after valid");
        assert!(is_leased(FOREVER) && !is_leased(INFINITE));
    }

    #[test]
    fn a_renewal_is_written_and_a_second_of_drift_is_not() {
        assert!(!stale((49, 99), (50, 100)));
        assert!(stale((20, 40), (50, 100)));
        assert!(stale((50, 100), (0, 100)));
    }
}
