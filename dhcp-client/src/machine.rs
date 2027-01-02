//! What the v4 and the v6 client have in common: the state, the lease in use,
//! the timer and the counters. Pure: the clock is an argument, a step returns
//! the packets to send.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use nos_proto::DhcpClientState;

use crate::lease::Lease;

/// A random number: `|| 0` makes a test repeatable.
pub type Rand = fn() -> u32;

/// A packet to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The UDP payload.
    pub bytes: Vec<u8>,
    /// A v4 server to send it to; `None`: broadcast (v4) or the DHCP
    /// multicast group (v6).
    pub to: Option<Ipv4Addr>,
}

/// One client of one link.
#[derive(Debug, Clone, Default)]
pub struct Core {
    /// Where the client stands.
    pub state: DhcpClientState,
    /// The lease in use. It can be in use while the client looks for another
    /// one (after a restart without an answer).
    pub held: Option<Lease>,
    /// When `Machine::on_timer` must run, without the end of `held`.
    pub timer: Option<Instant>,
    /// Leases obtained from nothing.
    pub binds: u64,
    /// Leases extended.
    pub renewals: u64,
    /// Refusals of a server.
    pub naks: u64,
    /// Leases that ended.
    pub expiries: u64,
    /// Addresses refused because the router has them.
    pub declines: u64,
    /// Packets or leases refused.
    pub rejected: u64,
    /// Why the last one was refused.
    pub last_error: Option<String>,
}

impl Core {
    /// When `Machine::on_timer` must run.
    pub fn deadline(&self) -> Option<Instant> {
        let end = self.held.as_ref().and_then(|l| l.valid_until);
        self.timer.into_iter().chain(end).min()
    }

    /// Counts a packet or a lease that is not used.
    pub fn reject(&mut self, why: &str) {
        self.rejected += 1;
        self.last_error = Some(why.to_string());
    }

    /// Takes `lease`: BOUND until T1.
    pub fn bind(&mut self, lease: Lease) {
        // An extension keeps the address; anything else is a new lease.
        let same = self
            .held
            .as_ref()
            .is_some_and(|l| l.address == lease.address);
        if same {
            self.renewals += 1;
        } else {
            self.binds += 1;
        }
        if lease.routes_refused > 0 {
            self.last_error = Some(format!(
                "{} routes of the lease left out: bad prefix, or router not on the link",
                lease.routes_refused
            ));
        } else {
            self.last_error = None;
        }
        self.timer = lease.renew_at;
        self.held = Some(lease);
        self.state = DhcpClientState::Bound;
    }

    /// Drops the lease when its time is over. True when it did.
    pub fn expire(&mut self, now: Instant) -> bool {
        let over = self
            .held
            .as_ref()
            .and_then(|l| l.valid_until)
            .is_some_and(|t| t <= now);
        if over {
            self.held = None;
            self.expiries += 1;
        }
        over
    }

    /// The link is gone or has no carrier: no packet, and the lease runs on.
    pub fn link_down(&mut self) {
        self.state = DhcpClientState::NoLink;
        self.timer = None;
    }
}

/// A DHCP client for one address family.
pub trait Machine: Send + Sync {
    /// The shared part.
    fn core(&self) -> &Core;
    /// The shared part.
    fn core_mut(&mut self) -> &mut Core;
    /// The MAC address of the link, known once the device is there.
    fn set_mac(&mut self, mac: [u8; 6]);
    /// The link is up: asks for a lease, or for a confirmation of the one in
    /// use (RFC 2131 INIT-REBOOT; a Rebind for v6).
    fn start(&mut self, now: Instant) -> Vec<Packet>;
    /// `Core::deadline` passed.
    fn on_timer(&mut self, now: Instant) -> Vec<Packet>;
    /// A packet arrived.
    fn on_packet(&mut self, now: Instant, pkt: &[u8]) -> Vec<Packet>;
    /// The addresses the router has already: a lease of one is declined.
    fn set_taken(&mut self, now: Instant, taken: &[IpAddr]) -> Vec<Packet>;
    /// Gives the lease back and stops.
    fn release(&mut self) -> Vec<Packet>;
}

/// `base` seconds, one second less or more (RFC 2131 s4.1).
pub fn jitter(base: u64, rand: Rand) -> Duration {
    Duration::from_millis(base * 1000 - 1000 + u64::from(rand() % 2001))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_is_one_second_either_way() {
        assert_eq!(jitter(4, || 0), Duration::from_secs(3));
        assert_eq!(jitter(4, || 2000), Duration::from_secs(5));
        assert_eq!(jitter(64, || 1000), Duration::from_secs(64));
    }
}
