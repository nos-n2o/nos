//! The RP-Set and the group-to-RP mapping (RFC 7761 4.7).
//!
//! Mapping rule (4.7.1 plus the owner rule): the candidates are the
//! entries of the group's family whose range holds the group.
//! - A matching static entry with `override` set: only static entries
//!   compete.
//! - Else a matching BSR entry: only BSR entries compete.
//! - Else the static entries compete.
//!
//! Among the competitors: the longest range, then the lowest priority,
//! then the highest hash value (4.7.2), then the highest RP address.

use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;

/// Where an RP-Set entry comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpOrigin {
    /// The configuration. `override_bsr` makes it win over BSR entries.
    Static {
        /// True: this entry wins over the BSR entries.
        override_bsr: bool,
    },
    /// The elected BSR.
    Bsr {
        /// When the RP holdtime ends.
        expires: Instant,
    },
}

/// One group range to RP mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpEntry {
    /// The group range.
    pub range: IpNet,
    /// The RP address.
    pub rp: IpAddr,
    /// The RP priority (lower is better; static entries use 0).
    pub priority: u8,
    /// Where it comes from.
    pub origin: RpOrigin,
}

/// The BSR part of one family.
#[derive(Debug, Clone, Default)]
struct BsrPart {
    hash_mask_len: u8,
    entries: Vec<RpEntry>,
}

/// The RP-Set of one routing table, both families.
#[derive(Debug, Clone, Default)]
pub struct RpSet {
    statics: Vec<RpEntry>,
    bsr4: BsrPart,
    bsr6: BsrPart,
}

/// Every multicast group of the address's family.
pub(crate) fn all_groups(addr: IpAddr) -> IpNet {
    if addr.is_ipv4() {
        IpNet::V4(ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(224, 0, 0, 0), 4).unwrap_or_default())
    } else {
        IpNet::V6(
            ipnet::Ipv6Net::new(std::net::Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8)
                .unwrap_or_default(),
        )
    }
}

impl RpSet {
    /// An empty RP-Set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the static entries: `(rp, ranges, override)`. No ranges
    /// means every group of the RP's family (`224.0.0.0/4` or `ff00::/8`).
    pub fn set_static(&mut self, entries: Vec<(IpAddr, Vec<IpNet>, bool)>) {
        self.statics = entries
            .into_iter()
            .flat_map(|(rp, ranges, override_bsr)| {
                let ranges = if ranges.is_empty() {
                    vec![all_groups(rp)]
                } else {
                    ranges
                };
                ranges.into_iter().map(move |range| RpEntry {
                    range,
                    rp,
                    priority: 0,
                    origin: RpOrigin::Static { override_bsr },
                })
            })
            .collect();
    }

    /// Replaces the BSR part of one family: `(range, rp, priority,
    /// expires)`. `ipv6` names the family, so an empty list clears it.
    pub fn set_bsr(
        &mut self,
        ipv6: bool,
        hash_mask_len: u8,
        entries: Vec<(IpNet, IpAddr, u8, Instant)>,
    ) {
        let part = if ipv6 { &mut self.bsr6 } else { &mut self.bsr4 };
        part.hash_mask_len = hash_mask_len;
        part.entries = entries
            .into_iter()
            .filter(|(range, ..)| matches!(range, IpNet::V6(_)) == ipv6)
            .map(|(range, rp, priority, expires)| RpEntry {
                range,
                rp,
                priority,
                origin: RpOrigin::Bsr { expires },
            })
            .collect();
    }

    fn bsr_entries(&self) -> impl Iterator<Item = &RpEntry> {
        self.bsr4.entries.iter().chain(&self.bsr6.entries)
    }

    /// Drops the BSR entries whose holdtime has passed. True if one went.
    pub fn expire(&mut self, now: Instant) -> bool {
        let mut changed = false;
        for part in [&mut self.bsr4, &mut self.bsr6] {
            let before = part.entries.len();
            part.entries
                .retain(|e| !matches!(e.origin, RpOrigin::Bsr { expires } if expires <= now));
            changed |= part.entries.len() != before;
        }
        changed
    }

    /// When the next BSR entry expires.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.statics
            .iter()
            .chain(self.bsr_entries())
            .filter_map(|e| match e.origin {
                RpOrigin::Bsr { expires } => Some(expires),
                RpOrigin::Static { .. } => None,
            })
            .min()
    }

    /// The RP for `group`, and true if a static entry won. See the module
    /// doc for the rule.
    #[must_use]
    pub fn rp_for(&self, group: IpAddr) -> Option<(IpAddr, bool)> {
        let matches = |e: &&RpEntry| e.range.contains(&group);
        let statics: Vec<&RpEntry> = self.statics.iter().filter(matches).collect();
        let part = if group.is_ipv4() {
            &self.bsr4
        } else {
            &self.bsr6
        };
        let bsr: Vec<&RpEntry> = part.entries.iter().filter(matches).collect();
        let overrides = statics
            .iter()
            .any(|e| e.origin == RpOrigin::Static { override_bsr: true });
        let (competitors, mask, is_static) = if overrides || bsr.is_empty() {
            (statics, if group.is_ipv4() { 30 } else { 126 }, true)
        } else {
            (bsr, part.hash_mask_len, false)
        };
        competitors
            .into_iter()
            .max_by_key(|e| {
                (
                    e.range.prefix_len(),
                    std::cmp::Reverse(e.priority),
                    hash_value(group, mask, e.rp),
                    e.rp,
                )
            })
            .map(|e| (e.rp, is_static))
    }

    /// Every entry: static ones first, then the BSR ones.
    #[must_use]
    pub fn entries(&self) -> Vec<&RpEntry> {
        self.statics.iter().chain(self.bsr_entries()).collect()
    }
}

/// The address as 32 bits. IPv6 is XOR-folded (4.7.2, last paragraph).
pub(crate) fn fold(addr: IpAddr) -> u32 {
    match addr {
        IpAddr::V4(v4) => u32::from(v4),
        IpAddr::V6(v6) => {
            let x = u128::from(v6);
            // Each shift keeps one 32-bit word; the truncation is the point.
            [0, 32, 64, 96]
                .iter()
                .fold(0, |acc, s| acc ^ ((x >> s) & 0xffff_ffff) as u32)
        }
    }
}

/// The group masked to `mask_len` bits.
fn masked(group: IpAddr, mask_len: u8) -> IpAddr {
    IpNet::new(group, mask_len).map_or(group, |n| n.network())
}

/// The RP hash (RFC 7761 4.7.2):
/// `Value(G,M,C) = (1103515245 * ((1103515245 * (G&M) + 12345) XOR C) + 12345) mod 2^31`.
/// For IPv6, G&M and C are the 32-bit XOR-folds of the 128-bit values.
#[must_use]
pub fn hash_value(group: IpAddr, mask_len: u8, rp: IpAddr) -> u32 {
    const A: u32 = 1_103_515_245;
    // The low 31 bits of a product or sum depend only on the low bits of
    // the operands, so wrapping 32-bit arithmetic gives the exact result.
    let g = fold(masked(group, mask_len));
    let inner = A.wrapping_mul(g).wrapping_add(12345) ^ fold(rp);
    A.wrapping_mul(inner).wrapping_add(12345) & 0x7fff_ffff
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    /// The RFC formula in exact (u128, no wrap) arithmetic.
    fn reference(g: u64, c: u64) -> u64 {
        let (g, c) = (u128::from(g), u128::from(c));
        let v = (1_103_515_245 * ((1_103_515_245 * g + 12345) ^ c) + 12345) % (1 << 31);
        u64::try_from(v).unwrap()
    }

    #[test]
    fn hash_matches_the_rfc_formula() {
        let g = 0xe901_0100_u64 & 0xffff_fffc; // 233.1.1.0 masked /30
        let c = u64::from(u32::from("10.0.0.5".parse::<std::net::Ipv4Addr>().unwrap()));
        assert_eq!(
            u64::from(hash_value(a("233.1.1.2"), 30, a("10.0.0.5"))),
            reference(g, c)
        );
        assert_eq!(
            u64::from(hash_value(a("239.255.0.1"), 0, a("192.0.2.9"))),
            reference(0, 0xc000_0209)
        );
        // IPv6: fold every 32-bit word with XOR.
        let g6 = 0xff3e_0000_u64 ^ 0x1234;
        let c6 = 0x2001_0db8_u64 ^ 5;
        assert_eq!(
            u64::from(hash_value(a("ff3e::1234"), 128, a("2001:db8::5"))),
            reference(g6, c6)
        );
        // A mask longer than the family keeps the whole group.
        assert_eq!(
            hash_value(a("239.1.1.1"), 99, a("10.0.0.1")),
            hash_value(a("239.1.1.1"), 32, a("10.0.0.1"))
        );
    }

    #[test]
    fn static_default_ranges_and_longest_match() {
        let mut set = RpSet::new();
        set.set_static(vec![
            (a("10.0.0.1"), vec![], false),
            (a("10.0.0.2"), vec![n("239.1.0.0/16")], false),
            (a("2001:db8::1"), vec![], false),
        ]);
        assert_eq!(set.entries()[0].range, n("224.0.0.0/4"));
        assert_eq!(set.entries()[2].range, n("ff00::/8"));
        assert_eq!(set.rp_for(a("239.1.2.3")), Some((a("10.0.0.2"), true)));
        assert_eq!(set.rp_for(a("239.2.2.3")), Some((a("10.0.0.1"), true)));
        assert_eq!(set.rp_for(a("ff3e::1")), Some((a("2001:db8::1"), true)));
        assert_eq!(RpSet::new().rp_for(a("239.1.1.1")), None);
    }

    #[test]
    fn bsr_wins_unless_override() {
        let t0 = Instant::now();
        let exp = t0 + Duration::from_secs(150);
        let mut set = RpSet::new();
        set.set_static(vec![(a("10.0.0.1"), vec![n("239.0.0.0/8")], false)]);
        set.set_bsr(false, 30, vec![(n("224.0.0.0/4"), a("10.0.0.9"), 5, exp)]);
        assert_eq!(
            set.rp_for(a("239.1.1.1")),
            Some((a("10.0.0.9"), false)),
            "BSR over static"
        );
        set.set_static(vec![(a("10.0.0.1"), vec![n("239.0.0.0/8")], true)]);
        assert_eq!(
            set.rp_for(a("239.1.1.1")),
            Some((a("10.0.0.1"), true)),
            "override"
        );
        assert_eq!(
            set.rp_for(a("224.1.1.1")),
            Some((a("10.0.0.9"), false)),
            "override outside its range"
        );
    }

    #[test]
    fn bsr_priority_then_hash_then_address() {
        let t0 = Instant::now();
        let exp = t0 + Duration::from_secs(150);
        let all = n("224.0.0.0/4");
        let mut set = RpSet::new();
        set.set_bsr(
            false,
            30,
            vec![(all, a("10.0.0.1"), 2, exp), (all, a("10.0.0.2"), 1, exp)],
        );
        assert_eq!(
            set.rp_for(a("239.1.1.1")),
            Some((a("10.0.0.2"), false)),
            "lowest priority"
        );
        let (r1, r2) = (a("10.0.0.1"), a("10.0.0.2"));
        set.set_bsr(false, 30, vec![(all, r1, 1, exp), (all, r2, 1, exp)]);
        let g = a("239.1.1.1");
        let want = [r1, r2]
            .into_iter()
            .max_by_key(|r| hash_value(g, 30, *r))
            .unwrap();
        assert_eq!(set.rp_for(g), Some((want, false)), "highest hash");
        // Same RP twice for one range: the hash ties, the address decides.
        set.set_bsr(false, 30, vec![(all, r1, 1, exp), (all, r1, 1, exp)]);
        assert_eq!(set.rp_for(g), Some((r1, false)));
        // Two routers of an Anycast-RP set advertise it (RFC 4610): when the
        // entry of one expires, the RP stays.
        let soon = t0 + Duration::from_secs(5);
        set.set_bsr(false, 30, vec![(all, r1, 1, soon), (all, r1, 1, exp)]);
        assert!(set.expire(soon));
        assert_eq!(set.rp_for(g), Some((r1, false)));
    }

    #[test]
    fn per_family_bsr_and_expiry() {
        let t0 = Instant::now();
        let mut set = RpSet::new();
        let e4 = t0 + Duration::from_secs(10);
        let e6 = t0 + Duration::from_secs(20);
        set.set_bsr(
            false,
            30,
            vec![
                (n("224.0.0.0/4"), a("10.0.0.9"), 0, e4),
                (n("ff00::/8"), a("::1"), 0, e4),
            ],
        );
        set.set_bsr(true, 126, vec![(n("ff00::/8"), a("2001:db8::9"), 0, e6)]);
        assert_eq!(set.entries().len(), 2, "a wrong-family entry is dropped");
        assert_eq!(set.rp_for(a("ff3e::1")), Some((a("2001:db8::9"), false)));
        assert_eq!(set.next_deadline(), Some(e4));
        assert!(!set.expire(t0));
        assert!(set.expire(e4));
        assert_eq!(set.rp_for(a("239.1.1.1")), None);
        assert_eq!(set.next_deadline(), Some(e6));
        set.set_static(vec![(a("10.0.0.1"), vec![], false)]);
        assert_eq!(set.next_deadline(), Some(e6), "static entries never expire");
        set.set_bsr(true, 126, vec![]);
        assert_eq!(set.next_deadline(), None);
    }
}
