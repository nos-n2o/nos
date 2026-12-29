//! `SRv6` SIDs as every daemon sees them (#1862, #2058): the SID with its
//! structure and behavior code point, the kernel's view of a locator's SIDs
//! ([`LocatorSid`]) and the rows of the `segment-routing` queries.

use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use crate::isis::IsisLevel;
use crate::schema::{Srv6Locator, Srv6LocatorBehavior};

/// `End` (IANA `SRv6` Endpoint Behaviors).
pub const BEHAVIOR_END: u16 = 1;
/// `End.X`.
pub const BEHAVIOR_END_X: u16 = 5;
/// `End.DT46`.
pub const BEHAVIOR_END_DT46: u16 = 20;
/// `End` with NEXT-CSID (uN).
pub const BEHAVIOR_UN: u16 = 43;
/// `End.X` with NEXT-CSID (uA).
pub const BEHAVIOR_UA: u16 = 52;
/// `End.DT46` with NEXT-CSID (uDT46).
pub const BEHAVIOR_UDT46: u16 = 64;

/// First function number of the VRFs of a uSID locator: a table's SID is this
/// plus its kernel table ID (100 to 252), in the local ID block.
pub const USID_VRF_BASE: u32 = 0xE000;
/// The function numbers of the `end-x` entries of a uSID locator.
pub const USID_END_X: std::ops::RangeInclusive<u32> = 0xE100..=0xFDFF;
/// First function number of the VRFs of a standard locator (`nos-ribd`'s
/// label allocator); a configured `end-x` function stays below it.
pub const STANDARD_VRF_BASE: u32 = 1000;

/// How many 16-bit units of `sid` after its `block`-bit locator block carry a
/// uSID: up to the last one that is not zero (a uN has 1, a uA or uDT46 2).
#[must_use]
pub fn usid_len(sid: Ipv6Addr, block: u8) -> u8 {
    let used = 128 - u128::from(sid).trailing_zeros();
    u8::try_from(used.saturating_sub(u32::from(block)).div_ceil(16)).unwrap_or(0)
}

/// An `SRv6` SID with its structure (RFC 9252 section 3.2.1), in bits.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Srv6Sid {
    /// The SID.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub sid: Ipv6Addr,
    /// Locator block length.
    pub block_len: u8,
    /// Locator node length.
    pub node_len: u8,
    /// Function length.
    pub function_len: u8,
    /// Argument length.
    pub argument_len: u8,
    /// The endpoint behavior code point (IANA `SRv6` Endpoint Behaviors).
    pub behavior: u16,
}

impl Srv6Sid {
    /// The four lengths as the SID Structure sub-TLVs carry them.
    #[must_use]
    pub fn structure(&self) -> [u8; 4] {
        [
            self.block_len,
            self.node_len,
            self.function_len,
            self.argument_len,
        ]
    }
}

/// A SID of a [`Srv6Locator`]: what `nos-ribd` installs and what the routing
/// protocols advertise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocatorSid {
    /// The SID as advertised.
    pub sid: Srv6Sid,
    /// The prefix length of its kernel route.
    pub prefix_len: u8,
    /// With the kernel's NEXT-C-SID flavor: the locator-block bits, and the
    /// node plus function bits one shift consumes.
    pub next_csid: Option<(u8, u8)>,
}

/// The kind of a locator SID.
#[derive(Clone, Copy)]
enum Kind {
    End,
    EndX,
    Dt46,
}

impl Srv6Locator {
    fn build(&self, kind: Kind, function: u32) -> Option<LocatorSid> {
        let usid = self.behavior == Srv6LocatorBehavior::Usid;
        let (block, node) = (self.block_len, self.node_len);
        // The uN is the locator prefix itself: no function.
        let bare = usid && matches!(kind, Kind::End);
        let (sid, f) = if bare {
            (self.prefix.network(), 0)
        } else {
            (self.sid(function)?, self.function_bits())
        };
        let taken = block.checked_add(node)?.checked_add(f)?;
        let free = 128u8.checked_sub(taken)?;
        let (behavior, prefix_len, argument_len, next_csid) = match (kind, usid) {
            (Kind::End, false) => (BEHAVIOR_END, 128, self.argument_bits(), None),
            (Kind::EndX, false) => (BEHAVIOR_END_X, 128, self.argument_bits(), None),
            (Kind::Dt46, false) => (BEHAVIOR_END_DT46, 128, self.argument_bits(), None),
            // What follows the shifted bits is the rest of the uSID carrier.
            (Kind::End, true) => (BEHAVIOR_UN, taken, free, Some((block, node))),
            (Kind::EndX, true) => (BEHAVIOR_UA, taken, free, Some((block, node + f))),
            // The last SID of a carrier: nothing to shift, so no flavor.
            (Kind::Dt46, true) => (BEHAVIOR_UDT46, 128, 0, None),
        };
        Some(LocatorSid {
            sid: Srv6Sid {
                sid,
                block_len: block,
                node_len: node,
                function_len: f,
                argument_len,
                behavior,
            },
            prefix_len,
            next_csid,
        })
    }

    /// The node SID (`End`, uN), when `end` is set.
    #[must_use]
    pub fn end_sid(&self) -> Option<LocatorSid> {
        self.end.then(|| self.build(Kind::End, 1)).flatten()
    }

    /// The function number of the `index`th `end-x` entry: its own, else its
    /// position (2 and up).
    #[must_use]
    pub fn end_x_function(&self, index: usize) -> Option<u32> {
        let x = self.end_x.get(index)?;
        x.function.or_else(|| u32::try_from(index + 2).ok())
    }

    /// The SID of the `index`th `end-x` entry (`End.X`, uA).
    #[must_use]
    pub fn end_x_sid(&self, index: usize) -> Option<LocatorSid> {
        self.build(Kind::EndX, self.end_x_function(index)?)
    }

    /// The `End.DT46` SID (uDT46) of a VRF: its label is the function number
    /// of a standard locator, [`USID_VRF_BASE`] plus its kernel table ID that
    /// of a uSID one.
    #[must_use]
    pub fn vrf_sid(&self, label: u32, table_id: u32) -> Option<LocatorSid> {
        let function = match self.behavior {
            Srv6LocatorBehavior::Standard => label,
            Srv6LocatorBehavior::Usid => USID_VRF_BASE + table_id,
        };
        self.build(Kind::Dt46, function)
    }
}

/// The `SRv6` part of a `segment-routing` query: what every router of the
/// link-state database advertises, ours included.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6Summary {
    /// The routers with an `SRv6` Capabilities sub-TLV.
    pub routers: Vec<Srv6RouterSummary>,
    /// Every locator.
    pub locators: Vec<Srv6LocatorSummary>,
    /// Every End, End.X and LAN End.X SID.
    pub sids: Vec<Srv6SidSummary>,
}

/// One router that announces the `SRv6` capability.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Srv6RouterSummary {
    /// Its IS-IS system ID or OSPF router ID.
    pub router: String,
    /// The IS-IS level (`None` in OSPF).
    pub level: Option<IsisLevel>,
}

/// One advertised locator.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Srv6LocatorSummary {
    /// The advertising router.
    pub router: String,
    /// The IS-IS level (`None` in OSPF).
    pub level: Option<IsisLevel>,
    /// The locator prefix.
    pub prefix: String,
    /// Its algorithm: 0, or a flexible algorithm (128 to 255).
    pub algorithm: u8,
    /// Its metric.
    pub metric: u32,
}

/// One advertised SID.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6SidSummary {
    /// The advertising router.
    pub router: String,
    /// The IS-IS level (`None` in OSPF).
    pub level: Option<IsisLevel>,
    /// The algorithm of the SID.
    pub algorithm: u8,
    /// End.X: the neighbor it leads to.
    pub neighbor: Option<String>,
    /// The SID, its behavior and its structure (zeros when not advertised).
    pub sid: Srv6Sid,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Srv6EndX;

    fn locator(prefix: &str, block: u8, behavior: Srv6LocatorBehavior) -> Srv6Locator {
        let end_x = |interface: &str, function| Srv6EndX {
            interface: interface.into(),
            next_hop: "fe80::2".parse().unwrap(),
            function,
        };
        Srv6Locator {
            name: "l".into(),
            prefix: prefix.parse().unwrap(),
            block_len: block,
            node_len: 16,
            end: true,
            end_x: vec![end_x("eth0", None), end_x("eth1", Some(0xE100))],
            behavior,
            ..Srv6Locator::default()
        }
    }

    fn row(s: Option<LocatorSid>) -> (String, u8, [u8; 4], u16, Option<(u8, u8)>) {
        let s = s.unwrap();
        (
            s.sid.sid.to_string(),
            s.prefix_len,
            s.sid.structure(),
            s.sid.behavior,
            s.next_csid,
        )
    }

    /// The table of `docs/protocols/srv6.md`.
    #[test]
    fn usid_len_counts_the_units_after_the_block() {
        for (sid, block, want) in [
            ("fcbb:bb00:2::", 32, 1),
            ("fcbb:bb00:2:e100::", 32, 2),
            ("fcbb:bb00:0:e100::", 32, 2),
            ("fcbb:bb00::", 32, 0),
            ("::", 32, 0),
            ("fcbb:bb00:1:2::", 48, 1),
            ("fcbb:bb00:1:2:3:4:5:6", 32, 6),
        ] {
            assert_eq!(usid_len(sid.parse().unwrap(), block), want, "{sid}");
        }
    }

    #[test]
    fn usid_sids_have_the_lengths_and_code_points_of_rfc_9800() {
        let l = locator("fc00:0:a::/48", 32, Srv6LocatorBehavior::Usid);
        assert_eq!(
            row(l.end_sid()),
            ("fc00:0:a::".into(), 48, [32, 16, 0, 80], 43, Some((32, 16)))
        );
        assert_eq!(
            row(l.end_x_sid(1)),
            (
                "fc00:0:a:e100::".into(),
                64,
                [32, 16, 16, 64],
                52,
                Some((32, 32))
            )
        );
        assert_eq!(
            row(l.vrf_sid(1000, 100)),
            ("fc00:0:a:e064::".into(), 128, [32, 16, 16, 0], 64, None)
        );
        // Block 48: every length moves by 16.
        let l = locator("fc00:0:1:a::/64", 48, Srv6LocatorBehavior::Usid);
        assert_eq!(l.end_sid().unwrap().prefix_len, 64);
        assert_eq!(l.end_x_sid(1).unwrap().prefix_len, 80);
        assert_eq!(l.end_x_sid(1).unwrap().next_csid, Some((48, 32)));
        assert_eq!(l.end_x_sid(1).unwrap().sid.argument_len, 48);
    }

    #[test]
    fn standard_sids_keep_their_values() {
        let l = locator("fc00:0:a::/48", 32, Srv6LocatorBehavior::Standard);
        assert_eq!(
            row(l.end_sid()),
            ("fc00:0:a:1::".into(), 128, [32, 16, 16, 0], 1, None)
        );
        assert_eq!(
            row(l.end_x_sid(0)),
            ("fc00:0:a:2::".into(), 128, [32, 16, 16, 0], 5, None)
        );
        assert_eq!(
            row(l.vrf_sid(1000, 100)),
            ("fc00:0:a:3e8::".into(), 128, [32, 16, 16, 0], 20, None)
        );
        assert_eq!(l.end_x_sid(2), None, "no such entry");
        assert_eq!(l.vrf_sid(0x1_0000, 100), None, "does not fit");
        let off = Srv6Locator { end: false, ..l };
        assert_eq!(off.end_sid(), None);
    }

    #[test]
    fn a_configured_function_survives_the_removal_of_another_entry() {
        let mut l = locator("fc00:0:a::/48", 32, Srv6LocatorBehavior::Usid);
        let before = l.end_x_sid(1);
        l.end_x.remove(0);
        assert_eq!(l.end_x_sid(0), before);
    }
}
