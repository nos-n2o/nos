//! What a VPN next hop resolves through (#2072): `nos-ribd` (`Rib::resolve`)
//! and `nos-bgpd` (`BgpRib::vpn_path_feasible`) decide it each on their own
//! and must agree, so both run these cases.

/// One table and one next hop.
pub struct NextHopCase {
    pub name: &'static str,
    /// The IGP routes.
    pub igp: &'static [&'static str],
    /// The BGP best routes: prefix, next hop, and the label of a labeled
    /// one (3 is implicit null).
    pub bgp: &'static [(&'static str, &'static str, Option<u32>)],
    pub address: &'static str,
    /// `address` is an `SRv6` SID.
    pub sid: bool,
    pub resolves: bool,
}

const fn case(
    name: &'static str,
    igp: &'static [&'static str],
    bgp: &'static [(&'static str, &'static str, Option<u32>)],
    address: &'static str,
    resolves: bool,
) -> NextHopCase {
    NextHopCase {
        name,
        igp,
        bgp,
        address,
        sid: address.as_bytes()[0] == b'f',
        resolves,
    }
}

const PE: &str = "10.254.0.1";
const BORDER: &str = "10.255.0.9";
const BORDERS: &str = "10.255.0.0/24";
const SID: &str = "fc00:0:9:e064::";

pub const VPN_NEXT_HOPS: &[NextHopCase] = &[
    case("igp", &["10.254.0.0/24"], &[], PE, true),
    case("nothing", &[BORDERS], &[], PE, false),
    case(
        "labeled",
        &[BORDERS],
        &[("10.254.0.1/32", BORDER, Some(100))],
        PE,
        true,
    ),
    case(
        "labeled, border router lost",
        &["10.9.0.0/24"],
        &[("10.254.0.1/32", BORDER, Some(100))],
        PE,
        false,
    ),
    case(
        "implicit null of a router that is not the next hop",
        &[BORDERS],
        &[("10.254.0.1/32", BORDER, Some(3))],
        PE,
        false,
    ),
    case(
        "unlabeled bgp",
        &[BORDERS],
        &[("10.254.0.1/32", BORDER, None)],
        PE,
        false,
    ),
    case(
        "unlabeled host route, shorter labeled one",
        &[BORDERS],
        &[
            ("10.254.0.1/32", BORDER, None),
            ("10.254.0.0/16", BORDER, Some(100)),
        ],
        PE,
        true,
    ),
    case(
        "never through two bgp routes",
        &[BORDERS],
        &[
            ("10.254.0.1/32", "10.253.0.1", Some(100)),
            ("10.253.0.1/32", BORDER, Some(101)),
        ],
        PE,
        false,
    ),
    case(
        "sid over unlabeled bgp",
        &["2001:db8::/64"],
        &[("fc00:0:9::/48", "2001:db8::2", None)],
        SID,
        true,
    ),
    case(
        "sid over labeled bgp",
        &["2001:db8::/64"],
        &[("fc00:0:9::/48", "2001:db8::2", Some(100))],
        SID,
        false,
    ),
];
