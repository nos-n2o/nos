use super::*;

const ME: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);

fn bytes(hex: &str) -> Vec<u8> {
    let hex: String = hex.split_whitespace().collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// The attribute around `subs`.
pub(crate) fn tunnel(subs: &str) -> Vec<u8> {
    let subs = bytes(subs);
    let mut v = vec![0, 15];
    v.extend(u16::try_from(subs.len()).unwrap().to_be_bytes());
    v.extend(subs);
    v
}

/// Distinguisher 7, colour 100, endpoint 10.255.0.4.
pub(crate) const NLRI: &str = "60 00000007 00000064 0aff0004";
const NLRI6: &str = "c0 00000007 00000064 20010db8000000000000000000000004";
/// Preference 200, binding SID 15200 (S and I), weight 3, labels 16003
/// (V-Flag) and 24001.
const FULL: &str = "0c06 0000 000000c8  0d06 c000 03b60000 \
    80 0019 00  0906 0000 00000003  0106 8000 03e83000  0106 0000 05dc1000";

/// A Route Target naming `node`.
pub(crate) fn rt(node: Ipv4Addr) -> u64 {
    let n = node.octets();
    u64::from_be_bytes([1, 2, n[0], n[1], n[2], n[3], 0, 0])
}

fn route(attribute: &[u8], ext: Vec<u64>, communities: Vec<u32>) -> RibRoute {
    RibRoute {
        unknown: [raw_attribute(0xC0, Bytes::copy_from_slice(attribute))].into(),
        extended_communities: ext,
        communities,
        router_id: Some(Ipv4Addr::new(10, 255, 0, 9)),
        ..crate::rib::empty_route()
    }
}

fn read(subs: &str) -> Option<BgpSrPath> {
    let r = route(&tunnel(subs), vec![rt(ME)], vec![]);
    candidate(1, &bytes(NLRI), &r, 65000, ME)
}

#[test]
fn a_candidate_path_is_read() {
    let label = |l, verify| BgpSrSegment {
        sid: BgpSrSid::Label(l),
        verify,
    };
    let want = BgpSrPath {
        color: 100,
        endpoint: "10.255.0.4".parse().unwrap(),
        discriminator: 7,
        originator: (65000, "10.255.0.9".parse().unwrap()),
        preference: 200,
        binding_sid: Some(15200),
        binding_sid_only: true,
        drop_upon_invalid: true,
        name: None,
        segment_lists: vec![BgpSrList {
            weight: 3,
            segments: vec![label(16003, true), label(24001, false)],
        }],
    };
    assert_eq!(read(FULL), Some(want.clone()));

    // The defaults, an IPv6 endpoint and a type B segment with its behaviour.
    let v6 = tunnel("80 001d 00 0d1a 0000 fc000000000400010000000000000000 0013 0000 20 10 10 00");
    let got = candidate(
        2,
        &bytes(NLRI6),
        &route(&v6, vec![rt(ME)], vec![]),
        65000,
        ME,
    );
    let sid = BgpSrSid::Srv6("fc00:0:4:1::".parse().unwrap());
    assert_eq!(
        got,
        Some(BgpSrPath {
            endpoint: "2001:db8::4".parse().unwrap(),
            preference: 100,
            binding_sid: None,
            binding_sid_only: false,
            drop_upon_invalid: false,
            segment_lists: vec![BgpSrList {
                weight: 1,
                segments: vec![BgpSrSegment { sid, verify: false }],
            }],
            ..want
        })
    );
}

#[test]
fn a_repeated_sub_tlv_counts_once_and_foreign_ones_do_not_count() {
    // Two preferences, an endpoint and a colour of RFC 9012, ENLP, Priority,
    // both names: the path's is shown, control characters escaped.
    let p = read(
        "0c06 0000 00000001 0c06 0000 00000002 0600 0408 030b000000000001 \
         0e03 000001 0f02 0500  82 0003 00 4142  81 0004 00 430a44",
    )
    .unwrap();
    assert_eq!(p.preference, 1);
    assert_eq!(p.name.as_deref(), Some("C\\nD"));
    assert_eq!(p.segment_lists, []);
    let p = read("82 0003 00 4142").unwrap();
    assert_eq!(p.name.as_deref(), Some("AB"));
    // A binding SID of its flags only.
    let p = read("0d02 8000").unwrap();
    assert_eq!((p.binding_sid, p.binding_sid_only), (None, true));
}

#[test]
fn what_this_router_cannot_honour_is_not_usable() {
    for subs in [
        "0d12 0000 fc000000000400010000000000000000",
        "1412 0000 fc000000000400010000000000000000",
        "c8 0001 00",
        "80 0009 00 0306 0000 00000000",
    ] {
        assert!(parse_attribute(&tunnel(subs)).is_some(), "{subs}");
        assert_eq!(read(subs), None, "{subs}");
    }
}

#[test]
fn bad_syntax_is_malformed() {
    for subs in [
        "0c",
        "0c06 0000 0000",
        "0c05 0000 000000",
        "0d03 000000",
        "0e02 0000",
        "0f03 000000",
        "1406 0000 00000000",
        "80 0000",
        "80 00",
        "80",
        "80 0003 00 0906",
        "80 0007 00 0904 0000 0000",
        "80 0007 00 0104 0000 0000",
        "80 0007 00 0d04 0000 0000",
        "81 0000",
        "82 0000",
    ] {
        assert_eq!(parse_attribute(&tunnel(subs)), None, "{subs}");
    }
    let good = tunnel(FULL);
    let two = [&good[..], &good].concat();
    let mut other = good.clone();
    other[1] = 8;
    for v in [&two[..], &other, &good[..good.len() - 1], &good[..3], &[]] {
        assert_eq!(parse_attribute(v), None);
    }
    // Every prefix and every changed byte of a good one: no panic.
    for n in 0..good.len() {
        assert_eq!(parse_attribute(&good[..n]), None);
        for b in [0, 1, 0x7F, 0x80, 0xFF] {
            let mut v = good.clone();
            v[n] = b;
            let _ = parse_attribute(&v);
        }
    }
}

#[test]
fn a_route_needs_no_advertise_or_an_ipv4_route_target() {
    let a = tunnel(FULL);
    let as_rt = 0x0002_FDE8_0000_0001;
    assert!(well_formed(Some(&a), &[COMMUNITY_NO_ADVERTISE], &[]));
    assert!(well_formed(Some(&a), &[], &[as_rt, rt(ME)]));
    assert!(!well_formed(Some(&a), &[], &[as_rt]));
    assert!(!well_formed(None, &[], &[rt(ME)]));
    assert!(!well_formed(Some(&a[..9]), &[], &[rt(ME)]));
}

#[test]
fn a_path_is_ours_by_its_route_target_or_by_no_advertise() {
    let ours = |ext: Vec<u64>, communities: Vec<u32>| {
        let r = route(&tunnel(FULL), ext, communities);
        candidate(1, &bytes(NLRI), &r, 65000, ME).is_some()
    };
    let other = rt(Ipv4Addr::new(10, 255, 0, 2));
    assert!(ours(vec![other, rt(ME)], vec![]));
    assert!(!ours(vec![other], vec![]));
    assert!(!ours(vec![other], vec![COMMUNITY_NO_ADVERTISE]));
    assert!(ours(vec![], vec![COMMUNITY_NO_ADVERTISE]));
    assert!(!ours(vec![], vec![]));
}

#[test]
fn the_originator_is_the_route_origin_then_the_originator_id() {
    let at = |r: &RibRoute| candidate(1, &bytes(NLRI), r, 65000, ME).unwrap().originator;
    let mut r = route(&tunnel(FULL), vec![rt(ME)], vec![]);
    r.originator_id = Some(Ipv4Addr::new(10, 255, 0, 8));
    r.as_path = crate::as_path::AsPath::from(vec![65002, 65003]).into();
    assert_eq!(at(&r), (65003, Ipv4Addr::new(10, 255, 0, 8)));
    r.extended_communities.push(0x0103_0AFF_0007_0000);
    assert_eq!(at(&r), (65003, Ipv4Addr::new(10, 255, 0, 7)));
}

#[test]
fn nlris_are_cut_and_a_wrong_one_is_left_out() {
    let list = |hex: &str| split_nlris(1, &bytes(hex));
    let good = Bytes::from(bytes(NLRI));
    // One of 88 bits, one of colour 0, then a good one.
    let v = list(&format!(
        "58 00000007 00000064 0aff00  60 00000007 00000000 0aff0004 {NLRI}"
    ));
    assert_eq!(v.unwrap(), [good]);
    assert!(list("60 00000007").is_err());
    assert_eq!(list("").unwrap(), Vec::<Bytes>::new());
    assert_eq!(split_nlris(2, &bytes(NLRI6)).unwrap().len(), 1);
    // An IPv4 endpoint in the IPv6 family.
    assert_eq!(split_nlris(2, &bytes(NLRI)).unwrap(), Vec::<Bytes>::new());
}
