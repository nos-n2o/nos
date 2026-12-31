//! SR Policy (#2061): propagation limits, which routes this router may use,
//! and what `nos-ribd` gets. The codec is in `crate::sr_policy`.

use super::link_state::{feed, got, reg_family, unreach_of};
use super::*;
use crate::message::COMMUNITY_NO_ADVERTISE;
use crate::rib::OpaqueKey;
use bytes::Bytes;

const SR: AddressFamily = AddressFamily::Ipv4SrPolicy;
const A: &str = "10.0.0.1";
const B: &str = "10.0.0.2";
const OBS: &str = "10.0.0.3";
const ME: &str = "1.1.1.1";

/// Distinguisher `n`, colour 100, endpoint 10.255.0.4.
fn nlri(n: u8) -> Bytes {
    let v = [0x60, 0, 0, 0, n, 0, 0, 0, 100, 10, 255, 0, 4];
    Bytes::copy_from_slice(&v)
}

/// A path of `preference`, one list of the label 16003.
fn reach(n: u8, preference: u8, target: &str) -> UpdateMessage {
    let value = [
        0, 15, 0, 20, 12, 6, 0, 0, 0, 0, 0, preference, 128, 0, 9, 0, 1, 6, 0, 0, 3, 0xE8, 0x30, 0,
    ];
    let mut u = super::link_state::reach(&[nlri(n)]);
    (u.mp_reach[0].afi, u.mp_reach[0].safi) = (1, 73);
    let a = u.attributes.as_mut().unwrap();
    a.unknown = Arc::new([crate::sr_policy::raw_attribute(
        0xC0,
        Bytes::copy_from_slice(&value),
    )]);
    let t = v4(target).octets();
    a.extended_communities = vec![u64::from_be_bytes([1, 2, t[0], t[1], t[2], t[3], 0, 0])];
    u
}

fn key(n: u8) -> OpaqueKey {
    (SR, nlri(n))
}

fn preferences(rib: &BgpRib) -> Vec<(u32, u32)> {
    let (_, paths) = rib.sr_policies(None).unwrap();
    let paths = paths.iter();
    paths.map(|p| (p.discriminator, p.preference)).collect()
}

#[test]
fn the_best_path_of_each_nlri_goes_to_ribd() {
    let mut rib = new_rib_with_identity(65000, v4(ME), v4(ME));
    let _a = reg_family(&mut rib, A, true, SR);
    let _b = reg_family(&mut rib, B, true, SR);
    let (start, _) = rib.sr_policies(None).unwrap();
    assert_eq!(preferences(&rib), [(0, 0); 0]);
    feed(&mut rib, A, true, &reach(1, 10, ME));
    feed(&mut rib, A, true, &reach(2, 20, "9.9.9.9"));
    // Two copies of one NLRI: a BGP best path, the lower peer here.
    feed(&mut rib, B, true, &reach(1, 30, ME));
    assert_eq!(preferences(&rib), [(1, 10)]);
    let (now, _) = rib.sr_policies(Some(start)).unwrap();
    assert_eq!(rib.sr_policies(Some(now)), None, "nothing new");
    // The other one is ours under another router id.
    rib.set_local_identity(65000, v4("9.9.9.9"), v4("9.9.9.9"));
    assert!(rib.sr_policies(Some(now)).is_some());
    assert_eq!(preferences(&rib), [(2, 20)]);
    rib.set_local_identity(65000, v4(ME), v4(ME));
    feed(&mut rib, A, true, &unreach_of(&key(1)));
    assert_eq!(preferences(&rib), [(1, 30)]);
    rib.peer_disconnected(addr(B), Disconnect::Hard);
    assert_eq!(preferences(&rib), [(0, 0); 0]);
}

/// RFC 9830 section 4.2.3: a reflector passes on what it cannot use itself;
/// nothing goes to an eBGP peer or past `NO_ADVERTISE`.
#[test]
fn policies_are_reflected_and_stay_in_the_as() {
    let mut rib = new_rib_with_identity(65000, v4(ME), v4(ME));
    let _a = reg_family(&mut rib, A, true, SR);
    let mut ibgp = reg_family(&mut rib, OBS, true, SR);
    let mut ebgp = reg_family(&mut rib, B, false, SR);
    let u = reach(1, 10, "9.9.9.9");
    feed(&mut rib, A, true, &u);
    let mut local = reach(2, 10, ME);
    let a = local.attributes.as_mut().unwrap();
    a.communities = vec![COMMUNITY_NO_ADVERTISE];
    feed(&mut rib, A, true, &local);
    let (sent, _) = got(&mut ibgp);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].key, key(1));
    assert_eq!(sent[0].route.unknown, u.attributes.unwrap().unknown);
    assert_eq!(sent[0].route.next_hop, addr("192.0.2.1"));
    assert_eq!(got(&mut ebgp), (vec![], vec![]));
    assert_eq!(preferences(&rib), [(2, 10)]);
}
