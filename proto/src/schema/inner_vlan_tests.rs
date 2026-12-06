//! Q-in-VNI (#1567) config rules and `Config::inner_vlans`.
use garde::Validate;

use crate::schema::{BroadcastDomain, Config, InnerVlan, SwitchingProfile, SwitchingProfileMember};

fn iv(vlan: u16, tag: Option<u32>) -> InnerVlan {
    InnerVlan {
        vlan,
        ethernet_tag: tag,
    }
}

fn profile(name: &str, v: Vec<InnerVlan>) -> SwitchingProfile {
    SwitchingProfile {
        name: name.into(),
        members: vec![SwitchingProfileMember {
            broadcast_domain: "bd".into(),
            inner_vlans: v,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn cfg(vni: Option<u32>, profiles: Vec<SwitchingProfile>) -> Config {
    Config {
        broadcast_domains: vec![BroadcastDomain {
            name: "bd".into(),
            vni,
            ..Default::default()
        }],
        switching_profiles: profiles,
        ..Default::default()
    }
}

fn ok(c: &Config) -> bool {
    c.validate_with(c).is_ok()
}

#[test]
fn helper_defaults_tag_and_merges_profiles() {
    let c = cfg(
        Some(10),
        vec![
            profile("a", vec![iv(200, Some(7)), iv(100, None)]),
            profile("b", vec![iv(100, None)]),
        ],
    );
    assert_eq!(c.inner_vlans("bd"), [(100, 100), (200, 7)]);
    assert_eq!(c.inner_vlans("other"), []);
    assert!(ok(&c));
}

#[test]
fn needs_a_vni_and_no_addresses() {
    assert!(!ok(&cfg(None, vec![profile("a", vec![iv(100, None)])])));
    let mut c = cfg(Some(10), vec![profile("a", vec![iv(100, None)])]);
    c.broadcast_domains[0].addresses = vec![crate::schema::InterfaceAddress {
        address: "10.0.0.1/24".parse().unwrap(),
        label: None,
    }];
    assert!(!ok(&c));
}

#[test]
fn all_members_or_none() {
    assert!(!ok(&cfg(
        Some(10),
        vec![profile("a", vec![iv(100, None)]), profile("b", vec![])]
    )));
}

#[test]
fn no_translation_across_profiles() {
    assert!(!ok(&cfg(
        Some(10),
        vec![
            profile("a", vec![iv(100, None)]),
            profile("b", vec![iv(100, Some(5))])
        ]
    )));
    assert!(!ok(&cfg(
        Some(10),
        vec![profile("a", vec![iv(100, Some(5)), iv(200, Some(5))])]
    )));
}

#[test]
fn ranges_and_duplicates() {
    let bad = |v| !ok(&cfg(Some(10), vec![profile("a", v)]));
    assert!(bad(vec![iv(100, None), iv(100, None)]));
    assert!(bad(vec![iv(0, None)]));
    assert!(bad(vec![iv(4095, None)]));
    assert!(bad(vec![iv(5, Some(0))]));
    assert!(bad(vec![iv(5, Some(0xFFFF_FFFF))]));
    assert!(!bad(vec![iv(5, Some(0xFFFF_FFFE))]));
}
