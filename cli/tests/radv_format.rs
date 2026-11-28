//! `show ipv6 router-advertisements`: parsing and rendering.

use std::net::Ipv6Addr;

use nos_cli::command::Command;
use nos_cli::format::{render_radv_advertisements, render_radv_advertisements_detail};
use nos_proto::schema::{RaDnssl, RaPreference, RaPrefix, RaRdnss};
use nos_proto::{RadvForeignRouter, RadvLinkAdvertisement};

fn link(forged: bool) -> RadvLinkAdvertisement {
    RadvLinkAdvertisement {
        interface: if forged {
            "x\nFORGED".into()
        } else {
            "eth1".into()
        },
        profile: "lan".into(),
        max_interval: 200,
        min_interval: 66,
        router_lifetime: 600,
        hop_limit: 64,
        managed: true,
        preference: RaPreference::High,
        prefixes: vec![RaPrefix {
            prefix: "2001:db8:1::/64".parse().unwrap(),
            ..RaPrefix::default()
        }],
        rdnss: vec![RaRdnss {
            address: "2001:db8::53".parse().unwrap(),
            lifetime: Some(400),
        }],
        dnssl: vec![RaDnssl {
            domain: "example.net".into(),
            lifetime: None,
        }],
        last_ra_age_secs: Some(12),
        foreign_routers: vec![RadvForeignRouter {
            source: "fe80::2".parse::<Ipv6Addr>().unwrap(),
            router_lifetime: 1800,
            managed: false,
            other_config: true,
            preference: RaPreference::Low,
            inconsistent: true,
            age_secs: 7,
        }],
        ..RadvLinkAdvertisement::default()
    }
}

#[test]
fn parses() {
    assert_eq!(
        Command::parse("show ipv6 router-advertisements interface eth1 detail"),
        Command::ShowRouterAdvertisements {
            detail: true,
            interface: Some("eth1".into())
        }
    );
    assert_eq!(
        Command::parse("show ipv6 router-advertisements statistics"),
        Command::ShowRouterAdvertisementsStatistics
    );
    assert_eq!(
        Command::parse("show ipv6 router-advertisements"),
        Command::ShowRouterAdvertisements {
            detail: false,
            interface: None
        }
    );
}

#[test]
fn brief_table() {
    assert_eq!(render_radv_advertisements(&[]), "no router advertisements");
    let out = render_radv_advertisements(&[link(false)]);
    assert!(out.contains("INTERFACE"), "{out}");
    assert!(out.contains("66-200s"), "{out}");
    assert!(out.contains("M-"), "{out}");
    assert!(out.contains("12s ago"), "{out}");
    assert!(!render_radv_advertisements(&[link(true)]).contains("x\nFORGED"));
}

#[test]
fn detail_block() {
    assert_eq!(
        render_radv_advertisements_detail(&[]),
        "no router advertisements"
    );
    let out = render_radv_advertisements_detail(&[link(false)]);
    for want in [
        "eth1: profile lan",
        "interval 66-200s, router lifetime 600s",
        "managed on, other-config off, preference high",
        "reachable time unspecified",
        "prefix 2001:db8:1::/64 on-link, autonomous, valid 2592000s",
        "rdnss 2001:db8::53 lifetime 400s",
        "dnssl example.net",
        "router fe80::2 lifetime 1800s, managed off, other-config on, preference low, INCONSISTENT, 7s ago",
    ] {
        assert!(out.contains(want), "{want} missing in\n{out}");
    }
    assert!(!render_radv_advertisements_detail(&[link(true)]).contains("x\nFORGED"));
}
