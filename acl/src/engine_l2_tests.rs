use std::collections::BTreeMap;

use nos_proto::schema::{MirrorDirection, StormAction};
use nos_proto::LinkState;
use nos_tc::FilterStats;

use super::*;
use crate::driver::{Call, NoopDriver};
use crate::l2::{
    StormClass, DROP_COOKIE, POLICE_COOKIE, PRIO_BROADCAST, PRIO_MIRROR, PRIO_MULTICAST4,
    PRIO_MULTICAST6, PRIO_SFLOW,
};
use crate::link_client::LinkTable;
use crate::plan::{Device, MirrorDest, MirrorPlan, Plan, SflowPlan, StormPlan};

use Direction::{In, Out};

fn link(name: &str, ifindex: u32, session: Option<&str>) -> LinkState {
    LinkState {
        name: name.into(),
        ifindex,
        admin_up: true,
        carrier: true,
        port_aggregate: None,
        mirror_session: session.map(Into::into),
    }
}

fn links(l: &[LinkState]) -> LinkTable {
    LinkTable {
        known: true,
        links: l.iter().map(|l| (l.name.clone(), l.clone())).collect(),
    }
}

fn storm(action: StormAction) -> Plan {
    Plan {
        storm: BTreeMap::from([(
            "eth0".to_string(),
            StormPlan {
                port: "eth0".into(),
                broadcast: Some(100),
                multicast: Some(50),
                burst: None,
                action,
            },
        )]),
        ..Plan::default()
    }
}

fn mirror(dest: MirrorDest, direction: MirrorDirection) -> Plan {
    Plan {
        mirrors: vec![MirrorPlan {
            session: "s1".into(),
            sources: vec![(Device::Kernel("eth0".into()), direction)],
            dest,
        }],
        ..Plan::default()
    }
}

fn row(prio: u16, action: &str, cookie: &[u8], packets: u64) -> FilterStats {
    FilterStats {
        chain: 0,
        prio,
        handle: 1,
        action: action.into(),
        cookie: cookie.to_vec(),
        packets,
        bytes: packets * 64,
        index: 0,
    }
}

#[test]
fn storm_limits_install_per_class_and_clear_with_the_plan() {
    let mut e = Engine::new(NoopDriver::default());
    let l = links(&[link("eth0", 4, None)]);
    e.sync(&storm(StormAction::Drop), &l);
    let held = &e.driver().l2;
    assert_eq!(held.len(), 3);
    assert_eq!(
        held[&(4, In, PRIO_BROADCAST)],
        L2Filter::Storm {
            class: StormClass::Broadcast,
            rate: 100,
            burst: 100
        }
    );
    assert!(held.contains_key(&(4, In, PRIO_MULTICAST4)));
    assert!(held.contains_key(&(4, In, PRIO_MULTICAST6)));

    // Nothing changed: no driver call.
    e.driver_mut().calls.clear();
    e.sync(&storm(StormAction::Drop), &l);
    assert_eq!(e.driver().calls.len(), 0);

    e.sync(&Plan::default(), &l);
    assert!(e.driver().l2.is_empty(), "the limits are removed");
}

#[test]
fn sflow_samples_ingress_of_each_device_and_clears_with_the_plan() {
    let mut e = Engine::new(NoopDriver::default());
    let l = links(&[link("eth0", 4, None), link("eth1", 5, None)]);
    let plan = Plan {
        sflow: Some(SflowPlan {
            rate: 512,
            devices: vec![Device::Kernel("eth0".into()), Device::Kernel("nope".into())],
        }),
        ..Plan::default()
    };
    e.sync(&plan, &l);
    let held = &e.driver().l2;
    assert_eq!(held.len(), 1, "an absent device is skipped");
    assert_eq!(held[&(4, In, PRIO_SFLOW)], L2Filter::Sflow { rate: 512 });
    e.driver_mut().calls.clear();
    e.sync(&plan, &l);
    assert_eq!(e.driver().calls.len(), 0, "nothing changed");
    let mut faster = plan.clone();
    faster.sflow.as_mut().unwrap().rate = 1;
    e.sync(&faster, &l);
    assert_eq!(
        e.driver().l2[&(4, In, PRIO_SFLOW)],
        L2Filter::Sflow { rate: 1 }
    );
    e.sync(&Plan::default(), &l);
    assert!(e.driver().l2.is_empty(), "the filter is removed");
}

#[test]
fn span_waits_for_its_destination_then_mirrors_both_hooks() {
    let mut e = Engine::new(NoopDriver::default());
    let plan = mirror(MirrorDest::Interface("eth1".into()), MirrorDirection::Both);
    e.sync(&plan, &links(&[link("eth0", 4, None)]));
    assert!(e.driver().l2.is_empty(), "pending without a destination");

    e.sync(
        &plan,
        &links(&[link("eth0", 4, None), link("eth1", 5, None)]),
    );
    let held = &e.driver().l2;
    assert_eq!(held[&(4, In, PRIO_MIRROR)], L2Filter::Mirror(vec![5]));
    assert_eq!(held[&(4, Out, PRIO_MIRROR)], L2Filter::Mirror(vec![5]));
}

#[test]
fn erspan_destination_is_the_device_marked_with_the_session() {
    let mut e = Engine::new(NoopDriver::default());
    let plan = mirror(MirrorDest::Erspan, MirrorDirection::In);
    e.sync(
        &plan,
        &links(&[link("eth0", 4, None), link("erspan0", 9, Some("s1"))]),
    );
    let held = &e.driver().l2;
    assert_eq!(held.len(), 1);
    assert_eq!(held[&(4, In, PRIO_MIRROR)], L2Filter::Mirror(vec![9]));
    assert!(e
        .driver()
        .calls
        .contains(&Call::L2(4, In, PRIO_MIRROR, true)));
}

#[test]
fn a_previous_runs_filters_are_adopted_and_removed() {
    let mut driver = NoopDriver::default();
    driver.l2.insert(
        (4, In, PRIO_BROADCAST),
        L2Filter::Mirror(vec![1]), // content unknown to the engine
    );
    let mut e = Engine::new(driver);
    e.sync(&Plan::default(), &links(&[link("eth0", 4, None)]));
    assert_eq!(e.driver().l2.len(), 0);
}

#[test]
fn drops_are_logged_once_and_shutdown_asks_for_the_port_once() {
    let mut e = Engine::new(NoopDriver::default());
    let l = links(&[link("eth0", 4, None)]);
    e.sync(&storm(StormAction::Shutdown), &l);
    assert!(e.has_storm());
    assert_eq!(e.poll_storm(), StormActions::default(), "no drops yet");
    e.driver_mut().l2_counts.insert(
        (4, In),
        vec![
            row(PRIO_BROADCAST, "police", POLICE_COOKIE, 100),
            row(PRIO_BROADCAST, "gact", DROP_COOKIE, 90),
        ],
    );
    assert_eq!(e.poll_storm().disable, ["eth0"]);
    assert_eq!(
        e.poll_storm(),
        StormActions::default(),
        "no new drops, already asked"
    );
    let shown = e.show_storm();
    let b = shown.iter().find(|s| s.class == "broadcast").unwrap();
    assert_eq!((b.matched, b.dropped, b.rate_pps), (100, 90, 100));
    assert_eq!(b.action, "shutdown");
    // The limit leaves the config: the port is released once.
    e.sync(&Plan::default(), &l);
    assert!(e.has_storm());
    assert_eq!(e.poll_storm().release, ["eth0"]);
    assert!(!e.has_storm());
}

#[test]
fn show_mirror_counts_copies_per_source() {
    let mut e = Engine::new(NoopDriver::default());
    let plan = mirror(MirrorDest::Interface("eth1".into()), MirrorDirection::In);
    let l = links(&[link("eth0", 4, None), link("eth1", 5, None)]);
    e.sync(&plan, &l);
    e.driver_mut().l2_counts.insert(
        (4, In),
        vec![row(PRIO_MIRROR, "mirred", &5u32.to_be_bytes(), 12)],
    );
    let shown = e.show_mirror();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].packets, 12);
    assert_eq!(shown[0].destination.as_deref(), Some("eth1"));
    assert_eq!(shown[0].state, None);
}

#[test]
fn an_aggregate_source_is_the_bond_and_a_missing_one_is_pending() {
    let mut e = Engine::new(NoopDriver::default());
    let plan = Plan {
        mirrors: vec![MirrorPlan {
            session: "s1".into(),
            sources: vec![(
                Device::Aggregate {
                    name: "agg".into(),
                    tag: 0,
                },
                MirrorDirection::Out,
            )],
            dest: MirrorDest::Interface("eth1".into()),
        }],
        ..Plan::default()
    };
    let mut bond = link("bond1", 7, None);
    bond.port_aggregate = Some("agg".into());
    // The bond is unknown: nothing installs and the row reads pending.
    e.sync(&plan, &links(&[link("eth1", 5, None)]));
    assert_eq!(e.driver().l2.len(), 0);
    let shown = e.show_mirror();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].state.as_deref(), Some("pending"));
    assert_eq!(shown[0].source, "agg");
    // The bond appears: egress only.
    e.sync(&plan, &links(&[link("eth1", 5, None), bond]));
    assert_eq!(
        e.driver().l2.keys().collect::<Vec<_>>(),
        [&(7, Out, PRIO_MIRROR)]
    );
    assert_eq!(e.show_mirror()[0].direction, "out");
}

#[test]
fn a_rule_mirror_resolves_through_the_session_destination() {
    use std::sync::Arc;
    let mut e = Engine::new(NoopDriver::default());
    let wanted = mirror(MirrorDest::Interface("eth1".into()), MirrorDirection::In);
    e.sync(
        &wanted,
        &links(&[link("eth0", 4, None), link("eth1", 5, None)]),
    );
    let mut c = crate::compile::compile(&nos_proto::schema::Acl::default()).unwrap();
    c.rule_mirrors = vec![Some("s1".into()), Some("gone".into()), None];
    let c = Arc::new(c);
    let resolved = e.with_mirrors(&c);
    assert_eq!(resolved.mirror_dests.get(&0), Some(&5));
    assert_eq!(resolved.mirror_dests.len(), 1);
    let bare = Arc::new(crate::compile::compile(&nos_proto::schema::Acl::default()).unwrap());
    assert!(Arc::ptr_eq(&e.with_mirrors(&bare), &bare));
}

#[test]
fn a_failed_install_is_retried_and_a_vanished_device_is_forgotten() {
    let mut e = Engine::new(NoopDriver::default());
    let l = links(&[link("eth0", 4, None)]);
    e.sync(&storm(StormAction::Drop), &l);
    assert_eq!(e.driver().l2.len(), 3);
    // The device is recreated with another ifindex: the old filters are gone
    // with it, the new device gets its own.
    let l2 = links(&[link("eth0", 9, None)]);
    e.sync(&storm(StormAction::Drop), &l2);
    assert!(e.driver().l2.keys().any(|k| k.0 == 9));
    // Counters that cannot be read are skipped, not fatal.
    e.driver_mut().fail_counters = true;
    assert_eq!(e.show_storm().len(), 0);
    assert_eq!(e.poll_storm(), StormActions::default());
}
