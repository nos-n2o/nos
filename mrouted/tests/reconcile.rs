//! `reconcile::run_with` against fakes (`nos-configd`, the watchdog broker,
//! `nos-ribd`, `nos-interfaced`) and a fake kernel: a table with
//! `multicast-routing enabled` starts once its VRF and table id are known,
//! its links (`lo` here: a device every netns has) reach the engine, a
//! broadcast domain is found through `nos-interfaced`, and a table that
//! leaves the config stops. Real sockets are `nos-e2e mroute`'s business.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_mrouted::engine::{Input, Output};
use nos_mrouted::reconcile;
use nos_mrouted::server::Tables;
use nos_mrouted::table::Kernel;
use nos_proto::{
    BroadcastDomain, BroadcastDomainStatus, Config, Interface, MulticastInterface,
    MulticastRouting, RoutingTable, Subinterface,
};
use nos_test_support::{Fake, Fakes};
use tokio::sync::{mpsc, watch};

#[derive(Clone, Default)]
struct Rec(Arc<Mutex<Vec<Output>>>);

impl Kernel for Rec {
    fn apply(&mut self, o: &Output) -> Option<Input> {
        self.0.lock().unwrap().push(o.clone());
        None
    }
}

fn config(on: bool) -> Config {
    let igmp = MulticastInterface {
        igmp: true,
        ..MulticastInterface::default()
    };
    Config {
        routing_tables: vec![RoutingTable {
            name: "rt1".into(),
            multicast_routing: MulticastRouting {
                enabled: on,
                ..MulticastRouting::default()
            },
            ..RoutingTable::default()
        }],
        interfaces: vec![Interface {
            name: "lo".into(),
            subinterfaces: vec![Subinterface {
                tag: 0,
                routing_table: Some("rt1".into()),
                multicast: igmp.clone(),
                ..Subinterface::default()
            }],
            ..Interface::default()
        }],
        broadcast_domains: vec![BroadcastDomain {
            name: "bd1".into(),
            routing_table: Some("rt1".into()),
            multicast: igmp,
            ..BroadcastDomain::default()
        }],
        ..Config::default()
    }
}

async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never: {what}");
}

#[tokio::test]
async fn tables_start_with_their_links_and_stop_with_the_config() {
    let fakes = Fakes::start(&[
        Fake::Configd(config(true)),
        Fake::Watchdog,
        Fake::Ribd("rt1".into()),
        Fake::Interfaced,
    ]);
    let ribd = &fakes.ribd["rt1"];
    ribd.set_vrf_name(Some("vrf100".into()));
    ribd.set_table_id(Some(100));
    // The bridge device of bd1 does not exist here: the link is left out.
    fakes.interfaced.as_ref().unwrap().set_broadcast_domain(
        "bd1",
        BroadcastDomainStatus {
            name: "bd1".into(),
            addresses: vec![],
            routing_table: Some("rt1".into()),
            link_local_address: None,
            bridge_name: Some("nos-no-such-br0".into()),
            mtu: None,
            speed_mbps: None,
        },
    );
    let rec = Rec::default();
    let opened = Arc::new(Mutex::new(Vec::new()));
    let (r, o) = (rec.clone(), opened.clone());
    let inputs: Arc<Mutex<Option<mpsc::Sender<Input>>>> = Arc::default();
    let tx_slot = inputs.clone();
    let open = move |id: u32, vrf: &str, tx: &mpsc::Sender<Input>| {
        o.lock().unwrap().push((id, vrf.to_string()));
        *tx_slot.lock().unwrap() = Some(tx.clone());
        Ok(r.clone())
    };
    let tables: Tables = Arc::new(Mutex::new(BTreeMap::new()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(reconcile::run_with(
        fakes.watchdog_socket(),
        fakes.config_socket(),
        tables.clone(),
        stop_rx,
        open,
    ));
    until("table started", || {
        opened.lock().unwrap().contains(&(100, "vrf100".into()))
    })
    .await;
    until("lo became a VIF", || {
        rec.0.lock().unwrap().iter().any(|o| {
            matches!(
                o,
                Output::AddVif {
                    ifindex: Some(1),
                    ..
                }
            )
        })
    })
    .await;
    assert!(tables.lock().unwrap().contains_key("rt1"));
    // A first packet: the RPF lookup goes to the fake nos-ribd (no route),
    // the source is on `lo`, so the entry is installed.
    let tx = inputs.lock().unwrap().clone().unwrap();
    tx.send(Input::Upcall(nos_mroute::Upcall {
        kind: nos_mroute::UpcallKind::NoCache,
        vif: 0,
        source: "127.0.0.9".parse().unwrap(),
        group: "232.1.1.1".parse().unwrap(),
        packet: Vec::new(),
    }))
    .await
    .unwrap();
    until("entry installed", || {
        rec.0
            .lock()
            .unwrap()
            .iter()
            .any(|o| matches!(o, Output::AddMfc(_)))
    })
    .await;
    // The table leaves: its engine goes.
    fakes.configd.as_ref().unwrap().set_config(config(false));
    until("table stopped", || {
        !tables.lock().unwrap().contains_key("rt1")
    })
    .await;
    stop_tx.send(true).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn a_kernel_that_cannot_open_is_retried_and_shutdown_ends_the_loop() {
    let fakes = Fakes::start(&[
        Fake::Configd(config(true)),
        Fake::Watchdog,
        Fake::Ribd("rt1".into()),
    ]);
    fakes.ribd["rt1"].set_vrf_name(Some("vrf100".into()));
    fakes.ribd["rt1"].set_table_id(Some(100));
    let tries = Arc::new(Mutex::new(0u32));
    let t = tries.clone();
    let open = move |_: u32, _: &str, _: &mpsc::Sender<Input>| -> std::io::Result<Rec> {
        *t.lock().unwrap() += 1;
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    };
    let tables: Tables = Arc::new(Mutex::new(BTreeMap::new()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(reconcile::run_with(
        fakes.watchdog_socket(),
        fakes.config_socket(),
        tables.clone(),
        stop_rx,
        open,
    ));
    until("open tried", || *tries.lock().unwrap() >= 1).await;
    assert!(tables.lock().unwrap().is_empty());
    stop_tx.send(true).unwrap();
    task.await.unwrap();
}
