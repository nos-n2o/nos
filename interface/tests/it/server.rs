use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use nos_interface::driver::{
    BridgePortRef, DriverError, InterfaceDriver, LinkWatch, NoopInterfaceDriver, SteeringState,
};
use nos_interface::state::{BroadcastDomainState, InterfaceState, PortAggregateState};
use nos_interface::{server, Interfaces};
use nos_pki::testing::shared;
use nos_proto::{InterfaceAddress, InterfaceEvent, InterfaceRequest, InterfaceStatus, IpcCodec};
use tokio::sync::RwLock;
use tokio_util::codec::{FramedRead, FramedWrite};

fn sample_address() -> InterfaceAddress {
    InterfaceAddress {
        address: "10.0.0.1/24".parse().unwrap(),
        label: None,
    }
}

async fn sample_interfaces() -> Interfaces {
    // `Interfaces` has no public constructor from a map, so build it through
    // the same path production code uses.
    let cfg = nos_proto::Config {
        interfaces: vec![
            nos_proto::Interface {
                ospfv3_profiles: Vec::new(),
                name: "eth0".to_string(),
                addresses: vec![],
                routing_table: None,
                ospf_profile: None,
                isis_profile: None,
                switching_profile: None,
                port_aggregate: None,
                lacp_port_priority: None,
                lacp_link_number: None,
                lacp_fallback: false,
                lacp_fallback_timeout: None,
                lacp_mode: nos_proto::LacpMode::default(),
                mtu: None,
                lldp_transmit: false,
                mpls_input: false,
                lldp_receive: false,
                lldp_destination: nos_proto::LldpDestination::default(),
                subinterfaces: vec![nos_proto::Subinterface {
                    dhcp_client: None,
                    vrrp_groups: Vec::new(),
                    multicast: nos_proto::MulticastInterface::default(),
                    description: None,
                    shutdown: false,
                    l3: nos_proto::L3Settings::default(),
                    ra_profile: None,
                    dhcp_relay: None,
                    mtu: None,
                    acl_in: None,
                    acl_out: None,
                    flowspec: false,
                    ospfv3_profiles: Vec::new(),
                    bfd_unsolicited: None,
                    tag: 0,
                    addresses: vec![sample_address()],
                    routing_table: Some("rt1".to_string()),
                    ospf_profile: None,
                    isis_profile: None,
                }],
                ..Default::default()
            },
            nos_proto::Interface {
                ospfv3_profiles: Vec::new(),
                name: "eth1".to_string(),
                addresses: vec![],
                routing_table: None,
                ospf_profile: None,
                isis_profile: None,
                switching_profile: None,
                port_aggregate: None,
                lacp_port_priority: None,
                lacp_link_number: None,
                lacp_fallback: false,
                lacp_fallback_timeout: None,
                lacp_mode: nos_proto::LacpMode::default(),
                mtu: None,
                lldp_transmit: false,
                mpls_input: false,
                lldp_receive: false,
                lldp_destination: nos_proto::LldpDestination::default(),
                subinterfaces: vec![],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    nos_interface::state::build_from_config(&cfg, &NoopInterfaceDriver, &Interfaces::new()).await
}

/// A bounded read: a dead dispatcher fails the test in seconds instead of
/// hanging (or ending a mutant as a Timeout, #374).
async fn next_event(
    r: &mut FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<InterfaceEvent>>,
) -> InterfaceEvent {
    tokio::time::timeout(std::time::Duration::from_secs(5), r.next())
        .await
        .expect("no reply within 5s")
        .expect("connection closed without a reply")
        .expect("undecodable reply")
}

/// `Noop` that remembers every `apply` (interface name, member active), so a
/// push's immediate re-apply is observable (#374).
#[derive(Default)]
struct RecordingDriver {
    applied: std::sync::Mutex<Vec<(String, bool)>>,
    steered: std::sync::Mutex<Vec<SteeringState>>,
    /// What `mdb` answers (#1577).
    mdb: Option<nos_interface::driver::MdbSnapshot>,
    /// What the neighbour and FDB dumps answer (#1737, #1738).
    neighbours: Vec<nos_interface::driver::neighbours::RawNeighbour>,
    fdb: Vec<nos_interface::driver::bridge_fdb::RawFdbEntry>,
    /// What was asked to be deleted: `<port> <address or mac>`.
    deleted: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl InterfaceDriver for RecordingDriver {
    async fn apply(&self, d: &InterfaceState) -> Result<(), DriverError> {
        self.applied
            .lock()
            .unwrap()
            .push((d.name.clone(), d.port_aggregate_active));
        Ok(())
    }
    async fn remove(&self, n: &str) -> Result<(), DriverError> {
        NoopInterfaceDriver.remove(n).await
    }
    async fn ensure_broadcast_domain(
        &self,
        d: &BroadcastDomainState,
    ) -> Result<String, DriverError> {
        NoopInterfaceDriver.ensure_broadcast_domain(d).await
    }
    async fn remove_broadcast_domain(&self, d: &str) -> Result<(), DriverError> {
        NoopInterfaceDriver.remove_broadcast_domain(d).await
    }
    async fn ensure_port_aggregate(&self, d: &PortAggregateState) -> Result<String, DriverError> {
        NoopInterfaceDriver.ensure_port_aggregate(d).await
    }
    async fn remove_port_aggregate(&self, n: &str) -> Result<(), DriverError> {
        NoopInterfaceDriver.remove_port_aggregate(n).await
    }
    async fn set_mpls_input(&self, _name: &str, _enabled: bool) -> Result<(), DriverError> {
        Ok(())
    }
    async fn apply_l3_settings(&self, _desired: &[&InterfaceState]) -> Result<(), DriverError> {
        Ok(())
    }

    async fn link_local_address(&self, k: &str) -> Option<std::net::Ipv6Addr> {
        NoopInterfaceDriver.link_local_address(k).await
    }
    async fn bridge_mtu(&self, k: &str) -> Option<u32> {
        NoopInterfaceDriver.bridge_mtu(k).await
    }
    /// Canned: the queried kernel name is echoed in `down_reason`.
    async fn link_oper(&self, k: &str) -> Option<nos_proto::LinkOper> {
        Some(nos_proto::LinkOper {
            admin_up: true,
            oper_up: false,
            down_reason: Some(format!("dev:{k}")),
            last_change_secs: Some(7),
            counters: None,
        })
    }
    /// Canned: the device name length makes each interface's value distinct.
    async fn link_counters(&self, k: &str) -> Option<nos_proto::LinkCounters> {
        let n = k.len() as u64;
        Some(nos_proto::LinkCounters {
            rx_packets: n,
            rx_bytes: n * 100,
            rx_errors: 0,
            rx_dropped: 1,
            tx_packets: n + 1,
            tx_bytes: n * 200,
            tx_errors: 2,
            tx_dropped: 0,
        })
    }
    async fn link_speed_mbps(&self, k: &str) -> Option<u32> {
        NoopInterfaceDriver.link_speed_mbps(k).await
    }
    async fn set_bridge_port_state(
        &self,
        p: &BridgePortRef,
        s: nos_proto::StpPortState,
    ) -> Result<(), DriverError> {
        NoopInterfaceDriver.set_bridge_port_state(p, s).await
    }
    async fn flush_bridge_port(&self, p: &BridgePortRef) -> Result<(), DriverError> {
        NoopInterfaceDriver.flush_bridge_port(p).await
    }
    async fn apply_conversation_steering(&self, d: &SteeringState) -> Result<(), DriverError> {
        self.steered.lock().unwrap().push(d.clone());
        Ok(())
    }
    async fn steering_stats(&self, a: &str) -> Vec<nos_proto::LacpLinkSteering> {
        NoopInterfaceDriver.steering_stats(a).await
    }
    async fn neighbours(
        &self,
        _family: nos_proto::NeighbourFamily,
    ) -> Result<Vec<nos_interface::driver::neighbours::RawNeighbour>, DriverError> {
        Ok(self.neighbours.clone())
    }
    async fn delete_neighbour(
        &self,
        interface: &str,
        address: std::net::IpAddr,
    ) -> Result<(), DriverError> {
        self.deleted
            .lock()
            .unwrap()
            .push(format!("{interface} {address}"));
        Ok(())
    }
    async fn bridge_fdb(
        &self,
        _bridge: &str,
    ) -> Result<Vec<nos_interface::driver::bridge_fdb::RawFdbEntry>, DriverError> {
        Ok(self.fdb.clone())
    }
    async fn delete_bridge_fdb(
        &self,
        _bridge: &str,
        e: &nos_interface::driver::bridge_fdb::RawFdbEntry,
    ) -> Result<(), DriverError> {
        self.deleted
            .lock()
            .unwrap()
            .push(format!("{} {}", e.port, e.mac));
        Ok(())
    }
    async fn mdb(&self, _bridge: &str) -> Result<nos_interface::driver::MdbSnapshot, DriverError> {
        self.mdb
            .clone()
            .ok_or_else(|| DriverError::Other("no mdb".into()))
    }
    fn watch_links(&self) -> LinkWatch {
        NoopInterfaceDriver.watch_links()
    }
}

impl RecordingDriver {
    fn applied(&self) -> Vec<(String, bool)> {
        self.applied.lock().unwrap().clone()
    }

    /// Waits (bounded) until `eth0` was applied with this `active` value.
    async fn wait_applied(&self, active: bool) {
        for _ in 0..100 {
            if self.applied().contains(&("eth0".to_string(), active)) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!(
            "eth0 never applied with active={active}: {:?}",
            self.applied()
        );
    }
}

/// `eth0` in `bond1` (mode `mode`, optionally BFD-tracked), the server running
/// over a `RecordingDriver`, and a writer connected as `role`.
async fn bond_server(
    mode: nos_proto::PortAggregateMode,
    bfd: bool,
    role: &str,
    dir: &std::path::Path,
) -> (
    Arc<RecordingDriver>,
    Arc<RwLock<Interfaces>>,
    FramedWrite<nos_pki::Stream, IpcCodec<InterfaceRequest>>,
    tokio::task::JoinHandle<()>,
) {
    let path = dir.join("interface.sock");
    let cfg = nos_proto::Config {
        interfaces: vec![nos_proto::Interface {
            name: "eth0".to_string(),
            port_aggregate: Some("bond1".to_string()),
            ..Default::default()
        }],
        port_aggregates: vec![nos_proto::PortAggregate {
            name: "bond1".to_string(),
            mode,
            bfd: bfd.then(|| "fast".to_string()),
            bfd_peer: bfd.then(|| "10.0.0.2".parse().unwrap()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let interfaces = Arc::new(RwLock::new(
        nos_interface::state::build_from_config(&cfg, &NoopInterfaceDriver, &Interfaces::new())
            .await,
    ));
    let driver = Arc::new(RecordingDriver::default());
    let server = server::start(
        &path,
        interfaces.clone(),
        driver.clone(),
        &shared().identity("interfaced", ""),
    )
    .unwrap();
    let stream = shared()
        .identity(role, "")
        .connect(&path, &nos_pki::PeerId::new("interfaced", ""))
        .await
        .unwrap();
    (
        driver,
        interfaces,
        FramedWrite::new(stream, IpcCodec::<InterfaceRequest>::default()),
        server,
    )
}

async fn connect(
    path: &std::path::Path,
) -> (
    FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<InterfaceEvent>>,
    FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<InterfaceRequest>>,
) {
    let stream = shared()
        .identity("user", "tester")
        .connect(path, &nos_pki::PeerId::new("interfaced", ""))
        .await
        .unwrap();
    let (r, w) = tokio::io::split(stream);
    (
        FramedRead::new(r, IpcCodec::<InterfaceEvent>::default()),
        FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default()),
    )
}

#[tokio::test]
async fn get_interfaces_returns_every_interface_sorted_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let interfaces = Arc::new(RwLock::new(sample_interfaces().await));
    let _server = server::start(
        &path,
        interfaces,
        Arc::new(NoopInterfaceDriver),
        &shared().identity("interfaced", ""),
    )
    .unwrap();

    let (mut reader, mut writer) = connect(&path).await;
    writer.send(InterfaceRequest::GetInterfaces).await.unwrap();
    let event = next_event(&mut reader).await;

    let InterfaceEvent::Interfaces(statuses) = event else {
        panic!("expected Interfaces, got {event:?}");
    };
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0].name, "eth0");
    assert_eq!(statuses[1].name, "eth1");
}

#[tokio::test]
async fn get_interfaces_reports_the_err_disabled_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let mut held = sample_interfaces().await;
    held.set_err_disabled("eth0", true, nos_proto::ErrDisableSource::Stp);
    let _server = server::start(
        &path,
        Arc::new(RwLock::new(held)),
        Arc::new(NoopInterfaceDriver),
        &shared().identity("interfaced", ""),
    )
    .unwrap();
    let (mut reader, mut writer) = connect(&path).await;
    writer.send(InterfaceRequest::GetInterfaces).await.unwrap();
    let InterfaceEvent::Interfaces(statuses) = next_event(&mut reader).await else {
        panic!("expected Interfaces");
    };
    assert!(statuses[0].err_disabled && !statuses[1].err_disabled);
}

#[tokio::test]
async fn get_interface_returns_matching_status() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let interfaces = Arc::new(RwLock::new(sample_interfaces().await));
    let _server = server::start(
        &path,
        interfaces,
        Arc::new(NoopInterfaceDriver),
        &shared().identity("interfaced", ""),
    )
    .unwrap();

    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(InterfaceRequest::GetInterface {
            name: "eth0".to_string(),
        })
        .await
        .unwrap();
    let event = next_event(&mut reader).await;

    let InterfaceEvent::Interface(InterfaceStatus {
        name,
        subinterfaces,
        ..
    }) = event
    else {
        panic!("expected Interface, got {event:?}");
    };
    assert_eq!(name, "eth0");
    let tag0 = subinterfaces.iter().find(|s| s.tag == 0).unwrap();
    assert_eq!(tag0.addresses, vec![sample_address()]);
    assert_eq!(tag0.routing_table.as_deref(), Some("rt1"));
}

#[tokio::test]
async fn get_interface_missing_returns_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let interfaces = Arc::new(RwLock::new(sample_interfaces().await));
    let _server = server::start(
        &path,
        interfaces,
        Arc::new(NoopInterfaceDriver),
        &shared().identity("interfaced", ""),
    )
    .unwrap();

    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(InterfaceRequest::GetInterface {
            name: "eth9".to_string(),
        })
        .await
        .unwrap();
    let event = next_event(&mut reader).await;

    assert!(matches!(event, InterfaceEvent::NotFound));
}

#[tokio::test]
async fn push_bfd_members_enslaves_the_up_member_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let cfg = nos_proto::Config {
        interfaces: vec![nos_proto::Interface {
            name: "eth0".to_string(),
            port_aggregate: Some("bond1".to_string()),
            ..Default::default()
        }],
        port_aggregates: vec![nos_proto::PortAggregate {
            name: "bond1".to_string(),
            bfd: Some("fast".to_string()),
            bfd_peer: Some("10.0.0.2".parse().unwrap()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let interfaces = Arc::new(RwLock::new(
        nos_interface::state::build_from_config(&cfg, &NoopInterfaceDriver, &Interfaces::new())
            .await,
    ));
    assert!(
        !interfaces
            .read()
            .await
            .get("eth0")
            .unwrap()
            .port_aggregate_active
    );
    let _server = server::start(
        &path,
        interfaces.clone(),
        Arc::new(NoopInterfaceDriver),
        &shared().identity("interfaced", ""),
    )
    .unwrap();

    let stream = shared()
        .identity("bfdd", "")
        .connect(&path, &nos_pki::PeerId::new("interfaced", ""))
        .await
        .unwrap();
    let mut writer = FramedWrite::new(stream, IpcCodec::<InterfaceRequest>::default());
    writer
        .send(InterfaceRequest::PushBfdMembers(
            nos_proto::BfdAggregateMembers {
                aggregate: "bond1".to_string(),
                up_members: vec!["eth0".to_string()],
            },
        ))
        .await
        .unwrap();

    for _ in 0..50 {
        if interfaces
            .read()
            .await
            .get("eth0")
            .unwrap()
            .port_aggregate_active
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("eth0 never became active");
}

#[tokio::test]
async fn push_bfd_members_applies_the_member_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, interfaces, mut w, _server) =
        bond_server(nos_proto::PortAggregateMode::Xor, true, "bfdd", tmp.path()).await;
    w.send(InterfaceRequest::PushBfdMembers(
        nos_proto::BfdAggregateMembers {
            aggregate: "bond1".to_string(),
            up_members: vec!["eth0".to_string()],
        },
    ))
    .await
    .unwrap();
    driver.wait_applied(true).await;
    assert!(
        interfaces
            .read()
            .await
            .get("eth0")
            .unwrap()
            .port_aggregate_active
    );
}

#[tokio::test]
async fn push_lacp_members_applies_the_active_member() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, interfaces, mut w, _server) = bond_server(
        nos_proto::PortAggregateMode::Lacp,
        false,
        "lacpd",
        tmp.path(),
    )
    .await;
    assert_eq!(driver.applied().len(), 0);

    w.send(InterfaceRequest::PushLacpMembers(
        nos_proto::LacpAggregateMembers {
            aggregate: "bond1".to_string(),
            active_members: vec!["eth0".to_string()],
        },
    ))
    .await
    .unwrap();
    driver.wait_applied(true).await;
    assert!(
        interfaces
            .read()
            .await
            .get("eth0")
            .unwrap()
            .port_aggregate_active
    );

    // Emptying the set re-applies the member as inactive.
    w.send(InterfaceRequest::PushLacpMembers(
        nos_proto::LacpAggregateMembers {
            aggregate: "bond1".to_string(),
            active_members: vec![],
        },
    ))
    .await
    .unwrap();
    driver.wait_applied(false).await;
}

fn mask_of(ids: &[u16]) -> Vec<u8> {
    let mut m = vec![0u8; nos_proto::interface::LACP_CONVERSATION_MASK_LEN];
    for c in ids {
        m[usize::from(c / 8)] |= 0x80 >> (c % 8);
    }
    m
}

async fn wait_steered(
    driver: &RecordingDriver,
    want: impl Fn(&SteeringState) -> bool,
) -> SteeringState {
    for _ in 0..100 {
        if let Some(s) = driver
            .steered
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|s| want(s))
        {
            return s.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no matching steering: {:?}", driver.steered.lock().unwrap());
}

#[tokio::test]
async fn push_lacp_conversations_steers_only_enslaved_members() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, _interfaces, mut w, _server) = bond_server(
        nos_proto::PortAggregateMode::Lacp,
        false,
        "lacpd",
        tmp.path(),
    )
    .await;
    let push = |discard_wrong| {
        InterfaceRequest::PushLacpConversations(nos_proto::LacpAggregateConversations {
            aggregate: "bond1".to_string(),
            links: ["eth0", "ethX"]
                .iter()
                .zip([10u16, 20])
                .map(|(m, c)| nos_proto::LacpLinkConversations {
                    member: (*m).to_string(),
                    link_number: 1,
                    mask: mask_of(&[c]),
                })
                .collect(),
            discard_wrong,
        })
    };
    // eth0 is not enslaved yet: nothing to steer.
    w.send(push(true)).await.unwrap();
    let s = wait_steered(&driver, |s| s.aggregate == "bond1").await;
    assert!(s.links.is_empty(), "not enslaved");

    w.send(InterfaceRequest::PushLacpMembers(
        nos_proto::LacpAggregateMembers {
            aggregate: "bond1".to_string(),
            active_members: vec!["eth0".to_string()],
        },
    ))
    .await
    .unwrap();
    // The member push re-steers with the stored masks; ethX is not a member.
    let s = wait_steered(&driver, |s| !s.links.is_empty()).await;
    assert_eq!(s.links, [("eth0".to_string(), vec![10])]);
    assert!(s.discard_wrong && !s.s_vlan);

    // An empty push removes everything.
    w.send(InterfaceRequest::PushLacpConversations(
        nos_proto::LacpAggregateConversations {
            aggregate: "bond1".to_string(),
            links: vec![],
            discard_wrong: false,
        },
    ))
    .await
    .unwrap();
    let n = driver.steered.lock().unwrap().len();
    let s = wait_steered(&driver, |s| !s.discard_wrong && s.links.is_empty()).await;
    assert_eq!(s.aggregate, "bond1");
    assert!(driver.steered.lock().unwrap().len() >= n);
}

#[tokio::test]
async fn push_for_an_unknown_aggregate_applies_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, _interfaces, mut w, _server) = bond_server(
        nos_proto::PortAggregateMode::Lacp,
        false,
        "lacpd",
        tmp.path(),
    )
    .await;
    w.send(InterfaceRequest::PushLacpMembers(
        nos_proto::LacpAggregateMembers {
            aggregate: "nope".to_string(),
            active_members: vec!["eth0".to_string()],
        },
    ))
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(driver.applied().len(), 0, "{:?}", driver.applied());
}

// ---- live role gate (#364): refused roles are disconnected, others served ----

async fn connect_role(
    path: &std::path::Path,
    role: nos_proto::Role,
) -> (
    FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<InterfaceEvent>>,
    FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<InterfaceRequest>>,
) {
    let stream = shared()
        .identity(role.as_str(), "x")
        .connect(path, &nos_pki::PeerId::new("interfaced", ""))
        .await
        .unwrap();
    let (r, w) = tokio::io::split(stream);
    (
        FramedRead::new(r, IpcCodec::<InterfaceEvent>::default()),
        FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default()),
    )
}

#[tokio::test]
async fn queries_and_pushes_are_gated_by_role_over_the_live_server() {
    use nos_proto::Role;
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let interfaces = Arc::new(RwLock::new(sample_interfaces().await));
    let _server = server::start(
        &path,
        interfaces,
        Arc::new(NoopInterfaceDriver),
        &shared().identity("interfaced", ""),
    )
    .unwrap();

    let queriers = [
        Role::User,
        Role::Restd,
        Role::Bgpd,
        Role::Ribd,
        Role::Ospfd,
        Role::Ospfv3d,
        Role::Fdbd,
        Role::Stpd,
        Role::Sflowd,
    ];
    for role in Role::ALL {
        // A query: a real reply for the allow list, a closed connection else.
        let (mut r, mut w) = connect_role(&path, role).await;
        w.send(InterfaceRequest::GetInterfaces).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), r.next())
            .await
            .unwrap_or_else(|_| panic!("{role:?}: connection left open with no reply"));
        if queriers.contains(&role) {
            assert!(
                matches!(reply, Some(Ok(InterfaceEvent::Interfaces(ref v))) if v.len() == 2),
                "{role:?}: {reply:?}"
            );
        } else {
            assert!(
                reply.is_none_or(|e| e.is_err()),
                "{role:?} must get no reply"
            );
        }

        // The pushes are fire-and-forget: kept open for the one owner,
        // disconnected for everyone else.
        let pushes: [(Role, InterfaceRequest); 3] = [
            (
                Role::Lacpd,
                InterfaceRequest::PushLacpMembers(nos_proto::LacpAggregateMembers {
                    aggregate: "nope".to_string(),
                    active_members: vec![],
                }),
            ),
            (
                Role::Bfdd,
                InterfaceRequest::PushBfdMembers(nos_proto::BfdAggregateMembers {
                    aggregate: "nope".to_string(),
                    up_members: vec![],
                }),
            ),
            (Role::Stpd, InterfaceRequest::SetStpPortStates(Vec::new())),
        ];
        for (owner, req) in pushes {
            let (mut r, mut w) = connect_role(&path, role).await;
            w.send(req).await.unwrap();
            let next = tokio::time::timeout(
                Duration::from_secs(if role == owner { 1 } else { 5 }),
                r.next(),
            )
            .await;
            if role == owner {
                assert!(next.is_err(), "{role:?} owns this push but was refused");
            } else {
                let closed = next.unwrap_or_else(|_| {
                    panic!("{role:?}: a refused push left the connection open")
                });
                assert!(closed.is_none_or(|e| e.is_err()), "{role:?}");
            }
        }
    }
}

#[tokio::test]
async fn get_interface_fills_link_from_the_driver() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let interfaces = Arc::new(RwLock::new(sample_interfaces().await));
    let _server = server::start(
        &path,
        interfaces,
        Arc::new(RecordingDriver::default()),
        &shared().identity("interfaced", ""),
    )
    .unwrap();
    let (mut reader, mut writer) = connect(&path).await;
    writer
        .send(InterfaceRequest::GetInterface {
            name: "eth0".to_string(),
        })
        .await
        .unwrap();
    let InterfaceEvent::Interface(st) = next_event(&mut reader).await else {
        panic!("expected Interface");
    };
    let link = st.link.expect("link");
    assert!(link.admin_up && !link.oper_up);
    assert_eq!(link.down_reason.as_deref(), Some("dev:eth0"));
    assert_eq!(link.last_change_secs, Some(7));
    let c = link.counters.expect("counters");
    assert_eq!((c.rx_packets, c.rx_bytes, c.tx_packets), (4, 400, 5));
    // the untagged sub-link lives on the parent device itself
    let sub = st.subinterfaces.iter().find(|s| s.tag == 0).unwrap();
    assert_eq!(
        sub.link.as_ref().unwrap().down_reason.as_deref(),
        Some("dev:eth0")
    );
}

#[tokio::test]
async fn noop_driver_leaves_link_unobserved() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let interfaces = Arc::new(RwLock::new(sample_interfaces().await));
    let _server = server::start(
        &path,
        interfaces,
        Arc::new(NoopInterfaceDriver),
        &shared().identity("interfaced", ""),
    )
    .unwrap();
    let (mut reader, mut writer) = connect(&path).await;
    writer.send(InterfaceRequest::GetInterfaces).await.unwrap();
    let InterfaceEvent::Interfaces(all) = next_event(&mut reader).await else {
        panic!("expected Interfaces");
    };
    assert!(all.iter().all(|i| i.link.is_none()));
    assert!(all
        .iter()
        .all(|i| i.link.as_ref().is_none_or(|l| l.counters.is_none())));
}

/// A server over domain `bd1` (snooping as asked) whose fake kernel holds one
/// group on port 5 (`eth1`) and a router port; a client connected as `role`.
async fn mdb_server(
    snooping: bool,
    mdb: bool,
    role: &str,
    dir: &std::path::Path,
) -> (
    FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<InterfaceEvent>>,
    FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<InterfaceRequest>>,
    tokio::task::JoinHandle<()>,
) {
    let path = dir.join("interface.sock");
    let cfg = nos_proto::Config {
        broadcast_domains: vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            igmp_snooping: snooping,
            ..Default::default()
        }],
        ..Default::default()
    };
    let interfaces = Arc::new(RwLock::new(
        nos_interface::state::build_from_config(&cfg, &NoopInterfaceDriver, &Interfaces::new())
            .await,
    ));
    let snapshot = nos_interface::driver::MdbSnapshot {
        bridge_index: 3,
        dump: nos_mdb::Dump {
            entries: vec![nos_mdb::PortEntry {
                bridge: 3,
                group: "239.1.2.3".parse().unwrap(),
                vid: 0,
                port: 5,
                permanent: false,
                mode: None,
                timer: Some(12_000),
                source: None,
                sources: vec![],
            }],
            routers: vec![nos_mdb::RouterPort {
                bridge: 3,
                port: 5,
                permanent: false,
            }],
            skipped_l2: 0,
        },
        names: [(5, "eth1".to_string())].into(),
    };
    let driver = Arc::new(RecordingDriver {
        mdb: mdb.then_some(snapshot),
        ..Default::default()
    });
    let server = server::start(
        &path,
        interfaces,
        driver,
        &shared().identity("interfaced", ""),
    )
    .unwrap();
    let stream = shared()
        .identity(role, "")
        .connect(&path, &nos_pki::PeerId::new("interfaced", ""))
        .await
        .unwrap();
    let (r, w) = tokio::io::split(stream);
    (
        FramedRead::new(r, IpcCodec::<InterfaceEvent>::default()),
        FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default()),
        server,
    )
}

fn get_mdb(domain: &str) -> InterfaceRequest {
    InterfaceRequest::GetMdb {
        domain: domain.to_string(),
    }
}

#[tokio::test]
async fn get_mdb_lists_groups_ports_and_router_ports() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, _s) = mdb_server(true, true, "user", tmp.path()).await;
    w.send(get_mdb("bd1")).await.unwrap();
    let InterfaceEvent::Mdb(v) = next_event(&mut r).await else {
        panic!("expected Mdb");
    };
    assert!(v.snooping && !v.truncated);
    assert_eq!(v.router_ports, ["eth1"]);
    assert_eq!(v.groups.len(), 1);
    assert_eq!(v.groups[0].group.to_string(), "239.1.2.3");
    assert_eq!(v.groups[0].ports[0].port, "eth1");
    assert_eq!(v.groups[0].ports[0].expires_secs, Some(120));
}

#[tokio::test]
async fn get_mdb_with_snooping_off_is_empty_not_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, _s) = mdb_server(false, true, "restd", tmp.path()).await;
    w.send(get_mdb("bd1")).await.unwrap();
    let InterfaceEvent::Mdb(v) = next_event(&mut r).await else {
        panic!("expected Mdb");
    };
    assert!(!v.snooping && v.groups.is_empty() && v.router_ports.is_empty());
}

#[tokio::test]
async fn get_mdb_unknown_domain_is_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, _s) = mdb_server(true, true, "user", tmp.path()).await;
    w.send(get_mdb("nope")).await.unwrap();
    assert!(matches!(next_event(&mut r).await, InterfaceEvent::NotFound));
}

#[tokio::test]
async fn get_mdb_kernel_failure_answers_no_groups() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, _s) = mdb_server(true, false, "user", tmp.path()).await;
    w.send(get_mdb("bd1")).await.unwrap();
    let InterfaceEvent::Mdb(v) = next_event(&mut r).await else {
        panic!("expected Mdb");
    };
    assert!(v.snooping && v.groups.is_empty());
}

#[tokio::test]
async fn get_mdb_is_refused_to_other_roles() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, _s) = mdb_server(true, true, "bgpd", tmp.path()).await;
    w.send(get_mdb("bd1")).await.unwrap();
    // The server drops the connection instead of answering.
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), r.next())
        .await
        .expect("no close within 5s");
    assert!(end.is_none() || end.unwrap().is_err());
}

/// A server over domain `bd1` and interface `eth0` (table `rt1`), with a fake
/// kernel holding neighbours and FDB entries; a client connected as `role`.
async fn dump_server(
    role: &str,
    dir: &std::path::Path,
) -> (
    FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<InterfaceEvent>>,
    FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<InterfaceRequest>>,
    Arc<RecordingDriver>,
    tokio::task::JoinHandle<()>,
) {
    use nos_interface::driver::bridge_fdb::RawFdbEntry;
    use nos_interface::driver::neighbours::RawNeighbour;
    use nos_proto::{NeighbourOrigin, NeighbourState};
    let path = dir.join("interface.sock");
    let cfg = nos_proto::Config {
        broadcast_domains: vec![nos_proto::BroadcastDomain {
            name: "bd1".to_string(),
            ..Default::default()
        }],
        interfaces: vec![nos_proto::Interface {
            name: "eth0".to_string(),
            subinterfaces: vec![nos_proto::Subinterface {
                tag: 0,
                routing_table: Some("rt1".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let interfaces = Arc::new(RwLock::new(
        nos_interface::state::build_from_config(&cfg, &NoopInterfaceDriver, &Interfaces::new())
            .await,
    ));
    let neigh = |a: &str, ifname: &str, origin| RawNeighbour {
        address: a.parse().unwrap(),
        mac: Some("02:00:00:00:00:02".to_string()),
        interface: ifname.to_string(),
        state: NeighbourState::Reachable,
        origin,
    };
    let fdb = |mac: &str, port: &str, permanent: bool| RawFdbEntry {
        mac: mac.to_string(),
        port: port.to_string(),
        vlan: 0,
        permanent,
        extern_learn: false,
        noarp: false,
        age_secs: Some(4),
    };
    let driver = Arc::new(RecordingDriver {
        neighbours: vec![
            neigh("10.0.0.2", "eth0", NeighbourOrigin::Dynamic),
            neigh("10.0.0.3", "eth0", NeighbourOrigin::Static),
            neigh("10.0.1.2", "eth1", NeighbourOrigin::Dynamic),
        ],
        fdb: vec![
            fdb("02:00:00:00:00:0a", "eth1", false),
            fdb("02:00:00:00:00:0b", "vx100", false),
            fdb("02:00:00:00:00:0c", "br1", true),
        ],
        ..Default::default()
    });
    let server = server::start(
        &path,
        interfaces,
        driver.clone(),
        &shared().identity("interfaced", ""),
    )
    .unwrap();
    let stream = shared()
        .identity(role, "")
        .connect(&path, &nos_pki::PeerId::new("interfaced", ""))
        .await
        .unwrap();
    let (r, w) = tokio::io::split(stream);
    (
        FramedRead::new(r, IpcCodec::<InterfaceEvent>::default()),
        FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default()),
        driver,
        server,
    )
}

fn neighbours_req(table: Option<&str>, interface: Option<&str>) -> InterfaceRequest {
    InterfaceRequest::GetNeighbours {
        family: nos_proto::NeighbourFamily::V4,
        routing_table: table.map(str::to_string),
        interface: interface.map(str::to_string),
    }
}

#[tokio::test]
async fn get_neighbours_filters_by_interface_and_routing_table() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, _d, _s) = dump_server("user", tmp.path()).await;
    for (table, iface, want) in [
        (None, None, 3),
        (None, Some("eth0"), 2),
        (Some("rt1"), None, 2),
        (Some("nope"), None, 0),
    ] {
        w.send(neighbours_req(table, iface)).await.unwrap();
        let InterfaceEvent::Neighbours(t) = next_event(&mut r).await else {
            panic!("expected Neighbours");
        };
        assert_eq!(
            (t.rows.len(), t.truncated),
            (want, false),
            "{table:?} {iface:?}"
        );
        if table == Some("rt1") {
            assert!(t
                .rows
                .iter()
                .all(|e| e.routing_table.as_deref() == Some("rt1")));
        }
    }
}

#[tokio::test]
async fn clear_neighbours_deletes_dynamic_entries_only() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, d, _s) = dump_server("restd", tmp.path()).await;
    w.send(InterfaceRequest::ClearNeighbours {
        family: nos_proto::NeighbourFamily::V4,
        routing_table: None,
        interface: Some("eth0".into()),
        address: None,
    })
    .await
    .unwrap();
    assert!(matches!(
        next_event(&mut r).await,
        InterfaceEvent::Cleared { count: 1 }
    ));
    // A named static entry is refused; a named dynamic one goes.
    for (addr, want) in [("10.0.0.3", 0), ("10.0.1.2", 1)] {
        w.send(InterfaceRequest::ClearNeighbours {
            family: nos_proto::NeighbourFamily::V4,
            routing_table: None,
            interface: None,
            address: Some(addr.parse().unwrap()),
        })
        .await
        .unwrap();
        let InterfaceEvent::Cleared { count } = next_event(&mut r).await else {
            panic!("expected Cleared");
        };
        assert_eq!(count, want, "{addr}");
    }
    assert_eq!(
        *d.deleted.lock().unwrap(),
        ["eth0 10.0.0.2", "eth1 10.0.1.2"]
    );
}

#[tokio::test]
async fn get_fdb_lists_a_plain_domain_without_vxlan_ports() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, _d, _s) = dump_server("user", tmp.path()).await;
    w.send(InterfaceRequest::GetFdb {
        domain: "bd1".into(),
        mac: None,
    })
    .await
    .unwrap();
    let InterfaceEvent::Fdb(t) = next_event(&mut r).await else {
        panic!("expected Fdb");
    };
    assert_eq!((t.domain.as_str(), t.vni), ("bd1", 0));
    let macs: Vec<_> = t.macs.iter().map(|m| m.mac.as_str()).collect();
    assert_eq!(macs, ["02:00:00:00:00:0a", "02:00:00:00:00:0c"]);
    w.send(InterfaceRequest::GetFdb {
        domain: "bd1".into(),
        mac: Some("02:00:00:00:00:0c".into()),
    })
    .await
    .unwrap();
    let InterfaceEvent::Fdb(t) = next_event(&mut r).await else {
        panic!("expected Fdb");
    };
    assert_eq!(t.macs.len(), 1);
    w.send(InterfaceRequest::GetFdb {
        domain: "nope".into(),
        mac: None,
    })
    .await
    .unwrap();
    assert!(matches!(next_event(&mut r).await, InterfaceEvent::NotFound));
}

#[tokio::test]
async fn clear_fdb_deletes_dynamic_entries_and_knows_unknown_domains() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut r, mut w, d, _s) = dump_server("user", tmp.path()).await;
    let clear =
        |domain: &str, mac: Option<&str>, interface: Option<&str>| InterfaceRequest::ClearFdb {
            domain: domain.into(),
            mac: mac.map(str::to_string),
            interface: interface.map(str::to_string),
        };
    // The permanent entry and the VXLAN-port entry stay.
    w.send(clear("bd1", None, None)).await.unwrap();
    assert!(matches!(
        next_event(&mut r).await,
        InterfaceEvent::Cleared { count: 1 }
    ));
    w.send(clear("bd1", Some("02:00:00:00:00:0a"), Some("eth9")))
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut r).await,
        InterfaceEvent::Cleared { count: 0 }
    ));
    w.send(clear("nope", None, None)).await.unwrap();
    assert!(matches!(next_event(&mut r).await, InterfaceEvent::NotFound));
    assert_eq!(*d.deleted.lock().unwrap(), ["eth1 02:00:00:00:00:0a"]);
}

/// #2068: a lease is shown and applied, a push replaces the whole set, and a
/// resync keeps it. A subinterface without a client has none.
#[tokio::test]
async fn a_dhcp_lease_is_an_address_until_the_next_push() {
    use nos_proto::DhcpLeaseAddress;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("interface.sock");
    let sub = |tag, client: bool| nos_proto::Subinterface {
        tag,
        addresses: vec![sample_address()],
        dhcp_client: client.then(|| "p".to_string()),
        ..Default::default()
    };
    let cfg = nos_proto::Config {
        interfaces: vec![nos_proto::Interface {
            name: "eth0".into(),
            subinterfaces: vec![sub(0, true), sub(7, false)],
            ..Default::default()
        }],
        port_aggregates: vec![nos_proto::PortAggregate {
            name: "bond1".into(),
            subinterfaces: vec![sub(5, true)],
            ..Default::default()
        }],
        ..Default::default()
    };
    let build = nos_interface::state::build_from_config;
    let first = build(&cfg, &NoopInterfaceDriver, &Interfaces::new()).await;
    assert!(first.dhcp("eth0", 0).unwrap().unknown());
    let state = Arc::new(RwLock::new(first));
    let driver = Arc::new(RecordingDriver::default());
    let _server = server::start(
        &path,
        state.clone(),
        driver.clone(),
        &shared().identity("interfaced", ""),
    )
    .unwrap();
    let stream = shared()
        .identity("dhcpcd", "")
        .connect(&path, &nos_pki::PeerId::new("interfaced", ""))
        .await
        .unwrap();
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<InterfaceEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<InterfaceRequest>::default());
    let push = |interface: &str, tag, addresses: &[&str]| InterfaceRequest::PushDhcpLease {
        interface: interface.into(),
        tag,
        leases: addresses
            .iter()
            .map(|a| DhcpLeaseAddress {
                address: a.parse().unwrap(),
                valid_secs: 600,
                preferred_secs: 300,
            })
            .collect(),
    };
    for (interface, tag) in [("eth0", 7), ("eth0", 9), ("eth9", 0)] {
        writer.send(push(interface, tag, &[])).await.unwrap();
        let e = next_event(&mut reader).await;
        assert!(matches!(e, InterfaceEvent::NotFound), "{interface}.{tag}");
    }
    // The second address is configured: it is not shown twice.
    let two = push("eth0", 0, &["10.0.9.5/24", "10.0.0.1/24"]);
    writer.send(two).await.unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        InterfaceEvent::Applied
    ));
    assert_eq!(driver.applied(), [("eth0".to_string(), false)]);
    writer
        .send(push("bond1", 5, &["10.0.8.5/24"]))
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut reader).await,
        InterfaceEvent::Applied
    ));
    // A resync that began before the push has the lease too.
    let previous = state.read().await.clone();
    let again = build(&cfg, &NoopInterfaceDriver, &previous).await;
    *state.write().await = again;
    let show = |i: &str| InterfaceRequest::GetInterface { name: i.into() };
    for (leases, shown) in [(&["10.0.9.5/24"][..], 2), (&[], 1)] {
        writer.send(push("eth0", 0, leases)).await.unwrap();
        next_event(&mut reader).await;
        writer.send(show("eth0")).await.unwrap();
        let InterfaceEvent::Interface(s) = next_event(&mut reader).await else {
            panic!("no interface");
        };
        let s = &s.subinterfaces[0];
        assert_eq!((s.addresses.len(), s.dhcp_leases.len()), (shown, shown - 1));
    }
    writer
        .send(InterfaceRequest::GetPortAggregate {
            name: "bond1".into(),
        })
        .await
        .unwrap();
    let InterfaceEvent::PortAggregate(a) = next_event(&mut reader).await else {
        panic!("no aggregate");
    };
    let lease = a.subinterfaces[0].dhcp_leases[0];
    assert_eq!(lease.address.to_string(), "10.0.8.5/24");
    assert!((590..=600).contains(&lease.valid_secs));
    // Without the client in the config the lease is gone.
    let mut off = cfg.clone();
    off.interfaces[0].subinterfaces[0].dhcp_client = None;
    let previous = state.read().await.clone();
    let off = build(&off, &NoopInterfaceDriver, &previous).await;
    assert!(off.dhcp("eth0", 0).is_none());
}
