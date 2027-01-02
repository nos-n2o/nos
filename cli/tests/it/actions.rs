//! Drives `nos_cli::actions::handle_action` — every shell action — against
//! fake daemons over real TLS sockets (#131): a stateful fake `nos-configd`,
//! a fake broker, and one canned fake per queried daemon.

#![allow(
    clippy::excessive_nesting,
    clippy::match_wildcard_for_single_variants,
    clippy::too_many_lines
)]

use crate::common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{commit, discard, leave_open, run, serve, serve_with, snapshot, Lab};
use nos_cli::actions;
use nos_cli::session::{self, Mode};
use nos_pki::testing::shared;
use nos_proto::{
    BfdEvent, BfdRequest, BgpEvent, BgpRequest, CommandDoc, ConfigDiff, Event, FdbEvent,
    FdbRequest, InterfaceEvent, InterfaceRequest, IsisEvent, IsisRequest, LacpEvent, LacpRequest,
    LldpEvent, LldpRequest, LogEvent, LogRequest, OspfEvent, OspfRequest, Ospfv3Event,
    Ospfv3Request, RadvEvent, RadvRequest, Request, RibEvent, RibRequest, ServiceRef, StpEvent,
    StpRequest, StpSummary, Topic, WatchdogEvent, WatchdogRequest,
};

/// Every request the fake `nos-logd` received (tests tell theirs apart by source).
static LOG_REQUESTS: Mutex<Vec<LogRequest>> = Mutex::new(Vec::new());

/// A `nos-configd` that keeps one in-progress config and applies edits to it.
fn fake_configd(path: &Path) {
    let running = common::base_running();
    let txn = Arc::new(Mutex::new(running.clone()));
    serve("configd", "", path, move |req: Request| {
        let mut cfg = txn.lock().unwrap();
        if matches!(req, Request::Subscribe) {
            // What `Role::User` subscribers get: the config, then the live flag (#1139).
            return vec![
                Event::Config(running.clone()),
                Event::SaveStatus { unsaved: true },
            ];
        }
        vec![match req {
            Request::Get | Request::Subscribe | Request::GetHistoryConfig { index: 0 } => {
                Event::Config(running.clone())
            }
            Request::Save { .. } => Event::Saved,
            Request::GetHistoryConfig { index: 1 } => Event::Config(nos_proto::Config {
                hostname: "old".into(),
                ..running.clone()
            }),
            Request::ListHistory => Event::History(vec![nos_proto::HistoryEntry {
                index: 1,
                time: 1_700_000_000,
                actor: "alice".into(),
                kind: "commit".into(),
            }]),
            Request::Rollback { index: 99, .. } | Request::GetHistoryConfig { index: 99 } => {
                Event::Error("no history entry 99".into())
            }
            Request::Rollback { .. } => Event::Committed {
                warnings: vec!["w".into()],
                unsaved: true,
            },
            Request::OpenTransaction { name, .. } | Request::GetTransaction { name } => {
                Event::Transaction(snapshot(&name, &cfg))
            }
            Request::ApplyOp { name, op, .. } => match op.apply(&mut cfg) {
                Ok(()) => Event::Transaction(snapshot(&name, &cfg)),
                Err(e) => Event::Error(e.to_string()),
            },
            Request::EditTransactionPath {
                path,
                value,
                position,
                ..
            } => {
                let mut doc = serde_json::to_value(&*cfg).unwrap();
                let done = match value {
                    Some(v) => nos_proto::config_path::set_at(
                        &mut doc,
                        &path,
                        serde_json::from_str(&v).unwrap(),
                        position.as_ref(),
                    ),
                    None => nos_proto::config_path::remove(&mut doc, &path),
                };
                match done
                    .map_err(|e| e.to_string())
                    .and_then(|()| serde_json::from_value(doc).map_err(|e| e.to_string()))
                {
                    Ok(new) => {
                        *cfg = new;
                        Event::TransactionEdit {
                            generation: 1,
                            dirty: true,
                            value: None,
                        }
                    }
                    Err(e) => Event::Error(e),
                }
            }
            Request::CommitTransaction { name, .. } if name == "refused" => {
                Event::Error("invalid".to_string())
            }
            Request::CommitTransaction { .. } => Event::Committed {
                warnings: vec![],
                unsaved: true,
            },
            Request::DiscardTransaction { .. } => Event::Discarded,
            Request::DiffTransaction { name } if name == "unchanged" => {
                Event::Diff(ConfigDiff::default())
            }
            Request::DiffTransaction { .. } => Event::Diff(nos_proto::diff_configs(&running, &cfg)),
            Request::Describe { topic } => Event::Description(CommandDoc {
                topic,
                summary: format!("{topic:?} summary"),
                detail: String::new(),
            }),
            other => Event::Error(format!("unexpected {other:?}")),
        }]
    });
}

fn fdb_table() -> FdbEvent {
    FdbEvent::Table(nos_proto::FdbTable {
        truncated: false,
        domain: "bd1".to_string(),
        vni: 1,
        bridge: None,
        vxlan: None,
        macs: vec![nos_proto::MacEntry {
            kind: None,
            mac: "02:00:00:00:00:01".to_string(),
            source: nos_proto::MacSource::Local,
            vtep: None,
            vteps: Vec::new(),
            esi: None,
            interface: Some("eth1".to_string()),
            age_secs: Some(3),
            vlan: None,
        }],
        neighbours: vec![nos_proto::NeighEntry {
            ip: "10.0.0.1".parse().unwrap(),
            mac: "02:00:00:00:00:01".to_string(),
            source: nos_proto::MacSource::Local,
            vtep: None,
        }],
        flood: Vec::new(),
        segments: Vec::new(),
        neigh_suppress: false,
        inner_vlans: Vec::new(),
        mcast_sync: Vec::new(),
    })
}

/// The fake `nos-mrouted`: one entry per family in every list; the rp-hash
/// table `none` has no multicast, `err` fails, `odd` gets a wrong reply.
fn mrouted_reply(r: nos_proto::mroute::MroutedRequest) -> nos_proto::mroute::MroutedEvent {
    use nos_proto::mroute::{self as m, MroutedEvent as E, MroutedRequest as R};
    let both = ["239.1.1.1", "ff3e::1"].map(|a| a.parse::<std::net::IpAddr>().unwrap());
    let table = || "rt1".to_string();
    match r {
        R::GetMroutes => E::Mroutes(
            both.iter()
                .map(|&group| m::MrouteEntry {
                    table: table(),
                    source: None,
                    group,
                    kind: m::MrouteKind::StarG,
                    iif: Some("eth1".into()),
                    oifs: vec!["eth2".into()],
                    rp: Some(group),
                    rpf_neighbor: None,
                    spt: false,
                    register: "none".into(),
                    packets: 1,
                    bytes: 100,
                    wrong_if: 0,
                    uptime_secs: 9,
                })
                .collect(),
        ),
        R::GetMembership => E::Membership(
            both.iter()
                .map(|&group| m::MembershipEntry {
                    table: table(),
                    interface: "eth1".into(),
                    group,
                    mode: m::FilterMode::Exclude,
                    sources: vec![],
                    version: 3,
                    last_reporter: group,
                    expires_secs: 200,
                })
                .collect(),
        ),
        R::GetInterfaces => E::Interfaces(
            [false, true]
                .map(|ipv6| m::MulticastInterfaceState {
                    table: table(),
                    interface: "eth1".into(),
                    ipv6,
                    vif: 1,
                    membership: true,
                    version: 3,
                    querier: true,
                    querier_address: None,
                    pim: ipv6,
                    dr: None,
                    is_dr: true,
                    neighbors: 0,
                    groups: 1,
                    ssm_ignored: 0,
                })
                .into(),
        ),
        R::GetPimNeighbors => E::PimNeighbors(
            both.iter()
                .map(|&address| m::PimNeighborEntry {
                    table: table(),
                    interface: "eth1".into(),
                    address,
                    dr_priority: Some(1),
                    generation_id: None,
                    dr: false,
                    uptime_secs: 5,
                    expires_secs: 100,
                })
                .collect(),
        ),
        R::GetPimRp => E::PimRp(
            both.iter()
                .map(|&rp| m::PimRpEntry {
                    table: table(),
                    groups: if rp.is_ipv6() {
                        "ff00::/8"
                    } else {
                        "224.0.0.0/4"
                    }
                    .parse()
                    .unwrap(),
                    rp,
                    priority: 0,
                    source: m::RpSource::Static,
                    r#override: false,
                    expires_secs: 0,
                    anycast_self: None,
                    anycast_peers: vec!["10.9.0.2".parse().unwrap()],
                })
                .collect(),
        ),
        R::GetPimBsr => E::PimBsr(vec![m::PimBsrState {
            table: table(),
            ipv6: false,
            bsr: None,
            priority: 0,
            hash_mask_len: 30,
            elected: false,
            candidate: false,
            expires_secs: 0,
        }]),
        R::GetPimRpHash { table, group } => match table.as_str() {
            "none" => E::PimRpHash(None),
            "err" => E::Error("no such table".into()),
            "odd" => E::PimRp(Vec::new()),
            _ => E::PimRpHash(Some(m::PimRpHash {
                table,
                group,
                rp: Some(group),
                source: Some(m::RpSource::Bsr),
                ssm: false,
            })),
        },
        R::SubscribeMembership
        | R::SubscribeSgInterest
        | R::PushInterest { .. }
        | R::SetGatewayDr { .. }
        | R::PushRelaySources { .. } => E::Error("not here".into()),
    }
}

#[allow(clippy::too_many_lines, reason = "one fixture row per daemon reply")]
fn lab() -> Lab {
    shared().install("user", "admin");
    let dir = tempfile::tempdir().unwrap();
    let sock = |n: &str| dir.path().join(format!("{n}.sock"));
    let config = sock("config");
    fake_configd(&config);

    let mut endpoints: HashMap<String, PathBuf> = HashMap::new();
    for (service, role, name) in [
        ("rib", "ribd", "rt1"),
        ("fdb", "fdbd", "bd1"),
        ("interfaces", "interfaced", ""),
        ("lacp", "lacpd", ""),
        ("lldp", "lldpd", ""),
        ("radv", "radvd", ""),
        ("udld", "udldd", ""),
        ("mrouted", "mrouted", ""),
        ("stp", "stpd", ""),
        ("bfd", "bfdd", ""),
        ("log", "logd", ""),
        ("bgp", "bgpd", "b1"),
        ("ospf", "ospfd", "o1"),
        ("ospfv3", "ospfv3d", "v3"),
        ("isis", "isisd", "i1"),
        ("ztp", "ztpd", ""),
        ("ntp", "ntpd", ""),
        ("sflow", "sflowd", ""),
        ("qos", "qosd", ""),
        ("macsec", "macsecd", ""),
        ("stamp", "stampd", ""),
        ("relay", "relayd", ""),
        ("dhcp-client", "dhcpcd", ""),
        ("probe", "probed", ""),
    ] {
        let path = sock(service);
        endpoints.insert(service.to_string(), path.clone());
        match service {
            "rib" => serve(role, name, &path, |r: RibRequest| {
                vec![match r {
                    RibRequest::Lookup { .. } => RibEvent::NoMatch,
                    RibRequest::GetSummary => RibEvent::Summary(nos_proto::RibSummary {
                        table: "rt1".to_string(),
                        vrf: Some("vrf-rt1".to_string()),
                        kernel_table: Some(100),
                        ipv4_prefixes: 1,
                        ipv6_prefixes: 0,
                        sources: vec![],
                    }),
                    RibRequest::GetSrPolicies => {
                        RibEvent::SrPolicies(nos_proto::SrPolicies::default())
                    }
                    _ => RibEvent::RoutesPage {
                        routes: Vec::new(),
                        next: None,
                    },
                }]
            }),
            "fdb" => serve(role, name, &path, |_: FdbRequest| vec![fdb_table()]),
            "interfaces" => serve(role, name, &path, |r: InterfaceRequest| {
                vec![match r {
                    InterfaceRequest::GetInterfaces => InterfaceEvent::Interfaces(Vec::new()),
                    InterfaceRequest::GetPortAggregates => {
                        InterfaceEvent::PortAggregates(Vec::new())
                    }
                    InterfaceRequest::GetNeighbours { .. } => {
                        InterfaceEvent::Neighbours(nos_proto::NeighbourTable {
                            rows: Vec::new(),
                            truncated: true,
                        })
                    }
                    InterfaceRequest::ClearNeighbours { .. } => {
                        InterfaceEvent::Cleared { count: 2 }
                    }
                    InterfaceRequest::ClearFdb { domain, .. } if domain == "plain" => {
                        InterfaceEvent::Cleared { count: 1 }
                    }
                    _ => InterfaceEvent::NotFound,
                }]
            }),
            "lacp" => serve(role, name, &path, |_: LacpRequest| {
                vec![LacpEvent::Summary(Vec::new())]
            }),
            "lldp" => serve(role, name, &path, |_: LldpRequest| {
                vec![LldpEvent::Neighbors(Vec::new())]
            }),
            "udld" => serve(role, name, &path, |r: nos_proto::UdldRequest| {
                vec![match r {
                    nos_proto::UdldRequest::GetPorts => {
                        nos_proto::UdldEvent::Ports(vec![nos_proto::UdldPortStatus {
                            interface: "eth1".to_string(),
                            mode: nos_proto::UdldMode::Log,
                            state: nos_proto::UdldState::Bidirectional,
                            neighbours: vec!["0200000000b2 eth2".to_string()],
                            err_disabled: false,
                        }])
                    }
                    nos_proto::UdldRequest::Clear { interface } => {
                        nos_proto::UdldEvent::Cleared(interface == "eth1")
                    }
                }]
            }),
            "mrouted" => serve(role, name, &path, |r: nos_proto::mroute::MroutedRequest| {
                vec![mrouted_reply(r)]
            }),
            "ztp" => serve(role, name, &path, |_: nos_proto::ZtpRequest| {
                vec![nos_proto::ZtpEvent::Status(nos_proto::ZtpStatus {
                    state: nos_proto::ZtpState::Idle,
                    interface: None,
                    url: None,
                    last_error: None,
                    attempts: 0,
                    applied_at: None,
                })]
            }),
            "ntp" => serve(role, name, &path, |_: nos_proto::NtpRequest| {
                vec![nos_proto::NtpEvent::Status(nos_proto::NtpStatus {
                    synchronized: true,
                    clock_driver: "noop".into(),
                    last_step: None,
                    last_slew: None,
                    panic: None,
                    servers: vec![],
                })]
            }),
            "sflow" => serve(role, name, &path, |_: nos_proto::SflowRequest| {
                vec![nos_proto::SflowEvent::Status(nos_proto::SflowStatus {
                    sampling_rate: 4096,
                    polling_interval: 30,
                    collectors: vec![],
                    interfaces: vec![],
                })]
            }),
            "qos" => serve(role, name, &path, |_: nos_proto::QosRequest| {
                vec![nos_proto::QosEvent::Status(nos_proto::QosStatus {
                    interfaces: vec![],
                })]
            }),
            "macsec" => serve(role, name, &path, |_: nos_proto::MacsecRequest| {
                vec![nos_proto::MacsecEvent::Status(nos_proto::MacsecStatus {
                    links: vec![],
                })]
            }),
            "stamp" => serve(role, name, &path, |r: nos_proto::StampRequest| {
                vec![match r {
                    nos_proto::StampRequest::GetSessions => {
                        nos_proto::StampEvent::Sessions(vec![nos_proto::StampSessionStatus {
                            name: "to-b".into(),
                            interface: Some("eth1.0".into()),
                            routing_table: None,
                            destination: "10.0.0.2".parse().unwrap(),
                            port: 862,
                            profile: "core".into(),
                            state: nos_proto::StampSessionState::Up,
                            authenticated: false,
                            blocked: String::new(),
                            sent: 3,
                            received: 3,
                            lost: 0,
                            auth_failures: 0,
                            invalid_replies: 0,
                            discarded_samples: 0,
                            last: Some(nos_proto::StampResult::default()),
                            delay_threshold_exceeded: false,
                            loss_threshold_exceeded: false,
                            advertised_min_us: Some(900),
                            advertised_max_us: Some(950),
                            advertisements: 1,
                        }])
                    }
                    _ => nos_proto::StampEvent::Reflector(vec![]),
                }]
            }),
            "relay" => serve(role, name, &path, |_: nos_proto::RelayRequest| {
                vec![nos_proto::RelayEvent::Status(nos_proto::RelayStatus {
                    links: vec![],
                })]
            }),
            "dhcp-client" => serve(role, name, &path, |_: nos_proto::DhcpClientRequest| {
                vec![nos_proto::DhcpClientEvent::Status(
                    nos_proto::DhcpClientStatus {
                        clients: vec![nos_proto::DhcpClientLinkStatus {
                            interface: "eth1.0".into(),
                            ..Default::default()
                        }],
                    },
                )]
            }),
            "probe" => serve(role, name, &path, |_: nos_proto::ProbeRequest| {
                vec![
                    nos_proto::ProbeEvent::Started {
                        dst: "192.0.2.1".parse().unwrap(),
                    },
                    nos_proto::ProbeEvent::Done(nos_proto::probe::Summary {
                        sent: 1,
                        received: 1,
                        loss_permille: 0,
                        min_us: Some(300),
                        avg_us: Some(300),
                        max_us: Some(300),
                        mdev_us: Some(0),
                        truncated: None,
                        reached: true,
                    }),
                ]
            }),
            "radv" => serve(role, name, &path, |_: RadvRequest| {
                vec![RadvEvent::Advertisements(Vec::new())]
            }),
            "stp" => serve(role, name, &path, |_: StpRequest| {
                vec![StpEvent::Summary(StpSummary::default())]
            }),
            "bfd" => serve(role, name, &path, |_: BfdRequest| {
                vec![BfdEvent::Sessions(Vec::new())]
            }),
            // A tail replies once, then the fake closes the stream.
            "log" => serve_with(role, name, &path, true, |r: LogRequest| {
                LOG_REQUESTS.lock().unwrap().push(r);
                vec![LogEvent::Logs(Vec::new())]
            }),
            "bgp" => serve(role, name, &path, |r: BgpRequest| {
                vec![match r {
                    BgpRequest::GetEvpnRoutesPage { .. } => BgpEvent::EvpnRoutesPage {
                        routes: Vec::new(),
                        next: None,
                    },
                    BgpRequest::GetFlowspecRoutesPage { .. } => BgpEvent::FlowspecRoutesPage {
                        routes: Vec::new(),
                        next: None,
                    },
                    BgpRequest::GetVpnRoutesPage { .. } => BgpEvent::VpnRoutesPage {
                        routes: Vec::new(),
                        next: None,
                    },
                    BgpRequest::GetLabeledRoutesPage { .. } => BgpEvent::LabeledRoutesPage {
                        routes: vec![nos_proto::LabeledRouteSummary {
                            peer: "192.0.2.1".parse().unwrap(),
                            prefix: "10.20.0.0/24".into(),
                            label: 3001,
                            next_hop: "192.0.2.1".parse().unwrap(),
                            as_path: "65001".into(),
                            local_pref: 100,
                            best: true,
                        }],
                        next: None,
                    },
                    BgpRequest::GetLinkStatePage { .. } => BgpEvent::LinkStatePage {
                        routes: Vec::new(),
                        sources: vec![nos_proto::LinkStateSourceStatus::default()],
                        next: None,
                    },
                    BgpRequest::GetRpkiSummary => BgpEvent::RpkiSummary(Vec::new()),
                    BgpRequest::ShowBmp { .. } => BgpEvent::BmpStatus(Vec::new()),
                    BgpRequest::GetRoutesPage { .. } => BgpEvent::RoutesPage {
                        routes: Vec::new(),
                        next: None,
                    },
                    // 192.0.2.9 is a peer-group keeping its received routes.
                    BgpRequest::SendRouteRefresh { peer } if peer.to_string() == "192.0.2.9" => {
                        BgpEvent::SoftInReevaluated {
                            families: vec![nos_proto::FamilyReeval {
                                family: nos_proto::ReevalFamily::Ipv4Unicast,
                                retained: 2,
                                accepted: 1,
                            }],
                        }
                    }
                    BgpRequest::SendRouteRefresh { .. } => BgpEvent::RouteRefreshSent,
                    BgpRequest::ClearPeer { .. } => BgpEvent::PeerCleared,
                    _ => BgpEvent::Summary(Vec::new()),
                }]
            }),
            "ospf" => serve(role, name, &path, |r: OspfRequest| {
                vec![match r {
                    OspfRequest::GetDatabase => OspfEvent::Database(Vec::new()),
                    OspfRequest::GetInterfaces => OspfEvent::Interfaces(Vec::new()),
                    OspfRequest::GetRoutes => OspfEvent::Routes(Vec::new()),
                    OspfRequest::GetInstance => OspfEvent::Instance(instance_summary()),
                    _ => OspfEvent::Neighbors(Vec::new()),
                }]
            }),
            "isis" => serve(role, name, &path, |r: IsisRequest| {
                vec![match r {
                    IsisRequest::GetInterfaces => IsisEvent::Interfaces(Vec::new()),
                    _ => IsisEvent::Neighbors(Vec::new()),
                }]
            }),
            _ => serve(role, name, &path, |r: Ospfv3Request| {
                vec![match r {
                    Ospfv3Request::GetDatabase => Ospfv3Event::Database(Vec::new()),
                    Ospfv3Request::GetInterfaces => Ospfv3Event::Interfaces(Vec::new()),
                    Ospfv3Request::GetRoutes => Ospfv3Event::Routes(Vec::new()),
                    Ospfv3Request::GetInstance => Ospfv3Event::Instance(instance_summary()),
                    _ => Ospfv3Event::Neighbors(Vec::new()),
                }]
            }),
        }
    }
    let config_path = config.clone();
    serve(
        "watchdog",
        "",
        &sock("watchdog"),
        move |r: WatchdogRequest| {
            let WatchdogRequest::ResolveEndpoint { service } = r else {
                return vec![WatchdogEvent::NotAvailable];
            };
            let key = match service {
                ServiceRef::Config => return vec![WatchdogEvent::Endpoint(config_path.clone())],
                ServiceRef::RibTable(t) if t == "rt1" => "rib",
                ServiceRef::FdbDomain(_) => "fdb",
                ServiceRef::Interfaces => "interfaces",
                ServiceRef::Lacp => "lacp",
                ServiceRef::Lldp => "lldp",
                ServiceRef::Radv => "radv",
                ServiceRef::Udld => "udld",
                ServiceRef::Mrouted => "mrouted",
                ServiceRef::Ztp => "ztp",
                ServiceRef::Ntp => "ntp",
                ServiceRef::Sflow => "sflow",
                ServiceRef::Qos => "qos",
                ServiceRef::Macsec => "macsec",
                ServiceRef::Stamp => "stamp",
                ServiceRef::Relay => "relay",
                ServiceRef::DhcpClient => "dhcp-client",
                ServiceRef::Probe => "probe",
                ServiceRef::Stp => "stp",
                ServiceRef::Bfd => "bfd",
                ServiceRef::Log => "log",
                ServiceRef::BgpInstance(_) => "bgp",
                ServiceRef::OspfInstance(_) => "ospf",
                ServiceRef::Ospfv3Instance(_) => "ospfv3",
                ServiceRef::IsisInstance(_) => "isis",
                _ => return vec![WatchdogEvent::NotAvailable],
            };
            vec![WatchdogEvent::Endpoint(endpoints[key].clone())]
        },
    );
    Lab {
        config,
        watchdog: sock("watchdog"),
        docs: Arc::new(Mutex::new(HashMap::new())),
        _dir: dir,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines, reason = "one fixture row per show command")]
async fn every_show_command_runs_against_its_daemon() {
    let lab = lab();
    let (mode, exited) = run(
        &lab,
        Mode::Operational,
        &[
            "help",
            "show config",
            "show config admin",
            "show config bgp instance b1",
            "show config bgp instance nope",
            "show route rt1",
            "show route rt1 10.0.0.1",
            "show route rt1 | json",
            "show route rt1 10.0.0.1 | json",
            "show route gone | json",
            "show bfd sessions | json",
            "show bfd sessions | jq '.[] | select(.state == \"up\")'",
            "show bfd sessions | jq .[].zz.y",
            "show route rt1 | jq .",
            "show bgp routes | jq .",
            "show version | jq .",
            "show route | jq length",
            "show route rt1 summary | jq .",
            "show route | jq .[].zz.y",
            "show bgp routes | json",
            "show version | json",
            "show config | display set",
            "show config bgp instance b1 | display set",
            "show config bgp instance nope | display set",
            "show config admin | display set",
            "show version | display set",
            "show bfd sessions | nope",
            "show route gone",
            "show fdb bd1",
            "show fdb",
            "show fdb mac 02:00:00:00:00:01",
            "show fdb mac 02:00:00:00:00:99",
            "show fdb bd1 mac 02:00:00:00:00:01",
            "show interface",
            "show interface eth9",
            "show interface brief",
            "show port-aggregate",
            "show port-aggregate bond9",
            "show lacp",
            "show lacp bond9",
            "show lacp detail",
            "show lacp bond9 detail",
            "show lldp neighbors interface eth0",
            "show lldp neighbors interface eth0 detail",
            "show lldp neighbors",
            "show arp",
            "show arp interface eth0",
            "show arp routing-table rt1",
            "show ipv6 neighbors",
            "show ipv6 neighbors interface eth0",
            "clear arp",
            "clear arp interface eth0",
            "clear arp address 10.0.0.2",
            "clear ipv6 neighbors",
            "clear fdb bd1",
            "clear fdb bd1 mac 02:00:00:00:00:01",
            "clear fdb bd1 interface eth1",
            "clear fdb nope",
            "show ztp",
            "show ntp",
            "show sflow",
            "show segment-routing policy",
            "show segment-routing policy table rt1",
            "show segment-routing policy table gone",
            "show qos",
            "show macsec",
            "show stamp sessions",
            "show stamp sessions to-b",
            "show stamp sessions gone",
            "show stamp reflector",
            "show qos interface eth1",
            "show dhcp-relay",
            "show dhcp client",
            "show dhcp client detail",
            "ping 192.0.2.1 count 1",
            "traceroute 192.0.2.1",
            "mtr 192.0.2.1 count 1",
            "show udld",
            "clear udld eth1",
            "clear udld eth9",
            "clear lldp unidirectional eth1",
            "show ip mroute",
            "show ipv6 mroute",
            "show ip igmp groups",
            "show ipv6 mld groups",
            "show ip igmp interface",
            "show ipv6 mld interface",
            "show ip pim interface",
            "show ipv6 pim interface",
            "show ip pim neighbor",
            "show ipv6 pim neighbor",
            "show ip pim rp",
            "show ipv6 pim rp",
            "show ip pim bsr",
            "show ipv6 pim bsr",
            "show ip pim rp-hash rt1 239.1.1.1",
            "show ipv6 pim rp-hash none ff3e::1",
            "show ip pim rp-hash err 239.1.1.1",
            "show ip pim rp-hash odd 239.1.1.1",
            "show ipv6 router-advertisements",
            "show ipv6 router-advertisements interface eth1",
            "show spanning-tree",
            "show spanning-tree detail",
            "show spanning-tree instance 1 detail",
            "show spanning-tree domain bd1 detail",
            "show bfd sessions",
            "show bfd sessions 192.0.2.1",
            "show bfd sessions detail",
            "show bfd sessions 192.0.2.1 detail",
            "show log",
            "show log configd --follow",
            "show log last 5",
            "show log level warn match foo",
            "show log last 0",
            "show log last 3 level error --follow match x y",
            "show log configd --follow level info last 2",
            "show bgp brief",
            "show bgp summary",
            "show bgp summary instance b1",
            "show bgp summary instance nope",
            "show bgp neighbor",
            "show bgp neighbor 192.0.2.2",
            "show bgp neighbor 192.0.2.99",
            "show bgp neighbor instance b1",
            "show bgp neighbor 192.0.2.2 instance b1",
            "show bgp neighbor instance nope",
            "show bgp evpn",
            "show bgp flowspec",
            "show bgp flowspec",
            "show bgp rpki",
            "show bgp bmp",
            "show bgp vpnv4",
            "show bgp vpnv6 rd 65001:1",
            "show bgp ipv4 labeled-unicast",
            "show bgp link-state",
            "show bgp link-state node",
            "show ospf neigh",
            "show ospf interface",
            "show ospf route",
            "show ospf database",
            "show ospf database router 1.1.1.1",
            "show ospf database bogus",
            "show ospf database router nothost",
            "show ospf neighbors",
            "show ospf segment-routing",
            "show ospf",
            "show ospf instance",
            "show ospfv3",
            "show ospfv3 instance",
            "show ospfv3 neigh",
            "show ospfv3 interface",
            "show ospfv3 route",
            "show ospfv3 database",
            "show ospfv3 database link 0x2001",
            "show ospfv3 database bogus",
            "show isis neighbor",
            "show isis interfaces",
            "show isis segment-routing",
            "clear bgp b1 192.0.2.2 soft-in",
            "clear bgp b1 192.0.2.9 soft-in",
            "clear bgp nope 192.0.2.2 soft-in",
            "clear bgp b1 192.0.2.2",
            "save",
            "show configuration history",
            "show configuration diff 1",
            "show configuration diff 1 0",
            "show configuration diff 99",
            "not a command",
        ],
        leave_open,
    )
    .await;
    assert_eq!(mode, Mode::Operational);
    assert!(!exited);
    // Docs are fetched lazily and cached once.
    assert!(!lab.docs.lock().unwrap().is_empty());
    let (_, exited) = run(&lab, Mode::Operational, &["exit"], leave_open).await;
    assert!(exited);

    assert_eq!(
        actions::resolve_config_socket(&lab.watchdog).await,
        lab.config
    );
    let missing = lab.config.with_file_name("none.sock");
    assert_eq!(
        actions::resolve_config_socket(&missing).await,
        PathBuf::from(nos_proto::DEFAULT_CONFIG_SOCKET)
    );
    let doc = actions::doc_for_blocking(&lab.config, &lab.docs, Topic::Save);
    assert!(doc.summary.contains("summary"));

    // The prompt's hostname follows the running config.
    let hostname = Arc::new(Mutex::new("nos".to_string()));
    let repainted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&repainted);
    let unsaved = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task = tokio::spawn(actions::subscribe_hostname_task(
        lab.config.clone(),
        Arc::clone(&hostname),
        Arc::clone(&unsaved),
        move || flag.store(true, std::sync::atomic::Ordering::Relaxed),
    ));
    for _ in 0..100 {
        if *hostname.lock().unwrap() == "r1" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    for _ in 0..100 {
        if unsaved.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    task.abort();
    assert!(
        unsaved.load(std::sync::atomic::Ordering::Relaxed),
        "live `*`"
    );
    assert_eq!(*hostname.lock().unwrap(), "r1");
    assert!(repainted.load(std::sync::atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn route_tables_summary_and_filters_run() {
    let lab = lab();
    let (mode, exited) = run(
        &lab,
        Mode::Operational,
        &[
            "show route",
            "show route | json",
            "show route rt1 summary",
            "show route rt1 summary | json",
            "show route rt1 protocol static",
            "show route rt1 protocol static | json",
            "show route rt1 prefix 10.0.0.0/24 longer",
            "show route gone summary",
        ],
        leave_open,
    )
    .await;
    assert_eq!(mode, Mode::Operational);
    assert!(!exited);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configuration_session_edits_commits_and_leaves() {
    let lab = lab();
    let (mode, _) = run(
        &lab,
        Mode::Operational,
        &[
            "configure t1",
            "help",
            "edit bgp instance b1",
            "set asn 65001",
            "show this",
            "diff",
            "up",
            "edit policy-definition p1",
            "set source line 1 accept",
            "set source line 9 reject",
            "set source line 0 reject",
            "show source",
            "edit source",
            "set source line 2 bogus-statement",
            "delete source line 2",
            "delete source line 9",
            "top",
            "set not-a-field 1",
            "rollback 1",
            "rollback 99",
            "commit",
        ],
        leave_open,
    )
    .await;
    assert_eq!(mode, Mode::Operational, "commit returns to operational");

    // Confirmed commits (#1144): arm, refuse a second, confirm, cancel.
    let (mode, _) = run(
        &lab,
        Mode::Operational,
        &[
            "configure c1",
            "edit bgp instance b1",
            "set asn 65002",
            "top",
            "commit confirmed 1",
        ],
        leave_open,
    )
    .await;
    assert_eq!(mode, Mode::Operational);
    let (mode, _) = run(
        &lab,
        Mode::Operational,
        &[
            "configure c2",
            "edit bgp instance b1",
            "set asn 65003",
            "top",
            "commit confirmed",
            "commit confirm",
            "commit cancel",
            "commit confirmed 1",
        ],
        leave_open,
    )
    .await;
    assert_eq!(mode, Mode::Operational, "the last one was accepted");
    let (_, _) = run(
        &lab,
        Mode::Operational,
        &["configure c3", "commit cancel", "commit confirm"],
        leave_open,
    )
    .await;

    // A refused commit leaves the transaction open.
    let (mode, _) = run(
        &lab,
        Mode::Operational,
        &["configure refused", "commit"],
        leave_open,
    )
    .await;
    assert!(
        matches!(mode, Mode::Configuration { ref transaction, .. } if transaction == "refused")
    );

    // exit with uncommitted changes asks what to do.
    for ask in [discard, commit, leave_open] {
        let (mode, _) = run(
            &lab,
            Mode::Operational,
            &["configure t2", "set hostname other", "exit"],
            ask,
        )
        .await;
        assert_eq!(mode, Mode::Operational);
    }
    let (mode, _) = run(
        &lab,
        Mode::Operational,
        &["configure unchanged from blank", "diff", "discard"],
        leave_open,
    )
    .await;
    assert_eq!(mode, Mode::Operational);
    let (mode, _) = run(
        &lab,
        Mode::Operational,
        &["configure resumed from current", "abort"],
        leave_open,
    )
    .await;
    assert_eq!(mode, Mode::Operational);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_with_a_position_and_move_reorder_a_list() {
    let lab = lab();
    let (mode, _) = run(
        &lab,
        Mode::Operational,
        &[
            "configure tpos",
            "set bgp instance b1 peer-group a",
            "set bgp instance b1 peer-group b",
            "set bgp instance b1 peer-group c",
            "move bgp instance b1 peer-group c first",
            "set bgp instance b1 peer-group a after b",
            "move bgp instance b1 peer-group nope last",
            "set bgp instance b1 peer-group b before zz",
        ],
        leave_open,
    )
    .await;
    assert!(matches!(mode, Mode::Configuration { .. }));
    let snap = nos_cli::client::get_transaction(&lab.config, "tpos")
        .await
        .unwrap();
    let names: Vec<_> = snap.config.bgp_instances[0]
        .peer_groups
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    assert_eq!(names, ["c", "b", "a"]);
}

#[test]
fn navigation_keeps_transaction_and_dirtiness() {
    let deep = Mode::Configuration {
        transaction: "t1".to_string(),
        path: session::Path::from(vec!["bgp-instance".to_string(), "i".to_string()]),
        dirty: true,
    };
    assert_eq!(actions::current_transaction(&deep), "t1");
    assert_eq!(
        actions::current_path(&deep).segments(),
        ["bgp-instance", "i"]
    );
    let top = actions::navigate_top(&deep);
    assert!(matches!(top, Mode::Configuration { ref path, dirty: true, .. } if path.is_root()));
    let doc = actions::unavailable_doc(Topic::Save);
    assert!(doc.summary.contains("could not reach nos-configd"));
}

/// `show log` asks the daemon for the last 200 by default, `last <n>` for n,
/// and fetches everything (`limit: None`) when it has to filter itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn show_log_forwards_the_limit() {
    let lab = lab();
    run(
        &lab,
        Mode::Operational,
        &[
            "show log lg-default",
            "show log lg-five last 5",
            "show log lg-level level warn",
            "show log lg-match match x",
            "show log lg-zero last 0",
        ],
        discard,
    )
    .await;
    let got = |src: &str| -> Vec<Option<usize>> {
        LOG_REQUESTS
            .lock()
            .unwrap()
            .iter()
            .filter_map(|r| match r {
                LogRequest::GetLogs { source, limit } if source.as_deref() == Some(src) => {
                    Some(*limit)
                }
                _ => None,
            })
            .collect()
    };
    assert_eq!(got("lg-default"), [Some(200)]);
    assert_eq!(got("lg-five"), [Some(5)]);
    assert_eq!(got("lg-level"), [None]);
    assert_eq!(got("lg-match"), [None]);
    // `last 0` is rejected before any IPC.
    assert_eq!(got("lg-zero"), Vec::<Option<usize>>::new());
}

fn instance_summary() -> nos_proto::InstanceSummary {
    nos_proto::InstanceSummary {
        router_id: Some("1.1.1.1".parse().unwrap()),
        abr: false,
        asbr: false,
        spf_runs: 1,
        last_spf_age_secs: Some(1),
        last_spf_duration_micros: Some(10),
        areas: Vec::new(),
    }
}
