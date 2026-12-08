//! Pure parts: config to links, option 82 content, reply-to-link matching.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net};
use nos_dhcp::agent::{self, AgentInfo, Relayed, Request};
use nos_dhcp::v6;
use nos_proto::schema::DhcpRelayProfile;
use nos_proto::Config;

/// What `nos-interfaced` says about a `BroadcastDomain`'s SVI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BdInfo {
    pub bridge: String,
    pub addrs: Vec<IpNet>,
    pub table: Option<String>,
}

/// One relayed link, resolved from the config.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkConfig {
    /// Kernel device of the client link.
    pub device: String,
    /// The client link's routing table.
    pub table: Option<String>,
    /// Configured addresses of the link.
    pub addrs: Vec<IpNet>,
    /// First v4 address of the profile's `source-interface`.
    pub source_v4: Option<Ipv4Addr>,
    /// First global v6 address of the profile's `source-interface`.
    pub source_v6: Option<Ipv6Addr>,
    pub profile: DhcpRelayProfile,
    /// Link MTU.
    pub mtu: u32,
}

/// Largest DHCP payload for `mtu` (IPv4 and UDP headers off).
const fn payload_limit(mtu: u32) -> usize {
    (mtu as usize).saturating_sub(28)
}

impl LinkConfig {
    pub fn link_v4(&self) -> Option<Ipv4Net> {
        self.addrs.iter().find_map(|a| match a {
            IpNet::V4(n) => Some(*n),
            IpNet::V6(_) => None,
        })
    }

    pub fn link_v6(&self) -> Option<Ipv6Addr> {
        self.addrs.iter().find_map(|a| match a.addr() {
            IpAddr::V6(x) if v6::is_global(&x) => Some(x),
            _ => None,
        })
    }

    /// The source of v4 packets to servers and the `giaddr`.
    pub fn src_v4(&self) -> Option<Ipv4Addr> {
        self.source_v4.or_else(|| self.link_v4().map(|n| n.addr()))
    }

    /// The source of v6 packets to servers.
    pub fn src_v6(&self) -> Option<Ipv6Addr> {
        self.source_v6.or_else(|| self.link_v6())
    }

    pub fn circuit_id(&self) -> &str {
        self.profile
            .option_82
            .circuit_id
            .as_deref()
            .unwrap_or(&self.device)
    }

    /// Servers of one family with their table (default: the link's).
    pub fn servers(&self, v6: bool) -> Vec<(IpAddr, Option<String>)> {
        self.profile
            .servers
            .iter()
            .filter(|s| s.address.is_ipv6() == v6)
            .map(|s| {
                (
                    s.address,
                    s.routing_table.clone().or_else(|| self.table.clone()),
                )
            })
            .collect()
    }

    fn own_v4(&self) -> Vec<Ipv4Addr> {
        let mut v: Vec<Ipv4Addr> = self
            .addrs
            .iter()
            .filter_map(|a| match a.addr() {
                IpAddr::V4(x) => Some(x),
                IpAddr::V6(_) => None,
            })
            .collect();
        v.extend(self.source_v4);
        v
    }

    /// Option 82 content: wanted by `enable`, `link-selection` or
    /// `server-id-override`; the circuit id always goes with it, since the
    /// reply finds its link through it when `giaddr` is shared.
    pub fn agent(&self) -> Option<AgentInfo> {
        let p = &self.profile;
        if !(p.option_82.enable || p.link_selection || p.server_id_override) {
            return None;
        }
        Some(AgentInfo {
            circuit_id: self.circuit_id().as_bytes().to_vec(),
            remote_id: p
                .option_82
                .remote_id
                .as_ref()
                .map(|r| r.as_bytes().to_vec()),
            link_selection: p
                .link_selection
                .then(|| self.link_v4().map(|n| n.network()))
                .flatten(),
            server_id_override: p
                .server_id_override
                .then(|| self.link_v4().map(|n| n.addr()))
                .flatten(),
        })
    }

    /// Relays one client packet; `None` when the link has no v4 address.
    pub fn request_v4(&self, pkt: &[u8]) -> Option<Result<Relayed, agent::Drop>> {
        let giaddr = self.src_v4()?;
        let agent = self.agent();
        let own = self.own_v4();
        Some(agent::relay_request(
            pkt,
            &Request {
                giaddr,
                own: &own,
                max_hops: self.profile.max_hops,
                agent: agent.as_ref(),
                max_len: payload_limit(self.mtu),
            },
        ))
    }

    /// Wraps a v6 message; `None` when the link has no global address.
    pub fn forward_v6(&self, msg: &[u8], peer: Ipv6Addr) -> Option<Result<Vec<u8>, v6::Drop>> {
        let link = self.link_v6()?;
        Some(v6::relay_forward(
            msg,
            peer,
            link,
            Some(self.circuit_id().as_bytes()),
            self.profile.max_hops,
        ))
    }
}

/// The link a v4 reply is for: `giaddr` is a link address (rule 1), else the
/// echoed circuit id (rule 2).
pub fn pick_v4<'a>(links: &[&'a LinkConfig], r: &agent::Reply) -> Option<&'a LinkConfig> {
    links
        .iter()
        .find(|l| l.link_v4().is_some_and(|n| n.addr() == r.giaddr))
        .or_else(|| {
            let id = r.circuit_id.as_deref()?;
            links
                .iter()
                .find(|l| l.circuit_id().as_bytes() == id && l.src_v4() == Some(r.giaddr))
        })
        .copied()
}

/// The link a Relay-reply is for: Interface-Id, else `link-address`.
pub fn pick_v6<'a>(links: &[&'a LinkConfig], r: &v6::Reply) -> Option<&'a LinkConfig> {
    match &r.interface_id {
        Some(id) => links
            .iter()
            .find(|l| l.circuit_id().as_bytes() == id.as_slice()),
        None => links.iter().find(|l| l.link_v6() == Some(r.link)),
    }
    .copied()
}

fn kernel_name(interface: &str, tag: u16) -> String {
    if tag == 0 {
        interface.to_string()
    } else {
        format!("{interface}.{tag}")
    }
}

/// Table and addresses of an interface: its own (a loopback), plus the
/// untagged subinterface (tag 0), where a physical link carries its L3 config.
fn l3_of(i: &nos_proto::Interface) -> (Option<String>, Vec<IpNet>) {
    let mut table = i.routing_table.clone();
    let mut addrs: Vec<IpNet> = i.addresses.iter().map(|a| a.address).collect();
    for s in i.subinterfaces.iter().filter(|s| s.tag == 0) {
        table = table.or_else(|| s.routing_table.clone());
        addrs.extend(s.addresses.iter().map(|a| a.address));
    }
    (table, addrs)
}

/// Every attach point whose profile exists; the first attachment of a device
/// wins. `bds` is what `nos-interfaced` knows of each `BroadcastDomain`.
#[allow(
    clippy::implicit_hasher,
    reason = "called with the one HashMap the reconcile loop builds"
)]
pub fn desired_links(cfg: &Config, bds: &HashMap<String, BdInfo>) -> Vec<LinkConfig> {
    let mut out: Vec<LinkConfig> = Vec::new();
    let mut add = |device: String,
                   profile: Option<&String>,
                   table: Option<String>,
                   addrs: Vec<IpNet>,
                   mtu: Option<u32>| {
        let Some(name) = profile else { return };
        let Some(p) = cfg.dhcp_relay_profiles.iter().find(|p| &p.name == name) else {
            return;
        };
        if out.iter().any(|l| l.device == device) {
            return;
        }
        let src: Vec<IpNet> = p
            .source_interface
            .as_ref()
            .and_then(|n| cfg.interfaces.iter().find(|i| &i.name == n))
            .map_or_default(|i| l3_of(i).1);
        out.push(LinkConfig {
            device,
            table,
            addrs,
            source_v4: src.iter().find_map(|a| match a.addr() {
                IpAddr::V4(x) => Some(x),
                IpAddr::V6(_) => None,
            }),
            source_v6: src.iter().find_map(|a| match a.addr() {
                IpAddr::V6(x) if v6::is_global(&x) => Some(x),
                _ => None,
            }),
            profile: p.clone(),
            mtu: mtu.unwrap_or(1500),
        });
    };
    let addrs = |v: &[nos_proto::InterfaceAddress]| v.iter().map(|a| a.address).collect();
    for i in &cfg.interfaces {
        let (table, own) = l3_of(i);
        add(i.name.clone(), i.dhcp_relay.as_ref(), table, own, i.mtu);
        for s in &i.subinterfaces {
            add(
                kernel_name(&i.name, s.tag),
                s.dhcp_relay.as_ref(),
                s.routing_table.clone(),
                addrs(&s.addresses),
                s.mtu.or(i.mtu),
            );
        }
    }
    for d in &cfg.broadcast_domains {
        if let Some(b) = bds.get(&d.name) {
            add(
                b.bridge.clone(),
                d.dhcp_relay.as_ref(),
                b.table.clone(),
                b.addrs.clone(),
                None,
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_dhcp::{Builder, MsgType, OPT_MSG_TYPE};
    use nos_proto::schema::{DhcpRelayOption82, DhcpRelayServer};
    use nos_proto::{BroadcastDomain, Interface, InterfaceAddress, Subinterface};

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }
    fn ia(s: &str) -> InterfaceAddress {
        InterfaceAddress {
            address: net(s),
            label: None,
        }
    }
    fn profile(name: &str) -> DhcpRelayProfile {
        DhcpRelayProfile {
            name: name.into(),
            servers: vec![
                DhcpRelayServer {
                    address: "192.0.2.9".parse().unwrap(),
                    routing_table: None,
                },
                DhcpRelayServer {
                    address: "2001:db8:ffff::9".parse().unwrap(),
                    routing_table: Some("red".into()),
                },
            ],
            ..Default::default()
        }
    }
    fn link(p: DhcpRelayProfile) -> LinkConfig {
        LinkConfig {
            device: "eth1".into(),
            table: Some("blue".into()),
            addrs: vec![net("fe80::1/64"), net("10.0.0.1/24"), net("2001:db8::1/64")],
            source_v4: None,
            source_v6: None,
            profile: p,
            mtu: 1500,
        }
    }
    fn discover() -> Vec<u8> {
        Builder::new(1, 1, [2, 0, 0, 0, 0, 1])
            .option(OPT_MSG_TYPE, &[MsgType::Discover.code()])
            .finish()
    }

    #[test]
    fn attach_points_become_links_once() {
        let cfg = Config {
            dhcp_relay_profiles: vec![profile("p")],
            interfaces: vec![
                Interface {
                    name: "eth0".into(),
                    dhcp_relay: Some("p".into()),
                    ..Default::default()
                },
                Interface {
                    name: "eth1".into(),
                    dhcp_relay: Some("missing".into()),
                    subinterfaces: vec![
                        Subinterface {
                            tag: 0,
                            dhcp_relay: Some("p".into()),
                            ..Default::default()
                        },
                        Subinterface {
                            tag: 7,
                            dhcp_relay: Some("p".into()),
                            addresses: vec![ia("10.7.0.1/24")],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                Interface {
                    name: "loopback-0".into(),
                    addresses: vec![ia("192.0.2.77/32"), ia("2001:db8:77::1/128")],
                    ..Default::default()
                },
            ],
            broadcast_domains: vec![
                BroadcastDomain {
                    name: "bd".into(),
                    dhcp_relay: Some("p".into()),
                    ..Default::default()
                },
                BroadcastDomain {
                    name: "gone".into(),
                    dhcp_relay: Some("p".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let bds = HashMap::from([(
            "bd".to_string(),
            BdInfo {
                bridge: "br4".into(),
                addrs: vec![net("10.9.0.1/24")],
                table: Some("red".into()),
            },
        )]);
        let d = desired_links(&cfg, &bds);
        let names: Vec<_> = d.iter().map(|l| l.device.as_str()).collect();
        assert_eq!(names, ["eth0", "eth1", "eth1.7", "br4"]);
        assert_eq!(d[3].table.as_deref(), Some("red"));
        assert_eq!(
            d[2].link_v4().unwrap().addr(),
            "10.7.0.1".parse::<Ipv4Addr>().unwrap()
        );
        // source-interface addresses are picked up.
        let mut cfg = cfg;
        cfg.dhcp_relay_profiles[0].source_interface = Some("loopback-0".into());
        let d = desired_links(&cfg, &bds);
        assert_eq!(d[0].source_v4, Some("192.0.2.77".parse().unwrap()));
        assert_eq!(d[0].source_v6, Some("2001:db8:77::1".parse().unwrap()));
    }

    #[test]
    fn a_physical_link_takes_its_untagged_subinterface() {
        let cfg = Config {
            interfaces: vec![Interface {
                name: "eth1".into(),
                dhcp_relay: Some("p".into()),
                subinterfaces: vec![Subinterface {
                    tag: 0,
                    addresses: vec![ia("10.77.3.1/24")],
                    routing_table: Some("rt1".into()),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            dhcp_relay_profiles: vec![profile("p")],
            ..Default::default()
        };
        let d = desired_links(&cfg, &HashMap::new());
        assert_eq!(d[0].table.as_deref(), Some("rt1"));
        assert_eq!(d[0].link_v4().unwrap().addr().to_string(), "10.77.3.1");
    }

    #[test]
    fn servers_default_to_the_link_table() {
        let l = link(profile("p"));
        assert_eq!(
            l.servers(false),
            vec![("192.0.2.9".parse().unwrap(), Some("blue".to_string()))]
        );
        assert_eq!(l.servers(true)[0].1.as_deref(), Some("red"));
    }

    #[test]
    fn option_82_content_follows_the_profile() {
        let mut p = profile("p");
        assert!(link(p.clone()).agent().is_none());
        p.link_selection = true;
        p.server_id_override = true;
        p.option_82 = DhcpRelayOption82 {
            enable: true,
            circuit_id: None,
            remote_id: Some("r1".into()),
        };
        let a = link(p.clone()).agent().unwrap();
        assert_eq!(a.circuit_id, b"eth1");
        assert_eq!(a.remote_id.as_deref(), Some(&b"r1"[..]));
        assert_eq!(a.link_selection, Some("10.0.0.0".parse().unwrap()));
        assert_eq!(a.server_id_override, Some("10.0.0.1".parse().unwrap()));
        // The relayed packet carries it and giaddr is the link address.
        let r = link(p).request_v4(&discover()).unwrap().unwrap();
        assert_eq!(&r.pkt[24..28], &[10, 0, 0, 1]);
        assert!(nos_dhcp::options(&r.pkt)
            .unwrap()
            .iter()
            .any(|(c, _)| *c == 82));
    }

    #[test]
    fn source_interface_sets_giaddr_and_counts_own_addresses_as_spoof() {
        let mut l = link(profile("p"));
        l.source_v4 = Some("192.0.2.77".parse().unwrap());
        let r = l.request_v4(&discover()).unwrap().unwrap();
        assert_eq!(&r.pkt[24..28], &[192, 0, 2, 77]);
        let mut spoof = discover();
        spoof[24..28].copy_from_slice(&[192, 0, 2, 77]);
        assert_eq!(l.request_v4(&spoof).unwrap(), Err(agent::Drop::GiaddrSpoof));
        l.addrs.clear();
        l.source_v4 = None;
        assert!(l.request_v4(&discover()).is_none());
        assert!(l
            .forward_v6(&[1, 0, 0, 1], "fe80::5".parse().unwrap())
            .is_none());
    }

    #[test]
    fn replies_find_their_link() {
        let a = link(profile("p"));
        let mut b = link(profile("p"));
        b.device = "eth2".into();
        b.addrs = vec![net("10.2.0.1/24"), net("2001:db8:2::1/64")];
        b.source_v4 = Some("192.0.2.77".parse().unwrap());
        let mut a2 = a.clone();
        a2.source_v4 = b.source_v4;
        let links = [&a2, &b];
        let reply = |giaddr: [u8; 4], cid: Option<&[u8]>| {
            let mut bld = Builder::new(2, 1, [2, 0, 0, 0, 0, 1]);
            if let Some(c) = cid {
                let mut v = vec![1, u8::try_from(c.len()).unwrap()];
                v.extend_from_slice(c);
                bld = bld.option(82, &v);
            }
            let mut p = bld.finish();
            p[24..28].copy_from_slice(&giaddr);
            agent::parse_reply(&p).unwrap()
        };
        // Rule 1: giaddr is a link address.
        assert_eq!(
            pick_v4(&links, &reply([10, 2, 0, 1], None)).unwrap().device,
            "eth2"
        );
        // Rule 2: shared giaddr, the circuit id tells.
        assert_eq!(
            pick_v4(&links, &reply([192, 0, 2, 77], Some(b"eth2")))
                .unwrap()
                .device,
            "eth2"
        );
        assert_eq!(
            pick_v4(&links, &reply([192, 0, 2, 77], Some(b"eth1")))
                .unwrap()
                .device,
            "eth1"
        );
        // Rule 3: nothing matches.
        assert!(pick_v4(&links, &reply([192, 0, 2, 77], None)).is_none());
        assert!(pick_v4(&links, &reply([192, 0, 2, 77], Some(b"zzz"))).is_none());
        assert!(pick_v4(&links, &reply([8, 8, 8, 8], Some(b"eth1"))).is_none());
        let r6 = |iid: Option<&[u8]>, link: &str| v6::Reply {
            link: link.parse().unwrap(),
            peer: "fe80::9".parse().unwrap(),
            interface_id: iid.map(<[u8]>::to_vec),
            inner: vec![2],
        };
        assert_eq!(
            pick_v6(&links, &r6(Some(b"eth2"), "::")).unwrap().device,
            "eth2"
        );
        assert_eq!(
            pick_v6(&links, &r6(None, "2001:db8::1")).unwrap().device,
            "eth1"
        );
        assert!(pick_v6(&links, &r6(Some(b"nope"), "::")).is_none());
    }

    #[test]
    fn a_v6_message_is_wrapped_only_with_a_global_link_address() {
        let peer: Ipv6Addr = "fe80::2".parse().unwrap();
        let solicit = [1, 0, 0, 1];
        let l = link(profile("p"));
        assert!(matches!(l.forward_v6(&solicit, peer), Some(Ok(_))));
        let mut ll = link(profile("p"));
        ll.addrs = vec![net("fe80::1/64")];
        assert!(ll.forward_v6(&solicit, peer).is_none());
    }
}
