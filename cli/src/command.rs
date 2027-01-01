use std::net::IpAddr;

use crate::spec;
use nos_proto::TransactionBase;

/// What `show route <table> ...` asks of the table (#1446).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteQuery {
    /// Every prefix.
    Table,
    /// Longest-prefix match for one address.
    Lookup(IpAddr),
    /// Every prefix passing the filter.
    Filter(nos_proto::RouteFilter),
}

/// What a `show ip|ipv6 <multicast>` command lists (#1827).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MulticastView {
    /// `mroute`: the multicast routes.
    Mroute,
    /// `igmp groups` / `mld groups`: the group memberships.
    Groups,
    /// `igmp interface` / `mld interface`: links with IGMP/MLD.
    MembershipInterfaces,
    /// `pim interface`: links with PIM.
    PimInterfaces,
    /// `pim neighbor`.
    PimNeighbors,
    /// `pim rp`: the RP-Set.
    PimRp,
    /// `pim bsr`: the Bootstrap Router state.
    PimBsr,
}

/// A parsed REPL input line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    ShowConfig,
    /// `show config admin` — the keystore section `show config` leaves out.
    ShowConfigAdmin,
    /// `show config <path>` — the running config scoped to the object the
    /// `edit` words name; resolved against the config at action time (#1459).
    ShowConfigPath(String),
    /// `show this` — only meaningful in configuration mode.
    Show,
    /// `show route <table> [<address> | protocol <p> | prefix <cidr> [longer]]`.
    ShowRoute {
        table: String,
        query: RouteQuery,
    },
    /// `show route` — every routing table, one line each (#1446).
    ShowRouteTables,
    /// `show route <table> summary` — the table's counts (#1446).
    ShowRouteSummary {
        table: String,
    },
    /// `show segment-routing policy [table <t>]` (#2059).
    ShowSrPolicies {
        table: Option<String>,
    },
    /// `show fdb [<domain>] [mac <mac>]` — one broadcast domain's forwarding
    /// database, or every domain's flat table, optionally for one MAC.
    ShowFdb {
        domain: Option<String>,
        mac: Option<String>,
    },
    /// `show arp` / `show ipv6 neighbors` with optional filters (#1737).
    ShowNeighbours {
        family: nos_proto::NeighbourFamily,
        routing_table: Option<String>,
        interface: Option<String>,
    },
    /// `clear arp` / `clear ipv6 neighbors` (#1737).
    ClearNeighbours {
        family: nos_proto::NeighbourFamily,
        interface: Option<String>,
        address: Option<std::net::IpAddr>,
    },
    /// `show udld` (#1859).
    ShowUdld,
    /// `show vrrp` (#1766).
    ShowVrrp,
    /// `show ip|ipv6 mroute|igmp|mld|pim ...` (#1827), one family.
    ShowMulticast {
        view: MulticastView,
        ipv6: bool,
    },
    /// `show ip|ipv6 pim rp-hash <table> <group>` (#1827).
    ShowPimRpHash {
        table: String,
        group: IpAddr,
    },
    /// `show ztp` (#1841).
    ShowZtp,
    /// `show ntp` (#1769).
    ShowNtp,
    /// `show sflow` (#1800).
    ShowSflow,
    /// `show qos [interface <if>]` (#1804).
    ShowQos {
        interface: Option<String>,
    },
    /// `show macsec [interface <if>]` (#1847).
    ShowMacsec {
        interface: Option<String>,
    },
    /// `show stamp sessions [<name>]` (#2065).
    ShowStampSessions {
        name: Option<String>,
    },
    /// `show stamp reflector` (#2065).
    ShowStampReflector,
    /// `show dhcp-relay` (#1743).
    ShowDhcpRelay,
    /// `show dhcp client` (#2068).
    ShowDhcpClient,
    /// `clear udld <if>` / `clear lldp unidirectional <if>` (#1859).
    ClearUdld {
        interface: String,
    },
    /// `clear fdb <domain> [mac <mac>] [interface <if>]` (#1738).
    ClearFdb {
        domain: String,
        mac: Option<String>,
        interface: Option<String>,
    },
    /// `show multicast-snooping [<domain>]` — the groups a bridge learned (#1577).
    ShowMulticastSnooping {
        domain: Option<String>,
    },
    /// `show interface` (every interface) or `show interface <name>` (one).
    ShowInterface {
        name: Option<String>,
    },
    /// `show interface brief` — one table row per interface, tagged
    /// subinterface and port aggregate.
    ShowInterfaceBrief,
    /// `show port-aggregate` (every aggregate) or `show port-aggregate
    /// <name>` (one).
    ShowPortAggregate {
        name: Option<String>,
    },
    /// `show lacp [<name>] [detail]` (every aggregate or one), as tables or
    /// (`detail`) one key/value block per aggregate and port.
    ShowLacp {
        name: Option<String>,
        detail: bool,
    },
    /// `show lacp [<name>] counters`: the per-port frame counters table.
    ShowLacpCounters {
        name: Option<String>,
    },
    /// `show lldp neighbors [interface <if>] [detail]` — the LLDP neighbors
    /// heard on any (or one) interface, one line each or (`detail`) one block
    /// each.
    ShowLldpNeighbors {
        detail: bool,
        interface: Option<String>,
    },
    /// `show lldp statistics` — every LLDP-enabled interface's counters.
    ShowLldpStatistics,
    /// `show storm-control` — every storm limit with its counters (#1778).
    ShowStormControl,
    /// `show mirror-session` — every mirror session source (#1777).
    ShowMirrorSession,
    /// `show ipv6 router-advertisements [interface <if>] [detail]` — what each
    /// advertising link sends and the routers heard on it.
    ShowRouterAdvertisements {
        detail: bool,
        interface: Option<String>,
    },
    /// `show ipv6 router-advertisements statistics` — per-link counters.
    ShowRouterAdvertisementsStatistics,
    /// `show version` — local, valid in any mode.
    ShowVersion,
    /// `clear acl [<name>] counters` (#1419).
    ClearAclCounters {
        name: Option<String>,
    },
    /// `show acl` (every ACL) or `show acl <name>` (one): counters included.
    ShowAcl {
        name: Option<String>,
    },
    /// `show spanning-tree` — the bridge and every port's role/state.
    ShowSpanningTree,
    /// `show spanning-tree instance <id>` — one MST instance (0: the CIST).
    ShowSpanningTreeInstance {
        id: u16,
    },
    /// `show spanning-tree mst-config` — region name, revision, digest, VLAN map.
    ShowSpanningTreeMstConfig,
    /// `show spanning-tree domain <bd>` — one Rapid-PVST+ tree.
    ShowSpanningTreeDomain {
        domain: String,
    },
    /// `show spanning-tree [instance <id> | domain <bd>] detail` — the tables
    /// plus topology changes and the RFC 4318 counters of every port.
    ShowSpanningTreeDetail {
        instance: Option<u16>,
        domain: Option<String>,
    },
    /// `show bfd sessions [<peer>] [detail]` — every BFD session `nos-bfdd`
    /// holds, or only those to one peer address; `detail` prints one block each.
    ShowBfdSessions {
        peer: Option<IpAddr>,
        detail: bool,
    },
    /// `show bfd reflector` — the S-BFD reflector's discriminators and counters.
    ShowBfdReflector,
    /// `show log [<source>] [last <n>] [level <l>] [--follow] [match <text>]`
    /// — a buffer snapshot (default last 200), optionally of one source, at
    /// least `level`, whose rendered line contains `match`; or a live tail
    /// with `--follow`. The clauses come in any order, `match` last.
    /// `ping`/`traceroute`/`mtr` (#1735): one probe session.
    Probe(nos_proto::ProbeSpec),
    /// `monitor traffic interface <if> ...` (#1775): a packet capture.
    Capture {
        spec: nos_proto::CaptureSpec,
        filter: String,
    },
    ShowLog {
        source: Option<String>,
        follow: bool,
        last: Option<usize>,
        level: Option<nos_proto::LogLevel>,
        needle: Option<String>,
    },
    /// `show bgp summary [instance <name>]` (alias `brief`) — a table of
    /// peers per configured BGP instance.
    ShowBgpSummary {
        instance: Option<String>,
    },
    /// `show bgp neighbor [<ip>] [instance <name>]` — one detail block per
    /// peer (#1443).
    ShowBgpNeighbor {
        peer: Option<IpAddr>,
        instance: Option<String>,
    },
    /// `show bgp evpn` — every EVPN route received by every configured BGP
    /// instance.
    ShowBgpEvpn,
    /// `show bgp flowspec [family <f> | vrf <table>]` — every Flowspec rule
    /// received by every configured BGP instance (#1084: the VPN families
    /// and one VRF's view).
    ShowBgpFlowspec {
        family: Option<nos_proto::AddressFamily>,
        vrf: Option<String>,
    },
    /// `show bgp rpki` — every configured BGP instance's RPKI cache sessions.
    ShowBgpRpki,
    /// `show bgp bmp` — every configured BGP instance's BMP station status.
    ShowBgpBmp,
    /// `show bgp vpnv4|vpnv6 [rd <rd>]` — every VPN path of `family` received
    /// by every configured BGP instance, optionally of one RD only.
    ShowBgpVpn {
        family: nos_proto::AddressFamily,
        rd: Option<String>,
    },
    /// `show bgp link-state [node|link|prefix]` — every BGP-LS object of every
    /// configured BGP instance (#2061).
    ShowBgpLinkState {
        kind: Option<nos_proto::LinkStateKind>,
    },
    /// `show bgp routes` — every BGP instance's unicast routes with their
    /// RPKI origin validation state.
    ShowBgpRoutes,
    /// `show ospf neigh` — a one-line-per-link neighbor summary across every
    /// configured OSPF instance.
    ShowOspfNeigh,
    /// `show ospf interface` (#1438): every running OSPF interface.
    ShowOspfInterface,
    /// `show ospf route` (#1453): the computed routes of every OSPF instance.
    ShowOspfRoute,
    /// `show ospf database` — every installed LSA's header, across every
    /// configured OSPF instance.
    ShowOspfDatabase {
        lsa_type: Option<String>,
        adv_router: Option<String>,
    },
    /// `show ospf segment-routing` (#1382): SRGBs, Prefix-SIDs and Adj-SIDs
    /// across every configured OSPF instance.
    ShowOspfSegmentRouting,
    /// `show ospf` / `show ospf instance` (#1439): each instance's summary.
    ShowOspfInstance,
    /// `show ospfv3` / `show ospfv3 instance` (#1439).
    ShowOspfv3Instance,
    /// `show ospfv3 neigh` — mirrors `ShowOspfNeigh`, across every
    /// configured `Ospfv3Instance`.
    ShowOspfv3Neigh,
    /// `show ospfv3 interface` (#1438).
    ShowOspfv3Interface,
    /// `show isis neighbor`: adjacencies across every configured `IsisInstance`.
    ShowIsisNeigh,
    /// `show isis interface`: the circuits of every configured `IsisInstance`.
    ShowIsisInterface,
    /// `show isis segment-routing` (#2060): SRGBs, SIDs and flexible
    /// algorithms across every configured `IsisInstance`.
    ShowIsisSegmentRouting,
    /// `show ospfv3 route` (#1453).
    ShowOspfv3Route,
    /// `show ospfv3 segment-routing` (#1815): SRGBs, Prefix-SIDs and Adj-SIDs
    /// across every configured `OSPFv3` instance.
    ShowOspfv3SegmentRouting,
    /// `show ospfv3 database` — mirrors `ShowOspfDatabase`, across every
    /// configured `Ospfv3Instance`.
    ShowOspfv3Database {
        lsa_type: Option<String>,
        adv_router: Option<String>,
    },
    /// `clear bgp <instance> <peer> soft-in` — ask `<peer>`'s live session
    /// on `<instance>` to resend its routes (RFC 2918 route refresh).
    ClearBgpSoftIn {
        instance: String,
        peer: IpAddr,
    },
    /// `clear bgp <instance> mac-mobility` — release every frozen EVPN duplicate MAC.
    ClearBgpMacMobility {
        instance: String,
    },
    /// `clear bgp <instance> <peer>` — release `<peer>`'s maximum-prefix
    /// hold and reset its session (Cease/Administrative Reset).
    ClearBgpPeer {
        instance: String,
        peer: IpAddr,
    },
    /// `clear spanning-tree detected-protocols [interface <i>]` — 802.1Q
    /// `mcheck`: re-probe a port (or all) for RSTP after a legacy fallback.
    ClearStpMcheck {
        interface: Option<String>,
    },
    /// `clear spanning-tree err-disabled <i>` — bring a port that BPDU guard
    /// shut down back up.
    ClearStpErrDisabled {
        interface: String,
    },
    Save,
    /// `show aaa users` (#1374): the external users with an ssh account entry.
    ShowAaaUsers,
    /// `allocate aaa user <name>` (#1374).
    AllocateAaaUser {
        name: String,
    },
    /// `clear aaa user <name>` (#1374).
    ClearAaaUser {
        name: String,
    },
    /// `show configuration history`
    ShowHistory,
    /// `show configuration diff <n> [<m>]`: from history `n` to `m` (0 = running).
    ShowConfigDiff {
        from: u32,
        to: u32,
    },
    /// `rollback <n>` — configuration mode.
    Rollback {
        n: u32,
    },
    Help,
    /// `exit` | `quit` | `end`
    Exit,
    Configure {
        name: String,
        /// `None` when `from ...` was omitted (defaults to `Current`).
        base: Option<TransactionBase>,
    },
    /// An `edit`/`set`/`delete` line, resolved against the config tree by
    /// `config_grammar` once the current position and config are known.
    Config(String),
    /// `edit source` — only valid while navigated into a policy-definition;
    /// opens the built-in editor on its current source. See root
    /// `CLAUDE.md`'s "nos-cli editing UX".
    EditSource,
    /// `show source` — only valid while navigated into a policy-definition.
    ShowSource,
    /// `set source line <n> <text>` — only valid while navigated into a
    /// policy-definition. `<text>` is the raw remainder of the line
    /// (leading whitespace preserved) since RPL's indentation is
    /// semantically meaningful — parsed outside the generic
    /// `split_whitespace()` matcher below, see `parse`'s doc comment.
    SetSourceLine {
        line: usize,
        text: String,
    },
    /// `delete source line <n>` — only valid while navigated into a
    /// policy-definition.
    DeleteSourceLine {
        line: usize,
    },
    Up,
    Top,
    Commit,
    /// `commit confirmed [<minutes>]` (#1144).
    CommitConfirmed {
        minutes: Option<u32>,
    },
    /// `commit confirm`
    ConfirmCommit,
    /// `commit cancel`
    CancelCommit,
    /// `discard` | `abort`
    Discard,
    /// `diff` — only meaningful in configuration mode.
    Diff,
    Empty,
    Unknown(String),
}

impl Command {
    /// Show and shell commands come from `spec::COMMAND_SPECS`' `cmd!` rows;
    /// any other `edit`/`set`/`delete` line is a config edit, left for
    /// `config_grammar` — which needs the current position and config — to
    /// resolve (#109).
    pub fn parse(line: &str) -> Self {
        let trimmed = line.trim();
        if let Some((_, command)) = spec::parse(trimmed) {
            return command.unwrap_or_else(|| Command::Unknown(trimmed.to_string()));
        }
        match trimmed.split_whitespace().next() {
            None => Command::Empty,
            Some("edit" | "set" | "delete" | "move") => Command::Config(trimmed.to_string()),
            Some(_) => Command::Unknown(trimmed.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_config() {
        assert_eq!(Command::parse("show config"), Command::ShowConfig);
    }

    #[test]
    fn show_config_extra_whitespace() {
        assert_eq!(Command::parse("  show   config  "), Command::ShowConfig);
    }

    #[test]
    fn show_config_path() {
        let want = Command::ShowConfigPath("bgp instance r1".into());
        assert_eq!(Command::parse("show config bgp instance r1"), want);
        assert_eq!(Command::parse("  show  config  bgp instance r1  "), want);
    }

    #[test]
    fn show_config_admin() {
        assert_eq!(
            Command::parse("show config admin"),
            Command::ShowConfigAdmin
        );
    }

    #[test]
    fn history_and_rollback() {
        assert_eq!(
            Command::parse("show configuration history"),
            Command::ShowHistory
        );
        assert_eq!(
            Command::parse("show configuration diff 2"),
            Command::ShowConfigDiff { from: 2, to: 0 }
        );
        assert_eq!(
            Command::parse("show configuration diff 3 1"),
            Command::ShowConfigDiff { from: 3, to: 1 }
        );
        assert!(matches!(
            Command::parse("show configuration diff x"),
            Command::Unknown(_)
        ));
        assert!(matches!(
            Command::parse("show configuration diff"),
            Command::Unknown(_)
        ));
        assert_eq!(Command::parse("rollback 3"), Command::Rollback { n: 3 });
        assert!(matches!(Command::parse("rollback x"), Command::Unknown(_)));
    }

    #[test]
    fn show_this() {
        assert_eq!(Command::parse("show this"), Command::Show);
    }

    #[test]
    fn bare_show_is_unknown() {
        assert_eq!(Command::parse("show"), Command::Unknown("show".to_string()));
    }

    #[test]
    fn show_route_whole_table() {
        assert_eq!(
            Command::parse("show route rt1"),
            Command::ShowRoute {
                table: "rt1".to_string(),
                query: RouteQuery::Table,
            }
        );
    }

    #[test]
    fn show_segment_routing_policy_parses() {
        for (line, table) in [
            ("show segment-routing policy", None),
            (
                "show segment-routing policy table rt1",
                Some("rt1".to_string()),
            ),
        ] {
            assert_eq!(Command::parse(line), Command::ShowSrPolicies { table });
        }
    }

    #[test]
    fn show_route_list_summary_and_filters() {
        use nos_proto::{RouteFilter, RouteSourceKind};
        let route = |query| Command::ShowRoute {
            table: "rt1".to_string(),
            query: RouteQuery::Filter(query),
        };
        assert_eq!(Command::parse("show route"), Command::ShowRouteTables);
        assert_eq!(
            Command::parse("show route rt1 summary"),
            Command::ShowRouteSummary {
                table: "rt1".to_string()
            }
        );
        assert_eq!(
            Command::parse("show route rt1 protocol ospf"),
            route(RouteFilter {
                source: Some(RouteSourceKind::Ospf),
                ..RouteFilter::default()
            })
        );
        assert_eq!(
            Command::parse("show route rt1 prefix 10.0.0.0/8"),
            route(RouteFilter {
                prefix: Some("10.0.0.0/8".parse().unwrap()),
                ..RouteFilter::default()
            })
        );
        assert_eq!(
            Command::parse("show route rt1 prefix 2001:db8::/32 longer"),
            route(RouteFilter {
                prefix: Some("2001:db8::/32".parse().unwrap()),
                longer: true,
                ..RouteFilter::default()
            })
        );
        for bad in [
            "show route rt1 protocol nope",
            "show route rt1 prefix 10.0.0.0",
            "show route rt1 prefix nope longer",
        ] {
            assert_eq!(Command::parse(bad), Command::Unknown(bad.to_string()));
        }
    }

    #[test]
    fn show_route_with_address() {
        assert_eq!(
            Command::parse("show route rt1 10.0.0.5"),
            Command::ShowRoute {
                table: "rt1".to_string(),
                query: RouteQuery::Lookup("10.0.0.5".parse().unwrap()),
            }
        );
    }

    #[test]
    fn show_route_with_invalid_address_is_unknown() {
        assert_eq!(
            Command::parse("show route rt1 not-an-address"),
            Command::Unknown("show route rt1 not-an-address".to_string())
        );
    }

    #[test]
    fn clear_spanning_tree_detected_protocols() {
        assert_eq!(
            Command::parse("clear spanning-tree detected-protocols"),
            Command::ClearStpMcheck { interface: None }
        );
        assert_eq!(
            Command::parse("clear spanning-tree detected-protocols interface eth1"),
            Command::ClearStpMcheck {
                interface: Some("eth1".into())
            }
        );
    }

    #[test]
    fn clear_acl_counters() {
        assert_eq!(
            Command::parse("clear acl counters"),
            Command::ClearAclCounters { name: None }
        );
        assert_eq!(
            Command::parse("clear acl EDGE counters"),
            Command::ClearAclCounters {
                name: Some("EDGE".into())
            }
        );
    }

    #[test]
    fn show_ztp_parses() {
        assert_eq!(Command::parse("show ztp"), Command::ShowZtp);
    }

    #[test]
    fn multicast_commands_parse() {
        use MulticastView as V;
        for (line, view, ipv6) in [
            ("show ip mroute", V::Mroute, false),
            ("show ipv6 mroute", V::Mroute, true),
            ("show ip igmp groups", V::Groups, false),
            ("show ipv6 mld groups", V::Groups, true),
            ("show ip igmp interface", V::MembershipInterfaces, false),
            ("show ipv6 mld interface", V::MembershipInterfaces, true),
            ("show ip pim interface", V::PimInterfaces, false),
            ("show ipv6 pim interface", V::PimInterfaces, true),
            ("show ip pim neighbor", V::PimNeighbors, false),
            ("show ipv6 pim neighbor", V::PimNeighbors, true),
            ("show ip pim rp", V::PimRp, false),
            ("show ipv6 pim rp", V::PimRp, true),
            ("show ip pim bsr", V::PimBsr, false),
            ("show ipv6 pim bsr", V::PimBsr, true),
        ] {
            assert_eq!(
                Command::parse(line),
                Command::ShowMulticast { view, ipv6 },
                "{line}"
            );
        }
        assert_eq!(
            Command::parse("show ip pim rp-hash rt1 239.1.1.1"),
            Command::ShowPimRpHash {
                table: "rt1".into(),
                group: "239.1.1.1".parse().unwrap(),
            }
        );
        assert_eq!(
            Command::parse("show ipv6 pim rp-hash rt1 ff3e::1"),
            Command::ShowPimRpHash {
                table: "rt1".into(),
                group: "ff3e::1".parse().unwrap(),
            }
        );
        assert!(!matches!(
            Command::parse("show ip pim rp-hash rt1 nope"),
            Command::ShowPimRpHash { .. }
        ));
    }

    #[test]
    fn udld_commands_parse() {
        assert_eq!(Command::parse("show vrrp"), Command::ShowVrrp);
        assert_eq!(Command::parse("show udld"), Command::ShowUdld);
        let clear = Command::ClearUdld {
            interface: "eth1".into(),
        };
        assert_eq!(Command::parse("clear udld eth1"), clear);
        assert_eq!(Command::parse("clear lldp unidirectional eth1"), clear);
    }

    #[test]
    fn neighbour_commands_parse() {
        use nos_proto::NeighbourFamily::{V4, V6};
        let show = |family, routing_table: Option<&str>, interface: Option<&str>| {
            Command::ShowNeighbours {
                family,
                routing_table: routing_table.map(Into::into),
                interface: interface.map(Into::into),
            }
        };
        assert_eq!(Command::parse("show arp"), show(V4, None, None));
        assert_eq!(
            Command::parse("show arp interface eth0"),
            show(V4, None, Some("eth0"))
        );
        assert_eq!(
            Command::parse("show ipv6 neighbors routing-table rt1"),
            show(V6, Some("rt1"), None)
        );
        assert_eq!(
            Command::parse("clear arp address 10.0.0.2"),
            Command::ClearNeighbours {
                family: V4,
                interface: None,
                address: Some("10.0.0.2".parse().unwrap())
            }
        );
        assert_eq!(
            Command::parse("clear ipv6 neighbors interface eth1"),
            Command::ClearNeighbours {
                family: V6,
                interface: Some("eth1".into()),
                address: None
            }
        );
    }

    #[test]
    fn clear_spanning_tree_err_disabled() {
        assert_eq!(
            Command::parse("clear spanning-tree err-disabled eth1"),
            Command::ClearStpErrDisabled {
                interface: "eth1".into()
            }
        );
    }

    #[test]
    fn show_spanning_tree() {
        assert_eq!(
            Command::parse("show spanning-tree"),
            Command::ShowSpanningTree
        );
        assert_eq!(
            Command::parse("show spanning-tree instance 12"),
            Command::ShowSpanningTreeInstance { id: 12 }
        );
        assert_eq!(
            Command::parse("show spanning-tree mst-config"),
            Command::ShowSpanningTreeMstConfig
        );
        assert_eq!(
            Command::parse("show spanning-tree domain bd1"),
            Command::ShowSpanningTreeDomain {
                domain: "bd1".into()
            }
        );
    }

    #[test]
    fn show_spanning_tree_detail() {
        assert_eq!(
            Command::parse("show spanning-tree detail"),
            Command::ShowSpanningTreeDetail {
                instance: None,
                domain: None
            }
        );
        assert_eq!(
            Command::parse("show spanning-tree instance 3 detail"),
            Command::ShowSpanningTreeDetail {
                instance: Some(3),
                domain: None
            }
        );
        assert_eq!(
            Command::parse("show spanning-tree domain bd1 detail"),
            Command::ShowSpanningTreeDetail {
                instance: None,
                domain: Some("bd1".into())
            }
        );
    }

    #[test]
    fn show_lldp_neighbors() {
        assert_eq!(
            Command::parse("show lldp neighbors"),
            Command::ShowLldpNeighbors {
                detail: false,
                interface: None
            }
        );
        assert_eq!(
            Command::parse("show lldp neighbors detail"),
            Command::ShowLldpNeighbors {
                detail: true,
                interface: None
            }
        );
        assert_eq!(
            Command::parse("show lldp neighbors interface eth0"),
            Command::ShowLldpNeighbors {
                detail: false,
                interface: Some("eth0".into())
            }
        );
        assert_eq!(
            Command::parse("show lldp neighbors interface eth0 detail"),
            Command::ShowLldpNeighbors {
                detail: true,
                interface: Some("eth0".into())
            }
        );
        assert_eq!(
            Command::parse("show lldp statistics"),
            Command::ShowLldpStatistics
        );
        assert_eq!(
            Command::parse("show lldp"),
            Command::Unknown("show lldp".to_string())
        );
    }

    #[test]
    fn show_version() {
        assert_eq!(Command::parse("show version"), Command::ShowVersion);
    }

    #[test]
    fn show_bfd_reflector() {
        assert_eq!(
            Command::parse("show bfd reflector"),
            Command::ShowBfdReflector
        );
    }

    #[test]
    fn show_bfd_sessions() {
        assert_eq!(
            Command::parse("show bfd sessions"),
            Command::ShowBfdSessions {
                peer: None,
                detail: false
            }
        );
        assert_eq!(
            Command::parse("show bfd sessions 192.0.2.1"),
            Command::ShowBfdSessions {
                peer: Some("192.0.2.1".parse().unwrap()),
                detail: false
            }
        );
        assert_eq!(
            Command::parse("show bfd sessions detail"),
            Command::ShowBfdSessions {
                peer: None,
                detail: true
            }
        );
        assert_eq!(
            Command::parse("show bfd sessions 192.0.2.1 detail"),
            Command::ShowBfdSessions {
                peer: Some("192.0.2.1".parse().unwrap()),
                detail: true
            }
        );
        for bad in [
            "show bfd sessions detail 192.0.2.1",
            "show bfd sessions nope detail",
        ] {
            assert_eq!(Command::parse(bad), Command::Unknown(bad.to_string()));
        }
        assert_eq!(
            Command::parse("show bfd sessions nope"),
            Command::Unknown("show bfd sessions nope".to_string())
        );
        assert_eq!(
            Command::parse("show bfd"),
            Command::Unknown("show bfd".to_string())
        );
    }

    #[test]
    fn show_lacp() {
        assert_eq!(
            Command::parse("show lacp"),
            Command::ShowLacp {
                name: None,
                detail: false
            }
        );
        assert_eq!(
            Command::parse("show lacp detail"),
            Command::ShowLacp {
                name: None,
                detail: true
            }
        );
        assert_eq!(
            Command::parse("show lacp bond1"),
            Command::ShowLacp {
                name: Some("bond1".to_string()),
                detail: false
            }
        );
        assert_eq!(
            Command::parse("show lacp bond1 detail"),
            Command::ShowLacp {
                name: Some("bond1".to_string()),
                detail: true
            }
        );
    }

    #[test]
    fn show_lacp_counters() {
        assert_eq!(
            Command::parse("show lacp counters"),
            Command::ShowLacpCounters { name: None }
        );
        assert_eq!(
            Command::parse("show lacp bond1 counters"),
            Command::ShowLacpCounters {
                name: Some("bond1".to_string())
            }
        );
    }

    #[test]
    fn show_port_aggregate() {
        assert_eq!(
            Command::parse("show port-aggregate"),
            Command::ShowPortAggregate { name: None }
        );
        assert_eq!(
            Command::parse("show port-aggregate bond1"),
            Command::ShowPortAggregate {
                name: Some("bond1".to_string()),
            }
        );
    }

    #[test]
    fn set_source_line_preserves_leading_whitespace() {
        assert_eq!(
            Command::parse("set source line 2     accept"),
            Command::SetSourceLine {
                line: 2,
                text: "    accept".to_string(),
            }
        );
    }

    #[test]
    fn set_source_line_preserves_deep_indentation() {
        // The generic split_whitespace() matcher used by every other
        // command would collapse this to a single space — this command's
        // whole reason for a dedicated pre-check is that RPL's indentation
        // is semantically meaningful and must survive verbatim.
        assert_eq!(
            Command::parse("set source line 5         set this.bgp.local_pref = 150"),
            Command::SetSourceLine {
                line: 5,
                text: "        set this.bgp.local_pref = 150".to_string(),
            }
        );
    }

    #[test]
    fn set_source_line_with_no_text_is_not_a_source_edit() {
        // Not the `set source line` row: left to the config grammar, which
        // rejects it (`source` takes one value).
        assert_eq!(
            Command::parse("set source line 3"),
            Command::Config("set source line 3".to_string())
        );
    }

    #[test]
    fn set_source_line_with_non_numeric_line_is_unknown() {
        assert_eq!(
            Command::parse("set source line abc accept"),
            Command::Unknown("set source line abc accept".to_string())
        );
    }

    #[test]
    fn delete_source_line() {
        assert_eq!(
            Command::parse("delete source line 4"),
            Command::DeleteSourceLine { line: 4 }
        );
    }

    #[test]
    fn save() {
        assert_eq!(Command::parse("save"), Command::Save);
    }

    #[test]
    fn help() {
        assert_eq!(Command::parse("help"), Command::Help);
    }

    #[test]
    fn exit_quit_and_end() {
        assert_eq!(Command::parse("exit"), Command::Exit);
        assert_eq!(Command::parse("quit"), Command::Exit);
        assert_eq!(Command::parse("end"), Command::Exit);
    }

    #[test]
    fn commit() {
        assert_eq!(Command::parse("commit"), Command::Commit);
    }

    #[test]
    fn discard_and_abort() {
        assert_eq!(Command::parse("discard"), Command::Discard);
        assert_eq!(Command::parse("abort"), Command::Discard);
    }

    #[test]
    fn diff() {
        assert_eq!(Command::parse("diff"), Command::Diff);
    }

    #[test]
    fn up_and_top() {
        assert_eq!(Command::parse("up"), Command::Up);
        assert_eq!(Command::parse("top"), Command::Top);
    }

    #[test]
    fn empty_line() {
        assert_eq!(Command::parse(""), Command::Empty);
        assert_eq!(Command::parse("   "), Command::Empty);
    }

    #[test]
    fn unknown_command() {
        assert_eq!(
            Command::parse("show interfaces"),
            Command::Unknown("show interfaces".to_string())
        );
    }

    #[test]
    fn configure_default_base() {
        assert_eq!(
            Command::parse("configure my-txn"),
            Command::Configure {
                name: "my-txn".to_string(),
                base: None,
            }
        );
    }

    #[test]
    fn configure_from_blank() {
        assert_eq!(
            Command::parse("configure my-txn from blank"),
            Command::Configure {
                name: "my-txn".to_string(),
                base: Some(TransactionBase::Blank),
            }
        );
    }

    #[test]
    fn configure_from_current() {
        assert_eq!(
            Command::parse("configure my-txn from current"),
            Command::Configure {
                name: "my-txn".to_string(),
                base: Some(TransactionBase::Current),
            }
        );
    }

    fn log(
        source: Option<&str>,
        follow: bool,
        last: Option<usize>,
        level: Option<nos_proto::LogLevel>,
        needle: Option<&str>,
    ) -> Command {
        Command::ShowLog {
            source: source.map(str::to_string),
            follow,
            last,
            level,
            needle: needle.map(str::to_string),
        }
    }

    #[test]
    fn show_log_variants() {
        use nos_proto::LogLevel::Warn;
        assert_eq!(
            Command::parse("show log"),
            log(None, false, None, None, None)
        );
        assert_eq!(
            Command::parse("show log --follow"),
            log(None, true, None, None, None)
        );
        assert_eq!(
            Command::parse("show log nos-ribd[rt1] --follow"),
            log(Some("nos-ribd[rt1]"), true, None, None, None)
        );
        assert_eq!(
            Command::parse("show log nos-ribd[rt1]"),
            log(Some("nos-ribd[rt1]"), false, None, None, None)
        );
        assert_eq!(
            Command::parse("show log last 5"),
            log(None, false, Some(5), None, None)
        );
        assert_eq!(
            Command::parse("show log level warn"),
            log(None, false, None, Some(Warn), None)
        );
        assert!(matches!(
            Command::parse("show log --follow nos-ribd"),
            Command::Unknown(_)
        ));
    }

    /// Every subset and order of `last`/`level`/`--follow`, with and without a
    /// source, parses to the same fields.
    #[test]
    fn show_log_clauses_any_order() {
        use nos_proto::LogLevel::Error;
        let clauses = [["last", "7"], ["level", "error"], ["--follow", ""]];
        for mask in 0..8u8 {
            let picked: Vec<_> = (0..3).filter(|i| mask >> i & 1 == 1).collect();
            let perms: Vec<Vec<usize>> = match picked.len() {
                0 => vec![vec![]],
                1 => vec![picked.clone()],
                2 => vec![picked.clone(), vec![picked[1], picked[0]]],
                _ => vec![
                    vec![0, 1, 2],
                    vec![0, 2, 1],
                    vec![1, 0, 2],
                    vec![1, 2, 0],
                    vec![2, 0, 1],
                    vec![2, 1, 0],
                ],
            };
            for perm in perms {
                for src in [None, Some("nos-x")] {
                    let mut words = vec!["show", "log"];
                    words.extend(src);
                    for i in &perm {
                        words.extend(clauses[*i].iter().filter(|w| !w.is_empty()));
                    }
                    let line = words.join(" ");
                    let want = log(
                        src,
                        mask & 4 != 0,
                        (mask & 1 != 0).then_some(7),
                        (mask & 2 != 0).then_some(Error),
                        None,
                    );
                    assert_eq!(Command::parse(&line), want, "{line}");
                    // `match` last, whatever came before.
                    let with = Command::parse(&format!("{line} match  a b"));
                    let want = match want {
                        Command::ShowLog {
                            source,
                            follow,
                            last,
                            level,
                            ..
                        } => Command::ShowLog {
                            source,
                            follow,
                            last,
                            level,
                            needle: Some(" a b".into()),
                        },
                        _ => unreachable!(),
                    };
                    assert_eq!(with, want, "{line} match");
                }
            }
        }
    }

    #[test]
    fn show_log_match_swallows_the_rest() {
        assert_eq!(
            Command::parse("show log match last 5"),
            log(None, false, None, None, Some("last 5"))
        );
        assert_eq!(
            Command::parse("show log last 2 match  --follow  x"),
            log(None, false, Some(2), None, Some(" --follow  x"))
        );
    }

    #[test]
    fn show_log_rejects_bad_clauses() {
        for line in [
            "show log last",
            "show log last x",
            "show log last -1",
            "show log level",
            "show log level loud",
            "show log match",
            "show log last 1 last 2",
            "show log level info level warn",
            "show log --follow --follow",
            "show log match a match b nos-x",
            "show log last 5 nos-x",
        ] {
            let c = Command::parse(line);
            // `match a match b ...` is valid (needle "a match b ...").
            if line.starts_with("show log match a") {
                assert!(matches!(c, Command::ShowLog { .. }), "{line}");
            } else {
                assert!(matches!(c, Command::Unknown(_)), "{line}: {c:?}");
            }
        }
    }

    #[test]
    fn show_bgp_brief() {
        assert_eq!(
            Command::parse("show bgp brief"),
            Command::ShowBgpSummary { instance: None }
        );
    }

    #[test]
    fn show_bgp_neighbor() {
        let n = |peer: Option<&str>, instance: Option<&str>| Command::ShowBgpNeighbor {
            peer: peer.map(|p| p.parse().unwrap()),
            instance: instance.map(String::from),
        };
        assert_eq!(Command::parse("show bgp neighbor"), n(None, None));
        assert_eq!(
            Command::parse("show bgp neighbor 10.0.0.2"),
            n(Some("10.0.0.2"), None)
        );
        assert_eq!(
            Command::parse("show bgp neighbor instance r1"),
            n(None, Some("r1"))
        );
        assert_eq!(
            Command::parse("show bgp neighbor 10.0.0.2 instance r1"),
            n(Some("10.0.0.2"), Some("r1"))
        );
    }

    #[test]
    fn show_bgp_evpn() {
        assert_eq!(Command::parse("show bgp evpn"), Command::ShowBgpEvpn);
        assert_eq!(
            Command::parse("show bgp flowspec"),
            Command::ShowBgpFlowspec {
                family: None,
                vrf: None
            }
        );
        assert_eq!(
            Command::parse("show bgp flowspec family vpnv4-flowspec"),
            Command::ShowBgpFlowspec {
                family: Some(nos_proto::AddressFamily::Vpnv4Flowspec),
                vrf: None
            }
        );
        assert_eq!(
            Command::parse("show bgp flowspec vrf red"),
            Command::ShowBgpFlowspec {
                family: None,
                vrf: Some("red".into())
            }
        );
        assert_eq!(Command::parse("show bgp rpki"), Command::ShowBgpRpki);
        assert_eq!(Command::parse("show bgp bmp"), Command::ShowBgpBmp);
        assert_eq!(Command::parse("show bgp routes"), Command::ShowBgpRoutes);
        for (words, kind) in [
            ("show bgp link-state", None),
            (
                "show bgp link-state node",
                Some(nos_proto::LinkStateKind::Node),
            ),
            (
                "show bgp link-state link",
                Some(nos_proto::LinkStateKind::Link),
            ),
            (
                "show bgp link-state prefix",
                Some(nos_proto::LinkStateKind::Prefix),
            ),
        ] {
            assert_eq!(Command::parse(words), Command::ShowBgpLinkState { kind });
        }
        assert_eq!(
            Command::parse("show bgp vpnv6"),
            Command::ShowBgpVpn {
                family: nos_proto::AddressFamily::Vpnv6Unicast,
                rd: None
            }
        );
        assert_eq!(
            Command::parse("show bgp ipv6 labeled-unicast"),
            Command::ShowBgpVpn {
                family: nos_proto::AddressFamily::Ipv6LabeledUnicast,
                rd: None
            }
        );
        assert_eq!(
            Command::parse("show bgp vpnv4 rd 65001:1"),
            Command::ShowBgpVpn {
                family: nos_proto::AddressFamily::Vpnv4Unicast,
                rd: Some("65001:1".into())
            }
        );
    }

    #[test]
    fn show_ospf_route() {
        assert_eq!(
            Command::parse("show ospfv3 segment-routing"),
            Command::ShowOspfv3SegmentRouting
        );
        assert_eq!(
            Command::parse("show isis segment-routing"),
            Command::ShowIsisSegmentRouting
        );
        assert_eq!(Command::parse("show ospf route"), Command::ShowOspfRoute);
        assert_eq!(
            Command::parse("show ospfv3 route"),
            Command::ShowOspfv3Route
        );
    }

    #[test]
    fn show_ospf_interface() {
        for w in ["interface", "interfaces"] {
            assert_eq!(
                Command::parse(&format!("show ospf {w}")),
                Command::ShowOspfInterface
            );
            assert_eq!(
                Command::parse(&format!("show ospfv3 {w}")),
                Command::ShowOspfv3Interface
            );
        }
    }

    #[test]
    fn show_ospf_neigh() {
        assert_eq!(Command::parse("show ospf neigh"), Command::ShowOspfNeigh);
        assert_eq!(Command::parse("show ospf neighbor"), Command::ShowOspfNeigh);
        assert_eq!(
            Command::parse("show ospf neighbors"),
            Command::ShowOspfNeigh
        );
    }

    #[test]
    fn show_ospf_database_filters() {
        assert_eq!(
            Command::parse("show ospf database"),
            Command::ShowOspfDatabase {
                lsa_type: None,
                adv_router: None
            }
        );
        assert_eq!(
            Command::parse("show ospf database router"),
            Command::ShowOspfDatabase {
                lsa_type: Some("router".into()),
                adv_router: None
            }
        );
        assert_eq!(
            Command::parse("show ospf database router 1.1.1.1"),
            Command::ShowOspfDatabase {
                lsa_type: Some("router".into()),
                adv_router: Some("1.1.1.1".into())
            }
        );
    }

    #[test]
    fn clear_bgp_peer() {
        assert_eq!(
            Command::parse("clear bgp r1 10.0.0.1"),
            Command::ClearBgpPeer {
                instance: "r1".to_string(),
                peer: "10.0.0.1".parse().unwrap(),
            }
        );
        assert_eq!(
            Command::parse("clear bgp r1 not-an-ip"),
            Command::Unknown("clear bgp r1 not-an-ip".to_string())
        );
    }

    #[test]
    fn clear_bgp_soft_in() {
        assert_eq!(
            Command::parse("clear bgp r1 10.0.0.1 soft-in"),
            Command::ClearBgpSoftIn {
                instance: "r1".to_string(),
                peer: "10.0.0.1".parse().unwrap(),
            }
        );
        assert_eq!(
            Command::parse("clear bgp r1 not-an-ip soft-in"),
            Command::Unknown("clear bgp r1 not-an-ip soft-in".to_string())
        );
    }

    #[test]
    fn show_interface_all_and_named() {
        assert_eq!(
            Command::parse("show interface"),
            Command::ShowInterface { name: None }
        );
        assert_eq!(
            Command::parse("show interface eth0"),
            Command::ShowInterface {
                name: Some("eth0".to_string())
            }
        );

        assert_eq!(
            Command::parse("show interface brief"),
            Command::ShowInterfaceBrief
        );
    }

    #[test]
    fn show_ospfv3_neigh_and_database() {
        assert_eq!(
            Command::parse("show ospfv3 neigh"),
            Command::ShowOspfv3Neigh
        );
        assert_eq!(
            Command::parse("show ospfv3 database"),
            Command::ShowOspfv3Database {
                lsa_type: None,
                adv_router: None
            }
        );
        assert_eq!(
            Command::parse("show ospfv3 database link 1.1.1.1"),
            Command::ShowOspfv3Database {
                lsa_type: Some("link".into()),
                adv_router: Some("1.1.1.1".into())
            }
        );
        assert_eq!(
            Command::parse("show ospfv3 neighbors"),
            Command::ShowOspfv3Neigh
        );
    }

    #[test]
    fn show_ospf_instance_both_spellings() {
        for l in ["show ospf", "show ospf instance"] {
            assert_eq!(Command::parse(l), Command::ShowOspfInstance, "{l}");
        }
        for l in ["show ospfv3", "show ospfv3 instance"] {
            assert_eq!(Command::parse(l), Command::ShowOspfv3Instance, "{l}");
        }
    }

    #[test]
    fn aaa_user_commands() {
        assert_eq!(Command::parse("show aaa users"), Command::ShowAaaUsers);
        assert_eq!(
            Command::parse("allocate aaa user alice"),
            Command::AllocateAaaUser {
                name: "alice".to_string()
            }
        );
        assert_eq!(
            Command::parse("clear aaa user alice"),
            Command::ClearAaaUser {
                name: "alice".to_string()
            }
        );
        assert_eq!(
            Command::parse("clear aaa user"),
            Command::Unknown("clear aaa user".to_string())
        );
    }

    #[test]
    fn show_multicast_snooping_forms() {
        let m = |d: Option<&str>| Command::ShowMulticastSnooping {
            domain: d.map(str::to_string),
        };
        assert_eq!(Command::parse("show multicast-snooping"), m(None));
        assert_eq!(
            Command::parse("show multicast-snooping bd1"),
            m(Some("bd1"))
        );
    }

    #[test]
    fn show_fdb_forms() {
        let fdb = |domain: Option<&str>, mac: Option<&str>| Command::ShowFdb {
            domain: domain.map(str::to_string),
            mac: mac.map(str::to_string),
        };
        assert_eq!(Command::parse("show fdb"), fdb(None, None));
        assert_eq!(Command::parse("show fdb bd1"), fdb(Some("bd1"), None));
        let m = "02:00:00:00:00:0a";
        assert_eq!(
            Command::parse("show fdb mac 02:00:00:00:00:0A"),
            fdb(None, Some(m))
        );
        assert_eq!(
            Command::parse("show fdb bd1 mac 02:00:00:00:00:0a"),
            fdb(Some("bd1"), Some(m))
        );
        // A domain named `mac` stays reachable.
        assert_eq!(Command::parse("show fdb mac"), fdb(Some("mac"), None));
        assert_eq!(
            Command::parse("show fdb mac mac 02:00:00:00:00:0a"),
            fdb(Some("mac"), Some(m))
        );
        for bad in ["show fdb mac zz", "show fdb mac 01:00:00:00:00:01"] {
            assert_eq!(Command::parse(bad), Command::Unknown(bad.to_string()));
        }
    }

    #[test]
    fn config_verbs_are_left_to_the_config_grammar() {
        assert_eq!(
            Command::parse("  set bgp instance r1 asn 65000 "),
            Command::Config("set bgp instance r1 asn 65000".to_string())
        );
        assert_eq!(
            Command::parse("delete"),
            Command::Config("delete".to_string())
        );
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use nos_proto::{ProbeKind, TraceMethod};

    fn spec(line: &str) -> nos_proto::ProbeSpec {
        match Command::parse(line) {
            Command::Probe(s) => s,
            c => panic!("{line}: {c:?}"),
        }
    }

    #[test]
    fn ping_clauses_in_any_order() {
        let a = spec("ping 192.0.2.1 count 3 df-bit routing-table rt1 size 10");
        let b = spec("ping 192.0.2.1 size 10 routing-table rt1 df-bit count 3");
        assert_eq!(a, b);
        assert_eq!(a.kind, ProbeKind::Ping);
        assert_eq!((a.count, a.size, a.df_bit), (Some(3), Some(10), true));
        assert_eq!(a.routing_table.as_deref(), Some("rt1"));
        assert_eq!(spec("ping example.net").host.to_string(), "example.net");
    }

    #[test]
    fn traceroute_and_mtr() {
        let t = spec("traceroute 2001:db8::1 method icmp max-hops 4 source eth1");
        assert_eq!(t.method, Some(TraceMethod::Icmp));
        assert_eq!((t.max_hops, t.source.as_deref()), (Some(4), Some("eth1")));
        let m = spec("mtr 192.0.2.1 count 3 interval 200");
        assert_eq!(
            (m.kind, m.count, m.interval_ms),
            (ProbeKind::Mtr, Some(3), Some(200))
        );
    }

    #[test]
    fn bad_input_is_unknown() {
        for line in [
            "ping",
            "ping 192.0.2.1 count",
            "ping 192.0.2.1 count x",
            "ping 192.0.2.1 count 1 count 2",
            "ping 192.0.2.1 df-bit df-bit",
            "traceroute 192.0.2.1 method tcp",
            "ping bad_name!",
        ] {
            assert!(
                matches!(Command::parse(line), Command::Unknown(_)),
                "{line}"
            );
        }
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    #[test]
    fn monitor_traffic_clauses() {
        let Command::Capture { spec, filter } = Command::parse(
            "monitor traffic interface eth1 count 5 duration 9 size 96 filter host 192.0.2.1 and port 179",
        ) else {
            panic!("not a capture")
        };
        assert_eq!(spec.interface, "eth1");
        assert_eq!(
            (spec.count, spec.duration_s, spec.size),
            (Some(5), Some(9), Some(96))
        );
        assert_eq!(nos_proto::capture::parse_filter(&filter).unwrap().len(), 2);
        let Command::Capture { spec, filter } = Command::parse("monitor traffic interface eth1")
        else {
            panic!("not a capture")
        };
        assert!(filter.is_empty() && spec.count.is_none());
        for bad in ["monitor traffic", "monitor traffic interface eth1 count x"] {
            assert!(
                !matches!(Command::parse(bad), Command::Capture { .. }),
                "{bad}"
            );
        }
    }
}
