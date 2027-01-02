# Changelog

All user-visible changes to NOS are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

- `0.1.0` is the first release.
- Add one line for each user-visible PR, at the end of its category. Do not list internal refactors.
- When a release is cut, rename `Unreleased` to the version and date, and start a new empty `Unreleased` above it.
- Upgrade procedure and compatibility: [`docs/upgrade.md`](docs/upgrade.md).

## Unreleased

### Added

- **ACL rate limit**: a `permit` rule takes `rate-limit <bit/s>` and an optional `burst <bytes>`; the excess is dropped by one policer per rule, interface and direction. `show acl` and `GET /v1/acl` count the dropped packets and bytes (`Limited`). See [ACL](docs/protocols/acl.md#rate-limit) (#2064).
- **QoS ECN and AQM**: a `qos-profile` class takes `aqm fq-codel` with a mandatory `aqm-limit <packets>` and an optional `ecn-threshold <microseconds>`; ECT packets are marked CE instead of dropped. `show qos` and `GET /v1/qos` show `ecn_marked` and `ce_marked`. See [Egress QoS](docs/protocols/qos.md#ecn-and-queue-management) (#2067).
- **gNMI**: `set routing-table <t> gnmi address <ip> [port <n>]` runs the new `nos-gnmid` (default port 9339, mutual TLS with the REST client certificate): `Capabilities`, `Get`, `Set` and `Subscribe` (`ONCE`, `POLL`, `STREAM` with `SAMPLE` and `ON_CHANGE`) over the config tree and a state tree (`interfaces`, `bgp`, `ospf`, `qos`, `macsec`, `vrrp`). See [gNMI](docs/protocols/gnmi.md) (#1776).
- **SRv6**: `srv6-locator` on a routing table (RFC 8986 `End`, static `End.X`, `End.DT46` per VRF as kernel `seg6local` routes), `vpn srv6 locator <name>` exports a VRF's VPNv4/VPNv6 routes over SRv6 with the SID in the BGP Prefix-SID attribute (RFC 9252, H.Encaps.Red), `nos-isisd` advertises the locator (RFC 9352); `show bgp vpnv4` and `GET /v1/bgp/vpnv4` show the SID. NOS to NOS. See [SRv6](docs/protocols/srv6.md) (#1862).
- **MACsec**: `macsec-profile` (CAK by admin key label, CKN, cipher suite `gcm-aes-128|256` and `gcm-aes-xpn-128|256`, key server priority, replay window, validate) and an interface with `macsec parent <if> profile <name>` encrypt a link; the new `nos-macsecd` runs MKA (IEEE 802.1X-2010) between NOS systems and `nos-interfaced` programs the kernel with hitless rekey; `show macsec [interface <name>]` and `GET /v1/macsec`. A 128-bit CAK is warned about at commit. See [MACsec](docs/protocols/macsec.md).
- **Egress QoS**: the `qos-profile` section classifies traffic into 8 classes (`trust dscp|pcp`, `dscp-map`, `pcp-map`, or the new ACL `set-class`), serves them on the egress of each listed interface with an `ets` scheduler (strict and DWRR `class` entries), optional `tbf` shapers (`shaper-rate`/`shaper-burst` per class, `port-shaper-rate`/`port-shaper-burst`) and a DSCP `remark`; run by the new `nos-qosd`; `show qos [interface <name>]` and `GET /v1/qos`. See [Egress QoS](docs/protocols/qos.md).
- **Packet capture**: `monitor traffic interface <if> [count N] [duration S] [size N] [filter <expr>]` and `GET /v1/capture` (pcapng stream) capture on an interface through `nos-probed` with a kernel BPF filter built from `host`, `net`, `port`, `proto`, `vlan` and `ether` terms. Admin only, one capture per interface, fixed ceilings. See [capture](docs/protocols/capture.md).
- **OSPF flood counters**: `show ospf interface` and `show ospfv3 interface` (and `GET /v1/ospf/interfaces`, `/v1/ospfv3/interfaces`) list `lsu_floods` and `lsas_flooded`, monotonic counts of the LSU flood operations a link sent and the LSAs they carried (#2035).
- **`GET /v1/events`**: a typed, ordered event stream (Server-Sent Events, `id:` = `seq`, resume with `Last-Event-ID` or `?after=`; `?source=`, `?kind=`). It starts with config commits, daemon start-up, BGP session changes and the BGP send-hold timer; a lost event is reported as `Dropped` or `Lagged`, never silent (#2035). Bursts of kernel route changes and per-item milestones are sent in batches (`RouteChangedBatch`, `evt_key`): a 75,000-route install is a few hundred events and none is shed.

- **EVPN route reflection** (#2057): a `route-reflector-client` peer-group now gets the EVPN routes of the other iBGP peers (RFC 4456: `ORIGINATOR_ID`, `CLUSTER_LIST`, next hop and every other attribute unchanged), so a NOS router can be the spine of an EVPN fabric with no domain of its own. `nos-bgpd` keeps an EVPN Loc-RIB (best copy per route key, MAC Mobility sequence first), `show bgp evpn` and `GET /v1/bgp/evpn` mark the best copy and list `as_path`, `originator_id` and `cluster_list`, and the peer-group takes `evpn-export-policy` (accept or reject, standard and large communities; changed in place). A received EVPN route crosses an eBGP session, either way, only when the destination group sets it. See [EVPN](docs/protocols/evpn-vxlan.md#route-reflection).
- **OSPFv3 SRv6 locators** (RFC 9513): `nos-ospfv3d` advertises the `srv6-locator` of the routing tables that name the instance (Locator LSA, SRv6 Capabilities TLV, a router prefix), installs the locator routes of its neighbours and re-originates them across an ABR. See [OSPFv3](docs/protocols/ospfv3.md#advertise-an-srv6-locator-rfc-9513).
- **`GET /v1/events` milestones**: every daemon emits `config-applied{commit}` once it reconciled a committed config, `nos-bgpd` emits `refresh-dropped{peer,afi}` when its ROUTE-REFRESH limiter drops a request, and `show bgp neighbor` (and `GET /v1/bgp/...`) lists `refresh_tokens`, the limiter tokens left (#2051)
- **BGP prefix ORF** (RFC 5291, RFC 5292, #2063): `orf-receive` on a peer-group applies the prefix list a peer sends (IPv4 and IPv6 unicast) to what we send it, `orf-send <prefix-list>` sends ours; a changed list is sent again in place. `show bgp summary` lists `negotiated.orf`.
- **BGP labeled unicast graceful restart** (RFC 4724, RFC 9494, #2063): SAFI 4 routes of a graceful restart peer stay as stale across a session end, with the MPLS entries, and are purged at End-of-RIB or the timer; long-lived stale works too.
- **IPv6 labeled unicast over an IPv4 session** (6PE, RFC 4798, #2063): the route is installed as `encap mpls` over the IPv4-mapped gateway and re-advertised with our IPv4 address.
- **BMP Loc-RIB** (RFC 9069, #2063): `monitor-loc-rib` on a `bmp-station` sends what the instance selected as an emulated peer of type 3 named after the routing table, with Statistics 8 and 10. `show bgp bmp` counts the frames (`route_monitoring_loc_rib`).
- **BGP AFI/SAFI disable** (RFC 7606 section 7.11, #2063): a malformed `MP_REACH_NLRI`/`MP_UNREACH_NLRI` of a negotiated family switches that family off for the session instead of resetting it; `show bgp summary` lists `disabled_families`.
- **TI-LFA for IS-IS and OSPFv3** (RFC 9855, #2060): `ti-lfa link|node` on an `isis instance` or `ospfv3 instance` with segment routing gives each protected route a backup with a label stack along the post-convergence path; IS-IS protects IPv4 and IPv6 routes, multi-topology included. TI-LFA now also protects broadcast links, OSPFv2 included, and avoids the local links that share an `srlg` of the profile. See [IS-IS](docs/protocols/isis.md#ti-lfa), [OSPFv3](docs/protocols/ospfv3.md#protect-any-link-with-ti-lfa).
- **IS-IS flexible algorithms** (RFC 9350, RFC 8919, #2060): `segment-routing flex-algorithm`, `prefix-sid ... flex-sid`, and `admin-groups`, `te-metric` and `delay` on the profile, interoperable with FRR. `show isis segment-routing` lists the SRGBs, SIDs, algorithms and definitions. See [IS-IS](docs/protocols/isis.md#flexible-algorithms).
- **SRv6 uSID** (NEXT-C-SID, RFC 9800, #2058): `srv6-locator ... behavior usid` gives uN, uA and uDT46 SIDs (Linux 6.1, uA 6.6), interoperable with FRR; a SID that a peer transposes into the label (RFC 9252 section 4) is read. `nos-isisd` advertises the SRv6 Capabilities, `End` and `End.X` SIDs (RFC 9352) and `nos-ospfv3d` `End.X` SIDs (RFC 9513); `srv6-locator ... algorithm` puts a locator on a flexible algorithm. `show isis segment-routing` and `show ospfv3 segment-routing` list them. See [SRv6](docs/protocols/srv6.md).
- **SR policies** (RFC 9256, #2059): `set routing-table <t> segment-routing` has segment lists (SR-MPLS `prefix` and `label`, SRv6 `sid` and `usid` packed in carriers), policies per colour and endpoint with weighted lists, candidate paths by preference, a binding SID and `drop-upon-invalid`, and `on-demand <colour> algorithm <n>`. BGP unicast, labeled unicast and VPN routes with a Color extended community (`color(100)` in a routing policy) take the policy, and fall back to the next path or the IGP path. `color-steering` on a peer-group accepts the colours of an eBGP peer. `show segment-routing policy`, `GET /v1/segment-routing/policies`. See [SR policies](docs/protocols/segment-routing.md).
- **L3VPN transport label** (#2059): a VPNv4 or VPNv6 route now gets the Prefix-SID label of its PE above the VPN label, so PEs that are not adjacent work over a segment routing IGP. A path change of the underlay moves the VPN routes at once.
- **STAMP** (RFC 8762): `stamp-profile`, `stamp-session` and `stamp-reflector` measure the delay, the jitter and the loss of a link or a path, with optional HMAC-SHA-256 authentication and alarms (`show stamp sessions`, `show stamp reflector`, `GET /v1/stamp/*`). `delay-measurement enable` on an OSPF, OSPFv3 or IS-IS profile advertises the measured delay, damped, for flexible algorithms with `metric-type delay`. The `segment-routing` views list the attributes of every link. See [STAMP](docs/protocols/stamp.md) (#2065).
- **ASPA path verification** (draft-ietf-sidrops-aspa-verification-34, #2062): routes of eBGP peers with a `role` get a state (`valid`, `invalid`, `unknown`) from the ASPA records of an RPKI cache, shown by `show bgp routes` and `GET /v1/bgp/routes` (`aspa_state`) and read by policies as `this.bgp.aspa_state`. `aspa-reject-invalid` on a peer-group keeps invalid routes from use, without a session reset. See [BGP](docs/protocols/bgp.md#aspa-path-verification).
- **RTR version 2 and RTR over TLS** (#2062): an `rpki-cache` session starts with version 2 and falls back to 1 and 0; `rpki-cache <addr> tls` (`trust-anchor` with `server-name`, or `fingerprint`) runs it over post-quantum TLS 1.3, default port 324. `show bgp rpki` lists the ASPA record count and the transport.
- **BGP-LS** (RFC 9552, #2061): `link-state-source` on a `bgp instance` exports the topology of an IS-IS, OSPFv2 or OSPFv3 instance (nodes, links, prefixes, with segment routing and flexible algorithm attributes) in the new `link-state` family. NOS also stores (`link-state-receive`) and reflects BGP-LS of other routers without change. `show bgp link-state` and `GET /v1/bgp/link-state`. IS-IS LSPs now always have the link address sub-TLVs. See [BGP](docs/protocols/bgp.md#bgp-ls-export-the-igp-topology-rfc-9552).
- **SR policies from BGP** (RFC 9830, #2061): the families `ipv4-sr-policy` and `ipv6-sr-policy` receive candidate paths from a controller; they compete with the configured ones and are in `show segment-routing policy`. See [SR policies](docs/protocols/segment-routing.md#sr-policies-from-bgp-rfc-9830).
- **L3VPN between two ASes** (RFC 4364 section 10, #2072): `vpn-next-hop-self` on a peer-group sends VPN routes with this router as next hop and a label of its own (option B, or next-hop-self on a route reflector); `show bgp vpnv4` lists the `local-label`. Option C works: a VPN next hop may be known by labeled unicast only. See [BGP](docs/protocols/bgp.md#connect-two-ases-option-b).
- **BGP to a CE** (#2072): `redistribute bgp from vpn` sends the imported VPN routes to the CEs of a routing table, and the AS path, origin, MED and communities of a CE now cross the VPN. `site-of-origin` on a peer-group keeps the routes of a site from coming back to it. See [BGP](docs/protocols/bgp.md#connect-a-ce-to-two-pes-over-bgp).
- **DHCP client**: `dhcp-client-profile` (`ipv4`, `ipv6`, `distance`, `hostname`, `client-id`, `release-on-shutdown`, `request-dns`, `request-ntp`) and `dhcp-client <profile>` on a subinterface take an address from DHCPv4 or DHCPv6; the DHCPv4 routes are source `dhcp` with distance 254 (`distance dhcp` on a routing table). Run by the new `nos-dhcpcd`; `show dhcp client [detail]` and `GET /v1/dhcp-client`. See [DHCP client](docs/protocols/dhcp-client.md) (#2068).
- **Anycast-RP and SSM mapping** (#2066): `multicast-routing anycast-rp <shared address> self <address> peer <address>` shares one RP address between routers (RFC 4610), and `multicast-routing ssm-map <prefix> source <address>` joins `(S,G)` for IGMPv2 and MLDv1 hosts. `show ip pim rp` lists the Anycast-RP sets. An RP address can be on the table's loopback. See [Routed multicast](docs/protocols/multicast.md#share-an-rp-address-anycast-rp).

### Fixed

- **BGP role (RFC 9234)**: the peer-group `role` is now the role of the peers, as the help, YANG, OpenAPI and docs always said (0.1.0 used it as this router's own role). `show bgp neighbor` and REST show `local_role` and `remote_role`, and a session with no negotiated role logs `bgp-role-not-negotiated`. A `route-server-client` group accepts only `role route-server-client`; a saved `route-server` there is refused at boot, and a refused `config.yaml` is kept as `config.yaml.rejected`. See the upgrade notes (#2070).
- **BGP next hops**: a BGP route whose next hop is not on a connected network (iBGP between loopbacks over OSPF or IS-IS) is now installed via the covering route's IGP neighbours, ECMP included; all prefixes behind one next hop share one kernel nexthop group, so an IGP path change is one kernel request. Labeled unicast: a malformed UPDATE withdraws its labeled routes, `maximum-prefix` counts them, a `nos-bgpd` restart keeps the MPLS swap entries (first push after End-of-RIB or 120 s). RT-Constraint through a route reflector follows RFC 4684 section 3.2, so two clients importing one Route Target both get each other's VPN routes (#2071).
- **e2e ratchet** (#2035): most `nos-e2e` log-regex checks and sleeps are now typed `/v1/events` waits or REST state; 1,503 log calls and 263 sleeps remain, each file with its reason in `tools/e2e/log-allow.txt`; the rest is #2051.
- **LACP micro-BFD**: a member leaving the micro-BFD set announces `AdminDown` to the peer before the bond releases it, so the peer sees no detection-time expiry (#2035).
- A static route redistributed into BGP in the same commit as its redistribute policy is no longer advertised to peers for an instant before the policy withdraws it (#2025).
- **Per-port MAC limit** is exact after one tick: a burst of new sources that overshoots `mac-limit` has its newest extra dynamic entries deleted (not for `shutdown`). See [L2 switching](docs/protocols/l2-switching.md).
- **OSPF and OSPFv3 Loading**: a neighbor in Loading whose last requested LSA arrived by flooding from another neighbor now reaches Full; before, it stayed in Loading until the adjacency restarted.

- **BGP RT-Constraint**: the membership a router originates follows a live change of its AS number or confederation identifier (the old `{AS, RT}` keys are withdrawn); before, two routers that took new AS numbers kept originating the same stale key and the spine could not tell them apart.
- **EVPN Type 7 and 8 without their EVI-RT** are now held, shown and reflected, and withheld from `nos-fdbd` only (RFC 9251 section 9.5 binds an importing PE); before they were dropped on receipt. The log line is `evpn route kept but not imported`. A received iBGP `LOCAL_PREF` now ranks EVPN Type 5 copies (it was read as 100).
- **OSPF and OSPFv3 flexible algorithms** follow RFC 9350 where they computed another topology than other vendors (#2060). **Behaviour change**: a router with no valid definition of an algorithm no longer advertises that algorithm. The definition of a router that does not take part counts, if the router is reachable; an unknown sub-TLV or flag in the winning definition stops the algorithm; only the sending end of a link decides whether the link is used, so set `admin-groups`, `te-metric` and `delay` on both ends; broadcast links are part of the topology; a link at the maximum metric (`max-metric`) stays, as the last choice at the IGP metric and with no effect at `te` or `delay`, so remove `te-metric` or `delay` from its links to drain a router; a delay with the anomalous bit set is used.
- **SRv6 `End.X`** (#2058): the route now names its output interface, so a link-local next hop works (Linux 6.17), and `end-x ... function` keeps a SID when another entry is removed. One SID the kernel refuses no longer stops the others.
- **IS-IS hello interval**: a level-2-only point-to-point circuit sends its hellos at `hello-interval-level-2`, the interval its holding time is computed from; before, it used the level 1 interval, so a short level 2 interval alone made the adjacency flap (#2059).
- **BGP prefix ORF**: an entry a peer sends with the highest sequence number (4294967295) no longer permits every prefix that no entry matches (#2062).
- **OSPF/OSPFv3 SPF throttle** (#2086): evicting a held `MaxAge` LSA no longer wakes the SPF throttle (an LSA that reaches `MaxAge` does), so the flush of a premature-aged LSA no longer holds the throttle in `long_wait` and delays the next real change by 5 s.
- **Nexthop groups after a link flap** (#2086): `nos-ribd` no longer remembers a hop set whose egress was missing for a moment (link down, address not back yet) as "no group" until it restarts; its routes move back into the nexthop group once the egress resolves.
- **Labels from an eBGP neighbour** (#2072): on the link to a directly connected eBGP peer that gets labels from us (labeled unicast, VPN routes), only the labels given to that peer are accepted. Before, such a neighbour could send a packet with the label of any VRF.
- **Labeled unicast** (#2072): a label is advertised only after its MPLS entry is in the kernel, with the labels of the path to a next hop that is not adjacent; a withdrawal that a full send queue dropped is sent again; the MPLS entries come back after a restart of `nos-ribd`; after a restart of `nos-bgpd` the labeled routes and their End-of-RIB go out at once, and only the removal of old MPLS entries waits; and the BMP Adj-RIB-In dump has the labeled routes.
- **Restart of `nos-ribd`** (#2072): BGP and VPN routes whose next hop is reached through OSPF or IS-IS are no longer withdrawn from the peers for up to 2 s after a crash of `nos-ribd`; `nos-bgpd` keeps the IGP costs it has until the IGP routes are back.
- **Zero-touch provisioning** works on a link with no address when the reverse path filter is on (`rp_filter`, the default of systemd hosts) (#2068). Before, the kernel dropped the answer of the DHCP server and the router stayed unconfigured.

### Upgrade notes

- **BGP `role` changed meaning: do this BEFORE the first start of the new version, or the router starts with a blank configuration.** Stop the router, swap every saved role in `config.yaml` and `config.yaml.bak` (`Provider` and `Customer`, `RouteServer` and `RouteServerClient`; `Peer` stays), start the new image. Steps: [`docs/upgrade.md`](docs/upgrade.md#before-you-start) (#2070).

- **EVPN reflection starts on upgrade**: a router that already has `route-reflector-client` and `l2vpn-evpn` on the same peer-group now reflects EVPN routes between its iBGP peers (RFC 4456); before, it kept them to itself. Check that every client really is one, and that an EVPN route through your reflector is wanted, before upgrading.
- **Labeled unicast graceful restart and malformed MP attributes** (#2063): a graceful restart peer that lists a labeled family now keeps its routes of it as stale when its session ends (before they went at once); an IPv6 labeled route over an IPv4 session is now installed in the kernel; and a malformed MP attribute of a negotiated family no longer resets the session (it switches the family off, see `disabled_families`; the only negotiated family still resets). No configuration change is needed.
- **SRv6** (#2058): no existing SID changes on upgrade and no configuration change is needed. A router with a locator now also advertises its SRv6 capability, `End` and `End.X` SIDs; an older NOS ignores them. Create a locator with `algorithm`, or use uSID carriers, only where every router on the path runs this version or another implementation of RFC 9800. A VPN path whose SRv6 SID is malformed (RFC 9252) is no longer imported.
- **Colours and VPN transport labels** (#2059): nothing is steered until a routing table has a `segment-routing` policy or `on-demand` colour. VPN routes to a PE behind an IGP with segment routing change on upgrade: they push the label of that PE above the VPN label, so each link on the path must accept MPLS (`mpls input`). An SR policy needs `urpf off` on core routers that do not know the BGP routes.
- **STAMP** (#2065): nothing changes on upgrade. `nos-stampd` starts on every router, but it opens no port and sends nothing until a `stamp-reflector` or a `stamp-session` is configured, and an IGP profile without `delay-measurement` advertises the same attributes as before.
- **Label filter on links to eBGP peers** (#2072): on upgrade, a link to a directly connected eBGP peer with a labeled-unicast or VPN family accepts only the MPLS labels that this router gave to that peer. Before you upgrade, make sure that no segment-routing IGP runs on such a link: its labels are dropped. Flowspec rules now use the tc priorities 10 to 97, so 88 rules fit on an interface (90 before).
- **Multicast** (#2066): `register-source` is now used as the source of PIM Registers (it was accepted and ignored). With EVPN OISM, a PIM `(*,G)` join whose RP is this router or inside the domains now brings the flows of remote sources (before, such a join got nothing).

## 0.1.0 - 2026-12-16

First release: a router for Linux, one process per component, shipped as a container image and a disk image. What it does not do: [Known limitations](docs/limitations.md).

### Added

#### BGP

- **BGP-4**: IPv4 and IPv6 unicast, four-octet ASNs, route reflection, confederations, route-server mode, aggregation, `local-as`, `maximum-prefix`, MRAI and route flap damping. See [BGP](docs/protocols/bgp.md).
- **Session security**: MD5 and TCP-AO (with hitless key rollover), GTSM, BFD.
- **Peering**: dynamic neighbours (`listen-range`), unnumbered peers (`interface-peer`, RFC 8950), peer-group `allowas-in`, `as-override`, `remove-private-as`, `default-originate` and `remote-as internal|external`.
- **Paths**: ADD-PATH, ECMP multipath and unequal-cost multipath by link bandwidth.
- **Operations**: graceful restart and long-lived graceful restart, route refresh and soft reconfiguration, graceful shutdown, blackhole community, BGP roles (RFC 9234), RT-Constraint.
- **Monitoring and validation**: BMP exporter and RPKI origin validation.
- **Flowspec**: IPv4, IPv6 and VPN flowspec, enforced on interfaces through `tc`, with redirect to a VRF.
- **L3VPN**: VPNv4 and VPNv6 with an MPLS kernel dataplane; one VPN label per route, so no LDP or segment-routing transport under it.
- **Labeled unicast** (RFC 8277) with MPLS push and swap.

#### IGPs

- **OSPFv2**: point-to-point, broadcast and point-to-multipoint links, stub, totally-stubby and NSSA areas, ranges, virtual links, authentication, BFD, graceful restart, stub and host router, TE and opaque LSAs. See [OSPF](docs/protocols/ospf.md).
- **OSPFv3**: the same area types and link types (plus hybrid), IPv4 and IPv6 address families, several instances per table, extended LSAs, authentication (RFC 7166), BFD, graceful restart. See [OSPFv3](docs/protocols/ospfv3.md).
- **IS-IS**: levels 1 and 2, IPv4 and IPv6 (single or multi-topology), authentication, BFD, graceful restart, route leaking; no circuit on an SVI yet. See [IS-IS](docs/protocols/isis.md).
- **Segment routing (MPLS)**: OSPFv2, OSPFv3 and IS-IS, with flexible algorithms (RFC 9350) in OSPFv2 and OSPFv3.
- **Fast reroute**: loop-free alternates (OSPFv2, OSPFv3, IS-IS), remote LFA (OSPFv2, IS-IS) and TI-LFA (OSPFv2, IPv4, point-to-point links).

#### Routing and forwarding

- **Routing tables**: one VRF per table, static routes (multipath, recursive, blackhole, per-hop BFD), administrative distances, redistribution and route leaking between tables. See [Routing tables](docs/protocols/routing-tables.md).
- **Kernel programming**: routes, ECMP nexthop groups and MPLS entries in the Linux kernel; kernel routes are kept across a RIB daemon restart.
- **Routing policy**: the RPL language for BGP import, export and redistribution policy, with prefix, community and AS-path lists. See [Routing policy](docs/protocols/routing-policy.md).
- **BFD**: single-hop, multihop, authentication, Echo, Demand mode, Seamless BFD, micro-BFD and unsolicited BFD. See [BFD](docs/protocols/bfd.md).
- **VRRPv3** (IPv4 and IPv6) with interface and BFD tracking; no VRRPv2 and no address owner. See [VRRP](docs/protocols/vrrp.md).
- **Routed multicast**: IGMP, MLD, PIM-SM with static RP or BSR, and PIM-SSM, IPv4 and IPv6; no MSDP, anycast RP, BIDIR or dense mode. See [Multicast](docs/protocols/multicast.md).

#### EVPN and VXLAN

- **EVPN/VXLAN**: MAC/IP, flood and IP prefix routes, symmetric IRB, ARP/ND suppression, anycast gateway, MAC mobility with duplicate-MAC freeze, QinVNI and VLAN-aware bundles. See [EVPN/VXLAN](docs/protocols/evpn-vxlan.md).
- **Multi-homing**: all-active and single-active segments, ESI from LACP, modulo, HRW and preference DF election, aliasing, local bias, ECMP to remote VTEPs.
- **EVPN multicast**: IGMP/MLD proxy with multi-homing sync, and routed multicast between domains (OISM, RFC 9625).

#### Layer 2 and interfaces

- **Interfaces**: addresses, VLAN subinterfaces, loopbacks, MTU, `shutdown`, `description`, uRPF and kernel L3 settings, counters, ARP and ND tables. See [Interfaces](docs/protocols/interfaces.md).
- **Switching**: broadcast domains, switching profiles, SVIs, QinQ, isolated ports, FDB show and clear, IGMP and MLD snooping. See [L2 switching](docs/protocols/l2-switching.md).
- **Port protection**: per-port MAC limit (checked every 200 ms, so it can overshoot) and broadcast and multicast storm control.
- **Spanning tree**: RSTP, MSTP and Rapid-PVST+, with BPDU guard and filter, root and loop guard. See [Spanning tree](docs/protocols/stp.md).
- **Port aggregation**: XOR or LACP, fallback, `min-links`, `max-links`; LACP v2 conversation steering is only verified between NOS routers. See [LACP](docs/protocols/port-aggregation-lacp.md).
- **LLDP and LLDP-MED**: PoE values are advertised as configured, NOS drives no PoE hardware. See [LLDP](docs/protocols/lldp.md).
- **UDLD** (RFC 5171): tested between NOS routers only, no vendor interoperability is claimed. See [UDLD](docs/protocols/udld.md).

#### Filtering, services and monitoring

- **Access lists**: L2, L3 and L4 matches compiled to kernel `tc` filters, with counters, logging and policy-based routing. See [Access lists](docs/protocols/acl.md).
- **IPv6 router advertisements**. See [Router advertisements](docs/protocols/radv.md).
- **DHCP relay** for DHCPv4 and DHCPv6, across VRFs (relay only: no DHCP server or client on interfaces). See [DHCP relay](docs/protocols/dhcp-relay.md).
- **Port mirroring**: SPAN and ERSPAN type II and III. See [Port mirroring](docs/protocols/mirror.md).
- **sFlow v5**: ingress flow samples and interface counters. See [sFlow](docs/protocols/sflow.md).
- **ping, traceroute, mtr**: VRF-aware, from the shell and REST. See [ping](docs/protocols/ping.md).
- **System**: hostname, timezone, NTP and NTS client, DNS resolver, syslog export over UDP, TCP and TLS. See [System](docs/protocols/system.md).
- **Zero-touch provisioning** from DHCP on a factory-default router; DHCP is not authenticated, so use a trusted segment. See [Zero-touch provisioning](docs/protocols/system.md#zero-touch-provisioning).

#### Management

- **Shell**: the `nos` shell with `?` help, `| json`, `| jq` and `| display set`. See [CLI](docs/cli.md).
- **Configuration**: named transactions, `commit confirmed`, history, diff and rollback, `save`. See [Concepts](docs/concepts.md).
- **REST API** over mutual TLS with OpenAPI and Swagger UI, and **RESTCONF** with a YANG model. See [REST API](docs/api.md) and [RESTCONF](docs/restconf.md).
- **Login**: local users with three roles (`operator` and `read-only` differ only in that `read-only` may not ping or traceroute), lockout, RADIUS and TACACS+ with accounting. See [AAA](docs/protocols/aaa.md).
- **SSH** into the shell, password only, per routing table. See [SSH access](docs/ssh-access.md).
- **Logs**: one collector for every daemon, `show log` with filters.
- **Password recovery**: `--reset-admin`, as root. See [Password recovery](docs/backup-restore.md#password-recovery).

#### Platform

- **Images**, built by [nos-os](https://github.com/nos-n2o/nos-os) (musl, no shell) for x86_64: a container archive, and a UEFI disk image with a verified read-only root and virtio drivers only (virtual machines; no installer). See [Install](docs/install.md).
- **Supervision**: `nos-watchdogd` starts each daemon, restarts it when it crashes or hangs.

### Known issues

- A commit that adds a `redistribute` rule together with the BGP instance's `redistribute-policy` can install a route the policy rejects for a moment before withdrawing it; whether a peer receives it is not known. Commit the policy first, then the rule ([#2025](https://github.com/nos-n2o/nos/issues/2025)).
- `mac-limit` can be exceeded: a port may learn more entries than the limit, because it is checked every 200 ms ([#2019](https://github.com/nos-n2o/nos/issues/2019)).

### Security

- Post-quantum mutual TLS on every IPC connection, with hot-rotated certificates and revocation. The REST listener and the opt-in `allow-tls12` syslog setting are the classical exceptions.
- Daemons run under separate uids with file capabilities instead of root (`nos-sshd` is the exception), `NO_NEW_PRIVS`, a seccomp deny-list and memory-deny-write-execute.
- Protocol keys and server secrets are referenced by label and masked in every display and log; they are not encrypted at rest.
- RADIUS replies must carry a Message-Authenticator (BlastRADIUS, CVE-2024-3596); `require-message-authenticator false` opts a server out.
- The container is not a security boundary against its own root user: read the [security warning](docs/protocols/system.md#security-warning).
- First boot creates `admin`/`admin`: change it.
- No advisory yet. Report vulnerabilities as described in [`SECURITY.md`](SECURITY.md).

### Upgrade notes

- First release: there is nothing to upgrade from. Do not mix it with routers built from `master` before 0.1.0.
- The saved configuration has no schema version and no migration yet. See [`docs/upgrade.md`](docs/upgrade.md).
- A syslog collector without TLS 1.3 and `X25519MLKEM768` needs `allow-tls12`: see [System](docs/protocols/system.md#sending-logs-to-a-syslog-collector).
