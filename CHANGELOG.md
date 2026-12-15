# Changelog

All user-visible changes to NOS are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

- No release has been tagged. Everything is under `Unreleased` (version `0.1.0`).
- Add one line for each user-visible PR, at the end of its category. Do not list internal refactors.
- When a release is cut, rename `Unreleased` to the version and date.
- Upgrade procedure and compatibility: [`docs/upgrade.md`](docs/upgrade.md).

## Unreleased

### Added

- **musl shared build**: `make musl` builds NOS for musl from unpatched sources, with the common libraries in one shared object; `nos-nscd` makes NOS users resolvable there. `nos-watchdogd` creates a persistent `machine-id` in its state directory.
- **sFlow v5 agent**: the `sflow` section (`collector`, `agent-address`, `sampling-rate`, `polling-interval`, `interface`) makes the new `nos-sflowd` send flow samples (ingress, through a chain-0 tc `sample` filter of `nos-acld`) and interface counter samples to up to four collectors, each optionally inside a VRF; `show sflow` and `GET /v1/sflow`. See `docs/protocols/sflow.md`.
- **System timezone**: `set timezone <zone>` (default `UTC`) makes `show logs` and `show history` print local times with the real offset; REST, stored data and forwarded logs stay UTC.
- **IS-IS extensions**: RFC 5304/5310 authentication (`area-authentication`, `domain-authentication`, profile `hello-authentication`), RFC 6213 BFD (`bfd-profile`), RFC 8706 graceful restart (`graceful-restart mode helper|restarter|off`), RFC 5120 IPv6 multi-topology (`multi-topology ipv6`), RFC 8667 segment routing (`segment-routing`), RFC 5286 LFA and RFC 7490 remote LFA by IP-in-IP or SR tunnel (`lfa`, `remote-lfa`); REST `GET /v1/isis/status` and `/v1/isis/segment-routing`. See [IS-IS](docs/protocols/isis.md).
- **ping, traceroute, mtr**: `ping`, `traceroute` and `mtr` in operational mode and `POST /v1/ping|traceroute|mtr` (Server-Sent Events), VRF-aware, run by the new `nos-probed`; limits in the `probe-policy` section. See [ping](docs/protocols/ping.md).
- **DHCP relay**: `dhcp-relay-profile` with `dhcp-relay` on an interface, subinterface or broadcast domain relays DHCPv4 (option 82, link selection, server-id override) and DHCPv6 to servers in any VRF, run by the new `nos-relayd`; `show dhcp-relay` and `GET /v1/dhcp-relay` count relayed packets and drops. See [DHCP relay](docs/protocols/dhcp-relay.md).
- **BGP**: RFC 8277 labeled unicast (`address-family ipv4-labeled-unicast|ipv6-labeled-unicast`): received labels installed as MPLS push, local routes sent with implicit null, re-advertised routes get a label from `nos-ribd` with an MPLS swap, `show bgp ipv4|ipv6 labeled-unicast`. See [BGP](docs/protocols/bgp.md#labeled-unicast-rfc-8277).
- **BGP**: dynamic neighbours (`listen-range`, `listen-limit`, `listen-idle`, MD5/TCP-AO keys on the whole prefix) and unnumbered peers (`interface-peer`, the link-local neighbour learned from `nos-radvd`, IPv4 over it with RFC 8950). See [BGP](docs/protocols/bgp.md#dynamic-neighbours-listen-range).
- **BGP**: peer-group `allowas-in`, `as-override`, `remove-private-as [all] [replace-as]`, `default-originate-ipv4|ipv6 [policy]` and `remote-as internal|external`. See [BGP](docs/protocols/bgp.md#as-path-knobs-and-default-originate).
- **Layer 2 protection**: per-port MAC limit (`mac-limit`, actions `log`, `drop`, `shutdown`), broadcast and multicast storm control (`storm-broadcast`, `storm-multicast`, `storm-action drop|shutdown`, `show storm-control`), and SPAN/ERSPAN type II and III port mirroring in a VRF underlay (`mirror-session`, ACL `mirror`, `show mirror-session`). See [Port mirroring](docs/protocols/mirror.md) and [L2 switching](docs/protocols/l2-switching.md).
- **IS-IS**: `nos-isisd` originates and floods LSPs (CSNP/PSNP, DIS pseudonode, purges), runs the SPF per level (ECMP, overload, attached bit, route leaking, narrow metrics read) and installs the routes with distance 115; `redistribute ... to isis`, `isis instance <name> leak-level-2-into-level-1`, `routing-table <name> distance isis`, REST `GET /v1/isis/database` and `/v1/isis/routes`. See [IS-IS](docs/protocols/isis.md).

- **EVPN OISM** (RFC 9625): routed multicast between the EVPN domains of an IP-VRF on every PE, over a Supplementary Broadcast Domain (`oism-sbd`, `multicast-routing oism`), with the OISM/SBD/IPMG/PEG Multicast Flags, SBD-SMET routes and S-PMSI A-D (type 10) routes, and the IPMG interworking with non-OISM routers (second VNI per domain, layer-2 relay on the IPMG-DF). See [EVPN/VXLAN](docs/protocols/evpn-vxlan.md#route-multicast-between-domains-oism).
- **EVPN**: `mac-mobility move-limit`, `move-window` and `auto-release` per BGP instance, and `clear bgp <instance> mac-mobility` (REST `POST /v1/bgp/{instance}/clear-mac-mobility`) to release a frozen duplicate MAC.

- **BGP-4**: sessions with MD5 and TCP-AO authentication, GTSM, route reflection, route-server mode, four-octet ASNs, route flap damping, graceful restart, flowspec (including VPN flowspec) enforced through ACLs, RPKI, BMP, L3VPN and MPLS/segment routing. See [BGP](docs/protocols/bgp.md).
- **IS-IS** (foundation): `isis instance` and `isis profile` config, `nos-isisd` forms level-1 and level-2 adjacencies on LAN and point-to-point links (RFC 5303 three-way), `show isis neighbor|interface`, `GET /v1/isis/*`. LSDB, SPF and routes follow. See [IS-IS](docs/protocols/isis.md).
- **OSPFv2 and OSPFv3**: adjacencies on point-to-point and broadcast links, areas, ABR and ASBR, SPF with loop-free alternates, authentication (RFC 2328 appendix D, RFC 5709, RFC 7166), graceful restart. See [OSPF](docs/protocols/ospf.md) and [OSPFv3](docs/protocols/ospfv3.md).
- **Routing policy**: the RPL language for BGP import and export policy, prefix lists, community and AS-path lists. See [Routing policy](docs/protocols/routing-policy.md).
- **Routing tables and RIB**: one VRF per routing table, static routes, redistribution, best-path selection programmed into the Linux kernel. See [Routing tables](docs/protocols/routing-tables.md).
- **EVPN and VXLAN**: Type 1 to 5 routes, multi-homing with designated-forwarder election, MAC mobility, aliasing. See [EVPN/VXLAN](docs/protocols/evpn-vxlan.md).
- **Layer 2**: broadcast domains, switching profiles, SVIs, port aggregation with LACP, LLDP, spanning tree (RSTP, MSTP, Rapid-PVST+), IGMP and MLD snooping. See [L2 switching](docs/protocols/l2-switching.md).
- **Other protocols**: BFD, IPv6 router advertisements, access lists compiled to kernel `tc` filters. See [BFD](docs/protocols/bfd.md), [Router Advertisements](docs/protocols/radv.md), [Access lists](docs/protocols/acl.md).
- **Management**: the `nos` shell, a REST API with an OpenAPI document and Swagger UI, RESTCONF and a YANG model, ssh login through PAM, log collection with syslog export, named transactions with `commit confirmed`, history and rollback. See [Concepts](docs/concepts.md).
- **Authentication**: local users with three roles, login lockout, RADIUS and TACACS+ login with accounting. See [Users, roles and AAA](docs/protocols/aaa.md).
- **Security**: post-quantum mutual TLS on every IPC connection and on the REST API (hybrid ML-KEM key exchange, ML-DSA-65 certificates).

- **Password recovery**: `nos-watchdogd --reset-admin` (router running) and `nos-configd --reset-admin` (router stopped) set the `admin` password as root. See [Password recovery](docs/backup-restore.md#password-recovery).
- **Zero-touch provisioning**: a router with no user in its config asks DHCP (options 67, 224, 225) for a config file over `http://` (SHA-256 hash) or `https://` (key pin) and applies it; `show ztp`, `set ztp disable`. DHCP is not authenticated: use it on a trusted segment only. See [Zero-touch provisioning](docs/protocols/system.md#zero-touch-provisioning) (#1841).
- **OSPF graceful restart on a LAN**: a restarted DR takes the DR role back and a helper keeps it as DR (RFC 3623 §2.2, §3) (#1795).
- **OSPF DR/BDR change**: an adjacency the new DR/BDR pair no longer needs drops back to 2-Way (RFC 2328 §10.3) (#1803).
- **OSPFv3 restart**: Link State IDs of Inter-Area-Prefix, AS-External and NSSA LSAs are derived from the prefix and survive a restart (RFC 5187 §3.1) (#1813).
- **OSPF Waiting**: BackupSeen needs two-way and the BDR test (RFC 2328 §9.2) (#1802).
- Faster boot convergence: `nos-interfaced` enslaves to a VRF as soon as it appears, and the safety-net ticks of `nos-bgpd`, `nos-lacpd`, `nos-lldpd` and `nos-bfdd` are 60 s instead of 10 s (#1768).
- **BGP and EVPN conformance**: attribute-length errors, zero-length communities and AS4 attributes on 4-octet sessions are handled per RFC 7606 and RFC 6793; ROUTE-REFRESH for an unnegotiated family is ignored; best-path selection uses ORIGINATOR_ID and CLUSTER_LIST (RFC 4456); EVPN Types 7/8 carry only the ES-Import and EVI route targets; Type-4 and per-ES Ethernet A-D routes use a type 1 RD. See [BGP](docs/protocols/bgp.md), [EVPN/VXLAN](docs/protocols/evpn-vxlan.md).
- Faster boot convergence: `nos-interfaced` enslaves to a VRF as soon as it appears, `nos-ribd`, `nos-ospfd` and `nos-ospfv3d` see a new address or bridge at once (new link event), OSPF routes reach redistribution at once, and the safety-net ticks of `nos-bgpd`, `nos-ribd`, `nos-ospfd`, `nos-ospfv3d`, `nos-fdbd`, `nos-acld`, `nos-lacpd`, `nos-lldpd` and `nos-bfdd` are 60 s instead of 10 s (#1768).
- **EVPN DF election**: `df-algorithm preference` and `lowest-preference` (RFC 9785 algorithms 2 and 3) with `df-preference 0-65535` (default 32767); interoperates with FRR, which is preference-only (#1946).
- `shutdown` and `description` on interfaces, subinterfaces and port aggregates (description also on broadcast domains and routing tables; kernel alias on physical links, bonds, bridges, loopback) (#1734).
- `show arp`, `show ipv6 neighbors` and `clear arp` / `clear ipv6 neighbors`, with REST `GET /v1/arp`, `GET /v1/ipv6/neighbors` (#1737).
- `show fdb` and `clear fdb` for plain broadcast domains: the bridge MAC table with kind, port, VLAN and age (#1738).
- QinQ: a switching-profile member tag `dot1ad <S-VID>` (802.1ad sub-link `<port>.ad<N>`), and `isolated` on a member (private-VLAN style isolated ports); proven with frames on the wire (isolated hosts do not ping, S100/C200 double tag seen with tcpdump) (#1851, #1855).
- UDLD (`nos-udldd`, RFC 5171): `udld off|log|shutdown`, `udld-recovery`, `show udld`, `clear udld` (alias `clear lldp unidirectional`). No interoperability with Cisco or other vendors is claimed: the Echo TLV layout and several constants are not in the RFC, and the proof is NOS to NOS plus unit vectors (#1859).
- **NTP and NTS**: `nos-ntpd` sets the clock from NTP servers, with NTS (RFC 8915); `ntp server ...`, `show ntp`. See [Time](docs/protocols/system.md#time-ntp-and-nts).
- **DNS resolver**: `dns server ... [routing-table]` and `dns search` give `nos-dns` its servers; syslog, RADIUS, TACACS+, BMP and NTP servers and `ping` take a host name as well as an IP, resolved in the VRF of the server. See [DNS resolver](docs/protocols/system.md).
- EVPN ECMP: `maximum-paths` on an IP-VRF's `bgp-instance` installs a Type 5 or symmetric IRB host route over up to N routers as one nexthop group (#1745).
- **BGP**: unequal-cost multipath (`maximum-paths <n>` plus `maximum-paths weighted`): next hops weighted by the link-bandwidth extended community, set by policy `this.bgp.link_bandwidth`; `show route` and `GET /v1/routes` print the weights. See [BGP](docs/protocols/bgp.md#unequal-cost-multipath-link-bandwidth).
- **Route leaking**: `import routing-table <from> [policy] [distance] [tag]` installs another table's best routes, forwarded through its VRF (not transitive, so two tables may import each other); `show route` lists them as `leak`. See [Routing tables](docs/protocols/routing-tables.md#leak-routes-between-routing-tables).
- **Policy-based routing**: an ACL permit rule with `next-hop <address>` or `routing-table <table>` steers what it matches (`acl in` only, fallback to normal routing when the next hop is unreachable). See [ACL](docs/protocols/acl.md#policy-based-routing).
- **VRRP**: VRRPv3 (RFC 9568) for IPv4 and IPv6 in `nos-vrrpd`: `vrrp-group <vrid>` on an interface, subinterface or broadcast domain SVI with `virtual-address`, `priority`, `preempt`, `preempt-delay`, `advertisement-interval`, `accept-mode`, `track interface|bfd` and `shutdown`; `show vrrp` (REST `GET /v1/vrrp`). See [VRRP](docs/protocols/vrrp.md).
- **EVPN**: `anycast-gateway-mac` (system-wide or per broadcast domain): every PE's SVI answers with the same gateway MAC, a remote Default Gateway route for it is not installed, and Default Gateway routes are exempt from MAC mobility. See [EVPN/VXLAN](docs/protocols/evpn-vxlan.md#share-one-gateway-mac-anycast-gateway).
- **Routed multicast**: `nos-mrouted` routes IPv4 and IPv6 multicast per routing table (`multicast-routing enabled`, `multicast igmp|mld|pim` on a subinterface or broadcast domain): IGMPv1/2/3 and MLDv1/2 router side, PIM-SSM, PIM-SM with static RP, Register and SPT switchover, BSR (RFC 5059); `show ip|ipv6 mroute|igmp|mld|pim ...` and `GET /v1/mroute`, `/v1/multicast/*`, `/v1/pim/*`. See [multicast](docs/protocols/multicast.md).
- Flowspec `redirect` to a Route Target steers traffic into the VRF that imports it (`vpn route-target import`, also `[ipv6]:nn`); ACL next-hop/table targets are limited to 191 (was 255) and 64 VRFs may import route targets (#1984)
- **BGP long-lived graceful restart** (RFC 9494): `graceful-restart long-lived-stale-time` keeps a restarting peer's routes as least-preferred `LLGR_STALE` routes after its restart time, `NO_LLGR` support, and `llgr-partial-deployment` (RFC 9494 section 4.6); `show bgp summary` status `LlgrStale`. See [BGP](docs/protocols/bgp.md#long-lived-graceful-restart-rfc-9494).
- **OSPF TI-LFA and flexible algorithms**: `ospf instance <name> ti-lfa link|node` (needs segment routing) installs a label-stack backup along the post-convergence path, replacing the loop-free alternate and remote LFA of a route that has one; `show route` prints `backup <address> labels [...]`. `segment-routing flex-algorithm <128-255>` (RFC 9350) takes part in a flexible algorithm, `advertise-definition` originates its definition (metric `igp`, `delay` or `te`, admin-group rules), `prefix-sid ... flex-sid <algorithm>` and the profile's `admin-groups`, `te-metric` and `delay` (RFC 8920 ASLA) complete it; the algorithm's labels are MPLS ILM entries. `show ospf segment-routing` lists algorithms, definitions and flexible SIDs. IPv4, point-to-point links.
- **OSPFv3 segment routing and flexible algorithms (RFC 8666, RFC 9350)**: `segment-routing` on an `ospfv3-instance` (SRGB, `/128` Prefix-SIDs, `flex-algorithm`, `flex-sid`; needs `extended-lsa`) makes `nos-ospfv3d` originate a Router Information LSA, Prefix-SIDs (ABRs and ASBRs copy them into E-Inter-Area-Prefix and E-AS-External LSAs), Adj-SIDs and RFC 8920 link attributes (profile `admin-groups`, `te-metric`, `delay`), label SPF routes per next hop and program the ILM through `nos-ribd`. `show ospfv3 segment-routing`, `GET /v1/ospfv3/segment-routing`, `nos-provision --ospfv3-segment-routing`. The OSPFv2 SR codec moved to `nos-ospf-common::sr`, unchanged on the wire.

### Changed

- **Packaging**: `packaging/manifest.json` says what an image must provide. The production image no longer ships `nos-provision`, a plain `cargo build` no longer builds it or the test stubs, and `/var/lib/nos` is now `0750` (group `nos` only). See `docs/architecture/image-manifest.md`.
- **BFD**: a multihop session no longer needs TTL 254 by default: it accepts any TTL until `max-hops N` (floor `256 - N`, GTSM) or `minimum-ttl` (wins) is set; a saved explicit `minimum-ttl 254` keeps 254 (#1857).
- **OSPFv3**: the Intra-Area-Prefix TLV of the extended LSAs carries a 24-bit metric (RFC 8362), LA prefixes advertise metric 0, the Network-LSA Options are the OR of the Link-LSA Options of the DR and its Full neighbors, and at the 32-bit wrap of the authentication sequence number the persisted boot count is bumped and the low half restarts at 0.

- **BFD**: lowering the transmit interval of a session that is Up applies at once (no flap); a multihop or micro-BFD session no longer advertises Echo; an S-BFD initiator answers a Poll from the reflector with a Final; micro-BFD receives padded PDUs up to 2048 octets.

- **OSPFv3**: SPF takes no transit through a router with the R or V6 bit clear (RFC 5340 4.8.1), an AS-external route follows its global forwarding address when an internal route to it exists, a broadcast domain with only a link-local address runs an IPv6 instance, and a virtual link sends DBD Interface MTU 0.

- **OSPFv2**: the RFC 7474 (AuType 3) authentication header now has Auth Data Len before the Key ID (RFC 7474 Figure 1). This breaks authentication with a NOS router on an older build. Also: Prefix-SID and Adj-SID sub-TLVs use the RFC 8665 octet positions (MT-ID, then Algorithm or Weight), Type-3 LSAs at LSInfinity or equal to our active area range are not routes, and an NSSA ABR ignores another router's Type-7 default with the P-bit clear.

- **OSPF/OSPFv3**: `hello-interval` 0 is refused, and the dead interval must exceed the hello interval counting the defaults (10 and 40): `hello-interval 50` or `dead-interval 5` alone no longer commit. A Hello with our own Router ID is dropped and logged, and a packet of another area is dropped on every packet type. The sender of a newer LSA instance no longer gets the older one retransmitted (RFC 2328 13 (5)(c)).

- **RESTCONF**: PATCH with `application/yang-data+json` merges lists by key and leaf-lists by union instead of replacing them (RFC 8040); `application/merge-patch+json` keeps RFC 7396. The YANG library also lists `ietf-yang-library`, `ietf-restconf` and `ietf-datastores`.

- **LACP**: under `max-links`, the system with the lower System ID decides which links stay active (802.1AX 6.4.14); when the partner is lower, its port order wins.

- **RA**: the default RDNSS/DNSSL lifetime is three times `max-interval` (RFC 8106) and the validator has no upper bound; a Router Lifetime of 0 sends preference 00 (RFC 4191).

- **AAA**: RADIUS Access-Requests carry Service-Type Login and NAS-Port-Type Virtual, NAS-Identifier is the hostname, and a config commit sends an accounting Start then Stop (was a lone Interim-Update). The TACACS+ client ignores a reply with a wrong version or the unencrypted flag.

- **Images**: the container image is built by nos-os (musl, shared objects, no shell) instead of the `Dockerfile`, which is gone. The production container is `nos-os:prod` (built with `nos-build container`, see [Install](docs/install.md)); `docker-compose.yml` runs it with every capability dropped but the manifest's. `make docker-build-release` and `make docker-lint` are gone; `make docker-build` builds nos-os' dev image for the e2e harness. `bench-bgp.sh` numbers change (musl allocator). Heap profiling (`dhat-heap`) images are not built any more.

### Fixed

- **OSPFv3**: a link with only a link-local IPv6 address now forms adjacencies (no prefix is advertised for it); before, the link never started.
- **Spanning tree**: a BPDU carrying the bridge's own Bridge ID and one of its own Port IDs is dropped, so a looped transmit no longer makes a port `Backup`.
- **LACP, STP, LLDP, BFD**: low-severity conformance fixes. LACP reads any LACPDU version of 1 or more as v1; BPDU guard also covers `edge-port auto`; an RST BPDU of version 0 or 1 is accepted; the LLDP TTL is `tx-interval × tx-hold + 1`, a repeated optional TLV keeps the first, LLDP-MED adds the 802.3 MAC/PHY TLV, and a restarted link waits 2 s after its shutdown frame; BFD keeps its source port, a passive session stops on the peer's Down, unsolicited BFD accepts IPv6 link-local peers on the right interface, and two clients with different profiles get the most aggressive timers. The raw sockets of LACP, LLDP, STP and BFD no longer filter by source MAC but drop their own transmitted frames in the kernel (#1840, #1839).
- **OSPF**: a stopped `nos-ospfd` now floods its MaxAge flush a second time, so a neighbour that dropped the first copy (MinLSArrival) no longer keeps the LSAs for up to an hour.
- **BGP EVPN**: EVPN routes on a session that did not negotiate EVPN are ignored; one malformed EVPN NLRI is skipped and logged instead of resetting the session; MAC mobility state now follows the routes (a live MAC is no longer forgotten after an hour, and a new PE with a lower sequence holds a MAC once the old holder withdrew or went down).
- **TACACS+**: authorization and accounting use minor version 0 (RFC 8907 section 5.4.1); an authorization reply with a mandatory attribute NOS does not implement refuses the login (`name*value` is ignored); FOLLOW, RESTART and ERROR answers are a refused login, not an unreachable server, so the local user no longer takes over.
- **RADIUS**: a retransmission is byte-identical to the first request (RFC 2865 section 3), so a server's duplicate cache and one-time-password backends work.
- **LACP**: a member without carrier leaves the active set at once, not after the LACP timeout (up to 90 s at the slow rate); a LACPDU that failed to send is sent again, and a partner with a stale view of us is told again (802.1AX `update_NTT`).
- **Interfaces, RIB, OSPF**: a changed interface address or MTU now wakes `nos-ribd` and `nos-ospfd` at once, after `nos-interfaced` published the new state; since the 60 s re-sync tick (#1953) the wake could be missed and cost up to 60 s (#1963).
- **EVPN**: when the Type-4 routes of a segment differ in DF algorithm or AC-DF capability, every PE runs the default election (modulo, no AC-DF), RFC 8584 section 2.2.1; before, the two choices were made apart.
- **EVPN**: `nos-bgpd` and `nos-fdbd` send a local Ethernet Segment route (Type-4) before the Ethernet A-D routes, so FRR learns the ESR of a modulo segment on every start (#1990, #1991).
- **RADIUS**: a packet whose Message-Authenticator is not exactly 18 bytes (RFC 3579 section 3.2) is dropped; a short one no longer panics `nos-watchdogd`'s login broker (#1970).

### Security

- **RADIUS (BlastRADIUS, CVE-2024-3596)**: the client now requires a Message-Authenticator in every Access reply and sends it first in every request. A server that sends none is ignored: set `aaa radius-server <name> require-message-authenticator false` for it.

- The container security text (#1872) now says what is tested: with `docker run`, `/proc/sys` can stay read-only except `net`. `docker-compose.yml` still uses `systempaths=unconfined`. See the [security warning](docs/protocols/system.md#security-warning).
- REST login sessions are now limited like IPC certificates (1024 per user, 100,000 in total): one user can no longer grow the watchdog's memory by renewing in a loop. The 1025th session is refused with HTTP 503 `certificate limit reached`.
- No advisory yet. Report vulnerabilities as described in [`SECURITY.md`](SECURITY.md).

### Upgrade notes

- There is no schema version in the saved configuration yet (#1756). A config saved by an older build normally loads, because new fields have defaults. A renamed or re-typed field is not migrated. See [`docs/upgrade.md`](docs/upgrade.md).
- IPC and REST TLS accept post-quantum key exchange only. A syslog collector that cannot do TLS 1.3 with `X25519MLKEM768` needs `allow-tls12` on its `logging syslog` entry: see [System](docs/protocols/system.md#sending-logs-to-a-syslog-collector).
- No other cross-version break is recorded yet. A change that needs all routers upgraded together belongs in this list.
