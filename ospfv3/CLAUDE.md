# nos-ospfv3 — OSPFv3 (RFC 5340) daemon

One `nos-ospfv3d --instance <name>` process per `Ospfv3Instance`, spawned by `nos-watchdogd` (same pattern as `nos-ospfd`; `docs/architecture/supervision.md`). It mirrors `ospf/` over real IPv6 raw protocol-89 sockets; read `ospf/CLAUDE.md` first for everything not called out here.

Behaviour and config: `docs/protocols/ospfv3.md`; how it is built (LSA types, wire mechanics, log lines, `ponytail:` ceilings): `docs/internals/ospfv3.md`; e2e phases: `docs/e2e-phases.md`. This file keeps only the rules to respect when editing.

## Layout

`socket`, `packet`, `lsa`/`lsdb`, `exchange` (pure), `link` (driver task + `LinkManager`), `reconcile`, `server`, `rib_push_client`, `link_client` (`#[path]` from `ospf/`, prefix `crate::DAEMON`). DR/BDR election, the neighbor FSM, the LSDB and the whole DBD/LSR/LSU/LSAck exchange come from `nos-ospf-common` (`exchange` keeps only v3's closures and three stores). The in-memory wire test seam (`link::LinkSocket`/`with_opener`) is `nos-ospfd`'s.

## Rules

- **Stores**: one `Lsdb` per area plus one per link (`link_local_lsdbs`, Link-LSAs only, RFC 5340 §4.5.1) and one AS-scope `as_lsdb` for the router. `exchange::on_lsu_received` routes by the LSA's S2/S1 bits; a link's DBD summary, LSR answer and flood read its area store plus its own link store, so a Link-LSA never leaves the link it belongs to. SPF and `show ospfv3 database` merge the link stores back in.
- **Withdrawal** (#157): `originate_all` records the keys a tick originated, then `link::withdraw_undesired` prematurely ages every other live LSA of ours of an `OWNED_TYPES` type (never a Grace-LSA). A removed link's store is not swept.
- **Unknown LSA types**: `LsaBody::Opaque(raw)`, re-encoded verbatim; scope by effective S2/S1/U, S2/S1 `11` discarded unacked.
- **Prefix options**: NU prefixes skipped by SPF/`intra_area_routes`; loopback `/128` has LA; P only on NSSA-LSAs.
- **Link State IDs** of prefix-keyed LSAs are opaque: `LinkManager::lsid` derives one per `(type, prefix)` from an FNV-1a hash (stable across restarts, #1813; probes `+1` on a clash) and `originate_all` prunes entries no longer originated; an Inter-Area-Router-LSA's ID is the ASBR's router ID.
- **SPF**: skips LSInfinity (`0xFFFFFF`) inter-area, external and ASBR-distance metrics; test-only `--originate-lsinfinity` makes the ABR/ASBR originate them (`ospfv3-lsinfinity`). Next hops from Link-LSAs, never the neighbor table; `run_dijkstra(.., links: None)` is distance-only (next-hop derivation would drop vertices from a non-root viewpoint). The external metric is the LSA's own (v2 adds a constant); own LSAs never route.
- Stub/NSSA (#1154, #1156): `lsa::in_area_scope` on every path; `RouteEntry::rank` orders routes (#614).
- **Area ranges** (#1152): `RouteEntry::discard` (empty `next_hops`) is the pushed discard route.
- **ECMP** (#1135): `RouteEntry::next_hops` is the sorted set (`next_hop` = first).
- `run_dijkstra` checks `back_link` on every edge, `links: None` runs included (#959). Parallel p2p links to one neighbor: the first hop leaves over the cheapest (`p2p_next_hop`, #618).
- **Instance ID** is header byte 14, after the kernel-filled checksum at 12 (stamping 12 corrupts it). The socket (`OspfSocket::signed`) stamps it with `packet::set_instance_id` before signing, and `link::run` drops a mismatch **before** `verify_trailer`, so another instance's packets never count as auth failures.
- **Checksum**: the kernel does it (`IPV6_CHECKSUM` offset 12, `socket::open`), not on an authenticated socket (RFC 7166). Hop limit is 1 but a virtual link's (64).
- **SR** (#1815): `sr.rs`, `link/sr_mgr.rs`; link-local hops carry the ifindex; TI-LFA, flex: `spf::Topology`.
- **SRv6** (#2029): the Locator LSA (`0xA02A`) is `Opaque`, in `OWNED_TYPES`; the ABR re-originates it in `originate_inter_area_lsas` with the prefixes; the RI LSA is also originated for SRv6 (`srv6.rs`).
- **Authentication** (RFC 7166, `packet.rs` `TrailerAuth::sign`/`verify_trailer`): `Ks = key || 0x0001`, `Apad` ends with the 16-byte IPv6 source, the AT-bit is set by `link::link_options` when the link has keys, the trailer lies outside the packet's `Length` (`decode_header` bounds every body by it), compare in constant time. The socket's sequence counter is `boot_count << 32` (§4.1, persisted per link (re)start); replay state `NeighborInfo.last_crypto_seq` (per packet type, `link::run`) clears on `Down`. `Md5` is rejected at commit.
- **Link state** (#276): same as `ospf/CLAUDE.md`'s; gating only in `reconcile::resync` (`link_client::gate`, a down device is left out of `desired_links`), ungated when never connected or `observed = false`. An unresolved VRF/address/bridge keeps the running link's value (`merge_running`, `LinkManager::running_config`) while the config still gives the attach point an IPv6 address. `LinkConfig.interface_id` is the stream's ifindex (`pick_interface_id`: stream, else `if_nametoindex`, else running), so a recreated device restarts the link.
- **BFD** (#288): `nos_daemon::bfd_client` (shared with `nos-ospfd`); sessions run between link-local addresses with `interface = kernel_interface`; `LinkManager::set_bfd` + `Host for LinkManager`, kill through `LinkEntry.bfd_tx`. Keyed by (peer, interface) (#1603).
- **Graceful restart** (RFC 5187): same shape as v2 minus the IP-address TLV (`LSA_TYPE_GRACE`); only SIGTERM announces; nothing is aged on shutdown. Respawn restart mode and the crash marker (#1163): `link/restart.rs`, `main::keep_running_marker`; internals page. The helper is capped and strict (RFC 3623 §3.1/§3.2, see `ospf/CLAUDE.md`); topology LSAs are `lsa::is_topology_type`, delivered by `age_lsdbs` over `LinkEntry.topology_tx`.
- **DBD pagination**: `exchange::mtu_based_max_headers(LinkConfig.mtu)` (IPv6 40 + OSPFv3 16 + DBD 12 header bytes); `Ospfv3Profile.mtu` overrides the interface MTU (`reconcile::resolve_effective_mtu`); `--dbd-max-headers` and `--dbd-fault` are test-only.
- **LSU/LSR/LSAck split** (#807): every send goes through `link::{lsu,lsr,lsack}_packets` (`chunk_by_budget`, budget `mtu - 40 - 16 - 4 - trailer`, oversize LSA alone), one packet (own trailer sequence) per chunk; a new send site must use them.
- **Router-LSA split** (#853): originate side cuts links per area by the smallest-MTU budget (fragment IDs router-id, 0.0.0.1, ...); receive side unions all fragments; test-only `--router-lsa-max-links`.
- **Route push** chunked like v2's (`--push-chunk`, test-only, #727). **Redistribution**: `Ospfv3Request::RedistributeRoutes` is `ribd`'s only (`server::allowed`); `reconcile::resolve_redistribute_policy` is a `ponytail:` copy of v2's.
- **Virtual links** (#1158, #1159): `resolve_virtual_links` makes each a `LinkConfig` with `virtual_link: Some` (area 0, no Link-LSA); SPF: type 4 is a backbone edge (`spf::Context`, §16.3); see internals.
- **Receive hardening** (#394): mismatched hello/dead interval dropped (#650); non-link-local sources are dropped in `link::run`; same cap and `warn_limited!` as v2. Dead timers: the 1s `sweep_dead_neighbors` (all network types) removes idle `Down` entries; `handle_hello` evicts a same-address entry under a new router ID on p2p/p2mp (#957).
- Own LSA flooded back newer (§13.4, #731): same `mark_reflected`/`reoriginate`/`origination_pass` mechanism as `nos-ospfd`.
- **IPv4 AF** (#1162): IPv4 values are `lsa::v4_*_to_shadow` (leading 32 bits of an `Ipv6Net`); convert only at the edges (internals page).
- **Hybrid** (#1180): `hybrid_router_links`.
- `reconcile_tests.rs` (#343) drives `resync`/`run` against `nos-test-support`'s fakes and a real `LinkManager`; attach points use `nostst0`, a device no host has.
- **Flooding** (#1518, #879): flood sinks (per area, per link for Link-LSAs, one AS-wide) feed each link task's `flood_events` via a `FloodFeed`; `flood_dest`/`LinkSocket::send_flood` (`ff02::5`/`ff02::6`), unicast fallback. No periodic resend; retransmit is the 5 s sweep's `due_retransmissions`, acks per Table 19 (delayed on a 1 s tick). Grace-LSAs never flooded on.
- **AllDRouters** (#854): `run_election` joins/leaves `ff02::6` (DR/Backup only, never p2p) via `OspfSocket::set_all_drouters`.
