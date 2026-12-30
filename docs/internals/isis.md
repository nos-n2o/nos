# IS-IS internals

How `nos-isis` (binary `nos-isisd`) is built. The rules to respect when editing it are in [`isis/CLAUDE.md`](../../isis/CLAUDE.md). Operator view: [IS-IS](../protocols/isis.md).

## Modules

- `packet.rs`: the PDU codec. `decode` never panics: every read is bounds-checked, the Length Indicator must match the PDU type, the PDU Length must fit the buffer (Ethernet padding past it is cut off), ID length and maximum areas must be 0 (the defaults, 6 and 3) or 6 and 3. Known TLVs that are malformed reject the PDU; unknown TLVs are kept (`Tlv::Unknown`) so a PDU re-encodes. A list TLV longer than 255 bytes is split on encode, so the TLV grouping of a re-encoded PDU can differ. LSP, CSNP and PSNP use the same codec.
- `fletcher.rs`: the ISO 10589 Annex C checksum. It covers an LSP from the LSP ID (byte 12); the Remaining Lifetime is excluded.
- `adjacency.rs`: the pure per-circuit state machine with an injected clock. LAN: one neighbour per SNPA and level, `Up` only when TLV 6 lists our SNPA, level-1 area check, DIS election recomputed on every change. Point-to-point: ISO 10589 section 8.2.4.2 level selection plus `three_way_transition`, a copy of the RFC 5303 section 3.2 table.
- `circuit.rs`: one tokio task per circuit. It owns the `L2Socket`, the hello timers and the expiry deadline, and follows `nos-interfaced`'s link table (`link_client`): a lost carrier flushes the adjacencies and closes the socket. It reads MTU and addresses from `nos-interfaced` (`interface_client`, every 5 s); it keeps the addresses with their prefix length, which the LSPs advertise.
- `reconcile.rs`: resyncs on `IsisInstances`, `IsisProfiles`, `RoutingTables` and `Interfaces` diffs and every 60 s. `desired_circuits` is pure: the attach points whose `routing_table` is the one that claims the instance and whose `isis_profile` exists. A changed `CircuitSpec` restarts its task.
- `server.rs`: `IsisRequest` queries; `allowed(role, &request)` has no wildcard arm. `RedistributeRoutes` (`FullPart`s staged per connection) goes to the engine.
- `lsdb.rs`: one `Lsdb` per level, with ageing, the SRM flags per entry, `compare` (ISO 10589 7.3.16), `build_purge` (sealed and signed) and `purge_acceptable` (RFC 6232; with authentication on, only TLVs 10, 13 and 137). An entry keeps the PDU bytes as received and forwards them with only the lifetime patched, so a peer's TLV layout and checksum survive.
- `originate.rs`: `build(&OwnInfo, level)` returns the LSPs we want (fragment 0 with the identity TLVs, overflow fragments, one pseudonode LSP per LAN where we are DIS). Pure.
- `engine.rs`: `Engine` holds both LSDBs and the per-circuit flooding state (SSN lists, CSNP timers). `on_pdu` is ISO 10589 7.3.15 (received LSP, CSNP, PSNP) and 7.3.16 (own LSP), `poll_tx` builds what a circuit sends, `regenerate` originates, refreshes and purges, `run_spf` runs both levels. The clock is injected; the unit tests drive it.
- `spf.rs`: the decision process over `nos-spf`. Our own edges come from the adjacencies, not from our LSP; on a LAN they go straight to the neighbors (the pseudonode vertex is only used for other routers). Narrow TLVs 2, 128 and 130 are read from `Tlv::Unknown`. `run_mt` runs MT 0 or MT 2 (TLVs 222, 237, the MT 2 bits of TLV 229). For LFA a second graph view adds the edges into us, marks a root edge unusable when either direction is at the maximum metric or the neighbour does not list it back, and passes the LAN map to `nos_spf::lfa` (`pick_backup`, then `remote_lfa`).
- `instance.rs`: `EngineHandle` (the engine behind one mutex plus a wake channel for the circuit tasks) and the instance task: every 100 ms it ages, regenerates when `OwnInfo` changed (at most every 5 s, the minimum LSP generation interval; ISO 10589 says 30 s) or the refresh is due, and runs the SPF after the 200 ms hold-down.
- `rib_push_client.rs`: one connection to the owning `nos-ribd`: on connect `PushMplsRoutes` (the ILM) then a `Full`, then diffed `Add`/`Remove` (`PushIsisRoutes`) and the whole ILM on every change. The watch is `Option<RibState>`: `None` (graceful restart, or no SPF yet) pushes nothing, so `nos-ribd` keeps the old routes.
- `auth.rs`: RFC 5304/5310 sign and verify over a PDU buffer (`KeySet`). MD5: digest zeroed while hashing. SHA: key Ko of exactly L bytes (zero-padded, or H(K)), digest field filled with Apad (`0x878FE1F3` repeated); LSP checksum and lifetime zero for the hash. TLV 10 is placed first; hellos are signed after padding. A scope whose secret is unknown fails closed.
- `bfd_client.rs`: the IS-IS `Host` of `nos_daemon::bfd_client`: sessions keyed by (neighbour address, device), one per address family; the profile map lives outside `CircuitSpec`, so adding BFD restarts no circuit.
- `restart.rs`: RFC 8706, pure: TLV 211 flag rules, T1 per circuit, T2 per level, T3 from the RA times, the helper hold per adjacency, the marker file `<state-dir>/<instance>.gr` (planned: written at SIGTERM; unplanned: rewritten every 5 s in mode `restarter`).
- `topology.rs` (#2061): the LSDBs as neutral objects (`nos_proto::topology`) for the BGP-LS export of `nos-bgpd`. Pure; runs after an SPF run, only while `SubscribeTopology` has a subscriber (`nos_daemon::topology::TopologyFeed`).
- `sr.rs`: RFC 8667: one `SrDb` per level from the LSDB (first SRGB range, algorithm 0, conflicts: lowest system ID wins), the label stack per next hop, the dynamic Adj-SID labels (from 24000, one per circuit, neighbour and family, never freed), the ILM builder and `IsisSrSummary`.

## Wire constants and their sources

PDU type numbers, the multicast groups and the LLC header are ISO 10589 only. They match FRR (`isisd/isis_constants.h`, `isis_pdu.h`) and the Wireshark `isis` dissector. Each constant carries a comment in `packet.rs` or `nos-l2-socket`.

| Constant | Value |
|---|---|
| NLPID (discriminator) | `0x83` |
| LAN IIH level 1 / 2, P2P IIH | 15, 16, 17 |
| LSP level 1 / 2 | 18, 20 |
| CSNP level 1 / 2, PSNP level 1 / 2 | 24, 25, 26, 27 |
| All L1 / all L2 / all IS | `01:80:C2:00:00:14`, `01:80:C2:00:00:15`, `09:00:2B:00:00:05` |
| LLC | DSAP `0xFE`, SSAP `0xFE`, UI `0x03` |

The kernel filter checks the destination group and the LLC; the discriminator and the 802.3 length (at most 1500, covering the LLC) are checked in `packet::unframe` and `decode`. A Linux bridge only keeps `01:80:C2:00:00:00` to `0F` link-local, so the IS-IS groups cross it.

## Hellos

- LAN: one IIH per level to its group; the DIS sends every interval / 3. The holding time is the multiplier times the interval in use.
- Point-to-point: one IIH to all-IS per interval, carrying TLV 240 (our state, our extended circuit ID, the neighbour system ID and its circuit ID once known).
- Padding: TLV 8 fills the PDU to `mtu - 3` (the LLC). A PDU over that is dropped and counted (`oversize_dropped`). `pad_iih` cannot add a single byte, so a PDU one byte short stays one byte short.
- Every hello carries TLV 129 (IPv4 and IPv6 NLPIDs), the area addresses, the dynamic hostname if set, the IPv4 interface addresses and the IPv6 link-local address.

## Flooding

- Per circuit and level, each LSP has an SRM flag (send it) and each circuit an SSN list (acknowledge or request it).
- Point-to-point: an LSP is sent when SRM is set and again every 5 s until a PSNP names the same sequence; one CSNP goes out when the adjacency comes up; every received LSP is acknowledged with a PSNP at once.
- Broadcast: SRM clears after one send; the DIS sends a CSNP every 10 s; other routers answer a CSNP with a PSNP request (sequence 0 for an LSP they lack) after 2 s.
- A circuit whose adjacency comes up gets SRM on the whole database.
- A purge for an LSP we do not hold is acknowledged and not stored.
- A CSNP range is contiguous (start = previous end + 1), the first starts at `0000.0000.0000.00-00`, the last ends at `ffff.ffff.ffff.ff-ff`.
- The remaining lifetime is clamped to 1200 s on receipt. The values 1200 (MaxAge), 60 (ZeroAgeLifetime) and 900 (refresh) are the ones FRR uses; ISO 10589 clause 7.3 itself was not read (the standard is not free). The interop with FRR in `nos-e2e` is the evidence.
- Limits: 100000 LSPs per level (a new LSP beyond that is dropped and logged), 256 fragments per system, a PDU never larger than the circuit MTU less the LLC header.

## Own LSPs

- A copy of our LSP with a higher sequence number (or one we have no entry for) raises a floor; the next regeneration originates at floor + 1.
- A copy we do not originate (a fragment we dropped, a pseudonode where we are no longer DIS) is purged: lifetime 0, body replaced by the Purge Originator TLV, same sequence.
- Sequence 0xFFFFFFFF stops origination for that LSP (logged).

## RIB side

`nos-ribd` keeps one candidate set per owner (`IgpOwner`: OSPFv2, OSPFv3 or IS-IS, plus the instance name). `RouteSource::Isis` has distance 115 (`RouteClass::Isis`, `routing-table distance isis`). A `Full` replaces only its owner's routes; an owner leaves with its config, never on a closed connection. Routes carry kernel protocol 200 like every NOS route. `redistribute ... to isis` feeds `nos-isisd` through the same `ospf_client` task as OSPF (`Peer` `ISIS`). The BFD client of the IGP daemons lives in `nos-daemon` (`bfd_client`). The IS-IS ILM is its own owner in `Rib::ilm_routes` (first wins across IGPs). A backup with `backup_next_hop_labels` is installed with an MPLS push at the backup metric (`installed labelled route ... backup=true`). The `rlfa<table-id>` device is built when the IS-IS instance has `remote-lfa` and no segment routing.

## Authentication, restart, topologies, SR, LFA

- Every PDU is verified before any other processing: IIHs in `circuit::handle_frame` (counter per circuit), LSPs and SNPs in `Engine::on_pdu` (counter per level). Received LSPs keep their bytes, so their TLV 10 stays valid when flooded. A key change re-originates our LSPs with a new sequence. RFC 5304 section 2.1: an own LSP that fails authentication with a higher sequence still raises ours (`ponytail:` no cap, counted in `EngineStats.auth_seq_raises`).
- RFC 6213: TLV 148 per address family (MT 2 for IPv6 on an MT circuit). The gate opens at the next hello after the BFD session is Up. BFD Down is ignored for a neighbour in restart mode.
- RFC 8706 restarter: no own LSP and no route push until every Up circuit of a level sent a CSNP and every LSP it listed arrived, or T2 expired; T3 expiry floods own LSPs with the overload bit. `ponytail:` on a LAN one restarting neighbour is helped per level per hello; T1 has no retry cap (T2 ends it); a received PA is ignored.
- RFC 5120: a circuit is in MT 2 when the instance runs `multi-topology ipv6` and its profile does not disable it (`CircuitSpec.mt_ipv6`; a change restarts the circuit). The engine merges both levels of both topologies into one route set; the attached bit and the other-area check come from MT 0; the MT 2 attached bit copies the MT 0 result.
- RFC 8667: TLV 242 has S and D clear (sections 3.1 and 3.2); a received TLV 242 with D set is not used as an SRGB. A leaked prefix carries its SID with R and P set, E clear. `ponytail:` a LAN-Adj-SID list fits while one TLV 22 entry's sub-TLVs stay within 244 bytes (about 9 neighbours with both families); the Adj-SID range is not checked against the SRGB.
- Flexible algorithms (#2060): `packet::RouterCap::{fad, fads}` and `link_attrs`/`encode_link_attrs` are the codecs (one-octet lengths, unlike OSPF's), the rules are `nos_spf::flex`. `engine::run_flex` elects the definition per level after the algorithm-0 SPF (our own configured one counts before our LSP carries it), `spf::run_flex` runs one SPF per level, topology and algorithm over `spf::build(.., flex)`, and the routes go to `sr::ilm` only. `parse_nodes` reads a level once per `Engine::run_spf`, for all its runs. A link at 2^24-1 is unusable in algorithm 0 and at the IGP metric type only. `Engine.algorithms` (the algorithms we announce) is an input of our LSP: `run_spf` returns true when it changes. `SrDb` is keyed by algorithm, and `SrDb::resolve` looks for conflicts across all of them. The attributes and the risk groups of a link are in `InstanceCfg.links`, not in `CircuitSpec`: a change must not restart the circuit. The ASLA is the first sub-TLV of a TLV 22/222 entry, because `push_sub` leaves out the Adj-SIDs that do not fit.
- TI-LFA (#2060): `spf::run_with` hands the LFA view of one level and topology to `nos_spf::ti_lfa::Planner`; `spf::TiSids` finds the Node-SIDs (lowest host prefix, N set, P and E clear) and Adj-SIDs (B clear) of the route's family. It is tried before LFA in `backup_of`. A prefix with several reachable advertisers in the level is skipped. One `ti_lfa::Budget` serves both levels and topologies of a run, because the run holds the engine lock that every PDU needs (`cost_of_a_large_level`, ignored: 1000 routers 37 ms, at most about 0.3 s); `log_ti_lfa_limit` logs a change only.
- LFA: plain LFA for IPv4 and IPv6 routes with one next hop; remote LFA for IPv4 over P2P only when no plain LFA exists. IP-in-IP: `backup_tunnel` is the lowest /32 of the first PQ node that has one. SR: `backup_next_hop` is the first hop toward the PQ node and `backup_next_hop_labels` the PQ node's label in that hop's SRGB; no fallback to the next PQ node. Only the primary edge is excluded, so a parallel link to the same neighbour can be a backup.

## SRv6 locator (#1862)

- `OwnInfo.locators` (from the routing table that claims the instance) become TLV 27 (`Tlv::Srv6Locator`, through `pack`, fixed metric 10, the MTID of IPv6 under multi-topology) with an End SID sub-TLV, at the highest level the instance runs; an algorithm 0 locator also gets an IPv6 reachability entry. A malformed TLV 27 stays `Unknown`.
- `RouterCap::add_srv6` adds the Capabilities sub-TLV (25), also without SR-MPLS; the TLV then carries algorithm 0 and, without an IPv4 /32, the IPv6 TE Router ID.
- `originate::end_x_neighbor` ties a configured `end-x` to an `Up` adjacency; sub-TLV 43 (point-to-point) or 44 (LAN) goes in TLV 22 or 222. No match: `isis-end-x-no-adjacency`, once.
- `spf.rs` routes algorithm 0 locators like prefixes and `run_flex` returns `SpfResult.locators`, the routes of the algorithm locators (no backup). `sr::SrDb` keeps the capability, locators and SIDs for `show`. TLV 27 is not leaked between levels.
