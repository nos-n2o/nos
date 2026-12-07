# IS-IS internals

How `nos-isis` (binary `nos-isisd`) is built. The rules to respect when editing it are in [`isis/CLAUDE.md`](../../isis/CLAUDE.md). Operator view: [IS-IS](../protocols/isis.md).

## Modules

- `packet.rs`: the PDU codec. `decode` never panics: every read is bounds-checked, the Length Indicator must match the PDU type, the PDU Length must fit the buffer (Ethernet padding past it is cut off), ID length and maximum areas must be 0 (the defaults, 6 and 3) or 6 and 3. Known TLVs that are malformed reject the PDU; unknown TLVs are kept (`Tlv::Unknown`) so a PDU re-encodes. A list TLV longer than 255 bytes is split on encode, so the TLV grouping of a re-encoded PDU can differ. LSP, CSNP and PSNP are encoded and decoded already (one codec, used by #1966).
- `fletcher.rs`: the ISO 10589 Annex C checksum. It covers an LSP from the LSP ID (byte 12); the Remaining Lifetime is excluded.
- `adjacency.rs`: the pure per-circuit state machine with an injected clock. LAN: one neighbour per SNPA and level, `Up` only when TLV 6 lists our SNPA, level-1 area check, DIS election recomputed on every change. Point-to-point: ISO 10589 section 8.2.4.2 level selection plus `three_way_transition`, a copy of the RFC 5303 section 3.2 table.
- `circuit.rs`: one tokio task per circuit. It owns the `L2Socket`, the hello timers and the expiry deadline, and follows `nos-interfaced`'s link table (`link_client`): a lost carrier flushes the adjacencies and closes the socket. It reads MTU and addresses from `nos-interfaced` (`interface_client`, every 15 s and on `Applied`).
- `reconcile.rs`: resyncs on `IsisInstances`, `IsisProfiles`, `RoutingTables` and `Interfaces` diffs and every 60 s. `desired_circuits` is pure: the attach points whose `routing_table` is the one that claims the instance and whose `isis_profile` exists. A changed `CircuitSpec` restarts its task.
- `server.rs`: `IsisRequest` queries; `allowed(role, &request)` has no wildcard arm.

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

## RIB and proto types declared ahead

`IsisRoute`, `IsisRouteUpdate`, `RibRequest::PushIsisRoutes`, `RouteSourceKind::Isis`, `RedistributeTarget::Isis` and `IsisRequest::RedistributeRoutes` are declared so #1966 to #1968 need no `proto/` change. `nos-ribd` accepts `PushIsisRoutes` from `isisd` only (instance = identity name) and drops the routes until #1966. `nos-spf` (`spf/`) is the generic Dijkstra for #1966; `nos-isis` links it and calls it from #1966 on.
