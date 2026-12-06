# IS-IS internals

How `nos-isis` (binary `nos-isisd`) is built. The rules to respect when editing it are in [`isis/CLAUDE.md`](../../isis/CLAUDE.md). Operator view: [IS-IS](../protocols/isis.md).

## Modules

- `packet.rs`: the PDU codec. `decode` never panics: every read is bounds-checked, the Length Indicator must match the PDU type, the PDU Length must fit the buffer (Ethernet padding past it is cut off), ID length and maximum areas must be 0 (the defaults, 6 and 3) or 6 and 3. Known TLVs that are malformed reject the PDU; unknown TLVs are kept (`Tlv::Unknown`) so a PDU re-encodes. A list TLV longer than 255 bytes is split on encode, so the TLV grouping of a re-encoded PDU can differ. LSP, CSNP and PSNP use the same codec.
- `fletcher.rs`: the ISO 10589 Annex C checksum. It covers an LSP from the LSP ID (byte 12); the Remaining Lifetime is excluded.
- `adjacency.rs`: the pure per-circuit state machine with an injected clock. LAN: one neighbour per SNPA and level, `Up` only when TLV 6 lists our SNPA, level-1 area check, DIS election recomputed on every change. Point-to-point: ISO 10589 section 8.2.4.2 level selection plus `three_way_transition`, a copy of the RFC 5303 section 3.2 table.
- `circuit.rs`: one tokio task per circuit. It owns the `L2Socket`, the hello timers and the expiry deadline, and follows `nos-interfaced`'s link table (`link_client`): a lost carrier flushes the adjacencies and closes the socket. It reads MTU and addresses from `nos-interfaced` (`interface_client`, every 5 s); it keeps the addresses with their prefix length, which the LSPs advertise.
- `reconcile.rs`: resyncs on `IsisInstances`, `IsisProfiles`, `RoutingTables` and `Interfaces` diffs and every 60 s. `desired_circuits` is pure: the attach points whose `routing_table` is the one that claims the instance and whose `isis_profile` exists. A changed `CircuitSpec` restarts its task.
- `server.rs`: `IsisRequest` queries; `allowed(role, &request)` has no wildcard arm. `RedistributeRoutes` (`FullPart`s staged per connection) goes to the engine.
- `lsdb.rs`: one `Lsdb` per level, with ageing, the SRM flags per entry, `compare` (ISO 10589 7.3.16), `build_purge` and `purge_acceptable` (RFC 6232, the hook for #1967). An entry keeps the PDU bytes as received and forwards them with only the lifetime patched, so a peer's TLV layout and checksum survive.
- `originate.rs`: `build(&OwnInfo, level)` returns the LSPs we want (fragment 0 with the identity TLVs, overflow fragments, one pseudonode LSP per LAN where we are DIS). Pure.
- `engine.rs`: `Engine` holds both LSDBs and the per-circuit flooding state (SSN lists, CSNP timers). `on_pdu` is ISO 10589 7.3.15 (received LSP, CSNP, PSNP) and 7.3.16 (own LSP), `poll_tx` builds what a circuit sends, `regenerate` originates, refreshes and purges, `run_spf` runs both levels. The clock is injected; the unit tests drive it.
- `spf.rs`: the decision process over `nos-spf`. Our own edges come from the adjacencies, not from our LSP; on a LAN they go straight to the neighbors (the pseudonode vertex is only used for other routers). Narrow TLVs 2, 128 and 130 are read from `Tlv::Unknown`.
- `instance.rs`: `EngineHandle` (the engine behind one mutex plus a wake channel for the circuit tasks) and the instance task: every 100 ms it ages, regenerates when `OwnInfo` changed (at most every 5 s, the minimum LSP generation interval; ISO 10589 says 30 s) or the refresh is due, and runs the SPF after the 200 ms hold-down.
- `rib_push_client.rs`: one connection to the owning `nos-ribd`, a `Full` on connect, then diffed `Add`/`Remove` (`PushIsisRoutes`).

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

`nos-ribd` keeps one candidate set per owner (`IgpOwner`: OSPFv2, OSPFv3 or IS-IS, plus the instance name). `RouteSource::Isis` has distance 115 (`RouteClass::Isis`, `routing-table distance isis`). A `Full` replaces only its owner's routes; an owner leaves with its config, never on a closed connection. Routes carry kernel protocol 200 like every NOS route. `redistribute ... to isis` feeds `nos-isisd` through the same `ospf_client` task as OSPF (`Peer` `ISIS`). The BFD client of the IGP daemons lives in `nos-daemon` (`bfd_client`); IS-IS uses it from #1967.
