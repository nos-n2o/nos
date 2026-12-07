# nos-isis — IS-IS daemon

From-scratch IS-IS (ISO 10589, RFC 1195, 5301, 5303, 5305, 5308): binary `nos-isisd`, one process per `IsisInstance`, spawned by `nos-watchdogd` from `SubscribeDiff` (`DiffScope::IsisInstances`, `ServiceRef::IsisInstance`, `Role::Isisd`, uid 10016). `CAP_NET_RAW` only: a raw `AF_PACKET` socket per circuit (`L2Socket::open_isis`), never rtnetlink, never a subprocess.

## Scope today (#1965)

Adjacencies only: LAN (DIS election, IS Neighbors check) and point-to-point (RFC 5303 three-way), levels 1 and 2. No LSP origination, flooding, SPF or route install (#1966); no authentication, BFD, graceful restart, multi-topology, segment routing or LFA (#1967, #1968). The LSP/SNP codec, the Fletcher checksum, `IsisRoute` and `nos-spf` are already here so those parts need no `proto/` change.

## Rules that bite

- `packet::decode` is the one place untrusted bytes are parsed: never panic, bound every read. Only ID length 6 and max areas 3 (owner decision); anything else is dropped. The `isis_packet` fuzz target pins it.
- `adjacency.rs` is pure (clock injected): keep sockets and sleeps out of it. `three_way_transition` is the RFC 5303 section 3.2 table as a unit test.
- Never leave an elapsed deadline armed (`circuit::Task::wake_at`): an expired adjacency is removed by `expire`, a socket that cannot open sets `open_after`.
- A circuit follows `link_client` (`SubscribeLinks`): `absent`, `admin-down` and `no-carrier` flush adjacencies and close the socket; a new ifindex reopens it.
- PDU type numbers, multicast groups and the padding rule are ISO 10589 only, not in an RFC: their source is FRR `isisd/isis_constants.h` and the Wireshark `isis` dissector, named in code comments.
- `allowed(role, &request)` in `server.rs` has no wildcard arm. `RedistributeRoutes` is accepted from `nos-ribd` and ignored until #1966.
- IS-IS routes will use kernel protocol 200 (`NOS_RTPROT`); `nos-ribd` ignores `PushIsisRoutes` until #1966.
- `ponytail:` no hello jitter; a loopback gets no circuit (prefix advertisement comes with the LSDB); the DIS sends no pseudonode LSP or CSNP yet (FRR accepts the adjacency without).

Details: [internals](../docs/internals/isis.md), [operator guide](../docs/protocols/isis.md), [e2e phases](../docs/e2e-phases.md) (`isis-frr-*`).
