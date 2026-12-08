# nos-isis — IS-IS daemon

From-scratch IS-IS (ISO 10589, RFC 1195, 5301, 5303, 5305, 5308): binary `nos-isisd`, one process per `IsisInstance`, spawned by `nos-watchdogd` from `SubscribeDiff` (`DiffScope::IsisInstances`, `ServiceRef::IsisInstance`, `Role::Isisd`, uid 10016). `CAP_NET_RAW` only: a raw `AF_PACKET` socket per circuit (`L2Socket::open_isis`), never rtnetlink, never a subprocess.

## Scope today

Adjacencies (#1965), LSPs, flooding, SPF, routes, redistribution, leaking (#1966); authentication, BFD, graceful restart, MT 2 (#1967); segment routing, LFA, remote LFA (#1968).

## Rules that bite

- `packet::decode` is the one place untrusted bytes are parsed: never panic, bound every read. Only ID length 6 and max areas 3 (owner decision); anything else is dropped. The `isis_packet` fuzz target pins it.
- `adjacency.rs` is pure (clock injected): keep sockets and sleeps out of it. `three_way_transition` is the RFC 5303 section 3.2 table as a unit test.
- Never leave an elapsed deadline armed (`circuit::Task::wake_at`): an expired adjacency is removed by `expire`, a socket that cannot open sets `open_after`.
- A circuit follows `link_client` (`SubscribeLinks`): `absent`, `admin-down` and `no-carrier` flush adjacencies and close the socket; a new ifindex reopens it.
- PDU type numbers, multicast groups and the padding rule are ISO 10589 only, not in an RFC: their source is FRR `isisd/isis_constants.h` and the Wireshark `isis` dissector, named in code comments.
- `allowed(role, &request)` in `server.rs` has no wildcard arm. `RedistributeRoutes` comes from `nos-ribd` only.
- IS-IS routes use kernel protocol 200 (`NOS_RTPROT`), distance 115. `rib_push_client` sends `PushIsisRoutes`.
- `lsdb.rs`, `originate.rs`, `engine.rs`, `spf.rs` are pure (injected clock): keep sockets out of them. The engine sits behind one mutex (`instance::EngineHandle`); lock order: engine, then `Shared` (`instance::build_info`); a circuit never locks the engine inside a `Shared` closure.
- An LSDB entry keeps the PDU bytes as received and forwards them with only the lifetime patched (a peer's TLV layout and checksum survive); never re-encode a received LSP.
- Every purge is built by `lsdb::build_purge` (signed); the accept rule is `purge_acceptable`. Every PDU is verified (`auth.rs`) before any other processing; a scope whose admin secret is missing fails closed, never open.
- `restart.rs`, `sr.rs` are pure too. While restarting (RFC 8706) the RIB watch stays `None`: no route and no ILM push, so `nos-ribd` keeps the old state.
- Our own edges in the SPF come from the adjacencies, not from our LSP; a LAN neighbor is a direct root edge. Narrow TLVs 2, 128, 130 are read from `Tlv::Unknown` in `spf.rs`.
- MaxAge 1200, ZeroAge 60, refresh 900 are the FRR values (ISO 10589 clause 7.3 was not read); `--isis-age-multiplier` (dev-args) scales our own timers, never the 1200 s wire clamp.
- `ponytail:` no hello jitter; minimum LSP generation interval 5 s (ISO says 30 s); a full SPF per change; `originate::pack` clones per item; a PSNP request for an LSP we lack is ignored; a passive attach point advertises while its link is down; no CLI `show isis database|route` (REST only).

Details: [internals](../docs/internals/isis.md), [operator guide](../docs/protocols/isis.md), [e2e phases](../docs/e2e-phases.md) (`isis-frr-*`, `isis-*` of group `isis-ext`).
