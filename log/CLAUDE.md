# nos-log — Log Collection Daemon

Collects structured log entries pushed by every other component process into a bounded, disk-backed buffer, queryable by `nos-cli` (binary `nos-logd`, a single fixed process — supervised the same way as `nos-interfaced`, since log collection has no per-config-object scope to spawn one instance per).

## Scope

Every other daemon forwards its own `tracing` events here over one long-lived `LogRequest::Push` connection, via the shared `nos-log-client` crate (`log-client/`). That crate depends only on `nos-proto`, so it doesn't breach the root `CLAUDE.md`'s star dependency graph the way sharing a component crate would. `nos-logd` itself never forwards its own logs anywhere — it's the foundation, and logs to stdout only via a plain `tracing_subscriber::fmt::init()` (so the syslog export's own state lines are in `docker logs`, never in `show log`, and an export error can't loop back into the export).

It does read the config, for one purpose: **remote syslog export** (#71, `Config.logging.syslog`). `--watchdog-socket` (the watchdog hands it over at spawn) resolves `nos-configd` and each collector's `nos-ribd` — **in a background task** (`syslog::reconcile::run`), so startup and the IPC server never wait on `nos-configd` (every other daemon's forwarder needs `nos-logd` up first).

The buffer is bounded (`--capacity`, default 10,000 entries, oldest evicted first) and mirrored to disk (`--log-store-path`, default `/var/lib/nos/logd/entries.jsonl`) so recent history survives a restart. Ring + persist-queue memory is capped at 20 MiB (`store::MAX_MEMORY_BYTES`, not configurable; a cap on those, not on RSS: the watchdog sets `MALLOC_ARENA_MAX=1` for glibc, #756; startup/compaction read only the last 20 MiB of the file); entries are clamped to 64 KiB (`store::clamp_entry`) and the file compacts past 40 MiB too (#640): 16 MiB of ring buffer (evicting oldest first, on top of `--capacity`) plus a 4 MiB byte budget on the queue feeding the persistence task, past which entries are still kept in the ring but no longer queued for disk — added after a logging hot loop in another daemon grew `nos-logd` to ~14 GB through the previously unbounded persistence queue. It is the one daemon in this system with disk-backed state purely for its own sake, rather than for cross-restart identity like `nos-ribd`'s table registry.

There is an external query API: `server.rs` serves `nos_proto::log::{LogRequest, LogEvent}` for `nos-cli`'s `show log`/`show log --follow` commands (see `docs/architecture/endpoint-broker.md` for how `nos-cli` finds this instance's socket — `ServiceRef::Log`, resolved directly by the watchdog like `ServiceRef::Config`/`Interfaces`, since there's exactly one instance). Every other daemon, by contrast, is handed this socket directly via `--log-socket` at spawn time rather than resolving it through the broker — see `docs/architecture/supervision.md`.

## Rules

- `store.rs` `LogStore` is a cheap-`Clone` handle shared by `server`, `persistence` and the syslog sinks; `persistence` compacts through a temp file plus rename and tolerates a missing or partly malformed file.
- A syslog collector gets its own `LogStore::subscribe()` receiver: a slow collector lags only itself (`Lagged(n)` counts drops) and nothing blocks `Push`.
- Syslog UDP is one datagram, 1180 octets max (RFC 5426); TCP/TLS use RFC 6587/5425 octet counting, 8192 max. Sinks log state transitions only, never a line per failed send.
- `syslog/render.rs` is pure; entry fields go in MSG as ` k=v` (a private SD element needs an IANA enterprise number NOS lacks).
- `Push` has no reply: the connection a forwarding daemon holds open for its whole life.

## Wire protocol

`nos_proto::log`'s `LogRequest`/`LogEvent` share one socket for three shapes, distinguished by request variant rather than three separate listeners: `Push(LogEntry)` (fire-and-forget, from every other daemon), `GetLogs { source, limit }` and `Tail { source }` (`nos-cli`'s snapshot and live-tail queries respectively). See `docs/ipc-protocols.md` for the exact types.

Memory profiling (#757): optional `dhat-heap` feature (`--profile-memory-out`), `tests/resident.rs` counting-allocator bound, `nos-e2e logd-mem` lab load, phase `logd-memory` (manual group `logd-memory-lab`) — see the logging page.

Details: [logging architecture](../docs/architecture/logging.md), [system guide](../docs/protocols/system.md).
