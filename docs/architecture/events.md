# Typed events (`GET /v1/events`)

Why: the e2e harness (and later gNMI `ON_CHANGE`, #1776) must see what a daemon did in order, without parsing log lines or waiting for a window (#2035).

- **Path.** A daemon calls `nos_log_client::emit(EventKind)` (or `emit_at(commit, ..)`) next to the `info!` it mirrors. The event goes on the daemon's existing `nos-logd` connection as `LogRequest::PushEvent`, in its own bounded queue (`EVENT_CAPACITY`), apart from the log queue. `nos-logd` keeps a separate ring (`log/src/events.rs`, 65 536 events) and assigns `seq` (gap-free per `boot`) and `source` (from the certificate). `nos-restd` serves it as SSE.
- **Order.** One daemon's events are in one queue, so they keep their order. Across daemons the only order is `seq` (arrival at `nos-logd`); use a causal chain (a commit, then a reply) for more.
- **Drops are never silent.**
  - A full client queue drops the oldest event and the next event after it is `Dropped{count}`; `source_seq` also shows a gap.
  - A subscriber that is too slow, or resumes older than the ring, gets `Lagged{from_seq, to_seq}`.
  - The e2e harness fails the phase on either, and on a `seq` or `source_seq` gap (`events::Events::check`).
- **Resume.** `?after=<seq>` or the `Last-Event-ID` header. `?source=` is an exact source; `?kind=` a variant name (`Lagged` and `Dropped` always pass).
- **Commit number.** `ConfigCommitted{commit}` is emitted by `nos-configd`; `commit` is the store's `seq` that every `SubscribeDiff` update already carries.
- **Adding a kind.** Append a variant to `nos_proto::EventKind` (wire order), emit it, and add it to the table in this page. Current kinds: `DaemonReady`, `AllReady`, `Dropped`, `Lagged`, `ConfigCommitted`, `BgpSession`, `BgpNotification`, `TimerStarted`/`Fired`/`Stopped` (`TimerId::BgpSendHold` is the only timer so far), `EsiDerived`/`EsiWithdrawn` (`nos-lacpd`), `IgmpSync{op}` (`nos-fdbd`), `IlmChanged` and `RouteChanged{prefix, source, gateway, next_hops, backup, discard, tunnel, replaced, grouped}` (`nos-ribd`), `RouteChangedBatch{changes}` (the same changes in batches of up to 256; the harness unpacks it, so a 75,000-route install is a few hundred events and none is shed), `Milestone{name, fields}` (any `tracing` call tagged `evt = "name"` as its last field; with an `evt_key` field it is a batched per-item milestone: one event per 256 keys, the keys newline-joined in `keys`), `Probe`.
- **Timers.** The harness stamps each event when it receives it and checks a timer as the gap of two stamps inside a band (`events::gap(..).within(t, Band)`): `[t - max(250 ms, 10 %) - jitter, t + max(1 s, 25 %) + jitter]`. `emitted_ms` (daemon clock) is for diagnostics.
- **gNMI (#1776).** `nos-gnmid` does not read this ring: its `ON_CHANGE` follows each daemon's own push stream (`BgpRequest::SubscribePeers`, `InterfaceRequest::SubscribeLinks`, config commits). The `gnmi` phase uses the gNMI stream and REST state, never log lines.
