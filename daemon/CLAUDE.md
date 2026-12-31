# nos-daemon — shared daemon boilerplate

Library crate (#418) holding what every NOS daemon repeated verbatim. Depends only on `nos-proto`, `nos-pki`, `nos-log-client`; never on a component crate.

## Modules

- `watchdog::{resolve_once, resolve_with_retry}`: resolve a `ServiceRef` against `nos-watchdogd`'s broker; the retry loop is a fixed 1s delay until success or shutdown (`None`).
- `config::{ConfigClientError, fetch_config, subscribe_diff}`: one-shot `Get` and a `SubscribeDiff` stream. A diff is only a resync trigger; callers re-fetch the config.
- `ipc::one_shot<Req, Ev>(socket, Role, req) -> Option<Ev>`: connect as `Role`, send one request, read one reply; the exchange is bounded by a 10 s reply timeout (`IpcError::Timeout`); any failure is a `trace!` and `None`. Per-daemon `get_interface`/`get_vrf_name` stay in their crate as thin wrappers matching the expected reply variant.
- `bootstrap::{identity, init_tracing}`: stdin identity, then registry + `EnvFilter` (default `trace`) + fmt + `ForwardingLayer` + panic hook.
- `vrf::vrf_device`, `dns::{resolver, resolve_host}` (`Config.dns` to a `nos_dns::Resolver`), `clock::{BUILD_UNIX, dates_ok}` (`build.rs`).
- `bfd_client::{spawn, Host, Target, Want}` (#288, moved here for IS-IS, #1966): registers each BFD-guarded IGP neighbor with `nos-bfdd` on one persistent connection; a session `Up` to `Down` kills the neighbor. Shared by `nos-ospfd`, `nos-ospfv3d`, `nos-isisd`.
- `stamp_client::LinkDelays` (#2065): the measured link delays of `nos-stampd` for the three IGP daemons; connected only while a link wants one. No damping here.
- `topology::TopologyFeed` (#2061): the server side of `SubscribeTopology` of the three IGP daemons (a `Full`, then differences); no work without a subscriber.
- `ratelimit::Bucket`: token bucket of the stateless reflectors (`nos-bfdd`, `nos-stampd`).
- `pool::{Daemons, CallError}` (moved from `nos-rest` for `nos-gnmid`, #1776): the pooled mTLS IPC client (`call`, `service`, `open_stream`, `config`, `broker`, `user_exists`, `names`); one parked connection per daemon, "dead before any reply" retried once, 20 s per call. Relies on every daemon answering a plain request with exactly one event. `nos-rest` wraps it and maps `CallError` to `ApiError`.
- `serve` (feature `serve`, pulls axum/hyper; `nos-rest` and `nos-gnmi` only): the VRF-bound TLS 1.3 PQ listener (`Listener`, `serve`), its server certificate (`tls`), `PeerUser`/`ClientIp`, the per-request client check `verify` (`RestCertCheck` + `UserExists`, fail closed) and the log rate limiter. The e2e `rest` and `gnmi` phases cover the VRF bind; `nos-rest`'s `over_tls` tests cover `serve`.
- `liveness::start(watchdog_socket)`: heartbeat to `nos-watchdogd` (#1150): a runtime task bumps a counter, a std thread sends `Heartbeat` every 5 s only if it advanced. Call it right after `init_tracing`; see supervision.md "Liveness".

## Rules

- `init_tracing` takes the log shutdown receiver: the daemon flips it last so shutdown-time log lines (e.g. OSPF's RFC 2328 §14.1 flush) are still forwarded.
- A long-lived subscription stream (`rib_push_client`, `link_client`) is not a one-shot: keep it in the daemon.
- Adding a daemon-specific helper here is wrong; only code identical in 3+ daemons belongs.

## Tests

- Each module runs against `nos_pki::testing::shared()` listeners (reply, refused, malformed, closed). No e2e phase: behaviour-preserving move, exercised by every daemon's phases.
