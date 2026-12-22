# gNMI internals (`nos-gnmid`)

Operator page: [gNMI](../protocols/gnmi.md). Rules for editing: `gnmi/CLAUDE.md`.

## Process

- One `nos-gnmid --table <t>` per `RoutingTable` with `gnmi_api` set. `nos-watchdogd` spawns it with `Managed.claim_label` `GNMI_API_LABEL` (`gnmi`), like `nos-restd`.
- It runs under the **`Restd` role** (certificate role, uid 10011, file caps `net_raw` for `SO_BINDTODEVICE`), name `<table>`. A new role would add a variant to the `allowed` of every daemon that serves `show` queries; `nos-gnmid` asks the same daemons the same questions as `nos-restd`, so it reuses the role. Its log source is `restd[<t>]` too, so a log or event filter by source cannot tell the two apart; the process name `nos-gnmid[<t>]` in the log line can.
- `nos-daemon::serve` (feature `serve`, moved out of `nos-rest`) holds what both share: the VRF-bound TLS listener (`Listener`, converge every 1 s, rebind on a changed address, port or VRF ifindex), the accept loop (`serve`: 256 connections, handshake rate-limited logs, HTTP/2 by ALPN), the server certificate (`IssueRestServerCert`, renewed at half its life), and the client check (`verify`). `nos-daemon::pool` holds the pooled IPC client (`Daemons`, `CallError`); `nos-rest` wraps it and maps `CallError` to `ApiError`.

## Authentication

- `serve` puts `PeerUser` (certificate user, hex serial, SAN role claim) and `ClientIp` on every request. `verify` is the REST rule: `RestCertCheck` to the watchdog (the certificate is still live, and the role claim matches the session's), then `UserExists` to `nos-configd`. One round trip each, per RPC, no cache.
- A failure of the watchdog or `nos-configd` fails closed (`UNAVAILABLE`), never open.
- A `Subscribe` stream is checked once, when it opens.

## gRPC on our own acceptor

- `tonic` is built without `transport` and `tls` (no ring). The tonic service is turned into an `axum::Router` (`Routes::into_axum_router`), which is what `nos_daemon::serve::serve` already serves. The handlers read `PeerUser` from the request extensions.
- The gNMI protos are vendored in `gnmi/proto/` (openconfig/gnmi, Apache-2.0, commit in the file header; one import path edited). `build.rs` compiles them with `protox` (pure Rust, no `protoc`, no external command) and `tonic-prost-build`; the generated code stays in `OUT_DIR`.
- `tools/e2e` links `nos-gnmi` for the generated client and enables tonic's `transport` there only to dial over its own rustls stream.

## Paths and values (`model.rs`)

- A path resolves to a `Target`: `Store::Config` (segments are `nos_proto::config_path` segments: a name, then a list entry's key value) or `Store::State(root)` with the segments inside the root. A key's name is ignored, only its value selects the entry (as in REST URLs).
- A state `Root` is one IPC query (`fetch`), the same request and reply type as the matching `rest/src/show.rs` route; the JSON is the reply type serialized. `docs/yang/nos-state.yang` is written by hand and models the containers and list keys; a unit test checks one container per `Root`. ponytail: the leaves under a list are not modelled; generate `nos-state` from the reply types if a collector needs typed leaves.
- Config reads use `Config::redacted()` then `yang::strip_hidden`, the RESTCONF rule.

## Subscribe (`service.rs`)

- A validated `Plan` per `SubscriptionList`. `ONCE` and `POLL` read and send. `STREAM` sends the initial values and the sync marker, then spawns one `follow` task per subscription.
- `SAMPLE` ticks every interval. `ON_CHANGE` has a trigger channel from `change_source`: config follows `Request::Subscribe` (one event per commit), `bgp` follows `BgpRequest::SubscribePeers` of every instance (instances that appear after the subscription are not followed), `interfaces` follows `InterfaceRequest::SubscribeLinks` (`Role::Restd` was added to its allow-list). A trigger only says "read again": the value is compared with the last one sent and sent when it differs. Triggers coalesce (channel of one).
- `SubscribePeers` in `nos-bgpd` looks at `peer_summaries` every 200 ms and sends a `PeerSnapshot` when a peer's state, shutdown flag or the peer set changed. ponytail: a poll, not a push from the FSM; a `watch` bumped at `ReportEstablished` and at the `registered` exit removes the 200 ms.
- Dropping the response stream (the client cancelled) ends every `follow` task.

## Set

- `OpenTransaction` (`Current`), one `EditTransactionPath` per delete, replace and update, `CommitTransaction`; the `Actor` is the certificate user, so `nos-configd` applies the same role check as for REST. A failure discards the transaction. `update` merges against the transaction's config as opened.
- No `If-Match`: a concurrent commit on the same path is a normal 3-way merge in `nos-configd` (#1034).

## Limits

- 256 connections (`MAX_CONNECTIONS`), 128 HTTP/2 streams per connection, 20 s per IPC call (`DEADLINE_EXCEEDED`), 64 subscriptions per list, 256 open `Subscribe` calls.
- gRPC message size: tonic's default decode limit (4 MiB).
