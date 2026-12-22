# nos-gnmi — gNMI daemon (`nos-gnmid`)

`Capabilities`, `Get`, `Set` and `Subscribe` over mutual TLS, one process per `RoutingTable` with `gnmi` pinned (`RoutingTable.gnmi_api`, `set routing-table <t> gnmi address <ip> [port <n>]`, default 9339). Operator page: `docs/protocols/gnmi.md`; design: `docs/internals/gnmi.md`.

## Rules that bite

- **Role.** It runs as `Role::Restd` (name = table): it asks the daemons the REST API asks, and a new role would touch every `allowed`. A request it sends that `Restd` may not send fails there first (`SubscribeLinks` got `Restd` for it).
- **Supervision.** `nos-watchdogd` family with `claim_label` `GNMI_API_LABEL`, no IPC endpoint, like `nos-restd`. The listener, VRF bind, certificate renewal and client check are `nos_daemon::serve` (shared with `nos-rest`): change them there, never copy.
- **Auth per RPC.** Every method starts with `Gnmi::authn` (`serve::verify`); a new method without it is open. Fail closed.
- **The generated code** is `OUT_DIR` only (`build.rs`, `protox`, no `protoc`); `gnmi/proto/*.proto` are vendored from openconfig/gnmi (Apache-2.0): bump by replacing the file, the commit in its header and the import path edit.
- **State roots** (`model::Root`) are one IPC query each, the same as a `rest/src/show.rs` route; add a root there, in `docs/yang/nos-state.yang` (a test checks the pair), in the operator page table and, if a push stream exists, in `change_source` and `has_change_source`.
- **Secrets.** Config reads go through `Config::redacted()`; never serialize a transaction snapshot to a client.
- **Set** is one transaction, discarded on any failure; never commit partially.
- **ON_CHANGE** needs a source; without one the subscription is refused, not silently sampled.

## Tests

`tests/it/service.rs` calls the service methods against a real `ConfigStore` behind `nos-configd`'s IPC server, a fake broker and fake `nos-bgpd`/`nos-interfaced` (`subscribe_with` takes any request stream). The listener and VRF bind are covered by `nos-e2e gnmi`.
