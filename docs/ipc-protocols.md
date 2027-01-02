# IPC protocols (`nos-proto`)

This page covers what the Rust docs cannot say: framing, connection life cycle and chunked pushes. Per-variant semantics (what each request does, who may send it) are in the Rust docs of `nos-proto`, not here.

## Read the types

- Run `cargo doc -p nos-proto --no-deps --open`. Every request and event variant has a `///` text (`missing_docs` is on).
- Modules: `ipc` (config), `broker`, `rib`, `interface`, `bgp`, `log`, `ospf`, `ospfv3`, `isis`, `lacp`, `lldp`, `stp`, `fdb`, `radv`, `vrrp`, `acl`, `bfd`, `mroute`, `codec`.
- To see who may send a request, read the daemon's `allowed(role, &request)` (no wildcard arm), listed below.

## Framing and rules

- `IpcCodec<T>` frames any `Serialize + DeserializeOwned` type: 4-byte little-endian length, then a postcard payload. The codec rejects a frame over `MAX_FRAME` (16 MiB).
- Append variants only; never insert or reorder (postcard encodes the variant index). See [`proto/CLAUDE.md`](../proto/CLAUDE.md).
- Every connection is mutual TLS. Roles and allow-lists: [IPC security](architecture/ipc-security.md). Finding a daemon's socket: [endpoint broker](architecture/endpoint-broker.md).

## Daemons and their classifiers

| Module | Daemon | Instances | Classifier |
|---|---|---|---|
| `ipc` | `nos-configd` | one | `config/src/authz.rs` |
| `broker` | `nos-watchdogd` | one | `watchdog/src/broker.rs` |
| `rib` | `nos-ribd` | one per routing table | `rib/src/server.rs` |
| `bgp` | `nos-bgpd` | one per instance | `bgp/src/server.rs` |
| `interface` | `nos-interfaced` | one | `interface/src/server.rs` |
| `log` | `nos-logd` | one | `log/src/server.rs` |
| `ospf` | `nos-ospfd` | one per instance | `ospf/src/server.rs` |
| `ospfv3` | `nos-ospfv3d` | one per instance | `ospfv3/src/server.rs` |
| `isis` | `nos-isisd` | one per instance | `isis/src/server.rs` |
| `fdb` | `nos-fdbd` | one per broadcast domain with a `vni` | `fdb/src/server.rs` |
| `acl` | `nos-acld` | one | `acl/src/server.rs` |
| `bfd` | `nos-bfdd` | one | `bfd/src/authz.rs` |
| `stp` | `nos-stpd` | one | `stp/src/authz.rs` |
| `lacp`, `lldp`, `radv` | `nos-lacpd`, `nos-lldpd`, `nos-radvd` | one each | none (no `allowed` function in the crate) |
| `vrrp` | `nos-vrrpd` | one | `nos_proto::vrrp::allowed`: `GetRouters` for `User`/`Restd`; it sends `InterfaceRequest::PushVrrpActive` (`Role::Vrrpd` only) |
| `relay` | `nos-relayd` | one | `allowed(role, &request)`: `Status` for `User`/`Restd` |
| `dhcp-client` | `nos-dhcpcd` | one | `allowed(role, &request)`: `Status` for `User`/`Restd`; it sends `InterfaceRequest::PushDhcpLease` and `RibRequest::PushDhcpRoutes` (`Role::Dhcpcd` only) |
| `stamp` | `nos-stampd` | one | `allowed(role, &request)`: `GetSessions` and `GetReflector` for `User`/`Restd`, `WatchLinkDelay` for `Ospfd`/`Ospfv3d`/`Isisd` |
| `probe` | `nos-probed` | one | `allowed(role, &request)`: `Run` for `User`/`Restd`; then `GetUserRole` at `nos-configd` |
| `mroute` | `nos-mrouted` | one | `nos_proto::mroute::allowed`: the `Get*` queries for `User`/`Restd`, `SubscribeMembership`, `SubscribeSgInterest`, `PushInterest`, `SetGatewayDr` and `PushRelaySources` for `Fdbd` (OISM, #1834) |

## Connection life cycle

- One-shot: connect, send one request, read one reply. Most `Get*` requests.
- Streaming: `Subscribe`, `SubscribeDiff`, `Tail`, `SubscribeLinks` (also `InterfaceEvent::Applied` after an applied address or bridge, #1768), `RibRequest::SubscribeBest` (ribd to ribd, route leaking, #1762), `SubscribeTopology` of `nos-isisd`, `nos-ospfd` and `nos-ospfv3d` (for `nos-bgpd`, BGP-LS, #2061: the first message is a whole topology, then the differences). The client sends its request once and never writes again; the server must not close on request-side EOF.
- Fire-and-forget: `Push*` requests get no reply (for example `PushBgpRoutes`, `PushSrPolicies`, `PushLacpMembers`). A daemon keeps one long-lived connection for them.
- `nos-logd` takes `Push` over one long-lived connection from every daemon.

## Large pushes

- A full push too big for one frame is cut into `FullPart` frames, then the closing `Full`. Use `nos_proto::chunk::{split_full, FullStaging}`.
- Updates are `Full`, `Add` or `Remove`. Tests shrink the chunk with `NOS_REDISTRIBUTE_CHUNK`, `NOS_OSPF_PUSH_CHUNK` and `NOS_EVPN_PUSH_BYTES`.
