# nos-rib — RIB Component

Computes the best route per prefix for one routing table (binary `nos-ribd`, one process per `RoutingTable`, spawned by `nos-watchdog`).


## Rules that bite

- **Multi-source `Rib`** (`rib.rs`): `RouteSource::{Static, Bgp, Ospf, Connected, Evpn, Vpn}`, each with its own writer; `replace_source`/`upsert`/`remove` are scoped to one source, so no writer clobbers another's candidates. `Static` and `Connected` (preference 0, below `Static`) are rebuilt from config / `nos-interfaced` on every resync; `Ospf` is kept per `OspfOwner` (daemon family + `PushOspfRoutes.instance`; a `Full` replaces only its owner's routes, an owner leaves with its config at resync, never on disconnect, #1277). `Bgp`/`Ospf` arrive only via `PushBgpRoutes`/`PushOspfRoutes` (`table.bgp_instance` is never read from config). `Evpn`/`Vpn` (`PushVpnRoutes`) default to 200.
- **Preference** (#1553): computed at compare time from the table's `distance` section (`Distances`, `RibEntry.class`). `docs/internals/rib.md`.
- **Only the best route per prefix is installed** (`best_routes_for_kernel`), except a prefix whose winner is `Connected`: left to the kernel whole (#139), so a connected prefix never appears in the kernel dump-diff (`extract_route` skips gateway-less routes). `Connected` serves `igp_costs()` (RFC 4271 §9.1.2) and `show route`. Oper-down link (#1533): no candidate, prefix in `connected_down`, kernel gets nothing.
- **Driver.** `--driver linux` (default on Linux) creates the VRF device and kernel table and diffs live routes (idempotent dump-diff-converge, so `server.rs` may call `driver.apply` itself); `noop` only logs. `teardown` runs on every SIGINT and never touches `driver/table_registry.rs` (`--table-registry-path`, ids 100-252, `fs2`-locked), so a restart recreates the same VRF name.
- **Redistribution the other way:** `reconcile::compute_redistribute_target`/`_ospf` filter `Static`/`Connected` candidates (the rule's `from`, #1529; link-local never) against `RoutingTable.redistribute`; `from ospf to bgp` (#1560): all `Ospf` candidates (`Rib::ospf_routes`), tagged, on the 10 s tick (each of `Bgp`/`Ospf`/`Ospfv3` independent; `Ospfv3` IPv6 only) and `bgp_client.rs`/`ospf_client.rs` forward them (`RedistributeRoutes`; `OSPFv3` one connection per claimed instance, #1279; `Full` split by `split_with`, #729).
- **Authorization** (`allowed(role, &request)`, role-level only, `ponytail:` in `server.rs`): `PushBgpRoutes` and `BgpRouteCount` `bgpd`; `PushOspfRoutes` `ospfd`/`ospfv3d`, `instance` must equal the identity name; `PushEvpnRoutes`/`PushVpnRoutes` `bgpd`; `ResolveNextHop` `bgpd`/`user`/`restd`; `GetEvpnIrb` `fdbd`; queries `user`/`restd`; `GetVrfName`/`GetTableId` the VRF-resolving daemons.
- **Chunked BGP/EVPN/VPN/OSPF `Full`** (16 MiB frame cap): `server::FullStaging` stages `FullPart`s (`PushBgpRoutes`, `PushEvpnRoutes`, `PushVpnRoutes`, `PushOspfRoutes`) per connection and applies only the assembled closing `Full`, never half a table.
- **Kernel gate** (#653): `reconcile::KernelGate` serialises every kernel write; lock order gate then `Rib` lock, held across snapshot + driver call; never from a query path. A failed apply/delta `mark_dirty`s it and `run` re-applies the whole table at once (at most 1/s).
- **Startup hold** (#654): `KernelGate` + `RibDriver::keep_stale`; after a crash restart the first resync arms it for the sources the table is configured to have, full `apply`s only add until each source's `Full` or 120 s, then the stale go. `docs/internals/rib.md`.
- **Failed route ops:** `drain` runs every op and returns the first error; a failed, deferred or skipped install leaves its slot unset (#686).
- **Two kernel slots per prefix** `(prefix, false)` primary and `(prefix, true)` backup (`BACKUP_METRIC_V4` 1000, `BACKUP_METRIC_V6` 2000); `RibEntry.backup`, `next_hops` and the discard flag are part of entry equality, so a change re-installs the winner. Discard routes are `RTN_BLACKHOLE`.
- **Static variants** (#1556): one entry per prefix (gateway + `next-hops` as hops); `distance` is a per-entry preference; a `blackhole` has no hops, never redistributed; per-hop `RibEntry.interfaces` (#1616). `docs/internals/rib.md`.
- **Recursive statics** (#1527): `Rib::reresolve`, depth 4; unresolved ones stay `show route` candidates only. `docs/internals/rib.md`.
- **Replace, never del+add** (#598): a changed hop set or form is one `NLM_F_REPLACE` (`RouteChannel::replace`, `slot_op`); only vanished slots are deleted.
- **Nexthop groups** (#1587): primary 2+ hops = `RTA_NH_ID`, slots compare by `(key, Form)`; ids `table_id << 20 | seq`, collected after the route phases, adopted on restart, errors fall back inline. `docs/internals/rib.md`.
- **Route ownership** (#1514): every route NOS installs carries `rtm_protocol` 200 (`NOS_RTPROT`); `extract_route` skips every other protocol (foreign routes are never deleted); an `EEXIST` add is replaced once, `replaced foreign route`. `docs/architecture/linux-drivers.md`.
- **L3VPN export** (`RoutingTable.vpn`, #580): `vpn.rs`/`vpn_client.rs` push every best route except `Vpn` (loop guard) and `Evpn` ones to `vpn.bgp_instance` with RD, export RTs and the VRF label (a big `Full` chunked by `Feed::split`, #791). An explicit `vpn.label` wins; otherwise `table_registry::ensure_label` (same file and lock as the table ids, from 1000, never freed, clear of every explicit label).
- **L3VPN data plane** (#581): `RibDriver::sync_mpls` (AF_MPLS pop route `<label> dev <vrf>`, `net.mpls` sysctls read before written, `driver/mpls.rs`) runs before the export push, which is withheld when it fails; a `Vpn` winner is installed `encap mpls <labels> via <pe> dev <underlay if> onlink`. Each `RibEntry.next_hops` hop (`nos_proto::NextHop`) carries its own labels; slots compare by sorted `(gateway, link-local ifindex, labels)` triples, multipath is per-next-hop encap.
- **MPLS ILM** (#1165, `docs/architecture/segment-routing.md`): `PushMplsRoutes { instance, routes }` (`ospfd`/`ospfv3d`, instance = identity) is one owner's whole `IlmRoute` set, merged by label in `Rib::ilm_routes` (first wins) and converged by `RibDriver::sync_ilm` from `reconcile::sync_ilm` (every `apply_to_kernel`, gate held; failure `mark_dirty`s). Kernel entries are `RTPROT_OSPF` over this VRF's interfaces; an empty hop list is a pop into the VRF.
- **EVPN IP-VRF** (`RoutingTable.evpn.l3_vni`): this daemon owns `brv<vni>`/`vx<vni>` and originates Type-5 routes (`evpn.rs`, `evpn_client.rs`, `RibDriver::sync_l3vni`; a big origination `Full` is chunked by `Feed::split`, #725); loop guard: an `Evpn`-sourced route is never re-originated. Pushed `Add`/`Remove` are per-prefix deltas (`Rib::apply_evpn_diff`); only `Full` and the resync reconcile the table (#763). Remote LFA device `rlfa<table-id>`.

## Modules

| Module | Role |
|---|---|
| `main.rs` | Args (`--table`, `--watchdog-socket`, `--listen-socket`, `--driver`, `--table-registry-path`); shared `Arc<RwLock<Rib>>` and driver |
| `rib.rs` | `RouteSource`, `RibEntry`, `Rib`, `build_from_config` |
| `evpn.rs`, `evpn_client.rs` | EVPN IP-VRF pure part and Type-5 push |
| `vpn.rs`, `vpn_client.rs` | L3VPN VRF export pure part and push |
| `push_client.rs` | Origination push loop shared by both clients (`Feed`) |
| `driver/` | `mod.rs` trait, `noop.rs`, `linux.rs`, `mpls.rs`, `nexthop_groups.rs` (pure), `table_registry.rs` |
| `reconcile.rs` | Diff-triggered resync, 10s tick, `driver.teardown` on exit; `reconcile_tests.rs` runs it against `nos-test-support`'s fakes and a recording `RibDriver` (#344) |
| `server.rs` | Route queries, `GetVrfName`/`GetTableId`, `BgpRouteCount`, route pushes |
| `bgp_client.rs`, `ospf_client.rs`, `interface_client.rs` | Redistribution pushes; `get_interfaces`/`get_port_aggregates`/`get_broadcast_domain` |
| (no `config_client`/`watchdog_client`) | config, watchdog, one-shot IPC and `main()` bootstrap come from `nos-daemon` (`daemon/CLAUDE.md`) |

Details: [internals](../docs/internals/rib.md) (scope, EVPN IP-VRF, backup/tunnel/discard/ECMP routes, per-module notes), [routing tables](../docs/protocols/routing-tables.md), [EVPN/VXLAN](../docs/protocols/evpn-vxlan.md).
