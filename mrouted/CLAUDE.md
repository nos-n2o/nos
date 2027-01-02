# nos-mrouted — routed multicast

One fixed process (`nos-mrouted`, uid 10023, caps `cap_net_admin,cap_net_raw`) for every routing table with `multicast-routing enabled` (#1827, #1830). Operator page: [multicast](../docs/protocols/multicast.md). Kernel side: `nos-mroute` (`mroute/CLAUDE.md`).

## Layout

- `engine.rs` (+ `engine_pim.rs`, `engine_view.rs`): the whole table, both families, **pure**: inputs (packets, upcalls, RPF answers, counters, config) in, outputs (VIFs, MFC entries, sends, lookups) out. Every rule is unit-tested in `engine_tests.rs`; nothing there touches a socket.
- `table.rs`: one task per table running the engine over a `Kernel` trait and an RPF `Lookup`; tested with fakes. `kernel.rs` is the real `Kernel` (thin glue over `nos-mroute`), `reconcile.rs` finds tables and links (config, `nos-ribd` VRF/table id, `nos-interfaced` bridge/bond names, `getifaddrs`), `server.rs` serves `nos_proto::mroute`.
- Pure protocol modules: `igmp.rs`, `mld.rs`, `membership.rs` (RFC 3376/3810 router side, one generic core), `pim/{codec,neighbor,rp,bsr,assert}.rs`, `tree.rs` (downstream join state), `rpf.rs`.

## Rules that bite

- `Family::desired` (`engine_pim.rs`) is the one place that turns state into a kernel entry: iif = RPF(S) on the source tree, RPF(RP) on the shared tree, the register VIF at the RP before the SPT; oifs = joins and local members (DR only on a PIM link) minus `(S,G,rpt)` prunes minus the iif.
- An iif change is an `ADD_MFC` overwrite, never DEL+ADD. The SPT bit is set by the `WRONGVIF` upcall from RPF(S) (about one per 3 s per entry).
- `(*,G)` is daemon state; the kernel only holds `(S,G)` entries, made at the first packet (`NOCACHE`). No `MRT_ADD_MFC_PROXY`.
- Upstream Join/Prune is derived, not stored: `upstream_wanted` computes the wanted set each time, `reconcile_upstream` sends the difference at once and everything every `join-prune-interval`.
- IGMPv3 reports reach the MRT socket only after joining 224.0.0.22 on the VIF (`Output::JoinGroup`); a BD SVI with `multicast igmp|mld` has its bridge set to `mcast_router 2` by `nos-interfaced` (else MLD reports stop at the bridge).
- `pimreg<table>`/`pim6reg<table>` is enslaved to the VRF (`Output::EnslaveRegister`), or decapsulated Registers miss the table.
- Assert is unit-tested only (`pim/assert.rs`), not applied to the kernel (owner decision).
- Link-local groups are never routed or reported; SSM ranges never get `(*,G)`.
- `is_ours` covers the loopback (`Input::Locals`, from the config).
- Anycast-RP (#2066, `on_anycast_register`): a DR's Register to the shared address is copied from `self` with its TTL; a peer's never. `(S,G)` stays with no receiver. An RP that is the DR registers to its peers (`send_register`).
- OISM (#1834): RPF over the L3 VNI (`rpf::SbdAlias`) is the SBD; `Input::Interest` adds a domain's SVI as oif and is joined upstream (`upstream_wanted`) like a member; SBD arrivals never go back into the source's subnet; with `peg` only the PEG DR registers a no-PIM domain's source; a source in `Input::RelaySources` (behind a non-OISM PE, IPMG) never gets the SBD as oif. `sg_interest` announces a PIM `(*,G)` only for an RP here or inside. The IPC server feeds pushes through `Engine::feed`.
- RPF: highest next hop of the winning candidate; a next hop on no multicast link of the table is a failure. `nos-ribd`'s `SubscribeRouteChanges` triggers a re-lookup of every cached address.

## Log anchors (asserted by `nos-e2e`)

`multicast link added`, `mroute upcall nocache`, `mroute installed table= group= source= iif= oifs=`, `mroute removed table= source= group=`, `mroute spt-switch`, `igmp membership changed`, `mld membership changed`, `pim neighbor up|down`, `pim dr changed`, `pim join received`, `pim join sent`, `pim register received`, `pim register-stop sent|received`, `pim rp-set updated`, `pim anycast register copied|from peer`, `oism remote interest changed table= domain= flows=`, `oism peg dr changed`, `oism relayed sources changed`.
