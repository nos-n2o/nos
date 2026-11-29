# nos-lacp — LACP (IEEE 802.1AX) Daemon

A real, from-scratch Link Aggregation Control Protocol implementation for NOS (binary `nos-lacpd`, a single fixed process (`docs/architecture/supervision.md`: no per-object multiplicity to key a spawn off)).

## Scope and the critical design boundary

`nos-lacpd` runs the real protocol — raw `AF_PACKET` LACPDU exchange and the IEEE 802.1AX Actor/Partner state machines — for every `Lacp`-mode `PortAggregate`'s member ports. It **never touches rtnetlink and never creates or modifies the kernel bond device itself**. `nos-interfaced` remains the sole owner of that (`ensure_port_aggregate`/`port_aggregate_registry`, see `interface/CLAUDE.md`); `nos-lacpd` only computes which member ports are currently negotiated into the aggregate and pushes that decision over IPC (`InterfaceRequest::PushLacpMembers`, fire-and-forget).

**The kernel bond is created identically for `Xor` and `Lacp` modes** — `BondMode::BalanceXor` in both cases (`interface::driver::linux::bond_mode_of`). It must never be created as the kernel's own `BondMode::Ieee8023Ad`: that mode installs an `rx_handler` on every slave that intercepts slow-protocol (ethertype `0x8809`) frames in-kernel before userspace ever sees them, which would silently starve `nos-lacpd`'s own raw sockets of every LACPDU it needs — defeating the entire from-scratch design. The `PortAggregateMode` only changes which control plane decides *membership*, never the kernel driver's own bonding algorithm.

## Robustness rules learned the hard way (each has a regression test)

Each came from `nos-e2e lacp`:

- **Never leave an elapsed deadline armed.** `link::run` uses `sleep_until(deadline)` arms; a deadline left in the past re-fires on every loop iteration, flooding the log and the wire. Handling any timer-expiry event must move its deadline forward — but `Action::None` must *not* disarm a still-pending timer.
- **Ignore our own frames.** An `AF_PACKET` socket also receives its own outgoing frames (`socket::payload_of_foreign_frame` drops them by source MAC); otherwise a port negotiates with itself. Members keep their MACs until Distributing, so: `Port::on_frame` also drops (after the RX budget, before any machine) a LACPDU whose actor system id equals ours, warning once per run (`lacp loopback detected`, #658).
- **Only signal on a real change.** `watch::Sender::send` wakes the receiver even for an identical value, so `aggregate::set_if_changed` and `link::report`'s dedupe exist to break the report → re-select → notify feedback loop. `link::Counters` (#1522, `docs/internals/lacp.md`) are stored but never compared.
- **A down link is not fatal.** `ENETDOWN` on read/send is retried (`socket::is_link_down`); a task that ends on its own is respawned by `reconcile`.
- **A recreated netdev is fatal for the task (#1333).** The socket is bound to an ifindex the kernel unhooks on unregister, so `drive` watches `link_client`'s epoch for its name (`LinkRemoved`/`LinkAdded`, no polling; a carrier flap keeps it) and exits, dropping its observation; `reconcile` respawns (<=10s).
- **Bound the receive path (#397).** `Port::on_frame` takes an RX budget (10 LACPDUs/s per port, Markers excluded) before touching any machine, warning once per burst; `lacp lacpdu received` is `info!` only when receive state, mux state or partner changed, else `debug!`. `selection_loop` coalesces `PushLacpMembers` to one per second (leading edge immediate, newest set trailing, A->B->A pushes nothing).

## Explicitly deferred (documented, not silently missing)

- **Marker Generator** (§6.5.4.1, optional). The **Marker Responder** (§6.5.4.2, mandatory) *is* implemented: `link::run` answers a Marker PDU (subtype 0x02, TLV 0x01) on the same port with a clean Marker Response, echoing requester ids, without touching any LACP machine (own `TxLimiter`, 5/s).
- **Full dynamic cross-aggregate Selection Logic** — see the Selection Logic section above.

## Invariants to keep

- Each member port runs three pure `step(state, event) -> (state, Action)` machines (Receive 6.4.11, Periodic Tx 6.4.14, Mux 6.4.13, 2020 numbers) driven by the impure `link::run`; **only `Distributing` belongs in the active-member set pushed to `nos-interfaced`**.
- Transmit rate follows the partner's `LACP_Timeout` bit, never our own `lacp-rate`; our `lacp-rate` sets our advertised TIMEOUT bit and our own `Current_While_Timer` (3s fast / 90s slow). Send on change (`link::needs_transmit`), not on every receipt.
- `Expired` keeps the learned partner and the port selected (only Sync/Collecting clear); only `Defaulted` drops it (partner `None` = administrative default, reported as key 1/port 1/0xffff/0xff, zero system). Selectable = `PortObservation::selectable()`, never plain `current()` (#687).
- A partner's Synchronization/Collecting count only when its Partner block matches our Actor (`link::partner_matches_actor`, §6.4.9); a changed partner identity drops the mux out of Distributing.
- Selection is config-scoped, permanently (`selection.rs`): it never discovers membership.
- Actor System ID is derived (FNV-1a of hostname + machine-id, `aggregate::local_system_id`), never from a member port (bonding rewrites slave MACs), overridable by `lacp-system-id`; no persisted registry. Internal state types are never `nos_proto::lacp`'s wire types.
- LACP v2 (#894, 6.6, `docs/internals/lacp-v2.md`): default `lacp-version 1`, `2` opt-in (downgrades per port on a v1 PDU). The digest is of the config-only admin map (never link state); `cscd::resolve` over the Collecting ports gives agreement, `Link_Number` adoption and the per-link masks; steering whenever a map exists, `discard_wrong` only when agreed. `nos-interfaced` applies the masks (#895).
- `max-links` (#1548): standby feeds the Mux `selected: false` and counts as in sync for churn; not pushed (`docs/internals/lacp.md`).
- Fallback (#1575): a push-level injection in `selection_loop`, never in `selection::select`; dwell from `Counters.last_pdu`.
- Changing rate, system id, system priority, version or algorithm restarts every member link; a port priority change restarts only that member; `lacp-mode`, `min-links` and `max-links` restart nothing (`Port::on_activity`).

## Modules

| Module | Role |
|---|---|
| `main.rs` | Single-instance args (`--watchdog-socket`, `--listen-socket`, `--log-socket`); starts `server::start`, `reconcile::run`, `interface_client::run` |
| `packet.rs` | Hand-rolled LACPDU and Marker PDU codec, pure; `Lacpdu.v2` = v2 TLVs (#893), sent only with `lacp-version 2` (#894) |
| `conversation.rs` | Pure CSCD model: `ConversationMap` (preference lists), `PortAlgorithm`, MD5 digest, `send_version` |
| `cscd.rs` | Pure v2 policy (#894): admin map, `Advert`, `resolve` (flags, adoption, masks) |
| `socket.rs` | `LacpSocket` over `nos-l2-socket`: one member interface, ethertype `0x8809`, group `01:80:C2:00:00:02` |
| `receive_machine.rs`, `periodic_tx_machine.rs`, `mux_machine.rs`, `churn_machine.rs` | The pure state machines |
| `fallback.rs` | Pure fallback pick (#1575) |
| `selection.rs` | Config-scoped `select` + `max-links` standby |
| `link.rs` | Per-port `run()` (open the socket, build a `Port`) and `drive()` (the event loop); `Port` has one method per event. Test seam (#346): `FrameSink`/`FrameLink` abstract the socket (no `CAP_NET_RAW` in `link/port_tests.rs`); deadlines use `tokio::time::Instant` so paused-time tests work |
| `aggregate.rs` | `AggregateManager`: per-aggregate `reconcile` and `selection_loop` |
| `interface_client.rs` | Full-resend push of `PushLacpMembers` and `PushLacpConversations` (`LacpPush`) to `nos-interfaced` |
| `bfd_client.rs` | micro-BFD set to `nos-bfdd` (#1541) |
| `server.rs` | `GetSummary` for `show lacp` |
| `reconcile.rs` | Config diff resync plus a 10s tick |
| (no `config_client`/`watchdog_client`) | config, watchdog and `main()` bootstrap come from `nos-daemon` (`daemon/CLAUDE.md`) |

Details: [internals](../docs/internals/lacp.md) (state machines, selection, micro-BFD set, e2e narrative), [user guide](../docs/protocols/port-aggregation-lacp.md), [e2e phases](../docs/e2e-phases.md), [v2/CSCD](../docs/internals/lacp-v2.md).
