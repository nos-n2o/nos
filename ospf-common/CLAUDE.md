# nos-ospf-common — logic shared by OSPFv2 and OSPFv3

Pure, address-family-agnostic code used by `nos-ospf` and `nos-ospfv3`. No NOS dependencies (not even `nos-proto`), no I/O except the `drouters` socket-option helper; external crates are `tokio` (`sync`, for `Lsdb`s `Notify`), `socket2` (for `drouters`), `ipnet` (range aggregation), `tempfile` (`boot::write_atomic`) and `tracing`.

## Rules

- **`drouters` owns only the idempotent join/leave** (EADDRINUSE/EADDRNOTAVAIL on join and EADDRNOTAVAIL on leave mean already-in-state); deciding when (election outcome, link type) stays in the daemons.
- **Traits carry identity only.** `LsaHeader` exposes key, sequence, age, checksum, length and advertising router; `Lsa` exposes its header. Bodies, scope (area/link/AS), type numbering and wire codecs stay in the daemons.
- **No family-wide trait.** Where v2 and v3 differ, the shared function takes a per-call closure or a plain argument; never add a `Family` trait.
- **The key is an associated type** (`LsaHeader::Key`): v2's `lsa_type` is a `u8`, v3's a `u16`. `advertising_router()` is on the header so `age_and_evict` can apply the RFC 3623/5187 grace `hold` set without bounds on `Key`.
- **Daemons alias, not wrap**: each daemon has `pub type Lsdb = nos_ospf_common::lsdb::Lsdb<Lsa>` and re-exports the constants, so call sites stay `Lsdb::new()`. `lsa::is_newer` in each daemon only delegates to the trait method.
- **Two install paths**: `install` (self-originated, paced by `MinLSInterval` elsewhere) and `install_received` (flooding, paced by `MIN_LS_ARRIVAL`; `TooSoon` means not installed, not acked, not counted as answering a request). `remove` and eviction also clear the pacing clock.
- A flushed (`MAX_AGE`) entry is held `MAX_AGE_HOLD_TICKS` ticks (the flood sink sends it at once; the hold covers one retransmission and the stale-echo guard) before it is evicted; a superseding install restarts the hold.
- `Lsdb` fires its `Notify` on every change that can alter SPF input (install, remove, evict), never on a rejected install.
- **Exchange closures**: `on_dbd_received` takes `in_scope` (v2 `lsa::in_area_scope`, v3 always true; an out-of-scope header in a DBD is `SeqNumberMismatch` and is never summarized) and `is_opaque` (v2 RFC 5250, v3 never). Per-link values go in `Params`; `dbd_options` stamps every DBD reply/poll, so v3 sends `link_options` (AT-bit included) in all of them.
- **DBD duplicates (#607, RFC 2328 §10.6)**: in `Exchange` the slave answers the master's duplicate poll (seq == ours) with `last_dbd_sent` (none: ignore), the master discards a duplicate reply (seq == ours - 1); other wrong seqs stay `SeqNumberMismatch`. An ExStart master ignores a reply whose seq is not its own. Daemons' `retransmit_pending` resends `last_dbd_sent` only in ExStart or as Exchange master. `dbd_fault` is the test-only `--dbd-fault drop:N,dup:N` hook (process-global, counts the reply/poll send path) used by `nos-e2e`.
- **RFC 5243 summary optimization (#1140)**: after each DBD from the neighbor (`slave_process_poll`/`master_process_reply`), `trim_summary` drops from `summary_remaining` every header it lists at an equal or newer instance; bits, sequence and termination are untouched; logs `ospf dbd summary trimmed removed=<n>` at debug.
- **LSU closures**: `on_lsu_received` takes `scope` (which of `Stores`' `area`/`link_local`/`as_scope` gets the LSA; v2 never says `As` and passes `as_scope: None`, which is a `debug_assert!` plus discard-unacked), `discard` (dropped unacked, §13 step 3: v2 `!in_area_scope`, v3 S2/S1 reserved) and `exempt_max_age` (skips §13 step 4: v3 Grace-LSA, v2 never). `on_lsr_received` takes the stores as a slice, searched in order.
- **Acks (#1516)**: `on_lsu_received` takes an `AckCtx` and applies Table 19 via `ack_action` (`Direct` is `Action::SendLsAck`, `Delayed` goes on `pending_acks`). `TooSoon` is neither installed, acked nor counted as answering a request. It returns `LsuResult` (actions, installed, per-LSA `RxVerdict`).
- **Hash lookups (#682)**: `compute_request_list` indexes the local headers in a `HashMap` per call and `on_lsu_received` a `HashSet` of the request list per LSU (one `retain` at the end). `request_list` stays an ordered `Vec` because the LSR is built from it in order.
- **What stays in the daemons**: `start_negotiation` (reads `LinkConfig`), Grace-LSA handling after install (removed from the link store under the install's lock), and the packet codecs. Each daemon aliases `DbdPacket`, `AdjacencyData`, `Action` and wraps `on_dbd_received`/`on_lsr_received`/`on_lsu_received` with its closures and stores. Both daemons flood through the sink, `flood_on_link`, `due_retransmissions` and `AckCtx` (#1517, #1518).

- **`sr` (#1815)**: the SR codec and rules for both daemons: TLV helpers, RI SR TLVs, FAD, ASLA, Prefix-SID/Adj-SID (`Dialect` `V2`/`V3` carries the sub-TLV types and fixed-octet order), `hop_stack`, `select_fad`, `fad_admits`, `build_ilm`, `AdjLabels`. Prefix-agnostic by design: callers key their own `SrDb` by `Ipv4Net`/`Ipv6Net`. `nos-ospf::lsa` keeps thin wrappers under the old names.

## Tests

- `lsa::test_lsa` is a ~20-line `Lsa`/`LsaHeader` (a `u32` key) so store, ordering and exchange tests need no daemon types (`exchange/tests.rs` keeps the pre-#430 positional call through a shim). Daemon-side tests cover their trait impls, aliases and closures (stub/NSSA, opaque/type-9 routing, v3 DBD options, v3 S2/S1 routing and Grace exemption).
- Behaviour that needs a kernel or two processes belongs in a `nos-ospf*` test or a `nos-e2e` phase (`docs/e2e-phases.md`), not here.
- **Step 8**: `on_lsu_received` answers a `DbNewer` LSA with `Action::SendLsu` of the held copy, rate-limited per neighbor and LSA by `AdjacencyData.db_resent` (#1626).
- **Ack hint** (#1626): `lsack_hint` answers an `LSAck` of our own LSA in a newer instance with `Action::SendLsr` (`AdjacencyData.ack_requested`).
