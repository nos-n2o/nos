# nos-stamp - STAMP daemon

`nos-stampd` (#2065): RFC 8762 delay and loss measurement, one fixed process, uid 10027, `CAP_NET_BIND_SERVICE` only. Session-Senders (`stamp-session`) and stateless Session-Reflectors (`stamp-reflector`); it feeds measured link delays to `nos-ospfd`, `nos-ospfv3d` and `nos-isisd`.

## Modules

- Pure, the clock is an argument: `packet.rs` (codec, HMAC, `reflect`), `stats.rs` (one measurement interval), `damping.rs` (what the IGPs advertise), `session.rs` (pending probes, clock-step filter, alarms), `reflector.rs` (drop rules, counters).
- `socket.rs`: UDP sockets and both task loops, on `nos-bfd-socket`'s cmsg FFI. Excluded from coverage; `daemon.rs` tests run it on the loopback.
- `daemon.rs`: follows the config; a task restarts only when its own spec changed. `shared.rs`, `server.rs`: IPC.

## Rules that bite

- All damping is here. The IGPs put the value into the LSA or LSP as it is (`nos_daemon::stamp_client`).
- `Damping::on_interval` is the only place where the advertised value changes, at the end of a measurement interval. A change of the maximum alone never floods.
- `LinkDelays` (the snapshot) goes out only after the first config, with every link in one step (`Shared::set`): a missing link loses its held delay in the IGPs.
- `close_interval` gets the scheduled instant of the tick, not the clock: jitter makes the damping skip an interval.
- The source address is fixed when the socket opens (`source_ok`); a `Down` interval opens a new socket.
- Reflector: the answer has the size of the probe (at least 44 octets), `allow-from` is mandatory, a probe from the reflector port is dropped (loop), one rate limit for all sockets, the HMAC is checked after these. Keep that order.
- No packet says its mode: a keyed side checks the HMAC first, an open side refuses a zero time stamp.
- T1 and T3 are read last before the send; T2 and T4 are kernel stamps. Nothing slow between the T1 read and the send.
- A clock step makes the sample invalid, not the probe lost (`session::stepped`).
- Keys: `packet::Key` hides itself in `Debug`; never log a `Spec` field by field. A missing label sends and answers nothing.
- `allowed(role, &request)` has no wildcard arm; only the IGPs may use `WatchLinkDelay`.
- `ponytail:` one rate bucket for all senders; a gone watcher is noticed at the next change.

Operator guide: [stamp.md](../docs/protocols/stamp.md). e2e: `stamp`, `ospf-flex-algo`.
