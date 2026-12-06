# nos-probe — ping, traceroute, mtr (`nos-probed`, #1735)

One fixed process (`ServiceRef::Probe`, `Role::Probed`, uid 10020, file cap `cap_net_raw=ep` only). A request opens a session, the daemon streams `ProbeEvent`s. Operator page: `docs/protocols/ping.md`.

## Modules

- `packet.rs`: RFC 1071 checksum, echo build, reply parse (v4 and v6, quoted header). Hostile bytes give `None`, never a panic. ICMPv6 checksum is the kernel's.
- `script.rs`: send order (ping, mtr cycles, traceroute queries). `tracker.rs`: in-flight probes, reply matching by id/source port, timeouts. `stats.rs`: integer mean/stdev. `limits.rs`: `plan()` against `Config.probe_policy`, destination rule, token bucket, session slots.
- `socket.rs`: the runtime loop over `nos-probe-socket`; excluded from coverage (`nos-e2e ping`). `server.rs`: IPC, role check, VRF, DNS, slots.

## Rules that bite

- **Role.** `allowed()` is `User`/`Restd` only. Then `GetUserRole` asks `nos-configd`: read-only is refused (`Forbidden`), so a valid certificate cannot bypass the CLI. A `User` is its certificate name and claim; `Restd` vouches for `actor`.
- **Cancel.** The client closing the connection ends the session and frees the slot (the reverse of a config subscriber). One session per user, `max-sessions` in total.
- **Limits.** The daemon is the authority: every field is checked against the policy read fresh at each session start, and the policy's compiled ceilings. Destination must be unicast; no flood, no raw header, no spoofed source.
- **VRF.** A routing table binds the socket to its VRF device (`nos_daemon::vrf_device`, `SO_BINDTODEVICE`). A source interface with a table only has to belong to it.
- Names resolve through `nos-dns` with `Config.dns` before the limits run.
- `ponytail:` one answering address per hop (ECMP shows the latest); ICMP extensions ignored; no IPv6 extension headers in quoted packets.
