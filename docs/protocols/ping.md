# ping, traceroute and mtr

NOS can probe a host from the router: `ping` (ICMP echo), `traceroute` (TTL walk) and `mtr` (per-hop loss and delay). They work in the CLI and in the REST API, inside any VRF, with no external program. The daemon is `nos-probed` (RFC 792, RFC 4443). It holds only `cap_net_raw`.

- [How it works](#how-it-works)
- [Common operations](#common-operations)
- [Limits](#limits)
- [Output](#output)
- [REST](#rest)
- [Not supported](#not-supported)

## How it works

- The CLI or `nos-restd` sends one request to `nos-probed`. The daemon streams one event per reply, timeout or send error, then a summary. Closing the connection (Ctrl-C, a dropped HTTP stream) ends the session at once.
- A name is resolved with the configured `dns` servers (see [system](system.md)). The first address is probed.
- `routing-table <t>` sends from that VRF (`SO_BINDTODEVICE`). Without it the default VRF is used. A route that is missing is a `send_error` event, not a hang.
- `source` is a local address (the kernel refuses a foreign one) or an interface. With a routing table the interface must belong to it. An IPv6 link-local destination needs `source <interface>`.
- Who may probe: `admin` and `operator`. A `read-only` user is refused (REST 403), even with a valid certificate. Other daemons never can.

## Common operations

```
router-a> ping 192.0.2.1 count 3
router-a> ping example.net routing-table mgmt source 10.0.0.1
router-a> traceroute 2001:db8::1 max-hops 10 method icmp
router-a> mtr 192.0.2.1 count 10
```

- `ping <host> [routing-table <t>] [source <addr|interface>] [count N] [size N] [interval <ms>] [timeout <ms>] [ttl N] [df-bit]`
- `traceroute <host> [routing-table <t>] [source <addr|interface>] [max-hops N] [queries N] [timeout <ms>] [method udp|icmp]`
- `mtr <host> [routing-table <t>] [source <addr|interface>] [count N] [interval <ms>] [size N] [max-hops N]`
- The clauses come in any order. The commands exist in operational mode only.

## Limits

- The `probe-policy` section sets the limits. Every field has a default and a compiled ceiling that the config cannot pass.

| Setting | Default | Ceiling | Meaning |
|---|---|---|---|
| `max-sessions` | 8 | 32 | Sessions at once on the router |
| `max-count` | 100 | 1000 | Probes (ping) or cycles (mtr) |
| `max-size` | 1400 | 9000 | Payload bytes |
| `min-interval` | 100 | floor 20 | Shortest interval in ms |
| `max-duration` | 120 | 600 | Longest session in seconds |
| `rate` | 20 | 200 | Packets per second per session |

- Always: one session per user, timeout 100 to 5000 ms, interval at most 10000 ms, at most 2000 probes per session (`mtr`: count times max-hops), `max-hops` 1 to 64 (traceroute) or 30 (mtr), `queries` 1 to 5.
- The destination must be unicast: no unspecified, multicast or `255.255.255.255`.
- A session over `max-duration` ends with `stopped early: duration`.
- Each session logs `probe session started user=... kind=... dst=...` and `probe session ended sent=... received=... reason=...`. The CLI line also goes to TACACS+ command accounting.

## Output

- `ping`: `reply from 10.0.0.2: seq=1 ttl=64 time=0.31 ms`, a timeout line, then sent, received, loss and `rtt min/avg/max/mdev`.
- `traceroute`: one line per answer, `3   10.0.0.2  0.40 ms`; `*` for no answer. `!<code>` marks an unreachable answer that ends the path.
- `mtr`: a table with `Hop`, `Address`, `Loss%`, `Snt`, `Last`, `Avg`, `Best`, `Wrst`, `StDev` (ms), printed at the end. Ctrl-C prints what was measured so far.
- Routers limit the ICMP errors they send, so a hop can show `*` under fast probing.

## REST

- `POST /v1/ping`, `/v1/traceroute`, `/v1/mtr` with a JSON body of the options (`host`, `routing_table`, `source`, `count`, `size`, `interval_ms`, `timeout_ms`, `ttl`, `max_hops`, `queries`, `method`, `df_bit`). The response is `text/event-stream` with the events `started`, `reply`, `timeout`, `send_error`, `hop` (mtr), `done` and `error`.
- Status: 400 bad input or over a limit, 403 read-only user, 429 a session limit is full, 503 `nos-probed` is down.

## Not supported

- Flood mode, a user payload pattern, a raw IP header, a spoofed source.
- ICMP extensions (MPLS label stacks) in Time Exceeded.
- An mtr curses mode.

Internals: [probe internals](../internals/probe.md).
