# Packet capture

NOS can capture packets on an interface: `monitor traffic` in the CLI and `GET /v1/capture` in the REST API. The daemon is `nos-probed`, the same process as [ping](ping.md). It holds only `cap_net_raw`. Only an `admin` may capture.

- [How it works](#how-it-works)
- [Common operations](#common-operations)
- [Filter](#filter)
- [Limits](#limits)
- [REST](#rest)
- [Not supported](#not-supported)

## How it works

- The CLI or `nos-restd` sends one request to `nos-probed`. The daemon opens one raw `AF_PACKET` socket on the interface, attaches a kernel BPF filter, and streams one event per packet. Closing the connection (Ctrl-C, a dropped HTTP stream) ends the capture at once.
- The interface is a configured `interface`, a subinterface (`eth1.100`) or a `port-aggregate`. Both directions are captured. The capture is on the device itself, not in a VRF.
- The filter is a list of terms. The CLI and REST parse the text. The daemon never parses text: it compiles the terms to classic BPF.
- One capture per interface. A second one on the same interface is refused (REST 429). A capture also takes one of the `probe-policy` `max-sessions` slots.
- Who may capture: `admin` only. `operator` and `read-only` users are refused (REST 403), whatever the certificate. The role comes from the certificate claim.

## Common operations

```
router-a> monitor traffic interface eth1 count 20
router-a> monitor traffic interface eth1.100 duration 30 filter host 192.0.2.1 and port 179
```

- `monitor traffic interface <interface> [count N] [duration <s>] [size N] [filter <expression>]`
- `filter` is the last clause: it takes the rest of the line.
- The CLI prints one line per packet: time (UTC), MACs, VLAN id, length, then IPv4/IPv6 addresses, ports and TCP flags, or `ARP`. The CLI does not write files: use the REST API for a pcapng file.

## Filter

- Terms are joined by `and`. At most 8 terms.

| Term | Matches |
|---|---|
| `[src\|dst] host <ip>` | an IPv4 or IPv6 address |
| `[src\|dst] net <ip>/<len>` | a prefix |
| `[src\|dst] port <n>` | a TCP or UDP port (first fragment only) |
| `[src\|dst] ether <mac>` | a MAC address |
| `proto tcp\|udp\|icmp\|icmp6\|ospf\|<n>` | an IP protocol number |
| `vlan <id>` | an 802.1Q tag, 1 to 4094 |

- Without `src` or `dst` a term matches either end.

## Limits

- The ceilings are fixed. No configuration changes them.

| Setting | Default | Ceiling |
|---|---|---|
| `count` (packets) | 100 | 10000 |
| `duration` (seconds) | 60 | 300 |
| `size` (bytes kept per packet) | 262144 | 262144 (minimum 64) |
| total bytes sent | - | 16 MiB |

- A capture ends at the first limit. The summary says which one and how many packets the kernel dropped.

## REST

- `GET /v1/capture?interface=eth1&filter=port%20179&count=5&duration=10&size=96` returns `application/x-pcapng`: one section, one Ethernet interface, one packet block per packet, microsecond timestamps. Save it with `curl -o capture.pcapng` and open it in Wireshark.
- A refusal is a plain status before the first byte: 400 (bad filter, unknown interface, over a limit), 403 (not admin), 429 (interface busy, session limit), 503 (`nos-probed` down). The stream starts when the capture is armed.
- This is the one probe endpoint that uses GET: it only reads, and the answer is a file.

## Not supported

- IPv6 extension headers are not followed: a port or protocol term sees the first next header only.
- A frame that still has its 802.1Q tag inside the bytes is not matched by IP terms. The kernel normally moves the tag out of the bytes, so the `vlan` term works.
- The VLAN tag is not put back into the captured bytes.
- Timestamps are taken when `nos-probed` reads the packet, not when the NIC saw it.
- No `write <file>` in the CLI: the CLI takes no path (see the escape-surface rules in [the CLI internals](../internals/cli.md)).
