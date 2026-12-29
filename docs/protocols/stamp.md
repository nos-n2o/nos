# STAMP: measure link delay and loss (RFC 8762)

NOS measures the delay, the jitter and the loss of a path with STAMP. The delay of a link can go into OSPFv2, OSPFv3 and IS-IS, so that a [flexible algorithm](ospf.md#run-a-flexible-algorithm-rfc-9350) with `metric-type delay` follows the real delay. `nos-stampd` runs both sides:

- The **sender** (`stamp-session`) sends probes and computes the results.
- The **reflector** (`stamp-reflector`) answers the probes of other routers. It keeps no state.

## Measure a link and advertise the delay

Do this on both routers of the link. Each router measures and advertises its own end.

```
configure stamp
set stamp-profile links interval 1000
set stamp-profile links measurement-interval 30
set stamp-reflector rt1 allow-from 10.0.12.0/30
set stamp-session to-r2 interface eth1.0
set stamp-session to-r2 destination 10.0.12.2
set stamp-session to-r2 profile links
set ospf instance o1 area 0.0.0.0 profile core delay-measurement enable
commit
```

- `interface` is `<interface>.<tag>`; tag 0 is the untagged subinterface. One session per interface.
- `destination` is the address of the neighbour on the link. The neighbour needs a `stamp-reflector` in the routing table of its side.
- `delay-measurement enable` is on the OSPFv2, OSPFv3 or IS-IS profile of the link. Without it the profile advertises its static `delay` only, as before.
- `segment-routing` must be on in the IGP instance: the delay is an attribute of the flexible algorithms.

Check it:

```
show stamp sessions
show stamp sessions to-r2
show stamp reflector
show ospf segment-routing
```

- `show ospf segment-routing`, `show ospfv3 segment-routing` and `show isis segment-routing` list the attributes of every advertised link, with the minimum and the maximum delay. `link_attributes` has the same in REST.

## Measure a path

Use `routing-table` in place of `interface`. The probes follow the routes of the table. The IGPs never use the result.

```
set stamp-session to-r9 routing-table rt1
set stamp-session to-r9 destination 10.255.0.9
set stamp-session to-r9 profile links
```

## Authenticate

Both ends need the same secret (HMAC-SHA-256). The label can differ.

```
set admin key stamp1 secret <secret>
set stamp-profile links auth key stamp1
set stamp-reflector rt1 auth key stamp1
```

- A side with a key drops probes without a valid HMAC. A side without a key drops authenticated probes. Both count as `auth` drops.
- The two ends of a link do not change at the same moment: between the two commits the probes are lost. The last delay stays advertised for `hold-time`.

## Raise an alarm

- `delay-threshold <microseconds>`: the average delay of a measurement interval is above it.
- `loss-threshold <percent>`: the round-trip loss of a measurement interval is above it.
- The log and `GET /v1/events` have `stamp-threshold-exceeded` and `stamp-threshold-cleared`, with `session`, `kind` (`delay` or `loss`), `value` and `threshold`.

## What the IGPs advertise

Each change floods the network and starts an SPF run on every router. So `nos-stampd` hides small changes:

1. At the end of each `measurement-interval` it has a minimum and a maximum delay.
2. Each `advertise-interval` it compares the minimum of the last measurement interval with the advertised minimum.
3. It advertises the new values if the minimum changed by `advertise-threshold` percent **and** by `advertise-minimum-change` microseconds. A change of the maximum alone is never advertised.
4. With `accelerated-threshold`, a change by at least that percentage is advertised at the end of the measurement interval. This is off by default.

- The first result is advertised at once.
- **Before the first result** the IGP advertises the static `delay` of the profile, or no delay.
- **When the answers stop**, the last value stays for `hold-time`. Then the static `delay` comes back. Without one, the delay goes away, and a delay algorithm does not use the link.
- A restart of `nos-stampd` changes nothing until the first new result.
- To force a value, set `delay` and remove `delay-measurement`.
- `nos-stampd` never brings an adjacency down. Use [BFD](bfd.md) for that.
- The events are `stamp-link-delay-advertised` (`min_us`, `max_us`) and `stamp-link-delay-lost`.

## Settings

| Setting | Default | Rule |
|---|---|---|
| `stamp-profile <p> interval` | 1000 ms | 100 to 60000 |
| `measurement-interval` | 30 s | 1 to 3600, not shorter than `interval` |
| `advertise-interval` | 120 s | up to 86400, not shorter than `measurement-interval` |
| `advertise-threshold` | 10 % | 0 to 1000 |
| `advertise-minimum-change` | 100 us | |
| `accelerated-threshold` | off | 1 to 1000 % |
| `hold-time` | `advertise-interval` | up to 86400 s; rounded up to a measurement interval |
| `delay-threshold` | off | microseconds |
| `loss-threshold` | off | 0 to 99 % |
| `port` | 862 | UDP port of the reflector |
| `dscp` | 48 | 0 to 63, for the probes |
| `auth key` | none | label of an `admin key` |
| `stamp-reflector <table> allow-from` | none, mandatory | prefixes |
| `stamp-reflector <table> port`, `auth key` | 862, none | |

- At most 256 sessions.
- REST: `GET /v1/stamp/sessions`, `GET /v1/stamp/reflector`.

## How the delay is measured

- Delay = (round trip - time inside the reflector) / 2. The clocks of the two routers do not have to agree.
- The kernel stamps the received packets. The transmit time is read just before the send, so the queue of the outgoing interface is part of the delay.
- A probe without an answer after 3 s is lost.
- The source address is chosen when the session starts, and again after each measurement interval without an answer. So a changed address is used at the latest one measurement interval after the state is `Down`.
- An IPv6 session to a global address waits until the interface has a global address: it never sends from a link-local one.
- A result is not used if the clock of the router stepped while the probe was out, or if the times are impossible (`discarded`).

## Protect the reflector

- It is off until a routing table has a `stamp-reflector`, and `allow-from` is mandatory.
- An answer is never larger than its probe (a probe under 44 octets gets 44), so it does not amplify.
- It drops a probe whose source port is its own port. Two reflectors can thus never answer each other for ever. A sender must use another source port than 862.
- All reflectors of the router share a limit of 10,000 answers per second (burst 2,000).
- `show stamp reflector` counts the drops by reason: source, loop, rate, authentication, malformed.

## Limits

- RFC 8762 only: no RFC 8972 TLV is read. The reflector copies extra octets and the session identifier back.
- Two-way delay only. A path with 20 ms one way and 0 ms back shows as 10 ms in both directions.
- Software time stamps, NTP format. Expect tens of microseconds of noise, more on a busy router.
- The first interval after a link comes up has the ARP or neighbour discovery wait in it: its average and maximum can be large, and the delay alarm can go on for one interval. The minimum is good.
- Loss is round-trip loss: it does not say which direction lost the packet.
- One delay per interface. On a LAN it is the delay to the one neighbour that is configured.
- No link session on a port aggregate (`bond0.0`): OSPFv2, OSPFv3 and IS-IS do not run on its subinterfaces. Use a `routing-table` session to measure through it.
- No session on a VLAN interface of a broadcast domain, no measurement of one member of a port aggregate, of a label stack or of an SRv6 path.
- The IGP does not send the anomalous (A) bit, the average delay, the delay variation or the loss (RFC 7471, RFC 8570).
- A new delay moves the paths of a delay algorithm. Short loops are possible while the routers converge.
- Interoperability with another vendor is not tested. The packet layouts are unit-tested against the RFC figures.
- No gNMI path.

Verified by the `stamp` and `ospf-flex-algo` e2e phases.
