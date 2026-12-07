# IS-IS

IS-IS (ISO 10589, RFC 1195) is a link-state routing protocol. NOS forms IS-IS adjacencies with other routers on LAN and point-to-point links, at level 1, level 2 or both, and shows them. LSP origination, flooding, SPF and route installation are tracked in #1966; authentication, BFD, graceful restart and segment routing in #1967 and #1968.

- [What works today](#what-works-today)
- [Common operations](#common-operations)
- [How adjacencies behave](#how-adjacencies-behave)
- [Configuration reference](#configuration-reference)
- [Show commands and REST](#show-commands-and-rest)
- [Verification notes](#verification-notes)

## What works today

- One `nos-isisd` process per `isis instance`, one instance per routing table.
- Circuits on interfaces and subinterfaces (`eth1`, `eth1.100`). A loopback or an SVI takes no circuit yet.
- LAN circuits: IIH exchange, the IS Neighbors TLV check, DIS election, area-address check at level 1.
- Point-to-point circuits: the three-way handshake of RFC 5303, and the legacy two-way handshake when the neighbour sends no three-way TLV.
- Hellos are padded to the interface MTU (ISO 10589 section 8.4.2.1) unless you turn padding off.
- Wide metrics only (RFC 5305). Only system ID length 6 and 3 area addresses are accepted; other PDUs are dropped and counted.

## Common operations

The examples use `eth1` in routing table `rt1`.

### Run IS-IS on a link

```
set isis instance core net 49.0001.0000.0000.0001.00
set isis instance core hostname router-a
set isis profile lan-fast hello-interval-level-1 1
set routing-table rt1 isis-instance core
set interface eth1 routing-table rt1
set interface eth1 isis lan-fast
commit
```

The NET is `area.system-id.00` in hex. The area is 1 to 13 bytes, the system ID is exactly 6 bytes, and the last byte must be `00`. The system ID must be unique among the instances on the router.

### Choose levels

- `set isis instance core is-type level-1` limits the router to level 1; the default is `level-1-2`.
- `set isis profile <name> circuit-type level-2` limits one circuit. A circuit runs the levels that its profile and the instance share. A profile with no level in common with the instance is refused at commit.

### Point-to-point and LAN

`network-type` is `broadcast` (default) or `point-to-point`. A loopback cannot use a `broadcast` profile.

### Timers, metrics, priority

- `hello-interval-level-1` and `-level-2`: seconds, 1 to 600, default 10.
- `hello-multiplier`: 2 to 100, default 3. The holding time in the hellos is the multiplier times the hello interval.
- `metric-level-1` and `-level-2`: 1 to 16777214, default 10.
- `priority-level-1` and `-level-2`: 0 to 127, default 64. The DIS is the router with the highest priority, then the highest MAC address.
- `passive`: no hellos are sent or accepted.
- `padding`: on by default.

## How adjacencies behave

- On a LAN the DIS sends hellos three times as fast as the configured interval. A router that is alone on the LAN is the DIS.
- An adjacency is `Up` once the neighbour lists our MAC address in its hello (LAN) or the three-way handshake completes (point-to-point). It goes down when the hold time runs out, when the neighbour stops listing us, or when the link loses carrier or goes admin-down.
- A level-1 hello from a router with no area address in common is discarded; level 2 does not check areas.
- On a point-to-point circuit of type `level-1-2`, one hello serves both levels: level 1 only when an area address is shared, otherwise level 2 only (ISO 10589 section 8.2.4.2).
- As DIS, NOS sends no pseudonode LSP or CSNP (tracked in #1966). FRR accepts the adjacency regardless.

## Configuration reference

| Path | Meaning |
|---|---|
| `isis instance <name> net` | The NET, `area.system-id.00` |
| `isis instance <name> is-type` | `level-1`, `level-2`, `level-1-2` (default) |
| `isis instance <name> hostname` | Dynamic hostname, RFC 5301 |
| `isis instance <name> metric-style` | `wide` |
| `isis instance <name> overload` | Set the overload bit |
| `isis instance <name> leak-level-2-into-level-1` | RFC 5302 leaking (used by the LSDB part) |
| `isis profile <name> circuit-type` | `level-1`, `level-2`, `level-1-2` |
| `isis profile <name> network-type` | `broadcast`, `point-to-point` |
| `isis profile <name> metric-level-1`, `metric-level-2` | Link metric |
| `isis profile <name> hello-interval-level-1`, `-level-2` | Seconds |
| `isis profile <name> hello-multiplier` | Holding time multiplier |
| `isis profile <name> priority-level-1`, `-level-2` | DIS priority |
| `isis profile <name> passive`, `padding` | Booleans |
| `interface <name> isis`, `subinterface isis` | The profile of the attach point; needs a `routing-table` on the same link |
| `routing-table <name> isis-instance` | Binds the instance to the table |
| `routing-table <name> distance isis` | Administrative distance, default 115 |
| `routing-table <name> redistribute ... to isis` | Redistribution into the instance (used by the LSDB part) |

`nos-provision` takes the same settings as `--isis-instance`, `--isis-net`, `--isis-type`, `--isis-hostname`, `--isis-overload`, `--isis-profile`, `--isis-circuit-type`, `--isis-network-type`, `--isis-metric`, `--isis-hello-interval`, `--isis-hello-multiplier`, `--isis-priority`, `--isis-passive`, `--isis-no-padding` and `--distance-isis`.

## Show commands and REST

| CLI | REST |
|---|---|
| `show isis neighbor` | `GET /v1/isis/neighbors` |
| `show isis interface` | `GET /v1/isis/interfaces` |
| (later) | `GET /v1/isis/database`, `GET /v1/isis/routes` (empty today) |

A neighbour row has the system ID, hostname, interface, level, state (`Down`, `Initializing`, `Up`), SNPA, hold time, area addresses, priority, the three-way state and the neighbour's IPv4 and IPv6 addresses. A circuit row has the circuit type, link type, state, DIS per level, metrics, the adjacency count and the counters `padded_hellos` and `oversize_dropped`.

## Verification notes

`nos-e2e` group `isis` runs FRR `isisd` against NOS on a docker network and on a veth: all level combinations, DIS in both directions, area mismatch, padding, the three-way handshake and the hold timer. The multicast groups `01:80:C2:00:00:14`, `01:80:C2:00:00:15` and `09:00:2B:00:00:05` are the ones FRR uses; a Linux bridge forwards them. See [e2e phases](../e2e-phases.md).
