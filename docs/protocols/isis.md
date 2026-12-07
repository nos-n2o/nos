# IS-IS

IS-IS (ISO 10589, RFC 1195) is a link-state routing protocol. NOS forms IS-IS adjacencies with other routers on LAN and point-to-point links, at level 1, level 2 or both, builds the link-state database, floods it, runs the SPF and installs the routes. Authentication, BFD, graceful restart and segment routing are tracked in #1967 and #1968.

- [What works today](#what-works-today)
- [Common operations](#common-operations)
- [How adjacencies behave](#how-adjacencies-behave)
- [Configuration reference](#configuration-reference)
- [Show commands and REST](#show-commands-and-rest)
- [Verification notes](#verification-notes)

## What works today

- One `nos-isisd` process per `isis instance`, one instance per routing table.
- Circuits on interfaces and subinterfaces (`eth1`, `eth1.100`). A loopback with an `isis` profile advertises its addresses and runs no hellos (it needs a `point-to-point` profile). An SVI takes no circuit yet.
- LSPs: NOS originates one LSP set per level (areas, protocols, hostname, interface addresses, neighbors, prefixes), refreshes it every 900 s, and floods and acknowledges LSPs with CSNP and PSNP. As DIS it originates the pseudonode LSP and sends a CSNP every 10 s.
- SPF per level (single topology for IPv4 and IPv6), ECMP, the overload bit, the attached bit, the up/down bit and route leaking (RFC 5302). Routes go to `nos-ribd` with source `isis`, administrative distance 115, kernel protocol 200.
- Narrow metric TLVs (2, 128, 130) are read; NOS sends wide metrics only.
- Redistribution: `redistribute from static to isis` (or `connected`) advertises the prefixes as external reachability in the highest level the instance runs.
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
- A neighbor edge counts in the SPF only when the other end lists the link back (two-way check). A link with metric 16777215 and a prefix with a metric above 4261412864 are not used.
- An overloaded system is not used for transit; its own prefixes still count.
- A level-1-only router with a level-1 LSP that has the attached bit installs `0.0.0.0/0` and `::/0` to the nearest such system. NOS sets the bit in its level-1 LSP when it runs both levels and its level-2 SPF reaches a system with no common area address.
- Route preference for one prefix: level-1 route, level-2 route, level-2 route with the up/down bit, level-1 route with the up/down bit; then the lower metric; then internal before external; equal routes share next hops.
- Leaking (RFC 5302): a level-1-2 router puts the level-1 routes into its level-2 LSP (never one that has the up/down bit). With `leak-level-2-into-level-1` it puts the level-2 routes into its level-1 LSP with the up/down bit set.
- An LSP that fails the checksum is dropped. A copy of our own LSP with a higher sequence number makes NOS re-originate above it; a copy NOS does not originate is purged. A purge keeps the Purge Originator TLV (RFC 6232) and stays 60 s.

## Configuration reference

| Path | Meaning |
|---|---|
| `isis instance <name> net` | The NET, `area.system-id.00` |
| `isis instance <name> is-type` | `level-1`, `level-2`, `level-1-2` (default) |
| `isis instance <name> hostname` | Dynamic hostname, RFC 5301 |
| `isis instance <name> metric-style` | `wide` |
| `isis instance <name> overload` | Set the overload bit |
| `isis instance <name> leak-level-2-into-level-1` | RFC 5302 leaking of level-2 routes into level 1 (off by default) |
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
| `routing-table <name> redistribute ... to isis` | Redistribution into the instance; the rule's `metric` is the prefix metric (default 0) |

`nos-provision` takes the same settings as `--isis-instance`, `--isis-net`, `--isis-type`, `--isis-hostname`, `--isis-overload`, `--isis-profile`, `--isis-circuit-type`, `--isis-network-type`, `--isis-metric`, `--isis-hello-interval`, `--isis-hello-multiplier`, `--isis-priority`, `--isis-passive`, `--isis-no-padding`, `--isis-leak-l2-into-l1`, `--isis-loopback` (the profile also joins the table's loopback), `--redistribute-to-isis` and `--distance-isis`.

## Show commands and REST

| CLI | REST |
|---|---|
| `show isis neighbor` | `GET /v1/isis/neighbors` |
| `show isis interface` | `GET /v1/isis/interfaces` |
| (REST only) | `GET /v1/isis/database`, `GET /v1/isis/routes` |

A database row has the LSP ID, level, sequence number, checksum and remaining lifetime. A route row has the prefix, level, metric and next hops. `show route` lists the installed routes with source `isis`.

A neighbour row has the system ID, hostname, interface, level, state (`Down`, `Initializing`, `Up`), SNPA, hold time, area addresses, priority, the three-way state and the neighbour's IPv4 and IPv6 addresses. A circuit row has the circuit type, link type, state, DIS per level, metrics, the adjacency count and the counters `padded_hellos` and `oversize_dropped`.

## Verification notes

`nos-e2e` group `isis` runs FRR `isisd` against NOS on a docker network and on a veth: all level combinations, DIS in both directions, area mismatch, padding, the three-way handshake and the hold timer. `isis-frr-routes` and `isis-frr-lsp` prove the routes and the LSP handling against FRR: ECMP over a LAN and a veth, IPv4 and IPv6, levels, FRR's narrow metrics, the distance, redistribution, the overload bit and FRR's restart. Route leaking, the attached bit and the transit rule of the overload bit are covered by unit tests only: one FRR is one system. The multicast groups `01:80:C2:00:00:14`, `01:80:C2:00:00:15` and `09:00:2B:00:00:05` are the ones FRR uses; a Linux bridge forwards them. See [e2e phases](../e2e-phases.md).
