# IS-IS

IS-IS (ISO 10589, RFC 1195) is a link-state routing protocol. NOS forms IS-IS adjacencies with other routers on LAN and point-to-point links, at level 1, level 2 or both, builds the link-state database, floods it, runs the SPF and installs the routes. It also does authentication, BFD, graceful restart, IPv6 multi-topology, segment routing and loop-free alternates.

- [What works today](#what-works-today)
- [Common operations](#common-operations)
- [How adjacencies behave](#how-adjacencies-behave)
- [Authentication](#authentication)
- [BFD](#bfd)
- [Graceful restart](#graceful-restart)
- [IPv6 multi-topology](#ipv6-multi-topology)
- [Segment routing](#segment-routing)
- [Flexible algorithms](#flexible-algorithms)
- [Loop-free alternates](#loop-free-alternates)
- [TI-LFA](#ti-lfa)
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

## Authentication

RFC 5304 (HMAC-MD5) and RFC 5310 (HMAC-SHA-1, -224, -256, -384, -512). Three scopes, each a list of keys:

- `isis instance <name> area-authentication`: level-1 LSPs, CSNPs and PSNPs.
- `isis instance <name> domain-authentication`: level-2 LSPs, CSNPs and PSNPs.
- `isis profile <name> hello-authentication`: the hellos of the circuit.

```
set admin key isis-md5 secret s3cret
set isis profile p2p hello-authentication key 1 algorithm hmac-md5 key isis-md5 current
set isis instance core area-authentication key 1 algorithm hmac-sha256 key isis-md5 current
commit
```

- The secret is an `admin key` label; it never shows in `show config`, REST or logs.
- Exactly one key per scope is `current`: it signs what NOS sends. Every key of the scope is accepted on receive, so to roll a key: add the new key, move `current` when every router has it, delete the old key.
- The key id is on the wire for SHA only. For MD5 every MD5 key of the scope is tried.
- `send-only`: NOS signs, but accepts PDUs with no or a bad signature. Use it while you add keys router by router.
- A PDU that fails the check is dropped and counted: hellos in `auth_failures` of `show isis interface`, LSPs and SNPs in `auth_failures_level_1`/`_level_2` of `GET /v1/isis/status`. The log line `isis authentication failed` (with `pdu`, `level`, `interface`, `reason`) comes at most once per minute per scope and reason.
- With authentication on, a purge must carry the authentication TLV and nothing else but the Purge Originator and the hostname TLVs.
- A key whose admin secret cannot be found turns the scope off on the wire: NOS drops what it receives in that scope and sends nothing (`isis authentication key unavailable`).
- FRR: `isis password md5 <pw>` on the circuit, `area-password md5 <pw> authenticate snp validate` and `domain-password md5 <pw> authenticate snp validate` (FRR does not sign SNPs without `authenticate snp`). FRR `isisd` has no HMAC-SHA.

## BFD

`set isis profile <name> bfd-profile <bfd-profile>` runs BFD to each neighbour of the circuit (RFC 6213), one session per address family (IPv4 from the neighbour's interface address, IPv6 from its link-local address).

- NOS sends the BFD-Enabled TLV (148) in its hellos. When both ends send it for a common address family, the adjacency waits for the BFD session before it comes Up (`isis adjacency waiting for bfd`).
- A BFD session going down brings the adjacency down at once (`isis adjacency down: bfd session down`), without waiting for the hold time. This also works with a neighbour that sends no TLV 148 (FRR does not).
- Adding BFD to an Up adjacency does not drop it. During a neighbour's graceful restart a BFD failure is ignored.
- `bfd` in `show isis neighbor`: `waiting`, `up`, `down`, or empty when BFD does not apply.

## Graceful restart

RFC 8706. `set isis instance <name> graceful-restart mode helper|restarter|off`; the default is `helper`.

- `helper`: when a neighbour restarts (Restart TLV with RR or PR), NOS keeps the adjacency and its routes, answers with RA and the remaining time, and sends a CSNP. `restart_hold_secs` in `show isis neighbor` shows the time left. Log: `isis graceful restart: helping neighbor`.
- `restarter`: NOS also restarts gracefully itself. A stop by SIGTERM is a planned restart (PR is sent before exit); a crash is an unplanned one. The respawned daemon asks its neighbours for help (RR), does not change routes in `nos-ribd` until its database is synchronized (T2) and floods its own LSPs with the overload bit if T3 expires. A router without saved state starts with SA set and the overload bit until T2 ends.
- Timers: `t1` (default 3 s), `t2` (default 60 s), `hold-time` (planned restart, default 60 s).
- State: `GET /v1/isis/status` (`restart_mode`, `restart_state` `normal`/`restarting`/`starting`, T2 and T3 time left). Logs: `isis graceful restart: started` (`planned`, `state`), `done` (`level`, `synced`), `finished`.
- `nos-watchdogd` stops daemons with SIGINT, which is never a graceful restart. The restart marker is `/var/lib/nos/isisd/<instance>.gr`.
- FRR `isisd` has no graceful restart, so it neither helps NOS nor asks for help.
- `off`: the Restart TLV is neither sent nor honoured. In the other modes every hello carries it.

## IPv6 multi-topology

RFC 5120. `set isis instance <name> multi-topology ipv6` routes IPv6 in topology 2 (MT 2).

- Hellos list MT 0 and MT 2 (TLV 229). IPv6 prefixes go in TLV 237 and the MT 2 neighbours in TLV 222; IPv4 is unchanged.
- The IPv6 SPF uses only the links in MT 2. `set isis profile <name> multi-topology-ipv6 disabled` keeps a circuit in MT 0 only: no IPv6 route crosses it.
- On a point-to-point link with no common topology the adjacency does not form (`isis mt: no common topology`). A LAN adjacency forms anyway.
- MT 2 routes go to the normal IPv6 table. The overload and attached bits of MT 2 are in TLV 229.
- `topologies` in `show isis neighbor` and in `GET /v1/isis/status`.
- FRR: `topology ipv6-unicast` under `router isis`.

## Segment routing

RFC 8667 with the MPLS dataplane ([segment routing architecture](../architecture/segment-routing.md)).

```
set isis instance core segment-routing enabled
set isis instance core segment-routing srgb start 16000
set isis instance core segment-routing srgb range 8000
set isis instance core segment-routing prefix-sid 10.255.0.1/32 index 1
commit
```

- NOS advertises its SRGB, the SR algorithm 0 and the [flexible algorithms](#flexible-algorithms) it takes part in, in the Router Capability TLV (242), a Prefix-SID (N flag) on each configured /32 or /128 that it advertises (put the loopback in IS-IS), and an Adj-SID per adjacency (two per neighbour: IPv4 and IPv6, dynamic labels from 24000; one LAN-Adj-SID per LAN neighbour).
- `no-php` sets the P flag (the previous hop keeps the label); `explicit-null` (with `no-php`) asks for explicit null.
- NOS pushes the label of the destination's Prefix-SID in each next hop's SRGB, installs the MPLS entries of every SID and of its Adj-SIDs, and removes them when segment routing is off.
- When two routers claim one prefix with different SIDs, or one SID for two prefixes, the lowest system ID wins (`isis prefix-sid conflict`).
- Give OSPF and IS-IS different SRGB ranges: one label has one owner, the first wins.
- Limits: the first SRGB range only, no SR Local Block, no mapping server. [SRv6](srv6.md) is separate and works without `segment-routing enabled`: Capabilities, locators, `End` and `End.X` SIDs (RFC 9352). `show isis segment-routing` lists them. A locator of a flexible algorithm needs that algorithm in `segment-routing`.
- `show isis segment-routing` and `GET /v1/isis/segment-routing` list every SRGB, Prefix-SID and Adj-SID, the algorithms of each router, the flexible algorithm definitions and their Prefix-SIDs, per level. `labels` in `GET /v1/isis/routes` shows the stack per next hop (`implicit-null` for PHP).
- FRR: `segment-routing on`, `segment-routing global-block 16000 23999`, `segment-routing prefix <lo>/32 index <n> [no-php-flag]`.

## Flexible algorithms

A flexible algorithm (RFC 9350) computes its own paths over a pruned topology, for traffic that must avoid some links or follow another metric. Every router that takes part configures the algorithm number (128 to 255), at least one advertises its definition, and each destination has a Prefix-SID of the algorithm.

```
set isis instance core segment-routing flex-algorithm 128 advertise-definition
set isis instance core segment-routing flex-algorithm 128 exclude-admin-groups 1
set isis instance core segment-routing prefix-sid 10.255.0.1/32 flex-sid 128 index 101
set isis profile p2p admin-groups 1
commit
```

- **Definition.** `metric-type igp|delay|te` (default `igp`), `priority` (default 128), `exclude-admin-groups`, `include-any-admin-groups`, `include-all-admin-groups` (bits 0 to 31). It goes in the Router Capability TLV, level scope: a definition counts in the levels it is flooded in, and NOS does not copy it from level 2 to level 1.
- **Which definition wins.** Per level, among the routers reachable in algorithm 0: the highest priority, then the highest system ID. The router that defines the algorithm does not have to take part in it.
- **No valid definition.** A router takes part, and advertises the algorithm, only in a level with a winning definition it supports. A calculation type other than 0, an SRLG exclusion, any flag or an unknown sub-TLV is not supported. Logs: `isis flex-algo participating` (`level`, `algorithm`, `fad_router`) and `isis flex-algo stopped` (`reason` `no-fad`, `unsupported-fad` or `removed`).
- **Link attributes.** On the profile: `admin-groups` (bits 0 to 31), `te-metric` (0 to 16777215) and `delay` (microseconds). They go in an Application-Specific Link Attributes sub-TLV (RFC 8919) for the flexible algorithms only; a change does not restart the circuit. Only the end that sends into the link counts (RFC 9917 section 3), so a group on one end affects one direction. A link without the metric the definition asks for is not used.
- **Links at the maximum metric** (16777215) are not used by an algorithm with metric type `igp` (RFC 5305 section 3). With `te` or `delay` the IS-IS metric has no effect. So a maximum metric alone does not move the traffic of a `te` or `delay` algorithm away from a router: also remove `te-metric` or `delay` from the profiles of its links. A router that is reachable only over links at the maximum metric is not reachable in algorithm 0: its definition and its Prefix-SIDs do not count.
- LAN circuits are part of the topology. The overload bit keeps its meaning: no transit. IPv6 uses MT 2 when [multi-topology](#ipv6-multi-topology) is on.
- **Forwarding.** A flexible route is an MPLS entry only, no IP route. Steer traffic into the label yourself (an `encap mpls` route).
- **Prefix-SIDs.** Indexes are unique across all algorithms: one SRGB serves all. A flexible Prefix-SID is not copied between levels.
- **Measured delay.** `delay-measurement enable` on the profile advertises the delay that a [STAMP](stamp.md) session measures; the static `delay` is then the value before the first result and after the measurement stops.
- Not supported: per-algorithm prefix metrics (the M flag), SRLG exclusion, a backup for an algorithm other than 0.
- FRR: `flex-algo 128` under `router isis` (`advertise-definition`, `affinity exclude-any <name>`, `priority`, `dataplane sr-mpls`), `segment-routing prefix <lo>/32 algorithm 128 index <n>`, `affinity-map <name> bit-position <n>` and `link-params` with `affinity <name>` on the interface. FRR 10.7.1 runs flexible algorithms in level 1 only (in level 2 it never finds a definition), and it advertises the `te` and `delay` metric types but disables an algorithm that uses them.

## Loop-free alternates

`set isis instance <name> lfa` (RFC 5286) gives each route with one next hop a backup next hop that does not loop back. `nos-ribd` installs it as a second route with a higher metric, so traffic moves to it as soon as the primary link fails, before the SPF runs.

- Works on point-to-point and LAN links, IPv4 and IPv6. No backup for a route with ECMP, through an overloaded neighbour or over a link at the maximum metric. Link protection only.
- `remote-lfa` (RFC 7490, with `lfa`): when no direct backup exists, NOS tunnels to a PQ node. IPv4, point-to-point links only.
  - Without segment routing: IP-in-IP to the PQ node's loopback. Every router of the level needs `remote-lfa`, because only then does it decapsulate (`rlfa<table-id>` device).
  - With `segment-routing enabled`: the backup pushes the PQ node's Prefix-SID label, no IP-in-IP. Every router of the level needs segment routing. A PQ node without a Prefix-SID gives no backup (`isis remote lfa: pq node has no prefix-sid`).
- `backup` in `GET /v1/isis/routes`: `<address> dev <interface>`, with `labels <n>` for an SR tunnel, or `tunnel <pq-node>`.
- An MPLS transit entry has no backup (the kernel has one route per label). A broadcast backup is proven by unit tests only.

## TI-LFA

TI-LFA (RFC 9855) gives a route a backup along the path the network takes after a failure, as a stack of up to 6 segment routing labels, so it also covers rings where no loop-free alternate and no PQ node exists. It needs segment routing on every router of the level, not `lfa`.

```
set isis instance core ti-lfa link
commit
```

- `link` protects the link to the next hop. `node` also avoids the neighbour router where a path does, and protects the link where none does.
- A TI-LFA backup replaces the loop-free alternate and the remote LFA of its route; where TI-LFA finds none, those stay.
- Protected routes: every IPv4 and IPv6 route with one next hop, with or without a Prefix-SID. The labels are the IPv4 SIDs for IPv4 and the IPv6 SIDs for IPv6 (of MT 2 with multi-topology), with no fallback to the other family, so give each router a Prefix-SID for each family that you want to protect.
- On a broadcast circuit the repair first avoids the whole LAN; where no path does, it avoids only this router's interface to it.
- `srlg <number>` on a profile (a list) puts its circuits in a shared risk link group. A repair avoids the other local circuits that share a group with the primary; where no path does, it protects the link alone. The list is local, it is not advertised.
- `backup` in `GET /v1/isis/routes`: `<address> dev <interface> labels <n>/<n>`.
- Limits:
  - One route computation searches repairs for about 0.3 s at most, all levels and topologies together (about 2000 routers). Past that, the remaining routes keep their loop-free alternate or have no backup; the log says `isis ti-lfa search limit reached` once, and `isis ti-lfa searches all routes again` when it ends.
  - A prefix that several routers of the level advertise gets no TI-LFA backup; it keeps the plain loop-free alternate.
  - A repair never crosses a level.
  - A Prefix-SID with the P or E flag is not used as a repair segment.
  - A labelled packet in transit is not protected, and there is no backup for a flexible algorithm and no microloop avoidance.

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
| `isis instance <name> area-authentication`, `domain-authentication` | Level-1 / level-2 LSP and SNP keys: `key <id> algorithm <alg> key <admin-key> [current]`, `send-only` |
| `isis instance <name> graceful-restart` | `mode helper|restarter|off`, `t1`, `t2`, `hold-time` |
| `isis instance <name> multi-topology ipv6` | IPv6 in MT 2 |
| `isis instance <name> segment-routing` | `enabled`, `srgb start`, `srgb range`, `prefix-sid <prefix> index <n> [no-php] [explicit-null]`, `prefix-sid <prefix> flex-sid <algorithm> index <n>`, `flex-algorithm <128-255> [metric-type igp\|delay\|te] [priority <n>] [advertise-definition] [exclude-admin-groups <g>] [include-any-admin-groups <g>] [include-all-admin-groups <g>]` |
| `isis instance <name> lfa`, `remote-lfa` | Loop-free alternates, remote LFA |
| `isis instance <name> ti-lfa` | `link` or `node`; off by default; needs `segment-routing enabled` |
| `isis profile <name> admin-groups`, `te-metric`, `delay`, `delay-measurement` | Link attributes of the flexible algorithms |
| `isis profile <name> srlg` | Shared risk link groups for TI-LFA (local) |
| `isis profile <name> hello-authentication` | Hello keys, same form as `area-authentication` |
| `isis profile <name> bfd-profile` | BFD for the circuit's adjacencies |
| `isis profile <name> multi-topology-ipv6` | `enabled` (default) or `disabled` |

`nos-provision` takes the same settings as `--isis-instance`, `--isis-net`, `--isis-type`, `--isis-hostname`, `--isis-overload`, `--isis-profile`, `--isis-circuit-type`, `--isis-network-type`, `--isis-metric`, `--isis-hello-interval`, `--isis-hello-multiplier`, `--isis-priority`, `--isis-passive`, `--isis-no-padding`, `--isis-leak-l2-into-l1`, `--isis-loopback` (the profile also joins the table's loopback), `--redistribute-to-isis`, `--distance-isis`, `--isis-lsp-key <alg>:<admin-key>` (area and domain, key id 1), `--isis-hello-key <alg>:<admin-key>`, `--isis-bfd-profile`, `--isis-graceful-restart <mode>`, `--isis-multi-topology`, `--isis-srgb <start>:<range>`, `--isis-prefix-sid <prefix>=<index>`, `--isis-lfa`, `--isis-remote-lfa`, `--isis-ti-lfa link|node|off`, `--isis-flex-algorithm 128,igp|delay|te,priority=N,advertise,exclude=G+G,include-any=G+G,include-all=G+G`, `--isis-flex-sid <prefix>=<algorithm>:<index>`, `--isis-admin-groups G+G`, `--isis-te-metric`, `--isis-delay` and `--isis-srlg N+N`.

## Show commands and REST

| CLI | REST |
|---|---|
| `show isis neighbor` | `GET /v1/isis/neighbors` |
| `show isis interface` | `GET /v1/isis/interfaces` |
| `show isis segment-routing` | `GET /v1/isis/segment-routing` |
| (REST only) | `GET /v1/isis/database`, `GET /v1/isis/routes`, `GET /v1/isis/status` |

A database row has the LSP ID, level, sequence number, checksum and remaining lifetime. A route row has the prefix, level, metric and next hops. `show route` lists the installed routes with source `isis`.

To send the IS-IS topology to a controller, see [BGP-LS](bgp.md#bgp-ls-export-the-igp-topology-rfc-9552). For that, the LSPs always have the link address sub-TLVs (6 and 8, 12 and 13, or the link identifiers 4 when there is no address).

A neighbour row has the system ID, hostname, interface, level, state (`Down`, `Initializing`, `Up`), SNPA, hold time, area addresses, priority, the three-way state, the neighbour's IPv4 and IPv6 addresses, `bfd`, `topologies` and `restart_hold_secs`. A circuit row has the circuit type, link type, state, DIS per level, metrics, the adjacency count and the counters `padded_hellos`, `oversize_dropped` and `auth_failures`. A route row also has `labels` and `backup`. The status has the restart mode, state and timers, the per-level authentication failures and the topologies.

## Verification notes

`nos-e2e` group `isis-ext` proves against FRR 10.7.1: MD5 authentication and key rollover, BFD teardown for IPv4 and IPv6, graceful restart of NOS (restarter side), multi-topology, and segment routing at level 2 (Prefix-SIDs, Adj-SIDs, labelled forwarding, the lowest-system-ID conflict rule, SR off). It proves LFA, remote LFA by IP-in-IP, remote LFA by SR tunnel and TI-LFA (IPv4 and IPv6 in MT 2, a broadcast and a point-to-point primary) on rings of NOS routers. In group `isis`, `isis-flex-algo-frr` proves a flexible algorithm with FRR as one of four routers, in level 1: the same definition wins and both compute the same paths. The `te` and `delay` metrics, node protection and SRLG are covered by unit tests only. FRR has no HMAC-SHA, sends no BFD-Enabled TLV and has no IS-IS graceful restart, so HMAC-SHA, the RFC 6213 gate and the helper side are covered by unit tests only. The SR phase runs level 2 only: FRR mishandles its own Prefix-SID when NOS re-advertises it from level 1 into level 2. Group `isis` runs FRR `isisd` against NOS on a docker network and on a veth: all level combinations, DIS in both directions, area mismatch, padding, the three-way handshake and the hold timer. `isis-frr-routes` and `isis-frr-lsp` prove the routes and the LSP handling against FRR: ECMP over a LAN and a veth, IPv4 and IPv6, levels, FRR's narrow metrics, the distance, redistribution, the overload bit and FRR's restart. Route leaking, the attached bit and the transit rule of the overload bit are covered by unit tests only: one FRR is one system. The multicast groups `01:80:C2:00:00:14`, `01:80:C2:00:00:15` and `09:00:2B:00:00:05` are the ones FRR uses; a Linux bridge forwards them. See [e2e phases](../e2e-phases.md).
