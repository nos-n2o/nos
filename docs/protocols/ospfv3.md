# OSPFv3

OSPFv3 (RFC 5340) is OSPF for IPv6. It works like [OSPFv2](ospf.md) and is configured the same way: an instance in a routing table, areas, profiles, and profiles attached to links. This page covers what is different and what is not supported yet; read the [OSPF page](ospf.md) first.

- [How OSPFv3 is configured](#how-ospfv3-is-configured)
- [Common operations](#common-operations)
  - [Run OSPFv3 between two routers](#run-ospfv3-between-two-routers)
  - [Check neighbours, the LSDB and routes](#check-neighbours-the-lsdb-and-routes)
  - [Advertise a LAN without speaking OSPFv3](#advertise-a-lan-without-speaking-ospfv3)
  - [Advertise a loopback](#advertise-a-loopback)
  - [Authenticate a link (RFC 7166)](#authenticate-a-link-rfc-7166)
  - [Set the instance ID](#set-the-instance-id)
  - [Run several instances on one link](#run-several-instances-on-one-link)
  - [Use extended LSAs (RFC 8362)](#use-extended-lsas-rfc-8362)
  - [Use sparse mode (RFC 8362 §3)](#use-sparse-mode-rfc-8362-3)
  - [Run segment routing (RFC 8666)](#run-segment-routing-rfc-8666)
  - [Protect any link with TI-LFA](#protect-any-link-with-ti-lfa)
  - [Run a flexible algorithm (RFC 9350)](#run-a-flexible-algorithm-rfc-9350)
  - [Restart without dropping routes (RFC 5187)](#restart-without-dropping-routes-rfc-5187)
  - [Redistribute static routes (ASBR)](#redistribute-static-routes-asbr)
  - [Add a second area (ABR)](#add-a-second-area-abr)
- [Features and behaviour](#features-and-behaviour)
- [Not supported yet](#not-supported-yet)
- [Configuration reference](#configuration-reference)

As on the OSPF page, the CLI sessions run on router-a and the REST calls make the same change on router-b (`B=https://10.50.0.3:8080`, with a certificate from router-b). As on that page, the commands and paths match what the router accepts and follow configurations the end-to-end tests run, but sample outputs are not reproduced here yet.

## How OSPFv3 is configured

The model is the same as OSPFv2's, with `ospfv3` in place of `ospf` in every command and path:

- an **instance**, `ospfv3 instance <name>`, with a router ID (a dotted quad, as in OSPFv2) and linked to one routing table with `set routing-table <table> ospfv3-instance <name>`;
- **areas**, `area <area-id>`, inside it;
- **profiles**, `profile <name>`, inside an area, holding the per-link settings;
- a profile **attached** to a subinterface (`set interface eth0 ospfv3 <profile>`), a loopback (`set interface loopback-<table> ospfv3 <profile>`) or a broadcast domain (`set ospfv3 <profile>` inside `edit broadcast domain <name>`). The attach point must have `routing-table` set.

OSPFv2 and OSPFv3 are independent. One routing table can have both an `ospf-instance` and several `ospfv3-instance`s (each `nos-ospfv3d` pushes its own routes and gets its own redistribution feed; `nos-ribd` keeps them apart, #1277), and one link can carry both an `ospf` and an `ospfv3` profile. OSPFv3 profile names are unique among OSPFv3 profiles, separately from OSPFv2's.

Prefix options (RFC 5340 A.4.1.1):

- a loopback `/128` is advertised with the LA bit (a host address of this router);
- a prefix a neighbor advertises with the NU bit is not routed to, nor summarized into other areas;
- the P and DN bits are never set.
- a bad LSA inside a Link State Update (wrong checksum or unparseable body) is discarded alone: the other LSAs of the packet are processed and acked, the sender retransmits only the bad one, and the daemon logs `lsu: discarded LSAs that failed to decode` (rate limited); an LSA header whose length cannot be framed still drops the whole packet.

A link (a subinterface or a broadcast domain) with no global IPv6 address still runs: the Hellos and the adjacency use the link-local address, and no prefix is advertised for it (an `ipv4-unicast` instance still needs an IPv4 address). Neighbours talk over IPv6 link-local addresses, which the kernel creates for every interface, so the next hops of OSPFv3 routes are link-local addresses.

Routes are recomputed right away on every LSDB change and pushed to the routing table, with the same timing notes as OSPFv2 (see "Shortest paths and costs" in `ospf.md`). A link's cost is its profile `cost` when set, else derived from the link speed like OSPFv2 (`reference-bandwidth`, default 10 Gbit/s).

How the OSPFv3 implementation works internally is described in [OSPFv3 internals](../internals/ospfv3.md).

## Common operations

### Run OSPFv3 between two routers

This gives `eth0.0` an IPv6 address, creates instance `v3` with profile `p6` in the backbone, links it to `rt1` and attaches it to `eth0.0`:

```
configure v3
set interface eth0 address 2001:db8:1::1/64
edit ospfv3 instance v3
set router-id 1.1.1.1
edit area 0.0.0.0
edit profile p6
top
set routing-table rt1 ospfv3-instance v3
set interface eth0 ospfv3 p6
commit
```

The same on router-b over REST, with router ID 2.2.2.2 and address 2001:db8:1::2/64:

```sh
$C -X POST $B/v1/transactions/v3
$C -X PUT -H 'Content-Type: application/json' -d '{"address":"2001:db8:1::2/64","label":null}' \
  $B/v1/transactions/v3/interface/eth0/subinterface/0/address/2001:db8:1::2%2F64
$C -X PUT -H 'Content-Type: application/json' \
  -d '{"name":"v3","router_id":"2.2.2.2","areas":[{"area_id":"0.0.0.0","profiles":[{"name":"p6"}]}]}' \
  $B/v1/transactions/v3/ospfv3-instance/v3
$C -X PUT -H 'Content-Type: application/json' -d '"v3"' $B/v1/transactions/v3/routing-table/rt1/ospfv3-instance
$C -X PUT -H 'Content-Type: application/json' -d '["p6"]' $B/v1/transactions/v3/interface/eth0/subinterface/0/ospfv3-profile
$C -X POST $B/v1/transactions/v3/commit
```

### Check neighbours, the LSDB and routes

`show ospfv3 route` (`GET /v1/ospfv3/routes`, #1453) prints the computed routes like `show ospf route`, with IPv6 prefixes and link-local next hops. `show ospfv3 neigh`, `show ospfv3 interface` and `show ospfv3 database` work like their OSPF counterparts (`GET /v1/ospfv3/neighbors`, `GET /v1/ospfv3/interfaces` and `GET /v1/ospfv3/database` over REST). `show ospfv3 interface` shows the link-local address and the Interface ID (`if-id`) instead of the IPv4 address; the advertised prefixes are in the detail view:

```
show ospfv3 neigh                    (also: neighbor, neighbors)
show ospfv3 interface                (also: interfaces)
show ospfv3 route
show ospfv3 database
show ospfv3 database link 1.1.1.1
```

`show ospfv3 interface` shows the same counters as `show ospf interface` in its detail view (`lsu-floods`, `lsas-flooded`; `GET /v1/ospfv3/interfaces`).

`show ospfv3` (also `show ospfv3 instance`, `GET /v1/ospfv3/instance`) prints the same instance summary as `show ospf` (router ID, ABR/ASBR, SPF counters, one row per area); an area's `lsa_count` counts its area database only (no link-local or AS-scope LSAs).

The `Type` column shows the LS type's name (an unknown code shows as `0x....`). `show ospfv3 database <type> [<adv-router>]` filters by name, number or `0x` hex code, and by advertising router. The codes are OSPFv3's LS type codes (RFC 5340 and RFC 8362): `0x2001` router, `0x2002` network, `0x2003` inter-area prefix, `0x2004` inter-area router, `0x4005` AS-external, `0x0008` link, `0x2009` intra-area prefix, and, in extended mode, `0xa021` E-Router, `0xa022` E-Network, `0xa023` E-Inter-Area-Prefix, `0xa024` E-Inter-Area-Router, `0xc025` E-AS-External, `0x8028` E-Link and `0xa029` E-Intra-Area-Prefix. Link LSAs are only valid on their own link, so the `Link` column shows which link each one belongs to. `Info` shows a router LSA's `B`/`E`/`V` flags and virtual links. AS-external LSAs belong to no area; they are listed under area `0.0.0.0`.

### Advertise a LAN without speaking OSPFv3

A passive profile advertises an attach point's IPv6 prefix (Intra-Area-Prefix-LSA) but sends no Hello and forms no adjacency, for a LAN with only hosts on it.

- `set … profile <p> passive enable` on the profile, then attach it to the subinterface or broadcast domain as usual; `delete passive` makes the link live again without restarting the instance.
- It cannot be combined with `crypto-key` or `bfd`: a commit with both is rejected.
- A down kernel device removes the prefix, like a live link. The prefix's area counts toward the ABR rule.
- `nos-ospfv3d` logs `ospfv3 passive interface advertised attach_point=<name>`.

### Advertise a loopback

```
configure v3lo
edit interface loopback-rt1
set routing-table rt1
set address 2001:db8:2::1/128
set ospfv3 p6
commit
```

Router-b learns the loopback with router-a's link-local address as the next hop:


```
$C $B/v1/routes/rt1/2001:db8:2::1     (on router-b)
```

The REST equivalent on router-b adds an address to its loopback and attaches the profile:

```sh
$C -X POST $B/v1/transactions/v3lo
$C -X PUT -H 'Content-Type: application/json' -d '{"address":"2001:db8:4::1/128","label":null}' \
  $B/v1/transactions/v3lo/interface/loopback-rt1/address/2001:db8:4::1%2F128
$C -X PUT -H 'Content-Type: application/json' -d '["p6"]' $B/v1/transactions/v3lo/interface/loopback-rt1/ospfv3-profile
$C -X POST $B/v1/transactions/v3lo/commit
```

### Authenticate a link (RFC 7166)

OSPFv3 authenticates with an authentication trailer appended to each packet. The commands are the same as OSPFv2's crypto keys, with two differences: only the HMAC-SHA algorithms are accepted (no `md5`, and no simple password), and the key ID is the RFC 7166 security association ID, from 0 to 65535. As in OSPFv2, the key names the label of an admin key (`set admin key <label> secret <value>`) rather than holding the secret, and setting the same label to a new value on both routers restarts the link with the new secret. Rolling to a new key works the same way as in OSPFv2: add it, make it current, delete the old one.

```
configure v3auth
set admin key ospfv3-p6-key300 secret v3-secret
edit ospfv3 instance v3 area 0.0.0.0 profile p6
set crypto-key 300 hmac-sha256 ospfv3-p6-key300
set crypto-key 300 current
commit
```

Over REST, `auth` is the list of keys itself, without the `Crypto` wrapper OSPFv2 uses:

```sh
$C -X POST $B/v1/transactions/v3auth
$C -X PUT -H 'Content-Type: application/json' \
  -d '[{"key_id":300,"algorithm":"HmacSha256","key":"ospfv3-p6-key300","is_current":true}]' \
  $B/v1/transactions/v3auth/ospfv3-instance/v3/area/0.0.0.0/profile/p6/auth
$C -X POST $B/v1/transactions/v3auth/commit
```

There is no equivalent of OSPFv2's `extended-sequence-numbers`.

### Set the instance ID

Every OSPFv3 packet carries an instance ID (RFC 5340 §A.3.1). A router drops packets whose instance ID differs from the one on its link, so both ends of a link must use the same value. The default is 0.

```
configure v3iid
set ospfv3 instance v3 area 0.0.0.0 profile p6 instance-id 1
commit
```

```sh
$C -X POST $B/v1/transactions/v3iid
$C -X PUT -H 'Content-Type: application/json' -d '1' $B/v1/transactions/v3iid/ospfv3-instance/v3/area/0.0.0.0/profile/p6/instance-id
$C -X POST $B/v1/transactions/v3iid/commit
```

- The range is 0 to 31 (IPv6 unicast) or 64 to 95 (IPv4 unicast), RFC 5838 §2.1; the instance's address family decides which (next section).
- Changing it restarts the link's adjacencies.
- A dropped packet is logged at debug level only (`ospfv3 packet instance id mismatch, dropping`, with `received` and `expected`). If a neighbour never shows up in `show ospfv3 neigh`, compare both ends' instance IDs.
- `delete ospfv3 instance v3 area 0.0.0.0 profile p6 instance-id` goes back to 0.

### Run several instances on one link

One link can run several OSPFv3 instances (RFC 5838), for example an IPv6 and an IPv4 address family, or two independent IPv6 topologies. Each instance is its own `nos-ospfv3d` process.

```
set ospfv3 instance v3b router-id 9.9.9.20
set ospfv3 instance v3b area 0.0.0.0 profile p2 instance-id 1
set routing-table rt1 ospfv3-instance v3b
set interface eth0 ospfv3 p2
commit
```

- The attach point (`interface`, `broadcast-domain`) lists one profile per instance: `set interface eth0 ospfv3 p1` and `set interface eth0 ospfv3 p2` side by side. `delete interface eth0 ospfv3 p2` detaches one.
- The routing table claims every instance (`set routing-table rt1 ospfv3-instance <name>` once per instance); each needs its own router ID, and every router on the link must run the same instance IDs.
- The effective Instance IDs on one attach point must differ (commit refuses a duplicate). An `ipv4-unicast` instance uses 64 to 95, an IPv6 one 0 to 31.
- Each daemon drops the other instances' packets by Instance ID before authentication, so a shared link raises no authentication failures.
- A static-route redistribution feeds every claimed instance. The rule's `instance` field (one instance only) is set through the config ops only; the CLI and REST address a rule by target alone.
- Each instance pushes its own routes to `nos-ribd`, which keeps them apart: one instance's recomputation never withdraws another's routes. Releasing an instance from the table drops the rules naming it.
- Verified by `nos-e2e ospfv3-instance-id`.

### Choose the address family (RFC 5838)

```
configure v3af
set ospfv3 instance v3 address-family ipv4-unicast
set ospfv3 instance v3 area 0.0.0.0 profile p6 instance-id 64
commit
```

- `ipv6-unicast` is the default; `delete ospfv3 instance v3 address-family` goes back to it.
- Every profile's instance ID must lie in the family's range (0-31 or 64-95), so an `ipv4-unicast` instance needs an explicit `instance-id` on each profile; the commit fails otherwise.
- An `ipv4-unicast` instance sets the AF-bit in its Hellos, DBDs and LSAs and discards a Hello without it (`dropping ospfv3 hello without af-bit`). The base IPv6 family sets no AF-bit and accepts either, for compatibility.
- An `ipv4-unicast` instance advertises and routes IPv4: the attach point needs an IPv4 address (the first IPv4 address of the interface or loopback is the one used), the packets still travel over IPv6 link-local, and `nos-ribd` receives IPv4 routes with IPv4 next hops (the neighbour's IPv4 address from its Link-LSA, RFC 5838 §2.5).
- `redistribute ... to ospfv3` feeds an `ipv4-unicast` instance IPv4 prefixes only and an `ipv6-unicast` one IPv6 only.
- Not supported with `extended-lsa` (RFC 8362 full mode): the commit fails; `extended-lsa-sparse` works. Virtual links and the multicast address families are not supported for IPv4.

### Use extended LSAs (RFC 8362)

`set ospfv3 instance <name> extended-lsa` makes the instance originate the TLV-based extended LSAs of RFC 8362 ("full" mode) instead of the RFC 5340 ones. It also understands extended LSAs from its neighbours either way. `delete ospfv3 instance <name> extended-lsa` goes back to the RFC 5340 LSAs.

```
configure v3ext
set ospfv3 instance v3 extended-lsa
commit
```

```sh
$C -X POST $B/v1/transactions/v3ext
$C -X PUT -H 'Content-Type: application/json' -d 'true' $B/v1/transactions/v3ext/ospfv3-instance/v3/extended-lsa
$C -X POST $B/v1/transactions/v3ext/commit
```

What happens when you switch:

- The new LSAs are originated within about 2 seconds.
- The router then flushes the LSAs of the mode it left (they reach age 3600), so neighbours drop them within about 10 seconds instead of keeping them for an hour.
- `show ospfv3 database` can show the old LSAs at age 3600 for those few seconds.

RFC 8362 intends full mode to be enabled on every router of an area at once; use sparse mode (next section) when the area mixes routers with and without extended-LSA support.

### Use sparse mode (RFC 8362 §3)

`set ospfv3 instance <name> extended-lsa-sparse` keeps the RFC 5340 LSAs as the topology and prefix carriers, so full-mode and legacy-only routers in the same area still interoperate with this one. It still reads extended LSAs from full-mode neighbours and merges them into SPF; a link or prefix present in both a legacy LSA and its extended form counts once. It is mutually exclusive with `extended-lsa`: the commit is refused when both are on. `delete ospfv3 instance <name> extended-lsa-sparse` turns it off.

- NOS originates no extended LSA in sparse mode: a legacy LSA holds everything it advertises there, so the origination is the same as with both modes off. [Segment routing](#run-segment-routing-rfc-8666) needs the full mode, which carries its TLVs. Extended LSAs of this router's earlier full mode are flushed on the switch, like any mode change.
- Verified with router-a sparse, router-b full and router-c legacy-only on one bridge (`nos-e2e ospfv3-extended-lsa-sparse`).

### Use a hybrid broadcast and point-to-multipoint link (RFC 6845)

- Use it on a broadcast domain where each router pair needs its own path cost; hello, DR/BDR election and database sync stay as on a normal broadcast link.
- Set `network-type hybrid` on the profile the broadcast domain's `ospfv3` field names: `set ospfv3 instance <name> area <area-id> profile <p> network-type hybrid`.
- Every router on the segment must use it; a mixed segment still forms adjacencies but some router pairs carry no traffic.
- The DR originates no Network-LSA. Routers describe the link as point-to-point links to their neighbors, and advertise their address as a `/128` plus the link's prefix.
- A router that is not the DR lists a neighbor only once it is `Full` with the DR and the DR's Router-LSA links to that neighbor.
- A hybrid profile on a subinterface or interface, a `passive` hybrid profile, and OSPFv2 hybrid are rejected at commit.
- Check it with `show ospfv3 neighbors` (DR/BDR roles as for broadcast) and `show ospfv3 database` (no network LSA).

### Run segment routing (RFC 8666)

Segment routing lets a router push an MPLS label stack on a packet instead of relying on hop-by-hop IP lookups. OSPFv3 carries the labels as in [OSPF](ospf.md#run-segment-routing-rfc-8665): each router advertises an SRGB and a Prefix-SID (an index into it) for its loopback, and every router derives the label to reach it. It rides the [extended LSAs](#use-extended-lsas-rfc-8362), so the instance needs `extended-lsa` and the `ipv6-unicast` address family; the commit is refused otherwise.

```
configure sr
set interface eth0 mpls input
set ospfv3 instance o1 extended-lsa
set ospfv3 instance o1 segment-routing enabled
set ospfv3 instance o1 segment-routing prefix-sid 2001:db8::1/128 index 1
commit
```

- Set `mpls input` on each link a label arrives on ([Accept MPLS packets on a link](interfaces.md#accept-mpls-packets-on-a-link)). The host needs the kernel module `mpls_router`. Do not run segment routing on a link to a directly connected eBGP peer that gets labels from this router (labeled unicast or VPN routes): NOS drops every label there that it did not give to that peer ([option B](bgp.md#connect-two-ases-option-b)).
- `segment-routing enabled` originates a Router Information LSA (RFC 7770, area scope) with the SR-Algorithm (0) and SID/Label Range TLVs. The SRGB is `srgb start` (default 16000) and `srgb range` (default 8000), within labels 16 to 1048574 and clear of every `vpn label`. Use the same SRGB on every router.
- `prefix-sid <address>/128 index <n>` (optional `no-php`, `explicit-null`, which needs `no-php`) puts a Prefix-SID sub-TLV on that prefix's entry of the router's E-Intra-Area-Prefix LSA. The prefix must be one the router advertises, normally a loopback. The index is below the SRGB range and unique.
- **Other areas and other protocols.** An ABR copies the Prefix-SID of a summarized prefix into its E-Inter-Area-Prefix LSA with NP set and E clear (RFC 8666 §8), so routers in another area get a label too. An ASBR adds a configured Prefix-SID to the E-AS-External LSA of a redistributed `/128`.
- **Adj-SIDs** need no configuration: each `Full` adjacency gets a dynamic label (from 24000 up) in a sub-TLV of the E-Router-LSA's link (a LAN Adj-SID per neighbour on a broadcast link), and an ILM entry that pops it.
- **Next hops** are link-local, so every label route and ILM entry carries the outgoing interface. The explicit null label is 2.
- Over REST the SR keys are under `ospfv3-instance/o1/segment-routing`; `nos-provision --ospfv3-segment-routing on` and `--ospfv3-prefix-sid 2001:db8::1=1` set the same.

Check what the LSDB holds with `show ospfv3 segment-routing` (REST: `GET /v1/ospfv3/segment-routing`):

```
router-a> show ospfv3 segment-routing
ospfv3 instance o1:
  srgb router 1.1.1.1 range 16000-23999
  prefix-sid router 1.1.1.1 prefix 2001:db8::1/128 index 1 label 16001
  adj-sid router 1.1.1.1 neighbor-router 2.2.2.2 lan-neighbor - label 24000
```

- One `srgb` line per router that advertises one, one `prefix-sid` line per SPF-algorithm Prefix-SID (the label is that router's SRGB base plus the index), one `adj-sid` line per Adj-SID. Our own entries are included. Without any SR state the command prints `no segment routing state`.
- The router logs `ospfv3 sr capabilities received router=… algorithms=… srgb=…` once per change of a peer, and `installed mpls ilm route` for each ILM entry. The mechanism is in [segment routing](../architecture/segment-routing.md).

Limits: no binding SIDs, no mapping server (the Extended Prefix Range TLV) and no SRv6 prefix SIDs ([SRv6 locators](#advertise-an-srv6-locator-rfc-9513) are built); an IPv4-unicast instance cannot run it; loop-free alternate and remote LFA backups stay IP-only, only [TI-LFA](#protect-any-link-with-ti-lfa) pushes labels; no interoperability partner is known (FRR's `ospf6d` has no SR), so only NOS routers peer over it.

### Protect any link with TI-LFA

TI-LFA ([RFC 9855](https://www.rfc-editor.org/rfc/rfc9855)) gives a route a backup along the path the network takes after a failure, as a stack of up to 6 labels. It needs [segment routing](#run-segment-routing-rfc-8666) on every router.

```
configure tilfa
set ospfv3 instance o1 ti-lfa link
commit
```

- `link`, `node`, the precedence over the loop-free alternate and remote LFA, broadcast links and the `srlg` list of a profile work as on [OSPF](ospf.md#protect-any-link-with-ti-lfa).
- Protected routes: intra-area, one next hop, with a Prefix-SID. The backup is a link-local address and an interface.
- `show route <table>` prints `backup <address> labels [<stack>]`; `GET /v1/routes/<table>` has `backup_labels`.
- **Large networks.** One route computation searches repairs for about 0.3 s at most (areas of about 2000 routers). Past that, the remaining routes keep their loop-free alternate or have no backup; the log says `ospfv3 ti-lfa search limit reached` once, and `ospfv3 ti-lfa searches all routes again` when it ends.
- `nos-provision --ospfv3-ti-lfa link|node|off`, and on the profile `--ospfv3-srlg N+N`.

Not supported: the same as on OSPF. Verified by the `ospfv3-ti-lfa` e2e phase (link protection on a ring).

### Run a flexible algorithm (RFC 9350)

A flexible algorithm computes its own paths over a pruned topology, as on [OSPF](ospf.md#run-a-flexible-algorithm-rfc-9350). The rules are the same; the encoding follows RFC 8362: the definition is a FAD TLV in the Router Information LSA, the link attributes an Application-Specific Link Attributes sub-TLV (RFC 8920, type 11) of the E-Router-LSA's link, and the SID of an algorithm a second Prefix-SID sub-TLV on the prefix.

```
configure flex
set ospfv3 instance o1 segment-routing flex-algorithm 128 advertise-definition
set ospfv3 instance o1 segment-routing flex-algorithm 128 exclude-admin-groups 1
set ospfv3 instance o1 segment-routing prefix-sid 2001:db8::1/128 flex-sid 128 index 101
set ospfv3 instance o1 area 0.0.0.0 profile p1 admin-groups 1
commit
```

- `flex-algorithm <128..255>` makes this router take part; with `advertise-definition` it also originates the definition: `metric-type igp|delay|te`, `priority` (default 128), `exclude-admin-groups`, `include-any-admin-groups`, `include-all-admin-groups` (bits 0 to 31). The winning definition is the highest priority, then the highest router id, among the routers reachable in algorithm 0; a router with no valid definition leaves the algorithm and does not advertise it (`ospfv3 flex-algo stopped algorithm=128 reason="no-fad"`).
- On the profile, `admin-groups`, `te-metric` and `delay` (microseconds) are advertised for the flexible-algorithm application only. A direction of a link is pruned when the end that sends into it fails the definition or lacks the metric it needs. Point-to-point and broadcast links. With `delay-measurement enable` the delay is [measured by STAMP](stamp.md).
- A link at the maximum metric (65535, as a stub router advertises) stays: the last choice with metric type `igp`, no effect with `te` or `delay`. `max-metric` alone does not move the traffic of a `te` or `delay` algorithm away from a router: also remove `te-metric` or `delay` from the profiles of its links.
- A flexible route is an MPLS ILM entry only; no IP route is created. `show ospfv3 segment-routing` lists `algorithms`, `flex-algo` and `flex-sid` lines; the log has `ospfv3 flex-algo participating algorithm=128 fad_router=<id>`.
- `nos-provision --ospfv3-flex-algorithm 128,te,advertise,exclude=1`, `--ospfv3-flex-sid <address>=128:<index>`, and on the profile `--ospfv3-admin-groups`, `--ospfv3-te-metric`, `--ospfv3-delay`.

Not supported: prefix metrics per algorithm (FAPM/FAAM), SRLG exclusion, any LFA for an algorithm, ingress steering.

Verified by the `ospfv3-sr` e2e phase (which also covers [segment routing](#run-segment-routing-rfc-8666)).

### Advertise an SRv6 locator (RFC 9513)

An instance advertises the SRv6 locators of the routing tables that name it, so the PEs of an [SRv6 VPN](srv6.md) reach each other's SIDs without IS-IS or static routes. It works in legacy, sparse and full extended-LSA mode.

```
configure underlay
set routing-table underlay ospfv3-instance o1
set routing-table underlay srv6-locator loc1 prefix fc00:0:1::/48
set routing-table underlay srv6-locator loc1 block-len 32
set routing-table underlay srv6-locator loc1 node-len 16
set routing-table underlay srv6-locator loc1 end true
commit
```

- Per locator and attached area: one SRv6 Locator LSA (`0xa02a`, `show ospfv3 database` type `srv6-locator`) with route type 1, algorithm 0, metric 10 and the End SID with its SID Structure; a router prefix for the locator in the Intra-Area-Prefix-LSA; and the SRv6 Capabilities TLV in the Router Information LSA (also originated when segment routing is off).
- A receiver installs a route to the locator from either the prefix or the Locator TLV (the prefix wins when both exist), as intra-area (type 1) or inter-area (type 2). A SID learned from another router is never installed. A locator of a flexible algorithm this router takes part in is routed on that algorithm's topology; others are skipped.
- An ABR re-originates a locator into its other areas as route type 2, with the metric of its cheapest path to the locator. Types 3 and 4 (external) are copied unchanged into every non-stub area; types 5 and 6 (NSSA) are routed inside the NSSA only and never re-originated. A locator inside an `area-range` is summarized with its prefix: no Locator LSA is re-originated for it.
- Milestones in `GET /v1/events`: `ospfv3-srv6-locator-originated` (`area`, `prefix`, `route_type`, `metric`) and `ospfv3-srv6-locator-received` (`router_id`, `prefix`, `route_type`, `metric`).
- `end-x` SIDs go in the E-Router-LSA link of the adjacency (sub-TLV 31, or 32 on a LAN), so they need `extended-lsa`.
- A locator with `algorithm` is a Locator LSA only (no router prefix); an ABR does not pass it to another area.
- Not built: a per-locator metric, translating types 5 and 6 at an NSSA border.
- No daemon originates route types 3 to 6 yet, so those paths are only unit-tested.

Verified by the `srv6-ospfv3` (two PEs, data plane), `srv6-ospfv3-abr` (ABR re-origination) and `srv6-usid` (uSID, `End.X`, flexible algorithm) e2e phases.

### Restart without dropping routes (RFC 5187)

Set a grace period on the instance so that its neighbours keep the adjacency and this router's routes while its OSPFv3 daemon restarts:

```
configure v3gr
set ospfv3 instance v3 graceful-restart grace-period 120
commit
```

```sh
$C -X POST $B/v1/transactions/v3gr
$C -X PUT -H 'Content-Type: application/json' -d '120' $B/v1/transactions/v3gr/ospfv3-instance/v3/graceful-restart-grace-period
$C -X POST $B/v1/transactions/v3gr/commit
```

How it behaves:

- **Link State IDs (RFC 5187 §3.1).** The Link State ID of an Inter-Area-Prefix, AS-External or NSSA LSA is a hash of its LS type and prefix, so a restart (planned, `kill -9` or cold) originates the same IDs again.
- **LAN.** A restarted DR (a neighbour's Hello lists it as DR while it is in Waiting) takes the DR role back at once; a helper keeps the restarting neighbour as DR for the grace period.

- **Restarting router, planned.** `nos-ospfv3d` receiving SIGTERM sends a Grace-LSA to every Full neighbour (log `ospfv3 graceful restart: grace-lsa sent`), then exits and is restarted by the watchdog. Stopping the router or removing the instance (SIGINT) announces nothing, since nothing comes back, and deletes the marker.
- **Restarting router, unplanned (a crash or `kill -9`).** While a grace period is configured the daemon keeps `/var/lib/nos/ospfv3d/<instance>.gr` fresh (deadline now + grace, the Full neighbours, rewritten every grace/4 seconds; log `ospfv3 running marker written` once). The respawn that finds an unexpired marker sends a Grace-LSA with restart reason 0 (unknown; planned uses 1) on every link before its first Hello (`ospfv3 graceful restart: grace-lsa sent at startup`). Without a grace period no marker exists and a crash is a cold start. A crash during restart mode, or one right after a neighbour went Full, is waited for only as far as the last refresh.
- **Restart mode** (planned and unplanned respawns, `ospfv3 restart mode: entered` / `exited reason=<complete|timeout|topology-change>`): the respawn originates nothing and pushes no routes to `nos-ribd`, so its kernel routes stay, until every neighbour that was Full is Full again, the remaining grace runs out, or another router changes an LSA it already held (strict LSA checking). It then flushes its Grace-LSA and resumes normally.
- **Helping neighbour.** Every OSPFv3 instance helps; there is nothing to enable. On a Grace-LSA from a Full neighbour it logs `ospfv3 helper: grace period entered`, keeps that neighbour Full through missing Hellos and through Hellos that don't list it yet, and keeps the neighbour's LSAs, so its routes stay installed.
- **How long it helps.** What the Grace-LSA has left (RFC 3623 §3.1): its grace period minus its age, at most the instance's `graceful-restart helper max-grace-period` (default 1800, 1 to 3600). The line carries `effective_grace=<seconds>`. A Grace-LSA whose age is already at or past its grace period is not honoured (`ospfv3 helper: no grace left, exiting grace`).
- **Strict LSA checking.** While helping, a change to a topology LSA in the link's area (or AS-wide for AS-External) ends it (RFC 3623 §3.2 item 3): Router, Network, Inter-Area-Prefix, Inter-Area-Router, AS-External and Intra-Area-Prefix LSAs and their RFC 8362 extended forms, never link-local ones (Link-LSAs). A new LSA, one whose contents changed, or one flushed (MaxAge) counts; a refresh with identical contents never does, nor do the restarting router's own LSAs; this router's own originations do. The helper logs `ospfv3 helper: topology change, exiting grace` (checked on the 1 second aging tick), then the ordinary dead interval applies. Always on.
- **End of the grace period.** When the restarted router's adjacency is Full again, the helper logs `ospfv3 helper: neighbor reformed, exiting grace early`. If it never comes back, the helper logs `ospfv3 helper: grace period expired` and the ordinary dead interval applies from then on.
- `delete ospfv3 instance v3 graceful-restart grace-period` turns it off.

### Drain traffic away from a router (RFC 6987 stub router)

Make other routers avoid this one for transit, while its own prefixes stay reachable. Same three settings as OSPFv2:

```
configure drain
set ospfv3 instance v3 max-metric router-lsa administrative
set ospfv3 instance v3 max-metric router-lsa on-startup 300
set ospfv3 instance v3 max-metric router-lsa on-shutdown 3
commit
```

```sh
$C -X POST $B/v1/transactions/drain
$C -X PUT -H 'Content-Type: application/json' -d 'true' $B/v1/transactions/drain/ospfv3-instance/v3/max-metric-administrative
$C -X PUT -H 'Content-Type: application/json' -d '300' $B/v1/transactions/drain/ospfv3-instance/v3/max-metric-on-startup
$C -X PUT -H 'Content-Type: application/json' -d '3' $B/v1/transactions/drain/ospfv3-instance/v3/max-metric-on-shutdown
$C -X POST $B/v1/transactions/drain/commit
```

- **What changes.** Every point-to-point and transit-network link in the (E-)Router-LSA costs 65535. Prefixes live in Intra-Area-Prefix-LSAs and keep their metric; other routers' inter-area and external metrics are untouched. There is no H-bit in OSPFv3. Other routers use this one for transit only when there is no other path, and never as a loop-free alternate.
- **Flexible algorithms.** `max-metric` alone does not move the traffic of a `te` or `delay` algorithm away from a router: also remove `te-metric` or `delay` from the profiles of its links ([flexible algorithms](#run-a-flexible-algorithm-rfc-9350)).
- **`administrative`.** On until removed: `delete ospfv3 instance v3 max-metric router-lsa administrative` brings it back.
- **`on-startup <seconds>`** (5 to 86400). For this long after `nos-ospfv3d` starts. It takes effect on the next start, not when set; `delete` ends a period still running.
- **`on-shutdown <seconds>`** (1 to 3). When `nos-ospfv3d` stops, it first advertises max-metric and waits this long before exiting. `nos-ospfv3d` withdraws no LSAs on a clean stop, so this is the whole delay. Skipped when the router is already a stub router.
- **Not with graceful restart (RFC 6987 §3.2 (c)).** A planned restart with a grace period (SIGTERM) leaves a marker `/var/lib/nos/ospfv3d/<instance>.gr`; the respawned process consumes it and skips `on-startup` (log `ospfv3 stub router on-startup skipped after graceful restart`). `on-shutdown` is skipped whenever the grace period is announced.
- **Check it.** The router logs `ospfv3 stub router max-metric changed active=true reason="administrative"` (or `"on-startup"`, `"on-shutdown"`), then `active=false` with `reason="expired"` or `"cleared"`. On another router, its backup next hop through this one is gone.

### Redistribute static routes (ASBR)

`redistribute ospfv3` advertises the routing table's IPv6 static routes into its OSPFv3 instance, which makes this router an AS boundary router (ASBR). The table needs a static routing instance and an OSPFv3 instance:

```
configure v3asbr
edit static-routing-instance s1
set route 2001:db8:77::/48 gateway 2001:db8:1::2
top
set routing-table rt1 static-routing-instance s1
set routing-table rt1 redistribute ospfv3
commit
```

```sh
$C -X PUT -H 'Content-Type: application/json' -d '{"from":"Static","to":"Ospfv3","policy":null}' \
  $B/v1/transactions/v3asbr/routing-table/rt1/redistribute/ospfv3
```

- Each static IPv6 route becomes one AS-external LSA (`0x4005`, or `0xc025` in extended mode), with metric 20. IPv4 static routes are ignored. An explicit rule `tag` (or the stamp of a `from bgp` rule) is the LSA's route tag (T bit set, RFC 5340 A.4.7); without one the T bit is clear. A route learned from such an LSA keeps the tag (`tag` in `GET /v1/routes/<table>`).
- The other routers install it at their distance to this router plus 20, through an area border router if this router is in another area.
- `from connected` redistributes the IPv6 connected prefixes (loopback /128 included, link-local never) and replaces the `from static` rule of the target.
- `policy <name>` filters what is redistributed, as in [OSPF](ospf.md#redistribute-static-routes-asbr).
- Deleting the rule flushes the LSAs within a few seconds (log `ospfv3 lsa prematurely aged`).
- A routing table keeps one `redistribute` rule per target, so the same static routes can go into BGP, OSPF and OSPFv3 at once (IPv4 statics into OSPF, IPv6 statics into OSPFv3). `delete routing-table rt1 redistribute ospfv3` removes this one only.

### Add a second area (ABR)

As in [OSPF](ospf.md#add-a-second-area-abr), a router with links or loopbacks in two or more areas, one of them the backbone, is an area border router; there is no switch. Here router-a's loopback goes into area 0.0.0.1 while `eth0.0` stays in the backbone:

```
configure v3abr
edit ospfv3 instance v3 area 0.0.0.1 profile p6-area1
top
set interface loopback-rt1 ospfv3 p6-area1
commit
```

- Into each of its areas, the ABR advertises every prefix of its other areas as an inter-area prefix LSA (`0x2003`, or `0xa023`), and every AS boundary router of its other areas as an inter-area router LSA (`0x2004`, or `0xa024`).
- Router-b, in the backbone only, then has the loopback in `show route rt1`, through router-a.
- Moving the loopback back, or deleting the area, flushes those LSAs within a few seconds.

### Summarize an area with ranges

An ABR folds an area's own prefixes into one inter-area prefix LSA per range (RFC 5340 §4.4.3.3), as in [OSPF](ospf.md#make-an-area-a-stub-and-summarize-it-with-ranges):

```
edit ospfv3 instance v3 area 0.0.0.1
set range 2001:db8:6::/48
commit
```

- The covered prefixes are no longer advertised on their own; the range is, at the largest covered cost, and only while at least one prefix of it exists in the area. The ABR installs a local discard route (blackhole) for it.
- `set range <cidr> not-advertise` hides the covered prefixes from the other areas entirely and removes the discard route; `delete range <cidr>` restores them.
- Intra-area prefixes only; a prefix covered by two ranges counts towards the most specific. On a router that is no ABR a range does nothing.

### Make an area a stub

A stub area carries no AS-external LSA (RFC 5340 §4.4.3, RFC 2328 §3.6); its ABR sends a default route instead, as in [OSPF](ospf.md#make-an-area-a-stub-and-summarize-it-with-ranges). Set the same type on every router of the area:

```
set ospfv3 instance v3 area 0.0.0.1 area-type stub
set ospfv3 instance v3 area 0.0.0.1 stub-default-cost 10
commit
```

- The routers clear the E option bit in the area's Hellos and LSAs. A Hello whose E bit disagrees is dropped (`dropping ospfv3 hello with mismatched e-bit`), so a router with the wrong type never gets past `Down`.
- The ABR originates a `::/0` inter-area prefix LSA into the area at `stub-default-cost` (1 unless set); the routers inside install `::/0` through it. No AS-external LSA (`0x4005`, `0xc025`) is sent, requested, accepted or routed in the area, and one already held ages out when the area turns stub.
- `area-type totally-stubby` on the ABR's area also stops the other inter-area prefix and router LSAs, leaving the default as the only summary. The routers inside may use `stub` or `totally-stubby`: they are the same for them.
- The backbone cannot be a stub area or an NSSA.

### Make an area an NSSA

An NSSA (RFC 3101, RFC 5340 §4.4.3) carries no AS-external LSA, but its own ASBRs originate NSSA-LSAs (`0x2007`, or `0xa027` in extended mode; the AS-external body, area scope) that one ABR translates into AS-external LSAs for the other areas. Set the type on every router of the area, or their Hellos are dropped (`mismatched n-bit`, `mismatched e-bit`):

```
set ospfv3 instance v3 area 0.0.0.1 area-type nssa
set ospfv3 instance v3 area 0.0.0.1 nssa-translate-always enable
set ospfv3 instance v3 area 0.0.0.1 nssa-default-originate enable
```

- **Origination.** A router in the NSSA that redistributes routes originates one NSSA-LSA per prefix, with the P prefix option and its own link address as forwarding address; an ABR clears P (it originates the AS-external LSA itself). The router sets the E bit in its Router-LSA there.
- **Translation.** One ABR per NSSA translates the NSSA-LSAs that have the P option and a forwarding address into its own AS-external LSAs, and sets E in its other areas. It is the ABR with the highest router ID, unless another has the Nt bit (`nssa-translate-always enable` sets it and forces the role). The log line is `ospfv3 nssa translator role changed`. An NSSA-LSA that goes away flushes its translation.
- **`nssa-translator-hold-down <seconds>`** (0 to 300, default 5) delays a new election win before the ABR translates, so a transient win never originates and flushes AS-external LSAs. NOS extension: RFC 3101's `TranslatorStabilityInterval` delays a translator that loses. The wait does not start, and restarts, while a neighbor in the NSSA is still forming its adjacency (`Init`, `ExStart`, `Exchange`, `Loading`, or `TwoWay` on a point-to-point link) or a broadcast link is still waiting for its DR election, or a `Full` neighbor is not yet reachable in the NSSA's LSDB; a running translator is never stopped by it. Losing stops translation at once; `nssa-translate-always enable` skips the wait.
- **`nssa-default-originate enable`** makes an ABR originate a `::/0` NSSA-LSA (no P, so never translated) into the area at `stub-default-cost`.
- `area-type nssa-no-summary` also sends only a `::/0` inter-area prefix LSA into the area. The ABR sends no Inter-Area-Router-LSA into any NSSA.
- The two `nssa-*` settings are refused on a non-NSSA area. In extended-LSA mode NSSA-LSAs are originated as E-NSSA-LSAs (`0xa027`, RFC 8362) instead of `0x2007`, and both forms are accepted.

### Join an area to the backbone through another area (virtual link)

An area must touch the backbone (0.0.0.0). When it can't, a virtual link (RFC 5340 §4.7, RFC 2328 §15) runs a backbone adjacency across a normal transit area between two of its ABRs. Here router-c has only area 0.0.0.1 (shared with router-b, which also has area 0.0.0.0). Configure the link on the transit area of both ends, with the other end's router ID:

```
set ospfv3 instance v3 area 0.0.0.1 virtual-link 9.9.9.10
```

on router-c (`9.9.9.10` is router-b's router ID), and the mirror image on router-b. Over REST, `PUT {"router_id":"9.9.9.10"}` on `…/ospfv3-instance/v3/area/0.0.0.1/virtual-link/9.9.9.10`. Not allowed on the backbone, a stub area or an NSSA.

- **Each end needs a global address in the transit area.** Add a loopback with a `/128` in the transit area (`set interface loopback-rt1 ospfv3 <profile>` with a profile of that area): its LA prefix in the Intra-Area-Prefix-LSA is the link's address (RFC 5340 §4.4.3.9). Our own `/128` there is the source; without one the link stays down.
- **When it comes up.** Every 2 seconds each end checks that the other is reachable inside the transit area and advertises such an address. If so, the link comes up with that path's cost (`ospfv3 virtual link up link=vlink-0.0.0.1-9.9.9.10 neighbor=… local=… cost=…`), and down again when it isn't (`ospfv3 virtual link down`).
- **What it runs.** A backbone adjacency, unicast between the two addresses (hop limit 64, the only sends that leave the link): Hellos, no DR, the link's own timers and authentication (`hello-interval`, `dead-interval`, `crypto-key`, as on a profile), the transit link's MTU and instance ID. A router with a configured virtual link counts as attached to the backbone (B bit, summaries).
- **Check it.** `show ospfv3 neigh` lists `vlink-<transit-area>-<router-id>` in area 0.0.0.0, `Full`. In `GET /v1/ospfv3/database`, each end's area-0 Router-LSA lists the other in `virtual_links`, and its Router-LSA in the transit area has the V bit (`router_flags` & 4).
- **Remove it.** `delete … virtual-link <router-id>`. The other end drops the neighbour after its dead interval (`ospfv3 neighbor state changed to down link=vlink-…`) unless it is removed there too.
- **Routes.** The backbone-less router routes the backbone through the link (RFC 5340 §4.8, RFC 2328 §16.1): the type-4 link is an SPF edge at its cost, with the first hops toward the far end taken from the transit area; the far end summarizes the backbone into its other areas. A backbone-attached ABR ignores summaries in its non-backbone areas, except that a transit area (V bit) may shorten an inter-area backbone route (§16.3). When the link drops, the routes go with it.

## Features and behaviour

Neighbour discovery, DR/BDR election, timers, costs, network types, the MTU override and database exchange, LSA ageing and withdrawal, and loop-free alternates behave as in [OSPF](ospf.md#features-and-behaviour). The differences:

- The Interface MTU check (RFC 5340 A.3.3) and `mtu-ignore` work as in OSPF; the log line is `ospfv3 dbd rejected` (with the `link`). A broadcast-domain attach point uses the bridge's observed MTU.
- **IPv6 only.** Only IPv6 prefixes are advertised, and neighbours are reached through their link-local addresses. On a link with no global address, only the link-local address is used and no prefix is advertised. On a link with several IPv6 addresses, every global one is advertised (link-local excluded, two addresses in one /64 give one prefix); adding or removing an address restarts the link. A loopback still advertises only its first IPv6 address.
- **Loop-free alternates.** The backup next hop is a link-local address too, and may leave through a different interface from the primary; it is installed with its own interface, at a worse metric than the primary.
- **Authentication** is RFC 7166's authentication trailer, with HMAC-SHA-1, -256, -384 or -512 only. A packet that fails is dropped and logged (`ospfv3 packet authentication failed`).
- **Link-local flooding scope.** A link LSA is only ever sent on the link it belongs to (RFC 5340 §4.5.1).
- **Unknown LSA types** (RFC 5340 §2.9) are accepted, not refused. With the U bit set they are stored and flooded by their S2/S1 scope (area, AS or link-local); with it clear they are kept link-local and never sent past the link they arrived on. They are never used for routing. An LSA with the reserved scope `11` is silently dropped (not acknowledged).
- **Areas and AS boundary.** A route is chosen by class first (intra-area, inter-area, type-1 external or NSSA N1, type-2 external or N2), then by cost; two type-2 externals compare the LSA's own metric before the distance to the ASBR. The metric installed is always the LSA's metric plus the distance to the ASBR. Unlike OSPFv2, an external LSA's own metric counts, and an ABR passes another router's external LSAs on into all its areas. Hellos and LSAs set the E option bit, except in a stub area.
- **Link failure.** A lost local link (interface deleted, set down, or carrier lost) drops its neighbours within about a second: `nos-ospfv3d` follows the link state `nos-interfaced` streams and logs `ospfv3 link kernel interface down link=eth0.0 reason=absent|admin-down|no-carrier`, then `ospfv3 link kernel interface up` when it returns (a recreated device gets a fresh socket). The LSAs of the dropped link are withdrawn on the next origination tick. A failure beyond the local link (a dead remote end, a switch in between) still takes the dead interval (BFD is #190). A restarting `nos-interfaced` or `nos-ribd` tears no link down: the link keeps its running address, VRF and bridge (`ospfv3 link resolution failed, keeping running link`) while the configuration still demands it. With `--driver noop` nothing is gated.
- **Withdrawal.** An LSA the router stops originating is flushed within about 2 seconds (log `ospfv3 lsa prematurely aged`): for example its network LSA after it stops being DR or loses its last Full neighbour on the link, or its LSAs in an area it has left. Unlike OSPFv2, a clean stop of `nos-ospfv3d` flushes nothing; neighbours drop the router when the dead interval runs out.

## Not supported yet

These work in OSPFv2 but not in OSPFv3:

- **RFC 7474-style replay protection** (`extended-sequence-numbers`).

Also not supported: the multicast address families of RFC 5838 (IPv4 unicast works, see [Choose the address family](#choose-the-address-family-rfc-5838)).

Limits against the RFCs:

- Limit: the RFC 7166 authentication trailer is located without the LLS block, so a packet that carries both does not verify (#1810).
- Limit: if two prefixes hash to the same Link State ID (probability 2^-32 per pair), the later one probes the next ID; after a restart the order of first use may differ and the two IDs may swap once.

To send the topology to a controller, see [BGP-LS](bgp.md#bgp-ls-export-the-igp-topology-rfc-9552).

## Configuration reference

Fields, types, defaults and validation are those of [OSPF](ospf.md#configuration-reference), with `ospfv3` for `ospf` in the commands and `ospfv3-instance` for `ospf-instance` in the paths. Only the differences are listed here. All paths are relative to `/v1/transactions/{tx}/`.

| Field | CLI | Config-tree path | Type, range, default | Validation | Effect | Check with |
|---|---|---|---|---|---|---|
| instance | `edit ospfv3 instance <name>`; `delete ospfv3 instance <name>` | `ospfv3-instance/<name>` | string, 1 to 64 characters | unique among OSPFv3 instances | names the instance | `show config` |
| router ID | `set ospfv3 instance <name> router-id <ip>`; relative `set router-id <ip>` | `ospfv3-instance/<name>/router-id` | dotted quad | | router ID in Hellos and LSAs | `show ospfv3 neigh` on the neighbour |
| extended LSAs | `set ospfv3 instance <name> extended-lsa`; `delete ospfv3 instance <name> extended-lsa` (absolute only) | `ospfv3-instance/<name>/extended-lsa` | boolean; default `false` | | originate RFC 8362 extended LSAs | `show ospfv3 database` |
| extended LSAs, sparse | `set ospfv3 instance <name> extended-lsa-sparse`; `delete ospfv3 instance <name> extended-lsa-sparse` (absolute only) | `ospfv3-instance/<name>/extended-lsa-sparse` | boolean; default `false`; exclusive with `extended-lsa` | | RFC 8362 sparse mode: legacy LSAs, extended ones merged from neighbours | `show ospfv3 database` |
| graceful restart | `set ospfv3 instance <name> graceful-restart grace-period <seconds>`; `delete ospfv3 instance <name> graceful-restart grace-period` | `ospfv3-instance/<name>/graceful-restart-grace-period` | seconds, 1 to 1800; unset by default | | on SIGTERM, ask Full neighbours to keep the adjacency and routes this long (RFC 5187) | `ospfv3 helper: grace period entered` in the neighbour's log |
| graceful restart helper cap | `set ospfv3 instance <name> graceful-restart helper max-grace-period <seconds>`; `delete ospfv3 instance <name> graceful-restart helper max-grace-period` | `ospfv3-instance/<name>/graceful-restart-helper-max-grace-period` | seconds, 1 to 3600; 1800 when unset | | the longest grace period this router honours for a restarting neighbour | `effective_grace=` in `ospfv3 helper: grace period entered` |
| reference bandwidth | `set ospfv3 instance <name> reference-bandwidth <mbps>`; `delete ospfv3 instance <name> reference-bandwidth` | `ospfv3-instance/<name>/reference-bandwidth` | Mbit/s, 1 to 4294967; 10000 when unset | | the default cost of a link whose profile has no `cost` is this divided by the link speed (1 to 65535; 1 for an unknown speed); the profile `cost` stays the explicit override; links slower than 10 Gbit/s now cost more than the old fixed 1; re-read every 10 s and applied in place | `ospfv3 link cost changed` |
| LSDB overload limit | `set ospfv3 instance <name> max-lsa <n>`; `delete ospfv3 instance <name> max-lsa` | `ospfv3-instance/<name>/max-lsa` | 1 to 1000000; 100000 when unset | | LSAs not originated by this router that one store (each area, the AS scope, each link's Link-LSAs) holds; a new LSA past it is discarded unacknowledged, held ones stay updatable, own and MaxAge LSAs never count, no neighbour is reset, links do not restart | `ospfv3 lsdb limit reached` (rate-limited, with `refused` total) |
| area type | `set ospfv3 instance <name> area <area-id> area-type normal\|stub\|totally-stubby\|nssa\|nssa-no-summary`; `delete … area-type` | `…/area/<area-id>/area-type` | `"Normal"`, `"Stub"`, `"TotallyStubby"`; `Normal` by default | not on `0.0.0.0`; no `nssa` | stub: no AS-external LSA, E bit clear, a `::/0` from the ABR; totally stubby: only that default; restarts the area's adjacencies | `show ospfv3 database`, `show route <table>` |
| stub default cost | `set ospfv3 instance <name> area <area-id> stub-default-cost <metric>`; `delete … stub-default-cost` | `…/area/<area-id>/stub-default-cost` | 1 or more; 1 when unset | only on a stub area | metric of the ABR's `::/0` | `show ospfv3 database` |
| max-metric administrative | `set ospfv3 instance <name> max-metric router-lsa administrative`; `delete ospfv3 instance <name> max-metric router-lsa administrative` | `ospfv3-instance/<name>/max-metric-administrative` | bool; off by default | | RFC 6987 stub router until removed | `ospfv3 stub router max-metric changed` |
| max-metric on-startup | `set ospfv3 instance <name> max-metric router-lsa on-startup <seconds>`; `delete ...` | `ospfv3-instance/<name>/max-metric-on-startup` | seconds, 5 to 86400; unset by default | | stub router for this long after the next start | `reason="on-startup"` |
| max-metric on-shutdown | `set ospfv3 instance <name> max-metric router-lsa on-shutdown <seconds>`; `delete ...` | `ospfv3-instance/<name>/max-metric-on-shutdown` | seconds, 1 to 3; unset by default | | stub router for this long before the process exits | `reason="on-shutdown"` |
| routing table | `set routing-table <table> ospfv3-instance <name>`; `delete routing-table <table> ospfv3-instance <name>` | `routing-table/<table>/ospfv3-instance` | list of instance names | each instance must exist and is listed once; one table per instance, but a table may claim several (they share its VRF) | runs the instances in that table | `show ospfv3 neigh` |
| area | `edit ospfv3 instance <name> area <area-id>`; `delete ospfv3 instance <name> area <area-id>` | `ospfv3-instance/<name>/area/<area-id>` | dotted quad | unique within the instance | links/loopbacks in 2+ areas, one the backbone, make an ABR (`range <cidr> [not-advertise]` summarizes the area, see [ranges](#summarize-an-area-with-ranges)) | `show ospfv3 database` |
| virtual link | `set ospfv3 instance <name> area <area-id> virtual-link <router-id> [hello-interval <s>] [dead-interval <s>] [crypto-key …]`; `delete … virtual-link <router-id>` | `…/area/<area-id>/virtual-link/<router-id>` | the area is the transit area; router ID unique per area, not the instance's own | not on `0.0.0.0`, a stub area or an NSSA; dead interval above hello interval; keys as on a profile | backbone adjacency to that ABR across the area, needs an area-1 `/128` loopback at both ends | `show ospfv3 neigh` |
| redistribute | `set routing-table <table> redistribute ospfv3 [policy <p>] [instance <name>]`; `delete routing-table <table> redistribute ospfv3` | `routing-table/<table>/redistribute/ospfv3`, `{"from":"Static","to":"Ospfv3","policy":null}` | one rule per `(target, instance)`; unset `instance` feeds every claimed instance with no rule of its own, a named rule overrides it for that instance | needs `static-routing-instance` and `ospfv3-instance`; `instance` must be one the table claims | IPv6 static routes become AS-external LSAs | `show ospfv3 database` on a neighbour |
| profile | `edit ospfv3 instance <name> area <area-id> profile <p>`; `delete ospfv3 instance <name> area <area-id> profile <p>` | `…/area/<area-id>/profile/<p>` | string, 1 to 64 characters | unique among OSPFv3 profiles | | |
| hello interval, dead interval, cost, priority, MTU, network type | `set ospfv3 instance <name> area <area-id> profile <p> <field> <value>`; relative forms as in OSPF | `…/profile/<p>/hello-interval`, `dead-interval`, `cost`, `priority`, `mtu`, `mtu-ignore`, `network-type` | as in OSPF | as in OSPF | as in OSPF | `show ospfv3 neigh` |
| Passive | `set ospfv3 instance <name> area <area-id> profile <p> passive enable`; relative `set passive enable` / `delete passive` | `…/profile/<p>/passive` | `true`/`false`; default `false` | excludes crypto-key and bfd | advertise the attach point's prefix, no Hello, no adjacency | `GET …/profile/<p>/passive` |
| crypto key | `set ospfv3 instance <name> area <area-id> profile <p> crypto-key <id> <algorithm> <label>`; relative `set crypto-key …` / `delete crypto-key <id>` *(relative only)* | `…/profile/<p>/auth`, `[{"key_id":300,"algorithm":"HmacSha256","key":"<label>","is_current":true}]` | ID 0 to 65535; `hmac-sha1`, `hmac-sha256`, `hmac-sha384`, `hmac-sha512`; label of an admin key whose secret is 1 to 80 bytes; unset by default | labels must exist, at least one key, IDs unique, exactly one current, no `md5` | RFC 7166 authentication trailer | `show this` in the profile |
| current key | `set … profile <p> crypto-key <id> current`; relative `set crypto-key <id> current` | `is_current` of each key | | the key must exist | signs sent packets; all keys verify | `show this` in the profile |
| segment routing | `set ospfv3 instance <name> segment-routing enabled`; `… segment-routing srgb start <n>`; `… srgb range <n>`; `… segment-routing prefix-sid <address>/128 index <n> [no-php] [explicit-null]` | `ospfv3-instance/<name>/segment-routing` | SRGB default 16000, 8000 labels; no SIDs by default | `enabled` needs `extended-lsa` and the `ipv6-unicast` address family; SRGB inside 16 to 1048574 and clear of every `vpn label`; SID prefix a /128, index inside the SRGB, no repeated prefix or index, `explicit-null` needs `no-php` | RFC 8666 SR-Algorithm and SRGB in a Router Information LSA, a Prefix-SID per entry, an Adj-SID per `Full` adjacency; labels drive SPF and the ILM | `show ospfv3 segment-routing`; the log line `ospfv3 sr capabilities received` on the peer |
| TI-LFA | `set ospfv3 instance <name> ti-lfa link\|node`; `delete ospfv3 instance <name> ti-lfa` | `ospfv3-instance/<name>/ti-lfa` | `link` or `node`; off by default | needs `segment-routing enabled` | label-stack backups along the post-convergence path | `show route <table>`: `backup <address> labels [<stack>]` |
| flex algorithm | `set ospfv3 instance <name> segment-routing flex-algorithm <128-255> [metric-type igp\|delay\|te] [priority <n>] [advertise-definition] [exclude-admin-groups <g>] [include-any-admin-groups <g>] [include-all-admin-groups <g>]` | `ospfv3-instance/<name>/segment-routing/flex-algorithms` | none by default; priority 128, metric `igp` | number 128 to 255, unique; admin groups 0 to 31 | RFC 9350: participation, definition and ILM entries of the algorithm's Prefix-SIDs | `show ospfv3 segment-routing`: `flex-algo` lines |
| flex SID | `set ospfv3 instance <name> segment-routing prefix-sid <address>/128 flex-sid <algorithm> index <n> [no-php] [explicit-null]` | `ospfv3-instance/<name>/segment-routing/prefix-sids/<address>/128/flex-sids` | none by default | algorithm configured, index inside the SRGB and unique across all SIDs | the Prefix-SID of that algorithm | `show ospfv3 segment-routing`: `flex-sid` lines |
| shared risk link groups | `set ospfv3 instance <name> area <area-id> profile <p> srlg <number>` (a list) | `…/profile/<p>/srlg` | none by default | | TI-LFA avoids the other local links of the same group; not advertised | `GET …/profile/<p>/srlg` |
| admin groups, TE metric, delay | `set ospfv3 instance <name> area <area-id> profile <p> admin-groups <0-31>`; `… te-metric <n>`; `… delay <microseconds>`; `… delay-measurement enable` | `…/profile/<p>/admin-groups`, `te-metric`, `delay`, `delay-measurement` | none by default; delay 1 to 16777215 | | the link attributes of the flexible-algorithm ASLA (RFC 8920), advertised in the E-Router-LSA | `GET …/profile/<p>/admin-groups` |
| address family | `set ospfv3 instance <name> address-family <ipv6-unicast\|ipv4-unicast>`; `delete … address-family` | `ospfv3-instance/<name>/address-family` | `Ipv6Unicast` (default), `Ipv4Unicast` | every profile's instance ID within the family's range | `ipv4-unicast` sets the AF-bit and requires it from neighbours | `show this` in the instance |
| instance ID | `set ospfv3 instance <name> area <area-id> profile <p> instance-id <n>`; relative `set instance-id <n>` / `delete instance-id` | `…/profile/<p>/instance-id` | 0 to 31 or 64 to 95; unset means 0 | in the instance's address family range | sent in every packet; packets with another instance ID are dropped | `show this` in the profile |
| no authentication | relative `delete auth` *(relative only)* | `DELETE …/profile/<p>/auth` | default | | | |
| subinterface / loopback | `set interface <if>[.<tag>] ospfv3 <p>`, `set interface loopback-<table> ospfv3 <p>`; `delete interface <if> ospfv3 <p>` | `interface/<if>/subinterface/<tag>/ospfv3-profile`, `interface/loopback-<table>/ospfv3-profile` (a list) | | the attach point needs `routing-table`; at most one profile per instance, distinct effective Instance IDs | runs OSPFv3 on the link | `show ospfv3 neigh` |
| broadcast domain | relative only: `set ospfv3 <p>` / `delete ospfv3 <p>` inside `edit broadcast domain <name>` | `broadcast-domain/<name>/ospfv3-profile` (a list) | | the domain needs `routing-table` | runs OSPFv3 on the domain's SVI | `show ospfv3 neigh` |

OSPFv3 profiles have no `simple-password` and no `extended-sequence-numbers`. The instance's `routing_table` and `redistribute_policy` JSON fields are filled in by the router and are read-only.

## Troubleshooting

- First commands for a OSPFv3 problem, and how to read the daemon's log: [Operations runbook](../operations.md#symptoms-and-first-commands).
- A daemon that restarts in a loop: [Operations runbook](../operations.md#a-daemon-restarts-in-a-loop).
