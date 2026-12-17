# L2 switching: broadcast domains, switching profiles and SVIs

This page covers bridging: grouping ports into layer-2 domains, trunking VLANs into them, and routing in and out of a domain through an SVI. Layer-3 interfaces are on [Interfaces](interfaces.md), and bonds on [Port aggregation and LACP](port-aggregation-lacp.md). Extending a domain across routers over VXLAN (the `vni`, `rd`, `route-target`, `vtep-source` and `redistribute` settings of a broadcast domain) is covered with EVPN, not here.

- [The model](#the-model)
- [Common operations](#common-operations)
- [How switching behaves](#how-switching-behaves)
- [Configuration reference](#configuration-reference)

## The model

Three objects work together:

- A **broadcast domain** is one layer-2 segment: one MAC learning table, one flooding scope. NOS builds each domain as its own bridge on the router. A domain has a name and nothing else is required.
- A **switching profile** is a trunk definition: a list of broadcast domains, each with the VLAN tag it uses on the wire, either `dot1q <1-4094>` or `untagged`. A profile can carry many domains, but each domain at most once.
- An **interface** (or a port aggregate) joins domains by pointing at one switching profile. Several interfaces can share the same profile.

The tag is local to the interface. Two interfaces can carry the same domain with different tags, for example VLAN 100 on `eth1` and VLAN 700 on `eth2`, by using two profiles: both still land in the same domain. That is how NOS translates VLANs between ports.

A broadcast domain can also have its own addresses and routing table. This makes the domain's bridge a routed interface, an **SVI** (switch virtual interface): hosts in the domain use the SVI address as their gateway, and the SVI's subnet appears in the routing table as a connected route. The SVI is independent of the ports in the domain, which do not need, and must not have, layer-3 configuration of their own for the tags they bridge.

## Common operations

The examples use router-a from the lab described in the [README](../README.md#conventions-used-in-these-pages). Its `eth0.0` (untagged) is already routed in `rt1`, so `eth0` can still trunk tagged VLANs.

### Trunk two VLANs into two domains

```
router-a> configure trunk
router-a(trunk)> edit broadcast domain bd1
router-a(trunk/broadcast-domain:bd1)> top
router-a(trunk)> edit broadcast domain bd2
router-a(trunk/broadcast-domain:bd2)> top
router-a(trunk)> edit switching-profile sp1
router-a(trunk/switching-profile:sp1)> set broadcast-domain bd1 tag dot1q 100
router-a(trunk/switching-profile:sp1)> set broadcast-domain bd2 tag dot1q 200
router-a(trunk/switching-profile:sp1)> top
router-a(trunk)> set interface eth0 switching-profile sp1
router-a(trunk)> diff
  interface eth0:
-   switching-profile: unset
+   switching-profile: sp1
+ broadcast-domain bd1:
+   addresses: none
+   routing-table: unset
…
+ broadcast-domain bd2:
…
+ switching-profile sp1:
+   broadcast-domain bd1:
+     tag: dot1q 100
+   broadcast-domain bd2:
+     tag: dot1q 200
router-a(trunk)> commit
transaction 'trunk' committed
router-a> show interface eth0
interface eth0: address [none], routing-table unset, switching-profile sp1, mtu 1500
  subinterface 0: address [10.50.0.2/24], routing-table rt1, mtu 1500
router-a> show config
…
broadcast domain bd1
broadcast domain bd2
switching-profile sp1
  broadcast-domain bd1
    tag dot1q 100
  broadcast-domain bd2
    tag dot1q 200
…
```

`diff` lists the new broadcast domains and switching profile, and the change to `eth0`.

NOS creates one bridge per domain and the VLAN devices `eth0.100` and `eth0.200`, each attached to its domain's bridge. The absolute forms are `edit broadcast domain bd1`, `set switching-profile sp1 broadcast-domain bd1 tag dot1q 100` and `set interface eth0 switching-profile sp1`.

REST, in one transaction:

```sh
$ $C -X POST $B/v1/transactions/trunk
$ $C -X PUT -H 'Content-Type: application/json' -d '{"name":"bd1","addresses":[]}' \
    $B/v1/transactions/trunk/broadcast-domain/bd1
$ $C -X PUT -H 'Content-Type: application/json' -d '{"name":"bd2","addresses":[]}' \
    $B/v1/transactions/trunk/broadcast-domain/bd2
$ $C -X PUT -H 'Content-Type: application/json' \
    -d '{"name":"sp1","members":[{"broadcast_domain":"bd1","tag":{"Dot1q":100}},{"broadcast_domain":"bd2","tag":{"Dot1q":200}}]}' \
    $B/v1/transactions/trunk/switching-profile/sp1
$ $C -X PUT -H 'Content-Type: application/json' -d '"sp1"' \
    $B/v1/transactions/trunk/interface/eth0/switching-profile
$ $C -X POST $B/v1/transactions/trunk/commit
{"committed":"trunk"}
```

One member is changed on its own at `…/switching-profile/sp1/member/bd1` (the domain name is the key), with a body such as `{"broadcast_domain":"bd1","tag":{"Dot1q":150}}`, or `{"broadcast_domain":"bd1","tag":"Untagged"}`.

### Retag or remove a domain

`set switching-profile sp1 broadcast-domain bd1 tag dot1q 150` replaces bd1's tag: a domain is in a profile once, so setting it again retags it. `delete switching-profile sp1 broadcast-domain bd2` removes bd2 from the profile; NOS removes the matching VLAN device from every interface using the profile. `delete interface eth0 switching-profile` takes the interface out of all of its domains at once.

### Give a domain an SVI

```
router-a> configure svi
router-a(svi)> edit broadcast domain users
router-a(svi/broadcast-domain:users)> set address 198.51.100.1/24
router-a(svi/broadcast-domain:users)> set routing-table rt1
router-a(svi/broadcast-domain:users)> commit
transaction 'svi' committed
router-a> show route rt1
10.50.0.0/24
  * via 10.50.0.2 [connected]
198.51.100.0/24
  * via 198.51.100.1 [connected]
```

The SVI's subnet shows up as a connected route a few seconds after the commit.

REST:

```sh
$ $C -X POST $B/v1/transactions/svi
$ $C -X PUT -H 'Content-Type: application/json' \
    -d '{"name":"users","addresses":[{"address":"198.51.100.1/24","label":null}],"routing_table":"rt1"}' \
    $B/v1/transactions/svi/broadcast-domain/users
$ $C -X POST $B/v1/transactions/svi/commit
```

On an existing domain, the address list and the routing table are reachable on their own: `PUT …/broadcast-domain/users/address/198.51.100.1%2F24` with body `{"address":"198.51.100.1/24","label":null}`, and `PUT …/broadcast-domain/users/routing-table` with body `"rt1"`.

`delete broadcast domain users` removes the domain and its bridge. A switching profile that still names the domain makes the commit fail (`switching_profiles[0].members[0].broadcast_domain: referenced broadcast domain does not exist`), so remove it from the profiles first.

### Carry customer VLANs inside one domain (QinVNI)

A member can list inner VLANs: the domain then bundles those customer VLANs in one VNI (RFC 7432 section 6.3, VLAN-aware bundle). Each VLAN has an EVPN Ethernet Tag, by default the VLAN id.

```
router-a(qinvni)> set switching-profile sp1 broadcast-domain bd1 inner-vlan 100
router-a(qinvni)> set switching-profile sp1 broadcast-domain bd1 inner-vlan 200 ethernet-tag 1200
router-a(qinvni)> commit
```

- The domain needs a `vni` and no `address`.
- Either every member of the domain lists inner VLANs or none does.
- One VLAN maps to one Ethernet Tag, and one tag to one VLAN, across all profiles: v1 has no VLAN translation between sites.
- Tag range: 1 to 4294967294 (4294967295 is reserved for per-ES routes).
- The domain's bridge becomes VLAN-aware (`vlan_filtering 1`, no default PVID) and each member port (`eth0.<tag>`, the interface itself for an untagged member, a bond) gets the listed VLANs as tagged members, so every customer VLAN has its own MAC table.
- Untagged frames are dropped, and so is any customer VLAN not listed on the port. Inner tags travel inside the VNI untouched.
- Removing the last inner VLAN returns the bridge to a plain one and strips the VLANs.
- `nos-interfaced` never touches the `vx<vni>` device: `nos-fdbd` owns its VLAN membership (#1569), so until then a domain with inner VLANs does not flood across the tunnel.

### Untagged members and subinterfaces

An `untagged` member bridges the interface itself, without a VLAN header. It uses tag 0, the same tag as the untagged subinterface `eth0.0`, so the two cannot coexist on one interface. On router-a, whose `eth0.0` is routed:

```
router-a> configure untag
router-a(untag)> set switching-profile sp1 broadcast-domain bd1 tag untagged
router-a(untag)> commit
error: nos-configd reported an error: validation failed:
interfaces: subinterface tag 0 conflicts with a switching-profile member using the same tag
 (transaction left open — fix and retry)
router-a(untag)> discard
transaction 'untag' discarded
```

The same rule applies to every tag: an interface cannot have both a subinterface `eth0.100` and a switching-profile member tagged `dot1q 100`. Pick which one the tag is for: routed (a subinterface) or bridged (a profile member).

## How switching behaves

- **One bridge per domain.** Each broadcast domain is its own bridge, created as soon as the domain exists in the configuration, even before any interface uses it, and deleted with it. Traffic in a domain never leaks into another one; routing between domains goes through their SVIs and a routing table.
- **Tagged members** get a VLAN device `<interface>.<tag>` that NOS creates and attaches to the domain's bridge. It is removed when the member, the profile or the interface's `switching-profile` goes away. An **untagged member** attaches the interface itself to the bridge.
- **Tags are checked at commit.** A `dot1q` tag must be 1-4094; a profile cannot list a domain twice; the domain must exist; and the tags a profile uses on an interface must not collide with that interface's subinterfaces (see above). A port aggregate member cannot have a switching profile; give the aggregate the profile instead (see [Port aggregation and LACP](port-aggregation-lacp.md)).
- **An SVI is an interface of its own.** It can carry any number of IPv4 and IPv6 addresses, belongs to one routing table, and its addresses appear as `connected` routes there. OSPF and OSPFv3 can run on it (`set broadcast domain <name> ospf <profile>`), which requires the SVI's routing table.
- **Multicast snooping (#1576).** Set `igmp-snooping` and/or `mld-snooping` on a domain to turn on the kernel bridge's multicast snooping; `multicast-querier` makes the bridge send queries; `igmp-version` (2 or 3) and `mld-version` (1 or 2) pick the querier version. All are applied in place, never by rebuilding the bridge. Snooping is **off by default and NOS writes 0 on every bridge**: a new Linux bridge snoops by default, so a domain with the default config stops snooping after an upgrade. The kernel has one snooping flag for both families: enabling either IGMP or MLD makes it snoop both (unknown groups stay flooded, so nothing breaks). Unset versions are written as the kernel defaults (2 and 1), so deleting a version reverts it. Out of scope: PIM/MVPN, OISM, selective P2MP tunnels, IGMP proxying to an external router. Check with the log line `multicast snooping applied`, which carries the values read back from the kernel.
- **Showing groups (#1577).** `show multicast-snooping [<domain>]` (REST `GET /v1/multicast-snooping[/<domain>]`) lists what the bridge learned: each group with its VLAN, the ports that listen (kernel device names; `<bridge> (host)` when the bridge itself joined), the filter mode and sources (IGMPv3/MLDv2 only), the seconds until the membership expires (none for a permanent entry) and the multicast-router ports. A domain with snooping off answers `snooping: false` and no groups. At most 4096 groups are returned; `truncated` says more existed. `nos-interfaced` reads the kernel MDB on each query; nothing is cached. An `(S,G)` row only adds a source to the `(*,G)` row of the same port.
- **MAC table.** `show fdb <domain>` (REST `GET /v1/fdb/<domain>`) shows the bridge FDB of any domain: for a plain domain `nos-interfaced` answers (`vni` 0, kind `dynamic`, `static` or `permanent`, port, VLAN, age), for a domain with a `vni` `nos-fdbd` does. `show fdb` lists every domain. At most 20000 MACs (`truncated`). `clear fdb <domain> [mac <m>] [interface <if>]` (REST `POST /v1/fdb/<domain>/clear`) deletes dynamic entries; EVPN and static entries are never cleared, and a domain with a `vni` is refused.
- **Per-port MAC limit (#1779).** `mac-limit <n>` on a switching profile (1-65535) caps the dynamic MAC entries each bridge port of the profile may learn (a trunk with two tags has two limits). The kernel has only a per-bridge limit, so `nos-interfaced` counts the entries of each port every 200 ms and acts when the count reaches the limit: `mac-limit-action log` (default) stops learning, new sources are still flooded; `drop` also drops frames from sources the port has no entry for (`locked` port); `shutdown` err-disables the port (source `mac`) until the limit leaves the config. Known entries keep forwarding but are no longer refreshed, so they age out; when the count falls below the limit learning resumes. Log lines: `mac limit reached interface= domain= limit= learned=`, `mac limit cleared`. A burst can overshoot within one 200 ms tick; that tick deletes the newest extra dynamic entries, so a port holds at most N after one tick (`shutdown` is not trimmed).
- **Broadcast and multicast storm control (#1778).** `storm-broadcast <pps>` and `storm-multicast <pps>` on a switching profile police those frames on the ingress of each physical port (the members of an aggregate, for an aggregate's profile): the excess is dropped, `storm-burst` sets the burst (default one second of the rate). Multicast covers the IPv4 (`01:00:5e`) and IPv6 (`33:33`) multicast MAC ranges, each with its own meter; broadcast frames are never counted as multicast. Unknown-unicast storm control does not exist: tc cannot match it on ingress. `storm-action drop` (default) drops and logs `storm control limit hit interface= class= dropped=` at most every 5 seconds; `shutdown` err-disables the port (source `storm`) on the first excess and releases it when the limit leaves the config. Check with `show storm-control` (REST `GET /v1/storm-control`): limit, burst, action, frames of the class and frames dropped.

## QinQ and isolated ports

- **802.1ad member.** A member tag `dot1ad <S-VID>` (1 to 4094, TPID `0x88a8`) puts the port into the domain bridge through a kernel sub-link `<port>.ad<S-VID>` (`vlan protocol 802.1ad`); `<port>.<N>` is an 802.1Q sub-link, and the two VID spaces are independent. The kernel pushes the S-tag on egress and pops it on ingress; the customer tag is untouched and the bridge learns on the customer frame, so Q-in-VNI inner VLANs and EVPN work as for a dot1q member. The S-VID is local to the port. In provisioning: `--switching-profile-member DOMAIN:dot1ad:100`.
- The sub-link name must fit 15 bytes: a longer `<port>.ad<N>` is not created (logged).
- **Limits.** The S-tag adds 4 bytes: raise the parent MTU for full-size customer frames, NOS does not. A customer BPDU or LLDPDU is not tunnelled (no L2PT, the bridge does not forward the customer-bridge groups). Spanning tree: RSTP runs per port as for a dot1q member; `mstp` and `rapid-pvst` are refused at commit with a `dot1ad` member, since an MST VID or PVST VLAN is a customer VID. LLDP does not advertise a VLAN Name for a `dot1ad` member.
- **Isolated ports.** `isolated` on a switching-profile member sets `IFLA_BRPORT_ISOLATED` on its bridge port: isolated ports of one bridge exchange no frames with each other, only with non-isolated ports (an uplink, the VXLAN port, the SVI). Give the uplink a second profile with the same domain and `isolated` off. Isolation is per bridge: isolated hosts on two PEs still talk over EVPN. The `l2-qinq-pvlan` phase proves it with two host netns: isolated to isolated does not ping, open to isolated does.

## Configuration reference

Every REST path starts with `/v1/transactions/{tx}/`. The relative CLI form is what you type after `edit broadcast domain <bd>` or `edit switching-profile <sp>`.

### `broadcast domain <bd>`

| Field | CLI | REST path | Type, range, default | Validation at commit | Effect | Check with |
|---|---|---|---|---|---|---|
| name | `edit broadcast domain <bd>`; `delete broadcast domain <bd>` | `broadcast-domain/<bd>` | string, 1-64 characters | unique; no profile may still reference a deleted domain | creates or deletes the domain's bridge | `show config` |
| address | `set broadcast domain <bd> address <cidr> [label <text>]` / `set address …`; `delete … address <cidr>` | `broadcast-domain/<bd>/address/<cidr, / as %2F>`, body `{"address":"<cidr>","label":null}` | IPv4 or IPv6 `addr/len`; list, default empty | no repeated address | addresses the SVI; the label is stored only | `show route <table>` |
| routing-table | `set broadcast domain <bd> routing-table <t>` / `set routing-table <t>`; `delete … routing-table` | `broadcast-domain/<bd>/routing-table` | name; default unset | table exists | puts the SVI in the table's VRF | `show route <t>` |
| ospf, ospfv3 | `set broadcast domain <bd> ospf <profile>` (relative: `set ospf <profile>`), `… ospfv3 <profile>` | `broadcast-domain/<bd>/ospf-profile`, `…/ospfv3-profile` | name; default unset | profile exists; needs `routing-table` | runs OSPF / OSPFv3 on the SVI | `show ospf neigh` |
| igmp-snooping, mld-snooping | `set broadcast domain <bd> igmp-snooping` / `… mld-snooping`; `delete …` | `broadcast-domain/<bd>/igmp-snooping`, `…/mld-snooping` | bool; default off | none | kernel bridge snooping is on when either is | log `multicast snooping applied` |
| multicast-querier | `set broadcast domain <bd> multicast-querier`; `delete …` | `broadcast-domain/<bd>/multicast-querier` | bool; default off | needs `igmp-snooping` or `mld-snooping` | the bridge sends IGMP/MLD queries | log `multicast snooping applied` |
| leave-sync-delta | `set broadcast domain <bd> leave-sync-delta <seconds>`; `delete …` | `broadcast-domain/<bd>/leave-sync-delta` | 0-60; default 1 | needs `igmp-snooping` or `mld-snooping` | extra seconds in the Type 8 Maximum Response Time (EVPN multihoming, `docs/protocols/evpn-vxlan.md`) | log `igmp sync leave originated` |
| igmp-version, mld-version | `set broadcast domain <bd> igmp-version <2\|3>` / `… mld-version <1\|2>`; `delete …` | `broadcast-domain/<bd>/igmp-version`, `…/mld-version` | 2-3 / 1-2; default kernel (2 / 1) | needs the matching snooping flag | querier version | log `multicast snooping applied` |
| vni, rd, route-target, vtep-source, redistribute | `set broadcast domain <bd> vni …` etc. | `broadcast-domain/<bd>/vni` etc. | | | EVPN/VXLAN, documented with EVPN | `show fdb <bd>` |

### `switching-profile <sp>`

| Field | CLI | REST path | Type, range, default | Validation at commit | Effect | Check with |
|---|---|---|---|---|---|---|
| name | `edit switching-profile <sp>`; `delete switching-profile <sp>` | `switching-profile/<sp>` | string, 1-64 characters | unique; no interface or aggregate may still reference a deleted profile | | `show config` |
| member | `set switching-profile <sp> broadcast-domain <bd> tag dot1q <1-4094>\|untagged` / `set broadcast-domain <bd> tag …`; `delete switching-profile <sp> broadcast-domain <bd>` / `delete broadcast-domain <bd>` | `switching-profile/<sp>/member/<bd>`, body `{"broadcast_domain":"<bd>","tag":{"Dot1q":<n>}}` or `…"tag":"Untagged"}` | list, default empty | domain exists; each domain once; tag 1-4094 | bridges the tag of every interface using the profile into the domain | `show interface <if>` |

| mac-limit, mac-limit-action | `set switching-profile <sp> mac-limit <1-65535>`, `... mac-limit-action <log\|drop\|shutdown>`; `delete ...` | `switching-profile/<sp>/mac_limit`, `.../mac_limit_action` | number; unset = unlimited; action default `log` | range | per-port learned-MAC limit | `show fdb <bd>`, log `mac limit reached` |
| storm-broadcast, storm-multicast, storm-burst, storm-action | `set switching-profile <sp> storm-broadcast <pps>` etc.; `delete ...` | `switching-profile/<sp>/storm_broadcast`, `.../storm_multicast`, `.../storm_burst`, `.../storm_action` | packets per second 1-100000000; unset = off; action `drop` (default) or `shutdown` | range | police broadcast or multicast frames on the port ingress | `show storm-control` |

### On an interface or port aggregate

| Field | CLI | REST path | Type, range, default | Validation at commit | Effect | Check with |
|---|---|---|---|---|---|---|
| switching-profile | `set interface <if> switching-profile <sp>` / `set port-aggregate <pa> switching-profile <sp>` / `set switching-profile <sp>`; `delete … switching-profile` | `interface/<if>/switching-profile`; `port-aggregate/<pa>/switching-profile` (see [Port aggregation](port-aggregation-lacp.md#configuration-reference)) | name; default unset | profile exists; its tags don't collide with the interface's subinterfaces; not on a port aggregate member | joins the profile's domains | `show interface <if>`, `show port-aggregate <pa>` |

Port mirroring is in [Port mirroring](mirror.md).

Spanning tree settings for these objects (`stp-instance`, `stp-priority`, `stp-cost`, `stp-port-profile`) are in [Spanning tree](stp.md).

Implementation notes for developers are in [`docs/internals/interface.md`](../internals/interface.md).
