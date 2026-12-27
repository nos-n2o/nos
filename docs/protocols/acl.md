# Access lists

An access list (`acl`) is an ordered list of permit and deny rules that you attach to an interface, a subinterface or a port aggregate. The first rule that matches a packet decides. The daemon is `nos-acld`. It compiles each attached list to kernel `tc` flower filters.

- [How it works](#how-it-works)
- [Common operations](#common-operations)
- [Match keywords](#match-keywords)
- [Attach points](#attach-points)
- [Rate limit](#rate-limit)
- [Flowspec on the same path](#flowspec-on-the-same-path)
- [Show and counters](#show-and-counters)
- [Logging](#logging)
- [Not supported](#not-supported)
- [Troubleshooting](#troubleshooting)

## How it works

- A named `acl` has a `default-action` (`permit` or `deny`, default `deny`) and ordered `rule`s. The first match decides. The default action applies to IP packets that no rule matches.
- `nos-acld` is one fixed process. It reads the config and programs the kernel device of each attach point a moment after the commit.
- An update is atomic per interface and direction. The new rules are installed in an idle chain, then the device is switched to it. A packet sees the old list or the new one, never a mix, and there is never a moment without a filter. An ACL on several interfaces switches them one after the other.
- The compiler removes rules that can never match (shadowed) and last rules that repeat the default action (trailing). It packs rules that cannot match the same packet into one kernel priority (`levels`). Order still decides between rules that overlap. Detail: [`acl/CLAUDE.md`](../../acl/CLAUDE.md) and [Linux drivers](../architecture/linux-drivers.md).
- A crash and a clean stop of `nos-acld` both leave the filters in the kernel. They keep enforcing until `nos-acld` runs again. Treat a stopped `nos-acld` as "the ACLs are frozen", not as "the ACLs are off".

## Common operations

### Allow BGP and drop the rest

```
router-a> configure edge
router-a(edge)> set acl EDGE default-action deny
router-a(edge)> set acl EDGE rule p-bgp action permit
router-a(edge)> set acl EDGE rule p-bgp protocol tcp
router-a(edge)> set acl EDGE rule p-bgp destination-port 179
router-a(edge)> set interface eth1 acl in EDGE
router-a(edge)> commit
```

`edge` is the transaction name. The list is created by the first `set acl EDGE ...`. Rule names are required and unique inside the list.

### Reorder rules

- A new rule is appended.
- `set acl EDGE rule d-bgp before p-bgp` inserts a new rule before `p-bgp`.
- `move acl EDGE rule d-bgp after p-bgp` moves an existing rule.
- REST: `PUT /v1/transactions/{tx}/acl/EDGE/rule/d-bgp?before=p-bgp`. See [Ordering list elements](../cli.md#ordering-list-elements-first-last-before-after-move).

### Detach

`delete interface eth1 acl in`, then `commit`. The filters of that direction are removed (`acl detached interface=eth1 direction=in`).

### Do not lock yourself out

- An interface ACL also filters BGP, OSPF, BFD and REST traffic to the router. Permit your control plane first.
- Use `commit confirmed` for a risky change. The router rolls back by itself when you do not confirm: see [Transaction commands](../cli.md#transaction-commands).

## Match keywords

Each rule has a name and an action. Every other key is optional; an unset key matches anything. All set keys must match.

| CLI word | REST field | Type | Commit refusal |
|---|---|---|---|
| `rule <name>` | `rules[].name` | 1 to 64 characters, key | listed twice |
| `action` | `action` | `permit`, `deny` | none |
| `protocol` | `protocol` | `tcp`, `udp`, `icmp`, `icmpv6` or a number | numbers 1, 6, 17, 58 must use the name |
| `source`, `destination` | `source`, `destination` | IPv4 or IPv6 prefix | different address families |
| `source-port`, `destination-port` | `source_port`, `destination_port` | `80` or `1024-65535` | needs `tcp` or `udp`; port 0; start above end |
| `established` | `established` | boolean | needs `tcp` |
| `icmp-type`, `icmp-code` | `icmp_type`, `icmp_code` | 0 to 255 | need `icmp` or `icmpv6`; `icmp-code` needs `icmp-type` |
| `fragments` | `fragments` | boolean | refuses ports, `established`, ICMP keys |
| `dscp` | `dscp` | 0 to 63 | above 63 |
| `ttl` | `ttl` | 0 to 255 (IPv4 TTL, IPv6 hop limit) | none |
| `source-mac`, `destination-mac` | `source_mac`, `destination_mac` | `aa:bb:cc:dd:ee:ff` or `aa:bb:cc:00:00:00/24` | prefix length not 1 to 48 |
| `ethertype` | `ethertype` | `ipv4`, `ipv6`, `arp`, `lldp`, `mpls`, or `0x0600` to `0xffff` | below `0x0600`; `0x8100`, `0x88a8`; a number that has a name |
| `log` | `log` | boolean | none (needs Linux 6.11 to apply) |
| `default-action` | `default_action` | `permit`, `deny` | none (default `deny`) |
| `acl in`, `acl out` | `acl_in`, `acl_out` | ACL name on an interface | see [Attach points](#attach-points) |
| `flowspec` | `flowspec` | boolean on a device | see [Flowspec](#flowspec-on-the-same-path) |

Rules about families and layers:

- A rule with an IPv4 prefix matches only IPv4. An IPv6 prefix matches only IPv6. No prefix matches both. `icmp` is IPv4; `icmpv6` is IPv6.
- `ethertype ipv4` conflicts with an IPv6 prefix or `icmpv6`; `ethertype ipv6` conflicts with an IPv4 prefix or `icmp`.
- IP keys (`protocol`, prefixes, ports, `dscp`, `ttl`, `fragments`) need `ethertype ipv4` or `ipv6`, or no `ethertype`.
- A rule with only MAC keys and/or a non-IP `ethertype` matches every untagged frame, ARP and LLDP included.
- `default-action` applies to IP only. A MAC rule never turns a `deny` default into a block of ARP, LACP or LLDP.
- `established` is stateless: it means TCP ACK or RST is set.
- A rule with a port, `established` or ICMP key never matches an IP fragment: the kernel parses no L4 header there. A `deny` with such a key also denies the fragments that match its address and protocol keys (a twin filter, counted on the rule). A `permit` does not match fragments; they fall to later rules.
- `fragments` matches non-first fragments only. First fragments and unfragmented packets never match it.

## Attach points

| Where | Command |
|---|---|
| Interface | `set interface eth1 acl in EDGE` |
| Subinterface (also under a port aggregate) | `set interface eth1.100 acl in EDGE` |
| Port aggregate | `set port-aggregate bond0 acl in EDGE` |
| Trunk port with a switching profile | `set interface eth2 acl in EDGE` |

- `in` filters what the link receives. `out` filters what it sends, including the router's own packets.
- A physical interface sees untagged frames only. Attach to the subinterface for tagged traffic.
- On a switching-profile trunk the attach point is the trunk's kernel device. The STP traps run before the ACL, so a MAC deny cannot drop BPDUs. A per-VLAN attach (`eth2.<tag>`) is not offered.
- The commit is refused for:
  - an unknown ACL,
  - a `loopback-*` interface,
  - a port aggregate member (attach to the aggregate),
  - an interface and its untagged subinterface that both set an ACL for the same direction (they are one kernel device).
- Each device takes one ACL per direction.

## Policy-based routing

A permit rule can choose where the packets it matches go instead of the routing table.

```
edge-1(pbr)> set acl STEER rule voip action permit destination 198.51.100.0/24 next-hop 192.0.2.9
edge-1(pbr)> set acl STEER rule guests action permit source 10.20.0.0/16 routing-table guest
edge-1(pbr)> set interface eth1 acl in STEER
```

- `next-hop <address>`: forward to this next hop. It must be on a connected subnet of the router; the egress is the interface of that subnet.
- `routing-table <table>`: route the packet by that table instead of the ingress interface's own.
- With both, the next hop wins (the table is not used to resolve it).
- When the next hop is on no connected subnet (or the table has no kernel table yet), the rule only counts: `pbr pending acl=STEER rule=voip next_hop=Some(192.0.2.9) ... reason="unreachable"` is logged and the packets follow normal routing. Once it resolves (checked every 5 s), the steering is back. A next hop that is on a subnet but does not answer ARP is not detected.
- A packet the chosen table has no route for follows normal routing.
- Ingress only: an ACL with such a rule cannot be attached `out` (the routing decision is already made there). Permit rules only; the next hop must be in the rule's address family. `log` and `mirror` still work.
- At most 191 distinct next-hop/table targets across all ACLs (marks 1 to 191; 192 to 255 belong to flowspec `redirect`, below); the commit refuses more.
- Traffic the router sends itself is not steered.
- Under the hood: the rule sets byte 2 of the packet mark (`skbedit mark <slot> << 16/0x00ff0000`); `ip rule` pref `500 + slot` sends that mark to the target's table (a private table `20000 + slot` with `default via <next hop> onlink` for a next hop). `show acl` counts the rule as usual. Check with `ip rule show` and `ip route show table 20000+slot`.
- Flowspec `redirect` to a VRF (RFC 8955 section 7.4, #1984): a rule with a redirect Route Target (`redirect rt 65000:7`, or the IPv6-specific `redirect rt [2001:db8::1]:7`, RFC 5701) is marked with the slot of the routing table that imports it (`vpn route-target import`, which also takes `[ipv6]:nn`). Same mechanism as above: `skbedit mark` after the rate limit, `ip rule fwmark ... lookup <table>` at pref `500 + slot`.
- One slot (192 to 255) per routing table with a `vpn route-target import`, by name, taken from the config only (a pushed rule never moves a slot); more than 64 such tables refuse the commit. An ACL that already targets the same table keeps its own slot.
- Several tables import the Route Target: the lowest RD wins, then the lowest name (the RFC leaves it a local matter).
- No table imports it: the rule is installed without the mark, its other actions stand, `show bgp flowspec` / `GET /v1/flowspec` print `redirect rt X: no vrf imports it`, and `nos-acld` logs `flowspec redirect: no vrf imports the route target` once. A resolved one prints `redirect rt X (table <name>)`.
- A change of import Route Targets re-resolves at once (no new push). Traffic to the router itself is not redirected: the `ip rule` runs after the `local` table. A redirect to an IP address is not supported.

## Flowspec on the same path

- `set interface eth1 flowspec` (a subinterface or port aggregate too) enforces the BGP flowspec rules of the instance that owns the device's routing table. The BGP side is in [BGP: Filter DDoS traffic with flowspec](bgp.md#filter-ddos-traffic-with-flowspec).
- Flowspec rules run on ingress, before the ACL. A rule without the terminal bit jumps on to the ACL chain (chain 999).
- At most 90 rules fit on one device (priority band 10 to 99).
- The commit is refused for `flowspec` on a loopback, a port aggregate member, a switching-profile port, on a device and its untagged subinterface together, and on a device with no routing table or no BGP instance.
- A rule that flower cannot express is not installed and logs `flowspec rule not applied`. Packet length, flow label and an IPv6 prefix offset are in this class. Other actions that the kernel path cannot do (for example `redirect` to an IP address) are shown as unsupported.
- `traffic-rate` is policed on this path, with its own bucket per flowspec rule.

## Show and counters

- `show acl` prints one block per ACL: name, default action, levels, filters, where it is attached, and per rule the packets and bytes it matched. A `shadowed` or `trailing` rule is marked. `show acl EDGE` shows one.
- `clear acl counters` and `clear acl EDGE counters` reset them. Counters also reset on any recompile and when `nos-acld` restarts.
- REST: `GET /v1/acl`, `GET /v1/acl/{name}`, `POST /v1/acl/counters/clear`, `POST /v1/acl/{name}/counters/clear`, `GET /v1/flowspec`.
- A shadowed or dropped rule has no kernel filter, so its counters stay 0.

## Logging

- `set acl EDGE rule d-bgp log` logs the packets that rule matches.
- Each logged packet is one line in `show log`: `acl log acl=EDGE rule=d-bgp interface=eth1 direction=in src=.. dst=.. proto=6 sport=.. dport=..`. For ICMP, `sport` is the type and `dport` the code.
- At most 10 lines per second per rule, interface and direction. The next line after a burst says how many were dropped (`suppressed=N`).
- The kernel copies only about one matching packet in 100 to `nos-acld`. A flood is cheap, but one denied packet shows up in the log about 1 time in 100. The `show acl` counters stay exact. `acl log overrun overruns=N` means the kernel dropped samples.
- `log` needs Linux 6.11 or later (the kernel must name the rule in each sample). On an older kernel the ACL is not applied: `acl not applied, keeping the previous state ... error=acl log needs a kernel passing the psample cookie`. Remove `log` to apply it.
- A `log` rule is never dropped as trailing. A shadowed rule never logs.

## Rate limit

A `permit` rule can police the traffic it matches (#2064).

```
edge-1(rl)> set acl EDGE rule icmp-rl action permit protocol icmp source 192.0.2.0/24
edge-1(rl)> set acl EDGE rule icmp-rl rate-limit 800000
edge-1(rl)> set acl EDGE rule icmp-rl burst 20000
```

- `rate-limit <bit/s>` (at least 8) with an optional `burst <bytes>`. The default burst is one second of the rate, at least 16 KiB. There are no `pps` or unit suffixes.
- The excess is dropped. `log` and `mirror` see every matched packet, the excess included; the excess never gets a `set-class` or a PBR mark.
- One policer per rule, interface and direction: every kernel filter of the rule (IPv4 and IPv6, the `established` pair) shares one bucket. A rule on two interfaces has two buckets. For one limit over several ports, attach the ACL to a port aggregate (its bond is one device).
- `show acl` and `GET /v1/acl/{name}`: `packets` and `bytes` of a rule are what it let through (conforming), `rate_dropped_packets` and `rate_dropped_bytes` what the limit dropped (`Limited` columns; empty without a limit). `clear acl counters` resets both.
- A rate-limited rule is never dropped as trailing, even when it equals the default action.
- `permit` only. The commit is refused for a `deny` rule, a `burst` without `rate-limit` and a rate under 8.
- Limit: on an interface with an ifindex above 8191 (the kernel never reuses a number, so a router that creates many interfaces gets there), or for a rule number above 32767, the ACL is still applied but each kernel filter of the rated rule has its own bucket. The rule can then pass up to (filters of the rule) times its rate: IPv4 and IPv6 filters, and the two filters of `established`. `nos-acld` logs one `rate-limit is per filter on this interface` warning per interface, direction and ACL, naming each rule with its filter count. The counters stay exact.

## Not supported

- Hop limit 255 (GTSM) cannot be matched; flower has no such key.
- No ECN match, no TTL range, no connection state (`established` only means ACK or RST), and no match on VLAN-tagged `ethertype`.
- ARP, LACP, LLDP and STP pass unless a MAC or `ethertype` rule names them.
- A `deny` default permits IPv6 Neighbor Discovery (ICMPv6 types 133 to 136) after your rules, on `in` and `out`. An earlier rule such as `deny icmpv6 icmp-type 135` wins. `show acl` shows the line as `implicit nd permit`.
- There is no control-plane ACL object. An ACL on an interface filters traffic to the router too.
- An interface ACL has two actions: `permit` and `deny`. A `permit` can carry a [rate limit](#rate-limit); there is no packet-rate (`pps`) limit and no limit shared by several interfaces.
- No rule merging across prefixes (no prefix aggregation).
- The compiler stops at 21844 priority levels per ACL (`MAX_LEVELS` in `acl/src/compile/mod.rs`).

## Troubleshooting

Read `show log nos-acld`:

| Line | Meaning |
|---|---|
| `compiled acl acl=EDGE rules=.. filters=.. levels=.. shadowed=.. trailing=..` | One line per change. `levels` below `rules` means rules were packed. |
| `acl attached interface=eth1 direction=in acl=EDGE` | The ACL is in the kernel. |
| `acl detached interface=eth1 direction=in` | The filters are removed. |
| `acl pending ... reason="absent"` | The device does not exist yet (for example a bond being created). The ACL is applied when it appears. |
| `acl not applied, keeping the previous state` | The new list could not be programmed. The previous one still enforces. Read `error=`. |
| `acl log overrun overruns=N` | The kernel dropped log samples. |

- `shadowed=N` means N rules can never match because earlier rules cover all they match. Reorder or delete them. A rule hidden only by several earlier rules together is not detected.
- `trailing=N` means the last N rules do what the default action does anyway. They are dropped on purpose, except a rule with `log`.
- `GET /v1/acl` is `503` when `nos-acld` is down. The previous filters stay in the kernel.
- Locked out by an ACL? Reach the router on another interface, or wait for the `commit confirmed` timer.
