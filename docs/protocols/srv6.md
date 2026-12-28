# SRv6 (RFC 8986) and BGP L3VPN over SRv6 (RFC 9252)

NOS forwards VPN traffic with IPv6 Segment Routing instead of MPLS. A PE owns a locator, installs SIDs as kernel `seg6local` routes and exports its VRFs with a SID. `nos-ribd` programs the kernel, `nos-bgpd` carries the SID, `nos-isisd` or `nos-ospfv3d` advertises the locator.

## What is built

- Locators per routing table, each `standard` (RFC 8986) or `usid` (NEXT-C-SID, RFC 9800), for algorithm 0 or a flexible algorithm (128 to 255).
- SIDs: `End`, one static `End.X` for each configured neighbour, and `End.DT46` for each VRF.
- BGP L3VPN (VPNv4 and VPNv6) over SRv6: the SID travels in the BGP Prefix-SID attribute (type 40) as an SRv6 L3 Service TLV, with SID Structure. A SID that a peer transposes into the label field (RFC 9252 section 4, FRR does) is read; NOS never transposes.
- Ingress encapsulation `H.Encaps.Red`: one segment without an SR policy, so the kernel adds no SRH.
- IS-IS (RFC 9352): SRv6 Capabilities, locators (TLV 27, and an IPv6 reachability entry for algorithm 0), `End` SIDs and `End.X` SIDs with their SID Structure.
- OSPFv3 (RFC 9513): Capabilities, a Locator LSA per area with the `End` SID, re-originated by an ABR, and `End.X` SIDs; see [OSPFv3](ospfv3.md#advertise-an-srv6-locator-rfc-9513).
- SR policies: segment lists of `sid` and `usid` entries, packed in carriers, steer coloured VPN routes. See [SR policies](segment-routing.md#steer-an-l3vpn).
- Not built: TI-LFA over SRv6, REPLACE-C-SID, automatic `End.X` per adjacency, End.DT4 and End.DT6 as separate SIDs (End.DT46 serves both), an NSSA translation of OSPFv3 locators.

## Configure

```
set routing-table underlay srv6-locator loc1 prefix fc00:0:1::/48
set routing-table underlay srv6-locator loc1 block-len 32
set routing-table underlay srv6-locator loc1 node-len 16
set routing-table underlay srv6-locator loc1 end true
set routing-table underlay srv6-locator loc1 end-x eth0 next-hop fe80::2
set routing-table underlay srv6-locator loc1 end-x eth0 function 2
set routing-table red vpn rd 65000:100
set routing-table red vpn route-target export 65000:1
set routing-table red vpn route-target import 65000:1
set routing-table red vpn bgp-instance core
set routing-table red vpn srv6 locator loc1
```

- The locator belongs to the underlay table (the table of `vpn bgp-instance`). `block-len + node-len` equals the prefix length; `function-len` defaults to 16 and `argument-len` to 0; the four lengths add up to at most 128.
- Locators of one table must not overlap. `vpn srv6 locator` and `vpn label` exclude each other.
- The function number of a VRF SID is the label `nos-ribd` allocates for the VRF (from 1000, kept across restarts), so `function-len` must be at least 11 bits.
- `end-x <interface>`: the next hop is the neighbour's address on that interface. A link-local address needs Linux 6.17; before it, use the neighbour's global address. Without `function` the SID follows the position in the list and changes when you remove an entry before it: set `function` (2 to 999).
- The IS-IS instance of the underlay table advertises its locators at the highest level it runs. An OSPFv3 instance that the table names advertises them too.

## Configure uSID (NEXT-C-SID)

```
set routing-table underlay srv6-locator loc1 prefix fc00:0:a::/48
set routing-table underlay srv6-locator loc1 block-len 32
set routing-table underlay srv6-locator loc1 node-len 16
set routing-table underlay srv6-locator loc1 behavior usid
set routing-table underlay srv6-locator loc1 end true
set routing-table underlay srv6-locator loc1 end-x eth0 next-hop fe80::2
set routing-table underlay srv6-locator loc1 end-x eth0 function 57600
```

The SIDs of `fc00:0:a::/48`:

| SID | Kernel route | Behavior code | Structure (block/node/function/argument) |
|---|---|---|---|
| uN | `fc00:0:a::/48`, `End` with `next-csid`, `lblen 32 nflen 16` | 43 | 32/16/0/80 |
| uA | `fc00:0:a:e100::/64`, `End.X` with `next-csid`, `lblen 32 nflen 32` | 52 | 32/16/16/64 |
| uDT46 | `fc00:0:a:e064::/128`, plain `End.DT46` | 64 | 32/16/16/0 |

- `function` is mandatory on each `end-x`: 57600 to 65023 (`0xE100` to `0xFDFF`). `function-len` stays 16 and `argument-len` is not set.
- The function of a VRF is `0xE000` plus its kernel table ID. It is in the local ID block (LIB) other vendors use, unlike the function of a standard locator.
- A change of `behavior` changes every SID of the locator: traffic to the old SIDs stops until the peers have the new routes.
- A ping to the bare uN address (`fc00:0:a::`) gets no reply: the kernel looks for a next uSID in it. Ping an interface or loopback address.
- Other vendors use the same table. On FRR 10.7: `locator loc1`, `prefix fc00:0:f::/48 block-len 32 node-len 16 func-bits 16`, `behavior usid`. FRR 10.7.1 installs its own uA with the wrong length (16 bits, not 32), so do not send a carrier through a uA of FRR. For VPNv6 routes from NOS over an IPv4 eBGP session, FRR also needs `neighbor <peer> disable-connected-check` and a route-map in with `set ipv6 next-hop global <on-link address>`: it does not install a route with an IPv4-mapped next hop.

## Configure a locator of a flexible algorithm

Give the locator an algorithm that the IGP instance takes part in ([IS-IS](isis.md#flexible-algorithms), [OSPFv3](ospfv3.md)):

```
set routing-table underlay srv6-locator loc1-flex prefix fc00:0:1a::/48
set routing-table underlay srv6-locator loc1-flex block-len 32
set routing-table underlay srv6-locator loc1-flex node-len 16
set routing-table underlay srv6-locator loc1-flex algorithm 128
set routing-table red vpn srv6 locator loc1-flex
```

- Each router routes the locator with the topology of the algorithm, so the VRF's traffic follows it.
- The locator is advertised only while the router takes part in the algorithm, and only as a locator (no IPv6 reachability): a router without the algorithm has no route to it.
- Limits: no backup path for these routes; IS-IS does not leak them between levels; an OSPFv3 ABR does not pass them to another area.

## Limits of the End.X advertisement

- The IGP advertises an `end-x` SID only while an adjacency with that next hop is up on the interface. A link-local next hop must be the address of the neighbour; a global one is accepted when the interface has exactly one adjacency. If no adjacency fits, the log has `isis-end-x-no-adjacency` or `ospfv3-end-x-no-adjacency`.
- OSPFv3 carries `End.X` SIDs only with extended LSAs (`extended-lsa`).
- The IGP advertises the configuration: it does not know that the kernel refused a SID. Check the log for `srv6-sid-failed`.

## Host requirements

- Linux 5.14 or later with `CONFIG_IPV6_SEG6_LWTUNNEL`. More is needed for:
  - uN: Linux 6.1.
  - uA: Linux 6.6.
  - `End.X` or uA with a link-local next hop: Linux 6.17.
- An older kernel ignores the uSID flavor without an error. `nos-ribd` reads each uSID route back, removes one without its flavor and logs `srv6-sid-failed` with `minimum_kernel`.
- `nos-ribd` reads, and writes only when needed, `net.vrf.strict_mode=1` and `net.ipv6.conf.all.seg6_enabled=1`; set both with the container's sysctls when `/proc/sys` is read-only. Enable IPv6 forwarding.
- Set `net.ipv4.conf.all.rp_filter` and `net.ipv4.conf.default.rp_filter` to 0 before the VRFs exist: the decapsulated packet enters through the VRF device and its source is reached through the underlay, so a strict filter drops it.
- The underlay interface needs a global IPv6 address (it sources the outer packet; a link-local one cannot reach a global SID).
- The kernel looks the outer destination of an `seg6` encapsulation up in the main table, not in the VRF: `nos-ribd` installs a `<SID>/128` route in the main table (protocol 201) for each SID it steers to; it is removed at the next resync once no route uses it.
- The underlay must carry the locator routes (IS-IS here, or static routes): the PE resolves the remote SID, not its BGP next hop, to find the underlay hop.

## Check

- `show bgp vpnv4` lists `srv6-sid <SID>` on a path; `GET /v1/bgp/vpnv4` has `srv6_sid`.
- `show route table <vrf>`: the `vpn` entry of an imported route has `srv6_sid` and no MPLS label.
- `ip -6 route show table all` on the PE: `encap seg6local action End.DT46 vrftable <id>` for the local SID and `encap seg6 mode encap.red segs 1 [ <SID> ]` toward a remote one.
- `show isis segment-routing` and `show ospfv3 segment-routing` list the SRv6 routers, locators and SIDs, with the behavior and the structure of each.
- Test: `nos-e2e srv6-l3vpn` (IS-IS), `srv6-ospfv3` and `srv6-ospfv3-abr` (OSPFv3), `srv6-usid` (uSID and flexible algorithms, both IGPs), `srv6-frr` (with FRR).
