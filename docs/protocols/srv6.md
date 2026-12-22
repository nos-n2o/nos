# SRv6 (RFC 8986) and BGP L3VPN over SRv6 (RFC 9252)

NOS forwards VPN traffic with IPv6 Segment Routing instead of MPLS. A PE owns a locator, installs SIDs as kernel `seg6local` routes and exports its VRFs with a SID. `nos-ribd` programs the kernel, `nos-bgpd` carries the SID, `nos-isisd` or `nos-ospfv3d` advertises the locator.

## What is built

- Locator per routing table; `End` (function 1), static `End.X` (function 2 and up, one per interface) and `End.DT46` for each VRF.
- BGP L3VPN (VPNv4 and VPNv6) over SRv6: the SID travels in the BGP Prefix-SID attribute (type 40) as an SRv6 L3 Service TLV, with SID Structure.
- Ingress encapsulation `H.Encaps.Red`: one segment, so the kernel adds no SRH.
- IS-IS locator advertisement (RFC 9352): TLV 27 and an IPv6 reachability entry for each locator.
- OSPFv3 locator advertisement (RFC 9513): a Locator LSA per area, re-originated by an ABR; see [OSPFv3](ospfv3.md#advertise-an-srv6-locator-rfc-9513).
- Not built: uSID, SRH or SR policy, TI-LFA, SID transposition, End.DT4 and End.DT6 as separate SIDs (End.DT46 serves both), the SRv6 Capabilities sub-TLV of IS-IS, Flex-Algo locators, an NSSA translation of OSPFv3 locators, interoperability with another vendor (NOS to NOS only).

## Configure

```
set routing-table underlay srv6-locator loc1 prefix fc00:0:1::/48
set routing-table underlay srv6-locator loc1 block-len 32
set routing-table underlay srv6-locator loc1 node-len 16
set routing-table underlay srv6-locator loc1 end true
set routing-table underlay srv6-locator loc1 end-x eth0 next-hop fe80::2
set routing-table red vpn rd 65000:100
set routing-table red vpn route-target export 65000:1
set routing-table red vpn route-target import 65000:1
set routing-table red vpn bgp-instance core
set routing-table red vpn srv6 locator loc1
```

- The locator belongs to the underlay table (the table of `vpn bgp-instance`). `block-len + node-len` equals the prefix length; `function-len` defaults to 16 and `argument-len` to 0; the four lengths add up to at most 128.
- Locators of one table must not overlap. `vpn srv6 locator` and `vpn label` exclude each other.
- The function number of a VRF SID is the label `nos-ribd` allocates for the VRF (from 1000, kept across restarts), so `function-len` must be at least 11 bits.
- The IS-IS instance of the underlay table advertises its locators at the highest level it runs. An OSPFv3 instance that the table names advertises them too.

## Host requirements

- Linux 5.14 or later with `CONFIG_IPV6_SEG6_LWTUNNEL`.
- `nos-ribd` reads, and writes only when needed, `net.vrf.strict_mode=1` and `net.ipv6.conf.all.seg6_enabled=1`; set both with the container's sysctls when `/proc/sys` is read-only. Enable IPv6 forwarding.
- Set `net.ipv4.conf.all.rp_filter` and `net.ipv4.conf.default.rp_filter` to 0 before the VRFs exist: the decapsulated packet enters through the VRF device and its source is reached through the underlay, so a strict filter drops it.
- The underlay interface needs a global IPv6 address (it sources the outer packet; a link-local one cannot reach a global SID).
- The kernel looks the outer destination of an `seg6` encapsulation up in the main table, not in the VRF: `nos-ribd` installs a `<SID>/128` route in the main table (protocol 201) for each SID it steers to; it is removed at the next resync once no route uses it.
- The underlay must carry the locator routes (IS-IS here, or static routes): the PE resolves the remote SID, not its BGP next hop, to find the underlay hop.

## Check

- `show bgp vpnv4` lists `srv6-sid <SID>` on a path; `GET /v1/bgp/vpnv4` has `srv6_sid`.
- `show route table <vrf>`: the `vpn` entry of an imported route has `srv6_sid` and no MPLS label.
- `ip -6 route show table all` on the PE: `encap seg6local action End.DT46 vrftable <id>` for the local SID and `encap seg6 mode encap.red segs 1 [ <SID> ]` toward a remote one.
- Test: `nos-e2e srv6-l3vpn` (IS-IS), `srv6-ospfv3` and `srv6-ospfv3-abr` (OSPFv3).
