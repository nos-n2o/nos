# SR policies and colour steering (RFC 9256)

An SR policy sends the traffic of some BGP routes on a path that you choose, not on the shortest IGP path. The router writes the whole path in the packet, as MPLS labels or SRv6 segments; the other routers keep no state for it. `nos-ribd` of the routing table computes and installs the policies.

- A **segment list** is a path: the segments that a packet visits, in order.
- A **policy** is a pair (colour, endpoint) with one or more **candidate paths**. The valid path with the highest preference is used.
- A BGP route with the colour, and with the endpoint as its next hop, goes on the policy (**colour steering**). A route without a colour stays on the IGP path.

Segment routing in the IGPs (SRGB, Prefix-SID, flexible algorithms) is on the pages of [OSPF](ospf.md), [OSPFv3](ospfv3.md) and [IS-IS](isis.md#segment-routing). SRv6 locators are on [SRv6](srv6.md).

## Before you start

- Turn segment routing on in the IGP, with a Prefix-SID on the loopback of each router, or with an SRv6 locator on each router.
- For SR-MPLS, load `mpls_router` and `mpls_iptunnel` and set `mpls input` on each core interface: [Accept MPLS packets on a link](interfaces.md#accept-mpls-packets-on-a-link).
- Core routers without BGP do not know the sources of the packets. Even the loose reverse-path filter drops those packets. Set `urpf off` on the core interfaces: [Interfaces](interfaces.md).
- The next hop of the BGP routes must be the endpoint of the policy, usually the loopback of the remote router (`next-hop self` on it, or routes that it originates).

## Send a colour on two routers' path

The example sends the routes with colour 100 from 10.255.0.1 to 10.255.0.4 through 10.255.0.3. The second path uses flexible algorithm 128. Colour 200 uses algorithm 128 to every endpoint, without a policy per endpoint.

```
set routing-table rt1 segment-routing segment-list VIA-C segment 10 prefix 10.255.0.3
set routing-table rt1 segment-routing segment-list VIA-C segment 20 prefix 10.255.0.4
set routing-table rt1 segment-routing policy GOLD color 100
set routing-table rt1 segment-routing policy GOLD endpoint 10.255.0.4
set routing-table rt1 segment-routing policy GOLD binding-sid 15100
set routing-table rt1 segment-routing policy GOLD candidate-path 200 segment-list VIA-C weight 3
set routing-table rt1 segment-routing policy GOLD candidate-path 100 algorithm 128
set routing-table rt1 segment-routing on-demand 200 algorithm 128
```

On the router that sends the routes, add the colour with a [routing policy](routing-policy.md):

```
if this.prefix in 203.0.113.0/24:
    this.bgp.extended_communities.add(color(100))
accept
```

### Which routes are steered

- `color(100)` is the Color extended community (RFC 9012). `color(100:1)` also sets the Color-Only type:
  - 0 (default) and 3: only a policy to the next hop.
  - 1: then a policy to the null endpoint of the family of the next hop (`0.0.0.0` or `::`), then to the null endpoint of the other family.
  - 2: then also a policy to any endpoint.
- A route with several colours uses the highest colour that has a policy.
- A configured policy comes before `on-demand` for the same colour.
- iBGP and confederation peers can steer. For an eBGP peer, set `color-steering` on its peer-group; without it, the colours that the peer sends are kept but do not steer.
- Those colours are also sent on to your other BGP peers. Another router of your AS learns the route by iBGP, so it steers on them when it has a policy for that colour. To prevent this, remove them with the import policy of the eBGP peer on the border router: `this.bgp.extended_communities.remove(color(100))` for one colour.
- A colour that your own import policy adds always steers.
- IPv4 and IPv6 unicast, labeled unicast, VPNv4 and VPNv6 routes are steered. EVPN routes are not: the kernel routes the outer VXLAN packet.

### Segments

- `prefix <address>`: the Prefix-SID of that router. Put `algorithm <n>` on the same segment for the SID of a flexible algorithm.
- `label <n>`: a raw MPLS label, an Adj-SID for example. Adj-SID labels are dynamic and can change when the IGP daemon restarts, so prefer `prefix`. After a raw label, NOS does not know which router reads the next label and uses its own SRGB for it: use the same SRGB on all routers.
- `sid <address>`: a full SRv6 SID, sent as a segment of its own.
- `usid <address>`: a uN or uA of a uSID locator. NOS packs consecutive entries in one carrier; `usid-block-length` on the list (32 by default, or 48) is the number of bits they share.
- A list has at most 16 segments and is SR-MPLS or SRv6, never both.

### Paths, weights and the binding SID

- Several segment lists on one candidate path share the traffic by `weight`. The flows are spread by the hash of the kernel.
- `algorithm <n>` instead of segment lists uses the SID of the endpoint in that algorithm.
- `binding-sid <label>` gives the policy an incoming label: another router that sends this label uses your policy. Take a label from 15000 to 15999. Commit accepts 16 to 23999, outside each SRGB and different from each `vpn label` and each other binding SID.

## What happens when a path fails

- A list is invalid when its first segment is unknown, when it is a SID of this router, or when a later prefix has no SID. A path with no valid list is invalid.
- NOS then uses the next valid candidate path, else the IGP path. When a better path comes back, NOS uses it again.
- The next path (else the IGP path) is also in the kernel as a backup route. When a local link goes down, the kernel uses it at once.
- One change in the network moves all routes of one next hop and colour with one kernel request. An IPv6 route over an IPv4 policy is an exception: NOS replaces each of those routes by itself.
- `drop-upon-invalid` on a policy drops the traffic when no candidate path is valid, instead of the IGP path. The binding SID drops too.

## Steer an L3VPN

A VPNv4 or VPNv6 route gets the transport label of its PE (the Prefix-SID in the IGP) above the VPN label, so the PEs need not be adjacent. With a colour, it gets the labels of the policy instead. No configuration is necessary in the VRF: add the colour in the export policy of the peer-group, or in the import policy of the receiving PE.

For a VPN over SRv6, the endpoint is the next hop or the locator of the service SID:

```
set routing-table underlay segment-routing segment-list VIA-C segment 10 usid fc00:0:c::
set routing-table underlay segment-routing policy GOLD color 100
set routing-table underlay segment-routing policy GOLD endpoint fc00:0:b::
set routing-table underlay segment-routing policy GOLD candidate-path 100 segment-list VIA-C
```

- The service SID joins the last carrier when it has the same block. Six 16-bit uSIDs fit in one carrier with a 32-bit block.
- One carrier gives a packet without a segment routing header. Each further carrier or `sid` entry is one segment in the header (`encap.red`).
- Do not put the uN of the endpoint at the end of the list: the service SID already contains it.
- Traffic that is not a VPN route needs a last segment that removes the outer header (`End.DT46` or uDT46).

## SR policies from BGP (RFC 9830)

A controller can send candidate paths to `nos-bgpd` in the families `ipv4-sr-policy` and `ipv6-sr-policy` (SAFI 73). Each one is a candidate path of the policy for its (colour, endpoint), next to the paths that you configured.

```
edit bgp instance r1 peer-group controller
set remote-as 65001
set address-family ipv4-sr-policy
set maximum-prefix ipv4-sr-policy limit 1000
```

- NOS uses a path when a Route Target (`<router-id>:0`) names the router ID of this BGP instance, or when it has no Route Target and has the `NO_ADVERTISE` community. It keeps the others, and reflects them, but does not use them.
- The path with the highest preference is used (100 when the controller sends none). For equal preferences, a configured path comes before a BGP path.
- A policy that only BGP gives has the name `bgp <colour> <endpoint>`.
- The binding SID, the weights, the drop-upon-invalid flag and the policy name of the controller are used. A binding SID that is not free is ignored.
- Segments of type A (MPLS label) and type B (SRv6 SID) are supported. A path with an other segment type or an SRv6 binding SID is not used; `nos-bgpd` says why in its debug log.
- At most 64 lists for each path and 16 segments for each list.
- A malformed path is treated as withdrawn; the session stays up.
- NOS does not originate SR policies in BGP, and does not send them to eBGP peers. Import and export policies do not apply to these families.
- SR policies are powerful: a controller can steer your traffic. Accept these families only from trusted iBGP peers.

`show segment-routing policy` shows who sent the path: `from bgp <as>/<node>/<distinguisher>`.

## Check

- `show segment-routing policy [table <t>]`: each policy, its candidate paths and lists, the active one, and the reason when a path or list is not used.

  ```
  routing-table rt1:
    policy GOLD color 100 endpoint 10.255.0.4 binding-sid 15100: up
      candidate-path 200: active
        via 10.0.13.3 16004 weight 1
        segment-list VIA-C weight 3: valid
      candidate-path 100 algorithm 128: valid: a higher preference is active
        via 10.0.13.3 16104 weight 1
    on-demand color 200 algorithm 128: next hops 10.255.0.4
  ```

- `show route table rt1` ends a steered route with `sr-policy GOLD`, or `sr-policy on-demand 200`.
- `GET /v1/segment-routing/policies[?table=<t>]` gives the same over REST; `GET /v1/routes/<t>` has `sr_policy` on each candidate.
- The kernel: `ip nexthop` (label stacks and weights), `ip -f mpls route show <binding SID>`.
- A policy that stays down: compare the first segment with `show ospf segment-routing` or `show isis segment-routing`, and read the reason of the list.

## Limits

- No steering per flow, composite path, BFD on a policy, SRLB, computation of a path from constraints, or PCEP. NOS receives policies in BGP but does not originate them.
- A transit router does not protect a segment: after a failure in the middle of the path, traffic waits for the IGP.
- An SRv6 segment list uses one next hop, also when the route to its first segment has several.
- When a local link goes down, the kernel removes the nexthop groups over it, and NOS then installs the routes again one by one. The backup route carries the traffic during that time.

## Configuration reference

All settings are under `routing-table <t> segment-routing`.

| Setting | Values | Default |
|---|---|---|
| `segment-list <name> segment <n> prefix` | router address | - |
| `segment-list <name> segment <n> algorithm` | 0, 128 to 255 | 0 |
| `segment-list <name> segment <n> label` | 16 to 1048574 | - |
| `segment-list <name> segment <n> sid`, `usid` | IPv6 address | - |
| `segment-list <name> usid-block-length` | 32, 48 | 32 |
| `policy <name> color` | 1 to 4294967295 | - |
| `policy <name> endpoint` | address, `0.0.0.0` and `::` for null | - |
| `policy <name> binding-sid` | 16 to 23999 | none |
| `policy <name> drop-upon-invalid` | `true`, `false` | `false` |
| `policy <name> candidate-path <preference> segment-list <list> weight` | 1 to 4294967295 | 1 |
| `policy <name> candidate-path <preference> algorithm` | 0, 128 to 255 | - |
| `on-demand <colour> algorithm` | 0, 128 to 255 | - |

`color-steering` (`true`, `false`; default `false`) is on a BGP peer-group.

Test: `nos-e2e sr-policy` (SR-MPLS), `nos-e2e sr-policy-bgp` (policies from BGP) and `nos-e2e srv6-usid` (SRv6).
