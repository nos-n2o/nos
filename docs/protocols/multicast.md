# Routed multicast (IGMP/MLD, PIM-SM, PIM-SSM, BSR)

`nos-mrouted` routes IPv4 and IPv6 multicast between the links of a routing table. One process serves every table; each table with `multicast-routing enabled` gets one kernel multicast routing table per family, inside its VRF.

- IGMPv1/v2/v3 (RFC 3376) and MLDv1/v2 (RFC 3810), router side: querier election, group and source membership, older-version compatibility.
- PIM-SM (RFC 7761): Hellos, DR election, Join/Prune, shared tree toward an RP, Register/Register-Stop, SPT switchover. PIM-SSM in the SSM ranges.
- RP discovery by static RP and by BSR (RFC 5059).
- Not supported: Auto-RP, MSDP, BIDIR-PIM, anycast RP, static SSM mapping, PIM-DM.

## Configure

Turn multicast routing on in a table, then on each link:

```
edit routing-table rt1
set multicast-routing enabled
exit
edit interface eth1
set multicast igmp
set multicast mld
set multicast pim enabled
```

- A link is a subinterface (`eth1` is `eth1` tag 0), a port-aggregate subinterface or a broadcast domain SVI. The link's routing table must have `multicast-routing enabled`.
- `multicast igmp` / `multicast mld`: run the router side on the link. Options: `igmp-version 2|3` (default 3), `mld-version 1|2` (default 2), `query-interval` (125 s), `query-response` (10 s), `robustness` (2), `last-member-query` (1000 ms), `ttl-threshold` (1).
- `multicast pim enabled`: run PIM on the link. Options: `hello-interval` (30 s), `dr-priority` (1), `join-prune-interval` (60 s), `prune-delay` (500 ms).
- In the table (`multicast-routing ...`):
  - `ssm-range <prefix>`: SSM ranges; none set means `232.0.0.0/8` and `ff3x::/32`.
  - `rp <address> [group <prefix>] [override]`: a static RP; no group means every group of its family.
  - `rp-candidate <local address> [priority] [group] [adv-period]`: offer this router as RP through the BSR.
  - `bsr-candidate <local address> [priority] [hash-mask-length]`: stand for BSR election.
  - `spt-threshold immediate|infinity` (default `immediate`), `register-suppression <s>` (60), `register-source <local address>`.

### Rules the commit checks

- A link with `multicast` needs a table with `multicast-routing enabled`.
- A version needs its protocol (`igmp-version` needs `igmp`).
- On a broadcast domain, the bridge querier (`multicast-querier`) and `multicast igmp|mld` exclude each other: the router queries on the SVI.
- At most 32 multicast links per table, 31 when PIM runs in the table (the register device takes one kernel VIF).
- An RP group range must not overlap an SSM range; a candidate RP/BSR and `register-source` must be an address of a link of the table.

## Behaviour

- Link-local groups (`224.0.0.0/24`, `ff02::/16`, VRRP's `224.0.0.18` included) are never routed or reported.
- In an SSM range only `(S,G)` exists: IGMPv2/MLDv1 reports and `(*,G)` joins are ignored and counted (`ssm_ignored` in `show ip igmp interface`).
- RPF (which link faces a source or the RP) comes from the table's RIB. With several next hops (ECMP/UCMP) the highest next-hop address wins, so every router of a LAN picks the same upstream. A next hop in another VRF is an RPF failure.
- Group to RP: the longest group range; among them a static entry with `override` wins, else a BSR-learned RP wins over a static one; then the lowest priority, the highest RFC 7761 hash value, the highest address.
- SPT switchover: a last-hop router joins the source at the first packet (`immediate`). The kernel reports the first packet on the source tree (`WRONGVIF`, about one per 3 s), the entry's incoming link is changed in place and an `(S,G,rpt)` Prune goes to the RP. Up to about 3 s of traffic can still arrive on the shared tree; nothing is lost.
- A flow with no packet for 30 s is removed (a paused stream is installed again at its first packet).
- `nos-mrouted` restart: the kernel drops the multicast routes with the sockets; they come back from IGMP/MLD and PIM state, so forwarding can stop for up to one query interval.
- Under an anycast gateway (EVPN), each PE queries on its own SVI: queries are not sent over the VXLAN tunnel.
- Assert (two forwarders on one LAN) is computed but not applied to the kernel: the LAN gets duplicates until one join state times out.
- EVPN OISM (RFC 9625) uses this routing between the domains of an IP-VRF: [EVPN/VXLAN, OISM](evpn-vxlan.md#route-multicast-between-domains-oism).

## Show

| Command | REST | Shows |
|---|---|---|
| `show ip mroute`, `show ipv6 mroute` | `GET /v1/mroute` | `(S,G)` entries (iif, oifs, SPT bit, register state, counters) and `(*,G)` join state |
| `show ip igmp groups`, `show ipv6 mld groups` | `GET /v1/multicast/membership` | groups per link, mode, sources, version |
| `show ip igmp interface`, `show ipv6 mld interface`, `show ip pim interface` | `GET /v1/multicast/interfaces` | querier, DR, neighbors, ignored SSM reports |
| `show ip pim neighbor` | `GET /v1/pim/neighbors` | PIM neighbors |
| `show ip pim rp`, `show ip pim rp-hash <table> <group>` | `GET /v1/pim/rp`, `GET /v1/pim/rp-hash` | the RP-Set, the RP of one group |
| `show ip pim bsr` | `GET /v1/pim/bsr` | the elected BSR |

## Requirements

- Kernel: `CONFIG_IP_MROUTE`, `CONFIG_IP_MROUTE_MULTIPLE_TABLES`, `CONFIG_IPV6_MROUTE`, `CONFIG_IPV6_MROUTE_MULTIPLE_TABLES`, `CONFIG_IP_PIMSM_V2`, `CONFIG_IPV6_PIMSM_V2`.
- `nos-mrouted` holds `cap_net_admin` and `cap_net_raw` only.

Internals: [`mrouted/CLAUDE.md`](../../mrouted/CLAUDE.md), kernel notes in [`mroute/CLAUDE.md`](../../mroute/CLAUDE.md).
