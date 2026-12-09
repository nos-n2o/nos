# VRRP

NOS runs VRRP version 3 (RFC 9568) for IPv4 and IPv6 in `nos-vrrpd`. A group shares one or more virtual addresses between routers on a LAN; the Active router answers for them with a virtual MAC, the others wait as Backup.

## Configure a group

A group attaches to an interface, a subinterface or a broadcast domain SVI. The attach point needs a `routing-table` and, for an IPv4 virtual address, an IPv4 address of its own.

```
edit interface eth1 subinterface 0
set vrrp-group 10 virtual-address 192.0.2.1
set vrrp-group 10 virtual-address 2001:db8::1
set vrrp-group 10 priority 200
commit
```

| Keyword (under `vrrp-group <vrid>`) | Values | Default |
|---|---|---|
| `virtual-address` | IPv4 or IPv6 address, repeatable | none (one is required) |
| `priority` | 1 to 254 | 100 |
| `preempt` | `enabled`, `disabled` | `enabled` |
| `preempt-delay` | seconds, 0 to 3600 | 0 |
| `advertisement-interval` | centiseconds, 1 to 4095 | 100 |
| `accept-mode` | flag | off |
| `track interface <device> decrement <n>` | n 1 to 254 | none |
| `track bfd <peer> profile <bfd-profile> decrement <n>` | n 1 to 254 | none |
| `shutdown` | flag | off |

- The vrid is 1 to 255 and unique per device (an interface and its subinterface 0 share one device).
- The IPv4 and IPv6 addresses of one group run as two virtual routers, with the virtual MACs `00:00:5e:00:01:<vrid>` and `00:00:5e:00:02:<vrid>`.
- Set the same vrid and virtual addresses on every router of the LAN; give the preferred Active router the highest priority.

## What the routers do

- The Active router holds the virtual addresses on a macvlan with the virtual MAC, answers ARP and Neighbor Discovery for them and sends an advertisement every interval. On becoming Active it sends a gratuitous ARP (IPv4) or an unsolicited Neighbor Advertisement (IPv6) per address, so hosts update their caches.
- A Backup takes over after three intervals plus a skew that depends on its priority, or at once when the Active router stops (it sends priority 0).
- `track` lowers the priority while a device is down or a BFD session is not Up. With `preempt enabled` a router whose priority is now higher than the Active one's takes over.
- With `accept-mode` off (the default) the Active router drops packets addressed to a virtual address, except Neighbor Discovery; ARP is always answered. Turn it on to ping or manage the router at the virtual address.

## Limits

- The address owner (priority 255, a virtual address that is the router's own address) is not supported: the commit is refused.
- VRRPv2, its authentication and unicast advertisements are not supported.
- A broadcast domain with an `anycast-gateway-mac` cannot also have a `vrrp-group` (refused at commit); a port-aggregate subinterface cannot have one either.

## Check the state

`show vrrp` (REST `GET /v1/vrrp`) lists every virtual router: attach point, device, vrid, family, state (`initialize`, `backup`, `active`), configured and effective priority, the Active router's address, and in detail the virtual addresses, the interval in use, accept mode with its drop counter and the advertisement counters.

```
show vrrp
```

A state change is logged: `vrrp state changed interface=<attach> vrid=<n> family=<ipv4|ipv6> state=<state>`.
