# DHCP client

NOS can take the address of a subinterface from a DHCPv4 and a DHCPv6 server (RFC 2131, 3442, 8415). The daemon is `nos-dhcpcd`. It only talks to the server: `nos-interfaced` puts the address on the link and `nos-ribd` installs the routes.

- [Set up a client](#set-up-a-client)
- [Profile keywords](#profile-keywords)
- [What the lease changes](#what-the-lease-changes)
- [IPv6](#ipv6)
- [Restarts](#restarts)
- [Refused leases](#refused-leases)
- [Show](#show)
- [Not supported](#not-supported)

## Set up a client

1. Create a profile with at least one family: `set dhcp-client-profile wan ipv4`.
2. Attach it: `set interface eth1 subinterface 0 dhcp-client wan`, and put the subinterface in a table: `set interface eth1 subinterface 0 routing-table rt1`. Without a table only the address is installed, no route.
3. Commit, then read `show dhcp client`.

The same with REST: `PUT /v1/transactions/<tx>/dhcp-client-profile/wan` and `PUT /v1/transactions/<tx>/interface/eth1/subinterface/0/dhcp-client`. The subinterfaces of a `port-aggregate` take a client too.

Rules at commit:

- No client on a loopback, and none on a link with a `dhcp-relay`.
- An `ipv6` profile needs `l3 accept-ra` on the link ([why](#ipv6)). A port aggregate itself has no `l3` settings: use a tagged subinterface for IPv6.

Zero-touch provisioning is another client. It runs only at factory default, so the two never meet.

`tools/nos-provision` flags: `--dhcp-client-profile`, `--dhcp-client-ipv4`, `--dhcp-client-ipv6`, `--dhcp-client-distance`, `--dhcp-client-hostname`, `--dhcp-client-id`, `--dhcp-client-release-on-shutdown`, `--dhcp-client-request-dns`, `--dhcp-client-request-ntp`, `--dhcp-client-interface <interface>[.<tag>]`, `--clear-dhcp-client <interface>[.<tag>]`.

## Profile keywords

| Keyword | Default | Meaning |
|---|---|---|
| `ipv4` | off | Run the DHCPv4 client. |
| `ipv6` | off | Run the DHCPv6 client, for one address (`IA_NA`). |
| `distance <1-255>` | `distance dhcp` of the table (254) | Administrative distance of the routes of the lease. |
| `hostname <name>` | not sent | DHCPv4 option 12. |
| `client-id <text>` | the MAC address | DHCPv4 option 61. A change takes a new lease. |
| `release-on-shutdown` | off | Give the lease back when the daemon stops. Off: the address stays over a restart. |
| `request-dns`, `request-ntp` | off | Ask for the servers. They are shown, not used by the router. |

## What the lease changes

- The address is on the link next to the static ones, with the lifetime of the lease in the kernel. It is not in the configuration. `show interface` lists it under `dhcp_leases`.
- DHCPv4 routes are in the table of the subinterface as source `dhcp`, distance 254: every other source wins. Set another distance per table (`set routing-table rt1 distance dhcp 200`) or per profile.
- Option 121 (classless routes) gives the routes. Option 3 (router) is used only when option 121 is absent.
- DHCP routes are not redistributed.
- You can make the leased address a static one (same address in `addresses`): the kernel address loses its lifetime and stays after the lease. A client that is still there declines the address and asks for another.
- A lease that is not renewed ends with its lifetime: the address and the routes go.
- When the client or its profile is removed from the configuration, the lease is given back to the server (RELEASE) and the address and the routes go at once.

## IPv6

DHCPv6 gives an address but no route. The default route comes from the Router Advertisements of the link, and the kernel handles it. Know this:

- `show route` does not list it, it cannot be redistributed, and distance 254 does not apply to it.
- It has the kernel metric 1024, like a NOS route. A NOS `::/0` in the same table (static, BGP, OSPF) replaces it. The next Router Advertisement adds it again after the NOS route: `ip -6 route` then lists both, and the kernel uses the NOS route. When the NOS route goes, the one of the Router Advertisement is used.
- The address is a `/128`. On-link prefixes come from the Router Advertisements too.

## Restarts

- `nos-dhcpcd` restarts: the address and the routes stay. The client reads its address from `nos-interfaced` and asks the server to confirm it.
- `nos-interfaced` restarts: the address stays in the kernel and the client sends the lease again.
- `nos-ribd` restarts: the routes stay (startup hold) and the client sends them again.
- `nos-dhcpcd` and `nos-interfaced` restart at the same time: nobody knows the lease. The address goes and the client takes a new lease.
- Nothing is saved to disk: after a reboot the client starts from nothing.

## Refused leases

DHCP has no authentication: any host on the link can answer. NOS refuses, and shows in `last_error`:

- An address that is unspecified, loopback, multicast, broadcast or link-local.
- A DHCPv4 prefix length outside /8 to /32, a lifetime under 10 s. T1 is never under 5 s.
- A route with a router outside the subnet of the lease, to loopback or multicast, or to a prefix of /1 to /7 (it would cover a large part of the default route). Only these routes are left out. Limits: 64 routes, 8 DNS and 8 NTP servers.
- An address that the router already has as a static one: the client declines it (DHCPDECLINE) and logs it.

A rogue server can still give a wrong address or a wrong default route. Use DHCP only on a link that you trust, or where the switch filters DHCP servers.

## Show

- `show dhcp client [detail]` and `GET /v1/dhcp-client`: per link and family, the state, the address, the server, the time left, the routes and the counters `binds`, `renewals`, `naks`, `expiries`, `declines`.
- States: `no-link`, `init`, `selecting`, `requesting`, `rebooting` (confirms an address from before a restart), `bound`, `renewing` (T1), `rebinding` (T2).
- Events: `dhcp-client-bound`, `dhcp-client-renewed`, `dhcp-client-lost` (with `reason`).

No lease?

- `no-link`: the link is down or absent.
- `selecting` for a long time: no server answers. Look with `monitor traffic interface eth1 filter port 67`.
- A `last_error`: the server answered, and NOS refused the offer.

## Not supported

- Prefix delegation (`IA_PD`), temporary addresses, DHCPv6 rapid commit, reconfigure.
- ARP probe of a DHCPv4 address before use (RFC 5227). Only the addresses of the router itself are checked.
- Use of the DNS and NTP servers of the lease by the router.
