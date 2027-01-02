# Known limitations

This page lists what NOS does not do. It owns the limits of the whole platform and links to the limit section of each protocol page. It does not copy text from those pages.

- Every limit line names an open issue (`#NNNN`) or says "by design". The PR that closes the issue deletes the line.
- Open issues: `gh issue list --label rfc-conformance`, or the links below.

## Platform

| Area | Limit | Tracking |
|---|---|---|
| Install | x86_64 only: the container image, or a disk image for virtual machines (virtio drivers only). No package, no installer, no bare-metal hardware support. See [Install a router](install.md). | #1756, #1837 |
| Upgrade | No schema version and no migration of a saved config. A renamed field is not migrated. No rolling upgrade. See [Upgrading a router](upgrade.md#compatibility). | #1756 |
| Interfaces | The link speed is shown by `show interface` and cannot be set. | by design |
| Dataplane | Linux kernel dataplane. NOS sets no `tc` offload flag. Hardware offload on a NIC is untested. | by design |
| SSH | Password only (keyboard-interactive through PAM). No public keys, no `ssh host command`. See [SSH access](ssh-access.md). | by design |
| Roles | Three fixed roles. `operator` and `read-only` differ only in that `read-only` may not use `ping`, `traceroute` or `mtr`. See [Users, roles and AAA](protocols/aaa.md#local-users-and-roles). | by design |
| Management | Management is the shell, REST, RESTCONF, gNMI and syslog. No SNMP, NETCONF or metrics endpoint. gNMI is [Get, Set and Subscribe](protocols/gnmi.md) only: no gNOI, no OpenConfig models, no dial-out. BMP is a BGP feature only. See [RESTCONF](restconf.md). | by design |
| Container | The router container is not a security boundary against its own root user. See the [security warning](protocols/system.md#security-warning). The compose file keeps `systempaths=unconfined`; the e2e lab and `docker run` use the narrow form. | by design |

## Protocol pages

Each row links to the limit list of that page.

| Area | Where | Tracking |
|---|---|---|
| Users, roles, RADIUS, TACACS+ | [AAA: Limits](protocols/aaa.md#limits) | issues on that page |
| Access lists, flowspec | [Access lists: Not supported](protocols/acl.md#not-supported) | by design |
| BGP | [BGP: What is not supported yet](protocols/bgp.md#what-is-not-supported-yet), and the open list in [`bgp/TODO.md`](../bgp/TODO.md) | see section |
| OSPF | [OSPF: Features and behaviour](protocols/ospf.md#features-and-behaviour), end of the section | see section |
| OSPFv3 | [OSPFv3: Not supported](protocols/ospfv3.md#not-supported-yet) | see section |
| EVPN and VXLAN | [EVPN/VXLAN: Limits](protocols/evpn-vxlan.md#limits) | see section |
| Multicast | No multicast VPN (BGP MVPN, RFC 6514): a VRF over MPLS or SRv6 has no multicast, [OISM](protocols/multicast.md#multicast-between-the-sites-of-a-vrf) needs a VXLAN core. | #2073 |
| Spanning tree | [Spanning tree: Limits](protocols/stp.md#limits) | see section |
| IPv6 router advertisements | [Router advertisements: Not supported](protocols/radv.md#not-supported) | see section |
| Redistribution | [Routing tables: Redistribute static routes](protocols/routing-tables.md#redistribute-static-routes-into-bgp-ospf-or-ospfv3) | see section |
| BFD | [BFD: Use Demand mode](protocols/bfd.md#use-demand-mode) | by design |
