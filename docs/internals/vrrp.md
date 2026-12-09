# nos-vrrpd internals

Rules for editing are in `vrrp/CLAUDE.md`. This page is the module map and the `nos-e2e vrrp` narrative.

## Modules

| Module | What |
|---|---|
| `packet.rs` | VRRPv3 encode/decode, IPv4/IPv6 headers, Ethernet frames, GARP, unsolicited NA (pure) |
| `state.rs` | RFC 9568 s6.4 machine: actions out, `now` in (pure) |
| `router.rs` | `VrCfg` (virtual router + device + source address), params from tracking, frames, the shared status |
| `socket.rs` | the per-virtual-router task over a `Port` (the `AF_PACKET` socket, or a test channel) |
| `reconcile.rs` | config resync, resolution through `nos-interfaced` (`GetInterface`/`GetBroadcastDomain`), task lifecycle, re-push tick |
| `active.rs` | the Active set pushed to `nos-interfaced` (`PushVrrpActive`, whole set) |
| `track.rs` | `track bfd` through `nos_daemon::bfd_client`, one client per routing table |
| `link_client.rs` | `nos-interfaced`'s link stream (copy of `nos-radvd`'s) |
| `server.rs` | `show vrrp` |

## Kernel side (`nos-interfaced`, `interface/src/driver/vrrp.rs`)

- Macvlan `vr<4|6><vrid hex>-<parent ifindex hex>`, mode bridge, address the VMAC, alias `nos:vrrp`, master the parent's VRF, MTU the parent's, `addr_gen_mode=1` and `accept_dad=0`.
- Virtual addresses as `/32` / `/128` with the NOS `IFA_PROTO` marker, only while Active.
- Accept-mode off and Active: clsact ingress on the macvlan, prio 5 (IPv4 drop per address), prio 6 (ICMPv6 type 135/136 pass), prio 7 (IPv6 drop per address). Removed by priority otherwise.
- IPv4 parent: `arp_ignore=1`, so only the macvlan answers ARP for a virtual address.
- Bridge parent: the VMAC as a permanent `self` FDB entry; removed with the macvlan.

## Why AF_PACKET and not a raw IP socket

The advertisement must leave with the VMAC as source MAC and the parent's address as source. A frame built whole on the parent gives both without a socket per macvlan or source-address tricks, and needs no new FFI crate: `nos-l2-socket` already exists. The macvlan in bridge mode does not receive frames whose source is its own MAC (a peer's advertisement carries the same VMAC), so receiving on the parent is also the only option.

## `nos-e2e vrrp`

A docker LAN joins both routers' `eth1` and a host; router-a also has `eth2` on a second network, tracked with decrement 150. Group 10 (one IPv4, one IPv6 virtual address), priorities 200/100. The phase checks the REST states, the kernel addresses and macvlans, the host's `arping` (VMAC), accept-mode off (ping fails, `accept_drops` grows) and on (ping answers), the takeover by a SIGINT of `nos-vrrpd` (priority 0) and by `eth2` shut down, preemption back, and a group on a broadcast domain (VMAC permanent in the bridge FDB, anycast MAC refused).
