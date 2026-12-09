# nos-vrrp — VRRPv3 daemon (`nos-vrrpd`)

One fixed process (like `nos-radvd`) running RFC 9568 for every `vrrp-group` on an `Interface`, a `Subinterface` or a `BroadcastDomain` SVI (schema `nos_proto::schema::vrrp`, #1766). Operator guide: [VRRP](../docs/protocols/vrrp.md); internals: [docs/internals/vrrp.md](../docs/internals/vrrp.md).

## Split of work

- `nos-vrrpd` only speaks the protocol: one `AF_PACKET` socket (`nos-l2-socket`) per virtual router on the parent device, family group `01:00:5e:00:00:12` / `33:33:00:00:00:12`. Frames are built whole (`packet.rs`): source MAC the VMAC, source address the parent's first IPv4 address (from config) or its link-local (from `nos-interfaced`'s status). `CAP_NET_RAW` only.
- `nos-interfaced` owns the kernel: one macvlan per virtual router (`macvlan_name`), the virtual addresses on it only while `PushVrrpActive` lists it, the accept-mode tc drop, `arp_ignore=1` on an IPv4 parent, the VMAC as a local FDB entry on a bridge parent.
- One group = two virtual routers (IPv4, IPv6), each its own machine, VMAC and macvlan.

## Rules that bite

- `PushVrrpActive` carries the whole Active set. `nos-vrrpd` pushes it on every transition and re-pushes it every 10 s tick (a restarted `nos-interfaced` starts with none); at start it pushes the empty set, so a crashed run's addresses come off.
- Transition order: `BecomeActive` (push, wait for `Applied`), then the advertisement, then GARP / unsolicited NA. A stop of an Active router sends priority 0 first, then removes the addresses.
- `state.rs` is pure (`now` passed in). Priority 255 never happens: the schema refuses it. A Backup that cannot preempt (`preempt disabled`, or inside `preempt-delay`) follows every advertisement; with preempt it ignores a lower one and its down timer takes over.
- `packet::decode` is the only parser of untrusted bytes, never panics (fuzz target `vrrp_packet`): TTL / hop limit 255, version 3, checksum with the pseudo-header (both families), count against length, IPv6 source link-local, destination the group.
- Tracking: `track interface` reads `nos-interfaced`'s link stream (`link_client`, copy of radvd's; absent or down trips it); `track bfd` registers through `nos_daemon::bfd_client` (one client per routing table, `Role::Vrrpd` admitted by `nos-bfdd`); not Up trips it. Effective priority never drops below 1.
- The socket loop (`socket.rs`) is generic over `Port`, so it runs in unit tests over a channel; only `open` touches the kernel. `nos-e2e vrrp` is the real test.
- `accept_drops` is read from the macvlan's tc counters (prio 5 and 7, `ACCEPT_PRIO_*`) every 5 s.

## Not built (v1)

Address owner (priority 255), VRRPv2 and its authentication, unicast peers, a VRID shared by two attach points on one device, `track` of an object other than a link or a BFD session.
