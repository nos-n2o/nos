# nos-mdb

Hand-encoded Linux bridge MDB dump (`RTM_GETMDB`) over a plain `NETLINK_ROUTE` socket (`netlink-packet-route 0.33` has only commented-out MDB constants, `rtnetlink` no handle). No NOS dependencies, like `nos-nexthop`. Users: `nos-interfaced` (`GetMdb`, #1577) and `nos-fdbd` (reads the bridge MDB, writes VXLAN MDB entries, #1579).

## API

- `dump(bridge_ifindex) -> io::Result<Dump>` **blocks**: call from `spawn_blocking`. The kernel ignores the request's bridge index and dumps every bridge, so `dump_part` filters on the `br_port_msg.ifindex` of each reply message (`0` keeps all).
- `Dump { entries: Vec<PortEntry>, routers: Vec<RouterPort>, skipped_l2 }`. `PortEntry { bridge, group, vid, port, permanent, mode, timer, source, sources }`: one row per (group, port); `vid` 0 = none; `timer` in centiseconds (`USER_HZ`); `mode` only with IGMPv3/MLDv2; an `(S,G)` row has `source`, the `(*,G)` row lists `sources` with their timers. A group whose `br_mdb_entry.proto` is neither IPv4 nor IPv6 (an L2 MAC group) is counted in `skipped_l2`. `RouterPort { bridge, port, permanent }`.
- Decoding is bounds-checked, ignores unknown attributes and never panics (`InvalidData` for a short or inconsistent buffer; proptest in `decode_tests.rs`).

## VXLAN MDB writes and watch (#1579)

- `vxlan_add`/`vxlan_del(vxlan_ifindex, source, group, dst, vni)` block (`spawn_blocking`); `RTM_NEWMDB`/`RTM_DELMDB`, `NLM_F_ACK`, add is create-or-replace. Body `br_port_msg { AF_BRIDGE, ifindex = the vxlan device }`, `MDBA_SET_ENTRY` = `br_mdb_entry` (port = the vxlan device, state permanent, address, BE proto), `MDBA_SET_ENTRY_ATTRS` (nested) = `MDBE_ATTR_SOURCE` 1 (optional), `DST` 5, `SRC_VNI` 9 (u32). Checked on a 7.x kernel (v4, v6, `(S,G)`, delete, `ENOENT` on a second delete); the unit tests pin the bytes.
- The VXLAN MDB needs no link attribute: a plain non-`external` `vx<vni>` accepts it (Linux >= 6.5; older kernels answer an error). The bridge hands a group to `vx<vni>` only if it also has an entry for that port (`port_add`, #1753): with the VXLAN entry alone a listener behind a remote VTEP saw 0 of 5 datagrams in 2 of 4 runs, and the earlier passes came from a router port learned from a peer's query.
- `bridge mdb show` of iproute2 6.1 (the e2e helper image) does not print `dst`.
- `port_add`/`port_del(bridge, port, source, group)` write a permanent bridge-port entry (`br_port_msg.ifindex` = the bridge, entry port = the member; an optional `MDBE_ATTR_SOURCE`); `nos-fdbd`'s Type 7 sync (#1580) and its entry for the VXLAN port of a remote group (#1753).
- `watch(on_change)` blocks on a socket joined to `RTNLGRP_MDB` (26); the notification is not parsed, callers dump again.

## Wire facts (read from a real 7.x kernel, `tests/dump.hex` is the golden dump)

| Fact | Value |
|---|---|
| request | `RTM_GETMDB` 86, `NLM_F_REQUEST\|NLM_F_DUMP`, body `br_port_msg { u8 family = AF_BRIDGE (7); pad; u32 ifindex }` |
| reply type | **`RTM_GETMDB` (86)**, not `RTM_NEWMDB` (84); both accepted |
| nesting | `MDBA_MDB` > `MDBA_MDB_ENTRY` (a group) > `MDBA_MDB_ENTRY_INFO` (a port) = 28-byte `br_mdb_entry` (ifindex, state 1 = permanent, flags, vid, 16-byte address, **big-endian** proto, 2 pad) then `MDBA_MDB_EATTR_*` |
| eattrs | `TIMER` 1 (u32), `SRC_LIST` 2 (nested entries: `SRCATTR_ADDRESS` 1, `SRCATTR_TIMER` 2), `GROUP_MODE` 3 (u8: 0 exclude, 1 include), `SOURCE` 4, `RTPROT` 5 |
| router ports | `MDBA_ROUTER` 2 > `MDBA_ROUTER_PORT` 1 = u32 ifindex then attrs (`TYPE` 2: 2 = permanent) |
| `GROUP_MODE` | present only while the bridge runs IGMPv3 / MLDv2 |

The reply carries `NLM_F_MULTI`; the dump ends with `NLMSG_DONE`.

## Tests

`socket.rs` runs an unprivileged dump of a bridge that does not exist (empty); the golden dump covers v4, v6, include/exclude, source lists, VLAN, host-joined and router ports. The `l2-mcast-snooping` e2e phase proves it end to end.
