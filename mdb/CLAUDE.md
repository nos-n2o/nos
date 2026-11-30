# nos-mdb

Hand-encoded Linux bridge MDB dump (`RTM_GETMDB`) over a plain `NETLINK_ROUTE` socket (`netlink-packet-route 0.33` has only commented-out MDB constants, `rtnetlink` no handle). No NOS dependencies, like `nos-nexthop`. First user `nos-interfaced` (`GetMdb`, #1577); `nos-fdbd` will read it too (#1579). Read-only.

## API

- `dump(bridge_ifindex) -> io::Result<Dump>` **blocks**: call from `spawn_blocking`. The kernel ignores the request's bridge index and dumps every bridge, so `dump_part` filters on the `br_port_msg.ifindex` of each reply message (`0` keeps all).
- `Dump { entries: Vec<PortEntry>, routers: Vec<RouterPort>, skipped_l2 }`. `PortEntry { bridge, group, vid, port, permanent, mode, timer, source, sources }`: one row per (group, port); `vid` 0 = none; `timer` in centiseconds (`USER_HZ`); `mode` only with IGMPv3/MLDv2; an `(S,G)` row has `source`, the `(*,G)` row lists `sources` with their timers. A group whose `br_mdb_entry.proto` is neither IPv4 nor IPv6 (an L2 MAC group) is counted in `skipped_l2`. `RouterPort { bridge, port, permanent }`.
- Decoding is bounds-checked, ignores unknown attributes and never panics (`InvalidData` for a short or inconsistent buffer; proptest in `decode_tests.rs`).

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
