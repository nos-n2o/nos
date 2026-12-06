# nos-dhcp — shared DHCPv4 packet pieces (#1743, #1841)

A leaf crate with **no NOS dependencies and no dependencies at all**. Used by `nos-ztpd` (client) and, later in the same PR series, `nos-relayd` and the lab stub.

- Header constants, cookie, option codes, `MsgType` (all eight types).
- `options(pkt)`: bounded walker, `(code, value)` pairs; `None` for a short packet, a missing cookie or an option that runs past the end. Never panics.
- `Builder`: zeroed header, cookie, options, End. Values over 255 bytes are cut.
- `checksum` (RFC 1071) and `ipv4_udp`: an IPv4+UDP packet with both checksums, for the relay's L2 unicast reply.
- Not here: client state machine (`ztp/`), option 82 and `DHCPv6` relay messages (added with `nos-relayd`).
