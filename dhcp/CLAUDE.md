# nos-dhcp — shared DHCPv4 packet pieces (#1743, #1841)

A leaf crate with **no NOS dependencies and no dependencies at all**. Used by `nos-ztpd`, `nos-dhcpcd`, `nos-relayd` and the lab stub.

- Header constants, cookie, option codes, `MsgType` (all eight types).
- `options(pkt)`: bounded walker, `(code, value)` pairs; `None` for a short packet, a missing cookie or an option that runs past the end. Never panics.
- `Builder`: zeroed header, cookie, options, End. Values over 255 bytes are cut.
- `checksum` (RFC 1071) and `ipv4_udp`: an IPv4+UDP packet with both checksums,; `udp_payload` undoes it.
- `agent`: relay edits of a v4 packet (`relay_request`: hops, `giaddr`, option 82 last, spoof/hop/option-82 drops; `parse_reply`, `delivery`). `v6`: Relay-forward/Relay-reply (RFC 8415). Both pure, bounded, tested with hostile input.
- `v4`: client and server messages, options 121 and 224/225. `v6_client`: the same for DHCPv6.
