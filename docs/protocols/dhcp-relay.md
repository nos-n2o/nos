# DHCP relay

NOS can relay DHCPv4 and DHCPv6 between clients on a link and servers that sit elsewhere. It is a relay only: NOS has no DHCP server. To take an address from DHCP, see [DHCP client](dhcp-client.md); a link has a relay or a client, not both. The daemon is `nos-relayd` (RFC 2131, 1542, 3046, 3527, 5107, 8415). It holds `cap_net_raw` and `cap_net_bind_service`.

- [Set up a relay](#set-up-a-relay)
- [Profile keywords](#profile-keywords)
- [DHCPv4 rules](#dhcpv4-rules)
- [DHCPv6 rules](#dhcpv6-rules)
- [VRFs and anycast gateways](#vrfs-and-anycast-gateways)
- [Show and count](#show-and-count)
- [Not supported](#not-supported)

## Set up a relay

1. Create a profile with at least one server: `dhcp-relay-profile <name> server <address>`. A v4 server turns on the v4 relay, a v6 server the v6 relay. A profile can have both.
2. Attach it: `dhcp-relay <name>` on an `interface`, a `subinterface` or a `broadcast-domain` (SVI). A device gets one profile; the first attachment wins.
3. The link needs an address of each served family (v4: any; v6: global or unique-local, never link-local only).

`tools/nos-provision` flags: `--dhcp-relay-profile`, `--dhcp-relay-server` (repeat), `--dhcp-relay-interface`, `--dhcp-relay-source-interface`, `--dhcp-relay-option82`, `--dhcp-relay-link-selection`, `--dhcp-relay-server-id-override`, `--clear-dhcp-relay <interface>`.

## Profile keywords

| Keyword | Default | Meaning |
|---|---|---|
| `server <address>` | none (1 to 8) | A server. `routing-table` on it reaches the server in another table; default is the link's table. No unspecified, loopback or multicast address. |
| `source-interface <interface>` | link address | Its address is the source of relayed packets and the v4 `giaddr`. Needs an address of each served family. With v4 servers it needs `option-82 enable` or `link-selection`. |
| `option-82 enable` | off | Add relay agent information (RFC 3046). |
| `option-82 circuit-id <text>` | interface name | Sub-option 1; also the DHCPv6 Interface-Id. |
| `option-82 remote-id <text>` | none | Sub-option 2, sent only when set. It must be unique across the network. |
| `link-selection` | off | Sub-option 5 with the client subnet (RFC 3527, v4). |
| `server-id-override` | off | Sub-option 11 with the link address (RFC 5107, v4). The client then renews by unicast to the relay. |
| `max-hops <1..16>` | 8 | Drop at this hop count. |
| `rate-limit <pps>` | 100 | Client packets per second per link; burst is twice that. |

## DHCPv4 rules

- A client packet gets `giaddr` = `source-interface` address, else the first v4 address of the link. `hops` goes up by one.
- With `giaddr` already set (another relay), the packet goes on untouched except `hops`, with no option 82. A `giaddr` that is an address of this router is dropped (`giaddr_spoof`).
- Option 82 from a client with `giaddr` 0 is dropped (`option82_present`). Option 82 is added as the last option; when it does not fit the MTU the packet goes without it (`option82_skipped`).
- Every server gets a copy. Only a configured server may answer.
- A reply loses option 82. Its link is found by `giaddr` (a link address), else by the circuit id the server echoed. A reply that fits no link is dropped (`unmatched`).
- Delivery (RFC 2131 s4.1): `ciaddr` set, unicast to it; broadcast flag set or no `yiaddr`, broadcast on the link; else a frame to the client MAC with IP destination `yiaddr` (the client has no address yet, so ARP cannot work).

## DHCPv6 rules

- A client message becomes a Relay-forward: hop count 0, `link-address` = first global address of the link, `peer-address` = client source, Relay Message and Interface-Id (the circuit id).
- A Relay-forward from a downstream relay gets hop count + 1; at `max-hops` it is dropped. `link-address` is 0 when the downstream relay has a global address.
- A Relay-reply goes to its `peer-address`, port 546 (547 for a nested relay message), by Interface-Id, else `link-address`. The inner message is not edited.
- Only a configured server may answer.

## VRFs and anycast gateways

- The client socket is bound to the link device; each server socket is bound to the server's VRF device and the source address. A server in another table needs the source address to exist in that table.
- With an anycast gateway (the same SVI address on every VTEP) set `source-interface` to a loopback unique to the router and turn on `link-selection` (or option 82). The server then answers the loopback and echoes the circuit id, which finds the link. A server that does not echo option 82 gets `unmatched`.

## Show and count

- `show dhcp-relay` and `GET /v1/dhcp-relay`: per link and family, the profile, `requests_relayed`, `replies_relayed` and the drops: `malformed`, `hop_limit`, `giaddr_spoof`, `option82_present`, `no_address`, `rate_limited`, `unmatched`, `server_unreachable`, `option82_skipped`.
- Log lines: `relayed discover`, `relayed offer`, `relayed v6 message`, `relayed v6 reply`.
- Removing the attach point removes its counters.

## Not supported

- A DHCP server, DHCP snooping, route install for prefix delegation.
- Layer-2 relay (RFC 6221 LDRA), relay-supplied options (RFC 6422), DHCPv6 multicast server address `ff05::1:3`.
- One `giaddr` per link: secondary subnets use the first address.
- Option 82 sub-option 10 (RFC 5010) and the DHCPv4 `hops` rule beyond `max-hops`.

Internals: [DHCP relay internals](../internals/dhcp-relay.md).
