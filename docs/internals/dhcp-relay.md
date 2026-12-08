# DHCP relay internals

How `nos-relay` (binary `nos-relayd`) is built. Rules for editing the crate: [`relay/CLAUDE.md`](../../relay/CLAUDE.md). Operator guide: [DHCP relay](../protocols/dhcp-relay.md).

## Attach points and links

- `core::desired_links` turns the config into one `LinkConfig` per device: an `Interface` (kernel name), a `Subinterface` (`eth1`, or `eth1.<tag>`) or a `BroadcastDomain` (its bridge device). A device attached twice keeps its first attachment.
- `reconcile.rs` compares with the running links: a changed link is stopped and opened again, a link that fails to open is retried every 5 s.

## Sockets

- Per link: a client socket bound to the link device (v4 `0.0.0.0:67`, v6 `[::]:547` joined to `ff02::1:2`). A reply to a client with no address leaves through `nos-l2-socket`'s `L2Unicast`.
- Per (family, VRF device, source address): one server socket shared by the links that use it.
- `hub.rs` is this socket code and is the only part outside coverage; the `dhcp-relay` phase tests it.

## DHCPv4

- Packet edits are pure and live in `nos-dhcp` (`agent`): set `giaddr`, add option 82 last (circuit id, remote id, link selection, server id override), forward unchanged when `giaddr` is already set, drop on hop limit, own-`giaddr` and option 82 with `giaddr` 0.
- A reply must come from a configured server. It finds its link by `giaddr`, then by the echoed circuit id (anycast). Option 82 is stripped before the client sees it.
- Delivery: `ciaddr` set gives UDP unicast, broadcast bit or no `yiaddr` gives broadcast, else `L2Unicast` to `chaddr`.

## DHCPv6

`nos-dhcp::v6` wraps a client message in a Relay-forward (hop count, link address, peer address, Relay Message, Interface-Id) and unwraps a Relay-reply by Interface-Id to the peer on port 546.

## Counters

`state::Shared` keys counters by (device, family): relayed requests and replies, and drops by reason (`malformed`, `hop_limit`, `giaddr_spoof`, `option82_present`, `no_address`, `rate_limited`, `unmatched`, `server_unreachable`). One token bucket per attach point enforces `rate-limit`.
