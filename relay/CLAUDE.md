# nos-relay — DHCP relay (`nos-relayd`, #1743)

One fixed process (uid 10019, `Role::Relayd`, file caps `cap_net_raw,cap_net_bind_service`). Operator page: `docs/protocols/dhcp-relay.md`. Packet edits are pure and live in `nos-dhcp` (`agent`, `v6`).

## Rules that bite

- `core.rs` is pure: attach points to `LinkConfig` (`desired_links`), option 82 content, `pick_v4`/`pick_v6` (reply to link). `hub.rs` is the sockets and is excluded from coverage; the `dhcp-relay` e2e phase tests it.
- Sockets, no `unsafe`: per link a client socket bound to the link device (v4 `0.0.0.0:67`, v6 `[::]:547` joined to `ff02::1:2`) and `L2Unicast` for the reply to a client with no address. Per (family, VRF device, source address) one server socket bound to that address, shared by links. All use `SO_REUSEADDR`.
- A reply must come from a configured server and finds its link by `giaddr`, then by the echoed circuit id (anycast: shared `giaddr`). Never loosen either check.
- A client unicast to the server socket (RFC 5107 renew to the relay address) goes through the client path.
- A changed link is stopped and opened again; a link that fails to open (device, VRF or address missing) is retried every 5 s. Counters live in `state::Shared`, keyed (device, family).
- `Role::Relayd` may query `nos-interfaced` (`GetInterface`, `GetBroadcastDomain`) and `nos-ribd` (`GetVrfName`) only.
