# nos-dhcp-client — DHCPv4 and DHCPv6 client (`nos-dhcpcd`, #2068)

One fixed process (`ServiceRef::DhcpClient`, `Role::Dhcpcd`, uid 10028, file caps `cap_net_raw,cap_net_bind_service`, no `cap_net_admin`, no rtnetlink). Operator page: [DHCP client](../docs/protocols/dhcp-client.md). Packets are in `nos-dhcp` (`v4`, `v6_client`).

## Modules

- `lease.rs`: `Lease` and every check of what a server sent, with the limits. `machine.rs`: what both families share (`Core`, trait `Machine`). `v4.rs`, `v6.rs`: the state machines. All pure, with the time and the random numbers as arguments.
- `socket.rs`: the sockets of one family, bound to the device. `link.rs`: the task of one subinterface (both families). `publish.rs`: its pushes to `nos-interfaced` and `nos-ribd`. `link_client.rs`: `SubscribeLinks`. `reconcile.rs`: config to tasks. `server.rs`, `state.rs`: `show dhcp client`.

## Rules that bite

- **The server is not trusted.** Every field passes `lease.rs` before it is kept. A new field needs its limit there.
- **DHCPv4 is received from a packet socket** (`nos-l2-socket`): `rp_filter` drops the answer to a link without an address. The UDP socket only sends and holds the port.
- **Address before route.** `publish.rs` pushes the lease, waits for `Applied`, then pushes the routes. Every push is the full set of the link. It is sent again every 30 s, in case a resync of the receiver used an older config; `nos-ribd` ignores an equal set.
- **Never push before `GetInterface` has answered.** An empty push would remove the address that a restart must keep. An address from before a restart is not confirmed: its routes are not pushed, `nos-ribd` keeps its own.
- **`PushDhcpRoutes` has the config name and the kernel device**: a port aggregate is `bond<id>` in the kernel.
- **Config removal gives the lease back**, a stop of the daemon does not (`release-on-shutdown`). A changed profile restarts the task and keeps the lease, except for a changed `client-id` or a family turned off.
- The link tests (`link_tests.rs`) run a whole life on the loopback device; VRF, unicast renewal and RELEASE are the `dhcp-client` phase of `nos-e2e`.
