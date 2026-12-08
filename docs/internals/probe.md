# Probe internals (ping, traceroute, mtr)

How `nos-probe` (binary `nos-probed`) is built. Rules for editing the crate: [`probe/CLAUDE.md`](../../probe/CLAUDE.md). Operator guide: [ping](../protocols/ping.md).

## Session flow

- `server.rs` takes a `ProbeRequest::Run`, checks the role (`allowed()`, then `GetUserRole` at `nos-configd`), resolves a name through `nos-dns`, builds the plan against `Config.probe_policy` (`limits::plan`) and takes a session slot.
- `script.rs` turns the plan into a send order: ping (one probe per interval), mtr (one probe per TTL per cycle), traceroute (`queries` probes per TTL). Probes are paced by a token bucket.
- `socket.rs` runs the loop over `nos-probe-socket` (raw ICMP or ICMPv6 socket bound to the VRF device, one UDP socket for the traceroute `udp` method). `tracker.rs` matches each reply to its probe by the echo id and sequence, or by the quoted UDP ports, and times out the rest.
- `ProbeEvent`s stream back (`Reply`, `Timeout`, `SendError`, `HopStats`, then `Done`). The client closing the connection ends the session at once.

## Packets

- `packet.rs` builds the echo request (8-byte timestamp payload, fixed pattern) and parses replies. A Time Exceeded or Destination Unreachable carries the quoted original header: RFC 792 gives the IP header plus 8 bytes, RFC 4443 as much as fits. Short, foreign or malformed bytes give `None`.
- The ICMPv6 checksum is filled by the kernel; the ICMPv4 one is RFC 1071.

## Statistics

`stats.rs` keeps integer mean and standard deviation per hop (Welford): `Snt`, `Loss%`, `Last`, `Avg`, `Best`, `Wrst`, `StDev`.

## nos-e2e ping

Phase `ping` puts `eth1` of both routers in `rt1` and checks over REST: ping with and without the table (the VRF binding), loss on an unused address, `send_error` on a missing route, traceroute and mtr, the policy limits, a read-only user refused, a second session refused, a dropped stream ending the session.
