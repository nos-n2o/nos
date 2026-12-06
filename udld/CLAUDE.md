# nos-udld — UDLD (RFC 5171) daemon

Unidirectional Link Detection (Cisco UDLD, RFC 5171): `nos-udldd`, one fixed process, a raw `AF_PACKET` socket per `Interface` with `udld log|shutdown` (`L2Socket::open_udld`, 802.3 + LLC/SNAP to `01:00:0C:CC:CC:CC`, protocol `0x0111`). Never touches rtnetlink; `CAP_NET_RAW` only.

## Modules

- `packet.rs`: frame and PDU codec, the RFC checksum, bounded `decode` (never panics; discards what the RFC says to discard).
- `machine.rs`: pure per-port state machine (no I/O, no clock; time is whole seconds passed in): neighbour cache, echo list, Mfast 7 s / Mslow 15 s, holdtime 3 x interval, detection window 5 s. Verdicts `Unknown`, `Bidirectional`, `Unidirectional`. Normal mode only: silence is never acted on.
- `daemon.rs`: the one actor (tick, reader tasks, IPC commands, config poll every 5 s, `SetErrDisabled { source: Udld }` pushes to `nos-interfaced`, recovery timer). `server.rs`: `allowed()` (`User`/`Restd`), `show udld`, `clear udld`.

## Rules that bite

- **No interoperability is claimed.** The Echo TLV value layout is not in the RFC (ours: `count:u16`, then `len:u8 device`, `len:u8 port` per pair), nor are R (3), N (1 echo per new neighbour) or the default timeout (5 s). The odd-length checksum rule follows the RFC text. Proof is NOS to NOS plus the vectors in `tests/vectors.txt`: scapy builds only the 802.3/LLC/SNAP framing, the PDU is hand-packed from the RFC layout (`tests/gen_vectors.py`).
- The err-disable set of `Udld` is separate from `Stp` and from config `shutdown`: the link is down while any holds it. A restarted `nos-udldd` forgets its holds and never pushes a release it did not cause: `nos-interfaced` keeps the link down until `clear udld <if>` (which always pushes the release).
- `physical interfaces only` (a loopback is rejected at commit). A dead socket is reopened on the next 1 s tick; link events are not subscribed (`ponytail:` in `daemon.rs`).

Details: [UDLD guide](../docs/protocols/udld.md), `nos-e2e udld`.
