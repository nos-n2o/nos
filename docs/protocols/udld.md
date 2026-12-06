# UDLD (unidirectional link detection)

`nos-udldd` finds a link that carries traffic in one direction only (a half-broken fibre pair, a bad transceiver) and, if you ask for it, takes the link down so traffic and spanning tree do not blackhole.

## Compatibility: read this first

- The protocol is UDLD as in RFC 5171 (the Cisco protocol): frames to `01:00:0C:CC:CC:CC`, LLC/SNAP `00:00:0C` / `0x0111`.
- **No interoperability with Cisco or any other vendor is claimed or tested.** The proof is NOS to NOS and unit vectors.
- What RFC 5171 does not fix, and what we chose:
  - the byte layout of the Echo TLV value (ours: `count:u16`, then per pair `len:u8 device-id`, `len:u8 port-id`);
  - the ratio R between message interval and holdtime (3), the number N of detection echoes (one per new neighbour) and the default timeout interval (5 s);
  - the odd-length checksum rule follows the RFC text (the odd byte is the low byte of an extra word).
- The golden frames in `udld/tests/vectors.txt` have scapy framing (802.3, LLC, SNAP) but a hand-packed PDU: scapy has no UDLD layer.
- Only normal mode exists: silence from the neighbour is never acted on (no aggressive mode).

## Configure

- `set interface <name> udld log|shutdown`: `off` is the default.
  - `log`: a unidirectional link is logged; the link stays up.
  - `shutdown`: the link is also taken down (err-disabled).
- `set interface <name> udld-recovery <secs>` (30 to 86400): release an err-disabled link after this delay and probe again. Without it only `clear udld <name>` releases it.
- Physical interfaces only. Both ends of the link need UDLD on.

## Operate

- `show udld`: per interface the mode, the verdict (`unknown`, `bidirectional`, `unidirectional`), the neighbours heard and whether UDLD holds the link down. REST: `GET /v1/udld`.
- `clear udld <name>` (alias `clear lldp unidirectional <name>`): release the link and restart detection. REST: `POST /v1/udld/<name>/clear`. If the cause is still there the link is err-disabled again.
- `show interface`: `err_disable_sources` lists `udld` (and `stp` for BPDU guard). The link stays down while any source, or `shutdown` in config, holds it; none releases another.

## How it works

- Each end sends a Probe every 7 s (every 15 s after the link was bidirectional for 4 messages). A Probe lists the neighbours the sender has heard in its Echo TLV.
- A new neighbour gets an Echo reply at once. A neighbour whose Echo list names us makes the link `bidirectional`.
- A neighbour heard for 5 s that never echoes us makes the link `unidirectional`: the other end does not hear us.
- A neighbour is forgotten after three of its message intervals without a frame.
- Turning UDLD off sends a Flush so the other end forgets us at once.

## Limits

- A restarted `nos-udldd` forgets its holds. `nos-interfaced` keeps the link down until `clear udld <name>`.
- The daemon reads the config every 5 s and reopens a lost socket on the next second; reaction to a config change or a recreated link is not immediate.
- A device-id is derived from hostname and machine-id: two clones with both equal ignore each other.
