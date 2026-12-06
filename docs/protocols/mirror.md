# Port mirroring (SPAN and ERSPAN)

A `mirror-session` copies the frames of one or more interfaces to a local interface (SPAN) or through an ERSPAN tunnel to a collector. The copy is made by `tc` on the source's `clsact`, before storm control and the ACL; the original frame is never changed. At most four sessions.

## Common operations

### Mirror an interface to a local port (SPAN)

1. `edit mirror-session s1`
2. `set source eth1 direction both` (`in`, `out` or `both`; `both` is the default)
3. `set destination-interface eth3`
4. Commit, then check with `show mirror-session`: the row for `eth1` shows `eth3` as destination, an empty state and growing packet and byte counters.

The destination is an existing physical interface that is not a bridge port, not a bond member and not one of the session's sources.

### Mirror to a collector (ERSPAN type II or III)

1. `edit mirror-session s1`
2. `set source eth1`
3. `set erspan-source 10.0.0.1`, `set erspan-destination 10.0.0.2` (same address family, IPv4 or IPv6, unicast)
4. `set erspan-routing-table mgmt` to run the underlay lookup in that VRF (default VRF when unset)
5. `set erspan-id 7`, `set erspan-version iii` (default `ii`)

`nos-interfaced` creates the tunnel device (`er` plus eight hex digits, marked `nos:erspan:<signature>`) and recreates it when a field changes; it removes the marked devices no session wants. `nos-acld` mirrors into it.

### Copy only what an ACL rule matches

Set `mirror <session>` on an ACL rule: the rule still permits or denies as configured, and its matched packets are also copied to the session. The session needs at least one source (use a source that carries no other traffic of interest if you only want the ACL copy). A rule whose session has no destination device yet installs without the copy and logs `mirror pending`.

## How it behaves

- Sources are interfaces or port aggregates (never an aggregate member: mirror the aggregate).
- Counters: `show mirror-session` (REST `GET /v1/mirror-session`) lists each source with its direction, destination device, state (`pending` while the destination device does not exist) and the packets and bytes copied.
- Log lines: `mirror session installed session= source= direction= dest=`, `mirror pending`.
- tc priority 4 on chain 0 is the mirror filter; it ends without a verdict so storm control (priorities 5 to 7), flowspec and the ACL still run.
- The collector decapsulates with an ordinary Linux `erspan` or `ip6erspan` tunnel: same local and remote addresses swapped, `key <erspan-id>`, `erspan_ver 1` (type II) or `2` (type III).

## Not covered

- Mirroring VLAN-tagged sub-links individually (mirror the parent).
- ERSPAN type I, RSPAN, mirroring to several collectors from one session.
- Sampling and truncation of the copy.
