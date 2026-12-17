# Mirror, storm control and the MAC limit (internals)

User guide: [Port mirroring](../protocols/mirror.md), [L2 switching](../protocols/l2-switching.md).

## nos-acld (`acl/src/l2.rs`, `engine_l2.rs`)

- Chain 0 priorities (protocol `all`): 4 mirror (both hooks), 5 broadcast, 6 IPv4 multicast MACs (`01:00:5e:00:00:00/ff:ff:ff:80:00:00`), 7 IPv6 multicast MACs (`33:33:00:00:00:00/ff:ff:00:00:00:00`), 8 sFlow sampling (#1800: ingress only, `[sample group SFL trunc 128, gact unspec]`, no cookie); free of `nos-interfaced` (1, 3), flowspec (10..99) and the ACL entry (100).
- Mirror filter: `[Mirror dest..., gact unspec]` (cookie = destination ifindex), so the next priorities still run. Storm filter: `[police (conform continue, exceed pipe) cookie "sp", gact drop cookie "sd"]`; the drop counter is the `gact` action's.
- `Engine::sync` keeps `held` per `(device, direction, prio)`; a pass sets what differs and removes what is gone. A previous run's filters are adopted at start (`held` with unknown content) and rewritten or removed. Filters stay on a stop or crash (fail closed).
- Destination: SPAN = the named interface's ifindex from the link table; ERSPAN = the link whose `LinkState.mirror_session` is the session. Source = interface or the bond of an aggregate (`LinkTable::bond`).
- ACL `mirror`: `Compiled.rule_mirrors` (names) and, filled by the engine per install, `mirror_dests` (rule index to ifindex); the rule's filters get a `Mirror` action before the verdict. An unresolved session installs without the copy (`mirror pending`).
- Storm poll every 5 s while a limit is held or a port is err-disabled by one: logs the drop delta, asks `nos-interfaced` for `SetErrDisabled { source: Storm }` once per port on `action shutdown`, and releases the port when its limit left the config.

## nos-interfaced

- ERSPAN device (`driver/erspan.rs`): `er<fnv1a(session) 8 hex>`, alias `nos:erspan:<signature>`; `IFLA_GRE_*` hand-encoded (key = session id, `GRE_KEY|GRE_SEQ`, `IFLA_GRE_LINK` = the VRF device, `erspan_ver` 1 or 2; `ip6erspan` for IPv6). `LinkHub::set_mirror_session` stamps `LinkState.mirror_session`. Reconciled on every resync.
- MAC limit (`mac_limit.rs`): a 200 ms task counts the dynamic non-`extern_learn` entries of each limited bridge port from the `AF_BRIDGE` dump (`driver.port_dynamic_macs`), `decide(count, limit, cut)` gives `Cut`/`Restore`, `set_port_learning` writes `IFLA_BRPORT_LEARNING` (8) and `IFLA_BRPORT_LOCKED` (39) through `bridge_port::reconcile_flag`. `shutdown` uses `Interfaces::set_err_disabled(.., Mac)` and `driver.apply`; it is released when the limit leaves the config. A tick that sees `count > limit` (log/drop) deletes the newest extra entries (`driver.trim_port_dynamic_macs`, per-MAC `delete_bridge_fdb`), so the port holds at most `limit` after one tick. ponytail: a poll, not `RTNLGRP_NEIGH` events.
- Kernel facts (spike, 7.2): `locked` + learning off keeps known sources forwarding and drops unknown ones; known entries are not refreshed.
