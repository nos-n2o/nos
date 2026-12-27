# nos-qos: egress QoS (`nos-qosd`)

One fixed process (like `nos-sflowd`), `cap_net_admin` only, uid 10025. `Config.qos_profiles` (`proto/src/schema/qos_profile.rs`); operator page: [Egress QoS](../docs/protocols/qos.md).

## Modules

- `plan.rs` (pure): a profile becomes `nos-tc` requests. Class `c` (0 to 7, higher first) is `skb->priority` `c` and `ets` band `7 - c`; the strict classes are the top ones. `qdiscs` (`[tbf root] -> ets -> [tbf per shaped class]`, every class qdisc handle comes from `class_handle`), `ingress` (prio 9 classifier), `egress` (prios 20..23: priority from the mark, DSCP remark), `apply`/`teardown` (ordered request lists).
- `kernel.rs`: the `Kernel` trait (`run`, `classes`), `Noop` (records); `linux.rs` is `Linux` (`nos-tc`, only I/O, coverage-excluded). `tolerated` names the errnos fine per request (a delete of nothing, an existing clsact).
- `daemon.rs`: `reconcile` (pure over a `Kernel`) and the actor: config polled every 5 s, `link_client.rs` (`SubscribeLinks`, as in `nos-sflowd`) for ifindex; nothing is applied before a real link table (`known`). A device resolves as the interface, else the bond of the aggregate.
- `status.rs` (pure) and `server.rs`: `GetStatus` for `User`/`Restd`, class counters read from the kernel per request.

## Rules that bite

- `ip_forward` overwrites `skb->priority` from the TOS after the ingress hook, so the ingress filters only write the mark; the egress hook (before the qdisc) turns the mark back into the priority. An ACL `set-class` therefore works on `acl in` only.
- The classifier marks byte 3 (`QOS_MARK_MASK`, value `class + 1`; 0 means unclassified); PBR owns byte 2 (#1790). Both ingress filters end in `Gact(Unspec)` so the ACL at prio 100 still runs; an ACL `set-class` runs later and wins.
- `aqm fq-codel` (#2067): `fq_codel` leaf (`leaf_handle`); `aqm-limit` is the only queue bound; a shaped class without `aqm` deletes the `tbf` child before the `tbf` replace. Details: [QoS](../docs/protocols/qos.md).
- Re-apply clears ingress prio 9 and egress prios 20..23 then adds: classification gaps for a moment. Qdiscs are replaced in place.
- A DSCP maps to `dscp / 8` unless listed; class 0 gets a filter only when it is remarked.
- The `ets` quantum is `weight * 1500` bytes; `tbf` limit is burst plus 50 ms of the rate. Rates are kbit/s in the schema.
- A removed profile or interface is torn down only while `nos-qosd` runs; one left behind during a stop stays in the kernel (`ponytail:` no start sweep).
- A PCP remark does not exist: `act_vlan modify` needs the VLAN id.
- `qos-applied` milestone event (`interface`, `profile`) after each successful apply: the e2e waits on it.
- Proof: `nos-e2e qos` (group `drivers`); kernel facts in `nos-tc`'s `tests/kernel.rs`.
