# Egress QoS

`nos-qosd` gives each listed interface 8 traffic classes. Packets are put in a class when they arrive, and each class is served on the egress interface by a scheduler. Linux does not do this by itself for forwarded packets.

## Configure

```
nos(name)> set qos-profile voice trust dscp
nos(name)> set qos-profile voice dscp-map 46 class 7
nos(name)> set qos-profile voice class 7 scheduler strict
nos(name)> set qos-profile voice class 1 weight 10
nos(name)> set qos-profile voice class 1 shaper-rate 50000
nos(name)> set qos-profile voice class 1 shaper-burst 15000
nos(name)> set qos-profile voice port-shaper-rate 900000
nos(name)> set qos-profile voice port-shaper-burst 30000
nos(name)> set qos-profile voice class 3 aqm fq-codel
nos(name)> set qos-profile voice class 3 aqm-limit 100
nos(name)> set qos-profile voice class 3 ecn-threshold 2000
nos(name)> set qos-profile voice remark 7 value 46
nos(name)> set qos-profile voice interface eth1
```

- `trust none|dscp|pcp`: what classifies the packets that arrive on the interface. `none` (the default) classifies nothing. `dscp` reads the IPv4 DSCP or the IPv6 traffic class. `pcp` reads the 802.1Q priority of tagged frames.
- `dscp-map <0..63> class <0..7>`: needs `trust dscp`. A DSCP that is not listed goes to class `dscp / 8`.
- `pcp-map <0..7> class <0..7>`: needs `trust pcp`. A PCP that is not listed goes to the class of the same number.
- Class 7 is served first, class 0 last. An unclassified packet is in class 0.
- `class <n> scheduler strict|dwrr` (default `dwrr`) and `weight <1..100>` (`dwrr` only, default 1). The strict classes must be the highest consecutive ones: 7, then 6, and so on.
- `class <n> shaper-rate <kbit/s>` with `shaper-burst <bytes>`: limits that class. Both are needed.
- `class <n> aqm none|fq-codel` (default `none`), `aqm-limit <packets>` and `ecn-threshold <microseconds>` (active queue management and ECN marking, #2067): see [ECN and queue management](#ecn-and-queue-management).
- `port-shaper-rate <kbit/s>` with `port-shaper-burst <bytes>`: limits the whole interface. Use a burst of at least one MTU.
- `remark <class> value <0..63>`: packets of the class leave with that DSCP (IPv4 and IPv6). There is no PCP remark.
- `interface <name>`: an interface or a port aggregate (not a bond member). The profile classifies what arrives there and schedules what leaves there. One interface is in at most one profile.
- An ACL `permit` rule can set the class: `set-class <0..7>` on the rule. It wins over the trust.

## ECN and queue management

`aqm fq-codel` puts an `fq_codel` qdisc under the class: the queue is split by flow and CoDel keeps the delay low.

- An ECT packet (ECN capable, `ECT(0)`, `ECT(1)`) is marked CE instead of dropped. A packet that is not ECT is dropped. CoDel acts only after the delay stayed above 5 ms for 100 ms, and only above one MTU of backlog.
- `aqm-limit <packets>` is mandatory with `aqm fq-codel`; the commit is refused without it. It is the queue bound: a packet over it is dropped, ECT or not. The `shaper-rate` limit does not bound an `fq_codel` queue. Rule of thumb: shaper rate times the delay the class tolerates, divided by the packet size (1 Mbit/s and 100 ms is 12.5 kB, about 10 packets of 1.25 kB; use some more). An ECT flow that ignores the marks is not dropped before the limit, so with a large limit the delay is large.
- `ecn-threshold <1..1000000>` (microseconds, needs `aqm fq-codel`): every ECT packet that waited longer than this in the queue is marked CE, with no 100 ms delay (the step marking DCTCP wants). The resolution is about 1 microsecond.
- The leaf is a per-flow queue: flows in one class share the link fairly. There is no `red` or WRED, no `target` or `interval` setting.
- Removing `aqm` removes the leaf; the class keeps forwarding.
- The DSCP remark keeps the ECN bits.

## How it works

- The scheduler is one `ets` qdisc at the root of the device (strict bands first, then DWRR bands). A shaper is a `tbf` qdisc: under a class for a class shaper, or above the `ets` for the port shaper.
- The ingress classifier is a tc filter at priority 9 (see [tc priorities](../architecture/linux-drivers.md)). It writes the class in byte 3 of the packet mark and lets the packet go on to the ACL.
- Linux resets the packet priority when it forwards a packet, so the egress interface reads the mark again: tc egress filters (priorities 20 to 23) set the priority from the mark, and rewrite the DSCP of a remarked class. The class is the one set on the ingress interface or by an ACL `set-class` on `acl in`.
- `nos-qosd` reads the config every 5 s and applies a change once. The qdiscs and filters stay in the kernel if `nos-qosd` stops.
- The host needs the modules `sch_ets`, `sch_tbf`, `cls_flower`, `cls_fw`, `act_skbedit` and `act_pedit`.

## Operate

- `show qos` and `show qos interface <name>` (REST `GET /v1/qos`): per interface the profile, the trust, whether it is applied and the port shaper; per class (7 first) the scheduler, the shaper rate, and the kernel packets, bytes, drops, overlimits and backlog.
- `drops` and `overlimits` grow when a shaper or a queue is full. A shaped class counts its `tbf` drops, and the drops of its `fq_codel` leaf.
- A class with `aqm fq-codel` also shows `aqm`, `aqm_limit`, `ecn_marked` (packets CoDel marked CE) and `ce_marked` (packets `ecn-threshold` marked). A packet can count in both, so do not add them.

## Limits

- The host needs `sch_fq_codel` for `aqm fq-codel`. Marks need ECT packets.
- Eight classes, `ets`, `tbf` and `fq_codel` only (no `htb`, no `mqprio`). Hardware offload is not used.
- The classifier reads the packet when it arrives. Tagged frames are classified by `pcp` only; with `trust dscp`, tagged frames need the VLAN sub-interface to be the attach point.
- Changing the trust or the maps re-installs the filters: packets in that moment are not classified.
