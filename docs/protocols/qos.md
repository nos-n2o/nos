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
nos(name)> set qos-profile voice remark 7 value 46
nos(name)> set qos-profile voice interface eth1
```

- `trust none|dscp|pcp`: what classifies the packets that arrive on the interface. `none` (the default) classifies nothing. `dscp` reads the IPv4 DSCP or the IPv6 traffic class. `pcp` reads the 802.1Q priority of tagged frames.
- `dscp-map <0..63> class <0..7>`: needs `trust dscp`. A DSCP that is not listed goes to class `dscp / 8`.
- `pcp-map <0..7> class <0..7>`: needs `trust pcp`. A PCP that is not listed goes to the class of the same number.
- Class 7 is served first, class 0 last. An unclassified packet is in class 0.
- `class <n> scheduler strict|dwrr` (default `dwrr`) and `weight <1..100>` (`dwrr` only, default 1). The strict classes must be the highest consecutive ones: 7, then 6, and so on.
- `class <n> shaper-rate <kbit/s>` with `shaper-burst <bytes>`: limits that class. Both are needed.
- `port-shaper-rate <kbit/s>` with `port-shaper-burst <bytes>`: limits the whole interface. Use a burst of at least one MTU.
- `remark <class> value <0..63>`: packets of the class leave with that DSCP (IPv4 and IPv6). There is no PCP remark.
- `interface <name>`: an interface or a port aggregate (not a bond member). The profile classifies what arrives there and schedules what leaves there. One interface is in at most one profile.
- An ACL `permit` rule can set the class: `set-class <0..7>` on the rule. It wins over the trust.

## How it works

- The scheduler is one `ets` qdisc at the root of the device (strict bands first, then DWRR bands). A shaper is a `tbf` qdisc: under a class for a class shaper, or above the `ets` for the port shaper.
- The ingress classifier is a tc filter at priority 9 (see [tc priorities](../architecture/linux-drivers.md)). It writes the class in byte 3 of the packet mark and lets the packet go on to the ACL.
- Linux resets the packet priority when it forwards a packet, so the egress interface reads the mark again: tc egress filters (priorities 20 to 23) set the priority from the mark, and rewrite the DSCP of a remarked class. The class is the one set on the ingress interface or by an ACL `set-class` on `acl in`.
- `nos-qosd` reads the config every 5 s and applies a change once. The qdiscs and filters stay in the kernel if `nos-qosd` stops.
- The host needs the modules `sch_ets`, `sch_tbf`, `cls_flower`, `cls_fw`, `act_skbedit` and `act_pedit`.

## Operate

- `show qos` and `show qos interface <name>` (REST `GET /v1/qos`): per interface the profile, the trust, whether it is applied and the port shaper; per class (7 first) the scheduler, the shaper rate, and the kernel packets, bytes, drops, overlimits and backlog.
- `drops` and `overlimits` grow when a shaper or a queue is full. A shaped class counts its `tbf` drops.

## Limits

- Eight classes, `ets` and `tbf` only (no `htb`, no `mqprio`). Hardware offload is not used.
- The classifier reads the packet when it arrives. Tagged frames are classified by `pcp` only; with `trust dscp`, tagged frames need the VLAN sub-interface to be the attach point.
- Changing the trust or the maps re-installs the filters: packets in that moment are not classified.
