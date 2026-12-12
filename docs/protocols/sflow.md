# sFlow (flow and counter sampling)

`nos-sflowd` is an sFlow v5 agent. It samples packets arriving on the interfaces you list and polls their counters, then sends both to up to four collectors. It sends no NetFlow, IPFIX or egress samples.

## Configure

```
nos(name)> set sflow agent-address 192.0.2.1
nos(name)> set sflow collector c1 address 192.0.2.9
nos(name)> set sflow collector c1 routing-table mgmt
nos(name)> set sflow interface eth1
nos(name)> set sflow sampling-rate 4096
```

- `agent-address`: the unicast address written in every datagram header. Required once a collector or an interface is set.
- `collector <name> address <ip>` (IPv4 or IPv6, unicast), `port <n>` (default 6343), `routing-table <t>`: send from inside that VRF. At most 4.
- `interface <name>`: a physical interface or a port aggregate that exists. A bond member is sampled through its aggregate. Packets are sampled on ingress only.
- `sampling-rate <n>`: one packet in `n`, 1 to 16777215, default 4096. `1` samples every packet and is for labs. The rate is the same for every interface.
- `polling-interval <secs>`: seconds between counter samples, 1 to 3600, default 30.
- With no collector or no interface `nos-sflowd` does nothing and no filter is installed.

## What is sent

- **Flow samples.** One expanded flow sample (format 3) per sampled packet: the source and the input interface are the ifIndex of the sampled device, the output is 0 (unknown), and one raw packet header record holds the Ethernet frame cut to 128 bytes with the real frame length. Packets that an ACL later drops are still sampled.
- **Counter samples.** One expanded counter sample (format 4) per interface per polling interval, with the generic interface counters (`ifInOctets`, `ifOutOctets`, packets, errors, discards, speed, status). Fields the kernel does not count (multicast, broadcast, unknown protocols, promiscuous mode) carry the sFlow value for "not available" (all ones). A `PortAggregate` reports the counters of its bond device.
- **Datagrams.** Up to about 1400 bytes, sent at the latest one second after the first sample in them. Header: version 5, the agent address, sub-agent 0, a datagram sequence number and the uptime of `nos-sflowd`.
- **Sample pool.** The pool is an estimate: the sum of the sampling rate over the samples received for that interface. It is not a count of packets the kernel saw.

## How it works

- `nos-acld` installs one tc filter at priority 8 of chain 0 on each sampled device (ingress): a keyless flower with a `sample` action to a psample group of its own, then a pass-through verdict. Storm control, flowspec and the ACL still run after it. See [tc priorities](../architecture/linux-drivers.md).
- `nos-sflowd` reads that psample group, so it needs the host modules `act_sample` and `psample` (the same as ACL `log`).
- `nos-sflowd` reads the config every 5 s, `nos-acld` reacts to a commit at once: packets sampled in the first seconds after a new interface or collector are dropped, not counted.
- The filter stays in the kernel if `nos-acld` or `nos-sflowd` stops: sampling continues, and `nos-acld` adopts it again when it starts.

## Operate

- `show sflow` (REST `GET /v1/sflow`): the sampling rate and polling interval; per collector the datagrams sent, the send errors and the last error; per interface the flow samples, the counter samples, the sample pool and the samples the kernel dropped.
- `drops` counts psample receive overruns (one per overrun event, not per lost sample): raise `sampling-rate` when it grows. It is a total for the agent, shown on every interface.
- A collector whose VRF has no device is retried every second. A collector with a bad route shows `errors` growing in `show sflow`.

## Limits

- Ingress sampling only; no extended switch, router or gateway records; one rate for all interfaces.
- sFlow carries no authentication. Keep collectors on a management network.
