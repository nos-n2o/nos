# nos-sflow: sFlow v5 agent (`nos-sflowd`)

One fixed process (like `nos-ntpd`), `cap_net_admin` only, uid 10024. `Config.sflow` (collectors, agent address, rate, polling interval, interfaces); `nos-acld` installs the sampling filter (prio 8, `acl/CLAUDE.md`), `nos-sflowd` reads psample group `nos_proto::SFLOW_PSAMPLE_GROUP` and sends datagrams. Operator page: [sFlow](../docs/protocols/sflow.md).

## Modules

- `encode.rs` (pure): XDR by hand, no dependency: datagram header (v4/v6 agent), expanded flow sample (format 3, raw header record, 128 bytes max), expanded counter sample (format 4, generic record, 88 bytes). "Not available" is all ones.
- `core.rs` (pure): `Core` = interfaces by configured name, per-source sequence numbers and counts, the datagram being filled (closed at 1400 bytes or by `drain`), collector counters. A name resolves to an ifindex through the link table: the device itself, else the bond of the aggregate of that name. Time is `now_ms` passed in.
- `daemon.rs`: the actor. A detached thread reads psample (`SampleSocket`, retried every 5 s while the module is absent); config polled every 5 s; counters from `nos-interfaced` (`GetInterfaces`, `GetPortAggregates`) every `polling-interval`; a 1 s tick flushes. One connected UDP socket per collector, `SO_BINDTODEVICE` to its VRF device (`nos_daemon::vrf::vrf_device`), reopened on the next tick when missing.
- `link_client.rs`: `SubscribeLinks` copy (as in `nos-acld`). `server.rs`: `allowed()` (`User`/`Restd`), `GetStatus`.

## Rules that bite

- `sample_pool` is the sum of the sampling rate over the samples received, not a kernel count; `drops` is one per psample `ENOBUFS` event (a `ponytail:` in `daemon.rs`), shown on every interface.
- Flow samples come only from ingress of the sampled device (`input` = `source` = its ifindex, `output` 0). A sample for another ifindex or group is ignored.
- Nothing is sent without an agent address, a collector and an interface (`Core::active`).
- `nos-interfaced` allows `Sflowd` only `GetInterfaces`, `GetPortAggregates` and `SubscribeLinks`.
- Proof: `nos-e2e sflow` (group `drivers`) against `sflowtool` v6.12 built from its pinned tarball.
