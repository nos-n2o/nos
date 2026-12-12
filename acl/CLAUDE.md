# nos-acl — access lists on tc (`nos-acld`)

A single fixed process (like `nos-stpd`): every `acl in`/`acl out` on an `Interface`, `Subinterface` or `PortAggregate` becomes tc flower filters on that kernel device. Stateless: no conntrack (`established` is "ACK or RST set").

## Flow

- `reconcile.rs`: `SubscribeDiff` on `Acls`/`Interfaces`/`PortAggregates` is only a trigger; every diff (and a 60 s tick) re-fetches the config into a `plan::Plan`.
- `plan.rs` (pure): `Compiler` compiles each ACL once per change (logs `compiled acl acl= rules= filters= levels= shadowed= trailing=`, the e2e anchor); a failed compile keeps the last good one (fail closed). `attachments` lists every attach point as a `Device` (`Kernel(name)` or `Aggregate { name, tag }`).
- `link_client.rs`: `nos-interfaced`'s `SubscribeLinks` stream, reimplemented per crate (`LinkAdded` folds like `LinkChanged`). Until a snapshot with `observed: true` arrives nothing is applied (a `noop` interfaced never gives one).
- `engine.rs`: per (device, direction) holds `{ifindex, chain, name, compiled}`; a pass resolves devices (a bond through `LinkState.port_aggregate`, never by deriving `bond<id>`), detaches what is no longer wanted, installs what changed. Driver calls block: the engine is a `Shared<D>` (`Arc<Mutex<Engine>>`) and a pass runs on `spawn_blocking` under the lock.
- `compile/` (pure): `compile(&Acl) -> Compiled { levels, default_action, rules, shadowed, trailing }` (the last two are rule indices = cookies, #543). `rule.rs` splits by family (prefix family, else `icmp` v4 / `icmpv6` v6, else both) and `established` into two filters (ACK, RST).
- `server.rs` + `status.rs` (#543): `--listen-socket` (watchdog `--acld-listen-socket`, `ServiceRef::Acl`) serves `AclRequest::Show`/`ClearCounters` to `User`/`Restd`. `Engine::show` dumps each installed chain (`Driver::counters`, `gact` rows by kind) under the same lock a pass takes; `status::status` (pure) sums per cookie across filters and devices, ignores stale cookies, marks dropped rules. Counters reset on any recompile (new chain); `ClearCounters` (#1419) is `Engine::clear_counters`: the same idle-chain install+switch forced through `apply_with`, logs `acl counters cleared acl= attachments=`; flowspec untouched. 
- `logger/` (#544): `Logger` (pure: sample -> `acl log` line, token bucket per (ifindex, direction, rule), overrun throttle), `packet.rs` (frame -> 5-tuple), and a detached `acl-log` thread on psample, started by `engine::run` (Linux driver only) once a `log` rule is installed; it names samples via `Engine::log_target`.
- Flowspec (#561): `flowspec.rs` (pure `lower(&FlowRule) -> Lowered`, refuse what flower cannot express), `engine_flowspec.rs` (per-(instance, VRF) snapshots, `FlowspecSet.table`, #1083; from `PushFlowspec`/`ChangeFlowspec` (all or none, else close), `Role::Bgpd` only; one chain-0 prio per rule in 10..99, rewritten per changed prio), `flowspec_file.rs` (`--flowspec-file` hook). `nos-bgpd` pushes with `devices` empty (#562): `plan.flowspec` ((instance, table) -> the `flowspec` devices of its own table, or of a VRF whose `vpn` rides the instance) adds them; a rule no device holds shows `not attached`.
- `driver/`: `Driver` trait (`live_chain`, `install`, `switch`, `flush`, `detach`, `counters`, `flowspec_set`/`_prios`/`_counters`), `noop.rs` (records calls, tests), `linux.rs` (only `nos-tc` calls; coverage-excluded). Request building (`chain_requests`, `entry_request`, `live_from`) is pure, in `driver/mod.rs`.

## Kernel layout (details: `docs/architecture/linux-drivers.md`)

- Chain 0, prio `ACL_PRIO` 100, handle 1: keyless flower `goto chain` 1000/1001; its gact cookie is the live chain (read back on start).
- Level `l`: prios `3l+1` (`ip`), `3l+2` (`ipv6`), `3l+3` (`all`: MAC/non-IP EtherType rules, #1595) (the kernel refuses two protocols at one prio); a level holds every filter of the rules packed there. Defaults: one keyless filter per family after the rules. Cookies: user rule index (not the level), `u32::MAX` for defaults (`show acl` reads them).
- Update = install idle chain, replace chain 999 then the entry (`NLM_F_REPLACE`, last = commit point), flush old. A failed `switch` is re-switched to the old chain (first attach: detached) before the idle chain is flushed (#698). Flush tolerates `ENOENT`/`EINVAL`.
- Never delete the `clsact` qdisc; stay off other owners' priorities (`tc/CLAUDE.md`).
- `switch` also keeps chain 999 (`flowspec::EXIT_CHAIN`) pointing at the live ACL chain: a flowspec rule without the T bit jumps there, so the ACL still runs.

## Optimiser and L2 protection

- Optimiser passes, invariants and `ponytail:` ceilings: [docs/internals/acl-optimiser.md](../docs/internals/acl-optimiser.md); `tests/it/equivalence.rs` guards it.
- Flowspec redirect (#1984): `pbr::flow_redirects` -> `Plan.redirects`, `flowspec::lower` marks; slots 192..=255 (ACLs 1..=191): `docs/protocols/acl.md`.
- PBR (#1790): `pbr.rs` (slots, `desired`, the 5 s task), `PbrKernel` in `driver/linux.rs`; marks are `Compiled.rule_marks` (set by the plan), a PBR rule is never trailing.
- sFlow sampling (#1800): `Plan.sflow` (`sflow_plan`: only with a collector and an interface) becomes prio 8 on each sampled device, ingress only: keyless flower, `Sample` (psample group `nos_proto::SFLOW_PSAMPLE_GROUP`, trunc 128) then `Gact(Unspec)`, so storm, flowspec and the ACL still run. `nos-sflowd` reads the samples.
- Mirror and storm control (#1777, #1778): `l2.rs` (pure, chain-0 prios 4 to 8), `engine_l2.rs`, `err_disable.rs`; ACL `mirror` is `Compiled.mirror_dests`. Details: [docs/internals/l2-protect.md](../docs/internals/l2-protect.md).

## Rules that bite

- Fail closed: a crash or a clean stop (SIGINT/SIGTERM) leaves filters and flowspec rules enforcing (#663); a closed plan/link feed makes the process exit non-zero so the watchdog restarts it; on start the first link snapshot is swept (chain-0 dump per device and hook) and what a previous run left is adopted, then replaced or detached. A refused install flushes the idle chain and keeps the old one live; retried on the next pass.
- An attach point whose device is absent logs `acl pending interface= direction= acl= reason="absent"` once and applies when the link shows up. A device that disappears is dropped without driver calls (its qdisc went with it).
- Switching-profile trunk (#1596): attach point = its kernel device; STP traps run first.
- The untagged (tag 0) subinterface is its parent's device: the commit refuses both setting one direction (`schema::acl::one_per_device`).
- `log`: `sample` (group `ACL_PSAMPLE_GROUP`, one packet in `SAMPLE_RATE` = 100, `LOG_TRUNC`) then `gact`, one cookie (#699: the verdict counters stay exact, log lines are statistical). Flowspec S uses the same `sample_kind` and keeps its cookie on the action after the sample. `LinuxDriver::install` refuses a `log` ACL when psample cannot pass the cookie (`check_log`, owner decision L2); egress samples carry `out` = device, ingress `in` = device and `out` = 0.
- Under a `deny` default `compile` adds four implicit IPv6 ND permit filters (ICMPv6 133-136, cookie `IMPLICIT_ND_COOKIE` = `u32::MAX-1`, `Compiled.implicit`) as a synthetic last rule: user rules covering one shadow it, and a trailing user `deny` that overlaps them is not popped as the default's twin (#1530). `show acl` has an `implicit nd permit` row.
- L4 keys never match any fragment (flower never parses L4 of a first fragment either, measured in `tests/kernel.rs`, Linux 7.2), so `rule::filters` gives every `deny` with an L4 key an any-fragment twin per family (same cookie: `show acl` counts it on the rule; `docs/architecture/linux-drivers.md`); permits need none; `dscp`/`ttl` (#1540) are exact `ip_tos`/`ip_ttl` keys (twin too); `fragments` (#1539) adds `LATER_FRAGMENT` flags and the validator refuses it with L4 keys.

- MAC ACLs (#1595): defaults are IP-only, so non-IP frames pass unless a rule names them; a deny `All` rule is never popped as the default's twin; a rule with no L2/L3 key stays `[Ip, Ipv6]`.

## Tests

- Unit: compile shapes, plan resolution, engine with `NoopDriver` (attach, A/B alternation, pending device, sweep, refused install, filters survive shutdown, closed feed is fatal), request bytes via `nos-tc` types.
- Kernel: `unshare -Urn cargo test -p nos-acl --test kernel -- --ignored` (`tc` as the oracle; a foreign prio-1 filter survives).
- e2e: `cargo run -p nos-e2e -- acl` (group `drivers`): steps in `docs/e2e-phases.md`.
