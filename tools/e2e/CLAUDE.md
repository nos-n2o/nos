# tools/e2e — `nos-e2e`, the two-router docker harness

Run: `cargo run -p nos-e2e -- <phase|group|all|groups>`. Phases, groups, requirements: [docs/e2e-phases.md](../../docs/e2e-phases.md) (unit-test-synced with `phases::ALL`). Harness internals, lab slots, reset, budgets, PR gate: [docs/architecture/e2e-harness.md](../../docs/architecture/e2e-harness.md).

**How the harness drives NOS**: REST for everything (seeded config, provisioning, logs; `bollard` for docker). Run `make docker-build` first; `make e2e-preflight` when `up` fails with "REST API never came up".
- `nos-e2e` sets `connect-retry-time` 3s on every peer-group (RFC 4271 §6.8 Idle), so "established" waits are 60s at most.
- `make e2e-soak` pins each lab to 2 cores (`NOS_E2E_CPUSET`, #1770); lab locks and soak output live under `${XDG_CACHE_HOME:-~/.cache}/nos-e2e` (#1772).
- The runner resets the lab before each unit of a group (#1763): a phase needs no cleanup for order's sake, but must declare its `Requires` honestly.

## Events, not windows (#2035)

- A new phase waits on the typed event order: `let cur = r.events.cursor()` BEFORE the stimulus, then `r.events.next(cur, what, secs, |e| ..)`; `secs` is only a failure bound. `none_before(cur, .., bad, marker)` is the negative check (the marker comes from the same daemon). A protocol timer is `events::gap(&a, &b).within(t, Band)` on receive stamps. Never `sleep` or `assert_quiet` for a new phase.
- A failure bound is never shorter than a daemon tick (#2035): `wait_state`, `wait_ms` and `wait_route_pat` clamp it to `router::TICK_FLOOR_SECS` (70 s); `DAEMON_TICKS` lists the ticks and a unit test reads each from the daemon's source. `wait_new` (log) is not clamped, because probes use it: give it a bound over the tick yourself.
- Many items, one event: a per-route or per-MAC message is a batched milestone (`evt = "name", evt_key = <item>` in the daemon; `RouteQ::keys(name, needles)` in a phase); `RouteQ::new(prefix, installed)` counts route events (the harness unpacks `RouteChangedBatch`). A burst must never be tagged one event per item: the queue is 8,192 events and a lost event fails the phase.
- `Dropped`/`Lagged`/a `seq` gap fail the phase (`Events::check`). Event kinds and rules: [events.md](../../docs/architecture/events.md). Phases not converted yet still use log lines; converting them (and a fresh lab per phase) is the open work on #2035.

## How to add a phase

Template: `loopback` in `phases/drivers.rs`.

1. **Provisioning**: new flags go in `tools/nos-provision/src/lib.rs`'s `Args`, ops in `build_ops` — one flag per toggle, a thin linear list of `ConfigOp`s.
2. **A phase function** in `tools/e2e/src/phases/<area>.rs`: `async fn <thing>(w: &mut World) -> anyhow::Result<()>`; `w.a()?`/`w.b()?` are the routers, `a.provision(&["--flag", "value"])` applies the base flags plus yours. The lab image has `ping`, `arping`, `tcpdump` and `ip` (#1762) for traffic and kernel read-back, but assert on NOS state first:
   - State first (#1765): `a.wait_state(PATH, SECS, |json| ...)` on a `show` view, or a helper on it (`established`, `wait_ospf_route_present`).
   - A log line only for an event with no state: `a.wait_new(PATTERN, BASELINE, SECS)`, `BASELINE = a.count(PATTERN)` taken **before** the stimulus.
   - Negative checks (#1767): after a positive marker, `assert_absent(_after)`, `assert_unchanged`, `assert_no_flap`. `assert_quiet` only with `// timer: <name> <value>` (a protocol timer) or `// quiet: <reason>` on the line above (unit test).
   - Patterns: the `info!` message, then `field=value` per field in order (`reason="x"`, `source=Some(Ospf)`); POSIX BRE (`\|` alternation, bare `(` literal). A derived value (table id 100) gets a "why deterministic" comment in `consts.rs`.
3. **Wire it in**: `phases/mod.rs` (`run`, `ALL`, a group), a row in `docs/e2e-phases.md`, a rule in `tools/ci/e2e-paths.txt` for a new phase file, a `tools/e2e/budgets.txt` line if it takes more than 60 s (`cargo test -p nos-e2e` checks all four).
4. **Run it** against real containers (`up`, `established`, the phase, `established`, `down`) and fix forward until it passes.
