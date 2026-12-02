# tools/e2e — `nos-e2e`, the two-router docker harness

Run: `cargo run -p nos-e2e -- <phase|group|all>`. Phases, groups, requirements: [docs/e2e-phases.md](../../docs/e2e-phases.md) (unit-test-synced with `phases::ALL`). Harness internals and lab slots: [docs/architecture/e2e-harness.md](../../docs/architecture/e2e-harness.md).

**How the harness drives NOS** (seeded config, REST provisioning/logs, `bollard`; details and gotchas in [docs/architecture/e2e-harness.md](../../docs/architecture/e2e-harness.md)): it uses the REST API for everything. Run `make docker-build` first (the harness never builds the image); `make e2e-preflight` checks the host kernel modules when `up` fails with "REST API never came up".
- BGP sessions can sit Idle for the whole connect-retry timer (default 120s) after a start or config change (RFC 4271 §6.8). `nos-e2e` sets `connect-retry-time` 3s on every peer-group it provisions, so "established" waits are 60s at most; phases that change config take a baseline first and wait for a *new* session.

## How to add a phase

Template: `loopback` in `phases/drivers.rs`.

1. **Provisioning**: if the feature needs new flags (a new op sequence to apply), add them to `tools/nos-provision/src/lib.rs`'s `Args` and push the ops in `build_ops` — one flag per independent toggle, matching the existing style (`--md5-password`, `--route-reflector-client`, etc.). Keep it a thin, mostly-linear list of `ConfigOp`s; it's a test fixture, not a general tool.
2. **A phase function** in `tools/e2e/src/phases/<area>.rs` (the `.py` files there are helpers): `async fn <thing>(w: &mut World) -> anyhow::Result<()>`. `w.a()?`/`w.b()?` are the routers; `a.provision(&["--flag", "value"])` applies the base flags plus yours over REST (`provision_flags` takes the complete list, for a phase whose base differs). Then assert on the log line the daemon itself already emits, never by inspecting kernel state directly — the runtime image has no `ip`/`iproute2`:
   - `a.wait(PATTERN)` — first-occurrence wait, for a pattern that can't have appeared earlier in this run.
   - `a.wait_new(PATTERN, BASELINE, SECS)` with `BASELINE = a.count(PATTERN)` taken **before** provisioning — for anything an earlier phase may already have logged (re-establishing after a config change). `a.established()` waits for a BGP session.
   - `a.assert_quiet(PATTERN, BASELINE, SECS)` — a negative check (no new match).
   - Find the exact text by reading the `info!`/`debug!`/`warn!` call in the code you wrote: the message string is the anchor, followed by `field=value` for each field in declaration order, so `info!(interface = %x, "did the thing")` matches `"did the thing interface=<value>"`. A quoted (`reason="shutdown"`) or `Debug` (`source=Some(Ospf)`) field renders that way too. Patterns are POSIX BRE (`.*` wildcards, `\[ \]` literals, `\|` alternation; a bare `(` is literal).
   - If a check needs a deterministic derived value (like a `nos-ribd`-allocated table id), work out *why* it's deterministic in this fixed topology (e.g. `rt1` is always the first and only routing table any scenario configures per container, so it always gets kernel table id 100) and say so in a comment next to the constant in `consts.rs`.
3. **Wire it in**: add the phase name to `phases/mod.rs`: `run`'s `match`, `ALL` and the relevant group in `group` (in a sensible position relative to what it depends on), and add a row to `docs/e2e-phases.md` (`cargo test -p nos-e2e` fails until the table matches).
4. **Run it**: `make docker-build && cargo run -p nos-e2e -- up && … -- established && … -- <new-phase>`, then `… -- established` again afterward to confirm the existing session wasn't disturbed, then `… -- down` to clean up. Fix forward until it passes — a phase that's never actually been run against real containers isn't verification, it's an unverified guess at what the logs will say.
