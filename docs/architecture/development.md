# Development: toolchain, CI and containers

Contributor-facing; moved from the root `CLAUDE.md` (#260).

**Rust toolchain.** Local `make` and CI run the same commands on the same toolchain (#153, #180):

- `ci.yml` pins `RUST_TOOLCHAIN` (fmt, clippy, test, coverage) and `MIRI_TOOLCHAIN` (a dated nightly, for `make miri`); `rust-toolchain.toml` pins the same stable. Every CI job runs the Makefile target (`make fmt`, `make clippy`, …), so commands, flags and `RUSTFLAGS` live in one place.
- Every Rust `make` target depends on `toolchain-check`, which fails when `rust-toolchain.toml` ≠ `RUST_TOOLCHAIN` ≠ the release `Dockerfile` image tag, or when a literal `toolchain:` in `ci.yml`/`verify-e2e.yml` differs, and prints where cargo runs: `toolchain: <pin> (native)` when local `rustc` is the pin (rustup, CI), else `(docker nos-ci:<pin>-<nightly>-<hash>)` — the `tools/ci/Dockerfile` image (`make ci-image`, built on first use; the hash of the Dockerfile is in the tag, so editing it rebuilds; `docker rmi` the old tags), with its target dir under `MBX_DIR` (see mbx below) and its cargo home under `target/`. A host without rustup (Fedora's older `rustc`) therefore still gets CI's exact clippy lints and nightly.
- `make cargo ARGS='test -p nos-cli'` runs one cargo command on the pin (natively or in the image). Use it, or a `make` target, instead of bare `cargo`; bare `cargo` is only right when `rustc --version` equals the pin.
- Only the two canaries float (newest stable, newest nightly). `mutants`, `fuzz-smoke` and `make fuzz-smoke`/`make mutants` use the dated `MIRI_TOOLCHAIN`; they need rustup (not run in the image). `make fuzz-check` runs on the pin.
- The nightly cron runs two canaries that only warn: `Clippy (stable canary)` on the newest stable (also on every push/PR) and `Miri (nightly canary)` on the newest nightly.
- The `alert` job opens one `ci-red` issue (or comments on the open one) when any job or canary is red outside a PR. Branch protection isn't available on this plan, so nothing blocks a red merge: merge only after `gh pr checks <N> --watch` is all green.
- `verify-e2e.yml` also runs on every non-draft PR, only the groups its paths need; its `e2e gate` job is the one e2e check to require: [PR gate](e2e-harness.md#pr-gate-1761).
- `ci.yml` and `verify-e2e` never share a `ci-red` issue (#1758). `ci.yml` comments on the newest open one whose title starts with neither `e2e nightly: ` nor `verify-e2e red on `, else it creates one. Details of the `verify-e2e` kinds: [Nightly alerts](e2e-harness.md#nightly-alerts-1760-1758).

| `ci-red` title | Writer |
|---|---|
| `CI red on <ref>: <jobs>` | `alert` job of `ci.yml` |
| `e2e nightly: <group>/<phase>` | `Alert on red` job of `verify-e2e.yml`, one per failure signature |
| `verify-e2e red on <ref>` | the same job: failed jobs with no signature |
| `e2e nightly: did not run` | `e2e-watchdog.yml` |

**CI budgets (#827).** How to diagnose a job that dies or hangs:

- The workspace `Cargo.toml` sets `debug = "line-tables-only"` for dev and test builds and no debuginfo for dependencies (#1989; panics and backtraces keep `file:line`). For gdb use `CARGO_PROFILE_DEV_DEBUG=full`. `Test`/`Coverage` start with a "Free runner disk space" step that prints `df -h /` before and after. `rustc-LLVM ERROR: No space left on device` followed by `ld terminated with signal 7` is a full disk, not a linker bug: read those two `df` lines first.
- `Miri (UB check)` runs on the nightly cron, `workflow_dispatch` and push to master. On a PR it runs only with the `miri` label or when the PR changes `Cargo.lock` (the `Miri gate` job decides); a plain PR skips it (17-31 min, and its crates have no `unsafe`, #1038). Adding the label reruns the whole workflow. Locally `make miri` is unchanged.
- `Miri (UB check)` has `timeout-minutes: 60`; a hang fails fast instead of running to GitHub's 6 h cap.
- A test too slow for the interpreter gets `#[cfg_attr(miri, ignore = "reason")]` (as in `rpl/src/codegen.rs`, `proto/src/bgp.rs`, `ospf-common/src/drouters.rs`). Find outliers with `cargo +<MIRI_TOOLCHAIN> miri test -p <crate> -- -Zunstable-options --report-time`; a test printed without a result after minutes is the culprit. Miri runs tests serially, so one slow test blocks the rest. Measured on the nightly pin (#827): `nos-rpl` ~2 min, `nos-ospf-common` ~2 min, `nos-proto` ~13 min; by #1697 it had grown to ~35 min on CI (`nos-ospf-common` ~8 min) and the job hit its cap, so the six slowest full-`Config` tests are ignored too (`nos-proto` ~19 min locally before; the ignored tests were ~12 of those) and `timeout-minutes` is 60; the tests that do large-N loops, ~16 MiB frames or full-`Config` diffs are ignored under Miri (and `the_typed_diff_matches_the_full_json_walk` runs 3 rounds instead of 300).

To bump:

- Change `RUST_TOOLCHAIN` (ci.yml) and `channel` (rust-toolchain.toml) together; `make toolchain-check` enforces it. The image is built by nos-os with its own Rust: `toolchain-check` also fails if `channel` differs from the newest `rustc` in nos-os' `sbom/rust.cdx.json` at the commit in `packaging/nos-os.ref`. So a nos Rust bump needs a nos-os compiler step and a republished build image first, then a new `packaging/nos-os.ref` (and the same sha in `verify-e2e.yml`). The `toolchain:` literal in `verify-e2e.yml` (`build-harness`) and the README mention move with it.
- Bump `MIRI_TOOLCHAIN` to a recent nightly date that ships `miri`.
- Run `make ci-image check miri` — on a host without the new toolchain it runs in the new `nos-ci` image automatically.
- Fix the new lints and deprecations in the same PR. A lint an older toolchain doesn't know only prints an `unknown_lints` warning, which `-D warnings` doesn't promote.
- The PR touches `ci.yml`, so every job runs on it: don't merge until `gh pr checks` is all green, Miri included.
- Close any open `ci-red` issue the bump fixes.

**Images (#2012)**: nos has no `Dockerfile` any more. Every delivered image is built by [nos-os](https://github.com/nos-n2o/nos-os) (musl, shared objects, from its published build image) out of [`packaging/manifest.json`](image-manifest.md). `packaging/nos-os.ref` is the nos-os commit that CI and `make docker-build` use: the one place to bump it.

**Image hardening (#405)**:
- Both base images are pinned by manifest-list digest (tag kept beside it); `.github/dependabot.yml` (docker ecosystem, weekly) bumps them. apt packages stay unpinned (DL3008 ignored): pinned versions break on every Debian security update.
- File capabilities are `=ep` (the inheritable bit is dead weight for a non-root exec).
- `watchdog` and `cli` run with `read_only: true` and a `/tmp` tmpfs; state lives in the `/run/nos` and `/var/lib/nos` volumes. `nos-e2e` mirrors this in `Dock::start` (it does not use compose).

`watchdog/tests/it/system.rs` is the unprivileged whole-stack smoke test: the real `nos-watchdogd` supervising every real daemon (`--driver noop`, a `dev-args` flag; every socket and state file under a temp dir — `--run-dir` moves the per-instance `<prefix>-<name>.sock` sockets off `/run/nos`), provisioned by the real `nos-provision`, reconfigured, then stopped with SIGTERM. It needs every daemon binary built next to `nos-watchdogd`, which is why each daemon crate has at least one integration test (`tests/it/bin.rs` where nothing else existed); the test itself is built only with the dev features (`make test` does).

**Fake IPC servers for tests** (`nos-test-support`, #347):

- Use it instead of a per-crate `serve_once`: `FakeConfigd`, `FakeWatchdog`, `FakeRibd`, `FakeInterfaced`, or `Fakes::start(&[Fake::Configd(cfg), Fake::Watchdog, Fake::Ribd("rt1".into()), Fake::Interfaced])` for a whole set with one watchdog pre-filled for exactly the started services.
- A service left out of `Fakes::start` has no socket and the watchdog answers `NotAvailable` for it: that is how a test reaches a daemon's "unreachable" branch.
- Every fake loops on accept and speaks real mutual TLS. The client must dial the fake's identity: configd, watchdog and interfaced use the empty name, ribd uses the routing-table name (`nos_pki::connect(path, "ribd", "rt1")`).
- Resync tests: `connections()` counts accepted dials, `close_connections()` (`close_stream()` on configd) forces a redial, `FakeConfigd::push_diff` feeds `SubscribeDiff` subscribers, `FakeInterfaced::push_link` feeds `SubscribeLinks`.
- Fire-and-forget requests (`Push*`, `SetStpPortStates`, `FlushFdb`, `SetErrDisabled`) are recorded: `take_pushed()` drains them. `serve` + `Reply` builds a one-off fake for any other protocol.
- Dev-dependency only, with the feature: `nos-test-support = { workspace = true, features = ["fakes"] }`. Without `fakes` the crate is empty, so `cargo build --workspace` never turns on `nos-pki/testing` for the daemons.

Containerized test environment:

```bash
make docker-build                        # build the dev image (nos-os' dev container of this checkout) as nos:local; IMAGE=nos:issue-<N> renames it
docker compose up -d watchdog            # run the watchdog (it starts every daemon, see supervision.md) in a container
docker compose run --rm cli              # interactive shell, as its own container, sharing configd's socket
```

`make docker-build` is the dev container of nos-os (`nos-build nos --dev`, `nos-build container --dev`; docs/container.md and docs/rootfs.md there): the prod image plus bash, `ip`, `ping`, `arping`, `tcpdump`, `pamtester`, `getent`, the test stubs and `nos-provision`. It clones nos-os at `packaging/nos-os.ref` into `${XDG_CACHE_HOME:-$HOME/.cache}/nos-os-<sha>`, pulls the published build image (about 350 MiB, once) and keeps its outputs per worktree in `.../nos-os-out/<worktree>`. The first build is slow (musl, dynamic). The production container is the same recipe without `--dev` (`nos-build nos --src <this checkout>`, `nos-build container`); `docker-compose.yml` runs it as `nos-os:prod` ([install](../install.md)).

`watchdog` and `cli` share the same image (`nos-os:prod`) and an `nos-run` volume mounted at `/run/nos`, so `cli` reaches the daemon over the same Unix socket path both binaries default to. `watchdog` also gets an `nos-data` volume at `/var/lib/nos` (one `0700` directory per daemon role, made by the watchdog) so `save`d config survives container restarts. `docker compose exec watchdog nos` still works too — it just runs the shell inside the watchdog's own container instead of a separate one.

**Image manifest**: what an image must provide to run NOS is [`packaging/manifest.json`](image-manifest.md).

**Dev-only flags (`dev-args`, #1214)**: flags and env vars that only tests, the e2e harness or a developer use exist only with the per-crate cargo feature `dev-args` (`nos-cli`, `nos-ospf`, `nos-ospfv3`, `nos-rib`, `nos-interface`, `nos-fdb`, `nos-acl`, `nos-lacp`, `nos-bfd`, `nos-watchdog`, `nos-provision`, `nos-ntp`); a release binary rejects them with clap's `unexpected argument` (exit 2), one `tests/it/bin_flags.rs` per crate. The full list, with who uses each: [binaries.md](../binaries.md).
- The feature list is one line in `tools/ci/dev-features.txt`; `make clippy`/`make test`/`make coverage` build the workspace with it (`DEV_FEATURES`), `make test` also runs the default build for the rejection tests.
- The dev image (`make docker-build`, CI's e2e image) builds with the manifest's `dev.cargo_features` and ships the six stubs and `nos-provision`; the prod container has no dev flags, stubs or `nos-provision`. That a release daemon refuses a dev flag is checked by nos-os' `container-test`.
- Run a dev flag locally: `cargo run -p nos-cli --features dev-args -- --pki-ca ...`.
- A test-only binary (the six stubs, `nos-provision`) has `required-features = ["stub"]`, a feature of its own package: a plain `cargo build --workspace` does not build it. `dev-features.txt` lists `<package>/stub`; its entry is in the manifest's `dev.binaries` (`image_manifest` checks this).
- A new test-only flag goes in the crate's `DevArgs` struct (`#[command(flatten)]` only with the feature), and the list in `docs/binaries.md`.

**Memory profiling**: `make docker-build` no longer takes `CARGO_FEATURES`: nos-os builds the dev image with the manifest's `dev.cargo_features` only, so there is no `dhat` image until nos-os can pass extra features (see `docs/internals/bgp.md`'s "Memory profiling"). With such an image, run it via `docker compose run --rm watchdog --bgpd-arg --profile-memory-out=/var/lib/nos/bgpd/dhat-heap.json` (`--bgpd-arg` is `nos-watchdogd`'s existing opaque pass-through to every spawned `nos-bgpd` instance — no watchdog code involved) and load the resulting report from the `nos-data` volume at https://nnethercote.github.io/dh_view/dh_view.html. `nos-configd` and `nos-restd` have the same feature: see "Memory profiling" in [config-protocol.md](config-protocol.md).

Or run the underlying commands directly:

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace -- -D warnings
cargo fmt --all
```

## Build speed (#1989)

- Dev/test profile: line tables only, none for dependencies (see "CI budgets"). `target/` shrinks by more than half and a relink is about 25% faster.
- Linker: `.cargo/config.toml` sets `linker = "tools/ci/cc-link.sh"`, which runs `cc` with `-fuse-ld=mold` when `mold` is on `PATH` and plain `cc` otherwise (rustc's default rust-lld). Install it with `dnf install mold` / `apt install mold`; the `nos-ci` image and the CI test jobs have it. Env `RUSTFLAGS` cannot replace this key.
- Integration tests: one test binary per package. A new integration test goes in `tests/it/<name>.rs` plus a `mod <name>;` line in `tests/it/main.rs`; `--test it <filter>` runs a subset. A merged binary is one process under plain `cargo test`, so a test that sets env vars, installs a global subscriber or allocator, or needs a clean process stays its own `tests/<name>.rs`: `config/tests/{resident,log_redaction}.rs`, `log/tests/resident.rs` (`--test resident`), `cli/tests/actions_unhappy.rs` (sets `EDITOR`), `kernel.rs` in `acl`, `tc`, `nexthop` (`--ignored` under `unshare -Urn`).
- Build cache: mbx, see the next section.

## musl shared build (#2009)

`make musl` builds what `nos-os` ships: native musl, the common libraries in one shared object, no source patching. CI runs it as the `musl` job on every non-draft pull request that touches Rust or `Cargo.*`, and on `master`.

- Image: `tools/ci/Dockerfile.musl` (`rust:alpine` pinned by digest, with `linux-pam-dev` and `cmake`). Output: `target/musl/target/release-shared/` (`MUSL_TARGET` moves it).
- Profile `release-shared`: `release` with `panic = "unwind"`, since rustc refuses `abort` with a shared libstd. Daemons still abort on a panic ([supervision](supervision.md)).
- `RUSTFLAGS`: `-C target-feature=-crt-static -C prefer-dynamic`.
- `dylib/` (`nos-dylib`) links the common libraries into `libnos_dylib.so`; each daemon links it with its `shared` feature (`tools/ci/shared-features.txt`). A normal build compiles none of it.
- `AWS_LC_SYS_STATIC=0`: a Rust dylib exports no C symbols, and daemons instantiate generic code that calls libcrypto, so libcrypto is a shared object of its own (needs `cmake`).
- A runtime image needs, besides the binaries: `libnos_dylib.so`, `libstd-*.so` (from the toolchain) and `libaws_lc_*_crypto.so` (`build/aws-lc-sys-*/out/`).
- `nos-restd` uses musl's malloc, not jemalloc.
- `tools/ci/musl-check.sh` then checks that every daemon needs `libnos_dylib.so` and runs `--help`, and that `getent` resolves a user through `nos-nscd`.
- New daemon: add its `shared` feature, the `use nos_dylib as _;` line and a `shared-features.txt` entry.

## Function length lint

- `clippy::too_many_lines` is `warn` (denied in CI) at `too-many-lines-threshold = 150` in `clippy.toml`; nesting depth is `excessive-nesting-threshold`. Both live next to each other in `Cargo.toml`'s `[workspace.lints.clippy]`.
- Split a long function into named helpers next to it (per phase, or per match arm); never change a log string or lock order doing so.
- A flat one-arm-per-topic table opts out with `#[allow(clippy::too_many_lines, reason = "...")]` on that function only (`config/src/docs.rs` `command_doc`, `nos-provision`'s `build_ops`).
- The lint counts code lines (comments and blanks excluded) and applies to `--all-targets`, so test functions are held to it too.

## Mutation testing

- Run: `make mutants` (nightly; `MUTANTS_JOBS` default 2, `MUTANTS_MEM` default 20G, `MUTANTS_ARGS` for e.g. `-f rpl/src/parser.rs` or `--shard 0/32`). `CARGO_TARGET_DIR` is unset for the run so each job builds its own copy of the tree under `MUTANTS_TMPDIR` (`~/.cache/nos-mutants`, ~20 GB per job).
- A shared `CARGO_TARGET_DIR` across `-j` jobs makes a mutant run another job's binary (false MISSED), hence the unset above.
- Memory: each test process runs under `ulimit -v` (`NOS_MUTANTS_AS_KB`, default 6 GiB) through the nextest `mutants` profile's run-wrapper (`.config/nextest.toml`); a runaway mutant aborts itself. `systemd-run --scope -p MemoryMax` wraps the whole local run as a backstop when available. A global `ulimit -v` is not used: it would break rustc.
- Config: `.cargo/mutants.toml`. Its `exclude_globs` mirror `make coverage`'s `--ignore-filename-regex`; keep both in sync. `exclude_re` skips daemon glue (`main`, `wait_or_shutdown`, `resolve_once`, `resolve_with_retry`), which only `nos-e2e` can test.
- Looping mutants end as TIMEOUT after `max(60s, 3x baseline)`.
- CI (`ci.yml` `mutants`, nightly or `workflow_dispatch`): 32 shards (`--shard k/32 --sharding round-robin`, so slow files such as `nos-bgp`'s `message.rs`/`fsm.rs` spread over all shards; `PROPTEST_CASES=32` instead of proptest's 256 keeps each surviving mutant's full-suite run short, #1089; job cap 240 min: 8 and 16 shards, and 32 at a 120 min cap, left shards cancelled, #1052), `make mutants` reports survivors and timeouts (cargo-mutants exit 2/3) without failing; only infra errors fail; `mutants-out-<k>` artifacts hold the results.
- Resume or re-check one mutant: `make mutants MUTANTS_ARGS="-F '^exact name$'"`.

## Dependency policy

- `cargo deny check` (`deny.toml`) runs in CI: unmaintained crates fail (`unmaintained = "all"`), duplicate versions only warn (`multiple-versions = "warn"`).
- A duplicate that a NOS manifest causes (a pinned older major, a second crate for the same job) gets fixed; duplicates reached only through third-party crates are left alone.
- An advisory that NOS cannot fix is ignored in `deny.toml` with a `reason` (today: `atomic-polyfill`, via `postcard` 1).
- YAML is `serde_norway` (maintained fork of `serde_yaml` 0.9, same on-disk format); timestamps use `time`, not `chrono`.
- `seccompiler` (rust-vmm, used by Firecracker) is the only seccomp BPF generator, pinned exactly, used by `nos-sandbox` only; hand-rolled BPF for security code is rejected (#1217).
- `tokio` has no `full`: the workspace entry lists the common features, crates add `signal`/`process`.

## Pinned GitHub Actions

- Every `uses:` in `.github/workflows` is a full commit SHA with the release tag as a comment (`uses: o/r@<sha> # v1.2.3`); the `semgrep` job image is pinned by digest. Workflows default to `permissions: contents: read`.
- `tools/ci/pin-actions.sh` pins any unpinned ref; `--update` moves each pin to the newest tag of the same major; `--check` fails on an unpinned ref or a SHA that is not the commented tag (needs an authenticated `gh`).
- `.github/dependabot.yml` opens weekly grouped bumps and rewrites the tag comment too.
- `dtolnay/rust-toolchain` has no per-toolchain tags: it is pinned at `master` and always gets an explicit `toolchain:` (the canaries pass `stable`/`nightly`, so they still float). `taiki-e/install-action` is pinned at a release and selects the tool with `with: tool:`.
- To add an action: write `uses: o/r@v1`, run `tools/ci/pin-actions.sh`, commit the result.
- Repo setting (admin, after the pins are merged): Settings, Actions, General, "Require actions to be pinned to a full-length commit SHA".

## mbx build cache (#1992)

- mbx wraps every `rustc` and `cc` call and keeps the outputs in one content-addressed store, so a second worktree, a clean `target` or a CI run restores third-party crates and build-script runs instead of compiling them. Workspace crates stay incremental and local to each checkout (incremental compilations are never published).
- `make` runs cargo through it (`mbx build|clippy|nextest run|llvm-cov`), so every target is cached, local and CI alike. `make cargo ARGS='test -p nos-cli'` too.
- Store and per-worktree target dirs live under `MBX_DIR` (default `~/.cache/nos-mbx`: `store/`, `target/<worktree-name>/`), one mount, so restores clone or hardlink. On an SELinux host the Makefile labels these directories `container_file_t` once.
- Disk budget: `make` sets `MBX_GC_MAX_TOTAL_SIZE=80GiB` (override from the environment). `make prune-merged APPLY=1` removes a merged worktree's target dir and runs `mbx gc`. The store files are read-only: `chmod -R u+w` before any `rm -rf`, or let `mbx gc` do it.
- `make MBX=0 <target>` bypasses it (sets `MBX_DISABLE=1`). `make mbx-stats` prints `mbx cache stats` and `df`. Low hit rate: `mbx explain --last` (inside `make cargo`'s container: `make cargo ARGS=...` does not apply, run `docker run` with the same mounts or use a native toolchain).
- Safety check: `MBX_VERIFY=1 make check` compares every restored output with a fresh one.
- Not cached on purpose: `make miri` (own wrapper), `make mutants` (thousands of mutated trees would flood the store), `make fuzz-smoke` (sanitizer flags), the canaries and the nos-os image build.
- Install: the `nos-ci` image carries the version pinned in `tools/ci/mbx-version.txt` (line 1 version, line 2 sha256 of the musl release archive; `tools/ci/Dockerfile` and the CI action read it, a bump rebuilds the image). On a host with the pinned rustc, `cargo install mbx --locked` (puts it in `~/.cargo/bin`) and `make` uses it when it is on `PATH`.
- Links: `.cargo/config.toml`'s `cc-link.sh` is a custom linker, so mbx does not cache links (compiles still hit). mbx's own `[linker.profiles.dev] ... = "mold@<ver>"` would cache them but needs `clang` in the image and CI; not adopted (#1992: not measured; a whole fresh-worktree build takes 55 s, so links are at most a part of that).

## CI cache (#1750, #1992)

- A repository has 10 GB of Actions cache. Above it, GitHub removes the entries used least recently, so each new entry shortens the life of all others.
- Only master writes caches (#1042).
- `ci.yml` uses the mbx action (`jdx/mr-boxington-action`, version from `tools/ci/mbx-version.txt`, `github-cache-mode: objects`, key suffix = job name) in `test`, `coverage` and `clippy`; `verify-e2e.yml` in `build-harness`. `objects` saves only the entries the job used or produced, not a whole `target/`. A push to master saves; a PR restores only.
- The other jobs build without a cache: Miri and the nightly canaries (own wrapper, floating toolchain), mutants, fuzz-smoke, the release image. The fuzz corpus keeps its own `actions/cache` step.
- A new cached job needs a reason in its PR: the entry size and the job time with and without it.
- `verify-e2e.yml` also caches the image's dependency layers: [CI builds once per run](e2e-harness.md#ci-builds-once-per-run-1750).
- Size: one `objects` entry of the `test` job is about 6.5 GB, so two entries do not fit in the 10 GB limit. GitHub removes the older one, usually `test`'s. Keep the entries small and do not add a cached job lightly.
- A job with no entry of its own restores the newest entry that another job saved with the same compiler (cross-job restore). In #2069 `Test` restored an entry saved from `Clippy`/`Coverage` and failed with `couldn't read .../target/check/debug/build/utoipa-swagger-ui/.../dist/...`.
- Cause: with no `CARGO_TARGET_DIR` (CI) mbx manages `target/` and gives `check` and `clippy` a "check lane", `target/check/`. The `utoipa-swagger-ui` build script runs there, and the cache keeps its generated `embed.rs` with `include_bytes!` paths into `target/check/`. `Test` builds in `target/debug/`, restores that result and cannot read the files. A failed `Test` saves nothing, so every run failed the same way. Local `make` sets `CARGO_TARGET_DIR`, so the lane is off and the failure does not show locally.
- Fix: `ci.yml` sets `MBX_TARGET_LANES=0` at workflow level, so `check` and `clippy` write to `target/debug/` like builds. No CI job runs clippy beside a build, so the lane gives nothing there. To reproduce: run `mbx clippy -p nos-rest` with no `CARGO_TARGET_DIR`, `mbx cache export --format directory`, remove `target/` and the store, `mbx cache import`, then `mbx nextest run -p nos-rest --no-run`. mbx 2.0.1 and 2.6.0 fail without the setting and pass with it.
- New cache generation: every `jdx/mr-boxington-action` step in `ci.yml` and `verify-e2e.yml` has `cache-generation: g<N>`. Raise `N` in all of them in one commit to make CI ignore every older entry (after a poisoned or oversized entry, and after an mbx bump: the new version changes the C compiler shim paths, so jobs rebuild until a fresh entry is saved). The old entries age out; do not delete caches by hand.
- Rollback: remove the action steps (the `make` targets fall back to cargo when `mbx` is absent) or run `make MBX=0`.

## Fuzzing

- `fuzz/` (`nos-fuzz`, own workspace, so `make check`/deny/coverage/mutants never see it) holds one `cargo-fuzz` target per untrusted-bytes decoder: `bgp_codec` (flags from the first input byte, multi-frame), `ospfv3_lsa`, `ospfv3_packet`, `ospf_packet` (also `ospf::lsa`), `evpn_nlris`, `rtr_codec` (version from the first byte), `lldp_packet`, `radv_packet`, `lacp_packet`, `bfd_packet`, `stp_bpdu`, `radius_packet`, `tacacs_packet`, `cli_parser` (`nos` command parsing, resolution and completion over text; first byte picks the mode), `cli_format` (every `nos-cli` `format::render_*` on `Arbitrary` daemon replies and a full `Config`). Property: no panic, abort or OOM.
- Fuzz-only feature: `nos-proto`'s `arbitrary` feature (`Arbitrary` derives, `arbitrary_support` for `ipnet`) is enabled only by `fuzz/Cargo.toml`; `make no-arbitrary` (part of `make check`) fails if the `arbitrary` crate enters the workspace build graph. A new type a renderer takes needs `#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]` (`IpNet` fields: `arbitrary(with = crate::arbitrary_support::ip_net)`).
- Install: `make tools` (adds `cargo-fuzz`); needs a nightly toolchain.
- Smoke run: `make fuzz-smoke` (`FUZZ_SECS` per target, default 60; `FUZZ_TARGETS` to narrow; `FUZZ_RSS_MB` caps libFuzzer memory, default 2048 — do not use `ulimit -v`, ASan cannot start under it; the target passes `--target <rustc host>` (the CI cargo-fuzz binary is musl and otherwise builds for musl, which fails) and sets `RUSTFLAGS=--cap-lints allow` because cargo-fuzz adds `-D warnings`, which trips on nightly-only deprecations). CI runs it as `fuzz-smoke` (nightly cron or `workflow_dispatch`); a crash fails the job, feeds the `ci-red` alert and uploads `fuzz-artifacts`.
- Longer run of one target: `cd fuzz && cargo +nightly fuzz run <target> -- -max_total_time=600`.
- Reproduce a crash: `cd fuzz && cargo +nightly fuzz run <target> artifacts/<target>/<crash-file>`.
- A found crash becomes a regression unit test in the owning crate (minimised input as a `const` byte array) before the fix.
- No seeds are committed (no binaries in the repo): `fuzz/corpus`, `fuzz/artifacts` and `fuzz/target` are git-ignored. Locally the corpus builds up in `fuzz/corpus/<target>/`; CI keeps it between nightly runs with `actions/cache`. Add a target by adding a `[[bin]]` plus a file under `fuzz/fuzz_targets/`, and its name to `FUZZ_TARGETS`.

## tokio pitfalls

- Register sockets with the per-crate `register_fd` (`l2-socket`, `ospf`, `ospfv3`, `bfd`), never `AsyncFd::new` (deprecated, RUSTSEC-2026-0386); the workspace floor is tokio 1.53.3.
- A `start_paused` test that does real socket I/O must `tokio::time::advance` by hand: the paused clock no longer auto-advances while I/O is pending (see `run_reapplies_on_the_tick_without_a_diff`).
- An e2e phase must not wait on a log line emitted just before a flood of thousands of lines: `nos-logd`'s 1024-entry tail channel drops entries for the REST follower (`log tail subscriber lagged`). Count the container stdout instead (`stdout_count` in `tools/e2e/src/phases/bgp.rs`, #838).

**Coverage gate (#1043).** `Coverage` compares each PR with master, not only with `COVERAGE_MIN`:

- `tools/ci/coverage-compare.sh lcov.info [baseline]` sums `LH`/`LF` into one line-coverage percent, writes it to `coverage-total.txt` and the job summary, and exits 1 when it is more than 0.05 pt below the baseline (both numbers printed).
- On push to master the job uploads `coverage-total.txt` as artifact `coverage-total`. On a PR it runs `gh run download` on the newest successful master `ci.yml` push run (job permission `actions: read`).
- No baseline (first run, artifact expired after 90 days, token without actions access) prints a notice and passes.
- Locally: `make coverage`, then `tools/ci/coverage-compare.sh lcov.info <file holding master's number>`. `make ci-scripts-test` (part of `make check`) tests the script.

## YANG validation (#1175)

- `make yang-check` (part of `make check`) runs `yanglint` on `docs/yang/nos-config.yang`, then on `target/yang/*.json` instance data written by `cargo test -p nos-config --test it yang_instances` (`Config::default()`, nulls dropped like the RESTCONF facade). The live provisioned config is checked by the `restconf-conformance` e2e phase.
- `make docs-links` (part of `make check`, CI job `docs-links`) runs `tools/ci/check-md-links.py`: every relative link and `#anchor` in tracked `*.md` must resolve, and every `docs/**/*.md` page must be reachable from `docs/README.md` by links. A new docs page needs a link from an index page. Skip list for non-pages: `ORPHAN_OK` in the script.
- `make stale-phrases` (part of `make check`, CI job `docs-links`, step 2) runs `tools/ci/check-stale-phrases.sh` over `docs/**/*.md`, every `CLAUDE.md`/`README.md` and `config/src/docs.rs`. Allowlist and format: `tools/ci/stale-phrases-allow.txt`, rule in `CONTRIBUTING.md`.
- Tool: `yanglint` from the distro package `libyang3-tools` (`libyang2-tools` on older Debian/Ubuntu), unpinned like the other apt packages; tested with 3.12.2. Never installed in the runtime image.
- Absent locally: the target prints a skip notice and passes. CI's `YANG validation` job sets `REQUIRE_YANG=1`, so absence fails there.
- Bump: when the package major changes, run `make yang-check` and fix any new complaint in `proto/src/yang/`.

## Disk cleanup

- `make prune-merged` lists (dry run) what it would remove; `make prune-merged APPLY=1` does it: worktrees under `.claude/worktrees/` whose branch is in `origin/master` or whose PR is merged, their `~/.cache/nos-target-<issue>*` dirs and mbx target dirs, `mbx gc`, then `docker image prune` and `docker buildx prune --keep-storage 100GB`.
- It keeps worktrees with uncommitted changes, unpushed commits or an open PR, the current worktree and the main checkout. `make ci-scripts-test` tests it with a fake repo.
