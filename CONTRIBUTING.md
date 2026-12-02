# Contributing

## Build and test

- Build natively: "Build natively" in [`README.md`](README.md). Toolchain pins and the container workflow: [`docs/architecture/development.md`](docs/architecture/development.md).
- `make check` (build, fmt, clippy, test) must pass before you push; `make fix` auto-fixes formatting and clippy lints; `make docs-fix` regenerates `docs/openapi.json`, the YANG file and `docs/generated/`.
- `make coverage` needs `LLVM_COV` and `LLVM_PROFDATA` (e.g. `/usr/bin/llvm-cov`, `/usr/bin/llvm-profdata`) when there is no rustup. Never lower `COVERAGE_MIN` in the `Makefile`.
- Pure logic (validators, codecs, bytecode) needs unit tests only.
- `rtk` and CodeGraph are tooling for the coding agents; humans may ignore them. The `grep` hook in `.claude/` applies to agents only.

## End-to-end verification

- A change that programs the kernel, adds a cross-daemon IPC call or changes what is advertised over a real session needs an `nos-e2e` phase, and you must run it.
- Run it: `make docker-build`, then `cargo run -p nos-e2e -- <phase|group|all>`; `make e2e-preflight` checks the host kernel modules when `up` fails.
- Rules and template: "New features require an end-to-end Docker verification phase" in [`CLAUDE.md`](CLAUDE.md); phase list in [`docs/e2e-phases.md`](docs/e2e-phases.md); harness: [`docs/architecture/e2e-harness.md`](docs/architecture/e2e-harness.md).

## Pull requests

- One PR per issue; link it (`Closes #N`).
- Tests for the change, and docs updated under `docs/`: bullets, how-to focus, tables only for tabular data.
- A PR that adds a config keyword or a `show` command updates the operator page under `docs/protocols/`, not `docs/architecture/` or a `CLAUDE.md`.
- No `std::process::Command` or `tokio::process::Command` in production code (clippy bans it, #228); an exception needs a justified `#[allow(..., reason = "...")]`.
- Every `CLAUDE.md` has a size budget (`make claude-md-size`); move detail to `docs/` instead of raising it.

### Changelog

- A user-visible change adds one line to `Unreleased` in [`CHANGELOG.md`](CHANGELOG.md), at the end of its category (Added, Changed, Fixed, Security). A change that needs all routers upgraded together also goes in "Upgrade notes".
- CI warns when a PR changes `proto/src/schema/`, `proto/src/yang/`, `docs/yang/nos-config.yang` or `proto/src/ipc*` and leaves `CHANGELOG.md` alone. The warning never fails the build. The `no-changelog` label skips it.

### Status phrases

- A doc states what exists; open work lives in the issue. `make stale-phrases` (part of `make check`) fails on "not yet", "no daemon yet", "will add" and similar.
- A sentence that is true present-tense behaviour (for example "an object that does not exist yet is created") gets a line in `tools/ci/stale-phrases-allow.txt`: `path | substring of the line | ok: reason`. A real deferral names an open issue: `path | substring | #NNN`. An entry that matches no line fails the check.

### Limits in the documentation

- A limit line on a protocol page names the open issue (`#NNNN`) or says "by design". The PR that closes the issue deletes the line.
- [`docs/limitations.md`](docs/limitations.md) only links to those sections: do not copy limit text into it.

## Issues and labels

- Area labels (`bgp`, `ospfv2`, `ospfv3`, `rib`, `evpn`, `rest`, `cli`, ...) say which component an issue touches; `documentation` and `security` mark the kind.
- `ready-for-claude-*` and `ready-for-user-plan-review` drive the maintainers' agent workflow: do not add them.
- `gh label list` has the live set.

## Security and conduct

- Report vulnerabilities privately, never in a public issue: [`SECURITY.md`](SECURITY.md).
- Participation is governed by the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Licence

- GPL-3.0 ([`LICENSE`](LICENSE)). Contributions are accepted under the same licence (inbound = outbound); there is no CLA and no `Signed-off-by` requirement.

## The `ponytail:` marker

- A `ponytail:` comment marks a deliberate simplification with a known ceiling.
- The text names the ceiling and the upgrade path, e.g. `// ponytail: linear scan, index by prefix past ~10k routes`.
- List them all: `grep -rn 'ponytail:' --include='*.rs' --include='*.md' .`
- Before removing one, make sure the ceiling it names is gone.

## Coding agents

Agents read [`CLAUDE.md`](CLAUDE.md) and the `CLAUDE.md` of each crate they touch.
