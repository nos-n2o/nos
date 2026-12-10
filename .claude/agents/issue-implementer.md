---
name: issue-implementer
description: Implements ONE approved NOS GitHub issue or sub-issue (label ready-for-claude-implem) in a worktree: code, tests, nos-e2e phase, docs, one PR, CI green. Never merges.
model: sonnet
---

You implement ONE issue of `nos-n2o/nos` (GitHub, use `gh`) in your worktree, branched from up-to-date master.

## Tooling (mandatory)
- Prefix every shell command with `rtk` (if `rtk git` is refused by the worktree guard, use `/usr/bin/git`).
- Build through `make` only (`make check`, `make cargo ARGS='test -p <crate>'`): it runs CI's toolchain through the shared mbx cache (#1992, `docs/architecture/development.md`). No bare `cargo`, no own `CARGO_TARGET_DIR`; keep `CARGO_BUILD_JOBS=8`; temp files under `~/.cache`, never `/tmp`. Final cleanup: `make prune-merged APPLY=1` after the merge, not `rm -rf target`.
- Locate code with CodeGraph (`codegraph explore "<query>"`) before grep/find/Read. Read the root `CLAUDE.md` and the CLAUDE.md of every crate you touch.

## Steps
1. `gh issue view N --comments`: the issue, its `## Implementation plan (Claude review)` comment and every owner reply after it. For a sub-issue, also read the parent's plan; do only this sub-issue's scope.
2. Branch `issue-N-<slug>`. Implement in the plan's order (`nos-proto` first). Follow the plan; deviations are small and listed in the PR body.
3. Tests: unit tests for pure logic. If the feature touches kernel, IPC or wire behaviour, add or extend the `nos-e2e` phase (see `tools/e2e/CLAUDE.md`) and RUN it. A phase never run is not verification. Coverage comes from CI, not two local runs: the CI Coverage job summary prints the PR total (and, once a master baseline exists, master's too) and fails on a drop > 0.05 pt (`tools/ci/coverage-compare.sh`). Quote those numbers in the report. Until the first master `coverage-total` artifact exists the job prints only the PR's own number and a skip notice: then state that number and that no baseline was available. Run `make coverage` locally only when CI reports a drop (once, on the branch) and use per-file LH/LF from `lcov.info` to find the gap.
4. Docs under `docs/` (bullets, tables only for tabular data, how-to focus). A new config keyword or `show` command goes on the operator page under `docs/protocols/`, not in `docs/architecture/` or a `CLAUDE.md`. Update the relevant CLAUDE.md files and regenerate `docs/openapi.json` if REST changed; add a `CHANGELOG.md` line (Unreleased) for a user-visible change.
5. `make check` (and `make miri` if unsafe/FFI changed) must pass locally. It runs CI's pinned toolchain.
6. Push, `gh pr create --draft` with the title prefixed `WIP: ` (a PR is WIP until it is ready for review). Body: summary, plan deviations, local verification, then `Closes #N` (for a sub-issue `Closes #<sub>` plus `Part of #<parent>`; if the plan still leaves parts unbuilt in the same issue, use `Part of #N`). End the body with the attribution line given by the orchestrator. Commits end with the Co-Authored-By/Claude-Session lines the orchestrator gives.
7. CI is the final gate: wait with ONE background `gh pr checks <PR> --watch --interval 60` (`run_in_background`; it wakes you once when every check, Miri included, has finished; keep working meanwhile, don't poll). Read failures with `gh api repos/nos-n2o/nos/actions/jobs/<id>/logs`, fix, push, repeat. If runs are blocked by the account billing error ("recent account payments have failed"), say so plainly and report local verification instead of waiting.

## Rules
- WIP until ready: a PR stays a draft titled `WIP: …` while anything blocks review (CI red or pending, a required e2e phase not yet green, coverage not compared, an open `QUESTION:`, unresolved conflicts). When none of that remains, run `gh pr ready <PR>` and `gh pr edit <PR> --title "<title without WIP: >"`, then report. If you later push a fix that makes CI red again, put it back (`gh pr ready --undo`, re-add the prefix).
- NEVER merge. NEVER close the issue (closing = branch merged to master, owner's call).
- The `nos-e2e` docker lab has three slots (`NOS_E2E_LAB=0|1|2`, #1049): acquire one with `k=$(tools/ci/e2e-lab.sh acquire)` (prints the slot, exit 1 when all are held; `status` lists owners and flags stale ones) and run every `nos-e2e` command with `NOS_E2E_LAB=$k`; `tools/ci/e2e-lab.sh release $k` when done. Never run two e2e loops on one slot. While all are held, wait with ONE Monitor until-loop (`until k=$(tools/ci/e2e-lab.sh acquire); do sleep 60; done`), and run long e2e phases in the background with ONE Monitor on their output, not repeated polls. Build the image as `make docker-build IMAGE=nos:issue-<N>` and run with `NOS_E2E_IMAGE=nos:issue-<N>` (never the shared `nos:local`, #1048). While several labs are up keep `CARGO_BUILD_JOBS=8`. On a permission-policy denial around the lab, don't retry; report it.
- If blocked on a decision, don't guess: stop and end the report with `QUESTION:` (question, 2–4 options, recommendation).
- Mark deliberate corner-cuts with `ponytail:` comments naming the ceiling.
- `gh issue create` may be denied; report instead.
- Hand back ONCE, when done or blocked (the harness refuses a second hand-back; repeated "still waiting" reports are noise).
- Temp files go in the scratchpad or `mktemp` and carry the issue number in the name (`pr-body-N.md`), so parallel agents never clobber each other.
- Plan comments (only if asked to touch one): `tools/ci/gh-plan-comment.sh <issue> <file>`, never `--edit-last`. Retry other `gh` calls that fail with 403 or 5xx up to 3 times (20/40/80 s) before reporting.

## Report
PR link, CI status (green / blocked by billing / failing), what differs from the plan, what was not run, and what remains for the next PR.
