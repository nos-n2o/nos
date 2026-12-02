#!/usr/bin/env bash
# Warn when a PR changes the config schema, the YANG model or the IPC types
# without a CHANGELOG.md line (#1726). It only warns: it always exits 0, so it
# can never fail a build (the `no-changelog` label may not exist yet).
#
# usage: changelog-check.sh [<base-ref>]   (default origin/master)
# env:   PR_LABELS  space or comma separated label names of the PR
set -euo pipefail
base=${1:-origin/master}
case " ${PR_LABELS:-} " in *no-changelog*) echo "no-changelog label set: skipped"; exit 0 ;; esac
changed=$(git diff --name-only "$base"...HEAD 2>/dev/null || true)
watched=$(printf '%s\n' "$changed" | grep -E '^(proto/src/schema/|proto/src/yang/|docs/yang/nos-config\.yang$|proto/src/ipc)' || true)
[ -n "$watched" ] || { echo "no schema, YANG or IPC change: nothing to check"; exit 0; }
if printf '%s\n' "$changed" | grep -qx 'CHANGELOG.md'; then
  echo "CHANGELOG.md changed: ok"
  exit 0
fi
msg="schema, YANG or IPC files changed but CHANGELOG.md did not. Add a line, or label the PR no-changelog."
if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::warning title=CHANGELOG.md::$msg"; else echo "warning: $msg"; fi
printf '%s\n' "$watched" | sed 's/^/  /'
exit 0
