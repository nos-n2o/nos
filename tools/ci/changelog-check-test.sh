#!/usr/bin/env bash
# Tests for changelog-check.sh: warns, stays quiet, honours the label, never fails.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
cd "$d"
unset GITHUB_ACTIONS PR_LABELS
git init -q -b master . && git config user.email t@t && git config user.name t
mkdir -p proto/src/schema && echo a > proto/src/schema/a.rs && echo a > README.md && echo c > CHANGELOG.md
git add -A && git commit -q -m base
git checkout -q -b pr
run() { "$here/changelog-check.sh" master >log.txt 2>&1 || { echo "FAIL: must exit 0"; cat log.txt; exit 1; }; }
fail() { echo "FAIL: $*"; cat log.txt; exit 1; }

echo b > README.md; git commit -qam docs
run; grep -q 'nothing to check' log.txt || fail "docs-only change must be quiet"

echo b > proto/src/schema/a.rs; git commit -qam schema
run; grep -q '^warning:' log.txt || fail "schema change without changelog must warn"

PR_LABELS="bgp no-changelog" run; grep -q 'skipped' log.txt || fail "label must skip"

GITHUB_ACTIONS=1 run; grep -q '^::warning' log.txt || fail "CI must print an annotation"

echo d >> CHANGELOG.md; git commit -qam changelog
run; grep -q 'ok' log.txt || fail "changelog change must pass"
echo ok
