#!/usr/bin/env bash
# Tests check-stale-phrases.sh on a fixture repo (#1714). Run: tools/ci/check-stale-phrases-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
git -C "$t" init -q
mkdir -p "$t/docs" "$t/tools/ci"
printf '# A\n\nThe daemon exists.\n' >"$t/docs/a.md"
: >"$t/tools/ci/stale-phrases-allow.txt"
git -C "$t" add -A
run() { "$here/check-stale-phrases.sh" "$t" >"$t/out" 2>&1; }
fail() { echo "FAIL: $1"; cat "$t/out"; exit 1; }
allow() { printf '%s\n' "$1" >"$t/tools/ci/stale-phrases-allow.txt"; }

run || fail "clean tree must pass"
printf 'This is not yet supported.\n' >>"$t/docs/a.md"
run && fail "a stale phrase must fail"
grep -q 'docs/a.md:4: stale status phrase' "$t/out" || fail "hit message"
allow 'docs/a.md | not yet supported | #12'
run || fail "an allowed hit must pass"
allow 'docs/a.md | not yet supported | ok: a run-time state'
run || fail "an ok: entry must pass"
allow 'docs/a.md | not yet supported | later'
run && fail "an entry without #N or ok: must fail"
grep -q malformed "$t/out" || fail "malformed message"
allow 'docs/a.md | not yet supported | #12
docs/a.md | gone sentence | #13'
run && fail "an unused entry must fail"
grep -q 'unused entry' "$t/out" || fail "unused message"
echo "check-stale-phrases-test: ok"
