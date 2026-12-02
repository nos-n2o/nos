#!/usr/bin/env bash
# Tests check-md-links.py on a fixture repo (#1715). Run: tools/ci/check-md-links-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
git -C "$t" init -q
mkdir -p "$t/docs/sub"
printf '# Index\n\n[a](a.md#first) [dup](a.md#same-1) [sub](sub/b.md) ![i](x.png "t")\n' >"$t/docs/README.md"
printf '# First\n\n## Same\n\n## Same\n\n`[x](nope.md)`\n\n```\n[y](nope.md)\n```\n' >"$t/docs/a.md"
printf '# B\n\n[up](../a.md)\n' >"$t/docs/sub/b.md"
touch "$t/docs/x.png"
git -C "$t" add -A
run() { python3 -I "$here/check-md-links.py" "$t" >"$t/out" 2>&1; }
fail() { echo "FAIL: $1"; cat "$t/out"; exit 1; }

run || fail "clean tree must pass"
printf '[bad](missing.md)\n' >>"$t/docs/a.md"
git -C "$t" add -A
run && fail "broken link must fail"
grep -q 'docs/a.md:12: broken link missing.md' "$t/out" || fail "broken link message"
sed -i '$d' "$t/docs/a.md"
printf '[bad](sub/b.md#nope)\n' >>"$t/docs/a.md"
run && fail "broken anchor must fail"
grep -q 'broken anchor sub/b.md#nope' "$t/out" || fail "broken anchor message"
sed -i '$d' "$t/docs/a.md"
printf '# Orphan\n' >"$t/docs/orphan.md"
git -C "$t" add -A
run && fail "orphan must fail"
grep -q 'docs/orphan.md:1: orphan page' "$t/out" || fail "orphan message"
echo "check-md-links-test: ok"
