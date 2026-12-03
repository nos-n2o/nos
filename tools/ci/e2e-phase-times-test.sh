#!/usr/bin/env bash
# Tests for e2e-phase-times.sh with canned nos-e2e logs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
t="$here/e2e-phase-times.sh"

cat >"$d/a.log" <<'EOF'
[nos-e2e] === up ===
[nos-e2e] phase up PASS 5s (waits 0s, quiet 0s) budget 60s
[nos-e2e] phase ospf PASS 90s (waits 70s, quiet 10s) budget 60s OVER
[nos-e2e] phase ospf-lls FAIL 30s (waits 20s, quiet 0s) budget 60s
[nos-e2e] ospf-lls: FAILED: boom
EOF
cat >"$d/b.log" <<'EOF'
[nos-e2e] phase up PASS 4s (waits 0s, quiet 0s) budget 60s
[nos-e2e] phase ospf PASS 100s (waits 70s, quiet 10s) budget 60s OVER
[nos-e2e] phase lacp PASS 41s (waits 1s, quiet 30s) budget 60s
EOF
printf '| `up` | x |\n| `lacp` | x |\n| `ospf` | x |\n| `ospf-lls` | x |\n' >"$d/order.md"

"$t" tsv ospf-core "$d/a.log" >"$d/a.tsv"
"$t" tsv drivers "$d/b.log" >"$d/b.tsv"
[ "$(wc -l <"$d/a.tsv")" = 3 ] || fail "3 phase lines in a.log"
[ "$(sed -n 2p "$d/a.tsv")" = "$(printf 'ospf-core\tospf\tPASS\t90\t70\t10\t60\tOVER')" ] || fail "OVER row: $(sed -n 2p "$d/a.tsv")"
[ "$(sed -n 3p "$d/a.tsv")" = "$(printf 'ospf-core\tospf-lls\tFAIL\t30\t20\t0\t60\t-')" ] || fail "FAIL row"

md=$("$t" md "$d/a.tsv" "$d/b.tsv")
echo "$md" | grep -q '^| ospf-core | ospf | 90s | 60s | PASS |$' || fail "over table: $md"
echo "$md" | grep -q '^| drivers | ospf | 100s | 60s | PASS |$' || fail "over table drivers"
echo "$md" | grep -q '^\*\*drivers: 10 slowest' || fail "slowest per group"
echo "$md" | grep -q '41     1    30  lacp PASS' || fail "slowest row: $md"
[ "$("$t" md "$d/b.tsv" | head -1)" != "No phase over its budget." ] || fail "b has an OVER"
printf 'g\tup\tPASS\t1\t0\t0\t60\t-\n' >"$d/c.tsv"
[ "$("$t" md "$d/c.tsv" | head -1)" = "No phase over its budget." ] || fail "no OVER"

[ "$("$t" warn "$d/a.tsv")" = "::warning::e2e phase ospf (ospf-core) took 90s, budget 60s" ] || fail "warn"

# 1.5 x worst (100) = 150; lacp 41 -> 61.5 -> 70; up 5 -> 10 (dropped); table order.
[ "$(NOS_E2E_PHASE_ORDER=$d/order.md "$t" suggest "$d/a.tsv" "$d/b.tsv" | tr '\n' ';')" = "lacp 70;ospf 150;" ] || fail "suggest: $(NOS_E2E_PHASE_ORDER=$d/order.md "$t" suggest "$d/a.tsv" "$d/b.tsv")"
if "$t" bogus 2>/dev/null; then fail "unknown mode must fail"; fi
echo "e2e-phase-times-test: OK"
