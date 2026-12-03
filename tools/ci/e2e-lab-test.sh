#!/usr/bin/env bash
# Tests for e2e-lab.sh against a temp lock prefix.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
export NOS_E2E_LOCK_PREFIX=$d/lock NOS_E2E_LABS=3
lab="$here/e2e-lab.sh"
export E2E_LAB_PID=$$
st() { "$lab" status >"$d/st"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

[ "$($lab acquire)" = 0 ] || fail "first acquire is slot 0"
[ "$($lab acquire)" = 1 ] || fail "second acquire is slot 1"
[ "$($lab acquire)" = 2 ] || fail "third acquire is slot 2"
if out=$($lab acquire 2>/dev/null); then fail "fourth acquire must fail, got $out"; fi
st; grep -q '^lab 0: held by' "$d/st" || fail "status shows lab 0 held"
$lab release 0
st; grep -q '^lab 0: free' "$d/st" || fail "release frees lab 0"
[ "$($lab acquire)" = 0 ] || fail "released slot is reused"
if $lab release 3 2>/dev/null; then fail "release of an out-of-range slot must fail"; fi
if $lab release x 2>/dev/null; then fail "release of a non-number must fail"; fi

# A slot whose owner pid is gone is flagged STALE, a live one is not.
$lab release 1
$lab release 2
sleep 0 & dead=$!; wait "$dead"
[ "$(E2E_LAB_PID=$dead $lab acquire)" = 1 ] || fail "acquire with a pid"
st; grep -q '^lab 1: .*STALE' "$d/st" || fail "dead pid is flagged stale"
st; grep "^lab 0:" "$d/st" | grep -q STALE && fail "live slot flagged stale"

# cpuset: slot k = cores 2k,2k+1; a host too small for slot k pins nothing.
[ "$(NOS_E2E_NPROC=8 $lab cpuset 0)" = 0-1 ] || fail "lab 0 cpuset"
[ "$(NOS_E2E_NPROC=8 $lab cpuset 1)" = 2-3 ] || fail "lab 1 cpuset"
[ "$(NOS_E2E_NPROC=6 $lab cpuset 2)" = 4-5 ] || fail "lab 2 cpuset on 6 cpus"
[ -z "$(NOS_E2E_NPROC=5 $lab cpuset 2 2>/dev/null)" ] || fail "lab 2 on 5 cpus is not pinned"
if $lab cpuset 3 2>/dev/null; then fail "cpuset of an out-of-range slot must fail"; fi

# Default prefix: under $XDG_CACHE_HOME/nos-e2e, never /tmp (#1772).
k=$(env -u NOS_E2E_LOCK_PREFIX XDG_CACHE_HOME="$d/cache" "$lab" acquire)
[ -d "$d/cache/nos-e2e/lock.$k" ] || fail "default slot dir is under XDG_CACHE_HOME/nos-e2e"
env -u NOS_E2E_LOCK_PREFIX XDG_CACHE_HOME="$d/cache" "$lab" release "$k"
[ ! -d "$d/cache/nos-e2e/lock.$k" ] || fail "release removes the default slot dir"
echo "e2e-lab-test: OK"
