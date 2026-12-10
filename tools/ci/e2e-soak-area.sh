#!/usr/bin/env bash
# Soak every shard of an area in parallel (#1764): AREA=<area> N=<n> tools/ci/e2e-soak-area.sh
# The area's groups come from `nos-e2e groups` (phases::CI_GROUPS; no list here): every
# group equal to AREA or starting with AREA-. One tools/ci/e2e-soak.sh per shard, up to
# NOS_E2E_LABS (default 3) at once; each takes its own lab slot, and a shard that finds
# none free waits for one. NOS_E2E_GROUPS (newline list) replaces the cargo call (tests).
set -u

AREA=${AREA:-}
N=${N:-}
if [ -z "$AREA" ] || [ -z "$N" ]; then
    echo "usage: make e2e-soak-parallel AREA=<ospf|multi|...> N=<runs>" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
all=${NOS_E2E_GROUPS:-$("$(make -s -C "$(dirname "$0")/../.." e2e-bin | tail -n 1)" groups)} || exit 1
shards=$(printf '%s\n' "$all" | awk -v a="$AREA" '$0 == a || index($0, a "-") == 1')
if [ -z "$shards" ]; then
    echo "e2e-soak-area: no group in area '$AREA'" >&2
    exit 2
fi
SOAK=${NOS_E2E_SOAK:-$here/e2e-soak.sh}
mkdir -p "${XDG_CACHE_HOME:-$HOME/.cache}"
logs=$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/nos-e2e-soak-area.XXXXXX")
trap 'rm -rf "$logs"' EXIT
export N SOAK logs
# A shard retries until e2e-soak.sh finds a free slot (exit 1 + "no free lab slot").
printf '%s\n' "$shards" | xargs -P "${NOS_E2E_LABS:-3}" -I{} sh -c '
    while :; do
        GROUP={} "$SOAK" >"$logs/{}.out" 2>&1; rc=$?
        grep -q "no free lab slot" "$logs/{}.out" || break
        sleep 30
    done
    echo "$rc" >"$logs/{}.rc"'

pass=0 total=0
for g in $shards; do
    total=$((total + 1))
    echo "=== $g"
    cat "$logs/$g.out"
    [ "$(cat "$logs/$g.rc")" = 0 ] && grep -q "^$g: $N/$N passed" "$logs/$g.out" && pass=$((pass + 1))
done
echo
echo "$AREA: $pass/$total shards passed $N/$N"
[ "$pass" = "$total" ]
