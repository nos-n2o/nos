#!/usr/bin/env bash
# Soak one nos-e2e group N times (#884): GROUP=<group> N=<n> tools/ci/e2e-soak.sh
# Holds a lab slot (tools/ci/e2e-lab.sh, #1049) for the whole loop and runs on it
# (NOS_E2E_LAB; NOS_E2E_IMAGE is passed through). Per-run logs and results.txt go
# to ${NOS_E2E_SOAK_OUT:-${XDG_CACHE_HOME:-$HOME/.cache}/nos-e2e/soak}/<group>-<ts>/ (on
# disk, never /tmp, #1772); only the last 3 failed run logs are kept.
set -u

GROUP=${GROUP:-}
N=${N:-}
if [ -z "$GROUP" ] || [ -z "$N" ] || ! [ "$N" -ge 1 ] 2>/dev/null; then
    echo "usage: make e2e-soak GROUP=<group of: cargo run -q -p nos-e2e -- groups> N=<runs>" >&2
    exit 2
fi

lab=$(E2E_LAB_PID=$$ "$(dirname "$0")/e2e-lab.sh" acquire) || { echo "e2e-soak: no free lab slot, another e2e run is active" >&2; exit 1; }
trap '"$(dirname "$0")/e2e-lab.sh" release "$lab"' EXIT
export NOS_E2E_LAB=$lab
# Pinned to the slot's 2 cores like a CI runner (#1770); NOS_E2E_CPUSET= (empty) opts out.
export NOS_E2E_CPUSET=${NOS_E2E_CPUSET-$("$(dirname "$0")/e2e-lab.sh" cpuset "$lab")}

# The harness is built on CI's toolchain (make e2e-bin, #1989) and runs on the host.
e2e_bin=$(make -s -C "$(dirname "$0")/../.." e2e-bin | tail -n 1) || { echo "e2e-soak: harness build failed" >&2; exit 1; }

OUT="${NOS_E2E_SOAK_OUT:-${XDG_CACHE_HOME:-$HOME/.cache}/nos-e2e/soak}/$GROUP-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
RESULTS="$OUT/results.txt"
echo "# cpuset ${NOS_E2E_CPUSET:-none}" >"$RESULTS"
echo "e2e-soak: $GROUP x$N on lab $lab, cpus ${NOS_E2E_CPUSET:-not pinned}, logs in $OUT"

pass=0
for i in $(seq 1 "$N"); do
    log="$OUT/run-$i.log"
    start=$(date +%s)
    "$e2e_bin" "$GROUP" >"$log" 2>&1
    rc=$?
    "$(dirname "$0")/e2e-result-line.sh" "$i" "$rc" "$(($(date +%s) - start))" "$log" >>"$RESULTS"
    "$(dirname "$0")/e2e-phase-times.sh" tsv "$GROUP" "$log" >>"$OUT/times.tsv" || true
    if [ "$rc" = 0 ]; then
        pass=$((pass + 1))
        rm -f "$log"
    else
        # keep only the 3 newest failed logs
        ls -t "$OUT"/run-*.log 2>/dev/null | tail -n +4 | xargs -r rm -f
    fi
    docker image prune -f >/dev/null 2>&1 || true
done

echo
cat "$RESULTS"
echo
echo "Per-check failures ($GROUP):"
grep ' FAIL ' "$RESULTS" | cut -d' ' -f4- | sort | uniq -c | sort -rn
echo
echo "Over-budget phases ($GROUP, #1771; warn only):"
"$(dirname "$0")/e2e-phase-times.sh" warn "$OUT/times.tsv" 2>/dev/null | sed 's/^::warning:://' | sort | uniq -c || true
echo
echo "$GROUP: $pass/$N passed"
