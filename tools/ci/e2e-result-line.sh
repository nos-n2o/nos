#!/usr/bin/env bash
# One soak result line (#884, #1050): e2e-result-line.sh <run> <exit-code> <secs> <log> [<phases-file>]
# prints `N PASS <secs>s` or `N FAIL <secs>s <phase> | <error>`. Shared by
# tools/ci/e2e-soak.sh and the verify-e2e.yml matrix.
# <phases-file> (#1758): with a keep-going summary in the log, gets one `<phase> | <error>` line
# per FAILED phase (empty: all passed). No summary, no file.
set -u
i=$1 rc=$2 secs=$3 log=$4 phases=${5:-}
if [ -n "$phases" ] && grep -q '^\[nos-e2e\] [^ ]* summary: ' "$log"; then
    sed -n 's/^\[nos-e2e\]   FAILED  \([^:]*\): /\1 | /p' "$log" >"$phases"
fi
if [ "$rc" = 0 ]; then
    echo "$i PASS ${secs}s"
    exit 0
fi
# The phase is the last "=== name ===" banner; the error is the harness's own
# "FAILED: ..." line (first line only, anyhow chains continue below it).
phase=$(grep -v 'docker logs' "$log" | sed -n 's/.*=== \(.*\) ===.*/\1/p' | tail -1)
# keep-going (#1294): the group summary names the first failed phase.
first=$(sed -n 's/.*phase(s) failed, first \([^:]*\):.*/\1/p' "$log" | head -1)
[ -n "$first" ] && phase=$first
err=$(sed -n 's/.*\] [^ ]*: FAILED: //p' "$log" | head -1 | cut -c1-200)
# A shuffled run (#1763) names its seed, so the failure can be replayed.
seed=$(sed -n 's/^\[nos-e2e\] shuffle seed \([0-9]*\):.*/ (seed \1)/p' "$log" | head -1)
echo "$i FAIL ${secs}s $phase | $err$seed"
