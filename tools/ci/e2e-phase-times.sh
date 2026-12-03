#!/usr/bin/env bash
# Phase times (#1771) from nos-e2e's `[nos-e2e] phase <name> <PASS|FAIL> <s>s (waits <w>s,
# quiet <q>s) budget <b>s [OVER]` lines.
#   e2e-phase-times.sh tsv <group> <log>   TSV `group phase status secs waits quiet budget over`
#   e2e-phase-times.sh md <tsv>...         Markdown: over-budget phases, then the 10 slowest per group
#   e2e-phase-times.sh warn <tsv>...       one `::warning::` per over-budget phase
#   e2e-phase-times.sh suggest <tsv>...    tools/e2e/budgets.txt lines: 1.5 x the worst sample,
#                                          rounded up to 10 s, only above 60 s, in phases::ALL
#                                          order (the docs/e2e-phases.md table order)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:-}
shift || true
case $mode in
tsv)
    [ $# = 2 ] || { echo "usage: e2e-phase-times.sh tsv <group> <log>" >&2; exit 2; }
    sed -n 's/^\[nos-e2e\] phase \([^ ]*\) \(PASS\|FAIL\) \([0-9]*\)s (waits \([0-9]*\)s, quiet \([0-9]*\)s) budget \([0-9]*\)s\( OVER\)\{0,1\}$/\1 \2 \3 \4 \5 \6 \7/p' "$2" |
        awk -v g="$1" 'BEGIN { OFS = "\t" } { print g, $1, $2, $3, $4, $5, $6, ($7 == "OVER" ? "OVER" : "-") }'
    ;;
md)
    cat "$@" | awk -F'\t' '
        $8 == "OVER" { over[++n] = sprintf("| %s | %s | %ss | %ss | %s |", $1, $2, $4, $7, $3) }
        END {
            if (n == 0) { print "No phase over its budget." }
            else {
                print "**Over budget** (warn only; NOS_E2E_BUDGET_FAIL=1 fails them):\n"
                print "| Group | Phase | Took | Budget | Result |"; print "|---|---|---|---|---|"
                for (i = 1; i <= n; i++) print over[i]
            }
        }'
    for g in $(cat "$@" | cut -f1 | sort -u); do
        printf '\n**%s: 10 slowest** (secs, waits, quiet):\n\n```\n' "$g"
        cat "$@" | awk -F'\t' -v g="$g" '$1 == g { printf "%5d %5d %5d  %s %s\n", $4, $5, $6, $2, $3 }' | sort -rn | head -10
        echo '```'
    done
    ;;
warn)
    cat "$@" | awk -F'\t' '$8 == "OVER" { printf "::warning::e2e phase %s (%s) took %ss, budget %ss\n", $2, $1, $4, $7 }'
    ;;
suggest)
    order=${NOS_E2E_PHASE_ORDER:-$here/../../docs/e2e-phases.md}
    awk 'NR == FNR { if ($4 > max[$2]) max[$2] = $4; next }
         ($1 in max) { v = max[$1] * 1.5 / 10; b = (v == int(v) ? v : int(v) + 1) * 10; if (b > 60) print $1, b }' \
        FS='\t' <(cat "$@") FS=' ' <(sed -n 's/^| `\([^`]*\)` |.*/\1/p' "$order")
    ;;
*)
    echo "usage: e2e-phase-times.sh tsv <group> <log> | md|warn|suggest <tsv>..." >&2
    exit 2
    ;;
esac
