#!/usr/bin/env bash
# Comment on the open `ci-red` issue with exactly this title, or create it (#1760).
# Usage: tools/ci/ci-red.sh <title> <body>   (needs gh with GH_TOKEN; GH_REPO outside a checkout)
# 3 tries on any gh error: a transient GraphQL error lost an alert on 2026-11-25. One try is
# the whole list-then-write sequence, so a create that succeeded but reported an error gets a
# comment on the next try. RETRY_SCALE scales the backoff (tests set 0).
set -euo pipefail
title=${1:?usage: ci-red.sh <title> <body>}
body=${2:?usage: ci-red.sh <title> <body>}

# `&&` chain: errexit is off inside a function called on the left of `||`.
# ponytail: `gh issue list --label` reads the search index, which lags by seconds; a retry
# right after a successful create can open a second issue.
post() {
  local list n
  list=$(gh issue list --label ci-red --state open --limit 200 --json number,title) &&
    n=$(jq -r --arg t "$title" 'map(select(.title == $t)) | first | .number // empty' <<<"$list") &&
    if [[ -n "$n" ]]; then
      gh issue comment "$n" --body "$body"
    else
      gh issue create --label ci-red --title "$title" --body "$body"
    fi
}

gh label create ci-red --color B60205 --description "CI is red on master or a canary" 2>/dev/null || true
for delay in 20 40; do
  post && exit 0
  echo "ci-red.sh: retry after ${delay}s" >&2
  sleep "$(awk -v d="$delay" -v s="${RETRY_SCALE:-1}" 'BEGIN{print d*s}')"
done
post || { echo "ci-red.sh: 3 tries failed, '$title' not reported" >&2; exit 1; }
