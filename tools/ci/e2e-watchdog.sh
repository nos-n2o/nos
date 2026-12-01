#!/usr/bin/env bash
# Report a verify-e2e nightly that did not run (#1760): run by e2e-watchdog.yml.
# Env: GH_REPO (owner/repo), GH_TOKEN, MAX_AGE_HOURS (default 30; 0 simulates "no run").
# Job names of verify-e2e.yml used here: `verify` (prefix; `build-image` and `build-harness`
# do not match) and `Alert on red`. Rename them in both places.
# Each of the two gh reads has 3 tries; a read that still fails exits non-zero, never
# "healthy". RETRY_SCALE scales the backoff (tests set 0).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=${GH_REPO:?GH_REPO is not set}
max=${MAX_AGE_HOURS:-30}
# Digits only: bash arithmetic would evaluate anything else (workflow input).
[[ $max =~ ^[0-9]{1,6}$ ]] || { echo "MAX_AGE_HOURS must be a number of hours, got '$max'" >&2; exit 1; }

# gh with 3 tries on any error; prints the output of the good try only (`gh api` also writes
# error bodies to stdout).
gh_read() {
  local delay out
  for delay in 20 40 last; do
    if out=$(gh "$@"); then
      printf '%s\n' "$out"
      return 0
    fi
    [[ $delay != last ]] || break
    echo "e2e-watchdog.sh: retry after ${delay}s" >&2
    sleep "$(awk -v d="$delay" -v s="${RETRY_SCALE:-1}" 'BEGIN{print d*s}')"
  done
  echo "e2e-watchdog.sh: 3 tries failed: gh $1 $2" >&2
  return 1
}

runs=$(gh_read run list --workflow verify-e2e.yml --event schedule --limit 5 --json databaseId,status,createdAt,url)
reports=()

# A: no scheduled run, or the newest one is too old.
stale=$(jq -r --argjson max "$((10#$max))" '
  max_by(.createdAt) as $r
  | if $r == null then "No scheduled `verify-e2e` run found."
    elif now - ($r.createdAt | fromdateiso8601) >= $max * 3600 then
      "No scheduled `verify-e2e` run in the last \($max) h; the newest was created \($r.createdAt): \($r.url)"
    else empty end' <<<"$runs")
[[ -z $stale ]] || reports+=("$stale")

# B and C read the newest completed run.
url=
last=$(jq -r 'map(select(.status == "completed")) | max_by(.createdAt) // empty | "\(.databaseId) \(.url)"' <<<"$runs")
if [[ -n $last ]]; then
  url=${last#* }
  jobs=$(gh_read api "repos/$repo/actions/runs/${last%% *}/jobs?per_page=100")
  found=$(jq -r --arg url "$url" '
    .jobs as $j
    | (if any($j[]; (.name | startswith("verify")) and .conclusion == "success") then empty
       else "No `verify` job succeeded in \($url): \($j | length) jobs, "
         + "\([$j[] | select((.runner_id // 0) > 0)] | length) got a runner (0 = not started). Failed jobs: "
         + ([$j[] | select(.conclusion == "failure") | .name] | join(", ") | if . == "" then "none" else . end)
       end),
      (if any($j[]; .name == "Alert on red" and .conclusion == "failure")
       then "Job `Alert on red` failed in \($url): the run did not report itself." else empty end)' <<<"$jobs")
  [[ -z $found ]] || reports+=("$found")
fi

if [[ ${#reports[@]} -eq 0 ]]; then
  echo "healthy: newest completed scheduled run: ${url:-none yet}"
  exit 0
fi
body=$(printf '%s\n' "${reports[@]}" | sed 's/^/- /')
echo "$body"
"$here/ci-red.sh" "e2e nightly: did not run" "$body"
