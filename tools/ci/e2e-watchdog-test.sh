#!/usr/bin/env bash
# Tests e2e-watchdog.sh and ci-red.sh against a stubbed `gh` (#1760).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir "$t/bin"
# Stub: $T/runs = `run list` JSON (absent -> error), $T/jobs-<id> = jobs of run <id> (absent ->
# error), $T/issues = REST list of open ci-red issues and PRs. $T/fail, $T/runfail, $T/jobfail
# = n -> the next n issue-list, run-list, jobs calls fail. $T/lost = n -> the next n creates add
# the issue and then fail. Calls go to $T/log, bodies to $T/body.
cat >"$t/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "$1 $2 ${3:-}" >>"$T/log"
# Like `gh api`, a failed call also writes an error body to stdout.
err() { echo '<html>502 Bad Gateway</html>'; echo "gh: Something went wrong (HTTP 502)" >&2; exit 1; }
take() { local n; n=$(cat "$T/$1"); [[ $n -gt 0 ]] && echo $((n - 1)) >"$T/$1"; }
case "$1 $2" in
  "run list") take runfail && err; cat "$T/runs" 2>/dev/null || err ;;
  "api repos/o/r/issues?labels=ci-red&state=open&per_page=100") take fail && err; cat "$T/issues" ;;
  "api repos/o/r/actions/runs/"*)
    take jobfail && err
    id=${2#*/actions/runs/}; cat "$T/jobs-${id%%/*}" 2>/dev/null || err ;;
  "label create") echo "already exists" >&2; exit 1 ;;
  "issue comment") printf '%s\n' "${@: -1}" >"$T/body" ;;
  "issue create")
    printf '%s\n' "${@: -1}" >"$T/body"
    printf '%s\n' "$6" >"$T/title"
    if take lost; then jq -cn --arg t "$6" '[{number: 9, title: $t}]' >"$T/issues"; err; fi ;;
  *) echo "unexpected gh $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$t/bin/gh"

stub() { T=$t PATH="$t/bin:$PATH" RETRY_SCALE=0 GH_REPO=o/r "$@" >"$t/out" 2>&1; }
watch() { stub env MAX_AGE_HOURS="${1:-30}" "$here/e2e-watchdog.sh"; }
red() { stub "$here/ci-red.sh" "$@"; }
reset() {
  rm -f "$t"/runs "$t"/jobs-* "$t/body" "$t/title"; : >"$t/log"; echo '[]' >"$t/issues"
  local f; for f in fail runfail jobfail lost; do echo 0 >"$t/$f"; done
}
fail() { echo "FAIL: $case_: $1"; cat "$t/out" "$t/log"; exit 1; }
calls() { grep -c -- "^$1" "$t/log" || true; }
wrote() { [[ $(($(calls 'issue create') + $(calls 'issue comment'))) -gt 0 ]]; }
lists() { calls 'api repos/o/r/issues'; }
jobreads() { calls 'api repos/o/r/actions'; }
said() { grep -qF -- "$1" "$t/body" || fail "report lacks '$1'"; }
unsaid() { if grep -qF -- "$1" "$t/body"; then fail "report must not say '$1'"; fi; }
# run <id> <hours ago> <status>
run() { jq -cn --argjson id "$1" --arg at "$(date -u -d "-$2 hours" +%Y-%m-%dT%H:%M:%SZ)" --arg s "$3" \
  '{databaseId: $id, status: $s, createdAt: $at, url: "https://x/runs/\($id)"}'; }
runs() { printf '%s\n' "$@" | jq -s . >"$t/runs"; }
# jobs <id> "name=conclusion[=runner_id]"...
jobs() {
  local id=$1; shift
  printf '%s\n' "$@" | jq -R 'split("=") | {name: .[0], conclusion: .[1], runner_id: ((.[2] // "7") | tonumber)}' |
    jq -s '{total_count: length, jobs: .}' >"$t/jobs-$id"
}
good=("plan=success" "verify (base #1)=success" "Alert on red=skipped")
# expect_report <case> : the watchdog exits 0 and creates the issue with the fixed title
expect_report() {
  watch || fail "exit status"
  [[ $(calls 'issue create') -eq 1 ]] || fail "expected one create"
  [[ $(cat "$t/title") == "e2e nightly: did not run" ]] || fail "title"
}

case_=healthy; reset; runs "$(run 1 10 completed)"; jobs 1 "${good[@]}"
watch || fail "exit status"; wrote && fail "no write expected"; grep -q healthy "$t/out" || fail "healthy line"

case_="no run"; reset; runs
expect_report; said "No scheduled"

case_="old run"; reset; runs "$(run 1 31 completed)"; jobs 1 "${good[@]}"
expect_report; said "in the last 30 h"; said https://x/runs/1; unsaid "job succeeded"

case_="max_age_hours=0"; reset; runs "$(run 1 0 completed)"; jobs 1 "${good[@]}"
watch 0 || fail "exit status"; said "in the last 0 h"

case_="bad max age"; reset; runs
watch 'a[$(id)]' && fail "must be rejected"; wrote && fail "no write expected"

case_="in progress, older completed healthy"; reset
runs "$(run 2 1 in_progress)" "$(run 1 25 completed)"; jobs 1 "${good[@]}"
watch || fail "exit status"; wrote && fail "no write expected"

case_="in progress, older completed red"; reset
runs "$(run 2 1 in_progress)" "$(run 1 25 completed)"; jobs 1 "plan=failure" "verify=skipped=0"
expect_report; said https://x/runs/1; unsaid "No scheduled"

case_="newest completed run wins"; reset
runs "$(run 1 34 completed)" "$(run 2 10 completed)"; jobs 1 "${good[@]}"; jobs 2 "verify=skipped=0"
expect_report; said https://x/runs/2; unsaid https://x/runs/1

case_="no runner"; reset; runs "$(run 1 10 completed)"
jobs 1 "plan=failure=0" "verify=skipped=0" "Alert on red=failure=0"
expect_report; said "3 jobs, 0 got a runner"; said 'Failed jobs: plan, Alert on red'; said 'Job `Alert on red` failed'
[[ $(calls 'issue create') -eq 1 ]] || fail "one call for all reports"

case_="startup failure"; reset; runs "$(run 1 10 completed)"; echo '{"total_count":0,"jobs":[]}' >"$t/jobs-1"
expect_report; said "0 jobs, 0 got a runner"; said "Failed jobs: none"

for broken in plan build-image build-harness; do
  case_="$broken failed"; reset; runs "$(run 1 10 completed)"
  jobs 1 "$broken=failure" "verify=skipped=0" "Alert on red=success"
  expect_report; said "Failed jobs: $broken"; said "2 got a runner"
done

case_="all groups failed"; reset; runs "$(run 1 10 completed)"
jobs 1 "plan=success" "build-image=success" "verify (base #1)=failure" "verify (multi #1)=failure" "Alert on red=success"
expect_report; said 'Failed jobs: verify (base #1), verify (multi #1)'; unsaid 'Job `Alert on red`'

case_="one group passed"; reset; runs "$(run 1 10 completed)"
jobs 1 "verify (base #1)=success" "verify (multi #1)=failure" "Alert on red=success"
watch || fail "exit status"; wrote && fail "no write expected"

case_="alert job failed"; reset; runs "$(run 1 10 completed)"
jobs 1 "verify (base #1)=success" "verify (multi #1)=failure" "Alert on red=failure"
expect_report; said 'Job `Alert on red` failed'; unsaid "job succeeded"

case_="run list fails 3 times"; reset; runs "$(run 1 10 completed)"; jobs 1 "${good[@]}"; echo 3 >"$t/runfail"
watch && fail "must exit non-zero"; wrote && fail "no write expected"
[[ $(calls 'run list') -eq 3 ]] || fail "3 tries"; grep -q 'HTTP 502' "$t/out" || fail "gh error printed"

case_="run list fails twice then success"; reset; runs "$(run 1 10 completed)"; jobs 1 "${good[@]}"; echo 2 >"$t/runfail"
watch || fail "exit status"; wrote && fail "no write expected"; [[ $(calls 'run list') -eq 3 ]] || fail "3 tries"

case_="jobs read fails 3 times"; reset; runs "$(run 1 10 completed)"; jobs 1 "${good[@]}"; echo 3 >"$t/jobfail"
watch && fail "must exit non-zero"; wrote && fail "no write expected"; [[ $(jobreads) -eq 3 ]] || fail "3 tries"
grep -q healthy "$t/out" && fail "never healthy"

case_="jobs read fails once then success"; reset; runs "$(run 1 10 completed)"; jobs 1 "verify=skipped=0"; echo 1 >"$t/jobfail"
expect_report; said "1 jobs, 0 got a runner"; [[ $(jobreads) -eq 2 ]] || fail "2 tries"

case_="report not written"; reset; runs; echo 3 >"$t/fail"
watch && fail "must exit non-zero"

case_="existing title"; reset
echo '[{"number":5,"title":"other"},{"number":42,"title":"verify-e2e red on master"}]' >"$t/issues"
red "verify-e2e red on master" body || fail "exit status"
grep -qx 'issue comment 42' "$t/log" || fail "comment on 42"; [[ $(calls 'issue create') -eq 0 ]] || fail "no create"

case_="new title"; reset; echo '[{"number":42,"title":"verify-e2e red on master"}]' >"$t/issues"
red "verify-e2e red on my-branch" body || fail "exit status"
[[ $(calls 'issue create') -eq 1 && $(calls 'issue comment') -eq 0 ]] || fail "create only"

# The REST issues endpoint also returns pull requests: one with the same title must not match.
pr='{"number":50,"title":"title","pull_request":{"url":"u"}}'
case_="pull request only"; reset; echo "[$pr]" >"$t/issues"
red title body || fail "exit status"
[[ $(calls 'issue create') -eq 1 && $(calls 'issue comment') -eq 0 ]] || fail "create, no comment on the PR"

case_="pull request before the issue"; reset; echo "[$pr,{\"number\":42,\"title\":\"title\"}]" >"$t/issues"
red title body || fail "exit status"
grep -qx 'issue comment 42' "$t/log" || fail "comment on 42"; [[ $(calls 'issue create') -eq 0 ]] || fail "no create"

case_="one failure then success"; reset; echo 1 >"$t/fail"
red title body || fail "exit status"
[[ $(lists) -eq 2 && $(calls 'issue create') -eq 1 ]] || fail "2 tries, 1 create"

case_="create succeeded but errored"; reset; echo 1 >"$t/lost"
red title body || fail "exit status"
[[ $(calls 'issue create') -eq 1 ]] || fail "no second issue"; grep -qx 'issue comment 9' "$t/log" || fail "comment on 9"

case_="three failures"; reset; echo 3 >"$t/fail"
red title body && fail "must exit 1"
[[ $(lists) -eq 3 ]] || fail "3 tries"; wrote && fail "no write expected"
grep -q 'Something went wrong' "$t/out" || fail "gh error printed"
echo ok
