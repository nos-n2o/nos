#!/usr/bin/env bash
# Tests e2e-alert.sh (with the real ci-red.sh) against a stubbed `gh`, the `.phases` output of
# e2e-result-line.sh and the issue filter of ci.yml (#1758).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir "$t/bin"
# Stub state in $T: issues (REST list of ci-red issues and PRs, newest first; `state` filtered),
# comments-<n>, jobs, runs (`run list`; absent -> error), dl/<id>/ (artifacts of run <id>; absent
# -> error, with a `partial` file: copied, then error). listfail / jobfail = n -> the next n such
# reads fail. badtitle = a title whose writes all fail. Calls go to $T/log, written bodies to
# $T/body-<issue>.
cat >"$t/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "$1 $2 ${3:-}" >>"$T/log"
err() { echo "gh: Something went wrong (HTTP 502)" >&2; exit 1; }
take() { local n; n=$(cat "$T/$1"); [[ $n -gt 0 ]] && echo $((n - 1)) >"$T/$1"; }
bad() { [[ $1 == "$(cat "$T/badtitle")" ]]; }
comment() { jq --arg b "$2" '. + [{body: $b}]' "$T/comments-$1" 2>/dev/null || jq -n --arg b "$2" '[{body: $b}]'; }
case "$1 $2" in
  "api repos/o/r/issues?labels=ci-red&state=open&per_page=100")
    take listfail && err; jq 'map(select(.state != "closed"))' "$T/issues" ;;
  "api repos/o/r/actions/runs/100/jobs?per_page=100") take jobfail && err; cat "$T/jobs" ;;
  "api repos/o/r/issues/"*)
    n=${2#repos/o/r/issues/}; cat "$T/comments-${n%%/*}" 2>/dev/null || echo '[]' ;;
  "run list") cat "$T/runs" 2>/dev/null || err ;;
  "run download")
    d="$T/dl/$3"; [[ -d $d ]] || err
    mkdir -p "${@: -1}"; cp -r "$d/." "${@: -1}"; [[ ! -e $d/partial ]] || err ;;
  "label create") exit 1 ;;
  "issue comment")
    title=$(jq -r --argjson n "$3" '.[] | select(.number == $n) | .title' "$T/issues")
    bad "$title" && err
    new=$(comment "$3" "$5"); echo "$new" >"$T/comments-$3"; printf '%s\n' "$5" >"$T/body-$3" ;;
  "issue create")
    bad "$6" && err
    n=$(jq 'map(.number) | max // 0 | . + 1' "$T/issues")
    new=$(jq --argjson n "$n" --arg t "$6" --arg b "$8" '[{number: $n, title: $t, body: $b}] + .' "$T/issues")
    echo "$new" >"$T/issues"; printf '%s\n' "$8" >"$T/body-$n"; echo "create $n $6" >>"$T/log" ;;
  *) echo "unexpected gh $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$t/bin/gh"

reset() {
  rm -rf "$t"/r "$t"/dl "$t"/comments-* "$t"/body-* "$t/runs"; mkdir "$t/r" "$t/dl"; : >"$t/log"
  echo '[]' >"$t/issues"; echo 0 >"$t/listfail"; echo 0 >"$t/jobfail"; : >"$t/badtitle"; jobs_
}
alert() {
  T=$t PATH="$t/bin:$PATH" RETRY_SCALE=0 GH_REPO=o/r GITHUB_SERVER_URL=https://x GITHUB_RUN_ID=100 \
    GITHUB_REF_NAME="${ref:-master}" GITHUB_EVENT_NAME="${event:-schedule}" GITHUB_SHA=wsha TESTED_SHA="${tested-tsha}" \
    "$here/e2e-alert.sh" "$t/r" >"$t/out" 2>&1
}
ok() { alert || fail "exit status"; }
red_exit() { if alert; then fail "must exit 1"; fi; }
fail() { echo "FAIL: $case_: $1"; cat "$t/out" "$t/log"; exit 1; }
calls() { grep -c -- "^$1" "$t/log" || true; }
count() { [[ $(calls "$1") -eq $2 ]] || fail "expected $2 x '$1', got $(calls "$1")"; }
writes() { count 'issue create' "$1"; count 'issue comment' "$2"; }
said() { grep -qF -- "$2" "$t/body-$1" || fail "body of $1 lacks '$2'"; }
unsaid() { said "$1" ''; if grep -qF -- "$2" "$t/body-$1"; then fail "body of $1 must not say '$2'"; fi; }
titled() { grep -qxF "create $1 $2" "$t/log" || fail "no issue $1 titled '$2'"; }
# res <dir> <group>-<cell> "<result line after the cell number>" [<.phases line>...]
res() {
  local d=$1 stem=$2; mkdir -p "$d"; echo "${stem##*-} $3" >"$d/$stem.txt"; shift 3
  [[ $# -eq 0 ]] || printf '%s\n' "$@" >"$d/$stem.phases"
}
pass() { res "$1" "$2" "PASS 10s"; if [[ ${3:-} == phases ]]; then : >"$1/$2.phases"; fi; }
bad_() { res "$t/r" "$1" "FAIL 10s $2 | ${3:-boom}"; }
# jobs_ "<name>=<conclusion>"...
jobs_() {
  printf '%s\n' "$@" | jq -R 'select(. != "") | split("=") | {name: .[0], conclusion: .[1]}' |
    jq -s '{total_count: length, jobs: .}' >"$t/jobs"
}
# issue <number> <title> [<body>] [<state>]
issues() { printf '%s\n' "$@" | jq -s . >"$t/issues"; }
issue() { jq -cn --argjson n "$1" --arg t "$2" --arg b "${3:-}" --arg s "${4:-open}" '{number: $n, title: $t, body: $b, state: $s}'; }
S='e2e nightly: base/auth'
G='<!-- e2e-alert:green -->'
R='<!-- e2e-alert:red -->'

case_="new signature"; reset; bad_ base-1 auth "2 phase(s) failed, first auth: no session"
jobs_ "verify (base #1)=failure"; ok; writes 1 0; titled 1 "$S"
for s in '`base/auth` failed.' "- date: $(date -u +%F)" '- event: schedule' '- ref: `master`' '- tested sha: tsha' \
  '- run: https://x/o/r/actions/runs/100' '- cells: #1' 'no session' "$R"; do said 1 "$s"; done
unsaid 1 'phase(s) failed'; unsaid 1 'Other failed phases'

case_="no tested sha"; reset; bad_ base-1 auth; tested= ok; said 1 '- tested sha: wsha'

case_="open signature"; reset; issues "$(issue 7 "$S")"; bad_ base-1 auth; ok; writes 0 1; said 7 boom; said 7 "$R"

case_="closed signature"; reset; issues "$(issue 7 "$S" '' closed)"; bad_ base-1 auth; ok; writes 1 0; titled 8 "$S"

case_="pull request with the title"; reset; echo "[{\"number\":7,\"title\":\"$S\",\"pull_request\":{}}]" >"$t/issues"
bad_ base-1 auth; ok; writes 1 0

case_="two cells, one signature"; reset; bad_ base-2 auth; bad_ base-10 auth; bad_ base-1 auth
jobs_ "verify (base #1)=failure" "verify (base #2)=failure" "verify (base #10)=failure"
ok; writes 1 0; said 1 '- cells: #1 #2 #10'

case_="two signatures"; reset; bad_ base-1 auth; bad_ ospf-suite-1 ospf; ok; writes 2 0
titled 2 'e2e nightly: ospf-suite/ospf'

for broken in "plan=failure" "build-image=failure" "build-harness=timed_out" "verify (rpl #1)=failure"; do
  case_="fallback: $broken"; reset; jobs_ "$broken" "verify=skipped" "Alert on red=null"; ok; writes 1 0
  titled 1 'verify-e2e red on master'; said 1 "**${broken%=*}** — https://x/o/r/actions/runs/100"; said 1 tsha
done

case_="empty phase and uncovered jobs, one report"; reset; bad_ base-1 auth; bad_ rpl-1 ""
jobs_ "verify (base #1)=failure" "verify (rpl #1)=failure" "verify (multi #1)=timed_out" "verify (drivers #1)=success"
ref=my-branch ok; writes 2 0; titled 2 'verify-e2e red on my-branch'
said 2 '**verify (rpl #1), verify (multi #1)**'; unsaid 2 base; unsaid 2 drivers

case_="cancelled verify cell, scheduled"; reset
jobs_ "verify (multi #1)=cancelled" "build-image=cancelled" "Results summary=cancelled"
ok; writes 1 0; titled 1 'verify-e2e red on master'; said 1 '**verify (multi #1)** —'
case_="cancelled verify cell with a signature"; reset; bad_ base-1 auth; jobs_ "verify (base #1)=cancelled"
ok; writes 1 0; titled 1 "$S"
case_="cancelled verify cell, dispatch"; reset; jobs_ "verify (multi #1)=cancelled"
event=workflow_dispatch ok; writes 0 0
case_="cancelled verify cell beside a failure, dispatch"; reset; jobs_ "plan=failure" "verify (multi #1)=cancelled"
event=workflow_dispatch ok; writes 1 0; said 1 '**plan** —'

case_="phase with spaces goes to the fallback"; reset; bad_ base-1 "not a phase"; jobs_ "verify (base #1)=failure"
ok; writes 1 0; titled 1 'verify-e2e red on master'

case_="other failed phases"; reset; issues "$(issue 7 'e2e nightly: base/gtsm')"
res "$t/r" base-1 "FAIL 10s auth | 3 phase(s) failed, first auth: boom" "auth | boom" "gtsm | late" "mrai | later"
jobs_ "verify (base #1)=failure"; ok; writes 1 1; titled 8 "$S"
said 7 late; said 7 '- cells: #1'; said 7 "$R"; said 8 'Other failed phases with no open issue: `base/mrai`'
unsaid 8 'base/gtsm'

case_="a pull request is not an open signature"; reset
echo '[{"number":7,"title":"e2e nightly: base/gtsm","pull_request":{}}]' >"$t/issues"
res "$t/r" base-1 "FAIL 10s auth | boom" "auth | boom" "gtsm | late"; ok; writes 1 0; said 8 '`base/gtsm`'

case_="other phase in two cells"; reset; issues "$(issue 7 'e2e nightly: base/gtsm')"
for n in 1 2; do res "$t/r" "base-$n" "FAIL 10s auth | boom" "auth | boom" "gtsm | late" "mrai | later"; done
ok; writes 1 1; said 7 '- cells: #1 #2'; said 8 '`base/mrai`'; unsaid 8 '`base/mrai`, `base/mrai`'

case_="log text stays in the code block"; reset; bad_ base-1 auth 'x ``` @someone `y` $(id) &'
ok; said 1 "x ''' @someone 'y' \$(id) &"
[[ $(grep -c '```' "$t/body-1") -eq 2 ]] || fail "two fences"
awk '/^```/{f=!f; next} !f && /@someone/{bad=1} END{exit bad}' "$t/body-1" || fail "mention outside the block"

case_="one failed write"; reset; issues "$(issue 7 'e2e nightly: base/gtsm')"; echo "$S" >"$t/badtitle"
res "$t/r" base-1 "FAIL 10s auth | boom" "auth | boom" "gtsm | late"; bad_ rpl-1 policy; jobs_ "plan=failure"
red_exit; count 'issue create' 5; count 'issue comment' 1; titled 8 'e2e nightly: rpl/policy'; titled 9 'verify-e2e red on master'

# lists <case> <file>: one failure then success; three failures: the other writes, exit 1.
setup() {
  reset; issues "$(issue 7 'e2e nightly: base/gtsm')" "$(issue 6 'e2e nightly: rpl/policy')"; pass "$t/r" rpl-1
  res "$t/r" base-1 "FAIL 10s auth | boom" "auth | boom" "gtsm | late"; jobs_ "plan=failure"
  echo '[]' >"$t/runs"
}
for f in listfail jobfail; do
  case_="$f once"; setup; echo 1 >"$t/$f"; ok; writes 2 1
done
case_="issue list fails 3 times"; setup; echo 3 >"$t/listfail"
# ci-red.sh reads the same list: its writes work once the 3 failures are used up.
red_exit; writes 2 0; titled 8 "$S"; titled 9 'verify-e2e red on master'; count 'run list' 0
said 8 'Other failed phases (issue list not read): `base/gtsm`'
case_="job list fails 3 times"; setup; echo 3 >"$t/jobfail"
red_exit; writes 1 1; titled 8 "$S"; count 'run list' 1; count 'api repos/o/r/actions' 3

# Green check: this run is 100, the earlier scheduled runs are 90 and 80 (110 is newer, 70 older).
green() {
  reset; issues "$(issue 7 "$S" "$R")"
  echo '[{"databaseId":110},{"databaseId":80},{"databaseId":100},{"databaseId":70},{"databaseId":90}]' >"$t/runs"
  pass "$t/r" base-1
  # `gh run download` puts each artifact in its own directory.
  pass "$t/dl/90/e2e-result-base-1" base-1
  res "$t/dl/80/e2e-result-base-1" base-1 "FAIL 10s gtsm | x" "gtsm | x"
}
case_="green streak, posted once"; green; ok; writes 0 1; said 7 'green for 3 nights: `base/auth`'; said 7 "$G"
said 7 'https://x/o/r/actions/runs/100 https://x/o/r/actions/runs/90 https://x/o/r/actions/runs/80'
count 'run download' 2
ok; writes 0 1 # the second night: the last marker is green

case_="red after green starts a new streak"; green
jq -n --arg g "$G" --arg r "$R" '[{body: $g}, {body: "a human comment"}, {body: $r}]' >"$t/comments-7"; ok; writes 0 1
case_="green comment already there"; green; jq -n --arg g "$G" '[{body: $g}]' >"$t/comments-7"; ok; writes 0 0

case_="all passed with an empty .phases"; green; pass "$t/r" base-1 phases; ok; writes 0 1
case_="phase failed today"; green; bad_ base-1 auth; jobs_ "verify (base #1)=failure"; ok
count 'run download' 0; unsaid 7 "$G"
case_="other cell without proof"; green; bad_ base-2 gtsm; ok; writes 1 0; count 'run download' 0
case_="fail without .phases"; green; rm "$t/dl/80/e2e-result-base-1/base-1.phases"; ok; writes 0 0
case_="listed in an earlier run"; green; echo "auth | y" >>"$t/dl/80/e2e-result-base-1/base-1.phases"; ok; writes 0 0
case_="run with no result for the group"; green; rm -r "$t/dl/90"; pass "$t/dl/90/e2e-result-rpl-1" rpl-1; ok; writes 0 0
case_="failed download"; green; rm -r "$t/dl/90"; ok; writes 0 0
case_="partial download"; green; touch "$t/dl/90/partial"; ok; writes 0 0
case_="only two scheduled runs"; green; echo '[{"databaseId":100},{"databaseId":90}]' >"$t/runs"; ok; writes 0 0
case_="run list fails"; green; rm "$t/runs"; red_exit; writes 0 0
case_="dispatch has no green check"; green; event=workflow_dispatch ok; writes 0 0; count 'run list' 0
case_="did not run is ignored"; green
issues "$(issue 7 'e2e nightly: did not run')" "$(issue 6 'verify-e2e red on master')"; ok; writes 0 0; count 'run list' 0
case_="nothing red, nothing open"; reset; pass "$t/r" base-1; jobs_ "verify (base #1)=success"; ok; writes 0 0
case_="no results directory"; reset; rmdir "$t/r"; jobs_ "plan=failure"; ok; writes 1 0; mkdir "$t/r"

# e2e-result-line.sh: the .phases file, from the log format of tools/e2e/src/main.rs.
line() { "$here/e2e-result-line.sh" 1 "$1" 5 "$t/log.e2e" "$t/p" >"$t/out"; }
case_="phases from a keep-going log"; reset; rm -f "$t/p"
cat >"$t/log.e2e" <<'LOG'
[nos-e2e] === mrai ===
[nos-e2e] phase auth FAILED: boom
[nos-e2e] base summary: 3 run, 2 failed
[nos-e2e]   OK      up
[nos-e2e]   FAILED  auth: router-a: boom: x | y
[nos-e2e]   FAILED  mrai: late   (after an earlier failure: may be a cascade)
[nos-e2e] base: FAILED: 2 phase(s) failed, first auth: router-a: boom: x | y
LOG
line 1
printf '%s\n' 'auth | router-a: boom: x | y' 'mrai | late   (after an earlier failure: may be a cascade)' |
  diff - "$t/p" >>"$t/out" || fail "phases file"
grep -qx '1 FAIL 5s auth | 2 phase(s) failed, first auth: router-a: boom: x | y' "$t/out" || fail "result line"
case_="phases, all passed"; rm "$t/p"; printf '%s\n' '[nos-e2e] base summary: 1 run, 0 failed' '[nos-e2e]   OK      up' >"$t/log.e2e"
line 0; [[ -f $t/p && ! -s $t/p ]] || fail "empty file"
case_="no summary, no file"; rm "$t/p"; echo '[nos-e2e] === up ===' >"$t/log.e2e"; line 1; [[ ! -e $t/p ]] || fail "no file"

# ci.yml: the very jq expression its `alert` job gives to `gh issue list`.
case_="ci.yml issue filter"
filter=$(sed -n "s/.*--json number,title --jq '\(.*\)')\$/\1/p" "$here/../../.github/workflows/ci.yml")
[[ -n $filter ]] || fail "filter not found in ci.yml"
e2e='{"number":9,"title":"e2e nightly: base/auth"},{"number":8,"title":"verify-e2e red on master"},{"number":7,"title":"e2e nightly: did not run"}'
got=$(jq -r "$filter" <<<"[$e2e,{\"number\":6,\"title\":\"CI red on master: test\"},{\"number\":5,\"title\":\"older\"}]")
[[ $got == 6 ]] || fail "expected 6, got '$got'"
got=$(jq -r "$filter" <<<"[$e2e]"); [[ -z $got ]] || fail "expected nothing, got '$got'"
echo ok
