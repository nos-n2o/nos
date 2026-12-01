#!/usr/bin/env bash
# Report one verify-e2e run (#1758), run by the `Alert on red` job of verify-e2e.yml:
# - one `ci-red` issue per failure signature, `e2e nightly: <group>/<first failed phase>`;
# - a comment on the open signature issue of every other failed phase (`.phases` files);
# - `verify-e2e red on <ref>` for the failed jobs that no signature covers;
# - on a scheduled run, `green for 3 nights` on an open signature issue. Nothing is closed.
# Usage: tools/ci/e2e-alert.sh <results-dir>   (the `e2e-result-*` artifacts, merged)
# Env: GH_REPO, GH_TOKEN, GITHUB_{SERVER_URL,RUN_ID,REF_NAME,EVENT_NAME,SHA}, TESTED_SHA (may be
# empty). Every write goes through ci-red.sh. The job list and the issue list get 3 tries
# (RETRY_SCALE scales the backoff, tests set 0). A failed read or write never stops the writes
# that do not need it; the script then exits 1.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?usage: e2e-alert.sh <results-dir>}
repo=${GH_REPO:?GH_REPO is not set}
sha=${TESTED_SHA:-$GITHUB_SHA}
url="$GITHUB_SERVER_URL/$repo/actions/runs/$GITHUB_RUN_ID"
name='[A-Za-z0-9_-]+'
rc=0
shopt -s nullglob

write() { "$here/ci-red.sh" "$1" "$2" || rc=1; }

# gh with 3 tries on any error; prints the output of the good try only.
gh_read() {
  local delay out
  for delay in 20 40 last; do
    if out=$(gh "$@"); then
      printf '%s\n' "$out"
      return 0
    fi
    [[ $delay != last ]] || break
    echo "e2e-alert.sh: retry after ${delay}s" >&2
    sleep "$(awk -v d="$delay" -v s="${RETRY_SCALE:-1}" 'BEGIN{print d*s}')"
  done
  echo "e2e-alert.sh: 3 tries failed: gh $*" >&2
  return 1
}

# Signatures, from the result lines `N FAIL <secs>s <phase> | <error>`. Keys: `stem` is
# `<group>-<cell>`, `title` is an issue title.
declare -A sig_of=() is_sig=() cells=() error=() unlisted=()
sigs=()
line_re="^[0-9]+ FAIL [0-9]+s ($name) \| ?(.*)$"
prefix_re='^[0-9]+ phase\(s\) failed, first [^:]*: (.*)$' # keep-going (#1294)
for f in "$dir"/*.txt; do
  stem=${f##*/} stem=${stem%.txt}
  [[ $stem =~ ^($name)-([0-9]+)$ ]] || continue
  group=${BASH_REMATCH[1]} cell=${BASH_REMATCH[2]}
  [[ $(head -n1 "$f") =~ $line_re ]] || continue
  title="e2e nightly: $group/${BASH_REMATCH[1]}"
  msg=${BASH_REMATCH[2]}
  if [[ $msg =~ $prefix_re ]]; then msg=${BASH_REMATCH[1]}; fi
  sig_of[$stem]=$title
  if [[ -z ${is_sig[$title]:-} ]]; then
    sigs+=("$title") is_sig[$title]=1 error[$title]=$msg
  fi
  cells[$title]+="#$cell"$'\n'
done

# Open signature issues: the same REST query as ci-red.sh, so a comment never creates an issue.
# ponytail: first page only, like ci-red.sh; past 100 open `ci-red` items an older issue is missed.
declare -A open=()
open_titles=()
have_list=
if list=$(gh_read api "repos/$repo/issues?labels=ci-red&state=open&per_page=100"); then
  have_list=1
  rows=$(jq -r --arg re "^e2e nightly: $name/$name\$" \
    '.[] | select((has("pull_request") | not) and (.title | test($re))) | "\(.number)\t\(.title)"' <<<"$list")
  while IFS=$'\t' read -r num title; do
    [[ -n $num ]] || continue
    [[ -z ${open[$title]:-} ]] || continue # newest first: ci-red.sh writes to this one
    open[$title]=$num
    open_titles+=("$title")
  done <<<"$rows"
else
  rc=1
fi

# The other failed phases: a comment when the signature has an open issue, else a mention in the
# report of the cell's first failed phase. A cell with no signature goes to the fallback.
others=()
for f in "$dir"/*.phases; do
  stem=${f##*/} stem=${stem%.phases}
  sig=${sig_of[$stem]:-}
  [[ -n $sig ]] || continue
  group=${stem%-*} cell=${stem##*-}
  while IFS= read -r line; do
    [[ $line =~ ^($name)\ \|\ ?(.*)$ ]] || continue
    phase=${BASH_REMATCH[1]} msg=${BASH_REMATCH[2]}
    title="e2e nightly: $group/$phase"
    [[ -z ${is_sig[$title]:-} ]] || continue
    if [[ -n ${open[$title]:-} ]]; then
      if [[ -z ${cells[$title]:-} ]]; then
        others+=("$title") error[$title]=$msg
      fi
      cells[$title]+="#$cell"$'\n'
    elif [[ ${unlisted[$sig]:-} != *"\`$group/$phase\`"* ]]; then
      unlisted[$sig]+="${unlisted[$sig]:+, }\`$group/$phase\`"
    fi
  done <"$f"
done

# body <title>: log text stays in a code block, with no backtick to end it (no mention, no markup).
body() {
  local t=$1 bt='`' q="'" note="with no open issue"
  [[ -n $have_list ]] || note="(issue list not read)"
  cat <<EOF
\`${t#e2e nightly: }\` failed.

- date: $(date -u +%F)
- event: $GITHUB_EVENT_NAME
- ref: \`$GITHUB_REF_NAME\`
- tested sha: $sha
- run: $url
- cells: $(printf '%s' "${cells[$t]}" | sort -u -k1.2n | paste -sd' ' -)

\`\`\`
${error[$t]//$bt/$q}
\`\`\`
${unlisted[$t]:+
Other failed phases $note: ${unlisted[$t]}
}
<!-- e2e-alert:red -->
EOF
}

for t in "${sigs[@]}" "${others[@]}"; do write "$t" "$(body "$t")"; done

# Fallback: failed jobs that no signature covers (`plan`, a build, a cell with no phase). On a
# scheduled run also a cancelled `verify` cell: a hung group, or a run cancelled by hand.
if jobs=$(gh_read api "repos/$repo/actions/runs/$GITHUB_RUN_ID/jobs?per_page=100" --paginate); then
  failed=$(jq -r --arg event "$GITHUB_EVENT_NAME" '.jobs[]
    | select(.conclusion == "failure" or .conclusion == "timed_out"
      or (.conclusion == "cancelled" and $event == "schedule" and (.name | startswith("verify"))))
    | .name' <<<"$jobs")
  job_re='^verify \((.+) #([0-9]+)\)$'
  red=
  while IFS= read -r job; do
    [[ -n $job ]] || continue
    if [[ $job =~ $job_re ]]; then
      stem="${BASH_REMATCH[1]}-${BASH_REMATCH[2]}"
      [[ -z ${sig_of[$stem]:-} ]] || continue
    fi
    red+="${red:+, }$job"
  done <<<"$failed"
  [[ -z $red ]] || write "verify-e2e red on $GITHUB_REF_NAME" \
    "verify-e2e red on \`$GITHUB_REF_NAME\` ($GITHUB_EVENT_NAME, $sha): **$red** — $url"
else
  rc=1
fi

# green <run-dir> <group> <phase>: that run proves the phase passed. No result: false.
green() {
  local f seen=
  while IFS= read -r f; do
    seen=1
    [[ $(head -n1 "$f") =~ ^[0-9]+\ PASS\  ]] && continue
    [[ -f ${f%.txt}.phases ]] && ! grep -q "^$3 | " "${f%.txt}.phases" || return 1
  done < <(find "$1" -type f -name "$2-[0-9]*.txt" 2>/dev/null)
  [[ -n $seen ]]
}

# Green for 3 nights: this run and the 2 scheduled master runs before it. Last, and the only part
# whose reads have no retry: the next scheduled run checks again.
if [[ $GITHUB_EVENT_NAME == schedule ]]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  previous=
  for t in "${open_titles[@]}"; do
    signature=${t#e2e nightly: }
    group=${signature%/*} phase=${signature#*/}
    green "$dir" "$group" "$phase" || continue
    if [[ -z $previous ]]; then
      if ! runs=$(gh run list --workflow verify-e2e.yml --event schedule --branch master --limit 30 --json databaseId); then
        rc=1
        break
      fi
      previous=$(jq -r --argjson now "$GITHUB_RUN_ID" \
        '[.[].databaseId | select(. < $now)] | sort | reverse | .[:2][]' <<<"$runs")
      for id in $previous; do
        # A failed or partial download is "no result": never a false green.
        gh run download "$id" --pattern 'e2e-result-*' --dir "$tmp/$id" || rm -rf "${tmp:?}/$id"
      done
    fi
    streak=0 links=$url
    for id in $previous; do
      green "$tmp/$id" "$group" "$phase" || break
      streak=$((streak + 1)) links+=" $GITHUB_SERVER_URL/$repo/actions/runs/$id"
    done
    [[ $streak -eq 2 ]] || continue
    # One comment per streak: the last marker of the issue says its state.
    if ! comments=$(gh api "repos/$repo/issues/${open[$t]}/comments?per_page=100" --paginate); then
      rc=1
      continue
    fi
    last=$({
      jq -r --argjson n "${open[$t]}" '.[] | select(.number == $n) | .body // empty' <<<"$list"
      jq -r '.[].body // empty' <<<"$comments"
    } | grep -o '<!-- e2e-alert:[a-z]* -->' | tail -n1 || true)
    [[ $last != '<!-- e2e-alert:green -->' ]] || continue
    # ponytail: an issue closed since the list read is re-created by ci-red.sh with this text.
    write "$t" "green for 3 nights: \`$signature\` passed in the scheduled runs $links. Not closed automatically.

<!-- e2e-alert:green -->"
  done
fi
exit "$rc"
