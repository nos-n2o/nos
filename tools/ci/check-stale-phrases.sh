#!/usr/bin/env bash
# Fails on a "not yet"-style status sentence in docs unless tools/ci/stale-phrases-allow.txt allows it (#1714).
# A doc states what exists; open work lives in the issue. Allowlist line: `path | substring of the line | #NNN or ok: reason`.
# Usage: check-stale-phrases.sh [repo-root]   (the root is for the self-test)
set -euo pipefail
cd "${1:-$(dirname "$0")/../..}"
allow=tools/ci/stale-phrases-allow.txt
re='not yet|no daemon yet|does not exist yet|will (add|share|take)|nothing (reads|calls|consumes) it|no daemon (reads|consumes)'
fail=0
declare -a apath asub
declare -A used
trim() { local v=$1; v=${v#"${v%%[![:space:]]*}"}; echo "${v%"${v##*[![:space:]]}"}"; }
while IFS= read -r line; do
  [[ -z "$line" || "$line" == \#* ]] && continue
  IFS='|' read -r p s w extra <<<"$line"
  p=$(trim "$p"); s=$(trim "$s"); w=$(trim "${w:-}")
  if [[ -z "$p" || -z "$s" || -n "${extra:-}" || ! "$w" =~ ^(#[0-9]+|ok:\ .+)$ ]]; then
    echo "$allow: malformed (want 'path | substring | #NNN or ok: reason'): $line"
    fail=1
    continue
  fi
  apath+=("$p")
  asub+=("$s")
done <"$allow"
while IFS=: read -r f n text; do
  ok=0
  for i in "${!apath[@]}"; do
    if [[ "${apath[$i]}" == "$f" && "$text" == *"${asub[$i]}"* ]]; then
      used[$i]=1
      ok=1
    fi
  done
  if ((!ok)); then
    echo "$f:$n: stale status phrase: ${text:0:160}"
    fail=1
  fi
done < <(git ls-files 'docs/*.md' '*CLAUDE.md' 'README.md' '*/README.md' config/src/docs.rs | sort -u | xargs grep -H -n -i -E "$re" || true)
for i in "${!apath[@]}"; do
  [[ -n "${used[$i]:-}" ]] || {
    echo "$allow: unused entry (matches no line): ${apath[$i]} | ${asub[$i]}"
    fail=1
  }
done
if ((fail)); then
  echo "reword the sentence (state what exists; link the issue for open work) or add an allowlist entry"
  exit 1
fi
echo "stale-phrases: ok"
