#!/usr/bin/env bash
# Nightly (#2069): fails when a limit line cites a closed issue. A limit line is any `#NNN` in docs/limitations.md,
# a line starting `- Limit:` or containing `Open conformance issues` in docs/protocols/*.md. Needs `gh` and a token.
# Usage: check-limit-issues.sh [repo-root]   (the root is for the self-test; GH=cmd overrides gh)
set -euo pipefail
cd "${1:-$(dirname "$0")/../..}"
gh=${GH:-gh}
fail=0
{
  grep -H -n -o '#[0-9]\+' docs/limitations.md || true
  grep -H -n -E '^- Limit:|Open conformance issues' docs/protocols/*.md 2>/dev/null |
    while IFS=: read -r f n text; do grep -o '#[0-9]\+' <<<"$text" | sed "s|^|$f:$n:|" || true; done
} | sort -u | while IFS=: read -r f n num; do
  state=$("$gh" issue view "${num#\#}" --json state --jq .state)
  [[ "$state" == OPEN ]] || echo "$f:$n: cites $num, which is $state"
done | tee /dev/stderr | { ! grep -q .; }
echo "check-limit-issues: ok"
