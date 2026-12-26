#!/usr/bin/env bash
# Tests check-limit-issues.sh on a fixture repo with a fake gh (#2069). Run: tools/ci/check-limit-issues-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/docs/protocols"
printf '| Install | x | #1, #2 |\n' >"$t/docs/limitations.md"
printf -- '- Limit: a thing (#1).\n- Feature #99 is not a limit.\n' >"$t/docs/protocols/a.md"
printf '#!/usr/bin/env bash\n[[ "$3" == 2 ]] && echo CLOSED || echo OPEN\n' >"$t/gh"
chmod +x "$t/gh"
run() { GH="$t/gh" "$here/check-limit-issues.sh" "$t" >"$t/out" 2>&1; }
fail() { echo "FAIL: $1"; cat "$t/out"; exit 1; }
run && fail "a closed number must fail"
grep -q 'limitations.md:1: cites #2, which is CLOSED' "$t/out" || fail "message"
grep -q '#99' "$t/out" && fail "a non-limit line must be ignored"
printf '| Install | x | #1 |\n' >"$t/docs/limitations.md"
run || fail "all open must pass"
printf -- '- Limit: b (#2).\n' >>"$t/docs/protocols/a.md"
run && fail "a closed Limit bullet must fail"
echo "check-limit-issues-test: ok"
