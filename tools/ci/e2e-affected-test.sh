#!/usr/bin/env bash
# Tests for e2e-affected.sh against the real tools/ci/e2e-paths.txt.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }
a() { printf '%s\n' "$@" | "$here/e2e-affected.sh" -; }

[ "$(a docs/protocols/bgp.md CHANGELOG.md)" = '[]' ] || fail "docs only runs nothing: $(a docs/protocols/bgp.md)"
[ "$(a README.md .claude/commands/issue.md)" = '[]' ] || fail "md and .claude run nothing"
[ "$(a some/new/file.rs)" = '["base"]' ] || fail "an unmapped path runs base"
[ "$(a ospf/src/lib.rs)" = '["interop","ospf-area","ospf-core","ospf-resilience","ospf-v3-core","ospf-v3-dr"]' ] || fail "ospf: $(a ospf/src/lib.rs)"
[ "$(a bfd/src/lib.rs)" = '["drivers","interop","isis-ext","multi-vpn","ospf-v3-dr"]' ] || fail "bfd: $(a bfd/src/lib.rs)"
[ "$(a lldp/src/a.rs stp/src/b.rs)" = '["drivers","interop"]' ] || fail "lldp+stp"
[ "$(a tools/ci/coverage-compare.sh)" = '[]' ] || fail "non-e2e CI script runs nothing"
a tools/ci/e2e-lab.sh | grep -q '"pki-suite"' || fail "e2e CI script runs the smoke set"
a .github/workflows/verify-e2e.yml | grep -q '"base"' || fail "the workflow runs the smoke set"
[ "$(a .github/workflows/ci.yml)" = '[]' ] || fail "another workflow runs nothing"
a tools/e2e/src/phases/lacp_vlan.py | grep -q '"drivers"' || fail "lacp py runs drivers"
if "$here/e2e-affected.sh" 2>/dev/null; then fail "no argument must fail"; fi
echo "e2e-affected-test: OK"
