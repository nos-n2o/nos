#!/usr/bin/env bash
# Tests for e2e-soak-area.sh with a fake e2e-soak.sh and a fixed group list.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
export XDG_CACHE_HOME=$d/cache NOS_E2E_GROUPS=$'base\nospf-core\nospf-area\nmulti-bgp\nospfx'
cat >"$d/soak" <<'EOF'
#!/bin/sh
echo "$GROUP" >>"$FAKE_DIR/ran"
[ "$GROUP" = ospf-area ] && { echo "$GROUP: 1/$N passed"; exit 0; }
echo "$GROUP: $N/$N passed"
EOF
chmod +x "$d/soak"
export NOS_E2E_SOAK=$d/soak FAKE_DIR=$d

out=$(AREA=ospf N=2 "$here/e2e-soak-area.sh") && fail "a shard below N/N fails the area"
[ "$(sort "$d/ran" | tr '\n' ' ')" = "ospf-area ospf-core " ] || fail "area ospf runs ospf-*, not ospfx: $(cat "$d/ran")"
echo "$out" | grep -q '^ospf: 1/2 shards passed 2/2$' || fail "summary line: $out"
echo "$out" | grep -q '^=== ospf-core$' || fail "per-shard table"

: >"$d/ran"
AREA=base N=3 "$here/e2e-soak-area.sh" >/dev/null || fail "a green area passes"
[ "$(cat "$d/ran")" = base ] || fail "an area equal to a group runs it"

if AREA=nope N=1 "$here/e2e-soak-area.sh" 2>/dev/null; then fail "unknown area must fail"; fi
echo "e2e-soak-area-test: OK"
