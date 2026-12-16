#!/usr/bin/env bash
# Tests for apt-install.sh: update failure tolerated, install still runs; install failure fatal.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
cat > "$d/apt" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
[ "$1" = update ] && [ -n "${STUB_UPDATE_FAIL:-}" ] && exit 100
[ "$1" = install ] && [ -n "${STUB_INSTALL_FAIL:-}" ] && exit 100
exit 0
STUB
chmod +x "$d/apt"
export APT_GET="$d/apt" APT_RETRY_SLEEP=0 STUB_LOG="$d/log"
fail() { echo "FAIL: $*"; cat "$d/log"; exit 1; }
n() { sed -n "/^$1/p" "$d/log" | wc -l; }

: > "$d/log"
"$here/apt-install.sh" a b || fail "plain run"
[ "$(n update)" = 1 ] || fail "update once"
[ "$(sed -n '/^install/p' "$d/log")" = 'install -y --no-install-recommends a b' ] || fail "install args"

: > "$d/log"
STUB_UPDATE_FAIL=1 "$here/apt-install.sh" a || fail "update failure must be tolerated"
[ "$(n update)" = 3 ] || fail "update 3 tries"
[ "$(n install)" = 1 ] || fail "install must still run"

: > "$d/log"
STUB_INSTALL_FAIL=1 "$here/apt-install.sh" a && fail "install failure must fail"
echo ok
