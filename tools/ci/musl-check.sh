#!/bin/sh
# `make musl` after the build (#2009, #2010), as root inside tools/ci/Dockerfile.musl:
# every daemon links libnos_dylib.so and starts, and nos-nscd answers musl's getent.
# Usage: musl-check.sh <profile dir>
set -eu

bin=$1
aws=$(find "$bin/build" -name 'libaws_lc_*_crypto.so' | head -n 1)
[ -n "$aws" ] || { echo "no shared libcrypto under $bin/build" >&2; exit 1; }
LD_LIBRARY_PATH="$bin:$(dirname "$aws"):$(rustc --print target-libdir)"
export LD_LIBRARY_PATH

n=0
for f in "$bin"/nos*; do
    { [ -f "$f" ] && [ -x "$f" ]; } || continue
    name=${f##*/}
    case $name in nos-sandbox-exec | nos-nscd | *-stub) continue ;; esac
    readelf -d "$f" | grep -q 'NEEDED.*\[libnos_dylib\.so\]' ||
        { echo "$name does not link libnos_dylib.so" >&2; exit 1; }
    "$f" --help >/dev/null || { echo "$name --help failed" >&2; exit 1; }
    n=$((n + 1))
done
want=$(tr ',' '\n' <tools/ci/shared-features.txt | grep -c .)
[ "$n" -eq "$want" ] ||
    { echo "$n daemons checked, $want crates have the shared feature" >&2; exit 1; }
echo "$n daemons link libnos_dylib.so and run --help"

# The NOS users through musl's nscd protocol.
mkdir -p /run/nscd /run/nos-users
echo 'alice:20000:20000:/nonexistent:/usr/bin/nos' >/run/nos-users/passwd
"$bin/nos-nscd" &
nscd=$!
trap 'kill $nscd' EXIT
i=0
while [ ! -S /run/nscd/socket ]; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || { echo "nos-nscd never listened" >&2; exit 1; }
    sleep 0.1
done
want='alice:x:20000:20000::/nonexistent:/usr/bin/nos'
for key in alice 20000; do
    got=$(getent passwd "$key")
    [ "$got" = "$want" ] || { echo "getent passwd $key: '$got'" >&2; exit 1; }
    echo "getent passwd $key: $got"
done
if getent passwd carol; then
    echo "getent resolved an unknown name" >&2
    exit 1
fi
echo "getent passwd carol: not found"
