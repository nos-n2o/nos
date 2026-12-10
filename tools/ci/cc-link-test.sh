#!/usr/bin/env bash
# cc-link.sh appends -fuse-ld=mold only when mold is on PATH (#1989).
set -eu
c=${XDG_CACHE_HOME:-$HOME/.cache}; mkdir -p "$c"
d=$(mktemp -d "$c/cc-link-test.XXXXXX")
trap 'rm -rf "$d"' EXIT
printf '#!/bin/sh\necho "$@"\n' >"$d/cc"
chmod +x "$d/cc"
script=$(cd "$(dirname "$0")" && pwd)/cc-link.sh
# Only the fake cc is on PATH (`command -v` and `exec` are shell builtins).
out=$(PATH="$d" /bin/sh "$script" a b)
[ "$out" = "a b" ] || { echo "no mold: got '$out'"; exit 1; }
cp "$d/cc" "$d/mold"
out=$(PATH="$d" /bin/sh "$script" a b)
[ "$out" = "a b -fuse-ld=mold" ] || { echo "mold: got '$out'"; exit 1; }
echo "cc-link-test: ok"
