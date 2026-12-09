#!/bin/sh
# Linker wrapper named by .cargo/config.toml (#1989): mold when installed (relink of nos-proto's
# dependents 13 s -> 8 s), else plain `cc`, so rustc's own -fuse-ld=lld still applies. The last
# -fuse-ld wins, so appending ours overrides it. Env RUSTFLAGS cannot replace this key.
if command -v mold >/dev/null 2>&1; then exec cc "$@" -fuse-ld=mold; fi
exec cc "$@"
