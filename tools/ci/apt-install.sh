#!/usr/bin/env bash
# apt-install.sh <pkgs...>: apt-get install for CI (#2028). `update` is retried 3 times and
# tolerated if it still fails (a third-party runner source, e.g. packages.microsoft.com, can answer
# 403 while the packages we need come from the cached lists); `install` is fatal.
# APT_GET (default `sudo apt-get`) and APT_RETRY_SLEEP (default 10 s) exist for the test.
set -euo pipefail
apt=${APT_GET:-sudo apt-get}
for i in 1 2 3; do
  # shellcheck disable=SC2086
  $apt update && break
  echo "apt-get update failed (try $i/3)" >&2
  [ "$i" -lt 3 ] && sleep "${APT_RETRY_SLEEP:-10}"
done || true
# shellcheck disable=SC2086
exec $apt install -y --no-install-recommends "$@"
