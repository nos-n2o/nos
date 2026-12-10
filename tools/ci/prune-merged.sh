#!/usr/bin/env bash
# Prune worktrees of merged work, their ~/.cache/nos-target-<issue>* dirs and mbx target dirs, then
# `mbx gc` and the docker cache (#1051, #1992).
# Dry run unless APPLY=1. Only touches <main>/.claude/worktrees/* and $XDG_CACHE_HOME/nos-target-*.
set -euo pipefail
apply=${APPLY:-0}
cache=${XDG_CACHE_HOME:-$HOME/.cache}
mbx_dir=${MBX_DIR:-$HOME/.cache/nos-mbx}   # the Makefile's MBX_DIR: store/ and target/<worktree>/
main=$(cd "$(git rev-parse --git-common-dir)/.." && pwd)
root="$main/.claude/worktrees"
self=$(git rev-parse --show-toplevel)
run() { if [ "$apply" = 1 ]; then echo "+ $*"; "$@"; else echo "would: $*"; fi; }
echo "== df before"; df -h /
master=$(git -C "$main" rev-parse origin/master)
in_master() { git -C "$main" merge-base --is-ancestor "$1" "$master"; }

path= branch= head=
handle() {
  [ -n "$path" ] && [ -n "$branch" ] || return 0
  case "$path" in "$root"/*) ;; *) return 0 ;; esac   # never the main checkout or foreign paths
  [ "$path" != "$self" ] || { echo "keep $path: current worktree"; return 0; }
  local why=
  # a fresh branch sitting at the master tip has no work of its own: not "merged"
  if in_master "$head" && [ "$head" != "$master" ]; then why="in origin/master"; fi
  if [ -z "$why" ] && [ -n "$(gh pr list --head "$branch" --state merged --json number -q '.[].number')" ]; then why="PR merged"; fi
  [ -n "$why" ] || { echo "keep $path: not merged ($branch)"; return 0; }
  [ -z "$(gh pr list --head "$branch" --state open --json number -q '.[].number')" ] || { echo "keep $path: open PR"; return 0; }
  [ -z "$(git -C "$path" status --porcelain)" ] || { echo "keep $path: uncommitted changes"; return 0; }
  if ! in_master "$head" && [ "$(git -C "$main" rev-parse -q --verify "origin/$branch" || true)" != "$head" ]; then
    echo "keep $path: unpushed commits ($branch)"; return 0
  fi
  echo "prune $path ($branch: $why)"
  run git -C "$main" worktree remove -f -f "$path"
  # mbx store files are read-only: make the tree writable before rm
  if [ -d "$mbx_dir/target/${path##*/}" ]; then run chmod -R u+w "$mbx_dir/target/${path##*/}"; run rm -rf "$mbx_dir/target/${path##*/}"; fi
  local n d; n=$(printf '%s\n%s\n' "$branch" "${path##*/}" | grep -oE '[0-9]+' | head -1 || true)
  if [ -n "$n" ]; then
    for d in "$cache"/nos-target-"$n" "$cache"/nos-target-"$n"-*; do [ -d "$d" ] && run rm -rf "$d"; done
  fi
  return 0
}
while IFS= read -r line; do
  case "$line" in
    "worktree "*) handle; path=${line#worktree }; branch=; head= ;;
    "HEAD "*) head=${line#HEAD } ;;
    "branch refs/heads/"*) branch=${line#branch refs/heads/} ;;
  esac
done < <(git -C "$main" worktree list --porcelain; echo)
handle
if command -v mbx >/dev/null 2>&1 && [ -d "$mbx_dir/store" ]; then
  run env MBX_CACHE_DIR="$mbx_dir/store" MBX_GC_MAX_TOTAL_SIZE="${MBX_GC_MAX_TOTAL_SIZE:-80GiB}" mbx gc
fi
run docker image prune -f
run docker buildx prune --keep-storage 100GB -f
echo "== df after"; df -h /
[ "$apply" = 1 ] || echo "(dry run: APPLY=1 to apply)"
