#!/usr/bin/env bash
# The nos-e2e groups a change needs (#1761): e2e-affected.sh <base> <head>, or e2e-affected.sh -
# with one changed path per line on stdin. Prints a JSON array of group names (sorted; `[]`
# when every path maps to `-`). Rules: tools/ci/e2e-paths.txt (E2E_PATHS overrides). A path
# no rule matches runs `base`.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
rules=${E2E_PATHS:-$here/e2e-paths.txt}
case ${1:-} in
-) files=$(cat) ;;
'') echo "usage: e2e-affected.sh <base> <head> | -" >&2; exit 2 ;;
*) files=$(git diff --name-only "$1" "$2") ;;
esac

groups=
while IFS= read -r f; do
    [ -n "$f" ] || continue
    matched=
    while read -r pat rest; do
        case $pat in '' | '#'*) continue ;; esac
        case $pat in
        */) case $f in "$pat"*) ;; *) continue ;; esac ;;
        *) # shellcheck disable=SC2254 # the pattern is a glob on purpose
            case $f in $pat) ;; *) continue ;; esac ;;
        esac
        matched=1
        [ "$rest" = - ] || groups="$groups $rest"
    done <"$rules"
    [ -n "$matched" ] || groups="$groups base"
done <<<"$files"

printf '%s\n' $groups | sed '/^$/d' | sort -u | jq -Rnc '[inputs]'
