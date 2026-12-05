#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Checks that third_party/xray-core is the pinned upstream Xray-core module
# with the patches of third_party/xray-core/FUZEVPN-PATCHES/ applied, and
# nothing else: downloads the module, checks its hash, applies the patches to
# a copy and compares the copy with the tree of the repository.
#
#   tools/check-xray-tree.sh
#
# Requirements: Go (daemon/go.mod version), git, diff, access to the Go
# module proxy and checksum database. See third_party/xray-core/FUZEVPN-PATCHES.md.
set -eu

# Keep in step with daemon/go.mod and third_party/xray-core/FUZEVPN-PATCHES.md.
module=github.com/xtls/xray-core
version=v1.260327.1-0.20261109052709-676eaf66f8f0
sum=h1:p2uoadP+ulClbJ9dn+QioF2SfBqRly6VoKJosHqwcRo=

cd "$(dirname "$0")/.."
root=$(pwd)
tree=third_party/xray-core

# The go of daemon/go.mod, which GOTOOLCHAIN may have to switch to: called
# directly, so that the empty module cache below does not fetch it again.
go="$(cd daemon && go env GOROOT)/bin/go"

work=$(mktemp -d)
cleanup() {
    # Files of a module cache are read-only.
    chmod -R u+w "$work" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/cache" "$work/outside"

# An empty module cache: the module is downloaded and checked against the
# checksum database, never taken from a cache filled before. Outside any
# module, so that the replace of daemon/go.mod does not apply.
# A failed download (proxy unreachable, checksum database mismatch) is told
# in the Error field of the JSON, on the standard output: shown before the
# exit, which set -e would make silent.
if ! info=$(cd "$work/outside" && GOTOOLCHAIN=local GOWORK=off GOFLAGS=-modcacherw \
    GOMODCACHE="$work/cache" GOSUMDB=sum.golang.org GONOSUMDB= GOPRIVATE= GOINSECURE= \
    "$go" mod download -json "$module@$version"); then
    printf '%s\n' "$info" >&2
    echo "$module@$version: download failed" >&2
    exit 1
fi
got=$(printf '%s\n' "$info" | sed -n 's/^[[:space:]]*"Sum": "\([^"]*\)".*$/\1/p')
if [ "$got" != "$sum" ]; then
    printf '%s\n' "$info" >&2
    echo "$module@$version: hash '$got', expected $sum" >&2
    exit 1
fi

cp -R "$work/cache/$module@$version" "$work/tree"
chmod -R u+w "$work/tree"
patched=0
for patch in "$tree"/FUZEVPN-PATCHES/*.patch; do
    [ -f "$patch" ] || continue
    # The ceiling keeps git apply out of any repository above the copy. No
    # configuration and no attributes of this host: Git for Windows sets
    # core.autocrlf in its system configuration, git apply then writes the
    # patched files with CRLF, and diff -r below compares bytes.
    (cd "$work/tree" && GIT_CEILING_DIRECTORIES="$work" GIT_CONFIG_NOSYSTEM=1 \
        GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 \
        git -c core.autocrlf=false -c core.eol=lf -c core.attributesFile=/dev/null \
        apply "$root/$patch")
    patched=$((patched + 1))
done
if [ "$patched" = 0 ]; then
    echo "no patch in $tree/FUZEVPN-PATCHES" >&2
    exit 1
fi

if ! diff -r -x FUZEVPN-PATCHES.md -x FUZEVPN-PATCHES "$work/tree" "$tree" > "$work/diff"; then
    head -n 200 "$work/diff" >&2
    echo "$tree is not $module@$version with its $patched patch(es) applied" >&2
    exit 1
fi

# The upstream .gitignore ignores files of the module itself: a plain git add
# would leave them out of the commit, and this check would fail in CI.
if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    ignored=$(git ls-files --others --ignored --exclude-standard -- "$tree")
    if [ -n "$ignored" ]; then
        echo "warning: untracked files ignored by a .gitignore, add them with git add -f $tree:" >&2
        printf '%s\n' "$ignored" >&2
    fi
fi
echo "$tree: $module@$version with $patched patch(es)"
