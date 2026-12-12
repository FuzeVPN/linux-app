#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Exercise the packaging script in its own tree. The toolchain below only
# creates placeholder files. No Flutter SDK, Go compiler, nfpm or root needed.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{tools,daemon,packaging/{repo,desktop,scripts,tests}}
cp tools/build-packages.sh "$work/tools/"
cp packaging/nfpm-*.yaml "$work/packaging/"
cp packaging/repo/*.in "$work/packaging/repo/"
cp packaging/desktop/*.xml "$work/packaging/desktop/"
cp packaging/scripts/core-preinstall.sh "$work/packaging/scripts/"
cd "$work"
# Do not recursively run the test suite or inspect a placeholder ELF file.
: > packaging/tests/run.sh
: > packaging/check-bundle.sh
echo fixture > packaging/repo/fuzevpn-archive-keyring.asc
unset REPO_PUBLIC_KEY REPO_URL MAINTAINER

uname() { echo "$MACHINE"; }
go() { :; }
gpg() { :; }
flutter() {
    if [[ "$1" == build ]]; then
        local arch=x64
        if [[ "$MACHINE" == aarch64 ]]; then arch=arm64; fi
        local bundle="build/linux/$arch/release/bundle"
        mkdir -p "$bundle"
        touch "$bundle/fuzevpn-gui" "$bundle/fuzevpn_tray.png"
        chmod +x "$bundle/fuzevpn-gui"
    fi
}
nfpm() {
    local config=$3 packager=$5 target=$7 arch package file
    [[ "$1 $2 $4 $6" == 'package --config --packager --target' ]]
    arch=$(sed -n 's/^arch: //p' "$config")
    package=$(sed -n 's/^name: //p' "$config")
    case "$packager" in
        deb) file="${package}_${VERSION}-${RELEASE}_${arch}.deb" ;;
        rpm) file="${package}-${VERSION}-${RELEASE}.${MACHINE}.rpm" ;;
        *) return 1 ;;
    esac
    echo "$file $RELEASE_DATE" > "$target/$file"
}
export -f uname go gpg flutter nfpm
export VERSION=1.0.1 RELEASE=1 MACHINE=x86_64 RELEASE_DATE

# A65. Distinguish invalid calendar dates from a malformed date string.
for RELEASE_DATE in 2026-13-41 2026-02-29 2100-02-29 2026-04-31 2026-1-1 0000-01-01; do
    if bash tools/build-packages.sh >log 2>&1 || ! grep -Fq "invalid RELEASE_DATE '$RELEASE_DATE'" log; then
        echo "build-packages.sh did not reject '$RELEASE_DATE' as a date" >&2
        exit 1
    fi
done

# A64. Check the exact paths and the hashes in the latest manifest, even
# when dist/ already holds a longer version, other release or graphical UI.
build_and_check() {
    local arch=$1
    shift
    local packages=(fuzevpn-core)
    if [[ $# == 0 ]]; then packages+=(fuzevpn); fi
    bash tools/build-packages.sh "$@" >log
    local manifest="SHA256SUMS-$arch"
    (
        cd dist
        for package in "${packages[@]}"; do
            echo "./${package}_${VERSION}-${RELEASE}_${arch}.deb"
            echo "./${package}-${VERSION}-${RELEASE}.${MACHINE}.rpm"
        done | sort > ../expected
        awk '{print $2}' "$manifest" | sort > ../actual
        diff -u ../expected ../actual
        sha256sum --quiet -c "$manifest"
    )
    if [[ $# == 0 ]]; then
        local xml=build/pkg/com.fuzevpn.FuzeVPN.metainfo.xml
        grep -Fq "<release version=\"$VERSION\" date=\"$RELEASE_DATE\"/>" "$xml"
    fi
}
RELEASE_DATE=2024-02-29
build_and_check amd64
MACHINE=aarch64 VERSION=1.0.10 RELEASE_DATE=2026-01-01 build_and_check arm64
RELEASE=2 build_and_check amd64
RELEASE_DATE=2026-01-02 build_and_check amd64 --core-only
# Pre-existing outputs of other builds still belong to their callers.
test -f dist/fuzevpn_1.0.1-1_amd64.deb
test -f dist/fuzevpn_1.0.1-2_amd64.deb
test -f dist/fuzevpn-core_1.0.10-1_arm64.deb
echo "Packaging date and manifest tests passed"
