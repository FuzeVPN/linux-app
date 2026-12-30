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

# Two modules: one with a licence at its root alone, one with code taken from
# elsewhere under its own licence, two directories below the root.
mkdir -p modules/plain/sub "modules/with nested/vendored/inner"
echo plain-licence > modules/plain/LICENSE
echo root-licence > "modules/with nested/LICENSE"
echo nested-licence > "modules/with nested/vendored/LICENSE.txt"
echo 'toolchain go1.27.5' > daemon/go.mod
export MODULES="$work/modules" GO_VERSION=go1.27.5
# The build and its licence inventory must agree even on a host with cgo.
export CGO_ENABLED=1

uname() { echo "$MACHINE"; }
go() {
    if [[ "$1" == build || "$1" == list ]]; then
        local arch=amd64
        if [[ "$MACHINE" == aarch64 ]]; then arch=arm64; fi
        [[ "$GOOS" == linux && "$GOARCH" == "$arch" && "$CGO_ENABLED" == 0 ]] || {
            echo "unexpected go $1 target: $GOOS/$GOARCH CGO_ENABLED=$CGO_ENABLED" >&2
            return 1
        }
    fi
    case "$1 $2" in
        'env GOVERSION') echo "$GO_VERSION" ;;
        'list -deps')
            printf '%s\t%s\t%s\n' \
                example.org/plain "$MODULES/plain" "$MODULES/plain/sub" \
                example.org/nested "$MODULES/with nested" "$MODULES/with nested" \
                example.org/nested "$MODULES/with nested" "$MODULES/with nested/vendored/inner"
            ;;
    esac
}
gpg() { :; }
flutter() {
    echo "$*" >> flutter.log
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

# A Go that ignores the toolchain line of go.mod would put a standard library
# without the last security fixes in the packages.
RELEASE_DATE=2024-02-29
for GO_VERSION in go1.27.4 go1.26.12 ""; do
    if bash tools/build-packages.sh >log 2>&1 || ! grep -Fq 'is older than the 1.27.5 of daemon/go.mod' log; then
        echo "build-packages.sh did not refuse Go '$GO_VERSION'" >&2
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
    : > flutter.log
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
        # Resolve the locked dependencies exactly once, before the build.
        diff -u - flutter.log <<EOF
pub get --enforce-lockfile
build linux --release --no-pub --dart-define=FUZEVPN_VERSION=$VERSION
EOF
        local xml=build/pkg/com.fuzevpn.FuzeVPN.metainfo.xml
        grep -Fq "<release version=\"$VERSION\" date=\"$RELEASE_DATE\"/>" "$xml"
    else
        test ! -s flutter.log
    fi
}
GO_VERSION=go1.27.5
build_and_check amd64
# Every licence of the code compiled in, also the one of a directory of a
# module, under its path in the module.
(
    cd build/pkg/licenses
    find . -type f | sort > "$work/actual"
)
printf './%s\n' example.org_nested/LICENSE example.org_nested/vendored/LICENSE.txt example.org_plain/LICENSE > expected
diff -u expected actual
grep -qx nested-licence build/pkg/licenses/example.org_nested/vendored/LICENSE.txt
# The APT source names the architecture of the package, and so does the
# preinst that writes it.
grep -qx 'Architectures: amd64' build/pkg/repo/fuzevpn.sources
grep -qx 'Architectures: amd64' build/pkg/core-preinstall.sh
mv modules/plain/LICENSE "$work/moved"
if bash tools/build-packages.sh >log 2>&1 || ! grep -Fxq 'no licence file for example.org/plain' log; then
    echo "build-packages.sh accepted a module without licence" >&2
    exit 1
fi
mv "$work/moved" modules/plain/LICENSE
GO_VERSION=go1.28.0
MACHINE=aarch64 VERSION=1.0.10 RELEASE_DATE=2026-01-01 build_and_check arm64
grep -qx 'Architectures: arm64' build/pkg/repo/fuzevpn.sources
RELEASE=2 build_and_check amd64
RELEASE_DATE=2026-01-02 build_and_check amd64 --core-only
# Pre-existing outputs of other builds still belong to their callers.
test -f dist/fuzevpn_1.0.1-1_amd64.deb
test -f dist/fuzevpn_1.0.1-2_amd64.deb
test -f dist/fuzevpn-core_1.0.10-1_arm64.deb
echo "Packaging date and manifest tests passed"
