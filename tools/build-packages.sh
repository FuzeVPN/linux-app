#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds the FuzeVPN Linux packages for the architecture of this machine:
#   dist/fuzevpn-core_<version>-<release>_<arch>.deb / .rpm
#   dist/fuzevpn_<version>-<release>_<arch>.deb / .rpm
#
# Requirements: Go (go.mod version), Flutter (pubspec.yaml version) with the
# Linux desktop toolchain, nfpm, gpg. See docs/development.md.
#
# Options:
#   --core-only   build only fuzevpn-core (no Flutter, for servers)
#
# Environment:
#   VERSION       defaults to the pubspec.yaml version (x.y.z)
#   RELEASE       package release, default 1
#   REPO_URL      update repository base URL, default https://repo.fuzevpn.com
#   MAINTAINER    "Name <address>", default "FuzeVPN <support@fuzevpn.com>"
#   REPO_PUBLIC_KEY  armored public key of the repository signing key,
#                    default packaging/repo/fuzevpn-archive-keyring.asc
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)

core_only=0
for argument in "$@"; do
    case "$argument" in
        --core-only) core_only=1 ;;
        *) echo "unknown option: $argument" >&2; exit 2 ;;
    esac
done

VERSION=${VERSION:-$(sed -nE 's/^version: ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' pubspec.yaml)}
RELEASE=${RELEASE:-1}
REPO_URL=${REPO_URL:-https://repo.fuzevpn.com}
MAINTAINER=${MAINTAINER:-FuzeVPN <support@fuzevpn.com>}
REPO_PUBLIC_KEY=${REPO_PUBLIC_KEY:-packaging/repo/fuzevpn-archive-keyring.asc}

case "$(uname -m)" in
    x86_64|amd64) PKG_ARCH=amd64; FLUTTER_ARCH=x64 ;;
    aarch64|arm64) PKG_ARCH=arm64; FLUTTER_ARCH=arm64 ;;
    *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
GOARCH=$PKG_ARCH

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "invalid VERSION '$VERSION'" >&2
    exit 1
fi
if [[ ! -s "$REPO_PUBLIC_KEY" ]]; then
    echo "Missing $REPO_PUBLIC_KEY: export the PUBLIC key of the repository" >&2
    echo "signing key there (docs/distribution.md, 'Signing key')." >&2
    exit 1
fi
if grep -q "PRIVATE KEY" "$REPO_PUBLIC_KEY"; then
    echo "$REPO_PUBLIC_KEY contains a private key. Refusing to package it." >&2
    exit 1
fi

echo "==> FuzeVPN $VERSION-$RELEASE for $PKG_ARCH"
rm -rf build/pkg
mkdir -p "build/pkg/$PKG_ARCH" build/pkg/repo dist

echo "==> Service and command line tool"
(
    cd daemon
    export CGO_ENABLED=0 GOOS=linux GOARCH
    ldflags="-s -w -X main.version=$VERSION"
    go build -trimpath -ldflags "$ldflags" -o "$ROOT/build/pkg/$PKG_ARCH/fuzevpnd" ./cmd/fuzevpnd
    go build -trimpath -ldflags "$ldflags" -o "$ROOT/build/pkg/$PKG_ARCH/fuzevpn" ./cmd/fuzevpn
)

echo "==> Licences of the Go modules compiled into the binaries"
mkdir -p build/pkg/licenses
shopt -s nocaseglob nullglob
(
    cd daemon
    GOOS=linux GOARCH=$GOARCH go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/fuzevpnd ./cmd/fuzevpn | sort -u
) | while read -r module directory; do
    target="build/pkg/licenses/${module//\//_}"
    mkdir -p "$target"
    found=0
    for file in "$directory"/LICENSE* "$directory"/LICENCE* "$directory"/COPYING* "$directory"/NOTICE* "$directory"/PATENTS*; do
        [[ -f "$file" ]] && cp "$file" "$target/" && found=1
    done
    if [[ "$found" == 0 ]]; then
        echo "no licence file for $module" >&2
        exit 1
    fi
done
shopt -u nocaseglob nullglob

echo "==> Update repository configuration ($REPO_URL)"
sed "s|@REPO_URL@|$REPO_URL|g" packaging/repo/fuzevpn.sources.in > build/pkg/repo/fuzevpn.sources
sed "s|@REPO_URL@|$REPO_URL|g" packaging/repo/fuzevpn.repo.in > build/pkg/repo/fuzevpn.repo
gpg --batch --yes --dearmor -o build/pkg/repo/fuzevpn-archive-keyring.gpg "$REPO_PUBLIC_KEY"
cp "$REPO_PUBLIC_KEY" build/pkg/repo/RPM-GPG-KEY-fuzevpn

# nfpm does not expand variables in every field (file sources): render the
# definitions with the values of this build.
RPM_LIB_SUFFIX="(64bit)"
render() {
    if [[ "$MAINTAINER" == *[\|\&\\]* ]]; then
        echo "MAINTAINER must not contain |, & or \\" >&2
        exit 1
    fi
    sed -e "s|\${PKG_ARCH}|$PKG_ARCH|g" \
        -e "s|\${VERSION}|$VERSION|g" \
        -e "s|\${RELEASE}|$RELEASE|g" \
        -e "s|\${MAINTAINER}|$MAINTAINER|g" \
        -e "s|\${RPM_LIB_SUFFIX}|$RPM_LIB_SUFFIX|g" \
        -e "s|\${FLUTTER_BUNDLE}|${FLUTTER_BUNDLE:-}|g" \
        "$1" > "$2"
    if grep -q '\${' "$2"; then
        echo "unrendered variable in $2" >&2
        exit 1
    fi
}

render packaging/nfpm-core.yaml build/pkg/nfpm-core.yaml
for packager in deb rpm; do
    nfpm package --config build/pkg/nfpm-core.yaml --packager "$packager" --target dist/
done

if [[ "$core_only" == 0 ]]; then
    echo "==> Graphical interface"
    flutter build linux --release --dart-define=FUZEVPN_VERSION="$VERSION"
    FLUTTER_BUNDLE="build/linux/$FLUTTER_ARCH/release/bundle"
    test -x "$FLUTTER_BUNDLE/fuzevpn-gui"
    test -f "$FLUTTER_BUNDLE/fuzevpn_tray.png"
    render packaging/nfpm-gui.yaml build/pkg/nfpm-gui.yaml
    for packager in deb rpm; do
        nfpm package --config build/pkg/nfpm-gui.yaml --packager "$packager" --target dist/
    done
fi

echo "==> Packages"
(cd dist && sha256sum ./*"$VERSION"* | tee "SHA256SUMS-$PKG_ARCH")
