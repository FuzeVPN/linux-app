#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Builds the FuzeVPN Linux packages for the architecture of this machine:
#   dist/fuzevpn-core_<version>-<release>_<arch>.deb / .rpm
#   dist/fuzevpn_<version>-<release>_<arch>.deb / .rpm
#
# Requirements: Go (go.mod version), Flutter (pubspec.yaml version) with the
# Linux desktop toolchain, nfpm, gpg, objdump (binutils). See
# docs/developpement.md.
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
#   RELEASE_DATE  date of the release in the AppStream metadata (YYYY-MM-DD),
#                 default SOURCE_DATE_EPOCH, else the date of the last
#                 commit, else today (UTC)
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
if [[ -z "${RELEASE_DATE:-}" ]]; then
    if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
        RELEASE_DATE=$(date -u -d "@$SOURCE_DATE_EPOCH" +%F)
    else
        RELEASE_DATE=$(TZ=UTC git log -1 --date=short-local --format=%cd 2>/dev/null || true)
        RELEASE_DATE=${RELEASE_DATE:-$(date -u +%F)}
    fi
fi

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
if [[ ! "$RELEASE_DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ || "$RELEASE_DATE" == 0000-* ]] ||
    [[ "$(date -u -d "$RELEASE_DATE" +%F 2>/dev/null)" != "$RELEASE_DATE" ]]; then
    echo "invalid RELEASE_DATE '$RELEASE_DATE'" >&2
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

# The toolchain line of go.mod names the Go release whose standard library
# goes into the packages (security fixes). A Go that may not download it
# (GOTOOLCHAIN=local) ignores that line without a word.
go_wanted=$(sed -n 's/^toolchain go//p' daemon/go.mod)
go_used=$(cd daemon && go env GOVERSION)
go_used=${go_used#go}
if [[ "$(printf '%s\n' "$go_wanted" "${go_used%% *}" | sort -V | head -n 1)" != "$go_wanted" ]]; then
    echo "Go ${go_used:-unknown} is older than the $go_wanted of daemon/go.mod: install it, or set GOTOOLCHAIN=auto." >&2
    exit 1
fi

echo "==> FuzeVPN $VERSION-$RELEASE for $PKG_ARCH"
echo "==> Packaging checks"
bash packaging/tests/run.sh
rm -rf build/pkg
mkdir -p "build/pkg/$PKG_ARCH" build/pkg/repo dist
# dist/ also keeps earlier builds. Only the files produced by this run
# belong in its manifest, including when a core-only build follows a full one.
stage=build/pkg/packages
mkdir "$stage"

echo "==> Service and command line tool"
(
    cd daemon
    export CGO_ENABLED=0 GOOS=linux GOARCH
    ldflags="-s -w -X main.version=$VERSION"
    # The build of the embedded Xray-core is its upstream commit
    # (third_party/xray-core/FUZEVPN-PATCHES.md), not the FuzeVPN one it
    # would read from the main module.
    xray_build="-X github.com/xtls/xray-core/core.build=676eaf6"
    go build -trimpath -ldflags "$ldflags $xray_build" -o "$ROOT/build/pkg/$PKG_ARCH/fuzevpnd" ./cmd/fuzevpnd
    go build -trimpath -ldflags "$ldflags" -o "$ROOT/build/pkg/$PKG_ARCH/fuzevpn" ./cmd/fuzevpn

    # Keep package selection identical to both builds, including cgo.
    # Each row records a module, its directory and the package directory.
    go list -deps -f \
        '{{if and .Module (not .Module.Main)}}{{printf "%s\t%s\t%s" .Module.Path .Module.Dir .Dir}}{{end}}' \
        ./cmd/fuzevpnd ./cmd/fuzevpn | sort -u > "$ROOT/build/pkg/go-packages"
)

echo "==> Licences of the Go modules compiled into the binaries"
mkdir -p build/pkg/licenses
shopt -s nocaseglob nullglob
# copy_licences SOURCE TARGET: the licence files of the directory SOURCE.
copy_licences() {
    local file files=()
    for file in "$1"/LICENSE* "$1"/LICENCE* "$1"/COPYING* "$1"/NOTICE* "$1"/PATENTS*; do
        [[ ! -f "$file" ]] || files+=("$file")
    done
    [[ ${#files[@]} -gt 0 ]] || return 1
    mkdir -p "$2"
    cp "${files[@]}" "$2/"
}
declare -A licences_read=()
while IFS=$'\t' read -r module directory package; do
    target="build/pkg/licenses/${module//\//_}"
    if [[ -z "${licences_read[$directory]:-}" ]]; then
        licences_read[$directory]=1
        if ! copy_licences "$directory" "$target"; then
            echo "no licence file for $module" >&2
            exit 1
        fi
    fi
    # Code taken from elsewhere keeps its own licence in a directory of the
    # module: each directory from the package up to the module.
    while [[ "$package" == "$directory"/* && -z "${licences_read[$package]:-}" ]]; do
        licences_read[$package]=1
        copy_licences "$package" "$target${package#"$directory"}" || true
        package=${package%/*}
    done
done < build/pkg/go-packages
shopt -u nocaseglob nullglob

echo "==> Update repository configuration ($REPO_URL)"
sed "s|@REPO_URL@|$REPO_URL|g; s|@PKG_ARCH@|$PKG_ARCH|g" packaging/repo/fuzevpn.sources.in > build/pkg/repo/fuzevpn.sources
sed "s|@REPO_URL@|$REPO_URL|g" packaging/repo/fuzevpn.repo.in > build/pkg/repo/fuzevpn.repo
sed "s|@REPO_URL@|$REPO_URL|g; s|@PKG_ARCH@|$PKG_ARCH|g" packaging/scripts/core-preinstall.sh > build/pkg/core-preinstall.sh
if grep -Eq '@(REPO_URL|PKG_ARCH)@' build/pkg/repo/fuzevpn.sources build/pkg/core-preinstall.sh; then
    echo "unrendered @REPO_URL@ or @PKG_ARCH@" >&2
    exit 1
fi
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
        -e "s|\${RELEASE_DATE}|$RELEASE_DATE|g" \
        -e "s|\${FLUTTER_BUNDLE}|${FLUTTER_BUNDLE:-}|g" \
        "$1" > "$2"
    if grep -q '\${' "$2"; then
        echo "unrendered variable in $2" >&2
        exit 1
    fi
}

render packaging/nfpm-core.yaml build/pkg/nfpm-core.yaml
for packager in deb rpm; do
    nfpm package --config build/pkg/nfpm-core.yaml --packager "$packager" --target "$stage/"
done

if [[ "$core_only" == 0 ]]; then
    echo "==> Graphical interface"
    # The dependencies of pubspec.lock and no others: a pubspec.yaml changed
    # without its lock file stops the build instead of being resolved again,
    # and the build itself resolves nothing (--no-pub).
    flutter pub get --enforce-lockfile
    flutter build linux --release --no-pub --dart-define=FUZEVPN_VERSION="$VERSION"
    FLUTTER_BUNDLE="build/linux/$FLUTTER_ARCH/release/bundle"
    test -x "$FLUTTER_BUNDLE/fuzevpn-gui"
    test -f "$FLUTTER_BUNDLE/fuzevpn_tray.png"
    bash packaging/check-bundle.sh "$FLUTTER_BUNDLE"
    render packaging/desktop/com.fuzevpn.FuzeVPN.metainfo.xml build/pkg/com.fuzevpn.FuzeVPN.metainfo.xml
    render packaging/nfpm-gui.yaml build/pkg/nfpm-gui.yaml
    for packager in deb rpm; do
        nfpm package --config build/pkg/nfpm-gui.yaml --packager "$packager" --target "$stage/"
    done
fi

echo "==> Packages"
(
    cd "$stage"
    shopt -s nullglob
    debs=(./*.deb)
    rpms=(./*.rpm)
    expected=$((2 - core_only))
    if (( ${#debs[@]} != expected || ${#rpms[@]} != expected )); then
        echo "Expected $expected .deb and $expected .rpm packages from nfpm" >&2
        exit 1
    fi
    manifest="SHA256SUMS-$PKG_ARCH"
    sha256sum -- "${debs[@]}" "${rpms[@]}" > "$manifest"
    mv -- "${debs[@]}" "${rpms[@]}" "$ROOT/dist/"
    mv -- "$manifest" "$ROOT/dist/"
    cat "$ROOT/dist/$manifest"
)
