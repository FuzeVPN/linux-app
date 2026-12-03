#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Adds the packages of a directory to the signed APT and DNF repositories,
# verifies every signature with the public key shipped in the packages, then
# optionally prepares the files of a release page and uploads the
# repository tree.
#
#   tools/publish-repos.sh PACKAGES_DIR REPO_DIR
#
# REPO_DIR is a complete local copy of the published tree, including apt/db
# (download it first, e.g. `rclone sync r2:fuzevpn-repo REPO_DIR`, so earlier
# versions and the reprepro state are kept):
#   REPO_DIR/apt/   reprepro repository: dists/stable/..., pool/...
#   REPO_DIR/rpm/x86_64/, REPO_DIR/rpm/aarch64/   createrepo_c repositories
#   REPO_DIR/fuzevpn-archive-keyring.asc         public key for users
#
# A package whose name, version and architecture are already published is
# never replaced: the published file is kept (clients may have cached its
# checksum), so running the publication of a version again is harmless.
#
# Environment:
#   GPG_KEY_ID    fingerprint of the signing key, already in the keyring of
#                 this user (never stored in the project)
#   UPLOAD        optional rclone destination, e.g. "r2:fuzevpn-repo"
#   REPO_URL      public base URL, default https://repo.fuzevpn.com
#   RELEASE_DIR   optional empty directory that receives the published copy
#                 of each package of PACKAGES_DIR (the signed RPMs, the .deb
#                 files of the pool), SHA256SUMS and its detached signature
#                 SHA256SUMS.asc
#
# Requirements: reprepro, dpkg-deb, createrepo_c, rpm (rpmsign, rpmkeys,
# rpmdb), gpg, gpgv, rclone (upload).
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 PACKAGES_DIR REPO_DIR" >&2
    exit 2
fi
PACKAGES=$(cd "$1" && pwd)
REPO=$(mkdir -p "$2" && cd "$2" && pwd)
: "${GPG_KEY_ID:?set GPG_KEY_ID to the fingerprint of the repository signing key}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROJECT_KEY="$ROOT/packaging/repo/fuzevpn-archive-keyring.asc"

fail() {
    echo "error: $*" >&2
    exit 1
}

shopt -s nullglob
debs=("$PACKAGES"/*.deb)
rpms=("$PACKAGES"/*.rpm)
if [[ ${#debs[@]} -eq 0 && ${#rpms[@]} -eq 0 ]]; then
    fail "no package in $PACKAGES"
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if [[ -n "${RELEASE_DIR:-}" ]]; then
    RELEASE_DIR=$(mkdir -p "$RELEASE_DIR" && cd "$RELEASE_DIR" && pwd)
    if [[ -n "$(ls -A "$RELEASE_DIR")" ]]; then
        fail "RELEASE_DIR $RELEASE_DIR is not empty"
    fi
fi

REPO_URL=${REPO_URL:-https://repo.fuzevpn.com}
echo "==> DNF source file for manual installation ($REPO_URL)"
sed "s|@REPO_URL@|$REPO_URL|g" "$ROOT/packaging/repo/fuzevpn.repo.in" > "$REPO/fuzevpn.repo"

echo "==> Public key"
gpg --batch --armor --export "$GPG_KEY_ID" > "$WORK/signing-key.asc"
fingerprints() { gpg --batch --show-keys --with-colons "$1" 2>/dev/null | awk -F: '/^fpr/ {print $10}' | sort; }
if [[ "$(fingerprints "$WORK/signing-key.asc")" != "$(fingerprints "$PROJECT_KEY")" ]]; then
    echo "error: the signing key differs from packaging/repo/fuzevpn-archive-keyring.asc;" >&2
    echo "       installed packages would reject this repository." >&2
    exit 1
fi
# The published key is the project file itself, byte for byte: the manual
# APT instructions dearmor it to the keyring that fuzevpn-core ships as a
# conffile. An export from this keyring differs as soon as it holds other
# signatures (an extended expiry, a certification), and dpkg would then ask
# about the conffile.
cp "$PROJECT_KEY" "$REPO/fuzevpn-archive-keyring.asc"

# pooled_deb prints the file of the APT pool that holds this package
# (reprepro drops the epoch from file names), or nothing.
pooled_deb() {
    local name=$1 version=$2 arch=$3
    if [[ -d "$REPO/apt/pool" ]]; then
        find "$REPO/apt/pool" -type f -name "${name}_${version#*:}_${arch}.deb" -print -quit
    fi
}

if [[ ${#debs[@]} -gt 0 ]]; then
    echo "==> APT repository"
    mkdir -p "$REPO/apt/conf"
    cat > "$REPO/apt/conf/distributions" <<EOF
Origin: FuzeVPN
Label: FuzeVPN
Suite: stable
Codename: stable
Architectures: amd64 arm64
Components: main
Description: FuzeVPN for Linux
SignWith: $GPG_KEY_ID
EOF
    cat > "$REPO/apt/conf/options" <<EOF
verbose
basedir $REPO/apt
EOF
    for deb in "${debs[@]}"; do
        name=$(dpkg-deb --field "$deb" Package)
        version=$(dpkg-deb --field "$deb" Version)
        arch=$(dpkg-deb --field "$deb" Architecture)
        source=$deb
        published=$(pooled_deb "$name" "$version" "$arch")
        if [[ -n "$published" ]] && ! cmp -s "$deb" "$published"; then
            # The packages are rebuilt when the jobs of a release run again
            # (reprepro would refuse other checksums): keep the published
            # file, which clients may already have.
            echo "warning: $name $version ($arch) is already published with other contents: keeping the published file" >&2
            source="$WORK/$(basename "$published")"
            cp "$published" "$source"
        fi
        reprepro -b "$REPO/apt" includedeb stable "$source"
        if [[ -n "${RELEASE_DIR:-}" ]]; then
            published=$(pooled_deb "$name" "$version" "$arch")
            [[ -n "$published" ]] || fail "$name $version ($arch) is missing from the APT pool"
            cp "$published" "$RELEASE_DIR/"
        fi
    done
    reprepro -b "$REPO/apt" export stable
fi

if [[ ${#rpms[@]} -gt 0 ]]; then
    echo "==> DNF repository"
    for rpm_file in "${rpms[@]}"; do
        case "$rpm_file" in
            *x86_64.rpm) arch=x86_64 ;;
            *aarch64.rpm) arch=aarch64 ;;
            *) fail "unknown architecture: $rpm_file" ;;
        esac
        mkdir -p "$REPO/rpm/$arch"
        target="$REPO/rpm/$arch/$(basename "$rpm_file")"
        if [[ -e "$target" ]]; then
            echo "warning: $(basename "$rpm_file") is already published: keeping the published file" >&2
        else
            cp "$rpm_file" "$target"
            rpmsign --define "_gpg_name $GPG_KEY_ID" --define "_openpgp_sign_id $GPG_KEY_ID" \
                --addsign "$target"
        fi
        if [[ -n "${RELEASE_DIR:-}" ]]; then
            cp "$target" "$RELEASE_DIR/"
        fi
    done
    for directory in "$REPO"/rpm/*/; do
        # gzip metadata: readable by every dnf, yum and zypper version.
        createrepo_c --update --general-compress-type=gz "$directory"
        rm -f "$directory/repodata/repomd.xml.asc"
        gpg --batch --yes --local-user "$GPG_KEY_ID" --detach-sign --armor "$directory/repodata/repomd.xml"
    done
fi

# Every check uses the public key shipped in the packages, never the keyring
# of this user, and stops the publication on failure.
echo "==> Verification with packaging/repo/fuzevpn-archive-keyring.asc"
gpg --batch --yes --dearmor --output "$WORK/keyring.gpg" "$PROJECT_KEY"
verify_signature() {
    local output
    if ! output=$(gpgv --keyring "$WORK/keyring.gpg" "$@" 2>&1); then
        echo "$output" >&2
        return 1
    fi
}
if [[ ${#debs[@]} -gt 0 || -d "$REPO/apt/dists" ]]; then
    dists="$REPO/apt/dists/stable"
    [[ -f "$dists/InRelease" ]] || fail "$dists/InRelease is missing"
    verify_signature "$dists/InRelease" || fail "bad signature: $dists/InRelease"
    if [[ -f "$dists/Release.gpg" ]]; then
        verify_signature "$dists/Release.gpg" "$dists/Release" || fail "bad signature: $dists/Release.gpg"
    fi
    echo "APT InRelease signature OK"
fi
# A private rpm database holding only the project key (rpm 4.20 and later
# would otherwise use a key store outside --dbpath).
mkdir -m 700 "$WORK/rpmdb"
rpm_private=(--dbpath "$WORK/rpmdb" --define "_keyring rpmdb")
rpmdb "${rpm_private[@]}" --initdb
rpmkeys "${rpm_private[@]}" --import "$PROJECT_KEY"
for directory in "$REPO"/rpm/*/; do
    directory=${directory%/}
    metadata="$directory/repodata/repomd.xml"
    [[ -f "$metadata" && -f "$metadata.asc" ]] || fail "$metadata or its signature is missing"
    verify_signature "$metadata.asc" "$metadata" || fail "bad signature: $metadata.asc"
    for rpm_file in "$directory"/*.rpm; do
        # An unsigned package only reports "digests OK", with status 0.
        if ! output=$(rpmkeys "${rpm_private[@]}" --checksig "$rpm_file" 2>&1) ||
            [[ "$output" != *"signatures OK"* ]]; then
            echo "$output" >&2
            fail "bad or missing signature: $rpm_file"
        fi
    done
    echo "DNF $(basename "$directory") metadata and package signatures OK"
done

if [[ -n "${RELEASE_DIR:-}" ]]; then
    echo "==> Release files in $RELEASE_DIR"
    (cd "$RELEASE_DIR" && sha256sum -- *.deb *.rpm > SHA256SUMS)
    gpg --batch --yes --local-user "$GPG_KEY_ID" --detach-sign --armor "$RELEASE_DIR/SHA256SUMS"
    verify_signature "$RELEASE_DIR/SHA256SUMS.asc" "$RELEASE_DIR/SHA256SUMS" || fail "bad signature: SHA256SUMS.asc"
    cat "$RELEASE_DIR/SHA256SUMS"
fi

if [[ -n "${UPLOAD:-}" ]]; then
    echo "==> Upload to $UPLOAD"
    # 1. Packages first: a client never sees an index naming a missing
    #    package. apt/db and apt/conf hold reprepro's state (no secret) and
    #    are kept with the tree so the next publication finds them.
    rclone copy "$REPO" "$UPLOAD" --exclude "**/repodata/**" --exclude "apt/dists/**"
    # 2. The indexes named by the signed files: Packages*, the Release files
    #    of each component, and the createrepo_c files (unique names).
    rclone copy "$REPO" "$UPLOAD" --checksum \
        --filter "- /apt/dists/*/InRelease" \
        --filter "- /apt/dists/*/Release" \
        --filter "- /apt/dists/*/Release.gpg" \
        --filter "- /rpm/*/repodata/repomd.xml" \
        --filter "- /rpm/*/repodata/repomd.xml.asc" \
        --filter "+ /apt/dists/**" \
        --filter "+ /rpm/*/repodata/**" \
        --filter "- **"
    # 3. The signed entry points last, one at a time, so that a client mixes
    #    old and new indexes for as short a time as possible.
    entry_points=(apt/dists/stable/InRelease apt/dists/stable/Release apt/dists/stable/Release.gpg)
    for directory in "$REPO"/rpm/*/; do
        arch=$(basename "$directory")
        entry_points+=("rpm/$arch/repodata/repomd.xml.asc" "rpm/$arch/repodata/repomd.xml")
    done
    for file in "${entry_points[@]}"; do
        if [[ -f "$REPO/$file" ]]; then
            rclone copyto "$REPO/$file" "$UPLOAD/$file" --checksum
        fi
    done
    # 4. Only then delete what no index names any more.
    rclone sync "$REPO" "$UPLOAD" --checksum
fi
echo "Done."
