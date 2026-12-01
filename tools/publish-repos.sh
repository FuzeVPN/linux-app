#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Adds the packages of a directory to the signed APT and DNF repositories,
# then optionally uploads the repository tree.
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
# Environment:
#   GPG_KEY_ID    fingerprint of the signing key, already in the keyring of
#                 this user (never stored in the project)
#   UPLOAD        optional rclone destination, e.g. "r2:fuzevpn-repo"
#   REPO_URL      public base URL, default https://repo.fuzevpn.com
#
# Requirements: reprepro, createrepo_c, rpm (rpmsign), gpg, rclone (upload).
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 PACKAGES_DIR REPO_DIR" >&2
    exit 2
fi
PACKAGES=$(cd "$1" && pwd)
REPO=$(mkdir -p "$2" && cd "$2" && pwd)
: "${GPG_KEY_ID:?set GPG_KEY_ID to the fingerprint of the repository signing key}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)

shopt -s nullglob
debs=("$PACKAGES"/*.deb)
rpms=("$PACKAGES"/*.rpm)
if [[ ${#debs[@]} -eq 0 && ${#rpms[@]} -eq 0 ]]; then
    echo "no package in $PACKAGES" >&2
    exit 1
fi

REPO_URL=${REPO_URL:-https://repo.fuzevpn.com}
echo "==> DNF source file for manual installation ($REPO_URL)"
sed "s|@REPO_URL@|$REPO_URL|g" "$ROOT/packaging/repo/fuzevpn.repo.in" > "$REPO/fuzevpn.repo"

echo "==> Public key"
gpg --batch --armor --export "$GPG_KEY_ID" > "$REPO/fuzevpn-archive-keyring.asc"
fingerprints() { gpg --batch --show-keys --with-colons "$1" 2>/dev/null | awk -F: '/^fpr/ {print $10}' | sort; }
if [[ "$(fingerprints "$REPO/fuzevpn-archive-keyring.asc")" != "$(fingerprints "$ROOT/packaging/repo/fuzevpn-archive-keyring.asc")" ]]; then
    echo "warning: the signing key differs from packaging/repo/fuzevpn-archive-keyring.asc;" >&2
    echo "         installed packages would reject this repository." >&2
    exit 1
fi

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
        reprepro -b "$REPO/apt" includedeb stable "$deb"
    done
    reprepro -b "$REPO/apt" export stable
fi

if [[ ${#rpms[@]} -gt 0 ]]; then
    echo "==> DNF repository"
    for rpm_file in "${rpms[@]}"; do
        case "$rpm_file" in
            *x86_64.rpm) arch=x86_64 ;;
            *aarch64.rpm) arch=aarch64 ;;
            *) echo "unknown architecture: $rpm_file" >&2; exit 1 ;;
        esac
        mkdir -p "$REPO/rpm/$arch"
        cp "$rpm_file" "$REPO/rpm/$arch/"
        rpmsign --define "_gpg_name $GPG_KEY_ID" --define "_openpgp_sign_id $GPG_KEY_ID" \
            --addsign "$REPO/rpm/$arch/$(basename "$rpm_file")"
    done
    for directory in "$REPO"/rpm/*/; do
        # gzip metadata: readable by every dnf, yum and zypper version.
        createrepo_c --update --general-compress-type=gz "$directory"
        rm -f "$directory/repodata/repomd.xml.asc"
        gpg --batch --yes --local-user "$GPG_KEY_ID" --detach-sign --armor "$directory/repodata/repomd.xml"
    done
fi

echo "==> Verification"
if [[ -f "$REPO/apt/dists/stable/InRelease" ]]; then
    gpg --verify "$REPO/apt/dists/stable/InRelease" 2>/dev/null && echo "APT InRelease signature OK"
fi
for directory in "$REPO"/rpm/*/; do
    gpg --verify "$directory/repodata/repomd.xml.asc" "$directory/repodata/repomd.xml" 2>/dev/null &&
        echo "DNF $(basename "$directory") metadata signature OK"
done

if [[ -n "${UPLOAD:-}" ]]; then
    echo "==> Upload to $UPLOAD"
    # Packages first, metadata last: a client never sees an index naming a
    # missing package. apt/db and apt/conf hold reprepro's state (no secret)
    # and are kept with the tree so the next publication finds them.
    rclone copy "$REPO" "$UPLOAD" --exclude "**/repodata/**" --exclude "apt/dists/**"
    rclone sync "$REPO" "$UPLOAD" --checksum
fi
echo "Done."
