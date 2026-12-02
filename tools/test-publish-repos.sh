#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Tests tools/publish-repos.sh with small generated packages, a throwaway
# signing key, the real reprepro, createrepo_c, rpm and gpg, and an rclone
# stub that records the uploads. Nothing leaves a temporary directory.
#
#   tools/test-publish-repos.sh
#
# Requirements: reprepro, dpkg-deb, createrepo_c, rpm (rpmbuild, rpmsign,
# rpmkeys, rpmdb), gpg, gpgv.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
# The agent gpg starts for the throwaway keyring is stopped with it, so that
# no daemon outlives the test.
trap 'gpgconf --homedir "$T/gnupg" --kill all 2>/dev/null; rm -rf "$T"' EXIT
failures=0

check() {
    local name=$1
    shift
    if "$@"; then
        echo "PASS: $name"
    else
        echo "FAIL: $name"
        failures=$((failures + 1))
        return 1
    fi
}

# The script under test, next to a project key that is the throwaway key.
mkdir -p "$T/root/tools" "$T/root/packaging/repo" "$T/bin"
cp "$ROOT/tools/publish-repos.sh" "$T/root/tools/"
cp "$ROOT/packaging/repo/fuzevpn.repo.in" "$T/root/packaging/repo/"
export GNUPGHOME="$T/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key "publication test" rsa3072 sign 1d 2>/dev/null
GPG_KEY_ID=$(gpg --batch --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
export GPG_KEY_ID
# With an armor comment: the same key, but not the bytes of an export from
# the keyring, as after an expiry extension.
gpg --batch --armor --comment "project copy" --export "$GPG_KEY_ID" > "$T/root/packaging/repo/fuzevpn-archive-keyring.asc"
cat > "$T/bin/rclone" <<'EOF'
#!/bin/sh
echo "$*" >> "$RCLONE_LOG"
EOF
chmod +x "$T/bin/rclone"
export PATH="$T/bin:$PATH" RCLONE_LOG="$T/rclone.log"

# make_packages DIR MARK: fuzevpn-core and fuzevpn 1.0.0-1 for both
# architectures, as .deb and .rpm; MARK changes the contents only.
make_packages() {
    local out=$1 mark=$2 name arch rpm_arch
    mkdir -p "$out"
    for name in fuzevpn-core fuzevpn; do
        for arch in amd64 arm64; do
            local tree="$T/deb-$mark-$name-$arch"
            mkdir -p "$tree/DEBIAN" "$tree/usr/share/doc/$name"
            printf 'Package: %s\nVersion: 1.0.0-1\nArchitecture: %s\nSection: net\nPriority: optional\nMaintainer: Test <test@example.invalid>\nDescription: publication test\n' \
                "$name" "$arch" > "$tree/DEBIAN/control"
            echo "$mark" > "$tree/usr/share/doc/$name/build"
            dpkg-deb --build --root-owner-group "$tree" "$out/${name}_1.0.0-1_$arch.deb" >/dev/null || return 1
        done
        for rpm_arch in x86_64 aarch64; do
            local top="$T/rpm-$mark-$name-$rpm_arch"
            mkdir -p "$top/SPECS"
            cat > "$top/SPECS/test.spec" <<EOF
Name: $name
Version: 1.0.0
Release: 1
Summary: publication test
License: MPL-2.0
%description
publication test ($mark)
%files
EOF
            rpmbuild --quiet -bb --target "$rpm_arch" --define "_topdir $top" \
                --define "debug_package %{nil}" "$top/SPECS/test.spec" >/dev/null 2>&1 || return 1
            cp "$top/RPMS/$rpm_arch/$name-1.0.0-1.$rpm_arch.rpm" "$out/" || return 1
        done
    done
}

publish() { # publish OUTPUT PACKAGES REPO [VAR=value...]
    local output=$1 packages=$2 repo=$3
    shift 3
    : > "$RCLONE_LOG"
    env UPLOAD=r2:bucket "$@" bash "$T/root/tools/publish-repos.sh" "$packages" "$repo" > "$output" 2>&1
}

uploads() { awk '{print $1}' "$RCLONE_LOG" | tr '\n' ' '; }
nothing_uploaded() { [[ ! -s "$RCLONE_LOG" ]]; }
output_has() { grep -q -- "$2" "$1"; }

mkdir -m 700 "$T/rpmdb"
rpm_private=(--dbpath "$T/rpmdb" --define "_keyring rpmdb")
rpmdb "${rpm_private[@]}" --initdb
rpmkeys "${rpm_private[@]}" --import "$T/root/packaging/repo/fuzevpn-archive-keyring.asc"
rpm_signed() { rpmkeys "${rpm_private[@]}" --checksig "$1" 2>&1 | grep -q 'signatures OK'; }

make_packages "$T/pkgs" first || { echo "FAIL: test packages could not be built"; exit 1; }
make_packages "$T/rebuilt" second || { echo "FAIL: test packages could not be built"; exit 1; }
mkdir "$T/rpm-only"
cp "$T/pkgs"/*.rpm "$T/rpm-only/"

echo "== first publication"
publish "$T/out1" "$T/pkgs" "$T/repo" RELEASE_DIR="$T/release"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out1"
check "APT signatures verified" output_has "$T/out1" "APT InRelease signature OK"
check "DNF x86_64 signatures verified" output_has "$T/out1" "DNF x86_64 metadata and package signatures OK"
check "DNF aarch64 signatures verified" output_has "$T/out1" "DNF aarch64 metadata and package signatures OK"
check "published key is the project file, byte for byte" \
    cmp -s "$T/repo/fuzevpn-archive-keyring.asc" "$T/root/packaging/repo/fuzevpn-archive-keyring.asc"
check "release holds the 8 packages" test "$(find "$T/release" -name '*.deb' -o -name '*.rpm' | wc -l)" = 8
check "release sums cover the release files" bash -c "cd '$T/release' && sha256sum --quiet -c SHA256SUMS"
gpg --batch --yes --dearmor --output "$T/keyring.gpg" "$T/root/packaging/repo/fuzevpn-archive-keyring.asc"
sums_signed() { gpgv --keyring "$T/keyring.gpg" "$T/release/SHA256SUMS.asc" "$T/release/SHA256SUMS" >/dev/null 2>&1; }
check "release sums are signed" sums_signed
for file in "$T/release"/*.rpm; do
    check "released $(basename "$file") is signed" rpm_signed "$file"
done
for file in "$T/release"/*.deb; do
    check "released $(basename "$file") is the pooled file" cmp -s "$file" "$(find "$T/repo/apt/pool" -name "$(basename "$file")")"
done
check "packages, then indexes, then each entry point, then deletions" \
    test "$(uploads)" = "copy copy copyto copyto copyto copyto copyto copyto copyto sync "
check "entry points in order" test "$(awk '/^copyto/ {sub(/^r2:bucket\//, "", $3); print $3}' "$RCLONE_LOG" | tr '\n' ' ')" = \
    "apt/dists/stable/InRelease apt/dists/stable/Release apt/dists/stable/Release.gpg rpm/aarch64/repodata/repomd.xml.asc rpm/aarch64/repodata/repomd.xml rpm/x86_64/repodata/repomd.xml.asc rpm/x86_64/repodata/repomd.xml "

echo "== the same version rebuilt with other contents"
publish "$T/out2" "$T/rebuilt" "$T/repo" RELEASE_DIR="$T/release2"
status=$?
check "publication again succeeds" test "$status" = 0 || tail -40 "$T/out2"
check "published .deb kept" output_has "$T/out2" "already published with other contents"
check "published .rpm kept" output_has "$T/out2" "is already published: keeping"
check "same release files as the first publication" diff "$T/release/SHA256SUMS" "$T/release2/SHA256SUMS"

echo "== an unsigned package in the tree"
cp -a "$T/repo" "$T/repo3"
cp "$T/pkgs/fuzevpn-core-1.0.0-1.x86_64.rpm" "$T/repo3/rpm/x86_64/fuzevpn-core-0.9.0-1.x86_64.rpm"
publish "$T/out3" "$T/pkgs" "$T/repo3"
check "publication refused" output_has "$T/out3" "bad or missing signature"
check "nothing uploaded" nothing_uploaded

echo "== an APT tree without InRelease"
cp -a "$T/repo" "$T/repo4"
rm "$T/repo4/apt/dists/stable/InRelease"
publish "$T/out4" "$T/rpm-only" "$T/repo4"
check "publication refused" output_has "$T/out4" "InRelease is missing"
check "nothing uploaded" nothing_uploaded

echo "== a tampered InRelease"
cp -a "$T/repo" "$T/repo5"
sed -i 's/^Label: FuzeVPN/Label: Tampered/' "$T/repo5/apt/dists/stable/InRelease"
publish "$T/out5" "$T/rpm-only" "$T/repo5"
check "publication refused" output_has "$T/out5" "bad signature"
check "nothing uploaded" nothing_uploaded

echo "== an index signed by another key of the keyring"
cp -a "$T/repo" "$T/repo6"
gpg --batch --quiet --passphrase '' --quick-gen-key "other key" rsa3072 sign 1d 2>/dev/null
other=$(gpg --batch --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr/ {print $10}' | grep -v "$GPG_KEY_ID" | head -1)
gpg --batch --yes --local-user "$other" --clearsign --output "$T/repo6/apt/dists/stable/InRelease" "$T/repo6/apt/dists/stable/Release"
publish "$T/out6" "$T/rpm-only" "$T/repo6"
check "publication refused" output_has "$T/out6" "bad signature"
check "nothing uploaded" nothing_uploaded

echo "== a signing key other than the shipped one"
publish "$T/out7" "$T/pkgs" "$T/repo" GPG_KEY_ID="$other"
check "publication refused" output_has "$T/out7" "signing key differs"
check "nothing uploaded" nothing_uploaded

echo "failures: $failures"
[[ "$failures" = 0 ]]
