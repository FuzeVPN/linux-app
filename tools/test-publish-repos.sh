#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Tests tools/publish-repos.sh with small generated packages, throwaway
# signing keys, the real reprepro, createrepo_c, rpm and gpg, and an rclone
# stub that records the uploads. Nothing leaves a temporary directory.
#
#   tools/test-publish-repos.sh
#
# Requirements: reprepro, dpkg-deb, apt-get, createrepo_c, rpm (rpmbuild, rpmsign,
# rpmkeys, rpmdb), gpg, gpgv.
set -uo pipefail
# The sort order the expected lists are written in, and the messages of the
# tools in the language they are matched in.
export LC_ALL=C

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
PROJECT_KEY="$T/root/packaging/repo/fuzevpn-archive-keyring.asc"
export GNUPGHOME="$T/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key "publication test" rsa3072 sign 1d 2>/dev/null
GPG_KEY_ID=$(gpg --batch --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
export GPG_KEY_ID
# With an armor comment: the same key, but not the bytes of an export from
# the keyring, as after an expiry extension.
gpg --batch --armor --comment "project copy" --export "$GPG_KEY_ID" > "$PROJECT_KEY"
# A second key of this user, which the project file does not hold.
gpg --batch --quiet --passphrase '' --quick-gen-key "other key" rsa3072 sign 1d 2>/dev/null
other=$(gpg --batch --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr/ {print $10}' | grep -v "$GPG_KEY_ID" | head -1)
cat > "$T/bin/rclone" <<'EOF'
#!/bin/sh
echo "$*" >> "$RCLONE_LOG"
EOF
chmod +x "$T/bin/rclone"
export PATH="$T/bin:$PATH" RCLONE_LOG="$T/rclone.log"

# make_deb DIR MARK NAME VERSION ARCH [FIELD] [CORE_VERSION]: the .deb of NAME VERSION-1;
# MARK changes the contents only. An epoch of VERSION is not in the file
# name. FIELD is how the control file writes "Version: ".
make_deb() {
    local out=$1 mark=$2 name=$3 version=$4 arch=$5 field=${6:-Version: }
    local tree="$T/deb-$mark-$name-${version//:/_}-$arch"
    mkdir -p "$out" "$tree/DEBIAN" "$tree/usr/share/doc/$name"
    printf 'Package: %s\n%s%s-1\nArchitecture: %s\nSection: net\nPriority: optional\nMaintainer: Test <test@example.invalid>\nDescription: publication test\n' \
        "$name" "$field" "$version" "$arch" > "$tree/DEBIAN/control"
    if [[ "$name" == fuzevpn ]]; then
        printf 'Depends: fuzevpn-core (= %s-1)\n' "${7:-$version}" >> "$tree/DEBIAN/control"
    fi
    echo "$mark" > "$tree/usr/share/doc/$name/build"
    dpkg-deb --build --root-owner-group "$tree" "$out/${name}_${version#*:}-1_$arch.deb" >/dev/null
}

# make_packages DIR MARK [VERSION]: fuzevpn-core and fuzevpn VERSION-1
# (1.0.0 by default) for both architectures, as .deb and .rpm; MARK changes
# the contents only.
make_packages() {
    local out=$1 mark=$2 version=${3:-1.0.0} name arch rpm_arch
    mkdir -p "$out"
    for name in fuzevpn-core fuzevpn; do
        for arch in amd64 arm64; do
            make_deb "$out" "$mark" "$name" "$version" "$arch" || return 1
        done
        for rpm_arch in x86_64 aarch64; do
            local top="$T/rpm-$mark-$name-$rpm_arch"
            mkdir -p "$top/SPECS"
            cat > "$top/SPECS/test.spec" <<EOF
Name: $name
Version: $version
Release: 1
Summary: publication test
License: MPL-2.0
%description
publication test ($mark)
%files
EOF
            rpmbuild --quiet -bb --target "$rpm_arch" --define "_topdir $top" \
                --define "debug_package %{nil}" "$top/SPECS/test.spec" >/dev/null 2>&1 || return 1
            cp "$top/RPMS/$rpm_arch/$name-$version-1.$rpm_arch.rpm" "$out/" || return 1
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

# refused NAME PACKAGES REPO MESSAGE [VAR=value...]: the publication of
# PACKAGES to REPO stops with MESSAGE and uploads nothing.
refused() {
    local name=$1 packages=$2 repo=$3 message=$4 status
    shift 4
    echo "== $name"
    publish "$T/refused.out" "$packages" "$repo" "$@"
    status=$?
    check "publication refused" test "$status" != 0
    check "with \"$message\"" output_has "$T/refused.out" "$message" || tail -15 "$T/refused.out"
    check "nothing uploaded" nothing_uploaded
}

mkdir -m 700 "$T/rpmdb"
rpm_private=(--dbpath "$T/rpmdb" --define "_keyring rpmdb")
rpmdb "${rpm_private[@]}" --initdb
rpmkeys "${rpm_private[@]}" --import "$PROJECT_KEY"
rpm_signed() { rpmkeys "${rpm_private[@]}" --checksig "$1" 2>&1 | grep -q 'signatures OK'; }
pool_of() { (cd "$1/apt/pool" && find . -type f -printf '%f\n' | sort | tr '\n' ' '); }
no_reprepro_state() { [[ ! -e "$1/apt/db" && ! -e "$1/apt/conf" ]]; }

# signed_tree REPO DEB...: REPO with an APT tree of those packages signed by
# the project key, as a publication that did not check its tree would have
# signed whatever the storage held.
signed_tree() {
    local repo=$1 file base="$T/signed-$(basename "$1")"
    shift
    mkdir -p "$base/conf"
    printf 'Codename: stable\nSuite: stable\nArchitectures: amd64 arm64\nComponents: main\nSignWith: %s\n' "$GPG_KEY_ID" \
        > "$base/conf/distributions"
    for file in "$@"; do
        reprepro -b "$base" includedeb stable "$file" >/dev/null 2>&1 || return 1
    done
    cp -a "$T/repo" "$repo"
    rm -rf "$repo/apt"
    mkdir "$repo/apt"
    cp -a "$base/dists" "$base/pool" "$repo/apt/"
}

built=1
make_packages "$T/pkgs" first || built=0
make_packages "$T/rebuilt" second || built=0
make_packages "$T/next" third 1.0.1 || built=0
# What a third party would publish as the next version.
make_packages "$T/forged" forged 1.0.1 || built=0
if [[ "$built" = 0 ]]; then
    echo "FAIL: test packages could not be built"
    exit 1
fi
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
    cmp -s "$T/repo/fuzevpn-archive-keyring.asc" "$PROJECT_KEY"
check "no reprepro state in the tree" no_reprepro_state "$T/repo"
check "release holds the 8 packages" test "$(find "$T/release" -name '*.deb' -o -name '*.rpm' | wc -l)" = 8
check "release sums cover the release files" bash -c "cd '$T/release' && sha256sum --quiet -c SHA256SUMS"
gpg --batch --yes --dearmor --output "$T/keyring.gpg" "$PROJECT_KEY"
sums_signed() { gpgv --keyring "$T/keyring.gpg" "$T/release/SHA256SUMS.asc" "$T/release/SHA256SUMS" >/dev/null 2>&1; }
check "release sums are signed" sums_signed
for file in "$T/release"/*.rpm; do
    check "released $(basename "$file") is signed" rpm_signed "$file"
done
for file in "$T/release"/*.deb; do
    check "released $(basename "$file") is the pooled file" cmp -s "$file" "$(find "$T/repo/apt/pool" -name "$(basename "$file")")"
    check "released $(basename "$file") is the built file" cmp -s "$file" "$T/pkgs/$(basename "$file")"
done
check "packages, then indexes, then each entry point, then deletions" \
    test "$(uploads)" = "copy copy copyto copyto copyto copyto copyto copyto copyto sync "
check "packages keep their normal cache policy" \
    awk 'NR == 1 && /Cache-Control/ {exit 1}' "$RCLONE_LOG"
check "indexes and all signed entry points opt out of caching" \
    awk 'NR == 2 || $1 == "copyto" {
        if (!/ --header-upload Cache-Control: no-store( |$)/) exit 1
    }' "$RCLONE_LOG"
check "entry points in order" test "$(awk '/^copyto/ {sub(/^r2:bucket\//, "", $3); print $3}' "$RCLONE_LOG" | tr '\n' ' ')" = \
    "apt/dists/stable/InRelease apt/dists/stable/Release apt/dists/stable/Release.gpg rpm/aarch64/repodata/repomd.xml.asc rpm/aarch64/repodata/repomd.xml rpm/x86_64/repodata/repomd.xml.asc rpm/x86_64/repodata/repomd.xml "

echo "== the same version rebuilt with other contents"
publish "$T/out2" "$T/rebuilt" "$T/repo" RELEASE_DIR="$T/release2"
status=$?
check "publication again succeeds" test "$status" = 0 || tail -40 "$T/out2"
check "published .deb kept" output_has "$T/out2" "already published with other contents"
check "published .rpm kept" output_has "$T/out2" "is already published: keeping"
check "same release files as the first publication" diff "$T/release/SHA256SUMS" "$T/release2/SHA256SUMS"

echo "== the next version"
cp -a "$T/repo" "$T/repo-next"
publish "$T/out-next" "$T/next" "$T/repo-next" RELEASE_DIR="$T/release-next"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out-next"
check "the APT pool holds the new version only" test "$(pool_of "$T/repo-next")" = \
    "fuzevpn-core_1.0.1-1_amd64.deb fuzevpn-core_1.0.1-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb fuzevpn_1.0.1-1_arm64.deb "
check "the DNF tree keeps the earlier version" test "$(find "$T/repo-next/rpm" -name '*.rpm' | wc -l)" = 8
check "the DNF metadata names both versions" \
    test "$(zcat "$T/repo-next"/rpm/x86_64/repodata/*-primary.xml.gz | grep -c '<package type="rpm">')" = 4
check "release holds the 8 packages" test "$(find "$T/release-next" -name '*1.0.1-1*' | wc -l)" = 8
for file in "$T/release-next"/*.deb; do
    check "released $(basename "$file") is the built file" cmp -s "$file" "$T/next/$(basename "$file")"
done

# Give the solver just the local index and an empty installation. This
# also exercises the arm64 index on amd64 without installing anything.
apt_simulation() {
    local repo=$1 arch=$2 work="$T/solver-$2"
    mkdir -p "$work/lists/partial" "$work/cache" "$work/empty"
    : > "$work/status"
    echo "deb [arch=$arch] file:/publication-test stable main" > "$work/local.list"
    cp "$repo/apt/dists/stable/main/binary-$arch/Packages" \
        "$work/lists/_publication-test_dists_stable_main_binary-${arch}_Packages" || return 1
    apt-get -s -qq --no-download -o Dir::Etc::sourcelist="$work/local.list" \
        -o Dir::Etc::sourceparts="$work/empty" -o Dir::State::status="$work/status" \
        -o Dir::State::lists="$work/lists" -o Dir::Cache="$work/cache" \
        -o APT::Architecture="$arch" install fuzevpn
}

for arch in amd64 arm64; do
    check "APT installs the complete update ($arch)" apt_simulation "$T/repo-next" "$arch"
    mkdir "$T/core-$arch"
    cp "$T/next/fuzevpn-core_1.0.1-1_$arch.deb" "$T/core-$arch/"
    cp -a "$T/repo" "$T/paired-$arch"
    refused "core-only update would break the existing GUI ($arch)" "$T/core-$arch" "$T/paired-$arch" \
        "fuzevpn ($arch) needs an exact fuzevpn-core dependency" RELEASE_DIR="$T/unpaired-$arch"
    check "refused release is empty ($arch)" test -z "$(ls -A "$T/unpaired-$arch")"
    check "old APT repository is intact ($arch)" diff -qr "$T/repo/apt" "$T/paired-$arch/apt"
    check "APT still installs the old pair ($arch)" apt_simulation "$T/paired-$arch" "$arch"

    echo "== server-only APT repository ($arch)"
    publish "$T/out-server" "$T/core-$arch" "$T/server-$arch" RELEASE_DIR="$T/release-server-$arch"
    status=$?
    check "publication succeeds" test "$status" = 0 || tail -20 "$T/out-server"
    check "only the requested core is released" test "$(awk '{print $2}' "$T/release-server-$arch/SHA256SUMS")" = \
        "fuzevpn-core_1.0.1-1_$arch.deb"
done

echo "== only one architecture updated in a two-architecture repository"
mkdir "$T/pair-one"
cp "$T/next"/*_amd64.deb "$T/pair-one/"
cp -a "$T/repo" "$T/repo-one"
publish "$T/out-one" "$T/pair-one" "$T/repo-one" RELEASE_DIR="$T/release-one"
status=$?
check "publication succeeds" test "$status" = 0 || tail -20 "$T/out-one"
check "the unchanged architecture stays in the pool" test "$(pool_of "$T/repo-one")" = \
    "fuzevpn-core_1.0.0-1_arm64.deb fuzevpn-core_1.0.1-1_amd64.deb fuzevpn_1.0.0-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb "
check "only the requested pair is released" test "$(awk '{print $2}' "$T/release-one/SHA256SUMS" | tr '\n' ' ')" = \
    "fuzevpn-core_1.0.1-1_amd64.deb fuzevpn_1.0.1-1_amd64.deb "

make_deb "$T/wrong-pin" wrong-pin fuzevpn 1.0.1 amd64 "Version: " 1.0.0
cp "$T/next/fuzevpn-core_1.0.1-1_amd64.deb" "$T/wrong-pin/"
refused "matching package versions with the wrong GUI dependency" "$T/wrong-pin" "$T/repo-pin" \
    "needs an exact fuzevpn-core dependency"

mkdir "$T/mixed-deb" "$T/mixed-rpm"
cp "$T/pkgs"/*.deb "$T/next"/*.deb "$T/mixed-deb/"
refused "two .deb versions in one batch" "$T/mixed-deb" "$T/repo-mixed-deb" \
    "multiple .deb files" RELEASE_DIR="$T/release-mixed"
check "no release files before batch validation" test -z "$(ls -A "$T/release-mixed")"
check "no APT imports before batch validation" test ! -e "$T/repo-mixed-deb/apt"
make_deb "$T/reversed" reversed fuzevpn-core 1.0.9 arm64
make_deb "$T/reversed" reversed fuzevpn-core 1.0.10 arm64
refused "lexicographic and numeric orders disagree" "$T/reversed" "$T/repo-reversed" \
    "multiple .deb files for fuzevpn-core (arm64)"
cp "$T/pkgs"/*.rpm "$T/next"/*.rpm "$T/mixed-rpm/"
refused "two RPM versions in one batch" "$T/mixed-rpm" "$T/repo-mixed-rpm" "multiple .rpm files"

echo "== reprepro state and DNF metadata left in the tree"
cp -a "$T/repo" "$T/repo-state"
mkdir -p "$T/repo-state/apt/db" "$T/repo-state/apt/conf"
echo "not a database" > "$T/repo-state/apt/db/packages.db"
# A configuration reprepro would accept and sign with: the rebuild must not
# read it.
printf 'Codename: stable\nSuite: stable\nArchitectures: amd64 arm64\nComponents: main\nSignWith: %s\nDebOverride: override\n' "$GPG_KEY_ID" \
    > "$T/repo-state/apt/conf/distributions"
echo "fuzevpn-core Depends planted-dependency" > "$T/repo-state/apt/conf/override"
primary=$(echo "$T/repo-state"/rpm/x86_64/repodata/*-primary.xml.gz)
zcat "$primary" | sed 's/<summary>publication test/<summary>planted summary/' | gzip > "$T/primary.gz"
cp "$T/primary.gz" "$primary"
touch "$T/repo-state/rpm/x86_64/repodata/planted.xml.gz"
publish "$T/out-state" "$T/next" "$T/repo-state"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out-state"
check "no reprepro state in the tree" no_reprepro_state "$T/repo-state"
check "the indexes ignore the planted configuration" \
    bash -c "! grep -rq planted-dependency '$T/repo-state/apt/dists'"
check "the planted metadata file is gone" test ! -e "$T/repo-state/rpm/x86_64/repodata/planted.xml.gz"
check "the DNF metadata comes from the packages" \
    bash -c "! zcat '$T/repo-state'/rpm/x86_64/repodata/*-primary.xml.gz | grep -q 'planted summary'"

pool="apt/pool/main/f/fuzevpn-core"
stable="apt/dists/stable"

echo "== an upload interrupted after the packages, then the same publication"
cp -a "$T/repo" "$T/repo-interrupted"
cp "$T/next"/fuzevpn-core_*.deb "$T/repo-interrupted/$pool/"
cp "$T/next"/fuzevpn_*.deb "$T/repo-interrupted/apt/pool/main/f/fuzevpn/"
publish "$T/out-interrupted" "$T/next" "$T/repo-interrupted"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out-interrupted"
check "the packages of the interrupted run are named" output_has "$T/out-interrupted" "an interrupted upload"
check "the APT pool holds the new version only" test "$(pool_of "$T/repo-interrupted")" = \
    "fuzevpn-core_1.0.1-1_amd64.deb fuzevpn-core_1.0.1-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb fuzevpn_1.0.1-1_arm64.deb "
check "the usual upload" test "$(uploads)" = "copy copy copyto copyto copyto copyto copyto copyto copyto sync "

echo "== a first publication interrupted after the packages, then the same publication"
mkdir -p "$T/repo-first/$pool"
cp "$T/next"/fuzevpn-core_*.deb "$T/repo-first/$pool/"
publish "$T/out-first" "$T/next" "$T/repo-first"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out-first"
check "the packages of the interrupted run are named" output_has "$T/out-first" "an interrupted upload"
check "the APT pool holds the packages of the run" test "$(pool_of "$T/repo-first")" = \
    "fuzevpn-core_1.0.1-1_amd64.deb fuzevpn-core_1.0.1-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb fuzevpn_1.0.1-1_arm64.deb "

echo "== a package of the run in the pool under a name that ends with a blank"
cp -a "$T/repo" "$T/repo-blank"
cp "$T/next/fuzevpn-core_1.0.1-1_amd64.deb" "$T/repo-blank/$pool/fuzevpn-core_1.0.0-1_amd64.deb "
publish "$T/out-blank" "$T/next" "$T/repo-blank"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out-blank"
check "the APT pool holds the new version only" test "$(pool_of "$T/repo-blank")" = \
    "fuzevpn-core_1.0.1-1_amd64.deb fuzevpn-core_1.0.1-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb fuzevpn_1.0.1-1_arm64.deb "

# A right to write to the storage must not be worth a signature.

cp -a "$T/repo" "$T/repo-planted"
cp "$T/forged/fuzevpn-core_1.0.1-1_amd64.deb" "$T/repo-planted/$pool/"
refused "a package planted in the pool for the next version" "$T/next" "$T/repo-planted" \
    "is not the one of the signed indexes"

cp -a "$T/repo" "$T/repo-replaced"
cp "$T/rebuilt/fuzevpn-core_1.0.0-1_amd64.deb" "$T/repo-replaced/$pool/"
refused "a published package replaced in the pool" "$T/rpm-only" "$T/repo-replaced" \
    "is not the one of the signed indexes"

# The pool and the reprepro database rewritten together, as reprepro itself
# would have written them for the forged packages.
cp -a "$T/repo" "$T/repo-forged"
mkdir -p "$T/forge/conf"
printf 'Codename: stable\nSuite: stable\nArchitectures: amd64 arm64\nComponents: main\n' > "$T/forge/conf/distributions"
for file in "$T/forged"/*.deb; do
    reprepro -b "$T/forge" includedeb stable "$file" >/dev/null 2>&1
done
rm -rf "$T/repo-forged/apt/pool"
cp -a "$T/forge/pool" "$T/forge/db" "$T/repo-forged/apt/"
refused "the pool and the reprepro database of a third party" "$T/next" "$T/repo-forged" \
    "is not the one of the signed indexes"

cp -a "$T/repo" "$T/repo-removed"
rm "$T/repo-removed/$pool/fuzevpn-core_1.0.0-1_amd64.deb"
refused "a published package missing from the pool" "$T/rpm-only" "$T/repo-removed" \
    "is not the one of the signed indexes"

cp -a "$T/repo" "$T/repo-index"
printf '\nPackage: planted\nVersion: 1\nArchitecture: amd64\nFilename: pool/main/p/planted/planted_1_amd64.deb\nSize: 1\nSHA256: %064d\n' 0 \
    >> "$T/repo-index/$stable/main/binary-amd64/Packages"
refused "a tampered index" "$T/rpm-only" "$T/repo-index" "are not the ones InRelease signs"

cp -a "$T/repo" "$T/repo-added"
echo "planted" > "$T/repo-added/$stable/main/binary-amd64/Packages.xz"
refused "a file added to the indexes" "$T/rpm-only" "$T/repo-added" "are not the ones InRelease signs"

# Checksums written in InRelease outside the signed text, for a tampered
# index and its package: only the text the signature covers may count.
cp -a "$T/repo-index" "$T/repo-unsigned-text"
rm "$T/repo-unsigned-text/$stable/Release" "$T/repo-unsigned-text/$stable/Release.gpg"
{
    printf 'SHA256:\n %s 1 main/binary-amd64/Packages\n' \
        "$(sha256sum < "$T/repo-unsigned-text/$stable/main/binary-amd64/Packages" | cut -d' ' -f1)"
    cat "$T/repo/$stable/InRelease"
} > "$T/repo-unsigned-text/$stable/InRelease"
refused "checksums outside the signed text of InRelease" "$T/rpm-only" "$T/repo-unsigned-text" \
    "are not the ones InRelease signs"

cp -a "$T/repo" "$T/repo-release"
sed -i 's/^Label: FuzeVPN/Label: Tampered/' "$T/repo-release/$stable/Release"
refused "a tampered Release" "$T/rpm-only" "$T/repo-release" "bad signature"

cp -a "$T/repo-next" "$T/repo-earlier-release"
cp "$T/repo/$stable/Release" "$T/repo/$stable/Release.gpg" "$T/repo-earlier-release/$stable/"
refused "the signed Release of an earlier publication beside InRelease" "$T/rpm-only" "$T/repo-earlier-release" \
    "is not the text InRelease signs"

cp -a "$T/repo" "$T/repo-stray"
echo "planted" > "$T/repo-stray/$stable/planted"
refused "a file beside InRelease" "$T/rpm-only" "$T/repo-stray" "unexpected"

# Trees a publication signed before it checked what the storage held: the
# signature is genuine, the contents are not the project's.
make_deb "$T/foreign" foreign fuzevpn-extra 1.0 amd64
signed_tree "$T/repo-foreign" "$T/pkgs"/*.deb "$T/foreign"/*.deb
refused "a signed tree with a package the project does not publish" "$T/next" "$T/repo-foreign" "is not one of"

make_deb "$T/epoch" epoch fuzevpn-core 1:1.0.1 amd64
signed_tree "$T/repo-epoch" "$T/pkgs"/*.deb "$T/epoch"/*.deb
refused "a signed tree with an epoch, under the file name of the next version" "$T/next" "$T/repo-epoch" \
    "a version with an epoch"

# The same with the field written as APT also reads it, and a run that does
# not publish that package: only the check of the tree can refuse it.
make_deb "$T/epoch-lower" epoch-lower fuzevpn 1:0.1 amd64 "version:"
signed_tree "$T/repo-epoch-lower" "$T/pkgs"/*.deb "$T/epoch-lower"/*.deb
mkdir "$T/core-only"
cp "$T/next"/fuzevpn-core_*.deb "$T/core-only/"
refused "a signed tree with an epoch in a field written another way" "$T/core-only" "$T/repo-epoch-lower" \
    "a version with an epoch"

make_deb "$T/later" later fuzevpn-core 9.9.9 amd64
signed_tree "$T/repo-later" "$T/pkgs"/*.deb "$T/later"/*.deb
refused "a signed tree with a later version than the published one" "$T/next" "$T/repo-later" \
    "did not enter the APT index"

cp -a "$T/repo" "$T/repo-suite"
cp -a "$T/repo-suite/$stable" "$T/repo-suite/apt/dists/testing"
refused "another suite in the APT tree" "$T/rpm-only" "$T/repo-suite" "unexpected"

cp -a "$T/repo" "$T/repo3"
cp "$T/pkgs/fuzevpn-core-1.0.0-1.x86_64.rpm" "$T/repo3/rpm/x86_64/fuzevpn-core-0.9.0-1.x86_64.rpm"
refused "an unsigned package in the tree" "$T/pkgs" "$T/repo3" "bad or missing signature"

cp -a "$T/repo" "$T/repo-renamed"
cp "$T/repo/rpm/x86_64/fuzevpn-core-1.0.0-1.x86_64.rpm" "$T/repo-renamed/rpm/x86_64/fuzevpn-core-1.0.1-1.x86_64.rpm"
refused "an earlier signed package under the name of the next version" "$T/next" "$T/repo-renamed" \
    "is not named after its header"

cp -a "$T/repo" "$T/repo-architecture"
cp "$T/repo/rpm/aarch64/fuzevpn-core-1.0.0-1.aarch64.rpm" "$T/repo-architecture/rpm/x86_64/"
refused "a signed package in the directory of another architecture" "$T/next" "$T/repo-architecture" \
    "is not named after its header"

mkdir "$T/renamed-job"
cp "$T/next/fuzevpn-core-1.0.1-1.x86_64.rpm" "$T/renamed-job/fuzevpn-core-1.0.0-1.x86_64.rpm"
cp -a "$T/repo" "$T/repo-renamed-job"
refused "a package of the run under the name of a published one" "$T/renamed-job" "$T/repo-renamed-job" \
    "is not named after its header"

cp -a "$T/repo" "$T/repo-subdirectory"
mkdir "$T/repo-subdirectory/rpm/x86_64/extra"
cp "$T/pkgs/fuzevpn-core-1.0.0-1.x86_64.rpm" "$T/repo-subdirectory/rpm/x86_64/extra/"
refused "a package in a subdirectory of the DNF tree" "$T/next" "$T/repo-subdirectory" "unexpected"

cp -a "$T/repo" "$T/repo-hidden"
cp "$T/pkgs/fuzevpn-core-1.0.0-1.x86_64.rpm" "$T/repo-hidden/rpm/x86_64/.fuzevpn-core-1.0.0-1.x86_64.rpm"
refused "a hidden package in the DNF tree" "$T/next" "$T/repo-hidden" "unexpected"

cp -a "$T/repo" "$T/repo-directory"
cp -a "$T/repo-directory/rpm/x86_64" "$T/repo-directory/rpm/noarch"
refused "another directory in the DNF tree" "$T/next" "$T/repo-directory" "unexpected"

cp -a "$T/repo" "$T/repo4"
rm "$T/repo4/$stable/InRelease"
refused "an APT tree without InRelease" "$T/rpm-only" "$T/repo4" "InRelease is missing"

cp -a "$T/repo" "$T/repo5"
sed -i 's/^Label: FuzeVPN/Label: Tampered/' "$T/repo5/$stable/InRelease"
refused "a tampered InRelease" "$T/rpm-only" "$T/repo5" "bad signature"

cp -a "$T/repo" "$T/repo6"
gpg --batch --yes --local-user "$other" --clearsign --output "$T/repo6/$stable/InRelease" "$T/repo6/$stable/Release"
refused "an index signed by another key of the keyring" "$T/rpm-only" "$T/repo6" "bad signature"

cp -a "$T/repo" "$T/repo7"
refused "a signing key other than the shipped one" "$T/pkgs" "$T/repo7" "signing key is not in" GPG_KEY_ID="$other"

refused "a signing key this user does not have" "$T/pkgs" "$T/repo7" "signing key is not in" \
    GPG_KEY_ID=0000000000000000000000000000000000000000

# The project file keeps a copy of the key that has expired, while the
# keyring of this user holds the extended key: gpg signs, APT would refuse.
gpg --batch --quiet --passphrase '' --faked-system-time 20200101T000000 \
    --quick-gen-key "expired copy" rsa3072 sign 1d 2>/dev/null
expired=$(gpg --batch --list-secret-keys --with-colons "expired copy" 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
cp "$PROJECT_KEY" "$T/first-key.asc"
gpg --batch --armor --export "$expired" > "$PROJECT_KEY"
gpg --batch --quiet --quick-set-expire "$expired" 1d 2>/dev/null
refused "a project copy of the signing key that has expired" "$T/pkgs" "$T/repo-expired" "bad signature" \
    GPG_KEY_ID="$expired"
check "the expiry is announced" output_has "$T/refused.out" "has expired or expires within 60 days"
cp "$T/first-key.asc" "$PROJECT_KEY"

# A rotation of the repository key (docs/distribution.md): a version ships
# both keys, then the new key signs, then the earlier key leaves the file.
echo "== rotation: the new key signs, the project file holds both keys"
cp "$PROJECT_KEY" "$T/first-key.asc"
gpg --batch --armor --export "$GPG_KEY_ID" "$other" > "$PROJECT_KEY"
cp -a "$T/repo" "$T/repo-rotation"
publish "$T/out-rotation" "$T/next" "$T/repo-rotation" GPG_KEY_ID="$other"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out-rotation"
gpg --batch --yes --export --output "$T/new-key.gpg" "$other"
signed_by_new_key() { gpgv --keyring "$T/new-key.gpg" "$@" >/dev/null 2>&1; }
check "InRelease is signed by the new key" signed_by_new_key "$T/repo-rotation/$stable/InRelease"
check "the DNF metadata is signed by the new key" signed_by_new_key \
    "$T/repo-rotation/rpm/x86_64/repodata/repomd.xml.asc" "$T/repo-rotation/rpm/x86_64/repodata/repomd.xml"
check "the packages of the earlier key are kept" test "$(find "$T/repo-rotation/rpm" -name '*1.0.0-1*' | wc -l)" = 4

gpg --batch --armor --export "$other" > "$PROJECT_KEY"
refused "rotation: packages of the earlier key once it left the project file" "$T/next" "$T/repo-rotation" \
    "bad or missing signature" GPG_KEY_ID="$other"
cp "$T/first-key.asc" "$PROJECT_KEY"

# Packages of the run that the project does not publish, or with an epoch.
make_deb "$T/foreign-job" foreign-job fuzevpn-extra 1.0.1 amd64
cp -a "$T/repo" "$T/repo-foreign-job"
refused "a .deb of the run that the project does not publish" "$T/foreign-job" "$T/repo-foreign-job" \
    "fuzevpn-extra is not one of"

make_deb "$T/epoch-job" epoch-job fuzevpn-core 1:1.0.1 amd64
cp -a "$T/repo" "$T/repo-epoch-job"
refused "a .deb of the run with an epoch" "$T/epoch-job" "$T/repo-epoch-job" "has an epoch"

# job_rpm DIR NAME [EPOCH]: the x86_64 .rpm of NAME 1.0.1-1 in DIR.
job_rpm() {
    local out=$1 name=$2 epoch=${3:-} top="$T/rpm-job-$2-${3:-0}"
    mkdir -p "$top/SPECS" "$out"
    {
        printf 'Name: %s\nVersion: 1.0.1\nRelease: 1\n' "$name"
        [[ -z "$epoch" ]] || printf 'Epoch: %s\n' "$epoch"
        printf 'Summary: publication test\nLicense: MPL-2.0\n%%description\npublication test\n%%files\n'
    } > "$top/SPECS/test.spec"
    rpmbuild --quiet -bb --target x86_64 --define "_topdir $top" --define "debug_package %{nil}" \
        "$top/SPECS/test.spec" >/dev/null 2>&1 || return 1
    cp "$top/RPMS/x86_64/$name-1.0.1-1.x86_64.rpm" "$out/"
}
job_rpm "$T/foreign-rpm" fuzevpn-extra
cp -a "$T/repo" "$T/repo-foreign-rpm"
refused "an RPM of the run that the project does not publish" "$T/foreign-rpm" "$T/repo-foreign-rpm" \
    "is not named after its header"

job_rpm "$T/epoch-rpm" fuzevpn-core 1
cp -a "$T/repo" "$T/repo-epoch-rpm"
refused "an RPM of the run with an epoch" "$T/epoch-rpm" "$T/repo-epoch-rpm" "is not named after its header"

# A key of the project file that has been revoked.
gpg --batch --quiet --passphrase '' --quick-gen-key "revoked key" rsa3072 sign 1d 2>/dev/null
revoked=$(gpg --batch --list-secret-keys --with-colons "revoked key" 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
sed 's/^:-----/-----/' "$GNUPGHOME/openpgp-revocs.d/$revoked.rev" | gpg --batch --quiet --import 2>/dev/null
cp "$PROJECT_KEY" "$T/first-key.asc"
gpg --batch --armor --export "$GPG_KEY_ID" "$revoked" > "$PROJECT_KEY"
cp -a "$T/repo" "$T/repo-revoked"
refused "a revoked key in the project file" "$T/pkgs" "$T/repo-revoked" "revoked key"
cp "$T/first-key.asc" "$PROJECT_KEY"

# A rotation whose earlier key has expired since it signed the published
# tree: the publication signed by the new key must still read that tree.
echo "== rotation: the published tree is signed by an earlier key that has expired since"
gpg --batch --quiet --passphrase '' --faked-system-time 20200101T000000 \
    --quick-gen-key "earlier key" rsa3072 sign 1d 2>/dev/null
earlier=$(gpg --batch --list-secret-keys --with-colons "earlier key" 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
gpg --batch --armor --export "$earlier" "$GPG_KEY_ID" > "$PROJECT_KEY"
cp -a "$T/repo" "$T/repo-earlier-key"
gpg --batch --yes --faked-system-time 20200101T120000 --local-user "$earlier" --clearsign \
    --output "$T/repo-earlier-key/$stable/InRelease" "$T/repo-earlier-key/$stable/Release" 2>/dev/null
gpg --batch --yes --faked-system-time 20200101T120000 --local-user "$earlier" --detach-sign --armor \
    --output "$T/repo-earlier-key/$stable/Release.gpg" "$T/repo-earlier-key/$stable/Release" 2>/dev/null
publish "$T/out-earlier-key" "$T/next" "$T/repo-earlier-key"
status=$?
check "publication succeeds" test "$status" = 0 || tail -40 "$T/out-earlier-key"
cp "$T/first-key.asc" "$PROJECT_KEY"

echo "failures: $failures"
[[ "$failures" = 0 ]]
