#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Tests tools/publish-repos.sh with small generated packages, throwaway
# signing keys, the real reprepro, createrepo_c, rpm and gpg, and an rclone
# stub that records the uploads, and does them in a directory where a test
# needs a storage. Nothing leaves a temporary directory.
#
#   tools/test-publish-repos.sh
#
# Requirements: reprepro, dpkg-deb, apt-get, createrepo_c, rpm (rpmbuild, rpmsign,
# rpmkeys, rpmdb), gpg, gpgv, python3.
set -uo pipefail
# The sort order the expected lists are written in, and the messages of the
# tools in the language they are matched in.
export LC_ALL=C

ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
# The agent gpg starts for the throwaway keyring is stopped with it, so that
# no daemon outlives the test.
trap 'for home in "$T"/gnupg*; do gpgconf --homedir "$home" --kill all 2>/dev/null; done; rm -rf "$T"' EXIT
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
# With RCLONE_TREE, the directory that stands for r2:bucket, the stub does
# what rclone would there: copy (with --exclude and --filter), copyto, sync.
# With RCLONE_STOP_AFTER=N, the connection is lost after N commands.
cat > "$T/bin/rclone" <<'EOF'
#!/usr/bin/env python3
import os, re, shutil, sys

with open(os.environ["RCLONE_LOG"], "a+") as log:
    log.seek(0)
    if len(log.readlines()) >= int(os.environ.get("RCLONE_STOP_AFTER", "99")):
        sys.exit("rclone stub: connection lost")
    log.write(" ".join(sys.argv[1:]) + "\n")
storage = os.environ.get("RCLONE_TREE")
if not storage:
    sys.exit(0)
command, source, target = sys.argv[1:4]
target = storage + target[len("r2:bucket"):]
rules, options = [], iter(sys.argv[4:])
for option in options:
    if option == "--exclude":
        rules.append(("-", next(options)))
    elif option == "--filter":
        rules.append(tuple(next(options).split(" ", 1)))
    elif option == "--header-upload":
        next(options)
    elif option != "--checksum":
        sys.exit("rclone stub: unknown option " + option)

def wanted(path):
    for sign, glob in rules:
        text = "".join({"**": ".*", "*": "[^/]*"}.get(part, re.escape(part))
                       for part in re.split(r"(\*\*|\*)", glob.lstrip("/")))
        if re.search(("^" if glob.startswith("/") else "(^|/)") + text + "$", path):
            return sign == "+"
    return True

def files(tree):
    return {os.path.relpath(os.path.join(at, name), tree) for at, _, names in os.walk(tree) for name in names}

def put(origin, copy):
    os.makedirs(os.path.dirname(copy), exist_ok=True)
    shutil.copy2(origin, copy)

if command == "copyto":
    put(source, target)
elif command in ("copy", "sync"):
    for path in sorted(files(source)):
        if wanted(path):
            put(os.path.join(source, path), os.path.join(target, path))
    if command == "sync":
        for path in files(target) - files(source):
            os.remove(os.path.join(target, path))
else:
    sys.exit("rclone stub: unknown command " + command)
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
            local top="$T/rpm-$mark-$name-$rpm_arch" requires=''
            [[ "$name" != fuzevpn ]] || requires="Requires: fuzevpn-core = $version-1"
            mkdir -p "$top/SPECS"
            cat > "$top/SPECS/test.spec" <<EOF
Name: $name
Version: $version
Release: 1
Summary: publication test
License: MPL-2.0
$requires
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
indexed_debs() { sed -n 's|^Filename: .*/||p' "$1"/apt/dists/stable/main/binary-*/Packages | sort | tr '\n' ' '; }
indexed_rpms() { zcat "$1/rpm/$2"/repodata/*-primary.xml.gz | sed -n 's/.*<location href="\([^"]*\)".*/\1/p' | sort | tr '\n' ' '; }
pair_101="fuzevpn-core_1.0.1-1_amd64.deb fuzevpn-core_1.0.1-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb fuzevpn_1.0.1-1_arm64.deb "
pair_102=${pair_101//1.0.1/1.0.2}
pool_101_102=$(tr ' ' '\n' <<< "$pair_101$pair_102" | sed '/^$/d' | sort | tr '\n' ' ')
pool_100_101="fuzevpn-core_1.0.0-1_amd64.deb fuzevpn-core_1.0.0-1_arm64.deb fuzevpn-core_1.0.1-1_amd64.deb fuzevpn-core_1.0.1-1_arm64.deb fuzevpn_1.0.0-1_amd64.deb fuzevpn_1.0.0-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb fuzevpn_1.0.1-1_arm64.deb "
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
make_packages "$T/after" fourth 1.0.2 || built=0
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
check "the APT indexes name the new version only" test "$(indexed_debs "$T/repo-next")" = "$pair_101"
check "the APT pool also holds the version before" test "$(pool_of "$T/repo-next")" = "$pool_100_101"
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
check "the unchanged architecture stays in the indexes" test "$(indexed_debs "$T/repo-one")" = \
    "fuzevpn-core_1.0.0-1_arm64.deb fuzevpn-core_1.0.1-1_amd64.deb fuzevpn_1.0.0-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb "
check "and the pool keeps the version before of the other one" test "$(pool_of "$T/repo-one")" = \
    "fuzevpn-core_1.0.0-1_amd64.deb fuzevpn-core_1.0.0-1_arm64.deb fuzevpn-core_1.0.1-1_amd64.deb fuzevpn_1.0.0-1_amd64.deb fuzevpn_1.0.0-1_arm64.deb fuzevpn_1.0.1-1_amd64.deb "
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
check "the APT indexes name the new version only" test "$(indexed_debs "$T/repo-interrupted")" = "$pair_101"
check "the APT pool also holds the version before" test "$(pool_of "$T/repo-interrupted")" = "$pool_100_101"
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
check "the APT indexes name the new version only" test "$(indexed_debs "$T/repo-blank")" = "$pair_101"
check "the APT pool also holds the version before" test "$(pool_of "$T/repo-blank")" = "$pool_100_101"

# new_storage NAME [PACKAGES...]: an empty storage, then the publication of
# each directory of packages. to_storage OUTPUT PACKAGES [VAR=value...]: the
# publication as the workflow does it, from a download of the storage.
new_storage() {
    storage="$T/storage-$1"
    shift
    mkdir "$storage"
    local packages
    for packages in "$@"; do
        to_storage "$T/out-storage" "$packages" || { tail -20 "$T/out-storage"; return 1; }
    done
}
to_storage() {
    local output=$1 packages=$2
    shift 2
    rm -rf "$T/download"
    cp -a "$storage" "$T/download"
    publish "$output" "$packages" "$T/download" RCLONE_TREE="$storage" "$@"
}
stops() { # stops NAME MESSAGE COMMAND...
    local name=$1 message=$2
    shift 2
    "$@"
    check "$name" test "$?" != 0
    check "with \"$message\"" output_has "$2" "$message" || tail -15 "$2"
    check "nothing uploaded" nothing_uploaded
}

# client NAME APT_ARGUMENT...: apt-get for an empty installation of its own
# whose only source is the storage.
client() {
    local work="$T/client-$1"
    shift
    mkdir -p "$work/lists/partial" "$work/cache/archives/partial" "$work/empty"
    [[ -e "$work/status" ]] || : > "$work/status"
    echo "deb [arch=amd64 signed-by=$T/keyring.gpg] copy:$storage/apt stable main" > "$work/storage.list"
    apt-get -qq -o Dir::Etc::sourcelist="$work/storage.list" -o Dir::Etc::sourceparts="$work/empty" \
        -o Dir::State::status="$work/status" -o Dir::State::lists="$work/lists" -o Dir::Cache="$work/cache" \
        -o Dir::Etc::main="$work/empty/none" -o Dir::Etc::parts="$work/empty" \
        -o APT::Architecture=amd64 -o APT::Architectures::=amd64 -o APT::Sandbox::User= \
        -o Debug::NoLocking=1 "$@" > "$work/log" 2>&1
}
fetches() { # fetches CLIENT VERSION: a new download gives this version.
    rm -f "$T/client-$1"/cache/archives/*.deb
    client "$1" -y --download-only install fuzevpn || { cat "$T/client-$1/log"; return 1; }
    [[ "$(cd "$T/client-$1/cache/archives" && echo *.deb)" == "fuzevpn-core_$2-1_amd64.deb fuzevpn_$2-1_amd64.deb" ]]
}

# The packaged source on a system where i386 is enabled as well. The second
# client, without the Architectures line, shows that APT has a notice to give.
echo "== the packaged APT source on a system with a second architecture"
new_storage architectures "$T/pkgs"
notice="doesn't support architecture 'i386'"
for lines in all without; do
    work="$T/client-source-$lines"
    mkdir -p "$work/lists/partial" "$work/cache" "$work/sources" "$work/empty"
    : > "$work/status"
    sed "s|@REPO_URL@|copy:$storage|; s|@PKG_ARCH@|amd64|; s|^Signed-By: .*|Signed-By: $T/keyring.gpg|" \
        "$ROOT/packaging/repo/fuzevpn.sources.in" > "$work/sources/fuzevpn.sources"
    [[ "$lines" = all ]] || sed -i '/^Architectures:/d' "$work/sources/fuzevpn.sources"
    apt-get -o quiet=0 -o Dir::Etc::sourcelist="$work/empty/none" -o Dir::Etc::sourceparts="$work/sources" \
        -o Dir::State::status="$work/status" -o Dir::State::lists="$work/lists" -o Dir::Cache="$work/cache" \
        -o Dir::Etc::main="$work/empty/none" -o Dir::Etc::parts="$work/empty" \
        -o APT::Architecture=amd64 -o APT::Architectures::=amd64 -o APT::Architectures::=i386 \
        -o APT::Sandbox::User= -o Debug::NoLocking=1 update > "$work/log" 2>&1
    check "the lists are read ($lines lines)" test "$?" = 0 || cat "$work/log"
done
check "APT has nothing to say about i386" bash -c '! grep -Fq "$1" "$2"' _ "$notice" "$T/client-source-all/log"
check "and would without the Architectures line" grep -Fq "$notice" "$T/client-source-without/log"

echo "== a client whose lists name the version before"
new_storage client "$T/pkgs"
check "the client reads the lists of 1.0.0" client old update || cat "$T/client-old/log"
to_storage "$T/out-client" "$T/next"
check "publication of 1.0.1 succeeds" test "$?" = 0 || tail -40 "$T/out-client"
check "the client still downloads 1.0.0" fetches old 1.0.0
check "another one reads the lists of 1.0.1" client new update
check "and downloads 1.0.1" fetches new 1.0.1
check "the storage is the published tree" diff -r "$storage" "$T/download"
to_storage "$T/out-client" "$T/next"
check "the same publication again succeeds" test "$?" = 0 || tail -40 "$T/out-client"
check "and keeps the version before" test "$(pool_of "$storage")" = "$pool_100_101"
to_storage "$T/out-client" "$T/rpm-only"
check "a publication without .deb succeeds" test "$?" = 0 || tail -40 "$T/out-client"
check "and leaves the APT pool alone" test "$(pool_of "$storage")" = "$pool_100_101"
to_storage "$T/out-client" "$T/after"
check "publication of 1.0.2 succeeds" test "$?" = 0 || tail -40 "$T/out-client"
check "the version before the last is gone" test "$(pool_of "$storage")" = "$pool_101_102"
check "a client that read the lists of 1.0.1 still downloads it" fetches new 1.0.1

# At each step of the upload, the same publication can start again: at once,
# or once the APT tree is removed where the indexes were half sent
# (docs/distribution.md).
new_storage complete "$T/pkgs" "$T/next"
for sent in 1 2 3 5 6 9; do
    echo "== an upload interrupted after $sent command(s), then the same publication"
    storage="$T/storage-stopped-$sent"
    cp -a "$T/storage-complete" "$storage"
    to_storage "$T/out-stopped" "$T/after" RCLONE_STOP_AFTER="$sent"
    check "the publication fails" test "$?" != 0
    case "$sent" in
        2|3)
            # InRelease is not the one of the indexes, or Release not the
            # one of InRelease.
            stops "the next one refuses the half-sent indexes" "InRelease signs" \
                to_storage "$T/out-stopped" "$T/after"
            rm -rf "$storage/apt"
            wanted="$pair_102"
            ;;
        *) wanted="$pool_101_102" ;;
    esac
    to_storage "$T/out-stopped" "$T/after"
    check "the same publication again succeeds" test "$?" = 0 || tail -40 "$T/out-stopped"
    check "the pool is the one of a complete upload" test "$(pool_of "$storage")" = "$wanted"
    check "the storage is the published tree" diff -r "$storage" "$T/download"
done

echo "== an upload interrupted after the packages, of a version then abandoned"
new_storage abandoned "$T/pkgs"
to_storage "$T/out-abandoned" "$T/next" RCLONE_STOP_AFTER=1
check "the publication fails" test "$?" != 0
stops "the next version refuses the .deb files of the abandoned one" "is not the one of the signed indexes" \
    to_storage "$T/out-abandoned" "$T/after"
check "and names them" output_has "$T/out-abandoned" "> .*pool/main/f/fuzevpn/fuzevpn_1.0.1-1_amd64.deb"
rm "$storage"/apt/pool/main/f/*/*_1.0.1-1_*.deb
stops "then it refuses the RPM files" "are in no index and are not packages of this run" \
    to_storage "$T/out-abandoned" "$T/after"
check "and names them" output_has "$T/out-abandoned" "^fuzevpn-core-1.0.1-1.*.rpm$"
cp -a "$storage" "$T/storage-resumed"
rm "$storage"/rpm/*/*-1.0.1-1.*.rpm
to_storage "$T/out-abandoned" "$T/after"
check "once both are deleted, the next version is published" test "$?" = 0 || tail -40 "$T/out-abandoned"
check "without the abandoned one" test "$(indexed_rpms "$storage" x86_64)" = \
    "fuzevpn-1.0.0-1.x86_64.rpm fuzevpn-1.0.2-1.x86_64.rpm fuzevpn-core-1.0.0-1.x86_64.rpm fuzevpn-core-1.0.2-1.x86_64.rpm "
storage="$T/storage-resumed"
to_storage "$T/out-abandoned" "$T/next"
check "the abandoned version itself can still be published" test "$?" = 0 || tail -40 "$T/out-abandoned"

cp -a "$T/repo-next" "$T/repo-no-metadata"
rm -r "$T/repo-no-metadata/rpm/x86_64/repodata"
refused "packages in a DNF tree without metadata" "$T/after" "$T/repo-no-metadata" "are in no index"

echo "== DNF: the interface and the service it needs"
for arch in x86_64 aarch64; do
    mkdir "$T/core-rpm-$arch" "$T/gui-rpm-$arch"
    cp "$T/next/fuzevpn-core-1.0.1-1.$arch.rpm" "$T/core-rpm-$arch/"
    cp "$T/next/fuzevpn-1.0.1-1.$arch.rpm" "$T/gui-rpm-$arch/"
    cp -a "$T/repo" "$T/rpm-paired-$arch"
    refused "an update of the service alone would not install beside the interface ($arch)" \
        "$T/core-rpm-$arch" "$T/rpm-paired-$arch" "fuzevpn ($arch) needs an exact fuzevpn-core dependency"
    check "the old DNF tree is intact ($arch)" diff -r "$T/repo/rpm" "$T/rpm-paired-$arch/rpm"
    refused "an interface without its service ($arch)" "$T/gui-rpm-$arch" "$T/rpm-paired-$arch" \
        "fuzevpn ($arch) needs an exact fuzevpn-core dependency"
    publish "$T/out-server-rpm" "$T/core-rpm-$arch" "$T/server-rpm-$arch"
    check "a repository of the service alone is accepted ($arch)" test "$?" = 0 || tail -20 "$T/out-server-rpm"
done

# A right to write to the storage must not be worth a signature.

# The list of the kept packages opens the pool to the files it names: only
# with the signature of the project, for these very contents.
kept="apt/kept-packages.asc"
cp -a "$T/repo-next" "$T/repo-kept-altered"
cp "$T/rebuilt/fuzevpn-core_1.0.0-1_amd64.deb" "$T/repo-kept-altered/apt/pool/main/f/fuzevpn-core/"
refused "a kept package replaced in the pool" "$T/after" "$T/repo-kept-altered" "is not the one of the signed indexes"

cp -a "$T/repo-next" "$T/repo-kept-forged"
cp "$T/after/fuzevpn-core_1.0.2-1_amd64.deb" "$T/repo-kept-forged/apt/pool/main/f/fuzevpn-core/"
{
    gpgv --keyring "$T/keyring.gpg" --output - "$T/repo-next/$kept" 2>/dev/null
    (cd "$T/repo-kept-forged/apt" && sha256sum pool/main/f/fuzevpn-core/fuzevpn-core_1.0.2-1_amd64.deb)
} > "$T/kept.txt"
gpg --batch --yes --local-user "$other" --clearsign --output "$T/repo-kept-forged/$kept" "$T/kept.txt"
refused "a list of kept packages signed by another key" "$T/rpm-only" "$T/repo-kept-forged" "bad signature"

cp -a "$T/repo-next" "$T/repo-kept-other"
cp "$T/repo-next/apt/dists/stable/InRelease" "$T/repo-kept-other/$kept"
refused "another signed text in the place of the list" "$T/rpm-only" "$T/repo-kept-other" "is not a list of kept packages"

cp -a "$T/repo-next" "$T/repo-kept-lost"
rm "$T/repo-kept-lost/$kept"
refused "kept packages without their list" "$T/rpm-only" "$T/repo-kept-lost" "is not the one of the signed indexes"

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
check "the expiry is announced" output_has "$T/refused.out" "has expired or expires within 18 months"

# The key has been extended, in the project file as well, but the publication
# still has the private key exported before.
gpg --batch --quiet --passphrase '' --faked-system-time 20200101T000000 \
    --quick-gen-key "extended key" rsa3072 sign 1d 2>/dev/null
extended=$(gpg --batch --list-secret-keys --with-colons "extended key" 2>/dev/null | awk -F: '/^fpr/ {print $10; exit}')
mkdir -m 700 "$T/gnupg-secret"
gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys "$extended" 2>/dev/null |
    gpg --homedir "$T/gnupg-secret" --batch --quiet --import 2>/dev/null
gpg --batch --quiet --quick-set-expire "$extended" 5y 2>/dev/null
gpg --batch --armor --export "$extended" > "$PROJECT_KEY"
refused "the private key exported before its extension" "$T/pkgs" "$T/repo-extended" "REPO_SIGNING_KEY" \
    GPG_KEY_ID="$extended" GNUPGHOME="$T/gnupg-secret"
check "nothing was written" test ! -e "$T/repo-extended/apt"
publish "$T/out-extended" "$T/pkgs" "$T/repo-extended" GPG_KEY_ID="$extended"
check "the one exported after it signs" test "$?" = 0 || tail -20 "$T/out-extended"
check "an expiry in five years is not announced" bash -c "! grep -q 'has expired or expires' '$T/out-extended'"
gpgconf --homedir "$T/gnupg-secret" --kill all 2>/dev/null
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
