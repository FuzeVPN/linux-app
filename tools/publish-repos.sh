#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Adds one build per package, architecture and format to the signed APT
# and DNF repositories, checks the GUI's exact dependency on the core,
# verifies every signature with the public key shipped in the packages, then
# optionally prepares the files of a release page and uploads the
# repository tree.
#
#   tools/publish-repos.sh PACKAGES_DIR REPO_DIR
#
# REPO_DIR is a local copy of the published tree (download it first, e.g.
# `rclone sync r2:fuzevpn-repo REPO_DIR`, so earlier versions are kept):
#   REPO_DIR/apt/   APT repository: dists/stable/..., pool/..., and
#                   kept-packages.asc (see below)
#   REPO_DIR/rpm/x86_64/, REPO_DIR/rpm/aarch64/   createrepo_c repositories
#   REPO_DIR/fuzevpn-archive-keyring.asc         public key for users
#
# The downloaded tree is not trusted: a right to write to the storage must
# not be worth a signature. Before anything is added or signed, the script
# checks that the tree is the one that was signed, and stops otherwise:
#   - APT: the signature of InRelease, the indexes against the checksums it
#     signs, and every file of the pool against the checksums of those
#     indexes or of kept-packages.asc;
#   - DNF: every package is signed by the repository key and named after
#     the name, version, release and architecture of its header; before new
#     metadata is made, it is also named by the metadata found or by
#     PACKAGES_DIR.
# One difference is expected and only set aside: a file of the pool that no
# index names yet and that is, byte for byte, a package of PACKAGES_DIR (an
# upload that stopped after the packages).
#
# The APT indexes hold one version of each package. The pool keeps the one
# before as well, until the next publication, for the clients whose lists
# still name it. kept-packages.asc is the signed list of the files that no
# index names any more and that the storage may still hold: the kept ones,
# and those this publication removes at the end of its upload.
# Nothing else of the tree is used: the reprepro database is built again
# from the verified pool and the DNF metadata from the verified packages (a
# database, a configuration or metadata found in the tree are dropped). In
# the end every package of the APT indexes is either one that was signed
# before or one of PACKAGES_DIR, and every package of PACKAGES_DIR is the
# version its index holds. Only the packages of PUBLISHED_PACKAGES, without
# an epoch, may be in the tree.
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
# One sort order for sort, comm and diff, and the messages rpmkeys is
# matched against.
export LC_ALL=C

if [[ $# -ne 2 ]]; then
    echo "usage: $0 PACKAGES_DIR REPO_DIR" >&2
    exit 2
fi
PACKAGES=$(cd "$1" && pwd)
REPO=$(mkdir -p "$2" && cd "$2" && pwd)
: "${GPG_KEY_ID:?set GPG_KEY_ID to the fingerprint of the repository signing key}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROJECT_KEY="$ROOT/packaging/repo/fuzevpn-archive-keyring.asc"
# The packages of this repository (packaging/nfpm-*.yaml). A tree that holds
# another one, even signed, is refused: a signature given before the tree
# was checked proves nothing about what entered it.
PUBLISHED_PACKAGES="fuzevpn-core fuzevpn"

fail() {
    echo "error: $*" >&2
    exit 1
}

# published_package NAME: NAME is one of PUBLISHED_PACKAGES.
published_package() {
    [[ -n "$1" && "$1" != *[[:space:]]* && " $PUBLISHED_PACKAGES " == *" $1 "* ]]
}

shopt -s nullglob
debs=("$PACKAGES"/*.deb)
rpms=("$PACKAGES"/*.rpm)
if [[ ${#debs[@]} -eq 0 && ${#rpms[@]} -eq 0 ]]; then
    fail "no package in $PACKAGES"
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
: > "$WORK/job.debs"
if [[ ${#debs[@]} -gt 0 ]]; then
    sha256sum -- "${debs[@]}" | cut -d' ' -f1 | sort -u > "$WORK/job.debs"
fi

if [[ -n "${RELEASE_DIR:-}" ]]; then
    RELEASE_DIR=$(mkdir -p "$RELEASE_DIR" && cd "$RELEASE_DIR" && pwd)
    if [[ -n "$(ls -A "$RELEASE_DIR")" ]]; then
        fail "RELEASE_DIR $RELEASE_DIR is not empty"
    fi
fi

echo "==> Public key"
gpg --batch --armor --export "$GPG_KEY_ID" > "$WORK/signing-key.asc" || true
fingerprints() {
    { gpg --batch --show-keys --with-colons "$1" 2>/dev/null || true; } | awk -F: '/^fpr/ {print $10}' | sort -u
}
# The project file holds the signing key, and during a rotation the other
# key as well (docs/distribution.md): installed packages trust every key of
# that file, and so does every check below.
signing=$(fingerprints "$WORK/signing-key.asc")
if [[ -z "$signing" || -n "$(comm -23 <(echo "$signing") <(fingerprints "$PROJECT_KEY"))" ]]; then
    echo "error: the signing key is not in packaging/repo/fuzevpn-archive-keyring.asc;" >&2
    echo "       installed packages would reject this repository." >&2
    exit 1
fi
project_keys=$({ gpg --batch --show-keys --with-colons "$PROJECT_KEY" 2>/dev/null || true; } | awk -F: '$1 == "pub"')
revoked=$(awk -F: '$2 == "r" {print $5}' <<< "$project_keys")
[[ -z "$revoked" ]] || fail "revoked key in packaging/repo/fuzevpn-archive-keyring.asc: $revoked"
expiring=$(awk -F: -v soon="$(($(date +%s) + 548 * 86400))" '$7 != "" && $7 < soon {print $5}' <<< "$project_keys")
if [[ -n "$expiring" ]]; then
    # APT refuses a repository signed by an expired key: the copy of the
    # packages is the one that counts, not the keyring of this user. dnf 4
    # keeps the first copy it imported, so an extension does not reach it.
    echo "warning: key $(echo $expiring) of packaging/repo/fuzevpn-archive-keyring.asc has expired or expires within 18 months:" >&2
    echo "         start the rotation to a new key a year before the expiry (docs/distribution.md)" >&2
fi
# The fingerprints above are the same before and after an extension: a
# private key exported before it still has the earlier expiry.
if ! output=$(gpg --batch --local-user "$GPG_KEY_ID" --clearsign --output "$WORK/trial.asc" 2>&1 <<< trial); then
    echo "$output" >&2
    fail "the private key of this keyring cannot sign. If it has been extended, export it again" \
        "and replace the secret REPO_SIGNING_KEY of the publish job (docs/distribution.md)"
fi

# Every check uses the public key shipped in the packages, never the keyring
# of this user, and stops the publication on failure.
gpg --batch --yes --dearmor --output "$WORK/keyring.gpg" "$PROJECT_KEY"
# verify_signature [--downloaded] GPGV_ARGUMENTS: a good signature by a key
# of the project file that is neither expired nor revoked, as APT requires
# (gpgv alone returns 0 for both). --downloaded accepts an expired key: a
# tree signed before the expiry must stay readable for the publication that
# repairs it.
verify_signature() {
    local output refused='BADSIG|ERRSIG|NO_PUBKEY|EXPSIG|REVKEYSIG|EXPKEYSIG'
    if [[ "${1:-}" == --downloaded ]]; then
        shift
        refused='BADSIG|ERRSIG|NO_PUBKEY|EXPSIG|REVKEYSIG'
    fi
    if ! output=$(gpgv --status-fd 1 --keyring "$WORK/keyring.gpg" "$@" 2>&1) ||
        ! grep -qE '^\[GNUPG:\] (GOODSIG|EXPKEYSIG) ' <<< "$output" ||
        grep -qE "^\[GNUPG:\] ($refused) " <<< "$output"; then
        echo "$output" >&2
        return 1
    fi
}
# A private rpm database holding only the project key (rpm 4.20 and later
# would otherwise use a key store outside --dbpath).
mkdir -m 700 "$WORK/rpmdb"
rpm_private=(--dbpath "$WORK/rpmdb" --define "_keyring rpmdb")
rpmdb "${rpm_private[@]}" --initdb
rpmkeys "${rpm_private[@]}" --import "$PROJECT_KEY"

# has_apt_tree: REPO holds an APT repository, or what is left of one.
has_apt_tree() {
    [[ -d "$REPO/apt" && -n "$(cd "$REPO/apt" && find . -mindepth 1 ! -path './conf' ! -path './conf/*' -print -quit)" ]]
}

# pool_sums APT: one "sha256  pool/..." line for each file of the pool.
pool_sums() {
    if [[ -d "$1/pool" ]]; then
        (cd "$1" && find pool -type f -print0 | sort -z | xargs -0 -r sha256sum --) | sort
    fi
}

# drop_job_packages APT: reads "sha256  pool/..." lines and removes from APT
# the files that are, byte for byte, a package of this run. An upload that
# stopped after the packages and before the indexes leaves them in the
# pool, and the same run must be able to start again.
drop_job_packages() {
    local apt=$1 line hash path
    while IFS= read -r line; do
        # Split by hand: read would drop blanks that end a file name. A
        # line that starts with a backslash is a name sha256sum escaped.
        hash=${line%%  *}
        path=${line#*  }
        if [[ "$hash" != \\* ]] && grep -Fqx -- "$hash" "$WORK/job.debs" && [[ -f "$apt/$path" ]]; then
            echo "warning: $path is a package of this run that no index names (an interrupted upload?): ignored" >&2
            rm -f -- "$apt/$path"
        fi
    done
}

# First line of kept-packages.asc: no other text this key signs has it.
KEPT_TITLE="Packages of the FuzeVPN APT pool that the indexes no longer name"

# verify_apt_tree APT LIST [downloaded]: stops unless the repository in APT
# is the one its InRelease signs, then writes to LIST one "sha256  pool/..."
# line for each package of the signed indexes, and to $WORK/pool.kept one
# for each file of the pool that only kept-packages.asc names. Only signed
# text is read: nothing of apt/db or apt/conf. "downloaded" is for the tree
# as it came from the storage (see verify_signature and the pool below).
verify_apt_tree() {
    local apt=$1 list=$2 dists="$1/dists/stable" other arch packages status
    local downloaded=()
    if [[ "${3:-}" == downloaded ]]; then
        downloaded=(--downloaded)
    fi
    : > "$WORK/pool.kept"
    other=$(find "$apt" ! -type f ! -type d -print -quit)
    [[ -z "$other" ]] || fail "$other is neither a file nor a directory"
    other=$(cd "$apt" && find . -mindepth 1 \
        ! -path './db' ! -path './db/*' ! -path './conf' ! -path './conf/*' \
        ! -path './pool' ! -path './pool/*' ! -path './kept-packages.asc' \
        ! -path './dists' ! -path './dists/stable' ! -path './dists/stable/*' -print -quit)
    [[ -z "$other" ]] || fail "unexpected $apt/${other#./}"
    if [[ ${#downloaded[@]} -gt 0 && ! -e "$apt/dists" ]]; then
        # The first publication into this storage stopped after the
        # packages: nothing was signed yet, and only packages of this run
        # may be left.
        drop_job_packages "$apt" < <(pool_sums "$apt")
        if [[ -z "$(cd "$apt" && find . -type f ! -path './db/*' ! -path './conf/*' -print -quit)" ]]; then
            : > "$list"
            return 0
        fi
    fi
    [[ -f "$dists/InRelease" ]] || fail "$dists/InRelease is missing"
    other=$(cd "$dists" && find . -mindepth 1 -maxdepth 1 -type f \
        ! -name InRelease ! -name Release ! -name Release.gpg -print -quit)
    [[ -z "$other" ]] || fail "unexpected $dists/${other#./}"

    # The text gpgv writes is what the signature covers: an InRelease file
    # may hold more than that.
    rm -f "$WORK/Release.signed"
    verify_signature "${downloaded[@]}" --output "$WORK/Release.signed" "$dists/InRelease" ||
        fail "bad signature: $dists/InRelease"
    if [[ -e "$dists/Release" || -e "$dists/Release.gpg" ]]; then
        verify_signature "${downloaded[@]}" "$dists/Release.gpg" "$dists/Release" ||
            fail "bad signature: $dists/Release.gpg"
        cmp -s "$dists/Release" "$WORK/Release.signed" || fail "$dists/Release is not the text InRelease signs"
    fi

    # The indexes: every file under a component is named by the signed
    # text, with this checksum.
    awk '/^SHA256:/ {inside = 1; next} /^[^ ]/ {inside = 0} inside && NF == 3 {print $1 "  " $3}' \
        "$WORK/Release.signed" | sort > "$WORK/indexes.signed"
    (cd "$dists" && find . -mindepth 2 -type f -printf '%P\0' | sort -z | xargs -0 -r sha256sum --) |
        sort > "$WORK/indexes.found"
    other=$(comm -13 "$WORK/indexes.signed" "$WORK/indexes.found")
    if [[ -n "$other" ]]; then
        echo "$other" >&2
        fail "these files of $dists are not the ones InRelease signs"
    fi

    # The packages those indexes name.
    : > "$WORK/pool.named"
    for arch in amd64 arm64; do
        packages="$dists/main/binary-$arch/Packages"
        [[ -f "$packages" ]] || fail "$packages is missing"
        status=0
        awk -v names="$PUBLISHED_PACKAGES" '
            BEGIN {count = split(names, known, " ")}
            function stanza(    i, found) {
                if (lines > 0) {
                    for (i = 1; i <= count; i++) if (package == known[i]) found = 1
                    if (!found || packages != 1 || versions != 1 || index(version, ":") > 0) foreign = 1
                    if (file == "" || hash == "" || files != 1 || hashes != 1 || folded) bad = 1
                    else print hash "  " file
                }
                package = ""; version = ""; file = ""; hash = ""; lines = 0
                packages = 0; versions = 0; files = 0; hashes = 0; folded = 0; field = ""
            }
            /^$/ {stanza(); next}
            {lines++}
            # A continuation line belongs to the field above it.
            /^[ \t]/ {
                if (field == "package" || field == "version" || field == "filename" || field == "sha256") folded = 1
                next
            }
            # Field names as APT reads them: in any case, with blanks before
            # or after the colon, and the last of two. Each of these four is
            # wanted once, on one line.
            {
                field = tolower($0); sub(/[ \t]*:.*/, "", field)
                value = $0; sub(/^[^:]*:[ \t]*/, "", value); sub(/[ \t]+$/, "", value)
            }
            field == "package" {package = value; packages++}
            field == "version" {version = value; versions++}
            field == "filename" {file = value; files++}
            field == "sha256" {hash = value; hashes++}
            END {stanza(); exit (bad ? 1 : (foreign ? 2 : 0))}
        ' "$packages" >> "$WORK/pool.named" || status=$?
        case "$status" in
            0) ;;
            2) fail "$packages names a package that is not one of $PUBLISHED_PACKAGES, or a version with an epoch" ;;
            *) fail "$packages names a package without one Filename and one SHA256" ;;
        esac
    done
    sort -u "$WORK/pool.named" > "$list"
    other=$(grep -vE '^[0-9a-f]{64}  pool/[A-Za-z0-9._+~/-]+\.deb$' "$list" || true)
    if [[ -n "$other" ]]; then
        echo "$other" >&2
        fail "unexpected package entries in the indexes of $dists"
    fi

    # The pool: those packages with those checksums, the ones of the list of
    # kept packages, which may also be gone, and nothing else.
    pool_sums "$apt" > "$WORK/pool.found"
    if [[ -e "$apt/kept-packages.asc" ]]; then
        rm -f "$WORK/kept.signed"
        verify_signature "${downloaded[@]}" --output "$WORK/kept.signed" "$apt/kept-packages.asc" ||
            fail "bad signature: $apt/kept-packages.asc"
        [[ "$(head -n 1 "$WORK/kept.signed")" == "$KEPT_TITLE" ]] &&
            ! tail -n +2 "$WORK/kept.signed" | grep -qvE '^[0-9a-f]{64}  pool/[A-Za-z0-9._+~/-]+\.deb$' ||
            fail "$apt/kept-packages.asc is not a list of kept packages"
        tail -n +2 "$WORK/kept.signed" | sort -u | comm -12 - "$WORK/pool.found" |
            comm -23 - "$list" > "$WORK/pool.kept"
        comm -23 "$WORK/pool.found" "$WORK/pool.kept" > "$WORK/pool.rest"
        mv "$WORK/pool.rest" "$WORK/pool.found"
    fi
    if [[ ${#downloaded[@]} -gt 0 ]]; then
        drop_job_packages "$apt" < <(comm -13 "$list" "$WORK/pool.found")
        pool_sums "$apt" | comm -23 - "$WORK/pool.kept" > "$WORK/pool.found"
    fi
    if ! other=$(diff "$list" "$WORK/pool.found"); then
        echo "$other" >&2
        fail "the pool of $apt is not the one of the signed indexes (<: signed, >: found)"
    fi
}

# rpm_name FILE: the file name its header gives this package, or nothing
# when it is not one of PUBLISHED_PACKAGES or has an epoch (the file name
# has none: two versions would share it).
rpm_name() {
    local name
    name=$(rpm "${rpm_private[@]}" --nosignature -qp --queryformat '%{NAME} %{EPOCH}' "$1" 2>/dev/null || true)
    [[ "$name" == *" (none)" ]] && published_package "${name% (none)}" || return 0
    rpm "${rpm_private[@]}" --nosignature -qp \
        --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$1" 2>/dev/null || true
}

# Check the entire batch before importing anything. File names alone do
# not identify a .deb. Two builds of one package would otherwise both be
# released even though reprepro keeps only the newer one.
declare -A deb_jobs=() deb_versions=() rpm_jobs=()
expected_files=()
for deb in "${debs[@]}"; do
    name=$(dpkg-deb --field "$deb" Package)
    version=$(dpkg-deb --field "$deb" Version)
    arch=$(dpkg-deb --field "$deb" Architecture)
    published_package "$name" || fail "$deb: $name is not one of $PUBLISHED_PACKAGES"
    [[ "$arch" == amd64 || "$arch" == arm64 ]] || fail "unknown architecture: $deb"
    # reprepro drops the epoch from file names: two versions would share one file.
    [[ "$version" != *:* ]] || fail "$deb: version $version has an epoch"
    [[ -z "${deb_jobs[$name:$arch]:-}" ]] || fail "multiple .deb files for $name ($arch)"
    deb_jobs[$name:$arch]=$deb
    deb_versions[$name:$arch]=$version
    expected_files+=("${name}_${version}_${arch}.deb")
done
for rpm_file in "${rpms[@]}"; do
    case "$rpm_file" in
        *.x86_64.rpm) arch=x86_64 ;;
        *.aarch64.rpm) arch=aarch64 ;;
        *) fail "unknown architecture: $rpm_file" ;;
    esac
    [[ "$(rpm_name "$rpm_file")" == "$(basename "$rpm_file")" ]] || fail "$rpm_file is not named after its header, or is not one of $PUBLISHED_PACKAGES without an epoch"
    name=$(rpm "${rpm_private[@]}" --nosignature -qp --queryformat '%{NAME}' "$rpm_file")
    [[ -z "${rpm_jobs[$name:$arch]:-}" ]] || fail "multiple .rpm files for $name ($arch)"
    rpm_jobs[$name:$arch]=$rpm_file
    expected_files+=("${rpm_file##*/}")
done
release_files=()

# verify_rpm_tree: stops unless REPO/rpm holds only, for each known
# architecture, packages of PUBLISHED_PACKAGES signed by the project key and
# named after their header (an older signed package under the name of a new
# version would otherwise be kept in its place), and the metadata directory.
# Packages anywhere else would enter the signed metadata.
verify_rpm_tree() {
    local other entry directory arch rpm_file output
    [[ -d "$REPO/rpm" ]] || return 0
    other=$(find "$REPO/rpm" ! -type f ! -type d -print -quit)
    [[ -z "$other" ]] || fail "$other is neither a file nor a directory"
    while IFS= read -r -d '' entry; do
        case "$entry" in
            x86_64|aarch64)
                [[ -d "$REPO/rpm/$entry" ]] || fail "unexpected $REPO/rpm/$entry" ;;
            x86_64/repodata|aarch64/repodata|x86_64/repodata/*|aarch64/repodata/*) ;;
            x86_64/*/*|aarch64/*/*)
                fail "unexpected $REPO/rpm/$entry" ;;
            x86_64/*.rpm|aarch64/*.rpm)
                [[ -f "$REPO/rpm/$entry" && "${entry#*/}" =~ ^[A-Za-z0-9][A-Za-z0-9._+~-]*$ ]] ||
                    fail "unexpected $REPO/rpm/$entry" ;;
            *)
                fail "unexpected $REPO/rpm/$entry" ;;
        esac
    done < <(cd "$REPO/rpm" && find . -mindepth 1 -printf '%P\0')
    for directory in "$REPO"/rpm/*/; do
        directory=${directory%/}
        arch=$(basename "$directory")
        for rpm_file in "$directory"/*.rpm; do
            # An unsigned package only reports "digests OK", with status 0.
            # The report is read without the path it repeats.
            if ! output=$(rpmkeys "${rpm_private[@]}" --checksig "$rpm_file" 2>&1) ||
                [[ "${output//"$rpm_file"/}" != *"signatures OK"* ]]; then
                echo "$output" >&2
                fail "bad or missing signature: $rpm_file"
            fi
            [[ "$(rpm_name "$rpm_file")" == "$(basename "$rpm_file")" && "$rpm_file" == *".$arch.rpm" ]] ||
                fail "$rpm_file is not named after its header, or is not one of $PUBLISHED_PACKAGES without an epoch"
        done
    done
}

# indexed_rpms DIRECTORY: the file names the DNF metadata of DIRECTORY gives
# its packages, one per line. Metadata that is not the signed one is read
# with a warning: an upload that stopped between the two signed files leaves
# such a pair, and it only decides which packages are refused (each of them
# is signed, and the new metadata comes from the packages).
indexed_rpms() {
    local repodata="$1/repodata" primary='' sum='' files=()
    if [[ -f "$repodata/repomd.xml" ]]; then
        read -r sum primary < <(awk '
            /<data type="primary">/ {inside = 1}
            inside && /<checksum type="sha256">/ {sum = $0; gsub(/.*<checksum type="sha256">|<\/checksum>.*/, "", sum)}
            inside && /<location href="/ {href = $0; gsub(/.*<location href="repodata\/|".*/, "", href)}
            inside && /<\/data>/ {print sum, href; exit}
        ' "$repodata/repomd.xml") || true
    fi
    if [[ -n "$primary" && "$primary" != */* && -f "$repodata/$primary" ]]; then
        files=("$repodata/$primary")
    else
        files=("$repodata"/*-primary.xml.gz)
    fi
    [[ ${#files[@]} -gt 0 ]] || return 0
    if [[ "${files[0]}" != "$repodata/$primary" ||
        "$(sha256sum < "${files[0]}" | cut -d' ' -f1)" != "$sum" ]] ||
        ! verify_signature --downloaded "$repodata/repomd.xml.asc" "$repodata/repomd.xml" 2>/dev/null; then
        echo "warning: the metadata of $1 is not the signed one (an interrupted upload?): made again from the packages" >&2
    fi
    { zcat -- "${files[@]}" 2>/dev/null || true; } |
        sed -n 's/.*<location href="\([^"]*\)".*/\1/p' | sort -u
}

# verify_rpm_index: stops when a package of the DNF tree is neither named by
# the metadata found with it nor one of this run. An upload that stopped
# after the packages leaves such files, and the metadata made from the
# packages would publish that version, even abandoned since.
verify_rpm_index() {
    local directory arch rpm_file unknown
    for directory in "$REPO"/rpm/*/; do
        directory=${directory%/}
        arch=$(basename "$directory")
        {
            indexed_rpms "$directory"
            for rpm_file in "${rpms[@]}"; do basename "$rpm_file"; done
        } | sort -u > "$WORK/rpm.known"
        unknown=$(for rpm_file in "$directory"/*.rpm; do basename "$rpm_file"; done |
            sort | comm -23 - "$WORK/rpm.known")
        if [[ -n "$unknown" ]]; then
            echo "$unknown" >&2
            fail "these files of $directory are in no index and are not packages of this run" \
                "(an upload interrupted, then abandoned?)"
        fi
    done
}

echo "==> Verification of the downloaded tree"
: > "$WORK/apt.signed"
: > "$WORK/apt.kept"
if has_apt_tree; then
    verify_apt_tree "$REPO/apt" "$WORK/apt.signed" downloaded
    cp "$WORK/pool.kept" "$WORK/apt.kept"
    echo "APT: the indexes and the $(cat "$WORK/apt.signed" "$WORK/apt.kept" | wc -l) package(s) of the pool are the signed ones"
fi
verify_rpm_tree
[[ ${#rpms[@]} -eq 0 ]] || verify_rpm_index
# The state reprepro left in the tree of earlier publications: never read,
# and removed from the storage by the upload.
rm -rf "$REPO/apt/db" "$REPO/apt/conf"

REPO_URL=${REPO_URL:-https://repo.fuzevpn.com}
echo "==> DNF source file for manual installation ($REPO_URL)"
sed "s|@REPO_URL@|$REPO_URL|g" "$ROOT/packaging/repo/fuzevpn.repo.in" > "$REPO/fuzevpn.repo"
# The published key is the project file itself, byte for byte: the manual
# APT instructions dearmor it to the keyring that fuzevpn-core ships as a
# conffile. An export from this keyring differs as soon as it holds other
# signatures (an extended expiry, a certification), and dpkg would then ask
# about the conffile.
cp "$PROJECT_KEY" "$REPO/fuzevpn-archive-keyring.asc"

# The APT repository is built in a directory of its own, from the verified
# pool and the packages of this run, and replaces the downloaded one only
# when it is complete.
APT_BUILD="$WORK/apt"

# pooled_deb prints the file of the new APT pool that holds this package,
# or nothing.
pooled_deb() {
    local name=$1 version=$2 arch=$3
    if [[ -d "$APT_BUILD/pool" ]]; then
        find "$APT_BUILD/pool" -type f -name "${name}_${version}_${arch}.deb" -print -quit
    fi
}

# Compare the batch with the final index, including any GUI that was
# already in the repository. A core-only update must leave it installable.
check_apt_batch() {
    local arch=$1 name requested held published gui='' core='' depends
    for name in $PUBLISHED_PACKAGES; do
        held=$(reprepro -b "$APT_BUILD" -A "$arch" --list-format '${version}\n' list stable "$name")
        requested=${deb_versions[$name:$arch]:-}
        # reprepro skips an older package with status 0.
        if [[ -n "$requested" && "$held" != "$requested" ]]; then
            fail "$name $requested ($arch) did not enter the APT index, which holds ${held:-no version of it}"
        fi
        [[ -n "$held" ]] || continue
        published=$(pooled_deb "$name" "$held" "$arch")
        [[ -n "$published" ]] || fail "$name $held ($arch) is missing from the APT pool"
        case "$name" in
            fuzevpn-core) core=$held ;;
            fuzevpn) gui=$published ;;
        esac
        if [[ -n "$requested" ]]; then
            release_files+=("$REPO/apt/${published#"$APT_BUILD/"}")
        fi
    done
    if [[ -n "$gui" ]]; then
        depends=$(dpkg-deb --field "$gui" Depends)
        [[ -n "$core" && ",${depends//[[:space:]]/}," == *",fuzevpn-core(=$core),"* ]] ||
            fail "fuzevpn ($arch) needs an exact fuzevpn-core dependency matching the APT index (${core:-none}), found: ${depends:-none}"
    fi
}

# keep_previous_debs: adds to the new pool, for each package and
# architecture, the last version that its indexes do not name, and writes the
# signed list of all the files the storage may still hold beside them.
keep_previous_debs() {
    local hash path name version arch
    local -A versions=() paths=()
    find "$APT_BUILD/pool" -type f -printf 'pool/%P\n' | sort > "$WORK/pool.new"
    sort -u "$WORK/apt.signed" "$WORK/apt.kept" |
        awk 'NR == FNR {new[$0]; next} !(substr($0, 67) in new)' "$WORK/pool.new" - > "$WORK/pool.old"
    [[ -s "$WORK/pool.old" ]] || return 0
    while read -r hash path; do
        IFS=_ read -r name version arch <<< "$(basename "$path" .deb)"
        if [[ -z "${versions[$name:$arch]:-}" ]] ||
            dpkg --compare-versions "$version" gt "${versions[$name:$arch]}"; then
            versions[$name:$arch]=$version
            paths[$name:$arch]=$path
        fi
    done < "$WORK/pool.old"
    for path in "${paths[@]}"; do
        echo "$path stays in the pool until the next publication"
        mkdir -p "$APT_BUILD/$(dirname "$path")"
        cp -p "$REPO/apt/$path" "$APT_BUILD/$path"
    done
    { echo "$KEPT_TITLE"; cat "$WORK/pool.old"; } |
        gpg --batch --yes --local-user "$GPG_KEY_ID" --clearsign --output "$APT_BUILD/kept-packages.asc"
}

# newest_rpm NAME FILE...: "version-release file" for the newest NAME.
newest_rpm() {
    local wanted=$1 file name evr newest='' newest_file=''
    shift
    for file in "$@"; do
        read -r name evr < <(rpm "${rpm_private[@]}" --nosignature -qp \
            --queryformat '%{NAME} %{VERSION}-%{RELEASE}\n' "$file" 2>/dev/null) || true
        [[ "$name" == "$wanted" ]] || continue
        [[ "$evr" =~ ^[A-Za-z0-9._+~^-]+$ ]] || fail "unexpected version of $file: $evr"
        if [[ -z "$newest" || "$(rpm --eval "%{lua:print(rpm.vercmp('$evr', '$newest'))}")" == 1 ]]; then
            newest=$evr
            newest_file=$file
        fi
    done
    [[ -z "$newest" ]] || echo "$newest $newest_file"
}

# The same rule as check_apt_batch, for the tree this run is about to make.
# The DNF metadata names every version: only the newest pair matters, the one
# an update looks for.
check_rpm_batch() {
    local arch=$1 rpm_file core='' gui='' requires files=("$REPO/rpm/$1"/*.rpm)
    for rpm_file in "${rpms[@]}"; do
        if [[ "$rpm_file" == *".$arch.rpm" && ! -e "$REPO/rpm/$arch/$(basename "$rpm_file")" ]]; then
            files+=("$rpm_file")
        fi
    done
    gui=$(newest_rpm fuzevpn "${files[@]}")
    [[ -n "$gui" ]] || return 0
    core=$(newest_rpm fuzevpn-core "${files[@]}")
    core=${core%% *}
    requires=$(rpm "${rpm_private[@]}" --nosignature -qp --requires "${gui#* }" 2>/dev/null | grep '^fuzevpn-core' || true)
    [[ -n "$core" && "$requires" == "fuzevpn-core = $core" ]] ||
        fail "fuzevpn ($arch) needs an exact fuzevpn-core dependency matching the DNF index (${core:-none}), found: ${requires:-none}"
}

if [[ ${#rpms[@]} -gt 0 ]]; then
    check_rpm_batch x86_64
    check_rpm_batch aarch64
fi

if [[ ${#debs[@]} -gt 0 ]]; then
    echo "==> APT repository"
    mkdir -p "$APT_BUILD/conf"
    cat > "$APT_BUILD/conf/distributions" <<EOF
Origin: FuzeVPN
Label: FuzeVPN
Suite: stable
Codename: stable
Architectures: amd64 arm64
Components: main
Description: FuzeVPN for Linux
SignWith: $GPG_KEY_ID
EOF
    # The packages that were signed before, from the verified pool.
    while read -r _ path <&3; do
        reprepro -b "$APT_BUILD" --export=silent-never includedeb stable "$REPO/apt/$path"
    done 3< "$WORK/apt.signed"
    for job in "${!deb_jobs[@]}"; do
        deb=${deb_jobs[$job]}
        name=${job%:*}
        arch=${job#*:}
        version=${deb_versions[$job]}
        source=$deb
        published=$(pooled_deb "$name" "$version" "$arch")
        if [[ -n "$published" ]] && ! cmp -s "$deb" "$published"; then
            [[ "$(dpkg-deb --field "$published" Package Version Architecture)" == \
                "$(dpkg-deb --field "$deb" Package Version Architecture)" ]] ||
                fail "$published is not $name $version ($arch)"
            # The packages are rebuilt when the jobs of a release run again
            # (reprepro would refuse other checksums): keep the published
            # file, which clients may already have. It is one the indexes
            # signed, or the tree would have been refused above.
            echo "warning: $name $version ($arch) is already published with other contents: keeping the published file" >&2
            source="$WORK/$(basename "$published")"
            cp "$published" "$source"
        fi
        reprepro -b "$APT_BUILD" --export=silent-never includedeb stable "$source"
    done
    check_apt_batch amd64
    check_apt_batch arm64
    reprepro -b "$APT_BUILD" export stable
    keep_previous_debs
    rm -rf "$APT_BUILD/db" "$APT_BUILD/conf" "$REPO/apt"
    mkdir -p "$REPO/apt"
    cp -R --preserve=timestamps "$APT_BUILD/." "$REPO/apt/"
fi

if [[ ${#rpms[@]} -gt 0 ]]; then
    echo "==> DNF repository"
    for job in "${!rpm_jobs[@]}"; do
        rpm_file=${rpm_jobs[$job]}
        arch=${job#*:}
        mkdir -p "$REPO/rpm/$arch"
        target="$REPO/rpm/$arch/$(basename "$rpm_file")"
        if [[ -e "$target" ]]; then
            # Signed by the project key and holding this very name, version,
            # release and architecture, or the tree would have been refused
            # above.
            echo "warning: $(basename "$rpm_file") is already published: keeping the published file" >&2
        else
            cp "$rpm_file" "$target"
            rpmsign --define "_gpg_name $GPG_KEY_ID" --define "_openpgp_sign_id $GPG_KEY_ID" \
                --addsign "$target"
        fi
        release_files+=("$target")
    done
    for directory in "$REPO"/rpm/*/; do
        # From the packages alone: createrepo_c --update would copy what the
        # downloaded metadata says of a package it finds unchanged.
        rm -rf "${directory%/}/repodata"
        # gzip metadata: readable by every dnf, yum and zypper version.
        createrepo_c --general-compress-type=gz "$directory"
        gpg --batch --yes --local-user "$GPG_KEY_ID" --detach-sign --armor "$directory/repodata/repomd.xml"
    done
fi

# The tree that is about to be uploaded, checked like the downloaded one.
echo "==> Verification with packaging/repo/fuzevpn-archive-keyring.asc"
if has_apt_tree; then
    verify_apt_tree "$REPO/apt" "$WORK/apt.published"
    # Nothing enters the signed indexes but what was signed before and the
    # packages of this run.
    {
        cut -d' ' -f1 "$WORK/apt.signed"
        [[ ${#debs[@]} -eq 0 ]] || sha256sum -- "${debs[@]}" | cut -d' ' -f1
    } | sort -u > "$WORK/apt.allowed"
    while read -r hash path; do
        grep -qx "$hash" "$WORK/apt.allowed" ||
            fail "$path is neither a package that was signed before nor one of $PACKAGES"
    done < "$WORK/apt.published"
    unknown=$(sort -u "$WORK/apt.signed" "$WORK/apt.kept" | comm -13 - "$WORK/pool.kept")
    [[ -z "$unknown" ]] || fail "$unknown: neither indexed nor a package that was signed before"
    echo "APT InRelease signature OK"
fi
verify_rpm_tree
for directory in "$REPO"/rpm/*/; do
    directory=${directory%/}
    metadata="$directory/repodata/repomd.xml"
    [[ -f "$metadata" && -f "$metadata.asc" ]] || fail "$metadata or its signature is missing"
    verify_signature "$metadata.asc" "$metadata" || fail "bad signature: $metadata.asc"
    echo "DNF $(basename "$directory") metadata and package signatures OK"
done

if [[ -n "${RELEASE_DIR:-}" ]]; then
    echo "==> Release files in $RELEASE_DIR"
    cp -- "${release_files[@]}" "$RELEASE_DIR/"
    printf '%s\n' "${expected_files[@]}" | sort > "$WORK/release.expected"
    (cd "$RELEASE_DIR" && printf '%s\n' *.deb *.rpm) | sort > "$WORK/release.actual"
    diff "$WORK/release.expected" "$WORK/release.actual" || fail "release package list differs from the batch"
    (cd "$RELEASE_DIR" && sha256sum -- *.deb *.rpm > SHA256SUMS)
    gpg --batch --yes --local-user "$GPG_KEY_ID" --detach-sign --armor "$RELEASE_DIR/SHA256SUMS"
    verify_signature "$RELEASE_DIR/SHA256SUMS.asc" "$RELEASE_DIR/SHA256SUMS" || fail "bad signature: SHA256SUMS.asc"
    cat "$RELEASE_DIR/SHA256SUMS"
fi

if [[ -n "${UPLOAD:-}" ]]; then
    echo "==> Upload to $UPLOAD"
    # 1. Packages first: a client never sees an index naming a missing
    #    package. The list of the kept ones goes with them: it covers the
    #    pool at each of the steps below.
    rclone copy "$REPO" "$UPLOAD" --exclude "**/repodata/**" --exclude "apt/dists/**"
    # 2. The indexes named by the signed files: Packages*, the Release files
    #    of each component, and the createrepo_c files (unique names).
    # A cached Packages.gz can outlive the InRelease that signs it. Send
    # the same cache policy for indexes and their signed entry points.
    index_headers=(--header-upload "Cache-Control: no-store")
    rclone copy "$REPO" "$UPLOAD" --checksum "${index_headers[@]}" \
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
            rclone copyto "$REPO/$file" "$UPLOAD/$file" --checksum "${index_headers[@]}"
        fi
    done
    # 4. Only then delete what the tree no longer holds: the packages that
    #    left the indexes one publication ago, and apt/db and apt/conf of
    #    earlier ones.
    rclone sync "$REPO" "$UPLOAD" --checksum
fi
echo "Done."
