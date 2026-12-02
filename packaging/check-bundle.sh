#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Checks that the interface bundle needs nothing the fuzevpn package does not
# declare (nfpm computes no shared library dependency):
#   - every library it links (DT_NEEDED) ships in the bundle or comes from a
#     dependency of packaging/nfpm-gui.yaml (directly or through GTK 3 and
#     libayatana-appindicator3);
#   - no symbol version it needs is newer than the declared floor: glibc
#     2.34, GLIBCXX_3.4.29 and CXXABI_1.3.13 (RHEL 9, the oldest supported
#     system). A newer build machine can raise these silently.
#
#   packaging/check-bundle.sh BUNDLE_DIR
#
# Requires objdump (binutils). Run by tools/build-packages.sh.
set -euo pipefail

if [[ $# -ne 1 || ! -d "$1" ]]; then
    echo "usage: $0 BUNDLE_DIR" >&2
    exit 2
fi
bundle=$1
GLIBC_FLOOR=${GLIBC_FLOOR:-2.34}
GLIBCXX_FLOOR=${GLIBCXX_FLOOR:-3.4.29}
CXXABI_FLOOR=${CXXABI_FLOOR:-1.3.13}

# Libraries provided by the declared dependencies: libc6/glibc, libstdc++6
# (which brings libgcc_s), libgtk-3-0 and its own dependencies, and
# libayatana-appindicator3-1 and its own dependencies.
provided="
libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1
ld-linux-x86-64.so.2 ld-linux-aarch64.so.1
libstdc++.so.6 libgcc_s.so.1
libgtk-3.so.0 libgdk-3.so.0 libpangocairo-1.0.so.0 libpango-1.0.so.0
libharfbuzz.so.0 libatk-1.0.so.0 libcairo-gobject.so.2 libcairo.so.2
libgdk_pixbuf-2.0.so.0 libgio-2.0.so.0 libgobject-2.0.so.0
libglib-2.0.so.0 libgmodule-2.0.so.0 libepoxy.so.0 libfontconfig.so.1
libayatana-appindicator3.so.1 libayatana-indicator3.so.7
libayatana-ido3-0.4.so.0 libdbusmenu-glib.so.4 libdbusmenu-gtk3.so.4
"
provided=" $(tr -s '[:space:]' ' ' <<<"$provided") "

# version_le A B: A <= B in version order.
version_le() {
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" == "$1" ]]
}

failed=0
checked=0
shopt -s nullglob
for file in "$bundle"/* "$bundle"/lib/*; do
    [[ -f "$file" ]] || continue
    # Only ELF objects (the bundle also holds data files).
    [[ "$(head -c 4 "$file" | od -An -c | tr -d ' ')" == '177ELF' ]] || continue
    checked=$((checked + 1))
    headers=$(objdump -p "$file")
    while read -r needed; do
        [[ -n "$needed" ]] || continue
        if [[ -e "$bundle/lib/$needed" ]]; then
            continue
        fi
        case "$provided" in
            *" $needed "*) ;;
            *)
                echo "$file links $needed, which no dependency of packaging/nfpm-gui.yaml provides" >&2
                failed=1
                ;;
        esac
    done < <(awk '$1 == "NEEDED" {print $2}' <<<"$headers")
    # Version references ("required from LIB:" then one version per line).
    while read -r version; do
        [[ -n "$version" ]] || continue
        case "$version" in
            GLIBC_[0-9]*) floor=$GLIBC_FLOOR; number=${version#GLIBC_} ;;
            GLIBCXX_[0-9]*) floor=$GLIBCXX_FLOOR; number=${version#GLIBCXX_} ;;
            CXXABI_[0-9]*) floor=$CXXABI_FLOOR; number=${version#CXXABI_} ;;
            *) continue ;;
        esac
        if ! version_le "$number" "$floor"; then
            echo "$file needs $version, newer than the declared floor ${version%%_*} $floor" >&2
            failed=1
        fi
    done < <(awk '
        /^Version References:/ { refs = 1; next }
        refs && NF == 0 { refs = 0; next }
        refs && /required from/ { next }
        refs && NF >= 4 { print $NF }
    ' <<<"$headers")
done

if [[ "$checked" == 0 ]]; then
    echo "no ELF file in $bundle" >&2
    exit 1
fi
if [[ "$failed" != 0 ]]; then
    echo "Declare the missing libraries or floors in packaging/nfpm-gui.yaml (deb and rpm)," >&2
    echo "then update this check, or build on an older system." >&2
    exit 1
fi
echo "Bundle dependencies OK ($checked ELF files)"
