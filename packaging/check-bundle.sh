#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Checks the contents and binaries of the release interface bundle.
#
# The bundle needs nothing the fuzevpn package does not declare (nfpm
# computes no shared library dependency):
#   - every library it links (DT_NEEDED) ships in the bundle or comes from a
#     dependency of packaging/nfpm-gui.yaml (directly or through GTK 3 and
#     libayatana-appindicator3);
#   - no symbol version it needs is newer than the declared floor: glibc
#     2.34, GLIBCXX_3.4.29 and CXXABI_1.3.13 (RHEL 9, the oldest supported
#     system). A newer build machine can raise these silently.
#
# Its binaries keep the hardening linux/CMakeLists.txt asks for, which
# otherwise depends on the defaults of the compiler of the build machine:
#   - position-independent code (ELF type DYN), the executable included;
#   - a stack that is not executable (GNU_STACK without x);
#   - read-only relocations, all bound when the program starts (RELRO and
#     BIND_NOW), so that no table of function addresses stays writable.
# The stack protector and the control-flow protection of the processor leave
# no mark that can be required from every binary: they are not checked.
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
# ldd cannot see the code and data loaded by the Flutter engine at runtime.
# Check the asset manifest too, since an empty assets tree cannot render.
for required in fuzevpn-gui fuzevpn_tray.png lib/libflutter_linux_gtk.so \
                lib/libapp.so data/icudtl.dat data/flutter_assets/AssetManifest.bin; do
    if [[ ! -f "$bundle/$required" || ! -s "$bundle/$required" ]]; then
        echo "missing or empty release bundle file: $required" >&2
        exit 1
    fi
done
if [[ ! -x "$bundle/fuzevpn-gui" ]]; then
    echo "bundle launcher is not executable: $bundle/fuzevpn-gui" >&2
    exit 1
fi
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
hardening_failed=0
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
    # Hardening. e_type is the 16-bit field at offset 16 of the ELF header:
    # 3 is ET_DYN (the supported architectures are little-endian).
    if [[ "$(od -An -tu1 -j16 -N1 "$file" | tr -d ' ')" != 3 ]]; then
        echo "$file is not position-independent (ELF type is not DYN)" >&2
        hardening_failed=1
    fi
    # The flags of a program header are on the line that follows its name.
    stack=$(awk '$1 == "STACK" {getline; print $NF}' <<<"$headers")
    if [[ "$stack" != rw- ]]; then
        echo "$file asks for an executable stack (GNU_STACK flags: ${stack:-no such header})" >&2
        hardening_failed=1
    fi
    # lib/libapp.so is the Dart code, written by the Flutter tool and not by
    # a linker: it has no relocation to protect and binds no function.
    if [[ "$file" != "$bundle/lib/libapp.so" ]]; then
        if ! grep -q '^ *RELRO ' <<<"$headers"; then
            echo "$file has no read-only relocations (no RELRO header)" >&2
            hardening_failed=1
        fi
        # DF_BIND_NOW (0x8) in FLAGS, DF_1_NOW (0x1) in FLAGS_1, or the
        # older BIND_NOW entry.
        flags=$(awk '$1 == "FLAGS" {print $2}' <<<"$headers")
        flags_1=$(awk '$1 == "FLAGS_1" {print $2}' <<<"$headers")
        if ! grep -q '^ *BIND_NOW ' <<<"$headers" &&
            (( (${flags:-0} & 0x8) == 0 && (${flags_1:-0} & 0x1) == 0 )); then
            echo "$file binds its functions lazily (no BIND_NOW)" >&2
            hardening_failed=1
        fi
    fi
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
fi
if [[ "$hardening_failed" != 0 ]]; then
    echo "The runner and the plugins are hardened by linux/CMakeLists.txt (PIE," >&2
    echo "APPLY_STANDARD_SETTINGS); lib/libflutter_linux_gtk.so is shipped as Flutter builds it." >&2
fi
if [[ "$failed" != 0 || "$hardening_failed" != 0 ]]; then
    exit 1
fi
echo "Bundle dependencies and hardening OK ($checked ELF files)"
