#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Checks of the packaging that need neither root nor a package manager:
#   - maintainer scripts (core-*.sh) run against a temporary root with fake
#     systemctl, deb-systemd-invoke, getent and groupadd that log their calls;
#   - the manual repository instructions of docs/distribution.md match the
#     files the package installs;
#   - packaging/check-bundle.sh on a system executable;
#   - a few invariants of the systemd unit and the nfpm definitions.
#
#   bash packaging/tests/run.sh
#
# Run by tools/build-packages.sh before it builds anything.
set -euo pipefail

cd "$(dirname "$0")/../.."
ROOT=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
tests=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# Fake commands: each appends "name args" to $work/calls.
mkdir -p "$work/bin"
for name in systemctl deb-systemd-invoke groupadd addgroup; do
    cat >"$work/bin/$name" <<EOF
#!/bin/sh
echo "$name \$*" >>"$work/calls"
exit 0
EOF
    chmod +x "$work/bin/$name"
done
cat >"$work/bin/getent" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$work/bin/getent"
# A fuzevpnd that only records the recovery.
fake_daemon() {
    mkdir -p "$1/usr/sbin"
    cat >"$1/usr/sbin/fuzevpnd" <<EOF
#!/bin/sh
echo "fuzevpnd \$*" >>"$work/calls"
EOF
    chmod +x "$1/usr/sbin/fuzevpnd"
}

# The only real commands the maintainer scripts may find in PATH: nothing of
# the host (its own systemctl or deb-systemd-invoke) is ever run.
for name in rm mkdir touch mv chmod cmp grep; do
    ln -s "$(command -v "$name")" "$work/bin/$name"
done
shell=$(command -v sh)

# run_script SCRIPT ROOT_DIR WITH_DEB_INVOKE ARGS...: runs a maintainer
# script (name in packaging/scripts, or a path) with only the fake commands
# in PATH (deb-systemd-invoke hidden unless WITH_DEB_INVOKE is 1).
run_script() {
    local script=$1 root=$2 deb=$3
    shift 3
    local bin=$work/bin-run
    rm -rf "$bin" && cp -a "$work/bin" "$bin"
    [[ "$deb" == 1 ]] || rm -f "$bin/deb-systemd-invoke"
    : >"$work/calls"
    [[ "$script" == */* ]] || script=$ROOT/packaging/scripts/$script
    FUZEVPN_PKG_ROOT=$root PATH="$bin" "$shell" "$script" "$@"
}

# expect_calls DESCRIPTION EXPECTED: compares the logged calls.
expect_calls() {
    tests=$((tests + 1))
    local got
    got=$(cat "$work/calls")
    if [[ "$got" != "$2" ]]; then
        fail "$1"
        echo "  expected: $(printf '%s' "$2" | tr '\n' '|')" >&2
        echo "  got:      $(printf '%s' "$got" | tr '\n' '|')" >&2
    fi
}

check() {
    tests=$((tests + 1))
    local description=$1
    shift
    if ! "$@"; then
        fail "$description"
    fi
}

new_root() {
    local root=$work/root-$1
    rm -rf "$root" && mkdir -p "$root"
    [[ "$2" == running ]] && mkdir -p "$root/run/systemd/system"
    echo "$root"
}

# --- core-postinstall.sh -----------------------------------------------------

# First installation in a chroot or image build (no running systemd): the
# units are enabled anyway, nothing is started.
root=$(new_root offline-deb offline)
run_script core-postinstall.sh "$root" 1 configure ""
expect_calls "postinst configure, no running systemd" "systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service"

root=$(new_root offline-rpm offline)
run_script core-postinstall.sh "$root" 0 1
expect_calls "rpm %post 1, no running systemd" "systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service"

# First installation on a running system: enabled and started, through
# deb-systemd-invoke (policy-rc.d) when it exists.
root=$(new_root running-deb running)
run_script core-postinstall.sh "$root" 1 configure ""
expect_calls "postinst configure, running systemd (Debian)" "systemctl daemon-reload
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service
deb-systemd-invoke start fuzevpnd.service"

root=$(new_root running-rpm running)
run_script core-postinstall.sh "$root" 0 1
expect_calls "rpm %post 1, running systemd" "systemctl daemon-reload
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service
systemctl start fuzevpnd.service"

# Upgrade: restarted if running, never re-enabled (an administrator's
# disable stays).
root=$(new_root upgrade-deb running)
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "postinst upgrade, running systemd" "systemctl daemon-reload
deb-systemd-invoke try-restart fuzevpnd.service"

root=$(new_root upgrade-rpm offline)
run_script core-postinstall.sh "$root" 0 2
expect_calls "rpm %post 2, no running systemd" ""

# So an install of 1.0.0 without a running systemd (chroot, image build),
# which enabled nothing, stays disabled after the upgrade: the upgrade notes
# tell how to enable both units once.
for doc in docs/distribution.md packaging/README.Linux.md; do
    check "$doc: enabling the units of a 1.0.0 chroot install" \
        bash -c "grep -q 'sudo systemctl enable fuzevpnd-early-boot.service' $doc && grep -q 'sudo systemctl enable --now fuzevpnd.service' $doc"
done

# Reinstallation after a removal (dpkg passes the old version): enabled
# again, the marker is consumed.
root=$(new_root reinstall offline)
mkdir -p "$root/var/lib/fuzevpn" && touch "$root/var/lib/fuzevpn/.package-removed"
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "postinst after removal, no running systemd" "systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service"
check "postinst consumes .package-removed" test ! -e "$root/var/lib/fuzevpn/.package-removed"

# An APT entry of the administrator that still names the 1.0.0 key path
# conflicts with fuzevpn.sources: pointed out, left unchanged.
repo_url=https://repo.fuzevpn.com
apt_root() {
    local root
    root=$(new_root "$1" offline)
    mkdir -p "$root/etc/apt/sources.list.d"
    sed "s|@REPO_URL@|$repo_url|g" packaging/repo/fuzevpn.sources.in >"$root/etc/apt/sources.list.d/fuzevpn.sources"
    echo "$root"
}
root=$(apt_root apt-conflict)
other="deb [signed-by=/usr/share/keyrings/fuzevpn-archive-keyring.gpg] $repo_url/apt stable main"
echo "$other" >"$root/etc/apt/sources.list.d/fuzevpn-ansible.list"
run_script core-postinstall.sh "$root" 1 configure 1.0.0 2>"$work/err"
check "postinst names an APT entry with the 1.0.0 key path"     grep -q '^fuzevpn-core: /etc/apt/sources.list.d/fuzevpn-ansible.list names /usr/share/keyrings/' "$work/err"
check "postinst leaves the administrator's APT entry unchanged"     test "$(cat "$root/etc/apt/sources.list.d/fuzevpn-ansible.list")" = "$other"
root=$(apt_root apt-clean)
echo "deb http://deb.debian.org/debian bookworm main" >"$root/etc/apt/sources.list"
run_script core-postinstall.sh "$root" 1 configure 1.0.0 2>"$work/err"
check "postinst warns about nothing without a conflicting entry" test ! -s "$work/err"

# --- core-preinstall.sh ------------------------------------------------------

# The 1.0.0 APT source: as packaged, and as the 1.0.0 instructions wrote it
# by hand (without the comment line). Fixed texts: they are history.
old_packaged="# FuzeVPN updates. Installed by the fuzevpn-core package.
Types: deb
URIs: $repo_url/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/fuzevpn-archive-keyring.gpg"
old_manual=$(printf '%s
' "$old_packaged" | sed 1d)
sed "s|@REPO_URL@|$repo_url|g" packaging/scripts/core-preinstall.sh >"$work/core-preinstall.sh"
check "core-preinstall.sh: every @REPO_URL@ rendered" bash -c "! grep -q @REPO_URL@ '$work/core-preinstall.sh'"
check "nfpm-core.yaml runs the rendered preinstall"     grep -qx '  preinstall: build/pkg/core-preinstall.sh' packaging/nfpm-core.yaml
check "build-packages.sh renders the preinstall"     grep -q 'packaging/scripts/core-preinstall.sh > build/pkg/core-preinstall.sh$' tools/build-packages.sh

# preinst_case NAME CONTENT ARGS...: runs the preinstall on a source file
# holding CONTENT; the result is in $source.
preinst_case() {
    local name=$1 content=$2
    shift 2
    root=$(new_root "preinst-$name" offline)
    mkdir -p "$root/etc/apt/sources.list.d"
    source=$root/etc/apt/sources.list.d/fuzevpn.sources
    printf '%s
' "$content" >"$source"
    run_script "$work/core-preinstall.sh" "$root" 1 "$@"
    expect_calls "preinst $name runs no command of the fakes" ""
}
same_file() { cmp -s "$1" <(printf '%s
' "$2"); }

# Upgrade from 1.0.0 with the hand-written source: it becomes the unchanged
# 1.0.0 conffile, which dpkg replaces without a question.
preinst_case manual-upgrade "$old_manual" upgrade 1.0.0-1
check "preinst upgrade: the 1.0.0 hand-written source becomes the 1.0.0 conffile"     same_file "$source" "$old_packaged"
check "preinst upgrade: no temporary file left"     test ! -e "$root/etc/apt/sources.list.d/fuzevpn.sources.fuzevpn-new"
preinst_case manual-reinstall "$old_manual" install 1.0.0-1
check "preinst install after removal: same normalisation" same_file "$source" "$old_packaged"

# Anything else is left alone: first installation, rpm, the packaged text,
# a real local change.
preinst_case manual-first "$old_manual" install
check "preinst first installation leaves the source unchanged" same_file "$source" "$old_manual"
preinst_case manual-rpm "$old_manual" 2
check "rpm %pre leaves the source unchanged" same_file "$source" "$old_manual"
preinst_case packaged "$old_packaged" upgrade 1.0.0-1
check "preinst leaves the 1.0.0 conffile unchanged" same_file "$source" "$old_packaged"
changed=${old_manual/stable/testing}
preinst_case changed "$changed" upgrade 1.0.0-1
check "preinst leaves a local change unchanged" same_file "$source" "$changed"
root=$(new_root preinst-absent offline)
run_script "$work/core-preinstall.sh" "$root" 1 upgrade 1.0.0-1
check "preinst without APT source creates none" test ! -e "$root/etc/apt/sources.list.d/fuzevpn.sources"

# --- core-preremove.sh -------------------------------------------------------

# Removal without a running systemd: the units are disabled anyway (no
# dangling link in *.wants), the network rules are removed.
root=$(new_root remove-offline offline)
fake_daemon "$root"
run_script core-preremove.sh "$root" 1 remove
expect_calls "prerm remove, no running systemd" "systemctl disable fuzevpnd.service
systemctl disable fuzevpnd-early-boot.service
fuzevpnd --recover-network"
check "prerm remove leaves .package-removed" test -e "$root/var/lib/fuzevpn/.package-removed"

root=$(new_root remove-running running)
fake_daemon "$root"
run_script core-preremove.sh "$root" 0 0
expect_calls "rpm %preun 0, running systemd" "systemctl stop fuzevpnd.service
systemctl disable fuzevpnd.service
systemctl disable fuzevpnd-early-boot.service
fuzevpnd --recover-network"

root=$(new_root remove-running-deb running)
fake_daemon "$root"
run_script core-preremove.sh "$root" 1 remove
expect_calls "prerm remove, running systemd (Debian)" "deb-systemd-invoke stop fuzevpnd.service
systemctl disable fuzevpnd.service
systemctl disable fuzevpnd-early-boot.service
fuzevpnd --recover-network"

for argument in upgrade 1; do
    root=$(new_root "upgrade-prerm-$argument" running)
    fake_daemon "$root"
    run_script core-preremove.sh "$root" 1 "$argument"
    expect_calls "prerm $argument does nothing" ""
    check "prerm $argument leaves no marker" test ! -e "$root/var/lib/fuzevpn/.package-removed"
done

# --- core-postremove.sh ------------------------------------------------------

state_root() {
    local root
    root=$(new_root "$1" offline)
    mkdir -p "$root/var/lib/fuzevpn/users/1000"
    echo '{}' >"$root/var/lib/fuzevpn/users/1000/store.json"
    echo '{}' >"$root/var/lib/fuzevpn/settings.json"
    echo "$root"
}

root=$(state_root postrm-rpm-erase)
run_script core-postremove.sh "$root" 0 0
check "rpm %postun 0 removes the secrets of every account" test ! -e "$root/var/lib/fuzevpn/users"
check "rpm %postun 0 keeps the machine settings" test -f "$root/var/lib/fuzevpn/settings.json"

root=$(state_root postrm-rpm-upgrade)
run_script core-postremove.sh "$root" 0 1
check "rpm %postun 1 keeps the secrets" test -f "$root/var/lib/fuzevpn/users/1000/store.json"

root=$(state_root postrm-remove)
run_script core-postremove.sh "$root" 1 remove
check "postrm remove keeps the state until the purge" test -f "$root/var/lib/fuzevpn/users/1000/store.json"

root=$(state_root postrm-purge)
run_script core-postremove.sh "$root" 1 purge
check "postrm purge removes the state" test ! -e "$root/var/lib/fuzevpn"

# --- Repository files and manual instructions -------------------------------

sed "s|@REPO_URL@|$repo_url|g" packaging/repo/fuzevpn.sources.in >"$work/fuzevpn.sources"
sed "s|@REPO_URL@|$repo_url|g" packaging/repo/fuzevpn.repo.in >"$work/fuzevpn.repo"
# The heredoc that writes the APT source by hand.
awk '
    /tee \/etc\/apt\/sources.list.d\/fuzevpn.sources .*<<.EOF.$/ { inside = 1; next }
    inside && /^EOF$/ { exit }
    inside { print }
' docs/distribution.md >"$work/manual.sources"
tests=$((tests + 1))
if [[ ! -s "$work/manual.sources" ]]; then
    fail "docs/distribution.md: APT source heredoc not found"
elif ! cmp -s "$work/manual.sources" "$work/fuzevpn.sources"; then
    fail "docs/distribution.md: the APT source differs from packaging/repo/fuzevpn.sources.in (dpkg would ask about the conffile)"
    diff "$work/manual.sources" "$work/fuzevpn.sources" >&2 || true
fi

signed_by=$(sed -n 's/^Signed-By: //p' "$work/fuzevpn.sources")
check "APT key under /etc (same life cycle as the source)" test "${signed_by#/etc/}" != "$signed_by"
check "the APT key is a conffile of fuzevpn-core" \
    grep -Pzq "dst: ${signed_by//./\\.}\n    type: config" packaging/nfpm-core.yaml
check "docs/distribution.md writes the APT key where the source names it" \
    grep -q -- "--dearmor -o $signed_by\$" docs/distribution.md

gpgkey=$(sed -n 's|^gpgkey=file://||p' "$work/fuzevpn.repo")
check "the DNF key is installed by fuzevpn-core" grep -q "dst: $gpgkey\$" packaging/nfpm-core.yaml
check "docs/distribution.md writes the DNF key before the first dnf command" \
    grep -q "curl -fsSLo $gpgkey " docs/distribution.md

# --- nfpm definitions --------------------------------------------------------

check "fuzevpn depends on the ayatana library it links, without alternative" \
    grep -qx '  - libayatana-appindicator3-1' packaging/nfpm-gui.yaml
check "fuzevpn declares its glibc floor (deb)" grep -q 'libc6 (>= 2.34)' packaging/nfpm-gui.yaml
check "fuzevpn declares its glibc floor (rpm)" grep -q 'libc.so.6(GLIBC_2.34)' packaging/nfpm-gui.yaml
check "the AppStream release is rendered, not written by hand" \
    grep -q '<release version="${VERSION}" date="${RELEASE_DATE}"/>' packaging/desktop/com.fuzevpn.FuzeVPN.metainfo.xml
check "the package installs the rendered AppStream file" \
    grep -q 'src: build/pkg/com.fuzevpn.FuzeVPN.metainfo.xml' packaging/nfpm-gui.yaml
check "no zypper promise in nfpm-core.yaml" bash -c '! grep -q "DNF / YUM / zypper" packaging/nfpm-core.yaml'

# --- systemd unit ------------------------------------------------------------

unit=packaging/systemd/fuzevpnd.service
directive() { grep -qx "$1" "$unit"; }
check "unit: /etc stays writable (resolv.conf)" directive 'ReadWritePaths=/etc'
check "unit: state and runtime directories" bash -c "grep -qx 'StateDirectory=fuzevpn' $unit && grep -qx 'RuntimeDirectory=fuzevpn' $unit"
check "unit: modules can be loaded (no ProtectKernelModules)" bash -c "! grep -q '^ProtectKernelModules=' $unit"
check "unit: CAP_SYS_MODULE and CAP_NET_ADMIN kept" bash -c "grep -q '^CapabilityBoundingSet=.*CAP_NET_ADMIN' $unit && grep -q '^CapabilityBoundingSet=.*CAP_SYS_MODULE' $unit"
check "unit: netlink allowed" bash -c "grep -q '^RestrictAddressFamilies=.*AF_NETLINK' $unit"
check "unit: /dev/net/tun allowed" directive 'DeviceAllow=/dev/net/tun rw'
check "unit: module system calls allowed" bash -c "grep -q '^SystemCallFilter=.*@module' $unit"
check "unit: other accounts' /proc stays readable (no ProtectProc)" bash -c "! grep -q '^ProtectProc=' $unit"
check "unit: the clock state can be read (adjtimex allowed, no ProtectClock)" bash -c "grep -q '^SystemCallFilter=.*adjtimex' $unit && ! grep -q '^ProtectClock=' $unit"
check "unit: the clock cannot be changed (no CAP_SYS_TIME)" bash -c "grep -q '^CapabilityBoundingSet=' $unit && ! grep -q '^CapabilityBoundingSet=.*CAP_SYS_TIME' $unit"
# OpenVPN runs as root (no "user"/"group" in its profile) and the service
# signals only its own children.
check "unit: no capability for a privilege drop that does not happen" bash -c "grep -q '^CapabilityBoundingSet=' $unit && ! grep -Eq '^CapabilityBoundingSet=.*(CAP_SETUID|CAP_SETGID|CAP_KILL)' $unit"

# --- check-bundle.sh ---------------------------------------------------------

if command -v objdump >/dev/null 2>&1 && [[ -x /bin/true ]]; then
    mkdir -p "$work/bundle/lib"
    cp /bin/true "$work/bundle/fuzevpn-gui"
    echo data >"$work/bundle/lib/notes.txt"
    tests=$((tests + 1))
    if ! GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/bundle" >/dev/null 2>"$work/err"; then
        fail "check-bundle.sh refuses a plain executable"
        cat "$work/err" >&2
    fi
    tests=$((tests + 1))
    if GLIBC_FLOOR=2.0 bash packaging/check-bundle.sh "$work/bundle" >/dev/null 2>"$work/err"; then
        fail "check-bundle.sh accepts glibc versions above the floor"
    elif ! grep -q 'newer than the declared floor' "$work/err"; then
        fail "check-bundle.sh: unexpected message: $(cat "$work/err")"
    fi
    # A library that no dependency provides: ls links libselinux (Debian,
    # Ubuntu, Fedora), which the interface package does not declare.
    if [[ -x /bin/ls ]] && objdump -p /bin/ls | grep -q 'NEEDED.*libselinux'; then
        cp /bin/ls "$work/bundle/lib/libextra.so"
        tests=$((tests + 1))
        if GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/bundle" >/dev/null 2>"$work/err"; then
            fail "check-bundle.sh accepts an undeclared library"
        elif ! grep -q 'links libselinux.so.1, which no dependency' "$work/err"; then
            fail "check-bundle.sh: unexpected message: $(cat "$work/err")"
        fi
        # Shipped in the bundle, the same libraries are accepted.
        for needed in $(objdump -p /bin/ls | awk '$1 == "NEEDED" {print $2}'); do
            case "$needed" in
                libc.so.6 | ld-linux-*) ;;
                *) cp /bin/true "$work/bundle/lib/$needed" ;;
            esac
        done
        tests=$((tests + 1))
        if ! GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/bundle" >/dev/null 2>"$work/err"; then
            fail "check-bundle.sh refuses a library shipped in the bundle: $(cat "$work/err")"
        fi
    fi
else
    echo "skip: check-bundle.sh (no objdump)"
fi

echo "packaging tests: $tests run, $failures failed"
[[ "$failures" == 0 ]]
