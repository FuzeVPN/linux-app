#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Checks of the packaging that need neither root nor a package manager:
#   - maintainer scripts (core-*.sh) run against a temporary root with fake
#     systemctl, deb-systemd-invoke, getent, groupadd and useradd that log
#     their calls;
#   - the manual repository instructions of docs/distribution.md match the
#     files the package installs;
#   - packaging/check-bundle.sh on a system executable, and on copies of it
#     that lost one hardening property;
#   - a few invariants of the systemd unit and the nfpm definitions;
#   - where systemd is installed, the units as it loads them (units.sh).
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
# Questions about the state of a unit are not logged: they are answered from
# the lines of $work/unit-state ("is-failed --quiet fuzevpnd.service").
for name in systemctl deb-systemd-invoke groupadd addgroup useradd adduser; do
    cat >"$work/bin/$name" <<EOF
#!/bin/sh
case "$name \$1" in
    "systemctl is-failed" | "systemctl is-enabled")
        grep -Fxq -e "\$*" "$work/unit-state" 2>/dev/null
        exit
        ;;
esac
echo "$name \$*" >>"$work/calls"
if [ "$name" = deb-systemd-invoke ] && [ -f "$work/policy" ]; then
    echo "policy-rc.d denied this operation" >&2
    exit 101
fi
if [ "$name" = addgroup ] && [ -f "$work/concurrent-group" ]; then
    rm -f "$work/missing"
fi
if grep -Fxq -e "$name" -e "$name \$*" "$work/failing" 2>/dev/null; then
    echo "$name: simulated failure" >&2
    exit 1
fi
EOF
    chmod +x "$work/bin/$name"
done
# semodule lists the modules of $work/semodule-list ("PRIORITY NAME LANG
# [CHECKSUM]" lines) and otherwise only logs, or fails as listed.
cat >"$work/bin/semodule" <<EOF
#!/bin/sh
echo "semodule \$*" >>"$work/calls"
case "\$1" in
    --list-modules=*) $(command -v cat) "$work/semodule-list" 2>/dev/null; exit 0 ;;
esac
if grep -Fxq -e semodule -e "semodule \$*" "$work/failing" 2>/dev/null; then
    echo "semodule: simulated failure" >&2
    exit 1
fi
EOF
chmod +x "$work/bin/semodule"
# SELinux is enabled only when the test creates $work/selinux-enabled;
# restorecon only logs, or fails as listed.
cat >"$work/bin/selinuxenabled" <<EOF
#!/bin/sh
test -f "$work/selinux-enabled"
EOF
cat >"$work/bin/restorecon" <<EOF
#!/bin/sh
echo "restorecon \$*" >>"$work/calls"
if grep -Fxq restorecon "$work/failing" 2>/dev/null; then
    echo "restorecon: simulated failure" >&2
    exit 1
fi
EOF
chmod +x "$work/bin/selinuxenabled" "$work/bin/restorecon"
# getent finds every entry, except those the test listed in $work/missing
# ("passwd fuzevpn-openvpn").
cat >"$work/bin/getent" <<EOF
#!/bin/sh
! grep -qx "\$1 \$2" "$work/missing" 2>/dev/null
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
for name in rm mkdir touch mv chmod cmp grep sha256sum; do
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

# Upgrade of an enabled service that systemd gave up on: try-restart does
# nothing on it, so the new version is started. One that is only stopped, or
# that an administrator disabled, is left as it is.
failed='is-failed --quiet fuzevpnd.service'
enabled='is-enabled --quiet fuzevpnd.service'
for deb in 0 1; do
    if [[ "$deb" == 1 ]]; then
        launcher=deb-systemd-invoke
        upgrade_args=(configure 1.0.0)
    else
        launcher=systemctl
        upgrade_args=(2)
    fi
    root=$(new_root "upgrade-state-$deb" running)
    printf '%s\n' "$failed" "$enabled" >"$work/unit-state"
    run_script core-postinstall.sh "$root" "$deb" "${upgrade_args[@]}" 2>"$work/err"
    expect_calls "upgrade starts a failed and enabled service ($launcher)" "systemctl daemon-reload
systemctl reset-failed fuzevpnd.service
$launcher start fuzevpnd.service"
    check "starting a failed service on upgrade is quiet" test ! -s "$work/err"
    for state in "$failed" "$enabled" ""; do
        echo "$state" >"$work/unit-state"
        run_script core-postinstall.sh "$root" "$deb" "${upgrade_args[@]}"
        expect_calls "upgrade only restarts the service if it runs ($launcher, true: ${state:-nothing})" "systemctl daemon-reload
$launcher try-restart fuzevpnd.service"
    done
done
rm -f "$work/unit-state"
root=$(new_root upgrade-failed-offline offline)
printf '%s\n' "$failed" "$enabled" >"$work/unit-state"
run_script core-postinstall.sh "$root" 0 2
expect_calls "rpm %post 2, no running systemd: a failed service is not started" ""
rm -f "$work/unit-state"

# D03. A first installation without systemctl must be distinguishable from
# an administrator's later choice to leave an installed service disabled.
for deb in 0 1; do
    if [[ "$deb" == 1 ]]; then
        launcher=deb-systemd-invoke
        install_args=(configure "")
        upgrade_args=(configure 1.0.0)
    else
        launcher=systemctl
        install_args=(1)
        upgrade_args=(2)
    fi
    root=$(new_root "defer-$deb" offline)
    pending=$root/var/lib/fuzevpn/.enable-pending
    mv "$work/bin/systemctl" "$work/systemctl"
    run_script core-postinstall.sh "$root" "$deb" "${install_args[@]}" 2>"$work/err"
    expect_calls "postinst cannot enable with no systemctl" ""
    check "postinst explains how to enable both units" grep -Fq 'systemctl enable fuzevpnd-early-boot.service fuzevpnd.service' "$work/err"
    check "postinst remembers the missed enable" test -e "$pending"
    run_script core-postinstall.sh "$root" "$deb" "${upgrade_args[@]}" 2>"$work/err"
    check "pending enable survives a second offline configuration" test -e "$pending"
    mv "$work/systemctl" "$work/bin/systemctl"
    mkdir -p "$root/run/systemd/system"
    run_script core-postinstall.sh "$root" "$deb" "${upgrade_args[@]}" 2>"$work/err"
    expect_calls "postinst finishes deferred activation" "systemctl daemon-reload
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service
$launcher start fuzevpnd.service"
    check "deferred activation consumes its marker" test ! -e "$pending"
    check "deferred activation success is quiet" test ! -s "$work/err"
    run_script core-postinstall.sh "$root" "$deb" "${upgrade_args[@]}"
    expect_calls "no re-enable after an administrator disables the units" "systemctl daemon-reload
$launcher try-restart fuzevpnd.service"
done

# An administrator may opt out while the package waits for systemctl.
root=$(new_root cancel-deferred running)
mv "$work/bin/systemctl" "$work/systemctl"
run_script core-postinstall.sh "$root" 1 configure "" 2>"$work/err"
expect_calls "a missing systemctl prevents starting the service even on a live host" ""
check "the warning describes how to cancel deferred activation" grep -Fq '/var/lib/fuzevpn/.enable-pending' "$work/err"
rm "$root/var/lib/fuzevpn/.enable-pending"
mv "$work/systemctl" "$work/bin/systemctl"
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "cancelling the retry leaves disabled units disabled" "systemctl daemon-reload
deb-systemd-invoke try-restart fuzevpnd.service"

# Removing while activation is pending cancels the retry, but a subsequent
# installation is again treated as a first install, including on dpkg.
root=$(new_root remove-deferred offline)
mkdir -p "$root/var/lib/fuzevpn"
touch "$root/var/lib/fuzevpn/.enable-pending"
mv "$work/bin/systemctl" "$work/systemctl"
run_script core-preremove.sh "$root" 1 remove 2>"$work/err"
check "removal cancels deferred enable" test ! -e "$root/var/lib/fuzevpn/.enable-pending"
check "no misleading warning for never enabled units" test ! -s "$work/err"
mv "$work/systemctl" "$work/bin/systemctl"
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "reinstallation enables the units after a cancelled retry" "systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service"

# D04. Both creators may fail if someone else has already created the group.
root=$(new_root missing-group offline)
echo 'group fuzevpn' >"$work/missing"
printf 'groupadd\naddgroup\n' >"$work/failing"
run_script core-postinstall.sh "$root" 1 configure "" 2>"$work/err"
expect_calls "postinst tries both group tools and still configures the service" "groupadd --system fuzevpn
addgroup --system fuzevpn
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service"
check "postinst gives the group recovery command" grep -Fq 'groupadd --system fuzevpn' "$work/err"
touch "$work/concurrent-group"
run_script core-postinstall.sh "$root" 0 2 2>"$work/err"
expect_calls "postinst rechecks even after both creators fail" "groupadd --system fuzevpn
addgroup --system fuzevpn"
check "concurrent group creation needs no warning" test ! -s "$work/err"
rm -f "$work/concurrent-group" "$work/missing" "$work/failing"

# A63. An unexpected systemd error is non-fatal but gives the operator the
# failed command, its output and the service to inspect. Test both launchers
# separately, without treating a policy refusal as a failed restart.
for deb in 0 1; do
    if [[ "$deb" == 1 ]]; then
        launcher=deb-systemd-invoke
        install_args=(configure "")
        upgrade_args=(configure 1.0.0)
    else
        launcher=systemctl
        install_args=(1)
        upgrade_args=(2)
    fi
    printf 'systemctl\ndeb-systemd-invoke\n' >"$work/failing"
    root=$(new_root "unit-fail-$deb" running)
    run_script core-postinstall.sh "$root" "$deb" "${install_args[@]}" 2>"$work/err"
    for action in "systemctl daemon-reload" "systemctl enable fuzevpnd-early-boot.service" \
            "systemctl enable fuzevpnd.service" "$launcher start fuzevpnd.service"; do
        check "postinst names failed $action" grep -Fq "$action failed" "$work/err"
    done
    check "postinst gives the reason from $launcher" grep -Fq "$launcher: simulated failure" "$work/err"
    check "postinst gives the diagnostic command" grep -Fq 'journalctl -u fuzevpnd.service' "$work/err"
    run_script core-postinstall.sh "$root" "$deb" "${upgrade_args[@]}" 2>"$work/err"
    check "postinst names failed upgrade on $launcher" grep -Fq "$launcher try-restart fuzevpnd.service failed" "$work/err"
    rm -f "$work/failing"
done
touch "$work/policy"
root=$(new_root unit-policy running)
run_script core-postinstall.sh "$root" 1 configure "" 2>"$work/err"
check "first installation honours policy-rc.d" test ! -s "$work/err"
run_script core-postinstall.sh "$root" 1 configure 1.0.0 2>"$work/err"
check "upgrade honours policy-rc.d" test ! -s "$work/err"
rm -f "$work/policy"

# F-03: the account OpenVPN runs under is created where it is missing,
# before the service is started or restarted, and only then.
account_call='useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment FuzeVPN OpenVPN client fuzevpn-openvpn'
printf 'passwd fuzevpn-openvpn\ngroup fuzevpn-openvpn\n' >"$work/missing"
root=$(new_root account-first running)
run_script core-postinstall.sh "$root" 0 1
expect_calls "first installation creates the account of OpenVPN before the start" "$account_call
systemctl daemon-reload
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service
systemctl start fuzevpnd.service"
root=$(new_root account-upgrade running)
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "upgrade creates the account of OpenVPN before the restart" "$account_call
systemctl daemon-reload
deb-systemd-invoke try-restart fuzevpnd.service"
root=$(new_root account-offline offline)
run_script core-postinstall.sh "$root" 1 configure ""
expect_calls "image build creates the account of OpenVPN" "$account_call
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service"
# A group of that name already there is reused, not created again.
printf 'passwd fuzevpn-openvpn\n' >"$work/missing"
root=$(new_root account-group running)
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "the account of OpenVPN joins an existing group of its name" "${account_call/--user-group/--gid fuzevpn-openvpn}
systemctl daemon-reload
deb-systemd-invoke try-restart fuzevpnd.service"
# useradd fails: adduser is tried, and whatever happens the service is still
# restarted (it then runs OpenVPN as root, as before).
printf 'passwd fuzevpn-openvpn\ngroup fuzevpn-openvpn\n' >"$work/missing"
printf 'useradd\nadduser\n' >"$work/failing"
root=$(new_root account-failing running)
status=0
run_script core-postinstall.sh "$root" 1 configure 1.0.0 2>"$work/err" || status=$?
check "postinst succeeds when the account cannot be created" test "$status" = 0
check "postinst says the account is missing and what follows" \
    grep -Fq 'account fuzevpn-openvpn is missing: OpenVPN will run as root' "$work/err"
check "postinst gives the command that creates the account" \
    grep -Fq "'useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin fuzevpn-openvpn'" "$work/err"
expect_calls "postinst restarts the service when the account cannot be created" "$account_call
adduser --system --group --no-create-home --home /nonexistent --shell /usr/sbin/nologin fuzevpn-openvpn
systemctl daemon-reload
deb-systemd-invoke try-restart fuzevpnd.service"
rm -f "$work/missing" "$work/failing"
# The account is in no group but its own, and the removal scripts leave it
# (a uid given again would inherit what an old one left).
check "the account of OpenVPN is never put in the fuzevpn group" \
    bash -c "! grep -E 'usermod|gpasswd|--groups|-a?G ' packaging/scripts/core-postinstall.sh | grep -q 'fuzevpn-openvpn'"
check "the removal scripts never delete an account or a group" \
    bash -c "! grep -Eq 'userdel|deluser|groupdel|delgroup' packaging/scripts/core-postremove.sh packaging/scripts/core-preremove.sh"
# The service looks the account up under the name the package creates.
check "the service and the package agree on the name of the account" \
    grep -q '^const AccountName = "fuzevpn-openvpn"$' daemon/internal/ovpn/confine_linux.go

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
# render ARCHITECTURE FILE: as tools/build-packages.sh renders it.
render() { sed "s|@REPO_URL@|$repo_url|g; s|@PKG_ARCH@|$1|g" "$2"; }
apt_root() {
    local root
    root=$(new_root "$1" offline)
    mkdir -p "$root/etc/apt/sources.list.d"
    render amd64 packaging/repo/fuzevpn.sources.in >"$root/etc/apt/sources.list.d/fuzevpn.sources"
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

# SELinux module of the RPM package: installed where SELinux is configured,
# before the daemon-reload that runs the generator again, and only when the
# same module is not already there.
selinux_cil=/usr/share/selinux/packages/fuzevpnd.cil
selinux_root() {
    local root
    root=$(new_root "$1" "$2")
    mkdir -p "$root/etc/selinux" "$root${selinux_cil%/*}"
    echo 'SELINUX=enforcing' >"$root/etc/selinux/config"
    cp packaging/selinux/fuzevpnd.cil "$root$selinux_cil"
    echo "$root"
}
selinux_sum=$(sha256sum <packaging/selinux/fuzevpnd.cil)
selinux_sum=${selinux_sum%% *}
root=$(selinux_root selinux-first running)
run_script core-postinstall.sh "$root" 0 1 2>"$work/err"
expect_calls "rpm %post 1 with SELinux: the module before the daemon-reload" "semodule --list-modules=full --checksum
semodule -X 200 -i $root$selinux_cil
systemctl daemon-reload
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service
systemctl start fuzevpnd.service"
check "installing the SELinux module is quiet" test ! -s "$work/err"
root=$(selinux_root selinux-image offline)
run_script core-postinstall.sh "$root" 0 1
expect_calls "image build with SELinux: the module is not loaded into the running kernel" "semodule --list-modules=full --checksum
semodule -n -X 200 -i $root$selinux_cil
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service"
# The checksum semodule prints for a CIL module is its SHA-256.
printf 'cil 100 base pp\n200 fuzevpnd                  cil          sha256:%s \n' "$selinux_sum" >"$work/semodule-list"
root=$(selinux_root selinux-same running)
run_script core-postinstall.sh "$root" 0 2
expect_calls "rpm %post 2: the same module is not installed again" "semodule --list-modules=full --checksum
systemctl daemon-reload
systemctl try-restart fuzevpnd.service"
printf '200 fuzevpnd                  cil          sha256:%s \n' "${selinux_sum//?/0}" >"$work/semodule-list"
root=$(selinux_root selinux-changed running)
run_script core-postinstall.sh "$root" 0 2
expect_calls "rpm %post 2: a changed module replaces the old one" "semodule --list-modules=full --checksum
semodule -X 200 -i $root$selinux_cil
systemctl daemon-reload
systemctl try-restart fuzevpnd.service"
# The same module installed by an administrator, at another priority, does
# not count: the package keeps its own at 200.
printf '400 fuzevpnd                  cil          sha256:%s \n' "$selinux_sum" >"$work/semodule-list"
root=$(selinux_root selinux-local running)
run_script core-postinstall.sh "$root" 0 2
expect_calls "rpm %post 2: a module of the administrator does not replace the package's" "semodule --list-modules=full --checksum
semodule -X 200 -i $root$selinux_cil
systemctl daemon-reload
systemctl try-restart fuzevpnd.service"
rm -f "$work/semodule-list"
# A failure is said, with the way to retry, and changes nothing else.
echo semodule >"$work/failing"
root=$(selinux_root selinux-failing running)
status=0
run_script core-postinstall.sh "$root" 0 1 2>"$work/err" || status=$?
check "postinst succeeds when the SELinux module cannot be installed" test "$status" = 0
expect_calls "postinst goes on when the SELinux module cannot be installed" "semodule --list-modules=full --checksum
semodule -X 200 -i $root$selinux_cil
systemctl daemon-reload
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service
systemctl start fuzevpnd.service"
check "postinst says the SELinux module is missing" grep -q 'SELinux module fuzevpnd could not be installed (semodule exit 1)' "$work/err"
check "postinst shows the error of semodule" grep -q 'semodule: simulated failure' "$work/err"
check "postinst gives the command that installs the SELinux module" grep -Fq "semodule -X 200 -i $selinux_cil" "$work/err"
rm -f "$work/failing"
# The same without semodule: SELinux is configured, but its tools are not
# there (yet).
mv "$work/bin/semodule" "$work/semodule"
for argument in 1 2; do
    root=$(selinux_root "selinux-no-tool-$argument" running)
    status=0
    run_script core-postinstall.sh "$root" 0 "$argument" 2>"$work/err" || status=$?
    check "postinst $argument succeeds without semodule" test "$status" = 0
    check "postinst $argument says semodule is missing" \
        grep -q 'SELinux module fuzevpnd could not be installed (semodule is missing: install policycoreutils)' "$work/err"
    check "postinst $argument gives the command to run once semodule is there" \
        grep -Fq "semodule -X 200 -i $selinux_cil" "$work/err"
done
expect_calls "postinst goes on without semodule" "systemctl daemon-reload
systemctl try-restart fuzevpnd.service"
root=$(selinux_root selinux-no-tool-unconfigured running)
rm "$root/etc/selinux/config"
run_script core-postinstall.sh "$root" 0 2 2>"$work/err"
check "postinst says nothing about semodule where SELinux is not configured" test ! -s "$work/err"
mv "$work/semodule" "$work/bin/semodule"
# Nothing without SELinux configured, nor without the module (deb).
root=$(selinux_root selinux-unconfigured running)
rm "$root/etc/selinux/config"
run_script core-postinstall.sh "$root" 0 2
expect_calls "rpm %post 2 without SELinux configured: no semodule" "systemctl daemon-reload
systemctl try-restart fuzevpnd.service"
root=$(selinux_root selinux-deb running)
rm "$root$selinux_cil"
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "postinst without the module file (deb): no semodule" "systemctl daemon-reload
deb-systemd-invoke try-restart fuzevpnd.service"

# The resolv.conf that versions up to 1.0.2 left with the type of /etc gets
# its own back, where SELinux is enabled, before the service restarts.
printf '200 fuzevpnd                  cil          sha256:%s \n' "$selinux_sum" >"$work/semodule-list"
root=$(selinux_root selinux-resolv running)
echo 'nameserver 192.0.2.1' >"$root/etc/resolv.conf"
touch "$work/selinux-enabled"
run_script core-postinstall.sh "$root" 0 2 2>"$work/err"
expect_calls "rpm %post 2 under SELinux: resolv.conf relabeled before the restart" "semodule --list-modules=full --checksum
restorecon $root/etc/resolv.conf
systemctl daemon-reload
systemctl try-restart fuzevpnd.service"
check "relabeling resolv.conf is quiet" test ! -s "$work/err"
echo restorecon >"$work/failing"
status=0
run_script core-postinstall.sh "$root" 0 2 2>"$work/err" || status=$?
check "postinst succeeds when resolv.conf cannot be relabeled" test "$status" = 0
check "postinst gives the command that relabels resolv.conf" grep -Fq 'restorecon -v /etc/resolv.conf' "$work/err"
rm -f "$work/failing"
rm "$root/etc/resolv.conf"
run_script core-postinstall.sh "$root" 0 2
expect_calls "postinst without resolv.conf: nothing to relabel" "semodule --list-modules=full --checksum
systemctl daemon-reload
systemctl try-restart fuzevpnd.service"
rm -f "$work/selinux-enabled" "$work/semodule-list"
root=$(new_root resolv-no-selinux running)
mkdir -p "$root/etc" && echo 'nameserver 192.0.2.1' >"$root/etc/resolv.conf"
run_script core-postinstall.sh "$root" 1 configure 1.0.0
expect_calls "postinst without SELinux enabled: resolv.conf left alone" "systemctl daemon-reload
deb-systemd-invoke try-restart fuzevpnd.service"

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
render arm64 packaging/scripts/core-preinstall.sh >"$work/core-preinstall.sh"
check "core-preinstall.sh: every variable rendered" bash -c "! grep -Eq '@[A-Z_]+@' '$work/core-preinstall.sh'"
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

# First installation over a source written from the instructions of 1.0.1 to
# 1.0.7, which had no Architectures line: it becomes the packaged file. Fixed
# text: it is history.
recent_manual="# FuzeVPN updates. Installed by the fuzevpn-core package.
Types: deb
URIs: $repo_url/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/fuzevpn-archive-keyring.gpg"
new_packaged=$(render arm64 packaging/repo/fuzevpn.sources.in)
preinst_case recent-first "$recent_manual" install
check "preinst first installation: the 1.0.7 hand-written source becomes the packaged one" \
    same_file "$source" "$new_packaged"
check "preinst first installation notes no removal" test ! -e "$root/var/lib/fuzevpn/.package-removed"
for arguments in "upgrade 1.0.7-1" "install 1.0.7-1"; do
    # shellcheck disable=SC2086 # two words
    preinst_case recent-known "$recent_manual" $arguments
    check "preinst $arguments leaves the 1.0.7 conffile, which dpkg replaces" same_file "$source" "$recent_manual"
done
preinst_case new-first "$new_packaged" install
check "preinst first installation leaves the packaged text" same_file "$source" "$new_packaged"
preinst_case recent-changed "${recent_manual/stable/testing}" install
check "preinst first installation leaves a local change unchanged" same_file "$source" "${recent_manual/stable/testing}"

# Anything else is left alone: a first installation over the 1.0.0 text (its
# key is elsewhere), rpm, the packaged text, a real local change.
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

# Reinstallation after a removal, /var/lib/fuzevpn erased by hand since: the
# units are enabled again and the service started, as with the marker of the
# removal still there. An upgrade never makes it look like a reinstallation.
removed=var/lib/fuzevpn/.package-removed
root=$(new_root preinst-reinstall running)
run_script "$work/core-preinstall.sh" "$root" 1 install 1.0.0-1
check "preinst install after a removal notes the removal" test -e "$root/$removed"
check "preinst install after a removal keeps the state directory private" \
    test "$(stat -c %a "$root/var/lib/fuzevpn")" = 700
run_script core-postinstall.sh "$root" 1 configure 1.0.0-1
expect_calls "reinstallation without the state directory enables and starts the service" "systemctl daemon-reload
systemctl enable fuzevpnd-early-boot.service
systemctl enable fuzevpnd.service
deb-systemd-invoke start fuzevpnd.service"
check "reinstallation consumes the note of the preinst" test ! -e "$root/$removed"
for arguments in "upgrade 1.0.0-1" install 1 2; do
    root=$(new_root preinst-no-removal running)
    # shellcheck disable=SC2086 # one or two words
    run_script "$work/core-preinstall.sh" "$root" 1 $arguments
    check "preinst $arguments notes no removal" test ! -e "$root/$removed"
done

# --- core-preremove.sh -------------------------------------------------------

# Removal without a running systemd: the units are disabled anyway (no
# dangling link in *.wants), and the recovery is asked. fuzevpnd itself tells
# a chroot from the running system and leaves the network of the latter
# alone (daemon/cmd/fuzevpnd/root_linux.go, tested there).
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

# D05. An error in any one step must be reported without masking another
# error or preventing the remaining removal steps.
for deb in 0 1; do
    if [[ "$deb" == 1 ]]; then
        launcher=deb-systemd-invoke
        arg=remove
    else
        launcher=systemctl
        arg=0
    fi
    root=$(new_root "removal-failure-$deb" running)
    fake_daemon "$root"
    for action in "$launcher stop fuzevpnd.service" "systemctl disable fuzevpnd.service" \
            "systemctl disable fuzevpnd-early-boot.service" "systemctl daemon-reload" ""; do
        echo "$action" >"$work/failing"
        run_script core-preremove.sh "$root" "$deb" "$arg" 2>"$work/err"
        expect_calls "removal continues through recovery after $action" "$launcher stop fuzevpnd.service
systemctl disable fuzevpnd.service
systemctl disable fuzevpnd-early-boot.service
fuzevpnd --recover-network"
        run_script core-postremove.sh "$root" "$deb" "$arg" 2>>"$work/err"
        expect_calls "reload is requested when systemd is running" "systemctl daemon-reload"
        if [[ -z "$action" ]]; then
            check "successful removal is quiet" test ! -s "$work/err"
        else
            check "removal identifies $action" grep -Fq "$action failed (exit 1)" "$work/err"
            check "removal shows error output for $action" grep -Fq "simulated failure" "$work/err"
            check "only the failed step is reported" test "$(grep -c 'warning -' "$work/err")" = 1
        fi
    done
done
rm -f "$work/failing"
touch "$work/policy"
root=$(new_root removal-policy running)
run_script core-preremove.sh "$root" 1 remove 2>"$work/err"
check "prerm honours policy-rc.d" test ! -s "$work/err"
rm -f "$work/policy"
root=$(new_root removal-offline offline)
echo 'systemctl' >"$work/failing"
run_script core-preremove.sh "$root" 1 remove 2>"$work/err"
expect_calls "prerm only disables the units offline" "systemctl disable fuzevpnd.service
systemctl disable fuzevpnd-early-boot.service"
check "offline removal reports both failures" test "$(grep -c 'warning -' "$work/err")" = 2
run_script core-postremove.sh "$root" 1 remove 2>"$work/err"
expect_calls "postrm does not reload offline" ""
check "offline postrm is quiet" test ! -s "$work/err"
rm -f "$work/failing"

# A recovery that fails does not stop the removal, but says so, with what to
# do when the network stays blocked: the command goes away with the package.
root=$(new_root remove-recovery-fails offline)
fake_daemon "$root"
echo 'echo "nft: Operation not permitted" >&2; exit 1' >>"$root/usr/sbin/fuzevpnd"
status=0
output=$(run_script core-preremove.sh "$root" 1 remove 2>&1) || status=$?
check "prerm remove succeeds when the recovery fails" test "$status" = 0
check "prerm remove says the rules were not removed" grep -q "could not be removed" <<<"$output"
check "prerm remove shows the error of the recovery" grep -q "nft: Operation not permitted" <<<"$output"
check "prerm remove gives the rescue commands" grep -q "nft delete table inet fuzevpn; nft delete table arp fuzevpn" <<<"$output"
check "prerm remove leaves .package-removed when the recovery fails" test -e "$root/var/lib/fuzevpn/.package-removed"

root=$(new_root remove-recovery-quiet offline)
fake_daemon "$root"
echo 'echo "network recovered"' >>"$root/usr/sbin/fuzevpnd"
output=$(run_script core-preremove.sh "$root" 1 remove 2>&1)
check "prerm remove prints nothing when the recovery succeeds" test -z "$output"

for argument in upgrade 1; do
    root=$(new_root "upgrade-prerm-$argument" running)
    fake_daemon "$root"
    run_script core-preremove.sh "$root" 1 "$argument"
    expect_calls "prerm $argument does nothing" ""
    check "prerm $argument leaves no marker" test ! -e "$root/var/lib/fuzevpn/.package-removed"
done

# --- gui-postremove.sh -------------------------------------------------------

# The interface removed alone leaves the service, the tunnel and the kill
# switch: the removal says so, with the way out of each package manager. It
# says nothing on an upgrade or a purge, nor without the service.
for argument in remove 0 upgrade purge 1; do
    root=$(new_root "gui-alone-$argument" running)
    fake_daemon "$root"
    status=0
    run_script gui-postremove.sh "$root" 1 "$argument" >"$work/out" 2>&1 || status=$?
    check "gui postrm $argument succeeds" test "$status" = 0
    expect_calls "gui postrm $argument leaves the service and the protection alone" ""
    case "$argument" in
        remove) command='sudo apt remove fuzevpn-core' ;;
        0) command='sudo dnf remove fuzevpn-core' ;;
        *) command= ;;
    esac
    if [[ -n "$command" ]]; then
        check "gui postrm $argument says the protection stays with fuzevpn-core" \
            bash -c 'grep -q "If the fuzevpn-core package stays" "$1" && grep -q "kill switch" "$1"' _ "$work/out"
        check "gui postrm $argument says how to release the network" grep -q 'fuzevpn disconnect$' "$work/out"
        check "gui postrm $argument says how to remove the service" grep -q "$command\$" "$work/out"
    else
        check "gui postrm $argument says nothing" test ! -s "$work/out"
    fi
    root=$(new_root "gui-without-service-$argument" running)
    run_script gui-postremove.sh "$root" 1 "$argument" >"$work/out" 2>&1
    check "gui postrm $argument without the service says nothing" test ! -s "$work/out"
done
# The guides give the command that removes both packages: a graphical package
# manager may not show what the script says.
for doc in README.md README.fr.md docs/distribution.md packaging/README.Linux.md; do
    check "$doc: removing both packages" \
        bash -c 'grep -q "sudo apt remove fuzevpn fuzevpn-core" "$1" && grep -q "sudo dnf remove fuzevpn fuzevpn-core" "$1"' _ "$doc"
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

# The SELinux module leaves with its file, before the daemon-reload: erase,
# or downgrade to a version without it. An upgrade keeps it.
printf 'cil 100 base pp\n200 fuzevpnd                  cil\n' >"$work/semodule-list"
root=$(selinux_root postrm-selinux-erase running)
rm "$root$selinux_cil"
run_script core-postremove.sh "$root" 0 0 2>"$work/err"
expect_calls "rpm %postun 0: the SELinux module is removed before the daemon-reload" "semodule --list-modules=full
semodule -X 200 -r fuzevpnd
systemctl daemon-reload"
check "removing the SELinux module is quiet" test ! -s "$work/err"
root=$(selinux_root postrm-selinux-upgrade running)
run_script core-postremove.sh "$root" 0 1
expect_calls "rpm %postun 1, the new version has the module: kept" "systemctl daemon-reload"
root=$(selinux_root postrm-selinux-downgrade running)
rm "$root$selinux_cil"
run_script core-postremove.sh "$root" 0 1
expect_calls "rpm %postun 1, the new version has no module: removed" "semodule --list-modules=full
semodule -X 200 -r fuzevpnd
systemctl daemon-reload"
root=$(selinux_root postrm-selinux-image offline)
rm "$root$selinux_cil"
run_script core-postremove.sh "$root" 0 0
expect_calls "rpm %postun 0 in an image: the module is removed from the store only" "semodule --list-modules=full
semodule -n -X 200 -r fuzevpnd"
echo 'semodule -X 200 -r fuzevpnd' >"$work/failing"
root=$(selinux_root postrm-selinux-failing running)
rm "$root$selinux_cil"
status=0
run_script core-postremove.sh "$root" 0 0 2>"$work/err" || status=$?
check "postrm succeeds when the SELinux module cannot be removed" test "$status" = 0
check "postrm says the SELinux module is still there" grep -q 'SELinux module fuzevpnd could not be removed (semodule exit 1)' "$work/err"
check "postrm says all that the SELinux module left there allows" \
    grep -Fq 'mount over /etc/shadow, /etc/gshadow and /etc/selinux, and systemd generators read their labels and the context of PID 1 and query the policy.' "$work/err"
check "postrm gives the command that removes the SELinux module" grep -Fq 'semodule -X 200 -r fuzevpnd' "$work/err"
expect_calls "postrm reloads systemd after a failed module removal" "semodule --list-modules=full
semodule -X 200 -r fuzevpnd
systemctl daemon-reload"
rm -f "$work/failing"
# Only the module of the package: none, or one of the administrator at
# another priority, is left alone.
printf '400 fuzevpnd                  cil\n' >"$work/semodule-list"
root=$(selinux_root postrm-selinux-local running)
rm "$root$selinux_cil"
run_script core-postremove.sh "$root" 0 0
expect_calls "rpm %postun 0 leaves a module of the administrator" "semodule --list-modules=full
systemctl daemon-reload"
rm -f "$work/semodule-list"
root=$(selinux_root postrm-selinux-absent running)
rm "$root$selinux_cil"
run_script core-postremove.sh "$root" 0 0
expect_calls "rpm %postun 0 without the module installed" "semodule --list-modules=full
systemctl daemon-reload"

# The file, its name, its rules, and the same rules in the documentation.
check "the SELinux module is installed by the RPM package only" \
    bash -c "grep -A3 -x '  - src: packaging/selinux/fuzevpnd.cil' packaging/nfpm-core.yaml | grep -qx '    dst: $selinux_cil' &&
        grep -A3 -x '  - src: packaging/selinux/fuzevpnd.cil' packaging/nfpm-core.yaml | grep -qx '    packager: rpm'"
check "the scripts install and remove the module the package installs" \
    bash -c "grep -q 'root$selinux_cil' packaging/scripts/core-postinstall.sh && grep -q 'root$selinux_cil' packaging/scripts/core-postremove.sh"
# The mounts, and what the generator reads to decide on them, in the domain
# that only some policies give it: an optional block, or the module would not
# load on the others (EL 9).
check "the SELinux module allows exactly the mounts of the read-only paths and the questions of the generator" \
    test "$(grep -v '^;' packaging/selinux/fuzevpnd.cil | grep -v '^$')" = "(allow init_t shadow_t (file (mounton)))
(allow init_t selinux_config_t (dir (mounton)))
(optional fuzevpnd_generator
    (allow systemd_generic_generator_t shadow_t (file (getattr)))
    (allow systemd_generic_generator_t selinux_config_t (dir (getattr)))
    (allow systemd_generic_generator_t init_t (process (getattr)))
    (allow systemd_generic_generator_t security_t (file (getattr open read write)))
    (allow systemd_generic_generator_t security_t (security (compute_av))))"
check "docs/architecture.md gives the rules of the SELinux module" \
    test "$(sed -n '/^  (allow init_t/,/^  ```/{/^  ```/d;s/^  //;p}' docs/architecture.md)" = \
    "$(grep -v '^;' packaging/selinux/fuzevpnd.cil | grep -v '^$')"

# --- Repository files and manual instructions -------------------------------

sed "s|@REPO_URL@|$repo_url|g" packaging/repo/fuzevpn.repo.in >"$work/fuzevpn.repo"
# The heredoc that writes the APT source by hand, run by a shell in which
# dpkg names each architecture in turn.
awk '
    /tee \/etc\/apt\/sources.list.d\/fuzevpn.sources .*<<EOF$/ { inside = 1; print "cat <<EOF"; next }
    inside { print }
    inside && /^EOF$/ { exit }
' docs/distribution.md >"$work/manual.sh"
check "docs/distribution.md: APT source heredoc found" test -s "$work/manual.sh"
for arch in amd64 arm64; do
    render "$arch" packaging/repo/fuzevpn.sources.in >"$work/fuzevpn.sources"
    tests=$((tests + 1))
    if ! diff <(dpkg() { [[ "$*" == --print-architecture ]] && echo "$arch"; }; . "$work/manual.sh") "$work/fuzevpn.sources" >"$work/err"; then
        fail "docs/distribution.md: the APT source differs from packaging/repo/fuzevpn.sources.in ($arch; dpkg would ask about the conffile)"
        cat "$work/err" >&2
    fi
done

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

# A66. Expand the two documented filename patterns in a shell without ever
# invoking dnf. Each file should be passed once even with both RPMs present.
mkdir "$work/rpms"
touch "$work/rpms"/fuzevpn{,-core}-1.0.1-1.x86_64.rpm
for doc in README.md README.fr.md; do
    read -r -a patterns <<<"$(sed -n 's/^sudo dnf install //p' "$doc")"
    (
        cd "$work/rpms"
        # shellcheck disable=SC2206 # glob expansion is what is being tested
        files=(${patterns[@]})
        printf '%s\n' "${files[@]}" | sort
    ) >"$work/rpm-args"
    check "$doc: both RPMs selected exactly once" \
        cmp -s "$work/rpm-args" <(printf '%s\n' ./fuzevpn{,-core}-1.0.1-1.x86_64.rpm | sort)
done

# --- Texts for the users -----------------------------------------------------

# What a removal leaves, with the commands that remove it.
for doc in docs/distribution.md packaging/README.Linux.md; do
    check "$doc: removing the account and the group" \
        bash -c 'grep -Fq "sudo userdel fuzevpn-openvpn; sudo groupdel fuzevpn" "$1"' _ "$doc"
    check "$doc: removing the files of each account" \
        bash -c 'grep -Fq "rm -rf \"\${XDG_STATE_HOME:-\$HOME/.local/state}/fuzevpn\"" "$1" &&
            grep -Fq "\"\${XDG_CONFIG_HOME:-\$HOME/.config}/autostart/com.fuzevpn.FuzeVPN.desktop\"" "$1"' _ "$doc"
done
# The installed guide names every setting the command completes.
settings=$(sed -n 's/.*compgen -W "\(killswitch [^"]*\)".*/\1/p' packaging/completions/fuzevpn.bash)
check "the completion lists the settings" test -n "$settings"
for setting in $settings; do
    check "packaging/README.Linux.md lists fuzevpn set $setting" \
        grep -q "^    fuzevpn set $setting " packaging/README.Linux.md
done
# Whoever gets the binaries is told where the source is, in both packages.
check "THIRD_PARTY_NOTICES.md gives the address of the source" \
    grep -Fq '<https://github.com/FuzeVPN/linux-app>' THIRD_PARTY_NOTICES.md
for package in core gui; do
    check "nfpm-$package.yaml installs THIRD_PARTY_NOTICES.md" \
        grep -Fqx '  - src: THIRD_PARTY_NOTICES.md' "packaging/nfpm-$package.yaml"
done

# --- Workflows ---------------------------------------------------------------

# The packages are built on the oldest supported base, in a container: its
# runners are retired before its support ends.
check "the package job builds in the ubuntu:22.04 image" \
    bash -c 'sed -n "/^  package:/,/^  install-test:/p" .github/workflows/linux.yml | grep -qx "    container: ubuntu:22.04"'
# Its steps run with pipefail (shell: bash): a reader that stops before the
# end makes the command before it fail. Comments aside.
check "no step of the package job closes a pipe early" \
    bash -c '! sed -n "/^  package:/,/^  install-test:/p" .github/workflows/linux.yml | grep -v "^ *#" |
        grep -Eq "\| *(head|grep +-[a-zA-Z]*[qm])"'
check "no job needs a runner that is retired" \
    bash -c '! grep -Eq "(runner|runs-on): ubuntu-(20|22)\." .github/workflows/*.yml'
check "an action is pinned to one commit in all the workflows" \
    bash -c '[ -z "$(sed -n "s/^ *- *uses: *//p; s/^ *uses: *//p" .github/workflows/*.yml | sort -u | cut -d@ -f1 | uniq -d)" ]'

# --- nfpm definitions --------------------------------------------------------

# listed FILE deb|rpm: the packages a definition depends on, recommends or
# suggests, one per line, without versions nor alternatives. The lists of the
# rpm override replace the ones of the top level that they name.
listed() {
    awk -v format="$2" '
        /^[a-z]/ { section = ($1 == "overrides:") ? "overrides" : "top"; list = $1 }
        section == "overrides" && /^  [a-z]/ { override = $1 }
        section == "overrides" && /^    [a-z]/ { list = $1 }
        $1 != "-" || list !~ /^(depends|recommends|suggests):$/ { next }
        section == "top" { if (format == "deb") print }
        section == "overrides" { if (override == format ":") print }
    ' "$1" | sed -E 's/^ *- //; s/ *\| */\n/g' | sed -E 's/[ (].*//'
}
for package in core gui; do
    for format in deb rpm; do
        names=$(listed "packaging/nfpm-$package.yaml" "$format")
        check "nfpm-$package.yaml: dependencies read ($format)" test "$(wc -l <<<"$names")" -ge 5
        for name in $names; do
            check "docs/distribution.md names the $format dependency $name of nfpm-$package.yaml" \
                bash -c 'sed -n "/^Dépendances déclarées/,/^Sans les paquets/p" docs/distribution.md | grep -Fq "\`$1\`"' _ "$name"
        done
    done
done
# The command has no authorities of its own.
for format in deb rpm; do
    check "fuzevpn-core depends on ca-certificates ($format)" \
        grep -Fqx ca-certificates <<<"$(listed packaging/nfpm-core.yaml "$format")"
done
# rpm orders a transaction by the declared dependencies only: what the
# postinstall runs comes first.
for name in /bin/sh coreutils grep shadow-utils systemd; do
    check "fuzevpn-core.rpm depends on $name, which its script needs" \
        grep -Fqx "$name" <<<"$(listed packaging/nfpm-core.yaml rpm)"
done
# Every directory above a tree belongs to the RPM package that creates it.
for entry in core:/usr/share/doc/fuzevpn-core gui:/usr/share/doc/fuzevpn gui:/usr/lib/fuzevpn; do
    check "the RPM package owns ${entry#*:}" \
        bash -c 'grep -Fx -A2 -- "  - dst: $2" "packaging/nfpm-$1.yaml" | tr -s " \n" " " | grep -Fq -- "- dst: $2 type: dir packager: rpm"' \
        _ "${entry%%:*}" "${entry#*:}"
done
check "fuzevpn depends on the ayatana library it links, without alternative" \
    grep -qx '  - libayatana-appindicator3-1' packaging/nfpm-gui.yaml
check "fuzevpn declares its glibc floor (deb)" grep -q 'libc6 (>= 2.34)' packaging/nfpm-gui.yaml
check "fuzevpn declares its glibc floor (rpm)" grep -q 'libc.so.6(GLIBC_2.34)' packaging/nfpm-gui.yaml
check "the AppStream release is rendered, not written by hand" \
    grep -q '<release version="${VERSION}" date="${RELEASE_DATE}"/>' packaging/desktop/com.fuzevpn.FuzeVPN.metainfo.xml
check "the package installs the rendered AppStream file" \
    grep -q 'src: build/pkg/com.fuzevpn.FuzeVPN.metainfo.xml' packaging/nfpm-gui.yaml
check "no zypper promise in nfpm-core.yaml" bash -c '! grep -q "DNF / YUM / zypper" packaging/nfpm-core.yaml'

# Exercise the real date validation and manifest with fake build tools.
bash packaging/tests/build-packages.sh
bash packaging/completions/test-fuzevpn.sh

# --- systemd unit ------------------------------------------------------------

unit=packaging/systemd/fuzevpnd.service
directive() { grep -qx "$1" "$unit"; }
check "unit: /etc stays writable (resolv.conf)" directive 'ReadWritePaths=/etc'
# F-03: what gives root to whoever writes it is read-only. Every path is
# optional (a missing one must not keep the service from starting), none is
# /etc itself or resolv.conf, and the paths the finding names are there.
read_only=$(grep '^ReadOnlyPaths=' "$unit" | sed 's/^ReadOnlyPaths=//' | tr ' ' '\n')
check "unit: read-only paths are set" test -n "$read_only"
check "unit: every read-only path is optional and under /etc" \
    bash -c '! grep -Evq "^-/etc/[a-zA-Z0-9._/-]*[a-zA-Z0-9]\$" <<<"$1"' _ "$read_only"
check "unit: resolv.conf is not read-only" bash -c '! grep -q resolv <<<"$1"' _ "$read_only"
for path in sudoers sudoers.d systemd cron.d pam.d polkit-1 passwd group ld.so.preload modprobe.d \
    alternatives ld.so.cache sudo.conf tmpfiles.d fstab default sysconfig NetworkManager apparmor.d; do
    check "unit: /etc/$path is read-only" grep -qx -- "-/etc/$path" <<<"$read_only"
done
# The SELinux policy of Fedora and EL forbids systemd to mount over these
# unless the module of the RPM package is loaded: with them in the unit, the
# service would not start there without it (226/NAMESPACE). The generator
# adds each one where systemd may mount over it.
for path in shadow gshadow selinux; do
    check "unit: /etc/$path is left to the generator" bash -c '! grep -qx -- "$1" <<<"$2"' _ "-/etc/$path" "$read_only"
done
check "unit: read-only file system, one writable path" \
    bash -c "grep -qx 'ProtectSystem=strict' $unit && [ \"\$(grep -c '^ReadWritePaths=' $unit)\" = 1 ]"
# Read-only, and never hidden (yes, tmpfs): the vault recognizes a recreated
# account by its home directory.
check "unit: home directories visible, read-only" test "$(grep '^ProtectHome=' "$unit")" = ProtectHome=read-only
# The unit that installs the blocking comes before the network, and before
# the service.
check "early boot unit: before the network and the service" \
    grep -qx 'Before=network-pre.target fuzevpnd.service' packaging/systemd/fuzevpnd-early-boot.service
check "the preset is installed by the RPM package only" \
    bash -c "grep -A3 -x '  - src: packaging/systemd/80-fuzevpn.preset' packaging/nfpm-core.yaml | grep -qx '    dst: /usr/lib/systemd/system-preset/80-fuzevpn.preset' &&
        grep -A3 -x '  - src: packaging/systemd/80-fuzevpn.preset' packaging/nfpm-core.yaml | grep -qx '    packager: rpm'"
if command -v systemd-analyze >/dev/null 2>&1 && [[ -e /usr/lib/systemd/system/sysinit.target ]]; then
    check "units: loaded by systemd without an ordering cycle, enabled by the preset" \
        bash packaging/tests/units.sh
else
    echo "skip: units.sh (no systemd)"
fi
check "unit: state and runtime directories" bash -c "grep -qx 'StateDirectory=fuzevpn' $unit && grep -qx 'RuntimeDirectory=fuzevpn' $unit"
check "unit: modules can be loaded (no ProtectKernelModules)" bash -c "! grep -q '^ProtectKernelModules=' $unit"
check "unit: CAP_SYS_MODULE and CAP_NET_ADMIN kept" bash -c "grep -q '^CapabilityBoundingSet=.*CAP_NET_ADMIN' $unit && grep -q '^CapabilityBoundingSet=.*CAP_SYS_MODULE' $unit"
check "unit: netlink allowed" bash -c "grep -q '^RestrictAddressFamilies=.*AF_NETLINK' $unit"
check "unit: /dev/net/tun allowed" directive 'DeviceAllow=/dev/net/tun rw'
check "unit: module system calls allowed" bash -c "grep -q '^SystemCallFilter=.*@module' $unit"
check "unit: other accounts' /proc stays readable (no ProtectProc)" bash -c "! grep -q '^ProtectProc=' $unit"
check "unit: the clock state can be read (adjtimex allowed, no ProtectClock)" bash -c "grep -q '^SystemCallFilter=.*adjtimex' $unit && ! grep -q '^ProtectClock=' $unit"
check "unit: the clock cannot be changed (no CAP_SYS_TIME)" bash -c "grep -q '^CapabilityBoundingSet=' $unit && ! grep -q '^CapabilityBoundingSet=.*CAP_SYS_TIME' $unit"
# F-03: OpenVPN is started under its own account. The service needs
# CAP_SETUID and CAP_SETGID to start it, CAP_CHOWN to give it its directory
# and CAP_KILL to stop it; the child can gain nothing back.
caps=$(grep '^CapabilityBoundingSet=' "$unit" | sed 's/^CapabilityBoundingSet=//' | tr ' ' '\n' | sort | tr '\n' ' ')
check "unit: exactly the capabilities the service uses" \
    test "$caps" = "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_NET_ADMIN CAP_NET_RAW CAP_SETGID CAP_SETUID CAP_SYS_MODULE "
check "unit: one bounding set" test "$(grep -c '^CapabilityBoundingSet=' "$unit")" = 1
check "unit: no executable gains privileges (confined OpenVPN)" directive 'NoNewPrivileges=yes'
check "unit: the calls that change the account are allowed" bash -c "grep -q '^SystemCallFilter=@system-service ' $unit"
check "unit: no ambient capability for the service itself" bash -c "! grep -q '^AmbientCapabilities=' $unit"

# --- systemd generator -------------------------------------------------------

generator=packaging/systemd/fuzevpnd-generator
check "generator: installed where systemd runs generators, executable" \
    bash -c "grep -A2 -x '  - src: $generator' packaging/nfpm-core.yaml | grep -qx '    dst: /usr/lib/systemd/system-generators/fuzevpnd-generator' &&
        grep -A2 -x '  - src: $generator' packaging/nfpm-core.yaml | grep -qx '    file_info: {mode: 0755}'"
check "generator: POSIX shell" bash -c "head -1 $generator | grep -qx '#!/bin/sh'"
# generate NAME MOUNTS: runs the generator against a root whose
# /proc/self/mounts holds MOUNTS (absent when "-"). Prints the read-only
# paths it added, one per line.
generate() {
    local root=$work/generator/$1
    mkdir -p "$root/proc/self" "$root/out"
    [[ "$2" == - ]] || printf '%s' "$2" >"$root/proc/self/mounts"
    if ! FUZEVPN_PKG_ROOT=$root sh "$generator" "$root/out" "$root/out" "$root/out"; then
        echo "generator failed"
        return
    fi
    if [[ -d "$root/out/fuzevpnd.service.d" ]]; then
        cat "$root/out/fuzevpnd.service.d"/*.conf | grep '^ReadOnlyPaths=' | sed 's/^ReadOnlyPaths=//' | tr ' ' '\n'
    fi
}
mounts='sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
/dev/vda1 / ext4 rw,relatime 0 0
'
generated=$(generate plain "$mounts" || true)
check "generator: without SELinux, adds exactly shadow, gshadow and selinux" \
    test "$generated" = "$(printf '%s\n' -/etc/shadow -/etc/gshadow -/etc/selinux)"
check "generator: the drop-in is a [Service] section" \
    grep -qx '\[Service\]' "$work/generator/plain/out/fuzevpnd.service.d/50-security-files.conf"
selinux_mounts="${mounts}selinuxfs /sys/fs/selinux selinuxfs rw,nosuid,noexec,relatime 0 0
"
check "generator: SELinux policy loaded but unreadable, adds nothing" \
    test -z "$(generate selinux "$selinux_mounts")"
check "generator: /proc/self/mounts unreadable, adds nothing" test -z "$(generate absent -)"
check "generator: /proc/self/mounts empty, adds nothing" test -z "$(generate empty '')"
check "generator: without arguments, fails" bash -c "! sh $generator 2>/dev/null"

# Under SELinux, a path is added where the loaded policy lets PID 1 mount
# over it. A fake selinuxfs: the class files, and an "access" file that is a
# regular file holding the expected request then the reply. The generator
# writes its request over the first bytes and reads the reply after them,
# as from the kernel: the file is unchanged when the request was the
# expected one. A fake stat gives the labels of $root/labels.
mkdir -p "$work/generator-bin"
cat >"$work/generator-bin/stat" <<'EOF'
#!/bin/sh
[ "$1 $2 $3 $4" = "-L -c %C --" ] || exit 3
label=$(awk -v path="${5#"$FUZEVPN_PKG_ROOT"}" '$1 == path { print $2 }' "$FUZEVPN_PKG_ROOT/labels")
[ -n "$label" ] || exit 1
echo "$label"
EOF
chmod +x "$work/generator-bin/stat"
# selinux_case NAME "PATH LABEL"... : a root where the paths exist with these
# labels, PID 1 runs as system_u:system_r:init_t:s0, the classes file and dir
# are 6 and 7, mounton their 18th permission.
selinux_case() {
    local root=$work/generator/$1 path label class spec
    shift
    mkdir -p "$root/proc/self" "$root/proc/1/attr" "$root/out" "$root/etc"
    printf '%s' "$selinux_mounts" >"$root/proc/self/mounts"
    printf 'system_u:system_r:init_t:s0\0' >"$root/proc/1/attr/current"
    for class in file:6 dir:7; do
        mkdir -p "$root/sys/fs/selinux/class/${class%:*}/perms"
        echo "${class#*:}" >"$root/sys/fs/selinux/class/${class%:*}/index"
        echo 18 >"$root/sys/fs/selinux/class/${class%:*}/perms/mounton"
    done
    : >"$root/labels"
    for spec in "$@"; do
        path=${spec%% *} label=${spec#* }
        if [[ "$path" == /etc/selinux ]]; then mkdir -p "$root$path"; else touch "$root$path"; fi
        echo "$path $label" >>"$root/labels"
    done
    echo "$root"
}
# answer ROOT REQUEST REPLY: what the fake kernel expects and answers.
answer() { printf '%s%s' "$2" "$3" >"$1/sys/fs/selinux/access"; }
# generated_in ROOT: runs the generator there, prints the paths it added.
generated_in() {
    if ! FUZEVPN_PKG_ROOT=$1 PATH="$work/generator-bin:$PATH" sh "$generator" "$1/out" "$1/out" "$1/out"; then
        echo "generator failed"
        return
    fi
    if [[ -d "$1/out/fuzevpnd.service.d" ]]; then
        cat "$1/out/fuzevpnd.service.d"/*.conf | grep '^ReadOnlyPaths=' | sed 's/^ReadOnlyPaths=//' | tr ' ' '\n'
    fi
}
init=system_u:system_r:init_t:s0
mounton='20190 ffffffff 0 fff7ffac 2 0'
no_mounton='190 ffffffff 0 fff7ffac 1 0'

root=$(selinux_case shadow '/etc/shadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" "$mounton"
check "generator, SELinux: a file the policy lets init mount over is added" \
    test "$(generated_in "$root")" = -/etc/shadow
check "generator, SELinux: asks for the context of PID 1, the label of the file, class file" \
    test "$(cat "$root/sys/fs/selinux/access")" = "$init system_u:object_r:shadow_t:s0 6$mounton"
root=$(selinux_case config '/etc/selinux system_u:object_r:selinux_config_t:s0')
answer "$root" "$init system_u:object_r:selinux_config_t:s0 7" "$mounton"
check "generator, SELinux: a directory the policy lets init mount over is added" \
    test "$(generated_in "$root")" = -/etc/selinux
check "generator, SELinux: asks with class dir for a directory" \
    test "$(cat "$root/sys/fs/selinux/access")" = "$init system_u:object_r:selinux_config_t:s0 7$mounton"
root=$(selinux_case refused '/etc/shadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" "$no_mounton"
check "generator, SELinux: refused by the policy, adds nothing" test -z "$(generated_in "$root")"
check "generator, SELinux: refused by the policy, writes no drop-in" test ! -e "$root/out/fuzevpnd.service.d"
# All three, in the order of the unit; the same label everywhere and both
# classes 6 here, so that the one fake answer serves every request.
three=('/etc/shadow system_u:object_r:test_t:s0' '/etc/gshadow system_u:object_r:test_t:s0' '/etc/selinux system_u:object_r:test_t:s0')
root=$(selinux_case all "${three[@]}")
echo 6 >"$root/sys/fs/selinux/class/dir/index"
answer "$root" "$init system_u:object_r:test_t:s0 6" "$mounton"
check "generator, SELinux: every path the policy allows, in order" \
    test "$(generated_in "$root")" = "$(printf '%s\n' -/etc/shadow -/etc/gshadow -/etc/selinux)"
# Each path on its own decision: mounton is another permission for dir here.
root=$(selinux_case some "${three[@]}")
echo 6 >"$root/sys/fs/selinux/class/dir/index"
echo 2 >"$root/sys/fs/selinux/class/dir/perms/mounton"
answer "$root" "$init system_u:object_r:test_t:s0 6" "$mounton"
check "generator, SELinux: only the paths the policy allows" \
    test "$(generated_in "$root")" = "$(printf '%s\n' -/etc/shadow -/etc/gshadow)"
# In doubt, nothing.
root=$(selinux_case no-label '/etc/shadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" "$mounton"
: >"$root/labels"
check "generator, SELinux: label unreadable, adds nothing" test -z "$(generated_in "$root")"
root=$(selinux_case no-init '/etc/shadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" "$mounton"
rm "$root/proc/1/attr/current"
check "generator, SELinux: context of PID 1 unreadable, adds nothing" test -z "$(generated_in "$root")"
root=$(selinux_case bad-init '/etc/shadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" "$mounton"
printf 'system_u:system_r:init_t:s0 x\0' >"$root/proc/1/attr/current"
check "generator, SELinux: context of PID 1 malformed, adds nothing" test -z "$(generated_in "$root")"
root=$(selinux_case bad-reply '/etc/shadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" 'denied'
check "generator, SELinux: unreadable reply, adds nothing" test -z "$(generated_in "$root")"
root=$(selinux_case no-class '/etc/shadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" "$mounton"
rm "$root/sys/fs/selinux/class/file/perms/mounton"
check "generator, SELinux: permission unknown to the policy, adds nothing" test -z "$(generated_in "$root")"
root=$(selinux_case no-access '/etc/shadow system_u:object_r:shadow_t:s0')
check "generator, SELinux: no access file, adds nothing" test -z "$(generated_in "$root")"
check "generator, SELinux: no access file, creates none" test ! -e "$root/sys/fs/selinux/access"
root=$(selinux_case gshadow-only '/etc/gshadow system_u:object_r:shadow_t:s0')
answer "$root" "$init system_u:object_r:shadow_t:s0 6" "$mounton"
check "generator, SELinux: a path absent here is left out, the others kept" \
    test "$(generated_in "$root")" = -/etc/gshadow
# Unit and generator together: the same rules as the unit alone.
check "unit and generator: every read-only path is optional and under /etc" \
    bash -c '! grep -Evq "^-/etc/[a-zA-Z0-9._/-]*[a-zA-Z0-9]\$" <<<"$1"' _ "$generated"
check "unit and generator: no path twice" \
    test -z "$(printf '%s\n%s\n' "$read_only" "$generated" | sort | uniq -d)"

# --- check-bundle.sh ---------------------------------------------------------

# elf_number OFFSET SIZE: the little-endian number at OFFSET of $elf_hex.
elf_number() {
    local i value=0
    for ((i = $2 - 1; i >= 0; i--)); do
        value=$(((value << 8) | 16#${elf_hex:$((($1 + i) * 2)):2}))
    done
    echo "$value"
}
# elf_set_byte OFFSET VALUE: changes one byte of $elf_hex.
elf_set_byte() {
    elf_hex=${elf_hex:0:$(($1 * 2))}$(printf '%02x' "$2")${elf_hex:$(($1 * 2 + 2))}
}
# elf_without PROPERTY SOURCE TARGET: copies the 64-bit little-endian ELF
# file SOURCE to TARGET without one hardening property, by changing bytes of
# its headers (no compiler is needed here): pie (type DYN becomes EXEC),
# stack (GNU_STACK gains x), relro (the RELRO header becomes a null one), now
# (the BIND_NOW flags and entry of the dynamic section are cleared). Fails
# when SOURCE does not have the property.
elf_without() {
    local property=$1 changed=0 phoff phentsize phnum i entry offset size value
    elf_hex=$(od -An -v -tx1 "$2" | tr -d ' \n')
    [[ "${elf_hex:0:12}" == 7f454c460201 ]] || return 1
    if [[ "$property" == pie && "$(elf_number 16 2)" == 3 ]]; then
        elf_set_byte 16 2
        changed=1
    fi
    phoff=$(elf_number 32 8)
    phentsize=$(elf_number 54 2)
    phnum=$(elf_number 56 2)
    for ((i = 0; i < phnum; i++)); do
        entry=$((phoff + i * phentsize))
        case "$property:$(elf_number "$entry" 4)" in
            stack:$((0x6474e551)))
                # PT_GNU_STACK: p_flags gains PF_X.
                elf_set_byte $((entry + 4)) $(($(elf_number $((entry + 4)) 1) | 1))
                changed=1
                ;;
            relro:$((0x6474e552)))
                # PT_GNU_RELRO becomes PT_NULL.
                for offset in 0 1 2 3; do elf_set_byte $((entry + offset)) 0; done
                changed=1
                ;;
            now:2)
                # PT_DYNAMIC: entries of a tag and a value, 8 bytes each.
                offset=$(elf_number $((entry + 8)) 8)
                size=$(elf_number $((entry + 32)) 8)
                for (( ; size >= 16; offset += 16, size -= 16)); do
                    value=$(elf_number $((offset + 8)) 1)
                    case "$(elf_number "$offset" 8)" in
                        0) break ;;
                        24)
                            # DT_BIND_NOW becomes DT_DEBUG.
                            elf_set_byte "$offset" 21
                            changed=1
                            ;;
                        30)
                            # DT_FLAGS loses DF_BIND_NOW.
                            if ((value & 8)); then
                                elf_set_byte $((offset + 8)) $((value & ~8))
                                changed=1
                            fi
                            ;;
                        $((0x6ffffffb)))
                            # DT_FLAGS_1 loses DF_1_NOW.
                            if ((value & 1)); then
                                elf_set_byte $((offset + 8)) $((value & ~1))
                                changed=1
                            fi
                            ;;
                    esac
                done
                ;;
        esac
    done
    [[ "$changed" == 1 ]] || return 1
    # The bytes as \xHH escapes: the format itself holds no data.
    printf "$(sed 's/../\\x&/g' <<<"$elf_hex")" >"$3"
}

fixture_bundle() {
    local dir=$1
    mkdir -p "$dir/lib" "$dir/data/flutter_assets"
    cp /bin/true "$dir/fuzevpn-gui"
    cp /bin/true "$dir/lib/libapp.so"
    cp /bin/true "$dir/lib/libflutter_linux_gtk.so"
    echo icon >"$dir/fuzevpn_tray.png"
    echo icu >"$dir/data/icudtl.dat"
    echo assets >"$dir/data/flutter_assets/AssetManifest.bin"
}

if command -v objdump >/dev/null 2>&1 && [[ -x /bin/true ]]; then
    fixture_bundle "$work/bundle"
    echo data >"$work/bundle/lib/notes.txt"
    tests=$((tests + 1))
    if ! GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/bundle" >/dev/null 2>"$work/err"; then
        fail "check-bundle.sh refuses a complete bundle"
        cat "$work/err" >&2
    fi
    for required in lib/libapp.so lib/libflutter_linux_gtk.so data/icudtl.dat \
                    data/flutter_assets data/flutter_assets/AssetManifest.bin fuzevpn_tray.png; do
        tests=$((tests + 1))
        mv "$work/bundle/$required" "$work/removed"
        if GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/bundle" >/dev/null 2>"$work/err"; then
            fail "check-bundle.sh accepts a bundle without $required"
        elif ! grep -Fq "$required" "$work/err"; then
            fail "check-bundle.sh, $required: unexpected message: $(cat "$work/err")"
        fi
        mv "$work/removed" "$work/bundle/$required"
    done
    chmod -x "$work/bundle/fuzevpn-gui"
    tests=$((tests + 1))
    if GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/bundle" >/dev/null 2>"$work/err"; then
        fail "check-bundle.sh accepts a launcher without execute permission"
    fi
    chmod +x "$work/bundle/fuzevpn-gui"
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
    # Hardening: a copy of the executable without one property is refused,
    # for that property.
    hardened() {
        local property=$1 message=$2
        tests=$((tests + 1))
        rm -rf "$work/hardening" && fixture_bundle "$work/hardening"
        if ! elf_without "$property" /bin/true "$work/hardening/fuzevpn-gui"; then
            fail "check-bundle.sh, $property: /bin/true of this system does not have the property to remove"
        elif GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/hardening" >/dev/null 2>"$work/err"; then
            fail "check-bundle.sh accepts an executable without $property"
        elif ! grep -q "$message" "$work/err"; then
            fail "check-bundle.sh, $property: unexpected message: $(cat "$work/err")"
        fi
    }
    hardened pie 'fuzevpn-gui is not position-independent'
    hardened stack 'fuzevpn-gui asks for an executable stack (GNU_STACK flags: rwx)'
    hardened relro 'fuzevpn-gui has no read-only relocations'
    hardened now 'fuzevpn-gui binds its functions lazily'
    # The Dart code has neither relocations nor bindings, but keeps the rest.
    mkdir -p "$work/hardening/lib"
    cp /bin/true "$work/hardening/fuzevpn-gui"
    tests=$((tests + 1))
    if ! elf_without now /bin/true "$work/hardening/lib/libapp.so" ||
        ! GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/hardening" >/dev/null 2>"$work/err"; then
        fail "check-bundle.sh refuses lib/libapp.so without BIND_NOW: $(cat "$work/err")"
    fi
    tests=$((tests + 1))
    if ! elf_without stack /bin/true "$work/hardening/lib/libapp.so"; then
        fail "check-bundle.sh, stack: /bin/true of this system does not have the property to remove"
    elif GLIBC_FLOOR=99.0 bash packaging/check-bundle.sh "$work/hardening" >/dev/null 2>"$work/err"; then
        fail "check-bundle.sh accepts lib/libapp.so with an executable stack"
    fi
    check "linux/CMakeLists.txt binds the functions at start, outside Debug builds" \
        grep -qF 'target_link_options(${TARGET} PRIVATE "$<$<NOT:$<CONFIG:Debug>>:-Wl,-z,relro,-z,now>")' linux/CMakeLists.txt
    check "build-packages.sh checks the bundle it packages" \
        grep -qx '    bash packaging/check-bundle.sh "$FLUTTER_BUNDLE"' tools/build-packages.sh
else
    echo "skip: check-bundle.sh (no objdump)"
fi

echo "packaging tests: $tests run, $failures failed"
[[ "$failures" == 0 ]]
