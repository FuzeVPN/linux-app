#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# The units of the package as systemd loads them, enabled in a directory of
# their own next to the standard targets of this system:
#   - no ordering cycle at boot, whichever nftables.service the distribution
#     has. systemd breaks a cycle by dropping one of its units: the early
#     boot kill switch, or the firewall of the administrator;
#   - both units still enabled after "systemctl preset-all" with the default
#     of Fedora and EL, which disables what no preset names.
# Needs systemd-analyze and systemctl, neither root nor a running systemd.
#
#   bash packaging/tests/units.sh
#
# Run by packaging/tests/run.sh where systemd is installed, and by the CI.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# unit ROOT NAME: installs the unit read from the standard input, enabled as
# its [Install] section says.
unit() {
    cat >"$1/usr/lib/systemd/system/$2"
    systemctl --root="$1" --quiet enable "$2"
}

# new_root NAME: a root directory with the targets of this system, the units
# of the package, and the units of others they are ordered against.
new_root() {
    local root=$work/$1 system=/usr/lib/systemd/system name
    mkdir -p "$root$system" "$root/etc/systemd/system"
    cp "$system"/*.target "$system"/*.slice "$root$system/"
    for name in fuzevpnd-early-boot.service fuzevpnd.service; do
        unit "$root" "$name" <"packaging/systemd/$name"
    done
    unit "$root" NetworkManager.service <<'UNIT'
[Unit]
Wants=network.target
After=network-pre.target dbus.service
Before=network.target
[Service]
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
UNIT
    unit "$root" NetworkManager-wait-online.service <<'UNIT'
[Unit]
Requires=NetworkManager.service
After=NetworkManager.service
Before=network-online.target
[Service]
Type=oneshot
ExecStart=/bin/true
[Install]
WantedBy=network-online.target
UNIT
    # Accounts of a directory reached over the network (nslcd, ypbind).
    unit "$root" directory-client.service <<'UNIT'
[Unit]
Wants=network-online.target nss-user-lookup.target
After=network-online.target
Before=nss-user-lookup.target
[Service]
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
UNIT
    echo "$root"
}

# nftables.service of Fedora and EL: default dependencies, hence after
# basic.target.
nftables_el() {
    unit "$1" nftables.service <<'UNIT'
[Unit]
Wants=network-pre.target
Before=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
UNIT
}

# nftables.service of Debian and Ubuntu.
nftables_debian() {
    unit "$1" nftables.service <<'UNIT'
[Unit]
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target
DefaultDependencies=no
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
[Install]
WantedBy=sysinit.target
UNIT
}

# boot ROOT: what systemd says of the units it would start at boot. Its exit
# status is not used: the programs of the units are not installed here.
boot() {
    SYSTEMD_UNIT_PATH=$1/etc/systemd/system:$1/usr/lib/systemd/system \
        systemd-analyze --man=no verify "$1/usr/lib/systemd/system/multi-user.target" 2>&1 || true
}

for nftables in none el debian; do
    root=$(new_root "boot-$nftables")
    [[ "$nftables" == none ]] || "nftables_$nftables" "$root"
    if boot "$root" | grep -i 'ordering cycle' >&2; then
        fail "ordering cycle at boot, nftables.service: $nftables"
    fi
done
# The same check on the unit as it must not be: without a cycle found here,
# the ones above prove nothing.
root=$(new_root control)
nftables_el "$root"
sed -i 's/^Before=/Before=basic.target /' "$root/usr/lib/systemd/system/fuzevpnd-early-boot.service"
boot "$root" >"$work/control.log"
if ! grep -qi 'ordering cycle' "$work/control.log"; then
    fail "systemd-analyze finds no cycle in a unit that has one:"
    cat "$work/control.log" >&2
fi

# enabled ROOT: the units of the package enabled after the presets of ROOT.
enabled() {
    local name
    mkdir -p "$1/usr/lib/systemd/system-preset"
    echo 'disable *' >"$1/usr/lib/systemd/system-preset/99-default-disable.preset"
    systemctl --root="$1" --quiet preset-all
    for name in fuzevpnd-early-boot.service fuzevpnd.service; do
        if systemctl --root="$1" --quiet is-enabled "$name"; then echo "$name"; fi
    done
}
root=$(new_root preset)
if [[ -n "$(enabled "$root")" ]]; then
    fail "the default preset disables no unit here: the check below proves nothing"
fi
root=$(new_root preset-package)
install -D -m 0644 packaging/systemd/80-fuzevpn.preset "$root/usr/lib/systemd/system-preset/80-fuzevpn.preset"
if [[ "$(enabled "$root" | wc -l)" != 2 ]]; then
    fail "a unit of the package is disabled by the default preset"
fi

[[ "$failures" == 0 ]]
echo "units of the package: no ordering cycle at boot, both enabled by the preset"
