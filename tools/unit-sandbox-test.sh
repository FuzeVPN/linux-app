#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Runs a test binary of the service, then a few checks of /etc, inside
# transient systemd units that carry the sandbox directives of
# packaging/systemd/fuzevpnd.service, with the read-only paths that
# packaging/systemd/fuzevpnd-generator adds on this system, in a private
# network namespace. It shows on a given distribution that what the service
# does still works under the unit as packaged: starting OpenVPN under its
# account, connecting it, stopping it, replacing a file of /etc, and that the
# paths the unit makes read-only are. The generator must sit next to the unit.
#
#   cd daemon && go test -c -o /tmp/ovpn.test ./internal/ovpn
#   sudo bash tools/unit-sandbox-test.sh /tmp/ovpn.test \
#       'TestOpenVPNStartsUnderItsAccount|TestConfinedClientConnectsInOneNamespace|TestNothingOfTheAccountOutlivesOpenVPN'
#
# Needs root and a running systemd (systemd-run). Nothing is installed: the
# units are transient, named fuzevpn-sandbox-test-*, collected when they end
# and checked absent at the end; the binary is copied to /dev/shm for the
# run (the sandbox hides /tmp and the home directories) and removed. The
# checks of /etc write nothing: they ask the kernel whether a path is
# writable. RuntimeDirectory and StateDirectory are NOT taken from the unit
# file: they would be those of an installed service.
#
# Not run by the CI.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 TEST_BINARY [TEST_REGEX]" >&2
    exit 2
fi
if [ "$(id -u)" != 0 ]; then
    echo "$0: needs root" >&2
    exit 2
fi
binary=$1
pattern=${2:-.}
unit=$(cd "$(dirname "$0")/.." && pwd)/packaging/systemd/fuzevpnd.service
work=$(mktemp -d /dev/shm/fuzevpn-sandbox-test.XXXXXX)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
cp "$binary" "$work/test"
chmod 755 "$work/test"
# Under SELinux systemd may not run a file of /dev/shm: the copy gets the
# type of /usr/sbin/fuzevpnd, and runs in the domain of the service.
if command -v selinuxenabled >/dev/null && selinuxenabled; then
    chcon -t bin_t "$work/test"
fi
tr -d '\r' <"$unit" >"$work/unit"
# The read-only paths that the generator adds on this system, as systemd
# would: all three without SELinux; under SELinux, those the loaded policy
# lets PID 1 mount over (all three once the module of the RPM package is
# loaded, none without it).
mkdir "$work/generated"
sh "$(dirname "$unit")/fuzevpnd-generator" "$work/generated" "$work/generated" "$work/generated"
for dropin in "$work/generated/fuzevpnd.service.d"/*.conf; do
    [ -e "$dropin" ] || continue
    echo "drop-in of the generator: $(grep '^ReadOnlyPaths=' "$dropin")"
    tr -d '\r' <"$dropin" >>"$work/unit"
done

keys='CapabilityBoundingSet|NoNewPrivileges|ProtectSystem|ReadWritePaths|ReadOnlyPaths|ProtectHome|PrivateTmp|DevicePolicy|DeviceAllow|ProtectKernelTunables|ProtectKernelLogs|ProtectControlGroups|ProtectHostname|ProtectKernelModules|RestrictNamespaces|RestrictAddressFamilies|SystemCallFilter|SystemCallErrorNumber|SystemCallArchitectures|RestrictRealtime|LockPersonality|RestrictSUIDSGID|UMask'
properties=()
while IFS= read -r line; do
    properties+=(-p "$line")
done < <(grep -E "^($keys)=" "$work/unit")
echo "sandbox directives taken from the unit file: $((${#properties[@]} / 2))"
# Every directive of [Service] is either taken or known to be left out.
left=$(sed -n '/^\[Service\]/,/^\[Install\]/p' "$work/unit" | grep -E '^[A-Za-z]+=' |
    grep -Ev "^($keys)=" |
    grep -Ev '^(Type|ExecStart|Restart|RestartSec|KillMode|TimeoutStopSec|RuntimeDirectory|RuntimeDirectoryMode|StateDirectory|StateDirectoryMode)=' || true)
if [ -n "$left" ]; then
    echo "$0: directives of the unit this script does not know:" >&2
    echo "$left" >&2
    exit 2
fi

status=0
# The units write to a pipe ("| cat"), never to a file of the caller: under
# SELinux (Fedora, EL) systemd may not write to such a file, and systemd-run
# --pipe then fails with "Connection timed out".
echo "== test binary inside the sandbox"
systemd-run --unit="fuzevpn-sandbox-test-$$-tests" --wait --collect --pipe --quiet \
    -p PrivateNetwork=yes "${properties[@]}" \
    "$work/test" -test.v -test.count=1 -test.run "$pattern" 2>&1 | cat >"$work/log" || status=1
grep -E '^ *--- (PASS|FAIL|SKIP)|^(FAIL|panic|ok)|_test.go:[0-9]+:' "$work/log" || true
if ! grep -q '^ *--- PASS' "$work/log" || grep -q '^ *--- SKIP' "$work/log"; then
    echo "$0: a test was skipped, or none passed" >&2
    status=1
fi

cat >"$work/etc.sh" <<'EOF'
#!/bin/sh
bad=0
missing=
count=0
if test -w /etc; then
    echo "ok   /etc is writable (resolv.conf is replaced by a rename)"
else
    echo "BAD  /etc is read-only"
    bad=1
fi
for path in $(grep '^ReadOnlyPaths=' "$1" | sed 's/^ReadOnlyPaths=//' | tr ' ' '\n' | sed 's/^-//'); do
    if [ ! -e "$path" ]; then
        missing="$missing $path"
    elif test -w "$path"; then
        echo "BAD  $path is writable"
        bad=1
    else
        count=$((count + 1))
    fi
done
echo "ok   read-only: $count paths; absent here, so not protected:${missing:- none}"
for path in /usr /var /var/lib /opt /boot /root /home; do
    if [ -e "$path" ] && test -w "$path"; then
        echo "BAD  $path is writable"
        bad=1
    fi
done
if getent passwd root >/dev/null && getent group root >/dev/null; then
    echo "ok   accounts are still resolved"
else
    echo "BAD  getent passwd root, getent group root"
    bad=1
fi
if [ -c /dev/net/tun ]; then
    echo "ok   /dev/net/tun is there"
else
    echo "BAD  no /dev/net/tun"
    bad=1
fi
exit $bad
EOF
echo "== /etc inside the sandbox"
systemd-run --unit="fuzevpn-sandbox-test-$$-etc" --wait --collect --pipe --quiet \
    -p PrivateNetwork=yes "${properties[@]}" /bin/sh "$work/etc.sh" "$work/unit" 2>&1 | cat || status=1

if [ "$(systemctl list-units --all --no-legend "fuzevpn-sandbox-test-$$-*" | wc -l)" != 0 ]; then
    echo "$0: a transient unit is still there" >&2
    status=1
fi
exit $status
