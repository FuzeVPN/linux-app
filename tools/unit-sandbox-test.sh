#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Runs a test binary of the service, then checks of the paths it reads and
# writes, inside transient systemd units that carry the sandbox directives of
# packaging/systemd/fuzevpnd.service, with the read-only paths that
# packaging/systemd/fuzevpnd-generator adds on this system, in a private
# network namespace. It shows on a given distribution that what the service
# does still works under the unit as packaged: starting OpenVPN under its
# account, connecting it, stopping it, replacing a file of /etc, recognizing
# a recreated account by its home directory; that every path the code names
# is as visible there as outside; and that the paths the unit makes read-only
# are. The generator must sit next to the unit.
#
#   cd daemon && go test -c -o /tmp/ovpn.test ./internal/ovpn &&
#       go test -c -o /tmp/vault.test ./internal/vault
#   sudo bash tools/unit-sandbox-test.sh /tmp/ovpn.test \
#       'TestOpenVPNStartsUnderItsAccount|TestConfinedClientConnectsInOneNamespace|TestNothingOfTheAccountOutlivesOpenVPN'
#   sudo bash tools/unit-sandbox-test.sh /tmp/vault.test TestRecreatedAccountOnDisk
#
# Needs root and a running systemd (systemd-run). Nothing is installed: the
# units are transient, named fuzevpn-sandbox-test-*, collected when they end
# and checked absent at the end; the binary is copied to /dev/shm for the
# run (the sandbox hides /tmp) and removed, like the directory created in
# /home and the state directory of the checks. The checks of /etc write
# nothing: they ask the kernel whether a path is writable. RuntimeDirectory
# and StateDirectory get a name of their own: that of the unit file would be
# those of an installed service.
#
# Run by the CI (linux.yml) at each change.
set -euo pipefail

# What the service reads, as its code names it: the accounts, the name
# servers, the state of the kernel, the programs it starts. A path that
# leaves out a variable part (/proc/<pid>, a module, an interface) stands
# for the others. Each one must look the same under the directives of the
# unit as in a unit without them: a directive that hides one silently turns
# off the protection that depends on it. One that does not exist on this
# system is not checked. The home directories come on top of this list.
read_paths='
/etc/passwd /etc/group /etc/login.defs /etc/nsswitch.conf /etc/subuid
/etc/os-release /etc/resolv.conf /etc/resolv.pre-tailscale-backup.conf
/var/run/vpnc/resolv.conf-backup*
/run/systemd/resolve/resolv.conf /run/systemd/resolve/stub-resolv.conf
/usr/lib/systemd/resolv.conf
/run/NetworkManager/resolv.conf /run/resolvconf/resolv.conf
/run/dbus/system_bus_socket /var/run/dbus/system_bus_socket
/proc/1/stat /proc/1/status /proc/1/comm /proc/1/task
/proc/net/if_inet6
/proc/sys/kernel/osrelease /proc/sys/kernel/overflowuid
/proc/sys/kernel/random/boot_id
/proc/sys/net/ipv4/conf/all/rp_filter
/proc/sys/net/ipv4/tcp_available_congestion_control
/proc/sys/net/ipv6/conf/all/disable_ipv6
/proc/sys/net/ipv6/conf/default/disable_ipv6
/sys/module
/usr/sbin/nft /sbin/nft /usr/bin/nft
/usr/sbin/openvpn /sbin/openvpn /usr/bin/openvpn
getent modprobe
'
# What it writes; the last two are its StateDirectory and RuntimeDirectory.
write_paths='/etc /dev/net/tun /var/lib/fuzevpn /run/fuzevpn'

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
source=$(cd "$(dirname "$0")/.." && pwd)
unit=$source/packaging/systemd/fuzevpnd.service

# The two lists above against the code of the service: a path it names and
# they do not would be checked by nobody.
named=$(grep -rhoE '"/(bin|boot|dev|etc|home|lib|opt|proc|root|run|sbin|srv|sys|tmp|usr|var)(/[^"]*)?"' \
    "$source/daemon/cmd/fuzevpnd" "$source/daemon/internal" \
    --include='*.go' --exclude='*_test.go' --exclude-dir=cli --exclude-dir=bustest | tr -d '"' | sort -u) || {
    echo "$0: no path found in the code of the service ($source/daemon)" >&2
    exit 1
}
missing=0
for path in $named; do
    case $path in /var/lib/fuzevpn/* | /run/fuzevpn/*) continue ;; esac
    for known in $read_paths $write_paths; do
        case $known/ in "${path%/}"/*) continue 2 ;; esac
    done
    echo "$0: the service names $path: add it to read_paths or write_paths" >&2
    missing=1
done
[ "$missing" = 0 ] || exit 1

name=fuzevpn-sandbox-test-$$
work=$(mktemp -d /dev/shm/fuzevpn-sandbox-test.XXXXXX)
homes=
trap 'rm -rf "$work" "/var/lib/$name" ${homes:+"$homes"}' EXIT
homes=$(mktemp -d /home/fuzevpn-sandbox-test.XXXXXX)
chmod 755 "$work" "$homes"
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
# The tests that create and remove home directories may write in one directory
# of /home. That does not show it to them if the unit hides /home.
systemd-run --unit="$name-tests" --wait --collect --pipe --quiet \
    -p PrivateNetwork=yes "${properties[@]}" -p "ReadWritePaths=$homes" -E "FUZEVPN_TEST_HOMES=$homes" \
    "$work/test" -test.v -test.count=1 -test.run "$pattern" 2>&1 | cat >"$work/log" || status=1
grep -E '^ *--- (PASS|FAIL|SKIP)|^(FAIL|panic|ok)|_test.go:[0-9]+:' "$work/log" || true
if ! grep -q '^ *--- PASS' "$work/log" || grep -q '^ *--- SKIP' "$work/log"; then
    echo "$0: a test was skipped, or none passed" >&2
    status=1
fi

# One line per path: its type, its mode, whether it holds something and,
# except in /proc and /sys, its inode and creation time.
cat >"$work/look.sh" <<'EOF'
#!/bin/sh
for path in "$@"; do
    case $path in /*) file=$path ;; *) file=$(command -v "$path") || file=/nonexistent ;; esac
    case $file in /proc/* | /sys/*) format='%F %a' ;; *) format='%F %a %i %W' ;; esac
    if ! seen=$(stat -L -c "$format" -- "$file" 2>/dev/null); then
        echo "$path absent"
        continue
    fi
    if [ -d "$file" ]; then
        [ -z "$(ls -A "$file" 2>/dev/null | head -n 1)" ] || seen="$seen, not empty"
    elif [ -f "$file" ]; then
        [ "$(head -c 1 -- "$file" 2>/dev/null | wc -c)" = 0 ] || seen="$seen, readable"
    fi
    echo "$path $seen"
done
EOF
# look UNIT PROPERTY...: what $read_paths and the home directories look like
# in a unit with these properties.
look() {
    local unit=$1
    shift
    # shellcheck disable=SC2086 # a list
    systemd-run --unit="$name-$unit" --wait --collect --pipe --quiet \
        -p PrivateNetwork=yes "$@" /bin/sh "$work/look.sh" $read_paths /root "$homes" 2>&1 | cat
}
mkdir "$homes/account"
echo "== paths the service reads inside the sandbox"
look plain >"$work/plain" || status=1
look paths "${properties[@]}" >"$work/paths" || status=1
if diff "$work/plain" "$work/paths" >"$work/diff"; then
    echo "ok   as outside: $(grep -vc ' absent$' "$work/plain") paths; absent here, so not checked:$(sed -n 's/ absent$//p' "$work/plain" | tr '\n' ' ' | sed 's/^/ /')"
else
    sed -n 's/^< /BAD  outside: /p; s/^> /     inside:  /p' "$work/diff"
    status=1
fi
# A path the unit hides must be seen here, or the check above proves nothing.
look control "${properties[@]}" -p "InaccessiblePaths=$homes" >"$work/control" || status=1
if diff "$work/plain" "$work/control" >/dev/null; then
    echo "BAD  a hidden directory of /home looks as it does outside"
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
if (: <>/dev/net/tun) 2>/dev/null; then
    echo "ok   /dev/net/tun opens"
else
    echo "BAD  /dev/net/tun does not open"
    bad=1
fi
for path in "${STATE_DIRECTORY:-none}" "${RUNTIME_DIRECTORY:-none}"; do
    if (echo test >"$path/new" && mv "$path/new" "$path/file" && rm "$path/file") 2>/dev/null; then
        echo "ok   $path is writable"
    else
        echo "BAD  $path is not writable (state and runtime directories of the service)"
        bad=1
    fi
done
exit $bad
EOF
echo "== what the service writes inside the sandbox"
directories=()
while IFS= read -r line; do
    directories+=(-p "$line")
done < <(grep -E '^(State|Runtime)Directory(Mode)?=' "$work/unit" | sed "s/=fuzevpn\$/=$name/")
systemd-run --unit="$name-etc" --wait --collect --pipe --quiet \
    -p PrivateNetwork=yes "${properties[@]}" "${directories[@]}" \
    /bin/sh "$work/etc.sh" "$work/unit" 2>&1 | cat || status=1

# systemd collects a unit shortly after systemd-run returns.
for _ in $(seq 50); do
    units=$(systemctl list-units --all --no-legend "$name-*")
    [ -n "$units" ] || break
    sleep 0.1
done
if [ -n "$units" ]; then
    echo "$0: a transient unit is still there: $units" >&2
    status=1
fi
exit $status
