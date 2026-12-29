#!/bin/sh
# fuzevpn-core: purge (dpkg) removes the identities and settings of every
# account. An rpm erase has no purge: it removes the secrets of every account
# (sessions, WireGuard and OpenVPN private keys in users/) and keeps only the
# machine settings, as rpm does for state directories. A dpkg remove keeps
# everything until the purge. The SELinux module of the RPM package leaves
# with the package.
set -e

# Test hook (packaging/tests/run.sh): prefix of the paths below. Empty when
# the package manager runs the script.
root=${FUZEVPN_PKG_ROOT:-}

# The SELinux module of the RPM package (see core-postinstall.sh) leaves
# with its file: on removal, and on a downgrade to a version without it (the
# script of the old version then runs with the files of the new one). An
# upgrade to a version that still has it keeps it. Removed before the
# daemon-reload below; a failure does not stop the removal.
if [ ! -e "$root/usr/share/selinux/packages/fuzevpnd.cil" ] && [ -f "$root/etc/selinux/config" ] &&
    command -v semodule >/dev/null 2>&1 &&
    semodule --list-modules=full 2>/dev/null | grep -Eq '^200 +fuzevpnd( |$)'; then
    no_reload=
    [ -d "$root/run/systemd/system" ] || no_reload=-n
    # shellcheck disable=SC2086 # empty or one word
    if output=$(semodule $no_reload -X 200 -r fuzevpnd 2>&1); then
        :
    else
        status=$?
        {
            echo "fuzevpn-core warning - the SELinux module fuzevpnd could not be removed (semodule exit $status)."
            [ -z "$output" ] || printf '%s\n' "$output"
            echo "It only lets systemd mount over /etc/shadow, /etc/gshadow and /etc/selinux, and systemd generators read their labels and the context of PID 1 and query the policy."
            echo "To retry: semodule -X 200 -r fuzevpnd"
        } >&2
    fi
fi

if [ -d "$root/run/systemd/system" ]; then
    output=$(systemctl daemon-reload 2>&1) || {
        echo "fuzevpn-core warning - systemctl daemon-reload failed (exit $?)."
        [ -z "$output" ] || printf '%s\n' "$output"
        echo "Retry systemctl daemon-reload as root after resolving the error."
    } >&2
fi
case "$1" in
    purge) rm -rf "$root/var/lib/fuzevpn" ;;
    0) rm -rf "$root/var/lib/fuzevpn/users" ;;
esac
exit 0
