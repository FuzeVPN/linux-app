#!/bin/sh
# fuzevpn-core: enable the service on first installation, restart it on
# upgrade (start it if it had failed), install the SELinux module of the RPM
# package where SELinux is configured. Works for dpkg ("configure"
# [old-version]) and rpm (1 or 2).
#
# Enabling only creates symbolic links and works without a running systemd
# (chroot, image build with debootstrap, mkosi, dnf --installroot...), so it
# is done on first installation if systemctl is available. If the image
# lacks the command, remember that first enable for the next configuration.
# Starting, restarting and reloading need a running systemd.
set -e

# Test hook (packaging/tests/run.sh): prefix of the paths below. Empty when
# the package manager runs the script.
root=${FUZEVPN_PKG_ROOT:-}

# Keep installation non-fatal on hosts where the service cannot run. Keep
# the command and its own diagnostic on failures so the administrator can
# tell a failed restart from a deliberate stop or a policy-rc.d refusal.
run_systemd() {
    if output=$("$@" 2>&1); then
        return 0
    else
        status=$?
    fi
    # deb-systemd-invoke normally maps a policy refusal to success.
    if [ "$1" = deb-systemd-invoke ] && [ "$status" = 101 ]; then
        return 0
    fi
    {
        echo "fuzevpn-core warning - $* failed (exit $status)."
        [ -z "$output" ] || printf '%s\n' "$output"
        echo "Check systemctl status fuzevpnd.service and journalctl -u fuzevpnd.service."
    } >&2
}

# On Debian, deb-systemd-invoke honours policy-rc.d (image builders
# forbid starting services with it).
invoke() {
    if command -v deb-systemd-invoke >/dev/null 2>&1; then
        run_systemd deb-systemd-invoke "$@"
    else
        run_systemd systemctl "$@"
    fi
}

# Members of this group may control the VPN without a local desktop session
# (servers, SSH): sudo usermod -aG fuzevpn USER
if ! getent group fuzevpn >/dev/null 2>&1; then
    # A concurrent installation may have created it while we tried.
    if ! groupadd --system fuzevpn >/dev/null 2>&1 &&
       ! addgroup --system fuzevpn >/dev/null 2>&1 &&
       ! getent group fuzevpn >/dev/null 2>&1; then
        echo "fuzevpn-core warning - group fuzevpn is missing. Run 'groupadd --system fuzevpn' as root before adding server or SSH accounts." >&2
    fi
fi

# OpenVPN runs under this account, never as root: it parses what the server
# chosen by any authorized account sends. No home, no shell, no group but
# its own (never fuzevpn). Created before the service is started or
# restarted below. Where it cannot be created, the service still starts
# OpenVPN, as root as it did before, and says so in its log. Never removed
# with the package: a uid given again to another account would inherit what
# an old one left.
if ! getent passwd fuzevpn-openvpn >/dev/null 2>&1; then
    if getent group fuzevpn-openvpn >/dev/null 2>&1; then
        primary_group="--gid fuzevpn-openvpn"
    else
        primary_group=--user-group
    fi
    # shellcheck disable=SC2086 # two words on purpose
    if ! useradd --system $primary_group --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin --comment "FuzeVPN OpenVPN client" fuzevpn-openvpn >/dev/null 2>&1 &&
       ! adduser --system --group --no-create-home --home /nonexistent \
            --shell /usr/sbin/nologin fuzevpn-openvpn >/dev/null 2>&1 &&
       ! getent passwd fuzevpn-openvpn >/dev/null 2>&1; then
        echo "fuzevpn-core warning - account fuzevpn-openvpn is missing: OpenVPN will run as root. Run 'useradd --system $primary_group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin fuzevpn-openvpn' as root, then disconnect and connect again." >&2
    fi
fi

# SELinux (Fedora, EL): the policy forbids systemd to mount over
# /etc/shadow, /etc/gshadow and /etc/selinux, which fuzevpnd.service makes
# read-only. The module of the RPM package allows these mounts, and what the
# generator of the package reads to decide on them: it adds the three paths
# to the service only where the loaded policy allows the mounts. So the
# module is installed before the daemon-reload below, which runs the
# generator again. It is skipped when the same module is already there:
# rebuilding the policy takes seconds and hundreds of megabytes. Installed
# wherever SELinux is configured, even disabled, as the selinux-policy macros
# do; loaded at once on a running system, at the next boot elsewhere (image
# build). If it cannot be installed, the service starts as before, these
# three paths writable.
selinux_module=$root/usr/share/selinux/packages/fuzevpnd.cil
selinux_missing() {
    {
        echo "fuzevpn-core warning - the SELinux module fuzevpnd could not be installed ($1)."
        [ -z "$2" ] || printf '%s\n' "$2"
        echo "fuzevpnd still starts, but /etc/shadow, /etc/gshadow and /etc/selinux stay writable to it."
        echo "To retry: semodule -X 200 -i /usr/share/selinux/packages/fuzevpnd.cil, then systemctl daemon-reload and systemctl restart fuzevpnd.service."
    } >&2
}
if [ ! -f "$selinux_module" ] || [ ! -f "$root/etc/selinux/config" ]; then
    :
elif ! command -v semodule >/dev/null 2>&1; then
    selinux_missing "semodule is missing: install policycoreutils" ""
else
    # semodule gives the SHA-256 of a CIL module as installed.
    sum=$(sha256sum <"$selinux_module" 2>/dev/null) || sum=unknown
    sum=${sum%% *}
    if ! semodule --list-modules=full --checksum 2>/dev/null |
        grep -Eq "^200 +fuzevpnd +cil +sha256:$sum( |\$)"; then
        no_reload=
        [ -d "$root/run/systemd/system" ] || no_reload=-n
        # shellcheck disable=SC2086 # empty or one word
        if output=$(semodule $no_reload -X 200 -i "$selinux_module" 2>&1); then
            :
        else
            selinux_missing "semodule exit $?" "$output"
        fi
    fi
fi

# Up to 1.0.2, fuzevpnd replaced /etc/resolv.conf with the SELinux type of
# /etc (etc_t) instead of its own (net_conf_t), and NetworkManager could no
# longer update it, even after FuzeVPN was removed. fuzevpnd now keeps the
# context of the file it replaces; this gives a file left mislabeled its
# type back. restorecon changes nothing on a file labeled as the policy
# says.
resolv=$root/etc/resolv.conf
if { [ -e "$resolv" ] || [ -L "$resolv" ]; } && command -v selinuxenabled >/dev/null 2>&1 &&
   selinuxenabled && command -v restorecon >/dev/null 2>&1; then
    if ! output=$(restorecon "$resolv" 2>&1); then
        {
            echo "fuzevpn-core warning - restorecon /etc/resolv.conf failed."
            [ -z "$output" ] || printf '%s\n' "$output"
            echo "If NetworkManager cannot update the DNS servers, run: restorecon -v /etc/resolv.conf"
        } >&2
    fi
fi

running=0
if [ -d "$root/run/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
    running=1
    run_systemd systemctl daemon-reload
fi

first_install=0
pending=$root/var/lib/fuzevpn/.enable-pending
case "$1" in
    configure)
        if [ -z "$2" ] || [ -e "$pending" ]; then first_install=1; fi ;;
    1) first_install=1 ;;
    2) [ -e "$pending" ] && first_install=1 ;;
esac
# Reinstalled after a removal: enable the service again.
if [ -e "$root/var/lib/fuzevpn/.package-removed" ]; then
    first_install=1
    rm -f "$root/var/lib/fuzevpn/.package-removed"
fi

if [ "$first_install" = 1 ]; then
    if command -v systemctl >/dev/null 2>&1; then
        run_systemd systemctl enable fuzevpnd-early-boot.service
        run_systemd systemctl enable fuzevpnd.service
        # A later upgrade must respect a deliberate disable.
        rm -f "$pending"
    else
        echo "fuzevpn-core warning - systemctl is missing. Install systemd and run 'systemctl enable fuzevpnd-early-boot.service fuzevpnd.service' as root." >&2
        if (umask 077; mkdir -p "$root/var/lib/fuzevpn" && touch "$pending"); then
            echo "fuzevpn-core will retry on the next package configuration. Remove /var/lib/fuzevpn/.enable-pending to cancel this retry." >&2
        else
            echo "fuzevpn-core warning - could not schedule the retry. Enable the units manually." >&2
        fi
    fi
elif [ -d "$root/run/systemd/system" ] && ! command -v systemctl >/dev/null 2>&1; then
    echo "fuzevpn-core warning - systemctl is missing. Once restored, run systemctl daemon-reload and systemctl try-restart fuzevpnd.service as root." >&2
fi

# The APT source of 1.0.0 named the key in /usr/share/keyrings; it now names
# /etc/apt/keyrings. Another entry for the FuzeVPN repository that still
# names the old path (written by hand or by a configuration tool) makes
# `apt update` fail: "Conflicting values set for option Signed-By". Such a
# file belongs to the administrator: point it out, never change it.
apt_sources=$root/etc/apt/sources.list.d
if [ "$1" = configure ] && [ -f "$apt_sources/fuzevpn.sources" ] &&
    grep -q '^Signed-By: /etc/apt/keyrings/fuzevpn-archive-keyring.gpg$' "$apt_sources/fuzevpn.sources"; then
    for file in "$root/etc/apt/sources.list" "$apt_sources"/*.list "$apt_sources"/*.sources; do
        [ -f "$file" ] && [ "$file" != "$apt_sources/fuzevpn.sources" ] || continue
        if grep -q '/usr/share/keyrings/fuzevpn-archive-keyring\.gpg' "$file"; then
            echo "fuzevpn-core: ${file#"$root"} names /usr/share/keyrings/fuzevpn-archive-keyring.gpg." >&2
            echo "fuzevpn-core: if it is an entry for the FuzeVPN repository, remove it (fuzevpn.sources" >&2
            echo "fuzevpn-core: replaces it) or make it name /etc/apt/keyrings/fuzevpn-archive-keyring.gpg:" >&2
            echo "fuzevpn-core: otherwise apt update fails (Conflicting values set for option Signed-By)." >&2
        fi
    done
fi

if [ "$running" = 1 ]; then
    if [ "$first_install" = 1 ]; then
        invoke start fuzevpnd.service
    elif systemctl is-failed --quiet fuzevpnd.service && systemctl is-enabled --quiet fuzevpnd.service; then
        # systemd gave up on the old version after repeated failures:
        # try-restart does nothing then, and the start limit would refuse the
        # new one. A service stopped or disabled on purpose is not concerned.
        run_systemd systemctl reset-failed fuzevpnd.service
        invoke start fuzevpnd.service
    else
        invoke try-restart fuzevpnd.service
    fi
fi
exit 0
