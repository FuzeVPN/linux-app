#!/bin/sh
# fuzevpn-core: enable the service on first installation, restart it on
# upgrade. Works for dpkg ("configure" [old-version]) and rpm (1 or 2).
set -e

# Members of this group may control the VPN without a local desktop session
# (servers, SSH): sudo usermod -aG fuzevpn USER
if ! getent group fuzevpn >/dev/null 2>&1; then
    groupadd --system fuzevpn >/dev/null 2>&1 || addgroup --system fuzevpn >/dev/null 2>&1 || true
fi

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

first_install=0
case "$1" in
    configure) [ -z "$2" ] && first_install=1 ;;
    1) first_install=1 ;;
esac
# Reinstalled after a removal: enable the service again.
if [ -e /var/lib/fuzevpn/.package-removed ]; then
    first_install=1
    rm -f /var/lib/fuzevpn/.package-removed
fi

if [ -d /run/systemd/system ]; then
    if [ "$first_install" = 1 ]; then
        systemctl enable fuzevpnd-early-boot.service >/dev/null 2>&1 || true
        systemctl enable --now fuzevpnd.service >/dev/null 2>&1 || true
    else
        systemctl try-restart fuzevpnd.service >/dev/null 2>&1 || true
    fi
fi
exit 0
