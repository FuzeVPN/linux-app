#!/bin/sh
# fuzevpn: refresh the desktop caches after removal, and say what the removal
# of the interface alone leaves running.

# Test hook (packaging/tests/run.sh): prefix of the paths below. Empty when
# the package manager runs the script.
root=${FUZEVPN_PKG_ROOT:-}

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "$root/usr/share/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "$root/usr/share/icons/hicolor" >/dev/null 2>&1 || true
fi

# dpkg passes "remove", rpm 0; an upgrade or a purge says nothing.
case "$1" in
    remove) remove_service='sudo apt remove fuzevpn-core' ;;
    0) remove_service='sudo dnf remove fuzevpn-core' ;;
    *) exit 0 ;;
esac
# The interface leaves before the service it depends on: the service still
# there may go next, in the same command. Only its removal, or a disconnect,
# releases the network: never this script.
if [ -e "$root/usr/sbin/fuzevpnd" ]; then
    {
        echo "fuzevpn: the graphical interface is removed. If the fuzevpn-core package stays"
        echo "fuzevpn: installed, its service keeps running: an open VPN tunnel and a kill switch"
        echo "fuzevpn: that is on stay active, and the kill switch comes back after a restart."
        echo "fuzevpn: To disconnect and release the network: fuzevpn disconnect"
        echo "fuzevpn: To remove the service as well: $remove_service"
    } >&2
fi
exit 0
