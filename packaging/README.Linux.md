# FuzeVPN for Linux

## Service

`fuzevpnd` runs as the systemd service `fuzevpnd.service`. It owns the VPN
tunnels, the kill switch (nftables table `inet fuzevpn`), the routes and the
DNS configuration. `fuzevpnd-early-boot.service` re-arms an armed kill switch
before the network starts at boot.

    systemctl status fuzevpnd
    journalctl -u fuzevpnd

## Who may control the VPN

The VPN is machine-wide. root, members of the "fuzevpn" group and the user
of the active local desktop session (polkit) may connect, disconnect and
change settings. On a server or over SSH:

    sudo usermod -aG fuzevpn $USER    # then sign in again

## Command line

    fuzevpn login [--email ADDRESS]
    fuzevpn connect [LOCATION] [--protocol auto|wireguard|openvpn]
    fuzevpn disconnect
    fuzevpn status
    fuzevpn locations
    fuzevpn set killswitch on|off
    fuzevpn set autoconnect on|off
    fuzevpn help

## OpenVPN data channel offload (DCO)

OpenVPN 2.6 or later uses DCO automatically when the kernel module is
available: `ovpn` (Linux 6.16 or later, with OpenVPN 2.7) or `ovpn-dco-v2`
(package openvpn-dco-dkms). `fuzevpn status` shows "openvpn (DCO)" or
"openvpn (TUN)".

## Network recovery

The kill switch blocks traffic outside the VPN until an explicit disconnect.
If the interface and the command are unavailable, an administrator can remove
every FuzeVPN rule:

    sudo systemctl stop fuzevpnd
    sudo fuzevpnd --recover-network

## Updates

The package installed the signed FuzeVPN repository
(/etc/apt/sources.list.d/fuzevpn.sources or /etc/yum.repos.d/fuzevpn.repo).
Updates arrive with `apt upgrade` or `dnf upgrade`.
