# FuzeVPN for Linux

## Service

`fuzevpnd` runs as the systemd service `fuzevpnd.service`. It owns the VPN
tunnels, the kill switch (nftables table `inet fuzevpn`), the routes and the
DNS configuration. `fuzevpnd-early-boot.service` re-arms an armed kill switch
before the network starts at boot; `fuzevpnd.service` pulls it in. If the kill
switch was not in place when the service started, the journal says so and
`fuzevpn status` shows a `Boot:` line.

    systemctl status fuzevpnd
    journalctl -u fuzevpnd

## Who may control the VPN

The VPN is machine-wide: while one account is connected, the traffic and
DNS of every account on this computer go through that tunnel, with its
location and split tunneling settings. Each account keeps its own FuzeVPN
session and VPN keys; other accounts can see the VPN state but not use them.
root, members of the "fuzevpn" group and the user of the active local
desktop session (polkit) may connect, disconnect and change settings. On a
server or over SSH:

    sudo usermod -aG fuzevpn $USER    # then sign in again

Membership is the one of the account in the system databases (getent): the
group a process carries (sg, newgrp, a setgid file) gives no right. An
account removed from the group (gpasswd -d) is refused within a minute.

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

Removing the package runs this recovery. If it fails, the removal says so
and shows the error. Without the `fuzevpnd` command (package already
removed), the rules that can block the network are removed with:

    sudo nft delete table inet fuzevpn; sudo nft delete table arp fuzevpn

or by restarting the computer.

Run from a chroot or from another root directory (`dpkg --root`,
`dnf --installroot`, an image build), the recovery leaves the network as it
is, because that network is the one of the running system: it only forgets
the protection saved in that root directory. The same holds when the package
is removed there.

## Updates

The package installed the signed FuzeVPN repository
(/etc/apt/sources.list.d/fuzevpn.sources with
/etc/apt/keyrings/fuzevpn-archive-keyring.gpg, or /etc/yum.repos.d/fuzevpn.repo
with /etc/pki/rpm-gpg/RPM-GPG-KEY-fuzevpn). Updates arrive with
`apt upgrade` or `dnf upgrade`.

Upgrades restart a running service and interrupt the tunnel. A kill switch
that was on stays on. WireGuard, AmneziaWG and Stealth can resume without
the app if the configuration is still valid and the service restarts within
ten minutes on the same boot. To reconnect OpenVPN automatically, the app
must be running with automatic reconnection enabled and the API reachable.
When using the CLI alone or with automatic reconnection off,
check `fuzevpn status` and run
`fuzevpn connect --protocol openvpn` again if needed.

If 1.0.0 was installed in a chroot or while building an image, its units
were never enabled (1.0.0 enabled them only under a running systemd), and
upgrades keep them disabled, as they keep any unit an administrator
disabled. Enable them once:

    sudo systemctl enable fuzevpnd-early-boot.service
    sudo systemctl enable --now fuzevpnd.service

Upgrading from 1.0.0, which named /usr/share/keyrings/fuzevpn-archive-keyring.gpg:
if dpkg asks about fuzevpn.sources, answer Y (or upgrade once with
`sudo apt-get -o Dpkg::Options::=--force-confnew install fuzevpn-core`). Any
other APT entry for the FuzeVPN repository must be removed or point to
/etc/apt/keyrings/fuzevpn-archive-keyring.gpg, otherwise `apt update` fails
with "Conflicting values set for option Signed-By".

1.0.0 did not record which account each /var/lib/fuzevpn/users/<uid>
directory belongs to: the first start of a newer version gives it, and a
connection at startup enabled for that uid, to the account that holds the uid
then. If a uid was reassigned under 1.0.0 (userdel, then useradd), remove
/var/lib/fuzevpn/users/<uid> and, if it was enabled for that uid, run
`sudo fuzevpn set autoconnect off` before upgrading; otherwise the new
account inherits the session, keys and last configuration of the old one.

The records of a removed Unix account go with it: the service erases
/var/lib/fuzevpn/users/<uid> when it starts, when another account gets the
uid, or when the same name and uid come back with a new home directory
(userdel -r, then useradd). It cannot tell an account created again over the
home directory of the old one (userdel without -r), nor one whose home
directory is on a file system without creation times (NFS): when you remove
an account whose uid may be used again, run `sudo fuzevpn disconnect` and
remove /var/lib/fuzevpn/users/<uid>. Creating the home directory of a local
account again (restored backup, move to another file system) erases its
FuzeVPN records as well: sign in to FuzeVPN again.

## Uninstalling

`apt remove` keeps the repository, its key and /var/lib/fuzevpn (sessions,
VPN keys and settings of every account); `apt purge` removes them.
`dnf remove` removes the repository and the secrets of every account
(/var/lib/fuzevpn/users) and keeps the machine settings. To remove
everything after a `dnf remove`:

    sudo rm -rf /var/lib/fuzevpn
