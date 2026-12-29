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

If the first installation cannot find `systemctl`, the package warns and
tries to schedule activation for the next package configuration with the
tool available. Booting the image alone does not trigger a retry. If the
package could not schedule the retry or you need the units enabled before
first boot, install systemd in the image and run as root

    systemctl enable fuzevpnd-early-boot.service fuzevpnd.service

Remove `/var/lib/fuzevpn/.enable-pending` after enabling the units yourself
or to cancel the retry. Later upgrades respect disabled units.

The RPM package also installs a systemd preset
(/usr/lib/systemd/system-preset/80-fuzevpn.preset) that names both units:
they stay enabled when an image build or the first boot of an image applies
the presets, which disable every other unit on Fedora and EL. To keep them
disabled in an image, put a file of the same name in
/etc/systemd/system-preset.

## Who may control the VPN

The VPN is machine-wide: while one account is connected, the traffic and
DNS of every account on this computer go through that tunnel, with its
location and split tunneling settings. Each account keeps its own FuzeVPN
session, VPN keys and settings; other accounts can see the VPN state but not
use them.
root, members of the "fuzevpn" group and the user of the active local
desktop session (polkit) may connect, disconnect and change settings. On a
server or over SSH:

    sudo usermod -aG fuzevpn $USER    # then sign in again

If `/proc` is mounted with `hidepid=1` or `hidepid=2`, members of the group
are refused as well until the service has the group of that mount (its `gid=`
option): run `sudo systemctl edit fuzevpnd`, add the two lines below, then
restart the service.

    [Service]
    SupplementaryGroups=GROUP

If installation reports that the group is missing, run
`sudo groupadd --system fuzevpn` before adding accounts to it.

Membership is the one of the account in the system databases (getent): the
group a process carries (sg, newgrp, a setgid file) gives no right. An
account removed from the group (gpasswd -d) is refused within a minute.

## Command line

    fuzevpn login [--email ADDRESS] [--no-browser]
    fuzevpn logout
    fuzevpn connect [LOCATION] [--protocol auto|wireguard|openvpn]
    fuzevpn disconnect
    fuzevpn status
    fuzevpn locations [FILTER]
    fuzevpn account
    fuzevpn devices
    fuzevpn devices remove DEVICE_ID
    fuzevpn set killswitch on|off
    fuzevpn set dns-protection on|off
    fuzevpn set webrtc-protection on|off
    fuzevpn set auto-reconnect on|off
    fuzevpn set autoconnect on|off
    fuzevpn set protocol auto|wireguard|amneziawg|openvpn|stealth
    fuzevpn settings
    fuzevpn set split-mode exclude|include
    fuzevpn split add|remove RANGE
    fuzevpn set split-tunnel on|off
    fuzevpn set lan on|off
    fuzevpn diagnostics
    fuzevpn version
    fuzevpn help

`fuzevpn login` opens a browser. Run it without sudo, from the account that
uses the browser: an answer from another account is refused. While a kill
switch or DNS protection is in place without a connected tunnel, the browser
cannot load the page: run `fuzevpn disconnect` first, or use `--email`. WebRTC
protection alone can have the same effect; the command then only warns. The
password is asked in a terminal, or read from standard input in a script.

`fuzevpn status` reports `unknown` and exits with an error if the service
cannot confirm the tunnel and protection state or the startup setting.
`Next selection` identifies the saved choice for a future connection.
The current location may still be unknown.
When a tunnel is present without being connected, the status gives the
reason, and a `Protection:` line tells what the kill switch blocks. If the
VPN server no longer answers, run `fuzevpn connect` again: the former tunnel
is removed and the protection stays in place. If the computer is offline,
that command leaves the tunnel in place: it recovers by itself once the
network is back. If another VPN or program takes the traffic of the computer,
stop it: the tunnel resumes by itself. The log of the service names the
network interface and the routing rules concerned
(`sudo journalctl -u fuzevpnd`).

`fuzevpn connect` takes the identifier, city, name or country code shown by
`fuzevpn locations`, or the first letters of a word of a name (three or
more) when only one city matches. Anything else is refused and changes
nothing. A location the server refuses for this device does not replace the
saved one. If this device has an AmneziaWG profile, choosing another
location first removes that profile; the app adds a new one when it next
connects with AmneziaWG. When a connection fails, the command says what
stays blocked, then the cause.

`fuzevpn diagnostics` prints local information for support. The app also
keeps a local log in `~/.local/state/fuzevpn/diagnostic.log` (in
`$XDG_STATE_HOME` if it is set). Its Diagnostics page shows the path and can
send a diagnostic report. Reports are sent automatically only if you allow it
there; they hold no address, domain, file path or computer name.

`fuzevpn set` changes one setting and keeps the others, even when the app
changes one at the same time. A connection never lowers a protection
already in place: turning off the kill switch, the DNS protection or the
WebRTC protection, or changing split tunneling without turning it off, then
applies after `fuzevpn disconnect`. Turning split tunneling off applies to
the next connection. The command says which.

With sudo, `fuzevpn settings`, `set` and `split` read and write the settings
of root, not yours, and say so.

`fuzevpn logout` stops the VPN of your account only. The VPN of another
account of the computer remains in place, also when the command is run as
root.

`autoconnect` controls connection at computer startup. A disconnect holds
until the computer restarts, even if the service restarts before. Only one
account at a time can have it: for the others, `fuzevpn status` shows `off
for this account`. That account can turn it off, or an administrator with
`sudo fuzevpn set autoconnect off`. If the service cannot read this setting,
the same command resets it and keeps a copy of the damaged file. After a
change of device or location, `fuzevpn status` may ask for a new WireGuard
connection: until then, nothing is connected at startup.

The `protocol` setting is shared with the graphical app. With no saved
choice, the default is `auto`. The CLI tries WireGuard only in this mode. To
use OpenVPN, run `fuzevpn connect --protocol openvpn` for one connection or
save the preference with `fuzevpn set protocol openvpn`. Use the graphical
app to start AmneziaWG or Stealth: `fuzevpn connect` refuses them, also as
the saved protocol.

Automatic mode in the app tries WireGuard, AmneziaWG and Stealth in order,
staying on the same server. It skips blocked steps on that network for
up to 24 hours and starts over on a different network. Stealth always
starts with the first entry supplied by the API, even after a successful
connection through a relay. For each entry it tries REALITY over TCP,
then XHTTP if available. Selecting Stealth directly skips both direct
protocols.

Each attempt allows up to 8 seconds for a WireGuard or AmneziaWG
handshake. After a successful handshake, the service checks for incoming
IP traffic. If nothing comes back within 15 seconds, the attempt fails.

Each split-tunnel mode has its own list of up to 16 IP addresses or CIDR
ranges. Edits apply to the next connection. While a protection is in place,
connected or not, a new connection keeps its ranges, unless split tunneling is
off: run `fuzevpn disconnect` first. If another client switches
modes during an edit, check `fuzevpn settings` before retrying. An older
service may require an update and restart before it can apply changes.

In include mode, only the listed addresses use the VPN, and the kill switch
blocks only DNS and these addresses outside it. WebRTC protection does not
apply: UDP to any other address uses the ordinary connection, and a website
can see the real IP address of the computer with WebRTC.

If FuzeVPN cannot read a saved split-tunnel configuration, update the app
first. To discard both lists, disable split tunneling and restore the
default settings, run `fuzevpn split reset --confirm`.

The command exits with status 0 when it succeeds, 1 when it fails and 2 when
its arguments are refused, before doing anything. A connection interrupted
by a signal exits with 128 plus the number of the signal (130 for Ctrl+C).
Ctrl+C and the closing of the terminal (SIGINT, SIGHUP) do not interrupt it
when they were ignored at its start, as SIGHUP is with `nohup`. SIGTERM
always does.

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

On a disk mounted read-only, the rules are removed as well, and the command
reports the saved protection it could not delete: the next start would apply
it again. After the recovery, the connection at computer startup waits for
the next restart of the computer, as after a disconnect. Removing the
`fuzevpn-core` package runs this recovery; removing `fuzevpn` (the graphical
app) alone does not. If it fails, the removal says so and shows the error.
Without the `fuzevpnd` command (package already removed), the rules that can
block the network are removed with:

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
`apt upgrade` or `dnf upgrade`. On desktops, update `fuzevpn` and
`fuzevpn-core` together. On servers without the graphical app, updating
`fuzevpn-core` updates both the service and the command line.

Upgrades restart a running service and interrupt the tunnel. They also start
an enabled service that systemd had given up on after repeated failures; a
service that was stopped or disabled stays so. A kill switch that was on
stays on. WireGuard, AmneziaWG and Stealth can resume without the app if the
configuration is still valid and the service restarts within ten minutes on
the same boot. To reconnect OpenVPN automatically, the app
must be running with automatic reconnection enabled, the account loaded
and the API reachable. The app must also confirm that the selected server
matches the interrupted tunnel and that no migration is in progress, with
or without a kill switch.
When using the CLI alone or with automatic reconnection off,
check `fuzevpn status` and run
`fuzevpn connect --protocol openvpn` again if needed.

After upgrading, run `fuzevpn version`. The first line shows the CLI
version. The second shows the service version if the service responds.
If the second line is missing or still shows the old version, check
`systemctl status fuzevpnd` and `journalctl -u fuzevpnd`. Once the tunnel
has resumed, quit and reopen any running graphical app to load the update.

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

Up to 1.0.7 the unit hid the home directories from the service, which did not
record them. The first start of a newer version records them. An account
removed and created again with the same name and uid before that start is not
detected: remove /var/lib/fuzevpn/users/<uid> yourself in that case. The same
holds if you override the unit with `ProtectHome=yes` or `tmpfs`.

## Uninstalling

Remove both packages:

    sudo apt remove fuzevpn fuzevpn-core
    sudo dnf remove fuzevpn fuzevpn-core

Only the removal of `fuzevpn-core` stops the service and restores the
network. Removing `fuzevpn` alone leaves the service, an open tunnel and a
kill switch that is on, which comes back after a restart. The removal says
so. `fuzevpn disconnect` closes the tunnel and releases the network; a
connection at startup, if enabled, still applies at the next boot.

If stopping the service, disabling a unit or reloading systemd fails,
removal continues and reports the failed command and its diagnostic.
On Debian the package respects a stop refusal from `policy-rc.d`.

`apt remove` keeps the repository, its key and /var/lib/fuzevpn (sessions,
VPN keys and settings of every account); `apt purge` removes them.
`dnf remove` removes the repository and the secrets of every account
(/var/lib/fuzevpn/users) and keeps the machine settings. To remove these as
well after a `dnf remove`:

    sudo rm -rf /var/lib/fuzevpn

Neither command removes the "fuzevpn" group and its members, nor the system
account fuzevpn-openvpn: a number given again to another account would inherit
what the old one left. If the package is installed again, the members of the
group may control the VPN as before. To remove both:

    sudo userdel fuzevpn-openvpn; sudo groupdel fuzevpn

Files in the home directory of each account that used the graphical app stay
too: its diagnostic log and, if launch at login was on, the entry that starts
the app again once it is reinstalled. Each account removes them with:

    rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/fuzevpn" \
        "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/com.fuzevpn.FuzeVPN.desktop"

Installing the package again enables and starts the service, whether or not
/var/lib/fuzevpn was kept.
