# FuzeVPN for Linux

[Français](README.fr.md) · [Website](https://fuzevpn.com)

FuzeVPN for Linux includes a graphical app in 70 languages, the `fuzevpn`
command and the `fuzevpnd` system service. Connecting requires a FuzeVPN
account and an eligible subscription.

## Features

| Feature | Details |
| --- | --- |
| Protocols | WireGuard (kernel or embedded implementation), AmneziaWG 3.1, OpenVPN 2.5+ with [DCO where available](packaging/README.Linux.md#openvpn-data-channel-offload-dco), Stealth (WireGuard through the built-in Xray-core engine) |
| Kill switch | nftables, also enforced while connecting, while reconnecting and from boot, containers and virtual machines included; only an explicit disconnect releases it; the services of the computer (SSH...) stay reachable; a UDP service listening on every address must be bound to the address of the computer (`multihome` for an OpenVPN server), or its replies go through the VPN; the IPv4 Internet access must not itself go through another VPN or `clatd` |
| Leak protection | DNS (53/853 outside the tunnel), WebRTC (UDP outside the tunnel; not with a split tunneling inclusion list), IPv6 blocked when the server does not provide it |
| DNS | VPN DNS servers in systemd-resolved and `/etc/resolv.conf`, both restored on disconnect (even after a crash) |
| Split tunneling | separate inclusion and exclusion lists of up to 16 IPv4 or IPv6 addresses or ranges each, optional local network access in exclusion mode |
| Account | browser sign-in (PKCE) or e-mail and password, device management, subscription |
| Comfort | notification-area icon, notifications, launch at login, reconnection after network changes or suspend, connection at boot (`fuzevpn set autoconnect on`) |
| Multi-user | the VPN is machine-wide: while one account is connected, the traffic and DNS of every account on the computer go through that tunnel, with its location and split tunneling settings; each Unix account keeps its own FuzeVPN session and VPN keys, which other accounts cannot read; other accounts can see the VPN state (protocol, phase, kill switch, split tunneling mode) but cannot use the owner's session (see [architecture](docs/architecture.md#droits) for who may disconnect) |
| Updates | signed `.deb` and `.rpm` packages; the APT and DNF repositories are added on installation |

## Choosing a protocol

The app offers **Automatic** (the default), **WireGuard**, **AmneziaWG**,
**OpenVPN** and **Stealth**. It keeps any saved preference. **OpenVPN
requires an explicit selection.**

Automatic tries the available options in order, stopping at the first
working connection to the selected server.

1. Direct WireGuard.
2. [AmneziaWG](docs/architecture.md#amneziawg).
3. [Stealth](docs/architecture.md#mode-furtif-stealth). The app follows the
   API's entry order, starting with the node and then trying the relay.
   Each entry uses REALITY over TCP first, then XHTTP where available.

Each attempt allows up to 8 seconds for the handshake. Once it succeeds,
the service checks for incoming traffic through the tunnel. After 15
seconds without a response, it considers the connection stalled.

The app remembers missed WireGuard and AmneziaWG handshakes for that server
on the current network. It retries the deferred protocols if the others fail.
The original order returns when the network changes or after 24 hours.
An account or device refusal stops the attempt.

Selecting Stealth directly runs only step 3. Every Stealth connection starts
at the first entry, even if a relay worked last time.

## One device, multiple protocols

When the API is reachable, the app prepares and caches the device's
WireGuard profile. It adds the AmneziaWG profile only when you connect
with that protocol. **All profiles share one device slot.** Use
`fuzevpn devices` to check the account limit.

The app registers a new device in the background only if you have saved
a location, a slot is available and the app can identify the device
unambiguously. Otherwise it waits for you to start a connection.

Once the WireGuard profile is active, the app can also download Stealth
entries for that device and server. It refreshes them on the API's
schedule, even when the VPN is disconnected. If the API becomes
unreachable, cached entries remain usable until they expire.

If you change servers and the new one declines your device, the app brings
back the previous connection and shows the reason. The server does not move
a device that has an AmneziaWG profile, so the app and `fuzevpn connect`
remove that profile before the change. The kill switch stays on meanwhile.
The app adds a new AmneziaWG profile the next time you connect with that
protocol.

## Installation

On a desktop, install and update **both packages at the same version**.
`fuzevpn-core` provides the service and CLI. `fuzevpn` provides the graphical
app. An older service may prevent the app or CLI from saving shared settings.

Debian 12+, Ubuntu 22.04+ and derivatives (Linux Mint, Pop!_OS,
elementary OS...):

```sh
sudo apt install ./fuzevpn-core_*_amd64.deb ./fuzevpn_*_amd64.deb
```

Fedora, RHEL, AlmaLinux and Rocky 9 (on RHEL, AlmaLinux and Rocky, enable
EPEL first, e.g. `sudo dnf install epel-release`: the tray library and
OpenVPN come from it):

```sh
sudo dnf install ./fuzevpn-core-*.x86_64.rpm ./fuzevpn-[0-9]*.x86_64.rpm
```

Debian 11 and openSUSE are not supported (see
[distribution](docs/distribution.md)).

`fuzevpn-core` also installs the signed repository, so later versions
arrive with the system updates (`apt upgrade`, `dnf upgrade`). On a server
without a desktop, install `fuzevpn-core` only and allow your account:
`sudo usermod -aG fuzevpn $USER` (then sign in again). On a desktop, the user
of the local session has this right automatically.

You can also [install directly from the repository](docs/distribution.md#installation-depuis-le-dépôt).

### Uninstalling

Remove both packages:

```sh
sudo apt remove fuzevpn fuzevpn-core    # Debian, Ubuntu
sudo dnf remove fuzevpn fuzevpn-core    # Fedora, RHEL, AlmaLinux, Rocky
```

Only the removal of `fuzevpn-core` stops the service and restores the
network. If you remove `fuzevpn` alone, the service keeps running: an open
tunnel stays up, and a kill switch that is on keeps blocking the network,
even after a restart. `fuzevpn disconnect` releases it.

## Command line

Sign in once, either in the browser or with `fuzevpn login --email me@example.com`.

```sh
fuzevpn login                 # browser sign-in
fuzevpn locations             # available locations and identifiers
fuzevpn devices               # account devices and quota
fuzevpn settings              # saved preferences
fuzevpn connect paris         # identifier, city or country code
fuzevpn status
fuzevpn disconnect
```

In the CLI, `--protocol auto` tries WireGuard only. Use the graphical app
to start AmneziaWG or Stealth. To choose a protocol for one connection,
use `fuzevpn connect --protocol openvpn de` or
`fuzevpn connect --protocol wireguard paris`. To save a preference shared
with the app, use `fuzevpn set protocol openvpn` or return to automatic
selection with `fuzevpn set protocol auto`. In the app, press **Ctrl+F**
and enter a server identifier from `fuzevpn locations` to find the same server.

The app and CLI control the same connection. `fuzevpn disconnect` also
cancels a pending connection. To disconnect and sign out, use `fuzevpn logout`:
it never stops the VPN of another account of the computer.
A protection you turn off while the VPN is in place stays on until
`fuzevpn disconnect`.
If the VPN server no longer answers, `fuzevpn status` says so. Run
`fuzevpn connect` again: the protection stays in place meanwhile.
If the computer is offline, that command leaves the tunnel in place: it
recovers by itself once the network is back.
If another VPN or program takes the traffic of the computer, `fuzevpn status`
says so too. Stop it: the tunnel resumes by itself.
If the service omits the tunnel state, protection state or boot setting,
`fuzevpn status` reports `unknown` for the affected status and exits with a
nonzero code.
Use `fuzevpn diagnostics` to display local information for support. The app
also keeps a local log in `~/.local/state/fuzevpn/diagnostic.log` (in
`$XDG_STATE_HOME` if it is set). Its Diagnostics page shows the path and can
send a diagnostic report. Reports are sent automatically only if you allow it
there; they hold no address, domain, file path or computer name.

### Connect at boot

After a successful WireGuard connection, run `fuzevpn set autoconnect on`.
The service uses the account's last saved WireGuard configuration, with its
current security and split-tunnel settings, when the computer starts, even
before you sign in. If the device or its location has changed since,
`fuzevpn status` asks for a new WireGuard connection first. After a
disconnect, it connects again only when the computer restarts, even if the
service restarts before. Use `fuzevpn set autoconnect off` to disable it. The
app has separate settings for launching at login and connecting when the app
opens.

## Documentation

The [Linux package guide](packaging/README.Linux.md) covers service startup,
split tunneling and troubleshooting in English.

The French guides cover [architecture](docs/architecture.md),
[development](docs/developpement.md), [distribution](docs/distribution.md)
and [troubleshooting](docs/erreurs-linux.fr.md). The
[1.0.7 quality review](docs/audit-qualite-1.0.7.md) documents performance
measurements, regression tests and their limits.

## Licence

FuzeVPN-authored code is available under [MPL-2.0](LICENSE). Third-party
components keep their licences: see [LICENSING.md](LICENSING.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The FuzeVPN name and logos
are trademarks; the source licence grants no right to them.
