# FuzeVPN for Linux

[Français](README.fr.md) · [Website](https://fuzevpn.com)

The FuzeVPN VPN client for Linux: a graphical interface (the same as the
Windows application, translated into 70 languages), the `fuzevpn` command for
terminals and the `fuzevpnd` system service. It supports **WireGuard** and
**OpenVPN**, with **OpenVPN DCO** (data channel offload) when the kernel
module is present, **AmneziaWG**, WireGuard disguised to resist VPN
blocking, and **Stealth**, a fallback for networks that block VPNs. Connecting requires a FuzeVPN account and an eligible subscription.

## Features

| Feature | Details |
| --- | --- |
| Protocols | WireGuard (kernel, or the embedded implementation when the module is missing), OpenVPN 2.5+; DCO with OpenVPN 2.6+ and `ovpn-dco` (or the `ovpn` module of Linux 6.16+ with OpenVPN 2.7); Stealth: WireGuard wrapped by an Xray-core engine built into the service (VLESS + REALITY over TCP or XHTTP to a stealth entry on port 443), so that it looks like ordinary web traffic; limited throughput, for censored or blocking networks, in the app only for now, when the account and location offer it; AmneziaWG 3.1: WireGuard run by the amneziawg-go engine built into the service, with its own key pair, packets disguised to resist VPN detection, direct UDP to the server, IPv4 and IPv6 where the location offers both (native IPv6 blocked otherwise), in the app only for now, on the locations that offer it, chosen explicitly (never by the automatic mode); automatic mode: WireGuard, then OpenVPN, then Stealth if the connection is still blocked |
| Kill switch | nftables, also enforced while connecting, while reconnecting and from boot, containers and virtual machines included; only an explicit disconnect releases it; the services of the computer (SSH...) stay reachable |
| Leak protection | DNS (53/853 outside the tunnel), WebRTC (UDP outside the tunnel), IPv6 blocked when the server does not provide it |
| DNS | VPN DNS servers through systemd-resolved, or `/etc/resolv.conf` restored on disconnect (even after a crash) |
| Split tunneling | separate inclusion and exclusion lists of up to 16 IPv4 or IPv6 addresses or ranges each, optional local network access in exclusion mode |
| Account | browser sign-in (PKCE) or e-mail and password, device management, subscription |
| Comfort | notification-area icon, notifications, launch at login, reconnection after network changes or suspend, connection at boot (`fuzevpn set autoconnect on`) |
| Multi-user | the VPN is machine-wide: while one account is connected, the traffic and DNS of every account on the computer go through that tunnel, with its location and split tunneling settings; each Unix account keeps its own FuzeVPN session and VPN keys, which other accounts cannot read; other accounts can see the VPN state (protocol, phase, kill switch, split tunneling mode) but cannot use the owner's session (see [architecture](docs/architecture.md#droits) for who may disconnect) |
| Updates | signed `.deb` and `.rpm` packages; the APT and DNF repositories are added on installation |

## One device, multiple protocols

You can select [AmneziaWG](docs/architecture.md#amneziawg) on your first
connection in the graphical app. At the same location, WireGuard and OpenVPN
reuse that device in both the app and the CLI. **All profiles share one
device slot.** Run `fuzevpn devices` to see your devices and account limit.

The CLI can show the status of an AmneziaWG tunnel. Use the graphical app
to start it. The server currently declines location changes for devices
with an AmneziaWG profile. If this happens, reconnect at the original
location. The client keeps your profiles and their keys.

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

To request a specific protocol, use `fuzevpn connect --protocol openvpn de`
or `fuzevpn connect --protocol wireguard paris`. In the app, press **Ctrl+F**
and enter a server identifier from `fuzevpn locations` to find the same server.

The app and CLI control the same connection. `fuzevpn disconnect` also
cancels a pending connection. To disconnect and sign out, use `fuzevpn logout`.
If the service omits the tunnel state, protection state or boot setting,
`fuzevpn status` reports `unknown` for the affected status and exits with a
nonzero code.
Use `fuzevpn diagnostics` to display local information for support.

### Connect at boot

After a successful WireGuard connection, run `fuzevpn set autoconnect on`.
The service uses the account's last saved WireGuard configuration when the
computer starts, even before you sign in. Use `fuzevpn set autoconnect off`
to disable it. The app has separate settings for launching at login and
connecting when the app opens.

## Documentation

The [Linux package guide](packaging/README.Linux.md) covers service startup,
split tunneling and troubleshooting in English.

The guides are written in French: [architecture](docs/architecture.md),
[development](docs/developpement.md), [distribution](docs/distribution.md).

## Licence

FuzeVPN-authored code is available under [MPL-2.0](LICENSE). Third-party
components keep their licences: see [LICENSING.md](LICENSING.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The FuzeVPN name and logos
are trademarks; the source licence grants no right to them.
