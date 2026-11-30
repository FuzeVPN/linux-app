# FuzeVPN for Linux

[Français](README.fr.md) · [Website](https://fuzevpn.com)

The FuzeVPN VPN client for Linux: a graphical interface (the same as the
Windows application, translated into 70 languages), the `fuzevpn` command for
terminals and the `fuzevpnd` system service. It supports **WireGuard** and
**OpenVPN**, with **OpenVPN DCO** (data channel offload) when the kernel
module is present. Connecting requires a FuzeVPN account and an eligible
subscription.

## Features

| Feature | Details |
| --- | --- |
| Protocols | WireGuard (kernel, or the embedded implementation when the module is missing), OpenVPN 2.5+; DCO with OpenVPN 2.6+ and `ovpn-dco` (or the `ovpn` module of Linux 6.16+ with OpenVPN 2.7); automatic mode: WireGuard, then OpenVPN |
| Kill switch | nftables, also enforced while connecting, while reconnecting and from boot, containers and virtual machines included; only an explicit disconnect releases it; the services of the computer (SSH...) stay reachable |
| Leak protection | DNS (53/853 outside the tunnel), WebRTC (UDP outside the tunnel), IPv6 blocked when the server does not provide it |
| DNS | VPN DNS servers through systemd-resolved, or `/etc/resolv.conf` restored on disconnect (even after a crash) |
| Split tunneling | exclude or include IPv4/IPv6 ranges (16 at most), optional local network access |
| Account | browser sign-in (PKCE) or e-mail and password, device management, subscription |
| Comfort | notification-area icon, notifications, launch at login, reconnection after network changes or suspend, connection at boot (`fuzevpn set autoconnect on`) |
| Multi-user | each Unix account has its own session and VPN identities; another account can neither read nor stop someone else's VPN |
| Updates | signed `.deb` and `.rpm` packages; the APT and DNF repositories are added on installation |

## Installation

Debian, Ubuntu, Linux Mint, Pop!_OS, elementary OS...:

```sh
sudo apt install ./fuzevpn-core_*_amd64.deb ./fuzevpn_*_amd64.deb
```

Fedora, RHEL, AlmaLinux, Rocky, openSUSE...:

```sh
sudo dnf install ./fuzevpn-core-*.x86_64.rpm ./fuzevpn-*.x86_64.rpm
```

The first package also installs the signed repository, so later versions
arrive with the system updates (`apt upgrade`, `dnf upgrade`). On a server
without a desktop, install `fuzevpn-core` only and allow your account:
`sudo usermod -aG fuzevpn $USER` (then sign in again). On a desktop, the user
of the local session has this right automatically.

## Command line

```sh
fuzevpn login                 # browser sign-in
fuzevpn login --email me@example.com
fuzevpn locations
fuzevpn connect paris         # identifier, city or country code
fuzevpn connect --protocol openvpn de
fuzevpn status
fuzevpn set killswitch on
fuzevpn set autoconnect on    # connect when the computer starts
fuzevpn disconnect
```

## Documentation

The guides are written in French: [architecture](docs/architecture.md),
[development](docs/developpement.md), [distribution](docs/distribution.md).

## Licence

FuzeVPN-authored code is available under [MPL-2.0](LICENSE). Third-party
components keep their licences: see [LICENSING.md](LICENSING.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The FuzeVPN name and logos
are trademarks; the source licence grants no right to them.
