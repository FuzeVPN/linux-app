# Security policy

## Reporting a vulnerability

Please use GitHub's private vulnerability report on this repository when it is
available. Otherwise use the [official FuzeVPN website](https://fuzevpn.com) to
find the current support contact and request a secure reporting channel before
sending sensitive material. Do not disclose credentials or a working exploit
in a public issue.

Include the package version (`fuzevpn version`), distribution and version,
kernel version, architecture, protocol (WireGuard, OpenVPN with or without
DCO), a concise description, reproducible steps using a test account, and the
expected security impact. Redact tokens, keys, account identifiers, IP
addresses and any personal data.

## Scope

This repository contains the Linux interface, the `fuzevpn` command, the
`fuzevpnd` service and the packaging. The hosted FuzeVPN backend and
third-party components (OpenVPN, the kernel, nftables, GTK) are maintained
separately; identify the component and its version when a finding concerns
one of them.

Use the latest package from the signed repository when checking whether a
problem still occurs. Development builds and forks are not official releases.
