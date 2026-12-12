# Licensing

## FuzeVPN source

The [Mozilla Public License 2.0](LICENSE) applies to the source code,
documentation, tests and build definitions authored for FuzeVPN, except for
the material listed below. FuzeVPN-authored source files may carry
`SPDX-License-Identifier: MPL-2.0`. Generated translation catalogs are covered
by the same licence even when their generator does not emit a per-file header.

MPL-covered files and changes to them must remain available under MPL-2.0 when
distributed. Files containing third-party code keep their original notices and
licence requirements.

## Third-party exceptions

| Material | Licence / location |
| --- | --- |
| Go modules compiled into `fuzevpnd` and `fuzevpn` (wireguard-go, amneziawg-go, wgctrl, netlink, dbus, golang.org/x, and the dependencies of Xray-core) | MIT, Apache-2.0, BSD; xtls/reality and gopher-luar MPL-2.0; juju/ratelimit LGPL-3.0 with a linking exception; shipped in `/usr/share/doc/fuzevpn-core/licenses/`, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |
| Xray-core, including its FuzeVPN patches (Stealth transport of `fuzevpnd`) | MPL-2.0; complete source in `third_party/xray-core/` (`LICENSE`), changes in `FUZEVPN-PATCHES.md` and `FUZEVPN-PATCHES/` |
| tray_manager, including its vendored fixes | MIT; `third_party/tray_manager/LICENSE` and `FUZEVPN-PATCHES.md` |
| Archivo font | SIL Open Font License 1.1; `assets/fonts/Archivo-OFL.txt` |
| Country flag images | Public domain as stated by Flagpedia; `assets/flags/`, provenance in `third_party/flags/NOTICE.md` |
| Flutter-derived Linux runner templates (`linux/`) | BSD-3-Clause; `licenses/Flutter-BSD-3-Clause.txt` |
| Flutter, Dart and packages resolved by `pubspec.lock` | Their respective licences; Flutter generates the runtime `NOTICES.Z` |
| OpenVPN | Not distributed: the distribution's `openvpn` package is used, under its own licence |

## Names and artwork

The FuzeVPN name, logos and branding assets are reserved to FuzeVPN. They are
not granted under the source-code licence, and MPL-2.0 grants no trademark
rights. Modified builds must not imply that they are official FuzeVPN releases
and must not use the FuzeVPN repository signing key or update repository.
