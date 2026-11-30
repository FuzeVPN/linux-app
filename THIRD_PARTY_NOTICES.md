# FuzeVPN Linux — third-party notices

Keep this file, `/usr/share/doc/fuzevpn-core/licenses/`,
`/usr/share/doc/fuzevpn/licenses/` and Flutter's
`/usr/lib/fuzevpn/gui/data/flutter_assets/NOTICES.Z` with every distribution.
Individual source files retain their own copyright and licence notices.

| Component | Version/source | Licence and notice shipped |
|---|---|---|
| wireguard-go (`golang.zx2c4.com/wireguard`) | version in `daemon/go.sum` | MIT, `licenses/golang.zx2c4.com_wireguard/` |
| wgctrl (`golang.zx2c4.com/wireguard/wgctrl`) | version in `daemon/go.sum` | MIT |
| vishvananda/netlink, vishvananda/netns | versions in `daemon/go.sum` | Apache-2.0 |
| godbus/dbus | version in `daemon/go.sum` | BSD-2-Clause |
| mdlayher/netlink, genetlink, socket; josharian/native | versions in `daemon/go.sum` | MIT |
| golang.org/x/crypto, net, sync, sys, term | versions in `daemon/go.sum` | BSD-3-Clause and PATENTS |
| Go standard library and runtime | Go version of `daemon/go.mod` | BSD-3-Clause |
| Flutter engine, framework and Dart packages | exact versions in `pubspec.lock` | `data/flutter_assets/NOTICES.Z` |
| tray_manager | 0.5.3 with local fixes | MIT, `third_party/tray_manager/LICENSE` |
| Flutter-derived Linux runner | pinned Flutter source | BSD-3-Clause, `licenses/Flutter-BSD-3-Clause.txt` |
| Archivo font | bundled variable font | SIL OFL-1.1, `assets/fonts/Archivo-OFL.txt` |
| Country flag images | Flagpedia 160-pixel PNG set, see `third_party/flags/NOTICE.md` | Public domain as stated by Flagpedia, attribution not required |

The exact licence files of the Go modules linked into each build are
collected by `tools/build-packages.sh` from the module sources used for that
build. OpenVPN, nftables, GTK and the AppIndicator library are not shipped:
the packages depend on the versions provided by the distribution.
