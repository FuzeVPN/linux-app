# FuzeVPN Linux — third-party notices

The source code of this build, including the modified Xray-core in
`third_party/xray-core/`, is at <https://github.com/FuzeVPN/linux-app>, under
the tag `vX.Y.Z` of the version that `fuzevpn version` shows. If you cannot
get it there, write to support@fuzevpn.com. The other paths and files named
below (`daemon/go.sum`, `pubspec.lock`, `third_party/`...) are paths of that
source tree, except those under `/usr` and `licenses/`.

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
| amneziawg-go (`github.com/amnezia-vpn/amneziawg-go/v3`), AmneziaWG engine of `fuzevpnd` | v3.1.20260814, version in `daemon/go.sum` | MIT, `licenses/github.com_amnezia-vpn_amneziawg-go_v3/` |
| Xray-core (`github.com/xtls/xray-core`), Stealth transport of `fuzevpnd` | v26.11.9 (commit `676eaf66f8f0`) with local patches; complete source in `third_party/xray-core/`, changes in its `FUZEVPN-PATCHES.md` | MPL-2.0, `licenses/github.com_xtls_xray-core/` |
| xtls/reality | version in `daemon/go.sum` | MPL-2.0, with BSD-3-Clause for code derived from Go (`LICENSE-Go`) |
| layeh.com/gopher-luar | version in `daemon/go.sum` | MPL-2.0 |
| juju/ratelimit | version in `daemon/go.sum` | LGPL-3.0 with a static and dynamic linking exception |
| apernet/quic-go, quic-go/qpack, refraction-networking/utls, yuin/gopher-lua, klauspost/cpuid, molecule-man/go-brrr, lukechampine.com/blake3 | versions in `daemon/go.sum` | MIT, or BSD-3-Clause for utls (`licenses/github.com_refraction-networking_utls/`, with the BSD-3-Clause notice of its dictionaries in `dicttls/`) |
| google/uuid, gorilla/websocket, miekg/dns, go4.org/netipx, klauspost/compress, google.golang.org/protobuf, golang.org/x/exp, text, crypto/x509roots/fallback | versions in `daemon/go.sum` | BSD-3-Clause or BSD-2-Clause (and PATENTS); klauspost/compress also includes Apache-2.0 and MIT code (`licenses/github.com_klauspost_compress/`, with the MIT notice of its xxhash code in `zstd/internal/xxhash/`) |
| google.golang.org/grpc, pires/go-proxyproto | versions in `daemon/go.sum` | Apache-2.0 (and NOTICE) |
| Go standard library and runtime | Go version of `daemon/go.mod` | BSD-3-Clause |
| Flutter engine, framework and Dart packages | exact versions in `pubspec.lock` | `data/flutter_assets/NOTICES.Z` |
| tray_manager | 0.5.3 with local fixes | MIT, `third_party/tray_manager/LICENSE` |
| Flutter-derived Linux runner | pinned Flutter source | BSD-3-Clause, `licenses/Flutter-BSD-3-Clause.txt` |
| Archivo font | bundled variable font | SIL OFL-1.1, `assets/fonts/Archivo-OFL.txt` |
| Country flag images | Flagpedia 160-pixel PNG set, see `third_party/flags/NOTICE.md` | Public domain as stated by Flagpedia, attribution not required |

The exact licence files of the Go modules linked into each build are
collected by `tools/build-packages.sh` from the module sources used for that
build, those of the directories of a module with their own licence included. OpenVPN, nftables, GTK and the AppIndicator library are not shipped:
the packages depend on the versions provided by the distribution.
