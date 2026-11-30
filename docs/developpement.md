# Développement

## Prérequis

| Outil | Version |
| --- | --- |
| Go | celle de `daemon/go.mod` |
| Flutter | 3.44.9 (Dart 3.12.2), comme l'application Windows |
| Paquets Ubuntu/Debian pour l'interface | `clang cmake ninja-build pkg-config libgtk-3-dev liblzma-dev libstdc++-12-dev libayatana-appindicator3-dev` |
| Paquets | `nfpm` (v2.48), `gpg` |
| Exécution | `nftables`, `openvpn` 2.5+ (2.6+ pour DCO), systemd |

## Service et commande

```sh
cd daemon
go vet ./...
go test ./...
CGO_ENABLED=0 go build -o fuzevpnd ./cmd/fuzevpnd
CGO_ENABLED=0 go build -o fuzevpn ./cmd/fuzevpn
```

Les paquets `firewall`, `ovpn`, `vault`, `identity` et `cli` se testent aussi
depuis Windows ou macOS ; le reste exige Linux (netlink, nftables).

Essai local sans paquet (machine de test, pas de production) :

```sh
sudo ./fuzevpnd &                 # crée /run/fuzevpn/daemon.sock
./fuzevpn login
./fuzevpn connect fr
sudo ./fuzevpnd --recover-network # retire toutes les règles en cas de besoin
```

## Interface

```sh
flutter pub get
flutter analyze
flutter test
flutter run -d linux             # nécessite le service en marche
```

Les tests remplacent le service par des doubles de canaux
(`test/flutter_test_config.dart`). `test/linux_platform_test.dart` vérifie le
transport par socket Unix (exécuté sous Linux ou macOS).

## Paquets

```sh
tools/build-packages.sh          # fuzevpn-core et fuzevpn, .deb et .rpm
tools/build-packages.sh --core-only
```

Le script exige `packaging/repo/fuzevpn-archive-keyring.asc` (clé **publique**
du dépôt, voir [distribution](distribution.md)). Il compile pour
l'architecture de la machine ; l'intégration continue construit amd64 et
arm64.

## Intégration continue

`.github/workflows/linux.yml` : tests Go (avec `-race`), analyse et tests
Flutter, paquets amd64 sur Ubuntu 22.04 et arm64 sur Ubuntu 22.04 ARM (la
plus ancienne base supportée garde la compatibilité glibc/GTK), installation
des paquets dans Ubuntu 22.04/24.04, Debian 12 et Fedora 41, puis
publication sur une étiquette `vX.Y.Z`.

## Ce que les tests ne couvrent pas

Aucun test automatique n'établit un vrai tunnel : il faut une machine Linux
(ou VM) avec un compte FuzeVPN de test. Parcours à vérifier avant une
publication : connexion WireGuard et OpenVPN (avec et sans module DCO),
kill switch pendant la connexion et après un redémarrage, fuite DNS
(`resolvectl status`, test de fuite), tunnel fractionné, deux comptes Unix,
mise à niveau du paquet pendant une connexion, désinstallation.
