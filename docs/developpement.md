# Développement

## Prérequis

| Outil | Version |
| --- | --- |
| Go | celle de `daemon/go.mod` (1.27.4 ; avec `GOTOOLCHAIN=auto`, réglage par défaut de Go que certaines distributions remplacent par `local`, une version plus ancienne la télécharge) |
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

Le service embarque Xray-core pour le mode Stealth : `daemon/go.mod`
remplace le module par la copie corrigée du dépôt (voir
[Xray-core](#xray-core)), si bien qu'aucune autre source n'est compilée.
Seul `fuzevpnd` le lie, par `internal/stealth` ; la commande ne doit jamais
importer ce paquet (rien ne le vérifie encore automatiquement) :

```sh
go list -deps ./cmd/fuzevpn | grep internal/stealth   # ne doit rien afficher
```

Couverture réelle des tests Go :

| Paquet | Tests |
| --- | --- |
| `firewall`, `ovpn`, `vault`, `identity`, `cli` | logique pure, aussi depuis Windows ou macOS ; `firewall` fait aussi accepter toutes ses règles rendues par `nft` et le noyau (root : chargées avec `nft -f` dans un espace de noms à part ; en CI, aussi vérifiées avec `nft -c` dans chaque conteneur d'installation) et vérifie la fin de la chaîne de sortie dans toutes les combinaisons de phase, de protections et de tunnel fractionné (`drop` final, règle WebRTC, blocage IPv6, plages de l'inclusion), puis, en root, ce que ces règles font réellement sur le noyau (paquets UDP et ICMP envoyés dans un espace de noms à part, avec et sans chaque protection) ; `ovpn` compare le profil écrit à la liste exacte et ordonnée de ses directives, durcissement compris, et connecte un client à un serveur OpenVPN local qui pousse `route`, `redirect-gateway` et `dhcp-option DNS`, que le client doit ignorer (root) ; confinement d'OpenVPN : recherche du compte, capacités exigées, profil jamais écrit à travers un lien, repli sous le compte du service (sans root), puis, en root, identité et capacités du processus lancé (uid, gid, aucun groupe, `CAP_NET_ADMIN` seule), client confiné connecté à un serveur local avec la marque des paquets imposée par une règle nftables, toujours confiné après deux reconnexions, et arrêté par le service |
| `engine` | enregistrement de protection et options, porte d'autorisation de `Handle` (toute méthode qui n'est pas d'état refusée à qui n'est pas autorisé, sur tous les canaux ; liste des méthodes sans autorisation figée ; marque de ce que seul `control-own` a permis), autorisation (groupe selon NSS seulement et délai d'un retrait, polkit, propriétaire absent, relectures NSS bornées après un refus, quotas des comptes et plages de `/etc/subuid`, connexion au démarrage refusée à une session inactive, lecture de `login.defs`, `passwd` et `group` sans `getent`), connexion au démarrage et comptes non vérifiés, numérotation des événements (`waitEvent`), opérations détachées, plan WireGuard et repli IPv4, horloge suspecte après une poignée de main expirée (`clock_unsynchronized`), ordinateur hors ligne (`network_unavailable`, `system.connectivity`), table restée après une déconnexion (`releasePending`), AmneziaWG (profil accepté et refusé paramètre par paramètre, noms comparés exactement, point d'entrée IPv4, profil IPv4 ou double pile (adresse et routes IPv6 ensemble ; IPv6 seul refusé), identité distincte liée au compte, méthodes, `hello` et `status`, arguments persistés pour la reconnexion), Stealth avec un faux moteur (contrôle des arguments, expiration, ordre et délais des essais, ordre des erreurs, méthodes, `hello` et `status`, port dans la politique du pare-feu, persistance, abandon de la connexion au démarrage) (sans root) ; mise en veille sur un bus D-Bus de test ; chien de garde, règles rendues selon le tunnel, exception de l'API, adresses de réseau, chemins root d'OpenVPN et de WireGuard, déconnexion et propriété de la protection, connexion Stealth avec un vrai pair WireGuard noyau et un relais UDP à la place du moteur (pas de règle 5261, paquet non marqué jeté vers le port local, moteur arrêté à la déconnexion ou après l'échec de tous les essais) (root) |
| `stealth` | configuration Xray égale à celle qu'`infra/conf` construit depuis le JSON du client du laboratoire (deux transports, avec et sans `bbr`, 1 et 3 connexions), démarrage et arrêt, réutilisation du port local, paquet porté jusqu'à une fausse entrée locale par le crochet (deux transports), refus signalé vite, autres destinations refusées, connexions fermées par `Close`, journal vers slog, contrôle des transports (sans root, aussi depuis Windows) ; marque des sockets (posée en root, connexion non marquée refusée sans root ; ignoré hors Linux) |
| `ipc` | quotas de connexions par compte, création et remplacement du socket, refus d'une autre version du protocole et d'une requête trop grande, identité du pair par pidfd et heure de démarrage, analyse de `/proc/<pid>/stat` (champ 22 à valeur connue, nom de commande contenant « ) », des espaces ou un retour à la ligne, heure comparée à `/proc/uptime`, cible de fuzzing `FuzzParseStartTime`) (sans root) |
| `netconf` | routage par marque : forme des objets (sans root), installation, vérification et réparation (root) ; `resolv.conf` et systemd-resolved (sauvegarde, restauration, reprise après plantage) ; sonde de portail captif et sondes de connectivité contre des serveurs locaux, une seule sonde partagée ; liens et routes par défaut lus par netlink (root) |
| `wg` | âge de la dernière poignée de main (horloge monotone) et cohérence des préfixes du tunnel, configuration UAPI d'AmneziaWG (ordre des clés, clé d'en-tête en hexadécimal, marque), contrôle des paramètres et de la MTU, version annoncée égale au module lié, moteur amneziawg-go lié démarré sur une interface et un transport en mémoire (configuration relue clé par clé par `IpcGet`, poignée de main et paquet échangé avec un pair de test) (sans root) ; tunnel AmneziaWG réel dont le transport doit porter la marque pour franchir une règle nft, et dont un paquet atteint le pair (root) |
| `api` | client du serveur FuzeVPN contre un serveur de test local : redirections refusées, hôte unique, validation des réponses, renouvellement et rotation de session (sans root) |
| `sysbus` | partage et réouverture de la connexion D-Bus, délai d'attente et appels concurrents quand le bus ne répond plus (sans root) |
| `cmd/fuzevpnd` | verrou d'instance unique, racine comparée à celle du processus 1 (chroot), récupération qui laisse le réseau depuis une autre racine, kill switch d'amorçage écarté seulement dans une autre racine prouvée (sans root) |
| `cmd/fuzevpn` | **aucun test** |

Les tests root (nftables, liens, routage) sont ignorés sans root. Ils ne
modifient que l'espace de noms réseau où ils tournent et refusent celui de la
machine : les lancer dans un espace de noms à part, par exemple

```sh
go test -c -o engine.test ./internal/engine
sudo unshare -n sh -c 'ip link set lo up && ./engine.test -test.v'
```

Ils exigent `nft`, `ip`, `unshare`, `nsenter`, `dbus-daemon`, `ping` et
`openvpn` 2.5+ (paquets Ubuntu `nftables iproute2 util-linux dbus
iputils-ping openvpn`), et le pilote `tun` (`/dev/net/tun`) pour les tunnels
AmneziaWG et OpenVPN. Un test dont l'outil manque indique sa raison
d'omission avec `-test.v`. La CI exige que chaque test ou sous-test ignoré
réussisse dans l'autre passe.

Les tests du confinement d'OpenVPN n'ont besoin d'aucun compte sur la
machine : ils donnent au service un fichier `passwd` à eux, avec un uid et
un gid que rien n'utilise. Pour les lancer dans le bac à sable de l'unité
systemd (unités transitoires, rien n'est installé ; root et systemd en
marche) :

```bash
go test -c -o /tmp/ovpn.test ./internal/ovpn
sudo bash ../tools/unit-sandbox-test.sh /tmp/ovpn.test \
    'TestOpenVPNStartsUnderItsAccount|TestConfinedClientConnectsInOneNamespace|TestNothingOfTheAccountOutlivesOpenVPN'
```

`FuzzParseStartTime` (`internal/ipc`) est la seule cible de fuzzing. Ses
graines tournent comme un test ordinaire ; pour générer d'autres entrées :

```sh
go test -run '^$' -fuzz '^FuzzParseStartTime$' -fuzztime 10s ./internal/ipc
```

Essai local sans paquet (machine de test, pas de production) :

```sh
sudo ./fuzevpnd &                 # crée /run/fuzevpn/daemon.sock
./fuzevpn login
./fuzevpn connect fr
kill %1; wait                     # arrête le service : la récupération refuse de tourner à côté
sudo ./fuzevpnd --recover-network # retire toutes les règles en cas de besoin
```

## Xray-core

`third_party/xray-core/` est le module Go `github.com/xtls/xray-core` épinglé
(version `v1.260327.1-0.20261109052709-676eaf66f8f0`, commit `676eaf66f8f0`,
étiquette `v26.11.9`, empreinte
`h1:p2uoadP+ulClbJ9dn+QioF2SfBqRly6VoKJosHqwcRo=`), copié tel quel avec les
correctifs de `third_party/xray-core/FUZEVPN-PATCHES/` appliqués
(aujourd'hui `xray-udp-queue.patch`, qui agrandit deux files de l'entrée UDP
sans lesquelles l'envoi de WireGuard s'effondre dans l'enveloppe, et
`xray-reality-no-spider.patch`, qui ferme la connexion au lieu de parcourir
le site quand le serveur joint n'est pas l'entrée).
`third_party/xray-core/FUZEVPN-PATCHES.md` donne les mesures, la licence
(MPL-2.0) et la procédure de mise à jour (nouvelle version et empreinte dans
ce fichier, `tools/check-xray-tree.sh`, `daemon/go.mod` puis `go mod tidy`,
et `core.build` de `tools/build-packages.sh`). Aucun autre fichier de ce
répertoire ne doit différer du module d'origine :

```sh
tools/check-xray-tree.sh   # sh POSIX : exige Go, git, diff et l'accès au proxy de modules
```

Le script télécharge le module dans un cache vide, vérifie son empreinte
auprès de la base de sommes de contrôle, applique les correctifs à une copie
et la compare au répertoire (`diff -r`, hors `FUZEVPN-PATCHES*`).
`.gitattributes` y désactive toute conversion de fin de ligne
(`/third_party/xray-core/** -text`). Le `.gitignore` d'origine du module
ignore deux de ses fichiers (`main/distro/debug/debug.go`,
`common/buf/data/test_MultiBufferReadAllToByte.dat`) : ajouter le
répertoire avec `git add -f third_party/xray-core`, sans quoi la
vérification échoue ; le script prévient tant qu'ils ne sont pas suivis.
Depuis Windows, le bit exécutable du script s'enregistre avec
`git add --chmod=+x tools/check-xray-tree.sh` (l'intégration continue le
lance avec `sh`).

`tools/build-packages.sh` compile `fuzevpnd` avec
`-X github.com/xtls/xray-core/core.build=676eaf6`, pour que le moteur
annonce son commit d'origine et non celui de FuzeVPN.

## Interface

```sh
flutter pub get --enforce-lockfile
pwsh -NoProfile -File tool/l10n/test_import_review_batch.ps1
dart tool/l10n/generate_catalogs.dart --check
flutter analyze
flutter test
flutter run -d linux             # nécessite le service en marche
```

L'import PowerShell et la génération des catalogues Dart utilisent
`tool/l10n/protected_terms.txt`. Pour protéger un nouveau nom de produit ou
de protocole dans les traductions, modifiez cette liste et relancez les
deux contrôles.

Pour reproduire les contrôles de rendu de la CI sous Ubuntu 24.04, suivez
les [instructions sur les polices Noto](../test/goldens/linux/README.md)
et lancez `FUZEVPN_TEST_LINUX_FONTS=1 flutter test`.

Les tests remplacent le service par des doubles de canaux
(`test/flutter_test_config.dart`). Le mode Windows est le mode par défaut
(`PlatformFeatures.debugLinuxOverride = false`). Les suites qui utilisent
`test/support/desktop_platforms.dart` exécutent les mêmes scénarios en
mode Linux et en mode Windows. `test/linux_platform_test.dart`
vérifie le transport par socket Unix (exécuté sous Linux ou macOS).
`test/linux_mode_test.dart` exécute l'interface en mode Linux contre un faux
service sur un socket Unix temporaire (sous Linux) : boucle `waitEvent`
(événements réseau, sortie de veille et tunnel, arguments `after`/`epoch`),
installation reconnue comme installée et son effet sur la confirmation de
sortie, démarrage à l'ouverture de session dans un `XDG_CONFIG_HOME`
temporaire, et, par des tests d'écran sur la vraie fenêtre (sous tous les
systèmes), l'absence de la catégorie « Mises à jour » des réglages, du
rapport de diagnostic dans l'Aide et des liens de mise à jour et de
diagnostic local de l'écran de connexion, présents en mode Windows.
`test/linux_release_pending_test.dart` vérifie qu'une table de protection
que le service n'a pas encore pu retirer (`releasePending`) n'est jamais
présentée comme une connexion libre, sans annuler la connexion au lancement
(qui la remplace), `test/linux_account_messages_test.dart`
les messages des codes `captive_portal_suspected` et `clock_unsynchronized`
(sans repli sur l'autre protocole), la poignée de main expirée sous kill
switch, le service arrêté en cours de session et la sonde de portail captif
après un échec de transport vers l'API, et `test/linux_owner_away_test.dart`
la levée de la protection d'un autre compte qui n'a plus de session
(`ownerAway`). `test/service_tunnel_events_test.dart` couvre aussi les
annonces de tunnel reçues pendant le démarrage, la fenêtre d'événements
réseau ignorés, mesurée sur une horloge monotone, et la déconnexion envoyée
ailleurs pendant qu'une commande de l'interface se connecte (en mode
automatique, puis pendant l'enrôlement).
`test/location_migration_test.dart` couvre la suspension refusée ou sans
effet au début d'un changement de serveur, `test/tunnel_state_restoration_test.dart`
le transport relu quand l'état est restauré après une première lecture en
échec, et `test/session_renewal_test.dart` le renouvellement de session,
dont l'horloge en avance.
`test/amneziawg_test.dart` et `test/amneziawg_api_test.dart` couvrent
le catalogue commun, la création d'un appareil AmneziaWG, le rattachement
des profils, leur validation, le stockage protégé, les arguments du service,
le moteur annoncé par `hello` et le transport du tunnel.
`test/amneziawg_controller_test.dart` parcourt la connexion AmneziaWG du
contrôleur en mode Linux, avec un service qui a le moteur et un magasin qui
garde le profil (les doublures partagées n'ont ni l'un ni l'autre) : refus
avant toute protection (moteur absent, service muet, API injoignable sans
profil gardé pour l'emplacement, emplacement hors du catalogue), profil
gardé utilisé quand l'API est bloquée (jamais celui d'un autre emplacement
ou d'une autre clé), première connexion sans enrôlement WireGuard,
réutilisation de l'appareil, activation du profil avant `connectAmneziaWG`,
conservation du profil si le serveur refuse le déplacement et effacement
du cache à la déconnexion du compte. Le test vérifie aussi l'enregistrement
de l'identifiant dès le `202`, l'arrêt pendant l'activation et la reprise
avec un identifiant confirmé par la liste du compte connecté.

Pour contrôler le partage d'un appareil entre les clients sans compte
réel, exécutez depuis la racine du dépôt les tests sur données synthétiques.

```sh
flutter test test/amneziawg_api_test.dart test/amneziawg_controller_test.dart test/amneziawg_test.dart
(cd daemon && go test -count=1 ./internal/api ./internal/cli)
```

Les tests Go de `daemon/internal/api/shared_device_test.go` et
`daemon/internal/cli/shared_device_test.go` couvrent le rattachement
WireGuard, la réutilisation de l'appareil par OpenVPN et les refus de
migration sans retrait du profil AmneziaWG.

Les deux clients partagent les cas d'activation de
`daemon/internal/api/testdata/openvpn_activation.json`. En cas de changement
du contrat de l'API, vérifiez la création et le renouvellement des profils
avec `test/openvpn_contract_test.dart` et `TestOpenVPNActivationContract`
dans `daemon/internal/api`.

Pour reproduire les scénarios où la CLI et la fenêtre interviennent sur la
même connexion, lancez ces suites depuis la racine du dépôt sous Linux.
Elles couvrent les arrêts pendant une inscription, les réponses tardives,
les migrations et les modifications simultanées des préférences.

```sh
flutter test test/linux_stop_generation_test.dart test/service_event_order_test.dart \
  test/location_migration_lifecycle_test.dart test/shared_location_preferences_test.dart \
  test/linux_shared_account_test.dart test/split_tunnel_test.dart
(cd daemon && go test -count=1 ./internal/cli ./internal/engine ./internal/vault)
```

Pour vérifier le [choix du protocole](architecture.md#choix-du-protocole)
et le cache de l'application, lancez les tests suivants.

```sh
flutter test test/automatic_protocol_test.dart test/automatic_network_test.dart \
  test/protocol_preparation_test.dart test/wireguard_profile_test.dart \
  test/amneziawg_controller_test.dart test/stealth_controller_test.dart \
  test/stealth_ui_test.dart
(cd daemon && go test -count=1 ./internal/engine ./internal/cli ./internal/vault)
```

Le mode Automatique de Linux garde la cible choisie et exclut OpenVPN.
Les tests distinguent une panne du transport, une erreur locale et une
annulation. `protocol_preparation_test.dart` vérifie que la préparation et
une connexion simultanée utilisent un seul appareil, que Furtif attend
l'activation WireGuard et que le cache se renouvelle hors connexion VPN.
Dans `internal/engine`, les tests de `automatic_network_linux_test.go`
vérifient l'expiration à 24 h et le rejet d'un résultat arrivé après un
changement de réseau. Ceux de `initial_traffic_linux_test.go` vérifient
le trafic de retour après la poignée de main et le temps disponible pour
chacun des douze essais possibles du mode Furtif (trois entrées, deux
transports et deux familles d'adresses). Les tests Flutter couvrent
également l'affichage du protocole, les emplacements incompatibles,
les cartes « Hors ligne » et l'indisponibilité de l'API.

## Paquets

```sh
tools/build-packages.sh          # fuzevpn-core et fuzevpn, .deb et .rpm
tools/build-packages.sh --core-only
```

Le script exige `packaging/repo/fuzevpn-archive-keyring.asc` (clé **publique**
du dépôt, voir [distribution](distribution.md)). Il compile pour
l'architecture de la machine ; l'intégration continue construit amd64 et
arm64.

Il lance d'abord `packaging/tests/run.sh` (scripts d'installation et de
retrait sur une racine temporaire, fichiers du dépôt, unité systemd,
`packaging/check-bundle.sh`). Ces contrôles n'ont besoin ni de root ni d'un
compilateur : pour le durcissement, ils retirent une propriété à la fois à
une copie de `/bin/true` en modifiant des octets de ses en-têtes ELF. Le
`/bin/true` de la machine de construction doit donc être un exécutable
64 bits durci (PIE, pile non exécutable, RELRO, BIND_NOW), comme sur Ubuntu,
la base de l'intégration continue ; sinon ces contrôles échouent en le
disant.

L'interface est construite avec les dépendances de `pubspec.lock` et aucune
autre (`flutter pub get --enforce-lockfile`, puis `flutter build linux
--no-pub`) : après un changement de `pubspec.yaml`, lancer `flutter pub get`
et versionner le `pubspec.lock` obtenu, sinon la construction s'arrête.

En cas d'échec de configuration, installer la dépendance manquante puis
relancer la construction. CMake conserve le répertoire local `bundle` sous
le répertoire de compilation, sauf préfixe indiqué explicitement. Si un
ancien cache incomplet contient déjà `/usr/local`, repartir dans un répertoire
neuf en déplaçant `build/linux/x64/release` (ou `build/linux/arm64/release`)
avant de relancer Flutter. Après génération des fichiers Linux, exécuter
`bash packaging/tests/cmake-prefix.sh` pour contrôler les destinations de
la reprise et d'une configuration neuve, sans installer de fichier.

`tools/test-publish-repos.sh` teste le script de publication sans réseau ni
vraie clé (exige `reprepro`, `createrepo-c`, `rpm` avec `rpmbuild`, `gpg`) :
signatures, ordre d'envoi, version publiée une seconde fois, version
suivante, envoi interrompu, arborescences modifiées par un tiers (pool, base
reprepro, index, RPM renommé ou hors de sa place), arborescences signées qui
contiennent un paquet étranger, une époque ou une version plus récente,
paquets du job hors liste ou avec époque, copie expirée ou clé révoquée dans
le fichier du projet, et rotation de la clé.

## Intégration continue

`.github/workflows/linux.yml` :

- binaires de test Go compilés avec `-race` et exécutés d'abord sans root.
  La seconde passe exécute chaque binaire en root dans un espace de noms
  réseau distinct (`sudo unshare -n`). Tout test ignoré dans une passe
  doit réussir dans l'autre, y compris si un parent ignoré masque un
  sous-test (`tools/check-root-skips.sh`). `tools/check-service-tests.sh`
  exige des fichiers de test pour chaque paquet local lié au service ou à
  la CLI, y compris `internal/sysbus`. Seul le point d'entrée `cmd/fuzevpn`
  qui transmet les arguments à la CLI est exempté. Avant `go vet`,
  `tools/check-xray-tree.sh` vérifie que
  `third_party/xray-core` est le module épinglé avec ses seuls correctifs ;
  après les tests, dix secondes de fuzzing de `FuzzParseStartTime` ;
- vérification de l'import PowerShell et des catalogues, analyse et tests
  Flutter avec les dépendances de `pubspec.lock` et comparaison des quatre
  rendus Noto. Les jobs de l'interface et des paquets imposent tous deux
  `flutter pub get --enforce-lockfile`.
- test de `tools/publish-repos.sh` (`tools/test-publish-repos.sh`, avec des
  paquets générés et des clés jetables) ;
- paquets amd64 sur Ubuntu 22.04 et arm64 sur Ubuntu 22.04 ARM (la plus
  ancienne base supportée garde la compatibilité glibc/GTK), dates des
  fichiers fixées à celle du commit (`SOURCE_DATE_EPOCH`) ;
- installation dans Ubuntu 22.04/24.04/26.04, Debian 12/13, la Fedora
  courante et Rocky Linux 9 avec EPEL (amd64), Ubuntu 24.04 et Fedora (arm64),
  dans des conteneurs avec `NET_ADMIN` : groupe `fuzevpn`, lanceur
  `/usr/bin/fuzevpn-gui`, code Dart, moteur Flutter, ressources, données
  ICU et bibliothèques de l'interface (`ldd`), `fuzevpn status` sans service, toutes les règles
  rendues (toutes phases et options) vérifiées par le `nft` de la
  distribution (`nft -c` dans l'espace de noms du conteneur, qui ne peut pas
  en créer d'autre ; le binaire de test `firewall` est compilé statiquement
  par le job des paquets), kill switch d'amorçage (`fuzevpnd --early-boot`)
  puis service, avec la chaîne de marquage `prerouting` en place (un repli
  sans marquage fait échouer le job) et `Kill switch: on` dans
  `fuzevpn status`, réinstallation (chemin de mise à niveau des scripts),
  retrait (table nftables supprimée, secrets des comptes effacés par
  `rpm -e` et gardés par `apt remove`, source de mises à jour cohérente) et
  purge. Sous Ubuntu 24.04, les deux architectures passent aussi la
  validation du fichier de bureau installé avec `desktop-file-validate`
  et des métadonnées AppStream avec `appstreamcli validate --no-net`.
  Dans une session D-Bus et un affichage Xvfb temporaires, la CI lance
  `/usr/bin/fuzevpn-gui` et attend que GTK affiche sa fenêtre après le
  rendu de la première image Flutter.
- publication sur une étiquette `vX.Y.Z`, une à la fois (groupe de
  concurrence `linux-repo-publish`). Le script contrôle d'abord
  l'arborescence téléchargée du bucket, qu'il ne tient pas pour sûre (voir
  [distribution](distribution.md#publication)), vérifie chaque signature avec
  la clé publique livrée dans les paquets et s'arrête au moindre échec, envoie
  les paquets, puis les index secondaires, puis un par un les index signés.
  Une version déjà publiée garde ses fichiers. La release GitHub reçoit les
  RPM signés, les .deb du dépôt, `SHA256SUMS` et sa signature
  `SHA256SUMS.asc`.

Les actions sont épinglées par empreinte de commit, et le clone de Flutter
est comparé à `FLUTTER_COMMIT`. Pour changer de version, résoudre la nouvelle
étiquette (`gh api repos/<propriétaire>/<dépôt>/git/ref/tags/<étiquette>`, en
suivant l'objet `tag` d'une étiquette annotée) et remplacer l'empreinte et
son commentaire.

## Ce que les tests ne couvrent pas

Les tests automatisés établissent des tunnels avec des pairs locaux.
Par exemple, `TestClientAgainstLocalServer` vérifie la reconnexion du client
après un redémarrage du serveur OpenVPN. Pour vérifier le parcours complet
avec les serveurs FuzeVPN, il faut une machine Linux (ou VM) et un compte
de test. Le mode Stealth n'est jamais testé
de bout en bout avec un vrai client et un vrai serveur Xray : les tests du
paquet `stealth` s'arrêtent à une fausse entrée locale, et le test root de
`engine` remplace le moteur par un relais UDP (dans un même processus, le
crochet refuse toute destination autre que l'entrée du moteur en cours, et un
seul moteur tourne à la fois). Les conteneurs d'installation n'ont
pas de systemd : l'activation des unités et `try-restart` n'y sont pas
vérifiés, ni la mise à niveau depuis la version publiée précédente. Le
bac à sable de `fuzevpnd.service` (`CapabilityBoundingSet`,
`ProtectSystem=strict`, `DevicePolicy=closed`, `RestrictAddressFamilies`,
`SystemCallFilter`) n'est exercé par aucun test non plus : les conteneurs
lancent `fuzevpnd` directement et les tests Go tournent hors de l'unité.
Parcours à vérifier avant une publication, avec le service lancé par
l'unité du paquet (`systemctl start fuzevpnd`, jamais `fuzevpnd` à la main) :
connexion WireGuard (module noyau et wireguard-go intégré), AmneziaWG
(connexion et reconnexion, MTU et paramètres du profil, marque du socket
posée sous le bac à sable de l'unité, kill switch), OpenVPN (avec
et sans module DCO) et Furtif (REALITY sur TCP et XHTTP, repli d'une
entrée injoignable sur la suivante), messages hors ligne et API bloquée,
kill switch pendant la connexion et après un
redémarrage, fuite DNS (`resolvectl status`, test de fuite), tunnel
fractionné, deux comptes Unix, interface sous Linux (voir plus haut), mise à
niveau du paquet pendant une connexion, désinstallation. Après ces parcours,
`journalctl -u fuzevpnd` ne doit montrer aucun `EPERM`, `EACCES` ou
« operation not permitted » : une fonction qui demande un autre chemin ou
une autre capacité se casserait sinon seulement chez les utilisateurs.

Pour régler les délais en conditions réelles, mesurer séparément le temps
jusqu'à la poignée de main (8 s actuellement) puis jusqu'au premier paquet
IP reçu dans le tunnel (15 s au maximum). Sur le même serveur, essayer
un réseau où seul WireGuard direct échoue, puis un réseau où les deux
transports directs échouent. Vérifier la réutilisation de l'étape qui
fonctionne à la connexion suivante, puis le retour à WireGuard après un
changement de réseau. Si un relais a réussi, vérifier que le mode Furtif
recommence tout de même à la première entrée. Contrôler que l'appareil
garde son identifiant et que le second profil ne consomme aucune place
supplémentaire.

Le job `publish` part tout seul sur l'étiquette, mais attend l'approbation de
l'environnement `release`. Cette approbation doit rester obligatoire (règle de
protection de l'environnement dans GitHub) : c'est le moment de confirmer que
ces parcours ont été faits sur la version étiquetée. Les réglages GitHub qui
la portent, et la commande qui les vérifie, sont dans
[distribution](distribution.md#publication).
