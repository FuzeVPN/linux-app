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
| `firewall`, `ovpn`, `vault`, `identity`, `cli` | logique pure, aussi depuis Windows ou macOS ; `firewall` fait aussi accepter toutes ses règles rendues par `nft` et le noyau (root : chargées avec `nft -f` dans un espace de noms à part ; en CI, aussi vérifiées avec `nft -c` dans chaque conteneur d'installation) et `ovpn` connecte un client à un serveur OpenVPN local (root) |
| `engine` | enregistrement de protection et options, autorisation (groupe, polkit, propriétaire absent, quotas des comptes, lecture de `login.defs`, `passwd` et `group` sans `getent`), connexion au démarrage et comptes non vérifiés, numérotation des événements (`waitEvent`), opérations détachées, plan WireGuard et repli IPv4, horloge suspecte après une poignée de main expirée (`clock_unsynchronized`), ordinateur hors ligne (`network_unavailable`, `system.connectivity`), table restée après une déconnexion (`releasePending`), Stealth avec un faux moteur (contrôle des arguments, expiration, ordre et délais des essais, ordre des erreurs, méthodes, `hello` et `status`, port dans la politique du pare-feu, persistance, abandon de la connexion au démarrage) (sans root) ; mise en veille sur un bus D-Bus de test ; chien de garde, règles rendues selon le tunnel, exception de l'API, adresses de réseau, chemins root d'OpenVPN et de WireGuard, déconnexion et propriété de la protection, connexion Stealth avec un vrai pair WireGuard noyau et un relais UDP à la place du moteur (pas de règle 5261, paquet non marqué jeté vers le port local, moteur arrêté à la déconnexion ou après l'échec de tous les essais) (root) |
| `stealth` | configuration Xray égale à celle qu'`infra/conf` construit depuis le JSON du client du laboratoire (deux transports, avec et sans `bbr`, 1 et 3 connexions), démarrage et arrêt, réutilisation du port local, paquet porté jusqu'à une fausse entrée locale par le crochet (deux transports), refus signalé vite, autres destinations refusées, connexions fermées par `Close`, journal vers slog, contrôle des transports (sans root, aussi depuis Windows) ; marque des sockets (posée en root, connexion non marquée refusée sans root ; ignoré hors Linux) |
| `ipc` | quotas de connexions par compte, création et remplacement du socket, refus d'une autre version du protocole et d'une requête trop grande, identité du pair par pidfd et heure de démarrage (sans root) |
| `netconf` | routage par marque : forme des objets (sans root), installation, vérification et réparation (root) ; `resolv.conf` et systemd-resolved (sauvegarde, restauration, reprise après plantage) ; sonde de portail captif et sondes de connectivité contre des serveurs locaux, une seule sonde partagée ; liens et routes par défaut lus par netlink (root) |
| `wg` | âge de la dernière poignée de main (horloge monotone) et cohérence des préfixes du tunnel (sans root) |
| `api` | client du serveur FuzeVPN contre un serveur de test local : redirections refusées, hôte unique, validation des réponses, renouvellement et rotation de session (sans root) |
| `cmd/fuzevpnd` | verrou d'instance unique (sans root) |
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
iputils-ping openvpn`).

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
sans lesquelles l'envoi de WireGuard s'effondre dans l'enveloppe).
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
flutter pub get
flutter analyze
flutter test
flutter run -d linux             # nécessite le service en marche
```

Les tests remplacent le service par des doubles de canaux
(`test/flutter_test_config.dart`). Toute la suite partagée tourne en mode
Windows (`PlatformFeatures.debugLinuxOverride = false`) : les branches propres
à Linux de l'interface n'y sont pas exécutées. `test/linux_platform_test.dart`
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
annonces de tunnel reçues pendant le démarrage et la fenêtre d'événements
réseau ignorés, mesurée sur une horloge monotone.
`test/stealth_controller_test.dart` couvre le contrôleur du mode Stealth
(entrées et cache, erreurs de l'API, reconnexion, repli automatique, hors
ligne ou API injoignable) et `test/stealth_ui_test.dart` les écrans (choix
du protocole et notes, protocole affiché, cartes « Hors ligne »,
emplacements sans Stealth).

## Paquets

```sh
tools/build-packages.sh          # fuzevpn-core et fuzevpn, .deb et .rpm
tools/build-packages.sh --core-only
```

Le script exige `packaging/repo/fuzevpn-archive-keyring.asc` (clé **publique**
du dépôt, voir [distribution](distribution.md)). Il compile pour
l'architecture de la machine ; l'intégration continue construit amd64 et
arm64.

`tools/test-publish-repos.sh` teste le script de publication sans réseau ni
vraie clé (exige `reprepro`, `createrepo-c`, `rpm` avec `rpmbuild`, `gpg`).

## Intégration continue

`.github/workflows/linux.yml` :

- binaires de test Go compilés avec `-race`, lancés sans root puis en root,
  chacun dans un espace de noms réseau à part (`sudo unshare -n`) ; le job
  échoue si un test ignoré en root n'a pas réussi sans root
  (`tools/check-root-skips.sh` : un test ignoré dans les deux passes n'a
  jamais tourné), ou si `engine`, `ipc`, `netconf`, `vault`, `firewall`,
  `identity`, `ovpn`, `cli`, `wg`, `api`, `stealth` ou `cmd/fuzevpnd` n'a
  plus aucun test ; avant `go vet`, `tools/check-xray-tree.sh` vérifie que
  `third_party/xray-core` est le module épinglé avec ses seuls correctifs ;
- analyse et tests Flutter ;
- test de `tools/publish-repos.sh` (`tools/test-publish-repos.sh`, avec des
  paquets générés et une clé jetable) ;
- paquets amd64 sur Ubuntu 22.04 et arm64 sur Ubuntu 22.04 ARM (la plus
  ancienne base supportée garde la compatibilité glibc/GTK), dates des
  fichiers fixées à celle du commit (`SOURCE_DATE_EPOCH`) ;
- installation dans Ubuntu 22.04/24.04/26.04, Debian 12/13, la Fedora
  courante et Rocky Linux 9 avec EPEL (amd64), Ubuntu 24.04 et Fedora (arm64),
  dans des conteneurs avec `NET_ADMIN` : groupe `fuzevpn`, bibliothèques de
  l'interface (`ldd`), `fuzevpn status` sans service, toutes les règles
  rendues (toutes phases et options) vérifiées par le `nft` de la
  distribution (`nft -c` dans l'espace de noms du conteneur, qui ne peut pas
  en créer d'autre ; le binaire de test `firewall` est compilé statiquement
  par le job des paquets), kill switch d'amorçage (`fuzevpnd --early-boot`)
  puis service, avec la chaîne de marquage `prerouting` en place (un repli
  sans marquage fait échouer le job) et `Kill switch: on` dans
  `fuzevpn status`, réinstallation (chemin de mise à niveau des scripts),
  retrait (table nftables supprimée, secrets des comptes effacés par
  `rpm -e` et gardés par `apt remove`, source de mises à jour cohérente) et
  purge ;
- publication sur une étiquette `vX.Y.Z`, une à la fois (groupe de
  concurrence `linux-repo-publish`). Le script vérifie chaque signature avec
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

Aucun test automatique n'établit un vrai tunnel : il faut une machine Linux
(ou VM) avec un compte FuzeVPN de test. Le mode Stealth n'est jamais testé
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
connexion WireGuard (module noyau et wireguard-go intégré), OpenVPN (avec
et sans module DCO) et Stealth (TCP brut et XHTTP, repli d'une entrée
injoignable sur la suivante, repli automatique sur un réseau qui bloque
WireGuard et OpenVPN), messages hors ligne et API bloquée, kill switch pendant la connexion et après un
redémarrage, fuite DNS (`resolvectl status`, test de fuite), tunnel
fractionné, deux comptes Unix, interface sous Linux (voir plus haut), mise à
niveau du paquet pendant une connexion, désinstallation. Après ces parcours,
`journalctl -u fuzevpnd` ne doit montrer aucun `EPERM`, `EACCES` ou
« operation not permitted » : une fonction qui demande un autre chemin ou
une autre capacité se casserait sinon seulement chez les utilisateurs.

Le job `publish` part tout seul sur l'étiquette, mais attend l'approbation de
l'environnement `release`. Cette approbation doit rester obligatoire (règle de
protection de l'environnement dans GitHub) : c'est le moment de confirmer que
ces parcours ont été faits sur la version étiquetée.
