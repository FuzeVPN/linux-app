# FuzeVPN pour Linux

[English](README.md) · [Site](https://fuzevpn.com)

Client VPN FuzeVPN pour Linux : interface graphique (la même que l'application
Windows, traduite en 70 langues), commande `fuzevpn` pour le terminal et
service système `fuzevpnd`. Il prend en charge **WireGuard** et **OpenVPN**,
avec l'accélération **OpenVPN DCO** (data channel offload) lorsque le module
noyau est présent, **AmneziaWG**, un WireGuard déguisé pour résister au
blocage des VPN, ainsi que **Stealth**, un mode de secours pour les réseaux
qui bloquent les VPN. La connexion au service exige un compte FuzeVPN et un
abonnement éligible.

## Fonctions

| Fonction | Détail |
| --- | --- |
| Protocoles | WireGuard (noyau, ou implémentation intégrée si le module manque), OpenVPN 2.5+ ; DCO avec OpenVPN 2.6+ et `ovpn-dco` (ou le module `ovpn` de Linux 6.16+ avec OpenVPN 2.7) ; Stealth : WireGuard enveloppé par un moteur Xray-core intégré au service (VLESS + REALITY sur TCP ou XHTTP vers une entrée Stealth, port 443), pour passer pour du trafic Web ordinaire ; débit limité, pour les réseaux qui censurent ou bloquent, dans l'application seulement pour l'instant, quand le compte et l'emplacement le proposent ; AmneziaWG 3.1 : WireGuard exécuté par le moteur amneziawg-go intégré au service, avec sa propre paire de clés, des paquets déguisés pour résister à la détection des VPN, UDP direct vers le serveur, IPv4 et IPv6 là où l'emplacement propose les deux (IPv6 natif bloqué sinon), dans l'application seulement pour l'instant, sur les emplacements qui le proposent, choisi explicitement (jamais par le mode automatique) ; mode automatique : WireGuard, puis OpenVPN, puis Stealth si la connexion reste bloquée |
| Kill switch | nftables, actif aussi pendant la connexion, les reconnexions et dès le démarrage de l'ordinateur, y compris pour les conteneurs et machines virtuelles ; seule une déconnexion explicite le retire ; les services de la machine (SSH…) restent joignables |
| Fuites | DNS (53/853 hors tunnel), WebRTC (UDP hors tunnel), IPv6 bloqué quand le serveur ne le fournit pas |
| DNS | serveurs DNS du VPN via systemd-resolved, ou `/etc/resolv.conf` restauré à la déconnexion (même après un plantage) |
| Tunnel fractionné | jusqu'à 16 adresses ou plages IPv4/IPv6 par liste (inclusion et exclusion), accès au réseau local en option en mode exclusion |
| Comptes | connexion par le navigateur (PKCE) ou e-mail/mot de passe, gestion des appareils, abonnement |
| Confort | icône dans la barre système, notifications, lancement à l'ouverture de session, reconnexion après changement de réseau ou mise en veille, connexion au démarrage de l'ordinateur (`fuzevpn set autoconnect on`) |
| Multi-utilisateur | le VPN est commun à toute la machine : quand un compte est connecté, le trafic et le DNS de tous les comptes de l'ordinateur passent par ce tunnel, avec son emplacement et ses réglages de tunnel fractionné ; chaque compte Unix garde sa session FuzeVPN et ses clés VPN, que les autres comptes ne peuvent pas lire ; les autres comptes voient l'état du VPN (protocole, phase, kill switch, mode de tunnel fractionné) mais ne peuvent pas utiliser la session du propriétaire (voir l'[architecture](docs/architecture.md#droits) pour savoir qui peut le couper) |
| Mises à jour | paquets `.deb` et `.rpm` signés, dépôts APT et DNF ajoutés automatiquement à l'installation |

## Un appareil, plusieurs protocoles

Vous pouvez choisir [AmneziaWG](docs/architecture.md#amneziawg) dès la
première connexion dans l'application graphique. Au même emplacement,
WireGuard et OpenVPN réutilisent cet appareil, dans l'application comme
en ligne de commande. **Les profils occupent ensemble une seule place**
dans le quota du compte. La commande `fuzevpn devices` affiche les
appareils et la limite du compte.

La ligne de commande peut afficher l'état d'un tunnel AmneziaWG. Pour
le démarrer, utilisez l'application graphique. Le serveur refuse
actuellement de déplacer un appareil qui possède un profil AmneziaWG.
En cas de refus, reconnectez-vous à l'emplacement d'origine. Le client
conserve vos profils et leurs clés.

## Installation

Sur un ordinateur de bureau, installez et mettez à jour **les deux paquets
dans la même version**. `fuzevpn-core` fournit le service et la commande
`fuzevpn`. Le paquet `fuzevpn` fournit l'interface graphique. Un service
trop ancien peut empêcher l'enregistrement des réglages partagés.

Debian 12+, Ubuntu 22.04+ et dérivées (Linux Mint, Pop!_OS,
elementary OS…) :

```sh
sudo apt install ./fuzevpn-core_*_amd64.deb ./fuzevpn_*_amd64.deb
```

Fedora, RHEL, AlmaLinux et Rocky 9 (sur RHEL, AlmaLinux et Rocky, activez
d'abord EPEL, par exemple `sudo dnf install epel-release` : la bibliothèque
de l'icône et OpenVPN en viennent) :

```sh
sudo dnf install ./fuzevpn-core-*.x86_64.rpm ./fuzevpn-[0-9]*.x86_64.rpm
```

Debian 11 et openSUSE ne sont pas pris en charge (voir
[distribution](docs/distribution.md)).

`fuzevpn-core` installe aussi le dépôt signé. Les versions suivantes
arrivent avec les mises à jour du système (`apt upgrade`, `dnf upgrade`).
Sur un serveur sans bureau, installez seulement `fuzevpn-core` et
autorisez votre compte : `sudo usermod -aG fuzevpn $USER` (puis
reconnectez-vous). Sur un ordinateur de bureau, l'utilisateur connecté à la
session a ce droit automatiquement.

Vous pouvez aussi [installer directement depuis le dépôt](docs/distribution.md#installation-depuis-le-dépôt).

## Utilisation en ligne de commande

Connectez-vous une seule fois, par le navigateur ou avec
`fuzevpn login --email moi@exemple.fr`.

```sh
fuzevpn login                 # connexion par le navigateur
fuzevpn locations             # emplacements disponibles et identifiants
fuzevpn devices               # appareils du compte et quota
fuzevpn settings              # préférences enregistrées
fuzevpn connect paris         # identifiant, ville ou code pays
fuzevpn status
fuzevpn disconnect
```

Pour choisir un protocole, utilisez `fuzevpn connect --protocol openvpn de`
ou `fuzevpn connect --protocol wireguard paris`. Dans l'application, appuyez
sur **Ctrl+F** puis saisissez un identifiant affiché par `fuzevpn locations`
pour retrouver le même serveur.

L'application et le terminal pilotent la même connexion. La commande
`fuzevpn disconnect` annule aussi une connexion en cours d'établissement.
Pour couper le VPN et quitter le compte, utilisez `fuzevpn logout`.
Si le service omet l'état du tunnel, de la protection ou de la connexion
au démarrage, `fuzevpn status` affiche `unknown` pour l'état concerné et
renvoie un code d'erreur. La commande `fuzevpn diagnostics`
affiche les informations locales utiles au support.

### Connexion au démarrage de l'ordinateur

Après une connexion WireGuard réussie, exécutez `fuzevpn set autoconnect on`.
Au démarrage de l'ordinateur, le service utilise la dernière configuration
WireGuard enregistrée pour ce compte, avant même l'ouverture de session.
Pour désactiver cette fonction, utilisez `fuzevpn set autoconnect off`.
L'application propose deux réglages distincts pour son lancement à
l'ouverture de session et la connexion au VPN à l'ouverture de l'application.

## Documentation

| Guide | Contenu |
| --- | --- |
| [Architecture](docs/architecture.md) | Composants, protocole local, kill switch, routage, DNS, AmneziaWG, mode Stealth, sécurité |
| [Développement](docs/developpement.md) | Prérequis, compilation, Xray-core, tests |
| [Distribution](docs/distribution.md) | Paquets, dépôts APT/DNF, clé de signature, publication |
| [Guide du paquet Linux](packaging/README.Linux.md) | Démarrage du service, tunnel fractionné et dépannage (en anglais) |

## Licence

Le code écrit pour FuzeVPN est publié sous [MPL-2.0](LICENSE). Les composants
tiers gardent leurs licences : voir [LICENSING.md](LICENSING.md) et
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Le nom et les logos FuzeVPN
sont des marques ; la licence du code ne donne aucun droit sur elles.
