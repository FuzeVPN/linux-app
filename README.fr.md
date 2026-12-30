# FuzeVPN pour Linux

[English](README.md) · [Site](https://fuzevpn.com)

FuzeVPN pour Linux comprend une application graphique en 70 langues, la
commande `fuzevpn` et le service système `fuzevpnd`. La connexion exige un
compte FuzeVPN et un abonnement éligible.

## Fonctions

| Fonction | Détail |
| --- | --- |
| Protocoles | WireGuard (noyau ou implémentation intégrée), AmneziaWG 3.1, OpenVPN 2.5+ avec [DCO si disponible](docs/architecture.md#openvpn-et-dco), Furtif (WireGuard via le moteur Xray-core intégré) |
| Kill switch | nftables, actif aussi pendant la connexion, les reconnexions et dès le démarrage de l'ordinateur, y compris pour les conteneurs et machines virtuelles ; seule une déconnexion explicite le retire ; les services de la machine (SSH…) restent joignables ; un service UDP qui écoute sur toutes les adresses doit être lié à l'adresse de la machine (`multihome` pour un serveur OpenVPN), sinon ses réponses partent par le VPN ; l'accès Internet IPv4 ne doit pas passer lui-même par un autre VPN ou par `clatd` |
| Fuites | DNS (53/853 hors tunnel), WebRTC (UDP hors tunnel ; pas en mode inclusion du tunnel fractionné), IPv6 bloqué quand le serveur ne le fournit pas |
| DNS | serveurs DNS du VPN dans systemd-resolved et `/etc/resolv.conf`, remis en état à la déconnexion (même après un plantage) |
| Tunnel fractionné | jusqu'à 16 adresses ou plages IPv4/IPv6 par liste (inclusion et exclusion), accès au réseau local en option en mode exclusion |
| Comptes | connexion par le navigateur (PKCE) ou e-mail/mot de passe, gestion des appareils, abonnement |
| Confort | icône dans la barre système, notifications, lancement à l'ouverture de session, reconnexion après changement de réseau ou mise en veille, connexion au démarrage de l'ordinateur (`fuzevpn set autoconnect on`) |
| Multi-utilisateur | le VPN est commun à toute la machine : quand un compte est connecté, le trafic et le DNS de tous les comptes de l'ordinateur passent par ce tunnel, avec son emplacement et ses réglages de tunnel fractionné ; chaque compte Unix garde sa session FuzeVPN et ses clés VPN, que les autres comptes ne peuvent pas lire ; les autres comptes voient l'état du VPN (protocole, phase, kill switch, mode de tunnel fractionné) mais ne peuvent pas utiliser la session du propriétaire (voir l'[architecture](docs/architecture.md#droits) pour savoir qui peut le couper) |
| Mises à jour | paquets `.deb` et `.rpm` signés, dépôts APT et DNF ajoutés automatiquement à l'installation |

## Choisir un protocole

L'application propose **Automatique** (par défaut), **WireGuard**,
**AmneziaWG**, **OpenVPN** et **Furtif**. Elle conserve toute préférence
déjà enregistrée. **OpenVPN exige un choix explicite.**

Le mode Automatique essaie les options disponibles dans l'ordre et
s'arrête à la première connexion fonctionnelle sur le serveur choisi.

1. WireGuard direct.
2. [AmneziaWG](docs/architecture.md#amneziawg).
3. [Furtif](docs/architecture.md#mode-furtif-stealth). L'application suit
   l'ordre des entrées reçues de l'API, le nœud puis le relais. Pour chaque
   entrée, elle essaie REALITY sur TCP puis XHTTP si disponible.

Chaque essai attend jusqu'à 8 secondes pour la poignée de main.
Si elle réussit, le service vérifie que des données reviennent par le
tunnel. Après 15 secondes sans réponse, il considère la connexion figée.

L'application mémorise les échecs de négociation de WireGuard et d'AmneziaWG
pour ce serveur sur le réseau actuel. Elle réessaie les protocoles différés
si les autres échouent. L'ordre initial revient au changement de réseau ou
après 24 heures. Un refus du compte ou de l'appareil interrompt les essais.

Le choix manuel **Furtif** lance uniquement l'étape 3. Chaque connexion
en mode Furtif repart de la première entrée, même si le relais a fonctionné
la fois précédente.

## Un appareil, plusieurs protocoles

Quand l'API est joignable, l'application prépare et met en cache le profil
WireGuard de l'appareil. Elle n'ajoute le profil AmneziaWG que lorsque
vous vous connectez avec ce protocole. **Tous les profils occupent ensemble
une seule place.** La commande `fuzevpn devices` affiche les appareils et
la limite du compte.

Pour inscrire un nouvel appareil en arrière-plan, l'application vérifie
que vous avez enregistré un emplacement, qu'une place est libre et qu'il
n'y a aucun doute sur l'identité de l'appareil. Sinon, elle attend que
vous lanciez la connexion.

Dès que le profil WireGuard est actif, l'application peut aussi télécharger
les entrées du mode Furtif pour cet appareil et ce serveur. Elle les
renouvelle à la date indiquée par l'API, même si le VPN est déconnecté.
Si l'API devient injoignable, les entrées en cache restent utilisables
jusqu'à leur expiration.

Si vous changez de serveur et que celui-ci refuse votre appareil,
l'application rétablit la connexion précédente et affiche le motif. Le
serveur ne déplace pas un appareil doté d'un profil AmneziaWG :
l'application et `fuzevpn connect` retirent donc ce profil avant le
changement, sans désactiver le kill switch. L'application en ajoute un
nouveau à votre prochaine connexion avec ce protocole.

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

### Désinstallation

Retirez les deux paquets :

```sh
sudo apt remove fuzevpn fuzevpn-core    # Debian, Ubuntu
sudo dnf remove fuzevpn fuzevpn-core    # Fedora, RHEL, AlmaLinux, Rocky
```

Seul le retrait de `fuzevpn-core` arrête le service et rétablit le réseau.
Si vous retirez seulement `fuzevpn`, le service continue : un tunnel ouvert
le reste, et un kill switch actif bloque toujours le réseau, même après un
redémarrage. `fuzevpn disconnect` le lève.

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

Dans le terminal, `--protocol auto` essaie uniquement WireGuard. Pour lancer
AmneziaWG ou Furtif, utilisez l'application graphique. Pour une seule
connexion, utilisez `fuzevpn connect --protocol openvpn de` ou
`fuzevpn connect --protocol wireguard paris`. Pour enregistrer une préférence
partagée avec l'application, utilisez `fuzevpn set protocol openvpn`.
La commande `fuzevpn set protocol auto` rétablit le choix automatique.
Dans l'application, appuyez
sur **Ctrl+F** puis saisissez un identifiant affiché par `fuzevpn locations`
pour retrouver le même serveur.

L'application et le terminal pilotent la même connexion. La commande
`fuzevpn disconnect` annule aussi une connexion en cours d'établissement.
Pour couper le VPN et quitter le compte, utilisez `fuzevpn logout` : cette
commande n'arrête jamais le VPN d'un autre compte de l'ordinateur.
Une protection désactivée pendant que le VPN est en place reste active
jusqu'à `fuzevpn disconnect`.
Si le serveur VPN ne répond plus, `fuzevpn status` l'indique. Relancez
`fuzevpn connect` : la protection reste en place pendant le changement.
Si l'ordinateur est hors ligne, cette commande laisse le tunnel en place :
il se rétablit seul au retour du réseau.
Si un autre VPN ou programme prend le trafic de l'ordinateur, `fuzevpn status`
l'indique aussi. Arrêtez-le : le tunnel reprend seul.
Si le service omet l'état du tunnel, de la protection ou de la connexion
au démarrage, `fuzevpn status` affiche `unknown` pour l'état concerné et
renvoie un code d'erreur. La commande `fuzevpn diagnostics`
affiche les informations locales utiles au support. L'application tient aussi
un journal local, `~/.local/state/fuzevpn/diagnostic.log` (dans
`$XDG_STATE_HOME` si elle est définie). Sa page Diagnostic en indique le
chemin et permet d'envoyer un rapport de diagnostic. L'envoi automatique n'a
lieu que si vous l'y autorisez ; un rapport ne contient ni adresse, ni
domaine, ni chemin de fichier, ni nom d'ordinateur.

### Connexion au démarrage de l'ordinateur

Après une connexion WireGuard réussie, exécutez `fuzevpn set autoconnect on`.
Au démarrage de l'ordinateur, le service utilise la dernière configuration
WireGuard enregistrée pour ce compte, avec ses réglages de sécurité et de
tunnel fractionné du moment, avant même l'ouverture de session.
Si l'appareil ou son emplacement a changé depuis, `fuzevpn status` demande
d'abord une nouvelle connexion WireGuard.
Après une déconnexion, il ne reconnecte qu'au prochain démarrage de
l'ordinateur, même si le service redémarre entre-temps.
Pour désactiver cette fonction, utilisez `fuzevpn set autoconnect off`.
L'application propose deux réglages distincts pour son lancement à
l'ouverture de session et la connexion au VPN à l'ouverture de l'application.

## Documentation

| Guide | Contenu |
| --- | --- |
| [Architecture](docs/architecture.md) | Composants, protocole local, kill switch, routage, DNS, AmneziaWG, mode Furtif, sécurité |
| [Dépannage](docs/erreurs-linux.fr.md) | Les messages d'erreur de la fenêtre et leur solution |
| [Développement](docs/developpement.md) | Prérequis, compilation, Xray-core, tests |
| [Revue de qualité 1.0.7](docs/audit-qualite-1.0.7.md) | Modifications, mesures de performance, tests de non-régression et limites |
| [Distribution](docs/distribution.md) | Paquets, dépôts APT/DNF, clé de signature, publication |
| [Guide du paquet Linux](packaging/README.Linux.md) | Démarrage du service, tunnel fractionné et dépannage (en anglais) |

## Licence

Le code écrit pour FuzeVPN est publié sous [MPL-2.0](LICENSE). Les composants
tiers gardent leurs licences : voir [LICENSING.md](LICENSING.md) et
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Le nom et les logos FuzeVPN
sont des marques ; la licence du code ne donne aucun droit sur elles.
