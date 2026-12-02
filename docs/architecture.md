# Architecture

## Composants

| Composant | Source | Rôle | Droits |
| --- | --- | --- | --- |
| Interface `fuzevpn-gui` | `lib/`, `linux/` | Flutter (GTK 3), partagée avec Windows : compte, emplacements, appareils, réglages, 70 langues | Utilisateur |
| Commande `fuzevpn` | `daemon/cmd/fuzevpn`, `daemon/internal/cli`, `daemon/internal/api` | Mêmes parcours depuis un terminal | Utilisateur |
| Service `fuzevpnd` | `daemon/cmd/fuzevpnd`, `daemon/internal/...` | Tunnels, kill switch, routage, DNS, identités VPN, stockage par compte | root (systemd) |
| `fuzevpnd-early-boot` | même binaire, `--early-boot` | Réarme le kill switch avant le réseau au démarrage | root, unité oneshot |
| OpenVPN | paquet `openvpn` de la distribution | Transport OpenVPN, lancé par le service ; DCO par le module noyau | root, enfant du service |

L'interface et la commande appellent l'API FuzeVPN avec la session du
compte. Le service n'appelle jamais l'API avec cette session : il reçoit
seulement la configuration de tunnel (clé publique du serveur, adresses,
certificat), comme le moteur Windows.

## Protocole local

Socket Unix `/run/fuzevpn/daemon.sock` (`0666`). Une connexion porte une
requête JSON d'une ligne et sa réponse :

```json
{"v":1,"channel":"wireguard","method":"connect","args":{...}}
{"result":null}
{"error":{"code":"tunnel_handshake_timeout","message":"..."}}
```

Le service identifie l'appelant par `SO_PEERCRED` (uid fourni par le noyau) ;
rien dans la requête ne peut changer cette identité. Les canaux et codes
d'erreur reprennent ceux des canaux natifs Windows
(`com.fuzevpn/windows_wireguard`, `windows_openvpn`, `windows_secure_store`),
si bien que le contrôleur Flutter partagé (`lib/app_controller.dart`)
fonctionne sans modification de logique. `lib/core/daemon_channel.dart`
remplace `MethodChannel` côté Dart.

| Canal | Méthodes |
| --- | --- |
| `wireguard` | `resolveApiAddresses`, `prepareConnection`, `getOrCreatePublicKey`, `prepareIdentityForAccount`, `recreateIdentityForAccount`, `connect`, `reconnect`, `disconnect`, `suspendForMigration`, `resetIdentity`, `isConnected`, `isNetworkProtectionActive`, `networkProtectionStatus`, `trafficStatistics` |
| `openvpn` | `isAvailable`, `prepareConnection`, `getOrCreateCsr`, `renewCsr`, `importAndConnect`, `reconnect`, `disconnect`, `suspendForMigration`, `deleteProfile`, statuts et compteurs |
| `store` | `read`, `write`, `delete` sur une liste fermée de clés |
| `system` | `hello`, `status`, `waitEvent` (changement de réseau, sortie de veille), `setAutoConnect`, `localDiagnostics` |

La sortie de veille vient de logind (`PrepareForSleep(false)`), suivie sur une
connexion D-Bus propre à cette surveillance. Seul un signal émis par le
détenteur actuel du nom `org.freedesktop.login1` est cru, que le signal soit
diffusé ou adressé directement au service ; le changement de détenteur est
suivi quand logind redémarre. Si le bus coupe la connexion, ou si godbus la
ferme sur un message illisible, le service se reconnecte avec un délai
croissant (1 s, doublé jusqu'à 30 s), sans toucher à la connexion partagée
qu'utilisent polkit et systemd-resolved. Un compte local peut encore couper
cette connexion à répétition et retarder l'événement, mais plus en forger un.

## Droits

Le VPN est commun à toute la machine (routes, DNS, kill switch). Comme
NetworkManager, le service n'accepte une action (connexion, déconnexion,
réglages, session) que de :

- root ;
- un membre du groupe `fuzevpn` (serveurs, sessions SSH :
  `sudo usermod -aG fuzevpn UTILISATEUR`) ;
- l'utilisateur de la session locale active, autorisé par polkit
  (`/usr/share/polkit-1/actions/com.fuzevpn.policy`, `allow_active=yes`).

Les comptes système (uid hors de `UID_MIN`–`UID_MAX` de
`/etc/login.defs`, dont `nobody`) sont refusés (`permission_denied`). Les
lectures d'état restent ouvertes à tous. Les connexions simultanées au socket
sont comptées avant toute autorisation, dans trois réserves séparées :

- root a la sienne (32), si bien qu'un `sudo fuzevpn disconnect` passe
  toujours, même sous kill switch ;
- chaque compte de connexion (`UID_MIN`–`UID_MAX`) a un quota de 16, avec un
  plafond commun de 128 ;
- tous les autres uid (comptes système, uid subordonnés des espaces de noms
  utilisateur, uid de débordement) partagent une seule réserve de 8 : une
  personne qui dispose de milliers d'uid ne peut donc pas remplir le service.
  Les comptes humains hors de cette plage (systemd-homed, comptes de domaine
  SSSD ou AD à grand uid) en font partie ; ils n'ont de toute façon que les
  lectures d'état.

## Comptes Unix et secrets

Chaque compte Unix a son répertoire `/var/lib/fuzevpn/users/<uid>/`
(`0700`, root) : session et préférences (`store.json`), clé privée WireGuard
liée au compte FuzeVPN, clé privée et certificat OpenVPN. Les clés privées
sont générées par le service et ne le quittent jamais : l'interface reçoit
seulement la clé publique WireGuard ou le CSR OpenVPN (ECDSA P-256).

Le tunnel appartient au compte qui l'a établi. Un autre compte voit son état
(« utilisé par une autre session ») mais ne peut ni le couper ni lire ses
compteurs. root peut agir pour le compte propriétaire.

Le profil OpenVPN complet n'existe sur disque que le temps qu'OpenVPN le lise
(`/run/fuzevpn/openvpn/`, tmpfs, `0600`, supprimé dès que l'interface de
gestion répond, grâce à `management-hold`). La clé `tls-crypt-v2` n'est
jamais écrite ailleurs ; elle reste en mémoire pour la reconnexion.

## Protection réseau

Une seule table nftables `inet fuzevpn`, remplacée d'un bloc à chaque
changement (`nft -f`, transaction atomique), réappliquée chaque minute par le
service et après tout échec. Ordre de la chaîne de sortie :

1. boucle locale, paquets marqués par le service (transport du tunnel et
   résolution DNS d'amorçage) ou appartenant à une connexion ouverte depuis
   l'extérieur vers cet ordinateur, interface du tunnel lorsqu'elle existe,
   ponts locaux de conteneurs et de machines virtuelles ;
2. serveur VPN (IP et port UDP), adresses de l'API en TCP 443, pour
   l'enrôlement avant le tunnel ;
3. DHCP et découverte de voisins IPv6 ;
4. blocage DNS 53/853 hors tunnel (kill switch ou protection DNS), avant
   toute exception ;
5. réseau local (s'il est autorisé, mode exclusion) et plages exclues ;
6. IPv6 hors tunnel bloqué si le tunnel ne le transporte pas ;
7. UDP hors tunnel (protection WebRTC) si le kill switch est désactivé ;
8. tout le reste si le kill switch est actif.

Autres chaînes :

- **forward** (avec le kill switch) : le trafic des conteneurs, machines
  virtuelles et partages de connexion vers une adresse publique ne sort que
  par le tunnel ; DNS hors tunnel bloqué ; destinations privées (autres
  conteneurs, réseau local) autorisées.
- **input** : les connexions ouvertes depuis le côté VPN (autres clients du
  réseau du serveur) sont refusées.
- **prerouting / mark_replies** : une connexion ouverte depuis l'extérieur
  vers cet ordinateur (SSH vers un serveur, port publié d'un conteneur) est
  marquée ; ses réponses repartent par le réseau d'origine au lieu du
  tunnel. Une session SSH ouverte avant la connexion VPN survit donc, et un
  serveur reste administrable. Les connexions que l'ordinateur ouvre lui-même
  ne sont jamais marquées.

  Comme ces réponses sortent hors tunnel avec l'adresse réelle, une connexion
  n'est marquée que si sa demande vient vraiment du réseau par lequel
  partiront les réponses. Sinon, un processus, un conteneur ou une machine
  virtuelle de l'ordinateur pourrait usurper l'adresse d'un serveur public et
  faire sortir les réponses en clair. Il faut donc que la demande :
  - n'arrive ni par la boucle locale, ni par un tunnel, ni par un pont local ;
  - soit un paquet unicast adressé à cet ordinateur (une copie de broadcast
    rebouclée ne compte pas) ;
  - soit un paquet de la connexion elle-même, nouvelle ou établie, jamais une
    erreur ICMP rattachée à elle ;
  - passe un contrôle strict du chemin de retour : la route vers la source,
    calculée avec la marque comme pour les réponses, doit repartir par
    l'interface d'arrivée.

  La marque ne sert qu'au contrôle et est retirée du paquet aussitôt ; seule
  la connexion la garde. Le premier paquet n'emporte donc pas les bits
  `0x2000` et `0x4000`, que CNI portmap et kube-proxy lisent pour décider d'un
  masquerade.

  Ces conditions échouent toujours en mode fermé : la réponse passe par le
  tunnel, ou elle est bloquée par le kill switch. C'est le cas d'une
  connexion vers l'adresse de l'interface secondaire d'un ordinateur relié
  deux fois au même réseau (Wi-Fi et Ethernet, par exemple), et d'une
  connexion dont les paquets portent déjà la marque d'un autre logiciel.

  Restent hors de cette protection : les charges reliées en couche 2 au
  réseau physique (conteneurs ipvlan ou macvlan, machines virtuelles en pont
  sur l'interface physique), qui joignent de toute façon Internet sans passer
  par l'ordinateur, et les processus du réseau de l'hôte qui ont
  `CAP_NET_RAW` (par exemple un conteneur `--network host`), qui peuvent
  écrire directement sur l'interface.

  Le contrôle demande `fib … oif exists` (Linux 5.3 et nft 0.9.1 au
  minimum). Sur un noyau ou un nft trop ancien pour ces chaînes, la
  protection s'applique sans ce marquage et le journal du service le signale.

Phases, comme sous Windows : `prepared` (avant le tunnel, pendant une
reconnexion ou une migration) puis `tunnel`. Une erreur de connexion ramène
à `prepared` sans retirer la protection ; seule une déconnexion explicite la
retire.

La protection appartient à un protocole, celui du dernier
`prepareConnection`. Pendant une bascule, `disconnect` de l'autre protocole
n'arrête que son propre tunnel : s'il portait les routes et le DNS, la
protection revient à `prepared`, mais elle reste armée pour son propriétaire.
Le `disconnect` du propriétaire libère tout, y compris un tunnel de l'autre
protocole resté d'une bascule abandonnée ; l'ordre des deux requêtes de
`fuzevpn disconnect` est donc sans effet. Après avoir arrêté le protocole
qu'elle croit actif, l'interface relit le propriétaire et le déconnecte
aussi, que ce soit pour une déconnexion ou pour une déconnexion du compte.

L'intention est conservée dans `/var/lib/fuzevpn/protection.json` :
au démarrage suivant, `fuzevpnd-early-boot` réinstalle le blocage avant le
réseau, puis le service attend une connexion ou une déconnexion.

L'API reste joignable sous kill switch : `resolveApiAddresses` résout
`api.fuzevpn.com` avec des sockets marqués (résolveurs du système s'ils ne
sont pas locaux, puis résolveurs publics), ajoute ces adresses en exception
TCP 443 et les renvoie à l'interface, qui s'y connecte en vérifiant le
certificat TLS du nom d'origine.

## Routage

Table dédiée et règles de politique, sans toucher à la route par défaut de
la table principale :

| Priorité | Règle |
| --- | --- |
| 5260 | `fwmark 0x6675 lookup main` (transport du tunnel) |
| 5261 | `to <serveur> ipproto udp dport <port> lookup main` (seul le transport du tunnel ; le reste du trafic vers cette IP passe par le tunnel) |
| 5262 | `to <DNS du VPN> lookup 26229` (DNS toujours dans le tunnel) |
| 5263 | `to fe80::/10, ff00::/8 lookup main` |
| 5264 | `to <réseau local> lookup main` (si autorisé) et sous-réseaux des ponts locaux de conteneurs/VM (docker0, virbr0…) |
| 5265 | `to <plages exclues> lookup main` |
| 5269 | `lookup 26229` |

La table 26229 contient la route par défaut vers le tunnel (ou seulement les
plages incluses), et une route IPv6 `unreachable` quand le tunnel est IPv4
seul. Une destination absente de la table retombe sur la table principale.

D'autres gestionnaires réseau peuvent supprimer ces objets pendant la
connexion. systemd-networkd, par exemple, efface au démarrage ou au
rechargement les règles de politique qui ne sont pas les siennes, ainsi que
la route `unreachable` (`ManageForeignRoutingPolicyRules=yes`,
`ManageForeignRoutes=yes`). Le trafic retomberait alors sur la table
principale, en clair. Toutes les 5 s, le service compare les routes et les
règles attendues à celles du noyau, puis réinstalle ce qui manque, dans
l'ordre d'installation et sans rien supprimer d'abord. Il reste une fenêtre
d'au plus 5 s : sans kill switch elle laisse passer du trafic en clair, avec
le kill switch elle coupe la connexion.

## DNS

Avec systemd-resolved (stub `127.0.0.53` dans `/etc/resolv.conf`) : serveurs
du VPN sur le lien du tunnel avec le domaine de routage `~.`, LLMNR et mDNS
coupés sur ce lien, cache vidé. Sinon `/etc/resolv.conf` est remplacé ; son
contenu ou son lien symbolique est sauvegardé dans
`/var/lib/fuzevpn/resolv.conf.backup.json` et restauré à la déconnexion, au
démarrage suivant après un plantage, ou par `fuzevpnd --recover-network`. Le
service réécrit le fichier si un autre programme le remplace pendant la
connexion.

## WireGuard

Interface `fuzevpn-wg` créée par netlink et configurée par `wgctrl`
(module noyau, Linux 5.6+ ou module rétroporté). Sans module, le service
utilise wireguard-go intégré (TUN). Keepalive 25 s ; la connexion est
confirmée par une poignée de main dans les 15 s, sinon
`tunnel_handshake_timeout`. Le point d'accès est résolu par le service avec
le DNS marqué.

## OpenVPN et DCO

Le service lance `openvpn` (2.5 minimum, 2.6+ pour DCO) avec un profil
généré : UDP4/1194, `remote-cert-tls server`, `verify-x509-name <server_name>
name`, `tls-crypt-v2`, `data-ciphers` reçus de l'API (liste blanche AES-GCM et
ChaCha20-Poly1305), aucune compression, `route-noexec` et options DNS ou de
routes poussées ignorées (le service gère routage et DNS). Avant le
lancement il charge `ovpn` (Linux 6.16+) ou `ovpn-dco-v2` (paquet
`openvpn-dco-dkms`) ; OpenVPN 2.6+ utilise alors DCO automatiquement, sinon
le mode TUN classique. `fuzevpn status` indique `openvpn (DCO)` ou
`openvpn (TUN)`.

Le contrat du serveur est celui de Windows : CSR ECDSA P-256 sans
extension, rejeu idempotent du même CSR, attente sur
`openvpn_operation_pending`, renouvellement par une clé en attente qui ne
remplace l'active qu'après une connexion réussie, adresse attribuée vérifiée
contre l'activation.

## Différences avec Windows

| Sujet | Linux |
| --- | --- |
| Mises à jour | Paquets APT/DNF ; le panneau de mise à jour intégré est masqué |
| Rapports de diagnostic | Non envoyés : l'API n'accepte pas encore `platform=linux`. La page Aide mène à l'assistance ; `fuzevpn diagnostics` affiche les faits locaux |
| Connexion navigateur | Utilise le client public `fuzevpn-windows` (seul client desktop enregistré par l'API) ; la page Web peut donc mentionner Windows |
| Textes | « Windows » est remplacé par « Linux » à l'affichage (`PlatformFeatures.adaptWording`) |
| Mode portable | Inexistant : le service systemd joue le rôle du service Windows installé |
| Barre système | Icône AppIndicator (KDE, Xfce, Cinnamon, MATE, Ubuntu…), menu au clic, sans info-bulle. Sans hôte StatusNotifier (GNOME sans extension), la fermeture de la fenêtre ouvre la confirmation de sortie au lieu de la masquer ; relancer l'application rouvre la fenêtre existante |
