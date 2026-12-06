# Architecture

## Composants

| Composant | Source | Rôle | Droits |
| --- | --- | --- | --- |
| Interface `fuzevpn-gui` | `lib/`, `linux/` | Flutter (GTK 3), partagée avec Windows : compte, emplacements, appareils, réglages, 70 langues | Utilisateur |
| Commande `fuzevpn` | `daemon/cmd/fuzevpn`, `daemon/internal/cli`, `daemon/internal/api` | Mêmes parcours depuis un terminal | Utilisateur |
| Service `fuzevpnd` | `daemon/cmd/fuzevpnd`, `daemon/internal/...` | Tunnels, kill switch, routage, DNS, identités VPN, stockage par compte | root (systemd) |
| `fuzevpnd-early-boot` | même binaire, `--early-boot` | Réarme le kill switch avant le réseau au démarrage | root, unité oneshot |
| OpenVPN | paquet `openvpn` de la distribution | Transport OpenVPN, lancé par le service ; DCO par le module noyau | root, enfant du service |
| Moteur Stealth | `third_party/xray-core`, `daemon/internal/stealth` | Xray-core corrigé, lié dans le service seulement : enveloppe WireGuard pour le mode Stealth (voir [Mode furtif](#mode-furtif-stealth)) | root, dans le processus du service |

L'interface et la commande appellent l'API FuzeVPN avec la session du
compte. Le service n'appelle jamais l'API avec cette session : il reçoit
seulement la configuration de tunnel (clé publique du serveur, adresses,
certificat et, pour Stealth, les entrées), comme le moteur Windows.

La commande partage la session de l'interface (même enregistrement
`renewable_session` du stockage par compte) et suit le même contrat de
renouvellement : un jeton d'accès qui expire dans les cinq minutes, ou que
l'API vient de refuser, est renouvelé avec le jeton de rafraîchissement ; la
requête (route, jeton présenté, identifiant) est enregistrée avant l'envoi et,
tant qu'elle reste sans réponse, seule cette même requête est renvoyée. Un
échec temporaire garde la session au lieu de renvoyer vers `fuzevpn login`.
`fuzevpn logout` termine la session renouvelable côté serveur avec son jeton
de rafraîchissement (une session classique n'existe que localement), puis
demande au service d'oublier les données de connexion du compte
(`system.forgetAccount` : connexion au démarrage, dernière configuration
WireGuard, reconnexion). Le client HTTP de la commande ne suit aucune
redirection, ne se connecte qu'à l'hôte de l'API, refuse une session de forme
invalide et retire les caractères de contrôle des textes de l'API avant de
les afficher. La connexion par navigateur revient sur `127.0.0.1` de la
machine qui exécute la commande : en SSH ou sans session graphique, la
commande n'ouvre pas de navigateur et indique le tunnel `ssh -L` ou
`fuzevpn login --email`. Comme dans l'interface, ce retour n'est accepté que
d'un socket du compte qui exécute la commande (propriétaire lu dans
`/proc/net/tcp` et `tcp6`) : l'URL d'autorisation, que `xdg-open` reçoit en
argument, est lisible par tous les comptes, et un autre compte est refusé
sans mettre fin à la tentative.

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
| `wireguard` | `resolveApiAddresses`, `prepareConnection`, `getOrCreatePublicKey`, `prepareIdentityForAccount`, `recreateIdentityForAccount`, `connect`, `connectStealth` (voir [Mode furtif](#mode-furtif-stealth)), `reconnect`, `disconnect`, `suspendForMigration`, `resetIdentity`, `isConnected`, `isNetworkProtectionActive`, `networkProtectionStatus`, `trafficStatistics`, `tunnelTransport` (lecture, ouverte à tous) |
| `openvpn` | `resolveApiAddresses`, `isAvailable`, `prepareConnection`, `getOrCreateCsr`, `renewCsr`, `importAndConnect`, `reconnect`, `disconnect`, `suspendForMigration`, `deleteProfile`, statuts et compteurs |
| `store` | `read`, `write`, `delete` sur une liste fermée de clés |
| `system` | `hello`, `status`, `waitEvent` (changement de réseau, sortie de veille), `setAutoConnect`, `forgetAccount`, `localDiagnostics`, `connectivity` (lecture, ouverte à tous : voir la protection réseau) |

Les méthodes ajoutées le sont sans changer la version du protocole (`v` vaut
toujours 1) : un service plus ancien répond `not_implemented`, que
l'interface et la commande lisent comme « pas de Stealth » ou « connectivité
inconnue ».

Un seul service tourne à la fois : chaque mode de `fuzevpnd`, y compris
`--recover-network` et `--early-boot`, prend un verrou exclusif sur
`/var/lib/fuzevpn/fuzevpnd.lock` et refuse de démarrer s'il est tenu (une
seconde instance supprimerait les tunnels et le socket de la première). Au
démarrage, un socket laissé par un plantage n'est remplacé que si la
connexion y est refusée ; à l'arrêt, le service ne supprime le chemin que
s'il désigne encore son propre socket. Une erreur interne (panique) dans le
traitement d'une requête est renvoyée comme `internal_error` sans arrêter le
service ; il en va de même pour le chien de garde et les surveillances du
réseau et de la veille, qui reprennent au tour suivant, et pour la
surveillance d'OpenVPN et les tâches de fond. Une panique de la connexion au
démarrage met fin à celle-ci, pas au service, qui sinon la relancerait et
s'arrêterait de nouveau à chaque démarrage. Le verrou du moteur et celui du
pare-feu sont relâchés par `defer`, comme celui de l'état pendant la
construction des règles : une panique rattrapée ne laisse pas le service
bloqué.

`waitEvent` attend au plus 55 s et répond
`{"event":"…","seq":N,"epoch":"…"}` (`none` à l'échéance, avec le dernier
numéro). Les événements sont numérotés à partir de 1 et les 32 derniers sont
conservés ; `epoch` change à chaque démarrage du service. Un client qui
renvoie `{"after":N,"epoch":"…"}` reçoit aussitôt le plus ancien événement
conservé publié après N, même s'il n'attendait pas au moment de sa
publication. Sans ces arguments, avec un autre `epoch` ou s'il est à jour,
il attend l'événement suivant. Un changement de réseau (`networkAvailable`)
est une interface physique qui passe à l'état actif ou une nouvelle adresse
globale préférée ; les adresses IPv6 temporaires de confidentialité, que le
noyau renouvelle sur le même réseau, et celles encore en détection de
doublon ne comptent pas.

Les connexions que lance l'interface (`connect`, `connectStealth`,
`importAndConnect`, `reconnect`) portent `"detach": true` : le service les
mène à terme même si l'interface se ferme entre-temps, alors que la
fermeture du socket annule sinon la requête. Quitter l'interface pendant « connexion en cours » laisse
donc la connexion aboutir, comme l'annonce le dialogue de sortie. Une
déconnexion, l'annulation par le même compte et l'arrêt du service
l'interrompent toujours. La commande `fuzevpn` n'envoie pas ce drapeau :
Ctrl+C annule sa connexion.

L'interface attend `waitEvent` en continu. Elle rappelle le numéro du dernier
événement reçu (`after`, `epoch`) pour obtenir aussitôt ceux publiés pendant
qu'elle traitait le précédent, relance l'attente sans attendre la fin de ce
traitement et regroupe les événements en attente. Sur `tunnelConnected` et
`tunnelDisconnected`, elle relit l'état du tunnel : la commande `fuzevpn` et
root agissent sur le même tunnel qu'elle. Une déconnexion qu'elle n'a pas
envoyée vaut arrêt explicite : rien ne se reconnecte seul jusqu'à la
prochaine connexion demandée, et aucune coupure inattendue n'est signalée.
Les événements reçus pendant le démarrage de l'interface sont gardés puis
rejoués une fois le démarrage fini ; tant que le détenteur d'un tunnel
annoncé entre-temps n'est pas connu, une déconnexion ne vaut arrêt que si le
démarrage avait trouvé un tunnel ou une protection de ce compte, pour qu'un
autre compte qui se connecte puis se déconnecte n'annule pas la connexion au
lancement. La fenêtre pendant laquelle l'interface ignore les indications de
réseau causées par sa propre commande se mesure sur une horloge monotone, et
une sortie de veille n'est jamais ignorée.

Sous une protection retenue de son compte (après un redémarrage du service,
par exemple), l'interface du propriétaire charge quand même son compte et
les emplacements, l'API restant joignable pour lui à travers la protection :
« Réessayer » reconstruit alors le tunnel sans lever le kill switch, au lieu
d'imposer une déconnexion.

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
  `sudo usermod -aG fuzevpn UTILISATEUR`). L'appartenance est celle du
  compte selon NSS (`getent`, donc aussi un groupe défini dans un annuaire
  LDAP, FreeIPA ou SSSD), groupe principal ou secondaire. Elle compte sans
  reconnexion : avant de refuser, le service relit le compte dans NSS, si
  bien qu'un compte ajouté au groupe est accepté au plus quelques secondes
  plus tard ;
- l'utilisateur de la session locale active, autorisé par polkit
  (`/usr/share/polkit-1/actions/com.fuzevpn.policy`, action
  `com.fuzevpn.control`, `allow_active=yes`).

L'appelant doit être un compte que NSS connaît (`getent passwd`), à partir de
`UID_MIN` (`/etc/login.defs`) et sans borne haute : les comptes d'annuaire
(SSSD, AD, FreeIPA) et de systemd-homed, au-dessus de `UID_MAX`, sont donc
acceptés. Restent refusés (`permission_denied`) les comptes système (sous
`UID_MIN`), les utilisateurs dynamiques de systemd (61184–65519), `nobody`
(65534), la plage « étrangère » de systemd (2147352576–2147418111),
l'uid de débordement et tout uid sans compte, comme les uid
subordonnés des espaces de noms utilisateur. Les lectures d'état restent
ouvertes à tous.

Une action qui ne touche que ce qui appartient déjà à l'appelant (le tunnel
ou la protection qu'il détient, ses données : `store`, `forgetAccount`) est
aussi acceptée depuis une session locale inactive, par une seconde action
polkit, `com.fuzevpn.control-own` (`allow_inactive=yes`). Après un
changement rapide d'utilisateur, l'interface du propriétaire peut donc
encore rétablir son propre tunnel ; elle n'agit jamais sur celui d'un autre.

La décision est liée au processus qui a ouvert la connexion, pas seulement à
son pid, que le noyau peut réattribuer pendant qu'un enfant garde la
connexion. À l'acceptation, le service prend un pidfd du pair
(`SO_PEERPIDFD`, Linux 6.5 ; à défaut `pidfd_open`, Linux 5.3) et relève
l'heure de démarrage du processus. Avant et après la consultation de NSS et
de polkit, il vérifie que ce processus vit encore (le pid n'a donc pas
changé de titulaire), avec la même heure de démarrage et le même uid réel et
effectif. Sinon la requête est refusée, sans mise en cache. polkit reçoit
l'heure de démarrage relevée à l'acceptation. Les recherches NSS et la
question à polkit sont bornées à 5 secondes et suivent la requête : un
polkitd ou un annuaire bloqué refuse au lieu de retenir la connexion et
l'arrêt du service.

Les connexions simultanées au socket sont comptées avant toute
autorisation, dans trois réserves séparées :

- root a la sienne (32), si bien qu'un `sudo fuzevpn disconnect` passe
  toujours, même sous kill switch ;
- chaque compte de connexion a un quota de 16, avec un plafond commun de
  128 : la plage `UID_MIN`–`UID_MAX`, et au-dessus un uid que NSS a déjà
  reconnu comme compte, sauf les comptes que systemd-machined synthétise
  pour les uid d'un conteneur (`vu-…`, à partir de 524288 ; la plage des
  conteneurs recoupe celle des comptes d'annuaire, qui gardent leur quota).
  Ce contrôle ne bloque jamais : la première connexion
  d'un compte d'annuaire lance sa recherche en arrière-plan (deux au plus à
  la fois) et compte encore avec les autres uid ;
- tous les autres uid (comptes système, uid subordonnés des espaces de noms
  utilisateur, uid de débordement) partagent une seule réserve de 8 : une
  personne qui dispose de milliers d'uid ne peut donc pas remplir le
  service, et un uid sans compte n'obtient jamais de quota propre.

## Comptes Unix et secrets

Chaque compte Unix a son répertoire `/var/lib/fuzevpn/users/<uid>/`
(`0700`, root) : session et préférences (`store.json`), clé privée WireGuard
liée au compte FuzeVPN, clé privée et certificat OpenVPN. Les clés privées
sont générées par le service et ne le quittent jamais : l'interface reçoit
seulement la clé publique WireGuard ou le CSR OpenVPN (ECDSA P-256).

Linux réattribue les uid (`useradd` reprend l'uid d'un compte supprimé),
contrairement aux SID de Windows. Chaque répertoire enregistre donc le nom du
compte pour lequel il a été créé (`owner.json`) et indique s'il vient de
`/etc/passwd`. Le service résout l'uid sans cgo : `/etc/passwd`, puis
`getent passwd` pour les comptes des autres services de noms (SSSD, LDAP,
systemd-homed). Avant toute lecture ou écriture, et pour chaque répertoire au
démarrage du service (jamais pendant le blocage anticipé du démarrage, qui
précède les services de noms) :

- nom différent (uid repris par un autre compte) ou compte local disparu de
  `/etc/passwd` : le répertoire est effacé, le nouveau compte part d'un
  répertoire vide (session, clés et dernière configuration de l'ancien compte
  ne lui sont jamais servis) ;
- au démarrage, le répertoire d'un uid qui n'a jamais eu de compte est
  supprimé ;
- compte d'un annuaire qui ne se résout plus, ou résolution en échec : rien
  n'est effacé, mais les enregistrements ne sont pas servis tant que le compte
  ne peut pas être vérifié (un annuaire injoignable ne doit pas faire perdre
  les secrets). La connexion au démarrage relit alors sa configuration avant
  chaque tentative, au rythme des nouvelles tentatives décrit plus bas, et
  le service ne remplace pas l'identité WireGuard ;
- répertoire antérieur à `owner.json` dont l'uid ne se résout pas (`getent`
  répond « inconnu » tant que SSSD ou LDAP ne tourne pas) : il est gardé,
  marqué en attente et non servi ; un compte d'annuaire qui reprend cet uid
  le récupère, un compte local créé avec cet uid (`useradd`) le fait effacer ;
- répertoire antérieur à `owner.json` dont l'uid se résout : il est attribué
  au compte qui détient cet uid au premier démarrage de la nouvelle version.
  Limite : rien ne dit pour quel compte 1.0.0 l'avait créé. Si l'uid a été
  réattribué sous 1.0.0 (`userdel`, puis `useradd`, avant la mise à jour), le
  nouveau compte hérite de la session, des clés et de la dernière
  configuration de l'ancien. L'administrateur qui a réattribué un uid ainsi
  supprime `/var/lib/fuzevpn/users/<uid>` avant la mise à jour.

Après un échec du service de noms, les comptes hors de `/etc/passwd` sont
considérés comme invérifiables pendant 15 s sans relancer `getent` (délai de
3 s par appel) : un annuaire bloqué ne ralentit pas les autres comptes.

Renommer un compte (`usermod -l`) efface aussi ses enregistrements : il suffit
de se reconnecter au compte FuzeVPN.

Un `store.json` illisible est mis de côté (`store.json.damaged-<date>`, `0600`,
seule la dernière copie est gardée) et le compte repart d'un dossier vide ;
un `null` vaut un dossier vide. Les fichiers temporaires `.tmp-*` d'une
écriture interrompue (arrêt forcé, coupure de courant), qui peuvent contenir
une copie d'un secret, sont supprimés au démarrage du service et à chaque
suppression d'un enregistrement.

Le tunnel appartient au compte qui l'a établi. Un autre compte voit son état
(« utilisé par un autre compte », sans emplacement) mais ne peut ni le
couper ni lire ses compteurs. root peut agir pour le compte propriétaire
(préparer la protection, couper le tunnel) : l'interface et la commande
indiquent ce recours (`sudo fuzevpn disconnect`) tant que le propriétaire a
une session active ; quand il n'en a plus (`ownerAway`, voir plus bas), une
simple déconnexion suffit et la commande l'indique (`fuzevpn disconnect`).
En revanche, une connexion utilise toujours
l'identité VPN de celui qui la demande : quand root se connecte avec son
propre compte FuzeVPN, la protection, le tunnel et sa configuration de
reprise passent tous à root. Quand le propriétaire
n'a plus de session active (logind : session fermée, changement rapide
d'utilisateur, aucune ouverture de session depuis le démarrage qui a réarmé
le kill switch) ou que son compte n'existe plus, tout compte autorisé peut
lever la protection par une déconnexion (`disconnect`, ou la suspension
pour migration), ce que le journal consigne ; une session SSH ouverte compte
comme active. Préparer ou établir une connexion exige toujours que la
protection ait d'abord été levée : aucun client ne reprend le tunnel d'un
autre compte sans qu'on le lui demande. Les réponses d'état gardent
`ownedByAnotherUser` à vrai et signalent ce cas par `ownerAway`. Une
protection détenue par root reste à root. Sans cela, une protection
laissée par un compte absent bloquerait la machine jusqu'à une
intervention de root.

Le profil OpenVPN complet n'existe sur disque que le temps qu'OpenVPN le lise
(`/run/fuzevpn/openvpn/`, tmpfs, `0600`, supprimé dès que l'interface de
gestion répond, grâce à `management-hold`). La clé `tls-crypt-v2` n'est
jamais écrite ailleurs ; elle reste en mémoire pour la reconnexion.

## Protection réseau

Une seule table nftables `inet fuzevpn`, remplacée d'un bloc à chaque
changement (`nft -f`, transaction atomique), réappliquée chaque minute par le
service et après tout échec. Toutes les 5 s, le service vérifie qu'elle est
en place et la réinstalle sinon (un `flush ruleset` de `nftables.service`,
par exemple), y compris pendant une connexion en cours. Si sa suppression
échoue à la déconnexion, le service la retente toutes les 5 s jusqu'à ce
qu'elle réussisse ; en attendant, le réseau reste bloqué et les statuts le
disent (`releasePending`, voir plus bas). Ordre de la chaîne de sortie :

1. boucle locale (dont le stub de systemd-resolved ; pendant une connexion
   Stealth, une règle placée avant jette les paquets non marqués vers le
   port local du moteur, voir [Mode furtif](#mode-furtif-stealth)), paquets
   marqués par le service (transport du tunnel, connexions du moteur
   Stealth vers son entrée et résolution DNS d'amorçage) ou appartenant
   à une connexion ouverte depuis l'extérieur vers cet ordinateur, ponts
   locaux de conteneurs et de machines virtuelles ;
2. une fois le tunnel monté, quels que soient les réglages : DNS 53/853
   seulement vers les serveurs DNS du VPN et seulement par le tunnel, LLMNR
   et mDNS (5355, 5353) jamais hors du tunnel sauf si le réseau local est
   autorisé ; puis l'interface du tunnel ;
3. adresses de l'API en TCP 443, pour l'enrôlement avant le tunnel ;
4. DHCP vers la diffusion et les plages locales (`ff02::1:2` et `fe80::/10`
   en DHCPv6), découverte de voisins IPv6 et, avant le tunnel, NTP (UDP 123)
   et NTS-KE (TCP 4460) pour les seuls comptes des démons de temps ;
5. blocage DNS 53/853 hors tunnel (kill switch ou protection DNS), avant
   toute exception ;
6. serveur VPN (IP et port), sauf pour WireGuard avec une marque : les deux
   implémentations de WireGuard marquent tout leur transport, accepté à
   l'étape 1, et aucun autre processus ne profite alors de l'adresse et du
   port du serveur (une connexion Stealth n'a pas non plus d'exception : le
   tunnel n'envoie rien au serveur directement). OpenVPN garde
   l'exception : avec le déchargement du canal de données (DCO), le noyau
   envoie les paquets de données sans la marque de la socket de contrôle. Placée après le blocage DNS (et, tunnel monté,
   après la restriction DNS de l'étape 2), elle n'ouvre jamais le DNS, même
   pour un serveur sur le port 53 ;
7. réseau local (s'il est autorisé, mode exclusion) et plages exclues ;
8. IPv6 hors tunnel bloqué si le tunnel ne le transporte pas ;
9. UDP hors tunnel (protection WebRTC) si le kill switch est désactivé ;
10. tout le reste si le kill switch est actif.

Pendant la connexion, le service retire aux autres liens leurs domaines et
leur route DNS par défaut dans systemd-resolved (voir DNS) ; ils gardent
leurs serveurs. Les liens gérés par systemd-networkd refusent ce retrait
(`LinkBusy`) et gardent leurs domaines, et NetworkManager peut repousser les
siens jusqu'à la vérification suivante (au plus 5 s) : un domaine de
recherche annoncé par le réseau (`lan`, `fritz.box`…) l'emporte alors sur le
`~.` du tunnel. L'étape 2 jette les requêtes que resolved enverrait alors aux
serveurs de ces liens, au lieu de les laisser partir en clair : défense en
profondeur. Les noms propres au réseau local ne se résolvent donc pas
pendant la connexion (mDNS et LLMNR restent possibles si le réseau local est
autorisé).

L'exception de l'étape 4 pour l'heure vise les comptes `systemd-timesync`,
`_chrony`, `chrony`, `ntp` et `ntpsec`, résolus à chaque application (les
comptes absents sont ignorés, root jamais accepté). Sans elle, une horloge
fausse au démarrage ne pourrait jamais être corrigée sous kill switch, alors
que la poignée de main WireGuard et les certificats TLS en dépendent. Les
noms des serveurs de temps doivent encore être résolus, or le DNS 53/853 est
bloqué dès que le kill switch ou la protection DNS est actif (par défaut) :
sous kill switch, seuls les serveurs de temps configurés par adresse, ou
fournis par adresse par DHCP, sont joignables avant le tunnel ; les pools
par défaut donnés par nom (`ntp.ubuntu.com`, `2.*.pool.ntp.org`…) ne se
résolvent pas. Le DHCPv4 vers un serveur d'adresse publique est refusé
en renouvellement ; le client renouvelle alors par diffusion.

L'horloge peut donc rester fausse sous kill switch : le serveur WireGuard
ignore alors toute initiation dont l'horodatage n'est pas plus récent que la
dernière qu'il a acceptée (horloge en retard, ou en avance lors d'une
connexion précédente). Le service ne refuse jamais une connexion d'avance à
cause de l'horloge, mais quand la poignée de main WireGuard expire (connexion,
`reconnect`, connexion au démarrage et reprise après redémarrage du
service), il cherche la cause dans cet ordre : portail captif
(`captive_portal_suspected`, voir plus bas), puis horloge suspecte
(`clock_unsynchronized`), puis ordinateur hors ligne
(`network_unavailable`, voir la connectivité plus bas), sinon
`tunnel_handshake_timeout` (`stealth_entries_failed` pour une connexion
Stealth). L'horloge est
suspecte quand l'heure est antérieure de plus de 2 min à l'enregistrement de
la dernière connexion réussie du compte (`saved_at` de
`wireguard-last.json`, écrit après la poignée de main), ou quand le noyau
la dit non synchronisée (drapeau `STA_UNSYNC` d'`adjtimex`, levé au démarrage
et effacé par le démon de temps à sa première synchronisation) alors qu'un
démon de temps tourne (`systemd-timesyncd`, `chronyd` ou `ntpd`, repérés par
le nom de leur processus). Sans démon de temps, le drapeau reste levé en
permanence et ne dit rien de l'horloge : il est ignoré, pour ne pas imputer
à l'horloge chaque poignée de main expirée ni priver les clients du repli
vers OpenVPN. À l'inverse, quand un démon de temps tourne et que le noyau dit
l'horloge synchronisée, une heure antérieure à `saved_at` signifie que
l'horloge était en avance lors de la dernière connexion : elle est juste
maintenant, et ni une déconnexion ni un réglage de l'heure n'y changent rien,
le serveur ignorant les initiations jusqu'à cette heure-là. Le service répond
alors `tunnel_handshake_timeout`, ce qui laisse les clients essayer OpenVPN
(qui ne porte pas cet horodatage), et le journal dit jusqu'à quand WireGuard
est refusé ; c'est une restriction de `clock_unsynchronized`, comme celle du
drapeau sans démon de temps. Une heure réglée à la main relève
`STA_UNSYNC` : elle reste suspecte. L'unité systemd autorise `adjtimex` pour
cette lecture
(`ProtectClock` n'est pas posé) ; sans `CAP_SYS_TIME`, le noyau refuse toute
modification de l'horloge. OpenVPN
renvoie le même code quand son journal montre que la vérification locale a
refusé un certificat du serveur pour ses dates (« not yet valid »,
« expired »). Le message demande de se déconnecter pour laisser l'horloge se
synchroniser, ou de corriger la date et l'heure ; les clients ne basculent
pas vers l'autre protocole sur ce code, et la connexion au démarrage comme la
reprise continuent leurs essais, l'horloge pouvant se synchroniser
entre-temps.

Les ponts locaux dont le nom ne peut pas figurer sans risque dans la table
(autres caractères que lettres, chiffres, `-`, `_`, `.` et `@`) sont écartés
avec un avertissement dans le journal, au lieu d'empêcher toute application
de la protection : leurs conteneurs ou machines virtuelles sont alors
filtrés comme le reste du trafic.

Autres chaînes :

- **forward** (avec le kill switch) : le trafic des conteneurs, machines
  virtuelles et partages de connexion vers une adresse publique ne sort que
  par le tunnel ; DNS hors tunnel bloqué ; destinations privées (autres
  conteneurs, réseau local) autorisées.
- **input** : les connexions ouvertes depuis le côté VPN (autres clients du
  réseau du serveur) sont refusées.
- **tunnel_addresses** (phase `tunnel`, avant le suivi des connexions) : les
  adresses du tunnel, celles que le service a posées (et non lues sur
  l'interface, qu'OpenVPN recrée pendant une reconnexion), ne sont joignables que par un
  tunnel ou depuis l'ordinateur lui-même. Un hôte du réseau local ne peut
  donc ni les découvrir, ni joindre les services qui y écoutent, ni injecter
  des paquets dans les connexions du tunnel (classe CVE-2019-14899). Cette
  chaîne n'utilise pas `fib` et reste en place sans le marquage décrit
  ci-dessous.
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
  - n'arrive ni par la boucle locale, ni par un tunnel, ni par un pont local,
    et ne vise pas une adresse du tunnel ;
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
Ce `disconnect` publie `tunnelDisconnected` même quand la suppression de la
table ou du routage échoue (`network_protection_failed`) : les tunnels sont
déjà arrêtés et la protection levée, et l'interface prend ainsi la
déconnexion pour l'arrêt explicite qu'elle est, au lieu de réarmer la
protection pour se reconnecter ; le blocage restant est signalé par
`releasePending`.

L'intention est conservée dans `/var/lib/fuzevpn/protection.json` :
au démarrage suivant, `fuzevpnd-early-boot` réinstalle le blocage avant le
réseau, puis le service attend une connexion ou une déconnexion.

L'API reste joignable sous kill switch : `resolveApiAddresses` résout
`api.fuzevpn.com` avec des sockets marqués, ajoute ces adresses en exception
TCP 443 et les renvoie à l'interface, qui s'y connecte en vérifiant le
certificat TLS du nom d'origine. Les serveurs interrogés sont ceux du réseau
(au plus trois) : ceux de `/etc/resolv.conf` s'ils ne sont pas locaux, ou,
quand ce fichier ne désigne que le stub de systemd-resolved, les serveurs
amont que resolved a appris des liens (`/run/systemd/resolve/resolv.conf`).
Viennent ensuite des résolveurs publics (1.1.1.1, 9.9.9.9, 8.8.8.8).
La commande `fuzevpn` fait de même ; si le service est absent ou refuse le
compte (`permission_denied`), elle utilise le résolveur du système, ce qui
garde le catalogue public accessible sans fuite : sous protection DNS ou
kill switch, nftables rejette ces requêtes.

L'exception ne vaut que pour les sockets de root et du compte propriétaire
de la protection (`meta skuid`) ; pour une protection restaurée d'un
enregistrement illisible, que tout compte autorisé peut lever, elle vaut
pour les comptes autorisés qui ont demandé les adresses. Chaque résolution
remplace l'ensemble au lieu de l'agrandir : il garde la dernière réponse et
la précédente (au plus 16 adresses), pour ne pas couper une connexion en
cours, et une adresse d'une réponse plus ancienne disparaît. Seules les
adresses que la protection laisse effectivement passer sont renvoyées, et
seuls les comptes que l'exception admet (propriétaire, root, comptes invités
d'une protection sans propriétaire connu) peuvent la modifier : un autre
compte reçoit `runtime_owned_by_another_user`, sauf quand les options de la
protection ne bloquent ni son résolveur ni sa connexion à l'API (kill switch
et protection DNS désactivés, protection WebRTC désactivée ou en mode
inclusion : seul IPv6 reste bloqué) ; il reçoit alors la liste vide, sans
toucher à l'exception. Une liste vide signifie toujours que rien ne bloque le
résolveur du système. Une résolution terminée après une déconnexion ne
laisse aucune adresse.

Quand la résolution marquée échoue, la réponse est
`captive_portal_suspected` si la sonde de portail en suggère un,
`network_unavailable` si l'ordinateur est hors ligne (voir la connectivité
plus bas), sinon `api_bootstrap_unavailable`.

`resolveApiAddresses` (des deux canaux) accepte un argument facultatif
`{"apiUnreachable": true}`, que les clients envoient une fois par tentative
après une requête vers l'API échouée au niveau du transport (délai dépassé,
connexion refusée ou coupée, échec TLS) sous une protection retenue : un
portail captif peut répondre au DNS et retenir les connexions, si bien que la
résolution réussit alors que l'API reste injoignable. Avec ce drapeau, en
phase `prepared` sous une protection qui bloque (mêmes conditions que la
sonde ci-dessous), le service lance d'abord la sonde de portail et renvoie
`captive_portal_suspected` si elle en suggère un ; sinon il répond comme sans
le drapeau, et un compte que l'exception n'admet pas reçoit le même refus
qu'avant, sans sonde. Un service plus ancien ignore l'argument.

Risque résiduel : la résolution n'est pas authentifiée (ni DNSSEC ni DoH).
Un réseau qui ment sur `api.fuzevpn.com` peut faire autoriser jusqu'à 16
adresses de son choix en TCP 443 hors tunnel, jusqu'aux deux résolutions
suivantes. Les autres comptes et les services qui ne tournent pas en root
n'en profitent pas ; root reste admis (le client lancé avec `sudo` en a
besoin), donc les services du système qui tournent en root aussi. Le filtre
porte sur le compte, pas sur le programme : les autres applications du
compte propriétaire (son navigateur, par exemple) peuvent joindre ces
adresses hors tunnel pendant la phase `prepared`. Le client
FuzeVPN, lui, refuse en TLS un serveur qui n'est pas l'API.

Portail captif : en phase `prepared`, le DNS et le HTTP vers un portail sont
bloqués, et ni le navigateur ni la sonde de connectivité du bureau ne
peuvent l'afficher. Quand la résolution de l'API échoue, quand un client
signale l'API injoignable (`apiUnreachable`, ci-dessus), quand le nom du
point d'accès WireGuard ne se résout pas, quand la poignée de main WireGuard
expire, ou quand une connexion OpenVPN reste sans réponse du serveur, expire
ou échoue à la négociation TLS (une fois OpenVPN arrêté et la protection
revenue en `prepared` ; un certificat refusé pour ses dates désigne d'abord
l'horloge), le service lance une sonde : une requête HTTP sans
donnée de compte vers `http://nmcheck.gnome.org/check_network_status.txt`
(celle que NetworkManager envoie déjà), résolue et envoyée sur des sockets
marqués, sans suivre de redirection. Une redirection, une réponse 511 ou un
contenu inattendu donnent l'erreur `captive_portal_suspected` : il faut se
déconnecter pour lever la protection, s'authentifier sur le portail, puis
se reconnecter. Une seule sonde tourne à la fois, hors de tout verrou du
service ; chaque appelant ne l'attend que dans la limite de son propre
délai. Le résultat est gardé 30 s, et 10 s quand la sonde n'a rien pu
conclure.

Connectivité : `system.connectivity` dit si l'ordinateur atteint Internet,
pour que les clients distinguent « pas de connexion Internet » de « service
FuzeVPN injoignable » après une requête vers l'API échouée au niveau du
transport. Ouvert à tous les comptes, sans polkit, il ne prend jamais le
verrou du moteur et répond `{"state": "online" | "offline" |
"captivePortal" | "unknown"}`. À chaque appel, sans cache ni paquet envoyé,
le service interroge d'abord le noyau : hors ligne si aucun lien autre que
la boucle locale et les interfaces `fuzevpn-*` n'est actif avec une adresse
globale, ou si la table principale n'a aucune route par défaut (IPv4 ou
IPv6). Sinon il interroge en même temps deux sondes de connectivité des
bureaux, `http://nmcheck.gnome.org/check_network_status.txt` (celle de la
sonde de portail) et `http://connectivity-check.ubuntu.com/` (réponse
attendue : 204 ou un corps vide), avec le code de la sonde de portail :
résolution et sockets marqués, aucune redirection suivie, aucune donnée de
compte. La réponse est donc la même avec ou sans protection armée ou
tunnel. Une réponse attendue suffit : `online`. Sinon une redirection, une
réponse 511 ou un autre contenu donne `captivePortal`, et l'absence de toute
réponse en 8 s `offline` ; une erreur HTTP du serveur de sonde (5xx) compte
comme en ligne, puisque quelque chose a répondu. Le résultat est gardé 10 s,
séparément de celui de la sonde de portail, et une seule sonde tourne à la
fois, hors de tout verrou ; un appelant dont le délai expire avant reçoit
`unknown`. Le service contacte donc `connectivity-check.ubuntu.com` (en plus
de `nmcheck.gnome.org`) à la demande, jamais en continu.

Le service s'en sert aussi : un ordinateur hors ligne donne le code
`network_unavailable` au lieu de `api_bootstrap_unavailable` (résolution de
l'API), de `endpoint_resolution_failed` (nom du point d'accès WireGuard, pour
`connect`, `connectStealth`, `reconnect`, la connexion au démarrage et la
reprise, toujours après la sonde de portail) et de `tunnel_handshake_timeout`
ou `stealth_entries_failed` (après le portail et l'horloge). Quand un lien et
une route par défaut existent mais que rien ne répond, un échec de poignée de
main peut ainsi prendre jusqu'à 8 s de plus (sonde de portail, puis sonde de
connectivité). Aucun autre serveur, protocole ou requête vers l'API n'y
pouvant rien, les clients ne basculent pas sur un autre protocole sur ce
code, et la connexion au démarrage continue ses tentatives. OpenVPN n'est
pas concerné : ses échecs gardent leurs codes.

Les statuts (`networkProtectionStatus` des deux protocoles, `system.status`
et `localDiagnostics`) sont construits à partir du même état que les
contrôles de propriété : une protection existe dès que le service la tient,
avec `enforced: false` tant que nftables ne contient pas la table demandée
(le service la réapplique toutes les 5 s, et la déconnexion reste
possible). Tant que la table n'est pas appliquée, `killSwitch`,
`dnsProtection` et `webRtcProtection` y valent `false` : l'interface et la
ligne de commande les lisent comme « trafic bloqué », et aucun statut
n'annonce un blocage que nftables ne tient pas. Si nftables refuse d'armer ou de modifier la protection, le
service remet l'état précédent, en mémoire et dans `protection.json`.
À l'inverse, quand aucune protection n'est armée mais que la suppression de
la table a échoué alors qu'elle est encore en place (le réseau reste bloqué
et le service la retente toutes les 5 s), la réponse inactive de
`networkProtectionStatus` (des deux protocoles) et `system.status` portent
`releasePending: true` ; la
suppression réussie le remet à `false`, et il vaut `false` dès qu'une
protection est armée. L'interface l'affiche, et `fuzevpn status` dit que le
réseau reste bloqué, que le service réessaie et, si cela dure, d'arrêter le
service (`sudo systemctl stop fuzevpnd`) puis de lancer
`sudo fuzevpnd --recover-network`, qui refuse de tourner tant que le service
tient le verrou d'instance. Pour savoir si la table
est encore en place, le service interroge nftables (`nft list tables`) ; si
nftables ne peut pas répondre non plus (pas de nf_tables dans le noyau, pas
de `CAP_NET_ADMIN`), seule une table que cette exécution a installée ou
trouvée au démarrage compte. Un armement refusé par nftables n'installe rien
(une seule transaction) : la suppression qui remet l'état précédent ne
signale donc rien, et le service ne la retente pas.
`localDiagnostics`, ouvert à tous les comptes, lit l'état de la table en
cache au lieu de lancer `nft`.

La commande `fuzevpn connect` suit les règles de l'interface. En mode auto,
elle choisit WireGuard si l'emplacement le propose, sinon OpenVPN si
l'emplacement le propose et que `openvpn.isAvailable` le confirme. Un
protocole explicite doit être proposé par l'emplacement, sinon elle refuse
avant d'armer quoi que ce soit ou d'enregistrer l'appareil. Elle ne
rebascule pas sur OpenVPN après un refus que l'autre protocole répéterait
(compte, emplacement, `runtime_owned_by_another_user`, `permission_denied`,
`captive_portal_suspected`, `clock_unsynchronized`…). Elle ne demande la
double pile qu'au premier enregistrement, et refait la demande en IPv4 seul sur `503
ipv6_unavailable`. Après un échec, elle lit `system.status` : au compte
propriétaire, elle dit ce que la protection bloque encore (tout avec le kill
switch, sinon DNS, IPv6 et UDP selon les réglages) et que `fuzevpn
disconnect` la lève. `fuzevpn status` affiche aussi la protection partielle.
Une protection que nftables ne tient pas (`enforced: false`) n'est jamais
décrite comme un blocage : la commande la dit non appliquée (le service
réessaie) et rappelle que `fuzevpn disconnect` la lève. Quand la protection
appartient à un autre compte (ce que confirme `networkProtectionStatus` du
protocole), elle indique `sudo fuzevpn disconnect` tant que ce compte a une
session active ; s'il n'en a plus (`ownerAway`), elle dit que `fuzevpn
disconnect` la lève, y compris quand le service refuse une commande pour
cette raison. Une protection restaurée d'un état illisible n'a pas de
propriétaire et `fuzevpn disconnect` suffit. Quand une requête vers l'API
échoue au niveau du transport (délai dépassé, connexion refusée ou coupée,
échec TLS), la commande demande une fois par tentative au service, par
`resolveApiAddresses` avec `apiUnreachable: true`, si un portail captif
l'explique : sur `captive_portal_suspected`, elle affiche le message du
portail et ne rebascule pas sur OpenVPN. Sinon, elle demande à
`system.connectivity` si l'ordinateur atteint Internet : hors ligne, elle
répond `network_unavailable` (« This computer is not connected to the
Internet. »), sans essayer OpenVPN ; en ligne, elle dit que l'API est
injoignable alors que la connexion Internet fonctionne (peut-être bloquée
sur ce réseau) ; dans les autres cas, ou avec un service plus ancien
(`not_implemented`), elle dit seulement que l'API est injoignable, comme
avant.

La commande ne contient pas le moteur Stealth et ne demande pas d'entrées à
l'API. Elle garde `stealth` comme préférence de protocole (partagée avec
l'interface) et l'accepte dans `fuzevpn set protocol` et `fuzevpn connect
--protocol`, mais `fuzevpn connect` refuse alors, avant d'armer quoi que ce
soit ou d'appeler l'API, par « Stealth mode is available in the FuzeVPN app;
the command line does not support it yet. » : une connexion WireGuard
directe trahirait ce choix sur un réseau qui la bloque. `fuzevpn status`
affiche `wireguard (stealth)` quand le tunnel passe par le moteur
(`"transport": "stealth"` de `system.status`).

## Routage

Table dédiée et règles de politique, sans toucher à la route par défaut de
la table principale :

| Priorité | Règle |
| --- | --- |
| 5260 | `fwmark 0x6675 lookup main` (transport du tunnel, connexions du moteur Stealth vers son entrée) |
| 5261 | `to <serveur> ipproto udp dport <port> lookup main` (seul le transport du tunnel ; le reste du trafic vers cette IP passe par le tunnel ; absente pour une connexion Stealth, dont le tunnel n'envoie rien au serveur directement) |
| 5262 | `to <DNS du VPN> lookup 26229` (DNS toujours dans le tunnel) et `to <réseau du tunnel> lookup 26229` (réseau annoncé avec l'adresse WireGuard ou OpenVPN, par exemple 10.10.0.0/24) |
| 5263 | `to fe80::/10, ff00::/8 lookup main` |
| 5264 | `to <réseau local> lookup main` (si autorisé) et sous-réseaux des ponts locaux de conteneurs/VM (docker0, virbr0…) |
| 5265 | `to <plages exclues> lookup main` |
| 5269 | `lookup 26229` |

La table 26229 contient la route par défaut vers le tunnel (ou seulement les
plages incluses), les routes des DNS et du réseau du tunnel, et une route
IPv6 `unreachable` quand le tunnel est IPv4 seul. Un serveur DNS du VPN d'une
famille que le tunnel ne transporte pas (DNS IPv6 d'un tunnel IPv4 seul) y
reçoit une route d'hôte `unreachable` : en mode inclusion, la règle 5262 ne le
laisse donc jamais retomber sur la table principale. Une autre destination
absente de la table retombe sur la table principale.

Les adresses du tunnel sont posées avec `IFA_F_NOPREFIXROUTE` : le noyau
n'ajoute aucune route de préfixe dans la table principale, vers laquelle les
règles renvoient le transport, le réseau local et les plages exclues. Une
adresse IPv4 écrite en IPv6 mappé (`::ffff:a.b.c.d/128`) est posée en IPv4
`/32`. Le réseau qu'annoncent les adresses passe donc par la table 26229 avant
les règles du réseau local et des plages exclues ; un réseau annoncé qui
chevauche un réseau local, un pont ou une plage exclue n'est pas routé. Ce
contrôle suit les réseaux locaux pendant toute la connexion : à chaque
changement d'adresses ou d'interfaces (itinérance, seconde interface, pont),
le service le refait, si bien qu'un réseau local apparu après la connexion
n'est jamais capté par le tunnel et que le réseau annoncé est de nouveau
routé quand ce réseau local disparaît. Une adresse du tunnel qu'un réseau
local apparu ensuite recouvre est signalée dans le journal (l'hôte de ce
réseau qui porte la même adresse est injoignable).

Quand la route change pendant la connexion (apparition ou disparition d'un
pont local ou d'un réseau local, nouvelle interface de tunnel), le service
n'applique que la
différence : il ajoute ou remplace d'abord ce qui manque, puis supprime ce
qui n'est plus voulu. La règle 5269 et la route par défaut de la table ne
disparaissent jamais pendant la mise à jour, et un échec en cours de route
laisse l'ancien routage complet.

Les règles ne portent pas de `FRA_PROTOCOL` (voir le commentaire du paquet
netconf). Une règle n'est supprimée que si son sélecteur complet est l'un de
ceux que FuzeVPN crée. Les règles communes à tous les tunnels (5260, 5263,
5269) et celles vers la table 26229 sont toujours les siennes. Une règle
`lookup main` qui dépend de la configuration (5261, 5264, 5265) n'est
supprimée que si ce processus l'a ajoutée, ou au démarrage quand les règles
communes encore présentes montrent qu'une exécution précédente s'est arrêtée
sans retirer son routage. La règle d'un autre programme placée à ces
priorités reste donc en place, sauf dans ce dernier cas si elle a exactement
la forme d'une règle FuzeVPN. Le noyau supprime toutefois la première règle
de la priorité dont les sélecteurs contiennent ceux de la demande : une règle
d'un autre programme listée avant celle de FuzeVPN, avec un sélecteur de plus
(`iif`, source...), partirait à sa place. Après chaque passe, le service
relit donc les règles, remet celle de l'autre programme telle qu'elle était
listée et supprime à nouveau la sienne.

Sur un noyau démarré sans pile IPv6 (`ipv6.disable=1`), les routes, règles
et adresses de tunnel IPv6 sont omises au lieu de faire échouer la connexion
et la déconnexion. La pile n'est tenue pour absente que si le noyau le
confirme : un `EAFNOSUPPORT` de `socket(AF_INET6)` ne suffit pas, car un
bac à sable (`RestrictAddressFamilies=`, profil seccomp) le renvoie aussi
alors que l'IPv6 est routé ; il faut en plus que `/proc/net/if_inet6` manque
et que le noyau refuse la liste des règles IPv6.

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
du VPN sur le lien du tunnel avec le domaine de routage `~.` et la route DNS
par défaut, LLMNR et mDNS coupés sur ce lien, cache vidé. DNSSEC et
DNS-over-TLS ne sont pas modifiés sur ce lien : le réglage global de
`resolved.conf` continue de s'appliquer (avec `DNSOverTLS=yes`, le DNS du VPN
doit donc accepter DoT). resolved envoie une requête aux liens dont le domaine
lui correspond le mieux, et à tous ceux qui sont à égalité : un domaine de
recherche reçu par DHCP (`lan`, `home`...) l'emporte sur `~.`, et
NetworkManager pose aussi `~.` sur le lien qui porte la route par défaut.
Pendant le tunnel, les autres liens qui ont des serveurs DNS perdent donc leurs
domaines et leur route DNS par défaut. Leurs valeurs sont sauvegardées (en
mémoire et dans `/var/lib/fuzevpn/resolved-links.backup.json`, liée au
démarrage en cours) puis remises à la déconnexion ou au démarrage suivant après
un plantage, sauf sur un lien que le gestionnaire de réseau a reconfiguré
entre-temps. Si NetworkManager repousse sa configuration pendant le tunnel
(itinérance, renouvellement DHCP), le service l'enregistre comme valeur à
remettre et la retire de nouveau, au plus 5 s plus tard. resolved refuse de
modifier les liens gérés par systemd-networkd (erreur `LinkBusy`) : ils gardent
leurs domaines, et le pare-feu bloque leurs serveurs DNS. Toute autre erreur
(délai dépassé, redémarrage de resolved) est retentée à la vérification
suivante, et les valeurs sauvegardées en premier restent celles à remettre. Conséquence voulue : les noms du réseau
local (`*.lan`, `*.home`, `fritz.box`...) ne se résolvent pas tant que le VPN
est connecté, sauf si le DNS du VPN les connaît.

Sinon `/etc/resolv.conf` est remplacé ; son contenu ou son lien symbolique est
sauvegardé dans `/var/lib/fuzevpn/resolv.conf.backup.json` et restauré à la
déconnexion, au démarrage suivant après un plantage, ou par
`fuzevpnd --recover-network`. Si un autre programme remplace le fichier pendant
la connexion (NetworkManager après un changement de réseau, par exemple), sa
version devient la sauvegarde, puis le service réécrit la sienne : la
déconnexion rend la dernière configuration du système. Un fichier réécrit par
un autre programme après la dernière vérification (déconnexion dans les 5 s
qui suivent un changement de réseau, ou fichier écrit par NetworkManager au
démarrage qui suit un plantage) est gardé tel quel et la sauvegarde, plus
ancienne, est supprimée. Un fichier qui commence
par `# Generated by FuzeVPN` n'est jamais sauvegardé comme configuration
d'origine. Si aucune sauvegarde utilisable n'existe (perdue, ou illisible :
elle est alors renommée en `.corrupt` et non supprimée), la restauration
reconstruit le fichier depuis la première source présente : lien vers
`/run/systemd/resolve/stub-resolv.conf`, copie de
`/run/NetworkManager/resolv.conf`, ou lien vers `/run/resolvconf/resolv.conf`.
Sans aucune de ces sources, le fichier reste en place, la sauvegarde est
gardée et une nouvelle tentative a lieu à la déconnexion ou au démarrage
suivants.

## WireGuard

Interface `fuzevpn-wg` créée par netlink et configurée par `wgctrl`
(module noyau, Linux 5.6+ ou module rétroporté). Sans module, le service
utilise wireguard-go intégré (TUN). Keepalive 25 s ; la connexion est
confirmée par une poignée de main dans les 15 s, sinon
`tunnel_handshake_timeout` (ou `captive_portal_suspected`, ou
`clock_unsynchronized` quand l'horloge est suspecte, ou
`network_unavailable` quand l'ordinateur est hors ligne : voir la protection
réseau). Le point d'accès est résolu par le service avec le DNS marqué.
Une connexion Stealth (`connectStealth`) monte le même tunnel, avec un
point d'accès sur la boucle locale : voir [Mode furtif](#mode-furtif-stealth).

La configuration reçue est contrôlée par le service avant toute
modification : adresses du tunnel IPv4 privées (RFC 1918 ou 100.64.0.0/10)
et éventuellement une ULA IPv6 en /128, toujours posées en /32 ou /128
(aucune route de préfixe dans la table principale ; le réseau annoncé, qui
doit rester dans son bloc privé, est routé par la table 26229) ; refus des adresses
mappées IPv4 dans IPv6, de bouclage, multicast, non spécifiées ou
lien-local, et d'une adresse comprise dans un réseau d'une autre interface,
d'un pont local ou d'une plage exclue ; point d'accès public (un littéral
privé est refusé comme une réponse DNS privée), jamais sur les ports 53 ou
853, et différent des serveurs DNS du VPN.

Si IPv6 est désactivé sur l'ordinateur (`disable_ipv6` de `all` ou
`default`, ou pile IPv6 absente), `fuzevpn-wg` hérite du réglage et le noyau
refuse son adresse IPv6 : une configuration double pile se connecte alors en
IPv4 seul, comme pour OpenVPN (IPv6 reste inaccessible et bloqué par la
protection), et une configuration sans adresse IPv4 est refusée.

Une connexion arrête d'abord le tunnel précédent, puis retire ses routes,
son DNS et l'exception de son point d'accès, avant toute étape qui peut
échouer : un échec laisse la protection en `prepared` sans tunnel.
`isConnected` n'est vrai qu'en phase `tunnel` sur `fuzevpn-wg`, routes en
place, avec une poignée de main de moins de 190 s mesurée sur une horloge
monotone qui compte la mise en veille (`CLOCK_BOOTTIME`) : ni un changement
de l'heure système ni une veille ne la faussent, et un tunnel mort avant une
longue veille n'est plus dit connecté au réveil. Le watchdog relève la
poignée de main toutes les 5 s, même pendant une opération, pour qu'un
renouvellement soit daté à 5 s près quel que soit le saut d'horloge qui l'a
précédé.

`reconnect` reprend la dernière configuration avec les options de la
protection en place (celles que l'interface vient de préparer), jamais
celles de l'ancienne connexion ; une connexion Stealth est reprise par
Stealth (voir [Mode furtif](#mode-furtif-stealth)). Après un redémarrage
du service, quand la protection WireGuard restaurée appartient à
l'appelant, il reprend
`wireguard-last.json` sous les mêmes conditions que la connexion au
démarrage, tant que cette protection n'a pas été levée, qu'aucune connexion
n'a réussi et qu'aucun client n'a demandé une nouvelle connexion. Une
déconnexion explicite oublie les configurations de reprise en mémoire et
met fin à cette reprise : une protection préparée ensuite ne ramène jamais
l'ancienne configuration. Un `reconnect` (des deux protocoles) lit sa
configuration avant d'attendre le verrou du service, puis vérifie sous ce
verrou qu'elle est toujours celle à reprendre et qu'aucune connexion n'a
réussi depuis, quel qu'en soit le protocole : mis en attente derrière une
déconnexion explicite ou derrière une connexion plus récente (WireGuard ou
OpenVPN), il répond `false` sans rien armer, au lieu de défaire la
déconnexion ou de ramener l'ancien serveur. Une identité recréée ou
réinitialisée supprime aussi `wireguard-last.json`, lié à l'ancienne clé.

## Mode furtif (Stealth)

Stealth est un transport de WireGuard, pas un troisième protocole : même
appareil, même clé et même configuration (`POST /v1/devices`), mais les
paquets UDP de WireGuard passent par un moteur Xray-core intégré au service,
qui les enveloppe en VLESS + REALITY, sur TCP brut ou sur XHTTP, vers une
*entrée Stealth* (TCP 443) : le serveur lui-même, ou un relais. L'entrée les
remet au point d'accès WireGuard habituel du serveur. L'API classe l'entrée
du serveur avant celle du relais de secours ; l'application suit ce rang
seulement, sans distinguer les deux. Vu du réseau, la connexion ressemble à du
trafic Web ordinaire ; le débit est limité, c'est un mode de secours.

Moteur : Xray-core 26.11.9, copie corrigée de `third_party/xray-core` (voir
[développement](developpement.md#xray-core)), lié dans `fuzevpnd` seulement
par le paquet `daemon/internal/stealth` ; la commande `fuzevpn` ne le
contient pas. Il tourne dans le processus du service, sans fichier de
configuration : la configuration est construite en mémoire (protobuf). Une
entrée UDP `tunnel` (dokodemo) écoute sur `127.0.0.1:<port>`, et une sortie
VLESS (`encryption: none`, sans flow, empreinte TLS `chrome`) va vers
l'entrée. En XHTTP, `mode` et `path` viennent de l'API, et le nombre de
connexions simultanées est borné par `maxParallelConnections` (1 à 3, 3 par
défaut). Chaque connexion a un tampon de 512 Kio sur toutes les
architectures (Xray en donne 4 Kio sur arm64), et le contrôle de congestion
est `bbr` quand le noyau le propose
(`/proc/sys/net/ipv4/tcp_available_congestion_control`). Le journal d'accès
est coupé ; les avertissements d'Xray vont au journal du service et peuvent
citer l'adresse de l'entrée. Un seul moteur tourne à la fois.

Point d'accès sur la boucle locale : le client envoie toujours le vrai point
d'accès du serveur (`endpoint`), résolu et contrôlé comme pour une connexion
directe ; il devient la destination demandée à l'entrée. Le service choisit
un port UDP libre de `127.0.0.1` pour la connexion (il le réserve puis le
relâche : un autre processus qui le prendrait entre-temps ferait échouer les
essais) et le donne à WireGuard comme point d'accès, noyau ou wireguard-go.
Le keepalive est `persistentKeepalive` (10 à 120 s, 25 par défaut), qui
garde ouverte l'association UDP de l'entrée.

Marques et pare-feu : chaque connexion du moteur vers l'entrée (TCP brut et
XHTTP) porte la marque du tunnel (`0x6675`) ; acceptée à l'étape 1 de la
chaîne de sortie et envoyée dans la table principale par la règle 5260, elle
ne repasse jamais par le tunnel qu'elle transporte. Un crochet installé une
fois pour tout le processus remplace la fonction de connexion d'Xray : il
refuse toute destination autre que l'entrée du moteur en cours, borne
chaque connexion TCP à 4 s (Xray attend 16 s et réessaie), relit `SO_MARK`
après la connexion et ferme une socket non marquée (Xray ne fait que
journaliser un marquage échoué, faute de `CAP_NET_ADMIN` par exemple), puis
signale chaque résultat à l'essai en cours. Une connexion Stealth n'a ni
exception de point d'accès (étape 6) ni règle 5261. Tant qu'elle existe, la
chaîne de sortie commence par

```
oifname "lo" udp dport <port> meta mark != 0x6675 drop
```

avant l'acceptation de la boucle locale : seul WireGuard, qui marque ses
paquets, alimente le moteur ; un autre processus de l'ordinateur ne peut pas
faire porter ses paquets jusqu'au serveur avec les accès des entrées. Le
moteur fait partie du tunnel WireGuard dans l'état du service et s'arrête
avec lui, sur tous les chemins d'arrêt (déconnexion, nouvelle connexion,
échec, arrêt du service) ; ses connexions vers l'entrée sont fermées avec
lui, XHTTP en gardant sinon d'inactives pendant plusieurs minutes.

`wireguard.connectStealth` prend les arguments de `connect` et un objet
`stealth` :

```json
"stealth": {
  "entries": [{"entryId": "ent_…", "address": "203.0.113.24", "addressIpv6": "2001:db8::24", "port": 443,
               "transports": [{"type": "vless-reality-raw", "uuid": "…", "serverName": "…", "publicKey": "…", "shortId": "…", "fingerprint": "chrome"},
                              {"type": "vless-reality-xhttp", "uuid": "…", "serverName": "…", "publicKey": "…", "shortId": "…", "fingerprint": "chrome", "path": "/…", "mode": "auto"}]}],
  "persistentKeepalive": 25,
  "maxParallelConnections": 3,
  "validUntil": "2026-12-16T10:00:00Z"
}
```

Le service le contrôle avant toute modification, comme le reste de la
configuration (`invalid_configuration`, dont le message nomme le champ,
jamais sa valeur) : 1 à 3 entrées ; identifiant de 1 à 80 lettres,
chiffres, `_` et `-` ; adresse IPv4 publique littérale (même règle que le
point d'accès WireGuard), IPv6 facultative et publique (essayée après
l'IPv4, voir l'ordre des essais) ; port 1 à 65535 ; 1 à 8 transports par entrée. Un type de
transport inconnu est ignoré quels que soient ses champs, une entrée sans
transport connu aussi ; s'il ne reste rien, la configuration est refusée.
Pour un transport connu : uuid canonique en minuscules et non nul, clé
publique en base64url sans remplissage de 32 octets, short id hexadécimal
en minuscules de longueur paire (16 caractères au plus), nom de serveur DNS
en minuscules de 4 à 253 caractères, deux étiquettes au moins, ni adresse IP
ni dernière étiquette numérique, empreinte `chrome` (ou vide) ; en XHTTP,
chemin `^/[A-Za-z0-9/_-]{1,64}$` et mode `auto`, `packet-up`, `stream-up` ou
`stream-one` (vide : `auto`). `persistentKeepalive` vaut 0 (25 s) ou 10 à
120, `maxParallelConnections` 0 (3) ou 1 à 3, `validUntil` est une date RFC
3339.

Ordre des essais : les entrées dans l'ordre reçu, chacune en TCP brut
(`vless-reality-raw`) puis en XHTTP (`vless-reality-xhttp`), chaque
transport sur l'adresse IPv4 de l'entrée puis sur son adresse IPv6
(`addressIpv6`, facultative) avant le transport suivant ; tous sur le même
port local, un moteur à la fois. Avec le serveur puis un relais qui ont
chacun une IPv6 : serveur brut IPv4, serveur brut IPv6, serveur XHTTP IPv4,
serveur XHTTP IPv6, puis le relais de même. Une adresse n'est essayée que
si le réseau physique y mène : une fois le tunnel précédent et son routage
retirés, le service demande
au noyau une route vers chacune pour une socket marquée (connexion UDP, rien
n'est envoyé), avec une adresse source globale ; sans IPv6 sur le réseau, les
essais IPv6 sont sautés, et sur un réseau IPv6 seul, les essais IPv4. Si
aucune adresse n'a de route, tous les essais restent (ils échouent aussitôt,
et l'échec dit l'ordinateur hors ligne). Chaque connexion repart de la
première entrée, reconnexion, connexion au démarrage et reprise comprises,
même si un relais portait le tunnel précédent. Le service garde
ce port réservé du premier moteur à l'arrêt du tunnel, entre deux essais
compris : une socket du service (root, `SO_REUSEPORT`, connectée à sa
propre adresse pour ne recevoir aucun paquet de WireGuard) dont chaque
moteur rejoint le groupe ; un autre compte ne peut pas s'y lier. Si un
moteur ne peut pas écouter sur ce port, le tunnel s'arrête aussitôt
(`tunnel_failure`) plutôt que de laisser WireGuard envoyer à une socket
qui n'est pas au service. Le premier moteur
démarre avant l'interface WireGuard, pour que la première poignée de main
passe sans attendre une nouvelle tentative. Un essai réussit quand
WireGuard voit une poignée de main plus récente que son début, lue une fois
le moteur de l'essai précédent arrêté ; une poignée de main arrivée pendant
ce changement reste à l'essai précédent, qui reprend. Il dispose
de 8 s (WireGuard relance sa poignée de main toutes les 5 s), et s'arrête
aussitôt quand une connexion à l'entrée échoue (refus, ou rien en 4 s) sans
qu'aucune n'ait réussi : l'entrée est injoignable depuis ce réseau. Les
essais ensemble ont 96 s au plus, comptées à partir du premier (la
résolution et la mise en place s'y ajoutent, et, quand tous échouent, la
recherche d'une page de connexion, de l'horloge et de la connectivité) :
assez pour les douze essais de 8 s du plus grand nombre d'entrées que
remet l'API (trois : le serveur et deux relais, chacune avec ses deux
transports en IPv4 et en IPv6), même quand chaque essai attend jusqu'au
bout. L'interface attend
150 s, au lieu de 90 s, la réponse de `connectStealth`, de `reconnect` (qui
peut rejouer une connexion Stealth) et de tout autre appel des canaux
`wireguard` et `openvpn` qui prend le verrou du service, qu'une connexion
Stealth tient tout ce temps (la sienne, ou celle que le service lance à
l'ouverture de session) ; seules les lectures d'état gardent 90 s. L'appel
est détaché comme `connect`. Le journal
nomme l'entrée, le transport et la famille d'adresse (`ipv4`, `ipv6`) de
chaque essai échoué, jamais l'erreur, qui contient l'adresse de l'entrée.

Réponse : `{"entryId": "ent_…", "transport": "vless-reality-raw"}`, sans
adresse ni secret, puis l'événement `tunnelConnected`. Quand tous les
essais échouent, la protection revient en `prepared` sans moteur, et
l'erreur suit l'ordre de la poignée de main expirée :
`captive_portal_suspected`, puis `clock_unsynchronized`, puis
`network_unavailable` si l'ordinateur est hors ligne, sinon
`stealth_entries_failed`.

`wireguard.connect` n'utilise jamais Stealth : un champ `stealth` y est
ignoré, comme avant. `wireguard.tunnelTransport`, ouvert à tous les comptes
sans polkit, répond `{"stealth": true, "entryId": "ent_…", "transport":
"vless-reality-xhttp"}` quand le tunnel WireGuard passe par le moteur,
sinon `{"stealth": false}`. `system.hello` annonce le moteur (`"stealth":
{"engine": "xray-core", "version": "26.11.9", "transports":
["vless-reality-raw", "vless-reality-xhttp"]}`), et le `tunnel` WireGuard de
`system.status` porte `"transport": "stealth"` ou `"direct"`.

Secrets et expiration : l'uuid, la clé publique REALITY et le short id des
transports sont des accès du compte. Les arguments Stealth font partie de
ceux de la connexion WireGuard, si bien qu'ils sont gardés avec eux : cache
de reconnexion (en mémoire), `wireguard-last.json` (répertoire du compte,
root, `0600`) et `resume.json` (`0600`). `wireguard.reconnect`, la
connexion au démarrage et la reprise après un redémarrage du service
repassent donc par Stealth. `validUntil` est revérifié à chacune de ces
connexions : passé, la réponse est `stealth_entries_expired` sans rien
démarrer, et la connexion au démarrage comme la reprise abandonnent (seul
un client peut demander de nouvelles entrées). `system.forgetAccount`
supprime `wireguard-last.json` et les caches de reconnexion, donc ces
accès ; il ne touche pas au stockage par compte.

L'interface garde ses entrées dans la clé `stealth_cache` du stockage par
compte (`store.json`, 64 Kio au plus) : compte, appareil, emplacement,
version du moteur, configuration WireGuard et réponse de l'API. Elle les
demande par `POST /v1/devices/{id}/stealth` (transports
`vless-reality-raw` et `vless-reality-xhttp`, version du moteur annoncée
par `system.hello`), les réutilise jusqu'à `refresh_after` et les renouvelle
ensuite par le tunnel ouvert. Elle efface ce cache à la déconnexion du
compte (`fuzevpn logout` aussi), à la suppression de cet appareil, quand
l'identité est recréée et après une migration d'emplacement (les entrées
visent l'ancien serveur). Quand toutes les entrées échouent, elle en
redemande une fois ; si les accès sont les mêmes, elle n'en redemande pas
avant `refresh_after`. Si l'API est injoignable alors que l'ordinateur est
en ligne (ou que la connectivité est inconnue sous une protection armée),
elle se connecte avec la configuration et les entrées du cache, tant
qu'elles sont valides (`valid_until`) pour ce compte, cet appareil et cet
emplacement. Une reconnexion après un changement de réseau garde le
transport : si le `reconnect` du service échoue, l'interface refait une
connexion Stealth.

Le réglage « Protocole VPN » ne propose Stealth que si le service annonce
le moteur. Il le propose alors quand Stealth est déjà le choix enregistré
(une note sous le choix dit s'il faut mettre FuzeVPN à jour ou si le mode
n'est pas disponible), sinon quand la version du moteur est acceptée par
l'API et que l'API ouvre le mode au compte (`GET /v1/me/stealth`) ou qu'un
cache valide existe pour cet appareil. En
mode automatique, l'interface essaie WireGuard, puis OpenVPN une fois, puis
Stealth une fois (directement après WireGuard quand l'emplacement ne
propose pas OpenVPN), seulement après un échec de transport (poignée de main
expirée, point d'accès introuvable, OpenVPN sans réponse…) ou une API
injoignable alors que l'ordinateur est en ligne : jamais après une erreur
de compte, d'abonnement ou d'appareil, `captive_portal_suspected`,
`clock_unsynchronized`, `runtime_owned_by_another_user`, un ordinateur hors
ligne ou une annulation. Les diagnostics continuent de dire `wireguard`
pour un tunnel Stealth.

## OpenVPN et DCO

Le service lance `openvpn` (2.5 minimum, 2.6+ pour DCO) avec un profil
généré : UDP4/1194, `remote-cert-tls server`, `verify-x509-name <server_name>
name`, `tls-crypt-v2`, `data-ciphers` reçus de l'API (liste blanche AES-GCM et
ChaCha20-Poly1305), aucune compression, `ifconfig-noexec`, `route-noexec`
et options DNS ou de routes poussées ignorées (le service gère adresses,
routage et DNS). Avant le
lancement il charge `ovpn` (Linux 6.16+) ou `ovpn-dco-v2` (paquet
`openvpn-dco-dkms`) ; OpenVPN 2.6+ utilise alors DCO automatiquement, sinon
le mode TUN classique. `fuzevpn status` indique `openvpn (DCO)` ou
`openvpn (TUN)`.

OpenVPN ne configure rien sur l'interface. Une fois l'état `CONNECTED`
atteint, le service compare les adresses annoncées (IPv4 et, en double pile,
IPv6) à celles de l'activation, puis pose lui-même ces adresses en `/32` et
`/128`, fixe le MTU à 1500 et monte l'interface (le profil fixe `tun-mtu
1500` et ignore un `tun-mtu` poussé, pour que le découpage d'OpenVPN suive le
MTU de l'interface). Le masque, le pair `net30` ou le préfixe IPv6
poussés par le serveur ne deviennent donc jamais une route de la table
principale. Le sous-réseau du VPN (10.8.0.0/24 pour une adresse
d'activation 10.8.0.2/24) est routé comme le réseau annoncé avec une adresse
WireGuard : par la table 26229, avant les règles du réseau local et des
plages exclues, y compris en mode inclusion, sauf s'il chevauche un réseau
local ou une plage exclue. Une adresse hors des blocs privés n'annonce aucun
réseau.
Si IPv6 est désactivé sur l'ordinateur (`disable_ipv6` de `all` ou
`default`, ou pile IPv6 absente), une activation double pile se connecte en
IPv4 seul et la protection continue de bloquer IPv6.

Après un redémarrage interne (`ping-restart`, redémarrage demandé par le
serveur, délai de réponse dépassé), OpenVPN se reconnecte seul avec son
propre délai entre deux essais : il ne s'arrête en attente (`management-hold`)
qu'au premier lancement. Pendant la coupure, l'interface est conservée
(`persist-tun`) et le trafic reste dirigé vers le tunnel. À chaque nouvelle
connexion, le service revérifie les adresses ; si elles correspondent, il
pose de nouveau les adresses, les routes et le DNS, qui ont disparu si
OpenVPN a recréé l'interface parce que les options poussées avaient changé
(sans kill switch, du trafic peut sortir en clair pendant ces quelques
instants, comme dans la fenêtre décrite pour le routage). Sinon, ou si
OpenVPN ne peut plus se reconnecter (certificat refusé, échec de
l'interface, même après une erreur TLS ou une coupure réseau), le service retire le tunnel et garde la protection, comme
quand le processus s'arrête ; l'interface voit alors le tunnel coupé et
relance la connexion. La sortie d'OpenVPN est copiée dans le journal du
service (`journalctl -u fuzevpnd`).

Le contrat du serveur est celui de Windows : CSR ECDSA P-256 sans
extension, rejeu idempotent du même CSR, attente sur
`openvpn_operation_pending`, renouvellement par une clé en attente qui ne
remplace l'active qu'après une connexion réussie, adresses attribuées
vérifiées contre l'activation. Sans identité utilisable pour ce compte et cet
appareil (jamais créée, effacée par `deleteProfile`, endommagée, ou liée à un
autre compte ou appareil), `renewCsr` crée une nouvelle identité, comme
`getOrCreateCsr` : c'est ainsi que l'interface et la commande `fuzevpn`
remplacent une clé en attente dont le certificat a expiré avant d'avoir
servi (`openvpn_renewal_expired`) : `deleteProfile`, puis un seul
renouvellement avec la nouvelle clé, dans la même tentative. Quand le
serveur refuse de renouveler un profil révoqué (`openvpn_profile_revoked`),
`fuzevpn connect` supprime de même l'identité locale et en enrôle une
nouvelle, une fois, comme l'action proposée par l'interface.

## Démarrage, arrêt et connexion au démarrage

Au démarrage, le service nettoie les restes de l'exécution précédente et
réarme un kill switch persisté. Il peut ensuite reconnecter WireGuard pour un
seul compte, sans client :

- la connexion interrompue par un redémarrage du service (mise à jour du
  paquet, `systemctl restart`). À l'arrêt, le service note le tunnel
  WireGuard actif dans `/var/lib/fuzevpn/resume.json` (`0600` : compte,
  configuration sans autre secret que les accès des entrées d'une connexion
  Stealth, options, identifiant de démarrage du noyau). Le démarrage
  suivant le reprend s'il a lieu pendant le même démarrage de l'ordinateur,
  moins de 10 min après l'arrêt, que la connexion au démarrage soit activée
  ou non ; un redémarrage de l'ordinateur l'écarte, tout comme
  `fuzevpnd --recover-network`, pour qu'un démarrage après la récupération
  ne remette pas en place le kill switch que l'administrateur vient de
  retirer. Une reprise interrompue à son tour par un nouvel arrêt est notée
  de nouveau, sauf si un client l'a arrêtée (déconnexion, déconnexion du
  compte), même juste avant l'arrêt. Une connexion OpenVPN
  n'est pas reprise, car sa clé `tls-crypt-v2` n'est jamais écrite sur
  disque : l'interface, si elle est ouverte, se reconnecte par l'API ;
- sinon, la connexion au démarrage (`fuzevpn set autoconnect on`) du compte
  qui l'a activée, avec sa dernière configuration WireGuard
  (`wireguard-last.json`).

Ces connexions n'ont pas d'appelant à autoriser. Le service ne les lance que
pour root ou pour un compte qui existe encore (`/etc/passwd`, puis `getent`
pour les comptes systemd-homed, SSSD ou LDAP), sous le même nom qu'à
l'activation (un uid réattribué à un autre compte ne correspond plus), hors
des comptes système (sous `UID_MIN`, `nobody`), et encore membre du groupe
`fuzevpn` s'il l'était à l'activation. Sinon la connexion au démarrage est
désactivée et le refus journalisé. Seule une preuve certaine désactive : le
`getent` de la glibc répond « introuvable » aussi quand un annuaire est
injoignable (serveur LDAP arrêté, SSSD hors ligne, systemd-homed pas encore
démarré). Un compte absent n'est donc tenu pour supprimé que s'il venait de
`/etc/passwd` à l'activation (le service note d'où il venait), ou si
`/etc/nsswitch.conf` ne cite que des sources locales (`files`, `systemd`
hors des uid de systemd-homed…). Sinon, comme quand les bases de comptes ne
répondent pas, rien n'est lancé ni désactivé. Un kill switch restauré dont
le compte propriétaire est certainement supprimé, selon la même règle sans
mémoire de l'origine, peut être retiré par tout compte autorisé.

Une connexion au démarrage activée par 1.0.0 n'a pas noté de nom : au
premier démarrage de la nouvelle version, elle est liée au compte qui détient
alors l'uid, avec la dernière configuration WireGuard trouvée dans son
répertoire. Même limite que pour les répertoires antérieurs à `owner.json` :
si l'uid a été réattribué sous 1.0.0, le nouveau compte reprend la
connexion de l'ancien. L'administrateur la désactive alors avant la mise à
jour (`sudo fuzevpn set autoconnect off`), en plus de supprimer le
répertoire de cet uid.

Les tentatives continuent jusqu'à ce que l'une réussisse : 10 s après le
premier échec, puis un délai doublé jusqu'à 5 min ; un changement de réseau
ou une sortie de veille lance la suivante aussitôt. Tant que le coffre ne
peut pas vérifier le compte (annuaire pas encore joignable), chaque tour
relit seulement `wireguard-last.json` et attend le suivant ; un
enregistrement absent ou lié à un autre compte FuzeVPN met fin à la
connexion au démarrage, et retire la protection que ses tentatives
précédentes ont pu installer (pas un kill switch restauré). Elles s'arrêtent dès
qu'un client prend la main : une action sur les tunnels de root ou de ce
compte, ou une action sur le VPN commun (préparation, connexion,
déconnexion…) d'un autre compte que les règles de propriété laissent passer.
Une requête refusée pour propriété ne les arrête pas. Cette condition est
vérifiée de nouveau sous le verrou du moteur, juste avant chaque tentative :
une tentative ne défait jamais ce qu'un client vient de faire. Une
configuration invalide, des entrées Stealth expirées
(`stealth_entries_expired`) ou une identité absente arrêtent tout (une
identité illisible parce que le coffre ne peut plus vérifier le compte
n'est pas absente : la connexion attend le compte et réessaie) ; la
protection installée par les tentatives est alors retirée, mais pas un kill
switch restauré. Un ordinateur hors ligne (`network_unavailable`) n'arrête
rien : les tentatives continuent.

`system.forgetAccount`, envoyé à la déconnexion du compte (`fuzevpn logout`,
interface), désactive la connexion au démarrage de l'appelant, supprime son
`wireguard-last.json` et ses caches de reconnexion (et donc les accès
Stealth qu'ils contiennent). Il ne touche ni à la protection, ni au tunnel
en cours, ni aux clés du stockage par compte, ni aux données d'un autre
compte : `stealth_cache` est effacé par le client (l'interface, ou
`fuzevpn logout` avec `current_device_id`).

À l'arrêt (`SIGTERM`), le service arrête ses surveillances et refuse toute
nouvelle opération, puis retire tunnels, routes et DNS (un kill switch armé
reste, en phase `prepared`). Il attend enfin ses tâches de fond, qui
abandonnent sans rien réinstaller.

## Différences avec Windows

| Sujet | Linux |
| --- | --- |
| Mises à jour | Paquets APT/DNF ; le panneau de mise à jour intégré est masqué |
| Rapports de diagnostic | Non envoyés : l'API n'accepte pas encore `platform=linux`. La page Aide mène à l'assistance ; `fuzevpn diagnostics` affiche les faits locaux (`system.localDiagnostics`). L'interface ne lie pas de session de diagnostic : le runner n'a pas de gestionnaire pour les canaux Windows `com.fuzevpn/windows_diagnostics` et `fuzevpn/diagnostics_store` |
| Journal de diagnostic | `$XDG_STATE_HOME/fuzevpn/diagnostic.log` (ou `~/.local/state/…`) : dossier ramené à `0700`, journal et `diagnostic.log.previous` à `0600` avant toute écriture ; une ligne qui ne peut pas être protégée n'est pas écrite |
| Connexion navigateur | Utilise le client public `fuzevpn-windows` (seul client desktop enregistré par l'API) ; la page Web peut donc mentionner Windows. L'URL d'autorisation (state, défi PKCE) est lisible par tous dans `/proc/<pid>/cmdline` du navigateur : le rappel sur `127.0.0.1` n'est accepté que d'un socket du compte de l'interface (propriétaire lu dans `/proc/net/tcp` et `tcp6`), les autres sont refusés sans consommer la tentative ; `fuzevpn login` applique le même contrôle |
| Session partagée avec `fuzevpn` | `fuzevpn login` écrit la même session par compte Unix. Avant un appel de compte, un jeton enregistré différent de celui du profil chargé est vérifié par `/me` : le même compte continue, un autre compte remplace le profil et ses appareils sans effacer sa session. Avant chaque connexion, l'interface lie l'identité du service au compte affiché (`prepareIdentityForAccount`), comme la commande |
| Déconnexion du compte | Une fois la session effacée, appelle aussi `system.forgetAccount` : le service oublie la connexion au démarrage de ce compte, sa dernière configuration WireGuard et ses données de reconnexion (un service plus ancien répond `not_implemented`, ignoré) |
| Mode Stealth | Linux seulement pour l'instant : le moteur est dans `fuzevpnd`. Sous Windows, l'interface ne trouve pas de moteur et ne propose pas le choix, et la connectivité vaut « inconnue » (messages inchangés) |
| Proxy | L'API est toujours jointe directement aux adresses résolues par le service : `http_proxy`/`https_proxy` sont ignorés |
| Textes | « Windows » est remplacé par « Linux » à l'affichage (`PlatformFeatures.adaptWording`). Les codes du service ont des textes Linux : `permission_denied` (groupe `fuzevpn` ou session locale active, y compris pour le stockage), `broker_unavailable` (`systemctl start fuzevpnd`, puis `fuzevpnd --recover-network`), OpenVPN absent (paquet `openvpn` 2.5+) ; le texte de `broker_unavailable` vaut aussi en cours de session (surveillance du tunnel, déconnexion restée sans réponse). `tunnel_handshake_timeout` (sous kill switch ; une protection partielle garde son texte, qui dit ce qui n'est pas bloqué), `captive_portal_suspected` et `clock_unsynchronized` ont un message propre, tout comme une protection dont la suppression est en attente (`releasePending`) ; un échec réseau ou TLS vers l'API pendant l'enrôlement l'indique (horloge fausse comprise) sans repli automatique vers OpenVPN, et, sous une protection retenue, l'interface demande une fois au service de sonder un portail captif (`resolveApiAddresses` avec `apiUnreachable: true`) pour donner le conseil du portail s'il en suggère un. Après un échec de transport vers l'API (démarrage, connexion au compte, emplacements, appareils, abonnement, filtre DNS, enrôlement, migration), l'interface demande une fois `system.connectivity` : hors ligne (ou `network_unavailable`), elle dit que l'ordinateur n'est pas connecté à Internet (cartes « Hors ligne » des emplacements et des appareils) ; en ligne, que le service FuzeVPN est injoignable et peut-être bloqué sur ce réseau, avec la suggestion d'essayer Stealth quand il est proposé ; une réponse inconnue garde les messages existants. La protection d'un autre compte qui n'a plus de session active (`ownerAway`) est présentée comme telle et « Déconnecter » (fenêtre, menu de la barre système, dialogue de sortie) la lève, sur les deux protocoles ; tant que ce compte a une session, l'interface n'offre rien et indique `sudo fuzevpn disconnect` |
| Mode portable | Inexistant : le service systemd joue le rôle du service Windows installé |
| Barre système | Icône AppIndicator (KDE, Xfce, Cinnamon, MATE, Ubuntu…), menu au clic, sans info-bulle. L'icône a un identifiant stable (`com.fuzevpn.FuzeVPN`) et le titre « FuzeVPN », pour que l'hôte garde les réglages de l'utilisateur d'un lancement à l'autre ; le menu n'est renvoyé que lorsque son contenu change. Un hôte StatusNotifier n'est compté que si le watcher en déclare un enregistré (`IsStatusNotifierHostRegistered`). Sans hôte (GNOME sans extension, widget Barre système retiré), la fermeture de la fenêtre ouvre la confirmation de sortie au lieu de la masquer, et un lancement `--minimized` affiche la fenêtre si aucun hôte n'est apparu quelques secondes après la première image (le temps que le panneau charge sa Barre système à l'ouverture de session) ; si l'hôte ou le watcher disparaît alors que la fenêtre est masquée, elle est réaffichée après quelques secondes. Relancer l'application rouvre la fenêtre existante |
| Lancement à l'ouverture de session | Entrée XDG `~/.config/autostart/com.fuzevpn.FuzeVPN.desktop`. L'option n'est affichée active que si l'entrée lance `fuzevpn-gui` et n'a été désactivée ni par `Hidden=true` ni par `X-GNOME-Autostart-enabled=false` (réglages de session du bureau) ; la réactiver réécrit l'entrée |
