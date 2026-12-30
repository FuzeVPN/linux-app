# Architecture

## Composants

| Composant | Source | Rôle | Droits |
| --- | --- | --- | --- |
| Interface `fuzevpn-gui` | `lib/`, `linux/` | Flutter (GTK 3), partagée avec Windows : compte, emplacements, appareils, réglages, 70 langues | Utilisateur |
| Commande `fuzevpn` | `daemon/cmd/fuzevpn`, `daemon/internal/cli`, `daemon/internal/api` | Mêmes parcours depuis un terminal | Utilisateur |
| Service `fuzevpnd` | `daemon/cmd/fuzevpnd`, `daemon/internal/...` | Tunnels, kill switch, routage, DNS, identités VPN, stockage par compte | root (systemd) |
| `fuzevpnd-early-boot` | même binaire, `--early-boot` | Réarme le kill switch avant le réseau au démarrage | root, unité oneshot |
| OpenVPN | paquet `openvpn` de la distribution | Transport OpenVPN, lancé par le service ; DCO par le module noyau | compte système `fuzevpn-openvpn` avec `CAP_NET_ADMIN` seule, enfant du service (root seulement si ce compte manque : voir [Confinement d'OpenVPN](#confinement-dopenvpn)) |
| Moteur AmneziaWG | `github.com/amnezia-vpn/amneziawg-go/v3`, `daemon/internal/wg/amnezia_linux.go` | amneziawg-go 3.1.20260814 en espace utilisateur, lié dans le service seulement : tunnel WireGuard AmneziaWG (voir [AmneziaWG](#amneziawg)) | root, dans le processus du service |
| Moteur Stealth | `third_party/xray-core`, `daemon/internal/stealth` | Xray-core corrigé, lié dans le service seulement : enveloppe WireGuard pour le mode Stealth (voir [Mode furtif](#mode-furtif-stealth)) | root, dans le processus du service |

L'interface et la commande appellent l'API FuzeVPN avec la session du
compte. Le service n'appelle jamais l'API avec cette session : il reçoit
seulement la configuration de tunnel (clé publique du serveur, adresses,
certificat et, pour Stealth, les entrées, pour AmneziaWG, le profil), comme
le moteur Windows.

La commande partage la session de l'interface (même enregistrement
`renewable_session` du stockage par compte) et suit le même contrat de
renouvellement : un jeton d'accès qui expire dans les cinq minutes, ou que
l'API vient de refuser, est renouvelé avec le jeton de rafraîchissement ; la
requête (route, jeton présenté, identifiant) est enregistrée avant l'envoi et,
tant qu'elle reste sans réponse, seule cette même requête est renvoyée. Un
échec temporaire garde la session au lieu de renvoyer vers `fuzevpn login`.

La commande relit l'enregistrement quand la réponse arrive : s'il ne contient
plus la requête envoyée (déconnexion ou nouvelle connexion entre-temps), elle
n'écrit et n'efface rien, et s'arrête en demandant de relancer la commande,
sauf si un autre client y a rangé le résultat de cette même rotation ou si, la
requête étant refusée, une session plus récente s'y trouve. Une requête que
l'API a refusée n'est renvoyée qu'avec un jeton du même compte : celui que la
commande vient de renouveler ou, pour un jeton rangé par un autre client,
celui dont `GET /v1/me` donne le même compte. Une commande qui n'a pas lu le
compte, comme `fuzevpn devices remove`, s'arrête dans ce cas. Si c'est la
lecture du compte elle-même qui est refusée, au début de `fuzevpn connect` ou
de `fuzevpn account`, rien n'a encore été fait pour un compte : elle est refaite
une fois avec la session rangée entre-temps, dont le compte devient celui de la
commande. Le coffre n'a pas d'écriture conditionnelle pour cet enregistrement :
un changement fait entre cette relecture et l'écriture qui la suit n'est pas
vu, comme dans l'interface.

L'échéance se lit sur l'horloge locale, sauf pour une paire que cette horloge
dit déjà échue au moment où la réponse à une requête neuve la livre (horloge
en avance sur celle du serveur, ou durée de vie inférieure à la marge) :
celle-là n'est plus renouvelée par l'horloge, ni par l'interface tant qu'elle
tourne, ni par la commande pendant son exécution, et seul le refus de l'API la
renouvelle. Sans cela chaque appel ferait une rotation de plus, et chaque
rotation retire le jeton que portent les requêtes encore en vol. L'interface
note l'événement `session_clock_ahead` dans son journal de diagnostic, garde
les jetons d'accès remplacés pendant son exécution (les seize derniers) et
rejoue une fois, avec le jeton courant, la requête refusée qui portait l'un
d'eux. Cette règle vaut par processus : une paire lue dans le stockage, donc
reçue par un autre processus, est encore jugée sur l'horloge.

`fuzevpn logout` demande l'arrêt du VPN puis l'oubli des données de connexion
du compte par le service (`system.forgetAccount`). L'arrêt demandé est
`wireguard.disconnectAll` avec `ownOnly: true` : le service refuse
d'arrêter le VPN d'un autre compte, même pour root ou quand son propriétaire
est absent, et la commande affiche « The VPN of another account remains in
place. ». Avec un service dont `system.hello` n'annonce pas
`disconnectOwnOnly`, la commande lit d'abord `system.status` et n'envoie
aucun arrêt si la protection appartient à un autre compte ; root, à qui cet
état n'est pas indiqué, laisse toute protection et tout tunnel en place et
demande de redémarrer le service. La commande termine ensuite
la session renouvelable côté serveur et efface les données locales. Une
session classique n'existe que localement. À l'inverse, `fuzevpn login`
enregistre d'abord la nouvelle session, retire l'ancienne du coffre, puis
seulement la termine côté serveur : un coffre qui refuse l'écriture laisse
l'ancienne session utilisable. Chaque suppression est tentée même si une autre
échoue. La CLI distingue les échecs de sortie du compte, de nettoyage et
d'arrêt du VPN. Comme `fuzevpn disconnect`, elle vérifie l'état final du
tunnel et de la protection pendant cinq secondes au maximum. Une connexion
entre-temps établie par un autre client ne déclenche aucune nouvelle demande
d'arrêt lors de cette vérification.

Après une connexion au compte, `fuzevpn login` compare la liaison
`current_device_id` à la liste des appareils de ce compte. Si une liste lue
avec succès ne contient pas l'appareil, la commande inscrit le `user_id` du
compte dans `device_removed`, retire la liaison par `compareAndSet`, efface
`amneziawg_profile` et `stealth_cache`, puis indique que `fuzevpn connect`
ajoutera l'ordinateur au compte. `device_removed` interdit à tout client
d'inscrire l'ordinateur dans ce compte sans demande de l'utilisateur. Une
liste illisible ne change rien, et la commande réussit dans tous les cas.
`fuzevpn connect` fait les mêmes écritures pour un appareil absent de la
liste, puis inscrit de nouveau l'ordinateur et efface `device_removed`. S'il
s'arrête avant, aucun client n'inscrit l'ordinateur de lui-même.

Dans l'interface Linux, la déconnexion du compte et le retrait de cet
ordinateur n'arrêtent que le VPN de ce compte Unix. L'interface envoie une
seule fois `wireguard.disconnectAll` avec `ownOnly`. Si une connexion est en
cours, elle l'envoie avant la fin de cette tentative, comme avec le bouton
Déconnecter, puis relit l'état. Le VPN d'un autre compte reste en place et
l'action continue. Un service qui n'annonce pas `disconnectOwnOnly` dans
`system.hello` ignorerait cette limite : l'interface lit d'abord
`system.status` et n'envoie rien si la protection appartient à un autre
compte. Un tel service laisse aussi root arrêter le VPN de tous les comptes,
sans lui dire à qui il est. Une fenêtre lancée par root n'envoie donc rien
non plus si une protection ou un tunnel est en place, ou si l'état est
illisible.

Une connexion demandée sans session valide attend la connexion au compte,
puis reprend. Elle ne reprend pas si l'utilisateur a arrêté le VPN depuis,
dans la fenêtre ou ailleurs, ni si un autre client a ouvert un tunnel. Sous
kill switch, l'interface Linux accepte la connexion au compte par adresse
e-mail, car le service la laisse joindre l'API. Elle ouvre alors seulement la
session : la protection reste en place et « Réessayer » relance la connexion
VPN. Le navigateur est bloqué : par cette voie, il faut d'abord arrêter le
VPN.

Dans l'interface Linux, la confirmation de déconnexion du compte signale
immédiatement l'arrêt demandé à la fenêtre et à l'icône de notification.
Après l'arrêt du VPN, l'interface attend la fin de toute rotation en cours
puis lance la révocation de la session sur une nouvelle connexion HTTP.
Une connexion ouverte par le panneau du compte peut en effet dépendre du
tunnel qui vient de disparaître. L'effacement local, `system.forgetAccount`
et le retour au formulaire de connexion peuvent se terminer sans attendre
la réponse du serveur. Cette réponse ne modifie jamais la session suivante.
L'interface vérifie que la session lue est celle du dialogue, ou le résultat
d'une rotation qu'elle a effectuée. Elle interrompt la déconnexion si elle
constate un remplacement par la CLI. La dernière lecture et les suppressions
dans le coffre restent des opérations distinctes.

Après une erreur transitoire, la CLI peut refaire deux tentatives pour les
lectures de compte, d'abonnement, d'emplacements et d'appareils ainsi que pour
l'inscription idempotente et la demande de profil WireGuard. Un échec
temporaire du résolveur (délai dépassé, serveur DNS en erreur) et une réponse
coupée pendant sa lecture en font partie ; un nom inexistant n'en fait pas
partie. Ces reprises partagent une échéance de huit secondes à partir du
premier envoi. Si l'API a refusé un envoi (502, 503) et que les suivants
restent sans réponse, c'est ce refus qui est affiché, et non une API
injoignable. L'envoi initial et l'unique répétition après renouvellement sur
HTTP 401 gardent leur délai habituel. Le renouvellement ne réinitialise pas le
nombre de reprises. Pendant une connexion, la CLI vérifie avant de réessayer
que l'appareil n'a pas changé et qu'aucun arrêt n'a été demandé. Un changement
d'emplacement n'est demandé qu'une fois. Son avancement est relu toutes les
deux secondes pendant une minute au maximum, et une lecture qui échoue pour
une cause temporaire est refaite dans ce délai.

Le client HTTP de la commande ne suit aucune
redirection, ne se connecte qu'à l'hôte de l'API, refuse une session de forme
invalide et retire les caractères de contrôle des textes de l'API avant de
les afficher. Tout message d'erreur passe par le même filtre et s'arrête à
400 caractères. Un certificat refusé donne une phrase fixe selon sa cause
(nom, autorité inconnue, dates, autre défaut), jamais le texte de l'erreur
TLS, qui recopie des champs du certificat présenté : qui intercepte la
connexion à l'API n'écrit rien de son choix dans le terminal. La connexion
par navigateur revient sur `127.0.0.1` de la
machine qui exécute la commande : en SSH ou sans session graphique, la
commande n'ouvre pas de navigateur et indique le tunnel `ssh -L` ou
`fuzevpn login --email`. Comme dans l'interface, ce retour n'est accepté que
d'un socket du compte qui exécute la commande (propriétaire lu dans
`/proc/net/tcp` et `tcp6`) : l'URL d'autorisation, que `xdg-open` reçoit en
argument, est lisible par tous les comptes, et un autre compte est refusé
sans mettre fin à la tentative. Seul un socket encore ouvert (`ESTABLISHED`)
désigne son compte : le noyau attribue à root un socket déjà fermé. Quand un
retour refusé portait le bon `state`, la commande l'explique une fois dans
le terminal ; c'est le cas de `sudo fuzevpn login`, où le navigateur
appartient à un autre compte. Une fois le résultat reçu, la commande laisse
une seconde au maximum à la page de fin pour atteindre le navigateur.

Avant de demander quoi que ce soit, `fuzevpn login` vérifie que le service
répond et accepte ce compte, sans quoi la session obtenue ne pourrait pas
être enregistrée. Une protection posée sans tunnel connecté (kill switch ou
protection DNS) coupe le DNS du navigateur : la connexion par navigateur est
alors refusée aussitôt, avec `fuzevpn disconnect` et `fuzevpn login --email`
comme solutions. En SSH ou sans session graphique, où le navigateur peut
être sur un autre ordinateur, la commande l'indique et continue. La protection
WebRTC seule, hors mode inclusion, coupe aussi ce DNS en bloquant UDP, sauf
vers un résolveur situé dans une plage laissée hors du VPN (réseau local
autorisé, par exemple). `system.status` ne donne pas ces plages : la commande
cite les deux mêmes solutions et continue. L'invite du mot de passe ne
s'affiche que dans un terminal ; sans terminal, le mot de passe est lu sur
l'entrée standard, et une entrée vide est signalée comme telle.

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
| `wireguard` | `resolveApiAddresses`, `prepareConnection`, `getPublicKeyForPreparation`, `getOrCreatePublicKey`, `prepareIdentityForAccount`, `recreateIdentityForAccount`, `connect`, `connectStealth` (voir [Mode furtif](#mode-furtif-stealth)), `getOrCreateAmneziaWGPublicKey`, `recreateAmneziaWGIdentity`, `resetAmneziaWGIdentity`, `connectAmneziaWG` (voir [AmneziaWG](#amneziawg)), `reconnect`, `disconnect`, `disconnectAll`, `suspendForMigration`, `resetIdentity`, `isConnected`, `isNetworkProtectionActive`, `networkProtectionStatus`, `trafficStatistics`, `tunnelTransport` (lecture, ouverte à tous), `updateStealthEntries` (voir [Mode furtif](#mode-furtif-stealth)), `deviceMoved` (voir [Emplacement et appareil d'une connexion gardée](#emplacement-et-appareil-dune-connexion-gardée)) |
| `openvpn` | `resolveApiAddresses`, `isAvailable`, `prepareConnection`, `getOrCreateCsr`, `renewCsr`, `importAndConnect`, `reconnect`, `disconnect`, `suspendForMigration`, `deleteProfile`, statuts et compteurs |
| `store` | `read`, `write`, `delete` sur une liste fermée de clés. `compareAndSet` pour `split_tunnel_settings`, `security_settings`, `current_device_id` et `selected_location` |
| `system` | `hello`, `status`, `waitEvent` (réseau, sortie de veille, préparation et état du tunnel), `setAutoConnect`, `forgetAccount`, `automaticNetwork` ([choix du protocole](#choix-du-protocole)), `localDiagnostics`, `connectivity` (lecture ouverte à tous, voir la protection réseau) |

La version du protocole reste à 1. Un service ancien répond
`not_implemented` pour une méthode inconnue. Selon la méthode, les clients
masquent une option, indiquent une connectivité inconnue ou utilisent les
deux appels d'arrêt antérieurs. Si le service ne connaît pas
`store.compareAndSet`, ils renoncent à l'écriture conditionnelle.
Mettez à jour le service, la CLI et l'interface ensemble pour disposer
du suivi des tentatives et des écritures conditionnelles.

Un seul service tourne à la fois : chaque mode de `fuzevpnd`, y compris
`--recover-network` et `--early-boot`, prend un verrou exclusif sur
`/var/lib/fuzevpn/fuzevpnd.lock` et refuse de démarrer s'il est tenu (une
seconde instance supprimerait les tunnels et le socket de la première). Au
démarrage, un socket laissé par un plantage n'est remplacé que si la
connexion y est refusée ; à l'arrêt, le service ne supprime le chemin que
s'il désigne encore son propre socket, et une connexion qui n'a pas encore
envoyé sa requête est fermée aussitôt (`broker_unavailable`) au lieu de le
retarder. Une erreur interne (panique) dans le
traitement d'une requête est renvoyée comme `internal_error` sans arrêter le
service ; il en va de même pour le chien de garde et les surveillances du
réseau et de la veille, qui reprennent au tour suivant, et pour la
surveillance d'OpenVPN et les tâches de fond. Une panique de la connexion au
démarrage met fin à celle-ci, pas au service, qui sinon la relancerait et
s'arrêterait de nouveau à chaque démarrage. Le verrou du moteur et celui du
pare-feu sont relâchés par `defer`, comme celui de l'état pendant la
construction des règles : une panique rattrapée ne laisse pas le service
bloqué.

Quand `/var/lib/fuzevpn` est sur un système de fichiers en lecture seule
(erreur disque, racine non remontée en écriture), le verrou est pris sur le
fichier existant, sans rien écrire. S'il n'existe pas, aucune instance ne le
tient : `--early-boot` et `--recover-network` continuent sans lui, et le
service refuse de démarrer. Un kill switch armé est donc installé au
démarrage, et retiré par la récupération ; celle-ci sort alors en erreur en
nommant l'enregistrement qu'elle n'a pas pu effacer, que le démarrage suivant
réappliquerait.

Ce verrou est un fichier de la racine où tourne le processus, alors que les
interfaces, les routes et les tables appartiennent à l'espace de noms
réseau, qu'un chroot partage avec le système en marche. Lancé depuis une
autre racine (chroot, `dpkg --root`, `dnf --installroot`, construction
d'image), `fuzevpnd` agirait donc sur le réseau du système en marche sans
voir le verrou de son service. Il compare sa racine à celle du processus 1
(`/proc/1/root`, comme systemd pour reconnaître un chroot ; un `/proc` absent
vaut une autre racine). Depuis une autre racine, `--recover-network` laisse
le réseau tel quel et efface seulement `protection.json`, `resume.json` et
les fichiers temporaires de cette racine, et `--early-boot` n'installe rien. Quand la comparaison est
impossible (racine du processus 1 illisible), les deux modes agissent comme
sur le système en marche, et `--early-boot` applique aussi le blocage sans
`/proc` : un kill switch armé n'est jamais écarté sur un doute. Un conteneur
qui partage le réseau de l'hôte avec son propre processus 1 n'est pas un
chroot et n'est pas reconnu.

`system.setAutoConnect` exige un booléen `enabled`. Une valeur absente,
nulle ou d'un autre type donne `invalid_argument` sans modifier le réglage
ni arrêter une tentative en cours. L'activation vérifie la configuration
enregistrée et l'identité du compte comme au démarrage. Une configuration
incomplète, une identité absente ou liée à un autre compte, un appareil qui a
[changé ou quitté l'emplacement](#emplacement-et-appareil-dune-connexion-gardée)
de cette configuration donnent `autoconnect_unavailable` et laissent le
réglage précédent en place. Il reste aussi en place quand le compte ne peut pas
être accepté ou vérifié au démarrage : compte système (uid inférieur à
`UID_MIN`), annuaire (LDAP, SSSD) qui ne répond pas, coffre qui ne peut pas
vérifier le compte ou relire l'appareil et l'emplacement. La réponse est alors
`autoconnect_account_unavailable`, et se connecter une fois avec WireGuard n'y
change rien.
Si la dernière configuration WireGuard
utilise Stealth et que ses entrées sont déjà expirées ou inutilisables,
l'activation échoue avec `autoconnect_stealth_unavailable`. Il faut d'abord se
reconnecter dans l'application. La désactivation reste possible. Elle
interrompt aussitôt la tentative en cours et retire la protection que les
tentatives ont armée ; un kill switch qui était là avant elles reste. Il en va
de même des tentatives d'un autre compte quand root active le réglage pour
lui-même. Un
compte autre que root qui modifie le réglage d'un autre compte reçoit
`autoconnect_owned_by_another_user`.

À la première installation, l'absence de `settings.json` donne
`autoConnect: false` dans `system.status`. Un fichier illisible ou un
échec de décodage donne `autoConnect: null`. Les autres champs restent
disponibles. Le service refuse alors d'écraser les réglages : une demande de
modification donne `storage_failure`, dont le message indique la commande qui
les remet à zéro. Seul root peut le faire, en désactivant la connexion au
démarrage (`sudo fuzevpn set autoconnect off`) : le fichier est mis de côté
(`settings.json.damaged-<date>`, `0600`, seule la dernière copie est gardée) et
un nouveau est écrit. Un contenu qui ne se décode pas ne connecte personne et
n'empêche pas un compte de se déconnecter de FuzeVPN
(`system.forgetAccount`). `autoConnectReady`
accompagne une connexion au démarrage activée par l'appelant, et vaut `null`
sinon : `false` quand elle ne tenterait rien au prochain démarrage de
l'ordinateur (configuration absente, illisible, d'une autre identité, d'un
autre appareil ou d'un emplacement quitté, entrées Stealth expirées). Pour
répondre aussitôt, `system.status` n'interroge jamais `getent` : il cherche le
compte dans `/etc/passwd`, puis dans la dernière réponse reçue. Sans aucune
réponse, `autoConnectReady` vaut `true`.

Deux autres champs, toujours présents, disent à un client qui s'ouvre s'il
doit agir. Ils sont faux sans protection en place, ou sous celle d'un autre
compte.

- `preparing` : un autre processus que l'appelant prépare une connexion. Le
  dernier `prepareConnection` est encore valable (ni connexion réussie, ni
  arrêt, ni préparation plus récente) et le processus qui l'a envoyé existe
  toujours (même pid, même heure de démarrage, même uid). Le champ reste vrai
  entre deux requêtes de ce processus, pendant sa connexion, d'un protocole à
  l'autre et après son `suspendForMigration` ; il devient faux quand le
  processus se termine, même si la protection reste. Il le devient aussi
  quand ce processus n'envoie plus rien pour sa connexion pendant 75 s :
  l'interface reste ouverte après une connexion qui a échoué. Comptent les
  appels qui préparent, déplacent, enregistrent ou connectent l'appareil, et
  la vérification de la génération (`generationOnly`), pas les autres lectures
  de l'état. L'appel suivant de la même tentative le rend de nouveau vrai ;
  cette pause ne change ni la génération ni le droit de suspendre.
- `resumable` : aucun tunnel n'est connecté, et un `reconnect` de l'appelant
  sur le protocole de la protection rejouerait la connexion qu'il veut encore :
  la même vérification que `reconnect` l'accepte (compte, clés, appareil,
  emplacement, entrées Stealth), et sa ville est celle de `selected_location`,
  quand les deux sont connues. Tant que le compte n'est pas vérifié, seules
  comptent les configurations gardées en mémoire.

`system.waitEvent` attend au plus 55 s et répond
`{"event":"…","seq":N,"epoch":"…"}` (`none` à l'échéance, avec le dernier
numéro). Les événements sont numérotés à partir de 1 et le service conserve
les 32 derniers, séparément pour chaque compte : un événement réservé à un
autre compte ne change ni le numéro ni l'historique de l'appelant. L'identifiant `epoch` change à chaque démarrage du service.
Un client qui renvoie `{"after":N,"epoch":"…"}` reçoit aussitôt le plus
ancien événement conservé publié après N, même s'il n'attendait pas au
moment de sa publication. À jour, il attend l'événement suivant.

L'interface ajoute `"sync":true` à chaque appel. Le service répond
immédiatement `none` avec le numéro et l'identifiant courants si `after`
est absent, si `epoch` a changé ou si `after` dépasse le dernier numéro.
L'interface peut ainsi relire l'état puis recevoir les changements
survenus pendant cette lecture. Si plus de 32 événements se sont écoulés,
le premier numéro renvoyé révèle le trou dans l'historique. Sans `sync`,
un client sans position connue attend l'événement suivant comme auparavant.

Avec `sync`, chaque réponse contient aussi `own`. Ce booléen vaut `true`
quand le compte et le processus à l'origine de l'événement sont ceux de
l'appelant (même uid et même pid strictement positif). Le service ne
transmet aucun de ces deux identifiants. Une réponse `none` et les
événements que le service produit de lui-même portent `"own":false`.

Une préparation réussie (`prepareConnection`) publie `statusChanged`,
même si l'enrôlement qui suit échoue. Le service annonce par
`tunnelConnected` la connexion d'un client et celle du démarrage de
l'ordinateur, et par `tunnelDisconnected` la déconnexion explicite qui libère
la protection. La reprise d'une connexion, après un redémarrage du service ou
la perte du tunnel, rétablit celle que les clients connaissent déjà : elle est
annoncée par `statusChanged`. `statusChanged` annonce aussi un tunnel qui cesse
de porter le trafic ou qui le porte de nouveau sans commande d'un client
(voir [État du tunnel](#état-du-tunnel)), une tentative de connexion d'un
client qui se termine sans connexion, la fin sans connexion des tentatives que
le service fait de lui-même (`reconnecting` est alors déjà faux dans l'état)
et, à la passe du watchdog qui suit, donc en 5 s au plus, la fin d'un
processus qui préparait une connexion ou celle de sa tentative (`preparing`).
Une sortie de veille donne `systemResumed`.
Un changement de réseau (`networkAvailable`) est une interface physique
qui passe à l'état actif ou qui reçoit une nouvelle adresse globale
préférée. Est physique l'interface d'un périphérique de l'ordinateur
(Ethernet, Wi-Fi, modem), ainsi que celle qui porte la route par défaut de
la table principale, quel que soit son type : pont d'un hôte de machines
virtuelles, agrégat, VLAN, PPP. Les tunnels, ceux des autres VPN compris, et
les autres interfaces virtuelles ne comptent pas. Les adresses IPv6
temporaires de confidentialité, que le noyau renouvelle sur le même réseau,
et celles encore en détection de doublon ne comptent pas non plus. Le
service relit le réseau 2 s après le dernier événement d'interface ou
d'adresse, et 5 s au plus après le premier si les événements ne cessent
pas. Une lecture interrompue par un changement simultané est refaite ; si
elle échoue encore, le dernier état connu reste la référence. Un réseau
revenu pendant une interruption de cette surveillance est annoncé à sa
reprise.

Les connexions que lance l'interface (`connect`, `connectStealth`,
`connectAmneziaWG`, `importAndConnect`, `reconnect`) portent `"detach": true` : le service les
mène à terme même si l'interface se ferme entre-temps, alors que la
fermeture du socket annule sinon la requête. Quitter l'interface pendant « connexion en cours » laisse
donc la connexion aboutir, comme l'annonce le dialogue de sortie. Une
déconnexion, l'annulation par le même compte et l'arrêt du service
l'interrompent toujours. La commande `fuzevpn` n'envoie pas ce drapeau :
Ctrl+C annule sa connexion. Une connexion interrompue pendant qu'elle est en
cours, quel que soit le protocole et ce qu'elle attendait (nom du serveur,
poignée de main, OpenVPN), défait ce qu'elle a commencé et répond
`operation_cancelled`, ou `service_stopping` quand le service s'arrête, et
non une panne du serveur ou de l'interface.

L'annulation atteint aussi les connexions qui attendent encore le verrou du
moteur derrière une autre opération. Une déconnexion marque celles du même
compte, toutes pour root, et celles d'un propriétaire absent ; une requête qui
efface l'identité ou le profil de l'appelant (`resetIdentity`,
`resetAmneziaWGIdentity`, `deleteProfile`) et un arrêt limité à un compte ne
marquent que celles de ce compte, même pour root. Chacune est alors
refusée dès qu'elle obtient le verrou (`operation_cancelled`), avant d'avoir
arrêté ou modifié quoi que ce soit, au lieu de s'exécuter en entier avant le
tour de la déconnexion. Une connexion non détachée dont le client est parti
pendant cette attente est refusée de la même façon. Une connexion demandée
après la déconnexion n'est pas concernée.

Avant les lectures des préférences locales, `fuzevpn connect` lit la génération
du service avec `system.status` et `"trackStop":true`. L'option supplémentaire
`"generationOnly":true` limite la réponse à `{"stopGeneration":"…"}`.
La première demande de `prepareConnection` transmet cette valeur avec
`"newAttempt":true` et `"trackStop":true`. Le service vérifie la génération
et renvoie celle de la nouvelle tentative. La CLI l'utilise jusqu'à
`wireguard.connect` ou, pour un choix explicite d'OpenVPN,
`openvpn.importAndConnect`.

Un arrêt effectif, une nouvelle préparation indépendante, une activation
réussie demandée par un client ou un redémarrage du service invalident la
génération précédente. Une connexion que le service rétablit de lui-même la
laisse valable. La génération est celle du compte appelant : l'arrêt limité à
un autre compte ne la change pas, l'arrêt général la change pour tous.
Le service vérifie la valeur reçue à la réception puis sous le verrou du
moteur. Une valeur périmée donne `operation_cancelled` et termine la
commande sans repli. Une suspension de migration nécessite une préparation
encore valide du même client pour le protocole concerné. Sans génération
fournie par le service, le client ne peut pas suivre les arrêts entre appels.

Lors d'un changement de serveur dans la fenêtre, la demande de reconnexion
garde sa génération pendant le suivi de la migration. Celle-ci est vérifiée
avant l'envoi du déplacement, y compris si l'API renouvelle la session.
Une fois le déplacement accepté, la fenêtre suit l'appareil même si un
arrêt, une autre connexion ou un changement de protocole annule la reprise.
Si le service ne fournit pas de génération, la reconnexion différée reste
manuelle.

Le marqueur local de migration conserve la sélection enregistrée au moment
de l'acceptation et, après un HTTP 429, la date de prochaine consultation
autorisée avec la durée annoncée. Relue plus tard, l'attente ne dépasse
jamais cette durée, même si l'horloge a reculé. Cette échéance s'applique au bouton d'actualisation et au suivi
automatique. Quand elle dépasse les deux minutes de suivi, la fenêtre se
met en pause et attend une actualisation manuelle ou le retour du réseau.
Une fenêtre rouverte pendant le déplacement reprend ce marqueur, s'il
concerne ce compte et cet appareil, avant toute autre demande : la
connexion demandée ensuite attend la fin du déplacement. Au retour de l'état `ready`, la fenêtre vérifie l'emplacement
réel de l'appareil et relit les préférences partagées. L'écriture de
`selected_location` utilise `store.compareAndSet` pour respecter une
sélection plus récente de la CLI. Une ancienne version du service sans
écriture conditionnelle conserve la sélection existante. Quand l'API ne
connaît plus le déplacement (404), la fenêtre efface le marqueur et garde
le serveur choisi. Elle ne connecte rien, et la connexion suivante demande
de nouveau ce serveur.

La CLI suit aussi la liaison locale `current_device_id`. Après une attente,
elle la vérifie avant de remplacer une identité, de révoquer un profil ou
d'activer un tunnel. Elle transmet `expectedDeviceId` au service pour ces
modifications locales. Une chaîne vide désigne une première inscription.
Les modifications de la liaison utilisent `store.compareAndSet`. Si le
service ne sait pas conditionner cette écriture, la CLI demande de le
mettre à jour. Une révocation déjà transmise à l'API peut aboutir même si
la commande a été annulée entre-temps. Elle ne déclenche alors aucune
suppression locale ni nouvelle inscription de la part de cette commande.
Un arrêt est cherché avant un changement d'appareil : la commande annonce
une annulation dans le premier cas, et dans le second (`device_changed`)
demande d'être relancée.

Avant chaque requête qui place l'appareil à un emplacement (inscription,
réinscription et migration), la CLI transmet cet emplacement au service par
`wireguard.deviceMoved`. Seule la réponse `operation_cancelled` empêche la
requête. Si l'API refuse sans ambiguïté, par une réponse 4xx ou 503 complète
qui n'indique pas une autre migration, la CLI transmet de nouveau
l'emplacement donné par la liste des appareils. Après une réponse perdue,
une erreur du serveur sans cause précise (`server_error`, `internal_error`
ou aucun code) ou une migration déjà acceptée, l'appareil a pu changer de
serveur et rien n'est rétabli, même si une requête suivante de la même
commande est refusée sans ambiguïté. Une requête qui n'a pas pu ouvrir de
connexion ne laisse aucun doute. Les demandes de connexion portent aussi
`locationId`.

Le service compare `expectedDeviceId` à `current_device_id`, et au `deviceId`
de la même demande, pour toute méthode qui touche une identité, un profil ou
une connexion (`connect`, `connectStealth`, `connectAmneziaWG`,
`importAndConnect` comprises), à la réception puis sous le verrou du moteur.
Une différence donne `device_changed` sans rien modifier, tout comme
`openvpn.deleteProfile` pour un autre appareil que celui du profil enregistré.
La génération est comparée d'abord : un arrêt donne toujours
`operation_cancelled`.

Pour `store.compareAndSet`, les trois champs `key`, `expected` et `value`
sont obligatoires. Le service vérifie et remplace la valeur sous le verrou
du stockage du compte. Il renvoie `true` en cas de succès, `false` sans
écriture si la valeur actuelle diffère de la chaîne `expected`. Une valeur
`expected` nulle exige une clé absente. Une valeur `value` nulle supprime la
clé : elle n'est acceptée que pour la liaison d'appareil et, si `expected`
n'est pas nulle, pour `selected_location`. Une écriture conditionnelle de
`selected_location` préserve toute sélection différente enregistrée par la
CLI pendant la migration. Pour le tunnel fractionné et les protections
(`security_settings`), la fenêtre et la CLI réappliquent la modification sur
la dernière version enregistrée, dans la limite de quatre tentatives.
`fuzevpn set killswitch`, `dns-protection`, `webrtc-protection` et
`auto-reconnect` ne changent donc que leur propre champ. La fenêtre applique les ajouts et retraits
séparément à chaque liste. La CLI cible la liste du mode actif et s'arrête
si le mode change entre deux tentatives. Un enregistrement de tunnel
fractionné illisible reste intact, sauf réinitialisation explicite par
`fuzevpn split reset --confirm`. Un enregistrement de protections illisible
vaut toutes les protections activées : la CLI le signale, ne l'écrit pas à la
lecture et le remplace au premier réglage modifié. Les deux clients lisent
ces formats selon les exemples communs de
`daemon/internal/api/testdata/settings_records.json`.

La CLI utilise `wireguard.disconnectAll` pour arrêter les deux protocoles
sous un même verrou. Seule la réponse `not_implemented` d'un service
antérieur entraîne deux appels distincts. La réponse complète de
`system.status` avec `trackStop` indique par `trackedDisconnect` que le
service peut vérifier `stopGeneration` au moment de l'arrêt et renvoyer
la nouvelle génération si l'appelant demande ce suivi.

`wireguard.disconnectAll` avec `"ownOnly":true` n'arrête que ce qui appartient
au compte appelant : c'est l'arrêt qui accompagne une déconnexion du compte.
Les tentatives du service et les opérations des autres comptes continuent,
même si l'appelant est root et même si leur propriétaire est absent. Si la
protection, un tunnel ou la connexion en cours est à un autre compte, le
service répond aussitôt `runtime_owned_by_another_user`, sans attendre son
verrou et sans rien changer ; il le vérifie de nouveau sous ce verrou. Il
répond de même quand la protection n'a pas de propriétaire connu et que la
demande n'est acceptée que par `com.fuzevpn.control-own` (session inactive) :
son auteur ne la détient pas. Un compte admis par `com.fuzevpn.control` la lève. Une
valeur qui n'est pas un booléen, ou `true` avec un `stopGeneration`, donne
`invalid_configuration` avant toute autre vérification. Un service antérieur
ignore cet argument et arrêterait tout : celui qui le connaît l'annonce par
`disconnectOwnOnly` dans la liste `features` de `system.hello`. Un arrêt sans
cet argument est général ; envoyé par un autre compte que root alors qu'il n'y
a ni protection ni tunnel, il est traité comme un arrêt limité à son auteur et
n'interrompt donc pas la connexion qu'un autre compte prépare. Quand un arrêt
limité n'a rien retiré, seul son auteur reçoit `tunnelDisconnected`.

La fenêtre relève également cette génération avant les lectures d'une
commande de connexion. Elle conserve celle de la préparation lors de la
suspension et de la reprise d'une migration. Si l'utilisateur arrête une
connexion en cours depuis la fenêtre, celle-ci envoie immédiatement
`wireguard.disconnectAll`, sans attendre la réponse d'une inscription.
Quand la requête en cours se termine, la fenêtre vérifie l'état du service
sans renouveler l'arrêt, même si la réponse à l'arrêt a été perdue.
Une connexion établie entre-temps depuis le terminal reste donc active.
Seul un service qui répond `not_implemented` déclenche le traitement
antérieur par protocole.

L'interface attend `waitEvent` en continu, relance l'attente dès la réponse
et regroupe les changements de tunnel en attente dans l'ordre de leur
dernière réception. Les indications de réseau et de sortie de veille ont
leur propre file. Si la vérification du compte attend une réponse après
un démarrage hors ligne, l'interface peut donc traiter un arrêt de la CLI
sans attendre cette réponse. La vérification du compte continue. L'arrêt
annule la connexion au lancement dès sa réception, même si sa notification
attend encore derrière une lecture de l'état du tunnel. Une commande de
connexion ultérieure de l'utilisateur reste possible.

L'interface relit l'état à la première synchronisation, après
un trou dans l'historique et à chaque redémarrage du service. Dans ce
dernier cas et lors du premier abonnement, elle revérifie la disponibilité
d'OpenVPN et des moteurs Stealth et AmneziaWG. Même déconnectée, elle relit l'état tous les cinq
contrôles (environ 20 s au repos), pour retrouver un changement que le
service n'aurait pas annoncé.

L'interface ignore les confirmations de ses propres commandes (`own` vrai),
dont elle connaît déjà le résultat. La durée d'une connexion locale reste
donc affichée. Elle relit l'état pour une préparation, une connexion ou une
déconnexion annoncée par un autre processus. Une connexion faite ailleurs
rend l'emplacement précédent incertain, même si le protocole est identique.
L'interface utilise le champ `tunnel` de `system.status` pour identifier
le protocole actif en une seule lecture. Si elle doit interroger les deux
canaux séparément et que les deux se disent connectés, elle revérifie
WireGuard sans arrêter OpenVPN.

Le service publie `preferencesChanged` après chaque écriture, suppression
ou `compareAndSet` réussi d'une clé de préférence du canal `store`
(emplacement choisi, protocole, réglages de sécurité et du tunnel
fractionné, connexion au lancement, favoris et emplacements récents), quel
que soit le client, avec le même `own` que les événements du tunnel. Seuls
les clients du compte Unix qui a écrit le reçoivent : un autre compte
n'apprend pas qu'une préférence a changé. Un service plus ancien ne
l'envoie jamais. La fenêtre ignore ses propres
écritures (`own` vrai). Pour celles d'un autre processus (`fuzevpn set
protocol auto`), elle relit le protocole (`vpn_protocol`) et l'emplacement
choisi (`selected_location`), comme avant une connexion manuelle, puis met
à jour l'affichage, sans connecter ni déconnecter quoi que ce soit. Ces
annonces ont leur propre file : celles reçues pendant une relecture donnent
lieu à une seule relecture de plus, et aucune n'attend le traitement d'un
changement de tunnel. Pendant le démarrage et une commande de connexion ou
d'arrêt, la relecture est différée :
elle a lieu à la fin de la commande, sinon au premier contrôle du tunnel
(toutes les 4 s) qui trouve la fenêtre au repos. La commande garde ainsi le
choix qu'elle a lu. Le suivi d'un changement de serveur ne diffère que le
protocole et l'emplacement, que ce changement relit lui-même à son terme.
S'il est en pause, bloqué ou interrompu, rien n'est différé. Un choix
différent annule la connexion au
lancement qui attendait encore, comme lorsqu'elle le lit elle-même, et un
protocole différent retire le changement de serveur qui attendait sa
confirmation. Si le stockage ne peut pas être lu, la fenêtre l'indique
comme au démarrage, jusqu'à l'annonce ou la connexion suivante. Une
première synchronisation, un trou dans l'historique et un redémarrage du
service entraînent la même relecture. Elle comprend les
[réglages de sécurité et du tunnel fractionné](#réglages-enregistrés-et-options-en-cours).

Un arrêt externe reçu avant la dernière demande de connexion de
l'utilisateur ne l'annule pas, même s'il est traité plus tard. Avec un
ancien service qui omet `own`, l'interface peut encore rattacher une
annonce à chacun de ses arrêts en cours ou terminés depuis moins de cinq
secondes. Une nouvelle demande de connexion efface ces rapprochements.
Un arrêt externe reçu depuis cette demande interrompt les reconnexions
automatiques jusqu'à la prochaine connexion demandée, sans signaler de
coupure inattendue.

Si un arrêt externe intervient pendant une connexion de l'interface,
celle-ci abandonne la commande locale et ses replis, puis relit l'état
du service au retour de l'appel en cours. Elle n'envoie aucune nouvelle
déconnexion, car une commande plus récente peut déjà avoir établi un
autre tunnel. Le même traitement s'applique quand le service renvoie
`operation_cancelled` à une connexion demandée par l'utilisateur.

Un essai que personne n'a demandé ici, reconnexion automatique ou connexion
au lancement, peut recevoir la même réponse sans aucun arrêt : un autre
client a préparé sa connexion, ou le service a redémarré. La fenêtre lit
alors `stopped`. Seul `true`, une valeur absente ou un arrêt annoncé vaut un
arrêt. Sinon, elle garde la demande, la ville et le motif affiché, observe
tant que l'autre client prépare, puis refait l'essai. Un `stopped` déjà vrai
avant une connexion au lancement n'en dit rien : seul l'arrêt annoncé compte.
Si l'état est illisible, la lecture suivante décide.

Une connexion externe annule les reprises en attente.
Une perte d'historique les annule aussi, sauf si `system.status` répond
`stopped: false` (voir
[Reconnexion automatique de la fenêtre](#reconnexion-automatique-de-la-fenêtre)).
L'interface compare aussi la génération du
service au moment de programmer une reprise et au début de la commande,
lorsque le service fournit cette information.

L'annulation de la commande locale ne s'applique pas aux événements
rejoués après le démarrage, qui ne disent rien d'une commande lancée depuis.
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
d'imposer une déconnexion. Quand la reconnexion automatique ne peut rien
reconstruire seule (tunnel ouvert par la CLI ou avant l'ouverture de la
fenêtre, emplacement non confirmé), elle demande seulement au service de
rejouer le tunnel, une fois par essai, s'il annonce pouvoir le faire
(`resumable`). Sinon, comme pendant une migration, aucune tentative n'a
lieu, sauf la [connexion au lancement](#ouverture-de-la-fenêtre-et-connexion-au-lancement) :
l'interface dit que la connexion s'est interrompue et que le kill
switch bloque toujours le trafic, sans parler d'une reconnexion échouée, et
affiche « Réessayer » sous ce message.

La sortie de veille vient de logind (`PrepareForSleep(false)`), suivie sur une
connexion D-Bus propre à cette surveillance. Seul un signal émis par le
détenteur actuel du nom `org.freedesktop.login1` est cru, que le signal soit
diffusé ou adressé directement au service ; le changement de détenteur est
suivi quand logind redémarre. Si le bus coupe la connexion, ou si godbus la
ferme sur un message illisible, le service se reconnecte avec un délai
croissant (1 s, doublé jusqu'à 30 s), sans toucher à la connexion
qu'utilisent polkit et systemd-resolved (`internal/sysbus`). Un compte local peut encore couper
cette connexion à répétition et retarder l'événement, mais plus en forger un.

## Droits

Le VPN est commun à toute la machine (routes, DNS, kill switch). Comme
NetworkManager, le service n'accepte une action (connexion, déconnexion,
réglages, session) que de :

- root ;
- un membre du groupe `fuzevpn` (serveurs, sessions SSH :
  `sudo usermod -aG fuzevpn UTILISATEUR`). L'appartenance est celle du
  compte selon NSS (`getent`, donc aussi un groupe défini dans un annuaire
  LDAP, FreeIPA ou SSSD), groupe principal ou secondaire, et rien d'autre :
  ni les groupes du processus, ni le gid effectif de la connexion (un
  exécutable setgid créé pendant l'appartenance, ou un shell `sg` ou
  `newgrp` gardé ouvert, ne donne aucun droit). Elle compte sans
  reconnexion : avant de refuser, le service relit le compte dans NSS, au
  plus une fois par compte toutes les 5 secondes, si bien qu'un compte
  ajouté au groupe est accepté au plus quelques secondes plus tard. Un
  retrait du groupe (`gpasswd -d`) prend effet au plus une minute plus
  tard : une acceptation par le groupe repose sur une réponse de NSS vieille
  d'une minute au plus et expire une minute après cette réponse. Une
  opération déjà commencée se termine ;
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

Le service identifie le processus de l'appelant dans `/proc` (heure de
lancement, uid). Quand `/proc` est monté avec `hidepid=1` ou `2` et un `gid=`
dont le service n'est pas membre, il n'y voit pas les processus des autres
comptes : toute action est refusée (`permission_denied`) sauf à root, membres
du groupe `fuzevpn` compris, et le journal du service en donne la cause, une
fois. Il faut alors donner au service le groupe de ce montage, par un fichier
complémentaire de l'unité (`sudo systemctl edit fuzevpnd`) :

    [Service]
    SupplementaryGroups=GROUPE

Une action qui ne touche que ce qui appartient déjà à l'appelant (le tunnel
ou la protection qu'il détient, ses données via `store`, `forgetAccount`,
`automaticNetwork`, `updateStealthEntries` ou `deviceMoved`, l'arrêt `disconnectAll` avec
`ownOnly`, la désactivation de sa connexion au démarrage) est aussi acceptée
depuis une session locale inactive, par une seconde action
polkit, `com.fuzevpn.control-own` (`allow_inactive=yes`). Après un
changement rapide d'utilisateur, l'interface du propriétaire peut donc
encore rétablir son propre tunnel ; elle n'agit jamais sur celui d'un autre.
Activer la connexion au démarrage (`system.setAutoConnect`) n'en fait pas
partie, même pour le compte qui détient la protection ou le tunnel : c'est
un réglage de la machine, qui survit à la session, et il demande
`com.fuzevpn.control` (session locale active, groupe `fuzevpn` ou root).
La désactiver pour son propre compte reste possible, même sans protection ni
tunnel ; celle d'un autre compte donne `autoconnect_owned_by_another_user`.

La décision est liée au processus qui a ouvert la connexion, pas seulement à
son pid, que le noyau peut réattribuer pendant qu'un enfant garde la
connexion. À l'acceptation, le service prend un pidfd du pair
(`SO_PEERPIDFD`, Linux 6.5 ; à défaut `pidfd_open`, Linux 5.3) et relève
l'heure de démarrage du processus. Avant et après la consultation de NSS et
de polkit, il vérifie que ce processus vit encore (le pid n'a donc pas
changé de titulaire), avec la même heure de démarrage et le même uid réel et
effectif. Sinon la requête est refusée, sans mise en cache. polkit reçoit
l'heure de démarrage relevée à l'acceptation. Un refus n'est retenu que
5 secondes, et pour le seul processus qui l'a reçu : chaque autre processus
refusé coûte une question à polkit. La relecture du compte et du groupe dans
NSS, elle, lance des `getent` en root dans le service : elle n'a lieu qu'une
fois par compte toutes les 5 secondes (une fois toutes les 5 secondes en
tout pour un groupe `fuzevpn` qui n'existe pas), quel que soit le nombre de
processus refusés. Les recherches NSS et la
question à polkit sont bornées à 5 secondes et suivent la requête : un
polkitd ou un annuaire bloqué refuse au lieu de retenir la connexion et
l'arrêt du service.

polkit, logind et systemd-resolved sont joints par une connexion au bus
système propre au service (`internal/sysbus`), et non par la connexion
partagée de godbus, dont l'ouverture n'a aucun délai. Une seule tentative
d'ouverture a lieu à la fois, bornée à 5 secondes (connexion,
authentification et `Hello` : la connexion en cours est fermée à
l'échéance), et chaque appelant ne l'attend pas plus longtemps que sa propre
requête. Tant qu'une ouverture reste bloquée sur le socket du bus, les
appelants suivants sont refusés aussitôt au lieu d'en lancer une chacun. Une
connexion fermée est rouverte à l'appel suivant.

Les connexions simultanées au socket sont comptées avant toute
autorisation, dans trois réserves séparées :

- root a la sienne (32), si bien qu'un `sudo fuzevpn disconnect` passe
  toujours, même sous kill switch ;
- chaque compte de connexion a un quota de 16, avec un plafond commun de
  128 : la plage `UID_MIN`–`UID_MAX`, sauf les uid que `/etc/subuid` y
  distribue comme uid subordonnés, et, hors de cette plage ou dans une telle
  plage subordonnée, un uid que NSS a déjà reconnu comme compte, sauf les
  comptes que systemd-machined synthétise pour les uid d'un conteneur
  (`vu-…`, à partir de 524288 ; la plage des conteneurs recoupe celle des
  comptes d'annuaire, qui gardent leur quota). Ce contrôle ne bloque
  jamais : la première connexion d'un tel compte depuis le démarrage du
  service lance sa recherche en arrière-plan (deux au plus à la fois pour
  les uid encore inconnus) et compte encore avec les autres uid. Un compte
  reconnu le reste : quand la réponse de NSS a plus de 5 minutes, il garde
  son quota et il est relu en arrière-plan, dans deux emplacements de
  recherche réservés aux comptes déjà reconnus, que les uid sans compte ne
  peuvent pas occuper. Seule une réponse de NSS disant que le compte
  n'existe plus lui retire son quota ; un annuaire qui ne répond pas ne
  change rien ;
- tous les autres uid (comptes système, uid subordonnés des espaces de noms
  utilisateur, uid de débordement) partagent une seule réserve de 8 : une
  personne qui dispose de milliers d'uid ne peut donc pas remplir le
  service, et un uid subordonné n'obtient jamais de quota propre.

Une connexion au-delà de sa réserve est refusée avec `broker_busy`, une fois
sa requête lue (1 s au plus) : fermée avant, elle serait coupée chez le
client, qui perdrait la réponse. Huit refus au plus attendent ainsi une
requête ; les suivants reçoivent la réponse aussitôt.

Limites : la toute première connexion d'un compte d'annuaire après un
démarrage du service passe par la réserve commune de 8, et sa recherche
partage deux emplacements avec celles des uid inconnus. Une personne qui
occupe cette réserve et ces recherches depuis des uid sans compte peut donc
la retarder ; l'interface réessaie, et le compte n'y est plus exposé une
fois reconnu. Les plages subordonnées servies par un annuaire (`subid: sss`
dans `nsswitch.conf`) ne sont pas lues : seules celles de `/etc/subuid` le
sont. Un uid de la plage `UID_MIN`–`UID_MAX` sans compte et hors de
`/etc/subuid`, que seul root peut donner à un processus, garde un quota.

## Comptes Unix et secrets

Chaque compte Unix a son répertoire `/var/lib/fuzevpn/users/<uid>/`
(`0700`, root). Il contient la session et les préférences (`store.json`),
les identités distinctes WireGuard et AmneziaWG liées au compte FuzeVPN,
ainsi que la clé privée et le certificat OpenVPN. Le service génère et
conserve les clés privées. Pour l'enrôlement, il transmet à l'interface la
clé publique du protocole choisi ou le CSR OpenVPN (ECDSA P-256).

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
- même nom et même uid, mais répertoire personnel recréé depuis (compte
  local supprimé par `userdel -r`, puis recréé) : pour un compte de
  `/etc/passwd`, `owner.json` enregistre aussi l'inode et la date de
  création de son répertoire personnel (`statx`), et la date de cet
  enregistrement. Si le compte a ensuite un répertoire personnel différent
  et créé après cet enregistrement, le répertoire du coffre est effacé comme
  pour un autre compte. Un répertoire personnel différent mais plus ancien
  que l'enregistrement ne prouve rien (système de fichiers monté par-dessus
  à l'ouverture de session : home chiffré, jeu de données par utilisateur),
  pas plus qu'un répertoire absent, pas encore monté ou illisible (lecture
  bornée à 2 s, sans déclencher d'automontage) : rien n'est alors effacé.
  L'unité laisse donc les répertoires personnels visibles, en lecture seule
  (`ProtectHome=read-only`) : avec `yes` ou `tmpfs`, le service n'en verrait
  aucun et servirait au nouveau titulaire les secrets de l'ancien ;
- uid qui ne se résout pas et sans répertoire : l'accès est refusé et aucun
  répertoire n'est créé, car son compte peut être celui d'un annuaire
  injoignable. Un répertoire vide qui n'est à personne est supprimé au
  démarrage ;
- compte d'un annuaire qui ne se résout plus, ou résolution en échec : rien
  n'est effacé, mais les enregistrements ne sont pas servis tant que le compte
  ne peut pas être vérifié (un annuaire injoignable ne doit pas faire perdre
  les secrets). La connexion au démarrage et la reprise attendent alors le
  compte, au rythme des tentatives décrit plus bas, et le service ne remplace
  ni l'identité WireGuard ni l'identité OpenVPN (`storage_failure`) ;
- répertoire antérieur à `owner.json`, ou enregistré sans nom de compte par
  une version antérieure, dont l'uid ne se résout pas (`getent` répond
  « inconnu » tant que SSSD ou LDAP ne tourne pas) : il est gardé,
  marqué en attente et non servi ; un compte d'annuaire qui reprend cet uid
  le récupère, un compte local créé avec cet uid (`useradd`) le fait effacer ;
- répertoire antérieur à `owner.json` dont l'uid se résout : il est attribué
  au compte qui détient cet uid au premier démarrage de la nouvelle version.
  Limite : rien ne dit pour quel compte 1.0.0 l'avait créé. Si l'uid a été
  réattribué sous 1.0.0 (`userdel`, puis `useradd`, avant la mise à jour), le
  nouveau compte hérite de la session, des clés et de la dernière
  configuration de l'ancien. L'administrateur qui a réattribué un uid ainsi
  supprime `/var/lib/fuzevpn/users/<uid>` avant la mise à jour.

Une réponse de `getent` sert 30 s, mais 2 s seulement quand elle dit que le
compte n'existe pas : c'est aussi la réponse d'un annuaire qui ne tourne pas
encore, et les enregistrements de ses comptes sont servis dès qu'il répond.
Après un échec du service de noms, les comptes hors de `/etc/passwd` sont
considérés comme invérifiables pendant 15 s sans relancer `getent` (délai de
3 s par appel) : un annuaire bloqué ne ralentit pas les autres comptes.

Renommer un compte (`usermod -l`) efface aussi ses enregistrements : il suffit
de se reconnecter au compte FuzeVPN.

Le contrôle du répertoire personnel est une heuristique, avec ses limites.
Il ne voit pas un compte recréé dont le répertoire personnel a été conservé
(`userdel` sans `-r` : le nouveau titulaire hérite alors aussi des fichiers
de l'ancien), ni un répertoire personnel sur un système de fichiers sans
date de création (NFS, certains FUSE). Il ne concerne ni les comptes
d'annuaire, ni un `owner.json` écrit par une version antérieure tant qu'il
n'a pas enregistré le répertoire personnel, ce qu'il fait au premier accès
suivant, au plus tard au démarrage de la nouvelle version. Jusqu'à la 1.0.7,
l'unité cachait `/home` au service (`ProtectHome=yes`) et `owner.json` ne
contient pas ce champ : un compte supprimé puis recréé avant ce premier accès
n'est pas détecté, et l'administrateur supprime alors lui-même
`/var/lib/fuzevpn/users/<uid>`. À l'inverse, recréer le répertoire personnel
d'un compte
(restauration d'une sauvegarde, déplacement vers un autre système de
fichiers, passage à un home chiffré, home vidé à chaque démarrage) efface
ses enregistrements FuzeVPN, comme un renommage : il suffit de se reconnecter
au compte FuzeVPN. Enfin le contrôle a lieu à l'accès suivant au coffre :
un tunnel resté actif pendant la suppression et la recréation du compte
reste attaché à l'uid jusqu'à sa déconnexion (une reconnexion, elle, relit
l'identité dans le coffre et n'aboutit pas). L'administrateur qui supprime
un compte dont l'uid peut resservir lance donc `sudo fuzevpn disconnect`,
puis supprime `/var/lib/fuzevpn/users/<uid>`.

Un `store.json` illisible est mis de côté (`store.json.damaged-<date>`, `0600`,
seule la dernière copie est gardée) et le compte repart d'un dossier vide ;
un `null` vaut un dossier vide. Les fichiers temporaires `.tmp-*` d'une
écriture interrompue (arrêt forcé, coupure de courant), qui peuvent contenir
une copie d'un secret, sont supprimés au démarrage du service, dans les
répertoires des comptes comme à côté de `resume.json` et de
`protection.json`, à chaque suppression d'un enregistrement et par
`--recover-network`, que lance le retrait du paquet.

Le tunnel appartient au compte qui l'a établi. Un autre compte voit son état
(« utilisé par un autre compte », sans emplacement) mais ne peut ni le
couper ni lire ses compteurs. Quand cet autre compte se déconnecte de
FuzeVPN dans la fenêtre, elle n'annonce donc aucun arrêt du VPN. root peut agir pour le compte propriétaire
(préparer la protection, couper le tunnel) : l'interface et la commande
indiquent ce recours (`sudo fuzevpn disconnect`) tant que le propriétaire a
une session active ; quand il n'en a plus (`ownerAway`, voir plus bas), une
simple déconnexion suffit et la commande l'indique (`fuzevpn disconnect`).
En revanche, une connexion utilise toujours
l'identité VPN de celui qui la demande : quand root se connecte avec son
propre compte FuzeVPN, la protection, le tunnel et sa configuration de
reprise passent tous à root. Tant que le tunnel de l'autre compte est en
place, une préparation de root ne change pas les options de sa protection :
celles que root a demandées sont appliquées juste avant que ce tunnel
s'arrête (`suspendForMigration` ou la connexion de root), et une préparation
abandonnée laisse au propriétaire les siennes. Quand le propriétaire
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
(`/run/fuzevpn/openvpn/`, tmpfs, `0600`, au nom du compte sous lequel OpenVPN
tourne, supprimé dès que l'interface de gestion répond, grâce à
`management-hold`). La clé `tls-crypt-v2` n'est jamais écrite ailleurs ; elle
reste en mémoire pour la reconnexion. Le socket de gestion d'OpenVPN est dans
ce même dossier, réservé à ce compte (`0700`, propriétaire et mode remis à
chaque démarrage d'OpenVPN ; le service, qui est root, y entre toujours), et
non à la racine de `/run/fuzevpn`, que tout compte peut traverser : aucun
autre compte ne peut s'y connecter pendant qu'OpenVPN démarre.
`management-client-user root` reste la seconde barrière (voir
[Confinement d'OpenVPN](#confinement-dopenvpn)).

## Protection réseau

Une seule table nftables `inet fuzevpn`, remplacée d'un bloc à chaque
changement (`nft -f`, transaction atomique), réappliquée chaque minute par le
service et après tout échec. Toutes les 5 s, le service vérifie qu'elle est
en place et la réinstalle sinon (un `flush ruleset` de `nftables.service`,
par exemple), y compris pendant une connexion en cours. Si sa suppression
échoue à la déconnexion, le service la retente toutes les 5 s jusqu'à ce
qu'elle réussisse ; en attendant, le réseau reste bloqué et les statuts le
disent (`releasePending`, voir plus bas). Le journal ne reçoit une protection
qui ne s'applique pas ou une table absente qu'une fois par cause, puis la fin
de la panne, pas à chaque nouvel essai. Ordre de la chaîne de sortie :

1. boucle locale (dont le stub de systemd-resolved ; pendant une connexion
   Stealth, une règle placée avant jette les paquets non marqués vers le
   port local du moteur, voir [Mode furtif](#mode-furtif-stealth)), paquets
   marqués par le service (transport du tunnel, connexions du moteur
   Stealth vers son entrée et résolution DNS d'amorçage) ou appartenant
   à une connexion ouverte depuis l'extérieur vers cet ordinateur,
   sous-réseaux privés des ponts locaux de conteneurs et de machines
   virtuelles, par leur pont (voir plus bas) ;
2. une fois le tunnel monté, quels que soient les réglages : DNS 53/853
   seulement vers les serveurs DNS du VPN et seulement par le tunnel, LLMNR
   et mDNS (5355, 5353) jamais hors du tunnel sauf si le réseau local est
   autorisé ; puis l'interface du tunnel. Avant ces règles, tout IPv6 que
   le routage mène à un tunnel IPv4 seul est refusé par une réponse (RST pour
   TCP, message ICMPv6 « administrativement interdit » pour le reste) : le
   programme échoue aussitôt et rien n'est émis. Ce refus dure autant que le
   tunnel porte les routes, donc aussi pendant la préparation d'une connexion de
   l'autre protocole ;
3. avant le tunnel seulement, adresses de l'API en TCP 443, pour
   l'enrôlement ; une fois le tunnel monté, l'API passe par lui et une
   application liée à l'interface physique n'a plus cette sortie, sauf quand
   les routes en place laissent l'API hors du tunnel (inclusion retirée par
   une préparation, voir plus bas `resolveApiAddresses`) ;
4. DHCP vers la diffusion et les plages privées ou partagées (RFC 1918,
   169.254.0.0/16 et 100.64.0.0/10 ; `ff02::1:2` et `fe80::/10` en DHCPv6),
   pour les seuls comptes des clients DHCP (root, `systemd-network`,
   `_dhcpcd`, `dhcpcd`) et jamais par une interface de tunnel ; réponses
   DHCPv4 (port 67 vers 68) de cet ordinateur aux clients d'un réseau qu'il
   dessert lui-même (voir [Partage de connexion](#partage-de-connexion)) ;
   découverte de voisins IPv6 ; rapports MLD (groupes multicast IPv6 de
   l'interface), jamais par une interface de tunnel et sans quitter le lien
   (limite de saut 1) : sans eux, un commutateur qui filtre le multicast cesse
   au bout de quelques minutes de transmettre les demandes de voisins, et plus
   aucune connexion IPv6 ne peut être ouverte vers cet ordinateur ; avant le
   tunnel, NTP (UDP 123) et NTS-KE (TCP 4460) pour les seuls comptes des
   démons de temps ;
5. blocage DNS 53/853 hors tunnel (kill switch ou protection DNS), avant
   toute exception ;
6. serveur VPN (IP et port), sauf pour WireGuard avec une marque : les deux
   implémentations de WireGuard marquent tout leur transport, accepté à
   l'étape 1, et aucun autre processus ne profite alors de l'adresse et du
   port du serveur (une connexion Stealth n'a pas non plus d'exception : le
   tunnel n'envoie rien au serveur directement). OpenVPN garde
   l'exception : avec le déchargement du canal de données (DCO), le noyau
   envoie les paquets de données sans la marque de la socket de contrôle.
   Cette exception ne dure que le temps d'une tentative ou d'un tunnel
   OpenVPN : son arrêt, une tentative qui échoue et une déconnexion la
   retirent. Elle reste, avec la même adresse et le même port, quand un
   client prépare un autre protocole pendant qu'OpenVPN tourne encore : les
   requêtes vers l'API passent par son tunnel jusqu'à la connexion qui le
   remplace. Placée après le blocage DNS (et, tunnel monté,
   après la restriction DNS de l'étape 2), elle n'ouvre jamais le DNS, même
   pour un serveur sur le port 53 ;
7. réseau local (s'il est autorisé, mode exclusion) et plages exclues ;
8. blocage de ce qui part d'une adresse physique ayant une règle 5261
   (`from`, voir [Adresse physique et chemin
   inverse](#adresse-physique-et-chemin-inverse)), quels que soient les
   réglages ; en mode inclusion, seulement vers les plages incluses, le
   réseau et les serveurs DNS du tunnel ;
9. IPv6 hors tunnel bloqué si le tunnel ne le transporte pas ;
10. UDP hors tunnel (protection WebRTC) si le kill switch est désactivé ;
11. tout le reste si le kill switch est actif.

En mode inclusion, les étapes 9 à 11 ne s'appliquent pas : avec le kill
switch, seules les plages incluses sont bloquées hors du tunnel, en plus du
DNS (étapes 2 et 5) ; le reste du trafic, IPv6 et UDP compris, sort
normalement. L'interface et `fuzevpn status` indiquent alors que la
protection WebRTC ne s'applique pas.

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
`_chrony`, `chrony`, `ntp`, `ntpsec` et `ntpd-rs`, résolus à chaque
application (les
comptes absents sont ignorés, root jamais accepté). Sans elle, une horloge
fausse au démarrage ne pourrait jamais être corrigée sous kill switch, alors
que la poignée de main WireGuard et les certificats TLS en dépendent. Les
noms des serveurs de temps doivent encore être résolus, or le DNS 53/853 est
bloqué dès que le kill switch ou la protection DNS est actif (par défaut) :
sous kill switch, seuls les serveurs de temps configurés par adresse, ou
fournis par adresse par DHCP, sont joignables avant le tunnel ; les pools
par défaut donnés par nom (`ntp.ubuntu.com`, `2.*.pool.ntp.org`…) ne se
résolvent pas. Le DHCPv4 vers un serveur d'adresse publique est refusé
en renouvellement ; le client renouvelle alors par diffusion (ses premiers
messages partent par une socket paquet, que nftables ne voit pas). Il en va
de même pour un client DHCP qui tourne sous un autre compte que ceux de
l'étape 4 : sans cette limite, là où les ports bas sont ouverts aux comptes
ordinaires (`net.ipv4.ip_unprivileged_port_start`, abaissé pour les
conteneurs sans root), tout processus lié au port 68 ou 546 joindrait en UDP
des hôtes privés hors du tunnel.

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
démon de temps tourne (`systemd-timesyncd`, `chronyd`, `ntpd` ou
`ntp-daemon` de ntpd-rs, repérés par le nom de leur processus, dont les
uid réel et effectif doivent être ceux de root ou d'un compte système : un
programme d'un compte ordinaire peut prendre n'importe quel nom, y compris un
programme setuid comme `su`, dont l'uid réel reste celui de ce compte). Sans
démon de temps, le drapeau reste levé en
permanence et ne dit rien de l'horloge : il est ignoré, pour ne pas imputer
à l'horloge chaque poignée de main expirée ni empêcher l'interface d'essayer
le transport suivant. Quand un démon de temps tourne et que le noyau dit
l'horloge synchronisée, une heure antérieure à `saved_at` signifie que
l'horloge était en avance lors de la dernière connexion : elle est juste
maintenant, et ni une déconnexion ni un réglage de l'heure n'y changent rien,
le serveur ignorant les initiations jusqu'à cette heure-là. Le service répond
alors `tunnel_handshake_timeout` et le journal dit jusqu'à quand WireGuard
est refusé. L'utilisateur peut choisir manuellement OpenVPN qui ne porte pas
cet horodatage. C'est une restriction de `clock_unsynchronized`, comme celle du
drapeau sans démon de temps. Une heure réglée à la main relève
`STA_UNSYNC` : elle reste suspecte. L'unité systemd autorise `adjtimex` pour
cette lecture
(`ProtectClock` n'est pas posé) ; sans `CAP_SYS_TIME`, le noyau refuse toute
modification de l'horloge. OpenVPN
renvoie le même code quand son journal montre que la vérification locale a
refusé un certificat du serveur pour ses dates (« not yet valid »,
« expired »). Le message demande de corriger la date et l'heure ou, tant
qu'une protection reste en place, de se déconnecter pour laisser l'horloge se
synchroniser ; les clients ne basculent
pas vers l'autre protocole sur ce code, et la connexion au démarrage comme la
reprise continuent leurs essais, l'horloge pouvant se synchroniser
entre-temps. Elles continuent aussi, sans rien armer, quand des entrées
Stealth sont expirées selon une horloge qu'un démon de temps actif n'a pas
encore synchronisée : une horloge matérielle en avance ne prouve pas leur
expiration.

Un pont est local quand il ne relie que des conteneurs ou des machines
virtuelles : aucun port physique ne lui est rattaché (seulement des ports
veth, tun, dummy ou vxlan) et aucune route ne sort de l'ordinateur par lui,
dans aucune table (ni route par défaut, ni route par une passerelle vers des
adresses publiques). Le pont qui mène à une machine virtuelle servant de
routeur à l'ordinateur n'est donc pas local. À travers un pont local, la
protection n'accepte jamais le pont entier : seulement ses sous-réseaux
entièrement compris dans une plage privée ou lien-local (10.0.0.0/8,
172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fc00::/7, fe80::/10) et la
portée du lien (224.0.0.0/24, 255.255.255.255, fe80::/10, ff02::/16, où le
serveur DHCP et les annonces de routeur d'un réseau virtuel répondent aux
invités). C'est le sous-réseau qui compte, pas l'adresse : un pont en
10.0.0.1/1 n'apporte aucun sous-réseau. Les mêmes sous-réseaux forment la
règle de routage 5264. Les ponts sont relus à chaque changement de lien,
d'adresse ou de route, et toutes les minutes ; quand la liste change, la
table est réappliquée aussitôt, même pendant une connexion en cours.

Ce que cette règle n'accepte pas, sous kill switch, alors que le pont porte
des conteneurs ou des machines virtuelles :

- un sous-réseau de pont hors de ces plages : IPv6 global (préfixe routable
  donné à Docker ou à libvirt), 100.64.0.0/10, 240.0.0.0/4. L'hôte ne joint
  plus ces invités par ces adresses ;
- un réseau privé routé derrière un invité (`10.99.0.0/16 via 192.168.122.5`
  par le pont) : le pont reste local, mais seule la passerelle, qui est dans
  son sous-réseau, est joignable ;
- tout le pont, dès qu'une route par passerelle y mène à des adresses
  publiques ou à 100.64.0.0/10 (conteneur servant de passerelle) : il n'est
  plus local ;
- la multidiffusion hors de la portée du lien (SSDP en 239.255.255.250,
  ff05::/16).

Les ponts locaux dont le nom ne peut pas figurer sans risque dans la table
(autres caractères que lettres, chiffres, `-`, `_`, `.` et `@`) sont écartés
avec un avertissement dans le journal, au lieu d'empêcher toute application
de la protection : leurs conteneurs ou machines virtuelles sont alors
filtrés comme le reste du trafic.

Autres chaînes :

- **forward** (dès qu'une protection est armée, quels que soient les
  réglages) : le trafic que l'ordinateur relaie pour les conteneurs, les
  machines virtuelles et les partages de connexion. Dans l'ordre :
  1. connexions ouvertes depuis l'extérieur vers un port publié, et leurs
     réponses ;
  2. trafic interne à un même pont, qui ne passe ici qu'avec `br_netfilter`
     ou par une adresse de service traduite (DNAT). Sur un pont relié au
     réseau physique, seulement les trames qu'il transporte pour ses propres
     hôtes : ce que l'ordinateur route pour eux (trame adressée à l'adresse
     MAC du pont) suit les règles suivantes ;
  3. une fois le tunnel monté, sortie par le tunnel ; avec un tunnel IPv4
     seul, l'IPv6 qui y mènerait est refusé comme à l'étape 2 de la chaîne de
     sortie ;
  4. réponses arrivant du côté VPN ; tout le reste venant de ce côté est
     refusé, y compris vers les ports publiés des conteneurs, que la chaîne
     `input` ne voit pas ;
  5. avec le kill switch ou la protection DNS, DNS 53/853 bloqué, serveurs du
     réseau local compris, sauf vers les sous-réseaux des ponts locaux ;
  6. avec le kill switch, destinations publiques bloquées ; destinations
     privées (autres conteneurs, réseau local) et plages exclues autorisées.
     En mode inclusion, seules les plages incluses sont bloquées.
- **input** : les connexions ouvertes depuis le côté VPN (autres clients du
  réseau du serveur) sont refusées.
- **tunnel_addresses** (dès qu'un tunnel existe, avant le suivi des
  connexions) : les adresses du tunnel, celles que le service pose (et non lues
  sur l'interface, qu'OpenVPN recrée pendant une reconnexion), ne sont
  joignables que par un tunnel ou depuis l'ordinateur lui-même. La chaîne est
  en place avant que l'interface reçoive ses adresses et jusqu'à la fin du
  tunnel, quelle que soit la phase : la préparation d'une connexion de l'autre
  protocole laisse le tunnel en place. Après un plantage avec le kill switch,
  `fuzevpnd-early-boot`, puis le service, relisent les adresses sur l'interface
  restée en place et les protègent jusqu'à ce que le service l'ait retirée. Un
  hôte du réseau local ne peut
  donc ni joindre les services qui y écoutent, ni injecter des paquets dans
  les connexions du tunnel (classe CVE-2019-14899). Cette chaîne n'utilise
  pas `fib` et reste en place sans le marquage décrit ci-dessous.
- **table `arp fuzevpn`** (en même temps, adresses IPv4 du tunnel) : la
  chaîne précédente ne voit pas l'ARP, et Linux répond par défaut, sur
  n'importe quelle interface, à une requête ARP qui vise une de ses adresses.
  Une seconde table, chargée dans la même transaction que la première, jette
  en entrée les paquets ARP dont la cible est une adresse du tunnel et en
  sortie ceux dont l'émetteur en est une : un hôte du réseau local ne peut
  pas non plus découvrir ces adresses en balayant leur plage. Les règles
  lisent l'adresse à sa position dans le paquet (`@nh,192,32` et
  `@nh,112,32`, après contrôle du format Ethernet et IPv4), parce que
  d'anciens nft placent mal `arp daddr ip`. Les interfaces de tunnel ne
  portent pas d'ARP : aucune exception n'est nécessaire. La table disparaît
  avec le tunnel et à la déconnexion (y compris `--recover-network`).
  Si le noyau ou nft refuse la famille `arp`, le reste de la protection
  s'applique sans elle et le journal du service le signale, une fois par
  changement : les adresses IPv4 du tunnel sont alors découvrables par ARP,
  jamais joignables. Le statut (`enforced`) ne regarde que la table `inet`,
  celle qui bloque le trafic ; la réapplication de chaque minute remet la
  table `arp` si un autre programme l'a retirée.
- **tunnel_mss_in / tunnel_mss_out** (dès la phase `prepared` et quels que
  soient les réglages, kill switch, protection DNS et WebRTC désactivés
  compris) : la taille maximale de segment (MSS) des paquets TCP SYN et
  SYN-ACK qui traversent une interface `fuzevpn-*`, dans les deux sens, est
  ramenée à
  1240 octets en IPv4 et 1220 en IPv6, pour que les paquets TCP du tunnel
  tiennent dans 1280 octets (la plus petite MTU qu'IPv6 admet : 1280 moins
  20 ou 40 octets d'en-tête IP et 20 d'en-tête TCP). La MTU de l'interface
  (1420 pour WireGuard, 1280 à 1420 pour AmneziaWG selon le serveur, 1500
  pour OpenVPN) ne dit pas ce que porte le chemin derrière le serveur : un
  chemin qui jette sans erreur ICMP les paquets plus grands (trou noir PMTU)
  laisse la connexion TCP s'établir puis caler, par exemple pendant la
  poignée de main TLS. Les chaînes existent avant la promotion : le service
  installe les routes du tunnel avant de passer la protection en phase
  `tunnel`, et le premier SYN d'une connexion ouverte entre les deux (que
  WireGuard peut garder jusqu'à la fin de sa poignée de main) doit sortir
  réduit comme les suivants. Les SYN
  qui sortent par le tunnel (de l'ordinateur, des conteneurs et des machines
  virtuelles) font envoyer au serveur distant des segments plus petits ; les
  SYN-ACK et SYN qui en arrivent en font envoyer de plus petits à
  l'ordinateur et à ses invités. Chaque règle compare avant de réécrire
  (`tcp option maxseg size > 1240 tcp option maxseg size set 1240`) : une
  valeur déjà plus petite n'est jamais relevée, et un SYN sans l'option
  n'en reçoit pas. Si le noyau ou nft ne sait pas réécrire les options TCP,
  la protection s'applique sans ces deux chaînes et le journal du service le
  signale, une fois par changement, comme pour la table `arp`. Lorsque
  l'ensemble est refusé, la première nouvelle transaction conserve la
  protection ARP et le marquage des réponses et omet le plafond MSS. De même,
  si le noyau ou nft ne sait pas répondre à un paquet refusé (`reject`),
  l'IPv6 mené à un tunnel IPv4 seul est jeté sans réponse et le journal le
  signale.
- **prerouting / mark_replies** : une connexion ouverte depuis l'extérieur
  vers cet ordinateur (SSH vers un serveur, port publié d'un conteneur) est
  marquée ; ses réponses repartent par le réseau d'origine au lieu du
  tunnel. Une session SSH ouverte avant la connexion VPN survit donc, et un
  serveur reste administrable. Les connexions que l'ordinateur ouvre lui-même
  ne sont pas marquées.

  Le suivi des connexions du noyau ne suffit pas à dire qui a ouvert une
  connexion : il ne commence qu'avec la table si aucun autre logiciel ne
  l'utilise, et il oublie un flux UDP inactif. Le premier paquet qu'il voit
  peut alors être la réponse d'un serveur. Le service lit donc les sockets
  ouvertes de l'ordinateur (`sock_diag`) et la table en garde la liste :
  - TCP : seul un paquet d'ouverture (SYN seul) désigne une connexion
    entrante, ainsi que les connexions déjà reçues par une socket en écoute,
    à cette adresse ou sur toutes. Un SYN reçu sur une connexion que
    l'ordinateur a ouverte ne compte pas, ni une connexion qui passe par le
    tunnel ;
  - UDP, qui n'a pas de paquet d'ouverture : tout flux entrant, sauf ceux des
    sockets déjà connectées ;
  - port publié d'un conteneur : toute connexion traduite (`ct status dnat`),
    que l'ordinateur ne voit pas dans ses propres sockets.

  La liste est lue à l'armement, juste avant puis juste après la pose de la
  table (entre les deux, aucun flux UDP n'est marqué, sauf vers un port
  publié), au démarrage du service, quand les options changent et quand la
  table a été supprimée par un autre programme. Si elle ne peut pas être lue,
  aucun flux UDP n'est marqué, sauf vers un port publié, et le journal le
  signale ; la lecture est retentée à chaque application.

  Un flux UDP d'une socket connectée perd aussi la marque qu'il avait déjà : il a
  pu être ouvert sous une protection qui le laissait sortir (kill switch
  désactivé, plage exclue ou non incluse), puis marqué quand son serveur a parlé
  après l'expiration de son entrée de suivi. Quand la liste ne peut pas être lue,
  tout flux UDP perd sa marque, sauf vers un port publié.

  Les connexions TCP,
  elles, sont relues à chaque application de la table, au moins une fois par
  minute : une session reçue pendant la protection reprend ainsi quand son
  entrée de suivi a été effacée (`conntrack -F`, délai d'inactivité réduit).

  Quand l'ordinateur parle le premier sur une session reçue, ses paquets la
  marquent aussi, que le suivi des connexions la découvre à cet instant ou
  qu'un autre pare-feu (ufw, firewalld, Docker) l'ait déjà fait suivre.

  Cas restants :
  - un client UDP qui ne connecte pas sa socket (`sendto` seul) et qui était
    ouvert avant l'armement, ou sous une protection plus faible : si le suivi des
    connexions ne le connaît pas et
    que son serveur envoie le paquet suivant, l'échange continue hors du
    tunnel tant qu'il dure. Fermer l'application avant la connexion l'évite ;
  - un programme qui ouvre des connexions TCP depuis le port où il écoute,
    vers un port distant à partir de 1024 et différent du sien : ses
    connexions antérieures à l'armement passent pour des connexions reçues ;
  - à l'inverse, une session reçue avant l'armement d'un client dont le port
    est inférieur à 1024 ou égal à celui du service (NFS, par exemple) passe
    pour une connexion ouverte ici : elle est coupée et doit être rouverte ;
  - une session reçue dont l'entrée de suivi est effacée une fois le tunnel
    monté, et sur laquelle l'ordinateur parle le premier avant la relecture :
    ses paquets partent par le tunnel et elle doit être rouverte ;
  - un service UDP qui connecte une socket par client : rien ne distingue ses
    sockets de celles d'un client. Les échanges en cours sont coupés à chaque
    nouvelle lecture de la liste (armement, options changées, service redémarré,
    table supprimée par un autre programme), les suivants fonctionnent ;
  - les protocoles sans port (ESP, GRE) ne sont pas dans ces listes et leur
    premier paquet reçu désigne un flux entrant : un tunnel IPsec ou GRE
    ouvert par l'ordinateur avant l'armement peut continuer hors du VPN.

  Un service UDP qui écoute sur toutes les adresses doit fixer la source de
  ses réponses (`IP_PKTINFO`). Sinon, une fois le tunnel monté, Linux leur
  donne l'adresse du tunnel et elles partent par lui : le client ne reçoit
  rien, quels que soient les réglages. Elles ne sortent jamais par le réseau
  physique. Remède : lier le service à l'adresse physique de l'ordinateur ou,
  pour un serveur OpenVPN, l'option `multihome`. Ne sont pas concernés les
  services TCP, les ports publiés des conteneurs et les clients que le tunnel
  fractionné laisse hors du VPN (plage exclue, réseau local autorisé, adresse
  hors des plages incluses).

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

  firewalld contrôle lui aussi le chemin de retour des paquets IPv6
  (`IPv6_rpfilter`, priorité 10), avec la marque du paquet. Deux chaînes
  encadrent ce contrôle : `rpfilter_mark` (priorité 9) remet la marque sur le
  premier paquet d'une connexion IPv6 reconnue comme entrante et sur les
  annonces de voisin qui n'arrivent pas par un tunnel, et `rpfilter_unmark`
  (priorité 11) la retire. Sans elles, avec un tunnel qui transporte IPv6,
  firewalld jetterait toute nouvelle connexion IPv6 entrante. Elles font de
  même pour ce que répondent le serveur du tunnel et les entrées Stealth
  joints en IPv6 : leur adresse est routée dans le tunnel, sauf avec la
  marque. Quand une connexion OpenVPN est préparée pendant qu'un tunnel
  WireGuard fonctionne, le serveur de ce tunnel garde ces règles jusqu'à ce que
  le tunnel s'arrête ; aucune exception de sortie n'est ouverte vers lui. Un
  paquet qui porte déjà une marque n'est pas touché.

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
  protection s'applique sans ce marquage et le journal du service le signale
  (une fois par changement, comme pour la table `arp`, et non à chaque
  réapplication).

Phases, comme sous Windows : `prepared` (avant le tunnel, pendant une
reconnexion ou une migration) puis `tunnel`. Une erreur de connexion ramène
à `prepared` sans retirer la protection ; seule une déconnexion explicite la
retire.

La protection appartient à un protocole, celui du dernier
`prepareConnection`. Pendant une bascule, `disconnect` de l'autre protocole
n'arrête que son propre tunnel : s'il portait les routes et le DNS, la
protection revient à `prepared`, mais elle reste armée pour son propriétaire.
Le `disconnect` du propriétaire libère tout, y compris un tunnel de l'autre
protocole resté d'une bascule abandonnée. La commande et l'interface envoient
une seule requête, `wireguard.disconnectAll` (voir
[Protocole local](#protocole-local)), que ce soit pour une déconnexion ou pour
une déconnexion du compte. Seul un service antérieur, qui répond
`not_implemented`, reçoit encore un `disconnect` par protocole, dans un ordre
sans effet ; l'interface relit alors le propriétaire après avoir arrêté le
protocole qu'elle croit actif, et le déconnecte aussi. Ce `disconnect` publie `tunnelDisconnected` même quand la suppression de la
table ou du routage échoue (`network_protection_failed`) : les tunnels sont
déjà arrêtés et la protection levée, et l'interface prend ainsi la
déconnexion pour l'arrêt explicite qu'elle est, au lieu de réarmer la
protection pour se reconnecter ; le blocage restant est signalé par
`releasePending`.

L'intention est conservée dans `/var/lib/fuzevpn/protection.json` :
au démarrage suivant, `fuzevpnd-early-boot` réinstalle le blocage avant le
réseau, puis le service attend une connexion ou une déconnexion.
`fuzevpnd.service` demande cette unité (`Wants=`), qui précède donc le réseau
même si elle a été désactivée, et qui s'exécute aussi à chaque redémarrage
du service (mise à jour, plantage). Elle passe après `nftables.service`, qui
vide les règles en se chargeant, et avant `network-pre.target`, mais n'est
pas ordonnée avant `basic.target` : sous Fedora et EL, `nftables.service`
démarre après cette cible, et systemd romprait le cycle en supprimant du
démarrage l'une des deux unités. `packaging/tests/units.sh` vérifie l'absence
de cycle avec les deux formes de `nftables.service` et sans elle. Le service
réinstalle lui aussi la table
dès son arrivée, avant tout autre travail. Dans les deux cas la table porte
déjà les adresses d'un tunnel resté en place après un plantage et les ponts
locaux du moment : un redémarrage du service ne coupe pas les conteneurs ni les
machines virtuelles. Si elle n'était pas en place à
l'arrivée du service (unité en échec, table supprimée par un autre
programme), le trafic n'était pas bloqué jusque-là : le service l'écrit dans
le journal, et `system.status` porte `killSwitchGapAtStart: true` jusqu'à
son arrêt. `fuzevpn status` affiche alors une ligne `Boot:` ; l'interface
graphique ne l'affiche pas (le champ sort aussi par `fuzevpn diagnostics`).

L'API reste joignable sous kill switch : `resolveApiAddresses` résout
`api.fuzevpn.com` avec des sockets marqués, ajoute ces adresses en exception
TCP 443 et les renvoie à l'interface, qui s'y connecte en vérifiant le
certificat TLS du nom d'origine. Les serveurs interrogés sont ceux du réseau
(au plus trois) : ceux de `/etc/resolv.conf` s'ils ne sont pas locaux, ou,
quand ce fichier ne désigne que le stub de systemd-resolved, les serveurs
amont que resolved a appris des liens (`/run/systemd/resolve/resolv.conf`).
Viennent ensuite des résolveurs publics (1.1.1.1, 9.9.9.9, 8.8.8.8,
2606:4700:4700::1111).
Tunnel monté, les serveurs DNS du VPN n'en font jamais partie : ces sockets
sortent par l'interface physique, où la requête partirait en clair vers qui
tient cette adresse sur le réseau local. Le gestionnaire DNS indique au
résolveur les serveurs qu'il a posés, écartés avant la limite de trois, et
un `resolv.conf` écrit par FuzeVPN n'est jamais lu : les serveurs du réseau
viennent alors de la configuration sauvegardée (`resolv.conf.backup.json`,
son contenu ou le lien d'origine), et à défaut seuls les résolveurs publics
servent. Chaque serveur est interrogé pour A et pour AAAA séparément, en
deux essais de 2 s (le résolveur de Go, seul, ne retransmet qu'après les 5 s
de `resolv.conf`) ; une réponse, même négative (NXDOMAIN, SERVFAIL), n'est
jamais redemandée au même serveur. Seul le nom exact est demandé : la liste
`search` de `resolv.conf` ne s'applique pas, sinon un domaine de recherche
générique répondrait à la place d'un nom refusé par le DNS du réseau. La
première famille qui donne une adresse utilisable suffit, l'autre a 250 ms
pour s'y joindre : un serveur qui ignore AAAA en silence ne coûte plus sa
réponse A. Le serveur suivant est interrogé dès qu'un essai reste sans
réponse ou qu'un serveur échoue, sans attendre l'abandon du précédent, et
la première réponse utilisable l'emporte : les sept serveurs sont parcourus
en 16 s au plus (28 s auparavant), et une sonde bornée à 8 s en atteint
quatre au lieu de deux.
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
inclusion ; en mode inclusion, rien n'est alors bloqué ; sinon, sans tunnel
fractionné ou en mode exclusion, seul IPv6 le reste) ; il reçoit alors la
liste vide, sans toucher à l'exception. Une liste vide signifie toujours que
rien ne bloque le résolveur du système ni la connexion à l'API. Tunnel monté,
la réponse est donc vide, sauf quand ses routes sont encore celles d'une
inclusion qu'une préparation a retirée sous kill switch : l'API, joignable
seulement hors du tunnel, a alors besoin de l'exception jusqu'à la connexion
suivante. Une résolution terminée après une déconnexion ne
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
l'horloge), le service interroge la sonde de connectivité décrite
ci-dessous, si la protection bloque le résolveur du système : kill switch,
protection DNS, ou protection WebRTC hors du mode inclusion, puisqu'elle jette
l'UDP, requêtes DNS comprises. Son verdict `captivePortal`, et lui seul, donne l'erreur
`captive_portal_suspected` : il faut se déconnecter pour lever la
protection, s'authentifier sur le portail, puis se reconnecter. Une seule
sonde tourne à la fois, hors de tout verrou du service ; chaque appelant ne
l'attend que dans la limite de son propre délai. Le résultat est gardé 10 s
et sert aussi à `system.connectivity` : un échec de connexion ne paie
qu'une sonde pour les deux questions.

Connectivité : `system.connectivity` dit si l'ordinateur atteint Internet,
pour que les clients distinguent « pas de connexion Internet » de « service
FuzeVPN injoignable » après une requête vers l'API échouée au niveau du
transport. Ouvert à tous les comptes, sans polkit, il ne prend jamais le
verrou du moteur et répond `{"state": "online" | "offline" |
"captivePortal" | "noAnswer" | "unknown"}`. À chaque appel, sans cache ni
paquet envoyé, le service interroge d'abord le noyau : `offline` si aucun
lien autre que la boucle locale et les interfaces `fuzevpn-*` n'est actif
avec une adresse globale, ou si la table principale n'a aucune route par
défaut (IPv4 ou IPv6) qui sorte par un lien actif. Une route par défaut
statique que le noyau garde câble débranché (`linkdown`) ne compte donc pas,
même quand un pont local (`docker0`) est actif avec une adresse. Seul le
noyau donne cet état : rien de ce que le
réseau envoie ou retient ne le produit. Sinon le service lance en même
temps, avec résolution et sockets marqués et sans aucune donnée de compte
(ces paquets sortent donc par l'interface physique, avec ou sans protection
armée ou tunnel) :

- sauf tunnel monté (voir plus bas), une poignée de main TLS avec l'API
  (`api.fuzevpn.com`, port 443, la première adresse IPv4 et la première
  adresse IPv6 ensemble, 5 s au plus résolution comprise), dont le
  certificat est vérifié pour ce nom avec les racines du système, en
  TLS 1.2 au moins, comme le fait le client de l'API. Rien d'autre n'est
  envoyé : ni requête HTTP, ni jeton ;
- deux sondes de connectivité des bureaux, en HTTP clair et sans suivre de
  redirection : `http://nmcheck.gnome.org/check_network_status.txt` (celle
  que NetworkManager envoie déjà) et `http://connectivity-check.ubuntu.com/`
  (réponse attendue : 204 ou un corps vide). La requête ne porte que `Host`,
  `Accept` et `Connection` : sans `User-Agent`, rien n'y nomme FuzeVPN. Elle
  part vers la première adresse IPv4 du site, puis vers sa première adresse
  IPv6 si l'IPv4 échoue ou reste muette 300 ms, et la première connexion
  établie sert.

La poignée de main vérifiée ou une seule réponse attendue suffit : `online`,
aussitôt. La poignée de main est la seule de ces preuves que le réseau ne
peut pas fabriquer ; elle l'emporte donc sur ce que répondent les sondes en
clair, et un réseau qui redirige ces sondes n'obtient pas de verdict de
portail tant que l'API répond. Sinon, une fois les trois terminées, une
redirection, une réponse 511 ou un autre contenu à l'une des sondes donne
`captivePortal` (derrière un portail qui jette en silence le port 443, ce
verdict attend donc les 5 s de la poignée de main). Une redirection ou une
réponse 511 compte même si son corps est coupé en route. L'absence de toute
réponse en 8 s donne `noAnswer`, et non plus `offline` : le réseau est
peut-être coupé plus loin, ou il jette ces requêtes, ce qui est en son
pouvoir ; cet état n'arrête aucune tentative. Une autre erreur HTTP (4xx ou
5xx : serveur de sonde en panne, filtrage) n'est jamais prise pour un
portail à elle seule : `online`, puisque quelque chose a répondu, sauf si
l'autre sonde a reçu la réponse d'un portail (`captivePortal`). Le
résultat est gardé 10 s, et une seule sonde tourne à la fois, hors de tout
verrou ; un appelant dont le délai expire avant reçoit `unknown`. Le service
contacte donc `connectivity-check.ubuntu.com`, `nmcheck.gnome.org` et l'API
à la demande, jamais en continu. Le nom de l'API est alors visible du réseau
(requête DNS et SNI), comme à chaque requête des clients vers l'API sous
protection.

Tunnel monté, la poignée de main avec l'API n'est pas faite. De la phase
`tunnel` de la protection (WireGuard, AmneziaWG, Stealth et OpenVPN, attente
de la première poignée de main du tunnel comprise) jusqu'au retour en phase
`prepared` ou à la libération, la sonde ne résout pas le nom de l'API et ne
s'y connecte pas : hors tunnel, cette requête DNS et ce SNI désigneraient
FuzeVPN au réseau local, Stealth compris, alors que les requêtes des clients
vers l'API passent par le tunnel. Le moteur le dit à chaque sonde d'après
son état (`connectivityAnchor`), et non par un réglage posé à la montée et
retiré à la descente : aucun changement de phase ne peut l'oublier. Une
sonde déjà en vol quand le tunnel monte est arrêtée
(`ConnectivityAnchorChanged`), et ceux qui l'attendaient reçoivent le
verdict d'une sonde faite sans l'API. Chaque résultat gardé 10 s l'est avec
l'hôte qu'il a authentifié : ce que les sondes en clair ont dit tunnel monté
ne sert jamais de verdict à une connexion qui échoue une fois le tunnel
retombé, ni l'inverse.

Tunnel monté, il ne reste donc que les deux sondes en clair, que le réseau
local peut fabriquer ou jeter : `online` dès que l'une donne la réponse
attendue, `captivePortal` si l'une répond comme un portail et aucune comme
attendu, `online` aussi si elles ne donnent qu'une erreur HTTP, `noAnswer`
si rien ne répond, `offline` toujours du seul noyau.
Aucune preuve ne les recoupe plus. Dans le service, ils ne décident de
rien : `captive_portal_suspected` n'est rendu qu'en phase `prepared`, où la
preuve par l'API est de nouveau demandée, et seul le verdict du noyau change
un code. Ils servent aux clients quand une requête vers l'API échoue alors
que le tunnel est encore monté (tunnel coupé par le réseau, par exemple) :
un réseau local qui répond alors aux sondes comme un portail fait afficher
le conseil du portail, et arrêter là la chaîne des protocoles de
l'interface, même si l'API répondrait hors tunnel. C'est le risque résiduel
ci-dessous, sans que ce réseau ait à bloquer aussi le port 443 de l'API ;
le tunnel et la protection n'en sont pas touchés.

Risque résiduel : un réseau qui bloque aussi le port 443 de l'API et répond
aux sondes en clair comme le ferait un portail obtient toujours
`captive_portal_suspected`, qui arrête la chaîne des protocoles. Rien ne le
distingue d'un vrai portail, qui fait exactement cela. Stealth n'est pas
tenté avant ce verdict : derrière chaque vrai portail, il ajouterait plus
d'une minute d'essais perdus avant le conseil utile. Sur un tel réseau,
l'interface n'utilise pas non plus les entrées Stealth en cache.

Le service s'en sert aussi : un ordinateur hors ligne (verdict du noyau)
donne le code `network_unavailable` au lieu de `api_bootstrap_unavailable`
(résolution de l'API), de `endpoint_resolution_failed` (nom du point d'accès
WireGuard, pour `connect`, `connectStealth`, `reconnect`, la connexion au
démarrage et la reprise, toujours après le verdict de portail), de
`tunnel_handshake_timeout` ou `stealth_entries_failed` (après le portail et
l'horloge) et de `openvpn_client_certificate_unconfirmed` (après le portail).
Aucun autre serveur, protocole ou requête vers l'API n'y pouvant
rien, les clients ne basculent pas sur un autre protocole sur ce code, et la
connexion au démarrage continue ses tentatives. Quand un lien et une route
par défaut existent mais que rien ne répond (`noAnswer`), le code du
protocole est gardé et la chaîne continue jusqu'au dernier protocole : ce
silence ne prouve rien. Un échec de poignée de main peut alors prendre
jusqu'à 8 s de plus, le temps d'une sonde, partagée entre le portail et la
connectivité. L'interface, qui ne connaît pas l'état `noAnswer`, le lit
comme `unknown` : elle garde le code et le texte du protocole au lieu de
« pas de connexion Internet », poursuit la chaîne jusqu'au mode Furtif et,
sous protection armée, peut utiliser les profils et les entrées valides
du cache. OpenVPN conserve ses propres codes d'erreur.

Les statuts (`networkProtectionStatus` des deux protocoles, `system.status`
et `localDiagnostics`) sont construits à partir du même état que les
contrôles de propriété : une protection existe dès que le service la tient,
avec `enforced: false` tant que nftables ne contient pas la table demandée
(le service la réapplique toutes les 5 s, et la déconnexion reste
possible). Tant que la table n'est pas appliquée, `killSwitch`,
`dnsProtection` et `webRtcProtection` y valent `false` : l'interface et la
ligne de commande les lisent comme « trafic bloqué », et aucun statut
n'annonce un blocage que nftables ne tient pas. `splitTunnel` les accompagne :
avec `include`, `killSwitch` ne concerne que le DNS et les adresses de la
liste. Si nftables refuse d'armer ou de modifier la protection, le
service remet l'état précédent, en mémoire et dans `protection.json`. Il en va
de même quand un client demande le kill switch et que `protection.json` ne
peut pas être écrit (disque plein ou en lecture seule) : le kill switch ne
tiendrait pas au redémarrage suivant, la demande répond donc
`storage_failure` et rien ne change. Elle est acceptée si l'enregistrement
déjà sur le disque porte les mêmes options pour ce compte, et les tentatives
du service lui-même (connexion au démarrage, reprise) continuent.
À l'inverse, quand aucune protection n'est armée mais que la suppression de
la table a échoué alors qu'elle est encore en place (le réseau reste bloqué
et le service la retente toutes les 5 s), la réponse inactive de
`networkProtectionStatus` (des deux protocoles) et `system.status` portent
`releasePending: true` ; la
suppression réussie le remet à `false`, et il vaut `false` dès qu'une
protection est armée. L'interface l'affiche ; `fuzevpn status` et
`fuzevpn disconnect` disent que le réseau reste bloqué, que le service
réessaie et, si cela dure, d'arrêter le service
(`sudo systemctl stop fuzevpnd`) puis de lancer
`sudo fuzevpnd --recover-network`, qui refuse de tourner tant que le service
tient le verrou d'instance. Pour savoir si la table
est encore en place, le service interroge nftables (`nft list tables`) ; si
nftables ne peut pas répondre non plus (pas de nf_tables dans le noyau, pas
de `CAP_NET_ADMIN`), seule une table que cette exécution a installée ou
trouvée au démarrage compte. Quand nftables ne pouvait déjà pas répondre au
démarrage du service et qu'une protection était enregistrée, sa table est
supposée en place : la déconnexion répond `network_protection_failed`, et le
service retente aussi cette suppression toutes les 5 s, avec
`releasePending: true`, jusqu'à ce que nftables réponde. Un armement refusé
par nftables n'installe rien (une seule transaction) : la suppression qui
remet l'état précédent ne signale donc rien, et le service ne la retente pas.
Une déconnexion alors que rien n'a été installé réussit de même, avec un
simple avertissement dans le journal.
Si la protection est levée mais que `protection.json` ne peut pas être
supprimé (système de fichiers en lecture seule), la déconnexion répond
`storage_failure` : le réseau est libre, mais le prochain démarrage du service
le bloquerait de nouveau. Le service retente la suppression toutes les 5 s tant
qu'aucune protection n'est armée.
À l'arrêt du service sans kill switch, rien ne retente un retrait qui
échoue : si la table est encore là, le service le journalise (`protection
table not removed at shutdown`, avec l'erreur de nftables). La table restée
est la dernière appliquée ; elle filtre le réseau jusqu'au démarrage
suivant du service, qui la retire, ou jusqu'à `sudo fuzevpnd
--recover-network`. À la désinstallation de `fuzevpn-core`, le script de
retrait lance cette récupération (celle de `fuzevpn`, l'interface seule, ne
touche à rien et dit ce qui reste actif) ; si elle échoue, il l'affiche avec
son erreur et
les commandes de secours, puisque le binaire part avec le paquet :
`nft delete table inet fuzevpn; nft delete table arp fuzevpn` en root, ou
un redémarrage de l'ordinateur. Dans un chroot, la récupération laisse le
réseau du système en marche tel quel (voir [Protocole local](#protocole-local)).
`localDiagnostics`, ouvert à tous les comptes, lit l'état de la table en
cache au lieu de lancer `nft`.

La commande `fuzevpn connect` lit la préférence partagée avec l'interface.
Elle utilise `auto` si la préférence n'a jamais été enregistrée. Dans la CLI,
`auto` essaie uniquement WireGuard direct. L'interface graphique propose
la [séquence complète](#choix-du-protocole). Pour choisir OpenVPN, utiliser
`fuzevpn connect --protocol openvpn` pour une connexion ou enregistrer ce
choix avec `fuzevpn set protocol openvpn`. La CLI vérifie alors la présence
du moteur avec `openvpn.isAvailable`. Le service garde une minute la version
d'un OpenVPN utilisable ; il recherche un OpenVPN absent à chaque appel et
revérifie après 2 s une version inutilisable, si bien qu'une installation est
vue aussitôt. Si l'emplacement ne propose pas le
protocole retenu, la CLI refuse avant d'armer la protection ou d'enregistrer
l'appareil. La commande cherche l'emplacement par identifiant, puis par ville ou
nom affiché, puis par code pays. À défaut, elle accepte un début de mot d'au
moins trois caractères, s'il désigne une seule ville. Toute autre saisie
donne « Unknown location » sans changer la sélection enregistrée. La
commande ne demande la double pile qu'au premier enregistrement et refait la
demande en IPv4 seul sur `503 ipv6_unavailable`.

Avant de changer quoi que ce soit, la commande vérifie ce que cet ordinateur
peut refuser seul : protocole, emplacement donné ou enregistré, tunnel
fractionné lisible, session enregistrée. Un refus à ce stade laisse en place
un tunnel existant. Elle lit ensuite `system.status` :

- la protection appartient à un autre compte : la commande s'arrête, sans
  requête vers l'API et sans changer la sélection enregistrée ;
- le serveur du tunnel ne répond plus (`serverSilent`) : les requêtes vers
  l'API se perdraient dans ce tunnel. La commande appelle
  `prepareConnection`, relit l'état, puis appelle `suspendForMigration`, sur
  le protocole de ce tunnel. Il disparaît et la protection reste en place.
  Elle vérifie d'abord ce qui rendrait ce retrait inutile : OpenVPN demandé
  mais absent (`openvpn.isAvailable`), ou ordinateur hors ligne
  (`system.connectivity`, dont elle attend la réponse 2 s au plus). Elle
  s'arrête alors et laisse le tunnel, qui redevient connecté seul dès que le
  serveur répond ;
- le service fait lui-même une tentative (`reconnecting` vrai, cause
  `connecting`, `preparing` faux) : son tunnel prend les requêtes avant que son
  serveur ait répondu. Après les mêmes vérifications, la commande appelle
  `prepareConnection`, qui met fin aux tentatives du service et retire ce
  tunnel ;
- le service attend entre deux tentatives (`reconnecting` vrai, sans tunnel) :
  les requêtes passent, et ses tentatives continuent jusqu'à la réponse de
  l'API. Si une requête reste sans réponse, une tentative a pu commencer
  entre-temps : la commande relit l'état, met fin à cette tentative si elle dure
  encore, et envoie la requête une seconde fois ;
- une autre connexion a été préparée et le tunnel ne laisse plus rien passer
  (`replaced`, avec `preparing` faux) : la même suite que pour un serveur muet,
  vérifications comprises, n'a lieu que si une requête reste sans réponse.
  Cette requête est alors envoyée une seconde fois ;
- dans les autres cas, y compris avec un service qui ne donne pas de cause,
  le tunnel est laissé tel quel. Il l'est aussi quand la cause a changé entre
  les deux lectures.

Un appel qui touche au tunnel, à la protection ou aux clés peut changer le
chemin vers l'API, même s'il échoue. La commande ferme donc après chacun
d'eux ses connexions HTTP inutilisées, et la requête suivante en ouvre une
autre.

Une préparation, une connexion ou un `reconnect` demandé par un client
n'abaisse jamais la protection en place, quels qu'en soient le protocole et le
propriétaire (root qui prépare pour lui compris). Le kill switch, la
protection DNS et la protection WebRTC restent actifs s'ils le sont, et le
tunnel fractionné en place reste entier (mode, plages, accès au réseau local),
sauf si le client demande `off`. Une préparation de root par-dessus le tunnel
d'un autre compte n'en renforce pas non plus les options avant l'arrêt de ce
tunnel (voir plus haut). Seule la reconnexion automatique suit
toujours ce que le client envoie. Ces options valent pour tout ce qui suit :
routes, pare-feu, DNS, `protection.json` et configurations gardées. Elles ne
prennent fin qu'avec un arrêt qui retire la protection ; quand rien n'est en
place, les options du client s'appliquent telles quelles.

La commande envoie donc les réglages enregistrés, et affiche après la
connexion ce que le service a gardé, d'après le champ `kept` de la
préparation. Un service dont `system.status` n'a pas le champ `preparing`
prendrait les options reçues : la commande y ajoute elle-même les protections
en vigueur. `fuzevpn set` et `fuzevpn split` indiquent « It applies after
fuzevpn disconnect. » quand la modification attend cet arrêt.

Avec `"trackStop":true`, la réponse de `prepareConnection` contient aussi
`kept`, la liste, souvent vide, de ce que cette règle a gardé malgré la
demande (`killSwitch`, `dnsProtection`, `webRtcProtection`, `splitTunnel`), et
`armed` : vrai quand cette préparation a armé la protection alors que le
service n'avait ni protection ni tunnel. Si le compte refuse ensuite
l'appareil avant tout essai de tunnel (`device_limit`,
`subscription_required` ou `email_verification_required`, réponse complète
de l'API), la commande retire cette protection par `wireguard.disconnectAll`
avec sa génération d'arrêt : le réseau reste ouvert, puisqu'aucun tunnel n'a
échoué. L'interface applique la même règle à sa propre commande. Une
protection trouvée en place, un tunnel déjà essayé ou tout autre échec
gardent la protection, décrite comme suit.
Quel que soit l'échec d'une tentative, elle lit `system.status` : sans tunnel
connecté, elle dit au compte propriétaire ce que la protection bloque encore
et que `fuzevpn disconnect` la lève. Le kill switch bloque tout, ou en mode
inclusion les seules adresses de la liste et le DNS. Sans lui, il s'agit du
DNS, d'IPv6 et d'UDP selon les réglages. La cause de l'échec vient ensuite,
en dernière ligne.
`fuzevpn status` affiche aussi la protection partielle. Pour un tunnel qui
n'est pas connecté, il donne la cause (`tunnel.reason`) : le serveur ne répond
plus, le service rétablit l'interface, un autre programme prend le trafic
(`tunnel.detoured`), ou une autre connexion a été préparée.
Une ligne `Protection:` dit alors ce que le kill switch bloque. Pendant
une connexion ou une préparation, et avec un service qui ne donne pas de
cause, l'état affiché est `Connecting`.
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
réponse coupée pendant sa lecture, échec TLS), la commande demande une fois
par tentative au service, par `resolveApiAddresses` avec `apiUnreachable:
true`, si un portail captif l'explique : sur `captive_portal_suspected`, elle
affiche le message du portail. Sinon, elle demande à `system.connectivity` si
l'ordinateur atteint Internet : hors ligne, elle répond `network_unavailable`
(« This computer is not connected to the Internet. »). En ligne, elle indique
que l'API est injoignable alors que la connexion Internet fonctionne. Quand ni
l'API ni les sondes n'ont répondu (`noAnswer`), elle signale l'absence de
réponse des deux. Dans les autres cas ou avec un service plus ancien
(`not_implemented`), elle indique seulement que l'API est injoignable.

La commande rend 0 quand elle réussit, 1 quand elle échoue et 2 quand ses
arguments sont refusés : elle n'a alors rien fait. Une connexion interrompue
par un signal rend 128 plus le numéro du signal. `fuzevpn connect` suit
SIGTERM, ainsi que SIGINT et SIGHUP s'ils n'étaient pas ignorés à son
lancement : `nohup fuzevpn connect` survit à la fermeture du terminal. Quand
plusieurs erreurs surviennent ensemble, chacune a sa ligne.

Les réglages sont ceux du compte qui lance la commande. Sous `sudo`, ce sont
ceux de root : `fuzevpn settings`, `set` et `split` le précisent. La connexion
au démarrage n'appartient qu'à un compte à la fois. Le service ne dit pas aux
autres qu'elle est active : `fuzevpn status` leur indique « off for this
account ». Root peut la remplacer ou la retirer, et la commande l'annonce.

La commande ne contient pas le moteur Stealth et ne demande pas d'entrées à
l'API. Elle garde `stealth` comme préférence de protocole (partagée avec
l'interface) et l'accepte dans `fuzevpn set protocol` et `fuzevpn connect
--protocol`, mais `fuzevpn connect` refuse alors, avant d'armer quoi que ce
soit ou d'appeler l'API, par « Stealth mode is available in the FuzeVPN app;
the command line does not support it yet. » : une connexion WireGuard
directe trahirait ce choix sur un réseau qui la bloque. Il en va de même pour
`amneziawg`. `fuzevpn set protocol` annonce ce refus. Quand le protocole
refusé est celui enregistré, la commande le dit et propose `--protocol
wireguard` ou `fuzevpn set protocol auto`. `fuzevpn status`
affiche `wireguard (stealth)` quand le tunnel passe par le moteur
(`"transport": "stealth"` de `system.status`).

### Adresses de l'API essayées l'une après l'autre

Un réseau peut accepter une connexion TCP qu'il ne sait pas acheminer : une
route IPv6 annoncée sans sortie réelle, une passerelle qui répond à la
place de la destination. La connexion s'ouvre, puis la poignée de main TLS
ne reçoit jamais de réponse. Le repli habituel vers l'adresse suivante ne
joue que tant que la connexion TCP n'est pas établie : la requête attendait
alors tout le délai de la poignée de main (10 s) sur cette adresse et
échouait (`TLS handshake timeout`), alors que l'adresse suivante, en
général l'adresse IPv4, répondait.

Les deux clients mènent donc eux-mêmes la poignée de main, adresse par
adresse, que les adresses viennent du service (`resolveApiAddresses`) ou du
résolveur du système quand rien ne bloque le DNS, dans leur ordre de
préférence. TLS vérifie toujours le nom de l'API (SNI et certificat), quelle
que soit l'adresse.

- `fuzevpn` essaie l'adresse suivante à côté de la précédente dès que
  celle-ci échoue, ou après 1,5 s sans poignée de main terminée ; la
  première adresse qui termine sa poignée de main sert, les autres
  tentatives sont fermées. Une adresse qui répond aussitôt est donc seule
  contactée. Quand aucune ne répond, l'erreur est celle de la première et
  nomme l'adresse (`TLS handshake timeout with ADRESSE:443`).
- La fenêtre fait de même : l'adresse suivante démarre à côté de la
  précédente dès que celle-ci échoue, ou après 3 s sans poignée de main
  terminée. La tentative précédente continue ; la première poignée de main
  terminée sert et les autres sont fermées. L'ensemble reste borné par le
  délai de connexion (10 s). Abandonner la tentative précédente au bout de
  3 s, comme le faisait la fenêtre, faisait échouer toute connexion sur un
  chemin lent (7 à 8 s par connexion, banc du lot 2) dès que l'API avait
  plusieurs adresses, alors que `fuzevpn` y aboutissait.

## Routage

Table dédiée et règles de politique, sans toucher à la route par défaut de
la table principale :

| Priorité | Règle |
| --- | --- |
| 5260 | `fwmark 0x6675 lookup main` (transport du tunnel, connexions du moteur Stealth vers son entrée) |
| 5261 | `to <serveur> ipproto udp dport <port> lookup main` pour le transport UDP direct (aucune en Furtif) ; `from <adresse physique>/32 uidrange 0-0 lookup main` pour chaque adresse IPv4 de l'ordinateur, celles des tunnels de FuzeVPN exceptées, quand une interface applique le contrôle strict du chemin inverse (voir plus bas) |
| 5262 | `to <DNS du VPN> lookup 26229` (DNS toujours dans le tunnel) et `to <réseau du tunnel> lookup 26229` (réseau annoncé avec l'adresse WireGuard ou OpenVPN, par exemple 10.10.0.0/24) |
| 5263 | `to fe80::/10, ff00::/8 lookup main` |
| 5264 | `to <réseau local> lookup main` (si autorisé) et sous-réseaux des ponts locaux de conteneurs/VM (docker0, virbr0…) |
| 5265 | `to <plages exclues> lookup main` |
| 5268 | `iif <tunnel> lookup main suppress_prefixlength 0` (ce qui arrive par le tunnel pour les clients d'un partage de connexion) ; en mode exclusion sans accès au réseau local, `from <plage exclue> to <réseau partagé> lookup main suppress_prefixlength 0` (ce qui leur revient d'une plage exclue par le réseau physique) |
| 5269 | `lookup 26229` |

La table 26229 contient la route par défaut vers le tunnel (ou seulement les
plages incluses) et les routes des DNS et du réseau du tunnel. Une destination
absente de la table retombe sur la table principale.

Ce qu'un tunnel IPv4 seul ne transporte pas y a aussi une route : IPv6 par
défaut (ou les plages incluses IPv6), et chaque serveur DNS IPv6 du VPN, que la
règle 5262 ne laisse donc jamais retomber sur la table principale. Cette route
mène à l'interface du tunnel, où nftables refuse tout IPv6 (étape 2), avec
`fe80::6675`, posée sur l'interface, comme adresse source :

- une route `unreachable` couperait les connexions IPv6 ouvertes depuis
  l'extérieur vers cet ordinateur (SSH) : le noyau cherche la route de la
  réponse sans la marque de la connexion avant que `mark_replies` ne la
  remette ;
- une source globale, ou aucune, ferait passer IPv6 en tête des adresses que
  `getaddrinfo` rend pour un nom qui a les deux familles : un programme qui
  n'essaie que la première échouerait. Avec une source lien-local, IPv4 reste
  en tête, même si le réseau physique a une adresse IPv6 globale.

La route est `unreachable` quand IPv6 est désactivé sur l'interface du tunnel :
le noyau n'y accepte alors ni adresse ni route IPv6. Un tunnel double pile
dont IPv6 est désactivé pendant la connexion prend le routage et le blocage
d'un tunnel IPv4 seul (voir [État du tunnel](#état-du-tunnel)). Les routes et les règles
de chaque famille s'installent séparément : un refus de l'une n'empêche pas
de réparer l'autre.

Les adresses du tunnel sont posées avec `IFA_F_NOPREFIXROUTE` : le noyau
n'ajoute aucune route de préfixe dans la table principale, vers laquelle les
règles renvoient le transport, le réseau local et les plages exclues. Une
adresse IPv4 écrite en IPv6 mappé (`::ffff:a.b.c.d/128`) est refusée, pour
WireGuard comme pour OpenVPN (voir [WireGuard](#wireguard)). Le réseau qu'annoncent les adresses passe donc par la table 26229 avant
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
pont local ou d'un réseau local, changement d'adresse physique, même dans le
même sous-réseau, nouvelle interface de tunnel), le service n'applique que la
différence : il ajoute ou remplace d'abord ce qui manque, puis supprime ce
qui n'est plus voulu. La règle 5269 et la route par défaut de la table ne
disparaissent jamais pendant la mise à jour, et un échec en cours de route
laisse l'ancien routage complet. Le service refait la mise à jour échouée
toutes les 5 s jusqu'à ce qu'elle réussisse ; le journal ne signale que la
première erreur et la réussite.

Les règles ne portent pas de `FRA_PROTOCOL` (voir le commentaire du paquet
netconf). Une règle n'est supprimée que si son sélecteur complet est l'un de
ceux que FuzeVPN crée. Les règles communes à tous les tunnels (5260, 5263,
5269) et celles vers la table 26229 sont toujours les siennes. Une règle
`lookup main` qui dépend de la configuration (5261, 5264, 5265, et 5268 pour
une plage exclue) n'est supprimée que si ce processus l'a ajoutée, ou au
démarrage quand les règles communes encore présentes montrent qu'une exécution
précédente s'est arrêtée sans retirer son routage. Celle de priorité 5268 qui
nomme une interface `fuzevpn-*` est toujours la sienne. La règle d'un autre programme placée à ces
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

Des objets tous présents ne suffisent pas : un autre VPN peut avoir une règle
de priorité plus haute (220 pour strongSwan). Après l'installation, puis à chaque
contrôle, le service demande au noyau la route d'un serveur DNS du tunnel. Si
elle n'y mène pas, la connexion est refusée (`tunnel_failure`, ou
`openvpn_network_configuration_failed` en OpenVPN) au lieu d'être annoncée
établie, et le journal nomme l'interface prise et les règles qui passent
avant.

Si une telle règle apparaît pendant la connexion, le tunnel n'est plus annoncé
connecté (`interfaceLost`), mais il reste en place, sans reprise : une nouvelle
connexion serait refusée elle aussi. Le service n'a rien à réparer :
`system.status` porte alors `detoured: true` dans `tunnel`, et `fuzevpn status`
dit d'arrêter l'autre VPN ou programme. Le tunnel redevient connecté au premier
contrôle (5 s) qui suit la disparition de la règle.

### Adresse physique et chemin inverse

`rp_filter=1`, sur `all` ou sur l'interface, est le [contrôle strict du chemin
inverse IPv4](https://docs.kernel.org/networking/ip-sysctl.html) : le noyau
jette un paquet reçu si la réponse devait partir par une autre interface. Il
cherche cette réponse sans la marque, et la règle 5269 la mène au tunnel. Il
jetterait donc tout ce qui arrive par le réseau physique : les requêtes ARP de
la passerelle, qui perdrait l'ordinateur de vue, les connexions entrantes et
les réponses de l'entrée Stealth. Le contrôle souple (2) et son absence (0) ne
sont pas concernés.

C'est l'interface qui reçoit le paquet qui décide, quelle que soit celle qui
porte l'adresse. Dès qu'une interface, `lo` et celles de FuzeVPN exceptées, est
sous contrôle strict, le service installe donc pour chaque adresse IPv4 de
l'ordinateur (`lo` comprise, sauf 127.0.0.0/8, mais pas celles des tunnels) la
règle 5261 `from <adresse>/32 uidrange 0-0 lookup main` : la
recherche du noyau se fait avec l'adresse de l'ordinateur comme source et
l'uid 0. Les programmes de root qui se lient à cette adresse suivent aussi la
règle. nftables bloque donc ce qui part d'elle hors des exceptions de la chaîne
de sortie (étape 8), même sans kill switch. Ce blocage est en place avant la
règle et ne disparaît qu'après elle ; pendant un changement d'adresse, il
couvre l'ancienne et la nouvelle. Si la suppression des règles échoue, il reste
tant que le pare-feu est armé. Le service ne modifie ni `rp_filter` ni
`src_valid_mark`.

Les adresses et `rp_filter` sont relus à la connexion, à chaque changement de
lien, d'adresse ou de route, et toutes les minutes.

Limite : avec `rp_filter=1`, un port publié par un conteneur n'est pas
joignable depuis le réseau physique pendant la connexion. Le noyau contrôle le
paquet relayé avec l'adresse du conteneur, qu'aucune règle ne distingue de son
trafic sortant. `rp_filter=2` sur l'interface physique lève cette limite.

### Partage de connexion

Un ordinateur qui partage sa connexion (point d'accès de NetworkManager,
systemd-networkd, pont ou simple interface) fait passer ses clients par le
tunnel. La règle 5268 mène ce qui revient du tunnel à leur réseau ; elle
écarte la route par défaut de la table principale. Les nouvelles
connexions venues du côté VPN restent refusées par la chaîne `forward`.

En mode exclusion, ces clients joignent aussi les plages exclues hors du
tunnel. La réponse arrive alors par le réseau physique : une règle 5268 par
plage exclue et par réseau partagé la mène à ce réseau, et le contrôle strict du
chemin inverse accepte la demande par la même règle. Elle nomme toujours les
deux : une règle limitée à la plage ferait suivre la table principale à ce
qu'un programme envoie vers Internet depuis une adresse de l'ordinateur comprise
dans cette plage. Quand l'accès au réseau local est autorisé, les règles 5264
suffisent. Seuls les réseaux privés sont concernés (RFC 1918 et `fc00::/7`).

Un réseau est tenu pour desservi par l'ordinateur quand son interface porte une
adresse IPv4 privée (RFC 1918) et qu'aucune route ne sort de l'ordinateur par
elle. Seules ses réponses DHCPv4 y sont acceptées sous kill switch ou
protection WebRTC, vers une plage privée ou 255.255.255.255, et seulement des
comptes root, `dnsmasq`, `nobody` et `systemd-network`. Avec un tunnel IPv4
seul et sans accès au réseau local autorisé, le refus d'IPv6 ne parvient pas à
ces clients : leurs essais IPv6 expirent, puis ils passent en IPv4.

### Accès Internet porté par un autre tunnel

L'accès IPv4 de l'ordinateur peut lui-même être un tunnel qu'un programme porte
dans ses propres paquets : un autre VPN complet, ou `clatd` (464XLAT) sur un
réseau IPv6 seul. Ces paquets ne portent pas la marque de FuzeVPN. Le kill
switch et la protection WebRTC les bloquent, et sans ces protections le routage
les renvoie dans le tunnel. Cette situation n'est pas prise en charge :
la connexion échoue faute de réponse du serveur
(`tunnel_handshake_timeout` ou son équivalent en OpenVPN) et le journal
nomme l'interface en cause. Il faut arrêter l'autre VPN, ou se connecter
sur un réseau qui fournit IPv4.

## DNS

Un programme résout les noms par `/etc/resolv.conf` (bibliothèque C), par
systemd-resolved (D-Bus, nss-resolve, relais `127.0.0.53`), ou par les deux, et
resolved lit lui-même `/etc/resolv.conf` quand ce fichier n'est pas l'un des
siens. Le service règle donc les deux :

- **systemd-resolved**, dès qu'il tourne et quoi que contienne
  `/etc/resolv.conf` : serveurs du VPN sur le lien du tunnel avec le domaine de
  routage `~.` et la route DNS par défaut, LLMNR et mDNS coupés sur ce lien,
  cache vidé. Le service vérifie sa présence sur le bus sans le démarrer : s'il
  est absent, ou si l'ordinateur n'a pas de bus système (serveur installé sans
  D-Bus), rien n'est attendu ;
- **`/etc/resolv.conf`**, remplacé par un fichier qui nomme les serveurs du VPN,
  sauf s'il ne désigne que le relais d'un resolved qui a pris ces serveurs.

Si resolved refuse les serveurs ou ne répond pas, le fichier suffit à la
connexion, et le service les lui redonne toutes les 5 s (30 s après un appel
resté sans réponse, car ces appels se font sous le verrou du moteur). Si le
fichier ne peut pas être écrit (attribut immuable, disque plein), la connexion
échoue avec `wireguard_dns_configuration_failed` ou
`openvpn_dns_configuration_failed`. Le protocole Automatique s'arrête là : un
autre serveur ou un autre protocole échouerait de la même façon.

DNSSEC et DNS-over-TLS ne sont pas modifiés sur le lien du tunnel : le réglage
global de `resolved.conf` continue de s'appliquer (avec `DNSOverTLS=yes`, le DNS
du VPN doit donc accepter DoT). resolved envoie une requête aux liens dont le
domaine lui correspond le mieux, et à tous ceux qui sont à égalité : un domaine
de recherche reçu par DHCP (`lan`, `home`...) l'emporte sur `~.`, et
NetworkManager pose aussi `~.` sur le lien qui porte la route par défaut.
Pendant le tunnel, les autres liens qui ont des serveurs DNS perdent donc leurs
domaines et leur route DNS par défaut. Leurs valeurs sont sauvegardées (en
mémoire et dans `/var/lib/fuzevpn/resolved-links.backup.json`, liée au
démarrage en cours) puis remises à la fin du tunnel, sauf sur un lien que le
gestionnaire de réseau a reconfiguré entre-temps. Si NetworkManager repousse sa
configuration pendant le tunnel (itinérance, renouvellement DHCP), le service
l'enregistre comme valeur à remettre et la retire de nouveau, au plus 5 s plus
tard. resolved refuse de modifier les liens gérés par systemd-networkd (erreur
`LinkBusy`) : ils gardent leurs domaines, et le pare-feu bloque leurs serveurs
DNS. Toute autre erreur (délai dépassé, redémarrage de resolved) est retentée à
la vérification suivante, et les valeurs sauvegardées en premier restent celles
à remettre. Conséquence voulue : les noms du réseau local (`*.lan`, `*.home`,
`fritz.box`...) ne se résolvent pas tant que le VPN est connecté, sauf si le DNS
du VPN les connaît.

### Sauvegarde de `/etc/resolv.conf`

Le contenu du fichier ou son lien symbolique est sauvegardé dans
`/var/lib/fuzevpn/resolv.conf.backup.json` avant d'être remplacé. Si un autre
programme remplace le fichier pendant la connexion (NetworkManager après un
changement de réseau, par exemple), sa version devient la sauvegarde, puis le
service réécrit la sienne : la fin du tunnel rend la dernière configuration du
système. Un fichier réécrit par un autre programme après la dernière
vérification (déconnexion dans les 5 s qui suivent un changement de réseau, ou
fichier écrit par NetworkManager au démarrage qui suit un plantage) est gardé
tel quel et la sauvegarde, plus ancienne, est supprimée.

Un fichier qui commence par `# Generated by FuzeVPN` n'est jamais sauvegardé
comme configuration d'origine. Quand ce fichier est en place sans sauvegarde
utilisable (perdue, ou illisible : elle est alors renommée en `.corrupt` et non
supprimée), la remise en état le reconstruit depuis la première source
présente : lien vers `/run/systemd/resolve/stub-resolv.conf`, copie de
`/run/NetworkManager/resolv.conf` si elle nomme un serveur, ou lien vers
`/run/resolvconf/resolv.conf`. Un fichier qui porte la marque d'un autre VPN
(voir plus bas) n'est pas une source.
Sans aucune de ces sources, le fichier reste en place et la remise en état
attend, comme après tout autre échec (voir plus bas).

Tailscale et `vpnc-script` (OpenConnect, vpnc) écrivent eux-mêmes ce fichier et
ne remettent pas l'ancien s'ils y trouvent celui de FuzeVPN. Quand la sauvegarde
porte leur marque, le service retient le tunnel qui mène à leur serveur et la
dernière configuration qui n'était pas celle d'un VPN. Il cherche ce tunnel
parmi les routes de toutes les tables, la plus précise d'abord, sans celles de
FuzeVPN : Tailscale a sa propre table (52), que ses règles n'atteignent qu'après
celles de FuzeVPN. À la remise en état, si ce tunnel ne mène plus à ce serveur,
cet autre VPN est arrêté : le service rend la configuration du réseau, celle
qu'il a retenue. La copie de NetworkManager ne la remplace que si elle nomme un
serveur, et si la configuration retenue vient de NetworkManager (première ligne
`# Generated by NetworkManager`) ou est un lien qui ne mène plus à rien : un
fichier que NetworkManager n'écrit pas revient tel quel. Quand aucun tunnel n'y
menait déjà, il fait de même si l'adresse du serveur est privée (ou dans
`100.64.0.0/10`) et que seule la route par défaut du réseau physique la couvre.
Si les routes ne peuvent pas être lues, le fichier de l'autre VPN est rendu.

Quand l'autre VPN était là avant la connexion, la configuration du réseau est
lue à ce moment dans la copie qu'il garde du fichier remplacé, et qu'il supprime
en s'arrêtant : `/etc/resolv.pre-tailscale-backup.conf` pour Tailscale,
`/var/run/vpnc/resolv.conf-backup*` pour `vpnc-script` (la plus récente). Un
fichier de FuzeVPN ou d'un VPN n'y compte pas. Sans copie utilisable, le fichier
est reconstruit comme ci-dessus, depuis la première source présente. Sans aucune
source, la remise en état attend si un tunnel menait à ce serveur ; si aucun n'y
menait à la connexion, l'ordinateur retrouve le fichier qu'il avait.

`vpnc-script` écrit à travers un lien symbolique. Quand `/etc/resolv.conf` est un
lien vers un fichier qui porte sa marque, le lien est sauvegardé avec ce contenu
et suit les mêmes règles : il est remis tant que cet autre VPN tourne, ou si le
fichier a été réécrit depuis. Sinon la configuration du réseau est écrite dans
`/etc/resolv.conf`, qui cesse d'être un lien : le service ne peut pas écrire dans
`/run`. Les fichiers de systemd-resolved font exception : resolved les réécrit à
la remise en état, et le lien est toujours remis.

Démarré pendant la connexion, cet autre VPN a pu garder une copie du fichier de
FuzeVPN et la remettre en place en s'arrêtant, après la fin du tunnel. Le
service relit donc le fichier toutes les 5 s, même sans tunnel : s'il y
reconnaît le sien, il rend la configuration du réseau. Celle-ci n'est plus dans
la sauvegarde, supprimée à la fin du tunnel : tant que le fichier d'un autre VPN
reste en place, elle est gardée dans
`/var/lib/fuzevpn/resolv.conf.network.json`, jusqu'à la connexion suivante, qui
la reprend dans sa sauvegarde, ou jusqu'à ce que le réseau ait retrouvé son
fichier. Quand elle n'est pas connue, le fichier est reconstruit comme
ci-dessus, depuis la première source présente.

### Remise en état

Toutes les fins de tunnel passent par la même remise en état : déconnexion,
bascule vers un autre protocole, connexion annulée ou échouée, tunnel perdu,
arrêt du service, démarrage après un plantage et `fuzevpnd --recover-network`.
Elle a lieu avant la suppression de l'interface et tant que le pare-feu garde
la table du tunnel : aucune requête DNS ne sort entre-temps. La bascule vers un
autre protocole fait exception : la préparation de celui-ci a déjà mis la table
en phase `prepared`, qui ne bloque le DNS hors du tunnel qu'avec le kill switch
ou la protection DNS. Sans rien de FuzeVPN en place, la remise en état ne touche
ni au fichier ni à resolved.

resolved garde les serveurs du VPN qu'il a lus dans le fichier de FuzeVPN, et les
écrit dans `/run/systemd/resolve/resolv.conf`. Il ne relit pas
`/etc/resolv.conf` quand ce fichier redevient un lien vers l'un des siens ou vers
un fichier absent, ni quand il n'y en a plus. La remise en état se fait donc dans
cet ordre :

1. si `/etc/resolv.conf` doit retrouver l'un de ces états, un fichier sans serveur
   prend d'abord sa place ; sinon la configuration d'origine est remise ;
2. `RevertLink` sur l'interface du tunnel fait oublier ses serveurs à resolved,
   qui relit `/etc/resolv.conf` et réécrit ses fichiers. Quand l'interface
   n'existe plus, le service crée le temps de l'appel une interface TUN
   (`fuzevpn-dns`), jamais activée et supprimée par le noyau avec le service.
   `RevertLink` n'est jamais appelé sur une interface physique : il effacerait
   les DNS posés par le gestionnaire de réseau ;
3. le lien symbolique est remis, ou le fichier retiré s'il n'y en avait pas,
   puis le routage DNS des autres liens.

La sauvegarde n'est supprimée qu'une fois ces étapes réussies. Après un échec, la
déconnexion se termine quand même, `system.status` et `networkProtectionStatus`
(des deux protocoles) répondent `resolverPending: true`, et le service recommence
à la vérification suivante puis toutes les 30 s, même sans tunnel ni protection.
Le démarrage suivant recommence aussi. `fuzevpn status`,
`fuzevpn disconnect` et `fuzevpn logout` le disent. L'interface affiche que le VPN
est arrêté et que le DNS n'est pas encore rétabli, sans annoncer de blocage, et
retire ce message dès que le service a réussi.

### Contexte SELinux

Sous SELinux, chaque remplacement (fichier ou lien) prend le contexte du
fichier qu'il remplace (`net_conf_t`), posé sur le fichier temporaire avant
son renommage. Un fichier créé par le service dans `/etc` aurait sinon le
type du dossier, `etc_t`, et NetworkManager ne pourrait plus remplacer
`/etc/resolv.conf`, même après la déconnexion ou la désinstallation : les DNS
d'un nouveau réseau ne seraient plus appliqués. C'était le cas jusqu'à la
1.0.2 ; le script d'installation du paquet lance `restorecon` sur
`/etc/resolv.conf` là où SELinux est actif, pour rendre son type à un fichier
resté en `etc_t`. Un contexte qui ne peut pas être posé est noté dans le
journal, et le DNS du tunnel est appliqué quand même. Quand un autre programme
a supprimé le fichier, le remplacement prend le dernier contexte lu, gardé dans
la sauvegarde. Limite : un fichier supprimé puis recréé avec un mauvais contexte
par un autre programme garde ce contexte.

## Choix du protocole

Sous Linux, l'application propose **Automatique**, **WireGuard**,
**AmneziaWG**, **OpenVPN** et **Furtif**. L'absence de préférence vaut
**Automatique**. Une valeur enregistrée reste prioritaire, y compris si
l'utilisateur avait choisi WireGuard ou OpenVPN avant la mise à jour.
Une préférence illisible ou inconnue suspend la connexion.

Pour une connexion automatique, l'application garde le même appareil
et le même nœud du début à la fin. Elle essaie les étapes compatibles
avec ce nœud et s'arrête dès que le tunnel fonctionne.

1. WireGuard direct.
2. [AmneziaWG](#amneziawg) avec la clé et le profil propres à ce protocole.
3. [Furtif](#mode-furtif-stealth) avec le profil WireGuard actif. Cette
   étape commence toujours par la première entrée de l'API.

Un choix manuel lance uniquement le mode choisi. OpenVPN exige ce choix,
même sur un nœud qui ne propose qu'OpenVPN. La reconnexion automatique
peut rétablir un tunnel OpenVPN choisi manuellement.

En mode Automatique, lors d'une reconnexion, l'application réévalue
les étapes sur le réseau courant si elle peut confirmer que le tunnel
précédent correspond au serveur choisi (voir
[Reconnexion automatique de la fenêtre](#reconnexion-automatique-de-la-fenêtre)).
Le service seul réutilise la configuration enregistrée, notamment au
démarrage de l'ordinateur.

L'interface passe à l'étape suivante quand la poignée de main d'un tunnel
échoue, ou quand l'API refuse seulement le profil de l'étape en cours :

- HTTP 429, 5xx, 400, ou 404 si la liste contient toujours l'appareil ;
- `server_full`, `wireguard_profile_exists` ou `amneziawg_profile_exists` ;
- activation AmneziaWG qui ne se termine pas à temps, ou profil AmneziaWG que
  cette version ne sait pas lire.

Un tel refus n'est pas pris pour un blocage du réseau. Après un refus de
WireGuard, Furtif n'est pas essayé, car il porte le même profil. Un 429 fait
exception : les entrées furtives déjà reçues et encore valides servent.
Deux cas arrêtent la tentative sur un refus de WireGuard. Un appareil qui se
trouve ailleurs doit d'abord changer de serveur, ce que seule cette étape
demande. Un ordinateur sans appareil a reçu une erreur 5xx : l'inscription a
pu avoir lieu, et une seconde créerait un autre appareil. Un profil AmneziaWG
qui désigne un autre appareil ou un autre serveur arrête aussi la tentative.

Un refus du compte, de la session ou de l'appareil, une clé révoquée, une
annulation, une erreur locale, un portail captif, une horloge suspecte ou
l'absence de réseau interrompent la tentative. L'indisponibilité de l'API
peut laisser les profils déjà en cache utilisables, même si le service ne
sait pas dire si Internet fonctionne. Elle ne prouve aucun blocage d'un
transport VPN.

Une étape sautée d'après la [mémoire du réseau](#mémoire-du-réseau) est
essayée une fois si Furtif échoue, est refusé ou n'est pas disponible. La
fenêtre n'annonce l'échec de tous les protocoles qu'ensuite. Tant que
l'enchaînement continue, elle affiche une préparation, pas l'échec d'une
étape. Un refus d'une étape s'affiche seulement si aucune n'aboutit. Le
choix d'un serveur complet pour un protocole n'est retiré que dans ce cas.

La [politique de transport](../lib/core/transport_policy.dart) choisit le
serveur et ordonne les replis. Le [contrôleur](../lib/automatic_connection.dart)
vérifie les moteurs au moment de les utiliser. Si les deux transports directs
sont différés, il vérifie d'abord Furtif. Une réponse positive sert
immédiatement. Une réponse négative est réévaluée après les essais directs,
qui peuvent avoir rendu un profil utilisable.

Lorsqu'une étape signale un problème de capacité, le contrôleur conserve
la première demande de rafraîchissement du catalogue jusqu'à l'échec final.
Une connexion réussie ou une annulation abandonne cette demande.

Quand le serveur refuse une clé révoquée ou que le service ne peut pas la
lire, « Créer une nouvelle identité » remplace seulement la clé concernée,
WireGuard ou AmneziaWG, même en mode Automatique. L'autre clé reste en place,
ainsi que l'appareil s'il a un profil AmneziaWG. L'enchaînement reprend
ensuite.

Si la commande inscrit elle-même un nouvel appareil, par exemple après
une clé révoquée, elle poursuit les étapes avec cet appareil. Un appareil
remplacé par un autre client arrête la tentative.

### Appareil et emplacement vérifiés

La fenêtre et la commande `fuzevpn` partagent l'appareil de l'ordinateur.
L'une peut donc le remplacer ou le déplacer à l'insu de l'autre. Sous
Linux, avant d'activer la protection et de contacter l'API pour une
connexion ou un changement de serveur, la fenêtre relit la liaison
`current_device_id`. Elle relit ensuite la liste des appareils dans les cas
suivants :

- la liaison a changé ;
- l'emplacement de l'appareil est incertain ;
- le protocole est OpenVPN, dont le profil dépend de cet emplacement.

L'emplacement devient incertain dans ces cas :

- un autre client s'est connecté ;
- un autre client commence ou cesse de préparer une connexion (`preparing`) ;
- `selected_location` a été changé ailleurs ;
- des événements du service ont été perdus ;
- une demande de déplacement a été envoyée, puis est restée sans réponse, a
  été annulée ou perdue.

Les activations reçues auparavant ne sont alors plus considérées comme
récentes. Une liste lue ensuite, ou une nouvelle inscription acceptée, lève
le doute. Si rien n'est incertain, la fenêtre ne demande pas la liste : un
profil gardé reste utilisable quand l'API est injoignable.

Si la liste est nécessaire mais illisible, la tentative s'arrête avec un
message. Aucune protection n'est activée, aucun appareil n'est oublié et
un tunnel déjà actif reste en place. Il y a une exception. Quand l'API ne
répond pas du tout, une connexion demandée par l'utilisateur, sauf en
OpenVPN, continue vers le dernier emplacement connu si la fenêtre a gardé un
profil pour lui. Au pire, le serveur qui n'a plus cet appareil ne répond pas.

Rattacher une clé ne précise aucun emplacement : l'API renvoie la
configuration du serveur où se trouve l'appareil. La fenêtre vérifie donc
cet emplacement dans la liste avant et après le rattachement d'une clé
WireGuard, y compris en arrière-plan. La réponse AmneziaWG contient déjà
l'emplacement. Un profil OpenVPN ne le précise pas non plus : la fenêtre
relit la liste après l'avoir reçu et avant d'ouvrir le tunnel. En cas
d'écart, la configuration est abandonnée. Un certificat renouvelé fait
exception : le tunnel s'ouvre vers l'emplacement que donne cette liste, et
c'est lui qui s'affiche.

Avant chaque demande qui désigne un emplacement, la fenêtre l'annonce au
service par `wireguard.deviceMoved` et attend sa réponse pendant 5 s au
plus. Un arrêt signalé à ce moment empêche l'envoi de la demande. Après un
refus définitif, ou quand aucune connexion à l'API n'a pu être ouverte pour
cette demande, l'appareil n'a pas bougé : la fenêtre annonce de nouveau
l'emplacement précédent s'il est connu, et n'en doute pas. Le code
`location_migration_pending` n'est pas un tel refus : un
déplacement est déjà en cours, et l'emplacement reste incertain jusqu'à la
liste suivante. Elle joint aussi `locationId` aux quatre méthodes qui
ouvrent un tunnel.

Le service compare l'appareil attendu à celui de l'ordinateur et peut
répondre `device_changed`. Cette réponse n'est pas un arrêt demandé par
l'utilisateur. La fenêtre termine la tentative, relit la liste et propose
de réessayer.

Quand l'API ne trouve plus l'appareil (`404`), la fenêtre garde la
protection et relit la liste. Elle oublie l'appareil seulement si cette
liste confirme son retrait. Une carte propose alors de se connecter pour
ajouter de nouveau l'ordinateur. Un changement de serveur suit la même
règle : le serveur choisi est enregistré, et le nouvel appareil y est
inscrit. Si le retrait est connu quand l'utilisateur confirme le
changement, ou si la liste relue à ce moment le montre, l'inscription a
lieu aussitôt.

La fenêtre enregistre le retrait dans la clé `device_removed`, avec le
`user_id` du compte. Elle le fait quand elle retire elle-même l'ordinateur
et quand une liste lue avec succès ne contient plus son appareil. Elle
relit d'abord `current_device_id`, écrit la clé, puis efface la liaison par
`compareAndSet`. Si un autre client vient de lier un appareil, elle
supprime la clé et n'affiche rien. Le retrait reste enregistré après une
déconnexion du compte ou une fermeture de la fenêtre. La liaison qu'un autre
compte a laissée sur l'ordinateur manque aussi dans la liste et suit la même
règle. La carte dit donc seulement que l'ordinateur n'est pas enregistré dans
le compte.

Tant que cette clé désigne le compte connecté, ni la préparation en
arrière-plan, ni la connexion au lancement, ni la reconnexion automatique
n'inscrivent l'ordinateur. Chacune lit la clé avant d'inscrire. Une
tentative de connexion s'arrête alors sur la carte « Appareil non
enregistré », et une connexion au lancement n'active aucune protection. Une
tentative que l'utilisateur n'a pas demandée ne remplace pas non plus une clé
révoquée : la fenêtre relit la liste et, si elle confirme le retrait,
l'enregistre. La
préparation en arrière-plan fait de même après le refus de la clé ou de
l'appareil. La carte s'affiche aussi sans tentative de connexion, dès que la
fenêtre constate le retrait, sauf si un autre avis est déjà affiché. Elle
disparaît quand un appareil est de nouveau lié.
Sans ces refus, une liaison absente permet toujours une inscription, comme
après une déconnexion puis une reconnexion au compte.

Seule une connexion demandée par l'utilisateur efface la clé, dès que l'API
a confirmé l'appareil. Si le service ne peut pas lire ou écrire cette clé,
la fenêtre n'inscrit rien d'elle-même et se souvient du retrait jusqu'à sa
fermeture.

### Ouverture de la fenêtre et connexion au lancement

La fenêtre observe d'abord. Elle lit `system.status` et n'envoie aucune
commande tant que le service rétablit un tunnel (`reconnecting`), qu'un
client prépare une connexion (`preparing`), qu'un tunnel est en place ou que
le VPN appartient à un autre compte. Elle relit l'état juste avant sa
première commande. Pendant la préparation d'un autre client sous kill
switch, la page Connexion indique que la préparation continue et que le
trafic reste bloqué. Sans trafic bloqué, elle affiche « Préparation de la
connexion ». Voir aussi
[État du trafic et motif affichés](#état-du-trafic-et-motif-affichés).

La connexion au lancement est une seule demande (`lib/launch_connection.dart`),
créée à l'ouverture. Elle attend ce qui lui manque, puis se termine d'une de
ces façons :

- servie : un tunnel de ce compte est connecté, ou une tentative a eu lieu,
  quel que soit son résultat ;
- annulée : un arrêt reçu depuis l'ouverture, une déconnexion du compte, une
  autre commande de connexion, un changement de serveur accepté avant la
  fermeture de la fenêtre, ou un ordinateur retiré du compte ;
- expirée : cinq minutes après l'ouverture.

Un service arrêté, un réglage que le magasin n'a pas pu donner, un compte
qui n'est pas encore vérifié, un catalogue injoignable ou le VPN d'un autre
compte laissent la demande en attente. La fin du VPN d'un autre compte n'est
pas un arrêt. Un arrêt antérieur à l'ouverture ne compte pas non plus : une
fenêtre fermée puis rouverte se connecte de nouveau si le réglage est actif.

Quand une protection est en place sans tunnel et que personne n'agit :

| Situation | Action de la fenêtre |
| --- | --- |
| Le service sait rejouer le tunnel (`resumable`), reconnexion automatique ou connexion au lancement active | Un seul `reconnect`, sans demande à l'API |
| Il ne le sait pas, ou ce `reconnect` a échoué, et la connexion au lancement est active | Une tentative par le chemin de « Réessayer », sans lever le kill switch |
| Aucun des deux réglages ne le permet | Rien : le blocage et « Réessayer » restent affichés |
| Service antérieur, qui n'annonce pas `preparing` | Rien : « Réessayer » reste affiché |

Un tunnel silencieux (`serverSilent`, `replaced`) n'est remplacé qu'après
une seconde lecture, cinq secondes plus tard. Un retour du réseau relance ce
délai. Avant de rejouer un tunnel `serverSilent`, la fenêtre fait les mêmes
vérifications que pour une connexion demandée
(voir [Accès à l'API](#accès-à-lapi-pendant-un-changement-de-tunnel)) : hors
ligne ou sans OpenVPN, elle garde ce tunnel et dit pourquoi. À l'ouverture,
la demande attend alors le retour du réseau. Elle n'est servie que si le
tunnel ne revient pas avec lui.

À l'ouverture, la fenêtre n'arme aucune reconnexion automatique : un
changement de réseau ou une sortie de veille ne connecte donc rien et
n'active aucun kill switch après la fin du VPN d'un autre compte.

Un changement de serveur accepté avant la fermeture est suivi jusqu'à sa
fin, sans connexion au lancement. La page Connexion indique alors que
l'utilisateur peut se connecter. Sous une protection, c'est « Réessayer »
qui reprend ce suivi.

Si le catalogue n'a pas pu être lu, une connexion demandée le relit avant de
conclure que l'emplacement choisi n'existe plus. En cas de nouvel échec, la
page donne la cause. Un retour du réseau pendant l'ouverture relance la
lecture dès que la fenêtre est prête.

### Reconnexion automatique de la fenêtre

Sous Linux, une seule des deux reprises agit à la fois après une coupure que
l'utilisateur n'a pas demandée. Le service commence
(voir [Tunnel perdu](#tunnel-perdu--reprise-par-le-service)). La fenêtre
prend la suite s'il n'aboutit pas (`lib/automatic_recovery.dart`).

Quand un tunnel affiché comme connecté est perdu et que la reconnexion
automatique est active, la fenêtre retient le protocole, le transport et la
ville, si elle est confirmée. Elle les garde si le service cesse de répondre
entre-temps. Une nouvelle connexion, un arrêt, une
déconnexion du compte ou la désactivation du réglage efface cette demande.
Sans protection en place, le choix d'une autre ville ou d'un autre protocole
l'efface aussi. Une fenêtre qui s'ouvre n'en crée pas.

La fenêtre lit ensuite `system.status`. La première ligne qui convient
s'applique :

| Situation | Fenêtre |
| --- | --- |
| VPN d'un autre compte, changement de serveur en cours, service sans réponse | Observe |
| Une commande prépare une connexion (`preparing`) | Observe, sans limite |
| Le service reconnecte (`reconnecting`) | Observe pendant 60 s, puis prend la suite si elle peut reconstruire le tunnel et que l'accès à Internet est vérifié. Sinon, elle observe et vérifie de nouveau toutes les 60 s |
| `connecting` ou `interfaceLost`, `detoured` compris | Observe : le tunnel peut revenir seul |
| `serverSilent` ou `replaced` | Agit après une seconde lecture, cinq secondes plus tard. Un retour du réseau ou une sortie de veille relance ce délai |
| Aucune de ces annonces | Agit |
| Service antérieur, qui n'annonce pas `preparing` | Envoie un `reconnect`, puis reconstruit le tunnel si le service ne rejoue rien |

Observer n'envoie aucune commande au service. L'accès à Internet est vérifié
quand l'API vient de donner la liste des appareils. En mode Automatique, une
configuration encore valable d'un autre transport suffit si
`system.connectivity` répond `online`.

Pour agir, la fenêtre attend 3 s, puis 6, 12, 24 et 48 s, puis 5 min entre
deux essais, sans dernier essai. Elle relit l'état juste avant sa première
commande : si le tunnel est revenu ou si un autre client prépare une
connexion, elle n'envoie rien.

- Elle reconstruit le tunnel par le chemin d'une connexion si le compte est
  chargé, si la ville retenue est toujours la ville choisie, et si
  l'ordinateur n'a pas été retiré du compte. En mode Automatique, elle
  reprend toutes les étapes. Avec un protocole choisi, elle garde le
  transport perdu. En OpenVPN, elle demande un nouveau certificat si besoin.
- Si elle ne le peut pas, ou si l'API est injoignable avant toute commande de
  connexion, elle envoie un seul `reconnect` par essai quand le service sait
  rejouer le tunnel (`resumable`). Un certificat OpenVPN expiré ou refusé
  n'est pas rejoué. Un certificat seulement soupçonné
  (`openvpn_client_certificate_unconfirmed`) l'est.
- Sinon, elle observe et affiche « Réessayer » sous le kill switch.

Les autres règles restent les mêmes : le kill switch reste en place pendant
tous les essais, et une protection en cours n'est jamais abaissée.

Le service numérote ses arrêts depuis son propre démarrage. Après
`restarted` ou `historyLost`, la fenêtre lit donc `stopped` : vrai, elle
abandonne la reprise ; faux, elle la garde avec sa ville. Un service
antérieur n'envoie pas `stopped`. La fenêtre garde alors la reprise après
`restarted` et l'abandonne après `historyLost`.

La ville affichée revient avec le tunnel quand le service le rétablit. Elle
devient inconnue si un autre client a ouvert le tunnel, si l'historique est
perdu pendant qu'un tunnel est connecté, ou si le VPN appartient à un autre
compte. Après un redémarrage du service, le tunnel doit avoir le même
protocole et le même transport, et `selected_location`, relue à ce moment,
doit toujours désigner cette ville : `fuzevpn` a pu se connecter ailleurs
avant que la fenêtre suive de nouveau le service. Une connexion que la
fenêtre fait elle-même après ce redémarrage garde sa ville, même si le
redémarrage n'est annoncé que pendant l'essai : le service a comparé la
génération des arrêts avant d'ouvrir ce tunnel.

Tant qu'elle affiche un blocage ou une erreur, la fenêtre relit l'état toutes
les 20 s environ, même si la reconnexion automatique est désactivée. Un
tunnel de nouveau connecté s'affiche avec sa ville. Sans tunnel connecté, la
cause d'un échec reste affichée. Seul un texte tiré de l'état du service
change avec cet état.

Un tunnel connecté est réévalué après un changement de réseau ou une sortie
de veille, sauf pendant qu'un autre client prépare une connexion. Si l'API
refuse la demande, le tunnel et sa durée sont conservés, et aucune
notification n'est envoyée. Il en va de même si le service refuse de préparer
la protection : la fenêtre ne le redemande qu'au changement de réseau suivant.

### État du trafic et motif affichés

Sous Linux, la page Connexion montre deux informations séparées : l'état du
trafic et le motif du dernier échec.

L'état « Trafic bloqué par le kill switch » s'affiche dès que la protection
bloque le trafic sans tunnel connecté, quel que soit le motif. « Réessayer »
et « Déconnecter » sont alors proposés tous les deux. « Réessayer » dépend de
cet état, jamais de la présence d'une carte : une carte qui le propose déjà
n'est pas doublée. Cette nouvelle tentative ne lève pas la protection.

Avec une protection partielle, la page dit toujours que le trafic n'est pas
entièrement bloqué : dans le texte du motif, ou à côté de la carte quand le
motif est une carte. Le menu de l'icône et la confirmation de « Quitter » le
disent aussi. Le kill switch d'une inclusion compte comme une protection
partielle, car il ne bloque que le DNS et les adresses de la liste. La fenêtre
le sait par `splitTunnel`. Un service antérieur n'envoie pas ce membre dans
`networkProtectionStatus` : le blocage est alors présenté comme complet.

Le motif est la carte du refus de l'API, le texte du dernier échec ou, à
défaut, ce que le service annonce :

| Annonce du service | Texte |
| --- | --- |
| `serverSilent` | Le serveur VPN ne répond plus. |
| `interfaceLost` | Le service rétablit la connexion VPN. |
| `interfaceLost`, `detoured` | Un autre VPN ou programme prend le trafic de cet ordinateur. Arrêtez-le : la connexion reprendra seule. |
| `replaced`, sans préparation en cours | Une autre connexion a été préparée. La précédente ne laisse plus passer le trafic. |
| Tunnel perdu | La connexion VPN s'est interrompue. Le kill switch bloque toujours le trafic réseau. |
| Tunnel perdu, `reconnecting` | Le même texte, suivi de « Le service rétablit la connexion VPN. » |
| `preparing` par un autre client | La préparation continue. Internet reste bloqué jusqu'à la connexion ou à l'arrêt des protections. |

Le service peut garder un tunnel sans aucune protection alors que son trafic ne
passe plus (`replaced`). Le motif, « Réessayer » et « Déconnecter »
s'affichent alors aussi : seuls un arrêt ou une nouvelle connexion retirent ce
tunnel.

Un échec donne le même motif avec ou sans kill switch, y compris quand le
service refuse de préparer la protection, et que la connexion ait été
demandée, faite à l'ouverture ou tentée automatiquement. « La reconnexion
automatique a échoué. » n'est affiché que faute d'un motif plus précis. Sous
une protection partielle, le motif précède le texte qui dit ce qui n'est pas
bloqué. Avec un service antérieur, qui n'annonce pas `preparing`, la page ne
parle jamais d'une préparation en cours ailleurs.

Le motif du dernier échec reste affiché tant que la protection reste en place.
Pendant que le service rétablit la connexion, « Le service rétablit la
connexion VPN. » le suit. La préparation d'un autre client prend sa place,
carte comprise, et le motif revient si elle se termine sans tunnel.

Le VPN d'un autre compte passe avant tout motif, carte comprise. Une carte qui
reste vraie, comme « Appareil non enregistré », revient quand ce compte libère
le VPN.

Trois textes demandent de déconnecter le VPN d'abord : le portail captif,
l'horloge fausse et l'adresse comprise dans une plage exclue. Ils ne le font
que tant qu'un tunnel ou une protection reste en place. Sinon, ils demandent
seulement d'ouvrir la page de connexion du réseau, de corriger l'heure ou de
retirer la plage, puis de réessayer. Le texte affiché suit l'état du VPN, sur
la page de connexion comme dans les avis du compte, des appareils, de
l'abonnement, du bloqueur de publicités et du changement de serveur.

Un motif disparaît avec sa cause :

- au début de chaque connexion demandée dans la fenêtre ;
- à la fin du délai annoncé par le serveur (`Retry-After`), pour le refus qui
  le donne : la carte compte les secondes restantes, puis disparaît, et la
  page garde l'état du VPN et le bouton qui permet de réessayer ;
- quand un tunnel de ce compte est connecté, même ouvert par la commande ;
- quand le tunnel est perdu ou que le service ne répond plus, pour un refus
  reçu pendant que ce tunnel était connecté : la page dit alors pourquoi plus
  rien n'est connecté ;
- au choix d'un autre serveur, pour un refus du précédent (serveur complet,
  disponibilité inconnue, serveur indisponible, protocole qu'il ne propose
  pas) ;
- au choix d'un autre protocole, pour un refus propre à l'ancien ;
- quand la liste des appareils montre une place libre, pour la limite
  d'appareils, ou quand l'abonnement est de nouveau actif ;
- au retour du réseau ou à la sortie de veille, pour « Aucune connexion
  Internet » : la fenêtre demande une fois `connectivity` au service, et garde
  le texte tant que la réponse n'est ni `online` ni `captivePortal` ;
- à la première réponse du service, pour « Le service FuzeVPN ne répond pas »
  et « Le service FuzeVPN redémarre ou est occupé » ;
- quand un autre compte libère le VPN, pour le texte qui le concernait ;
- après un arrêt fait par un autre client.

Sans protection en place, la fenêtre revient alors à « Non protégé » au lieu
de garder une erreur sans texte. Un refus qui concerne le compte reste
affiché après un changement de serveur ou de protocole.

Une protection levée dont la table n'est pas encore retirée
(`releasePending`) garde son texte quand l'utilisateur change de protocole.
La fenêtre revient à l'état déconnecté une fois la table retirée.

Quand le service n'a pas encore rétabli les réglages DNS de l'ordinateur
(`resolverPending`), rien n'est bloqué. La fenêtre affiche « Non protégé » et
un avis qui dit que certains sites peuvent ne pas s'ouvrir, que le service
réessaie et, si cela dure, de le redémarrer. L'avis ne remplace pas le motif
d'un échec. Il disparaît avec le contrôle qui suit le rétablissement (toutes
les 4 s) ou à la connexion suivante. Un service qui n'annonce pas ce
membre n'en affiche aucun.

Les notifications suivent les mêmes états. Le trafic bloqué est annoncé une
seule fois : à la coupure du tunnel, à l'échec d'une connexion, ou quand un
changement de serveur s'arrête ou n'est plus suivi sans qu'une connexion ait
eu lieu. Un changement encore suivi n'est pas annoncé, ni un changement dont
l'utilisateur a annulé la connexion. Les essais suivants sous le même blocage,
automatiques ou demandés, n'annoncent plus que le succès. Un tunnel connecté
ou un arrêt met fin à l'épisode. Quand un autre client prépare une connexion,
par exemple `fuzevpn connect` avec un autre protocole, la coupure n'est
annoncée que si cette préparation se termine sans tunnel. Avec un tunnel, seule
la connexion est annoncée. Pendant une connexion, l'échec d'un protocole n'est
pas annoncé : seul le résultat de la connexion l'est. Un arrêt demandé n'envoie
pas d'alerte de blocage, sauf si la protection n'a pas pu être retirée.
L'alerte et le menu de l'icône disent alors que le réseau reste bloqué.

### Accès à l'API pendant un changement de tunnel

Une connexion HTTP ouverte à travers un tunnel ne sert plus à rien une fois
ce tunnel arrêté : la demande suivante attendrait 20 s sans réponse. Sous
Linux, la fenêtre abandonne donc ses connexions inutilisées après chaque
réponse, réussie ou non, d'une méthode `wireguard` ou `openvpn` qui peut
changer le tunnel ou la protection. Les lectures d'état,
`resolveApiAddresses`, `getPublicKeyForPreparation`, `updateStealthEntries`
et `deviceMoved` n'y changent rien. Les demandes en cours gardent leur
connexion.

Un tunnel dont le serveur ne répond plus reçoit encore tout le trafic, y
compris les demandes à l'API. Avant la première demande d'une connexion,
d'un nouvel essai, d'une reconnexion ou d'un renouvellement, la fenêtre lit
donc `tunnel.reason` dans `system.status` :

- `serverSilent`, ou `connecting` pendant un essai du service
  (`reconnecting`) : elle envoie `prepareConnection` sur le protocole de ce
  tunnel et relit l'état. Si la raison n'a pas changé, elle envoie
  `suspendForMigration`. La protection reste en place et l'API redevient
  joignable à côté du tunnel. Un essai du service se termine dès
  `prepareConnection` ;
- `replaced`, sans préparation en cours : elle envoie d'abord ses demandes. Si
  l'une n'obtient aucune réponse, elle suspend le tunnel de la même façon et
  renvoie cette demande, une seule fois par commande ;
- aucun tunnel, mais `reconnecting` : elle envoie aussi ses demandes d'abord.
  Si l'une n'obtient aucune réponse avant la préparation de la connexion, elle
  relit l'état, met fin à l'essai du service s'il y en a un, puis renvoie
  cette demande, une seule fois par commande ;
- toute autre valeur, ou aucune : elle n'arrête rien. `connected: false` ne
  suffit jamais, car le tunnel peut revenir seul.

Avant de préparer ou de suspendre quoi que ce soit, elle vérifie que la
connexion demandée est possible. Si OpenVPN est choisi mais absent, ou si
`system.connectivity` répond `offline` en moins de 2 s, la tentative s'arrête
avec ce motif et le tunnel reste en place. Il redevient connecté seul quand
le réseau revient.

Si la protection appartient à un autre compte, la tentative s'arrête sans
demande à l'API ni écriture.

### Réglages enregistrés et options en cours

Sous Linux, la fenêtre distingue deux données. Les réglages enregistrés
(`security_settings` et `split_tunnel_settings`), partagés avec `fuzevpn`,
valent pour la prochaine connexion. Les options en cours sont celles que le
service applique : la fenêtre les lit dans le champ `protection` de
`system.status`. Un tunnel actif garde ses options, et une connexion faite
par `fuzevpn` à sa place les garde aussi. Seule une déconnexion y met fin.
Quand un essai échoue ou qu'un tunnel est perdu sans laisser de protection,
aucune option n'est plus en cours.

La fenêtre relit les deux enregistrements avant chaque connexion ou
reconnexion, à l'annonce `preferencesChanged` et au retour du service, après
ses propres écritures en attente. Une tentative garde les réglages lus à son
début. Si `fuzevpn` a désactivé la reconnexion automatique, l'essai en
attente est annulé.

Si un enregistrement est illisible ou si le stockage ne répond pas, la
fenêtre garde les derniers réglages qu'elle a lus. Sans lecture précédente,
elle active toutes les protections et laisse le tunnel fractionné désactivé.
Elle l'indique sur la page Connexion et n'écrit rien d'elle-même. Un stockage
qui n'a pas répondu est relu dès que le service donne son état ou redémarre.

Une modification relit l'enregistrement, change le seul champ demandé et
l'écrit par `store.compareAndSet`, dans la limite de quatre tentatives. Un
stockage qui ne répond pas fait refuser la modification. Un
`security_settings` illisible est remplacé par toutes les protections
actives, sauf le choix qui vient d'être fait. Un `split_tunnel_settings`
illisible reste intact jusqu'à `fuzevpn split reset --confirm`. Si le service
ne sait pas conditionner l'écriture de `security_settings`, la fenêtre
demande de le mettre à jour. Le format accepté est celui du service : les
tests des deux côtés lisent les mêmes exemples, dans
`daemon/internal/api/testdata/settings_records.json`. Sous Windows, ces
réglages sont lus au démarrage de la fenêtre et la lecture du tunnel
fractionné reste plus tolérante.

Avant une connexion, une reconnexion ou une suspension, la fenêtre lit
l'état complet du service. Elle envoie `prepareConnection` si une protection
est en place, si le service reconnecte ou si le kill switch est enregistré
comme actif. Dans les autres cas, elle relève seulement la génération des
arrêts. Elle envoie les réglages enregistrés, et le service y ajoute les
options en cours. Un service dont l'état ne contient pas `preparing`
remplace au contraire ses options par celles qu'il reçoit : la fenêtre
ajoute alors elle-même les protections en place, et garde le tunnel
fractionné en cours.

Un changement de serveur et un renouvellement OpenVPN préparent la
protection sur le protocole du tunnel actif, le suspendent avec
`suspendForMigration`, puis préparent le protocole suivant. Ils ne
déconnectent jamais, même sans kill switch : la protection DNS et la
protection WebRTC restent donc en place pendant le changement. Le
protocole suspendu est celui du tunnel que décrit l'état du service, même
si la protection a déjà été préparée pour un autre.

Quand l'utilisateur confirme un changement de serveur, la fenêtre Linux
contrôle d'abord :

- la session, l'appareil et le serveur choisi ;
- la ville à laquelle revenir en cas de refus. C'est celle du tunnel ou, si
  un autre client l'a ouvert, celle que la liste des appareils donne à ce
  moment ;
- les délais `Retry-After` en cours pour une demande dont ce changement a
  besoin. La page indique alors le temps qui reste.

Si un contrôle échoue, le tunnel reste ouvert, aucun déplacement n'est
demandé à l'API et la sélection ne change pas. Un renouvellement OpenVPN
demandé pendant un tel délai laisse aussi le tunnel en place.
Elle enregistre ensuite le nouveau serveur dans `selected_location`, puis
suspend le tunnel. Le changement se termine alors de l'une de ces façons :

- l'API accepte : la connexion s'ouvre vers le nouveau serveur, aussitôt ou
  à la fin du déplacement ;
- l'API refuse de façon définitive, ou aucune connexion à l'API n'a pu être
  ouverte alors que l'ordinateur a accès à Internet : la fenêtre remet la
  sélection précédente, sauf si un autre choix a été enregistré entre-temps,
  et rouvre une fois le tunnel précédent avec le même protocole. Le motif
  reste affiché ;
- la réponse est perdue, la session a expiré ou un autre déplacement est en
  cours : le nouveau serveur reste choisi, la protection reste en place, et
  la connexion suivante lit d'abord où se trouve l'appareil ;
- l'utilisateur arrête : rien ne se reconnecte, et le nouveau serveur reste
  choisi.

L'API refuse de déplacer un appareil doté d'un profil AmneziaWG. La fenêtre
retire donc ce profil une fois le tunnel arrêté, sous les mêmes protections,
puis déplace l'appareil (voir [AmneziaWG](#amneziawg)). Si le profil ne peut
pas être retiré, le changement se termine comme un refus : l'appareil reste
où il est. Après un `device_location_locked` qu'aucun profil AmneziaWG
n'explique, la page Connexion nomme l'emplacement de l'appareil et propose
d'y revenir ou de retirer l'appareil.

La page Réglages indique « Ce changement s’appliquera après une
déconnexion. » quand `fuzevpn` a désactivé une protection encore en place ou
choisi un autre tunnel fractionné pendant la connexion.

Quand OpenVPN est choisi et que le service l'a dit absent, la fenêtre
interroge de nouveau `openvpn.isAvailable` à chaque essai. Une connexion
réussit donc dès que le paquet est installé, sans rouvrir la fenêtre.

### Mémoire du réseau

Le service identifie le réseau physique par sa route par défaut dans la
table principale, en privilégiant IPv4 puis IPv6. L'interface de cette
route peut être un pont ; une route par défaut portée par un tunnel est
ignorée. Le service utilise l'UUID du profil actif fourni par
NetworkManager. Si NetworkManager est absent ou ne gère pas l'interface, il
utilise les données locales de l'interface et de la passerelle, dont
l'adresse matérielle de la passerelle déjà connue du noyau (table de
voisinage). Si la lecture du profil d'une carte gérée échoue momentanément,
ou si l'adresse matérielle de la passerelle n'est pas connue à cet instant,
le service ignore cette observation et conserve la période en cours.
L'identification n'envoie aucune sonde réseau.

Pour chaque compte Unix, `automatic-network.json` conserve les empreintes
du réseau courant et des nœuds, ainsi que les étapes directes bloquées.
Le service repart de zéro au changement de réseau ou après 24 h, même si
d'autres connexions ont eu lieu depuis la première observation. Il ne
mémorise aucun ordre d'entrée ou de transport à l'intérieur du mode Furtif.
Si les étapes suivantes sont indisponibles ou échouent, l'application essaie
aussi un transport direct mémorisé comme bloqué. Elle garde
aussi l'étape WireGuard, même bloquée, quand l'appareil doit changer de
serveur : cette étape est la seule qui le déplace.
Vers un serveur qui ne propose qu'AmneziaWG, l'appareil est déplacé avant la
première étape, comme avec AmneziaWG choisi par l'utilisateur.

Avec `locationId`, `system.automaticNetwork` renvoie une `generation`
opaque et deux indicateurs de blocage, `wireguard` et `amneziawg`. Pour
signaler un résultat, l'application ajoute `generation`, `step` et
`blocked` à la requête. Le service vérifie que le réseau et la génération
n'ont pas changé. S'il ne peut pas identifier le réseau ou fournir les
indicateurs, l'application essaie les étapes dans l'ordre normal.
Pour les connexions interactives, le service journalise le mode au
démarrage de chaque tunnel WireGuard. Pour Furtif, il indique aussi si
la première entrée de la liste reçue a été choisie pour le premier essai.

L'application attend au plus 2 s chaque réponse. Quand la lecture initiale
du profil échoue, le service relit la route et le profil une fois. Le
traitement d'un résultat déjà mesuré dispose de son propre délai de 10 s.
Si le profil devient illisible pendant le repli, le service garde en mémoire
le dernier résultat par compte Unix, génération, nœud et protocole. Cette
attente est limitée à 32 comptes et 256 nœuds par compte. Elle ne retarde
pas le passage au protocole suivant.

Pendant les 10 s suivant le dernier résultat différé, le service essaie
de confirmer le profil en arrière-plan. Au-delà, la surveillance réseau
ou la lecture suivante peut encore confirmer le résultat. Avant de
l'utiliser ou de l'écrire sur disque, le service vérifie le réseau,
la génération du compte et la période de 24 h dans le coffre. Un changement
de réseau ou une expiration invalide les résultats en attente. Ils sont
perdus au redémarrage du service. La déconnexion du compte supprime ceux
de l'utilisateur concerné. Le journal signale un refus d'enregistrement
par `automatic protocol result not recorded` avec le motif, sans empreinte.

### Préparation des profils

Avec une session vérifiée, une liste d'appareils et un catalogue à jour,
l'application peut préparer les accès dès que l'API répond. Elle réutilise
l'appareil local à l'emplacement choisi. En l'absence de liaison, une
première inscription en arrière-plan nécessite un emplacement choisi
explicitement, enregistré et encore disponible, ainsi qu'une place dans
le quota. Une simple suggestion de l'annuaire ne déclenche pas cette
inscription. Si l'identité de l'appareil est ambiguë ou que l'utilisateur
l'a retiré (`device_removed`), l'application attend une connexion explicite,
même après son redémarrage.

Le service fournit les clés publiques par
`wireguard.getPublicKeyForPreparation`. Cet appel vérifie la liaison
attendue et peut créer une clé absente. Il conserve toute clé existante.
Une fois l'activation WireGuard confirmée, le client peut demander les
entrées furtives par `POST /v1/devices/{id}/stealth`, selon les capacités
du nœud et du compte. Il ne rattache jamais AmneziaWG en arrière-plan,
quel que soit le protocole choisi : tant que l'appareil a ce profil, l'API
refuse de le déplacer. Seule une connexion avec AmneziaWG, choisi par
l'utilisateur ou atteint par l'enchaînement automatique, ajoute ce profil,
sans prendre une autre place dans le quota. La préparation n'ouvre aucun tunnel, ne
déplace aucun appareil et ne révoque aucun profil.

Un refus reçu par une préparation ou par une connexion et accompagné de
`Retry-After` retarde la nouvelle demande du même protocole, pas celle des
autres. Un HTTP 429 vaut pour tous les serveurs, pendant une minute s'il
n'annonce rien. `node_unavailable`, `server_full`, `capacity_unavailable` et
`ipv6_unavailable` ne visent qu'un serveur : la demande part aussitôt pour un
autre. Pendant l'attente d'un 429, une connexion utilise le profil WireGuard,
le profil AmneziaWG ou les entrées furtives encore valides du même serveur.

Une préparation qui échoue sans délai annoncé recommence après environ une
minute, puis de plus en plus tard, jusqu'à une demi-heure, avec une part
aléatoire. Le retour du réseau, le choix d'un emplacement et une connexion
réussie la relancent aussitôt, sauf pendant un délai annoncé. La lecture de
la disponibilité de Stealth (`GET /v1/me/stealth`) suit les mêmes règles.
Tant que seule la préparation de Stealth échoue, un profil WireGuard reçu
dans la session n'est pas redemandé.

Toutes ces attentes, celles d'OpenVPN et celle du renouvellement de la
session suivent le temps écoulé : une horloge qui recule ne les allonge pas.
La date compte aussi, pour que la veille de l'ordinateur les fasse avancer.

Le stockage du compte contient l'activation statique `wireguard_profile`,
le profil `amneziawg_profile` et les entrées `stealth_cache`. La réutilisation
de l'activation WireGuard exige le même compte FuzeVPN, le même appareil,
la même clé publique et le même emplacement. L'expiration des entrées
furtives est indépendante de cette activation. Un profil direct reçu dans
la session en cours peut éviter une nouvelle demande pendant cinq minutes,
sauf si l'[emplacement de l'appareil](#appareil-et-emplacement-vérifiés)
est devenu incertain. Dans ce cas, la préparation attend la liste suivante.
Si le serveur ne répond pas à un profil réutilisé sans demande, la fenêtre
lit la liste des appareils. Quand l'appareil a changé d'emplacement, elle
redemande aussitôt un profil au lieu d'essayer un autre protocole.
La récupération en cas d'API injoignable utilise aussi les profils
persistants qui correspondent encore à l'identité locale et au serveur.

## WireGuard

Interface `fuzevpn-wg` créée par netlink et configurée par `wgctrl`
(module noyau, Linux 5.6+ ou module rétroporté). Sans module, le service
utilise wireguard-go intégré (TUN). Le keepalive vaut 25 s. Le service
résout le point d'accès avec le DNS marqué. Quand le nom donne plusieurs
adresses, WireGuard direct prend la première que le réseau peut joindre, les
IPv4 d'abord : sur un réseau IPv6 seul, l'adresse IPv6 est donc utilisée. Si
aucune n'a de route, la première est gardée. AmneziaWG prend toujours la
première.

Chaque essai WireGuard, AmneziaWG ou Furtif dispose de 8 s pour obtenir
une poignée de main. Le service vérifie ensuite que du trafic IP revient
sur l'interface du tunnel. Il sollicite les résolveurs DNS du tunnel et
accepte le premier paquet reçu, même si l'application est au repos. Un
tunnel qui reste silencieux pendant 15 s malgré les sondes est considéré
comme figé. La vérification se termine dès l'arrivée du trafic.

Le module WireGuard du noyau compte ses propres messages de poignée de main
dans les paquets reçus, et en refait une après 15 s sans réponse. Une hausse
des compteurs qui accompagne une nouvelle poignée de main, ou qui a
exactement la taille d'un tel message, ne prouve donc rien : le service
prend une nouvelle référence, envoie aussitôt une sonde et attend la suite,
au plus 1 s au-delà des 15 s. wireguard-go et amneziawg-go ne comptent que
le trafic IP.

Une poignée de main absente ou un tunnel figé donnent
`tunnel_handshake_timeout` en direct ou `stealth_entries_failed` après
épuisement des entrées furtives. Les diagnostics de portail captif,
d'horloge et d'absence de réseau restent prioritaires.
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

Deux de ces refus tiennent au réseau du moment et non à la configuration :
une adresse du tunnel comprise dans le réseau d'une interface ou d'un pont
local, et un serveur DNS du VPN à l'adresse que donne la résolution du nom du
point d'accès. Les clients reçoivent le même code (`invalid_configuration`,
avec `details.reason: network_conflict`), et la fenêtre conseille de changer
de réseau. Avec `excluded_range`, elle demande de retirer la plage du tunnel
fractionné qui contient l'adresse du VPN. La connexion au démarrage et la
reprise, elles, ne les prennent pas pour une configuration invalide : elles
continuent leurs essais et gardent la protection armée. Sinon, un réseau qui
annonce un sous-réseau couvrant l'adresse du tunnel suffirait à faire lever
le kill switch. Si le conflit dure (un pont de conteneurs dont le
sous-réseau couvre l'adresse du tunnel), les essais continuent toutes les
5 min sans limite et un kill switch armé reste bloquant jusqu'à une
déconnexion ; le journal le dit une fois, pas à chaque essai. OpenVPN suit la
même règle pour l'adresse de l'activation dans un réseau local
(`openvpn_profile_rejected`, avec le même `details.reason`) ; une adresse
comprise dans une plage exclue, elle (`details.reason: excluded_range`), met
fin à la reprise des deux protocoles.

Si IPv6 est désactivé sur l'ordinateur (`disable_ipv6` de `all` ou
`default`, ou pile IPv6 absente), `fuzevpn-wg` hérite du réglage et le noyau
refuse son adresse IPv6 : une configuration double pile se connecte alors en
IPv4 seul, comme pour OpenVPN (IPv6 reste inaccessible et bloqué par la
protection), et une configuration sans adresse IPv4 est refusée.

Une connexion arrête d'abord le tunnel précédent, puis retire ses routes,
son DNS et l'exception de son point d'accès, avant toute étape qui peut
échouer : un échec laisse la protection en `prepared` sans tunnel.
`isConnected` suit l'[état du tunnel](#état-du-tunnel) : il n'est vrai
qu'après la vérification du trafic, et tant que la dernière poignée de main
a moins de 190 s, mesurées sur une horloge
monotone qui compte la mise en veille (`CLOCK_BOOTTIME`) : ni un changement
de l'heure système ni une veille ne la faussent, et un tunnel mort avant une
longue veille n'est plus dit connecté au réveil. Le watchdog relève la
poignée de main toutes les 5 s, même pendant une opération, pour qu'un
renouvellement soit daté à 5 s près quel que soit le saut d'horloge qui l'a
précédé.

`reconnect` reprend la dernière configuration avec les options de la
protection en place si elle est du même protocole (celles que l'interface
vient de préparer), sinon avec celles de l'ancienne connexion, sans rien
abaisser de ce qui est en place ; une connexion Stealth est reprise par
Stealth (voir [Mode furtif](#mode-furtif-stealth)). Après un redémarrage
du service, `reconnect` ne reprend `wireguard-last.json` que pour le
propriétaire d'une protection WireGuard restaurée portant
`resume_wireguard`. Le service inscrit cet indicateur dans
`protection.json` après la connexion et la sauvegarde réussies. Une
préparation du même protocole par le même compte conserve l'indicateur.
Une suspension de migration ou une nouvelle tentative de connexion
l'efface avant de retirer le tunnel, même si la tentative échoue. Une
protection créée par une ancienne version sans cet indicateur reste
active, sans autoriser la reprise implicite du serveur. L'option de
connexion au démarrage et le fichier `resume.json` restent indépendants.
Une déconnexion explicite oublie les configurations de reprise en mémoire et
met fin à cette reprise : une protection préparée ensuite ne ramène jamais
l'ancienne configuration. Un `reconnect` (des deux protocoles) lit sa
configuration avant d'attendre le verrou du service, puis vérifie sous ce
verrou qu'elle est toujours celle à reprendre et qu'aucune connexion n'a
réussi depuis, quel qu'en soit le protocole : mis en attente derrière une
déconnexion explicite ou derrière une connexion plus récente (WireGuard ou
OpenVPN), il répond `false` sans rien armer, au lieu de défaire la
déconnexion ou de ramener l'ancien serveur. Une nouvelle connexion (des deux
protocoles, Stealth et AmneziaWG compris) oublie les configurations de
reprise en mémoire dès qu'elle a arrêté le tunnel précédent, et
`suspendForMigration` oublie celle du tunnel qu'il arrête : si la nouvelle
connexion échoue, ou si la migration n'aboutit pas, `reconnect` répond
`false` au lieu de ramener le serveur quitté, sans le déguisement demandé le
cas échéant ; l'interface repart alors du compte. Un `reconnect` qui échoue
garde sa configuration pour l'essai suivant. Une configuration gardée qui ne
peut plus aboutir est oubliée, et `reconnect` répond `false` au lieu de la
même erreur à chaque essai : entrées Stealth expirées pour
`wireguard.reconnect` (voir Stealth), identité OpenVPN qui n'est plus celle
de l'activation gardée pour `openvpn.reconnect` (autre compte, clés
remplacées, identité absente). Quand le compte ne peut pas être vérifié
(annuaire injoignable), `openvpn.reconnect` répond `false` et garde
l'activation pour un appel suivant. Une configuration dont l'appareil a
[changé ou quitté l'emplacement](#emplacement-et-appareil-dune-connexion-gardée)
donne aussi `false`, mais reste gardée. Une identité recréée ou
réinitialisée supprime aussi `wireguard-last.json`, lié à l'ancienne clé.

## AmneziaWG

AmneziaWG direct (contrat `amneziawg-api.md` de l'API, `schema_version` 1,
protocole 3.1) est un tunnel WireGuard, pas un troisième protocole pour le
service : même propriétaire de la protection (`wireguard`), même interface
`fuzevpn-wg`, mêmes règles de routage (5260 pour le transport marqué, 5261
vers le port UDP du serveur), même DNS et même kill switch. Ses paquets sont
déguisés par le moteur `amneziawg-go/v3` 3.1.20260814 (MIT, la version
qu'épinglent aussi les clients Windows et Android), lié dans `fuzevpnd`
seulement et toujours en espace utilisateur : le module noyau WireGuard ne
connaît pas ce format. La commande `fuzevpn` ne le lie pas.

Identité. AmneziaWG a sa propre paire X25519, distincte de celle de
WireGuard (le serveur refuse une clé déjà utilisée par l'autre protocole),
dans l'enregistrement `amneziawg.json` du stockage par compte, liée au compte
FuzeVPN comme celle de WireGuard. `getOrCreateAmneziaWGPublicKey
{accountId}` la crée au besoin et ne renvoie que la clé publique ;
`recreateAmneziaWGIdentity {accountId}` la remplace et renvoie la nouvelle
clé publique (une clé révoquée par l'API n'est jamais réacceptée) ;
`resetAmneziaWGIdentity` l'efface, notamment quand le profil est retiré pour
changer d'emplacement. Ces deux
dernières arrêtent un tunnel AmneziaWG de ce compte et oublient sa
configuration de reconnexion et son `wireguard-last.json`, sans toucher à
l'identité WireGuard. `resetIdentity`, envoyé quand l'appareil de
l'ordinateur est retiré, efface aussi l'identité AmneziaWG et ses
configurations : le profil était rattaché à cet appareil, et la connexion
au démarrage ne doit pas le rejouer ; l'interface appelle en plus
`resetAmneziaWGIdentity`. `prepareIdentityForAccount` efface l'identité
AmneziaWG d'un autre compte FuzeVPN, que l'identité WireGuard soit déjà liée
au compte demandé ou non.

**Catalogue.** L'interface lit le catalogue public `GET /v1/locations`.
Elle propose AmneziaWG sur un emplacement dont
`supported_protocols` contient `amneziawg` et dont
`protocol_capabilities.amneziawg` annonce une version (`protocol_versions`)
connue du moteur (`system.hello`, objet `amneziawg`) et l'IPv4
(`supported_ip_families`). Une capacité mal formée masque AmneziaWG sur cet
emplacement seulement. Une erreur temporaire conserve le dernier catalogue.
L'annuaire et les réglages publient ensemble les emplacements et leurs
capacités. Une réponse plus ancienne ne peut plus remplacer cette liste.

Au lancement, l'interface privilégie l'emplacement choisi explicitement
dans la fenêtre ou le terminal. En l'absence de choix, elle reprend le
dernier emplacement de l'historique des connexions réussies. Si cet
emplacement a disparu, elle demande une nouvelle sélection. Seule une
suggestion encore inutilisée peut changer avec le protocole. Avant une
connexion manuelle, la fenêtre relit les préférences partagées. Un
protocole inconnu ou illisible empêche la connexion.

Si la lecture du catalogue échoue au démarrage, la fenêtre conserve la
[connexion au lancement](#ouverture-de-la-fenêtre-et-connexion-au-lancement)
au plus cinq minutes. Un arrêt ou un nouveau choix
annule cette demande. Une liste reçue sans emplacement compatible donne
lieu à un message immédiat. Avant de suspendre le tunnel pour changer de
serveur, la fenêtre vérifie à nouveau la présence et la compatibilité de
la cible confirmée.

**Appareil et profils.** Si l'appareil n'existe pas encore, le client
peut le créer avec AmneziaWG ou avec WireGuard. Le second profil rejoint
le même appareil lors de la [préparation des profils](#préparation-des-profils)
ou à la connexion. Les deux protocoles partagent l'identifiant, l'emplacement
et une seule place dans le quota du compte.

| Opération | Route | Champs envoyés |
| --- | --- | --- |
| Créer l'appareil avec AmneziaWG | `POST /v1/devices` | `protocol` fixé à `amneziawg`, `name`, `location_id`, `public_key`, `protocol_version`, `ip_families` |
| Ajouter ou retrouver AmneziaWG sur l'appareil | `POST /v1/devices/{id}/profiles/amneziawg` | `public_key` AmneziaWG, `protocol_version`, `ip_families` |
| Ajouter ou retrouver WireGuard sur un appareil AmneziaWG | `POST /v1/devices/{id}/profiles/wireguard` | `public_key` WireGuard et, si nécessaire, `ip_families` |
| Retirer le profil AmneziaWG avant un changement d'emplacement | `DELETE /v1/devices/{id}/profiles/amneziawg` | aucun |

Le rattachement WireGuard renvoie `201` à la création du profil et `200`
si la même clé est déjà associée à l'appareil. OpenVPN peut utiliser
directement l'identifiant de l'appareil sans créer de profil WireGuard.
Le champ `limit` de `GET /v1/devices` fixe le quota affiché au client.

Les listes `GET /v1/devices` et `GET /v1/devices/{id}/profiles` indiquent
les profils actifs. L'entrée `{"protocol":"amneziawg","status":"active"}`
ne comporte pas de date `created_at`. Le client ignore les protocoles
inconnus. À la suite d'un échec du rattachement WireGuard, il conserve
l'identifiant de l'appareil sans en créer un second, sauf si la liste
confirme que l'appareil a été retiré du compte.

À la déconnexion du compte, le client efface la session, les caches
`wireguard_profile`, `amneziawg_profile` et `stealth_cache`, ainsi que
`current_device_id`.
Le service conserve les clés locales. Lorsqu'il accepte la clé de stockage
`amneziawg_device_id`, il conserve aussi cet identifiant pour retrouver
l'appareil après une nouvelle connexion au compte.

L'interface vérifie cet identifiant au chargement de la liste des appareils.
La CLI le vérifie à la prochaine connexion VPN ou lors de la gestion des
appareils. Dans les deux cas, la liste du compte connecté doit confirmer
l'identifiant et la présence d'un profil AmneziaWG actif. Le nom de
l'appareil ne sert jamais à l'identifier. Quand la liste, lue avec succès, ne
contient plus l'appareil lié, `fuzevpn connect` retire la liaison et les
caches de cet appareil, puis inscrit l'ordinateur à nouveau : la demande de
connexion vaut accord. Dès que l'API a confirmé l'appareil, la commande
efface `device_removed` pour ce compte. Si la fenêtre ne peut pas lire
l'identifiant conservé, elle réessaie avant toute nouvelle inscription.
Une seconde panne interrompt cette tentative sans consommer de place.

**Activation.** L'interface enregistre l'identifiant dès la réponse de
création, y compris si l'API renvoie `202`. Tant que l'état est `activating`,
elle attend le délai `Retry-After` (2 s par défaut) avant de relire
`GET /v1/devices/{id}/profiles/amneziawg`. Cette lecture peut renvoyer
`200` pendant l'activation. Seul l'état `ready` autorise le démarrage du
tunnel. L'interface cesse de programmer des lectures si l'attente suivante
dépasse les 60 s de suivi. Une lecture déjà lancée peut se terminer au-delà.

**Familles IP.** Pour AmneziaWG, l'interface demande `["ipv4", "ipv6"]`
si la capacité AmneziaWG de l'emplacement annonce l'IPv6 et `["ipv4"]`
sinon. WireGuard utilise les familles annoncées à la racine de l'emplacement.
Avec `amneziawg_ipv6_profile_locked`, l'interface relit le profil double pile.
Avec `ipv6_unavailable`, elle actualise le catalogue et peut demander IPv4
si l'appareil n'a pas déjà de profil AmneziaWG double pile.

**Conflits et changement de serveur.** Un conflit de clé
(`amneziawg_profile_exists` ou `wireguard_profile_exists`) laisse le profil
existant en place. La fenêtre Linux explique que les clés de l'ordinateur
ont été remplacées et ouvre la page Appareils pour retirer cet appareil.
Après `device_identity_revoked`, l'interface attend
la confirmation de l'utilisateur pour renouveler la clé AmneziaWG.
Lors du rattachement WireGuard, le client peut renouveler la clé
WireGuard une fois et répéter la demande sur le même appareil.

L'API refuse de déplacer un appareil qui possède un profil AmneziaWG
(`device_location_locked`). Quand l'utilisateur demande un autre emplacement,
la fenêtre Linux et `fuzevpn connect EMPLACEMENT` retirent donc ce profil,
effacent sa clé et son activation en cache, déplacent l'appareil, puis se
connectent. La prochaine connexion avec AmneziaWG rattache un nouveau profil,
avec une nouvelle clé. La suite dépend des autres profils de l'appareil :

- avec WireGuard, l'appareil est déplacé ;
- avec OpenVPN seulement, le client lui ajoute d'abord un profil WireGuard,
  sans lequel l'API ne déplace aucun appareil ;
- sans autre profil, l'API retire l'appareil avec celui d'AmneziaWG. Le client
  inscrit alors l'ordinateur à l'emplacement demandé, comme un nouvel
  appareil, et ne le signale pas comme retiré du compte.

Le client ne retire que le profil de cet ordinateur, et seulement pour un
emplacement choisi par l'utilisateur. La demande ne part ni après un arrêt,
ni pendant qu'un autre compte Unix tient le tunnel. Un `404 not_found` de
l'API signifie que l'appareil n'existe plus. Après un échec, l'appareil reste
où il est et l'état précédent est rétabli. Si la réponse est perdue, la
commande renvoie la même demande et la fenêtre relit la liste des appareils.
Si l'API retire le profil puis refuse le déplacement, le retour à
l'emplacement précédent avec AmneziaWG rattache un nouveau profil.

Après un refus `device_location_locked` qu'aucun profil AmneziaWG n'explique,
`fuzevpn connect` donne la ville où la liste des appareils place cet
ordinateur et la commande pour s'y connecter.

Quand l'API refuse de placer l'appareil à l'emplacement demandé, quel que soit
le code (réponse complète 4xx ou 5xx), `fuzevpn connect EMPLACEMENT` remet
l'emplacement choisi précédemment (`selected_location`), ou retire la clé
s'il n'y en avait pas : l'emplacement refusé ne reste pas la « Next
selection » d'un appareil qui n'y est pas. La remise passe par
`compareAndSet` avec l'emplacement refusé pour valeur attendue
(`value: null` est admis pour cette clé quand `expected` ne l'est pas) : un choix fait entre-temps
par la fenêtre est conservé. L'emplacement demandé reste enregistré quand la
demande n'a pas eu de réponse, quand le déplacement a été accepté, après un
arrêt et quand seul le tunnel échoue.

Une réponse positive de rattachement, y compris `202`, garde priorité sur
une liste qui ne mentionne pas encore AmneziaWG. La fenêtre la retient même
si l'utilisateur a arrêté la connexion entre-temps. Avant de libérer un ancien
profil OpenVPN pour déplacer WireGuard, la fenêtre Linux relit les profils
de l'appareil et vérifie que la liaison et la commande restent valides.
Un arrêt avant la révocation empêche son envoi. Si le serveur l'a déjà
reçue, la fenêtre évite d'effacer le profil local d'une nouvelle tentative.
Lors de la réutilisation d'un appareil avec OpenVPN, la fenêtre exige que
son emplacement soit confirmé. Les autres appareils du compte peuvent
rester sans emplacement.

L'interface valide le profil avant tout appel au service : schéma, protocole,
version, appareil, emplacement, `endpoint` IPv4 littérale avec son port, clé du serveur,
familles (`["ipv4"]` ou `["ipv4", "ipv6"]`), adresses et routes (IPv4, plus
IPv6 en double pile, les deux ou aucune), DNS, MTU (1280 à 1420),
`persistent_keepalive_seconds` (10 à 120) et exactement les onze paramètres
connus (`S1`–`S4` entiers de 12 à 128, `H1`–`H4` chaînes décimales,
`HeaderProtectionKey` base64 de 32 octets, `RandomTrailers` et
`DisableCookies` booléens, jamais `null`), et que MTU + `S4` + 60 octets
tiennent dans un chemin IPv4 de 1500 octets (à la MTU 1420, `S4` vaut 20 au
plus). Un profil qu'elle ne comprend pas est refusé et
demande une mise à jour. Le profil prêt est gardé sous la clé
`amneziawg_profile` du stockage par compte (avec le compte, l'appareil et la
clé publique), pour se connecter quand l'API est bloquée alors qu'Internet
fonctionne ; il est oublié avec l'appareil, au changement d'emplacement et à
la déconnexion du compte.

`wireguard.connectAmneziaWG` prend les arguments de `connect` et un objet
`amneziawg` :

```json
"amneziawg": {
  "protocolVersion": "3.1",
  "mtu": 1280,
  "persistentKeepalive": 25,
  "parameters": {
    "S1": 16, "S2": 16, "S3": 16, "S4": 16,
    "H1": "1", "H2": "2", "H3": "3", "H4": "4",
    "HeaderProtectionKey": "<base64 de 32 octets>",
    "RandomTrailers": true, "DisableCookies": false
  }
}
```

Le service revérifie tout (noms des paramètres comparés exactement, plages
`H` canoniques sans chevauchement, clé non nulle, `endpoint` IPv4, une
adresse et une route IPv4, adresse et routes IPv6 ensemble ou absentes,
somme MTU + `S4` + 60, paramètre `null` refusé, refus d'un objet `stealth`
en même temps) et répond `invalid_configuration` sans jamais citer de
valeur. Il arrête le tunnel précédent, crée
`fuzevpn-wg` avec la MTU du profil, passe au moteur, par son interface UAPI,
`s1`–`s4`, `h1`–`h4`, `header_protection_key` (hexadécimal),
`random_trailers`, `disable_cookies` et la marque `0x6675` de son socket
UDP, puis applique adresses, routes, DNS et protection comme pour WireGuard :
un profil double pile fait passer l'IPv6 dans le tunnel, un profil IPv4
bloque l'IPv6 natif. La clé de protection d'en-tête n'apparaît dans
aucun journal, statut ou diagnostic. La connexion est détachée et mise dans
le cache de reconnexion (et dans la connexion au démarrage) avec ses
arguments AmneziaWG : `reconnect` reprend AmneziaWG. `tunnelTransport`
répond `{"stealth":false,"amneziawg":true}` et `system.status` donne
`"transport": "amneziawg"` ; `system.hello` annonce
`"amneziawg":{"engine":"amneziawg-go","version":"3.1.20260814","protocolVersions":["3.1"]}`.

AmneziaWG passe en UDP direct vers le serveur (port 51821). Si le réseau
bloque UDP ou l'adresse du nœud, la poignée de main expire
(`tunnel_handshake_timeout`). En mode Automatique, l'application essaie
ensuite le mode Furtif sur le même nœud s'il est disponible. Un choix
manuel d'AmneziaWG s'arrête à cet échec.

La commande accepte `amneziawg` comme préférence de protocole (`fuzevpn set
protocol`, `fuzevpn connect --protocol`), mais `fuzevpn connect` refuse
alors, avant d'armer quoi que ce soit ou d'appeler l'API, par « AmneziaWG is
available in the FuzeVPN app; the command line does not support it yet. ».
`fuzevpn status` affiche `wireguard (amneziawg)`. La commande réutilise
l'appareil de l'interface pour WireGuard et OpenVPN. Elle vérifie les
profils de cet appareil dans `GET /v1/devices` et lui rattache WireGuard
si nécessaire. Elle respecte le verrou de déplacement d'un appareil
AmneziaWG et conserve son profil et sa clé.

## Mode furtif (Stealth)

Stealth utilise le même appareil, la même clé et la même configuration
que WireGuard. Les paquets UDP de WireGuard passent par un moteur Xray-core intégré au service,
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

Le client envoie toujours le vrai point d'accès du serveur (`endpoint`),
résolu et contrôlé comme pour une connexion directe. Il devient la
destination demandée à l'entrée. Le service réserve un port UDP sur
`127.0.0.1` jusqu'à l'arrêt du tunnel, y compris entre deux essais.
WireGuard utilise ce port comme point d'accès local, qu'il fonctionne
dans le noyau ou avec wireguard-go.
Le keepalive est `persistentKeepalive` (10 à 120 s, 25 par défaut), qui
garde ouverte l'association UDP de l'entrée.

Marques et pare-feu : chaque connexion du moteur vers l'entrée (TCP brut et
XHTTP) porte la marque du tunnel (`0x6675`) ; acceptée à l'étape 1 de la
chaîne de sortie et envoyée dans la table principale par la règle 5260, elle
ne repasse jamais par le tunnel qu'elle transporte. Un crochet installé une
fois pour tout le processus remplace la fonction de connexion d'Xray : il
refuse toute destination autre que l'entrée du moteur qui la demande, borne
chaque connexion TCP à 4 s (Xray attend 16 s et réessaie), relit `SO_MARK`
après la connexion et ferme une socket non marquée (Xray ne fait que
journaliser un marquage échoué, faute de `CAP_NET_ADMIN` par exemple), puis
signale chaque résultat à l'essai de ce moteur. Un moteur arrêté n'ouvre plus
aucune connexion, même quand Xray réessaie et que l'essai suivant vise la même
entrée. Une connexion Stealth n'a
aucune exception de point d'accès à l'étape 6.

Les réponses de l'entrée passent le contrôle strict du chemin inverse comme le
reste de ce qui arrive par le réseau physique (voir [Adresse physique et chemin
inverse](#adresse-physique-et-chemin-inverse)).

WireGuard et OpenVPN suivent d'eux-mêmes un changement d'adresse ; une connexion
TCP vers l'entrée reste liée à l'adresse dont elle est partie. À chaque
changement de réseau, le service ferme donc les connexions du moteur qui
partent d'une autre adresse que celle de la route actuelle vers l'entrée, et le
paquet suivant de WireGuard en ouvre une nouvelle. Une connexion reste ouverte
tant que l'entrée n'a pas de route (le même réseau peut revenir), ou si son
adresse est toujours sur l'interface de cette route (adresses IPv6 temporaires).
Sans changement visible, une connexion dont les données restent 20 s sans
accusé de réception est abandonnée (`TCP_USER_TIMEOUT`).

Le service installe la protection du port réservé avant d'ouvrir le relais
local.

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
configuration (`invalid_configuration`, au message fixe : ni le champ refusé
ni sa valeur n'y figurent) : 1 à 3 entrées ; identifiant de 1 à 80 lettres,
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
qui n'est pas au service.

Le premier moteur démarre avant l'interface WireGuard. Chaque essai exige
une nouvelle poignée de main puis du [trafic de retour](#wireguard). Si une
poignée de main arrive pendant l'arrêt du moteur précédent, elle reste
attribuée à cet essai. Après un gel, le service réinitialise le pair pour
que l'essai suivant négocie sa propre session. Une connexion à l'entrée
refusée ou sans réponse en 4 s peut abréger l'essai si aucune connexion
n'a réussi.

Les douze essais possibles (trois entrées, deux transports et deux
familles d'adresses) disposent ensemble de cinq minutes. Ce budget
couvre les 8 s de négociation et les 15 s de vérification du trafic par
essai, ainsi que les changements de moteur. La résolution et la mise en
place initiale précèdent ce délai. Si tout échoue, les vérifications du
portail, de l'horloge et de la connectivité le suivent. L'interface attend
jusqu'à six minutes pour les appels des canaux `wireguard` et `openvpn`
susceptibles d'attendre le verrou du service, dont `connectStealth` et
`reconnect`. Les lectures d'état conservent leur délai de 90 s.
L'appel est détaché comme `connect`. Le journal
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
un client peut demander de nouvelles entrées), sauf si l'horloge n'est pas
encore synchronisée (voir `clock_unsynchronized`). `wireguard.reconnect` ne
rejoue pas des entrées expirées : il oublie son cache et répond `false`
(pour l'enregistrement de la dernière connexion, il répond `false` sans le
supprimer), ce qui fait refaire à l'interface une connexion neuve avec les
entrées qu'elle a renouvelées. `system.forgetAccount`
supprime `wireguard-last.json` et les caches de reconnexion, donc ces
accès ; il ne touche pas au stockage par compte.

Entrées renouvelées : `wireguard.updateStealthEntries` les remet au service,
pour que ses propres connexions restent possibles après l'échéance des
premières. Les arguments sont `accountId`, `deviceId`, `serverPublicKey`,
`endpoint` et `stealth`, tous obligatoires, `stealth` ayant la forme de
celui de `connectStealth`. L'appel est accepté sans tunnel, depuis une
session inactive et quel que soit le propriétaire de la protection. Il ne
modifie que ce que le service garde pour l'appelant : `wireguard-last.json`,
la configuration de `reconnect` et la connexion que le service tente de
rétablir (avec `resume.json`). Chacune n'est modifiée que si elle est déjà en
Stealth, pour les mêmes compte, appareil, clé de serveur et point d'accès, et
si son échéance est antérieure. La réponse est `true` si l'une au moins a
changé, `false` sinon ; des arguments malformés ou des entrées déjà expirées
donnent `invalid_configuration`, un enregistrement illisible ou qui ne peut
pas être écrit donne `storage_failure`. Le tunnel et une tentative en cours
gardent leurs entrées, la tentative suivante prend les nouvelles, et une
tentative qui a trouvé les siennes expirées pendant le renouvellement est
refaite aussitôt. La date de la dernière connexion ne change pas, aucun
événement n'est publié et rien n'est arrêté : un `reconnect` ou une reprise
reconnaît sa connexion à un numéro que le renouvellement conserve.
La fenêtre fait cet appel chaque fois qu'elle enregistre de nouvelles
entrées, une fois quand elle relit celles du compte, et après un redémarrage
du service. Elle n'attend pas la réponse et ignore tout échec, celui d'un
service antérieur compris. La commande ne fait jamais cet appel.

Serveur qui n'est pas l'entrée : quand le serveur joint à l'adresse de
l'entrée présente un certificat valide pour le nom demandé (un vrai site :
entrée remplacée, redirigée, ou choisie par le compte qui demande la
connexion), le client REALITY d'Xray d'origine parcourt ce site sur la
connexion pour imiter un navigateur, en lisant chaque corps en entier, sans
borne ni délai, et en gardant chaque lien dans une table du processus jamais
vidée. Le service, qui lie ce client en root, ferme la connexion à la place
et ne demande rien à ce serveur (`xray-reality-no-spider.patch`) ; l'essai
échoue comme une entrée injoignable. Le serveur voit donc une poignée de
main TLS suivie d'une fermeture, sans aucune requête.

Connexions vers l'entrée : le moteur les ferme toutes à son arrêt (XHTTP les
garde dans une réserve globale d'Xray). Il ne les suit que par des
références faibles : quand une poignée de main TLS ou REALITY échoue, Xray
abandonne la socket sans la fermer et compte sur le ramasse-miettes, qu'une
référence gardée par le service empêcherait d'agir pendant toute la vie du
tunnel. Xray garde par ailleurs, pour XHTTP, une entrée de sa table globale
de clients par moteur démarré : quelques centaines d'octets par connexion
Stealth, acceptés tels quels.

L'interface garde ses entrées dans la clé `stealth_cache` du stockage par
compte (`store.json`, 64 Kio au plus) : compte, appareil, emplacement,
version du moteur, configuration WireGuard et réponse de l'API. Elle les
demande par `POST /v1/devices/{id}/stealth` (transports
`vless-reality-raw` et `vless-reality-xhttp`, version du moteur annoncée
par `system.hello`). À partir de `refresh_after`, l'application renouvelle
les entrées par le tunnel Furtif s'il est actif. Sinon, la
[préparation des profils](#préparation-des-profils) peut les renouveler
en arrière-plan dès que l'API est joignable, même quand le VPN est
déconnecté.

L'application efface ce cache à la déconnexion du compte (`fuzevpn logout`
aussi), à la suppression de cet appareil, quand l'identité est recréée et
après une migration d'emplacement (les entrées visent l'ancien serveur).
Quand toutes les entrées échouent, elle en
redemande une fois. Si les accès sont les mêmes, elle n'en redemande pas
avant `refresh_after`. Si l'API est injoignable alors que l'ordinateur est
en ligne (ou que la connectivité est inconnue sous une protection armée),
elle se connecte avec la configuration et les entrées du cache, tant
qu'elles sont valides (`valid_until`) pour ce compte, cet appareil et cet
emplacement.

Sous Linux, le réglage « Protocole VPN » affiche **Furtif**. Le client
vérifie la présence et la version du moteur. Il consulte
`GET /v1/me/stealth` avant de demander des entrées au serveur. La liste des
emplacements de cette réponse décrit l'état du moment. Si elle écarte
l'emplacement voulu et date de plus d'une minute, le client la redemande une
fois, en 10 s au plus, avant de refuser la connexion. Il la redemande aussi
avec « Actualiser les emplacements », à l'ouverture de la page Emplacements
si Furtif est choisi, et au retour du réseau. Si l'API est injoignable, la
réponse connue reste valable. Un cache
encore valide reste utilisable pour l'appareil concerné. Le choix manuel
Furtif commence directement à cette étape. En [mode Automatique](#choix-du-protocole),
elle vient après les essais directs. Les diagnostics conservent
`wireguard` comme protocole et `stealth` comme transport.

## OpenVPN et DCO

Lors de la création ou du renouvellement d'un profil, la CLI et la fenêtre
exigent une réponse HTTP 201 qui désigne l'appareil demandé et le protocole
`openvpn`. Une demande en double pile exige les deux familles IP dans
l'activation. Sans famille demandée, le serveur peut renvoyer un ancien
profil IPv4. Les deux clients vérifient ces cas avant l'import.

La fenêtre conserve en mémoire les délais `Retry-After` par appareil.
Le délai d'une opération en attente concerne la création ou le renouvellement
en cours, sur le serveur où se trouve l'appareil : après un déplacement, la
demande part pour le nouveau serveur. Un HTTP 429 suit l'appareil partout.
Le délai d'une création refusée pour `ipv6_unavailable` s'applique
aussi au nouvel essai sans IPv6. Le bouton « Réessayer » respecte ces délais.
Si le serveur confirme un renouvellement en attente par
`openvpn_operation_pending` avec `Retry-After`, même nul, la fenêtre cesse
d'utiliser l'ancien certificat, même après une relance. Elle garde la demande
de renouvellement pour la reprendre avec la même clé. Sans cette confirmation,
une fenêtre relancée dont le renouvellement échoue redemande le certificat en
cours avec sa clé et s'en sert s'il est encore valide. Si le certificat est renouvelé mais que
le tunnel ne s'ouvre pas, la page donne le motif d'une connexion ordinaire,
pas un échec de renouvellement.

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

Avec DCO, le module noyau gère le délai `ping-restart` : il retire le pair,
et OpenVPN doit alors redémarrer. Après un premier redémarrage qui a gardé
l'interface (`persist-tun`), OpenVPN 2.6.14 avec `ovpn-dco` 0.0+git20231103
(Debian 12) ne le voit plus : il reste `CONNECTED` sans tunnel. Quand OpenVPN
signale pendant 3 secondes que le pair n'existe plus (`dco_get_peer_stats`,
à chaque relevé des compteurs), le service lui envoie `signal SIGUSR1`, une
fois par état `CONNECTED`.

Le chargement d'un module noyau (`modprobe` pour le module DCO à chaque
connexion OpenVPN, et pour `wireguard` quand la création de l'interface
échoue) a lieu sous le verrou du moteur : il est borné. Un module que le
noyau liste déjà (`/sys/module`) ne lance pas `modprobe` ; sinon tous les
essais d'un chargement ont 5 secondes en tout et, pour OpenVPN, s'arrêtent
avec la connexion annulée. Un `modprobe` qui dépasse ce délai est tué (ou laissé
derrière s'il ne peut pas l'être, bloqué dans le noyau), et aucun autre
n'est lancé pendant 10 minutes : OpenVPN utilise alors le chemin TUN
classique, et WireGuard son implémentation en espace utilisateur.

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
Comme pour WireGuard, une activation dont une adresse de tunnel (IPv4 ou
IPv6) tombe dans un réseau local de l'ordinateur ou dans une plage exclue du
tunnel est refusée (`openvpn_profile_rejected`) sous le verrou du moteur,
avant l'arrêt de tout tunnel : posée sur l'interface, elle masquerait pour
tous les comptes l'hôte de ce réseau qui porte la même adresse (sa
passerelle, par exemple). Les serveurs DNS de l'activation doivent être des
adresses qu'un hôte peut porter : boucle locale, lien-local
(`169.254.169.254`), multidiffusion et espace réservé sont refusés.
Si IPv6 est désactivé sur l'ordinateur (`disable_ipv6` de `all` ou
`default`, ou pile IPv6 absente), une activation double pile se connecte en
IPv4 seul et la protection continue de bloquer IPv6.

Après un redémarrage interne (`ping-restart`, redémarrage demandé par le
serveur, délai de réponse dépassé), OpenVPN se reconnecte seul avec son
propre délai entre deux essais : il ne s'arrête en attente (`management-hold`)
qu'au premier lancement. Pendant la coupure, l'interface est conservée
(`persist-tun`) et le trafic reste dirigé vers le tunnel. À chaque nouvelle
connexion, le service revérifie les adresses ; si elles correspondent, il
pose de nouveau les adresses (sans celle d'IPv6 quand IPv6 a été désactivé sur
l'interface), les routes et le DNS, qui ont disparu si
OpenVPN a recréé l'interface parce que les options poussées avaient changé
(sans kill switch, du trafic peut sortir en clair pendant ces quelques
instants, comme dans la fenêtre décrite pour le routage). Sinon, ou si
OpenVPN ne peut plus se reconnecter (certificat du serveur refusé ici, refus
du certificat de l'appareil annoncé par le serveur, profil incompatible avec
DCO, même après une erreur TLS ou une coupure réseau), le service retire le
tunnel et garde la protection, sans
tenter de reprise : la même activation échouerait de la même façon.
L'interface voit alors le tunnel coupé et relance la connexion. Une
interface qu'OpenVPN ou le service ne parvient pas à créer ou à configurer
de nouveau est une panne de l'ordinateur, qui peut passer : le tunnel est
retiré aussi, et le service le
[reprend](#tunnel-perdu--reprise-par-le-service).

La sortie d'OpenVPN est copiée dans le journal du service (`journalctl -u
fuzevpnd`). Une ligne répétée sans interruption n'y est écrite qu'une fois,
suivie du nombre de répétitions (`last line repeated`) : OpenVPN répète la
même erreur des dizaines de milliers de fois par seconde quand un autre
programme supprime son interface.

Un serveur OpenVPN qui refuse le certificat de l'appareil pendant la
négociation TLS (liste de révocation, autorité inconnue, expiration selon son
horloge) abandonne la session sans rien envoyer : seul son journal le dit. Le
client a alors accepté le certificat du serveur et n'entend plus rien. Une
connexion dont le délai expire à ce point échoue avec
`openvpn_client_certificate_unconfirmed` au lieu de
`openvpn_connection_timeout`, après la recherche d'un portail, ou avec
`network_unavailable` si l'ordinateur est hors ligne. Ce code est un
indice et non une preuve, une coupure du réseau au même instant laissant la
même trace : l'interface renouvelle le certificat à la tentative suivante et
garde l'actuel si l'API ne peut pas le renouveler, la chaîne automatique
continue comme après un délai dépassé, et un tunnel déjà établi n'est pas
retiré (OpenVPN réessaie). Une reconnexion automatique dont l'API laisse les
requêtes sans réponse rejoue le profil que le service garde, sauf quand le
certificat est refusé, expiré ou en cours de remplacement.
`openvpn_client_certificate_rejected` reste
réservé au refus que le serveur annonce (`AUTH_FAILED`, alerte TLS). Un refus
qu'il annonce comme temporaire (`AUTH_FAILED,TEMP`) n'est pas un échec :
OpenVPN réessaie de lui-même avec le même certificat.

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

L'API rend le même certificat tant qu'il est valide, même si le serveur VPN
ne l'accepte plus. Quand la connexion échoue avec
`openvpn_client_certificate_rejected`, `openvpn_certificate_expired` ou
`openvpn_client_certificate_unconfirmed`, `fuzevpn connect` demande un
renouvellement et essaie une seconde fois, dans la même commande. Il ne le
fait pas si le certificat refusé venait déjà d'être renouvelé. Si l'API
refuse ce renouvellement, la protection reste en place, même pour un refus du
compte : un tunnel a déjà été essayé.

### Confinement d'OpenVPN

OpenVPN analyse ce qu'envoie un serveur que n'importe quel compte autorisé
choisit : le point d'accès, la CA, le nom du serveur et la clé
`tls-crypt-v2` du profil viennent de l'appelant, et rien ne les lie à une
ancre du fournisseur. Il ne tourne donc pas en root. Le service le lance sous
le compte système `fuzevpn-openvpn`, que le paquet crée (sans répertoire
personnel, sans shell, dans aucun autre groupe que le sien, jamais dans
`fuzevpn`), avec `CAP_NET_ADMIN` pour seule capacité : création de
l'interface, DCO, et marque `SO_MARK` du socket qu'OpenVPN recrée à chaque
redémarrage interne. Le service change lui-même de compte entre `fork` et
`execve` (groupes supplémentaires vidés, gid, uid, puis `CAP_NET_ADMIN` en
capacité ambiante, la seule façon pour une capacité de franchir l'`execve`
d'un processus qui n'est pas root) : aucune instruction d'OpenVPN ne
s'exécute en root, quelle que soit sa version. Il ne peut rien regagner par
un programme setuid : `NoNewPrivileges` de l'unité s'applique à lui, et le
service pose lui-même cet interdit avant de confiner OpenVPN s'il tourne
hors de son unité ou sous une unité modifiée.

Deux autres voies ont été écartées :

- les options `user` et `group` d'OpenVPN ne quittent root qu'une fois le
  serveur entendu (clé `tls-crypt-v2`, négociation TLS, certificat et options
  poussées sont analysés avant), et garder `CAP_NET_ADMIN` après ce
  changement dépend d'OpenVPN 2.6 et de sa compilation avec libcap-ng ;
- une unité systemd à part (transitoire ou gabarit) confinerait mieux, avec
  son propre groupe de contrôle et son propre bac à sable, mais le service
  devrait piloter systemd par D-Bus et relire la sortie d'OpenVPN par le
  journal. Elle reste la suite logique (voir plus bas).

Le dossier `/run/fuzevpn/openvpn` appartient à ce compte (`0700`). Le
service, qui est root, n'y écrit que le profil : sous un nom imprévisible,
jamais à travers un lien ni sur un fichier existant (`O_EXCL`), et donné au
compte par son descripteur, jamais par son chemin. Il ne suit aucun chemin
qu'OpenVPN aurait laissé dans ce dossier.

Rien du compte ne survit à une session. Un OpenVPN dont un serveur aurait
pris le contrôle peut créer d'autres processus, qui gardent le compte et
`CAP_NET_ADMIN` ; laissés en vie, ils liraient le profil de la connexion
suivante (celle d'un autre utilisateur, avec sa clé privée) ou répondraient
à la place d'OpenVPN sur le socket de gestion. Le service tue donc tous les
processus du compte qu'il a lancés avant de lancer OpenVPN, avant même de
créer le profil,
et de nouveau dès qu'OpenVPN a pris fin (parcours de `/proc`, signal envoyé
par un descripteur de processus pour ne jamais viser un numéro réattribué,
répété jusqu'à ce qu'il n'en reste aucun : un processus qui a reçu `SIGKILL`
ne peut plus en créer). S'il en reste après deux secondes, OpenVPN n'est pas
lancé. Seuls comptent les processus du groupe de contrôle (cgroup) du service
et de ses sous-groupes : un conteneur peut faire tourner un programme sous le
même numéro d'uid, et ce programme n'est pas touché. Un OpenVPN confiné n'a
pas les droits nécessaires pour quitter ce groupe. Si le groupe ne peut pas
être lu, l'uid seul décide. Le compte ne doit donc servir à rien d'autre : un uid partagé avec un
autre compte de `/etc/passwd` est refusé. Le service vérifie aussi que le
socket de gestion auquel il se connecte a été ouvert par le processus qu'il
vient de lancer (`SO_PEERCRED`), et il voit la fin d'OpenVPN quand elle
arrive, même si un autre processus garde sa sortie ouverte.

Le service a besoin pour cela de `CAP_SETUID`, `CAP_SETGID`, `CAP_CHOWN`,
`CAP_FOWNER`, `CAP_DAC_OVERRIDE` (écrire le profil dans un dossier qui n'est
plus le sien), `CAP_NET_ADMIN` et `CAP_KILL` (arrêter des processus qui ne
sont plus à root). Si le compte n'existe pas dans `/etc/passwd` (binaire
installé sans son paquet, création refusée, compte connu seulement d'un
annuaire), s'il partage son uid, si l'une de ces capacités manque (unité
plus ancienne que le service, surcharge d'un administrateur), ou si le
compte ne pourrait pas ouvrir `/dev/net/tun`, exécuter `openvpn` ou entrer
dans `/run/fuzevpn` alors que root le peut (droits inhabituels), OpenVPN est
lancé comme avant, en root, et le journal du service le dit à chaque
lancement (« OpenVPN is not confined », avec la raison) :

```bash
journalctl -u fuzevpnd | grep 'OpenVPN is not confined'
ps -o user,pid,cmd -C openvpn        # fuzevpn-openvpn quand il est confiné
```

Ce que ce confinement ne ferme pas :

- `CAP_NET_ADMIN` vaut pour tout le réseau de la machine. Tant qu'il vit,
  un OpenVPN dont un serveur aurait pris le contrôle peut changer les
  routes, les adresses et les règles nftables, donc retirer le kill switch ;
  poser la marque du service sur ses propres sockets et sortir malgré le
  kill switch ; écouter ou détourner le trafic des autres utilisateurs ;
  lire la clé privée des tunnels WireGuard du noyau. Ce n'est plus root,
  mais ce n'en est pas loin : `CAP_NET_ADMIN` ouvre nftables et le contrôle
  de trafic du noyau, où se trouvent la plupart des élévations de
  privilèges locales ; root est à une faille du noyau. Réduire encore
  demanderait que le service crée lui-même l'interface TUN et la donne au
  compte, que la marque soit posée par une règle sur l'uid du compte, et
  que la capacité ne soit gardée que pour DCO : ce n'est pas fait.
- Pendant la session, les processus qu'un OpenVPN compromis crée vivent
  avec lui ; ils ne sont tués qu'à la fin d'OpenVPN et avant le lancement
  suivant. Un groupe de contrôle propre à OpenVPN (unité à part) le ferait
  sans parcourir `/proc`.
- Le service lit ce qu'OpenVPN écrit (sortie standard et interface de
  gestion). Ces lignes viennent désormais d'un processus moins privilégié
  que lui : elles sont bornées (4 Kio et 64 Kio), et les adresses annoncées
  sont comparées à l'activation avant d'être posées. Un OpenVPN qui ne lit
  plus son interface de gestion ne retarde ni l'arrêt ni le moteur, et des
  demandes de reprise sans fin ne coûtent qu'une écriture en attente. Deux
  nuisances restent possibles : les lignes d'OpenVPN vont au journal du
  service, dont il peut épuiser la limite de débit en les faisant varier
  (une ligne répétée n'y est écrite qu'une fois), et des reconnexions
  annoncées en rafale font reposer l'interface, les routes et
  `resolv.conf` à chaque fois.
- Le compte est cherché dans `/etc/passwd`, alors que le paquet le cherche
  par `getent` avant de le créer : sur un système où ce nom ne viendrait que
  d'un annuaire (LDAP, sssd), le paquet ne crée rien et OpenVPN reste en
  root, avec l'avertissement du journal.
- Le compte ne peut pas commander le service : comme tout compte système, il
  n'est pas un compte de connexion et le socket de contrôle le refuse.

Vérifié sur Ubuntu 26.04 (OpenVPN 2.7.0, systemd 259, noyau 6.18), en TUN
classique, y compris dans le bac à sable de l'unité
(`tools/unit-sandbox-test.sh`, que la CI lance à chaque changement sur Ubuntu
24.04). Non vérifié : DCO (qui ne demande que
`CAP_NET_ADMIN`, comme l'interface TUN), OpenVPN 2.5 et 2.6, EL 9, Debian 12,
Ubuntu 22.04, SELinux.

### Risque local vers root qui demeure

Confiner OpenVPN retire le composant le plus exposé, pas le risque. Le
service lui-même reste root, et il contient du code qui analyse des données
venues du réseau : le moteur Stealth (Xray-core), le moteur AmneziaWG, le
client de l'API. Un compte autorisé par polkit choisit toujours le serveur
auquel ces composants parlent. Si l'un d'eux est pris, le bac à sable de
l'unité ne le contient pas :

- `/etc` est en écriture (remplacement de `resolv.conf` par un fichier
  temporaire puis un renommage), avec `CAP_DAC_OVERRIDE`. L'unité met en
  lecture seule ce qui donne root à qui l'écrit (`sudoers`, `sudoers.d`,
  `sudo.conf`, `pam.d`, `polkit-1`, `systemd`, `tmpfiles.d`, `cron.*`,
  `passwd`, `shadow`, `ld.so.preload`, `ld.so.cache`, `alternatives`,
  `modprobe.d`, `default`, `sysconfig`, `fstab`, `NetworkManager`,
  `apparmor.d`, `selinux`, `ssh`, sources APT et DNF...). Cela n'arrête
  qu'une faille qui permet seulement d'écrire un fichier ; du code qui
  s'exécute en root dans le service a d'autres sorties (voir le bus système
  ci-dessous). Deux limites en plus : un chemin absent au démarrage du service n'est pas protégé
  (`/etc/ld.so.preload` n'existe pas sur la plupart des systèmes et peut
  donc être créé), et un fichier seul n'est protégé que jusqu'à ce qu'un
  outil d'administration le remplace (`useradd`, `visudo` renomment un
  nouveau fichier par-dessus l'ancien) ; les dossiers restent protégés. Tout
  `/etc` en lecture seule demande que `resolv.conf` soit écrit autrement
  (par un service du système, ou par un auxiliaire hors du bac à sable).
  Sous SELinux (Fedora, EL), la politique interdit à systemd (`init_t`) de
  monter un chemin par-dessus `shadow`, `gshadow` (`shadow_t`) et `selinux`
  (`selinux_config_t`), des types de sécurité : `avc: denied { mounton }`,
  et le service ne démarrerait pas (`226/NAMESPACE`). Ces trois chemins ne
  sont donc pas dans l'unité :
  `/usr/lib/systemd/system-generators/fuzevpnd-generator` les ajoute au
  démarrage et à chaque `daemon-reload`, chacun seulement là où systemd peut
  monter par-dessus. Sans politique chargée (`selinuxfs` non monté), les
  trois. Sinon, ceux que la politique chargée autorise : le générateur pose
  la question au noyau pour le contexte du PID 1 et l'étiquette actuelle du
  chemin (fichier `access` de `selinuxfs`, comme `security_compute_av` de
  libselinux) ; la question ne laisse pas de trace d'audit et la réponse est
  la même en mode permissif et en mode strict. Dans le doute, le chemin est
  laissé de côté et le service démarre.

  Le paquet RPM livre pour cela le module SELinux `fuzevpnd`
  (`/usr/share/selinux/packages/fuzevpnd.cil`), qui autorise ces montages, et
  ce que le générateur lit pour en décider :

  ```
  (allow init_t shadow_t (file (mounton)))
  (allow init_t selinux_config_t (dir (mounton)))
  (optional fuzevpnd_generator
      (allow systemd_generic_generator_t shadow_t (file (getattr)))
      (allow systemd_generic_generator_t selinux_config_t (dir (getattr)))
      (allow systemd_generic_generator_t init_t (process (getattr)))
      (allow systemd_generic_generator_t security_t (file (getattr open read write)))
      (allow systemd_generic_generator_t security_t (security (compute_av))))
  ```

  Les deux premières règles sont les seuls refus relevés sur Rocky 9
  (politique 38.1, mode permissif, les trois chemins en lecture seule). Le
  bloc suivant sert depuis Fedora 41 et EL 10, dont la politique publique fait
  tourner les générateurs dans un domaine à eux, `systemd_generic_generator_t`,
  sans leur donner ces accès. Ce domaine est permissif : sans le module, les
  accès passent, mais chacun peut laisser un refus dans le journal d'audit
  (`getattr` sur `shadow_t` et sur le processus `init_t`, dont le générateur
  lit le contexte, écriture sur `security_t`). S'il cessait de
  l'être, le générateur n'ajouterait plus les trois chemins. Un bloc `optional`
  est ignoré là où ce type n'existe pas (EL 9). Vérifié avec le compilateur
  CIL de libsepol, avec et sans ce type ; pas sur une Fedora en mode strict.
  `init_t` peut déjà changer
  l'étiquette de n'importe quel fichier (`relabelfrom`, `relabelto` sur
  tous les types) et lancer n'importe quel programme : il n'y gagne aucun
  accès qu'il ne pouvait déjà prendre. `core-postinstall.sh` l'installe
  (`semodule -X 200 -i`, la priorité des modules livrés par des paquets)
  avant le `daemon-reload`, partout où SELinux est configuré
  (`/etc/selinux/config`), même désactivé, comme les macros de
  `selinux-policy` ; il passe son tour quand le même module est déjà là
  (`semodule --checksum` donne le SHA-256 du fichier), car reconstruire la
  politique prend plusieurs secondes et des centaines de mégaoctets.
  `core-postremove.sh` le retire quand son fichier a disparu
  (désinstallation, ou retour à une version qui ne l'a pas). Si `semodule`
  manque ou échoue, l'installation continue avec un avertissement, le
  générateur n'ajoute rien et le service démarre, ces trois chemins en
  écriture. Un module retiré à la main (`semodule -r fuzevpnd`) ne compte
  qu'au `daemon-reload` suivant : d'ici là, un redémarrage du service
  échoue (`226/NAMESPACE`).

  Voies écartées : tout `/etc` en lecture seule (il faut d'abord écrire
  `resolv.conf` autrement, voir plus haut) ; un domaine SELinux propre au
  service, qui tourne aujourd'hui en `unconfined_service_t` (une politique
  complète à écrire et à suivre) ; une autre étiquette pour ces fichiers
  (les outils du système et `restorecon` la défont).
- `CAP_SYS_MODULE` et les appels `@module` restent, pour `modprobe`. Le
  retrait est préparé mais pas activé, faute d'avoir pu le prouver sur un
  système où les modules ne sont pas chargés :

  ```diff
  +ExecStartPre=+-/usr/sbin/modprobe -a -q wireguard ovpn ovpn-dco-v2 tun nf_tables
  -CapabilityBoundingSet=... CAP_SYS_MODULE ...
  -SystemCallFilter=@system-service @module adjtimex
  +SystemCallFilter=@system-service adjtimex
  +ProtectKernelModules=yes
  ```

  `ExecStartPre=+` s'exécute hors du bac à sable, avant le service ; le
  premier `-` ignore un échec. Le noyau charge aussi de lui-même le module
  d'une interface ou d'une famille netlink demandée par un processus qui n'a
  que `CAP_NET_ADMIN`, et le service a déjà ses replis quand `modprobe`
  échoue (WireGuard en espace utilisateur, OpenVPN en TUN classique). Reste
  à montrer, sur chaque distribution visée et modules non chargés, que
  WireGuard, AmneziaWG, OpenVPN DCO et nftables fonctionnent encore
  (`tools/unit-sandbox-test.sh` après avoir appliqué ce diff à l'unité).
- Le bus système est joignable par l'uid 0 : `StartTransientUnit` de
  systemd donne un root sans bac à sable. Seul un service qui n'est pas root
  ferme cette sortie.

À terme, `fuzevpnd` devrait donc tourner sous un compte système avec
`AmbientCapabilities=CAP_NET_ADMIN`. Ce n'est pas fait. Il faudrait :
écrire `resolv.conf` autrement, charger les modules hors du service (diff
ci-dessus), déclarer ce compte à polkit (lui seul et root peuvent demander
`CheckAuthorization` pour un autre processus) et l'autoriser auprès de
systemd-resolved et de logind, donner `/var/lib/fuzevpn` au compte à la mise
à jour, garder l'unité de démarrage anticipé en root pour nftables ou lui
donner la même capacité, et lancer OpenVPN dans une unité à part plutôt que
par changement de compte (un service non root n'a plus `CAP_SETUID`).

Épingler la CA de FuzeVPN et restreindre le nom du serveur compléterait le
tout, sans le remplacer (la clé `tls-crypt-v2` et la négociation TLS sont
analysées avant toute vérification de certificat). Le dépôt ne contient
aucune ancre : la CA arrive avec chaque activation. Il faudrait la CA (ou
les CA, pour une rotation sans coupure) des serveurs OpenVPN, la règle que
suivent leurs noms, et un moyen de les renouveler avant leur expiration ;
l'épinglage doit être dans le service, pas dans l'interface, qu'un compte
local contourne en parlant au socket.

## Démarrage, arrêt et connexion au démarrage

Au démarrage, le service nettoie les restes de l'exécution précédente et
réarme un kill switch persisté. Il peut ensuite reconnecter WireGuard pour un
seul compte, sans client :

- la connexion interrompue par un redémarrage du service (mise à jour du
  paquet, `systemctl restart`). À l'arrêt, le service note le tunnel
  WireGuard actif dans `/var/lib/fuzevpn/resume.json` (`0600` : compte,
  configuration sans autre secret que les accès des entrées d'une connexion
  Stealth ou la clé de protection d'en-tête d'un profil AmneziaWG, options,
  identifiant de démarrage du noyau). Le démarrage
  suivant le reprend s'il a lieu pendant le même démarrage de l'ordinateur,
  moins de 10 min après l'arrêt, que la connexion au démarrage soit activée
  ou non ; un redémarrage de l'ordinateur l'écarte, tout comme
  `fuzevpnd --recover-network`, pour qu'un démarrage après la récupération
  ne remette pas en place le kill switch que l'administrateur vient de
  retirer. L'enregistrement reste pendant toute la reprise, sa date
  rafraîchie avant chaque tentative et chaque attente : un service tué
  entre-temps la reprend à son tour, comme après un nouvel arrêt. Il est
  supprimé quand la reprise aboutit ou est abandonnée, et aussitôt qu'un
  client l'arrête (connexion, préparation, déconnexion, déconnexion du
  compte), et n'est plus réécrit pour cette reprise. Les options notées sont
  celles de la protection en place à l'arrêt et non celles de la dernière connexion réussie, qu'une préparation a pu
  remplacer depuis. Le service seul ne reprend pas une
  connexion OpenVPN, car sa clé `tls-crypt-v2` n'est jamais écrite sur
  disque. Si la reconnexion automatique est active, l'interface ouverte
  peut demander une nouvelle activation à l'API après le redémarrage.
  Sous protection persistante, elle exige un compte chargé, un serveur
  confirmé identique à la sélection et aucune migration en cours.
  Sinon, elle dit que la connexion s'est interrompue sous le kill switch
  et propose « Réessayer » (voir [Protocole local](#protocole-local)).
  Une déconnexion explicite annule la reprise.
- sinon, la connexion au démarrage (`fuzevpn set autoconnect on`) du compte
  qui l'a activée, avec sa dernière configuration WireGuard
  (`wireguard-last.json`). Les contrôles se suivent toujours dans cet ordre :
  réglage, déconnexion depuis le démarrage de l'ordinateur (rien n'est alors
  tenté, le réglage reste), compte, protection restaurée d'un autre compte
  (de même), enregistrement (identité, emplacement et appareil), options,
  tentatives.

Cette connexion a lieu une fois par démarrage de l'ordinateur, alors que le
service peut redémarrer plus souvent (mise à jour, plantage). Une déconnexion
explicite écrit donc `/var/lib/fuzevpn/stopped.json` (`0600`) avant d'arrêter
quoi que ce soit : l'identifiant de démarrage du noyau, et les comptes arrêtés
(`all` pour un arrêt général, sinon la liste `uids`).
`fuzevpnd --recover-network` écrit l'arrêt général. Tant que l'ordinateur n'a
pas redémarré, un service relancé ne connecte pas ces comptes, et
`system.status` leur répond `stopped: true`. Une connexion réussie demandée
par un client et l'activation du réglage effacent l'enregistrement. Un arrêt
refusé, un arrêt envoyé avec une
génération (étape d'une connexion) et une connexion faite par le service ne
l'écrivent pas. S'il ne peut pas être écrit, la déconnexion a lieu quand même,
et le service le journalise. S'il est illisible ou que le démarrage de
l'ordinateur n'a pas d'identifiant, il est ignoré. Il ne concerne pas la
reprise ci-dessus, que la déconnexion annule elle-même.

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
répondent pas ou que le coffre ne peut pas vérifier le compte, le service
l'attend : rien n'est désactivé ni armé, `reconnecting` est vrai, et le compte
est cherché de nouveau aux délais des tentatives, sans attendre lors d'un
changement de réseau ou d'une sortie de veille. La première tentative part
dès qu'il est trouvé. Un client qui prend la main ou un changement du réglage
met fin à l'attente, sans suite. Il en va de même pour la reprise ; si son
compte se révèle être un autre ou que son identité a changé, elle prend fin
et la connexion au démarrage est évaluée à son tour, comme si `resume.json`
n'avait pas existé. L'unité du service n'est ordonnée après aucun service de
noms : c'est l'attente qui en tient lieu. Un kill switch restauré dont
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
ou une sortie de veille lance la suivante aussitôt et ramène le délai à 10 s,
les échecs précédents ne disant rien du nouveau réseau. Une tentative garde les
options de la protection déjà en place, quel que soit son protocole (kill
switch restauré de l'exécution précédente, ou protection armée par une
tentative précédente ; un client qui en arme une arrête ces tentatives). Sans
protection, une reprise applique les options de la connexion qu'elle rétablit,
et la connexion au démarrage celles que le compte a enregistrées
(`security_settings` et `split_tunnel_settings`), lues avec
`wireguard-last.json` quand la connexion commence et chaque fois que ce
fichier est relu. Un enregistrement absent ou illisible laisse, pour sa seule
partie, les options de la dernière connexion ; tant que le coffre ne peut pas
vérifier le compte, la connexion attend. La reconnexion automatique de la
connexion au démarrage vient toujours de `security_settings`, même sous une
protection. Une seule règle les choisit pour toutes les
connexions que le service fait de lui-même, WireGuard et OpenVPN. Un
enregistrement absent ou lié à un autre compte FuzeVPN met fin à la
connexion au démarrage, et retire la protection que ses tentatives
précédentes ont pu installer (pas un kill switch restauré). Un compte local
supprimé entre deux tentatives (`userdel`) met fin à la connexion et retire
cette protection de la même façon. Les tentatives s'arrêtent dès
qu'un client prend la main : une action sur les tunnels de ce compte, ou une
action sur le VPN commun (préparation, connexion, déconnexion…) d'un autre
compte que les règles de propriété laissent passer, root compris. Root qui
efface sa propre identité ne touche donc pas à la connexion d'un autre compte.
Une requête refusée pour propriété ne les arrête pas. Cette condition est
vérifiée de nouveau sous le verrou du moteur, juste avant chaque tentative :
une tentative ne défait jamais ce qu'un client vient de faire. Une
configuration invalide, des entrées Stealth expirées
(`stealth_entries_expired`, sauf si l'horloge n'est pas encore synchronisée,
voir `clock_unsynchronized`), un appareil qui a changé ou quitté l'emplacement
de la configuration, ou une identité absente arrêtent tout (une
identité illisible parce que le coffre ne peut plus vérifier le compte
n'est pas absente : la connexion attend le compte et réessaie ; un refus
`invalid_configuration` qui tient au réseau du moment,
`details.reason: network_conflict`, n'arrête rien non plus, voir la
connexion WireGuard) ; la
protection installée par les tentatives est alors retirée, mais pas un kill
switch restauré, et `statusChanged` annonce l'abandon. Un ordinateur hors ligne (`network_unavailable`) n'arrête
rien : les tentatives continuent.

`system.forgetAccount`, envoyé à la déconnexion du compte (`fuzevpn logout`,
interface), désactive la connexion au démarrage de l'appelant, supprime son
`wireguard-last.json` et ses caches de reconnexion (et donc les accès
Stealth qu'ils contiennent), et oublie l'emplacement connu de son appareil. Il
ne touche ni à la protection, ni au tunnel
en cours, ni aux clés du stockage par compte, ni aux données d'un autre
compte. Le client efface séparément les données de session et les profils
en cache. La [reprise de l'appareil AmneziaWG](#amneziawg) utilise
l'identifiant conservé quand le service le permet.

À l'arrêt (`SIGTERM`), le service arrête ses surveillances et refuse toute
nouvelle opération, puis retire tunnels, routes et DNS (un kill switch armé
reste, en phase `prepared`). Il attend enfin ses tâches de fond, qui
abandonnent sans rien réinstaller.

### Emplacement et appareil d'une connexion gardée

Un appareil n'a qu'un emplacement à la fois : une inscription ou une migration
vers un autre l'y déplace, et les serveurs de l'emplacement quitté ne lui
répondent plus. Ce que le service garde pour se connecter sans client
(`wireguard-last.json`, configurations de `reconnect`, `resume.json`,
connexion qu'il tente de rétablir) porte donc deux repères, l'appareil
(`deviceId`) et l'emplacement (`locationId`, identifiant du catalogue, envoyé
avec `connect`, `connectStealth`, `connectAmneziaWG` et
`openvpn.importAndConnect`). Le service retient de son côté, par compte,
l'emplacement connu de l'appareil :

- celui que donne `wireguard.deviceMoved {locationId, stopGeneration?}`, que
  les clients envoient avant toute requête à l'API qui peut placer l'appareil
  quelque part. L'appel est accepté depuis une session inactive et quel que
  soit le propriétaire de la protection, et s'applique même si le client est
  parti entre-temps. Seule une génération périmée le fait refuser
  (`operation_cancelled`). Il ne touche ni au tunnel ni à la protection et ne
  publie aucun événement ;
- celui d'une connexion réussie demandée par un client, quel que soit le
  protocole.

Rien d'autre ne le change : ni une connexion qui échoue ou qui n'indique pas
son emplacement, ni une connexion du service, ni un `reconnect`. Il est gardé
en mémoire et dans `wireguard-last.json` (`moved_to`) quand ce fichier existe.
Si le fichier ne peut pas être mis à jour, il est supprimé.

Une connexion gardée n'est utilisée que si son emplacement est l'emplacement
connu (ou si l'un des deux est inconnu), et si son appareil est encore
`current_device_id` (ou n'est pas précisé, comme pour OpenVPN, dont l'identité
porte l'appareil). Le service le vérifie sous son verrou avant chacune de ses
tentatives et avant un `reconnect`. Sinon, il ne tente rien et n'arme rien : la
connexion au démarrage, la reprise après un redémarrage du service et le
rétablissement d'un tunnel perdu s'arrêtent, en ne retirant que la protection
que leurs propres tentatives ont armée. Rien n'est effacé : la connexion
redevient utilisable si l'appareil revient à cet emplacement. Quand le
stockage ne peut pas être lu ou que le compte ne peut pas être vérifié, rien
n'est conclu : une connexion lue dans un fichier attend, le rétablissement
d'un tunnel perdu se fie au seul emplacement.

Un `locationId` qui n'est pas une chaîne de 1 à 128 caractères ASCII
imprimables sans espace donne `invalid_configuration` avant tout effet.
`system.status` n'indique pas l'emplacement.

### État du tunnel

« Connecté » veut dire que le trafic passe. Une seule fonction en décide
pour WireGuard, AmneziaWG, Furtif et OpenVPN : `system.status`
(`tunnel.connected`), `wireguard.isConnected`, `openvpn.isConnected` et le
chien de garde donnent donc toujours la même réponse, à tous les comptes.
Quand un tunnel existe sans être connecté, `tunnel.reason` dit pourquoi
(absent quand `connected` est vrai). La première raison qui convient est
donnée :

| `reason` | Sens | Ce que fait le service |
|---|---|---|
| `replaced` | un client a préparé une connexion de l'autre protocole (WireGuard, AmneziaWG et Furtif comptent pour un seul) : le pare-feu ne laisse plus passer le trafic de ce tunnel. Préparer de nouveau le même protocole laisse le tunnel connecté | il garde le tunnel jusqu'à la connexion ou la déconnexion qui suit |
| `connecting` | la connexion n'a pas encore abouti ; pour WireGuard, AmneziaWG et Furtif, la poignée de main a pu réussir, mais aucun trafic n'est encore revenu | l'opération continue |
| `interfaceLost` | il manque quelque chose sur l'ordinateur : interface absente ou inactive, adresse, route, pair WireGuard ou processus OpenVPN. Ou bien tout est en place, mais une règle de routage d'un autre programme prend le trafic avant celles du tunnel | il répare, ou déclare le tunnel perdu, en deux passes au plus. Dans le second cas, que `tunnel.detoured: true` signale (champ absent sinon), il ne répare rien : il garde le tunnel, qui redevient connecté seul dès que cette règle disparaît |
| `serverSilent` | tout est en place, mais le serveur ne répond plus : dernière poignée de main de 190 s ou plus, ou OpenVPN qui n'est plus à l'état `CONNECTED` | il garde le tunnel, qui redevient connecté seul dès que le serveur répond |

La lecture de l'état n'interroge pas l'interface du noyau : le chien de
garde la contrôle à chaque passe (5 s) et laisse son résultat à l'état. Il
contrôle de la même façon `fuzevpn-wg` et `fuzevpn-ovpn` : présence,
interface active, adresses et routes. Il répare d'abord ce qui manque, dans
la même passe : adresses, activation de l'interface, puis routes et règles.
Il ne contrôle rien pendant une connexion ou une déconnexion. Une lecture
que le noyau n'a pas donnée (netlink interrompu ou occupé) n'est pas une
panne : elle est notée au journal, et l'état reste celui de la passe
précédente.

Quand IPv6 est désactivé sur l'ordinateur ou sur la seule interface du
tunnel (`net.ipv6.conf.all.disable_ipv6`, ou le même réglage de
`fuzevpn-wg` ou de `fuzevpn-ovpn`) pendant qu'un tunnel double pile est
connecté, le noyau retire son adresse IPv6 et la refuse ensuite. Le tunnel
continue alors en IPv4 seul, sans coupure, comme une connexion faite sous ce
réglage : IPv6 devient inaccessible et le pare-feu le bloque hors du tunnel,
avec ou sans kill switch. Réactiver IPv6 ne change rien avant la connexion
suivante. Un tunnel qui n'a pas d'adresse IPv4 est perdu.

`statusChanged` est publié quand le tunnel cesse d'être connecté ou le
redevient sans commande d'un client, et quand la cause change, `detoured`
compris. Une panne réparée dans la passe qui la
découvre n'est pas annoncée, sauf au journal (`tunnel interface restored`).

### Tunnel perdu : reprise par le service

Le service rétablit lui-même un tunnel perdu, que la fenêtre soit ouverte
ou non : sans elle, l'utilisateur de la ligne de commande restait bloqué
par le kill switch jusqu'à une commande de sa part. Sont des pertes, avec
ou sans kill switch :

- l'interface WireGuard a disparu (supprimée par un autre programme) :
  perdu dès la passe qui le constate, le noyau ayant retiré avec elle le
  pair et les routes ;
- le processus OpenVPN s'est terminé sans qu'un client l'ait demandé :
  perdu dès la passe qui le constate ;
- deux passes de suite n'ont pas pu rétablir ce qui manque : interface
  inactive, adresses, routes, compteurs du tunnel illisibles (pair
  WireGuard retiré), interface d'OpenVPN absente. La première passe ne
  suffit pas : OpenVPN recrée lui-même son interface quand les options
  poussées par le serveur changent ;
- OpenVPN n'a pas pu créer ou configurer de nouveau son interface
  (`openvpn_adapter_failed`, `openvpn_network_configuration_failed`), ou le
  service n'a pas pu la configurer après une reconnexion d'OpenVPN.

Le tunnel est alors retiré et la protection revient en phase `prepared`.
La perte est enregistrée et la reprise lancée avant le retrait : aucune
lecture de l'état ne montre un tunnel absent sans `connectionLost`.

Ne sont pas des pertes :

- un serveur muet (`serverSilent`) : le tunnel reste en place, sans reprise ;
- une règle de routage d'un autre programme qui passe avant celles du tunnel :
  de même (voir « Des objets tous présents ne suffisent pas » plus haut) ;
- un tunnel remplacé par une préparation (`replaced`) : si son interface ou
  son processus disparaît, le service le nettoie dans la même passe, sans
  `connectionLost`, sans reprise, et sans toucher à ce que le client prépare.

Un refus du serveur d'OpenVPN (certificat, adresses inattendues à une
reconnexion) retire aussi le tunnel et donne `connectionLost`, mais le
service ne tente pas de reprise : la même activation échouerait de nouveau.

La reprise rejoue la dernière connexion réussie, gardée en mémoire avec ses
options, par les mêmes tentatives que la connexion au démarrage : la
première aussitôt, la suivante 10 s après un échec, puis un délai doublé
jusqu'à 5 min, et sans attendre lors d'un changement de réseau ou d'une
sortie de veille, après lesquels le délai repart de 10 s. Elle ne lève
jamais la protection en place et garde ses
options, même si cette protection a été armée pour l'autre protocole : tant
qu'aucun tunnel n'est remonté, le kill switch bloque le
trafic. Une tentative qui échoue garde la configuration pour la suivante et
pour `reconnect`. Elle cède devant tout client, comme la connexion au démarrage :
une connexion, une déconnexion ou une préparation demandée par la fenêtre
ou par `fuzevpn` l'arrête, et la condition est vérifiée de nouveau sous le
verrou du moteur avant chaque tentative. La fenêtre ouverte laisse 60 s au
service avant de prendre la suite (voir
[Reconnexion automatique de la fenêtre](#reconnexion-automatique-de-la-fenêtre)).
Ce que le service rétablit seul lui parvient par `statusChanged`, jamais par
`tunnelConnected`, dont elle ne connaîtrait pas l'emplacement.

La reprise suit le réglage de reconnexion automatique du compte. Les
clients l'envoient avec chaque connexion (`autoReconnect`, arguments de
`wireguard.connect`, `connectStealth`, `connectAmneziaWG` et
`openvpn.importAndConnect`) ; absent, il vaut activé. Désactivé, le service
ne tente rien, donne `connectionLost` et la protection reste en place. La valeur est celle de la
connexion en cours : un réglage modifié ensuite s'applique à la connexion
suivante.

Seules des causes que la même tentative retrouverait toujours mettent fin à
la reprise, sans retirer la protection, et `statusChanged` l'annonce : clé
WireGuard ou identité OpenVPN absente ou remplacée, configuration invalide,
profil refusé par le service (`openvpn_profile_rejected`) ou par la version
d'OpenVPN installée (`openvpn_dco_profile_incompatible`), certificat refusé
par le serveur (`openvpn_client_certificate_rejected` : seul un client peut en
obtenir un autre), entrées Stealth expirées (sauf si l'horloge n'est pas
encore synchronisée, voir `clock_unsynchronized`), appareil qui a
[changé ou quitté l'emplacement](#emplacement-et-appareil-dune-connexion-gardée)
de la connexion. Le reste peut passer, et les
tentatives continuent : serveur muet, nom non résolu, adresse du tunnel dans
le réseau local du moment, interface que l'ordinateur n'a pas pu créer,
certificat du serveur refusé, compte qu'un annuaire ne permet pas de vérifier.

`system.status` dit où en est l'appelant : `reconnecting` quand le service
tente de rétablir la connexion pour son compte (reprise, connexion au
démarrage ou reprise après redémarrage), `connectionLost` quand le tunnel de
la protection qu'il détient a été perdu et n'est pas remonté. `fuzevpn
status` en tire la ligne `Connection:` : le service reconnecte seul
(`fuzevpn connect` lance une nouvelle connexion tout de suite, `fuzevpn
disconnect` abandonne), ou bien la connexion est perdue et le service ne la
rétablira pas, et il faut `fuzevpn connect` pour reconnecter ou `fuzevpn
disconnect` pour retrouver le réseau normal. Ce second conseil n'apparaît pas
pendant qu'une autre connexion se prépare ou s'établit.

Un service tué (`SIGKILL`, plantage) reprend de même la connexion WireGuard
qu'il laissait : `protection.json` porte l'identifiant du démarrage du
système pendant lequel la reprise est permise (`resume_boot`). Relancé par
systemd pendant ce même démarrage, le service relit `wireguard-last.json`
du compte, vérifie le compte et relance les tentatives, avec ou sans kill
switch restauré, sous les options que porte `protection.json`. Un arrêt normal efface cet identifiant : après un
redémarrage du service demandé par l'administrateur ou un redémarrage de
l'ordinateur, seuls `resume.json` et la connexion au démarrage décident,
comme avant. Une déconnexion explicite l'efface aussi. Une reprise WireGuard
en cours à l'arrêt du service est inscrite dans `resume.json`. OpenVPN n'est
pas repris après la mort du service : son profil n'est pas rejouable sans
client.

## Différences avec Windows

| Sujet | Linux |
| --- | --- |
| Mises à jour | Paquets APT/DNF ; le panneau de mise à jour intégré est masqué |
| Rapports de diagnostic | Envoyés à l'API avec `platform=linux` : complets à la demande, simples et automatiques seulement après accord. Un seul interrupteur, `PlatformFeatures.linuxDiagnosticReports` ; éteint, rien n'est lié, gardé ni envoyé et la page redevient l'Aide. Une version publiée avec les rapports allumés suppose que la politique de confidentialité du site cite l'application Linux. L'API refuse tout le rapport au premier champ ou mot inconnu : ni `amneziawg` (protocole `unknown`), ni `stealth` (`wireguard`), ni distribution, version du moteur ou bloc propre au système ; de `/etc/os-release` ne part que le numéro majeur. Les 21 codes propres à Linux partent tels quels, les autres sous la catégorie que l'API connaît. L'état vient de `system.localDiagnostics` (`lib/core/linux_diagnostics.dart`), sans adresse, chemin ni nom de machine. La file attend dans `diagnostic-reports.json`, à côté du journal (`0600`) : dix rapports, 24 heures, un seul compte, effacée avec l'accord à la déconnexion du compte, par la fenêtre ou par `fuzevpn logout` (au lancement suivant si aucune fenêtre n'est ouverte ; de même après une session expirée ou refusée) ; elle ne contient pas le jeton. Rien ne part avec un jeton dont `/me` n'a pas confirmé le compte. La page cite aussi la commande `fuzevpn diagnostics` et le chemin du journal |
| Journal de diagnostic | `$XDG_STATE_HOME/fuzevpn/diagnostic.log` (ou `~/.local/state/…`) : dossier ramené à `0700`, journal et `diagnostic.log.previous` à `0600` avant toute écriture ; une ligne qui ne peut pas être protégée n'est pas écrite. Un dossier parent peut être un lien symbolique (`/home` déplacé), le journal lui-même non. Les codes du service y sont écrits tels quels, et un numéro d'erreur du système sous `errno` (`windows_error` sous Windows) |
| Connexion navigateur | Utilise le client public `fuzevpn-windows` : l'API connaît `fuzevpn-linux`, le site le refuse encore ; la page Web peut donc mentionner Windows. L'identifiant est écrit à deux endroits, à changer ensemble une fois le site prêt : `BrandConfig.desktopClientId` (`lib/brand_config.dart`) et `desktopClientID` (`daemon/internal/cli/login.go`) ; `test/desktop_client_id_test.dart` échoue s'ils diffèrent. L'URL d'autorisation (state, défi PKCE) est lisible par tous dans `/proc/<pid>/cmdline` du navigateur : le rappel sur `127.0.0.1` n'est accepté que d'un socket du compte de l'interface (propriétaire lu dans `/proc/net/tcp` et `tcp6`), les autres sont refusés sans consommer la tentative ; `fuzevpn login` applique le même contrôle |
| Session partagée avec `fuzevpn` | `fuzevpn login` écrit la même session par compte Unix. Si le jeton enregistré a changé sans qu'elle l'ait renouvelé elle-même, l'interface vérifie le compte avec `/me` avant tout appel de compte. Sans réponse, elle n'envoie aucun appel de compte et garde ce qu'elle affichait : cette session ne sert ni à inscrire l'ordinateur, ni à le déplacer, ni à demander un profil, et un tunnel en place n'est pas coupé pour cela. Une connexion peut encore utiliser un profil déjà gardé. Si le compte diffère, elle remplace le profil et ses appareils sans effacer la nouvelle session. Un HTTP 401 ne met fin qu'à la session qu'il refuse : si `fuzevpn login` en a enregistré une autre pendant la demande, elle est gardée et utilisée. Quand la fenêtre revient au premier plan sans compte, elle reprend une session enregistrée par `fuzevpn login`. Tant que l'adresse e-mail n'est pas confirmée, elle relit aussi le compte à ce moment. L'interface et la CLI appellent `prepareIdentityForAccount` avant chaque connexion, y compris pour OpenVPN : le service refuse OpenVPN tant que l'identité WireGuard appartient à un autre compte. Pour OpenVPN sur un appareil AmneziaWG, la CLI utilise directement l'identifiant de l'appareil et sa propre demande de certificat. |
| Déconnexion du compte | Une fois la session effacée, appelle aussi `system.forgetAccount` : le service oublie la connexion au démarrage de ce compte, sa dernière configuration WireGuard et ses données de reconnexion (un service plus ancien répond `not_implemented`, ignoré) |
| Mode Stealth | Linux seulement pour l'instant : le moteur est dans `fuzevpnd`. Sous Windows, l'interface ne trouve pas de moteur et ne propose pas le choix, et la connectivité vaut « inconnue » (messages inchangés) |
| Certificats de l'API | L'interface les vérifie avec les racines du système (`ca-certificates`), sans vérification Windows complémentaire. Elle refuse en plus, avant d'envoyer une requête, un certificat émis par l'une des autorités intermédiaires emSign dont les clés privées, trop faibles, peuvent être recalculées par n'importe qui (révélé en octobre 2026), de quelque façon que leur nom y soit écrit (`lib/core/compromised_authorities.dart`) : un système dont ce paquet est plus ancien accepte encore leurs racines, et la bibliothèque TLS de Flutter 3.44 ne les refuse pas elle-même, à la différence de celle de Go pour le service et la commande |
| Proxy | L'API est toujours jointe directement aux adresses résolues par le service : `http_proxy`/`https_proxy` sont ignorés |
| Langue du système | Première langue traduite de la liste du bureau (`LANGUAGE`, puis `LC_ALL`, `LC_MESSAGES` ou `LANG`), en français si aucune ne l'est ; la fenêtre, l'icône, les notifications et la page de retour du navigateur utilisent la même. Le nynorsk (`nn`) reçoit le norvégien `nb`. Une langue écrite dans une écriture absente de l'application (`pa_PK`, `az_IR`, `uz_AF`) est sautée, avec la variante sans région que le bureau lui ajoute |
| Textes | « Windows » est remplacé par « Linux » à l'affichage (`PlatformFeatures.adaptWording`). Les codes du service ont des textes Linux : `permission_denied` (groupe `fuzevpn` ou session locale active, y compris pour le stockage), `broker_unavailable` (`systemctl enable --now fuzevpnd` ; s'il ne démarre pas et que le réseau reste bloqué, `systemctl stop fuzevpnd` puis `fuzevpnd --recover-network`), `service_stopping` et `broker_busy` (il redémarre ou est occupé), `internal_error` (il a rencontré une erreur), OpenVPN absent (paquet `openvpn` 2.5+) ; le texte de `broker_unavailable` vaut aussi en cours de session (surveillance du tunnel, déconnexion restée sans réponse). `tunnel_handshake_timeout`, `captive_portal_suspected` et `clock_unsynchronized` ont un message propre, tout comme une protection dont la suppression est en attente (`releasePending`) ; un échec réseau ou TLS vers l'API pendant l'enrôlement l'indique (horloge fausse comprise) sans repli automatique vers OpenVPN, et, sous une protection retenue, l'interface demande une fois au service de sonder un portail captif (`resolveApiAddresses` avec `apiUnreachable: true`) pour donner le conseil du portail s'il en suggère un. Après un échec de transport vers l'API (démarrage, connexion au compte, emplacements, appareils, abonnement, filtre DNS, enrôlement, migration), l'interface demande une fois `system.connectivity` : hors ligne (ou `network_unavailable`), elle dit que l'ordinateur n'est pas connecté à Internet (cartes « Hors ligne » des emplacements et des appareils) ; en ligne, que le service FuzeVPN est injoignable et peut-être bloqué sur ce réseau, avec la suggestion d'essayer Stealth quand il est proposé ; une réponse inconnue garde les messages existants. La protection d'un autre compte qui n'a plus de session active (`ownerAway`) est présentée comme telle et « Déconnecter » (fenêtre, menu de la barre système, dialogue de sortie) la lève, sur les deux protocoles ; tant que ce compte a une session, l'interface n'offre rien et indique `sudo fuzevpn disconnect` |
| Recherche et ordre des emplacements | Pays et villes suivent l'alphabet de la langue affichée, et la recherche ignore les accents (`lib/l10n/text_folding.dart`) : « etats » trouve « États-Unis ». Le chinois reste dans l'ordre des codes de caractères. Même comportement sous Windows |
| Mode portable | Inexistant : le service systemd joue le rôle du service Windows installé. Le dialogue de sortie dit donc que le VPN reste actif quand il est connecté et qu'une connexion encore préparée par l'interface s'arrête ; il ne dit rien de plus quand le VPN est arrêté ou appartient à un autre compte qui a une session |
| Fenêtre cachée | La page Connexion ne lit plus les compteurs du tunnel ; elle les relit dès que la fenêtre revient. Une interface lancée avec `--minimized` compte comme cachée jusqu'à sa première ouverture |
| Barre système | Icône AppIndicator (KDE, Xfce, Cinnamon, MATE, Ubuntu…), menu au clic, sans info-bulle. L'icône a un identifiant stable (`com.fuzevpn.FuzeVPN`) et le titre « FuzeVPN », pour que l'hôte garde les réglages de l'utilisateur d'un lancement à l'autre ; le menu n'est renvoyé que lorsque son contenu change. Un hôte StatusNotifier n'est compté que si le watcher en déclare un enregistré (`IsStatusNotifierHostRegistered`). Sans hôte (GNOME sans extension, widget Barre système retiré), la fermeture de la fenêtre ouvre la confirmation de sortie au lieu de la masquer, et un lancement `--minimized` affiche la fenêtre si aucun hôte n'est apparu quelques secondes après la première image (le temps que le panneau charge sa Barre système à l'ouverture de session) ; si l'hôte ou le watcher disparaît alors que la fenêtre est masquée, elle est réaffichée après quelques secondes. L'écran de verrouillage de GNOME arrête l'extension qui affiche les icônes : la fenêtre reste masquée pendant ce temps, et la vérification reprend quelques secondes après le déverrouillage. Relancer l'application rouvre la fenêtre existante |
| Actions du menu | Une commande plus récente ou un changement de tunnel annoncé par le service annule le clic qui attend encore la présentation de la fenêtre. Quand le compte enregistré reste à vérifier, « Réessayer » relance sa vérification sans démarrer le VPN. L'arrêt d'un tunnel actif reste prioritaire. |
| Notifications | Si l'utilisateur les a activées, les notifications passent par le canal de la fenêtre même si le module d'icône est indisponible. Le bureau distingue une déconnexion refusée, un état inconnu et une nouvelle connexion. L'arrêt explicite reste silencieux quand une seconde lecture confirme la déconnexion. Le trafic bloqué est annoncé une fois (voir [État du trafic et motif affichés](#état-du-trafic-et-motif-affichés)). Le VPN d'un autre compte n'est pas annoncé. Une notification affichée est retirée dès qu'elle n'est plus vraie (y compris quand le tunnel ne va plus à l'emplacement qu'elle nomme), et quand l'application se ferme. |
| Lancement à l'ouverture de session | L'entrée `com.fuzevpn.FuzeVPN.desktop` se trouve dans `$XDG_CONFIG_HOME/autostart` ou, par défaut, dans `~/.config/autostart`. L'interface vérifie les restrictions du bureau, l'accès à l'exécutable `fuzevpn-gui` désigné par `Exec` et l'éventuel `TryExec`. La lecture s'effectue sans retarder la surveillance du VPN ni la connexion automatique. Si elle échoue, l'option reste indéterminée et peut être relue. La réactivation réécrit l'entrée avec le lanceur du paquet. |
