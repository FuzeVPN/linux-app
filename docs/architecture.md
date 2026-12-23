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
L'échéance se lit sur l'horloge locale, sauf pour une paire que cette horloge
dit déjà échue au moment où la réponse à une requête neuve la livre (horloge
en avance sur celle du serveur, ou durée de vie inférieure à la marge) :
celle-là n'est plus renouvelée par l'horloge, ni par l'interface tant qu'elle
tourne, ni par la commande pendant son exécution, et seul le refus de l'API
la renouvelle. Sans cela chaque appel ferait une rotation de plus, et chaque
rotation retire le jeton que portent les requêtes encore en vol. L'interface
note l'événement `session_clock_ahead` dans son journal de diagnostic, garde
les jetons d'accès remplacés pendant son exécution (les seize derniers) et
rejoue une fois, avec le jeton courant, la requête refusée qui portait l'un
d'eux. Cette règle vaut par processus : une paire lue dans le stockage, donc
reçue par un autre processus, est encore jugée sur l'horloge.

`fuzevpn logout` demande l'arrêt du VPN puis l'oubli des données de connexion
du compte par le service (`system.forgetAccount`). La commande termine
ensuite la session renouvelable côté serveur et efface les données locales.
Une session classique n'existe que localement. Chaque suppression est
tentée même si une autre échoue. La CLI distingue les échecs de sortie du
compte, de nettoyage et d'arrêt du VPN. Comme `fuzevpn disconnect`, elle
vérifie l'état final du tunnel et de la protection pendant cinq secondes au
maximum. Une connexion entre-temps établie par un autre client ne déclenche
aucune nouvelle demande d'arrêt lors de cette vérification.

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
lectures de compte, d'abonnement, d'emplacements et d'appareils ainsi que
pour l'inscription idempotente et la demande de profil WireGuard. Ces
reprises partagent une échéance de huit secondes à partir du premier envoi.
L'envoi initial et l'unique répétition après renouvellement sur HTTP 401
gardent leur délai habituel. Le renouvellement ne réinitialise pas le nombre
de reprises. Pendant une connexion, la CLI vérifie avant de réessayer que
l'appareil n'a pas changé et qu'aucun arrêt n'a été demandé.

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
| `wireguard` | `resolveApiAddresses`, `prepareConnection`, `getPublicKeyForPreparation`, `getOrCreatePublicKey`, `prepareIdentityForAccount`, `recreateIdentityForAccount`, `connect`, `connectStealth` (voir [Mode furtif](#mode-furtif-stealth)), `getOrCreateAmneziaWGPublicKey`, `recreateAmneziaWGIdentity`, `resetAmneziaWGIdentity`, `connectAmneziaWG` (voir [AmneziaWG](#amneziawg)), `reconnect`, `disconnect`, `disconnectAll`, `suspendForMigration`, `resetIdentity`, `isConnected`, `isNetworkProtectionActive`, `networkProtectionStatus`, `trafficStatistics`, `tunnelTransport` (lecture, ouverte à tous) |
| `openvpn` | `resolveApiAddresses`, `isAvailable`, `prepareConnection`, `getOrCreateCsr`, `renewCsr`, `importAndConnect`, `reconnect`, `disconnect`, `suspendForMigration`, `deleteProfile`, statuts et compteurs |
| `store` | `read`, `write`, `delete` sur une liste fermée de clés. `compareAndSet` pour `split_tunnel_settings`, `current_device_id` et `selected_location` |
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

Ce verrou est un fichier de la racine où tourne le processus, alors que les
interfaces, les routes et les tables appartiennent à l'espace de noms
réseau, qu'un chroot partage avec le système en marche. Lancé depuis une
autre racine (chroot, `dpkg --root`, `dnf --installroot`, construction
d'image), `fuzevpnd` agirait donc sur le réseau du système en marche sans
voir le verrou de son service. Il compare sa racine à celle du processus 1
(`/proc/1/root`, comme systemd pour reconnaître un chroot ; un `/proc` absent
vaut une autre racine). Depuis une autre racine, `--recover-network` laisse
le réseau tel quel et efface seulement `protection.json` et `resume.json` de
cette racine, et `--early-boot` n'installe rien. Quand la comparaison est
impossible (racine du processus 1 illisible), les deux modes agissent comme
sur le système en marche, et `--early-boot` applique aussi le blocage sans
`/proc` : un kill switch armé n'est jamais écarté sur un doute. Un conteneur
qui partage le réseau de l'hôte avec son propre processus 1 n'est pas un
chroot et n'est pas reconnu.

`system.setAutoConnect` exige un booléen `enabled`. Une valeur absente,
nulle ou d'un autre type donne `invalid_argument` sans modifier le réglage
ni arrêter une tentative en cours. L'activation vérifie la configuration
enregistrée et l'identité du compte comme au démarrage. Une configuration
incomplète, une identité absente ou liée à un autre compte donnent
`autoconnect_unavailable` et laissent le réglage précédent en place.
Si la dernière configuration WireGuard
utilise Stealth et que ses entrées sont déjà expirées ou inutilisables,
l'activation échoue avec `autoconnect_stealth_unavailable`. Il faut d'abord se
reconnecter dans l'application. La désactivation reste possible.

À la première installation, l'absence de `settings.json` donne
`autoConnect: false` dans `system.status`. Un fichier illisible ou un
échec de décodage donne `autoConnect: null`. Les autres champs restent
disponibles. Le service refuse alors d'écraser les réglages et renvoie
`storage_failure` si le client demande de les modifier.

`system.waitEvent` attend au plus 55 s et répond
`{"event":"…","seq":N,"epoch":"…"}` (`none` à l'échéance, avec le dernier
numéro). Les événements sont numérotés à partir de 1 et le service conserve
les 32 derniers. L'identifiant `epoch` change à chaque démarrage du service.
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
même si l'enrôlement qui suit échoue. Le service annonce la connexion
par `tunnelConnected` et la déconnexion explicite qui libère la protection
par `tunnelDisconnected`. Une sortie de veille donne `systemResumed`.
Un changement de réseau (`networkAvailable`) est une interface physique
qui passe à l'état actif ou une nouvelle adresse globale préférée. Les
adresses IPv6 temporaires de confidentialité, que le noyau renouvelle sur
le même réseau, et celles encore en détection de doublon ne comptent pas.

Les connexions que lance l'interface (`connect`, `connectStealth`,
`connectAmneziaWG`, `importAndConnect`, `reconnect`) portent `"detach": true` : le service les
mène à terme même si l'interface se ferme entre-temps, alors que la
fermeture du socket annule sinon la requête. Quitter l'interface pendant « connexion en cours » laisse
donc la connexion aboutir, comme l'annonce le dialogue de sortie. Une
déconnexion, l'annulation par le même compte et l'arrêt du service
l'interrompent toujours. La commande `fuzevpn` n'envoie pas ce drapeau :
Ctrl+C annule sa connexion.

L'annulation atteint aussi les connexions qui attendent encore le verrou du
moteur derrière une autre opération. Une déconnexion (ou toute requête qui
annule l'opération en cours) marque celles du même compte, toutes pour root,
et celles d'un propriétaire absent pour une libération ; chacune est alors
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
réussie ou un redémarrage du service invalident la génération précédente.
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

Le marqueur local de migration conserve la sélection initiale et, après un
HTTP 429, la date de prochaine consultation autorisée. Cette échéance
s'applique au bouton d'actualisation et au suivi automatique. Quand elle
dépasse les deux minutes de suivi, la fenêtre attend une actualisation
manuelle. Au retour de l'état `ready`, la fenêtre vérifie l'emplacement
réel de l'appareil et relit les préférences partagées. L'écriture de
`selected_location` utilise `store.compareAndSet` pour respecter une
sélection plus récente de la CLI. Une ancienne version du service sans
écriture conditionnelle conserve la sélection existante.

La CLI suit aussi la liaison locale `current_device_id`. Après une attente,
elle la vérifie avant de remplacer une identité, de révoquer un profil ou
d'activer un tunnel. Elle transmet `expectedDeviceId` au service pour ces
modifications locales. Une chaîne vide désigne une première inscription.
Les modifications de la liaison utilisent `store.compareAndSet`. Si le
service ne sait pas conditionner cette écriture, la CLI demande de le
mettre à jour. Une révocation déjà transmise à l'API peut aboutir même si
la commande a été annulée entre-temps. Elle ne déclenche alors aucune
suppression locale ni nouvelle inscription de la part de cette commande.

Pour `store.compareAndSet`, les trois champs `key`, `expected` et `value`
sont obligatoires. Le service vérifie et remplace la valeur sous le verrou
du stockage du compte. Il renvoie `true` en cas de succès, `false` sans
écriture si la valeur actuelle diffère de la chaîne `expected`. Une valeur
`expected` nulle exige une clé absente. Une valeur `value` nulle permet de
supprimer uniquement la liaison d'appareil. Une écriture conditionnelle de
`selected_location` préserve toute sélection différente enregistrée par la
CLI pendant la migration. Pour le tunnel fractionné, la fenêtre et la CLI
réappliquent la modification sur la dernière version enregistrée, dans la
limite de quatre tentatives. La fenêtre applique les ajouts et retraits
séparément à chaque liste. La CLI cible la liste du mode actif et s'arrête
si le mode change entre deux tentatives. Un enregistrement illisible reste
intact, sauf réinitialisation explicite par `fuzevpn split reset --confirm`.

La CLI utilise `wireguard.disconnectAll` pour arrêter les deux protocoles
sous un même verrou. Seule la réponse `not_implemented` d'un service
antérieur entraîne deux appels distincts. La réponse complète de
`system.status` avec `trackStop` indique par `trackedDisconnect` que le
service peut vérifier `stopGeneration` au moment de l'arrêt et renvoyer
la nouvelle génération si l'appelant demande ce suivi.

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
changement de tunnel. Pendant le démarrage, une commande de connexion ou
d'arrêt et le suivi d'un changement de serveur, la relecture est différée :
elle a lieu à la fin de la commande, sinon au premier contrôle du tunnel
(toutes les 4 s) qui trouve la fenêtre au repos. La commande garde ainsi le
choix qu'elle a lu, et le changement de serveur relit lui-même les
préférences à son terme. Un choix différent annule la connexion au
lancement qui attendait encore, comme lorsqu'elle le lit elle-même, et un
protocole différent retire le changement de serveur qui attendait sa
confirmation. Si le stockage ne peut pas être lu, la fenêtre l'indique
comme au démarrage, jusqu'à l'annonce ou la connexion suivante. Une
première synchronisation, un trou dans l'historique et un redémarrage du
service entraînent la même relecture. Les réglages de sécurité et du tunnel
fractionné ne sont lus qu'au démarrage de la fenêtre : cette annonce ne les
relit pas.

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
`operation_cancelled`. Une connexion externe ou une perte d'historique
annule les reprises en attente. L'interface compare aussi la génération du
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
fenêtre, emplacement non confirmé, migration en cours), aucune tentative n'a
lieu : l'interface dit que la connexion s'est interrompue et que le kill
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

Une action qui ne touche que ce qui appartient déjà à l'appelant (le tunnel
ou la protection qu'il détient, ses données via `store`, `forgetAccount`
ou `automaticNetwork`) est aussi acceptée depuis une session locale
inactive, par une seconde action
polkit, `com.fuzevpn.control-own` (`allow_inactive=yes`). Après un
changement rapide d'utilisateur, l'interface du propriétaire peut donc
encore rétablir son propre tunnel ; elle n'agit jamais sur celui d'un autre.
Activer la connexion au démarrage (`system.setAutoConnect`) n'en fait pas
partie, même pour le compte qui détient la protection ou le tunnel : c'est
un réglage de la machine, qui survit à la session, et il demande
`com.fuzevpn.control` (session locale active, groupe `fuzevpn` ou root).
La désactiver pour son propre compte reste possible.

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
  bornée à 2 s, sans déclencher d'automontage) : rien n'est alors effacé ;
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

Le contrôle du répertoire personnel est une heuristique, avec ses limites.
Il ne voit pas un compte recréé dont le répertoire personnel a été conservé
(`userdel` sans `-r` : le nouveau titulaire hérite alors aussi des fichiers
de l'ancien), ni un répertoire personnel sur un système de fichiers sans
date de création (NFS, certains FUSE). Il ne concerne ni les comptes
d'annuaire, ni un `owner.json` écrit par une version antérieure tant qu'il
n'a pas enregistré le répertoire personnel, ce qu'il fait au premier accès
suivant. À l'inverse, recréer le répertoire personnel d'un compte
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
disent (`releasePending`, voir plus bas). Ordre de la chaîne de sortie :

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
   autorisé ; puis l'interface du tunnel ;
3. adresses de l'API en TCP 443, pour l'enrôlement avant le tunnel ;
4. DHCP vers la diffusion et les plages privées ou partagées (RFC 1918,
   169.254.0.0/16 et 100.64.0.0/10 ; `ff02::1:2` et `fe80::/10` en DHCPv6),
   pour les seuls comptes des clients DHCP (root, `systemd-network`,
   `_dhcpcd`, `dhcpcd`) et jamais par une interface de tunnel, découverte de
   voisins IPv6 et, avant le tunnel, NTP (UDP 123) et NTS-KE (TCP 4460) pour
   les seuls comptes des démons de temps ;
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
   OpenVPN : tout retour en phase `prepared` (échec, arrêt d'OpenVPN,
   déconnexion) la retire. Placée après le blocage DNS (et, tunnel monté,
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
démon de temps tourne (`systemd-timesyncd`, `chronyd` ou `ntpd`, repérés par
le nom de leur processus). Sans démon de temps, le drapeau reste levé en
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
« expired »). Le message demande de se déconnecter pour laisser l'horloge se
synchroniser, ou de corriger la date et l'heure ; les clients ne basculent
pas vers l'autre protocole sur ce code, et la connexion au démarrage comme la
reprise continuent leurs essais, l'horloge pouvant se synchroniser
entre-temps.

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
  donc ni joindre les services qui y écoutent, ni injecter des paquets dans
  les connexions du tunnel (classe CVE-2019-14899). Cette chaîne n'utilise
  pas `fib` et reste en place sans le marquage décrit ci-dessous.
- **table `arp fuzevpn`** (phase `tunnel`, adresses IPv4 du tunnel) : la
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
  en phase `prepared` et à la déconnexion (y compris `--recover-network`).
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
  protection ARP et le marquage des réponses et omet le plafond MSS.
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
`fuzevpnd.service` demande cette unité (`Wants=`), qui précède donc le réseau
même si elle a été désactivée, et qui s'exécute aussi à chaque redémarrage
du service (mise à jour, plantage). Le service réinstalle lui aussi la table
dès son arrivée, avant tout autre travail. Dans les deux cas la table porte
déjà les ponts locaux du moment : un redémarrage du service ne coupe pas les
conteneurs ni les machines virtuelles. Si elle n'était pas en place à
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
Viennent ensuite des résolveurs publics (1.1.1.1, 9.9.9.9, 8.8.8.8).
Tunnel monté, les serveurs DNS du VPN n'en font jamais partie : ces sockets
sortent par l'interface physique, où la requête partirait en clair vers qui
tient cette adresse sur le réseau local. Le gestionnaire DNS indique au
résolveur les serveurs qu'il a posés, écartés avant la limite de trois, et
un `resolv.conf` écrit par FuzeVPN n'est jamais lu : les serveurs du réseau
viennent alors de la configuration sauvegardée (`resolv.conf.backup.json`,
son contenu ou le lien d'origine), et à défaut seuls les résolveurs publics
servent. Chaque serveur est interrogé pour A et pour AAAA séparément, en
deux essais de 2 s (le résolveur de Go, seul, ne retransmet qu'après les 5 s
de `resolv.conf`) ; une réponse, même négative, n'est jamais redemandée. La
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
l'horloge), le service interroge la sonde de connectivité décrite
ci-dessous. Son verdict `captivePortal`, et lui seul, donne l'erreur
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
défaut (IPv4 ou IPv6). Seul le noyau donne cet état : rien de ce que le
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
  (réponse attendue : 204 ou un corps vide).

La poignée de main vérifiée ou une seule réponse attendue suffit : `online`,
aussitôt. La poignée de main est la seule de ces preuves que le réseau ne
peut pas fabriquer ; elle l'emporte donc sur ce que répondent les sondes en
clair, et un réseau qui redirige ces sondes n'obtient pas de verdict de
portail tant que l'API répond. Sinon, une fois les trois terminées, une
redirection, une réponse 511 ou un autre contenu à l'une des sondes donne
`captivePortal` (derrière un portail qui jette en silence le port 443, ce
verdict attend donc les 5 s de la poignée de main). L'absence de toute
réponse en 8 s donne `noAnswer`, et non plus `offline` : le réseau est
peut-être coupé plus loin, ou il jette ces requêtes, ce qui est en son
pouvoir ; cet état n'arrête aucune tentative. Une erreur HTTP du serveur de
sonde (5xx) compte comme en ligne, puisque quelque chose a répondu. Le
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
attendue, `captivePortal` si l'une répond autre chose et aucune comme
attendu, `noAnswer` si rien ne répond, `offline` toujours du seul noyau.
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
démarrage et la reprise, toujours après le verdict de portail) et de
`tunnel_handshake_timeout` ou `stealth_entries_failed` (après le portail et
l'horloge). Aucun autre serveur, protocole ou requête vers l'API n'y pouvant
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
À l'arrêt du service sans kill switch, rien ne retente un retrait qui
échoue : si la table est encore là, le service le journalise (`protection
table not removed at shutdown`, avec l'erreur de nftables). La table restée
est la dernière appliquée ; elle filtre le réseau jusqu'au démarrage
suivant du service, qui la retire, ou jusqu'à `sudo fuzevpnd
--recover-network`. À la désinstallation du paquet, le script de retrait
lance cette récupération ; si elle échoue, il l'affiche avec son erreur et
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
du moteur avec `openvpn.isAvailable`. Si l'emplacement ne propose pas le
protocole retenu, la CLI refuse avant d'armer la protection ou d'enregistrer
l'appareil. Elle ne demande la double pile qu'au premier enregistrement
et refait la demande en IPv4 seul sur `503 ipv6_unavailable`.
Avec `"trackStop":true`, la réponse de `prepareConnection` contient aussi
`armed` : vrai quand cette préparation a armé la protection alors que le
service n'avait ni protection ni tunnel. Si le compte refuse ensuite
l'appareil avant tout essai de tunnel (`device_limit`,
`subscription_required` ou `email_verification_required`, réponse complète
de l'API), la commande retire cette protection par `wireguard.disconnectAll`
avec sa génération d'arrêt : le réseau reste ouvert, puisqu'aucun tunnel n'a
échoué. L'interface applique la même règle à sa propre commande. Une
protection trouvée en place, un tunnel déjà essayé ou tout autre échec
gardent la protection, décrite comme suit.
Après un échec, elle lit `system.status` : au compte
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
portail. Sinon, elle demande à
`system.connectivity` si l'ordinateur atteint Internet : hors ligne, elle
répond `network_unavailable` (« This computer is not connected to the
Internet. »). En ligne, elle indique que l'API est injoignable alors que
la connexion Internet fonctionne. Quand ni l'API ni les sondes n'ont
répondu (`noAnswer`), elle signale l'absence de réponse des deux. Dans
les autres cas ou avec un service plus ancien (`not_implemented`), elle
indique seulement que l'API est injoignable.

La commande ne contient pas le moteur Stealth et ne demande pas d'entrées à
l'API. Elle garde `stealth` comme préférence de protocole (partagée avec
l'interface) et l'accepte dans `fuzevpn set protocol` et `fuzevpn connect
--protocol`, mais `fuzevpn connect` refuse alors, avant d'armer quoi que ce
soit ou d'appeler l'API, par « Stealth mode is available in the FuzeVPN app;
the command line does not support it yet. » : une connexion WireGuard
directe trahirait ce choix sur un réseau qui la bloque. `fuzevpn status`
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
| 5261 | `to <serveur> ipproto udp dport <port> lookup main` pour le transport UDP direct. En Furtif, aucune règle UDP. Sous filtrage inverse IPv4 strict, la vérification des réponses TCP utilise la règle décrite plus bas. |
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

Le service surveille aussi les paramètres du lien VPN dans resolved.
Si le résolveur local coexiste avec d'autres serveurs dans
`/etc/resolv.conf`, il faut protéger à la fois les applications qui
consultent ce fichier directement et celles qui utilisent resolved. Le
service maintient alors les paramètres du lien et remplace le fichier
pendant la connexion. Il garde également de quoi rétablir le stub si le
gestionnaire de réseau le supprime pendant le tunnel.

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

Sous SELinux, chaque remplacement (fichier ou lien) prend le contexte du
fichier qu'il remplace (`net_conf_t`), posé sur le fichier temporaire avant
son renommage. Un fichier créé par le service dans `/etc` aurait sinon le
type du dossier, `etc_t`, et NetworkManager ne pourrait plus remplacer
`/etc/resolv.conf`, même après la déconnexion ou la désinstallation : les DNS
d'un nouveau réseau ne seraient plus appliqués. C'était le cas jusqu'à la
1.0.2 ; le script d'installation du paquet lance `restorecon` sur
`/etc/resolv.conf` là où SELinux est actif, pour rendre son type à un fichier
resté en `etc_t`. Un contexte qui ne peut pas être posé est noté dans le
journal, et le DNS du tunnel est appliqué quand même.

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
précédent correspond au serveur choisi. Le service seul réutilise la
configuration enregistrée, notamment au démarrage de l'ordinateur.

L'interface passe au transport suivant quand la connexion échoue sur le
réseau. Un refus du compte ou de l'appareil, une annulation, une erreur
locale, un portail captif, une horloge suspecte ou l'absence de réseau
interrompent la tentative. L'indisponibilité de l'API peut laisser les
profils déjà en cache utilisables. Elle ne prouve aucun blocage d'un
transport VPN.

### Mémoire du réseau

Le service identifie le réseau physique par sa route par défaut dans la
table principale, en privilégiant IPv4 puis IPv6. Il utilise l'UUID du
profil actif fourni par NetworkManager. Si NetworkManager est absent ou
ne gère pas l'interface, le service utilise les données locales de
l'interface et de la passerelle, y compris l'entrée de voisinage déjà
connue si elle existe. Si la lecture du profil d'une carte gérée échoue
momentanément, le service ignore cette observation et conserve la période
en cours. L'identification n'envoie aucune sonde réseau.

Pour chaque compte Unix, `automatic-network.json` conserve les empreintes
du réseau courant et des nœuds, ainsi que les étapes directes bloquées.
Le service repart de zéro au changement de réseau ou après 24 h, même si
d'autres connexions ont eu lieu depuis la première observation. Il ne
mémorise aucun ordre d'entrée ou de transport à l'intérieur du mode Furtif.
Si les étapes suivantes sont indisponibles, l'application peut réessayer
un transport direct au lieu d'exclure tous les choix possibles.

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
vient de le retirer, l'application attend une connexion explicite.

Le service fournit les clés publiques par
`wireguard.getPublicKeyForPreparation`. Cet appel vérifie la liaison
attendue et peut créer une clé absente. Il conserve toute clé existante.
Une fois l'activation WireGuard confirmée, le client peut demander en
parallèle le rattachement d'AmneziaWG et les entrées furtives par
`POST /v1/devices/{id}/stealth`, selon les capacités du nœud et du compte.
Le rattachement ne consomme aucune place supplémentaire dans le quota.
Cette préparation n'ouvre aucun tunnel, ne déplace aucun appareil et ne
révoque aucun profil. Un refus accompagné de `Retry-After` retarde la
nouvelle demande pour le protocole concerné.

Le stockage du compte contient l'activation statique `wireguard_profile`,
le profil `amneziawg_profile` et les entrées `stealth_cache`. La réutilisation
de l'activation WireGuard exige le même compte FuzeVPN, le même appareil,
la même clé publique et le même emplacement. L'expiration des entrées
furtives est indépendante de cette activation. Un profil direct reçu dans
la session en cours peut éviter une nouvelle demande pendant cinq minutes.
La récupération en cas d'API injoignable utilise aussi les profils
persistants qui correspondent encore à l'identité locale et au serveur.

## WireGuard

Interface `fuzevpn-wg` créée par netlink et configurée par `wgctrl`
(module noyau, Linux 5.6+ ou module rétroporté). Sans module, le service
utilise wireguard-go intégré (TUN). Le keepalive vaut 25 s. Le service
résout le point d'accès avec le DNS marqué.

Chaque essai WireGuard, AmneziaWG ou Furtif dispose de 8 s pour obtenir
une poignée de main. Le service vérifie ensuite que du trafic IP revient
sur l'interface du tunnel. Il sollicite les résolveurs DNS du tunnel et
accepte le premier paquet reçu, même si l'application est au repos. Un
tunnel qui reste silencieux pendant 15 s malgré les sondes est considéré
comme figé. La vérification se termine dès l'arrivée du trafic.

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
avec `details.reason: network_conflict`). La connexion au démarrage et la
reprise, elles, ne les prennent pas pour une configuration invalide : elles
continuent leurs essais et gardent la protection armée. Sinon, un réseau qui
annonce un sous-réseau couvrant l'adresse du tunnel suffirait à faire lever
le kill switch. Si le conflit dure (un pont de conteneurs dont le
sous-réseau couvre l'adresse du tunnel), les essais continuent toutes les
5 min sans limite et un kill switch armé reste bloquant jusqu'à une
déconnexion ; le journal le dit une fois, pas à chaque essai.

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
remplacées, identité absente). Une identité recréée ou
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
clé publique (une clé révoquée par l'API n'est jamais réacceptée) ; `resetAmneziaWGIdentity` l'efface. Ces deux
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
demande de connexion au plus cinq minutes. Un arrêt ou un nouveau choix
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

Le rattachement WireGuard renvoie `201` à la création du profil et `200`
si la même clé est déjà associée à l'appareil. OpenVPN peut utiliser
directement l'identifiant de l'appareil sans créer de profil WireGuard.
Le champ `limit` de `GET /v1/devices` fixe le quota affiché au client.

Les listes `GET /v1/devices` et `GET /v1/devices/{id}/profiles` indiquent
les profils actifs. L'entrée `{"protocol":"amneziawg","status":"active"}`
ne comporte pas de date `created_at`. Le client ignore les protocoles
inconnus. À la suite d'un échec du rattachement WireGuard, il conserve
l'identifiant de l'appareil sans en créer un second.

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
l'appareil ne sert jamais à l'identifier. Si la fenêtre ne peut pas lire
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
existant en place. Après `device_identity_revoked`, l'interface attend
la confirmation de l'utilisateur pour renouveler la clé AmneziaWG.
Lors du rattachement WireGuard, le client peut renouveler la clé
WireGuard une fois et répéter la demande sur le même appareil.

Tant que la migration atomique ne prend pas en charge
AmneziaWG, l'API refuse de déplacer un appareil qui possède ce profil.
Lors d'un refus `device_location_locked`, le client conserve les profils de
cet appareil. Le retrait du seul profil AmneziaWG supprimerait aussi
l'appareil logique. `fuzevpn connect EMPLACEMENT` remet alors l'emplacement
choisi précédemment (`selected_location`), ou retire la clé s'il n'y en
avait pas : l'emplacement refusé ne reste pas la « Next selection » d'un
appareil qui ne peut pas s'y rendre. La remise passe par `compareAndSet`
avec l'emplacement refusé pour valeur attendue (`value: null` est admis
pour cette clé quand `expected` ne l'est pas) : un choix fait entre-temps
par la fenêtre est conservé. Tout autre échec de connexion garde
l'emplacement demandé.

Une réponse positive de rattachement, y compris `202`, garde priorité sur
une liste qui ne mentionne pas encore AmneziaWG. Avant de libérer un ancien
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
refuse toute destination autre que l'entrée du moteur en cours, borne
chaque connexion TCP à 4 s (Xray attend 16 s et réessaie), relit `SO_MARK`
après la connexion et ferme une socket non marquée (Xray ne fait que
journaliser un marquage échoué, faute de `CAP_NET_ADMIN` par exemple), puis
signale chaque résultat à l'essai en cours. Une connexion Stealth n'a
aucune exception de point d'accès à l'étape 6.

Quand le système impose le [contrôle strict du chemin inverse IPv4](https://docs.kernel.org/networking/ip-sysctl.html),
la recherche du trajet retour peut ignorer la marque de la socket. La table
du tunnel renverrait alors les réponses à l'entrée TCP vers le tunnel lui-même.
Le service détermine l'adresse source physique à partir de la route marquée.
Pour chaque entrée IPv4 joignable sur un lien strict, il installe une règle
5261 limitée à `from <source>/32 to <entrée>/32 ipproto tcp dport <port> uidrange 0-0 lookup main`.
Le [noyau inverse les ports pour cette vérification](https://codebrowser.dev/linux/linux/net/ipv4/fib_frontend.c.html#345).
Le service ne modifie ni `rp_filter` ni `src_valid_mark`. Avant de créer la règle,
il interdit les sorties physiques non marquées de ce même flux dans nftables,
y compris si le kill switch est désactivé. Il conserve cette protection pendant
le retrait du routage. Les autres flux restent soumis aux règles habituelles.

Le service installe la protection du port réservé avant d'ouvrir le relais
local. Si la suppression des routes échoue, il garde la protection des
réponses tant que le pare-feu est armé, même si le relais est déjà arrêté.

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
un client peut demander de nouvelles entrées). `wireguard.reconnect` ne
rejoue pas des entrées expirées : il oublie son cache et répond `false`
(pour l'enregistrement de la dernière connexion, il répond `false` sans le
supprimer), ce qui fait refaire à l'interface une connexion neuve avec les
entrées qu'elle a renouvelées. `system.forgetAccount`
supprime `wireguard-last.json` et les caches de reconnexion, donc ces
accès ; il ne touche pas au stockage par compte.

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
`GET /v1/me/stealth` avant de demander des entrées au serveur. Un cache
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
en cours. Le délai d'une création refusée pour `ipv6_unavailable` s'applique
aussi au nouvel essai sans IPv6. Le bouton « Réessayer » respecte ces délais.
Si le serveur confirme un renouvellement en attente par
`openvpn_operation_pending` avec `Retry-After`, même nul, la fenêtre cesse
d'utiliser l'ancien certificat. Elle garde la demande de renouvellement
pour la reprendre avec la même clé.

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
processus du compte avant de lancer OpenVPN, avant même de créer le profil,
et de nouveau dès qu'OpenVPN a pris fin (parcours de `/proc`, signal envoyé
par un descripteur de processus pour ne jamais viser un numéro réattribué,
répété jusqu'à ce qu'il n'en reste aucun : un processus qui a reçu `SIGKILL`
ne peut plus en créer). S'il en reste après deux secondes, OpenVPN n'est pas
lancé. Le compte ne doit donc servir à rien d'autre : un uid partagé avec un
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
  nuisances restent possibles : chaque ligne d'OpenVPN va au journal du
  service, dont il peut épuiser la limite de débit, et des reconnexions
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
(`tools/unit-sandbox-test.sh`). Non vérifié : DCO (qui ne demande que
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
  libselinux), ce qui ne laisse aucune trace d'audit et donne la même
  réponse en mode permissif et en mode strict. Dans le doute, le chemin est
  laissé de côté et le service démarre.

  Le paquet RPM livre pour cela le module SELinux `fuzevpnd`
  (`/usr/share/selinux/packages/fuzevpnd.cil`), qui autorise ces montages et
  rien d'autre :

  ```
  (allow init_t shadow_t (file (mounton)))
  (allow init_t selinux_config_t (dir (mounton)))
  ```

  Ce sont les deux seuls refus relevés sur Rocky 9 (politique 38.1, mode
  permissif, les trois chemins en lecture seule). `init_t` peut déjà changer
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
  retirer. Une reprise interrompue à son tour par un nouvel arrêt est notée
  de nouveau, sauf si un client l'a arrêtée (déconnexion, déconnexion du
  compte), même juste avant l'arrêt. Le service seul ne reprend pas une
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
ou une sortie de veille lance la suivante aussitôt. Une tentative garde les
options de la protection déjà en place, quel que soit son protocole (kill
switch restauré de l'exécution précédente, ou protection armée par une
tentative précédente ; un client qui en arme une arrête ces tentatives) :
celles de `wireguard-last.json` ou de `resume.json`, jamais plus récentes,
ne servent que sans protection. Tant que le coffre ne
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
n'est pas absente : la connexion attend le compte et réessaie ; un refus
`invalid_configuration` qui tient au réseau du moment,
`details.reason: network_conflict`, n'arrête rien non plus, voir la
connexion WireGuard) ; la
protection installée par les tentatives est alors retirée, mais pas un kill
switch restauré. Un ordinateur hors ligne (`network_unavailable`) n'arrête
rien : les tentatives continuent.

`system.forgetAccount`, envoyé à la déconnexion du compte (`fuzevpn logout`,
interface), désactive la connexion au démarrage de l'appelant, supprime son
`wireguard-last.json` et ses caches de reconnexion (et donc les accès
Stealth qu'ils contiennent). Il ne touche ni à la protection, ni au tunnel
en cours, ni aux clés du stockage par compte, ni aux données d'un autre
compte. Le client efface séparément les données de session et les profils
en cache. La [reprise de l'appareil AmneziaWG](#amneziawg) utilise
l'identifiant conservé quand le service le permet.

À l'arrêt (`SIGTERM`), le service arrête ses surveillances et refuse toute
nouvelle opération, puis retire tunnels, routes et DNS (un kill switch armé
reste, en phase `prepared`). Il attend enfin ses tâches de fond, qui
abandonnent sans rien réinstaller.

### Tunnel perdu : reprise par le service

Le service rétablit lui-même un tunnel perdu, que la fenêtre soit ouverte
ou non : sans elle, l'utilisateur de la ligne de commande restait bloqué
par le kill switch jusqu'à une commande de sa part. Deux pertes sont
reconnues par le chien de garde :

- l'interface WireGuard a disparu (supprimée par un autre programme) : le
  tunnel est retiré, la protection revient en phase `prepared` ;
- le processus OpenVPN s'est terminé sans qu'un client l'ait demandé.

La reprise rejoue la dernière connexion réussie, gardée en mémoire avec ses
options, par les mêmes tentatives que la connexion au démarrage : la
première aussitôt, la suivante 10 s après un échec, puis un délai doublé
jusqu'à 5 min, et sans attendre lors d'un changement de réseau ou d'une
sortie de veille. Elle ne lève jamais la protection en place et garde ses
options : tant qu'aucun tunnel n'est remonté, le kill switch bloque le
trafic. Elle cède devant tout client, comme la connexion au démarrage :
une connexion, une déconnexion ou une préparation demandée par la fenêtre
ou par `fuzevpn` l'arrête, et la condition est vérifiée de nouveau sous le
verrou du moteur avant chaque tentative. La fenêtre ouverte garde donc sa
propre reconnexion automatique ; ce que le service rétablit seul lui
parvient par `statusChanged`, jamais par `tunnelConnected`, dont elle ne
connaîtrait pas l'emplacement.

La reprise suit le réglage de reconnexion automatique du compte. Les
clients l'envoient avec chaque connexion (`autoReconnect`, arguments de
`wireguard.connect`, `connectStealth`, `connectAmneziaWG` et
`openvpn.importAndConnect`) ; absent, il vaut activé. Désactivé, le service
ne tente rien et la protection reste en place. La valeur est celle de la
connexion en cours : un réglage modifié ensuite s'applique à la connexion
suivante. Une clé WireGuard devenue illisible, un profil OpenVPN refusé ou
des entrées Stealth expirées mettent fin à la reprise, sans retirer la
protection.

`system.status` dit où en est l'appelant : `reconnecting` quand le service
tente de rétablir la connexion pour son compte (reprise, connexion au
démarrage ou reprise après redémarrage), `connectionLost` quand le tunnel de
la protection qu'il détient a été perdu et n'est pas remonté. `fuzevpn
status` en tire la ligne `Connection:` : le service reconnecte seul
(`fuzevpn connect` lance une nouvelle connexion tout de suite, `fuzevpn
disconnect` abandonne), ou bien la connexion est perdue et le service ne la
rétablira pas, et il faut `fuzevpn connect` pour reconnecter ou `fuzevpn
disconnect` pour retrouver le réseau normal.

Un service tué (`SIGKILL`, plantage) reprend de même la connexion WireGuard
qu'il laissait : `protection.json` porte l'identifiant du démarrage du
système pendant lequel la reprise est permise (`resume_boot`). Relancé par
systemd pendant ce même démarrage, le service relit `wireguard-last.json`
du compte, vérifie le compte et relance les tentatives, avec ou sans kill
switch restauré. Un arrêt normal efface cet identifiant : après un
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
| Rapports de diagnostic | Non envoyés : l'API n'accepte pas encore `platform=linux`. La page Aide mène à l'assistance ; `fuzevpn diagnostics` affiche les faits locaux (`system.localDiagnostics`). L'interface ne lie pas de session de diagnostic : le runner n'a pas de gestionnaire pour les canaux Windows `com.fuzevpn/windows_diagnostics` et `fuzevpn/diagnostics_store` |
| Journal de diagnostic | `$XDG_STATE_HOME/fuzevpn/diagnostic.log` (ou `~/.local/state/…`) : dossier ramené à `0700`, journal et `diagnostic.log.previous` à `0600` avant toute écriture ; une ligne qui ne peut pas être protégée n'est pas écrite |
| Connexion navigateur | Utilise le client public `fuzevpn-windows` (seul client desktop enregistré par l'API) ; la page Web peut donc mentionner Windows. L'URL d'autorisation (state, défi PKCE) est lisible par tous dans `/proc/<pid>/cmdline` du navigateur : le rappel sur `127.0.0.1` n'est accepté que d'un socket du compte de l'interface (propriétaire lu dans `/proc/net/tcp` et `tcp6`), les autres sont refusés sans consommer la tentative ; `fuzevpn login` applique le même contrôle |
| Session partagée avec `fuzevpn` | `fuzevpn login` écrit la même session par compte Unix. Si le jeton enregistré a changé, l'interface vérifie le compte avec `/me` avant tout appel de compte. Si le compte diffère, elle remplace le profil et ses appareils sans effacer la nouvelle session. L'interface appelle `prepareIdentityForAccount` avant chaque connexion. La CLI prépare aussi cette identité pour WireGuard. Pour OpenVPN sur un appareil AmneziaWG, elle utilise directement l'identifiant de l'appareil et sa propre demande de certificat. |
| Déconnexion du compte | Une fois la session effacée, appelle aussi `system.forgetAccount` : le service oublie la connexion au démarrage de ce compte, sa dernière configuration WireGuard et ses données de reconnexion (un service plus ancien répond `not_implemented`, ignoré) |
| Mode Stealth | Linux seulement pour l'instant : le moteur est dans `fuzevpnd`. Sous Windows, l'interface ne trouve pas de moteur et ne propose pas le choix, et la connectivité vaut « inconnue » (messages inchangés) |
| Proxy | L'API est toujours jointe directement aux adresses résolues par le service : `http_proxy`/`https_proxy` sont ignorés |
| Textes | « Windows » est remplacé par « Linux » à l'affichage (`PlatformFeatures.adaptWording`). Les codes du service ont des textes Linux : `permission_denied` (groupe `fuzevpn` ou session locale active, y compris pour le stockage), `broker_unavailable` (`systemctl start fuzevpnd`, puis `fuzevpnd --recover-network`), OpenVPN absent (paquet `openvpn` 2.5+) ; le texte de `broker_unavailable` vaut aussi en cours de session (surveillance du tunnel, déconnexion restée sans réponse). `tunnel_handshake_timeout` (sous kill switch ; une protection partielle garde son texte, qui dit ce qui n'est pas bloqué), `captive_portal_suspected` et `clock_unsynchronized` ont un message propre, tout comme une protection dont la suppression est en attente (`releasePending`) ; un échec réseau ou TLS vers l'API pendant l'enrôlement l'indique (horloge fausse comprise) sans repli automatique vers OpenVPN, et, sous une protection retenue, l'interface demande une fois au service de sonder un portail captif (`resolveApiAddresses` avec `apiUnreachable: true`) pour donner le conseil du portail s'il en suggère un. Après un échec de transport vers l'API (démarrage, connexion au compte, emplacements, appareils, abonnement, filtre DNS, enrôlement, migration), l'interface demande une fois `system.connectivity` : hors ligne (ou `network_unavailable`), elle dit que l'ordinateur n'est pas connecté à Internet (cartes « Hors ligne » des emplacements et des appareils) ; en ligne, que le service FuzeVPN est injoignable et peut-être bloqué sur ce réseau, avec la suggestion d'essayer Stealth quand il est proposé ; une réponse inconnue garde les messages existants. La protection d'un autre compte qui n'a plus de session active (`ownerAway`) est présentée comme telle et « Déconnecter » (fenêtre, menu de la barre système, dialogue de sortie) la lève, sur les deux protocoles ; tant que ce compte a une session, l'interface n'offre rien et indique `sudo fuzevpn disconnect` |
| Mode portable | Inexistant : le service systemd joue le rôle du service Windows installé |
| Barre système | Icône AppIndicator (KDE, Xfce, Cinnamon, MATE, Ubuntu…), menu au clic, sans info-bulle. L'icône a un identifiant stable (`com.fuzevpn.FuzeVPN`) et le titre « FuzeVPN », pour que l'hôte garde les réglages de l'utilisateur d'un lancement à l'autre ; le menu n'est renvoyé que lorsque son contenu change. Un hôte StatusNotifier n'est compté que si le watcher en déclare un enregistré (`IsStatusNotifierHostRegistered`). Sans hôte (GNOME sans extension, widget Barre système retiré), la fermeture de la fenêtre ouvre la confirmation de sortie au lieu de la masquer, et un lancement `--minimized` affiche la fenêtre si aucun hôte n'est apparu quelques secondes après la première image (le temps que le panneau charge sa Barre système à l'ouverture de session) ; si l'hôte ou le watcher disparaît alors que la fenêtre est masquée, elle est réaffichée après quelques secondes. Relancer l'application rouvre la fenêtre existante |
| Actions du menu | Une commande plus récente ou un changement de tunnel annoncé par le service annule le clic qui attend encore la présentation de la fenêtre. Quand le compte enregistré reste à vérifier, « Réessayer » relance sa vérification sans démarrer le VPN. L'arrêt d'un tunnel actif reste prioritaire. |
| Notifications | Si l'utilisateur les a activées, les notifications passent par le canal de la fenêtre même si le module d'icône est indisponible. Le bureau distingue une déconnexion refusée, un état inconnu et une nouvelle connexion. L'arrêt explicite reste silencieux quand une seconde lecture confirme la déconnexion. |
| Lancement à l'ouverture de session | L'entrée `com.fuzevpn.FuzeVPN.desktop` se trouve dans `$XDG_CONFIG_HOME/autostart` ou, par défaut, dans `~/.config/autostart`. L'interface vérifie les restrictions du bureau, l'accès à l'exécutable `fuzevpn-gui` désigné par `Exec` et l'éventuel `TryExec`. La lecture s'effectue sans retarder la surveillance du VPN ni la connexion automatique. Si elle échoue, l'option reste indéterminée et peut être relue. La réactivation réécrit l'entrée avec le lanceur du paquet. |
