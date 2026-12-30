# Revue de qualité du client Linux 1.0.7

Base de comparaison `437d2fb`. La revue couvre le client Flutter partagé,
le service, la CLI, l’intégration GTK, la construction des paquets et la CI.
Les bibliothèques tierces et les catalogues générés restent inchangés.

## Constats et décisions

| Priorité | Constat sur la version initiale | Modification et contrôle |
| --- | --- | --- |
| Haute | Une fermeture pendant les lectures initiales pouvait être suivie d’un abonnement aux événements. Une réponse tardive du catalogue pouvait aussi relancer la surveillance après fermeture. | Le démarrage s’arrête aux frontières de chaque phase si le contrôleur a été libéré. `startup_lifecycle_test.dart` suspend les lectures, ferme le contrôleur, puis livre les résultats. |
| Haute | La logique de remplacement du tunnel et de reprise était répartie entre WireGuard et OpenVPN. Une correction commune demandait de comparer deux longues séquences. | `engine/connection.go` partage l’ordre d’arrêt, la conservation des options et la mise à jour des reprises. Les validations de transport et la confirmation de la connexion restent propres aux moteurs. |
| Haute | Les différentes routes HTTP traduisaient séparément les mêmes erreurs de format. Les règles propres à chaque route étaient difficiles à distinguer du décodage. | `_readValidatedJson` centralise les erreurs de type et de format. Les codes métier, statuts acceptés, vérifications d’identité, limites et contrôles `no-store` restent attachés aux routes. |
| Moyenne | La fenêtre sérialisait des lectures indépendantes avant d’observer le tunnel. | Lectures groupées, avec abonnement au service avant la langue et l’identifiant d’appareil. Les réglages de protection précèdent leur application et la décision sur l’état du tunnel précède les requêtes distantes. |
| Moyenne | Les notifications ordinaires reconstruisaient les thèmes et l’application. Le résumé du trafic conservait une minuterie même sans connexion. | Le contenu reste à l’écoute. Seuls le thème, la langue et les changements de langue système pertinents actualisent l’apparence globale. La minuterie suit la durée de vie du résumé connecté. |
| Moyenne | Le tri et les regroupements du catalogue se répétaient à chaque frappe. | La page conserve les données de recherche pendant sa durée de vie. Le catalogue, les favoris et les destinations récentes invalident le tri. Le nom traduit et la compatibilité avec le protocole restent évalués au moment de leur utilisation. |
| Moyenne | Le service relisait les interfaces et les routes pour distinguer les ponts locaux. Le client et le serveur réservaient chacun 64 Kio dès la première lecture IPC. | Les rôles des ponts sont dérivés d’un seul relevé. La lecture IPC utilise le tampon court de Go et agrandit la copie des messages fragmentés dans la limite de 512 Kio. |
| Moyenne | La restauration d’une file de diagnostics vide déclenchait deux relectures inutiles. | Une seule lecture dans `sessionChanged` après liaison. La livraison relit toujours l’état et le consentement avant l’envoi. La reprise générale des diagnostics reste indépendante. |
| Moyenne | L’inventaire des licences pouvait utiliser une configuration CGO différente des binaires. Une erreur de `ldd` pouvait passer inaperçue. | Sélection des modules dans le même environnement que la compilation. La CI vérifie aussi le statut de sortie de `ldd` et traite la découverte des paquets Go dans la compilation des tests. |

## Mesures ciblées

Les résultats concernent les opérations indiquées. Ils ne mesurent ni le
temps d’ouverture sur un poste utilisateur ni le débit d’un tunnel réel.

| Scénario | Avant | Après |
| --- | ---: | ---: |
| Attente simulée jusqu’à `isInitialized` sans session, 10 ms par lecture | 110 ms | 50 ms |
| Même simulation sous Linux avec compte enregistré et appareil lié | 130 ms | 70 ms |
| Tris du catalogue pour une ouverture, 32 saisies et 32 notifications sans changement de données | 65 | 1 |
| Filtrage à chaud de 5 000 serveurs, hors tri et rendu | 21,3 ms | 2,2 ms |
| Octets alloués pour lire un message IPC de 128 octets | 65 712 | 4 144 |
| Octets alloués pour lire un message IPC de 64 Kio | 131 120 | 69 680 |
| Octets alloués pour lire un message IPC de 512 Kio | 2 105 392 | 987 184 |
| Lectures netlink de `ReadPhysicalPath` sans interruption, avec B ponts locaux | 5 + B | 3 |
| Octets alloués par la recherche CLI d’un pays sur 500 entrées synthétiques | 142 909 | 12 000 |

Le scénario de démarrage utilise l’horloge simulée de `testWidgets` et
`makeController` de `test/support/audit_fixtures.dart` sous Linux. Chaque
méthode suivante de `ProbeStore` attend 10 ms avant d’appeler son implémentation
initiale, les autres réponses restent immédiates.

- `themeMode`, `vpnProtocol`, `selectedLocation`, `currentDeviceId`, `appLanguage`
- `securitySettings`, `splitTunnelSettings`, `autoConnectOnLaunch`,
  `windowsNotifications`, `favoriteLocationIds`, `recentLocationIds`

Après le lancement de `initialize()`, l’horloge avance par pas de 1 ms jusqu’à
`isInitialized`. La troisième passe a reproduit les deux mesures précédentes
en faisant varier explicitement `PlatformFeatures.debugLinuxOverride` et le
résultat de `token()`. Sur les quatre versions testées, les onze méthodes sont
appelées une fois sans session. Sous Linux, avec le compte de `ProbeStore`,
`currentDeviceId()` est relu avant et après le chargement des appareils pour
détecter un remplacement par la CLI. Ce sont les deux lectures supplémentaires.

| État simulé | `437d2fb` | Passe 1 | Passe 2 | Passe 3 |
| --- | ---: | ---: | ---: | ---: |
| Linux sans session ou comportement Windows, 11 lectures | 110 ms | 50 ms | 50 ms | 50 ms |
| Linux avec session, 13 lectures | 130 ms | 70 ms | 70 ms | 70 ms |
| Pic de lectures simultanées | 1 | 3 | 3 | 3 |

La deuxième passe attribuait 50 ms au démarrage Linux sans préciser la
session. La comparaison à état de session identique corrige cette ambiguïté.

Le filtrage a été comparé sous Flutter 3.44.7 sur Windows, avec dix pays,
15 requêtes d’échauffement et 60 comparaisons alternées. La médiane IPC
provient de cinq passages sous Go 1.27.5 sur Linux amd64, un processeur Go,
250 ms par taille, hors transport et JSON. Les benchmarks Go sont relançables
depuis `daemon/`.

```sh
GOMAXPROCS=1 go test -run '^$' -bench '^BenchmarkReadLine$' -benchmem -count=5 -benchtime=250ms ./internal/ipc
go test -run '^$' -bench '^BenchmarkMatchLocation$' -benchmem ./internal/cli
```

## Vérifications de la première passe

- Ubuntu sous WSL, Go 1.27.5. Les 14 exécutables de test compilés avec
  `-race` ont réussi en compte standard et sous root dans des espaces réseau
  et de montage privés. Les 881 et 997 tests de premier niveau des deux
  passes se recouvrent. `tools/check-root-skips.sh` confirme que chaque test
  ou sous-test ignoré dans une passe a réussi dans l’autre.
- Deux tests de délais du paquet API ont échoué sous charge. L’exécution
  privilégiée du moteur a atteint la limite globale de six minutes fixée
  pour le premier essai. Les deux paquets ont ensuite réussi en entier,
  sans changement de délai ni d’assertion dans les sources. Le noyau a
  accepté les 910 politiques de pare-feu distinctes.
- `go vet` sous Linux et pour les paquets partagés ciblés par la CI sous
  Windows et macOS, `go mod verify`, vérification de Xray et de ses deux
  correctifs, compilation statique du service et de la CLI.
- Flutter 3.44.9, Dart 3.12.2. Résolution avec le verrou, analyse, vérification
  des catalogues et de leur import PowerShell, compilation Linux x64 en mode
  release, contrôle des bibliothèques liées et des chemins CMake. La suite
  de cette passe avec les polices Linux compte 4 001 réussites et deux tests ignorés.
  La prévisualisation facultative de la connexion par navigateur a ensuite
  été vérifiée séparément. Le contrôle des bibliothèques natives Windows
  exige des artefacts absents de ce dépôt Linux.
- Les 429 contrôles de `packaging/tests/run.sh` ont réussi. La simulation
  de publication APT et DNF a validé 295 assertions avec des clés de test
  et un transfert local simulé.

## Deuxième passe sur le contrôleur Flutter

La référence de cette passe est l’état obtenu après le premier découpage,
avec 19 fichiers `part`. Aucun nouveau fichier `part` n’a été ajouté.

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Champs d’instance déclarés dans `AppController` | 306 | 277 |
| Champs réassignables, publics et privés | 273 | 242 |
| Champs privés réassignables | 218 | 191 |
| Couples distincts entre une partie et un champ privé réassignable utilisé | 352 | 296 |
| Couples avec au moins une écriture directe | 190 | 152 |
| Signatures publiques du contrôleur | 275 | 275 |
| Lignes du fichier principal | 9 716 | 9 384 |
| Lignes de la bibliothèque avec ses 19 parties | 21 503 | 20 730 |

Comptage sur les arbres syntaxiques résolus par `analyzer` 10.2.0 avec
Dart 3.12.2. Chaque champ est compté une seule fois par partie, quel que soit
le nombre de références. Les écritures comprennent les affectations et les
incréments. Les mutations internes des objets référencés par des champs
`final` échappent à cet indicateur. Les signatures du constructeur, des
66 méthodes, des 140 accesseurs en lecture et des 68 accesseurs en écriture
ont été comparées, y compris les paramètres facultatifs. Les 13 noms exportés
restent disponibles.

Les nouveaux composants ne dépendent pas de `AppController`. Les principales
décisions sont vérifiables séparément.

- `TransportPolicy` partage la compatibilité des serveurs entre le catalogue,
  la connexion rapide et la migration. Le plan est recalculé après vérification
  de l’appareil. Une restauration exacte prime sur la préférence actuelle.
  Les tentatives automatiques Linux et Windows gardent des replis distincts.
- `VpnConnectionStateMachine` lie la cible, la cause d’échec et l’annulation
  à une seule commande. Une commande annulée perd le droit de modifier l’état
  avant la fin du nettoyage. Une commande concurrente peut attendre sa fin.
- `ServiceEventTimeline` distingue les arrêts locaux et externes.
  `ReconnectSchedule` décide des délais, du nombre de redémarrages et de
  l’échec qui justifie un diagnostic lors d’une coupure prolongée.
- `BrowserSignIn` possède l’écouteur et l’échéance d’une seule tentative.
  `DnsFilterController` sépare le choix affiché de la valeur confirmée et
  écarte les réponses d’une session remplacée.
- `ExperiencePreferences` réserve l’ordre des écritures avant d’avertir les
  observateurs. Une ancienne lecture ne remplace plus un historique rétabli.
  `DiagnosticChecks` conserve les détails locaux pour une seule collecte.

La méthode `_connectDevice` passe de 415 à 56 lignes. Cette mesure décrit la
taille de l’orchestration seule. Avec les composants et les méthodes auxiliaires,
le volume total de `lib/` augmente de 460 lignes sur cette passe. Le gain
mesurable concerne les dépendances directes à l’état partagé, en particulier
la baisse de 20 % des couples avec écriture.

### Contrôles de la deuxième passe

Une comparaison différentielle locale sous Dart a confronté les méthodes
initiales aux décisions de `TransportPolicy`. Les 40 000 choix du catalogue,
8 000 contrôles de compatibilité pour la migration et la connexion rapide,
et 88 000 décisions de connexion ou de reprise ont donné les mêmes résultats.
Le jeu synthétique combine deux plateformes, cinq préférences, la disponibilité
d’OpenVPN, huit profils de serveurs, des listes de compatibilité connues ou
inconnues, le protocole forcé et les transports repris ou restaurés.
Cette comparaison porte sur les décisions locales avant les appels natifs.
Les cas de référence durables figurent dans `transport_policy_test.dart`.

Les huit fichiers de tests directs couvrent aussi les réponses après
annulation, le changement de compte, la fermeture tardive de l’écouteur,
les écritures réentrantes, les arrêts du service, les délais de reconnexion
et l’isolement des détails de diagnostic. Leur exécution compte 47 réussites.

La suite complète sous Flutter 3.44.9 a terminé avec **4 045 réussites,
aucun échec et un test ignoré**, en incluant les polices Linux et la
prévisualisation de la connexion par navigateur. Le contrôle des dépendances
OpenVPN natives Windows requiert les artefacts compilés pour Windows.
Deux nouveaux cas de minuterie avaient initialement exécuté une assertion
pendant `tester.pump`. Le test relève désormais l’état pendant le rappel,
puis le vérifie après `pump`. Les délais applicatifs n’ont pas été modifiés.
Les 47 tests directs sont inclus dans le total. Les six tests du contrat
de diagnostic ont aussi été relancés après formatage.

La résolution avec le verrou, `flutter analyze`, la vérification des catalogues,
le contrôle du format des 33 fichiers Dart concernés, la compilation Linux x64
en mode release et la résolution des bibliothèques liées ont réussi. Le service
Go et le packaging n’ont pas changé durant cette deuxième passe.

## Troisième passe sur le contrôleur Flutter

La référence est la fin de la deuxième passe. La comparaison porte sur les
sources présentes à ce moment, y compris les fichiers non suivis par Git.
Aucune dépendance ni directive `part` supplémentaire.

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Champs d’instance du contrôleur | 277 | 265 |
| Champs privés réassignables | 191 | 178 |
| Couples partie et champ privé réassignable utilisé | 296 | 271 |
| Couples avec écriture directe | 152 | 142 |
| Signatures publiques du contrôleur | 275 | 275 |
| Lignes du fichier principal | 9 384 | 9 259 |
| Lignes du contrôleur et des 19 parties | 20 730 | 20 380 |

Les 275 signatures et les 13 noms exportés sont identiques, selon la même
méthode que pour la deuxième passe. Les champs déplacés derrière un accesseur
ne sont plus comptés comme des accès directs. Pour tenir compte de la
complexité déplacée, un second comptage syntaxique inclut le contrôleur, ses
parties, `api_client.dart` et les quatre nouveaux composants.

| Indicateur sur le périmètre élargi | Avant | Après |
| --- | ---: | ---: |
| Conditions, alternatives, boucles et clauses de gestion des erreurs | 2 945 | 2 949 |
| Opérateurs `&&`, `\|\|` et `??` | 2 781 | 2 756 |
| Expressions ternaires | 468 | 450 |

La première ligne compte chaque `if`, expression ternaire, boucle `for`,
`while` ou `do`, clause `catch` et `switch` une fois. Les différentes branches
d’un `switch` ne sont pas comptées séparément. Ces indicateurs décrivent la
structure du code et ne mesurent pas la complexité cyclomatique. Au total,
`lib/` augmente de **177 lignes**. Le nombre de décisions reste proche du
départ. Les gains portent sur la suppression d’écritures concurrentes, la
lisibilité des conditions et les échanges avec le service.

### Changements de compte

`AccountSession` associe la vérification en cours à la session lue dans le
stockage. Deux demandes pour une même session partagent une réponse. Une
réponse tardive, même un refus suivi d’une relecture du stockage, ne doit
plus écarter une connexion plus récente. Le retour à la session initiale
invalide aussi la vérification intermédiaire. Le remplacement du compte
efface les anciens appareils avant de publier le nouveau profil, même si
le chargement suivant échoue. La déconnexion explicite conserve son
traitement propre en cas d’échec de la suppression locale.

Une étape unique indique où a échoué la connexion. Un essai différentiel
local avec 264 erreurs simulées, par mot de passe ou navigateur, pendant
l’authentification ou la validation du profil, donne les mêmes messages,
états du navigateur, écritures de session et présence du profil qu’au départ.

### Synchronisation native

`service_status.dart` interprète le tunnel, les options en vigueur et la
protection. Un état complet de `system.status` fournit les deux observations
de protection. Si les informations de protection manquent ou se contredisent,
les ponts des deux protocoles sont interrogés. `NativeProtection` sépare la
présence de filtres du blocage effectif. Un échec de lecture ne prouve ni
l’absence des filtres ni la fin de la restauration du DNS.

Un essai différentiel local a rejoué 652 observations successives sur les
deux versions. Il couvre les deux protocoles, trois situations de propriété,
trois modes de tunnel fractionné et les phases de préparation, de connexion,
de perte et de remplacement. Les 20 propriétés comparées après chaque
observation sont identiques. Les lectures `system.status` restent au nombre
de 688, en incluant les autres vérifications. Les lectures
`networkProtectionStatus` passent de 1 304 à zéro sur ces réponses complètes.
Le test permanent de `service_state_reconciliation_test.dart` vérifie un
appel pour une réconciliation simple et trois si un champ requis manque.
Ces comptages sur des ponts simulés ne donnent pas un temps de réponse réel.

### Migrations

`MigrationPolling` possède la minuterie, la fenêtre de deux minutes et la
date de reprise. Après redémarrage, l’attente restaurée reste plafonnée
au délai annoncé par le serveur. Une pause ne déclenche pas de nouvelle
requête au terme du délai. Les vérifications du compte, de l’appareil et
du tunnel restent distinctes, car une migration déjà acceptée doit pouvoir
se terminer même si la reconnexion a été annulée. Un test retarde la
confirmation et change le compte en conservant le même identifiant
d’appareil. Le choix et le marqueur du nouveau compte restent intacts.

### Validation de la troisième passe

Sous Flutter 3.44.9, **4 080 tests réussis, aucun échec et un test ignoré**.
Les 35 nouveaux tests sont inclus dans le total. La validation couvre
les polices Linux, les 70 langues et la prévisualisation de la connexion
par navigateur. Le contrôle des dépendances natives OpenVPN pour Windows
reste ignoré faute d’artefacts Windows compilés.

La résolution des dépendances avec le verrou, l’analyse Flutter, la
vérification des catalogues, le contrôle du format des 25 fichiers Dart
concernés, la compilation Linux x64 en mode release et la résolution des
bibliothèques liées ont réussi.

## Quatrième passe sur le contrôleur Flutter

Comparaison avec la copie de travail complète de fin de troisième passe,
fichiers non suivis inclus. Le comptage couvre cette fois **tout le code Dart
de `lib/`**, y compris les composants extraits et les catalogues inchangés.
Les tests sont comptés séparément. Aucune nouvelle dépendance.

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Lignes Dart dans `lib/` | 118 134 | 118 011 |
| Hors `generated_catalogs.dart` | 49 471 | 49 348 |
| Fichiers Dart dans `lib/` | 91 | 92 |
| Décisions syntaxiques | 5 207 | 5 182 |
| Dont expressions ternaires | 1 036 | 1 024 |
| Opérateurs `&&`, `\|\|` et `??` | 4 190 | 4 153 |
| Lignes du contrôleur et de ses 19 parties | 20 380 | 20 265 |
| Champs privés réassignables du contrôleur | 178 | 176 |
| Couples partie et champ privé réassignable utilisé | 271 | 269 |
| Couples avec écriture directe | 142 | 140 |
| Méthodes privées du contrôleur | 193 | 203 |
| Signatures publiques du contrôleur | 275 | 275 |

Sur les deux versions, l’analyse syntaxique compte une fois chaque `if`,
ternaire, boucle, clause de traitement d’exception et `switch`, y compris les
`if` et `for` de collection. Le périmètre et le comptage élargis interdisent
de comparer les totaux de décisions à ceux de la troisième passe.

La baisse globale est modeste. Les 10 méthodes privées supplémentaires
augmentent le nombre de points de navigation. La baisse de 29 à 12 décisions
dans `_finishLocationMigration` ou de 25 à 7 dans `signOut` surestime à elle
seule le gain. Par exemple, `_saveMigrationSelection` passe de 9 à 11 décisions
et le fichier des migrations gagne 21 lignes. Le gain net sur ce fichier est
de 6 décisions et 12 opérateurs en moins. Il reste responsable des appels
distants et de la présentation des erreurs.

### Confirmation et reconnexion

Une migration prête et une opération que le serveur déclare introuvable
utilisent désormais la même vérification de l’appareil, la même sauvegarde
conditionnelle et le même nettoyage du marqueur et des profils. Seule la
première peut conduire à une reconnexion. La confirmation d’une ville
différente exige toujours deux observations concordantes. Le protocole,
la génération d’arrêt et la préparation de la reconnexion sont annulés
ensemble. L’arrêt local laisse le déplacement accepté sur le serveur en cours.

Dans une première version du changement, une actualisation sans modification
de l’appareil pendant l’effacement du marqueur relançait la sauvegarde. Un
test reproduit le cas où le terminal vient de rétablir la ville de départ.
La vérification distingue désormais le premier relevé, qui doit être frais,
et les opérations de nettoyage, qui doivent toujours concerner le même
appareil. L’ancien choix ne peut plus être réécrit par cette relance.

### Déconnexion et service natif

Le compte attend l’écriture locale en cours et vérifie la session avant
son effacement. Si celui-ci échoue, les profils et le suivi de la migration
restent disponibles. Les deux ponts natifs héritent de `TunnelBridge`,
qui implémente les commandes et options communes. Les identités et les
données d’activation restent propres à chaque protocole.

Les nouveaux tests ont reproduit sur la référence un double comptage
d’un arrêt Linux, un deuxième arrêt annoncé à tort comme réussi lorsque
les lectures restaient impossibles et la disparition à l’écran d’un tunnel
ouvert par le terminal aussitôt après l’arrêt du précédent. Les contrôles
couvrent aussi la perte de la réponse du service. Le tunnel de remplacement
ne reçoit ni deuxième ordre d’arrêt, ni ville ou horaire du précédent.

### Comparaison des comportements

Trois essais différentiels temporaires ont exécuté les mêmes scénarios
sur les sources de départ et les sources finales. Les comptes, ponts et
services étaient simulés. Les résultats comparés sont identiques.

| Périmètre | Cas comparés | Éléments contrôlés |
| --- | ---: | --- |
| Messages envoyés aux ponts | 3 456 | Canal, méthode et arguments de chaque appel, dont les options de protection, de reconnexion et de tunnel fractionné |
| Arrêt et déconnexion avec ponts injectés | 768 | 22 résultats par cas, dont les filtres, le tunnel, le profil, les effacements et les compteurs d’arrêt, avec ou sans perte de réponse |
| Fin de migration sous Linux | 360 | 22 résultats par cas, dont la sélection, la ville réelle, le marqueur, les messages et les tentatives de connexion, pour `ready`, `blocked`, 404 et 503 |

Ces essais couvrent les comportements à conserver. Les cas qui nécessitaient
une correction ont des assertions distinctes dans la suite permanente. Les
comparaisons de messages portent sur des appels de méthode simulés. Elles
ne mesurent ni la latence du démon ni le temps de connexion à un serveur.

Les 275 signatures publiques et les 13 noms exportés de la bibliothèque
du contrôleur sont identiques. Pour les deux ponts, la classe parente a
changé. Les méthodes existantes, y compris celles héritées, conservent
leurs signatures. Les sous-classes partagent désormais un accesseur
protégé pour les options d’activation.

### Validation de la quatrième passe

Avec Flutter 3.44.9 sous Linux, **4 092 tests réussis, aucun échec et un
test ignoré**. Les 12 nouveaux tests sont inclus dans le total. La suite
couvre les polices Linux, les 70 langues et les quatre vues de connexion
par navigateur. Le contrôle des dépendances natives Windows requiert les
artefacts OpenVPN compilés, absents de l’environnement.

La résolution hors ligne avec le verrou de dépendances, `flutter analyze`,
le contrôle des catalogues et le format des 19 fichiers Dart concernés ont
été vérifiés. La compilation Linux x64 en mode release a réussi. Le chargeur
résout les dépendances de l’exécutable et des quatre bibliothèques livrées.

## Cinquième passe sur le contrôleur Flutter

La référence est la copie complète de fin de quatrième passe, fichiers
non suivis inclus. Le même comptage syntaxique porte sur les 92 fichiers
Dart de `lib/`. Les 166 lignes ajoutées dans les tests sont comptées à part.
Aucune dépendance supplémentaire.

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Lignes Dart dans `lib/` | 118 011 | 117 895 |
| Hors `generated_catalogs.dart` | 49 348 | 49 232 |
| Champs d’instance réassignables dans `lib/` | 491 | 488 |
| Décisions syntaxiques | 5 182 | 5 171 |
| Dont expressions ternaires | 1 024 | 1 024 |
| Opérateurs `&&`, `\|\|` et `??` | 4 153 | 4 098 |
| Lignes du contrôleur et de ses 19 parties | 20 265 | 20 042 |
| Champs privés réassignables du contrôleur | 176 | 171 |
| Couples partie et champ privé réassignable utilisé | 269 | 257 |
| Couples avec écriture directe | 140 | 131 |
| Méthodes privées du contrôleur | 203 | 205 |
| Signatures publiques du contrôleur | 275 | 275 |

Le gain global est modeste. Les 223 lignes en moins dans le contrôleur et
ses parties s’accompagnent de 107 lignes en plus dans les deux modules de
`core/`. Le comptage des accès directs au contrôleur exclut les écritures
dans les objets qu’il contient, notamment la liaison de l’appareil.
Le contrôle des 67 bibliothèques n’a trouvé aucune signature publique
retirée ou modifiée, héritage compris. Les deux modules de `core/` ajoutent
19 déclarations publiques, membres des énumérations inclus.

Le cas de la reconnexion illustre cette limite. La méthode
`_performAutomaticReconnect` passe de 59 à 26 décisions. Sur l’ensemble de
`reconnect.dart`, `automatic_recovery.dart` et `core/reconnect_schedule.dart`,
les décisions passent en réalité de 145 à 149 et les opérateurs de 165 à
155. Le bénéfice principal est la vérification des deux observations du
service et la suppression de lectures inutiles. Le gain de complexité vient
surtout de l’enrôlement et de la gestion commune des erreurs.

### Enrôlement et replis

- La liaison locale est remplacée dès que l’identifiant change. Une réponse
  en attente ne peut donc pas valider une autre liaison, même si le premier
  identifiant revient. L’état d’écriture en attente et la commande ayant
  obtenu la liaison restent attachés à celle-ci.
- La préparation et la connexion partagent la requête WireGuard. Un ajout
  à un appareil existant ne déclenche pas d’annonce de déplacement. Après
  un refus IPv6, la préparation relit ses préférences avant un nouvel envoi.
  AmneziaWG conserve sa vérification du catalogue et du profil double pile.
- Chaque tentative renvoie le repli qu’elle autorise. Le résultat ne survit
  plus sur le contrôleur. `ConnectionFallback` distingue les erreurs natives
  qui autorisent l’essai du transport suivant sous Linux ou Windows. Un échec
  du stockage ne permet aucun repli. Un échec de l’API peut autoriser le
  seul cache Stealth si le réseau le permet.
- Un arrêt pendant la relecture du compte provoquait encore une écriture
  pour un appareil déjà lié. Le test a observé une écriture sur la version
  précédente et zéro après correction. La première création déjà acceptée
  reste enregistrée une seule fois pour le compte d’origine. Aucun des deux
  scénarios n’active le tunnel.

### Reconnexion automatique

- `ReconnectSchedule` applique les délais de priorité du service et de
  confirmation du silence, respectivement 60 et 5 secondes. Une observation
  simple n’a plus à consulter le marqueur de retrait de l’appareil. Après la
  relecture des préférences dans la commande, la décision de reconstruction
  sert aussi à la reprise de l’ancien tunnel.
- À la sortie de veille, une fenêtre encore connectée pouvait tenter de
  relancer WireGuard alors que le service avait changé de propriétaire ou de
  protocole sans envoyer d’annonce. Ces deux cas ont échoué sur la version
  de départ. Le contrôle porte désormais sur les deux lectures, avant et
  pendant la commande. Si le service indique un remplacement, l’interface
  actualise son état et cesse de réutiliser l’ancienne destination.
- Un cache natif vide, un tunnel encore actif et un état illisible gardent
  des conséquences différentes. Seule l’absence confirmée permet une
  nouvelle activation. La durée du tunnel resté actif est conservée.

### Mesure des lectures pendant une préparation

Dans deux copies temporaires, le scénario `_Loss` de
`automatic_recovery_test.dart` ouvre un tunnel, simule sa perte et maintient
`service.preparing` pendant 30 secondes simulées. Les compteurs du faux
service utilisent `onStatus` et `onStore` après la perte.

| Appareil | Lectures de `device_removed` avant | Après | Lectures de l’état du service avant et après |
| --- | ---: | ---: | ---: |
| Lié | 0 | 0 | 8 |
| Sans liaison en mémoire ni en stockage | 6 | 0 | 8 |

Aucune commande de connexion n’est partie. Le résultat porte sur le nombre
d’accès évités. Aucun gain de latence sur une machine cliente n’a été mesuré.

### Comparaison des comportements

Les mêmes tests préexistants ont été exécutés sur deux copies instrumentées
de façon identique. Les 206 cas de `automatic_recovery_test.dart`, 46 de
`connectivity_recovery_test.dart` et 21 de `automatic_protocol_test.dart`
ont réussi sur les deux versions.

Les 15 726 observations d’état, dont 2 328 transitions acceptées et
11 207 notifications, sont identiques dans le même ordre. Elles portent
sur le statut, les protocoles, la protection, la présence de l’appareil
et des emplacements, ainsi que la correspondance avec la ville choisie.
Les appels natifs simulés passent de 21 267 à 21 242. La seule différence
est une lecture `wireguard.isConnected` en moins dans chacun de 25 cas
d’annulation. Le contrôle de la commande précède maintenant cette lecture.

### Validation de la cinquième passe

Avec Flutter 3.44.9 sous Linux, **4 101 tests réussis, aucun échec et un
test ignoré**. Le total inclut neuf nouveaux tests. Le contrôle des dépendances
natives Windows demande les artefacts compilés d’OpenVPN, absents ici.
Les scénarios Windows utilisent les doublures Flutter. Aucun essai sur un
compte VPN réel.

La résolution hors ligne a conservé le verrou de dépendances. Les 16 fichiers
Dart modifiés sont formatés. Les catalogues et `flutter analyze` passent.
La compilation Linux x64 en mode release réussit. Le chargeur résout les
dépendances de l’exécutable et des quatre bibliothèques. Les sources de
`lib/` et `test/` sont identiques entre le dépôt et les copies utilisées
pour les tests et la compilation.

## Sixième passe sur le contrôleur Flutter

La référence est la copie de travail complète à la fin de la cinquième
passe, avec les fichiers non suivis. Sept fichiers de production et trois de
tests ont changé. Aucun nouveau fichier Dart ni nouvelle dépendance.

### Gain réel et limites

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Lignes Dart dans les 92 fichiers de `lib/` | 117 895 | 117 820 |
| Hors `generated_catalogs.dart` | 49 232 | 49 157 |
| Lignes dans `app_controller.dart` seul | 9 142 | 9 181 |
| Lignes du contrôleur et de ses 19 parties | 20 042 | 19 936 |
| Décisions syntaxiques dans `lib/` | 5 171 | 5 147 |
| Opérateurs `&&`, `\|\|` et `??` | 4 098 | 4 095 |
| Champs d’instance réassignables dans `lib/` | 488 | 488 |
| Champs privés réassignables du contrôleur | 171 | 169 |
| Couples partie et champ privé réassignable utilisé | 257 | 255 |
| Couples avec écriture directe | 131 | 128 |
| Méthodes privées du contrôleur | 205 | 210 |
| Signatures publiques du contrôleur | 275 | 275 |

Le fichier principal grossit de 39 lignes avec la gestion commune des erreurs
natives. Les parties du contrôleur perdent ensemble 145 lignes et la politique
de transport en gagne 31. Le solde dans `lib/` est de 75 lignes en moins.
Les tests ajoutent 199 lignes nettes. Les 67 bibliothèques conservent leurs
signatures publiques, héritage compris. Trois méthodes publiques s’ajoutent
dans `core/transport_policy.dart`.

La mesure historique compte un `switch` comme une seule décision. Elle
surestime le gain quand plusieurs conditions deviennent des branches de
`switch`. Un second comptage remplace chaque `switch` par le nombre de
branches et ajoute les gardes `when`, les alternatives de motifs et les
éléments conditionnés par une valeur non nulle dans les collections.
Avec les opérateurs du tableau, ce total passe de 10 495 à 10 487. C’est
une faible baisse. Ces comptages décrivent la syntaxe, sans mesurer la
difficulté de suivre les opérations asynchrones.

### Ordre des essais et erreurs

- Le choix du serveur donne la priorité à une sélection compatible. Sans
  sélection utilisable, le mode automatique cherche WireGuard et retient la
  première autre possibilité. Le catalogue et le repli Windows partagent la
  règle de disponibilité d’OpenVPN.
- Sous Linux, le premier essai WireGuard peut réussir sans consulter les
  autres moteurs. Un déplacement de ville le rend prioritaire. Ensuite,
  `TransportPolicy.linuxFallbacks` ordonne les candidats restants.
  Une indication du réseau peut décaler un essai direct. Un refus de profil
  ne constitue pas un échec de négociation.
- WireGuard et AmneziaWG partagent l’exécution des essais directs. Les refus
  de profil et la première demande de mise à jour du catalogue sont liés à
  la tentative. Une réussite ou un arrêt abandonne cette demande.
  Le nombre global de champs réassignables reste inchangé car deux champs
  appartiennent désormais à cet objet temporaire.
- Les trois moteurs partagent la vérification d’un tunnel dont la réponse
  native a été perdue. Les messages, le renouvellement du certificat OpenVPN
  et la distinction entre clé locale et transport restent propres aux cas
  concernés. Le traitement d’une erreur AmneziaWG vérifie encore la commande
  après l’écriture du journal.

### Deux corrections reproduites sur la version de départ

Les cinq nouveaux tests de `stealth_controller_test.dart` ont été exécutés
sur les deux versions. Deux échouaient sur la référence.

| Scénario | Avant | Après |
| --- | --- | --- |
| Sous Linux, les deux transports directs sont différés et Stealth est disponible | Deux lectures du cache avant l’enrôlement | Une lecture |
| Sous Windows, arrêt par un écouteur à l’annonce du passage à Stealth | Protection transférée de nouveau à WireGuard après l’arrêt | Aucun transfert après l’arrêt |

Une première vérification négative de Stealth peut devenir obsolète après
un enrôlement. Un test impose donc une nouvelle vérification après les
essais directs dans ce cas. Le test Windows sans arrêt vérifie la séquence
WireGuard, OpenVPN, WireGuard et l’absence de déconnexion intermédiaire.

### Comparaisons avant et après

Les six suites préexistantes `automatic_protocol`, `automatic_recovery`,
`automatic_refusals`, `connectivity_recovery`, `device_destination` et
`stealth_controller` ont été instrumentées dans deux copies temporaires.
Les 530 cas passent des deux côtés. Les traces finales sont identiques
octet par octet. Les 48 853 événements comprennent 23 011 observations
d’état, dont 3 585 transitions acceptées et 16 213 notifications, ainsi que
25 842 appels aux doublures natives. La comparaison porte sur les méthodes
appelées et leur ordre, sans enregistrer leurs arguments.

Un contrôle Dart séparé obtient les mêmes choix sur 486 400 recherches
de serveur et 207 360 plans de connexion. Il combine huit profils de
serveur, les préférences, les deux plateformes, les catalogues, les moteurs
et les possibilités de reprise. Les 96 combinaisons d’erreur native,
protocole et plateforme donnent les mêmes autorisations de repli.
Les 416 messages comparés pour 52 codes, deux protocoles, deux plateformes
et deux états du propriétaire sont identiques.

### Coût du choix d’un serveur

Une première version parcourait les candidats une seule fois en vérifiant
systématiquement leur compatibilité. Dans un groupe de 512 serveurs avec
le dernier déjà sélectionné, elle prenait 7,18 µs par appel contre 1,05 µs
sur la référence. Elle a été écartée. La version retenue cherche d’abord
l’identifiant et évite de revérifier la présence de WireGuard pour décider
du second choix.

Mesures locales de `preferredLocation` en mode automatique sur 512 serveurs
synthétiques, Dart compilé en natif sous Linux. Pour les deux premières
lignes, un serveur sur trois offre uniquement OpenVPN, les autres proposent
aussi WireGuard. Les deux dernières utilisent un groupe sans WireGuard.

| Scénario | Avant, µs par appel | Après, µs par appel |
| --- | ---: | ---: |
| Linux, sélection en dernière position | 1,051 | 1,062 |
| Linux, sélection dans un autre groupe | 1,054 | 1,050 |
| Politique Windows, OpenVPN seul | 3,179 | 3,071 |
| Politique Linux, aucun transport automatique compatible | 7,798 | 2,987 |

Chaque mesure est la médiane de dix exécutions en ordre alterné sur un
même processeur logique. Chaque exécution retient le troisième temps le
plus court de six séries de 976 appels. Les petites différences sur les
trois premières lignes sont dans la dispersion des mesures. Le gain sur
la dernière ligne porte sur une recherche locale sans accès réseau.
Aucun gain de temps de connexion sur un poste client n’a été mesuré.

### Validation de la sixième passe

Avec Flutter 3.44.9 sous Linux, **4 109 tests réussis, aucun échec et un
test ignoré**. Le total inclut huit nouveaux tests. Le contrôle des dépendances
natives OpenVPN de Windows ne dispose pas des artefacts compilés.
Les parcours Windows reposent sur des doublures Flutter. Aucun essai avec
un compte VPN de production.

La résolution hors ligne conserve le verrou de dépendances. Les dix fichiers
Dart modifiés sont formatés. Les catalogues et `flutter analyze` passent.
La compilation Linux x64 en mode release réussit et le chargeur résout les
dépendances de l’exécutable et des quatre bibliothèques. Les sources de
`lib/` et `test/` sont identiques dans le dépôt et les deux copies utilisées
pour les tests et la compilation.

## Dette restante

- **Le contrôleur reste trop couplé.** `_connectAutomatic` passe de 49 à 38
  décisions et `_enrollAndConnect` de 49 à 43. Le contrôleur décide encore
  quand interroger les moteurs. Il gère aussi la validité de la liaison,
  l’état intermédiaire et la priorité du message final. Ces règles dépendent
  de l’ordre des réponses natives et des notifications.
- **Les délais distants restent visibles.** La fin du démarrage attend encore
  le catalogue et, pour une session active, la validation du compte puis les
  appareils. Afficher la connexion au compte plus tôt demanderait de tester
  explicitement une authentification concurrente avec un changement de
  tunnel ou une déconnexion depuis la CLI.
- **La recherche reste linéaire.** Les termes normalisés occupent de la
  mémoire tant que la page reste ouverte. Le tri est recalculé si les données
  changent. Mesurer ce compromis sur des catalogues de production avant
  d’introduire un index persistant.
- **Les essais sensibles au temps exigent une machine disponible.** Comparer
  une expiration sous charge à une exécution isolée avant de modifier les
  délais ou les assertions. Les contrôles de paquets sur plusieurs
  distributions et architectures restent du ressort de la CI Linux.
- **Périmètre des résultats.** Les essais reposent sur des comptes et des
  profils synthétiques, des services locaux et des réseaux isolés. Aucune
  connexion à un compte client de production, installation système ou
  publication de paquet n’a été effectuée.
