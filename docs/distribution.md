# Distribution : paquets et dépôts

## Paquets

| Paquet | Contenu | Pour |
| --- | --- | --- |
| `fuzevpn-core` | `fuzevpnd`, `fuzevpn`, unités systemd, configuration du dépôt et clé publique | Tous ; seul paquet utile sur un serveur sans bureau |
| `fuzevpn` | Interface (`/usr/lib/fuzevpn/gui`, `/usr/bin/fuzevpn-gui`), lanceur, icônes, métadonnées AppStream | Ordinateurs avec bureau ; dépend de `fuzevpn-core` de même version |

Formats : `.deb` (Debian 12+, Ubuntu 22.04+ et dérivées) et `.rpm` (Fedora,
RHEL/Alma/Rocky 9 avec EPEL), pour `amd64`/`x86_64` et `arm64`/`aarch64`.
Debian 11 n'est pas pris en charge : l'interface est compilée dans une image
Ubuntu 22.04 et demande glibc 2.34 (Debian 11 a la 2.31). openSUSE non plus : zypper
ne lit pas `/etc/yum.repos.d`, les mises à jour n'y arriveraient pas.
RHEL, AlmaLinux et Rocky 10 ne sont pas encore testés (pas dans la matrice
d'installation de la CI).

Dépendances déclarées :

| Paquet | Lien | DEB | RPM |
| --- | --- | --- | --- |
| `fuzevpn-core` | obligatoire | `nftables`, `ca-certificates` | `nftables`, `ca-certificates`, `systemd`, `shadow-utils`, `coreutils`, `grep`, `/bin/sh` |
| `fuzevpn-core` | recommandé | `openvpn`, `xdg-utils`, `polkitd` ou `policykit-1` | `openvpn`, `xdg-utils`, `polkit` |
| `fuzevpn-core` | suggéré | `openvpn-dco-dkms` (DCO ; Ubuntu 24.04 « universe », Debian bookworm-backports) | |
| `fuzevpn` | obligatoire | `fuzevpn-core` de même version, `libc6`, `libstdc++6`, `libgtk-3-0` ou `libgtk-3-0t64`, `libayatana-appindicator3-1`, `libegl1`, `libgles2` | `fuzevpn-core` de même version, `libc.so.6`, `libstdc++.so.6`, `libgtk-3.so.0`, `libayatana-appindicator3.so.1`, `libEGL.so.1`, `libGLESv2.so.2` |
| `fuzevpn` | recommandé | `xdg-utils` | `xdg-utils` |

Sans les paquets recommandés (`--no-install-recommends`,
`install_weak_deps=False`) : sans polkit, l'utilisateur de la session de bureau
n'a plus le droit de piloter le VPN, qui reste à root et au groupe `fuzevpn` ;
sans `openvpn`, ce protocole manque ; sans `xdg-utils`, la connexion au compte
n'ouvre pas le navigateur. `ca-certificates` contient les autorités avec
lesquelles la commande et l'interface vérifient l'API, et APT le dépôt. Côté
RPM, les cinq dernières dépendances obligatoires de `fuzevpn-core` sont les
outils de son script d'installation : rpm ordonne une transaction selon les
seules dépendances déclarées, et lancerait sinon ce script avant eux dans une
image construite en une fois.

L'interface demande glibc 2.34 et la libstdc++ de GCC 11 au moins (le plancher
de RHEL 9). La bibliothèque de l'icône est `libayatana-appindicator3` (pas
l'ancienne `libappindicator3`, qui est une autre bibliothèque). nfpm ne calcule
pas ces dépendances : `packaging/check-bundle.sh` vérifie à chaque construction que le bundle ne lie
aucune bibliothèque non déclarée et ne demande aucune version de symbole
au-dessus de ce plancher. Il vérifie aussi le durcissement des binaires du
bundle : code indépendant de la position (exécutable compris), pile non
exécutable, relocalisations en lecture seule et liées dès le démarrage (RELRO
et BIND_NOW ; `lib/libapp.so`, le code Dart, n'a ni relocalisation ni liaison
et en est dispensé). `linux/CMakeLists.txt` demande ces protections pour le
lanceur et les greffons, hors mode Debug, avec le canari de pile, la
protection contre les collisions de pile et celle du flot de contrôle du
processeur (`-fcf-protection` en x86_64, `-mbranch-protection=standard` en
arm64) quand le compilateur les accepte ; ces trois dernières ne laissent pas
de marque exigible de chaque binaire et ne sont pas vérifiées.
`libflutter_linux_gtk.so` est livré tel que Flutter le construit : s'il
perdait une de ces propriétés, la construction des paquets s'arrêterait en
le nommant.

Avant le paquetage, `packaging/check-bundle.sh` vérifie également que le
lanceur est exécutable et que les bibliothèques Flutter, les données ICU,
le manifeste des ressources et l'icône de notification sont présents et
non vides. Après installation, la CI vérifie la cible de
`/usr/bin/fuzevpn-gui` et les ressources installées. Sous Ubuntu 24.04,
elle lance cette commande dans Xvfb et attend que la fenêtre ait affiché
sa première image.

Sur RHEL, AlmaLinux et Rocky 9, `libayatana-appindicator3` (interface) et
`openvpn` viennent d'EPEL, à activer avant l'installation :

```sh
sudo dnf install epel-release    # AlmaLinux, Rocky
# RHEL : activer CodeReady Builder, puis installer epel-release-latest-9
# (https://docs.fedoraproject.org/en-US/epel/)
```

À l'installation : le groupe système `fuzevpn` est créé (ses membres
pilotent le VPN sans session locale : serveurs, SSH), la règle polkit est
installée, le service et l'unité de démarrage anticipé sont activés,
le dépôt et sa clé sont ajoutés (`/etc/apt/sources.list.d/fuzevpn.sources` et
`/etc/apt/keyrings/fuzevpn-archive-keyring.gpg`, ou
`/etc/yum.repos.d/fuzevpn.repo` et `/etc/pki/rpm-gpg/RPM-GPG-KEY-fuzevpn`).
La source et sa clé sont des fichiers de configuration, conservés lors des
mises à jour. Si le paquet signale que le groupe `fuzevpn` manque toujours,
le créer avec `sudo groupadd --system fuzevpn` avant d'y ajouter des comptes.

L'activation crée les liens de démarrage avec `systemctl`, y compris dans
un chroot ou une image où systemd est arrêté. Le service démarre alors
au premier démarrage de la machine. Il n'est démarré tout de suite que
si systemd tourne (sous Debian, par `deb-systemd-invoke`, qui respecte
`policy-rc.d`). Si le rechargement, l'activation ou le démarrage échoue,
le paquet reste installé et affiche la commande en échec. Vérifier
`systemctl status fuzevpnd.service` et `journalctl -u fuzevpnd.service`.

Si `systemctl` manque à la première installation, le paquet le signale et
crée le marqueur `/var/lib/fuzevpn/.enable-pending`. Le marqueur déclenche
un nouvel essai à la prochaine configuration du paquet avec l'outil présent.
Le premier démarrage de la machine ne suffit pas à déclencher cet essai.
Si le marqueur n'a pas pu être écrit ou pour préparer l'image avant ce
démarrage, installer systemd puis exécuter
`systemctl enable fuzevpnd-early-boot.service fuzevpnd.service` dans l'image
en tant que root. Supprimer le marqueur s'il existe après cette activation
manuelle ou pour annuler l'essai différé.

Sous Fedora et EL, la construction d'une image (mkosi) ou le premier
démarrage d'une image sans `machine-id` applique les préréglages de systemd,
qui désactivent toute unité qu'aucun préréglage ne nomme. Le paquet RPM livre
donc `/usr/lib/systemd/system-preset/80-fuzevpn.preset`, qui active les deux
unités. Pour les garder désactivées dans une image, y placer un fichier du
même nom dans `/etc/systemd/system-preset`. Debian et Ubuntu activent les
unités par défaut : leur paquet n'a pas ce fichier.

### Mise à jour et reprise du tunnel

Sur un poste avec interface graphique, mettre à jour ensemble `fuzevpn`
et `fuzevpn-core` (service et CLI). Sur un serveur sans interface, seul
`fuzevpn-core` est nécessaire. Si l'ancien service tourne encore, les
clients peuvent refuser de modifier les réglages de protection, les plages
du tunnel fractionné ou la liaison d'un appareil, faute de pouvoir vérifier
la valeur à remplacer.

Une mise à jour redémarre le service s'il était en cours d'exécution. Elle
démarre aussi un service activé que systemd ne relançait plus après des
échecs répétés (`systemctl is-failed`), pour que la nouvelle version soit
essayée. Un service arrêté reste arrêté et une unité désactivée par
l'administrateur le reste. Le redémarrage interrompt
le tunnel et conserve le kill switch s'il était armé. La reprise dépend du
protocole et peut prendre plus de quelques secondes.

- **WireGuard, AmneziaWG et Furtif** — Le service peut reprendre le tunnel
  sans interface, si son redémarrage a lieu dans les dix minutes, sans
  redémarrage de l'ordinateur, et si la configuration est toujours valable.
  Le mode Furtif recommence à la première entrée de l'API.
- **OpenVPN** — Le [choix du protocole](architecture.md#choix-du-protocole)
  reste manuel. Le service ne reprend pas ce tunnel seul. Pour qu'une
  reconnexion automatique soit tentée, laisser l'interface en cours
  d'exécution avec « Reconnexion automatique » activée. La reconnexion
  nécessite un compte chargé et l'accès à l'API. L'interface doit aussi
  pouvoir confirmer que le serveur sélectionné est celui du tunnel
  interrompu et qu'aucune migration n'est en cours, avec ou sans kill
  switch. Si l'interface a été quittée, si l'option
  est désactivée ou si seule la commande est utilisée, vérifier
  `fuzevpn status` et relancer au besoin `fuzevpn connect --protocol openvpn`.

Après la mise à jour, `fuzevpn version` affiche la version de la CLI puis
celle du service s'il répond. Si la seconde ligne manque ou indique
l'ancienne version, vérifier `systemctl status fuzevpnd.service` et le
journal. Une fois la reprise terminée, quitter puis rouvrir l'interface
si elle était restée ouverte, pour charger la nouvelle version.

Voir le [fonctionnement de la reprise](architecture.md#démarrage-arrêt-et-connexion-au-démarrage).
Pour vérifier une mise à jour sur une machine de test avec systemd, comparer
`fuzevpn status` avant et après le passage à la version suivante pour chaque
protocole. Répéter avec l'interface ouverte puis quittée, dans les deux cas
avec la reconnexion activée puis désactivée. Désactiver la connexion au
démarrage pour distinguer la reprise du tunnel d'une nouvelle connexion.

### Désinstallation et comptes système

Retirer les deux paquets :

```sh
sudo apt remove fuzevpn fuzevpn-core    # Debian, Ubuntu
sudo dnf remove fuzevpn fuzevpn-core    # Fedora, EL
```

Seul le retrait de `fuzevpn-core` rétablit le réseau : il arrête le service
si systemd tourne, désactive les unités et retire les règles réseau. Retirer
`fuzevpn` seul (l'interface) laisse le service, un tunnel ouvert et un kill
switch armé, qui revient au démarrage suivant de l'ordinateur. Quand les deux
paquets ont été installés depuis leurs fichiers, `apt remove fuzevpn` et
`dnf remove fuzevpn` gardent `fuzevpn-core`. Le script de retrait de
l'interface le dit si le service est encore là, avec la commande qui libère
le réseau (`fuzevpn disconnect`) et celle qui retire le service ; il ne lève
pas la protection lui-même. Une logithèque graphique peut ne pas afficher ce
message.

Un échec de l'arrêt, de la désactivation ou du rechargement de systemd
affiche la commande et son diagnostic, sans interrompre le retrait. Le refus
explicite de `policy-rc.d` est respecté.
Dans un chroot ou sur une autre racine (`dpkg --root`,
`dnf --installroot`, construction d'image), les règles réseau sont celles du
système en marche : le retrait n'y touche pas et efface seulement la
protection enregistrée dans cette racine.

Le paquet crée aussi le compte système `fuzevpn-openvpn` (sans répertoire
personnel, sans shell, dans aucun groupe que le sien), avant de démarrer ou
de redémarrer le service : OpenVPN tourne sous ce compte, avec
`CAP_NET_ADMIN` pour seule capacité, et non plus en root. Si le compte ne
peut pas être créé, l'installation réussit quand même en le signalant, avec la
commande qui le crée, et le service lance OpenVPN en root comme avant, en le
disant dans son journal (`journalctl -u
fuzevpnd | grep 'OpenVPN is not confined'`). Rien ne change pour qui
utilise le VPN ; `ps` montre seulement `openvpn` sous ce compte. Ce compte
ne doit servir à rien d'autre : le service tue tous les processus qu'il a
lancés sous lui avant et après chaque connexion OpenVPN, pour que rien
d'une session ne survive jusqu'à la suivante. Il les reconnaît à leur groupe de
contrôle (cgroup), et ne touche pas au programme d'un conteneur qui aurait
le même numéro d'uid.

`fuzevpnd.service` tourne en root dans un bac à sable systemd, qui vaut aussi
pour OpenVPN, `nft` et `modprobe` qu'il lance : capacités limitées à
l'administration réseau, au chargement de modules, à la gestion de ses
fichiers et au lancement d'OpenVPN sous son compte (`CAP_SETUID`,
`CAP_SETGID`, `CAP_KILL` ; ni `CAP_SYS_ADMIN` ni `CAP_SYS_PTRACE`), système
de fichiers en lecture seule sauf `/etc` (remplacement de `resolv.conf` ;
dans `/etc`, ce qui donne root à qui l'écrit est en lecture seule :
`sudoers`, `pam.d`, `polkit-1`, `systemd`, `cron.*`, `passwd`, `shadow`,
`modprobe.d`, `ssh`, sources APT et DNF... ; sous SELinux, `shadow`,
`gshadow` et `selinux` ne le sont qu'avec le module SELinux du paquet RPM,
voir plus bas), `/var/lib/fuzevpn`
et `/run/fuzevpn`, répertoires personnels visibles en lecture seule (le
service lit la date de création de celui d'un compte local pour reconnaître
un compte recréé, et rien de ce qu'il contient), seul périphérique
`/dev/net/tun`, familles de sockets
UNIX, IPv4, IPv6 et netlink, filtre d'appels système `@system-service
@module` plus `adjtimex` (lecture de l'état de synchronisation de l'horloge ;
sans `CAP_SYS_TIME`, toute modification est refusée), `NoNewPrivileges`. Chaque directive est justifiée dans l'unité
(`packaging/systemd/fuzevpnd.service`) ; une fonction qui écrirait ailleurs
ou demanderait une autre capacité doit l'y ajouter.

Ce bac à sable limite les dégâts, il ne contient pas une compromission du
service : celui-ci reste root, `/etc` reste en écriture (un chemin absent
au démarrage, comme `/etc/ld.so.preload`, n'est pas protégé), il garde
`CAP_SYS_MODULE`, et le bus système répond à l'uid 0. Une faille exploitable
dans un composant du service qui analyse des données du réseau (Xray-core,
AmneziaWG, client de l'API) donnerait donc root sur la machine à un serveur
malveillant, et tout compte autorisé à piloter le VPN choisit ce serveur.
OpenVPN, lui, n'est plus root, mais garde `CAP_NET_ADMIN` sur tout le
réseau de la machine : pris par un serveur, il peut retirer ou contourner le
kill switch et écouter le trafic tant qu'il vit, et root n'est qu'à une
faille du noyau (détail dans `docs/architecture.md`).
OpenVPN, le plus exposé, est sorti de ce risque par son compte ; ce qui
reste à faire et pourquoi est dans
[docs/architecture.md](architecture.md#risque-local-vers-root-qui-demeure).
Sur une machine partagée, n'ajoutez au groupe `fuzevpn` que des comptes à
qui vous confieriez l'administration du réseau.

Sous SELinux (Fedora, EL), le paquet RPM installe aussi le module SELinux
`fuzevpnd` (`semodule -X 200 -i /usr/share/selinux/packages/fuzevpnd.cil`,
quelques secondes à la première installation et quand le module change).
Il permet à systemd de monter `/etc/shadow`, `/etc/gshadow` et
`/etc/selinux` en lecture seule dans le bac à sable du service, ce que la
politique d'origine refuse, et au générateur de l'unité de lire l'étiquette
de ces chemins et le contexte du PID 1 et d'interroger la politique, là où
elle donne aux générateurs un domaine à eux (Fedora 41 et suivantes, EL 10).
Le générateur de l'unité
(`/usr/lib/systemd/system-generators/fuzevpnd-generator`) n'ajoute ces
chemins que là où la politique chargée le permet : `systemctl show -p
DropInPaths fuzevpnd` nomme alors `50-security-files.conf`, et
`semodule -l | grep -x fuzevpnd` dit si le module est installé. Si le
module manque (`semodule` absent ou en échec, ce que l'installation
signale), le service démarre quand même, ces trois chemins en écriture.
Dans une image construite en une seule transaction, `fuzevpn-core` peut être
configuré avant `selinux-policy` : sans `/etc/selinux/config`, l'installation
ne tente rien et ne signale rien. Lancer alors dans l'image
`semodule -n -X 200 -i /usr/share/selinux/packages/fuzevpnd.cil`.
Pour retirer le module à la main : `sudo semodule -X 200 -r fuzevpnd && sudo
systemctl daemon-reload` ; sans le `daemon-reload`, le prochain redémarrage
du service échoue (`226/NAMESPACE`). La désinstallation du paquet le retire.

`tools/unit-sandbox-test.sh` lance un binaire de test du service (confinement
d'OpenVPN, compte recréé) dans des unités transitoires qui portent les
directives de l'unité, puis y vérifie chaque chemin que le service lit ou
écrit. La CI le lance à chaque changement sur Ubuntu 24.04, et un échec
l'arrête ; le lancer aussi sur chaque autre distribution visée avant une
version. Un chemin que le code nomme doit figurer dans la liste du script.

Ce qui reste après la désinstallation :

- le groupe `fuzevpn` et le compte `fuzevpn-openvpn` (et son groupe), dans
  tous les cas : un identifiant rendu au système puis redonné à un autre
  compte hériterait de ce que l'ancien a laissé. Pour les retirer :
  `sudo userdel fuzevpn-openvpn; sudo groupdel fuzevpn`.
- `apt remove` garde la source APT et sa clé (`apt update` continue donc de
  fonctionner) ainsi que `/var/lib/fuzevpn` ; `apt purge` efface la source,
  la clé et tout `/var/lib/fuzevpn`. Une réinstallation réactive les unités
  et démarre le service, que ce répertoire ait été gardé ou effacé à la main.
- `dnf remove` (ou `rpm -e`) retire la source, la clé et le module SELinux
  `fuzevpnd`, et efface les
  données de tous les comptes sous `/var/lib/fuzevpn/users`, dont les
  sessions, les clés privées WireGuard, AmneziaWG et OpenVPN, les profils
  en cache, les entrées furtives et la mémoire du réseau. Il garde les
  réglages de la machine (`settings.json`). Pour effacer aussi le reste de
  l'état du service, utiliser `sudo rm -rf /var/lib/fuzevpn`.
- dans le répertoire personnel de chaque compte qui a utilisé l'interface,
  qu'aucun script de paquet ne touche : le journal de diagnostic
  (`~/.local/state/fuzevpn/`) et, si le lancement à l'ouverture de session
  était activé, `~/.config/autostart/com.fuzevpn.FuzeVPN.desktop`, qui relance
  l'interface après une réinstallation. Chaque compte les retire avec :

  ```sh
  rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/fuzevpn" \
    "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/com.fuzevpn.FuzeVPN.desktop"
  ```

Une réinstallation rend aux anciens membres du groupe `fuzevpn`, s'il est
resté, le droit de piloter le VPN.

## Dépôts

Arborescence publiée (exemple d'URL : `https://repo.fuzevpn.com`, à choisir) :

```text
fuzevpn-archive-keyring.asc         clé publique
apt/dists/stable/InRelease          index signés (reprepro)
apt/pool/main/f/...                 paquets .deb (dernière version et précédente)
apt/kept-packages.asc               liste signée des .deb hors des index
rpm/x86_64/repodata/repomd.xml.asc  index signés (createrepo_c + gpg)
rpm/x86_64/*.rpm                    paquets signés (rpmsign)
rpm/aarch64/...
```

Tout est statique : un bucket Cloudflare R2 avec un domaine personnalisé
convient (le projet utilise déjà Cloudflare et R2), comme n'importe quel
serveur web. L'URL est fixée à la construction (`REPO_URL`) et inscrite dans
les paquets : la changer ensuite demande une nouvelle version.

### Installation depuis le dépôt

Les fichiers écrits à la main sont ceux que le paquet installe ensuite, au
même chemin et avec le même contenu. Sous Debian, la source doit être
identique à l'octet près, ligne de commentaire comprise : sinon dpkg pose une
question sur ce fichier de configuration à l'installation, et une
installation non interactive échoue (« end of file on stdin at conffile
prompt »). `packaging/tests/run.sh` vérifie que le texte ci-dessous reste
celui de `packaging/repo/fuzevpn.sources.in`. `Architectures` nomme
l'architecture du paquet : sans cette ligne, un poste où `i386` est activée
aussi affiche un avis à chaque `apt update`.

Debian/Ubuntu :

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://repo.fuzevpn.com/fuzevpn-archive-keyring.asc \
  | sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/fuzevpn-archive-keyring.gpg
sudo chmod 0644 /etc/apt/keyrings/fuzevpn-archive-keyring.gpg
sudo tee /etc/apt/sources.list.d/fuzevpn.sources >/dev/null <<EOF
# FuzeVPN updates. Installed by the fuzevpn-core package.
Types: deb
URIs: https://repo.fuzevpn.com/apt
Suites: stable
Components: main
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/fuzevpn-archive-keyring.gpg
EOF
sudo apt update && sudo apt install fuzevpn
```

Fedora/RHEL (sur RHEL, AlmaLinux et Rocky 9, activer EPEL d'abord, voir
plus haut) :

```sh
sudo curl -fsSLo /etc/pki/rpm-gpg/RPM-GPG-KEY-fuzevpn https://repo.fuzevpn.com/fuzevpn-archive-keyring.asc
sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-fuzevpn
sudo curl -fsSLo /etc/yum.repos.d/fuzevpn.repo https://repo.fuzevpn.com/fuzevpn.repo
sudo dnf install fuzevpn
```

La clé doit être dans `/etc/pki/rpm-gpg/RPM-GPG-KEY-fuzevpn` avant le premier
`dnf` : le `fuzevpn.repo` publié est celui du paquet et désigne la clé par ce
chemin local (`gpgkey=file://...`, qui sert à vérifier les index avec
`repo_gpgcheck=1`). Sans ce fichier, dnf ne peut vérifier aucun index du
dépôt, et toute commande dnf échoue tant que `fuzevpn.repo` est en place.
Le paquet reprend ensuite ces deux fichiers à son compte.

`tools/publish-repos.sh` publie `fuzevpn.repo` et la clé publique à la racine
du dépôt : il copie le fichier du projet tel quel, après avoir vérifié que la
clé de signature est une des clés de ce fichier (il n'en contient qu'une hors
[rotation](#rotation-de-la-clé)). La clé publiée doit rester celle de
`packaging/repo/fuzevpn-archive-keyring.asc`, dont le paquet tire le
trousseau APT qu'il installe : une clé de même empreinte mais exportée
autrement (signatures différentes) donnerait un trousseau différent, et dpkg
poserait de nouveau sa question sur `/etc/apt/keyrings/...`.

Les instructions de 1.0.1 à 1.0.7 écrivaient la source APT sans la ligne
`Architectures`. Si le paquet n'a encore jamais été installé, son `preinst`
ajoute cette ligne au fichier resté identique à ces instructions, et dpkg ne
pose pas de question. S'il l'a été, dpkg remplace lui-même le fichier.

### Mise à jour depuis 1.0.0

Installation de 1.0.0 dans un chroot ou pendant la construction d'une image :
1.0.0 n'activait les unités que si systemd tournait, et une mise à jour
n'active rien (elle respecte une unité désactivée par l'administrateur). Les
activer une fois : `sudo systemctl enable fuzevpnd-early-boot.service` puis
`sudo systemctl enable --now fuzevpnd.service`.

La source APT de 1.0.0 désignait la clé par
`/usr/share/keyrings/fuzevpn-archive-keyring.gpg` ; elle désigne maintenant
`/etc/apt/keyrings/fuzevpn-archive-keyring.gpg`. Le paquet garde un
exemplaire de la clé à l'ancien chemin.

- Source écrite à la main d'après les instructions de 1.0.0 (sans la ligne de
  commentaire) et gardée à la question de dpkg : le script `preinst` lui
  rend la ligne de commentaire, elle redevient le fichier de 1.0.0 et dpkg la
  remplace sans question, même dans `apt-get -y upgrade` ou
  unattended-upgrades.
- Source modifiée autrement : dpkg pose sa question. Répondre « Y » (version
  du paquet), ou faire cette mise à jour une fois avec
  `sudo apt-get -o Dpkg::Options::=--force-confnew install fuzevpn-core`.
  Sans cela, une mise à jour non interactive échoue (« end of file on stdin
  at conffile prompt ») et unattended-upgrades retient `fuzevpn-core`.
- Autre entrée pour `repo.fuzevpn.com` (fichier `.list` écrit à la main ou
  par un outil de configuration) qui désigne encore
  `/usr/share/keyrings/...` : `apt update` échoue (« Conflicting values set
  for option Signed-By »). La supprimer, `fuzevpn.sources` suffit, ou lui
  faire désigner `/etc/apt/keyrings/fuzevpn-archive-keyring.gpg`. Le
  `postinst` signale ces fichiers sans les modifier.

1.0.0 ne notait pas à quel compte appartient chaque répertoire de
`/var/lib/fuzevpn/users` : au premier démarrage de la nouvelle version, le
répertoire d'un uid, et la connexion au démarrage qui le désigne, vont au
compte qui détient alors cet uid. Si un uid a été réattribué sous 1.0.0
(`userdel`, puis `useradd`), supprimer `/var/lib/fuzevpn/users/<uid>` et,
si elle était activée pour cet uid, désactiver la connexion au démarrage
(`sudo fuzevpn set autoconnect off`) avant la mise à jour ; sinon le nouveau
compte hérite de la session, des clés et de la dernière configuration de
l'ancien (voir `docs/architecture.md`, « Comptes Unix et secrets »).

## Clé de signature

Une seule clé OpenPGP signe les index APT, les RPM et les index DNF. Elle
est distincte des certificats Windows et des clés de l'API. Création, sur une
machine de confiance, une seule fois :

```sh
gpg --quick-gen-key "FuzeVPN Linux repository <adresse-de-contact>" ed25519 sign 5y
gpg --armor --export <empreinte> > packaging/repo/fuzevpn-archive-keyring.asc
gpg --armor --export-secret-keys <empreinte> > /chemin/hors/projet/fuzevpn-repo-key.asc
```

- La clé **publique** va dans `packaging/repo/fuzevpn-archive-keyring.asc`
  (versionnée) : chaque paquet l'installe pour vérifier les mises à jour.
- La clé **privée** ne va jamais dans le projet. Pour la publication
  automatique, la placer dans le secret GitHub `REPO_SIGNING_KEY` de
  l'environnement `release`, et en garder une copie de secours hors ligne.
- Une perte de la clé privée oblige à diffuser une nouvelle clé par une
  version installée à la main.
- La clé expire (5 ans ci-dessus). Commencer une [rotation](#rotation-de-la-clé)
  vers une nouvelle clé au moins un an avant : les postes restés sur une
  version antérieure ont ce délai pour recevoir la nouvelle clé.
  `tools/publish-repos.sh` avertit 18 mois avant l'expiration de la copie du
  projet, et refuse de publier une arborescence signée par une clé que cette
  copie donne pour expirée ou révoquée.
- Prolonger la même clé ne remplace pas la rotation. Sous APT, la copie livrée
  dans les paquets compte seule, et une version qui livre la clé prolongée
  suffit. dnf 4 (RHEL, AlmaLinux et Rocky) garde la première copie qu'il a
  importée dans le trousseau du dépôt : il passe une clé dont il connaît déjà
  l'identifiant, et refuse les index à l'échéance d'origine, avec toute
  commande dnf qui les lit. La base de rpm garde aussi la première copie.
  C'est ce que dit le code de libdnf et de rpm ; ni dnf 4 ni dnf 5 n'ont été
  essayés avec une clé prolongée.
- Après une prolongation, l'export précédent de la clé privée porte encore
  l'ancienne échéance : exporter de nouveau la clé privée, remplacer le secret
  `REPO_SIGNING_KEY` et la copie hors ligne. Sinon, une fois cette échéance
  passée, le job `publish` ne peut plus signer et s'arrête avant d'avoir rien
  écrit, avec un message qui nomme ce secret.

### Rotation de la clé

`packaging/repo/fuzevpn-archive-keyring.asc` peut contenir deux clés. Les
paquets font confiance à toutes les clés du fichier, et
`tools/publish-repos.sh` signe avec celle que désigne `GPG_KEY_ID` pourvu
qu'elle y figure ; ses contrôles acceptent une signature de n'importe laquelle
des clés du fichier. Une rotation prend donc trois versions :

1. **Version N, signée par l'ancienne clé.** Créer la nouvelle clé (commandes
   ci-dessus, sans écraser le fichier), puis écrire les deux dans le fichier
   du projet :
   `gpg --armor --export <ancienne> <nouvelle> > packaging/repo/fuzevpn-archive-keyring.asc`.
   Les postes qui installent N reçoivent les deux clés : le trousseau APT
   est un fichier de configuration que dpkg remplace tant qu'il n'a pas été
   modifié à la main, et le paquet RPM remplace
   `/etc/pki/rpm-gpg/RPM-GPG-KEY-fuzevpn`. Sous DNF rien d'autre ne change
   encore : dnf ne relit ce fichier que devant une signature qu'il ne sait
   pas vérifier.
2. **Version N+1, signée par la nouvelle clé.** Remplacer le secret
   `REPO_SIGNING_KEY` par la nouvelle clé privée ; le fichier du projet garde
   les deux clés. Sur un poste RPM, dnf importe alors la nouvelle clé deux
   fois depuis le fichier : dans le trousseau propre au dépôt quand il relit
   les index (`repo_gpgcheck`), puis dans la base de rpm à la première
   transaction. Chaque import demande une confirmation, refusée par défaut
   sans terminal ; `-y` accepte les deux. Sur un poste mis à jour sans
   surveillance, lancer une fois `sudo dnf -y upgrade --refresh fuzevpn-core`.

   Un poste resté sur une version antérieure à N ne peut plus vérifier le
   dépôt. Sous RHEL, AlmaLinux et Rocky, où `skip_if_unavailable` vaut
   `False` par défaut, toute commande dnf qui lit les index échoue alors,
   mises à jour du système comprises, jusqu'à l'installation manuelle de la
   clé (« Installation depuis le dépôt ») ; Fedora ignore le dépôt avec un
   avertissement et ne reçoit plus les mises à jour de FuzeVPN. Laisser à N
   le temps de se diffuser avant de publier N+1.
3. **Version N+k, nouvelle clé seule.** Retirer l'ancienne clé du fichier
   (`gpg --armor --export <nouvelle> > ...`). Les RPM signés par l'ancienne
   clé ne sont alors plus vérifiables : les supprimer du bucket avant de
   publier (`rclone delete r2:<bucket>/rpm/<arch>/<fichier>`), sinon la
   publication s'arrête sur « bad or missing signature ». Le dépôt APT n'a
   rien à nettoyer : seuls ses index sont signés, à chaque publication.

Sur les postes, l'ancienne clé disparaît du trousseau APT avec la mise à jour
vers N+k. Côté RPM, elle reste dans la base de rpm, où elle vaut pour tous les
paquets, et un script de paquet ne peut pas l'en retirer (la base est
verrouillée pendant la transaction). La retirer à la main, selon la version
de rpm (`rpm --version`) :

- rpm 4.20 et suivants (Fedora 41 et suivantes) : `rpmkeys --list` affiche
  l'identifiant de chaque clé (8 chiffres hexadécimaux avec rpm 4.20,
  l'empreinte complète avec rpm 6). Retirer l'ancienne avec
  `sudo rpmkeys --delete <cet identifiant>`, puis vérifier avec
  `rpmkeys --list` ;
- avant rpm 4.20 (RHEL, AlmaLinux et Rocky 9 et 10) :
  `sudo rpm -e gpg-pubkey-<8 derniers chiffres hexadécimaux de l'empreinte, en minuscules>`,
  puis vérifier avec `rpm -q gpg-pubkey`.

Les deux commandes ne sont pas interchangeables. Avant rpm 4.20, `rpmkeys`
n'a pas d'option `--delete` (« unknown option ») ; avec rpm 6,
`rpm -e gpg-pubkey-<8 chiffres>` ne trouve pas la clé (« is not installed »),
dont le nom porte l'empreinte complète. La clé reste alors en place. Avec
rpm 4.20, les deux fonctionnent.

### Clé compromise

Une rotation par le canal de mise à jour ne suffit pas : tant qu'un poste fait
confiance à l'ancienne clé, celui qui la détient peut signer pour lui.

1. Couper les accès : retirer le secret `REPO_SIGNING_KEY`, remplacer le jeton
   R2 (`REPO_R2_*`) et chercher dans le bucket et les releases GitHub ce qui
   n'y a pas été mis par une publication. Les contrôles de
   `tools/publish-repos.sh` ne valent rien contre le détenteur de la clé :
   vider le bucket plutôt que de se fier à son contenu.
2. Créer une nouvelle clé, ne laisser qu'elle dans le fichier du projet et
   publier une version signée par elle dans le bucket vidé.
3. Annoncer la nouvelle empreinte par un canal indépendant du dépôt (site,
   page de la release ; si l'accès à GitHub a pu fuiter avec la clé, un canal
   que ni le workflow ni le compte du mainteneur ne peuvent écrire) : aucun
   poste ne peut vérifier le nouveau dépôt avec l'ancienne clé, chacun doit
   installer la nouvelle clé à la main (« Installation depuis le dépôt »).
   Avant de l'installer, comparer l'empreinte du fichier téléchargé
   (`gpg --show-keys --with-fingerprint fuzevpn-archive-keyring.asc`) à
   l'empreinte annoncée : les commandes d'installation ne la vérifient pas.
4. Sur les postes RPM, retirer ensuite l'ancienne clé de rpm comme ci-dessus,
   et du trousseau que dnf garde pour les index du dépôt dans son cache
   (dnf 4, RHEL, AlmaLinux et Rocky :
   `sudo rm -rf /var/cache/dnf/fuzevpn-*/pubring`, `dnf clean all` ne suffit
   pas ; dnf 5, Fedora 41 et suivantes : supprimer tout le cache du dépôt,
   `sudo rm -rf /var/cache/libdnf5/fuzevpn-*`).

## Publication

Sur une étiquette `vX.Y.Z` (workflow `Linux`) : les tests et les paquets
partent seuls, puis le job `publish` attend l'approbation de l'environnement
`release` avant de signer et de publier. Approuver, c'est confirmer que les
[parcours manuels](developpement.md#ce-que-les-tests-ne-couvrent-pas) ont été
faits sur la version étiquetée.

| Réglage GitHub | Contenu |
| --- | --- |
| Secret `REPO_SIGNING_KEY` | clé privée armurée |
| Secrets `REPO_R2_ACCESS_KEY_ID`, `REPO_R2_SECRET_ACCESS_KEY`, `REPO_R2_ENDPOINT` | jeton R2 limité au bucket du dépôt |
| Variable `REPO_BUCKET` | nom du bucket |

Une étiquette exécute le workflow du commit qu'elle désigne : rien dans le
fichier du workflow ne peut donc protéger ces secrets. Trois réglages du dépôt
GitHub le font, et doivent rester en place :

| Protection | Réglage | Effet |
| --- | --- | --- |
| Relecteurs requis | environnement `release` | le job `publish` ne reçoit les secrets qu'après l'approbation d'un relecteur désigné |
| Étiquettes de déploiement | environnement `release`, `v*.*.*` seulement | un workflow lancé depuis une branche ne peut pas demander les secrets |
| Règle d'étiquettes `Release tags` | `refs/tags/v*` : création, déplacement et suppression réservés aux administrateurs | un droit d'écriture sur le dépôt ne suffit pas à lancer une publication |

Les vérifier (un environnement sans `required_reviewers`, sans étiquette de
déploiement, ou une liste de règles vide laissent la clé à quiconque peut
pousser une étiquette) :

```sh
gh api repos/<propriétaire>/<dépôt>/environments/release --jq '.protection_rules[].type'
gh api repos/<propriétaire>/<dépôt>/environments/release/deployment-branch-policies --jq '.branch_policies[] | "\(.type) \(.name)"'
gh api repos/<propriétaire>/<dépôt>/rulesets --jq '.[] | "\(.target) \(.enforcement) \(.name)"'
```

Avec un seul mainteneur, le relecteur approuve ses propres étiquettes ; dès
qu'une deuxième personne peut approuver, cocher « Prevent self-review » sur
l'environnement.

Le job télécharge l'arborescence publiée, la contrôle, ajoute les paquets
(`tools/publish-repos.sh`), signe, vérifie les signatures, envoie les paquets
puis les index, et crée la release GitHub avec les sommes SHA-256.

L'arborescence téléchargée n'est pas tenue pour sûre : un droit d'écriture
sur le bucket (jeton R2, compte Cloudflare) ne doit pas valoir une signature.
Avant d'ajouter ou de signer quoi que ce soit, le script s'arrête si elle
n'est pas celle qui a été signée :

- APT : signature d'`InRelease` (seul le texte que couvre la signature est
  lu), index comparés aux sommes qu'il signe, puis chaque fichier de `pool/`
  comparé aux sommes de ces index et de la liste signée
  `apt/kept-packages.asc` (« Version précédente sous APT »). Un fichier en
  trop (sauf un paquet du job identique octet pour octet, écarté avec un
  avertissement), manquant dans les index ou modifié arrête la publication ;
- DNF : chaque RPM est signé par la clé du dépôt et porte le nom que lui
  donne son en-tête (nom, version, release, architecture), et `rpm/` ne
  contient que ces paquets et `repodata/`, sous `x86_64` et `aarch64`. Quand
  le job contient des RPM, chaque RPM trouvé doit aussi être nommé par les
  index trouvés avec lui, ou être un paquet du job ;
- dans les deux dépôts, seuls `fuzevpn-core` et `fuzevpn` sont admis, sans
  époque dans la version. La liste est `PUBLISHED_PACKAGES` dans le script :
  y ajouter tout nouveau paquet avant sa première publication ; un nom n'en
  sort qu'une fois le paquet retiré du bucket (`rclone purge r2:<bucket>/apt`
  puis `rclone delete` de ses RPM dans `rpm/<arch>/`), sinon chaque
  publication s'arrête.

Rien d'autre n'est repris du bucket. La base reprepro est reconstruite à
partir du pool vérifié et les index DNF à partir des paquets vérifiés ; un
`apt/db` ou un `apt/conf` trouvés dans l'arborescence ne sont pas lus, un
`repodata/` ne sert qu'à refuser des RPM qu'il ne nomme pas, et `apt/db` et `apt/conf`, que les publications précédentes
laissaient dans le bucket, en sont retirés. À la fin, chaque paquet des index
APT est soit un paquet déjà signé, soit un paquet du job, et chaque paquet du
job est bien la version que l'index contient (le script s'arrête si l'index
en contient déjà une plus récente).

Un refus (« is not the one of the signed indexes », « are not the ones
InRelease signs », « is not the text InRelease signs », « unexpected ... »,
« is not named after its header », « are in no index ») signale un bucket qui n'est plus celui de
la dernière publication : chercher d'où vient l'écart avant de le corriger.
Deux causes ne sont pas une intrusion :

- **un envoi interrompu.** Si seuls les paquets étaient partis, ou s'il ne
  restait que les suppressions, relancer le job `publish` seul (« Re-run
  failed jobs », qui reprend les mêmes artefacts) suffit, même pour une
  première publication : le script écarte du pool les fichiers identiques,
  octet pour octet, aux paquets du job. Si cette version est abandonnée au
  profit d'une autre, la publication suivante refuse les paquets qu'elle a
  laissés, d'abord les `.deb` (lignes `>`), puis les RPM (« are in no
  index »). Cette version n'a pas de release (l'étape « GitHub release » suit
  l'envoi dans le même job) : comparer les `.deb` aux `SHA256SUMS-amd64` et
  `SHA256SUMS-arm64` des artefacts `packages-*` de son exécution. Supprimer
  ses fichiers des deux dépôts (`rclone delete r2:<bucket>/apt/<chemin>`,
  puis `rclone delete r2:<bucket>/rpm/<arch>/<fichier>` pour `x86_64` et
  `aarch64`), puis relancer. Si ce sont les index que le script refuse (« are not the ones InRelease signs », « is not
  the text InRelease signs », « bad signature », ou « InRelease is missing »
  sur un bucket qui n'avait pas encore d'index APT), supprimer `apt/` du
  bucket juste avant de relancer (`rclone purge r2:<bucket>/apt`) : les index APT ne
  nomment que la dernière version et se reconstruisent avec les paquets du
  job, mais les clients APT voient des erreurs entre-temps. Une ligne `<`
  (fichier signé manquant ou modifié) ou tout autre écart que ceux-ci n'est
  pas un envoi interrompu ;
- **une publication faite avec un `tools/publish-repos.sh` antérieur à ce
  contrôle** : job `publish` d'une ancienne étiquette relancé, étiquette
  posée sur un commit plus ancien, publication manuelle depuis une copie de
  travail périmée. Elle remet `apt/db` dans le bucket, laisse des fichiers
  orphelins dans le pool et peut remettre une ancienne version dans l'index.
  Ne plus jamais en lancer.

Limites. Une arborescence signée est acceptée telle quelle : ce contrôle
n'empêche pas de remettre en place une ancienne arborescence publiée (les
index n'ont pas de date de fin de validité). Et les publications antérieures
à ce contrôle ont signé leur arborescence sans la vérifier : si un tiers a pu
écrire dans le bucket avant lui, ce qu'elles ont signé ne se distingue pas
d'un contenu légitime, et la marche à suivre est celle d'une
[clé compromise](#clé-compromise). Avant la première publication avec ce
script, comparer les fichiers de `apt/pool` et de `rpm/` du bucket aux
`SHA256SUMS` signés des releases GitHub.

### Version précédente sous APT

Les index APT ne nomment que la dernière version de chaque paquet. Le bucket
garde aussi les `.deb` de la précédente jusqu'à la publication suivante : un
poste dont les listes datent d'avant une publication peut encore télécharger
ce qu'elles nomment. Avec des listes plus anciennes, `apt install` et
`apt upgrade` s'arrêtent sur un fichier introuvable ; `sudo apt update` les
remet à jour. Côté DNF, toutes les versions restent dans les index.

`apt/kept-packages.asc`, signé par la clé du dépôt, donne le chemin et la
somme SHA-256 des fichiers que les index ne nomment plus et que le bucket peut
encore contenir : ceux que cette publication garde, et ceux qu'elle supprime
à la fin de son envoi. Il part avec les paquets, avant les index, et couvre
donc le pool à chaque étape de l'envoi. Une liste absente ou altérée, comme un
fichier gardé modifié, arrête la publication suivante. Ne pas ajouter ni
remettre de `.deb` à la main dans le bucket.

### Cache des index

Le script envoie les index APT et RPM et leurs points d’entrée signés
avec `Cache-Control: no-store`. Les paquets gardent leur politique de cache
habituelle. Un ancien `Packages.gz` servi avec le nouveau `InRelease`
provoque un refus de taille ou de somme de contrôle par APT.

Cet en-tête prend effet lors du prochain envoi de chaque fichier. Si une
copie antérieure reste en cache, comparer la taille et la somme SHA-256
du fichier servi à celles de l’index signé. Après vérification du fichier
d’origine, purger uniquement les URL périmées ou attendre leur expiration.
Relancer ensuite `apt-get update` sur les architectures concernées sans
désactiver les vérifications.

### Publication manuelle

Préparer un répertoire `dist` qui ne contient que les paquets de la version
à publier. `tools/build-packages.sh`
conserve les constructions précédentes. Avant l'import, le script de
publication refuse plusieurs fichiers d'un même paquet pour une même
architecture et un même format. Il refuse aussi un `.deb` plus ancien
que la version de l'index (« did not enter the APT index »).

Pour chaque architecture qui propose l'interface, sous APT comme sous DNF, la
version la plus récente de `fuzevpn` dans le dépôt final doit demander
exactement la version la plus récente de `fuzevpn-core`. Publier les deux
paquets ensemble quand cette version change. Un dépôt qui ne
propose que le service accepte toujours les lots du service seul. En cas
d'incompatibilité, le script s'arrête avant le remplacement de l'index et
avant tout envoi.

Pour préparer aussi les fichiers de la release, indiquer un répertoire
vide ou inexistant dans `RELEASE_DIR`. Le script y copie les paquets du
lot depuis les dépôts vérifiés, compare la liste des fichiers à celle
attendue puis produit `SHA256SUMS` et `SHA256SUMS.asc`. Une version déjà
publiée conserve ses fichiers d'origine, même si la nouvelle compilation
diffère. Pour livrer une modification, incrémenter la version ou la
révision du paquet. Définir la variable d'environnement `GPG_KEY_ID`
avec l'empreinte de la clé de signature avant de lancer ces commandes.

```sh
rclone sync r2:fuzevpn-repo ./repo &&
  RELEASE_DIR=./release UPLOAD=r2:fuzevpn-repo tools/publish-repos.sh dist ./repo
```

## Avant chaque version

La mise en service est faite depuis la version 1.0.0 (1er décembre 2026) :
dépôt `https://repo.fuzevpn.com`, clé de signature (empreinte
`ECC0 FD21 BF3C 5232 E433  8FF8 CE12 DD18 A51B 8D05`, partie publique dans
`packaging/repo/`), mainteneur `FuzeVPN <support@fuzevpn.com>`, dépôt GitHub
`FuzeVPN/linux-app` avec ses secrets, l'environnement `release` et ses
protections (« Publication »).

Pour chaque version :

1. Chercher les correctifs de sécurité parus depuis la version précédente :
   - Go : <https://go.dev/doc/devel/release>. Porter la ligne `toolchain` de
     `daemon/go.mod` à la dernière version de la série : la CI compile avec
     elle, et sa bibliothèque standard entre dans les deux binaires.
   - modules Go : lancer le workflow « Advisories » (`gh workflow run
     advisories.yml`), ou, dans `daemon/`, `go run
     golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./cmd/fuzevpnd ./cmd/fuzevpn`.
     Lire aussi les avis de Xray-core, dont le dépôt porte une copie.
   - Flutter et Dart : <https://github.com/dart-lang/sdk/security/advisories>
     et <https://github.com/flutter/flutter/security/advisories>. Seule la
     dernière série stable reçoit des correctifs. Un changement de série se
     vérifie avec la CI entière et les parcours manuels de l'interface.
2. Passer la version dans `pubspec.yaml` (`X.Y.Z+N`, `N` augmenté de 1) et
   dans `lib/brand_config.dart`, sur `main`.
3. Vérifier les protections (commandes de « Publication »).
4. Pousser l'étiquette annotée `vX.Y.Z` sur ce commit.
5. Faire les [parcours manuels](developpement.md#ce-que-les-tests-ne-couvrent-pas)
   sur les paquets de cette étiquette (machine réelle ou VM, avec un compte
   de test).
6. Approuver ensuite le job `publish` de l'environnement `release`.
