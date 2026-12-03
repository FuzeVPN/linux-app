# Distribution : paquets et dépôts

## Paquets

| Paquet | Contenu | Pour |
| --- | --- | --- |
| `fuzevpn-core` | `fuzevpnd`, `fuzevpn`, unités systemd, configuration du dépôt et clé publique | Tous ; seul paquet utile sur un serveur sans bureau |
| `fuzevpn` | Interface (`/usr/lib/fuzevpn/gui`, `/usr/bin/fuzevpn-gui`), lanceur, icônes, métadonnées AppStream | Ordinateurs avec bureau ; dépend de `fuzevpn-core` de même version |

Formats : `.deb` (Debian 12+, Ubuntu 22.04+ et dérivées) et `.rpm` (Fedora,
RHEL/Alma/Rocky 9 avec EPEL), pour `amd64`/`x86_64` et `arm64`/`aarch64`.
Debian 11 n'est pas pris en charge : l'interface est compilée sur Ubuntu
22.04 et demande glibc 2.34 (Debian 11 a la 2.31). openSUSE non plus : zypper
ne lit pas `/etc/yum.repos.d`, les mises à jour n'y arriveraient pas.
RHEL, AlmaLinux et Rocky 10 ne sont pas encore testés (pas dans la matrice
d'installation de la CI).

Dépendances : `nftables` ; recommandées : `openvpn`, `xdg-utils` ; suggérée
pour DCO : `openvpn-dco-dkms` (Ubuntu 24.04 « universe », Debian
bookworm-backports). L'interface dépend de glibc 2.34 et de la libstdc++ de
GCC 11 au moins (le plancher de RHEL 9), de GTK 3 et
d'`libayatana-appindicator3` (pas de l'ancienne `libappindicator3`, qui est
une autre bibliothèque). nfpm ne calcule pas ces dépendances :
`packaging/check-bundle.sh` vérifie à chaque construction que le bundle ne lie
aucune bibliothèque non déclarée et ne demande aucune version de symbole
au-dessus de ce plancher.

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
mises à jour. L'activation ne fait que créer des liens : elle a lieu aussi
sans systemd en marche (chroot, construction d'image), et le service démarre
alors au premier démarrage de la machine. Il n'est démarré tout de suite que
si systemd tourne (sous Debian, par `deb-systemd-invoke`, qui respecte
`policy-rc.d`). À la mise à jour : le service redémarre (un tunnel actif est
coupé quelques secondes ; le kill switch reste armé et l'interface se
reconnecte) ; une unité désactivée par l'administrateur le reste. À la
désinstallation : service arrêté (si systemd tourne) et désactivé, règles
réseau retirées.

`fuzevpnd.service` tourne en root dans un bac à sable systemd, qui vaut aussi
pour OpenVPN, `nft` et `modprobe` qu'il lance : capacités limitées à
l'administration réseau, au chargement de modules et à la gestion de ses
fichiers (ni `CAP_SYS_ADMIN` ni `CAP_SYS_PTRACE`), système de fichiers en
lecture seule sauf `/etc` (remplacement de `resolv.conf`), `/var/lib/fuzevpn`
et `/run/fuzevpn`, seul périphérique `/dev/net/tun`, familles de sockets
UNIX, IPv4, IPv6 et netlink, filtre d'appels système `@system-service
@module` plus `adjtimex` (lecture de l'état de synchronisation de l'horloge ;
sans `CAP_SYS_TIME`, toute modification est refusée), `NoNewPrivileges`. Chaque directive est justifiée dans l'unité
(`packaging/systemd/fuzevpnd.service`) ; une fonction qui écrirait ailleurs
ou demanderait une autre capacité doit l'y ajouter.

Ce qui reste après la désinstallation :

- `apt remove` garde la source APT et sa clé (`apt update` continue donc de
  fonctionner) ainsi que `/var/lib/fuzevpn` ; `apt purge` efface la source,
  la clé et tout `/var/lib/fuzevpn`.
- `dnf remove` (ou `rpm -e`) retire la source et la clé, et efface les
  secrets de tous les comptes (`/var/lib/fuzevpn/users` : sessions, clés
  privées WireGuard et OpenVPN). Il garde les réglages de la machine
  (`settings.json`). Pour tout effacer : `sudo rm -rf /var/lib/fuzevpn`.

## Dépôts

Arborescence publiée (exemple d'URL : `https://repo.fuzevpn.com`, à choisir) :

```text
fuzevpn-archive-keyring.asc         clé publique
apt/dists/stable/InRelease          index signés (reprepro)
apt/pool/main/f/...                 paquets .deb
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
celui de `packaging/repo/fuzevpn.sources.in`.

Debian/Ubuntu :

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://repo.fuzevpn.com/fuzevpn-archive-keyring.asc \
  | sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/fuzevpn-archive-keyring.gpg
sudo chmod 0644 /etc/apt/keyrings/fuzevpn-archive-keyring.gpg
sudo tee /etc/apt/sources.list.d/fuzevpn.sources >/dev/null <<'EOF'
# FuzeVPN updates. Installed by the fuzevpn-core package.
Types: deb
URIs: https://repo.fuzevpn.com/apt
Suites: stable
Components: main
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
clé de signature a les mêmes empreintes. La clé publiée doit rester celle de
`packaging/repo/fuzevpn-archive-keyring.asc`, dont le paquet tire le
trousseau APT qu'il installe : une clé de même empreinte mais exportée
autrement (signatures différentes) donnerait un trousseau différent, et dpkg
poserait de nouveau sa question sur `/etc/apt/keyrings/...`.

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
  version installée à la main. Avant l'expiration (5 ans ci-dessus),
  prolonger la clé et republier la clé publique dans une version.

## Publication

Automatique sur une étiquette `vX.Y.Z` (workflow `Linux`, job `publish`,
environnement `release`, sans approbation manuelle) :

| Réglage GitHub | Contenu |
| --- | --- |
| Secret `REPO_SIGNING_KEY` | clé privée armurée |
| Secrets `REPO_R2_ACCESS_KEY_ID`, `REPO_R2_SECRET_ACCESS_KEY`, `REPO_R2_ENDPOINT` | jeton R2 limité au bucket du dépôt |
| Variable `REPO_BUCKET` | nom du bucket |

Le job télécharge l'arborescence publiée, ajoute les paquets
(`tools/publish-repos.sh`), signe, vérifie les signatures, envoie les paquets
puis les index, et crée la release GitHub avec les sommes SHA-256.

Publication manuelle équivalente :

```sh
rclone sync r2:fuzevpn-repo ./repo
GPG_KEY_ID=<empreinte> UPLOAD=r2:fuzevpn-repo tools/publish-repos.sh dist ./repo
```

## Avant la première version

1. Choisir l'URL du dépôt (par défaut `https://repo.fuzevpn.com`) et créer le
   bucket et l'enregistrement DNS.
2. Créer la clé de signature et versionner sa partie publique.
3. Renseigner le mainteneur des paquets (`MAINTAINER`, adresse de contact
   publique).
4. Créer le dépôt GitHub (par exemple `FuzeVPN/linux-app`), les secrets et
   l'environnement `release`.
5. Tester les paquets sur une machine réelle (voir
   [développement](developpement.md#ce-que-les-tests-ne-couvrent-pas)).
