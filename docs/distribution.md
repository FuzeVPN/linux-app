# Distribution : paquets et dépôts

## Paquets

| Paquet | Contenu | Pour |
| --- | --- | --- |
| `fuzevpn-core` | `fuzevpnd`, `fuzevpn`, unités systemd, configuration du dépôt et clé publique | Tous ; seul paquet utile sur un serveur sans bureau |
| `fuzevpn` | Interface (`/usr/lib/fuzevpn/gui`, `/usr/bin/fuzevpn-gui`), lanceur, icônes, métadonnées AppStream | Ordinateurs avec bureau ; dépend de `fuzevpn-core` de même version |

Formats : `.deb` (Debian 11+, Ubuntu 22.04+ et dérivées) et `.rpm` (Fedora,
RHEL/Alma/Rocky 9+, openSUSE), pour `amd64`/`x86_64` et `arm64`/`aarch64`.

Dépendances : `nftables` ; recommandées : `openvpn`, `xdg-utils` ; suggérée
pour DCO : `openvpn-dco-dkms` (Ubuntu 24.04 « universe », Debian
bookworm-backports). L'interface dépend de GTK 3 et
d'`libayatana-appindicator3`.

À l'installation : le groupe système `fuzevpn` est créé (ses membres
pilotent le VPN sans session locale : serveurs, SSH), la règle polkit est
installée, le service et l'unité de démarrage anticipé sont activés,
le dépôt est ajouté (`/etc/apt/sources.list.d/fuzevpn.sources` ou
`/etc/yum.repos.d/fuzevpn.repo`, fichiers de configuration conservés lors des
mises à jour). À la mise à jour : le service redémarre (un tunnel actif est
coupé quelques secondes ; le kill switch reste armé et l'interface se
reconnecte). À la désinstallation : service arrêté, règles réseau retirées.
`apt purge` efface aussi `/var/lib/fuzevpn`.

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

Debian/Ubuntu :

```sh
curl -fsSL https://repo.fuzevpn.com/fuzevpn-archive-keyring.asc \
  | sudo gpg --dearmor -o /usr/share/keyrings/fuzevpn-archive-keyring.gpg
sudo tee /etc/apt/sources.list.d/fuzevpn.sources <<'EOF'
Types: deb
URIs: https://repo.fuzevpn.com/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/fuzevpn-archive-keyring.gpg
EOF
sudo apt update && sudo apt install fuzevpn
```

Fedora/RHEL :

```sh
sudo rpm --import https://repo.fuzevpn.com/fuzevpn-archive-keyring.asc
sudo curl -fsSLo /etc/yum.repos.d/fuzevpn.repo https://repo.fuzevpn.com/fuzevpn.repo
sudo dnf install fuzevpn
```

(publier aussi `fuzevpn.repo`, rendu par `tools/build-packages.sh` dans
`build/pkg/repo/`, à la racine du dépôt.)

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
environnement `release` avec approbation) :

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
