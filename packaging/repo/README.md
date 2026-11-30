# Repository configuration

- `fuzevpn.sources.in`, `fuzevpn.repo.in`: APT and DNF sources installed by
  `fuzevpn-core`. `@REPO_URL@` is replaced at build time (`REPO_URL`).
- `fuzevpn-archive-keyring.asc`: the **public** OpenPGP key of the repository
  (to be created, see `docs/distribution.md`). The build refuses to start
  without it and refuses any file containing a private key.

Never place the private signing key in this directory or anywhere in the
project.
