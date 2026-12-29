# Repository configuration

- `fuzevpn.sources.in`, `fuzevpn.repo.in`: APT and DNF sources installed by
  `fuzevpn-core`. `@REPO_URL@` (`REPO_URL`) and `@PKG_ARCH@` (architecture of
  the package) are replaced at build time.
- `fuzevpn-archive-keyring.asc` contains the repository's **public** OpenPGP
  key. The build uses this file by default and accepts an alternate path
  through `REPO_PUBLIC_KEY`. See the [distribution guide](../../docs/distribution.md)
  for the key rotation procedure.

Never place the private signing key in this directory or anywhere in the
project.
