# Contributing

Start with [README.md](README.md) and [the development guide](docs/developpement.md).
Use a fork and a focused pull request against the default branch. Describe the
user-visible problem, the change and the checks you ran. Use synthetic
fixtures for account, device, tunnel and API tests.

Run the following checks from the repository root on Linux.

```sh
(cd daemon && go vet ./... && go test ./...)
bash tools/test-check-service-tests.sh
tools/test-check-root-skips.sh
flutter pub get --enforce-lockfile
pwsh -NoProfile -File tool/l10n/test_import_review_batch.ps1
flutter analyze
dart tool/l10n/generate_catalogs.dart --check
flutter test
```

The service check finds local packages used by the daemon and CLI that
have no tests. CI runs the Go tests twice, first as a regular user and
then as root in an isolated network namespace. A skipped test or subtest
must pass in the other run. See the [Linux workflow](.github/workflows/linux.yml)
for the exact commands.

For changes to the API shared by the GUI and CLI, update the relevant
cases in [the shared fixtures](daemon/internal/api/testdata) and exercise
them from both clients. For example, the
[Go](daemon/internal/api/contracts_test.go) and
[Flutter](test/openvpn_contract_test.dart) tests read the same OpenVPN
activation cases for profile creation and renewal.

For packaging changes, run `bash packaging/tests/run.sh`. After a Linux
Flutter build, `bash packaging/tests/cmake-prefix.sh` also checks the
installation paths on a fresh build and after a failed configuration.
For publishing changes, `tools/test-publish-repos.sh` uses temporary
repositories and simulated uploads.

To reproduce the Linux rendering checks in CI, follow the
[font setup instructions](test/goldens/linux/README.md) on Ubuntu 24.04
and run `FUZEVPN_TEST_LINUX_FONTS=1 flutter test`. The rendering test
compares Arabic, Urdu, Japanese and Traditional Chinese with the reference
images in the repository.

The interface is shared with the Windows client: keep changes to `lib/`
compatible with it, and put Linux differences behind
`lib/core/platform_features.dart` or the service protocol. Update JSON
translation catalogs before regenerating Dart constants. The batch importer
and catalog generator share the [protected terms](tool/l10n/protected_terms.txt)
for product names, protocols and commands.

By contributing your original code, you make it available under MPL-2.0.
Do not submit credentials, account exports, real tunnel configurations,
certificates, user logs, private API responses or signing keys.

Report security vulnerabilities privately through the process in
[SECURITY.md](SECURITY.md).
