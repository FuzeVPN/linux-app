# Contributing

Start with [README.md](README.md) and [the development guide](docs/developpement.md).
Use a fork and a focused pull request against the default branch. Describe the
user-visible problem, the change and the checks you ran. Use synthetic
fixtures for account, device, tunnel and API tests.

For source changes, run:

```sh
(cd daemon && go vet ./... && go test ./...)
flutter pub get
flutter analyze
dart run tool/l10n/generate_catalogs.dart --check
flutter test
```

The interface is shared with the Windows client: keep changes to `lib/`
compatible with it, and put Linux differences behind
`lib/core/platform_features.dart` or the service protocol. Update JSON
translation catalogs before regenerating Dart constants.

By contributing your original code, you make it available under MPL-2.0.
Do not submit credentials, account exports, real tunnel configurations,
certificates, user logs, private API responses or signing keys.

Report security vulnerabilities privately through the process in
[SECURITY.md](SECURITY.md).
