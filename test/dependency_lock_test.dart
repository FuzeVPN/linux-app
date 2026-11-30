// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {

  final nativeRoot = Directory(
    'third_party/openvpn3-core/vcpkg_installed/x64-windows',
  );
  test(
    'vérifie les versions des dépendances natives compilées',
    () {
      final opensslVersion = File(
        '${nativeRoot.path}/share/openssl/OpenSSLConfigVersion.cmake',
      ).readAsStringSync();
      expect(opensslVersion, contains('set(PACKAGE_VERSION 3.6.5)'));
      final asioVersion = File(
        '${nativeRoot.path}/include/asio/version.hpp',
      ).readAsStringSync();
      expect(asioVersion, contains('#define ASIO_VERSION 103600'));
    },
    skip: nativeRoot.existsSync()
        ? false
        : 'Run the native dependency bootstrap to check built artifacts.',
  );

  test('verrouille les dépendances et le SDK Flutter', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(pubspec, contains("sdk: '>=3.12.2 <3.13.0'"));
    expect(pubspec, contains("flutter: '>=3.44.7 <3.45.0'"));
    expect(pubspec, contains('tray_manager: 0.5.3'));
    expect(pubspec, contains('url_launcher: 6.3.2'));
    expect(pubspec, contains('flutter_lints: 5.0.0'));
    expect(File('pubspec.lock').existsSync(), isTrue);
  });
}
