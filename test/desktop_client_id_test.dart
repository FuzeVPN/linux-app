// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/brand_config.dart';

/// The desktop clients the API registers (its docs/desktop-auth.md).
const _registered = {'fuzevpn-windows', 'fuzevpn-macos', 'fuzevpn-linux'};

void main() {
  test('the window and the command sign in as the same registered client', () {
    final command = RegExp(
      r'^const desktopClientID = "([^"]*)"$',
      multiLine: true,
    ).allMatches(File('daemon/internal/cli/login.go').readAsStringSync());
    expect(command, hasLength(1));
    expect(command.single.group(1), BrandConfig.desktopClientId);
    expect(_registered, contains(BrandConfig.desktopClientId));
  });

  test('nothing else in the application names a client', () {
    final literal = RegExp('[\'"]fuzevpn-(windows|macos|linux)[\'"]');
    final places = [
      for (final (folder, extension) in [
        ('lib', '.dart'),
        ('daemon/cmd', '.go'),
        ('daemon/internal', '.go'),
      ])
        for (final file in Directory(folder).listSync(recursive: true))
          if (file is File && file.path.endsWith(extension))
            for (final _ in literal.allMatches(
              file
                  .readAsLinesSync()
                  .where((line) => !line.trimLeft().startsWith('//'))
                  .join('\n'),
            ))
              file.path.replaceAll(r'\', '/'),
    ];
    expect(places, ['lib/brand_config.dart', 'daemon/internal/cli/login.go']);
  });
}
