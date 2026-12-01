// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

/// The Material icons font of the Flutter SDK running the tests, located
/// from FLUTTER_ROOT, the ancestors of the test runner executable or a local
/// `.toolchain`. The file name is matched without case: Windows SDK caches
/// and Linux ones do not spell it the same way.
File materialIconsFont() {
  final roots = <Directory>[
    if (Platform.environment['FLUTTER_ROOT'] case final root?) Directory(root),
    Directory('.toolchain/flutter'),
  ];
  var directory = File(Platform.resolvedExecutable).parent;
  for (var level = 0; level < 10; level++) {
    roots.add(directory);
    if (directory.parent.path == directory.path) break;
    directory = directory.parent;
  }
  for (final root in roots) {
    final fonts = Directory('${root.path}/bin/cache/artifacts/material_fonts');
    if (!fonts.existsSync()) continue;
    for (final entry in fonts.listSync()) {
      if (entry is File &&
          entry.path.toLowerCase().endsWith('materialicons-regular.otf')) {
        return entry;
      }
    }
  }
  return File(
    '.toolchain/flutter/bin/cache/artifacts/material_fonts/MaterialIcons-Regular.otf',
  );
}

/// Why a test that paints Material icons cannot run, or null when it can.
String? materialIconsFontUnavailable() => materialIconsFont().existsSync()
    ? null
    : 'Material icons font not found in the Flutter SDK cache';
