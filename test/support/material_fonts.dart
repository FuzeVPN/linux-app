// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

const _relativeFont = 'bin/cache/artifacts/material_fonts/materialicons-regular.otf';

/// The Material icons font of the Flutter SDK running the tests, located
/// from FLUTTER_ROOT, the ancestors of the test runner executable or a local
/// `.toolchain`.
File materialIconsFont() {
  final candidates = <Directory>[
    if (Platform.environment['FLUTTER_ROOT'] case final root?) Directory(root),
    Directory('.toolchain/flutter'),
  ];
  var directory = File(Platform.resolvedExecutable).parent;
  for (var level = 0; level < 10; level++) {
    candidates.add(directory);
    if (directory.parent.path == directory.path) break;
    directory = directory.parent;
  }
  for (final root in candidates) {
    final file = File('${root.path}/$_relativeFont');
    if (file.existsSync()) return file;
  }
  return File('.toolchain/flutter/$_relativeFont');
}
