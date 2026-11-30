// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

/// The Material icons font of the Flutter SDK running the tests, located
/// from FLUTTER_ROOT, the test runner executable or a local `.toolchain`.
File materialIconsFont() {
  final roots = <String>[
    if (Platform.environment['FLUTTER_ROOT'] case final root?) root,
    // flutter_tester lives in <root>/bin/cache/artifacts/engine/<target>/.
    File(Platform.resolvedExecutable).parent.parent.parent.parent.parent.parent.path,
    '.toolchain/flutter',
  ];
  for (final root in roots) {
    final file = File('$root/bin/cache/artifacts/material_fonts/materialicons-regular.otf');
    if (file.existsSync()) return file;
  }
  return File('.toolchain/flutter/bin/cache/artifacts/material_fonts/materialicons-regular.otf');
}
