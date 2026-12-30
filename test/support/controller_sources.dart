// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

/// Keep source-level regression checks on the whole controller library as
/// private implementations move between its parts.
Iterable<String> controllerSources() sync* {
  final file = File('lib/app_controller.dart');
  final source = file.readAsStringSync();
  yield source;
  final parts = RegExp(r"""^part ['"]([^'"]+)['"];""", multiLine: true);
  for (final part in parts.allMatches(source)) {
    yield File.fromUri(file.uri.resolve(part[1]!)).readAsStringSync();
  }
}
