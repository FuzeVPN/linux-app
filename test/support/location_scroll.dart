// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

/// A distant row may not have been built yet, especially at high text scale.
Future<void> revealLocation(WidgetTester tester, Finder target) async {
  if (target.evaluate().isEmpty) {
    final list = find.descendant(
      of: find.byKey(const ValueKey('location-scroll')),
      matching: find.byType(Scrollable),
    );
    await tester.scrollUntilVisible(target, 180, scrollable: list.first);
  } else {
    await tester.ensureVisible(target);
  }
  await tester.pumpAndSettle();
}
