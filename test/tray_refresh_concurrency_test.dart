// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/tray_controller.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';

import 'support/audit_fixtures.dart' as fixture;
import 'support/desktop_platforms.dart';

class _Window extends WindowBridge {
  @override
  Future<void> setTrayAvailable(bool available) async {}
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(_testRefresh);
}

void _testRefresh() {
  // AppIndicator has no tooltip. On Linux the first in-flight operation
  // is the menu itself, so only later, queued menus can still be cancelled.
  String firstMethod() =>
      PlatformFeatures.isLinux ? 'setContextMenu' : 'setToolTip';

  testWidgets('newer tray language cannot be replaced by a slower refresh', (
    tester,
  ) async {
    final refreshStarted = Completer<void>();
    final refreshGate = Completer<void>();
    final menus = <String>[];
    var delayNextRefresh = false;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (call) async {
        if (call.method == firstMethod() && delayNextRefresh) {
          delayNextRefresh = false;
          refreshStarted.complete();
          await refreshGate.future;
        }
        if (call.method == 'setContextMenu') {
          menus.add(call.arguments.toString());
        }
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
    final app = fixture.makeController()
      ..isInitialized = true
      ..language = AppLanguage.french;
    final controller = TrayController(app, window: _Window());
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    delayNextRefresh = true;
    app.language = AppLanguage.arabic;
    app.notifyListeners();
    await tester.pump();
    expect(refreshStarted.isCompleted, isTrue);
    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    refreshGate.complete();
    await tester.pump();
    expect(
      menus.last,
      contains(AppStrings.forLanguage(AppLanguage.english).text('Réglages')),
    );
  });

  testWidgets('disposing tray cancels queued menu updates', (tester) async {
    final refreshStarted = Completer<void>();
    final refreshGate = Completer<void>();
    var menuCalls = 0;
    var delayNextRefresh = false;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (call) async {
        if (call.method == firstMethod() && delayNextRefresh) {
          delayNextRefresh = false;
          refreshStarted.complete();
          await refreshGate.future;
        }
        if (call.method == 'setContextMenu') menuCalls++;
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
    final app = fixture.makeController()
      ..isInitialized = true
      ..language = AppLanguage.french;
    final controller = TrayController(app, window: _Window());
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    final previousMenuCalls = menuCalls;
    delayNextRefresh = true;
    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    expect(refreshStarted.isCompleted, isTrue);
    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    controller.dispose();
    refreshGate.complete();
    await tester.pump();
    expect(menuCalls, previousMenuCalls + (PlatformFeatures.isLinux ? 1 : 0));
  });
}
