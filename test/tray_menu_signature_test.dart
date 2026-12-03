// SPDX-License-Identifier: MPL-2.0
// The notification-area menu is sent again only when what it shows changes,
// and the icon keeps a stable identity across launches.
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/tray_controller.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';

import 'support/audit_fixtures.dart' as fixture;

class _Window extends WindowBridge {
  @override
  Future<void> setTrayAvailable(bool available) async {}
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('an unchanged menu is not sent again', (tester) async {
    if (!Platform.isWindows && !Platform.isLinux) return;
    var menuCalls = 0;
    Map<Object?, Object?>? iconArguments;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (call) async {
        if (call.method == 'setIcon') {
          iconArguments = call.arguments as Map<Object?, Object?>?;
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
    await tester.pump();
    expect(menuCalls, 1);

    // A stable StatusNotifierItem Id and a title, never a random Id.
    expect(iconArguments?['id'], 'com.fuzevpn.FuzeVPN');
    expect(iconArguments?['title'], 'FuzeVPN');

    // Periodic notifications that change nothing the menu shows, such as
    // the polling of a tunnel owned by another account.
    for (var i = 0; i < 5; i++) {
      app.notifyListeners();
      await tester.pump();
      await tester.pump();
    }
    expect(menuCalls, 1);

    // A visible change is sent.
    app.language = AppLanguage.english;
    app.notifyListeners();
    await tester.pump();
    await tester.pump();
    expect(menuCalls, 2);

    // A recovered icon receives its menu again, even unchanged.
    controller.onTrayIconAvailable();
    await tester.pump();
    await tester.pump();
    expect(menuCalls, 3);
  });
}
