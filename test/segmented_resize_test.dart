// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

class _Controller extends ConnectionUxController {
  @override
  Future<void> refreshDnsFilter() async {}

  @override
  Future<void> setTheme(ThemeMode value) async {
    themeMode = value;
    notifyListeners();
  }

  @override
  Future<void> setSplitTunnel(SplitTunnelSettings value) async {
    splitTunnel = value;
    notifyListeners();
  }
}

enum _Control { filters, theme, splitTunnel }

void main() {
  for (final control in _Control.values) {
    testWidgets('resizing preserves focus and selection for ${control.name}', (
      tester,
    ) async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = null);
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(940, 780);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);

      final app = _Controller()
        ..section = control == _Control.filters
            ? AppSection.locations
            : AppSection.settings
        ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      if (control == _Control.splitTunnel) {
        await tester.tap(
          find.byKey(const ValueKey('settings-category-privacy')),
        );
        await tester.pumpAndSettle();
      }

      final label = switch (control) {
        _Control.filters => find.byKey(
          const ValueKey('location-filter-favorites'),
        ),
        _Control.theme => find.text('Sombre'),
        _Control.splitTunnel => find.text('Seulement via le VPN'),
      };
      final buttons = find.ancestor(
        of: label,
        matching: find.byWidgetPredicate((widget) => widget is SegmentedButton),
      );
      Axis direction() => tester.widget<SegmentedButton>(buttons).direction;
      await tester.ensureVisible(label);
      Focus.of(tester.element(label)).requestFocus();
      await tester.pumpAndSettle();
      expect(direction(), Axis.horizontal);
      expect(Focus.of(tester.element(label)).hasPrimaryFocus, isTrue);
      expect(tester.getSemantics(label), isSemantics(isSelected: false));

      tester.view.physicalSize = const Size(360, 780);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(direction(), Axis.vertical);
      expect(Focus.of(tester.element(label)).hasPrimaryFocus, isTrue);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(tester.getSemantics(label), isSemantics(isSelected: true));

      tester.view.physicalSize = const Size(940, 780);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(direction(), Axis.horizontal);
      expect(Focus.of(tester.element(label)).hasPrimaryFocus, isTrue);
      expect(tester.getSemantics(label), isSemantics(isSelected: true));
    });
  }
}
