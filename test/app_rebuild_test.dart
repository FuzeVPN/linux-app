// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/app_theme.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/traffic_statistics.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

class _App extends ConnectionUxController {
  void refresh() => notifyListeners();

  int revisionReads = 0;
  @override
  int get tunnelRevision {
    revisionReads++;
    return super.tunnelRevision;
  }

  @override
  Future<TrafficStatistics?> trafficStatistics() async =>
      const TrafficStatistics(received: 4096, sent: 2048);
}

void main() {
  testWidgets('a disconnected page stops checking the tunnel revision', (
    tester,
  ) async {
    final app = _App();
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    final received = find.byKey(const ValueKey('connection-traffic-received'));
    for (final status in [
      VpnStatus.disconnected,
      VpnStatus.connected,
      VpnStatus.disconnected,
    ]) {
      app
        ..vpnStatus = status
        ..refresh();
      await tester.pumpAndSettle();
      final reads = app.revisionReads;
      await tester.pump(const Duration(seconds: 5));
      await tester.pump();
      if (status == VpnStatus.connected) {
        expect(received, findsOneWidget);
      } else {
        expect(received, findsNothing);
        expect(app.revisionReads, reads);
      }
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('status and navigation update the shell without rebuilding '
      'MaterialApp', (tester) async {
    final app = _App();
    addTearDown(app.dispose);
    final key = GlobalKey<NavigatorState>();
    await tester.pumpWidget(FuzeVpnApp(controller: app, navigatorKey: key));
    await tester.pumpAndSettle();
    MaterialApp root() => tester.widget<MaterialApp>(find.byType(MaterialApp));
    final initial = root();
    final navigator = key.currentState!;
    expect(find.text('Non protégé'), findsOneWidget);

    app
      ..vpnStatus = VpnStatus.error
      ..refresh();
    await tester.pumpAndSettle();
    expect(find.text('Connexion impossible'), findsOneWidget);
    expect(root(), same(initial));

    app.selectSection(AppSection.locations);
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('location-search')), findsOneWidget);
    expect(root(), same(initial));

    app
      ..themeMode = ThemeMode.dark
      ..refresh();
    await tester.pumpAndSettle();
    expect(root().themeMode, ThemeMode.dark);
    app
      ..language = AppLanguage.english
      ..refresh();
    await tester.pumpAndSettle();
    final context = tester.element(
      find.byKey(const ValueKey('location-search')),
    );
    expect(Theme.of(context).brightness, Brightness.dark);
    expect(Localizations.localeOf(context), const Locale('en'));
    expect(key.currentState, same(navigator));

    await tester.pumpWidget(const SizedBox.shrink());
    // The owner can still use the controller after the app has gone away.
    app
      ..themeMode = ThemeMode.light
      ..refresh();
    expect(tester.takeException(), isNull);
  });

  testWidgets('system language refreshes localized fonts on desktop changes', (
    tester,
  ) async {
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    tester.platformDispatcher.localesTestValue = const [Locale('fr')];
    final app = _App()..language = AppLanguage.system;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    const japanese = Locale('ja');
    tester.platformDispatcher.localesTestValue = const [japanese];
    await tester.pumpAndSettle();
    final context = tester.element(find.byType(Scaffold));
    expect(Localizations.localeOf(context), japanese);
    expect(
      Theme.of(context).textTheme.bodyMedium!.fontFamilyFallback,
      AppTheme.light(locale: japanese).textTheme.bodyMedium!.fontFamilyFallback,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
