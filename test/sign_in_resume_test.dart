// SPDX-License-Identifier: MPL-2.0
// A connection that waits for a sign-in resumes after it, unless the user
// stopped the VPN or opened another tunnel since. Synthetic values only.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/linux_service.dart';

/// The window runs on the clock of the test, its service and its account
/// outside of it.
Future<void> _run(
  WidgetTester tester, [
  Future<void> Function()? action,
]) async {
  var done = action == null;
  if (action != null) unawaited(action().whenComplete(() => done = true));
  for (var i = 0; i < 40; i++) {
    await tester.pump(const Duration(milliseconds: 50));
    await tester.runAsync(() => settle(4));
  }
  expect(done, isTrue);
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  final dialog = find.byType(AlertDialog);

  Future<(LinuxComputer, AppController)> open(
    WidgetTester tester, {
    required bool signedIn,
    bool killSwitch = true,
  }) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final c = LinuxComputer();
    c.service
      ..withoutPreparation = true
      ..records['app_language'] = 'fr'
      ..records['security_settings'] = 'v3|${killSwitch ? 1 : 0}|1|1|1';
    if (!signedIn) c.service.records.remove('access_token');
    final app = c.window();
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await _run(tester);
    expect(app.isInitialized, isTrue);
    return (c, app);
  }

  Future<void> tunnelElsewhere(LinuxComputer c, AppController app) {
    c.service.connected('openvpn');
    return c.announce(app, ServiceTunnelEvent.connectedElsewhere);
  }

  Future<void> stopElsewhere(LinuxComputer c, AppController app) {
    c.service.tunnel = c.service.protection = null;
    return c.announce(app, ServiceTunnelEvent.disconnectedElsewhere);
  }

  /// Signs in with the form, and tells whether a connection followed.
  Future<bool> signInConnects(
    WidgetTester tester,
    LinuxComputer c,
    AppController app,
  ) async {
    expect(dialog, findsOneWidget);
    c.server.onRequest = null;
    c.events.clear();
    await tester.tap(find.widgetWithText(FilledButton, 'Se connecter'));
    await _run(tester);
    expect(app.profile, isNotNull);
    expect(app.isConnectionBusy, isFalse);
    expect(dialog, findsNothing);
    final connected = app.vpnStatus == VpnStatus.connected;
    expect(c.events.contains('register'), connected);
    expect(c.service.protection, connected ? isNotNull : isNull);
    await tester.pumpWidget(const SizedBox.shrink());
    c.closeWindow(app);
    return connected;
  }

  // What happens before the sign-in, for a connection the server refused.
  final stops = <(String, Future<void> Function(LinuxComputer, AppController))>[
    ('Disconnect', (c, app) => app.disconnectVpn()),
    ('the main button', (c, app) => app.quickConnect()),
    ('a stop elsewhere', stopElsewhere),
    (
      'a tunnel and a stop elsewhere',
      (c, app) async {
        await tunnelElsewhere(c, app);
        await stopElsewhere(c, app);
      },
    ),
    (
      'a tunnel elsewhere that ended without a stop',
      (c, app) async {
        await tunnelElsewhere(c, app);
        c.service.tunnel = c.service.protection = null;
        await c.announce(app, ServiceTunnelEvent.reconcile);
      },
    ),
  ];

  Future<(LinuxComputer, AppController)> refused(
    WidgetTester tester, {
    required bool killSwitch,
  }) async {
    final (c, app) = await open(tester, signedIn: true, killSwitch: killSwitch);
    c.server.onRequest = (request) {
      if (request == 'register') throw refusal(401, 'unauthorized');
    };
    await _run(tester, app.quickConnect);
    expect(app.profile, isNull);
    // The protection has to be released before the user can sign in.
    expect(app.vpnStatus == VpnStatus.blocked, killSwitch);
    expect(dialog, killSwitch ? findsNothing : findsOneWidget);
    return (c, app);
  }

  for (final (name, stop) in stops) {
    testWidgets('session refused under the kill switch, then $name: '
        'nothing connects after the sign-in', (tester) async {
      final (c, app) = await refused(tester, killSwitch: true);
      await _run(tester, () => stop(c, app));
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(await signInConnects(tester, c, app), isFalse);
    });
  }

  for (final stopped in [false, true]) {
    testWidgets('session refused without a kill switch, '
        'stopped elsewhere=$stopped', (tester) async {
      final (c, app) = await refused(tester, killSwitch: false);
      if (stopped) await _run(tester, () => stopElsewhere(c, app));
      expect(await signInConnects(tester, c, app), !stopped);
    });

    testWidgets('connection asked for without an account, '
        'stopped elsewhere=$stopped', (tester) async {
      final (c, app) = await open(tester, signedIn: false);
      await _run(tester, app.quickConnect);
      if (stopped) await _run(tester, () => stopElsewhere(c, app));
      expect(await signInConnects(tester, c, app), !stopped);
    });
  }

  testWidgets('a new request after the stop resumes', (tester) async {
    final (c, app) = await open(tester, signedIn: false);
    await _run(tester, app.quickConnect);
    await _run(tester, () => stopElsewhere(c, app));
    await _run(tester, app.quickConnect);
    expect(await signInConnects(tester, c, app), isTrue);
  });
}
