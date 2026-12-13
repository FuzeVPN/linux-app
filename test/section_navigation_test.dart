// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/traffic_statistics.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixture;
import 'support/location_scroll.dart';

class _Events extends fixture.ProbeWindow {
  ServiceTunnelEventHandler? _events;
  DateTime Function()? _clock;

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    _events = handler;
    _clock = clock;
  }

  Future<void> announce(ServiceTunnelEvent event) =>
      _events!(event, [_clock!()]);
}

class _WireGuard extends fixture.ProbeWireGuard {
  final reads = <Completer<TrafficStatistics?>>[];

  @override
  Future<TrafficStatistics?> trafficStatistics() {
    final request = Completer<TrafficStatistics?>();
    reads.add(request);
    return request.future;
  }
}

class _OpenVpn extends fixture.ProbeOpenVpn {
  int suspensions = 0;

  @override
  Future<void> suspendForMigration() async {
    suspensions++;
    connected = false;
  }

  @override
  Future<TrafficStatistics?> trafficStatistics() async => null;
}

class _Fixture {
  final wg = _WireGuard();
  final ovpn = _OpenVpn();
  final events = _Events();
  late final app = AppController(
    wireguard: wg,
    openVpn: ovpn,
    store: fixture.ProbeStore(),
    api: fixture.ProbeApi(),
    window: events,
  );

  Future<void> mount(WidgetTester tester, {bool connected = true}) async {
    wg.connected = wg.protectionActive = connected;
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(
      app.vpnStatus,
      connected ? VpnStatus.connected : VpnStatus.disconnected,
    );
  }

  Future<void> replace(WidgetTester tester, String change) async {
    if (change == 'unchanged') return;
    if (change == 'account' || change == 'target') {
      if (change == 'account') {
        app.profile = const UserProfile(
          userId: 'other',
          firstName: 'Other',
          email: 'other@example.invalid',
          emailVerified: true,
        );
      } else {
        app.pendingTargetLocation = fixture.source;
      }
      app.selectSection(AppSection.locations);
      return;
    }
    wg.connected = wg.protectionActive = false;
    await events.announce(ServiceTunnelEvent.disconnectedElsewhere);
    await tester.pump();
    expect(app.vpnStatus, VpnStatus.disconnected);
    if (change == 'stop') return;
    if (change == 'OpenVPN') {
      ovpn.connected = ovpn.protectionActive = true;
    } else {
      wg.connected = wg.protectionActive = true;
    }
    await events.announce(ServiceTunnelEvent.connectedElsewhere);
    await tester.pump();
    expect(
      app.activeProtocol,
      change == 'OpenVPN' ? VpnProtocol.openVpn : VpnProtocol.wireGuard,
    );
  }
}

Finder _key(String name) => find.byKey(ValueKey(name));

Future<void> _shortcut(WidgetTester tester, LogicalKeyboardKey key) async {
  await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
  await tester.sendKeyEvent(key);
  await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
  await tester.pump();
}

bool _focused(Finder finder) {
  final element = finder.evaluate().single;
  final current = FocusManager.instance.primaryFocus?.context;
  var found = element == current;
  current?.visitAncestorElements((ancestor) {
    if (ancestor == element) found = true;
    return !found;
  });
  return found;
}

void _testWindow(
  String name,
  Future<void> Function(WidgetTester, _Fixture) run, {
  bool connected = true,
}) {
  testWidgets(name, (tester) async {
    final f = _Fixture();
    try {
      await f.mount(tester, connected: connected);
      await run(tester, f);
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      f.app.dispose();
    }
  });
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = null);

  for (final connected in [true, false]) {
    for (final delay in [0, 140, 250]) {
      _testWindow(
        'leaving Connection ignores Enter and Space at ${delay}ms, connected=$connected',
        (tester, f) async {
          final primary = _key('connection-primary-action');
          for (var i = 0; i < 30 && !_focused(primary); i++) {
            await tester.sendKeyEvent(LogicalKeyboardKey.tab);
            await tester.pumpAndSettle();
          }
          expect(_focused(primary), isTrue);
          await _shortcut(tester, LogicalKeyboardKey.comma);
          await tester.pump(Duration(milliseconds: delay));
          expect(f.app.section, AppSection.settings);
          expect(primary.hitTestable(), findsNothing);
          if (primary.evaluate().isNotEmpty) expect(_focused(primary), isFalse);
          await tester.sendKeyEvent(LogicalKeyboardKey.enter);
          await tester.sendKeyEvent(LogicalKeyboardKey.space);
          await tester.pumpAndSettle();
          expect((f.wg.connectCalls, f.wg.disconnectCalls), (0, 0));
          expect(f.app.section, AppSection.settings);
        },
        connected: connected,
      );
    }
  }

  _testWindow('Ctrl+F focuses search both on entry and on the same page', (
    tester,
    f,
  ) async {
    final search = _key('location-search');
    bool editing() => tester.widget<TextField>(search).focusNode!.hasFocus;
    for (final query in ['Tar', 'Target']) {
      await _shortcut(tester, LogicalKeyboardKey.keyF);
      await tester.pumpAndSettle();
      expect(editing(), isTrue);
      tester.testTextInput.enterText(query);
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(search).controller!.text, query);
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pumpAndSettle();
      expect(editing(), isFalse);
    }
    await _shortcut(tester, LogicalKeyboardKey.comma);
    await tester.pumpAndSettle();
    await _shortcut(tester, LogicalKeyboardKey.digit2);
    await tester.pumpAndSettle();
    expect(editing(), isFalse);
  });

  for (final change in ['unchanged', 'OpenVPN', 'WireGuard']) {
    _testWindow('a late sample belongs only to its original tunnel, $change', (
      tester,
      f,
    ) async {
      await tester.pump(const Duration(seconds: 1));
      final first = f.wg.reads.single;
      await f.replace(tester, change);
      first.complete(const TrafficStatistics(received: 123, sent: 456));
      await tester.pump();
      await tester.pump();
      final received = _key('connection-traffic-received');
      expect(received, change == 'unchanged' ? findsOneWidget : findsNothing);
      if (change == 'WireGuard') {
        await tester.pump(const Duration(seconds: 1));
        expect(f.wg.reads, hasLength(2));
        f.wg.reads.last.complete(
          const TrafficStatistics(received: 13, sent: 14),
        );
        await tester.pump();
        await tester.pump();
        expect(received, findsOneWidget);
        await f.replace(tester, 'WireGuard');
        expect(received, findsNothing);
      }
    });
  }

  for (final change in [
    'unchanged',
    'stop',
    'OpenVPN',
    'WireGuard',
    'account',
    'target',
  ]) {
    _testWindow(
      'confirmation identifies the original tunnel and target, $change',
      (tester, f) async {
        await _shortcut(tester, LogicalKeyboardKey.digit2);
        await tester.pumpAndSettle();
        await tester.enterText(_key('location-search'), 'Target');
        await tester.pumpAndSettle();
        final row = _key('location-server-target');
        await revealLocation(tester, row);
        await tester.tap(row);
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Target'),
          ),
          findsOneWidget,
        );
        final confirm = find.widgetWithText(FilledButton, 'Changer de serveur');
        expect(tester.widget<FilledButton>(confirm).onPressed, isNotNull);
        await f.replace(tester, change);
        await tester.pumpAndSettle();
        final valid = change == 'unchanged';
        expect(
          tester.widget<FilledButton>(confirm).onPressed,
          valid ? isNotNull : isNull,
        );
        await tester.tap(confirm);
        await tester.pumpAndSettle();
        expect(f.wg.connectCalls, valid ? 1 : 0);
        expect(f.wg.suspendCalls, valid ? 1 : 0);
        expect(f.ovpn.suspensions, 0);
      },
    );
  }
}
