// SPDX-License-Identifier: MPL-2.0
// Tray actions and desktop notifications exercise the real controller and
// method-channel menu IDs. All service, API and desktop responses are local.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/tray_controller.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as fix;

class _Window extends fix.ProbeWindow {
  ServiceTunnelEventHandler? event;
  final alerts = <String>[];
  final ready = <bool>[];
  Completer<void>? holdShow;
  Completer<void>? holdStartup;

  @override
  Future<bool> isLaunchAtStartupEnabled() async {
    await holdStartup?.future;
    return false;
  }

  @override
  Future<void> show() async {
    await holdShow?.future;
    await super.show();
  }

  @override
  Future<void> setTrayAvailable(bool value) async => ready.add(value);

  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async {
    alerts.add('$title / $message');
    await super.showNotification(title: title, message: message);
  }

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    event = handler;
  }
}

class _Api extends fix.ProbeApi {
  Completer<void>? holdProfile;
  Completer<void>? holdLocations;

  @override
  Future<List<Location>> locations() async {
    await holdLocations?.future;
    return super.locations();
  }

  @override
  Future<UserProfile> me(String token) async {
    final account = await super.me(token);
    await holdProfile?.future;
    return account;
  }
}

class _Status extends fix.ProbeWireGuard {
  bool failStatus = false;
  bool transient = false;

  @override
  Future<bool> isConnected() async {
    if (failStatus || transient) {
      transient = false;
      throw PlatformException(code: 'broker_unavailable');
    }
    return super.isConnected();
  }
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = null);
  const menuChannel = MethodChannel('tray_manager');
  const windowChannel = MethodChannel('fuzevpn/window');
  const system = MethodChannel('com.fuzevpn/linux_system');
  late _Window window;
  late _Status wg;
  late _Api api;
  late AppController app;
  late TrayController icon;
  late Map<String, dynamic> connection;

  void scenario(
    String name,
    Future<void> Function(WidgetTester) body, {
    bool noTray = false,
    bool offline = false,
    bool showFails = false,
    bool initiallyConnected = false,
  }) {
    testWidgets(name, (tester) async {
      final messenger = tester.binding.defaultBinaryMessenger;
      wg = _Status()
        ..connected = initiallyConnected
        ..protectionActive = initiallyConnected;
      api = _Api()..offline = offline;
      window = _Window();
      connection = {};
      if (offline) {
        messenger.setMockMethodCallHandler(
          system,
          (call) async => <String, Object>{'state': 'offline'},
        );
      }
      messenger.setMockMethodCallHandler(windowChannel, (call) async {
        if (showFails && call.method == 'show') {
          throw PlatformException(code: 'failed');
        }
        return null;
      });
      messenger.setMockMethodCallHandler(menuChannel, (call) async {
        if (call.method == 'setIcon' && noTray) throw MissingPluginException();
        if (call.method == 'setContextMenu') {
          final items = call.arguments['menu']['items'] as List;
          connection = Map<String, dynamic>.from(
            items.firstWhere((e) => e['key'] == 'connection') as Map,
          );
        }
        return null;
      });
      app = fix.makeController(api: api, window: window, wg: wg);
      icon = TrayController(app, window: window);
      try {
        await icon.initialize();
        await app.initialize();
        app.windowsNotificationsEnabled = true;
        await tester.pump();
        expect(window.alerts, isEmpty);
        await body(tester);
      } finally {
        icon.dispose();
        app.dispose();
        for (final channel in [menuChannel, windowChannel, system]) {
          messenger.setMockMethodCallHandler(channel, null);
        }
      }
    });
  }

  Future<void> click(WidgetTester tester) async {
    const codec = StandardMethodCodec();
    final answered = Completer<void>();
    tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      menuChannel.name,
      codec.encodeMethodCall(
        MethodCall('onTrayMenuItemClick', {'id': connection['id']}),
      ),
      (_) => answered.complete(),
    );
    await answered.future;
    await tester.pump();
  }

  Future<void> external(WidgetTester tester, bool connected) async {
    wg.connected = wg.protectionActive = connected;
    await window.event!(
      connected
          ? ServiceTunnelEvent.connectedElsewhere
          : ServiceTunnelEvent.disconnectedElsewhere,
      [DateTime.now().add(const Duration(seconds: 1))],
    );
    await tester.pump();
    expect(
      app.vpnStatus,
      connected ? VpnStatus.connected : VpnStatus.disconnected,
    );
  }

  for (final stop in [false, true]) {
    for (final changes in [0, 1, 2]) {
      scenario(
        'A delayed tray click respects newer actions, stop=$stop, changes=$changes',
        (tester) async {
          expect(
            connection['label'],
            stop ? 'Déconnecter' : 'Connexion rapide',
          );
          window.holdShow = Completer<void>();
          await click(tester);
          expect((wg.connectCalls, wg.disconnectCalls), (0, 0));
          if (changes >= 1) await external(tester, !stop);
          if (changes == 2) await external(tester, stop);
          window.holdShow!.complete();
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 500));
          expect(
            (wg.connectCalls, wg.disconnectCalls),
            changes != 0
                ? (0, 0)
                : stop
                ? (0, 1)
                : (1, 0),
          );
        },
        initiallyConnected: stop,
      );
    }
  }

  scenario('A failed presentation does not lose a valid click', (tester) async {
    await click(tester);
    expect(wg.connectCalls, 1);
  }, showFails: true);

  scenario('A disposed menu cannot send a delayed command', (tester) async {
    window.holdShow = Completer<void>();
    await click(tester);
    icon.dispose();
    window.holdShow!.complete();
    await tester.pump();
    expect(wg.connectCalls, 0);
  });

  scenario(
    'A delayed tray stop cannot stop a later local connection',
    (tester) async {
      window.holdShow = Completer<void>();
      await click(tester);
      await app.disconnectVpn();
      await app.quickConnect();
      expect(wg.connected, isTrue);
      final stops = wg.disconnectCalls;
      window.holdShow!.complete();
      await tester.pump();
      expect(wg.disconnectCalls, stops);
      expect(wg.connected, isTrue);
    },
    initiallyConnected: true,
  );

  scenario('An account retry validates once without starting the VPN', (
    tester,
  ) async {
    for (var i = 0; i < 12; i++) {
      await tester.pump(const Duration(seconds: 1));
    }
    expect(app.savedSessionVerificationPending, isTrue);
    expect(connection['label'], 'Réessayer');
    expect(connection['disabled'], isFalse);
    api.offline = false;
    api.holdProfile = Completer<void>();
    final before = api.meCalls;
    await click(tester);
    expect(api.meCalls, before + 1);
    expect(connection['disabled'], isTrue);
    api.holdLocations = Completer<void>();
    api.holdProfile!.complete();
    await tester.pump();
    expect(app.savedSessionVerificationPending, isFalse);
    expect(app.isVerifyingSavedSession, isTrue);
    expect(connection['disabled'], isTrue);
    api.holdLocations!.complete();
    await tester.pump();
    expect(app.isVerifyingSavedSession, isFalse);
    expect(api.meCalls, before + 1);
    expect(connection['label'], 'Connexion rapide');
    expect(wg.connectCalls, 0);
  }, offline: true);

  scenario(
    'Stopping the live tunnel takes priority over an account retry',
    (tester) async {
      expect(app.savedSessionVerificationPending, isTrue);
      expect(connection['label'], 'Déconnecter');
    },
    offline: true,
    initiallyConnected: true,
  );

  scenario('A failed stop reports the active tunnel, not a new connection', (
    tester,
  ) async {
    await app.quickConnect();
    expect(wg.connected, isTrue);
    expect(window.alerts.single, startsWith('VPN connecté'));
    window.alerts.clear();
    wg.failDisconnect = true;
    var done = false;
    final stop = app.disconnectVpn().whenComplete(() => done = true);
    for (var i = 0; i < 200 && !done; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(done, isTrue);
    await stop;
    expect(app.vpnStatus, VpnStatus.connected);
    expect(window.alerts.single, contains('toujours actif'));
  });

  for (final lost in [false, true]) {
    scenario(
      'Only a confirmed loss after failed reads is announced, lost=$lost',
      (tester) async {
        await app.quickConnect();
        window.alerts.clear();
        wg.failStatus = true;
        for (var i = 0; i < 4; i++) {
          await app.checkTunnelHealthNow();
        }
        expect(app.vpnStatus, VpnStatus.error);
        expect(window.alerts.single, startsWith('État VPN inconnu'));
        wg.failStatus = false;
        if (lost) wg.connected = wg.protectionActive = false;
        await app.checkTunnelHealthNow();
        if (lost) await app.checkTunnelHealthNow();
        expect(
          app.vpnStatus,
          lost ? VpnStatus.disconnected : VpnStatus.connected,
        );
        expect(window.alerts.length, lost ? 2 : 1);
        if (lost) expect(window.alerts.last, startsWith('VPN déconnecté'));
      },
    );
  }

  for (final transient in [false, true]) {
    scenario('Explicit external stop stays silent, transient=$transient', (
      tester,
    ) async {
      await app.quickConnect();
      expect(wg.connected, isTrue);
      window.alerts.clear();
      wg.transient = transient;
      await external(tester, false);
      expect(window.alerts, isEmpty);
    });
  }

  for (final enabled in [false, true]) {
    scenario('Desktop notifications without an icon, enabled=$enabled', (
      tester,
    ) async {
      expect(window.ready, [false]);
      app.windowsNotificationsEnabled = enabled;
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(window.alerts.length, enabled ? 1 : 0);
    }, noTray: true);
  }

  scenario('The notification service can refuse a request independently', (
    tester,
  ) async {
    var attempts = 0;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      windowChannel,
      (call) async {
        if (call.method == 'showNotification') {
          attempts++;
          throw PlatformException(code: 'refused');
        }
        return null;
      },
    );
    await app.quickConnect();
    await tester.pump();
    expect(attempts, 1);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(connection['label'], 'Déconnecter');
    expect(window.ready.last, isTrue);
  });

  scenario('Losing the tray after startup keeps alerts active', (tester) async {
    icon.onTrayIconUnavailable();
    await app.quickConnect();
    expect(window.ready.last, isFalse);
    expect(window.alerts.single, startsWith('VPN connecté'));
  });

  testWidgets('A stalled XDG read does not block status or startup', (
    tester,
  ) async {
    final slow = _Window()..holdStartup = Completer<void>();
    final controller = fix.makeController(window: slow);
    final loading = controller.initialize();
    try {
      await tester.pump();
      await tester.pump(const Duration(minutes: 3));
      expect(controller.isInitialized, isTrue);
      expect(slow.listener, isNotNull);
      expect(slow.event, isNotNull);
    } finally {
      slow.holdStartup!.complete();
      await loading;
      controller.dispose();
    }
  });

  for (final transient in [false, true]) {
    testWidgets(
      'Shared daemon stop and protection retry, transient=$transient',
      (tester) async {
        final window = _Window();
        final messenger = tester.binding.defaultBinaryMessenger;
        const wireGuard = MethodChannel('com.fuzevpn/windows_wireguard');
        const openVpn = MethodChannel('com.fuzevpn/windows_openvpn');
        var connected = true;
        var lost = 0;
        messenger.setMockMethodCallHandler(windowChannel, (call) async => null);
        messenger.setMockMethodCallHandler(menuChannel, (call) async => null);
        messenger.setMockMethodCallHandler(system, (call) async {
          if (call.method == 'status') {
            return {
              'tunnel': connected
                  ? {'protocol': 'wireguard', 'connected': true}
                  : null,
            };
          }
          return <String, Object>{};
        });
        for (final channel in [wireGuard, openVpn]) {
          messenger.setMockMethodCallHandler(channel, (call) async {
            final up = connected && channel == wireGuard;
            if (channel == wireGuard &&
                lost > 0 &&
                [
                  'isNetworkProtectionActive',
                  'networkProtectionStatus',
                ].contains(call.method)) {
              lost--;
              throw PlatformException(code: 'broker_unavailable');
            }
            return switch (call.method) {
              'isAvailable' => true,
              'isConnected' || 'isNetworkProtectionActive' => up,
              'networkProtectionStatus' => {
                'active': up,
                'killSwitch': true,
                'phase': up ? 'tunnel' : 'inactive',
              },
              _ => null,
            };
          });
        }
        final app = AppController(
          api: fix.ProbeApi(),
          store: fix.ProbeStore(),
          window: window,
        );
        final icon = TrayController(app, window: window);
        try {
          await icon.initialize();
          await app.initialize();
          expect(app.vpnStatus, VpnStatus.connected);
          app.windowsNotificationsEnabled = true;
          connected = false;
          lost = transient ? 2 : 0;
          await window.event!(ServiceTunnelEvent.disconnectedElsewhere, [
            DateTime.now(),
          ]);
          expect(lost, 0);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(window.alerts, isEmpty);
        } finally {
          icon.dispose();
          app.dispose();
          for (final channel in [
            wireGuard,
            openVpn,
            system,
            windowChannel,
            menuChannel,
          ]) {
            messenger.setMockMethodCallHandler(channel, null);
          }
        }
      },
    );
  }
}
