// SPDX-License-Identifier: MPL-2.0
// fuzevpnd stopped when the window opens, then started again (GUI-230):
// the account notice and the location card against a synthetic service.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/app_shell.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/core/windows_update_controller.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

/// fuzevpnd as seen through its socket: while it is not running, every
/// call is refused as DaemonChannel refuses it.
class _Fuzevpnd {
  _Fuzevpnd({this.down = false});

  bool down;

  void check() {
    if (down) {
      throw PlatformException(
        code: 'broker_unavailable',
        message: 'The FuzeVPN service is not running.',
      );
    }
  }
}

/// On Linux the saved session and every preference are kept by fuzevpnd.
class _Store extends fixtures.ProbeStore {
  _Store(this.service, {this.savedToken});

  final _Fuzevpnd service;
  final String? savedToken;

  @override
  Future<String?> token() async {
    service.check();
    return savedToken;
  }

  @override
  Future<RenewableSession?> renewableSession() async {
    service.check();
    return null;
  }

  @override
  Future<String?> selectedLocation() async {
    service.check();
    return fixtures.target.id;
  }

  @override
  Future<String?> vpnProtocol() async {
    service.check();
    return 'wireguard';
  }

  @override
  Future<String?> themeMode() async {
    service.check();
    return 'light';
  }

  @override
  Future<String?> appLanguage() async {
    service.check();
    return 'fr';
  }

  @override
  Future<SecuritySettings> securitySettings() async {
    service.check();
    return super.securitySettings();
  }

  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async {
    service.check();
    return SplitTunnelSettings.disabled;
  }

  @override
  Future<String?> autoConnectOnLaunch() async {
    service.check();
    return 'false';
  }

  @override
  Future<String?> windowsNotifications() async {
    service.check();
    return 'false';
  }

  @override
  Future<List<String>> favoriteLocationIds() async {
    service.check();
    return [];
  }

  @override
  Future<List<String>> recentLocationIds() async {
    service.check();
    return [];
  }

  @override
  Future<String?> currentDeviceId() async {
    service.check();
    return null;
  }
}

class _WireGuard extends fixtures.ProbeWireGuard {
  _WireGuard(this.service);

  final _Fuzevpnd service;

  @override
  Future<bool> isConnected() async {
    service.check();
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    service.check();
    return super.isNetworkProtectionActive();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    service.check();
    return super.networkProtectionStatus();
  }
}

class _OpenVpn extends fixtures.ProbeOpenVpn {
  _OpenVpn(this.service);

  final _Fuzevpnd service;

  @override
  Future<bool> isAvailable() async {
    service.check();
    return false;
  }

  @override
  Future<bool> isConnected() async {
    service.check();
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    service.check();
    return super.isNetworkProtectionActive();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    service.check();
    return super.networkProtectionStatus();
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _App extends AppController {
  _App({
    required _Fuzevpnd store,
    required _Fuzevpnd tunnel,
    String? savedToken,
    fixtures.ProbeApi? api,
  }) : super(
         api: api ?? fixtures.ProbeApi(),
         store: _Store(store, savedToken: savedToken),
         wireguard: _WireGuard(tunnel),
         openVpn: _OpenVpn(tunnel),
         window: fixtures.ProbeWindow(),
         updates: _NoUpdates(),
       );

  // The stored language is unreadable while fuzevpnd is down.
  Future<void> bootstrap() async {
    await super.initialize();
    language = AppLanguage.french;
  }

  @override
  Future<void> initialize() async {}

  @override
  Future<void> refreshStealthAvailability() async {}

  @override
  Future<void> refreshAmneziaWg() async {}
}

const _notice = ValueKey('saved-session-verification-notice');

Future<void> _pump(WidgetTester tester, _App app) async {
  tester.view.physicalSize = const Size(1280, 1000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  // The automatic retries are timers: a few frames, never pumpAndSettle.
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 50));
}

Future<void> _close(WidgetTester tester, _App app) async {
  await tester.pumpWidget(const SizedBox.shrink());
  app.dispose();
  await tester.pump();
  expect(tester.takeException(), isNull);
}

Future<void> _tap(WidgetTester tester, Finder button) async {
  await tester.ensureVisible(button);
  await tester.tap(button);
  for (var frame = 0; frame < 5; frame++) {
    await tester.pump(const Duration(milliseconds: 20));
  }
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  testWidgets('a stopped service is not shown as a retained saved session', (
    tester,
  ) async {
    // `sudo systemctl stop fuzevpnd`, no account signed in, then the window
    // opens: nothing says whether a session is saved.
    final service = _Fuzevpnd(down: true);
    final app = _App(store: service, tunnel: service);
    await app.bootstrap();
    await _pump(tester, app);

    expect(app.runtimeVerificationPending, isTrue);
    expect(find.text('État VPN inconnu'), findsWidgets);
    expect(find.byKey(_notice), findsNothing);
    expect(find.textContaining('Votre session est conservée.'), findsNothing);
    // The session is read again with the VPN state, once fuzevpnd answers:
    // no sign-in is asked for before.
    expect(find.byType(AlertDialog), findsNothing);
    await _close(tester, app);
  });

  testWidgets('the saved-session notice offers Try again while the VPN state '
      'is unknown, and the retry verifies both', (tester) async {
    // The session was read; the VPN state was not, so neither is verified.
    final store = _Fuzevpnd();
    final tunnel = _Fuzevpnd(down: true);
    final api = fixtures.ProbeApi();
    final app = _App(
      store: store,
      tunnel: tunnel,
      savedToken: 'synthetic-saved-session',
      api: api,
    );
    await app.bootstrap();
    await _pump(tester, app);
    expect(app.runtimeVerificationPending, isTrue);
    expect(app.savedSessionVerificationPending, isTrue);
    expect(api.meCalls, 0);

    final retry = find.descendant(
      of: find.byKey(_notice),
      matching: find.widgetWithText(OutlinedButton, 'Réessayer'),
    );
    expect(retry, findsOneWidget);
    expect(tester.widget<OutlinedButton>(retry).onPressed, isNotNull);

    tunnel.down = false;
    await _tap(tester, retry);
    expect(app.runtimeVerificationPending, isFalse);
    expect(app.profile, fixtures.account);
    expect(app.savedSessionVerificationPending, isFalse);
    expect(find.byKey(_notice), findsNothing);
    await _close(tester, app);
  });

  for (final (where, stopped) in [
    ('the account block', false),
    ('the account block', true),
    ('Devices', false),
    ('Devices', true),
  ]) {
    testWidgets('$where checks the VPN state, then the kept session, '
        'service stopped=$stopped', (tester) async {
      final tunnel = _Fuzevpnd(down: true);
      final api = fixtures.ProbeApi();
      final app = _App(
        store: stopped ? tunnel : _Fuzevpnd(),
        tunnel: tunnel,
        savedToken: 'synthetic-saved-session',
        api: api,
      );
      await app.bootstrap();
      if (where == 'Devices') app.selectSection(AppSection.devices);
      await _pump(tester, app);
      expect(app.runtimeVerificationPending, isTrue);
      expect(app.savedSessionVerificationPending, isTrue);

      final retry = where == 'Devices'
          ? find
                .descendant(
                  of: find.byType(DevicesPage),
                  matching: find.widgetWithText(OutlinedButton, 'Réessayer'),
                )
                .last
          : find
                .ancestor(
                  of: find.text('Vérification du compte'),
                  matching: find.byType(InkWell),
                )
                .first;
      expect(find.widgetWithText(OutlinedButton, 'Se connecter'), findsNothing);
      tunnel.down = false;
      await _tap(tester, retry);
      expect(app.runtimeVerificationPending, isFalse);
      expect(app.savedSessionVerificationPending, isFalse);
      expect(app.profile, fixtures.account);
      expect(api.meCalls, 1);
      expect(find.byType(AlertDialog), findsNothing);
      await _close(tester, app);
    });
  }

  testWidgets('the locations are read again once the service answers', (
    tester,
  ) async {
    final service = _Fuzevpnd(down: true);
    final app = _App(store: service, tunnel: service);
    await app.bootstrap();
    await _pump(tester, app);
    expect(find.text('Aucun emplacement disponible'), findsOneWidget);
    expect(app.protocolSelectionPending, isTrue);

    // `sudo systemctl enable --now fuzevpnd`, then Try again.
    service.down = false;
    await _tap(tester, find.byKey(const ValueKey('connection-primary-action')));

    expect(app.runtimeVerificationPending, isFalse);
    expect(app.savedSessionVerificationPending, isFalse);
    expect(app.locations, [fixtures.source, fixtures.target]);
    expect(app.selectedLocation, fixtures.target);
    expect(find.text('Aucun emplacement disponible'), findsNothing);
    expect(find.text(fixtures.target.displayName), findsWidgets);
    // The stored protocol, unreadable before, applies again as well.
    expect(app.protocolSelectionPending, isFalse);
    expect(app.protocolPreference, VpnProtocolPreference.wireGuard);
    await _close(tester, app);
  });
}
