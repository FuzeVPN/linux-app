// SPDX-License-Identifier: MPL-2.0
// Linux UI actions against synthetic accounts, tunnels and window events.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/app_exit.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixture;

class _Api extends fixture.ProbeApi {
  bool expired = false;

  @override
  Future<Subscription> subscription(String token) async {
    throw ApiException(
      statusCode: expired ? 401 : 503,
      errorCode: expired ? 'unauthorized' : 'unavailable',
    );
  }
}

class _Store extends fixture.ProbeStore {
  @override
  Future<void> saveVpnProtocol(String value) async {}
}

class _SignedOut extends fixture.ProbeStore {
  final ready = Completer<void>();

  @override
  Future<String?> token() async {
    await ready.future;
    return null;
  }
}

class _App extends AppController {
  _App({bool loggedIn = true, _Api? api})
    : super(
        api: api ?? _Api(),
        store: _Store(),
        wireguard: fixture.ProbeWireGuard(),
        openVpn: fixture.ProbeOpenVpn(),
        window: fixture.ProbeWindow(),
      ) {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    if (loggedIn) profile = fixture.account;
    locations = [fixture.source];
    selectedLocation = fixture.source;
  }

  final _signedIn = Completer<bool>();
  final actions = <String>[];
  bool pending = false;

  @override
  Future<void> initialize() async {}
  @override
  Future<void> refreshStealthAvailability() async {}
  @override
  Future<void> refreshAmneziaWg() async {}
  @override
  Future<void> quickConnect() async => actions.add('connect');
  @override
  Future<void> disconnectVpn() async => actions.add('disconnect');
  @override
  bool get savedSessionVerificationPending => pending;
  @override
  Future<void> retrySavedSessionVerification() async => actions.add('retry');
  @override
  Future<void> signOut() async => actions.add('signOut');
  @override
  Future<DeviceRevocationResult> revokeDevice(VpnDevice device) async {
    actions.add(device.deviceId);
    return DeviceRevocationResult.revoked;
  }

  @override
  Future<bool> signInWithBrowser() {
    browserSignInStatus = BrowserSignInStatus.waitingForBrowser;
    notifyListeners();
    return _signedIn.future;
  }

  @override
  Future<bool> signIn({required String email, required String password}) =>
      _signedIn.future;

  void finish() {
    browserSignInStatus = BrowserSignInStatus.idle;
    profile = fixture.account;
    _signedIn.complete(true);
    notifyListeners();
  }

  void showConnected(bool connected) {
    vpnStatus = connected ? VpnStatus.connected : VpnStatus.disconnected;
    activeProtocol = connected ? VpnProtocol.openVpn : null;
    notifyListeners();
  }
}

const _wide = Size(1280, 900);
const _narrow = Size(980, 760);

Future<void> _mount(WidgetTester tester, _App app, [Size size = _wide]) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(app.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
}

Future<void> _press(WidgetTester tester, Finder button) async {
  await tester.ensureVisible(button);
  await tester.tap(button);
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 300));
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  for (final connected in [true, false]) {
    for (final redraw in [false, true]) {
      testWidgets('ignore stale gesture connected=$connected redraw=$redraw', (
        tester,
      ) async {
        final app = _App()..showConnected(connected);
        await _mount(tester, app);
        final primary = find.byKey(const ValueKey('connection-primary-action'));
        final gesture = await tester.startGesture(tester.getCenter(primary));
        app.showConnected(!connected);
        if (redraw) await tester.pump();
        await gesture.up();
        await tester.pumpAndSettle();
        expect(app.actions, isEmpty);
        await _press(tester, primary);
        expect(app.actions, [connected ? 'connect' : 'disconnect']);
      });
    }

    testWidgets('saved account can retry while connected=$connected', (
      tester,
    ) async {
      final app = _App(loggedIn: false)
        ..pending = true
        ..showConnected(connected);
      await _mount(tester, app);
      final banner = find.byKey(
        const ValueKey('saved-session-verification-notice'),
      );
      final retry = find.descendant(
        of: banner,
        matching: find.widgetWithText(OutlinedButton, 'Réessayer'),
      );
      await _press(tester, retry);
      await _press(tester, find.byTooltip('Mon compte'));
      expect(app.actions, ['retry', 'retry']);
    });

    testWidgets(
      'account expiration does not command VPN connected=$connected',
      (tester) async {
        final app = _App(api: _Api()..expired = true);
        await _mount(tester, app);
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        expect(app.profile, isNull);
        await _press(tester, find.widgetWithText(FilledButton, 'Se connecter'));
        if (connected) app.showConnected(true);
        app.finish();
        await tester.pumpAndSettle();
        expect(app.actions, isEmpty);
      },
    );

    testWidgets(
      'explicit request resumes only while idle connected=$connected',
      (tester) async {
        final app = _App(loggedIn: false);
        await _mount(tester, app);
        final button = tester.widget<FilledButton>(
          find.byKey(
            const ValueKey('connection-primary-action'),
            skipOffstage: false,
          ),
        );
        button.onPressed!();
        await _press(tester, find.widgetWithText(FilledButton, 'Se connecter'));
        if (connected) app.showConnected(true);
        app.finish();
        await tester.pumpAndSettle();
        expect(app.actions, connected ? isEmpty : ['connect']);
      },
    );
  }

  testWidgets('a newer connection and stop supersede the pending sign-in', (
    tester,
  ) async {
    final app = _App(loggedIn: false);
    await _mount(tester, app);
    final button = tester.widget<FilledButton>(
      find.byKey(
        const ValueKey('connection-primary-action'),
        skipOffstage: false,
      ),
    );
    button.onPressed!();
    await _press(tester, find.widgetWithText(FilledButton, 'Se connecter'));
    app.showConnected(true);
    app.showConnected(false);
    app.finish();
    await tester.pumpAndSettle();
    expect(app.actions, isEmpty);
  });

  testWidgets('a new tunnel makes sign-in optional without losing input', (
    tester,
  ) async {
    final app = _App(loggedIn: false);
    await _mount(tester, app);
    final login = find.byKey(const ValueKey('sign-in-browser'));
    final email = find
        .descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(TextField),
        )
        .first;
    await tester.enterText(email, 'test@example.invalid');
    for (final connected in [true, false, true]) {
      app.showConnected(connected);
      await tester.pumpAndSettle();
      expect(
        tester.widget<TextField>(email).controller!.text,
        'test@example.invalid',
      );
      expect(find.text('Annuler'), connected ? findsOneWidget : findsNothing);
      if (!connected) {
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(login, findsOneWidget);
      }
    }
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(login, findsNothing);
    expect(
      find.byKey(const ValueKey('connection-primary-action')).hitTestable(),
      findsOneWidget,
    );
    expect(app.actions, isEmpty);
  });

  for (final startup in [true, false]) {
    for (final cancel in [true, false]) {
      testWidgets('quit stays above sign-in startup=$startup cancel=$cancel', (
        tester,
      ) async {
        tester.view.physicalSize = _wide;
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.view.resetPhysicalSize);
        const channel = MethodChannel('fuzevpn/window');
        var quits = 0;
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'quit') quits++;
          return null;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        final store = _SignedOut();
        if (!startup) store.ready.complete();
        final app = fixture.makeController(
          store: store,
          wg: fixture.ProbeWireGuard()..protectionActive = !startup,
        );
        try {
          final key = GlobalKey<NavigatorState>();
          await tester.pumpWidget(
            FuzeVpnApp(controller: app, navigatorKey: key),
          );
          await tester.pump(const Duration(milliseconds: 500));
          expect(app.isInitialized, !startup);
          unawaited(requestAppExit(key.currentContext!, app));
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 300));
          if (startup) {
            store.ready.complete();
          } else {
            expect(app.vpnStatus, VpnStatus.blocked);
            await tester.tap(find.byKey(const ValueKey('exit-disconnect')));
          }
          await tester.pumpAndSettle();
          expect(app.isInitialized, isTrue);
          expect(app.vpnStatus, VpnStatus.disconnected);
          // A second native close request must not stack another dialog.
          unawaited(requestAppExit(key.currentContext!, app));
          await tester.pumpAndSettle();
          final quit = find.byKey(const ValueKey('exit-quit'));
          final login = find.byKey(const ValueKey('sign-in-browser'));
          expect(quit.hitTestable(), findsOneWidget);
          expect(login, findsNothing);
          expect(find.byType(AlertDialog), findsOneWidget);
          await tester.tap(cancel ? find.text('Annuler') : quit);
          await tester.pumpAndSettle();
          expect(quit, findsNothing);
          expect(login.hitTestable(), cancel ? findsOneWidget : findsNothing);
          expect(quits, cancel ? 0 : 1);
        } finally {
          await tester.pumpWidget(const SizedBox.shrink());
          app.dispose();
        }
      });
    }
  }

  for (final browser in [true, false]) {
    testWidgets('sign-in under quit confirmation browser=$browser', (
      tester,
    ) async {
      final app = _App(loggedIn: false);
      const channel = MethodChannel('fuzevpn/window');
      var quitCalls = 0;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
            if (call.method == 'quit') quitCalls++;
            return null;
          });
      await _mount(tester, app);
      await _press(
        tester,
        browser
            ? find.byKey(const ValueKey('sign-in-browser'))
            : find.widgetWithText(FilledButton, 'Se connecter'),
      );
      unawaited(requestAppExit(tester.element(find.byType(Navigator)), app));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      final quit = find.byKey(const ValueKey('exit-quit'));
      expect(quit, findsOneWidget);
      app.finish();
      await tester.pumpAndSettle();
      expect(quitCalls, 0);
      expect(find.byType(AlertDialog), findsOneWidget);
      await _press(tester, quit);
      expect(quitCalls, 1);
    });
  }

  for (final size in [_wide, _narrow]) {
    final other = size == _wide ? _narrow : _wide;
    for (final signOut in [true, false]) {
      testWidgets('account action across resize $size signOut=$signOut', (
        tester,
      ) async {
        final app = _App();
        await _mount(tester, app, size);
        await _press(tester, find.byTooltip('Mon compte'));
        tester.view.physicalSize = other;
        await tester.pumpAndSettle();
        await _press(
          tester,
          signOut
              ? find.widgetWithText(FilledButton, 'Se déconnecter du compte')
              : find.widgetWithText(TextButton, 'Quitter FuzeVPN'),
        );
        if (signOut) {
          expect(app.actions, ['signOut']);
        } else {
          expect(find.text('Quitter FuzeVPN ?'), findsOneWidget);
        }
      });
    }
    for (final obsolete in ['none', 'device', 'account', 'role']) {
      testWidgets(
        'device confirmation across resize $size obsolete=$obsolete',
        (tester) async {
          final app = _App()
            ..section = AppSection.devices
            ..devices = [fixture.device];
          await _mount(tester, app, size);
          await _press(
            tester,
            find.byKey(ValueKey('device-remove-${fixture.device.deviceId}')),
          );
          tester.view.physicalSize = other;
          switch (obsolete) {
            case 'device':
              app.devices = [];
            case 'account':
              app.profile = const UserProfile(
                userId: 'other',
                firstName: 'Other',
                email: 'other@example.invalid',
                emailVerified: true,
              );
            case 'role':
              app.currentDeviceId = fixture.device.deviceId;
          }
          await tester.pumpAndSettle();
          await _press(tester, find.widgetWithText(FilledButton, 'Retirer'));
          expect(
            app.actions,
            obsolete == 'none' ? [fixture.device.deviceId] : isEmpty,
          );
        },
      );
    }

    testWidgets('settings shortcut and category across resize $size', (
      tester,
    ) async {
      final app = _App();
      await _mount(tester, app, size);
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.comma);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await tester.pumpAndSettle();
      expect(app.section, AppSection.settings);
      final choice = find.byKey(const ValueKey('settings-category-connection'));
      await _press(tester, choice);
      expect(tester.widget<ChoiceChip>(choice).selected, isTrue);
      tester.view.physicalSize = other;
      await tester.pumpAndSettle();
      expect(tester.widget<ChoiceChip>(choice).selected, isTrue);
    });
  }

  testWidgets('protocol summary follows preference until connected', (
    tester,
  ) async {
    final app = _App();
    await _mount(tester, app);
    for (final (mode, label) in [
      (VpnProtocolPreference.wireGuard, 'WireGuard'),
      (VpnProtocolPreference.openVpn, 'OpenVPN'),
      (VpnProtocolPreference.stealth, 'Stealth'),
      (VpnProtocolPreference.amneziaWg, 'AmneziaWG'),
      (VpnProtocolPreference.automatic, 'Automatique'),
    ]) {
      await app.setProtocolPreference(mode);
      await tester.pumpAndSettle();
      expect(app.protocolPreference, mode);
      expect(find.text('Protocole VPN : $label'), findsOneWidget);
    }
    app.showConnected(true);
    await tester.pumpAndSettle();
    expect(find.text('Protocole VPN : OpenVPN'), findsOneWidget);
  });
}
