// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixture;
import 'support/linux_opening.dart';

class _Api extends fixture.ProbeApi {
  final reply = Completer<void>();
  int attempts = 0;
  int rotations = 0;

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async {
    rotations++;
    throw const SocketException('network changed');
  }

  @override
  Future<void> logout(String refreshToken) {
    attempts++;
    return reply.future;
  }
}

class _Store extends fixture.ProbeStore {
  static RenewableSession saved(DateTime expiresAt) => RenewableSession(
    tokens: SessionTokens(
      accessToken: 'a' * 43,
      expiresAt: expiresAt,
      refreshToken: 'fr1.00000000-0000-4000-8000-000000000000.1.${'r' * 43}',
      refreshExpiresAt: DateTime.utc(2100),
    ),
  );
  RenewableSession? session = saved(DateTime.utc(2099));
  String? binding = fixture.device.deviceId;
  final profiles = {'wireguard', 'amneziawg', 'stealth'};
  @override
  Future<String?> token() async => session?.accessToken;
  @override
  Future<RenewableSession?> renewableSession() async => session;
  @override
  Future<void> clearToken() async => session = null;
  @override
  Future<String?> currentDeviceId() async => binding;
  @override
  Future<void> clearCurrentDeviceId() async => binding = null;
  @override
  Future<void> clearWireGuardProfile() async => profiles.remove('wireguard');
  @override
  Future<void> clearAmneziaWgProfile() async => profiles.remove('amneziawg');
  @override
  Future<void> clearStealthCache() async => profiles.remove('stealth');
}

class _Service {
  _Service(this.connected);
  bool connected;
  bool bootEnabled = true;
  int stops = 0;
  final stop = Completer<void>();

  void install(WidgetTester tester) {
    const system = MethodChannel('com.fuzevpn/linux_system');
    const wg = MethodChannel('com.fuzevpn/windows_wireguard');
    const ovpn = MethodChannel('com.fuzevpn/windows_openvpn');
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(system, (call) async {
      if (call.method == 'forgetAccount') bootEnabled = false;
      if (call.method != 'status') return null;
      return {
        'tunnel': connected
            ? {
                'connected': true,
                'protocol': 'wireguard',
                'transport': 'direct',
              }
            : null,
      };
    });
    for (final channel in [wg, ovpn]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        final active = connected && channel == wg;
        switch (call.method) {
          case 'isConnected':
          case 'isNetworkProtectionActive':
            return active;
          case 'networkProtectionStatus':
            return {
              'active': active,
              'killSwitch': active,
              'phase': active ? 'tunnel' : 'inactive',
            };
          case 'disconnectAll':
            stops++;
            await stop.future;
            connected = false;
        }
        return null;
      });
    }
    addTearDown(() {
      for (final channel in [system, wg, ovpn]) {
        messenger.setMockMethodCallHandler(channel, null);
      }
    });
  }
}

void main() {
  testWidgets(
    'GUI-072 never signs out a CLI session saved while the VPN was stopping',
    (tester) async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = null);
      final api = _Api();
      final store = _Store();
      final service = _Service(true)..install(tester);
      final app = AppController(
        api: api,
        store: store,
        window: fixture.ProbeWindow(),
      );
      try {
        await app.initialize();
        final signingOut = app.signOutAccount(fixture.account.userId);
        await tester.pump();
        expect(service.stops, 1);
        expect(app.vpnStatus, VpnStatus.disconnecting);
        final replacement = RenewableSession(
          tokens: SessionTokens(
            accessToken: 'b' * 43,
            expiresAt: DateTime.utc(2099),
            refreshToken:
                'fr1.00000000-0000-4000-8000-000000000001.1.${'s' * 43}',
            refreshExpiresAt: DateTime.utc(2100),
          ),
        );
        store.session = replacement;
        store.binding = 'second-device';
        service.stop.complete();
        await tester.pump();
        expect(await signingOut, contains('Réessayez la déconnexion'));
        expect(service.connected, isFalse);
        expect(service.bootEnabled, isTrue);
        expect(api.attempts, 0);
        expect(store.session, same(replacement));
        expect(store.binding, 'second-device');
        expect(store.profiles, hasLength(3));
      } finally {
        if (!service.stop.isCompleted) service.stop.complete();
        if (!api.reply.isCompleted) api.reply.complete();
        app.dispose();
      }
    },
  );

  for (final (active, due) in [(true, false), (true, true), (false, false)]) {
    testWidgets(
      'GUI-07${active ? 2 : 1} and P23 (due=$due) complete locally even '
      'with the server logout still pending',
      (tester) async {
        PlatformFeatures.debugLinuxOverride = true;
        addTearDown(() => PlatformFeatures.debugLinuxOverride = null);
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.view.resetPhysicalSize);
        final api = _Api();
        final store = _Store();
        final service = _Service(active)..install(tester);
        final app = AppController(
          api: api,
          store: store,
          window: fixture.ProbeWindow(),
        );
        final states = <VpnStatus>[];
        app.addListener(() => states.add(app.vpnStatus));
        Future<void> tap(Finder target) async {
          await tester.tap(target);
          await tester.pumpAndSettle();
        }

        final signOut = find.text('Se déconnecter du compte');
        try {
          await tester.pumpWidget(FuzeVpnApp(controller: app));
          await tester.pumpAndSettle();
          expect(app.profile, fixture.account);
          await tap(find.byTooltip('Mon compte'));
          await tap(signOut);
          if (active) {
            expect(find.text('Se déconnecter du compte ?'), findsOneWidget);
            await tap(find.text('Annuler'));
            expect(api.attempts, 0);
            expect(service.connected, isTrue);
            expect(app.profile, fixture.account);
            expect(store.session, isNotNull);
            expect(store.profiles, hasLength(3));
            expect(service.bootEnabled, isTrue);

            await tap(find.byTooltip('Mon compte'));
            await tap(signOut);
            // A session can become due while the confirmation is visible.
            if (due) store.session = _Store.saved(DateTime.utc(2000));
            await tester.tap(signOut);
            // Dispatch the tap, then paint the state before the daemon reply.
            await tester.pump();
            await tester.pump();
            expect(find.text('Protégé'), findsNothing);
            expect(find.text('Déconnexion en cours'), findsOneWidget);
            expect(states, contains(VpnStatus.disconnecting));
            expect(store.session, isNotNull);
            expect(api.attempts, 0);
            service.stop.complete();
            await tester.pumpAndSettle();
          }
          expect(service.stops, active ? 1 : 0);
          expect(service.connected, isFalse);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(api.attempts, 1);
          expect(api.rotations, 0);
          expect(api.reply.isCompleted, isFalse);
          expect(store.session, isNull);
          expect(store.binding, isNull);
          expect(store.profiles, isEmpty);
          expect(service.bootEnabled, isFalse);
          expect(app.profile, isNull);
          expect(api.revoked, isFalse);
          expect(find.text('Continuer dans le navigateur'), findsOneWidget);

          api.reply.completeError(const SocketException('network changed'));
          await tester.pumpAndSettle();
          expect(app.profile, isNull);
          expect(store.session, isNull);
          expect(find.text('Continuer dans le navigateur'), findsOneWidget);
        } finally {
          if (!service.stop.isCompleted) service.stop.complete();
          if (!api.reply.isCompleted) api.reply.complete();
          await tester.pumpWidget(const SizedBox.shrink());
          app.dispose();
        }
      },
    );
  }

  testWidgets(
    'signing out under the VPN of another account announces no stop',
    (tester) async {
      PlatformFeatures.debugLinuxOverride = true;
      addTearDown(() => PlatformFeatures.debugLinuxOverride = null);
      final o = LinuxOpening(tester, launch: false)..heldByAnotherAccount();
      await o.show();
      await tester.tap(find.byTooltip('Mon compte'));
      await o.pass(const Duration(seconds: 1));
      await tester.tap(find.text('Se déconnecter du compte'));
      await o.pass(const Duration(seconds: 1));
      expect(find.text('Se déconnecter du compte ?'), findsNothing);
      expect(o.app.profile, isNull);
      expect(o.service.tunnel, 'wireguard');
      expect(o.app.vpnStatus, VpnStatus.connected);
      await o.hide();
    },
  );
}
