// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixture;

const _other = UserProfile(
  userId: 'other-id',
  email: 'b@example.invalid',
  firstName: 'B',
  emailVerified: true,
);

class _Store extends fixture.ProbeStore {
  String active = 'synthetic-token-a';
  int clears = 0;

  @override
  Future<String?> token() async => active;

  @override
  Future<void> clearToken() async {
    clears++;
  }
}

class _Api extends fixture.ProbeApi {
  final sends = <String>[];
  Completer<void>? firstResponse;
  Completer<UserProfile>? delayedOwner;
  bool failAccountCheck = false;

  @override
  Future<UserProfile> me(String token) async {
    if (delayedOwner case final pending?) return pending.future;
    if (failAccountCheck) {
      throw const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
    }
    return token == 'synthetic-token-a' ? fixture.account : _other;
  }

  @override
  Future<void> resendVerificationEmail(String token) async {
    sends.add(token);
    if (sends.length > 1) return;
    await firstResponse?.future;
    throw const ApiException(
      statusCode: 429,
      observedHttpStatus: 429,
      errorCode: 'verification_email_cooldown',
      retryAfterSeconds: 42,
    );
  }
}

Future<void> _mount(WidgetTester tester, AppController app) async {
  tester.view.physicalSize = const Size(1280, 900);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
  expect(app.profile, fixture.account);
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = null);

  for (final phase in ['panel opening', 'confirmation', 'confirmation click']) {
    testWidgets('C03 CLI account replacement dismisses the stale '
        '$phase', (tester) async {
      final confirming = phase != 'panel opening';
      final store = _Store();
      final wg = fixture.ProbeWireGuard()
        ..connected = confirming
        ..protectionActive = confirming;
      final app = fixture.makeController(api: _Api(), store: store, wg: wg);
      try {
        await _mount(tester, app);
        if (!confirming) store.active = 'synthetic-token-b';
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        if (confirming) {
          expect(find.text(fixture.account.email), findsOneWidget);
          await tester.tap(find.text('Se déconnecter du compte'));
          await tester.pumpAndSettle();
          expect(find.text('Se déconnecter du compte ?'), findsOneWidget);
          store.active = 'synthetic-token-b';
          if (phase == 'confirmation click') {
            await tester.tap(find.text('Se déconnecter du compte'));
          } else {
            app.renewSessionIfDue();
          }
          await tester.pumpAndSettle();
        }
        expect(app.profile, _other);
        expect(find.text(fixture.account.email), findsNothing);
        expect(find.byType(AlertDialog), findsNothing);
        expect(store.clears, 0);
        expect(wg.disconnectCalls, 0);
        await tester.tap(find.byTooltip('Mon compte'));
        await tester.pumpAndSettle();
        expect(find.text(_other.email), findsOneWidget);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    });
  }

  testWidgets(
    'C03 a stale account check cannot stop the replacement CLI tunnel',
    (tester) async {
      final api = _Api();
      final store = _Store();
      final wg = fixture.ProbeWireGuard()
        ..connected = true
        ..protectionActive = true;
      final app = fixture.makeController(api: api, store: store, wg: wg);
      try {
        await app.initialize();
        store.active = 'synthetic-renewal-a';
        api.delayedOwner = Completer<UserProfile>();
        final pending = app.signOutAccount(fixture.account.userId);
        await tester.pump();
        // The check confirms the same user, but another login finished
        // while it was waiting for the response.
        store.active = 'synthetic-token-b';
        api.delayedOwner!.complete(fixture.account);
        await tester.pump();
        expect(wg.disconnectCalls, 0);
        expect(wg.connected, isTrue);
        expect(store.clears, 0);
        expect(await pending, contains('Réessayez la déconnexion'));
      } finally {
        app.dispose();
      }
    },
  );

  testWidgets(
    'C03 unconfirmed account replacement defers sign-out and resend',
    (tester) async {
      final api = _Api();
      final store = _Store();
      final app = fixture.makeController(api: api, store: store);
      try {
        await _mount(tester, app);
        store.active = 'synthetic-token-b';
        api.failAccountCheck = true;
        app.errorMessage = 'Erreur indépendante';
        final failure = await app.signOutAccount(fixture.account.userId);
        await app.resendVerificationEmail();
        expect(app.profile, fixture.account);
        expect(failure, contains('Réessayez la déconnexion'));
        expect(app.errorMessage, 'Erreur indépendante');
        expect(store.clears, 0);
        expect(api.sends, isEmpty);
        api.failAccountCheck = false;
        app.renewSessionIfDue();
        await tester.pumpAndSettle();
        expect(app.profile, _other);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    },
  );

  testWidgets('C06 disables resend while pending and until the deadline', (
    tester,
  ) async {
    final api = _Api()..firstResponse = Completer<void>();
    final app = fixture.makeController(api: api, store: _Store());
    try {
      await _mount(tester, app);
      app.deviceEnrollmentIssue = const DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.emailVerificationRequired,
        title: 'Vérification',
        message: 'Vérifiez votre e-mail',
      );
      app.selectSection(AppSection.connection);
      await tester.pumpAndSettle();
      final button = find.widgetWithText(OutlinedButton, 'Renvoyer l’e-mail');
      bool enabled() => tester.widget<OutlinedButton>(button).enabled;
      await tester.tap(button);
      await tester.pump();
      expect(enabled(), isFalse);
      await app.resendVerificationEmail();
      expect(api.sends, hasLength(1));
      api.firstResponse!.complete();
      await tester.pumpAndSettle();
      expect(enabled(), isFalse);
      expect(find.textContaining('42 s.'), findsOneWidget);
      await tester.tap(button);
      await tester.pump(const Duration(seconds: 41));
      expect(api.sends, hasLength(1));
      expect(enabled(), isFalse);
      expect(find.textContaining('1 s.'), findsOneWidget);
      await tester.pump(const Duration(seconds: 1));
      expect(enabled(), isTrue);
      expect(app.verificationEmailNotice, isNull);
      await tester.tap(button);
      await tester.pumpAndSettle();
      expect(api.sends, hasLength(2));
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('C06 late cooldown belongs to the originating account and '
      'catches up on resume', (tester) async {
    final api = _Api()..firstResponse = Completer<void>();
    final store = _Store();
    var now = DateTime.utc(2026, 12, 12);
    final app = AppController(
      api: api,
      store: store,
      wireguard: fixture.ProbeWireGuard(),
      openVpn: fixture.ProbeOpenVpn(),
      window: fixture.ProbeWindow(),
      now: () => now,
    );
    try {
      await _mount(tester, app);
      final sending = app.resendVerificationEmail();
      await tester.pump();
      expect(api.sends, ['synthetic-token-a']);
      store.active = 'synthetic-token-b';
      app.renewSessionIfDue();
      await tester.pumpAndSettle();
      expect(app.profile, _other);
      expect(app.canResendVerificationEmail, isTrue);
      api.firstResponse!.complete();
      await sending;
      expect(app.verificationEmailNotice, isNull);
      await app.resendVerificationEmail();
      expect(api.sends, ['synthetic-token-a', 'synthetic-token-b']);
      store.active = 'synthetic-token-a';
      app.renewSessionIfDue();
      await tester.pumpAndSettle();
      expect(app.profile, fixture.account);
      expect(app.canResendVerificationEmail, isFalse);
      now = now.add(const Duration(seconds: 45));
      app.renewSessionIfDue();
      expect(app.canResendVerificationEmail, isTrue);
      expect(app.verificationEmailNotice, isNull);
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });
}
