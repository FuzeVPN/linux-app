// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/dns_filter.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/core/windows_update_controller.dart';
import 'package:fuzevpn_linux/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

const _on = DnsFilterSettings(adBlocking: true, available: true);
const _off = DnsFilterSettings(adBlocking: false, available: true);

class _Api extends fixtures.ProbeApi {
  final reads = <String>[];
  final writes = <bool>[];
  final replies = <Future<DnsFilterSettings>>[];
  Object? nextError;
  UserProfile owner = fixtures.account;
  DnsFilterSettings saved = _off;

  @override
  Future<UserProfile> me(String token) async {
    await super.me(token);
    return owner;
  }

  Future<DnsFilterSettings> _next(DnsFilterSettings fallback) {
    final error = nextError;
    nextError = null;
    if (error != null) return Future.error(error);
    return replies.isEmpty ? Future.value(fallback) : replies.removeAt(0);
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) {
    reads.add(token);
    return _next(saved);
  }

  @override
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) {
    writes.add(enabled);
    return _next(DnsFilterSettings(adBlocking: enabled, available: true));
  }
}

class _Store extends fixtures.ProbeStore {
  String? savedToken = 'synthetic-token';

  @override
  Future<SecuritySettings> securitySettings() async =>
      SecuritySettings.secureDefaults;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async =>
      SplitTunnelSettings.disabled;
  @override
  Future<String?> token() async => savedToken;
  @override
  Future<void> clearToken() async => savedToken = null;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

AppController _controller(_Api api, [_Store? store]) => AppController(
  api: api,
  store: store ?? _Store(),
  wireguard: fixtures.ProbeWireGuard(),
  openVpn: fixtures.ProbeOpenVpn(),
  window: fixtures.ProbeWindow(),
  updates: _NoUpdates(),
)..profile = fixtures.account;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('DnsFilterSettings.fromJson', () {
    test('lit le choix et la disponibilité', () {
      expect(
        DnsFilterSettings.fromJson({
          'ad_blocking': true,
          'available': false,
          'updated_at': '2026-11-25T13:09:00Z',
        }),
        const DnsFilterSettings(adBlocking: true, available: false),
      );
    });

    test('refuse une réponse incomplète ou mal typée', () {
      for (final json in <Map<String, dynamic>>[
        {},
        {'ad_blocking': true},
        {'available': true},
        {'ad_blocking': 'true', 'available': true},
        {'ad_blocking': true, 'available': 1},
      ]) {
        expect(
          () => DnsFilterSettings.fromJson(json),
          throwsFormatException,
          reason: '$json',
        );
      }
    });
  });

  group('AppController', () {
    test('aucune requête sans compte ni au démarrage', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.initialize();
      expect(api.reads, isEmpty);
      app.profile = null;
      await app.refreshDnsFilter();
      expect(api.reads, isEmpty);
      expect(app.dnsFilter, isNull);
    });

    test('regroupe les lectures simultanées', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      final reply = Completer<DnsFilterSettings>();
      api.replies.add(reply.future);
      final first = app.refreshDnsFilter();
      final second = app.refreshDnsFilter();
      expect(app.isLoadingDnsFilter, isTrue);
      await Future<void>.delayed(Duration.zero);
      expect(api.reads, ['synthetic-token']);
      reply.complete(_on);
      await Future.wait([first, second]);
      expect(app.dnsFilter, _on);
      expect(app.adBlockingShown, isTrue);
      expect(app.isLoadingDnsFilter, isFalse);
    });

    test('affiche la valeur demandée pendant l’enregistrement', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.setAdBlocking(true);
      expect(api.writes, isEmpty, reason: 'valeur actuelle encore inconnue');

      await app.refreshDnsFilter();
      final reply = Completer<DnsFilterSettings>();
      api.replies.add(reply.future);
      final saving = app.setAdBlocking(true);
      expect(app.isSavingDnsFilter, isTrue);
      expect(app.adBlockingShown, isTrue);
      expect(app.dnsFilter, _off);
      reply.complete(_on);
      await saving;
      expect(api.writes, [true]);
      expect(app.isSavingDnsFilter, isFalse);
      expect(app.dnsFilter, _on);
    });

    test('un échec garde le choix connu et l’explique', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.refreshDnsFilter();
      api.nextError = const ApiException(
        statusCode: 429,
        errorCode: 'rate_limited',
      );
      await app.setAdBlocking(true);
      expect(app.dnsFilter, _off);
      expect(app.adBlockingShown, isFalse);
      expect(
        app.dnsFilterErrorMessage,
        'Le bloqueur de pub n’a pas pu être modifié. Réessayez.',
      );

      api.nextError = const FormatException('invalid');
      await app.refreshDnsFilter();
      expect(app.dnsFilter, _off);
      expect(
        app.dnsFilterErrorMessage,
        'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.',
      );
      await app.refreshDnsFilter();
      expect(app.dnsFilterErrorMessage, isNull);
    });

    test('un autre compte ne voit jamais le choix du précédent', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      final reply = Completer<DnsFilterSettings>();
      api.replies.add(reply.future);
      final loading = app.refreshDnsFilter();
      await Future<void>.delayed(Duration.zero);
      app.profile = const UserProfile(
        userId: 'other-account',
        email: 'other@example.com',
        firstName: 'Other',
        emailVerified: true,
      );
      reply.complete(_on);
      await loading;
      expect(app.dnsFilter, isNull);
      expect(app.adBlockingShown, isFalse);
    });
  });

  group('switch', () {
    const other = UserProfile(
      userId: 'other-user',
      email: 'other@example.invalid',
      firstName: 'Other',
      emailVerified: true,
    );
    final toggle = find.byKey(const ValueKey('ad-blocker-enabled'));

    const system = MethodChannel('com.fuzevpn/linux_system');
    TestDefaultBinaryMessenger messenger() =>
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

    setUp(() {
      PlatformFeatures.debugLinuxOverride = true;
      messenger().setMockMethodCallHandler(system, (_) async => null);
    });
    tearDown(() {
      PlatformFeatures.debugLinuxOverride = false;
      messenger().setMockMethodCallHandler(system, null);
    });

    Future<AppController> open(
      WidgetTester tester,
      _Api api,
      _Store store, {
      bool panel = true,
    }) async {
      final app = _controller(api, store)..profile = null;
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      if (panel) await _openSecurity(tester, app);
      return app;
    }

    void expectOn(WidgetTester tester) {
      final tile = tester.widget<SwitchListTile>(toggle);
      expect(tile.value, isTrue);
      expect(tile.onChanged, isNotNull);
    }

    Future<void> close(WidgetTester tester, AppController app) async {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }

    testWidgets('reads the choice of an account verified later', (
      tester,
    ) async {
      final api = _Api()
        ..saved = _on
        ..offline = true;
      final app = await open(tester, api, _Store());
      expect(app.profile, isNull);
      expect(api.reads, isEmpty);
      api.offline = false;
      await app.retrySavedSessionVerification();
      await tester.pumpAndSettle();
      expect(app.profile, isNotNull);
      expect(api.reads, hasLength(1));
      expectOn(tester);
      await close(tester, app);
    });

    for (final opened in [true, false]) {
      testWidgets('reads the choice of a replaced account, open=$opened', (
        tester,
      ) async {
        final api = _Api();
        final store = _Store();
        final app = await open(tester, api, store, panel: opened);
        expect(app.profile?.userId, fixtures.account.userId);
        // `fuzevpn login` with another account.
        api
          ..owner = other
          ..saved = _on
          ..reads.clear();
        store.savedToken = 'other-token';
        if (opened) {
          await app.refreshDevices();
        } else {
          await _openSecurity(tester, app);
        }
        await tester.pumpAndSettle();
        expect(app.profile?.userId, other.userId);
        expect(api.reads, ['other-token']);
        expectOn(tester);
        await close(tester, app);
      });
    }
  });
}

Future<void> _openSecurity(WidgetTester tester, AppController app) async {
  app.selectSection(AppSection.settings);
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
  await tester.pumpAndSettle();
}
