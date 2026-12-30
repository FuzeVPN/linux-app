// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as fix;

class _Preferences extends fix.ProbeStore {
  final theme = Completer<String?>();
  final security = Completer<SecuritySettings>();
  bool selectionRead = false;
  bool notificationsRead = false;
  bool securityRead = false;

  @override
  Future<String?> themeMode() => theme.future;

  @override
  Future<String?> selectedLocation() {
    selectionRead = true;
    return super.selectedLocation();
  }

  @override
  Future<String?> windowsNotifications() {
    notificationsRead = true;
    return super.windowsNotifications();
  }

  @override
  Future<SecuritySettings> securitySettings() {
    securityRead = true;
    return security.future;
  }
}

class _SlowLanguage extends fix.ProbeStore {
  final language = Completer<String?>();
  bool bindingRead = false;

  @override
  Future<String?> appLanguage() => language.future;

  @override
  Future<String?> currentDeviceId() {
    bindingRead = true;
    return super.currentDeviceId();
  }
}

class _Window extends fix.ProbeWindow {
  int subscriptions = 0;

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    if (handler != null) subscriptions++;
  }
}

class _Catalogue extends fix.ProbeApi {
  int calls = 0;
  final answer = Completer<List<Location>>();

  @override
  Future<List<Location>> locations() {
    calls++;
    return answer.future;
  }
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = null);

  testWidgets('Slow display preferences do not serialize unrelated reads '
      'and protection still gates the API', (tester) async {
    final store = _Preferences();
    final api = _Catalogue();
    final window = _Window();
    final app = fix.makeController(store: store, window: window, api: api);
    try {
      final startup = app.initialize();
      await tester.pump();
      expect(store.selectionRead, isTrue);
      expect(store.notificationsRead, isTrue);
      store.theme.complete('dark');
      await tester.pump();
      expect(store.securityRead, isTrue);
      expect(window.subscriptions, 0);
      expect(api.meCalls, 0);
      expect(api.calls, 0);

      store.security.complete(SecuritySettings.secureDefaults);
      api.answer.complete([fix.source]);
      await startup;
      expect(window.subscriptions, 1);
      expect(app.themeMode, ThemeMode.dark);
      expect(app.windowsNotificationsEnabled, isFalse);
      expect(app.selectedLocation?.id, fix.source.id);
      expect(app.isInitialized, isTrue);
    } finally {
      app.dispose();
    }
  });

  testWidgets('A slow language read cannot delay the service subscription', (
    tester,
  ) async {
    final store = _SlowLanguage();
    final window = _Window();
    final app = fix.makeController(store: store, window: window);
    final startup = app.initialize();
    await tester.pump();
    expect(window.subscriptions, 1);
    expect(window.listener, isNotNull);
    expect(store.bindingRead, isTrue);
    app.dispose();
    store.language.complete('fr');
    await startup;
    expect(window.listener, isNull);
    expect(app.isInitialized, isFalse);
  });

  testWidgets('Disposal during preference loading prevents subscriptions', (
    tester,
  ) async {
    final store = _Preferences();
    final api = fix.ProbeApi();
    final window = _Window();
    final app = fix.makeController(store: store, window: window, api: api);
    final startup = app.initialize();
    await tester.pump();
    app.dispose();
    store.theme.complete('light');
    store.security.complete(SecuritySettings.secureDefaults);
    await startup;
    expect(window.subscriptions, 0);
    expect(window.listener, isNull);
    expect(api.meCalls, 0);
    expect(app.isInitialized, isFalse);
  });

  testWidgets('Late catalogue completion cannot restart the tunnel monitor', (
    tester,
  ) async {
    final api = _Catalogue();
    final window = _Window();
    final app = fix.makeController(api: api, window: window);
    final startup = app.initialize();
    await tester.pump();
    expect(api.calls, 1);
    expect(window.listener, isNotNull);
    app.dispose();
    api.answer.complete([fix.source]);
    await startup;
    expect(window.listener, isNull);
    expect(app.isInitialized, isFalse);
    // The widget binding also checks for periodic timers left alive.
  });
}
