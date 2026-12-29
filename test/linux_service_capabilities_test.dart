// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';

import 'native_protection_status_fixture.dart';
import 'support/audit_fixtures.dart' as f;
import 'support/linux_service.dart';
import 'support/stealth_fixtures.dart';

const _system = MethodChannel('com.fuzevpn/linux_system');
const _legacy = {'protocol': 1};
Map<String, Object> _engines({
  String version = '26.11.9',
  String awg = '3.1',
}) => {
  'protocol': 1,
  'stealth': {
    'engine': 'xray-core',
    'version': version,
    'transports': ['vless-reality-raw'],
  },
  'amneziawg': {
    'engine': 'amneziawg-go',
    'version': '3.1.1',
    'protocolVersions': [awg],
  },
};

class _Window extends f.ProbeWindow {
  ServiceTunnelEventHandler? _handler;
  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) => _handler = handler;

  Future<void> restart() => _handler!(ServiceTunnelEvent.restarted, const []);
}

// Keep the real bridge's system.hello cache. Only the tunnel is mocked.
class _WireGuard extends WireGuardBridge with NativeProtectionStatusFixture {
  @override
  Future<bool> isConnected() async => false;
  @override
  Future<bool> isNetworkProtectionActive() async => false;
}

class _OpenVpn extends f.ProbeOpenVpn {
  bool available = false;
  Completer<bool>? pending;
  @override
  Future<bool> isAvailable() async => await pending?.future ?? available;
}

class _Api extends f.ProbeApi {
  Completer<StealthAvailability>? availability;
  Completer<List<Location>>? catalog;
  final pendingAvailability = Completer<void>();
  final pendingCatalog = Completer<void>();

  @override
  Future<List<Location>> locations() async {
    if (catalog != null) {
      pendingCatalog.complete();
      return catalog!.future;
    }
    return const [
      Location(
        id: 'source',
        city: 'Source',
        countryCode: 'DE',
        displayName: 'Source',
        amneziaWg: AmneziaWgCapability(
          protocolVersions: ['3.1'],
          ipFamilies: {IpFamily.ipv4},
        ),
      ),
    ];
  }

  @override
  Future<StealthAvailability> stealthAvailability(String token) async {
    if (availability != null) {
      pendingAvailability.complete();
      return availability!.future;
    }
    return const StealthAvailability(
      available: true,
      locationIds: {'source'},
      engineMinVersion: '26.11.9',
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late _Window window;
  late _OpenVpn openVpn;
  late _Api api;
  late AppController app;
  late Map<String, Object> hello;
  late Completer<void> firstHello;
  Completer<Map<String, Object>>? pending;
  int calls = 0;

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    window = _Window();
    openVpn = _OpenVpn();
    api = _Api();
    hello = _legacy;
    firstHello = Completer<void>();
    pending = null;
    calls = 0;
    messenger.setMockMethodCallHandler(_system, (call) async {
      if (call.method == 'status') return {'tunnel': null};
      if (call.method != 'hello') throw MissingPluginException();
      if (++calls == 1) firstHello.complete();
      return await pending?.future ?? hello;
    });
    app = AppController(
      api: api,
      window: window,
      store: f.ProbeStore(),
      wireguard: _WireGuard(),
      openVpn: openVpn,
    );
  });

  tearDown(() {
    app.dispose();
    messenger.setMockMethodCallHandler(_system, null);
    PlatformFeatures.debugLinuxOverride = false;
  });

  test('first subscription after a missed restart invalidates hello', () async {
    await app.initialize();
    expect(calls, 1);
    hello = _engines();
    openVpn.available = true;
    await window._handler!(ServiceTunnelEvent.subscribed, const []);
    await Future<void>.delayed(Duration.zero);
    expect(calls, 2);
    expect(app.stealthStatus, StealthStatus.available);
    expect(app.amneziaWgLocationIds, {'source'});
    expect(app.openVpnRuntimeAvailable, isTrue);
  });

  test('One hello per service, including upgrades and rollbacks', () async {
    await app.initialize();
    expect(app.stealthStatus, StealthStatus.engineOutdated);
    expect(app.amneziaWgStatus, AmneziaWgStatus.engineMissing);
    expect(app.openVpnRuntimeAvailable, isFalse);
    expect(calls, 1);

    hello = _engines();
    openVpn.available = true;
    await window.restart();
    await Future<void>.delayed(Duration.zero);
    expect(calls, 2);
    expect(app.stealthStatus, StealthStatus.available);
    expect(app.amneziaWgLocationIds, {'source'});
    expect(app.openVpnRuntimeAvailable, isTrue);

    hello = _engines(version: '26.10.1', awg: '3.0');
    await window.restart();
    expect(calls, 3);
    expect(app.stealthStatus, StealthStatus.engineOutdated);
    expect(app.amneziaWgLocationIds, isEmpty);

    hello = _legacy;
    openVpn.available = false;
    await window.restart();
    expect(calls, 4);
    expect(app.stealthOffered, isFalse);
    expect(app.amneziaWgStatus, AmneziaWgStatus.engineMissing);
    expect(app.openVpnRuntimeAvailable, isFalse);
  });

  test(
    'Late startup reads cannot restore the old service capabilities',
    () async {
      final oldHello = pending = Completer<Map<String, Object>>();
      final oldOpenVpn = openVpn.pending = Completer<bool>();
      final loading = app.initialize();
      await firstHello.future;

      pending = null;
      openVpn.pending = null;
      openVpn.available = true;
      hello = _engines();
      await window.restart();
      expect(calls, 2);

      oldHello.complete(_legacy);
      oldOpenVpn.complete(false);
      await loading;
      await Future<void>.delayed(Duration.zero);
      expect(app.stealthStatus, StealthStatus.available);
      expect(app.amneziaWgLocationIds, {'source'});
      expect(app.openVpnRuntimeAvailable, isTrue);
      expect(calls, 2);
    },
  );

  test(
    'A delayed availability refresh belongs to the previous service',
    () async {
      hello = _engines();
      await app.initialize();
      await Future<void>.delayed(Duration.zero);
      final oldAvailability = api.availability =
          Completer<StealthAvailability>();
      final oldCatalog = api.catalog = Completer<List<Location>>();
      final previous = Future.wait([
        app.refreshStealthAvailability(),
        app.refreshAmneziaWg(),
      ]);
      await Future.wait([
        api.pendingAvailability.future,
        api.pendingCatalog.future,
      ]);
      api.availability = null;
      api.catalog = null;
      await window.restart();
      oldAvailability.complete(StealthAvailability.unavailable);
      oldCatalog.complete([]);
      await previous;
      expect(app.stealthStatus, StealthStatus.available);
      expect(app.amneziaWgLocationIds, {'source'});
    },
  );

  for (final failure in [null, 'not_implemented', 'storage_failure']) {
    test('the service is handed the Stealth entries of the window, '
        'answer=$failure', () async {
      final c = LinuxComputer(protocol: 'stealth')..enrolled('dev_1');
      if (failure != null) c.service.failures['updateStealthEntries'] = failure;
      var handed = 0;
      c.service.onCall = (method) {
        if (method == 'updateStealthEntries') handed++;
      };
      final app = await c.openWindow();
      await app.quickConnect();
      await settle();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.errorMessage, isNull);
      // New entries once, not again with the connection that uses them.
      expect(handed, 1);
      if (failure == null) {
        expect(c.service.entryRenewals.single, {
          'accountId': app.profile!.userId,
          'deviceId': 'dev_1',
          'serverPublicKey': isA<String>(),
          'endpoint': isA<String>(),
          'stealth': stealthEntries().toDaemonArgs(),
        });
      }
      await c.announce(app, ServiceTunnelEvent.restarted);
      expect(handed, 2);
      await c.announce(app, ServiceTunnelEvent.reconcile);
      expect(handed, 2);
      // The next window reads them from the store.
      c.closeWindow(app);
      await c.openWindow();
      expect(handed, 3);
    });
  }
}
