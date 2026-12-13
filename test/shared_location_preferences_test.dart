// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as f;

class _Preferences extends f.ProbeStore {
  String? choice;
  String? protocol = 'wireguard';
  bool protocolUnavailable = false;
  bool favoritesUnavailable = false;
  bool recentUnavailable = false;
  Completer<void>? favoriteWrite;
  List<String> favorites = [f.source.id];
  List<String> recent = [];

  @override
  Future<String?> selectedLocation() async => choice;

  @override
  Future<void> saveSelectedLocation(String value) async => choice = value;

  @override
  Future<String?> vpnProtocol() async {
    if (protocolUnavailable) throw StateError('unavailable');
    return protocol;
  }

  @override
  Future<void> saveVpnProtocol(String value) async => protocol = value;

  @override
  Future<List<String>> favoriteLocationIds() async {
    if (favoritesUnavailable) throw StateError('unavailable');
    return [...favorites];
  }

  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) async {
    await favoriteWrite?.future;
    favorites = values.toList();
  }

  @override
  Future<List<String>> recentLocationIds() async {
    if (recentUnavailable) throw StateError('unavailable');
    return [...recent];
  }

  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) async =>
      recent = values.toList();
}

class _Directory extends f.ProbeApi {
  List<Location> list = [f.source, f.target];
  bool unavailable = false;
  final List<String> moves = [];

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    moves.add(locationId);
    throw StateError('migration unavailable');
  }

  @override
  Future<List<Location>> locations() async {
    if (unavailable) throw StateError('unavailable');
    return list;
  }
}

class _Installed extends f.ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<void> suspendForMigration() async => connected = false;
}

class _Paused extends f.ProbeWireGuard {
  final preparing = Completer<void>();
  final proceed = Completer<void>();

  @override
  Future<void> prepareNetworkProtection() async {
    preparing.complete();
    await proceed.future;
    await super.prepareNetworkProtection();
  }
}

const _open = Location(
  id: 'open',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'Paris',
  supportedProtocols: {VpnProtocol.openVpn},
);

const _dual = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {VpnProtocol.openVpn, VpnProtocol.wireGuard},
);

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = null);

  for (final scenario in ['permuted', 'missing', 'manual']) {
    test('launch respects last successful suggestion, $scenario', () async {
      final store = _Preferences()..autoConnect = true;
      final api = _Directory();
      final first = f.makeController(api: api, store: store);
      try {
        await first.initialize();
        expect(first.tunnelLocationId, f.source.id);
        expect(store.recent.first, f.source.id);
        await first.disconnectVpn();
      } finally {
        first.dispose();
      }
      api.list = [f.target, if (scenario != 'missing') f.source];
      if (scenario == 'manual') store.choice = f.target.id;
      final app = f.makeController(api: api, store: store);
      addTearDown(app.dispose);
      await app.initialize();
      if (scenario == 'missing') {
        expect(app.tunnelLocationId, isNull);
        expect(app.selectedLocation, isNull);
        expect(app.errorMessage, contains('plus disponible'));
      } else {
        expect(
          app.tunnelLocationId,
          scenario == 'manual' ? f.target.id : f.source.id,
        );
      }
    });
  }

  testWidgets('a failed history read cannot change the launch destination', (
    tester,
  ) async {
    final store = _Preferences()
      ..autoConnect = true
      ..recent = [f.target.id]
      ..recentUnavailable = true;
    final app = f.makeController(store: store);
    try {
      await app.initialize();
      expect(app.tunnelLocationId, isNull);
      store.recentUnavailable = false;
      await tester.pump(const Duration(seconds: 1));
      expect(app.tunnelLocationId, f.target.id);
    } finally {
      app.dispose();
    }
  });

  for (final raw in [null, 'wireguard', '', 'unknown', 'WIREGUARD']) {
    test('saved protocol [$raw] follows the shared store contract', () async {
      final store = _Preferences()
        ..autoConnect = true
        ..protocol = raw;
      final wg = f.ProbeWireGuard();
      final app = f.makeController(store: store, wg: wg);
      addTearDown(app.dispose);
      await app.initialize();
      final valid = raw == null || raw == 'wireguard';
      expect(app.protocolSelectionPending, !valid);
      expect(wg.connectCalls, valid ? 1 : 0);
      if (!valid) {
        await app.quickConnect();
        expect(wg.connectCalls, 0);
        await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        await app.quickConnect();
        expect(wg.connectCalls, 1);
      }
    });
  }

  test('favorite writes recover the list once, then apply in order', () async {
    final store = _Preferences()..favoritesUnavailable = true;
    final app = f.makeController(store: store);
    addTearDown(app.dispose);
    await app.initialize();
    await app.toggleFavoriteLocation(f.target);
    expect(store.favorites, [f.source.id]);
    expect(app.experienceSettingsError, isNotNull);
    store.favoritesUnavailable = false;
    await Future.wait([
      app.toggleFavoriteLocation(f.target),
      app.toggleFavoriteLocation(_open),
      app.toggleFavoriteLocation(f.source),
    ]);
    expect(store.favorites, [f.target.id, _open.id]);
    expect(app.experienceSettingsError, isNull);
  });

  for (final inFlight in [false, true]) {
    test(
      'withdrawn target cannot suspend a live tunnel, preparing=$inFlight',
      () async {
        final api = _Directory();
        final wg = _Paused()
          ..connected = true
          ..protectionActive = true;
        final app = f.makeController(api: api, wg: wg, store: _Preferences());
        addTearDown(app.dispose);
        await app.initialize();
        expect(
          await app.prepareLocationChange(f.target),
          LocationChangePreparation.confirmationRequired,
        );
        final command = inFlight ? app.confirmPreparedLocationChange() : null;
        if (inFlight) {
          await wg.preparing.future.timeout(const Duration(seconds: 5));
        }
        api.list = [f.source];
        await app.refreshLocations();
        wg.proceed.complete();
        await (command ?? app.confirmPreparedLocationChange());
        expect(wg.suspendCalls, 0);
        expect(wg.connected, isTrue);
        expect(app.vpnStatus, VpnStatus.connected);
      },
    );
  }

  test(
    'an unreadable preference during a switch keeps the live tunnel',
    () async {
      final wg = f.ProbeWireGuard()
        ..connected = true
        ..protectionActive = true;
      final store = _Preferences()..protocolUnavailable = true;
      final app = f.makeController(store: store, wg: wg);
      addTearDown(app.dispose);
      await app.initialize();
      expect(
        await app.prepareLocationChange(f.target),
        LocationChangePreparation.confirmationRequired,
      );
      await app.confirmPreparedLocationChange();
      expect(wg.suspendCalls, 0);
      expect(wg.connected, isTrue);
      expect(app.errorMessage, isNotNull);
    },
  );

  test('a recovered OpenVPN preference switches via migration', () async {
    final api = _Directory()..list = [_dual, _open];
    final store = _Preferences()
      ..choice = _dual.id
      ..protocol = 'openvpn'
      ..protocolUnavailable = true;
    final wg = f.ProbeWireGuard();
    final app = AppController(
      store: store,
      api: api,
      window: f.ProbeWindow(),
      wireguard: wg,
      openVpn: _Installed()
        ..connected = true
        ..protectionActive = true,
    );
    addTearDown(app.dispose);
    await app.initialize();
    store.protocolUnavailable = false;
    expect(
      await app.prepareLocationChange(_open),
      LocationChangePreparation.confirmationRequired,
    );
    await app.confirmPreparedLocationChange();
    expect(wg.connectCalls, 0);
    expect(api.moves, [_open.id]);
  });

  for (final manual in [true, false]) {
    test(
      'only an unused suggestion follows a new protocol, manual=$manual',
      () async {
        final store = _Preferences();
        final app = AppController(
          api: _Directory()..list = [f.source, _open],
          store: store,
          window: f.ProbeWindow(),
          wireguard: f.ProbeWireGuard(),
          openVpn: _Installed(),
        );
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.selectedLocation, f.source);
        if (manual) await app.selectLocation(f.source);
        await app.setProtocolPreference(VpnProtocolPreference.openVpn);
        expect(app.selectedLocation, manual ? f.source : _open);
        await app.refreshLocations();
        expect(app.selectedLocation, manual ? f.source : _open);
      },
    );
  }

  test('a shared protocol change is read at the next connect', () async {
    final store = _Preferences()..choice = _dual.id;
    final wg = f.ProbeWireGuard();
    final app = AppController(
      api: _Directory()..list = [_dual],
      store: store,
      window: f.ProbeWindow(),
      wireguard: wg,
      openVpn: _Installed(),
    );
    addTearDown(app.dispose);
    await app.initialize();
    store.protocol = 'openvpn';
    await app.toggleConnection();
    expect(app.protocolPreference, VpnProtocolPreference.openVpn);
    expect(app.activeProtocol, VpnProtocol.openVpn);
    expect(wg.connectCalls, 0);
  });

  testWidgets('a favorite write does not consume catalogue recovery', (
    tester,
  ) async {
    final api = _Directory()..unavailable = true;
    final wg = f.ProbeWireGuard();
    final store = _Preferences()..autoConnect = true;
    final app = f.makeController(api: api, wg: wg, store: store);
    try {
      await app.initialize();
      api.unavailable = false;
      final gate = store.favoriteWrite = Completer<void>();
      final saving = app.toggleFavoriteLocation(f.target);
      await app.refreshLocations();
      await tester.pump();
      expect(wg.connectCalls, 0);
      gate.complete();
      await saving;
      await tester.pump();
      // Allow the native bridge's scheduled work, before the first
      // independent service retry (250 ms).
      await tester.pump(const Duration(milliseconds: 200));
      expect(wg.connectCalls, 1);
    } finally {
      app.dispose();
    }
  });

  for (final scenario in ['resume', 'stop', 'manual', 'external', 'expired']) {
    testWidgets('catalogue retry preserves launch intent, $scenario', (
      tester,
    ) async {
      final api = _Directory()..unavailable = true;
      final window = f.ProbeWindow();
      final wg = f.ProbeWireGuard();
      final store = _Preferences()..autoConnect = true;
      final app = f.makeController(
        api: api,
        window: window,
        wg: wg,
        store: store,
      );
      try {
        await app.initialize();
        expect(app.apiReachable, isFalse);
        expect(wg.connectCalls, 0);
        if (scenario == 'stop') await app.disconnectVpn();
        if (scenario == 'external') store.choice = f.target.id;
        if (scenario == 'manual') {
          await app.setProtocolPreference(VpnProtocolPreference.automatic);
        }
        if (scenario == 'expired') {
          await tester.pump(const Duration(minutes: 6));
        }
        api.unavailable = false;
        await window.listener!(WindowsConnectivityEvent.networkAvailable);
        await tester.pump(const Duration(seconds: 60));
        expect(app.apiReachable, isTrue);
        expect(wg.connectCalls, scenario == 'resume' ? 1 : 0);
        if (scenario == 'resume') expect(app.errorMessage, isNull);
      } finally {
        app.dispose();
      }
    });
  }
}
