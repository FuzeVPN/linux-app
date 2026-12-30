// SPDX-License-Identifier: MPL-2.0
// Deferred Linux migrations, using local API, storage and tunnel doubles.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/material.dart';
import 'package:fuzevpn_linux/main.dart' show FuzeVpnApp;
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'location_migration_test.dart' hide main;
import 'support/audit_fixtures.dart'
    show ProbeWindow, ProbeStore, ProbeWireGuard, account;

const paris = Location(
  id: 'paris-01',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'Paris 1',
  supportedProtocols: {VpnProtocol.openVpn, VpnProtocol.wireGuard},
);
const marker = StoredLocationMigration(
  migrationId: 'migration-1',
  deviceId: 'device-1',
  targetLocationId: 'frankfurt-02',
  userId: 'user-1',
);
const unavailable = ApiException(
  statusCode: 503,
  errorCode: 'capacity_unavailable',
  retryAfterSeconds: 60,
);
LocationMigration move(LocationMigrationStatus status, {int wait = 2}) =>
    LocationMigration(
      migrationId: marker.migrationId,
      deviceId: marker.deviceId,
      sourceLocationId: frankfurt1.id,
      targetLocationId: marker.targetLocationId,
      status: status,
      retryAfterSeconds: wait,
    );
VpnDevice device(Location location) => VpnDevice(
  deviceId: 'device-1',
  name: 'Linux',
  location: location,
  createdAt: null,
);

const _otherSession = 'synthetic-other-session';
final _otherDevice = device(frankfurt1);

class LocalApi extends MigrationApi {
  LocalApi() : super(device: null);
  Completer<void>? deviceGate;

  @override
  Future<DeviceList> devices(String token) async {
    if (token == _otherSession) {
      return DeviceList(limit: 2, devices: [_otherDevice]);
    }
    final gate = deviceGate;
    if (gate != null) await gate.future;
    return super.devices(token);
  }

  List<String> destinations = [];
  @override
  Future<UserProfile> me(String token) async =>
      token == _otherSession ? account : testProfile;
  @override
  Future<List<Location>> locations() async => [frankfurt1, frankfurt2, paris];
  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) {
    destinations.add(locationId);
    return super.startLocationMigration(
      token: token,
      deviceId: deviceId,
      locationId: locationId,
    );
  }
}

class LocalStore extends ProbeStore {
  StoredLocationMigration? savedMove;
  Completer<void>? clearMoveGate;
  String saved = frankfurt1.id;
  String protocol = 'openvpn';
  bool olderService = false;
  bool changeSelectionDuringWrite = false;
  bool changeProtocolAfterWrite = false;
  @override
  Future<void> saveAutoConnectOnLaunch(bool value) async => autoConnect = value;
  bool failSignOut = false;
  bool failMarker = false;
  bool failRead = false;
  bool useOtherSession = false;
  void Function()? onTokenRead;
  @override
  Future<void> clearToken() async {
    if (failSignOut) throw StateError('sign-out not completed');
  }

  @override
  Future<String?> token() async {
    onTokenRead?.call();
    if (failRead) throw StateError('read unavailable');
    if (useOtherSession) return _otherSession;
    return super.token();
  }

  @override
  Future<String?> selectedLocation() async => saved;
  @override
  Future<void> saveSelectedLocation(String value) async => saved = value;

  @override
  Future<bool> compareAndSetSelectedLocation(String? expected, String? value) {
    if (olderService) throw PlatformException(code: 'not_implemented');
    if (changeSelectionDuringWrite) saved = paris.id;
    return super.compareAndSetSelectedLocation(expected, value);
  }

  String? binding = 'device-1';
  @override
  Future<String?> currentDeviceId() async => binding;
  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<StoredLocationMigration?> locationMigration() async => savedMove;
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async {
    if (failMarker) throw StateError('storage unavailable');
    savedMove = value;
  }

  @override
  Future<void> clearLocationMigration() async {
    savedMove = null;
    if (changeProtocolAfterWrite) protocol = 'wireguard';
    final gate = clearMoveGate;
    if (gate != null) await gate.future;
  }
}

class LocalOpenVpn extends MigrationOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
}

class LocalWindow extends ProbeWindow {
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

class _Fixture {
  final api = LocalApi()
    ..device = device(frankfurt1)
    ..startResult = move(LocationMigrationStatus.draining)
    ..pollResults = [move(LocationMigrationStatus.ready)];
  final store = LocalStore()..killSwitchSetting = false;
  final window = LocalWindow();
  final wg = ProbeWireGuard();
  final ovpn = LocalOpenVpn();
  late AppController app;
  Future<void> boot() async {
    app = AppController(
      api: api,
      store: store,
      window: window,
      wireguard: wg,
      openVpn: ovpn,
    );
    await app.initialize();
    expect(app.profile?.userId, 'user-1');
    expect(app.currentDeviceId, 'device-1');
    expect(app.openVpnRuntimeAvailable, isTrue);
  }

  Future<void> openParis(WidgetTester tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 920);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    app = AppController(
      api: api,
      store: store,
      window: window,
      wireguard: wg,
      openVpn: ovpn,
    );
    app.selectSection(AppSection.locations);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pump();
    expect(app.isInitialized, isTrue);
    expect(app.activeProtocol, VpnProtocol.openVpn);
    final select = find.byKey(const ValueKey('location-select-country-FR'));
    await tester.ensureVisible(select);
    await tester.tap(select);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Changer de serveur ?'), findsOneWidget);
    expect(app.pendingTargetLocation?.id, paris.id);
  }

  Future<void> confirmParis(WidgetTester tester) async {
    await tester.tap(find.text('Changer de serveur'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 350));
  }

  Future<void> begin() async {
    await boot();
    expect(
      await app.prepareLocationChange(frankfurt2),
      LocationChangePreparation.selectedLocally,
    );
    await app.quickConnect();
    expect(app.migrationReconnectPending, isTrue);
    expect(
      store.savedMove?.migrationId,
      store.failMarker ? null : marker.migrationId,
    );
  }
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = null);
  for (final reboot in [false, true]) {
    testWidgets('M1 503, Paris, ready, reboot=$reboot', (tester) async {
      final c = _Fixture();
      c.store.savedMove = marker;
      c.store.saved = frankfurt2.id;
      c.api.migrationPollFailure = unavailable;
      await c.boot();
      expect(c.app.canRefreshMigration, isTrue);
      expect(
        await c.app.prepareLocationChange(paris),
        LocationChangePreparation.selectedLocally,
      );
      expect(c.store.saved, paris.id);
      c.api
        ..migrationPollFailure = null
        ..device = device(frankfurt2);
      await c.app.setAutoConnectOnLaunch(true);
      expect(c.store.autoConnect, isTrue);

      if (reboot) {
        c.app.dispose();
        await c.boot();
      } else {
        await c.app.pollLocationMigrationNow();
      }
      try {
        expect(c.app.realDeviceLocation?.id, frankfurt2.id);
        expect(c.store.savedMove, isNull);
        expect(c.store.saved, paris.id);
        expect(c.ovpn.importCalls, 0);
      } finally {
        c.app.dispose();
      }
    });
  }
  for (final laterSelection in [false, true]) {
    testWidgets('M1 reconcile a resumed move, newer choice=$laterSelection', (
      tester,
    ) async {
      final c = _Fixture();
      c.ovpn
        ..connected = true
        ..protectionActive = true;
      await c.boot();
      try {
        expect(
          await c.app.prepareLocationChange(frankfurt2),
          LocationChangePreparation.confirmationRequired,
        );
        await c.app.confirmPreparedLocationChange();
        // The confirmed city is the choice from the start of the change.
        expect(c.store.saved, frankfurt2.id);
        expect(c.store.savedMove?.selectionAtStart, frankfurt2.id);
        c.app.dispose();
        if (laterSelection) c.store.saved = paris.id;
        c.api.device = device(frankfurt2);
        await c.boot();
        expect(c.app.realDeviceLocation?.id, frankfurt2.id);
        expect(c.store.saved, laterSelection ? paris.id : frankfurt2.id);
        expect(c.ovpn.importCalls, 0);
        expect(c.store.savedMove, isNull);
      } finally {
        c.app.dispose();
      }
    });
  }
  // Earlier versions wrote the new selection only after confirmation.
  Future<_Fixture> resumeOldMove() async {
    final c = _Fixture();
    c.store.savedMove = StoredLocationMigration(
      migrationId: marker.migrationId,
      deviceId: marker.deviceId,
      targetLocationId: marker.targetLocationId,
      userId: marker.userId,
      selectionAtStart: frankfurt1.id,
    );
    c.api.pollResults = [
      move(LocationMigrationStatus.draining),
      move(LocationMigrationStatus.ready),
    ];
    await c.boot();
    return c;
  }

  testWidgets(
    'M1 a device refresh during cleanup cannot replay the selection',
    (tester) async {
      final c = await resumeOldMove();
      try {
        final gate = Completer<void>();
        c.store.clearMoveGate = gate;
        c.api.device = device(frankfurt2);
        await tester.pump(const Duration(seconds: 2));
        expect(c.store.saved, frankfurt2.id);
        expect(c.store.savedMove, isNull);
        // The CLI chooses the starting city again while the list is reloaded.
        c.store.saved = frankfurt1.id;
        await c.app.refreshDevices();
        gate.complete();
        await tester.pump();
        expect(c.app.isLocationMigrationActive, isFalse);
        await tester.pump(const Duration(seconds: 3));
        expect(c.store.saved, frankfurt1.id);
        expect(c.app.realDeviceLocation?.id, frankfurt2.id);
        expect(c.ovpn.importCalls, 0);
      } finally {
        c.app.dispose();
      }
    },
  );

  for (final change in ['before write', 'during write', 'older service']) {
    testWidgets('M1 a remote move cannot replace a CLI choice: $change', (
      tester,
    ) async {
      final c = await resumeOldMove();
      try {
        expect(c.app.isLocationMigrationActive, isTrue);
        if (change == 'before write') c.store.saved = paris.id;
        c.store.changeSelectionDuringWrite = change == 'during write';
        c.store.olderService = change == 'older service';
        c.api.device = device(frankfurt2);
        await tester.pump(const Duration(seconds: 2));
        expect(c.app.realDeviceLocation?.id, frankfurt2.id);
        final expected = c.store.olderService ? frankfurt1.id : paris.id;
        expect(c.store.saved, expected);
        expect(c.app.selectedLocation?.id, expected);
        expect(c.store.savedMove, isNull);
        expect(c.ovpn.importCalls, 0);
      } finally {
        c.app.dispose();
      }
    });
  }
  for (final afterWrite in [false, true]) {
    testWidgets(
      'M5 CLI protocol change cancels deferred reconnect, late=$afterWrite',
      (tester) async {
        final c = _Fixture();
        await c.begin();
        try {
          if (afterWrite) {
            c.store.changeProtocolAfterWrite = true;
          } else {
            c.store.protocol = 'wireguard';
          }
          c.api.device = device(frankfurt2);
          await tester.pump(const Duration(seconds: 2));
          expect(c.store.savedMove, isNull);
          expect(c.app.protocolPreference, VpnProtocolPreference.wireGuard);
          expect(c.ovpn.importCalls, 0);
          expect(c.wg.connectCalls, 0);
        } finally {
          c.app.dispose();
        }
      },
    );
  }
  testWidgets('M2 a connection after ready but before confirmation wins', (
    tester,
  ) async {
    final c = _Fixture();
    await c.begin();
    try {
      final stopsBeforeEvent = c.wg.disconnectCalls;
      final gate = Completer<void>();
      c.api
        ..device = device(frankfurt2)
        ..deviceGate = gate;
      await tester.pump(const Duration(seconds: 2));
      expect(c.app.locationMigration?.status, LocationMigrationStatus.ready);
      c.wg
        ..connected = true
        ..protectionActive = true;
      await c.window.announce(ServiceTunnelEvent.connectedElsewhere);
      gate.complete();
      await tester.pump();
      expect(c.store.savedMove, isNull);
      expect(c.app.activeProtocol, VpnProtocol.wireGuard);
      expect(c.wg.disconnectCalls, stopsBeforeEvent);
      expect(c.ovpn.importCalls, 0);
    } finally {
      c.app.dispose();
    }
  });
  for (final action in ['cancel reconnect', 'CLI stop', 'select Paris']) {
    testWidgets('M2 $action while awaiting marker removal', (tester) async {
      final c = _Fixture();
      await c.begin();
      try {
        final gate = Completer<void>();
        c.store.clearMoveGate = gate;
        c.api.device = device(frankfurt2);
        await tester.pump(const Duration(seconds: 2));
        // The store removed the marker but has not acknowledged it yet.
        expect(c.store.savedMove, isNull);
        expect(c.app.migrationReconnectPending, isTrue);
        switch (action) {
          case 'cancel reconnect':
            c.app.cancelMigrationReconnect();
          case 'CLI stop':
            await c.window.announce(ServiceTunnelEvent.disconnectedElsewhere);
          case 'select Paris':
            await c.app.selectLocation(paris);
        }
        expect(c.app.migrationReconnectPending, isFalse);
        gate.complete();
        await tester.pump();
        await tester.pump(const Duration(seconds: 2));

        final choice = action == 'select Paris' ? paris : frankfurt2;
        expect(c.app.isLocationMigrationActive, isFalse);
        expect(c.app.realDeviceLocation?.id, frankfurt2.id);
        expect(c.app.selectedLocation?.id, choice.id);
        expect(c.store.saved, choice.id);
        expect(c.api.pollCalls, 1);
        expect(c.ovpn.importCalls, 0);
        expect(c.wg.connectCalls, 0);
      } finally {
        c.app.dispose();
      }
    });
  }
  testWidgets('M2 CLI account switch during migration confirmation', (
    tester,
  ) async {
    final c = _Fixture();
    await c.begin();
    try {
      final gate = Completer<void>();
      c.api
        ..device = device(frankfurt2)
        ..deviceGate = gate;
      await tester.pump(const Duration(seconds: 2));
      expect(c.app.locationMigration?.status, LocationMigrationStatus.ready);
      expect(c.app.isLoadingDevices, isTrue);

      // The new account uses the same device ID but has its own pending move.
      final otherMove = StoredLocationMigration(
        migrationId: 'migration-2',
        deviceId: marker.deviceId,
        targetLocationId: paris.id,
        userId: account.userId,
        selectionAtStart: paris.id,
      );
      c.store
        ..useOtherSession = true
        ..saved = paris.id
        ..savedMove = otherMove;
      await c.app.refreshDevices();
      await tester.pump();
      expect(c.app.profile, account);
      expect(c.app.devices.single, same(_otherDevice));

      gate.complete();
      await tester.pump();
      await tester.pump(const Duration(seconds: 130));
      expect(c.app.profile, account);
      expect(c.app.currentDeviceId, marker.deviceId);
      expect(c.app.realDeviceLocation?.id, frankfurt1.id);
      expect(c.store.saved, paris.id);
      expect(c.store.savedMove, same(otherMove));
      expect(c.app.migrationReconnectPending, isFalse);
      expect(c.api.pollCalls, 1);
      expect(c.ovpn.importCalls, 0);
      expect(c.wg.connectCalls, 0);
    } finally {
      c.app.dispose();
    }
  });
  for (final otherUser in [false, true]) {
    testWidgets('M2-3 newer WireGuard during wait, another user=$otherUser', (
      tester,
    ) async {
      final c = _Fixture();
      c.ovpn
        ..connected = true
        ..protectionActive = true;
      await c.boot();
      try {
        expect(
          await c.app.prepareLocationChange(frankfurt2),
          LocationChangePreparation.confirmationRequired,
        );
        await c.app.confirmPreparedLocationChange();
        expect(c.app.migrationReconnectPending, isTrue);
        expect(c.wg.disconnectCalls, 0);
        c.api.device = device(frankfurt2);
        c.wg
          ..connected = true
          ..protectionActive = true
          ..ownedByAnotherUser = otherUser;
        await c.window.announce(ServiceTunnelEvent.connectedElsewhere);
        expect(c.app.activeProtocol, VpnProtocol.wireGuard);
        expect(c.app.runtimeOwnedByAnotherUser, otherUser);

        await tester.pump(const Duration(seconds: 2));

        if (otherUser) {
          c.wg
            ..connected = false
            ..protectionActive = false
            ..ownedByAnotherUser = false;
          await c.window.announce(ServiceTunnelEvent.disconnectedElsewhere);
          await tester.pump(const Duration(seconds: 130));
          expect(c.app.runtimeOwnedByAnotherUser, isFalse);
          expect(c.app.vpnStatus, VpnStatus.disconnected);

          expect(
            !c.app.isLocationMigrationActive || c.app.canRefreshMigration,
            isTrue,
          );
        } else {
          expect(c.wg.disconnectCalls, 0);
          expect(c.ovpn.importCalls, 0);
        }
      } finally {
        c.app.dispose();
      }
    });
  }
  for (final status in [
    LocationMigrationStatus.blocked,
    LocationMigrationStatus.draining,
    LocationMigrationStatus.ready,
  ]) {
    testWidgets('M4 $status reply while confirming Paris', (tester) async {
      final c = _Fixture();
      c.store.savedMove = marker;
      c.api.migrationPollFailure = const ApiException(
        statusCode: 503,
        errorCode: 'capacity_unavailable',
        retryAfterSeconds: 2,
      );
      c.ovpn
        ..connected = true
        ..protectionActive = true;
      await c.openParis(tester);
      try {
        expect(c.api.pollCalls, 1);
        c.api
          ..migrationPollFailure = null
          ..device = device(frankfurt2)
          ..pollResults = [move(status)];
        await tester.pump(const Duration(seconds: 2));

        await c.confirmParis(tester);

        expect(c.api.pollCalls, 2);
        expect(c.api.destinations, isEmpty);
        expect(c.ovpn.connected, isTrue);
      } finally {
        c.app.dispose();
      }
    });
  }
  for (final change in [
    'during token',
    'during check',
    'delivered',
    'missed',
    'restart',
    'legacy',
    'unchanged',
  ]) {
    testWidgets('M5 service before deferred reconnect: $change', (
      tester,
    ) async {
      const system = MethodChannel('com.fuzevpn/linux_system');
      const wireguard = MethodChannel('com.fuzevpn/windows_wireguard');
      const openvpn = MethodChannel('com.fuzevpn/windows_openvpn');
      final messenger = tester.binding.defaultBinaryMessenger;
      var generation = 'service:1';
      bool suspended = false;
      bool prepared = false;
      bool connected = false;
      int imports = 0;
      messenger.setMockMethodCallHandler(system, (call) async {
        if (call.method != 'status') return {};
        return {
          'tunnel': connected
              ? {'protocol': 'openvpn', 'connected': true}
              : null,
          if (change != 'legacy') 'stopGeneration': generation,
        };
      });
      for (final channel in [wireguard, openvpn]) {
        messenger.setMockMethodCallHandler(channel, (call) async {
          bool ovpn = channel == openvpn;
          final active = ovpn && (prepared || connected);
          switch (call.method) {
            case 'isAvailable':
              return true;
            case 'suspendForMigration':
              suspended = true;
              return null;
            case 'isConnected':
              if (change == 'during check' && suspended) {
                generation = 'service:2';
                prepared = false;
              }
              return ovpn && connected;
            case 'networkProtectionStatus':
              return {
                'active': active,
                'killSwitch': active,
                'phase': active
                    ? (connected ? 'tunnel' : 'prepared')
                    : 'inactive',
              };
            case 'isNetworkProtectionActive':
              return active;
            case 'getOrCreateCsr':
              return 'fixture-only';
            case 'prepareConnection':
            case 'importAndConnect':
              final request = call.arguments['stopGeneration'];
              if (request != null && request != generation) {
                throw PlatformException(code: 'operation_cancelled');
              }
              if (call.method == 'prepareConnection') {
                prepared = true;
                if (change == 'legacy') return null;
                return {'stopGeneration': generation};
              }
              imports++;
              connected = true;
              return null;
          }
          return null;
        });
      }
      final c = _Fixture();
      c.store.killSwitchSetting = true;
      final app = AppController(api: c.api, store: c.store, window: c.window);
      try {
        await app.initialize();
        expect(
          await app.prepareLocationChange(frankfurt2),
          LocationChangePreparation.selectedLocally,
        );
        if (change == 'during token') {
          c.store.onTokenRead = () => generation = 'service:2';
          await app.startPreparedLocationMigration(connectWhenReady: true);
          expect(generation, 'service:2');
          expect(c.api.startCalls, 0);
          expect(c.store.savedMove, isNull);
          expect(imports, 0);
          return;
        }
        await app.quickConnect();
        if (change == 'during check') {
          expect(suspended, isTrue);
          expect(c.api.startCalls, 0);
          expect(c.store.savedMove, isNull);
          expect(imports, 0);
          return;
        }
        expect(app.migrationReconnectPending, isTrue);
        expect(prepared, isTrue);
        expect(c.api.startCalls, 1);
        if (change != 'unchanged') {
          generation = change == 'restart' ? 'next-service:1' : 'service:2';
          prepared = false;
        }
        if (change == 'delivered') {
          await c.window.announce(ServiceTunnelEvent.disconnectedElsewhere);
        }
        c.api.device = device(frankfurt2);
        await tester.pump(const Duration(seconds: 2));

        expect(c.store.savedMove, isNull);
        expect(imports, change == 'unchanged' ? 1 : 0);
        if (change == 'legacy') {
          expect(
            app.locationMigrationError,
            contains('maintenant vous connecter'),
          );
        }
      } finally {
        app.dispose();
        for (final channel in [system, wireguard, openvpn]) {
          messenger.setMockMethodCallHandler(channel, null);
        }
      }
    });
  }
  for (final status in [401, 404, 409]) {
    testWidgets('M5 an unreadable $status does not end the move', (
      tester,
    ) async {
      final c = _Fixture();
      c.store.savedMove = marker;
      c.api.migrationPollFailure = ApiException.fromResponse(
        statusCode: status,
        body: null,
      );
      await c.boot();
      try {
        expect(c.api.pollCalls, 1);
        c.api
          ..migrationPollFailure = null
          ..device = device(frankfurt2);
        await tester.pump(const Duration(seconds: 2));
        expect(c.api.pollCalls, 2);
        expect(c.app.realDeviceLocation?.id, frankfurt2.id);
        expect(c.store.savedMove, isNull);
      } finally {
        c.app.dispose();
      }
    });
  }

  for (final relaunch in [false, true]) {
    testWidgets('M6 retry after 300 s, relaunch=$relaunch', (tester) async {
      final c = _Fixture();
      c.store.savedMove = marker;
      c.api.migrationPollFailure = ApiException.fromResponse(
        statusCode: 429,
        body: '{"error":"rate_limited"}',
        retryAfterHeader: '300',
      );
      AppController createApp() => AppController(
        api: c.api,
        store: c.store,
        window: c.window,
        wireguard: c.wg,
        openVpn: c.ovpn,
        now: tester.binding.clock.now,
      );
      var app = createApp();
      try {
        await app.initialize();
        expect(c.api.pollCalls, 1);
        expect(app.canRefreshMigration, isTrue);
        expect(app.isLocationMigrationPaused, isTrue);
        expect(app.migrationRetryPending, isTrue);
        await app.pollLocationMigrationNow();
        expect(c.api.pollCalls, 1);
        await tester.pump(const Duration(seconds: 119));
        expect(c.api.pollCalls, 1);
        await tester.pump(const Duration(seconds: 1));
        expect(c.api.pollCalls, 1);
        if (relaunch) {
          app.dispose();
          app = createApp();
          await app.initialize();
        }
        await tester.pump(const Duration(seconds: 179));
        expect(app.migrationRetryPending, isTrue);
        await app.pollLocationMigrationNow();
        expect(c.api.pollCalls, 1);
        await tester.pump(const Duration(seconds: 1));
        expect(app.migrationRetryPending, isFalse);
        c.api
          ..migrationPollFailure = null
          ..device = device(frankfurt2);
        await app.pollLocationMigrationNow();
        expect(c.api.pollCalls, 2);
        expect(c.store.savedMove, isNull);
      } finally {
        app.dispose();
      }
    });
  }

  for (final failMarker in [false, true]) {
    testWidgets(
      'M7 sign-out aborts during migration, marker write failure=$failMarker',
      (tester) async {
        final c = _Fixture();
        c.store
          ..failSignOut = true
          ..failMarker = failMarker;
        await c.begin();
        try {
          await c.app.signOut();
          expect(c.app.profile?.userId, 'user-1');
          expect(c.app.currentDeviceId, 'device-1');
          c.api.device = device(frankfurt2);
          await tester.pump(const Duration(seconds: 130));

          expect(c.ovpn.importCalls, 0);
          expect(c.app.canRefreshMigration, isTrue);
          expect(c.app.migrationReconnectPending, isFalse);
          await c.app.pollLocationMigrationNow();
          expect(c.app.realDeviceLocation?.id, frankfurt2.id);
          expect(c.ovpn.importCalls, 0);
        } finally {
          c.app.dispose();
        }
      },
    );
  }
  for (final bound in [false, true]) {
    testWidgets('M8 a move needs the device of this computer, bound=$bound', (
      tester,
    ) async {
      final c = _Fixture();
      c.ovpn
        ..connected = true
        ..protectionActive = true;
      await c.boot();
      try {
        c.app.currentDeviceId = null;
        if (!bound) c.store.binding = null;
        expect(
          await c.app.prepareLocationChange(paris),
          LocationChangePreparation.confirmationRequired,
        );
        await c.app.confirmPreparedLocationChange();
        if (bound) {
          // The shared binding names it: the confirmed change goes on.
          expect(c.app.currentDeviceId, 'device-1');
          expect(c.api.startCalls, 1);
        } else {
          expect(c.app.activeProtocol, VpnProtocol.openVpn);
          expect(c.api.startCalls, 0);
          expect(c.app.locationMigrationNotice, isNotNull);
        }
      } finally {
        c.app.dispose();
      }
    });
  }
  testWidgets('M8 storage read fails between opening and submitting dialog', (
    tester,
  ) async {
    final c = _Fixture();
    c.ovpn
      ..connected = true
      ..protectionActive = true;
    await c.openParis(tester);
    try {
      c.store.failRead = true;
      await c.confirmParis(tester);

      expect(c.app.activeProtocol, VpnProtocol.openVpn);
      expect(c.api.startCalls, 0);

      expect(c.app.errorMessage ?? c.app.locationMigrationNotice, isNotNull);
      expect(find.byType(SnackBar), findsOneWidget);
    } finally {
      c.app.dispose();
    }
  });
}
