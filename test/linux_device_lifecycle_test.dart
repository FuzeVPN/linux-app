// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/l10n/date_time_format.dart';
import 'package:fuzevpn_linux/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/audit_fixtures.dart' as fixture;

const _other = VpnDevice(
  deviceId: 'other-id',
  name: 'Laptop',
  location: fixture.source,
  createdAt: null,
);

class _Store extends fixture.ProbeStore {
  Completer<String?>? read;
  bool failClear = false;
  String? saved = 'synthetic';
  @override
  Future<void> saveToken(String value) async => saved = value;
  @override
  Future<String?> token() async => read == null ? saved : read!.future;
  @override
  Future<void> clearToken() async {
    if (failClear) throw StateError('simulated');
  }
}

class _Api extends fixture.ProbeApi {
  List<VpnDevice> devicesOnServer = [fixture.device, _other];
  void Function()? onRegistered;
  final removed = Completer<void>();
  final reading = Completer<void>();
  bool failRead = false;
  int reads = 0;
  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic');
  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    final config = await super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
    devicesOnServer.add(fixture.device);
    onRegistered?.call();
    return config;
  }

  Completer<void>? removalReply;
  Completer<void>? readReply;
  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    devicesOnServer.removeWhere((d) => d.deviceId == deviceId);
    removed.complete();
    await removalReply?.future;
  }

  @override
  Future<DeviceList> devices(String token) async {
    reads++;
    if (!reading.isCompleted) reading.complete();
    if (failRead) throw StateError('unavailable');
    await readReply?.future;
    return DeviceList(limit: 2, devices: [...devicesOnServer]);
  }
}

class _EnrollmentStore extends _Store {
  _EnrollmentStore(this.binding);

  String? binding;
  int writes = 0;
  final verifying = Completer<void>();

  @override
  Future<String?> token() {
    if (read != null && !verifying.isCompleted) verifying.complete();
    return super.token();
  }

  @override
  Future<String?> currentDeviceId() async => binding;
  @override
  Future<void> saveCurrentDeviceId(String value) async {
    writes++;
    binding = value;
  }
}

class _Wireguard extends fixture.ProbeWireGuard {
  int resets = 0;
  int awg = 0;
  bool switchAccounts = false;
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {
    if (switchAccounts) connected = false;
  }

  @override
  Future<void> resetIdentity() async {
    resets++;
    await super.resetIdentity();
  }

  @override
  Future<void> resetAmneziaWgIdentity() async {
    awg++;
  }
}

AppController _controller({_Api? api, _Store? store, _Wireguard? wg}) {
  final c = fixture.makeController(api: api, store: store, wg: wg)
    ..profile = fixture.account
    ..currentDeviceId = fixture.device.deviceId
    ..devices = [fixture.device, _other]
    ..isLoadingLocations = false
    ..isInitialized = true;
  if (wg?.connected == true) {
    c.vpnStatus = VpnStatus.connected;
    c.activeProtocol = VpnProtocol.wireGuard;
  }
  addTearDown(c.dispose);
  return c;
}

class _Window extends fixture.ProbeWindow {
  ServiceTunnelEventHandler? event;
  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) {
    event = handler;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
  });
  tearDown(() {
    PlatformFeatures.debugLinuxOverride = false;
  });

  test(
    'only simultaneous removals of the same device share their result',
    () async {
      final store = _Store()..read = Completer<String?>();
      final api = _Api();
      final c = _controller(store: store, api: api);
      final a = c.revokeDevice(_other);
      expect(c.revokingDeviceId, _other.deviceId);
      expect(c.revokeDevice(_other), same(a));
      final b = c.revokeDevice(fixture.device);
      store.read!.complete('simulated');
      expect(await a, DeviceRevocationResult.revoked);
      expect(await b, DeviceRevocationResult.failed);
      expect(api.devicesOnServer, [fixture.device]);
    },
  );

  test('local read failure preserves the last list until retry', () async {
    final store = _Store()..read = Completer<String?>();
    final c = _controller(store: store, api: _Api());
    final op = c.refreshDevices();
    store.read!.completeError(StateError('simulated'));
    await op;
    expect(c.profile, isNotNull);
    expect(
      [c.devices.length, c.devicesReachable, c.deviceErrorMessage != null],
      [2, false, true],
    );
    store.read = null;
    await c.refreshDevices();
    expect(c.devicesReachable, isTrue);
    expect(c.deviceErrorMessage, isNull);
  });

  for (final scenario in ['refresh', 'sign out', 'control']) {
    test('current-device removal with $scenario', () async {
      final wg = _Wireguard()
        ..connected = true
        ..protectionActive = true;
      final api = _Api()..removalReply = Completer<void>();
      final c = _controller(api: api, wg: wg);
      final op = c.revokeDevice(fixture.device);
      await api.removed.future;
      final other = switch (scenario) {
        'refresh' => c.refreshDevices(),
        'sign out' => c.signOut(),
        _ => Future<void>.value(),
      };
      // Allow the GET to finish first, even if it is deferred until DELETE.
      await Future<void>.delayed(Duration.zero);
      api.removalReply!.complete();
      final result = await op;
      await other;
      expect(result, DeviceRevocationResult.revoked);
      expect([wg.connected, wg.resets, wg.awg], [false, 1, 1]);
    });
  }

  test('a failed sign-out releases an outstanding device refresh', () async {
    final api = _Api()..readReply = Completer<void>();
    final store = _Store()..failClear = true;
    final c = _controller(store: store, api: api);
    final op = c.refreshDevices();
    await api.reading.future;
    expect(c.isLoadingDevices, isTrue);
    await c.signOut();
    expect(c.isLoadingDevices, isFalse);
    api.readReply!.complete();
    await op;
    expect(api.reads, 2);
    expect(c.profile, isNotNull);
    expect(c.isLoadingDevices, isFalse);
  });

  test('a replacement binding is never reset by an old removal', () async {
    final wg = _Wireguard()..connected = true;
    final api = _Api()..removalReply = Completer<void>();
    final c = _controller(api: api, wg: wg);
    final op = c.revokeDevice(fixture.device);
    await api.removed.future;
    c.currentDeviceId = _other.deviceId;
    api.removalReply!.complete();
    expect(await op, DeviceRevocationResult.revokedWithLocalCleanupWarning);
    expect(c.currentDeviceId, _other.deviceId);
    expect([wg.connected, wg.resets, wg.awg], [true, 0, 0]);
  });

  for (final bound in [true, false]) {
    test(
      'stop during post-registration session check (bound=$bound)',
      () async {
        final store = _EnrollmentStore(bound ? _other.deviceId : null);
        final api = _Api()
          ..devicesOnServer = [_other]
          ..onRegistered = () => store.read = Completer<String?>();
        final wg = _Wireguard();
        final app = fixture.makeController(api: api, store: store, wg: wg);
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.currentDeviceId, store.binding);

        final connect = app.quickConnect();
        await Future.any([connect, store.verifying.future]);
        expect(store.verifying.isCompleted, isTrue);
        final stop = app.disconnectVpn();
        store.read!.complete(store.saved);
        await Future.wait([connect, stop]);

        // Only a first registration owns a new quota slot after cancellation.
        final expected = bound ? _other.deviceId : fixture.device.deviceId;
        expect(store.writes, bound ? 0 : 1);
        expect(store.binding, expected);
        expect(app.currentDeviceId, expected);
        expect(wg.connectCalls, 0);
        expect(app.vpnStatus, VpnStatus.disconnected);
      },
    );
  }

  for (final protocol in VpnProtocol.values) {
    test(
      'first registration updates the quota on entering Devices ($protocol)',
      () async {
        const source = Location(
          id: 'source',
          city: 'Source',
          countryCode: 'DE',
          displayName: 'Source',
          supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
        );
        final api = _Api()..devicesOnServer = [_other];
        final app = _controller(api: api)
          ..locations = [source]
          ..selectedLocation = source
          ..currentDeviceId = null
          ..vpnProtocol = protocol
          ..protocolPreference = protocol == VpnProtocol.wireGuard
              ? VpnProtocolPreference.wireGuard
              : VpnProtocolPreference.openVpn
          ..openVpnRuntimeAvailable = true;
        await app.refreshDevices();
        expect(app.devices, [_other]);
        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.currentDeviceId, fixture.device.deviceId);
        api.failRead = true;
        app.selectSection(AppSection.devices);
        await Future<void>.delayed(Duration.zero);
        expect(app.devicesReachable, isFalse);
        expect(app.devices, [_other]);
        expect(app.currentDeviceId, fixture.device.deviceId);
        app.selectSection(AppSection.connection);
        api.failRead = false;
        app.selectSection(AppSection.devices);
        await Future<void>.delayed(Duration.zero);
        expect(app.devices.length, app.deviceLimit);
        expect(app.devices, contains(fixture.device));
      },
    );
  }

  test(
    'a page already open at first registration receives the binding',
    () async {
      final api = _Api()..devicesOnServer = [];
      final app = _controller(api: api)
        ..locations = [fixture.source]
        ..selectedLocation = fixture.source
        ..currentDeviceId = null
        ..devices = const []
        ..section = AppSection.devices;
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      await Future<void>.delayed(Duration.zero);
      expect(app.devices, [fixture.device]);
      expect(api.reads, 1);
    },
  );

  testWidgets('a failed refresh keeps previous rows without a free quota', (
    tester,
  ) async {
    final app = ConnectionUxController()
      ..section = AppSection.devices
      ..devices = [fixture.device]
      ..devicesReachable = false
      ..deviceErrorMessage =
          'La liste de vos appareils ne peut pas être chargée pour le moment.';
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text(fixture.device.name), findsOneWidget);
    expect(find.text('Aucun appareil VPN'), findsNothing);
    expect(find.textContaining('Places disponibles'), findsNothing);
    expect(find.text('Réessayer'), findsOneWidget);
    final action = find.byKey(
      ValueKey('device-remove-${fixture.device.deviceId}'),
    );
    expect(tester.widget<TextButton>(action).onPressed, isNull);
  });

  testWidgets('changing account from a running VPN displays a warning', (
    tester,
  ) async {
    final app = ConnectionUxController()
      ..profile = null
      ..vpnStatus = VpnStatus.connected;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Mon compte'));
    await tester.pumpAndSettle();
    expect(
      find.text('Changer de compte interrompt la connexion VPN en cours.'),
      findsOneWidget,
    );
  });

  for (final switchAccounts in [true, false]) {
    test(
      'sign-in reconciles the running tunnel before a service event (switch=$switchAccounts)',
      () async {
        final window = _Window();
        final wg = _Wireguard()
          ..connected = true
          ..switchAccounts = switchAccounts;
        final app = fixture.makeController(
          api: _Api(),
          wg: wg,
          store: _Store()..saved = null,
          window: window,
        );
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.profile, isNull);
        final ok = await app.signIn(
          email: 'synthetic@example.invalid',
          password: 'synthetic',
        );
        expect(ok, isTrue);
        expect(app.vpnStatus == VpnStatus.connected, !switchAccounts);
        if (switchAccounts) {
          await window.event!(ServiceTunnelEvent.disconnected, [
            DateTime.now(),
          ]);
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(wg.reconnectCalls, 0);
        }
      },
    );
  }

  for (final language in [AppLanguage.french, AppLanguage.kinyarwanda]) {
    testWidgets(
      'same-name device rows and dialogs stay distinguishable (${language.name})',
      (tester) async {
        final app = ConnectionUxController()
          ..language = language
          ..section = AppSection.devices
          ..devices = [
            for (final i in [1, 2])
              VpnDevice(
                deviceId: '$i-123456',
                name: 'FuzeVPN -- Linux',
                location: fixture.source,
                createdAt: DateTime(2026, 12, 10, 11, 45),
              ),
          ];
        addTearDown(app.dispose);
        tester.view.physicalSize = const Size(1080, 640);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        final date = formatAppDateTime(
          app.devices.first.createdAt!,
          language.locale!,
        );
        for (final device in app.devices) {
          final row = find.byKey(ValueKey('device-row-${device.deviceId}'));
          final details = find.descendant(
            of: row,
            matching: find.textContaining('#${device.deviceId}'),
          );
          final label = tester.widget<Text>(details).data!;
          expect(label, contains(date));
          expect(label, contains(fixture.source.displayName));
          await tester.tap(
            find.byKey(ValueKey('device-remove-${device.deviceId}')),
          );
          await tester.pumpAndSettle();
          expect(
            find.descendant(
              of: find.byType(AlertDialog),
              matching: find.text(label),
            ),
            findsOneWidget,
          );
          await tester.tap(
            find.text(AppStrings.forLanguage(language).text('Annuler')),
          );
          await tester.pumpAndSettle();
        }
      },
    );
  }
}
