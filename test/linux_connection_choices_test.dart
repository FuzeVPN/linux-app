// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as f;

const _source = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const _target = Location(
  id: 'target',
  city: 'Target',
  countryCode: 'FR',
  displayName: 'Target',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

class _Api extends f.ProbeApi {
  String deviceLocation = _source.id;
  String? profileLocation;
  bool lockDeviceOnce = false;
  String? attachedProfileState;
  int attempts = 0;
  int revocations = 0;

  @override
  Future<DeviceList> devices(String token) async {
    if (!lockDeviceOnce) return super.devices(token);
    return DeviceList(
      limit: 2,
      devices: [
        VpnDevice(
          deviceId: f.device.deviceId,
          name: 'Linux',
          createdAt: null,
          location: _source,
          hasOpenVpnProfile: true,
          hasWireGuardProfile: true,
          hasAmneziaWgProfile: false,
        ),
      ],
    );
  }

  @override
  Future<DeviceProfiles> deviceProfiles({
    required String token,
    required String deviceId,
  }) async => DeviceProfiles(
    profiles: [
      const VpnProfile(
        protocol: DeviceProfileProtocol.wireGuard,
        status: 'active',
      ),
      const VpnProfile(
        protocol: DeviceProfileProtocol.openVpn,
        status: 'active',
      ),
      if (attachedProfileState case final state?)
        VpnProfile(protocol: DeviceProfileProtocol.amneziaWg, status: state),
    ],
  );

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    revocations++;
  }

  @override
  Future<List<Location>> locations() async => [_source, _target];

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    attempts++;
    if (lockDeviceOnce && attempts == 1) {
      throw const ApiException(
        statusCode: 409,
        errorCode: 'device_location_locked',
        observedHttpStatus: 409,
      );
    }
    deviceLocation = locationId;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    profileLocation = deviceLocation;
    return super.createOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
    );
  }
}

class _WireGuard extends f.ProbeWireGuard {
  bool unavailableBeforeRegistration = false;
  bool? reconnectResult = true;

  @override
  Future<bool> reconnect() async {
    if (reconnectResult == true) return super.reconnect();
    reconnectCalls++;
    if (reconnectResult == null) {
      throw PlatformException(code: 'tunnel_failure');
    }
    return false;
  }

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    if (unavailableBeforeRegistration) {
      throw PlatformException(code: 'broker_unavailable');
    }
    return super.getOrCreatePublicKey(accountId: accountId);
  }
}

class _OpenVpn extends f.ProbeOpenVpn {
  bool failOnce = false;
  bool installed = true;
  int checks = 0;
  int deleted = 0;
  void Function()? duringDisconnect;

  @override
  Future<void> disconnect() async {
    duringDisconnect?.call();
    await super.disconnect();
  }

  @override
  Future<void> deleteProfile() async {
    deleted++;
    await super.deleteProfile();
  }

  @override
  Future<bool> isAvailable() async {
    checks++;
    if (failOnce) {
      failOnce = false;
      throw PlatformException(code: 'broker_unavailable');
    }
    return installed;
  }

  @override
  Future<bool> reconnect() async => connected = true;
}

class _Store extends f.ProbeStore {
  String? preference = 'wireguard';
  String deviceId = f.device.deviceId;
  String? retainedProfile;

  @override
  Future<String?> amneziaWgDeviceId() async => retainedProfile;

  @override
  Future<String?> currentDeviceId() async => deviceId;

  @override
  Future<String?> vpnProtocol() async => preference;
}

class _Harness {
  final api = _Api();
  final store = _Store();
  final window = f.ProbeWindow();
  final wg = _WireGuard();
  final ovpn = _OpenVpn();
  late final app = AppController(
    api: api,
    store: store,
    window: window,
    wireguard: wg,
    openVpn: ovpn,
  );
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  test('sans préférence enregistrée, le lancement garde Automatique', () async {
    final h = _Harness();
    addTearDown(h.app.dispose);
    h.store.preference = null;
    await h.app.initialize();
    expect(h.app.protocolPreference, VpnProtocolPreference.automatic);
    await h.app.quickConnect();
    expect(h.app.protocolPreference, VpnProtocolPreference.automatic);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
  });

  for (final scenario in [
    'unchanged',
    'replacement',
    'attachment',
    'late attachment',
    'activating',
    'active',
  ]) {
    test('vérification de la liaison avant révocation ($scenario)', () async {
      final h = _Harness();
      addTearDown(h.app.dispose);
      h.api.lockDeviceOnce = true;
      if (scenario == 'attachment') {
        h.store.retainedProfile = f.device.deviceId;
      } else if (scenario == 'activating' || scenario == 'active') {
        h.api.attachedProfileState = scenario;
      }
      if (scenario == 'replacement') {
        h.ovpn.duringDisconnect = () => h.store.deviceId = 'new-device';
      } else if (scenario == 'late attachment') {
        h.ovpn.duringDisconnect = () =>
            h.store.retainedProfile = f.device.deviceId;
      }
      await h.app.initialize();
      await h.app.selectLocation(_target);
      await h.app.quickConnect();
      final unchanged = scenario == 'unchanged';
      expect(h.api.revocations, unchanged ? 1 : 0);
      expect(h.ovpn.deleted, unchanged ? 1 : 0);
      expect(h.api.attempts, unchanged ? 2 : 1);
      if (scenario == 'replacement') expect(h.store.deviceId, 'new-device');
    });
  }

  testWidgets('la reprise ne suit pas une nouvelle suggestion', (tester) async {
    final h = _Harness();
    h.store.killSwitchSetting = false;
    h.wg.reconnectResult = false;
    try {
      await h.app.initialize();
      await h.app.quickConnect();
      h.wg.connected = h.wg.protectionActive = false;
      await h.app.checkTunnelHealthNow();
      await h.app.checkTunnelHealthNow();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      h.app.selectedLocation = _target;
      await tester.pump(const Duration(seconds: 45));
      expect(h.api.attempts, 1);
      expect(h.api.deviceLocation, _source.id);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    } finally {
      h.app.dispose();
    }
  });

  for (final native in [true, false, null]) {
    testWidgets('une sélection locale annule la reprise ($native)', (
      tester,
    ) async {
      final h = _Harness();
      h.store.killSwitchSetting = false;
      h.wg.reconnectResult = native;
      try {
        await h.app.initialize();
        await h.app.quickConnect();
        expect(h.app.tunnelLocationId, _source.id);
        h.wg.connected = h.wg.protectionActive = false;
        await h.app.checkTunnelHealthNow();
        await h.app.checkTunnelHealthNow();
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        h.store.selectionGate = Completer<void>();
        final selection = h.app.prepareLocationChange(_target);
        await tester.pump(const Duration(seconds: 4));
        h.store.selectionGate!.complete();
        expect(await selection, LocationChangePreparation.selectedLocally);
        await tester.pump(const Duration(seconds: 5));
        expect(h.wg.reconnectCalls, 0);
        expect(h.api.deviceLocation, _source.id);
        expect(h.app.selectedLocation, _target);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
      } finally {
        h.app.dispose();
      }
    });
  }

  for (final slow in [false, true]) {
    testWidgets('la destination remplace la reprise en attente, lent = $slow', (
      tester,
    ) async {
      final h = _Harness();
      try {
        await h.app.initialize();
        await h.app.quickConnect();
        await h.window.listener!(WindowsConnectivityEvent.systemResumed);
        await h.app.prepareLocationChange(_target);
        if (slow) h.store.selectionGate = Completer<void>();
        final moving = h.app.confirmPreparedLocationChange();
        if (slow) {
          await tester.pump(const Duration(seconds: 3));
          h.store.selectionGate!.complete();
        }
        await moving;
        await tester.pump(const Duration(seconds: 5));
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.tunnelLocationId, _target.id);
        expect(h.wg.reconnectCalls, 0);
      } finally {
        h.app.dispose();
      }
    });
  }

  for (final openVpn in [false, true]) {
    testWidgets(
      'la préférence survit à la reprise de l’autre protocole ($openVpn)',
      (tester) async {
        final h = _Harness();
        h.store.preference = openVpn ? 'openvpn' : 'wireguard';
        h.wg.connected = h.wg.protectionActive = openVpn;
        h.ovpn.connected = h.ovpn.protectionActive = !openVpn;
        try {
          await h.app.initialize();
          await h.window.listener!(WindowsConnectivityEvent.systemResumed);
          await tester.pump(const Duration(seconds: 3));
          expect(
            h.app.activeProtocol,
            openVpn ? VpnProtocol.wireGuard : VpnProtocol.openVpn,
          );
          await h.app.disconnectVpn();
          await h.app.quickConnect();
          expect(
            h.app.activeProtocol,
            openVpn ? VpnProtocol.openVpn : VpnProtocol.wireGuard,
          );
          expect(h.wg.connectCalls, openVpn ? 0 : 1);
          expect(h.ovpn.importCalls, openVpn ? 1 : 0);
        } finally {
          h.app.dispose();
        }
      },
    );
  }

  testWidgets(
    'une sonde OpenVPN indisponible est retentée avant la connexion',
    (tester) async {
      final h = _Harness();
      h.store.preference = 'openvpn';
      h.ovpn.failOnce = true;
      try {
        await h.app.initialize();
        expect(h.app.runtimeVerificationPending, isFalse);
        expect(h.ovpn.checks, 1);
        await h.app.quickConnect();
        expect(h.ovpn.checks, 2);
        expect(h.app.activeProtocol, VpnProtocol.openVpn);
      } finally {
        h.app.dispose();
      }
    },
  );

  test('une sonde OpenVPN encore indisponible reste réessayable', () async {
    final h = _Harness();
    addTearDown(h.app.dispose);
    h.store.preference = 'openvpn';
    h.ovpn.failOnce = true;
    await h.app.initialize();
    h.ovpn.failOnce = true;
    await h.app.quickConnect();
    expect(h.ovpn.checks, 2);
    expect(h.app.errorMessage, contains('ne répond pas'));
    expect(h.ovpn.importCalls, 0);
    await h.app.toggleConnection();
    expect(h.ovpn.checks, 3);
    expect(h.app.activeProtocol, VpnProtocol.openVpn);
  });

  test(
    'OpenVPN installé après un refus : l’essai suivant se connecte',
    () async {
      final h = _Harness();
      addTearDown(h.app.dispose);
      h.store.preference = 'openvpn';
      h.ovpn.installed = false;
      await h.app.initialize();
      await h.app.quickConnect();
      expect(h.app.errorMessage, contains('n’est pas installé'));
      expect(h.ovpn.importCalls, 0);
      h.ovpn.installed = true;
      await h.app.quickConnect();
      expect(h.app.errorMessage, isNull);
      expect(h.app.activeProtocol, VpnProtocol.openVpn);
    },
  );

  test('aucun repli direct avant inscription sur la destination', () async {
    final h = _Harness();
    addTearDown(h.app.dispose);
    h.store.preference = 'auto';
    h.wg.unavailableBeforeRegistration = true;
    await h.app.initialize();
    await h.app.selectLocation(_target);
    await h.app.quickConnect();
    expect(h.api.deviceLocation, _source.id);
    expect(h.api.profileLocation, isNull);
    expect(h.ovpn.importCalls, 0);
    expect(h.app.tunnelLocationId, isNull);
    expect(h.app.activeProtocol, isNull);
  });

  for (final automatic in [false, true]) {
    test(
      'aucun repli OpenVPN après changement de serveur, automatique = $automatic',
      () async {
        final h = _Harness();
        addTearDown(h.app.dispose);
        h.store.preference = automatic ? 'auto' : 'wireguard';
        await h.app.initialize();
        await h.app.quickConnect();
        expect(h.app.activeProtocol, VpnProtocol.wireGuard);
        await h.app.prepareLocationChange(_target);
        h.wg.failConnect = true;
        await h.app.confirmPreparedLocationChange();
        expect(h.api.deviceLocation, _target.id);
        expect(h.app.selectedLocation?.id, _target.id);
        expect(h.ovpn.importCalls, 0);
        expect(h.api.profileLocation, isNull);
        expect(h.app.tunnelLocationId, isNull);
        expect(h.app.activeProtocol, isNull);
      },
    );
  }
}
