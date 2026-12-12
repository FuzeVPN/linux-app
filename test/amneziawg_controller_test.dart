// SPDX-License-Identifier: MPL-2.0
// The controller's AmneziaWG connection in Linux mode, with a service that
// has the engine and a store that keeps the profile (the shared doubles
// have neither): the refusals that must come before any protection, the
// nominal connection, a location change and the sign-out. Synthetic values
// only; no request leaves the test.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/connectivity_probe.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart' as f;

const _capability = AmneziaWgCapability(
  protocolVersions: ['3.1'],
  ipFamilies: {IpFamily.ipv4},
);
const _alpha = Location(
  id: 'alpha-01',
  city: 'Alpha',
  countryCode: 'DE',
  displayName: 'Alpha 1',
  amneziaWg: _capability,
);
const _beta = Location(
  id: 'beta-01',
  city: 'Beta',
  countryCode: 'PL',
  displayName: 'Beta 1',
  amneziaWg: _capability,
);
const _user = UserProfile(
  userId: 'user-awg',
  email: 'amneziawg@example.invalid',
  firstName: 'Amnezia',
  emailVerified: true,
);
const _deviceId = 'dev-awg-01';

const _update =
    'Une mise à jour de FuzeVPN est nécessaire pour utiliser AmneziaWG.';
const _apiUnreachable =
    'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';
const _unavailable = 'Ce protocole n’est pas disponible sur cet emplacement.';
const _blocked =
    'Votre connexion Internet fonctionne, mais le service FuzeVPN est injoignable. Il est peut-être bloqué sur ce réseau.';

// Synthetic keys: 32 bytes, never a real secret.
final _serverKey = base64.encode(List.filled(32, 7));
final _headerKey = base64.encode(List.generate(32, (i) => i + 1));
final _amneziaWgKey = base64.encode(List.filled(32, 9));
final _otherAmneziaWgKey = base64.encode(List.filled(32, 11));

/// The ready profile of [_deviceId] on [locationId].
AmneziaWgProfile _profile(String locationId) => AmneziaWgProfile.fromJson(
  {
    'schema_version': 1,
    'protocol': 'amneziawg',
    'protocol_version': '3.1',
    'device_id': _deviceId,
    'location_id': locationId,
    'state': 'ready',
    'endpoint': locationId == _alpha.id
        ? '192.0.2.10:51821'
        : '192.0.2.20:51821',
    'server_public_key': _serverKey,
    'ip_families': ['ipv4'],
    'addresses': ['10.240.0.2/32'],
    'allowed_ips': ['0.0.0.0/0'],
    'dns': ['10.240.0.1'],
    'mtu': 1280,
    'persistent_keepalive_seconds': 25,
    'parameters': {
      'S1': 16,
      'S2': 16,
      'S3': 16,
      'S4': 16,
      'H1': '1',
      'H2': '2',
      'H3': '3',
      'H4': '4',
      'HeaderProtectionKey': _headerKey,
      'RandomTrailers': true,
      'DisableCookies': false,
    },
  },
  expectedDeviceId: _deviceId,
  protocolVersions: const ['3.1'],
);

String _record(String locationId, {String? publicKey}) =>
    AmneziaWgProfileRecord(
      userId: _user.userId,
      publicKey: publicKey ?? _amneziaWgKey,
      profile: _profile(locationId),
    ).encode();

/// The API of the contract, as far as the controller uses it: a device
/// registered on one location, which a profile holds there until it is
/// removed. [events] is the order of what the application asked.
class _Api extends f.ProbeApi {
  _Api(this.events);

  final List<String> events;
  // Throws on the public catalog and on the device's registration.
  bool unreachable = false;
  // Throws on the device's registration only: the catalog was read before
  // the API went out of reach.
  bool registrationUnreachable = false;
  String? deviceLocation;
  String? profileLocation;
  final attachments =
      <
        ({
          String deviceId,
          String publicKey,
          String protocolVersion,
          bool dualStack,
        })
      >[];

  @override
  Future<UserProfile> me(String token) async => _user;

  @override
  Future<List<Location>> locations() async {
    if (unreachable) throw const SocketException('synthetic');
    return const [_alpha, _beta];
  }

  @override
  Future<DeviceList> devices(String token) async => DeviceList(
    limit: 2,
    devices: [
      if (deviceLocation != null)
        const VpnDevice(
          deviceId: _deviceId,
          name: 'AmneziaWG',
          location: _alpha,
          createdAt: null,
        ),
    ],
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('register $locationId');
    if (unreachable || registrationUnreachable) {
      throw const SocketException('synthetic');
    }
    if (profileLocation != null && profileLocation != locationId) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        errorCode: 'device_location_locked',
        observedHttpStatus: HttpStatus.conflict,
      );
    }
    deviceLocation = locationId;
    return const DeviceConfiguration(
      deviceId: _deviceId,
      address: '10.8.0.2/32',
      dns: ['10.8.0.1'],
      serverPublicKey: 'server-public-key',
      endpoint: '203.0.113.10:51820',
      allowedIps: ['0.0.0.0/0'],
    );
  }

  @override
  Future<AmneziaWgProfileAnswer> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) async {
    events.add('attach $deviceLocation');
    attachments.add((
      deviceId: deviceId,
      publicKey: publicKey,
      protocolVersion: protocolVersion,
      dualStack: dualStack,
    ));
    profileLocation = deviceLocation;
    return (profile: _profile(deviceLocation!), retryAfterSeconds: null);
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    events.add('revoke $profileLocation');
    profileLocation = null;
  }
}

/// A store that keeps the AmneziaWG profile record, as fuzevpnd's vault.
class _Store extends f.ProbeStore {
  _Store(this.events, {this.record});

  final List<String> events;
  String? record;
  int clears = 0;

  @override
  Future<String?> vpnProtocol() async => 'amneziawg';
  @override
  Future<String?> currentDeviceId() async => _deviceId;
  @override
  Future<String?> selectedLocation() async => _alpha.id;
  @override
  Future<void> saveSelectedLocation(String value) async {}

  @override
  Future<AmneziaWgProfileRecord?> amneziaWgProfile({
    required String userId,
    required String deviceId,
    required List<String> protocolVersions,
  }) async => AmneziaWgProfileRecord.decode(
    record,
    userId: userId,
    deviceId: deviceId,
    protocolVersions: protocolVersions,
  );

  @override
  Future<void> saveAmneziaWgProfile(String value) async {
    events.add('keep');
    record = value;
  }

  @override
  Future<void> clearAmneziaWgProfile() async {
    events.add('erase');
    clears++;
    record = null;
  }

  AmneziaWgProfileRecord? get kept => AmneziaWgProfileRecord.decode(
    record,
    userId: _user.userId,
    deviceId: _deviceId,
    protocolVersions: const ['3.1'],
  );
}

/// A service with the AmneziaWG engine.
class _WireGuard extends f.ProbeWireGuard {
  _WireGuard(this.events);

  final List<String> events;
  AmneziaWgEngineInfo? engine = const AmneziaWgEngineInfo(
    engine: 'amneziawg-go',
    version: '3.1.20260814',
    protocolVersions: ['3.1'],
  );
  // The service does not answer system.hello.
  bool helloFails = false;
  bool viaAmneziaWg = false;
  final profiles = <AmneziaWgProfile>[];

  @override
  Future<AmneziaWgEngineInfo?> amneziaWgEngine() async {
    if (helloFails) throw PlatformException(code: 'broker_unavailable');
    return engine;
  }

  @override
  Future<String> getOrCreateAmneziaWgPublicKey({
    required String accountId,
  }) async => _amneziaWgKey;

  @override
  Future<StealthTunnelState> tunnelTransport() async =>
      connected && viaAmneziaWg
      ? StealthTunnelState.amneziaWgTunnel
      : StealthTunnelState.direct;

  @override
  Future<void> prepareNetworkProtection() async {
    events.add('protect');
    await super.prepareNetworkProtection();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    events.add('plain wireguard');
    await super.connect(configuration);
    viaAmneziaWg = false;
  }

  @override
  Future<void> connectAmneziaWg(AmneziaWgProfile profile) async {
    events.add('connect ${profile.locationId}');
    profiles.add(profile);
    connected = true;
    viaAmneziaWg = true;
    protectionActive = true;
  }
}

class _Probe extends ConnectivityProbe {
  @override
  Future<ConnectivityState> check() async => ConnectivityState.online;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Harness {
  _Harness({String? record}) {
    api = _Api(events);
    store = _Store(events, record: record);
    wireGuard = _WireGuard(events);
  }

  final events = <String>[];
  late final _Api api;
  late final _Store store;
  late final _WireGuard wireGuard;

  AppController controller({Location selected = _alpha}) {
    final app =
        AppController(
            api: api,
            store: store,
            wireguard: wireGuard,
            openVpn: f.ProbeOpenVpn(),
            window: f.ProbeWindow(),
            updates: _NoUpdates(),
            connectivity: _Probe(),
          )
          ..profile = _user
          ..locations = const [_alpha, _beta]
          ..selectedLocation = selected
          ..killSwitchEnabled = true
          ..protocolPreference = VpnProtocolPreference.amneziaWg
          ..currentDeviceId = _deviceId;
    addTearDown(app.dispose);
    return app;
  }

  /// What reached the service or the API to start a tunnel.
  Iterable<String> get tunnelEvents => events.where(
    (event) =>
        event == 'protect' ||
        event == 'plain wireguard' ||
        event.startsWith('connect ') ||
        event.startsWith('attach '),
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const system = MethodChannel('com.fuzevpn/linux_system');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  setUp(() {
    PlatformFeatures.debugLinuxOverride = true;
    messenger.setMockMethodCallHandler(system, (call) async => null);
  });
  tearDown(() {
    PlatformFeatures.debugLinuxOverride = false;
    messenger.setMockMethodCallHandler(system, null);
  });

  group('refus avant toute protection', () {
    test('service sans moteur : mise à jour demandée', () async {
      final harness = _Harness()..wireGuard.engine = null;
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _update);
      expect(app.amneziaWgStatus, AmneziaWgStatus.engineMissing);
      expect(harness.events, isEmpty);
      expect(harness.wireGuard.prepareCalls, 0);
    });

    test('service qui ne répond pas : jamais de WireGuard simple', () async {
      final harness = _Harness()..wireGuard.helloFails = true;
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, isNotNull);
      expect(app.errorMessage, isNot(_update));
      expect(harness.events, isEmpty);
      expect(harness.wireGuard.prepareCalls, 0);
    });

    test(
      'API injoignable, profil gardé pour un autre emplacement : refusé',
      () async {
        final harness = _Harness(record: _record(_alpha.id))
          ..api.unreachable = true;
        final app = harness.controller(selected: _beta);

        await app.quickConnect();

        expect(app.vpnStatus, VpnStatus.error);
        expect(app.errorMessage, _apiUnreachable);
        expect(harness.events, isEmpty);
        expect(harness.wireGuard.prepareCalls, 0);
        // The profile of the other location is still kept.
        expect(harness.store.kept?.locationId, _alpha.id);
      },
    );

    test('API injoignable, aucun profil gardé : refusé', () async {
      final harness = _Harness()..api.unreachable = true;
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _apiUnreachable);
      expect(harness.events, isEmpty);
    });

    test('emplacement hors du catalogue : refusé', () async {
      const gamma = Location(
        id: 'gamma-01',
        city: 'Gamma',
        countryCode: 'FR',
        displayName: 'Gamma 1',
      );
      final harness = _Harness();
      final app = harness.controller(selected: gamma)
        ..locations = const [_alpha, _beta, gamma];

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _unavailable);
      expect(harness.events, isEmpty);
    });
  });

  group('API injoignable, profil gardé pour cet emplacement', () {
    test('le profil gardé se connecte, sous la protection', () async {
      final harness = _Harness(record: _record(_alpha.id))
        ..api.unreachable = true;
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.amneziaWgActive, isTrue);
      expect(harness.events, [
        'protect',
        'register alpha-01',
        'connect alpha-01',
      ]);
      expect(
        harness.wireGuard.profiles.single.configuration?.endpoint,
        '192.0.2.10:51821',
      );
    });

    test('le profil d’une autre clé n’est pas utilisé', () async {
      final harness = _Harness(
        record: _record(_alpha.id, publicKey: _otherAmneziaWgKey),
      )..api.unreachable = true;
      final app = harness.controller();

      await app.quickConnect();

      // The kill switch armed for the attempt keeps blocking.
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, _blocked);
      expect(app.amneziaWgActive, isFalse);
      expect(harness.events, ['protect', 'register alpha-01']);
    });

    test('catalogue lu puis API injoignable : le profil d’un autre '
        'emplacement n’est pas utilisé', () async {
      final harness = _Harness(record: _record(_alpha.id))
        ..api.registrationUnreachable = true;
      final app = harness.controller(selected: _beta);

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, _blocked);
      expect(app.amneziaWgActive, isFalse);
      expect(harness.events, ['protect', 'register beta-01']);
      expect(harness.store.kept?.locationId, _alpha.id);
    });
  });

  group('connexion', () {
    test('enrôle l’appareil, attache le profil et appelle '
        'connectAmneziaWG', () async {
      final harness = _Harness();
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.amneziaWgActive, isTrue);
      // The protection first, the engine of the service last, and the
      // profile kept only once the tunnel is up.
      expect(harness.events, [
        'protect',
        'register alpha-01',
        'attach alpha-01',
        'connect alpha-01',
        'keep',
      ]);
      final attachment = harness.api.attachments.single;
      expect(attachment.deviceId, _deviceId);
      expect(attachment.publicKey, _amneziaWgKey);
      expect(attachment.protocolVersion, '3.1');
      expect(attachment.dualStack, isFalse);
      expect(harness.wireGuard.profiles.single.locationId, _alpha.id);
      // Never the plain WireGuard connection.
      expect(harness.wireGuard.connectCalls, 0);
      final kept = harness.store.kept;
      expect(kept?.locationId, _alpha.id);
      expect(kept?.publicKey, _amneziaWgKey);
    });

    test('changement d’emplacement : le profil est libéré puis '
        'rattaché', () async {
      final harness = _Harness();
      final app = harness.controller();
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      await app.disconnectVpn();
      expect(app.vpnStatus, VpnStatus.disconnected);
      harness.events.clear();

      await app.selectLocation(_beta);
      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.amneziaWgActive, isTrue);
      // The API refuses to move the device while the profile holds its
      // location: removed there and locally, then attached on the new one.
      expect(harness.events, [
        'protect',
        'register beta-01',
        'revoke alpha-01',
        'erase',
        'register beta-01',
        'attach beta-01',
        'connect beta-01',
        'keep',
      ]);
      expect(harness.wireGuard.profiles.last.locationId, _beta.id);
      expect(
        harness.wireGuard.profiles.last.configuration?.endpoint,
        '192.0.2.20:51821',
      );
      expect(harness.wireGuard.connectCalls, 0);
      expect(harness.store.kept?.locationId, _beta.id);
      expect(harness.api.profileLocation, _beta.id);
    });
  });

  group('profil gardé effacé', () {
    test('à la déconnexion du compte', () async {
      final harness = _Harness(record: _record(_alpha.id));
      final app = harness.controller()..isInitialized = true;

      await app.signOut();

      expect(harness.store.clears, greaterThanOrEqualTo(1));
      expect(harness.store.record, isNull);
      expect(app.profile, isNull);
    });

    test('après une connexion, la déconnexion du compte l’efface '
        'aussi', () async {
      final harness = _Harness();
      final app = harness.controller()..isInitialized = true;
      await app.quickConnect();
      expect(harness.store.kept, isNotNull);

      await app.signOut();

      expect(harness.store.record, isNull);
      expect(harness.wireGuard.connected, isFalse);
    });
  });
}
