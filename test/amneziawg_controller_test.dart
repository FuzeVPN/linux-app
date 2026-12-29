// SPDX-License-Identifier: MPL-2.0
// The controller's AmneziaWG connection in Linux mode, with a service that
// has the engine and a store that keeps the profile (the shared doubles
// have neither): the refusals that must come before any protection, the
// nominal connection, a location change and the sign-out. Synthetic values
// only; no request leaves the test.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/connectivity_probe.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/local_diagnostic_trace.dart';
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
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
  supportedIpFamilies: {IpFamily.ipv4, IpFamily.ipv6},
  amneziaWg: _capability,
);
const _beta = Location(
  id: 'beta-01',
  city: 'Beta',
  countryCode: 'PL',
  displayName: 'Beta 1',
  amneziaWg: _capability,
);
const _dual = Location(
  id: 'dual-01',
  city: 'Dual',
  countryCode: 'NL',
  displayName: 'Dual 1',
  amneziaWg: AmneziaWgCapability(
    protocolVersions: ['3.1'],
    ipFamilies: {IpFamily.ipv4, IpFamily.ipv6},
  ),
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
const _unavailable =
    'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.';
const _blocked =
    'Votre connexion Internet fonctionne, mais le service FuzeVPN est injoignable. Il est peut-être bloqué sur ce réseau.';

// Synthetic keys: 32 bytes, never a real secret.
final _serverKey = base64.encode(List.filled(32, 7));
final _headerKey = base64.encode(List.generate(32, (i) => i + 1));
final _amneziaWgKey = base64.encode(List.filled(32, 9));
final _otherAmneziaWgKey = base64.encode(List.filled(32, 11));

/// The ready profile of [_deviceId] on [locationId].
AmneziaWgProfile _profile(String locationId, {bool dualStack = false}) =>
    AmneziaWgProfile.fromJson(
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
        'ip_families': ['ipv4', if (dualStack) 'ipv6'],
        'addresses': [
          '10.240.0.2/32',
          if (dualStack) 'fd0d:295d:995b:1234::2/128',
        ],
        'allowed_ips': ['0.0.0.0/0', if (dualStack) '::/0'],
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

String _record(
  String locationId, {
  String? publicKey,
  bool dualStack = false,
}) => AmneziaWgProfileRecord(
  userId: _user.userId,
  publicKey: publicKey ?? _amneziaWgKey,
  profile: _profile(locationId, dualStack: dualStack),
).encode();

ApiException _error(String code, {int status = 409, int? retryAfterSeconds}) =>
    ApiException(
      statusCode: status,
      observedHttpStatus: status,
      errorCode: code,
      retryAfterSeconds: retryAfterSeconds,
    );

/// The server has one slot. Every registration, attachment, read, move or
/// removal is observable, including attempts that fail.
class _Api extends f.ProbeApi {
  _Api(this.events);

  final List<String> events;
  bool unreachable = false;
  bool registrationUnreachable = false;
  List<Location> catalog = const [_alpha, _beta];
  Completer<List<Location>>? nextCatalog;
  final catalogStarted = Completer<void>();
  int catalogReads = 0;
  Location? deviceLocation;
  bool hasWireGuard = false;
  bool hasAmneziaWg = false;
  bool hideNewAttachment = false;
  bool? hasOpenVpn;
  bool dualStackProfile = false;
  int? activatingSeconds;
  String? responseLocation;
  String? deviceName;
  ApiException? amneziaWgError;
  ApiException? wireGuardError;
  final requests =
      <
        ({
          String? deviceId,
          String publicKey,
          String protocolVersion,
          bool dualStack,
        })
      >[];
  final wireGuardAttachments =
      <({String deviceId, String publicKey, List<IpFamily>? ipFamilies})>[];

  @override
  Future<UserProfile> me(String token) async => _user;

  @override
  Future<List<Location>> locations() async {
    catalogReads++;
    if (unreachable) throw const SocketException('synthetic');
    final pending = nextCatalog;
    if (pending == null) return catalog;
    nextCatalog = null;
    catalogStarted.complete();
    return pending.future;
  }

  List<VpnDevice> get inventory => [
    if (deviceLocation != null)
      VpnDevice(
        deviceId: _deviceId,
        name: 'AmneziaWG',
        location: deviceLocation,
        createdAt: null,
        hasWireGuardProfile: hasWireGuard,
        hasOpenVpnProfile: hasOpenVpn,
        hasAmneziaWgProfile: hasAmneziaWg && !hideNewAttachment,
      ),
  ];

  @override
  Future<DeviceList> devices(String token) async =>
      DeviceList(limit: 5, devices: inventory);

  @override
  Future<DeviceProfiles> deviceProfiles({
    required String token,
    required String deviceId,
  }) async => DeviceProfiles(
    profiles: [
      if (hasWireGuard)
        const VpnProfile(
          protocol: DeviceProfileProtocol.wireGuard,
          status: 'active',
        ),
      if (hasAmneziaWg)
        const VpnProfile(
          protocol: DeviceProfileProtocol.amneziaWg,
          status: 'active',
        ),
    ],
  );

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    events.add('migrate $deviceId $locationId');
    if (!hasWireGuard) throw _error('not_found', status: 404);
    if (hasAmneziaWg) throw _error('device_location_locked');
    deviceLocation = catalog.firstWhere((l) => l.id == locationId);
    return LocationMigration(
      migrationId: 'mig_1',
      deviceId: deviceId,
      sourceLocationId: _alpha.id,
      targetLocationId: locationId,
      status: LocationMigrationStatus.ready,
      retryAfterSeconds: 0,
    );
  }

  static const _wireGuardConfiguration = DeviceConfiguration(
    deviceId: _deviceId,
    address: '10.8.0.2/32',
    dns: ['10.8.0.1'],
    serverPublicKey: 'server-public-key',
    endpoint: '203.0.113.10:51820',
    allowedIps: ['0.0.0.0/0'],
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
    if (hasAmneziaWg && deviceLocation?.id != locationId) {
      throw _error('device_location_locked');
    }
    hasWireGuard = true;
    deviceLocation = catalog.firstWhere((l) => l.id == locationId);
    return _wireGuardConfiguration;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('attach wg $deviceId');
    wireGuardAttachments.add((
      deviceId: deviceId,
      publicKey: publicKey,
      ipFamilies: ipFamilies,
    ));
    if (wireGuardError case final error?) {
      wireGuardError = null;
      throw error;
    }
    hasWireGuard = true;
    return _wireGuardConfiguration;
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('attach openvpn $deviceId');
    return OpenVpnActivation(
      deviceId: deviceId,
      protocol: 'openvpn',
      certificatePem: 'synthetic',
      caCertificatePem: 'synthetic',
      tlsCryptV2ClientKey: 'synthetic',
      endpoint: '192.0.2.10',
      dns: const ['10.8.0.1'],
      address: '10.8.0.2/32',
      serverName: 'alpha-01.openvpn.invalid',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: DateTime.utc(2099),
    );
  }

  @override
  Future<AmneziaWgProfileAnswer> createAmneziaWgDevice({
    required String token,
    required String name,
    required String locationId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) async {
    events.add('create $locationId');
    deviceName = name;
    return _enroll(
      catalog.firstWhere((l) => l.id == locationId),
      null,
      publicKey,
      protocolVersion,
      dualStack,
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
    events.add('attach ${deviceLocation?.id}');
    return _enroll(
      deviceLocation!,
      deviceId,
      publicKey,
      protocolVersion,
      dualStack,
    );
  }

  AmneziaWgProfileAnswer _enroll(
    Location location,
    String? deviceId,
    String publicKey,
    String protocolVersion,
    bool dualStack,
  ) {
    requests.add((
      deviceId: deviceId,
      publicKey: publicKey,
      protocolVersion: protocolVersion,
      dualStack: dualStack,
    ));
    if (unreachable || registrationUnreachable) {
      throw const SocketException('synthetic');
    }
    if (amneziaWgError case final error?) {
      amneziaWgError = null;
      throw error;
    }
    deviceLocation = location;
    hasAmneziaWg = true;
    dualStackProfile = dualStack;
    if (activatingSeconds case final delay?) {
      activatingSeconds = null;
      return (
        profile: AmneziaWgProfile.fromJson(
          {
            'schema_version': 1,
            'protocol': 'amneziawg',
            'protocol_version': protocolVersion,
            'device_id': _deviceId,
            'location_id': location.id,
            'state': 'activating',
          },
          expectedDeviceId: _deviceId,
          protocolVersions: ['3.1'],
        ),
        retryAfterSeconds: delay,
      );
    }
    return _ready();
  }

  AmneziaWgProfileAnswer _ready() => (
    profile: _profile(
      responseLocation ?? deviceLocation!.id,
      dualStack: dualStackProfile,
    ),
    retryAfterSeconds: null,
  );

  @override
  Future<AmneziaWgProfileAnswer> amneziaWgProfile({
    required String token,
    required String deviceId,
    required List<String> protocolVersions,
  }) async {
    events.add('read $deviceId');
    return _ready();
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    events.add('revoke amneziawg');
    hasAmneziaWg = false;
    if (!hasWireGuard) deviceLocation = null;
  }

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    events.add('revoke openvpn');
  }
}

/// A store that keeps the AmneziaWG profile record, as fuzevpnd's vault.
class _Store extends f.ProbeStore {
  _Store(this.events, {this.record});

  final List<String> events;
  String? record;
  bool failSave = false;
  String? binding;
  String? amneziaWgBinding;
  bool failHintRead = false;
  String preference = 'amneziawg';
  bool failBinding = false;
  int clears = 0;

  @override
  Future<String?> vpnProtocol() async {
    if (failProtocolRead) throw StateError('protocol read');
    return preference;
  }

  @override
  Future<void> saveVpnProtocol(String value) async => preference = value;

  bool failProtocolRead = false;
  bool failLocationRead = false;
  String? savedLocation = _alpha.id;
  @override
  Future<String?> currentDeviceId() async => binding;
  @override
  Future<void> saveCurrentDeviceId(String value) async {
    if (failBinding) throw PlatformException(code: 'storage_error');
    if (binding != value) events.add('bind $value');
    binding = value;
  }

  @override
  Future<void> clearCurrentDeviceId() async {
    binding = null;
  }

  @override
  Future<String?> amneziaWgDeviceId() async {
    if (failHintRead) throw PlatformException(code: 'storage_error');
    return amneziaWgBinding;
  }

  @override
  Future<void> saveAmneziaWgDeviceId(String value) async {
    amneziaWgBinding = value;
  }

  @override
  Future<void> clearAmneziaWgDeviceId() async {
    amneziaWgBinding = null;
  }

  /// The account this computer was removed from.
  String? removedFrom;
  @override
  Future<String?> deviceRemoved() async => removedFrom;
  @override
  Future<void> saveDeviceRemoved(String userId) async => removedFrom = userId;
  @override
  Future<void> clearDeviceRemoved() async => removedFrom = null;

  @override
  Future<String?> selectedLocation() async {
    if (failLocationRead) throw StateError('location read');
    return savedLocation;
  }

  @override
  Future<void> saveSelectedLocation(String value) async {
    await super.saveSelectedLocation(value);
    savedLocation = value;
  }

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
    if (failSave) throw StateError('synthetic store unavailable');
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
  int wireGuardKeyRequests = 0;
  int wireGuardResets = 0;
  int amneziaWgResets = 0;
  final profiles = <AmneziaWgProfile>[];

  @override
  Future<AmneziaWgEngineInfo?> amneziaWgEngine() async {
    if (helloFails) throw PlatformException(code: 'broker_unavailable');
    return engine;
  }

  @override
  Future<String> getOrCreateAmneziaWgPublicKey({
    required String accountId,
  }) async => amneziaWgResets == 0 ? _amneziaWgKey : _otherAmneziaWgKey;

  @override
  Future<String> recreateAmneziaWgIdentity({required String accountId}) async {
    amneziaWgResets++;
    return _otherAmneziaWgKey;
  }

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    wireGuardKeyRequests++;
    return 'synthetic-wg-$wireGuardResets';
  }

  @override
  Future<void> recreateIdentityForAccount(String accountId) async {
    wireGuardResets++;
  }

  @override
  Future<StealthTunnelState> tunnelTransport() async =>
      connected && viaAmneziaWg
      ? StealthTunnelState.amneziaWgTunnel
      : StealthTunnelState.direct;

  void Function()? onProtect;

  @override
  Future<void> prepareNetworkProtection() async {
    events.add('protect');
    onProtect?.call();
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
  _Harness({
    String? record,
    Location? existing,
    bool wireGuard = false,
    bool amneziaWg = false,
  }) {
    api = _Api(events);
    store = _Store(events, record: record);
    this.wireGuard = _WireGuard(events);
    api.deviceLocation = existing ?? (record == null ? null : _alpha);
    api.hasWireGuard = wireGuard;
    api.hasAmneziaWg = amneziaWg || record != null;
    if (api.deviceLocation != null) store.binding = _deviceId;
  }

  final events = <String>[];
  late final _Api api;
  late final _Store store;
  late final _WireGuard wireGuard;

  AppController startupController({bool disposeOnTearDown = true}) {
    final app = AppController(
      api: api,
      store: store,
      wireguard: wireGuard,
      openVpn: f.ProbeOpenVpn(),
      window: f.ProbeWindow(),
      updates: _NoUpdates(),
      connectivity: _Probe(),
    );
    if (disposeOnTearDown) addTearDown(app.dispose);
    return app;
  }

  AppController controller({
    Location selected = _alpha,
    bool disposeOnTearDown = true,
  }) {
    final app = startupController(disposeOnTearDown: disposeOnTearDown)
      ..profile = _user
      ..locations = const [_alpha, _beta]
      ..selectedLocation = selected
      ..killSwitchEnabled = true
      ..protocolPreference = VpnProtocolPreference.amneziaWg
      ..devices = api.inventory
      ..currentDeviceId = store.binding;
    return app;
  }

  /// What reached the service or the API to start a tunnel.
  Iterable<String> get tunnelEvents => events.where(
    (event) =>
        event == 'protect' ||
        event == 'plain wireguard' ||
        event.startsWith('connect ') ||
        event.startsWith('create ') ||
        event.startsWith('register ') ||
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

  group('ordinateur retiré du compte, connexion au lancement :', () {
    Future<AppController> launch(_Harness h) async {
      h.store.autoConnect = true;
      final app = h.startupController();
      await app.initialize();
      return app;
    }

    void expectNotRegistered(_Harness h, AppController app) {
      expect(h.api.requests, isEmpty);
      expect(app.currentDeviceId, isNull);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.deviceRemoved,
      );
      expect(app.isConnectionBusy, isFalse);
    }

    test('rien n’est inscrit avant un clic', () async {
      final h = _Harness()..store.removedFrom = _user.userId;
      final app = await launch(h);
      expectNotRegistered(h, app);
      expect(h.tunnelEvents, isEmpty);
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(h.store.binding, _deviceId);
      expect(h.store.removedFrom, isNull);
    });

    test('un retrait enregistré pendant la tentative compte aussi', () async {
      final h = _Harness();
      h.wireGuard.onProtect = () => h.store.removedFrom = _user.userId;
      expectNotRegistered(h, await launch(h));
      expect(h.tunnelEvents, ['protect']);
    });

    test('une clé refusée met fin à la tentative', () async {
      final h = _Harness()
        ..api.amneziaWgError = const ApiException(
          statusCode: 409,
          observedHttpStatus: 409,
          errorCode: 'device_identity_revoked',
        );
      final app = await launch(h);
      expect(h.api.requests, hasLength(1));
      expect(h.wireGuard.amneziaWgResets, 0);
      expect(h.store.removedFrom, _user.userId);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.deviceRemoved,
      );
    });
  });

  group('catalogue et préférences au démarrage', () {
    const other = Location(
      id: 'other-01',
      city: 'Other',
      countryCode: 'DE',
      displayName: 'Other',
    );

    for (final protocol in [true, false]) {
      testWidgets(
        'attend la relecture du ${protocol ? "protocole" : "serveur"}',
        (tester) async {
          final h = _Harness();
          h.store
            ..autoConnect = true
            ..savedLocation = _beta.id
            ..failProtocolRead = protocol
            ..failLocationRead = !protocol;
          final app = h.startupController(disposeOnTearDown: false);
          try {
            await app.initialize();
            expect(h.tunnelEvents, isEmpty);
            await tester.pump(const Duration(milliseconds: 250));
            expect(h.tunnelEvents, isEmpty);
            h.store
              ..failProtocolRead = false
              ..failLocationRead = false;
            await tester.pump(const Duration(seconds: 1));
            expect(app.protocolPreference, VpnProtocolPreference.amneziaWg);
            expect(app.tunnelLocationId, _beta.id);
            expect(h.events, isNot(contains('plain wireguard')));
            expect(h.wireGuard.profiles.single.locationId, _beta.id);
          } finally {
            app.dispose();
          }
        },
      );
    }

    for (final available in [true, false]) {
      test(
        'réessayer conserve le lieu enregistré, publié = $available',
        () async {
          final h = _Harness()
            ..api.unreachable = true
            ..store.savedLocation = _beta.id;
          final app = h.startupController();
          await app.initialize();
          expect(app.apiReachable, isFalse);
          h.api
            ..unreachable = false
            ..catalog = [_alpha, if (available) _beta];
          await app.refreshLocations();
          await app.quickConnect();
          expect(app.selectedLocation, available ? _beta : null);
          expect(app.tunnelLocationId, available ? _beta.id : null);
          if (!available) expect(h.tunnelEvents, isEmpty);
        },
      );
    }

    for (final first in [other, _alpha]) {
      test(
        'premier lieu compatible, catalogue commençant par ${first.id}',
        () async {
          final h = _Harness()
            ..store.savedLocation = null
            ..api.catalog = [first, first == other ? _alpha : other];
          final app = h.startupController();
          await app.initialize();
          expect(app.selectedLocation, _alpha);
          expect(app.amneziaWgLocationIds, same(app.amneziaWgLocationIds));
          await app.quickConnect();
          expect(app.tunnelLocationId, _alpha.id);
        },
      );
    }

    for (final settingsFirst in [true, false]) {
      test(
        'priorité au catalogue récent, réglages d’abord = $settingsFirst',
        () async {
          final h = _Harness()..api.catalog = [other, _dual];
          final pending = Completer<List<Location>>();
          h.api.nextCatalog = pending;
          final app = h.controller()..selectedLocation = null;
          final old = settingsFirst
              ? app.refreshAmneziaWg()
              : app.refreshLocations();
          await h.api.catalogStarted.future;
          if (settingsFirst) {
            await app.refreshLocations();
          } else {
            await app.refreshAmneziaWg();
          }
          void expectLatestCatalog() {
            expect(app.locations, [other, _dual]);
            expect(app.amneziaWgLocationIds, {_dual.id});
            expect(app.selectedLocation, _dual);
            expect(app.apiReachable, isTrue);
            expect(app.isLoadingLocations, isFalse);
          }

          expectLatestCatalog();
          pending.complete([other]);
          await old;
          expectLatestCatalog();
        },
      );
    }

    test('échec tardif après un catalogue reçu par les réglages', () async {
      final h = _Harness()..api.catalog = [_alpha];
      final app = h.controller();
      final pending = h.api.nextCatalog = Completer<List<Location>>();
      final old = app.refreshLocations();
      await h.api.catalogStarted.future;
      await app.refreshAmneziaWg();
      pending.completeError(const SocketException('synthetic'));
      await old;
      expect(app.locations, [_alpha]);
      expect(app.amneziaWgLocationIds, {_alpha.id});
      expect(app.apiReachable, isTrue);
      expect(app.isLoadingLocations, isFalse);
    });

    test('un échec des réglages conserve la lecture en cours', () async {
      final h = _Harness();
      final app = h.controller();
      final pending = h.api.nextCatalog = Completer<List<Location>>();
      final old = app.refreshLocations();
      await h.api.catalogStarted.future;
      h.api.unreachable = true;
      await app.refreshAmneziaWg();
      expect(app.isLoadingLocations, isTrue);
      pending.complete([_alpha]);
      await old;
      expect(app.locations, [_alpha]);
      expect(app.amneziaWgLocationIds, {_alpha.id});
      expect(app.selectedLocation, _alpha);
      expect(app.apiReachable, isTrue);
      expect(app.isLoadingLocations, isFalse);
    });

    test('un serveur complet perd aussi sa capacité AmneziaWG', () async {
      final h = _Harness()..api.amneziaWgError = _error('server_full');
      final app = h.controller();
      app.addListener(() {
        if (app.deviceEnrollmentIssue?.kind ==
                DeviceEnrollmentIssueKind.serverFull &&
            app.isLoadingLocations) {
          // Keep the locally filtered catalogue until a later refresh.
          h.api.unreachable = true;
        }
      });
      await app.quickConnect();
      await Future<void>.delayed(Duration.zero);
      expect(app.apiReachable, isFalse);
      expect(app.locations, [_beta]);
      expect(app.amneziaWgLocationIds, {_beta.id});
      expect(app.selectedLocation, isNull);
    });

    for (final refreshFirst in [true, false]) {
      test(
        'choix retiré pendant la sauvegarde, liste d’abord = $refreshFirst',
        () async {
          final h = _Harness()..api.catalog = [_alpha];
          h.store.selectionGate = Completer<void>();
          final app = h.controller();
          final selecting = app.prepareLocationChange(_beta);
          await Future<void>.delayed(Duration.zero);
          expect(h.store.selectionWriteStarted, isTrue);
          if (refreshFirst) await app.refreshLocations();
          h.store.selectionGate!.complete();
          expect(
            await selecting,
            refreshFirst
                ? LocationChangePreparation.noLongerPublished
                : LocationChangePreparation.selectedLocally,
          );
          if (!refreshFirst) await app.refreshLocations();
          expect(app.selectedLocation, isNull);
          await app.quickConnect();
          expect(h.events, isNot(contains('register beta-01')));
          expect(h.tunnelEvents, isEmpty);
          h.api.catalog = [_alpha, _beta];
          await app.refreshLocations();
          expect(app.selectedLocation, _beta);
        },
      );
    }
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
      expect(harness.events, ['protect', 'connect alpha-01']);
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
      expect(harness.events, ['protect']);
    });

    test('catalogue lu puis API injoignable : le profil d’un autre '
        'emplacement n’est pas utilisé', () async {
      final harness = _Harness(record: _record(_alpha.id), existing: _beta)
        ..api.registrationUnreachable = true;
      final app = harness.controller(selected: _beta);

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, _blocked);
      expect(app.amneziaWgActive, isFalse);
      expect(harness.events, ['protect', 'attach beta-01']);
      expect(harness.store.kept?.locationId, _alpha.id);
    });
  });

  test('les erreurs moteur et cache portent le nom AmneziaWG', () async {
    final harness = _Harness()..wireGuard.helloFails = true;
    final app = harness.controller();
    await app.quickConnect();
    harness.wireGuard.helloFails = false;
    harness.store.failSave = true;
    await app.quickConnect();
    expect(app.vpnStatus, VpnStatus.connected);
    final lines = DiagnosticLog.recentLines.where(
      (line) => line.contains('stage=amneziawg_'),
    );
    final trace = await LocalDiagnosticTrace.collect(
      path: 'absent-amneziawg-test.log',
      currentLines: lines,
    );
    expect(
      (trace['events'] as List).map((event) => event['stage']),
      containsAll(['amneziawg_engine', 'amneziawg_cache']),
    );
  });

  group('enrôlement AmneziaWG', () {
    test(
      'crée le premier appareil sans inscription ni clé WireGuard',
      () async {
        final harness = _Harness();
        final app = harness.controller();

        await app.quickConnect();

        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        expect(app.amneziaWgActive, isTrue);
        expect(app.currentDeviceId, _deviceId);
        expect(harness.events, [
          'protect',
          'create alpha-01',
          'bind $_deviceId',
          'keep',
          'connect alpha-01',
        ]);
        expect(harness.api.deviceName, isNotEmpty);
        final request = harness.api.requests.single;
        expect(request.deviceId, isNull);
        expect(request.publicKey, _amneziaWgKey);
        expect(request.protocolVersion, '3.1');
        expect(request.dualStack, isFalse);
        expect(harness.wireGuard.profiles.single.locationId, _alpha.id);
        expect(harness.wireGuard.wireGuardKeyRequests, 0);
        expect(harness.wireGuard.connectCalls, 0);
        final kept = harness.store.kept;
        expect(kept?.locationId, _alpha.id);
        expect(kept?.publicKey, _amneziaWgKey);
      },
    );

    for (final preference in [
      VpnProtocolPreference.amneziaWg,
      VpnProtocolPreference.automatic,
    ]) {
      test(
        'un emplacement peut proposer uniquement AmneziaWG ($preference)',
        () async {
          const only = Location(
            id: 'only-01',
            city: 'Only',
            countryCode: 'NL',
            displayName: 'Only',
            supportedProtocols: {},
            amneziaWg: _capability,
          );
          final h = _Harness()..api.catalog = [only];
          final app = h.controller(selected: only)
            ..locations = [only]
            ..protocolPreference = preference;

          await app.quickConnect();

          expect(app.amneziaWgActive, isTrue);
          expect(h.wireGuard.profiles.single.locationId, only.id);
          expect(h.wireGuard.wireGuardKeyRequests, 0);
          expect(h.api.requests.single.deviceId, isNull);
        },
      );
    }
    test('rattache le profil au même appareil WireGuard', () async {
      final h = _Harness(existing: _alpha, wireGuard: true);
      final app = h.controller();
      await app.quickConnect();
      expect(app.amneziaWgActive, isTrue);
      expect(h.events, [
        'protect',
        'attach alpha-01',
        'keep',
        'connect alpha-01',
      ]);
      expect(h.wireGuard.wireGuardKeyRequests, 0);
      expect(h.api.requests.single.deviceId, _deviceId);
      expect(h.api.requests.single.publicKey, _amneziaWgKey);
      expect(h.store.binding, _deviceId);
      expect(h.store.amneziaWgBinding, _deviceId);
    });

    test('la configuration doit encore viser le serveur choisi', () async {
      final h = _Harness(existing: _alpha, wireGuard: true)
        ..api.responseLocation = _beta.id;
      final app = h.controller();
      await app.quickConnect();
      expect(h.api.requests.single.deviceId, _deviceId);
      expect(h.wireGuard.profiles, isEmpty);
      expect(h.store.kept, isNull);
      expect(app.activeProtocol, isNull);
    });

    test(
      'l’échec de la sauvegarde de l’identifiant empêche le démarrage et le doublon',
      () async {
        final h = _Harness()..store.failBinding = true;
        final app = h.controller();
        await app.quickConnect();
        expect(app.currentDeviceId, _deviceId);
        expect(h.wireGuard.profiles, isEmpty);
        expect(h.store.binding, isNull);
        expect(h.store.kept, isNull);

        h.store.failBinding = false;
        await app.retryConnection();
        expect(h.store.binding, _deviceId);
        expect(h.api.requests.map((r) => r.deviceId), [null, _deviceId]);
        expect(app.amneziaWgActive, isTrue);
      },
    );

    testWidgets('202 lie l’appareil avant le GET et respecte Retry-After', (
      tester,
    ) async {
      final h = _Harness()..api.activatingSeconds = 12;
      final app = h.controller(disposeOnTearDown: false);
      final pending = app.quickConnect();
      await tester.pump();
      expect(h.store.binding, _deviceId);
      expect(app.currentDeviceId, _deviceId);
      expect(h.store.kept, isNull);
      await tester.pump(const Duration(seconds: 11));
      expect(h.events, ['protect', 'create alpha-01', 'bind $_deviceId']);
      await tester.pump(const Duration(seconds: 1));
      await pending;
      expect(h.events, [
        'protect',
        'create alpha-01',
        'bind $_deviceId',
        'read $_deviceId',
        'keep',
        'connect alpha-01',
      ]);
      expect(app.amneziaWgActive, isTrue);
      app.dispose();
    });

    testWidgets('arrêt après 202 et reprise sur le même appareil sans cache', (
      tester,
    ) async {
      final h = _Harness()..api.activatingSeconds = 2;
      final app = h.controller(disposeOnTearDown: false);
      final pending = app.quickConnect();
      await tester.pump();
      expect(h.store.binding, _deviceId);
      final stop = app.disconnectVpn();
      await tester.pump(const Duration(seconds: 2));
      await Future.wait([pending, stop]);
      expect(h.events, isNot(contains('read $_deviceId')));
      expect(h.store.kept, isNull);
      expect(h.wireGuard.profiles, isEmpty);
      app.dispose();

      final resumed = h.startupController(disposeOnTearDown: false);
      try {
        await resumed.initialize();
        await resumed.quickConnect();
        expect(resumed.amneziaWgActive, isTrue);
        expect(h.api.requests.map((r) => r.deviceId), [null, _deviceId]);
        expect(h.wireGuard.wireGuardKeyRequests, 0);
      } finally {
        resumed.dispose();
      }
    });
  });

  group('familles IP AmneziaWG', () {
    test('la capacité du protocole prévaut sur les familles du lieu', () async {
      final h = _Harness()..api.catalog = [_dual];
      final app = h.controller(selected: _dual)..locations = [_dual];
      await app.quickConnect();
      expect(h.api.requests.single.dualStack, isTrue);
      expect(
        h.wireGuard.profiles.single.configuration?.allowedIps,
        contains('::/0'),
      );
    });

    test(
      '503 ipv6_unavailable permet le repli IPv4 au premier enrôlement',
      () async {
        final h = _Harness();
        h.api
          ..catalog = [_dual]
          ..amneziaWgError = _error('ipv6_unavailable', status: 503);
        final app = h.controller(selected: _dual)..locations = [_dual];
        await app.quickConnect();
        expect(h.api.catalogReads, greaterThanOrEqualTo(2));
        expect(h.api.requests.map((r) => r.dualStack), [true, false]);
        expect(h.api.requests.map((r) => r.publicKey).toSet(), {_amneziaWgKey});
        expect(app.amneziaWgActive, isTrue);
      },
    );

    test('503 avec Retry-After interdit un repli IPv4 immédiat', () async {
      final h = _Harness();
      h.api
        ..catalog = [_dual]
        ..amneziaWgError = _error(
          'ipv6_unavailable',
          status: 503,
          retryAfterSeconds: 30,
        );
      final app = h.controller(selected: _dual)..locations = [_dual];
      await app.quickConnect();
      expect(h.api.requests.single.dualStack, isTrue);
      expect(h.wireGuard.profiles, isEmpty);
      expect(h.wireGuard.amneziaWgResets, 0);
    });

    test(
      '409 amneziawg_ipv6_profile_locked conserve les deux familles',
      () async {
        final h = _Harness(existing: _alpha, amneziaWg: true);
        h.api
          ..dualStackProfile = true
          ..amneziaWgError = _error('amneziawg_ipv6_profile_locked');
        final app = h.controller();
        await app.quickConnect();
        expect(h.api.requests.single.deviceId, _deviceId);
        expect(h.events, contains('read $_deviceId'));
        expect(
          h.wireGuard.profiles.single.configuration?.allowedIps,
          contains('::/0'),
        );
        expect(app.amneziaWgActive, isTrue);
      },
    );

    test('503 ne réduit pas un profil double pile déjà connu', () async {
      final h = _Harness(
        existing: _dual,
        record: _record(_dual.id, dualStack: true),
      );
      h.api
        ..catalog = [_dual]
        ..dualStackProfile = true
        ..amneziaWgError = _error('ipv6_unavailable', status: 503);
      final app = h.controller(selected: _dual)..locations = [_dual];
      await app.quickConnect();
      expect(h.api.requests.single.dualStack, isTrue);
      expect(h.store.kept?.profile.configuration?.allowedIps, contains('::/0'));
      for (final profile in h.wireGuard.profiles) {
        expect(profile.configuration?.allowedIps, contains('::/0'));
      }
    });
  });

  group('identités et quota', () {
    for (final code in [
      'amneziawg_profile_exists',
      'device_exists',
      'device_location_locked',
      'not_found',
    ]) {
      test('un refus $code ne retire ni ne recrée l’appareil', () async {
        final h = _Harness(record: _record(_alpha.id))
          ..api.amneziaWgError = _error(
            code,
            status: code == 'not_found' ? 404 : 409,
          );
        final app = h.controller();
        await app.quickConnect();
        expect(h.events, ['protect', 'attach alpha-01']);
        expect(app.currentDeviceId, _deviceId);
        expect(h.store.kept?.locationId, _alpha.id);
        expect(h.wireGuard.amneziaWgResets, 0);
        expect(h.api.revoked, isFalse);
        expect(app.activeProtocol, isNull);
      });
    }

    test(
      'la confirmation de révocation renouvelle seulement la clé AmneziaWG',
      () async {
        final h = _Harness(existing: _alpha, wireGuard: true)
          ..api.amneziaWgError = _error('device_identity_revoked');
        final app = h.controller();
        await app.quickConnect();
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.deviceIdentityRevoked,
        );
        expect(h.wireGuard.amneziaWgResets, 0);
        expect(h.api.requests.single.publicKey, _amneziaWgKey);

        await app.retryAfterIdentityReset();

        expect(h.wireGuard.amneziaWgResets, 1);
        expect(h.wireGuard.wireGuardResets, 0);
        expect(h.api.requests.map((r) => r.deviceId), [_deviceId, _deviceId]);
        expect(h.api.requests.last.publicKey, _otherAmneziaWgKey);
        expect(h.store.binding, _deviceId);
        expect(app.amneziaWgActive, isTrue);
      },
    );

    test('premier passage à WireGuard immédiatement après AmneziaWG', () async {
      final h = _Harness();
      final app = h.controller();
      await app.quickConnect();
      await app.disconnectVpn();
      h.events.clear();
      app.protocolPreference = VpnProtocolPreference.wireGuard;
      await app.quickConnect();
      expect(h.events, ['protect', 'attach wg $_deviceId', 'plain wireguard']);
      expect(h.api.wireGuardAttachments.single.publicKey, 'synthetic-wg-0');
      expect(h.api.wireGuardAttachments.single.ipFamilies, dualStackIpFamilies);
      expect(h.store.kept?.locationId, _alpha.id);
      expect(h.api.hasAmneziaWg, isTrue);
      expect(app.currentDeviceId, _deviceId);
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('OpenVPN réutilise directement l’identifiant AmneziaWG', () async {
      final h = _Harness(existing: _alpha, amneziaWg: true);
      final app = h.controller()
        ..openVpnRuntimeAvailable = true
        ..protocolPreference = VpnProtocolPreference.openVpn;
      await app.quickConnect();
      expect(h.events, ['attach openvpn $_deviceId']);
      expect(h.wireGuard.wireGuardKeyRequests, 0);
      expect(h.api.hasAmneziaWg, isTrue);
      expect(h.api.hasWireGuard, isFalse);
      expect(app.activeProtocol, VpnProtocol.openVpn);
    });

    test(
      'WireGuard indisponible en double pile reste sur le même appareil',
      () async {
        final h = _Harness(existing: _alpha, amneziaWg: true)
          ..api.wireGuardError = _error('ipv6_unavailable', status: 503);
        final app = h.controller()
          ..protocolPreference = VpnProtocolPreference.wireGuard;
        await app.quickConnect();
        expect(h.api.wireGuardAttachments.map((r) => r.ipFamilies), [
          dualStackIpFamilies,
          null,
        ]);
        expect(h.api.wireGuardAttachments.map((r) => r.deviceId), [
          _deviceId,
          _deviceId,
        ]);
        expect(h.wireGuard.wireGuardResets, 0);
        expect(h.api.hasAmneziaWg, isTrue);
        expect(app.vpnStatus, VpnStatus.connected);
      },
    );

    for (final hasWireGuard in [false, true]) {
      test(
        'rattachement WireGuard par ID, déjà présent = $hasWireGuard',
        () async {
          final h = _Harness(
            existing: _alpha,
            wireGuard: hasWireGuard,
            amneziaWg: true,
          );
          final app = h.controller()
            ..protocolPreference = VpnProtocolPreference.wireGuard;
          await app.quickConnect();
          expect(h.events, [
            'protect',
            'attach wg $_deviceId',
            'plain wireguard',
          ]);
          expect(h.api.wireGuardAttachments.single.deviceId, _deviceId);
          expect(h.api.hasAmneziaWg, isTrue);
          expect(app.vpnStatus, VpnStatus.connected);
        },
      );
    }

    for (final code in [
      'wireguard_profile_exists',
      'device_exists',
      'device_location_locked',
      'not_found',
    ]) {
      test(
        'refus WireGuard $code sans suppression ni seconde inscription',
        () async {
          final h = _Harness(existing: _alpha, amneziaWg: true)
            ..api.wireGuardError = _error(
              code,
              status: code == 'not_found' ? 404 : 409,
            );
          final app = h.controller()
            ..protocolPreference = VpnProtocolPreference.wireGuard;
          await app.quickConnect();
          expect(h.events, ['protect', 'attach wg $_deviceId']);
          expect(h.wireGuard.wireGuardResets, 0);
          expect(h.store.binding, _deviceId);
          expect(h.api.hasAmneziaWg, isTrue);
          expect(h.api.revoked, isFalse);
          expect(app.activeProtocol, isNull);
        },
      );
    }

    test(
      'une clé WireGuard révoquée est remplacée sur le même appareil',
      () async {
        final h = _Harness(existing: _alpha, amneziaWg: true)
          ..api.wireGuardError = _error('device_identity_revoked');
        final app = h.controller()
          ..protocolPreference = VpnProtocolPreference.wireGuard;
        await app.quickConnect();
        expect(h.api.wireGuardAttachments.map((r) => r.deviceId), [
          _deviceId,
          _deviceId,
        ]);
        expect(h.api.wireGuardAttachments.map((r) => r.publicKey), [
          'synthetic-wg-0',
          'synthetic-wg-1',
        ]);
        expect(h.wireGuard.amneziaWgResets, 0);
        expect(h.store.binding, _deviceId);
        expect(h.api.hasAmneziaWg, isTrue);
        expect(app.vpnStatus, VpnStatus.connected);
      },
    );
  });

  group('changement de ville', () {
    for (final pending in [false, true]) {
      for (final stale in [false, true]) {
        test('rattachement conservé, activation en cours = $pending, '
            'liste en retard = $stale', () async {
          final h = _Harness(existing: _alpha, wireGuard: true)
            ..api.hasOpenVpn = true;
          if (pending) h.api.activatingSeconds = 120;
          final app = h.controller();
          await app.quickConnect();
          expect(h.api.hasAmneziaWg, isTrue);
          expect(h.store.amneziaWgBinding, _deviceId);
          await app.disconnectVpn();
          h.api.hideNewAttachment = stale;
          await app.refreshDevices();
          expect(app.devices.single.hasAmneziaWgProfile, !stale);
          await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
          await app.prepareLocationChange(_beta);
          h.events.clear();
          await app.quickConnect();
          expect(h.events.where((e) => e != 'protect'), [
            'revoke amneziawg',
            'erase',
            'migrate $_deviceId beta-01',
            'erase',
            'register beta-01',
            'plain wireguard',
          ]);
          expect(h.api.hasAmneziaWg, isFalse);
          expect(h.wireGuard.wireGuardResets, 0);
          expect(app.vpnStatus, VpnStatus.connected);
        });
      }
    }

    for (final preference in [
      VpnProtocolPreference.wireGuard,
      VpnProtocolPreference.amneziaWg,
    ]) {
      for (final hasWireGuard in [false, true]) {
        test('$preference et WireGuard présent = $hasWireGuard', () async {
          final h = _Harness(
            record: _record(_alpha.id),
            wireGuard: hasWireGuard,
          );
          final app = h.controller(selected: _beta)
            ..protocolPreference = preference;
          await app.quickConnect();
          final amneziaWg = preference == VpnProtocolPreference.amneziaWg;
          expect(h.events.where((e) => e != 'protect'), [
            'revoke amneziawg',
            'erase',
            if (hasWireGuard) 'migrate $_deviceId beta-01',
            'erase',
            if (amneziaWg) ...[
              hasWireGuard ? 'attach beta-01' : 'create beta-01',
              if (!hasWireGuard) 'bind $_deviceId',
              'keep',
              'connect beta-01',
            ] else ...[
              'register beta-01',
              if (!hasWireGuard) 'bind $_deviceId',
              'plain wireguard',
            ],
          ]);
          expect(h.api.hasAmneziaWg, amneziaWg);
          expect(h.api.revoked, isFalse);
          expect(h.store.kept?.locationId, amneziaWg ? _beta.id : null);
          expect(h.store.binding, _deviceId);
          expect(h.wireGuard.wireGuardResets, 0);
          expect(app.vpnStatus, VpnStatus.connected);
        });
      }
    }

    test(
      'changement de serveur après une première connexion AmneziaWG',
      () async {
        final h = _Harness();
        final app = h.controller();
        await app.quickConnect();
        await app.disconnectVpn();
        h.events.clear();
        await app.selectLocation(_beta);
        await app.quickConnect();
        expect(h.events.where((e) => e != 'protect'), [
          'revoke amneziawg',
          'erase',
          'erase',
          'create beta-01',
          'bind $_deviceId',
          'keep',
          'connect beta-01',
        ]);
        expect(h.api.hasAmneziaWg, isTrue);
        expect(h.wireGuard.profiles.last.locationId, _beta.id);
        expect(h.store.kept?.locationId, _beta.id);
        expect(app.amneziaWgActive, isTrue);
      },
    );
  });

  group('reprise de l’appareil après changement de session', () {
    for (final recovered in [false, true]) {
      test('indice illisible au démarrage, rétabli = $recovered', () async {
        final h = _Harness(existing: _alpha, amneziaWg: true);
        h.store
          ..binding = null
          ..preference = 'wireguard'
          ..amneziaWgBinding = _deviceId
          ..failHintRead = true;
        final app = h.startupController();
        await app.initialize();
        expect(app.currentDeviceId, isNull);
        expect(app.devices.single.hasAmneziaWgProfile, isTrue);
        h.store.failHintRead = !recovered;
        h.events.clear();
        await app.quickConnect();
        expect(h.events, isNot(contains('register alpha-01')));
        if (recovered) {
          expect(h.api.wireGuardAttachments.single.deviceId, _deviceId);
          expect(app.activeProtocol, VpnProtocol.wireGuard);
        } else {
          expect(h.api.wireGuardAttachments, isEmpty);
          expect(app.errorMessage, isNotEmpty);
          expect(app.activeProtocol, isNull);
        }
      });
    }

    test(
      'seul l’identifiant est gardé et le compte le confirme avant WireGuard',
      () async {
        final h = _Harness();
        final app = h.controller()..isInitialized = true;
        await app.quickConnect();
        await app.signOut();
        expect(h.store.binding, isNull);
        expect(h.store.kept, isNull);
        expect(h.store.amneziaWgBinding, _deviceId);

        final resumed = h.startupController();
        await resumed.initialize();
        await resumed.refreshDevices();
        expect(resumed.currentDeviceId, _deviceId);
        expect(h.store.binding, _deviceId);
        h.events.clear();
        resumed.protocolPreference = VpnProtocolPreference.wireGuard;
        await resumed.quickConnect();
        expect(h.api.wireGuardAttachments.single.deviceId, _deviceId);
        expect(h.events, isNot(contains('register alpha-01')));
        expect(resumed.activeProtocol, VpnProtocol.wireGuard);
      },
    );

    for (final (id, hasProfile) in [
      (null, true),
      ('dev-other-account', true),
      (_deviceId, false),
    ]) {
      test(
        'aucune reprise pour l’identifiant $id et profil actif = $hasProfile',
        () async {
          final h = _Harness(
            existing: _alpha,
            wireGuard: true,
            amneziaWg: hasProfile,
          );
          h.store
            ..binding = null
            ..amneziaWgBinding = id;
          final app = h.startupController();
          await app.initialize();
          await app.refreshDevices();
          expect(app.devices.single.deviceId, _deviceId);
          expect(app.currentDeviceId, isNull);
          expect(h.store.binding, isNull);
          expect(h.events, isNot(contains('bind $_deviceId')));
        },
      );
    }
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
