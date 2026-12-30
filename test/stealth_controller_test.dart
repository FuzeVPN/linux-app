// SPDX-License-Identifier: MPL-2.0
// The controller's Stealth mode (spec §5): explicit connection and its
// cache, the API's refusals, the connection without the API, the automatic
// chains on Linux and Windows, the reconnection, and offline versus
// an API out of reach. Synthetic values only; no request leaves the test.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/automatic_network.dart';
import 'package:fuzevpn_linux/core/connectivity_probe.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/core/windows_update_controller.dart';
import 'package:fuzevpn_linux/core/wireguard_profile.dart';

import 'amneziawg_test.dart' show readyProfileJson;
import 'support/audit_fixtures.dart' as f;
import 'support/stealth_fixtures.dart';

const _frankfurt = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
// Offers the mode, WireGuard only.
const _warsaw = Location(
  id: 'warsaw-01',
  city: 'Warsaw',
  countryCode: 'PL',
  displayName: 'Warsaw 1',
  supportedProtocols: {VpnProtocol.wireGuard},
);
// Not among the stealth locations.
const _paris = Location(
  id: 'paris-01',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'Paris 1',
  supportedProtocols: {VpnProtocol.wireGuard},
);
const _user = UserProfile(
  userId: 'user-1',
  email: 'stealth@example.invalid',
  firstName: 'Stealth',
  emailVerified: true,
);

const _offline =
    'Aucune connexion Internet. Vérifiez votre Wi-Fi ou votre câble réseau, puis réessayez.';
const _blocked =
    'Votre connexion Internet fonctionne, mais le service FuzeVPN est injoignable. Il est peut-être bloqué sur ce réseau.';
const _suggestion =
    'Essayez le protocole Stealth dans les réglages de connexion.';
const _unavailable =
    'Le mode Stealth n’est pas disponible pour ce compte ou cet appareil.';
const _update =
    'Une mise à jour de FuzeVPN est nécessaire pour utiliser le mode Stealth.';
const _entriesFailed =
    'Aucune entrée Stealth n’a pu être jointe. Réessayez plus tard ou choisissez un autre protocole.';
const _expiredEntries =
    'Les accès Stealth enregistrés ont expiré et le service FuzeVPN est injoignable pour les renouveler.';
const _rateLimited =
    'Trop de demandes Stealth. Réessayez dans quelques instants.';
const _allFailed =
    'Aucun protocole n’a pu établir la connexion, Stealth compris.';
const _apiUnreachable =
    'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';
const _portal =
    'Ce réseau semble exiger une page de connexion. Connectez-vous sur cette page, puis réessayez.';

// Before the fixtures' refresh_after (2026-12-05T10:00Z).
final _fresh = DateTime.utc(2026, 12, 3, 10);
// Past refresh_after, before valid_until (2026-12-16T10:00Z).
final _refreshDue = DateTime.utc(2026, 12, 6, 10);
// Past valid_until.
final _expired = DateTime.utc(2026, 12, 17, 10);

/// Entries of `dev_1` whose credentials change with [uuid].
StealthEntries _entries({
  String refreshAfter = '2026-12-12T10:00:00Z',
  String validUntil = '2026-12-26T10:00:00Z',
  String uuid = stealthUuid1,
}) {
  final json = stealthEntriesJson()
    ..['refresh_after'] = refreshAfter
    ..['valid_until'] = validUntil;
  final first = (json['entries'] as List).first as Map<String, dynamic>;
  for (final transport in first['transports'] as List) {
    (transport as Map<String, dynamic>)['uuid'] = uuid;
  }
  return StealthEntries.fromJson(
    jsonDecode(jsonEncode(json)) as Map<String, dynamic>,
    expectedDeviceId: 'dev_1',
  );
}

ApiException _http(int status, String code) => ApiException(
  statusCode: status,
  errorCode: code,
  observedHttpStatus: status,
);

class _Api extends f.ProbeApi {
  DeviceConfiguration configuration = singleStackConfiguration;
  Object? registerFailure;
  Object? loginFailure;
  Object? locationsFailure;
  Object? devicesFailure;
  int registerCalls = 0;
  StealthAvailability availability = StealthAvailability.fromJson(
    stealthAvailabilityJson()..['location_ids'] = ['frankfurt-01', 'warsaw-01'],
  );
  int availabilityCalls = 0;
  Object? availabilityFailure;
  // One result per entries request: StealthEntries, or a failure to throw.
  final entriesResults = <Object>[];
  final entriesRequests = <({String deviceId, List<String> transports})>[];
  final engineVersions = <String>[];

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registerCalls++;
    if (registerFailure case final failure?) throw failure;
    return configuration;
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    if (loginFailure case final failure?) throw failure;
    return const AuthSession(accessToken: 'token-not-logged');
  }

  @override
  Future<UserProfile> me(String token) async {
    await super.me(token);
    return _user;
  }

  @override
  Future<List<Location>> locations() async {
    if (locationsFailure case final failure?) throw failure;
    return const [_frankfurt, _warsaw, _paris];
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async => OpenVpnActivation(
    deviceId: deviceId,
    protocol: 'openvpn',
    certificatePem: 'certificate-not-logged',
    caCertificatePem: 'ca-not-logged',
    tlsCryptV2ClientKey: 'secret-not-logged',
    endpoint: '198.51.100.10',
    dns: const ['1.1.1.1'],
    address: '10.20.0.2/24',
    serverName: 'frankfurt-01.openvpn.internal',
    remoteCertTlsServer: true,
    ciphers: const ['AES-256-GCM'],
    notAfter: DateTime.utc(2099),
  );

  @override
  Future<DeviceList> devices(String token) async {
    if (devicesFailure case final failure?) throw failure;
    return const DeviceList(
      limit: 2,
      devices: [
        VpnDevice(
          deviceId: 'dev_1',
          name: 'Stealth',
          location: _frankfurt,
          createdAt: null,
        ),
      ],
    );
  }

  Object? migrationFailure;

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async => throw migrationFailure ?? StateError('no migration');

  @override
  Future<StealthAvailability> stealthAvailability(String token) async {
    availabilityCalls++;
    if (availabilityFailure case final failure?) throw failure;
    return availability;
  }

  @override
  Future<StealthEntries> deviceStealthEntries({
    required String token,
    required String deviceId,
    required List<String> transports,
    required String engineVersion,
  }) async {
    entriesRequests.add((deviceId: deviceId, transports: transports));
    engineVersions.add(engineVersion);
    final next = entriesResults.isEmpty
        ? _entries()
        : entriesResults.removeAt(0);
    if (next is StealthEntries) return next;
    throw next;
  }
}

class _Store extends f.ProbeStore {
  _Store({this.protocol = 'stealth', this.record});

  String? protocol;
  String? record;
  String? savedProtocol;
  int saves = 0;
  int clears = 0;
  void Function()? onStealthCacheRead;

  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<void> saveVpnProtocol(String value) async => savedProtocol = value;
  @override
  Future<String?> currentDeviceId() async => 'dev_1';
  @override
  Future<String?> selectedLocation() async => _frankfurt.id;
  @override
  Future<String?> readStealthCache() async {
    onStealthCacheRead?.call();
    return record;
  }

  @override
  Future<void> saveStealthCache(String value) async {
    saves++;
    record = value;
  }

  @override
  Future<void> clearStealthCache() async {
    clears++;
    record = null;
  }

  StoredLocationMigration? migration;
  @override
  Future<StoredLocationMigration?> locationMigration() async => migration;
  @override
  Future<void> clearLocationMigration() async => migration = null;
  @override
  Future<void> saveSelectedLocation(String value) async {}

  StealthCacheRecord? get decoded =>
      StealthCacheRecord.decode(record, userId: 'user-1', deviceId: 'dev_1');
}

class _WireGuard extends f.ProbeWireGuard {
  StealthEngineInfo? engine = StealthEngineInfo(
    engine: 'xray-core',
    version: '26.11.9',
    transports: stealthTransportTypes,
  );
  // Direct connect: the code it fails with, or null.
  String? directFailure;
  // One per connectStealth: null connects, a code fails.
  final stealthResults = <String?>[];
  final stealthCalls =
      <({DeviceConfiguration configuration, StealthEntries entries})>[];
  bool reconnectResult = true;
  String? reconnectError;
  bool statusUnavailable = false;
  bool viaStealth = false;
  bool armsProtection = true;
  void Function()? onPrepare;

  @override
  Future<StealthEngineInfo?> stealthEngine() async => engine;

  @override
  Future<StealthTunnelState> tunnelTransport() async => connected && viaStealth
      ? const StealthTunnelState(stealth: true)
      : StealthTunnelState.direct;

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    if (reconnectError case final code?) throw PlatformException(code: code);
    if (reconnectResult) connected = true;
    return reconnectResult;
  }

  @override
  Future<bool> isConnected() async {
    if (statusUnavailable) throw PlatformException(code: 'broker_unavailable');
    return super.isConnected();
  }

  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
    if (armsProtection) protectionActive = true;
    onPrepare?.call();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    await connectGate?.future;
    if (directFailure case final code?) throw PlatformException(code: code);
    connected = true;
    viaStealth = false;
    if (armsProtection) protectionActive = true;
  }

  @override
  Future<StealthConnectResult> connectStealth(
    DeviceConfiguration configuration,
    StealthEntries stealth,
  ) async {
    stealthCalls.add((configuration: configuration, entries: stealth));
    final failure = stealthResults.isEmpty ? null : stealthResults.removeAt(0);
    if (failure != null) throw PlatformException(code: failure);
    connected = true;
    viaStealth = true;
    if (armsProtection) protectionActive = true;
    return StealthConnectResult(
      entryId: stealth.entries.first.entryId,
      transport: 'vless-reality-raw',
    );
  }
}

class _OpenVpn extends f.ProbeOpenVpn {
  String? importFailure;
  void Function()? onPrepare;

  @override
  Future<void> prepareNetworkProtection() async => onPrepare?.call();

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    if (importFailure case final code?) throw PlatformException(code: code);
    connected = true;
  }
}

// A single logical device, with no free slot for another registration.
const _allModes = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
  amneziaWg: AmneziaWgCapability(
    protocolVersions: ['3.1'],
    ipFamilies: {IpFamily.ipv4},
  ),
);

class _LinuxApi extends _Api {
  _LinuxApi() {
    configuration = DeviceConfiguration(
      deviceId: 'dev_1',
      address: '10.8.0.2/32',
      dns: const ['10.8.0.1'],
      serverPublicKey: base64.encode(List.filled(32, 7)),
      endpoint: '192.0.2.10:51820',
      allowedIps: const ['0.0.0.0/0'],
    );
  }

  final amneziaBindings = <String>[];
  final wireGuardBindings = <String>[];
  Object? amneziaFailure;
  int newDevices = 0;
  int openVpnProfiles = 0;
  String profileLocation = _allModes.id;
  Location node = _allModes;

  @override
  Future<List<Location>> locations() async => [_warsaw, node];

  @override
  Future<DeviceList> devices(String token) async => const DeviceList(
    limit: 1,
    devices: [
      VpnDevice(
        deviceId: 'dev_1',
        name: 'Linux',
        location: _allModes,
        createdAt: null,
        hasWireGuardProfile: true,
        hasAmneziaWgProfile: true,
      ),
    ],
  );

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardBindings.add(deviceId);
    if (registerFailure case final failure?) throw failure;
    return configuration;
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
    newDevices++;
    throw _http(409, 'device_limit_reached');
  }

  @override
  Future<AmneziaWgProfileAnswer> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) async {
    amneziaBindings.add(deviceId);
    if (amneziaFailure ?? registerFailure case final failure?) throw failure;
    return (
      profile: AmneziaWgProfile.fromJson(
        readyProfileJson(deviceId: deviceId)..['location_id'] = profileLocation,
        expectedDeviceId: deviceId,
        protocolVersions: [protocolVersion],
      ),
      retryAfterSeconds: null,
    );
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    openVpnProfiles++;
    return super.createOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
    );
  }
}

class _LinuxStore extends _Store {
  String? wg;
  String? awg;
  String? binding = 'dev_1';

  @override
  Future<String?> currentDeviceId() async => binding;

  @override
  Future<void> saveCurrentDeviceId(String value) async => binding = value;

  @override
  Future<void> saveWireGuardProfile(String value) async => wg = value;

  @override
  Future<WireGuardProfileRecord?> wireGuardProfile({
    required String userId,
    required String deviceId,
    required String locationId,
    required String publicKey,
  }) async => WireGuardProfileRecord.decode(
    wg,
    userId: userId,
    deviceId: deviceId,
    locationId: locationId,
    publicKey: publicKey,
  );

  @override
  Future<void> saveAmneziaWgProfile(String value) async => awg = value;

  @override
  Future<AmneziaWgProfileRecord?> amneziaWgProfile({
    required String userId,
    required String deviceId,
    required List<String> protocolVersions,
  }) async => AmneziaWgProfileRecord.decode(
    awg,
    userId: userId,
    deviceId: deviceId,
    protocolVersions: protocolVersions,
  );
}

class _LinuxTransport extends _WireGuard {
  final attempts = <String>[];
  String? amneziaFailure;
  Completer<void>? amneziaGate;
  final amneziaStarted = Completer<void>();

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      base64.encode(List.filled(32, 8));

  @override
  Future<AmneziaWgEngineInfo?> amneziaWgEngine() async =>
      const AmneziaWgEngineInfo(
        engine: 'amneziawg-go',
        version: '3.1.20260814',
        protocolVersions: ['3.1'],
      );

  @override
  Future<String> getOrCreateAmneziaWgPublicKey({
    required String accountId,
  }) async => base64.encode(List.filled(32, 9));

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    attempts.add('wg ${configuration.deviceId}');
    await super.connect(configuration);
  }

  @override
  Future<void> connectAmneziaWg(AmneziaWgProfile profile) async {
    attempts.add('awg ${profile.deviceId} ${profile.locationId}');
    if (!amneziaStarted.isCompleted) amneziaStarted.complete();
    await amneziaGate?.future;
    if (amneziaFailure case final code?) throw PlatformException(code: code);
    connected = true;
  }

  @override
  Future<StealthConnectResult> connectStealth(
    DeviceConfiguration configuration,
    StealthEntries stealth,
  ) async {
    attempts.add('stealth ${configuration.deviceId}');
    await super.connectStealth(configuration, stealth);
    // The last entry worked. The next call must still start at the first one.
    return StealthConnectResult(
      entryId: stealth.entries.last.entryId,
      transport: 'vless-reality-raw',
    );
  }
}

class _Network implements AutomaticNetwork, AutomaticNetworkPlan {
  final locations = <String>[];
  final blocked = <VpnProtocolPreference>{};
  void Function()? onBlocked;

  @override
  Future<AutomaticNetworkPlan> forLocation(String locationId) async {
    locations.add(locationId);
    return this;
  }

  @override
  bool shouldSkip(VpnProtocolPreference step) => blocked.contains(step);

  @override
  Future<void> markBlocked(VpnProtocolPreference step) async {
    blocked.add(step);
    onBlocked?.call();
  }

  @override
  Future<void> markWorking(VpnProtocolPreference step) async =>
      blocked.remove(step);
}

class _Probe extends ConnectivityProbe {
  _Probe([this.state = ConnectivityState.online]);

  ConnectivityState state;
  int checks = 0;

  @override
  Future<ConnectivityState> check() async {
    checks++;
    return state;
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Harness {
  _Harness({
    _Api? api,
    _Store? store,
    _WireGuard? wireGuard,
    _OpenVpn? openVpn,
    _Probe? probe,
    DateTime? now,
    String? cachedLocation,
  }) : api = api ?? _Api(),
       store =
           store ??
           _Store(
             record: cachedLocation == null
                 ? null
                 : _record(locationId: cachedLocation),
           ),
       wireGuard = wireGuard ?? _WireGuard(),
       openVpn = openVpn ?? _OpenVpn(),
       probe = probe ?? _Probe(),
       window = f.ProbeWindow(),
       clock = now ?? _fresh;

  final _Api api;
  final _Store store;
  final _WireGuard wireGuard;
  final _OpenVpn openVpn;
  final _Probe probe;
  final f.ProbeWindow window;
  DateTime clock;

  static String _record({required String locationId}) => StealthCacheRecord(
    userId: 'user-1',
    deviceId: 'dev_1',
    locationId: locationId,
    engineVersion: '26.11.9',
    configuration: singleStackConfiguration,
    entries: stealthEntries(),
    receivedAt: DateTime.utc(2026, 12, 2, 10),
  ).encode();

  AppController controller({
    VpnProtocolPreference preference = VpnProtocolPreference.stealth,
    Location selected = _frankfurt,
    bool killSwitch = true,
    AutomaticNetwork? automaticNetwork,
  }) {
    final app =
        AppController(
            api: api,
            store: store,
            wireguard: wireGuard,
            openVpn: openVpn,
            window: window,
            updates: _NoUpdates(),
            connectivity: probe,
            automaticNetwork: automaticNetwork,
            now: () => clock,
          )
          ..profile = _user
          ..locations = const [_frankfurt, _warsaw, _paris]
          ..selectedLocation = selected
          ..openVpnRuntimeAvailable = true
          ..killSwitchEnabled = killSwitch
          ..protocolPreference = preference
          ..currentDeviceId = 'dev_1';
    if (!killSwitch) wireGuard.armsProtection = false;
    addTearDown(app.dispose);
    return app;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  group('préférence', () {
    test(
      'Stealth est enregistré et relu au démarrage comme WireGuard',
      () async {
        final harness = _Harness();
        final app = harness.controller(
          preference: VpnProtocolPreference.wireGuard,
        );

        await app.setProtocolPreference(VpnProtocolPreference.stealth);
        expect(harness.store.savedProtocol, 'stealth');
        expect(app.protocolPreference, VpnProtocolPreference.stealth);
        expect(app.vpnProtocol, VpnProtocol.wireGuard);

        final started = _Harness(store: _Store(protocol: 'stealth'));
        final startedApp = AppController(
          api: started.api,
          store: started.store,
          wireguard: started.wireGuard,
          openVpn: started.openVpn,
          window: started.window,
          updates: _NoUpdates(),
          connectivity: started.probe,
          now: () => started.clock,
        );
        addTearDown(startedApp.dispose);
        await startedApp.initialize();
        await startedApp.refreshStealthAvailability();

        expect(startedApp.protocolPreference, VpnProtocolPreference.stealth);
        expect(startedApp.vpnProtocol, VpnProtocol.wireGuard);
        expect(startedApp.stealthOffered, isTrue);
        expect(startedApp.stealthStatus, StealthStatus.available);
        expect(startedApp.stealthLocationIds, {'frankfurt-01', 'warsaw-01'});
        expect(started.api.availabilityCalls, greaterThanOrEqualTo(1));
      },
    );

    test(
      'sans moteur dans le service, le mode n’est ni proposé ni demandé',
      () async {
        final harness = _Harness(wireGuard: _WireGuard()..engine = null);
        final app = harness.controller(
          preference: VpnProtocolPreference.automatic,
        );
        await app.refreshStealthAvailability();
        expect(app.stealthOffered, isFalse);
        expect(app.stealthStatus, StealthStatus.unknown);
        expect(harness.api.availabilityCalls, 0);
      },
    );

    test('un emplacement sans entrée furtive est incompatible', () async {
      final harness = _Harness();
      final app = harness.controller(selected: _paris);
      await app.refreshStealthAvailability();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(
        app.errorMessage,
        'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.',
      );
      expect(harness.api.registerCalls, 0);
      expect(harness.wireGuard.stealthCalls, isEmpty);
    });

    test('Automatique n’essaie jamais OpenVPN sous Linux', () async {
      PlatformFeatures.debugLinuxOverride = true;
      const openVpnOnly = Location(
        id: 'madrid-01',
        city: 'Madrid',
        countryCode: 'ES',
        displayName: 'Madrid 1',
        supportedProtocols: {VpnProtocol.openVpn},
      );
      final harness = _Harness();
      final app = harness.controller(
        preference: VpnProtocolPreference.automatic,
        selected: openVpnOnly,
      )..locations = const [openVpnOnly];

      await app.quickConnect();
      expect(
        app.errorMessage,
        'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.',
      );

      await app.retryConnection();
      expect(
        app.errorMessage,
        'Aucun protocole compatible n’est disponible sur cet emplacement.',
      );
      expect(app.vpnStatus, VpnStatus.error);
      expect(harness.api.registerCalls, 0);
    });
  });

  group('connexion Stealth explicite', () {
    test('enrôle, demande les entrées et appelle connectStealth', () async {
      final harness = _Harness();
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.stealthActive, isTrue);
      expect(harness.api.registerCalls, 1);
      expect(harness.api.entriesRequests.single.deviceId, 'dev_1');
      expect(harness.api.entriesRequests.single.transports, [
        'vless-reality-raw',
        'vless-reality-xhttp',
      ]);
      expect(harness.api.engineVersions.single, '26.11.9');
      expect(harness.wireGuard.connectCalls, 0);
      final call = harness.wireGuard.stealthCalls.single;
      expect(call.configuration.deviceId, 'dev_1');
      expect(call.configuration.endpoint, singleStackConfiguration.endpoint);
      expect(call.entries.entries.map((entry) => entry.entryId), [
        'ent_3f9a',
        'ent_77b0',
      ]);
      // Kept with the configuration, for a connection without the API.
      final saved = harness.store.decoded!;
      expect(saved.locationId, 'frankfurt-01');
      expect(saved.configuration.endpoint, singleStackConfiguration.endpoint);
      expect(saved.entries.sameCredentials(call.entries), isTrue);
    });

    test('réutilise le cache avant refresh_after', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.stealthActive, isTrue);
      expect(harness.api.entriesRequests, isEmpty);
      expect(
        harness.wireGuard.stealthCalls.single.entries.sameCredentials(
          stealthEntries(),
        ),
        isTrue,
      );
    });

    test('redemande les entrées après refresh_after', () async {
      final harness = _Harness(
        cachedLocation: 'frankfurt-01',
        now: _refreshDue,
      );
      final app = harness.controller();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(harness.api.entriesRequests, hasLength(1));
      expect(
        harness.store.decoded!.entries.refreshAfter,
        DateTime.utc(2026, 12, 12, 10),
      );
    });

    test('le cache d’un autre emplacement n’est pas utilisé', () async {
      final harness = _Harness(cachedLocation: 'warsaw-01');
      final app = harness.controller();

      await app.quickConnect();

      expect(harness.api.entriesRequests, hasLength(1));
      expect(harness.store.decoded!.locationId, 'frankfurt-01');
    });
  });

  group('refus de l’API', () {
    Future<(AppController, _Harness)> connectWith(
      Object failure, {
      String? cachedLocation,
      DateTime? now,
    }) async {
      final harness = _Harness(cachedLocation: cachedLocation, now: now);
      harness.api.entriesResults.add(failure);
      // Without a kill switch an error state connects again on the next
      // attempt instead of releasing a protection.
      final app = harness.controller(killSwitch: false);
      await app.quickConnect();
      return (app, harness);
    }

    test('404 : API antérieure, le mode n’est plus proposé', () async {
      final (app, harness) = await connectWith(_http(404, 'not_found'));
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _unavailable);
      expect(app.stealthStatus, StealthStatus.unsupportedService);
      expect(harness.wireGuard.stealthCalls, isEmpty);
      // Only the preference keeps the choice shown, with its note.
      await app.setProtocolPreference(VpnProtocolPreference.automatic);
      expect(app.stealthOffered, isFalse);
    });

    test('409 stealth_unavailable sans cache : indisponible', () async {
      final (app, harness) = await connectWith(
        _http(409, 'stealth_unavailable'),
      );
      expect(app.errorMessage, _unavailable);
      expect(app.stealthStatus, StealthStatus.unavailable);
      expect(harness.wireGuard.stealthCalls, isEmpty);
    });

    test(
      '409 stealth_unavailable : les entrées encore valables servent',
      () async {
        final (app, harness) = await connectWith(
          _http(409, 'stealth_unavailable'),
          cachedLocation: 'frankfurt-01',
          now: _refreshDue,
        );
        expect(app.vpnStatus, VpnStatus.connected);
        expect(harness.wireGuard.stealthCalls, hasLength(1));
      },
    );

    test(
      '409 device_not_wireguard : le mode ne vaut pas pour l’appareil',
      () async {
        final (app, _) = await connectWith(_http(409, 'device_not_wireguard'));
        expect(app.errorMessage, _unavailable);
        expect(app.stealthStatus, StealthStatus.unavailable);
      },
    );

    test('409 account_changed_concurrently : redemandé une fois', () async {
      final (app, harness) = await connectWith(
        _http(409, 'account_changed_concurrently'),
      );
      expect(app.vpnStatus, VpnStatus.connected);
      expect(harness.api.entriesRequests, hasLength(2));
    });

    test('429 sans cache : trop de demandes', () async {
      final (app, harness) = await connectWith(_http(429, 'rate_limited'));
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _rateLimited);
      expect(harness.wireGuard.stealthCalls, isEmpty);
    });

    test('429 avec un cache valable : il est utilisé', () async {
      final (app, harness) = await connectWith(
        _http(429, 'rate_limited'),
        cachedLocation: 'frankfurt-01',
        now: _refreshDue,
      );
      expect(app.vpnStatus, VpnStatus.connected);
      expect(harness.wireGuard.stealthCalls, hasLength(1));
    });

    test('5xx avec un cache valable : il est utilisé', () async {
      final (app, _) = await connectWith(
        _http(500, 'server_error'),
        cachedLocation: 'frankfurt-01',
        now: _refreshDue,
      );
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('réponse invalide avec un cache valable : il est utilisé', () async {
      final (app, harness) = await connectWith(
        const ApiException(
          statusCode: 502,
          errorCode: 'invalid_stealth_response',
        ),
        cachedLocation: 'frankfurt-01',
        now: _refreshDue,
      );
      expect(app.vpnStatus, VpnStatus.connected);
      expect(harness.wireGuard.stealthCalls, hasLength(1));
    });

    // The body of the refusal was cut, or is not text.
    for (final status in [400, 401, 403, 404, 409]) {
      test(
        '$status illisible avec un cache valable : il est utilisé',
        () async {
          final (app, harness) = await connectWith(
            ApiException.fromResponse(statusCode: status, body: null),
            cachedLocation: 'frankfurt-01',
            now: _refreshDue,
          );
          expect(app.vpnStatus, VpnStatus.connected);
          expect(harness.wireGuard.stealthCalls, hasLength(1));
        },
      );
    }

    for (final status in [400, 404]) {
      test(
        '$status illisible sans cache : redemandé à l’essai suivant',
        () async {
          final (app, harness) = await connectWith(
            ApiException.fromResponse(statusCode: status, body: null),
          );
          expect(app.vpnStatus, VpnStatus.error);
          expect(harness.wireGuard.stealthCalls, isEmpty);
          await app.quickConnect();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(harness.api.entriesRequests, hasLength(2));
        },
      );
    }

    test('404 illisible à la lecture de l’offre : le mode reste', () async {
      final harness = _Harness();
      final app = harness.controller();
      await app.refreshStealthAvailability();
      expect(app.stealthOffered, isTrue);
      harness.api.availabilityFailure = ApiException.fromResponse(
        statusCode: 404,
        body: null,
      );
      final calls = harness.api.availabilityCalls;
      await app.refreshStealthAvailability();
      expect(harness.api.availabilityCalls, calls + 1);
      expect(app.stealthOffered, isTrue);
      expect(app.stealthStatus, isNot(StealthStatus.unsupportedService));
    });

    test('429 : rien n’est redemandé avant Retry-After', () async {
      final (app, harness) = await connectWith(
        const ApiException(
          statusCode: 429,
          errorCode: 'rate_limited',
          observedHttpStatus: 429,
          retryAfterSeconds: 30,
        ),
      );
      expect(app.errorMessage, _rateLimited);
      expect(harness.api.entriesRequests, hasLength(1));

      // Inside the window: the limit, shared by the account's devices, is
      // not spent again.
      harness.clock = _fresh.add(const Duration(seconds: 20));
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _rateLimited);
      expect(harness.api.entriesRequests, hasLength(1));

      harness.clock = _fresh.add(const Duration(seconds: 31));
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(harness.api.entriesRequests, hasLength(2));
    });

    test('5xx sans cache : l’échec d’enrôlement habituel', () async {
      final (app, harness) = await connectWith(_http(500, 'server_error'));
      expect(app.vpnStatus, VpnStatus.error);
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.unknown,
      );
      expect(harness.wireGuard.stealthCalls, isEmpty);
    });

    test('sans réponse, un cache valable est utilisé', () async {
      final (app, _) = await connectWith(
        const SocketException('synthetic'),
        cachedLocation: 'frankfurt-01',
        now: _refreshDue,
      );
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test(
      '400 : erreur de l’application, la demande n’est pas répétée',
      () async {
        final (app, harness) = await connectWith(
          _http(400, 'invalid_stealth_request'),
        );
        expect(app.vpnStatus, VpnStatus.error);
        await app.quickConnect();
        expect(harness.api.entriesRequests, hasLength(1));
        expect(harness.wireGuard.stealthCalls, isEmpty);
      },
    );

    test('moteur trop ancien : mise à jour, jamais redemandé', () async {
      final (app, harness) = await connectWith(
        _http(409, 'stealth_engine_outdated'),
      );
      expect(app.errorMessage, _update);
      expect(app.stealthStatus, StealthStatus.engineOutdated);

      await app.quickConnect();

      expect(app.errorMessage, _update);
      expect(harness.api.entriesRequests, hasLength(1));
      expect(harness.wireGuard.stealthCalls, isEmpty);
    });
  });

  group('toutes les entrées échouent', () {
    test(
      'mêmes identifiants : une seule nouvelle demande, pas de boucle',
      () async {
        final harness = _Harness();
        harness.wireGuard.stealthResults.addAll([
          'stealth_entries_failed',
          'stealth_entries_failed',
        ]);
        final app = harness.controller(killSwitch: false);

        await app.quickConnect();

        expect(app.vpnStatus, VpnStatus.error);
        expect(app.errorMessage, _entriesFailed);
        // The first request, then once after the failure.
        expect(harness.api.entriesRequests, hasLength(2));
        expect(harness.wireGuard.stealthCalls, hasLength(1));

        // The next connection uses the cached entries and does not ask again
        // before their refresh_after.
        harness.wireGuard.stealthResults.add('stealth_entries_failed');
        await app.quickConnect();
        expect(app.errorMessage, _entriesFailed);
        expect(harness.api.entriesRequests, hasLength(2));
        expect(harness.wireGuard.stealthCalls, hasLength(2));
      },
    );

    test('de nouveaux identifiants sont essayés une fois', () async {
      final harness = _Harness();
      harness.api.entriesResults.addAll([
        _entries(),
        _entries(uuid: '0f1e2d3c-4b5a-4968-8776-655443322110'),
      ]);
      harness.wireGuard.stealthResults.add('stealth_entries_failed');
      final app = harness.controller(killSwitch: false);

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.stealthActive, isTrue);
      expect(harness.api.entriesRequests, hasLength(2));
      expect(harness.wireGuard.stealthCalls, hasLength(2));
    });
  });

  group('API bloquée', () {
    test(
      'Internet fonctionne : la configuration en cache se connecte',
      () async {
        final harness = _Harness(cachedLocation: 'frankfurt-01')
          ..api.registerFailure = const SocketException('synthetic');
        final app = harness.controller();

        await app.quickConnect();

        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.stealthActive, isTrue);
        expect(harness.api.registerCalls, 1);
        expect(harness.api.entriesRequests, isEmpty);
        expect(
          harness.wireGuard.stealthCalls.single.configuration.endpoint,
          singleStackConfiguration.endpoint,
        );
      },
    );

    test('hors ligne : le cache n’est pas essayé', () async {
      final harness = _Harness(
        cachedLocation: 'frankfurt-01',
        probe: _Probe(ConnectivityState.offline),
      )..api.registerFailure = const SocketException('synthetic');
      final app = harness.controller(killSwitch: false);

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _offline);
      expect(harness.wireGuard.stealthCalls, isEmpty);
    });

    test('un cache expiré n’est plus essayé', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01', now: _expired)
        ..api.registerFailure = const SocketException('synthetic');
      final app = harness.controller(killSwitch: false);

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _expiredEntries);
      expect(harness.wireGuard.stealthCalls, isEmpty);
    });

    test('la connexion renouvelle ensuite les entrées par le tunnel', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01', now: _refreshDue)
        ..api.registerFailure = const SocketException('synthetic');
      final app = harness.controller();

      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.connected);
      for (var turn = 0; turn < 20; turn++) {
        await Future<void>.delayed(Duration.zero);
      }

      expect(harness.api.entriesRequests, hasLength(1));
      expect(
        harness.store.decoded!.entries.refreshAfter,
        DateTime.utc(2026, 12, 12, 10),
      );
    });
  });

  group('chaîne automatique Linux', () {
    const wg = 'wg dev_1';
    const awg = 'awg dev_1 frankfurt-01';
    const stealth = 'stealth dev_1';
    const timeout = 'tunnel_handshake_timeout';
    late _LinuxApi api;
    late _LinuxTransport transport;
    late _LinuxStore store;
    late _Network network;
    late _Harness h;
    late AppController app;

    Future<AppController> makeClient() async {
      final client = h.controller(
        preference: VpnProtocolPreference.automatic,
        selected: _allModes,
        killSwitch: false,
        automaticNetwork: network,
      )..devices = (await api.devices('synthetic')).devices;
      await client.refreshAmneziaWg();
      return client;
    }

    setUp(() async {
      PlatformFeatures.debugLinuxOverride = true;
      api = _LinuxApi();
      transport = _LinuxTransport();
      store = _LinuxStore();
      network = _Network();
      h = _Harness(api: api, wireGuard: transport, store: store);
      app = await makeClient();
    });

    tearDown(() {
      expect(api.newDevices, 0);
      expect(api.openVpnProfiles, 0);
      expect(h.openVpn.importCalls, 0);
      expect(app.selectedLocation?.id, _allModes.id);
      expect(network.locations, everyElement(_allModes.id));
    });

    for (final (winner, calls, blocked) in [
      ('WireGuard', [wg], <VpnProtocolPreference>[]),
      ('AmneziaWG', [wg, awg], [VpnProtocolPreference.wireGuard]),
      (
        'Furtif',
        [wg, awg, stealth],
        [VpnProtocolPreference.wireGuard, VpnProtocolPreference.amneziaWg],
      ),
    ]) {
      test('arrêt au premier succès sur le même appareil, $winner', () async {
        if (winner != 'WireGuard') transport.directFailure = timeout;
        if (winner == 'Furtif') transport.amneziaFailure = timeout;
        await app.quickConnect();
        expect(transport.attempts, calls);
        expect(api.registerCalls, 0);
        expect(api.wireGuardBindings, ['dev_1']);
        expect(api.amneziaBindings, everyElement('dev_1'));
        expect(
          api.entriesRequests.map((call) => call.deviceId),
          everyElement('dev_1'),
        );
        expect(network.blocked, unorderedEquals(blocked));
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.currentDeviceId, 'dev_1');
        expect(app.tunnelLocationId, _allModes.id);
        expect(app.protocolPreference, VpnProtocolPreference.automatic);
        expect(app.amneziaWgActive, winner == 'AmneziaWG');
        expect(app.stealthActive, winner == 'Furtif');
      });
    }

    // Every server and every protocol would fail the same way on a computer
    // that refuses the DNS of the VPN: only the message can help.
    for (final killSwitch in [false, true]) {
      test('aucun repli quand le DNS du VPN est refusé, '
          'kill switch : $killSwitch', () async {
        transport
          ..armsProtection = killSwitch
          ..directFailure = 'wireguard_dns_configuration_failed';
        app.killSwitchEnabled = killSwitch;
        await app.quickConnect();
        expect(transport.attempts, [wg]);
        expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
        expect(
          app.errorMessage,
          'Le DNS du VPN n’a pas pu être écrit dans le fichier '
          '/etc/resolv.conf. Vérifiez que ce fichier n’est pas verrouillé, '
          'puis réessayez.',
        );
      });
    }

    test('la première inscription est partagée par les trois étapes', () async {
      store.binding = null;
      app
        ..devices = const []
        ..currentDeviceId = null;
      transport
        ..directFailure = timeout
        ..amneziaFailure = timeout;
      await app.quickConnect();
      expect(transport.attempts, [wg, awg, stealth]);
      expect(api.registerCalls, 1);
      expect(api.wireGuardBindings, isEmpty);
      expect(api.amneziaBindings, ['dev_1']);
      expect(api.entriesRequests.single.deviceId, 'dev_1');
      expect(store.binding, 'dev_1');
      expect(app.stealthActive, isTrue);
    });

    test('après redémarrage les trois étapes fonctionnent sur cache', () async {
      transport
        ..directFailure = timeout
        ..amneziaFailure = timeout;
      await app.quickConnect();
      expect(transport.attempts, [wg, awg, stealth]);
      await app.disconnectVpn();
      transport.attempts.clear();
      network.blocked.clear();
      app = await makeClient();
      api.registerFailure = const SocketException('synthetic');
      api.entriesResults.add(const SocketException('synthetic'));
      await app.quickConnect();
      expect(transport.attempts, [wg, awg, stealth]);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.stealthActive, isTrue);
      expect(api.entriesRequests, hasLength(1));
    });

    test(
      'Furtif en premier ne relit pas le cache avant l’enrôlement',
      () async {
        network.blocked.addAll([
          VpnProtocolPreference.wireGuard,
          VpnProtocolPreference.amneziaWg,
        ]);
        await app.refreshStealthAvailability();
        var readsBeforeEnrollment = 0;
        store.onStealthCacheRead = () {
          if (api.wireGuardBindings.isEmpty) readsBeforeEnrollment++;
        };
        await app.quickConnect();
        expect(readsBeforeEnrollment, 1);
        expect(api.wireGuardBindings, ['dev_1']);
        expect(transport.attempts, [stealth]);
        expect(app.stealthActive, isTrue);
      },
    );

    test('Furtif redevient disponible pendant les essais directs', () async {
      network.blocked.addAll([
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.amneziaWg,
      ]);
      api.availabilityFailure = _http(503, 'service_unavailable');
      network.onBlocked = () => api.availabilityFailure = null;
      transport
        ..directFailure = timeout
        ..amneziaFailure = timeout;
      await app.quickConnect();
      expect(transport.attempts, [wg, awg, stealth]);
      expect(app.stealthActive, isTrue);
    });

    // P14 after P08: both direct steps were learned blocked and Stealth is
    // not available. The chain retries WireGuard, which now works: that
    // success must clear its block, as a manual one does. Otherwise, once
    // Stealth is offered again, Automatic would skip WireGuard for up to a
    // day on a network where it works.
    test(
      'sans Furtif, un succès WireGuard en Automatique efface son blocage',
      () async {
        final stealthEngine = transport.engine;
        transport.engine = null;
        app = await makeClient();
        network.blocked.addAll([
          VpnProtocolPreference.wireGuard,
          VpnProtocolPreference.amneziaWg,
        ]);
        await app.quickConnect();
        expect(transport.attempts, [wg]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(network.blocked, {VpnProtocolPreference.amneziaWg});

        await app.disconnectVpn();
        transport
          ..attempts.clear()
          ..engine = stealthEngine;
        app = await makeClient();
        await app.quickConnect();
        expect(transport.attempts, [wg]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.stealthActive, isFalse);
      },
    );

    // The help of these two messages must not stop at « choisissez
    // Automatique »: they also show when it is the current choice.
    for (final (cause, calls, message) in [
      (
        'délai dépassé',
        [wg, awg],
        'Le serveur AmneziaWG n’a pas confirmé la connexion. Ce réseau bloque peut-être UDP : choisissez un autre emplacement ou un autre protocole.',
      ),
      (
        'refus de l’API',
        [wg],
        'Ce protocole n’est pas disponible sur cet emplacement.',
      ),
    ]) {
      test('sans Furtif, Automatique finit sur AmneziaWG, $cause', () async {
        transport.engine = null;
        app = await makeClient();
        transport.directFailure = timeout;
        if (calls.contains(awg)) {
          transport.amneziaFailure = timeout;
        } else {
          api.amneziaFailure = _http(409, 'amneziawg_version_unsupported');
        }
        await app.quickConnect();
        expect(transport.attempts, calls);
        expect(api.amneziaBindings, ['dev_1']);
        expect(app.vpnStatus, VpnStatus.error);
        expect(app.errorMessage, message);
        expect(app.protocolPreference, VpnProtocolPreference.automatic);
      });
    }

    test(
      'si seul WireGuard est bloqué, AmneziaWG démarre en premier',
      () async {
        network.blocked.add(VpnProtocolPreference.wireGuard);
        await app.quickConnect();
        expect(transport.attempts, [awg]);
        expect(app.amneziaWgActive, isTrue);
        expect(network.blocked, {VpnProtocolPreference.wireGuard});
      },
    );

    test(
      'sans AmneziaWG, le repli est Furtif même si OpenVPN existe',
      () async {
        api.node = _frankfurt;
        await app.refreshAmneziaWg();
        transport.directFailure = timeout;
        await app.quickConnect();
        expect(transport.attempts, [wg, stealth]);
        expect(api.amneziaBindings, isEmpty);
        expect(api.wireGuardBindings, ['dev_1']);
        expect(app.stealthActive, isTrue);
      },
    );

    test(
      'P14 après P08, Furtif démarre à la première entrée même après relance',
      () async {
        transport
          ..directFailure = timeout
          ..amneziaFailure = timeout;
        await app.quickConnect();
        expect(transport.attempts, [wg, awg, stealth]);
        await app.disconnectVpn();
        transport.attempts.clear();
        await app.quickConnect();
        expect(transport.attempts, [stealth]);
        expect(api.wireGuardBindings, ['dev_1']);
        // The UDP outage is over, but the service still remembers it
        // when a new UI process asks for a plan on this network.
        await app.disconnectVpn();
        transport
          ..attempts.clear()
          ..directFailure = null
          ..amneziaFailure = null;
        app = await makeClient();
        await app.quickConnect();
        expect(transport.attempts, [stealth]);
        expect(transport.stealthCalls, hasLength(3));
        for (final call in transport.stealthCalls) {
          expect(call.entries.entries.map((entry) => entry.entryId), [
            'ent_3f9a',
            'ent_77b0',
          ]);
        }

        // The service supplies a fresh plan on a different network.
        await app.disconnectVpn();
        network.blocked.clear();
        transport.attempts.clear();
        transport.directFailure = null;
        await app.quickConnect();
        expect(transport.attempts, [wg]);
        expect(app.vpnStatus, VpnStatus.connected);
      },
    );

    for (final changed in [false, true]) {
      testWidgets('la reprise relit le réseau, changement = $changed', (
        tester,
      ) async {
        network.blocked.addAll([
          VpnProtocolPreference.wireGuard,
          VpnProtocolPreference.amneziaWg,
        ]);
        await tester.runAsync(app.quickConnect);
        expect(transport.attempts, [stealth]);
        transport.connected = false;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        if (changed) network.blocked.clear();
        await tester.pump(const Duration(seconds: 4));
        await tester.pump(const Duration(seconds: 2));
        expect(transport.reconnectCalls, 0);
        expect(transport.attempts, [stealth, changed ? wg : stealth]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, _allModes.id);
        expect(app.stealthActive, !changed);
      });
    }

    for (final (preference, step) in [
      (VpnProtocolPreference.wireGuard, wg),
      (VpnProtocolPreference.amneziaWg, awg),
      (VpnProtocolPreference.stealth, stealth),
    ]) {
      test('le choix manuel $preference ignore la mémoire réseau', () async {
        network.blocked.addAll([
          VpnProtocolPreference.wireGuard,
          VpnProtocolPreference.amneziaWg,
        ]);
        await app.setProtocolPreference(preference);
        await app.quickConnect();
        expect(transport.attempts, [step]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(network.blocked, isNot(contains(preference)));
      });
    }

    for (final step in [wg, awg]) {
      test('une erreur locale de $step interrompt la chaîne', () async {
        transport
          ..directFailure = step == wg ? 'permission_denied' : timeout
          ..amneziaFailure = 'permission_denied';
        await app.quickConnect();
        expect(transport.attempts, [wg, if (step == awg) awg]);
        expect(
          network.blocked,
          unorderedEquals([if (step == awg) VpnProtocolPreference.wireGuard]),
        );
        expect(app.vpnStatus, VpnStatus.error);
      });
    }

    test('un refus du compte ne marque aucun transport bloqué', () async {
      api.registerFailure = _http(403, 'email_verification_required');
      await app.quickConnect();
      expect(transport.attempts, isEmpty);
      expect(network.blocked, isEmpty);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
    });

    test('une réponse AmneziaWG pour un autre nœud est refusée', () async {
      transport.directFailure = timeout;
      api.profileLocation = _warsaw.id;
      await app.quickConnect();
      expect(transport.attempts, [wg]);
      expect(app.vpnStatus, VpnStatus.error);
    });

    test('une nouvelle liaison de la CLI annule le repli en cours', () async {
      transport.directFailure = timeout;
      network.onBlocked = () => app.currentDeviceId = 'dev_2';
      await app.quickConnect();
      expect(app.currentDeviceId, 'dev_2');
      expect(transport.attempts, [wg]);
      expect(api.amneziaBindings, isEmpty);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.isConnectionBusy, isFalse);
    });

    test(
      'arrêter pendant AmneziaWG interdit une activation furtive tardive',
      () async {
        final gate = Completer<void>();
        transport
          ..directFailure = timeout
          ..amneziaFailure = timeout
          ..amneziaGate = gate;
        final connecting = app.quickConnect();
        await Future.any([connecting, transport.amneziaStarted.future]);
        expect(transport.attempts, [wg, awg]);
        final stopping = app.disconnectVpn();
        gate.complete();
        await Future.wait([connecting, stopping]);
        expect(transport.attempts, [wg, awg]);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(network.blocked, {VpnProtocolPreference.wireGuard});
      },
    );
  });

  group('chaîne automatique Windows', () {
    AppController automatic(
      _Harness harness, {
      Location selected = _frankfurt,
    }) => harness.controller(
      preference: VpnProtocolPreference.automatic,
      selected: selected,
      killSwitch: false,
    );

    group('avec kill switch', () {
      const wg = VpnProtocol.wireGuard;
      const ovpn = VpnProtocol.openVpn;
      late _Harness h;
      late AppController app;
      late List<VpnProtocol> owners;

      setUp(() {
        owners = [];
        h = _Harness();
        h.wireGuard.directFailure = 'wireguard_start_failed';
        h.openVpn.importFailure = 'openvpn_connection_timeout';
        h.wireGuard.onPrepare = () {
          owners.add(wg);
          h.openVpn.protectionActive = false;
        };
        h.openVpn.onPrepare = () {
          owners.add(ovpn);
          h.wireGuard.protectionActive = false;
          h.openVpn.protectionActive = true;
        };
        app = h.controller(preference: VpnProtocolPreference.automatic)
          ..currentDeviceId = null;
      });

      test('WireGuard reprend la protection à OpenVPN pour Stealth', () async {
        await app.quickConnect();
        expect(owners, [wg, ovpn, wg]);
        expect(h.wireGuard.connectCalls, 1);
        expect(h.openVpn.importCalls, 1);
        expect(h.api.entriesRequests.single.deviceId, 'dev_1');
        expect(h.wireGuard.disconnectCalls, 0);
        expect(h.openVpn.disconnectCalls, 0);
        expect(h.wireGuard.protectionActive, isTrue);
        expect(h.openVpn.protectionActive, isFalse);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.stealthActive, isTrue);
        expect(app.selectedLocation, _frankfurt);
      });

      test('un arrêt à l’annonce de Stealth empêche le transfert', () async {
        Future<void>? stopping;
        app.addListener(() {
          if (h.openVpn.importCalls == 1 &&
              app.vpnProtocol == wg &&
              app.vpnStatus == VpnStatus.preparing) {
            stopping ??= app.disconnectVpn();
          }
        });
        await app.quickConnect();
        expect(stopping, isNotNull);
        await stopping;
        expect(owners, [wg, ovpn]);
        expect(h.api.entriesRequests, isEmpty);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.isConnectionBusy, isFalse);
      });

      test('le premier enrôlement ne suffit pas pour Stealth', () async {
        h.api.availability = StealthAvailability.fromJson(
          stealthAvailabilityJson()..['location_ids'] = [_warsaw.id],
        );
        await app.quickConnect();
        expect(h.openVpn.importCalls, 1);
        expect(owners, [wg, ovpn]);
        expect(h.api.entriesRequests, isEmpty);
        expect(app.selectedLocation, _frankfurt);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(h.openVpn.protectionActive, isTrue);
      });
    });

    for (final code in [
      'openvpn_connection_timeout',
      'openvpn_client_certificate_unconfirmed',
    ]) {
      test('WireGuard, puis OpenVPN ($code), puis Stealth', () async {
        final harness = _Harness();
        harness.wireGuard.directFailure = 'tunnel_handshake_timeout';
        harness.openVpn.importFailure = code;
        final app = automatic(harness);

        await app.quickConnect();

        expect(harness.wireGuard.connectCalls, 1);
        expect(harness.openVpn.importCalls, 1);
        expect(harness.wireGuard.stealthCalls, hasLength(1));
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        expect(app.stealthActive, isTrue);
        expect(app.protocolPreference, VpnProtocolPreference.automatic);
      });
    }

    for (final code in [
      'key_unavailable',
      'storage_failure',
      'permission_denied',
      'broker_unavailable',
      'operation_cancelled',
      'unknown_failure',
    ]) {
      test('aucun repli après une erreur locale WireGuard $code', () async {
        final h = _Harness()..wireGuard.directFailure = code;
        final app = automatic(h);
        await app.quickConnect();
        expect(h.wireGuard.connectCalls, 1);
        expect(h.openVpn.importCalls, 0);
        expect(h.wireGuard.stealthCalls, isEmpty);
        expect(app.errorMessage, isNotEmpty);
      });

      test('aucun repli après une erreur locale OpenVPN $code', () async {
        final h = _Harness()
          ..wireGuard.directFailure = 'tunnel_handshake_timeout'
          ..openVpn.importFailure = code;
        final app = automatic(h);
        await app.quickConnect();
        expect(h.openVpn.importCalls, 1);
        expect(h.wireGuard.stealthCalls, isEmpty);
        expect(app.errorMessage, isNotEmpty);
      });
    }

    test('WireGuard puis Stealth sans OpenVPN sur l’emplacement', () async {
      final harness = _Harness();
      harness.wireGuard.directFailure = 'tunnel_handshake_timeout';
      final app = automatic(harness, selected: _warsaw);

      await app.quickConnect();

      expect(harness.openVpn.importCalls, 0);
      expect(harness.wireGuard.stealthCalls, hasLength(1));
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.stealthActive, isTrue);
    });

    test('Stealth échoue aussi : tous les protocoles ont échoué', () async {
      final harness = _Harness();
      harness.wireGuard.directFailure = 'tunnel_handshake_timeout';
      harness.wireGuard.stealthResults.addAll([
        'stealth_entries_failed',
        'stealth_entries_failed',
      ]);
      final app = automatic(harness, selected: _warsaw);

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, _allFailed);
    });

    test('pas de Stealth sur un emplacement qui ne l’offre pas', () async {
      final harness = _Harness();
      harness.wireGuard.directFailure = 'tunnel_handshake_timeout';
      final app = automatic(harness, selected: _paris);

      await app.quickConnect();

      expect(harness.wireGuard.stealthCalls, isEmpty);
      expect(app.vpnStatus, VpnStatus.error);
    });

    test('API bloquée : Stealth depuis le cache seulement', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01')
        ..api.registerFailure = const SocketException('synthetic');
      final app = automatic(harness);

      await app.quickConnect();

      expect(harness.api.registerCalls, 1);
      expect(harness.openVpn.importCalls, 0);
      expect(harness.wireGuard.stealthCalls, hasLength(1));
      expect(app.vpnStatus, VpnStatus.connected);
    });

    test('API bloquée sans cache : le message suggère Stealth', () async {
      final harness = _Harness()
        ..api.registerFailure = const SocketException('synthetic');
      final app = automatic(harness);
      await app.refreshStealthAvailability();

      await app.quickConnect();

      expect(harness.wireGuard.stealthCalls, isEmpty);
      expect(app.errorMessage, '$_blocked\n$_suggestion');
    });

    for (final (name, configure) in <(String, void Function(_Harness))>[
      (
        'une erreur du compte',
        (harness) => harness.api.registerFailure = _http(
          403,
          'email_verification_required',
        ),
      ),
      (
        'un portail captif',
        (harness) =>
            harness.wireGuard.directFailure = 'captive_portal_suspected',
      ),
      (
        'une horloge fausse',
        (harness) => harness.wireGuard.directFailure = 'clock_unsynchronized',
      ),
      (
        'un ordinateur hors ligne',
        (harness) => harness.wireGuard.directFailure = 'network_unavailable',
      ),
      (
        'une opération annulée par le service',
        (harness) => harness.wireGuard.directFailure = 'operation_cancelled',
      ),
      (
        'une API injoignable hors ligne',
        (harness) {
          harness.api.registerFailure = const SocketException('synthetic');
          harness.probe.state = ConnectivityState.offline;
        },
      ),
    ]) {
      test('jamais de Stealth après $name', () async {
        final harness = _Harness(cachedLocation: 'frankfurt-01');
        configure(harness);
        final app = automatic(harness);

        await app.quickConnect();

        expect(harness.wireGuard.stealthCalls, isEmpty);
        expect(harness.openVpn.importCalls, 0);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
      });
    }

    test('jamais de Stealth après une annulation', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      harness.wireGuard
        ..directFailure = 'tunnel_handshake_timeout'
        ..connectGate = Completer<void>();
      final app = automatic(harness);

      final connecting = app.quickConnect();
      for (
        var turn = 0;
        turn < 1000 && harness.wireGuard.connectCalls == 0;
        turn++
      ) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(harness.wireGuard.connectCalls, 1);
      final stopping = app.disconnectVpn();
      harness.wireGuard.connectGate!.complete();
      await connecting;
      await stopping;

      expect(harness.wireGuard.stealthCalls, isEmpty);
      expect(harness.openVpn.importCalls, 0);
      expect(app.vpnStatus, VpnStatus.disconnected);
    });
  });

  testWidgets('une reconnexion repasse par Stealth', (tester) async {
    final harness = _Harness();
    harness.wireGuard.directFailure = 'tunnel_handshake_timeout';
    final app = harness.controller(
      preference: VpnProtocolPreference.automatic,
      selected: _warsaw,
      killSwitch: false,
    );
    await tester.runAsync(app.quickConnect);
    expect(app.stealthActive, isTrue);
    expect(harness.wireGuard.stealthCalls, hasLength(1));

    // The tunnel drops; fuzevpnd's own reconnect cannot bring it back.
    harness.wireGuard
      ..connected = false
      ..reconnectResult = false;
    await app.checkTunnelHealthNow();
    await app.checkTunnelHealthNow();
    expect(app.vpnStatus, isNot(VpnStatus.connected));
    await tester.pump(const Duration(seconds: 4));
    for (var tick = 0; tick < 20; tick++) {
      await tester.pump(const Duration(milliseconds: 200));
    }

    expect(harness.wireGuard.reconnectCalls, 1);
    // Through the engine again, never the direct WireGuard that failed.
    expect(harness.wireGuard.connectCalls, 1);
    expect(harness.wireGuard.stealthCalls, hasLength(2));
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.stealthActive, isTrue);
  });

  for (final failure in [
    null,
    'stealth_entries_expired',
    'stealth_entries_failed',
  ]) {
    testWidgets(
      'reprise Stealth sous protection, cache indisponible ($failure)',
      (tester) async {
        PlatformFeatures.debugLinuxOverride = true;
        final harness = _Harness();
        final app = harness.controller();
        await app.quickConnect();
        expect(app.stealthActive, isTrue);
        harness.wireGuard
          ..connected = false
          ..reconnectResult = false
          ..reconnectError = failure;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, VpnStatus.blocked);
        await tester.pump(const Duration(seconds: 4));
        await tester.pump(const Duration(minutes: 2));
        expect(harness.wireGuard.reconnectCalls, 1);
        expect(harness.wireGuard.stealthCalls, hasLength(2));
        expect(harness.wireGuard.connectCalls, 0);
        expect(harness.wireGuard.disconnectCalls, 0);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.stealthActive, isTrue);
      },
    );
  }

  for (final unknown in [false, true]) {
    testWidgets('reprise sans cache, état du tunnel inconnu = $unknown', (
      tester,
    ) async {
      PlatformFeatures.debugLinuxOverride = true;
      final harness = _Harness();
      final app = AppController(
        api: harness.api,
        store: harness.store,
        wireguard: harness.wireGuard,
        openVpn: harness.openVpn,
        window: harness.window,
        updates: _NoUpdates(),
        connectivity: harness.probe,
        now: () => harness.clock,
      );
      await app.initialize();
      await app.quickConnect();
      expect(app.stealthActive, isTrue);
      final since = app.connectedAt;
      harness.wireGuard
        ..reconnectResult = false
        ..statusUnavailable = unknown;
      await harness.window.listener!(WindowsConnectivityEvent.systemResumed);
      await tester.pump(const Duration(seconds: 3));
      expect(harness.wireGuard.reconnectCalls, 1);
      expect(harness.wireGuard.stealthCalls, hasLength(1));
      if (!unknown) {
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.connectedAt, since);
        expect(app.stealthActive, isTrue);
      } else {
        expect(app.vpnStatus, VpnStatus.error);
        expect(app.requiresExplicitDisconnect, isTrue);
        expect(app.errorMessage, contains('ne peut pas être confirmé'));
        // A pending automatic retry must not override this explicit stop
        // requirement, even after the whole retry window has elapsed.
        await tester.pump(const Duration(seconds: 100));
        expect(harness.wireGuard.reconnectCalls, 1);
        expect(harness.wireGuard.stealthCalls, hasLength(1));
      }
      app.dispose();
    });
  }

  group('cache effacé', () {
    test('à la déconnexion du compte', () async {
      PlatformFeatures.debugLinuxOverride = true;
      const system = MethodChannel('com.fuzevpn/linux_system');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(system, (call) async => null);
      addTearDown(() => messenger.setMockMethodCallHandler(system, null));
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller()..isInitialized = true;

      await app.signOut();

      expect(harness.store.clears, 1);
      expect(harness.store.record, isNull);
    });

    test('quand l’appareil disparaît de la liste', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller()..currentDeviceId = 'dev_gone';

      await app.refreshDevices();

      expect(harness.store.clears, 1);
    });
  });

  group('hors ligne ou API injoignable', () {
    test(
      'emplacements : hors ligne puis rechargés au retour du réseau',
      () async {
        final harness = _Harness(
          store: _Store(protocol: 'wireguard'),
          probe: _Probe(ConnectivityState.offline),
        );
        harness.api
          ..locationsFailure = const SocketException('synthetic')
          ..devicesFailure = const SocketException('synthetic');
        final app = AppController(
          api: harness.api,
          store: harness.store,
          wireguard: harness.wireGuard,
          openVpn: harness.openVpn,
          window: harness.window,
          updates: _NoUpdates(),
          connectivity: harness.probe,
          now: () => harness.clock,
        );
        addTearDown(app.dispose);
        await app.initialize();

        expect(app.apiReachable, isFalse);
        expect(app.apiReachability, ApiReachability.offline);
        expect(app.devicesReachable, isFalse);
        expect(app.devicesReachability, ApiReachability.offline);

        harness.api
          ..locationsFailure = null
          ..devicesFailure = null;
        await harness.window.listener!(
          WindowsConnectivityEvent.networkAvailable,
        );
        for (
          var turn = 0;
          turn < 50 && !(app.apiReachable && app.devicesReachable);
          turn++
        ) {
          await Future<void>.delayed(Duration.zero);
        }

        expect(app.apiReachable, isTrue);
        expect(app.apiReachability, ApiReachability.reachable);
        expect(app.locations, isNotEmpty);
        // The devices card promised to load them as well.
        expect(app.devicesReachable, isTrue);
        expect(app.devicesReachability, ApiReachability.reachable);
        expect(app.deviceErrorMessage, isNull);
      },
    );

    test('emplacements : API bloquée alors qu’Internet fonctionne', () async {
      final harness = _Harness()
        ..api.locationsFailure = const SocketException('synthetic');
      final app = harness.controller();

      await app.refreshLocations();

      expect(app.apiReachable, isFalse);
      expect(app.apiReachability, ApiReachability.unreachable);
    });

    test('appareils : hors ligne et API bloquée', () async {
      final offline = _Harness(probe: _Probe(ConnectivityState.offline))
        ..api.devicesFailure = const SocketException('synthetic');
      final offlineApp = offline.controller();
      await offlineApp.refreshDevices();
      expect(offlineApp.devicesReachability, ApiReachability.offline);
      expect(
        offlineApp.deviceErrorMessage,
        'Cet ordinateur n’est pas connecté à Internet. Vos appareils se chargeront au retour de la connexion.',
      );

      final blocked = _Harness()
        ..api.devicesFailure = const SocketException('synthetic');
      final blockedApp = blocked.controller();
      await blockedApp.refreshDevices();
      expect(blockedApp.devicesReachability, ApiReachability.unreachable);
      expect(blockedApp.deviceErrorMessage, _blocked);
    });

    test('chaque liste garde la cause de son propre échec', () async {
      final harness = _Harness(probe: _Probe(ConnectivityState.offline))
        ..api.devicesFailure = const SocketException('synthetic');
      final app = harness.controller();
      await app.refreshDevices();
      expect(app.devicesReachability, ApiReachability.offline);

      // The catalogue loads: the devices card still says why its own list
      // did not.
      await app.refreshLocations();
      expect(app.apiReachable, isTrue);
      expect(app.apiReachability, ApiReachability.reachable);
      expect(app.devicesReachable, isFalse);
      expect(app.devicesReachability, ApiReachability.offline);

      // And the reverse: the devices loading leaves the catalogue's card.
      harness.api
        ..locationsFailure = const SocketException('synthetic')
        ..devicesFailure = null;
      await app.refreshLocations();
      await app.refreshDevices();
      expect(app.devicesReachability, ApiReachability.reachable);
      expect(app.apiReachable, isFalse);
      expect(app.apiReachability, ApiReachability.offline);
    });

    test('appareils : sans réponse du service, le texte reste', () async {
      final harness = _Harness(probe: _Probe(ConnectivityState.unknown))
        ..api.devicesFailure = const SocketException('synthetic');
      final app = harness.controller();
      await app.refreshDevices();
      expect(app.devicesReachability, ApiReachability.unknown);
      expect(
        app.deviceErrorMessage,
        'La liste de vos appareils ne peut pas être chargée pour le moment.',
      );
    });

    for (final (state, expected) in [
      (ConnectivityState.offline, _offline),
      (ConnectivityState.online, _blocked),
      (ConnectivityState.captivePortal, _portal),
      (ConnectivityState.unknown, _apiUnreachable),
    ]) {
      test('enrôlement : ${state.name}', () async {
        final harness = _Harness(
          probe: _Probe(state),
          wireGuard: _WireGuard()..engine = null,
        )..api.registerFailure = const SocketException('synthetic');
        final app = harness.controller(
          preference: VpnProtocolPreference.wireGuard,
          killSwitch: false,
        );

        await app.quickConnect();

        expect(app.vpnStatus, VpnStatus.error);
        expect(app.errorMessage, expected);
      });
    }

    test('enrôlement sous kill switch : la cause reste affichée', () async {
      final harness = _Harness(
        probe: _Probe(ConnectivityState.offline),
        wireGuard: _WireGuard()..engine = null,
      )..api.registerFailure = const SocketException('synthetic');
      final app = harness.controller(
        preference: VpnProtocolPreference.wireGuard,
      );

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.errorMessage, _offline);
    });

    test(
      'enrôlement : network_unavailable du résolveur est hors ligne',
      () async {
        final harness =
            _Harness(
                probe: _Probe(ConnectivityState.unknown),
                wireGuard: _WireGuard()..engine = null,
              )
              ..api.registerFailure = const ApiException(
                statusCode: 503,
                errorCode: 'api_resolution_unavailable',
                localErrorCode: 'network_unavailable',
              );
        final app = harness.controller(
          preference: VpnProtocolPreference.wireGuard,
          killSwitch: false,
        );

        await app.quickConnect();

        expect(app.errorMessage, _offline);
        expect(harness.probe.checks, 0);
      },
    );

    for (final (state, expected) in [
      (ConnectivityState.offline, _offline),
      (ConnectivityState.online, _blocked),
      (
        ConnectivityState.unknown,
        'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.',
      ),
    ]) {
      test('connexion au compte : ${state.name}', () async {
        final harness = _Harness(
          probe: _Probe(state),
          wireGuard: _WireGuard()..engine = null,
        )..api.loginFailure = const SocketException('synthetic');
        final app = AppController(
          api: harness.api,
          store: harness.store,
          wireguard: harness.wireGuard,
          openVpn: harness.openVpn,
          window: harness.window,
          updates: _NoUpdates(),
          connectivity: harness.probe,
        )..isInitialized = true;
        addTearDown(app.dispose);

        expect(
          await app.signIn(email: 'a@example.invalid', password: 'synthetic'),
          isFalse,
        );
        expect(app.errorMessage, expected);
      });

      test('session enregistrée : ${state.name}', () async {
        final harness = _Harness(
          probe: _Probe(state),
          wireGuard: _WireGuard()..engine = null,
        )..api.offline = true;
        final app = AppController(
          api: harness.api,
          store: harness.store,
          wireguard: harness.wireGuard,
          openVpn: harness.openVpn,
          window: harness.window,
          updates: _NoUpdates(),
          connectivity: harness.probe,
        );
        addTearDown(app.dispose);

        await app.initialize();

        expect(app.savedSessionVerificationErrorMessage, expected);
      });
    }
  });

  group('emplacement où l’appareil est enrôlé', () {
    // A full node, closed admission or a late traffic report takes a
    // location out of location_ids.
    StealthAvailability onlyWarsaw() => StealthAvailability.fromJson(
      stealthAvailabilityJson()..['location_ids'] = ['warsaw-01'],
    );

    test(
      'location_ids ne le masque pas : la demande d’entrées décide',
      () async {
        final harness = _Harness()..api.availability = onlyWarsaw();
        final app = harness.controller(killSwitch: false)
          ..realDeviceLocation = _frankfurt;
        await app.refreshStealthAvailability();
        expect(app.stealthLocationIds, {'frankfurt-01', 'warsaw-01'});

        await app.quickConnect();

        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.stealthActive, isTrue);
        expect(harness.api.entriesRequests, hasLength(1));
      },
    );

    test('un autre emplacement hors de la liste reste refusé', () async {
      final harness = _Harness()..api.availability = onlyWarsaw();
      final app = harness.controller(selected: _paris)
        ..realDeviceLocation = _frankfurt;
      await app.refreshStealthAvailability();

      await app.quickConnect();

      expect(app.vpnStatus, VpnStatus.error);
      expect(harness.api.registerCalls, 0);
      expect(harness.api.entriesRequests, isEmpty);
    });

    test('le mode non proposé ne l’est pas non plus là', () async {
      final harness = _Harness()
        ..api.availability = StealthAvailability.unavailable;
      final app = harness.controller()..realDeviceLocation = _frankfurt;
      await app.refreshStealthAvailability();
      expect(app.stealthLocationIds, isEmpty);
    });

    test('la chaîne automatique y essaie Stealth', () async {
      final harness = _Harness()..api.availability = onlyWarsaw();
      harness.wireGuard.directFailure = 'tunnel_handshake_timeout';
      harness.openVpn.importFailure = 'openvpn_connection_timeout';
      final app = harness.controller(
        preference: VpnProtocolPreference.automatic,
        killSwitch: false,
      )..realDeviceLocation = _frankfurt;

      await app.quickConnect();

      expect(harness.wireGuard.stealthCalls, hasLength(1));
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.stealthActive, isTrue);
    });
  });

  group('renouvellement par le tunnel ouvert', () {
    Future<void> settle() async {
      for (var turn = 0; turn < 30; turn++) {
        await Future<void>.delayed(Duration.zero);
      }
    }

    Future<void> check(AppController app) async {
      await app.checkTunnelHealthNow();
      await settle();
    }

    test('après refresh_after, pendant la connexion, une fois', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller();
      await app.quickConnect();
      expect(app.stealthActive, isTrue);
      await check(app);
      expect(harness.api.entriesRequests, isEmpty);

      // The tunnel stays open past refresh_after.
      harness.clock = _refreshDue;
      await check(app);
      expect(harness.api.entriesRequests, hasLength(1));
      expect(
        harness.store.decoded!.entries.refreshAfter,
        DateTime.utc(2026, 12, 12, 10),
      );

      await check(app);
      expect(harness.api.entriesRequests, hasLength(1));
    });

    test('un échec n’est pas répété à chaque vérification', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller();
      await app.quickConnect();
      harness.api.entriesResults.addAll([
        _http(500, 'server_error'),
        _http(500, 'server_error'),
      ]);

      harness.clock = _refreshDue;
      await check(app);
      expect(harness.api.entriesRequests, hasLength(1));
      harness.clock = _refreshDue.add(const Duration(minutes: 10));
      await check(app);
      expect(harness.api.entriesRequests, hasLength(1));
      harness.clock = _refreshDue.add(const Duration(minutes: 31));
      await check(app);
      expect(harness.api.entriesRequests, hasLength(2));
    });

    test('un 400 illisible n’arrête pas le renouvellement', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller();
      await app.quickConnect();
      harness.api.entriesResults.add(
        ApiException.fromResponse(statusCode: 400, body: null),
      );

      harness.clock = _refreshDue;
      await check(app);
      expect(harness.api.entriesRequests, hasLength(1));
      harness.clock = _refreshDue.add(const Duration(minutes: 31));
      await check(app);
      expect(harness.api.entriesRequests, hasLength(2));
    });

    test('le Retry-After d’un 429 est attendu', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller();
      await app.quickConnect();
      harness.api.entriesResults.add(
        const ApiException(
          statusCode: 429,
          errorCode: 'rate_limited',
          observedHttpStatus: 429,
          retryAfterSeconds: 3600,
        ),
      );

      harness.clock = _refreshDue;
      await check(app);
      expect(harness.api.entriesRequests, hasLength(1));
      harness.clock = _refreshDue.add(const Duration(minutes: 45));
      await check(app);
      expect(harness.api.entriesRequests, hasLength(1));
      harness.clock = _refreshDue.add(const Duration(minutes: 61));
      await check(app);
      expect(harness.api.entriesRequests, hasLength(2));
    });

    test('rien après la déconnexion', () async {
      final harness = _Harness(cachedLocation: 'frankfurt-01');
      final app = harness.controller(killSwitch: false);
      await app.quickConnect();
      await app.disconnectVpn();
      expect(app.stealthActive, isFalse);

      harness.clock = _refreshDue;
      await check(app);
      expect(harness.api.entriesRequests, isEmpty);
    });

    test(
      'moteur refusé en arrière-plan : la version déclarée est retenue',
      () async {
        // The entries were obtained by an older fuzevpnd.
        final record = StealthCacheRecord(
          userId: 'user-1',
          deviceId: 'dev_1',
          locationId: 'frankfurt-01',
          engineVersion: '26.11.8',
          configuration: singleStackConfiguration,
          entries: stealthEntries(),
          receivedAt: DateTime.utc(2026, 12, 2, 10),
        ).encode();
        final harness = _Harness(
          store: _Store(record: record),
          now: _refreshDue,
        )..api.registerFailure = const SocketException('synthetic');
        harness.api.entriesResults.add(_http(409, 'stealth_engine_outdated'));
        final app = harness.controller();

        await app.quickConnect();
        expect(app.vpnStatus, VpnStatus.connected);
        await settle();

        expect(harness.api.engineVersions, ['26.11.9']);
        expect(app.stealthStatus, StealthStatus.engineOutdated);
        expect(harness.store.decoded!.engineOutdatedVersion, '26.11.9');
      },
    );
  });

  test(
    'une migration introuvable réconciliée efface les entrées en cache',
    () async {
      PlatformFeatures.debugLinuxOverride = true;
      // The entries reach the source node of the migration.
      final harness = _Harness(cachedLocation: 'warsaw-01');
      harness.store.migration = const StoredLocationMigration(
        migrationId: 'mig_1',
        deviceId: 'dev_1',
        targetLocationId: 'frankfurt-01',
        userId: 'user-1',
      );
      harness.api.migrationFailure = _http(404, 'not_found');
      final app = harness.controller();

      await app.resumeLocationMigration();

      expect(harness.store.migration, isNull);
      expect(app.realDeviceLocation?.id, 'frankfurt-01');
      expect(harness.store.clears, 1);
      expect(harness.store.record, isNull);
    },
  );

  group('moteur du service', () {
    test('lu sans compte, pour une préférence Stealth enregistrée', () async {
      final harness = _Harness();
      final app = AppController(
        api: harness.api,
        store: harness.store,
        wireguard: harness.wireGuard,
        openVpn: harness.openVpn,
        window: harness.window,
        updates: _NoUpdates(),
        connectivity: harness.probe,
        now: () => harness.clock,
      )..protocolPreference = VpnProtocolPreference.stealth;
      addTearDown(app.dispose);
      expect(app.stealthOffered, isFalse);

      await app.refreshStealthAvailability();

      expect(app.stealthOffered, isTrue);
      expect(harness.api.availabilityCalls, 0);
    });

    test('un service Linux sans moteur demande une mise à jour', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final harness = _Harness(wireGuard: _WireGuard()..engine = null);
      final app = harness.controller();
      await app.refreshStealthAvailability();
      expect(app.stealthOffered, isFalse);
      expect(app.stealthStatus, StealthStatus.engineOutdated);
    });
  });
}
