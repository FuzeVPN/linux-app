// SPDX-License-Identifier: MPL-2.0
// Which device and which city a Linux connection really reaches when the
// `fuzevpn` command, the account or an interrupted request changed them
// behind the window. The server's answers depend on the real city of the
// device, and the checks read what the service receives. Synthetic values
// only; no request leaves the test.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/automatic_network.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/openvpn_bridge.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/stealth_fixtures.dart';

const _both = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
const _amneziaWg = AmneziaWgCapability(
  protocolVersions: ['3.1'],
  ipFamilies: {IpFamily.ipv4},
);
const _alpha = Location(
  id: 'alpha-01',
  city: 'Alpha',
  countryCode: 'DE',
  displayName: 'Alpha 1',
  supportedProtocols: _both,
);
const _beta = Location(
  id: 'beta-01',
  city: 'Beta',
  countryCode: 'PL',
  displayName: 'Beta 1',
  supportedProtocols: _both,
);
const _alphaAmneziaWg = Location(
  id: 'alpha-01',
  city: 'Alpha',
  countryCode: 'DE',
  displayName: 'Alpha 1',
  supportedProtocols: _both,
  amneziaWg: _amneziaWg,
);
const _betaAmneziaWg = Location(
  id: 'beta-01',
  city: 'Beta',
  countryCode: 'PL',
  displayName: 'Beta 1',
  supportedProtocols: _both,
  amneziaWg: _amneziaWg,
);
const _betaAmneziaWgOnly = Location(
  id: 'beta-01',
  city: 'Beta',
  countryCode: 'PL',
  displayName: 'Beta 1',
  supportedProtocols: {},
  amneziaWg: _amneziaWg,
);

const _unverified = 'Impossible de vérifier l’emplacement de cet appareil.';
const _changed =
    'L’appareil enregistré sur cet ordinateur a changé pendant la connexion. Réessayez.';

String _key(int byte) => base64.encode(List.filled(32, byte));
String _host(String city) => city == _alpha.id ? '192.0.2.10' : '192.0.2.20';

ApiException _refusal(int status, String code) => ApiException(
  statusCode: status,
  observedHttpStatus: status,
  errorCode: code,
);

/// The account: one device registered with the keys of this computer. Each
/// configuration is the one of the city the device is really in.
class _Server extends f.ProbeApi {
  _Server(this.events);

  final List<String> events;
  List<Location> catalog = const [_alpha, _beta];
  String? device;
  Location? city;
  bool wireGuard = false;
  bool amneziaWg = false;
  bool openVpn = false;

  /// The account does not move the device, and says nothing of the cause.
  bool tied = false;
  int created = 0;
  int lists = 0;

  /// The protocols whose key on the server is not the one of this computer.
  final otherKeys = <String>{};

  /// The next attachments answer 404 although the device is still listed.
  bool attachmentsNotFound = false;

  /// The public key this computer presents was revoked with its device.
  String? revokedKey;
  bool listUnavailable = false;
  bool stealth = false;
  String owner = f.account.userId;

  /// The device is moved or created, then the answer waits, or is lost.
  Completer<void>? answer;
  bool loseAnswer = false;

  /// Where a move that is still running leads this device.
  Location? moving;

  /// Called once, while an OpenVPN profile is being requested.
  void Function()? onOpenVpnProfile;

  /// The attachment of an AmneziaWG key waits before its answer.
  Completer<void>? attachment;

  void enrolled(String id, Location at, {bool wg = true, bool awg = false}) {
    device = id;
    city = at;
    wireGuard = wg;
    amneziaWg = awg;
    openVpn = false;
  }

  void removed() {
    device = city = null;
    wireGuard = amneziaWg = openVpn = false;
  }

  Location _location(String id) => catalog.firstWhere((item) => item.id == id);

  void _requireDevice(String id) {
    if (device != id) throw _refusal(404, 'not_found');
  }

  Future<void> _answered() async {
    if (loseAnswer) {
      loseAnswer = false;
      throw const SocketException('synthetic');
    }
    await answer?.future;
  }

  /// POST /v1/devices: the key names the device, the body names the city.
  void _place(String key, Location target, {required bool awg}) {
    if (key == revokedKey) throw _refusal(409, 'device_identity_revoked');
    if (moving != null) throw _refusal(409, 'location_migration_pending');
    if (device == null) {
      device = 'dev_${++created}';
    } else if (city!.id != target.id && (openVpn || amneziaWg || tied)) {
      throw _refusal(409, 'device_location_locked');
    }
    city = target;
    if (awg) {
      amneziaWg = true;
    } else {
      wireGuard = true;
    }
  }

  DeviceConfiguration get _configuration => DeviceConfiguration(
    deviceId: device!,
    address: '10.8.0.2/32',
    dns: const ['10.8.0.1'],
    serverPublicKey: _key(city!.id == _alpha.id ? 20 : 21),
    endpoint: '${_host(city!.id)}:51820',
    allowedIps: const ['0.0.0.0/0'],
  );

  AmneziaWgProfile get _amneziaWgProfile => AmneziaWgProfile.fromJson(
    {
      'schema_version': 1,
      'protocol': 'amneziawg',
      'protocol_version': '3.1',
      'device_id': device,
      'location_id': city!.id,
      'state': 'ready',
      'endpoint': '${_host(city!.id)}:51821',
      'server_public_key': _key(22),
      'ip_families': ['ipv4'],
      'addresses': ['10.240.0.2/32'],
      'allowed_ips': ['0.0.0.0/0'],
      'dns': ['10.240.0.1'],
      'mtu': 1280,
      'persistent_keepalive_seconds': 25,
      'parameters': {
        for (var i = 1; i < 5; i++) 'S$i': 16,
        for (var i = 1; i < 5; i++) 'H$i': '$i',
        'HeaderProtectionKey': _key(23),
        'RandomTrailers': true,
        'DisableCookies': false,
      },
    },
    expectedDeviceId: device,
    protocolVersions: const ['3.1'],
  );

  @override
  Future<UserProfile> me(String token) async => UserProfile(
    userId: owner,
    email: f.account.email,
    firstName: f.account.firstName,
    emailVerified: true,
  );

  @override
  Future<List<Location>> locations() async => catalog;

  @override
  Future<DeviceList> devices(String token) async {
    lists++;
    if (listUnavailable) throw _refusal(500, 'server_error');
    return DeviceList(
      limit: 5,
      devices: [
        // Another computer of the account, so that nothing registers this
        // one in the background.
        const VpnDevice(
          deviceId: 'dev_other',
          name: 'Other',
          location: _beta,
          createdAt: null,
          hasWireGuardProfile: true,
        ),
        if (device != null)
          VpnDevice(
            deviceId: device!,
            name: 'Here',
            location: city,
            createdAt: null,
            hasWireGuardProfile: wireGuard,
            hasAmneziaWgProfile: amneziaWg,
            hasOpenVpnProfile: openVpn,
          ),
      ],
    );
  }

  @override
  Future<DeviceProfiles> deviceProfiles({
    required String token,
    required String deviceId,
  }) async {
    _requireDevice(deviceId);
    return DeviceProfiles(
      profiles: [
        if (wireGuard)
          const VpnProfile(
            protocol: DeviceProfileProtocol.wireGuard,
            status: 'active',
          ),
        if (openVpn)
          const VpnProfile(
            protocol: DeviceProfileProtocol.openVpn,
            status: 'active',
          ),
      ],
    );
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('place $locationId');
    _place(publicKey, _location(locationId), awg: false);
    final configuration = _configuration;
    await _answered();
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
    events.add('place awg $locationId');
    _place(publicKey, _location(locationId), awg: true);
    final profile = _amneziaWgProfile;
    await _answered();
    return (profile: profile, retryAfterSeconds: null);
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('attach wg $deviceId');
    _requireDevice(attachmentsNotFound ? 'none' : deviceId);
    if (otherKeys.contains('wireguard')) {
      throw _refusal(409, 'wireguard_profile_exists');
    }
    wireGuard = true;
    return _configuration;
  }

  @override
  Future<AmneziaWgProfileAnswer> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) async {
    events.add('attach awg $deviceId');
    _requireDevice(deviceId);
    if (otherKeys.contains('amneziawg')) {
      throw _refusal(409, 'amneziawg_profile_exists');
    }
    amneziaWg = true;
    final profile = _amneziaWgProfile;
    await attachment?.future;
    return (profile: profile, retryAfterSeconds: null);
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('attach openvpn $deviceId');
    _requireDevice(deviceId);
    openVpn = true;
    final hook = onOpenVpnProfile;
    onOpenVpnProfile = null;
    hook?.call();
    return OpenVpnActivation(
      deviceId: deviceId,
      protocol: 'openvpn',
      certificatePem: 'synthetic',
      caCertificatePem: 'synthetic',
      tlsCryptV2ClientKey: 'synthetic',
      endpoint: _host(city!.id),
      dns: const ['10.20.0.1'],
      address: '10.20.0.2/24',
      serverName: '${city!.id}.openvpn.invalid',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: DateTime.utc(2099),
    );
  }

  @override
  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => createOpenVpnProfile(token: token, deviceId: deviceId, csrPem: csrPem);

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    events.add('revoke openvpn $deviceId');
    _requireDevice(deviceId);
    openVpn = false;
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    events.add('revoke awg $deviceId');
    _requireDevice(deviceId);
    amneziaWg = false;
    if (!wireGuard && !openVpn) removed();
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    events.add('revoke $deviceId');
    _requireDevice(deviceId);
    otherKeys.clear();
    removed();
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    events.add('migrate $locationId');
    _requireDevice(deviceId);
    if (moving != null) throw _refusal(409, 'location_migration_pending');
    if (amneziaWg && city!.id != locationId) {
      throw _refusal(409, 'device_location_locked');
    }
    if (loseAnswer) {
      loseAnswer = false;
      moving = _location(locationId);
      throw const SocketException('synthetic');
    }
    final source = city!.id;
    city = _location(locationId);
    return LocationMigration(
      migrationId: 'mig_1',
      deviceId: deviceId,
      sourceLocationId: source,
      targetLocationId: locationId,
      status: LocationMigrationStatus.ready,
      retryAfterSeconds: 0,
    );
  }

  @override
  Future<StealthAvailability> stealthAvailability(String token) async => stealth
      ? StealthAvailability.fromJson(
          stealthAvailabilityJson()..['location_ids'] = [_alpha.id, _beta.id],
        )
      : StealthAvailability.unavailable;

  @override
  Future<StealthEntries> deviceStealthEntries({
    required String token,
    required String deviceId,
    required List<String> transports,
    required String engineVersion,
  }) async {
    events.add('stealth $deviceId');
    _requireDevice(deviceId);
    return stealthEntries(deviceId: deviceId);
  }
}

/// The preferences of this Unix account, that the `fuzevpn` command shares.
class _Store extends f.ProbeStore {
  String session = 'session-1';
  String protocol = 'wireguard';
  String? binding;
  String? selection = _alpha.id;
  String? hint;
  Future<void> Function()? onWireGuardProfile;

  @override
  Future<String?> token() async => session;
  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<void> saveVpnProtocol(String value) async => protocol = value;
  @override
  Future<String?> currentDeviceId() async => binding;
  @override
  Future<void> saveCurrentDeviceId(String value) async => binding = value;
  @override
  Future<void> clearCurrentDeviceId() async => binding = null;
  @override
  Future<String?> amneziaWgDeviceId() async => hint;
  @override
  Future<void> saveAmneziaWgDeviceId(String value) async => hint = value;
  @override
  Future<void> clearAmneziaWgDeviceId() async => hint = null;
  @override
  Future<String?> selectedLocation() async => selection;
  @override
  Future<void> saveSelectedLocation(String value) async => selection = value;
  @override
  Future<void> saveWireGuardProfile(String value) async {
    final hook = onWireGuardProfile;
    onWireGuardProfile = null;
    await hook?.call();
  }
}

/// `fuzevpnd` behind the channels of the real bridges.
class _Service {
  _Service(this.events, this.store, this.server);

  final List<String> events;
  final _Store store;
  final _Server server;
  String? tunnel;
  bool protection = false;
  int prepared = 0;
  int stops = 0;

  /// What the announcement of a city answers instead of null.
  String? announcement;
  bool silent = false;
  int identities = 0;

  /// An earlier service, that prepares nothing in the background.
  bool withoutPreparation = false;

  /// An earlier service, that does not know AmneziaWG.
  bool withoutAmneziaWg = false;

  /// The device the OpenVPN identity belongs to.
  String? openVpnIdentity;

  /// The code each connection method fails with.
  final failures = <String, String>{};

  /// The transports remembered as blocked on this network.
  final blocked = <String>{};

  /// What the service received for each connection, with the real city.
  final sent = <({String method, String? device, String? city, String host})>[];
  String? realCity;
  Future<void> Function()? onPrepared;

  static const _guarded = {
    'prepareIdentityForAccount',
    'getOrCreatePublicKey',
    'recreateIdentityForAccount',
    'getOrCreateCsr',
    'renewCsr',
    'connect',
    'connectStealth',
    'connectAmneziaWG',
    'importAndConnect',
  };

  Future<Object?> handle(String channel, MethodCall call) async {
    final arguments = call.arguments is Map ? call.arguments as Map : const {};
    final expected = arguments['expectedDeviceId'];
    final owner = call.method == 'deleteProfile'
        ? openVpnIdentity
        : store.binding ?? '';
    if ((_guarded.contains(call.method) || call.method == 'deleteProfile') &&
        expected != null &&
        owner != null &&
        expected != owner) {
      throw PlatformException(code: 'device_changed');
    }
    switch (call.method) {
      case 'hello':
        return {
          if (!withoutAmneziaWg)
            'amneziawg': {
              'engine': 'amneziawg-go',
              'version': '3.1.20261116',
              'protocolVersions': ['3.1'],
            },
          'stealth': {
            'engine': 'xray-core',
            'version': '26.11.9',
            'transports': stealthTransportTypes,
          },
        };
      case 'automaticNetwork':
        if (arguments['step'] case final String step) {
          arguments['blocked'] == true
              ? blocked.add(step)
              : blocked.remove(step);
          return null;
        }
        return {
          'generation': 'network-1',
          'wireguard': blocked.contains('wireguard'),
          'amneziawg': blocked.contains('amneziawg'),
        };
      case 'connectivity':
        return {'state': 'online'};
      case 'status':
        return {'stopGeneration': 'service:$stops', 'tunnel': null};
      case 'isAvailable':
        return true;
      case 'isConnected':
        return tunnel == channel;
      case 'isNetworkProtectionActive':
        return protection && (tunnel ?? 'wireguard') == channel;
      case 'networkProtectionStatus':
        final active = protection && (tunnel ?? 'wireguard') == channel;
        return {
          'active': active,
          'killSwitch': active && store.killSwitchSetting,
          'phase': !active
              ? 'inactive'
              : tunnel == null
              ? 'prepared'
              : 'tunnel',
        };
      case 'getPublicKeyForPreparation':
        if (withoutPreparation) {
          throw PlatformException(code: 'not_implemented');
        }
        return _publicKey(amneziaWg: arguments['amneziaWg'] == true);
      case 'getOrCreatePublicKey':
        return _publicKey(amneziaWg: false);
      case 'getOrCreateAmneziaWGPublicKey':
        return _publicKey(amneziaWg: true);
      case 'recreateIdentityForAccount':
        identities++;
        return null;
      case 'getOrCreateCsr' || 'renewCsr':
        openVpnIdentity = arguments['deviceId'] as String;
        return 'synthetic';
      case 'deleteProfile':
        openVpnIdentity = null;
        return null;
      case 'prepareConnection':
        prepared++;
        protection = true;
        final reply = {'stopGeneration': 'service:$stops', 'armed': true};
        await onPrepared?.call();
        return reply;
      case 'deviceMoved':
        if (silent) return Completer<Object?>().future;
        if (announcement case final code?) {
          throw PlatformException(code: code);
        }
        events.add('announce ${arguments['locationId']}');
        return null;
      case 'suspendForMigration':
        tunnel = null;
        return null;
      case 'disconnect' || 'disconnectAll':
        stops++;
        tunnel = null;
        protection = false;
        return {'stopGeneration': 'service:$stops'};
      case 'reconnect':
        return false;
      case 'connect' ||
          'connectStealth' ||
          'connectAmneziaWG' ||
          'importAndConnect':
        final host = (arguments['endpoint'] as String).split(':').first;
        realCity = server.city?.id;
        sent.add((
          method: call.method,
          device: arguments['deviceId'] as String?,
          city: arguments['locationId'] as String?,
          host: host,
        ));
        if (failures[call.method] case final code?) {
          throw PlatformException(code: code);
        }
        tunnel = channel;
        protection = true;
        return call.method == 'connectStealth'
            ? {'entryId': 'ent_3f9a', 'transport': 'vless-reality-raw'}
            : null;
    }
    return null;
  }

  String _publicKey({required bool amneziaWg}) =>
      _key((amneziaWg ? 60 : 40) + identities);
}

class _Window extends f.ProbeWindow {
  ServiceTunnelEventHandler? tunnel;
  Future<void> Function()? preferences;

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) => tunnel = handler;
  @override
  void setServicePreferencesHandler(Future<void> Function()? handler) =>
      preferences = handler;
}

class _Computer {
  _Computer({String protocol = 'wireguard'}) {
    store.protocol = protocol;
    for (final (channel, name) in _channels) {
      _messenger.setMockMethodCallHandler(
        channel,
        (call) => service.handle(name, call),
      );
    }
  }

  static const _channels = [
    (MethodChannel('com.fuzevpn/windows_wireguard'), 'wireguard'),
    (MethodChannel('com.fuzevpn/windows_openvpn'), 'openvpn'),
    (MethodChannel('com.fuzevpn/linux_system'), 'system'),
  ];
  static TestDefaultBinaryMessenger get _messenger =>
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  static void release() {
    for (final (channel, _) in _channels) {
      _messenger.setMockMethodCallHandler(channel, null);
    }
  }

  final events = <String>[];
  final store = _Store();
  final window = _Window();
  late final server = _Server(events);
  late final service = _Service(events, store, server);
  DateTime now = DateTime.utc(2026, 12, 3);
  late final app = AppController(
    api: server,
    store: store,
    wireguard: WireGuardBridge(),
    openVpn: OpenVpnBridge(),
    window: window,
    automaticNetwork: const AutomaticNetwork(),
    now: () => now,
  );

  Future<void> start() async {
    addTearDown(app.dispose);
    await app.initialize();
    await settle();
  }

  /// Connect, or Retry while the protection still blocks the traffic.
  Future<void> connect() => app.requiresExplicitDisconnect
      ? app.retryConnection()
      : app.quickConnect();

  /// What `fuzevpn connect` then `fuzevpn disconnect` leave behind.
  Future<void> commandConnectsTo(
    Location location, {
    required Future<void> Function() enroll,
  }) async {
    store.selection = location.id;
    await window.preferences!();
    await enroll();
    service
      ..tunnel = 'wireguard'
      ..protection = true;
    await window.tunnel!(ServiceTunnelEvent.connectedElsewhere, [now]);
    service
      ..tunnel = null
      ..protection = false;
    await window.tunnel!(ServiceTunnelEvent.disconnectedElsewhere, [now]);
    await settle();
  }

  /// Every tunnel was asked for the city its configuration leads to, and
  /// the window shows that one.
  void expectConnectedTo(Location location, {String? device}) {
    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, location.id);
    expect(service.sent, isNotEmpty);
    expect(service.sent.last.host, _host(location.id));
    expect(service.sent.last.city, location.id);
    expect(service.realCity, location.id);
    if (device != null) expect(app.currentDeviceId, device);
    expect(store.binding, app.currentDeviceId);
  }
}

Future<void> settle([int turns = 60]) async {
  for (var i = 0; i < turns; i++) {
    await Future<void>.delayed(Duration.zero);
  }
}

Future<void> _until(bool Function() ready) async {
  for (var i = 0; i < 500 && !ready(); i++) {
    await Future<void>.delayed(Duration.zero);
  }
  expect(ready(), isTrue);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() {
    PlatformFeatures.debugLinuxOverride = false;
    _Computer.release();
  });

  group('the device was moved without this window', () {
    for (final protocol in ['wireguard', 'auto']) {
      for (final age in [1, 6]) {
        test('by the command, $protocol, activation of $age minutes', () async {
          final c = _Computer(protocol: protocol);
          c.store.binding = 'dev_1';
          c.server.enrolled('dev_1', _alpha);
          await c.start();
          expect(c.app.realDeviceLocation?.id, _alpha.id);

          await c.commandConnectsTo(
            _beta,
            enroll: () async => c.server.city = _beta,
          );
          c.now = c.now.add(Duration(minutes: age));
          await c.app.selectLocation(_alpha);
          await settle();
          await c.connect();

          c.expectConnectedTo(_alpha, device: 'dev_1');
          expect(c.events, contains('place alpha-01'));
          expect(c.service.sent, hasLength(1));
        });
      }
    }

    for (final lost in [false, true]) {
      test('by a server change that was interrupted, lost=$lost', () async {
        final c = _Computer();
        c.store.binding = 'dev_1';
        c.server.enrolled('dev_1', _alpha);
        await c.start();
        await c.app.selectLocation(_beta);
        c.events.clear();
        c.server
          ..answer = lost ? null : Completer<void>()
          ..loseAnswer = lost;
        final changing = c.connect();
        await _until(() => c.events.contains('place beta-01'));
        final stopping = lost ? null : c.app.disconnectVpn();
        c.server.answer?.complete();
        c.server.answer = null;
        await changing;
        await stopping;
        expect(c.service.sent, isEmpty);
        expect(c.server.city?.id, _beta.id);
        if (lost) await c.app.disconnectVpn();

        await c.app.selectLocation(_alpha);
        await settle();
        await c.connect();
        c.expectConnectedTo(_alpha, device: 'dev_1');
      });
    }

    test('while its key was being attached in the background', () async {
      final c = _Computer();
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      await c.app.selectLocation(_alpha);
      // The command moves the device between two lists; nothing says so.
      c.server.city = _beta;
      c.now = c.now.add(const Duration(minutes: 6));
      c.events.clear();
      await c.app.refreshLocations();
      await settle();
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });

    test('an unreadable list arms nothing and forgets nothing', () async {
      final c = _Computer();
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      c.server.listUnavailable = true;
      await c.commandConnectsTo(
        _beta,
        enroll: () async => c.server.city = _beta,
      );
      await c.app.selectLocation(_alpha);
      await c.connect();
      expect(c.app.vpnStatus, VpnStatus.error);
      expect(c.app.errorMessage, _unverified);
      expect(c.service.prepared, 0);
      expect(c.service.sent, isEmpty);
      expect(c.store.binding, 'dev_1');

      c.server.listUnavailable = false;
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });

    test('a server change keeps the tunnel until the list is read', () async {
      final c = _Computer();
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
      c.server.listUnavailable = true;
      await c.window.tunnel!(ServiceTunnelEvent.historyLost, [c.now]);
      await settle();
      c.events.clear();
      for (final unreadable in [true, false]) {
        c.server.listUnavailable = unreadable;
        expect(
          await c.app.prepareLocationChange(_beta),
          LocationChangePreparation.confirmationRequired,
        );
        await c.app.confirmPreparedLocationChange();
        if (!unreadable) continue;
        expect(c.app.vpnStatus, VpnStatus.connected);
        expect(c.app.errorMessage, _unverified);
        expect(c.service.tunnel, 'wireguard');
        expect(c.events, isEmpty);
      }
      c.expectConnectedTo(_beta, device: 'dev_1');
    });

    test('a kept profile still connects while the API is out of reach and '
        'nothing calls it into question', () async {
      final c = _Computer();
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      c.events.clear();
      final lists = c.server.lists;
      c.server.listUnavailable = true;
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
      expect(c.events, isEmpty);
      expect(c.server.lists, lists);
    });
  });

  group('the device of this computer was replaced', () {
    for (final (name, before, after) in [
      ('created', null, 'dev_1'),
      ('replaced', 'dev_0', 'dev_1'),
      ('forgotten with the session', 'dev_1', null),
    ]) {
      for (final unreadable in [false, true]) {
        test('$name by the command, list unreadable=$unreadable', () async {
          final c = _Computer();
          c.store.binding = before;
          if (before != null) c.server.enrolled(before, _alpha);
          await c.start();
          expect(c.app.currentDeviceId, before);

          c.server.enrolled('dev_1', _alpha);
          c.store.binding = after;
          if (after == null) c.store.session = 'session-2';
          c.server.listUnavailable = unreadable;
          await c.connect();
          if (unreadable) {
            expect(c.app.vpnStatus, VpnStatus.error);
            expect(c.app.errorMessage, _unverified);
            expect(c.service.prepared, 0);
            expect(c.service.sent, isEmpty);
            expect(c.store.binding, after);
            c.server.listUnavailable = false;
            await c.connect();
          }
          c.expectConnectedTo(_alpha, device: 'dev_1');
          expect(c.service.sent, hasLength(1));
          expect(c.service.stops, 0);
        });
      }
    }

    test('after the protection was armed: the message names it', () async {
      final c = _Computer();
      c.store.binding = 'dev_0';
      c.server.enrolled('dev_0', _alpha);
      await c.start();
      c.service.onPrepared = () async {
        c.service.onPrepared = null;
        c.server.enrolled('dev_1', _alpha);
        c.store.binding = 'dev_1';
      };
      await c.connect();
      expect(c.app.vpnStatus, isNot(VpnStatus.connected));
      expect(c.app.errorMessage, _changed);
      expect(c.app.currentDeviceId, 'dev_1');
      expect(c.app.isConnectionBusy, isFalse);
      expect(c.service.sent, isEmpty);
      expect(c.service.protection, isTrue);

      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });

    test('between the configuration and the tunnel', () async {
      final c = _Computer();
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      await c.commandConnectsTo(_beta, enroll: () async {});
      await c.app.selectLocation(_alpha);
      c.now = c.now.add(const Duration(minutes: 6));
      c.store.onWireGuardProfile = () async {
        c.server.enrolled('dev_2', _alpha);
        c.store.binding = 'dev_2';
        await c.app.refreshDevices();
      };
      await c.connect();
      expect(c.store.onWireGuardProfile, isNull);
      expect(c.service.sent, isEmpty);
      expect(c.app.vpnStatus, VpnStatus.blocked);
      expect(c.app.errorMessage, _changed);
      expect(c.app.isConnectionBusy, isFalse);
      expect(c.service.protection, isTrue);
      expect(c.service.stops, 0);

      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_2');
    });

    test('a session of another account keeps the new device out', () async {
      final c = _Computer(protocol: 'amneziawg');
      c.server
        ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
        ..answer = Completer<void>();
      await c.start();
      final connecting = c.connect();
      await _until(() => c.events.contains('place awg alpha-01'));
      c.store.session = 'session-of-another-account';
      c.server
        ..owner = 'another-user'
        ..answer!.complete();
      await connecting;
      expect(c.store.binding, isNull);
      expect(c.store.hint, isNull);
      expect(c.service.sent, isEmpty);
      expect(c.app.vpnStatus, isNot(VpnStatus.connected));
      expect(c.app.isConnectionBusy, isFalse);
    });
  });

  group('the device left the account', () {
    for (final protocol in ['wireguard', 'amneziawg', 'auto']) {
      test('the next connection adds this computer again, $protocol', () async {
        final c = _Computer(protocol: protocol);
        c.store
          ..binding = 'dev_1'
          ..hint = 'dev_1';
        c.server
          ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
          ..created = 1
          ..enrolled('dev_1', _alphaAmneziaWg, awg: true);
        await c.start();
        c.now = c.now.add(const Duration(minutes: 6));
        c.server.removed();
        c.store.hint = null;
        await c.connect();
        expect(c.service.sent, isEmpty);
        expect(c.app.deviceEnrollmentIssue?.title, 'Appareil non enregistré');
        expect(
          c.app.deviceEnrollmentIssue?.message,
          'Cet ordinateur n’est pas enregistré dans votre compte. Cliquez sur Connecter pour l’ajouter.',
        );
        expect(c.app.currentDeviceId, isNull);
        expect(c.store.binding, isNull);
        expect(c.service.protection, isTrue);
        expect(c.service.stops, 0);
        expect(c.events.where((e) => e.startsWith('place')), isEmpty);

        await c.connect();
        c.expectConnectedTo(_alpha, device: 'dev_2');
        expect(c.app.deviceEnrollmentIssue, isNull);
      });
    }

    for (final protocol in ['wireguard', 'amneziawg', 'auto']) {
      for (final live in [false, true]) {
        test('a change of server finds it out, $protocol, '
            'tunnel=$live', () async {
          final c = _Computer(protocol: protocol);
          c.store
            ..binding = 'dev_1'
            ..hint = 'dev_1';
          c.server
            ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
            ..created = 1
            ..enrolled('dev_1', _alphaAmneziaWg, awg: true);
          await c.start();
          if (live) await c.connect();
          c.server.removed();
          c.store.hint = null;
          c.events.clear();
          c.service.sent.clear();
          if (live) {
            expect(
              await c.app.prepareLocationChange(_betaAmneziaWg),
              LocationChangePreparation.confirmationRequired,
            );
            await c.app.confirmPreparedLocationChange();
            // The list read before the tunnel is touched says it: nothing is
            // left to move, and the user agreed to connect there.
            expect(c.events.where((e) => e.startsWith('migrate')), isEmpty);
            c.expectConnectedTo(_beta, device: 'dev_2');
            expect(c.app.deviceEnrollmentIssue, isNull);
            expect(c.service.stops, 0);
            return;
          }
          await c.app.selectLocation(_betaAmneziaWg);
          await c.connect();
          expect(c.events.where((e) => !e.startsWith('announce')), [
            'revoke awg dev_1',
            'migrate beta-01',
          ]);
          expect(c.service.sent, isEmpty);
          expect(c.app.deviceEnrollmentIssue?.title, 'Appareil non enregistré');
          expect(c.app.locationMigrationError, isNull);
          expect(c.app.locationMigrationMessage, isNull);
          expect(c.app.pendingTargetLocation, isNull);
          expect(c.app.vpnStatus, VpnStatus.blocked);
          expect(c.store.binding, isNull);
          expect(c.service.protection, isTrue);
          expect(c.service.stops, 0);

          expect(c.app.canRetryConnection, isTrue);
          await c.app.retryConnection();
          c.expectConnectedTo(_beta, device: 'dev_2');
          expect(c.app.deviceEnrollmentIssue, isNull);
          expect(c.service.stops, 0);
        });
      }
    }

    test('a change of server found it out first: this computer is added '
        'there, OpenVPN', () async {
      final c = _Computer(protocol: 'openvpn');
      c.store.binding = 'dev_1';
      c.server
        ..created = 1
        ..enrolled('dev_1', _alpha);
      await c.start();
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
      c.server.removed();
      await c.window.tunnel!(ServiceTunnelEvent.historyLost, [c.now]);
      await settle();
      expect(
        await c.app.prepareLocationChange(_beta),
        LocationChangePreparation.confirmationRequired,
      );
      await c.app.confirmPreparedLocationChange();
      c.expectConnectedTo(_beta, device: 'dev_2');
      expect(c.service.sent.last.method, 'importAndConnect');
      expect(c.service.stops, 0);
    });

    test('a device that is still listed is not forgotten', () async {
      final c = _Computer();
      c.store
        ..binding = 'dev_1'
        ..hint = 'dev_1';
      c.server
        ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
        ..enrolled('dev_1', _alphaAmneziaWg, awg: true);
      await c.start();
      c.now = c.now.add(const Duration(minutes: 6));
      c.server.attachmentsNotFound = true;
      await c.connect();
      expect(c.service.sent, isEmpty);
      expect(
        c.app.deviceEnrollmentIssue?.title,
        isNot('Appareil non enregistré'),
      );
      expect(c.store.binding, 'dev_1');

      c.server.attachmentsNotFound = false;
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });

    test('OpenVPN registers it again after a revoked key', () async {
      final c = _Computer(protocol: 'openvpn');
      c.store.binding = 'dev_1';
      c.server
        ..created = 1
        ..enrolled('dev_1', _alpha);
      await c.start();
      c.service.openVpnIdentity = 'dev_1';
      c.server
        ..removed()
        ..revokedKey = _key(40);
      c.events.clear();
      await c.connect();
      expect(c.events.where((e) => !e.startsWith('announce')), [
        'place alpha-01',
        'place alpha-01',
        'attach openvpn dev_2',
      ]);
      c.expectConnectedTo(_alpha, device: 'dev_2');
      expect(c.service.sent.single.method, 'importAndConnect');
    });

    test('Automatic goes on with the device it has just registered', () async {
      final c = _Computer(protocol: 'auto');
      c.store.binding = 'dev_1';
      c.service.withoutPreparation = true;
      c.server
        ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
        ..created = 1
        ..enrolled('dev_1', _alphaAmneziaWg);
      await c.start();
      // The list read above still shows the device whose key is now revoked.
      c.server
        ..removed()
        ..revokedKey = _key(40);
      c.service.failures['connect'] = 'tunnel_handshake_timeout';
      c.events.clear();
      await c.connect();
      expect(c.service.sent.map((e) => '${e.method} ${e.device}'), [
        'connect dev_2',
        'connectAmneziaWG dev_2',
      ]);
      c.expectConnectedTo(_alpha, device: 'dev_2');
      expect(c.service.blocked, {'wireguard'});
    });
  });

  group('the keys of this computer were replaced', () {
    for (final protocol in ['wireguard', 'amneziawg', 'auto']) {
      test('the card leads to a connection, $protocol', () async {
        final c = _Computer(protocol: protocol);
        c.store.binding = 'dev_1';
        c.server
          ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
          ..created = 1
          ..otherKeys.addAll(['wireguard', 'amneziawg'])
          ..enrolled('dev_1', _alphaAmneziaWg, awg: true);
        await c.start();
        c.events.clear();
        await c.connect();
        expect(c.service.sent, isEmpty);
        expect(c.app.deviceEnrollmentIssue?.title, 'Clés VPN remplacées');
        expect(
          c.app.deviceEnrollmentIssue?.message,
          'Les clés VPN de cet ordinateur ont été remplacées. Retirez cet appareil dans la page Appareils, puis reconnectez-vous.',
        );
        // Both keys were tried before the card appeared.
        if (protocol == 'auto') {
          expect(c.events, ['attach wg dev_1', 'attach awg dev_1']);
        }
        expect(c.store.binding, 'dev_1');
        expect(c.events, isNot(contains(startsWith('revoke'))));

        final device = c.app.devices.singleWhere(c.app.isCurrentDevice);
        expect(
          await c.app.revokeDevice(device),
          isNot(DeviceRevocationResult.failed),
        );
        await c.connect();
        c.expectConnectedTo(_alpha, device: 'dev_2');
        expect(c.app.deviceEnrollmentIssue, isNull);
      });
    }

    test('Automatic shows no card once another step connects', () async {
      final c = _Computer(protocol: 'auto');
      c.store.binding = 'dev_1';
      c.server
        ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
        ..enrolled('dev_1', _alphaAmneziaWg, awg: true);
      await c.start();
      c.now = c.now.add(const Duration(minutes: 6));
      // A remembered block never hides the only step left.
      c.service.blocked.add('amneziawg');
      c.server.otherKeys.add('wireguard');
      await c.connect();
      expect(c.service.sent.single.method, 'connectAmneziaWG');
      c.expectConnectedTo(_alpha, device: 'dev_1');
      expect(c.app.deviceEnrollmentIssue, isNull);
    });
  });

  group('the profiles known to this window are out of date', () {
    for (final byCommand in [false, true]) {
      test('an OpenVPN profile added since then is released once, '
          'byCommand=$byCommand', () async {
        final c = _Computer(protocol: byCommand ? 'wireguard' : 'openvpn');
        c.store.binding = 'dev_1';
        c.server.enrolled('dev_1', _alpha);
        await c.start();
        if (byCommand) {
          c.server.openVpn = true;
        } else {
          await c.connect();
          c.expectConnectedTo(_alpha, device: 'dev_1');
          await c.app.disconnectVpn();
          await c.app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        }
        await c.app.selectLocation(_beta);
        await settle();
        c.events.clear();
        await c.connect();
        c.expectConnectedTo(_beta, device: 'dev_1');
        expect(c.events.where((e) => !e.startsWith('announce')), [
          'place beta-01',
          'revoke openvpn dev_1',
          'place beta-01',
        ]);
      });
    }

    for (final openVpn in [false, true]) {
      test('an AmneziaWG profile added since then is given back once, '
          'with OpenVPN=$openVpn', () async {
        final c = _Computer();
        c.store.binding = 'dev_1';
        c.server.enrolled('dev_1', _alpha);
        await c.start();
        c.server
          ..amneziaWg = true
          ..openVpn = openVpn;
        await c.app.selectLocation(_beta);
        c.events.clear();
        await c.connect();
        c.expectConnectedTo(_beta, device: 'dev_1');
        expect(c.app.deviceEnrollmentIssue, isNull);
        expect(c.events.where((e) => !e.startsWith('announce')), [
          'place beta-01',
          'revoke awg dev_1',
          'place beta-01',
          if (openVpn) ...['revoke openvpn dev_1', 'place beta-01'],
        ]);
      });
    }

    test('nothing is released without another profile', () async {
      final c = _Computer();
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      c.server.tied = true;
      await c.app.selectLocation(_beta);
      c.events.clear();
      await c.connect();
      expect(c.service.sent, isEmpty);
      expect(c.events, isNot(contains(startsWith('revoke'))));
      expect(
        c.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.deviceLocationLocked,
      );
    });

    test(
      'an attachment accepted after a stop is moved by a migration',
      () async {
        final c = _Computer(protocol: 'amneziawg');
        c.store.binding = 'dev_1';
        c.server
          ..enrolled('dev_1', _alpha)
          ..attachment = Completer<void>();
        c.server.catalog = const [_alphaAmneziaWg, _betaAmneziaWg];
        c.service.withoutPreparation = true;
        await c.start();
        final connecting = c.connect();
        await _until(() => c.events.contains('attach awg dev_1'));
        final stopping = c.app.disconnectVpn();
        c.server.attachment!.complete();
        c.server.attachment = null;
        await connecting;
        await stopping;
        await settle();
        await c.app.selectLocation(_betaAmneziaWg);
        await c.app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        c.events.clear();
        await c.connect();
        expect(c.events.where((e) => !e.startsWith('announce')), [
          'revoke awg dev_1',
          'migrate beta-01',
          // Its configuration there.
          'place beta-01',
        ]);
        c.expectConnectedTo(_beta, device: 'dev_1');
      },
    );

    test('a first list that failed does not cost an attempt', () async {
      final c = _Computer();
      c.store
        ..binding = 'dev_1'
        ..selection = _beta.id;
      c.server
        ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
        ..enrolled('dev_1', _alphaAmneziaWg, awg: true)
        ..listUnavailable = true;
      await c.start();
      c.server.listUnavailable = false;
      c.events.clear();
      await c.connect();
      expect(c.events.where((e) => !e.startsWith('announce')), [
        'revoke awg dev_1',
        'migrate beta-01',
        'place beta-01',
      ]);
      c.expectConnectedTo(_beta, device: 'dev_1');
    });

    test('Automatic moves the device before it attaches AmneziaWG, even if '
        'WireGuard is blocked here', () async {
      final c = _Computer(protocol: 'auto');
      c.store.binding = 'dev_1';
      c.server
        ..catalog = const [_alpha, _betaAmneziaWg]
        ..enrolled('dev_1', _alpha);
      await c.start();
      await c.app.selectLocation(_betaAmneziaWg);
      await settle();
      c.service
        ..blocked.add('wireguard')
        ..failures['connect'] = 'tunnel_handshake_timeout';
      c.events.clear();
      await c.connect();
      expect(c.events.take(3), [
        'announce beta-01',
        'place beta-01',
        'attach awg dev_1',
      ]);
      c.expectConnectedTo(_beta, device: 'dev_1');
      expect(c.service.sent.last.method, 'connectAmneziaWG');
    });

    for (final connected in [false, true]) {
      test('Automatic moves the device to a city that only has AmneziaWG, '
          'connected=$connected', () async {
        final c = _Computer(protocol: 'auto');
        c.store.binding = 'dev_1';
        c.server
          ..catalog = const [_alpha, _betaAmneziaWgOnly]
          ..enrolled('dev_1', _alpha);
        await c.start();
        if (connected) {
          await c.connect();
          c.expectConnectedTo(_alpha, device: 'dev_1');
          c.events.clear();
          expect(
            await c.app.prepareLocationChange(_betaAmneziaWgOnly),
            LocationChangePreparation.confirmationRequired,
          );
          await c.app.confirmPreparedLocationChange();
        } else {
          await c.app.selectLocation(_betaAmneziaWgOnly);
          await settle();
          c.events.clear();
          await c.connect();
        }
        expect(c.events, [
          'announce beta-01',
          'migrate beta-01',
          'attach awg dev_1',
        ]);
        c.expectConnectedTo(_beta, device: 'dev_1');
        expect(c.service.sent.last.method, 'connectAmneziaWG');
      });
    }

    test('a service without AmneziaWG is not led to such a city', () async {
      final c = _Computer(protocol: 'auto');
      c.store.binding = 'dev_1';
      c.service.withoutAmneziaWg = true;
      c.server
        ..catalog = const [_alpha, _betaAmneziaWgOnly]
        ..enrolled('dev_1', _alpha);
      await c.start();
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
      c.events.clear();
      await c.app.prepareLocationChange(_betaAmneziaWgOnly);
      await c.app.confirmPreparedLocationChange();
      expect(c.app.vpnStatus, VpnStatus.connected);
      expect(c.service.tunnel, 'wireguard');
      expect(c.server.city?.id, _alpha.id);
      expect(c.events, isEmpty);
    });
  });

  for (final killSwitch in [true, false]) {
    test('a computer tied to its city without a known device says what to do, '
        'killSwitch=$killSwitch', () async {
      final c = _Computer();
      c.store
        ..selection = _beta.id
        ..killSwitchSetting = killSwitch;
      c.server.enrolled('dev_1', _alpha);
      c.server.openVpn = true;
      await c.start();
      await c.connect();
      expect(c.service.sent, isEmpty);
      expect(
        c.app.deviceEnrollmentIssue?.message,
        'Cet ordinateur est lié à son emplacement actuel. Retirez l’appareil pour changer d’emplacement.',
      );
      expect(c.app.vpnStatus, isNot(VpnStatus.connected));

      expect(
        await c.app.revokeDevice(
          c.app.devices.singleWhere((item) => item.deviceId == 'dev_1'),
        ),
        isNot(DeviceRevocationResult.failed),
      );
      await c.connect();
      c.expectConnectedTo(_beta);
      expect(c.app.deviceEnrollmentIssue, isNull);
    });
  }

  group('a move that is already running', () {
    test('is not a refusal of the requested one', () async {
      final c = _Computer(protocol: 'amneziawg');
      c.store
        ..binding = 'dev_1'
        ..hint = 'dev_1';
      c.server
        ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
        ..enrolled('dev_1', _alphaAmneziaWg, awg: true);
      await c.start();
      await c.app.selectLocation(_betaAmneziaWg);
      c.server.loseAnswer = true;
      c.events.clear();
      await c.connect();
      await c.connect();
      expect(c.events, [
        'revoke awg dev_1',
        'announce beta-01',
        'migrate beta-01',
        'announce beta-01',
        'migrate beta-01',
      ]);
      expect(c.service.sent, isEmpty);

      c.server
        ..city = c.server.moving
        ..moving = null;
      c.events.clear();
      final lists = c.server.lists;
      await c.connect();
      expect(c.server.lists, greaterThan(lists));
      expect(c.events, isNot(contains(startsWith('migrate'))));
      c.expectConnectedTo(_beta, device: 'dev_1');
    });

    test('makes the city doubtful, even when the request names the known '
        'one', () async {
      final c = _Computer();
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      c.now = c.now.add(const Duration(minutes: 6));
      c.server.moving = _beta;
      c.events.clear();
      await c.connect();
      expect(c.events, ['announce alpha-01', 'place alpha-01']);
      expect(c.service.sent, isEmpty);

      c.server
        ..city = _beta
        ..moving = null;
      final lists = c.server.lists;
      await c.connect();
      expect(c.server.lists, greaterThan(lists));
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });
  });

  group('the service knows the city', () {
    test('it is told before each request that names one', () async {
      final c = _Computer();
      await c.start();
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
      await c.app.disconnectVpn();
      c.server.openVpn = true;
      await c.app.selectLocation(_beta);
      await c.connect();
      c.expectConnectedTo(_beta, device: 'dev_1');
      expect(c.events, [
        'announce alpha-01',
        'place alpha-01',
        'announce beta-01',
        'place beta-01',
        // Refused for good: the device is still where it was.
        'announce alpha-01',
        'revoke openvpn dev_1',
        'announce beta-01',
        'place beta-01',
      ]);
    });

    test('a stop received there sends no request', () async {
      final c = _Computer();
      await c.start();
      c.service.announcement = 'operation_cancelled';
      await c.app.quickConnect();
      expect(c.events, isEmpty);
      expect(c.server.device, isNull);
      expect(c.service.sent, isEmpty);
      expect(c.app.errorMessage, isNot(_changed));
      expect(c.app.isConnectionBusy, isFalse);
    });

    testWidgets('a service that does not answer delays it by five seconds', (
      tester,
    ) async {
      final c = _Computer();
      // Created here, its queues follow the clock of this test.
      expect(c.app.isInitialized, isFalse);
      await tester.runAsync(c.start);
      c.service.silent = true;
      final connecting = c.app.quickConnect();
      await tester.pump(const Duration(seconds: 4));
      expect(c.server.device, isNull);
      await tester.pump(const Duration(seconds: 1));
      await tester.pump();
      await connecting;
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });

    test('an earlier service changes nothing', () async {
      final c = _Computer();
      await c.start();
      c.service.announcement = 'not_implemented';
      await c.app.quickConnect();
      expect(c.events, ['place alpha-01']);
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });

    for (final (protocol, method) in [
      ('wireguard', 'connect'),
      ('amneziawg', 'connectAmneziaWG'),
      ('stealth', 'connectStealth'),
      ('openvpn', 'importAndConnect'),
    ]) {
      test('it receives it with the tunnel, $protocol', () async {
        final c = _Computer(protocol: protocol);
        c.store.binding = 'dev_1';
        c.server
          ..stealth = true
          ..catalog = const [_alphaAmneziaWg, _betaAmneziaWg]
          ..enrolled('dev_1', _alphaAmneziaWg);
        await c.start();
        await c.connect();
        c.expectConnectedTo(_alpha, device: 'dev_1');
        expect(c.service.sent.single.method, method);
      });
    }

    test('a renewed certificate shows the city it leads to', () async {
      final c = _Computer(protocol: 'openvpn');
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      await c.connect();
      c.expectConnectedTo(_alpha, device: 'dev_1');
      await c.app.disconnectVpn();
      await c.app.selectLocation(_beta);
      await c.app.renewOpenVpnProfile();
      c.expectConnectedTo(_alpha, device: 'dev_1');

      // The command moves the device while the certificate is renewed.
      c.server.onOpenVpnProfile = () => c.server.city = _beta;
      await c.app.renewOpenVpnProfile();
      c.expectConnectedTo(_beta, device: 'dev_1');
    });

    test('a device moved while its OpenVPN profile was requested opens no '
        'tunnel to the former city', () async {
      final c = _Computer(protocol: 'openvpn');
      c.store.binding = 'dev_1';
      c.server.enrolled('dev_1', _alpha);
      await c.start();
      c.server.onOpenVpnProfile = () => c.server.city = _beta;
      await c.connect();
      expect(c.service.sent, isEmpty);
      expect(c.app.vpnStatus, VpnStatus.blocked);
      expect(c.app.isConnectionBusy, isFalse);
      expect(c.service.stops, 0);

      c.events.clear();
      await c.connect();
      expect(c.events, contains('migrate alpha-01'));
      c.expectConnectedTo(_alpha, device: 'dev_1');
    });
  });
}
