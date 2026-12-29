// SPDX-License-Identifier: MPL-2.0
// A synthetic `fuzevpnd` and account for the tests of the Linux window: the
// real bridges and the real store talk to it over their channels, and one
// list keeps the calls and the API requests in the order they were made.
import 'dart:async';
import 'dart:convert';
import 'dart:io' show SocketException;

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/automatic_network.dart';
import 'package:fuzevpn_linux/core/diagnostics_controller.dart';
import 'package:fuzevpn_linux/core/diagnostics_models.dart';
import 'package:fuzevpn_linux/core/dns_filter.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'audit_fixtures.dart' as f;
import 'stealth_fixtures.dart' as stealth;

const _both = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
const alpha = Location(
  id: 'alpha-01',
  city: 'Alpha',
  countryCode: 'DE',
  displayName: 'Alpha 1',
  supportedProtocols: _both,
);

/// A request that never got an answer.
const unanswered = ApiException(statusCode: 408, errorCode: 'request_timeout');
const beta = Location(
  id: 'beta-01',
  city: 'Beta',
  countryCode: 'PL',
  displayName: 'Beta 1',
  supportedProtocols: _both,
);

/// Offered only by a test that adds it to [AccountServer.cities].
const gamma = Location(
  id: 'gamma-01',
  city: 'Gamma',
  countryCode: 'FR',
  displayName: 'Gamma 1',
  supportedProtocols: _both,
);
const _capability = AmneziaWgCapability(
  protocolVersions: ['3.1'],
  ipFamilies: {IpFamily.ipv4},
);

Location _withAmneziaWg(Location location) => Location(
  id: location.id,
  city: location.city,
  countryCode: location.countryCode,
  displayName: location.displayName,
  supportedProtocols: location.supportedProtocols,
  amneziaWg: _capability,
);

String _key(int byte) => base64.encode(List.filled(32, byte));

ApiException refusal(int status, String code, [int? retryAfter]) =>
    ApiException(
      statusCode: status,
      observedHttpStatus: status,
      errorCode: code,
      retryAfterSeconds: retryAfter,
    );

class _Device {
  _Device(this.key, this.city);

  String key;
  Location city;
  bool wireGuard = true;
  bool openVpn = false;

  /// The key of its AmneziaWG profile.
  String? amneziaWg;
}

/// The account and its devices.
class AccountServer extends f.ProbeApi {
  AccountServer(this.events);

  final List<String> events;
  final Map<String, _Device> _devices = {};
  final _revokedKeys = <String>{};
  int _created = 0;
  bool listUnavailable = false;
  bool subscribed = true;

  /// The account cannot be read, or the list of the locations.
  bool accountUnavailable = false;
  bool catalogueUnavailable = false;
  int catalogueReads = 0;

  List<Location> cities = const [alpha, beta];

  /// The account and its locations offer the Stealth mode.
  bool stealthOffered = false;

  /// All locations offer AmneziaWG.
  bool amneziaWgOffered = false;

  /// The locations that do not offer OpenVPN.
  final withoutOpenVpn = <String>{};

  /// A profile given back, or its device, is gone, and the answer is lost.
  bool losesReleaseAnswer = false;

  /// Its answer waits for this.
  Completer<void>? releaseGate;

  /// Called at the start of each request, with its name in [events].
  void Function(String request)? onRequest;

  /// The refusal of each request, by its name in [events].
  final refusals = <String, ApiException>{};

  /// The diagnostic reports received, as they were sent, and the status they
  /// are refused with.
  final reports = <String>[];
  ApiException? refusesReports;

  @override
  Future<DiagnosticReceipt> submitDiagnostic({
    required String token,
    required FrozenDiagnosticReport report,
    DiagnosticRequestCancellation? cancellation,
  }) async {
    _carried('report', token);
    reports.add(utf8.decode(report.bytes));
    if (refusesReports case final refusal?) throw refusal;
    return DiagnosticReceipt.fromJson(
      {
        'report_id':
            'b1000000-0000-4000-8000-${'${reports.length}'.padLeft(12, '0')}',
        'client_report_id': report.reportId,
        'received_at': '2026-12-29T12:00:00Z',
        'expires_at': '2027-01-28T12:00:00Z',
        'status': 'received',
        'duplicate': false,
      },
      expectedClientId: report.reportId,
      httpStatus: 201,
    );
  }

  int stealthAvailabilityReads = 0;

  /// Each request that places a device, with the city it names.
  final placements = <String>[];

  /// The refusal of a placement in a city, if any.
  ApiException? Function(String locationId)? refuses;

  /// The answer to a move, then to the requests that follow it.
  LocationMigrationStatus moveStatus = LocationMigrationStatus.ready;
  int moveRetryAfter = 0;
  LocationMigration? _move;

  /// The move is made, and its answer is lost.
  bool losesMoveAnswer = false;

  /// The end of the OpenVPN certificates it signs.
  DateTime certificateEnds = DateTime.utc(2099);

  /// The server ends the move it accepted.
  void endMove() {
    moveStatus = LocationMigrationStatus.ready;
    final move = _move!;
    _devices[move.deviceId]?.city = _location(move.targetLocationId);
  }

  /// The server forgets the move, and the device stays where it is.
  void forgetMove() => _move = null;

  Location cityOf(String id) => _device(id).city;
  bool hasAmneziaWg(String id) => _device(id).amneziaWg != null;

  Iterable<String> get devicesOfAccount => _devices.keys;

  /// The device of this computer, registered with its first keys.
  void enrolled(
    String id, {
    Location at = alpha,
    bool wireGuard = true,
    bool openVpn = false,
    bool amneziaWg = false,
  }) => _devices[id] = _Device(LinuxService.publicKey(0), at)
    ..wireGuard = wireGuard
    ..openVpn = openVpn
    ..amneziaWg = amneziaWg ? LinuxService.publicKey(20) : null;

  /// Removed from another computer.
  void removed(String id) {
    final device = _devices.remove(id)!;
    _revokedKeys.addAll([if (device.wireGuard) device.key, ?device.amneziaWg]);
  }

  /// This network does not let the computer reach the API, for as long as it
  /// says so: no connection is even opened.
  bool Function()? outOfReach;

  void _request(String name) {
    events.add(name);
    if (outOfReach?.call() ?? false) {
      ApiClient.reportDispatch(sent: false);
      throw const SocketException('synthetic');
    }
    ApiClient.reportDispatch(sent: true);
    onRequest?.call(name);
    if (refusals[name] case final error?) throw error;
  }

  /// The session of each request about a device.
  final carriers = <(String, String)>[];

  void _carried(String name, String token) {
    carriers.add((name, token));
    _request(name);
  }

  _Device _device(String id) =>
      _devices[id] ?? (throw refusal(404, 'not_found'));

  Location _location(String id) =>
      cities.firstWhere((city) => city.id == id, orElse: () => beta);

  void _place(String request, String locationId) {
    placements.add('$request $locationId');
    if (refuses?.call(locationId) case final error?) throw error;
  }

  @override
  void resetConnections() {
    events.add('new connections');
    super.resetConnections();
  }

  @override
  Future<UserProfile> me(String token) async {
    _request('me');
    if (accountUnavailable) throw refusal(503, 'service_unavailable');
    return f.account;
  }

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async {
    _request('rotate');
    return session('C', DateTime.utc(2099));
  }

  static SessionTokens session(String letter, DateTime expiresAt) =>
      SessionTokens(
        accessToken: letter * 43,
        expiresAt: expiresAt,
        refreshToken: letter.toLowerCase() * 43,
        refreshExpiresAt: DateTime.utc(2099),
      );

  @override
  Future<void> logout(String refreshToken) async => _request('logout');

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    _request('login');
    return const AuthSession(accessToken: 'synthetic-session');
  }

  @override
  Future<List<Location>> locations() async {
    catalogueReads++;
    if (catalogueUnavailable) throw refusal(503, 'service_unavailable');
    return [
      for (final location in cities)
        if (withoutOpenVpn.contains(location.id))
          Location(
            id: location.id,
            city: location.city,
            countryCode: location.countryCode,
            displayName: location.displayName,
            supportedProtocols: const {VpnProtocol.wireGuard},
          )
        else if (amneziaWgOffered)
          _withAmneziaWg(location)
        else
          location,
    ];
  }

  @override
  Future<Subscription> subscription(String token) async {
    _request('subscription');
    return Subscription(
      status: subscribed
          ? SubscriptionStatus.active
          : SubscriptionStatus.inactive,
      hasAccess: subscribed,
      renewsAutomatically: false,
      cancelAtPeriodEnd: false,
    );
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) async {
    _request('ad blocker');
    return const DnsFilterSettings(adBlocking: false, available: true);
  }

  @override
  Future<StealthAvailability> stealthAvailability(String token) async {
    stealthAvailabilityReads++;
    if (refusals['stealth availability'] case final error?) throw error;
    if (!stealthOffered) return StealthAvailability.unavailable;
    return StealthAvailability(
      available: true,
      locationIds: {for (final city in cities) city.id},
      transports: stealthTransportTypes,
      engineName: 'xray-core',
      engineMinVersion: '26.11.9',
    );
  }

  @override
  Future<StealthEntries> deviceStealthEntries({
    required String token,
    required String deviceId,
    required List<String> transports,
    required String engineVersion,
  }) async {
    _carried('stealth', token);
    _device(deviceId);
    return stealth.stealthEntries(deviceId: deviceId);
  }

  @override
  Future<DeviceList> devices(String token) async {
    _request('list');
    if (listUnavailable) throw refusal(500, 'server_error');
    return DeviceList(
      limit: 5,
      devices: [
        for (final MapEntry(key: id, value: device) in _devices.entries)
          VpnDevice(
            deviceId: id,
            name: id,
            location: device.city,
            createdAt: null,
            hasWireGuardProfile: device.wireGuard,
            hasOpenVpnProfile: device.openVpn,
            hasAmneziaWgProfile: device.amneziaWg != null,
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
      if (_device(deviceId).wireGuard)
        const VpnProfile(
          protocol: DeviceProfileProtocol.wireGuard,
          status: 'active',
        ),
      if (_device(deviceId).openVpn)
        const VpnProfile(
          protocol: DeviceProfileProtocol.openVpn,
          status: 'active',
        ),
      if (_device(deviceId).amneziaWg != null)
        const VpnProfile(
          protocol: DeviceProfileProtocol.amneziaWg,
          status: 'active',
        ),
    ],
  );

  DeviceConfiguration _configuration(String id) => DeviceConfiguration(
    deviceId: id,
    address: '10.8.0.2/32',
    dns: const ['10.8.0.1'],
    serverPublicKey: _key(20),
    endpoint: '192.0.2.10:51820',
    allowedIps: const ['0.0.0.0/0'],
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    _carried('register', token);
    if (_revokedKeys.contains(publicKey)) {
      throw refusal(409, 'device_identity_revoked');
    }
    _place('register', locationId);
    final known = _devices.entries
        .where((entry) => entry.value.wireGuard && entry.value.key == publicKey)
        .firstOrNull;
    final amneziaWg = known?.value.amneziaWg;
    if (amneziaWg != null && known!.value.city.id != locationId) {
      throw refusal(409, 'device_location_locked');
    }
    final id = known?.key ?? 'dev_new_${++_created}';
    _devices[id] = _Device(publicKey, _location(locationId))
      ..amneziaWg = amneziaWg;
    return _configuration(id);
  }

  @override
  Future<AmneziaWgProfileAnswer> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) async {
    _carried('attach amneziawg', token);
    if (_revokedKeys.contains(publicKey)) {
      throw refusal(409, 'device_identity_revoked');
    }
    _device(deviceId).amneziaWg = publicKey;
    return _amneziaWg(deviceId);
  }

  /// A device that has nothing else leaves the account with it.
  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    _carried('release amneziawg', token);
    final device = _device(deviceId);
    if (device.amneziaWg case final key?) _revokedKeys.add(key);
    device.amneziaWg = null;
    if (!device.wireGuard && !device.openVpn) removed(deviceId);
    await releaseGate?.future;
    if (losesReleaseAnswer) throw unanswered;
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
    _carried('create amneziawg', token);
    _place('create', locationId);
    if (_revokedKeys.contains(publicKey)) {
      throw refusal(409, 'device_identity_revoked');
    }
    final id = 'dev_new_${++_created}';
    _devices[id] = _Device(publicKey, _location(locationId))
      ..wireGuard = false
      ..amneziaWg = publicKey;
    return _amneziaWg(id);
  }

  AmneziaWgProfileAnswer _amneziaWg(String deviceId) {
    final device = _device(deviceId);
    return (
      profile: AmneziaWgProfile.fromJson(
        {
          'schema_version': 1,
          'protocol': 'amneziawg',
          'protocol_version': '3.1',
          'device_id': deviceId,
          'location_id': device.city.id,
          'state': 'ready',
          'endpoint': '192.0.2.10:51821',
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
        expectedDeviceId: deviceId,
        protocolVersions: const ['3.1'],
      ),
      retryAfterSeconds: null,
    );
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    _carried('attach wireguard', token);
    _device(deviceId)
      ..key = publicKey
      ..wireGuard = true;
    return _configuration(deviceId);
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    _carried('attach openvpn', token);
    return _openVpn(deviceId);
  }

  @override
  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    _carried('renew openvpn', token);
    return _openVpn(deviceId);
  }

  OpenVpnActivation _openVpn(String deviceId) {
    final device = _device(deviceId)..openVpn = true;
    return OpenVpnActivation(
      deviceId: deviceId,
      protocol: 'openvpn',
      certificatePem: 'synthetic',
      caCertificatePem: 'synthetic',
      tlsCryptV2ClientKey: 'synthetic',
      endpoint: '192.0.2.10',
      dns: const ['10.20.0.1'],
      address: '10.20.0.2/24',
      serverName: '${device.city.id}.openvpn.invalid',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: certificateEnds,
    );
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    _carried('revoke', token);
    _device(deviceId);
    removed(deviceId);
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    _carried('migrate', token);
    final device = _device(deviceId);
    _place('migrate', locationId);
    if (!device.wireGuard) throw refusal(404, 'not_found');
    if (device.amneziaWg != null && device.city.id != locationId) {
      throw refusal(409, 'device_location_locked');
    }
    final move = _move = LocationMigration(
      migrationId: 'mig_1',
      deviceId: deviceId,
      sourceLocationId: device.city.id,
      targetLocationId: locationId,
      status: moveStatus,
      retryAfterSeconds: moveRetryAfter,
    );
    if (moveStatus == LocationMigrationStatus.ready) endMove();
    if (losesMoveAnswer) {
      throw const ApiException(statusCode: 408, errorCode: 'request_timeout');
    }
    return move;
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    _carried('follow', token);
    final move = _move ?? (throw refusal(404, 'not_found'));
    return LocationMigration(
      migrationId: move.migrationId,
      deviceId: deviceId,
      sourceLocationId: move.sourceLocationId,
      targetLocationId: move.targetLocationId,
      status: moveStatus,
      retryAfterSeconds: moveRetryAfter,
    );
  }
}

/// `fuzevpnd` behind the channels of the bridges and of the store.
class LinuxService {
  LinuxService(this.events);

  final List<String> events;
  final records = <String, String>{
    'access_token': 'synthetic-session',
    'selected_location': alpha.id,
    'vpn_protocol': 'wireguard',
    'security_settings': 'v3|1|1|1|1',
  };

  /// The code each store call of a key fails with.
  final storeFailures = <String, String>{};

  /// Called after each store call, with its name and its key.
  void Function(String call)? onStore;

  /// What [hello] tells; null for an earlier service.
  List<String>? features = const ['disconnectOwnOnly'];

  /// The protocol of the tunnel in place, and why it is not connected.
  String? tunnel;
  String? reason;

  /// Nothing of the tunnel is missing, but another program takes the traffic
  /// ([reason] is then 'interfaceLost').
  bool detoured = false;
  bool preparing = false;

  /// The service brings the tunnel back by itself.
  bool reconnecting = false;

  /// [reconnect] would replay the former connection, and it succeeds.
  bool resumable = false;
  bool resumes = true;

  /// Whether the service tells who prepares and what it can replay.
  bool announces = true;

  /// The transport of the tunnel, and the stop marker: null when the service
  /// does not tell.
  String? transport;
  bool? stopped;

  /// The DNS settings are not restored yet. An older service says nothing.
  bool? resolverPending;

  /// The split tunneling in force.
  String splitTunnel = 'off';

  /// The network of the computer, as the service sees it.
  String network = 'online';
  Completer<void>? networkGate;

  /// The service does not run.
  bool down = false;

  /// The openvpn program is not on the computer.
  bool openVpnMissing = false;

  /// Where the clients say this device goes, in order.
  final announcedCities = <String>[];

  /// The table of a released protection is still there.
  bool releasePending = false;

  /// Called before each full status.
  void Function()? onStatus;

  /// Called at the start of each call, with its name.
  void Function(String method)? onCall;

  /// The protocol whose protection is in force.
  String? protection;
  String phase = 'prepared';
  bool ownedByAnother = false;

  /// The service has the Stealth engine.
  bool stealthEngine = false;

  /// The service has the AmneziaWG engine.
  bool amneziaWgEngine = false;

  /// The direct transports known to be blocked on this network, 'wireguard'
  /// or 'amneziawg'.
  final blocked = <String>{};

  /// An earlier service, that prepares nothing in the background.
  bool withoutPreparation = false;
  int identities = 0;
  int amneziaWgIdentities = 0;
  int generation = 0;

  /// Changes with each start of the service.
  int starts = 1;
  String get stopGeneration => 'service-$starts:$generation';

  /// What each call fails with, once done when [loseAnswers] holds its name.
  final failures = <String, String>{};
  final loseAnswers = <String>{};

  /// What the service adds to a failure, by the name of the call.
  final reasons = <String, String>{};

  /// The arguments of each stop.
  final stops = <Map<Object?, Object?>>[];

  /// The arguments of each renewal of the Stealth entries it keeps.
  final entryRenewals = <Map<Object?, Object?>>[];

  /// A stop waits before it does anything.
  Completer<void>? stopGate;

  /// What another client does right after a stop.
  void Function()? onStopped;

  /// What a connection to a city fails with, if anything.
  String? Function(String? locationId)? refusesConnection;

  /// A connection waits for a stop, as in the service.
  bool holdConnections = false;
  Completer<void>? _held;
  bool get connectionHeld => _held != null;

  /// The connection that waits fails by itself.
  void endConnection() {
    final held = _held;
    _held = null;
    held?.completeError(PlatformException(code: 'tunnel_failure'));
  }

  Future<void> Function()? onPrepared;

  /// `fuzevpn connect` prepares its connection. Its attempt replaces that of
  /// the window.
  void preparedElsewhere(String protocol) {
    generation++;
    if (protection != protocol || tunnel != protocol) phase = 'prepared';
    protection = _protects ? protocol : null;
    preparing = true;
    reconnecting = false;
  }

  /// It restarts, and its former generations are worth nothing.
  void restarted() {
    starts++;
    generation = 0;
    preparing = reconnecting = false;
  }

  static const _connections = {
    'connect',
    'connectStealth',
    'connectAmneziaWG',
    'importAndConnect',
  };

  static String publicKey(int identities) => _key(40 + identities);

  /// A tunnel this account connected before.
  void connected(String protocol) {
    tunnel = protocol;
    protection = _protects ? protocol : null;
    phase = 'tunnel';
    reason = null;
    detoured = preparing = reconnecting = resumable = false;
  }

  void _answers() {
    if (down) throw PlatformException(code: 'broker_unavailable');
  }

  Future<Object?> store(MethodCall call) async {
    _answers();
    final answer = _store(call);
    onStore?.call('${call.method} ${(call.arguments as Map)['key']}');
    return answer;
  }

  Object? _store(MethodCall call) {
    final arguments = call.arguments as Map;
    final key = arguments['key'] as String;
    if (storeFailures['${call.method} $key'] ?? storeFailures[key]
        case final code?) {
      throw PlatformException(code: code);
    }
    switch (call.method) {
      case 'read':
        return records[key];
      case 'write':
        records[key] = arguments['value'] as String;
        return null;
      case 'delete':
        records.remove(key);
        return null;
      case 'compareAndSet':
        if (records[key] != arguments['expected']) return false;
        final value = arguments['value'] as String?;
        value == null ? records.remove(key) : records[key] = value;
        return true;
    }
    throw StateError('${call.method} $key');
  }

  Map<String, Object?> _status() => {
    'stopGeneration': stopGeneration,
    'resolverPending': ?resolverPending,
    if (announces) ...{
      'preparing': preparing,
      'resumable': resumable,
      'stopped': ?stopped,
    },
    'reconnecting': reconnecting,
    'tunnel': tunnel == null
        ? null
        : {
            'protocol': tunnel,
            'connected': reason == null,
            'reason': ?reason,
            if (detoured) 'detoured': true,
            'transport': ?transport,
          },
    'protection': protection == null
        ? null
        : {
            'protocol': protection,
            'phase': phase,
            'enforced': true,
            'killSwitch': _killSwitch,
            'dnsProtection': true,
            'webRtcProtection': true,
            'splitTunnel': splitTunnel,
            'ownedByAnotherUser': ownedByAnother,
          },
  };

  bool get _killSwitch => records['security_settings']!.startsWith('v3|1');
  bool get _protects => !records['security_settings']!.startsWith('v3|0|0|0');

  void _stop() {
    generation++;
    tunnel = reason = protection = null;
    detoured = preparing = reconnecting = resumable = false;
    ownedByAnother = false;
    final held = _held;
    _held = null;
    held?.completeError(PlatformException(code: 'operation_cancelled'));
  }

  Future<Object?> handle(String channel, MethodCall call) async {
    _answers();
    final arguments = call.arguments is Map ? call.arguments as Map : const {};
    final method = call.method;
    onCall?.call(method);
    void record() => events.add('$channel.$method');
    if (failures[method] case final code? when !loseAnswers.contains(method)) {
      record();
      throw PlatformException(
        code: code,
        details: {'reason': ?reasons[method]},
      );
    }
    final answer = await _answer(channel, method, arguments, record);
    if (failures[method] case final code?) throw PlatformException(code: code);
    return answer;
  }

  Future<Object?> _answer(
    String channel,
    String method,
    Map<Object?, Object?> arguments,
    void Function() record,
  ) async {
    final own = protection == channel;
    if (arguments['stopGeneration'] case final String attempt
        when attempt != stopGeneration) {
      throw PlatformException(code: 'operation_cancelled');
    }
    switch (method) {
      case 'hello':
        return {
          'version': '1.0.8',
          'features': ?features,
          if (stealthEngine)
            'stealth': {
              'engine': 'xray-core',
              'version': '26.11.9',
              'transports': stealthTransportTypes,
            },
          if (amneziaWgEngine)
            'amneziawg': {
              'engine': 'amneziawg-go',
              'version': '3.1.20261116',
              'protocolVersions': ['3.1'],
            },
        };
      case 'status':
        if (arguments['generationOnly'] != true) onStatus?.call();
        return _status();
      case 'localDiagnostics':
        return {
          'version': '1.0.8',
          'kernel': '6.12.0-synthetic',
          'os': {
            'id': 'debian',
            'version_id': '13',
            'pretty_name': 'Synthetic GNU/Linux 13',
          },
          'firewall': {'nftables': true},
          'openvpn': {'installed': true, 'version': '2.6.14'},
          'firewallTablePresent': protection != null || releasePending,
          'dnsMode': tunnel != null && reason == null ? 'resolved' : '',
          'wireguardInterface': tunnel == 'wireguard',
          'openvpnInterfaceKind': tunnel == 'openvpn' ? 'tun' : '',
          'status': {
            ..._status(),
            'connectionLost': false,
            'releasePending': releasePending,
          },
        };
      case 'automaticNetwork':
        if (arguments['step'] case final String step) {
          arguments['blocked'] == true
              ? blocked.add(step)
              : blocked.remove(step);
        }
        return {
          'generation': 'network-1',
          'wireguard': blocked.contains('wireguard'),
          'amneziawg': blocked.contains('amneziawg'),
        };
      case 'connectivity':
        await networkGate?.future;
        return {'state': network};
      case 'isAvailable':
        return !openVpnMissing;
      case 'isConnected':
        return tunnel == channel && reason == null;
      case 'isNetworkProtectionActive':
        return own;
      case 'networkProtectionStatus':
        return {
          'active': own,
          'killSwitch': own && _killSwitch,
          if (own) 'splitTunnel': splitTunnel,
          'phase': own ? phase : 'inactive',
          'ownedByAnotherUser': own && ownedByAnother,
          if (!own) 'releasePending': releasePending,
          'resolverPending': ?resolverPending,
        };
      case 'getPublicKeyForPreparation':
        if (withoutPreparation) {
          throw PlatformException(code: 'not_implemented');
        }
        return publicKey(
          arguments['amneziaWg'] == true
              ? 20 + amneziaWgIdentities
              : identities,
        );
      case 'getOrCreatePublicKey':
        return publicKey(identities);
      case 'getOrCreateAmneziaWGPublicKey':
        return publicKey(20 + amneziaWgIdentities);
      case 'recreateIdentityForAccount' || 'resetIdentity':
        record();
        identities++;
        return null;
      case 'recreateAmneziaWGIdentity':
        record();
        amneziaWgIdentities++;
        return publicKey(20 + amneziaWgIdentities);
      case 'resetAmneziaWGIdentity':
        record();
        amneziaWgIdentities++;
        if (transport == 'amneziawg') {
          tunnel = reason = transport = null;
          phase = 'prepared';
        }
        return null;
      case 'getOrCreateCsr' || 'renewCsr':
        return 'synthetic';
      case 'prepareConnection':
        record();
        reconnecting = false;
        if (protection != channel || tunnel != channel) phase = 'prepared';
        protection = _protects ? channel : null;
        if (arguments['stopGeneration'] == null ||
            arguments['newAttempt'] == true) {
          generation++;
        }
        final prepared = stopGeneration;
        await onPrepared?.call();
        return {'stopGeneration': prepared, 'armed': false};
      case 'deviceMoved':
        announcedCities.add(arguments['locationId'] as String);
        return null;
      case 'updateStealthEntries':
        entryRenewals.add(arguments);
        return false;
      case 'suspendForMigration':
        record();
        if (tunnel != null && tunnel != channel) {
          throw PlatformException(code: 'operation_cancelled');
        }
        tunnel = reason = null;
        phase = 'prepared';
        return null;
      case 'disconnect' || 'disconnectAll':
        record();
        if (method == 'disconnectAll') stops.add(arguments);
        await stopGate?.future;
        // A plain stop also releases the VPN of an account that is away. An
        // earlier service does not know the limit.
        if (ownedByAnother && arguments['ownOnly'] == true) {
          throw PlatformException(code: 'runtime_owned_by_another_user');
        }
        _stop();
        onStopped?.call();
        return {'stopGeneration': stopGeneration};
      case 'reconnect':
        record();
        if (!resumable || !resumes) return false;
        connected(channel);
        generation++;
        return true;
      case final connection when _connections.contains(connection):
        record();
        if (holdConnections) await (_held = Completer<void>()).future;
        if (refusesConnection?.call(arguments['locationId'] as String?)
            case final code?) {
          throw PlatformException(code: code);
        }
        connected(channel);
        generation++;
        transport = switch (method) {
          'connect' => 'direct',
          'connectStealth' => 'stealth',
          'connectAmneziaWG' => 'amneziawg',
          _ => null,
        };
        return null;
    }
    return null;
  }
}

class _Window extends f.ProbeWindow {
  ServiceTunnelEventHandler? tunnel;
  Future<void> Function()? preferences;

  @override
  void setServicePreferencesHandler(Future<void> Function()? handler) =>
      preferences = handler;

  @override
  void setServiceTunnelEventHandler(
    ServiceTunnelEventHandler? handler, {
    DateTime Function()? clock,
  }) => tunnel = handler;
}

/// One computer: the service and its vault outlive the window.
class LinuxComputer {
  LinuxComputer({String protocol = 'wireguard'}) {
    service.records['vpn_protocol'] = protocol;
    service.stealthEngine = server.stealthOffered = protocol == 'stealth';
    service.amneziaWgEngine = server.amneziaWgOffered = protocol == 'amneziawg';
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(_vault, service.store);
    for (final (channel, name) in _channels) {
      messenger.setMockMethodCallHandler(
        channel,
        (call) => service.handle(name, call),
      );
    }
    addTearDown(() {
      for (final channel in [_vault, for (final (it, _) in _channels) it]) {
        messenger.setMockMethodCallHandler(channel, null);
      }
    });
  }

  static const _vault = MethodChannel('com.fuzevpn/windows_secure_store');
  static const _channels = [
    (MethodChannel('com.fuzevpn/windows_wireguard'), 'wireguard'),
    (MethodChannel('com.fuzevpn/windows_openvpn'), 'openvpn'),
    (MethodChannel('com.fuzevpn/linux_system'), 'system'),
  ];

  final events = <String>[];
  late final service = LinuxService(events);
  late final server = AccountServer(events);
  final _windows = <AppController, _Window>{};
  static final _start = DateTime.utc(2026, 12, 3);
  DateTime now = _start;

  /// The incidents of the next window, instead of its own.
  DiagnosticsController? diagnostics;

  /// How far the clock of the computer is from the time.
  Duration clockError = Duration.zero;

  String? get deviceRemoved => service.records['device_removed'];
  String? get binding => service.records['current_device_id'];

  /// The device this account registered on this computer before.
  void enrolled(
    String id, {
    bool wireGuard = true,
    bool openVpn = false,
    bool amneziaWg = false,
  }) {
    server.enrolled(
      id,
      wireGuard: wireGuard,
      openVpn: openVpn,
      amneziaWg: amneziaWg,
    );
    service.records['current_device_id'] = id;
  }

  Future<AppController> openWindow({ApiClient? api}) async {
    final app = window(api: api);
    await app.initialize();
    await settle();
    return app;
  }

  /// A window whose startup is left to the application itself.
  AppController window({ApiClient? api}) {
    final window = _Window();
    final app = AppController(
      api: api ?? server,
      diagnostics: diagnostics,
      window: window,
      automaticNetwork: const AutomaticNetwork(),
      now: () => now.add(clockError),
      elapsed: () => now.difference(_start),
    );
    _windows[app] = window;
    addTearDown(() {
      if (_windows.remove(app) != null) app.dispose();
    });
    return app;
  }

  void closeWindow(AppController app) {
    _windows.remove(app);
    app.dispose();
  }

  Future<void> announce(AppController app, ServiceTunnelEvent event) async {
    await tell(app, event);
    await settle();
  }

  /// The same, without waiting for what follows.
  Future<void> tell(AppController app, ServiceTunnelEvent event) {
    now = now.add(const Duration(seconds: 1));
    return _windows[app]!.tunnel!(event, [now]);
  }

  /// Another client wrote a choice of this account.
  Future<void> choicesChanged(AppController app) async {
    await _windows[app]!.preferences!();
    await settle();
  }

  Future<void> networkReturns(AppController app) =>
      connectivity(app, WindowsConnectivityEvent.networkAvailable);

  Future<void> connectivity(
    AppController app,
    WindowsConnectivityEvent event,
  ) async {
    await hint(app, event);
    await settle();
  }

  Future<void> hint(AppController app, WindowsConnectivityEvent event) {
    now = now.add(const Duration(seconds: 1));
    return _windows[app]!.listener!(event);
  }
}

/// One turn of the event loop. A test with a simulated clock replaces it.
Future<void> Function() nextTurn = _realTurn;
Future<void> _realTurn() => Future<void>.delayed(Duration.zero);

void simulateTurns(Future<void> Function() turn) {
  nextTurn = turn;
  addTearDown(() => nextTurn = _realTurn);
}

Future<void> settle([int turns = 80]) async {
  for (var i = 0; i < turns; i++) {
    await nextTurn();
  }
}

Future<void> until(bool Function() ready) async {
  for (var i = 0; i < 800 && !ready(); i++) {
    await nextTurn();
  }
  expect(ready(), isTrue);
}
