// SPDX-License-Identifier: MPL-2.0
// The saved settings and the options of the connection in progress, on Linux:
// two different things. The `fuzevpn` command shares the records, the service
// holds the options, and the checks read what the service receives. The real
// bridges and the real store talk to a synthetic service.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/automatic_network.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';
import 'package:fuzevpn_linux/l10n/app_localizations.dart';
import 'package:fuzevpn_linux/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/audit_fixtures.dart' as f;
import 'support/stealth_fixtures.dart';

const _security = 'security_settings';
const _split = 'split_tunnel_settings';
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
  amneziaWg: _capability,
);
const _beta = Location(
  id: 'beta-01',
  city: 'Beta',
  countryCode: 'PL',
  displayName: 'Beta 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
  amneziaWg: _capability,
);

const _connections = {
  'connect',
  'connectStealth',
  'connectAmneziaWG',
  'importAndConnect',
};

String _key(int byte) => base64.encode(List.filled(32, byte));

String _ranges(List<String> exclude, {bool enabled = true}) => jsonEncode({
  'v': 1,
  'enabled': enabled,
  'mode': 'exclude',
  'exclude': exclude,
  'include': <String>[],
  'lan': false,
});

/// What a call asks the service to apply.
typedef _Options = ({
  bool killSwitch,
  bool dns,
  bool webRtc,
  String mode,
  List<String> ranges,
});

_Options _options(
  bool killSwitch,
  bool dns,
  bool webRtc, [
  List<String> ranges = const [],
]) => (
  killSwitch: killSwitch,
  dns: dns,
  webRtc: webRtc,
  mode: ranges.isEmpty ? 'off' : 'exclude',
  ranges: ranges,
);

Matcher _sameOptions(_Options value) => predicate<_Options>(
  (item) => item.toString() == value.toString(),
  '$value',
);

/// One device of the account, and the configuration of the city it is in.
class _Server extends f.ProbeApi {
  Location city = _alpha;
  bool openVpn = false;
  List<String> stealthLocations = [_alpha.id, _beta.id];
  bool stealthAvailable = true;
  int stealthReads = 0;
  bool stealthUnreachable = false;

  /// The registration waits before its answer.
  Completer<void>? answer;

  /// The registration gets no answer, or this one.
  bool unreachable = false;
  ApiException? refusal;
  var moveStatus = LocationMigrationStatus.ready;
  int moveRetryAfter = 0;

  @override
  Future<List<Location>> locations() async => const [_alpha, _beta];
  @override
  Future<DeviceList> devices(String token) async => DeviceList(
    limit: 2,
    devices: [
      VpnDevice(
        deviceId: 'dev_1',
        name: 'Here',
        location: city,
        createdAt: null,
        hasWireGuardProfile: true,
        hasOpenVpnProfile: openVpn,
      ),
    ],
  );

  DeviceConfiguration get _configuration => DeviceConfiguration(
    deviceId: 'dev_1',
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
    await answer?.future;
    if (unreachable) throw const SocketException('synthetic');
    if (refusal case final error?) throw error;
    city = locationId == _alpha.id ? _alpha : _beta;
    return _configuration;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    if (unreachable) throw const SocketException('synthetic');
    if (refusal case final error?) throw error;
    return _configuration;
  }

  @override
  Future<AmneziaWgProfileAnswer> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) async => (
    profile: AmneziaWgProfile.fromJson(
      {
        'schema_version': 1,
        'protocol': 'amneziawg',
        'protocol_version': '3.1',
        'device_id': 'dev_1',
        'location_id': city.id,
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
      expectedDeviceId: 'dev_1',
      protocolVersions: const ['3.1'],
    ),
    retryAfterSeconds: null,
  );

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    openVpn = true;
    return OpenVpnActivation(
      deviceId: 'dev_1',
      protocol: 'openvpn',
      certificatePem: 'synthetic',
      caCertificatePem: 'synthetic',
      tlsCryptV2ClientKey: 'synthetic',
      endpoint: '192.0.2.10',
      dns: const ['10.20.0.1'],
      address: '10.20.0.2/24',
      serverName: '${city.id}.openvpn.invalid',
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
  Future<DeviceProfiles> deviceProfiles({
    required String token,
    required String deviceId,
  }) async => DeviceProfiles(
    profiles: [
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

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async => openVpn = false;

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    _source = city.id;
    city = locationId == _alpha.id ? _alpha : _beta;
    return getLocationMigration(
      token: token,
      deviceId: deviceId,
      migrationId: 'mig_1',
    );
  }

  String _source = _alpha.id;

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async => LocationMigration(
    migrationId: migrationId,
    deviceId: deviceId,
    sourceLocationId: _source,
    targetLocationId: city.id,
    status: moveStatus,
    retryAfterSeconds: moveRetryAfter,
  );

  @override
  Future<StealthAvailability> stealthAvailability(String token) async {
    stealthReads++;
    if (stealthUnreachable) throw const SocketException('synthetic');
    if (!stealthAvailable) return StealthAvailability.unavailable;
    return StealthAvailability.fromJson(
      stealthAvailabilityJson()..['location_ids'] = stealthLocations,
    );
  }

  @override
  Future<StealthEntries> deviceStealthEntries({
    required String token,
    required String deviceId,
    required List<String> transports,
    required String engineVersion,
  }) async => stealthEntries(deviceId: deviceId);
}

/// The settings go through the real store; the rest stays in memory.
class _Store extends f.ProbeStore {
  final _records = SecureStore();
  String protocol = 'wireguard';
  String? selection = _alpha.id;

  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<void> saveVpnProtocol(String value) async => protocol = value;
  @override
  Future<String?> currentDeviceId() async => 'dev_1';
  @override
  Future<String?> selectedLocation() async => selection;
  @override
  Future<void> saveSelectedLocation(String value) async => selection = value;
  @override
  Future<void> saveWireGuardProfile(String value) async {}
  @override
  Future<void> saveAmneziaWgDeviceId(String value) async {}
  @override
  Future<void> clearAmneziaWgDeviceId() async {}

  @override
  Future<String?> themeMode() => _records.themeMode();
  @override
  Future<void> saveThemeMode(String value) => _records.saveThemeMode(value);
  @override
  Future<String?> appLanguage() => _records.appLanguage();
  @override
  Future<void> saveAppLanguage(String value) => _records.saveAppLanguage(value);
  @override
  Future<List<String>> favoriteLocationIds() => _records.favoriteLocationIds();
  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) =>
      _records.saveFavoriteLocationIds(values);
  @override
  Future<List<String>> recentLocationIds() => _records.recentLocationIds();
  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) =>
      _records.saveRecentLocationIds(values);

  @override
  Future<SecuritySettings> securitySettings() => _records.securitySettings();
  @override
  Future<SecuritySettings> updateSecuritySettings(
    SecuritySettings Function(SecuritySettings saved) change,
  ) => _records.updateSecuritySettings(change);
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) =>
      throw StateError('blind write');
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() =>
      _records.splitTunnelSettings();
  @override
  Future<SplitTunnelSettings> updateSplitTunnelSettings(
    SplitTunnelSettings before,
    SplitTunnelSettings after,
  ) => _records.updateSplitTunnelSettings(before, after);
}

/// `fuzevpnd`: the vault, the tunnel, and the protection in force.
class _Service {
  final records = <String, String>{_security: 'v3|1|1|1|1'};

  /// The code reads of these records fail with.
  final unreadable = <String, String>{};
  String? refusesCompare;
  void Function()? beforeCompare;
  void Function()? beforeStatus;

  String? tunnel;
  String? owner;
  _Options? inForce;
  bool enforced = true;
  bool installed = true;
  bool absent = false;

  /// A connection the service can bring back by itself.
  bool resumable = true;

  /// The service that adds what is in force to what it receives. An older
  /// one replaces it.
  bool keepsOptions = true;
  int stops = 0;
  final received = <({String method, _Options? options})>[];

  /// The protection in force after each call that can change it.
  final history = <_Options?>[];
  final failures = <String, PlatformException>{};

  List<String> get methods => [for (final call in received) call.method];
  Iterable<_Options> get sent => received.map((call) => call.options).nonNulls;

  Future<Object?> store(MethodCall call) async {
    if (absent) throw PlatformException(code: 'broker_unavailable');
    final arguments = call.arguments as Map;
    final key = arguments['key'] as String;
    switch (call.method) {
      case 'read':
        if (unreadable[key] case final code?) {
          throw PlatformException(code: code);
        }
        return records[key];
      case 'write':
        records[key] = arguments['value'] as String;
        return null;
      case 'compareAndSet':
        beforeCompare?.call();
        beforeCompare = null;
        if (refusesCompare case final code?) {
          throw PlatformException(code: code);
        }
        if (records[key] != arguments['expected']) return false;
        records[key] = arguments['value'] as String;
        return true;
    }
    throw StateError('${call.method} $key');
  }

  void _apply(String channel, _Options options) {
    final held = inForce;
    owner = channel;
    enforced = true;
    inForce = held == null || !keepsOptions
        ? options
        : (
            killSwitch: options.killSwitch || held.killSwitch,
            dns: options.dns || held.dns,
            webRtc: options.webRtc || held.webRtc,
            mode: options.mode == 'off' ? 'off' : held.mode,
            ranges: options.mode == 'off' ? const [] : held.ranges,
          );
  }

  Future<Object?> handle(String channel, MethodCall call) async {
    if (absent) throw PlatformException(code: 'broker_unavailable');
    final arguments = call.arguments is Map ? call.arguments as Map : const {};
    final options = !arguments.containsKey('killSwitch')
        ? null
        : (
            killSwitch: arguments['killSwitch'] == true,
            dns: arguments['dnsProtection'] == true,
            webRtc: arguments['webRtcProtection'] == true,
            mode: arguments['splitTunnelMode'] as String? ?? 'off',
            ranges: [
              ...?arguments['splitTunnelRoutes'] as List?,
            ].cast<String>(),
          );
    switch (call.method) {
      case 'hello':
        return {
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
        return {
          'generation': 'network-1',
          'wireguard': false,
          'amneziawg': false,
        };
      case 'connectivity':
        return {'state': 'online'};
      case 'status':
        beforeStatus?.call();
        beforeStatus = null;
        final held = inForce;
        return {
          'stopGeneration': 'service:$stops',
          'tunnel': tunnel == null
              ? null
              : {'connected': true, 'protocol': tunnel},
          'protection': held == null
              ? null
              : {
                  'protocol': owner,
                  'enforced': enforced,
                  'killSwitch': enforced && held.killSwitch,
                  'dnsProtection': enforced && held.dns,
                  'webRtcProtection': enforced && held.webRtc,
                  'splitTunnel': held.mode,
                },
          'reconnecting': false,
          if (keepsOptions) 'preparing': false,
        };
      case 'isAvailable':
        return channel != 'openvpn' || installed;
      case 'isConnected':
        return tunnel == channel;
      case 'isNetworkProtectionActive':
        return inForce != null && owner == channel;
      case 'networkProtectionStatus':
        final active = inForce != null && owner == channel;
        return {
          'active': active,
          'killSwitch': active && enforced && inForce!.killSwitch,
          'phase': !active
              ? 'inactive'
              : tunnel == null
              ? 'prepared'
              : 'tunnel',
        };
      case 'getPublicKeyForPreparation':
      case 'getOrCreatePublicKey':
        return _key(arguments['amneziaWg'] == true ? 60 : 40);
      case 'getOrCreateAmneziaWGPublicKey':
        return _key(60);
      case 'getOrCreateCsr' || 'renewCsr':
        return 'synthetic';
      case 'prepareConnection':
        received.add((method: call.method, options: options));
        _apply(channel, options!);
        history.add(inForce);
        return {'stopGeneration': 'service:$stops', 'armed': true};
      case 'suspendForMigration':
        received.add((method: call.method, options: null));
        tunnel = null;
        history.add(inForce);
        return null;
      case 'disconnect' || 'disconnectAll':
        received.add((method: call.method, options: null));
        stops++;
        tunnel = owner = inForce = null;
        history.add(null);
        return {'stopGeneration': 'service:$stops'};
      case 'reconnect':
        received.add((method: call.method, options: null));
        if (resumable) tunnel = channel;
        return resumable;
      case final method when _connections.contains(method):
        received.add((method: method, options: options));
        if (failures[method] case final error?) throw error;
        _apply(channel, options!);
        tunnel = channel;
        history.add(inForce);
        return method == 'connectStealth'
            ? {'entryId': 'ent_3f9a', 'transport': 'vless-reality-raw'}
            : null;
    }
    return null;
  }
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
    _messenger.setMockMethodCallHandler(_vault, service.store);
    for (final (channel, name) in _channels) {
      _messenger.setMockMethodCallHandler(
        channel,
        (call) => service.handle(name, call),
      );
    }
  }

  static const _vault = MethodChannel('com.fuzevpn/windows_secure_store');
  static const _channels = [
    (MethodChannel('com.fuzevpn/windows_wireguard'), 'wireguard'),
    (MethodChannel('com.fuzevpn/windows_openvpn'), 'openvpn'),
    (MethodChannel('com.fuzevpn/linux_system'), 'system'),
  ];
  static TestDefaultBinaryMessenger get _messenger =>
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  static void release() {
    _messenger.setMockMethodCallHandler(_vault, null);
    for (final (channel, _) in _channels) {
      _messenger.setMockMethodCallHandler(channel, null);
    }
  }

  final service = _Service();
  final store = _Store();
  final window = _Window();
  final server = _Server();
  DateTime now = DateTime.utc(2026, 12, 3);
  late final app = AppController(
    api: server,
    store: store,
    window: window,
    automaticNetwork: const AutomaticNetwork(),
    now: () => now,
  );

  Future<void> start() async {
    addTearDown(app.dispose);
    await app.initialize();
    await _settle();
  }

  /// `fuzevpn set` or `fuzevpn split`, whose announcement may be lost.
  Future<void> command(
    String key,
    String value, {
    bool announced = true,
  }) async {
    service.records[key] = value;
    if (announced) await window.preferences!();
  }

  /// `fuzevpn connect`, with the settings saved at that moment.
  Future<void> commandConnects() async {
    final security = service.records[_security]!.split('|');
    service
      .._apply('wireguard', (
        killSwitch: security[1] == '1',
        dns: security[2] == '1',
        webRtc: security[3] == '1',
        mode: service.records[_split] == null ? 'off' : 'exclude',
        ranges: service.records[_split] == null
            ? const []
            : [
                ...(jsonDecode(service.records[_split]!)['exclude'] as List)
                    .cast<String>(),
              ],
      ))
      ..tunnel = 'wireguard';
    await window.tunnel!(ServiceTunnelEvent.connectedElsewhere, [now]);
    await _settle();
  }

  /// `fuzevpn disconnect`.
  Future<void> commandDisconnects({bool announced = true}) async {
    service.tunnel = service.owner = service.inForce = null;
    if (!announced) return;
    await window.tunnel!(ServiceTunnelEvent.disconnectedElsewhere, [now]);
    await _settle();
  }

  Future<void> connect() async {
    service.received.clear();
    await app.quickConnect();
    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
  }
}

class _Shown extends ConnectionUxController {
  static const notice =
      'Les réglages de sécurité enregistrés sont illisibles. Les derniers réglages lus restent utilisés.\n'
      'Les réglages du tunnel fractionné enregistrés sont illisibles. Il reste désactivé.';

  final asked = <String>[];

  @override
  Future<void> refreshLocations([String? savedLocation]) async =>
      asked.add('locations');
  @override
  Future<void> refreshStealthAvailability() async => asked.add('stealth');
  @override
  String? get savedSettingsNotice => notice;
  @override
  bool get securityAppliesAfterDisconnect => true;
  @override
  bool get splitTunnelAppliesAfterDisconnect => true;
}

/// Hands the announcement of a disconnection over right before the next one.
ServiceTunnelEventHandler _held(
  ServiceTunnelEventHandler handler,
  List<DateTime> arrivals,
) => (event, receivedAt) async {
  await handler(ServiceTunnelEvent.disconnectedElsewhere, arrivals);
  await handler(event, receivedAt);
};

Future<void> _settle([int turns = 60]) async {
  for (var i = 0; i < turns; i++) {
    await Future<void>.delayed(Duration.zero);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() {
    _Computer.release();
    PlatformFeatures.debugLinuxOverride = false;
  });

  group('the two records are read like the service reads them:', () {
    final records =
        jsonDecode(
              File(
                'daemon/internal/api/testdata/settings_records.json',
              ).readAsStringSync(),
            )
            as Map<String, dynamic>;

    test(_security, () {
      final cases = records[_security] as Map<String, dynamic>;
      for (final example in cases['readable'] as List) {
        final value = SecuritySettings.tryParse(example['value'] as String)!;
        expect(value.killSwitch, example['killSwitch'], reason: '$example');
        expect(value.dnsProtection, example['dnsProtection']);
        expect(value.webRtcProtection, example['webRtcProtection']);
        expect(value.automaticReconnect, example['autoReconnect']);
        expect(value.toStorageValue(), example['written']);
      }
      for (final value in cases['unreadable'] as List) {
        expect(SecuritySettings.tryParse(value as String), isNull);
      }
    });

    test(_split, () {
      final cases = records[_split] as Map<String, dynamic>;
      for (final example in cases['readable'] as List) {
        final value = SplitTunnelSettings.tryParse(
          example['value'] as String,
          strict: true,
        )!;
        final sent = value.channelArguments;
        expect(
          sent['splitTunnelMode'] ?? 'off',
          example['splitTunnelMode'],
          reason: '$example',
        );
        expect(sent['splitTunnelRoutes'] ?? [], example['splitTunnelRoutes']);
        expect(sent['splitTunnelLan'] ?? false, example['splitTunnelLan']);
        expect(value.toStorageValue(), example['written']);
      }
      for (final value in cases['unreadable'] as List) {
        expect(
          SplitTunnelSettings.tryParse(value as String, strict: true),
          isNull,
          reason: value,
        );
      }
    });
  });

  group('a connection applies the settings saved at that moment:', () {
    for (final (protocol, method) in [
      ('wireguard', 'connect'),
      ('amneziawg', 'connectAmneziaWG'),
      ('stealth', 'connectStealth'),
      ('openvpn', 'importAndConnect'),
      ('auto', 'connect'),
    ]) {
      test('changed by the command, $protocol', () async {
        final c = _Computer(protocol: protocol);
        c.service.records[_security] = 'v3|0|1|1|0';
        await c.start();
        await c.command(_security, 'v3|1|0|0|1', announced: false);
        await c.command(_split, _ranges(['10.1.0.0/16']), announced: false);
        await c.connect();
        expect(c.service.methods.first, 'prepareConnection');
        expect(c.service.methods.last, method);
        expect(
          c.service.sent,
          everyElement(
            _sameOptions(_options(true, false, false, ['10.1.0.0/16'])),
          ),
        );
        expect(c.app.automaticReconnectEnabled, isTrue);
        expect(c.service.records[_security], 'v3|1|0|0|1');
      });
    }

    for (final (value, options) in [
      ('v3|0|1|1|1', _options(false, true, true)),
      ('v3|1|0|1|1', _options(true, false, true)),
      ('v3|1|1|0|1', _options(true, true, false)),
    ]) {
      test('one flag switched off by the command, $value', () async {
        final c = _Computer();
        await c.start();
        await c.command(_security, value);
        expect(c.app.killSwitchEnabled, options.killSwitch);
        expect(c.app.dnsProtectionEnabled, options.dns);
        expect(c.app.webRtcProtectionEnabled, options.webRtc);
        await c.connect();
        expect(c.service.sent, everyElement(_sameOptions(options)));
      });
    }

    test('one attempt keeps the settings it started with', () async {
      final c = _Computer();
      await c.start();
      c.server.answer = Completer<void>();
      final connecting = c.app.quickConnect();
      await _settle();
      await c.command(_security, 'v3|1|0|1|1');
      c.server.answer!.complete();
      await connecting;
      expect(c.app.vpnStatus, VpnStatus.connected);
      expect(
        c.service.sent,
        everyElement(_sameOptions(_options(true, true, true))),
      );
      await c.app.disconnectVpn();
      await c.connect();
      expect(
        c.service.sent,
        everyElement(_sameOptions(_options(true, false, true))),
      );
    });

    test('a connection cancelled then started again', () async {
      final c = _Computer();
      await c.start();
      c.server.answer = Completer<void>();
      final connecting = c.app.quickConnect();
      await _settle();
      final stopping = c.app.disconnectVpn();
      await c.command(_security, 'v3|0|1|1|1', announced: false);
      c.server.answer!.complete();
      await Future.wait([connecting, stopping]);
      expect(c.service.inForce, isNull);
      await c.connect();
      expect(c.service.inForce!.killSwitch, isFalse);
    });
  });

  group('a change made in the window', () {
    for (final (name, change, expected) in [
      (
        'kill switch',
        (AppController a) => a.setKillSwitch(false),
        'v3|0|0|0|0',
      ),
      ('DNS', (AppController a) => a.setDnsProtection(true), 'v3|1|1|0|0'),
      (
        'WebRTC',
        (AppController a) => a.setWebRtcProtection(true),
        'v3|1|0|1|0',
      ),
      (
        'reconnection',
        (AppController a) => a.setAutomaticReconnect(true),
        'v3|1|0|0|1',
      ),
    ]) {
      for (final atTheSameTime in [false, true]) {
        test('writes its field only, $name, race=$atTheSameTime', () async {
          final c = _Computer();
          c.service.records[_security] = 'v3|0|1|1|1';
          await c.start();
          const other = 'v3|1|0|0|0';
          if (atTheSameTime) {
            c.service.beforeCompare = () =>
                c.service.records[_security] = other;
          } else {
            await c.command(_security, other, announced: false);
          }
          await change(c.app);
          expect(c.app.securitySettingsError, isNull);
          expect(c.service.records[_security], expected);
          expect(c.app.killSwitchEnabled, expected[3] == '1');
          expect(c.app.dnsProtectionEnabled, expected[5] == '1');
          expect(c.app.webRtcProtectionEnabled, expected[7] == '1');
          expect(c.app.automaticReconnectEnabled, expected[9] == '1');
        });
      }
    }

    test('is refused while the store does not answer', () async {
      final c = _Computer();
      await c.start();
      final before = {...c.service.records};
      c.service.unreadable[_security] = 'broker_unavailable';
      c.service.unreadable[_split] = 'broker_unavailable';
      await c.app.setKillSwitch(false);
      expect(c.app.securitySettingsError, contains('ne répond pas'));
      expect(c.app.killSwitchEnabled, isTrue);
      await c.app.setSplitTunnel(
        SplitTunnelSettings.disabled.copyWith(enabled: true),
      );
      expect(c.app.splitTunnelSettingsError, contains('ne répond pas'));
      expect(c.app.splitTunnel.enabled, isFalse);
      expect(c.service.records, before);
    });

    for (final code in ['invalid_argument', 'not_implemented']) {
      test('asks for an update of a service without it, $code', () async {
        final c = _Computer();
        await c.start();
        c.service.refusesCompare = code;
        await c.app.setKillSwitch(false);
        expect(
          c.app.securitySettingsError,
          'Pour modifier ce réglage, mettez FuzeVPN à jour, puis redémarrez l’ordinateur.',
        );
        expect(c.app.killSwitchEnabled, isTrue);
        expect(c.service.records[_security], 'v3|1|1|1|1');
      });
    }
  });

  group('a record that cannot be read', () {
    test('at the opening: every protection, then the saved ones', () async {
      final c = _Computer();
      c.service.records[_security] = 'v3|0|1|1|0';
      c.service.records[_split] = _ranges(['10.1.0.0/16']);
      c.service.absent = true;
      await c.start();
      expect(c.app.killSwitchEnabled, isTrue);
      expect(c.app.splitTunnel.enabled, isFalse);
      expect(c.app.securitySettingsError, isNotNull);
      expect(c.app.splitTunnelSettingsError, isNotNull);
      c.service.absent = false;
      await c.app.retryRuntimeVerification();
      await _settle();
      expect(c.app.killSwitchEnabled, isFalse);
      expect(c.app.automaticReconnectEnabled, isFalse);
      expect(c.app.splitTunnel.enabled, isTrue);
      expect(c.app.savedSettingsNotice, isNull);
      expect(c.app.securitySettingsError, isNull);
      expect(c.app.splitTunnelSettingsError, isNull);
      expect(c.service.records[_security], 'v3|0|1|1|0');
      await c.connect();
      expect(
        c.service.sent,
        everyElement(
          _sameOptions(_options(false, true, true, ['10.1.0.0/16'])),
        ),
      );
    });

    for (final restarted in [false, true]) {
      test('while the service starts, until '
          '${restarted ? 'it restarts' : 'it gives its state'}', () async {
        final c = _Computer();
        c.service.records[_security] = 'v3|0|1|1|0';
        c.service.records[_split] = _ranges(['10.1.0.0/16']);
        c.service.unreadable
          ..[_security] = 'broker_unavailable'
          ..[_split] = 'broker_unavailable';
        if (!restarted) c.service.beforeStatus = c.service.unreadable.clear;
        await c.start();
        expect(c.app.runtimeVerificationPending, isFalse);
        if (restarted) {
          expect(c.app.killSwitchEnabled, isTrue);
          expect(c.app.savedSettingsNotice, isNotNull);
          c.service.unreadable.clear();
          var told = 0;
          c.app.addListener(() => told++);
          await c.window.tunnel!(ServiceTunnelEvent.restarted, [c.now]);
          await _settle();
          expect(told, greaterThan(0));
        }
        expect(c.app.killSwitchEnabled, isFalse);
        expect(c.app.automaticReconnectEnabled, isFalse);
        expect(c.app.splitTunnel.enabled, isTrue);
        expect(c.app.savedSettingsNotice, isNull);
        expect(c.app.securitySettingsError, isNull);
        expect(c.app.splitTunnelSettingsError, isNull);
      });
    }

    test('later: the last ones read here stay, and it is said', () async {
      final c = _Computer();
      c.service.records[_security] = 'v3|0|1|0|1';
      c.service.records[_split] = _ranges(['10.1.0.0/16']);
      await c.start();
      await c.command(_security, 'v4|unknown');
      await c.command(_split, '{"v":2}');
      await c.connect();
      expect(
        c.service.sent,
        everyElement(
          _sameOptions(_options(false, true, false, ['10.1.0.0/16'])),
        ),
      );
      expect(
        c.app.savedSettingsNotice!.split('\n'),
        everyElement(contains('Les derniers réglages lus restent utilisés.')),
      );
      expect(c.service.records[_security], 'v4|unknown');
      expect(c.service.records[_split], '{"v":2}');
    });

    test('damaged security settings are repaired by one change', () async {
      final c = _Computer();
      c.service.records[_security] = 'v3|damaged';
      await c.start();
      await c.connect();
      expect(
        c.service.sent,
        everyElement(_sameOptions(_options(true, true, true))),
      );
      expect(c.service.records[_security], 'v3|damaged');
      await c.app.disconnectVpn();
      await c.app.setDnsProtection(false);
      expect(c.service.records[_security], 'v3|1|0|1|1');
      expect(c.app.securitySettingsError, isNull);
      expect(c.app.savedSettingsNotice, isNull);
    });

    test('a damaged split tunnel is only reset by the command', () async {
      final c = _Computer();
      c.service.records[_split] = '{"v":1.0}';
      await c.start();
      expect(c.app.splitTunnel.enabled, isFalse);
      await c.app.setSplitTunnel(
        SplitTunnelSettings.disabled.copyWith(enabled: true),
      );
      expect(
        c.app.splitTunnelSettingsError,
        contains('fuzevpn split reset --confirm'),
      );
      expect(c.service.records[_split], '{"v":1.0}');
    });
  });

  group('the former separate settings', () {
    _Computer former() => _Computer()
      ..service.records.addAll({'kill_switch': 'false'})
      ..service.records.remove(_security);

    test('are written once in the shared record', () async {
      final c = former();
      await c.start();
      expect(c.app.killSwitchEnabled, isFalse);
      expect(c.service.records[_security], 'v3|0|1|1|1');
    });

    test('never replace what the command has just written', () async {
      final c = former();
      c.service.beforeCompare = () =>
          c.service.records[_security] = 'v3|1|0|1|0';
      await c.start();
      expect(c.service.records[_security], 'v3|1|0|1|0');
      expect(c.app.killSwitchEnabled, isTrue);
      expect(c.app.dnsProtectionEnabled, isFalse);
    });

    test('are not written when one of them cannot be read', () async {
      final c = former();
      c.service.unreadable['kill_switch'] = 'storage_failure';
      await c.start();
      expect(c.app.killSwitchEnabled, isTrue);
      expect(c.app.securitySettingsError, isNotNull);
      expect(c.service.records, isNot(contains(_security)));
    });
  });

  group('what is in force stays until a disconnection:', () {
    for (final keepsOptions in [true, false]) {
      for (final (name, protocol, move) in [
        (
          'server change',
          'wireguard',
          (_Computer c) async {
            await c.app.prepareLocationChange(_beta);
            await c.app.confirmPreparedLocationChange();
          },
        ),
        (
          'server change with OpenVPN',
          'openvpn',
          (_Computer c) async {
            await c.app.prepareLocationChange(_beta);
            await c.app.confirmPreparedLocationChange();
          },
        ),
        (
          'OpenVPN renewal',
          'openvpn',
          (_Computer c) => c.app.renewOpenVpnProfile(),
        ),
        (
          'OpenVPN renewal under WireGuard',
          'wireguard',
          (_Computer c) => c.app.renewOpenVpnProfile(),
        ),
      ]) {
        test('$name, service that keeps options=$keepsOptions', () async {
          final c = _Computer(protocol: protocol);
          c.service.keepsOptions = keepsOptions;
          await c.start();
          await c.connect();
          expect(c.app.securityAppliesAfterDisconnect, isFalse);
          await c.command(_security, 'v3|0|0|1|1');
          expect(c.app.killSwitchEnabled, isFalse);
          expect(c.app.securityAppliesAfterDisconnect, isTrue);
          c.service.history.clear();
          c.service.received.clear();
          await move(c);
          await _settle();
          expect(c.app.vpnStatus, VpnStatus.connected);
          expect(c.service.stops, 0);
          expect(c.service.methods, contains('suspendForMigration'));
          expect(
            c.service.history,
            everyElement(
              predicate<_Options?>(
                (held) => held != null && held.killSwitch && held.dns,
                'kill switch and DNS protection in force',
              ),
            ),
          );
          await c.app.disconnectVpn();
          expect(c.app.securityAppliesAfterDisconnect, isFalse);
          c.store.protocol = 'wireguard';
          await c.connect();
          expect(c.service.inForce, _sameOptions(_options(false, false, true)));
        });
      }
    }

    test(
      'without a kill switch, a server change keeps the DNS protection',
      () async {
        final c = _Computer();
        c.service.records[_security] = 'v3|0|1|1|1';
        await c.start();
        await c.connect();
        c.service.history.clear();
        await c.app.prepareLocationChange(_beta);
        await c.app.confirmPreparedLocationChange();
        await _settle();
        expect(c.app.vpnStatus, VpnStatus.connected);
        expect(c.app.tunnelLocationId, _beta.id);
        expect(c.service.stops, 0);
        expect(
          c.service.history.map((held) => held?.dns),
          everyElement(isTrue),
        );
      },
    );

    test('an older service gets back a table that is not in place', () async {
      final c = _Computer();
      c.service
        ..keepsOptions = false
        ..records[_security] = 'v3|0|0|0|1'
        ..owner = 'wireguard'
        ..inForce = _options(true, true, true)
        ..enforced = false;
      await c.start();
      expect(c.app.canRetryConnection, isTrue);
      await c.app.retryConnection();
      expect(c.app.vpnStatus, VpnStatus.connected);
      expect(
        c.service.sent,
        everyElement(_sameOptions(_options(true, true, true))),
      );
    });

    for (final keepsOptions in [true, false]) {
      test(
        'the split tunnel, service that keeps options=$keepsOptions',
        () async {
          final c = _Computer();
          c.service.keepsOptions = keepsOptions;
          c.service.records[_split] = _ranges(['10.1.0.0/16']);
          await c.start();
          await c.connect();
          expect(c.app.splitTunnelAppliesAfterDisconnect, isFalse);
          await c.command(_split, _ranges(['10.2.0.0/16']));
          expect(c.app.splitTunnelAppliesAfterDisconnect, isTrue);
          c.service.history.clear();
          await c.app.prepareLocationChange(_beta);
          await c.app.confirmPreparedLocationChange();
          await _settle();
          expect(
            c.service.history.map((held) => held!.ranges),
            everyElement(['10.1.0.0/16']),
          );
          // Switching it off sends more to the VPN: nothing to wait for.
          await c.command(_split, _ranges(['10.2.0.0/16'], enabled: false));
          expect(c.app.splitTunnelAppliesAfterDisconnect, isFalse);
          await c.command(_split, _ranges(['10.2.0.0/16']));
          await c.app.disconnectVpn();
          await c.connect();
          expect(c.service.inForce!.ranges, ['10.2.0.0/16']);
        },
      );
    }

    for (final (name, key, before, after) in [
      ('the kill switch', _security, 'v3|1|1|1|1', 'v3|0|1|1|1'),
      (
        'the split tunnel',
        _split,
        _ranges(['10.1.0.0/16']),
        _ranges(['10.2.0.0/16']),
      ),
    ]) {
      test('$name, when the command replaces the connection', () async {
        final c = _Computer();
        c.service.records[key] = before;
        bool waits() => key == _security
            ? c.app.securityAppliesAfterDisconnect
            : c.app.splitTunnelAppliesAfterDisconnect;
        await c.start();
        await c.connect();
        await c.command(key, after);
        expect(waits(), isTrue);

        await c.commandConnects();
        expect(waits(), isTrue);
        // A connection of the command to another city, once more.
        await c.commandConnects();
        expect(waits(), isTrue);
        await c.commandDisconnects();
        expect(waits(), isFalse);
        await c.commandConnects();
        expect(c.app.vpnStatus, VpnStatus.connected);
        expect(waits(), isFalse);
      });

      test('$name, a disconnection and a connection announced late', () async {
        final c = _Computer();
        c.service.records[key] = before;
        await c.start();
        await c.connect();
        await c.command(key, after);
        // Both already happened when the first announcement is handled.
        await c.commandDisconnects(announced: false);
        final arrivals = [c.now];
        final connected = c.commandConnects;
        c.window.tunnel = _held(c.window.tunnel!, arrivals);
        await connected();
        expect(c.app.vpnStatus, VpnStatus.connected);
        expect(c.app.securityAppliesAfterDisconnect, isFalse);
        expect(c.app.splitTunnelAppliesAfterDisconnect, isFalse);
      });
    }

    for (final (name, fail, end) in [
      (
        'the service opens no tunnel',
        (_Computer c) => c.service.failures['connect'] = PlatformException(
          code: 'tunnel_failure',
        ),
        (_Computer c) => c.service.failures.clear(),
      ),
      (
        'the API is out of reach',
        (_Computer c) => c.server.unreachable = true,
        (_Computer c) => c.server.unreachable = false,
      ),
      (
        'the account refuses this computer',
        (_Computer c) => c.server.refusal = const ApiException(
          statusCode: 409,
          observedHttpStatus: 409,
          errorCode: 'device_limit',
        ),
        (_Computer c) => c.server.refusal = null,
      ),
    ]) {
      for (final killSwitch in [false, true]) {
        // Only this refusal leaves nothing in place with the kill switch.
        if (killSwitch && !name.contains('account')) continue;
        test('an attempt that leaves nothing in place has no options in '
            'force: $name, kill switch=$killSwitch', () async {
          final c = _Computer();
          c.service
            ..keepsOptions = false
            ..records[_security] = killSwitch ? 'v3|1|1|1|1' : 'v3|0|1|1|1'
            ..records[_split] = _ranges(['10.1.0.0/16']);
          fail(c);
          await c.start();
          await c.app.quickConnect();
          await _settle();
          expect(c.app.vpnStatus, isNot(VpnStatus.connected));
          expect(c.service.inForce, isNull);
          end(c);

          await c.command(_split, _ranges(['10.2.0.0/16']));
          await c.commandConnects();
          expect(c.app.vpnStatus, VpnStatus.connected);
          expect(c.app.splitTunnelAppliesAfterDisconnect, isFalse);

          c.service.received.clear();
          await c.app.prepareLocationChange(_beta);
          await c.app.confirmPreparedLocationChange();
          await _settle();
          expect(c.app.vpnStatus, VpnStatus.connected);
          expect(
            c.service.sent.map((options) => options.ranges),
            everyElement(['10.2.0.0/16']),
          );
        });
      }
    }
  });

  test(
    'a tunnel lost without a protection leaves no options in force',
    () async {
      final c = _Computer();
      c.service
        ..records[_security] = 'v3|0|1|1|0'
        ..records[_split] = _ranges(['10.1.0.0/16']);
      await c.start();
      await c.connect();
      c.service.tunnel = c.service.owner = c.service.inForce = null;
      await c.app.checkTunnelHealthNow();
      await c.app.checkTunnelHealthNow();
      expect(c.app.vpnStatus, VpnStatus.disconnected);

      await c.command(_split, _ranges(['10.2.0.0/16']));
      await c.commandConnects();
      expect(c.app.vpnStatus, VpnStatus.connected);
      expect(c.app.splitTunnelAppliesAfterDisconnect, isFalse);
    },
  );

  group('what the command changes after a change of server that is', () {
    for (final (name, status, retryAfter) in [
      ('blocked', LocationMigrationStatus.blocked, 0),
      // Longer than the window waits.
      ('paused', LocationMigrationStatus.draining, 600),
      ('followed', LocationMigrationStatus.draining, 5),
    ]) {
      test(name, () async {
        final c = _Computer(protocol: 'openvpn');
        await c.start();
        await c.connect();
        c.server
          ..moveStatus = status
          ..moveRetryAfter = retryAfter;
        await c.app.prepareLocationChange(_beta);
        await c.app.confirmPreparedLocationChange();
        await _settle();
        expect(c.app.locationMigration?.status, status);
        expect(c.app.isLocationMigrationPaused, name == 'paused');
        await c.command(_security, 'v3|0|1|1|1');
        expect(c.app.killSwitchEnabled, isFalse);
        expect(c.app.securityAppliesAfterDisconnect, isTrue);

        await c.app.disconnectVpn();
        await c.command(_security, 'v3|1|0|1|1');
        expect(c.app.killSwitchEnabled, isTrue);
        expect(c.app.dnsProtectionEnabled, isFalse);
        await c.command(_split, _ranges(['10.1.0.0/16']));
        expect(c.app.splitTunnel.isActive, isTrue);
        c.store.protocol = 'wireguard';
        await c.window.preferences!();
        expect(
          c.app.protocolPreference,
          name == 'followed'
              ? VpnProtocolPreference.openVpn
              : VpnProtocolPreference.wireGuard,
        );

        // The end of the change reads the choice itself.
        c.server.moveStatus = LocationMigrationStatus.ready;
        await c.app.pollLocationMigrationNow();
        await _settle();
        expect(c.app.locationMigration, isNull);
        expect(c.app.protocolPreference, VpnProtocolPreference.wireGuard);
        expect(c.app.vpnStatus, VpnStatus.disconnected);
      });
    }
  });

  group('an automatic reconnection', () {
    // The tunnel was made by the command, before this window opened.
    Future<_Computer> reopened(
      WidgetTester tester, {
      required bool killSwitch,
    }) async {
      final c = _Computer();
      c.service
        ..owner = c.service.tunnel = 'wireguard'
        ..inForce = _options(killSwitch, false, true)
        ..records[_security] = 'v3|0|1|1|1';
      await c.app.initialize();
      expect(c.app.vpnStatus, VpnStatus.connected);
      c.now = c.now.add(const Duration(minutes: 1));
      return c;
    }

    for (final killSwitch in [false, true]) {
      testWidgets('adds a protection, kill switch in force=$killSwitch', (
        tester,
      ) async {
        final c = await reopened(tester, killSwitch: killSwitch);
        try {
          await c.window.listener!(WindowsConnectivityEvent.systemResumed);
          await tester.pump(const Duration(seconds: 5));
          await tester.pump();
          expect(c.service.methods, ['prepareConnection', 'reconnect']);
          expect(
            c.service.inForce,
            _sameOptions(_options(killSwitch, true, true)),
          );
          expect(c.app.vpnStatus, VpnStatus.connected);
        } finally {
          c.app.dispose();
        }
      });
    }

    testWidgets('keeps the kill switch of a tunnel that was lost', (
      tester,
    ) async {
      final c = _Computer();
      await c.app.initialize();
      try {
        await c.app.quickConnect();
        expect(c.app.vpnStatus, VpnStatus.connected);
        await c.command(_security, 'v3|0|1|1|1');
        c.service.received.clear();
        c.service.history.clear();
        c.now = c.now.add(const Duration(minutes: 1));
        c.service.tunnel = null;
        // Two checks four seconds apart, then the first delay.
        for (var i = 0; i < 15; i++) {
          await tester.pump(const Duration(seconds: 1));
        }
        expect(c.service.methods, ['prepareConnection', 'connect']);
        expect(c.app.vpnStatus, VpnStatus.connected);
        expect(c.service.stops, 0);
        expect(
          c.service.history.map((held) => held?.killSwitch),
          everyElement(isTrue),
        );
        expect(c.service.inForce!.killSwitch, isTrue);
      } finally {
        c.app.dispose();
      }
    });

    testWidgets('does not start once the command switched it off', (
      tester,
    ) async {
      final c = await reopened(tester, killSwitch: false);
      try {
        await c.window.listener!(WindowsConnectivityEvent.systemResumed);
        await c.command(_security, 'v3|0|1|1|0', announced: false);
        await tester.pump(const Duration(seconds: 5));
        await tester.pump();
        expect(c.service.methods, isEmpty);
        expect(c.app.vpnStatus, VpnStatus.connected);
        expect(c.app.errorMessage, isNull);
        // It was not a stop: switched on again, it works again.
        await c.command(_security, 'v3|0|1|1|1');
        c.now = c.now.add(const Duration(minutes: 1));
        await c.window.listener!(WindowsConnectivityEvent.systemResumed);
        await tester.pump(const Duration(seconds: 5));
        await tester.pump();
        expect(c.service.methods, ['prepareConnection', 'reconnect']);
      } finally {
        c.app.dispose();
      }
    });
  });

  group('Retry reads the shared choices again:', () {
    Future<_Computer> blocked(String protocol) async {
      final c = _Computer();
      c.service
        ..owner = 'wireguard'
        ..inForce = _options(true, true, true)
        ..resumable = false;
      await c.start();
      expect(c.app.vpnStatus, VpnStatus.blocked);
      c.service.received.clear();
      c.store.protocol = protocol;
      return c;
    }

    test('an unknown protocol connects nothing', () async {
      final c = await blocked('future');
      await c.app.retryConnection();
      expect(c.service.methods, isEmpty);
      expect(c.app.vpnStatus, VpnStatus.blocked);
      expect(c.app.errorMessage, isNotNull);
      expect(c.service.inForce, isNotNull);
      expect(c.service.stops, 0);
      c.store.protocol = 'wireguard';
      await c.app.retryConnection();
      expect(c.app.vpnStatus, VpnStatus.connected);
    });

    test('the protocol chosen by the command', () async {
      final c = await blocked('openvpn');
      await c.app.retryConnection();
      expect(c.app.activeProtocol, VpnProtocol.openVpn);
      expect(c.service.methods.last, 'importAndConnect');
      expect(c.service.stops, 0);
    });
  });

  group('what the store could not give at the opening:', () {
    const saved = {
      'theme_mode': 'dark',
      'app_language': 'de',
      'favorite_locations': 'beta-01',
      'recent_locations': 'beta-01\ngamma-01\ndelta-01',
    };

    Future<_Computer> openedWithoutService() async {
      final c = _Computer();
      c.service
        ..records.addAll(saved)
        ..absent = true;
      await c.start();
      expect(c.app.themeMode, ThemeMode.light);
      expect(c.app.favoriteLocationIds, isEmpty);
      c.service.absent = false;
      return c;
    }

    test('the theme, the language and the locations come back', () async {
      final c = await openedWithoutService();
      await c.app.retryRuntimeVerification();
      await _settle();
      expect(c.app.themeMode, ThemeMode.dark);
      expect(c.app.language, AppLanguage.german);
      expect(c.app.favoriteLocationIds, {'beta-01'});
      expect(c.app.recentLocationIds, ['beta-01', 'gamma-01', 'delta-01']);
      expect(c.service.records, containsPair('theme_mode', 'dark'));
    });

    test('a choice made meanwhile is kept', () async {
      final c = await openedWithoutService();
      await c.app.setTheme(ThemeMode.system);
      await c.app.setLanguage(AppLanguage.french);
      await c.app.toggleFavoriteLocation(_alpha);
      await c.app.retryRuntimeVerification();
      await _settle();
      expect(c.app.themeMode, ThemeMode.system);
      expect(c.app.language, AppLanguage.french);
      expect(c.app.favoriteLocationIds, {'alpha-01', 'beta-01'});
    });

    test('the recent locations are read before they are replaced', () async {
      final c = _Computer();
      c.service.records.addAll(saved);
      c.service.unreadable['recent_locations'] = 'storage_failure';
      await c.start();
      await c.connect();
      await _settle();
      expect(c.service.records['recent_locations'], saved['recent_locations']);
      expect(c.app.recentLocationIds, ['alpha-01']);
      c.service.unreadable.clear();
      await c.app.disconnectVpn();
      await c.connect();
      await _settle();
      expect(
        c.service.records['recent_locations'],
        'alpha-01\nbeta-01\ngamma-01\ndelta-01',
      );
    });
  });

  testWidgets('the window says which settings a connection uses', (
    tester,
  ) async {
    final app = _Shown();
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text(_Shown.notice), findsOneWidget);
    await tester.tap(find.widgetWithText(OutlinedButton, 'Réglages'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
    await tester.pumpAndSettle();
    expect(
      find.text('Ce changement s’appliquera après une déconnexion.'),
      findsNWidgets(2),
    );
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });

  test('OpenVPN installed after a refusal connects at the next try', () async {
    final c = _Computer(protocol: 'openvpn');
    c.service.installed = false;
    await c.start();
    await c.app.quickConnect();
    expect(c.app.errorMessage, contains('n’est pas installé'));
    c.service.installed = true;
    await c.connect();
    expect(c.app.activeProtocol, VpnProtocol.openVpn);
  });

  group('an address this computer cannot use is named:', () {
    const conflict =
        'Le réseau local de cet ordinateur utilise l’adresse du VPN. Changez de réseau, puis réessayez.';
    // Without the kill switch, nothing is left to disconnect.
    const texts = {
      'excluded_range': {
        true:
            'L’adresse du VPN fait partie d’une plage exclue par le tunnel fractionné. Déconnectez le VPN, retirez cette plage, puis réessayez.',
        false:
            'L’adresse du VPN fait partie d’une plage exclue par le tunnel fractionné. Retirez cette plage, puis réessayez.',
      },
      'network_conflict': {true: conflict, false: conflict},
    };
    for (final MapEntry(key: reason, value: text) in texts.entries) {
      for (final (protocol, method, code) in [
        ('wireguard', 'connect', 'invalid_configuration'),
        ('amneziawg', 'connectAmneziaWG', 'invalid_configuration'),
        ('stealth', 'connectStealth', 'invalid_configuration'),
        ('openvpn', 'importAndConnect', 'openvpn_profile_rejected'),
      ]) {
        for (final killSwitch in [false, true]) {
          test('$reason, $protocol, kill switch=$killSwitch', () async {
            final c = _Computer(protocol: protocol);
            c.service.records[_security] = killSwitch
                ? 'v3|1|1|1|1'
                : 'v3|0|1|1|1';
            c.service.failures[method] = PlatformException(
              code: code,
              details: {'reason': reason},
            );
            await c.start();
            await c.app.quickConnect();
            expect(c.app.vpnStatus, isNot(VpnStatus.connected));
            expect(c.app.errorMessage, startsWith(text[killSwitch]!));
          });
        }
      }
    }
  });

  group('Stealth after an answer that left the location out:', () {
    Future<_Computer> refused() async {
      final c = _Computer(protocol: 'stealth');
      c.store.selection = _beta.id;
      c.server.stealthLocations = [_alpha.id];
      await c.start();
      await c.app.quickConnect();
      expect(c.app.vpnStatus, isNot(VpnStatus.connected));
      expect(c.service.methods, isNot(contains('connectStealth')));
      return c;
    }

    test('an old refusal is asked again before it is given', () async {
      final c = await refused();
      c.server.stealthLocations = [_alpha.id, _beta.id];
      c.now = c.now.add(const Duration(hours: 3));
      await c.connect();
      expect(c.service.methods.last, 'connectStealth');
      expect(c.server.city.id, _beta.id);
    });

    test('Automatic asks again before it gives the mode up', () async {
      final c = _Computer(protocol: 'auto');
      c.server.stealthAvailable = false;
      for (final method in ['connect', 'connectAmneziaWG']) {
        c.service.failures[method] = PlatformException(
          code: 'tunnel_handshake_timeout',
        );
      }
      await c.start();
      c.server.stealthAvailable = true;
      c.now = c.now.add(const Duration(hours: 3));
      await c.connect();
      expect(c.service.methods, contains('connectAmneziaWG'));
      expect(c.service.methods.last, 'connectStealth');
    });

    testWidgets('the refresh button of the locations asks again too', (
      tester,
    ) async {
      final app = _Shown();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      app.selectSection(AppSection.locations);
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Actualiser les emplacements'));
      await tester.pumpAndSettle();
      expect(app.asked, ['locations', 'stealth']);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });

    test('a recent one stands without another request', () async {
      final c = await refused();
      final reads = c.server.stealthReads;
      await c.app.quickConnect();
      expect(c.server.stealthReads, reads);
    });

    test('an API out of reach leaves the known answer', () async {
      final c = await refused();
      c.server.stealthUnreachable = true;
      c.now = c.now.add(const Duration(hours: 3));
      await c.app.quickConnect();
      expect(c.app.vpnStatus, isNot(VpnStatus.connected));
      expect(c.service.methods, isNot(contains('connectStealth')));
      expect(c.app.stealthOffered, isTrue);
    });

    test('opening the locations and the network return ask again', () async {
      final c = await refused();
      c.now = c.now.add(const Duration(hours: 3));
      final reads = c.server.stealthReads;
      c.app.selectSection(AppSection.locations);
      await _settle();
      expect(c.server.stealthReads, reads + 1);
      c.now = c.now.add(const Duration(hours: 3));
      await c.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await _settle();
      expect(c.server.stealthReads, reads + 2);
    });
  });
}
