// SPDX-License-Identifier: MPL-2.0
// Tests run with a synthetic API, service, clock and protected store.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/app_controller.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/stealth_fixtures.dart';

const _node = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt',
  amneziaWg: AmneziaWgCapability(
    protocolVersions: ['3.1'],
    ipFamilies: {IpFamily.ipv4, IpFamily.ipv6},
  ),
);
const _device = 'dev_1';
final _wgKey = base64.encode(List.filled(32, 2));
final _awgKey = base64.encode(List.filled(32, 3));
final _serverKey = base64.encode(List.filled(32, 4));
final _wg = DeviceConfiguration(
  deviceId: _device,
  address: '10.8.0.2/32',
  dns: const ['10.8.0.1'],
  serverPublicKey: _serverKey,
  endpoint: '192.0.2.10:51820',
  allowedIps: const ['0.0.0.0/0'],
);

AmneziaWgProfile _awg() => AmneziaWgProfile.fromJson(
  {
    'schema_version': 1,
    'protocol': 'amneziawg',
    'protocol_version': '3.1',
    'device_id': _device,
    'location_id': _node.id,
    'state': 'ready',
    'endpoint': '192.0.2.10:51821',
    'server_public_key': _serverKey,
    'ip_families': ['ipv4', 'ipv6'],
    'addresses': ['10.240.0.2/32', 'fd00::2/128'],
    'allowed_ips': ['0.0.0.0/0', '::/0'],
    'dns': ['10.240.0.1'],
    'mtu': 1280,
    'persistent_keepalive_seconds': 25,
    'parameters': {
      for (var i = 1; i < 5; i++) 'S$i': 16,
      for (var i = 1; i < 5; i++) 'H$i': '$i',
      'HeaderProtectionKey': base64.encode(List.filled(32, 7)),
      'RandomTrailers': true,
      'DisableCookies': false,
    },
  },
  expectedDeviceId: _device,
  protocolVersions: const ['3.1'],
);

class _Store extends f.ProbeStore {
  String? binding;
  String? selection = _node.id;
  String? hint;
  String? wg;
  String? awg;
  String? stealth;
  String? protocol = 'wireguard';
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
  Future<String?> selectedLocation() async => selection;
  @override
  Future<void> saveSelectedLocation(String value) async => selection = value;
  @override
  Future<void> saveWireGuardProfile(String value) async => wg = value;
  @override
  Future<void> saveAmneziaWgProfile(String value) async => awg = value;
  @override
  Future<String?> vpnProtocol() async => protocol;

  @override
  Future<void> saveStealthCache(String value) async => stealth = value;
  @override
  Future<String?> readStealthCache() async => stealth;
}

class _Engine extends f.ProbeWireGuard {
  final keys = <(bool, String?)>[];
  int switches = 0;
  bool unsupported = false;
  @override
  Future<void> prepareIdentityForAccount(String accountId) async => switches++;
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      _wgKey;
  @override
  Future<String> publicKeyForPreparation({
    required String accountId,
    required bool amneziaWg,
    required String? deviceId,
  }) async {
    if (unsupported) throw PlatformException(code: 'not_implemented');
    keys.add((amneziaWg, deviceId));
    return amneziaWg ? _awgKey : _wgKey;
  }

  @override
  Future<AmneziaWgEngineInfo?> amneziaWgEngine() async =>
      const AmneziaWgEngineInfo(
        engine: 'amneziawg-go',
        version: '3.1.20261116',
        protocolVersions: ['3.1'],
      );
  @override
  Future<StealthEngineInfo?> stealthEngine() async => const StealthEngineInfo(
    engine: 'xray-core',
    version: '26.11.9',
    transports: stealthTransportTypes,
  );
}

class _Api extends f.ProbeApi {
  Location? at;
  bool hasWireGuard = false;
  bool hasAmnezia = true;
  bool available = true;
  bool devicesUnavailable = false;
  final events = <String>[];
  Completer<void>? gate;
  Completer<void>? stealthGate;
  ApiException? wgRefusal;
  ApiException? stealthRefusal;
  @override
  Future<List<Location>> locations() async => [_node, f.target];
  @override
  Future<DeviceList> devices(String token) async {
    if (devicesUnavailable) {
      throw const ApiException(statusCode: 500, errorCode: 'server_error');
    }
    return DeviceList(
      limit: 1,
      devices: [
        if (at != null)
          VpnDevice(
            deviceId: _device,
            name: 'Demo',
            location: at,
            createdAt: null,
            hasWireGuardProfile: hasWireGuard,
            hasAmneziaWgProfile: hasAmnezia,
            hasOpenVpnProfile: true,
          ),
      ],
    );
  }

  @override
  Future<StealthAvailability> stealthAvailability(String token) async =>
      available
      ? StealthAvailability.fromJson(stealthAvailabilityJson())
      : StealthAvailability.unavailable;
  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('new $locationId');
    await gate?.future;
    if (wgRefusal != null) throw wgRefusal!;
    at = _node;
    hasWireGuard = true;
    return _wg;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    events.add('wg $deviceId');
    await gate?.future;
    if (wgRefusal != null) throw wgRefusal!;
    hasWireGuard = true;
    return _wg;
  }

  @override
  Future<AmneziaWgProfileAnswer> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) async {
    events.add('awg $deviceId $protocolVersion dual=$dualStack');
    hasAmnezia = true;
    return (profile: _awg(), retryAfterSeconds: null);
  }

  @override
  Future<AmneziaWgProfileAnswer> amneziaWgProfile({
    required String token,
    required String deviceId,
    required List<String> protocolVersions,
  }) async {
    events.add('read $deviceId');
    return (profile: _awg(), retryAfterSeconds: null);
  }

  @override
  Future<StealthEntries> deviceStealthEntries({
    required String token,
    required String deviceId,
    required List<String> transports,
    required String engineVersion,
  }) async {
    events.add('stealth $deviceId');
    await stealthGate?.future;
    if (stealthRefusal != null) throw stealthRefusal!;
    return stealthEntries(deviceId: deviceId);
  }
}

class _Client {
  final api = _Api();
  final store = _Store();
  final engine = _Engine();
  final window = f.ProbeWindow();
  DateTime now = DateTime.utc(2026, 12, 3);
  late final app = AppController(
    api: api,
    store: store,
    wireguard: engine,
    openVpn: f.ProbeOpenVpn(),
    window: window,
    now: () => now,
  );
  Future<void> start() async {
    addTearDown(app.dispose);
    await app.initialize();
    await settle();
  }
}

Future<void> settle() async {
  for (var i = 0; i < 8; i++) {
    await Future<void>.delayed(Duration.zero);
  }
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
  for (final existing in [false, true]) {
    test(
      'prepare WireGuard and Stealth on the same slot (existing=$existing)',
      () async {
        final c = _Client();
        if (existing) {
          c.store.binding = _device;
          c.api.at = _node;
        }
        await c.start();
        expect(c.app.currentDeviceId, _device);
        expect(c.store.binding, _device);
        if (existing) {
          expect(c.app.devices.single.hasWireGuardProfile, isTrue);
          expect(c.app.devices.single.hasOpenVpnProfile, isTrue);
        }
        expect(c.engine.keys, [(false, existing ? _device : null)]);
        expect(
          c.api.events,
          unorderedEquals([
            existing ? 'wg $_device' : 'new ${_node.id}',
            'stealth $_device',
          ]),
        );
        expect(
          WireGuardProfileRecord.decode(
            c.store.wg,
            userId: f.account.userId,
            deviceId: _device,
            locationId: _node.id,
            publicKey: _wgKey,
          )?.configuration.endpoint,
          _wg.endpoint,
        );
        expect(
          StealthCacheRecord.decode(
            c.store.stealth,
            userId: f.account.userId,
            deviceId: _device,
          )?.locationId,
          _node.id,
        );
        expect(c.engine.switches, 0);
        expect(c.engine.prepareCalls, 0);
        expect(c.engine.connectCalls, 0);
        expect(c.engine.disconnectCalls, 0);
        expect(c.app.vpnStatus, VpnStatus.disconnected);
        await Future.wait([
          c.app.refreshLocations(),
          c.app.refreshDevices(),
          c.app.refreshStealthAvailability(),
        ]);
        await settle();
        expect(c.api.events, hasLength(2));
      },
    );
  }
  // The API may refuse to move a device that has this profile.
  for (final protocol in [null, 'auto', 'wireguard', 'amneziawg', 'openvpn']) {
    test(
      'only a connection attaches the AmneziaWG profile: $protocol',
      () async {
        final c = _Client()
          ..store.binding = _device
          ..store.protocol = protocol
          ..api.at = _node
          ..api.hasAmnezia = false;
        await c.start();
        await c.app.refreshDevices();
        await c.app.refreshLocations();
        await settle();
        expect(c.api.events, contains('wg $_device'));
        expect(c.api.events.where((e) => e.startsWith('awg')), isEmpty);
        expect(c.store.awg, isNull);
        expect(c.store.hint, isNull);
        expect(c.app.devices.single.hasAmneziaWgProfile, isFalse);
      },
    );
  }
  test(
    'an active direct tunnel stays connected while profiles are prepared',
    () async {
      final c = _Client()
        ..store.binding = _device
        ..api.at = _node
        ..api.hasWireGuard = true
        ..api.hasAmnezia = false
        ..engine.connected = true
        ..engine.protectionActive = true;
      await c.start();
      expect(c.app.vpnStatus, VpnStatus.connected);
      expect(c.engine.disconnectCalls, 0);
      expect(c.engine.connectCalls, 0);
      expect(c.engine.prepareCalls, 0);
      expect(c.engine.switches, 0);
      expect(c.app.devices.single.hasAmneziaWgProfile, isFalse);
      expect(c.app.devices.single.hasWireGuardProfile, isTrue);
      expect(c.app.devices.single.hasOpenVpnProfile, isTrue);
      expect(c.store.stealth, isNotNull);
    },
  );
  test(
    'a removed device stays removed after the next device refresh',
    () async {
      final c = _Client()
        ..store.binding = _device
        ..api.at = _node;
      await c.start();
      c.api.events.clear();
      c.api.at = null;
      c.store.hint = null;
      await c.app.refreshDevices();
      await c.app.refreshDevices();
      await settle();
      expect(c.app.currentDeviceId, isNull);
      expect(c.store.binding, isNull);
      expect(c.api.events, isEmpty);
    },
  );
  test('a suggestion becomes eligible only after a saved choice', () async {
    final c = _Client()..store.selection = null;
    await c.start();
    expect(c.api.events, isEmpty);
    await c.app.selectLocation(_node);
    await settle();
    expect(c.api.events, contains('new ${_node.id}'));
  });
  test('an in-flight first registration and Connect share one slot', () async {
    final c = _Client()..api.gate = Completer<void>();
    await c.start();
    expect(c.api.events, ['new ${_node.id}']);
    final connect = c.app.quickConnect();
    await settle();
    expect(c.api.events, ['new ${_node.id}']);
    c.api.gate!.complete();
    await connect;
    expect(c.app.vpnStatus, VpnStatus.connected);
    expect(c.engine.connectCalls, 1);
    expect(
      c.api.events.where((e) => e.startsWith('new') || e.startsWith('wg ')),
      ['new ${_node.id}'],
    );
  });
  test(
    'a concurrent CLI binding wins over a late first registration',
    () async {
      final c = _Client()..api.gate = Completer<void>();
      await c.start();
      c.store.binding = 'other-device';
      c.api.gate!.complete();
      await settle();
      expect(c.store.binding, 'other-device');
      expect(c.store.wg, isNull);
      expect(c.api.events, ['new ${_node.id}']);
    },
  );
  test(
    'a stale response cannot populate the next account or start a tunnel',
    () async {
      final c = _Client()..api.gate = Completer<void>();
      await c.start();
      c.app.profile = null;
      c.api.gate!.complete();
      await settle();
      expect(c.store.binding, isNull);
      expect(c.api.events, ['new ${_node.id}']);
      expect(c.store.wg, isNull);
      expect(c.engine.connectCalls, 0);
    },
  );
  test(
    'a different device location cannot trigger a move or a second registration',
    () async {
      final c = _Client()
        ..store.binding = _device
        ..api.at = f.target;
      await c.start();
      expect(c.api.events, isEmpty);
      expect(c.engine.keys, isEmpty);
    },
  );
  test(
    'a failed device list, unknown hint or occupied slot blocks new registration',
    () async {
      for (final client in [
        _Client()..api.devicesUnavailable = true,
        _Client()..store.hint = 'unknown',
        _Client()..api.at = f.target,
      ]) {
        await client.start();
        expect(client.api.events, isEmpty);
      }
    },
  );
  test('a refused WG attachment cannot cause Stealth enrollment', () async {
    final c = _Client()
      ..store.binding = _device
      ..api.at = _node
      ..api.wgRefusal = const ApiException(
        statusCode: 409,
        errorCode: 'wireguard_profile_exists',
      );
    await c.start();
    expect(c.api.events, ['wg $_device']);
    expect(c.store.stealth, isNull);
    expect(c.app.errorMessage, isNull);
  });
  test('a blocked entries transaction retries once and no more', () async {
    final c = _Client()
      ..api.stealthRefusal = const ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: 'account_changed_concurrently',
      );
    await c.start();
    expect(c.api.events.where((e) => e.startsWith('stealth')), hasLength(2));
    expect(c.store.stealth, isNull);
  });
  test('an unknown Stealth device is not requested again', () async {
    final c = _Client()
      ..api.stealthRefusal = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
    await c.start();
    await c.app.refreshDevices();
    await c.app.refreshStealthAvailability();
    await settle();
    expect(c.api.events.where((e) => e.startsWith('stealth')), hasLength(1));
    expect(c.store.stealth, isNull);
  });
  for (final status in [400, 404]) {
    test('an unreadable $status is requested again, at the latest when the '
        'network returns', () async {
      final c = _Client()
        ..api.stealthRefusal = ApiException.fromResponse(
          statusCode: status,
          body: null,
        );
      await c.start();
      expect(c.api.events.where((e) => e.startsWith('stealth')), hasLength(1));
      c.api.stealthRefusal = null;
      await c.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await settle();
      expect(c.api.events.where((e) => e.startsWith('stealth')), hasLength(2));
      expect(c.store.stealth, isNotNull);
    });
  }
  test('an old entries response cannot block the next session', () async {
    final c = _Client()..api.stealthGate = Completer<void>();
    await c.start();
    expect(c.api.events, contains('stealth $_device'));
    c.app.profile = null;
    c.api.stealthGate!.complete();
    await settle();
    expect(c.store.stealth, isNull);
    c.app.profile = f.account;
    await c.app.refreshDevices();
    await c.app.refreshStealthAvailability();
    await settle();
    expect(c.store.stealth, isNotNull);
  });
  test(
    'renewal starts at refresh_after even outside a Stealth tunnel',
    () async {
      final c = _Client();
      await c.start();
      c.api.events.clear();
      c.now = DateTime.utc(2026, 12, 5, 9, 59, 59);
      await c.app.refreshDevices();
      await settle();
      expect(c.api.events, ['wg $_device']);
      c.api.events.clear();
      c.now = DateTime.utc(2026, 12, 5, 10);
      await c.app.refreshDevices();
      await settle();
      expect(c.api.events, ['stealth $_device']);
    },
  );
  test(
    'no Stealth POST on unavailable and no key replacement with an older service',
    () async {
      final c = _Client()..api.available = false;
      await c.start();
      expect(c.api.events, hasLength(1));
      expect(c.store.stealth, isNull);
      final old = _Client()..engine.unsupported = true;
      await old.start();
      expect(old.api.events, isEmpty);
      expect(old.engine.switches, 0);
    },
  );
  test('concurrent refreshes respect the API retry delay', () async {
    const refusal = ApiException(
      statusCode: 429,
      observedHttpStatus: 429,
      retryAfterSeconds: 90,
      errorCode: 'rate_limited',
    );
    final c = _Client()..api.stealthRefusal = refusal;
    await c.start();
    await c.app.refreshDevices();
    await c.app.refreshStealthAvailability();
    await c.app.refreshLocations();
    await settle();
    expect(c.api.events, hasLength(2));
    expect(c.store.stealth, isNull);
    expect(c.app.errorMessage, isNull);
  });
}
