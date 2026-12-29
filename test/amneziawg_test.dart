// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/location_directory.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';

const _wireguard = MethodChannel('com.fuzevpn/windows_wireguard');
const _system = MethodChannel('com.fuzevpn/linux_system');
const _store = MethodChannel('com.fuzevpn/windows_secure_store');

// Synthetic keys: 32 bytes, never a real secret.
final _serverKey = base64.encode(List.filled(32, 7));
final _headerKey = base64.encode(List.generate(32, (i) => i + 1));
final _clientKey = base64.encode(List.filled(32, 9));

Map<String, dynamic> _parameters() => {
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
};

/// The ready profile of the contract's example.
Map<String, dynamic> readyProfileJson({String deviceId = 'dev-test-01'}) => {
  'schema_version': 1,
  'protocol': 'amneziawg',
  'protocol_version': '3.1',
  'device_id': deviceId,
  'location_id': 'test-01',
  'state': 'ready',
  'endpoint': '192.0.2.10:51821',
  'server_public_key': _serverKey,
  'ip_families': ['ipv4'],
  'addresses': ['10.240.0.2/32'],
  'allowed_ips': ['0.0.0.0/0'],
  'dns': ['10.240.0.1'],
  'mtu': 1280,
  'persistent_keepalive_seconds': 25,
  'parameters': _parameters(),
};

AmneziaWgProfile _parse(Map<String, dynamic> json) => AmneziaWgProfile.fromJson(
  json,
  expectedDeviceId: 'dev-test-01',
  protocolVersions: const ['3.1'],
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  List<MethodCall> mock(
    MethodChannel channel,
    Future<Object?>? Function(MethodCall call) handler,
  ) {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) {
      calls.add(call);
      return handler(call);
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    return calls;
  }

  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  group('catalogue', () {
    Location location(
      String id, {
      List<Object?> protocols = const ['wireguard', 'openvpn', 'amneziawg'],
      Object? capability = const {
        'protocol_versions': ['3.1'],
        'supported_ip_families': ['ipv4'],
      },
    }) => Location.fromJson({
      'id': id,
      'city': 'Ville',
      'country_code': 'FR',
      'display_name': id,
      'supported_protocols': protocols,
      'supported_ip_families': ['ipv4', 'ipv6'],
      'protocol_capabilities': {'amneziawg': ?capability},
    });

    test('lit protocol_capabilities.amneziawg de GET /v1/locations', () {
      final catalog = AmneziaWgCatalog.fromLocations([
        location('test-01'),
        location(
          'dual-01',
          capability: {
            'protocol_versions': ['3.1'],
            'supported_ip_families': ['ipv4', 'ipv6'],
          },
        ),
        location(
          'future-01',
          capability: {
            'protocol_versions': ['4.0'],
            'supported_ip_families': ['ipv4'],
          },
        ),
        location(
          'v6-only',
          capability: {
            'protocol_versions': ['3.1'],
            'supported_ip_families': ['ipv6'],
          },
        ),
        // Announced without its capabilities, or the reverse.
        location('no-capability', capability: null),
        location('not-announced', protocols: const ['wireguard']),
        location('no-wireguard', protocols: const ['amneziawg']),
        location('broken', capability: {'protocol_versions': '3.1'}),
      ]);
      expect(catalog.locationIdsFor(const ['3.1']), {
        'test-01',
        'dual-01',
        'no-wireguard',
      });
      expect(catalog.protocolVersionFor('test-01', const ['3.1']), '3.1');
      expect(catalog.protocolVersionFor('future-01', const ['3.1']), isNull);
      expect(catalog.locationIdsFor(const []), isEmpty);
      expect(catalog.ipFamiliesFor('test-01'), {IpFamily.ipv4});
      expect(catalog.ipFamiliesFor('dual-01'), {IpFamily.ipv4, IpFamily.ipv6});
      expect(catalog.ipFamiliesFor('not-announced'), isNull);
      expect(catalog.ipFamiliesFor('no-wireguard'), {IpFamily.ipv4});
    });

    test('un serveur uniquement AmneziaWG est disponible en automatique', () {
      final only = location('only-01', protocols: ['amneziawg']);
      final catalog = AmneziaWgCatalog.fromLocations([only]);
      expect(only.supportedProtocols, isEmpty);
      expect(only.supportsIpv6, isTrue);
      expect(only.amneziaWg?.supportsIpv6, isFalse);
      for (final preference in VpnProtocolPreference.values) {
        final chosen = preferredLocationForGroup(
          [only],
          selectedLocationId: only.id,
          protocolPreference: preference,
          openVpnRuntimeAvailable: true,
          stealthLocationIds: {only.id},
          amneziaWgLocationIds: catalog.locationIdsFor(const ['3.1']),
        );
        expect(
          chosen,
          preference == VpnProtocolPreference.amneziaWg ||
                  preference == VpnProtocolPreference.automatic
              ? same(only)
              : isNull,
          reason: preference.name,
        );
      }
    });

    test('le catalogue filtré par version prime sur le choix précédent', () {
      final old = location('old', protocols: ['wireguard']);
      final only = location('only', protocols: ['amneziawg']);
      final catalog = AmneziaWgCatalog.fromLocations([old, only]);
      Location? select(Set<String>? ids) => preferredLocationForGroup(
        [old, only],
        selectedLocationId: old.id,
        protocolPreference: VpnProtocolPreference.amneziaWg,
        openVpnRuntimeAvailable: false,
        amneziaWgLocationIds: ids,
      );
      expect(select(null), same(only));
      expect(select(catalog.locationIdsFor(const ['3.1'])), same(only));
      expect(select(catalog.locationIdsFor(const ['2.0'])), isNull);
    });

    test('filtre les emplacements de la préférence AmneziaWG', () {
      const wireGuardOnly = Location(
        id: 'test-01',
        city: 'Paris',
        countryCode: 'FR',
        displayName: 'Paris',
      );
      const other = Location(
        id: 'other-01',
        city: 'Berlin',
        countryCode: 'DE',
        displayName: 'Berlin',
      );
      final chosen = preferredLocationForGroup(
        const [other, wireGuardOnly],
        protocolPreference: VpnProtocolPreference.amneziaWg,
        openVpnRuntimeAvailable: false,
        amneziaWgLocationIds: const {'test-01'},
      );
      expect(chosen?.id, 'test-01');
      expect(
        preferredLocationForGroup(
          const [other],
          protocolPreference: VpnProtocolPreference.amneziaWg,
          openVpnRuntimeAvailable: false,
          amneziaWgLocationIds: const {'test-01'},
        ),
        isNull,
      );
    });
  });

  group('profil', () {
    test('lit le profil prêt du contrat', () {
      final profile = _parse(readyProfileJson());
      expect(profile.ready, isTrue);
      expect(profile.locationId, 'test-01');
      final configuration = profile.configuration!;
      expect(configuration.endpoint, '192.0.2.10:51821');
      expect(configuration.effectiveAddresses, ['10.240.0.2/32']);
      expect(configuration.allowedIps, ['0.0.0.0/0']);
      expect(configuration.dns, ['10.240.0.1']);
      expect(configuration.supportsIpv6, isFalse);
      expect(profile.toDaemonArgs(), {
        'protocolVersion': '3.1',
        'mtu': 1280,
        'persistentKeepalive': 25,
        'parameters': _parameters(),
      });
    });

    test('lit le profil double pile du contrat', () {
      final profile = _parse(
        readyProfileJson()
          ..['ip_families'] = ['ipv4', 'ipv6']
          ..['addresses'] = ['10.240.0.2/32', 'fd0d:295d:995b:1234::2/128']
          ..['allowed_ips'] = ['0.0.0.0/0', '::/0'],
      );
      final configuration = profile.configuration!;
      expect(configuration.address, '10.240.0.2/32');
      expect(configuration.effectiveAddresses, [
        '10.240.0.2/32',
        'fd0d:295d:995b:1234::2/128',
      ]);
      expect(configuration.allowedIps, ['0.0.0.0/0', '::/0']);
      expect(configuration.supportsIpv6, isTrue);
    });

    test('lit un profil en cours d’activation', () {
      final profile = _parse({
        'schema_version': 1,
        'protocol': 'amneziawg',
        'protocol_version': '3.1',
        'device_id': 'dev-test-01',
        'location_id': 'test-01',
        'state': 'activating',
      });
      expect(profile.ready, isFalse);
      expect(profile.configuration, isNull);
      expect(profile.toDaemonArgs, throwsStateError);
    });

    test('refuse un profil qu’il ne comprend pas', () {
      final cases = <String, void Function(Map<String, dynamic>)>{
        'schéma': (json) => json['schema_version'] = 2,
        'protocole': (json) => json['protocol'] = 'wireguard',
        'version': (json) => json['protocol_version'] = '4.0',
        'autre appareil': (json) => json['device_id'] = 'dev-other',
        'état': (json) => json['state'] = 'pending',
        'endpoint nommé': (json) => json['endpoint'] = 'node.example:51821',
        'endpoint IPv6': (json) => json['endpoint'] = '[2001:db8::1]:51821',
        'port': (json) => json['endpoint'] = '192.0.2.10:0',
        'clé serveur': (json) => json['server_public_key'] = 'short',
        'IPv6 seule': (json) => json['ip_families'] = ['ipv6'],
        'famille IPv6 sans adresse IPv6': (json) =>
            json['ip_families'] = ['ipv4', 'ipv6'],
        'adresse IPv6 d’un profil IPv4': (json) =>
            json['addresses'] = ['10.240.0.2/32', 'fd00::2/128'],
        'route IPv6 d’un profil IPv4': (json) =>
            json['allowed_ips'] = ['0.0.0.0/0', '::/0'],
        'adresse IPv6 sans IPv4': (json) => json
          ..['ip_families'] = ['ipv4', 'ipv6']
          ..['addresses'] = ['fd00::2/128']
          ..['allowed_ips'] = ['0.0.0.0/0', '::/0'],
        'DNS': (json) => json['dns'] = ['dns.example'],
        'MTU': (json) => json['mtu'] = 9000,
        'keepalive': (json) => json['persistent_keepalive_seconds'] = 1,
        'paramètre inconnu': (json) => json['parameters']['Jc'] = 4,
        'paramètre en minuscules': (json) {
          final parameters = json['parameters'] as Map<String, dynamic>;
          parameters['s1'] = parameters.remove('S1');
        },
        'paramètre manquant': (json) =>
            (json['parameters'] as Map).remove('DisableCookies'),
        'S hors bornes': (json) => json['parameters']['S2'] = 4,
        'H non décimal': (json) => json['parameters']['H3'] = '0x3',
        'H avec retour à la ligne': (json) =>
            json['parameters']['H1'] = '1\nprivate_key=00',
        'H nombre': (json) => json['parameters']['H4'] = 4,
        'clé d’en-tête courte': (json) =>
            json['parameters']['HeaderProtectionKey'] = base64.encode([1, 2]),
        'clé d’en-tête nulle': (json) =>
            json['parameters']['HeaderProtectionKey'] = base64.encode(
              List.filled(32, 0),
            ),
        'booléen en texte': (json) =>
            json['parameters']['RandomTrailers'] = 'true',
        'booléen null': (json) => json['parameters']['DisableCookies'] = null,
        // 1420 + 21 + 60 octets ne tiennent plus dans un chemin de 1500.
        'S4 trop long pour la MTU': (json) => json
          ..['mtu'] = 1420
          ..['parameters']['S4'] = 21,
      };
      for (final entry in cases.entries) {
        final json = jsonDecode(jsonEncode(readyProfileJson()));
        entry.value(json as Map<String, dynamic>);
        expect(() => _parse(json), throwsFormatException, reason: entry.key);
      }
    });

    test('accepte le plus long S4 que la plus grande MTU laisse passer', () {
      final json = readyProfileJson()..['mtu'] = 1420;
      (json['parameters'] as Map<String, dynamic>)['S4'] = 20;
      expect(_parse(json).mtu, 1420);
    });

    test('l’erreur ne cite jamais la clé d’en-tête', () {
      final json = readyProfileJson()..['mtu'] = 1;
      try {
        _parse(json);
        fail('profil accepté');
      } on FormatException catch (error) {
        expect(error.toString(), isNot(contains(_headerKey)));
      }
    });
  });

  group('bridge', () {
    test('la préparation lie chaque clé à l’appareil attendu', () async {
      final calls = mock(_wireguard, (call) async => _clientKey);
      final bridge = WireGuardBridge();
      for (final (amneziaWg, deviceId) in [(false, null), (true, 'dev-1')]) {
        expect(
          await bridge.publicKeyForPreparation(
            accountId: 'user-1',
            amneziaWg: amneziaWg,
            deviceId: deviceId,
          ),
          _clientKey,
        );
        expect(calls.last.method, 'getPublicKeyForPreparation');
        expect(calls.last.arguments, {
          'accountId': 'user-1',
          'amneziaWg': amneziaWg,
          'expectedDeviceId': deviceId ?? '',
        });
      }
      expect(calls, hasLength(2));
    });

    test(
      'la préparation ne remplace jamais une clé via un ancien service',
      () async {
        final calls = mock(_wireguard, (call) async {
          throw PlatformException(code: 'not_implemented');
        });
        await expectLater(
          WireGuardBridge().publicKeyForPreparation(
            accountId: 'user-1',
            amneziaWg: false,
            deviceId: 'dev-1',
          ),
          throwsA(isA<PlatformException>()),
        );
        expect(calls.single.method, 'getPublicKeyForPreparation');
      },
    );

    test('connectAmneziaWG envoie le tunnel fractionné', () async {
      final calls = mock(_wireguard, (call) async => null);
      final split = SplitTunnelSettings.disabled
          .copyWith(enabled: true)
          .withAddedRange('203.0.113.0/24', error: fail)!;
      final bridge = WireGuardBridge()..configureSplitTunnel(split);
      await bridge.connectAmneziaWg(_parse(readyProfileJson()));
      expect(
        calls.single.arguments,
        allOf(
          containsPair('splitTunnelMode', 'exclude'),
          containsPair('splitTunnelRoutes', ['203.0.113.0/24']),
        ),
      );
    });

    test(
      'connectAmneziaWG envoie les arguments de connect et le profil',
      () async {
        final calls = mock(_wireguard, (call) async => null);
        final bridge = WireGuardBridge()
          ..configureNetworkProtection(
            killSwitch: true,
            dnsProtection: true,
            webRtcProtection: false,
          )
          ..configureSplitTunnel(SplitTunnelSettings.disabled);
        await bridge.connectAmneziaWg(_parse(readyProfileJson()));
        expect(calls.single.method, 'connectAmneziaWG');
        expect(Map<String, Object?>.from(calls.single.arguments as Map), {
          'deviceId': 'dev-test-01',
          'locationId': 'test-01',
          'address': '10.240.0.2/32',
          'addresses': ['10.240.0.2/32'],
          'dns': ['10.240.0.1'],
          'serverPublicKey': _serverKey,
          'endpoint': '192.0.2.10:51821',
          'allowedIps': ['0.0.0.0/0'],
          'killSwitch': true,
          'dnsProtection': true,
          'webRtcProtection': false,
          'autoReconnect': true,
          ...SplitTunnelSettings.disabled.channelArguments,
          'amneziawg': {
            'protocolVersion': '3.1',
            'mtu': 1280,
            'persistentKeepalive': 25,
            'parameters': _parameters(),
          },
        });
      },
    );

    test('demande la clé publique AmneziaWG du compte', () async {
      final calls = mock(_wireguard, (call) async => _clientKey);
      final bridge = WireGuardBridge();
      expect(
        await bridge.getOrCreateAmneziaWgPublicKey(accountId: 'user-1'),
        _clientKey,
      );
      expect(
        await bridge.recreateAmneziaWgIdentity(accountId: 'user-1'),
        _clientKey,
      );
      expect(calls.map((call) => call.method), [
        'getOrCreateAmneziaWGPublicKey',
        'recreateAmneziaWGIdentity',
      ]);
      expect(calls.first.arguments, {'accountId': 'user-1'});
    });

    test('lit le moteur annoncé par hello', () async {
      mock(
        _system,
        (call) async => {
          'amneziawg': {
            'engine': 'amneziawg-go',
            'version': '3.1.20260814',
            'protocolVersions': ['3.1'],
          },
        },
      );
      final engine = await WireGuardBridge().amneziaWgEngine();
      expect(engine?.version, '3.1.20260814');
      expect(engine?.protocolVersions, ['3.1']);
    });

    test('un service plus ancien n’annonce aucun moteur', () async {
      mock(_system, (call) async => {'stealth': null});
      expect(await WireGuardBridge().amneziaWgEngine(), isNull);
    });

    test('tunnelTransport lit un tunnel AmneziaWG', () async {
      mock(_wireguard, (call) async => {'stealth': false, 'amneziawg': true});
      final state = await WireGuardBridge().tunnelTransport();
      expect(state.stealth, isFalse);
      expect(state.amneziaWg, isTrue);
    });
  });

  group('amneziawg_profile', () {
    test('enregistre, relit et efface sous sa clé', () async {
      final values = <String, String>{};
      mock(_store, (call) async {
        final arguments = Map<String, Object?>.from(call.arguments as Map);
        final key = arguments['key'] as String;
        switch (call.method) {
          case 'read':
            return values[key];
          case 'write':
            values[key] = arguments['value'] as String;
          case 'delete':
            values.remove(key);
        }
        return null;
      });
      final store = SecureStore();
      final record = AmneziaWgProfileRecord(
        userId: 'user-1',
        publicKey: _clientKey,
        profile: _parse(readyProfileJson()),
      );
      await store.saveAmneziaWgProfile(record.encode());
      expect(values.keys, ['amneziawg_profile']);
      final read = await store.amneziaWgProfile(
        userId: 'user-1',
        deviceId: 'dev-test-01',
        protocolVersions: const ['3.1'],
      );
      expect(read?.publicKey, _clientKey);
      expect(read?.locationId, 'test-01');
      expect(read?.profile.toDaemonArgs(), record.profile.toDaemonArgs());
      // Another account, device or engine: an empty cache.
      expect(
        await store.amneziaWgProfile(
          userId: 'user-2',
          deviceId: 'dev-test-01',
          protocolVersions: const ['3.1'],
        ),
        isNull,
      );
      expect(
        await store.amneziaWgProfile(
          userId: 'user-1',
          deviceId: 'dev-other',
          protocolVersions: const ['3.1'],
        ),
        isNull,
      );
      expect(
        await store.amneziaWgProfile(
          userId: 'user-1',
          deviceId: 'dev-test-01',
          protocolVersions: const ['4.0'],
        ),
        isNull,
      );
      await store.saveAmneziaWgDeviceId('dev-test-01');
      await store.clearAmneziaWgProfile();
      expect(values, {'amneziawg_device_id': 'dev-test-01'});
      expect(await store.amneziaWgDeviceId(), 'dev-test-01');
      await store.clearAmneziaWgDeviceId();
      expect(values, isEmpty);
    });
  });
}
