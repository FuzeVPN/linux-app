// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/connectivity_probe.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';
import 'package:fuzevpn_linux/core/split_tunnel.dart';
import 'package:fuzevpn_linux/core/wireguard_bridge.dart';

import 'support/stealth_fixtures.dart';

const _wireguard = MethodChannel('com.fuzevpn/windows_wireguard');
const _system = MethodChannel('com.fuzevpn/linux_system');
const _store = MethodChannel('com.fuzevpn/windows_secure_store');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  /// Answers [channel] with [handler] and records its calls.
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

  group('wireguard.connectStealth', () {
    test('envoie les arguments de connect plus le transport furtif', () async {
      final calls = mock(
        _wireguard,
        (call) async => {
          'entryId': 'ent_3f9a',
          'transport': 'vless-reality-xhttp',
        },
      );
      final bridge = WireGuardBridge()
        ..configureNetworkProtection(
          killSwitch: true,
          dnsProtection: false,
          webRtcProtection: true,
        )
        ..configureSplitTunnel(SplitTunnelSettings.disabled);
      final entries = stealthEntries();

      final result = await bridge.connectStealth(
        dualStackConfiguration,
        entries,
      );
      await bridge.connect(dualStackConfiguration);

      expect(result.entryId, 'ent_3f9a');
      expect(result.transport, 'vless-reality-xhttp');
      expect(calls.map((call) => call.method), ['connectStealth', 'connect']);
      final stealthArgs = Map<String, Object?>.from(
        calls.first.arguments as Map,
      );
      final connectArgs = Map<String, Object?>.from(
        calls.last.arguments as Map,
      );
      // Everything `connect` sends, the real endpoint included, plus the
      // stealth entries: the service builds the loopback endpoint itself.
      expect(stealthArgs['stealth'], entries.toDaemonArgs());
      expect(stealthArgs..remove('stealth'), connectArgs);
      expect(connectArgs, {
        'deviceId': 'dev_1',
        'address': '10.8.0.2/32',
        'addresses': ['10.8.0.2/32', 'fd00::2/128'],
        'dns': ['10.8.0.1'],
        'serverPublicKey': 'server-public-key',
        'endpoint': '203.0.113.10:51820',
        'allowedIps': ['0.0.0.0/0', '::/0'],
        'killSwitch': true,
        'dnsProtection': false,
        'webRtcProtection': true,
        'autoReconnect': true,
        ...SplitTunnelSettings.disabled.channelArguments,
      });
    });

    test('une erreur du service reste une PlatformException', () async {
      mock(
        _wireguard,
        (call) async => throw PlatformException(code: 'stealth_entries_failed'),
      );
      await expectLater(
        WireGuardBridge().connectStealth(
          singleStackConfiguration,
          stealthEntries(),
        ),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'stealth_entries_failed',
          ),
        ),
      );
    });
  });

  test('updateStealthEntries names the connection it renews', () async {
    final calls = mock(_wireguard, (call) async => true);
    final entries = stealthEntries();
    await WireGuardBridge().updateStealthEntries(
      accountId: 'user-1',
      configuration: dualStackConfiguration,
      entries: entries,
    );
    expect(calls.single.method, 'updateStealthEntries');
    expect(calls.single.arguments, {
      'accountId': 'user-1',
      'deviceId': 'dev_1',
      'serverPublicKey': 'server-public-key',
      'endpoint': '203.0.113.10:51820',
      'stealth': entries.toDaemonArgs(),
    });
  });

  group('wireguard.tunnelTransport', () {
    test('lit le transport du tunnel courant', () async {
      final calls = mock(
        _wireguard,
        (call) async => {
          'stealth': true,
          'entryId': 'ent_3f9a',
          'transport': 'vless-reality-raw',
        },
      );
      final state = await WireGuardBridge().tunnelTransport();
      expect(calls.single.method, 'tunnelTransport');
      expect(calls.single.arguments, isNull);
      expect(state.stealth, isTrue);
      expect(state.entryId, 'ent_3f9a');
      expect(state.transport, 'vless-reality-raw');
    });

    test(
      'un service ancien (not_implemented) n’a pas de tunnel furtif',
      () async {
        mock(
          _wireguard,
          (call) async => throw PlatformException(code: 'not_implemented'),
        );
        expect((await WireGuardBridge().tunnelTransport()).stealth, isFalse);
      },
    );

    test('un service injoignable laisse l’état inconnu', () async {
      mock(
        _wireguard,
        (call) async => throw PlatformException(code: 'broker_unavailable'),
      );
      await expectLater(
        WireGuardBridge().tunnelTransport(),
        throwsA(isA<PlatformException>()),
      );
    });

    test('Windows n’a pas de tunnel furtif et ne demande rien', () async {
      PlatformFeatures.debugLinuxOverride = false;
      final calls = mock(_wireguard, (call) async => {'stealth': true});
      expect((await WireGuardBridge().tunnelTransport()).stealth, isFalse);
      expect(calls, isEmpty);
    });
  });

  group('system.hello', () {
    test('donne le moteur furtif du service', () async {
      final calls = mock(
        _system,
        (call) async => {
          'version': '1.0.2',
          'protocol': 1,
          'stealth': {
            'engine': 'xray-core',
            'version': '26.11.9',
            'transports': ['vless-reality-raw', 'vless-reality-xhttp'],
          },
        },
      );
      final engine = await WireGuardBridge().stealthEngine();
      expect(calls.single.method, 'hello');
      expect(engine?.version, '26.11.9');
      expect(engine?.supportedTransports, stealthTransportTypes);
    });

    test('un service ancien n’a pas de moteur', () async {
      mock(_system, (call) async => {'version': '1.0.1', 'protocol': 1});
      expect(await WireGuardBridge().stealthEngine(), isNull);
    });

    test('Windows n’a pas de moteur et ne demande rien', () async {
      PlatformFeatures.debugLinuxOverride = false;
      final calls = mock(_system, (call) async => <String, Object?>{});
      expect(await WireGuardBridge().stealthEngine(), isNull);
      expect(calls, isEmpty);
    });
  });

  group('system.connectivity', () {
    test('traduit chaque état du service', () async {
      for (final (answer, expected) in [
        ('online', ConnectivityState.online),
        ('offline', ConnectivityState.offline),
        ('captivePortal', ConnectivityState.captivePortal),
        ('unknown', ConnectivityState.unknown),
        ('somethingElse', ConnectivityState.unknown),
      ]) {
        final calls = mock(_system, (call) async => {'state': answer});
        expect(await const ConnectivityProbe().check(), expected);
        expect(calls.single.method, 'connectivity');
      }
    });

    test('un service ancien, une erreur ou Windows donnent unknown', () async {
      mock(
        _system,
        (call) async => throw PlatformException(code: 'not_implemented'),
      );
      expect(
        await const ConnectivityProbe().check(),
        ConnectivityState.unknown,
      );

      mock(
        _system,
        (call) async => throw PlatformException(code: 'broker_unavailable'),
      );
      expect(
        await const ConnectivityProbe().check(),
        ConnectivityState.unknown,
      );

      mock(_system, (call) async => null);
      expect(
        await const ConnectivityProbe().check(),
        ConnectivityState.unknown,
      );

      PlatformFeatures.debugLinuxOverride = false;
      final calls = mock(_system, (call) async => {'state': 'online'});
      expect(
        await const ConnectivityProbe().check(),
        ConnectivityState.unknown,
      );
      expect(calls, isEmpty);
    });

    test('network_unavailable dit déjà que l’ordinateur est hors ligne', () {
      expect(
        ConnectivityProbe.reportsOffline(
          PlatformException(code: 'network_unavailable'),
        ),
        isTrue,
      );
      expect(
        ConnectivityProbe.reportsOffline(
          const ApiException(
            statusCode: 503,
            errorCode: 'api_resolution_unavailable',
            localErrorCode: 'network_unavailable',
          ),
        ),
        isTrue,
      );
      for (final error in <Object>[
        PlatformException(code: 'tunnel_handshake_timeout'),
        const ApiException(
          statusCode: 503,
          errorCode: 'api_resolution_unavailable',
          localErrorCode: 'api_bootstrap_unavailable',
        ),
        const ApiException(statusCode: 503, errorCode: 'network_unavailable'),
        StateError('network_unavailable'),
      ]) {
        expect(ConnectivityProbe.reportsOffline(error), isFalse);
      }
    });
  });

  group('stealth_cache', () {
    test('enregistre, relit et efface sous la clé stealth_cache', () async {
      final values = <String, String>{};
      final calls = mock(_store, (call) async {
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
      final record = stealthCacheRecord(configuration: dualStackConfiguration);

      expect(
        await store.stealthCache(userId: 'user-1', deviceId: 'dev_1'),
        isNull,
      );
      await store.saveStealthCache(record.encode());
      expect(values.keys, ['stealth_cache']);
      expect(await store.readStealthCache(), record.encode());
      final read = await store.stealthCache(
        userId: 'user-1',
        deviceId: 'dev_1',
      );
      expect(read?.entries.sameCredentials(record.entries), isTrue);
      expect(read?.configuration.supportsIpv6, isTrue);
      // Another account or device of the same Linux user: an empty cache.
      expect(
        await store.stealthCache(userId: 'user-2', deviceId: 'dev_1'),
        isNull,
      );
      expect(
        await store.stealthCache(userId: 'user-1', deviceId: 'dev_2'),
        isNull,
      );
      await store.clearStealthCache();
      expect(values, isEmpty);
      expect(calls.map((call) => (call.arguments as Map)['key']).toSet(), {
        'stealth_cache',
      });
    });

    test(
      'un contenu illisible ou une lecture en échec est un cache vide',
      () async {
        mock(_store, (call) async => '{"version":1');
        final store = SecureStore();
        expect(
          await store.stealthCache(userId: 'user-1', deviceId: 'dev_1'),
          isNull,
        );

        mock(
          _store,
          (call) async => throw PlatformException(code: 'store_unavailable'),
        );
        expect(
          await store.stealthCache(userId: 'user-1', deviceId: 'dev_1'),
          isNull,
        );
      },
    );

    test('refuse plus de 64 Kio sans rien écrire', () async {
      final calls = mock(_store, (call) async => null);
      final value = jsonEncode({'padding': 'x' * (64 * 1024)});
      await expectLater(
        SecureStore().saveStealthCache(value),
        throwsFormatException,
      );
      expect(calls, isEmpty);
    });
  });
}
