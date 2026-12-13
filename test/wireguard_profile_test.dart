// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';

const _store = MethodChannel('com.fuzevpn/windows_secure_store');
final _localKey = base64Encode(List.filled(32, 1));
final _serverKey = base64Encode(List.filled(32, 2));
final _rotatedKey = base64Encode(List.filled(32, 3));

WireGuardProfileRecord _record({bool dualStack = false}) =>
    WireGuardProfileRecord(
      userId: 'usr:1',
      publicKey: _localKey,
      locationId: 'paris-01',
      configuration: DeviceConfiguration(
        deviceId: 'dev_1',
        address: '10.8.0.2/32',
        addresses: dualStack ? const ['10.8.0.2/32', 'fd00::2/128'] : const [],
        ipFamilies: dualStack ? dualStackIpFamilies : const [IpFamily.ipv4],
        dns: const ['10.8.0.1'],
        serverPublicKey: _serverKey,
        endpoint: '203.0.113.1:51820',
        allowedIps: ['0.0.0.0/0', if (dualStack) '::/0'],
      ),
    );

WireGuardProfileRecord? _decode(
  String? value, {
  String userId = 'usr:1',
  String deviceId = 'dev_1',
  String locationId = 'paris-01',
  String? publicKey,
}) => WireGuardProfileRecord.decode(
  value,
  userId: userId,
  deviceId: deviceId,
  locationId: locationId,
  publicKey: publicKey ?? _localKey,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(_store, null));

  for (final dualStack in [false, true]) {
    test('static activation survives a restart, IPv6 = $dualStack', () async {
      final values = <String, String>{};
      messenger.setMockMethodCallHandler(_store, (call) async {
        final arguments = call.arguments as Map;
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
      final original = _record(dualStack: dualStack);
      await SecureStore().saveWireGuardProfile(original.encode());
      expect(values.keys, ['wireguard_profile']);
      final store = SecureStore();
      final record = await store.wireGuardProfile(
        userId: original.userId,
        deviceId: original.deviceId,
        locationId: original.locationId,
        publicKey: original.publicKey,
      );
      expect(record?.encode(), original.encode());
      expect(record?.configuration.supportsIpv6, dualStack);
      expect(record?.configuration.serverPublicKey, _serverKey);
      expect(record?.configuration.endpoint, original.configuration.endpoint);
      expect(
        record?.configuration.effectiveAddresses,
        original.configuration.effectiveAddresses,
      );
      await store.clearWireGuardProfile();
      expect(values, isEmpty);
    });
  }

  test(
    'an activation is bound to the account, node, device and public key',
    () {
      final value = _record().encode();
      expect(_decode(value, userId: 'usr:2'), isNull);
      expect(_decode(value, locationId: 'paris-02'), isNull);
      expect(_decode(value, deviceId: 'dev_2'), isNull);
      expect(_decode(value, publicKey: _rotatedKey), isNull);
      expect(_decode(null), isNull);
      expect(_decode('{"version":1'), isNull);
      final json = jsonDecode(value) as Map<String, dynamic>;
      expect(_decode(jsonEncode({...json, 'version': 2})), isNull);
      expect(
        _decode(jsonEncode({...json, 'publicKey': 'bad'}), publicKey: 'bad'),
        isNull,
      );
      for (final invalid in [
        {'device_id': 'dev_2'},
        {'address': 'broken'},
        {
          'addresses': ['10.8.0.3/32'],
        },
        {
          'ip_families': ['ipv6'],
        },
        {
          'allowed_ips': ['::/0'],
        },
        {
          'dns': ['malformed'],
        },
        {'server_public_key': 'bad'},
        {'endpoint': '203.0.113.1:99999'},
        {'endpoint': '203.0.113.1'},
      ]) {
        final corrupt = jsonEncode({
          ...json,
          'configuration': {...json['configuration'] as Map, ...invalid},
        });
        expect(_decode(corrupt), isNull, reason: invalid.keys.single);
      }
    },
  );

  test('unavailable cache is empty and oversized writes stay local', () async {
    final calls = <String>[];
    messenger.setMockMethodCallHandler(_store, (call) async {
      calls.add(call.method);
      throw PlatformException(code: 'invalid_argument');
    });
    final store = SecureStore();
    expect(
      await store.wireGuardProfile(
        userId: 'usr:1',
        deviceId: 'dev_1',
        locationId: 'paris-01',
        publicKey: _localKey,
      ),
      isNull,
    );
    await expectLater(
      store.saveWireGuardProfile('x' * (16 * 1024 + 1)),
      throwsFormatException,
    );
    expect(calls, ['read']);
  });
}
