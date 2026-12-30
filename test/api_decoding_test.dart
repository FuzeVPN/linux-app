// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';

void main() {
  test(
    'migration polling keeps its status, decoding and body limits',
    () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      final api = ApiClient(
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        maxResponseBytes: 256,
      );
      addTearDown(api.close);
      const valid =
          '{"migration_id":"move","device_id":"dev",'
          '"source_location_id":"a","target_location_id":"b","status":"ready"}';
      var status = HttpStatus.accepted;
      var body = valid;
      server.listen((request) async {
        await request.drain<void>();
        request.response
          ..statusCode = status
          ..headers.set(HttpHeaders.cacheControlHeader, 'no-store')
          ..write(body);
        await request.response.close();
      });

      Future<LocationMigration> poll() => api.getLocationMigration(
        token: 'synthetic',
        deviceId: 'dev',
        migrationId: 'move',
      );
      Matcher failsWith(String code) => throwsA(
        isA<ApiException>()
            .having((e) => e.statusCode, 'status', HttpStatus.badGateway)
            .having((e) => e.errorCode, 'code', code)
            .having((e) => e.observedHttpStatus, 'observed status', isNull),
      );

      // 202 is specific to starting a migration, even with a valid body.
      final invalid = failsWith('invalid_migration_response');
      await expectLater(poll(), invalid);
      status = HttpStatus.ok;
      for (final malformed in ['{', '[]', '{}']) {
        body = malformed;
        await expectLater(poll(), invalid, reason: body);
      }
      body = ' ' * 257;
      await expectLater(poll(), failsWith('response_too_large'));
      body = valid;
      expect((await poll()).status, LocationMigrationStatus.ready);
    },
  );

  test('decoded tunnel lists are immutable snapshots of the response', () {
    final dns = ['10.0.0.1'];
    final addresses = ['10.0.0.2/32', 'fd00::2/128'];
    final allowed = ['0.0.0.0/0', '::/0'];
    final config = DeviceConfiguration.fromJson({
      'device_id': 'dev',
      'server_public_key': 'synthetic',
      'endpoint': '192.0.2.1:51820',
      'address': addresses.first,
      'addresses': addresses,
      'dns': dns,
      'allowed_ips': allowed,
      'ip_families': ['ipv4', 'ipv6'],
    });
    dns.clear();
    addresses.clear();
    allowed.clear();
    expect(config.supportsIpv6, isTrue);
    expect(config.dns, ['10.0.0.1']);
    expect(config.addresses, ['10.0.0.2/32', 'fd00::2/128']);
    expect(config.allowedIps, ['0.0.0.0/0', '::/0']);
    for (final values in [config.dns, config.addresses, config.allowedIps]) {
      expect(() => values[0] = 'changed', throwsUnsupportedError);
    }
  });

  test('unknown catalogue values do not imply WireGuard or reorder offers', () {
    Location read(List<Object?> protocols) => Location.fromJson({
      'id': 'test',
      'city': 'Test',
      'country_code': 'FR',
      'display_name': 'Test',
      'supported_protocols': protocols,
      'supported_ip_families': ['ipv6', null, 'future', 'ipv4', 'ipv6'],
    });
    expect(read([]).supportedProtocols, {VpnProtocol.wireGuard});
    expect(read(['future', 1]).supportedProtocols, isEmpty);
    final result = read(['openvpn', null, 'future', 'wireguard', 'openvpn']);
    expect(result.supportedProtocols.toList(), [
      VpnProtocol.openVpn,
      VpnProtocol.wireGuard,
    ]);
    expect(result.supportedIpFamilies.toList(), [IpFamily.ipv6, IpFamily.ipv4]);
  });
}
