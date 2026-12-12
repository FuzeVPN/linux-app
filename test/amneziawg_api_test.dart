// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';

import 'amneziawg_test.dart' show readyProfileJson;

typedef _Received = ({String method, String path, String body});

/// One local API answering every request with [status], [body] and
/// [headers]. No Flutter binding here: it would answer every HTTP request
/// with 400.
Future<(ApiClient, List<_Received>)> _serve({
  int status = HttpStatus.ok,
  Object? body,
  Map<String, String> headers = const {'cache-control': 'no-store'},
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  addTearDown(() => server.close(force: true));
  final received = <_Received>[];
  server.listen((request) async {
    received.add((
      method: request.method,
      path: request.uri.path,
      body: await utf8.decoder.bind(request).join(),
    ));
    request.response.statusCode = status;
    headers.forEach(request.response.headers.set);
    request.response.headers.contentType = ContentType.json;
    if (body != null) request.response.write(jsonEncode(body));
    await request.response.close();
  });
  final api = ApiClient(
    baseUri: Uri.parse('http://${server.address.address}:${server.port}/'),
  );
  addTearDown(api.close);
  return (api, received);
}

Matcher _apiError(String code) =>
    isA<ApiException>().having((error) => error.errorCode, 'errorCode', code);

void main() {
  group('catalogue AmneziaWG', () {
    test('se lit dans GET /v1/locations', () async {
      final (api, received) = await _serve(
        body: {
          'locations': [
            {
              'id': 'test-01',
              'city': 'Ville',
              'country_code': 'FR',
              'display_name': 'Test',
              'supported_protocols': [
                'wireguard',
                'openvpn',
                'browser_proxy',
                'amneziawg',
              ],
              'supported_ip_families': ['ipv4', 'ipv6'],
              'protocol_capabilities': {
                'amneziawg': {
                  'protocol_versions': ['3.1'],
                  'supported_ip_families': ['ipv4', 'ipv6'],
                },
              },
            },
            {
              'id': 'test-02',
              'city': 'Ville',
              'country_code': 'FR',
              'display_name': 'Test 2',
              'supported_protocols': ['wireguard', 'openvpn'],
              'supported_ip_families': ['ipv4', 'ipv6'],
            },
          ],
        },
      );
      final catalog = await api.amneziaWgCatalog();
      expect(catalog.locationIdsFor(const ['3.1']), {'test-01'});
      expect(catalog.ipFamiliesFor('test-01'), {IpFamily.ipv4, IpFamily.ipv6});
      expect(received.single.method, 'GET');
      expect(received.single.path, '/v1/locations');
    });
  });

  group('profil AmneziaWG', () {
    test('rattache le profil à l’appareil avec la clé AmneziaWG', () async {
      final (api, received) = await _serve(
        status: HttpStatus.created,
        body: readyProfileJson(deviceId: 'dev_1'),
      );
      final answer = await api.attachAmneziaWgProfile(
        token: 'synthetic-token',
        deviceId: 'dev_1',
        publicKey: 'client-public-key',
        protocolVersion: '3.1',
      );
      expect(answer.profile.ready, isTrue);
      expect(received.single.method, 'POST');
      expect(received.single.path, '/v1/devices/dev_1/profiles/amneziawg');
      expect(jsonDecode(received.single.body), {
        'public_key': 'client-public-key',
        'protocol_version': '3.1',
        'ip_families': ['ipv4'],
      });
    });

    test('demande IPv6 aussi en double pile', () async {
      final (api, received) = await _serve(
        status: HttpStatus.created,
        body: readyProfileJson(deviceId: 'dev_1'),
      );
      await api.attachAmneziaWgProfile(
        token: 'synthetic-token',
        deviceId: 'dev_1',
        publicKey: 'client-public-key',
        protocolVersion: '3.1',
        dualStack: true,
      );
      expect(jsonDecode(received.single.body)['ip_families'], ['ipv4', 'ipv6']);
    });

    test('un 202 en cours d’activation donne le délai à attendre', () async {
      final (api, _) = await _serve(
        status: HttpStatus.accepted,
        headers: const {'cache-control': 'no-store', 'retry-after': '2'},
        body: {
          'schema_version': 1,
          'protocol': 'amneziawg',
          'protocol_version': '3.1',
          'device_id': 'dev_1',
          'location_id': 'test-01',
          'state': 'activating',
        },
      );
      final answer = await api.amneziaWgProfile(
        token: 'synthetic-token',
        deviceId: 'dev_1',
        protocolVersions: const ['3.1'],
      );
      expect(answer.profile.ready, isFalse);
      expect(answer.retryAfterSeconds, 2);
    });

    test('refuse un profil sans no-store ou mal formé', () async {
      final (cached, _) = await _serve(
        headers: const {'cache-control': 'max-age=60'},
        body: readyProfileJson(deviceId: 'dev_1'),
      );
      await expectLater(
        cached.amneziaWgProfile(
          token: 'synthetic-token',
          deviceId: 'dev_1',
          protocolVersions: const ['3.1'],
        ),
        throwsA(_apiError('invalid_amneziawg_profile')),
      );
      final (other, _) = await _serve(
        body: readyProfileJson(deviceId: 'dev_other'),
      );
      await expectLater(
        other.amneziaWgProfile(
          token: 'synthetic-token',
          deviceId: 'dev_1',
          protocolVersions: const ['3.1'],
        ),
        throwsA(_apiError('invalid_amneziawg_profile')),
      );
    });

    test('retire le profil', () async {
      final (api, received) = await _serve(status: HttpStatus.noContent);
      await api.revokeAmneziaWgProfile(
        token: 'synthetic-token',
        deviceId: 'dev_1',
      );
      expect(received.single.method, 'DELETE');
      expect(received.single.path, '/v1/devices/dev_1/profiles/amneziawg');
    });
  });
}
