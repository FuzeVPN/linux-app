// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/amneziawg_models.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';

import 'amneziawg_test.dart' show readyProfileJson;

typedef _Received = ({
  String method,
  String path,
  String body,
  bool authorized,
});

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
      authorized:
          request.headers.value(HttpHeaders.authorizationHeader) ==
          'Bearer synthetic-token',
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

const _activating = {
  'schema_version': 1,
  'protocol': 'amneziawg',
  'protocol_version': '3.1',
  'device_id': 'dev_1',
  'location_id': 'test-01',
  'state': 'activating',
};

const _wireGuardConfig = {
  'device_id': 'dev_1',
  'address': '10.10.0.2/32',
  'dns': ['10.10.0.1'],
  'server_public_key': 'server-public-key',
  'endpoint': '192.0.2.10:51820',
  'allowed_ips': ['0.0.0.0/0'],
};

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

  group('création AmneziaWG', () {
    Future<AmneziaWgProfileAnswer> create(
      ApiClient api, {
      bool dualStack = false,
    }) => api.createAmneziaWgDevice(
      token: 'synthetic-token',
      name: 'Linux',
      locationId: 'test-01',
      publicKey: 'awg-public-key',
      protocolVersion: '3.1',
      dualStack: dualStack,
    );

    for (final status in [HttpStatus.created, HttpStatus.ok]) {
      test(
        'crée ou retrouve un appareil sur la route commune ($status)',
        () async {
          final (api, received) = await _serve(
            status: status,
            body: readyProfileJson(deviceId: 'dev_1'),
          );
          final answer = await create(api);
          expect(answer.profile.ready, isTrue);
          expect(answer.profile.deviceId, 'dev_1');
          expect(received.single.method, 'POST');
          expect(received.single.path, '/v1/devices');
          expect(received.single.authorized, isTrue);
          expect(jsonDecode(received.single.body), {
            'protocol': 'amneziawg',
            'name': 'Linux',
            'location_id': 'test-01',
            'public_key': 'awg-public-key',
            'protocol_version': '3.1',
            'ip_families': ['ipv4'],
          });
        },
      );
    }

    test(
      'conserve l’identifiant et le délai pendant l’activation (202)',
      () async {
        final (api, received) = await _serve(
          status: HttpStatus.accepted,
          headers: const {
            'cache-control': 'no-store',
            'retry-after': '2',
            'location': '/v1/devices/dev_1/profiles/amneziawg',
          },
          body: _activating,
        );
        final answer = await create(api, dualStack: true);
        expect(answer.profile.ready, isFalse);
        expect(answer.profile.deviceId, 'dev_1');
        expect(answer.profile.locationId, 'test-01');
        expect(answer.retryAfterSeconds, 2);
        expect(jsonDecode(received.single.body)['ip_families'], [
          'ipv4',
          'ipv6',
        ]);
      },
    );

    test(
      'refuse un autre emplacement, un ID invalide ou un 202 prêt',
      () async {
        for (final body in [
          {..._activating, 'location_id': 'test-02'},
          {..._activating, 'device_id': 'dev/1'},
          {..._activating, 'device_id': ''},
          {..._activating, 'protocol_version': '1.0'},
          readyProfileJson(),
        ]) {
          final (api, _) = await _serve(
            status: HttpStatus.accepted,
            body: body,
          );
          await expectLater(
            create(api),
            throwsA(_apiError('invalid_amneziawg_profile')),
          );
        }
        final (api, _) = await _serve(
          status: HttpStatus.created,
          body: {...readyProfileJson(), 'location_id': 'test-02'},
        );
        await expectLater(
          create(api),
          throwsA(_apiError('invalid_amneziawg_profile')),
        );
      },
    );

    test('refuse un Location de suivi pour un autre appareil', () async {
      final (api, received) = await _serve(
        status: HttpStatus.accepted,
        headers: const {
          'cache-control': 'no-store',
          'location': '/v1/devices/dev_2/profiles/amneziawg',
        },
        body: _activating,
      );
      await expectLater(
        create(api),
        throwsA(_apiError('invalid_amneziawg_profile')),
      );
      expect(received.single.path, '/v1/devices');
    });

    test('transmet le délai de reprise indiqué par le serveur', () async {
      final (api, received) = await _serve(
        status: HttpStatus.serviceUnavailable,
        headers: const {'retry-after': '2'},
        body: {'error': 'node_unavailable'},
      );
      await expectLater(
        create(api),
        throwsA(
          isA<ApiException>()
              .having((error) => error.errorCode, 'code', 'node_unavailable')
              .having((error) => error.retryAfterSeconds, 'délai', 2),
        ),
      );
      expect(received.single.path, '/v1/devices');
    });
  });

  group('rattachement WireGuard', () {
    Future<DeviceConfiguration> attach(
      ApiClient api, {
      List<IpFamily>? families,
    }) => api.attachWireGuardProfile(
      token: 'synthetic-token',
      deviceId: 'dev_1',
      publicKey: 'wg-public-key',
      ipFamilies: families,
    );

    test(
      '201 ajoute le profil sur le même appareil, 200 le retrouve',
      () async {
        for (final status in [HttpStatus.created, HttpStatus.ok]) {
          final dual = status == HttpStatus.created;
          final (api, received) = await _serve(
            status: status,
            body: {
              ..._wireGuardConfig,
              if (dual) ...{
                'addresses': ['10.10.0.2/32', 'fd00::2/128'],
                'allowed_ips': ['0.0.0.0/0', '::/0'],
                'ip_families': ['ipv4', 'ipv6'],
              },
            },
          );
          final config = await attach(
            api,
            families: dual ? dualStackIpFamilies : null,
          );
          expect(config.deviceId, 'dev_1');
          expect(config.supportsIpv6, dual);
          expect(received.single.method, 'POST');
          expect(received.single.path, '/v1/devices/dev_1/profiles/wireguard');
          expect(received.single.authorized, isTrue);
          expect(jsonDecode(received.single.body), {
            'public_key': 'wg-public-key',
            if (dual) 'ip_families': ['ipv4', 'ipv6'],
          });
        }
      },
    );

    test(
      'refuse un autre appareil, un 202, une réponse en cache ou une perte IPv6',
      () async {
        final invalid = throwsA(_apiError('invalid_device_configuration'));
        final (other, _) = await _serve(
          body: {..._wireGuardConfig, 'device_id': 'dev_2'},
        );
        final (pending, _) = await _serve(
          status: HttpStatus.accepted,
          body: _wireGuardConfig,
        );
        final (cached, _) = await _serve(
          headers: const {},
          body: _wireGuardConfig,
        );
        final (single, _) = await _serve(body: _wireGuardConfig);
        await expectLater(attach(other), invalid);
        await expectLater(attach(pending), invalid);
        await expectLater(attach(cached), invalid);
        await expectLater(
          attach(single, families: dualStackIpFamilies),
          invalid,
        );
      },
    );

    test('transmet le conflit de clé sans créer un autre appareil', () async {
      final (api, received) = await _serve(
        status: HttpStatus.conflict,
        body: {'error': 'wireguard_profile_exists'},
      );
      await expectLater(
        attach(api),
        throwsA(_apiError('wireguard_profile_exists')),
      );
      expect(received.single.path, '/v1/devices/dev_1/profiles/wireguard');
    });
  });

  group('métadonnées des profils', () {
    const awg = {'protocol': 'amneziawg', 'status': 'active'};
    const profiles = [
      {'protocol': 'wireguard', 'status': 'active'},
      {'protocol': 'browser_proxy', 'status': 'active'},
      {'protocol': 'future_protocol', 'status': 'active'},
      {'protocol': 'openvpn', 'status': 'active'},
      awg,
    ];

    test(
      'les deux listes ignorent les protocoles inconnus et lisent AmneziaWG sans date',
      () async {
        final (api, _) = await _serve(
          body: {
            'limit': 5,
            'devices': [
              {'device_id': 'dev_1', 'profiles': profiles},
              {
                'device_id': 'dev_2',
                'kind': 'vpn',
                'profiles': [awg],
              },
              {'device_id': 'dev_3'},
              {'device_id': 'dev_4', 'profiles': []},
            ],
          },
        );
        final list = await api.devices('synthetic-token');
        expect(list.limit, 5);
        expect(list.devices.map((d) => d.hasWireGuardProfile), [
          true,
          false,
          null,
          false,
        ]);
        expect(list.devices.map((d) => d.hasOpenVpnProfile), [
          true,
          false,
          null,
          false,
        ]);
        expect(list.devices.map((d) => d.hasAmneziaWgProfile), [
          true,
          true,
          null,
          false,
        ]);

        final (detail, _) = await _serve(
          body: {'device_id': 'dev_1', 'profiles': profiles},
        );
        final result = await detail.deviceProfiles(
          token: 'synthetic-token',
          deviceId: 'dev_1',
        );
        expect(result.profiles.length, 3);
        expect(result.hasWireGuardProfile, isTrue);
        expect(result.hasOpenVpnProfile, isTrue);
        expect(result.hasAmneziaWgProfile, isTrue);
      },
    );

    test('les profils inactifs ne sont pas réutilisables', () {
      final result = DeviceProfiles.fromJson({
        'profiles': [
          {'protocol': 'wireguard', 'status': 'revoked'},
          {'protocol': 'openvpn', 'status': 'inactive'},
          {'protocol': 'amneziawg'},
        ],
      });
      expect(result.hasWireGuardProfile, isFalse);
      expect(result.hasOpenVpnProfile, isFalse);
      expect(result.hasAmneziaWgProfile, isFalse);
    });

    test('refuse les profils attribués à un autre appareil', () async {
      final (api, _) = await _serve(
        body: {'device_id': 'dev_2', 'profiles': profiles},
      );
      await expectLater(
        api.deviceProfiles(token: 'synthetic-token', deviceId: 'dev_1'),
        throwsA(_apiError('invalid_api_response')),
      );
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

    for (final status in [HttpStatus.ok, HttpStatus.accepted]) {
      test(
        'la lecture en activation donne le délai à attendre ($status)',
        () async {
          final (api, received) = await _serve(
            status: status,
            headers: const {'cache-control': 'no-store', 'retry-after': '2'},
            body: _activating,
          );
          final answer = await api.amneziaWgProfile(
            token: 'synthetic-token',
            deviceId: 'dev_1',
            protocolVersions: const ['3.1'],
          );
          expect(received.single.method, 'GET');
          expect(received.single.path, '/v1/devices/dev_1/profiles/amneziawg');
          expect(answer.profile.ready, isFalse);
          expect(answer.retryAfterSeconds, 2);
        },
      );
    }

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

    test('202 ne confirme pas le retrait du profil', () async {
      final (api, _) = await _serve(status: HttpStatus.accepted);
      await expectLater(
        api.revokeAmneziaWgProfile(token: 'synthetic-token', deviceId: 'dev_1'),
        throwsA(_apiError('invalid_api_response')),
      );
    });
  });
}
