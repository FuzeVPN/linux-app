// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/local_diagnostic_trace.dart';
import 'package:fuzevpn_linux/core/models.dart';

import 'support/stealth_fixtures.dart';

typedef _Received = ({
  String method,
  String path,
  String? authorization,
  String? contentType,
  String body,
});

/// One local API answering every request with [status], [body] and
/// [headers]. No Flutter binding here: it would answer every HTTP request
/// with 400.
Future<(ApiClient, List<_Received>)> _serve({
  int status = HttpStatus.ok,
  Object? body,
  String? rawBody,
  Map<String, String> headers = const {'cache-control': 'no-store'},
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  addTearDown(() => server.close(force: true));
  final received = <_Received>[];
  server.listen((request) async {
    received.add((
      method: request.method,
      path: request.uri.path,
      authorization: request.headers.value(HttpHeaders.authorizationHeader),
      contentType: request.headers.contentType?.mimeType,
      body: await utf8.decoder.bind(request).join(),
    ));
    request.response.statusCode = status;
    headers.forEach(request.response.headers.set);
    request.response.headers.contentType = ContentType.json;
    request.response.write(rawBody ?? jsonEncode(body));
    await request.response.close();
  });
  final api = ApiClient(
    baseUri: Uri.parse('http://${server.address.address}:${server.port}/'),
  );
  addTearDown(api.close);
  return (api, received);
}

Future<StealthEntries> _requestEntries(ApiClient api) =>
    api.deviceStealthEntries(
      token: 'synthetic-token',
      deviceId: 'dev_1',
      transports: stealthTransportTypes,
      engineVersion: '26.11.9',
    );

Matcher _apiError(
  String code, {
  required int status,
  int? observed,
  int? retryAfter,
}) => isA<ApiException>()
    .having((error) => error.errorCode, 'errorCode', code)
    .having((error) => error.statusCode, 'statusCode', status)
    .having((error) => error.observedHttpStatus, 'observedHttpStatus', observed)
    .having(
      (error) => error.retryAfterSeconds,
      'retryAfterSeconds',
      retryAfter,
    );

void main() {
  group('GET /v1/me/stealth', () {
    test('lit la disponibilité avec la session', () async {
      final (api, received) = await _serve(body: stealthAvailabilityJson());
      final availability = await api.stealthAvailability('synthetic-token');
      expect(availability.available, isTrue);
      expect(availability.locationIds, {'frankfurt-01', 'warsaw-01'});
      expect(availability.engineMinVersion, '26.11.9');
      expect(received, hasLength(1));
      expect(received.single.method, 'GET');
      expect(received.single.path, '/v1/me/stealth');
      expect(received.single.authorization, 'Bearer synthetic-token');
      expect(received.single.body, isEmpty);
    });

    test('{"available":false} n’est pas une erreur', () async {
      final (api, _) = await _serve(rawBody: '{"available":false}');
      final availability = await api.stealthAvailability('synthetic-token');
      expect(availability.available, isFalse);
    });

    test('seul un 404 dit que l’API ignore le mode', () async {
      final (api, _) = await _serve(
        status: HttpStatus.notFound,
        rawBody: '404 page not found',
        headers: const {},
      );
      await expectLater(
        api.stealthAvailability('synthetic-token'),
        throwsA(_apiError('api_error', status: 404, observed: 404)),
      );
    });

    test('refuse une réponse sans Cache-Control no-store', () async {
      final (api, _) = await _serve(
        body: stealthAvailabilityJson(),
        headers: const {'cache-control': 'private, max-age=60'},
      );
      await expectLater(
        api.stealthAvailability('synthetic-token'),
        throwsA(_apiError('invalid_stealth_response', status: 502)),
      );
    });

    test('une forme inattendue est invalid_stealth_response', () async {
      for (final rawBody in [
        '{"available":"yes"}',
        '[]',
        'not json',
        jsonEncode(stealthAvailabilityJson()..remove('engine')),
      ]) {
        final (api, _) = await _serve(rawBody: rawBody);
        await expectLater(
          api.stealthAvailability('synthetic-token'),
          throwsA(_apiError('invalid_stealth_response', status: 502)),
          reason: rawBody,
        );
      }
    });

    test('garde le code d’une erreur passagère', () async {
      final (api, _) = await _serve(
        status: HttpStatus.tooManyRequests,
        body: {'error': 'rate_limited'},
      );
      await expectLater(
        api.stealthAvailability('synthetic-token'),
        throwsA(_apiError('rate_limited', status: 429, observed: 429)),
      );
    });
  });

  group('POST /v1/devices/{id}/stealth', () {
    test('envoie la capacité déclarée et lit les entrées', () async {
      final (api, received) = await _serve(body: stealthEntriesJson());
      final entries = await _requestEntries(api);
      expect(entries.deviceId, 'dev_1');
      expect(entries.entries, hasLength(2));
      expect(entries.source, stealthEntriesJson());
      expect(received, hasLength(1));
      final request = received.single;
      expect(request.method, 'POST');
      expect(request.path, '/v1/devices/dev_1/stealth');
      expect(request.authorization, 'Bearer synthetic-token');
      expect(request.contentType, 'application/json');
      expect(
        request.body,
        '{"transports":["vless-reality-raw","vless-reality-xhttp"],'
        '"engine_version":"26.11.9"}',
      );
    });

    test('404 : ne plus demander d’entrées pour cet appareil', () async {
      final (api, _) = await _serve(
        status: HttpStatus.notFound,
        body: {'error': 'not_found'},
      );
      await expectLater(
        _requestEntries(api),
        throwsA(_apiError('not_found', status: 404, observed: 404)),
      );
    });

    test('les codes 409 du contrat restent distincts', () async {
      for (final code in [
        'stealth_unavailable',
        'stealth_engine_outdated',
        'device_not_wireguard',
        'account_changed_concurrently',
        'account_login_required',
      ]) {
        final (api, _) = await _serve(
          status: HttpStatus.conflict,
          body: {'error': code},
        );
        await expectLater(
          _requestEntries(api),
          throwsA(_apiError(code, status: 409, observed: 409)),
          reason: code,
        );
      }
    });

    test('429 garde Retry-After', () async {
      final (api, _) = await _serve(
        status: HttpStatus.tooManyRequests,
        body: {'error': 'rate_limited'},
        headers: const {'retry-after': '17', 'cache-control': 'no-store'},
      );
      await expectLater(
        _requestEntries(api),
        throwsA(
          _apiError('rate_limited', status: 429, observed: 429, retryAfter: 17),
        ),
      );
    });

    test(
      '400 invalid_stealth_request reste une erreur de l’application',
      () async {
        final (api, _) = await _serve(
          status: HttpStatus.badRequest,
          body: {'error': 'invalid_stealth_request'},
        );
        await expectLater(
          _requestEntries(api),
          throwsA(
            _apiError('invalid_stealth_request', status: 400, observed: 400),
          ),
        );
      },
    );

    test('refuse une réponse sans Cache-Control no-store', () async {
      final (api, _) = await _serve(
        body: stealthEntriesJson(),
        headers: const {},
      );
      await expectLater(
        _requestEntries(api),
        throwsA(_apiError('invalid_stealth_response', status: 502)),
      );
    });

    test('un autre statut de succès est invalid_stealth_response', () async {
      final (api, _) = await _serve(
        status: HttpStatus.created,
        body: stealthEntriesJson(),
      );
      await expectLater(
        _requestEntries(api),
        throwsA(_apiError('invalid_stealth_response', status: 502)),
      );
    });

    test('une forme inattendue est invalid_stealth_response', () async {
      for (final rawBody in [
        jsonEncode(stealthEntriesJson(deviceId: 'dev_2')),
        jsonEncode(stealthEntriesJson()..['entries'] = <Object?>[]),
        jsonEncode(stealthEntriesJson()..remove('valid_until')),
        '[]',
        'not json',
      ]) {
        final (api, _) = await _serve(rawBody: rawBody);
        await expectLater(
          _requestEntries(api),
          throwsA(_apiError('invalid_stealth_response', status: 502)),
          reason: rawBody,
        );
      }
    });

    test('une demande mal formée n’est jamais envoyée', () async {
      final (api, received) = await _serve(body: stealthEntriesJson());
      final requests = <Future<StealthEntries>>[
        api.deviceStealthEntries(
          token: 'synthetic-token',
          deviceId: 'dev/../1',
          transports: stealthTransportTypes,
          engineVersion: '26.11.9',
        ),
        api.deviceStealthEntries(
          token: 'synthetic-token',
          deviceId: 'dev_1',
          transports: const [],
          engineVersion: '26.11.9',
        ),
        api.deviceStealthEntries(
          token: 'synthetic-token',
          deviceId: 'dev_1',
          transports: const ['vless-reality-raw', 'vless-reality-raw'],
          engineVersion: '26.11.9',
        ),
        api.deviceStealthEntries(
          token: 'synthetic-token',
          deviceId: 'dev_1',
          transports: const ['VLESS'],
          engineVersion: '26.11.9',
        ),
        api.deviceStealthEntries(
          token: 'synthetic-token',
          deviceId: 'dev_1',
          transports: stealthTransportTypes,
          engineVersion: 'v26.11.9',
        ),
      ];
      for (final request in requests) {
        await expectLater(
          request,
          throwsA(_apiError('invalid_stealth_request', status: 400)),
        );
      }
      expect(received, isEmpty);
    });
  });

  test('les deux routes sont tracées sous la catégorie stealth', () async {
    final codes = <String?>[];
    final stop = DiagnosticLog.observe((area, event, code) {
      if (area == 'api_request' && event == 'started') codes.add(code);
    });
    addTearDown(stop);
    final (availabilityApi, _) = await _serve(body: stealthAvailabilityJson());
    await availabilityApi.stealthAvailability('synthetic-token');
    final (entriesApi, _) = await _serve(body: stealthEntriesJson());
    await _requestEntries(entriesApi);
    expect(codes, ['stealth', 'stealth']);
    // The local trace keeps the category.
    expect(
      LocalDiagnosticTrace.sanitizeEvent({
        'timestamp': '2026-12-05T10:00:00Z',
        'area': 'api_request',
        'event': 'started',
        'code': 'stealth',
        'stage': 'request',
      }),
      isNotNull,
    );
  });

  test('network_unavailable du résolveur reste une cause locale', () async {
    final api = ApiClient(
      baseUri: Uri.parse('https://never-contacted.invalid/'),
      resolveApiAddresses: () async =>
          throw PlatformException(code: 'network_unavailable'),
    );
    addTearDown(api.close);
    await expectLater(
      api.stealthAvailability('synthetic-token'),
      throwsA(
        isA<ApiException>()
            .having(
              (error) => error.errorCode,
              'errorCode',
              'api_resolution_unavailable',
            )
            .having(
              (error) => error.localErrorCode,
              'localErrorCode',
              'network_unavailable',
            ),
      ),
    );
  });
}
