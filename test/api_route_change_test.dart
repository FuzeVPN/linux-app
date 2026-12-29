// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';

const _fixtureDirectory = 'test/fixtures/api-bootstrap';

void main() {
  late HttpServer server;
  late ApiClient api;
  final ports = <int>[];
  Completer<void>? gate;

  setUp(() async {
    // The test binding answers every HttpClient request with 400; this
    // client talks to the loopback server below.
    final overrides = HttpOverrides.current;
    HttpOverrides.global = null;
    addTearDown(() => HttpOverrides.global = overrides);
    ports.clear();
    gate = null;
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      ports.add(request.connectionInfo!.remotePort);
      final held = gate;
      gate = null;
      if (held != null) await held.future;
      request.response
        ..headers.set(HttpHeaders.cacheControlHeader, 'no-store')
        ..write(jsonEncode({'user_id': 'synthetic-user'}));
      await request.response.close();
    });
    api = ApiClient(baseUri: Uri.parse('http://127.0.0.1:${server.port}'));
    addTearDown(() async {
      api.close();
      await server.close(force: true);
    });
  });

  test('a route change sends the next request on a new connection', () async {
    await api.me('synthetic-token');
    await api.me('synthetic-token');
    // Without a route change the idle keep-alive connection is reused.
    expect(ports[1], ports[0]);

    // A socket opened before the tunnel came up keeps its old source
    // address: the request after the change must not reuse it.
    api.resetConnections();
    await api.me('synthetic-token');
    expect(ports[2], isNot(ports[0]));
  });

  test('a request in progress during a route change still completes', () async {
    final held = gate = Completer<void>();
    final pending = api.me('synthetic-token');
    while (ports.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    api.resetConnections();
    held.complete();
    expect((await pending).userId, 'synthetic-user');
    expect((await api.me('synthetic-token')).userId, 'synthetic-user');
    expect(ports.last, isNot(ports.first));
  });

  test('close interrupts a request on the previous route', () async {
    final received = Completer<void>();
    final stalled = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(stalled.close);
    stalled.listen((socket) {
      addTearDown(socket.destroy);
      socket.listen((bytes) {
        if (!received.isCompleted) received.complete();
      }, onError: (Object _) {});
    });
    final routed = ApiClient(
      baseUri: Uri.parse('http://127.0.0.1:${stalled.port}'),
    );
    addTearDown(routed.close);
    final failure = expectLater(routed.me('synthetic'), throwsA(anything));
    await received.future.timeout(const Duration(seconds: 2));
    routed.resetConnections();
    routed.close();
    await failure.timeout(const Duration(seconds: 1));
  });

  test(
    'a stale empty answer cannot authorize system DNS on a new route',
    () async {
      final resolving = Completer<void>();
      final resolution = Completer<List<String>>();
      var lookups = 0;
      final routed = ApiClient(
        baseUri: Uri.parse('https://api-bootstrap.invalid:${server.port}'),
        resolveApiAddresses: () {
          if (resolving.isCompleted) throw StateError('protected');
          resolving.complete();
          return resolution.future;
        },
        lookupApiHost: (host) async {
          lookups++;
          return [InternetAddress.loopbackIPv4];
        },
      );
      addTearDown(routed.close);
      final failure = expectLater(
        routed.locations(),
        throwsA(
          isA<ApiException>().having(
            (e) => e.localErrorCode,
            'cause',
            'api_bootstrap_unavailable',
          ),
        ),
      );
      await resolving.future.timeout(const Duration(seconds: 2));
      routed.resetConnections();
      resolution.complete([]);
      await failure.timeout(const Duration(seconds: 2));
      expect(lookups, 0);
    },
  );

  test(
    'a request still opening its connection during a route change completes',
    () async {
      final secure = await HttpServer.bindSecure(
        InternetAddress.loopbackIPv4,
        0,
        SecurityContext()
          ..useCertificateChain('$_fixtureDirectory/certificate.pem')
          ..usePrivateKey('$_fixtureDirectory/private-key.pem'),
      );
      addTearDown(() => secure.close(force: true));
      secure.listen((request) async {
        request.response
          ..headers.set(HttpHeaders.cacheControlHeader, 'no-store')
          ..write(jsonEncode({'user_id': 'synthetic-user'}));
        await request.response.close();
      });
      final resolving = Completer<void>();
      final resolution = Completer<List<String>>();
      var resolutions = 0;
      final routed = ApiClient(
        baseUri: Uri.parse('https://api-bootstrap.invalid:${secure.port}'),
        resolveApiAddresses: () {
          resolutions++;
          if (!resolving.isCompleted) resolving.complete();
          return resolution.future;
        },
        securityContext: SecurityContext(withTrustedRoots: false)
          ..setTrustedCertificates('$_fixtureDirectory/certificate.pem'),
      );
      addTearDown(routed.close);

      // The connection waits for native resolution, as it does while a
      // connection command of the service holds the resolver.
      final pending = routed.me('synthetic-token');
      await resolving.future.timeout(const Duration(seconds: 2));
      await Future<void>.delayed(const Duration(milliseconds: 20));
      routed.resetConnections();
      resolution.complete(['127.0.0.1']);
      expect((await pending).userId, 'synthetic-user');

      // The next request resolves the API again for the new route.
      expect((await routed.me('synthetic-token')).userId, 'synthetic-user');
      expect(resolutions, 2);
    },
  );

  Future<HttpServer> secureServer() async {
    final secure = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      SecurityContext()
        ..useCertificateChain('$_fixtureDirectory/certificate.pem')
        ..usePrivateKey('$_fixtureDirectory/private-key.pem'),
    );
    addTearDown(() => secure.close(force: true));
    secure.listen((request) async {
      request.response
        ..headers.set(HttpHeaders.cacheControlHeader, 'no-store')
        ..write(jsonEncode({'user_id': 'synthetic-user'}));
      await request.response.close();
    });
    return secure;
  }

  test('a failed connection leaves another one resolving', () async {
    final secure = await secureServer();
    final secondLookup = Completer<void>();
    final secondAnswer = Completer<List<InternetAddress>>();
    var lookups = 0;
    final client = ApiClient(
      baseUri: Uri.parse('https://api-bootstrap.invalid:${secure.port}'),
      // No protection: the system resolver is used.
      resolveApiAddresses: () async => [],
      lookupApiHost: (host) async {
        if (++lookups == 1) {
          // Nothing listens there: refused once the other one resolves.
          await secondLookup.future;
          return [InternetAddress('127.0.0.2')];
        }
        secondLookup.complete();
        return secondAnswer.future;
      },
      securityContext: SecurityContext(withTrustedRoots: false)
        ..setTrustedCertificates('$_fixtureDirectory/certificate.pem'),
    );
    addTearDown(client.close);
    final refused = expectLater(
      client.me('synthetic-token'),
      throwsA(isA<SocketException>()),
    );
    final second = client.me('synthetic-token');
    await refused.timeout(const Duration(seconds: 5));
    secondAnswer.complete([InternetAddress.loopbackIPv4]);
    expect((await second).userId, 'synthetic-user');
  });

  test('a resolution slower than the connection serves the next one', () async {
    final secure = await secureServer();
    final resolution = Completer<List<String>>();
    var resolutions = 0;
    final client = ApiClient(
      baseUri: Uri.parse('https://api-bootstrap.invalid:${secure.port}'),
      connectionTimeout: const Duration(milliseconds: 200),
      resolveApiAddresses: () {
        resolutions++;
        return resolution.future;
      },
      securityContext: SecurityContext(withTrustedRoots: false)
        ..setTrustedCertificates('$_fixtureDirectory/certificate.pem'),
    );
    addTearDown(client.close);
    await expectLater(client.me('synthetic-token'), throwsA(anything));
    resolution.complete(['127.0.0.1']);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect((await client.me('synthetic-token')).userId, 'synthetic-user');
    expect(resolutions, 1);
  });
}
