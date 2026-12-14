// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';

const _fixtureDirectory = 'test/fixtures/api-bootstrap';

SecurityContext _clientContext() =>
    SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificates('$_fixtureDirectory/certificate.pem');

/// Two addresses of the API on one port: [_silent] accepts the TCP connection
/// and never answers the TLS handshake, as a network that takes an IPv6
/// connection it cannot carry; [_answering] is the API.
final _silent = InternetAddress('127.0.0.2');
final _answering = InternetAddress('127.0.0.1');

class _StalledApi {
  _StalledApi(this.port, this.accepted);
  final int port;
  final List<Socket> accepted;
}

Future<_StalledApi> _startStalledApi() async {
  for (var attempt = 0; ; attempt++) {
    final silent = await ServerSocket.bind(_silent, 0);
    try {
      final api = await HttpServer.bindSecure(
        _answering,
        silent.port,
        SecurityContext()
          ..useCertificateChain('$_fixtureDirectory/certificate.pem')
          ..usePrivateKey('$_fixtureDirectory/private-key.pem'),
      );
      final accepted = <Socket>[];
      silent.listen(accepted.add);
      api.listen((request) async {
        await request.drain<void>();
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.json
          ..write('{"locations":[]}');
        await request.response.close();
      });
      addTearDown(() async {
        for (final socket in accepted) {
          socket.destroy();
        }
        await silent.close();
        await api.close(force: true);
      });
      return _StalledApi(silent.port, accepted);
    } on SocketException {
      await silent.close();
      if (attempt == 20) rethrow;
    }
  }
}

void main() {
  // Bench, point 5: during a WireGuard or OpenVPN connection the API calls
  // failed with a TLS handshake timeout. The first address of the API
  // accepted the TCP connection and never answered; the window waited for
  // the whole connection delay on it, and with the system resolver never
  // tried the next address at all.
  test('an address that stalls in TLS gives way to the next one quickly '
      '(addresses given by the service)', () async {
    final server = await _startStalledApi();
    final api = ApiClient(
      baseUri: Uri.parse('https://api-bootstrap.invalid:${server.port}'),
      resolveApiAddresses: () async => [_silent.address, _answering.address],
      securityContext: _clientContext(),
      addressFallbackDelay: const Duration(milliseconds: 300),
    );
    addTearDown(api.close);
    final timer = Stopwatch()..start();
    await api.locations().timeout(const Duration(seconds: 6));
    expect(server.accepted, isNotEmpty, reason: 'first address never tried');
    expect(timer.elapsed, lessThan(const Duration(seconds: 6)));
  });

  test('an address that stalls in TLS gives way to the next one quickly '
      '(addresses of the system resolver)', () async {
    final server = await _startStalledApi();
    final hosts = <String>[];
    final api = ApiClient(
      baseUri: Uri.parse('https://api-bootstrap.invalid:${server.port}'),
      // What the service answers when nothing blocks DNS.
      resolveApiAddresses: () async => [],
      lookupApiHost: (host) async {
        hosts.add(host);
        return [_silent, _answering];
      },
      securityContext: _clientContext(),
      addressFallbackDelay: const Duration(milliseconds: 300),
    );
    addTearDown(api.close);
    await api.locations().timeout(const Duration(seconds: 6));
    expect(hosts, ['api-bootstrap.invalid']);
    expect(server.accepted, isNotEmpty, reason: 'first address never tried');
  });

  test('the last address keeps the whole connection delay', () async {
    final silent = await ServerSocket.bind(_silent, 0);
    final accepted = <Socket>[];
    silent.listen(accepted.add);
    addTearDown(() async {
      for (final socket in accepted) {
        socket.destroy();
      }
      await silent.close();
    });
    final api = ApiClient(
      baseUri: Uri.parse('https://api-bootstrap.invalid:${silent.port}'),
      resolveApiAddresses: () async => [_silent.address],
      securityContext: _clientContext(),
      connectionTimeout: const Duration(milliseconds: 900),
      addressFallbackDelay: const Duration(milliseconds: 100),
    );
    addTearDown(api.close);
    final timer = Stopwatch()..start();
    await expectLater(api.locations(), throwsA(anything));
    expect(timer.elapsed, greaterThan(const Duration(milliseconds: 800)));
  });
}
