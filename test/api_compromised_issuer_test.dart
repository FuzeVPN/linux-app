// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

const _fixture = 'test/fixtures/tls-compromised-issuer';

void main() {
  tearDown(() => PlatformFeatures.debugLinuxOverride = null);

  // An API server whose certificate the system trusts, as with the store of
  // a system that still has the roots of the compromised authorities.
  Future<({ApiClient api, List<String> requests})> connected(
    String certificate,
  ) async {
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      SecurityContext()
        ..useCertificateChain('$_fixture/$certificate')
        ..usePrivateKey('$_fixture/server-private-key.pem'),
    );
    addTearDown(() => server.close(force: true));
    final requests = <String>[];
    server.listen((request) async {
      requests.add(request.uri.path);
      request.response.headers.contentType = ContentType.json;
      request.response.write(jsonEncode({'locations': []}));
      await request.response.close();
    });
    final api = ApiClient(
      baseUri: Uri.parse('https://api-bootstrap.invalid:${server.port}'),
      resolveApiAddresses: () async => ['127.0.0.1'],
      securityContext: SecurityContext(withTrustedRoots: false)
        ..setTrustedCertificates('$_fixture/issuer-certificate.pem'),
    );
    addTearDown(api.close);
    return (api: api, requests: requests);
  }

  // Whoever holds the key of the authority writes the issuer of the
  // certificate as they like, as long as the TLS library still takes it for
  // the name of the authority.
  for (final (certificate, issuer) in [
    ('server-certificate.pem', 'as the authority spells it'),
    ('server-certificate-case.pem', 'in lower case'),
    ('server-certificate-spaces.pem', 'with two spaces and a tab'),
    ('server-certificate-bmpstring.pem', 'as a BMPString'),
  ]) {
    test('a certificate of a compromised authority gets no request, '
        'its issuer $issuer', () async {
      PlatformFeatures.debugLinuxOverride = true;
      final (:api, :requests) = await connected(certificate);
      final position = DiagnosticLog.recentLines.length;
      await expectLater(api.locations(), throwsA(isA<HandshakeException>()));
      expect(requests, isEmpty);
      expect(
        DiagnosticLog.recentLines.skip(position).join('\n'),
        allOf(
          contains('reason=certificate_revoked'),
          isNot(contains('event=tls_completed')),
        ),
      );
    });
  }

  // Also shows that the TLS library accepts every spelling.
  for (final certificate in [
    'server-certificate.pem',
    'server-certificate-case.pem',
    'server-certificate-spaces.pem',
    'server-certificate-bmpstring.pem',
  ]) {
    test('Windows leaves that decision to the system: $certificate', () async {
      PlatformFeatures.debugLinuxOverride = false;
      final (:api, :requests) = await connected(certificate);
      expect(await api.locations(), isEmpty);
      expect(requests, hasLength(1));
    });
  }
}
