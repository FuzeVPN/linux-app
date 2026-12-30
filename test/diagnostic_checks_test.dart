// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/diagnostic_checks.dart';
import 'package:fuzevpn_linux/core/diagnostics_models.dart';

void main() {
  test('only an observed HTTP reply establishes connectivity', () {
    for (final (status, api, internet) in [
      (null, 'unknown', 'skipped'),
      (99, 'unknown', 'skipped'),
      (100, 'failed', 'passed'),
      (503, 'failed', 'passed'),
      (599, 'failed', 'passed'),
      (600, 'unknown', 'skipped'),
    ]) {
      final probes = DiagnosticChecks();
      final checks = probes.apiChecks(
        error: ApiException(
          statusCode: 503,
          observedHttpStatus: status,
          errorCode: 'api_resolution_unavailable',
        ),
        durationMs: 42,
        protectionHeld: false,
      );
      final views = probes.views({'checks': checks}, protectionHeld: false);
      expect(views.first.result, api, reason: 'observed=$status');
      expect(views.last.result, internet);
      expect(views.first.httpStatus, internet == 'passed' ? status : isNull);
      expect(checks.first['duration_ms'], 42);
      expect(checks.first['age_ms'], 0);
    }
  });

  test('network, protocol and local failures have distinct evidence', () {
    for (final (error, api, internet) in [
      (null, 'passed', 'passed'),
      (TimeoutException('synthetic'), 'failed', 'failed'),
      (const SocketException('synthetic'), 'failed', 'failed'),
      (const FormatException('synthetic'), 'failed', 'skipped'),
      (const HandshakeException('synthetic'), 'failed', 'skipped'),
      (PlatformException(code: 'network_error'), 'unknown', 'skipped'),
      (
        const ApiException(
          statusCode: 503,
          errorCode: 'network_error',
          localErrorCode: 'network_unavailable',
        ),
        'unknown',
        'skipped',
      ),
      (
        const ApiException(
          statusCode: 503,
          errorCode: 'api_transport_unsupported',
        ),
        'unknown',
        'skipped',
      ),
    ]) {
      for (final held in [false, true]) {
        final checks = DiagnosticChecks().apiChecks(
          error: error,
          durationMs: 0,
          protectionHeld: held,
        );
        expect(
          checks.first['result'],
          api,
          reason: error.runtimeType.toString(),
        );
        expect(checks.last['result'], held ? 'skipped' : internet);
        expect(checks.last.containsKey('code'), !held && internet == 'failed');
      }
    }
  });

  test('local details stay with their own probe and collection', () {
    final probes = DiagnosticChecks();
    final result = probes.serviceUnavailable(
      PlatformException(
        code: 'runtime_detection_failed',
        message: 'synthetic-private',
        details: {'win32_error': 50, 'path': 'synthetic-private'},
      ),
    );
    (result['checks'] as List).addAll(
      probes.apiChecks(
        error: const SocketException(
          'synthetic-private',
          osError: OSError('synthetic-private', 10061),
        ),
        durationMs: 100,
        protectionHeld: false,
      ),
    );

    final report = DiagnosticSnapshot.fromMap(result).reportFragments;
    final local = probes.views(result, protectionHeld: false);
    expect(local.first.code, 'runtime_detection_failed');
    expect(local[3].code, 'network_unreachable');
    expect(local.map((check) => check.windowsError), [
      50,
      null,
      null,
      10061,
      null,
    ]);
    expect(local.last.code, 'network_error');

    final fresh = DiagnosticChecks().views(report, protectionHeld: false);
    expect(fresh[3].code, 'network_error');
    expect(fresh.every((check) => check.windowsError == null), isTrue);
    for (final value in [
      'synthetic-private',
      'runtime_detection_failed',
      'network_unreachable',
      'win32_error',
      '10061',
    ]) {
      expect(jsonEncode(report), isNot(contains(value)));
    }
  });

  test('TLS causes use the fixed vocabulary only in the local view', () {
    final probes = DiagnosticChecks();
    final checks = probes.apiChecks(
      error: const HandshakeException(
        'synthetic-private',
        OSError('CERTIFICATE_VERIFY_FAILED: certificate has expired', -1),
      ),
      durationMs: 1,
      protectionHeld: false,
    );
    final views = probes.views({'checks': checks}, protectionHeld: false);
    expect(views.first.tlsReason, 'certificate_expired');
    expect(views.first.windowsError, isNull);
    expect(jsonEncode(checks), isNot(contains('certificate_expired')));
    const unknown = DiagnosticCheckView(
      'TLS',
      'failed',
      0,
      tlsReason: 'synthetic-private',
    );
    expect(unknown.tlsReason, isNull);
  });
}
