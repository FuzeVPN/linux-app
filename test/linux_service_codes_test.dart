// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/diagnostic_log.dart';
import 'package:fuzevpn_linux/core/diagnostics_models.dart';
import 'package:fuzevpn_linux/core/local_diagnostic_trace.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/linux_service.dart';

/// Every code the service can answer a client with, read from its sources.
Set<String> _serviceCodes() {
  final code = RegExp(r'(?:\bCode:\s*|\bErrorf\()"([a-z0-9_]+)"');
  return {
    for (final package in ['engine', 'ipc', 'ovpn'])
      for (final file in Directory('daemon/internal/$package').listSync())
        if (file is File &&
            file.path.endsWith('.go') &&
            !file.path.endsWith('_test.go'))
          for (final match in code.allMatches(file.readAsStringSync()))
            match.group(1)!,
  };
}

/// The strings quoted in [text], in single or double quotes.
Set<String> _quoted(String text) => {
  for (final match in RegExp('[\'"]([A-Za-z0-9_]+)[\'"]').allMatches(text))
    match.group(1)!,
};

String _engine(String file) =>
    File('daemon/internal/engine/$file').readAsStringSync();

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  Future<String> logged(Object error) async {
    await DiagnosticLog.recordFailure(
      area: 'wireguard',
      event: 'native_connect_failed',
      error: error,
    );
    return DiagnosticLog.recentLines.last;
  }

  test('the local log keeps every code of the service', () async {
    final codes = _serviceCodes();
    expect(codes, containsAll(linuxServiceTraceCodes));
    for (final code in codes) {
      final line = await logged(PlatformException(code: code));
      // What concerns the certificate of this device is written under the
      // category that reports use.
      final written = openVpnClientCertificateTraceCodes.contains(code)
          ? diagnosticCode(code)
          : code;
      expect(line, contains(' code=$written '), reason: code);
      final trace = await LocalDiagnosticTrace.collect(
        path: 'absent-synthetic-service-codes.log',
        currentLines: [line],
      );
      expect(trace['events'], hasLength(1), reason: code);
    }
  });

  test('a code carried by an API failure is kept too', () async {
    for (final code in linuxServiceTraceCodes) {
      final line = await logged(
        ApiException(
          statusCode: 503,
          errorCode: 'api_resolution_unavailable',
          localErrorCode: code,
        ),
      );
      expect(line, contains(' code=$code '), reason: code);
    }
  });

  for (final (protocol, connect) in [
    ('wireguard', 'connect'),
    ('openvpn', 'importAndConnect'),
  ]) {
    for (final (code, text) in [
      ('service_stopping', 'redémarre ou est occupé'),
      ('broker_busy', 'redémarre ou est occupé'),
      ('internal_error', 'a rencontré une erreur'),
      ('storage_failure', 'stockage protégé'),
    ]) {
      test('$protocol: a connection refused with $code says why', () async {
        final c = LinuxComputer(protocol: protocol)..enrolled('dev_1');
        c.service
          ..records['security_settings'] = 'v3|0|0|0|0'
          ..failures[connect] = code
          ..withoutPreparation = true;
        final app = await c.openWindow();
        await app.quickConnect();
        await settle();
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(app.errorMessage, contains(text));
        expect(app.errorMessage, isNot(contains('non identifiée')));
      });
    }
  }

  test('the service handles every method of the bridges and of the store', () {
    for (final (bridge, engine) in [
      ('wireguard_bridge', 'wireguard.go'),
      ('openvpn_bridge', 'openvpn.go'),
      ('secure_store', 'system.go'),
    ]) {
      final called = {
        for (final match in RegExp(
          r"_channel\s*\.invoke\w*Method(?:<.*?>)?\(\s*'(\w+)'",
          dotAll: true,
        ).allMatches(File('lib/core/$bridge.dart').readAsStringSync()))
          match.group(1)!,
      };
      final handled = {
        for (final match in RegExp(
          r'\bcase ("[^:]*):',
        ).allMatches(_engine(engine)))
          ..._quoted(match.group(1)!),
      };
      expect(called, isNotEmpty);
      expect(called.difference(handled), isEmpty, reason: bridge);
    }
  });

  test('a command names its device to every method the service checks', () {
    final sent = RegExp(
      r'const deviceMethods = \{([^}]*)\}',
    ).firstMatch(File('lib/core/daemon_channel.dart').readAsStringSync())!;
    final checked = RegExp(
      r'case ([^:]*):\s*guarded, err := e\.guardDevice',
    ).firstMatch(_engine('engine.go'))!;
    expect(
      _quoted(sent.group(1)!),
      // Sent in the background, outside any command.
      _quoted(checked.group(1)!).difference({'getPublicKeyForPreparation'}),
    );
  });

  test('the service accepts every key of the store', () {
    final keys = {
      for (final match in RegExp(
        r"static const _\w+ =\s*'([a-z0-9_]+)';",
      ).allMatches(File('lib/core/secure_store.dart').readAsStringSync()))
        match.group(1)!,
      // Entries of the location_migration_state record, not keys.
    }..removeWhere((key) => key.startsWith('openvpn_renewal_'));
    final source = File('daemon/internal/vault/store.go').readAsStringSync();
    final allowed = _quoted(
      RegExp(
        r'var AllowedKeys = [^{]*\{(.*?)\n\}',
        dotAll: true,
      ).firstMatch(source)!.group(1)!,
    );
    expect(keys, contains('device_removed'));
    expect(keys.difference(allowed), isEmpty);
  });

  test('a code nobody declared stays out of the log', () async {
    final line = await logged(PlatformException(code: 'private_account_name'));
    expect(line, contains(' code=native_operation_failed '));
    expect(line, isNot(contains('private_account_name')));
  });

  test('a system error of Linux is not named a Windows error', () async {
    const refused = OSError('Connection refused', 111);
    for (final error in <Object>[
      const SocketException('refused', osError: refused),
      const FileSystemException('refused', null, refused),
      refused,
    ]) {
      final line = await logged(error);
      expect(line, contains(' errno=111 '));
      expect(line, isNot(contains('windows_error')));
      final trace = await LocalDiagnosticTrace.collect(
        path: 'absent-synthetic-errno.log',
        currentLines: [line],
      );
      expect((trace['events'] as List).single, containsPair('errno', 111));
    }
    PlatformFeatures.debugLinuxOverride = false;
    final line = await logged(
      const SocketException('refused', osError: OSError('refused', 10061)),
    );
    expect(line, contains(' windows_error=10061 '));
    expect(line, isNot(contains('errno')));
  });
}
