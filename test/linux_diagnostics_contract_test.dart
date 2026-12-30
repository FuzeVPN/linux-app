// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/diagnostics_models.dart';
import 'package:fuzevpn_linux/core/platform_features.dart';

import 'support/controller_sources.dart';
import 'support/linux_report_contract.dart';

/// Every word written in the sources of the reports, and the codes of the
/// service: whatever this application could put in a field is among them.
Set<String> _candidates() {
  final literal = RegExp('[\'"]([A-Za-z0-9_.-]+)[\'"]');
  return {
    for (final source in [
      for (final path in [
        'lib/core/account_session.dart',
        'lib/core/browser_sign_in.dart',
        'lib/core/diagnostic_checks.dart',
        'lib/core/diagnostics_models.dart',
        'lib/core/diagnostics_support.dart',
        'lib/core/experience_preferences.dart',
        'lib/core/linux_diagnostics.dart',
        'lib/core/migration_polling.dart',
        'lib/core/native_protection.dart',
        'lib/core/service_status.dart',
      ])
        File(path).readAsStringSync(),
      ...controllerSources(),
    ])
      for (final match in literal.allMatches(source)) match.group(1)!,
    for (final package in ['engine', 'ipc', 'ovpn'])
      for (final file in Directory('daemon/internal/$package').listSync())
        if (file is File &&
            file.path.endsWith('.go') &&
            !file.path.endsWith('_test.go'))
          for (final match in RegExp(
            r'(?:\bCode:\s*|\bErrorf\()"([a-z0-9_]+)"',
          ).allMatches(file.readAsStringSync()))
            match.group(1)!,
    ...contractCodes,
    // Named by the brief of the API as refused for Linux.
    'amneziawg',
    'stealth',
    'linux',
    'distribution',
    'engine_version',
    'local_kill_switch_requested',
  };
}

Map<String, Object?> _full() =>
    jsonDecode(jsonEncode(_fullReport)) as Map<String, Object?>;

const _fullReport = {
  'schema_version': 1,
  'report_id': 'a1000000-0000-4000-8000-000000000001',
  'report_type': 'full',
  'platform': 'linux',
  'app_version': '1.0.7',
  'app_build': 1,
  'created_at': '2026-12-29T12:00:00.000Z',
  'consent': {'mode': 'manual', 'notice_version': 1},
  'protocol': 'wireguard',
  'state': 'error',
  'occurrences': 1,
  'duration_ms': 1,
  'error': {
    'domain': 'tunnel',
    'code': 'tunnel_failure',
    'operation': 'connect',
    'stage': 'tunnel_start',
    'http_status': 503,
    'native': {'domain': 'errno', 'code': 1},
  },
  'environment': {
    'architecture': 'x64',
    'os_family': 'linux',
    'os_major': 13,
    'network_type': 'unknown',
  },
  'snapshot': {
    'phase': 'completed',
    'ip_families': ['ipv4'],
    'recovery_state': 'none',
    'certificate_state': 'valid',
    'cleanup_state': 'completed',
  },
  'checks': [
    {'id': 'dns', 'result': 'failed', 'code': 'tunnel_failure'},
  ],
  'events': [
    {
      'source': 'app',
      'stage': 'startup',
      'event': 'begin',
      'offset_ms': 0,
      'code': 'tunnel_failure',
    },
  ],
  'repairs': [
    {
      'id': 'cleanup',
      'before': 'failed',
      'after': 'failed',
      'result': 'failed',
      'code': 'cleanup_failed',
    },
  ],
  'truncated': false,
  'dropped_events': 0,
};

/// Each object of [report], with the way to it.
Iterable<(String, Map<String, Object?>)> _objects(
  Object? value, [
  String path = 'report',
]) sync* {
  if (value is Map<String, Object?>) {
    yield (path, value);
    for (final entry in value.entries) {
      yield* _objects(entry.value, '$path.${entry.key}');
    }
  } else if (value is List) {
    for (final item in value) {
      yield* _objects(item, path);
    }
  }
}

bool _leaves(Map<String, Object?> report) {
  try {
    validateDiagnosticReport(report);
    return true;
  } on FormatException {
    return false;
  }
}

void main() {
  setUp(() => PlatformFeatures.debugLinuxOverride = true);
  tearDown(() => PlatformFeatures.debugLinuxOverride = false);

  test('the copy of the contract is the whole registry', () {
    expect(contractCodes, hasLength(236));
    expect(contractLinuxCodes, hasLength(21));
    expect(contractRefusals(_full()), isEmpty);
    expect(_leaves(_full()), isTrue);
  });

  test('no word may leave in a field where the contract refuses it', () {
    final words = _candidates();
    expect(words.length, greaterThan(800));
    final accepted = <String, int>{};
    for (final (path, reference) in _objects(_full())) {
      for (final field in reference.keys) {
        if (reference[field] is! String && reference[field] is! List) continue;
        for (final word in words) {
          final report = _full();
          final target = _objects(report).firstWhere((it) => it.$1 == path).$2;
          target[field] = target[field] is List ? [word] : word;
          if (field == 'after' && word == 'passed') target['result'] = 'passed';
          if (!_leaves(report)) continue;
          final place = '$path.$field';
          accepted[place] = (accepted[place] ?? 0) + 1;
          expect(contractRefusals(report), isEmpty, reason: '$place = $word');
        }
      }
    }
    // The comparison above looked at each closed list.
    expect(accepted, {
      'report.report_type': 1,
      'report.platform': 1,
      'report.protocol': 3,
      'report.state': contractStates.length,
      'report.consent.mode': 1,
      'report.error.domain': 8,
      'report.error.code': 227,
      'report.error.operation': 12,
      'report.error.stage': contractStages.length,
      'report.error.native.domain': 5,
      'report.environment.architecture': 5,
      'report.environment.os_family': 6,
      'report.environment.network_type': 5,
      'report.snapshot.phase': contractStages.length,
      'report.snapshot.ip_families': 2,
      'report.snapshot.recovery_state': 6,
      'report.snapshot.certificate_state': 7,
      'report.snapshot.cleanup_state': 5,
      'report.checks.id': 19,
      'report.checks.result': 4,
      'report.checks.code': 227,
      'report.events.source': 6,
      'report.events.stage': contractStages.length,
      'report.events.event': 7,
      'report.events.code': 227,
      'report.repairs.id': 8,
      'report.repairs.before': 4,
      'report.repairs.after': 4,
      'report.repairs.result': 3,
      'report.repairs.code': 227,
    });
  });

  test('no field may leave where the contract has none', () {
    final words = _candidates();
    for (final (path, reference) in _objects(_full())) {
      for (final word in words.difference(reference.keys.toSet())) {
        for (final value in [true, 1, 'unknown', '1.0', <String, Object?>{}]) {
          final report = _full();
          _objects(report).firstWhere((it) => it.$1 == path).$2[word] = value;
          if (_leaves(report)) {
            expect(contractRefusals(report), isEmpty, reason: '$path.$word');
          }
        }
      }
    }
  });

  test('what Linux may not send is refused before it leaves', () {
    for (final (path, field, value) in [
      ('report', 'protocol', 'amneziawg'),
      ('report', 'protocol', 'stealth'),
      ('report', 'platform', 'windows'),
      ('report', 'windows', <String, Object?>{}),
      ('report', 'linux', <String, Object?>{}),
      ('report.environment', 'engine_version', '2.6.14'),
      ('report.environment', 'driver_version', '1.0'),
      ('report.environment', 'windows_build', 26200),
      ('report.environment', 'installation_mode', 'installed'),
      ('report.environment', 'distribution', 'debian'),
      ('report.snapshot', 'local_kill_switch_requested', true),
    ]) {
      final report = _full();
      _objects(report).firstWhere((it) => it.$1 == path).$2[field] = value;
      expect(_leaves(report), isFalse, reason: '$path.$field');
      expect(contractRefusals(report), isNotEmpty, reason: '$path.$field');
    }
  });

  test('each failure of the service is named as the contract names it', () {
    expect(diagnosticReportCodes.difference(contractCodes), isEmpty);
    expect(diagnosticReportCodes, containsAll(contractLinuxCodes));
    for (final code in _candidates()) {
      final reported = diagnosticReportCode(code);
      expect(contractCodes, contains(reported), reason: code);
      if (contractLinuxCodes.contains(code)) expect(reported, code);
    }
    for (final (code, reported) in [
      ('network_unreachable', 'network_error'),
      ('api_resolver_invalid_response', 'native_operation_failed'),
      ('device_location_locked', 'unknown_error'),
    ]) {
      expect(diagnosticReportCode(code), reported);
    }
  });

  test('the codes of Linux stay out of a Windows report', () {
    PlatformFeatures.debugLinuxOverride = false;
    for (final code in contractLinuxCodes) {
      expect(diagnosticReportCodes, isNot(contains(code)));
      expect(diagnosticCodes, contains(diagnosticReportCode(code)));
    }
    final report = _full()..['platform'] = 'windows';
    expect(_leaves(report..['app_version'] = '1.0.7'), isTrue);
    expect(
      _leaves(jsonDecode(jsonEncode(_full())) as Map<String, Object?>),
      isFalse,
    );
  });
}
